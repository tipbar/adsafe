'use strict';

// Reputation feeds. Each provider implements the same interface so keyed feeds
// (Google Safe Browsing, PhishTank) can drop in behind the same contract the
// open feeds use. v0 ships the two keyless feeds live and the two keyed feeds
// as honest, clearly-marked stubs.
//
// Provider result shape:
//   { name, status: 'clean'|'hit'|'unavailable'|'disabled', hits: string[], detail?: string }
//
// Graceful degradation: an unreachable feed returns 'unavailable' (-> WARN in
// verdict.js), never 'clean'. We never silently turn a real hit into a pass.

const fs = require('fs');
const path = require('path');
const os = require('os');
const { URL } = require('url');
const { tlsUnverified } = require('./fetch');

function formEncode(obj) {
  return Object.entries(obj)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
}

// Every feed request is asked to skip the insecure-certificate retry, because a
// feed body is not a diagnostic about the advertiser — it is the evidence that
// decides FAIL vs PASS. An attacker who can answer for the feed host with any
// certificate at all would otherwise choose our answer.
const FEED_REQUEST = { noInsecureRetry: true };

// The one place that decides "this response is not usable as feed data". A
// transport error, an unverified certificate and a non-2xx status are the same
// thing to a screening control: nothing was screened. Returning a reason (rather
// than a boolean) keeps the eventual WARN specific about which it was.
//
// A response carrying no statusCode at all is accepted, because an injected test
// or embedder fetcher is allowed to omit it; the real fetcher always sets one.
function transportFailure(res) {
  if (!res) return 'no-response';
  if (res.error) return res.error;
  if (tlsUnverified(res)) return 'tls-unverified';
  if (res.statusCode != null && (res.statusCode < 200 || res.statusCode >= 300)) return `http-${res.statusCode}`;
  return null;
}

// ---- URLhaus (abuse.ch) — keyless -------------------------------------------
const urlhaus = {
  name: 'urlhaus',
  requiresKey: false,
  async check(urls, deps) {
    const fetch = deps.fetch;
    const hits = [];
    const unscreened = [];
    let failure = null;
    for (const target of urls) {
      const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', Object.assign({
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: formEncode({ url: target }),
      }, FEED_REQUEST));
      // An outage on one URL must not abandon the rest of the chain, and must
      // never discard a hit already confirmed — that would turn a real FAIL into
      // a PASS. Screen everything, then report what could not be screened.
      const transportError = transportFailure(res);
      if (transportError) {
        unscreened.push(target);
        failure = failure || transportError;
        continue;
      }
      let parsed;
      try {
        parsed = JSON.parse(res.body);
      } catch (_) {
        unscreened.push(target);
        failure = failure || 'unparseable-response';
        continue;
      }
      // Allow-list the outcomes instead of deny-listing the one hit sentinel.
      // URLhaus answers its own error conditions (invalid_url, http_post_expected,
      // auth/quota rejections) with HTTP 200 and a JSON body, and every one of
      // those means "this URL was NOT screened". Treating anything that is not
      // 'ok' as clean lets an advertiser pick a URL form the API rejects and a
      // browser accepts, and get silence from the feed instead of a WARN.
      const queryStatus = parsed && typeof parsed.query_status === 'string' ? parsed.query_status : null;
      if (queryStatus === 'ok') hits.push(target);
      else if (queryStatus !== 'no_results') {
        unscreened.push(target);
        failure = failure || `query_status:${queryStatus || 'missing'}`;
      }
    }
    const partial = unscreened.length ? `${failure} (${unscreened.length}/${urls.length} url(s) unscreened)` : null;
    if (hits.length) {
      return partial
        ? { name: 'urlhaus', status: 'hit', hits, detail: partial }
        : { name: 'urlhaus', status: 'hit', hits };
    }
    if (partial) return { name: 'urlhaus', status: 'unavailable', hits: [], detail: partial };
    return { name: 'urlhaus', status: 'clean', hits: [] };
  },
};

// ---- OpenPhish — keyless public feed, cached with 1h TTL ---------------------
const OPENPHISH_URL = 'https://openphish.com/feed.txt';
const OPENPHISH_TTL_MS = 60 * 60 * 1000;

function defaultCacheDir() {
  return path.join(os.homedir(), '.adsafe', 'cache');
}

// Split a feed body into its lines and the subset of them that are actually
// http(s) URLs. OpenPhish serves one URL per line, so a body that is mostly
// something else is not a blocklist with few entries — it is a WAF block page, a
// rate-limit notice or a moved-endpoint stub. Promoting one of those to "the
// blocklist" makes every phishing URL on the real feed scan clean, which is the
// silent pass this module exists to prevent, and (before this check) it was then
// written to the on-disk cache and replayed for an hour.
function parseFeedEntries(text) {
  const lines = String(text || '').split('\n').map((l) => l.trim()).filter(Boolean);
  const urls = lines.filter((line) => {
    try {
      const u = new URL(line);
      return (u.protocol === 'http:' || u.protocol === 'https:') && !!u.hostname;
    } catch (_) {
      return false;
    }
  });
  return { lines, urls };
}

function feedShapeError(entries) {
  if (entries.urls.length === 0) return 'not-a-feed (no URL entries)';
  // Real feeds are URLs end to end. A little slack absorbs a banner comment
  // without accepting a page that merely mentions a link.
  if (entries.urls.length * 2 < entries.lines.length) return 'not-a-feed (mostly non-URL lines)';
  return null;
}

async function loadOpenphishFeed(deps) {
  const fetch = deps.fetch;
  const now = deps.now ? deps.now() : Date.now();
  const cacheDir = deps.cacheDir || defaultCacheDir();
  const cacheFile = path.join(cacheDir, 'openphish.txt');

  let cached = null;
  try {
    const stat = fs.statSync(cacheFile);
    if (now - stat.mtimeMs < OPENPHISH_TTL_MS) {
      cached = fs.readFileSync(cacheFile, 'utf8');
    }
  } catch (_) {
    // no cache yet
  }
  // An empty cache file (a crashed write from an older build) is not a feed with
  // no entries — refetch rather than screen every URL against nothing. The same
  // goes for a cache written by a build that did not yet validate feed shape.
  if (cached != null && cached.trim() !== '') {
    const cachedEntries = parseFeedEntries(cached);
    if (!feedShapeError(cachedEntries)) return { text: cached, source: 'cache', entries: cachedEntries };
  }

  const res = await fetch(OPENPHISH_URL, Object.assign({ method: 'GET' }, FEED_REQUEST));
  const transportError = transportFailure(res);
  if (transportError) return { error: transportError };
  const entries = parseFeedEntries(res.body);
  const shapeError = feedShapeError(entries);
  // Never cache a body that is not a feed: a poisoned cache keeps clearing
  // phishing URLs for the full TTL, long after the outage that produced it.
  if (shapeError) return { error: shapeError };
  // Write to a temp file and rename it into place: the publish pipeline scans
  // sponsor URLs concurrently, and a reader that caught a half-written feed
  // would score everything past the truncation point 'clean'. rename(2) is
  // atomic within a filesystem, so a reader sees either the old file or the new
  // one, never a partial. This is what makes a torn read impossible rather than
  // merely unlikely — a partially-written file cannot be detected after the fact
  // without a length or digest alongside it.
  let tmpFile = null;
  try {
    fs.mkdirSync(cacheDir, { recursive: true });
    tmpFile = path.join(cacheDir, `openphish.txt.${process.pid}.${Date.now()}.tmp`);
    fs.writeFileSync(tmpFile, res.body);
    fs.renameSync(tmpFile, cacheFile);
  } catch (_) {
    // caching is best-effort; a read-only FS must not fail the scan
    try {
      if (tmpFile) fs.unlinkSync(tmpFile);
    } catch (_) {
      // nothing to clean up
    }
  }
  return { text: res.body, source: 'network', entries };
}

// Percent-encoding is not part of a URL's identity when the escaped byte is
// unreserved: a browser requests the same resource for /login, /lo%67in and
// /log%69n. Decoding those escapes (and upper-casing the ones we must leave
// alone, since %2f and %2F are the same escape) puts both sides of a feed
// comparison into one form. Reserved bytes are deliberately NOT decoded — %2F is
// a literal slash inside a segment, not a path separator, so decoding it would
// invent a different URL.
function normalizePercentEscapes(s) {
  return s.replace(/%[0-9a-fA-F]{2}/g, (esc) => {
    const ch = String.fromCharCode(parseInt(esc.slice(1), 16));
    return /[A-Za-z0-9\-._~]/.test(ch) ? ch : esc.toUpperCase();
  });
}

// Canonicalize a URL for feed comparison. WHATWG URL already lowercases the host
// and applies IDNA (Unicode/Cyrillic -> punycode); on top of that we strip a
// trailing FQDN dot, drop the parts a browser does not send to the server
// (userinfo and fragment) and normalize percent-escapes.
//
// Dropping userinfo is what closes the cheapest evasion there is: OpenPhish
// lists https://phish.example/login, the advertiser submits
// https://x@phish.example/login, and the two strings never compare equal while
// every browser lands on exactly the listed page. Path CASE is still preserved,
// because paths really are case-sensitive — the lowercased floor in matchesFeed
// covers that dimension separately.
// Unparseable input is returned verbatim so a target is never silently dropped
// from comparison (fail-closed).
function canonUrl(raw) {
  try {
    const u = new URL(raw);
    u.hostname = u.hostname.replace(/\.+$/, '');
    return `${u.protocol}//${u.host}${normalizePercentEscapes(u.pathname)}${normalizePercentEscapes(u.search)}`;
  } catch (_) {
    return raw;
  }
}

// A feed match is any of, in order:
//   1. raw exact/lowercased set membership + path-prefix swap (never-regress
//      floor — this is the original, path-case-insensitive behavior);
//   2. canonical-host match + path-prefix swap on the canonicalized forms,
//      which closes host-case / trailing-dot / IDN-punycode evasions.
// canonSet/canonList are optional precomputed canonical forms of the feed; when
// omitted (e.g. the direct unit test) they are derived from feedList.
function matchesFeed(feedSet, feedList, target, canonSet, canonList) {
  const lower = target.toLowerCase();
  if (feedSet.has(lower)) return true;
  // OpenPhish lists specific URLs; also flag if the target is a prefix path of
  // a listed URL or vice-versa (path-level bait-and-switch).
  for (const entry of feedList) {
    if (lower.startsWith(entry) || entry.startsWith(lower)) return true;
  }
  const cList = canonList || feedList.map(canonUrl);
  const cSet = canonSet || new Set(cList);
  const cTarget = canonUrl(target);
  if (cSet.has(cTarget)) return true;
  for (const entry of cList) {
    if (cTarget.startsWith(entry) || entry.startsWith(cTarget)) return true;
  }
  return false;
}

const openphish = {
  name: 'openphish',
  requiresKey: false,
  async check(urls, deps) {
    const feed = await loadOpenphishFeed(deps);
    if (feed.error) return { name: 'openphish', status: 'unavailable', hits: [], detail: feed.error };
    // Two indexes over the feed, applied symmetrically to the targets:
    //  - lowercased (path included) -> the never-regress floor, keeping the
    //    original path-case-insensitive match (.../login vs .../LOGIN);
    //  - canonicalized host (WHATWG URL + trailing-dot strip) -> closes
    //    host-case / trailing-dot / IDN-punycode evasions of a listed host.
    // The original-cased target URL is what gets reported in the hits.
    // Only the lines that are really URLs are treated as entries; loadOpenphishFeed
    // has already refused a body that is not shaped like a feed at all.
    const rawLines = (feed.entries || parseFeedEntries(feed.text)).urls;
    // An empty feed cannot clear anything; calling that 'clean' would fail open.
    if (rawLines.length === 0) {
      return { name: 'openphish', status: 'unavailable', hits: [], detail: `empty-feed (source:${feed.source})` };
    }
    const feedList = rawLines.map((l) => l.toLowerCase());
    const feedSet = new Set(feedList);
    const canonList = rawLines.map(canonUrl);
    const canonSet = new Set(canonList);
    const hits = urls.filter((u) => matchesFeed(feedSet, feedList, u, canonSet, canonList));
    return { name: 'openphish', status: hits.length ? 'hit' : 'clean', hits, detail: `source:${feed.source}` };
  },
};

// ---- Keyed feeds — stubbed, wired for production -----------------------------
function keyedStub(name, envVar) {
  return {
    name,
    requiresKey: true,
    async check() {
      return {
        name,
        status: 'disabled',
        hits: [],
        detail: `requires API key (${envVar}) — enabled in production`,
      };
    },
  };
}

const googleSafeBrowsing = keyedStub('google-safe-browsing', 'ADSAFE_GSB_API_KEY');
const phishtank = keyedStub('phishtank', 'ADSAFE_PHISHTANK_API_KEY');

const ALL_PROVIDERS = [urlhaus, openphish, googleSafeBrowsing, phishtank];

// Run every provider over the given URLs. Returns an array of result objects.
async function checkReputation(urls, deps = {}) {
  const providers = deps.providers || ALL_PROVIDERS;
  const results = [];
  for (const provider of providers) {
    try {
      results.push(await provider.check(urls, deps));
    } catch (err) {
      results.push({ name: provider.name, status: 'unavailable', hits: [], detail: err.message });
    }
  }
  return results;
}

module.exports = {
  checkReputation,
  urlhaus,
  openphish,
  googleSafeBrowsing,
  phishtank,
  ALL_PROVIDERS,
  matchesFeed,
  canonUrl,
  parseFeedEntries,
  defaultCacheDir,
};
