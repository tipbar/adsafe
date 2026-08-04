'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { checkReputation, urlhaus, openphish, googleSafeBrowsing, phishtank, matchesFeed, canonUrl } = require('../lib/feeds');

function tmpCacheDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'adsafe-test-'));
}

test('urlhaus reports a hit when query_status is ok', async () => {
  const fetch = async () => ({ statusCode: 200, body: JSON.stringify({ query_status: 'ok' }), headers: {} });
  const r = await urlhaus.check(['https://bad.example/'], { fetch });
  assert.equal(r.status, 'hit');
  assert.deepEqual(r.hits, ['https://bad.example/']);
});

test('urlhaus reports clean when no_results', async () => {
  const fetch = async () => ({ statusCode: 200, body: JSON.stringify({ query_status: 'no_results' }), headers: {} });
  const r = await urlhaus.check(['https://good.example/'], { fetch });
  assert.equal(r.status, 'clean');
});

test('urlhaus degrades to unavailable on network error', async () => {
  const fetch = async () => ({ error: 'timeout' });
  const r = await urlhaus.check(['https://x.example/'], { fetch });
  assert.equal(r.status, 'unavailable');
});

test('urlhaus keeps a confirmed hit when a later URL cannot be screened', async () => {
  // Discarding the confirmed hit would turn a real FAIL into a PASS.
  let n = 0;
  const fetch = async () => {
    n += 1;
    if (n === 1) return { statusCode: 200, headers: {}, body: JSON.stringify({ query_status: 'ok' }) };
    return { error: 'timeout' };
  };
  const r = await urlhaus.check(['https://bad.example/', 'https://x.example/'], { fetch });
  assert.equal(r.status, 'hit');
  assert.deepEqual(r.hits, ['https://bad.example/']);
  assert.match(r.detail, /unscreened/);
});

test('urlhaus screens every URL rather than stopping at the first error', async () => {
  const seen = [];
  const fetch = async (url, opts) => {
    const target = new URLSearchParams(opts.body).get('url');
    seen.push(target);
    if (target === 'https://x.example/') return { error: 'timeout' };
    return { statusCode: 200, headers: {}, body: JSON.stringify({ query_status: target === 'https://bad.example/' ? 'ok' : 'no_results' }) };
  };
  const r = await urlhaus.check(['https://x.example/', 'https://bad.example/'], { fetch });
  assert.deepEqual(seen, ['https://x.example/', 'https://bad.example/']);
  assert.equal(r.status, 'hit');
});

test('urlhaus reports unavailable (not clean) when a URL is unscreened and nothing hit', async () => {
  let n = 0;
  const fetch = async () => {
    n += 1;
    if (n === 1) return { statusCode: 200, headers: {}, body: JSON.stringify({ query_status: 'no_results' }) };
    return { error: 'timeout' };
  };
  const r = await urlhaus.check(['https://a.example/', 'https://b.example/'], { fetch });
  assert.equal(r.status, 'unavailable');
});

test('openphish matches a listed URL and caches the feed', async () => {
  const cacheDir = tmpCacheDir();
  let fetchCount = 0;
  const fetch = async () => {
    fetchCount += 1;
    return { statusCode: 200, body: 'https://phish.example/login\nhttps://other.example/x', headers: {} };
  };
  const now = () => Date.now();
  const r1 = await openphish.check(['https://phish.example/login'], { fetch, now, cacheDir });
  assert.equal(r1.status, 'hit');
  // Second call within TTL should read from cache, not re-fetch.
  const r2 = await openphish.check(['https://safe.example/'], { fetch, now, cacheDir });
  assert.equal(r2.status, 'clean');
  assert.equal(fetchCount, 1, 'feed should be fetched once and cached');
  assert.ok(fs.existsSync(path.join(cacheDir, 'openphish.txt')));
});

test('openphish degrades to unavailable when feed unreachable and no cache', async () => {
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ error: 'network-error' });
  const r = await openphish.check(['https://x.example/'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'unavailable');
});

test('openphish matches case-insensitively on the path (listed lowercase vs upper-cased target)', async () => {
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ statusCode: 200, body: 'https://phish.example/login', headers: {} });
  const r = await openphish.check(['https://phish.example/LOGIN'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'hit');
  // The reported hit keeps the original-cased target URL.
  assert.deepEqual(r.hits, ['https://phish.example/LOGIN']);
});

test('openphish reports unavailable (not clean) on an empty feed', async () => {
  // A torn/short read is indistinguishable from a feed with no entries; scoring
  // every URL 'clean' against it would fail open.
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ statusCode: 200, headers: {}, body: '' });
  const r = await openphish.check(['https://phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'unavailable');
});

test('openphish refetches instead of trusting a truncated (empty) cache file', async () => {
  const cacheDir = tmpCacheDir();
  fs.writeFileSync(path.join(cacheDir, 'openphish.txt'), '');
  const fetch = async () => ({ statusCode: 200, headers: {}, body: 'https://phish.example/login' });
  const r = await openphish.check(['https://phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'hit');
});

test('openphish writes the cache atomically and leaves no partial file behind', async () => {
  const cacheDir = tmpCacheDir();
  const cacheFile = path.join(cacheDir, 'openphish.txt');
  const feed = 'https://phish.example/login\nhttps://other.example/x';
  const fetch = async () => ({ statusCode: 200, headers: {}, body: feed });

  // The end state alone proves nothing — a plain writeFileSync onto the cache
  // file reaches the same end state while a concurrent reader can catch it half
  // written and score everything past the truncation point 'clean'. So watch the
  // syscalls: the body must land somewhere else and arrive by rename(2), and at
  // the moment of the rename the cache file must not exist yet.
  const realWrite = fs.writeFileSync;
  const realRename = fs.renameSync;
  const writes = [];
  const renames = [];
  fs.writeFileSync = (file, ...rest) => { writes.push(String(file)); return realWrite(file, ...rest); };
  fs.renameSync = (from, to) => {
    renames.push({ from: String(from), to: String(to), destExistedBefore: fs.existsSync(to) });
    return realRename(from, to);
  };
  try {
    await openphish.check(['https://safe.example/'], { fetch, now: () => Date.now(), cacheDir });
  } finally {
    fs.writeFileSync = realWrite;
    fs.renameSync = realRename;
  }

  assert.deepEqual(writes.filter((f) => f === cacheFile), [], 'the feed body was written straight onto the cache file');
  assert.equal(renames.length, 1);
  assert.equal(renames[0].to, cacheFile);
  assert.ok(writes.includes(renames[0].from), 'the renamed file is the one the body was written to');
  assert.equal(renames[0].destExistedBefore, false);
  assert.deepEqual(fs.readdirSync(cacheDir), ['openphish.txt']);
  assert.equal(fs.readFileSync(cacheFile, 'utf8'), feed);
});

test('matchesFeed catches prefix path swaps', () => {
  const list = ['https://phish.example/a'];
  const set = new Set(list);
  assert.equal(matchesFeed(set, list, 'https://phish.example/a/b'), true);
  assert.equal(matchesFeed(set, list, 'https://clean.example/'), false);
});

test('canonUrl lowercases/punycodes the host, strips a trailing dot, keeps path case', () => {
  assert.equal(canonUrl('https://EVIL.com/Landing'), 'https://evil.com/Landing');
  assert.equal(canonUrl('https://evil.com./landing'), 'https://evil.com/landing');
  // Cyrillic "а" (U+0430) apple.com -> IDNA punycode.
  assert.equal(canonUrl('https://аpple.com/'), 'https://xn--pple-43d.com/');
  // Unparseable input compared verbatim (fail-closed, never dropped).
  assert.equal(canonUrl('not a url'), 'not a url');
});

test('openphish flags host-case / trailing-dot / IDN variants of a listed host', async () => {
  const listed = 'https://evil.com/landing\nhttps://xn--pple-43d.com/';
  const run = async (target) => {
    const cacheDir = tmpCacheDir();
    const fetch = async () => ({ statusCode: 200, headers: {}, body: listed });
    return openphish.check([target], { fetch, now: () => Date.now(), cacheDir });
  };
  assert.equal((await run('https://EVIL.com/landing')).status, 'hit');
  assert.equal((await run('https://evil.com./landing')).status, 'hit');
  // Raw Cyrillic form of a punycode-listed host must resolve to the same entry.
  assert.equal((await run('https://аpple.com/')).status, 'hit');
  // A genuinely unrelated host still scans clean (no over-blocking).
  assert.equal((await run('https://good.example/ok')).status, 'clean');
});

test('matchesFeed keeps the raw lowercased floor and exact/prefix semantics', () => {
  const list = ['https://phish.example/a'];
  const set = new Set(list);
  // Floor still works with no precomputed canonical args, and is path-case-insensitive.
  assert.equal(matchesFeed(set, list, 'https://phish.example/A/b'), true);
  assert.equal(matchesFeed(set, list, 'https://clean.example/'), false);
});

test('keyed feeds are disabled stubs, not silent passes', async () => {
  const g = await googleSafeBrowsing.check(['https://x/'], {});
  const p = await phishtank.check(['https://x/'], {});
  assert.equal(g.status, 'disabled');
  assert.equal(p.status, 'disabled');
  assert.match(g.detail, /requires API key/);
});

test('checkReputation runs all providers and isolates a throwing one', async () => {
  const throwing = { name: 'boom', check: async () => { throw new Error('kaboom'); } };
  const good = { name: 'good', check: async () => ({ name: 'good', status: 'clean', hits: [] }) };
  const results = await checkReputation(['https://x/'], { providers: [throwing, good] });
  const boom = results.find((r) => r.name === 'boom');
  assert.equal(boom.status, 'unavailable');
  assert.equal(results.find((r) => r.name === 'good').status, 'clean');
});

// ---- Unverified TLS on a feed connection ------------------------------------
// defaultFetch retries a certificate failure with verification disabled so the
// report can describe the ADVERTISER's bad certificate. A feed body is not a
// diagnostic — it is the evidence that decides FAIL vs PASS — so an
// unauthenticated peer must degrade the feed to 'unavailable' (WARN), never
// supply the answer.

test('urlhaus refuses a response read off an unverified TLS connection', async () => {
  for (const marker of [{ tls: { valid: false } }, { tlsUnverified: true }]) {
    const fetch = async () => Object.assign(
      { statusCode: 200, headers: {}, body: JSON.stringify({ query_status: 'no_results' }) },
      marker
    );
    const r = await urlhaus.check(['https://listed.example/'], { fetch });
    assert.equal(r.status, 'unavailable');
    assert.match(r.detail, /tls-unverified/);
  }
});

test('urlhaus asks the fetcher not to fall back to an unverified retry', async () => {
  let opts = null;
  const fetch = async (url, o) => {
    opts = o;
    return { statusCode: 200, headers: {}, body: JSON.stringify({ query_status: 'no_results' }) };
  };
  await urlhaus.check(['https://x.example/'], { fetch });
  assert.equal(opts.noInsecureRetry, true);
});

test('urlhaus keeps a confirmed hit when a later URL arrives over an unverified connection', async () => {
  let n = 0;
  const fetch = async () => {
    n += 1;
    if (n === 1) return { statusCode: 200, headers: {}, body: JSON.stringify({ query_status: 'ok' }) };
    return { statusCode: 200, headers: {}, tls: { valid: false }, body: JSON.stringify({ query_status: 'no_results' }) };
  };
  const r = await urlhaus.check(['https://bad.example/', 'https://x.example/'], { fetch });
  assert.equal(r.status, 'hit');
  assert.deepEqual(r.hits, ['https://bad.example/']);
});

test('openphish refuses a feed read off an unverified TLS connection, and does not cache it', async () => {
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ statusCode: 200, headers: {}, tls: { valid: false }, body: 'https://phish.example/login' });
  const r = await openphish.check(['https://phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'unavailable');
  assert.match(r.detail, /tls-unverified/);
  assert.deepEqual(fs.readdirSync(cacheDir), [], 'an unauthenticated feed must never reach the cache');
});

test('openphish asks the fetcher not to fall back to an unverified retry', async () => {
  let opts = null;
  const fetch = async (url, o) => {
    opts = o;
    return { statusCode: 200, headers: {}, body: 'https://phish.example/login' };
  };
  await openphish.check(['https://x.example/'], { fetch, now: () => Date.now(), cacheDir: tmpCacheDir() });
  assert.equal(opts.noInsecureRetry, true);
});

// ---- Feed responses that are not feeds --------------------------------------

test('openphish treats a non-2xx response as unavailable, not as an empty blocklist', async () => {
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ statusCode: 403, headers: {}, body: 'rate limited' });
  const r = await openphish.check(['https://phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'unavailable');
  assert.match(r.detail, /403/);
  assert.deepEqual(fs.readdirSync(cacheDir), []);
});

test('openphish rejects a 200 body that is not a feed (WAF page), and does not cache it', async () => {
  // A block page splits into non-empty lines, so the empty-feed guard does not
  // fire; matching every URL against it returns 'clean' and the poisoned body
  // used to be replayed from cache for an hour.
  const cacheDir = tmpCacheDir();
  const block = '<html>\n<head><title>Access denied</title></head>\n<body>\n<h1>403</h1>\n<p>Blocked.</p>\n</body>\n</html>';
  const fetch = async () => ({ statusCode: 200, headers: {}, body: block });
  const r = await openphish.check(['https://phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'unavailable');
  assert.match(r.detail, /not-a-feed/);
  assert.deepEqual(fs.readdirSync(cacheDir), []);
});

test('openphish ignores a cache file that is not a feed and refetches', async () => {
  const cacheDir = tmpCacheDir();
  fs.writeFileSync(path.join(cacheDir, 'openphish.txt'), '<html><body>Access denied</body></html>');
  const fetch = async () => ({ statusCode: 200, headers: {}, body: 'https://phish.example/login' });
  const r = await openphish.check(['https://phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'hit');
});

test('openphish tolerates a comment banner above real entries', async () => {
  const cacheDir = tmpCacheDir();
  const feed = '# OpenPhish feed\nhttps://phish.example/login\nhttps://other.example/x\nhttps://third.example/y';
  const fetch = async () => ({ statusCode: 200, headers: {}, body: feed });
  const r = await openphish.check(['https://phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'hit');
});

test('urlhaus routes an unrecognized query_status to unscreened rather than clean', async () => {
  // URLhaus answers its own error conditions with HTTP 200 and a JSON body.
  // "not the hit sentinel" is not the same as "screened and found nothing".
  for (const status of ['invalid_url', 'http_post_expected', 'unauthorized']) {
    const fetch = async () => ({ statusCode: 200, headers: {}, body: JSON.stringify({ query_status: status }) });
    const r = await urlhaus.check(['https://x.example/'], { fetch });
    assert.equal(r.status, 'unavailable', status);
    assert.match(r.detail, new RegExp(status), status);
  }
  // A body with no query_status at all is equally unscreened.
  const r = await urlhaus.check(['https://x.example/'], { fetch: async () => ({ statusCode: 200, headers: {}, body: '{}' }) });
  assert.equal(r.status, 'unavailable');
});

test('urlhaus treats a non-2xx response as unscreened', async () => {
  const fetch = async () => ({ statusCode: 502, headers: {}, body: JSON.stringify({ query_status: 'no_results' }) });
  const r = await urlhaus.check(['https://x.example/'], { fetch });
  assert.equal(r.status, 'unavailable');
  assert.match(r.detail, /502/);
});

// ---- Feed matching: URL forms a browser treats as identical ------------------

test('canonUrl drops userinfo and the fragment and normalizes unreserved escapes', () => {
  assert.equal(canonUrl('https://x@phish.example/login'), 'https://phish.example/login');
  assert.equal(canonUrl('https://u:p@phish.example/login#frag'), 'https://phish.example/login');
  assert.equal(canonUrl('https://phish.example/lo%67in'), 'https://phish.example/login');
  assert.equal(canonUrl('https://phish.example/log%69n'), 'https://phish.example/login');
  // A reserved byte stays escaped (%2F is a literal slash in a segment, not a
  // separator) but is case-normalized so the two spellings compare equal.
  assert.equal(canonUrl('https://phish.example/a%2fb'), 'https://phish.example/a%2Fb');
  // Path case is still significant; the lowercased floor covers that dimension.
  assert.equal(canonUrl('https://EVIL.com/Landing'), 'https://evil.com/Landing');
  assert.equal(canonUrl('https://evil.com./landing'), 'https://evil.com/landing');
  assert.equal(canonUrl('not a url'), 'not a url');
});

test('openphish flags a listed URL prefixed with URL credentials', async () => {
  // Browsers strip `x@` and land on exactly the listed page, so the two forms
  // must screen identically. One character used to turn a FAIL into a PASS.
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ statusCode: 200, headers: {}, body: 'https://phish.example/login' });
  const r = await openphish.check(['https://x@phish.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'hit');
  assert.deepEqual(r.hits, ['https://x@phish.example/login']);
});

test('openphish flags a listed URL whose path bytes are percent-encoded', async () => {
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ statusCode: 200, headers: {}, body: 'https://phish.example/secure/login' });
  for (const target of [
    'https://phish.example/secure/lo%67in',
    'https://phish.example/%73ecure/login',
    'https://phish.example/secure/login#anchor',
  ]) {
    const r = await openphish.check([target], { fetch, now: () => Date.now(), cacheDir: tmpCacheDir() });
    assert.equal(r.status, 'hit', target);
  }
  // And the reverse: an entry listed in escaped form still matches a plain target.
  const escapedFeed = async () => ({ statusCode: 200, headers: {}, body: 'https://phish.example/lo%67in' });
  const r = await openphish.check(['https://phish.example/login'], { fetch: escapedFeed, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'hit');
});

test('canonical matching does not start flagging unrelated hosts', async () => {
  const cacheDir = tmpCacheDir();
  const fetch = async () => ({ statusCode: 200, headers: {}, body: 'https://phish.example/login' });
  const r = await openphish.check(['https://good.example/login'], { fetch, now: () => Date.now(), cacheDir });
  assert.equal(r.status, 'clean');
});
