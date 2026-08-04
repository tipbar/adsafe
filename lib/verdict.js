'use strict';

// Verdict policy. This is the ONLY module that decides severity — the analyzers
// produce facts, this turns them into reasons and a PASS/WARN/FAIL/ERROR
// verdict. Keeping policy here makes it auditable in one place and unit-testable
// without any network.

const LEVELS = { PASS: 0, WARN: 1, FAIL: 2, ERROR: 3 };
const EXIT_CODES = { PASS: 0, WARN: 1, FAIL: 2, ERROR: 3 };

const NEW_DOMAIN_WARN_DAYS = 30;
const NEW_DOMAIN_FAIL_DAYS = 7; // spec: FAIL-leaning WARN
const MAX_CLEAN_CHAIN = 3;
// How many hidden candidates the WARN spells out in full before summarizing the
// rest. The per-hop cap is 32, so a page can produce a message long enough to
// scroll past; the first few are what a reviewer acts on, and the count carries
// the rest.
const MAX_LISTED_CANDIDATES = 8;

function worst(a, b) {
  return LEVELS[a] >= LEVELS[b] ? a : b;
}

// An unparseable final URL is not https by any reading, so it fails closed here.
function isHttps(rawUrl) {
  if (!rawUrl) return false;
  try {
    return new URL(rawUrl).protocol === 'https:';
  } catch (_) {
    return false;
  }
}

function evaluate(report) {
  const reasons = [];
  const add = (level, code, message) => reasons.push({ level, code, message });

  // A scan that could not complete is an ERROR, not a verdict about safety.
  if (report.scanError) {
    add('ERROR', report.scanError.code, report.scanError.message);
    return { verdict: 'ERROR', reasons };
  }

  // --- Redirects ---
  const r = report.redirects || {};
  if (r.redirectCount > MAX_CLEAN_CHAIN) {
    add('WARN', 'long-redirect-chain', `Redirect chain has ${r.redirectCount} hops (>${MAX_CLEAN_CHAIN}).`);
  }
  if (r.crossDomain) {
    add('WARN', 'cross-domain-redirect', 'Redirect chain crosses domains (possible bait-and-switch).');
  }
  // Client-side JS redirect on the terminal page: possible cloaking (clean body
  // to the scanner, window.location=… to users). Surfaced as WARN, not a silent
  // pass; see the POLICY NOTE in redirects.js on why this is not a hard FAIL.
  if (r.jsRedirect) {
    add('WARN', 'possible-js-redirect', 'Final page contains a client-side JavaScript redirect (e.g. window.location = …) — possible cloaking. Not executed; flagged for review.');
  }
  if (r.metaRefreshConflict) {
    add('WARN', 'conflicting-meta-refresh', 'Page declares more than one <meta refresh> destination — a browser may land somewhere other than the page screened here.');
  }
  // The parse-model discrepancy. A candidate here is a destination the raw bytes
  // could send a visitor to that the browser model read as inert — which is
  // either a page hiding a redirect or a page whose markup our model gets wrong,
  // and from the outside those are the same thing: the page we screened may not
  // be the page a visitor opens.
  //
  // This WARN blocks the gate, and it names the URL, the offset and the markup
  // on purpose. Treat downgrading it to a note as a breaking change; the way a
  // control like this actually dies is alarm fatigue at self-serve scale, and
  // the defence against that is a message someone can triage in seconds.
  const hidden = r.hiddenRefreshCandidates || [];
  if (hidden.length) {
    const shown = hidden.slice(0, MAX_LISTED_CANDIDATES)
      .map((c) => `${c.url} at offset ${c.offset} (hop ${c.hop}): ${c.snippet}`)
      .join('; ');
    const more = hidden.length > MAX_LISTED_CANDIDATES ? `; …and ${hidden.length - MAX_LISTED_CANDIDATES} more` : '';
    add('WARN', 'hidden-refresh-candidates',
      `Page contains ${hidden.length} refresh destination(s) a browser could honor that the parse model treated as inert: ${shown}${more}`);
  }
  for (const url of r.candidatesOverCap || []) {
    add('WARN', 'refresh-candidates-over-cap',
      `Candidate extraction hit its cap on ${url}; the page declares more refresh/base candidates than can be screened.`);
  }
  // A body that hit the size cap was only partly screened, so "no redirect
  // found" means "none in the part we saw". Reporting clean here would be the
  // silent pass this scanner exists to prevent.
  // Also covers a body we could not decompress (an unknown Content-Encoding, a
  // corrupt stream, a decompression bomb): the fetcher hands those back empty and
  // flagged, because "we could not read the page" must never present as "we read
  // the page and it was clean".
  if (r.truncatedBody) {
    add('WARN', 'body-truncated', 'A page could not be read in full (size cap, or a body we could not decode), so it was screened only up to that point — a redirect or other signal in the rest of it would not have been seen.');
  }
  for (const hop of r.hops || []) {
    if (hop.insecure && hop.url !== report.finalUrl) {
      add('WARN', 'insecure-hop', `Redirect passes through a non-TLS URL: ${hop.url}`);
    }
    // The final hop's certificate is judged below; an INTERMEDIATE one matters
    // just as much, because its Location header — the next URL we follow — was
    // read off a connection that failed verification.
    if (hop.tlsValid === false && hop.url !== report.finalUrl) {
      add('FAIL', 'tls-invalid-hop', `Redirect hop ${hop.url} has an invalid TLS certificate${hop.tlsError ? `: ${hop.tlsError}` : '.'}`);
    }
    // Decoded as UTF-8 anyway (a browser also ignores a label it cannot resolve),
    // so the scan is complete — but if the page really is in some other encoding,
    // every text check on it read mojibake.
    if (hop.unsupportedCharset) {
      add('WARN', 'unsupported-charset', `${hop.url} declares an unrecognized character encoding (${hop.unsupportedCharset}); decoded as UTF-8, so text checks on it may be unreliable.`);
    }
    // --- The hop the crawl left via a <meta refresh> ---
    //
    // Every other way of leaving a hop is one a browser cannot disagree with: an
    // HTTP 3xx Location and a Refresh header are read off the response, and
    // nothing about the document's tree changes whether they fire. A <meta
    // refresh> is the exception. Whether that tag is live is a tree-construction
    // question — is it in a template, in foreign content, in raw text, in an
    // insertion mode that ignores it — and lib/redirects.js answers it with a
    // deliberately approximate walk. The union extractor is a ONE-SIDED control:
    // it catches every destination the walk called inert that a browser might
    // honour. It structurally cannot catch the other direction, because a
    // destination the walk honours is in the union too, so union minus model is
    // empty and there is no discrepancy left to report.
    //
    // A worked example the walk gets wrong today: per the "in frameset"
    // insertion mode a <meta> start tag falls to "Anything else: Parse error.
    // Ignore the token", so `<frameset><meta http-equiv=refresh …>` never
    // navigates a browser — while the walk, which has no insertion modes, leaves
    // the page. The visitor is looking at the frameset. We are looking at
    // wherever it pointed us.
    //
    // The answer is NOT to make the follow decision stricter. That makes the
    // boundary two-sided again — a refresh we decline to follow but a browser
    // honours is a page nobody screened — and the decision cannot be made
    // correctly without a tree builder anyway. The answer is to stop the final
    // hop being privileged, so that steering the crawl buys nothing: judge the
    // page we left by the same rules as the page we ended on.
    //
    // Check by check, that leaves:
    //   reputation      already screens every hop URL and every union candidate
    //   cross-domain    already compares every consecutive pair
    //   insecure-hop    already flags a non-TLS hop anywhere in the chain
    //   tls-invalid-hop already FAILs on a bad certificate at any hop
    //   domain age      provably cannot move the verdict, so it is not run per
    //                   hop: a chain that changes registrable domain already
    //                   raises cross-domain-redirect, and within ONE registrable
    //                   domain rdap.js reduces every host to the same
    //                   registrable name and returns the same age. Per-hop RDAP
    //                   would spend a network round trip to reach an identical
    //                   answer.
    //   tls expiry / tls unknown / js-redirect   final-hop only until now
    //   snapshot        not a verdict input at all. It is the swap-detection
    //                   baseline, and a steered scan fingerprinting the decoy
    //                   rather than the page a visitor sees is a real residual —
    //                   recorded rather than fixed, because closing it changes
    //                   the report shape and compareSnapshots, not the gate.
    //
    // The cost, stated plainly: an honest interstitial that ships a <meta
    // refresh> AND a JavaScript fallback to the same place now raises
    // possible-js-redirect where it did not before. That extends an
    // already-accepted false-positive class (see the POLICY NOTE in
    // redirects.js) rather than opening a new one, and it is confined to
    // meta-refresh hops — ordinary HTTP 302 click chains are untouched.
    if (hop.redirectType === 'meta-refresh') {
      if (hop.jsRedirect) {
        add('WARN', 'possible-js-redirect', `${hop.url} redirects via <meta refresh> and also contains a client-side JavaScript redirect — a browser that does not honor that tag stays on this page and follows the script instead. Not executed; flagged for review.`);
      }
      if (typeof hop.tlsDaysToExpiry === 'number' && hop.tlsDaysToExpiry < 0) {
        add('FAIL', 'tls-expired', `Redirect hop ${hop.url} has an expired TLS certificate, and a browser may remain on it.`);
      }
      if (isHttps(hop.url) && hop.tlsValid == null) {
        add('WARN', 'tls-unknown', `Could not verify the TLS certificate of ${hop.url}, and a browser may remain on it.`);
      }
    }
  }

  // --- TLS on the final URL ---
  // Read the scheme from the parsed URL, not a prefix test: URL schemes are
  // case-insensitive, so `HTTPS://…` is a perfectly good https destination that a
  // string compare rejects, and the mirrored mistake would let `HTTP://…` past.
  if (!isHttps(report.finalUrl)) {
    add('FAIL', 'final-not-https', 'Final landing URL is not served over HTTPS.');
  } else {
    const tls = report.tls || {};
    if (tls.valid === false) {
      add('FAIL', 'tls-invalid', `Final URL has an invalid TLS certificate${tls.authorizationError ? `: ${tls.authorizationError}` : '.'}`);
    } else if (tls.valid == null) {
      add('WARN', 'tls-unknown', 'Could not verify the TLS certificate of the final URL.');
    }
    if (typeof tls.daysToExpiry === 'number' && tls.daysToExpiry < 0) {
      add('FAIL', 'tls-expired', 'Final URL TLS certificate is expired.');
    }
  }

  // --- Reputation feeds ---
  for (const feed of report.reputation || []) {
    if (feed.status === 'hit') {
      add('FAIL', `reputation-hit:${feed.name}`, `${feed.name} flagged: ${feed.hits.join(', ')}`);
    } else if (feed.status === 'unavailable') {
      add('WARN', `feed-unavailable:${feed.name}`, `Reputation feed ${feed.name} unavailable${feed.detail ? ` (${feed.detail})` : ''} — could not screen against it.`);
    }
    // 'disabled' (keyed stub) and 'clean' add no reason.
  }

  // --- Domain age ---
  const d = report.domain || {};
  if (d.status === 'ok') {
    if (d.ageDays < NEW_DOMAIN_FAIL_DAYS) {
      add('WARN', 'domain-very-new', `Domain ${d.domain} is only ${d.ageDays} day(s) old (<${NEW_DOMAIN_FAIL_DAYS}) — strong fraud signal.`);
    } else if (d.ageDays < NEW_DOMAIN_WARN_DAYS) {
      add('WARN', 'domain-new', `Domain ${d.domain} is ${d.ageDays} day(s) old (<${NEW_DOMAIN_WARN_DAYS}).`);
    }
  } else if (d.status === 'unavailable') {
    add('WARN', 'domain-age-unavailable', `Could not determine age of ${d.domain} (${d.detail}).`);
  } else if (d.status === 'unknown') {
    // 'unknown' is RDAP answering without a registration date — a 404 for a TLD
    // the bootstrap cannot resolve, or a record with no registration event. That
    // is not "the domain is old enough", it is "the freshness check did not run",
    // and it is attacker-selectable by choosing where to register. Saying nothing
    // here made a minutes-old destination indistinguishable from a decade-old one.
    add('WARN', 'domain-age-unknown', `Could not establish a registration date for ${d.domain} (${d.detail}) — the domain-freshness check did not run.`);
  }

  let verdict = 'PASS';
  for (const reason of reasons) verdict = worst(verdict, reason.level);
  return { verdict, reasons };
}

function exitCode(verdict) {
  return EXIT_CODES[verdict] != null ? EXIT_CODES[verdict] : 3;
}

module.exports = { evaluate, exitCode, worst, LEVELS };
