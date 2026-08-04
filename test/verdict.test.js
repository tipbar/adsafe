'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { evaluate, exitCode, worst } = require('../lib/verdict');

function baseReport(overrides) {
  return Object.assign({
    finalUrl: 'https://good.example/',
    redirects: { hops: [{ url: 'https://good.example/', insecure: false }], redirectCount: 0, crossDomain: false },
    tls: { valid: true, daysToExpiry: 90 },
    reputation: [{ name: 'urlhaus', status: 'clean', hits: [] }, { name: 'openphish', status: 'clean', hits: [] }],
    domain: { status: 'ok', domain: 'good.example', ageDays: 500 },
  }, overrides);
}

test('worst picks the higher severity', () => {
  assert.equal(worst('PASS', 'WARN'), 'WARN');
  assert.equal(worst('FAIL', 'WARN'), 'FAIL');
});

test('clean report -> PASS with no reasons', () => {
  const { verdict, reasons } = evaluate(baseReport());
  assert.equal(verdict, 'PASS');
  assert.equal(reasons.length, 0);
});

test('reputation hit -> FAIL', () => {
  const { verdict, reasons } = evaluate(baseReport({
    reputation: [{ name: 'urlhaus', status: 'hit', hits: ['https://good.example/'] }],
  }));
  assert.equal(verdict, 'FAIL');
  assert.ok(reasons.some((r) => r.code.startsWith('reputation-hit')));
});

test('non-https final -> FAIL', () => {
  const { verdict } = evaluate(baseReport({ finalUrl: 'http://good.example/', tls: null }));
  assert.equal(verdict, 'FAIL');
});

test('invalid TLS -> FAIL', () => {
  const { verdict } = evaluate(baseReport({ tls: { valid: false, authorizationError: 'CERT_HAS_EXPIRED' } }));
  assert.equal(verdict, 'FAIL');
});

test('new domain (<30d) -> WARN', () => {
  const { verdict, reasons } = evaluate(baseReport({ domain: { status: 'ok', domain: 'x', ageDays: 12 } }));
  assert.equal(verdict, 'WARN');
  assert.ok(reasons.some((r) => r.code === 'domain-new'));
});

test('very new domain (<7d) -> WARN with strong signal', () => {
  const { reasons } = evaluate(baseReport({ domain: { status: 'ok', domain: 'x', ageDays: 2 } }));
  assert.ok(reasons.some((r) => r.code === 'domain-very-new'));
});

test('long + cross-domain chain -> WARN', () => {
  const { verdict, reasons } = evaluate(baseReport({
    redirects: { hops: [{ url: 'https://good.example/', insecure: false }], redirectCount: 5, crossDomain: true },
  }));
  assert.equal(verdict, 'WARN');
  assert.ok(reasons.some((r) => r.code === 'long-redirect-chain'));
  assert.ok(reasons.some((r) => r.code === 'cross-domain-redirect'));
});

test('possible JS redirect on the final page -> WARN, not a silent pass', () => {
  const { verdict, reasons } = evaluate(baseReport({
    redirects: { hops: [{ url: 'https://good.example/', insecure: false }], redirectCount: 0, crossDomain: false, jsRedirect: true },
  }));
  assert.equal(verdict, 'WARN');
  assert.ok(reasons.some((r) => r.code === 'possible-js-redirect'));
});

test('invalid TLS on an intermediate hop -> FAIL', () => {
  // The redirect target of a hop whose certificate failed verification came off
  // an unverified connection, so it can never contribute to a PASS.
  const { verdict, reasons } = evaluate(baseReport({
    redirects: {
      hops: [
        { url: 'https://mitm.example/', insecure: false, tlsValid: false, tlsError: 'CERT_HAS_EXPIRED' },
        { url: 'https://good.example/', insecure: false, tlsValid: true },
      ],
      redirectCount: 1,
      crossDomain: false,
    },
  }));
  assert.equal(verdict, 'FAIL');
  const hop = reasons.find((r) => r.code === 'tls-invalid-hop');
  assert.ok(hop);
  assert.match(hop.message, /mitm\.example/);
  // The final URL is covered by the tls-invalid rule; don't double-report it.
  assert.equal(reasons.filter((r) => r.code === 'tls-invalid-hop').length, 1);
});

test('conflicting meta-refresh destinations -> WARN', () => {
  const { verdict, reasons } = evaluate(baseReport({
    redirects: { hops: [{ url: 'https://good.example/', insecure: false }], redirectCount: 0, crossDomain: false, metaRefreshConflict: true },
  }));
  assert.equal(verdict, 'WARN');
  assert.ok(reasons.some((r) => r.code === 'conflicting-meta-refresh'));
});

test('feed unavailable -> WARN, never silently PASS', () => {
  const { verdict, reasons } = evaluate(baseReport({
    reputation: [{ name: 'urlhaus', status: 'unavailable', hits: [], detail: 'timeout' }],
  }));
  assert.equal(verdict, 'WARN');
  assert.ok(reasons.some((r) => r.code.startsWith('feed-unavailable')));
});

test('reputation hit still FAILs even when a feed is unavailable', () => {
  const { verdict } = evaluate(baseReport({
    reputation: [
      { name: 'urlhaus', status: 'unavailable', hits: [] },
      { name: 'openphish', status: 'hit', hits: ['https://good.example/'] },
    ],
  }));
  assert.equal(verdict, 'FAIL');
});

test('scanError -> ERROR verdict', () => {
  const { verdict, reasons } = evaluate({ scanError: { code: 'unsafe-input', message: 'private-address' } });
  assert.equal(verdict, 'ERROR');
  assert.equal(reasons[0].level, 'ERROR');
});

test('exitCode maps verdicts', () => {
  assert.equal(exitCode('PASS'), 0);
  assert.equal(exitCode('WARN'), 1);
  assert.equal(exitCode('FAIL'), 2);
  assert.equal(exitCode('ERROR'), 3);
});

test("domain age 'unknown' WARNs instead of contributing nothing", () => {
  // RDAP 404 (a TLD the bootstrap cannot resolve) or a record with no
  // registration event means the freshness check did not run — attacker-
  // selectable by choosing where to register. Silence made a minutes-old
  // destination indistinguishable from a decade-old one.
  const { verdict, reasons } = evaluate(baseReport({ domain: { status: 'unknown', domain: 'x.example', detail: 'rdap-404' } }));
  assert.equal(verdict, 'WARN');
  const reason = reasons.find((r) => r.code === 'domain-age-unknown');
  assert.ok(reason);
  assert.match(reason.message, /rdap-404/);
});

test('an uppercase HTTPS scheme on the final URL is not a false final-not-https FAIL', () => {
  // URL schemes are case-insensitive; a string compare rejects a perfectly good
  // destination, and the mirrored mistake would let a plaintext one through.
  const { verdict } = evaluate(baseReport({ finalUrl: 'HTTPS://good.example/' }));
  assert.equal(verdict, 'PASS');
  const upperHttp = evaluate(baseReport({ finalUrl: 'HTTP://good.example/', tls: null }));
  assert.equal(upperHttp.verdict, 'FAIL');
  assert.ok(upperHttp.reasons.some((r) => r.code === 'final-not-https'));
});

test('a body we could not read in full is a WARN, never a silent clean read', () => {
  const { verdict, reasons } = evaluate(baseReport({
    redirects: { hops: [{ url: 'https://good.example/', insecure: false }], redirectCount: 0, truncatedBody: true },
  }));
  assert.equal(verdict, 'WARN');
  assert.ok(reasons.some((r) => r.code === 'body-truncated'));
});

test('a hidden refresh candidate is a WARN naming the URL, the offset and the markup', () => {
  // The message is the control. Someone triaging a self-serve queue downgrades
  // a WARN they cannot act on in seconds, so url + offset + snippet are part of
  // the contract, not decoration.
  const { verdict, reasons } = evaluate(baseReport({
    redirects: {
      hops: [{ url: 'https://good.example/', insecure: false }],
      redirectCount: 0,
      hiddenRefreshCandidates: [{
        url: 'https://evil.example/pwn',
        offset: 42,
        snippet: '<meta http-equiv="refresh" content="0;url=https://evil.example/pwn">',
        hop: 0,
      }],
    },
  }));
  assert.equal(verdict, 'WARN');
  const reason = reasons.find((r) => r.code === 'hidden-refresh-candidates');
  assert.ok(reason, 'expected a hidden-refresh-candidates WARN');
  assert.ok(reason.message.includes('https://evil.example/pwn'));
  assert.ok(reason.message.includes('42'));
  assert.ok(reason.message.includes('<meta http-equiv="refresh"'));
  assert.ok(reason.message.includes('hop 0'));
});

test('a candidate set that hit its cap is a WARN naming the page', () => {
  const { verdict, reasons } = evaluate(baseReport({
    redirects: {
      hops: [{ url: 'https://busy.example/', insecure: false }],
      redirectCount: 0,
      candidatesOverCap: ['https://busy.example/'],
    },
  }));
  assert.equal(verdict, 'WARN');
  const reason = reasons.find((r) => r.code === 'refresh-candidates-over-cap');
  assert.ok(reason && reason.message.includes('https://busy.example/'));
});

test('no discrepancy adds no reasons', () => {
  const { verdict, reasons } = evaluate(baseReport({
    redirects: {
      hops: [{ url: 'https://good.example/', insecure: false }],
      redirectCount: 0,
      hiddenRefreshCandidates: [],
      candidatesOverCap: [],
    },
  }));
  assert.equal(verdict, 'PASS');
  assert.equal(reasons.length, 0);
});

test('a page the crawl left via <meta refresh> is judged as a landing page too', () => {
  // Whether a <meta refresh> is live is a tree-construction question, so it is
  // the one hop a browser may decline to leave — per the "in frameset" insertion
  // mode, for instance, a <meta> start tag is a parse error and is ignored. The
  // union extractor cannot see that direction (a destination the model honors is
  // in the union as well, so there is no discrepancy left to report), which is
  // why the terminal-page checks run on the page we left rather than only on the
  // page we ended on. Same registrable domain, so nothing else in the verdict
  // fires and this really is the difference between PASS and WARN.
  const steered = {
    redirects: {
      hops: [
        {
          url: 'https://scam.example/land',
          insecure: false,
          tlsValid: true,
          tlsDaysToExpiry: 60,
          redirectType: 'meta-refresh',
          jsRedirect: true,
        },
        { url: 'https://decoy.scam.example/clean', insecure: false, tlsValid: true, tlsDaysToExpiry: 60, redirectType: null, jsRedirect: false },
      ],
      redirectCount: 1,
      crossDomain: false,
      jsRedirect: false, // the FINAL page is spotless; that was the whole point
      hiddenRefreshCandidates: [],
      candidatesOverCap: [],
    },
    finalUrl: 'https://decoy.scam.example/clean',
    domain: { status: 'ok', domain: 'scam.example', ageDays: 4000 },
  };
  const { verdict, reasons } = evaluate(baseReport(steered));
  assert.equal(verdict, 'WARN');
  const js = reasons.find((r) => r.code === 'possible-js-redirect');
  assert.ok(js, 'the page a browser may still be sitting on carries a JS redirect');
  assert.match(js.message, /scam\.example\/land/, 'the WARN has to name the hop, not the final URL');

  // An expired certificate on that same hop is a FAIL, for the same reason the
  // final page's expired certificate is: it may BE the page.
  const expired = JSON.parse(JSON.stringify(steered));
  expired.redirects.hops[0].jsRedirect = false;
  expired.redirects.hops[0].tlsDaysToExpiry = -3;
  const bad = evaluate(baseReport(expired));
  assert.equal(bad.verdict, 'FAIL');
  assert.ok(bad.reasons.some((r) => r.code === 'tls-expired' && /scam\.example\/land/.test(r.message)));
});

test('an ordinary HTTP redirect hop is not judged as a landing page', () => {
  // A browser cannot disagree about a 3xx Location — it is read off the response
  // and no tree state changes whether it fires — so the visitor is never left on
  // that hop and these checks must not fire there. Ordinary click chains are the
  // overwhelming majority of what this tool scans; a WARN here would be pure
  // false positive.
  const { verdict, reasons } = evaluate(baseReport({
    redirects: {
      hops: [
        { url: 'https://track.example/c', insecure: false, tlsValid: true, tlsDaysToExpiry: -3, redirectType: 'http-302', jsRedirect: true },
        { url: 'https://good.example/', insecure: false, tlsValid: true, tlsDaysToExpiry: 90, redirectType: null, jsRedirect: false },
      ],
      redirectCount: 1,
      crossDomain: false,
      hiddenRefreshCandidates: [],
      candidatesOverCap: [],
    },
  }));
  assert.equal(verdict, 'PASS');
  assert.equal(reasons.length, 0);
});
