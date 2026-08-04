'use strict';

const test = require('node:test');
const assert = require('node:assert');
const os = require('os');
const fs = require('fs');
const path = require('path');
const { scan } = require('../lib/scan');

function tmpCacheDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'adsafe-scan-'));
}

// A fetcher that serves pages, RDAP, URLhaus and the OpenPhish feed from a map.
// The default OpenPhish body lists an unrelated URL: an EMPTY feed is an outage
// (it cannot clear anything), not a clean bill of health.
function fakeNet({ pages = {}, rdapEvents = [{ eventAction: 'registration', eventDate: '2010-01-01T00:00:00Z' }], urlhausOk = false, openphishFeed = 'https://listed.example/phish' }) {
  return async (url, opts = {}) => {
    if (url.startsWith('https://urlhaus-api.abuse.ch')) {
      return { statusCode: 200, headers: {}, body: JSON.stringify({ query_status: urlhausOk ? 'ok' : 'no_results' }) };
    }
    if (url.startsWith('https://openphish.com')) {
      return { statusCode: 200, headers: {}, body: openphishFeed };
    }
    if (url.startsWith('https://rdap.org')) {
      return { statusCode: 200, headers: {}, body: JSON.stringify({ events: rdapEvents }) };
    }
    if (url in pages) {
      return Object.assign({ url, statusCode: 200, headers: {}, body: '', tls: { valid: true, issuer: 'Test CA', daysToExpiry: 100 } }, pages[url]);
    }
    return { url, error: 'network-error', errorDetail: 'no mock' };
  };
}

const publicLookup = async () => ['93.184.216.34'];

test('clean site scans to PASS with a snapshot', async () => {
  const fetch = fakeNet({ pages: { 'https://good.example/': { body: '<title>Good</title>' } } });
  const report = await scan('https://good.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.verdict, 'PASS');
  assert.equal(report.finalUrl, 'https://good.example/');
  assert.equal(report.snapshot.title, 'Good');
  assert.ok(report.snapshot.bodySha256);
});

test('a page declaring an unrecognized charset still scans, as a WARN', async () => {
  // The scan must not abort: an ERROR here would let anyone deny a competitor a
  // publish by getting one Content-Type header in front of the scanner. The body
  // is still read (decoded as UTF-8, which is what a browser falls back to), so
  // the redirect off this page is followed like any other.
  const fetch = fakeNet({
    pages: {
      'https://odd.example/': {
        body: '<meta http-equiv="refresh" content="0; url=https://odd.example/landing">',
        unsupportedCharset: 'utf-7',
      },
      'https://odd.example/landing': { body: '<title>Landing</title>' },
    },
  });
  const report = await scan('https://odd.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.scanError, undefined);
  assert.equal(report.verdict, 'WARN');
  assert.equal(report.finalUrl, 'https://odd.example/landing');
  assert.equal(report.snapshot.title, 'Landing');
  const reason = report.reasons.find((r) => r.code === 'unsupported-charset');
  assert.ok(reason && reason.message.includes('utf-7'), 'expected an unsupported-charset WARN naming the label');
});

test('URLhaus hit produces FAIL', async () => {
  const fetch = fakeNet({ pages: { 'https://bad.example/': { body: 'x' } }, urlhausOk: true });
  const report = await scan('https://bad.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.now() });
  assert.equal(report.verdict, 'FAIL');
  assert.ok(report.reasons.some((r) => r.code.startsWith('reputation-hit')));
});

test('OpenPhish match produces FAIL', async () => {
  const fetch = fakeNet({ pages: { 'https://phish.example/login': { body: 'x' } }, openphishFeed: 'https://phish.example/login' });
  const report = await scan('https://phish.example/login', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.now() });
  assert.equal(report.verdict, 'FAIL');
});

test('newly registered domain produces WARN', async () => {
  const now = Date.UTC(2026, 0, 10);
  const fetch = fakeNet({
    pages: { 'https://fresh.example/': { body: '<title>Fresh</title>' } },
    rdapEvents: [{ eventAction: 'registration', eventDate: new Date(now - 3 * 86400000).toISOString() }],
  });
  const report = await scan('https://fresh.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => now });
  assert.equal(report.verdict, 'WARN');
});

test('non-https final URL is FAIL', async () => {
  const fetch = fakeNet({ pages: { 'http://insecure.example/': { body: 'x', tls: null } } });
  const report = await scan('http://insecure.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.now() });
  assert.equal(report.verdict, 'FAIL');
  assert.ok(report.reasons.some((r) => r.code === 'final-not-https'));
});

test('SSRF: private input is refused as scan-error (ERROR)', async () => {
  const fetch = fakeNet({ pages: {} });
  const report = await scan('http://169.254.169.254/latest/', { fetch, lookup: async () => ['169.254.169.254'], cacheDir: tmpCacheDir() });
  assert.equal(report.verdict, 'ERROR');
  assert.equal(report.scanError.code, 'unsafe-input');
});

test('unreachable final page is a scan-error, not a PASS', async () => {
  const fetch = fakeNet({ pages: {} });
  const report = await scan('https://dead.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir() });
  assert.equal(report.verdict, 'ERROR');
});

test('cross-domain https redirect chain scans and flags WARN', async () => {
  const fetch = fakeNet({
    pages: {
      'https://a.example/': { statusCode: 302, headers: { location: 'https://b.example/final' } },
      'https://b.example/final': { body: '<title>Final</title>' },
    },
  });
  const report = await scan('https://a.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.finalUrl, 'https://b.example/final');
  assert.equal(report.verdict, 'WARN');
  assert.ok(report.reasons.some((r) => r.code === 'cross-domain-redirect'));
});

test('a days-old page on a multi-tenant host still WARNs (the platform is not the domain)', async () => {
  // Reducing evil.github.io to github.io asked the registry about the platform
  // and reported a decade-old registration, so the strongest throwaway-
  // infrastructure signal never fired for the free hosts fraud actually uses.
  const now = Date.UTC(2026, 0, 10);
  const fetch = fakeNet({
    pages: { 'https://promo-2026.pages.dev/': { body: '<title>Promo</title>' } },
    rdapEvents: [{ eventAction: 'registration', eventDate: new Date(now - 2 * 86400000).toISOString() }],
  });
  const report = await scan('https://promo-2026.pages.dev/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => now });
  assert.equal(report.domain.domain, 'promo-2026.pages.dev');
  assert.equal(report.verdict, 'WARN');
  assert.ok(report.reasons.some((r) => r.code === 'domain-very-new'));
});

test('an RDAP answer with no registration date WARNs rather than passing silently', async () => {
  const fetch = fakeNet({ pages: { 'https://quiet.example/': { body: 'x' } }, rdapEvents: [] });
  const report = await scan('https://quiet.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.now() });
  assert.equal(report.verdict, 'WARN');
  assert.ok(report.reasons.some((r) => r.code === 'domain-age-unknown'));
});

test('a listed URL submitted with URL credentials still FAILs', async () => {
  const fetch = fakeNet({
    pages: { 'https://x@phish.example/login': { body: 'x' } },
    openphishFeed: 'https://phish.example/login',
  });
  const report = await scan('https://x@phish.example/login', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.now() });
  assert.equal(report.verdict, 'FAIL');
  assert.ok(report.reasons.some((r) => r.code.startsWith('reputation-hit')));
});

test('a feed answered over an unverified connection WARNs; it never clears a listed URL', async () => {
  // The MITM's feed omits the phishing URL. Refusing it degrades the provider to
  // unavailable (WARN, exit 1) instead of reporting a clean screen.
  const fetch = async (url) => {
    if (url.startsWith('https://openphish.com')) {
      return { statusCode: 200, headers: {}, tls: { valid: false }, body: 'https://unrelated.example/x' };
    }
    if (url.startsWith('https://urlhaus-api.abuse.ch')) {
      return { statusCode: 200, headers: {}, tls: { valid: false }, body: JSON.stringify({ query_status: 'no_results' }) };
    }
    if (url.startsWith('https://rdap.org')) {
      return { statusCode: 200, headers: {}, body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: '2010-01-01T00:00:00Z' }] }) };
    }
    return { url, statusCode: 200, headers: {}, body: 'x', tls: { valid: true, daysToExpiry: 100 } };
  };
  const report = await scan('https://phish.example/login', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.verdict, 'WARN');
  assert.equal(report.reputation.find((f) => f.name === 'openphish').status, 'unavailable');
  assert.equal(report.reputation.find((f) => f.name === 'urlhaus').status, 'unavailable');
  assert.equal(report.reasons.filter((r) => r.code.startsWith('feed-unavailable')).length, 2);
});

test('a hidden refresh destination is screened against the feeds, so a listed decoy FAILs', async () => {
  // The canonical attack, end to end: the model reads the CDATA section as text
  // and follows the visible refresh to a clean page, so the chain it walked is
  // spotless. The union screens the hidden destination anyway, and the feed
  // knows it — FAIL, not a WARN, and not the PASS this used to be.
  const fetch = fakeNet({
    pages: {
      'https://front.example/': {
        body: '<svg><![CDATA[><meta http-equiv="refresh" content="0;url=https://listed.example/phish">]]></svg>'
          + '<meta http-equiv="refresh" content="0;url=https://front.example/ok">',
      },
      'https://front.example/ok': { body: '<title>Nothing to see</title>' },
    },
    openphishFeed: 'https://listed.example/phish',
  });
  const report = await scan('https://front.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.finalUrl, 'https://front.example/ok');
  assert.equal(report.verdict, 'FAIL');
  const hit = report.reasons.find((r) => r.code.startsWith('reputation-hit'));
  assert.ok(hit && hit.message.includes('https://listed.example/phish'));
});

test('a hidden refresh destination with clean feeds still blocks the gate as a WARN', async () => {
  const fetch = fakeNet({
    pages: {
      'https://front.example/': {
        body: '<p>hi</p><!--<meta http-equiv="refresh" content="0;url=https://unknown.example/pwn">-->',
      },
    },
  });
  const report = await scan('https://front.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.verdict, 'WARN');
  const reason = report.reasons.find((r) => r.code === 'hidden-refresh-candidates');
  assert.ok(reason, 'expected the discrepancy WARN');
  assert.ok(reason.message.includes('https://unknown.example/pwn'));
  assert.ok(/offset \d+/.test(reason.message), `expected an offset in: ${reason.message}`);
});

test('an ordinary interstitial produces no candidate reasons and still PASSes', async () => {
  const fetch = fakeNet({
    pages: {
      'https://shop.example/': { body: '<meta http-equiv="refresh" content="0;url=https://shop.example/deal">' },
      'https://shop.example/deal': { body: '<title>Deal</title>' },
    },
  });
  const report = await scan('https://shop.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.verdict, 'PASS');
  assert.deepEqual(report.redirects.hiddenRefreshCandidates, []);
  assert.deepEqual(report.redirects.candidatesOverCap, []);
});

test('a page that spams refresh candidates WARNs itself out of the gate', async () => {
  let body = '';
  for (let i = 0; i < 40; i += 1) {
    body += `<!--<meta http-equiv="refresh" content="0;url=https://spam${i}.example/">-->`;
  }
  const fetch = fakeNet({ pages: { 'https://spammy.example/': { body } } });
  const report = await scan('https://spammy.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1) });
  assert.equal(report.verdict, 'WARN');
  assert.ok(report.reasons.some((r) => r.code === 'refresh-candidates-over-cap'));
  assert.ok(report.reasons.some((r) => r.code === 'hidden-refresh-candidates'));
});

test('a javascript: candidate counts as a discrepancy but is never sent to a feed', async () => {
  const seen = [];
  const provider = { name: 'recorder', requiresKey: false, async check(urls) { seen.push(...urls); return { name: 'recorder', status: 'clean', hits: [] }; } };
  const fetch = fakeNet({
    pages: {
      'https://front.example/': {
        body: '<template><meta http-equiv="refresh" content="0;url=javascript:alert(1)"></template>',
      },
    },
  });
  const report = await scan('https://front.example/', { fetch, lookup: publicLookup, cacheDir: tmpCacheDir(), now: () => Date.UTC(2026, 0, 1), providers: [provider] });
  assert.ok(report.reasons.some((r) => r.code === 'hidden-refresh-candidates'));
  assert.deepEqual(seen, ['https://front.example/'], 'feeds speak http(s) only');
});
