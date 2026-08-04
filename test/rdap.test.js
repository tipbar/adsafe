'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { domainAge, registrableDomain, findRegistrationDate } = require('../lib/rdap');

const DAY = 86400000;

// RDAP lookups now run the same SSRF guard as the page fetches, so every test
// injects a resolver instead of touching DNS.
const publicLookup = async () => ['93.184.216.34'];

test('registrableDomain reduces to the last two labels', () => {
  assert.equal(registrableDomain('www.shop.example.com'), 'example.com');
  assert.equal(registrableDomain('example.com'), 'example.com');
});

test('registrableDomain strips a trailing FQDN dot', () => {
  assert.equal(registrableDomain('example.com.'), 'example.com');
  assert.equal(registrableDomain('www.shop.example.com.'), 'example.com');
});

test('findRegistrationDate extracts the registration event', () => {
  const rdap = { events: [{ eventAction: 'last changed', eventDate: '2020-01-01' }, { eventAction: 'registration', eventDate: '2001-05-04T00:00:00Z' }] };
  assert.equal(findRegistrationDate(rdap), '2001-05-04T00:00:00Z');
});

test('domainAge computes age from a registration event', async () => {
  const now = () => Date.UTC(2026, 0, 1);
  const fetch = async () => ({
    statusCode: 200,
    headers: {},
    body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: '2025-12-01T00:00:00Z' }] }),
  });
  const r = await domainAge('good.com', { fetch, now, lookup: publicLookup });
  assert.equal(r.status, 'ok');
  assert.equal(r.ageDays, 31);
});

test('domainAge flags a brand-new domain', async () => {
  const nowMs = Date.UTC(2026, 0, 10);
  const fetch = async () => ({
    statusCode: 200,
    headers: {},
    body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: new Date(nowMs - 3 * DAY).toISOString() }] }),
  });
  const r = await domainAge('new.com', { fetch, now: () => nowMs, lookup: publicLookup });
  assert.equal(r.ageDays, 3);
});

test('domainAge follows an rdap.org redirect to the authoritative server', async () => {
  const fetch = async (url) => {
    if (url.includes('rdap.org')) return { statusCode: 302, headers: { location: 'https://rdap.verisign.com/com/v1/domain/good.com' }, body: '' };
    return { statusCode: 200, headers: {}, body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: '2010-01-01T00:00:00Z' }] }) };
  };
  const r = await domainAge('good.com', { fetch, now: () => Date.UTC(2026, 0, 1), lookup: publicLookup });
  assert.equal(r.status, 'ok');
  assert.equal(r.registeredAt, '2010-01-01T00:00:00Z');
});

test('domainAge returns unavailable on error', async () => {
  const fetch = async () => ({ error: 'timeout' });
  const r = await domainAge('x.com', { fetch, now: () => Date.now(), lookup: publicLookup });
  assert.equal(r.status, 'unavailable');
});

test('domainAge refuses an RDAP redirect pointing at a private address', async () => {
  // rdap.org's 302 target is attacker-influenceable, so it gets the same SSRF
  // guard every page hop gets — the fetch must never be attempted.
  const fetched = [];
  const fetch = async (url) => {
    fetched.push(url);
    if (url.includes('rdap.org')) return { statusCode: 302, headers: { location: 'https://metadata.internal/latest/' }, body: '' };
    return { statusCode: 200, headers: {}, body: JSON.stringify({ events: [] }) };
  };
  const lookup = async (host) => (host === 'rdap.org' ? ['93.184.216.34'] : ['169.254.169.254']);
  const r = await domainAge('x.com', { fetch, lookup, now: () => Date.now() });
  assert.equal(r.status, 'unavailable');
  assert.deepEqual(fetched, ['https://rdap.org/domain/x.com']);
});

test('domainAge refuses a plaintext RDAP redirect', async () => {
  const fetched = [];
  const fetch = async (url) => {
    fetched.push(url);
    return { statusCode: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' }, body: '' };
  };
  const r = await domainAge('x.com', { fetch, lookup: publicLookup, now: () => Date.now() });
  assert.equal(r.status, 'unavailable');
  assert.deepEqual(fetched, ['https://rdap.org/domain/x.com']);
});

test('domainAge pins the RDAP fetch to the guard-validated address', async () => {
  let pinned = null;
  const fetch = async (url, opts) => {
    pinned = await new Promise((resolve, reject) => {
      opts.lookup('rdap.org', { all: true }, (e, addrs) => (e ? reject(e) : resolve(addrs)));
    });
    return { statusCode: 200, headers: {}, body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: '2010-01-01T00:00:00Z' }] }) };
  };
  const r = await domainAge('good.com', { fetch, lookup: publicLookup, now: () => Date.UTC(2026, 0, 1) });
  assert.equal(r.status, 'ok');
  assert.deepEqual(pinned.map((a) => a.address), ['93.184.216.34']);
});

test('domainAge returns unknown when no registration event', async () => {
  const fetch = async () => ({ statusCode: 200, headers: {}, body: JSON.stringify({ events: [] }) });
  const r = await domainAge('x.com', { fetch, now: () => Date.now(), lookup: publicLookup });
  assert.equal(r.status, 'unknown');
});

// ---- Which name the age check actually asks about ---------------------------
// A last-two-labels rule asks the registry about the PUBLIC SUFFIX for any host
// under a multi-label suffix or a multi-tenant platform, and then reports the
// suffix's decade-old registration as the destination's age. The new-domain
// signal — the only control that catches infrastructure registered minutes ago —
// silently never fires. This shares one definition of a registrable domain with
// the redirect resolver instead of keeping a second, weaker one.

test('registrableDomain honors multi-label suffixes and multi-tenant hosts', () => {
  assert.equal(registrableDomain('evil.github.io'), 'evil.github.io');
  assert.equal(registrableDomain('promo-2026.pages.dev'), 'promo-2026.pages.dev');
  assert.equal(registrableDomain('kit.vercel.app'), 'kit.vercel.app');
  assert.equal(registrableDomain('a.b.workers.dev'), 'b.workers.dev');
  assert.equal(registrableDomain('phish.co.uk'), 'phish.co.uk');
  assert.equal(registrableDomain('www.shop.phish.com.au'), 'phish.com.au');
  // The ordinary case is unchanged.
  assert.equal(registrableDomain('www.shop.example.com'), 'example.com');
});

test('registrableDomain refuses names with no registration to look up', () => {
  // Answering with the suffix's own age is the failure this guards; answering
  // null degrades to a WARN instead.
  assert.equal(registrableDomain('github.io'), null);
  assert.equal(registrableDomain('co.uk'), null);
  assert.equal(registrableDomain('localhost'), null);
  assert.equal(registrableDomain('93.184.216.34'), null);
  assert.equal(registrableDomain('2606:4700::1111'), null);
  assert.equal(registrableDomain(''), null);
});

test('domainAge WARNs rather than reporting a public suffix age', async () => {
  let requested = null;
  const fetch = async (url) => {
    requested = url;
    return { statusCode: 200, headers: {}, body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: '2013-03-01T00:00:00Z' }] }) };
  };
  const r = await domainAge('github.io', { fetch, now: () => Date.now(), lookup: publicLookup });
  assert.equal(r.status, 'unavailable');
  assert.equal(r.detail, 'no-registrable-domain');
  assert.equal(requested, null, 'no RDAP query should be issued for a bare public suffix');
});

test('domainAge queries the tenant domain, not the platform, for a multi-tenant host', async () => {
  const now = Date.UTC(2026, 0, 10);
  let requested = null;
  const fetch = async (url) => {
    requested = url;
    return { statusCode: 200, headers: {}, body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: new Date(now - 3 * DAY).toISOString() }] }) };
  };
  const r = await domainAge('promo.pages.dev', { fetch, now: () => now, lookup: publicLookup });
  assert.equal(requested, 'https://rdap.org/domain/promo.pages.dev');
  assert.equal(r.domain, 'promo.pages.dev');
  assert.equal(r.ageDays, 3);
});

// ---- Unverified TLS on the RDAP path ----------------------------------------

test('domainAge refuses an RDAP answer read off an unverified TLS connection', async () => {
  // https alone authenticates nothing if a certificate failure is retried
  // without verification: a forged old registration date erases the
  // domain-very-new WARN for a days-old phishing domain.
  for (const marker of [{ tls: { valid: false } }, { tlsUnverified: true }]) {
    const fetch = async () => Object.assign(
      { statusCode: 200, headers: {}, body: JSON.stringify({ events: [{ eventAction: 'registration', eventDate: '2005-01-01T00:00:00Z' }] }) },
      marker
    );
    const r = await domainAge('x.com', { fetch, now: () => Date.now(), lookup: publicLookup });
    assert.equal(r.status, 'unavailable');
    assert.equal(r.detail, 'rdap-tls-invalid');
  }
});

test('domainAge does not follow a redirect read off an unverified connection', async () => {
  const fetched = [];
  const fetch = async (url) => {
    fetched.push(url);
    return { statusCode: 302, headers: { location: 'https://rdap.attacker.example/domain/x.com' }, tls: { valid: false }, body: '' };
  };
  const r = await domainAge('x.com', { fetch, now: () => Date.now(), lookup: publicLookup });
  assert.equal(r.status, 'unavailable');
  assert.deepEqual(fetched, ['https://rdap.org/domain/x.com']);
});

test('domainAge asks the fetcher not to fall back to an unverified retry', async () => {
  let opts = null;
  const fetch = async (url, o) => {
    opts = o;
    return { statusCode: 200, headers: {}, body: JSON.stringify({ events: [] }) };
  };
  await domainAge('x.com', { fetch, now: () => Date.now(), lookup: publicLookup });
  assert.equal(opts.noInsecureRetry, true);
});
