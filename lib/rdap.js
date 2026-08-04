'use strict';

// Domain age via RDAP. rdap.org is a bootstrap that 302-redirects to the
// authoritative registry's RDAP server, so we follow redirects here. Newly
// registered domains are a strong fraud signal (throwaway phishing infra).

const net = require('net');
const { URL } = require('url');
const { assertSafeUrl, pinnedLookup } = require('./ssrf');
const { tlsUnverified } = require('./fetch');
const { registrable, MULTI_LABEL_SUFFIXES } = require('./redirects');

// Which name to ask the registry about. A last-two-labels rule gets this wrong
// for every multi-label public suffix and every multi-tenant host: for
// evil.github.io it asks about github.io and reports a decade-old registration,
// which is precisely the fraud signal the caller wanted, inverted. So this
// reuses the curated suffix logic the redirect resolver already uses to decide
// what "same site" means — one definition of a registrable domain for the whole
// scanner rather than two that disagree.
//
// Where the answer is genuinely ambiguous we return null, and domainAge turns
// that into 'unavailable' (a WARN) rather than a lookup of something else. An IP
// literal has no registration at all; a bare label has no registry to ask; and a
// host that IS a known public suffix would answer with the suffix's own age,
// which is the failure mode this function exists to remove.
function registrableDomain(hostname) {
  if (!hostname) return null;
  // Strip a trailing FQDN dot so example.com. queries the same registry entry
  // as example.com (and doesn't split into an empty final label).
  const host = hostname.replace(/\.+$/, '').toLowerCase();
  if (!host || net.isIP(host)) return null;
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return null;
  if (MULTI_LABEL_SUFFIXES.has(host)) return null;
  return registrable(host);
}

function findRegistrationDate(rdap) {
  if (!rdap || !Array.isArray(rdap.events)) return null;
  const reg = rdap.events.find((e) => e && e.eventAction === 'registration' && e.eventDate);
  return reg ? reg.eventDate : null;
}

// The bootstrap's redirect target is chosen by the domain under scan, so these
// hops are as attacker-influenceable as the page chain's: same SSRF guard, same
// address pinning, and https only (RDAP is an https protocol — a plaintext
// redirect is an exfiltration attempt, not a registry).
async function followJson(startUrl, deps, maxRedirects = 5) {
  const fetch = deps.fetch;
  const guard = deps.guard || ((u) => assertSafeUrl(u, { lookup: deps.lookup }));
  let currentUrl = startUrl;
  for (let i = 0; i <= maxRedirects; i++) {
    if (!currentUrl.startsWith('https:')) return { error: 'insecure-rdap-url' };
    const safe = await guard(currentUrl);
    if (!safe.safe) return { error: 'unsafe-rdap-url', detail: safe.reason };
    const lookup = safe.addresses && safe.addresses.length ? pinnedLookup(safe.addresses) : undefined;
    const res = await fetch(currentUrl, {
      method: 'GET',
      lookup,
      // https alone authenticates nothing if a failed certificate is retried
      // without verification. The registration date decides whether the
      // new-domain fraud signal fires, and the Location header decides where we
      // look next, so both must come from a peer that proved who it is.
      noInsecureRetry: true,
      headers: { accept: 'application/rdap+json, application/json' },
    });
    if (res.error) return { error: res.error, detail: res.errorDetail };
    if (tlsUnverified(res)) return { error: 'rdap-tls-invalid' };
    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers && res.headers.location) {
      try {
        currentUrl = new URL(res.headers.location, currentUrl).href;
        continue;
      } catch (_) {
        return { error: 'bad-redirect' };
      }
    }
    if (res.statusCode === 404) return { notFound: true, statusCode: 404 };
    if (res.statusCode >= 400) return { error: `http-${res.statusCode}` };
    try {
      return { data: JSON.parse(res.body) };
    } catch (_) {
      return { error: 'unparseable-response' };
    }
  }
  return { error: 'too-many-redirects' };
}

// Returns:
//   { status: 'ok', domain, registeredAt, ageDays }
//   { status: 'unknown', domain, detail }   (no registration date found)
//   { status: 'unavailable', domain, detail } (feed/network error -> WARN)
async function domainAge(hostname, deps = {}) {
  const now = deps.now ? deps.now() : Date.now();
  const domain = registrableDomain(hostname);
  if (!domain) return { status: 'unavailable', domain: hostname, detail: 'no-registrable-domain' };

  const result = await followJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, deps);
  if (result.error) return { status: 'unavailable', domain, detail: result.error };
  if (result.notFound) return { status: 'unknown', domain, detail: 'rdap-404' };

  const dateStr = findRegistrationDate(result.data);
  if (!dateStr) return { status: 'unknown', domain, detail: 'no-registration-event' };

  const registered = new Date(dateStr);
  if (Number.isNaN(registered.getTime())) {
    return { status: 'unknown', domain, detail: 'unparseable-date' };
  }
  const ageDays = Math.floor((now - registered.getTime()) / 86400000);
  return { status: 'ok', domain, registeredAt: dateStr, ageDays };
}

module.exports = { domainAge, registrableDomain, findRegistrationDate };
