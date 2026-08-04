'use strict';

// SSRF hygiene. adsafe runs server-side in CI, so a submitted "landing URL"
// could point at internal infrastructure (169.254.169.254, 127.0.0.1, the RFC
// 1918 ranges). We refuse non-http(s) schemes and any host that resolves to a
// private / loopback / link-local address before we ever open a socket.

const net = require('net');
const dns = require('dns');
const { URL } = require('url');

function ipToLong(ip) {
  const parts = ip.split('.').map((n) => parseInt(n, 10));
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inV4Range(ip, cidr) {
  const [range, bitsStr] = cidr.split('/');
  const bits = parseInt(bitsStr, 10);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipToLong(ip) & mask) === (ipToLong(range) & mask);
}

const V4_PRIVATE = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10', // CGNAT
  '127.0.0.0/8',
  '169.254.0.0/16', // link-local (incl. cloud metadata 169.254.169.254)
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '240.0.0.0/4',
  '255.255.255.255/32',
];

// Expand any net.isIP-valid IPv6 string to its 8 numeric hextets. Handles the
// "::" zero-run compressor and a trailing embedded IPv4 dotted-quad (which maps
// to the last two hextets). Returns null if the string doesn't expand to a
// clean 8-group address.
function expandV6(input) {
  let s = input;
  const dotted = s.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (dotted) {
    const q = dotted.slice(1, 5).map((n) => parseInt(n, 10));
    if (q.some((n) => n > 255)) return null;
    const hi = ((q[0] << 8) | q[1]).toString(16);
    const lo = ((q[2] << 8) | q[3]).toString(16);
    s = s.slice(0, dotted.index) + hi + ':' + lo;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const tail = halves.length === 2 ? (halves[1] ? halves[1].split(':').filter(Boolean) : []) : null;
  let groups;
  if (tail === null) {
    groups = head;
  } else {
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    groups = head.concat(Array(fill).fill('0'), tail);
  }
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => parseInt(g, 16));
  if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return nums;
}

// Render a pair of hextets as a dotted IPv4 string.
function v4From(hi, lo) {
  return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
}

// Extract the embedded IPv4 dotted string from the low 32 bits of an expanded
// hextet array.
function embeddedV4(h) {
  return v4From(h[6], h[7]);
}

function isPrivateV6(ip) {
  const addr = ip.toLowerCase().split('%')[0]; // strip zone id
  const h = expandV6(addr);
  if (!h) return false; // callers gate on net.isIP; an unexpandable string isn't a v6 host

  // ::/128 unspecified and ::1/128 loopback.
  if (h.slice(0, 7).every((x) => x === 0) && (h[7] === 0 || h[7] === 1)) return true;

  const first = h[0];
  if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((first & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated, still internal)
  if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local (fc/fd)

  // NAT64 well-known prefix 64:ff9b::/96 — low 32 bits are an embedded IPv4.
  if (h[0] === 0x64 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return isPrivateIp(embeddedV4(h));
  }

  // 6to4 2002::/16 — the 32 bits after the prefix are the IPv4 address the
  // tunnel exits to, so 2002:7f00:1:: reaches 127.0.0.1.
  if (h[0] === 0x2002) return isPrivateIp(v4From(h[1], h[2]));

  // Teredo 2001:0::/32 — h[2..3] is the tunnel server and h[6..7] the client's
  // IPv4, obfuscated by XOR 0xffff. Either one pointing inward is refused.
  if (h[0] === 0x2001 && h[1] === 0) {
    return isPrivateIp(v4From(h[2], h[3])) || isPrivateIp(v4From(h[6] ^ 0xffff, h[7] ^ 0xffff));
  }

  // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96, deprecated) —
  // low 32 bits are an embedded IPv4 address; evaluate it as v4. (:: and ::1
  // already returned above, so an all-zero embedded v4 like ::ffff:0.0.0.0 must
  // still reach isPrivateIp — 0.0.0.0 routes to localhost on Linux.)
  const highFiveZero = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
  if (highFiveZero && (h[5] === 0xffff || h[5] === 0)) {
    return isPrivateIp(embeddedV4(h));
  }

  return false;
}

function isPrivateIp(ip) {
  const kind = net.isIP(ip);
  if (kind === 4) return V4_PRIVATE.some((cidr) => inV4Range(ip, cidr));
  if (kind === 6) return isPrivateV6(ip);
  return false;
}

function defaultLookupAll(hostname) {
  return new Promise((resolve, reject) => {
    dns.lookup(hostname, { all: true }, (err, addresses) => {
      if (err) reject(err);
      else resolve(addresses.map((a) => a.address));
    });
  });
}

// Returns { safe: boolean, reason?: string, addresses?: string[] }.
async function assertSafeUrl(rawUrl, deps = {}) {
  const lookup = deps.lookup || defaultLookupAll;
  let url;
  try {
    url = new URL(rawUrl);
  } catch (err) {
    return { safe: false, reason: `invalid-url: ${err.message}` };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { safe: false, reason: `unsupported-scheme: ${url.protocol}` };
  }

  // WHATWG URL returns IPv6 literals bracketed ("[::1]"); strip them so
  // net.isIP recognizes the address instead of treating it as a DNS name.
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    if (isPrivateIp(host)) return { safe: false, reason: `private-address: ${host}`, addresses: [host] };
    return { safe: true, addresses: [host] };
  }

  let addresses;
  try {
    addresses = await lookup(host);
  } catch (err) {
    return { safe: false, reason: `dns-resolution-failed: ${err.message}` };
  }
  if (!addresses || addresses.length === 0) {
    return { safe: false, reason: `dns-no-addresses: ${host}` };
  }
  const bad = addresses.find((a) => isPrivateIp(a));
  if (bad) return { safe: false, reason: `private-address: ${host} -> ${bad}`, addresses };
  return { safe: true, addresses };
}

// Build a `lookup` (Node dns.lookup-compatible) that resolves ONLY to the set of
// addresses already validated by assertSafeUrl. Passing this into the socket
// connect closes the DNS-rebinding TOCTOU window: the guard validated these IPs,
// and the connection cannot re-resolve to a different (private) address.
function pinnedLookup(addresses) {
  const entries = addresses.map((a) => ({ address: a, family: net.isIP(a) || 4 }));
  return function lookup(hostname, options, callback) {
    if (typeof options === 'function') {
      callback = options;
      options = {};
    }
    const family = options && options.family;
    const picks = family === 4 || family === 6 ? entries.filter((e) => e.family === family) : entries;
    if (picks.length === 0) {
      const err = new Error(`no pinned address for ${hostname}`);
      err.code = 'ENOTFOUND';
      return callback(err);
    }
    if (options && options.all) return callback(null, picks);
    return callback(null, picks[0].address, picks[0].family);
  };
}

module.exports = { assertSafeUrl, isPrivateIp, defaultLookupAll, pinnedLookup };
