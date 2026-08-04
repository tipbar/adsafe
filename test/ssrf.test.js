'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { assertSafeUrl, isPrivateIp, pinnedLookup } = require('../lib/ssrf');

test('isPrivateIp flags loopback, RFC1918, link-local, CGNAT', () => {
  assert.equal(isPrivateIp('127.0.0.1'), true);
  assert.equal(isPrivateIp('10.1.2.3'), true);
  assert.equal(isPrivateIp('172.16.5.5'), true);
  assert.equal(isPrivateIp('192.168.0.1'), true);
  assert.equal(isPrivateIp('169.254.169.254'), true); // cloud metadata
  assert.equal(isPrivateIp('100.64.0.1'), true); // CGNAT
});

test('isPrivateIp allows public addresses', () => {
  assert.equal(isPrivateIp('8.8.8.8'), false);
  assert.equal(isPrivateIp('1.1.1.1'), false);
  assert.equal(isPrivateIp('93.184.216.34'), false);
});

test('isPrivateIp handles IPv6 loopback, ULA, link-local, mapped', () => {
  assert.equal(isPrivateIp('::1'), true);
  assert.equal(isPrivateIp('fd00::1'), true);
  assert.equal(isPrivateIp('fe80::1'), true);
  assert.equal(isPrivateIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateIp('2606:4700:4700::1111'), false);
});

test('isPrivateIp catches IPv4-compatible, NAT64, and site-local IPv6 encodings', () => {
  // IPv4-compatible ::a.b.c.d (no ffff) — loopback and link-local metadata.
  assert.equal(isPrivateIp('::127.0.0.1'), true);
  assert.equal(isPrivateIp('::a9fe:a9fe'), true); // 169.254.169.254 encoded compat
  // NAT64 64:ff9b::/96 with a private embedded v4.
  assert.equal(isPrivateIp('64:ff9b::7f00:1'), true); // 127.0.0.1
  // Site-local fec0::/10 (deprecated but still internally routable).
  assert.equal(isPrivateIp('fec0::1'), true);
  // Mapped 0.0.0.0 — routes to localhost on Linux; must not slip via the zero tail.
  assert.equal(isPrivateIp('::ffff:0.0.0.0'), true);
  // Must NOT over-block: public v6, NAT64-embedded PUBLIC v4, mapped PUBLIC v4.
  assert.equal(isPrivateIp('64:ff9b::808:808'), false); // 8.8.8.8 over NAT64
  assert.equal(isPrivateIp('::ffff:8.8.8.8'), false);
  assert.equal(isPrivateIp('2001:4860:4860::8888'), false);
});

test('isPrivateIp decodes 6to4 and Teredo embedded IPv4', () => {
  // 6to4 2002::/16 — the next 32 bits are the IPv4 the tunnel exits to.
  assert.equal(isPrivateIp('2002:7f00:1::'), true); // 127.0.0.1
  assert.equal(isPrivateIp('2002:a9fe:a9fe::'), true); // 169.254.169.254 metadata
  assert.equal(isPrivateIp('2002:c0a8:1::1'), true); // 192.168.0.1
  assert.equal(isPrivateIp('2002:808:808::'), false); // 8.8.8.8 — must not over-block
  // Teredo 2001:0::/32 — h[2..3] is the server, h[6..7] the client XOR 0xffff.
  assert.equal(isPrivateIp('2001:0:7f00:1::'), true); // server 127.0.0.1
  assert.equal(isPrivateIp('2001:0:808:808:0:0:ff00:fffe'), true); // client 0.255.0.1
  assert.equal(isPrivateIp('2001:0:808:808:0:0:f7f5:fffe'), false); // client 8.10.0.1
  // 2001:db8::/32 documentation prefix is not Teredo and stays allowed.
  assert.equal(isPrivateIp('2001:db8::1'), false);
});

test('assertSafeUrl refuses a 6to4 literal encoding a loopback address', async () => {
  const r = await assertSafeUrl('http://[2002:7f00:1::]/');
  assert.equal(r.safe, false);
  assert.match(r.reason, /private-address/);
});

test('assertSafeUrl rejects non-http(s) schemes', async () => {
  const r = await assertSafeUrl('file:///etc/passwd', { lookup: async () => ['1.2.3.4'] });
  assert.equal(r.safe, false);
  assert.match(r.reason, /unsupported-scheme/);
});

test('assertSafeUrl rejects a hostname resolving to a private IP', async () => {
  const r = await assertSafeUrl('http://internal.example', { lookup: async () => ['10.0.0.5'] });
  assert.equal(r.safe, false);
  assert.match(r.reason, /private-address/);
});

test('assertSafeUrl rejects an IP literal that is private', async () => {
  const r = await assertSafeUrl('http://169.254.169.254/latest/meta-data/');
  assert.equal(r.safe, false);
});

test('assertSafeUrl rejects bracketed IPv6 loopback literal', async () => {
  const r = await assertSafeUrl('http://[::1]/');
  assert.equal(r.safe, false);
  assert.match(r.reason, /private-address/);
});

test('assertSafeUrl rejects IPv4-mapped IPv6 loopback literal', async () => {
  const r = await assertSafeUrl('http://[::ffff:127.0.0.1]/');
  assert.equal(r.safe, false);
});

test('assertSafeUrl normalizes octal/decimal IPv4 to a private match', async () => {
  const octal = await assertSafeUrl('http://0177.0.0.1/');
  assert.equal(octal.safe, false);
  const decimal = await assertSafeUrl('http://2130706433/');
  assert.equal(decimal.safe, false);
});

test('assertSafeUrl allows a public host', async () => {
  const r = await assertSafeUrl('https://example.com', { lookup: async () => ['93.184.216.34'] });
  assert.equal(r.safe, true);
});

test('pinnedLookup returns only the pre-validated address', () => {
  const lookup = pinnedLookup(['93.184.216.34']);
  // all: true form
  lookup('anything', { all: true }, (err, addrs) => {
    assert.equal(err, null);
    assert.deepEqual(addrs.map((a) => a.address), ['93.184.216.34']);
  });
  // single-address form
  lookup('anything', {}, (err, address, family) => {
    assert.equal(err, null);
    assert.equal(address, '93.184.216.34');
    assert.equal(family, 4);
  });
});

test('assertSafeUrl reports DNS failure', async () => {
  const r = await assertSafeUrl('https://nope.invalid', {
    lookup: async () => {
      throw new Error('ENOTFOUND');
    },
  });
  assert.equal(r.safe, false);
  assert.match(r.reason, /dns-resolution-failed/);
});
