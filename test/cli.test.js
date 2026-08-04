'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { printHuman, safeText } = require('../adsafe');

// The human report interpolates strings the scanned page controls — above all
// its <title>. A terminal executes whatever escape sequences it is handed, so a
// raw title lets an advertiser rewrite the verdict line adsafe already printed
// and show a reviewer PASS on a page adsafe flagged.

const ESC = '\u001b';
// Every control character except the newline the report itself is built from.
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/;

function reportWith(overrides) {
  return Object.assign({
    version: '0.1.0',
    verdict: 'WARN',
    input: 'https://adv.example/landing',
    finalUrl: 'https://adv.example/landing',
    redirects: { hops: [{ url: 'https://adv.example/landing', statusCode: 200 }], redirectCount: 0 },
    tls: { valid: true, issuer: 'Test CA', daysToExpiry: 90 },
    domain: { status: 'ok', domain: 'adv.example', ageDays: 400, registeredAt: '2024-01-01' },
    reputation: [{ name: 'urlhaus', status: 'clean' }],
    snapshot: { title: 'ok', bodySha256: 'a'.repeat(64) },
    reasons: [{ level: 'WARN', code: 'domain-new', message: 'Domain adv.example is 12 day(s) old.' }],
  }, overrides);
}

test('safeText strips control characters and says so', () => {
  assert.equal(safeText('plain text'), 'plain text');
  assert.equal(safeText(`ok${ESC}[2K\rPASS`), 'ok[2KPASS (control characters removed)');
  assert.equal(safeText('bell\u0007'), 'bell (control characters removed)');
  assert.equal(safeText('del\u007fc1\u009b'), 'delc1 (control characters removed)');
  assert.equal(safeText(null), '');
});

test('a page title cannot inject ANSI escapes into the printed report', () => {
  const evil = `ok${ESC}[6A${ESC}[2K\radsafe 0.1.0, PASS${ESC}[6B`;
  const out = printHuman(reportWith({ snapshot: { title: evil, bodySha256: 'b'.repeat(64) } }));
  assert.ok(!out.includes(ESC), 'no ESC may reach the terminal');
  assert.ok(!out.includes('\r'));
  assert.ok(out.includes('control characters removed'));
  // The real verdict line is still the first line of the report.
  assert.equal(out.split('\n')[0], 'adsafe 0.1.0, WARN');
});

test('no untrusted field in the report can carry a control character to the terminal', () => {
  const evil = `x${ESC}[2K\u0007\u007f`;
  const out = printHuman(reportWith({
    input: `https://adv.example/${evil}`,
    finalUrl: `https://adv.example/${evil}`,
    redirects: { hops: [{ url: `https://adv.example/${evil}`, statusCode: 200 }], redirectCount: 0 },
    tls: { valid: true, issuer: evil, daysToExpiry: 90 },
    domain: { status: 'unavailable', domain: evil, detail: evil },
    reputation: [{ name: evil, status: evil }],
    snapshot: { title: evil, bodySha256: 'c'.repeat(64) },
    reasons: [{ level: 'WARN', code: 'x', message: `flagged ${evil}` }],
  }));
  assert.equal(CONTROL_RE.test(out), false);
});

test('an ordinary report is printed unchanged', () => {
  const out = printHuman(reportWith({}));
  assert.ok(out.includes('  page:   "ok"'));
  assert.ok(!out.includes('control characters removed'));
});
