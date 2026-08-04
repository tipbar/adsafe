'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { buildSnapshot, compareSnapshots, extractTitle } = require('../lib/snapshot');

test('extractTitle pulls and normalizes the title', () => {
  assert.equal(extractTitle('<html><head><title>  Buy\n  Now </title></head>'), 'Buy Now');
  assert.equal(extractTitle('<html>no title</html>'), null);
});

test('extractTitle bounds work to a head prefix (no quadratic hang on a huge body)', () => {
  // Pathological body: an opening <title> then megabytes with no closing tag.
  const body = '<title>' + ' '.repeat(5_000_000) + 'x' + '<'.repeat(500_000);
  const start = Date.now();
  const title = extractTitle(body);
  const elapsed = Date.now() - start;
  assert.equal(title, null); // no </title> within the bounded prefix
  assert.ok(elapsed < 1000, `extractTitle should be fast, took ${elapsed}ms`);
});

test('buildSnapshot fingerprints url, domain, title and body hash', () => {
  const snap = buildSnapshot('https://shop.example/deal', '<title>Deal</title>body');
  assert.equal(snap.finalDomain, 'shop.example');
  assert.equal(snap.title, 'Deal');
  assert.equal(snap.bodySha256.length, 64);
});

test('identical snapshots compare as unchanged', () => {
  const a = buildSnapshot('https://x.example/', '<title>A</title>body');
  const b = buildSnapshot('https://x.example/', '<title>A</title>body');
  const c = compareSnapshots(a, b);
  assert.equal(c.changed, false);
  assert.equal(c.material, false);
});

test('domain swap is a material FAIL-level change', () => {
  const a = buildSnapshot('https://good.example/', '<title>Deal</title>');
  const b = buildSnapshot('https://evil.example/', '<title>Deal</title>');
  const c = compareSnapshots(a, b);
  assert.equal(c.material, true);
  assert.ok(c.changes.some((x) => x.field === 'finalDomain' && x.level === 'FAIL'));
});

test('title change is a material WARN', () => {
  const a = buildSnapshot('https://x.example/', '<title>Shoes</title>');
  const b = buildSnapshot('https://x.example/', '<title>Free iPhone</title>');
  const c = compareSnapshots(a, b);
  assert.equal(c.material, true);
  assert.ok(c.changes.some((x) => x.field === 'title' && x.level === 'WARN'));
});

test('body-only change is informational, not material', () => {
  const a = buildSnapshot('https://x.example/', '<title>Same</title>v1');
  const b = buildSnapshot('https://x.example/', '<title>Same</title>v2');
  const c = compareSnapshots(a, b);
  assert.equal(c.changed, true);
  assert.equal(c.material, false);
  assert.ok(c.changes.every((x) => x.field === 'bodySha256'));
});
