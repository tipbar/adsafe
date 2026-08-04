'use strict';

// Live integration test — hits the real network, so it is SKIPPED by default.
// Enable with: ADSAFE_INTEGRATION=1 node --test test/integration.test.js
// This is the ONLY test that touches the network; `node --test` stays offline.

const test = require('node:test');
const assert = require('node:assert');
const { scan } = require('../lib/scan');

const enabled = process.env.ADSAFE_INTEGRATION === '1';

test('live: example.com scans to a real verdict', { skip: !enabled }, async () => {
  const report = await scan('https://example.com');
  assert.equal(report.finalUrl.startsWith('https://'), true);
  assert.ok(['PASS', 'WARN'].includes(report.verdict), `expected PASS/WARN, got ${report.verdict}: ${JSON.stringify(report.reasons)}`);
  assert.ok(report.snapshot && report.snapshot.bodySha256);
});
