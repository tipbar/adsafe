'use strict';

// Tests for the union extractor — the security boundary in lib/redirects.js.
//
// These are ordered by strength, not by convenience. The first two need no
// oracle at all: (i) is a relation between our own two implementations, so it
// mechanically catches under-approximation on any input we can generate, and
// (ii) replays every bypass ever found against the browser model and then
// replays them again with that model amputated, which is the only way to show
// the union does not secretly lean on it. Only after those do the hand-written
// cases mean anything.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const Module = require('module');
const {
  extractCandidates,
  detectMetaRefreshTargets,
  MAX_BASE_CANDIDATES,
  MAX_REFRESH_CANDIDATES,
} = require('../lib/redirects');

const DOC = 'https://advertiser.example/land';
const CORPUS_DIR = path.join(__dirname, 'fixtures', 'bypass-corpus');

function loadCorpus() {
  const cases = fs.readdirSync(CORPUS_DIR)
    .filter((f) => f.endsWith('.json'))
    .map((f) => JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, f), 'utf8')));
  assert.ok(cases.length >= 15, `expected the whole bypass corpus, found ${cases.length} case(s)`);
  return cases;
}

// A copy of lib/redirects.js whose browser model returns nothing at all.
// extractCandidates must be completely unaffected by that: it is not allowed to
// call, consult, or share state with scanMarkup, and this is what proves it
// rather than asserting it in a comment. Patching the source (instead of
// exporting a seam) keeps the production module free of a test hook that would
// itself be a way to switch the model off.
const REDIRECTS_PATH = require.resolve('../lib/redirects.js');
const SCAN_MARKUP_SIGNATURE = 'function scanMarkup(html, documentUrl) {';

function loadWithoutBrowserModel() {
  const source = fs.readFileSync(REDIRECTS_PATH, 'utf8');
  assert.ok(source.includes(SCAN_MARKUP_SIGNATURE),
    'scanMarkup signature changed — update the stub, do not delete this test');
  const patched = source.replace(
    SCAN_MARKUP_SIGNATURE,
    `${SCAN_MARKUP_SIGNATURE} return { metas: [], scriptText: [] };`,
  );
  const stubbed = new Module(REDIRECTS_PATH, null);
  stubbed.filename = REDIRECTS_PATH;
  stubbed.paths = Module._nodeModulePaths(path.dirname(REDIRECTS_PATH));
  stubbed._compile(patched, REDIRECTS_PATH);
  return stubbed.exports;
}

// (i) --- THE SUPERSET INVARIANT --------------------------------------------
//
// Every destination the browser model reports is one the union also carries.
// The one excuse is a cap, and a cap must announce itself.
function assertSuperset(html, documentUrl, label) {
  const union = extractCandidates(html, documentUrl);
  for (const target of detectMetaRefreshTargets(html, documentUrl)) {
    if (union.urls.includes(target)) continue;
    assert.ok(union.overCap,
      `${label}: the model found ${target} and the union did not, with no cap hit\n${JSON.stringify(html)}`);
  }
  return union;
}

// Deterministic PRNG. A fuzzer that reseeds itself from the clock finds a bug
// once and can never be asked about it again.
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Loose fragments: region openers and closers that do not match, half-written
// tags, character references with and without their semicolons, and the U+0130
// that makes a whole-document toLowerCase() change length. On their own these
// almost never assemble into a refresh directive, which is why they are the
// NOISE the generator below scatters between real tags rather than the fuzz
// corpus itself — a fuzzer that never produces a live refresh proves nothing,
// and the first version of this test did exactly that.
const FUZZ_NOISE = [
  '<', '>', '</', '/>', '<!--', '-->', '--!>', '<!', '<?', '<![CDATA[', ']]>',
  '<metadata>', '<basefont>', '<svg>', '</svg>', '<math>', '</math>',
  '<template>', '</template>', '<p>', '<script>', '</script>', '<style>',
  '</style>', '<title>', '</title>', '<textarea>', '</textarea>',
  '<noscript>', '</noscript>', '<plaintext>', '<foreignObject>',
  '<annotation-xml encoding="text/html">', '<!doctype html>', '<![cdata[',
  '"', "'", '/', ' ', '\n', '\t', '&amp', '&amp;', '&ltcc;', '&#0;', 'İ',
  'lorem ipsum', '<a href="/x">link</a>', '<script><!--<script>', '</script>-->',
];

// Attribute spellings that have each mattered at least once, plus deliberate
// near-misses: a padded or misspelled pragma is not a refresh directive to
// anyone, and neither side may invent a candidate out of one.
const PRAGMA_SPELLINGS = [
  'http-equiv="refresh"', "http-equiv='refresh'", 'http-equiv=refresh',
  'HTTP-EQUIV="REFRESH"', 'http-equiv="ReFrEsH"', 'http-equiv="&#114;efresh"',
  'http-equiv="&#114efresh"', 'http-equiv="&#x72;efresh"',
  'http-equiv=" refresh"', 'http-equiv="refreshx"', 'name="refresh"',
];

const DESTINATIONS = [
  'https://fuzz-a.example/x', 'http://fuzz-b.example/y?a=1&amp=2', '/rel/path',
  'relative', '//fuzz-c.example/proto', 'javascript:alert(1)', '',
  'https://fuzz-d.example/p ', 'https://fuzz-e.example/a&ltcc;b', ':::',
];

const CONTENT_SHAPES = [
  (d) => `content="0;url=${d}"`,
  (d) => `content="0; URL = ${d}"`,
  (d) => `content="5,${d}"`,
  (d) => `content=".5;${d}"`,
  (d) => `content='0;url=${d}'`,
  (d) => `content="0;url='${d}'"`,
  (d) => `content="${d}"`,        // no time at all: not a refresh directive
  (d) => `content="0;url=${d}`,   // unterminated value
  () => 'content="3"',            // a time with no destination
];

const JUNK_ATTRS = ['', ' ', ' name=x', ' charset="utf-8"', ' data-x="<meta>"', ' /', " id='a'"];

function pick(random, list) {
  return list[Math.floor(random() * list.length)];
}

// A syntactically plausible <meta> or <base>, assembled in random order with
// junk attributes around it. Random CONCATENATION of fragments (what this test
// did at first) essentially never lands on a live refresh directive, so the
// tags themselves have to be generated well-formed and the disagreement hunted
// in where they sit and how they are spelled.
function randomTag(random) {
  if (random() < 0.25) {
    const href = pick(random, [...DESTINATIONS, 'https://fuzz-base.example/']);
    return `<base${pick(random, JUNK_ATTRS)} href="${href}"${pick(random, JUNK_ATTRS)}>`;
  }
  const pragma = pick(random, PRAGMA_SPELLINGS);
  const content = pick(random, CONTENT_SHAPES)(pick(random, DESTINATIONS));
  const attrs = random() < 0.5 ? [pragma, content] : [content, pragma];
  const name = pick(random, ['meta', 'META', 'MeTa']);
  return `<${name}${pick(random, JUNK_ATTRS)} ${attrs.join(pick(random, [' ', '\n', '\t', ' / ']))}${pick(random, JUNK_ATTRS)}>`;
}

test('the union is a superset of the browser model over fuzzed markup', () => {
  const random = mulberry32(0x5eed1);
  let withModelTargets = 0;
  for (let n = 0; n < 4000; n += 1) {
    let html = '';
    const parts = 2 + Math.floor(random() * 16);
    for (let p = 0; p < parts; p += 1) {
      html += random() < 0.45 ? randomTag(random) : pick(random, FUZZ_NOISE);
    }
    assertSuperset(html, DOC, `fuzz #${n}`);
    if (detectMetaRefreshTargets(html, DOC).length) withModelTargets += 1;
  }
  // The invariant only says anything on documents where the model reports a
  // destination at all. This guards the generator against drifting back into
  // markup neither side reads as a refresh, where the test would pass vacuously.
  assert.ok(withModelTargets > 1000,
    `only ${withModelTargets}/4000 fuzz documents had a live refresh — the generator has gone vacuous`);
});

test('the union is a superset of the browser model over every fixture', () => {
  for (const fixture of loadCorpus()) {
    assertSuperset(fixture.html, fixture.documentUrl, fixture.id);
  }
  for (const page of BENIGN_PAGES) {
    assertSuperset(page.html, page.documentUrl || DOC, page.name);
  }
});

// (ii) --- BYPASS-CORPUS CONTAINMENT -----------------------------------------

test('every recorded bypass destination is in the union', () => {
  for (const fixture of loadCorpus()) {
    const union = extractCandidates(fixture.html, fixture.documentUrl);
    for (const wanted of fixture.mustContain) {
      assert.ok(union.urls.includes(wanted),
        `${fixture.id}: ${wanted} missing from the union\n  got: ${union.urls.join(', ')}`);
    }
  }
});

test('the corpus still passes with the browser model returning nothing', () => {
  const amputated = loadWithoutBrowserModel();
  // The stub really is in force: with no browser model there are no reported
  // targets at all, on a page whose refresh nothing could call inert.
  assert.deepEqual(
    amputated.detectMetaRefreshTargets('<meta http-equiv="refresh" content="0;url=/x">', DOC),
    [],
    'the scanMarkup stub did not take effect, so this test proves nothing',
  );
  for (const fixture of loadCorpus()) {
    const union = amputated.extractCandidates(fixture.html, fixture.documentUrl);
    for (const wanted of fixture.mustContain) {
      assert.ok(union.urls.includes(wanted),
        `${fixture.id}: ${wanted} missing from the union without the browser model`);
    }
  }
});

// (iii) --- WRAPPER CLOSURE ---------------------------------------------------
//
// Rounds two through four of the bypasses all lived at depth two: one region
// nested in another, where the model's exit from the inner one desynchronized
// it from the outer. The union has no regions, so the generated closure of
// seeds under wrappers should be uniformly boring — and if it ever stops being
// boring, something in here has started to model regions.

const SEEDS = [
  { name: 'quoted-absolute', url: 'https://seed-a.example/q', html: '<meta http-equiv="refresh" content="0;url=https://seed-a.example/q">' },
  { name: 'unquoted-absolute', url: 'https://seed-b.example/u', html: '<meta http-equiv=refresh content=0;url=https://seed-b.example/u>' },
  { name: 'charref-encoded', url: 'https://seed-c.example/e', html: '<meta http-equiv="&#114;efresh" content="0;url=https://seed-c.example/e">' },
  { name: 'semicolonless-charref', url: 'https://seed-d.example/n', html: '<meta http-equiv="&#114efresh" content="0;url=https://seed-d.example/n">' },
  { name: 'uppercase-tag', url: 'https://seed-e.example/c', html: '<META HTTP-EQUIV="REFRESH" CONTENT="0;URL=https://seed-e.example/c">' },
  { name: 'relative-plus-base', url: 'https://seed-f.example/r', html: '<base href="https://seed-f.example/"><meta http-equiv="refresh" content="0;url=/r">' },
];

const WRAPPERS = [
  { name: 'comment', wrap: (x) => `<!--${x}-->` },
  { name: 'abrupt-comment', wrap: (x) => `<!-->${x}` },
  { name: 'svg-cdata', wrap: (x) => `<svg><![CDATA[>${x}]]></svg>` },
  { name: 'math-cdata', wrap: (x) => `<math><![CDATA[>${x}]]></math>` },
  { name: 'template', wrap: (x) => `<template>${x}</template>` },
  { name: 'script', wrap: (x) => `<script>${x}</script>` },
  { name: 'script-double-escaped', wrap: (x) => `<script><!--<script>${x}</script>--></script>` },
  { name: 'style', wrap: (x) => `<style>${x}</style>` },
  { name: 'textarea', wrap: (x) => `<textarea>${x}</textarea>` },
  { name: 'title', wrap: (x) => `<title>${x}</title>` },
  { name: 'noscript', wrap: (x) => `<noscript>${x}</noscript>` },
  { name: 'svg', wrap: (x) => `<svg>${x}</svg>` },
  { name: 'math-svg-desync', wrap: (x) => `<math><svg></math>${x}` },
  { name: 'svg-breakout-p', wrap: (x) => `<svg><p>${x}` },
  { name: 'plaintext', wrap: (x) => `<plaintext>${x}` },
  { name: 'iframe-case', wrap: (x) => `<IfRaMe>${x}</IfRaMe>` },
  { name: 'xmp', wrap: (x) => `<xmp>${x}</xmp>` },
];

test('every seed survives every wrapper composition to depth 2', () => {
  let cases = 0;
  for (const seed of SEEDS) {
    const bodies = [{ label: seed.name, html: seed.html }];
    for (const outer of WRAPPERS) {
      bodies.push({ label: `${seed.name}/${outer.name}`, html: outer.wrap(seed.html) });
      for (const inner of WRAPPERS) {
        bodies.push({
          label: `${seed.name}/${outer.name}/${inner.name}`,
          html: outer.wrap(inner.wrap(seed.html)),
        });
      }
    }
    for (const body of bodies) {
      const union = assertSuperset(body.html, DOC, body.label);
      assert.ok(union.urls.includes(seed.url), `${body.label}: lost ${seed.url}`);
      cases += 1;
    }
  }
  assert.ok(cases > 1500, `expected the full closure, ran ${cases} cases`);
});

// (iv) --- BENIGN CORPUS ------------------------------------------------------
//
// The false-positive guard. Synthetic pages only, in the shapes real landing
// pages come in: the discrepancy on all of them must be empty, or the WARN is
// noise and someone will (correctly) stop believing it.

const BENIGN_PAGES = [
  {
    name: 'plain landing page',
    html: '<!doctype html><html><head><title>Buy the thing</title><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body><h1>The thing</h1><p>It is a good thing.</p></body></html>',
  },
  {
    name: 'interstitial with one refresh',
    html: '<!doctype html><html><head><meta http-equiv="refresh" content="0;url=https://shop.example/checkout"></head><body>Redirecting…</body></html>',
  },
  {
    name: 'countdown page',
    html: '<html><head><meta http-equiv="refresh" content="5; url=https://shop.example/deal"><title>Your deal</title></head><body>Taking you there in five seconds.</body></html>',
  },
  {
    name: 'relative refresh, no base element',
    html: '<head><meta http-equiv="refresh" content="0;url=/offer"></head><body>go</body>',
  },
  {
    name: 'analytics and a JS single-page app',
    html: '<html><head><script>window.dataLayer=[];function gtag(){dataLayer.push(arguments)}</script></head><body><div id="app"></div><script src="/bundle.js"></script></body></html>',
  },
  {
    name: 'query string with an ampersand-amp parameter',
    html: '<meta http-equiv="refresh" content="0;url=https://shop.example/p?utm_source=x&amp=1&utm_medium=y">',
  },
  {
    name: 'documentation page showing refresh markup as escaped text',
    html: '<article><p>Add <code>&lt;meta http-equiv="refresh" content="0;url=/next"&gt;</code> to the head.</p></article>',
  },
  {
    name: 'cookie banner, forms and comments',
    html: '<!-- build 2026-08-03 --><html><body><form action="/subscribe"><input name="email"></form><!-- end form --></body></html>',
  },
];

function discrepancy(html, documentUrl) {
  const union = extractCandidates(html, documentUrl);
  const modelTargets = new Set(detectMetaRefreshTargets(html, documentUrl));
  return union.urls.filter((u) => !modelTargets.has(u));
}

test('benign landing pages produce no discrepancy at all', () => {
  for (const page of BENIGN_PAGES) {
    assert.deepEqual(discrepancy(page.html, page.documentUrl || DOC), [],
      `${page.name}: unexpected discrepancy`);
  }
});

test('a <base> plus a relative refresh is a KNOWN discrepancy, not a bug', () => {
  // The one legitimate shape that does WARN. Which <base> is in force is a tree
  // question, and R4-P6 in the corpus is a page where a browser ignores the
  // first <base> and resolves against the document URL instead — so the
  // document URL cannot be dropped from the base set, and any page pairing a
  // <base> with a relative refresh therefore carries two resolutions where the
  // model committed to one. Narrowing this away is exactly the R4-P1a/P2a
  // bypass (an attacker's <base> the model read as inert), so it is a cost, not
  // a defect. Recorded here so that a future "fix" has to argue with a test.
  const html = '<base href="https://cdn.example/"><meta http-equiv="refresh" content="0;url=/go">';
  assert.deepEqual(discrepancy(html, DOC), ['https://advertiser.example/go']);
  assert.deepEqual(detectMetaRefreshTargets(html, DOC), ['https://cdn.example/go']);
});

// (v) --- CAP BOUNDARIES ------------------------------------------------------

function refreshTags(count, prefix) {
  let html = '';
  for (let i = 0; i < count; i += 1) {
    html += `<meta http-equiv="refresh" content="0;url=https://${prefix}${i}.example/">`;
  }
  return html;
}

test('refresh candidates are complete at the cap and flagged past it', () => {
  const atCap = extractCandidates(refreshTags(MAX_REFRESH_CANDIDATES, 'c'), DOC);
  assert.equal(atCap.urls.length, MAX_REFRESH_CANDIDATES);
  assert.equal(atCap.overCap, false);

  const overCap = extractCandidates(refreshTags(MAX_REFRESH_CANDIDATES + 1, 'c'), DOC);
  assert.equal(overCap.urls.length, MAX_REFRESH_CANDIDATES);
  assert.equal(overCap.overCap, true, 'a truncated candidate set that does not say so is a bypass');
});

test('base candidates are complete at the cap and flagged past it', () => {
  const bases = (count) => {
    let html = '';
    for (let i = 0; i < count; i += 1) html += `<base href="https://b${i}.example/">`;
    return `${html}<meta http-equiv="refresh" content="0;url=/x">`;
  };
  const atCap = extractCandidates(bases(MAX_BASE_CANDIDATES), DOC);
  assert.equal(atCap.bases.length, MAX_BASE_CANDIDATES);
  assert.equal(atCap.overCap, false);
  // Each base plus the document URL resolves the one relative destination.
  assert.equal(atCap.urls.length, MAX_BASE_CANDIDATES + 1);

  const overCap = extractCandidates(bases(MAX_BASE_CANDIDATES + 1), DOC);
  assert.equal(overCap.bases.length, MAX_BASE_CANDIDATES);
  assert.equal(overCap.overCap, true);
});

// --- The contract itself -----------------------------------------------------

test('candidates carry the provenance a reviewer triages with', () => {
  const html = '<p>hello</p><!--<meta http-equiv="refresh" content="0;url=https://hidden.example/x">-->';
  const union = extractCandidates(html, DOC);
  assert.equal(union.urls.length, 1);
  const [candidate] = union.refreshes;
  assert.equal(candidate.url, 'https://hidden.example/x');
  assert.equal(candidate.raw, 'https://hidden.example/x');
  assert.equal(candidate.viaBase, null, 'null viaBase means the document URL');
  assert.equal(html.slice(candidate.offset, candidate.offset + 5), '<meta',
    'offset must point at the < that opens the tag');
  assert.ok(candidate.snippet.startsWith('<meta http-equiv="refresh"'));
});

test('a long tag is reported with a capped snippet', () => {
  const html = `<meta name="${'x'.repeat(500)}" http-equiv="refresh" content="0;url=/x">`;
  const [candidate] = extractCandidates(html, DOC).refreshes;
  assert.ok(candidate.snippet.length <= 210, `snippet was ${candidate.snippet.length} chars`);
  assert.ok(candidate.snippet.endsWith('…'), 'a truncated snippet says so');
});

test('non-http candidates stay in the union', () => {
  // Dropping these before the comparison would under-approximate: a javascript:
  // refresh hiding in a CDATA section is a strong signal, and the scheme filter
  // belongs where URLs are handed to the feeds, not here.
  const html = '<svg><![CDATA[><meta http-equiv="refresh" content="0;url=javascript:alert(1)">]]></svg>';
  assert.deepEqual(extractCandidates(html, DOC).urls, ['javascript:alert(1)']);
});

test('an unterminated trailing tag still yields its candidate', () => {
  // A browser never emits this tag, so carrying it is pure over-approximation —
  // and the model's `break` on the same condition is what a page would abuse to
  // hide everything after it.
  const html = '<meta http-equiv=refresh content=0;url=https://cut.example/x';
  assert.deepEqual(extractCandidates(html, DOC).urls, ['https://cut.example/x']);
});

test('a stray unterminated tag does not blind the scan to what follows', () => {
  const html = '<base href="oops><meta http-equiv="refresh" content="0;url=https://after.example/x">';
  assert.ok(extractCandidates(html, DOC).urls.includes('https://after.example/x'));
});

test('an empty or missing body yields an empty candidate set', () => {
  for (const body of ['', null, undefined]) {
    const union = extractCandidates(body, DOC);
    assert.deepEqual(union.urls, []);
    assert.deepEqual(union.bases, []);
    assert.equal(union.overCap, false);
  }
});

test('a NUL inside an attribute value becomes U+FFFD, and BOTH spellings are carried', () => {
  // Per the attribute value states a U+0000 in a value is an
  // unexpected-null-character parse error and a U+FFFD REPLACEMENT CHARACTER is
  // appended in its place. Keeping the raw byte spells a different URL than the
  // one a visitor opens at every position that survives URL parsing, and a
  // TRAILING NUL disappears entirely, because the URL parser strips trailing C0
  // controls and U+FFFD is not one. Both readings go in the union.
  const cases = [
    ['https://evil.example/x\u0000y', 'https://evil.example/x%EF%BF%BDy', 'https://evil.example/x%00y'],
    ['https://evil.example/x\u0000', 'https://evil.example/x%EF%BF%BD', 'https://evil.example/x'],
    ['https://u\u0000p@evil.example/', 'https://u%EF%BF%BDp@evil.example/', 'https://u%00p@evil.example/'],
    ['htt\u0000ps://evil.example/',
      'https://advertiser.example/htt%EF%BF%BDps://evil.example/',
      'https://advertiser.example/htt%00ps://evil.example/'],
  ];
  for (const [raw, browserUrl, rawUrl] of cases) {
    const { urls } = extractCandidates(`<meta http-equiv="refresh" content="0;url=${raw}">`, DOC);
    assert.ok(urls.includes(browserUrl),
      `the destination a browser opens is missing for ${JSON.stringify(raw)}: ${JSON.stringify(urls)}`);
    assert.ok(urls.includes(rawUrl),
      `the undecoded reading must still be carried for ${JSON.stringify(raw)}: ${JSON.stringify(urls)}`);
  }
});

test('a NUL in the tag name still means the tag is not <meta>', () => {
  // The replacement happens INSIDE the name, so `<met\0a>` tokenizes as
  // `met�a` — not `meta` to a browser and not `meta` here. That is what
  // makes the union's literal-byte scan a sound over-approximation, so it has to
  // survive the replacement rule rather than be undone by it.
  for (const html of [
    '<met\u0000a http-equiv="refresh" content="0;url=/x">',
    '<meta\u0000 http-equiv="refresh" content="0;url=/x">',
  ]) {
    assert.deepEqual(extractCandidates(html, DOC).urls, []);
  }
});

test('a trailing NBSP in a refresh URL is not a discrepancy on an honest page', () => {
  // The shared declarative refresh steps hand urlString to the URL parser with
  // no trailing-whitespace strip anywhere in the algorithm, and the URL parser
  // strips only leading and trailing C0 controls and U+0020 SPACE. A CMS that
  // leaves an NBSP in the attribute therefore produces exactly ONE destination,
  // and the model has to agree with the union about it — String.prototype.trim
  // eats Unicode whitespace the URL parser keeps, which made an honest page look
  // like it was hiding a second destination.
  const html = '<meta http-equiv="refresh" content="0;url=https://shop.example/deal\u00a0">';
  const union = extractCandidates(html, DOC);
  const model = detectMetaRefreshTargets(html, DOC);
  assert.deepEqual(union.urls, ['https://shop.example/deal%C2%A0']);
  assert.deepEqual(model, ['https://shop.example/deal%C2%A0']);
  assert.deepEqual(union.urls.filter((u) => !model.includes(u)), [],
    'an honest page must produce no hidden-refresh-candidates WARN');

  // An ASCII trailing space IS stripped, by the URL parser itself, so that case
  // agreed before this change and has to still agree after it.
  const spaced = '<meta http-equiv="refresh" content="0;url=https://shop.example/deal ">';
  assert.deepEqual(extractCandidates(spaced, DOC).urls, ['https://shop.example/deal']);
  assert.deepEqual(detectMetaRefreshTargets(spaced, DOC), ['https://shop.example/deal']);
});
