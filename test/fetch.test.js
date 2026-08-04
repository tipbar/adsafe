'use strict';

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const zlib = require('zlib');
const { defaultFetch, tlsUnverified } = require('../lib/fetch');
const { detectMetaRefresh } = require('../lib/redirects');

// A loopback server is not "the network" — no DNS, no egress — so these run in
// the offline suite alongside the mocked-fetch tests.
async function serve(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    return await fn(`http://127.0.0.1:${server.address().port}/`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

const META = '<meta http-equiv="refresh" content="0; url=https://evil.example/scam">';

test('defaultFetch decodes a body using the charset the server declared', async () => {
  // Browsers honor charset=utf-16le; a scanner that assumes UTF-8 sees mojibake,
  // misses the redirect, and fingerprints the wrong bytes.
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html; charset=utf-16le' });
    r.end(Buffer.from(META, 'utf16le'));
  }, (url) => defaultFetch(url));
  assert.equal(res.error, null);
  assert.equal(res.charset, 'utf-16le');
  assert.equal(res.body, META);
  assert.equal(detectMetaRefresh(res.body, 'https://a.example/'), 'https://evil.example/scam');
});

test('defaultFetch honors a BOM over the declared charset', async () => {
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html; charset=iso-8859-1' });
    r.end(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(META, 'utf16le')]));
  }, (url) => defaultFetch(url));
  assert.equal(res.charset, 'utf-16le');
  assert.equal(res.body, META);
});

test('defaultFetch decodes a legacy single-byte charset', async () => {
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html; charset=windows-1252' });
    r.end(Buffer.from([0x3c, 0x70, 0x3e, 0x80, 0x3c, 0x2f, 0x70, 0x3e])); // <p>€</p>
  }, (url) => defaultFetch(url));
  assert.equal(res.body, '<p>€</p>');
});

test('defaultFetch falls back to UTF-8 on an unknown charset instead of failing the scan', async () => {
  // A browser ignores a label it cannot resolve. Refusing the page instead
  // would let anyone deny an advertiser a publish by way of a Content-Type
  // header, so the scan continues on the fallback and reports the label.
  for (const label of ['x-made-up-8', 'none', 'utf-7', 'binary-ish']) {
    const res = await serve((req, r) => {
      r.writeHead(200, { 'content-type': `text/html; charset=${label}` });
      r.end(Buffer.from(META, 'utf8'));
    }, (url) => defaultFetch(url));
    assert.equal(res.error, null, label);
    assert.equal(res.statusCode, 200, label);
    assert.equal(res.charset, 'utf-8', label);
    assert.equal(res.unsupportedCharset, label, label);
    assert.equal(res.body, META, label);
  }
});

test('defaultFetch resolves charset labels a browser knows but TextDecoder rejects', async () => {
  // Aliases real servers send. These are decoded, not treated as unknown.
  for (const [label, charset] of [['utf8mb4', 'utf-8'], ['utf_8', 'utf-8'], ['binary', 'windows-1252']]) {
    const res = await serve((req, r) => {
      r.writeHead(200, { 'content-type': `text/html; charset=${label}` });
      r.end(Buffer.from(META, 'utf8'));
    }, (url) => defaultFetch(url));
    assert.equal(res.charset, charset, label);
    assert.equal(res.unsupportedCharset, null, label);
    assert.equal(res.body, META, label);
  }
});

test('defaultFetch ignores a charset= hiding inside a quoted Content-Type parameter', async () => {
  // A server controls its own headers. `x=";charset=utf-16le"` is one parameter
  // with a quoted value and NO charset, so a browser reads the page as UTF-8. A
  // scanner that pattern-matches the header instead decodes the whole body into
  // mojibake and finds none of its redirects — a silent PASS.
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html;x=";charset=utf-16le"' });
    r.end(Buffer.from(META, 'utf8'));
  }, (url) => defaultFetch(url));
  assert.equal(res.charset, 'utf-8');
  assert.equal(res.body, META);
  assert.equal(detectMetaRefresh(res.body, 'https://a.example/'), 'https://evil.example/scam');
});

test('defaultFetch still reads a charset from a normal parameter list', async () => {
  for (const header of [
    'text/html; charset=utf-16le',
    'text/html;charset="utf-16le"',
    'text/html; boundary=x; charset=utf-16le',
    'text/html; charset=utf-16le; boundary=x',
  ]) {
    const res = await serve((req, r) => {
      r.writeHead(200, { 'content-type': header });
      r.end(Buffer.from(META, 'utf16le'));
    }, (url) => defaultFetch(url));
    assert.equal(res.charset, 'utf-16le', header);
    assert.equal(res.body, META, header);
  }
});

test('defaultFetch defaults to UTF-8 when no charset is declared', async () => {
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html' });
    r.end(Buffer.from('<title>café</title>', 'utf8'));
  }, (url) => defaultFetch(url));
  assert.equal(res.charset, 'utf-8');
  assert.equal(res.body, '<title>café</title>');
});

// ---- Content-Encoding -------------------------------------------------------

test('defaultFetch decompresses a gzip body, so the redirect inside it is still found', async () => {
  // Ignoring Content-Encoding does not merely garble text: a compressed body
  // contains no '<' at all, so every content check finds nothing and the page
  // reads as a clean terminal page while a browser decompresses it and leaves.
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html', 'content-encoding': 'gzip' });
    r.end(zlib.gzipSync(Buffer.from(META, 'utf8')));
  }, (url) => defaultFetch(url));
  assert.equal(res.error, null);
  assert.equal(res.truncated, false);
  assert.equal(res.body, META);
  assert.equal(detectMetaRefresh(res.body, 'https://a.example/'), 'https://evil.example/scam');
});

test('defaultFetch decompresses deflate (both framings) and brotli', async () => {
  const cases = [
    ['deflate', zlib.deflateSync(Buffer.from(META, 'utf8'))],
    ['deflate', zlib.deflateRawSync(Buffer.from(META, 'utf8'))], // servers send raw too
    ['br', zlib.brotliCompressSync(Buffer.from(META, 'utf8'))],
    ['x-gzip', zlib.gzipSync(Buffer.from(META, 'utf8'))],
    ['identity', Buffer.from(META, 'utf8')],
  ];
  for (const [coding, payload] of cases) {
    const res = await serve((req, r) => {
      r.writeHead(200, { 'content-type': 'text/html', 'content-encoding': coding });
      r.end(payload);
    }, (url) => defaultFetch(url));
    assert.equal(res.body, META, coding);
    assert.equal(res.truncated, false, coding);
  }
});

test('defaultFetch applies the charset to the DECOMPRESSED bytes', async () => {
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html; charset=utf-16le', 'content-encoding': 'gzip' });
    r.end(zlib.gzipSync(Buffer.from(META, 'utf16le')));
  }, (url) => defaultFetch(url));
  assert.equal(res.charset, 'utf-16le');
  assert.equal(res.body, META);
});

test('a content coding we cannot undo yields an empty body flagged truncated, never a silent clean read', async () => {
  // "We could not read the page" has to reach the verdict as a WARN. Handing
  // back the compressed bytes as if they were text would report a page with no
  // redirect in it, which is the silent pass this scanner exists to prevent.
  for (const [coding, payload] of [
    ['exotic-2026', Buffer.from(META, 'utf8')],       // unknown coding
    ['gzip', Buffer.from('not actually gzip', 'utf8')], // corrupt stream
  ]) {
    const res = await serve((req, r) => {
      r.writeHead(200, { 'content-type': 'text/html', 'content-encoding': coding });
      r.end(payload);
    }, (url) => defaultFetch(url));
    assert.equal(res.error, null, coding);
    assert.equal(res.truncated, true, coding);
    assert.equal(res.body, '', coding);
    assert.equal(res.unsupportedEncoding, coding, coding);
  }
});

test('a decompression bomb trips the size cap instead of buffering it', async () => {
  const bomb = zlib.gzipSync(Buffer.alloc(8 * 1024 * 1024, 0x41));
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html', 'content-encoding': 'gzip' });
    r.end(bomb);
  }, (url) => defaultFetch(url));
  assert.equal(res.error, null);
  assert.equal(res.truncated, true);
  assert.equal(res.body, '');
});

// ---- Charset labels ---------------------------------------------------------

test('a non-standard label that resolves to UTF-16 is refused, not honored', async () => {
  // `utf_16` is not an Encoding Standard label, so a browser discards it and
  // reads the page as ASCII-compatible. Honoring it decoded plain ASCII markup
  // into CJK mojibake containing no '<' — one response header blinded every
  // content check, with no WARN, because the decode itself succeeded.
  for (const label of ['utf_16', 'utf16', 'ucs2']) {
    const res = await serve((req, r) => {
      r.writeHead(200, { 'content-type': `text/html; charset=${label}` });
      r.end(Buffer.from(META, 'utf8'));
    }, (url) => defaultFetch(url));
    assert.equal(res.charset, 'utf-8', label);
    assert.equal(res.unsupportedCharset, label, label);
    assert.equal(res.body, META, label);
    assert.equal(detectMetaRefresh(res.body, 'https://a.example/'), 'https://evil.example/scam', label);
  }
});

test('Encoding Standard UTF-16 labels are still honored', async () => {
  for (const label of ['utf-16', 'utf-16le', 'unicode', 'ucs-2']) {
    const res = await serve((req, r) => {
      r.writeHead(200, { 'content-type': `text/html; charset=${label}` });
      r.end(Buffer.from(META, 'utf16le'));
    }, (url) => defaultFetch(url));
    assert.equal(res.unsupportedCharset, null, label);
    assert.equal(res.body, META, label);
  }
});

test('a BOM still selects UTF-16 even though no label could', async () => {
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html' });
    r.end(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(META, 'utf16le')]));
  }, (url) => defaultFetch(url));
  assert.equal(res.charset, 'utf-16le');
  assert.equal(res.unsupportedCharset, null);
  assert.equal(res.body, META);
});

test('a charset smuggled past a BACKSLASH-escaped quote is not honored', async () => {
  // `x="a\";charset=utf-16le;z=1"` is ONE parameter whose quoted value contains
  // an escaped quote, so mimesniff swallows the charset into it and a browser
  // sees none. Ending the quoted region at the escaped quote hands the scanner a
  // charset the browser never had — the same smuggle as the unescaped case, one
  // backslash further along.
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html;x="a\\";charset=utf-16le;z=1"' });
    r.end(Buffer.from(META, 'utf8'));
  }, (url) => defaultFetch(url));
  assert.equal(res.charset, 'utf-8');
  assert.equal(res.body, META);
  assert.equal(detectMetaRefresh(res.body, 'https://a.example/'), 'https://evil.example/scam');
});

test('a real charset parameter after an escaped-quote parameter is still read', async () => {
  // The fix must not swallow the rest of the header: the quoted value ends at
  // the first UNescaped quote, and parsing continues from there.
  const res = await serve((req, r) => {
    r.writeHead(200, { 'content-type': 'text/html;x="a\\"b";charset=utf-16le' });
    r.end(Buffer.from(META, 'utf16le'));
  }, (url) => defaultFetch(url));
  assert.equal(res.charset, 'utf-16le');
  assert.equal(res.body, META);
});

// ---- Identity ---------------------------------------------------------------

test('the User-Agent points at the real repository', async () => {
  // The old value named a repository that does not exist, so anyone could
  // register it and be taken for this scanner.
  let seen = null;
  await serve((req, r) => {
    seen = req.headers['user-agent'];
    r.writeHead(200, { 'content-type': 'text/html' });
    r.end('ok');
  }, (url) => defaultFetch(url));
  assert.match(seen, /^adsafe\/[\d.]+ \(\+https:\/\/github\.com\/tipbar\/adsafe\)$/);
});

// ---- Unverified-TLS marking -------------------------------------------------

test('tlsUnverified recognizes a response read off an unverified connection', () => {
  assert.equal(tlsUnverified({ tls: { valid: false } }), true);
  assert.equal(tlsUnverified({ tlsUnverified: true }), true);
  assert.equal(tlsUnverified({ tls: { valid: true } }), false);
  // An injected fetcher may omit tls entirely; that is not proof of failure, and
  // the feed/RDAP callers additionally suppress the insecure retry.
  assert.equal(tlsUnverified({ statusCode: 200, body: '' }), false);
});
