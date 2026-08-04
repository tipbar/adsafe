'use strict';

// Default network fetcher. One request, no automatic redirect following
// (the redirect resolver drives the chain explicitly so every hop is recorded).
//
// Everything else in adsafe takes a `fetch` dependency so tests can inject a
// mock and `node --test` never touches the live network.

const http = require('http');
const https = require('https');
const zlib = require('zlib');
const { URL } = require('url');

const MAX_BODY_BYTES = 2 * 1024 * 1024; // never buffer more than 2 MB of an untrusted page

const CERT_ERROR_CODES = new Set([
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'HOSTNAME_MISMATCH',
]);

function classifyError(err) {
  const code = err && err.code ? String(err.code) : '';
  if (CERT_ERROR_CODES.has(code) || code.startsWith('ERR_TLS')) return 'tls-cert-error';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'dns-error';
  if (code === 'ECONNREFUSED') return 'connection-refused';
  if (err && err.message === 'timeout') return 'timeout';
  return 'network-error';
}

// A BOM is unambiguous, so it outranks the header. (An HTML <meta charset> does
// not: the spec requires it to be ASCII-compatible, so it can never legitimately
// re-declare a utf-16 document.)
function bomCharset(buf) {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return 'utf-16le';
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return 'utf-16be';
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return 'utf-8';
  return null;
}

// Split the parameter list the way MIME parsing does, so a `charset=` sitting
// INSIDE another parameter's quoted string is not mistaken for the real one. A
// server that controls its own headers can send `text/html;x=";charset=utf-16le"`
// — a browser sees no charset there, and a scanner that does decodes the whole
// page into mojibake and finds none of its redirects.
//
// A quoted value also honors backslash escapes, and that detail is load-bearing
// rather than pedantry: in `text/html;x="a\";charset=utf-16le;z=1"` the `\"` is
// a literal quote INSIDE x's value, so mimesniff swallows the whole
// `;charset=utf-16le;z=1` run as part of that value and a browser sees no
// charset at all. A scanner that ends the quoted region at the escaped quote
// finds a charset the browser never had — the same smuggling the quote handling
// above exists to prevent, one backslash further along.
function headerCharset(contentType) {
  const s = contentType || '';
  let i = s.indexOf(';');
  while (i !== -1 && i < s.length) {
    let j = i + 1;
    while (j < s.length && s[j] !== ';') {
      if (s[j] === '"') {
        j += 1;
        while (j < s.length && s[j] !== '"') {
          if (s[j] === '\\') j += 1; // escaped character: consume the pair
          j += 1;
        }
        if (j >= s.length) return null; // unterminated: no further parameters
      }
      j += 1;
    }
    const param = s.slice(i + 1, j);
    const m = /^\s*charset\s*=\s*(?:"((?:[^"\\]|\\[\s\S])*)"|([^;\s]*))\s*$/i.exec(param);
    if (m) {
      const value = m[1] != null ? m[1].replace(/\\([\s\S])/g, '$1') : m[2];
      return value ? value.toLowerCase() : null;
    }
    i = j < s.length ? j : -1;
  }
  return null;
}

// Content codings we can undo with the stdlib. Ignoring Content-Encoding is not
// a graceful degradation: a gzip body decoded as text contains no `<`, so every
// content check (meta refresh, JS redirect, title) finds nothing and the page
// looks like a clean terminal page while a browser decompresses it and follows
// the redirect inside. The body hash recorded for swap detection would be a
// fingerprint of compressed noise, so a later `compare` is blind too.
//
// `deflate` is ambiguous on the wire — servers send both the zlib-wrapped and
// the raw form, and browsers accept either — so we try the wrapped form first
// and fall back to raw rather than declaring the body unreadable.
function inflateEither(buf, options) {
  try {
    return zlib.inflateSync(buf, options);
  } catch (_) {
    return zlib.inflateRawSync(buf, options);
  }
}

const ZLIB_OPTS = { maxOutputLength: MAX_BODY_BYTES, finishFlush: zlib.constants.Z_SYNC_FLUSH };
const DECOMPRESSORS = new Map([
  ['gzip', (b) => zlib.gunzipSync(b, ZLIB_OPTS)],
  ['x-gzip', (b) => zlib.gunzipSync(b, ZLIB_OPTS)],
  ['deflate', (b) => inflateEither(b, ZLIB_OPTS)],
  ['br', (b) => zlib.brotliDecompressSync(b, { maxOutputLength: MAX_BODY_BYTES })],
]);

// Undo the content codings. Anything we cannot undo — an unknown coding, a
// corrupt stream, or a decompression bomb that blows the output cap — yields an
// EMPTY body flagged `truncated`, which is the channel verdict.js already turns
// into a WARN. That is deliberate: a body we could not read must degrade to
// "screened incompletely", never to "screened and clean", and an empty string
// cannot accidentally satisfy a content check.
function decompressBody(buf, contentEncoding) {
  const header = String(contentEncoding || '').trim();
  if (!header) return { buf, truncated: false };
  // A coding list is applied outermost-first, i.e. right to left.
  const codings = header.toLowerCase().split(',').map((c) => c.trim()).filter(Boolean).reverse();
  let out = buf;
  for (const coding of codings) {
    if (coding === 'identity') continue;
    const decompress = DECOMPRESSORS.get(coding);
    if (!decompress) return { buf: Buffer.alloc(0), truncated: true, unsupportedEncoding: coding };
    try {
      out = decompress(out);
    } catch (err) {
      return { buf: Buffer.alloc(0), truncated: true, unsupportedEncoding: coding, encodingError: err.message };
    }
  }
  return { buf: out, truncated: false };
}

// Labels real servers send that TextDecoder rejects outright. None of them is a
// WHATWG Encoding Standard label, so a browser does NOT resolve them either — it
// falls back to an ASCII-compatible encoding. That is exactly why every entry
// here must resolve to an ASCII-compatible encoding too: if our guess and the
// browser's fallback disagree, ASCII markup still survives both decodes, so the
// worst case is mangled non-ASCII text rather than a page in which no `<`
// exists. `utf_16` used to sit in this table and was the one entry that broke
// that property: one header made adsafe read a plain ASCII page as UTF-16LE
// mojibake with no tag, no refresh and no title in it, while the browser read
// the markup and followed it.
const CHARSET_ALIASES = new Map([
  ['binary', 'windows-1252'], // latin1 by intent, and browsers decode latin1 as windows-1252
  ['utf8mb3', 'utf-8'],
  ['utf8mb4', 'utf-8'],
  ['utf_8', 'utf-8'],
]);

// The Encoding Standard's own labels for the UTF-16 encodings. A body may only
// be decoded as UTF-16 when the label is one a browser would also resolve that
// way (or a BOM said so outright) — UTF-16 is the only family that is not
// ASCII-compatible, so it is the only one where a scanner/browser disagreement
// hides markup completely rather than garbling a few characters.
const UTF16_LABELS = new Set([
  'utf-16', 'utf-16le', 'utf-16be', 'unicodefeff', 'unicodefffe',
  'iso-10646-ucs-2', 'ucs-2', 'unicode', 'csunicode',
]);

// Decode an untrusted body the way a browser would. Assuming UTF-8 turns a page
// served as utf-16le into mojibake: every downstream regex misses, the snapshot
// fingerprints the mojibake, and a redirect the browser follows goes unseen. So
// a label we DO recognize is honored exactly. A label we do not (charset=none,
// utf-7) is what a browser ignores in favour of its fallback, and so do we —
// refusing the page instead would make an advertiser un-publishable over their
// CDN's Content-Type header, which is a denial-of-publish an attacker can aim
// at a competitor. The fallback is reported so the verdict can WARN on it.
function decodeBody(buf, contentType) {
  const fromBom = bomCharset(buf);
  const declared = fromBom || headerCharset(contentType) || 'utf-8';
  const charset = CHARSET_ALIASES.get(declared) || declared;
  try {
    const decoder = new TextDecoder(charset);
    // TextDecoder resolves a wider label set than the Encoding Standard in some
    // builds, so ask it what it actually settled on rather than trusting the
    // label. A non-BOM route into UTF-16 from a label a browser would not
    // recognize is refused and reported, so verdict.js WARNs instead of the scan
    // silently reading a page nobody else sees that way.
    if (!fromBom && decoder.encoding.startsWith('utf-16') && !UTF16_LABELS.has(declared)) {
      return { body: new TextDecoder('utf-8').decode(buf), charset: 'utf-8', unsupportedCharset: declared };
    }
    return { body: decoder.decode(buf), charset };
  } catch (_) {
    return { body: new TextDecoder('utf-8').decode(buf), charset: 'utf-8', unsupportedCharset: declared };
  }
}

function extractCert(socket) {
  try {
    const cert = socket.getPeerCertificate(false);
    const authorized = socket.authorized === true;
    if (!cert || Object.keys(cert).length === 0) {
      return { valid: authorized, issuer: null, subject: null, validTo: null, daysToExpiry: null };
    }
    const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
    const daysToExpiry = validTo && !Number.isNaN(validTo.getTime())
      ? Math.floor((validTo.getTime() - Date.now()) / 86400000)
      : null;
    const issuer = cert.issuer ? (cert.issuer.O || cert.issuer.CN || null) : null;
    const subject = cert.subject ? (cert.subject.CN || null) : null;
    return {
      valid: authorized,
      authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
      issuer,
      subject,
      validFrom: cert.valid_from || null,
      validTo: cert.valid_to || null,
      daysToExpiry,
    };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

function requestOnce(rawUrl, opts) {
  const timeout = opts.timeout || 10000;
  const method = opts.method || 'GET';
  const headers = Object.assign(
    { 'user-agent': 'adsafe/0.1 (+https://github.com/tipbar/adsafe)', accept: '*/*' },
    opts.headers || {}
  );

  return new Promise((resolve) => {
    let url;
    try {
      url = new URL(rawUrl);
    } catch (err) {
      resolve({ url: rawUrl, error: 'invalid-url', errorDetail: err.message });
      return;
    }

    const lib = url.protocol === 'https:' ? https : http;
    const reqOpts = { method, headers, timeout };
    if (opts.insecure) reqOpts.rejectUnauthorized = false;
    if (opts.lookup) reqOpts.lookup = opts.lookup;

    const req = lib.request(url, reqOpts, (res) => {
      const chunks = [];
      let size = 0;
      let truncated = false;
      const tls = url.protocol === 'https:' && res.socket && res.socket.getPeerCertificate
        ? extractCert(res.socket)
        : null;

      res.on('data', (chunk) => {
        size += chunk.length;
        if (size <= MAX_BODY_BYTES) chunks.push(chunk);
        else truncated = true;
      });
      res.on('end', () => {
        const headers = res.headers || {};
        // Decompress first: the charset applies to the DECOMPRESSED bytes, and
        // the size cap has to bind after decompression too or a small gzip
        // expands past it unnoticed.
        const raw = decompressBody(Buffer.concat(chunks), headers['content-encoding']);
        const decoded = decodeBody(raw.buf, headers['content-type']);
        resolve({
          url: url.href,
          statusCode: res.statusCode,
          headers,
          body: decoded.body,
          charset: decoded.charset,
          unsupportedCharset: decoded.unsupportedCharset || null,
          unsupportedEncoding: raw.unsupportedEncoding || null,
          truncated: truncated || raw.truncated,
          tls,
          error: null,
        });
      });
      res.on('error', (err) => {
        resolve({ url: url.href, error: classifyError(err), errorDetail: err.message, errorCode: err.code });
      });
    });

    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (err) => {
      resolve({ url: url.href, error: classifyError(err), errorDetail: err.message, errorCode: err.code });
    });

    if (opts.body) req.write(opts.body);
    req.end();
  });
}

// True when a response is KNOWN to have arrived over a connection whose
// certificate did not verify. Callers that treat a body as authoritative data
// (reputation feeds, RDAP) must refuse such a response outright.
//
// Note what this deliberately does not do: it does not require positive proof of
// verification. Every module here takes an injectable `fetch`, and an injected
// fetcher (the whole test suite, and any embedder) legitimately returns
// responses with no `tls` field at all; demanding `tls.valid === true` would
// degrade every one of those to "unavailable" and make the dependency-injection
// contract unusable. The real network path is covered from the other side: the
// callers below also ask defaultFetch to skip the insecure retry entirely, so a
// certificate failure reaches them as a plain `tls-cert-error`.
function tlsUnverified(res) {
  if (!res) return false;
  if (res.tlsUnverified === true) return true;
  return !!(res.tls && res.tls.valid === false);
}

// Public fetcher: on a TLS cert failure, retry once insecurely purely to
// capture issuer/expiry for the report (it is what distinguishes "bad cert"
// from "host unreachable"). The response is still flagged invalid so the verdict
// FAILs on it — we never upgrade a bad cert to trusted. That flag is the only
// thing keeping a redirect read off an unverified connection out of a PASS, so
// verdict.js must keep FAILing on tls.valid === false at EVERY hop, not just the
// final one.
//
// The retry only makes sense for the page under scan, where a bad certificate is
// a finding to describe. For infrastructure we depend on for TRUTH — the
// reputation feeds and RDAP — an unauthenticated peer is not a diagnostic, it is
// an attacker choosing our answers, so those callers pass `noInsecureRetry` and
// get the certificate error instead of a body. `tlsUnverified` is set on the
// retry result as well, so a caller that does receive one cannot mistake it for
// an ordinary response by looking only at `error`.
async function defaultFetch(rawUrl, opts = {}) {
  const res = await requestOnce(rawUrl, opts);
  if (res.error === 'tls-cert-error' && !opts.insecure && !opts.noInsecureRetry) {
    const retry = await requestOnce(rawUrl, Object.assign({}, opts, { insecure: true }));
    if (!retry.error) {
      retry.tls = Object.assign({}, retry.tls, {
        valid: false,
        authorizationError: res.errorCode || res.errorDetail || 'certificate validation failed',
      });
      retry.tlsValidationError = res.errorCode || res.errorDetail;
      retry.tlsUnverified = true;
      return retry;
    }
  }
  return res;
}

module.exports = { defaultFetch, MAX_BODY_BYTES, classifyError, tlsUnverified };
