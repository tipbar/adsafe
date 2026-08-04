'use strict';

// Redirect-chain resolution. Follows up to `maxRedirects` hops (HTTP 3xx and
// HTML <meta http-equiv="refresh">), recording every hop, and SSRF-guards each
// new URL before fetching it. Cloaking / bait-and-switch shows up here as a
// long or cross-domain chain, or an http hop in the middle of an https chain.

const { URL } = require('url');
const { assertSafeUrl, pinnedLookup } = require('./ssrf');
const { NAMED_CHARACTER_REFERENCES, MAX_IDENTIFIER_LENGTH } = require('./named-refs');

const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

function hostOf(rawUrl) {
  try {
    return new URL(rawUrl).hostname;
  } catch (_) {
    return null;
  }
}

// Whether a hop travels in the clear. Only the FIRST hop is ever the string a
// submitter handed us — every later one is a normalized `URL.href` — and a URL
// scheme is ASCII case-insensitive, with any leading C0 control or space
// stripped before it. So `HTTP://x/` and ` http://x/` are the same plaintext hop
// as `http://x/`, and a raw startsWith on the submitted string reads both as
// secure: the insecure-hop WARN that exists to catch a chain dropping out of TLS
// disappears and the scan comes back a clean PASS. Parse it, then ask.
function isInsecureUrl(rawUrl) {
  try {
    return new URL(rawUrl).protocol === 'http:';
  } catch (_) {
    // Unparseable here means the guard already refused this hop, so nothing
    // reads the flag — but answer on the side of "insecure" rather than
    // reporting a URL we could not understand as safely encrypted.
    return !/^[\s\x00-\x1f]*https:/i.test(rawUrl);
  }
}

// Registrable-domain comparison: treat sub.example.com and example.com as same
// site, but example.com and evil.com as cross-domain. A naive last-two-labels
// check is wrong for multi-label public suffixes (github.io, co.uk) and for
// deep multi-tenant hosts (s3.us-west-2.amazonaws.com), where it would call two
// different tenants "same site" and suppress a cross-domain WARN.
//
// This is a CURATED list, NOT a complete public-suffix list — we have zero deps
// by design. It is fail-closed-biased: when in doubt we prefer to treat two
// hosts as DIFFERENT sites (surface a cross-domain WARN) over collapsing them
// and hiding a bait-and-switch. Expand it as new multi-tenant hosts matter.
const MULTI_LABEL_SUFFIXES = new Set([
  // Multi-tenant app / hosting / tunnel platforms (each subdomain = a tenant).
  'github.io', 'gitlab.io', 'herokuapp.com', 'blogspot.com', 'netlify.app',
  'vercel.app', 'pages.dev', 'web.app', 'firebaseapp.com', 'workers.dev',
  'r2.dev', 'appspot.com', 'azurewebsites.net', 'cloudfront.net',
  'onrender.com', 'fly.dev', 'ngrok.io', 'ngrok-free.app', 'ngrok.app',
  // ccTLD second-levels.
  'co.uk', 'ac.uk', 'gov.uk', 'org.uk', 'com.au', 'co.jp', 'co.nz', 'com.br',
]);

// AWS S3 / regional endpoints carry a region label, so a static suffix list is
// impractical. Match them structurally: the public suffix runs from the s3
// service label (s3, s3-website, s3-<region>, s3.dualstack, ...) through
// amazonaws.com, so distinct buckets read as distinct sites. Returns the
// registrable domain (bucket + suffix) or null if not an S3-style host.
function registrableAmazonaws(p) {
  const n = p.length;
  if (n < 3 || p[n - 1] !== 'com' || p[n - 2] !== 'amazonaws') return null;
  for (let i = 0; i < n - 2; i++) {
    if (/^s3(-|$)/.test(p[i])) {
      // i === 0: bare regional endpoint with no bucket label -> whole host.
      // Otherwise the label just above s3 is the bucket (the registrable id).
      return i === 0 ? p.join('.') : p.slice(i - 1).join('.');
    }
  }
  return null; // non-S3 amazonaws host (execute-api, elb, ...) -> default rule.
}

function registrable(host) {
  const p = host.split('.').filter(Boolean);
  if (p.length <= 2) return host;

  const aws = registrableAmazonaws(p);
  if (aws) return aws;

  // Longest-suffix-wins: check the longest candidate suffix first so a more
  // specific entry (e.g. github.io) is preferred over any shorter one.
  for (let n = p.length - 1; n >= 2; n--) {
    if (MULTI_LABEL_SUFFIXES.has(p.slice(-n).join('.'))) {
      return p.slice(-(n + 1)).join('.'); // one label above the matched suffix
    }
  }
  return p.slice(-2).join('.');
}

function sameSite(a, b) {
  if (a === b) return true;
  if (!a || !b) return false;
  return registrable(a) === registrable(b);
}

// Elements whose content a browser reads as raw text, not markup: a
// <meta refresh> inside one is inert. Comments are the same. Deciding which
// bytes are inert is a security boundary in BOTH directions — treat too little
// as inert and a decoy in a comment gets screened instead of the real
// destination; treat too much as inert and the real <meta refresh> disappears
// and we screen the landing page while the browser leaves for somewhere else.
// So the boundaries below are the tokenizer's, not a regex's approximation of
// them, and the document is walked once, left to right, to find them.
const RAW_TEXT_ELEMENTS = new Set([
  'script', 'style', 'textarea', 'title', 'noscript', 'iframe',
  'xmp', 'noframes', 'noembed', 'plaintext',
]);

function isWhitespace(ch) {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\f' || ch === '\r';
}

function isAsciiAlpha(ch) {
  return ch != null && ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'));
}

// ASCII-case-insensitive compare of `name` against `s` at `at`. Never lowercase
// a whole document to do this: toLowerCase() changes a string's LENGTH on some
// code points (U+0130), silently desynchronizing every index taken from it.
function matchesName(s, at, name) {
  for (let i = 0; i < name.length; i++) {
    let c = s.charCodeAt(at + i);
    if (Number.isNaN(c)) return false;
    if (c >= 65 && c <= 90) c += 32;
    if (c !== name.charCodeAt(i)) return false;
  }
  return true;
}

function asciiLower(s) {
  return s.replace(/[A-Z]+/g, (m) => m.toLowerCase());
}

// U+0000 is not a character a browser ever keeps inside a tag. The tag name
// state, the attribute name state and all three attribute value states each say
// the same thing about it: "This is an unexpected-null-character parse error.
// Append a U+FFFD REPLACEMENT CHARACTER character to the current tag token's
// tag name / to the current attribute's name / to the current attribute's
// value." So a NUL is not dropped and it is not passed through — it becomes one
// specific character, and that character is part of the URL a visitor opens.
//
// Keeping the raw byte instead spells a different URL at every position that
// survives URL parsing: `…/x\0y` percent-encodes as `%00` where a browser sends
// `%EF%BF%BD`, and a TRAILING one vanishes entirely, because the URL parser
// strips trailing C0 controls and U+FFFD is not one. Both are destinations
// nobody screened.
//
// This does NOT resurrect `<met\0a>` as a meta tag: the replacement happens
// inside the name, so the name becomes `met�a`, which is not `meta` to a
// browser and not `meta` here either. That is the same reason the union's
// literal-byte scan is sound, and it is unchanged.
function replaceNulls(s) {
  return s.indexOf('\0') === -1 ? s : s.replace(/\0/g, '�');
}

// One tokenizer for a whole tag: its name, its attributes, and where it ends.
// These have to come from a single scan. Deciding the end of a tag by looking
// for quotes separately from reading the attributes means the two disagree
// about which bytes are inside the tag, and every disagreement puts a live
// <meta refresh> on the wrong side of the boundary.
//
// The rule a shortcut always gets wrong: a quote opens a value ONLY in value
// position. In attribute-name position it is part of the NAME, so `<p =">`
// ends at that '>' and everything after it is live markup; and inside an
// unquoted value a quote is just data, so `<a href=/x?a=b=">` ends there too.
// `end` is -1 when the tag never closes, which is a tag a browser never emits.
//
// `attrs` holds the values a browser tokenizes, i.e. with every NUL already
// replaced by U+FFFD. `nulValues` is null unless some value's raw bytes held a
// NUL, in which case it carries that value UNDECODED as well — the union wants
// both readings and the browser model wants only the first, so the two are kept
// apart here rather than each caller re-deriving one from the other.
function parseTag(s, start) {
  const n = s.length;
  let i = start + 1;
  if (s[i] === '/') i += 1;
  const nameFrom = i;
  while (i < n && !isWhitespace(s[i]) && s[i] !== '/' && s[i] !== '>') i += 1;
  const name = asciiLower(replaceNulls(s.slice(nameFrom, i)));
  const attrs = new Map();
  let nulValues = null;
  let selfClosing = false;

  while (i < n) {
    selfClosing = false;
    while (i < n && (isWhitespace(s[i]) || s[i] === '/')) {
      selfClosing = s[i] === '/'; // only a '/' immediately before '>' self-closes
      i += 1;
    }
    if (i >= n) break;
    if (s[i] === '>') return { name, attrs, nulValues, end: i, selfClosing };

    const attrFrom = i;
    if (s[i] === '=') i += 1; // an '=' here starts a NAME; it does not open a value
    while (i < n && !isWhitespace(s[i]) && s[i] !== '=' && s[i] !== '/' && s[i] !== '>') i += 1;
    const attrName = asciiLower(replaceNulls(s.slice(attrFrom, i)));

    while (i < n && isWhitespace(s[i])) i += 1;
    let value = '';
    if (s[i] === '=') {
      i += 1;
      while (i < n && isWhitespace(s[i])) i += 1;
      const quote = s[i];
      if (quote === '"' || quote === "'") {
        const close = s.indexOf(quote, i + 1);
        if (close === -1) return { name, attrs, nulValues, end: -1, selfClosing: false };
        value = s.slice(i + 1, close);
        i = close + 1;
      } else {
        const valueFrom = i;
        while (i < n && !isWhitespace(s[i]) && s[i] !== '>') i += 1;
        value = s.slice(valueFrom, i);
      }
    }
    if (attrName && !attrs.has(attrName)) { // first wins
      const tokenized = replaceNulls(value);
      attrs.set(attrName, tokenized);
      if (tokenized !== value) {
        if (nulValues == null) nulValues = new Map();
        nulValues.set(attrName, value);
      }
    }
  }
  return { name, attrs, nulValues, end: -1, selfClosing: false };
}

// Index just past the comment starting at `lt`. `<!-->` and `<!--->` close
// immediately (abrupt-closing-of-empty-comment) — the reason a regex looking
// only for '-->' eats the rest of the document — and '--!>' closes as well as
// '-->'. An unclosed comment runs to end of document, as it does in a browser.
function endOfComment(s, lt) {
  let i = lt + 4;
  if (s[i] === '>') return i + 1;
  if (s[i] === '-' && s[i + 1] === '>') return i + 2;
  while ((i = s.indexOf('--', i)) !== -1) {
    if (s[i + 2] === '>') return i + 3;
    if (s[i + 2] === '!' && s[i + 3] === '>') return i + 4;
    i += 1;
  }
  return s.length;
}

// After a tag name the tokenizer accepts whitespace, '/', or '>' — which is why
// `</script foo>` and `</script/>` both close a raw-text region. End of input is
// not a terminator: an end tag that never closes is never emitted.
function isTagTerminator(ch) {
  return ch === '>' || ch === '/' || isWhitespace(ch);
}

// Index of the '<' opening the end tag that closes a raw-text region, or -1 if
// the region runs to end of document.
function closeTagOf(s, from, name) {
  let i = from;
  while ((i = s.indexOf('</', i)) !== -1) {
    if (matchesName(s, i + 2, name) && isTagTerminator(s[i + 2 + name.length])) return i;
    i += 2;
  }
  return -1;
}

// <script> is the one raw-text element whose content has more than one state,
// and those states decide where the element ENDS. From script data, `<!--`
// enters the script-data-escaped states; from there a `<script` start tag
// (name terminated by whitespace, '/' or '>') enters script data DOUBLE escaped
// state, where `</script>` emits no end tag at all — it only returns the
// tokenizer to the single-escaped state. So the first `</script>` in
// `<script><!--<script></script>` does not close anything, and `-->` (a '>'
// after two dashes) returns to plain script data from either escaped state.
//
// Ending the region at that first `</script>` is not a conservatively-wrong
// guess. It strands the walk early: bytes the tokenizer is still reading as
// script text become live markup to us, so a decoy planted there is screened as
// the destination, and the element's real end tag is then read as a stray end
// tag, leaving the rest of the document parsed out of step with the browser.
// Returns the index of the '<' that opens the closing tag, or -1 for end of
// document. Only script has these states — title/textarea are RCDATA and style
// is RAWTEXT, neither of which recognizes '<!--' — so closeTagOf still serves
// every other raw-text element.
const SCRIPT_DATA = 0;
const SCRIPT_ESCAPED = 1;
const SCRIPT_DOUBLE_ESCAPED = 2;

function endOfScriptData(s, from) {
  const n = s.length;
  let state = SCRIPT_DATA;
  let i = from;
  while (i < n) {
    const ch = s[i];
    // Script data escaped dash dash state: a '>' preceded by two dashes leaves
    // the escaped states for plain script data.
    if (ch === '-' && state !== SCRIPT_DATA && s[i + 1] === '-' && s[i + 2] === '>') {
      state = SCRIPT_DATA;
      i += 3;
      continue;
    }
    if (ch === '<') {
      if (s[i + 1] === '/' && matchesName(s, i + 2, 'script') && isTagTerminator(s[i + 8])) {
        if (state !== SCRIPT_DOUBLE_ESCAPED) return i;
        state = SCRIPT_ESCAPED; // script data double escape end: still inside
        i += 8;
        continue;
      }
      // A `<script` start tag is only meaningful in the escaped state; in plain
      // script data the '<' goes straight back to script data, and in the
      // double-escaped state a '<' followed by a letter does the same.
      if (state === SCRIPT_ESCAPED && matchesName(s, i + 1, 'script') && isTagTerminator(s[i + 7])) {
        state = SCRIPT_DOUBLE_ESCAPED;
        i += 7;
        continue;
      }
      if (state === SCRIPT_DATA && s[i + 1] === '!' && s[i + 2] === '-' && s[i + 3] === '-') {
        state = SCRIPT_ESCAPED;
        i += 4;
        continue;
      }
    }
    i += 1;
  }
  return -1;
}

// Inside <svg> / <math> the tree builder never switches to raw text, so <title>,
// <style>, <iframe> and the rest are ordinary elements there and their content
// IS markup. Treating them as inert inside foreign content hides a live tag, so
// the raw-text rule is suspended there. <meta> is on the foreign-content
// breakout list — it pops back out to HTML — so seeing one ends foreign content.
const FOREIGN_ROOTS = new Set(['svg', 'math']);

// The single pass. Returns the attributes of every <meta> a browser parses as
// markup AND acts on (each with the document base in force where it appears)
// and the raw text of every <script> region, in document order.
//
// THIS IS NOT THE SECURITY BOUNDARY. `extractCandidates` below is. Everything
// this walk decides — which region is inert, which <base> is in force, where a
// raw-text element ends — is a tree-construction question answered here with two
// integers, and four rounds of careful, spec-cited fixes each produced a fresh
// page that a browser navigates away from and this walk called clean. What it is
// for now is choosing which URL to FETCH next and what to put in the report; a
// mistake in it makes the reported chain inaccurate, and the union extractor is
// what keeps that from also making the verdict wrong. Improve it freely. Do not
// let anything hang off it that decides PASS.
function scanMarkup(html, documentUrl) {
  const metas = [];
  const scriptText = [];
  const n = html.length;
  let base = null;
  let foreignDepth = 0;
  let templateDepth = 0;
  let i = 0;

  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt === -1) break;
    const next = html[lt + 1];

    if (html.startsWith('<!--', lt)) {
      i = endOfComment(html, lt);
      continue;
    }
    // A CDATA section is the one markup declaration that is not a bogus
    // comment. When the adjusted current node is a foreign element the
    // tokenizer enters the CDATA section state on `<![CDATA[` and emits
    // everything up to `]]>` as CHARACTER tokens, so a <meta refresh> in there
    // is text a browser only ever paints. Following it means screening a decoy
    // while the visitor stays on the page the CDATA was hiding. The bracketed
    // literal is matched case-SENSITIVELY (unlike DOCTYPE, which the spec
    // matches ASCII case-insensitively), so `<![cdata[` is not a CDATA section
    // and falls through to the bogus-comment rule below — as it does in a
    // browser. In HTML content the same bytes really are a bogus comment ending
    // at the first '>', which is what that rule already does.
    if (foreignDepth > 0 && html.startsWith('<![CDATA[', lt)) {
      const close = html.indexOf(']]>', lt + 9);
      i = close === -1 ? n : close + 3; // unclosed: character data to end of input
      continue;
    }
    // A markup declaration (<!DOCTYPE, and <![CDATA[ outside foreign content), a
    // processing-instruction-like `<?…`, and an end tag with no name are all
    // consumed as a bogus comment, as far as the first '>', and are never markup
    // we read.
    if (next === '!' || next === '?' || (next === '/' && !isAsciiAlpha(html[lt + 2]))) {
      const gt = html.indexOf('>', lt);
      if (gt === -1) break;
      i = gt + 1;
      continue;
    }
    const isEndTag = next === '/';
    if (!isAsciiAlpha(isEndTag ? html[lt + 2] : next)) {
      i = lt + 1; // a bare '<' is text, not a tag
      continue;
    }

    const tag = parseTag(html, lt);
    if (tag.end === -1) break; // nothing after an unterminated tag is markup
    i = tag.end + 1;

    if (isEndTag) {
      // A </template> closes only a template we are actually inside; a stray one
      // is ignored, as the "in template" insertion mode ignores it when there is
      // no template element in the stack of open elements.
      if (tag.name === 'template' && templateDepth > 0) templateDepth -= 1;
      else if (FOREIGN_ROOTS.has(tag.name) && foreignDepth > 0) foreignDepth -= 1;
      continue;
    }
    if (tag.name === 'meta') {
      foreignDepth = 0; // breakout: this <meta> is HTML wherever it appeared
      // Template contents are parsed into the template's content
      // DocumentFragment, which belongs to an inert template document with no
      // browsing context and is never rendered. The shared declarative refresh
      // steps run when a meta element is inserted into a DOCUMENT whose browsing
      // context is non-null, so a <meta refresh> in there does nothing at all
      // until something clones it into a real document. The tag is still
      // tokenized as ordinary markup — which is why the walk keeps running
      // straight through it — it is only its EFFECT that is inert.
      if (templateDepth === 0) metas.push({ attrs: tag.attrs, base });
      continue;
    }
    // A <base href> sets the document base only when it is an HTML <base> in the
    // document itself. `base` is not on the foreign-content breakout list, so one
    // seen inside <svg>/<math> is an SVG/MathML element that merely shares the
    // name and sets nothing; one inside a <template> belongs to the fragment.
    // Honoring either re-points every later relative refresh at an origin the
    // browser never resolves against — we would screen a page on the attacker's
    // host while the visitor goes to the advertiser's, or the reverse. The
    // first-wins rule is unchanged, and an inert <base> must not consume it.
    if (tag.name === 'base' && foreignDepth === 0 && templateDepth === 0
      && base == null && tag.attrs.has('href')) {
      base = resolveUrl(decodeCharRefs(tag.attrs.get('href')), documentUrl);
    }
    // <template> is in neither RAW_TEXT_ELEMENTS nor FOREIGN_ROOTS, so its
    // contents are tokenized as ordinary markup and the walk has to keep running
    // through them to find the matching </template>. Templates nest, so this is a
    // depth and not a flag. Inside foreign content it is a different element
    // entirely: `template` is not on the breakout list either, so <svg><template>
    // is an SVG element that happens to share the name, its children are live
    // foreign content, and a <meta refresh> among them breaks out to HTML and IS
    // honored. Treating those as inert would hide a real redirect, so only an
    // HTML <template> opens an inert region. The self-closing flag is ignored on
    // HTML elements, so <template/> opens one too.
    if (tag.name === 'template') {
      if (templateDepth > 0 || foreignDepth === 0) templateDepth += 1;
      continue;
    }
    if (FOREIGN_ROOTS.has(tag.name)) {
      if (!tag.selfClosing) foreignDepth += 1;
      continue;
    }
    if (foreignDepth > 0 || !RAW_TEXT_ELEMENTS.has(tag.name)) continue;
    if (tag.name === 'plaintext') break; // has no end tag: the rest is text

    const close = tag.name === 'script'
      ? endOfScriptData(html, i)
      : closeTagOf(html, i, tag.name);
    if (tag.name === 'script') scriptText.push(html.slice(i, close === -1 ? n : close));
    if (close === -1) break;
    const closeTag = parseTag(html, close);
    if (closeTag.end === -1) break;
    i = closeTag.end + 1;
  }

  return { metas, scriptText };
}

// <meta> tags inside a run of plain text (a <script> body), where nothing is
// markup yet but the page may write it at runtime.
function metaTagsIn(text) {
  const found = [];
  let i = 0;
  while ((i = text.indexOf('<', i)) !== -1) {
    const after = text[i + 5];
    if (matchesName(text, i + 1, 'meta') && (after === '>' || after === '/' || isWhitespace(after))) {
      const tag = parseTag(text, i);
      if (tag.end === -1) break;
      found.push(tag.attrs);
      i = tag.end + 1;
    } else {
      i += 1;
    }
  }
  return found;
}

// Named character references that produce an ASCII character. That is the whole
// set an attacker can build `refresh`, a scheme, or a grammar delimiter out of —
// no named reference produces an ASCII letter or digit, so forging the word
// "refresh" is only possible through the numeric forms, which are decoded in
// full. References that expand to non-ASCII are left alone: they cannot change
// how a value parses, only which non-ASCII bytes end up percent-encoded.
const NAMED_REFS = new Map(Object.entries({
  Tab: '\t', NewLine: '\n', excl: '!', quot: '"', QUOT: '"', num: '#', dollar: '$',
  percnt: '%', amp: '&', AMP: '&', apos: "'", lpar: '(', rpar: ')', ast: '*',
  midast: '*', plus: '+', comma: ',', period: '.', sol: '/', colon: ':', semi: ';',
  lt: '<', LT: '<', equals: '=', gt: '>', GT: '>', quest: '?', commat: '@',
  lsqb: '[', lbrack: '[', bsol: '\\', rsqb: ']', rbrack: ']', Hat: '^',
  lowbar: '_', UnderBar: '_', grave: '`', DiacriticalGrave: '`', lcub: '{',
  lbrace: '{', verbar: '|', vert: '|', VerticalLine: '|', rcub: '}', rbrace: '}',
}));

// The subset of the above a browser matches with NO trailing ';'. The named
// character reference state does maximal munch over the identifiers in the named
// references table, and for all but a short historical list those identifiers
// INCLUDE the ';' — `&amp`, `&lt`, `&gt`, `&quot` and their uppercase twins are
// the only ASCII-producing entries on the semicolon-less list. `&semi` with no
// ';' therefore matches no identifier at all and stays the literal text `&semi`,
// so decoding it would invent a delimiter the browser never sees: we would read
// a refresh directive out of a content="" that a browser reads as one
// unparseable string, follow it, and screen a decoy while the visitor stays put.
// Over-decoding here is a bypass in exactly the same way under-decoding is, so
// this set is the spec's list intersected with the map above — no wider, no
// narrower.
const SEMICOLONLESS_NAMED_REFS = new Set(['amp', 'AMP', 'lt', 'LT', 'gt', 'GT', 'quot', 'QUOT']);

// Nothing longer than the longest identifier can match, so the maximal-munch
// loop below never has to look further back than this.
const MAX_NAMED_REF_LEN = Math.max(...Array.from(NAMED_REFS.keys(), (k) => k.length));

function isAsciiDigit(ch) {
  return ch >= '0' && ch <= '9';
}

function isHexDigit(ch) {
  return isAsciiDigit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

function isAsciiAlnum(ch) {
  return isAsciiAlpha(ch) || (ch != null && isAsciiDigit(ch));
}

function codePointText(code) {
  if (!Number.isFinite(code) || code === 0 || code > 0x10ffff) return '�';
  if (code >= 0xd800 && code <= 0xdfff) return '�';
  return String.fromCodePoint(code);
}

// The character reference beginning at `at` (where s[at] is '&'), or null when
// the bytes there are not one a browser decodes. Returns the replacement text
// and the index just past everything the reference consumed.
function charRefAt(s, at) {
  if (s[at + 1] === '#') {
    // A numeric reference ends at its ';' when there is one and at the end of
    // the digit run when there is not: missing-semicolon-after-character-
    // reference is a PARSE ERROR, not a refusal to decode, and the legacy
    // attribute exception further down applies only to NAMED references. So
    // http-equiv="&#114efresh" really is `refresh` to a browser and really does
    // navigate — reading it raw is a whole-gate bypass. The digit run is
    // maximal, which is also why the hex form gives an attacker less than it
    // looks: in `&#x72efresh` the 'e' and 'f' are hex digits, so a browser reads
    // U+72EF and the value is not `refresh` for either of us.
    let i = at + 2;
    const hex = s[i] === 'x' || s[i] === 'X';
    if (hex) i += 1;
    const from = i;
    while (i < s.length && (hex ? isHexDigit(s[i]) : isAsciiDigit(s[i]))) i += 1;
    if (i === from) return null; // "&#" / "&#x" with no digits is literal text
    const code = parseInt(s.slice(from, i), hex ? 16 : 10);
    if (s[i] === ';') i += 1;
    return { text: codePointText(code), next: i };
  }

  // Named: maximal munch over the table, longest candidate first. The run a
  // browser matches against is ASCII alphanumeric, and every identifier we carry
  // is shorter than it is long, so walking down from the run length reproduces
  // "the longest identifier that matches" without a trie.
  let run = at + 1;
  while (run < s.length && isAsciiAlnum(s[run])) run += 1;
  for (let len = Math.min(run - at - 1, MAX_NAMED_REF_LEN); len >= 1; len -= 1) {
    const name = s.slice(at + 1, at + 1 + len);
    if (!NAMED_REFS.has(name)) continue;
    const after = s[at + 1 + len];
    if (after === ';') return { text: NAMED_REFS.get(name), next: at + len + 2 };
    // Without the ';' this identifier form does not exist, so keep looking for a
    // shorter one that does rather than decoding something a browser never would.
    if (!SEMICOLONLESS_NAMED_REFS.has(name)) continue;
    // The legacy attribute-value exception: with no ';', a browser flushes the
    // reference as literal text when the next code point is '=' or ASCII
    // alphanumeric. That single rule is what keeps `?a=1&amp=2` — an ordinary
    // query string on an honest advertiser's URL — from becoming `?a=1&=2` and
    // pointing the whole scan at a URL nobody serves. Anything else (`&amp&`,
    // `&lt<`, the end of the value) decodes.
    if (after === '=' || isAsciiAlnum(after)) return null;
    return { text: NAMED_REFS.get(name), next: at + 1 + len };
  }
  return null;
}

// A browser decodes character references in attribute values. Reading them raw
// means `http-equiv="&#114;efresh"` looks like something other than a refresh
// and its destination is never screened, while the browser navigates. An '&'
// that introduces no reference a browser would decode is copied through
// untouched, which is what keeps a query string's `?a=1&b=2` intact.
function decodeCharRefs(value) {
  if (value == null || value.indexOf('&') === -1) return value;
  let out = '';
  let from = 0;
  let amp = value.indexOf('&');
  while (amp !== -1) {
    out += value.slice(from, amp);
    const ref = charRefAt(value, amp);
    if (ref) {
      out += ref.text;
      from = ref.next;
    } else {
      out += '&';
      from = amp + 1;
    }
    amp = value.indexOf('&', from);
  }
  return out + value.slice(from);
}

// http-equiv is an enumerated attribute: the value must match "refresh" exactly
// (ASCII case-insensitively), with no whitespace stripped. Accepting a padded
// value is not the safe kind of over-matching — it changes WHICH destination we
// take as the page's first, so a decoy the browser ignores would be the one we
// screen.
function isRefreshTag(attrs) {
  const pragma = decodeCharRefs(attrs.get('http-equiv'));
  return pragma != null && asciiLower(pragma) === 'refresh';
}

function resolveUrl(raw, baseUrl) {
  try {
    return new URL(raw, baseUrl).href;
  } catch (_) {
    return null;
  }
}

// The HTML "shared declarative refresh steps", which is what a browser actually
// runs over content="…". `url=` is OPTIONAL — content="0;https://x/" and
// content="0,https://x/" both navigate — and the destination runs to the end of
// the value unless it is quoted, params and all.
function refreshUrlIn(value) {
  let i = 0;
  const skipWs = () => { while (i < value.length && isWhitespace(value[i])) i += 1; };
  const digits = () => {
    const from = i;
    while (i < value.length && value[i] >= '0' && value[i] <= '9') i += 1;
    return i > from;
  };

  skipWs();
  const hadDigits = digits();
  if (!hadDigits && value[i] !== '.') return null;
  // The time is a run of digits AND dots, all of it ignored past the first
  // number — "0.5.5" and ".." are both times a browser accepts and skips.
  while (i < value.length && ((value[i] >= '0' && value[i] <= '9') || value[i] === '.')) i += 1;

  const beforeWs = i;
  skipWs();
  if (i >= value.length) return null; // a time with no destination refreshes in place
  if (value[i] === ';' || value[i] === ',') { i += 1; skipWs(); }
  else if (i === beforeWs) return null; // time and destination must be separated

  if (matchesName(value, i, 'url')) {
    let j = i + 3;
    while (j < value.length && isWhitespace(value[j])) j += 1;
    if (value[j] === '=') {
      j += 1;
      while (j < value.length && isWhitespace(value[j])) j += 1;
      i = j;
    }
  }
  if (i >= value.length) return null;

  const quote = value[i];
  if (quote === '"' || quote === "'") {
    const close = value.indexOf(quote, i + 1);
    return value.slice(i + 1, close === -1 ? value.length : close);
  }
  return value.slice(i);
}

function refreshTargetOf(attrs, baseUrl) {
  if (!isRefreshTag(attrs)) return null;
  const content = decodeCharRefs(attrs.get('content'));
  if (content == null) return null;
  const raw = refreshUrlIn(content);
  if (!raw) return null;
  // Deliberately NOT trimmed. The shared declarative refresh steps set urlString
  // to "the substring of input from the code point at position to the end of the
  // string" (truncated at the closing quote when there is one) and then hand it
  // straight to the URL parser — there is no step anywhere in the algorithm that
  // strips whitespace from the END of it. The URL parser does its own stripping,
  // and it strips exactly leading and trailing C0 controls and U+0020 SPACE.
  //
  // String.prototype.trim strips a much larger set: every Unicode Space_Separator
  // plus U+FEFF. A CMS that leaves a trailing NBSP in a refresh URL therefore
  // reads as `…/deal` here and `…/deal%C2%A0` to a visitor — two different pages
  // from one honest tag, which the union then reports as a hidden candidate on a
  // page that is hiding nothing. Letting `new URL` do the only stripping the spec
  // asks for is what keeps the model and the union saying the same thing.
  return resolveUrl(raw, baseUrl);
}

// Every distinct destination the page's live (non-inert) refresh tags point at,
// in document order. The page is parsed as data, never executed. More than one
// entry means the page declares conflicting destinations — a browser takes the
// first, so we do too, and the caller flags the disagreement rather than
// silently picking one. Each tag resolves against the base in force where it
// sits, since a <base href> above it is what a browser resolves against.
function detectMetaRefreshTargets(body, baseUrl) {
  if (!body) return [];
  const targets = [];
  const seen = new Set();
  for (const meta of scanMarkup(body, baseUrl).metas) {
    const target = refreshTargetOf(meta.attrs, meta.base || baseUrl);
    if (target && !seen.has(target)) {
      seen.add(target);
      targets.push(target);
    }
  }
  return targets;
}

function detectMetaRefresh(body, baseUrl) {
  const targets = detectMetaRefreshTargets(body, baseUrl);
  return targets.length ? targets[0] : null;
}

// ---------------------------------------------------------------------------
// The union extractor.
// ---------------------------------------------------------------------------
//
// THE UNION EXTRACTOR, NOT scanMarkup, IS THE SECURITY BOUNDARY. Nothing below
// this line may call, consult, or share state with the walk above it, and that
// independence is the whole point: the two are a redundant pair on purpose, so
// that any bug in the browser model shows up as a candidate the union carries
// and the model does not — a WARN, which blocks the gate — instead of as a
// silent PASS on a page whose visitors land somewhere else. A future maintainer
// looking at this and seeing a "redundant" second scan of the same bytes is
// looking at the control. Deleting it, or feeding it anything the model already
// computed, removes it.
//
// The trade that makes this work: `scanMarkup` has to answer "which destination
// would a browser follow?", which is a two-sided question — seeing a refresh a
// browser ignores is a bypass, and missing one a browser honours is a bypass —
// and hand-written parsers do not reliably get two-sided boundaries right. This
// function answers "what could this page plausibly send a visitor to?", where
// over-matching only ever adds one more URL to screen. Every ambiguity in here
// is therefore resolved in the permissive direction, and every ambiguity that
// has two defensible answers puts BOTH answers in the set rather than picking.
//
// It has no region awareness at all, by construction. It does not know what a
// comment is, or a CDATA section, a <template>, a raw-text element, or foreign
// content, and it must never learn: those exemptions are precisely where every
// bypass so far has hidden, and re-deriving them here would just rebuild the
// same tree model under a second name and inherit the same defect class.

// A browser replaces these code points when they appear as a NUMERIC character
// reference — the numeric character reference end state's table for the C1
// range, which exists because authors wrote windows-1252 byte values into
// references and browsers kept working. `&#150;` is an en dash to a visitor, and
// leaving it as U+0096 spells a different URL than the one they open.
const C1_REPLACEMENTS = new Map([
  [0x80, '€'], [0x82, '‚'], [0x83, 'ƒ'], [0x84, '„'],
  [0x85, '…'], [0x86, '†'], [0x87, '‡'], [0x88, 'ˆ'],
  [0x89, '‰'], [0x8a, 'Š'], [0x8b, '‹'], [0x8c, 'Œ'],
  [0x8e, 'Ž'], [0x91, '‘'], [0x92, '’'], [0x93, '“'],
  [0x94, '”'], [0x95, '•'], [0x96, '–'], [0x97, '—'],
  [0x98, '˜'], [0x99, '™'], [0x9a, 'š'], [0x9b, '›'],
  [0x9c, 'œ'], [0x9e, 'ž'], [0x9f, 'Ÿ'],
]);

// The character reference at `at` under the FULL named-reference table, i.e.
// what a browser decodes rather than what the model above is willing to commit
// to. `NAMED_REFS` up there carries only the references that produce an ASCII
// character, on the argument that nothing else can change how a value PARSES —
// true, and irrelevant to where a visitor lands: `&ltcc;` in a path is one
// character to a browser and six to a raw reading, and the two spell different
// URLs. Decoding it here is not a decision to prefer this reading; both
// readings go into the union.
//
// Identifiers are the table's own keys, so the 106 legacy ones that a browser
// matches with no trailing ';' are exactly the keys that carry none, and the
// longest-first walk reproduces the named character reference state's maximal
// munch without a trie. There is deliberately no fallback to a shorter
// identifier when the longest match is refused by the legacy attribute
// exception: a browser flushes that reference as literal text, it does not go
// looking for a shorter one.
function browserCharRefAt(s, at) {
  if (s[at + 1] === '#') {
    let i = at + 2;
    const hex = s[i] === 'x' || s[i] === 'X';
    if (hex) i += 1;
    const from = i;
    while (i < s.length && (hex ? isHexDigit(s[i]) : isAsciiDigit(s[i]))) i += 1;
    if (i === from) return null;
    const code = parseInt(s.slice(from, i), hex ? 16 : 10);
    if (s[i] === ';') i += 1;
    return { text: C1_REPLACEMENTS.get(code) || codePointText(code), next: i };
  }
  const limit = Math.min(MAX_IDENTIFIER_LENGTH, s.length - at - 1);
  for (let len = limit; len >= 1; len -= 1) {
    const id = s.slice(at + 1, at + 1 + len);
    const text = NAMED_CHARACTER_REFERENCES.get(id);
    if (text === undefined) continue;
    if (id.endsWith(';')) return { text, next: at + 1 + len };
    const after = s[at + 1 + len];
    // The legacy attribute-value exception, same rule as the model's decoder:
    // with no ';' and an '=' or an alphanumeric next, a browser keeps the
    // literal text, which is what leaves an honest `?a=1&amp=2` alone.
    if (after === '=' || isAsciiAlnum(after)) return null;
    return { text, next: at + 1 + len };
  }
  return null;
}

function decodeCharRefsBrowser(value) {
  if (value == null || value.indexOf('&') === -1) return value;
  let out = '';
  let from = 0;
  let amp = value.indexOf('&');
  while (amp !== -1) {
    out += value.slice(from, amp);
    const ref = browserCharRefAt(value, amp);
    if (ref) {
      out += ref.text;
      from = ref.next;
    } else {
      out += '&';
      from = amp + 1;
    }
    amp = value.indexOf('&', from);
  }
  return out + value.slice(from);
}

// Both readings of one attribute value: what the browser model decodes and what
// a browser decodes. Identical on every honest page, and where they differ the
// caller carries both rather than choosing — a wrong choice here is a URL nobody
// screened.
function spellingsOf(value) {
  if (value == null) return [];
  const conservative = decodeCharRefs(value);
  const permissive = decodeCharRefsBrowser(value);
  return conservative === permissive ? [conservative] : [conservative, permissive];
}

// Every spelling of one attribute of one tag. On top of the two character-
// reference readings, this adds the pre-tokenization bytes of any value that
// contained a NUL. `parseTag` performs the spec's U+FFFD replacement, which is
// what a browser does and is therefore the reading the model should hold — but
// the union does not get to hold one reading of anything. A NUL reaching us at
// all means the bytes went through something (a proxy, a CDN, a CMS filter,
// whatever wrote the page) that was already willing to emit a character the
// HTML tokenizer has a special rule for, so both the replaced and the raw
// spelling go in the set. That costs one extra candidate on a page that already
// has NUL bytes in a refresh URL, and buys never having guessed.
function attrSpellings(tag, name) {
  const raw = tag.nulValues ? tag.nulValues.get(name) : undefined;
  const forms = raw === undefined ? [tag.attrs.get(name)] : [tag.attrs.get(name), raw];
  const out = [];
  for (const form of forms) {
    for (const spelling of spellingsOf(form)) {
      if (!out.includes(spelling)) out.push(spelling);
    }
  }
  return out;
}

// Caps. Every one of these is an attacker's budget, not a resource limit: an
// honest page declares zero or one of each, so nothing legitimate comes near
// them, and a page that does exhaust one gets a WARN naming the fact — which
// blocks the publish gate just as a discovered candidate would. That is what
// makes the cross product below safe to compute: ambiguity beyond a tiny bound
// IS the verdict, so there is nothing to explode. Hitting a cap must always set
// `overCap`; a quietly truncated candidate set is a bypass with extra steps.
const MAX_BASE_CANDIDATES = 4;
const MAX_REFRESH_CANDIDATES = 32;
const SNIPPET_LIMIT = 200;

// Provenance is the offset and the raw tag bytes, and nothing else. It is
// tempting to also report WHICH region a candidate hid in ("inside a comment",
// "inside CDATA") — and that would require the extractor to know where regions
// are, which is the exact knowledge being taken out of the security path here.
// A wrong snippet costs a slower triage; a wrong region model costs the gate.
function snippetAt(body, from, to) {
  const end = Math.min(to, from + SNIPPET_LIMIT);
  return body.slice(from, end) + (end < to ? '…' : '');
}

// A tag name ends at whitespace, '/' or '>' — the same terminator set the model
// uses. Anything looser (a word boundary, "whitespace required") both misses
// `<meta/x>` and matches `<metadata>`.
function isNameTerminator(ch) {
  return ch === '>' || ch === '/' || isWhitespace(ch);
}

// Every destination this tag could be a refresh to, before resolution. The
// http-equiv test runs the attribute grammar and then DECODES, in both
// spellings, because `http-equiv="&#114efresh"` is a refresh to a browser and a
// raw byte test for the word "refresh" does not see it. The match itself stays
// exact (ASCII case-insensitive, no trimming): a padded value is not a pragma
// directive in any browser, so accepting one would invent a candidate rather
// than over-approximate a real one.
function refreshRawTargetsOf(tag) {
  const isRefresh = attrSpellings(tag, 'http-equiv')
    .some((pragma) => pragma != null && asciiLower(pragma) === 'refresh');
  if (!isRefresh) return [];
  const raws = [];
  for (const content of attrSpellings(tag, 'content')) {
    const raw = refreshUrlIn(content);
    if (raw == null || raws.includes(raw)) continue;
    // The destination goes in exactly as the refresh grammar produced it. This
    // used to also carry `raw.trim()`, on the reasoning that the model trimmed
    // and the union must cover whatever the model might do — but the model was
    // wrong to trim (see refreshTargetOf), and the trimmed spelling corresponds
    // to no browser: the spec hands urlString to the URL parser untouched, and
    // the URL parser strips only leading and trailing C0 controls and U+0020
    // SPACE, both of which `new URL` already does below. Dropping it removes a
    // candidate that was an artifact of our own bug, not an over-approximation
    // of anything a visitor could reach.
    raws.push(raw);
  }
  return raws;
}

// Every destination the raw bytes of `body` could send a visitor to, found by
// scanning the whole document for the literal bytes that open a <meta> or a
// <base> and reading the attribute, character-reference and refresh grammars
// over each one. No bytes are ever skipped, and no region is ever exempt.
//
// Scanning for a literal is a SOUND over-approximation of every tag a browser
// can open, which is what makes a region-free extractor defensible rather than
// merely lazy: the tag open state only ever begins at a literal '<' followed by
// the literal name bytes. Character references do not decode there, and a NUL
// inside a tag name becomes U+FFFD rather than being dropped, so `<met&#97;`
// and `<met\0a` are not <meta> to anyone.
//
// Returns { refreshes, bases, urls, overCap }:
//   refreshes  { url, raw, offset, snippet, viaBase } — url is resolved, raw is
//              the pre-resolution destination, viaBase is the base candidate it
//              was resolved against (null meaning the document URL)
//   bases      { href, resolved, offset }
//   urls       the deduped resolved destinations, the set callers screen
//   overCap    a cap was hit, so the sets above are incomplete AND SAY SO
function extractCandidates(body, documentUrl) {
  const refreshes = [];
  const bases = [];
  const urls = [];
  let overCap = false;
  if (!body) return { refreshes, bases, urls, overCap };

  // Pass one: every <meta> that declares a refresh and every <base> that
  // declares an href, in document order. Ordering is collected but never
  // honoured — first-wins is a browser rendering rule, and the union has no
  // "first". Only the destination strings and the byte range are kept, not the
  // parsed tag: a page can hold hundreds of thousands of <meta> tags, and
  // holding an attribute map and a snippet for each one costs tens of megabytes
  // to describe markup that turned out to declare nothing.
  const refreshTags = [];
  const baseTags = [];
  const n = body.length;
  let i = 0;
  while (i < n) {
    const lt = body.indexOf('<', i);
    if (lt === -1) break;
    const isMeta = matchesName(body, lt + 1, 'meta') && isNameTerminator(body[lt + 5]);
    const isBase = !isMeta && matchesName(body, lt + 1, 'base') && isNameTerminator(body[lt + 5]);
    if (!isMeta && !isBase) {
      i = lt + 1;
      continue;
    }
    const tag = parseTag(body, lt);
    // A tag that never closes is one a browser never emits, so keeping its
    // attributes is pure over-approximation — and the model's `break` on the
    // same condition must NOT be copied here, because stopping the scan at a
    // stray `<base href="` would let it hide every real refresh after it.
    const closed = tag.end !== -1;
    if (isMeta) {
      const raws = refreshRawTargetsOf(tag);
      if (raws.length) refreshTags.push({ raws, offset: lt, end: closed ? tag.end + 1 : n });
    } else if (tag.attrs.has('href')) {
      baseTags.push({ href: tag.attrs.get('href'), hrefs: attrSpellings(tag, 'href'), offset: lt });
    }
    // Resume just past the FIRST '>' at or after this tag's start, which is
    // where the shortest reading of it ends — never past the tag's own end,
    // which a quoted attribute value can push arbitrarily far. That difference
    // is a bypass: in `<!--<meta a="--><meta http-equiv=refresh content=0;url=/x>">`
    // the comment ends at the `-->` and a browser emits the second <meta>, while
    // an extractor that trusted the first tag's parsed end would treat the whole
    // thing as one tag and never look inside. It is also what bounds the scan —
    // starts only ever move forward past a '>' — where restarting from lt + 1
    // would let a page with no '>' in it at all cost a full re-parse per <meta.
    // No '>' anywhere ahead means no tag from here on can close, so a browser
    // emits none of them, and parseTag has already swept every attribute in the
    // remaining bytes into the record above.
    const firstGt = body.indexOf('>', lt);
    i = firstGt === -1 ? n : firstGt + 1;
  }

  // Pass two: the base set. Resolved against the document URL, which is what a
  // browser resolves the first <base href> against, and deduped on the resolved
  // form so two spellings of one base do not spend two slots.
  const baseSeen = new Set();
  for (const tag of baseTags) {
    const href = tag.href;
    for (const spelling of tag.hrefs) {
      const resolved = resolveUrl(spelling, documentUrl);
      // An unparseable <base href> is not a base — and, importantly, it does not
      // consume the first-wins slot in a browser either, which is why the
      // document URL stays in the set below no matter how many <base> tags a
      // page declares.
      if (!resolved || baseSeen.has(resolved)) continue;
      if (bases.length >= MAX_BASE_CANDIDATES) {
        overCap = true;
        break;
      }
      baseSeen.add(resolved);
      bases.push({ href, resolved, offset: tag.offset });
    }
  }

  // Pass three: the cross product. Every relative destination is resolved
  // against every base candidate AND the document URL, because which <base> is
  // in force is a tree question this function refuses to answer. Absolute
  // destinations ignore all of them and collapse to one entry via the dedupe,
  // so on an honest page — zero or one base, zero or one refresh — the cross
  // product is degenerate.
  //
  // Dedupe is on the RESOLVED href only. Deduping on the raw string instead
  // would drop the second resolution of one relative destination, which is the
  // pair the whole base cross-product exists to produce.
  const seen = new Set();
  const viaBases = [null, ...bases.map((b) => b.resolved)];
  outer:
  for (const tag of refreshTags) {
    for (const raw of tag.raws) {
      for (const viaBase of viaBases) {
        const url = resolveUrl(raw, viaBase || documentUrl);
        if (!url || seen.has(url)) continue;
        if (refreshes.length >= MAX_REFRESH_CANDIDATES) {
          overCap = true;
          break outer;
        }
        seen.add(url);
        urls.push(url);
        refreshes.push({
          url,
          raw,
          offset: tag.offset,
          snippet: snippetAt(body, tag.offset, tag.end),
          viaBase,
        });
      }
    }
  }

  return { refreshes, bases, urls, overCap };
}

// Static, zero-eval heuristic for client-side JavaScript redirects. A cloaking
// page can serve a clean body to the scanner while shipping `window.location =
// <bad>` to real users. We do not (and will not) execute page JS, so we can
// only flag the PRESENCE of a location assignment / replace / assign to an
// absolute http(s) URL in the head prefix.
//
// POLICY NOTE: this is surfaced as a WARN, never a silent pass. It is
// deliberately NOT a hard FAIL — legit single-page-app navigation uses these
// same APIs, so auto-blocking would cause mass false positives. Promoting this
// to a gate-blocking FAIL is a policy decision left to the owner.
//
// Scanning is bounded to the head prefix on purpose, and the bound is not a
// performance cap. A missed <meta refresh> is a bypass, so that scan reads the
// whole body; a false hit HERE costs the opposite way, because WARN is exit 1
// and only exit 0 publishes — so every false positive blocks a legitimate
// advertiser. `location.href = "https://…"` a megabyte into an application
// bundle is ordinary SPA navigation, not a load-time redirect, and a load-time
// redirect has to be near the top of the document to fire before the page
// renders. Reading only that prefix is what separates the two.
const JS_SCAN_LIMIT = 64 * 1024;
// `\b` would also match after a '-', so a store locator's
// `<div data-location="https://…">` reads as a redirect and the advertiser
// cannot publish. The lookbehind keeps `window.location` and `parent.location`
// while rejecting `data-location` / `my-location`.
const JS_REDIRECT_PATTERNS = [
  /(?<![-\w$])(?:window\.|top\.|self\.|document\.)?location(?:\.href)?\s*=\s*['"]https?:/i,
  /(?<![-\w$])location\.(?:replace|assign)\s*\(\s*['"]https?:/i,
];

function detectJsRedirect(body) {
  if (!body) return false;
  const head = body.length > JS_SCAN_LIMIT ? body.slice(0, JS_SCAN_LIMIT) : body;
  if (JS_REDIRECT_PATTERNS.some((re) => re.test(head))) return true;
  // A refresh tag inside <script> is markup the page writes at runtime
  // (document.write / innerHTML), so the chain resolver rightly won't follow it
  // — but a browser still can. Same cloaking signal, same WARN.
  return scanMarkup(head, 'https://scan.invalid/').scriptText
    .some((text) => metaTagsIn(text).some(isRefreshTag));
}

// The whole-scan ceiling on candidates handed to the reputation feeds. It is
// applied here, before the scheme filter in scan.js, so a page that spends its
// budget on `javascript:` candidates cannot buy itself extra http(s) slots.
const MAX_SCAN_CANDIDATES = 64;

async function resolveChain(startUrl, deps = {}) {
  const fetch = deps.fetch;
  // The guard is a security control, so its default is the real one — an
  // exported resolveChain called without deps must not follow a URL nobody
  // screened.
  const guard = deps.guard || ((u) => assertSafeUrl(u, { lookup: deps.lookup }));
  const maxRedirects = deps.maxRedirects != null ? deps.maxRedirects : 10;

  const hops = [];
  let currentUrl = startUrl;
  let prevHost = null;

  // Union candidates, accumulated across EVERY hop rather than the final page
  // only. The steering attack lives mid-chain: hide the real refresh on hop one
  // where the browser model reads it as inert, let the crawl follow a decoy, and
  // keep the page it lands on spotless. Extracting from every body is what makes
  // the hop the crawl did not take show up anyway.
  const candidateUrls = [];
  const candidateSeen = new Set();
  const hiddenRefreshCandidates = [];
  const candidatesOverCap = [];
  const addCandidate = (url, hopUrl) => {
    if (!url || candidateSeen.has(url)) return;
    if (candidateUrls.length >= MAX_SCAN_CANDIDATES) {
      if (!candidatesOverCap.includes(hopUrl)) candidatesOverCap.push(hopUrl);
      return;
    }
    candidateSeen.add(url);
    candidateUrls.push(url);
  };

  for (let i = 0; i <= maxRedirects; i++) {
    const safe = await guard(currentUrl);
    if (!safe.safe) {
      return { error: 'ssrf-refused', reason: safe.reason, url: currentUrl, hops };
    }

    // Pin the socket to the exact address(es) the guard just validated so the
    // connection can't re-resolve to a different (private) IP — DNS rebinding.
    const lookup = safe.addresses && safe.addresses.length ? pinnedLookup(safe.addresses) : undefined;
    const res = await fetch(currentUrl, { method: 'GET', lookup });
    if (res.error) {
      return { error: res.error, errorDetail: res.errorDetail, url: currentUrl, hops, lastResponse: res };
    }

    const host = hostOf(currentUrl);
    const hop = {
      url: currentUrl,
      statusCode: res.statusCode,
      host,
      insecure: isInsecureUrl(currentUrl),
      crossDomain: prevHost != null && !sameSite(prevHost, host),
      redirectType: null,
      location: null,
      tlsValid: res.tls ? res.tls.valid : null,
      tlsError: res.tls && res.tls.authorizationError ? res.tls.authorizationError : null,
      tlsDaysToExpiry: res.tls && typeof res.tls.daysToExpiry === 'number' ? res.tls.daysToExpiry : null,
      // Recorded for EVERY hop, not just the terminal one. A hop the crawl
      // leaves via a <meta refresh> is a hop a browser may not leave at all —
      // whether that tag is live is a tree-construction question, and the walk
      // above answers it with two integers — so the page is a landing page for
      // as long as the visitor is still sitting on it, and the verdict judges it
      // as one. See the block in verdict.js for why this is scoped to
      // meta-refresh hops and what it does and does not close.
      jsRedirect: detectJsRedirect(res.body),
      unsupportedCharset: res.unsupportedCharset || null,
      // The body hit the size cap, so every content check on this hop saw only
      // a prefix. A refresh tag past the cap is one a browser still honors.
      truncated: res.truncated === true,
      metaRefreshTargets: null,
      unionCandidates: null,
      hiddenRefreshCandidates: null,
    };
    hops.push(hop);
    prevHost = host;

    // The union pass over this hop's body, run unconditionally — including on a
    // 3xx whose body a browser never renders, because reading it costs nothing
    // and assuming which bodies matter is the kind of shortcut this design is
    // here to stop taking. The discrepancy is measured against the model's FULL
    // target list rather than the one destination the crawl follows: comparing
    // against the followed one would re-report every page that already trips
    // metaRefreshConflict and tell the reader nothing new.
    const union = extractCandidates(res.body, currentUrl);
    const modelTargets = detectMetaRefreshTargets(res.body, currentUrl);
    const modelTargetSet = new Set(modelTargets);
    const hidden = union.refreshes.filter((c) => !modelTargetSet.has(c.url));
    hop.unionCandidates = union;
    hop.hiddenRefreshCandidates = hidden;
    if (union.overCap && !candidatesOverCap.includes(currentUrl)) candidatesOverCap.push(currentUrl);
    for (const candidate of hidden) {
      hiddenRefreshCandidates.push({
        url: candidate.url,
        offset: candidate.offset,
        snippet: candidate.snippet,
        hop: hops.length - 1,
        hopUrl: currentUrl,
      });
    }
    // Non-http(s) candidates are deliberately still in `hidden` above — a
    // `javascript:` refresh hiding in a CDATA section is a signal, not noise —
    // and are filtered out only where URLs are handed to the feeds.
    for (const candidate of union.refreshes) addCandidate(candidate.url, currentUrl);

    let nextUrl = null;
    if (REDIRECT_STATUS.has(res.statusCode) && res.headers && res.headers.location) {
      try {
        nextUrl = new URL(res.headers.location, currentUrl).href;
        hop.redirectType = `http-${res.statusCode}`;
      } catch (_) {
        nextUrl = null;
      }
    }
    // Same declarative-refresh grammar as the meta tag, delivered as a header.
    // Browsers honor it, and it arrives with any status code, so a 200 with a
    // clean body still navigates away.
    if (res.headers && res.headers.refresh) {
      const folded = String(res.headers.refresh);
      const raw = refreshUrlIn(folded);
      if (raw) {
        if (!nextUrl) {
          try {
            nextUrl = new URL(raw, currentUrl).href;
            hop.redirectType = 'refresh-header';
          } catch (_) {
            nextUrl = null;
          }
        }
        // Node folds repeated Refresh headers into one value joined with ', ',
        // so a second header's destination survives only as a comma in the
        // middle of the first one's URL — parsed once, that is a single hop to a
        // URL nobody serves, and the destination a browser would actually take
        // from the duplicate header is never screened at all. Splitting on the
        // comma and screening every part that parses costs one feed lookup and
        // removes the ambiguity from the security path. The FOLLOWED hop is
        // still the single parse above: which of the two a browser honours is
        // not a question this file has to answer to screen both.
        for (const part of folded.split(',')) {
          const partRaw = refreshUrlIn(part);
          if (partRaw) addCandidate(resolveUrl(partRaw.trim(), currentUrl), currentUrl);
        }
      }
    }
    if (!nextUrl) {
      const meta = modelTargets; // computed once above, in document order
      if (meta.length) {
        nextUrl = meta[0]; // browsers honor the first one
        hop.redirectType = 'meta-refresh';
        // Conflicting destinations mean the page a browser lands on may not be
        // the one we screened; record all of them so the verdict can say so.
        if (meta.length > 1) hop.metaRefreshTargets = meta;
      }
    }

    if (!nextUrl) {
      return {
        hops,
        finalUrl: currentUrl,
        finalResponse: res,
        redirectCount: hops.length - 1,
        crossDomain: hops.some((h) => h.crossDomain),
        insecureHop: hops.some((h) => h.insecure),
        metaRefreshConflict: hops.some((h) => h.metaRefreshTargets != null),
        truncatedBody: hops.some((h) => h.truncated),
        jsRedirect: hops[hops.length - 1].jsRedirect,
        // Every destination any hop's raw bytes could send a visitor to, for the
        // caller to screen, and the subset of them the browser model treated as
        // inert, which is the discrepancy the verdict WARNs on.
        candidateUrls,
        hiddenRefreshCandidates,
        candidatesOverCap,
      };
    }
    hop.location = nextUrl;
    currentUrl = nextUrl;
  }

  return { error: 'too-many-redirects', hops, url: currentUrl, redirectCount: hops.length - 1 };
}

module.exports = {
  resolveChain,
  detectMetaRefresh,
  detectMetaRefreshTargets,
  detectJsRedirect,
  extractCandidates,
  sameSite,
  registrable,
  MULTI_LABEL_SUFFIXES,
  MAX_BASE_CANDIDATES,
  MAX_REFRESH_CANDIDATES,
  MAX_SCAN_CANDIDATES,
};
