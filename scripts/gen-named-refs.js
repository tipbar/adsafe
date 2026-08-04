'use strict';

// Regenerates lib/named-refs.js from the WHATWG named character reference table.
//
//   curl -o /tmp/entities.json https://html.spec.whatwg.org/entities.json
//   node scripts/gen-named-refs.js /tmp/entities.json > lib/named-refs.js
//
// The table is data, not code: it is the spec's own "named character references"
// list, keys stripped of their leading '&' so a key IS the identifier the
// tokenizer matches (which is why some keys carry a trailing ';' and 106 legacy
// ones do not). Values are stored as hyphen-joined hex code points so the packed
// string stays pure ASCII — several entries expand to a tab, a newline, or a
// space, and every separator-based encoding of the literal characters would need
// escaping those back out again.
//
// Verify a regenerated table by diffing it against the committed one; the source
// document changes about as often as the HTML spec adds an entity, i.e. never.

const fs = require('fs');

const src = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const entries = [];
for (const [key, value] of Object.entries(src)) {
  if (!/^&[A-Za-z0-9]+;?$/.test(key)) throw new Error(`unexpected identifier: ${key}`);
  if (!Array.isArray(value.codepoints) || !value.codepoints.length) throw new Error(`no codepoints: ${key}`);
  const hex = value.codepoints.map((c) => {
    if (!Number.isInteger(c) || c < 0 || c > 0x10ffff) throw new Error(`bad code point in ${key}`);
    return c.toString(16).toUpperCase();
  }).join('-');
  entries.push(`${key.slice(1)}=${hex}`);
}
entries.sort();

// Wrap at a readable width; the string is one logical value, joined back at load.
const lines = [];
let line = '';
for (const entry of entries) {
  if (line.length + entry.length + 1 > 96) {
    lines.push(line);
    line = '';
  }
  line += (line ? ' ' : '') + entry;
}
if (line) lines.push(line);

process.stdout.write(`'use strict';

// GENERATED FILE — do not hand-edit. See scripts/gen-named-refs.js.
//
// Every named character reference a browser decodes, as \`identifier=codepoints\`
// pairs. A key is the identifier exactly as the tokenizer matches it, so the 106
// legacy identifiers that need no trailing ';' are the keys without one. Code
// points are hex, hyphen-joined for the 93 references that expand to two.
//
// Source: https://html.spec.whatwg.org/entities.json (${entries.length} identifiers).
// This is the table the UNION EXTRACTOR decodes with. redirects.js also carries a
// deliberately narrower ASCII-only table for the browser-model path; the two are
// not redundant, and the comment on NAMED_REFS there explains why.

const PACKED = [
${lines.map((l) => `  '${l}',`).join('\n')}
].join(' ');

const NAMED_CHARACTER_REFERENCES = new Map();
for (const entry of PACKED.split(' ')) {
  const eq = entry.indexOf('=');
  NAMED_CHARACTER_REFERENCES.set(
    entry.slice(0, eq),
    String.fromCodePoint(...entry.slice(eq + 1).split('-').map((h) => parseInt(h, 16))),
  );
}

const MAX_IDENTIFIER_LENGTH = Math.max(...Array.from(NAMED_CHARACTER_REFERENCES.keys(), (k) => k.length));

module.exports = { NAMED_CHARACTER_REFERENCES, MAX_IDENTIFIER_LENGTH };
`);
