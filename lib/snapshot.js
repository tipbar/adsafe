'use strict';

// Swap-detection primitive. We record a fingerprint of the approved landing
// page (final URL, final domain, <title>, and a SHA-256 of the body). A later
// re-scan compares fingerprints: a changed final domain or title is a material
// change (the classic "approve a clean page, then swap in the scam"). A body
// hash change alone is expected (dynamic pages) and reported as informational.

const crypto = require('crypto');
const { URL } = require('url');

function sha256(text) {
  return crypto.createHash('sha256').update(text || '', 'utf8').digest('hex');
}

function extractTitle(body) {
  if (!body) return null;
  // Bound the regex to a head prefix: `[^>]*>` backtracks quadratically over a
  // body full of unterminated <title tokens, and a pathological page must not
  // block the event loop and defeat SCAN_BUDGET_MS. (The redirect scanner used
  // to be capped for the same reason; it now finds tag bounds with indexOf and
  // scans the whole body. A title past this cap is simply not fingerprinted,
  // which weakens swap detection rather than letting a destination through.)
  const head = body.slice(0, 65536);
  const m = head.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!m) return null;
  return m[1].replace(/\s+/g, ' ').trim().slice(0, 300) || null;
}

function hostOf(rawUrl) {
  try {
    return new URL(rawUrl).hostname;
  } catch (_) {
    return null;
  }
}

function buildSnapshot(finalUrl, body) {
  return {
    finalUrl,
    finalDomain: hostOf(finalUrl),
    title: extractTitle(body),
    bodySha256: sha256(body),
    bodyBytes: Buffer.byteLength(body || '', 'utf8'),
  };
}

// Compare an old snapshot to a fresh one. Returns:
//   { changed, material, changes: [{ field, level, from, to }] }
function compareSnapshots(oldSnap, newSnap) {
  const changes = [];
  if (oldSnap.finalDomain !== newSnap.finalDomain) {
    changes.push({ field: 'finalDomain', level: 'FAIL', from: oldSnap.finalDomain, to: newSnap.finalDomain });
  }
  if (oldSnap.finalUrl !== newSnap.finalUrl) {
    changes.push({ field: 'finalUrl', level: 'WARN', from: oldSnap.finalUrl, to: newSnap.finalUrl });
  }
  if (oldSnap.title !== newSnap.title) {
    changes.push({ field: 'title', level: 'WARN', from: oldSnap.title, to: newSnap.title });
  }
  if (oldSnap.bodySha256 !== newSnap.bodySha256) {
    changes.push({ field: 'bodySha256', level: 'INFO', from: oldSnap.bodySha256, to: newSnap.bodySha256 });
  }
  const material = changes.some((c) => c.level === 'FAIL' || c.level === 'WARN');
  return { changed: changes.length > 0, material, changes };
}

module.exports = { buildSnapshot, compareSnapshots, sha256, extractTitle };
