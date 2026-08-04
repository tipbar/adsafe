#!/usr/bin/env node
'use strict';

// adsafe, open-source ad-destination safety scanner.
//
//   node adsafe.js check <url> [--json]
//   node adsafe.js compare <old-snapshot.json> <url> [--json]
//
// Exit codes: 0=PASS  1=WARN  2=FAIL  3=scan-error.
// Zero runtime dependencies, Node.js stdlib only, by design.

const fs = require('fs');
const { scan } = require('./lib/scan');
const { compareSnapshots } = require('./lib/snapshot');
const { exitCode } = require('./lib/verdict');

const VERDICT_LABEL = {
  PASS: 'PASS',
  WARN: 'WARN',
  FAIL: 'FAIL',
  ERROR: 'SCAN-ERROR',
};

function usage() {
  return [
    'adsafe, ad-destination safety scanner',
    '',
    'Usage:',
    '  node adsafe.js check <url> [--json]',
    '  node adsafe.js compare <old-snapshot.json> <url> [--json]',
    '',
    'Exit codes: 0=PASS  1=WARN  2=FAIL  3=scan-error',
  ].join('\n');
}

// Everything printed here is attacker-controlled to some degree: the submitted
// URL, every hop URL, the certificate's issuer string, and above all the scanned
// page's own <title>. A terminal executes the escape sequences in whatever it is
// handed, so raw output would let an advertiser move the cursor up and rewrite
// the verdict line this tool just printed — a reviewer would read PASS on a page
// adsafe flagged. Strip C0 (including ESC and BEL), DEL and C1 before printing,
// and mark that something was removed so a sanitized line never looks innocent.
function safeText(value) {
  const s = String(value == null ? '' : value);
  // eslint-disable-next-line no-control-regex
  const cleaned = s.replace(/[\u0000-\u001f\u007f-\u009f]/g, '');
  return cleaned === s ? s : `${cleaned} (control characters removed)`;
}

function printHuman(report) {
  const lines = [];
  lines.push(`adsafe ${report.version}, ${VERDICT_LABEL[report.verdict] || report.verdict}`);
  lines.push(`  input:  ${safeText(report.input)}`);
  if (report.finalUrl) lines.push(`  final:  ${safeText(report.finalUrl)}`);

  if (report.redirects && report.redirects.hops && report.redirects.hops.length) {
    lines.push(`  chain:  ${report.redirects.redirectCount} redirect(s)`);
    for (const hop of report.redirects.hops) {
      const flags = [];
      if (hop.crossDomain) flags.push('cross-domain');
      if (hop.insecure) flags.push('http');
      if (hop.redirectType) flags.push(hop.redirectType);
      lines.push(`    ${hop.statusCode || '-'}  ${safeText(hop.url)}${flags.length ? `  [${flags.join(', ')}]` : ''}`);
    }
  }
  if (report.tls) {
    lines.push(`  tls:    ${report.tls.valid ? 'valid' : 'INVALID'}${report.tls.issuer ? `, ${safeText(report.tls.issuer)}` : ''}${report.tls.daysToExpiry != null ? `, ${report.tls.daysToExpiry}d to expiry` : ''}`);
  }
  if (report.domain) {
    if (report.domain.status === 'ok') lines.push(`  domain: ${safeText(report.domain.domain)}, ${report.domain.ageDays}d old (registered ${safeText(report.domain.registeredAt)})`);
    else lines.push(`  domain: ${safeText(report.domain.domain)}, age ${safeText(report.domain.status)} (${safeText(report.domain.detail || '')})`);
  }
  if (report.reputation && report.reputation.length) {
    const parts = report.reputation.map((f) => `${safeText(f.name)}=${safeText(f.status)}`);
    lines.push(`  feeds:  ${parts.join('  ')}`);
  }
  if (report.snapshot) {
    lines.push(`  page:   "${safeText(report.snapshot.title) || '(no title)'}"  sha256:${report.snapshot.bodySha256.slice(0, 16)}…`);
  }

  lines.push('');
  if (!report.reasons || report.reasons.length === 0) {
    lines.push('  No issues found.');
  } else {
    lines.push('  Reasons:');
    for (const reason of report.reasons) {
      lines.push(`    [${reason.level}] ${safeText(reason.code)}: ${safeText(reason.message)}`);
    }
  }
  return lines.join('\n');
}

async function cmdCheck(args) {
  const json = args.includes('--json');
  const url = args.find((a) => !a.startsWith('--'));
  if (!url) {
    process.stderr.write('error: check requires a <url>\n\n' + usage() + '\n');
    return 3;
  }
  const report = await scan(url);
  if (json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  else process.stdout.write(printHuman(report) + '\n');
  return exitCode(report.verdict);
}

async function cmdCompare(args) {
  const json = args.includes('--json');
  const positional = args.filter((a) => !a.startsWith('--'));
  const [snapshotPath, url] = positional;
  if (!snapshotPath || !url) {
    process.stderr.write('error: compare requires <old-snapshot.json> and <url>\n\n' + usage() + '\n');
    return 3;
  }

  let oldReport;
  try {
    oldReport = JSON.parse(fs.readFileSync(snapshotPath, 'utf8'));
  } catch (err) {
    process.stderr.write(`error: cannot read snapshot ${snapshotPath}: ${err.message}\n`);
    return 3;
  }
  const oldSnap = oldReport.snapshot || oldReport; // accept a full report or a bare snapshot

  const report = await scan(url);
  if (!report.snapshot) {
    const out = { verdict: report.verdict, reasons: report.reasons, comparison: null, report };
    if (json) process.stdout.write(JSON.stringify(out, null, 2) + '\n');
    else process.stdout.write(printHuman(report) + '\n\n  Comparison: could not fingerprint new scan (scan error).\n');
    return exitCode(report.verdict);
  }

  const comparison = compareSnapshots(oldSnap, report.snapshot);
  // A material landing-page swap escalates the verdict to at least FAIL/WARN.
  let verdict = report.verdict;
  const hasFail = comparison.changes.some((c) => c.level === 'FAIL');
  const hasWarn = comparison.changes.some((c) => c.level === 'WARN');
  if (hasFail) verdict = 'FAIL';
  else if (hasWarn && verdict === 'PASS') verdict = 'WARN';

  const out = { verdict, comparison, reasons: report.reasons, report };
  if (json) {
    process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  } else {
    process.stdout.write(printHuman(report) + '\n\n');
    process.stdout.write('  Snapshot comparison:\n');
    if (!comparison.changed) {
      process.stdout.write('    No changes since the recorded snapshot.\n');
    } else {
      for (const c of comparison.changes) {
        process.stdout.write(`    [${c.level}] ${c.field}: ${safeText(JSON.stringify(c.from))} -> ${safeText(JSON.stringify(c.to))}\n`);
      }
      process.stdout.write(`    Material change: ${comparison.material ? 'YES' : 'no'}\n`);
    }
    process.stdout.write(`\n  Verdict: ${VERDICT_LABEL[verdict] || verdict}\n`);
  }
  return exitCode(verdict);
}

async function main() {
  const [, , command, ...args] = process.argv;
  switch (command) {
    case 'check':
      return cmdCheck(args);
    case 'compare':
      return cmdCompare(args);
    case '-h':
    case '--help':
    case undefined:
      process.stdout.write(usage() + '\n');
      return 0;
    default:
      process.stderr.write(`error: unknown command "${command}"\n\n` + usage() + '\n');
      return 3;
  }
}

// Only run when invoked as the CLI, so the report formatting can be unit-tested
// (requiring this file used to start a scan as a side effect).
if (require.main === module) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      process.stderr.write(`fatal: ${err && err.stack ? err.stack : err}\n`);
      process.exit(3);
    });
}

module.exports = { printHuman, safeText };
