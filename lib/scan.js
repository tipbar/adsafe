'use strict';

// Scan orchestration. Wires the analyzers together, applies the overall scan
// budget, and returns a single structured report. Every network dependency is
// injectable (fetch, lookup, now, cacheDir) so this is fully testable offline.

const { defaultFetch } = require('./fetch');
const { assertSafeUrl } = require('./ssrf');
const { resolveChain } = require('./redirects');
const { checkReputation } = require('./feeds');
const { domainAge } = require('./rdap');
const { buildSnapshot } = require('./snapshot');
const { evaluate } = require('./verdict');
const { URL } = require('url');

const SCAN_BUDGET_MS = 45000;

function withBudget(promise, ms) {
  let timer;
  const budget = new Promise((resolve) => {
    timer = setTimeout(() => resolve({ __budgetExceeded: true }), ms);
  });
  return Promise.race([promise, budget]).finally(() => clearTimeout(timer));
}

async function runScan(inputUrl, deps = {}) {
  const fetch = deps.fetch || defaultFetch;
  const now = deps.now || (() => Date.now());
  const lookup = deps.lookup;
  const guard = (u) => assertSafeUrl(u, { lookup });

  const report = {
    tool: 'adsafe',
    version: '0.1.0',
    input: inputUrl,
    scannedAt: new Date(now()).toISOString(),
    finalUrl: null,
    redirects: null,
    tls: null,
    reputation: [],
    domain: null,
    snapshot: null,
    verdict: null,
    reasons: [],
  };

  // 1. Refuse to even start on an unsafe / unsupported input.
  const inputSafe = await guard(inputUrl);
  if (!inputSafe.safe) {
    report.scanError = { code: 'unsafe-input', message: inputSafe.reason };
    return finalize(report);
  }

  // 2. Redirect chain.
  const chain = await resolveChain(inputUrl, { fetch, guard, maxRedirects: 10 });
  if (chain.error) {
    report.redirects = { hops: chain.hops || [], redirectCount: chain.redirectCount };
    report.scanError = {
      code: chain.error,
      message: chain.reason || chain.errorDetail || `redirect resolution failed at ${chain.url}`,
    };
    return finalize(report);
  }
  report.finalUrl = chain.finalUrl;
  report.redirects = {
    hops: chain.hops,
    redirectCount: chain.redirectCount,
    crossDomain: chain.crossDomain,
    insecureHop: chain.insecureHop,
    metaRefreshConflict: chain.metaRefreshConflict,
    truncatedBody: chain.truncatedBody,
    jsRedirect: chain.jsRedirect,
    hiddenRefreshCandidates: chain.hiddenRefreshCandidates,
    candidatesOverCap: chain.candidatesOverCap,
  };
  report.tls = chain.finalResponse.tls;

  // 3. URLs to screen: every hop, the final URL, and every union candidate any
  //    hop's raw bytes could send a visitor to (deduped).
  //
  //    Screening the union — not just the chain the crawler walked — is what
  //    turns a hidden destination into a FAIL rather than a WARN when a feed
  //    already knows about it. The candidates arrive capped and any cap hit is
  //    reported, so this list has a hard ceiling no page can talk its way past.
  //    Only http(s) candidates go to the feeds, which speak no other scheme; the
  //    rest still counted toward the discrepancy WARN in redirects.js, where
  //    dropping them would have been an under-approximation.
  const screened = new Set([...chain.hops.map((h) => h.url), chain.finalUrl]);
  for (const candidate of chain.candidateUrls || []) {
    if (isHttpUrl(candidate)) screened.add(candidate);
  }
  const urls = Array.from(screened);

  // 4. Reputation + domain age in parallel (independent), plus snapshot.
  const finalHost = safeHost(chain.finalUrl);
  const [reputation, domain] = await Promise.all([
    checkReputation(urls, { fetch, now, cacheDir: deps.cacheDir, providers: deps.providers }),
    domainAge(finalHost, { fetch, now, lookup }),
  ]);
  report.reputation = reputation;
  report.domain = domain;
  report.snapshot = buildSnapshot(chain.finalUrl, chain.finalResponse.body);

  return finalize(report);
}

function finalize(report) {
  const { verdict, reasons } = evaluate(report);
  report.verdict = verdict;
  report.reasons = reasons;
  return report;
}

function isHttpUrl(rawUrl) {
  try {
    const protocol = new URL(rawUrl).protocol;
    return protocol === 'http:' || protocol === 'https:';
  } catch (_) {
    return false;
  }
}

function safeHost(rawUrl) {
  try {
    return new URL(rawUrl).hostname;
  } catch (_) {
    return null;
  }
}

// Public entry: enforce the overall scan budget around the whole pipeline.
async function scan(inputUrl, deps = {}) {
  const budgetMs = deps.budgetMs || SCAN_BUDGET_MS;
  const result = await withBudget(runScan(inputUrl, deps), budgetMs);
  if (result && result.__budgetExceeded) {
    const report = {
      tool: 'adsafe',
      version: '0.1.0',
      input: inputUrl,
      scannedAt: new Date().toISOString(),
      finalUrl: null,
      redirects: null,
      tls: null,
      reputation: [],
      domain: null,
      snapshot: null,
      scanError: { code: 'scan-budget-exceeded', message: `Scan exceeded ${budgetMs}ms budget.` },
    };
    return finalize(report);
  }
  return result;
}

module.exports = { scan, runScan, SCAN_BUDGET_MS };
