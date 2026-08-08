<div align="center">

<img src="brand/tipbar.png" alt="Tipbar" width="88" />

# adsafe

**Screens an advertiser's landing URL before it may serve.**
Zero dependencies, Node 18+.

</div>

```console
$ node adsafe.js check https://example.com
adsafe 0.1.0, PASS
  input:  https://example.com
  final:  https://example.com
  chain:  0 redirect(s)
    200  https://example.com
  tls:    valid, SSL Corporation, 58d to expiry
  domain: example.com, 11280d old (registered 1995-08-14T04:00:00Z)
  feeds:  urlhaus=clean  openphish=clean  google-safe-browsing=disabled  phishtank=disabled
  page:   "Example Domain"  sha256:ff67a9d764d6a236…

  No issues found.
```

adsafe resolves the redirect chain, verifies TLS on every hop, screens each hop
against reputation feeds, flags newly-registered domains, and fingerprints the
page so a re-scan catches a post-approval swap. It exits 0 only on PASS, so it
works as a gate in CI. Built as the publish gate for
[Tipbar](https://tipbar.ai), and runnable standalone by anyone.

[Usage](#usage) ·
[What it checks](#what-it-checks) ·
[Verdict model](#verdict-model) ·
[Swap detection](#swap-detection-compare) ·
[Safety & hardening](#safety--hardening) ·
[Known limitations](#known-limitations) ·
[Run it yourself](#run-it-yourself)

## Zero runtime dependencies

adsafe uses **only the Node.js standard library** (`https`, `http`, `tls`, `dns`,
`crypto`, `url`, `fs`). There is no `dependencies` block in `package.json` and
nothing to `npm install`. That is the point. You can read every line that runs,
and there is no supply chain to trust.

Requires Node.js >= 18.

## Usage

```sh
node adsafe.js check <url> [--json]
node adsafe.js compare <old-snapshot.json> <url> [--json]
```

Run it from a clone. **adsafe is deliberately not published to npm, so there is no
`npx adsafe` to run** — a scanner whose whole value is that you can read every line
before it executes should not ask you to fetch an unread package from a registry.
Clone it, read it, run it.

`--json` emits the full structured report (redirect hops, TLS detail, per-feed
results, domain age, snapshot, verdict, reasons) for machine consumption in CI.

## What it checks

| Check | Signal | Severity |
|---|---|---|
| **Redirect chain** | follows up to 10 hops (301/302/303/307/308, `<meta refresh>`, and the `Refresh:` response header), records each; the whole body is walked once using the HTML tokenizer's own region boundaries. That walk models a browser closely but not exactly — matching one exactly needs a full tree builder — so it decides which hop to follow and what to report, while the row below is what the safety decision rests on | cross-domain / http hop / >3 hops → WARN; conflicting `<meta refresh>` destinations → WARN |
| **TLS** | every hop must present a valid cert, and the final URL must be HTTPS (Node's default verification); records issuer + days-to-expiry | not HTTPS / invalid / expired cert, on ANY hop → FAIL |
| **Hidden refresh destinations** | a second, deliberately simple pass over the raw bytes collects every `<meta refresh>` and `<base href>` in the document — comments, CDATA, `<template>`, script text and all — decodes character references, and resolves each destination against every declared base. Deciding which of those a browser would honor needs a full HTML tree builder; this pass refuses to decide, and screens all of them | any destination the chain walk treated as inert → WARN naming the URL, byte offset and markup; a page declaring more candidates than can be screened → WARN |
| **Reputation** | screens every hop + final URL + every hidden destination above against feeds | any hit → FAIL; feed unreachable → WARN |
| **Domain age** | RDAP registration date of the final domain | < 30 days → WARN; < 7 days → WARN (strong signal) |
| **Encoding** | decodes the body using the BOM, then the `Content-Type` charset; a label it cannot resolve falls back to UTF-8, as a browser does, rather than failing the scan | unrecognized charset → WARN (text checks may be unreliable) |
| **Body size** | pages are read up to a 2 MB cap | body hit the cap → WARN (anything past it was never screened) |
| **Swap fingerprint** | records SHA-256 of body + final URL + title | see `compare` |

### Reputation providers

| Provider | Key required | Status in v0 |
|---|---|---|
| URLhaus (abuse.ch) | no | **live** |
| OpenPhish (public feed) | no | **live** (cached 1h at `~/.adsafe/cache/openphish.txt`) |
| Google Safe Browsing | yes | stubbed, *"requires API key, enabled in production"* |
| PhishTank | yes | stubbed, *"requires API key, enabled in production"* |

All four implement the same provider interface (`lib/feeds.js`):

```js
{
  name: string,
  requiresKey: boolean,
  async check(urls, deps) {
    // -> { name, status: 'clean'|'hit'|'unavailable'|'disabled', hits: string[], detail? }
  }
}
```

The keyed providers ship as stubs so the open repo shows the full design.
Wiring them up in production means implementing `check()` behind the same
contract.

## Verdict model

Every scan yields a verdict and a `reasons: []` array. The verdict is the worst
severity of any reason.

| Verdict | Exit code | Meaning |
|---|---|---|
| `PASS` | 0 | no issues found |
| `WARN` | 1 | soft signals (new domain, long/cross-domain chain, a feed was unavailable) |
| `FAIL` | 2 | hard fail (reputation hit, no/invalid TLS, non-HTTPS final URL) |
| scan-error | 3 | could not complete the scan (unsafe input, unreachable destination, budget exceeded) |

**Graceful degradation, never a silent pass.** If a reputation feed is
unreachable, adsafe emits a `WARN` ("feed unavailable, could not screen against
it") rather than crashing. It will never convert a genuine `FAIL` into a `PASS`.
A real hit from any *available* feed still fails the scan.

## Swap detection (`compare`)

Advertisers can get a clean page approved, then swap in a scam. `check` records
a `snapshot` (final URL, final domain, page title, body SHA-256). Re-scan later
and compare:

```sh
node adsafe.js check https://advertiser.example --json > approved.json
# ...some time later...
node adsafe.js compare approved.json https://advertiser.example
```

A changed **final domain** is a material `FAIL`-level change. A changed
**title** or **final URL** is a material `WARN`. A body-hash-only change is
reported as informational, since dynamic pages change legitimately.

## Safety & hardening

- **SSRF hygiene.** Because adsafe runs server-side, it refuses non-`http(s)`
  schemes and any host that resolves to a private / loopback / link-local /
  CGNAT address (including cloud metadata `169.254.169.254`, and the 6to4 and
  Teredo IPv6 encodings of those addresses). Every hop is re-checked, not just
  the input, and the validated address is pinned into the connection so a name
  cannot resolve to something else in between. This covers the RDAP lookup's
  own redirects too, not only the destination chain.
- **Timeouts.** Every network call has a 10s timeout; the whole scan has a 45s
  budget. Bodies are capped at 2 MB.
- **Untrusted content.** Fetched pages are treated as data. They are parsed for
  `<title>` and `<meta refresh>` only, and never executed.

## Known limitations

- **The scanner identifies itself.** It sends a fixed `adsafe/…` User-Agent from
  a stable address. A destination that wants to show us a different page than it
  shows a browser can do so with one server rule. This is inherent to any
  non-browser checker; it is why swap detection and re-scans exist, and why a
  clean scan is evidence rather than proof.
- **It reads pages, it does not run them.** Bodies are parsed as text and never
  executed. That is a safety property, and it means a redirect assembled at
  runtime by JavaScript cannot be resolved. A refresh tag written
  by a script, and the common shapes of scripted redirect, raise a WARN instead
  of being followed.
- **Reputation feeds are a floor, not a ceiling.** A destination registered
  minutes ago and not yet reported is clean to every feed on earth. That is what
  the domain-age signal is for, and why "no hits" is never on its own a reason
  to trust something.
- **Two keyed providers are stubs.** Google Safe Browsing and PhishTank
  implement the provider interface and report `disabled` without an API key.
  They are clearly marked in the output; nothing silently pretends to screen.

## Run it yourself (for security researchers)

```sh
git clone https://github.com/tipbar/adsafe && cd adsafe

# Offline test suite (mocked network, never hits the wire):
npm test             # or: node --test 'test/*.test.js'

# The one live integration test (opt-in):
ADSAFE_INTEGRATION=1 node --test test/integration.test.js

# Scan anything:
node adsafe.js check https://example.com --json
```

There is nothing to install and nothing to trust beyond Node itself and the code
in this repo. Read `lib/verdict.js` for the entire severity policy in one file.
Found a detection gap or a false positive? Open an issue or PR.

## Project layout

```
adsafe.js            CLI entry (check / compare)
lib/fetch.js         default network fetcher (injectable; TLS cert capture)
lib/ssrf.js          SSRF guard (private-IP + scheme refusal)
lib/redirects.js     redirect-chain resolution (HTTP + meta-refresh)
lib/feeds.js         reputation providers (URLhaus, OpenPhish, keyed stubs)
lib/rdap.js          domain-age lookup via RDAP
lib/snapshot.js      swap-detection fingerprint + compare
lib/verdict.js       the entire severity policy (facts -> reasons -> verdict)
lib/scan.js          orchestrator (budget, parallelism, report assembly)
test/                node:test suites (offline) + one opt-in live test
```

## Why this code is public

This scanner defends against bad ad content: phishing pages, malware drops,
bait-and-switch redirects. Reputation feeds and human review back it up.
Publishing the code that vets every link means you can read exactly how a
destination gets approved, audit it, and send us the detections we are missing.

Anti-fraud logic is the opposite case. Its adversary is the supply side gaming
payouts, so publishing it would just be a manual. Open the shield against bad
ads, keep the shield against bad clicks closed.

## Contributing

Bug reports, new detections, and evasion techniques we miss are all welcome. See
[CONTRIBUTING.md](./CONTRIBUTING.md). Security issues go through
[SECURITY.md](./SECURITY.md), not public issues.

## License

This repository is licensed under the [Apache-2.0 License](./LICENSE).

adsafe is part of the [Tipbar](https://tipbar.ai) project. The license covers
the code only. "Tipbar", the Tipbar mark, and `brand/tipbar.png` are
trademarks of Achieve Total Marketing LLC.
