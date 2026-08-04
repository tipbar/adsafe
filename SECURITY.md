# Security

adsafe screens untrusted advertiser destinations, and it is used as a gate:
a PASS is what allows an ad to serve. So there are two classes of security
issue here, and both matter.

## Reporting a vulnerability

Please do not open a public GitHub issue for security reports.

Use GitHub's private vulnerability reporting on this repository (Security tab,
"Report a vulnerability"). We will respond as quickly as we can, and we will
credit you in the fix's release notes unless you prefer otherwise.

## Scope

**Gate bypasses.** Anything that makes a malicious destination earn a clean
PASS, or that downgrades a genuine FAIL. Examples: content the scanner cannot
see, a redirect chain it resolves differently than a browser would, a decoding
or parsing differential, a feed result that gets lost or misreported.

**Attacks on the scanner itself.** SSRF (it fetches attacker-supplied URLs by
design), resource exhaustion, or anything that lets fetched content escape being
treated as inert data.

Findings that only affect the scanner's own accuracy without a security
consequence are welcome as normal issues rather than vulnerability reports.
