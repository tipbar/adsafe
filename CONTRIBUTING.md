# Contributing

Bug reports, new detections, and evasion techniques we miss are all welcome as
GitHub issues. For code changes, please open an issue first so we can agree on
the approach.

## Ground rules

- **Zero runtime dependencies.** Node's standard library only. This is the
  project's hard rule rather than a preference, see [`README.md`](README.md).
- **Never convert a genuine FAIL into a PASS.** A check that cannot complete
  reports unavailable; it never reports clean. When in doubt, fail closed.
- **Fetched content is data, never code.** It is parsed, never executed.
- Every network call keeps its timeout, and every fetched URL keeps its SSRF
  check, including every redirect hop.

## Tests

```sh
npm test
```

New detections should come with a test that fails before the change. If you are
reporting an evasion rather than fixing one, a failing test case is the most
useful possible bug report.

Security issues go through [`SECURITY.md`](SECURITY.md), not public issues.
