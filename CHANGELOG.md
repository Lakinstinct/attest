# Changelog

All notable changes to attest are recorded here. Versions read `V<major>.<two-digit minor>`:
`V1.00` is the first working version, `V1.01` the first change after it, and a
major rewrite bumps the major.

## V1.00 - first working version

- One command scans a repository, a live URL, or both, and writes one JSON
  report plus a self-contained HTML report.
- Nine checks, each with its own verdict and its own evidence: committed
  secrets, dependency vulnerabilities, licence conflicts, repository standard,
  Supabase row level security, security headers and CSP, TLS and certificate
  state, debug and admin routes, and the per-build security pass.
- Secrets: gitleaks when it is installed, otherwise a built-in ruleset that
  records exactly which files and commits it read.
- Dependencies: exact versions are resolved from lockfiles and pinned manifests
  and queried against the free OSV.dev API.
- Verdicts: `pass`, `warn`, `fail`, `not_measured`, `error`. A check that could
  not run reports `not_measured`; the headline then says the scan is incomplete
  instead of clean.
- Every finding carries at least one observation (file and line, HTTP status and
  header, TLS field, or advisory record). The renderer refuses a finding with no
  evidence.
