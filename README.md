# attest

[![CI](https://github.com/Lakinstinct/attest/actions/workflows/ci.yml/badge.svg)](https://github.com/Lakinstinct/attest/actions/workflows/ci.yml)
[![licence: GPL-3.0](https://img.shields.io/badge/licence-GPL--3.0-10b981.svg)](LICENSE)

**One verdict per security check, with the evidence behind each one.**

Attest scans a repository, a live app URL, or both, runs every check below, and
returns a single report: one verdict per check, and for every finding the exact
line, header or response that proves it. It reads like a multi-engine file scan,
except the target is a codebase and the service it points at.

The rule that shapes the whole tool: **a check that did not run is reported as
`not_measured`, never as a pass.** The overall verdict then says the scan is
incomplete. A clean report means every listed check actually measured something
and found nothing.

## Checks

| id | What it measures | Source |
| --- | --- | --- |
| `secrets` | Committed keys, tokens and private keys, in the working tree and in history | [gitleaks](https://github.com/gitleaks/gitleaks) when installed, else the built-in ruleset |
| `dependencies` | Known vulnerabilities in resolved dependency versions | [OSV.dev](https://osv.dev) query API (free, no key) |
| `licences` | The repository licence, and copyleft dependencies inside a permissive project | SPDX fingerprints + lockfile metadata |
| `repo_standard` | README, changelog, contributing, security policy, templates, CI, badge, pinned versions, tags, merge trail | git + filesystem |
| `rls` | Supabase tables that answer a plain anon-key `SELECT` with rows | PostgREST anon-key probe |
| `headers` | Security headers and the Content-Security-Policy, read from the live response | HTTP |
| `tls` | Certificate chain, expiry, host coverage, negotiated protocol, http redirect | TLS handshake |
| `routes` | Debug, admin and config paths left reachable, matched against response signatures | bounded GET probe |
| `build_pass` | The per-build pass: no committed env files, no secrets in the shipped bundle, a tagged release, CI that runs tests, a request id on responses | filesystem, git, HTTP |

## Install

Python 3.10 or newer (CI runs 3.10 to 3.13). No third-party packages are required.

```bash
git clone https://github.com/Lakinstinct/attest
cd attest
pipx install .        # or: pip install .
```

Optional: install [gitleaks](https://github.com/gitleaks/gitleaks) and attest
will use it for the secrets check instead of the built-in ruleset. The report
records which engine ran either way.

## Use

```bash
# a repository
attest scan --repo https://github.com/owner/project --html report.html

# a live app
attest scan --url https://app.example.com --html report.html

# both, plus the database and the built bundle
attest scan \
  --repo ./my-app \
  --url https://app.example.com \
  --supabase-url https://project.supabase.co \
  --supabase-key "$SUPABASE_ANON_KEY" \
  --build-dir ./dist \
  --out report.json --html report.html
```

`attest checks` lists the checks and what each one needs. `attest scan --checks
secrets,tls` runs a subset.

### Exit codes

| code | meaning |
| --- | --- |
| 0 | every check measured, nothing at or above `--fail-on` |
| 1 | a finding at or above `--fail-on` (default `high`) |
| 2 | the scan is incomplete: a check was not measured, or errored |

`--fail-on` takes `critical`, `high`, `medium`, `low` or `info`.

## The report

The JSON report (`--out`) is the machine copy: `schema`, `tool`, `targets`,
`overall`, and one object per check with `verdict`, `measured`, `summary`,
`findings[]` and `evidence[]`.

The HTML report (`--html`) is one self-contained file: no fonts, no scripts, no
network. It opens on the overall verdict, then one card per check, and every
finding expands to the observation behind it. Light, dark and system themes are
built in.

Every finding carries at least one evidence object:

- `line` - `path:line` plus the matched text, with the secret redacted to a
  prefix, a length and a SHA-256 fingerprint
- `http` - the URL, the status, and the header or body excerpt that matched
- `tls` - the field read from the handshake (protocol, cipher, `notAfter`, SANs)
- `file` - a path and the content or the absence that matters
- `command` - the command and its output
- `metadata` - an advisory id, alias list, manifest and fixed version

The renderer raises if a finding has no evidence, so a claim that was not
observed cannot reach the page.

## What attest does not do

- It does not write to, authenticate against, or change the target.
- It does not guess at a version it could not resolve; a floating range without a
  lockfile is listed as not checked.
- It does not replace a human read of an advisory. It tells you which package at
  which version matched which record, and what the fixed version is.
- It does not claim a clean pass for a check whose input was missing.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Work on a branch, open a pull request,
and keep every finding attached to its evidence.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
