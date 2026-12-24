# Security policy

## Reporting a vulnerability

Open a private security advisory on this repository (Security -> Advisories ->
Report a vulnerability). Please do not open a public issue for a vulnerability.

Include the attest version (`attest version`), the check id, the target type
(repository or URL) and the smallest reproduction you can manage. A report that
shows a false `pass` is as valuable as one that shows a false finding: the first
is a hole in the scanner, the second is noise that teaches people to ignore it.

## Scope

Attest reads repositories and makes read-only HTTP requests. It never writes to a
target, never authenticates, and never stores a secret value it finds; findings
carry a redacted fingerprint instead.

## Supported versions

The latest tagged release on `main`.
