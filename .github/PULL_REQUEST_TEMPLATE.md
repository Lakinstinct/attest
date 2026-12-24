## What changed

<!-- one or two sentences -->

## Check affected

<!-- check id, or "none" for docs and tooling -->

## Evidence

- [ ] `python3 -m unittest discover -s tests` passes
- [ ] `python3 -m attest scan --repo . --checks secrets,licences,repo_standard` runs
- [ ] New finding paths attach at least one `observe()` evidence object
- [ ] No secret value is printed anywhere; redaction used
- [ ] README table and CHANGELOG updated
