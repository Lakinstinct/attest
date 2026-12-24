# Contributing

Thanks for helping. Attest is small on purpose: standard library only, one file
per check, and no network call a check does not declare.

## Add a check

1. Create `attest/checks/<name>.py` with a class that extends `Check`.
2. Set `id`, `title`, and `needs` (`repo`, `url`, or `supabase`).
3. In `run()`, return `self.result(verdict, summary)`.
4. Every finding goes through `self.add(...)` with at least one `self.observe(...)`
   evidence object. A finding without evidence raises when the report is
   serialised, which is the point.
5. If the check cannot measure its target, return `self.not_measured(reason)`.
   Never return `pass` for something you did not read.
6. Register the id in `attest/checks/__init__.py` and add it to the README table.

## Rules the checks follow

- **Observed only.** A finding exists because a file line, a header, a status
  code or an advisory record was read. No heuristic result is stated as fact.
- **Redacted secrets.** Never print a secret value. `util.redact()` shows a short
  prefix, the length and a SHA-256 fingerprint.
- **Read-only.** No check writes to a target, authenticates, or changes state.
  The route probe is a bounded list of GETs.
- **Bounded.** Every network call has a timeout and a cap. Note the cap in the
  check's `notes` so the report says what was not covered.

## Development

```bash
git clone https://github.com/Lakinstinct/attest
cd attest
python3 -m unittest discover -s tests -v
python3 -m attest scan --repo . --checks secrets,licences,repo_standard
```

Work on a branch and open a pull request. `main` only carries released code.

## Commit messages

`check(secrets): read full history` - scope, then what changed.
