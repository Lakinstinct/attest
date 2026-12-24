"""attest command line."""

import argparse
import json
import sys

from . import __version__
from .checks import all_checks
from .model import SEVERITIES
from .render.html import render_html
from .render.text import render_text
from .runner import run_scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="attest",
        description="One verdict per security check, with the evidence behind each one.",
    )
    p.add_argument("--version", action="version", version="attest %s" % __version__)
    sub = p.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan a repository, a live URL, or both")
    scan.add_argument("--repo", help="repository path or clone URL")
    scan.add_argument("--url", help="live app URL")
    scan.add_argument("--supabase-url", help="Supabase project URL for the RLS check")
    scan.add_argument("--supabase-key", help="Supabase anon key for the RLS check")
    scan.add_argument("--supabase-table", action="append", default=[], help="limit the RLS check to this table (repeatable)")
    scan.add_argument("--build-dir", help="built asset directory to scan for shipped secrets")
    scan.add_argument("--checks", help="comma separated check ids (default: all)")
    scan.add_argument("--history-commits", type=int, default=200, help="commits read by the secret history scan")
    scan.add_argument("--out", help="write the JSON report to this path")
    scan.add_argument("--html", help="write a self-contained HTML report to this path")
    scan.add_argument("--json", action="store_true", help="print the JSON report instead of text")
    scan.add_argument("--fail-on", default="high", choices=list(SEVERITIES),
                      help="exit 1 when a finding at or above this severity exists (default: high)")

    sub.add_parser("checks", help="list the checks and what each needs")
    sub.add_parser("version", help="print the version")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in (None, "version"):
        print("attest %s" % __version__)
        return 0
    if args.command == "checks":
        for cls in all_checks():
            print("%-14s %-32s needs: %s" % (cls.id, cls.title, ", ".join(cls.needs) or "-"))
        return 0

    if not args.repo and not args.url:
        print("attest: give --repo, --url, or both", file=sys.stderr)
        return 2

    only = [c.strip() for c in args.checks.split(",")] if args.checks else None
    report = run_scan(
        repo=args.repo,
        url=args.url,
        supabase_url=args.supabase_url,
        supabase_key=args.supabase_key,
        supabase_tables=args.supabase_table,
        build_dir=args.build_dir,
        only=only,
        history_commits=args.history_commits,
        command="attest scan " + " ".join(
            part for part in [
                ("--repo %s" % args.repo) if args.repo else "",
                ("--url %s" % args.url) if args.url else "",
                ("--checks %s" % args.checks) if args.checks else "",
                ("--build-dir %s" % args.build_dir) if args.build_dir else "",
            ] if part
        ),
    )
    data = report.to_dict()

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(data))

    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(render_text(data))
        if args.out:
            print("\nJSON report: %s" % args.out)
        if args.html:
            print("HTML report: %s" % args.html)
    return report.exit_code(args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
