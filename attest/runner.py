"""Runs the checks and assembles one report."""

import os
import shutil
import tempfile
import time
from typing import Dict, List, Optional

from . import SCHEMA, __version__
from .checks import by_id
from .model import ERROR, CheckResult, Report, Evidence
from . import util


def prepare_repo(repo: Optional[str], workdir: str) -> Dict[str, object]:
    """Accept a path or a URL. Returns context fields and what happened."""
    out: Dict[str, object] = {"repo_path": None, "repo_input": repo, "repo_source": None, "repo_log": ""}
    if not repo:
        return out
    if repo.startswith("http://") or repo.startswith("https://") or repo.startswith("git@"):
        path, log = util.clone(repo, depth=80)
        out["repo_log"] = log
        if path:
            out["repo_path"] = path
            out["repo_source"] = "clone"
        return out
    if os.path.isdir(repo):
        out["repo_path"] = os.path.abspath(repo)
        out["repo_source"] = "local"
        return out
    out["repo_log"] = "path does not exist: %s" % repo
    return out


def run_scan(
    repo: Optional[str] = None,
    url: Optional[str] = None,
    supabase_url: Optional[str] = None,
    supabase_key: Optional[str] = None,
    supabase_tables: Optional[List[str]] = None,
    build_dir: Optional[str] = None,
    only: Optional[List[str]] = None,
    history_commits: int = 200,
    command: str = "",
) -> Report:
    started = time.time()
    workdir = tempfile.mkdtemp(prefix="attest-")
    ctx: Dict[str, object] = {
        "workdir": workdir,
        "url": url,
        "supabase_url": supabase_url,
        "supabase_key": supabase_key,
        "supabase_tables": supabase_tables or [],
        "build_dir": build_dir,
        "history_commits": history_commits,
    }
    ctx.update(prepare_repo(repo, workdir))

    registry = by_id()
    wanted = only or list(registry.keys())
    results: List[CheckResult] = []
    for check_id in wanted:
        cls = registry.get(check_id)
        if cls is None:
            results.append(
                CheckResult(id=check_id, title=check_id, verdict=ERROR, measured=False,
                            summary="unknown check id", evidence=[Evidence("metadata", "cli", "no such check")])
            )
            continue
        check = cls(ctx)
        try:
            results.append(check.run())
        except Exception as exc:  # a crash is a result, never a silent pass
            results.append(
                CheckResult(
                    id=check_id,
                    title=getattr(cls, "title", check_id),
                    verdict=ERROR,
                    measured=False,
                    summary="check crashed: %s: %s" % (type(exc).__name__, exc),
                    evidence=[Evidence("metadata", "traceback", "%s: %s" % (type(exc).__name__, exc))],
                )
            )

    targets = {
        "repo": {
            "input": repo,
            "path": ctx.get("repo_path"),
            "source": ctx.get("repo_source"),
            "remote": util.git_remote(ctx["repo_path"]) if ctx.get("repo_path") else "",
            "branch": util.git_branch(ctx["repo_path"]) if ctx.get("repo_path") else "",
            "log": ctx.get("repo_log"),
        },
        "url": url,
        "supabase": {"url": supabase_url, "key_present": bool(supabase_key)},
        "build_dir": build_dir,
    }
    report = Report(
        targets=targets,
        checks=results,
        tool_version=__version__,
        schema=SCHEMA,
        started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        generated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        duration_ms=int((time.time() - started) * 1000),
        command=command,
        environment={"python": "%d.%d" % (os.sys.version_info[0], os.sys.version_info[1]),
                     "platform": os.sys.platform},
    )
    if ctx.get("repo_source") == "clone" and ctx.get("repo_path"):
        shutil.rmtree(ctx["repo_path"], ignore_errors=True)
    return report
