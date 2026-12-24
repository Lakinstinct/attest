"""Shared helpers: git, HTTP, redaction, small parsers. Standard library only."""

import hashlib
import json
import math
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

USER_AGENT = "attest/1.00 (+https://github.com/Lakinstinct/attest)"
DEFAULT_TIMEOUT = 20


def run(cmd: List[str], cwd: Optional[str] = None, timeout: int = 120) -> Tuple[int, str, str]:
    """Run a command, never raise. Returns (code, stdout, stderr)."""
    try:
        p = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=dict(os.environ, GIT_TERMINAL_PROMPT="0"),
        )
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "not installed: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss: %s" % (timeout, " ".join(cmd))


def which(name: str) -> Optional[str]:
    return shutil.which(name)


def is_git_repo(path: str) -> bool:
    return os.path.isdir(os.path.join(path, ".git"))


def git_files(path: str) -> List[str]:
    code, out, _ = run(["git", "ls-files"], cwd=path)
    if code != 0:
        return []
    return [line for line in out.splitlines() if line.strip()]


def git_tags(path: str) -> List[str]:
    code, out, _ = run(["git", "tag", "--list"], cwd=path)
    return [t for t in out.splitlines() if t.strip()] if code == 0 else []


def git_branch(path: str) -> str:
    code, out, _ = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=path)
    return out.strip() if code == 0 else ""


def git_log(path: str, limit: int = 50) -> List[str]:
    code, out, _ = run(["git", "log", "--oneline", "-n", str(limit)], cwd=path)
    return out.splitlines() if code == 0 else []


def git_remote(path: str) -> str:
    code, out, _ = run(["git", "config", "--get", "remote.origin.url"], cwd=path)
    return out.strip() if code == 0 else ""


def git_merge_commits(path: str, limit: int = 200) -> int:
    code, out, _ = run(["git", "log", "--merges", "--oneline", "-n", str(limit)], cwd=path)
    return len(out.splitlines()) if code == 0 else 0


def clone(url: str, depth: int = 80) -> Tuple[Optional[str], str]:
    """Shallow clone into a temp dir. Returns (path, log)."""
    dest = tempfile.mkdtemp(prefix="attest-clone-")
    code, out, err = run(
        ["git", "clone", "--depth", str(depth), "--no-single-branch", url, dest], timeout=300
    )
    if code != 0:
        return None, (err or out).strip()[:2000]
    return dest, "cloned %s (depth %d)" % (url, depth)


def redact(value: str, keep: int = 4) -> str:
    """Never print a secret. Show a short prefix, the length and a fingerprint."""
    if not value:
        return ""
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8]
    head = value[:keep]
    return "%s... (len=%d, sha256:%s)" % (head, len(value), digest)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_get(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = DEFAULT_TIMEOUT,
    follow: bool = True,
    max_bytes: int = 512 * 1024,
) -> Dict[str, object]:
    """GET a URL and return status, headers, body text and timing.

    Never raises for HTTP errors: an error status is a measurement, not a crash.
    """
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Accept", "*/*")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    handlers = [] if follow else [NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes)
            return {
                "url": url,
                "final_url": resp.geturl(),
                "status": resp.status,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "header_lines": ["%s: %s" % (k, v) for k, v in resp.headers.items()],
                "body": raw.decode("utf-8", "replace"),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(max_bytes)
        except Exception:
            raw = b""
        return {
            "url": url,
            "final_url": exc.geturl() if hasattr(exc, "geturl") else url,
            "status": exc.code,
            "headers": {k.lower(): v for k, v in (exc.headers or {}).items()},
            "header_lines": ["%s: %s" % (k, v) for k, v in (exc.headers or {}).items()],
            "body": raw.decode("utf-8", "replace"),
            "error": None,
        }
    except Exception as exc:  # network, DNS, TLS, timeout
        return {
            "url": url,
            "final_url": url,
            "status": 0,
            "headers": {},
            "header_lines": [],
            "body": "",
            "error": "%s: %s" % (type(exc).__name__, exc),
        }


def http_post_json(url: str, payload: object, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, object]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"status": resp.status, "body": resp.read().decode("utf-8", "replace"), "error": None}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": exc.read().decode("utf-8", "replace"), "error": None}
    except Exception as exc:
        return {"status": 0, "body": "", "error": "%s: %s" % (type(exc).__name__, exc)}


def tls_probe(host: str, port: int = 443, timeout: int = 15) -> Dict[str, object]:
    """Handshake with the site and return certificate and cipher facts."""
    out: Dict[str, object] = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket_connect(host, port, timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                out["protocol"] = tls.version()
                out["cipher"] = tls.cipher()[0] if tls.cipher() else ""
                out["cert"] = cert
                out["ok"] = True
    except Exception as exc:
        out["ok"] = False
        out["error"] = "%s: %s" % (type(exc).__name__, exc)
    return out


class socket_connect:
    """Tiny context manager so the ssl probe stays readable."""

    def __init__(self, host: str, port: int, timeout: int):
        import socket

        self.sock = socket.create_connection((host, port), timeout=timeout)

    def __enter__(self):
        return self.sock

    def __exit__(self, *exc):
        try:
            self.sock.close()
        except Exception:
            pass


def parse_semverish(version: str) -> str:
    """Trim a range spec down to the exact version it pins, if it pins one."""
    v = version.strip()
    v = v.lstrip("^~>=< ")
    v = v.split(" ")[0]
    return v


def read_text(path: str, limit: int = 400000) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def rel(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root)
    except ValueError:
        return path


IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def host_of(url: str) -> str:
    m = re.match(r"^[a-z]+://([^/:]+)", url, re.I)
    return m.group(1) if m else url
