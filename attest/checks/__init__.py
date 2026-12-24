"""Check registry. Each check returns a CheckResult and never raises."""

from typing import Dict, List, Type

from ..model import CheckResult

REGISTRY: Dict[str, type] = {}


def register(cls: type) -> type:
    REGISTRY[cls.id] = cls
    return cls


def all_checks() -> List[type]:
    from . import (  # noqa: F401  (import for side effects)
        secrets,
        dependencies,
        licences,
        repo_standard,
        rls,
        headers,
        tls,
        routes,
        build_pass,
    )

    return [REGISTRY[k] for k in [
        "secrets",
        "dependencies",
        "licences",
        "repo_standard",
        "rls",
        "headers",
        "tls",
        "routes",
        "build_pass",
    ]]


def by_id() -> Dict[str, type]:
    return {c.id: c for c in all_checks()}
