"""Shared, fail-closed case-root resolution for both MCP boundaries."""

from __future__ import annotations

import os
import re
from pathlib import Path


CASE_ROOT_ENV = "GEN134_PROOF_CASE_ROOT"
CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")


def resolve_case_root(project_root: Path) -> Path:
    """Return the one writable case root shared by offline and effectful MCPs."""

    configured = os.environ.get(CASE_ROOT_ENV, "").strip()
    source_cases = project_root / "cases"
    root = (
        Path(configured).expanduser()
        if configured
        else (
            source_cases
            if source_cases.is_dir()
            else Path.cwd() / ".agentreleasegate" / "cases"
        )
    )
    root.mkdir(parents=True, exist_ok=True)
    if root.is_symlink():
        raise ValueError("case root must not be a symlink")
    return root.resolve(strict=True)


def resolve_case_path(project_root: Path, case_id: str) -> Path:
    """Resolve one simple case identifier without allowing root escape."""

    if not isinstance(case_id, str) or not CASE_ID_RE.fullmatch(case_id):
        raise ValueError("case_id must be a simple local identifier")
    root = resolve_case_root(project_root)
    candidate = (root / case_id).resolve(strict=False)
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError("case_id escapes the configured case root") from exc
    return candidate


__all__ = ["CASE_ID_RE", "CASE_ROOT_ENV", "resolve_case_path", "resolve_case_root"]
