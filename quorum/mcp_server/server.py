"""One least-privilege stdio MCP tool for the Gen134 proof quorum."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if __package__ and "." in __package__:
    from ..campaign_report import CampaignReportError, write_prepare_reports
    from ..campaign_runner import prepare_mesh_campaign
    from ..case_root import CASE_ROOT_ENV, resolve_case_path, resolve_case_root
    from ..multisubstrate_v2 import V2_OPERATIONS, execute_v2
    from ..proof_quorum import OPERATIONS as V1_OPERATIONS, QuorumError, execute_operation
else:  # pragma: no cover - source-first execution
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    from campaign_report import CampaignReportError, write_prepare_reports  # noqa: E402
    from campaign_runner import prepare_mesh_campaign  # noqa: E402
    from case_root import CASE_ROOT_ENV, resolve_case_path, resolve_case_root  # noqa: E402
    from multisubstrate_v2 import V2_OPERATIONS, execute_v2  # noqa: E402
    from proof_quorum import OPERATIONS as V1_OPERATIONS, QuorumError, execute_operation  # noqa: E402


OPERATIONS = V1_OPERATIONS + V2_OPERATIONS + ("prepare_mesh_campaign",)
Operation = Literal[
    "prepare_mesh_campaign",
    "bind_original",
    "plan_campaign",
    "render_request",
    "ingest_review",
    "reduce",
    "freeze_revision",
    "verify_revision",
    "status",
    "plan_multisubstrate",
    "export_handoff",
    "import_review",
    "close_campaign",
    "reduce_v2",
    "render_synthesis",
    "ingest_synthesis",
    "freeze_lineage",
    "campaign_status",
]
CASE_ROOT = PROJECT_ROOT / "cases"
SECRET_COMPONENT_RE = re.compile(
    r"(^\.env(?:\.|$)|(?:^|[._-])(?:secret|secrets|credential|credentials|"
    r"token|tokens|api[_-]?key|private[_-]?key|keystore|key-store)(?:[._-]|$))",
    re.IGNORECASE,
)


def _allowed_input_roots() -> list[Path]:
    roots = [PROJECT_ROOT.resolve(strict=False), Path.cwd().resolve(strict=False)]
    configured = os.environ.get("GEN134_PROOF_INPUT_ROOTS", "")
    for raw_root in configured.split(os.pathsep):
        if raw_root.strip():
            roots.append(Path(raw_root.strip()).expanduser().resolve(strict=False))
    return roots


def _guard_input_path(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise QuorumError(f"{label} must be a non-empty path")
    raw = Path(value).expanduser()
    candidate = raw if raw.is_absolute() else PROJECT_ROOT / raw
    for part in (candidate, *candidate.parents):
        try:
            if part.exists() and part.is_symlink():
                raise QuorumError(f"{label} contains a symlink")
        except OSError as exc:
            raise QuorumError(f"{label} path cannot be inspected") from exc
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise QuorumError(f"{label} does not resolve to an existing path") from exc
    if not any(resolved == root or root in resolved.parents for root in _allowed_input_roots()):
        raise QuorumError(f"{label} is outside PROJECT_ROOT and GEN134_PROOF_INPUT_ROOTS")
    if any(SECRET_COMPONENT_RE.search(component) for component in resolved.parts):
        raise QuorumError(f"{label} matches a forbidden secret/credential path")
    entries = [resolved]
    if resolved.is_dir():
        entries.extend(resolved.rglob("*"))
    for entry in entries:
        if entry.is_symlink():
            raise QuorumError(f"{label} tree contains a symlink")
        if SECRET_COMPONENT_RE.search(entry.name):
            raise QuorumError(f"{label} tree contains a forbidden secret/credential name")
    return str(resolved)


def _guard_operation_arguments(operation: Operation, arguments: dict[str, Any] | None) -> dict[str, Any]:
    guarded = dict(arguments or {})
    fields = {
        "prepare_mesh_campaign": ("source_path", "roster_path", "rubric_path"),
        "bind_original": ("source_path", "rubric_path"),
        "freeze_revision": ("revised_source_path",),
        "ingest_review": ("review_return_path", "raw_response_path"),
        "import_review": ("raw_response_path", "operator_receipt_path"),
        "ingest_synthesis": ("raw_response_path",),
    }.get(operation, ())
    for field in fields:
        if field in guarded and guarded[field] is not None:
            guarded[field] = _guard_input_path(guarded[field], field)
    return guarded


def _case_root() -> Path:
    try:
        return resolve_case_root(PROJECT_ROOT)
    except ValueError as exc:
        raise QuorumError(str(exc)) from exc


def _case_path(case_id: str) -> Path:
    try:
        return resolve_case_path(PROJECT_ROOT, case_id)
    except ValueError as exc:
        raise QuorumError(str(exc)) from exc


def create_server() -> FastMCP:
    server = FastMCP(
        "gen134-proof-quorum",
        instructions=(
            "Offline content-addressed review campaign controller. It exports portable "
            "manual packets, imports exact raw evidence, closes and reduces campaigns, "
            "binds frontier synthesis, and freezes original-to-revision lineage. It has "
            "no provider client, browser control, credential access, spend, or publish "
            "capability. HASHED_NOT_SIGNED never means model-signed or certified."
        ),
    )

    @server.tool(
        name="review_artifact_quorum",
        description=(
            "Run one bounded offline Gen134 operation. Use prepare_mesh_campaign for "
            "one-call binding, planning, handoff export, and deterministic prepared-only "
            "reports; then import_review or ingest_review, "
            "close_campaign, reduce_v2, render_synthesis, ingest_synthesis, "
            "freeze_revision, verify_revision, freeze_lineage, campaign_status. "
            "The tool never calls a model, pilots a UI, spends, sends, or publishes."
        ),
    )
    async def review_artifact_quorum(
        operation: Operation,
        case_id: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            guarded = _guard_operation_arguments(operation, arguments)
            if operation == "prepare_mesh_campaign":
                prepared = prepare_mesh_campaign(case_dir=_case_path(case_id), **guarded)
                return {**prepared, "reports": write_prepare_reports(prepared)}
            if operation in V2_OPERATIONS:
                return execute_v2(operation, _case_path(case_id), guarded)
            return execute_operation(operation, _case_path(case_id), guarded)
        except (CampaignReportError, QuorumError, OSError, ValueError) as exc:
            return {
                "state": "ANDON_REJECTED",
                "operation": operation,
                "error": str(exc),
                "effects": {
                    "provider_calls_by_core": 0,
                    "ui_actions_by_core": 0,
                    "cost_usd": 0,
                    "external_side_effects": 0,
                },
            }

    return server


def main() -> None:
    create_server().run(transport="stdio")


if __name__ == "__main__":
    main()


__all__ = ["CASE_ROOT", "OPERATIONS", "create_server", "main"]
