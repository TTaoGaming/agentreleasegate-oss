"""Deterministic public reports for a prepared review campaign.

The renderer consumes only the strict ``prepare_mesh_campaign`` result contract.
It does not inspect provider state, infer reviews, or promote preparation to a
quorum result.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Mapping

if __package__:
    from . import proof_quorum as pq
else:  # pragma: no cover - source-first execution
    import proof_quorum as pq


REPORT_SCHEMA_ID = "agentreleasegate.prepared_mesh_report.v1"
PREPARED_STATE = "MESH_CAMPAIGN_PREPARED_NOT_DISPATCHED"
REPLAY_STATE = "SUPPRESSED_IDEMPOTENT"
EVIDENCE_CEILING = (
    "PREPARED_BYTES_ONLY_NO_REVIEWS_NO_RUNTIME_NO_IDENTITY_NO_COMMERCIAL_PROOF"
)
HASH_FIELDS = (
    "input_fingerprint",
    "artifact_content_sha256",
    "artifact_manifest_sha256",
    "rubric_sha256",
    "output_schema_sha256",
    "prompt_sha256",
    "roster_sha256",
    "preparation_receipt_sha256",
)
TOP_LEVEL_FIELDS = {
    "state",
    "case_dir",
    "artifact_id",
    "run_id",
    *HASH_FIELDS,
    "evidence_ceiling",
    "configured",
    "observed",
    "assignments",
    "preparation_receipt_path",
    "effects",
    "one_next_action",
}
CONFIGURED_FIELDS = {
    "assignments",
    "canonical_families",
    "developer_organizations",
    "provider_accounts",
    "gateways",
    "fault_domains",
}
OBSERVED_FIELDS = {
    "completed_reviews",
    "provider_receipt_bound_reviews",
    "strict_quorum_reviews",
    "missing_returns",
}
ASSIGNMENT_FIELDS = {
    "assignment_id",
    "transport_kind",
    "canonical_lineage",
    "gateway_id",
    "fault_domain_id",
    "handoff_path",
    "handoff_sha256",
}
EFFECT_FIELDS = {
    "provider_calls",
    "ui_actions",
    "cost_usd",
    "external_side_effects",
}


class CampaignReportError(ValueError):
    """The prepare result or report bundle violates the public contract."""


def _require_fields(value: Mapping[str, Any], required: set[str], label: str) -> None:
    missing = sorted(required - set(value))
    if missing:
        raise CampaignReportError(f"{label} missing required fields: {missing}")


def _require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CampaignReportError(f"{label} must be non-empty text")
    return value


def _require_count(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CampaignReportError(f"{label} must be a non-negative integer")
    return value


def _validate_prepare_result(result: Mapping[str, Any]) -> None:
    if not isinstance(result, Mapping):
        raise CampaignReportError("prepare result must be an object")
    _require_fields(result, TOP_LEVEL_FIELDS, "prepare result")
    if result["state"] not in {PREPARED_STATE, REPLAY_STATE}:
        raise CampaignReportError("prepare result is not a prepared or idempotent-replay state")
    for field in ("case_dir", "artifact_id", "run_id", "preparation_receipt_path", "one_next_action"):
        _require_text(result[field], field)
    if result["evidence_ceiling"] != EVIDENCE_CEILING:
        raise CampaignReportError(
            "prepared result evidence_ceiling is unsupported"
        )
    for field in HASH_FIELDS:
        try:
            pq._assert_sha(result[field], field)
        except pq.QuorumError as exc:
            raise CampaignReportError(str(exc)) from exc

    configured = result["configured"]
    if not isinstance(configured, Mapping):
        raise CampaignReportError("configured must be an object")
    _require_fields(configured, CONFIGURED_FIELDS, "configured")
    for field in CONFIGURED_FIELDS:
        _require_count(configured[field], f"configured.{field}")

    observed = result["observed"]
    if not isinstance(observed, Mapping) or set(observed) != OBSERVED_FIELDS:
        raise CampaignReportError("observed fields must match the prepared-only contract")
    for field, value in observed.items():
        _require_count(value, f"observed.{field}")
        if field == "missing_returns":
            if value != configured["assignments"]:
                raise CampaignReportError(
                    "missing_returns must equal configured assignments before dispatch"
                )
        elif value != 0:
            raise CampaignReportError("a prepared-only report cannot claim observed reviews")

    assignments = result["assignments"]
    if not isinstance(assignments, list):
        raise CampaignReportError("assignments must be an array")
    if len(assignments) != configured["assignments"]:
        raise CampaignReportError("configured assignment count does not match assignments")
    seen: set[str] = set()
    for index, assignment in enumerate(assignments):
        if not isinstance(assignment, Mapping):
            raise CampaignReportError(f"assignments[{index}] must be an object")
        _require_fields(assignment, ASSIGNMENT_FIELDS, f"assignments[{index}]")
        for field in ASSIGNMENT_FIELDS - {"handoff_sha256"}:
            _require_text(assignment[field], f"assignments[{index}].{field}")
        try:
            pq._assert_sha(assignment["handoff_sha256"], "handoff_sha256")
        except pq.QuorumError as exc:
            raise CampaignReportError(str(exc)) from exc
        assignment_id = str(assignment["assignment_id"])
        if assignment_id in seen:
            raise CampaignReportError("duplicate assignment_id in prepare result")
        seen.add(assignment_id)

    effects = result["effects"]
    if not isinstance(effects, Mapping):
        raise CampaignReportError("effects must be an object")
    _require_fields(effects, EFFECT_FIELDS, "effects")
    for field in EFFECT_FIELDS:
        value = effects[field]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != 0:
            raise CampaignReportError("prepared-only effects must all be numeric zero")


def build_prepare_report(result: Mapping[str, Any]) -> dict[str, Any]:
    """Build one canonical, replay-stable public report object."""

    _validate_prepare_result(result)
    assignments = [
        {field: copy.deepcopy(row[field]) for field in sorted(ASSIGNMENT_FIELDS)}
        for row in sorted(result["assignments"], key=lambda item: item["assignment_id"])
    ]
    body = {
        "schema_id": REPORT_SCHEMA_ID,
        "state": PREPARED_STATE,
        "artifact_id": result["artifact_id"],
        "run_id": result["run_id"],
        "evidence_ceiling": result["evidence_ceiling"],
        "bindings": {field: result[field] for field in HASH_FIELDS[:-1]},
        "configured": {field: result["configured"][field] for field in sorted(CONFIGURED_FIELDS)},
        "observed": {field: result["observed"][field] for field in sorted(result["observed"])},
        "assignments": assignments,
        "preparation_receipt": {
            "path": result["preparation_receipt_path"],
            "sha256": result["preparation_receipt_sha256"],
        },
        "effects": {field: result["effects"][field] for field in sorted(EFFECT_FIELDS)},
        "claim_boundary": {
            "prepared_assignments_are_completed_reviews": False,
            "hashes_are_cryptographic_signatures": False,
            "openrouter_models_are_independent_vendors": False,
            "report_proves_model_weights_identity_or_truth": False,
            "statement": (
                "This report proves preparation and exact byte bindings only. It records no "
                "completed review, model signature, independent-vendor quorum, runtime result, "
                "human approval, or commercial outcome."
            ),
        },
        "one_next_action": result["one_next_action"],
        "stamp_label": pq.STAMP_LABEL,
    }
    return pq.stamp_document(body)


def _cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_prepare_markdown(report: Mapping[str, Any]) -> str:
    """Render stable Markdown from a validated, stamped report object."""

    if not isinstance(report, Mapping) or report.get("schema_id") != REPORT_SCHEMA_ID:
        raise CampaignReportError("unsupported prepared report")
    try:
        pq.verify_stamp(report)
    except pq.QuorumError as exc:
        raise CampaignReportError(str(exc)) from exc
    configured = report["configured"]
    observed = report["observed"]
    lines = [
        "# Agent Release Gate: prepared multi-family review",
        "",
        "**Status:** PREPARED, NOT DISPATCHED",
        "",
        "`COLLECTION_OPEN` means the local collection can accept returns; it does not mean any packet was sent.",
        "",
        f"**Evidence ceiling:** `{report['evidence_ceiling']}`",
        "",
        "## Exact bindings",
        "",
        "| Field | SHA-256 |",
        "|---|---|",
    ]
    lines.extend(
        f"| {_cell(key)} | `{_cell(report['bindings'][key])}` |"
        for key in sorted(report["bindings"])
    )
    lines.extend([
        "",
        "## Prepared panel",
        "",
        "| Assignments | Canonical families | Developer organizations | Provider accounts | Gateways | Fault domains |",
        "|---:|---:|---:|---:|---:|---:|",
        (
            f"| {configured['assignments']} | {configured['canonical_families']} | "
            f"{configured['developer_organizations']} | {configured['provider_accounts']} | "
            f"{configured['gateways']} | {configured['fault_domains']} |"
        ),
        "",
        "## Observed review evidence",
        "",
        "| Measure | Count |",
        "|---|---:|",
    ])
    lines.extend(
        f"| {_cell(key)} | {observed[key]} |" for key in sorted(observed)
    )
    lines.extend([
        "",
        "## Assignments",
        "",
        "| Assignment | Transport | Canonical lineage | Gateway | Fault domain | Handoff path | Handoff SHA-256 |",
        "|---|---|---|---|---|---|---|",
    ])
    for row in report["assignments"]:
        lines.append(
            f"| {_cell(row['assignment_id'])} | {_cell(row['transport_kind'])} | "
            f"{_cell(row['canonical_lineage'])} | {_cell(row['gateway_id'])} | "
            f"{_cell(row['fault_domain_id'])} | `{_cell(row['handoff_path'])}` | "
            f"`{_cell(row['handoff_sha256'])}` |"
        )
    lines.extend([
        "",
        "## Claim boundary",
        "",
        report["claim_boundary"]["statement"],
        "",
        "OpenRouter model variation is one gateway/account fault domain, not multi-vendor independence. "
        "All hashes are `HASHED_NOT_SIGNED`.",
        "",
        "## One next action",
        "",
        report["one_next_action"],
        "",
        f"Preparation receipt: `{report['preparation_receipt']['sha256']}`",
        "",
    ])
    return "\n".join(lines)


def _write_once_or_match(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() != data:
            raise CampaignReportError(f"immutable report conflict: {path.name}")
        return
    path.write_bytes(data)


def write_prepare_reports(result: Mapping[str, Any], output_dir: Path | str | None = None) -> dict[str, Any]:
    """Write byte-stable JSON and Markdown reports next to the prepared case."""

    report = build_prepare_report(result)
    directory = Path(output_dir) if output_dir is not None else Path(result["case_dir"]) / "reports"
    directory = directory.expanduser().resolve(strict=False)
    json_path = directory / "prepared-review.json"
    markdown_path = directory / "prepared-review.md"
    json_bytes = pq.canonical_json_bytes(report) + b"\n"
    markdown_bytes = render_prepare_markdown(report).encode("utf-8")
    for path, data in ((json_path, json_bytes), (markdown_path, markdown_bytes)):
        if path.exists() and path.read_bytes() != data:
            raise CampaignReportError(
                f"immutable report conflict: {path.name}"
            )
    _write_once_or_match(json_path, json_bytes)
    _write_once_or_match(markdown_path, markdown_bytes)
    return {
        "json_path": str(json_path),
        "json_sha256": pq.sha256_bytes(json_bytes),
        "markdown_path": str(markdown_path),
        "markdown_sha256": pq.sha256_bytes(markdown_bytes),
    }


def verify_prepare_reports(
    report_dir: Path | str,
    *,
    case_dir: Path | str | None = None,
    expected_case_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Verify the report projection, preparation receipt, and exact case inventory."""

    directory = Path(report_dir).expanduser().resolve(strict=True)
    json_path = directory / "prepared-review.json"
    markdown_path = directory / "prepared-review.md"
    report = pq._read_json(json_path)
    expected_markdown = render_prepare_markdown(report).encode("utf-8")
    if markdown_path.read_bytes() != expected_markdown:
        raise CampaignReportError(
            "prepared-review.md differs from the canonical JSON projection"
        )

    case = (
        Path(case_dir).expanduser().resolve(strict=True)
        if case_dir is not None
        else directory.parent
    )
    expected_case = (
        Path(expected_case_dir).expanduser().resolve(strict=False)
        if expected_case_dir is not None
        else case
    )
    if __package__:
        from . import campaign_runner as runner
    else:  # pragma: no cover - source-first execution
        import campaign_runner as runner

    receipt = runner._verify_existing(
        case,
        str(report["bindings"]["input_fingerprint"]),
        expected_case=expected_case,
    )
    receipt_path = case / str(report["preparation_receipt"]["path"])
    if pq.sha256_file(receipt_path) != report["preparation_receipt"]["sha256"]:
        raise CampaignReportError("preparation receipt hash differs from report")
    expected_report = build_prepare_report(
        runner._result(receipt, PREPARED_STATE, case)
    )
    if pq.canonical_json_bytes(report) != pq.canonical_json_bytes(expected_report):
        raise CampaignReportError(
            "prepared report differs from the exact preparation receipt and case"
        )
    return {
        "state": "PREPARED_WHOLE_CASE_VERIFIED",
        "evidence_ceiling": EVIDENCE_CEILING,
        "case_dir": str(expected_case),
        "json_path": str(json_path),
        "json_sha256": pq.sha256_file(json_path),
        "markdown_path": str(markdown_path),
        "markdown_sha256": pq.sha256_file(markdown_path),
        "preparation_receipt_sha256": pq.sha256_file(receipt_path),
        "verified_handoff_count": len(receipt["assignments"]),
        "stamp_label": pq.STAMP_LABEL,
    }


__all__ = [
    "CampaignReportError",
    "REPORT_SCHEMA_ID",
    "build_prepare_report",
    "render_prepare_markdown",
    "verify_prepare_reports",
    "write_prepare_reports",
]
