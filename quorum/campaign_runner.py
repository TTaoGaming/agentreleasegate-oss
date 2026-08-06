"""Atomic, idempotent preparation of a v2 multisubstrate review campaign.

This module is local-only. It binds bytes and prepares packets; it never reads
credentials, calls a provider, dispatches a request, spends, or publishes.
"""

from __future__ import annotations

import copy
import os
import re
import secrets
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from . import multisubstrate_v2 as v2
    from . import proof_quorum as pq
except ImportError:  # pragma: no cover - source-first execution
    import multisubstrate_v2 as v2
    import proof_quorum as pq


PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_ROSTER = PROJECT_ROOT / "config" / "multisubstrate-roster.20260804.json"
DEFAULT_RUBRIC = PROJECT_ROOT / "rubric" / "review-rubric.v2.json"
RECEIPT_NAME = "mesh_campaign_preparation.json"
RECEIPT_SCHEMA_ID = "gen134.proof_quorum.mesh_campaign_preparation.v1"
DERIVED_REPORT_PATHS = frozenset(
    {"reports/prepared-review.json", "reports/prepared-review.md"}
)
EVIDENCE_CEILING = (
    "PREPARED_BYTES_ONLY_NO_REVIEWS_NO_RUNTIME_NO_IDENTITY_NO_COMMERCIAL_PROOF"
)
SECRET_COMPONENT_RE = re.compile(
    r"(^\.env(?:\.|$)|(?:^|[._-])(?:secret|secrets|credential|credentials|"
    r"token|tokens|api[_-]?key|private[_-]?key|keystore|key-store)(?:[._-]|$))",
    re.IGNORECASE,
)


def _read_roster(path: Path) -> list[dict[str, Any]]:
    document = pq._read_json(path)
    if document.get("schema_id") != "gen134.proof_quorum.candidate_roster.v2":
        raise pq.QuorumError("roster schema mismatch")
    routes = document.get("routes")
    if not isinstance(routes, list) or not routes:
        raise pq.QuorumError("roster must contain routes")
    result = [copy.deepcopy(dict(route)) for route in routes]
    for route in result:
        v2._validate_route(route)
    return result


def _validate_rubric_contract(
    rubric: Mapping[str, Any],
    semantic_schema: Mapping[str, Any],
    return_schema: Mapping[str, Any],
) -> None:
    try:
        return_contract = rubric["return_contract"]
        finding_contract = rubric["finding_contract"]
        finding_schema = semantic_schema["$defs"]["finding"]
        evidence_contract = finding_contract["evidence_item"]
        evidence_schema = semantic_schema["$defs"]["evidence"]
        semantic_fields = list(pq.SEMANTIC_FIELDS_V2)
        checks = (
            list(return_contract["required_fields"])
            == semantic_fields,
            list(semantic_schema["required"])
            == semantic_fields,
            list(rubric["allowed_verdicts"])
            == list(semantic_schema["properties"]["verdict"]["enum"]),
            int(return_contract["max_findings"])
            == int(semantic_schema["properties"]["findings"]["maxItems"]),
            list(finding_contract["required_fields"])
            == list(finding_schema["required"]),
            list(finding_contract["category_enum"])
            == list(finding_schema["properties"]["category"]["enum"]),
            list(finding_contract["severity_enum"])
            == list(finding_schema["properties"]["severity"]["enum"]),
            list(evidence_contract["required_fields"])
            == list(evidence_schema["required"]),
            list(evidence_contract["kind_enum"])
            == list(evidence_schema["properties"]["kind"]["enum"]),
            set(semantic_fields).issubset(set(return_schema["required"])),
            all(
                return_schema["properties"][field]
                == semantic_schema["properties"][field]
                for field in semantic_fields
            ),
            return_schema["$defs"]["finding"]
            == semantic_schema["$defs"]["finding"],
            return_schema["$defs"]["evidence"]
            == semantic_schema["$defs"]["evidence"],
            return_schema["allOf"] == semantic_schema["allOf"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise pq.QuorumError("v2 rubric contract is incomplete") from exc
    if not all(checks):
        raise pq.QuorumError("v2 rubric and semantic schema contract mismatch")


def _validate_public_source_path(source_path: Path) -> None:
    entries = [source_path]
    if source_path.is_dir():
        entries.extend(source_path.rglob("*"))
    for entry in entries:
        if any(SECRET_COMPONENT_RE.search(component) for component in entry.parts):
            raise pq.QuorumError(
                "public artifact path contains a forbidden secret or credential name"
            )
        if "__pycache__" in entry.parts or entry.suffix.lower() in {".pyc", ".pyo"}:
            raise pq.QuorumError("public artifact contains a generated cache file")


def _input_descriptor(
    *, source_path: Path, artifact_id: str, prompt: str,
    entrypoints: Sequence[str] | None, roster_path: Path, rubric_path: Path,
    routes: Sequence[Mapping[str, Any]], min_distinct_model_families: int,
    min_distinct_provider_accounts: int, expires_hours: int,
    authoring_mode: str, source_kind: str, git: Mapping[str, Any] | None,
) -> dict[str, Any]:
    _validate_public_source_path(source_path)
    source_info = pq.tree_manifest(source_path)
    selected_entrypoints = pq._clean_entrypoints(entrypoints, source_info["files"])
    rubric = pq._read_json(rubric_path)
    if (
        rubric.get("schema_id") != "gen134.proof_quorum.review_rubric.v2"
        or rubric.get("rubric_id") != "proof-artifact-adversarial-review"
        or rubric.get("rubric_version") != "2.0.0"
    ):
        raise pq.QuorumError("v2 rubric identity mismatch")
    semantic_schema = pq._read_json(
        pq.SCHEMA_ROOT / "semantic-review-output.v2.schema.json"
    )
    return_schema = pq._read_json(
        pq.SCHEMA_ROOT / "review-return.v2.schema.json"
    )
    _validate_rubric_contract(rubric, semantic_schema, return_schema)
    if not isinstance(prompt, str) or not prompt.strip():
        raise pq.QuorumError("review prompt must be non-empty")
    pq._assert_id(artifact_id, "artifact_id")
    return {
        "contract": "gen134.proof_quorum.mesh_campaign_input.v1",
        "artifact_id": artifact_id,
        "source": source_info,
        "entrypoints": selected_entrypoints,
        "prompt_sha256": pq.sha256_bytes(prompt.encode("utf-8")),
        "roster_sha256": pq.sha256_file(roster_path),
        "rubric_sha256": pq.sha256_file(rubric_path),
        "review_contract_version": "v2",
        "review_schema_sha256": {
            "assignment": pq.sha256_file(pq.SCHEMA_ROOT / "review-assignment.v2.schema.json"),
            "semantic": pq.sha256_file(pq.SCHEMA_ROOT / "semantic-review-output.v2.schema.json"),
            "return": pq.sha256_file(pq.SCHEMA_ROOT / "review-return.v2.schema.json"),
        },
        "routes": [copy.deepcopy(dict(route)) for route in routes],
        "thresholds": {
            "min_distinct_model_families": min_distinct_model_families,
            "min_distinct_provider_accounts": min_distinct_provider_accounts,
            "expires_hours": expires_hours,
        },
        "provenance": {
            "authoring_mode": authoring_mode,
            "source_kind": source_kind,
            "git": copy.deepcopy(dict(git)) if git is not None else None,
        },
    }


def _verify_frozen_inputs(
    *,
    case: Path,
    descriptor: Mapping[str, Any],
    roster_path: Path,
    routes: Sequence[Mapping[str, Any]],
    plan: Mapping[str, Any],
) -> None:
    manifest, _ = pq._manifest_and_hash(case)
    artifact = manifest["artifact"]
    source_projection = {
        field: copy.deepcopy(artifact[field])
        for field in (
            "kind",
            "content_sha256",
            "byte_length",
            "files",
            "canonicalization",
        )
    }
    if source_projection != descriptor["source"]:
        raise pq.QuorumError("campaign source changed during preparation")
    if artifact["entrypoints"] != descriptor["entrypoints"]:
        raise pq.QuorumError("campaign entrypoints changed during preparation")
    if manifest["rubric"]["sha256"] != descriptor["rubric_sha256"]:
        raise pq.QuorumError("campaign rubric changed during preparation")
    if pq.sha256_file(roster_path) != descriptor["roster_sha256"]:
        raise pq.QuorumError("campaign roster changed during preparation")
    if _read_roster(roster_path) != list(routes):
        raise pq.QuorumError("campaign roster routes changed during preparation")
    if plan["bindings"]["prompt_sha256"] != descriptor["prompt_sha256"]:
        raise pq.QuorumError("campaign prompt changed during preparation")
    schema_hashes = descriptor["review_schema_sha256"]
    if (
        plan["review_contract"]["assignment_schema_sha256"]
        != schema_hashes["assignment"]
        or plan["bindings"]["semantic_output_schema_sha256"]
        != schema_hashes["semantic"]
        or plan["bindings"]["review_return_schema_sha256"]
        != schema_hashes["return"]
    ):
        raise pq.QuorumError("campaign schema changed during preparation")


def _inventory(case: Path) -> list[dict[str, Any]]:
    rows = []
    for path in pq._iter_regular_files(case):
        relative = path.relative_to(case).as_posix()
        if relative == RECEIPT_NAME or relative in DERIVED_REPORT_PATHS:
            continue
        rows.append(
            {
                "path": relative,
                "sha256": pq.sha256_file(path),
                "byte_length": path.stat().st_size,
            }
        )
    return rows


def _verify_inventory_with_preflight_extension(
    case: Path, immutable_outputs: list[dict[str, Any]]
) -> None:
    current = _inventory(case)
    if current == immutable_outputs:
        return
    original_by_path = {row["path"]: row for row in immutable_outputs}
    current_by_path = {row["path"]: row for row in current}
    if any(current_by_path.get(path) != row for path, row in original_by_path.items()):
        raise pq.QuorumError("immutable case conflict: exact output inventory changed")
    try:
        if __package__:
            from . import openrouter_connector as connector
        else:  # pragma: no cover - source-first execution
            import openrouter_connector as connector
        expected = connector.expected_full_preflight_extension(case)
    except (OSError, ValueError, pq.QuorumError) as exc:
        raise pq.QuorumError(
            "immutable case conflict: exact output inventory changed"
        ) from exc
    expected_rows = sorted(
        (
            {
                "path": relative,
                "sha256": pq.sha256_bytes(data),
                "byte_length": len(data),
            }
            for relative, data in expected.items()
        ),
        key=lambda row: row["path"].encode("utf-8"),
    )
    extension_rows = [
        row for row in current if row["path"] not in original_by_path
    ]
    if extension_rows != expected_rows:
        raise pq.QuorumError("immutable case conflict: exact output inventory changed")

def _verify_existing(
    case: Path,
    fingerprint: str,
    *,
    expected_case: Path | None = None,
) -> dict[str, Any]:
    receipt_path = case / RECEIPT_NAME
    if not receipt_path.is_file() or receipt_path.is_symlink():
        raise pq.QuorumError("immutable case conflict: preparation receipt missing")
    receipt = pq._read_json(receipt_path)
    pq.verify_stamp(receipt)
    if receipt.get("schema_id") != RECEIPT_SCHEMA_ID:
        raise pq.QuorumError("immutable case conflict: preparation receipt schema mismatch")
    if receipt.get("input_fingerprint_sha256") != fingerprint:
        raise pq.QuorumError("immutable case conflict: changed campaign input")
    bound_case = (expected_case or case).resolve(strict=False)
    if receipt.get("case_dir") != str(bound_case):
        raise pq.QuorumError("immutable case conflict: case_dir binding mismatch")
    immutable_outputs = receipt.get("immutable_outputs")
    if not isinstance(immutable_outputs, list):
        raise pq.QuorumError("immutable case conflict: output inventory missing")
    _verify_inventory_with_preflight_extension(case, immutable_outputs)
    return receipt


def _result(receipt: Mapping[str, Any], state: str, case: Path) -> dict[str, Any]:
    assignments = copy.deepcopy(receipt["assignments"])
    first = assignments[0]
    return {
        "state": state,
        "case_dir": receipt["case_dir"],
        "artifact_id": receipt["artifact_id"],
        "run_id": receipt["run_id"],
        "input_fingerprint": receipt["input_fingerprint_sha256"],
        "artifact_content_sha256": receipt["artifact_content_sha256"],
        "artifact_manifest_sha256": receipt["artifact_manifest_sha256"],
        "rubric_sha256": receipt["rubric_sha256"],
        "output_schema_sha256": receipt["output_schema_sha256"],
        "prompt_sha256": receipt["prompt_sha256"],
        "roster_sha256": receipt["roster_sha256"],
        "evidence_ceiling": EVIDENCE_CEILING,
        "configured": copy.deepcopy(receipt["configured"]),
        "observed": {
            "completed_reviews": 0,
            "provider_receipt_bound_reviews": 0,
            "strict_quorum_reviews": 0,
            "missing_returns": receipt["configured"]["assignments"],
        },
        "assignments": assignments,
        "preparation_receipt_path": RECEIPT_NAME,
        "preparation_receipt_sha256": pq.sha256_file(case / RECEIPT_NAME),
        "effects": {
            "provider_calls": 0,
            "ui_actions": 0,
            "cost_usd": 0,
            "external_side_effects": 0,
        },
        "one_next_action": (
            f"Inspect and explicitly authorize only {first['assignment_id']} via "
            f"{first['transport_kind']} using {first['handoff_path']}; this report "
            "authorizes no dispatch."
        ),
    }


def prepare_mesh_campaign(
    *,
    case_dir,
    source_path,
    artifact_id,
    prompt,
    entrypoints=None,
    roster_path=None,
    rubric_path=None,
    min_distinct_model_families=8,
    min_distinct_provider_accounts=1,
    expires_hours=24,
    authoring_mode='human_with_agents',
    source_kind='detached_bundle',
    git=None,
):
    """Prepare every assignment packet under one atomic directory boundary."""

    case = pq._safe_resolve(case_dir)
    source = pq._safe_resolve(source_path)
    roster = pq._safe_resolve(roster_path or DEFAULT_ROSTER)
    rubric = pq._safe_resolve(rubric_path or DEFAULT_RUBRIC)
    if not case.parent.is_dir():
        raise pq.QuorumError("case parent must already exist")
    if pq._is_within(case, source) or pq._is_within(source, case):
        raise pq.QuorumError("case and source paths must not overlap")
    routes = _read_roster(roster)
    descriptor = _input_descriptor(
        source_path=source, artifact_id=artifact_id, prompt=prompt, entrypoints=entrypoints,
        roster_path=roster, rubric_path=rubric, routes=routes,
        min_distinct_model_families=min_distinct_model_families,
        min_distinct_provider_accounts=min_distinct_provider_accounts,
        expires_hours=expires_hours, authoring_mode=authoring_mode,
        source_kind=source_kind, git=git,
    )
    fingerprint = pq.sha256_json(descriptor)
    if case.exists():
        receipt = _verify_existing(case, fingerprint)
        if __package__:
            from . import campaign_report
        else:  # pragma: no cover - source-first execution
            import campaign_report

        campaign_report.verify_prepare_reports(
            case / "reports",
            case_dir=case,
        )
        return _result(receipt, "SUPPRESSED_IDEMPOTENT", case)

    staging = case.parent / f".pq-{secrets.token_hex(6)}"
    try:
        pq.bind_original(
            source_path=source, case_dir=staging, artifact_id=artifact_id,
            rubric_path=rubric, entrypoints=entrypoints, authoring_mode=authoring_mode,
            source_kind=source_kind, git=git, rubric_id="proof-artifact-adversarial-review",
            rubric_version="2.0.0",
        )
        planned = v2.plan_multisubstrate(
            case_dir=staging, routes=routes,
            min_distinct_model_families=min_distinct_model_families,
            min_distinct_provider_accounts=min_distinct_provider_accounts,
            expires_hours=expires_hours, prompt=prompt, review_contract_version="v2",
        )
        plan = pq._load_plan(staging)
        _verify_frozen_inputs(
            case=staging,
            descriptor=descriptor,
            roster_path=roster,
            routes=routes,
            plan=plan,
        )
        transport = v2._transport_manifest(staging)
        routes_by_assignment = {row["assignment_id"]: row for row in transport["routes"]}
        prepared_assignments = []
        for row in sorted(plan["assignments"], key=lambda item: item["assignment_id"].encode("utf-8")):
            handoff = v2.export_handoff(case_dir=staging, assignment_id=row["assignment_id"])
            route = routes_by_assignment[row["assignment_id"]]
            prepared_assignments.append({
                "assignment_id": row["assignment_id"],
                "transport_kind": route["transport_kind"],
                "canonical_lineage": route["canonical_lineage"],
                "gateway_id": route["gateway_id"],
                "fault_domain_id": route["fault_domain_id"],
                "handoff_path": handoff["bundle_path"],
                "handoff_sha256": handoff["bundle_sha256"],
            })
        configured = {
            "assignments": len(prepared_assignments),
            "canonical_families": len({route["canonical_lineage"] for route in transport["routes"]}),
            "developer_organizations": len({route["model_developer"] for route in transport["routes"]}),
            "provider_accounts": len({route["provider_account_id"] for route in transport["routes"]}),
            "gateways": len({route["gateway_id"] for route in transport["routes"]}),
            "fault_domains": len({route["fault_domain_id"] for route in transport["routes"]}),
        }
        receipt = pq.stamp_document({
            "schema_id": RECEIPT_SCHEMA_ID,
            "run_id": plan["run_id"],
            "case_dir": str(case),
            "artifact_id": artifact_id,
            "input_fingerprint_sha256": fingerprint,
            "input_descriptor": descriptor,
            "artifact_content_sha256": plan["bindings"]["artifact_content_sha256"],
            "artifact_manifest_sha256": plan["bindings"]["artifact_manifest_sha256"],
            "rubric_sha256": plan["bindings"]["rubric_sha256"],
            "output_schema_sha256": plan["bindings"]["semantic_output_schema_sha256"],
            "prompt_sha256": plan["bindings"]["prompt_sha256"],
            "roster_sha256": descriptor["roster_sha256"],
            "configured": configured,
            "assignments": prepared_assignments,
            "immutable_outputs": _inventory(staging),
            "dispatch_state": "NOT_DISPATCHED",
            "effects": {"provider_calls": 0, "ui_actions": 0, "cost_usd": 0, "external_side_effects": 0},
            "stamp_label": pq.STAMP_LABEL,
        })
        pq._atomic_write_json(staging / RECEIPT_NAME, receipt)
        _verify_existing(staging, fingerprint, expected_case=case)
        if __package__:
            from . import campaign_report
        else:  # pragma: no cover - source-first execution
            import campaign_report

        prepared = _result(
            receipt,
            "MESH_CAMPAIGN_PREPARED_NOT_DISPATCHED",
            staging,
        )
        campaign_report.write_prepare_reports(prepared, staging / "reports")
        campaign_report.verify_prepare_reports(
            staging / "reports",
            case_dir=staging,
            expected_case_dir=case,
        )
        os.rename(staging, case)
        return _result(receipt, "MESH_CAMPAIGN_PREPARED_NOT_DISPATCHED", case)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


__all__ = ["prepare_mesh_campaign"]
