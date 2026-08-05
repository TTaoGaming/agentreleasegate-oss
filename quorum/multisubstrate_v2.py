"""Gen134 v2 evidence layer for manual, harness, gateway, and API reviews.

This module is deliberately offline.  It packages byte-bound handoffs, imports
exact structured returns, closes a collection window, reduces all valid
findings without granting weak identity evidence strict weight, prepares
frontier synthesis, and freezes an end-to-end lineage receipt.  It never calls
a provider, controls a UI, reads credentials, spends, or publishes.
"""

from __future__ import annotations

import copy
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Mapping, Sequence

if __package__:
    from . import proof_quorum as pq
else:  # pragma: no cover - source-first execution
    import proof_quorum as pq


PROJECT_ROOT = Path(__file__).resolve().parent
SCHEMA_PLAN = "gen134.proof_quorum.transport_manifest.v2"
SCHEMA_CLOSE = "gen134.proof_quorum.campaign_close.v2"
SCHEMA_RECEIPT = "gen134.proof_quorum.quorum_receipt.v2"
SCHEMA_SYNTHESIS_REQUEST = "gen134.proof_quorum.synthesis_request.v1"
SCHEMA_SYNTHESIS_RETURN = "gen134.proof_quorum.synthesis_return.v1"
SCHEMA_LINEAGE = "gen134.proof_quorum.lineage_receipt.v1"

V2_OPERATIONS = (
    "plan_multisubstrate",
    "export_handoff",
    "import_review",
    "close_campaign",
    "reduce_v2",
    "render_synthesis",
    "ingest_synthesis",
    "freeze_lineage",
    "campaign_status",
)

TRANSPORT_KINDS = {
    "DIRECT_API",
    "OPENROUTER_GATEWAY",
    "LOCAL_RUNTIME",
    "MANUAL_UI",
    "PC_PILOT_UI",
    "CODEX_THREAD",
}
EVIDENCE_MODES = {
    "DIRECT_PROVIDER_RECEIPT_BOUND",
    "GATEWAY_RECEIPT_BOUND",
    "LOCAL_RUNTIME_ATTESTED",
    "OPERATOR_UI_OBSERVED",
}
IMPORT_IDENTITY_MODES = {"OPERATOR_IMPORTED", "SELF_REPORTED", "UNKNOWN"}
SYNTHESIS_DECISIONS = {"ADDRESS", "REJECT", "DEFER", "DISPUTE", "RISK_ACCEPT"}
KEY = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")


def _read(path: Path) -> dict[str, Any]:
    return pq._read_json(path)  # same-package fail-closed reader


def _write_once(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if not path.is_file() or path.is_symlink() or path.read_bytes() != data:
            raise pq.QuorumError(f"immutable output conflict: {path.name}")
        return
    pq._atomic_write_bytes(path, data)


def _stamp_once(path: Path, body: Mapping[str, Any]) -> dict[str, Any]:
    stamped = pq.stamp_document(body)
    _write_once(path, pq.canonical_json_bytes(stamped) + b"\n")
    return stamped


def _key(value: Any, label: str) -> str:
    text = str(value)
    if not KEY.fullmatch(text):
        raise pq.QuorumError(f"invalid {label}")
    return text


def _canonical_family(developer: str, family: str, model_id: str) -> str:
    """Collapse known aliases while keeping GPT and gpt-oss distinct."""

    text = f"{developer} {family} {model_id}".casefold()
    rules = (
        (("gpt-oss",), "openai:gpt-oss"),
        (("claude", "anthropic"), "anthropic:claude"),
        (("gemma",), "google:gemma"),
        (("gemini",), "google:gemini"),
        (("nemotron",), "nvidia:nemotron"),
        (("ling", "inclusionai"), "inclusionai:ling"),
        (("laguna", "poolside"), "poolside:laguna"),
        (("north", "cohere"), "cohere:north"),
        (("command",), "cohere:command"),
        (("qwen",), "alibaba:qwen"),
        (("llama",), "meta:llama"),
        (("mixtral", "mistral", "ministral"), "mistral:mistral"),
        (("granite",), "ibm:granite"),
        (("phi",), "microsoft:phi"),
        (("falcon",), "tii:falcon"),
        (("sarvam",), "sarvam:sarvam"),
        (("deepseek",), "deepseek:deepseek"),
        (("gpt", "openai"), "openai:gpt"),
    )
    # Distilled Qwen checkpoints remain Qwen even when their display name says DeepSeek.
    if "deepseek" in text and "qwen" in text:
        return "alibaba:qwen"
    for markers, canonical in rules:
        if any(marker in text for marker in markers):
            return canonical
    return f"{_key(developer, 'model_developer')}:{_key(family, 'model_family')}"


def _validate_route(route: Mapping[str, Any]) -> dict[str, Any]:
    required = {
        "slot_id", "provider_id", "provider_account_id", "model_developer",
        "model_family", "model_id", "harness_id", "carrier_id",
        "transport_kind", "platform_id", "gateway_id", "fault_domain_id",
        "evidence_mode", "cost_class",
    }
    if set(route) != required:
        missing = sorted(required - set(route))
        extra = sorted(set(route) - required)
        raise pq.QuorumError(f"route keys mismatch: missing={missing}, extra={extra}")
    result = {key: str(route[key]) for key in required}
    for field in (
        "slot_id", "provider_id", "provider_account_id", "model_developer",
        "model_family", "harness_id", "carrier_id", "platform_id",
        "gateway_id", "fault_domain_id", "cost_class",
    ):
        _key(result[field], field)
    if not result["model_id"] or len(result["model_id"]) > 255:
        raise pq.QuorumError("invalid model_id")
    if result["transport_kind"] not in TRANSPORT_KINDS:
        raise pq.QuorumError("invalid transport_kind")
    if result["evidence_mode"] not in EVIDENCE_MODES:
        raise pq.QuorumError("invalid evidence_mode")
    if result["transport_kind"] == "OPENROUTER_GATEWAY":
        expected_openrouter = {
            "provider_id": "openrouter",
            "provider_account_id": "openrouter-account-unbound",
            "platform_id": "openrouter-api",
            "gateway_id": "openrouter",
            "fault_domain_id": "openrouter-account",
            "evidence_mode": "GATEWAY_RECEIPT_BOUND",
            "cost_class": "catalog-zero-receipt-required",
        }
        for field, expected_value in expected_openrouter.items():
            if result[field] != expected_value:
                raise pq.QuorumError(
                    f"OpenRouter route invariant mismatch: {field}"
                )
        if not result["model_id"].endswith(":free"):
            raise pq.QuorumError("OpenRouter campaign model must use an exact :free ID")
    result["canonical_lineage"] = _canonical_family(
        result["model_developer"], result["model_family"], result["model_id"]
    )
    return result


def _plan(case: Path) -> dict[str, Any]:
    return pq._load_plan(case)


def _transport_manifest(case: Path) -> dict[str, Any]:
    path = case / "transport_manifest.v2.json"
    manifest = _read(path)
    pq.verify_stamp(manifest)
    if manifest.get("schema_id") != SCHEMA_PLAN:
        raise pq.QuorumError("transport manifest schema mismatch")
    plan = _plan(case)
    if manifest.get("campaign_plan_sha256") != pq.sha256_file(case / "campaign_plan.json"):
        raise pq.QuorumError("transport manifest plan binding mismatch")
    if manifest.get("run_id") != plan.get("run_id"):
        raise pq.QuorumError("transport manifest run binding mismatch")
    return manifest


def _route_maps(case: Path) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    manifest = _transport_manifest(case)
    by_assignment: dict[str, dict[str, Any]] = {}
    by_slot: dict[str, dict[str, Any]] = {}
    for route in manifest["routes"]:
        by_assignment[route["assignment_id"]] = route
        by_slot[route["slot_id"]] = route
    return by_assignment, by_slot


def _ensure_open(case: Path) -> None:
    if (case / "campaign_close.v2.json").exists():
        raise pq.QuorumError("campaign is closed; late returns require a new campaign")


def _project(case: Path, state: str, evidence: Mapping[str, Any]) -> None:
    body = {
        "schema_id": "gen134.proof_quorum.case_projection.v2",
        "run_id": _plan(case)["run_id"],
        "state": state,
        "evidence": dict(evidence),
        "stamp_label": pq.STAMP_LABEL,
    }
    pq._write_stamped_json(case / "case_state_v2.json", body)


def plan_multisubstrate(
    *, case_dir: Path | str, routes: Sequence[Mapping[str, Any]],
    min_distinct_model_families: int = 8,
    min_distinct_provider_accounts: int = 1,
    expires_hours: int = 24,
    prompt: str | None = None,
    review_contract_version: str = "v1",
) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    parsed = [_validate_route(route) for route in routes]
    if not parsed:
        raise pq.QuorumError("at least one route is required")
    slots = [route["slot_id"] for route in parsed]
    if len(slots) != len(set(slots)):
        raise pq.QuorumError("duplicate slot_id")
    # Validate all v2 data before the v1 core writes the immutable campaign.
    core_routes = [
        {
            "slot_id": route["slot_id"],
            "provider_id": route["provider_id"],
            "provider_account_id": route["provider_account_id"],
            "model_family": route["model_family"],
            "model_id": route["model_id"],
            "harness_id": route["harness_id"],
            "carrier_id": route["carrier_id"],
        }
        for route in parsed
    ]
    core_result = pq.plan_campaign(
        case_dir=case,
        routes=core_routes,
        min_distinct_model_families=min_distinct_model_families,
        min_distinct_provider_accounts=min_distinct_provider_accounts,
        expires_hours=expires_hours,
        prompt=prompt,
        max_cost_usd=0,
        review_contract_version=review_contract_version,
    )
    plan = _plan(case)
    assignment_by_slot = {
        row["route"]["slot_id"]: row["assignment_id"] for row in plan["assignments"]
    }
    enriched = []
    for route in parsed:
        row = dict(route)
        row["assignment_id"] = assignment_by_slot[route["slot_id"]]
        enriched.append(row)
    body = {
        "schema_id": SCHEMA_PLAN,
        "run_id": plan["run_id"],
        "campaign_plan_sha256": pq.sha256_file(case / "campaign_plan.json"),
        "artifact_content_sha256": plan["bindings"]["artifact_content_sha256"],
        "rubric_sha256": plan["bindings"]["rubric_sha256"],
        "prompt_sha256": plan["bindings"]["prompt_sha256"],
        "prompt_source": "CALLER_BOUND" if prompt is not None else "DEFAULT_COMPATIBILITY",
        "routes": enriched,
        "counting_policy": {
            "lineage_key": "model_developer_plus_canonical_base_family",
            "gateway_models_share_gateway_fault_domain": True,
            "manual_ui_has_zero_provider_receipt_weight": True,
            "synthesis_is_not_a_vote": True,
        },
        "stamp_label": pq.STAMP_LABEL,
    }
    stamped = _stamp_once(case / "transport_manifest.v2.json", body)
    lineages = sorted({route["canonical_lineage"] for route in parsed})
    developers = sorted({route["model_developer"] for route in parsed})
    _project(case, "CAMPAIGN_PLANNED", {"transport_manifest_sha256": pq.sha256_file(case / "transport_manifest.v2.json")})
    return {
        "state": "MULTISUBSTRATE_CAMPAIGN_PLANNED_NOT_DISPATCHED",
        "run_id": core_result["run_id"],
        "assignment_count": core_result["assignment_count"],
        "configured_distinct_lineages": len(lineages),
        "configured_lineage_keys": lineages,
        "configured_developer_organizations": len(developers),
        "configured_fault_domains": len({route["fault_domain_id"] for route in parsed}),
        "configured_gateways": len({route["gateway_id"] for route in parsed}),
        "observed_reviews": 0,
        "provider_receipt_bound_reviews": 0,
        "transport_manifest_file_sha256": pq.sha256_file(case / "transport_manifest.v2.json"),
        "transport_manifest_payload_sha256": stamped["stamp"]["payload_sha256"],
        "stamp_label": pq.STAMP_LABEL,
        "effects": core_result["effects"],
    }


def _zip_bytes(entries: Mapping[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(entries, key=lambda value: value.encode("utf-8")):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, entries[name])
    return stream.getvalue()


def export_handoff(*, case_dir: Path | str, assignment_id: str) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    _ensure_open(case)
    plan = _plan(case)
    by_assignment, _ = _route_maps(case)
    if assignment_id not in by_assignment:
        raise pq.QuorumError("assignment missing from transport manifest")
    rendered = pq.render_request(case_dir=case, assignment_id=assignment_id)
    request_path = case / rendered["request_path"]
    assignment, _record = pq._load_assignment(case, plan, assignment_id)
    contract = pq._contract_from_assignment(assignment)
    manifest, _ = pq._manifest_and_hash(case)
    artifact_root = pq._artifact_root(case, manifest)
    schema_path = (
        case / "control" / contract["semantic_schema_name"]
        if contract["version"] == "v2" else pq.SCHEMA_ROOT / contract["semantic_schema_name"]
    )
    operator_schema_path = pq.SCHEMA_ROOT / "operator-import-receipt.schema.json"
    if not schema_path.is_file():
        raise pq.QuorumError("semantic output schema missing")
    if not operator_schema_path.is_file():
        raise pq.QuorumError("operator import receipt schema missing")
    route = by_assignment[assignment_id]
    operator_template = {
        "schema_id": "gen134.proof_quorum.operator_import_receipt.v1",
        "assignment_id": assignment_id,
        "raw_response_sha256": "REPLACE_WITH_64_LOWERCASE_HEX_SHA256",
        "operator_id": "replace_with_operator_id",
        "observed_platform": route["platform_id"],
        "observed_model_label": route["model_id"],
        "captured_at_utc": "REPLACE_WITH_UTC_TIMESTAMP_ENDING_Z",
        "attestation": "I_IMPORTED_THE_EXACT_RAW_RESPONSE",
        "cryptographic_signature": None,
    }
    instructions = (
        "GEN134 BLINDED REVIEW HANDOFF\n"
        f"assignment_id: {assignment_id}\n"
        f"artifact_content_sha256: {manifest['artifact']['content_sha256']}\n"
        f"request_sha256: {pq.sha256_file(request_path)}\n\n"
        "Review only the ARTIFACT/ bytes against REQUEST.json and return exactly one "
        "JSON object matching OUTPUT_SCHEMA.json. Do not include chain-of-thought, "
        "markdown fences, other reviewers, secrets, or an identity claim.\n\n"
        "OPERATOR AFTER REVIEW: save the exact raw JSON unchanged; compute its SHA-256; "
        "fill OPERATOR_RECEIPT_TEMPLATE.json; validate it against "
        "OPERATOR_RECEIPT_SCHEMA.json; then provide both files to import_review. "
        "The reviewer must not create the operator receipt.\n"
    ).encode("utf-8")
    entries: dict[str, bytes] = {
        "INSTRUCTIONS.txt": instructions,
        "REQUEST.json": request_path.read_bytes(),
        "OUTPUT_SCHEMA.json": schema_path.read_bytes(),
        "OPERATOR_RECEIPT_SCHEMA.json": operator_schema_path.read_bytes(),
        "OPERATOR_RECEIPT_TEMPLATE.json": pq.canonical_json_bytes(operator_template) + b"\n",
        "TRANSPORT_SLOT.json": pq.canonical_json_bytes(route) + b"\n",
    }
    for file_path in pq._iter_regular_files(artifact_root):
        relative = file_path.relative_to(artifact_root).as_posix()
        entries[f"ARTIFACT/{relative}"] = file_path.read_bytes()
    bundle = _zip_bytes(entries)
    root = case / "handoffs" / assignment_id
    bundle_path = root / "review_handoff.zip"
    _write_once(bundle_path, bundle)
    receipt_body = {
        "schema_id": "gen134.proof_quorum.manual_packet.v1",
        "run_id": plan["run_id"],
        "assignment_id": assignment_id,
        "transport": by_assignment[assignment_id],
        "request_sha256": pq.sha256_file(request_path),
        "artifact_content_sha256": manifest["artifact"]["content_sha256"],
        "bundle_sha256": pq.sha256_bytes(bundle),
        "bundle_file_count": len(entries),
        "omitted_files": [],
        "dispatch_state": "NOT_SENT",
        "stamp_label": pq.STAMP_LABEL,
    }
    receipt = _stamp_once(root / "packet_receipt.json", receipt_body)
    _project(case, "COLLECTION_OPEN", {"last_packet_receipt_sha256": receipt["stamp"]["payload_sha256"]})
    return {
        "state": "HANDOFF_EXPORTED_NOT_SENT",
        "assignment_id": assignment_id,
        "bundle_path": bundle_path.relative_to(case).as_posix(),
        "bundle_sha256": pq.sha256_bytes(bundle),
        "packet_receipt_sha256": pq.sha256_file(root / "packet_receipt.json"),
        "operator_action_required": "Open a fresh reviewer session, attach the ZIP, paste INSTRUCTIONS.txt, preserve the exact JSON return, then separately attest its hash with the included operator-receipt template.",
        "effects": {"provider_calls": 0, "ui_actions": 0, "cost_usd": 0},
        "stamp_label": pq.STAMP_LABEL,
    }


def _operator_receipt(path: Path | str, assignment_id: str, raw_sha256: str) -> tuple[dict[str, Any], str]:
    receipt_path = pq._safe_resolve(path)
    receipt = _read(receipt_path)
    pq._validate_schema(receipt, "operator-import-receipt.schema.json")
    required = {
        "schema_id", "assignment_id", "raw_response_sha256", "operator_id",
        "observed_platform", "observed_model_label", "captured_at_utc",
        "attestation", "cryptographic_signature",
    }
    if set(receipt) != required:
        raise pq.QuorumError("operator receipt keys mismatch")
    if receipt["schema_id"] != "gen134.proof_quorum.operator_import_receipt.v1":
        raise pq.QuorumError("operator receipt schema mismatch")
    if receipt["assignment_id"] != assignment_id or receipt["raw_response_sha256"] != raw_sha256:
        raise pq.QuorumError("operator receipt binding mismatch")
    _key(receipt["operator_id"], "operator_id")
    _key(receipt["observed_platform"], "observed_platform")
    if not isinstance(receipt["observed_model_label"], str) or not receipt["observed_model_label"].strip():
        raise pq.QuorumError("operator receipt model label missing")
    pq.dt.datetime.fromisoformat(str(receipt["captured_at_utc"]).replace("Z", "+00:00"))
    if receipt["attestation"] != "I_IMPORTED_THE_EXACT_RAW_RESPONSE":
        raise pq.QuorumError("operator receipt attestation mismatch")
    if receipt["cryptographic_signature"] is not None:
        raise pq.QuorumError("unsupported operator signature field")
    return receipt, pq.sha256_file(receipt_path)


def import_review(
    *, case_dir: Path | str, assignment_id: str, raw_response_path: Path | str,
    identity_mode: str = "OPERATOR_IMPORTED", source_label: str = "operator_copy",
    model_version: str | None = None,
    operator_receipt_path: Path | str | None = None,
) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    _ensure_open(case)
    if identity_mode not in IMPORT_IDENTITY_MODES:
        raise pq.QuorumError("manual import identity must be OPERATOR_IMPORTED, SELF_REPORTED, or UNKNOWN")
    plan = _plan(case)
    assignment, record = pq._load_assignment(case, plan, assignment_id)
    contract = pq._contract_from_assignment(assignment)
    raw_source = pq._safe_resolve(raw_response_path)
    raw_bytes = raw_source.read_bytes()
    raw_sha = pq.sha256_bytes(raw_bytes)
    semantic = pq._parse_raw_semantic(
        raw_bytes,
        review_contract_version=contract["version"],
        schema_path=(
            case / "control" / contract["semantic_schema_name"]
            if contract["version"] == "v2"
            else None
        ),
    )
    by_assignment, _ = _route_maps(case)
    route = by_assignment.get(assignment_id)
    if route is None:
        raise pq.QuorumError("assignment missing from transport manifest")
    operator_receipt_sha: str | None = None
    operator_receipt_source_bytes: bytes | None = None
    if identity_mode == "OPERATOR_IMPORTED":
        if operator_receipt_path is None:
            raise pq.QuorumError("OPERATOR_IMPORTED requires a separately supplied operator_receipt_path")
        operator_receipt, operator_receipt_sha = _operator_receipt(
            operator_receipt_path, assignment_id, raw_sha
        )
        operator_receipt_source = pq._safe_resolve(operator_receipt_path)
        operator_receipt_source_bytes = operator_receipt_source.read_bytes()
        if pq.sha256_bytes(operator_receipt_source_bytes) != operator_receipt_sha:
            raise pq.QuorumError("operator receipt changed during import")
        if operator_receipt["observed_platform"] != route["platform_id"]:
            raise pq.QuorumError("operator receipt platform mismatch")
    elif operator_receipt_path is not None:
        raise pq.QuorumError("operator_receipt_path is valid only for OPERATOR_IMPORTED")
    return_id = f"return-import-{pq.sha256_bytes((assignment_id + raw_sha).encode())[:24]}"
    if operator_receipt_source_bytes is not None:
        _write_once(case / "operator_receipts" / f"{return_id}.json", operator_receipt_source_bytes)
    import_body = {
        "schema_id": "gen134.proof_quorum.import_extraction_receipt.v2",
        "run_id": plan["run_id"],
        "assignment_id": assignment_id,
        "return_id": return_id,
        "source_label": _key(source_label, "source_label"),
        "identity_mode": identity_mode,
        "raw_response_sha256": raw_sha,
        "assignment_sha256": record["assignment_sha256"],
        "operator_receipt_sha256": operator_receipt_sha,
        "identity_claim": (
            "OPERATOR_ATTESTED_NOT_CRYPTOGRAPHICALLY_SIGNED_OR_PROVIDER_ATTESTED"
            if identity_mode == "OPERATOR_IMPORTED"
            else "NO_OPERATOR_OR_PROVIDER_IDENTITY_ATTESTATION"
        ),
        "stamp_label": pq.STAMP_LABEL,
    }
    evidence_sha = (
        operator_receipt_sha
        if identity_mode == "OPERATOR_IMPORTED"
        else raw_sha if identity_mode == "SELF_REPORTED" else None
    )
    evidence_source = {
        "OPERATOR_IMPORTED": "operator_receipt",
        "SELF_REPORTED": "model_output",
        "UNKNOWN": "none",
    }[identity_mode]
    document = {
        "schema_id": contract["return_schema_id"],
        "run_id": plan["run_id"],
        "return_id": return_id,
        "assignment_id": assignment_id,
        "received_at_utc": pq.utc_now(),
        "bindings": {**plan["bindings"], "assignment_sha256": record["assignment_sha256"]},
        "reviewer": {
            "provider_id": route["provider_id"],
            "provider_account_id": route["provider_account_id"],
            "model_family": route["model_family"],
            "model_id": route["model_id"],
            "model_version": model_version,
            "harness_id": route["harness_id"],
            "carrier_id": route["carrier_id"],
            "carrier_identity": {
                "mode": identity_mode,
                "evidence_source": evidence_source,
                "evidence_sha256": evidence_sha,
            },
        },
        "response": {
            "provider_request_id": None,
            "provider_response_id": None,
            "raw_response_path": f"raw/{return_id}.json",
            "raw_response_sha256": raw_sha,
            "normalized_payload_sha256": pq.sha256_json(semantic),
            "finish_reason": "unknown",
            "input_tokens": None,
            "output_tokens": None,
            "cost_usd": 0,
        },
        **semantic,
        "eligible_for_quorum": False,
    }
    result = pq.ingest_review(
        case_dir=case,
        review_return=pq.stamp_document(document),
        raw_response_path=raw_source,
    )
    _stamp_once(case / "imports" / f"{return_id}.json", import_body)
    _project(case, "COLLECTION_OPEN", {"last_import_return_id": return_id})
    return {
        **result,
        "state": "HASH_BOUND_REVIEW_IMPORTED_ZERO_PROVIDER_IDENTITY_WEIGHT",
        "identity_mode": identity_mode,
        "attributed_lineage": route["canonical_lineage"] if identity_mode == "OPERATOR_IMPORTED" else None,
        "operator_receipt_sha256": operator_receipt_sha,
        "provider_receipt_weight": 0,
        "finding_retention": "ALL_VALID_FINDINGS_ENTER_V2_ISSUE_LEDGER",
    }

def _collection_snapshot(
    case: Path,
    valid: Sequence[Mapping[str, Any]],
    invalid: Sequence[Mapping[str, str]],
) -> dict[str, Any]:
    """Bind every collected return/raw byte and every invalid observation."""

    valid_rows: list[dict[str, Any]] = []
    for document in sorted(valid, key=lambda row: str(row["return_id"]).encode("utf-8")):
        return_id = str(document["return_id"])
        return_path = case / "returns" / f"{return_id}.json"
        raw_path = case / "raw" / f"{return_id}.json"
        valid_rows.append(
            {
                "return_id": return_id,
                "assignment_id": str(document["assignment_id"]),
                "return_sha256": pq.sha256_file(return_path),
                "raw_sha256": pq.sha256_file(raw_path),
            }
        )
    invalid_rows: list[dict[str, Any]] = []
    for row in sorted(invalid, key=lambda item: (item["path"], item["reason"])):
        return_path = case / row["path"]
        raw_path = case / "raw" / f"{return_path.stem}.json"
        invalid_rows.append(
            {
                "path": row["path"],
                "reason": row["reason"],
                "return_sha256": pq.sha256_file(return_path) if return_path.is_file() else None,
                "raw_sha256": pq.sha256_file(raw_path) if raw_path.is_file() else None,
            }
        )
    body = {"valid_returns": valid_rows, "invalid_returns": invalid_rows}
    return {**body, "snapshot_sha256": pq.sha256_json(body)}

def close_campaign(*, case_dir: Path | str, close_reason: str) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    _ensure_open(case)
    if not isinstance(close_reason, str) or not close_reason.strip():
        raise pq.QuorumError("close_reason is required")
    plan = _plan(case)
    valid, invalid = pq._valid_ingested_returns(case, plan)
    returned = {row["assignment_id"] for row in valid}
    missing = sorted({row["assignment_id"] for row in plan["assignments"]} - returned)
    snapshot = _collection_snapshot(case, valid, invalid)
    body = {
        "schema_id": SCHEMA_CLOSE,
        "run_id": plan["run_id"],
        "closed_at_utc": pq.utc_now(),
        "campaign_plan_sha256": pq.sha256_file(case / "campaign_plan.json"),
        "transport_manifest_sha256": pq.sha256_file(case / "transport_manifest.v2.json"),
        "valid_return_ids": sorted(row["return_id"] for row in valid),
        "valid_returns_snapshot": snapshot["valid_returns"],
        "invalid_returns_snapshot": snapshot["invalid_returns"],
        "collection_snapshot_sha256": snapshot["snapshot_sha256"],
        "invalid_return_count": len(invalid),
        "missing_assignment_ids": missing,
        "close_reason": close_reason.strip(),
        "late_return_policy": "REJECT_PRESERVE_OUTSIDE_CAMPAIGN",
        "stamp_label": pq.STAMP_LABEL,
    }
    receipt = _stamp_once(case / "campaign_close.v2.json", body)
    _project(case, "COLLECTION_CLOSED", {"campaign_close_sha256": pq.sha256_file(case / "campaign_close.v2.json")})
    return {
        "state": "COLLECTION_CLOSED_IMMUTABLE",
        "valid_returns": len(valid),
        "missing_assignments": len(missing),
        "campaign_close_sha256": pq.sha256_file(case / "campaign_close.v2.json"),
        "stamp_label": pq.STAMP_LABEL,
    }


def _closed(case: Path) -> dict[str, Any]:
    path = case / "campaign_close.v2.json"
    close = _read(path)
    pq.verify_stamp(close)
    if close.get("schema_id") != SCHEMA_CLOSE:
        raise pq.QuorumError("campaign close schema mismatch")
    return close


def _is_operator_import_bound(case: Path, document: Mapping[str, Any], route: Mapping[str, Any]) -> bool:
    """Revalidate a persisted operator import chain without granting provider weight."""

    try:
        identity = document["reviewer"]["carrier_identity"]
        if (
            identity["mode"] != "OPERATOR_IMPORTED"
            or identity["evidence_source"] != "operator_receipt"
            or document["eligible_for_quorum"] is not False
        ):
            return False
        return_id = document["return_id"]
        assignment_id = document["assignment_id"]
        raw_sha = document["response"]["raw_response_sha256"]
        import_path = case / "imports" / f"{return_id}.json"
        imported = _read(import_path)
        pq.verify_stamp(imported)
        receipt_path = case / "operator_receipts" / f"{return_id}.json"
        operator_receipt = _read(receipt_path)
        pq._validate_schema(operator_receipt, "operator-import-receipt.schema.json")
        receipt_sha = pq.sha256_file(receipt_path)
        raw_path = case / "raw" / f"{return_id}.json"
        if (
            imported["schema_id"] != "gen134.proof_quorum.import_extraction_receipt.v2"
            or imported["run_id"] != document["run_id"]
            or imported["assignment_id"] != assignment_id
            or imported["return_id"] != return_id
            or imported["identity_mode"] != "OPERATOR_IMPORTED"
            or imported["raw_response_sha256"] != raw_sha
            or imported["operator_receipt_sha256"] != receipt_sha
            or identity["evidence_sha256"] != receipt_sha
            or pq.sha256_file(raw_path) != raw_sha
            or operator_receipt["assignment_id"] != assignment_id
            or operator_receipt["raw_response_sha256"] != raw_sha
            or operator_receipt["observed_platform"] != route["platform_id"]
            or operator_receipt["attestation"] != "I_IMPORTED_THE_EXACT_RAW_RESPONSE"
        ):
            return False
        return True
    except (KeyError, OSError, TypeError, ValueError, pq.QuorumError):
        return False

def _is_gateway_receipt_bound(case: Path, document: Mapping[str, Any], route: Mapping[str, Any]) -> bool:
    """Revalidate a fixed-transport live gateway receipt.

    This is local transport evidence, not a cryptographic OpenRouter or model
    signature and never direct-provider evidence.
    """

    try:
        identity = document["reviewer"]["carrier_identity"]
        if (
            identity["mode"] != "GATEWAY_RECEIPT_BOUND"
            or identity["evidence_source"] != "openrouter_gateway_metadata"
            or document["eligible_for_quorum"] is not True
            or route["transport_kind"] != "OPENROUTER_GATEWAY"
            or route["gateway_id"] != "openrouter"
        ):
            return False
        return_id = document["return_id"]
        assignment_id = document["assignment_id"]
        receipt_path = case / "gateway_receipts" / f"{return_id}.json"
        receipt = _read(receipt_path)
        pq.verify_stamp(receipt)
        pq._validate_schema(receipt, "openrouter-gateway-receipt.schema.json")
        if pq.sha256_file(receipt_path) != identity["evidence_sha256"]:
            return False
        if pq.sha256_file(receipt_path) != pq.sha256_bytes(pq.canonical_json_bytes(receipt) + b"\n"):
            return False
        if (
            receipt["execution_mode"] != "LIVE_FIXED_HTTPS"
            or receipt["evidence_claim"] != (
                "OPENROUTER_GATEWAY_METADATA_OBSERVED_VIA_FIXED_TLS_TRANSPORT_HASH_BOUND_"
                "NOT_CRYPTOGRAPHICALLY_SIGNED_NOT_DIRECT_PROVIDER_ATTESTATION"
            )
            or receipt["run_id"] != document["run_id"]
            or receipt["assignment_id"] != assignment_id
            or receipt["return_id"] != return_id
            or receipt["requested_model"] != route["model_id"]
            or receipt["returned_model"] != route["model_id"]
            or receipt["raw_semantic_sha256"] != document["response"]["raw_response_sha256"]
            or receipt["generation_id"] != document["response"]["provider_response_id"]
            or receipt["account_cost_usd"] != 0
        ):
            return False
        auth_path = case / "dispatch" / "authorizations" / f"{receipt['authorization_id']}.json"
        authorization = _read(auth_path)
        pq._validate_schema(authorization, "openrouter-dispatch-authorization.schema.json")
        if pq.sha256_file(auth_path) != receipt["authorization_file_sha256"]:
            return False
        if (
            authorization["endpoint"] != receipt["endpoint"]
            or authorization["account_pseudonym"] != receipt["account_pseudonym"]
            or authorization["source_directive_sha256"] == "0" * 64
        ):
            return False
        authorization_sha = receipt["authorization_file_sha256"]
        anchor_path = PROJECT_ROOT / "state" / "authorization_anchors" / f"{authorization_sha}.json"
        anchor = _read(anchor_path)
        pq.verify_stamp(anchor)
        if (
            anchor["authorization_id"] != authorization["authorization_id"]
            or anchor["authorization_file_sha256"] != authorization_sha
            or anchor["source_thread_id"] != authorization["source_thread_id"]
            or anchor["source_directive_sha256"] != authorization["source_directive_sha256"]
            or anchor["account_pseudonym"] != authorization["account_pseudonym"]
        ):
            return False
        child = next(
            row for row in authorization["children"]
            if row["assignment_id"] == assignment_id
        )
        if (
            child["model_id"] != route["model_id"]
            or child["preflight_file_sha256"] != receipt["preflight_file_sha256"]
            or child["request_body_sha256"] != receipt["request_body_sha256"]
        ):
            return False
        observed = pq.dt.datetime.fromisoformat(receipt["observed_at_utc"].replace("Z", "+00:00"))
        not_before = pq.dt.datetime.fromisoformat(authorization["not_before_utc"].replace("Z", "+00:00"))
        expires = pq.dt.datetime.fromisoformat(authorization["expires_at_utc"].replace("Z", "+00:00"))
        if not (not_before <= observed <= expires):
            return False
        preflight_path = case / "dispatch" / "preflights" / f"{assignment_id}.json"
        preflight = _read(preflight_path)
        pq.verify_stamp(preflight)
        if (
            pq.sha256_file(preflight_path) != receipt["preflight_file_sha256"]
            or preflight["request_body_sha256"] != receipt["request_body_sha256"]
            or preflight["assignment_id"] != assignment_id
            or preflight["model_id"] != route["model_id"]
            or preflight["network_calls"] != 0
        ):
            return False
        request_path = case / "dispatch" / "request_bodies" / f"{assignment_id}.json"
        request_bytes = request_path.read_bytes()
        if request_bytes.endswith(b"\n"):
            request_bytes = request_bytes[:-1]
        if pq.sha256_bytes(request_bytes) != receipt["request_body_sha256"]:
            return False
        claim_path = (
            PROJECT_ROOT / "state" / "dispatch_claims" / authorization_sha
            / f"{assignment_id}.json"
        )
        claim = _read(claim_path)
        pq.verify_stamp(claim)
        if (
            claim["state"] != "CONSUMED_BEFORE_NETWORK"
            or claim["authorization_id"] != authorization["authorization_id"]
            or claim["authorization_file_sha256"] != authorization_sha
            or claim["run_id"] != document["run_id"]
            or claim["artifact_content_sha256"] != document["bindings"]["artifact_content_sha256"]
            or claim["prompt_sha256"] != document["bindings"]["prompt_sha256"]
            or claim["assignment_id"] != assignment_id
            or claim["request_body_sha256"] != receipt["request_body_sha256"]
            or claim["preflight_file_sha256"] != receipt["preflight_file_sha256"]
            or claim["child_nonce"] != child["child_nonce"]
        ):
            return False
        generation_key = pq.sha256_bytes(receipt["generation_id"].encode("utf-8"))
        generation_path = PROJECT_ROOT / "state" / "generation_ids" / f"{generation_key}.json"
        generation_claim = _read(generation_path)
        pq.verify_stamp(generation_claim)
        if (
            generation_claim["generation_id"] != receipt["generation_id"]
            or generation_claim["authorization_id"] != authorization["authorization_id"]
            or generation_claim["assignment_id"] != assignment_id
            or generation_claim["raw_response_sha256"] != receipt["raw_http_body_sha256"]
        ):
            return False
        raw_http_path = case / "dispatch" / "raw_http" / f"{return_id}.json"
        if pq.sha256_file(raw_http_path) != receipt["raw_http_body_sha256"]:
            return False
        return True
    except (KeyError, StopIteration, OSError, TypeError, ValueError, pq.QuorumError):
        return False


def _finding_signature(
    finding: Mapping[str, Any], recommendation_field: str
) -> str:
    return pq.sha256_json(
        {
            "category": finding["category"],
            "severity": finding["severity"],
            "title": " ".join(finding["title"].casefold().split()),
            "claim": " ".join(finding["claim"].casefold().split()),
            "recommendation": " ".join(
                finding[recommendation_field].casefold().split()
            ),
        }
    )


def reduce_v2(*, case_dir: Path | str) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    close = _closed(case)
    plan = _plan(case)
    contract = pq.review_contract(
        str(plan.get("review_contract", {}).get("version", "v1"))
    )
    recommendation_field = contract["recommendation_field"]
    by_assignment, _ = _route_maps(case)
    valid, invalid = pq._valid_ingested_returns(case, plan)
    snapshot = _collection_snapshot(case, valid, invalid)
    if (
        snapshot["snapshot_sha256"] != close["collection_snapshot_sha256"]
        or snapshot["valid_returns"] != close["valid_returns_snapshot"]
        or snapshot["invalid_returns"] != close["invalid_returns_snapshot"]
    ):
        raise pq.QuorumError("closed campaign collection bytes changed")
    records: list[dict[str, Any]] = []
    attributed_lineages: set[str] = set()
    modes: dict[str, int] = {}
    for document in valid:
        route = by_assignment[document["assignment_id"]]
        mode = document["reviewer"]["carrier_identity"]["mode"]
        modes[mode] = modes.get(mode, 0) + 1
        provider_bound = pq._is_strict_return(document)
        gateway_bound = _is_gateway_receipt_bound(case, document, route)
        operator_bound = _is_operator_import_bound(case, document, route)
        harness_bound = False  # No durable harness-receipt validator exists yet.
        attributed = provider_bound or gateway_bound or operator_bound or harness_bound
        if attributed:
            attributed_lineages.add(route["canonical_lineage"])
        records.append(
            {
                "return_id": document["return_id"],
                "return_sha256": pq.sha256_file(case / "returns" / f"{document['return_id']}.json"),
                "raw_response_sha256": document["response"]["raw_response_sha256"],
                "assignment_id": document["assignment_id"],
                "canonical_lineage": route["canonical_lineage"],
                "model_developer": route["model_developer"],
                "identity_mode": mode,
                "transport_kind": route["transport_kind"],
                "gateway_id": route["gateway_id"],
                "fault_domain_id": route["fault_domain_id"],
                "verdict": document["verdict"],
                "finding_count": len(document["findings"]),
                "counts_as_hash_bound_review": True,
                "counts_as_attributed_lineage": attributed,
                "counts_as_provider_receipt_bound": provider_bound,
                "counts_as_gateway_receipt_bound": gateway_bound,
                "counts_as_operator_import_bound": operator_bound,
                "counts_as_harness_receipt_bound": harness_bound,
            }
        )
    grouped: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for document in valid:
        for finding in document["findings"]:
            grouped.setdefault(
                _finding_signature(finding, recommendation_field), []
            ).append((document, finding))
    events: list[dict[str, Any]] = []
    previous: str | None = None
    for sequence, signature in enumerate(sorted(grouped)):
        sources = grouped[signature]
        first = sources[0][1]
        source_ids = sorted({row[0]["return_id"] for row in sources})
        source_modes = sorted({row[0]["reviewer"]["carrier_identity"]["mode"] for row in sources})
        source_lineages = sorted({by_assignment[row[0]["assignment_id"]]["canonical_lineage"] for row in sources})
        event = {
            "schema_id": "gen134.proof_quorum.issue_event.v2",
            "sequence": sequence,
            "issue_id": f"issue-{signature[:20]}",
            "issue_signature_sha256": signature,
            "severity": first["severity"],
            "category": first["category"],
            "title": first["title"],
            "claim": first["claim"],
            "recommendation": first[recommendation_field],
            "source_return_ids": source_ids,
            "source_identity_modes": source_modes,
            "source_lineages": source_lineages,
            "prev_event_sha256": previous,
        }
        event["event_sha256"] = pq.sha256_json(event)
        previous = event["event_sha256"]
        events.append(event)
    issue_bytes = b"".join(pq.canonical_json_bytes(event) + b"\n" for event in events)
    _write_once(case / "issues.v2.jsonl", issue_bytes)
    severity_counts = {
        severity: sum(event["severity"] == severity for event in events)
        for severity in ("critical", "high", "medium", "low", "info")
    }
    verdict_counts = {
        verdict: sum(document["verdict"] == verdict for document in valid)
        for verdict in ("PASS", "REVISE", "BLOCK", "ABSTAIN")
    }
    configured_routes = _transport_manifest(case)["routes"]
    configured_lineages = sorted({route["canonical_lineage"] for route in configured_routes})
    provider_lineages = sorted(
        {record["canonical_lineage"] for record in records if record["counts_as_provider_receipt_bound"]}
    )
    gateway_lineages = sorted(
        {record["canonical_lineage"] for record in records if record["counts_as_gateway_receipt_bound"]}
    )
    harness_lineages = sorted(
        {record["canonical_lineage"] for record in records if record["counts_as_harness_receipt_bound"]}
    )
    operator_lineages = sorted(
        {record["canonical_lineage"] for record in records if record["counts_as_operator_import_bound"]}
    )
    required = max(8, plan["thresholds"]["min_distinct_model_families"])
    content_gate = "PASS" if len(attributed_lineages) >= required else "HOLD"
    provider_gate = "PASS" if len(provider_lineages) >= required else "HOLD"
    if severity_counts["critical"] or severity_counts["high"] or verdict_counts["BLOCK"]:
        quality = "FAIL"
    elif verdict_counts["REVISE"] or len({row["verdict"] for row in valid if row["verdict"] != "ABSTAIN"}) > 1:
        quality = "HOLD"
    else:
        quality = "PASS" if valid else "UNKNOWN"
    deterministic_time = max([plan["created_at_utc"], close["closed_at_utc"]] + [row["received_at_utc"] for row in valid])
    body = {
        "schema_id": SCHEMA_RECEIPT,
        "run_id": plan["run_id"],
        "created_from_inputs_at_utc": deterministic_time,
        "bindings": {
            "artifact_content_sha256": plan["bindings"]["artifact_content_sha256"],
            "artifact_manifest_sha256": plan["bindings"]["artifact_manifest_sha256"],
            "rubric_sha256": plan["bindings"]["rubric_sha256"],
            "campaign_plan_sha256": pq.sha256_file(case / "campaign_plan.json"),
            "transport_manifest_sha256": pq.sha256_file(case / "transport_manifest.v2.json"),
            "campaign_close_sha256": pq.sha256_file(case / "campaign_close.v2.json"),
        },
        "counting_policy": {
            "synthesis_is_not_a_vote": True,
            "manual_ui_provider_receipt_weight": 0,
            "openrouter_gateway_accounts_do_not_multiply_by_model": True,
            "gateway_receipt_is_not_direct_provider_attestation": True,
            "fixture_simulation_identity_weight": 0,
            "unknown_lineages_receive_credit": False,
        },
        "counts": {
            "configured_slots": len(configured_routes),
            "configured_lineages": len(configured_lineages),
            "hash_bound_review_returns": len(valid),
            "attributed_lineages": len(attributed_lineages),
            "developer_organizations_returned": len({by_assignment[row["assignment_id"]]["model_developer"] for row in valid}),
            "gateway_domains_returned": len({by_assignment[row["assignment_id"]]["gateway_id"] for row in valid}),
            "fault_domains_returned": len({by_assignment[row["assignment_id"]]["fault_domain_id"] for row in valid}),
            "provider_receipt_bound_lineages": len(provider_lineages),
            "gateway_receipt_bound_lineages": len(gateway_lineages),
            "gateway_account_domains": len({
                record["gateway_id"] for record in records
                if record["counts_as_gateway_receipt_bound"]
            }),
            "harness_observed_lineages": len(harness_lineages),
            "operator_imported_lineages": len(operator_lineages),
            "invalid_returns": len(invalid),
            "missing_assignments": len(close["missing_assignment_ids"]),
            "synthesis_votes": 0,
        },
        "lineages": {
            "configured": configured_lineages,
            "attributed": sorted(attributed_lineages),
            "provider_receipt_bound": provider_lineages,
            "gateway_receipt_bound": gateway_lineages,
            "harness_observed": harness_lineages,
            "operator_imported": operator_lineages,
        },
        "identity_mode_counts": modes,
        "returns": records,
        "invalid_returns": invalid,
        "issue_ledger": {
            "path": "issues.v2.jsonl",
            "sha256": pq.sha256_bytes(issue_bytes),
            "event_count": len(events),
            "open_issue_ids": [event["issue_id"] for event in events],
        },
        "gates": {
            "attributed_family_panel": {"status": content_gate, "required": required, "observed": len(attributed_lineages)},
            "provider_receipt_panel": {"status": provider_gate, "required": required, "observed": len(provider_lineages)},
            "openrouter_gateway_panel": {
                "status": "PASS" if len(gateway_lineages) >= min(
                    6,
                    len({
                        route["canonical_lineage"] for route in configured_routes
                        if route["transport_kind"] == "OPENROUTER_GATEWAY"
                    }),
                ) else "HOLD",
                "required": min(
                    6,
                    len({
                        route["canonical_lineage"] for route in configured_routes
                        if route["transport_kind"] == "OPENROUTER_GATEWAY"
                    }),
                ),
                "observed": len(gateway_lineages),
                "gateway_account_domains": 1 if gateway_lineages else 0,
            },
            "quality": {"status": quality, "verdict_counts": verdict_counts, "severity_counts": severity_counts},
            "synthesis": {"status": "HOLD", "reason": "Synthesis is downstream and never a vote."},
            "remediation": {"status": "HOLD" if events else "PASS"},
            "runtime": {"status": "UNKNOWN"},
            "human": {"status": "HOLD"},
        },
        "overall_status": "HOLD",
        "evidence_ceiling": "HASH_BOUND_MULTI_MODEL_REVIEW_WITH_TIERED_ATTRIBUTION",
        "public_claim_template": (
            "{N} hash-bound reviews across {F} attributed model lineages; "
            "{P} direct-provider-receipt-bound, {G} OpenRouter-gateway-metadata-bound, "
            "{H} harness-observed, and {M} operator-imported lineages. "
            "Hashes bind bytes; they are not model signatures or certification."
        ),
        "stamp_label": pq.STAMP_LABEL,
    }
    receipt = pq.stamp_document(body)
    data = pq.canonical_json_bytes(receipt) + b"\n"
    path = case / "quorum_receipt.v2.json"
    if path.exists() and path.read_bytes() != data:
        raise pq.QuorumError("reduction is immutable; changed inputs require a new campaign")
    _write_once(path, data)
    _project(case, "REDUCED_HOLD", {"quorum_receipt_v2_sha256": pq.sha256_file(path)})
    return {
        "state": "REDUCED_HOLD",
        "hash_bound_reviews": len(valid),
        "attributed_distinct_lineages": len(attributed_lineages),
        "provider_receipt_bound_lineages": len(provider_lineages),
        "gateway_receipt_bound_lineages": len(gateway_lineages),
        "operator_imported_lineages": len(operator_lineages),
        "harness_observed_lineages": len(harness_lineages),
        "issue_count": len(events),
        "gates": body["gates"],
        "quorum_receipt_v2_sha256": pq.sha256_file(path),
        "stamp_label": pq.STAMP_LABEL,
    }


def render_synthesis(
    *, case_dir: Path | str, synthesis_id: str, synthesizer: Mapping[str, Any]
) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    _key(synthesis_id, "synthesis_id")
    receipt_path = case / "quorum_receipt.v2.json"
    receipt = _read(receipt_path)
    pq.verify_stamp(receipt)
    required_synth = {"platform_id", "model_family", "model_id", "transport_kind", "identity_mode"}
    if set(synthesizer) != required_synth:
        raise pq.QuorumError("synthesizer keys mismatch")
    if str(synthesizer["transport_kind"]) not in TRANSPORT_KINDS:
        raise pq.QuorumError("invalid synthesizer transport_kind")
    issues = [json.loads(line) for line in (case / "issues.v2.jsonl").read_text(encoding="utf-8").splitlines() if line]
    plan = _plan(case)
    valid, _ = pq._valid_ingested_returns(case, plan)
    contract = pq.review_contract(
        str(plan.get("review_contract", {}).get("version", "v1"))
    )
    review_projection = [
        {
            "return_id": row["return_id"],
            "identity_mode": row["reviewer"]["carrier_identity"]["mode"],
            **{
                field: copy.deepcopy(row[field])
                for field in contract["semantic_fields"]
            },
        }
        for row in valid
    ]
    body = {
        "schema_id": SCHEMA_SYNTHESIS_REQUEST,
        "run_id": plan["run_id"],
        "synthesis_id": synthesis_id,
        "bindings": {
            "artifact_content_sha256": plan["bindings"]["artifact_content_sha256"],
            "quorum_receipt_v2_sha256": pq.sha256_file(receipt_path),
            "issue_ledger_v2_sha256": pq.sha256_file(case / "issues.v2.jsonl"),
        },
        "synthesizer": {key: str(value) for key, value in synthesizer.items()},
        "review_projection": review_projection,
        "issues": issues,
        "required_issue_ids": receipt["issue_ledger"]["open_issue_ids"],
        "output_contract": {
            "synthesis_is_not_a_vote": True,
            "must_assess_every_issue_exactly_once": True,
            "may_propose_but_not_apply_dispositions": True,
            "forbid_chain_of_thought": True,
        },
        "stamp_label": pq.STAMP_LABEL,
    }
    path = case / "synthesis" / "requests" / f"{synthesis_id}.json"
    request = _stamp_once(path, body)
    _project(case, "SYNTHESIS_PACKET_FROZEN", {"synthesis_request_sha256": pq.sha256_file(path)})
    return {
        "state": "SYNTHESIS_PACKET_FROZEN_NOT_SENT",
        "synthesis_id": synthesis_id,
        "request_path": path.relative_to(case).as_posix(),
        "request_sha256": pq.sha256_file(path),
        "synthesis_vote_weight": 0,
        "required_issue_count": len(body["required_issue_ids"]),
        "effects": {"provider_calls": 0, "ui_actions": 0, "cost_usd": 0},
        "stamp_label": pq.STAMP_LABEL,
    }


def _validate_synthesis_payload(payload: Mapping[str, Any], required_ids: Sequence[str]) -> None:
    required = {"summary", "issue_assessments", "cross_cutting_risks", "limitations", "recommended_next_action"}
    if set(payload) != required:
        raise pq.QuorumError("synthesis raw payload keys mismatch")
    if not isinstance(payload["summary"], str) or not payload["summary"].strip():
        raise pq.QuorumError("synthesis summary missing")
    assessments = payload["issue_assessments"]
    if not isinstance(assessments, list):
        raise pq.QuorumError("issue_assessments must be an array")
    seen: list[str] = []
    for row in assessments:
        if not isinstance(row, dict) or set(row) != {"issue_id", "recommendation", "rationale", "proposed_change"}:
            raise pq.QuorumError("synthesis assessment shape mismatch")
        if row["recommendation"] not in SYNTHESIS_DECISIONS:
            raise pq.QuorumError("invalid synthesis disposition recommendation")
        if not all(isinstance(row[field], str) and row[field].strip() for field in ("issue_id", "rationale", "proposed_change")):
            raise pq.QuorumError("synthesis assessment text missing")
        seen.append(row["issue_id"])
    if sorted(seen) != sorted(required_ids) or len(seen) != len(set(seen)):
        raise pq.QuorumError("synthesizer omitted, duplicated, or invented an issue")
    for field in ("cross_cutting_risks", "limitations"):
        if not isinstance(payload[field], list) or not all(isinstance(item, str) and item.strip() for item in payload[field]):
            raise pq.QuorumError(f"invalid {field}")
    if not isinstance(payload["recommended_next_action"], str) or not payload["recommended_next_action"].strip():
        raise pq.QuorumError("recommended_next_action missing")
    pq._scan_no_reasoning(payload)


def ingest_synthesis(
    *, case_dir: Path | str, synthesis_id: str, raw_response_path: Path | str
) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    request_path = case / "synthesis" / "requests" / f"{_key(synthesis_id, 'synthesis_id')}.json"
    request = _read(request_path)
    pq.verify_stamp(request)
    raw_path = pq._safe_resolve(raw_response_path)
    raw_bytes = raw_path.read_bytes()
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise pq.QuorumError("synthesis response must be UTF-8 JSON") from exc
    if not isinstance(payload, dict):
        raise pq.QuorumError("synthesis response must be an object")
    _validate_synthesis_payload(payload, request["required_issue_ids"])
    body = {
        "schema_id": SCHEMA_SYNTHESIS_RETURN,
        "run_id": request["run_id"],
        "synthesis_id": synthesis_id,
        "bindings": {
            **request["bindings"],
            "synthesis_request_sha256": pq.sha256_file(request_path),
            "raw_response_sha256": pq.sha256_bytes(raw_bytes),
        },
        "synthesizer": request["synthesizer"],
        "payload": payload,
        "synthesis_is_not_a_vote": True,
        "review_vote_weight": 0,
        "provider_identity_weight": 0,
        "stamp_label": pq.STAMP_LABEL,
    }
    target = case / "synthesis" / "returns" / f"{synthesis_id}.json"
    result = _stamp_once(target, body)
    _write_once(case / "synthesis" / "raw" / f"{synthesis_id}.json", raw_bytes)
    _project(case, "SYNTHESIS_INGESTED", {"synthesis_return_sha256": pq.sha256_file(target)})
    return {
        "state": "SYNTHESIS_INGESTED_NOT_A_VOTE",
        "synthesis_id": synthesis_id,
        "synthesis_return_sha256": pq.sha256_file(target),
        "issues_preserved": len(request["required_issue_ids"]),
        "review_vote_weight": 0,
        "stamp_label": pq.STAMP_LABEL,
    }


def freeze_lineage(*, case_dir: Path | str) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    required = {
        "artifact_manifest": case / "artifact_manifest.json",
        "campaign_plan": case / "campaign_plan.json",
        "transport_manifest": case / "transport_manifest.v2.json",
        "campaign_close": case / "campaign_close.v2.json",
        "quorum_receipt": case / "quorum_receipt.v2.json",
        "revision_manifest": case / "revision" / "revision_manifest.json",
        "verification_receipt": case / "revision" / "verification_receipt.json",
    }
    missing = [name for name, path in required.items() if not path.is_file()]
    if missing:
        raise pq.QuorumError(f"lineage prerequisites missing: {missing}")
    synthesis_paths = sorted((case / "synthesis" / "returns").glob("*.json"), key=lambda path: path.name.encode("utf-8"))
    if not synthesis_paths:
        raise pq.QuorumError("at least one frontier synthesis return is required")
    for path in synthesis_paths:
        document = _read(path)
        pq.verify_stamp(document)
        if document.get("synthesis_is_not_a_vote") is not True:
            raise pq.QuorumError("synthesis vote boundary missing")
    body = {
        "schema_id": SCHEMA_LINEAGE,
        "run_id": _plan(case)["run_id"],
        "ordered_lineage": [
            {"stage": "ORIGINAL_V0", "path": "artifact_manifest.json", "sha256": pq.sha256_file(required["artifact_manifest"])},
            {"stage": "REVIEW_PLAN", "path": "campaign_plan.json", "sha256": pq.sha256_file(required["campaign_plan"])},
            {"stage": "QUORUM_V2", "path": "quorum_receipt.v2.json", "sha256": pq.sha256_file(required["quorum_receipt"])},
            *[
                {"stage": "FRONTIER_SYNTHESIS_NOT_A_VOTE", "path": path.relative_to(case).as_posix(), "sha256": pq.sha256_file(path)}
                for path in synthesis_paths
            ],
            {"stage": "REVISED_V1", "path": "revision/revision_manifest.json", "sha256": pq.sha256_file(required["revision_manifest"])},
            {"stage": "OFFLINE_REPLAY", "path": "revision/verification_receipt.json", "sha256": pq.sha256_file(required["verification_receipt"])},
        ],
        "claims": {
            "cryptographic_model_signatures": 0,
            "synthesis_vote_count": 0,
            "hashes_bind_bytes_not_identity": True,
            "runtime_execution_proven": False,
            "human_release_approval_proven": False,
        },
        "overall_status": "HOLD_RUNTIME_HUMAN_AND_HELDOUT_REVIEW",
        "stamp_label": pq.STAMP_LABEL,
    }
    path = case / "lineage_receipt.v1.json"
    receipt = _stamp_once(path, body)
    _project(case, "REPLAY_PASS_LOCAL_HOLD", {"lineage_receipt_sha256": pq.sha256_file(path)})
    return {
        "state": body["overall_status"],
        "lineage_receipt_sha256": pq.sha256_file(path),
        "stage_count": len(body["ordered_lineage"]),
        "cryptographic_model_signatures": 0,
        "stamp_label": pq.STAMP_LABEL,
    }


def campaign_status(*, case_dir: Path | str) -> dict[str, Any]:
    case = pq._require_case(case_dir)
    base = pq.status(case_dir=case)
    result = {
        "state": base["state"],
        "run_id": base.get("run_id"),
        "artifact_content_sha256": base.get("artifact_content_sha256"),
        "configured_lineages": 0,
        "hash_bound_reviews": 0,
        "attributed_lineages": 0,
        "provider_receipt_bound_lineages": 0,
        "synthesis_returns": 0,
        "lineage_frozen": False,
        "effects": {"provider_calls_by_offline_tool": 0, "ui_actions": 0, "cost_usd": 0},
        "stamp_label": pq.STAMP_LABEL,
    }
    if (case / "transport_manifest.v2.json").is_file():
        routes = _transport_manifest(case)["routes"]
        result["state"] = "COLLECTION_OPEN"
        result["configured_lineages"] = len({row["canonical_lineage"] for row in routes})
    if (case / "campaign_close.v2.json").is_file():
        result["state"] = "COLLECTION_CLOSED"
    if (case / "quorum_receipt.v2.json").is_file():
        receipt = _read(case / "quorum_receipt.v2.json")
        pq.verify_stamp(receipt)
        result.update(
            {
                "state": "REDUCED_HOLD",
                "hash_bound_reviews": receipt["counts"]["hash_bound_review_returns"],
                "attributed_lineages": receipt["counts"]["attributed_lineages"],
                "provider_receipt_bound_lineages": receipt["counts"]["provider_receipt_bound_lineages"],
                "gates": receipt["gates"],
            }
        )
    synthesis_dir = case / "synthesis" / "returns"
    if synthesis_dir.is_dir():
        result["synthesis_returns"] = len(list(synthesis_dir.glob("*.json")))
    if (case / "lineage_receipt.v1.json").is_file():
        result["state"] = "LINEAGE_FROZEN_HOLD"
        result["lineage_frozen"] = True
    return result


def execute_v2(operation: str, case_dir: Path | str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if operation not in V2_OPERATIONS:
        raise pq.QuorumError("unsupported v2 operation")
    args = dict(arguments or {})
    functions = {
        "plan_multisubstrate": plan_multisubstrate,
        "export_handoff": export_handoff,
        "import_review": import_review,
        "close_campaign": close_campaign,
        "reduce_v2": reduce_v2,
        "render_synthesis": render_synthesis,
        "ingest_synthesis": ingest_synthesis,
        "freeze_lineage": freeze_lineage,
        "campaign_status": campaign_status,
    }
    if operation in {"reduce_v2", "freeze_lineage", "campaign_status"} and args:
        raise pq.QuorumError(f"{operation} accepts no arguments")
    return functions[operation](case_dir=case_dir, **args)


__all__ = ["V2_OPERATIONS", "execute_v2"]
