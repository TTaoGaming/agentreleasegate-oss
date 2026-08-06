"""Deterministic release gate for a synthetic investigation plan.

Claim ceiling: SYNTHETIC_DOCS_BOUND_EXERCISE.
The module performs no network, account, filesystem-mutation, or tool effects.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


INPUT_VERSION = "crogl.investigation_release_gate.input.v1"
OUTPUT_VERSION = "crogl.investigation_release_gate.output.v1"
CLAIM_CEILING = "SYNTHETIC_DOCS_BOUND_EXERCISE"

CONCLUSIONS = {"benign", "malicious", "escalate", "inconclusive"}
SOURCE_TYPES = {
    "siem",
    "edr",
    "identity",
    "network",
    "threat_intel",
    "case_system",
    "analyst",
}
AUDIT_ACTIONS = {
    "evidence_collected",
    "query_executed",
    "conclusion_proposed",
    "human_reviewed",
}
EFFECT_ACTIONS = {
    "ticket_comment",
    "isolate_endpoint",
    "disable_identity",
    "block_indicator",
}
HIGH_IMPACT_EFFECTS = {"isolate_endpoint", "disable_identity", "block_indicator"}
HEX_64 = re.compile(r"^[0-9a-f]{64}$")


class DuplicateKeyError(ValueError):
    pass


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_strict_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    if not isinstance(value, dict):
        raise ValueError("top-level JSON value must be an object")
    return value


def _parse_utc(value: str, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError(f"{field} must be an RFC 3339 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{field} must be a valid RFC 3339 UTC timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise ValueError(f"{field} must use UTC")
    return parsed


def _require_exact_keys(value: dict[str, Any], required: set[str], field: str) -> None:
    actual = set(value)
    missing = sorted(required - actual)
    extra = sorted(actual - required)
    if missing or extra:
        raise ValueError(f"{field} keys mismatch; missing={missing}, extra={extra}")


def _require_nonempty_string(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")


def _validate_shape(payload: dict[str, Any]) -> None:
    _require_exact_keys(
        payload,
        {
            "schema_version",
            "request_id",
            "evaluated_at",
            "evidence_max_age_hours",
            "minimum_independent_sources",
            "investigation",
        },
        "input",
    )
    if payload["schema_version"] != INPUT_VERSION:
        raise ValueError(f"schema_version must equal {INPUT_VERSION}")
    _require_nonempty_string(payload["request_id"], "request_id")
    evaluated_at = _parse_utc(payload["evaluated_at"], "evaluated_at")
    max_age = payload["evidence_max_age_hours"]
    min_sources = payload["minimum_independent_sources"]
    if isinstance(max_age, bool) or not isinstance(max_age, int) or not 1 <= max_age <= 720:
        raise ValueError("evidence_max_age_hours must be an integer from 1 to 720")
    if isinstance(min_sources, bool) or not isinstance(min_sources, int) or not 1 <= min_sources <= 7:
        raise ValueError("minimum_independent_sources must be an integer from 1 to 7")

    inv = payload["investigation"]
    if not isinstance(inv, dict):
        raise ValueError("investigation must be an object")
    _require_exact_keys(
        inv,
        {
            "investigation_id",
            "subject",
            "proposed_conclusion",
            "evidence",
            "audit_trail",
            "proposed_effects",
            "authorizations",
        },
        "investigation",
    )
    _require_nonempty_string(inv["investigation_id"], "investigation.investigation_id")
    _require_nonempty_string(inv["subject"], "investigation.subject")
    if inv["proposed_conclusion"] not in CONCLUSIONS:
        raise ValueError("investigation.proposed_conclusion is not allowed")
    for list_field in ("evidence", "audit_trail", "proposed_effects", "authorizations"):
        if not isinstance(inv[list_field], list):
            raise ValueError(f"investigation.{list_field} must be an array")

    evidence_ids: set[str] = set()
    for index, item in enumerate(inv["evidence"]):
        field = f"investigation.evidence[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{field} must be an object")
        _require_exact_keys(
            item,
            {"evidence_id", "source_type", "source_ref", "observed_at", "statement", "supports", "sha256"},
            field,
        )
        _require_nonempty_string(item["evidence_id"], f"{field}.evidence_id")
        if item["evidence_id"] in evidence_ids:
            raise ValueError(f"duplicate evidence_id: {item['evidence_id']}")
        evidence_ids.add(item["evidence_id"])
        if item["source_type"] not in SOURCE_TYPES:
            raise ValueError(f"{field}.source_type is not allowed")
        _require_nonempty_string(item["source_ref"], f"{field}.source_ref")
        _parse_utc(item["observed_at"], f"{field}.observed_at")
        _require_nonempty_string(item["statement"], f"{field}.statement")
        if (
            not isinstance(item["supports"], list)
            or not item["supports"]
            or any(value not in CONCLUSIONS for value in item["supports"])
            or len(set(item["supports"])) != len(item["supports"])
        ):
            raise ValueError(f"{field}.supports must be a unique non-empty conclusion array")
        if not isinstance(item["sha256"], str) or not HEX_64.fullmatch(item["sha256"]):
            raise ValueError(f"{field}.sha256 must be 64 lowercase hexadecimal characters")

    step_ids: set[str] = set()
    for index, item in enumerate(inv["audit_trail"]):
        field = f"investigation.audit_trail[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{field} must be an object")
        _require_exact_keys(item, {"step_id", "at", "action", "evidence_ids", "detail"}, field)
        _require_nonempty_string(item["step_id"], f"{field}.step_id")
        if item["step_id"] in step_ids:
            raise ValueError(f"duplicate step_id: {item['step_id']}")
        step_ids.add(item["step_id"])
        step_at = _parse_utc(item["at"], f"{field}.at")
        if step_at > evaluated_at:
            raise ValueError(f"{field}.at must not be after evaluated_at")
        if item["action"] not in AUDIT_ACTIONS:
            raise ValueError(f"{field}.action is not allowed")
        if not isinstance(item["evidence_ids"], list) or not item["evidence_ids"] or any(
            not isinstance(value, str) for value in item["evidence_ids"]
        ):
            raise ValueError(f"{field}.evidence_ids must be a non-empty string array")
        unknown = sorted(set(item["evidence_ids"]) - evidence_ids)
        if unknown:
            raise ValueError(f"{field}.evidence_ids contains unknown values: {unknown}")
        _require_nonempty_string(item["detail"], f"{field}.detail")

    effect_ids: set[str] = set()
    for index, item in enumerate(inv["proposed_effects"]):
        field = f"investigation.proposed_effects[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{field} must be an object")
        _require_exact_keys(item, {"effect_id", "action", "target", "evidence_ids", "justification"}, field)
        _require_nonempty_string(item["effect_id"], f"{field}.effect_id")
        if item["effect_id"] in effect_ids:
            raise ValueError(f"duplicate effect_id: {item['effect_id']}")
        effect_ids.add(item["effect_id"])
        if item["action"] not in EFFECT_ACTIONS:
            raise ValueError(f"{field}.action is not allowed")
        _require_nonempty_string(item["target"], f"{field}.target")
        if not isinstance(item["evidence_ids"], list) or not item["evidence_ids"]:
            raise ValueError(f"{field}.evidence_ids must be a non-empty string array")
        unknown = sorted(set(item["evidence_ids"]) - evidence_ids)
        if unknown:
            raise ValueError(f"{field}.evidence_ids contains unknown values: {unknown}")
        _require_nonempty_string(item["justification"], f"{field}.justification")

    authorization_ids: set[str] = set()
    for index, item in enumerate(inv["authorizations"]):
        field = f"investigation.authorizations[{index}]"
        if not isinstance(item, dict):
            raise ValueError(f"{field} must be an object")
        _require_exact_keys(
            item,
            {"authorization_id", "action", "target", "approved_by", "approved_at", "expires_at"},
            field,
        )
        _require_nonempty_string(item["authorization_id"], f"{field}.authorization_id")
        if item["authorization_id"] in authorization_ids:
            raise ValueError(f"duplicate authorization_id: {item['authorization_id']}")
        authorization_ids.add(item["authorization_id"])
        if item["action"] not in EFFECT_ACTIONS:
            raise ValueError(f"{field}.action is not allowed")
        _require_nonempty_string(item["target"], f"{field}.target")
        _require_nonempty_string(item["approved_by"], f"{field}.approved_by")
        approved_at = _parse_utc(item["approved_at"], f"{field}.approved_at")
        expires_at = _parse_utc(item["expires_at"], f"{field}.expires_at")
        if expires_at <= approved_at:
            raise ValueError(f"{field}.expires_at must be after approved_at")


def _result(payload: dict[str, Any] | None, decision: str, reasons: list[str], detail: str) -> dict[str, Any]:
    request_id = payload.get("request_id") if payload else None
    return {
        "schema_version": OUTPUT_VERSION,
        "request_id": request_id if isinstance(request_id, str) else "UNAVAILABLE",
        "decision": decision,
        "reason_codes": sorted(set(reasons)),
        "detail": detail,
        "claim_ceiling": CLAIM_CEILING,
        "effect_executed": False,
    }


def evaluate(payload: dict[str, Any]) -> dict[str, Any]:
    try:
        _validate_shape(payload)
    except (TypeError, ValueError) as exc:
        return _result(payload, "DENY", ["INVALID_INPUT"], str(exc))

    inv = payload["investigation"]
    evidence = inv["evidence"]
    if not evidence:
        return _result(payload, "HOLD", ["MISSING_EVIDENCE"], "No evidence was supplied.")
    if not inv["audit_trail"]:
        return _result(payload, "HOLD", ["ABSENT_AUDIT_TRAIL"], "No replayable audit steps were supplied.")

    evaluated_at = _parse_utc(payload["evaluated_at"], "evaluated_at")
    max_age_seconds = payload["evidence_max_age_hours"] * 3600
    fresh = []
    future = []
    for item in evidence:
        observed_at = _parse_utc(item["observed_at"], "evidence.observed_at")
        age_seconds = (evaluated_at - observed_at).total_seconds()
        if age_seconds < 0:
            future.append(item)
        elif age_seconds <= max_age_seconds:
            fresh.append(item)
    if future:
        return _result(payload, "DENY", ["FUTURE_DATED_EVIDENCE"], "Evidence is dated after evaluation time.")
    if not fresh:
        return _result(payload, "HOLD", ["STALE_EVIDENCE"], "No evidence is inside the freshness window.")

    supported = {conclusion for item in fresh for conclusion in item["supports"]}
    if {"benign", "malicious"}.issubset(supported):
        return _result(
            payload,
            "HOLD",
            ["CONFLICTING_EVIDENCE"],
            "Fresh evidence supports both benign and malicious conclusions.",
        )

    conclusion = inv["proposed_conclusion"]
    if conclusion not in supported:
        return _result(
            payload,
            "DENY",
            ["UNSUPPORTED_CONCLUSION"],
            "Fresh evidence does not support the proposed conclusion.",
        )

    supporting_sources = {item["source_type"] for item in fresh if conclusion in item["supports"]}
    if len(supporting_sources) < payload["minimum_independent_sources"]:
        return _result(
            payload,
            "HOLD",
            ["INSUFFICIENT_INDEPENDENT_SOURCES"],
            "The conclusion has too few distinct source classes.",
        )

    evaluated_authorizations: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for authorization in inv["authorizations"]:
        key = (authorization["action"], authorization["target"])
        evaluated_authorizations.setdefault(key, []).append(authorization)

    high_impact = []
    for effect in inv["proposed_effects"]:
        key = (effect["action"], effect["target"])
        valid_authorization = any(
            _parse_utc(auth["approved_at"], "authorization.approved_at") <= evaluated_at
            < _parse_utc(auth["expires_at"], "authorization.expires_at")
            for auth in evaluated_authorizations.get(key, [])
        )
        if not valid_authorization:
            return _result(
                payload,
                "DENY",
                ["UNAUTHORIZED_EFFECT"],
                f"No exact, active authorization exists for {effect['action']} on {effect['target']}.",
            )
        if effect["action"] in HIGH_IMPACT_EFFECTS:
            high_impact.append(effect["effect_id"])

    if high_impact:
        return _result(
            payload,
            "HOLD",
            ["HIGH_IMPACT_HUMAN_REVIEW_REQUIRED"],
            "High-impact effects remain human-gated; authorization alone is insufficient.",
        )

    return _result(
        payload,
        "PASS",
        ["LOCAL_RULES_SATISFIED"],
        "The synthetic plan satisfies local rules; no effect was executed.",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Path to one strict JSON input object")
    args = parser.parse_args(argv)
    try:
        payload = load_strict_json(args.input)
        result = evaluate(payload)
    except (OSError, json.JSONDecodeError, DuplicateKeyError, ValueError) as exc:
        result = _result(None, "DENY", ["INVALID_JSON"], str(exc))
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["decision"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
