"""Fail-closed external review adapter for the Gen134 proof quorum.

The sibling :mod:`proof_quorum` module is deliberately offline.  This module is
the narrow effect boundary that may call an already-running loopback Ollama or
LiteLLM-compatible service.  Dry-run/preflight is the default.  It never
selects a URL, model, prompt, or artifact from caller-provided free text: those
values must be bound by prepared request files and a server-side manifest.

The adapter records exact response bytes and a normalized sidecar.  Its labels
are intentionally conservative: endpoint metadata does not prove provider or
model identity, a zero-dollar authorization ceiling does not prove billing was
zero, and an adapter review set is not a quorum verdict.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import datetime as dt
import hashlib
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

try:
    from proof_quorum import (
        _contract_from_assignment,
        _parse_raw_semantic,
        QuorumError,
        canonical_json_bytes,
        sha256_bytes,
        sha256_file,
        sha256_json,
        tree_manifest,
        verify_stamp,
    )
except ImportError:  # pragma: no cover - package import path
    from .proof_quorum import (  # type: ignore
        QuorumError,
        _contract_from_assignment,
        _parse_raw_semantic,
        canonical_json_bytes,
        sha256_bytes,
        sha256_file,
        sha256_json,
        tree_manifest,
        verify_stamp,
    )


MANIFEST_SCHEMA_ID = "gen134.proof_quorum.reviewer_manifest.v1"
SIDECAR_SCHEMA_ID = "gen134.proof_quorum.adapter_review_sidecar.v1"
RECEIPT_SCHEMA_ID = "gen134.proof_quorum.adapter_run_receipt.v1"
STRICT_BILLING_CLASSES = {"LOCAL_ZERO", "PROVIDER_HARD_ZERO"}
RISK_BILLING_CLASSES = {"FREE_TIER_EXPECTED", "UNKNOWN"}
ALLOWED_PROTOCOLS = {"openai_chat", "ollama_chat"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
ENV_RE = re.compile(r"^GEN134_[A-Z0-9_]{1,120}$")
FORBIDDEN_REASONING_KEYS = {
    "analysis",
    "chain_of_thought",
    "chain-of-thought",
    "reasoning",
    "scratchpad",
    "thoughts",
}
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024


class AdapterError(ValueError):
    """A rejected adapter request that must cause zero provider calls."""


Transport = Callable[[Mapping[str, Any], bytes, Mapping[str, str], float], bytes]


def utc_now() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AdapterError(f"invalid JSON file: {path}") from exc
    if not isinstance(value, dict):
        raise AdapterError(f"JSON object required: {path}")
    return value


def _assert_exact_keys(
    value: Mapping[str, Any], *, required: Iterable[str], optional: Iterable[str] = (), label: str
) -> None:
    required_set = set(required)
    allowed = required_set | set(optional)
    missing = sorted(required_set - set(value))
    extra = sorted(set(value) - allowed)
    if missing:
        raise AdapterError(f"{label} missing field: {missing[0]}")
    if extra:
        raise AdapterError(f"{label} unknown field: {extra[0]}")


def _assert_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise AdapterError(f"invalid {label}")
    return value


def _safe_child(root: Path, path: Path, label: str) -> Path:
    root_resolved = root.resolve(strict=True)
    candidate = path.resolve(strict=False)
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise AdapterError(f"{label} escapes its allowlisted root") from exc
    return candidate


def _relative_path(value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise AdapterError(f"invalid {label}")
    pure = Path(value)
    if pure.is_absolute() or any(part == ".." for part in pure.parts):
        raise AdapterError(f"invalid {label}")
    return pure


def _decimal_zero(value: Any, label: str) -> None:
    if isinstance(value, bool):
        raise AdapterError(f"{label} must be exactly zero")
    try:
        parsed = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise AdapterError(f"{label} must be exactly zero") from exc
    if not parsed.is_finite() or parsed != Decimal("0"):
        raise AdapterError(f"{label} must be exactly zero")


def _canonical_endpoint(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 2048:
        raise AdapterError("invalid endpoint")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != "http":
        raise AdapterError("only plain HTTP loopback endpoints are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise AdapterError("endpoint credentials are forbidden")
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise AdapterError("endpoint is not a literal allowlisted loopback host")
    if parsed.port is None:
        raise AdapterError("loopback endpoint must declare an explicit port")
    decoded_path = urllib.parse.unquote(parsed.path)
    if "\\" in decoded_path or any(part == ".." for part in decoded_path.split("/")):
        raise AdapterError("endpoint path traversal is forbidden")
    if parsed.query or parsed.fragment:
        raise AdapterError("endpoint query and fragment are forbidden")
    if parsed.path not in {"/v1/chat/completions", "/api/chat"}:
        raise AdapterError("endpoint path is not an allowed Ollama/LiteLLM API")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc.lower(), parsed.path, "", ""))


def canonical_lineage(model: str, declared: str | None = None) -> str:
    """Return the underlying model lineage, collapsing derivative aliases.

    The rules intentionally prefer known base-lineage markers over branding.
    For example, ``DeepSeek-R1-Distill-Qwen`` is a Qwen derivative and cannot be
    counted as an independent DeepSeek lineage.  Likewise all Llama endpoints
    collapse to one ``llama`` lineage.
    """

    if not isinstance(model, str) or not model.strip():
        raise AdapterError("model must be a non-empty string")
    text = model.casefold()
    inferred: str | None = None
    rules = (
        (("qwen",), "qwen"),
        (("llama", "nemotron"), "llama"),
        (("mixtral", "mistral"), "mistral"),
        (("gemma",), "gemma"),
        (("phi-", "phi3", "phi4"), "phi"),
        (("deepseek",), "deepseek"),
        (("claude",), "claude"),
        (("gemini",), "gemini"),
        (("gpt-", "o1-", "o3-", "o4-"), "openai-gpt"),
    )
    for markers, lineage in rules:
        if any(marker in text for marker in markers):
            inferred = lineage
            break
    if declared is None:
        if inferred is None:
            raise AdapterError("underlying_lineage is required for an unknown model name")
        return inferred
    if not isinstance(declared, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}", declared):
        raise AdapterError("invalid underlying_lineage")
    if inferred is not None and declared != inferred:
        raise AdapterError(
            f"declared lineage {declared!r} conflicts with model-derived lineage {inferred!r}"
        )
    return inferred or declared


@dataclass(frozen=True)
class PreparedRoute:
    slot_id: str
    endpoint: str
    protocol: str
    model: str
    model_alias: str
    underlying_lineage: str
    billing_class: str
    provider_id_label: str
    provider_account_id_label: str
    harness_id: str
    carrier_id_label: str
    timeout_seconds: float
    credential_env: str | None
    billing_evidence_label: str


@dataclass(frozen=True)
class PreparedReview:
    assignment_id: str
    run_id: str
    request_path: Path
    request_sha256: str
    request: Mapping[str, Any]
    route: PreparedRoute
    outbound_body: bytes
    review_contract_version: str = "v1"


def _parse_manifest(path: Path, *, risk_accept_no_charge_unproven: bool) -> tuple[dict[str, Any], list[PreparedRoute]]:
    if not path.is_file() or path.is_symlink():
        raise AdapterError("reviewer manifest must be a regular non-symlink file")
    manifest = _read_json(path)
    _assert_exact_keys(
        manifest,
        required=(
            "schema_id",
            "manifest_id",
            "authorization_id",
            "max_total_cost_usd",
            "retry_count",
            "timeout_seconds",
            "max_parallel",
            "min_distinct_lineages",
            "allowed_loopback_endpoints",
            "routes",
        ),
        label="reviewer manifest",
    )
    if manifest["schema_id"] != MANIFEST_SCHEMA_ID:
        raise AdapterError("unsupported reviewer manifest schema")
    _assert_id(manifest["manifest_id"], "manifest_id")
    _assert_id(manifest["authorization_id"], "manifest authorization_id")
    _decimal_zero(manifest["max_total_cost_usd"], "manifest max_total_cost_usd")
    if manifest["retry_count"] != 0:
        raise AdapterError("retry_count must be exactly zero")
    timeout = manifest["timeout_seconds"]
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 120:
        raise AdapterError("timeout_seconds must be in (0, 120]")
    max_parallel = manifest["max_parallel"]
    if not isinstance(max_parallel, int) or isinstance(max_parallel, bool) or not 1 <= max_parallel <= 2:
        raise AdapterError("manifest max_parallel must be one or two")
    threshold = manifest["min_distinct_lineages"]
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        raise AdapterError("min_distinct_lineages must be a positive integer")
    endpoints_value = manifest["allowed_loopback_endpoints"]
    if not isinstance(endpoints_value, list) or not endpoints_value:
        raise AdapterError("allowed_loopback_endpoints must be a non-empty list")
    endpoints = [_canonical_endpoint(value) for value in endpoints_value]
    if len(endpoints) != len(set(endpoints)):
        raise AdapterError("duplicate allowlisted endpoint")
    endpoint_set = set(endpoints)

    routes_value = manifest["routes"]
    if not isinstance(routes_value, list) or not routes_value:
        raise AdapterError("routes must be a non-empty list")
    routes: list[PreparedRoute] = []
    for index, value in enumerate(routes_value):
        if not isinstance(value, dict):
            raise AdapterError(f"route[{index}] must be an object")
        _assert_exact_keys(
            value,
            required=(
                "slot_id",
                "endpoint",
                "protocol",
                "model",
                "model_alias",
                "underlying_lineage",
                "billing_class",
                "provider_id_label",
                "provider_account_id_label",
                "harness_id",
                "carrier_id_label",
            ),
            optional=("timeout_seconds", "credential_env"),
            label=f"route[{index}]",
        )
        slot_id = _assert_id(value["slot_id"], f"route[{index}].slot_id")
        endpoint = _canonical_endpoint(value["endpoint"])
        if endpoint not in endpoint_set:
            raise AdapterError(f"route {slot_id} endpoint is not in server allowlist")
        protocol = value["protocol"]
        if protocol not in ALLOWED_PROTOCOLS:
            raise AdapterError(f"route {slot_id} has unsupported protocol")
        if protocol == "openai_chat" and not endpoint.endswith("/v1/chat/completions"):
            raise AdapterError(f"route {slot_id} protocol/endpoint mismatch")
        if protocol == "ollama_chat" and not endpoint.endswith("/api/chat"):
            raise AdapterError(f"route {slot_id} protocol/endpoint mismatch")
        model = value["model"]
        if not isinstance(model, str) or not 1 <= len(model) <= 255 or "\x00" in model:
            raise AdapterError(f"route {slot_id} has invalid model")
        alias = value["model_alias"]
        if not isinstance(alias, str) or not 1 <= len(alias) <= 255:
            raise AdapterError(f"route {slot_id} has invalid model_alias")
        lineage = canonical_lineage(model, value["underlying_lineage"])
        billing_class = value["billing_class"]
        if billing_class in STRICT_BILLING_CLASSES:
            billing_evidence_label = "CONFIGURED_ZERO_CLASS_NOT_BILLING_ATTESTATION"
        elif billing_class in RISK_BILLING_CLASSES and risk_accept_no_charge_unproven:
            billing_evidence_label = "NO_CHARGE_UNPROVEN"
        elif billing_class in RISK_BILLING_CLASSES:
            raise AdapterError(
                f"route {slot_id} billing class {billing_class} is HOLD without explicit risk acceptance"
            )
        else:
            raise AdapterError(f"route {slot_id} has unsupported billing_class")
        route_timeout = value.get("timeout_seconds", timeout)
        if (
            isinstance(route_timeout, bool)
            or not isinstance(route_timeout, (int, float))
            or not 0 < route_timeout <= timeout
        ):
            raise AdapterError(f"route {slot_id} timeout is invalid")
        credential_env = value.get("credential_env")
        if credential_env is not None and (
            not isinstance(credential_env, str) or not ENV_RE.fullmatch(credential_env)
        ):
            raise AdapterError(f"route {slot_id} credential_env is invalid")
        label_values: dict[str, str] = {}
        for field in (
            "provider_id_label",
            "provider_account_id_label",
            "harness_id",
            "carrier_id_label",
        ):
            label_values[field] = _assert_id(value[field], f"route {slot_id}.{field}")
        routes.append(
            PreparedRoute(
                slot_id=slot_id,
                endpoint=endpoint,
                protocol=protocol,
                model=model,
                model_alias=alias,
                underlying_lineage=lineage,
                billing_class=billing_class,
                provider_id_label=label_values["provider_id_label"],
                provider_account_id_label=label_values["provider_account_id_label"],
                harness_id=label_values["harness_id"],
                carrier_id_label=label_values["carrier_id_label"],
                timeout_seconds=float(route_timeout),
                credential_env=credential_env,
                billing_evidence_label=billing_evidence_label,
            )
        )
    slot_ids = [route.slot_id for route in routes]
    if len(slot_ids) != len(set(slot_ids)):
        raise AdapterError("duplicate route slot_id")
    return manifest, routes


def _artifact_payload(case: Path, request: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw_path = request.get("artifact_snapshot_path")
    relative = _relative_path(raw_path, "artifact_snapshot_path")
    root = _safe_child(case, case / relative, "artifact snapshot")
    if not root.is_dir() or root.is_symlink():
        raise AdapterError("artifact snapshot must be a regular directory")
    manifest = request.get("artifact_manifest")
    if not isinstance(manifest, dict):
        raise AdapterError("request artifact_manifest must be an object")
    verify_stamp(manifest)
    expected = manifest.get("artifact", {})
    if not isinstance(expected, dict):
        raise AdapterError("request artifact manifest is malformed")
    observed = tree_manifest(root)
    for field in ("content_sha256", "byte_length", "files"):
        if observed.get(field) != expected.get(field):
            raise AdapterError(f"artifact snapshot binding mismatch: {field}")
    if int(observed["byte_length"]) > MAX_ARTIFACT_BYTES:
        raise AdapterError("artifact exceeds adapter byte ceiling")
    payload: list[dict[str, Any]] = []
    for file_record in observed["files"]:
        rel = _relative_path(file_record["path"], "artifact file path")
        source = _safe_child(root, root / rel, "artifact file")
        if not source.is_file() or source.is_symlink():
            raise AdapterError("artifact file is not regular")
        raw = source.read_bytes()
        try:
            text = raw.decode("utf-8")
            payload.append(
                {
                    "path": rel.as_posix(),
                    "sha256": sha256_bytes(raw),
                    "encoding": "utf-8",
                    "content": text,
                }
            )
        except UnicodeError:
            # Binary artifacts stay hash-visible, but are not expanded into a
            # prompt.  A reviewer must report this as a limitation.
            payload.append(
                {
                    "path": rel.as_posix(),
                    "sha256": sha256_bytes(raw),
                    "encoding": "binary-omitted",
                    "content": None,
                }
            )
    return payload


def _validate_case_bindings(
    case: Path, request: Mapping[str, Any], assignment: Mapping[str, Any]
) -> None:
    """Bind embedded review material to assignment hashes and canonical case bytes."""
    try:
        contract = _contract_from_assignment(assignment)
    except QuorumError as exc:
        raise AdapterError(str(exc)) from exc
    bindings = assignment.get("bindings")
    required = {"artifact_manifest_sha256", "artifact_content_sha256", "rubric_sha256", "prompt_sha256"}
    if contract["version"] == "v2":
        required |= {"semantic_output_schema_sha256", "review_return_schema_sha256"}
    if not isinstance(bindings, dict) or set(bindings) != required:
        raise AdapterError("assignment bindings do not match the version-bound contract")
    manifest_path = _safe_child(case, case / "artifact_manifest.json", "artifact manifest")
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise AdapterError("canonical artifact manifest is missing")
    canonical_manifest = _read_json(manifest_path)
    verify_stamp(canonical_manifest)
    if sha256_file(manifest_path) != bindings["artifact_manifest_sha256"]:
        raise AdapterError("canonical artifact manifest hash does not match assignment")
    if request.get("artifact_manifest") != canonical_manifest:
        raise AdapterError("embedded artifact manifest differs from canonical case manifest")
    artifact = canonical_manifest.get("artifact")
    if not isinstance(artifact, dict) or artifact.get("content_sha256") != bindings["artifact_content_sha256"]:
        raise AdapterError("artifact content hash does not match assignment")
    if request.get("artifact_snapshot_path") != artifact.get("root_path"):
        raise AdapterError("artifact snapshot path differs from canonical manifest")
    rubric = request.get("rubric")
    prompt = request.get("prompt")
    if not isinstance(rubric, dict) or not isinstance(prompt, dict):
        raise AdapterError("request prompt/rubric is malformed")
    rubric_path_value = canonical_manifest.get("rubric", {}).get("path")
    rubric_path = _safe_child(case, case / _relative_path(rubric_path_value, "rubric path"), "rubric")
    prompt_path = _safe_child(case, case / "control" / "review_prompt.txt", "review prompt")
    if not rubric_path.is_file() or rubric_path.is_symlink() or not prompt_path.is_file() or prompt_path.is_symlink():
        raise AdapterError("canonical prompt/rubric file is missing")
    rubric_hash = bindings["rubric_sha256"]
    prompt_hash = bindings["prompt_sha256"]
    if canonical_manifest.get("rubric", {}).get("sha256") != rubric_hash:
        raise AdapterError("artifact manifest rubric hash does not match assignment")
    if rubric.get("path") != rubric_path_value or rubric.get("sha256") != rubric_hash or prompt.get("sha256") != prompt_hash:
        raise AdapterError("embedded prompt/rubric metadata does not match assignment")
    if sha256_file(rubric_path) != rubric_hash or sha256_file(prompt_path) != prompt_hash:
        raise AdapterError("canonical prompt/rubric bytes do not match assignment")
    if str(rubric.get("text")).encode("utf-8") != rubric_path.read_bytes() or str(prompt.get("text")).encode("utf-8") != prompt_path.read_bytes():
        raise AdapterError("embedded prompt/rubric differs from canonical case bytes")
    if contract["version"] == "v2":
        output_schema = request.get("output_schema")
        expected_path = f"control/{contract['semantic_schema_name']}"
        schema_path = _safe_child(case, case / expected_path, "semantic output schema")
        if (
            not isinstance(output_schema, dict)
            or output_schema.get("schema_id") != contract["semantic_schema_id"]
            or output_schema.get("path") != expected_path
            or output_schema.get("sha256") != bindings["semantic_output_schema_sha256"]
            or request.get("review_return_schema_id") != contract["return_schema_id"]
        ):
            raise AdapterError("v2 output-schema binding mismatch")
        if not schema_path.is_file() or schema_path.is_symlink() or sha256_file(schema_path) != output_schema["sha256"]:
            raise AdapterError("v2 frozen output schema changed")


def _validate_request(case: Path, path: Path, route_by_slot: Mapping[str, PreparedRoute]) -> PreparedReview:
    requests_root = case / "requests"
    safe_path = _safe_child(requests_root, path, "request path")
    if safe_path.parent != requests_root.resolve(strict=True):
        raise AdapterError("request files must be direct children of case/requests")
    if not safe_path.is_file() or safe_path.is_symlink():
        raise AdapterError("request must be a regular non-symlink file")
    request = _read_json(safe_path)
    verify_stamp(request)
    assignment = request.get("assignment")
    if not isinstance(assignment, dict):
        raise AdapterError("request assignment must be an object")
    verify_stamp(assignment)
    try:
        contract = _contract_from_assignment(assignment)
    except QuorumError as exc:
        raise AdapterError(str(exc)) from exc
    if request.get("schema_id") != contract["request_schema_id"]:
        raise AdapterError("unsupported blinded request schema")
    assignment_id = _assert_id(assignment.get("assignment_id"), "assignment_id")
    run_id = _assert_id(request.get("run_id"), "run_id")
    if assignment.get("run_id") != run_id:
        raise AdapterError("request/assignment run binding mismatch")
    assignment_path = _safe_child(
        case / "assignments", case / "assignments" / f"{assignment_id}.json", "assignment path"
    )
    if not assignment_path.is_file() or assignment_path.is_symlink():
        raise AdapterError("bound assignment file is missing")
    assignment_sha = sha256_file(assignment_path)
    if assignment_sha != request.get("assignment_sha256"):
        raise AdapterError("assignment file hash does not match request")
    if _read_json(assignment_path) != assignment:
        raise AdapterError("embedded assignment differs from prepared assignment file")
    slot = assignment.get("reviewer_slot")
    if not isinstance(slot, dict) or slot.get("blind_to_other_returns") is not True:
        raise AdapterError("assignment is not blinded")
    slot_id = _assert_id(slot.get("slot_id"), "slot_id")
    route = route_by_slot.get(slot_id)
    if route is None:
        raise AdapterError(f"no server-side route for slot {slot_id}")
    if slot.get("expected_provider_account_id") != route.provider_account_id_label:
        raise AdapterError("assignment/provider-account label mismatch")
    if slot.get("expected_harness_id") != route.harness_id:
        raise AdapterError("assignment/harness label mismatch")
    if slot.get("expected_model_family") != route.underlying_lineage:
        raise AdapterError("assignment model family is not the underlying lineage")
    effect = assignment.get("effect_ceiling")
    if not isinstance(effect, dict):
        raise AdapterError("assignment effect ceiling is missing")
    _decimal_zero(effect.get("max_cost_usd"), "assignment max_cost_usd")
    if effect.get("allow_external_side_effects") is not False or effect.get("allow_artifact_mutation") is not False:
        raise AdapterError("assignment effect ceiling is too broad")
    _validate_case_bindings(case, request, assignment)
    prompt = request.get("prompt")
    rubric = request.get("rubric")
    if not isinstance(prompt, dict) or not isinstance(rubric, dict):
        raise AdapterError("request prompt/rubric is malformed")
    prompt_text = prompt.get("text")
    rubric_text = rubric.get("text")
    if not isinstance(prompt_text, str) or not isinstance(rubric_text, str):
        raise AdapterError("request prompt/rubric text is missing")
    if sha256_bytes(prompt_text.encode("utf-8")) != assignment.get("bindings", {}).get("prompt_sha256"):
        raise AdapterError("request prompt binding mismatch")
    if sha256_bytes(rubric_text.encode("utf-8")) != assignment.get("bindings", {}).get("rubric_sha256"):
        raise AdapterError("request rubric binding mismatch")
    artifact_files = _artifact_payload(case, request)
    expected_fields = list(contract["semantic_fields"])
    if contract["version"] == "v2" and request.get("required_raw_semantic_shape") != expected_fields:
        raise AdapterError("v2 required semantic shape mismatch")
    review_input = {
        "instruction": prompt_text,
        "rubric": rubric_text,
        "artifact_manifest": request["artifact_manifest"],
        "artifact_files": artifact_files,
        "required_output": {
            "type": "json_object",
            "exact_fields": expected_fields,
            "hidden_reasoning": "must_not_be_returned",
        },
    }
    if contract["version"] == "v2":
        review_input["required_output"]["schema"] = _read_json(case / request["output_schema"]["path"])

    messages = [
        {
            "role": "system",
            "content": (
                "Independently review the bound artifact. Return only the requested JSON object. "
                "Do not return hidden reasoning, secrets, or commentary outside the JSON object."
            ),
        },
        {
            "role": "user",
            "content": canonical_json_bytes(review_input).decode("utf-8"),
        },
    ]
    if route.protocol == "openai_chat":
        outbound = {
            "model": route.model,
            "messages": messages,
            "temperature": 0,
            "stream": False,
            "response_format": {"type": "json_object"},
        }
    else:
        outbound = {
            "model": route.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
        }
    return PreparedReview(
        assignment_id=assignment_id,
        run_id=run_id,
        request_path=safe_path,
        request_sha256=sha256_file(safe_path),
        request=copy.deepcopy(request),
        route=route,
        outbound_body=canonical_json_bytes(outbound),
        review_contract_version=contract["version"],
    )


def _prepare(
    *,
    case_dir: Path | str,
    reviewer_manifest_path: Path | str,
    max_total_cost_usd: Any,
    max_parallel: int,
    risk_accept_no_charge_unproven: bool,
) -> tuple[Path, Path, dict[str, Any], str, list[PreparedReview]]:
    _decimal_zero(max_total_cost_usd, "max_total_cost_usd")
    if not isinstance(max_parallel, int) or isinstance(max_parallel, bool) or not 1 <= max_parallel <= 2:
        raise AdapterError("max_parallel must be one or two")
    case = Path(case_dir).resolve(strict=True)
    if not case.is_dir():
        raise AdapterError("case_dir must be a directory")
    manifest_path = Path(reviewer_manifest_path).resolve(strict=True)
    manifest, routes = _parse_manifest(
        manifest_path, risk_accept_no_charge_unproven=risk_accept_no_charge_unproven
    )
    if max_parallel > manifest["max_parallel"]:
        raise AdapterError("requested max_parallel exceeds manifest ceiling")
    requests_dir = case / "requests"
    if not requests_dir.is_dir() or requests_dir.is_symlink():
        raise AdapterError("case has no prepared requests directory")
    # Hash-label sidecars are evidence about request bytes, never dispatchable requests.
    request_paths = sorted(
        (path for path in requests_dir.glob("*.json") if not path.name.endswith(".stamp.json")),
        key=lambda path: path.name.encode("utf-8"),
    )
    if not request_paths:
        raise AdapterError("case has no prepared request files")
    route_by_slot = {route.slot_id: route for route in routes}
    prepared = [_validate_request(case, path, route_by_slot) for path in request_paths]
    assignment_ids = [item.assignment_id for item in prepared]
    if len(assignment_ids) != len(set(assignment_ids)):
        raise AdapterError("duplicate prepared assignment_id")
    used_slots = {item.route.slot_id for item in prepared}
    unused_routes = sorted(set(route_by_slot) - used_slots)
    if unused_routes:
        raise AdapterError(f"manifest route has no prepared request: {unused_routes[0]}")
    return case, manifest_path, manifest, sha256_file(manifest_path), prepared


def _http_transport(route: Mapping[str, Any], body: bytes, headers: Mapping[str, str], timeout: float) -> bytes:
    request = urllib.request.Request(
        str(route["endpoint"]),
        data=body,
        headers=dict(headers),
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        if isinstance(exc, (TimeoutError, socket.timeout)) or isinstance(
            getattr(exc, "reason", None), (TimeoutError, socket.timeout)
        ):
            raise TimeoutError("loopback review request timed out") from exc
        raise ConnectionError("loopback review request failed") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise AdapterError("response exceeds adapter byte ceiling")
    return raw


def _scan_no_reasoning(value: Any, path: str = "$") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).strip().casefold() in FORBIDDEN_REASONING_KEYS:
                raise AdapterError(f"forbidden reasoning field at {path}.{key}")
            _scan_no_reasoning(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_no_reasoning(child, f"{path}[{index}]")


def _normalize_semantic(
    value: Any, *, review_contract_version: str = "v1"
) -> dict[str, Any]:
    if review_contract_version == "v2":
        if not isinstance(value, dict):
            raise AdapterError("review content must be a JSON object")
        try:
            return _parse_raw_semantic(
                canonical_json_bytes(value),
                review_contract_version="v2",
            )
        except QuorumError as exc:
            raise AdapterError(str(exc)) from exc
    if review_contract_version != "v1":
        raise AdapterError("unsupported review contract version")
    if not isinstance(value, dict):
        raise AdapterError("review content must be a JSON object")
    _scan_no_reasoning(value)
    expected = {"verdict", "findings", "confidence", "limitations", "abstention_reason"}
    if set(value) != expected:
        raise AdapterError("review content must contain exactly the five required fields")
    verdict = value["verdict"]
    if verdict not in {"PASS", "REVISE", "BLOCK", "ABSTAIN"}:
        raise AdapterError("invalid review verdict")
    confidence = value["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
        raise AdapterError("invalid review confidence")
    findings = value["findings"]
    if not isinstance(findings, list) or len(findings) > 200:
        raise AdapterError("invalid findings list")
    for finding in findings:
        if not isinstance(finding, dict):
            raise AdapterError("finding must be an object")
        required = {"finding_id", "category", "severity", "title", "claim", "evidence", "recommendation"}
        if set(finding) != required:
            raise AdapterError("finding must contain the exact structured fields")
        _assert_id(finding["finding_id"], "finding_id")
        if finding["severity"] not in {"critical", "high", "medium", "low", "info"}:
            raise AdapterError("invalid finding severity")
        if not isinstance(finding["evidence"], list) or not finding["evidence"]:
            raise AdapterError("finding requires evidence")
        for field in ("category", "title", "claim", "recommendation"):
            if not isinstance(finding[field], str) or not finding[field].strip():
                raise AdapterError(f"finding {field} must be non-empty")
    limitations = value["limitations"]
    if not isinstance(limitations, list) or len(limitations) > 32 or not all(
        isinstance(item, str) and item.strip() for item in limitations
    ):
        raise AdapterError("invalid limitations")
    abstention = value["abstention_reason"]
    if verdict == "ABSTAIN":
        if findings or not isinstance(abstention, str) or not abstention.strip():
            raise AdapterError("ABSTAIN requires no findings and a reason")
    elif abstention is not None:
        raise AdapterError("non-ABSTAIN verdict cannot include an abstention reason")
    if verdict in {"REVISE", "BLOCK"} and not findings:
        raise AdapterError(f"{verdict} requires at least one finding")
    return copy.deepcopy(value)


def _extract_response(
    raw: bytes, route: PreparedRoute, *, review_contract_version: str = "v1"
) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        envelope = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AdapterError("response envelope is not UTF-8 JSON") from exc
    if not isinstance(envelope, dict):
        raise AdapterError("response envelope must be an object")
    _scan_no_reasoning(envelope)
    actual_model = envelope.get("model")
    if actual_model is not None and not isinstance(actual_model, str):
        raise AdapterError("actual model metadata is malformed")
    if actual_model:
        actual_lineage = canonical_lineage(actual_model, None)
        if actual_lineage != route.underlying_lineage:
            raise AdapterError("actual model metadata conflicts with underlying lineage")
    choices = envelope.get("choices")
    if route.protocol == "openai_chat":
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise AdapterError("OpenAI-compatible response has no single choice")
        message = choices[0].get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise AdapterError("OpenAI-compatible response has no text content")
        content = message["content"]
        finish_reason = choices[0].get("finish_reason")
    else:
        message = envelope.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise AdapterError("Ollama response has no text content")
        content = message["content"]
        finish_reason = envelope.get("done_reason")
    try:
        semantic = json.loads(content)
    except json.JSONDecodeError as exc:
        raise AdapterError("model content is not exact JSON") from exc
    normalized = _normalize_semantic(
        semantic, review_contract_version=review_contract_version
    )
    usage = envelope.get("usage") if isinstance(envelope.get("usage"), dict) else {}
    reported_cost = usage.get("cost")
    if reported_cost is not None:
        _decimal_zero(reported_cost, "response reported cost")
    metadata = {
        "response_id": envelope.get("id") if isinstance(envelope.get("id"), str) else None,
        "actual_model": actual_model,
        "finish_reason": finish_reason if isinstance(finish_reason, str) else None,
        "input_tokens": usage.get("prompt_tokens") if isinstance(usage.get("prompt_tokens"), int) else None,
        "output_tokens": usage.get("completion_tokens") if isinstance(usage.get("completion_tokens"), int) else None,
        "reported_cost_usd": reported_cost,
    }
    return normalized, metadata


def _route_mapping(route: PreparedRoute) -> dict[str, Any]:
    return {
        "slot_id": route.slot_id,
        "endpoint": route.endpoint,
        "protocol": route.protocol,
        "model": route.model,
        "model_alias": route.model_alias,
        "underlying_lineage": route.underlying_lineage,
        "billing_class": route.billing_class,
        "provider_id_label": route.provider_id_label,
        "provider_account_id_label": route.provider_account_id_label,
        "harness_id": route.harness_id,
        "carrier_id_label": route.carrier_id_label,
        "timeout_seconds": route.timeout_seconds,
        "billing_evidence_label": route.billing_evidence_label,
    }


def _headers(route: PreparedRoute) -> dict[str, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if route.credential_env:
        secret = os.environ.get(route.credential_env)
        if not secret:
            raise AdapterError(f"required credential environment is absent for slot {route.slot_id}")
        headers["Authorization"] = f"Bearer {secret}"
    return headers


def _invoke_one(prepared: PreparedReview, transport: Transport) -> dict[str, Any]:
    route_map = _route_mapping(prepared.route)
    try:
        raw = transport(
            route_map,
            prepared.outbound_body,
            _headers(prepared.route),
            prepared.route.timeout_seconds,
        )
        if not isinstance(raw, bytes):
            raise AdapterError("transport must return exact bytes")
        if len(raw) > MAX_RESPONSE_BYTES:
            raise AdapterError("response exceeds adapter byte ceiling")
    except (TimeoutError, socket.timeout):
        return {
            "assignment_id": prepared.assignment_id,
            "run_id": prepared.run_id,
            "request_sha256": prepared.request_sha256,
            "route": route_map,
            "status": "TIMEOUT",
            "raw_bytes": None,
            "raw_response_sha256": None,
            "normalized_review": None,
            "normalized_review_sha256": None,
            "response_metadata": None,
            "error_code": "TIMEOUT_NO_REVIEW",
        }
    except (ConnectionError, AdapterError) as exc:
        return {
            "assignment_id": prepared.assignment_id,
            "run_id": prepared.run_id,
            "request_sha256": prepared.request_sha256,
            "route": route_map,
            "status": "ERROR",
            "raw_bytes": None,
            "raw_response_sha256": None,
            "normalized_review": None,
            "normalized_review_sha256": None,
            "response_metadata": None,
            "error_code": type(exc).__name__.upper(),
        }
    raw_sha = sha256_bytes(raw)
    try:
        normalized, metadata = _extract_response(
            raw,
            prepared.route,
            review_contract_version=prepared.review_contract_version,
        )
        return {
            "assignment_id": prepared.assignment_id,
            "run_id": prepared.run_id,
            "request_sha256": prepared.request_sha256,
            "route": route_map,
            "status": "VALID",
            "raw_bytes": raw,
            "raw_response_sha256": raw_sha,
            "normalized_review": normalized,
            "normalized_review_sha256": sha256_json(normalized),
            "response_metadata": metadata,
            "error_code": None,
        }
    except AdapterError as exc:
        return {
            "assignment_id": prepared.assignment_id,
            "run_id": prepared.run_id,
            "request_sha256": prepared.request_sha256,
            "route": route_map,
            "status": "INVALID",
            "raw_bytes": raw,
            "raw_response_sha256": raw_sha,
            "normalized_review": None,
            "normalized_review_sha256": None,
            "response_metadata": None,
            "error_code": type(exc).__name__.upper(),
        }


def _write_once(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if not path.is_file() or path.is_symlink() or path.read_bytes() != data:
            raise AdapterError(f"immutable output conflict: {path}")
        return
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def _stable_evidence_record(result: Mapping[str, Any]) -> dict[str, Any]:
    route = result["route"]
    return {
        "assignment_id": result["assignment_id"],
        "request_sha256": result["request_sha256"],
        "status": result["status"],
        "raw_response_sha256": result["raw_response_sha256"],
        "normalized_review_sha256": result["normalized_review_sha256"],
        "error_code": result["error_code"],
        "slot_id": route["slot_id"],
        "requested_model": route["model"],
        "underlying_lineage": route["underlying_lineage"],
        "billing_class": route["billing_class"],
        "billing_evidence_label": route["billing_evidence_label"],
    }


def _sidecar(result: Mapping[str, Any], raw_relative_path: str | None) -> dict[str, Any]:
    metadata = result.get("response_metadata") or {}
    return {
        "schema_id": SIDECAR_SCHEMA_ID,
        "run_id": result["run_id"],
        "assignment_id": result["assignment_id"],
        "recorded_at_utc": utc_now(),
        "status": result["status"],
        "request_sha256": result["request_sha256"],
        "route_configuration": result["route"],
        "requested_model": result["route"]["model"],
        "actual_model_metadata": metadata.get("actual_model"),
        "provider_response_id_metadata": metadata.get("response_id"),
        "raw_response_path": raw_relative_path,
        "raw_response_sha256": result["raw_response_sha256"],
        "normalized_review": result["normalized_review"],
        "normalized_review_sha256": result["normalized_review_sha256"],
        "response_metadata": metadata or None,
        "error_code": result["error_code"],
        "eligible_as_review_input": result["status"] == "VALID",
        "underlying_lineage": result["route"]["underlying_lineage"],
        "identity_mode": "HARNESS_OBSERVED",
        "identity_evidence_ceiling": "HARNESS_CONFIGURATION_AND_RESPONSE_METADATA_ONLY_NOT_PROVIDER_IDENTITY",
        "billing_evidence_ceiling": result["route"]["billing_evidence_label"],
        "zero_billing_claim": False,
        "provider_identity_claim": False,
        "quorum_claim": False,
        "cryptographic_signature": None,
        "content_address_label": "HASHED_NOT_SIGNED",
    }


def preflight(
    *,
    case_dir: Path | str,
    reviewer_manifest_path: Path | str,
    max_total_cost_usd: Any = 0,
    max_parallel: int = 2,
    risk_accept_no_charge_unproven: bool = False,
) -> dict[str, Any]:
    """Validate every input and return a zero-call readiness projection."""

    _, manifest_path, manifest, manifest_sha, prepared = _prepare(
        case_dir=case_dir,
        reviewer_manifest_path=reviewer_manifest_path,
        max_total_cost_usd=max_total_cost_usd,
        max_parallel=max_parallel,
        risk_accept_no_charge_unproven=risk_accept_no_charge_unproven,
    )
    lineages = sorted({item.route.underlying_lineage for item in prepared})
    threshold = manifest["min_distinct_lineages"]
    state = "READY_DRY_RUN" if len(lineages) >= threshold else "HOLD_INSUFFICIENT_CLAIMED_LINEAGES"
    return {
        "schema_id": "gen134.proof_quorum.adapter_preflight.v1",
        "state": state,
        "execute": False,
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest_sha,
        "assignment_count": len(prepared),
        "claimed_distinct_underlying_lineages": lineages,
        "claimed_distinct_underlying_lineage_count": len(lineages),
        "required_distinct_underlying_lineages": threshold,
        "provider_calls": 0,
        "authorized_budget_usd": 0,
        "observed_cost_usd": None,
        "provider_identity_claim": False,
        "zero_billing_claim": False,
        "quorum_claim": False,
        "evidence_ceiling": "PREFLIGHT_CONFIGURATION_ONLY",
    }


def execute_reviews(
    *,
    case_dir: Path | str,
    reviewer_manifest_path: Path | str,
    authorization_id: str | None,
    max_total_cost_usd: Any = 0,
    max_parallel: int = 2,
    risk_accept_no_charge_unproven: bool = False,
    transport: Transport | None = None,
) -> dict[str, Any]:
    """Execute one zero-retry call per prepared request after all gates pass."""

    case, _, manifest, manifest_sha, prepared = _prepare(
        case_dir=case_dir,
        reviewer_manifest_path=reviewer_manifest_path,
        max_total_cost_usd=max_total_cost_usd,
        max_parallel=max_parallel,
        risk_accept_no_charge_unproven=risk_accept_no_charge_unproven,
    )
    authorization_id = _assert_id(authorization_id, "authorization_id")
    environment_authorization = os.environ.get("GEN134_REVIEW_AUTHORIZATION_ID")
    if not environment_authorization or authorization_id != environment_authorization:
        raise AdapterError("authorization id does not match GEN134_REVIEW_AUTHORIZATION_ID")
    if authorization_id != manifest["authorization_id"]:
        raise AdapterError("authorization id does not match server-side manifest")
    lineages_before = {item.route.underlying_lineage for item in prepared}
    if len(lineages_before) < manifest["min_distinct_lineages"]:
        raise AdapterError("claimed lineage threshold is not met; execution held")
    chosen_transport = transport or _http_transport
    results: list[dict[str, Any]] = []
    # There is intentionally no retry loop.  Exactly one submitted future maps
    # to exactly one prepared assignment.
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_parallel) as executor:
        future_map = {
            executor.submit(_invoke_one, item, chosen_transport): item.assignment_id
            for item in prepared
        }
        for future in concurrent.futures.as_completed(future_map):
            results.append(future.result())
    results.sort(key=lambda item: item["assignment_id"].encode("utf-8"))

    adapter_root = case / "adapter"
    sidecars: list[dict[str, Any]] = []
    for result in results:
        raw_relative: str | None = None
        if result["raw_bytes"] is not None:
            raw_path = adapter_root / "raw" / f"{result['assignment_id']}.response.bin"
            _write_once(raw_path, result["raw_bytes"])
            raw_relative = raw_path.relative_to(case).as_posix()
        sidecar = _sidecar(result, raw_relative)
        sidecar_path = adapter_root / "normalized" / f"{result['assignment_id']}.json"
        _write_once(sidecar_path, canonical_json_bytes(sidecar) + b"\n")
        sidecars.append(
            {
                "assignment_id": result["assignment_id"],
                "status": result["status"],
                "path": sidecar_path.relative_to(case).as_posix(),
                "sha256": sha256_file(sidecar_path),
                "underlying_lineage": result["route"]["underlying_lineage"],
            }
        )

    valid = [item for item in results if item["status"] == "VALID"]
    valid_lineages = sorted({item["route"]["underlying_lineage"] for item in valid})
    counts = {status: sum(item["status"] == status for item in results) for status in ("VALID", "INVALID", "TIMEOUT", "ERROR")}
    threshold = manifest["min_distinct_lineages"]
    complete = (
        counts["VALID"] == len(results)
        and len(valid_lineages) >= threshold
        and counts["INVALID"] == counts["TIMEOUT"] == counts["ERROR"] == 0
    )
    stable_evidence = [_stable_evidence_record(item) for item in results]
    receipt = {
        "schema_id": RECEIPT_SCHEMA_ID,
        "state": (
            "REVIEW_SET_READY_FOR_OFFLINE_REDUCTION"
            if complete
            else "HOLD_INCOMPLETE_REVIEW_SET"
        ),
        "recorded_at_utc": utc_now(),
        "manifest_sha256": manifest_sha,
        "authorization_binding_sha256": sha256_bytes(authorization_id.encode("utf-8")),
        "assignment_count": len(results),
        "provider_call_attempts": len(results),
        "retry_count": 0,
        "status_counts": counts,
        "valid_underlying_lineages": valid_lineages,
        "valid_underlying_lineage_count": len(valid_lineages),
        "required_distinct_underlying_lineages": threshold,
        "evidence_digest_sha256": sha256_json(stable_evidence),
        "stable_evidence": stable_evidence,
        "sidecars": sidecars,
        "authorized_budget_usd": 0,
        "observed_cost_usd": None,
        "billing_evidence_ceiling": "CONFIGURATION_AND_OPTIONAL_RESPONSE_METADATA_ONLY",
        "identity_evidence_ceiling": "HARNESS_CONFIGURATION_AND_RESPONSE_METADATA_ONLY",
        "provider_identity_claim": False,
        "zero_billing_claim": False,
        "quorum_claim": False,
        "cryptographic_signature": None,
        "content_address_label": "HASHED_NOT_SIGNED",
    }
    receipt_path = adapter_root / "mesh_receipt.json"
    _write_once(receipt_path, canonical_json_bytes(receipt) + b"\n")
    result = copy.deepcopy(receipt)
    result["receipt_path"] = receipt_path.relative_to(case).as_posix()
    result["receipt_sha256"] = sha256_file(receipt_path)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", required=True)
    parser.add_argument("--reviewer-manifest", required=True)
    parser.add_argument("--execute", action="store_true", help="perform one call per prepared request")
    parser.add_argument("--authorization-id")
    parser.add_argument("--max-total-cost-usd", default="0")
    parser.add_argument("--max-parallel", type=int, default=2)
    parser.add_argument("--risk-accept-no-charge-unproven", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.execute:
            result = execute_reviews(
                case_dir=args.case_dir,
                reviewer_manifest_path=args.reviewer_manifest,
                authorization_id=args.authorization_id,
                max_total_cost_usd=args.max_total_cost_usd,
                max_parallel=args.max_parallel,
                risk_accept_no_charge_unproven=args.risk_accept_no_charge_unproven,
            )
        else:
            result = preflight(
                case_dir=args.case_dir,
                reviewer_manifest_path=args.reviewer_manifest,
                max_total_cost_usd=args.max_total_cost_usd,
                max_parallel=args.max_parallel,
                risk_accept_no_charge_unproven=args.risk_accept_no_charge_unproven,
            )
    except (AdapterError, QuorumError, OSError) as exc:
        print(
            json.dumps(
                {
                    "state": "ANDON",
                    "error": str(exc),
                    "provider_calls": 0,
                    "quorum_claim": False,
                },
                sort_keys=True,
            )
        )
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
