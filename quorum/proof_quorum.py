"""Offline, content-addressed proof-artifact quorum core.

This module deliberately has no provider client, credentials, network access, or
arbitrary command execution.  It prepares blinded review assignments, admits
only hash-bound structured returns, deterministically reduces their evidence,
and verifies an issue-mapped revision.  SHA-256 stamps prove byte bindings only;
they are explicitly labelled ``HASHED_NOT_SIGNED``.
"""

from __future__ import annotations

import copy
import datetime as dt
import difflib
import hashlib
import json
import os
import re
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

try:  # Optional but present in the Gen134 bootstrap environment.
    import jsonschema  # type: ignore
except ImportError:  # pragma: no cover - fallback is intentionally fail-closed.
    jsonschema = None

try:  # RFC-8785 must not be approximated by sort_keys JSON.
    import rfc8785  # type: ignore
except ImportError:  # pragma: no cover - canonical stamping then fails closed.
    rfc8785 = None


SCHEMA_ID_MANIFEST = "gen134.proof_quorum.artifact_manifest.v1"
SCHEMA_ID_ASSIGNMENT = "gen134.proof_quorum.review_assignment.v1"
SCHEMA_ID_RETURN = "gen134.proof_quorum.review_return.v1"
SCHEMA_ID_ASSIGNMENT_V2 = "gen134.proof_quorum.review_assignment.v2"
SCHEMA_ID_SEMANTIC_V2 = "gen134.proof_quorum.semantic_review_output.v2"
SCHEMA_ID_RETURN_V2 = "gen134.proof_quorum.review_return.v2"
SCHEMA_ID_ISSUE = "gen134.proof_quorum.issue_event.v1"
STAMP_LABEL = "HASHED_NOT_SIGNED"
ZERO_SHA256 = "0" * 64
OPERATIONS = (
    "bind_original",
    "plan_campaign",
    "render_request",
    "ingest_review",
    "reduce",
    "freeze_revision",
    "verify_revision",
    "status",
)

PROJECT_ROOT = Path(__file__).resolve().parent
SCHEMA_ROOT = PROJECT_ROOT / "schemas"
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
SHA_RE = re.compile(r"^[a-f0-9]{64}$")
FORBIDDEN_REASONING_KEYS = {
    "analysis",
    "chain_of_thought",
    "chain-of-thought",
    "reasoning",
    "scratchpad",
    "thoughts",
}

SEMANTIC_FIELDS_V1 = (
    "verdict",
    "findings",
    "confidence",
    "limitations",
    "abstention_reason",
)
SEMANTIC_FIELDS_V2 = (
    "verdict",
    "concise_rationale",
    "findings",
    "confidence",
    "limitations",
    "abstention_reason",
)
REVIEW_CONTRACTS: dict[str, dict[str, Any]] = {
    "v1": {
        "version": "v1",
        "assignment_schema_id": SCHEMA_ID_ASSIGNMENT,
        "assignment_schema_name": "review-assignment.schema.json",
        "semantic_schema_id": "gen134.proof_quorum.semantic_review_output.v1",
        "semantic_schema_name": "semantic-review-output.schema.json",
        "return_schema_id": SCHEMA_ID_RETURN,
        "return_schema_name": "review-return.schema.json",
        "request_schema_id": "gen134.proof_quorum.blinded_request.v1",
        "semantic_fields": SEMANTIC_FIELDS_V1,
        "recommendation_field": "recommendation",
    },
    "v2": {
        "version": "v2",
        "assignment_schema_id": SCHEMA_ID_ASSIGNMENT_V2,
        "assignment_schema_name": "review-assignment.v2.schema.json",
        "semantic_schema_id": SCHEMA_ID_SEMANTIC_V2,
        "semantic_schema_name": "semantic-review-output.v2.schema.json",
        "return_schema_id": SCHEMA_ID_RETURN_V2,
        "return_schema_name": "review-return.v2.schema.json",
        "request_schema_id": "gen134.proof_quorum.blinded_request.v2",
        "semantic_fields": SEMANTIC_FIELDS_V2,
        "recommendation_field": "recommended_action",
    },
}


class QuorumError(ValueError):
    """A fail-closed contract rejection with no intended persistent effect."""


def review_contract(version: str = "v1") -> dict[str, Any]:
    try:
        return REVIEW_CONTRACTS[version]
    except KeyError as exc:
        raise QuorumError("review_contract_version must be v1 or v2") from exc


def _contract_from_assignment(document: Mapping[str, Any]) -> dict[str, Any]:
    schema_id = document.get("schema_id")
    for contract in REVIEW_CONTRACTS.values():
        if schema_id == contract["assignment_schema_id"]:
            return contract
    raise QuorumError("unsupported review assignment schema")


def _contract_from_return(document: Mapping[str, Any]) -> dict[str, Any]:
    schema_id = document.get("schema_id")
    for contract in REVIEW_CONTRACTS.values():
        if schema_id == contract["return_schema_id"]:
            return contract
    raise QuorumError("unsupported review return schema")


def finding_recommendation(finding: Mapping[str, Any]) -> str:
    legacy = finding.get("recommendation")
    extended = finding.get("recommended_action")
    if isinstance(legacy, str) and extended is None:
        return legacy
    if isinstance(extended, str) and legacy is None:
        return extended
    raise QuorumError("finding must contain exactly one version-bound recommendation field")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Encode exact RFC-8785 JCS bytes using the audited dependency.

    Falling back to json.dumps(sort_keys=True) would create a false JCS claim
    for floating-point and Unicode edge cases, so absence is an ANDON.
    """

    if rfc8785 is None:
        raise QuorumError("rfc8785 package is required for JCS hash stamps")
    try:
        return rfc8785.dumps(value)
    except (TypeError, ValueError) as exc:
        raise QuorumError(f"value is outside the RFC-8785 JSON domain: {exc}") from exc

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json_bytes(value))


def stamp_document(document: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copied document with a non-signature content-address stamp."""

    payload = copy.deepcopy(dict(document))
    payload.pop("stamp", None)
    payload["stamp"] = {
        "method": "sha256_content_address",
        "canonicalization": "rfc8785-jcs",
        "payload_sha256": sha256_json(payload),
        "cryptographic_signature": None,
    }
    return payload


def verify_stamp(document: Mapping[str, Any]) -> None:
    stamp = document.get("stamp")
    if not isinstance(stamp, Mapping):
        raise QuorumError("missing hash stamp")
    if stamp.get("method") != "sha256_content_address":
        raise QuorumError("unsupported stamp method")
    if stamp.get("cryptographic_signature") is not None:
        raise QuorumError("this core accepts hash stamps only, not signature claims")
    payload = copy.deepcopy(dict(document))
    payload.pop("stamp", None)
    if stamp.get("payload_sha256") != sha256_json(payload):
        raise QuorumError("document hash stamp mismatch")


def _assert_id(value: str, label: str = "id") -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise QuorumError(f"invalid {label}")
    return value


def _assert_key(value: str, label: str) -> str:
    if not isinstance(value, str) or not KEY_RE.fullmatch(value):
        raise QuorumError(f"invalid {label}")
    return value


def _assert_sha(value: str, label: str) -> str:
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        raise QuorumError(f"invalid {label}")
    return value


def _assert_relative(path: str, label: str = "path") -> str:
    if not isinstance(path, str) or not path or "\\" in path or "\x00" in path:
        raise QuorumError(f"invalid relative {label}")
    candidate = Path(path)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise QuorumError(f"unsafe relative {label}")
    return candidate.as_posix()


def _safe_resolve(path: Path | str) -> Path:
    try:
        return Path(path).expanduser().resolve(strict=False)
    except OSError as exc:
        raise QuorumError(f"cannot resolve path: {path}") from exc


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _require_case(case_dir: Path | str) -> Path:
    case = _safe_resolve(case_dir)
    if not case.is_dir():
        raise QuorumError(f"case directory does not exist: {case}")
    return case


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise QuorumError(f"invalid JSON file: {path}") from exc
    if not isinstance(data, dict):
        raise QuorumError(f"JSON object required: {path}")
    return data


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Keep the temporary basename short so nested Windows worktrees do not
    # cross the legacy MAX_PATH boundary merely because the final filename is
    # repeated in the atomic-write staging name.
    descriptor, temporary_name = tempfile.mkstemp(prefix=".arg-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def _atomic_write_json(path: Path, value: Mapping[str, Any]) -> None:
    _atomic_write_bytes(path, canonical_json_bytes(value) + b"\n")


def _write_stamped_json(path: Path, document: Mapping[str, Any]) -> dict[str, Any]:
    stamped = stamp_document(document)
    _atomic_write_json(path, stamped)
    sidecar = {
        "schema_id": "gen134.proof_quorum.hash_stamp_label.v1",
        "label": STAMP_LABEL,
        "target_path": path.name,
        "target_file_sha256": sha256_file(path),
        "payload_sha256": stamped["stamp"]["payload_sha256"],
        "cryptographic_signature": None,
    }
    _atomic_write_json(path.with_name(path.name + ".stamp.json"), sidecar)
    return stamped


def _validate_schema(
    document: Mapping[str, Any],
    schema_name: str,
    *,
    schema_path: Path | None = None,
) -> None:
    schema_path = schema_path if schema_path is not None else SCHEMA_ROOT / schema_name
    if not schema_path.is_file():
        raise QuorumError(f"required schema missing: {schema_name}")
    if jsonschema is None:
        raise QuorumError("jsonschema is required for proof-quorum admission")
    schema = _read_json(schema_path)
    try:
        jsonschema.Draft202012Validator(schema).validate(dict(document))
    except jsonschema.ValidationError as exc:  # type: ignore[union-attr]
        location = "/".join(str(part) for part in exc.absolute_path)
        raise QuorumError(f"schema rejection {schema_name} at {location or '<root>'}: {exc.message}") from exc


def _iter_regular_files(root: Path) -> list[Path]:
    if root.is_symlink():
        raise QuorumError(f"symlinks are not admitted: {root}")
    if root.is_file():
        return [root]
    if not root.is_dir():
        raise QuorumError(f"source must be a regular file or directory: {root}")
    files: list[Path] = []
    for path in root.rglob("*"):
        if path.is_symlink():
            raise QuorumError(f"symlinks are not admitted: {path}")
        if path.is_file():
            files.append(path)
        elif not path.is_dir():
            raise QuorumError(f"special filesystem entry is not admitted: {path}")
    if not files:
        raise QuorumError("artifact source contains no files")
    return sorted(files, key=lambda item: item.relative_to(root).as_posix().encode("utf-8"))


def tree_manifest(root: Path | str) -> dict[str, Any]:
    root_path = _safe_resolve(root)
    files = _iter_regular_files(root_path)
    rows: list[dict[str, Any]] = []
    for file_path in files:
        relative = file_path.name if root_path.is_file() else file_path.relative_to(root_path).as_posix()
        rows.append(
            {
                "path": relative,
                "sha256": sha256_file(file_path),
                "byte_length": file_path.stat().st_size,
            }
        )
    total = sum(row["byte_length"] for row in rows)
    if total < 1:
        raise QuorumError("artifact must contain at least one byte")
    algorithm = "raw-file-sha256" if root_path.is_file() else "sorted-path-content-sha256-v1"
    content_sha = rows[0]["sha256"] if root_path.is_file() else sha256_json(rows)
    return {
        "kind": "file" if root_path.is_file() else "directory",
        "content_sha256": content_sha,
        "byte_length": total,
        "files": rows,
        "canonicalization": {
            "algorithm": algorithm,
            "path_separator": "/",
            "file_order": "utf8-bytewise-ascending",
        },
    }


def _copy_exact_source(source: Path, destination: Path) -> None:
    files = _iter_regular_files(source)
    destination.mkdir(parents=True, exist_ok=False)
    if source.is_file():
        shutil.copyfile(source, destination / source.name)
        return
    for file_path in files:
        target = destination / file_path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file_path, target)


def _artifact_root(case: Path, manifest: Mapping[str, Any]) -> Path:
    relative = _assert_relative(str(manifest["artifact"]["root_path"]), "artifact root")
    root = (case / relative).resolve(strict=False)
    if not _is_within(root, case):
        raise QuorumError("artifact root escapes case")
    return root


def _verify_original(case: Path, manifest: Mapping[str, Any]) -> dict[str, Any]:
    root = _artifact_root(case, manifest)
    current = tree_manifest(root)
    expected = manifest.get("artifact", {})
    for field in ("content_sha256", "byte_length", "files", "canonicalization"):
        if current.get(field) != expected.get(field):
            raise QuorumError(f"bound original tree mismatch: {field}")
    return current


def _manifest_and_hash(case: Path) -> tuple[dict[str, Any], str]:
    path = case / "artifact_manifest.json"
    manifest = _read_json(path)
    verify_stamp(manifest)
    _validate_schema(manifest, "artifact-manifest.schema.json")
    _verify_original(case, manifest)
    return manifest, sha256_file(path)


def _clean_entrypoints(entrypoints: Sequence[str] | None, files: Sequence[Mapping[str, Any]]) -> list[str]:
    available = {str(row["path"]) for row in files}
    selected = list(entrypoints or [str(files[0]["path"])])
    if not selected:
        raise QuorumError("at least one entrypoint is required")
    normalized = [_assert_relative(item, "entrypoint") for item in selected]
    if len(normalized) != len(set(normalized)):
        raise QuorumError("duplicate entrypoint")
    missing = sorted(set(normalized) - available)
    if missing:
        raise QuorumError(f"entrypoint is not in artifact snapshot: {missing[0]}")
    return normalized


def bind_original(
    *,
    source_path: Path | str,
    case_dir: Path | str,
    artifact_id: str,
    rubric_path: Path | str,
    entrypoints: Sequence[str] | None = None,
    run_id: str | None = None,
    authoring_mode: str = "unknown",
    source_kind: str = "detached_bundle",
    git: Mapping[str, Any] | None = None,
    rubric_id: str = "proof-review-rubric",
    rubric_version: str = "v1",
) -> dict[str, Any]:
    """Freeze an exact v0.1 snapshot and content-addressed manifest."""


    source = _safe_resolve(source_path)
    rubric = _safe_resolve(rubric_path)
    case = _safe_resolve(case_dir)
    _assert_id(artifact_id, "artifact_id")
    _assert_id(rubric_id, "rubric_id")
    _assert_id(rubric_version, "rubric_version")
    if run_id is not None:
        _assert_id(run_id, "run_id")
    if case.exists():
        raise QuorumError("case directory already exists; original binding is immutable")
    if not rubric.is_file() or rubric.is_symlink():
        raise QuorumError("rubric must be a regular non-symlink file")
    if _is_within(case, source) or _is_within(source, case):
        raise QuorumError("case and source paths must not overlap")
    source_info = tree_manifest(source)
    selected_entrypoints = _clean_entrypoints(entrypoints, source_info["files"])
    if authoring_mode not in {"human", "human_with_agents", "agent_candidate", "unknown"}:
        raise QuorumError("invalid authoring_mode")
    if source_kind not in {"git_committed", "git_worktree", "detached_bundle"}:
        raise QuorumError("invalid source_kind")

    generated_run_id = run_id or f"run-{source_info['content_sha256'][:20]}"
    temporary = case.parent / f".{case.name}.{secrets.token_hex(12)}"
    temporary.mkdir(parents=False, exist_ok=False)
    try:
        snapshot_dir = temporary / "original" / "v0.1"
        _copy_exact_source(source, snapshot_dir)
        frozen_root = snapshot_dir / source.name if source.is_file() else snapshot_dir
        copied_info = tree_manifest(frozen_root)
        for field in ("kind", "content_sha256", "byte_length", "files", "canonicalization"):
            if copied_info[field] != source_info[field]:
                raise QuorumError("snapshot copy did not preserve exact artifact bytes")

        rubric_target = temporary / "control" / f"rubric{rubric.suffix or '.txt'}"
        rubric_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(rubric, rubric_target)
        rubric_sha = sha256_file(rubric_target)
        root_path = (
            f"original/v0.1/{source.name}" if source.is_file() else "original/v0.1"
        )
        manifest_artifact = dict(copied_info)
        manifest_artifact["root_path"] = root_path

        manifest_artifact["entrypoints"] = selected_entrypoints
        manifest = {
            "schema_id": SCHEMA_ID_MANIFEST,
            "run_id": generated_run_id,
            "artifact_id": artifact_id,
            "artifact_version": "v0.1",
            "created_at_utc": utc_now(),
            "artifact": manifest_artifact,
            "rubric": {
                "rubric_id": rubric_id,
                "rubric_version": rubric_version,
                "path": rubric_target.relative_to(temporary).as_posix(),
                "sha256": rubric_sha,
            },
            "provenance": {
                "source_kind": source_kind,
                "git": dict(git) if git is not None else None,
                "authoring_mode": authoring_mode,
            },
            "evidence_ceiling": "BYTES_ONLY",
        }
        manifest = stamp_document(manifest)
        _validate_schema(manifest, "artifact-manifest.schema.json")
        _atomic_write_json(temporary / "artifact_manifest.json", manifest)
        _atomic_write_json(
            temporary / "artifact_manifest.json.stamp.json",
            {
                "schema_id": "gen134.proof_quorum.hash_stamp_label.v1",
                "label": STAMP_LABEL,
                "target_path": "artifact_manifest.json",
                "target_file_sha256": sha256_file(temporary / "artifact_manifest.json"),
                "payload_sha256": manifest["stamp"]["payload_sha256"],
                "cryptographic_signature": None,
            },
        )
        state = {
            "schema_id": "gen134.proof_quorum.case_state.v1",
            "run_id": generated_run_id,
            "artifact_id": artifact_id,
            "phase": "ORIGINAL_BOUND",
            "stamp_label": STAMP_LABEL,
            "effects": {"provider_calls": 0, "cost_usd": 0, "external_side_effects": 0},
        }
        _atomic_write_json(temporary / "case_state.json", state)
        os.replace(temporary, case)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)

    final_manifest = _read_json(case / "artifact_manifest.json")
    return {
        "state": "ORIGINAL_BOUND",
        "run_id": final_manifest["run_id"],
        "artifact_content_sha256": final_manifest["artifact"]["content_sha256"],
        "artifact_manifest_sha256": sha256_file(case / "artifact_manifest.json"),
        "stamp_label": STAMP_LABEL,
        "effects": {"provider_calls": 0, "cost_usd": 0, "external_side_effects": 0},
    }


DEFAULT_PROMPT = """Review the bound artifact independently and adversarially against the bound rubric.
Return only a JSON object conforming to gen134.proof_quorum.review_return.v1.
Report concise findings and evidence references. Do not provide chain-of-thought,
hidden reasoning, secrets, other reviewers' results, or claims about unbound bytes.
Missing evidence is UNKNOWN and should be stated as a limitation. A hash is not a
cryptographic signature, model identity proof, runtime proof, or commercial proof.
"""

DEFAULT_PROMPT_V2 = """Review the exact bound artifact independently and adversarially against the bound rubric.
Return only the six-field semantic JSON object bound by gen134.proof_quorum.semantic_review_output.v2.
For each finding include evidence, a falsifier or reproducible test, recommended action,
finding confidence, and finding limitations. Do not provide chain-of-thought, hidden
reasoning, secrets, other reviewers' results, or claims about unbound bytes. Missing
evidence is UNKNOWN and must be stated as a limitation. Hashes bind bytes; they do not
prove reviewer identity, independence, execution, deployment, adoption, or income.
"""


def _route_record(route: Mapping[str, Any]) -> dict[str, str]:
    required = (
        "slot_id",
        "provider_id",
        "provider_account_id",
        "model_family",
        "model_id",
        "harness_id",
        "carrier_id",
    )
    missing = [field for field in required if field not in route]
    if missing:
        raise QuorumError(f"route missing {missing[0]}")
    result = {field: str(route[field]) for field in required}
    _assert_id(result["slot_id"], "slot_id")
    for field in ("provider_id", "provider_account_id", "model_family", "harness_id", "carrier_id"):
        _assert_key(result[field], field)
    if not result["model_id"] or len(result["model_id"]) > 255:
        raise QuorumError("invalid model_id")
    return result


def plan_campaign(
    *,
    case_dir: Path | str,
    routes: Sequence[Mapping[str, Any]],
    min_distinct_model_families: int = 8,
    min_distinct_provider_accounts: int = 3,
    expires_hours: int = 24,
    prompt: str | None = None,
    max_cost_usd: int | float = 0,
    review_contract_version: str = "v1",
) -> dict[str, Any]:
    """Create blinded, nonce-bound assignments without calling any provider."""

    case = _require_case(case_dir)
    manifest, manifest_sha = _manifest_and_hash(case)
    contract = review_contract(review_contract_version)
    if (case / "campaign_plan.json").exists():
        raise QuorumError("campaign is immutable once planned")
    if max_cost_usd != 0:
        raise QuorumError("only an exact zero-cost campaign is permitted")
    if not isinstance(min_distinct_model_families, int) or min_distinct_model_families < 1:
        raise QuorumError("min_distinct_model_families must be positive")
    if not isinstance(min_distinct_provider_accounts, int) or min_distinct_provider_accounts < 1:
        raise QuorumError("min_distinct_provider_accounts must be positive")
    if not isinstance(expires_hours, int) or not 1 <= expires_hours <= 168:
        raise QuorumError("expires_hours must be in [1, 168]")
    parsed_routes = [_route_record(route) for route in routes]
    if not parsed_routes:
        raise QuorumError("at least one route is required")
    slot_ids = [route["slot_id"] for route in parsed_routes]
    if len(slot_ids) != len(set(slot_ids)):
        raise QuorumError("duplicate slot_id")

    prompt_text = prompt if prompt is not None else (
        DEFAULT_PROMPT_V2 if contract["version"] == "v2" else DEFAULT_PROMPT
    )
    if not isinstance(prompt_text, str) or not prompt_text.strip():
        raise QuorumError("review prompt must be non-empty")
    if any(term in prompt_text.lower() for term in ("show chain of thought", "reveal chain of thought")):
        raise QuorumError("prompt requests forbidden chain-of-thought")
    prompt_bytes = prompt_text.encode("utf-8")
    prompt_sha = sha256_bytes(prompt_bytes)
    rubric_sha = manifest["rubric"]["sha256"]
    contract_bindings: dict[str, str] = {}
    contract_schema_bytes: dict[str, bytes] = {}
    frozen_schema_hashes: dict[str, str] = {}
    if contract["version"] == "v2":
        for schema_key in (
            "assignment_schema_name",
            "semantic_schema_name",
            "return_schema_name",
        ):
            source = SCHEMA_ROOT / contract[schema_key]
            if not source.is_file() or source.is_symlink():
                raise QuorumError(f"review contract schema missing: {source.name}")
            schema_bytes = source.read_bytes()
            contract_schema_bytes[source.name] = schema_bytes
            frozen_schema_hashes[schema_key] = sha256_bytes(schema_bytes)
        contract_bindings = {
            "semantic_output_schema_sha256": frozen_schema_hashes["semantic_schema_name"],
            "review_return_schema_sha256": frozen_schema_hashes["return_schema_name"],
        }
    created = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    expires = created + dt.timedelta(hours=expires_hours)
    assignments: list[dict[str, Any]] = []
    assignment_documents: list[tuple[Path, dict[str, Any], dict[str, Any]]] = []
    for route in parsed_routes:
        nonce = secrets.token_hex(16)
        assignment_id = f"assign-{route['slot_id']}-{nonce}"
        assignment = {
            "schema_id": contract["assignment_schema_id"],
            "run_id": manifest["run_id"],
            "assignment_id": assignment_id,
            "created_at_utc": created.isoformat().replace("+00:00", "Z"),
            "expires_at_utc": expires.isoformat().replace("+00:00", "Z"),
            "bindings": {
                "artifact_manifest_sha256": manifest_sha,
                "artifact_content_sha256": manifest["artifact"]["content_sha256"],
                "rubric_sha256": rubric_sha,
                "prompt_sha256": prompt_sha,
                **contract_bindings,
            },
            "reviewer_slot": {
                "slot_id": route["slot_id"],
                "expected_model_family": route["model_family"],
                "expected_provider_account_id": route["provider_account_id"],
                "expected_harness_id": route["harness_id"],
                "blind_to_other_returns": True,
            },
            "review_protocol": {
                "mode": "independent_adversarial_review",
                "required_sections": (
                    list(contract["semantic_fields"])
                    if contract["version"] == "v2"
                    else ["verdict", "findings", "confidence", "limitations"]
                ),
                "forbidden_content": [
                    "chain_of_thought",
                    "other_review_returns",
                    "unbound_artifact_claims",
                    "secrets",
                ],
                "output_schema_id": contract["semantic_schema_id"] if contract["version"] == "v2" else SCHEMA_ID_RETURN,
                **({"review_return_schema_id": contract["return_schema_id"]} if contract["version"] == "v2" else {}),
            },
            "effect_ceiling": {
                "max_cost_usd": 0,
                "allow_external_side_effects": False,
                "allow_artifact_mutation": False,
            },
        }
        assignment = stamp_document(assignment)
        _validate_schema(assignment, contract["assignment_schema_name"])
        relative_path = Path("assignments") / f"{assignment_id}.json"
        assignment_documents.append((relative_path, assignment, route))

    # No persistent paths are created until every assignment validates.
    _atomic_write_bytes(case / "control" / "review_prompt.txt", prompt_bytes)
    for schema_name, schema_bytes in sorted(contract_schema_bytes.items()):
        _atomic_write_bytes(case / "control" / schema_name, schema_bytes)
    for relative_path, assignment, route in assignment_documents:
        _write_stamped_json(case / relative_path, assignment)
        assignments.append(
            {
                "assignment_id": assignment["assignment_id"],
                "assignment_path": relative_path.as_posix(),
                "assignment_sha256": sha256_file(case / relative_path),
                "route": route,
            }
        )
    plan = {
        "schema_id": "gen134.proof_quorum.campaign_plan.v1",
        "run_id": manifest["run_id"],
        "created_at_utc": created.isoformat().replace("+00:00", "Z"),
        "bindings": {
            "artifact_manifest_sha256": manifest_sha,
            "artifact_content_sha256": manifest["artifact"]["content_sha256"],
            "rubric_sha256": rubric_sha,
            "prompt_sha256": prompt_sha,
            **contract_bindings,
        },
        "thresholds": {
            "min_distinct_model_families": min_distinct_model_families,
            "min_distinct_provider_accounts": min_distinct_provider_accounts,
        },
        "assignments": assignments,
        "effect_ceiling": {
            "max_cost_usd": 0,
            "provider_calls_by_core": 0,
            "allow_external_side_effects": False,
        },
        "stamp_label": STAMP_LABEL,
    }
    if contract["version"] == "v2":
        plan["review_contract"] = {
            "version": contract["version"],
            "assignment_schema_id": contract["assignment_schema_id"],
            "semantic_schema_id": contract["semantic_schema_id"],
            "return_schema_id": contract["return_schema_id"],
            "assignment_schema_sha256": frozen_schema_hashes["assignment_schema_name"],
            "semantic_schema_sha256": frozen_schema_hashes["semantic_schema_name"],
            "return_schema_sha256": frozen_schema_hashes["return_schema_name"],
        }
    _write_stamped_json(case / "campaign_plan.json", plan)
    return {
        "state": "CAMPAIGN_PLANNED_NOT_DISPATCHED",
        "run_id": manifest["run_id"],
        "assignment_count": len(assignments),
        "claimed_model_family_count": len({canonical_model_lineage(route["model_family"], route["model_id"]) for route in parsed_routes}),
        "claimed_provider_account_count": len({route["provider_account_id"] for route in parsed_routes}),
        "strict_quorum_count": 0,
        "stamp_label": STAMP_LABEL,
        "effects": {"provider_calls": 0, "cost_usd": 0, "external_side_effects": 0},
    }


def _load_plan(case: Path) -> dict[str, Any]:
    path = case / "campaign_plan.json"
    plan = _read_json(path)
    verify_stamp(plan)
    manifest, manifest_sha = _manifest_and_hash(case)
    expected = plan.get("bindings", {})
    if expected.get("artifact_manifest_sha256") != manifest_sha:
        raise QuorumError("campaign manifest binding mismatch")
    if expected.get("artifact_content_sha256") != manifest["artifact"]["content_sha256"]:
        raise QuorumError("campaign artifact binding mismatch")
    if expected.get("rubric_sha256") != manifest["rubric"]["sha256"]:
        raise QuorumError("campaign rubric binding mismatch")
    prompt_path = case / "control" / "review_prompt.txt"
    if not prompt_path.is_file() or sha256_file(prompt_path) != expected.get("prompt_sha256"):
        raise QuorumError("campaign prompt binding mismatch")
    contract = review_contract(str(plan.get("review_contract", {}).get("version", "v1")))
    if contract["version"] == "v2":
        review_binding = plan.get("review_contract", {})
        for schema_key, expected_sha in (
            ("assignment_schema_name", review_binding.get("assignment_schema_sha256")),
            ("semantic_schema_name", expected.get("semantic_output_schema_sha256")),
            ("return_schema_name", expected.get("review_return_schema_sha256")),
        ):
            frozen = case / "control" / contract[schema_key]
            if not frozen.is_file() or sha256_file(frozen) != expected_sha:
                raise QuorumError(
                    f"campaign review schema binding mismatch: {schema_key}"
                )
    return plan


def _assignment_record(plan: Mapping[str, Any], assignment_id: str) -> dict[str, Any]:
    for record in plan.get("assignments", []):
        if record.get("assignment_id") == assignment_id:
            return dict(record)
    raise QuorumError("unknown assignment_id or nonce")


def _load_assignment(case: Path, plan: Mapping[str, Any], assignment_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    _assert_id(assignment_id, "assignment_id")
    record = _assignment_record(plan, assignment_id)
    relative = _assert_relative(str(record["assignment_path"]), "assignment path")
    path = (case / relative).resolve(strict=False)
    if not _is_within(path, case) or not path.is_file():
        raise QuorumError("assignment path missing or unsafe")
    if sha256_file(path) != record.get("assignment_sha256"):
        raise QuorumError("assignment file hash mismatch")
    assignment = _read_json(path)
    verify_stamp(assignment)
    contract = _contract_from_assignment(assignment)
    if contract["version"] != str(plan.get("review_contract", {}).get("version", "v1")):
        raise QuorumError("assignment review contract differs from campaign plan")
    frozen_assignment_schema = (
        case / "control" / contract["assignment_schema_name"]
        if contract["version"] == "v2"
        else None
    )
    _validate_schema(assignment, contract["assignment_schema_name"], schema_path=frozen_assignment_schema)
    if assignment.get("assignment_id") != assignment_id:
        raise QuorumError("assignment nonce binding mismatch")
    return assignment, record


def render_request(*, case_dir: Path | str, assignment_id: str) -> dict[str, Any]:
    """Render one blinded request; it contains no other review or route result."""

    case = _require_case(case_dir)
    plan = _load_plan(case)
    assignment, record = _load_assignment(case, plan, assignment_id)
    manifest = _read_json(case / "artifact_manifest.json")
    rubric_relative = _assert_relative(manifest["rubric"]["path"], "rubric path")
    contract = _contract_from_assignment(assignment)
    rubric_path = case / rubric_relative
    if sha256_file(rubric_path) != manifest["rubric"]["sha256"]:
        raise QuorumError("rubric bytes changed")
    request = {
        "schema_id": contract["request_schema_id"],
        "run_id": manifest["run_id"],
        "assignment": assignment,
        "assignment_sha256": record["assignment_sha256"],
        "artifact_manifest": manifest,
        "artifact_snapshot_path": manifest["artifact"]["root_path"],
        "rubric": {
            "path": rubric_relative,
            "sha256": manifest["rubric"]["sha256"],
            "text": rubric_path.read_text(encoding="utf-8"),
        },
        "prompt": {
            "sha256": plan["bindings"]["prompt_sha256"],
            "text": (case / "control" / "review_prompt.txt").read_text(encoding="utf-8"),
        },
        "required_raw_semantic_shape": list(contract["semantic_fields"]),
        "stamp_label": STAMP_LABEL,
    }
    request_path = case / "requests" / f"{assignment_id}.json"
    if contract["version"] == "v2":
        request["output_schema"] = {
            "schema_id": contract["semantic_schema_id"],
            "path": f"control/{contract['semantic_schema_name']}",
            "sha256": plan["bindings"]["semantic_output_schema_sha256"],
        }
        request["review_return_schema_id"] = contract["return_schema_id"]
    _write_stamped_json(request_path, request)
    return {
        "state": "REQUEST_RENDERED_NOT_SENT",
        "request_path": request_path.relative_to(case).as_posix(),
        "request_sha256": sha256_file(request_path),
        "assignment_id": assignment_id,
        "strict_quorum_count": 0,
        "stamp_label": STAMP_LABEL,
        "effects": {"provider_calls": 0, "cost_usd": 0, "external_side_effects": 0},
    }


def normalized_review_payload(document: Mapping[str, Any]) -> dict[str, Any]:
    contract = _contract_from_return(document)
    fields = contract["semantic_fields"]
    return {field: copy.deepcopy(document.get(field)) for field in fields}


def normalized_review_sha256(document: Mapping[str, Any]) -> str:
    return sha256_json(normalized_review_payload(document))


def _scan_no_reasoning(value: Any, path: str = "$") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if str(key).strip().lower() in FORBIDDEN_REASONING_KEYS:
                raise QuorumError(f"forbidden reasoning field in raw structured return at {path}.{key}")
            _scan_no_reasoning(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_no_reasoning(child, f"{path}[{index}]")


def _parse_raw_semantic(
    raw_bytes: bytes,
    *,
    review_contract_version: str = "v1",
    schema_path: Path | None = None,
) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise QuorumError("raw response must be UTF-8 structured JSON") from exc
    if not isinstance(parsed, dict):
        raise QuorumError("raw response must be a JSON object")
    _scan_no_reasoning(parsed)
    contract = review_contract(review_contract_version)
    expected_keys = set(contract["semantic_fields"])
    if set(parsed) != expected_keys:
        if review_contract_version == "v1":
            raise QuorumError("raw response must contain only the five structured review fields")
        raise QuorumError(
            f"raw response must contain only the {review_contract_version} structured review fields"
        )
    _validate_schema(
        parsed,
        contract["semantic_schema_name"],
        schema_path=schema_path,
    )
    return parsed


def _validate_return_bindings(
    case: Path,
    plan: Mapping[str, Any],
    document: Mapping[str, Any],
    raw_bytes: bytes,
) -> tuple[dict[str, Any], dict[str, Any]]:
    contract = _contract_from_return(document)
    frozen_return_schema = (
        case / "control" / contract["return_schema_name"]
        if contract["version"] == "v2"
        else None
    )
    frozen_semantic_schema = (
        case / "control" / contract["semantic_schema_name"]
        if contract["version"] == "v2"
        else None
    )
    _validate_schema(
        document,
        contract["return_schema_name"],
        schema_path=frozen_return_schema,
    )
    verify_stamp(document)

    if document.get("run_id") != plan.get("run_id"):
        raise QuorumError("review run_id mismatch")
    assignment_id = str(document.get("assignment_id", ""))
    assignment, record = _load_assignment(case, plan, assignment_id)
    assignment_contract = _contract_from_assignment(assignment)
    if assignment_contract["version"] != contract["version"]:
        raise QuorumError("review return contract differs from assignment contract")
    bindings = document.get("bindings", {})
    expected_bindings = plan["bindings"]
    binding_keys = [
        "artifact_manifest_sha256",
        "artifact_content_sha256",
        "rubric_sha256",
        "prompt_sha256",
    ]
    if contract["version"] == "v2":
        binding_keys.extend(
            ["semantic_output_schema_sha256", "review_return_schema_sha256"]
        )
    for key in binding_keys:
        if bindings.get(key) != expected_bindings.get(key):
            raise QuorumError(f"review binding mismatch: {key}")
    if bindings.get("assignment_sha256") != record["assignment_sha256"]:
        raise QuorumError("review assignment hash/nonce mismatch")
    reviewer = document.get("reviewer", {})
    slot = assignment["reviewer_slot"]
    route = record["route"]
    expected = {
        "model_family": slot["expected_model_family"],
        "provider_account_id": slot["expected_provider_account_id"],
        "harness_id": slot["expected_harness_id"],
        "provider_id": route["provider_id"],
        "carrier_id": route["carrier_id"],
    }
    for key, value in expected.items():
        if reviewer.get(key) != value:
            raise QuorumError(f"reviewer route mismatch: {key}")
    if reviewer.get("model_id") != route["model_id"]:
        raise QuorumError("reviewer route mismatch: model_id")

    response = document.get("response", {})
    if response.get("cost_usd") != 0:
        raise QuorumError("non-zero-cost return is outside the campaign authority")
    raw_sha = sha256_bytes(raw_bytes)
    if response.get("raw_response_sha256") != raw_sha:
        raise QuorumError("raw response hash mismatch")
    raw_semantic = _parse_raw_semantic(
        raw_bytes,
        review_contract_version=contract["version"],
        schema_path=frozen_semantic_schema,
    )
    normalized = normalized_review_payload(document)
    if raw_semantic != normalized:
        raise QuorumError("raw structured response and normalized return differ")
    normalized_sha = sha256_json(normalized)
    if response.get("normalized_payload_sha256") != normalized_sha:
        raise QuorumError("normalized payload hash mismatch")
    expected_raw_path = f"raw/{document['return_id']}.json"

    if response.get("raw_response_path") != expected_raw_path:
        raise QuorumError(f"raw_response_path must be {expected_raw_path}")
    return assignment, record


def ingest_review(
    *,
    case_dir: Path | str,
    review_return: Mapping[str, Any] | None = None,
    review_return_path: Path | str | None = None,
    raw_response_path: Path | str,
) -> dict[str, Any]:
    """Admit one fully bound structured return, atomically after all checks."""

    case = _require_case(case_dir)
    if (case / "campaign_close.v2.json").exists():
        raise QuorumError("campaign collection is closed; late returns are rejected")
    plan = _load_plan(case)
    if (review_return is None) == (review_return_path is None):
        raise QuorumError("provide exactly one of review_return or review_return_path")
    document = copy.deepcopy(dict(review_return)) if review_return is not None else _read_json(_safe_resolve(review_return_path))
    raw_source = _safe_resolve(raw_response_path)
    if not raw_source.is_file() or raw_source.is_symlink():
        raise QuorumError("raw response file is missing or not a regular file")
    raw_bytes = raw_source.read_bytes()
    _validate_return_bindings(case, plan, document, raw_bytes)
    return_id = _assert_id(str(document["return_id"]), "return_id")
    assignment_id = _assert_id(str(document["assignment_id"]), "assignment_id")
    return_target = case / "returns" / f"{return_id}.json"
    raw_target = case / "raw" / f"{return_id}.json"
    if return_target.exists() or raw_target.exists():
        raise QuorumError("return_id is immutable and already exists")
    existing_assignment = list((case / "returns").glob("*.json")) if (case / "returns").is_dir() else []
    for existing_path in existing_assignment:
        if _read_json(existing_path).get("assignment_id") == assignment_id:
            raise QuorumError("assignment already has an admitted return")

    # All admission checks have completed. Persist raw bytes first, then the
    # normalized receipt. A reducer never counts either file without the other.
    _atomic_write_bytes(raw_target, raw_bytes)
    _atomic_write_json(return_target, document)
    return {
        "state": "STRUCTURED_REVIEW_ADMITTED",
        "return_id": return_id,
        "assignment_id": assignment_id,
        "raw_response_sha256": sha256_file(raw_target),
        "review_return_sha256": sha256_file(return_target),
        "identity_mode": document["reviewer"]["carrier_identity"]["mode"],
        "strict_weight": 1 if _is_strict_return(document) else 0,
        "stamp_label": STAMP_LABEL,
        "effects": {"provider_calls_by_core": 0, "cost_usd": 0, "external_side_effects": 0},
    }


STRICT_PROVIDER_EVIDENCE_POLICY = "HOLD_NO_PROVIDER_ENVELOPE_BRIDGE_V1"


def _is_strict_return(document: Mapping[str, Any]) -> bool:
    """Fail closed until raw provider envelope + receipt ingestion exists.

    Caller-selected identity labels and arbitrary 64-hex values are not provider
    evidence. The current core preserves normalized review JSON only, so no
    return can receive cross-provider independence weight.
    """

    return False


def canonical_model_lineage(model_family: str, model_id: str = "") -> str:
    """Collapse known aliases and derivative checkpoints for all counts."""

    text = f"{model_family} {model_id}".casefold()
    rules = (
        (("qwen",), "qwen"),
        (("llama", "nemotron"), "llama"),
        (("mixtral", "mistral", "ministral"), "mistral"),
        (("gemma",), "gemma"),
        (("phi-", "phi3", "phi4", "phi "), "phi"),
        (("granite",), "granite"),
        (("falcon",), "falcon"),
        (("deepseek",), "deepseek"),
        (("claude", "anthropic"), "claude"),
        (("gemini",), "gemini"),
        (("gpt-", "openai", "o1-", "o3-", "o4-"), "openai-gpt"),
    )
    for markers, lineage in rules:
        if any(marker in text for marker in markers):
            return lineage
    normalized = re.sub(r"[^a-z0-9._:-]+", "-", str(model_family).casefold()).strip("-")
    return _assert_key(normalized, "canonical model lineage")


def _document_lineage(document: Mapping[str, Any]) -> str:
    reviewer = document["reviewer"]
    return canonical_model_lineage(str(reviewer["model_family"]), str(reviewer["model_id"]))

def _is_harness_observed_return(document: Mapping[str, Any]) -> bool:
    reviewer = document.get("reviewer", {})
    identity = reviewer.get("carrier_identity", {})
    return bool(
        document.get("eligible_for_quorum") is True
        and identity.get("mode") == "HARNESS_OBSERVED"
        and identity.get("evidence_source") == "harness_runtime_metadata"
        and isinstance(identity.get("evidence_sha256"), str)
        and SHA_RE.fullmatch(identity["evidence_sha256"])
    )


def _is_admitted_return(document: Mapping[str, Any]) -> bool:
    return _is_strict_return(document) or _is_harness_observed_return(document)

def _valid_ingested_returns(case: Path, plan: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    valid: list[dict[str, Any]] = []
    invalid: list[dict[str, str]] = []
    returns_dir = case / "returns"
    if not returns_dir.is_dir():
        return valid, invalid
    seen_assignments: set[str] = set()
    for return_path in sorted(returns_dir.glob("*.json"), key=lambda item: item.name.encode("utf-8")):
        try:
            document = _read_json(return_path)
            return_id = _assert_id(str(document.get("return_id", "")), "return_id")
            raw_path = case / "raw" / f"{return_id}.json"
            if not raw_path.is_file():
                raise QuorumError("raw response file missing")
            if document.get("assignment_id") in seen_assignments:
                raise QuorumError("duplicate assignment return")
            raw_bytes = raw_path.read_bytes()
            _validate_return_bindings(case, plan, document, raw_bytes)
            if sha256_file(return_path) != sha256_bytes(canonical_json_bytes(document) + b"\n"):
                raise QuorumError("review return file is not canonical or changed")
            seen_assignments.add(str(document["assignment_id"]))
            valid.append(document)
        except QuorumError as exc:
            invalid.append({"path": return_path.relative_to(case).as_posix(), "reason": str(exc)})
    return valid, invalid


def _normalized_text(value: str) -> str:
    return " ".join(str(value).strip().lower().split())


def _finding_signature(finding: Mapping[str, Any]) -> str:
    body = {
        "category": finding.get("category"),
        "severity": finding.get("severity"),
        "title": _normalized_text(str(finding.get("title", ""))),
        "claim": _normalized_text(str(finding.get("claim", ""))),
        "recommendation": _normalized_text(str(finding.get("recommendation", ""))),
    }
    return sha256_json(body)


def _issue_events(
    *,
    manifest: Mapping[str, Any],
    manifest_sha: str,
    valid_returns: Sequence[Mapping[str, Any]],
    recorded_at: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    grouped: dict[str, list[tuple[Mapping[str, Any], Mapping[str, Any]]]] = {}
    for document in valid_returns:
        for finding in document.get("findings", []):
            signature = _finding_signature(finding)
            grouped.setdefault(signature, []).append((document, finding))
    events: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    previous: str | None = None
    for sequence, signature in enumerate(sorted(grouped)):
        sources = grouped[signature]
        first_finding = sources[0][1]
        source_ids = sorted({str(document["return_id"]) for document, _ in sources})
        strict_sources = [document for document, _ in sources if _is_strict_return(document)]
        families = sorted({_document_lineage(document) for document in strict_sources})
        accounts = sorted({str(document["reviewer"]["provider_account_id"]) for document in strict_sources})
        evidence_refs: list[dict[str, Any]] = []
        for document, finding in sources:
            for evidence_index, _evidence in enumerate(finding.get("evidence", [])):
                evidence_refs.append(
                    {
                        "return_id": document["return_id"],
                        "finding_id": finding["finding_id"],
                        "evidence_index": evidence_index,
                    }
                )
        issue_id = f"issue-{signature[:20]}"
        issue_body = {
            "category": first_finding["category"],
            "severity": first_finding["severity"],
            "title": first_finding["title"],
            "normalized_claim": _normalized_text(first_finding["claim"]),
            "evidence_refs": evidence_refs,
            "recommended_action": first_finding["recommendation"],
        }
        event = {
            "schema_id": SCHEMA_ID_ISSUE,
            "run_id": manifest["run_id"],
            "event_id": f"event-{sequence:04d}-{signature[:16]}",
            "sequence": sequence,
            "event_type": "DISCOVERED",
            "recorded_at_utc": recorded_at,
            "prev_event_sha256": previous,
            "event_sha256": ZERO_SHA256,
            "bindings": {
                "artifact_manifest_sha256": manifest_sha,
                "artifact_content_sha256": manifest["artifact"]["content_sha256"],
                "rubric_sha256": manifest["rubric"]["sha256"],
                "quorum_receipt_sha256": None,
            },
            "issue_id": issue_id,
            "issue_signature_sha256": signature,
            "source_return_ids": source_ids,
            "support": {
                "distinct_model_families": len(families),
                "distinct_provider_accounts": len(accounts),
                "model_family_keys": families,
                "provider_account_ids": accounts,
            },
            "issue": issue_body,
            "disposition": None,
            "actor": {
                "actor_id": "proof-quorum-reducer",
                "actor_kind": "deterministic_reducer",
                "identity_mode": "process_attested",
            },
        }
        event_hash_body = copy.deepcopy(event)
        event_hash_body.pop("event_sha256")
        event["event_sha256"] = sha256_json(event_hash_body)
        _validate_schema(event, "issue-event.schema.json")
        previous = event["event_sha256"]
        events.append(event)
        issues.append(
            {
                "issue_id": issue_id,
                "signature_sha256": signature,
                "severity": first_finding["severity"],
                "category": first_finding["category"],
                "source_return_ids": source_ids,
                "strict_model_families": families,
                "strict_provider_accounts": accounts,
            }
        )
    return events, issues


def _family_vote(records: Sequence[Mapping[str, Any]]) -> str:
    verdicts = {str(record["verdict"]) for record in records}
    if verdicts == {"PASS"}:
        return "PASS"
    if verdicts <= {"REVISE", "BLOCK"}:
        return "BLOCK" if "BLOCK" in verdicts else "REVISE"
    return "DISSENT"


def _admitted_return_record(case: Path, document: Mapping[str, Any]) -> dict[str, Any]:
    mode = document["reviewer"]["carrier_identity"]["mode"]
    strict = _is_strict_return(document)
    return {
        "return_id": document["return_id"],
        "return_sha256": sha256_file(case / "returns" / f"{document['return_id']}.json"),
        "assignment_id": document["assignment_id"],
        "assignment_sha256": document["bindings"]["assignment_sha256"],
        "model_family": _document_lineage(document),
        "provider_account_id": document["reviewer"]["provider_account_id"],
        "harness_id": document["reviewer"]["harness_id"],
        "carrier_identity_mode": mode,
        "provider_response_id": document["response"]["provider_response_id"],
        "verdict": document["verdict"],
        "contributes_declared_family_coverage": True,
        "contributes_provider_account_independence": strict,
        "strict_independent_eligible": strict,
        "admission_codes": [
            "SCHEMA_VALID",
            "EXACT_BINDING",
            "RAW_RESPONSE_PRESENT",
            "IDENTITY_ADMISSIBLE",
            "ZERO_COST",
        ],
    }


def _rejection_code(reason: str) -> str:
    lowered = reason.lower()
    if "raw response file missing" in lowered:
        return "RAW_RESPONSE_MISSING"
    if "raw response hash" in lowered:
        return "RAW_RESPONSE_HASH_MISMATCH"
    if "artifact" in lowered and "binding" in lowered:
        return "ARTIFACT_BINDING_MISMATCH"
    if "assignment" in lowered and ("binding" in lowered or "nonce" in lowered):
        return "ASSIGNMENT_BINDING_MISMATCH"
    if "rubric" in lowered and "binding" in lowered:
        return "RUBRIC_BINDING_MISMATCH"
    if "prompt" in lowered and "binding" in lowered:
        return "PROMPT_BINDING_MISMATCH"
    if "duplicate" in lowered:
        return "DUPLICATE_RETURN"
    if "cost" in lowered:
        return "NONZERO_COST"
    if "route mismatch" in lowered:
        return "UNEXPECTED_REVIEWER_SLOT"
    return "SCHEMA_INVALID"


def reduce(*, case_dir: Path | str) -> dict[str, Any]:
    """Reduce exact returns into the strict quorum-receipt schema."""

    case = _require_case(case_dir)
    plan = _load_plan(case)
    manifest, manifest_sha = _manifest_and_hash(case)
    valid, invalid = _valid_ingested_returns(case, plan)
    admitted_documents = [document for document in valid if _is_admitted_return(document)]
    strict_documents = [document for document in admitted_documents if _is_strict_return(document)]
    harness_documents = [
        document for document in admitted_documents if _is_harness_observed_return(document)
    ]
    qualitative_documents = [
        document for document in valid if not _is_admitted_return(document)
    ]
    admitted_records = [
        _admitted_return_record(case, document) for document in admitted_documents
    ]
    strict_records = [
        record for record in admitted_records if record["strict_independent_eligible"]
    ]

    rejected_records: list[dict[str, Any]] = []
    for rejected in invalid:
        path = case / rejected["path"]
        return_id: str | None = None
        try:
            parsed = _read_json(path)
            candidate_id = parsed.get("return_id")
            if isinstance(candidate_id, str) and ID_RE.fullmatch(candidate_id):
                return_id = candidate_id
        except QuorumError:
            pass
        rejected_records.append(
            {
                "return_id": return_id,
                "observed_payload_sha256": sha256_file(path) if path.is_file() else ZERO_SHA256,
                "rejection_codes": [_rejection_code(rejected["reason"])],
                "detail": rejected["reason"],
            }
        )
    identity_code = {
        "OPERATOR_IMPORTED": "OPERATOR_IMPORTED_IDENTITY",
        "SELF_REPORTED": "SELF_REPORTED_IDENTITY",
        "UNKNOWN": "UNKNOWN_IDENTITY",
    }
    for document in qualitative_documents:
        mode = document["reviewer"]["carrier_identity"]["mode"]
        rejected_records.append(
            {
                "return_id": document["return_id"],
                "observed_payload_sha256": sha256_file(
                    case / "returns" / f"{document['return_id']}.json"
                ),
                "rejection_codes": [identity_code.get(mode, "UNKNOWN_IDENTITY")],
                "detail": (
                    f"{mode} identity is retained qualitatively but has zero automatic "
                    "family-admission and strict-independence weight"
                ),
            }
        )

    strict_by_family: dict[str, list[dict[str, Any]]] = {}
    for document in strict_documents:
        strict_by_family.setdefault(_document_lineage(document), []).append(document)
    family_votes = {
        family: _family_vote(records)
        for family, records in sorted(strict_by_family.items())
    }
    strict_families = sorted(strict_by_family)
    strict_accounts = sorted(
        {document["reviewer"]["provider_account_id"] for document in strict_documents}
    )
    declared_families = sorted(
        {_document_lineage(document) for document in admitted_documents}
    )
    strict_ids = sorted(document["return_id"] for document in strict_documents)
    harness_ids = sorted(document["return_id"] for document in harness_documents)
    assigned_ids = {record["assignment_id"] for record in plan["assignments"]}
    returned_ids = {document["assignment_id"] for document in valid}
    missing = sorted(assigned_ids - returned_ids)
    thresholds = plan["thresholds"]
    minimum_declared = max(8, thresholds["min_distinct_model_families"])
    minimum_strict = max(1, thresholds["min_distinct_model_families"])
    minimum_accounts = max(1, thresholds["min_distinct_provider_accounts"])
    diversity_pass = (
        len(declared_families) >= minimum_declared
        and len(strict_families) >= minimum_strict
        and len(strict_accounts) >= minimum_accounts
    )

    recorded_at = utc_now()
    events, issues = _issue_events(
        manifest=manifest,
        manifest_sha=manifest_sha,
        valid_returns=admitted_documents,
        recorded_at=recorded_at,
    )
    issues_bytes = b"".join(canonical_json_bytes(event) + b"\n" for event in events)
    issues_sha = sha256_bytes(issues_bytes)
    severity_counts = {
        severity: sum(issue["severity"] == severity for issue in issues)
        for severity in ("critical", "high", "medium", "low", "info")
    }
    verdict_counts = {
        verdict: sum(document["verdict"] == verdict for document in admitted_documents)
        for verdict in ("PASS", "REVISE", "BLOCK", "ABSTAIN")
    }
    any_dissent = len(
        {document["verdict"] for document in admitted_documents if document["verdict"] != "ABSTAIN"}
    ) > 1 or any(verdict == "DISSENT" for verdict in family_votes.values())

    diversity_gate = {
        "status": "PASS" if diversity_pass else "HOLD",
        "minimum_declared_model_families": minimum_declared,
        "observed_declared_model_families": len(declared_families),
        "declared_model_family_keys": declared_families,
        "minimum_strict_model_families": minimum_strict,
        "observed_strict_model_families": len(strict_families),
        "strict_model_family_keys": strict_families,
        "minimum_strict_provider_accounts": minimum_accounts,
        "observed_strict_provider_accounts": len(strict_accounts),
        "strict_provider_account_ids": strict_accounts,
        "strict_independent_return_ids": strict_ids,
        "harness_observed_return_ids": harness_ids,
        "reason": (
            "Declared-family and provider-receipt-bound independence thresholds met."
            if diversity_pass
            else "Insufficient declared families or provider-receipt-bound independent families/accounts."
        ),
    }
    if severity_counts["critical"] or severity_counts["high"] or verdict_counts["BLOCK"]:
        quality_status, quality_reason = "FAIL", "Blocking verdict or critical/high issue remains."
    elif any_dissent or verdict_counts["REVISE"]:
        quality_status, quality_reason = "HOLD", "Dissent or revision-required findings are preserved."
    elif not diversity_pass:
        quality_status, quality_reason = "HOLD", "Quality cannot close before diversity coverage."
    else:
        quality_status, quality_reason = "PASS", "No blocker observed at the bound review coverage."
    quality_gate = {
        "status": quality_status,
        "eligible_returns": len(admitted_documents),
        "verdict_counts": verdict_counts,
        "issue_counts": severity_counts,
        "blocking_thresholds": {"max_open_critical": 0, "max_open_high": 0},
        "reason": quality_reason,
    }
    issue_ids = sorted(issue["issue_id"] for issue in issues)
    remediation_gate = {
        "status": "PASS" if not issue_ids else "HOLD",
        "required_issue_ids": issue_ids,
        "addressed_issue_ids": [],
        "rejected_issue_ids": [],
        "deferred_issue_ids": [],
        "revision_manifest_sha256": None,
        "reason": "No issues require remediation." if not issue_ids else "Revision and replay have not been bound.",
    }
    gates = {
        "diversity": diversity_gate,
        "quality": quality_gate,
        "remediation": remediation_gate,
        "runtime": {
            "status": "UNKNOWN",
            "required": True,
            "receipt_ids": [],
            "receipt_hashes": [],
            "environments": [],
            "reason": "This offline core did not execute the artifact.",
        },
        "human": {
            "status": "HOLD",
            "required": True,
            "decision": "NOT_RECORDED",
            "operator_receipt_sha256": None,
            "reason": "No human release decision is bound.",
        },
    }
    reducer_config = {
        "thresholds": thresholds,
        "identity_policy": "provider receipt strict; harness observed declared only",
    }
    receipt = {
        "schema_id": "gen134.proof_quorum.quorum_receipt.v1",
        "run_id": manifest["run_id"],
        "receipt_id": f"quorum-{manifest['artifact']['content_sha256'][:20]}",
        "created_at_utc": recorded_at,
        "bindings": {
            "artifact_manifest_sha256": manifest_sha,
            "artifact_content_sha256": manifest["artifact"]["content_sha256"],
            "rubric_sha256": manifest["rubric"]["sha256"],
            "review_plan_sha256": sha256_file(case / "campaign_plan.json"),
        },
        "reducer": {
            "reducer_id": "gen134-proof-quorum-reducer",
            "version": "1.0.0",
            "code_sha256": sha256_file(Path(__file__)),
            "config_sha256": sha256_json(reducer_config),
            "deterministic": True,
        },
        "input_summary": {
            "assignments_issued": len(plan["assignments"]),
            "returns_observed": len(valid) + len(invalid),
            "schema_valid_returns": len(valid),
            "exact_binding_returns": len(valid),
            "admitted_returns": len(admitted_documents),
            "strict_independent_returns": len(strict_documents),
            "harness_observed_returns": len(harness_documents),
            "rejected_returns": len(rejected_records),
            "missing_returns": len(missing),
            "duplicate_returns": sum(
                "DUPLICATE_RETURN" in record["rejection_codes"] for record in rejected_records
            ),
        },
        "admitted_returns": admitted_records,
        "strict_independent_subset": strict_records,
        "rejected_returns": rejected_records,
        "issue_ledger": {
            "path": "issues.jsonl",
            "sha256": issues_sha,
            "event_count": len(events),
            "head_event_sha256": events[-1]["event_sha256"] if events else None,
            "open_issue_ids": issue_ids,
        },
        "gates": gates,
        "overall_status": "HOLD",
        "evidence_ceiling": (
            "DIVERSE_REVIEW_OBSERVED" if diversity_pass else "CONTENT_ADDRESSED_RETURNS_ONLY"
        ),
    }
    receipt = stamp_document(receipt)
    _validate_schema(receipt, "quorum-receipt.schema.json")
    _atomic_write_bytes(case / "issues.jsonl", issues_bytes)
    _write_stamped_json(case / "quorum_receipt.json", receipt)
    return {
        "state": "QUORUM_DIVERSITY_MET_HOLD" if diversity_pass else "QUORUM_REDUCED_HOLD",
        "strict_distinct_model_families": len(strict_families),
        "strict_distinct_provider_accounts": len(strict_accounts),
        "declared_distinct_model_families": len(declared_families),
        "valid_structured_returns": len(valid),
        "missing_assignments": len(missing),
        "dissent_present": any_dissent,
        "issue_count": len(issues),
        "gates": gates,
        "quorum_receipt_sha256": sha256_file(case / "quorum_receipt.json"),
        "stamp_label": STAMP_LABEL,
    }

def _read_issue_events(case: Path) -> list[dict[str, Any]]:
    path = case / "issues.jsonl"
    if not path.is_file():
        raise QuorumError("issues ledger missing; run reduce first")
    events: list[dict[str, Any]] = []
    previous: str | None = None

    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise QuorumError(f"issues ledger malformed at line {index + 1}") from exc
        if not isinstance(event, dict):
            raise QuorumError("issue event must be an object")
        _validate_schema(event, "issue-event.schema.json")
        if event["sequence"] != index or event["prev_event_sha256"] != previous:
            raise QuorumError("issue event chain mismatch")
        body = copy.deepcopy(event)
        event_sha = body.pop("event_sha256")
        if event_sha != sha256_json(body):
            raise QuorumError("issue event hash mismatch")
        previous = event_sha
        events.append(event)
    return events


def _read_v2_issue_events(case: Path) -> list[dict[str, Any]]:
    path = case / "issues.v2.jsonl"
    if not path.is_file():
        raise QuorumError("v2 issues ledger missing; run reduce_v2 first")
    expected = {
        "schema_id", "sequence", "issue_id", "issue_signature_sha256",
        "severity", "category", "title", "claim", "recommendation",
        "source_return_ids", "source_identity_modes", "source_lineages",
        "prev_event_sha256", "event_sha256",
    }
    events: list[dict[str, Any]] = []
    previous: str | None = None
    raw_lines = path.read_bytes().splitlines(keepends=True)
    for index, raw_line in enumerate(raw_lines):
        if not raw_line.endswith(b"\n"):
            raise QuorumError("v2 issue ledger line is not canonically terminated")
        try:
            event = json.loads(raw_line.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise QuorumError(f"v2 issues ledger malformed at line {index + 1}") from exc
        if not isinstance(event, dict) or set(event) != expected:
            raise QuorumError("v2 issue event shape mismatch")
        if event["schema_id"] != "gen134.proof_quorum.issue_event.v2":
            raise QuorumError("v2 issue event schema mismatch")
        if event["sequence"] != index or event["prev_event_sha256"] != previous:
            raise QuorumError("v2 issue event chain mismatch")
        if raw_line != canonical_json_bytes(event) + b"\n":
            raise QuorumError("v2 issue event bytes are not canonical")
        body = copy.deepcopy(event)
        event_sha = body.pop("event_sha256")
        if event_sha != sha256_json(body):
            raise QuorumError("v2 issue event hash mismatch")
        previous = event_sha
        events.append(event)
    return events


def _revision_evidence(case: Path, manifest_sha: str) -> dict[str, Any]:
    v2_markers = (
        case / "transport_manifest.v2.json",
        case / "campaign_close.v2.json",
        case / "quorum_receipt.v2.json",
        case / "issues.v2.jsonl",
    )
    is_v2 = any(path.exists() for path in v2_markers)
    if is_v2:
        quorum_path = case / "quorum_receipt.v2.json"
        issue_path = case / "issues.v2.jsonl"
        if not quorum_path.is_file() or not issue_path.is_file():
            raise QuorumError("v2 revision evidence is incomplete; reduce_v2 first")
        quorum = _read_json(quorum_path)
        verify_stamp(quorum)
        if quorum.get("schema_id") != "gen134.proof_quorum.quorum_receipt.v2":
            raise QuorumError("v2 quorum receipt schema mismatch")
        if quorum.get("bindings", {}).get("artifact_manifest_sha256") != manifest_sha:
            raise QuorumError("v2 quorum receipt manifest binding mismatch")
        if quorum.get("issue_ledger", {}).get("sha256") != sha256_file(issue_path):
            raise QuorumError("v2 quorum issue ledger binding mismatch")
        events = _read_v2_issue_events(case)
        generation = "v2"
    else:
        quorum_path = case / "quorum_receipt.json"
        issue_path = case / "issues.jsonl"
        quorum = _read_json(quorum_path)
        verify_stamp(quorum)
        _validate_schema(quorum, "quorum-receipt.schema.json")
        if quorum["bindings"]["artifact_manifest_sha256"] != manifest_sha:
            raise QuorumError("quorum receipt manifest binding mismatch")
        if quorum["issue_ledger"]["sha256"] != sha256_file(issue_path):
            raise QuorumError("quorum issue ledger binding mismatch")
        events = _read_issue_events(case)
        generation = "v1"
    return {
        "generation": generation,
        "quorum_path": quorum_path,
        "issue_path": issue_path,
        "quorum": quorum,
        "events": events,
    }


def _normalize_revision_author(
    revision_author: Mapping[str, Any] | None, *, require_explicit: bool
) -> dict[str, str]:
    if revision_author is None:
        if require_explicit:
            raise QuorumError("v2 freeze_revision requires explicit revision_author")
        return {
            "actor_id": "proof-quorum-reviser",
            "actor_kind": "agent_assistant",
            "identity_mode": "harness_observed",
        }
    if not isinstance(revision_author, Mapping) or set(revision_author) != {
        "actor_id", "actor_kind", "identity_mode"
    }:
        raise QuorumError("revision_author shape mismatch")
    actor_id = _assert_key(str(revision_author["actor_id"]), "revision author actor_id")
    actor_kind = str(revision_author["actor_kind"])
    identity_mode = str(revision_author["identity_mode"])
    if actor_kind not in {"human_operator", "agent_assistant", "mixed"}:
        raise QuorumError("revision author actor_kind invalid")
    if identity_mode not in {"operator_attested", "harness_observed", "self_reported", "unknown"}:
        raise QuorumError("revision author identity_mode invalid")
    return {"actor_id": actor_id, "actor_kind": actor_kind, "identity_mode": identity_mode}

def _snapshot_rows(root: Path) -> dict[str, Path]:
    return {
        (path.name if root.is_file() else path.relative_to(root).as_posix()): path
        for path in _iter_regular_files(root)
    }


def unified_tree_diff(old_root: Path | str, new_root: Path | str) -> bytes:
    old = _safe_resolve(old_root)
    new = _safe_resolve(new_root)
    old_rows = _snapshot_rows(old)
    new_rows = _snapshot_rows(new)
    output: list[str] = []
    for relative in sorted(set(old_rows) | set(new_rows), key=lambda item: item.encode("utf-8")):
        old_bytes = old_rows[relative].read_bytes() if relative in old_rows else b""
        new_bytes = new_rows[relative].read_bytes() if relative in new_rows else b""
        if relative in old_rows and relative in new_rows and old_bytes == new_bytes:
            continue
        try:
            old_text = old_bytes.decode("utf-8")
            new_text = new_bytes.decode("utf-8")

            old_lines = old_text.splitlines(keepends=True)
            new_lines = new_text.splitlines(keepends=True)
            output.extend(
                difflib.unified_diff(
                    old_lines,
                    new_lines,
                    fromfile=f"a/{relative}" if relative in old_rows else "/dev/null",
                    tofile=f"b/{relative}" if relative in new_rows else "/dev/null",
                    lineterm="\n",
                )
            )
        except UnicodeDecodeError:
            old_sha = sha256_bytes(old_bytes) if relative in old_rows else "ABSENT"
            new_sha = sha256_bytes(new_bytes) if relative in new_rows else "ABSENT"
            output.append(f"Binary files a/{relative} and b/{relative} differ ({old_sha} -> {new_sha})\n")
    return "".join(output).encode("utf-8")


def _validate_dispositions(
    issue_ids: set[str], dispositions: Mapping[str, Mapping[str, Any]]
) -> dict[str, dict[str, Any]]:
    keys = set(dispositions)
    missing = sorted(issue_ids - keys)
    extra = sorted(keys - issue_ids)
    if missing or extra:
        raise QuorumError(f"revision disposition mismatch; missing={missing}, extra={extra}")
    allowed = {
        "addressed": "ADDRESSED",
        "rejected": "REJECTED_WITH_RATIONALE",
        "deferred": "DEFERRED",
        "not_applicable": "NOT_APPLICABLE",
        "disputed": "DISPUTED",
        "risk_accepted": "RISK_ACCEPTED",
    }
    normalized: dict[str, dict[str, Any]] = {}
    for issue_id in sorted(issue_ids):
        value = dispositions[issue_id]
        if not isinstance(value, Mapping):
            raise QuorumError(f"disposition for {issue_id} must be an object")
        status = value.get("status")
        reason = value.get("reason")
        if status not in allowed:
            raise QuorumError(f"invalid disposition status for {issue_id}")
        if not isinstance(reason, str) or not reason.strip():
            raise QuorumError(f"disposition reason required for {issue_id}")
        changed_paths = sorted(
            {_assert_relative(path, "changed path") for path in value.get("changed_paths", [])}
        )
        test_ids = sorted({_assert_id(test_id, "verification test id") for test_id in value.get("verification_test_ids", [])})
        normalized[issue_id] = {
            "disposition": allowed[status],
            "rationale": reason.strip(),
            "changed_paths": changed_paths,
            "verification_test_ids": test_ids,
        }
    return normalized

def freeze_revision(
    *,
    case_dir: Path | str,
    revised_source_path: Path | str,
    dispositions: Mapping[str, Mapping[str, Any]],
    revision_id: str = "revision-v1.0",
    revision_author: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Freeze v1.0, exact diff, and a total issue-disposition mapping."""

    case = _require_case(case_dir)
    _assert_id(revision_id, "revision_id")
    manifest, manifest_sha = _manifest_and_hash(case)
    _load_plan(case)
    evidence = _revision_evidence(case, manifest_sha)
    quorum_path = evidence["quorum_path"]
    issue_path = evidence["issue_path"]
    events = evidence["events"]
    author = _normalize_revision_author(
        revision_author, require_explicit=evidence["generation"] == "v2"
    )
    issue_ids = {event["issue_id"] for event in events}
    normalized_dispositions = _validate_dispositions(issue_ids, dispositions)
    signatures = {event["issue_id"]: event["issue_signature_sha256"] for event in events}
    source = _safe_resolve(revised_source_path)
    if not source.exists() or source.is_symlink():
        raise QuorumError("revised source missing or unsafe")
    if _is_within(source, case) or _is_within(case, source):
        raise QuorumError("revised source and case paths must not overlap")
    tree_manifest(source)
    revision_root = case / "revised" / "v1.0"
    revision_manifest_path = case / "revision" / "revision_manifest.json"
    revised_tree_manifest_path = case / "revision" / "revised_artifact_manifest.json"
    diff_path = case / "revision" / "v0.1_to_v1.0.diff"
    if revision_root.exists() or revision_manifest_path.exists() or diff_path.exists():
        raise QuorumError("revision is immutable and already frozen")

    staging_parent = case / ".staging"
    staging_parent.mkdir(parents=True, exist_ok=True)
    staging = staging_parent / f"revision-{secrets.token_hex(12)}"
    staging.mkdir(parents=False, exist_ok=False)
    try:
        snapshot = staging / "v1.0"
        _copy_exact_source(source, snapshot)
        revision_tree = tree_manifest(snapshot)
        original_root = _artifact_root(case, manifest)
        diff_bytes = unified_tree_diff(original_root, snapshot)
        changed_paths = sorted(
            {
                relative
                for relative in set(_snapshot_rows(original_root)) | set(_snapshot_rows(snapshot))
                if (
                    relative not in _snapshot_rows(original_root)
                    or relative not in _snapshot_rows(snapshot)
                    or sha256_file(_snapshot_rows(original_root)[relative])
                    != sha256_file(_snapshot_rows(snapshot)[relative])
                )
            },
            key=lambda item: item.encode("utf-8"),
        )
        if not changed_paths:
            raise QuorumError("revision contains no byte changes")
        diff_sha = sha256_bytes(diff_bytes)
        revised_tree_document = {
            "schema_id": "gen134.proof_quorum.revised_tree_manifest.v1",
            "artifact_id": manifest["artifact_id"],
            "artifact_version": "v1.0",
            **revision_tree,
        }
        revised_tree_bytes = canonical_json_bytes(revised_tree_document) + b"\n"
        revised_tree_sha = sha256_bytes(revised_tree_bytes)
        disposition_rows = [
            {
                "issue_id": issue_id,
                "issue_signature_sha256": signatures[issue_id],
                **normalized_dispositions[issue_id],
            }
            for issue_id in sorted(issue_ids)
        ]
        status_counts = {
            status: sum(row["disposition"] == status for row in disposition_rows)
            for status in (
                "ADDRESSED", "REJECTED_WITH_RATIONALE", "DEFERRED",
                "NOT_APPLICABLE", "DISPUTED", "RISK_ACCEPTED",
            )
        }
        unresolved = sorted(
            row["issue_id"]
            for row in disposition_rows
            if row["disposition"] in {"DEFERRED", "DISPUTED", "RISK_ACCEPTED"}
        )
        revision_manifest = {
            "schema_id": "gen134.proof_quorum.revision_manifest.v1",
            "run_id": manifest["run_id"],
            "revision_id": revision_id,
            "created_at_utc": utc_now(),
            "bindings": {
                "original_artifact_manifest_sha256": manifest_sha,
                "original_artifact_content_sha256": manifest["artifact"]["content_sha256"],
                "quorum_receipt_sha256": sha256_file(quorum_path),
                "issue_ledger_sha256": sha256_file(issue_path),
                "review_evidence_generation": evidence["generation"],
                "quorum_receipt_path": quorum_path.relative_to(case).as_posix(),
                "issue_ledger_path": issue_path.relative_to(case).as_posix(),
            },
            "revised_artifact": {
                "artifact_id": manifest["artifact_id"],
                "artifact_version": "v1.0",
                "artifact_manifest_sha256": revised_tree_sha,
                "artifact_content_sha256": revision_tree["content_sha256"],
            },
            "delta": {
                "format": "unified_diff",
                "path": "revision/v0.1_to_v1.0.diff",
                "sha256": diff_sha,
                "changed_paths": changed_paths,
                "summary": f"{len(changed_paths)} path(s) changed from v0.1 to v1.0.",
            },
            "issue_dispositions": disposition_rows,
            "completeness": {
                "required_issue_count": len(issue_ids),
                "addressed_count": status_counts["ADDRESSED"],
                "rejected_with_rationale_count": status_counts["REJECTED_WITH_RATIONALE"],
                "deferred_count": status_counts["DEFERRED"],
                "not_applicable_count": status_counts["NOT_APPLICABLE"],
                "disputed_count": status_counts["DISPUTED"],
                "risk_accepted_count": status_counts["RISK_ACCEPTED"],
                "unresolved_count": len(unresolved),
                "required_issue_ids": sorted(issue_ids),
                "unresolved_issue_ids": unresolved,
            },
            "author": author,

            "claims_not_upgraded": [
                "Hash replay is not artifact runtime execution.",
                "Issue disposition is not human release approval.",
                "HASHED_NOT_SIGNED is not a cryptographic signature.",
            ],
            "evidence_ceiling": "AWAITING_REPLAY",
        }
        revision_manifest = stamp_document(revision_manifest)
        _validate_schema(revision_manifest, "revision-manifest.schema.json")
        revision_root.parent.mkdir(parents=True, exist_ok=True)
        os.replace(snapshot, revision_root)
        _atomic_write_bytes(diff_path, diff_bytes)
        _atomic_write_bytes(revised_tree_manifest_path, revised_tree_bytes)
        _write_stamped_json(revision_manifest_path, revision_manifest)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
        if staging_parent.is_dir() and not any(staging_parent.iterdir()):
            staging_parent.rmdir()
    return {
        "state": "REVISION_FROZEN_NOT_RUNTIME_VERIFIED",
        "revision_id": revision_id,
        "revision_content_sha256": revision_manifest["revised_artifact"]["artifact_content_sha256"],
        "diff_sha256": revision_manifest["delta"]["sha256"],
        "issue_disposition_count": len(normalized_dispositions),
        "stamp_label": STAMP_LABEL,
    }

def verify_revision(*, case_dir: Path | str) -> dict[str, Any]:
    """Replay only v0/v1 tree hashes, exact patch bytes, and issue mapping."""

    case = _require_case(case_dir)
    manifest, manifest_sha = _manifest_and_hash(case)
    revision_path = case / "revision" / "revision_manifest.json"
    revision = _read_json(revision_path)
    verify_stamp(revision)
    _validate_schema(revision, "revision-manifest.schema.json")
    errors: list[str] = []
    bindings = revision["bindings"]
    if bindings["original_artifact_manifest_sha256"] != manifest_sha:
        errors.append("base manifest hash mismatch")
    if bindings["original_artifact_content_sha256"] != manifest["artifact"]["content_sha256"]:
        errors.append("base content hash mismatch")
    evidence = _revision_evidence(case, manifest_sha)
    quorum_path = evidence["quorum_path"]
    issue_path = evidence["issue_path"]
    if bindings.get("review_evidence_generation", evidence["generation"]) != evidence["generation"]:
        errors.append("review evidence generation mismatch")
    if bindings.get("quorum_receipt_path", quorum_path.relative_to(case).as_posix()) != quorum_path.relative_to(case).as_posix():
        errors.append("quorum receipt path mismatch")
    if bindings.get("issue_ledger_path", issue_path.relative_to(case).as_posix()) != issue_path.relative_to(case).as_posix():
        errors.append("issue ledger path mismatch")
    if bindings["quorum_receipt_sha256"] != sha256_file(quorum_path):
        errors.append("quorum receipt hash mismatch")
    if bindings["issue_ledger_sha256"] != sha256_file(issue_path):
        errors.append("issue ledger hash mismatch")
    revised_tree_path = case / "revision" / "revised_artifact_manifest.json"
    if not revised_tree_path.is_file():
        errors.append("revised artifact manifest missing")
        revised_tree = {}
    else:
        revised_tree = _read_json(revised_tree_path)
        if sha256_file(revised_tree_path) != revision["revised_artifact"]["artifact_manifest_sha256"]:
            errors.append("revised artifact manifest hash mismatch")
    v1_root = case / "revised" / "v1.0"
    if not v1_root.is_dir():
        errors.append("revision root missing")
    else:
        current_v1 = tree_manifest(v1_root)
        if current_v1["content_sha256"] != revision["revised_artifact"]["artifact_content_sha256"]:
            errors.append("revision content hash mismatch")
        if revised_tree and current_v1 != {
            key: revised_tree[key]
            for key in ("kind", "content_sha256", "byte_length", "files", "canonicalization")
        }:
            errors.append("revision tree manifest does not replay")
    diff_path = case / revision["delta"]["path"]
    if not diff_path.is_file():
        errors.append("revision diff missing")
    elif v1_root.is_dir():
        recomputed_diff = unified_tree_diff(_artifact_root(case, manifest), v1_root)
        if diff_path.read_bytes() != recomputed_diff:
            errors.append("revision diff bytes do not replay")
        if sha256_bytes(recomputed_diff) != revision["delta"]["sha256"]:
            errors.append("revision diff hash mismatch")
    events = evidence["events"]
    issue_ids = {event["issue_id"] for event in events}
    disposition_ids = {row["issue_id"] for row in revision["issue_dispositions"]}
    if issue_ids != disposition_ids:
        errors.append("issue disposition set is incomplete or contains extras")
    if errors:
        return {
            "state": "ANDON_REVISION_REPLAY_FAILED",
            "errors": errors,
            "evidence_ceiling": "NONE",
            "stamp_label": STAMP_LABEL,
        }

    now = utc_now()
    check_body = {
        "checks": {
            "original_tree": "PASS",
            "revision_tree": "PASS",
            "exact_diff": "PASS",
            "issue_disposition_completeness": "PASS",
        },
        "runtime_execution": False,
        "arbitrary_commands_executed": False,
    }
    check_path = case / "revision" / "offline_replay_test_receipt.json"
    _atomic_write_json(check_path, check_body)
    issue_verification = [
        {
            "issue_id": row["issue_id"],
            "status": "UNKNOWN",
            "test_ids": ["offline-binding-replay"],
            "evidence_sha256": revision["delta"]["sha256"],
            "reason": "Disposition is byte-bound, but no issue-specific runtime test was executed.",
        }
        for row in revision["issue_dispositions"]
    ]
    replay = {
        "schema_id": "gen134.proof_quorum.replay_receipt.v1",
        "run_id": manifest["run_id"],
        "replay_id": f"replay-{revision['revision_id']}",
        "created_at_utc": now,
        "bindings": {
            "original_artifact_manifest_sha256": manifest_sha,
            "original_artifact_content_sha256": manifest["artifact"]["content_sha256"],
            "quorum_receipt_sha256": sha256_file(quorum_path),
            "issue_ledger_sha256": sha256_file(issue_path),
            "revision_manifest_sha256": sha256_file(revision_path),
            "revised_artifact_manifest_sha256": revision["revised_artifact"]["artifact_manifest_sha256"],
            "revised_artifact_content_sha256": revision["revised_artifact"]["artifact_content_sha256"],
        },
        "executor": {
            "executor_id": "gen134-proof-quorum-offline-replay",
            "version": "1.0.0",
            "code_sha256": sha256_file(Path(__file__)),
            "config_sha256": sha256_json({"execution_class": "OFFLINE_SCHEMA", "commands": []}),
            "deterministic": True,
        },
        "execution_class": "OFFLINE_SCHEMA",
        "tests": [
            {
                "test_id": "offline-binding-replay",
                "test_kind": "schema",
                "command_sha256": sha256_json({"operation": "tree-diff-issue-binding", "commands": []}),
                "environment": "offline-python-content-hash",
                "started_at_utc": now,
                "finished_at_utc": now,
                "exit_code": 0,
                "result": "PASS",
                "stdout_sha256": sha256_json(check_body),
                "stderr_sha256": sha256_bytes(b""),
                "receipt_path": "revision/offline_replay_test_receipt.json",
                "receipt_sha256": sha256_file(check_path),
            }
        ],
        "issue_verification": issue_verification,
        "gates": {
            "binding": {
                "status": "PASS",
                "reason": "Original, revision, diff, and issue mapping hashes replayed.",
                "receipt_ids": ["offline-binding-replay"],
            },
            "regression": {
                "status": "UNKNOWN",
                "reason": "No artifact code or regression suite was executed.",
                "receipt_ids": [],
            },
            "remediation": {
                "status": "HOLD",
                "reason": "Disposition mapping exists but issue-specific behavior is unverified.",
                "receipt_ids": [],
            },
            "runtime": {
                "status": "UNKNOWN",
                "reason": "The verifier intentionally executes no artifact commands.",
                "receipt_ids": [],
            },
        },
        "overall_status": "HOLD",
        "evidence_ceiling": "OFFLINE_SCHEMA_ONLY",
        "honest_flaw": "This receipt proves local bytes, diff, and total issue mapping only; it does not prove artifact runtime behavior, reviewer identity beyond bound metadata, or human approval.",
    }
    replay = stamp_document(replay)
    _validate_schema(replay, "replay-receipt.schema.json")
    _write_stamped_json(case / "revision" / "verification_receipt.json", replay)
    return {
        "state": "HOLD_OFFLINE_BINDING_REPLAY_RUNTIME_AND_HUMAN_UNKNOWN",
        "verification_receipt_sha256": sha256_file(case / "revision" / "verification_receipt.json"),
        "evidence_ceiling": replay["evidence_ceiling"],
        "stamp_label": STAMP_LABEL,
    }

def status(*, case_dir: Path | str) -> dict[str, Any]:
    """Return a read-only, recomputed case status."""

    case = _require_case(case_dir)
    result: dict[str, Any] = {
        "state": "UNKNOWN",
        "case_dir": str(case),
        "stamp_label": STAMP_LABEL,
        "effects": {"provider_calls_by_core": 0, "cost_usd": 0, "external_side_effects": 0},
    }
    try:
        manifest, manifest_sha = _manifest_and_hash(case)
        result.update(
            {
                "state": "ORIGINAL_BOUND",
                "run_id": manifest["run_id"],
                "artifact_manifest_sha256": manifest_sha,
                "artifact_content_sha256": manifest["artifact"]["content_sha256"],
                "original_tree_integrity": "PASS",
            }
        )
    except QuorumError as exc:
        result.update({"state": "ANDON", "original_tree_integrity": "FAIL", "error": str(exc)})
        return result
    if (case / "campaign_plan.json").is_file():
        try:
            plan = _load_plan(case)
            valid, invalid = _valid_ingested_returns(case, plan)
            result.update(
                {
                    "state": "CAMPAIGN_OPEN",
                    "assignment_count": len(plan["assignments"]),
                    "valid_structured_returns": len(valid),
                    "invalid_or_corrupt_returns": len(invalid),
                    "strict_provider_attested_returns": sum(_is_strict_return(item) for item in valid),
                    "strict_distinct_model_families": len(
                        {_document_lineage(item) for item in valid if _is_strict_return(item)}
                    ),
                }
            )
        except QuorumError as exc:
            result.update({"state": "ANDON", "error": str(exc)})
            return result
    if (case / "quorum_receipt.json").is_file():
        receipt = _read_json(case / "quorum_receipt.json")
        try:
            verify_stamp(receipt)
            result.update({"state": "QUORUM_REDUCED_HOLD", "gates": receipt.get("gates")})
        except QuorumError as exc:
            result.update({"state": "ANDON", "error": str(exc)})
            return result
    if (case / "revision" / "revision_manifest.json").is_file():
        result["state"] = "REVISION_FROZEN_NOT_REPLAYED"
        if (case / "revision" / "verification_receipt.json").is_file():
            result["state"] = "REVISION_LOCAL_REPLAY_RECEIPT_PRESENT"
    return result


def execute_operation(operation: str, case_dir: Path | str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Dispatch one of the eight bounded operations for the MCP adapter."""

    if operation not in OPERATIONS:
        raise QuorumError(f"unsupported operation; expected one of {', '.join(OPERATIONS)}")
    args = dict(arguments or {})
    if operation == "bind_original":
        return bind_original(case_dir=case_dir, **args)
    if operation == "plan_campaign":
        return plan_campaign(case_dir=case_dir, **args)
    if operation == "render_request":
        return render_request(case_dir=case_dir, **args)
    if operation == "ingest_review":
        return ingest_review(case_dir=case_dir, **args)
    if operation == "reduce":
        if args:
            raise QuorumError("reduce accepts no operation arguments")
        return reduce(case_dir=case_dir)
    if operation == "freeze_revision":
        return freeze_revision(case_dir=case_dir, **args)
    if operation == "verify_revision":
        if args:
            raise QuorumError("verify_revision accepts no operation arguments")
        return verify_revision(case_dir=case_dir)
    if args:
        raise QuorumError("status accepts no operation arguments")
    return status(case_dir=case_dir)


__all__ = [
    "OPERATIONS",
    "QuorumError",
    "STAMP_LABEL",
    "bind_original",
    "canonical_json_bytes",
    "execute_operation",
    "freeze_revision",
    "ingest_review",
    "normalized_review_payload",
    "normalized_review_sha256",
    "plan_campaign",
    "reduce",
    "render_request",
    "sha256_bytes",
    "sha256_file",
    "sha256_json",
    "stamp_document",
    "status",
    "tree_manifest",
    "unified_tree_diff",
    "verify_revision",
]
