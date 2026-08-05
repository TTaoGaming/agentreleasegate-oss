"""Probe local behavior and enforce an exact-byte human/runtime review gate."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import uuid
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
QUESTION_DIR = ROOT / "generated" / "intervalTimeUnderTension"
REVIEW_PATH = ROOT / "human_review.json"
BOUND_PATHS = [
    ROOT / "source_spec.json",
    QUESTION_DIR / "info.json",
    QUESTION_DIR / "question.html",
    QUESTION_DIR / "server.py",
]
REQUIRED_REVIEW_CHECKS = (
    "source_and_rights",
    "formula_and_units",
    "pedagogical_clarity",
    "accessibility",
    "prairielearn_runtime",
)


def bundle_sha256() -> str:
    digest = hashlib.sha256()
    for path in BOUND_PATHS:
        relative = path.relative_to(ROOT).as_posix().encode("utf-8")
        content = path.read_bytes()
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def load_generated_server():
    path = QUESTION_DIR / "server.py"
    spec = importlib.util.spec_from_file_location("candidate_question_server", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load generated server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def structure_errors() -> list[str]:
    errors: list[str] = []
    for path in BOUND_PATHS:
        if not path.is_file():
            errors.append(f"missing:{path.relative_to(ROOT).as_posix()}")
    if errors:
        return errors

    source = json.loads((ROOT / "source_spec.json").read_text(encoding="utf-8"))
    info = json.loads((QUESTION_DIR / "info.json").read_text(encoding="utf-8"))
    html = (QUESTION_DIR / "question.html").read_text(encoding="utf-8")

    try:
        uuid.UUID(info.get("uuid", ""))
    except (ValueError, AttributeError):
        errors.append("info.uuid_invalid")
    for key in ("uuid", "title", "topic", "type"):
        if not info.get(key):
            errors.append(f"info.{key}_missing")
    if info.get("type") != "v3":
        errors.append("info.type_not_v3")
    if source.get("provenance", {}).get("kind") != "synthetic":
        errors.append("source.not_synthetic")
    if "not training, medical, or clinical advice" not in html:
        errors.append("html.safety_boundary_missing")

    module = load_generated_server()
    observed: dict[int, dict[str, Any]] = {}
    answer_name = source["question"]["answer_name"]
    for seed in (0, 1, 133, 133):
        data: dict[str, Any] = {"variant_seed": seed, "params": {}, "correct_answers": {}}
        module.generate(data)
        try:
            json.dumps(data)
        except TypeError:
            errors.append(f"server.non_json_serializable_seed_{seed}")
        if seed in observed and observed[seed] != data:
            errors.append(f"server.nondeterministic_seed_{seed}")
        observed[seed] = data
        params = data["params"]
        expected = (
            params["rounds"]
            * params["reps"]
            * (params["eccentric_s"] + params["pause_s"] + params["concentric_s"])
        )
        if data["correct_answers"].get(answer_name) != expected:
            errors.append(f"server.formula_mismatch_seed_{seed}")
    return errors


def evaluate_review(review: dict[str, Any], digest: str) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if review.get("status") != "APPROVED":
        errors.append("review.status_not_approved")
    reviewer = review.get("reviewer_name")
    if not isinstance(reviewer, str) or not reviewer.strip() or "agent" in reviewer.lower():
        errors.append("review.human_reviewer_missing")
    if review.get("reviewed_bundle_sha256") != digest:
        errors.append("review.bundle_hash_mismatch")
    if not review.get("reviewed_utc"):
        errors.append("review.timestamp_missing")
    checks = review.get("checks", {})
    for name in REQUIRED_REVIEW_CHECKS:
        if checks.get(name) is not True:
            errors.append(f"review.check_not_passed:{name}")
    return not errors, errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--structure-only", action="store_true")
    args = parser.parse_args()
    errors = structure_errors()
    digest = bundle_sha256() if not errors else None
    if errors:
        print(json.dumps({"status": "FAIL_LOCAL_STRUCTURE", "errors": errors}, indent=2))
        return 1
    if args.structure_only:
        print(json.dumps({"status": "PASS_LOCAL_STRUCTURE", "bundle_sha256": digest}, indent=2))
        return 0

    review = json.loads(REVIEW_PATH.read_text(encoding="utf-8"))
    approved, review_errors = evaluate_review(review, digest)
    if not approved:
        print(
            json.dumps(
                {"status": "HOLD_HUMAN_REVIEW", "bundle_sha256": digest, "errors": review_errors},
                indent=2,
            )
        )
        return 2
    print(json.dumps({"status": "PASS_HUMAN_REVIEW", "bundle_sha256": digest}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
