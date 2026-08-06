#!/usr/bin/env python3
"""Replay the complete casebook and write or verify an exact deterministic receipt."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "fixtures" / "manifest.json"
RECEIPT_PATH = ROOT / "TEST_RECEIPT.json"
EVIDENCE_CEILING = "PASS_LOCAL_SYNTHETIC_TASK_EVALUATION_ONLY"


def canonical_bytes(value: Any, *, pretty: bool = False) -> bytes:
    if pretty:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    else:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return text.encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def artifact_hashes() -> dict[str, str]:
    paths: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if path == RECEIPT_PATH or "__pycache__" in path.parts:
            continue
        if path.suffix in {".pyc", ".png"}:
            continue
        paths.append(path)
    return {
        path.relative_to(ROOT).as_posix(): sha256_bytes(path.read_bytes())
        for path in sorted(paths)
    }


def replay() -> dict[str, Any]:
    manifest = load_json(MANIFEST_PATH)
    cases: list[dict[str, Any]] = []
    all_passed = True
    for entry in manifest["cases"]:
        fixture = ROOT / entry["path"]
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "evaluator.py"), str(fixture)],
            cwd=ROOT,
            text=True,
            capture_output=True,
            encoding="utf-8",
            check=False,
        )
        stdout = result.stdout.strip()
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = {"verdict": "INVALID_STDOUT", "rule_ids": []}
        expected_exit = entry["expected_exit"]
        expected_verdict = entry["expected_verdict"]
        required_rules = set(entry["required_rule_ids"])
        observed_rules = set(parsed.get("rule_ids", []))
        passed = (
            result.returncode == expected_exit
            and parsed.get("verdict") == expected_verdict
            and required_rules <= observed_rules
            and result.stderr == ""
        )
        all_passed = all_passed and passed
        cases.append(
            {
                "case_id": entry["case_id"],
                "fixture_sha256": sha256_bytes(fixture.read_bytes()),
                "expected_exit": expected_exit,
                "actual_exit": result.returncode,
                "expected_verdict": expected_verdict,
                "actual_verdict": parsed.get("verdict"),
                "required_rule_ids": sorted(required_rules),
                "observed_rule_ids": sorted(observed_rules),
                "stdout_sha256": sha256_bytes(stdout.encode("utf-8")),
                "passed": passed,
            }
        )
    artifacts = artifact_hashes()
    artifact_root = sha256_bytes(
        canonical_bytes([{"path": key, "sha256": artifacts[key]} for key in sorted(artifacts)])
    )
    return {
        "schema_id": "agentreleasegate.task_evaluation_casebook.test_receipt.v1",
        "status": "PASS" if all_passed else "FAIL",
        "observed_at_utc": "2026-08-06T00:00:00Z",
        "receipt_mode": "DETERMINISTIC_LOCAL_FIXTURE_REPLAY",
        "cases": cases,
        "artifact_sha256": artifacts,
        "artifact_root_sha256": artifact_root,
        "evidence_ceiling": EVIDENCE_CEILING,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write-receipt", action="store_true")
    mode.add_argument("--verify-receipt", action="store_true")
    args = parser.parse_args(argv)
    actual = replay()
    if args.write_receipt:
        RECEIPT_PATH.write_bytes(canonical_bytes(actual, pretty=True))
    if args.verify_receipt:
        if not RECEIPT_PATH.exists():
            print("FAIL: committed receipt is missing", file=sys.stderr)
            return 2
        expected = load_json(RECEIPT_PATH)
        if expected != actual:
            print("FAIL: committed receipt does not match exact current bytes", file=sys.stderr)
            return 2
    print(json.dumps(actual, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0 if actual["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
