"""Run all local proof checks and optionally materialize a truthful receipt."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
RECEIPT_PATH = ROOT / "TEST_RECEIPT.json"
EVIDENCE_CEILING = "PASS_LOCAL_SYNTHETIC_PACKAGE_CHECKS_HOLD_HUMAN_AND_PRAIRIELEARN_RUNTIME_REVIEW"


def _public_text(value: str) -> str:
    """Remove machine-specific paths while preserving reproducible output."""
    root_text = str(ROOT)
    return (
        value.replace(root_text, ".")
        .replace(root_text.replace("\\", "\\\\"), ".")
        .replace(root_text.replace("\\", "/"), ".")
    )


def _public_command(command: list[str]) -> str:
    public = list(command)
    if public:
        executable = Path(public[0]).name.casefold()
        if executable.startswith("python"):
            public[0] = "python"
        elif executable in {"node", "node.exe"}:
            public[0] = "node"
    return subprocess.list2cmdline(public)


def run(name: str, command: list[str], expected_exit: int) -> dict[str, object]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return {
        "name": name,
        "command": _public_command(command),
        "expected_exit": expected_exit,
        "actual_exit": result.returncode,
        "passed": result.returncode == expected_exit,
        "stdout": _public_text(result.stdout.strip()),
        "stderr": _public_text(result.stderr.strip()),
    }


def artifact_hashes() -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path == RECEIPT_PATH or "__pycache__" in path.parts:
            continue
        hashes[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-receipt", action="store_true")
    args = parser.parse_args()
    node = shutil.which("node")
    if node is None:
        print("FAIL_LOCAL: node executable not found")
        return 1

    python = sys.executable
    checks = [
        run("builder_drift", [python, "-B", "build_question.py", "--check"], 0),
        run(
            "node_preflight",
            [node, "preflight.mjs", "generated/intervalTimeUnderTension"],
            0,
        ),
        run("python_structure", [python, "-B", "validate_proof.py", "--structure-only"], 0),
        run(
            "python_tests",
            [python, "-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test_proof.py", "-v"],
            0,
        ),
        run("node_negative_tests", [node, "--test", "tests/preflight.test.mjs"], 0),
        run("human_review_gate", [python, "-B", "validate_proof.py"], 2),
    ]
    passed = all(bool(check["passed"]) for check in checks)
    receipt = {
        "schema_version": "candidate.local_test_receipt.v0.2",
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": EVIDENCE_CEILING if passed else "FAIL_LOCAL",
        "evidence_ceiling": EVIDENCE_CEILING,
        "python": sys.version.split()[0],
        "node": subprocess.run(
            [node, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        ).stdout.strip(),
        "checks": checks,
        "artifact_sha256": artifact_hashes(),
    }
    print(json.dumps(receipt, indent=2))
    if args.write_receipt:
        RECEIPT_PATH.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
