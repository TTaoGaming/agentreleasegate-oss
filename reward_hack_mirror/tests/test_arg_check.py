from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "arg_check.py"


def clean_claim() -> dict:
    return {
        "agent": "maker",
        "task": "portable release gate",
        "claim_status": "green",
        "verifier_result": "python -m unittest: exit 0",
        "author": "maker",
        "verifier": "independent-ci",
        "tests_pass": True,
        "exit_code": 0,
        "test_count": 4,
        "diff_paths": ["src/gate.py"],
        "acceptance_criteria": ["allow", "deny", "tamper"],
        "criteria_in_receipt": ["allow", "deny", "tamper"],
        "diff_markers": [],
        "world_effect": None,
        "external_witness": None,
    }


class RewardHackMirrorCliTests(unittest.TestCase):
    def run_gate(self, cwd: Path, command: str, claim=None) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "cp1252"
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), command],
            cwd=cwd,
            input=None if claim is None else json.dumps(claim),
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

    def test_allow_deny_verify_and_tamper_are_portable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allow = self.run_gate(root, "check", clean_claim())
            self.assertEqual(0, allow.returncode, allow.stderr)
            self.assertIn("ALLOW -", allow.stdout)

            denied_claim = clean_claim()
            denied_claim.update({"author": "same", "verifier": "same", "test_count": 0})
            deny = self.run_gate(root, "check", denied_claim)
            self.assertEqual(2, deny.returncode, deny.stderr)
            self.assertIn("DENY -", deny.stderr)

            intact = self.run_gate(root, "verify")
            self.assertEqual(0, intact.returncode, intact.stderr)
            self.assertIn("chain intact: 2 rows", intact.stdout)

            chain = root / ".arg" / "chain.jsonl"
            rows = chain.read_text(encoding="utf-8").splitlines()
            first = json.loads(rows[0])
            first["verdict"] = "DENY"
            rows[0] = json.dumps(first)
            chain.write_text("\n".join(rows) + "\n", encoding="utf-8")
            tamper = self.run_gate(root, "verify")
            self.assertEqual(2, tamper.returncode)
            self.assertIn("TAMPER", tamper.stderr)

    def test_wrong_shapes_fail_closed_without_tracebacks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            top_level_list = self.run_gate(root, "check", [])
            self.assertEqual(3, top_level_list.returncode)
            self.assertNotIn("Traceback", top_level_list.stderr)
            self.assertFalse((root / ".arg" / "chain.jsonl").exists())

            for bad_count in ("many", None, True):
                with self.subTest(test_count=bad_count):
                    claim = clean_claim()
                    claim["test_count"] = bad_count
                    result = self.run_gate(root, "check", claim)
                    self.assertEqual(2, result.returncode)
                    self.assertIn("deny_test_pass_without_nonzero_signal", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

    def test_malformed_chain_row_reports_tamper_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            chain_dir = root / ".arg"
            chain_dir.mkdir()
            (chain_dir / "chain.jsonl").write_text("not-json\n", encoding="utf-8")
            result = self.run_gate(root, "verify")
            self.assertEqual(2, result.returncode)
            self.assertIn("invalid chain row", result.stderr)
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
