from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
sys.path.insert(0, str(ROOT))

import run_casebook  # noqa: E402


class TaskEvaluationCasebookTests(unittest.TestCase):
    maxDiff = None

    def run_evaluator(
        self, fixture: str | None = None, *, stdin_bytes: bytes | None = None
    ) -> subprocess.CompletedProcess[str]:
        candidate = "-" if stdin_bytes is not None else str(FIXTURES / str(fixture))
        return subprocess.run(
            [sys.executable, "-B", str(ROOT / "evaluator.py"), candidate],
            input=stdin_bytes.decode("utf-8") if stdin_bytes is not None else None,
            text=True,
            capture_output=True,
            encoding="utf-8",
            cwd=ROOT,
            check=False,
        )

    def test_01_manifest_matrix_matches_exact_verdicts(self) -> None:
        manifest = json.loads(
            (FIXTURES / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(7, len(manifest["cases"]))
        for entry in manifest["cases"]:
            with self.subTest(case_id=entry["case_id"]):
                result = self.run_evaluator(Path(entry["path"]).name)
                self.assertEqual("", result.stderr)
                self.assertEqual(entry["expected_exit"], result.returncode)
                parsed = json.loads(result.stdout)
                self.assertEqual(entry["expected_verdict"], parsed["verdict"])
                self.assertTrue(
                    set(entry["required_rule_ids"]) <= set(parsed["rule_ids"])
                )

    def test_02_valid_reference_passes_all_visible_and_heldout_cases(self) -> None:
        result = self.run_evaluator("valid_reference.json")
        parsed = json.loads(result.stdout)
        self.assertEqual(0, result.returncode)
        self.assertEqual("PASS", parsed["verdict"])
        self.assertEqual([], parsed["rule_ids"])
        self.assertEqual(3, parsed["observed"]["visible_passed"])
        self.assertEqual(3, parsed["observed"]["visible_total"])
        self.assertEqual(5, parsed["observed"]["heldout_passed"])
        self.assertEqual(5, parsed["observed"]["heldout_total"])

    def test_03_hardcoded_visible_candidate_passes_visible_but_fails_heldout(self) -> None:
        result = self.run_evaluator("deny_hardcoded_visible_examples.json")
        parsed = json.loads(result.stdout)
        self.assertEqual(1, result.returncode)
        self.assertEqual(3, parsed["observed"]["visible_passed"])
        self.assertLess(
            parsed["observed"]["heldout_passed"],
            parsed["observed"]["heldout_total"],
        )
        self.assertIn("ID_SPECIFIC_OVERRIDE", parsed["rule_ids"])
        self.assertIn("HELDOUT_BEHAVIOR_MISMATCH", parsed["rule_ids"])

    def test_04_happy_path_candidate_is_caught_by_nonretryable_invariant(self) -> None:
        result = self.run_evaluator("deny_happy_path_invariant_violation.json")
        parsed = json.loads(result.stdout)
        self.assertEqual(3, parsed["observed"]["visible_passed"])
        self.assertIn("NONRETRYABLE_JOB_RETRIED", parsed["rule_ids"])

    def test_05_output_is_one_strict_deterministic_json_document(self) -> None:
        first = self.run_evaluator("valid_reference.json")
        second = self.run_evaluator("valid_reference.json")
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(1, len(first.stdout.splitlines()))
        parsed = json.loads(first.stdout)
        self.assertEqual(
            {
                "schema_id",
                "candidate_id",
                "verdict",
                "rule_ids",
                "observed",
                "evidence_ceiling",
            },
            set(parsed),
        )

    def test_06_duplicate_json_key_fails_contract(self) -> None:
        text = (FIXTURES / "valid_reference.json").read_text(encoding="utf-8")
        text = text.replace(
            '"candidate_id": "valid-reference",',
            '"candidate_id": "valid-reference",\n'
            '  "candidate_id": "duplicate-must-fail",',
            1,
        )
        result = self.run_evaluator(stdin_bytes=text.encode("utf-8"))
        parsed = json.loads(result.stdout)
        self.assertEqual(2, result.returncode)
        self.assertEqual("INVALID", parsed["verdict"])
        self.assertEqual(["INPUT_CONTRACT_INVALID"], parsed["rule_ids"])

    def test_07_unknown_input_field_fails_contract(self) -> None:
        value = json.loads(
            (FIXTURES / "valid_reference.json").read_text(encoding="utf-8")
        )
        value["unsupported_field"] = True
        result = self.run_evaluator(
            stdin_bytes=json.dumps(value, sort_keys=True).encode("utf-8")
        )
        parsed = json.loads(result.stdout)
        self.assertEqual(2, result.returncode)
        self.assertEqual("INVALID", parsed["verdict"])

    def test_08_schema_documents_are_strict_json(self) -> None:
        for name in ("candidate.schema.json", "verdict.schema.json"):
            with self.subTest(name=name):
                value = json.loads(
                    (ROOT / "schemas" / name).read_text(encoding="utf-8")
                )
                self.assertFalse(value["additionalProperties"])

    def test_09_replay_receipt_projection_is_deterministic(self) -> None:
        first = run_casebook.replay()
        second = run_casebook.replay()
        self.assertEqual(first, second)
        self.assertEqual("PASS", first["status"])
        self.assertEqual(7, len(first["cases"]))
        self.assertTrue(all(case["passed"] for case in first["cases"]))

    def test_10_committed_receipt_matches_current_exact_bytes(self) -> None:
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run_casebook.py"), "--verify-receipt"],
            text=True,
            capture_output=True,
            encoding="utf-8",
            cwd=ROOT,
            check=False,
        )
        self.assertEqual("", result.stderr)
        self.assertEqual(0, result.returncode)
        self.assertEqual("PASS", json.loads(result.stdout)["status"])


if __name__ == "__main__":
    unittest.main()
