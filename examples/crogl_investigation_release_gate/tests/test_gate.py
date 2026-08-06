from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gate import CLAIM_CEILING, evaluate, load_strict_json  # noqa: E402


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads((ROOT / "fixtures" / "manifest.json").read_text(encoding="utf-8"))

    def test_fixture_matrix(self) -> None:
        for case in self.manifest["cases"]:
            with self.subTest(case=case["name"]):
                result = evaluate(load_strict_json(ROOT / "fixtures" / case["file"]))
                self.assertEqual(case["decision"], result["decision"])
                self.assertIn(case["reason_code"], result["reason_codes"])
                self.assertEqual(CLAIM_CEILING, result["claim_ceiling"])
                self.assertFalse(result["effect_executed"])

    def test_deterministic(self) -> None:
        payload = load_strict_json(ROOT / "fixtures" / "pass_supported_no_effect.input.json")
        self.assertEqual(evaluate(payload), evaluate(payload))

    def test_cli_emits_json_and_pass_exit_zero(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(ROOT / "gate.py"), str(ROOT / "fixtures" / "pass_supported_no_effect.input.json")],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, completed.returncode, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual("PASS", result["decision"])

    def test_cli_rejects_duplicate_json_keys(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(ROOT / "gate.py"), str(ROOT / "fixtures" / "invalid_duplicate_keys.json")],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(2, completed.returncode)
        result = json.loads(completed.stdout)
        self.assertEqual("DENY", result["decision"])
        self.assertIn("INVALID_JSON", result["reason_codes"])

    def test_invalid_request_id_still_emits_a_string(self) -> None:
        payload = load_strict_json(ROOT / "fixtures" / "pass_supported_no_effect.input.json")
        payload["request_id"] = 7
        result = evaluate(payload)
        self.assertEqual("DENY", result["decision"])
        self.assertEqual("UNAVAILABLE", result["request_id"])

    def test_extra_property_is_denied(self) -> None:
        payload = load_strict_json(ROOT / "fixtures" / "pass_supported_no_effect.input.json")
        payload["unexpected"] = True
        result = evaluate(payload)
        self.assertEqual("DENY", result["decision"])
        self.assertIn("INVALID_INPUT", result["reason_codes"])

    def test_future_dated_evidence_is_denied(self) -> None:
        payload = load_strict_json(ROOT / "fixtures" / "pass_supported_no_effect.input.json")
        payload["investigation"]["evidence"][0]["observed_at"] = "2026-08-06T00:00:00Z"
        result = evaluate(payload)
        self.assertEqual("DENY", result["decision"])
        self.assertIn("FUTURE_DATED_EVIDENCE", result["reason_codes"])

    def test_audit_step_requires_evidence_reference(self) -> None:
        payload = load_strict_json(ROOT / "fixtures" / "deny_audit_empty_evidence_ids.input.json")
        result = evaluate(payload)
        self.assertEqual("DENY", result["decision"])
        self.assertIn("INVALID_INPUT", result["reason_codes"])
        self.assertIn("non-empty string array", result["detail"])

    def test_future_dated_audit_step_is_denied(self) -> None:
        payload = load_strict_json(ROOT / "fixtures" / "deny_future_dated_audit_step.input.json")
        result = evaluate(payload)
        self.assertEqual("DENY", result["decision"])
        self.assertIn("INVALID_INPUT", result["reason_codes"])
        self.assertIn("must not be after evaluated_at", result["detail"])



if __name__ == "__main__":
    unittest.main()
