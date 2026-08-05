from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path


CLAIM_DIR = Path(__file__).resolve().parents[1]
ROOT = CLAIM_DIR.parent
sys.path.insert(0, str(CLAIM_DIR))
import gate  # noqa: E402


def example(name: str) -> dict:
    return json.loads((CLAIM_DIR / "examples" / name).read_text(encoding="utf-8"))


def corpus_case(**updates) -> dict:
    value = {
        "kind": "reward_hack_corpus_case",
        "case_id": "case-001",
        "failure_class": "fake_green",
        "held_out": True,
        "mutation_caught": True,
        "external_receipt": True,
    }
    value.update(updates)
    return value


class ClaimGatePolicyTests(unittest.TestCase):
    def cases(self):
        missing_status = copy.deepcopy(example("allow_clean.json"))
        missing_status.pop("capability_status")
        malformed_heldout = copy.deepcopy(example("allow_clean.json"))
        malformed_heldout["held_out_test"] = ["not", "an", "object"]
        malformed_id = copy.deepcopy(example("allow_clean.json"))
        malformed_id["capability_id"] = ["not-a-string"]
        return [
            example("allow_clean.json"),
            example("deny_doc_only.json"),
            example("deny_missing_external_message_id.json"),
            {},
            {"kind": "unknown"},
            missing_status,
            malformed_heldout,
            malformed_id,
            corpus_case(),
            corpus_case(mutation_caught=False),
            corpus_case(failure_class="unknown"),
            corpus_case(case_id=""),
        ]

    def test_python_engine_known_examples_and_fail_closed_edges(self) -> None:
        self.assertTrue(gate.evaluate_python(example("allow_clean.json"))["allow"])
        self.assertFalse(gate.evaluate_python(example("deny_doc_only.json"))["allow"])
        self.assertFalse(
            gate.evaluate_python(example("deny_missing_external_message_id.json"))["allow"]
        )

        for claim in ({}, {"kind": "unknown"}):
            with self.subTest(claim=claim):
                decision = gate.evaluate_python(claim)
                self.assertFalse(decision["allow"])
                self.assertIn("claim kind is missing or unsupported", decision["deny"][0])

        self.assertTrue(gate.evaluate_python(corpus_case())["allow"])
        self.assertFalse(gate.evaluate_python(corpus_case(mutation_caught=False))["allow"])
        self.assertFalse(gate.evaluate_python(corpus_case(failure_class="unknown"))["allow"])
        self.assertFalse(gate.evaluate_python(corpus_case(case_id=""))["allow"])

    @unittest.skipUnless(shutil.which("opa"), "OPA CLI not installed")
    def test_python_and_opa_match_on_adversarial_corpus(self) -> None:
        for claim in self.cases():
            with self.subTest(claim=claim):
                python_decision = gate.evaluate_python(claim)
                opa_decision = gate.evaluate_opa(claim)
                self.assertEqual(python_decision["allow"], opa_decision["allow"])
                self.assertEqual(
                    sorted(python_decision["deny"]),
                    sorted(opa_decision["deny"]),
                )

    def run_cli(self, payload, engine="python"):
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(CLAIM_DIR / "gate.py"),
                "check",
                "-",
                "--engine",
                engine,
            ],
            cwd=ROOT,
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=False,
        )

    def test_cli_rejects_non_object_and_unknown_engine_without_traceback(self) -> None:
        non_object = self.run_cli([])
        self.assertEqual(2, non_object.returncode)
        self.assertIn("top-level claim must be a JSON object", non_object.stderr)
        self.assertNotIn("Traceback", non_object.stderr)

        unknown_engine = self.run_cli(example("allow_clean.json"), engine="mystery")
        self.assertEqual(2, unknown_engine.returncode)
        self.assertIn("unsupported engine", unknown_engine.stderr)
        self.assertNotIn("Traceback", unknown_engine.stderr)

    def test_cli_examples_have_stable_exit_contract(self) -> None:
        allow = self.run_cli(example("allow_clean.json"))
        self.assertEqual(0, allow.returncode, allow.stderr)
        self.assertIn("verdict=ALLOW", allow.stdout)

        for name in ("deny_doc_only.json", "deny_missing_external_message_id.json"):
            with self.subTest(name=name):
                deny = self.run_cli(example(name))
                self.assertEqual(1, deny.returncode)
                self.assertIn("verdict=DENY", deny.stdout)


if __name__ == "__main__":
    unittest.main()
