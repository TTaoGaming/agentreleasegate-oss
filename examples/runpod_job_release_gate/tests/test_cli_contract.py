import json
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
COMMAND = [
    "node",
    "--no-warnings",
    "--experimental-strip-types",
    str(ROOT / "bin" / "run-gate.ts"),
]


class JsonCliContractTests(unittest.TestCase):
    def run_gate(self, payload: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            COMMAND,
            cwd=ROOT,
            input=payload,
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )

    def test_all_fixtures_are_machine_parseable(self) -> None:
        for case in CASES:
            with self.subTest(case=case["name"]):
                completed = self.run_gate(json.dumps(case["input"]))
                self.assertEqual(completed.returncode, 0)
                self.assertEqual(completed.stderr, "")
                output = json.loads(completed.stdout)
                self.assertEqual(output["verdict"], case["expected_verdict"])
                self.assertEqual(output["releasable"], case["expected_verdict"] == "ALLOW")
                for rule in case["expected_rules"]:
                    self.assertIn(rule, output["rule_ids"])

    def test_invalid_json_still_returns_json(self) -> None:
        completed = self.run_gate("{not-json")
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stderr, "")
        output = json.loads(completed.stdout)
        self.assertEqual(output["verdict"], "DENY")
        self.assertEqual(output["rule_ids"], ["INVALID_JSON"])

    def test_unknown_keys_fail_closed_at_cli_boundary(self) -> None:
        valid_input = next(
            case["input"] for case in CASES if case["name"] == "valid_completed_output"
        )
        mutations = (
            (("debug",), True),
            (("claim", "confidence"), 1),
            (("provider_response", "trusted"), True),
            (("policy", "override"), "allow"),
        )
        for path, value in mutations:
            with self.subTest(path=".".join(path)):
                payload = json.loads(json.dumps(valid_input))
                target = payload
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                completed = self.run_gate(json.dumps(payload))
                self.assertEqual(completed.returncode, 0)
                self.assertEqual(completed.stderr, "")
                output = json.loads(completed.stdout)
                self.assertEqual(output["verdict"], "DENY")
                self.assertFalse(output["releasable"])
                self.assertEqual(output["rule_ids"], ["INVALID_INPUT"])



if __name__ == "__main__":
    unittest.main()
