from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import build_question  # noqa: E402
import validate_proof  # noqa: E402


def load_generated_server():
    path = validate_proof.QUESTION_DIR / "server.py"
    spec = importlib.util.spec_from_file_location("tested_generated_server", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load generated server")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class QuestionIntakeProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = build_question.load_spec()
        cls.server = load_generated_server()

    def generate(self, seed: int):
        data = {"variant_seed": seed, "params": {}, "correct_answers": {}}
        self.server.generate(data)
        return data

    def test_01_committed_package_matches_builder(self):
        self.assertEqual(build_question.check_files(build_question.expected_files(self.source)), [])

    def test_02_info_json_is_v3_and_has_required_fields(self):
        info = json.loads((validate_proof.QUESTION_DIR / "info.json").read_text(encoding="utf-8"))
        self.assertEqual(info["type"], "v3")
        self.assertTrue(info["uuid"])
        self.assertTrue(info["title"])
        self.assertTrue(info["topic"])

    def test_03_same_seed_repeats_exactly(self):
        self.assertEqual(self.generate(133), self.generate(133))

    def test_04_seed_space_contains_multiple_variants(self):
        variants = {json.dumps(self.generate(seed), sort_keys=True) for seed in range(24)}
        self.assertGreater(len(variants), 8)

    def test_05_answer_matches_declared_formula(self):
        answer_name = self.source["question"]["answer_name"]
        for seed in range(32):
            data = self.generate(seed)
            params = data["params"]
            expected = params["rounds"] * params["reps"] * (
                params["eccentric_s"] + params["pause_s"] + params["concentric_s"]
            )
            self.assertEqual(data["correct_answers"][answer_name], expected)

    def test_06_all_variant_data_is_json_serializable(self):
        for seed in range(32):
            json.dumps(self.generate(seed))

    def test_07_structure_validator_passes(self):
        self.assertEqual(validate_proof.structure_errors(), [])

    def test_08_pending_review_fails_closed(self):
        review = json.loads(validate_proof.REVIEW_PATH.read_text(encoding="utf-8"))
        approved, errors = validate_proof.evaluate_review(review, validate_proof.bundle_sha256())
        self.assertFalse(approved)
        self.assertIn("review.status_not_approved", errors)

    def test_09_gate_accepts_only_fully_bound_human_record_shape(self):
        digest = validate_proof.bundle_sha256()
        review = {
            "status": "APPROVED",
            "reviewer_name": "Qualified Human Reviewer",
            "reviewed_utc": "2026-08-05T00:00:00Z",
            "reviewed_bundle_sha256": digest,
            "checks": {name: True for name in validate_proof.REQUIRED_REVIEW_CHECKS},
        }
        approved, errors = validate_proof.evaluate_review(review, digest)
        self.assertTrue(approved)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
