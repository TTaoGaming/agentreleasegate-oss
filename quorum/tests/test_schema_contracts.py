"""Offline contract tests for the Gen134 proof-quorum JSON Schemas.

These tests validate structure and fail-closed identity/binding rules. They do
not claim that any provider call, independent reviewer, runtime, or quorum
actually exists.
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError as exc:  # pragma: no cover - dependency availability is environmental
    raise unittest.SkipTest("jsonschema is required for schema contract tests") from exc


SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schemas"
UTC = "2026-08-04T12:00:00Z"
H = {letter: letter * 64 for letter in "abcdef0123456789"}


def stamp(payload_hash: str = H["a"]) -> dict:
    return {
        "method": "sha256_content_address",
        "canonicalization": "rfc8785-jcs",
        "payload_sha256": payload_hash,
        "cryptographic_signature": None,
    }


def load_schema(filename: str) -> dict:
    return json.loads((SCHEMA_DIR / filename).read_text(encoding="utf-8"))


def artifact_manifest() -> dict:
    return {
        "schema_id": "gen134.proof_quorum.artifact_manifest.v1",
        "run_id": "run-001",
        "artifact_id": "proof-001",
        "artifact_version": "v0.1",
        "created_at_utc": UTC,
        "artifact": {
            "kind": "directory",
            "root_path": "artifact",
            "entrypoints": ["artifact/README.md"],
            "content_sha256": H["b"],
            "byte_length": 1200,
            "media_type": "application/vnd.gen134.proof-bundle",
            "files": [
                {"path": "artifact/README.md", "sha256": H["c"], "byte_length": 1200}
            ],
            "canonicalization": {
                "algorithm": "sorted-path-content-sha256-v1",
                "path_separator": "/",
                "file_order": "utf8-bytewise-ascending",
            },
        },
        "rubric": {
            "rubric_id": "proof-review",
            "rubric_version": "1.0.0",
            "path": "rubric/review.md",
            "sha256": H["d"],
        },
        "provenance": {
            "source_kind": "git_worktree",
            "git": {
                "repository": "local/gen134",
                "commit_sha": None,
                "dirty": True,
            },
            "authoring_mode": "human_with_agents",
        },
        "evidence_ceiling": "LOCAL_STATIC",
        "stamp": stamp(H["e"]),
    }


def review_assignment() -> dict:
    return {
        "schema_id": "gen134.proof_quorum.review_assignment.v1",
        "run_id": "run-001",
        "assignment_id": "assignment-001",
        "created_at_utc": UTC,
        "expires_at_utc": "2026-08-05T12:00:00Z",
        "bindings": {
            "artifact_manifest_sha256": H["a"],
            "artifact_content_sha256": H["b"],
            "rubric_sha256": H["d"],
            "prompt_sha256": H["e"],
        },
        "reviewer_slot": {
            "slot_id": "slot-001",
            "expected_model_family": "family-alpha",
            "expected_provider_account_id": "provider-account-01",
            "expected_harness_id": "litellm-local",
            "blind_to_other_returns": True,
        },
        "review_protocol": {
            "mode": "independent_adversarial_review",
            "required_sections": ["verdict", "findings", "confidence", "limitations"],
            "forbidden_content": [
                "chain_of_thought",
                "other_review_returns",
                "unbound_artifact_claims",
                "secrets",
            ],
            "output_schema_id": "gen134.proof_quorum.review_return.v1",
        },
        "effect_ceiling": {
            "max_cost_usd": 0,
            "allow_external_side_effects": False,
            "allow_artifact_mutation": False,
        },
        "stamp": stamp(H["f"]),
    }


def finding() -> dict:
    return {
        "finding_id": "finding-001",
        "category": "evidence",
        "severity": "high",
        "title": "Runtime claim lacks a runtime receipt",
        "claim": "The artifact text exceeds the evidence currently bound to it.",
        "evidence": [
            {
                "kind": "file",
                "path": "artifact/README.md",
                "line_start": 10,
                "line_end": 12,
                "sha256": H["c"],
                "test_id": None,
                "excerpt": "runtime verified",
            }
        ],
        "recommendation": "Downgrade the claim or bind a reproducible runtime receipt.",
    }


def review_return() -> dict:
    return {
        "schema_id": "gen134.proof_quorum.review_return.v1",
        "run_id": "run-001",
        "return_id": "return-001",
        "assignment_id": "assignment-001",
        "received_at_utc": UTC,
        "bindings": {
            "artifact_manifest_sha256": H["a"],
            "artifact_content_sha256": H["b"],
            "assignment_sha256": H["c"],
            "rubric_sha256": H["d"],
            "prompt_sha256": H["e"],
        },
        "reviewer": {
            "provider_id": "provider-alpha",
            "provider_account_id": "provider-account-01",
            "model_family": "family-alpha",
            "model_id": "alpha-model-free",
            "model_version": "2026-08",
            "harness_id": "litellm-local",
            "carrier_id": "carrier-alpha-01",
            "carrier_identity": {
                "mode": "PROVIDER_RECEIPT_BOUND",
                "evidence_source": "provider_response_metadata",
                "evidence_sha256": H["f"],
            },
        },
        "response": {
            "provider_request_id": "request-provider-001",
            "provider_response_id": "response-provider-001",
            "raw_response_path": "runs/run-001/raw/return-001.json",
            "raw_response_sha256": H["0"],
            "normalized_payload_sha256": H["1"],
            "finish_reason": "stop",
            "input_tokens": 1200,
            "output_tokens": 400,
            "cost_usd": 0,
        },
        "verdict": "BLOCK",
        "findings": [finding()],
        "confidence": 0.82,
        "limitations": ["No external runtime was available."],
        "abstention_reason": None,
        "eligible_for_quorum": True,
        "stamp": stamp(H["2"]),
    }


def issue_event() -> dict:
    return {
        "schema_id": "gen134.proof_quorum.issue_event.v1",
        "run_id": "run-001",
        "event_id": "event-000",
        "sequence": 0,
        "event_type": "DISCOVERED",
        "recorded_at_utc": UTC,
        "prev_event_sha256": None,
        "event_sha256": H["3"],
        "bindings": {
            "artifact_manifest_sha256": H["a"],
            "artifact_content_sha256": H["b"],
            "rubric_sha256": H["d"],
            "quorum_receipt_sha256": None,
        },
        "issue_id": "issue-001",
        "issue_signature_sha256": H["4"],
        "source_return_ids": ["return-001"],
        "support": {
            "distinct_model_families": 1,
            "distinct_provider_accounts": 1,
            "model_family_keys": ["family-alpha"],
            "provider_account_ids": ["provider-account-01"],
        },
        "issue": {
            "category": "evidence",
            "severity": "high",
            "title": "Runtime claim lacks a runtime receipt",
            "normalized_claim": "A runtime claim is not bound to runtime evidence.",
            "evidence_refs": [
                {"return_id": "return-001", "finding_id": "finding-001", "evidence_index": 0}
            ],
            "recommended_action": "Downgrade the claim or produce runtime evidence.",
        },
        "disposition": None,
        "actor": {
            "actor_id": "reducer-01",
            "actor_kind": "deterministic_reducer",
            "identity_mode": "process_attested",
        },
    }


def admitted_return(identity_mode: str = "PROVIDER_RECEIPT_BOUND") -> dict:
    harness_only = identity_mode == "HARNESS_OBSERVED"
    return {
        "return_id": "return-harness-001" if harness_only else "return-001",
        "return_sha256": H["8"],
        "assignment_id": "assignment-harness-001" if harness_only else "assignment-001",
        "assignment_sha256": H["c"],
        "model_family": "family-beta" if harness_only else "family-alpha",
        "provider_account_id": "unbound-harness-account" if harness_only else "provider-account-01",
        "harness_id": "local-harness" if harness_only else "litellm-local",
        "carrier_identity_mode": identity_mode,
        "provider_response_id": None if harness_only else "response-provider-001",
        "verdict": "REVISE" if harness_only else "BLOCK",
        "contributes_declared_family_coverage": True,
        "contributes_provider_account_independence": not harness_only,
        "strict_independent_eligible": not harness_only,
        "admission_codes": [
            "SCHEMA_VALID",
            "EXACT_BINDING",
            "RAW_RESPONSE_PRESENT",
            "IDENTITY_ADMISSIBLE",
            "ZERO_COST",
        ],
    }


def quorum_receipt() -> dict:
    provider_bound_return = admitted_return()
    return {
        "schema_id": "gen134.proof_quorum.quorum_receipt.v1",
        "run_id": "run-001",
        "receipt_id": "quorum-001",
        "created_at_utc": UTC,
        "bindings": {
            "artifact_manifest_sha256": H["a"],
            "artifact_content_sha256": H["b"],
            "rubric_sha256": H["d"],
            "review_plan_sha256": H["5"],
        },
        "reducer": {
            "reducer_id": "proof-quorum-reducer",
            "version": "1.0.0",
            "code_sha256": H["6"],
            "config_sha256": H["7"],
            "deterministic": True,
        },
        "input_summary": {
            "assignments_issued": 8,
            "returns_observed": 1,
            "schema_valid_returns": 1,
            "exact_binding_returns": 1,
            "admitted_returns": 1,
            "strict_independent_returns": 1,
            "harness_observed_returns": 0,
            "rejected_returns": 0,
            "missing_returns": 7,
            "duplicate_returns": 0,
        },
        "admitted_returns": [provider_bound_return],
        "strict_independent_subset": [copy.deepcopy(provider_bound_return)],
        "rejected_returns": [],
        "issue_ledger": {
            "path": "runs/run-001/issues.jsonl",
            "sha256": H["9"],
            "event_count": 1,
            "head_event_sha256": H["3"],
            "open_issue_ids": ["issue-001"],
        },
        "gates": {
            "diversity": {
                "status": "HOLD",
                "minimum_declared_model_families": 8,
                "observed_declared_model_families": 1,
                "declared_model_family_keys": ["family-alpha"],
                "minimum_strict_model_families": 8,
                "observed_strict_model_families": 1,
                "strict_model_family_keys": ["family-alpha"],
                "minimum_strict_provider_accounts": 3,
                "observed_strict_provider_accounts": 1,
                "strict_provider_account_ids": ["provider-account-01"],
                "strict_independent_return_ids": ["return-001"],
                "harness_observed_return_ids": [],
                "reason": "Seven model-family returns are missing.",
            },
            "quality": {
                "status": "HOLD",
                "eligible_returns": 1,
                "verdict_counts": {"PASS": 0, "REVISE": 0, "BLOCK": 1, "ABSTAIN": 0},
                "issue_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                "blocking_thresholds": {"max_open_critical": 0, "max_open_high": 0},
                "reason": "One open high-severity issue requires disposition.",
            },
            "remediation": {
                "status": "HOLD",
                "required_issue_ids": ["issue-001"],
                "addressed_issue_ids": [],
                "rejected_issue_ids": [],
                "deferred_issue_ids": [],
                "revision_manifest_sha256": None,
                "reason": "No revision has been bound.",
            },
            "runtime": {
                "status": "UNKNOWN",
                "required": True,
                "receipt_ids": [],
                "receipt_hashes": [],
                "environments": [],
                "reason": "No runtime receipt was supplied.",
            },
            "human": {
                "status": "HOLD",
                "required": True,
                "decision": "NOT_RECORDED",
                "operator_receipt_sha256": None,
                "reason": "Human release decision is not recorded.",
            },
        },
        "overall_status": "HOLD",
        "evidence_ceiling": "CONTENT_ADDRESSED_RETURNS_ONLY",
        "stamp": stamp(H["a"]),
    }


def revision_manifest() -> dict:
    return {
        "schema_id": "gen134.proof_quorum.revision_manifest.v1",
        "run_id": "run-001",
        "revision_id": "revision-001",
        "created_at_utc": UTC,
        "bindings": {
            "original_artifact_manifest_sha256": H["a"],
            "original_artifact_content_sha256": H["b"],
            "quorum_receipt_sha256": H["c"],
            "issue_ledger_sha256": H["9"],
        },
        "revised_artifact": {
            "artifact_id": "proof-001",
            "artifact_version": "v1.0",
            "artifact_manifest_sha256": H["d"],
            "artifact_content_sha256": H["e"],
        },
        "delta": {
            "format": "unified_diff",
            "path": "runs/run-001/v0-to-v1.diff",
            "sha256": H["f"],
            "changed_paths": ["artifact/README.md"],
            "summary": "Downgraded the unsupported runtime claim.",
        },
        "issue_dispositions": [
            {
                "issue_id": "issue-001",
                "issue_signature_sha256": H["4"],
                "disposition": "ADDRESSED",
                "rationale": "The revised copy now matches the local evidence ceiling.",
                "changed_paths": ["artifact/README.md"],
                "verification_test_ids": ["test-claim-boundary"],
            }
        ],
        "completeness": {
            "required_issue_count": 1,
            "addressed_count": 1,
            "rejected_with_rationale_count": 0,
            "deferred_count": 0,
            "not_applicable_count": 0,
            "unresolved_count": 0,
            "required_issue_ids": ["issue-001"],
            "unresolved_issue_ids": [],
        },
        "author": {
            "actor_id": "author-agent-01",
            "actor_kind": "mixed",
            "identity_mode": "harness_observed",
        },
        "claims_not_upgraded": ["No external runtime or human release approval is claimed."],
        "evidence_ceiling": "AWAITING_REPLAY",
        "stamp": stamp(H["0"]),
    }


def replay_receipt() -> dict:
    return {
        "schema_id": "gen134.proof_quorum.replay_receipt.v1",
        "run_id": "run-001",
        "replay_id": "replay-001",
        "created_at_utc": UTC,
        "bindings": {
            "original_artifact_manifest_sha256": H["a"],
            "original_artifact_content_sha256": H["b"],
            "quorum_receipt_sha256": H["c"],
            "issue_ledger_sha256": H["9"],
            "revision_manifest_sha256": H["d"],
            "revised_artifact_manifest_sha256": H["e"],
            "revised_artifact_content_sha256": H["f"],
        },
        "executor": {
            "executor_id": "proof-quorum-replay",
            "version": "1.0.0",
            "code_sha256": H["0"],
            "config_sha256": H["1"],
            "deterministic": True,
        },
        "execution_class": "OFFLINE_SCHEMA",
        "tests": [
            {
                "test_id": "test-claim-boundary",
                "test_kind": "schema",
                "command_sha256": H["2"],
                "environment": "python-3.12-local",
                "started_at_utc": UTC,
                "finished_at_utc": "2026-08-04T12:00:01Z",
                "exit_code": 0,
                "result": "PASS",
                "stdout_sha256": H["3"],
                "stderr_sha256": None,
                "receipt_path": "runs/run-001/tests/test-claim-boundary.json",
                "receipt_sha256": H["4"],
            }
        ],
        "issue_verification": [
            {
                "issue_id": "issue-001",
                "status": "PASS",
                "test_ids": ["test-claim-boundary"],
                "evidence_sha256": H["4"],
                "reason": "The unsupported wording is absent from the revised artifact.",
            }
        ],
        "gates": {
            "binding": {"status": "PASS", "reason": "All exact hashes match.", "receipt_ids": ["replay-001"]},
            "regression": {"status": "PASS", "reason": "The offline test passes.", "receipt_ids": ["test-claim-boundary"]},
            "remediation": {"status": "PASS", "reason": "The issue check passes.", "receipt_ids": ["test-claim-boundary"]},
            "runtime": {"status": "NOT_APPLICABLE", "reason": "This is an offline schema replay.", "receipt_ids": []},
        },
        "overall_status": "PASS",
        "evidence_ceiling": "OFFLINE_SCHEMA_ONLY",
        "honest_flaw": "This replay proves schema-bound local behavior only, not external runtime correctness.",
        "stamp": stamp(H["5"]),
    }


FIXTURES = {
    "artifact-manifest.schema.json": artifact_manifest,
    "review-assignment.schema.json": review_assignment,
    "review-return.schema.json": review_return,
    "issue-event.schema.json": issue_event,
    "quorum-receipt.schema.json": quorum_receipt,
    "revision-manifest.schema.json": revision_manifest,
    "replay-receipt.schema.json": replay_receipt,
}


class SchemaContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schemas = {name: load_schema(name) for name in FIXTURES}
        cls.validators = {
            name: Draft202012Validator(schema, format_checker=FormatChecker())
            for name, schema in cls.schemas.items()
        }

    def assert_valid(self, schema_name: str, instance: dict) -> None:
        errors = sorted(self.validators[schema_name].iter_errors(instance), key=lambda err: list(err.path))
        self.assertFalse(errors, "\n".join(error.message for error in errors))

    def assert_invalid(self, schema_name: str, instance: dict) -> None:
        self.assertTrue(list(self.validators[schema_name].iter_errors(instance)))

    def test_schemas_are_valid_draft_2020_12(self) -> None:
        self.assertEqual(7, len(self.schemas))
        for schema in self.schemas.values():
            self.assertEqual("https://json-schema.org/draft/2020-12/schema", schema["$schema"])
            Draft202012Validator.check_schema(schema)

    def test_good_fixture_for_each_contract(self) -> None:
        for name, factory in FIXTURES.items():
            with self.subTest(schema=name):
                self.assert_valid(name, factory())

    def test_every_contract_rejects_missing_required_field(self) -> None:
        for name, factory in FIXTURES.items():
            with self.subTest(schema=name):
                instance = factory()
                instance.pop("schema_id")
                self.assert_invalid(name, instance)

    def test_every_contract_rejects_extra_top_level_property(self) -> None:
        for name, factory in FIXTURES.items():
            with self.subTest(schema=name):
                instance = factory()
                instance["uncontracted"] = True
                self.assert_invalid(name, instance)

    def test_wrong_hash_shape_is_rejected(self) -> None:
        mutations = {
            "artifact-manifest.schema.json": (artifact_manifest(), ("artifact", "content_sha256")),
            "review-assignment.schema.json": (review_assignment(), ("bindings", "rubric_sha256")),
            "review-return.schema.json": (review_return(), ("bindings", "assignment_sha256")),
            "issue-event.schema.json": (issue_event(), ("event_sha256",)),
            "quorum-receipt.schema.json": (quorum_receipt(), ("bindings", "review_plan_sha256")),
            "revision-manifest.schema.json": (revision_manifest(), ("bindings", "quorum_receipt_sha256")),
            "replay-receipt.schema.json": (replay_receipt(), ("bindings", "revision_manifest_sha256")),
        }
        for name, (instance, path) in mutations.items():
            with self.subTest(schema=name):
                target = instance
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = "not-a-sha256"
                self.assert_invalid(name, instance)

    def test_three_weak_identity_modes_are_structurally_ineligible(self) -> None:
        weak_modes = {
            "OPERATOR_IMPORTED": ("operator_receipt", H["f"]),
            "SELF_REPORTED": ("model_output", H["f"]),
            "UNKNOWN": ("none", None),
        }
        for mode, (source, evidence_hash) in weak_modes.items():
            with self.subTest(mode=mode):
                instance = review_return()
                instance["reviewer"]["carrier_identity"] = {
                    "mode": mode,
                    "evidence_source": source,
                    "evidence_sha256": evidence_hash,
                }
                instance["eligible_for_quorum"] = True
                self.assert_invalid("review-return.schema.json", instance)

                instance["eligible_for_quorum"] = False
                self.assert_valid("review-return.schema.json", instance)

    def test_weak_identity_modes_cannot_appear_in_admitted_returns(self) -> None:
        for mode in ("OPERATOR_IMPORTED", "SELF_REPORTED", "UNKNOWN"):
            with self.subTest(mode=mode):
                instance = quorum_receipt()
                instance["admitted_returns"][0]["carrier_identity_mode"] = mode
                self.assert_invalid("quorum-receipt.schema.json", instance)

    def test_harness_observed_can_be_admitted_but_not_strict(self) -> None:
        review = review_return()
        review["reviewer"]["carrier_identity"] = {
            "mode": "HARNESS_OBSERVED",
            "evidence_source": "harness_runtime_metadata",
            "evidence_sha256": H["f"],
        }
        review["eligible_for_quorum"] = True
        self.assert_valid("review-return.schema.json", review)

        receipt = quorum_receipt()
        harness_return = admitted_return("HARNESS_OBSERVED")
        receipt["admitted_returns"].append(harness_return)
        receipt["input_summary"]["returns_observed"] = 2
        receipt["input_summary"]["schema_valid_returns"] = 2
        receipt["input_summary"]["exact_binding_returns"] = 2
        receipt["input_summary"]["admitted_returns"] = 2
        receipt["input_summary"]["harness_observed_returns"] = 1
        receipt["input_summary"]["missing_returns"] = 6
        diversity = receipt["gates"]["diversity"]
        diversity["observed_declared_model_families"] = 2
        diversity["declared_model_family_keys"].append("family-beta")
        diversity["harness_observed_return_ids"].append("return-harness-001")
        self.assert_valid("quorum-receipt.schema.json", receipt)

        receipt["strict_independent_subset"].append(copy.deepcopy(harness_return))
        self.assert_invalid("quorum-receipt.schema.json", receipt)

    def test_harness_observed_cannot_add_provider_account_independence(self) -> None:
        receipt = quorum_receipt()
        harness_return = admitted_return("HARNESS_OBSERVED")
        harness_return["contributes_provider_account_independence"] = True
        receipt["admitted_returns"].append(harness_return)
        self.assert_invalid("quorum-receipt.schema.json", receipt)

    def test_identity_modes_require_their_exact_evidence_source(self) -> None:
        instance = review_return()
        instance["reviewer"]["carrier_identity"]["evidence_source"] = "harness_runtime_metadata"
        self.assert_invalid("review-return.schema.json", instance)

    def test_every_known_identity_mode_requires_an_evidence_hash(self) -> None:
        known_modes = {
            "PROVIDER_RECEIPT_BOUND": "provider_response_metadata",
            "HARNESS_OBSERVED": "harness_runtime_metadata",
            "OPERATOR_IMPORTED": "operator_receipt",
            "SELF_REPORTED": "model_output",
        }
        for mode, source in known_modes.items():
            with self.subTest(mode=mode):
                instance = review_return()
                instance["reviewer"]["carrier_identity"] = {
                    "mode": mode,
                    "evidence_source": source,
                    "evidence_sha256": None,
                }
                instance["eligible_for_quorum"] = mode in {
                    "PROVIDER_RECEIPT_BOUND",
                    "HARNESS_OBSERVED",
                }
                self.assert_invalid("review-return.schema.json", instance)

    def test_verdict_contract_is_pass_revise_block_or_abstain(self) -> None:
        for verdict in ("PASS", "REVISE", "BLOCK"):
            with self.subTest(verdict=verdict):
                instance = review_return()
                instance["verdict"] = verdict
                self.assert_valid("review-return.schema.json", instance)

        instance = review_return()
        instance["verdict"] = "FAIL"
        self.assert_invalid("review-return.schema.json", instance)

    def test_chain_of_thought_field_is_not_part_of_review_return_contract(self) -> None:
        instance = review_return()
        instance["chain_of_thought"] = "private reasoning"
        self.assert_invalid("review-return.schema.json", instance)

    def test_abstention_has_no_findings_and_requires_a_reason(self) -> None:
        instance = review_return()
        instance["verdict"] = "ABSTAIN"
        instance["findings"] = []
        instance["abstention_reason"] = "The artifact bytes were unavailable."
        self.assert_valid("review-return.schema.json", instance)

        instance["abstention_reason"] = None
        self.assert_invalid("review-return.schema.json", instance)

    def test_zero_cost_and_blind_assignment_are_forcing_functions(self) -> None:
        assignment = review_assignment()
        assignment["effect_ceiling"]["max_cost_usd"] = 0.01
        self.assert_invalid("review-assignment.schema.json", assignment)

        assignment = review_assignment()
        assignment["reviewer_slot"]["blind_to_other_returns"] = False
        self.assert_invalid("review-assignment.schema.json", assignment)

    def test_release_candidate_requires_separate_green_gates(self) -> None:
        receipt = quorum_receipt()
        receipt["overall_status"] = "RELEASE_CANDIDATE"
        receipt["evidence_ceiling"] = "HUMAN_RELEASE_CANDIDATE"
        self.assert_invalid("quorum-receipt.schema.json", receipt)

    def test_offline_replay_cannot_claim_external_runtime_evidence(self) -> None:
        receipt = replay_receipt()
        receipt["evidence_ceiling"] = "EXTERNAL_RUNTIME_OBSERVED"
        self.assert_invalid("replay-receipt.schema.json", receipt)

    def test_sequence_zero_requires_null_previous_event_hash(self) -> None:
        event = issue_event()
        event["prev_event_sha256"] = H["a"]
        self.assert_invalid("issue-event.schema.json", event)


if __name__ == "__main__":
    unittest.main()
