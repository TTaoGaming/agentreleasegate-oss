"""Offline forcing-function tests for the bounded Gen134 mesh adapter.

Every transport in this file is an in-memory fake.  The suite performs no
network, provider, account, credential, or billing effect.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import mesh_adapter as adapter
from proof_quorum import canonical_json_bytes, sha256_bytes, sha256_file, stamp_document, tree_manifest


AUTHORIZATION_ID = "AUTH-TEST-001"
ENDPOINT = "http://127.0.0.1:4400/v1/chat/completions"
LINEAGE_MODELS = [
    ("qwen", "qwen2.5:7b"),
    ("llama", "llama3.2:8b"),
    ("mistral", "mistral-small:latest"),
    ("gemma", "gemma2:9b"),
    ("phi", "phi-4:latest"),
    ("deepseek", "deepseek-v3:latest"),
    ("claude", "claude-test-local"),
    ("gemini", "gemini-test-local"),
]


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(value) + b"\n")


def valid_semantic() -> dict:
    return {
        "verdict": "PASS",
        "findings": [],
        "confidence": 0.75,
        "limitations": ["Local harness metadata does not prove provider identity."],
        "abstention_reason": None,
    }


def response_bytes(model: str, semantic: dict | None = None, *, cost: object = None) -> bytes:
    usage = {"prompt_tokens": 100, "completion_tokens": 20}
    if cost is not None:
        usage["cost"] = cost
    envelope = {
        "id": f"response-{model}",
        "model": model,
        "choices": [
            {
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": json.dumps(semantic or valid_semantic(), sort_keys=True),
                },
            }
        ],
        "usage": usage,
    }
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")


class CaseFixture:
    def __init__(
        self,
        root: Path,
        *,
        lineage_models: list[tuple[str, str]] | None = None,
        threshold: int = 8,
        billing_overrides: dict[int, str] | None = None,
    ) -> None:
        self.root = root
        self.case = root / "case"
        self.manifest_path = root / "server" / "reviewer_manifest.json"
        self.lineage_models = lineage_models or list(LINEAGE_MODELS)
        self.billing_overrides = billing_overrides or {}
        self.threshold = threshold
        self.routes: list[dict] = []
        self.assignment_ids: list[str] = []
        self._build()

    def _build(self) -> None:
        artifact_root = self.case / "original" / "v0.1"
        artifact_root.mkdir(parents=True)
        (artifact_root / "README.md").write_text(
            "# Candidate proof\n\nThis is a local static fixture.\n", encoding="utf-8"
        )
        artifact = tree_manifest(artifact_root)
        artifact["root_path"] = "original/v0.1"
        artifact["entrypoints"] = ["README.md"]
        artifact_manifest = stamp_document(
            {
                "schema_id": "gen134.proof_quorum.artifact_manifest.v1",
                "run_id": "run-adapter-test",
                "artifact_id": "artifact-adapter-test",
                "artifact_version": "v0.1",
                "artifact": artifact,
                "rubric": {"path": "control/rubric.txt", "sha256": "0" * 64},
                "evidence_ceiling": "LOCAL_STATIC_FIXTURE",
            }
        )
        prompt_text = "Review the exact bound artifact. Return only the five-field JSON object."
        rubric_text = "Check correctness, evidence boundaries, and reproducibility."
        prompt_sha = sha256_bytes(prompt_text.encode("utf-8"))
        rubric_sha = sha256_bytes(rubric_text.encode("utf-8"))
        artifact_manifest["rubric"]["sha256"] = rubric_sha
        artifact_manifest = stamp_document(artifact_manifest)
        control = self.case / "control"
        control.mkdir(parents=True)
        (control / "rubric.txt").write_text(rubric_text, encoding="utf-8")
        (control / "review_prompt.txt").write_text(prompt_text, encoding="utf-8")
        write_json(self.case / "artifact_manifest.json", artifact_manifest)
        artifact_manifest_sha = sha256_file(self.case / "artifact_manifest.json")

        for index, (lineage, model) in enumerate(self.lineage_models, start=1):
            slot_id = f"slot-{index:02d}"
            assignment_id = f"assign-{slot_id}"
            account_id = f"account-{index:02d}"
            harness_id = "litellm-loopback"
            assignment = stamp_document(
                {
                    "schema_id": "gen134.proof_quorum.review_assignment.v1",
                    "run_id": "run-adapter-test",
                    "assignment_id": assignment_id,
                    "bindings": {
                        "artifact_manifest_sha256": artifact_manifest_sha,
                        "artifact_content_sha256": artifact["content_sha256"],
                        "prompt_sha256": prompt_sha,
                        "rubric_sha256": rubric_sha,
                    },
                    "reviewer_slot": {
                        "slot_id": slot_id,
                        "expected_model_family": lineage,
                        "expected_provider_account_id": account_id,
                        "expected_harness_id": harness_id,
                        "blind_to_other_returns": True,
                    },
                    "effect_ceiling": {
                        "max_cost_usd": 0,
                        "allow_external_side_effects": False,
                        "allow_artifact_mutation": False,
                    },
                }
            )
            assignment_path = self.case / "assignments" / f"{assignment_id}.json"
            write_json(assignment_path, assignment)
            request = stamp_document(
                {
                    "schema_id": "gen134.proof_quorum.blinded_request.v1",
                    "run_id": "run-adapter-test",
                    "assignment": assignment,
                    "assignment_sha256": sha256_file(assignment_path),
                    "artifact_manifest": artifact_manifest,
                    "artifact_snapshot_path": "original/v0.1",
                    "rubric": {"path": "control/rubric.txt", "text": rubric_text, "sha256": rubric_sha},
                    "prompt": {"text": prompt_text, "sha256": prompt_sha},
                }
            )
            write_json(self.case / "requests" / f"{assignment_id}.json", request)
            self.assignment_ids.append(assignment_id)
            self.routes.append(
                {
                    "slot_id": slot_id,
                    "endpoint": ENDPOINT,
                    "protocol": "openai_chat",
                    "model": model,
                    "model_alias": f"alias-{index:02d}",
                    "underlying_lineage": lineage,
                    "billing_class": self.billing_overrides.get(index, "LOCAL_ZERO"),
                    "provider_id_label": f"provider-{index:02d}",
                    "provider_account_id_label": account_id,
                    "harness_id": harness_id,
                    "carrier_id_label": f"carrier-{index:02d}",
                }
            )

        manifest = {
            "schema_id": adapter.MANIFEST_SCHEMA_ID,
            "manifest_id": "manifest-adapter-test",
            "authorization_id": AUTHORIZATION_ID,
            "max_total_cost_usd": 0,
            "retry_count": 0,
            "timeout_seconds": 5,
            "max_parallel": 2,
            "min_distinct_lineages": self.threshold,
            "allowed_loopback_endpoints": [ENDPOINT],
            "routes": self.routes,
        }
        write_json(self.manifest_path, manifest)

    def load_manifest(self) -> dict:
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def save_manifest(self, manifest: dict) -> None:
        write_json(self.manifest_path, manifest)


class MeshAdapterTests(unittest.TestCase):
    def fixture(
        self,
        temporary: str,
        *,
        lineage_models: list[tuple[str, str]] | None = None,
        threshold: int = 8,
        billing_overrides: dict[int, str] | None = None,
    ) -> CaseFixture:
        return CaseFixture(
            Path(temporary),
            lineage_models=lineage_models,
            threshold=threshold,
            billing_overrides=billing_overrides,
        )

    def test_lineage_collapses_deepseek_qwen_and_llama_aliases(self) -> None:
        self.assertEqual(
            adapter.canonical_lineage("DeepSeek-R1-Distill-Qwen-32B", "qwen"), "qwen"
        )
        self.assertEqual(adapter.canonical_lineage("meta-llama/Llama-3.3-70B", "llama"), "llama")
        with self.assertRaises(adapter.AdapterError):
            adapter.canonical_lineage("DeepSeek-R1-Distill-Qwen-32B", "deepseek")

    def test_dry_run_performs_zero_calls(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)
            with mock.patch.object(adapter, "_http_transport") as transport:
                result = adapter.preflight(
                    case_dir=fixture.case,
                    reviewer_manifest_path=fixture.manifest_path,
                )
            self.assertEqual(result["state"], "READY_DRY_RUN")
            self.assertEqual(result["provider_calls"], 0)
            transport.assert_not_called()

    def test_wrong_authorization_performs_zero_calls(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)
            calls: list[str] = []

            def transport(route: dict, body: bytes, headers: dict, timeout: float) -> bytes:
                calls.append(route["slot_id"])
                return response_bytes(route["model"])

            with mock.patch.dict(os.environ, {"GEN134_REVIEW_AUTHORIZATION_ID": AUTHORIZATION_ID}):
                with self.assertRaises(adapter.AdapterError):
                    adapter.execute_reviews(
                        case_dir=fixture.case,
                        reviewer_manifest_path=fixture.manifest_path,
                        authorization_id="AUTH-WRONG-001",
                        transport=transport,
                    )
            self.assertEqual(calls, [])

    def test_nonzero_budget_rejects_before_call(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)
            calls: list[str] = []

            def transport(route: dict, body: bytes, headers: dict, timeout: float) -> bytes:
                calls.append(route["slot_id"])
                return response_bytes(route["model"])

            with mock.patch.dict(os.environ, {"GEN134_REVIEW_AUTHORIZATION_ID": AUTHORIZATION_ID}):
                with self.assertRaises(adapter.AdapterError):
                    adapter.execute_reviews(
                        case_dir=fixture.case,
                        reviewer_manifest_path=fixture.manifest_path,
                        authorization_id=AUTHORIZATION_ID,
                        max_total_cost_usd="0.01",
                        transport=transport,
                    )
            self.assertEqual(calls, [])

    def test_eight_aliases_are_one_underlying_lineage(self) -> None:
        aliases = [("qwen", f"qwen2.5:{size}b") for size in range(1, 9)]
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary, lineage_models=aliases)
            result = adapter.preflight(
                case_dir=fixture.case,
                reviewer_manifest_path=fixture.manifest_path,
            )
            self.assertEqual(result["state"], "HOLD_INSUFFICIENT_CLAIMED_LINEAGES")
            self.assertEqual(result["claimed_distinct_underlying_lineages"], ["qwen"])
            self.assertEqual(result["claimed_distinct_underlying_lineage_count"], 1)

    def test_seven_valid_and_one_timeout_is_hold_and_never_retries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)
            call_counts = {route["slot_id"]: 0 for route in fixture.routes}

            def transport(route: dict, body: bytes, headers: dict, timeout: float) -> bytes:
                call_counts[route["slot_id"]] += 1
                if route["slot_id"] == "slot-08":
                    raise TimeoutError("fixture timeout")
                return response_bytes(route["model"])

            with mock.patch.dict(os.environ, {"GEN134_REVIEW_AUTHORIZATION_ID": AUTHORIZATION_ID}):
                result = adapter.execute_reviews(
                    case_dir=fixture.case,
                    reviewer_manifest_path=fixture.manifest_path,
                    authorization_id=AUTHORIZATION_ID,
                    transport=transport,
                )
            self.assertEqual(result["state"], "HOLD_INCOMPLETE_REVIEW_SET")
            self.assertEqual(result["status_counts"]["VALID"], 7)
            self.assertEqual(result["status_counts"]["TIMEOUT"], 1)
            self.assertEqual(result["provider_call_attempts"], 8)
            self.assertTrue(all(count == 1 for count in call_counts.values()))
            timeout_id = fixture.assignment_ids[-1]
            self.assertFalse((fixture.case / "adapter" / "raw" / f"{timeout_id}.response.bin").exists())

    def test_malformed_raw_is_preserved_and_invalid(self) -> None:
        malformed = b"{definitely-not-valid-json"
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)

            def transport(route: dict, body: bytes, headers: dict, timeout: float) -> bytes:
                if route["slot_id"] == "slot-03":
                    return malformed
                return response_bytes(route["model"])

            with mock.patch.dict(os.environ, {"GEN134_REVIEW_AUTHORIZATION_ID": AUTHORIZATION_ID}):
                result = adapter.execute_reviews(
                    case_dir=fixture.case,
                    reviewer_manifest_path=fixture.manifest_path,
                    authorization_id=AUTHORIZATION_ID,
                    transport=transport,
                )
            assignment_id = fixture.assignment_ids[2]
            raw_path = fixture.case / "adapter" / "raw" / f"{assignment_id}.response.bin"
            sidecar_path = fixture.case / "adapter" / "normalized" / f"{assignment_id}.json"
            sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
            self.assertEqual(raw_path.read_bytes(), malformed)
            self.assertEqual(sidecar["status"], "INVALID")
            self.assertEqual(sidecar["raw_response_sha256"], sha256_bytes(malformed))
            self.assertIsNone(sidecar["normalized_review"])
            self.assertEqual(sidecar["identity_mode"], "HARNESS_OBSERVED")
            self.assertFalse(sidecar["provider_identity_claim"])
            self.assertFalse(sidecar["zero_billing_claim"])
            self.assertEqual(result["state"], "HOLD_INCOMPLETE_REVIEW_SET")

    def test_free_tier_expected_is_strict_hold_or_explicitly_unproven(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary, billing_overrides={4: "FREE_TIER_EXPECTED"})
            with self.assertRaises(adapter.AdapterError):
                adapter.preflight(
                    case_dir=fixture.case,
                    reviewer_manifest_path=fixture.manifest_path,
                )
            result = adapter.preflight(
                case_dir=fixture.case,
                reviewer_manifest_path=fixture.manifest_path,
                risk_accept_no_charge_unproven=True,
            )
            self.assertEqual(result["state"], "READY_DRY_RUN")
            _, routes = adapter._parse_manifest(
                fixture.manifest_path,
                risk_accept_no_charge_unproven=True,
            )
            risky = next(route for route in routes if route.billing_class == "FREE_TIER_EXPECTED")
            self.assertEqual(risky.billing_evidence_label, "NO_CHARGE_UNPROVEN")

    def test_nonloopback_and_traversal_endpoints_are_rejected(self) -> None:
        bad_endpoints = (
            "http://example.com:4400/v1/chat/completions",
            "http://127.0.0.1:4400/api/../v1/chat/completions",
            "http://127.0.0.1:4400/api/%2e%2e/v1/chat/completions",
        )
        for bad_endpoint in bad_endpoints:
            with self.subTest(endpoint=bad_endpoint), tempfile.TemporaryDirectory() as temporary:
                fixture = self.fixture(temporary)
                manifest = fixture.load_manifest()
                manifest["allowed_loopback_endpoints"] = [bad_endpoint]
                for route in manifest["routes"]:
                    route["endpoint"] = bad_endpoint
                fixture.save_manifest(manifest)
                with self.assertRaises(adapter.AdapterError):
                    adapter.preflight(
                        case_dir=fixture.case,
                        reviewer_manifest_path=fixture.manifest_path,
                    )

    def test_revise_and_block_require_findings_and_fail_vocabulary_is_invalid(self) -> None:
        for verdict in ("REVISE", "BLOCK"):
            semantic = valid_semantic()
            semantic["verdict"] = verdict
            with self.assertRaises(adapter.AdapterError):
                adapter._normalize_semantic(semantic)
        semantic = valid_semantic()
        semantic["verdict"] = "FAIL"
        with self.assertRaises(adapter.AdapterError):
            adapter._normalize_semantic(semantic)

    def test_stamp_sidecars_are_not_dispatched(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)
            source = fixture.case / "requests" / f"{fixture.assignment_ids[0]}.json"
            poison = json.loads(source.read_text(encoding="utf-8"))
            write_json(fixture.case / "requests" / "poison.stamp.json", poison)
            result = adapter.preflight(
                case_dir=fixture.case,
                reviewer_manifest_path=fixture.manifest_path,
            )
            self.assertEqual(result["assignment_count"], len(fixture.assignment_ids))
            self.assertEqual(result["provider_calls"], 0)

    def test_embedded_artifact_manifest_swap_rejects_before_any_call(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)
            request_path = fixture.case / "requests" / f"{fixture.assignment_ids[0]}.json"
            request = json.loads(request_path.read_text(encoding="utf-8"))
            request["artifact_manifest"]["artifact"]["content_sha256"] = "f" * 64
            request.pop("stamp")
            write_json(request_path, stamp_document(request))
            calls: list[str] = []

            def transport(route: dict, body: bytes, headers: dict, timeout: float) -> bytes:
                calls.append(route["slot_id"])
                return response_bytes(route["model"])

            with mock.patch.dict(os.environ, {"GEN134_REVIEW_AUTHORIZATION_ID": AUTHORIZATION_ID}):
                with self.assertRaises(adapter.AdapterError):
                    adapter.execute_reviews(
                        case_dir=fixture.case,
                        reviewer_manifest_path=fixture.manifest_path,
                        authorization_id=AUTHORIZATION_ID,
                        transport=transport,
                    )
            self.assertEqual(calls, [])

    def test_reported_nonzero_cost_is_invalid_and_raw_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.fixture(temporary)

            def transport(route: dict, body: bytes, headers: dict, timeout: float) -> bytes:
                if route["slot_id"] == "slot-01":
                    return response_bytes(route["model"], cost="0.001")
                return response_bytes(route["model"])

            with mock.patch.dict(os.environ, {"GEN134_REVIEW_AUTHORIZATION_ID": AUTHORIZATION_ID}):
                result = adapter.execute_reviews(
                    case_dir=fixture.case,
                    reviewer_manifest_path=fixture.manifest_path,
                    authorization_id=AUTHORIZATION_ID,
                    transport=transport,
                )
            self.assertEqual(result["status_counts"]["INVALID"], 1)
            first_id = fixture.assignment_ids[0]
            self.assertTrue(
                (fixture.case / "adapter" / "raw" / f"{first_id}.response.bin").is_file()
            )

    def test_shuffled_completion_order_has_stable_evidence_digest(self) -> None:
        digests: list[str] = []
        for reverse in (False, True):
            with tempfile.TemporaryDirectory() as temporary:
                fixture = self.fixture(temporary)

                def transport(route: dict, body: bytes, headers: dict, timeout: float) -> bytes:
                    index = int(route["slot_id"].split("-")[-1])
                    delay_index = (9 - index) if reverse else index
                    time.sleep(delay_index * 0.001)
                    return response_bytes(route["model"])

                with mock.patch.dict(os.environ, {"GEN134_REVIEW_AUTHORIZATION_ID": AUTHORIZATION_ID}):
                    result = adapter.execute_reviews(
                        case_dir=fixture.case,
                        reviewer_manifest_path=fixture.manifest_path,
                        authorization_id=AUTHORIZATION_ID,
                        transport=transport,
                    )
                self.assertEqual(result["state"], "REVIEW_SET_READY_FOR_OFFLINE_REDUCTION")
                digests.append(result["evidence_digest_sha256"])
        self.assertEqual(digests[0], digests[1])


if __name__ == "__main__":
    unittest.main()
