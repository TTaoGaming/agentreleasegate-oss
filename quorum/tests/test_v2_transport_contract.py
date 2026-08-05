"""Held-out local fixtures for the additive v2 transport contract."""

from __future__ import annotations
import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))
import campaign_runner
import mesh_adapter
import multisubstrate_v2 as v2
import openrouter_connector as openrouter
import proof_quorum as pq
TEMP_ROOT = PROJECT.parents[1] / ".t"


def semantic_v2(source_sha: str) -> dict:
    return {
        "verdict": "REVISE",
        "concise_rationale": "One bound claim needs a reproducible check.",
        "findings": [{
            "finding_id": "finding-v2-1", "category": "evidence", "severity": "high",
            "title": "Missing replay receipt",
            "claim": "The artifact states a runtime result without a replay receipt.",
            "evidence": [{"kind": "file", "path": "artifact.txt", "line_start": 1,
                "line_end": 1, "sha256": source_sha, "test_id": None,
                "excerpt": "runtime claim"}],
            "falsifier_or_test": "Run the held-out replay and bind its receipt.",
            "recommended_action": "Publish the replay command and exact receipt hash.",
            "confidence": 0.91, "limitations": ["Local fixture only."],
        }],
        "confidence": 0.88, "limitations": ["No provider call was made."],
        "abstention_reason": None,
    }


class V2TransportContractTests(unittest.TestCase):
    def setUp(self) -> None:
        TEMP_ROOT.mkdir(parents=True, exist_ok=True)
        self.root = TEMP_ROOT / f"v2-transport-{uuid.uuid4().hex[:8]}"
        self.root.mkdir()
        self.source = self.root / "source"
        self.source.mkdir()
        self.source_file = self.source / "artifact.txt"
        self.source_file.write_text("runtime claim\n", encoding="utf-8")
        self.case = self.root / "case"
        campaign_runner.prepare_mesh_campaign(
            case_dir=self.case, source_path=self.source,
            artifact_id="artifact-v2-transport",
            prompt="Adversarially review the exact bound artifact.",
            entrypoints=["artifact.txt"])
        self.plan = pq._load_plan(self.case)
        self.routes, _ = v2._route_maps(self.case)

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)
        try:
            TEMP_ROOT.rmdir()
        except OSError:
            pass

    def _openrouter_assignment(self) -> tuple[str, dict]:
        for assignment_id, route in self.routes.items():
            if route["transport_kind"] == "OPENROUTER_GATEWAY":
                return assignment_id, route
        self.fail("campaign has no OpenRouter assignment")

    def _manual_assignment(self) -> tuple[str, dict]:
        for assignment_id, route in self.routes.items():
            if route["transport_kind"] == "MANUAL_UI":
                return assignment_id, route
        self.fail("campaign has no manual UI assignment")

    @staticmethod
    def _gateway_envelope(model: str, semantic: dict) -> bytes:
        return json.dumps({
            "id": "fixture-v2-generation", "model": model,
            "choices": [{"message": {"role": "assistant", "content": json.dumps(semantic)},
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "cost": 0,
                      "cost_details": {"upstream_inference_cost": 0}},
            "openrouter_metadata": {
                "requested": model, "strategy": "direct", "attempt": 1, "is_byok": False,
                "attempts": [{"status": 200, "model": model}],
                "endpoints": {"available": [{"selected": True, "model": model}]},
                "pipeline": []}}, separators=(",", ":")).encode("utf-8")

    def test_openrouter_fixture_builds_and_admits_v2_without_field_loss(self) -> None:
        assignment_id, route = self._openrouter_assignment()
        body, details = openrouter._request_body(
            self.case, assignment_id, openrouter._load_allowlist())
        self.assertEqual("v2", details["review_contract_version"])
        self.assertIn('"concise_rationale"', json.loads(body)["messages"][1]["content"])
        semantic = semantic_v2(pq.sha256_file(self.source_file))
        fields = openrouter._response_fields(
            raw=self._gateway_envelope(route["model_id"], semantic), status=200,
            headers={"x-generation-id": "fixture-v2-generation"},
            requested_model=route["model_id"], review_contract_version="v2")
        semantic_path = self.root / "semantic-v2.json"
        semantic_path.write_bytes(fields["semantic_bytes"])
        review = openrouter._build_review_return(
            case=self.case, plan=self.plan, route=route, assignment_id=assignment_id,
            return_id="return-v2-openrouter-fixture", fields=fields,
            semantic_bytes=fields["semantic_bytes"], gateway_receipt_sha256="a" * 64,
            observed_at="2026-08-05T03:00:00Z", execution_mode="FIXTURE_SIMULATED")
        admitted = pq.ingest_review(
            case_dir=self.case, review_return=review, raw_response_path=semantic_path)
        self.assertEqual("gen134.proof_quorum.review_return.v2", review["schema_id"])
        self.assertEqual("STRUCTURED_REVIEW_ADMITTED", admitted["state"])
        for key, value in semantic.items():
            self.assertEqual(value, review[key])

    def test_legacy_mesh_fixture_uses_assignment_v2_contract_without_field_loss(self) -> None:
        assignment_id, route = self._openrouter_assignment()
        assignment, _ = pq._load_assignment(self.case, self.plan, assignment_id)
        slot = assignment["reviewer_slot"]
        prepared_route = mesh_adapter.PreparedRoute(
            slot_id=slot["slot_id"], endpoint="http://127.0.0.1:4400/v1/chat/completions",
            protocol="openai_chat", model=route["model_id"], model_alias="fixture-v2",
            underlying_lineage=slot["expected_model_family"], billing_class="LOCAL_ZERO",
            provider_id_label=route["provider_id"],
            provider_account_id_label=slot["expected_provider_account_id"],
            harness_id=slot["expected_harness_id"], carrier_id_label=route["carrier_id"],
            timeout_seconds=5.0, credential_env=None,
            billing_evidence_label="CONFIGURED_ZERO_CLASS_NOT_BILLING_ATTESTATION")
        prepared = mesh_adapter._validate_request(
            self.case, self.case / "requests" / f"{assignment_id}.json",
            {slot["slot_id"]: prepared_route})
        self.assertEqual("v2", prepared.review_contract_version)
        review_input = json.loads(json.loads(prepared.outbound_body)["messages"][1]["content"])
        self.assertIn("concise_rationale", review_input["required_output"]["exact_fields"])
        semantic = semantic_v2(pq.sha256_file(self.source_file))
        raw = json.dumps({
            "id": "mesh-v2-fixture",
            "choices": [{"message": {"content": json.dumps(semantic)}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 2, "cost": 0}},
            separators=(",", ":")).encode("utf-8")
        normalized, _ = mesh_adapter._extract_response(
            raw, prepared.route, review_contract_version=prepared.review_contract_version)
        self.assertEqual(semantic, normalized)


    def test_manual_v2_import_reduce_and_synthesis_preserve_every_field(self) -> None:
        assignment_id, route = self._manual_assignment()
        semantic = semantic_v2(pq.sha256_file(self.source_file))
        raw_path = self.root / "manual-v2.json"
        raw_path.write_text(json.dumps(semantic, separators=(",", ":")), encoding="utf-8")
        receipt_path = self.root / "operator-receipt.json"
        receipt_path.write_text(
            json.dumps(
                {
                    "schema_id": "gen134.proof_quorum.operator_import_receipt.v1",
                    "assignment_id": assignment_id,
                    "raw_response_sha256": pq.sha256_file(raw_path),
                    "operator_id": "fixture-operator",
                    "observed_platform": route["platform_id"],
                    "observed_model_label": route["model_id"],
                    "captured_at_utc": "2026-08-05T03:00:00Z",
                    "attestation": "I_IMPORTED_THE_EXACT_RAW_RESPONSE",
                    "cryptographic_signature": None,
                },
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )

        imported = v2.import_review(
            case_dir=self.case,
            assignment_id=assignment_id,
            raw_response_path=raw_path,
            operator_receipt_path=receipt_path,
        )
        self.assertEqual(
            "HASH_BOUND_REVIEW_IMPORTED_ZERO_PROVIDER_IDENTITY_WEIGHT",
            imported["state"],
        )
        return_path = self.case / "returns" / f"{imported['return_id']}.json"
        returned = pq._read_json(return_path)
        self.assertEqual(pq.SCHEMA_ID_RETURN_V2, returned["schema_id"])
        for key, value in semantic.items():
            self.assertEqual(value, returned[key])

        v2.close_campaign(case_dir=self.case, close_reason="fixture complete")
        reduced = v2.reduce_v2(case_dir=self.case)
        self.assertEqual("REDUCED_HOLD", reduced["state"])
        issues = [
            json.loads(line)
            for line in (self.case / "issues.v2.jsonl").read_text(
                encoding="utf-8"
            ).splitlines()
            if line
        ]
        self.assertEqual(
            semantic["findings"][0]["recommended_action"],
            issues[0]["recommendation"],
        )

        synthesis = v2.render_synthesis(
            case_dir=self.case,
            synthesis_id="synthesis-v2-roundtrip",
            synthesizer={
                "platform_id": "fixture",
                "model_family": "fixture",
                "model_id": "fixture-v2",
                "transport_kind": "MANUAL_UI",
                "identity_mode": "UNKNOWN",
            },
        )
        request = pq._read_json(self.case / synthesis["request_path"])
        projected = request["review_projection"][0]
        for key, value in semantic.items():
            self.assertEqual(value, projected[key])

    def test_v2_schema_rejects_contradictory_pass_and_block_verdicts(self) -> None:
        contradictory_pass = semantic_v2(pq.sha256_file(self.source_file))
        contradictory_pass["verdict"] = "PASS"
        with self.assertRaisesRegex(pq.QuorumError, "schema rejection"):
            pq._parse_raw_semantic(
                json.dumps(contradictory_pass).encode("utf-8"),
                review_contract_version="v2",
            )

        contradictory_block = semantic_v2(pq.sha256_file(self.source_file))
        contradictory_block["verdict"] = "BLOCK"
        contradictory_block["findings"][0]["severity"] = "low"
        with self.assertRaisesRegex(pq.QuorumError, "schema rejection"):
            pq._parse_raw_semantic(
                json.dumps(contradictory_block).encode("utf-8"),
                review_contract_version="v2",
            )

    def test_v2_schema_rejects_whitespace_only_narrative_fields(self) -> None:
        fields = (
            ("concise_rationale",),
            ("limitations", 0),
            ("findings", 0, "title"),
            ("findings", 0, "claim"),
            ("findings", 0, "falsifier_or_test"),
            ("findings", 0, "recommended_action"),
            ("findings", 0, "limitations", 0),
            ("findings", 0, "evidence", 0, "excerpt"),
        )
        for path in fields:
            with self.subTest(path=path):
                value = semantic_v2(pq.sha256_file(self.source_file))
                cursor = value
                for key in path[:-1]:
                    cursor = cursor[key]
                cursor[path[-1]] = "   \t\n"
                with self.assertRaisesRegex(pq.QuorumError, "schema rejection"):
                    pq._parse_raw_semantic(
                        json.dumps(value).encode("utf-8"),
                        review_contract_version="v2",
                    )
if __name__ == "__main__":
    unittest.main()
