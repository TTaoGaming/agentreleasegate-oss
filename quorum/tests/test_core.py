from __future__ import annotations

import asyncio
import copy
import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import proof_quorum as pq


class ProofQuorumCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = PROJECT_ROOT / f".test-{uuid.uuid4().hex}"
        self.root.mkdir()
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "artifact.py").write_text("def value():\n    return 1\n", encoding="utf-8")
        (self.source / "PROOF.md").write_text("# Candidate proof\n", encoding="utf-8")
        self.rubric = self.root / "rubric.md"
        self.rubric.write_text("Check correctness, evidence, safety, and claim boundaries.\n", encoding="utf-8")
        self.case = self.root / "case"
        pq.bind_original(
            source_path=self.source,
            case_dir=self.case,
            artifact_id="candidate-proof",
            rubric_path=self.rubric,
            entrypoints=["artifact.py", "PROOF.md"],
            authoring_mode="human_with_agents",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.root)

    def _routes(self, count: int, *, same_family: bool = False) -> list[dict[str, str]]:
        routes = []
        for index in range(count):
            family = "one-family" if same_family else f"family-{index}"
            routes.append(
                {
                    "slot_id": f"slot-{index}",
                    "provider_id": f"provider-{index}",
                    "provider_account_id": f"account-{index}",
                    "model_family": family,
                    "model_id": f"{family}-model-{index}",
                    "harness_id": f"harness-{index}",
                    "carrier_id": f"carrier-{index}",
                }
            )
        return routes

    def _plan(self, count: int, *, same_family: bool = False, minimum: int | None = None) -> dict:
        pq.plan_campaign(
            case_dir=self.case,
            routes=self._routes(count, same_family=same_family),
            min_distinct_model_families=minimum if minimum is not None else count,
            min_distinct_provider_accounts=min(3, count),
        )
        return json.loads((self.case / "campaign_plan.json").read_text(encoding="utf-8"))

    def _finding(self, suffix: str = "one", severity: str = "medium") -> dict:
        return {
            "finding_id": f"finding-{suffix}",
            "category": "evidence",
            "severity": severity,
            "title": "Runtime evidence is missing",
            "claim": "The artifact has no bound external runtime receipt.",
            "evidence": [
                {
                    "kind": "claim",
                    "path": "PROOF.md",
                    "line_start": 1,
                    "line_end": 1,
                    "sha256": None,
                    "test_id": None,
                    "excerpt": "Candidate proof",
                }
            ],
            "recommendation": "Add a separately bound runtime replay receipt.",
        }

    def _return(
        self,
        plan: dict,
        index: int,
        *,
        verdict: str = "PASS",
        findings: list[dict] | None = None,
        identity_mode: str = "PROVIDER_RECEIPT_BOUND",
    ):
        record = plan["assignments"][index]
        assignment = json.loads((self.case / record["assignment_path"]).read_text(encoding="utf-8"))
        route = record["route"]
        return_id = f"return-{index}"
        semantic = {
            "verdict": verdict,
            "findings": list(findings or []),
            "confidence": 0.8,
            "limitations": ["No artifact code was executed."],
            "abstention_reason": None,
        }
        raw_path = self.root / f"raw-input-{index}.json"
        raw_bytes = pq.canonical_json_bytes(semantic)
        raw_path.write_bytes(raw_bytes)
        document = {
            "schema_id": pq.SCHEMA_ID_RETURN,
            "run_id": plan["run_id"],
            "return_id": return_id,
            "assignment_id": assignment["assignment_id"],
            "received_at_utc": pq.utc_now(),
            "bindings": {
                **plan["bindings"],
                "assignment_sha256": record["assignment_sha256"],
            },
            "reviewer": {
                "provider_id": route["provider_id"],
                "provider_account_id": route["provider_account_id"],
                "model_family": route["model_family"],
                "model_id": route["model_id"],
                "model_version": "test-version",
                "harness_id": route["harness_id"],
                "carrier_id": route["carrier_id"],
                "carrier_identity": {
                    "mode": identity_mode,
                    "evidence_source": (
                        "provider_response_metadata"
                        if identity_mode == "PROVIDER_RECEIPT_BOUND"
                        else "harness_runtime_metadata"
                    ),
                    "evidence_sha256": pq.sha256_bytes(f"metadata-{index}".encode()),
                },
            },
            "response": {
                "provider_request_id": f"request-{index}",
                "provider_response_id": f"response-{index}",
                "raw_response_path": f"raw/{return_id}.json",
                "raw_response_sha256": pq.sha256_bytes(raw_bytes),
                "normalized_payload_sha256": pq.sha256_json(semantic),
                "finish_reason": "stop",
                "input_tokens": 10,
                "output_tokens": 20,
                "cost_usd": 0,
            },
            "verdict": verdict,
            "findings": semantic["findings"],
            "confidence": semantic["confidence"],
            "limitations": semantic["limitations"],
            "abstention_reason": None,
            "eligible_for_quorum": True,
        }
        return pq.stamp_document(document), raw_path

    def _ingest(
        self,
        plan: dict,
        index: int,
        *,
        verdict: str = "PASS",
        findings: list[dict] | None = None,
        identity_mode: str = "HARNESS_OBSERVED",
    ):
        document, raw_path = self._return(
            plan,
            index,
            verdict=verdict,
            findings=findings,
            identity_mode=identity_mode,
        )
        return pq.ingest_review(case_dir=self.case, review_return=document, raw_response_path=raw_path)

    def _case_fingerprint(self) -> dict[str, str]:
        return {
            path.relative_to(self.case).as_posix(): pq.sha256_file(path)
            for path in self.case.rglob("*")
            if path.is_file()
        }

    def test_wrong_artifact_hash_has_zero_persistent_effects(self) -> None:
        plan = self._plan(1)
        document, raw_path = self._return(plan, 0)
        document["bindings"]["artifact_content_sha256"] = "f" * 64
        document = pq.stamp_document(document)
        before = self._case_fingerprint()
        with self.assertRaisesRegex(pq.QuorumError, "artifact_content_sha256"):
            pq.ingest_review(case_dir=self.case, review_return=document, raw_response_path=raw_path)
        self.assertEqual(before, self._case_fingerprint())

    def test_eight_aliases_of_one_family_count_as_one(self) -> None:
        plan = self._plan(8, same_family=True, minimum=8)
        for index in range(8):
            self._ingest(plan, index)
        result = pq.reduce(case_dir=self.case)
        self.assertEqual(0, result["strict_distinct_model_families"])
        self.assertEqual(1, result["declared_distinct_model_families"])
        self.assertEqual("HOLD", result["gates"]["diversity"]["status"])

    def test_harness_observed_counts_declared_family_only(self) -> None:
        plan = self._plan(8, minimum=8)
        for index in range(8):
            self._ingest(plan, index, identity_mode="HARNESS_OBSERVED")
        result = pq.reduce(case_dir=self.case)
        receipt = json.loads((self.case / "quorum_receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(8, result["declared_distinct_model_families"])
        self.assertEqual(0, result["strict_distinct_model_families"])
        self.assertEqual(8, receipt["input_summary"]["harness_observed_returns"])
        self.assertEqual([], receipt["strict_independent_subset"])
        self.assertEqual("HOLD", receipt["gates"]["diversity"]["status"])

    def test_seven_returns_plus_one_timeout_holds(self) -> None:
        plan = self._plan(8, minimum=8)
        for index in range(7):
            self._ingest(plan, index)
        result = pq.reduce(case_dir=self.case)
        self.assertEqual(0, result["strict_distinct_model_families"])
        self.assertEqual(7, result["declared_distinct_model_families"])
        self.assertEqual(1, result["missing_assignments"])
        self.assertEqual("HOLD", result["gates"]["diversity"]["status"])

    def test_malformed_and_missing_raw_are_not_counted(self) -> None:
        plan = self._plan(1)
        document, raw_path = self._return(plan, 0)
        malformed = copy.deepcopy(document)
        malformed.pop("verdict")
        malformed = pq.stamp_document(malformed)
        with self.assertRaises(pq.QuorumError):
            pq.ingest_review(case_dir=self.case, review_return=malformed, raw_response_path=raw_path)
        pq.ingest_review(case_dir=self.case, review_return=document, raw_response_path=raw_path)
        (self.case / "raw" / "return-0.json").unlink()
        result = pq.reduce(case_dir=self.case)
        self.assertEqual(0, result["valid_structured_returns"])
        receipt = json.loads((self.case / "quorum_receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(1, receipt["input_summary"]["rejected_returns"])

    def test_dissent_is_preserved_not_majority_erased(self) -> None:
        plan = self._plan(2, minimum=2)
        self._ingest(plan, 0, verdict="PASS")
        self._ingest(plan, 1, verdict="REVISE", findings=[self._finding()])
        result = pq.reduce(case_dir=self.case)
        self.assertTrue(result["dissent_present"])
        receipt = json.loads((self.case / "quorum_receipt.json").read_text(encoding="utf-8"))
        admitted_verdicts = {
            row["return_id"]: row["verdict"] for row in receipt["admitted_returns"]
        }
        self.assertEqual({"return-0": "PASS", "return-1": "REVISE"}, admitted_verdicts)

    def test_tree_mutation_changes_hash_and_status_andons(self) -> None:
        manifest = json.loads((self.case / "artifact_manifest.json").read_text(encoding="utf-8"))
        before = manifest["artifact"]["content_sha256"]
        (self.case / "original" / "v0.1" / "artifact.py").write_text("def value():\n    return 2\n", encoding="utf-8")
        after = pq.tree_manifest(self.case / "original" / "v0.1")["content_sha256"]
        self.assertNotEqual(before, after)
        self.assertEqual("ANDON", pq.status(case_dir=self.case)["state"])

    def test_revision_requires_total_issue_dispositions_and_replays(self) -> None:
        plan = self._plan(1)
        self._ingest(plan, 0, verdict="REVISE", findings=[self._finding()])
        pq.reduce(case_dir=self.case)
        revised = self.root / "revised-source"
        revised.mkdir()
        (revised / "artifact.py").write_text("def value():\n    return 1\n", encoding="utf-8")
        (revised / "PROOF.md").write_text("# Candidate proof\n\nRuntime receipt remains deferred.\n", encoding="utf-8")
        with self.assertRaisesRegex(pq.QuorumError, "disposition mismatch"):
            pq.freeze_revision(case_dir=self.case, revised_source_path=revised, dispositions={})
        receipt = json.loads((self.case / "quorum_receipt.json").read_text(encoding="utf-8"))
        issue_event = json.loads((self.case / "issues.jsonl").read_text(encoding="utf-8").splitlines()[0])
        issue_id = issue_event["issue_id"]
        pq.freeze_revision(
            case_dir=self.case,
            revised_source_path=revised,
            dispositions={
                issue_id: {
                    "status": "deferred",
                    "reason": "Requires the target runtime; claim remains explicitly bounded.",
                    "verification_receipt_ids": [],
                }
            },
        )
        verified = pq.verify_revision(case_dir=self.case)
        self.assertEqual(
            "HOLD_OFFLINE_BINDING_REPLAY_RUNTIME_AND_HUMAN_UNKNOWN",
            verified["state"],
        )

    def test_rfc8785_dependency_is_used_for_numeric_canonicalization(self) -> None:
        self.assertEqual(b'{"x":1}', pq.canonical_json_bytes({"x": 1.0}))

    def test_mcp_rejects_traversal_outside_root_and_secret_paths_without_writes(self) -> None:
        from mcp_server.server import CASE_ROOT, create_server

        server = create_server()
        case_id = f"security-{self.root.name}"
        case_path = CASE_ROOT / case_id
        self.assertFalse(case_path.exists())

        async def exercise_guards() -> None:
            await server.call_tool(
                "review_artifact_quorum",
                {
                    "operation": "bind_original",
                    "case_id": "../escape",
                    "arguments": {
                        "source_path": str(self.source),
                        "rubric_path": str(self.rubric),
                        "artifact_id": "escape",
                    },
                },
            )
            await server.call_tool(
                "review_artifact_quorum",
                {
                    "operation": "bind_original",
                    "case_id": case_id,
                    "arguments": {
                        "source_path": r"C:\\Windows\\win.ini",
                        "rubric_path": str(self.rubric),
                        "artifact_id": "outside",
                    },
                },
            )
            secret_source = self.root / "secret-source"
            secret_source.mkdir()
            (secret_source / ".env").write_text("DO_NOT_READ=1", encoding="utf-8")
            await server.call_tool(
                "review_artifact_quorum",
                {
                    "operation": "bind_original",
                    "case_id": case_id,
                    "arguments": {
                        "source_path": str(secret_source),
                        "rubric_path": str(self.rubric),
                        "artifact_id": "secret",
                    },
                },
            )

        asyncio.run(exercise_guards())
        self.assertFalse(case_path.exists())

    def test_mcp_exposes_exactly_one_tool(self) -> None:
        from mcp_server.server import create_server

        server = create_server()
        tools = asyncio.run(server.list_tools())
        self.assertEqual(["review_artifact_quorum"], [tool.name for tool in tools])


    def test_provider_labels_and_arbitrary_hex_never_receive_strict_weight(self) -> None:
        plan = self._plan(1)
        document, raw_path = self._return(plan, 0, identity_mode="PROVIDER_RECEIPT_BOUND")
        self.assertRegex(document["reviewer"]["carrier_identity"]["evidence_sha256"], r"^[a-f0-9]{64}$")
        admitted = pq.ingest_review(case_dir=self.case, review_return=document, raw_response_path=raw_path)
        self.assertEqual(0, admitted["strict_weight"])
        result = pq.reduce(case_dir=self.case)
        self.assertEqual(0, result["strict_distinct_model_families"])
        self.assertEqual("HOLD", result["gates"]["diversity"]["status"])

    def test_deepseek_qwen_and_llama_aliases_collapse_before_declared_count(self) -> None:
        routes = self._routes(4)
        aliases = (
            ("deepseek-r1-distill-qwen", "deepseek-r1-distill-qwen-32b"),
            ("qwen3", "qwen3:30b"),
            ("llama-3", "llama3.3:70b"),
            ("nemotron", "llama-3.1-nemotron"),
        )
        for route, (family, model) in zip(routes, aliases):
            route["model_family"] = family
            route["model_id"] = model
        pq.plan_campaign(
            case_dir=self.case,
            routes=routes,
            min_distinct_model_families=4,
            min_distinct_provider_accounts=3,
        )
        plan = json.loads((self.case / "campaign_plan.json").read_text(encoding="utf-8"))
        for index in range(4):
            self._ingest(plan, index, identity_mode="HARNESS_OBSERVED")
        result = pq.reduce(case_dir=self.case)
        self.assertEqual(2, result["declared_distinct_model_families"])
        self.assertEqual(0, result["strict_distinct_model_families"])
        self.assertEqual("HOLD", result["gates"]["diversity"]["status"])

    def test_provider_envelope_cannot_be_reconstructed_as_normalized_raw(self) -> None:
        plan = self._plan(1)
        document, raw_path = self._return(plan, 0, identity_mode="PROVIDER_RECEIPT_BOUND")
        envelope = pq.canonical_json_bytes({"id": "provider-response", "choices": [{"message": {"content": "{}"}}]})
        raw_path.write_bytes(envelope)
        document["response"]["raw_response_sha256"] = pq.sha256_bytes(envelope)
        document = pq.stamp_document(document)
        before = self._case_fingerprint()
        with self.assertRaisesRegex(pq.QuorumError, "five structured review fields"):
            pq.ingest_review(case_dir=self.case, review_return=document, raw_response_path=raw_path)
        self.assertEqual(before, self._case_fingerprint())


if __name__ == "__main__":
    unittest.main()
