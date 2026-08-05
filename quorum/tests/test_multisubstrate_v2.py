from __future__ import annotations

import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import multisubstrate_v2 as v2
import proof_quorum as pq


class MultisubstrateV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = PROJECT_ROOT / f".test-v2-{uuid.uuid4().hex}"
        self.source = self.root / "source"
        self.source.mkdir(parents=True)
        (self.source / "PROOF.md").write_text("# Evidence-bound proof\n", encoding="utf-8")
        self.rubric = self.root / "rubric.md"
        self.rubric.write_text("Find correctness, evidence, and claim-boundary defects.\n", encoding="utf-8")
        self.case = self.root / "case"
        pq.bind_original(
            source_path=self.source,
            case_dir=self.case,
            artifact_id="v2-proof",
            rubric_path=self.rubric,
            entrypoints=["PROOF.md"],
            authoring_mode="human_with_agents",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.root)

    def _routes(self) -> list[dict[str, str]]:
        families = [
            ("openai", "gpt", "gpt-5.6"),
            ("anthropic", "claude", "claude-opus-5"),
            ("google", "gemini", "gemini-3"),
            ("nvidia", "nemotron", "nemotron-3"),
            ("inclusionai", "ling", "ling-3"),
            ("poolside", "laguna", "laguna-s-2.1"),
            ("cohere", "north", "north-mini-code"),
            ("google", "gemma", "gemma-4"),
        ]
        routes = []
        for index, (developer, family, model) in enumerate(families):
            routes.append(
                {
                    "slot_id": f"slot-{index}",
                    "provider_id": f"provider-{index}",
                    "provider_account_id": f"account-{index}",
                    "model_developer": developer,
                    "model_family": family,
                    "model_id": model,
                    "harness_id": f"manual-{index}",
                    "carrier_id": f"fresh-session-{index}",
                    "transport_kind": "MANUAL_UI",
                    "platform_id": f"platform-{index}",
                    "gateway_id": f"gateway-{index}",
                    "fault_domain_id": f"domain-{index}",
                    "evidence_mode": "OPERATOR_UI_OBSERVED",
                    "cost_class": "marginal-zero-unverified",
                }
            )
        return routes

    def _plan(self) -> dict:
        v2.plan_multisubstrate(case_dir=self.case, routes=self._routes())
        return json.loads((self.case / "campaign_plan.json").read_text(encoding="utf-8"))

    def _raw(self, index: int, *, finding: bool = False) -> Path:
        findings = []
        verdict = "PASS"
        if finding:
            verdict = "REVISE"
            findings = [
                {
                    "finding_id": "finding-manual-high",
                    "category": "evidence",
                    "severity": "high",
                    "title": "Runtime claim is not bound",
                    "claim": "The proof does not contain a runtime receipt.",
                    "evidence": [
                        {
                            "kind": "claim",
                            "path": "PROOF.md",
                            "line_start": 1,
                            "line_end": 1,
                            "sha256": None,
                            "test_id": None,
                            "excerpt": "Evidence-bound proof",
                        }
                    ],
                    "recommendation": "Add a held-out runtime receipt or narrow the claim.",
                }
            ]
        payload = {
            "verdict": verdict,
            "findings": findings,
            "confidence": 0.8,
            "limitations": ["No code was executed."],
            "abstention_reason": None,
        }
        path = self.root / f"raw-{index}.json"
        path.write_bytes(pq.canonical_json_bytes(payload))
        return path

    def _operator_receipt(
        self,
        *,
        assignment_id: str,
        raw_response_path: Path,
        index: int,
        observed_model_label: str,
    ) -> Path:
        receipt = {
            "schema_id": "gen134.proof_quorum.operator_import_receipt.v1",
            "assignment_id": assignment_id,
            "raw_response_sha256": pq.sha256_file(raw_response_path),
            "operator_id": "operator-held-out-test",
            "observed_platform": f"platform-{index}",
            "observed_model_label": observed_model_label,
            "captured_at_utc": f"2026-08-04T23:00:{index:02d}Z",
            "attestation": "I_IMPORTED_THE_EXACT_RAW_RESPONSE",
            "cryptographic_signature": None,
        }
        pq._validate_schema(receipt, "operator-import-receipt.schema.json")
        path = self.root / f"operator-receipt-{index}.json"
        path.write_bytes(pq.canonical_json_bytes(receipt) + b"\n")
        return path

    def _persisted_import_artifacts(self) -> list[str]:
        artifacts: list[str] = []
        for directory_name in ("returns", "raw", "imports"):
            directory = self.case / directory_name
            if directory.is_dir():
                artifacts.extend(
                    path.relative_to(self.case).as_posix()
                    for path in directory.rglob("*")
                    if path.is_file()
                )
        return sorted(artifacts)

    def _direct_review_return(
        self,
        *,
        plan: dict,
        row: dict,
        raw_response_path: Path,
        return_id: str,
    ) -> dict:
        semantic = json.loads(raw_response_path.read_text(encoding="utf-8"))
        route = row["route"]
        document = {
            "schema_id": pq.SCHEMA_ID_RETURN,
            "run_id": plan["run_id"],
            "return_id": return_id,
            "assignment_id": row["assignment_id"],
            "received_at_utc": "2026-08-04T23:30:00Z",
            "bindings": {
                **plan["bindings"],
                "assignment_sha256": row["assignment_sha256"],
            },
            "reviewer": {
                "provider_id": route["provider_id"],
                "provider_account_id": route["provider_account_id"],
                "model_family": route["model_family"],
                "model_id": route["model_id"],
                "model_version": None,
                "harness_id": route["harness_id"],
                "carrier_id": route["carrier_id"],
                "carrier_identity": {
                    "mode": "UNKNOWN",
                    "evidence_source": "none",
                    "evidence_sha256": None,
                },
            },
            "response": {
                "provider_request_id": None,
                "provider_response_id": None,
                "raw_response_path": f"raw/{return_id}.json",
                "raw_response_sha256": pq.sha256_file(raw_response_path),
                "normalized_payload_sha256": pq.sha256_json(semantic),
                "finish_reason": "unknown",
                "input_tokens": None,
                "output_tokens": None,
                "cost_usd": 0,
            },
            **semantic,
            "eligible_for_quorum": False,
        }
        stamped = pq.stamp_document(document)
        pq._validate_return_bindings(self.case, plan, stamped, raw_response_path.read_bytes())
        return stamped

    def _import_all(self, plan: dict) -> None:
        for index, row in enumerate(plan["assignments"]):
            raw_response_path = self._raw(index, finding=index == 0)
            operator_receipt_path = self._operator_receipt(
                assignment_id=row["assignment_id"],
                raw_response_path=raw_response_path,
                index=index,
                observed_model_label=row["route"]["model_id"],
            )
            v2.import_review(
                case_dir=self.case,
                assignment_id=row["assignment_id"],
                raw_response_path=raw_response_path,
                identity_mode="OPERATOR_IMPORTED",
                source_label=f"operator-copy-{index}",
                operator_receipt_path=operator_receipt_path,
            )

    def test_eight_manual_lineages_pass_attributed_gate_but_not_provider_gate(self) -> None:
        plan = self._plan()
        first = plan["assignments"][0]["assignment_id"]
        packet = v2.export_handoff(case_dir=self.case, assignment_id=first)
        self.assertEqual("HANDOFF_EXPORTED_NOT_SENT", packet["state"])
        self.assertTrue((self.case / packet["bundle_path"]).is_file())
        self._import_all(plan)
        v2.close_campaign(case_dir=self.case, close_reason="held-out test collection complete")
        first_reduce = v2.reduce_v2(case_dir=self.case)
        before = (self.case / "quorum_receipt.v2.json").read_bytes()
        second_reduce = v2.reduce_v2(case_dir=self.case)
        self.assertEqual(before, (self.case / "quorum_receipt.v2.json").read_bytes())
        self.assertEqual(8, first_reduce["hash_bound_reviews"])
        self.assertEqual(8, first_reduce["attributed_distinct_lineages"])
        self.assertEqual(0, first_reduce["provider_receipt_bound_lineages"])
        self.assertEqual("PASS", first_reduce["gates"]["attributed_family_panel"]["status"])
        self.assertEqual("HOLD", first_reduce["gates"]["provider_receipt_panel"]["status"])
        self.assertEqual("FAIL", first_reduce["gates"]["quality"]["status"])
        self.assertEqual(first_reduce["quorum_receipt_v2_sha256"], second_reduce["quorum_receipt_v2_sha256"])
        issues = (self.case / "issues.v2.jsonl").read_text(encoding="utf-8")
        self.assertIn("Runtime claim is not bound", issues)

    def test_closed_campaign_rejects_late_manual_import(self) -> None:
        plan = self._plan()
        row = plan["assignments"][0]
        raw_response_path = self._raw(0)
        operator_receipt_path = self._operator_receipt(
            assignment_id=row["assignment_id"],
            raw_response_path=raw_response_path,
            index=0,
            observed_model_label=row["route"]["model_id"],
        )
        v2.close_campaign(case_dir=self.case, close_reason="close before returns")
        with self.assertRaisesRegex(pq.QuorumError, "closed"):
            v2.import_review(
                case_dir=self.case,
                assignment_id=row["assignment_id"],
                raw_response_path=raw_response_path,
                identity_mode="OPERATOR_IMPORTED",
                operator_receipt_path=operator_receipt_path,
            )

    def test_operator_import_without_receipt_fails_with_zero_persisted_artifacts(self) -> None:
        plan = self._plan()
        row = plan["assignments"][0]
        raw_response_path = self._raw(0)
        before = self._persisted_import_artifacts()
        self.assertEqual([], before)

        with self.assertRaisesRegex(
            pq.QuorumError,
            "OPERATOR_IMPORTED requires a separately supplied operator_receipt_path",
        ):
            v2.import_review(
                case_dir=self.case,
                assignment_id=row["assignment_id"],
                raw_response_path=raw_response_path,
                identity_mode="OPERATOR_IMPORTED",
                source_label="operator-copy-missing-receipt",
            )

        self.assertEqual(before, self._persisted_import_artifacts())

    def test_direct_core_ingest_after_close_fails_with_zero_persisted_artifacts(self) -> None:
        plan = self._plan()
        row = plan["assignments"][0]
        raw_response_path = self._raw(0)
        review_return = self._direct_review_return(
            plan=plan,
            row=row,
            raw_response_path=raw_response_path,
            return_id="return-direct-post-close",
        )
        v2.close_campaign(case_dir=self.case, close_reason="close before direct core ingress")
        before = self._persisted_import_artifacts()
        self.assertEqual([], before)

        with self.assertRaisesRegex(pq.QuorumError, "closed"):
            pq.ingest_review(
                case_dir=self.case,
                review_return=review_return,
                raw_response_path=raw_response_path,
            )

        self.assertEqual(before, self._persisted_import_artifacts())

    def test_same_id_post_close_mutation_breaks_exact_collection_snapshot(self) -> None:
        plan = self._plan()
        row = plan["assignments"][0]
        raw_response_path = self._raw(0)
        operator_receipt_path = self._operator_receipt(
            assignment_id=row["assignment_id"],
            raw_response_path=raw_response_path,
            index=0,
            observed_model_label=row["route"]["model_id"],
        )
        imported = v2.import_review(
            case_dir=self.case,
            assignment_id=row["assignment_id"],
            raw_response_path=raw_response_path,
            identity_mode="OPERATOR_IMPORTED",
            source_label="operator-copy-before-close",
            operator_receipt_path=operator_receipt_path,
        )
        v2.close_campaign(case_dir=self.case, close_reason="freeze exact collected bytes")

        return_id = imported["return_id"]
        persisted_raw = self.case / "raw" / f"{return_id}.json"
        persisted_return = self.case / "returns" / f"{return_id}.json"
        semantic = json.loads(persisted_raw.read_text(encoding="utf-8"))
        semantic["confidence"] = 0.7
        mutated_raw = pq.canonical_json_bytes(semantic)
        persisted_raw.write_bytes(mutated_raw)

        document = json.loads(persisted_return.read_text(encoding="utf-8"))
        document["confidence"] = 0.7
        document["response"]["raw_response_sha256"] = pq.sha256_bytes(mutated_raw)
        document["response"]["normalized_payload_sha256"] = pq.sha256_json(semantic)
        document.pop("stamp")
        mutated_return = pq.stamp_document(document)
        persisted_return.write_bytes(pq.canonical_json_bytes(mutated_return) + b"\n")

        valid, invalid = pq._valid_ingested_returns(self.case, plan)
        self.assertEqual(1, len(valid))
        self.assertEqual([], invalid)
        with self.assertRaisesRegex(pq.QuorumError, "closed campaign collection bytes changed"):
            v2.reduce_v2(case_dir=self.case)

    def test_synthesis_must_preserve_every_issue_and_adds_zero_votes(self) -> None:
        plan = self._plan()
        self._import_all(plan)
        v2.close_campaign(case_dir=self.case, close_reason="ready for synthesis")
        reduced = v2.reduce_v2(case_dir=self.case)
        synth = {
            "platform_id": "claude-desktop",
            "model_family": "claude",
            "model_id": "claude-opus-5",
            "transport_kind": "MANUAL_UI",
            "identity_mode": "OPERATOR_IMPORTED",
        }
        v2.render_synthesis(case_dir=self.case, synthesis_id="opus5-synthesis", synthesizer=synth)
        bad = {
            "summary": "No issues retained.",
            "issue_assessments": [],
            "cross_cutting_risks": [],
            "limitations": ["Manual UI identity."],
            "recommended_next_action": "Revise.",
        }
        bad_path = self.root / "bad-synth.json"
        bad_path.write_bytes(pq.canonical_json_bytes(bad))
        with self.assertRaisesRegex(pq.QuorumError, "omitted"):
            v2.ingest_synthesis(case_dir=self.case, synthesis_id="opus5-synthesis", raw_response_path=bad_path)
        receipt = json.loads((self.case / "quorum_receipt.v2.json").read_text(encoding="utf-8"))
        issue_id = receipt["issue_ledger"]["open_issue_ids"][0]
        good = {
            "summary": "The runtime evidence issue remains open.",
            "issue_assessments": [
                {
                    "issue_id": issue_id,
                    "recommendation": "ADDRESS",
                    "rationale": "The evidence gap is material.",
                    "proposed_change": "Add a receipt or narrow the claim.",
                }
            ],
            "cross_cutting_risks": ["Manual reviewer identity is operator-attributed."],
            "limitations": ["Synthesis is not an independent review vote."],
            "recommended_next_action": "Record a human disposition.",
        }
        good_path = self.root / "good-synth.json"
        good_path.write_bytes(pq.canonical_json_bytes(good))
        result = v2.ingest_synthesis(case_dir=self.case, synthesis_id="opus5-synthesis", raw_response_path=good_path)
        status = v2.campaign_status(case_dir=self.case)
        self.assertEqual("SYNTHESIS_INGESTED_NOT_A_VOTE", result["state"])
        self.assertEqual(0, result["review_vote_weight"])
        self.assertEqual(8, status["hash_bound_reviews"])
        self.assertEqual(1, status["synthesis_returns"])
        self.assertEqual(0, reduced["provider_receipt_bound_lineages"])

    def test_v2_revision_replay_and_lineage_use_v2_evidence(self) -> None:
        plan = self._plan()
        self._import_all(plan)
        v2.close_campaign(case_dir=self.case, close_reason="bridge e2e")
        v2.reduce_v2(case_dir=self.case)
        receipt = json.loads((self.case / "quorum_receipt.v2.json").read_text(encoding="utf-8"))
        issue_id = receipt["issue_ledger"]["open_issue_ids"][0]
        synth = {
            "platform_id": "claude-desktop",
            "model_family": "claude",
            "model_id": "claude-opus-5",
            "transport_kind": "MANUAL_UI",
            "identity_mode": "OPERATOR_IMPORTED",
        }
        v2.render_synthesis(case_dir=self.case, synthesis_id="bridge-synthesis", synthesizer=synth)
        synthesis_payload = {
            "summary": "The issue remains explicit.",
            "issue_assessments": [{
                "issue_id": issue_id,
                "recommendation": "RISK_ACCEPT",
                "rationale": "Held for an operator decision.",
                "proposed_change": "Narrow the claim.",
            }],
            "cross_cutting_risks": ["No runtime execution."],
            "limitations": ["Synthesis is not a vote."],
            "recommended_next_action": "Record the disposition.",
        }
        synth_path = self.root / "bridge-synthesis.json"
        synth_path.write_bytes(pq.canonical_json_bytes(synthesis_payload))
        v2.ingest_synthesis(
            case_dir=self.case,
            synthesis_id="bridge-synthesis",
            raw_response_path=synth_path,
        )
        revised = self.root / "revised"
        shutil.copytree(self.source, revised)
        (revised / "PROOF.md").write_text("# Evidence-bound proof\n\nRuntime remains unclaimed.\n", encoding="utf-8")
        dispositions = {
            issue_id: {
                "status": "risk_accepted",
                "reason": "The public claim is narrowed while runtime remains held.",
                "changed_paths": ["PROOF.md"],
                "verification_test_ids": ["offline-binding-replay"],
            }
        }
        with self.assertRaisesRegex(pq.QuorumError, "revision_author"):
            pq.freeze_revision(
                case_dir=self.case,
                revised_source_path=revised,
                dispositions=dispositions,
            )
        frozen = pq.freeze_revision(
            case_dir=self.case,
            revised_source_path=revised,
            dispositions=dispositions,
            revision_author={
                "actor_id": "operator-held-out-test",
                "actor_kind": "human_operator",
                "identity_mode": "operator_attested",
            },
        )
        self.assertEqual("REVISION_FROZEN_NOT_RUNTIME_VERIFIED", frozen["state"])
        revision = json.loads((self.case / "revision" / "revision_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual("v2", revision["bindings"]["review_evidence_generation"])
        self.assertEqual("quorum_receipt.v2.json", revision["bindings"]["quorum_receipt_path"])
        self.assertEqual("issues.v2.jsonl", revision["bindings"]["issue_ledger_path"])
        self.assertEqual("RISK_ACCEPTED", revision["issue_dispositions"][0]["disposition"])
        verified = pq.verify_revision(case_dir=self.case)
        self.assertEqual("HOLD_OFFLINE_BINDING_REPLAY_RUNTIME_AND_HUMAN_UNKNOWN", verified["state"])
        lineage = v2.freeze_lineage(case_dir=self.case)
        self.assertEqual("HOLD_RUNTIME_HUMAN_AND_HELDOUT_REVIEW", lineage["state"])

    def test_caller_prompt_is_bound_through_plan_assignment_and_request(self) -> None:
        prompt_a = "Adversarially review the exact capsule for unsupported runtime and commercial claims.\n"
        prompt_b = "Adversarially review the exact capsule for path escape and credential risks.\n"

        result_a = v2.execute_v2(
            "plan_multisubstrate",
            self.case,
            {"routes": self._routes(), "prompt": prompt_a},
        )
        plan_a = json.loads((self.case / "campaign_plan.json").read_text(encoding="utf-8"))
        transport_a = json.loads((self.case / "transport_manifest.v2.json").read_text(encoding="utf-8"))
        row_a = plan_a["assignments"][0]
        assignment_a = json.loads(
            (self.case / row_a["assignment_path"]).read_text(encoding="utf-8")
        )
        rendered_a = pq.render_request(
            case_dir=self.case,
            assignment_id=row_a["assignment_id"],
        )
        request_path_a = self.case / rendered_a["request_path"]
        request_a = json.loads(request_path_a.read_text(encoding="utf-8"))
        expected_a = pq.sha256_bytes(prompt_a.encode("utf-8"))

        self.assertEqual("MULTISUBSTRATE_CAMPAIGN_PLANNED_NOT_DISPATCHED", result_a["state"])
        self.assertEqual(prompt_a.encode("utf-8"), (self.case / "control" / "review_prompt.txt").read_bytes())
        self.assertEqual(expected_a, plan_a["bindings"]["prompt_sha256"])
        self.assertEqual(expected_a, assignment_a["bindings"]["prompt_sha256"])
        self.assertEqual(expected_a, request_a["prompt"]["sha256"])
        self.assertEqual(prompt_a, request_a["prompt"]["text"])
        self.assertEqual(expected_a, transport_a["prompt_sha256"])
        self.assertEqual("CALLER_BOUND", transport_a["prompt_source"])

        case_b = self.root / "case-b"
        pq.bind_original(
            source_path=self.source,
            case_dir=case_b,
            artifact_id="v2-proof",
            rubric_path=self.rubric,
            entrypoints=["PROOF.md"],
            authoring_mode="human_with_agents",
        )
        v2.plan_multisubstrate(case_dir=case_b, routes=self._routes(), prompt=prompt_b)
        plan_b = json.loads((case_b / "campaign_plan.json").read_text(encoding="utf-8"))
        row_b = plan_b["assignments"][0]
        assignment_b = json.loads((case_b / row_b["assignment_path"]).read_text(encoding="utf-8"))
        rendered_b = pq.render_request(case_dir=case_b, assignment_id=row_b["assignment_id"])
        request_path_b = case_b / rendered_b["request_path"]
        request_b = json.loads(request_path_b.read_text(encoding="utf-8"))
        expected_b = pq.sha256_bytes(prompt_b.encode("utf-8"))

        self.assertEqual(plan_a["bindings"]["artifact_content_sha256"], plan_b["bindings"]["artifact_content_sha256"])
        self.assertNotEqual(expected_a, expected_b)
        self.assertEqual(expected_b, plan_b["bindings"]["prompt_sha256"])
        self.assertEqual(expected_b, assignment_b["bindings"]["prompt_sha256"])
        self.assertEqual(expected_b, request_b["prompt"]["sha256"])
        self.assertEqual(prompt_b, request_b["prompt"]["text"])
        self.assertNotEqual(row_a["assignment_sha256"], row_b["assignment_sha256"])
        self.assertNotEqual(pq.sha256_file(request_path_a), pq.sha256_file(request_path_b))

    def test_deepseek_qwen_alias_collapses_to_qwen(self) -> None:
        self.assertEqual(
            "alibaba:qwen",
            v2._canonical_family("deepseek", "deepseek", "deepseek-r1-distill-qwen"),
        )


if __name__ == "__main__":
    unittest.main()
