from __future__ import annotations

import json
import os
import shutil
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import campaign_runner as runner
import campaign_report as reports
import openrouter_connector as connector
import multisubstrate_v2 as v2
import proof_quorum as pq


class CampaignRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = PROJECT_ROOT / f".test-campaign-{uuid.uuid4().hex}"
        self.root.mkdir()
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "PROOF.md").write_text("# Bound public proof\n", encoding="utf-8")
        self.case = self.root / "case"

    def tearDown(self) -> None:
        shutil.rmtree(self.root)

    def prepare(self, prompt: str = "Find falsifiable defects in this exact artifact.") -> dict:
        return runner.prepare_mesh_campaign(
            case_dir=self.case,
            source_path=self.source,
            artifact_id="campaign-runner-test",
            prompt=prompt,
            entrypoints=["PROOF.md"],
        )

    def fingerprint(self) -> dict[str, tuple[str, int]]:
        return {
            path.relative_to(self.case).as_posix(): (pq.sha256_file(path), path.stat().st_mtime_ns)
            for path in self.case.rglob("*") if path.is_file()
        }

    def test_prepare_is_atomic_complete_and_exact_replay_is_suppressed(self) -> None:
        first = self.prepare()
        before = self.fingerprint()
        second = self.prepare()
        self.assertEqual("MESH_CAMPAIGN_PREPARED_NOT_DISPATCHED", first["state"])
        self.assertEqual("SUPPRESSED_IDEMPOTENT", second["state"])
        self.assertEqual(9, first["configured"]["assignments"])
        self.assertEqual(0, first["effects"]["provider_calls"])
        self.assertEqual(before, self.fingerprint())
        plan = pq._load_plan(self.case)
        self.assertEqual("v2", plan["review_contract"]["version"])
        for row in plan["assignments"]:
            assignment = pq._read_json(self.case / row["assignment_path"])
            self.assertEqual(pq.SCHEMA_ID_ASSIGNMENT_V2, assignment["schema_id"])
            self.assertTrue((self.case / "handoffs" / row["assignment_id"] / "review_handoff.zip").is_file())
        verified = reports.verify_prepare_reports(
            self.case / "reports",
            case_dir=self.case,
        )
        self.assertEqual("PREPARED_WHOLE_CASE_VERIFIED", verified["state"])

        extra = self.case / "unbound-extra.txt"
        extra.write_text("must fail replay\n", encoding="utf-8")
        with self.assertRaisesRegex(pq.QuorumError, "exact output inventory changed"):
            self.prepare()
        extra.unlink()

        moved = self.root / "moved-case"
        shutil.copytree(self.case, moved)
        with self.assertRaisesRegex(pq.QuorumError, "case_dir binding mismatch"):
            runner.prepare_mesh_campaign(
                case_dir=moved,
                source_path=self.source,
                artifact_id="campaign-runner-test",
                prompt="Find falsifiable defects in this exact artifact.",
                entrypoints=["PROOF.md"],
            )

    def test_full_openrouter_preflight_is_exact_verified_extension(self) -> None:
        self.prepare()
        original = self.fingerprint()
        with patch.dict(
            os.environ,
            {"GEN134_OPENROUTER_ACCOUNT_PSEUDONYM": "openrouter.test.primary"},
        ):
            check = connector.preflight(case_dir=self.case)
        self.assertEqual("PREFLIGHT_PASS_AUTHORIZATION_REQUIRED", check["state"])
        self.assertEqual(6, len(check["assignments"]))
        self.assertEqual(13, len(list((self.case / "dispatch").rglob("*.*"))))
        after = self.fingerprint()
        for path, identity in original.items():
            self.assertEqual(identity, after[path])
        self.assertEqual("SUPPRESSED_IDEMPOTENT", self.prepare()["state"])
        self.assertEqual(
            "PREPARED_WHOLE_CASE_VERIFIED",
            reports.verify_prepare_reports(
                self.case / "reports", case_dir=self.case
            )["state"],
        )

        request_path = self.case / check["assignments"][0]["request_body_path"]
        request_bytes = request_path.read_bytes()
        request_path.write_bytes(request_bytes + b" ")
        with self.assertRaisesRegex(pq.QuorumError, "exact output inventory changed"):
            self.prepare()
        request_path.write_bytes(request_bytes)

        rogue = self.case / "dispatch" / "rogue.json"
        rogue.write_text("{}\n", encoding="utf-8")
        with self.assertRaisesRegex(pq.QuorumError, "exact output inventory changed"):
            self.prepare()
    def test_changed_input_conflicts_and_failed_export_leaves_no_final_case(self) -> None:
        self.prepare()
        before = self.fingerprint()
        with self.assertRaisesRegex(pq.QuorumError, "changed campaign input"):
            self.prepare(prompt="A materially changed prompt.")
        self.assertEqual(before, self.fingerprint())

        second_case = self.root / "failed-case"
        with patch.object(v2, "export_handoff", side_effect=pq.QuorumError("injected export failure")):
            with self.assertRaisesRegex(pq.QuorumError, "injected export failure"):
                runner.prepare_mesh_campaign(
                    case_dir=second_case,
                    source_path=self.source,
                    artifact_id="campaign-runner-failure-test",
                    prompt="Find falsifiable defects.",
                    entrypoints=["PROOF.md"],
                )
        self.assertFalse(second_case.exists())
        self.assertEqual([], list(self.root.glob(".pq-*")))
        third_case = self.root / "failed-report-case"
        with patch.object(
            reports,
            "write_prepare_reports",
            side_effect=reports.CampaignReportError("injected report failure"),
        ):
            with self.assertRaisesRegex(
                reports.CampaignReportError,
                "injected report failure",
            ):
                runner.prepare_mesh_campaign(
                    case_dir=third_case,
                    source_path=self.source,
                    artifact_id="campaign-runner-report-failure-test",
                    prompt="Find falsifiable defects.",
                    entrypoints=["PROOF.md"],
                )
        self.assertFalse(third_case.exists())
        self.assertEqual([], list(self.root.glob(".pq-*")))

    def test_public_input_contract_and_route_guards_fail_closed(self) -> None:
        secret_dir = self.source / "provider_credentials"
        secret_dir.mkdir()
        (secret_dir / ".env").write_text("DO_NOT_READ=fixture\n", encoding="utf-8")
        with self.assertRaisesRegex(pq.QuorumError, "secret or credential"):
            self.prepare()
        self.assertFalse(self.case.exists())
        shutil.rmtree(secret_dir)

        rubric = pq._read_json(runner.DEFAULT_RUBRIC)
        rubric["return_contract"]["required_fields"] = rubric[
            "return_contract"
        ]["required_fields"][:-1]
        semantic_schema = pq._read_json(
            pq.SCHEMA_ROOT / "semantic-review-output.v2.schema.json"
        )
        return_schema = pq._read_json(
            pq.SCHEMA_ROOT / "review-return.v2.schema.json"
        )
        with self.assertRaisesRegex(pq.QuorumError, "rubric and semantic schema"):
            runner._validate_rubric_contract(
                rubric,
                semantic_schema,
                return_schema,
            )

        drifted_return = json.loads(json.dumps(return_schema))
        drifted_return["properties"]["confidence"]["maximum"] = 0.5
        with self.assertRaisesRegex(pq.QuorumError, "rubric and semantic schema"):
            runner._validate_rubric_contract(
                pq._read_json(runner.DEFAULT_RUBRIC),
                semantic_schema,
                drifted_return,
            )

        roster = pq._read_json(runner.DEFAULT_ROSTER)
        openrouter = next(
            route
            for route in roster["routes"]
            if route["transport_kind"] == "OPENROUTER_GATEWAY"
        )
        openrouter["gateway_id"] = "invented-independent-gateway"
        bad_roster = self.root / "bad-roster.json"
        bad_roster.write_text(json.dumps(roster), encoding="utf-8")
        with self.assertRaisesRegex(
            pq.QuorumError,
            "OpenRouter route invariant mismatch",
        ):
            runner.prepare_mesh_campaign(
                case_dir=self.case,
                source_path=self.source,
                artifact_id="campaign-runner-test",
                prompt="Find falsifiable defects.",
                entrypoints=["PROOF.md"],
                roster_path=bad_roster,
            )
        self.assertFalse(self.case.exists())

    def test_source_toctou_is_rejected_before_publication(self) -> None:
        real_bind = pq.bind_original

        def mutate_then_bind(**kwargs):
            (self.source / "PROOF.md").write_text(
                "# Mutated after fingerprint\n",
                encoding="utf-8",
            )
            return real_bind(**kwargs)

        with patch.object(pq, "bind_original", side_effect=mutate_then_bind):
            with self.assertRaisesRegex(
                pq.QuorumError,
                "source changed during preparation",
            ):
                self.prepare()
        self.assertFalse(self.case.exists())
        self.assertEqual([], list(self.root.glob(".pq-*")))


if __name__ == "__main__":
    unittest.main()
