"""What the review vote must report, checked through ``reduce``.

Today no return counts as strict (``_is_strict_return`` is always False), so the
quality gate cannot reach PASS and ``_family_vote`` has nothing to tally. The
``VoteGateWithStrictCoverageTests`` class stands in for that missing evidence
bridge so the vote is also checked in the one state where a release could pass.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

import test_core
from test_core import pq


class _VoteCase(unittest.TestCase):
    # Borrow the case builders. Binding the other class to a module-level name
    # would make unittest collect and run its tests a second time.
    setUp = test_core.ProofQuorumCoreTests.setUp
    tearDown = test_core.ProofQuorumCoreTests.tearDown
    _routes = test_core.ProofQuorumCoreTests._routes
    _plan = test_core.ProofQuorumCoreTests._plan
    _finding = test_core.ProofQuorumCoreTests._finding
    _return = test_core.ProofQuorumCoreTests._return

    identity_mode = "HARNESS_OBSERVED"

    def _cast(self, plan: dict, index: int, verdict: str, severity: str = "medium") -> None:
        findings = [self._finding(f"f{index}", severity)] if verdict in {"REVISE", "BLOCK"} else []
        document, raw_path = self._return(
            plan, index, verdict=verdict, findings=findings, identity_mode=self.identity_mode
        )
        if verdict == "ABSTAIN":
            reason = "Outside this reviewer's competence."
            semantic = json.loads(raw_path.read_bytes())
            semantic["abstention_reason"] = reason
            raw_bytes = pq.canonical_json_bytes(semantic)
            raw_path.write_bytes(raw_bytes)
            document["abstention_reason"] = reason
            document["response"]["raw_response_sha256"] = pq.sha256_bytes(raw_bytes)
            document["response"]["normalized_payload_sha256"] = pq.sha256_json(semantic)
            document = pq.stamp_document(document)
        pq.ingest_review(case_dir=self.case, review_return=document, raw_response_path=raw_path)

    def _reduce(self) -> dict:
        pq.reduce(case_dir=self.case)
        return json.loads((self.case / "quorum_receipt.json").read_text(encoding="utf-8"))["gates"]

    def _vote(self, *verdicts: str, severity: str = "medium") -> dict:
        plan = self._plan(len(verdicts))
        for index, verdict in enumerate(verdicts):
            self._cast(plan, index, verdict, severity)
        return self._reduce()


class VoteGateTests(_VoteCase):
    def test_a_lone_pass_is_held_for_want_of_reviewers(self) -> None:
        gates = self._vote("PASS")
        self.assertEqual("HOLD", gates["diversity"]["status"])
        self.assertEqual("HOLD", gates["quality"]["status"])

    def test_one_block_among_passes_fails_quality(self) -> None:
        gates = self._vote(*["PASS"] * 7, "BLOCK")
        self.assertEqual("FAIL", gates["quality"]["status"])

    def test_critical_finding_fails_quality_without_a_block_verdict(self) -> None:
        gates = self._vote("REVISE", severity="critical")
        self.assertEqual("FAIL", gates["quality"]["status"])

    def test_high_finding_fails_quality_without_a_block_verdict(self) -> None:
        gates = self._vote("REVISE", severity="high")
        self.assertEqual("FAIL", gates["quality"]["status"])

    def test_medium_revision_holds_rather_than_fails(self) -> None:
        gates = self._vote("REVISE")
        self.assertEqual("HOLD", gates["quality"]["status"])


class VoteGateWithStrictCoverageTests(_VoteCase):
    identity_mode = "PROVIDER_RECEIPT_BOUND"

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(
            pq,
            "_is_strict_return",
            lambda document: document["reviewer"]["carrier_identity"]["mode"]
            == "PROVIDER_RECEIPT_BOUND",
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_eight_passes_pass_quality(self) -> None:
        # The known-good case: without it the HOLD and FAIL cases could be vacuous.
        gates = self._vote(*["PASS"] * 8)
        self.assertEqual("PASS", gates["diversity"]["status"])
        self.assertEqual("PASS", gates["quality"]["status"])

    def test_one_block_among_passes_fails_quality(self) -> None:
        gates = self._vote(*["PASS"] * 7, "BLOCK")
        self.assertEqual("FAIL", gates["quality"]["status"])

    def test_unanimous_block_fails_quality(self) -> None:
        gates = self._vote(*["BLOCK"] * 8)
        self.assertEqual("FAIL", gates["quality"]["status"])

    def test_one_reviewer_short_of_coverage_holds_quality(self) -> None:
        gates = self._vote(*["PASS"] * 7)
        self.assertEqual("HOLD", gates["diversity"]["status"])
        self.assertEqual("HOLD", gates["quality"]["status"])

    def test_one_revision_among_passes_holds_quality(self) -> None:
        gates = self._vote(*["PASS"] * 7, "REVISE")
        self.assertEqual("HOLD", gates["quality"]["status"])

    def test_pass_and_abstention_in_one_family_is_not_a_clean_pass(self) -> None:
        routes = self._routes(9)
        routes[8]["model_family"] = routes[0]["model_family"]
        routes[8]["model_id"] = f"{routes[0]['model_family']}-model-8"
        pq.plan_campaign(
            case_dir=self.case,
            routes=routes,
            min_distinct_model_families=8,
            min_distinct_provider_accounts=3,
        )
        plan = json.loads((self.case / "campaign_plan.json").read_text(encoding="utf-8"))
        for index in range(8):
            self._cast(plan, index, "PASS")
        self._cast(plan, 8, "ABSTAIN")
        gates = self._reduce()
        self.assertEqual("PASS", gates["diversity"]["status"])
        self.assertEqual("HOLD", gates["quality"]["status"])


class FamilyVoteTests(unittest.TestCase):
    @staticmethod
    def _vote(*verdicts: str) -> str:
        return pq._family_vote([{"verdict": verdict} for verdict in verdicts])

    def test_uniform_and_adverse_families(self) -> None:
        self.assertEqual("PASS", self._vote("PASS", "PASS"))
        self.assertEqual("REVISE", self._vote("REVISE", "REVISE"))
        self.assertEqual("BLOCK", self._vote("BLOCK", "BLOCK"))
        self.assertEqual("BLOCK", self._vote("REVISE", "BLOCK"))

    def test_mixed_family_is_never_counted_as_a_pass(self) -> None:
        for verdicts in (
            ("PASS", "REVISE"),
            ("PASS", "BLOCK"),
            ("PASS", "ABSTAIN"),
            ("PASS", "PASS", "BLOCK"),
            ("ABSTAIN",),
        ):
            with self.subTest(verdicts=verdicts):
                self.assertNotEqual("PASS", self._vote(*verdicts))


if __name__ == "__main__":
    unittest.main()
