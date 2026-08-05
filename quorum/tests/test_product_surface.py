from __future__ import annotations

import copy
import importlib
import io
import shutil
import sys
import types
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import campaign_report as reports
import proof_quorum as pq
import quorum_cli


SHA_A = "a" * 64
SHA_B = "b" * 64


def prepared_result(case_dir: Path) -> dict:
    return {
        "state": "MESH_CAMPAIGN_PREPARED_NOT_DISPATCHED",
        "case_dir": str(case_dir),
        "artifact_id": "demo-artifact-v0-1",
        "run_id": "run-demo-artifact-v0-1",
        "input_fingerprint": SHA_A,
        "artifact_content_sha256": SHA_B,
        "artifact_manifest_sha256": SHA_A,
        "rubric_sha256": SHA_B,
        "output_schema_sha256": SHA_A,
        "prompt_sha256": SHA_B,
        "roster_sha256": SHA_A,
        "evidence_ceiling": reports.EVIDENCE_CEILING,
        "configured": {
            "assignments": 2,
            "canonical_families": 2,
            "developer_organizations": 2,
            "provider_accounts": 1,
            "gateways": 1,
            "fault_domains": 1,
        },
        "observed": {
            "completed_reviews": 0,
            "strict_quorum_reviews": 0,
            "provider_receipt_bound_reviews": 0,
            "missing_returns": 2,
        },
        "assignments": [
            {
                "assignment_id": "assign-z",
                "transport_kind": "OPENROUTER_GATEWAY",
                "canonical_lineage": "zeta/model",
                "gateway_id": "openrouter",
                "fault_domain_id": "openrouter-account",
                "handoff_path": "handoffs/assign-z/review_handoff.zip",
                "handoff_sha256": SHA_B,
            },
            {
                "assignment_id": "assign-a",
                "transport_kind": "OPENROUTER_GATEWAY",
                "canonical_lineage": "alpha/model",
                "gateway_id": "openrouter",
                "fault_domain_id": "openrouter-account",
                "handoff_path": "handoffs/assign-a/review_handoff.zip",
                "handoff_sha256": SHA_A,
            },
        ],
        "preparation_receipt_path": "preparation_receipt.json",
        "preparation_receipt_sha256": SHA_B,
        "effects": {
            "provider_calls": 0,
            "ui_actions": 0,
            "cost_usd": 0,
            "external_side_effects": 0,
        },
        "one_next_action": "Inspect the prepared handoffs before authorizing any dispatch.",
    }


class ProductSurfaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = PROJECT_ROOT / f".test-product-{uuid.uuid4().hex}"
        self.root.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_report_is_order_stable_and_replay_stable(self) -> None:
        first = prepared_result(self.root / "case")
        replay = copy.deepcopy(first)
        replay["state"] = "SUPPRESSED_IDEMPOTENT"
        replay["assignments"].reverse()
        self.assertEqual(
            pq.canonical_json_bytes(reports.build_prepare_report(first)),
            pq.canonical_json_bytes(reports.build_prepare_report(replay)),
        )

    def test_reports_write_once_and_render(self) -> None:
        result = prepared_result(self.root / "case")
        paths = reports.write_prepare_reports(result)
        self.assertEqual(paths, reports.write_prepare_reports(result))
        markdown = Path(paths["markdown_path"]).read_text(encoding="utf-8")
        self.assertIn("PREPARED, NOT DISPATCHED", markdown)
        self.assertIn("Handoff path", markdown)
        self.assertIn("not multi-vendor independence", markdown)

    def test_report_rejects_missing_contract_field_and_fake_observation(self) -> None:
        missing = prepared_result(self.root / "missing")
        del missing["prompt_sha256"]
        with self.assertRaises(reports.CampaignReportError):
            reports.build_prepare_report(missing)
        fake = prepared_result(self.root / "fake")
        fake["observed"]["completed_reviews"] = 1
        with self.assertRaises(reports.CampaignReportError):
            reports.build_prepare_report(fake)

    def test_external_report_pair_preflights_before_any_write(self) -> None:
        result = prepared_result(self.root / "case")
        external = self.root / "external-reports"
        external.mkdir()
        (external / "prepared-review.md").write_text(
            "conflict\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            reports.CampaignReportError,
            "immutable report conflict",
        ):
            reports.write_prepare_reports(result, external)
        self.assertFalse((external / "prepared-review.json").exists())

    def test_cli_rejects_secret_named_prompt_before_prepare(self) -> None:
        source = self.root / "source.txt"
        source.write_text("public demo\n", encoding="utf-8")
        secret_prompt = self.root / "provider_api_key.txt"
        secret_prompt.write_text("DO_NOT_READ_FIXTURE\n", encoding="utf-8")
        case = self.root / "secret-prompt-case"
        code = quorum_cli.main([
            "prepare",
            str(source),
            "--case-dir",
            str(case),
            "--artifact-id",
            "secret-prompt-rejection",
            "--prompt-file",
            str(secret_prompt),
        ])
        self.assertEqual(2, code)
        self.assertFalse(case.exists())

    def test_cli_prepare_calls_composed_api_and_writes_reports(self) -> None:
        case = self.root / "case"
        source = self.root / "source.txt"
        source.write_text("public demo\n", encoding="utf-8")
        result = prepared_result(case)
        fake = types.ModuleType("campaign_runner")
        fake.prepare_mesh_campaign = mock.Mock(return_value=result)
        output = io.StringIO()
        with mock.patch.dict(sys.modules, {"campaign_runner": fake}), redirect_stdout(output):
            code = quorum_cli.main([
                "prepare",
                str(source),
                "--case-dir", str(case),
                "--artifact-id", result["artifact_id"],
                "--prompt", "Review this exact artifact.",
            ])
        self.assertEqual(0, code)
        self.assertEqual(1, fake.prepare_mesh_campaign.call_count)
        self.assertTrue((case / "reports" / "prepared-review.json").is_file())
        self.assertIn("MESH_CAMPAIGN_PREPARED_NOT_DISPATCHED", output.getvalue())

    def test_demo_prepares_and_verifies_without_provider_effects(self) -> None:
        output = self.root / "offline-demo"
        captured = io.StringIO()
        with redirect_stdout(captured):
            code = quorum_cli.main(["demo", "--output", str(output)])
        self.assertEqual(0, code)
        self.assertTrue((output / "artifact" / "README.md").is_file())
        self.assertTrue((output / "case" / "reports" / "prepared-review.json").is_file())
        report = pq._read_json(output / "case" / "reports" / "prepared-review.json")
        self.assertEqual(0, report["effects"]["provider_calls"])
        self.assertEqual(0, report["effects"]["external_side_effects"])
        self.assertEqual(0, report["observed"]["completed_reviews"])
        self.assertIn("OFFLINE_DEMO_PREPARED_AND_VERIFIED", captured.getvalue())

    def test_demo_rejects_existing_output_without_modification(self) -> None:
        output = self.root / "existing-demo"
        output.mkdir()
        sentinel = output / "keep.txt"
        sentinel.write_text("keep\n", encoding="utf-8")
        code = quorum_cli.main(["demo", "--output", str(output)])
        self.assertEqual(2, code)
        self.assertEqual("keep\n", sentinel.read_text(encoding="utf-8"))

    def test_package_metadata_exposes_three_bounded_entrypoints(self) -> None:
        import tomllib

        metadata = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual("agentreleasegate-quorum", metadata["project"]["name"])
        self.assertEqual(
            {
                "arg-quorum": "agentreleasegate_quorum.quorum_cli:main",
                "arg-quorum-mcp": "agentreleasegate_quorum.mcp_server.server:main",
                "arg-quorum-openrouter-mcp": "agentreleasegate_quorum.mcp_server.openrouter_server:main",
            },
            metadata["project"]["scripts"],
        )

    def test_package_relative_imports_work_without_source_root_on_sys_path(self) -> None:
        package_name = f"agentreleasegate_quorum_probe_{uuid.uuid4().hex}"
        package = types.ModuleType(package_name)
        package.__package__ = package_name
        package.__path__ = [str(PROJECT_ROOT)]
        saved_path = list(sys.path)
        top_level_names = (
            "campaign_report",
            "campaign_runner",
            "case_root",
            "multisubstrate_v2",
            "openrouter_connector",
            "proof_quorum",
        )
        saved_modules = {
            name: sys.modules.pop(name)
            for name in top_level_names
            if name in sys.modules
        }
        sys.modules[package_name] = package
        try:
            sys.path[:] = [
                entry
                for entry in sys.path
                if Path(entry or ".").resolve(strict=False) != PROJECT_ROOT
            ]
            imported = [
                importlib.import_module(f"{package_name}.campaign_report"),
                importlib.import_module(f"{package_name}.quorum_cli"),
                importlib.import_module(f"{package_name}.multisubstrate_v2"),
                importlib.import_module(f"{package_name}.mcp_server.server"),
                importlib.import_module(f"{package_name}.mcp_server.openrouter_server"),
            ]
            self.assertTrue(all(module.__package__.startswith(package_name) for module in imported))
            self.assertTrue(all(name not in sys.modules for name in top_level_names))
        finally:
            sys.path[:] = saved_path
            for name in list(sys.modules):
                if name == package_name or name.startswith(f"{package_name}."):
                    del sys.modules[name]
            sys.modules.update(saved_modules)


if __name__ == "__main__":
    unittest.main()
