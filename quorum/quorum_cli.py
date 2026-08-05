"""CLI for preparing and verifying Agent Release Gate review campaigns."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Sequence

if __package__:
    from .campaign_report import CampaignReportError, verify_prepare_reports, write_prepare_reports
    from .proof_quorum import QuorumError
else:  # pragma: no cover - source-first execution
    from campaign_report import CampaignReportError, verify_prepare_reports, write_prepare_reports
    from proof_quorum import QuorumError

SECRET_COMPONENT_RE = re.compile(
    r"(^\.env(?:\.|$)|(?:^|[._-])(?:secret|secrets|credential|credentials|"
    r"token|tokens|api[_-]?key|private[_-]?key|keystore|key-store)(?:[._-]|$))",
    re.IGNORECASE,
)

def _prompt(args: argparse.Namespace) -> str:
    if args.prompt is not None:
        value = args.prompt
    else:
        prompt_path = Path(args.prompt_file).expanduser()
        if any(SECRET_COMPONENT_RE.search(component) for component in prompt_path.parts):
            raise CampaignReportError(
                "prompt file path contains a forbidden secret or credential name"
            )
        try:
            value = prompt_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise CampaignReportError(f"cannot read UTF-8 prompt file: {exc}") from exc
    if not value.strip():
        raise CampaignReportError("review prompt must not be empty")
    return value


def _prepare(args: argparse.Namespace) -> dict:
    if __package__:
        from .campaign_runner import prepare_mesh_campaign
    else:  # pragma: no cover - source-first execution
        from campaign_runner import prepare_mesh_campaign

    result = prepare_mesh_campaign(
        case_dir=args.case_dir,
        source_path=args.source_path,
        artifact_id=args.artifact_id,
        prompt=_prompt(args),
        entrypoints=args.entrypoint or None,
        roster_path=args.roster_path,
        rubric_path=args.rubric_path,
        min_distinct_model_families=args.min_distinct_model_families,
        min_distinct_provider_accounts=args.min_distinct_provider_accounts,
        expires_hours=args.expires_hours,
        authoring_mode=args.authoring_mode,
        source_kind=args.source_kind,
    )
    report = write_prepare_reports(result, args.report_dir)
    return {**result, "reports": report}


def _demo(args: argparse.Namespace) -> dict:
    """Create and verify one synthetic, zero-provider-call review campaign."""

    if __package__:
        from .campaign_runner import prepare_mesh_campaign
    else:  # pragma: no cover - source-first execution
        from campaign_runner import prepare_mesh_campaign

    output = Path(args.output).expanduser().resolve(strict=False)
    if output.exists():
        raise CampaignReportError("demo output already exists; choose a new directory")
    if not output.parent.is_dir():
        raise CampaignReportError("demo output parent must already exist")
    if output.parent.is_symlink():
        raise CampaignReportError("demo output parent must not be a symlink")

    created = False
    try:
        output.mkdir()
        created = True
        artifact = output / "artifact"
        artifact.mkdir()
        (artifact / "README.md").write_text(
            "# Synthetic release claim\n\n"
            "This tiny public artifact exists only to demonstrate deterministic "
            "byte binding and blinded review-packet preparation. It is not a "
            "completed review or a production assurance claim.\n",
            encoding="utf-8",
        )
        (artifact / "release_claim.json").write_text(
            json.dumps(
                {
                    "artifact_id": "offline-demo-v0-1",
                    "claim": "The sample exposes an intentionally bounded release claim.",
                    "evidence": ["README.md"],
                    "status": "SYNTHETIC_DEMO_ONLY",
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        result = prepare_mesh_campaign(
            case_dir=output / "case",
            source_path=artifact,
            artifact_id="offline-demo-v0-1",
            prompt=(
                "Review these exact synthetic bytes for correctness, evidence "
                "boundaries, and usability. Preserve dissent and return only the "
                "required six-field JSON object."
            ),
            entrypoints=["README.md", "release_claim.json"],
            min_distinct_model_families=8,
            min_distinct_provider_accounts=1,
            authoring_mode="agent_candidate",
            source_kind="detached_bundle",
        )
        verification = verify_prepare_reports(output / "case" / "reports")
        return {
            "state": "OFFLINE_DEMO_PREPARED_AND_VERIFIED",
            "evidence_ceiling": result["evidence_ceiling"],
            "output_dir": str(output),
            "case_dir": result["case_dir"],
            "artifact_content_sha256": result["artifact_content_sha256"],
            "input_fingerprint": result["input_fingerprint"],
            "configured": result["configured"],
            "observed": result["observed"],
            "effects": result["effects"],
            "verification": verification,
            "one_next_action": (
                "Inspect the generated report and handoffs; provider dispatch remains "
                "unauthorized and has not occurred."
            ),
        }
    except Exception:
        if created and output.exists():
            shutil.rmtree(output)
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arg-quorum",
        description=(
            "Prepare hash-bound, blinded multi-family review assignments and deterministic "
            "public reports. This command performs no provider calls."
        ),
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    prepare = subcommands.add_parser("prepare", help="bind an artifact and export blinded handoffs")
    prepare.add_argument("source_path", help="public-safe file or directory to bind")
    prepare.add_argument("--case-dir", required=True, help="new immutable output case directory")
    prepare.add_argument("--artifact-id", required=True)
    prompt = prepare.add_mutually_exclusive_group(required=True)
    prompt.add_argument("--prompt")
    prompt.add_argument("--prompt-file")
    prepare.add_argument("--entrypoint", action="append", default=[])
    prepare.add_argument("--roster-path")
    prepare.add_argument("--rubric-path")
    prepare.add_argument("--min-distinct-model-families", type=int, default=8)
    prepare.add_argument("--min-distinct-provider-accounts", type=int, default=1)
    prepare.add_argument("--expires-hours", type=int, default=24)
    prepare.add_argument("--authoring-mode", default="human_with_agents")
    prepare.add_argument("--source-kind", default="detached_bundle")
    prepare.add_argument("--report-dir", help="default: <case-dir>/reports")
    prepare.add_argument("--json", action="store_true", help="print the complete machine result")
    prepare.set_defaults(handler=_prepare)

    demo = subcommands.add_parser(
        "demo",
        help="prepare and verify a synthetic campaign with zero provider calls",
    )
    demo.add_argument("--output", required=True, help="new demo output directory")
    demo.add_argument("--json", action="store_true")
    demo.set_defaults(handler=_demo)

    verify = subcommands.add_parser("verify-report", help="verify whole prepared case")
    verify.add_argument("report_dir")
    verify.add_argument("--case-dir", help="case root for copied reports")
    verify.add_argument("--json", action="store_true")
    verify.set_defaults(handler=lambda args: verify_prepare_reports(args.report_dir, case_dir=args.case_dir))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = args.handler(args)
    except (CampaignReportError, QuorumError, OSError, ValueError) as exc:
        print(json.dumps({"state": "ANDON_REJECTED", "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    elif args.command == "prepare":
        print(f"{result['state']}: {result['artifact_id']}")
        print(f"JSON report: {result['reports']['json_path']}")
        print(f"Markdown report: {result['reports']['markdown_path']}")
        print(f"Next: {result['one_next_action']}")
    elif args.command == "demo":
        print(f"{result['state']}: {result['artifact_content_sha256']}")
        print(f"Report: {result['verification']['markdown_path']}")
        print(f"Effects: {json.dumps(result['effects'], sort_keys=True)}")
        print(f"Next: {result['one_next_action']}")
    else:
        print(f"{result['state']}: {result['json_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["build_parser", "main"]
