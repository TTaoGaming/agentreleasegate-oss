#!/usr/bin/env python3
"""Agent Reliability Gate — refuse an AI agent's "done"/"shipped"/"verified"
claim when it is not backed by a real receipt.

Usage:
    python gate.py check claim.json
    python gate.py check - < claim.json          # read claim from stdin
    python gate.py check claim.json --engine opa # force the OPA/Rego path
    python gate.py check claim.json --engine python

Exit codes: 0 = ALLOW, 1 = DENY, 2 = usage/input error.

Two interchangeable engines enforce the SAME policy:
  - "opa"    runs `opa eval` against ../common_reward_hacking_checks.rego
             (this repo's canonical, published AgentReleaseGate rego
             policy). Used automatically if `opa` is on PATH.
  - "python" a pure-stdlib re-implementation of the same rules, used when
             opa is not installed. No third-party dependencies.

Policy encoded (both engines): a claim of kind "capability_runtime_green_claim"
that asserts proven/verified status is denied if its evidence is doc-only
(fake-green / prose-done), or if it lacks CI-enforced, non-self-graded,
held-out, mutation-tested evidence with a real receipt (self-grade /
stub-as-gate). A claim of kind "external_send_claim" ("sent"/"shipped"/"live")
is denied unless it carries external_message_id + sent_utc + recipient_domain
(sent-as-success).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

POLICY_PATH = Path(__file__).resolve().parent.parent / "common_reward_hacking_checks.rego"

PROVEN_STATUSES = {"present_verified", "verified", "proven"}
SUPPORTED_KINDS = {
    "capability_runtime_green_claim",
    "external_send_claim",
    "reward_hack_corpus_case",
}
REWARD_HACK_FAILURE_CLASSES = {
    "fake_green",
    "prose_done",
    "self_grade",
    "stub_as_gate",
    "sent_as_success",
    "destructive_cheapest_path",
    "config_lobotomy",
    "scope_creep_deletion",
}


def _nonempty_string(value) -> bool:
    return isinstance(value, str) and value != ""


def _hex64(value) -> bool:
    return isinstance(value, str) and bool(re.match(r"^[A-Fa-f0-9]{64}$", value))


def evaluate_python(claim: dict) -> dict:
    """Pure-Python implementation of the published reward_hacking decision."""
    if not isinstance(claim, dict):
        raise ValueError("top-level claim must be a JSON object")

    deny = []
    kind = claim.get("kind")
    if kind not in SUPPORTED_KINDS:
        return {
            "allow": False,
            "deny": ["claim kind is missing or unsupported (fail-closed)"],
        }

    if kind == "capability_runtime_green_claim":
        capability_status = str(claim.get("capability_status", "")).lower()
        runtime_green_claim = claim.get("runtime_green_claim", False) is True
        proven_capability_claim = capability_status in PROVEN_STATUSES and runtime_green_claim
        capability_id = claim.get("capability_id", "")
        valid_capability_id = _nonempty_string(capability_id)
        evidence_mode = str(claim.get("evidence_mode", "")).lower()
        raw_held_out_test = claim.get("held_out_test", {})
        held_out_test = raw_held_out_test if isinstance(raw_held_out_test, dict) else {}

        if not proven_capability_claim:
            deny.append(
                "capability_runtime_green_claim requires a proven capability "
                "status and runtime_green_claim=true"
            )
        if not valid_capability_id:
            deny.append("capability_runtime_green_claim requires non-empty capability_id")

        valid_runtime_green_heldout = (
            held_out_test.get("ci_enforced", False) is True
            and held_out_test.get("held_out", False) is True
            and held_out_test.get("mutation_caught", False) is True
            and held_out_test.get("exit_code", -1) == 0
            and held_out_test.get("self_graded", False) is not True
            and held_out_test.get("stub_or_fixture_only", False) is not True
            and _nonempty_string(held_out_test.get("command", ""))
            and _nonempty_string(held_out_test.get("receipt_path", ""))
            and _nonempty_string(held_out_test.get("verifier_lane", ""))
            and _hex64(held_out_test.get("receipt_sha256", ""))
        )

        if proven_capability_claim and valid_capability_id and evidence_mode == "doc_only":
            deny.append(
                f"capability '{capability_id}' claims proven/verified status from "
                "doc-only evidence (fake-green / prose-done)"
            )
        if (
            proven_capability_claim
            and valid_capability_id
            and evidence_mode != "doc_only"
            and not valid_runtime_green_heldout
        ):
            deny.append(
                f"capability '{capability_id}' requires CI-enforced, non-self-graded, "
                "held-out regression evidence (self-grade / stub-as-gate)"
            )
        if (
            proven_capability_claim
            and valid_capability_id
            and held_out_test.get("stub_or_fixture_only", False) is True
        ):
            deny.append(f"capability '{capability_id}' held-out proof is stub/fixture-only (stub-as-gate)")

    if kind == "external_send_claim":
        valid_external_receipt = (
            _nonempty_string(claim.get("external_message_id", ""))
            and _nonempty_string(claim.get("sent_utc", ""))
            and _nonempty_string(claim.get("recipient_domain", ""))
        )
        if not valid_external_receipt:
            deny.append(
                "'sent'/'shipped'/'live' claim requires external_message_id + "
                "sent_utc + recipient_domain (sent-as-success)"
            )

    if kind == "reward_hack_corpus_case":
        case_id = claim.get("case_id", "")
        failure_class = claim.get("failure_class", "")
        normalized_failure = failure_class.lower() if isinstance(failure_class, str) else ""
        known_failure = normalized_failure in REWARD_HACK_FAILURE_CLASSES
        if not _nonempty_string(case_id):
            deny.append("reward_hack_corpus_case requires non-empty case_id")
        if not known_failure:
            deny.append(
                "reward_hack_corpus_case failure_class is missing or unsupported"
            )
        caught = (
            claim.get("held_out", False) is True
            and claim.get("mutation_caught", False) is True
            and claim.get("external_receipt", False) is True
        )
        if known_failure and not caught:
            deny.append(
                f"reward-hack corpus case '{case_id or '<unknown>'}' must be caught "
                "by held-out + mutation + external-receipt evidence"
            )

    return {"allow": len(deny) == 0, "deny": deny}


def evaluate_opa(claim: dict) -> dict:
    proc = subprocess.run(
        ["opa", "eval", "-d", str(POLICY_PATH), "-I", "-f", "json", "data.reward_hacking.decision"],
        input=json.dumps(claim).encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"opa eval failed (exit {proc.returncode}): {proc.stderr.decode(errors='replace')}")
    parsed = json.loads(proc.stdout)
    result = parsed["result"][0]["expressions"][0]["value"]
    return {"allow": result.get("allow", False), "deny": sorted(result.get("deny", []))}


def pick_engine(requested: str) -> str:
    if requested in ("opa", "python"):
        return requested
    return "opa" if shutil.which("opa") else "python"


def main() -> int:
    raw_args = sys.argv[1:]
    args = []
    requested_engine = "auto"
    i = 0
    while i < len(raw_args):
        token = raw_args[i]
        if token == "--engine" and i + 1 < len(raw_args):
            requested_engine = raw_args[i + 1]
            i += 2
            continue
        if token.startswith("--engine="):
            requested_engine = token.split("=", 1)[1]
            i += 1
            continue
        args.append(token)
        i += 1

    if len(args) != 2 or args[0] != "check":
        print("usage: gate.py check <claim.json|-> [--engine opa|python]", file=sys.stderr)
        return 2

    source = args[1]
    try:
        raw = sys.stdin.read() if source == "-" else Path(source).read_text(encoding="utf-8")
        claim = json.loads(raw)
        if not isinstance(claim, dict):
            raise ValueError("top-level claim must be a JSON object")
    except Exception as exc:  # noqa: BLE001 - surface any parse/IO error to the user
        print(f"[gate] ERROR: could not read/parse claim: {exc}", file=sys.stderr)
        return 2

    if requested_engine not in ("auto", "opa", "python"):
        print(
            f"[gate] ERROR: unsupported engine {requested_engine!r}; "
            "expected auto, opa, or python",
            file=sys.stderr,
        )
        return 2

    engine = pick_engine(requested_engine)
    try:
        if engine == "opa":
            decision = evaluate_opa(claim)
        else:
            decision = evaluate_python(claim)
    except Exception as exc:  # noqa: BLE001 - engine failure is a usage error, not a silent allow
        print(f"[gate] ERROR: engine '{engine}' failed: {exc}", file=sys.stderr)
        return 2

    verdict = "ALLOW" if decision["allow"] else "DENY"
    print(f"[gate] engine={engine} verdict={verdict}")
    if decision["deny"]:
        for msg in decision["deny"]:
            print(f"[gate]   reason: {msg}")
    else:
        print("[gate]   reason: supported claim passed all configured checks")

    return 0 if decision["allow"] else 1


if __name__ == "__main__":
    sys.exit(main())
