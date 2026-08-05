"""Run every fixture and emit one strict JSON summary."""

from __future__ import annotations

import json
from pathlib import Path

from gate import evaluate, load_strict_json


ROOT = Path(__file__).resolve().parent


def main() -> int:
    manifest = json.loads((ROOT / "fixtures" / "manifest.json").read_text(encoding="utf-8"))
    results = []
    for case in manifest["cases"]:
        result = evaluate(load_strict_json(ROOT / "fixtures" / case["file"]))
        ok = result["decision"] == case["decision"] and case["reason_code"] in result["reason_codes"]
        results.append(
            {
                "name": case["name"],
                "expected_decision": case["decision"],
                "actual_decision": result["decision"],
                "required_reason_code": case["reason_code"],
                "ok": ok,
            }
        )
    summary = {
        "schema_version": "crogl.investigation_release_gate.fixture_summary.v1",
        "claim_ceiling": "SYNTHETIC_DOCS_BOUND_EXERCISE",
        "passed": sum(item["ok"] for item in results),
        "total": len(results),
        "results": results,
    }
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    return 0 if summary["passed"] == summary["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
