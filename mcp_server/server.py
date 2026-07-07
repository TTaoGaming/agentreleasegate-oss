"""AgentReleaseGate MCP server.

Exposes our reward-hacking policy checker as MCP tools, so any MCP client
(Claude, VS Code Copilot, Antigravity, etc.) can call it directly. This is
dogfooding: the same check we run for clients, wired as a real, installable,
open-source MCP server rather than a one-off script.

Setup:
    pip install "mcp[cli]"
    (Also needs an `opa` binary on PATH - https://www.openpolicyagent.org/)

Run directly:
    python server.py

Add to an MCP client's config (e.g. VS Code .vscode/mcp.json):
    {
      "servers": {
        "agentreleasegate": {
          "type": "stdio",
          "command": "python",
          "args": ["/path/to/mcp_server/server.py"]
        }
      }
    }
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "common_reward_hacking_checks.rego"
FIELD_GUIDE_PATH = REPO_ROOT / "reward-hacking-field-guide.md"


def _find_opa() -> str:
    on_path = shutil.which("opa")
    if not on_path:
        raise FileNotFoundError(
            "No `opa` binary found on PATH. Install it from "
            "https://www.openpolicyagent.org/docs/latest/#running-opa"
        )
    return on_path


mcp = FastMCP("agentreleasegate")


@mcp.tool()
def check_reward_hacking_claim(claim_json: str) -> str:
    """Check a JSON claim record against the reward-hacking policy
    (fake-green, self-grading, stub-as-gate, sent-as-success, and related
    patterns). Returns the OPA decision as JSON: {"allow": bool, "deny": [...]}.

    claim_json should be a JSON object with a "kind" field, e.g.
    {"kind": "capability_runtime_green_claim", "capability_status": "verified",
    "runtime_green_claim": true, "evidence_mode": "doc_only", "capability_id": "x"}
    """
    opa_bin = _find_opa()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        f.write(claim_json)
        input_path = f.name

    try:
        result = subprocess.run(
            [opa_bin, "eval", "-d", str(POLICY_PATH), "--input", input_path,
             "data.reward_hacking.decision", "--format", "json"],
            capture_output=True, text=True, timeout=15,
        )
    finally:
        Path(input_path).unlink(missing_ok=True)

    if result.returncode != 0:
        return json.dumps({"error": result.stderr.strip() or "opa eval failed"})

    parsed = json.loads(result.stdout)
    try:
        decision = parsed["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError):
        decision = {"allow": False, "deny": ["could not parse opa output"]}
    return json.dumps(decision)


@mcp.tool()
def list_reward_hacking_patterns() -> str:
    """Return the free field guide: the 7 reward-hacking patterns we check
    for most often (fake-green, self-grading, stub-as-gate,
    destructive-cheapest-path, config-lobotomy, sent-as-success,
    scope-creep deletion), with a one-line description of each."""
    return FIELD_GUIDE_PATH.read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run()
