"""Least-privilege stdio MCP for one OpenRouter review dispatch."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal

from mcp.server.fastmcp import FastMCP

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if __package__ and "." in __package__:
    from ..case_root import resolve_case_path
    from ..openrouter_connector import DispatchError, dispatch_one, preflight
else:  # pragma: no cover - source-first execution
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    from case_root import resolve_case_path  # noqa: E402
    from openrouter_connector import DispatchError, dispatch_one, preflight  # noqa: E402


CASE_ROOT = PROJECT_ROOT / "cases"
Operation = Literal["preflight", "dispatch_one"]


def _case(case_id: str) -> Path:
    try:
        return resolve_case_path(PROJECT_ROOT, case_id)
    except ValueError as exc:
        raise DispatchError(str(exc)) from exc


def create_server() -> FastMCP:
    server = FastMCP(
        "gen134-openrouter-review-dispatch",
        instructions=(
            "Effectful, fail-closed OpenRouter review connector. preflight makes zero "
            "network calls. dispatch_one requires a current exact class authorization, "
            "atomically consumes one child before one POST, never retries, and accepts "
            "public artifacts only. OpenRouter is one gateway/account fault domain."
        ),
    )

    @server.tool(
        name="dispatch_review",
        description=(
            "Preflight one to six exact allowlisted OpenRouter assignments or dispatch "
            "exactly one authorized assignment. No arbitrary URL, model, fallback, "
            "redirect, retry, nonzero cost, private data, tool, plugin, or cache hit."
        ),
    )
    async def dispatch_review(
        operation: Operation,
        case_id: str,
        assignment_id: str | None = None,
        authorization_path: str | None = None,
    ) -> dict:
        try:
            case = _case(case_id)
            if operation == "preflight":
                return preflight(
                    case_dir=case,
                    assignment_id=assignment_id,
                    authorization_path=authorization_path,
                )
            if operation == "dispatch_one":
                if not assignment_id or not authorization_path:
                    raise DispatchError("dispatch_one requires assignment_id and authorization_path")
                return dispatch_one(
                    case_dir=case,
                    assignment_id=assignment_id,
                    authorization_path=authorization_path,
                )
            raise DispatchError("unknown operation")
        except (DispatchError, OSError, ValueError) as exc:
            return {
                "state": "ANDON_REJECTED",
                "operation": operation,
                "error": str(exc),
                "provider_calls": 0 if operation == "preflight" else "UNKNOWN_IF_ALREADY_CLAIMED",
                "cost_usd": "UNKNOWN" if operation == "dispatch_one" else 0,
            }

    return server


def main() -> None:
    create_server().run(transport="stdio")


if __name__ == "__main__":
    main()


__all__ = ["create_server", "main"]
