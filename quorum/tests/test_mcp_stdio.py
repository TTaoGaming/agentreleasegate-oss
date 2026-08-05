from __future__ import annotations

import json
import os
import shutil
import sys
import unittest
import uuid
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PROJECT_ROOT.parents[1]
SERVER = PROJECT_ROOT / "mcp_server" / "server.py"
OPENROUTER_SERVER = PROJECT_ROOT / "mcp_server" / "openrouter_server.py"


class McpStdioIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_stdio_transport_exposes_one_bounded_tool(self) -> None:
        case_id = f"stdio-missing-{uuid.uuid4().hex}"
        case_root = PROJECT_ROOT / f".test-mcp-cases-{uuid.uuid4().hex}"
        case_path = case_root / case_id
        environment = os.environ.copy()
        environment["PYTHONWARNINGS"] = "ignore"
        environment["GEN134_PROOF_CASE_ROOT"] = str(case_root)
        parameters = StdioServerParameters(
            command=sys.executable,
            args=[str(SERVER)],
            env=environment,
            cwd=REPO_ROOT,
        )

        async with stdio_client(parameters) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                listed = await session.list_tools()
                self.assertEqual(
                    ["review_artifact_quorum"],
                    [tool.name for tool in listed.tools],
                )
                result = await session.call_tool(
                    "review_artifact_quorum",
                    {
                        "operation": "status",
                        "case_id": case_id,
                        "arguments": {},
                    },
                )

        payload = result.structuredContent
        if payload is None:
            self.assertEqual(1, len(result.content))
            payload = json.loads(result.content[0].text)
        self.assertEqual("ANDON_REJECTED", payload["state"])
        self.assertEqual(0, payload["effects"]["provider_calls_by_core"])
        self.assertEqual(0, payload["effects"]["cost_usd"])
        self.assertFalse(case_path.exists())
        shutil.rmtree(case_root, ignore_errors=True)

    async def test_effectful_stdio_preflight_is_zero_network_and_uses_shared_root(self) -> None:
        case_id = f"stdio-openrouter-missing-{uuid.uuid4().hex}"
        case_root = PROJECT_ROOT / f".test-openrouter-mcp-cases-{uuid.uuid4().hex}"
        case_path = case_root / case_id
        environment = os.environ.copy()
        environment["PYTHONWARNINGS"] = "ignore"
        environment["GEN134_PROOF_CASE_ROOT"] = str(case_root)
        parameters = StdioServerParameters(
            command=sys.executable,
            args=[str(OPENROUTER_SERVER)],
            env=environment,
            cwd=REPO_ROOT,
        )

        try:
            async with stdio_client(parameters) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    self.assertEqual(
                        ["dispatch_review"],
                        [tool.name for tool in listed.tools],
                    )
                    result = await session.call_tool(
                        "dispatch_review",
                        {
                            "operation": "preflight",
                            "case_id": case_id,
                            "assignment_id": None,
                            "authorization_path": None,
                        },
                    )

            payload = result.structuredContent
            if payload is None:
                self.assertEqual(1, len(result.content))
                payload = json.loads(result.content[0].text)
            self.assertEqual("ANDON_REJECTED", payload["state"])
            self.assertEqual(0, payload["provider_calls"])
            self.assertEqual(0, payload["cost_usd"])
            self.assertFalse(case_path.exists())
        finally:
            shutil.rmtree(case_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
