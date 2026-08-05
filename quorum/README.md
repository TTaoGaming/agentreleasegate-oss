# Agent Release Gate: evidence-bound multi-family review

Feed one exact public-safe code tree, document, or rehydration capsule plus one
review prompt through an auditable multi-family review and revision path:

```text
bind v0 + prompt
-> plan canonical lineages
-> export blinded packets
-> preflight and single-use API dispatch / manual UI import
-> close and deterministic reduction
-> frontier synthesis with zero vote weight
-> human dispositions
-> v1 patch, replay, and held-out review
```

The system has two boundaries:

- the offline controller binds bytes, plans, imports, reduces, synthesizes,
  freezes, and replays;
- the separate OpenRouter connector preflights an exact class and transports
  one independently single-use child at a time under that class authorization.

It does not prove model weights, model identity, truth, independence, runtime,
commercial acceptance, or human approval. SHA-256 receipts are
`HASHED_NOT_SIGNED`.

## Public quickstart

Requires Python 3.11 or newer. From this directory, create an isolated
environment and install the CLI plus its two MCP entrypoints:

```text
python -m venv .venv
```

Then use the virtual environment's executables directly. On macOS/Linux:

```text
.venv/bin/python -m pip install -e ".[mcp]"
.venv/bin/arg-quorum demo --output ./demo-run
```

On Windows PowerShell:

```text
.venv\Scripts\python.exe -m pip install -e ".[mcp]"
.venv\Scripts\arg-quorum.exe demo --output .\demo-run
```

It creates a tiny synthetic artifact, binds its exact bytes, prepares the
bundled reviewer assignments and handoffs, emits machine and human reports,
and verifies the whole prepared case. It performs **zero provider calls** and
does **not** claim that a review or quorum happened.

The remaining examples use `arg-quorum` for readability; activate the virtual
environment first or substitute the same full executable path.

Prepare one exact public-safe artifact, caller-authored prompt, dated reviewer
roster, blinded handoffs, and deterministic JSON plus Markdown reports:

```text
arg-quorum prepare /path/to/public-safe-artifact \
  --case-dir ./proof-runs/public-artifact-v0-1 \
  --artifact-id public-artifact-v0-1 \
  --prompt "Review these exact bytes for correctness, evidence boundaries, and usability." \
  --entrypoint README.md

arg-quorum verify-report ./proof-runs/public-artifact-v0-1/reports
```
For a no-install source checkout, replace `arg-quorum` with
`python .\quorum_cli.py`. The verify command checks the report projection,
preparation receipt, every immutable case file, and every handoff packet.

`prepare` reads no API key and performs no provider call, UI action, spend,
send, publish, or deployment. Its report means only that exact bytes, prompt,
routes, and handoffs were prepared. OpenRouter models remain one gateway and
account fault domain; preparation is not a completed review or multi-vendor
quorum.

The internal implementation lineage remains Gen134, while the public product
surface is Agent Release Gate's evidence-bound review workflow. Its distinctive
claim is provenance, blind-return handling, correlation accounting, preserved
dissent, and revision lineage; it is not generic multi-model consensus.

## Adopt-before-reinvent boundary

This package is the evidence and reduction layer, not a replacement for a
general agent harness. The selected existing open-source tool-using
execution/evaluation substrate is the
[UK AI Security Institute's Inspect AI](https://inspect.aisi.org.uk/), because
it already supports tool-using agents, MCP tools, external agent bridges,
sandboxes, multiple model providers, and structured logs. An Inspect adapter is
**roadmap work and is not included in v0.1.0**. LiteLLM can remain an optional
provider gateway; OpenRouter remains a convenient gateway but one correlated
account/gateway fault domain.

The current tool surface is narrower and real: an offline stdio MCP controller
and a separately effectful, fail-closed OpenRouter stdio MCP. Any MCP-capable
client can call them, but no tool-using model review should be claimed until a
raw return and its receipt have actually been imported.

## Current truth

For the bundled candidate roster, before any review is run:

- candidate canonical lineages configured: **9**;
- candidate model developers configured: **7**;
- top-level UI/gateway account domains configured: **4**;
- sealed handoff packets: **9**;
- fresh raw review returns: **0**;
- gateway-receipt-bound returns: **0**;
- direct-provider-receipt-bound returns: **0**;
- live vendor calls made by the Gen134 build/tests: **0**;
- maximum authorized marginal vendor cost: **USD 0**.

The connector's deterministic preflight and injected-transport tests are
`LOCAL_FIXTURE_ONLY`. They establish local validation behavior with zero live
review, gateway identity, observed cost, or quorum weight. A configured route,
catalog entry, packet, available key, or fixture response is not a model review.

## Repository map

- `proof_quorum.py`: offline v1 primitives for binding, campaign state,
  revision, and replay.
- `multisubstrate_v2.py`: v2 packets, manual imports, immutable close,
  reduction, synthesis, and lineage.
- `openrouter_connector.py`: fixed-endpoint, class-authorized OpenRouter connector.
- `mcp_server/server.py`: offline stdio MCP exposing
  `review_artifact_quorum`.
- `mcp_server/openrouter_server.py`: effectful stdio MCP exposing
  `dispatch_review`.
- `config/multisubstrate-roster.20260804.json`: nine-lineage candidate roster.
- `config/openrouter-free-allowlist.20260804.json`: fixed endpoint, environment
  variable names, limits, and six exact model IDs.
- `schemas/`: strict assignments, semantic returns, operator receipts,
  authorization, gateway evidence, revision, quorum, and replay contracts.
- `cases/<case-id>/`: immutable originals, requests, handoffs, raw evidence,
  reductions, synthesis, revisions, and receipts.
- `../../skills/review-artifact-quorum/`: the Codex golden-path skill.

`mesh_adapter.py` and v1 operations remain for compatibility and archaeology;
they are not the Gen134 OpenRouter golden path.

## Configure the two stdio MCP servers

The servers use Python, local files, and the official Python `mcp` package.
Verify the dependency before launch:

```powershell
python -c "from mcp.server.fastmcp import FastMCP; print('mcp-ready')"
```

Example MCP configuration after installation (use the absolute executable
paths created inside your own virtual environment):

```toml
[mcp_servers.gen134-proof-quorum]
command = "/absolute/path/to/arg-quorum-mcp"

[mcp_servers.gen134-openrouter-review-dispatch]
command = "/absolute/path/to/arg-quorum-openrouter-mcp"
```

Restart/reload the MCP client, then verify:

- `gen134-proof-quorum` exposes exactly `review_artifact_quorum`;
- `gen134-openrouter-review-dispatch` exposes exactly `dispatch_review`.

Both processes use stdio JSON-RPC; do not type prompts into them. The OpenRouter
server requires `GEN134_OPENROUTER_ACCOUNT_PSEUDONYM` for zero-network preflight
and reads `OPENROUTER_API_KEY` only for live dispatch.

The installed offline MCP stores cases under
`<current-working-directory>/.agentreleasegate/cases` by default. Set
`GEN134_PROOF_CASE_ROOT` to an explicit writable directory when the MCP
process has a different working directory. Public inputs may come from the
package tree or current working directory; add other roots explicitly with
`GEN134_PROOF_INPUT_ROOTS`.

The effectful connector stores single-use authorization anchors, dispatch
claims, and generation IDs under
`<current-working-directory>/.agentreleasegate/state` by default. Set
`GEN134_PROOF_STATE_ROOT` to an explicit writable directory for a service or
read-only package install. Runtime state is never written into site-packages.

Live authorization validation also requires exact server-side
`GEN134_REVIEW_AUTHORIZATION_ID` and
`GEN134_REVIEW_AUTHORIZATION_SHA256` anchors. Never write or echo the API key
in the repository, MCP arguments, receipts, logs, or chat.

## Offline MCP examples

Call the one offline tool with one operation at a time. The shape is:

```json
{
  "operation": "campaign_status",
  "case_id": "my-public-artifact-v0-1",
  "arguments": {}
}
```

Bind a new case:

```json
{
  "operation": "bind_original",
  "case_id": "my-public-artifact-v0-1",
  "arguments": {
    "source_path": "C:\\absolute\\public-safe\\artifact",
    "artifact_id": "my-public-artifact-v0-1",
    "rubric_path": "C:\\absolute\\review-rubric.json",
    "entrypoints": ["README.md"],
    "authoring_mode": "human_with_agents",
    "source_kind": "git_worktree"
  }
}
```

Plan the exact prompt and dated routes:

```json
{
  "operation": "plan_multisubstrate",
  "case_id": "my-public-artifact-v0-1",
  "arguments": {
    "routes": "load the strict route objects from config/multisubstrate-roster.20260804.json",
    "prompt": "Review the bound artifact against the rubric. Return only the six-field v2 semantic JSON object.",
    "min_distinct_model_families": 8,
    "min_distinct_provider_accounts": 1,
    "expires_hours": 24
  }
}
```

The `routes` value above is explanatory shorthand: pass the JSON array itself,
not a filename string. Export each returned `assignment_id` with:

```json
{
  "operation": "export_handoff",
  "case_id": "my-public-artifact-v0-1",
  "arguments": {"assignment_id": "assign-..."}
}
```

## Effectful OpenRouter MCP

The effectful tool takes flat MCP arguments (not the offline tool's nested
`arguments` object). First preflight the complete one-to-six-assignment
OpenRouter class with zero network calls:

```json
{
  "operation": "preflight",
  "case_id": "my-public-artifact-v0-1",
  "assignment_id": null,
  "authorization_path": null
}
```

Inspect every projected/omitted file and copy the generated
`dispatch/CLASS_AUTHORIZATION_TEMPLATE.json` to a new authorization file
inside the case. Fill only its operator/directive/time placeholders. It binds
the exact endpoint, account pseudonym, public-data class, USD 0 ceiling, zero
retries, one post per assignment, and one-to-six exact child
assignment/model/preflight/request hashes and nonces. Save it only at
`dispatch/authorizations/<authorization-id>.json`. Hash the completed file,
bind its exact ID/SHA-256 through the two server-side authorization
environment variables, then restart/reload the dispatch MCP. The envelope is
hash-bound, not cryptographically signed.

Validate that file with a second zero-network call:

```json
{
  "operation": "preflight",
  "case_id": "my-public-artifact-v0-1",
  "assignment_id": null,
  "authorization_path": "dispatch/authorizations/auth-openrouter-public-v0-1.json"
}
```

Require `PREFLIGHT_PASS_ZERO_NETWORK`, `authorization_state: PASS`, and
`network_calls: 0`. Then keep WIP=1 and dispatch one independently single-use
child:

```json
{
  "operation": "dispatch_one",
  "case_id": "my-public-artifact-v0-1",
  "assignment_id": "assign-openrouter-...",
  "authorization_path": "dispatch/authorizations/auth-openrouter-public-v0-1.json"
}
```

The connector atomically consumes that child before exactly one non-streaming
inference POST. A timeout becomes `UNKNOWN_EFFECT`, consumes the child, and is
never retryable. Do not dispatch the next child until the current raw receipt
or outcome has been classified.

Only fixed live HTTPS transport may emit a `GATEWAY_RECEIPT_BOUND` candidate,
and only when response evidence proves exact requested/returned model binding,
generation/router metadata, non-BYOK routing, no cache hit/fallback, one upstream attempt
and selected endpoint, schema-valid semantic JSON, and `usage.cost == 0`.

See
`../../skills/review-artifact-quorum/references/dispatch-golden-path.md` for
the complete authorization fields, immutable evidence paths, and stop states.

## Manual Codex, Claude, and Gemini packets

For each fresh manual/UI session:

1. Attach exactly one generated `review_handoff.zip`.
2. Paste `INSTRUCTIONS.txt` and save the exact six-field v2 semantic JSON response.
3. Compute the raw response file SHA-256.
4. Fill the bundled `OPERATOR_RECEIPT_TEMPLATE.json` exactly, including the
   assignment ID, raw SHA-256, stable operator ID, observed platform/model
   label, UTC capture time, `cryptographic_signature: null`, and exact
   `I_IMPORTED_THE_EXACT_RAW_RESPONSE` attestation.
5. Call offline `import_review` with both paths:

```json
{
  "operation": "import_review",
  "case_id": "my-public-artifact-v0-1",
  "arguments": {
    "assignment_id": "assign-...",
    "raw_response_path": "C:\\absolute\\review.json",
    "operator_receipt_path": "C:\\absolute\\operator-receipt.json",
    "identity_mode": "OPERATOR_IMPORTED",
    "source_label": "claude-desktop-fresh"
  }
}
```

This binds an operator-observed import, not a provider receipt or model
signature.

## Close, reduce, synthesize, revise, replay

After the deadline or explicit collection decision:

1. `close_campaign` freezes valid, invalid, and missing assignments.
2. `reduce_v2` deterministically emits all issues, dissent, evidence tiers, and
   separate diversity/quality/remediation/runtime/human gates.
3. `render_synthesis` makes one frozen packet. Run it in one frontier family and
   `ingest_synthesis`; synthesis has zero vote weight.
4. Record a human disposition for every issue and build v1 without changing v0.
5. `freeze_revision` binds v1, the exact patch, and issue mapping.
6. `verify_revision` replays exact bytes/diff. It is not runtime proof unless a
   separate runtime receipt exists.
7. Use the other frontier family for a new held-out review.
8. `freeze_lineage` and `campaign_status` report remaining holds.

Do not reduce an open campaign or admit late returns. Start a successor case.

## Evidence accounting

- OpenRouter: gateway-receipt-bound only after accepted live HTTPS evidence;
  six model families remain one gateway/account domain.
- Direct provider: separate direct-provider-receipt-bound tier; currently zero.
- Local runtime: harness-attested lineage, no cloud-provider independence.
- Manual UI: operator-attributed exact bytes, zero direct-provider and gateway identity
  weight.
- Fixture/preflight: local connector evidence only, zero review/quorum weight.
- Synthesis: zero votes.

Count one canonical family once. Preserve aliases and derivatives as correlated
observations without extra family weight. Weak identity evidence cannot erase a
valid critical/high defect.

## Truthful public claim

Before any return:

> We prepared N blinded, hash-bound review assignments. No completed review or
> model-identity claim is implied.

After exact returns and revision exist:

> This case preserves exact original and revised artifacts, raw review evidence
> and dissent, explicit issue dispositions, frontier synthesis with zero vote
> weight, and offline patch replay. Its receipt reports observed canonical
> lineages, evidence tiers, gateway/account domains, runtime evidence, and all
> remaining holds.
