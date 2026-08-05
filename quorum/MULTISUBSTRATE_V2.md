# Gen134 multi-substrate proof quorum v2

This package implements one auditable path:

```text
exact v0 artifact or capsule + one rubric/prompt
-> blinded route plan and sealed packets
-> separately authorized API dispatches and manual UI imports
-> exact raw returns and immutable collection close
-> deterministic issue/evidence reduction
-> frontier synthesis with zero vote weight
-> human dispositions
-> exact v1 patch and offline replay
-> held-out frontier review
```

Call this an **evidence-bound multi-family review panel**. SHA-256 receipts are
`HASHED_NOT_SIGNED`; they are not model signatures, certification, runtime
proof, or human approval.

## Two MCP boundaries

The offline stdio server `mcp_server/server.py` exposes one tool,
`review_artifact_quorum`. It is authoritative for:

- `bind_original`;
- `plan_multisubstrate`;
- `export_handoff`;
- `import_review` or transport-envelope `ingest_review`;
- `close_campaign` and `reduce_v2`;
- `render_synthesis` and `ingest_synthesis`;
- `freeze_revision`, `verify_revision`, and `freeze_lineage`;
- `campaign_status`.

It has no provider client, credential access, browser control, spend, send,
deploy, push, or publish capability.

The separate effectful stdio server `mcp_server/openrouter_server.py` exposes
one tool, `dispatch_review`, with `preflight` and `dispatch_one`. It
preflights an exact one-to-six-assignment class, validates one class
authorization, and transports one independently single-use child at a time.
It cannot plan, reduce, synthesize, revise, or choose an arbitrary URL/model.

## One golden path

1. Bind one public-safe source tree or capsule and one rubric/prompt.
2. Plan strict routes, canonical lineages, developer organizations, gateways,
   and account/fault domains.
3. Export one sealed ZIP per assignment.
4. Run zero-network `dispatch_review.preflight` across the exact OpenRouter
   class. Inspect omitted files and copy/fill the generated class template.
5. Re-run `preflight` with `authorization_path`; require authorization PASS.
6. Run `dispatch_review.dispatch_one` for one authorized child. It atomically
   consumes that child before exactly one non-streaming POST; retries and
   fallbacks remain zero. Classify it before the next child.
7. Run the Codex, Claude Desktop, and Gemini/Antigravity packets in fresh,
   blinded sessions. Save exact JSON and separately fill each operator receipt.
8. Admit exact gateway envelopes through `ingest_review` and manual returns
   through `import_review`.
9. Close once, reduce deterministically, and preserve all findings and dissent.
10. Render a frozen synthesis packet for one frontier family. Ingest its exact
   response with zero vote weight.
11. Record human dispositions, freeze v1 and its issue map, replay, and use the
    other frontier family for a new held-out review.
12. Freeze lineage and report every remaining hold.

Legacy v1 campaign operations remain for archaeology. Do not use the legacy
`reduce` receipt for a new multi-substrate public claim.

## Evidence tiers

| Tier | What is actually observed | Identity/independence ceiling |
|---|---|---|
| `GATEWAY_RECEIPT_BOUND` | Fixed live OpenRouter HTTPS transport preserves exact raw response, returned model/generation/router metadata, one upstream attempt, and non-streaming response `usage.cost == 0` | Attributed canonical family through one OpenRouter gateway/account domain |
| `DIRECT_PROVIDER_RECEIPT_BOUND` | Exact direct-provider response and receipt metadata | Direct provider/account, subject to provider routing semantics |
| `LOCAL_RUNTIME_ATTESTED` | Exact local harness and loaded-model metadata | Declared local lineage; no cloud-provider independence |
| `OPERATOR_UI_OBSERVED` | Exact UI JSON plus a separately supplied operator import receipt | Operator-attributed lineage; zero direct-provider and gateway identity weight |
| `LOCAL_FIXTURE_ONLY` | Deterministic preflight or injected transport exercises local connector/parser/bridge | Zero live-return, cost, identity, or quorum weight |
| unknown/self-reported | Missing or model-authored identity evidence | Zero |

All schema-valid, hash-bound findings enter the issue and quality ledgers.
Weak identity evidence lowers attribution weight; it does not erase a defect.

Six accepted OpenRouter model lineages may add six family observations, but they
remain one OpenRouter gateway/account fault domain. Never call them six
independent providers.

## API dispatch contract

The allowlist is
`config/openrouter-free-allowlist.20260804.json`. It fixes the HTTPS endpoint,
connector, environment-variable names, size ceilings, and six exact model IDs.
Catalog visibility and `:free` are route candidates, not live availability or
observed billing proof.

Preflight first, then bind one class authorization to the exact endpoint,
account pseudonym, public-data class, time window, zero retry/cost ceilings,
and one-to-six child assignment/model/preflight/request hashes and nonces.
Each child permits one inference attempt and is atomically consumed before its
POST. Do not accept any effectful field from model output.
Save the envelope only at `dispatch/authorizations/<authorization-id>.json`
and bind its exact ID/SHA-256 through `GEN134_REVIEW_AUTHORIZATION_ID` and
`GEN134_REVIEW_AUTHORIZATION_SHA256` in the dispatch server environment.

Force `X-OpenRouter-Metadata: enabled`, no cache, and no fallback. Require the
returned model and generation ID, non-BYOK router metadata, one upstream
attempt/selected endpoint, and non-streaming response `usage.cost == 0`.
Unknown/nonzero cost, cache hit, fallback, missing metadata, malformed JSON,
identity mismatch, or timeout stays HOLD/ANDON and blocks the next
dispatch. A POST timeout consumes that authorization child as
`UNKNOWN_EFFECT`; never retry it.

Preserve exact request bytes, sanitized headers, raw response bytes, and
router/usage metadata without writing or echoing the API key. Report one
inference POST and its response validation separately. Text projection must
enumerate omitted binary, unsupported, and oversize files; a partial
projection is not a full-artifact review.

## Exact manual import contract

Each handoff ZIP includes the exact artifact, request, instructions, semantic
output schema, operator-receipt schema, and fill-in receipt template.

The operator must save the exact six-field JSON response, compute its SHA-256,
and fill the template without adding/removing fields. The receipt binds
assignment ID, raw SHA-256, operator ID, observed platform/model label, UTC
capture time, the exact attestation `I_IMPORTED_THE_EXACT_RAW_RESPONSE`, and
`cryptographic_signature: null`.

Call `import_review` with both `raw_response_path` and
`operator_receipt_path`, using `identity_mode: OPERATOR_IMPORTED`. The importer
validates the separately supplied receipt and never mints or repairs the
operator attestation. Missing or mismatched evidence fails closed before a
review return is persisted.

## Prepared Agent Release Gate campaign

Case:

`cases/agentreleasegate-oss-v0-2-multiquorum-20260804/`

- v0 content SHA-256:
  `9fc4d7dedaa5b16ec157e941f08dd94113d06a8f3a20d80cefe026521ee336e2`;
- v0 manifest SHA-256:
  `d7250a9899408e13d496d53579296fa738744052ddc0c0b143b3312068a9898d`;
- configured candidate lineages: 9;
- configured model developers: 7;
- configured top-level UI/gateway account domains: 4;
- exported handoff ZIPs: 9;
- fresh returned reviews: 0;
- gateway-receipt-bound reviews: 0;
- direct-provider-receipt-bound reviews: 0;
- live external effects performed by the Gen134 build/tests: 0.

The candidate roster combines fresh-session Codex, Claude Desktop, and
Antigravity slots with six exact OpenRouter free-catalog slugs. The connector's
fixture tests do not change the zero live-return count.

## Current state and next live gate

The offline controller and sealed packets are built. The OpenRouter connector
is locally fixture-testable, but no live Gen134 provider call, observed
response cost, or gateway-bound return has occurred. Historical
LiteLLM/Ollama ports and earlier vendor receipts remain stale and out of scope.

The next live gate starts with the class: run zero-network preflight, inspect
the projection/omission ledgers, copy/fill the class authorization, and validate
it with a second preflight. Then explicitly authorize one `dispatch_one`. Do
not dispatch a second child until the first raw gateway envelope is imported
and its observed-cost/identity evidence is classified.
