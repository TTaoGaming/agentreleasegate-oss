# Synthetic Runpod Job Release Gate

This is a small, dependency-free proof artifact for Runpod's **Software Engineer
(Full-Stack)** role. It accepts one JSON completion claim on standard input,
checks it against a captured provider response and a policy envelope, and emits
one strict JSON verdict on standard output.

> **Claim ceiling:** `SYNTHETIC_DOCS_BOUND_EXERCISE`. This is an unofficial,
> synthetic exercise based on public documentation. It is **not** a Runpod
> integration, benchmark, production control, discovered vulnerability, or
> statement about Runpod's implementation.

## Why this slice

The [current role](https://jobs.ashbyhq.com/runpod/b64a3935-931a-4b7f-9899-7ebe152164c5)
calls for full-stack work across Python and TypeScript on tools connecting AI
engineering to scalable infrastructure. A narrow job-lifecycle gate makes that
fit inspectable without pretending to have operated Runpod production systems.

The exercise uses only behaviors documented by Runpod:

- [Job states and metrics](https://docs.runpod.io/serverless/endpoints/job-states)
  defines `IN_QUEUE`, `IN_PROGRESS`, `RUNNING`, `COMPLETED`, `FAILED`,
  `CANCELLED`, and `TIMED_OUT`; only `COMPLETED` means successful completion.
- [Send API requests](https://docs.runpod.io/serverless/endpoints/send-requests)
  documents async `/run`, `/status`, `/retry`, per-job `executionTimeout`, TTL,
  and result retention.
- [Operation reference](https://docs.runpod.io/serverless/endpoints/operation-reference)
  shows async responses with `id` and state, completed responses with `output`,
  and retry restricted to failed or timed-out jobs.
- [Endpoint settings](https://docs.runpod.io/serverless/endpoints/endpoint-configurations)
  distinguishes execution timeout from job TTL and recommends retaining an
  execution timeout to stop runaway jobs.
- [Flash request error handling](https://docs.runpod.io/flash/apps/requests)
  shows queue-based failures carrying a top-level `error` in the job response.

## What the gate catches

| Fixture | Expected result | Release rule |
|---|---:|---|
| Missing job ID | `DENY` | A status cannot be bound to the submitted job. |
| Nonterminal claim | `HOLD` | Queue/running state is not completion proof. |
| Fabricated/tampered output | `DENY` | Recomputed canonical SHA-256 differs from the claim. |
| Retry exhaustion | `DENY` | Failed/timed-out job has used its policy retry limit. |
| Budget breach | `DENY` | Estimated cost exceeds the supplied envelope. |
| Execution timeout breach | `DENY` | Observed execution exceeds the supplied limit. |
| Dropped provider error | `DENY` | Raw `error` survives even if a normalizer omitted it. |
| Valid completed output | `ALLOW` | ID, terminal state, output hash, time, and budget agree. |

`ALLOW` means only that this deterministic synthetic gate found its local
contract satisfied. It does not establish delivery, service correctness,
Runpod behavior, or real cost.

## Run it

Prerequisites: Node.js 22.6+ and Python 3.10+. There are no package installs,
network calls, API keys, or environment variables.

PowerShell:

```powershell
npm test
npm run test:python

$case = Get-Content fixtures/cases.json -Raw | ConvertFrom-Json
$case[-1].input | ConvertTo-Json -Depth 10 -Compress | npm run gate --silent
```

Expected final command output:

```json
{"schema_version":"runpod.synthetic_job_release_gate.output.v1","verdict":"ALLOW","releasable":true,"rule_ids":[],"evidence":{"provider_job_id":"job-valid-1","provider_status":"COMPLETED","output_sha256":"sha256:9564f7e3efcb78e0ac85bb5e29c097846542b49b7eadcfca9cb61bbc38c12a66"},"claim_ceiling":"SYNTHETIC_DOCS_BOUND_EXERCISE"}
```

## Contract

- Input schema: [`schemas/input.schema.json`](schemas/input.schema.json)
- Output schema: [`schemas/output.schema.json`](schemas/output.schema.json)
- Seeded cases: [`fixtures/cases.json`](fixtures/cases.json)
- TypeScript gate: [`src/gate.ts`](src/gate.ts)
- JSON-only CLI: [`bin/run-gate.ts`](bin/run-gate.ts)
- Node tests: [`tests/gate.test.ts`](tests/gate.test.ts)
- Python consumer test: [`tests/test_cli_contract.py`](tests/test_cli_contract.py)

The gate intentionally uses the raw provider response as evidence, rather than
trusting a success-shaped summary. Its JSON output omits wall-clock time so the
same input produces byte-identical output. An outer receipt layer can add UTC,
source hashes, signer identity, and storage provenance without changing this
decision core.

## Honest gaps before production use

1. The JSON schemas are published contract documentation; the zero-dependency
   runtime uses explicit checks rather than a full JSON Schema validator.
2. Cost is supplied by the caller. It is not independently read from billing.
3. Retry counts, age, TTL, and timeout are supplied evidence and are not signed.
4. Canonicalization is local sorted-key JSON, not RFC 8785/JCS.
5. No live Runpod endpoint, webhook, SDK, authentication, retention race, or
   concurrent update was tested.
6. A production adapter should preserve the exact HTTP response bytes, request
   ID, observation time, and source hash, then test against Runpod's real API.
