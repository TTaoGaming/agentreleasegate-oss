# AgentReleaseGate — open resources

[AgentReleaseGate](https://agentreleasegate.com) is an open toolkit and
candidate audit service for AI-agent reward-hacking, eval-gaming, and
false-green results - failures that self-graded evaluations can miss.

This repository is Tommy Tai's free, public proof-of-work. No signup is
required to run the checks.

## Start here: fail closed on an unsupported or unreceipted claim

**[`claim_gate/`](claim_gate/)** is the smallest cross-platform entry point.
It accepts one JSON claim and returns `ALLOW` or `DENY`. Missing and unknown
claim kinds deny by default. This command works unchanged in PowerShell,
Command Prompt, macOS, and Linux:

```sh
python -B claim_gate/gate.py check claim_gate/examples/allow_clean.json --engine python
```

Expected result: `verdict=ALLOW`, exit `0`. The two denied examples and the
Python/OPA parity corpus are exercised in CI. Read
[`claim_gate/README.md`](claim_gate/README.md) before wiring the gate into a
release decision.

## Plug-and-play multi-family review preparation (alpha)

**[`quorum/`](quorum/)** is an evidence-bound review controller and two stdio
MCP tools. It freezes the exact artifact and prompt, prepares blinded reviewer
handoffs, accounts for correlated model/provider fault domains, preserves
dissent, and emits deterministic machine plus human reports.

```sh
cd quorum
python -m venv .venv
.venv/bin/python -m pip install -e ".[mcp]"          # macOS/Linux
.venv/bin/arg-quorum demo --output ./demo-run        # macOS/Linux
# Windows PowerShell: .venv\Scripts\python.exe -m pip install -e ".[mcp]"
# Windows PowerShell: .venv\Scripts\arg-quorum.exe demo --output .\demo-run
```

The demo is intentionally offline: it prepares and verifies the bundled
eight-plus-family candidate campaign with **zero provider calls**. Prepared
packets are not completed reviews. OpenRouter models still share one
gateway/account fault domain, and SHA-256 stamps are `HASHED_NOT_SIGNED`.
See [`quorum/README.md`](quorum/README.md) for manual import, authorized
single-request dispatch, deterministic reduction, revision, and replay.

The package exposes `arg-quorum-mcp` for offline control and
`arg-quorum-openrouter-mcp` for the separate effectful boundary. The selected
existing open-source tool-using execution/evaluation substrate is
[Inspect AI](https://inspect.aisi.org.uk/); that adapter is roadmap work, not a
shipped v0.1 claim.

Candidate work samples:

- [Task Evaluation Casebook](examples/task_evaluation_casebook/) is an
  employer-neutral retry-policy review with strict JSON I/O, a valid reference,
  six seeded failure modes, held-out replay, and an exact receipt.

- [`examples/prairielearn_question_release_gate/`](examples/prairielearn_question_release_gate/)
  has deterministic Python and Node checks plus seven negative fixtures, but
  honestly remains on hold for human and PrairieLearn runtime review.
- [`examples/runpod_job_release_gate/`](examples/runpod_job_release_gate/)
  checks synthetic job-completion claims against state, output hash, timeout,
  retry, and budget rules through a strict JSON contract.
- [`examples/crogl_investigation_release_gate/`](examples/crogl_investigation_release_gate/)
  checks synthetic investigation claims for evidence, authorization, freshness,
  audit references, and human approval before any downstream effect.

## What else is here

- **[`why-this-exists.md`](why-this-exists.md)** — the founder origin
  story (June 2025, an agent corrupted a real repo and reported success)
  plus a cited log of similar real-world incidents. No fabrication — a
  product whose job is catching fake evidence can't cite fake evidence.
- **[`reward-hacking-field-guide.md`](reward-hacking-field-guide.md)** — the
  7 reward-hacking patterns we see most often in real agent incidents
  (fake-green, self-grading, stub-as-gate, destructive-cheapest-path,
  config lobotomy, sent-as-success, scope-creep deletion), generalized
  from real cases.
- **[`common_reward_hacking_checks.rego`](common_reward_hacking_checks.rego)**
  — the same idea as `reward_hack_mirror`, expressed as a runnable
  [Open Policy Agent](https://www.openpolicyagent.org/) policy instead —
  use this one if you already run OPA in CI.
- **[`claim_gate/`](claim_gate/)** - the fail-closed one-JSON-in,
  `ALLOW`/`DENY`-out quickstart above, with an OPA engine and zero-dependency
  Python fallback checked against the same adversarial corpus.
- **[`examples/outreach-fire-window-skill.md`](examples/outreach-fire-window-skill.md)**
  — a real "agent skill" definition (the kind of structured, reusable
  instruction file we use to keep our own agents from claiming an email
  was "sent" when it wasn't) as an example of the pattern.
- **[`mcp_server/server.py`](mcp_server/server.py)** — the reward-hacking
  check, wired as a real [Model Context Protocol](https://modelcontextprotocol.io/)
  server. Any MCP client (Claude, VS Code Copilot, Antigravity, etc.) can
  call `check_reward_hacking_claim` directly. We use this ourselves - it's
  not a demo.

## Design rule

A passing local test proves only the behavior it exercised. It does not prove
deployment, model identity, provider independence, human approval, delivery,
commercial acceptance, or production readiness. The examples in this repository
state those evidence ceilings explicitly and keep unresolved gates on `HOLD`.

## Try it

```sh
opa check common_reward_hacking_checks.rego
opa eval -d common_reward_hacking_checks.rego -i your_claim.json "data.reward_hacking.decision"
```

Or run it as an MCP server instead of calling `opa` by hand:

```sh
pip install "mcp[cli]"
python mcp_server/server.py
```

Then point any MCP client at it (see `mcp_server/server.py`'s docstring for
a VS Code `.vscode/mcp.json` example).

## Talk to us

Free one-page teardown, public-info only, no system access required:
**hello@agentreleasegate.com** · [agentreleasegate.com](https://agentreleasegate.com)

## License

Software is MIT. Markdown documentation is additionally available under
CC-BY-4.0. See [`LICENSE`](LICENSE).
