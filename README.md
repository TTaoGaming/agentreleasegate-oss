# AgentReleaseGate — open resources

[AgentReleaseGate](https://agentreleasegate.com) runs pre-release
adversarial audits for AI agents: reward-hacking, eval-gaming, and
false-green results — the failures internal evals structurally miss,
because the same team usually builds and grades them.

This repo is our free, public proof-of-work. No signup, no pitch required
to use any of it.

## Start here: catch your agent faking "done" in 2 minutes

**[`reward_hack_mirror/`](reward_hack_mirror/)** — a tiny, zero-dependency
check: your agent emits a `claim.json` when it says done, a deterministic
gate applies 8 reward-hack rules, and every verdict is appended to a
tamper-evident, bitemporal hash chain. Python stdlib only — no network, no
`eval`/`exec`, no deletes, no install, no account.

```sh
cd reward_hack_mirror
python arg_check.py check < your_claim.json     # exit 0 allow / 2 deny
python arg_check.py verify                       # exit 0 intact / 2 tampered
```

Read [`reward_hack_mirror/README.md`](reward_hack_mirror/README.md) for the
full loop and the standing order to paste into your agent's system prompt.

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

For a role-specific example, see the
[`examples/prairielearn_question_release_gate/`](examples/prairielearn_question_release_gate/)
candidate work sample. It has deterministic Python and Node checks plus seven
negative fixtures, but honestly remains on hold for human and PrairieLearn
runtime review.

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
- **[`claim_gate/`](claim_gate/)** — a smaller, two-check CLI over the same
  root `common_reward_hacking_checks.rego` policy: one JSON claim file in,
  `ALLOW`/`DENY` out, with an OPA engine and a zero-dependency pure-Python
  fallback that are verified to agree.
- **[`examples/outreach-fire-window-skill.md`](examples/outreach-fire-window-skill.md)**
  — a real "agent skill" definition (the kind of structured, reusable
  instruction file we use to keep our own agents from claiming an email
  was "sent" when it wasn't) as an example of the pattern.
- **[`mcp_server/server.py`](mcp_server/server.py)** — the reward-hacking
  check, wired as a real [Model Context Protocol](https://modelcontextprotocol.io/)
  server. Any MCP client (Claude, VS Code Copilot, Antigravity, etc.) can
  call `check_reward_hacking_claim` directly. We use this ourselves - it's
  not a demo.

## How we work

We check other people's agents for exactly the failure this repo's own
process has to avoid: claiming something is done, tested, or sent without
a real, checkable receipt. The policy above is the same style of check we
run internally — just generalized and stripped of anything specific to our
own tooling.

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

## Support this free tool

<!-- TODO(operator): replace with a real Ko-fi / GitHub Sponsors / Stripe
     payment link once created - see chat for the setup guide. Not wired
     yet; do not treat this section as done until a real URL is here. -->
If this saved you from shipping a fake-green, a tip is welcome (link
coming soon) - or just open an issue with a reward-hack pattern we're
missing.

## License

Code (`*.rego`) is MIT. Docs (`*.md`) are CC-BY-4.0. Use it, share it,
credit appreciated but not required.
