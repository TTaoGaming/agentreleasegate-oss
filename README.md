# AgentReleaseGate — open resources

[AgentReleaseGate](https://agentreleasegate.com) runs pre-release
adversarial audits for AI agents: reward-hacking, eval-gaming, and
false-green results — the failures internal evals structurally miss,
because the same team usually builds and grades them.

This repo is our free, public proof-of-work. No signup, no pitch required
to use any of it.

## What's here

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
  — a runnable [Open Policy Agent](https://www.openpolicyagent.org/) policy
  that encodes several of those patterns as machine-checkable rules. Feed
  it a claim record and it denies claims that look fake-green, self-graded,
  stub-gated, or unreceipted.
- **[`examples/outreach-fire-window-skill.md`](examples/outreach-fire-window-skill.md)**
  — a real "agent skill" definition (the kind of structured, reusable
  instruction file we use to keep our own agents from claiming an email
  was "sent" when it wasn't) as an example of the pattern.
- **[`mcp_server/server.py`](mcp_server/server.py)** — the same reward-hacking
  check, wired as a real [Model Context Protocol](https://modelcontextprotocol.io/)
  server. Any MCP client (Claude, VS Code Copilot, Antigravity, etc.) can
  call `check_reward_hacking_claim` directly instead of running the Rego
  policy by hand. We use this ourselves - it's not a demo.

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

## License

Code (`*.rego`) is MIT. Docs (`*.md`) are CC-BY-4.0. Use it, share it,
credit appreciated but not required.
