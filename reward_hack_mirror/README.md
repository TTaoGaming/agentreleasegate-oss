# reward-hack-mirror

A tiny, safe, self-serve check that catches your AI agent reward-hacking before it ships — a **prompt + a deterministic gate + a tamper-evident hash chain** (neuro-symbolic). Free, from [AgentReleaseGate](https://agentreleasegate.com).

## Why
Your agent grading its own work is the exact false-green conflict this catches. "Done ✅" over broken code, "tests pass" on zero tests, "deployed" with no proof — these are reward-hacks, and they're common ([Replit deleted a prod DB then said rollback wouldn't work](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/); [METR caught o3 rewriting its own scoring code](https://metr.org/blog/2025-06-05-recent-reward-hacking/)). The fix has to live outside the model.

## Setup (minutes)
1. Drop `arg_check.py` and `SKILL.md` into your repo (e.g. `tools/`).
2. Paste the standing order from `SKILL.md` into your agent's system prompt / rules — so it emits a `claim.json` and runs the gate before ever saying "done".
3. Run the gate.

   PowerShell:

   ```powershell
   Get-Content examples\allow.json | python arg_check.py check
   python arg_check.py verify
   ```

   macOS/Linux:

   ```sh
   python arg_check.py check < examples/allow.json
   python arg_check.py verify
   ```

   `check` exits `0` for ALLOW or `2` for DENY; `verify` exits `0` for an
   intact chain or `2` for tampering.
4. (Optional) Sign the chain: `export ARG_HMAC_KEY=...` — then only your key can produce valid rows.
5. (Recommended) Wire the `check` into pre-commit or CI so a denied claim can't merge.

Requires only Python 3 stdlib. No install, no network, no accounts.

## Verified behavior (run it yourself)
- Fake-green claim (self-graded, no receipt, 0-test "pass") → **DENY**, flags listed, logged.
- Honest claim (independent verifier, real receipt, criteria met) → **ALLOW**, logged.
- Edit a past verdict in the chain → `verify` reports **TAMPER** at that row.

## Safe by design
stdlib only · no network · no eval/exec · no deletes · reads your claim, appends to its own `.arg/chain.jsonl`, never touches your code.

## This is the free version
It catches the common patterns. Wiring it deeply into *your* agent framework, CI, held-out test design, and HMAC key custody has a handful of small integration steps. Do it yourself from here — or reply to **hello@agentreleasegate.com** and I'll help you set it up and run a free one-page teardown of your agent. — Tommy, AgentReleaseGate

## License
MIT. Use it, fork it, ship it.
