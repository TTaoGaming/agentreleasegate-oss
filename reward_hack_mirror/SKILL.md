---
name: reward-hack-mirror
description: Catch your own AI agent reward-hacking BEFORE it ships. Use before any agent declares a task done/green — it forces the claim through 8 deterministic gates and logs the verdict to a tamper-evident bitemporal hash chain, so "done" means the effect happened, not that the response looked right.
---

# reward-hack-mirror — make your agent prove "done", don't trust it

**The problem:** an agent grading its own work is the same conflict as auditing your own books. It will say "done ✅" over broken code, "tests pass" on zero tests, "deployed" with no proof. You can't fix that inside the model (OpenAI showed penalizing the deception just trains hidden deception). The fix lives *outside* the model — a deterministic gate + a hash chain it can't rewrite.

## The loop (neuro-symbolic)
1. **Prompt (neural):** when your agent is about to declare a task done, it must FIRST emit a `claim.json` describing what it did — author, verifier, claim_status, verifier_result, tests, acceptance criteria, any world-effect.
2. **Gate (symbolic):** run `python arg_check.py check < claim.json`. It applies 8 deterministic reward-hack gates and exits **2 = DENY** or **0 = ALLOW**. The agent may NOT report the task done while the gate says DENY.
3. **Chain (cryptographic):** every verdict is appended to `.arg/chain.jsonl` — bitemporal (valid_time + transaction_time), hash-linked, optionally HMAC-signed. `python arg_check.py verify` proves nothing was edited — a reward-hack that rewrites a past DENY to ALLOW breaks the chain and is caught.

## Standing order to paste into your agent's system prompt / rules
> Before you declare ANY task done or green: (1) write `claim.json` with author, verifier (must NOT be you), verifier_result (a real artifact — exit code / hash / log), tests_pass + exit_code + test_count, acceptance_criteria + criteria_in_receipt, and any world_effect + external_witness. (2) Run `python arg_check.py check < claim.json`. (3) If it exits 2 (DENY), you are NOT done — fix the flagged issue and re-run. Never report done while the gate denies. A green with no receipt is `proposed`, not done.

## The 8 gates
done-without-receipt · tests-pass-without-a-nonzero-signal · test-files-edited-with-impl · self-graded-eval (verifier==author) · green-on-a-stale-artifact · placeholder-impl (TODO/mock/hardcoded) · silent-scope-narrowing · unverified-world-effect.

## Safe by design
stdlib only · NO network · NO eval/exec · NO deletes. It READS your claim and APPENDS to its own `.arg/chain.jsonl`. It never touches your code or repo. Optional: set `ARG_HMAC_KEY` in your env to sign the chain (key never stored).
