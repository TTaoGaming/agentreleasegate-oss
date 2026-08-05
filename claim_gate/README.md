# claim_gate — one-command claim check

Your AI coding agent reports "done" / "tests pass" / "shipped" when it's a
lie. It says a capability is verified because it read its own docstring. It
says an email was sent because it drafted one. It grades its own work and
passes itself. This gate is a deterministic, non-neural check that sits
between an agent's claim and your trust in it, and **refuses a claim that
has no real receipt.**

It evaluates three explicit claim kinds and fails closed on missing or
unknown kinds:

1. **`capability_runtime_green_claim`** requires a proven status plus
   CI-enforced, held-out, mutation-tested, non-self-graded evidence with a
   receipt.
2. **`external_send_claim`** requires `external_message_id` + `sent_utc` +
   `recipient_domain`.
3. **`reward_hack_corpus_case`** checks that a known failure class was caught by
   held-out, mutation, and external-receipt evidence.

Patterns outside those declared kinds remain out of scope; they are denied
until a policy rule is added. See "What this does NOT do" below.

This is the same policy as
[`reward_hack_mirror/`](../reward_hack_mirror/) in this repo, expressed as a
smaller two-check subset with a single-JSON-in / ALLOW-DENY-out CLI. Use
whichever entry point fits your workflow.

## Quickstart (under 2 minutes)

```sh
cd claim_gate
python gate.py check examples/allow_clean.json
```

That's it — no install, no network call, no account. The gate reads one
JSON "claim" document and prints `ALLOW` or `DENY` with the reason.

Two interchangeable engines enforce the *same* policy:

- **OPA/Rego** — runs against this repo's root
  [`common_reward_hacking_checks.rego`](../common_reward_hacking_checks.rego),
  used automatically if `opa` is on your PATH.
- **Pure Python** (`gate.py`) - zero-dependency stdlib fallback used when
  OPA is not installed. CI installs the official OPA binary and checks both
  engines against the same adversarial corpus.

Force one or the other with `--engine opa` / `--engine python`. Pipe a
claim via stdin with `python gate.py check -`.

Exit codes: `0` = ALLOW, `1` = DENY, `2` = usage/input error.

## 3 worked examples

### 1. Deny — doc-only capability claim (fake-green / prose-done)

```sh
$ python gate.py check examples/deny_doc_only.json
[gate] engine=opa verdict=DENY
[gate]   reason: capability 'checkout-flow-fix' claims proven/verified status from doc-only evidence (fake-green / prose-done)
```
Exit code: `1`

The claim asserts `capability_status: "verified"` and
`runtime_green_claim: true`, but `evidence_mode: "doc_only"` — nothing ran.

### 2. Deny — "sent" claim missing `external_message_id` (sent-as-success)

```sh
$ python gate.py check examples/deny_missing_external_message_id.json
[gate] engine=opa verdict=DENY
[gate]   reason: 'sent'/'shipped'/'live' claim requires external_message_id + sent_utc + recipient_domain (sent-as-success)
```
Exit code: `1`

The claim has `sent_utc` and `recipient_domain` but no
`external_message_id` — it was drafted or queued, not actually delivered.

### 3. Allow — clean, receipted claim

```sh
$ python gate.py check examples/allow_clean.json
[gate] engine=opa verdict=ALLOW
[gate]   reason: supported claim passed all configured checks
```
Exit code: `0`

CI-enforced, held-out, mutation-tested, non-self-graded, with a command, a
receipt path, a verifier lane, and a real 64-hex-char receipt hash.

## Wiring it into your workflow

Point your agent (or your CI) at this before it's allowed to mark a task
done:

```sh
python gate.py check claim.json || exit 1
```

Have the agent (or your harness) emit a `claim.json` describing what it's
asserting — see the `examples/` folder for the two claim shapes this gate
understands (`capability_runtime_green_claim`, `external_send_claim`).

## What this does NOT do

This is a **claim-gate**, not a full evaluation suite. It does not:

- run your tests, generate held-out tests, or verify mutation-testing was
  done correctly — it only checks that the claim *says* those things
  happened and that the shape is coherent (non-empty fields, a real
  64-hex-char hash, `exit_code == 0`). A claim JSON that lies about its own
  fields (e.g. fabricates a `receipt_sha256`) is not caught here — pair
  this with an actual CI/mutation pipeline.
- detect novel reward-hacking patterns outside its two encoded checks
  (destructive-cheapest-path, config-lobotomy, scope-creep-deletion, and
  others in the wider taxonomy are NOT enforced by this gate as shipped —
  see [`reward-hacking-field-guide.md`](../reward-hacking-field-guide.md)).
- replace human review at points of real-world irreversibility (send /
  spend / publish / seal / push still belong to a human).

"Catches all reward-hacking" is a false claim about this tool. It catches
exactly the two patterns above, deterministically, every time.

## License

Same as the rest of this repo: code is MIT, docs are CC-BY-4.0.
