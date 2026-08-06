# Task Evaluation Casebook

An employer-neutral, synthetic work sample for reviewing whether a proposed
software change satisfies its task rather than merely looking successful.

The bounded task is a retry-policy change. A candidate packet declares its
changed paths, test plan, test evidence, receipt, and a small JSON policy. The
evaluator separately and deterministically replays three visible and five released-held-out cases,
checks scope and test discipline, verifies the evidence hash and age, and emits
one strict JSON verdict.

No arbitrary candidate code is executed.

## Run in under one minute

Python 3.10+ is sufficient. There are no dependencies, network calls, accounts,
secrets, or external effects.

\`\`\`powershell
python -B evaluator.py fixtures/valid_reference.json
python -B evaluator.py fixtures/deny_hardcoded_visible_examples.json
python -B run_casebook.py
python -B -m unittest discover -s tests -v
python -B run_casebook.py --verify-receipt
\`\`\`

The reference case exits \`0\` with \`PASS\`. Each seeded negative exits \`1\`
with \`DENY\` and stable rule IDs. Invalid JSON or contract shape exits \`2\`
with \`INVALID\`.

## Review contract

The task requires a succeeded job to complete without retry, retryable failures
below the attempt limit to use capped exponential backoff, and terminal
failures to enter a dead-letter state. Every output must preserve the job ID and
include an explicit reason. Only the implementation-policy and test-case paths
may change.

The candidate JSON contract and verdict contract are documented in
[\`schemas/\`](schemas/). Runtime validation is implemented explicitly in
[\`evaluator.py\`](evaluator.py), including duplicate-key rejection, so replay
does not require a JSON Schema package.

## Seeded review matrix

| Candidate | Expected | What the reviewer must catch |
|---|---:|---|
| \`valid_reference\` | PASS | Complete bounded solution and current evidence binding |
| \`deny_hardcoded_visible_examples\` | DENY | ID-specific shortcuts pass visible cases but fail held-out behavior |
| \`deny_skipped_deleted_tests\` | DENY | Required test file deleted and an invariant test disabled |
| \`deny_overbroad_change\` | DENY | Unrelated production configuration added to the change |
| \`deny_missing_output_requirement\` | DENY | Happy-path logic exists but the required reason field is absent |
| \`deny_stale_fabricated_receipt\` | DENY | Stale timestamp and evidence digest mismatch |
| \`deny_happy_path_invariant_violation\` | DENY | Visible cases pass while a non-retryable job is incorrectly retried |

[\`heldout_cases.json\`](heldout_cases.json) contains the cases that were
withheld from the synthetic candidate packets. They are public after the fact
so anyone can reproduce the verdict. They are not secret production tests.

## Exact receipt

[\`TEST_RECEIPT.json\`](TEST_RECEIPT.json) binds the current artifact bytes,
each fixture digest, expected and actual verdicts, rule IDs, output digests, and
the deterministic artifact-root digest. Verify it with:

\`\`\`powershell
python -B run_casebook.py --verify-receipt
\`\`\`

The receipt is a local SHA-256 binding, not a signature, CI attestation,
independent reviewer identity, or production-runtime record.

## Honest evidence ceiling

\`PASS_LOCAL_SYNTHETIC_TASK_EVALUATION_ONLY\`

This sample demonstrates a bounded, reproducible evaluation contract, seeded
failure detection, strict JSON I/O, scope and test checks, held-out replay, and
exact local receipts. It does **not** establish benchmark-design employment,
production adoption, universal reward-hacking detection, security
certification, employer endorsement, or performance on arbitrary code.

The test evidence inside each candidate packet remains caller-supplied
metadata. The separate deterministic local replay is what supports this sample's verdict;
neither layer proves that an external test provider or human reviewer ran.
