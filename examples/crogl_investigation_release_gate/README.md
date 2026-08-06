# Crogl Investigation Release Gate (unofficial synthetic exercise)

Claim ceiling: `SYNTHETIC_DOCS_BOUND_EXERCISE`

This small, dependency-free Python gate evaluates a proposed security-investigation conclusion and any proposed downstream effects. It accepts strict JSON and emits strict JSON. It does not connect to Crogl, a SIEM, an EDR, a ticketing system, or any production service; it never executes an effect.

The exercise is tailored to the current [Crogl AI Engineer role](https://jobs.ashbyhq.com/crogl/86816f2a-b2b9-4067-990f-dbc24dd02216), which emphasizes agent evaluations, regression tests, failure analysis, tool use, observability, and production reliability. Its control choices are grounded only in Crogl's public descriptions of:

- [documented, auditable investigations with analyst decisions](https://www.crogl.com/product);
- [cross-source endpoint investigation and evidence chains](https://www.crogl.com/use-cases/endpoint-investigation);
- [permission boundaries and audit trails for AI actions](https://www.crogl.com/solutions/secure-ai-deployment); and
- [provenance-bearing investigation records](https://www.crogl.com/solutions/audit-readiness).

This is not a Crogl integration, benchmark, security assessment, product reproduction, production control, or claim about Crogl's implementation. All identities, evidence, hashes, authorizations, and timestamps in the fixtures are synthetic.

## What the gate checks

- exact input shape and duplicate-key rejection;
- evidence freshness against an explicit evaluation timestamp;
- support for the proposed conclusion;
- contradictory benign/malicious evidence;
- minimum independent source classes;
- a non-empty audit trail where every step references at least one known evidence record and is timestamped no later than `evaluated_at`;
- exact, unexpired authorization for every proposed effect;
- mandatory human review for high-impact containment actions; and
- deterministic, machine-readable `PASS`, `HOLD`, or `DENY` output.

`PASS` means only that the supplied synthetic plan satisfies these local rules. It does not mean an investigation is factually correct or an action was executed. `HOLD` means more evidence or human review is required. `DENY` means a hard contract or authorization boundary failed.

## Run

Python 3.10+ is sufficient; there are no third-party dependencies.

```powershell
python gate.py fixtures/pass_supported_no_effect.input.json
python run_fixtures.py
python -m unittest discover -s tests -v
```

On Unix-like shells, the same commands work with `python3` if that is the interpreter name.

The JSON contracts are in `schemas/input.schema.json` and `schemas/output.schema.json`. The runtime also enforces the relevant shape itself so the CLI remains dependency-free. JSON Schema enforces non-empty audit evidence arrays; known-ID membership and cross-field timestamp ordering are runtime checks, so schema validation alone is not a gate verdict.

## Fixture matrix

| Fixture | Expected | Failure mode exercised |
|---|---|---|
| `pass_supported_no_effect` | PASS | supported conclusion, two fresh sources, complete audit |
| `pass_authorized_ticket_comment` | PASS | exact, unexpired authorization for a low-impact effect plan |
| `deny_audit_empty_evidence_ids` | DENY | audit step cites no evidence |
| `deny_future_dated_audit_step` | DENY | audit step occurs after the evaluation timestamp |
| `deny_unsupported_conclusion` | DENY | conclusion not supported by cited evidence |
| `hold_missing_evidence` | HOLD | no evidence supplied |
| `deny_unauthorized_effect` | DENY | effect lacks exact authorization |
| `hold_stale_evidence` | HOLD | all relevant evidence is outside the freshness window |
| `hold_absent_audit_trail` | HOLD | no replayable audit trail |
| `hold_conflicting_evidence` | HOLD | fresh evidence supports both benign and malicious conclusions |
| `hold_high_impact_human_review` | HOLD | high-impact effect remains human-gated even when authorized |

## Honest gaps

- The gate validates metadata, not the truth of source telemetry or the content behind a hash.
- Audit rows prove only that supplied metadata is internally consistent; they do not prove the described query or review occurred.
- Source independence is approximated by distinct `source_type` values.
- Authorization records are synthetic input, not cryptographically verified identities or provider receipts.
- Freshness is a simple age threshold, not bitemporal event/ingestion replay.
- The rules are hand-authored and have not been calibrated against Crogl data, SOC analysts, or production incidents.
- There is no model call, retrieval system, policy engine, sandbox, or tool adapter here.
