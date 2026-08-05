# Unofficial PrairieLearn AI Question Release Gate

An independent candidate work sample that turns a constrained synthetic intake
specification into a PrairieLearn-shaped v3 question, then checks the result
with two deliberately different local implementations:

- a deterministic Python builder and behavioral probe; and
- a dependency-free Node.js preflight that treats generated files as untrusted.

The preflight checks the required three-file package, `info.json` v3 metadata
and UUID shape, Mustache parameters against generated parameters,
`answers-name` against `correct_answers`, accessible labels, unsafe markup, and
unexpected files. Seven committed broken fixtures demonstrate that these checks
fail closed.

**This project is unofficial and is not affiliated with, endorsed by, reviewed
by, or contributed to PrairieLearn.** The question is original synthetic
content. It has not been imported into or exercised against a PrairieLearn
runtime.

## Why this is a useful hiring artifact

AI-assisted content generation is easy; releasing trustworthy content is the
harder systems problem. This small artifact demonstrates a bounded intake ABI,
deterministic generation, independent static and behavioral checks, negative
tests, exact-byte review binding, and a human-owned release gate. It is a
concrete example of using agents to propose work while keeping acceptance under
machine-checkable constraints.

## Repository map

- `source_spec.json` - allowlisted synthetic source and provenance statement.
- `build_question.py` - deterministic source-to-package transformer.
- `generated/intervalTimeUnderTension/` - staged v3-shaped question package.
- `preflight.mjs` - dependency-free, fail-closed Node.js package preflight.
- `validate_proof.py` - Python behavioral probe and human-review gate.
- `tests/test_proof.py` - nine Python tests.
- `tests/preflight.test.mjs` - valid-package and seven negative-fixture tests.
- `fixtures/broken/` - intentionally invalid packages, each with one named fault.
- `human_review.json` - deliberately pending and bound to exact package bytes.
- `run_checks.py` - one command that runs every bounded local check.

## Reproduce

Requirements: Python 3.10+ and Node.js 20+. No third-party packages or network
access are required.

```powershell
python -B build_question.py --check
node preflight.mjs generated/intervalTimeUnderTension
python -B validate_proof.py --structure-only
python -B -m unittest discover -s tests -p test_proof.py -v
node --test tests/preflight.test.mjs
python -B validate_proof.py
python -B run_checks.py --write-receipt
```

The sixth command intentionally exits `2` with `HOLD_HUMAN_REVIEW`. That is the
expected safe state until a human reviews the exact bundle and a current
PrairieLearn environment renders and exercises it.

To regenerate after an intentional spec change:

```powershell
python -B build_question.py --write
python -B run_checks.py --write-receipt
```

## Evidence ceiling

Passing checks establish only:

`PASS_LOCAL_SYNTHETIC_PACKAGE_CHECKS_HOLD_HUMAN_AND_PRAIRIELEARN_RUNTIME_REVIEW`

They establish deterministic local generation, internal formula consistency,
the documented static preflight behaviors, and fail-closed human review for
this exact synthetic bundle. They do **not** establish PrairieLearn runtime or
schema compatibility, pedagogical quality, accessibility conformance, security
of arbitrary HTML/Python, medical or clinical correctness, production
readiness, PrairieLearn endorsement, employment suitability, or a live
multi-model quorum.

## Responsible next gate

A human should inspect the exact bundle digest, then import and exercise the
question in a current disposable PrairieLearn development environment. Only a
receipt from that run can raise the runtime evidence ceiling.

## License

MIT. See `LICENSE`.
