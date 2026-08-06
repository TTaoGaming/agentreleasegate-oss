import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { evaluate, sha256Canonical } from "../src/gate.ts";

interface Fixture {
  name: string;
  expected_verdict: "ALLOW" | "HOLD" | "DENY";
  expected_rules: string[];
  input: unknown;
}

const fixtures = JSON.parse(
  readFileSync(new URL("../fixtures/cases.json", import.meta.url), "utf8"),
) as Fixture[];

for (const fixture of fixtures) {
  test(fixture.name, () => {
    const actual = evaluate(fixture.input);
    assert.equal(actual.verdict, fixture.expected_verdict);
    assert.equal(actual.releasable, fixture.expected_verdict === "ALLOW");
    for (const rule of fixture.expected_rules) {
      assert.ok(actual.rule_ids.includes(rule), `missing expected rule ${rule}`);
    }
    assert.equal(actual.claim_ceiling, "SYNTHETIC_DOCS_BOUND_EXERCISE");
  });
}

test("canonical output hash is independent of object key order", () => {
  assert.equal(
    sha256Canonical({ result: "ok", tokens: 42 }),
    sha256Canonical({ tokens: 42, result: "ok" }),
  );
});

test("the same input produces byte-identical JSON", () => {
  const input = fixtures.at(-1)?.input;
  const outputs = Array.from({ length: 5 }, () => JSON.stringify(evaluate(input)));
  assert.equal(new Set(outputs).size, 1);
});

test("malformed input fails closed", () => {
  const actual = evaluate({ unexpected: true });
  assert.equal(actual.verdict, "DENY");
  assert.deepEqual(actual.rule_ids, ["INVALID_INPUT"]);
});

function validInput(): Record<string, unknown> {
  const fixture = fixtures.find((candidate) => candidate.name === "valid_completed_output");
  assert.ok(fixture, "valid fixture must exist");
  return structuredClone(fixture.input) as Record<string, unknown>;
}

test("unknown top-level key fails closed", () => {
  const input = validInput();
  input.debug = true;
  const actual = evaluate(input);
  assert.equal(actual.verdict, "DENY");
  assert.deepEqual(actual.rule_ids, ["INVALID_INPUT"]);
});

test("unknown claim key fails closed", () => {
  const input = validInput();
  (input.claim as Record<string, unknown>).confidence = 1;
  const actual = evaluate(input);
  assert.equal(actual.verdict, "DENY");
  assert.deepEqual(actual.rule_ids, ["INVALID_INPUT"]);
});

test("unknown provider-response key fails closed", () => {
  const input = validInput();
  (input.provider_response as Record<string, unknown>).trusted = true;
  const actual = evaluate(input);
  assert.equal(actual.verdict, "DENY");
  assert.deepEqual(actual.rule_ids, ["INVALID_INPUT"]);
});

test("unknown policy key fails closed", () => {
  const input = validInput();
  (input.policy as Record<string, unknown>).override = "allow";
  const actual = evaluate(input);
  assert.equal(actual.verdict, "DENY");
  assert.deepEqual(actual.rule_ids, ["INVALID_INPUT"]);
});
