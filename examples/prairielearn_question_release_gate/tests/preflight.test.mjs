import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { preflight } from "../preflight.mjs";


const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const VALID = path.join(ROOT, "generated", "intervalTimeUnderTension");
const BROKEN = path.join(ROOT, "fixtures", "broken");


test("valid generated package passes", () => {
  const result = preflight(VALID);
  assert.equal(result.status, "PASS_LOCAL_PREFLIGHT", JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
});

const cases = [
  ["missing-info", "missing_required_file:info.json"],
  ["invalid-uuid", "info_uuid_invalid"],
  ["params-mismatch", "params_mismatch:"],
  ["answers-mismatch", "answers_mismatch:"],
  ["missing-label", "accessible_label_missing:"],
  ["unsafe-external-script", "unsafe_element:script"],
  ["unexpected-file", "unexpected_file:notes.txt"],
];

for (const [fixture, expectedPrefix] of cases) {
  test(`broken fixture ${fixture} fails closed`, () => {
    const result = preflight(path.join(BROKEN, fixture));
    assert.equal(result.status, "FAIL_PREFLIGHT");
    assert.ok(
      result.errors.some((error) => error.startsWith(expectedPrefix)),
      `expected ${expectedPrefix}; observed ${JSON.stringify(result.errors)}`,
    );
  });
}
