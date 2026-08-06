#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { evaluate, invalidJsonResult } from "../src/gate.ts";

function emit(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

try {
  const raw = readFileSync(0, "utf8");
  emit(evaluate(JSON.parse(raw)));
} catch {
  emit(invalidJsonResult());
  process.exitCode = 2;
}
