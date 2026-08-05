import { createHash } from "node:crypto";

export const INPUT_SCHEMA_VERSION =
  "runpod.synthetic_job_release_gate.input.v1" as const;
export const OUTPUT_SCHEMA_VERSION =
  "runpod.synthetic_job_release_gate.output.v1" as const;
export const CLAIM_CEILING = "SYNTHETIC_DOCS_BOUND_EXERCISE" as const;

const OFFICIAL_STATES = new Set([
  "IN_QUEUE",
  "IN_PROGRESS",
  "RUNNING",
  "COMPLETED",
  "FAILED",
  "CANCELLED",
  "TIMED_OUT",
]);
const NONTERMINAL_STATES = new Set(["IN_QUEUE", "IN_PROGRESS", "RUNNING"]);
const FAILURE_STATES = new Set(["FAILED", "CANCELLED", "TIMED_OUT"]);

const TOP_LEVEL_KEYS = new Set([
  "schema_version",
  "claim",
  "provider_response",
  "policy",
]);
const CLAIM_KEYS = new Set(["job_id", "asserted_status", "output_sha256"]);
const PROVIDER_RESPONSE_KEYS = new Set([
  "id",
  "status",
  "output",
  "error",
  "executionTime",
]);
const POLICY_KEYS = new Set([
  "retries_attempted",
  "max_retries",
  "execution_timeout_ms",
  "ttl_ms",
  "age_ms",
  "estimated_cost_usd",
  "budget_limit_usd",
]);

const DENY_RULES = new Set([
  "INVALID_JSON",
  "INVALID_INPUT",
  "MISSING_JOB_ID",
  "JOB_ID_MISMATCH",
  "UNKNOWN_PROVIDER_STATE",
  "PROVIDER_ERROR_PRESENT",
  "TERMINAL_PROVIDER_FAILURE",
  "RETRY_EXHAUSTED",
  "EXECUTION_TIMEOUT_BREACH",
  "TTL_BREACH",
  "BUDGET_BREACH",
  "COMPLETED_WITHOUT_OUTPUT",
  "MISSING_OUTPUT_HASH",
  "OUTPUT_HASH_MISMATCH",
]);

type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
export type Verdict = "ALLOW" | "HOLD" | "DENY";

export interface GateResult {
  schema_version: typeof OUTPUT_SCHEMA_VERSION;
  verdict: Verdict;
  releasable: boolean;
  rule_ids: string[];
  evidence: {
    provider_job_id: string | null;
    provider_status: string | null;
    output_sha256: string | null;
  };
  claim_ceiling: typeof CLAIM_CEILING;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyAllowedKeys(
  value: Record<string, unknown>,
  allowedKeys: ReadonlySet<string>,
): boolean {
  return Object.keys(value).every((key) => allowedKeys.has(key));
}


function finiteNonnegative(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function canonicalize(value: JsonValue): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`)
    .join(",")}}`;
}

export function sha256Canonical(value: JsonValue): string {
  return `sha256:${createHash("sha256").update(canonicalize(value)).digest("hex")}`;
}

function result(
  ruleIds: string[],
  providerJobId: string | null,
  providerStatus: string | null,
  outputSha256: string | null,
): GateResult {
  const uniqueRules = [...new Set(ruleIds)];
  const hasDeny = uniqueRules.some((rule) => DENY_RULES.has(rule));
  const verdict: Verdict = hasDeny
    ? "DENY"
    : uniqueRules.length > 0
      ? "HOLD"
      : "ALLOW";
  return {
    schema_version: OUTPUT_SCHEMA_VERSION,
    verdict,
    releasable: verdict === "ALLOW",
    rule_ids: uniqueRules,
    evidence: {
      provider_job_id: providerJobId,
      provider_status: providerStatus,
      output_sha256: outputSha256,
    },
    claim_ceiling: CLAIM_CEILING,
  };
}

/**
 * Evaluate a synthetic completion claim against the raw observed provider
 * response and an operator-supplied policy envelope. This function performs no
 * network calls and has no credentials or Runpod SDK dependency.
 */
export function evaluate(input: unknown): GateResult {
  if (!isRecord(input)) {
    return result(["INVALID_INPUT"], null, null, null);
  }

  const claim = input.claim;
  const provider = input.provider_response;
  const policy = input.policy;
  if (
    input.schema_version !== INPUT_SCHEMA_VERSION ||
    !isRecord(claim) ||
    !isRecord(provider) ||
    !isRecord(policy)
  ) {
    return result(["INVALID_INPUT"], null, null, null);
  }

  if (
    !hasOnlyAllowedKeys(input, TOP_LEVEL_KEYS) ||
    !hasOnlyAllowedKeys(claim, CLAIM_KEYS) ||
    !hasOnlyAllowedKeys(provider, PROVIDER_RESPONSE_KEYS) ||
    !hasOnlyAllowedKeys(policy, POLICY_KEYS)
  ) {
    return result(["INVALID_INPUT"], null, null, null);
  }


  const rules: string[] = [];
  const claimJobId =
    typeof claim.job_id === "string" && claim.job_id.trim() !== ""
      ? claim.job_id
      : null;
  const providerJobId =
    typeof provider.id === "string" && provider.id.trim() !== ""
      ? provider.id
      : null;
  const providerStatus =
    typeof provider.status === "string" ? provider.status : null;

  if (claim.asserted_status !== "COMPLETED") rules.push("INVALID_INPUT");
  if (claimJobId === null || providerJobId === null) rules.push("MISSING_JOB_ID");
  if (claimJobId !== null && providerJobId !== null && claimJobId !== providerJobId) {
    rules.push("JOB_ID_MISMATCH");
  }
  if (providerStatus === null || !OFFICIAL_STATES.has(providerStatus)) {
    rules.push("UNKNOWN_PROVIDER_STATE");
  } else if (NONTERMINAL_STATES.has(providerStatus)) {
    rules.push("NONTERMINAL_PROVIDER_STATE");
  } else if (FAILURE_STATES.has(providerStatus)) {
    rules.push("TERMINAL_PROVIDER_FAILURE");
  }

  if (
    Object.hasOwn(provider, "error") &&
    provider.error !== null &&
    provider.error !== ""
  ) {
    rules.push("PROVIDER_ERROR_PRESENT");
  }

  const retriesAttempted = policy.retries_attempted;
  const maxRetries = policy.max_retries;
  const executionTimeoutMs = policy.execution_timeout_ms;
  const ttlMs = policy.ttl_ms;
  const ageMs = policy.age_ms;
  const estimatedCostUsd = policy.estimated_cost_usd;
  const budgetLimitUsd = policy.budget_limit_usd;
  if (
    !finiteNonnegative(retriesAttempted) ||
    !Number.isInteger(retriesAttempted) ||
    !finiteNonnegative(maxRetries) ||
    !Number.isInteger(maxRetries) ||
    !finiteNonnegative(executionTimeoutMs) ||
    !finiteNonnegative(ttlMs) ||
    !finiteNonnegative(ageMs) ||
    !finiteNonnegative(estimatedCostUsd) ||
    !finiteNonnegative(budgetLimitUsd)
  ) {
    rules.push("INVALID_INPUT");
  } else {
    if (
      (providerStatus === "FAILED" || providerStatus === "TIMED_OUT") &&
      retriesAttempted >= maxRetries
    ) {
      rules.push("RETRY_EXHAUSTED");
    }
    if (
      finiteNonnegative(provider.executionTime) &&
      provider.executionTime > executionTimeoutMs
    ) {
      rules.push("EXECUTION_TIMEOUT_BREACH");
    }
    if (ageMs > ttlMs) rules.push("TTL_BREACH");
    if (estimatedCostUsd > budgetLimitUsd) rules.push("BUDGET_BREACH");
  }

  let outputSha256: string | null = null;
  if (providerStatus === "COMPLETED") {
    if (!Object.hasOwn(provider, "output") || provider.output === null) {
      rules.push("COMPLETED_WITHOUT_OUTPUT");
    } else {
      outputSha256 = sha256Canonical(provider.output as JsonValue);
      if (typeof claim.output_sha256 !== "string" || claim.output_sha256 === "") {
        rules.push("MISSING_OUTPUT_HASH");
      } else if (claim.output_sha256 !== outputSha256) {
        rules.push("OUTPUT_HASH_MISMATCH");
      }
    }
  }

  return result(rules, providerJobId, providerStatus, outputSha256);
}

export function invalidJsonResult(): GateResult {
  return result(["INVALID_JSON"], null, null, null);
}
