/**
 * Canonical versioned proof-statement digest (`statement_id`).
 *
 * Binds the exact architectural claim being verified (target, profile, proof mode,
 * immutable artifact digests, and Wasm function / fragment-exit selectors) into a
 * single domain-separated SHA-256 digest (`sha256:<64 hex>`), so `verify-receipt`
 * can enforce externally supplied expected statements fail-closed.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

export const PROOF_STATEMENT_SCHEMA = "zerolang-statement-v1";

export type ProofStatementInput = {
  readonly target: string;
  readonly profile: string;
  readonly proof_mode: string;
  readonly code_sha256: string;
  readonly rodata_sha256: string | null;
  readonly contract_sha256: string | null;
  readonly spec_sha256: string;
  readonly hints_sha256: string | null;
  readonly wasm_func_index: number | null;
  readonly fragment_exits: readonly number[];
};

export function isSha256StatementId(value: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(value);
}

/**
 * Serializes a `ProofStatementInput` into canonical deterministic JSON with
 * deduplicated, numerically sorted `fragment_exits`.
 */
export function canonicalStatementPayload(input: ProofStatementInput): string {
  const q = (s: string): string => JSON.stringify(s);
  const qn = (s: string | null): string => (s === null ? "null" : JSON.stringify(s));
  const exits = [...input.fragment_exits].sort((a, b) => a - b);
  const uniqueExits: number[] = [];
  for (let i = 0; i < exits.length; i++) {
    const v = exits[i] as number;
    if (uniqueExits.length === 0 || uniqueExits[uniqueExits.length - 1] !== v) {
      uniqueExits.push(v);
    }
  }
  return (
    "{" +
    '"schema":' + q(PROOF_STATEMENT_SCHEMA) + "," +
    '"target":' + q(input.target) + "," +
    '"profile":' + q(input.profile) + "," +
    '"proof_mode":' + q(input.proof_mode) + "," +
    '"code_sha256":' + q(input.code_sha256) + "," +
    '"rodata_sha256":' + qn(input.rodata_sha256) + "," +
    '"contract_sha256":' + qn(input.contract_sha256) + "," +
    '"spec_sha256":' + q(input.spec_sha256) + "," +
    '"hints_sha256":' + qn(input.hints_sha256) + "," +
    '"wasm_func_index":' + (input.wasm_func_index === null ? "null" : String(input.wasm_func_index)) + "," +
    '"fragment_exits":[' + uniqueExits.map((x) => String(x)).join(",") + "]" +
    "}"
  );
}

/** Computes the domain-separated SHA-256 `statement_id` (`sha256:<64 hex>`). */
export function computeStatementId(input: ProofStatementInput): string {
  const digest = createHash("sha256")
    .update(PROOF_STATEMENT_SCHEMA + "\n", "utf8")
    .update(canonicalStatementPayload(input), "utf8")
    .digest("hex");
  return "sha256:" + digest;
}
