/**
 * Canonical versioned proof-statement digest (`statement_id`).
 *
 * Binds the exact architectural claim being verified (target, profile, proof mode,
 * immutable artifact digests, subject slice/function selectors, side-channel model,
 * assumed callees, and threads concurrency premises) into a single domain-separated
 * SHA-256 digest (`sha256:<64 hex>`), preventing statement aliasing between
 * unconditional vs conditional proofs or weaker vs stricter models.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

export const PROOF_STATEMENT_SCHEMA = "zerolang-statement-v1";

export type ProofStatementAssumedCallee = {
  readonly func_index: number;
  readonly spec_sha256: string;
  readonly hints_sha256: string | null;
};

export type ProofStatementInput = {
  readonly target: string;
  readonly profile: string;
  readonly proof_mode: string;
  readonly code_sha256: string;
  readonly code_va?: number | null;
  readonly rodata_va?: number | null;
  readonly rodata_bytes?: number | null;
  readonly rodata_pie?: boolean | null;
  readonly rodata_sha256: string | null;
  readonly contract_sha256: string | null;
  readonly spec_sha256: string;
  readonly hints_sha256: string | null;
  readonly wasm_func_index: number | null;
  readonly fragment_exits: readonly number[];
  readonly image_sha256?: string | null;
  readonly slice_offset?: number | null;
  readonly slice_length?: number | null;
  readonly side_channel_model?: string | null;
  readonly concurrency_model?: string | null;
  readonly blocking_context?: string | null;
  readonly ownership_partition_sha256?: string | null;
  readonly rely_guarantee_sha256?: string | null;
  readonly assumed_callees?: readonly ProofStatementAssumedCallee[] | null;
  readonly bindings_sha256?: string | null;
};

export function isSha256StatementId(value: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(value);
}

/**
 * Serializes a `ProofStatementInput` into canonical deterministic JSON with
 * validated, deduplicated, numerically sorted `fragment_exits` and sorted
 * `assumed_callees`. Throws on invalid non-integer/negative offsets.
 */
export function canonicalStatementPayload(input: ProofStatementInput): string {
  const q = (s: string): string => JSON.stringify(s);
  const qn = (s: string | null | undefined): string =>
    s === null || s === undefined ? "null" : JSON.stringify(s);
  const nn = (n: number | null | undefined, label: string): string => {
    if (n === null || n === undefined) return "null";
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new Error(`canonicalStatementPayload: ${label} must be a non-negative safe integer`);
    }
    return String(n);
  };

  for (let i = 0; i < input.fragment_exits.length; i++) {
    const v = input.fragment_exits[i] as number;
    if (!Number.isSafeInteger(v)) {
      throw new Error("canonicalStatementPayload: fragment_exits entries must be safe integers");
    }
  }
  const exits = [...input.fragment_exits].sort((a, b) => a - b);
  const uniqueExits: number[] = [];
  for (let i = 0; i < exits.length; i++) {
    const v = exits[i] as number;
    if (uniqueExits.length === 0 || uniqueExits[uniqueExits.length - 1] !== v) {
      uniqueExits.push(v);
    }
  }

  let assumedJson = "[]";
  if (input.assumed_callees !== undefined && input.assumed_callees !== null && input.assumed_callees.length > 0) {
    const sorted = [...input.assumed_callees].sort((a, b) => {
      if (a.func_index !== b.func_index) return a.func_index - b.func_index;
      if (a.spec_sha256 !== b.spec_sha256) return a.spec_sha256 < b.spec_sha256 ? -1 : 1;
      const ah = a.hints_sha256 ?? "";
      const bh = b.hints_sha256 ?? "";
      return ah < bh ? -1 : ah > bh ? 1 : 0;
    });
    const parts: string[] = [];
    for (let i = 0; i < sorted.length; i++) {
      const c = sorted[i]!;
      parts.push(
        '{"func_index":' +
          nn(c.func_index, "assumed_callees.func_index") +
          ',"spec_sha256":' +
          q(c.spec_sha256) +
          ',"hints_sha256":' +
          qn(c.hints_sha256) +
          "}",
      );
    }
    assumedJson = "[" + parts.join(",") + "]";
  }

  const roRangePart =
    (input.rodata_va !== undefined && input.rodata_va !== null) || (input.code_va !== undefined && input.code_va !== null)
      ? ',"code_va":' +
        nn(input.code_va, "code_va") +
        ',"rodata_va":' +
        nn(input.rodata_va, "rodata_va") +
        ',"rodata_bytes":' +
        nn(input.rodata_bytes, "rodata_bytes") +
        ',"rodata_pie":' +
        (input.rodata_pie === true ? "true" : "false")
      : "";
  const bindingsPart =
    input.bindings_sha256 !== undefined && input.bindings_sha256 !== null
      ? ',"bindings_sha256":' + q(input.bindings_sha256)
      : "";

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
    '"wasm_func_index":' + nn(input.wasm_func_index, "wasm_func_index") + "," +
    '"fragment_exits":[' + uniqueExits.map((x) => String(x)).join(",") + "]," +
    '"image_sha256":' + qn(input.image_sha256) + "," +
    '"slice_offset":' + nn(input.slice_offset, "slice_offset") + "," +
    '"slice_length":' + nn(input.slice_length, "slice_length") + "," +
    '"side_channel_model":' + qn(input.side_channel_model) + "," +
    '"concurrency_model":' + qn(input.concurrency_model) + "," +
    '"blocking_context":' + qn(input.blocking_context) + "," +
    '"ownership_partition_sha256":' + qn(input.ownership_partition_sha256) + "," +
    '"rely_guarantee_sha256":' + qn(input.rely_guarantee_sha256) + "," +
    '"assumed_callees":' + assumedJson +
    roRangePart +
    bindingsPart +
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
