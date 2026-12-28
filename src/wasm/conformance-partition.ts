/**
 * W3C WebAssembly 2.0 spec-conformance vs zerolang profile-refusal partition (`P1.2` / `A2-17`).
 *
 * Classifies every WebAssembly module test vector into strictly disjoint buckets:
 *   1. `spec_valid_profile_accepted`: passes Wasm 2.0 structural/type validation AND passes
 *      the selected zerolang leaf profile verifier.
 *   2. `spec_valid_profile_refused`: passes Wasm 2.0 structural/type validation BUT is
 *      intentionally refused by the zerolang profile (e.g., floating point, `call_indirect`,
 *      unbounded loops, unmodeled imports, dynamic memory growth).
 *   3. `spec_invalid_refused`: fails Wasm 2.0 validation (malformed binary or ill-typed) AND
 *      is refused by the verifier.
 *   4. `soundness_violation_invalid_accepted`: invariant breach where a spec-invalid module
 *      was somehow accepted by the profile verifier (always fails the partition gate).
 */
import { WASM32_LEAF_PROFILE } from "./targets.ts";
import type { WasmProfile } from "./types.ts";
import { validateWasmModuleBytes } from "./validate.ts";
import { verifyWasmModuleLeaf } from "./verify-leaf.ts";

export type WasmPartitionBucket =
  | "spec_valid_profile_accepted"
  | "spec_valid_profile_refused"
  | "spec_invalid_refused"
  | "validator_limit_inconclusive"
  | "soundness_violation_invalid_accepted";

const VALIDATOR_INCONCLUSIVE_CODES = new Set([
  "module-too-large",
  "capacity-overflow",
  "wasm-validation-budget",
  "wasm-decode-limit",
  "wasm-locals-limit",
  "wasm-stack-depth-limit",
  "wasm-control-depth",
  "wasm-feature-unsupported",
  "wasm-profile-feature-conflict",
]);

export function isValidatorInconclusiveCode(code: string | null): boolean {
  if (code === null) return false;
  return (
    VALIDATOR_INCONCLUSIVE_CODES.has(code) ||
    code.endsWith("-limit") ||
    code.endsWith("-budget") ||
    code.endsWith("-too-large")
  );
}

export type WasmConformanceVector = {
  readonly id: string;
  readonly bytes: readonly number[];
  readonly expected_bucket?: WasmPartitionBucket;
};

export type WasmPartitionEntry = {
  readonly id: string;
  readonly bucket: WasmPartitionBucket;
  readonly spec_valid: boolean;
  readonly spec_code: string | null;
  readonly profile_accepted: boolean;
  readonly profile_code: string | null;
};

export type WasmConformancePartitionReport = {
  readonly ok: boolean;
  readonly profile: string;
  readonly total_vectors: number;
  readonly counts: Readonly<Record<WasmPartitionBucket, number>>;
  readonly mismatches: readonly string[];
  readonly entries: readonly WasmPartitionEntry[];
};

export function classifyWasmConformanceVector(
  vector: WasmConformanceVector,
  profile: WasmProfile = WASM32_LEAF_PROFILE,
): WasmPartitionEntry {
  const specRes = validateWasmModuleBytes(vector.bytes, { simd: true });
  const profRes = verifyWasmModuleLeaf(vector.bytes, { profile });

  let bucket: WasmPartitionBucket;
  if (specRes.ok && profRes.ok) {
    bucket = "spec_valid_profile_accepted";
  } else if (specRes.ok && !profRes.ok) {
    bucket = "spec_valid_profile_refused";
  } else if (!specRes.ok && isValidatorInconclusiveCode(specRes.code)) {
    bucket = "validator_limit_inconclusive";
  } else if (!specRes.ok && !profRes.ok) {
    bucket = "spec_invalid_refused";
  } else {
    bucket = "soundness_violation_invalid_accepted";
  }

  return {
    id: vector.id,
    bucket,
    spec_valid: specRes.ok,
    spec_code: specRes.ok ? null : specRes.code,
    profile_accepted: profRes.ok,
    profile_code: profRes.ok ? null : profRes.code,
  };
}

export function runWasmConformancePartition(
  vectors: readonly WasmConformanceVector[],
  profile: WasmProfile = WASM32_LEAF_PROFILE,
): WasmConformancePartitionReport {
  const counts: Record<WasmPartitionBucket, number> = {
    spec_valid_profile_accepted: 0,
    spec_valid_profile_refused: 0,
    spec_invalid_refused: 0,
    validator_limit_inconclusive: 0,
    soundness_violation_invalid_accepted: 0,
  };
  const entries: WasmPartitionEntry[] = [];
  const mismatches: string[] = [];

  for (let i = 0; i < vectors.length; i++) {
    const vec = vectors[i]!;
    const entry = classifyWasmConformanceVector(vec, profile);
    entries.push(entry);
    counts[entry.bucket] += 1;
    if (entry.bucket === "soundness_violation_invalid_accepted") {
      mismatches.push(`${vec.id}: spec-invalid module (${entry.spec_code ?? "unknown"}) was accepted by profile`);
    }
    if (entry.bucket === "validator_limit_inconclusive") {
      mismatches.push(
        `${vec.id}: validator resource limit reached (${entry.spec_code ?? "unknown"}); spec validity inconclusive`,
      );
    }
    if (vec.expected_bucket !== undefined && entry.bucket !== vec.expected_bucket) {
      mismatches.push(
        `${vec.id}: expected bucket ${vec.expected_bucket}, got ${entry.bucket} (spec=${String(entry.spec_valid)}/${entry.spec_code ?? "ok"}, profile=${String(entry.profile_accepted)}/${entry.profile_code ?? "ok"})`,
      );
    }
  }

  const totalPartitioned =
    counts.spec_valid_profile_accepted +
    counts.spec_valid_profile_refused +
    counts.spec_invalid_refused +
    counts.validator_limit_inconclusive +
    counts.soundness_violation_invalid_accepted;
  if (totalPartitioned !== vectors.length) {
    mismatches.push(`partition sum ${String(totalPartitioned)} !== total vectors ${String(vectors.length)}`);
  }

  return {
    ok:
      mismatches.length === 0 &&
      counts.soundness_violation_invalid_accepted === 0 &&
      counts.validator_limit_inconclusive === 0,
    profile: profile.id,
    total_vectors: vectors.length,
    counts,
    mismatches,
    entries,
  };
}
