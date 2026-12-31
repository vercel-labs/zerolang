/**
 * Strict 3-tier assurance evidence schemas (`safety-only`, `differential-tested`,
 * `proved-equivalent`), canonical SHA-256 digests, evaluator-keyed HMAC-SHA256 sealing &
 * constant-time verification, and fail-closed binding checks for `native-patch-apply`.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

import {
  asArr,
  asBool,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonObject,
} from "../catalog/json.ts";
import type { ForeignTargetId } from "./subject.ts";

export const NATIVE_PATCH_FUZZ_SCHEMA = "zerolang-native-patch-fuzz-v1";
export const NATIVE_PATCH_PROOF_SCHEMA = "zerolang-native-patch-proof-v1";

/** Preregistered minimum differential fuzz executions required for `"differential-tested"`. */
export const PREREGISTERED_DIFF_FUZZ_MIN_CASES = 1_000_000;
/** Hard upper cap on requested fuzz cases per invocation to prevent runaway resource exhaustion. */
export const MAX_DIFF_FUZZ_CASES = 10_000_000;
export const MAX_EVIDENCE_JSON_BYTES = 1_048_576;

export type NativePatchFuzzCounterexample = {
  case_index: number;
  input_kind: "scalar" | "buffer";
  input_hex: string;
  input_regs: Record<string, string>;
  orig_status: string;
  new_status: string;
  orig_result: string | null;
  new_result: string | null;
  minimized: boolean;
};

export type NativePatchFuzzEvidence = {
  schema: "zerolang-native-patch-fuzz-v1";
  ok: boolean;
  code: string;
  message: string;
  gate_passed: boolean;
  preregistered_min_cases: number;
  preregistered_gate_met: boolean;
  target: ForeignTargetId;
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
  seed: number;
  cases_requested: number;
  cases_executed: number;
  mismatches: number;
  total_blocks: number;
  covered_blocks: number;
  block_coverage_pct: number;
  uncovered_block_offsets: number[];
  counterexample: NativePatchFuzzCounterexample | null;
  evidence_sha256: string;
  seal_hmac_sha256: string | null;
};

export type NativePatchProofVerdict = "proved" | "counterexample" | "unknown";

export type NativePatchProofEvidence = {
  schema: "zerolang-native-patch-proof-v1";
  ok: boolean;
  verdict: NativePatchProofVerdict;
  solver: string;
  prover_version: string;
  target: ForeignTargetId;
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
  evidence_sha256: string;
  seal_hmac_sha256: string | null;
};

export type EvidenceExpectedBinding = {
  target: ForeignTargetId;
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
};

export type ReceiptFuzzSummary = {
  seed: number;
  cases_executed: number;
  mismatches: 0;
  covered_blocks: number;
  total_blocks: number;
  block_coverage_pct: 100;
};

export type ReceiptProofSummary = {
  verdict: "proved";
  solver: string;
  prover_version: string;
};

const FUZZ_EVIDENCE_KEYS: readonly string[] = [
  "schema",
  "ok",
  "code",
  "message",
  "gate_passed",
  "preregistered_min_cases",
  "preregistered_gate_met",
  "target",
  "abi",
  "arg_contract_kind",
  "target_symbol",
  "target_vaddr",
  "input_binary_sha256",
  "expected_output_sha256",
  "code_splice_sha256",
  "verification_subject_digest",
  "seed",
  "cases_requested",
  "cases_executed",
  "mismatches",
  "total_blocks",
  "covered_blocks",
  "block_coverage_pct",
  "uncovered_block_offsets",
  "counterexample",
  "evidence_sha256",
  "seal_hmac_sha256",
];

const PROOF_EVIDENCE_KEYS: readonly string[] = [
  "schema",
  "ok",
  "verdict",
  "solver",
  "prover_version",
  "target",
  "abi",
  "arg_contract_kind",
  "target_symbol",
  "target_vaddr",
  "input_binary_sha256",
  "expected_output_sha256",
  "code_splice_sha256",
  "verification_subject_digest",
  "evidence_sha256",
  "seal_hmac_sha256",
];

function hasOnlyKeys(obj: JsonObject, allowed: readonly string[]): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (allowed.indexOf(k) < 0) return k;
  }
  return null;
}

function isSha256Prefixed(s: string): boolean {
  if (s.length !== 71 || !s.startsWith("sha256:")) return false;
  for (let i = 7; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false;
  }
  return true;
}

function isHmacSha256Prefixed(s: string): boolean {
  if (s.length !== 76 || !s.startsWith("hmac-sha256:")) return false;
  for (let i = 12; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false;
  }
  return true;
}

/** Computes a deterministic SHA-256 digest of a manifest's code splice (expected + new bytes). */
export function computeCodeSpliceSha256(
  fileOffset: number,
  vaddr: string,
  expectedHex: string,
  newHex: string,
): string {
  const payload =
    "zerolang-native-patch-code-splice-v1\n" +
    String(fileOffset) + "\n" +
    vaddr + "\n" +
    expectedHex + "\n" +
    newHex;
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

/** Computes the canonical domain-separated SHA-256 digest of a fuzz evidence payload. */
export function computeFuzzEvidenceSha256(ev: {
  ok: boolean;
  code: string;
  gate_passed: boolean;
  preregistered_min_cases: number;
  preregistered_gate_met: boolean;
  target: ForeignTargetId;
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
  seed: number;
  cases_requested: number;
  cases_executed: number;
  mismatches: number;
  total_blocks: number;
  covered_blocks: number;
  block_coverage_pct: number;
  uncovered_block_offsets: readonly number[];
}): string {
  const lines = [
    NATIVE_PATCH_FUZZ_SCHEMA + ":abi-bound",
    ev.ok ? "1" : "0",
    ev.code,
    ev.gate_passed ? "1" : "0",
    String(ev.preregistered_min_cases),
    ev.preregistered_gate_met ? "1" : "0",
    ev.target,
    ev.abi,
    ev.arg_contract_kind,
    ev.target_symbol,
    ev.target_vaddr,
    ev.input_binary_sha256,
    ev.expected_output_sha256,
    ev.code_splice_sha256,
    ev.verification_subject_digest,
    String(ev.seed),
    String(ev.cases_requested),
    String(ev.cases_executed),
    String(ev.mismatches),
    String(ev.total_blocks),
    String(ev.covered_blocks),
    String(ev.block_coverage_pct),
    ev.uncovered_block_offsets.join(","),
  ];
  return "sha256:" + createHash("sha256").update(lines.join("\n"), "utf8").digest("hex");
}

/** Computes the canonical domain-separated SHA-256 digest of a proof evidence payload. */
export function computeProofEvidenceSha256(ev: {
  ok: boolean;
  verdict: NativePatchProofVerdict;
  solver: string;
  prover_version: string;
  target: ForeignTargetId;
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
}): string {
  const lines = [
    NATIVE_PATCH_PROOF_SCHEMA + ":abi-bound",
    ev.ok ? "1" : "0",
    ev.verdict,
    ev.solver,
    ev.prover_version,
    ev.target,
    ev.abi,
    ev.arg_contract_kind,
    ev.target_symbol,
    ev.target_vaddr,
    ev.input_binary_sha256,
    ev.expected_output_sha256,
    ev.code_splice_sha256,
    ev.verification_subject_digest,
  ];
  return "sha256:" + createHash("sha256").update(lines.join("\n"), "utf8").digest("hex");
}

/** Computes the evaluator-keyed HMAC-SHA256 seal over a canonical `evidence_sha256`. */
export function sealEvidenceDigest(evidenceSha256: string, evaluatorKey: string): string {
  return (
    "hmac-sha256:" +
    createHmac("sha256", evaluatorKey)
      .update("zerolang-native-patch-seal-v1\n" + evidenceSha256, "utf8")
      .digest("hex")
  );
}

/** Constant-time verification of an evaluator-keyed HMAC-SHA256 evidence seal. */
export function verifyEvidenceSeal(
  evidenceSha256: string,
  seal: string,
  evaluatorKey: string,
): boolean {
  if (!isHmacSha256Prefixed(seal)) return false;
  const expected = sealEvidenceDigest(evidenceSha256, evaluatorKey);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(seal, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Strictly parses a `zerolang-native-patch-fuzz-v1` JSON document (rejecting unknown keys). */
export function parseFuzzEvidenceJson(
  text: string,
): { ok: true; evidence: NativePatchFuzzEvidence } | { ok: false; code: string; message: string } {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "fuzz-evidence-invalid", message: `invalid fuzz evidence JSON: ${parsed.message}` };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "fuzz-evidence-invalid", message: "fuzz evidence must be a JSON object" };
  }
  const extra = hasOnlyKeys(root, FUZZ_EVIDENCE_KEYS);
  if (extra !== null) {
    return { ok: false, code: "fuzz-evidence-invalid", message: `unexpected field "${extra}" in fuzz evidence` };
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== NATIVE_PATCH_FUZZ_SCHEMA) {
    return { ok: false, code: "fuzz-evidence-invalid", message: `fuzz evidence schema must be "${NATIVE_PATCH_FUZZ_SCHEMA}"` };
  }
  const okVal = asBool(objGet(root, "ok"));
  const code = asString(objGet(root, "code"));
  const message = asString(objGet(root, "message"));
  const gatePassed = asBool(objGet(root, "gate_passed"));
  const minCases = asSafeInt(objGet(root, "preregistered_min_cases"));
  const preregMet = asBool(objGet(root, "preregistered_gate_met"));
  const targetRaw = asString(objGet(root, "target"));
  const abi = asString(objGet(root, "abi"));
  const argContractKind = asString(objGet(root, "arg_contract_kind"));
  const targetSymbol = asString(objGet(root, "target_symbol"));
  const targetVaddr = asString(objGet(root, "target_vaddr"));
  const inputSha = asString(objGet(root, "input_binary_sha256"));
  const outSha = asString(objGet(root, "expected_output_sha256"));
  const codeSha = asString(objGet(root, "code_splice_sha256"));
  const subjDigest = asString(objGet(root, "verification_subject_digest"));
  const seed = asSafeInt(objGet(root, "seed"));
  const casesRequested = asSafeInt(objGet(root, "cases_requested"));
  const casesExecuted = asSafeInt(objGet(root, "cases_executed"));
  const mismatches = asSafeInt(objGet(root, "mismatches"));
  const totalBlocks = asSafeInt(objGet(root, "total_blocks"));
  const coveredBlocks = asSafeInt(objGet(root, "covered_blocks"));
  const pctRaw = objGet(root, "block_coverage_pct");
  const blockCoveragePct =
    pctRaw !== null && pctRaw.kind === "num" && Number.isFinite(pctRaw.value) ? pctRaw.value : null;
  const uncovArr = asArr(objGet(root, "uncovered_block_offsets"));
  const ceRaw = objGet(root, "counterexample");
  const evSha = asString(objGet(root, "evidence_sha256"));
  const sealRaw = objGet(root, "seal_hmac_sha256");

  if (okVal === true && gatePassed === true && ceRaw !== null && ceRaw.kind !== "null") {
    return { ok: false, code: "fuzz-evidence-invalid", message: "passing fuzz evidence cannot carry a non-null counterexample" };
  }

  if (
    okVal === null ||
    code === null ||
    message === null ||
    gatePassed === null ||
    minCases === null ||
    preregMet === null ||
    (targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64") ||
    abi === null || abi.length === 0 ||
    argContractKind === null || argContractKind.length === 0 ||
    targetSymbol === null ||
    targetVaddr === null ||
    inputSha === null || !isSha256Prefixed(inputSha) ||
    outSha === null || !isSha256Prefixed(outSha) ||
    codeSha === null || !isSha256Prefixed(codeSha) ||
    subjDigest === null || !isSha256Prefixed(subjDigest) ||
    seed === null || seed < 0 ||
    casesRequested === null || casesRequested < 0 ||
    casesExecuted === null || casesExecuted < 0 ||
    mismatches === null || mismatches < 0 ||
    totalBlocks === null || totalBlocks < 0 ||
    coveredBlocks === null || coveredBlocks < 0 ||
    blockCoveragePct === null ||
    uncovArr === null ||
    evSha === null || !isSha256Prefixed(evSha)
  ) {
    return { ok: false, code: "fuzz-evidence-invalid", message: "missing or malformed field in fuzz evidence" };
  }

  let seal: string | null = null;
  if (sealRaw !== null && sealRaw.kind !== "null") {
    const s = asString(sealRaw);
    if (s === null || !isHmacSha256Prefixed(s)) {
      return { ok: false, code: "fuzz-evidence-invalid", message: "seal_hmac_sha256 must be null or hmac-sha256:<hex>" };
    }
    seal = s;
  }

  const uncovOffsets: number[] = [];
  for (let i = 0; i < uncovArr.length; i++) {
    const n = asSafeInt(uncovArr[i] ?? null);
    if (n === null || n < 0) {
      return { ok: false, code: "fuzz-evidence-invalid", message: "uncovered_block_offsets must contain non-negative integers" };
    }
    uncovOffsets.push(n);
  }

  return {
    ok: true,
    evidence: {
      schema: NATIVE_PATCH_FUZZ_SCHEMA,
      ok: okVal,
      code,
      message,
      gate_passed: gatePassed,
      preregistered_min_cases: minCases,
      preregistered_gate_met: preregMet,
      target: targetRaw,
      abi,
      arg_contract_kind: argContractKind,
      target_symbol: targetSymbol,
      target_vaddr: targetVaddr,
      input_binary_sha256: inputSha,
      expected_output_sha256: outSha,
      code_splice_sha256: codeSha,
      verification_subject_digest: subjDigest,
      seed,
      cases_requested: casesRequested,
      cases_executed: casesExecuted,
      mismatches,
      total_blocks: totalBlocks,
      covered_blocks: coveredBlocks,
      block_coverage_pct: blockCoveragePct,
      uncovered_block_offsets: uncovOffsets,
      counterexample: null,
      evidence_sha256: evSha,
      seal_hmac_sha256: seal,
    },
  };
}

/** Strictly parses a `zerolang-native-patch-proof-v1` JSON document (rejecting unknown keys). */
export function parseProofEvidenceJson(
  text: string,
): { ok: true; evidence: NativePatchProofEvidence } | { ok: false; code: string; message: string } {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "proof-evidence-invalid", message: `invalid proof evidence JSON: ${parsed.message}` };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "proof-evidence-invalid", message: "proof evidence must be a JSON object" };
  }
  const extra = hasOnlyKeys(root, PROOF_EVIDENCE_KEYS);
  if (extra !== null) {
    return { ok: false, code: "proof-evidence-invalid", message: `unexpected field "${extra}" in proof evidence` };
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== NATIVE_PATCH_PROOF_SCHEMA) {
    return { ok: false, code: "proof-evidence-invalid", message: `proof evidence schema must be "${NATIVE_PATCH_PROOF_SCHEMA}"` };
  }
  const okVal = asBool(objGet(root, "ok"));
  const verdictRaw = asString(objGet(root, "verdict"));
  const solver = asString(objGet(root, "solver"));
  const proverVersion = asString(objGet(root, "prover_version"));
  const targetRaw = asString(objGet(root, "target"));
  const abi = asString(objGet(root, "abi"));
  const argContractKind = asString(objGet(root, "arg_contract_kind"));
  const targetSymbol = asString(objGet(root, "target_symbol"));
  const targetVaddr = asString(objGet(root, "target_vaddr"));
  const inputSha = asString(objGet(root, "input_binary_sha256"));
  const outSha = asString(objGet(root, "expected_output_sha256"));
  const codeSha = asString(objGet(root, "code_splice_sha256"));
  const subjDigest = asString(objGet(root, "verification_subject_digest"));
  const evSha = asString(objGet(root, "evidence_sha256"));
  const sealRaw = objGet(root, "seal_hmac_sha256");

  if (
    okVal === null ||
    (verdictRaw !== "proved" && verdictRaw !== "counterexample" && verdictRaw !== "unknown") ||
    solver === null || solver.length === 0 ||
    proverVersion === null || proverVersion.length === 0 ||
    (targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64") ||
    abi === null || abi.length === 0 ||
    argContractKind === null || argContractKind.length === 0 ||
    targetSymbol === null ||
    targetVaddr === null ||
    inputSha === null || !isSha256Prefixed(inputSha) ||
    outSha === null || !isSha256Prefixed(outSha) ||
    codeSha === null || !isSha256Prefixed(codeSha) ||
    subjDigest === null || !isSha256Prefixed(subjDigest) ||
    evSha === null || !isSha256Prefixed(evSha)
  ) {
    return { ok: false, code: "proof-evidence-invalid", message: "missing or malformed field in proof evidence" };
  }

  let seal: string | null = null;
  if (sealRaw !== null && sealRaw.kind !== "null") {
    const s = asString(sealRaw);
    if (s === null || !isHmacSha256Prefixed(s)) {
      return { ok: false, code: "proof-evidence-invalid", message: "seal_hmac_sha256 must be null or hmac-sha256:<hex>" };
    }
    seal = s;
  }

  return {
    ok: true,
    evidence: {
      schema: NATIVE_PATCH_PROOF_SCHEMA,
      ok: okVal,
      verdict: verdictRaw,
      solver,
      prover_version: proverVersion,
      target: targetRaw,
      abi,
      arg_contract_kind: argContractKind,
      target_symbol: targetSymbol,
      target_vaddr: targetVaddr,
      input_binary_sha256: inputSha,
      expected_output_sha256: outSha,
      code_splice_sha256: codeSha,
      verification_subject_digest: subjDigest,
      evidence_sha256: evSha,
      seal_hmac_sha256: seal,
    },
  };
}

/**
 * Validates bound differential fuzz evidence fail-closed before promoting a receipt to
 * `assurance_tier: "differential-tested"`.
 */
export function validateFuzzEvidenceForApply(
  ev: NativePatchFuzzEvidence,
  expected: EvidenceExpectedBinding,
  evaluatorKey: string | null,
): { ok: true; summary: ReceiptFuzzSummary } | { ok: false; code: string; message: string } {
  if (!ev.ok || !ev.gate_passed) {
    return { ok: false, code: "fuzz-evidence-not-passed", message: "differential fuzz evidence did not pass the gate" };
  }
  if (ev.mismatches !== 0) {
    return { ok: false, code: "fuzz-evidence-mismatches", message: `differential fuzz evidence recorded ${String(ev.mismatches)} mismatch(es)` };
  }
  if (
    ev.total_blocks < 1 ||
    ev.covered_blocks !== ev.total_blocks ||
    ev.block_coverage_pct !== 100 ||
    ev.uncovered_block_offsets.length !== 0
  ) {
    return {
      ok: false,
      code: "fuzz-evidence-incomplete-coverage",
      message: `differential fuzz evidence requires 100% replacement basic-block coverage (got ${String(ev.covered_blocks)}/${String(ev.total_blocks)})`,
    };
  }
  if (
    ev.preregistered_min_cases !== PREREGISTERED_DIFF_FUZZ_MIN_CASES ||
    !ev.preregistered_gate_met ||
    ev.cases_executed < PREREGISTERED_DIFF_FUZZ_MIN_CASES
  ) {
    return {
      ok: false,
      code: "fuzz-evidence-below-preregistered-floor",
      message: `differential fuzz evidence executed ${String(ev.cases_executed)} cases, below preregistered floor ${String(PREREGISTERED_DIFF_FUZZ_MIN_CASES)}`,
    };
  }
  if (
    ev.target !== expected.target ||
    ev.abi !== expected.abi ||
    ev.arg_contract_kind !== expected.arg_contract_kind ||
    ev.target_symbol !== expected.target_symbol ||
    ev.target_vaddr !== expected.target_vaddr ||
    ev.input_binary_sha256 !== expected.input_binary_sha256 ||
    ev.expected_output_sha256 !== expected.expected_output_sha256 ||
    ev.code_splice_sha256 !== expected.code_splice_sha256 ||
    ev.verification_subject_digest !== expected.verification_subject_digest
  ) {
    return {
      ok: false,
      code: "fuzz-evidence-binding-mismatch",
      message: "differential fuzz evidence does not match this binary, manifest, or target symbol",
    };
  }
  const recomputed = computeFuzzEvidenceSha256(ev);
  if (recomputed !== ev.evidence_sha256) {
    return {
      ok: false,
      code: "fuzz-evidence-digest-mismatch",
      message: "differential fuzz evidence_sha256 does not match canonical payload digest",
    };
  }
  if (evaluatorKey === null || ev.seal_hmac_sha256 === null || !verifyEvidenceSeal(ev.evidence_sha256, ev.seal_hmac_sha256, evaluatorKey)) {
    return {
      ok: false,
      code: "fuzz-evidence-unsealed-or-forged",
      message: "differential fuzz evidence lacks a valid evaluator-keyed HMAC-SHA256 seal",
    };
  }
  return {
    ok: true,
    summary: {
      seed: ev.seed,
      cases_executed: ev.cases_executed,
      mismatches: 0,
      covered_blocks: ev.covered_blocks,
      total_blocks: ev.total_blocks,
      block_coverage_pct: 100,
    },
  };
}

/**
 * Validates bound SMT proof evidence fail-closed before promoting a receipt to
 * `assurance_tier: "proved-equivalent"`.
 */
export function validateProofEvidenceForApply(
  ev: NativePatchProofEvidence,
  expected: EvidenceExpectedBinding,
  evaluatorKey: string | null,
): { ok: true; summary: ReceiptProofSummary } | { ok: false; code: string; message: string } {
  if (!ev.ok || ev.verdict !== "proved") {
    return {
      ok: false,
      code: "proof-evidence-not-proved",
      message: `proof evidence verdict is "${ev.verdict}" (expected "proved")`,
    };
  }
  if (
    ev.target !== expected.target ||
    ev.abi !== expected.abi ||
    ev.arg_contract_kind !== expected.arg_contract_kind ||
    ev.target_symbol !== expected.target_symbol ||
    ev.target_vaddr !== expected.target_vaddr ||
    ev.input_binary_sha256 !== expected.input_binary_sha256 ||
    ev.expected_output_sha256 !== expected.expected_output_sha256 ||
    ev.code_splice_sha256 !== expected.code_splice_sha256 ||
    ev.verification_subject_digest !== expected.verification_subject_digest
  ) {
    return {
      ok: false,
      code: "proof-evidence-binding-mismatch",
      message: "proof evidence does not match this binary, manifest, or target symbol",
    };
  }
  const recomputed = computeProofEvidenceSha256(ev);
  if (recomputed !== ev.evidence_sha256) {
    return {
      ok: false,
      code: "proof-evidence-digest-mismatch",
      message: "proof evidence_sha256 does not match canonical payload digest",
    };
  }
  if (evaluatorKey === null || ev.seal_hmac_sha256 === null || !verifyEvidenceSeal(ev.evidence_sha256, ev.seal_hmac_sha256, evaluatorKey)) {
    return {
      ok: false,
      code: "proof-evidence-unsealed-or-forged",
      message: "proof evidence lacks a valid evaluator-keyed HMAC-SHA256 seal",
    };
  }
  return {
    ok: true,
    summary: {
      verdict: "proved",
      solver: ev.solver,
      prover_version: ev.prover_version,
    },
  };
}
