/**
 * Opt-in proof coverage column bridge (`zero --experimental=prove coverage ...`).
 *
 * Lives strictly under `src/experimental/prove/` and is reached only via `src/cli.ts`
 * so `pnpm run check:experimental` keeps `src/coverage/` completely free of experimental
 * imports.
 *
 * Gate-grade `proved` credit requires ALL five rules:
 * 1. Trusted solver binary (`solver_trusted === true` and `solver_binary_sha256` present)
 *    resolved from evaluator-owned configuration (`ZEROLANG_SOLVER_CONFIG` / `~/.zerolang/solvers.json`).
 *    Bare `PATH` solvers are refused for gate-grade proof credit (`claimed` only).
 * 2. Valid evaluator HMAC-SHA256 `seal` (constant-time verified via `verifyProofReceiptSeal`)
 *    and non-cached execution (`cache.hit !== true`). Unsealed or forged receipts show as `claimed` only.
 * 3. Valid functional verdict (`ok === true`, `verdict === "PROVED"` or `"FUNCTIONAL_PROVED"`,
 *    `profile !== "smt-only"`, non-empty `proof` VCs all `unsat`, `non_vacuity` VC `sat`).
 *    `SIDE_CHANNEL_PROVED` records `side_channel_proved: true` in metadata only.
 * 4. Explicit subject-to-spec binding (`--spec <path>`, optional `--contract`, `--hints`) matching
 *    exact SHA-256 digests (`spec_sha256`, `contract_sha256`, `hints_sha256`).
 * 5. Exact target & subject match (`target`, `image_sha256`, `slice_offset === routine.file_offset`,
 *    `slice_length === routine.used_length`, `wasm_func_index === routine.wasm_func_index`),
 *    stopping instruction/arm credit at any `fragment_exits` boundary and never crediting an
 *    enclosing routine from an interior slice (`slice_offset > routine.file_offset`).
 */
import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readdirSync, readSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { asArr, asBool, asObj, asString, objGet, parseJson, type JsonObject, type JsonValue } from "../../catalog/json.ts";
import { isConditionalConcurrencyModel } from "./wasm-threads-rg.ts";

function asNum(v: JsonValue | null): number | null {
  return v !== null && v.kind === "num" && Number.isSafeInteger(v.value) ? v.value : null;
}
import { parseCovRawJson } from "../../coverage/covraw.ts";
import { parseThresholdBp } from "../../coverage/gate.ts";
import { renderRoutineListing, sanitizeLcovFnName, sanitizeListingFilename } from "../../coverage/lcov.ts";
import { buildProjectCoverageMap, buildWasmCoverageMap } from "../../coverage/map.ts";
import { mergeCovRawFiles } from "../../coverage/merge.ts";
import { isWithinRoot, openSafeDirFd, writeFileInSafeDirFd, writeFileSafeNoFollow, type SafeDirHandle } from "../../coverage/safe-io.ts";
import { pctTenths, summarizeCoverage } from "../../coverage/summary.ts";
import {
  saturatingAdd,
  type CoverageMap,
  type CoverageScope,
  type CovRawFile,
  type MappedBranch,
  type MappedInsn,
  type MappedLine,
  type MappedRoutine,
} from "../../coverage/types.ts";
import { loadProject, testsDigest } from "../../project/project.ts";
import { readEvaluatorKey } from "../../receipt/key.ts";
import {
  buildProofSealPayload,
  extractElf64RoLayoutForSlice,
  verifyProofReceiptSeal,
  verifyReceiptRodataBinding,
  type ProofAssumptionEntry,
  type ProofAssumedCalleeSeal,
  type ProofCallerStackWindowSeal,
  type ProofCrosscheckSeal,
  type ProofFpEnvSeal,
  type ProofPathArm,
  type ProofPathCoverage,
  type ProofResolvedBindings,
  type ProofResolvedParamBinding,
  type ProofResolvedRetBinding,
  type ProofSubject,
  type ProofThreadsSealFields,
  type SolverProvenance,
  type StandaloneRodataInput,
} from "./attestation.ts";
import { parseHexSource } from "../../verify/parse-hex.ts";
import { validateProveReportV2 } from "./schema.ts";
import type { CtModelId, DeclassifiedEntry, SecretErasureStatus, SideChannelReceipt } from "./side-channel/types.ts";

const MAX_READ_BYTES = 16 * 1024 * 1024;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const READ_NOFOLLOW_FLAGS: number = constants.O_RDONLY | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;

export type ProofClaimStatus = "proved" | "claimed" | "rejected";

export type ProofReceiptAudit = {
  path: string;
  status: ProofClaimStatus;
  reason: string;
  matched_range_id: string | null;
  verdict: string | null;
  side_channel_proved: boolean;
};

export type RoutineProofOverlay = {
  range_id: string;
  routine_spec_proved: boolean;
  all_instructions_proved: boolean;
  side_channel_proved: boolean;
  claimed_only: boolean;
  proved_insns: ReadonlySet<number>;
  proved_arms: ReadonlySet<string>;
  infeasible_arms: ReadonlySet<string>;
  unknown_arms: ReadonlySet<string>;
};

export type ProofOverlaySummary = {
  routines: Map<string, RoutineProofOverlay>;
  audits: ProofReceiptAudit[];
  proved_bytes: number;
  proved_insns: number;
  proved_branches: number;
  infeasible_branches: number;
  proved_routines: number;
  proved_lines: number;
  covered_bytes: number;
  covered_insns: number;
  covered_branches: number;
  covered_routines: number;
  covered_lines: number;
  total_bytes: number;
  total_insns: number;
  total_branches: number;
  total_routines: number;
  total_lines: number;
};

export type ProofOverlayOptions = {
  proofPaths: readonly string[];
  specPath: string | null;
  contractPath?: string | null;
  hintsPath?: string | null;
  evaluatorKey: string | null;
  scope?: CoverageScope;
  counters?: CovRawFile | null;
  /** Exact byte length of the full image/module (used to match whole-module wasm proof receipts). */
  imageByteLength?: number | null;
  /** Full linked project/ELF image bytes (required to verify standalone rodata receipts against ELF segments). */
  imageBytes?: readonly number[] | Uint8Array | null;
  /** Optional explicit standalone rodata hex bytes when verifying standalone rodata receipts. */
  rodataHex?: string | null;
  /** Optional explicit standalone rodata virtual address. */
  rodataVa?: number | null;
  /** Optional explicit routine code virtual address. */
  codeVa?: number | null;
};

export function parseSideChannelFromReceipt(v: JsonValue | null): SideChannelReceipt | null {
  const obj = asObj(v);
  if (obj === null) return null;
  const checked = asBool(objGet(obj, "checked"));
  if (checked === null) return null;

  let okVal: boolean | undefined = undefined;
  const okV = objGet(obj, "ok");
  if (okV !== null) {
    const b = asBool(okV);
    if (b === null) return null;
    okVal = b;
  }
  let skippedByMode: boolean | undefined = undefined;
  const skV = objGet(obj, "skipped_by_mode");
  if (skV !== null) {
    const b = asBool(skV);
    if (b === null) return null;
    skippedByMode = b;
  }
  let model: CtModelId | undefined = undefined;
  const modelV = objGet(obj, "model");
  if (modelV !== null) {
    const s = asString(modelV);
    if (s === null) return null;
    model = s as CtModelId;
  }
  let assumedCpuFeature: string | undefined = undefined;
  const featV = objGet(obj, "assumed_cpu_feature");
  if (featV !== null) {
    const s = asString(featV);
    if (s === null) return null;
    assumedCpuFeature = s;
  }
  let doitmListRevision: string | null | undefined = undefined;
  const revV = objGet(obj, "doitm_list_revision");
  if (revV !== null) {
    if (revV.kind === "null") doitmListRevision = null;
    else {
      const s = asString(revV);
      if (s === null) return null;
      doitmListRevision = s;
    }
  }
  let cpuTimingModeAttested: false | undefined = undefined;
  const attV = objGet(obj, "cpu_timing_mode_attested");
  if (attV !== null) {
    const b = asBool(attV);
    if (b !== false) return null;
    cpuTimingModeAttested = false;
  }
  let hostJitErasureUnverified: boolean | undefined = undefined;
  const jitV = objGet(obj, "host_jit_erasure_unverified");
  if (jitV !== null) {
    const b = asBool(jitV);
    if (b === null) return null;
    hostJitErasureUnverified = b;
  }
  let latencyTableSha256: string | undefined = undefined;
  const latV = objGet(obj, "latency_table_sha256");
  if (latV !== null) {
    const s = asString(latV);
    if (s === null) return null;
    latencyTableSha256 = s;
  }
  let transferTablesSha256: string | undefined = undefined;
  const trV = objGet(obj, "transfer_tables_sha256");
  if (trV !== null) {
    const s = asString(trV);
    if (s === null) return null;
    transferTablesSha256 = s;
  }
  let constantTime: boolean | undefined = undefined;
  const ctV = objGet(obj, "constant_time");
  if (ctV !== null) {
    const b = asBool(ctV);
    if (b === null) return null;
    constantTime = b;
  }
  let secretErasure: SecretErasureStatus | undefined = undefined;
  const seV = objGet(obj, "secret_erasure");
  if (seV !== null) {
    const s = asString(seV);
    if (s !== "proved" && s !== "pending" && s !== "failed") return null;
    secretErasure = s as SecretErasureStatus;
  }
  let declassified: DeclassifiedEntry[] | undefined = undefined;
  const decV = objGet(obj, "declassified");
  if (decV !== null) {
    const arr = asArr(decV);
    if (arr === null) return null;
    const entries: DeclassifiedEntry[] = [];
    for (let i = 0; i < arr.length; i++) {
      const eo = asObj(arr[i] ?? null);
      if (eo === null) return null;
      const target = asString(objGet(eo, "target"));
      const reason = asString(objGet(eo, "reason"));
      if (target === null || reason === null) return null;
      entries.push({ target, reason });
    }
    declassified = entries;
  }
  let erasedRegsChecked: number | undefined = undefined;
  const regsV = objGet(obj, "erased_regs_checked");
  if (regsV !== null) {
    const n = asNum(regsV);
    if (n === null) return null;
    erasedRegsChecked = n;
  }
  let erasedStackBytes: number | undefined = undefined;
  const stackV = objGet(obj, "erased_stack_bytes");
  if (stackV !== null) {
    const n = asNum(stackV);
    if (n === null) return null;
    erasedStackBytes = n;
  }
  let erasedMemorySpans: number | undefined = undefined;
  const spansV = objGet(obj, "erased_memory_spans");
  if (spansV !== null) {
    const n = asNum(spansV);
    if (n === null) return null;
    erasedMemorySpans = n;
  }
  return {
    checked,
    ok: okVal,
    skipped_by_mode: skippedByMode,
    model,
    assumed_cpu_feature: assumedCpuFeature,
    doitm_list_revision: doitmListRevision,
    cpu_timing_mode_attested: cpuTimingModeAttested,
    host_jit_erasure_unverified: hostJitErasureUnverified,
    latency_table_sha256: latencyTableSha256,
    transfer_tables_sha256: transferTablesSha256,
    constant_time: constantTime,
    secret_erasure: secretErasure,
    declassified,
    erased_regs_checked: erasedRegsChecked,
    erased_stack_bytes: erasedStackBytes,
    erased_memory_spans: erasedMemorySpans,
  };
}

export function parseThreadsSealFromReceipt(root: JsonObject): ProofThreadsSealFields | null {
  const cm = asString(objGet(root, "concurrency_model"));
  if (cm === null) return null;
  const sm = asBool(objGet(root, "shared_memory"));
  const ac = asNum(objGet(root, "atomics_count"));
  const ps = asString(objGet(root, "proof_scope"));
  const bc = asString(objGet(root, "blocking_context"));
  const ea = asBool(objGet(root, "entry_abi_granted"));
  const pa = asNum(objGet(root, "ptr_align"));
  const hm = asBool(objGet(root, "host_memory_model_unverified"));
  if (sm === null || ac === null || ps === null || bc === null || ea === null || pa === null || hm === null) {
    return null;
  }
  let ownSha: string | null | undefined = undefined;
  const rawOwnSha = objGet(root, "ownership_partition_sha256");
  if (rawOwnSha !== null) {
    if (rawOwnSha.kind === "null") {
      ownSha = null;
    } else {
      const s = asString(rawOwnSha);
      if (s === null) return null;
      ownSha = s;
    }
  }
  let rgSha: string | null | undefined = undefined;
  const rawRgSha = objGet(root, "rely_guarantee_sha256");
  if (rawRgSha !== null) {
    if (rawRgSha.kind === "null") {
      rgSha = null;
    } else {
      const s = asString(rawRgSha);
      if (s === null) return null;
      rgSha = s;
    }
  }
  let parsedAssumptions: readonly string[] | undefined = undefined;
  const rawAssumptions = objGet(root, "assumptions");
  if (rawAssumptions !== null) {
    const arr = asArr(rawAssumptions);
    if (arr === null) return null;
    const assumptions: string[] = [];
    for (let i = 0; i < arr.length; i++) {
      const s = asString(arr[i] ?? null);
      if (s === null) return null;
      assumptions.push(s);
    }
    parsedAssumptions = assumptions;
  }
  return {
    concurrency_model: cm,
    shared_memory: sm,
    atomics_count: ac,
    proof_scope: ps,
    blocking_context: bc,
    entry_abi_granted: ea,
    ptr_align: pa,
    host_memory_model_unverified: hm,
    ...(ownSha !== undefined ? { ownership_partition_sha256: ownSha } : {}),
    ...(rgSha !== undefined ? { rely_guarantee_sha256: rgSha } : {}),
    ...(parsedAssumptions !== undefined ? { assumptions: parsedAssumptions } : {}),
  };
}

/**
 * Extracts and validates optional `solver_provenance` from a receipt object for seal verification.
 * Returns `{ ok: true, provenance: null }` when absent and `{ ok: false }` when malformed.
 */
export function parseSolverProvenanceFromReceipt(
  root: JsonObject,
): { ok: true; provenance: SolverProvenance | null } | { ok: false; message: string } {
  const node = objGet(root, "solver_provenance");
  if (node === null) return { ok: true, provenance: null };
  const s = asString(node);
  if (
    s !== "compiled_pin" &&
    s !== "local_self_pinned" &&
    s !== "unpinned_path" &&
    s !== "not_applicable"
  ) {
    return {
      ok: false,
      message: "receipt solver_provenance must be compiled_pin, local_self_pinned, unpinned_path, or not_applicable",
    };
  }
  return { ok: true, provenance: s };
}

/**
 * Extracts and validates `assumption_ledger` from a receipt object for seal verification.
 * Returns `{ ok: true, ledger: null }` when absent and `{ ok: false }` when malformed or empty.
 */
export function parseAssumptionLedgerFromReceipt(
  root: JsonObject,
): { ok: true; ledger: ProofAssumptionEntry[] | null } | { ok: false; message: string } {
  const node = objGet(root, "assumption_ledger");
  if (node === null) return { ok: true, ledger: null };
  const arr = asArr(node);
  if (arr === null || arr.length === 0) {
    return { ok: false, message: "receipt assumption_ledger must be a non-empty array" };
  }
  const out: ProofAssumptionEntry[] = [];
  for (let i = 0; i < arr.length; i++) {
    const eo = asObj(arr[i] ?? null);
    if (eo === null) {
      return { ok: false, message: `receipt assumption_ledger[${String(i)}] must be an object` };
    }
    const eid = asString(objGet(eo, "id"));
    const ecat = asString(objGet(eo, "category"));
    const eattested = asBool(objGet(eo, "attested"));
    const esum = asString(objGet(eo, "summary"));
    if (
      eid === null ||
      eid.length === 0 ||
      (ecat !== "platform" &&
        ecat !== "model_exclusion" &&
        ecat !== "hardware_timing" &&
        ecat !== "fp_env" &&
        ecat !== "caller_premise") ||
      eattested === null ||
      esum === null ||
      esum.length === 0
    ) {
      return { ok: false, message: `receipt assumption_ledger[${String(i)}] has invalid fields` };
    }
    out.push({
      id: eid,
      category: ecat,
      attested: eattested,
      summary: esum,
    });
  }
  return { ok: true, ledger: out };
}

/**
 * Extracts and validates `caller_premises` from a receipt object for seal verification
 * and conditional-proof classification. Returns `{ ok: true, premises: null }` when absent,
 * `{ ok: false }` when malformed or empty.
 */
export function parseCallerPremisesFromReceipt(
  root: JsonObject,
): { ok: true; premises: string[] | null } | { ok: false; message: string } {
  const node = objGet(root, "caller_premises");
  if (node === null) return { ok: true, premises: null };
  const arr = asArr(node);
  if (arr === null || arr.length === 0) {
    return { ok: false, message: "caller_premises must be a non-empty array when present" };
  }
  const out: string[] = [];
  for (let i = 0; i < arr.length; i++) {
    const s = asString(arr[i] ?? null);
    if (s === null || s.length === 0) {
      return { ok: false, message: `caller_premises[${String(i)}] must be a non-empty string` };
    }
    out.push(s);
  }
  return { ok: true, premises: out };
}

/**
 * Extracts and validates `assumed_callees` from a receipt object for seal verification
 * and conditional-proof classification. Returns `{ ok: true, callees: null }` when absent,
 * `{ ok: false }` when malformed or empty.
 */
export function parseAssumedCalleesFromReceipt(
  root: JsonObject,
): { ok: true; callees: ProofAssumedCalleeSeal[] | null } | { ok: false; message: string } {
  const node = objGet(root, "assumed_callees");
  if (node === null) return { ok: true, callees: null };
  const arr = asArr(node);
  if (arr === null || arr.length === 0) {
    return { ok: false, message: "assumed_callees must be a non-empty array when present" };
  }
  const out: ProofAssumedCalleeSeal[] = [];
  for (let i = 0; i < arr.length; i++) {
    const obj = asObj(arr[i] ?? null);
    if (obj === null) {
      return { ok: false, message: `assumed_callees[${String(i)}] must be an object` };
    }
    const fi = asNum(objGet(obj, "func_index"));
    const specSha = asString(objGet(obj, "spec_sha256"));
    const hintsNode = objGet(obj, "hints_sha256");
    if (fi === null || !Number.isInteger(fi) || fi < 0) {
      return { ok: false, message: `assumed_callees[${String(i)}].func_index must be a non-negative integer` };
    }
    if (specSha === null || !/^sha256:[0-9a-f]{64}$/.test(specSha)) {
      return { ok: false, message: `assumed_callees[${String(i)}].spec_sha256 must be a sha256 digest` };
    }
    let hintsSha: string | null = null;
    if (hintsNode === null || hintsNode.kind === "null") {
      hintsSha = null;
    } else if (hintsNode.kind === "str" && /^sha256:[0-9a-f]{64}$/.test(hintsNode.value)) {
      hintsSha = hintsNode.value;
    } else {
      return { ok: false, message: `assumed_callees[${String(i)}].hints_sha256 must be null or a sha256 digest` };
    }
    out.push({ func_index: fi, spec_sha256: specSha, hints_sha256: hintsSha });
  }
  return { ok: true, callees: out };
}

/**
 * Extracts and validates `secondary_solver`, `secondary_solver_version`, and `crosscheck`
 * from a receipt object so crosscheck claims are strictly authenticated by the HMAC-SHA256 seal.
 */
export function parseCrosscheckFromReceipt(
  root: JsonObject,
):
  | {
      ok: true;
      secondarySolver: string | null;
      secondarySolverVersion: string | null;
      crosscheck: ProofCrosscheckSeal | null;
    }
  | { ok: false; message: string } {
  const secNode = objGet(root, "secondary_solver");
  let secondarySolver: string | null = null;
  if (secNode !== null && secNode.kind !== "null") {
    const s = asString(secNode);
    if (s === null || s.length === 0) {
      return { ok: false, message: "secondary_solver must be null or a non-empty string" };
    }
    secondarySolver = s;
  }
  const secVerNode = objGet(root, "secondary_solver_version");
  let secondarySolverVersion: string | null = null;
  if (secVerNode !== null && secVerNode.kind !== "null") {
    const s = asString(secVerNode);
    if (s === null) {
      return { ok: false, message: "secondary_solver_version must be null or a string" };
    }
    secondarySolverVersion = s;
  }
  const ccNode = objGet(root, "crosscheck");
  let crosscheck: ProofCrosscheckSeal | null = null;
  if (ccNode !== null && ccNode.kind !== "null") {
    const ccObj = asObj(ccNode);
    if (ccObj === null) {
      return { ok: false, message: "crosscheck must be an object when present" };
    }
    const enabled = asBool(objGet(ccObj, "enabled"));
    const agreed = asNum(objGet(ccObj, "agreed"));
    const disagreed = asNum(objGet(ccObj, "disagreed"));
    const ineligible = asNum(objGet(ccObj, "ineligible"));
    if (
      enabled === null ||
      agreed === null || !Number.isSafeInteger(agreed) || agreed < 0 ||
      disagreed === null || !Number.isSafeInteger(disagreed) || disagreed < 0 ||
      ineligible === null || !Number.isSafeInteger(ineligible) || ineligible < 0
    ) {
      return { ok: false, message: "crosscheck must contain boolean enabled and non-negative integer agreed/disagreed/ineligible" };
    }
    crosscheck = { enabled, agreed, disagreed, ineligible };
  }
  return { ok: true, secondarySolver, secondarySolverVersion, crosscheck };
}

/**
 * Extracts and validates optional `abi` and `resolved_bindings` fields from a receipt object
 * so native ABI and argument/return register bindings are authenticated by the HMAC-SHA256 seal.
 */
export function parseNativeAbiAndBindingsFromReceipt(
  root: JsonObject,
):
  | {
      ok: true;
      abi: string | null;
      resolvedBindings: ProofResolvedBindings | null;
      fpEnv: ProofFpEnvSeal | null;
      callerStackWindow: ProofCallerStackWindowSeal | null;
    }
  | { ok: false; message: string } {
  const rawAbi = objGet(root, "abi");
  let abi: string | null = null;
  if (rawAbi !== null && rawAbi.kind !== "null") {
    const s = asString(rawAbi);
    if (s === null || s.length === 0) {
      return { ok: false, message: "receipt 'abi' must be a non-empty string when present" };
    }
    abi = s;
  }

  const rawRb = objGet(root, "resolved_bindings");
  let resolvedBindings: ProofResolvedBindings | null = null;
  if (rawRb !== null && rawRb.kind !== "null") {
    const rbObj = asObj(rawRb);
    if (rbObj === null) {
      return { ok: false, message: "receipt 'resolved_bindings' must be an object when present" };
    }
    const rawRegs = asArr(objGet(rbObj, "reg_bindings"));
    const rawRets = asArr(objGet(rbObj, "ret_bindings"));
    if (rawRegs === null || rawRets === null) {
      return { ok: false, message: "receipt 'resolved_bindings' must have reg_bindings and ret_bindings arrays" };
    }
    const regBindings: ProofResolvedParamBinding[] = [];
    for (let i = 0; i < rawRegs.length; i++) {
      const eo = asObj(rawRegs[i] ?? null);
      if (eo === null) return { ok: false, message: "resolved_bindings.reg_bindings entry must be an object" };
      const param = asString(objGet(eo, "param"));
      const reg = asString(objGet(eo, "reg"));
      if (param === null || param.length === 0 || reg === null || reg.length === 0) {
        return { ok: false, message: "resolved_bindings.reg_bindings entry requires non-empty param and reg" };
      }
      const rawMinus = objGet(eo, "minus_reg");
      if (rawMinus !== null && rawMinus.kind !== "null") {
        const m = asString(rawMinus);
        if (m === null || m.length === 0) {
          return { ok: false, message: "resolved_bindings.reg_bindings.minus_reg must be a non-empty string" };
        }
        regBindings.push({ param, reg, minus_reg: m });
      } else {
        regBindings.push({ param, reg });
      }
    }
    const retBindings: ProofResolvedRetBinding[] = [];
    for (let i = 0; i < rawRets.length; i++) {
      const eo = asObj(rawRets[i] ?? null);
      if (eo === null) return { ok: false, message: "resolved_bindings.ret_bindings entry must be an object" };
      const result = asString(objGet(eo, "result"));
      const loc = asString(objGet(eo, "loc"));
      if (result === null || result.length === 0 || loc === null || loc.length === 0) {
        return { ok: false, message: "resolved_bindings.ret_bindings entry requires non-empty result and loc" };
      }
      const rawMinus = objGet(eo, "minus_param");
      if (rawMinus !== null && rawMinus.kind !== "null") {
        const m = asString(rawMinus);
        if (m === null || m.length === 0) {
          return { ok: false, message: "resolved_bindings.ret_bindings.minus_param must be a non-empty string" };
        }
        retBindings.push({ result, loc, minus_param: m });
      } else {
        retBindings.push({ result, loc });
      }
    }
    resolvedBindings = { reg_bindings: regBindings, ret_bindings: retBindings };
  }

  const rawFpEnv = objGet(root, "fp_env");
  let fpEnv: ProofFpEnvSeal | null = null;
  if (rawFpEnv !== null && rawFpEnv.kind !== "null") {
    const feObj = asObj(rawFpEnv);
    if (feObj === null) {
      return { ok: false, message: "receipt 'fp_env' must be an object when present" };
    }
    const dependent = asBool(objGet(feObj, "dependent"));
    const rm = asString(objGet(feObj, "rounding_mode"));
    const ftz = asBool(objGet(feObj, "flush_to_zero"));
    const daz = asBool(objGet(feObj, "denormals_are_zero"));
    const masked = asBool(objGet(feObj, "exceptions_masked"));
    if (
      dependent === null ||
      (rm !== "RNE" && rm !== "RTZ" && rm !== "RDN" && rm !== "RUP" && rm !== "RTN" && rm !== "RTP") ||
      ftz === null ||
      daz === null ||
      masked === null
    ) {
      return {
        ok: false,
        message: "receipt 'fp_env' requires boolean dependent/flush_to_zero/denormals_are_zero/exceptions_masked and valid rounding_mode",
      };
    }
    fpEnv = {
      dependent,
      rounding_mode: rm,
      flush_to_zero: ftz,
      denormals_are_zero: daz,
      exceptions_masked: masked,
    };
  }

  const rawCsw = objGet(root, "caller_stack_window");
  let callerStackWindow: ProofCallerStackWindowSeal | null = null;
  if (rawCsw !== null && rawCsw.kind !== "null") {
    const cswObj = asObj(rawCsw);
    if (cswObj === null) {
      return { ok: false, message: "receipt 'caller_stack_window' must be an object when present" };
    }
    const prefix = asNum(objGet(cswObj, "forbidden_prefix_bytes"));
    const windowBytes = asNum(objGet(cswObj, "window_bytes"));
    const writable = asBool(objGet(cswObj, "writable"));
    if (
      prefix === null ||
      !Number.isInteger(prefix) ||
      prefix < 0 ||
      windowBytes === null ||
      !Number.isInteger(windowBytes) ||
      windowBytes < 0 ||
      writable === null
    ) {
      return {
        ok: false,
        message: "receipt 'caller_stack_window' requires non-negative integer forbidden_prefix_bytes/window_bytes and boolean writable",
      };
    }
    callerStackWindow = {
      forbidden_prefix_bytes: prefix,
      window_bytes: windowBytes,
      writable,
    };
  }

  return { ok: true, abi, resolvedBindings, fpEnv, callerStackWindow };
}

function readBoundedFileBytes(
  filePath: string,
): { ok: true; bytes: Uint8Array; text: string; sha256: string } | { ok: false; message: string } {
  try {
    const lst = lstatSync(filePath);
    if (!lst.isFile()) return { ok: false, message: filePath + " is not a regular file" };
  } catch (err) {
    return { ok: false, message: "cannot stat " + filePath + ": " + (err as Error).message };
  }
  let fd = -1;
  try {
    fd = openSync(filePath, READ_NOFOLLOW_FLAGS);
  } catch (err) {
    return { ok: false, message: "cannot open " + filePath + ": " + (err as Error).message };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return { ok: false, message: filePath + " is not a regular file" };
    const size = Number(st.size);
    if (size > MAX_READ_BYTES) return { ok: false, message: filePath + " exceeds 16 MiB cap" };
    const buf = Buffer.alloc(size);
    let off = 0;
    while (off < size) {
      const n = readSync(fd, buf, off, size - off, null);
      if (n <= 0) break;
      off += n;
    }
    const slice = buf.subarray(0, off);
    const sha256 = "sha256:" + createHash("sha256").update(slice).digest("hex");
    return { ok: true, bytes: Uint8Array.from(slice), text: slice.toString("utf8"), sha256 };
  } catch (err) {
    return { ok: false, message: "cannot read " + filePath + ": " + (err as Error).message };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore
    }
  }
}

function targetMatchesReceipt(mapTarget: string, receiptTarget: string): boolean {
  if (mapTarget === receiptTarget) return true;
  if (receiptTarget === "wasm32" && mapTarget.startsWith("wasm32")) return true;
  if (receiptTarget === "wasm64" && mapTarget.startsWith("wasm64")) return true;
  return false;
}

export function extractProofSubject(root: JsonObject): ProofSubject | null {
  const so = asObj(objGet(root, "subject"));
  if (so === null) return null;
  const img = asString(objGet(so, "image_sha256"));
  const off = asNum(objGet(so, "slice_offset"));
  const len = asNum(objGet(so, "slice_length"));
  const wasmVal = objGet(so, "wasm_func_index");
  const wasmIdx = wasmVal === null || wasmVal.kind === "null" ? null : asNum(wasmVal);
  const exitsRaw = asArr(objGet(so, "fragment_exits"));
  if (img === null || off === null || len === null || exitsRaw === null) return null;
  const exits: number[] = [];
  for (let i = 0; i < exitsRaw.length; i++) {
    const n = asNum(exitsRaw[i] ?? null);
    if (n === null) return null;
    exits.push(n);
  }
  return {
    image_sha256: img,
    slice_offset: off,
    slice_length: len,
    wasm_func_index: wasmIdx,
    fragment_exits: exits,
  };
}

export function extractPathCoverage(root: JsonObject): ProofPathCoverage | null {
  const po = asObj(objGet(root, "path_coverage"));
  if (po === null) return null;
  const mode = asString(objGet(po, "mode"));
  if (mode !== "routine-only" && mode !== "entry-witness") return null;
  const fiRaw = asArr(objGet(po, "feasible_insns"));
  const faRaw = asArr(objGet(po, "feasible_arms"));
  const iaRaw = asArr(objGet(po, "infeasible_arms"));
  const uaRaw = asArr(objGet(po, "unknown_arms"));
  if (fiRaw === null || faRaw === null || iaRaw === null || uaRaw === null) return null;

  const feasible_insns: number[] = [];
  for (let i = 0; i < fiRaw.length; i++) {
    const n = asNum(fiRaw[i] ?? null);
    if (n === null) return null;
    feasible_insns.push(n);
  }
  const parseArms = (arr: readonly JsonValue[]): ProofPathArm[] | null => {
    const out: ProofPathArm[] = [];
    for (let i = 0; i < arr.length; i++) {
      const ao = asObj(arr[i] ?? null);
      if (ao === null) return null;
      const io = asNum(objGet(ao, "image_offset"));
      const arm = asNum(objGet(ao, "arm"));
      if (io === null || arm === null) return null;
      out.push({ image_offset: io, arm });
    }
    return out;
  };
  const feasible_arms = parseArms(faRaw);
  const infeasible_arms = parseArms(iaRaw);
  const unknown_arms = parseArms(uaRaw);
  if (feasible_arms === null || infeasible_arms === null || unknown_arms === null) return null;
  return { mode, feasible_insns, feasible_arms, infeasible_arms, unknown_arms };
}

export function checkCompleteVcs(root: JsonObject): { ok: true } | { ok: false; reason: string } {
  const vcs = asArr(objGet(root, "vcs"));
  if (vcs === null || vcs.length === 0) return { ok: false, reason: "missing-vcs" };
  let proofCount = 0;
  let nonVacSat = false;
  for (let i = 0; i < vcs.length; i++) {
    const vo = asObj(vcs[i] ?? null);
    if (vo === null) return { ok: false, reason: "malformed-vc" };
    const kind = asString(objGet(vo, "kind"));
    const status = asString(objGet(vo, "status"));
    if (kind === "proof") {
      proofCount += 1;
      if (status !== "unsat") return { ok: false, reason: "proof-vc-not-unsat" };
    } else if (kind === "non_vacuity") {
      if (status !== "sat") return { ok: false, reason: "non-vacuity-not-sat" };
      nonVacSat = true;
    }
  }
  if (proofCount === 0) return { ok: false, reason: "no-proof-vcs" };
  if (!nonVacSat) return { ok: false, reason: "missing-non-vacuity-sat" };
  return { ok: true };
}

/**
 * Verifies proof receipts strictly against all 5 gate-grade rules and overlays proved
 * status onto `map` (and optionally computes tested-OR-proved `covered` totals).
 */
export function buildProofCoverageOverlay(
  map: CoverageMap,
  options: ProofOverlayOptions,
): { ok: true; overlay: ProofOverlaySummary } | { ok: false; code: string; message: string } {
  const scope: CoverageScope = options.scope ?? "authored";
  let expectedSpecSha: string | null = null;
  if (options.specPath !== null) {
    const specRead = readBoundedFileBytes(options.specPath);
    if (specRead.ok === false) return { ok: false, code: "cov-proof-invalid", message: specRead.message };
    expectedSpecSha = specRead.sha256;
  }
  let expectedContractSha: string | null = null;
  let expectedContractRodata: { readonly sha256: string | null; readonly bytes: number | null } | null = null;
  if (options.contractPath !== undefined && options.contractPath !== null) {
    const cRead = readBoundedFileBytes(options.contractPath);
    if (cRead.ok === false) return { ok: false, code: "cov-proof-invalid", message: cRead.message };
    expectedContractSha = cRead.sha256;
    const cParsed = parseJson(cRead.text);
    const cObj = cParsed.ok ? asObj(cParsed.value) : null;
    const cRoObj = cObj !== null ? asObj(objGet(cObj, "rodata")) : null;
    if (cRoObj !== null) {
      expectedContractRodata = {
        sha256: asString(objGet(cRoObj, "sha256")),
        bytes: asNum(objGet(cRoObj, "bytes")),
      };
    }
  }
  let callerStandalone: StandaloneRodataInput | null = null;
  if (
    (options.rodataHex !== undefined && options.rodataHex !== null) ||
    (options.rodataVa !== undefined && options.rodataVa !== null) ||
    (options.codeVa !== undefined && options.codeVa !== null)
  ) {
    let parsedRoBytes: readonly number[] | null = null;
    if (options.rodataHex !== undefined && options.rodataHex !== null) {
      const roParsed = parseHexSource(options.rodataHex);
      if (!roParsed.ok) {
        return { ok: false, code: "cov-proof-invalid", message: `invalid --rodata-hex: ${roParsed.error.message}` };
      }
      parsedRoBytes = roParsed.source.bytes;
    }
    callerStandalone = {
      bytes: parsedRoBytes,
      rodataVa: options.rodataVa ?? null,
      codeVa: options.codeVa ?? null,
    };
  }
  let expectedHintsSha: string | null = null;
  if (options.hintsPath !== undefined && options.hintsPath !== null) {
    const hRead = readBoundedFileBytes(options.hintsPath);
    if (hRead.ok === false) return { ok: false, code: "cov-proof-invalid", message: hRead.message };
    expectedHintsSha = hRead.sha256;
  }

  const routineOverlays = new Map<string, RoutineProofOverlay>();
  const selectedRoutines: MappedRoutine[] = [];
  for (let i = 0; i < map.routines.length; i++) {
    const r = map.routines[i] as MappedRoutine;
    if (scope !== "all" && r.scope !== "authored") continue;
    selectedRoutines.push(r);
    routineOverlays.set(r.range_id, {
      range_id: r.range_id,
      routine_spec_proved: false,
      all_instructions_proved: false,
      side_channel_proved: false,
      claimed_only: false,
      proved_insns: new Set<number>(),
      proved_arms: new Set<string>(),
      infeasible_arms: new Set<string>(),
      unknown_arms: new Set<string>(),
    });
  }

  const audits: ProofReceiptAudit[] = [];

  for (let pi = 0; pi < options.proofPaths.length; pi++) {
    const pPath = options.proofPaths[pi] as string;
    const raw = readBoundedFileBytes(pPath);
    if (raw.ok === false) {
      audits.push({ path: pPath, status: "rejected", reason: raw.message, matched_range_id: null, verdict: null, side_channel_proved: false });
      continue;
    }
    const v2 = validateProveReportV2(raw.text);
    if (v2.ok === false) {
      audits.push({ path: pPath, status: "rejected", reason: v2.message, matched_range_id: null, verdict: null, side_channel_proved: false });
      continue;
    }
    const parsed = parseJson(raw.text);
    if (parsed.ok === false || parsed.value.kind !== "obj") {
      audits.push({ path: pPath, status: "rejected", reason: "invalid JSON root", matched_range_id: null, verdict: null, side_channel_proved: false });
      continue;
    }
    const root = parsed.value;
    const verdict = asString(objGet(root, "verdict")) ?? "";
    const okVal = asBool(objGet(root, "ok")) === true;
    const receiptTarget = asString(objGet(root, "target")) ?? "";
    const profile = asString(objGet(root, "profile")) ?? "";
    const subject = extractProofSubject(root);
    const pathCoverage = extractPathCoverage(root);

    if (subject === null || pathCoverage === null) {
      audits.push({ path: pPath, status: "claimed", reason: "missing-subject-or-path-coverage", matched_range_id: null, verdict, side_channel_proved: false });
      continue;
    }
    if (!targetMatchesReceipt(map.target, receiptTarget)) {
      audits.push({ path: pPath, status: "rejected", reason: "target-mismatch", matched_range_id: null, verdict, side_channel_proved: false });
      continue;
    }

    // Match exact routine by (image_sha256, slice_offset, slice_length, wasm_func_index)
    const imgByteLen = options.imageByteLength ?? null;
    let matchedRoutine: MappedRoutine | null = null;
    for (let ri = 0; ri < selectedRoutines.length; ri++) {
      const r = selectedRoutines[ri] as MappedRoutine;
      if (r.wasm_func_index !== null) {
        if (subject.wasm_func_index !== r.wasm_func_index) continue;
        if (subject.image_sha256 !== map.image_sha256) continue;
        const matchesBodySlice =
          subject.slice_offset === r.file_offset && subject.slice_length === r.used_length;
        const matchesWholeModule =
          subject.slice_offset === 0 &&
          (imgByteLen !== null
            ? subject.slice_length === imgByteLen
            : subject.slice_length >= r.file_offset + r.used_length);
        if (!matchesBodySlice && !matchesWholeModule) continue;
        matchedRoutine = r;
        break;
      } else {
        if (subject.wasm_func_index !== null) continue;
        if (subject.image_sha256 !== map.image_sha256) continue;
        // Strict entry-offset & full-length match: an interior slice (slice_offset > r.file_offset)
        // NEVER credits the enclosing routine!
        if (subject.slice_offset !== r.file_offset || subject.slice_length !== r.used_length) continue;
        matchedRoutine = r;
        break;
      }
    }
    if (matchedRoutine === null) {
      audits.push({ path: pPath, status: "rejected", reason: "subject-mismatch-or-interior-slice", matched_range_id: null, verdict, side_channel_proved: false });
      continue;
    }
    const overlay = routineOverlays.get(matchedRoutine.range_id)!;

    // Rule 3: profile !== smt-only, active solver ran, and valid verdict check (SIDE_CHANNEL_PROVED still must pass
    // spec binding, solver trust, non-cached check, and HMAC seal verification below!)
    const receiptSolver = asString(objGet(root, "solver"));
    const receiptSolverMode = asString(objGet(root, "solver_mode"));
    if (receiptSolver === "none" || receiptSolverMode === "none") {
      audits.push({ path: pPath, status: "rejected", reason: "no-solver-ran", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    if (profile === "smt-only") {
      audits.push({ path: pPath, status: "rejected", reason: "smt-only-refused", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const receiptConcurrencyModel = asString(objGet(root, "concurrency_model"));
    const parsedAssumed = parseAssumedCalleesFromReceipt(root);
    if (!parsedAssumed.ok) {
      audits.push({ path: pPath, status: "rejected", reason: "invalid-assumed-callees", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const parsedCallerPremises = parseCallerPremisesFromReceipt(root);
    if (!parsedCallerPremises.ok) {
      audits.push({ path: pPath, status: "rejected", reason: "invalid-caller-premises", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const receiptAssumedCallees = parsedAssumed.callees;
    const receiptCallerPremises = parsedCallerPremises.premises;
    if (
      verdict === "CONDITIONAL_PROVED" ||
      isConditionalConcurrencyModel(receiptConcurrencyModel) ||
      (receiptAssumedCallees !== null && receiptAssumedCallees.length > 0) ||
      (receiptCallerPremises !== null && receiptCallerPremises.length > 0)
    ) {
      audits.push({ path: pPath, status: "rejected", reason: "conditional-proof-refused", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const isSideChannelOnly = verdict === "SIDE_CHANNEL_PROVED";
    if (!okVal || (!isSideChannelOnly && verdict !== "PROVED" && verdict !== "FUNCTIONAL_PROVED")) {
      audits.push({ path: pPath, status: "rejected", reason: "verdict-not-proved", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    if (!isSideChannelOnly) {
      const vcCheck = checkCompleteVcs(root);
      if (vcCheck.ok === false) {
        audits.push({ path: pPath, status: "rejected", reason: vcCheck.reason, matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
        continue;
      }
    }

    // Rule 4: explicit --spec / --contract / --hints binding
    const recSpecSha = asString(objGet(root, "spec_sha256"));
    if (expectedSpecSha === null || recSpecSha !== expectedSpecSha) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "spec-binding-missing-or-mismatch", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    if (expectedContractSha !== null && asString(objGet(root, "contract_sha256")) !== expectedContractSha) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "contract-mismatch", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    if (expectedHintsSha !== null && asString(objGet(root, "hints_sha256")) !== expectedHintsSha) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "hints-mismatch", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }

    // Rule 1: trusted solver binary from evaluator-owned config (bare PATH refused!)
    const solverTrusted = asBool(objGet(root, "solver_trusted")) === true;
    const solverBinSha = asString(objGet(root, "solver_binary_sha256"));
    if (!solverTrusted || solverBinSha === null) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "untrusted-solver-path", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }

    // Rule 2: non-cached execution and valid evaluator HMAC seal
    const cacheObj = asObj(objGet(root, "cache"));
    if (cacheObj !== null && asBool(objGet(cacheObj, "hit")) === true) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "cache-hit-not-gate-grade", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const sealVal = asString(objGet(root, "seal"));
    const sideChannel = parseSideChannelFromReceipt(objGet(root, "side_channel"));
    if (sideChannel === null) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "unsealed-or-invalid-seal", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const parsedLedger = parseAssumptionLedgerFromReceipt(root);
    if (!parsedLedger.ok) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "unsealed-or-invalid-seal", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const parsedProv = parseSolverProvenanceFromReceipt(root);
    if (!parsedProv.ok) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "unsealed-or-invalid-seal", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const parsedCc = parseCrosscheckFromReceipt(root);
    if (!parsedCc.ok) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "unsealed-or-invalid-seal", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const parsedAbi = parseNativeAbiAndBindingsFromReceipt(root);
    if (!parsedAbi.ok) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "unsealed-or-invalid-seal", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }
    const threadsSeal = parseThreadsSealFromReceipt(root);
    const sealPayload = buildProofSealPayload({
      schema: asString(objGet(root, "schema")) ?? "",
      lowering: asString(objGet(root, "lowering")) ?? "",
      ir_schema: asString(objGet(root, "ir_schema")),
      ok: okVal,
      verdict,
      target: receiptTarget,
      proof_mode: asString(objGet(root, "proof_mode")) ?? "",
      profile,
      abi: parsedAbi.abi,
      resolved_bindings: parsedAbi.resolvedBindings,
      fp_env: parsedAbi.fpEnv,
      caller_stack_window: parsedAbi.callerStackWindow,
      code_sha256: asString(objGet(root, "code_sha256")) ?? "",
      code_va: asNum(objGet(root, "code_va")),
      rodata_va: asNum(objGet(root, "rodata_va")),
      rodata_bytes: asNum(objGet(root, "rodata_bytes")),
      rodata_pie: asBool(objGet(root, "rodata_pie")),
      rodata_sha256: asString(objGet(root, "rodata_sha256")),
      contract_sha256: asString(objGet(root, "contract_sha256")),
      spec_sha256: recSpecSha ?? "",
      hints_sha256: asString(objGet(root, "hints_sha256")),
      bindings_sha256: asString(objGet(root, "bindings_sha256")),
      vc_set_sha256: asString(objGet(root, "vc_set_sha256")) ?? "",
      solved_query_set_sha256: asString(objGet(root, "solved_query_set_sha256")),
      solver: asString(objGet(root, "solver")) ?? "",
      solver_version: asString(objGet(root, "solver_version")),
      solver_mode: asString(objGet(root, "solver_mode")) ?? "",
      solver_binary_sha256: solverBinSha,
      solver_trusted: solverTrusted,
      rlimit: asNum(objGet(root, "rlimit")),
      side_channel: sideChannel,
      subject,
      path_coverage: pathCoverage,
      threads: threadsSeal,
      assumed_callees: receiptAssumedCallees,
      caller_premises: receiptCallerPremises,
      assumption_ledger: parsedLedger.ledger,
      solver_provenance: parsedProv.provenance,
      secondary_solver: parsedCc.secondarySolver,
      secondary_solver_version: parsedCc.secondarySolverVersion,
      crosscheck: parsedCc.crosscheck,
    });
    if (!verifyProofReceiptSeal(sealPayload, sealVal, options.evaluatorKey)) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: "unsealed-or-invalid-seal", matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }

    // Rule 6: verify standalone/contract rodata bytes and virtual-address layout fail-closed!
    const elfRoLayout = extractElf64RoLayoutForSlice(options.imageBytes, subject.slice_offset, subject.slice_length);
    const roCheck = verifyReceiptRodataBinding({
      codeVa: sealPayload.code_va ?? null,
      rodataVa: sealPayload.rodata_va ?? null,
      rodataBytes: sealPayload.rodata_bytes ?? null,
      rodataSha256: sealPayload.rodata_sha256,
      codeSliceLength: subject.slice_length,
      receiptIsPie: sealPayload.rodata_pie ?? null,
      callerStandalone,
      imageRoRegions: elfRoLayout !== null ? elfRoLayout.roRegions : null,
      imageCodeVa: elfRoLayout !== null ? elfRoLayout.codeVa : null,
      imageIsPie: elfRoLayout !== null ? elfRoLayout.isPie : null,
      contractRodata: expectedContractRodata,
    });
    if (!roCheck.ok) {
      overlay.claimed_only = true;
      audits.push({ path: pPath, status: "claimed", reason: roCheck.code, matched_range_id: matchedRoutine.range_id, verdict, side_channel_proved: false });
      continue;
    }

    // ALL 5 GATE-GRADE RULES PASSED!
    if (isSideChannelOnly) {
      const scOk = sideChannel.checked === true && sideChannel.ok === true;
      if (scOk) overlay.side_channel_proved = true;
      audits.push({
        path: pPath,
        status: "claimed",
        reason: "side-channel-only-metadata",
        matched_range_id: matchedRoutine.range_id,
        verdict,
        side_channel_proved: scOk,
      });
      continue;
    }
    overlay.routine_spec_proved = true;
    if (sideChannel.checked === true && sideChannel.ok === true) {
      overlay.side_channel_proved = true;
    }

    // Compute earliest positive fragment exit boundary (relative to slice_offset)
    let exitBoundary: number | null = null;
    for (let ei = 0; ei < subject.fragment_exits.length; ei++) {
      const ex = subject.fragment_exits[ei] as number;
      if (ex > 0) {
        const absEx = subject.slice_offset + ex;
        if (exitBoundary === null || absEx < exitBoundary) exitBoundary = absEx;
      }
    }

    const validInsnOffsets = new Set<number>();
    for (let ii = 0; ii < matchedRoutine.insns.length; ii++) {
      const off = matchedRoutine.insns[ii]!.image_offset;
      if (exitBoundary !== null && off >= exitBoundary) continue;
      validInsnOffsets.add(off);
    }

    if (pathCoverage.mode === "entry-witness") {
      const pInsns = overlay.proved_insns as Set<number>;
      const pArms = overlay.proved_arms as Set<string>;
      const iArms = overlay.infeasible_arms as Set<string>;
      const uArms = overlay.unknown_arms as Set<string>;
      for (let i = 0; i < pathCoverage.feasible_insns.length; i++) {
        const off = pathCoverage.feasible_insns[i] as number;
        if (validInsnOffsets.has(off)) pInsns.add(off);
      }
      for (let i = 0; i < pathCoverage.feasible_arms.length; i++) {
        const a = pathCoverage.feasible_arms[i]!;
        if (validInsnOffsets.has(a.image_offset)) {
          pArms.add(String(a.image_offset) + ":" + String(a.arm));
        }
      }
      for (let i = 0; i < pathCoverage.infeasible_arms.length; i++) {
        const a = pathCoverage.infeasible_arms[i]!;
        if (validInsnOffsets.has(a.image_offset)) {
          iArms.add(String(a.image_offset) + ":" + String(a.arm));
        }
      }
      for (let i = 0; i < pathCoverage.unknown_arms.length; i++) {
        const a = pathCoverage.unknown_arms[i]!;
        if (validInsnOffsets.has(a.image_offset)) {
          uArms.add(String(a.image_offset) + ":" + String(a.arm));
        }
      }
      let allInsnsProved = matchedRoutine.insns.length > 0;
      for (let ii = 0; ii < matchedRoutine.insns.length; ii++) {
        if (!pInsns.has(matchedRoutine.insns[ii]!.image_offset)) {
          allInsnsProved = false;
          break;
        }
      }
      overlay.all_instructions_proved = allInsnsProved;
    }

    audits.push({
      path: pPath,
      status: "proved",
      reason: "ok",
      matched_range_id: matchedRoutine.range_id,
      verdict,
      side_channel_proved: overlay.side_channel_proved,
    });
  }

  // Compute proved and covered (tested OR proved) totals across selected routines
  const testedInsns = new Set<number>();
  const testedArms = new Set<string>();
  const testedRoutines = new Set<string>();
  if (options.counters !== undefined && options.counters !== null) {
    for (let i = 0; i < options.counters.entries.length; i++) {
      const e = options.counters.entries[i]!;
      if (saturatingAdd(e.test_entries, e.fuzz_entries).value > 0) testedRoutines.add(e.range_id);
    }
    for (let i = 0; i < options.counters.insns.length; i++) {
      const r = options.counters.insns[i]!;
      if (saturatingAdd(r.test_hits, r.fuzz_hits).value > 0) testedInsns.add(r.image_offset);
    }
    for (let i = 0; i < options.counters.branches.length; i++) {
      const b = options.counters.branches[i]!;
      if (saturatingAdd(b.test_hits, b.fuzz_hits).value > 0) {
        testedArms.add(String(b.image_offset) + ":" + String(b.arm));
      }
    }
  }

  let totalBytes = 0;
  let totalInsns = 0;
  let totalBranches = 0;
  let totalRoutines = selectedRoutines.length;
  let totalLines = 0;
  let provedBytes = 0;
  let provedInsns = 0;
  let provedBranches = 0;
  let infeasibleBranches = 0;
  let provedRoutines = 0;
  let provedLines = 0;
  let coveredBytes = 0;
  let coveredInsns = 0;
  let coveredBranches = 0;
  let coveredRoutines = 0;
  let coveredLines = 0;

  for (let ri = 0; ri < selectedRoutines.length; ri++) {
    const routine = selectedRoutines[ri] as MappedRoutine;
    const ov = routineOverlays.get(routine.range_id)!;
    if (ov.routine_spec_proved) provedRoutines += 1;
    if (ov.routine_spec_proved || testedRoutines.has(routine.range_id)) coveredRoutines += 1;

    for (let i = 0; i < routine.insns.length; i++) {
      const insn = routine.insns[i] as MappedInsn;
      totalBytes += insn.length;
      totalInsns += 1;
      const isP = ov.proved_insns.has(insn.image_offset);
      const isT = testedInsns.has(insn.image_offset);
      if (isP) {
        provedBytes += insn.length;
        provedInsns += 1;
      }
      if (isP || isT) {
        coveredBytes += insn.length;
        coveredInsns += 1;
      }
    }
    for (let i = 0; i < routine.branches.length; i++) {
      const br = routine.branches[i] as MappedBranch;
      for (let k = 0; k < br.arms.length; k++) {
        const key = String(br.image_offset) + ":" + String(br.arms[k]!.arm);
        totalBranches += 1;
        const isP = ov.proved_arms.has(key);
        const isInf = ov.infeasible_arms.has(key);
        const isT = testedArms.has(key);
        if (isP) provedBranches += 1;
        if (isInf) infeasibleBranches += 1;
        if (isP || isT) coveredBranches += 1;
      }
    }
    for (let i = 0; i < routine.lines.length; i++) {
      const line = routine.lines[i] as MappedLine;
      if (!line.executable || line.insn_offsets.length === 0) continue;
      totalLines += 1;
      let allP = true;
      let allC = true;
      for (let j = 0; j < line.insn_offsets.length; j++) {
        const off = line.insn_offsets[j] as number;
        const isP = ov.proved_insns.has(off);
        const isT = testedInsns.has(off);
        if (!isP) allP = false;
        if (!isP && !isT) allC = false;
      }
      if (allP) provedLines += 1;
      if (allC) coveredLines += 1;
    }
  }

  return {
    ok: true,
    overlay: {
      routines: routineOverlays,
      audits,
      proved_bytes: provedBytes,
      proved_insns: provedInsns,
      proved_branches: provedBranches,
      infeasible_branches: infeasibleBranches,
      proved_routines: provedRoutines,
      proved_lines: provedLines,
      covered_bytes: coveredBytes,
      covered_insns: coveredInsns,
      covered_branches: coveredBranches,
      covered_routines: coveredRoutines,
      covered_lines: coveredLines,
      total_bytes: totalBytes,
      total_insns: totalInsns,
      total_branches: totalBranches,
      total_routines: totalRoutines,
      total_lines: totalLines,
    },
  };
}

/**
 * Emits a separate physical LCOV 2.0 tracefile (`TN:proved`) carrying binary proof status
 * (`1` proved, `0` unproved/unknown, `-` `infeasible-under-spec`) without ever adding
 * synthetic counts to `tested.info`.
 */
export function emitLcovProved(
  map: CoverageMap,
  overlay: ProofOverlaySummary,
  listingDir: string,
  scope: CoverageScope = "authored",
  listingRootBoundary: string | null = null,
): { text: string; listingFiles: string[] } {
  const selected: MappedRoutine[] = [];
  for (let i = 0; i < map.routines.length; i++) {
    const r = map.routines[i] as MappedRoutine;
    if (scope !== "all" && r.scope !== "authored") continue;
    selected.push(r);
  }
  selected.sort((a, b) =>
    a.range_id < b.range_id ? -1 : a.range_id > b.range_id ? 1 : a.file_offset - b.file_offset,
  );

  const out: string[] = [];
  const listingFiles: string[] = [];
  const nextBlockIdByFileLine = new Map<string, number>();
  let handle: SafeDirHandle | null = null;
  if (selected.length > 0) {
    handle = openSafeDirFd(listingDir, listingRootBoundary);
  }

  try {
    for (let ri = 0; ri < selected.length; ri++) {
      const routine = selected[ri] as MappedRoutine;
      const ov = overlay.routines.get(routine.range_id)!;
      const firstFile = routine.lines.length > 0 ? (routine.lines[0] as MappedLine).file : "";
      let sfPath: string;
      if (firstFile.length > 0 && !firstFile.startsWith("listings/") && existsSync(firstFile)) {
        sfPath = resolve(firstFile).split("\\").join("/");
      } else {
        const fname = sanitizeListingFilename(routine.range_id);
        const written =
          handle !== null
            ? writeFileInSafeDirFd(handle, fname, renderRoutineListing(routine))
            : resolve(join(listingDir, fname));
        listingFiles.push(written);
        sfPath = written.split("\\").join("/");
      }
      if (/[\x00-\x1f\x7f]/.test(sfPath)) {
        throw new Error("refusing control character in LCOV SF path: " + JSON.stringify(sfPath));
      }

      const safeFn = sanitizeLcovFnName(routine.range_id);
      out.push("TN:proved");
      out.push("SF:" + sfPath);
      out.push("FN:" + String(routine.start_line) + "," + String(routine.end_line) + "," + safeFn);
      out.push("FNDA:" + (ov.routine_spec_proved ? "1" : "0") + "," + safeFn);
      out.push("FNF:1");
      out.push("FNH:" + (ov.routine_spec_proved ? "1" : "0"));

      let brf = 0;
      let brh = 0;
      for (let i = 0; i < routine.branches.length; i++) {
        const br = routine.branches[i] as MappedBranch;
        const flKey = sfPath + "\0" + String(br.line);
        const blockId = nextBlockIdByFileLine.get(flKey) ?? 0;
        nextBlockIdByFileLine.set(flKey, blockId + 1);
        for (let k = 0; k < br.arms.length; k++) {
          const arm = br.arms[k]!.arm;
          const key = String(br.image_offset) + ":" + String(arm);
          brf += 1;
          let mark = "0";
          if (ov.proved_arms.has(key)) {
            mark = "1";
            brh += 1;
          } else if (ov.infeasible_arms.has(key)) {
            mark = "-";
          }
          out.push(
            "BRDA:" + String(br.line) + "," + String(blockId) + "," + String(arm) + "," + mark,
          );
        }
      }
      out.push("BRF:" + String(brf));
      out.push("BRH:" + String(brh));

      let lf = 0;
      let lh = 0;
      for (let i = 0; i < routine.lines.length; i++) {
        const line = routine.lines[i] as MappedLine;
        if (!line.executable || line.insn_offsets.length === 0) continue;
        let anyP = false;
        for (let j = 0; j < line.insn_offsets.length; j++) {
          if (ov.proved_insns.has(line.insn_offsets[j] as number)) {
            anyP = true;
            break;
          }
        }
        lf += 1;
        if (anyP) lh += 1;
        out.push("DA:" + String(line.line) + "," + (anyP ? "1" : "0"));
      }
      out.push("LF:" + String(lf));
      out.push("LH:" + String(lh));
      out.push("end_of_record");
    }
  } finally {
    if (handle !== null && handle.fd >= 0) {
      try {
        closeSync(handle.fd);
      } catch {
        // ignore
      }
    }
  }

  return { text: out.join("\n") + (out.length > 0 ? "\n" : ""), listingFiles };
}

/** Renders an annotated hex view with `PT` (proved + tested), `P` (proved only), hit count, or `#####`. */
export function renderProofHexView(
  map: CoverageMap,
  counters: CovRawFile | null,
  overlay: ProofOverlaySummary,
  scope: CoverageScope = "authored",
): string {
  const insnHits = new Map<number, number>();
  if (counters !== null) {
    for (let i = 0; i < counters.insns.length; i++) {
      const r = counters.insns[i]!;
      insnHits.set(r.image_offset, saturatingAdd(r.test_hits, r.fuzz_hits).value);
    }
  }

  const sections: string[] = [];
  for (let ri = 0; ri < map.routines.length; ri++) {
    const routine = map.routines[ri] as MappedRoutine;
    if (scope !== "all" && routine.scope !== "authored") continue;
    const ov = overlay.routines.get(routine.range_id)!;
    const lines: string[] = [];
    lines.push("Range: " + routine.range_id + " (proved-overlay)");
    lines.push(
      "  routine_spec_proved=" +
        String(ov.routine_spec_proved) +
        " all_instructions_proved=" +
        String(ov.all_instructions_proved),
    );
    lines.push("------------------------------------------------------------------------");
    for (let i = 0; i < routine.lines.length; i++) {
      const line = routine.lines[i] as MappedLine;
      const lnStr = String(line.line).padStart(4, " ");
      if (!line.executable || line.insn_offsets.length === 0) {
        lines.push("     - " + lnStr + " | " + line.text);
        continue;
      }
      let allP = true;
      let minHits = -1;
      for (let j = 0; j < line.insn_offsets.length; j++) {
        const off = line.insn_offsets[j] as number;
        if (!ov.proved_insns.has(off)) allP = false;
        const h = insnHits.get(off) ?? 0;
        if (minHits < 0 || h < minHits) minHits = h;
      }
      const hits = minHits < 0 ? 0 : minHits;
      const mark =
        allP && hits > 0
          ? "    PT"
          : allP
            ? "     P"
            : hits > 0
              ? String(hits).padStart(6, " ")
              : " #####";
      lines.push(mark + " " + lnStr + " | " + line.text);
    }
    sections.push(lines.join("\n"));
  }
  return sections.join("\n\n") + (sections.length > 0 ? "\n" : "");
}

/** Returns true if `args` contains any proof-coverage flag handled by `coverage-bridge`. */
export function hasProofCoverageFlags(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (
      a === "--with-proofs" ||
      a === "--proof" ||
      a.startsWith("--proof=") ||
      a === "--spec" ||
      a.startsWith("--spec=") ||
      a === "--min-proved" ||
      a.startsWith("--min-proved=") ||
      a === "--min-covered" ||
      a.startsWith("--min-covered=") ||
      a === "--proved-out" ||
      a.startsWith("--proved-out=")
    ) {
      return true;
    }
  }
  return false;
}

/**
 * CLI handler for `zero --experimental=prove coverage (report|show|export) ...` when proof
 * flags are supplied.
 */
export function runExperimentalProofCoverage(args: readonly string[]): {
  status: number;
  stdout: string;
  stderr: string;
} {
  let sub = "report";
  let idx = 0;
  if (args.length > 0 && !(args[0] as string).startsWith("-")) {
    sub = args[0] as string;
    idx = 1;
  }
  if (sub !== "report" && sub !== "show" && sub !== "export") {
    return {
      status: 2,
      stdout: "",
      stderr: JSON.stringify({ error: "usage", message: "proof coverage supports report, show, or export" }) + "\n",
    };
  }

  let projectDir: string | null = null;
  let wasmPath: string | null = null;
  let targetId = "wasm32-core";
  let specPath: string | null = null;
  let contractPath: string | null = null;
  let hintsPath: string | null = null;
  let provedOut: string | null = null;
  let listingDir: string | null = null;
  let scope: CoverageScope = "authored";
  let formatFlag: string | null = null;
  let minProvedBp: number | null = null;
  let minCoveredBp: number | null = null;
  const proofPaths: string[] = [];
  const counterPaths: string[] = [];

  while (idx < args.length) {
    const tok = args[idx] as string;
    idx += 1;
    const takeNext = (): string | null => {
      if (idx >= args.length) return null;
      const v = args[idx] as string;
      idx += 1;
      return v;
    };
    if (tok === "--with-proofs") {
      continue;
    } else if (tok === "--project") {
      projectDir = takeNext();
    } else if (tok.startsWith("--project=")) {
      projectDir = tok.slice("--project=".length);
    } else if (tok === "--wasm") {
      wasmPath = takeNext();
    } else if (tok.startsWith("--wasm=")) {
      wasmPath = tok.slice("--wasm=".length);
    } else if (tok === "--target") {
      const v = takeNext();
      if (v !== null) targetId = v;
    } else if (tok === "--proof") {
      const v = takeNext();
      if (v !== null) proofPaths.push(v);
    } else if (tok.startsWith("--proof=")) {
      proofPaths.push(tok.slice("--proof=".length));
    } else if (tok === "--spec") {
      specPath = takeNext();
    } else if (tok.startsWith("--spec=")) {
      specPath = tok.slice("--spec=".length);
    } else if (tok === "--contract") {
      contractPath = takeNext();
    } else if (tok === "--hints") {
      hintsPath = takeNext();
    } else if (tok === "--counters") {
      const v = takeNext();
      if (v !== null) counterPaths.push(v);
    } else if (tok.startsWith("--counters=")) {
      counterPaths.push(tok.slice("--counters=".length));
    } else if (tok === "--proved-out" || tok === "-o" || tok === "--out") {
      provedOut = takeNext();
    } else if (tok.startsWith("--proved-out=")) {
      provedOut = tok.slice("--proved-out=".length);
    } else if (tok === "--listing-dir") {
      listingDir = takeNext();
    } else if (tok === "--scope") {
      const v = takeNext();
      if (v === "authored" || v === "all") scope = v;
    } else if (tok === "--min-proved") {
      const v = takeNext();
      minProvedBp = v !== null ? parseThresholdBp(v) : null;
      if (minProvedBp === null) {
        return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "invalid --min-proved" }) + "\n" };
      }
    } else if (tok === "--min-covered") {
      const v = takeNext();
      minCoveredBp = v !== null ? parseThresholdBp(v) : null;
      if (minCoveredBp === null) {
        return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "invalid --min-covered" }) + "\n" };
      }
    } else if (tok === "--format") {
      formatFlag = takeNext();
      if (formatFlag === null) {
        return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "missing value for --format" }) + "\n" };
      }
    } else if (tok.startsWith("--format=")) {
      formatFlag = tok.slice("--format=".length);
    } else {
      return {
        status: 2,
        stdout: "",
        stderr: JSON.stringify({ error: "usage", message: "unknown proof coverage flag: " + tok }) + "\n",
      };
    }
  }

  if (sub === "show" && formatFlag !== null) {
    return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "proof coverage show does not accept --format" }) + "\n" };
  }
  if (sub === "report" && formatFlag !== null && formatFlag !== "json") {
    return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "proof coverage report supports --format json only" }) + "\n" };
  }
  if (sub === "export" && formatFlag !== null && formatFlag !== "lcov" && formatFlag !== "json") {
    return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "proof coverage export supports --format lcov or json" }) + "\n" };
  }

  let map: CoverageMap;
  let expectedTestsDigest: string | null = null;
  let imageByteLength: number | null = null;
  let projectImageBytes: readonly number[] | Uint8Array | null = null;
  if (projectDir !== null) {
    const loaded = loadProject(projectDir);
    if (loaded.ok === false) {
      return { status: 1, stdout: JSON.stringify({ ok: false, code: loaded.code, message: loaded.message }) + "\n", stderr: "" };
    }
    const built = buildProjectCoverageMap(loaded.project);
    if (built.ok === false) {
      return { status: 1, stdout: JSON.stringify({ ok: false, code: built.code, message: built.message }) + "\n", stderr: "" };
    }
    map = built.map;
    expectedTestsDigest = testsDigest(loaded.project);
    imageByteLength = loaded.project.app.length;
    projectImageBytes = loaded.project.app;
  } else if (wasmPath !== null) {
    const rawWasm = readBoundedFileBytes(wasmPath);
    if (rawWasm.ok === false) {
      return { status: 1, stdout: JSON.stringify({ ok: false, code: "cov-raw-unreadable", message: rawWasm.message }) + "\n", stderr: "" };
    }
    const built = buildWasmCoverageMap(rawWasm.bytes, targetId, wasmPath);
    if (built.ok === false) {
      return { status: 1, stdout: JSON.stringify({ ok: false, code: built.code, message: built.message }) + "\n", stderr: "" };
    }
    map = built.map;
    imageByteLength = rawWasm.bytes.length;
  } else {
    return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "requires --project <dir> or --wasm <path>" }) + "\n" };
  }

  const evaluatorKey = readEvaluatorKey();
  let mergedCounters: CovRawFile | null = null;
  if (counterPaths.length > 0) {
    const expandedPaths: string[] = [];
    for (let i = 0; i < counterPaths.length; i++) {
      const cp = counterPaths[i] as string;
      let st;
      try {
        st = lstatSync(cp);
      } catch (err) {
        return { status: 1, stdout: JSON.stringify({ ok: false, code: "cov-raw-unreadable", message: "cannot stat " + cp + ": " + (err as Error).message }) + "\n", stderr: "" };
      }
      if (st.isSymbolicLink()) {
        return { status: 1, stdout: JSON.stringify({ ok: false, code: "cov-raw-unreadable", message: "refusing symlink counter input: " + cp }) + "\n", stderr: "" };
      }
      if (st.isDirectory()) {
        let names: string[];
        try {
          names = readdirSync(cp).slice().sort();
        } catch (err) {
          return { status: 1, stdout: JSON.stringify({ ok: false, code: "cov-raw-unreadable", message: "cannot read counter directory " + cp + ": " + (err as Error).message }) + "\n", stderr: "" };
        }
        let foundInDir = 0;
        for (let j = 0; j < names.length; j++) {
          const name = names[j] as string;
          if (!name.endsWith(".covraw.json")) continue;
          expandedPaths.push(join(cp, name));
          foundInDir += 1;
        }
        if (foundInDir === 0) {
          return { status: 1, stdout: JSON.stringify({ ok: false, code: "cov-merge-empty", message: "no .covraw.json files in " + cp }) + "\n", stderr: "" };
        }
      } else if (st.isFile()) {
        expandedPaths.push(cp);
      } else {
        return { status: 1, stdout: JSON.stringify({ ok: false, code: "cov-raw-unreadable", message: cp + " is not a regular file or directory" }) + "\n", stderr: "" };
      }
    }
    const parsedFiles: CovRawFile[] = [];
    for (let i = 0; i < expandedPaths.length; i++) {
      const r = readBoundedFileBytes(expandedPaths[i] as string);
      if (r.ok === false) {
        return { status: 1, stdout: JSON.stringify({ ok: false, code: "cov-raw-unreadable", message: r.message }) + "\n", stderr: "" };
      }
      const p = parseCovRawJson(r.text, map);
      if (p.ok === false) {
        return { status: 1, stdout: JSON.stringify({ ok: false, code: p.code, message: p.message }) + "\n", stderr: "" };
      }
      parsedFiles.push(p.file);
    }
    const mRes = mergeCovRawFiles(parsedFiles, {
      map,
      evaluatorKey,
      requireSealed: minCoveredBp !== null || minProvedBp !== null,
      expectedTestsDigest,
    });
    if (mRes.ok === false) {
      return { status: 1, stdout: JSON.stringify({ ok: false, code: mRes.code, message: mRes.message }) + "\n", stderr: "" };
    }
    mergedCounters = mRes.merged;
  }

  const ovRes = buildProofCoverageOverlay(map, {
    proofPaths,
    specPath,
    contractPath,
    hintsPath,
    evaluatorKey,
    scope,
    counters: mergedCounters,
    imageByteLength,
    imageBytes: projectImageBytes,
  });
  if (ovRes.ok === false) {
    return { status: 1, stdout: JSON.stringify({ ok: false, code: ovRes.code, message: ovRes.message }) + "\n", stderr: "" };
  }
  const ov = ovRes.overlay;

  // Evaluate completeness and --min-proved / --min-covered gates in exact integer basis points
  let gateOk = true;
  let gateCode = "ok";
  const gateFailures: { metric: string; actual_bp: number; required_bp: number; message: string }[] = [];
  const gateActive = minProvedBp !== null || minCoveredBp !== null;
  if (gateActive && mergedCounters !== null) {
    const m = mergedCounters.manifest;
    if (m.truncated) {
      gateOk = false;
      gateCode = "cov-truncated";
      gateFailures.push({
        metric: "completeness",
        actual_bp: 0,
        required_bp: 10000,
        message: "cannot pass coverage gate on truncated counters",
      });
    } else if (
      !m.all_cases_passed ||
      !m.complete ||
      m.completed_cases < m.expected_cases ||
      m.completed_shards < m.expected_shards
    ) {
      gateOk = false;
      gateCode = "cov-incomplete";
      gateFailures.push({
        metric: "completeness",
        actual_bp: 0,
        required_bp: 10000,
        message:
          "cannot pass coverage gate on incomplete or failed run (" +
          String(m.completed_cases) +
          "/" +
          String(m.expected_cases) +
          " cases, all_cases_passed=" +
          String(m.all_cases_passed) +
          ")",
      });
    }
  }
  if (minProvedBp !== null) {
    const actualBp = ov.total_bytes > 0 ? Math.floor((ov.proved_bytes * 10000) / ov.total_bytes) : 0;
    if (ov.total_bytes === 0 || actualBp < minProvedBp) {
      gateOk = false;
      if (gateCode === "ok") gateCode = "cov-below-min";
      gateFailures.push({
        metric: "proved_bytes",
        actual_bp: actualBp,
        required_bp: minProvedBp,
        message: "proved_bytes below --min-proved threshold",
      });
    }
  }
  if (minCoveredBp !== null) {
    const actualBp = ov.total_bytes > 0 ? Math.floor((ov.covered_bytes * 10000) / ov.total_bytes) : 0;
    if (ov.total_bytes === 0 || actualBp < minCoveredBp) {
      gateOk = false;
      if (gateCode === "ok") gateCode = "cov-below-min";
      gateFailures.push({
        metric: "covered_bytes",
        actual_bp: actualBp,
        required_bp: minCoveredBp,
        message: "covered_bytes below --min-covered threshold",
      });
    }
  }

  if (sub === "show") {
    return {
      status: gateOk ? 0 : 1,
      stdout: renderProofHexView(map, mergedCounters, ov, scope),
      stderr: "",
    };
  }

  const testedSummary = summarizeCoverage(map, mergedCounters, { scope });
  const routineOut: {
    range_id: string;
    routine_spec_proved: boolean;
    all_instructions_proved: boolean;
    side_channel_proved: boolean;
    claimed_only: boolean;
    proved_insns: number;
    proved_arms: number;
    infeasible_arms: number;
  }[] = [];
  ov.routines.forEach((r) => {
    routineOut.push({
      range_id: r.range_id,
      routine_spec_proved: r.routine_spec_proved,
      all_instructions_proved: r.all_instructions_proved,
      side_channel_proved: r.side_channel_proved,
      claimed_only: r.claimed_only,
      proved_insns: r.proved_insns.size,
      proved_arms: r.proved_arms.size,
      infeasible_arms: r.infeasible_arms.size,
    });
  });

  const reportJsonText =
    JSON.stringify(
      {
        ok: gateOk,
        code: gateCode,
        target: map.target,
        image_sha256: map.image_sha256,
        tested: testedSummary.summary,
        proved: {
          bytes: { covered: ov.proved_bytes, total: ov.total_bytes, pct: pctTenths(ov.proved_bytes, ov.total_bytes) },
          insns: { covered: ov.proved_insns, total: ov.total_insns, pct: pctTenths(ov.proved_insns, ov.total_insns) },
          branches: {
            covered: ov.proved_branches,
            infeasible_under_spec: ov.infeasible_branches,
            total: ov.total_branches,
            pct: pctTenths(ov.proved_branches, ov.total_branches),
          },
          routines: { covered: ov.proved_routines, total: ov.total_routines, pct: pctTenths(ov.proved_routines, ov.total_routines) },
          lines: { covered: ov.proved_lines, total: ov.total_lines, pct: pctTenths(ov.proved_lines, ov.total_lines) },
        },
        covered: {
          bytes: { covered: ov.covered_bytes, total: ov.total_bytes, pct: pctTenths(ov.covered_bytes, ov.total_bytes) },
          insns: { covered: ov.covered_insns, total: ov.total_insns, pct: pctTenths(ov.covered_insns, ov.total_insns) },
          branches: { covered: ov.covered_branches, total: ov.total_branches, pct: pctTenths(ov.covered_branches, ov.total_branches) },
          routines: { covered: ov.covered_routines, total: ov.total_routines, pct: pctTenths(ov.covered_routines, ov.total_routines) },
          lines: { covered: ov.covered_lines, total: ov.total_lines, pct: pctTenths(ov.covered_lines, ov.total_lines) },
        },
        gate_failures: gateFailures,
        routines: routineOut,
        audits: ov.audits,
      },
      null,
      2,
    ) + "\n";

  if (sub === "export" || provedOut !== null) {
    if (provedOut === null) {
      return { status: 2, stdout: "", stderr: JSON.stringify({ error: "usage", message: "export requires --proved-out / -o <path>" }) + "\n" };
    }
    const effFormat = sub === "export" ? (formatFlag ?? "lcov") : "lcov";
    const withinProject = (p: string): string | null =>
      projectDir !== null && isWithinRoot(resolve(p), resolve(projectDir)) ? projectDir : null;
    try {
      if (effFormat === "json") {
        writeFileSafeNoFollow(provedOut, reportJsonText, withinProject(provedOut));
      } else {
        const effListingDir = listingDir !== null ? listingDir : join(dirname(provedOut), "listings");
        const lcov = emitLcovProved(map, ov, effListingDir, scope, withinProject(effListingDir));
        writeFileSafeNoFollow(provedOut, lcov.text, withinProject(provedOut));
      }
    } catch (err) {
      return {
        status: 1,
        stdout: JSON.stringify({ ok: false, code: "cov-write-failed", message: (err as Error).message }) + "\n",
        stderr: "",
      };
    }
    if (sub === "export") {
      return {
        status: gateOk ? 0 : 1,
        stdout: JSON.stringify(
          {
            ok: gateOk,
            code: gateCode,
            format: effFormat,
            output: provedOut,
            proved_lcov: effFormat === "lcov" ? provedOut : null,
            audits: ov.audits,
          },
          null,
          2,
        ) + "\n",
        stderr: "",
      };
    }
  }

  return {
    status: gateOk ? 0 : 1,
    stdout: reportJsonText,
    stderr: "",
  };
}
