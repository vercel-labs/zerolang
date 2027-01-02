/**
 * Trusted proof receipt attestation helpers for `zerolang-proof-receipt-v2`.
 *
 * Adds:
 * - `subject`: `{ image_sha256, slice_offset, slice_length, wasm_func_index, fragment_exits }`
 *   uniformly across `linux-x86_64`, `linux-aarch64`, `wasm32`, and `wasm64`.
 * - `path_coverage`: `{ mode: "routine-only" | "entry-witness", feasible_insns, feasible_arms,
 *   infeasible_arms, unknown_arms }` — never grants per-arm credit from cutpoint over-approximation
 *   or weakened SAT queries, and never marks an arm infeasible without an unweakened UNSAT proof.
 * - Evaluator-owned solver binary verification (`ZEROLANG_SOLVER_CONFIG` or `~/.zerolang/solvers.json`)
 *   with `solver_binary_sha256` and `solver_trusted`. Both primary and secondary solvers (under
 *   portfolio or crosscheck) must be pinned and executed directly from their verified absolute paths;
 *   bare `PATH` lookups always report `solver_trusted: false`.
 * - Evaluator HMAC-SHA256 `seal` using `src/receipt/key.ts`.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";

import { asObj, asString, objGet, parseJson } from "../../catalog/json.ts";
import { isWithinRoot } from "../../coverage/safe-io.ts";
import { openEvaluatorKey } from "../../receipt/key.ts";
import type { DeclassifiedEntry, SideChannelReceipt } from "./side-channel/types.ts";

export const SOLVER_CONFIG_ENV = "ZEROLANG_SOLVER_CONFIG";
const MCP_WORKSPACE_DIR_ENV = "ZEROLANG_MCP_WORKSPACE_DIR";
const MAX_SOLVER_CONFIG_BYTES = 64 * 1024;
const MAX_SOLVER_BIN_BYTES = 256 * 1024 * 1024;

export type ProofSubject = {
  image_sha256: string;
  slice_offset: number;
  slice_length: number;
  wasm_func_index: number | null;
  fragment_exits: readonly number[];
};

export type ProofPathArm = {
  image_offset: number;
  arm: number;
};

export type ProofPathCoverageMode = "routine-only" | "entry-witness";

export type ProofPathCoverage = {
  mode: ProofPathCoverageMode;
  feasible_insns: readonly number[];
  feasible_arms: readonly ProofPathArm[];
  infeasible_arms: readonly ProofPathArm[];
  unknown_arms: readonly ProofPathArm[];
};

export type TrustedSolverPin = {
  path: string;
  sha256: string;
};

export type TrustedSolverConfig = {
  z3: TrustedSolverPin | null;
  bitwuzla: TrustedSolverPin | null;
  cvc5: TrustedSolverPin | null;
};

export type SolverProvenance =
  | "compiled_pin"
  | "local_self_pinned"
  | "unpinned_path"
  | "not_applicable";

export type ResolvedSolverExec = {
  /** Executable passed to spawn/spawnSync: verified pinned absolute path when trusted, else bare name. */
  command: string;
  path: string | null;
  sha256: string | null;
  trusted: boolean;
  provenance: SolverProvenance;
  error: string | null;
};

export type SolverBinaryAttestation = {
  path: string | null;
  sha256: string | null;
  secondaryPath: string | null;
  secondarySha256: string | null;
  trusted: boolean;
  provenance: SolverProvenance;
  error: string | null;
};

export type ProofThreadsSealFields = {
  concurrency_model: string;
  shared_memory: boolean;
  atomics_count: number;
  proof_scope: string;
  blocking_context: string;
  entry_abi_granted: boolean;
  ptr_align: number;
  host_memory_model_unverified: boolean;
  /** SHA-256 of the ownership partition JSON (required & sealed for disjoint-regions / rely-guarantee). */
  ownership_partition_sha256?: string | null;
  /** SHA-256 of the rely-guarantee JSON (required & sealed for rely-guarantee). */
  rely_guarantee_sha256?: string | null;
  /** Explicit external host/concurrency premises sealed for CONDITIONAL_PROVED receipts. */
  assumptions?: readonly string[];
};

export type ProofAssumedCalleeSeal = {
  func_index: number;
  spec_sha256: string;
  hints_sha256: string | null;
};

export type ProofAssumptionCategory =
  | "platform"
  | "model_exclusion"
  | "hardware_timing"
  | "fp_env"
  | "caller_premise";

export type ProofAssumptionEntry = {
  readonly id: string;
  readonly category: ProofAssumptionCategory;
  readonly attested: boolean;
  readonly summary: string;
};

/**
 * Builds the canonical assumption ledger for a proof receipt,
 * surfacing model exclusions, platform/JIT assumptions, hardware timing
 * unattested modes, floating-point environment assumptions, and caller premises.
 */
export function buildProofAssumptionLedger(input: {
  target: string;
  sideChannelChecked: boolean;
  fpModel: string | null;
  callerDisjointnessAssumed?: boolean;
  hasContractRequires?: boolean;
}): ProofAssumptionEntry[] {
  const entries: ProofAssumptionEntry[] = [
    {
      id: "speculation_unmodeled",
      category: "model_exclusion",
      attested: false,
      summary: "Transient and speculative microarchitectural execution is outside the ISA proof model.",
    },
  ];
  const isWasm =
    input.target === "wasm32" ||
    input.target === "wasm64" ||
    input.target === "wasm32-threads" ||
    input.target === "wasm64-threads";
  const isWasmThreads = input.target === "wasm32-threads" || input.target === "wasm64-threads";

  if (isWasm) {
    entries.push({
      id: "wasm_host_jit_unverified",
      category: "platform",
      attested: false,
      summary: "Proof covers Wasm bytecode semantics; host runtime JIT lowering is not verified.",
    });
    if (isWasmThreads) {
      entries.push({
        id: "wasm_host_memory_model_unverified",
        category: "platform",
        attested: false,
        summary: "Host runtime shared-memory ordering guarantees are assumed, not verified.",
      });
    }
  }

  if (input.sideChannelChecked) {
    if (isWasm) {
      entries.push({
        id: "wasm_host_jit_erasure_unverified",
        category: "hardware_timing",
        attested: false,
        summary: "Host Wasm JIT register allocation, timing preservation, and secret erasure are outside the Wasm proof model.",
      });
    } else {
      entries.push({
        id: "cpu_timing_mode_unattested",
        category: "hardware_timing",
        attested: false,
        summary: "Hardware constant-time mode (DOITM / FEAT_DIT) is not attested at runtime.",
      });
    }
  }

  if (input.fpModel === "ieee") {
    entries.push({
      id: "fp_env_default_rne_unattested",
      category: "fp_env",
      attested: false,
      summary: "IEEE-754 proof assumes default caller MXCSR/FPCR environment without unmodeled FTZ/DAZ or trap overrides.",
    });
  }

  if (input.callerDisjointnessAssumed === true) {
    entries.push({
      id: "caller_disjointness_assumed",
      category: "platform",
      attested: false,
      summary: "Standalone native side-channel proof derived ABI and pointer regions strictly from spec.json without a pinned contract.json; caller ABI conformance and pointer disjointness are assumed.",
    });
  }

  if (input.hasContractRequires === true) {
    entries.push({
      id: "caller_requires_unverified",
      category: "caller_premise",
      attested: false,
      summary: "Contracted entrypoint declares spec.requires preconditions assumed of external ABI callers (must be discharged at verified call sites).",
    });
  }

  entries.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return entries;
}

export type ProofCrosscheckSeal = {
  readonly enabled: boolean;
  readonly agreed: number;
  readonly disagreed: number;
  readonly ineligible: number;
};

export type ProofResolvedParamBinding = {
  readonly param: string;
  readonly reg: string;
  readonly minus_reg?: string;
};

export type ProofResolvedRetBinding = {
  readonly result: string;
  readonly loc: string;
  readonly minus_param?: string;
};

export type ProofResolvedBindings = {
  readonly reg_bindings: readonly ProofResolvedParamBinding[];
  readonly ret_bindings: readonly ProofResolvedRetBinding[];
};

export type ProofFpEnvSeal = {
  readonly dependent: boolean;
  readonly rounding_mode: "RNE" | "RTZ" | "RDN" | "RUP" | "RTN" | "RTP";
  readonly flush_to_zero: boolean;
  readonly denormals_are_zero: boolean;
  readonly exceptions_masked: boolean;
};

export type ProofCallerStackWindowSeal = {
  readonly forbidden_prefix_bytes: number;
  readonly window_bytes: number;
  readonly writable: boolean;
};

export function canonicalizeResolvedBindingsJson(rb: ProofResolvedBindings): string {
  const regParts: string[] = [];
  for (let i = 0; i < rb.reg_bindings.length; i++) {
    const b = rb.reg_bindings[i] as ProofResolvedParamBinding;
    regParts.push(
      '{"param":' +
        JSON.stringify(b.param) +
        ',"reg":' +
        JSON.stringify(b.reg) +
        (b.minus_reg !== undefined ? ',"minus_reg":' + JSON.stringify(b.minus_reg) : "") +
        "}",
    );
  }
  const retParts: string[] = [];
  for (let i = 0; i < rb.ret_bindings.length; i++) {
    const b = rb.ret_bindings[i] as ProofResolvedRetBinding;
    retParts.push(
      '{"result":' +
        JSON.stringify(b.result) +
        ',"loc":' +
        JSON.stringify(b.loc) +
        (b.minus_param !== undefined ? ',"minus_param":' + JSON.stringify(b.minus_param) : "") +
        "}",
    );
  }
  return '{"reg_bindings":[' + regParts.join(",") + '],"ret_bindings":[' + retParts.join(",") + "]}";
}

export type ProofSealPayload = {
  schema: string;
  lowering: string;
  ir_schema: string | null;
  ok: boolean;
  verdict: string;
  target: string;
  proof_mode: string;
  profile: string;
  abi?: string | null;
  resolved_bindings?: ProofResolvedBindings | null;
  fp_env?: ProofFpEnvSeal | null;
  caller_stack_window?: ProofCallerStackWindowSeal | null;
  code_sha256: string;
  code_va?: number | null;
  rodata_va?: number | null;
  rodata_bytes?: number | null;
  rodata_pie?: boolean | null;
  rodata_sha256: string | null;
  contract_sha256: string | null;
  spec_sha256: string;
  hints_sha256: string | null;
  vc_set_sha256: string;
  solved_query_set_sha256: string | null;
  solver: string;
  solver_version: string | null;
  solver_mode: string;
  solver_binary_sha256: string | null;
  solver_trusted: boolean;
  rlimit: number | null;
  side_channel: SideChannelReceipt;
  subject: ProofSubject;
  path_coverage: ProofPathCoverage;
  threads?: ProofThreadsSealFields | null;
  assumed_callees?: readonly ProofAssumedCalleeSeal[] | null;
  caller_premises?: readonly string[] | null;
  assumption_ledger?: readonly ProofAssumptionEntry[] | null;
  solver_provenance?: SolverProvenance | null;
  secondary_solver?: string | null;
  secondary_solver_version?: string | null;
  crosscheck?: ProofCrosscheckSeal | null;
  /** Canonical SHA-256 of theorem-relevant bindings (`reg_bindings`, `ret_bindings`, `ret_exprs`). */
  bindings_sha256?: string | null;
};

/**
 * Exhaustive seal payload shape with every sealed field required (no optional keys).
 * Production receipt minters and verifiers construct payloads through `buildProofSealPayload`
 * so adding a new sealed field fails typechecking at every site that forgets to wire it.
 */
export type CompleteProofSealPayload = {
  schema: string;
  lowering: string;
  ir_schema: string | null;
  ok: boolean;
  verdict: string;
  target: string;
  proof_mode: string;
  profile: string;
  abi: string | null;
  resolved_bindings: ProofResolvedBindings | null;
  fp_env: ProofFpEnvSeal | null;
  caller_stack_window: ProofCallerStackWindowSeal | null;
  code_sha256: string;
  code_va: number | null;
  rodata_va: number | null;
  rodata_bytes: number | null;
  rodata_pie: boolean | null;
  rodata_sha256: string | null;
  contract_sha256: string | null;
  spec_sha256: string;
  hints_sha256: string | null;
  bindings_sha256: string | null;
  vc_set_sha256: string;
  solved_query_set_sha256: string | null;
  solver: string;
  solver_version: string | null;
  solver_mode: string;
  solver_binary_sha256: string | null;
  solver_trusted: boolean;
  rlimit: number | null;
  side_channel: SideChannelReceipt;
  subject: ProofSubject;
  path_coverage: ProofPathCoverage;
  threads: ProofThreadsSealFields | null;
  assumed_callees: readonly ProofAssumedCalleeSeal[] | null;
  caller_premises: readonly string[] | null;
  assumption_ledger: readonly ProofAssumptionEntry[] | null;
  solver_provenance: SolverProvenance | null;
  secondary_solver: string | null;
  secondary_solver_version: string | null;
  crosscheck: ProofCrosscheckSeal | null;
};

/** Shared builder enforcing that every sealed proof-receipt field is explicitly populated. */
export function buildProofSealPayload(input: CompleteProofSealPayload): ProofSealPayload {
  return {
    schema: input.schema,
    lowering: input.lowering,
    ir_schema: input.ir_schema,
    ok: input.ok,
    verdict: input.verdict,
    target: input.target,
    proof_mode: input.proof_mode,
    profile: input.profile,
    abi: input.abi,
    resolved_bindings: input.resolved_bindings,
    fp_env: input.fp_env,
    caller_stack_window: input.caller_stack_window,
    code_sha256: input.code_sha256,
    code_va: input.code_va,
    rodata_va: input.rodata_va,
    rodata_bytes: input.rodata_bytes,
    rodata_pie: input.rodata_pie,
    rodata_sha256: input.rodata_sha256,
    contract_sha256: input.contract_sha256,
    spec_sha256: input.spec_sha256,
    hints_sha256: input.hints_sha256,
    bindings_sha256: input.bindings_sha256,
    vc_set_sha256: input.vc_set_sha256,
    solved_query_set_sha256: input.solved_query_set_sha256,
    solver: input.solver,
    solver_version: input.solver_version,
    solver_mode: input.solver_mode,
    solver_binary_sha256: input.solver_binary_sha256,
    solver_trusted: input.solver_trusted,
    rlimit: input.rlimit,
    side_channel: input.side_channel,
    subject: input.subject,
    path_coverage: input.path_coverage,
    threads: input.threads,
    assumed_callees: input.assumed_callees,
    caller_premises: input.caller_premises,
    assumption_ledger: input.assumption_ledger,
    solver_provenance: input.solver_provenance,
    secondary_solver: input.secondary_solver,
    secondary_solver_version: input.secondary_solver_version,
    crosscheck: input.crosscheck,
  };
}

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const READ_NOFOLLOW_FLAGS: number = constants.O_RDONLY | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;
const READ_NONBLOCK_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;

function safeRealpath(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

function isSha256Hex(s: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(s);
}

/** Builds a canonical `ProofSubject` for a proved routine across all four targets. */
export function buildProofSubject(input: {
  codeSha256: string;
  linkedImageSha256: string | null;
  sliceOffset: number;
  sliceLength: number;
  wasmFuncIndex: number | null;
  fragmentExits: readonly number[];
}): ProofSubject {
  const exits: number[] = [];
  for (let i = 0; i < input.fragmentExits.length; i++) {
    exits.push(input.fragmentExits[i] as number);
  }
  exits.sort((a, b) => a - b);
  return {
    image_sha256: input.linkedImageSha256 !== null ? input.linkedImageSha256 : input.codeSha256,
    slice_offset: input.sliceOffset,
    slice_length: input.sliceLength,
    wasm_func_index: input.wasmFuncIndex,
    fragment_exits: exits,
  };
}

/** Default routine-level path coverage (never claims per-arm credit from cutpoint SAT). */
export function routineOnlyPathCoverage(): ProofPathCoverage {
  return {
    mode: "routine-only",
    feasible_insns: [],
    feasible_arms: [],
    infeasible_arms: [],
    unknown_arms: [],
  };
}

/**
 * Constructs an `entry-witness` path coverage attestation from strictly verified
 * entry-reachable witnesses (never cutpoint over-approximation or weakened SAT) and
 * unweakened UNSAT infeasibility proofs.
 */
export function buildEntryWitnessPathCoverage(input: {
  feasibleInsns: readonly number[];
  feasibleArms: readonly ProofPathArm[];
  infeasibleArms: readonly ProofPathArm[];
  unknownArms: readonly ProofPathArm[];
}): ProofPathCoverage {
  const insnSet = new Set<number>();
  for (let i = 0; i < input.feasibleInsns.length; i++) {
    insnSet.add(input.feasibleInsns[i] as number);
  }
  const feasible_insns: number[] = [];
  insnSet.forEach((v) => feasible_insns.push(v));
  feasible_insns.sort((a, b) => a - b);

  const dedupeArms = (arms: readonly ProofPathArm[]): ProofPathArm[] => {
    const seen = new Set<string>();
    const out: ProofPathArm[] = [];
    for (let i = 0; i < arms.length; i++) {
      const a = arms[i] as ProofPathArm;
      const k = String(a.image_offset) + ":" + String(a.arm);
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ image_offset: a.image_offset, arm: a.arm });
    }
    out.sort((x, y) => (x.image_offset !== y.image_offset ? x.image_offset - y.image_offset : x.arm - y.arm));
    return out;
  };

  const feasible_arms = dedupeArms(input.feasibleArms);
  const feasKeys = new Set<string>();
  for (let i = 0; i < feasible_arms.length; i++) {
    const a = feasible_arms[i] as ProofPathArm;
    feasKeys.add(String(a.image_offset) + ":" + String(a.arm));
  }
  const rawInfeas = dedupeArms(input.infeasibleArms);
  const infeasible_arms: ProofPathArm[] = [];
  const infeasKeys = new Set<string>();
  for (let i = 0; i < rawInfeas.length; i++) {
    const a = rawInfeas[i] as ProofPathArm;
    const k = String(a.image_offset) + ":" + String(a.arm);
    if (!feasKeys.has(k)) {
      infeasible_arms.push(a);
      infeasKeys.add(k);
    }
  }
  const rawUnk = dedupeArms(input.unknownArms);
  const unknown_arms: ProofPathArm[] = [];
  for (let i = 0; i < rawUnk.length; i++) {
    const a = rawUnk[i] as ProofPathArm;
    const k = String(a.image_offset) + ":" + String(a.arm);
    if (!feasKeys.has(k) && !infeasKeys.has(k)) {
      unknown_arms.push(a);
    }
  }

  return {
    mode: "entry-witness",
    feasible_insns,
    feasible_arms,
    infeasible_arms,
    unknown_arms,
  };
}

function hashOpenedRegularFileFd(
  fd: number,
  absPath: string,
): { ok: true; sha256: string; safeMode: boolean; isExec: boolean } | { ok: false; message: string } {
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, message: "solver path is not a regular file: " + absPath };
    }
    const size = Number(st.size);
    if (size <= 0 || size > MAX_SOLVER_BIN_BYTES) {
      return { ok: false, message: "solver binary size out of bounds: " + String(size) };
    }
    const safeMode = process.platform === "win32" ? true : (st.mode & 0o022) === 0;
    const isExec = process.platform === "win32" ? true : (st.mode & 0o111) !== 0;
    const hash = createHash("sha256");
    const chunk = Buffer.alloc(64 * 1024);
    let total = 0;
    while (total < size) {
      const n = readSync(fd, chunk, 0, chunk.length, null);
      if (n <= 0) break;
      total += n;
      hash.update(chunk.subarray(0, n));
    }
    return { ok: true, sha256: "sha256:" + hash.digest("hex"), safeMode, isExec };
  } catch (err) {
    return { ok: false, message: "cannot read solver binary " + absPath + ": " + (err as Error).message };
  }
}

/** Hashes a regular binary file via non-blocking bounded streaming reads on the opened descriptor. */
export function hashBinaryFileSha256(
  absPath: string,
): { ok: true; sha256: string; safeMode: boolean } | { ok: false; message: string } {
  if (!isAbsolute(absPath)) {
    return { ok: false, message: "solver binary path must be absolute: " + absPath };
  }
  try {
    const lst = lstatSync(absPath);
    if (!lst.isFile() && !lst.isSymbolicLink()) {
      return { ok: false, message: "solver path is not a regular file: " + absPath };
    }
  } catch (err) {
    return { ok: false, message: "cannot stat solver binary " + absPath + ": " + (err as Error).message };
  }
  let fd = -1;
  try {
    fd = openSync(absPath, READ_NONBLOCK_FLAGS);
  } catch (err) {
    return { ok: false, message: "cannot open solver binary " + absPath + ": " + (err as Error).message };
  }
  try {
    const res = hashOpenedRegularFileFd(fd, absPath);
    if (res.ok === false) return res;
    return { ok: true, sha256: res.sha256, safeMode: res.safeMode };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
  }
}

/**
 * Loads evaluator-owned trusted solver configuration from `ZEROLANG_SOLVER_CONFIG`
 * or `~/.zerolang/solvers.json`. Refuses symlinks, non-regular files, and on POSIX
 * files owned by another user or writable by group/others.
 */
function getMcpWorkspaceDirs(): string[] {
  const out: string[] = [];
  const a = process.env["ZERO_MCP_WORKSPACE_DIR"] ?? null;
  if (a !== null && a.trim().length > 0) out.push(a.trim());
  const b = process.env[MCP_WORKSPACE_DIR_ENV] ?? null;
  if (b !== null && b.trim().length > 0 && out.indexOf(b.trim()) < 0) out.push(b.trim());
  return out;
}

function isInsideAnyWorkspaceDir(targetAbs: string, targetReal: string, cwdAbs: string, cwdReal: string): boolean {
  if (isWithinRoot(targetAbs, cwdAbs) || isWithinRoot(targetReal, cwdReal)) return true;
  const wsDirs = getMcpWorkspaceDirs();
  for (let i = 0; i < wsDirs.length; i++) {
    const exclAbs = resolve(wsDirs[i] as string);
    const exclReal = safeRealpath(exclAbs);
    if (isWithinRoot(targetAbs, exclAbs) || isWithinRoot(targetReal, exclReal)) return true;
  }
  return false;
}

export function loadTrustedSolverConfig(
  explicitPath?: string | null,
): { ok: true; config: TrustedSolverConfig | null } | { ok: false; message: string } {
  const envVal = process.env[SOLVER_CONFIG_ENV];
  const cfgPath =
    explicitPath !== undefined && explicitPath !== null && explicitPath.length > 0
      ? explicitPath
      : envVal !== undefined && envVal.trim().length > 0
        ? envVal.trim()
        : join(homedir(), ".zerolang", "solvers.json");

  try {
    const preLst = lstatSync(cfgPath);
    if (!preLst.isFile()) {
      return { ok: false, message: "trusted solver config is not a regular file: " + cfgPath };
    }
  } catch {
    if (explicitPath !== undefined && explicitPath !== null) {
      return { ok: false, message: "trusted solver config not readable: " + cfgPath };
    }
    if (envVal !== undefined && envVal.trim().length > 0) {
      return { ok: false, message: "ZEROLANG_SOLVER_CONFIG not readable: " + cfgPath };
    }
    return { ok: true, config: null };
  }

  const cwdAbs = resolve(process.cwd());
  const cwdReal = safeRealpath(cwdAbs);
  const cfgAbs = resolve(cfgPath);
  const cfgReal = safeRealpath(cfgAbs);
  if (isInsideAnyWorkspaceDir(cfgAbs, cfgReal, cwdAbs, cwdReal)) {
    return {
      ok: false,
      message: "refusing solver config located inside workspace-controlled directory: " + cfgPath,
    };
  }

  let fd = -1;
  try {
    fd = openSync(cfgPath, READ_NOFOLLOW_FLAGS);
  } catch {
    if (explicitPath !== undefined && explicitPath !== null) {
      return { ok: false, message: "trusted solver config not readable: " + cfgPath };
    }
    if (envVal !== undefined && envVal.trim().length > 0) {
      return { ok: false, message: "ZEROLANG_SOLVER_CONFIG not readable: " + cfgPath };
    }
    return { ok: true, config: null };
  }
  let text = "";
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, message: "trusted solver config is not a regular file: " + cfgPath };
    }
    if (process.platform !== "win32" && typeof process.getuid === "function") {
      const myUid = process.getuid();
      if (st.uid !== myUid || (st.mode & 0o022) !== 0) {
        return {
          ok: false,
          message: "refusing group/world-writable or foreign-owned solver config: " + cfgPath,
        };
      }
    }
    const size = Number(st.size);
    if (size > MAX_SOLVER_CONFIG_BYTES) {
      return { ok: false, message: "trusted solver config exceeds 64 KiB cap" };
    }
    const buf = Buffer.alloc(size);
    let off = 0;
    while (off < size) {
      const n = readSync(fd, buf, off, size - off, null);
      if (n <= 0) break;
      off += n;
    }
    text = buf.subarray(0, off).toString("utf8");
  } catch (err) {
    return { ok: false, message: "failed reading solver config: " + (err as Error).message };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore
    }
  }

  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, message: "solver config is not valid JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, message: "solver config root must be a JSON object" };
  }

  const parsePin = (key: "z3" | "bitwuzla" | "cvc5"): { ok: true; pin: TrustedSolverPin | null } | { ok: false; message: string } => {
    const raw = objGet(root, key);
    if (raw === null || raw.kind === "null") return { ok: true, pin: null };
    const obj = asObj(raw);
    if (obj === null) return { ok: false, message: "solver config." + key + " must be an object" };
    const p = asString(objGet(obj, "path"));
    const h = asString(objGet(obj, "sha256"));
    if (p === null || !isAbsolute(p)) {
      return { ok: false, message: "solver config." + key + ".path must be an absolute path" };
    }
    if (h === null || !isSha256Hex(h)) {
      return { ok: false, message: "solver config." + key + ".sha256 must be sha256:<64 hex>" };
    }
    return { ok: true, pin: { path: p, sha256: h } };
  };

  const z3Pin = parsePin("z3");
  if (z3Pin.ok === false) return z3Pin;
  const bwPin = parsePin("bitwuzla");
  if (bwPin.ok === false) return bwPin;
  const cvc5Pin = parsePin("cvc5");
  if (cvc5Pin.ok === false) return cvc5Pin;

  return {
    ok: true,
    config: { z3: z3Pin.pin, bitwuzla: bwPin.pin, cvc5: cvc5Pin.pin },
  };
}

function isWorkspaceControlledDir(
  dirAbs: string,
  dirReal: string,
  cwdAbs: string,
  cwdReal: string,
  exclAbs: string | null,
  exclReal: string | null,
): boolean {
  if (isWithinRoot(dirAbs, cwdAbs) || isWithinRoot(dirReal, cwdReal)) return true;
  if (exclAbs !== null && isWithinRoot(dirAbs, exclAbs)) return true;
  if (exclReal !== null && isWithinRoot(dirReal, exclReal)) return true;
  return false;
}

/**
 * Safely locates and hashes an unpinned solver candidate on `PATH`.
 *
 * Security invariants:
 * - Filters out relative entries and any `PATH` directory inside `process.cwd()` or
 *   `ZEROLANG_MCP_WORKSPACE_DIR` BEFORE touching any candidate path.
 * - Uses `lstatSync` first: rejects FIFOs, devices, sockets, and directories immediately;
 *   for symlinks (e.g. Homebrew `/opt/homebrew/bin/z3`), resolves `realpathSync`, verifies the
 *   target is a regular file outside workspace-controlled directories, and opens the resolved
 *   target with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` so attestation matches `solver.ts`
 *   selection while never blocking on a FIFO or trusting workspace files.
 */
function findAndHashOnPath(binName: string): { path: string; sha256: string } | null {
  const pathEnv = process.env["PATH"] ?? process.env["Path"] ?? "";
  if (pathEnv.length === 0) return null;
  const isWin = process.platform === "win32";
  const fileName = isWin ? binName + ".exe" : binName;

  const cwdAbs = resolve(process.cwd());
  const cwdReal = safeRealpath(cwdAbs);
  const exclRaw = process.env[MCP_WORKSPACE_DIR_ENV] ?? null;
  const exclAbs = exclRaw !== null && exclRaw.length > 0 ? resolve(exclRaw) : null;
  const exclReal = exclAbs !== null ? safeRealpath(exclAbs) : null;

  const dirs = pathEnv.split(delimiter);
  for (let i = 0; i < dirs.length; i++) {
    let d = (dirs[i] as string).trim();
    if (isWin && d.startsWith('"') && d.endsWith('"') && d.length >= 2) {
      d = d.slice(1, d.length - 1).trim();
    }
    if (d.length === 0 || !isAbsolute(d)) continue;
    const dAbs = resolve(d);
    const dReal = safeRealpath(dAbs);
    if (isWorkspaceControlledDir(dAbs, dReal, cwdAbs, cwdReal, exclAbs, exclReal)) {
      continue;
    }

    const candidate = join(dAbs, fileName);
    let targetToOpen = candidate;
    try {
      const lst = lstatSync(candidate);
      if (lst.isSymbolicLink()) {
        const resolved = realpathSync(candidate);
        if (isWorkspaceControlledDir(resolved, resolved, cwdAbs, cwdReal, exclAbs, exclReal)) {
          continue;
        }
        const targetLst = lstatSync(resolved);
        if (!targetLst.isFile()) {
          continue;
        }
        targetToOpen = resolved;
      } else if (lst.isFile()) {
        const candReal = safeRealpath(candidate);
        if (isWorkspaceControlledDir(candidate, candReal, cwdAbs, cwdReal, exclAbs, exclReal)) {
          continue;
        }
      } else {
        continue;
      }
    } catch {
      continue;
    }

    let fd = -1;
    try {
      fd = openSync(targetToOpen, READ_NOFOLLOW_FLAGS);
      const hashed = hashOpenedRegularFileFd(fd, targetToOpen);
      if (hashed.ok === true && hashed.isExec) {
        return { path: candidate, sha256: hashed.sha256 };
      }
    } catch {
      // try next PATH entry
    } finally {
      if (fd >= 0) {
        try {
          closeSync(fd);
        } catch {
          // ignore
        }
      }
    }
  }
  return null;
}

/**
 * Resolves the exact executable command to spawn for a single solver (`z3`, `bitwuzla`, or `cvc5`).
 * When pinned in evaluator-owned config with matching `sha256` and non-group/world-writable
 * permissions, returns `command: pin.path` and `trusted: true` so the solver process runs
 * the exact pinned binary rather than an arbitrary binary on `PATH`.
 */
export function resolveAttestedSolverExecutable(
  solver: "z3" | "bitwuzla" | "cvc5",
  explicitConfigPath?: string | null,
): ResolvedSolverExec {
  const cfgRes = loadTrustedSolverConfig(explicitConfigPath);
  if (cfgRes.ok === false) {
    return { command: solver, path: null, sha256: null, trusted: false, provenance: "unpinned_path", error: cfgRes.message };
  }
  const pin =
    cfgRes.config !== null
      ? solver === "z3"
        ? cfgRes.config.z3
        : solver === "bitwuzla"
          ? cfgRes.config.bitwuzla
          : cfgRes.config.cvc5
      : null;
  if (pin !== null) {
    const cwdAbs = resolve(process.cwd());
    const cwdReal = safeRealpath(cwdAbs);
    const pinAbs = resolve(pin.path);
    const pinReal = safeRealpath(pinAbs);
    if (isInsideAnyWorkspaceDir(pinAbs, pinReal, cwdAbs, cwdReal)) {
      return {
        command: solver,
        path: pin.path,
        sha256: null,
        trusted: false,
        provenance: "unpinned_path",
        error: "refusing pinned solver binary inside workspace-controlled directory: " + pin.path,
      };
    }
    const hashed = hashBinaryFileSha256(pin.path);
    if (hashed.ok === false) {
      return { command: solver, path: pin.path, sha256: null, trusted: false, provenance: "unpinned_path", error: hashed.message };
    }
    if (!hashed.safeMode) {
      return {
        command: solver,
        path: pin.path,
        sha256: hashed.sha256,
        trusted: false,
        provenance: "unpinned_path",
        error: "refusing group/world-writable pinned solver binary: " + pin.path,
      };
    }
    if (hashed.sha256 !== pin.sha256) {
      return {
        command: solver,
        path: pin.path,
        sha256: hashed.sha256,
        trusted: false,
        provenance: "unpinned_path",
        error: "solver binary digest mismatch against evaluator config",
      };
    }
    return { command: pin.path, path: pin.path, sha256: hashed.sha256, trusted: true, provenance: "local_self_pinned", error: null };
  }

  const found = findAndHashOnPath(solver);
  if (found === null) {
    return { command: solver, path: null, sha256: null, trusted: false, provenance: "unpinned_path", error: null };
  }
  return { command: solver, path: found.path, sha256: found.sha256, trusted: false, provenance: "unpinned_path", error: null };
}

/**
 * Attests all participating solver binaries. For `"portfolio"` or when `secondarySolver` is
 * non-null (e.g. `--crosscheck-solver`), BOTH primary and secondary binaries must be pinned
 * in evaluator-owned configuration and match their SHA-256 digests for `trusted: true`.
 */
export function attestSolverBinary(
  solver: "none" | "z3" | "bitwuzla" | "cvc5" | "portfolio",
  explicitConfigPath?: string | null,
  secondarySolver: "z3" | "bitwuzla" | "cvc5" | null = null,
  portfolioPrimary: "z3" | "bitwuzla" | "cvc5" = "z3",
): SolverBinaryAttestation {
  if (solver === "none") {
    return { path: null, sha256: null, secondaryPath: null, secondarySha256: null, trusted: false, provenance: "not_applicable", error: null };
  }
  const primary: "z3" | "bitwuzla" | "cvc5" =
    solver === "portfolio" ? portfolioPrimary : solver;
  const effectiveSecondary: "z3" | "bitwuzla" | "cvc5" | null =
    solver === "portfolio" ? (secondarySolver ?? "bitwuzla") : secondarySolver;

  const pAtt = resolveAttestedSolverExecutable(primary, explicitConfigPath);
  if (effectiveSecondary === null) {
    return {
      path: pAtt.path,
      sha256: pAtt.sha256,
      secondaryPath: null,
      secondarySha256: null,
      trusted: pAtt.trusted,
      provenance: pAtt.provenance,
      error: pAtt.error,
    };
  }

  const sAtt = resolveAttestedSolverExecutable(effectiveSecondary, explicitConfigPath);
  const bothTrusted = pAtt.trusted && sAtt.trusted;
  const combinedErr = pAtt.error !== null ? pAtt.error : sAtt.error;
  const combinedProv: SolverProvenance = bothTrusted
    ? pAtt.provenance === "compiled_pin" && sAtt.provenance === "compiled_pin"
      ? "compiled_pin"
      : "local_self_pinned"
    : "unpinned_path";
  return {
    path: pAtt.path,
    sha256: pAtt.sha256,
    secondaryPath: sAtt.path,
    secondarySha256: sAtt.sha256,
    trusted: bothTrusted,
    provenance: combinedProv,
    error: combinedErr,
  };
}

function canonicalDeclassifiedJson(entries: readonly DeclassifiedEntry[]): string {
  const parts: string[] = [];
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    parts.push('{"target":' + JSON.stringify(e.target) + ',"reason":' + JSON.stringify(e.reason) + "}");
  }
  return "[" + parts.join(",") + "]";
}

function canonicalSideChannelJson(sc: SideChannelReceipt): string {
  const parts: string[] = [];
  parts.push('"checked":' + (sc.checked ? "true" : "false"));
  if (sc.ok !== undefined) parts.push('"ok":' + (sc.ok ? "true" : "false"));
  if (sc.skipped_by_mode !== undefined) parts.push('"skipped_by_mode":' + (sc.skipped_by_mode ? "true" : "false"));
  if (sc.model !== undefined) parts.push('"model":' + JSON.stringify(sc.model));
  if (sc.assumed_cpu_feature !== undefined) parts.push('"assumed_cpu_feature":' + JSON.stringify(sc.assumed_cpu_feature));
  if (sc.doitm_list_revision !== undefined) {
    parts.push('"doitm_list_revision":' + (sc.doitm_list_revision === null ? "null" : JSON.stringify(sc.doitm_list_revision)));
  }
  if (sc.cpu_timing_mode_attested !== undefined) {
    parts.push('"cpu_timing_mode_attested":' + (sc.cpu_timing_mode_attested ? "true" : "false"));
  }
  if (sc.host_jit_erasure_unverified !== undefined) {
    parts.push('"host_jit_erasure_unverified":' + (sc.host_jit_erasure_unverified ? "true" : "false"));
  }
  if (sc.latency_table_sha256 !== undefined) parts.push('"latency_table_sha256":' + JSON.stringify(sc.latency_table_sha256));
  if (sc.transfer_tables_sha256 !== undefined) parts.push('"transfer_tables_sha256":' + JSON.stringify(sc.transfer_tables_sha256));
  if (sc.constant_time !== undefined) parts.push('"constant_time":' + (sc.constant_time ? "true" : "false"));
  if (sc.secret_erasure !== undefined) parts.push('"secret_erasure":' + JSON.stringify(sc.secret_erasure));
  if (sc.declassified !== undefined) parts.push('"declassified":' + canonicalDeclassifiedJson(sc.declassified));
  if (sc.erased_regs_checked !== undefined) parts.push('"erased_regs_checked":' + String(sc.erased_regs_checked));
  if (sc.erased_stack_bytes !== undefined) parts.push('"erased_stack_bytes":' + String(sc.erased_stack_bytes));
  if (sc.erased_memory_spans !== undefined) parts.push('"erased_memory_spans":' + String(sc.erased_memory_spans));
  return "{" + parts.join(",") + "}";
}

function canonicalThreadsJson(t: ProofThreadsSealFields): string {
  let extra = "";
  if (t.ownership_partition_sha256 !== undefined) {
    extra += ',"ownership_partition_sha256":' + (t.ownership_partition_sha256 === null ? "null" : JSON.stringify(t.ownership_partition_sha256));
  }
  if (t.rely_guarantee_sha256 !== undefined) {
    extra += ',"rely_guarantee_sha256":' + (t.rely_guarantee_sha256 === null ? "null" : JSON.stringify(t.rely_guarantee_sha256));
  }
  if (t.assumptions !== undefined) {
    const aParts: string[] = [];
    for (let i = 0; i < t.assumptions.length; i++) {
      aParts.push(JSON.stringify(t.assumptions[i] as string));
    }
    extra += ',"assumptions":[' + aParts.join(",") + "]";
  }
  return (
    "{" +
    '"concurrency_model":' + JSON.stringify(t.concurrency_model) + "," +
    '"shared_memory":' + (t.shared_memory ? "true" : "false") + "," +
    '"atomics_count":' + String(t.atomics_count) + "," +
    '"proof_scope":' + JSON.stringify(t.proof_scope) + "," +
    '"blocking_context":' + JSON.stringify(t.blocking_context) + "," +
    '"entry_abi_granted":' + (t.entry_abi_granted ? "true" : "false") + "," +
    '"ptr_align":' + String(t.ptr_align) + "," +
    '"host_memory_model_unverified":' + (t.host_memory_model_unverified ? "true" : "false") +
    extra +
    "}"
  );
}

function hasRodataSealBinding(p: ProofSealPayload): boolean {
  return (
    p.rodata_sha256 !== null ||
    (p.rodata_va !== undefined && p.rodata_va !== null) ||
    (p.code_va !== undefined && p.code_va !== null)
  );
}

function canonicalSealInput(p: ProofSealPayload): string {
  const q = (s: string): string => JSON.stringify(s);
  const qn = (s: string | null): string => (s === null ? "null" : JSON.stringify(s));
  const armsJson = (arms: readonly ProofPathArm[]): string =>
    "[" +
    arms.map((a) => '{"image_offset":' + String(a.image_offset) + ',"arm":' + String(a.arm) + "}").join(",") +
    "]";
  const sub = p.subject;
  const pc = p.path_coverage;
  const threadsPart =
    p.threads !== undefined && p.threads !== null
      ? ',"threads":' + canonicalThreadsJson(p.threads)
      : "";
  let assumedPart = "";
  if (p.assumed_callees !== undefined && p.assumed_callees !== null && p.assumed_callees.length > 0) {
    const sorted = [...p.assumed_callees].sort((a, b) => {
      if (a.func_index !== b.func_index) return a.func_index - b.func_index;
      if (a.spec_sha256 !== b.spec_sha256) return a.spec_sha256 < b.spec_sha256 ? -1 : 1;
      const ah = a.hints_sha256 ?? "";
      const bh = b.hints_sha256 ?? "";
      return ah < bh ? -1 : ah > bh ? 1 : 0;
    });
    const parts: string[] = [];
    for (let i = 0; i < sorted.length; i++) {
      const c = sorted[i] as ProofAssumedCalleeSeal;
      parts.push(
        '{"func_index":' +
          String(c.func_index) +
          ',"spec_sha256":' +
          q(c.spec_sha256) +
          ',"hints_sha256":' +
          qn(c.hints_sha256) +
          "}",
      );
    }
    assumedPart = ',"assumed_callees":[' + parts.join(",") + "]";
  }
  let ledgerPart = "";
  if (p.assumption_ledger !== undefined && p.assumption_ledger !== null && p.assumption_ledger.length > 0) {
    const sortedLedger = [...p.assumption_ledger].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const lParts: string[] = [];
    for (let i = 0; i < sortedLedger.length; i++) {
      const e = sortedLedger[i] as ProofAssumptionEntry;
      lParts.push(
        '{"id":' +
          q(e.id) +
          ',"category":' +
          q(e.category) +
          ',"attested":' +
          (e.attested ? "true" : "false") +
          ',"summary":' +
          q(e.summary) +
          "}",
      );
    }
    ledgerPart = ',"assumption_ledger":[' + lParts.join(",") + "]";
  }
  let callerPremisesPart = "";
  if (p.caller_premises !== undefined && p.caller_premises !== null && p.caller_premises.length > 0) {
    const sortedCp = [...p.caller_premises].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const cpParts: string[] = [];
    for (let i = 0; i < sortedCp.length; i++) cpParts.push(q(sortedCp[i] as string));
    callerPremisesPart = ',"caller_premises":[' + cpParts.join(",") + "]";
  }
  const provPart =
    p.solver_provenance !== undefined && p.solver_provenance !== null
      ? ',"solver_provenance":' + q(p.solver_provenance)
      : "";
  const cc = p.crosscheck ?? null;
  const secSolver = p.secondary_solver ?? null;
  const secSolverVer = p.secondary_solver_version ?? null;
  const hasCrosscheckClaim =
    secSolver !== null ||
    secSolverVer !== null ||
    (cc !== null && (cc.enabled || cc.agreed !== 0 || cc.disagreed !== 0 || cc.ineligible !== 0));
  const crosscheckPart = hasCrosscheckClaim
    ? ',"secondary_solver":' +
      qn(secSolver) +
      ',"secondary_solver_version":' +
      qn(secSolverVer) +
      ',"crosscheck":' +
      (cc === null
        ? "null"
        : '{"enabled":' +
          (cc.enabled ? "true" : "false") +
          ',"agreed":' +
          String(cc.agreed) +
          ',"disagreed":' +
          String(cc.disagreed) +
          ',"ineligible":' +
          String(cc.ineligible) +
          "}")
    : "";
  const abiId = p.abi ?? null;
  const resBindings = p.resolved_bindings ?? null;
  const abiPart =
    abiId !== null || resBindings !== null
      ? ',"abi":' +
        qn(abiId) +
        ',"resolved_bindings":' +
        (resBindings === null ? "null" : canonicalizeResolvedBindingsJson(resBindings))
      : "";
  const fpEnv = p.fp_env ?? null;
  const fpEnvPart =
    fpEnv !== null
      ? ',"fp_env":{"dependent":' +
        (fpEnv.dependent ? "true" : "false") +
        ',"rounding_mode":' +
        q(fpEnv.rounding_mode) +
        ',"flush_to_zero":' +
        (fpEnv.flush_to_zero ? "true" : "false") +
        ',"denormals_are_zero":' +
        (fpEnv.denormals_are_zero ? "true" : "false") +
        ',"exceptions_masked":' +
        (fpEnv.exceptions_masked ? "true" : "false") +
        "}"
      : "";
  const csw = p.caller_stack_window ?? null;
  const cswPart =
    csw !== null
      ? ',"caller_stack_window":{"forbidden_prefix_bytes":' +
        String(csw.forbidden_prefix_bytes) +
        ',"window_bytes":' +
        String(csw.window_bytes) +
        ',"writable":' +
        (csw.writable ? "true" : "false") +
        "}"
      : "";
  const roRangePart = hasRodataSealBinding(p)
    ? ',"code_va":' +
      (p.code_va === undefined || p.code_va === null ? "null" : String(p.code_va)) +
      ',"rodata_va":' +
      (p.rodata_va === undefined || p.rodata_va === null ? "null" : String(p.rodata_va)) +
      ',"rodata_bytes":' +
      (p.rodata_bytes === undefined || p.rodata_bytes === null ? "null" : String(p.rodata_bytes)) +
      ',"rodata_pie":' +
      (p.rodata_pie === true ? "true" : "false")
    : "";
  const bindingsPart =
    p.bindings_sha256 !== undefined && p.bindings_sha256 !== null
      ? ',"bindings_sha256":' + q(p.bindings_sha256)
      : "";
  return (
    "{" +
    '"schema":' + q(p.schema) + "," +
    '"lowering":' + q(p.lowering) + "," +
    '"ir_schema":' + qn(p.ir_schema) + "," +
    '"ok":' + (p.ok ? "true" : "false") + "," +
    '"verdict":' + q(p.verdict) + "," +
    '"target":' + q(p.target) + "," +
    '"proof_mode":' + q(p.proof_mode) + "," +
    '"profile":' + q(p.profile) + "," +
    '"code_sha256":' + q(p.code_sha256) + "," +
    '"rodata_sha256":' + qn(p.rodata_sha256) + "," +
    '"contract_sha256":' + qn(p.contract_sha256) + "," +
    '"spec_sha256":' + q(p.spec_sha256) + "," +
    '"hints_sha256":' + qn(p.hints_sha256) + "," +
    '"vc_set_sha256":' + q(p.vc_set_sha256) + "," +
    '"solved_query_set_sha256":' + qn(p.solved_query_set_sha256) + "," +
    '"solver":' + q(p.solver) + "," +
    '"solver_version":' + qn(p.solver_version) + "," +
    '"solver_mode":' + q(p.solver_mode) + "," +
    '"solver_binary_sha256":' + qn(p.solver_binary_sha256) + "," +
    '"solver_trusted":' + (p.solver_trusted ? "true" : "false") + "," +
    '"rlimit":' + (p.rlimit === null ? "null" : String(p.rlimit)) + "," +
    '"side_channel":' + canonicalSideChannelJson(p.side_channel) + "," +
    '"subject":{"image_sha256":' + q(sub.image_sha256) +
      ',"slice_offset":' + String(sub.slice_offset) +
      ',"slice_length":' + String(sub.slice_length) +
      ',"wasm_func_index":' + (sub.wasm_func_index === null ? "null" : String(sub.wasm_func_index)) +
      ',"fragment_exits":[' + sub.fragment_exits.map((x) => String(x)).join(",") + "]}," +
    '"path_coverage":{"mode":' + q(pc.mode) +
      ',"feasible_insns":[' + pc.feasible_insns.map((x) => String(x)).join(",") + "]" +
      ',"feasible_arms":' + armsJson(pc.feasible_arms) +
      ',"infeasible_arms":' + armsJson(pc.infeasible_arms) +
      ',"unknown_arms":' + armsJson(pc.unknown_arms) + "}" +
    threadsPart +
    assumedPart +
    callerPremisesPart +
    ledgerPart +
    provPart +
    crosscheckPart +
    abiPart +
    fpEnvPart +
    cswPart +
    roRangePart +
    bindingsPart +
    "}"
  );
}

/** Computes an evaluator HMAC-SHA256 seal (`hmac-sha256:<64 hex>`) for a proof receipt. */
export function computeProofReceiptSeal(payload: ProofSealPayload, evaluatorKey: string): string {
  // Bump the seal domain for any receipt that carries rodata (`rodata_sha256` / `rodata_va` / `code_va`)
  // so legacy rodata receipts sealed before standalone-rodata layout binding fail closed.
  const domain = hasRodataSealBinding(payload)
    ? "zerolang-proof-receipt-v2+rodata-v1\n"
    : "zerolang-proof-receipt-v2\n";
  const mac = createHmac("sha256", evaluatorKey)
    .update(domain)
    .update(canonicalSealInput(payload), "utf8")
    .digest("hex");
  return "hmac-sha256:" + mac;
}

/** Constant-time verification of a proof receipt's evaluator HMAC-SHA256 seal. */
export function verifyProofReceiptSeal(
  payload: ProofSealPayload,
  seal: string | null,
  evaluatorKey: string | null,
): boolean {
  if (seal === null || evaluatorKey === null) return false;
  if (payload.side_channel === undefined || payload.side_channel === null) return false;
  if (typeof payload.side_channel.checked !== "boolean") return false;
  if (!/^hmac-sha256:[0-9a-f]{64}$/.test(seal)) return false;
  const expected = computeProofReceiptSeal(payload, evaluatorKey);
  const a = Buffer.from(seal, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Signs a proof receipt using the local evaluator key when available (returns `null` if unavailable). */
export function trySealProofReceipt(payload: ProofSealPayload): string | null {
  const keyRes = openEvaluatorKey();
  if (keyRes.ok === false) return null;
  return computeProofReceiptSeal(payload, keyRes.key);
}

export type StandaloneRodataInput = {
  readonly bytes: readonly number[] | Uint8Array | null;
  readonly rodataVa: number | null;
  readonly codeVa: number | null;
};

export type ImageRoRegion = {
  readonly va: number;
  readonly bytes: Uint8Array;
};

export type ReceiptRodataCheckInput = {
  readonly codeVa: number | null;
  readonly rodataVa: number | null;
  readonly rodataBytes: number | null;
  readonly rodataSha256: string | null;
  readonly codeSliceLength: number;
  /** True iff the proof receipt was proved under position-independent (`isPie: true`) semantics. */
  readonly receiptIsPie?: boolean | null;
  readonly callerStandalone?: StandaloneRodataInput | null;
  readonly imageRoRegions?: readonly ImageRoRegion[] | null;
  readonly imageCodeVa?: number | null;
  /** True iff the target ELF image is position-independent (`ET_DYN` / PIE), false for `ET_EXEC`. */
  readonly imageIsPie?: boolean | null;
  readonly contractRodata?: { readonly sha256: string | null; readonly bytes: number | null } | null;
};

export type ReceiptRodataCheckResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code:
        | "verify-receipt-rodata-invalid"
        | "verify-receipt-missing-rodata"
        | "verify-receipt-rodata-mismatch"
        | "verify-receipt-rodata-code-overlap"
        | "verify-receipt-rodata-pie-mismatch";
      readonly message: string;
    };

function sha256BytesPrefixed(bytes: readonly number[] | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  return "sha256:" + createHash("sha256").update(view).digest("hex");
}

function readU16Le(buf: Uint8Array, off: number): number {
  return (buf[off] as number) | ((buf[off + 1] as number) << 8);
}

function readU32Le(buf: Uint8Array, off: number): number {
  return (
    ((buf[off] as number) |
      ((buf[off + 1] as number) << 8) |
      ((buf[off + 2] as number) << 16) |
      ((buf[off + 3] as number) << 24)) >>>
    0
  );
}

function readU64LeSafe(buf: Uint8Array, off: number): number | null {
  const lo = readU32Le(buf, off);
  const hi = readU32Le(buf, off + 4);
  const v = hi * 4294967296 + lo;
  return Number.isSafeInteger(v) ? v : null;
}

const ELF64_PAGE_BYTES = 4096;

function elf64AlignDownPage(va: number): number {
  return Math.floor(va / ELF64_PAGE_BYTES) * ELF64_PAGE_BYTES;
}

function elf64AlignUpPage(va: number): number | null {
  const padded = va + (ELF64_PAGE_BYTES - 1);
  if (!Number.isSafeInteger(padded)) return null;
  return Math.floor(padded / ELF64_PAGE_BYTES) * ELF64_PAGE_BYTES;
}

/**
 * Extracts pure read-only (`PF_R` only, non-writable, non-executable) `PT_LOAD` segments whose
 * page-rounded virtual range does not overlap any other `PT_LOAD` segment, the unambiguous
 * executable virtual address of `[sliceOffset, sliceOffset + sliceLength)`, and the ELF PIE mode
 * (`e_type === ET_DYN`) from an ELF64 LE image.
 * Returns `null` if the bytes are not a valid bounded `ET_EXEC` or `ET_DYN` ELF64 LE binary.
 */
export function extractElf64RoLayoutForSlice(
  imageBytes: readonly number[] | Uint8Array | null | undefined,
  sliceOffset: number,
  sliceLength: number,
): { readonly codeVa: number | null; readonly roRegions: ImageRoRegion[]; readonly isPie: boolean } | null {
  if (imageBytes === undefined || imageBytes === null) return null;
  const buf = imageBytes instanceof Uint8Array ? imageBytes : Uint8Array.from(imageBytes);
  if (buf.length < 64) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;
  if (buf[4] !== 2 || buf[5] !== 1) return null; // ELFCLASS64, ELFDATA2LSB
  const eType = readU16Le(buf, 16);
  if (eType !== 2 && eType !== 3) return null; // Only ET_EXEC (2) or ET_DYN (3)
  const isPie = eType === 3;
  const phoff = readU64LeSafe(buf, 32);
  const phentsize = readU16Le(buf, 54);
  const phnum = readU16Le(buf, 56);
  if (phoff === null || phentsize < 56 || phnum === 0 || phnum > 1024) return null;
  const phEnd = phoff + phentsize * phnum;
  if (!Number.isSafeInteger(phEnd) || phEnd > buf.length) return null;

  type ParsedLoad = {
    readonly flags: number;
    readonly offset: number;
    readonly vaddr: number;
    readonly filesz: number;
    readonly memsz: number;
    readonly pageStart: number;
    readonly pageEnd: number;
  };
  const loads: ParsedLoad[] = [];
  for (let i = 0; i < phnum; i++) {
    const base = phoff + i * phentsize;
    const pType = readU32Le(buf, base);
    if (pType !== 1) continue; // PT_LOAD
    const pFlags = readU32Le(buf, base + 4);
    const pOffset = readU64LeSafe(buf, base + 8);
    const pVaddr = readU64LeSafe(buf, base + 16);
    const pFilesz = readU64LeSafe(buf, base + 32);
    const pMemsz = readU64LeSafe(buf, base + 40);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null) {
      return { codeVa: null, roRegions: [], isPie };
    }
    if (pFilesz > pMemsz || pOffset + pFilesz > buf.length) {
      return { codeVa: null, roRegions: [], isPie };
    }
    const vaEnd = pVaddr + pMemsz;
    if (!Number.isSafeInteger(vaEnd)) {
      return { codeVa: null, roRegions: [], isPie };
    }
    if (pMemsz === 0) continue;
    if (pFilesz > 0 && (pVaddr % ELF64_PAGE_BYTES) !== (pOffset % ELF64_PAGE_BYTES)) {
      return { codeVa: null, roRegions: [], isPie };
    }
    const pageStart = elf64AlignDownPage(pVaddr);
    const pageEnd = elf64AlignUpPage(vaEnd);
    if (pageEnd === null || pageEnd <= pageStart) {
      return { codeVa: null, roRegions: [], isPie };
    }
    loads.push({ flags: pFlags, offset: pOffset, vaddr: pVaddr, filesz: pFilesz, memsz: pMemsz, pageStart, pageEnd });
  }

  const hasPageOverlap = (idx: number): boolean => {
    const a = loads[idx]!;
    for (let j = 0; j < loads.length; j++) {
      if (j === idx) continue;
      const b = loads[j]!;
      if (a.pageStart < b.pageEnd && b.pageStart < a.pageEnd) {
        return true;
      }
    }
    return false;
  };

  let codeVa: number | null = null;
  let codeVaAmbiguous = false;
  const roRegions: ImageRoRegion[] = [];
  for (let i = 0; i < loads.length; i++) {
    const seg = loads[i]!;
    const isR = (seg.flags & 4) !== 0;
    const isW = (seg.flags & 2) !== 0;
    const isX = (seg.flags & 1) !== 0;
    if (!isW && isX && sliceOffset >= seg.offset && sliceOffset + sliceLength <= seg.offset + seg.filesz) {
      if (hasPageOverlap(i)) {
        codeVaAmbiguous = true;
      } else {
        const va = seg.vaddr + (sliceOffset - seg.offset);
        if (!Number.isSafeInteger(va)) {
          codeVaAmbiguous = true;
        } else if (codeVa !== null && codeVa !== va) {
          codeVaAmbiguous = true;
        } else {
          codeVa = va;
        }
      }
    } else if (isR && !isW && !isX && seg.filesz > 0) {
      // Reject any PF_R rodata segment whose page-rounded virtual range overlaps any other
      // PT_LOAD mapping (earlier or later, writable, executable, read-only, or BSS).
      if (!hasPageOverlap(i)) {
        roRegions.push({ va: seg.vaddr, bytes: buf.subarray(seg.offset, seg.offset + seg.filesz) });
      }
    }
  }
  return { codeVa: codeVaAmbiguous ? null : codeVa, roRegions, isPie };
}

/**
 * Shared fail-closed rodata binding check used by `verify-receipt`, `coverage-bridge`, and
 * `policy-adapter`. Never exempts standalone rodata on `contract_sha256` alone.
 */
export function verifyReceiptRodataBinding(input: ReceiptRodataCheckInput): ReceiptRodataCheckResult {
  const caller = input.callerStandalone ?? null;
  const hasCallerStandalone =
    caller !== null && (caller.bytes !== null || caller.rodataVa !== null || caller.codeVa !== null);
  const receiptHasStandaloneRange = input.rodataVa !== null || input.codeVa !== null;

  if (receiptHasStandaloneRange) {
    if (
      input.codeVa === null ||
      !Number.isSafeInteger(input.codeVa) ||
      input.codeVa < 0 ||
      input.rodataVa === null ||
      !Number.isSafeInteger(input.rodataVa) ||
      input.rodataVa < 0 ||
      input.rodataBytes === null ||
      !Number.isSafeInteger(input.rodataBytes) ||
      input.rodataBytes < 0 ||
      input.rodataSha256 === null ||
      !isSha256Hex(input.rodataSha256)
    ) {
      return {
        ok: false,
        code: "verify-receipt-rodata-invalid",
        message: "receipt binds standalone rodata but is missing valid code_va, rodata_va, rodata_bytes, or rodata_sha256",
      };
    }
    const codeLo = input.codeVa;
    const codeHi = input.codeVa + input.codeSliceLength;
    const roLo = input.rodataVa;
    const roHi = input.rodataVa + input.rodataBytes;
    if (
      !Number.isSafeInteger(codeHi) ||
      !Number.isSafeInteger(roHi) ||
      (input.rodataBytes > 0 && roLo < codeHi && codeLo < roHi)
    ) {
      return {
        ok: false,
        code: "verify-receipt-rodata-code-overlap",
        message: `rodata range [0x${roLo.toString(16)}, 0x${roHi.toString(16)}) overlaps routine code [0x${codeLo.toString(16)}, 0x${codeHi.toString(16)})`,
      };
    }

    // Bind receipt PIE mode (`isPie`) to the target ELF image (`ET_DYN` vs `ET_EXEC`).
    // A fixed-base (`isPie: false`) receipt assumes concrete link-time VAs and is unsound under
    // ASLR on `ET_DYN` (PIE) images.
    const receiptPie = input.receiptIsPie === true;
    if (input.imageIsPie !== undefined && input.imageIsPie !== null && input.imageIsPie !== receiptPie) {
      return {
        ok: false,
        code: "verify-receipt-rodata-pie-mismatch",
        message: input.imageIsPie
          ? "fixed-base (non-PIE) rodata proof receipt cannot be applied to a position-independent (ET_DYN/PIE) ELF image"
          : "position-independent (PIE) rodata proof receipt does not match fixed-base (ET_EXEC) ELF image",
      };
    }

    let verifiedAny = false;
    if (hasCallerStandalone && caller !== null) {
      if (caller.bytes === null || caller.rodataVa === null) {
        return {
          ok: false,
          code: "verify-receipt-missing-rodata",
          message: "receipt binds standalone rodata; pass --rodata-hex and --rodata-va (and --code-va if non-zero) to verify it",
        };
      }
      const callerCodeVa = caller.codeVa ?? 0;
      if (caller.bytes.length !== input.rodataBytes) {
        return {
          ok: false,
          code: "verify-receipt-rodata-mismatch",
          message: `rodata byte length mismatch: expected ${String(input.rodataBytes)}, got ${String(caller.bytes.length)}`,
        };
      }
      const actualRoSha = sha256BytesPrefixed(caller.bytes);
      if (actualRoSha !== input.rodataSha256) {
        return {
          ok: false,
          code: "verify-receipt-rodata-mismatch",
          message: `rodata digest mismatch: expected ${input.rodataSha256}, got ${actualRoSha}`,
        };
      }
      if (caller.rodataVa !== input.rodataVa) {
        return {
          ok: false,
          code: "verify-receipt-rodata-mismatch",
          message: `rodata VA mismatch: expected 0x${input.rodataVa.toString(16)}, got 0x${caller.rodataVa.toString(16)}`,
        };
      }
      if (callerCodeVa !== input.codeVa) {
        return {
          ok: false,
          code: "verify-receipt-rodata-mismatch",
          message: `code VA mismatch: expected 0x${input.codeVa.toString(16)}, got 0x${callerCodeVa.toString(16)}`,
        };
      }
      verifiedAny = true;
    }

    if (input.imageRoRegions !== undefined && input.imageRoRegions !== null) {
      if (input.imageCodeVa === undefined || input.imageCodeVa === null) {
        return {
          ok: false,
          code: "verify-receipt-rodata-mismatch",
          message: `cannot verify receipt code_va 0x${input.codeVa.toString(16)}: target ELF image does not map routine slice to a non-writable executable virtual address`,
        };
      }
      if (input.imageCodeVa !== input.codeVa) {
        return {
          ok: false,
          code: "verify-receipt-rodata-mismatch",
          message: `project image code VA 0x${input.imageCodeVa.toString(16)} disagrees with receipt code_va 0x${input.codeVa.toString(16)}`,
        };
      }
      let matchedSeg = false;
      for (let i = 0; i < input.imageRoRegions.length; i++) {
        const seg = input.imageRoRegions[i]!;
        if (roLo >= seg.va && roHi <= seg.va + seg.bytes.length) {
          const slice = seg.bytes.subarray(roLo - seg.va, roHi - seg.va);
          const actualSha = sha256BytesPrefixed(slice);
          if (actualSha !== input.rodataSha256) {
            return {
              ok: false,
              code: "verify-receipt-rodata-mismatch",
              message: `project image rodata digest mismatch at 0x${roLo.toString(16)}: expected ${input.rodataSha256}, got ${actualSha}`,
            };
          }
          matchedSeg = true;
          break;
        }
      }
      if (!matchedSeg) {
        return {
          ok: false,
          code: "verify-receipt-rodata-mismatch",
          message: `project image has no read-only segment covering [0x${roLo.toString(16)}, 0x${roHi.toString(16)})`,
        };
      }
      verifiedAny = true;
    }

    if (verifiedAny) {
      return { ok: true };
    }

    return {
      ok: false,
      code: "verify-receipt-missing-rodata",
      message: "receipt binds standalone rodata; pass --rodata-hex and --rodata-va (and --code-va if non-zero) to verify it",
    };
  }

  if (input.rodataSha256 !== null) {
    if (hasCallerStandalone) {
      return {
        ok: false,
        code: "verify-receipt-rodata-invalid",
        message: "receipt binds rodata_sha256 without standalone rodata layout (code_va/rodata_va)",
      };
    }
    const cRo = input.contractRodata ?? null;
    if (
      cRo === null ||
      cRo.sha256 === null ||
      cRo.sha256 !== input.rodataSha256 ||
      (input.rodataBytes !== null && cRo.bytes !== input.rodataBytes)
    ) {
      return {
        ok: false,
        code: "verify-receipt-rodata-mismatch",
        message: "receipt binds rodata_sha256 without standalone rodata layout and verified contract does not declare matching rodata",
      };
    }
    return { ok: true };
  }

  if (hasCallerStandalone) {
    return {
      ok: false,
      code: "verify-receipt-rodata-mismatch",
      message: "caller supplied standalone rodata flags but receipt does not bind standalone rodata",
    };
  }

  return { ok: true };
}
