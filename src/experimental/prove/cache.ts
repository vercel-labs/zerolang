/**
 * Content-addressed proof cache for `--experimental=prove` (Speed step 3).
 *
 * Security & soundness invariants:
 *  - Always stored outside the repository / project directory (`$XDG_CACHE_HOME/zerolang/prove`
 *    or `~/.cache/zerolang/prove`, configurable via `--cache-dir`).
 *  - Keyed over every soundness-relevant input: routine slice bytes/offset/length, linked image
 *    SHA-256, resolved wasm function index, spec/hints/contract digests, target, profile,
 *    proof mode, CT model, fragment exits, transitive callees, emitted `vc_set_sha256`,
 *    lowering/IR schema, solver mode/versions/options, and semantics/prover/checker versions.
 *  - Never caches unfinished, non-`PROVED`, `EMITTED` (`--solver none`), `REFUTED`, `VACUOUS`,
 *    `UNKNOWN`, `ERROR`, or disagreed crosscheck outcomes.
 *  - Enforces a configurable size cap (`100 MB` default) via true LRU eviction (updating entry
 *    mtime on every cache hit and evicting oldest-accessed entries on write).
 *  - Fails closed on symlinks, corrupted JSON, oversized entries, or digest mismatches.
 */
import { createHash } from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";

import type { ProofTarget } from "../../arch/targets.ts";
import { parseJson, type JsonObject, type JsonValue } from "../../catalog/json.ts";
import type { DecodedInsn } from "../../verify/decode-x64.ts";
import type { CertifiedJumpTable, JumpTableContext } from "../../verify/jump-tables.ts";
import {
  computeQuerySetDigest,
  type ActiveSolver,
  type CrosscheckSummary,
  type ReductionStatus,
  type SmtCheckStatus,
  type SolvedQueryRecord,
  type SolvedQueryRole,
} from "./solver.ts";

export const PROVE_CACHE_SCHEMA = "zerolang-prove-cache-v1";
export const PROVE_CACHE_DEFAULT_MAX_MB = 100;
export const PROVE_CACHE_DEFAULT_MAX_BYTES = PROVE_CACHE_DEFAULT_MAX_MB * 1024 * 1024;
export const PROVE_CACHE_MAX_ENTRY_BYTES = 1_048_576;
export const PROVE_CACHE_SEMANTICS_VERSION = "sem-v1";
export const PROVE_CACHE_PROVER_VERSION = "prove-v2";
export const PROVE_CACHE_CHECKER_VERSION = "gate0-v2";

export type ProofCacheCalleeRef = {
  targetOffset: number;
  edgeKind: "call" | "tail_jmp";
  calleeKey: string;
};

export type ProofCacheJumpTablePadKind = "none" | "endbr64" | "bti_j" | "bti_jc";

export type ProofCacheJumpTableTarget = {
  offset: number;
  padKind: ProofCacheJumpTablePadKind;
};

/**
 * Soundness binding for one certified read-only constant jump table inside a proved routine:
 * hashes the exact table backing bytes, virtual address, indirect jump site, and every target
 * offset + authorized landing-pad kind so mutating `.rodata`, relocating the table, or changing
 * a landing pad always invalidates cached proofs.
 */
export type ProofCacheJumpTableBinding = {
  jmpOffset: number;
  tableVa: number;
  tableSha256: string;
  targets: readonly ProofCacheJumpTableTarget[];
};

export type ProofCacheKeyInputs = {
  target: ProofTarget;
  profileId: string;
  proofMode: "full" | "functional" | "side-channel";
  smtOnly?: boolean;
  ctModel: string | null;
  codeSha256: string;
  sliceOffset: number;
  sliceLength: number;
  linkedImageSha256: string | null;
  wasmFuncIndex: number | null;
  specSha256: string;
  hintsSha256: string | null;
  contractSha256: string | null;
  fragmentExits: readonly number[];
  callees: readonly ProofCacheCalleeRef[];
  vcSetSha256: string;
  lowering: string;
  irSchema: string | null;
  solverMode: "single" | "portfolio";
  primarySolver: ActiveSolver;
  primarySolverVersion: string;
  primarySolverBinarySha256?: string | null;
  secondarySolver: ActiveSolver | null;
  secondarySolverVersion: string | null;
  secondarySolverBinarySha256?: string | null;
  crosscheckEnabled: boolean;
  timeoutMs: number;
  rlimit?: number | null;
  fpModel?: string | null;
  wasmFeatures?: readonly string[] | null;
  relaxedDivergenceSha256?: string | null;
  concurrencyModel?: string | null;
  sharedMemory?: boolean | null;
  atomicsCount?: number | null;
  proofScope?: string | null;
  blockingContext?: "main" | "worker" | null;
  entryAbiGranted?: boolean | null;
  ptrAlign?: 1 | 2 | 4 | 8 | 16 | null;
  hostMemoryModelUnverified?: boolean | null;
  ownershipPartitionSha256?: string | null;
  relyGuaranteeSha256?: string | null;
  assumptions?: readonly string[] | null;
  callerPremises?: readonly string[] | null;
  jumpTables?: readonly ProofCacheJumpTableBinding[];
  semanticsVersion?: string;
  proverVersion?: string;
  checkerVersion?: string;
  seed?: number;
};

export type CachedVcReport = {
  name: string;
  kind: string;
  status: string;
  ms: number;
  steps?: number;
  sha256: string;
  reduction_checked: boolean;
  reduction_status: ReductionStatus;
  solved_query_digests: string[];
  detail?: string;
};

export type CachedProofRecord = {
  schema: string;
  key: string;
  ok: boolean;
  verdict: string;
  code: string;
  profile: string;
  proof_mode: "full" | "functional" | "side-channel";
  smt_only: boolean;
  solver: string;
  solver_version: string | null;
  solver_mode: "single" | "portfolio";
  secondary_solver: ActiveSolver | null;
  secondary_solver_version: string | null;
  crosscheck: CrosscheckSummary;
  solved_query_set_sha256: string;
  vcs: CachedVcReport[];
  solved_queries: SolvedQueryRecord[];
};

export type ProofCacheReceipt = {
  enabled: boolean;
  hit: boolean;
  key: string | null;
};

export type CacheWriteResult = {
  stored: boolean;
  evictedEntries: number;
  evictedBytes: number;
  totalBytes: number;
};

export type ClearProofCacheResult =
  | {
      ok: true;
      cacheDir: string;
      removedEntries: number;
      freedBytes: number;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

/**
 * Resolves the default external cache directory (always outside the project tree).
 */
export function defaultProveCacheDir(): string {
  const xdg = process.env["XDG_CACHE_HOME"];
  if (xdg !== undefined && xdg.length > 0 && isAbsolute(xdg)) {
    return join(xdg, "zerolang", "prove");
  }
  if (process.platform === "win32") {
    const localApp = process.env["LOCALAPPDATA"];
    if (localApp !== undefined && localApp.length > 0 && isAbsolute(localApp)) {
      return join(localApp, "zerolang", "prove");
    }
  }
  return join(homedir(), ".cache", "zerolang", "prove");
}

function isValidCacheKey(key: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(key);
}

function cacheFileNameForKey(key: string): string {
  return key.slice(7) + ".json";
}

function detectTargetPadKind(
  codeBytes: readonly number[],
  offset: number,
  archId: "linux-x86_64" | "linux-aarch64",
): ProofCacheJumpTablePadKind {
  if (offset < 0 || offset + 4 > codeBytes.length) return "none";
  if (archId === "linux-x86_64") {
    if (
      codeBytes[offset] === 0xf3 &&
      codeBytes[offset + 1] === 0x0f &&
      codeBytes[offset + 2] === 0x1e &&
      codeBytes[offset + 3] === 0xfa
    ) {
      return "endbr64";
    }
    return "none";
  }
  const word =
    ((codeBytes[offset] as number) |
      ((codeBytes[offset + 1] as number) << 8) |
      ((codeBytes[offset + 2] as number) << 16) |
      ((codeBytes[offset + 3] as number) << 24)) >>>
    0;
  if (word === 0xd503249f) return "bti_j";
  if (word === 0xd50324df) return "bti_jc";
  return "none";
}

/**
 * Extracts deterministic cache-key bindings (table backing-byte SHA-256, table VA, jump offset,
 * and sorted target offsets with landing-pad kinds) for every certified jump table in a routine.
 */
export function buildJumpTableCacheBindings(
  codeBytes: readonly number[],
  insns: readonly DecodedInsn[],
  tables: readonly CertifiedJumpTable[],
  ctx: JumpTableContext,
  archId: "linux-x86_64" | "linux-aarch64",
): ProofCacheJumpTableBinding[] {
  const out: ProofCacheJumpTableBinding[] = [];
  const tableDigestCache = new Map<string, string>();
  for (let t = 0; t < tables.length; t++) {
    const tbl = tables[t] as CertifiedJumpTable;
    const jmpInsn = insns[tbl.jmpIndex] as DecodedInsn;
    const byteLen = tbl.entryCount * tbl.entrySize;
    const spanKey = String(tbl.tableVa) + ":" + String(byteLen);
    let tableSha256 = tableDigestCache.get(spanKey);
    if (tableSha256 === undefined) {
      let found = false;
      for (let r = 0; r < ctx.roRegions.length; r++) {
        const reg = ctx.roRegions[r]!;
        if (tbl.tableVa >= reg.va && tbl.tableVa + byteLen <= reg.va + reg.bytes.length) {
          const tableBuf = new Uint8Array(byteLen);
          const start = tbl.tableVa - reg.va;
          for (let b = 0; b < byteLen; b++) {
            tableBuf[b] = reg.bytes[start + b] as number;
          }
          tableSha256 = createHash("sha256").update(tableBuf).digest("hex");
          found = true;
          break;
        }
      }
      if (!found || tableSha256 === undefined) tableSha256 = "missing";
      tableDigestCache.set(spanKey, tableSha256);
    }
    const targets: ProofCacheJumpTableTarget[] = [];
    const uniqueSet = new Set<number>();
    const sortedOffsets: number[] = [];
    for (let k = 0; k < tbl.targetOffsets.length; k++) {
      const off = tbl.targetOffsets[k] as number;
      if (!uniqueSet.has(off)) {
        uniqueSet.add(off);
        sortedOffsets.push(off);
      }
    }
    sortedOffsets.sort((a, b) => a - b);
    for (let k = 0; k < sortedOffsets.length; k++) {
      const off = sortedOffsets[k] as number;
      targets.push({ offset: off, padKind: detectTargetPadKind(codeBytes, off, archId) });
    }
    out.push({
      jmpOffset: jmpInsn.offset,
      tableVa: tbl.tableVa,
      tableSha256,
      targets,
    });
  }
  out.sort((a, b) => {
    if (a.jmpOffset !== b.jmpOffset) return a.jmpOffset - b.jmpOffset;
    if (a.tableVa !== b.tableVa) return a.tableVa - b.tableVa;
    return a.tableSha256 < b.tableSha256 ? -1 : a.tableSha256 > b.tableSha256 ? 1 : 0;
  });
  return out;
}

/**
 * Computes a deterministic content-addressed SHA-256 cache key over every soundness-relevant
 * proof input.
 */
export function computeProofCacheKey(inputs: ProofCacheKeyInputs): string {
  const sortedExits: number[] = [];
  for (let i = 0; i < inputs.fragmentExits.length; i++) {
    sortedExits.push(inputs.fragmentExits[i] as number);
  }
  sortedExits.sort((a, b) => a - b);

  const sortedCallees: ProofCacheCalleeRef[] = [];
  for (let i = 0; i < inputs.callees.length; i++) {
    const c = inputs.callees[i] as ProofCacheCalleeRef;
    sortedCallees.push({ targetOffset: c.targetOffset, edgeKind: c.edgeKind, calleeKey: c.calleeKey });
  }
  sortedCallees.sort((a, b) => {
    if (a.targetOffset !== b.targetOffset) return a.targetOffset - b.targetOffset;
    if (a.edgeKind !== b.edgeKind) return a.edgeKind < b.edgeKind ? -1 : 1;
    if (a.calleeKey !== b.calleeKey) return a.calleeKey < b.calleeKey ? -1 : 1;
    return 0;
  });

  const sortedJumpTables: {
    jmp_offset: number;
    table_va: number;
    table_sha256: string;
    targets: { offset: number; pad_kind: ProofCacheJumpTablePadKind }[];
  }[] = [];
  if (inputs.jumpTables !== undefined && inputs.jumpTables.length > 0) {
    for (let i = 0; i < inputs.jumpTables.length; i++) {
      const jt = inputs.jumpTables[i] as ProofCacheJumpTableBinding;
      const tgs = jt.targets
        .map((tg) => ({ offset: tg.offset, pad_kind: tg.padKind }))
        .sort((a, b) => (a.offset !== b.offset ? a.offset - b.offset : a.pad_kind < b.pad_kind ? -1 : a.pad_kind > b.pad_kind ? 1 : 0));
      sortedJumpTables.push({
        jmp_offset: jt.jmpOffset,
        table_va: jt.tableVa,
        table_sha256: jt.tableSha256,
        targets: tgs,
      });
    }
    sortedJumpTables.sort((a, b) => {
      if (a.jmp_offset !== b.jmp_offset) return a.jmp_offset - b.jmp_offset;
      if (a.table_va !== b.table_va) return a.table_va - b.table_va;
      return a.table_sha256 < b.table_sha256 ? -1 : a.table_sha256 > b.table_sha256 ? 1 : 0;
    });
  }

  const sortedWasmFeatures: string[] = [];
  if (inputs.wasmFeatures !== undefined && inputs.wasmFeatures !== null) {
    for (let i = 0; i < inputs.wasmFeatures.length; i++) {
      sortedWasmFeatures.push(inputs.wasmFeatures[i] as string);
    }
    sortedWasmFeatures.sort();
  }

  const payload = JSON.stringify({
    schema: PROVE_CACHE_SCHEMA,
    target: inputs.target,
    profile_id: inputs.profileId,
    proof_mode: inputs.proofMode,
    smt_only: inputs.smtOnly === true,
    ct_model: inputs.ctModel,
    code_sha256: inputs.codeSha256,
    slice_offset: inputs.sliceOffset,
    slice_length: inputs.sliceLength,
    linked_image_sha256: inputs.linkedImageSha256,
    wasm_func_index: inputs.wasmFuncIndex,
    spec_sha256: inputs.specSha256,
    hints_sha256: inputs.hintsSha256,
    contract_sha256: inputs.contractSha256,
    fragment_exits: sortedExits,
    callees: sortedCallees,
    ...(sortedJumpTables.length > 0 ? { jump_tables: sortedJumpTables } : {}),
    vc_set_sha256: inputs.vcSetSha256,
    lowering: inputs.lowering,
    ir_schema: inputs.irSchema,
    ...(inputs.seed !== undefined && inputs.seed !== 0 ? { seed: inputs.seed } : {}),
    ...(inputs.fpModel !== undefined && inputs.fpModel !== null && inputs.fpModel !== "refuse"
      ? { fp_model: inputs.fpModel }
      : {}),
    ...(sortedWasmFeatures.length > 0
      ? { wasm_features: sortedWasmFeatures }
      : {}),
    ...(inputs.relaxedDivergenceSha256 !== undefined && inputs.relaxedDivergenceSha256 !== null
      ? { relaxed_divergence_sha256: inputs.relaxedDivergenceSha256 }
      : {}),
    ...(inputs.callerPremises !== undefined && inputs.callerPremises !== null && inputs.callerPremises.length > 0
      ? { caller_premises: [...inputs.callerPremises].sort() }
      : {}),
    ...(inputs.concurrencyModel !== undefined && inputs.concurrencyModel !== null
      ? {
          concurrency_model: inputs.concurrencyModel,
          shared_memory: inputs.sharedMemory === true,
          atomics_count: inputs.atomicsCount ?? 0,
          proof_scope: inputs.proofScope ?? null,
          blocking_context: inputs.blockingContext ?? null,
          entry_abi_granted: inputs.entryAbiGranted === true,
          ptr_align: inputs.ptrAlign ?? 1,
          host_memory_model_unverified: inputs.hostMemoryModelUnverified === true,
          ...(inputs.ownershipPartitionSha256 !== undefined && inputs.ownershipPartitionSha256 !== null
            ? { ownership_partition_sha256: inputs.ownershipPartitionSha256 }
            : {}),
          ...(inputs.relyGuaranteeSha256 !== undefined && inputs.relyGuaranteeSha256 !== null
            ? { rely_guarantee_sha256: inputs.relyGuaranteeSha256 }
            : {}),
          ...(inputs.assumptions !== undefined && inputs.assumptions !== null
            ? { assumptions: [...inputs.assumptions] }
            : {}),
        }
      : {}),
    solver_mode: inputs.solverMode,
    primary_solver: inputs.primarySolver,
    primary_solver_version: inputs.primarySolverVersion,
    primary_solver_binary_sha256: inputs.primarySolverBinarySha256 ?? null,
    secondary_solver: inputs.secondarySolver,
    secondary_solver_version: inputs.secondarySolverVersion,
    secondary_solver_binary_sha256: inputs.secondarySolverBinarySha256 ?? null,
    crosscheck_enabled: inputs.crosscheckEnabled,
    timeout_ms: inputs.timeoutMs,
    rlimit: inputs.rlimit ?? null,
    semantics_version: inputs.semanticsVersion ?? PROVE_CACHE_SEMANTICS_VERSION,
    prover_version: inputs.proverVersion ?? PROVE_CACHE_PROVER_VERSION,
    checker_version: inputs.checkerVersion ?? PROVE_CACHE_CHECKER_VERSION,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

/**
 * Fail-closed admissibility check: only complete, finished, verified `PROVED` outcomes from a
 * real solver may enter or be served from the proof cache.
 *
 * Rejects `EMITTED` (`--solver none`), `UNKNOWN`, `REFUTED`, `VACUOUS`, `ERROR`, `UNMODELED`,
 * any partial/timed-out/pending VC, any missing query evidence, or any crosscheck disagreement.
 */
export function isCacheableProofOutcome(record: CachedProofRecord): boolean {
  if (record.schema !== PROVE_CACHE_SCHEMA) return false;
  if (!isValidCacheKey(record.key)) return false;
  if (record.ok !== true) return false;
  if (record.code !== "ok") return false;
  if (
    record.verdict !== "PROVED" &&
    record.verdict !== "FUNCTIONAL_PROVED" &&
    record.verdict !== "SIDE_CHANNEL_PROVED"
  ) {
    return false;
  }
  if (record.profile.length === 0) return false;
  if (
    record.proof_mode !== "full" &&
    record.proof_mode !== "functional" &&
    record.proof_mode !== "side-channel"
  ) {
    return false;
  }
  if (record.smt_only && record.profile !== "smt-only") return false;
  if (!record.smt_only && record.profile === "smt-only") return false;
  if (record.solver === "none" || record.solver.length === 0) return false;
  if (record.solver_mode !== "single" && record.solver_mode !== "portfolio") return false;
  if (record.crosscheck.disagreed !== 0) return false;
  if (record.vcs.length === 0) return false;
  for (let i = 0; i < record.vcs.length; i++) {
    const vc = record.vcs[i] as CachedVcReport;
    if (vc.kind === "non_vacuity") {
      if (vc.status !== "sat") return false;
    } else if (vc.kind === "proof") {
      if (vc.status !== "unsat") return false;
    } else {
      return false;
    }
    if (vc.reduction_status === "rejected") return false;
    if (!Array.isArray(vc.solved_query_digests) || vc.solved_query_digests.length === 0) return false;
  }
  if (record.solved_queries.length === 0) return false;
  const expectedDigest = computeQuerySetDigest(record.solved_queries);
  if (record.solved_query_set_sha256 !== expectedDigest) return false;
  return true;
}

function isSafeCacheDir(cacheDir: string, createIfMissing: boolean): boolean {
  try {
    const st = lstatSync(cacheDir);
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    return true;
  } catch {
    if (!createIfMissing) return false;
    try {
      mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
      const st = lstatSync(cacheDir);
      return !st.isSymbolicLink() && st.isDirectory();
    } catch {
      return false;
    }
  }
}

function jGet(obj: JsonObject, key: string): JsonValue | null {
  for (let i = 0; i < obj.keys.length; i++) {
    if (obj.keys[i] === key) return obj.values[i] as JsonValue;
  }
  return null;
}

function jStr(obj: JsonObject, key: string): string | null {
  const v = jGet(obj, key);
  return v !== null && v.kind === "str" ? v.value : null;
}

function jNullableStr(obj: JsonObject, key: string): { ok: true; value: string | null } | { ok: false } {
  const v = jGet(obj, key);
  if (v === null) return { ok: false };
  if (v.kind === "null") return { ok: true, value: null };
  if (v.kind === "str") return { ok: true, value: v.value };
  return { ok: false };
}

function jBool(obj: JsonObject, key: string): boolean | null {
  const v = jGet(obj, key);
  return v !== null && v.kind === "bool" ? v.value : null;
}

function jNum(obj: JsonObject, key: string): number | null {
  const v = jGet(obj, key);
  return v !== null && v.kind === "num" ? v.value : null;
}

function parseReductionStatus(s: string): ReductionStatus | null {
  if (s === "none" || s === "checked" || s === "rejected" || s === "fallback") return s;
  return null;
}

function parseActiveSolver(s: string): ActiveSolver | null {
  if (s === "z3" || s === "bitwuzla" || s === "cvc5") return s;
  return null;
}

function parseCheckStatus(s: string): SmtCheckStatus | null {
  if (s === "unsat" || s === "sat" || s === "unknown" || s === "timeout" || s === "error") return s;
  return null;
}

function parseQueryRole(s: string): SolvedQueryRole | null {
  if (
    s === "non_vacuity" ||
    s === "original" ||
    s === "reduced_part" ||
    s === "lia_fastpath" ||
    s === "refute_confirmation" ||
    s === "fallback_original" ||
    s === "crosscheck" ||
    s === "callee_non_vacuity" ||
    s === "callee_original" ||
    s === "callee_reduced_part" ||
    s === "callee_lia_fastpath" ||
    s === "callee_refute_confirmation" ||
    s === "callee_fallback_original" ||
    s === "callee_crosscheck" ||
    s === "callee_entailment"
  ) {
    return s;
  }
  return null;
}

function decodeCachedProofRecord(rawText: string): CachedProofRecord | null {
  const parsed = parseJson(rawText);
  if (!parsed.ok || parsed.value.kind !== "obj") return null;
  const obj = parsed.value;

  const schema = jStr(obj, "schema");
  const key = jStr(obj, "key");
  const ok = jBool(obj, "ok");
  const verdict = jStr(obj, "verdict");
  const code = jStr(obj, "code");
  const profile = jStr(obj, "profile");
  const proofModeRaw = jStr(obj, "proof_mode");
  const smtOnly = jBool(obj, "smt_only");
  const solver = jStr(obj, "solver");
  const solverVersion = jNullableStr(obj, "solver_version");
  const solverModeRaw = jStr(obj, "solver_mode");
  const secSolverRaw = jNullableStr(obj, "secondary_solver");
  const secVersion = jNullableStr(obj, "secondary_solver_version");
  const queryDigest = jStr(obj, "solved_query_set_sha256");

  if (
    schema === null ||
    key === null ||
    ok === null ||
    verdict === null ||
    code === null ||
    profile === null ||
    (proofModeRaw !== "full" && proofModeRaw !== "functional" && proofModeRaw !== "side-channel") ||
    smtOnly === null ||
    solver === null ||
    !solverVersion.ok ||
    (solverModeRaw !== "single" && solverModeRaw !== "portfolio") ||
    !secSolverRaw.ok ||
    !secVersion.ok ||
    queryDigest === null
  ) {
    return null;
  }

  let secondarySolver: ActiveSolver | null = null;
  if (secSolverRaw.value !== null) {
    const parsedSec = parseActiveSolver(secSolverRaw.value);
    if (parsedSec === null) return null;
    secondarySolver = parsedSec;
  }

  const ccVal = jGet(obj, "crosscheck");
  if (ccVal === null || ccVal.kind !== "obj") return null;
  const ccEnabled = jBool(ccVal, "enabled");
  const ccAgreed = jNum(ccVal, "agreed");
  const ccDisagreed = jNum(ccVal, "disagreed");
  const ccIneligible = jNum(ccVal, "ineligible");
  if (ccEnabled === null || ccAgreed === null || ccDisagreed === null || ccIneligible === null) return null;

  const vcsVal = jGet(obj, "vcs");
  const queriesVal = jGet(obj, "solved_queries");
  if (vcsVal === null || vcsVal.kind !== "arr" || queriesVal === null || queriesVal.kind !== "arr") return null;

  const vcs: CachedVcReport[] = [];
  for (let i = 0; i < vcsVal.items.length; i++) {
    const item = vcsVal.items[i] as JsonValue;
    if (item.kind !== "obj") return null;
    const vName = jStr(item, "name");
    const vKind = jStr(item, "kind");
    const vStatus = jStr(item, "status");
    const vMs = jNum(item, "ms");
    const vSha = jStr(item, "sha256");
    const vRedChecked = jBool(item, "reduction_checked");
    const vRedStatusRaw = jStr(item, "reduction_status");
    const vDigestsVal = jGet(item, "solved_query_digests");
    const vRedStatus = vRedStatusRaw !== null ? parseReductionStatus(vRedStatusRaw) : null;
    if (
      vName === null ||
      vKind === null ||
      vStatus === null ||
      vMs === null ||
      vSha === null ||
      vRedChecked === null ||
      vRedStatus === null ||
      vDigestsVal === null ||
      vDigestsVal.kind !== "arr"
    ) {
      return null;
    }
    const digests: string[] = [];
    for (let d = 0; d < vDigestsVal.items.length; d++) {
      const dv = vDigestsVal.items[d] as JsonValue;
      if (dv.kind !== "str") return null;
      digests.push(dv.value);
    }
    const detailVal = jGet(item, "detail");
    const detail = detailVal !== null && detailVal.kind === "str" ? detailVal.value : undefined;
    const vStepsVal = jGet(item, "steps");
    const vSteps = vStepsVal !== null && vStepsVal.kind === "num" ? vStepsVal.value : undefined;
    vcs.push({
      name: vName,
      kind: vKind,
      status: vStatus,
      ms: vMs,
      steps: vSteps,
      sha256: vSha,
      reduction_checked: vRedChecked,
      reduction_status: vRedStatus,
      solved_query_digests: digests,
      detail,
    });
  }

  const solvedQueries: SolvedQueryRecord[] = [];
  for (let i = 0; i < queriesVal.items.length; i++) {
    const item = queriesVal.items[i] as JsonValue;
    if (item.kind !== "obj") return null;
    const qVcName = jStr(item, "vc_name");
    const qRoleRaw = jStr(item, "role");
    const qRole = qRoleRaw !== null ? parseQueryRole(qRoleRaw) : null;
    const qPartVal = jGet(item, "part_index");
    const qSha = jStr(item, "query_sha256");
    const qSolverRaw = jStr(item, "solver");
    const qSolver = qSolverRaw !== null ? parseActiveSolver(qSolverRaw) : null;
    const qStatusRaw = jStr(item, "status");
    const qStatus = qStatusRaw !== null ? parseCheckStatus(qStatusRaw) : null;
    const qMs = jNum(item, "ms");
    const qRedChecked = jBool(item, "reduction_checked");
    const qCallee = jNullableStr(item, "callee_target");
    if (
      qVcName === null ||
      qRole === null ||
      qPartVal === null ||
      (qPartVal.kind !== "null" && qPartVal.kind !== "num") ||
      qSha === null ||
      qSolver === null ||
      qStatus === null ||
      qMs === null ||
      qRedChecked === null ||
      !qCallee.ok
    ) {
      return null;
    }
    const qDetailVal = jGet(item, "detail");
    const qDetail = qDetailVal !== null && qDetailVal.kind === "str" ? qDetailVal.value : undefined;
    const qStepsVal = jGet(item, "steps");
    const qSteps = qStepsVal !== null && qStepsVal.kind === "num" ? qStepsVal.value : undefined;
    solvedQueries.push({
      vc_name: qVcName,
      role: qRole,
      part_index: qPartVal.kind === "num" ? qPartVal.value : null,
      query_sha256: qSha,
      solver: qSolver,
      status: qStatus,
      ms: qMs,
      steps: qSteps,
      reduction_checked: qRedChecked,
      callee_target: qCallee.value,
      detail: qDetail,
    });
  }

  return {
    schema,
    key,
    ok,
    verdict,
    code,
    profile,
    proof_mode: proofModeRaw,
    smt_only: smtOnly,
    solver,
    solver_version: solverVersion.value,
    solver_mode: solverModeRaw,
    secondary_solver: secondarySolver,
    secondary_solver_version: secVersion.value,
    crosscheck: { enabled: ccEnabled, agreed: ccAgreed, disagreed: ccDisagreed, ineligible: ccIneligible },
    solved_query_set_sha256: queryDigest,
    vcs,
    solved_queries: solvedQueries,
  };
}

export type ReadProofCacheOptions = {
  /**
   * Certified proof paths must never trust a verdict-only cache entry; when `true`,
   * `readProofCacheEntry` fails closed (`null`), requiring `readAndReplayEvidenceCacheEntry`.
   */
  readonly certifiedPath?: boolean;
};

/**
 * Looks up a cached proof record by key. Validates full integrity and admissibility before
 * returning, and updates the entry's mtime for LRU ordering on a hit.
 */
export function readProofCacheEntry(
  cacheDir: string,
  key: string,
  nowMs?: () => number,
  touchMtime = true,
  options?: ReadProofCacheOptions,
): CachedProofRecord | null {
  if (options?.certifiedPath === true) return null;
  if (!isValidCacheKey(key)) return null;
  if (!isSafeCacheDir(cacheDir, false)) return null;
  const entryPath = join(cacheDir, cacheFileNameForKey(key));
  try {
    const st = lstatSync(entryPath);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    if (st.size <= 0 || st.size > PROVE_CACHE_MAX_ENTRY_BYTES) return null;
    const rawText = readFileSync(entryPath, "utf8");
    const parsed = decodeCachedProofRecord(rawText);
    if (parsed === null) return null;
    if (parsed.key !== key) return null;
    if (!isCacheableProofOutcome(parsed)) return null;
    if (touchMtime) {
      const tsMs = nowMs !== undefined ? nowMs() : Date.now();
      const tsSec = tsMs / 1000;
      try {
        utimesSync(entryPath, tsSec, tsSec);
      } catch {
        // Non-fatal if filesystem disallows utimes
      }
    }
    return parsed;
  } catch {
    return null;
  }
}

type CacheFileEntry = {
  name: string;
  fullPath: string;
  size: number;
  mtimeMs: number;
};

function isCacheEntryFileName(name: string): boolean {
  return /^[0-9a-f]{64}\.json$/.test(name);
}

function isCacheTempFileName(name: string): boolean {
  return /^\.tmp-[0-9a-f]{12}-[0-9]+-[0-9]+\.json$/.test(name);
}

function scanCacheFiles(cacheDir: string): CacheFileEntry[] {
  const out: CacheFileEntry[] = [];
  let names: string[];
  try {
    names = readdirSync(cacheDir);
  } catch {
    return out;
  }
  for (let i = 0; i < names.length; i++) {
    const name = names[i] as string;
    if (!isCacheEntryFileName(name)) continue;
    const fullPath = join(cacheDir, name);
    try {
      const st = lstatSync(fullPath);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      out.push({ name, fullPath, size: st.size, mtimeMs: st.mtimeMs });
    } catch {
      // Skip vanished files
    }
  }
  return out;
}

/**
 * Enforces `maxBytes` across regular `.json` cache entries using true LRU eviction (oldest
 * `mtimeMs` first, deterministic filename tie-break, never evicting `protectFileName`).
 */
export function evictLruCacheEntries(
  cacheDir: string,
  maxBytes: number,
  protectFileName: string | null,
): { evictedEntries: number; evictedBytes: number; totalBytes: number } {
  const files = scanCacheFiles(cacheDir);
  let totalBytes = 0;
  for (let i = 0; i < files.length; i++) {
    totalBytes += (files[i] as CacheFileEntry).size;
  }
  if (totalBytes <= maxBytes) {
    return { evictedEntries: 0, evictedBytes: 0, totalBytes };
  }
  files.sort((a, b) => {
    if (a.mtimeMs !== b.mtimeMs) return a.mtimeMs - b.mtimeMs;
    return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  });

  let evictedEntries = 0;
  let evictedBytes = 0;
  for (let i = 0; i < files.length && totalBytes > maxBytes; i++) {
    const f = files[i] as CacheFileEntry;
    if (protectFileName !== null && f.name === protectFileName) continue;
    try {
      unlinkSync(f.fullPath);
      totalBytes -= f.size;
      evictedEntries += 1;
      evictedBytes += f.size;
    } catch {
      // Concurrent deletion is fine
    }
  }
  return { evictedEntries, evictedBytes, totalBytes };
}

/**
 * Atomically writes a verified, finished `PROVED` record to the cache directory and runs LRU
 * eviction if the directory exceeds `maxBytes` (default 100 MB).
 */
export function writeProofCacheEntry(
  cacheDir: string,
  key: string,
  record: CachedProofRecord,
  maxBytes?: number,
  nowMs?: () => number,
): CacheWriteResult {
  const capBytes = maxBytes !== undefined && maxBytes > 0 ? maxBytes : PROVE_CACHE_DEFAULT_MAX_BYTES;
  if (!isValidCacheKey(key) || record.key !== key || !isCacheableProofOutcome(record)) {
    return { stored: false, evictedEntries: 0, evictedBytes: 0, totalBytes: 0 };
  }
  if (!isSafeCacheDir(cacheDir, true)) {
    return { stored: false, evictedEntries: 0, evictedBytes: 0, totalBytes: 0 };
  }

  const serialized = JSON.stringify(record);
  const entryBytes = Buffer.byteLength(serialized, "utf8");
  if (entryBytes > PROVE_CACHE_MAX_ENTRY_BYTES || entryBytes > capBytes) {
    return { stored: false, evictedEntries: 0, evictedBytes: 0, totalBytes: 0 };
  }

  const fileName = cacheFileNameForKey(key);
  const entryPath = join(cacheDir, fileName);
  const tsMs = nowMs !== undefined ? nowMs() : Date.now();
  const tmpName = `.tmp-${key.slice(7, 19)}-${String(process.pid)}-${String(tsMs)}.json`;
  const tmpPath = join(cacheDir, tmpName);

  try {
    // Refuse to overwrite a symlink at entryPath
    try {
      const existing = lstatSync(entryPath);
      if (existing.isSymbolicLink() || !existing.isFile()) {
        return { stored: false, evictedEntries: 0, evictedBytes: 0, totalBytes: 0 };
      }
    } catch {
      // Does not exist yet
    }
    writeFileSync(tmpPath, serialized, { encoding: "utf8", mode: 0o600, flag: "wx" });
    renameSync(tmpPath, entryPath);
    const tsSec = tsMs / 1000;
    try {
      utimesSync(entryPath, tsSec, tsSec);
    } catch {
      // Non-fatal
    }
  } catch {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup error
    }
    return { stored: false, evictedEntries: 0, evictedBytes: 0, totalBytes: 0 };
  }

  const ev = evictLruCacheEntries(cacheDir, capBytes, fileName);
  return {
    stored: true,
    evictedEntries: ev.evictedEntries,
    evictedBytes: ev.evictedBytes,
    totalBytes: ev.totalBytes,
  };
}

/**
 * Clears all cached proof entries in `cacheDir` (`zero --experimental=prove prove --clear-cache`).
 * Fails closed if `cacheDir` is a symlink or non-directory.
 */
export function clearProofCache(cacheDir: string): ClearProofCacheResult {
  let exists = true;
  try {
    const st = lstatSync(cacheDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      return {
        ok: false,
        code: "cache-dir-invalid",
        message: `proof cache path must be a non-symlink directory: ${cacheDir}`,
      };
    }
  } catch {
    exists = false;
  }
  if (!exists) {
    return { ok: true, cacheDir, removedEntries: 0, freedBytes: 0 };
  }

  let names: string[];
  try {
    names = readdirSync(cacheDir);
  } catch {
    return {
      ok: false,
      code: "cache-clear-failed",
      message: `failed to read proof cache directory: ${cacheDir}`,
    };
  }

  let removedEntries = 0;
  let freedBytes = 0;
  for (let i = 0; i < names.length; i++) {
    const name = names[i] as string;
    if (!isCacheEntryFileName(name) && !isCacheTempFileName(name)) continue;
    const fullPath = join(cacheDir, name);
    try {
      const st = lstatSync(fullPath);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      unlinkSync(fullPath);
      removedEntries += 1;
      freedBytes += st.size;
    } catch {
      return {
        ok: false,
        code: "cache-clear-failed",
        message: `failed to remove proof cache entry: ${name}`,
      };
    }
  }
  return { ok: true, cacheDir, removedEntries, freedBytes };
}
