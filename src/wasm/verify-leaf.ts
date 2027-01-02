/**
 * Static verifier for WebAssembly (`wasm32`) leaf functions and modules (`zero verify-wasm-leaf`).
 *
 * Enforces five fail-closed obligations:
 *   1. Slot byte cap, dual-decoder cross-check, WebAssembly stack typing, and profile
 *      instruction/side-effect allowlist (scalar vs SIMD, memory.grow, pure vs mem_write).
 *   2. Acyclic call graph (`call_indirect` refused, direct `call` cycles and excessive call
 *      depth refused).
 *   3. Bounded loops: every `loop` with a back edge must have an `i32` induction local with
 *      a monotone nonzero constant step, no 32-bit wraparound at its update, and a dominating
 *      comparison guard on every back edge (either a bottom-tested `br_if` back edge or a
 *      top-tested dominating `br_if` loop exit).
 *   4. Memory bounds with 32-bit wrap safety: every load, store, `memory.copy`, and
 *      `memory.fill` is checked in unbounded integer arithmetic (`uint32(addr) + uint32(offset)
 *      + width <= memBytes`), and any `i32` address arithmetic that can wrap modulo `2^32`
 *      loses pointer provenance and fails closed.
 *   5. Module policy checks when verifying a `.wasm` container (imports, explicit memory
 *      bounds, slot caps).
 *
 * Nothing in this module executes, assembles, or modifies WebAssembly bytes.
 */
import { createHash } from "node:crypto";

import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import type { VerifyCacheCapability } from "../verify/cache.ts";
import {
  buildWasmModuleCacheKey,
  parseCachedWasmPayload,
  reconstructWasmCacheResult,
  serializeCachedWasmPayload,
} from "./wasm-cache.ts";
import { crossCheckWasmInstructions, crossCheckWasmModule, type WasmDisagreement } from "./cross-check.ts";
import {
  decodeWasmInstructions,
  decodeWasmModule,
  resolveWasmDefinedFuncSelector,
  type WasmBlockType,
  type WasmDecodedModule,
  type WasmInsn,
} from "./decode.ts";
import { WASM_ORACLE_NAME } from "./oracle.ts";
import {
  certifyWasmCallGraph,
  parseWasmRecursionFlag,
  type WasmRecursionSpec,
} from "./recursion.ts";
import {
  verifyWasmThreadsOwnership,
  type WasmOwnershipSpec,
} from "./ownership.ts";
import {
  evaluateWasmLifecycleGate,
  type WasmLifecycleGateReport,
  type WasmLifecyclePolicy,
} from "./lifecycle-gate.ts";
import {
  verifyDecodedWasmReadOnlyMemory1,
  type WasmRoMem1ProofOk,
} from "./rodata-memory.ts";
import { decodeU32Leb } from "./slot.ts";
import {
  buildHostImportAssumptions,
  findBrowserHostImport,
  type BrowserHostImportAssumption,
  type BrowserHostImportSpec,
} from "./host-imports.ts";
import {
  WASM32_LEAF_PROFILE,
  isBrowserHostImportsProfile,
  isWasiProfile,
  resolveEffectiveAllowMemoryGrow,
  validateWasmImportForProfile,
  validateWasmMemoryLimits,
} from "./targets.ts";
import {
  MAX_COMPOUND_CMPS,
  absTnum32,
  absTnum64,
  addDiffUpperFact,
  addSumUpperFact,
  cloneAbs,
  cloneRelState,
  cmpStillFresh,
  copyMaxMinusLenByBuf,
  evalI32Add,
  evalI32And,
  evalI32DivS,
  evalI32DivU,
  evalI32ExtendS,
  evalI32Mul,
  evalI32Or,
  evalI32RemS,
  evalI32RemU,
  evalI32Shl,
  evalI32ShrS,
  evalI32ShrU,
  evalI32Sub,
  evalI32WrapI64,
  evalI32Xor,
  evalI64Add,
  evalI64And,
  evalI64DivS,
  evalI64DivU,
  evalI64ExtendI32S,
  evalI64ExtendI32U,
  evalI64ExtendS,
  evalI64Mul,
  evalI64Or,
  evalI64RemS,
  evalI64RemU,
  evalI64Shl,
  evalI64ShrS,
  evalI64ShrU,
  evalI64Sub,
  evalI64Xor,
  evalSelectWithCond,
  evalSimdI32Range,
  gcd16,
  getDiffUpper,
  getLenBufIds,
  getMaxMinusLenForBuf,
  getSumUpper,
  hasAnyMaxMinusLen,
  isDivS32NonTrapping,
  isDivS64NonTrapping,
  isDivU32NonTrapping,
  isEntryLenParamForBuf,
  isDivU64NonTrapping,
  isSumFactFresh,
  joinAbs,
  joinRelState,
  makeConst,
  makeConst64,
  makeInt,
  makeInt64,
  makeIntW,
  makeLen,
  makePtr,
  makeRef,
  makeRelState,
  makeStructPtr,
  makeTop,
  maxAlign,
  minAlign,
  mulAlign,
  negateCmpOp,
  refineLocalsFromCmp,
  shlAlign,
  tightenLocalsFromDiffUpper,
  tightenLocalsFromSumUpper,
  tnumAdd32,
  tnumAdd64,
  tnumAlignMod32,
  tnumAlignMod64,
  tnumConst32,
  tnumConst64Parts,
  tnumContains32,
  tnumFromAlign32,
  tnumFromAlign64,
  withAlign,
  withMaxMinusLenByBuf,
  type AbsVal,
  type AlignFact,
  type AlignGuardMeta,
  type AlignMod,
  type CmpMeta,
  type GrowGuardMeta,
  type GrowResultMeta,
  type RelState,
  type SumMeta,
  type Tnum32,
  type Tnum64,
  type WasmStructAccess,
} from "./transfer.ts";
import {
  evalWasmConstExprFuncref,
  evalWasmConstExprI32,
  evalWasmConstExprI64,
  validateWasmConstExpr,
  type WasmConstExprGlobalSig,
} from "./validate.ts";

export {
  absTnum32,
  absTnum64,
  addDiffUpperFact,
  addSumUpperFact,
  cloneAbs,
  cloneRelState,
  cmpStillFresh,
  evalI32Add,
  evalI32And,
  evalI32DivS,
  evalI32DivU,
  evalI32ExtendS,
  evalI32Mul,
  evalI32Or,
  evalI32RemS,
  evalI32RemU,
  evalI32Shl,
  evalI32ShrS,
  evalI32ShrU,
  evalI32Sub,
  evalI32WrapI64,
  evalI32Xor,
  evalI64Add,
  evalI64And,
  evalI64DivS,
  evalI64DivU,
  evalI64ExtendI32S,
  evalI64ExtendI32U,
  evalI64ExtendS,
  evalI64Mul,
  evalI64Or,
  evalI64RemS,
  evalI64RemU,
  evalI64Shl,
  evalI64ShrS,
  evalI64ShrU,
  evalI64Sub,
  evalI64Xor,
  evalSelectWithCond,
  evalSimdI32Range,
  gcd16,
  getDiffUpper,
  getSumUpper,
  isDivS32NonTrapping,
  isDivS64NonTrapping,
  isDivU32NonTrapping,
  isDivU64NonTrapping,
  joinAbs,
  joinRelState,
  makeConst,
  makeConst64,
  makeInt,
  makeInt64,
  makeIntW,
  makeLen,
  makePtr,
  makeRef,
  makeRelState,
  makeStructPtr,
  makeTop,
  maxAlign,
  minAlign,
  mulAlign,
  negateCmpOp,
  refineLocalsFromCmp,
  shlAlign,
  tightenLocalsFromSumUpper,
  tnumAdd32,
  tnumAdd64,
  tnumAlignMod32,
  tnumAlignMod64,
  tnumConst32,
  tnumConst64Parts,
  withAlign,
  type AbsVal,
  type AlignFact,
  type AlignGuardMeta,
  type AlignMod,
  type CmpMeta,
  type RelState,
  type Tnum32,
  type Tnum64,
  type WasmStructAccess,
} from "./transfer.ts";

export type { WasmRecursionSpec };
export { parseWasmRecursionFlag };
import {
  WASI_PREVIEW1_MODULE,
  findWasiImport,
  findWasiOptInImport,
  normalizeWasiGrants,
  type WasiCapabilityGrant,
  type WasiKnownFunction,
} from "./wasi.ts";
import {
  WASM64_SAFE_MAX_PAGES,
  WASM_END_BYTE,
  WASM_HARD_MAX_MODULE_BYTES,
  WASM_MAX_MODULE_BYTES,
  WASM_PAGE_BYTES,
  normalizeWasmFeatures,
  safeU64Pages,
  unsupportedWasmFeatureMessage,
  valTypeCode,
  valTypeFromCode,
  type WasmFeatureSet,
  type WasmFuncType,
  type WasmLocalDecl,
  type WasmProfile,
  type WasmRefType,
  type WasmValType,
} from "./types.ts";

const U32_MAX = 0xffffffff;
const I32_MAX = 0x7fffffff;
const I32_MIN = -0x80000000;
/** Largest exact unsigned 64-bit integer representable without loss in IEEE-754 number (`2^53 - 1`). */
const SAFE_U64_MAX = Number.MAX_SAFE_INTEGER;
const SAFE_U64_MAX_HI32 = 0x001fffff;
const MAX_STEP_MAGNITUDE = 4096;
/**
 * Aggregate work budget for static WebAssembly module verification.
 * Precedent: aligned with `WASM_MAX_VALIDATION_WORK = 4,000,000` (`src/wasm/validate.ts:52`)
 * and bounded linear verification complexity (cf. Linux eBPF `BPF_COMPLEXITY_LIMIT_INSNS`).
 */
export const MAX_MODULE_VERIFY_WORK = 4_000_000;
/**
 * Hard cap on simultaneously retained cloned local-state slots across control frames,
 * loop entry snapshots, and back-edge snapshots during function verification.
 * Bounds worst-case heap retention when verifying functions with up to 1,024 locals
 * and thousands of sequential or nested loops/blocks.
 */
export const MAX_LOCAL_SNAPSHOT_SLOTS = 262_144;
/**
 * Maximum structured control nesting depth in static WebAssembly verification.
 * Precedent: WebAssembly JS API Implementation Limits / SpiderMonkey `MaxControlFlowDepth = 1,000`
 * (aligned with `WASM_MAX_CONTROL_DEPTH = 1024` in `validate.ts`).
 */
const MAX_CTRL_DEPTH = 1024;
const MAX_TABLE_ELEMENTS = 65536;
export const MAX_WASM_SUB_REGIONS = 1024;
export const MAX_WASM_SUB_REGIONS_FILE_BYTES = 1024 * 1024;
export const MAX_WASM_STRUCT_TYPES = 256;
export const MAX_WASM_STRUCT_FIELDS = 256;
export const MAX_WASM_STRUCT_PARAMS = 256;
export const MAX_WASM_STRUCT_BOUNDS_FILE_BYTES = 1024 * 1024;
export const MAX_WASM_ALLOWED_IMPORTS = 1024;

const VAL_UNKNOWN = 0;
const VAL_I32 = 0x7f;
const VAL_I64 = 0x7e;
const VAL_F32 = 0x7d;
const VAL_F64 = 0x7c;
const VAL_V128 = 0x7b;
const VAL_FUNCREF = 0x70;
const VAL_EXTERNREF = 0x6f;

export type WasmCalleeSpec = {
  index: number;
  params: readonly WasmValType[];
  results: readonly WasmValType[];
  /** Transitive direct call targets of this callee, for cycle and depth checks. */
  calls: readonly number[];
  /** True when this callee has no memory or global write side effects (transitively). */
  pure: boolean;
  /** True when this callee or any transitive callee may write or grow linear memory. */
  writesMemory?: boolean;
  /** True when this callee is an external host import rather than a locally verified function body. */
  isImport?: boolean;
  /** Allowlisted or granted WASI preview1 function name when this callee is a `wasi_snapshot_preview1` import. */
  wasiImport?: WasiKnownFunction;
  /** Operator-attested browser host import specification when `--host-imports-file` is active. */
  browserHostImport?: BrowserHostImportSpec;
  /** Statically proved worst-case cumulative `memory.grow` pages across this callee and its callees. */
  maxGrowPages?: number;
  /** Per-memory worst-case cumulative `memory.grow` pages keyed by memory index (multi-memory). */
  maxGrowPagesByMem?: ReadonlyMap<number, number>;
  /** True when this callee is a foreign host import explicitly allowlisted in patch mode. */
  allowedForeignImport?: boolean;
};

export type WasmCallContext = {
  selfIndex: number;
  callees: readonly WasmCalleeSpec[];
  /** Certified cyclic SCC members when bounded linear recursion is explicitly enabled. */
  certifiedCyclicScc?: ReadonlySet<number>;
};

export type WasmMemorySubRegionAccess = "read" | "read_write" | "atomic_only";

export type WasmMemorySubRegion = {
  name: string;
  base: number;
  size: number;
  access: WasmMemorySubRegionAccess;
  /** Linear memory index this sub-region belongs to (defaults to `0`). */
  memIdx?: number;
};


export type WasmStructPointerField = {
  offset: number;
  target: string;
};

export type WasmStructIntField = {
  offset: number;
  width: 1 | 2 | 4;
  lo: number;
  hi: number;
};

export type WasmStructTypeSpec = {
  name: string;
  size: number;
  access: WasmStructAccess;
  pointerFields: readonly WasmStructPointerField[];
  intFields: readonly WasmStructIntField[];
};

export type WasmParamStructBinding = {
  param: number;
  struct: string;
};

export type WasmStructBoundsSpec = {
  params: readonly WasmParamStructBinding[];
  structs: readonly WasmStructTypeSpec[];
};

export type WasmStructBoundAssumption = {
  params: readonly { param: number; struct: string }[];
  structs: readonly {
    name: string;
    size: number;
    access: WasmStructAccess;
    pointerFields: number;
    intFields: number;
  }[];
};

export type WasmMemoryAccessKind =
  | "read"
  | "write"
  | "atomic_read"
  | "atomic_write"
  | "atomic_rmw"
  | "atomic_wait_notify";

export const MAX_WASM_ENTRY_BUFFERS = 16;

export type WasmLeafAssumptions = {
  entryAbiGranted: boolean;
  ptrAlign: AlignMod;
  workerOnly: boolean;
  patchMode?: boolean;
  allowedImports?: readonly string[];
  assumedCallees?: readonly number[];
  hostMemoryUnboundedMax?: boolean;
  structBounds?: WasmStructBoundAssumption;
  /** Emitted outside `strictKernel` when a `call_indirect` site on an immutable table with `ref.null` holes cannot statically rule out reaching a null slot. */
  indirect_null_trap_possible?: true;
};

export type WasmEntryBufferPrecondition = {
  ptrParam: number;
  lenParam: number;
  maxLen: number;
  ptrAlign: AlignMod;
  ptrRegion?: string;
};

export type WasmEntryAbiPrecondition =
  | { kind: "none" }
  | {
      kind: "ptr_len";
      ptrParam: number;
      lenParam: number;
      maxLen: number;
      ptrAlign: AlignMod;
      ptrRegion?: string;
    }
  | {
      kind: "multi_ptr_len";
      buffers: readonly WasmEntryBufferPrecondition[];
      disjointPairs?: readonly (readonly [number, number])[];
    };

export type WasmEntryPreconditionByExport = {
  readonly exportName: string;
  readonly precondition: WasmEntryAbiPrecondition;
};

export type WasmImmutableTable = {
  tableIndex: number;
  size: number;
  slots: readonly (number | null)[];
  /** True when at least one slot in `0..size-1` is `null` (uninitialized or explicitly `ref.null`). */
  hasNullSlots: boolean;
  /** Canonical interned signature ID per slot (null when slot is empty). */
  slotSigIds: readonly (number | null)[];
  /** Deduplicated target function indices grouped by canonical signature ID. */
  targetsBySigId: ReadonlyMap<number, readonly number[]>;
};

export type WasmTableMutationAnalysis = {
  /** Per-table indices dynamically mutated by `table.set`, `table.init`, `table.copy` (dst), `table.grow`, or `table.fill`. */
  readonly mutatedTables: ReadonlySet<number>;
  /** True when an unknown-target table mutation or an unknown host table writer (`hasHostTableWriter`) vetoes every table. */
  readonly allTablesVetoed: boolean;
  /** Per-table indices grown by `table.grow`. */
  readonly grownTables: ReadonlySet<number>;
  /** True when a malformed `table.grow` immediate could grow any table. */
  readonly allTablesGrow: boolean;
  /** Tables exported by the module (host-mutable). */
  readonly exportedTables: ReadonlySet<number>;
  /** Tables imported by the module (host-mutable). */
  readonly importedTables: ReadonlySet<number>;
  /** Tables referenced by `call_indirect` or `return_call_indirect`. */
  readonly referencedIndirectTables: ReadonlySet<number>;
};

function recordTableMutationInsn(
  insn: WasmInsn,
  mutatedTables: Set<number>,
  grownTables: Set<number>,
  flags: { allTablesVetoed: boolean; allTablesGrow: boolean },
): void {
  if (insn.opcode === 0x26) {
    if (insn.imm.kind === "u32") mutatedTables.add(insn.imm.value);
    else flags.allTablesVetoed = true;
    return;
  }
  if (insn.opcode === 0xfc) {
    const sub = insn.subOpcode;
    if (sub === 12 || sub === 14 || sub === 15 || sub === 17) {
      if (sub === 12) {
        if (insn.imm.kind === "u32_pair") mutatedTables.add(insn.imm.second);
        else flags.allTablesVetoed = true;
      } else if (sub === 14) {
        if (insn.imm.kind === "u32_pair") mutatedTables.add(insn.imm.first);
        else flags.allTablesVetoed = true;
      } else if (sub === 15) {
        if (insn.imm.kind === "u32") {
          mutatedTables.add(insn.imm.value);
          grownTables.add(insn.imm.value);
        } else {
          flags.allTablesVetoed = true;
          flags.allTablesGrow = true;
        }
      } else {
        if (insn.imm.kind === "u32") mutatedTables.add(insn.imm.value);
        else flags.allTablesVetoed = true;
      }
    }
  }
}

/**
 * Per-table WebAssembly mutation and host-mutability analysis shared by `verifyWasmModuleLeaf`
 * and whole-project verification. Strictly preserves the unknown-host-writer veto
 * (`hasHostTableWriter`) and marks imported and exported tables non-immutable.
 */
export function analyzeWasmTableMutations(
  mod: WasmDecodedModule,
  options: {
    hasHostTableWriter?: boolean;
    workBudget?: { remaining: number };
  } = {},
):
  | { readonly ok: true; readonly analysis: WasmTableMutationAnalysis }
  | { readonly ok: false; readonly code: "wasm-verify-budget"; readonly offset: number } {
  const mutatedTables = new Set<number>();
  const grownTables = new Set<number>();
  const exportedTables = new Set<number>();
  const importedTables = new Set<number>();
  const referencedIndirectTables = new Set<number>();
  const flags = {
    allTablesVetoed: options.hasHostTableWriter === true,
    allTablesGrow: false,
  };
  const budget = options.workBudget ?? null;

  let impTblCount = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if (budget !== null) {
      budget.remaining -= 1;
      if (budget.remaining < 0) return { ok: false, code: "wasm-verify-budget", offset: 0 };
    }
    if (mod.imports[i]!.desc.kind === "table") {
      importedTables.add(impTblCount);
      impTblCount += 1;
    }
  }
  for (let i = 0; i < mod.exports.length; i++) {
    if (budget !== null) {
      budget.remaining -= 1;
      if (budget.remaining < 0) return { ok: false, code: "wasm-verify-budget", offset: 0 };
    }
    const exp = mod.exports[i]!;
    if (exp.kind === "table") {
      exportedTables.add(exp.index);
    }
  }
  for (let i = 0; i < mod.codes.length; i++) {
    const body = mod.codes[i]!;
    if (budget !== null) {
      budget.remaining -= body.insns.length + 1;
      if (budget.remaining < 0) {
        return { ok: false, code: "wasm-verify-budget", offset: body.bodyOffset };
      }
    }
    for (let k = 0; k < body.insns.length; k++) {
      const insn = body.insns[k]!;
      recordTableMutationInsn(insn, mutatedTables, grownTables, flags);
      const edge = callEdgesOf(insn);
      if (edge !== null && edge.kind === "indirect") {
        referencedIndirectTables.add(edge.tableIdx);
      }
    }
  }

  return {
    ok: true,
    analysis: {
      mutatedTables,
      allTablesVetoed: flags.allTablesVetoed,
      grownTables,
      allTablesGrow: flags.allTablesGrow,
      exportedTables,
      importedTables,
      referencedIndirectTables,
    },
  };
}

/** True iff `tableIndex` is locally owned, unexported, unmutated, and not vetoed by any host/unknown table writer. */
export function isWasmTableImmutablyClosed(
  analysis: WasmTableMutationAnalysis,
  tableIndex: number,
): boolean {
  return (
    !analysis.allTablesVetoed &&
    !analysis.mutatedTables.has(tableIndex) &&
    !analysis.exportedTables.has(tableIndex) &&
    !analysis.importedTables.has(tableIndex)
  );
}

export type WasmTableBound = {
  elemType: WasmRefType;
  min: number;
  max: number | null;
  isLocal: boolean;
  /** True when the table may grow at runtime (via table.grow anywhere in the module or host growth on an exported table). */
  canGrow?: boolean;
};

export type WasmLeafVerifyOptions = {
  profile?: WasmProfile;
  signature?: WasmFuncType;
  memoryPages?: number;
  memoryMaxPages?: number;
  memorySubRegions?: readonly WasmMemorySubRegion[];
  structBounds?: WasmStructBoundsSpec | null;
  callContext?: WasmCallContext | null;
  tables?: readonly WasmTableBound[];
  declaredFuncs?: readonly number[];
  /** Opt in to statically bounded `memory.grow` on non-leaf, non-shared module profiles (refused on leaf & shared profiles). */
  allowBoundedMemoryGrow?: boolean;
  /** Skip the second oracle decoder cross-check (defaults to false). */
  skipOracle?: boolean;
  /** Opt-in WebAssembly extension authorizations (default empty). */
  features?: WasmFeatureSet;
};

export type WasmLeafFacts = {
  bytes: number;
  instructions: number;
  locals: number;
  loops: number;
  boundedLoops: number;
  calls: number;
  indirectCalls?: number;
  memoryOps: number;
  maxStackDepth: number;
  usesSimd: boolean;
  writesMemory: boolean;
  memoryBytes: number;
  /** Statically proved upper bound on cumulative `memory.grow` pages performed by this function/module. */
  maxGrowPages?: number;
  /** Per-memory worst-case cumulative `memory.grow` pages keyed by memory index (multi-memory). */
  maxGrowPagesByMem?: ReadonlyMap<number, number>;
  /** Emitted only when `return_call` or `return_call_indirect` is verified. */
  usesTailCalls?: true;
};

type WasmCallEdge =
  | { readonly kind: "direct"; readonly target: number; readonly isTail: boolean }
  | { readonly kind: "indirect"; readonly tableIdx: number; readonly typeIdx: number; readonly isTail: boolean };

/** Shared call-edge classifier used by both the module pre-pass and the body verifier. */
function callEdgesOf(insn: WasmInsn): WasmCallEdge | null {
  if ((insn.opcode === 0x10 || insn.opcode === 0x12) && insn.imm.kind === "u32") {
    return { kind: "direct", target: insn.imm.value, isTail: insn.opcode === 0x12 };
  }
  if ((insn.opcode === 0x11 || insn.opcode === 0x13) && insn.imm.kind === "call_indirect") {
    return {
      kind: "indirect",
      tableIdx: insn.imm.tableIndex,
      typeIdx: insn.imm.typeIndex,
      isTail: insn.opcode === 0x13,
    };
  }
  return null;
}

function valTypeListEqual(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export type WasmWaivedSite = {
  funcIndex: number;
  offset: number;
  code: string;
  message: string;
  bytesHex: string | null;
  exceptionId: string;
};

export type WasmWaiverChecker = (site: {
  funcIndex: number;
  offset: number;
  code: string;
  message: string;
  bytesHex: string | null;
}) => string | null;

export type WasmLeafVerifyResult = {
  ok: boolean;
  code: string;
  message: string;
  profile: string;
  target: string;
  leaf: {
    bytes: number;
    sha256: string;
    funcIndex: number | null;
  };
  facts: WasmLeafFacts | null;
  oracle: {
    used: boolean;
    name: string | null;
    checked: number;
  };
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
  disagreements: WasmDisagreement[];
  waived?: WasmWaivedSite[];
  assumptions?: WasmLeafAssumptions;
  hostImportAssumptions?: readonly BrowserHostImportAssumption[];
  wasiGrants?: readonly WasiCapabilityGrant[];
  race_freedom?: "not-checked" | "verified-static-conditional";
  ownership_partition?: WasmOwnershipSpec;
  race_freedom_assumptions?: readonly string[];
  lifecycle_gate?: WasmLifecycleGateReport;
  rodata_memory1?: WasmRoMem1ProofOk;
};

type Failure = {
  code: string;
  message: string;
  offset: number | null;
  bytesHex: string | null;
  invariant: string;
};

function sha256Hex(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function valTypeName(code: number): string {
  if (code === VAL_I32) return "i32";
  if (code === VAL_I64) return "i64";
  if (code === VAL_F32) return "f32";
  if (code === VAL_F64) return "f64";
  if (code === VAL_V128) return "v128";
  if (code === VAL_FUNCREF) return "funcref";
  if (code === VAL_EXTERNREF) return "externref";
  return "unknown";
}

function isRefTypeCode(code: number): boolean {
  return code === VAL_FUNCREF || code === VAL_EXTERNREF;
}

function defaultAbsForType(code: number, localIdx = -1, localVersion = -1): AbsVal {
  if (isRefTypeCode(code)) return makeRef(localIdx, localVersion);
  return makeTop(code === VAL_I64 ? 64 : 32);
}

function isNumOrVecType(code: number): boolean {
  return (
    code === VAL_I32 ||
    code === VAL_I64 ||
    code === VAL_F32 ||
    code === VAL_F64 ||
    code === VAL_V128
  );
}

function validateLeafConstExpr(
  expr: readonly WasmInsn[],
  expectedType: number,
  importedGlobalSigs: readonly WasmConstExprGlobalSig[],
  totalFuncs: number,
  allowSimd: boolean,
  label: string,
): Failure | null {
  const err = validateWasmConstExpr(expr, expectedType, importedGlobalSigs, totalFuncs, allowSimd, label, label);
  if (err === null) return null;
  const code = err.code === "wasm-const-expr-invalid" ? "wasm-invalid-const-expr" : err.code;
  const invariant =
    code === "simd-disallowed"
      ? "allowlist"
      : err.message.indexOf("missing closing end") >= 0
        ? "decoding"
        : "type-safety";
  return {
    code,
    message: err.message,
    offset: err.offset,
    bytesHex: err.bytesHex,
    invariant,
  };
}

function scalarMemInfo(op: number): { isStore: boolean; valType: number; maxAlign: number; width: number } {
  switch (op) {
    case 0x28: return { isStore: false, valType: VAL_I32, maxAlign: 2, width: 4 };
    case 0x29: return { isStore: false, valType: VAL_I64, maxAlign: 3, width: 8 };
    case 0x2a: return { isStore: false, valType: VAL_F32, maxAlign: 2, width: 4 };
    case 0x2b: return { isStore: false, valType: VAL_F64, maxAlign: 3, width: 8 };
    case 0x2c:
    case 0x2d: return { isStore: false, valType: VAL_I32, maxAlign: 0, width: 1 };
    case 0x2e:
    case 0x2f: return { isStore: false, valType: VAL_I32, maxAlign: 1, width: 2 };
    case 0x30:
    case 0x31: return { isStore: false, valType: VAL_I64, maxAlign: 0, width: 1 };
    case 0x32:
    case 0x33: return { isStore: false, valType: VAL_I64, maxAlign: 1, width: 2 };
    case 0x34:
    case 0x35: return { isStore: false, valType: VAL_I64, maxAlign: 2, width: 4 };
    case 0x36: return { isStore: true, valType: VAL_I32, maxAlign: 2, width: 4 };
    case 0x37: return { isStore: true, valType: VAL_I64, maxAlign: 3, width: 8 };
    case 0x38: return { isStore: true, valType: VAL_F32, maxAlign: 2, width: 4 };
    case 0x39: return { isStore: true, valType: VAL_F64, maxAlign: 3, width: 8 };
    case 0x3a: return { isStore: true, valType: VAL_I32, maxAlign: 0, width: 1 };
    case 0x3b: return { isStore: true, valType: VAL_I32, maxAlign: 1, width: 2 };
    case 0x3c: return { isStore: true, valType: VAL_I64, maxAlign: 0, width: 1 };
    case 0x3d: return { isStore: true, valType: VAL_I64, maxAlign: 1, width: 2 };
    default: return { isStore: true, valType: VAL_I64, maxAlign: 2, width: 4 };
  }
}

function simdMemInfo(sub: number): { isStore: boolean; maxAlign: number; width: number; isLane: boolean } | null {
  if (sub === 0) return { isStore: false, maxAlign: 4, width: 16, isLane: false };
  if (sub >= 1 && sub <= 6) return { isStore: false, maxAlign: 3, width: 8, isLane: false };
  if (sub === 7) return { isStore: false, maxAlign: 0, width: 1, isLane: false };
  if (sub === 8) return { isStore: false, maxAlign: 1, width: 2, isLane: false };
  if (sub === 9 || sub === 92) return { isStore: false, maxAlign: 2, width: 4, isLane: false };
  if (sub === 10 || sub === 93) return { isStore: false, maxAlign: 3, width: 8, isLane: false };
  if (sub === 11) return { isStore: true, maxAlign: 4, width: 16, isLane: false };
  if (sub === 84) return { isStore: false, maxAlign: 0, width: 1, isLane: true };
  if (sub === 85) return { isStore: false, maxAlign: 1, width: 2, isLane: true };
  if (sub === 86) return { isStore: false, maxAlign: 2, width: 4, isLane: true };
  if (sub === 87) return { isStore: false, maxAlign: 3, width: 8, isLane: true };
  if (sub === 88) return { isStore: true, maxAlign: 0, width: 1, isLane: true };
  if (sub === 89) return { isStore: true, maxAlign: 1, width: 2, isLane: true };
  if (sub === 90) return { isStore: true, maxAlign: 2, width: 4, isLane: true };
  if (sub === 91) return { isStore: true, maxAlign: 3, width: 8, isLane: true };
  return null;
}

function isSimdUnary(sub: number): boolean {
  if (sub === 77 || sub === 94 || sub === 95) return true;
  if (sub === 96 || sub === 97 || sub === 98) return true;
  if (sub >= 103 && sub <= 106) return true;
  if (sub === 116 || sub === 117 || sub === 122) return true;
  if (sub >= 124 && sub <= 129) return true;
  if (sub >= 135 && sub <= 138) return true;
  if (sub === 148) return true;
  if (sub === 160 || sub === 161) return true;
  if (sub >= 167 && sub <= 170) return true;
  if (sub === 192 || sub === 193) return true;
  if (sub >= 199 && sub <= 202) return true;
  if (sub === 224 || sub === 225 || sub === 227) return true;
  if (sub === 236 || sub === 237 || sub === 239) return true;
  if (sub >= 248 && sub <= 255) return true;
  return false;
}

function isSimdBinary(sub: number): boolean {
  if (sub >= 35 && sub <= 76) return true;
  if (sub >= 78 && sub <= 81) return true;
  if (sub === 101 || sub === 102) return true;
  if (sub >= 110 && sub <= 115) return true;
  if ((sub >= 118 && sub <= 121) || sub === 123) return true;
  if (sub === 130 || sub === 133 || sub === 134) return true;
  if ((sub >= 142 && sub <= 147) || (sub >= 149 && sub <= 153) || (sub >= 155 && sub <= 159)) return true;
  if (sub === 174 || sub === 177 || (sub >= 181 && sub <= 186) || (sub >= 188 && sub <= 191)) return true;
  if (sub === 206 || sub === 209 || (sub >= 213 && sub <= 223)) return true;
  if (sub >= 228 && sub <= 235) return true;
  if (sub >= 240 && sub <= 247) return true;
  return false;
}

function decodeLocalsPrefix(
  bytes: readonly number[],
  maxLocals: number,
  allowSimd: boolean,
): { ok: true; locals: WasmLocalDecl[]; totalExtra: number; insnsOffset: number } | { ok: false; failure: Failure } {
  if (bytes.length === 0) {
    return {
      ok: false,
      failure: {
        code: "empty-leaf",
        message: "wasm leaf is empty",
        offset: 0,
        bytesHex: "",
        invariant: "decoding",
      },
    };
  }
  const groupCount = decodeU32Leb(bytes, 0);
  if (groupCount.ok === false) {
    return {
      ok: false,
      failure: {
        code: groupCount.code,
        message: `invalid locals group count: ${groupCount.message}`,
        offset: groupCount.offset,
        bytesHex: null,
        invariant: "decoding",
      },
    };
  }
  let pos = groupCount.length;
  const locals: WasmLocalDecl[] = [];
  let totalExtra = 0;
  for (let i = 0; i < groupCount.value; i++) {
    const cnt = decodeU32Leb(bytes, pos);
    if (cnt.ok === false) {
      return {
        ok: false,
        failure: {
          code: cnt.code,
          message: `invalid local run count at offset ${String(pos)}: ${cnt.message}`,
          offset: pos,
          bytesHex: null,
          invariant: "decoding",
        },
      };
    }
    pos += cnt.length;
    if (pos >= bytes.length) {
      return {
        ok: false,
        failure: {
          code: "wasm-truncated",
          message: `truncated local value type at offset ${String(pos)}`,
          offset: pos,
          bytesHex: null,
          invariant: "decoding",
        },
      };
    }
    const vt = valTypeFromCode(bytes[pos] as number);
    if (vt === null) {
      return {
        ok: false,
        failure: {
          code: "wasm-invalid-valtype",
          message: `invalid local value type 0x${(bytes[pos] as number).toString(16)} at offset ${String(pos)}`,
          offset: pos,
          bytesHex: (bytes[pos] as number).toString(16).padStart(2, "0"),
          invariant: "decoding",
        },
      };
    }
    if (vt === "v128" && !allowSimd) {
      return {
        ok: false,
        failure: {
          code: "simd-disallowed",
          message: `v128 local declaration at offset ${String(pos)} is disallowed by profile`,
          offset: pos,
          bytesHex: "7b",
          invariant: "allowlist",
        },
      };
    }
    pos += 1;
    totalExtra += cnt.value;
    if (totalExtra > maxLocals) {
      return {
        ok: false,
        failure: {
          code: "wasm-locals-limit",
          message: `local declarations (${String(totalExtra)}) exceed profile cap of ${String(maxLocals)}`,
          offset: pos,
          bytesHex: null,
          invariant: "allowlist",
        },
      };
    }
    locals.push({ count: cnt.value, valType: vt });
  }
  return { ok: true, locals, totalExtra, insnsOffset: pos };
}

/**
 * Checks that the direct call graph starting from `rootIndex` is acyclic and within
 * `maxCallDepth` using an explicit iterative stack that enforces `maxCallDepth` while
 * walking (preventing call-stack overflow on deep chains).
 */
export function checkWasmCallGraphAcyclic(
  rootIndex: number,
  adjacency: ReadonlyMap<number, readonly number[]>,
  maxCallDepth: number,
  workBudget: { remaining: number } | null = null,
): Failure | null {
  const state = new Map<number, number>(); // 0 = unvisited, 1 = on stack, 2 = done
  const depthMemo = new Map<number, number>();
  const stack: { node: number; edgeIdx: number; maxChild: number }[] = [
    { node: rootIndex, edgeIdx: 0, maxChild: 0 },
  ];
  state.set(rootIndex, 1);

  while (stack.length > 0) {
    if (workBudget !== null) {
      workBudget.remaining -= 1;
      if (workBudget.remaining < 0) {
        return {
          code: "wasm-verify-budget",
          message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded during call-graph check`,
          offset: null,
          bytesHex: null,
          invariant: "capacity",
        };
      }
    }
    const top = stack[stack.length - 1]!;
    const currentDepth = stack.length - 1;
    if (currentDepth > maxCallDepth) {
      return {
        code: "call-depth-exceeded",
        message: `static call depth (${String(currentDepth)}) exceeds profile cap of ${String(maxCallDepth)}`,
        offset: null,
        bytesHex: null,
        invariant: "acyclic-calls",
      };
    }

    const edges = adjacency.get(top.node);
    if (edges === undefined || top.edgeIdx >= edges.length) {
      state.set(top.node, 2);
      depthMemo.set(top.node, top.maxChild);
      const finishedDepth = top.maxChild;
      stack.pop();
      if (stack.length > 0) {
        const parent = stack[stack.length - 1]!;
        const cand = 1 + finishedDepth;
        if (cand > parent.maxChild) parent.maxChild = cand;
        if (parent.maxChild > maxCallDepth) {
          return {
            code: "call-depth-exceeded",
            message: `static call depth (${String(parent.maxChild)}) exceeds profile cap of ${String(maxCallDepth)}`,
            offset: null,
            bytesHex: null,
            invariant: "acyclic-calls",
          };
        }
      }
      continue;
    }

    const next = edges[top.edgeIdx] as number;
    top.edgeIdx += 1;
    const st = state.get(next) ?? 0;
    if (st === 1) {
      return {
        code: "call-cycle",
        message: `call graph contains a cycle involving function ${String(next)}`,
        offset: null,
        bytesHex: null,
        invariant: "acyclic-calls",
      };
    }
    if (st === 2) {
      const childDepth = depthMemo.get(next) ?? 0;
      const totalDepth = currentDepth + 1 + childDepth;
      if (totalDepth > maxCallDepth) {
        return {
          code: "call-depth-exceeded",
          message: `static call depth (${String(totalDepth)}) exceeds profile cap of ${String(maxCallDepth)}`,
          offset: null,
          bytesHex: null,
          invariant: "acyclic-calls",
        };
      }
      const cand = 1 + childDepth;
      if (cand > top.maxChild) top.maxChild = cand;
      continue;
    }
    if (currentDepth + 1 > maxCallDepth) {
      return {
        code: "call-depth-exceeded",
        message: `static call depth (${String(currentDepth + 1)}) exceeds profile cap of ${String(maxCallDepth)}`,
        offset: null,
        bytesHex: null,
        invariant: "acyclic-calls",
      };
    }
    state.set(next, 1);
    stack.push({ node: next, edgeIdx: 0, maxChild: 0 });
  }

  return null;
}

type GuardAtom = {
  guardCmp: CmpMeta | null;
  guardNegated: boolean;
  directCondLocal: number;
};

type ExitGuard = {
  pc: number;
  guardCmp: CmpMeta | null;
  guardNegated: boolean;
  directCondLocal: number;
  disjGuards?: readonly GuardAtom[];
};

type LoopBackEdge = {
  pc: number;
  kind: "br" | "br_if" | "br_table";
  insn: WasmInsn;
  guardCmp: CmpMeta | null;
  guardNegated: boolean;
  directCondLocal: number;
  extraConjGuards?: readonly GuardAtom[];
  disjGuards?: readonly GuardAtom[];
  backEdgeLocals: readonly AbsVal[];
};

type LoopRange = {
  headerPc: number;
  endPc: number;
  ctrlDepth: number;
  backEdges: LoopBackEdge[];
  exitGuards: ExitGuard[];
};

type StepUpdate = {
  pc: number;
  delta: number;
  insn: WasmInsn;
  inBranch: boolean;
};

function isSafeSubRegionName(name: string): boolean {
  if (name.length === 0 || name.length > 64) return false;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    const ok =
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      (c >= 48 && c <= 57) ||
      c === 46 || // '.'
      c === 95 || // '_'
      c === 45; // '-'
    if (!ok) return false;
  }
  return true;
}

function parseSubRegionBoundToken(raw: string, allow64: boolean = false): number | null {
  const s = raw.trim();
  if (s.length === 0) return null;
  const maxVal = allow64 ? SAFE_U64_MAX : U32_MAX;
  const maxHexLen = allow64 ? 14 : 8;
  const maxDecLen = allow64 ? 16 : 10;
  if (s.startsWith("0x") || s.startsWith("0X")) {
    const hex = s.slice(2);
    if (hex.length === 0 || hex.length > maxHexLen) return null;
    for (let i = 0; i < hex.length; i++) {
      const c = hex.charCodeAt(i);
      const isHex = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
      if (!isHex) return null;
    }
    const v = Number.parseInt(hex, 16);
    return Number.isSafeInteger(v) && v >= 0 && v <= maxVal ? v : null;
  }
  if (s.length > maxDecLen) return null;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return null;
  }
  const v = Number.parseInt(s, 10);
  return Number.isSafeInteger(v) && v >= 0 && v <= maxVal ? v : null;
}

/**
 * Validates structural invariants of a linear-memory sub-region list independent of
 * a specific module's memory size (count cap, safe unique names, integer bounds, access
 * mode, address-width range, and pairwise non-overlap).
 */
export function validateSubRegionsStructure(
  regions: readonly WasmMemorySubRegion[],
  allow64: boolean = false,
): { ok: true; regions: WasmMemorySubRegion[] } | { ok: false; message: string } {
  if (regions.length > MAX_WASM_SUB_REGIONS) {
    return {
      ok: false,
      message: `linear-memory sub-regions list exceeds cap of ${String(MAX_WASM_SUB_REGIONS)} entries`,
    };
  }
  const maxEnd = allow64 ? SAFE_U64_MAX : U32_MAX + 1;
  const seenNames = new Set<string>();
  const sorted: WasmMemorySubRegion[] = [];
  for (let i = 0; i < regions.length; i++) {
    const r = regions[i]!;
    if (typeof r.name !== "string" || !isSafeSubRegionName(r.name)) {
      return {
        ok: false,
        message: `invalid linear-memory sub-region name "${String(r.name)}" (expected 1..64 chars from [A-Za-z0-9._-])`,
      };
    }
    if (seenNames.has(r.name)) {
      return {
        ok: false,
        message: `duplicate linear-memory sub-region name "${r.name}"`,
      };
    }
    seenNames.add(r.name);
    const memIdx = r.memIdx ?? 0;
    if (
      typeof memIdx !== "number" ||
      !Number.isSafeInteger(memIdx) ||
      memIdx < 0 ||
      memIdx >= 100 ||
      typeof r.base !== "number" ||
      typeof r.size !== "number" ||
      !Number.isSafeInteger(r.base) ||
      !Number.isSafeInteger(r.size) ||
      r.base < 0 ||
      r.size <= 0 ||
      r.size > maxEnd ||
      r.base > maxEnd - r.size ||
      (r.access !== "read" && r.access !== "read_write" && r.access !== "atomic_only")
    ) {
      return {
        ok: false,
        message: `invalid linear-memory sub-region "${r.name}" [${String(r.base)}, +${String(r.size)}) access="${String(r.access)}"`,
      };
    }
    sorted.push(
      memIdx === 0
        ? { name: r.name, base: r.base, size: r.size, access: r.access }
        : { name: r.name, base: r.base, size: r.size, access: r.access, memIdx },
    );
  }
  sorted.sort((a, b) => {
    const dm = (a.memIdx ?? 0) - (b.memIdx ?? 0);
    return dm !== 0 ? dm : a.base - b.base;
  });
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]!;
    const cur = sorted[i]!;
    if ((prev.memIdx ?? 0) === (cur.memIdx ?? 0) && prev.base + prev.size > cur.base) {
      return {
        ok: false,
        message: `linear-memory sub-regions "${prev.name}" and "${cur.name}" overlap`,
      };
    }
  }
  return { ok: true, regions: sorted };
}

/**
 * Parses an inline CLI `--memory-subregions` specification:
 *   `name:base:size:access[,name:base:size:access...]`
 * where `base` and `size` are decimal or `0x` hex unsigned integers and `access` is
 * `"read"` or `"read_write"`.
 */
export function parseWasmMemorySubRegionsSpec(
  spec: string,
  allow64: boolean = false,
): { ok: true; regions: WasmMemorySubRegion[] } | { ok: false; message: string } {
  const trimmed = spec.trim();
  if (trimmed.length === 0) {
    return { ok: false, message: "--memory-subregions must name at least one sub-region" };
  }
  const items = trimmed.split(",");
  if (items.length > MAX_WASM_SUB_REGIONS) {
    return {
      ok: false,
      message: `--memory-subregions exceeds cap of ${String(MAX_WASM_SUB_REGIONS)} entries`,
    };
  }
  const parsed: WasmMemorySubRegion[] = [];
  for (let i = 0; i < items.length; i++) {
    const raw = (items[i] as string).trim();
    const parts = raw.split(":");
    if (parts.length !== 4) {
      return {
        ok: false,
        message: `invalid --memory-subregions entry "${raw}"; expected name:base:size:access`,
      };
    }
    const name = (parts[0] as string).trim();
    const base = parseSubRegionBoundToken(parts[1] as string, allow64);
    const size = parseSubRegionBoundToken(parts[2] as string, allow64);
    const access = (parts[3] as string).trim();
    if (base === null || size === null) {
      return {
        ok: false,
        message: `invalid --memory-subregions numeric bounds in "${raw}"`,
      };
    }
    if (access !== "read" && access !== "read_write" && access !== "atomic_only") {
      return {
        ok: false,
        message: `invalid --memory-subregions access "${access}" in "${raw}"; expected "read", "read_write", or "atomic_only"`,
      };
    }
    parsed.push({ name, base, size, access });
  }
  return validateSubRegionsStructure(parsed, allow64);
}

/**
 * Parses a JSON linear-memory sub-regions document (either a JSON array of region
 * objects or `{ "regions": [...] }`) using the closed RFC-8259 parser.
 */
export function parseWasmMemorySubRegionsJson(
  text: string,
  allow64: boolean = false,
): { ok: true; regions: WasmMemorySubRegion[] } | { ok: false; message: string } {
  const doc = parseJson(text);
  if (doc.ok === false) {
    return { ok: false, message: `invalid sub-regions JSON: ${doc.message}` };
  }
  let rawList = asArr(doc.value);
  if (rawList === null) {
    const root = asObj(doc.value);
    if (root === null) {
      return { ok: false, message: 'sub-regions JSON must be an array or { "regions": [...] }' };
    }
    for (let i = 0; i < root.keys.length; i++) {
      if (root.keys[i] !== "regions") {
        return { ok: false, message: `unexpected key "${root.keys[i] as string}" in sub-regions JSON` };
      }
    }
    rawList = asArr(objGet(root, "regions"));
    if (rawList === null) {
      return { ok: false, message: 'sub-regions JSON requires a "regions" array' };
    }
  }
  if (rawList.length === 0) {
    return { ok: false, message: "sub-regions JSON must name at least one sub-region" };
  }
  if (rawList.length > MAX_WASM_SUB_REGIONS) {
    return {
      ok: false,
      message: `sub-regions JSON exceeds cap of ${String(MAX_WASM_SUB_REGIONS)} entries`,
    };
  }
  const parsed: WasmMemorySubRegion[] = [];
  for (let i = 0; i < rawList.length; i++) {
    const entry = asObj(rawList[i] ?? null);
    if (entry === null) {
      return { ok: false, message: `sub-region entry ${String(i)} must be an object` };
    }
    for (let k = 0; k < entry.keys.length; k++) {
      const key = entry.keys[k] as string;
      if (key !== "name" && key !== "base" && key !== "size" && key !== "access") {
        return { ok: false, message: `unexpected key "${key}" in sub-region entry ${String(i)}` };
      }
    }
    const name = asString(objGet(entry, "name"));
    const base = asSafeInt(objGet(entry, "base"));
    const size = asSafeInt(objGet(entry, "size"));
    const access = asString(objGet(entry, "access"));
    if (
      name === null ||
      base === null ||
      size === null ||
      (access !== "read" && access !== "read_write" && access !== "atomic_only")
    ) {
      return {
        ok: false,
        message: `sub-region entry ${String(i)} requires { name, base, size, access: "read" | "read_write" }`,
      };
    }
    parsed.push({ name, base, size, access });
  }
  return validateSubRegionsStructure(parsed, allow64);
}

export function validateWasmAllowedImports(
  rawImports: readonly string[] | undefined,
): { ok: true; imports: string[] } | { ok: false; message: string } {
  if (rawImports === undefined || rawImports.length === 0) {
    return { ok: true, imports: [] };
  }
  if (rawImports.length > MAX_WASM_ALLOWED_IMPORTS) {
    return {
      ok: false,
      message: `allowed foreign imports exceed cap of ${String(MAX_WASM_ALLOWED_IMPORTS)} entries`,
    };
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < rawImports.length; i++) {
    const entry = rawImports[i] as string;
    const dot = entry.indexOf(".");
    if (dot <= 0 || dot >= entry.length - 1) {
      return {
        ok: false,
        message: `invalid --allow-import "${entry}": expected exact "<module>.<name>"`,
      };
    }
    for (let c = 0; c < entry.length; c++) {
      const ch = entry.charCodeAt(c);
      if (ch <= 0x20 || ch === 0x7f || ch === 0x2a) {
        return {
          ok: false,
          message: `invalid --allow-import "${entry}": wildcards and control/whitespace characters are disallowed`,
        };
      }
    }
    if (seen.has(entry)) {
      return { ok: false, message: `duplicate --allow-import "${entry}"` };
    }
    seen.add(entry);
    out.push(entry);
  }
  out.sort();
  return { ok: true, imports: out };
}

function validateWasmStructBoundsStructure(
  spec: WasmStructBoundsSpec,
  allow64: boolean,
): { ok: true; bounds: WasmStructBoundsSpec } | { ok: false; message: string } {
  const ptrWidth = allow64 ? 8 : 4;
  const maxStructSize = allow64 ? SAFE_U64_MAX : U32_MAX;
  if (spec.structs.length === 0) {
    return { ok: false, message: 'struct-bounds JSON requires at least one entry in "structs"' };
  }
  if (spec.structs.length > MAX_WASM_STRUCT_TYPES) {
    return {
      ok: false,
      message: `struct-bounds JSON exceeds cap of ${String(MAX_WASM_STRUCT_TYPES)} struct types`,
    };
  }
  if (spec.params.length === 0) {
    return { ok: false, message: 'struct-bounds JSON requires at least one entry in "params"' };
  }
  if (spec.params.length > MAX_WASM_STRUCT_PARAMS) {
    return {
      ok: false,
      message: `struct-bounds JSON exceeds cap of ${String(MAX_WASM_STRUCT_PARAMS)} param bindings`,
    };
  }
  const byName = new Map<string, WasmStructTypeSpec>();
  for (let i = 0; i < spec.structs.length; i++) {
    const s = spec.structs[i]!;
    if (s.name.length === 0 || s.name.length > 64) {
      return { ok: false, message: `struct entry ${String(i)} must have a non-empty name (<= 64 chars)` };
    }
    if (byName.has(s.name)) {
      return { ok: false, message: `duplicate struct name "${s.name}" in struct-bounds JSON` };
    }
    if (!Number.isSafeInteger(s.size) || s.size < 1 || s.size > maxStructSize) {
      return { ok: false, message: `struct "${s.name}" size must be in [1, ${String(maxStructSize)}]` };
    }
    if (s.access !== "read" && s.access !== "read_write") {
      return { ok: false, message: `struct "${s.name}" access must be "read" or "read_write"` };
    }
    if (s.pointerFields.length > MAX_WASM_STRUCT_FIELDS) {
      return { ok: false, message: `struct "${s.name}" exceeds cap of ${String(MAX_WASM_STRUCT_FIELDS)} pointerFields` };
    }
    if (s.intFields.length > MAX_WASM_STRUCT_FIELDS) {
      return { ok: false, message: `struct "${s.name}" exceeds cap of ${String(MAX_WASM_STRUCT_FIELDS)} intFields` };
    }
    byName.set(s.name, s);
  }
  for (let i = 0; i < spec.structs.length; i++) {
    const s = spec.structs[i]!;
    const seenPtrOffsets = new Set<number>();
    for (let j = 0; j < s.pointerFields.length; j++) {
      const pf = s.pointerFields[j]!;
      if (!Number.isSafeInteger(pf.offset) || pf.offset < 0 || pf.offset > s.size - ptrWidth) {
        return {
          ok: false,
          message: `struct "${s.name}" pointerField[${String(j)}] offset ${String(pf.offset)} + ${String(ptrWidth)} exceeds size ${String(s.size)}`,
        };
      }
      if (seenPtrOffsets.has(pf.offset)) {
        return { ok: false, message: `struct "${s.name}" has duplicate pointerField at offset ${String(pf.offset)}` };
      }
      if (!byName.has(pf.target)) {
        return { ok: false, message: `struct "${s.name}" pointerField[${String(j)}] references unknown target struct "${pf.target}"` };
      }
      seenPtrOffsets.add(pf.offset);
    }
    const seenIntKeys = new Set<string>();
    for (let j = 0; j < s.intFields.length; j++) {
      const inf = s.intFields[j]!;
      if (inf.width !== 1 && inf.width !== 2 && inf.width !== 4) {
        return { ok: false, message: `struct "${s.name}" intField[${String(j)}] width must be 1, 2, or 4` };
      }
      if (!Number.isSafeInteger(inf.offset) || inf.offset < 0 || inf.offset > s.size - inf.width) {
        return {
          ok: false,
          message: `struct "${s.name}" intField[${String(j)}] offset ${String(inf.offset)} + ${String(inf.width)} exceeds size ${String(s.size)}`,
        };
      }
      const maxVal = inf.width === 1 ? 0xff : inf.width === 2 ? 0xffff : U32_MAX;
      if (
        !Number.isSafeInteger(inf.lo) ||
        !Number.isSafeInteger(inf.hi) ||
        inf.lo < 0 ||
        inf.hi < inf.lo ||
        inf.hi > maxVal
      ) {
        return {
          ok: false,
          message: `struct "${s.name}" intField[${String(j)}] bounds [${String(inf.lo)}, ${String(inf.hi)}] invalid for width ${String(inf.width)}`,
        };
      }
      const key = String(inf.offset) + ":" + String(inf.width);
      if (seenIntKeys.has(key)) {
        return { ok: false, message: `struct "${s.name}" has duplicate intField at offset ${String(inf.offset)} width ${String(inf.width)}` };
      }
      if (inf.width === ptrWidth && seenPtrOffsets.has(inf.offset)) {
        return { ok: false, message: `struct "${s.name}" offset ${String(inf.offset)} cannot be both a pointerField and an intField` };
      }
      seenIntKeys.add(key);
    }
  }
  const seenParams = new Set<number>();
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    if (!Number.isSafeInteger(p.param) || p.param < 0 || p.param >= 256) {
      return { ok: false, message: `param binding ${String(i)} has invalid param index ${String(p.param)}` };
    }
    if (seenParams.has(p.param)) {
      return { ok: false, message: `duplicate struct binding for param ${String(p.param)}` };
    }
    if (!byName.has(p.struct)) {
      return { ok: false, message: `param ${String(p.param)} references unknown struct "${p.struct}"` };
    }
    seenParams.add(p.param);
  }
  return { ok: true, bounds: spec };
}

export function parseWasmStructBoundsJson(
  text: string,
  allow64: boolean = false,
): { ok: true; bounds: WasmStructBoundsSpec } | { ok: false; message: string } {
  const doc = parseJson(text);
  if (doc.ok === false) {
    return { ok: false, message: `invalid struct-bounds JSON: ${doc.message}` };
  }
  const root = asObj(doc.value);
  if (root === null) {
    return { ok: false, message: 'struct-bounds JSON must be an object { "params": [...], "structs": [...] }' };
  }
  for (let i = 0; i < root.keys.length; i++) {
    const k = root.keys[i] as string;
    if (k !== "params" && k !== "structs") {
      return { ok: false, message: `unexpected key "${k}" in struct-bounds JSON` };
    }
  }
  const rawParams = asArr(objGet(root, "params"));
  const rawStructs = asArr(objGet(root, "structs"));
  if (rawParams === null || rawStructs === null) {
    return { ok: false, message: 'struct-bounds JSON requires "params" and "structs" arrays' };
  }
  const params: WasmParamStructBinding[] = [];
  for (let i = 0; i < rawParams.length; i++) {
    const entry = asObj(rawParams[i] ?? null);
    if (entry === null) {
      return { ok: false, message: `struct-bounds params[${String(i)}] must be an object` };
    }
    for (let k = 0; k < entry.keys.length; k++) {
      const key = entry.keys[k] as string;
      if (key !== "param" && key !== "struct") {
        return { ok: false, message: `unexpected key "${key}" in struct-bounds params[${String(i)}]` };
      }
    }
    const paramIdx = asSafeInt(objGet(entry, "param"));
    const structName = asString(objGet(entry, "struct"));
    if (paramIdx === null || structName === null) {
      return { ok: false, message: `struct-bounds params[${String(i)}] requires { param, struct }` };
    }
    params.push({ param: paramIdx, struct: structName });
  }
  const structs: WasmStructTypeSpec[] = [];
  for (let i = 0; i < rawStructs.length; i++) {
    const entry = asObj(rawStructs[i] ?? null);
    if (entry === null) {
      return { ok: false, message: `struct-bounds structs[${String(i)}] must be an object` };
    }
    for (let k = 0; k < entry.keys.length; k++) {
      const key = entry.keys[k] as string;
      if (key !== "name" && key !== "size" && key !== "access" && key !== "pointerFields" && key !== "intFields") {
        return { ok: false, message: `unexpected key "${key}" in struct-bounds structs[${String(i)}]` };
      }
    }
    const name = asString(objGet(entry, "name"));
    const size = asSafeInt(objGet(entry, "size"));
    const hasAccessKey = entry.keys.indexOf("access") >= 0;
    const rawAccess = objGet(entry, "access");
    const access = !hasAccessKey ? "read_write" : asString(rawAccess);
    if (name === null || size === null || (access !== "read" && access !== "read_write")) {
      return {
        ok: false,
        message: `struct-bounds structs[${String(i)}] requires { name, size, access?: "read" | "read_write" }`,
      };
    }
    const pointerFields: WasmStructPointerField[] = [];
    if (entry.keys.indexOf("pointerFields") >= 0) {
      const arr = asArr(objGet(entry, "pointerFields"));
      if (arr === null) {
        return { ok: false, message: `struct "${name}" pointerFields must be an array` };
      }
      for (let j = 0; j < arr.length; j++) {
        const pf = asObj(arr[j] ?? null);
        if (pf === null) {
          return { ok: false, message: `struct "${name}" pointerFields[${String(j)}] must be an object` };
        }
        for (let k = 0; k < pf.keys.length; k++) {
          const key = pf.keys[k] as string;
          if (key !== "offset" && key !== "target") {
            return { ok: false, message: `unexpected key "${key}" in struct "${name}" pointerFields[${String(j)}]` };
          }
        }
        const offset = asSafeInt(objGet(pf, "offset"));
        const target = asString(objGet(pf, "target"));
        if (offset === null || target === null) {
          return { ok: false, message: `struct "${name}" pointerFields[${String(j)}] requires { offset, target }` };
        }
        pointerFields.push({ offset, target });
      }
    }
    const intFields: WasmStructIntField[] = [];
    if (entry.keys.indexOf("intFields") >= 0) {
      const arr = asArr(objGet(entry, "intFields"));
      if (arr === null) {
        return { ok: false, message: `struct "${name}" intFields must be an array` };
      }
      for (let j = 0; j < arr.length; j++) {
        const inf = asObj(arr[j] ?? null);
        if (inf === null) {
          return { ok: false, message: `struct "${name}" intFields[${String(j)}] must be an object` };
        }
        for (let k = 0; k < inf.keys.length; k++) {
          const key = inf.keys[k] as string;
          if (key !== "offset" && key !== "width" && key !== "lo" && key !== "hi") {
            return { ok: false, message: `unexpected key "${key}" in struct "${name}" intFields[${String(j)}]` };
          }
        }
        const offset = asSafeInt(objGet(inf, "offset"));
        const width = asSafeInt(objGet(inf, "width"));
        const lo = asSafeInt(objGet(inf, "lo"));
        const hi = asSafeInt(objGet(inf, "hi"));
        if (offset === null || (width !== 1 && width !== 2 && width !== 4) || lo === null || hi === null) {
          return {
            ok: false,
            message: `struct "${name}" intFields[${String(j)}] requires { offset, width: 1|2|4, lo, hi }`,
          };
        }
        intFields.push({ offset, width, lo, hi });
      }
    }
    structs.push({ name, size, access, pointerFields, intFields });
  }
  return validateWasmStructBoundsStructure({ params, structs }, allow64);
}

function validateSubRegions(
  regions: readonly WasmMemorySubRegion[] | undefined,
  memBytesOrList: number | readonly WasmMemoryBound[],
  allow64: boolean = false,
): { ok: true; regions: readonly WasmMemorySubRegion[] } | { ok: false; code: string; message: string } {
  if (regions === undefined || regions.length === 0) {
    return { ok: true, regions: [] };
  }
  const structural = validateSubRegionsStructure(regions, allow64);
  if (structural.ok === false) {
    return { ok: false, code: "invalid-memory-region", message: structural.message };
  }
  const sorted = structural.regions;
  for (let i = 0; i < sorted.length; i++) {
    const r = sorted[i]!;
    const mi = r.memIdx ?? 0;
    let memBytes: number;
    if (typeof memBytesOrList === "number") {
      if (mi !== 0) {
        return {
          ok: false,
          code: "invalid-memory-region",
          message: `linear-memory sub-region "${r.name}" targets memory ${String(mi)}, which is not declared`,
        };
      }
      memBytes = memBytesOrList;
    } else {
      const m = memBytesOrList[mi];
      if (m === undefined) {
        return {
          ok: false,
          code: "invalid-memory-region",
          message: `linear-memory sub-region "${r.name}" targets memory ${String(mi)}, which is not declared`,
        };
      }
      memBytes = m.minBytes;
    }
    if (r.size > memBytes || r.base > memBytes - r.size) {
      return {
        ok: false,
        code: "invalid-memory-region",
        message: `invalid linear-memory sub-region "${r.name}" [${String(r.base)}, +${String(r.size)}) for ${String(memBytes)}-byte memory ${String(mi)}`,
      };
    }
  }
  return { ok: true, regions: sorted };
}

function checkSubRegionRange(
  lo: number,
  hi: number,
  accessKind: WasmMemoryAccessKind,
  subRegions: readonly WasmMemorySubRegion[],
  insn: WasmInsn,
  memIdx: number = 0,
  allowReadOnlyMem1: boolean = false,
): Failure | null {
  if (subRegions.length === 0) return null;
  const isAtomic =
    accessKind === "atomic_read" ||
    accessKind === "atomic_write" ||
    accessKind === "atomic_rmw" ||
    accessKind === "atomic_wait_notify";
  const isWrite = accessKind === "write" || accessKind === "atomic_write" || accessKind === "atomic_rmw";
  let hasAnyForMem = false;
  for (let i = 0; i < subRegions.length; i++) {
    const r = subRegions[i]!;
    if ((r.memIdx ?? 0) !== memIdx) continue;
    hasAnyForMem = true;
    if (lo >= r.base && lo < r.base + r.size && hi <= r.base + r.size) {
      if (r.access === "atomic_only" && !isAtomic) {
        return {
          code: "memory-region-violation",
          message: `${insn.mnemonic} performs non-atomic access to atomic_only linear-memory sub-region "${r.name}" [${String(r.base)}, ${String(r.base + r.size)})`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "memory-regions",
        };
      }
      if (isWrite && r.access === "read") {
        return {
          code: "memory-region-violation",
          message: `${insn.mnemonic} writes to read-only linear-memory sub-region "${r.name}" [${String(r.base)}, ${String(r.base + r.size)})`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "memory-regions",
        };
      }
      return null;
    }
  }
  if (!hasAnyForMem && memIdx === 1 && allowReadOnlyMem1 && (accessKind === "read" || accessKind === "atomic_read")) {
    return null;
  }
  return {
    code: "memory-region-violation",
    message: `${insn.mnemonic} access [${String(lo)}, ${String(hi)}) on memory ${String(memIdx)} is outside all declared linear-memory sub-regions`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    invariant: "memory-regions",
  };
}

function maxPossibleMemBytes(mem0: WasmMemoryBound, allowMemoryGrow: boolean): number {
  if (!allowMemoryGrow && mem0.canGrowExternally !== true) return mem0.minBytes;
  if (!mem0.hasExplicitMax || mem0.maxPages > WASM64_SAFE_MAX_PAGES) return Number.MAX_SAFE_INTEGER;
  const maxB = mem0.maxPages * WASM_PAGE_BYTES;
  return maxB > mem0.minBytes ? maxB : mem0.minBytes;
}

function calleeMayWriteMemory(callee: WasmCalleeSpec): boolean {
  if (callee.writesMemory === true) return true;
  if (callee.maxGrowPages !== undefined && callee.maxGrowPages > 0) return true;
  if (callee.isImport === true) {
    if (callee.browserHostImport !== undefined) {
      return (
        (callee.browserHostImport.memoryEffect !== "none" &&
          callee.browserHostImport.memoryEffect !== "read_declared") ||
        callee.browserHostImport.reentry !== "none"
      );
    }
    return (
      callee.wasiImport !== "proc_exit" &&
      callee.wasiImport !== "fd_close" &&
      callee.wasiImport !== "sched_yield" &&
      callee.wasiImport !== "fd_filestat_set_size" &&
      callee.wasiImport !== "fd_sync" &&
      callee.wasiImport !== "fd_datasync" &&
      callee.wasiImport !== "path_create_directory" &&
      callee.wasiImport !== "path_unlink_file" &&
      callee.wasiImport !== "path_remove_directory" &&
      callee.wasiImport !== "path_rename"
    );
  }
  if (callee.writesMemory === undefined) {
    return !callee.pure;
  }
  return false;
}

function propagateCalleeEffects(calleeMap: Map<number, WasmCalleeSpec>): void {
  const revAdj = new Map<number, number[]>();
  const pureQueue: number[] = [];
  const writeQueue: number[] = [];
  const impureSet = new Set<number>();
  const writeSet = new Set<number>();

  for (const [fnIdx, spec] of calleeMap.entries()) {
    if (!spec.pure) {
      impureSet.add(fnIdx);
      pureQueue.push(fnIdx);
    }
    if (calleeMayWriteMemory(spec)) {
      writeSet.add(fnIdx);
      writeQueue.push(fnIdx);
    }
    for (let j = 0; j < spec.calls.length; j++) {
      const target = spec.calls[j] as number;
      if (!calleeMap.has(target)) {
        if (!impureSet.has(fnIdx)) {
          impureSet.add(fnIdx);
          pureQueue.push(fnIdx);
        }
        if (!writeSet.has(fnIdx)) {
          writeSet.add(fnIdx);
          writeQueue.push(fnIdx);
        }
        continue;
      }
      let callers = revAdj.get(target);
      if (callers === undefined) {
        callers = [];
        revAdj.set(target, callers);
      }
      callers.push(fnIdx);
    }
  }

  for (let qi = 0; qi < pureQueue.length; qi++) {
    const u = pureQueue[qi] as number;
    const callers = revAdj.get(u);
    if (callers === undefined) continue;
    for (let ci = 0; ci < callers.length; ci++) {
      const v = callers[ci] as number;
      if (!impureSet.has(v)) {
        impureSet.add(v);
        pureQueue.push(v);
      }
    }
  }
  for (let qi = 0; qi < writeQueue.length; qi++) {
    const u = writeQueue[qi] as number;
    const callers = revAdj.get(u);
    if (callers === undefined) continue;
    for (let ci = 0; ci < callers.length; ci++) {
      const v = callers[ci] as number;
      if (!writeSet.has(v)) {
        writeSet.add(v);
        writeQueue.push(v);
      }
    }
  }

  for (const [fnIdx, spec] of calleeMap.entries()) {
    const nextPure = !impureSet.has(fnIdx);
    const nextWrites = writeSet.has(fnIdx);
    if (spec.pure !== nextPure || spec.writesMemory !== nextWrites) {
      calleeMap.set(fnIdx, { ...spec, pure: nextPure, writesMemory: nextWrites });
    }
  }
}

function checkMemoryAccess(
  addr: AbsVal,
  memOffset: number,
  width: number,
  memBytes: number,
  maxInputBytes: number,
  insn: WasmInsn,
  accessKind: WasmMemoryAccessKind,
  subRegions: readonly WasmMemorySubRegion[] = [],
  memOffsetHi: number = 0,
  isMemory64: boolean = false,
  lenLo: number = 0,
  subRegionMemBytes: number = memBytes,
  memIdx: number = 0,
  allowReadOnlyMem1: boolean = false,
  lenLoByBuf: readonly number[] | null = null,
  maxLenByBuf: readonly number[] | null = null,
  ptrRegionByBuf: readonly (WasmMemorySubRegion | null)[] | null = null,
): Failure | null {
  if (addr.kind === "ref") {
    return {
      code: "opaque-ref-memory-access",
      message: `${insn.mnemonic} cannot dereference an opaque reference value as linear memory`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "type-safety",
    };
  }
  const offHi = memOffsetHi >>> 0;
  if (!isMemory64 && offHi !== 0) {
    return {
      code: "memory-wrap-unsafe",
      message: `memory offset (hi=0x${offHi.toString(16)}, lo=0x${(memOffset >>> 0).toString(16)}) at ${insn.mnemonic} exceeds 32-bit linear memory`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (offHi > SAFE_U64_MAX_HI32) {
    return {
      code: "memory-wrap-unsafe",
      message: `memory offset (hi=0x${offHi.toString(16)}, lo=0x${(memOffset >>> 0).toString(16)}) at ${insn.mnemonic} exceeds exact safe-u64 range`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (memOffset < 0 || memOffset > U32_MAX) {
    return {
      code: "memory-wrap-unsafe",
      message: `memory offset ${String(memOffset)} at ${insn.mnemonic} is outside valid range`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  const effectiveOffset = isMemory64 ? offHi * 4294967296 + (memOffset >>> 0) : memOffset;
  if (!Number.isSafeInteger(effectiveOffset) || effectiveOffset < 0) {
    return {
      code: "memory-wrap-unsafe",
      message: `memory offset (hi=0x${offHi.toString(16)}, lo=0x${(memOffset >>> 0).toString(16)}) at ${insn.mnemonic} is outside exact safe integer range`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  // Overflow-free subtraction check against `memBytes`.
  // In 32-bit linear memory (up to 65,536 pages = 2^32 bytes), the exclusive end `ea + width`
  // may equal `2^32` (`U32_MAX + 1`) while the final accessed byte remains `<= U32_MAX`.
  const maxEnd32 = U32_MAX + 1;
  if (!isMemory64 && effectiveOffset + width > maxEnd32) {
    return {
      code: "memory-wrap-unsafe",
      message: `memory offset ${String(effectiveOffset)} + width ${String(width)} exceeds linear memory (${String(memBytes)} bytes) or wraps 32 bits`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (width > memBytes || effectiveOffset > memBytes - width) {
    return {
      code: isMemory64 ? "memory-out-of-bounds" : "memory-wrap-unsafe",
      message: `memory offset ${String(effectiveOffset)} + width ${String(width)} exceeds linear memory (${String(memBytes)} bytes)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  const addrRoom = memBytes - width - effectiveOffset;
  const maxAddrBound = isMemory64 ? SAFE_U64_MAX : maxEnd32;

  if (addr.kind === "struct_ptr") {
    if (memIdx !== 0) {
      return {
        code: "memory-out-of-bounds",
        message: `${insn.mnemonic} cannot dereference memory-0 struct pointer "${addr.structName ?? "<unknown>"}" on memory ${String(memIdx)}`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    const structSize = addr.structSize ?? 0;
    const structName = addr.structName ?? "<unknown>";
    const structAccess = addr.structAccess ?? "read";
    const isWriteAccess =
      accessKind === "write" ||
      accessKind === "atomic_write" ||
      accessKind === "atomic_rmw" ||
      accessKind === "atomic_wait_notify";
    if (isWriteAccess && structAccess !== "read_write") {
      return {
        code: "memory-region-violation",
        message: `${insn.mnemonic} writes through read-only struct "${structName}"`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-regions",
      };
    }
    if (!isMemory64 && addr.hi + effectiveOffset + width > U32_MAX) {
      return {
        code: "memory-wrap-unsafe",
        message: `struct "${structName}" access upper bound ${String(addr.hi)} + offset ${String(effectiveOffset)} + width ${String(width)} can wrap 32 bits`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    if (
      addr.lo >= 0 &&
      addr.hi >= addr.lo &&
      width <= structSize &&
      effectiveOffset <= structSize - width &&
      addr.hi <= structSize - width - effectiveOffset &&
      effectiveOffset <= maxAddrBound - width &&
      addr.hi <= maxAddrBound - width - effectiveOffset
    ) {
      if (subRegions.length > 0) {
        return checkSubRegionRange(0, subRegionMemBytes, accessKind, subRegions, insn, memIdx, allowReadOnlyMem1);
      }
      return null;
    }
    return {
      code: "memory-out-of-bounds",
      message: `memory access ${insn.mnemonic} (width ${String(width)}, offset ${String(effectiveOffset)}, base upper ${String(addr.hi)}) exceeds assumed struct "${structName}" bounds (${String(structSize)} bytes)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }

  if (addr.kind === "ptr") {
    if (memIdx !== 0) {
      return {
        code: "memory-out-of-bounds",
        message: `${insn.mnemonic} cannot use memory-0 entry ABI pointer on memory ${String(memIdx)}`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    const bufId = addr.bufId ?? 0;
    const effLenLo = lenLoByBuf !== null ? (lenLoByBuf[bufId] ?? 0) : lenLo;
    const effMaxLen = maxLenByBuf !== null ? (maxLenByBuf[bufId] ?? maxInputBytes) : maxInputBytes;
    const bufRegion = ptrRegionByBuf !== null ? (ptrRegionByBuf[bufId] ?? null) : null;
    const withinByRel = addr.maxMinusLen !== null && addr.maxMinusLen <= -(effectiveOffset + width);
    const withinByLenLo = effLenLo >= effectiveOffset + width && addr.hi <= effLenLo - effectiveOffset - width;
    if (withinByRel || withinByLenLo) {
      if (
        effectiveOffset <= maxAddrBound - width &&
        addr.hi <= maxAddrBound - width - effectiveOffset &&
        effMaxLen <= memBytes
      ) {
        if (subRegions.length > 0) {
          if (bufRegion !== null) {
            return checkSubRegionRange(
              bufRegion.base,
              bufRegion.base + bufRegion.size,
              accessKind,
              subRegions,
              insn,
              memIdx,
              allowReadOnlyMem1,
            );
          }
          // An unpinned `(ptr, len)` parameter can start anywhere in `[0, subRegionMemBytes)`, so it is
          // only contained in a declared sub-region when one sub-region covers all of `[0, subRegionMemBytes)`.
          return checkSubRegionRange(0, subRegionMemBytes, accessKind, subRegions, insn, memIdx, allowReadOnlyMem1);
        }
        return null;
      }
    }
    return {
      code: "memory-out-of-bounds",
      message: `memory access ${insn.mnemonic} (width ${String(width)}, offset ${String(effectiveOffset)}) is not proven within [ptr, ptr + len)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }

  if (addr.kind === "int" || addr.kind === "len") {
    if (!isMemory64 && addr.hi + effectiveOffset + width > maxEnd32) {
      return {
        code: "memory-wrap-unsafe",
        message: `address upper bound ${String(addr.hi)} + offset ${String(effectiveOffset)} + width ${String(width)} can wrap 32 bits`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    if (addr.hi <= addrRoom) {
      const startAddr = addr.lo + effectiveOffset;
      const endAddr = addr.hi + effectiveOffset + width;
      return checkSubRegionRange(startAddr, endAddr, accessKind, subRegions, insn, memIdx, allowReadOnlyMem1);
    }
    return {
      code: "memory-out-of-bounds",
      message: `memory access ${insn.mnemonic} (base upper ${String(addr.hi)}, offset ${String(effectiveOffset)}, width ${String(width)}) exceeds linear memory ${String(memIdx)} (${String(memBytes)} bytes)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }

  return {
    code: "memory-out-of-bounds",
    message: `memory access ${insn.mnemonic} uses an unbounded or potentially wrapped address`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    invariant: "memory-bounds",
  };
}

function checkBulkMemoryRange(
  base: AbsVal,
  count: AbsVal,
  memBytes: number,
  maxInputBytes: number,
  insn: WasmInsn,
  accessKind: WasmMemoryAccessKind,
  subRegions: readonly WasmMemorySubRegion[] = [],
  isMemory64: boolean = false,
  subRegionMemBytes: number = memBytes,
  memIdx: number = 0,
  allowReadOnlyMem1: boolean = false,
  lenLoByBuf: readonly number[] | null = null,
  maxLenByBuf: readonly number[] | null = null,
  ptrRegionByBuf: readonly (WasmMemorySubRegion | null)[] | null = null,
): Failure | null {
  if (base.kind === "ref" || count.kind === "ref") {
    return {
      code: "opaque-ref-memory-access",
      message: `${insn.mnemonic} cannot use an opaque reference value as a linear memory operand`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "type-safety",
    };
  }
  if (count.kind !== "int" && count.kind !== "len") {
    return {
      code: "memory-out-of-bounds",
      message: `${insn.mnemonic} length must be a non-pointer value with a proven upper bound`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (count.lo < 0 || count.hi < count.lo) {
    return {
      code: "memory-out-of-bounds",
      message: `${insn.mnemonic} length bound is invalid`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  const maxEnd32 = U32_MAX + 1;
  const maxAddrBound = isMemory64 ? SAFE_U64_MAX : maxEnd32;
  if (base.kind === "struct_ptr") {
    if (memIdx !== 0) {
      return {
        code: "memory-out-of-bounds",
        message: `${insn.mnemonic} cannot use memory-0 struct pointer "${base.structName ?? "<unknown>"}" on memory ${String(memIdx)}`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    const structSize = base.structSize ?? 0;
    const structName = base.structName ?? "<unknown>";
    const structAccess = base.structAccess ?? "read";
    if (accessKind === "write" && structAccess !== "read_write") {
      return {
        code: "memory-region-violation",
        message: `${insn.mnemonic} writes through read-only struct "${structName}"`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-regions",
      };
    }
    if (!isMemory64 && base.hi + count.hi > U32_MAX) {
      return {
        code: "memory-wrap-unsafe",
        message: `${insn.mnemonic} struct "${structName}" range upper bound (${String(base.hi)} + ${String(count.hi)}) can wrap 32 bits`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    if (count.hi <= structSize && base.hi <= structSize - count.hi && count.hi <= maxAddrBound - base.hi) {
      if (subRegions.length > 0) {
        return checkSubRegionRange(0, subRegionMemBytes, accessKind, subRegions, insn, memIdx, allowReadOnlyMem1);
      }
      return null;
    }
    return {
      code: "memory-out-of-bounds",
      message: `${insn.mnemonic} range exceeds assumed struct "${structName}" bounds (${String(structSize)} bytes)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (base.kind === "ptr") {
    if (memIdx !== 0) {
      return {
        code: "memory-out-of-bounds",
        message: `${insn.mnemonic} cannot use memory-0 entry ABI pointer on memory ${String(memIdx)}`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    const bufId = base.bufId ?? 0;
    const effLenLo = lenLoByBuf !== null ? (lenLoByBuf[bufId] ?? 0) : 0;
    const effMaxLen = maxLenByBuf !== null ? (maxLenByBuf[bufId] ?? maxInputBytes) : maxInputBytes;
    const bufRegion = ptrRegionByBuf !== null ? (ptrRegionByBuf[bufId] ?? null) : null;
    const checkPtrSubRegion = (): Failure | null => {
      if (subRegions.length === 0) return null;
      if (bufRegion !== null) {
        return checkSubRegionRange(
          bufRegion.base,
          bufRegion.base + bufRegion.size,
          accessKind,
          subRegions,
          insn,
          memIdx,
          allowReadOnlyMem1,
        );
      }
      return checkSubRegionRange(0, subRegionMemBytes, accessKind, subRegions, insn, memIdx, allowReadOnlyMem1);
    };
    const countRel = getMaxMinusLenForBuf(count, bufId);
    if (base.lo === 0 && base.hi === 0 && countRel !== null && countRel <= 0 && effMaxLen <= memBytes) {
      return checkPtrSubRegion();
    }
    if (
      base.ptrOffMeta !== undefined &&
      base.ptrOffMeta !== null &&
      count.subFromLenMeta !== undefined &&
      count.subFromLenMeta !== null &&
      base.ptrOffMeta.offLocal === count.subFromLenMeta.subLocal &&
      base.ptrOffMeta.offVer === count.subFromLenMeta.subVer &&
      base.ptrOffMeta.offConst <= count.subFromLenMeta.subOffset &&
      (count.subFromLenMeta.lenBufIds !== undefined
        ? count.subFromLenMeta.lenBufIds.indexOf(bufId) >= 0
        : bufId === 0) &&
      effMaxLen <= memBytes
    ) {
      return checkPtrSubRegion();
    }
    if (
      base.maxMinusLen !== null &&
      base.maxMinusLen + count.hi <= 0 &&
      count.hi <= maxAddrBound - base.hi &&
      effMaxLen <= memBytes
    ) {
      return checkPtrSubRegion();
    }
    if (
      effLenLo > 0 &&
      count.hi <= effLenLo &&
      base.hi <= effLenLo - count.hi &&
      count.hi <= maxAddrBound - base.hi &&
      effMaxLen <= memBytes
    ) {
      return checkPtrSubRegion();
    }
    return {
      code: "memory-out-of-bounds",
      message: `${insn.mnemonic} pointer range is not proven within [ptr, ptr + len)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (base.kind === "int" || base.kind === "len") {
    if (base.lo < 0 || base.hi < base.lo) {
      return {
        code: "memory-out-of-bounds",
        message: `${insn.mnemonic} base address bound is invalid`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    if (!isMemory64 && base.hi + count.hi > maxEnd32) {
      return {
        code: "memory-wrap-unsafe",
        message: `${insn.mnemonic} range upper bound (${String(base.hi)} + ${String(count.hi)}) can wrap 32 bits`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    if (count.hi <= memBytes && base.hi <= memBytes - count.hi) {
      const startAddr = base.lo;
      const endAddr = base.hi + count.hi;
      return checkSubRegionRange(startAddr, endAddr, accessKind, subRegions, insn, memIdx, allowReadOnlyMem1);
    }
  }
  return {
    code: "memory-out-of-bounds",
    message: `${insn.mnemonic} range is not proven within linear memory ${String(memIdx)} (${String(memBytes)} bytes)`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    invariant: "memory-bounds",
  };
}

function checkWasiMemoryAccess(
  name: WasiKnownFunction,
  args: readonly AbsVal[],
  mem0: WasmMemoryBound | undefined,
  maxInputBytes: number,
  allowMemoryGrow: boolean,
  insn: WasmInsn,
  subRegions: readonly WasmMemorySubRegion[],
  _isMemory64: boolean = false,
): Failure | null {
  if (subRegions.length === 0) return null;
  if (
    name === "proc_exit" ||
    name === "fd_close" ||
    name === "sched_yield" ||
    name === "fd_filestat_set_size" ||
    name === "fd_sync" ||
    name === "fd_datasync"
  ) {
    return null;
  }
  if (mem0 === undefined) {
    return {
      code: "wasm-unknown-memory",
      message: `WASI ${name} requires linear memory 0`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  // WASI preview1 (`wasi_snapshot_preview1`) pointers and sizes are 32-bit unsigned offsets
  // even on `wasm64-wasi`, so enforce 32-bit non-wrapping bounds in addition to `mem0` size.
  const memBytes = mem0.minBytes;
  const maxMemBytes = maxPossibleMemBytes(mem0, allowMemoryGrow);

  const checkFixed = (ptrIdx: number, width: number, isWrite: boolean): Failure | null => {
    const ptr = args[ptrIdx] ?? makeTop();
    return checkMemoryAccess(
      ptr,
      0,
      width,
      memBytes,
      maxInputBytes,
      insn,
      isWrite ? "write" : "read",
      subRegions,
      0,
      false,
      0,
      maxMemBytes,
    );
  };

  const checkRange = (ptrIdx: number, lenIdx: number, isWrite: boolean): Failure | null => {
    const ptr = args[ptrIdx] ?? makeTop();
    const len = args[lenIdx] ?? makeTop();
    return checkBulkMemoryRange(
      ptr,
      len,
      memBytes,
      maxInputBytes,
      insn,
      isWrite ? "write" : "read",
      subRegions,
      false,
      maxMemBytes,
    );
  };

  const checkUnboundedWrite = (ptrIdx: number): Failure | null => {
    const ptr = args[ptrIdx] ?? makeTop();
    if (ptr.kind === "ref") {
      return {
        code: "opaque-ref-memory-access",
        message: `WASI ${name} cannot dereference an opaque reference value as linear memory`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "type-safety",
      };
    }
    if (ptr.kind === "int" || ptr.kind === "len") {
      if (ptr.hi > memBytes || ptr.lo >= maxMemBytes) {
        return {
          code: "memory-out-of-bounds",
          message: `WASI ${name} destination pointer is not proven within linear memory (${String(memBytes)} bytes)`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "memory-bounds",
        };
      }
      return checkSubRegionRange(ptr.lo, maxMemBytes, "write", subRegions, insn);
    }
    return checkSubRegionRange(0, maxMemBytes, "write", subRegions, insn);
  };

  const checkIovecs = (iovsPtrIdx: number, iovsLenIdx: number, isWriteBuffers: boolean): Failure | null => {
    const iovsPtr = args[iovsPtrIdx] ?? makeTop();
    const iovsLen = args[iovsLenIdx] ?? makeTop();
    if (iovsLen.kind === "ref") {
      return {
        code: "opaque-ref-memory-access",
        message: `WASI ${name} cannot use an opaque reference value as an iovec count`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "type-safety",
      };
    }
    if (iovsLen.kind !== "int" && iovsLen.kind !== "len") {
      return {
        code: "memory-out-of-bounds",
        message: `WASI ${name} iovec count is unbounded`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    if (iovsLen.hi * 8 > U32_MAX) {
      return {
        code: "memory-wrap-unsafe",
        message: `WASI ${name} iovec table byte length can wrap 32 bits`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    const tableErr = checkBulkMemoryRange(
      iovsPtr,
      makeInt(iovsLen.lo * 8, iovsLen.hi * 8),
      memBytes,
      maxInputBytes,
      insn,
      "read",
      subRegions,
      false,
      maxMemBytes,
    );
    if (tableErr !== null) return tableErr;
    if (!(iovsLen.kind === "int" && iovsLen.lo === 0 && iovsLen.hi === 0)) {
      return checkSubRegionRange(0, maxMemBytes, isWriteBuffers ? "write" : "read", subRegions, insn);
    }
    return null;
  };

  const checkPollOneoff = (): Failure | null => {
    const inPtr = args[0] ?? makeTop();
    const outPtr = args[1] ?? makeTop();
    const nsubs = args[2] ?? makeTop();
    if (nsubs.kind === "ref") {
      return {
        code: "opaque-ref-memory-access",
        message: `WASI ${name} cannot use an opaque reference value as subscription count`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "type-safety",
      };
    }
    if (nsubs.kind !== "int" && nsubs.kind !== "len") {
      return {
        code: "memory-out-of-bounds",
        message: `WASI ${name} subscription count is unbounded`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    if (nsubs.hi * 48 > U32_MAX) {
      return {
        code: "memory-wrap-unsafe",
        message: `WASI ${name} subscription table byte length can wrap 32 bits`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    const inErr = checkBulkMemoryRange(
      inPtr,
      makeInt(nsubs.lo * 48, nsubs.hi * 48),
      memBytes,
      maxInputBytes,
      insn,
      "read",
      subRegions,
      false,
      maxMemBytes,
    );
    if (inErr !== null) return inErr;
    const outErr = checkBulkMemoryRange(
      outPtr,
      makeInt(nsubs.lo * 32, nsubs.hi * 32),
      memBytes,
      maxInputBytes,
      insn,
      "write",
      subRegions,
      false,
      maxMemBytes,
    );
    if (outErr !== null) return outErr;
    return checkFixed(3, 4, true);
  };

  switch (name) {
    case "args_sizes_get":
    case "environ_sizes_get":
      return checkFixed(0, 4, true) ?? checkFixed(1, 4, true);
    case "args_get":
    case "environ_get":
      return checkUnboundedWrite(0) ?? checkUnboundedWrite(1);
    case "clock_res_get":
      return checkFixed(1, 8, true);
    case "clock_time_get":
      return checkFixed(2, 8, true);
    case "fd_fdstat_get":
      return checkFixed(1, 24, true);
    case "fd_filestat_get":
      return checkFixed(1, 64, true);
    case "fd_pread":
      return checkIovecs(1, 2, true) ?? checkFixed(4, 4, true);
    case "fd_prestat_get":
      return checkFixed(1, 8, true);
    case "fd_prestat_dir_name":
      return checkRange(1, 2, true);
    case "fd_read":
      return checkIovecs(1, 2, true) ?? checkFixed(3, 4, true);
    case "fd_readdir":
      return checkRange(1, 2, true) ?? checkFixed(4, 4, true);
    case "fd_seek":
      return checkFixed(3, 8, true);
    case "fd_tell":
      return checkFixed(1, 8, true);
    case "fd_write":
      return checkIovecs(1, 2, false) ?? checkFixed(3, 4, true);
    case "path_filestat_get":
      return checkRange(2, 3, false) ?? checkFixed(4, 64, true);
    case "path_open":
      return checkRange(2, 3, false) ?? checkFixed(8, 4, true);
    case "random_get":
      return checkRange(0, 1, true);
    case "path_create_directory":
    case "path_unlink_file":
    case "path_remove_directory":
      return checkRange(1, 2, false);
    case "path_rename":
      return checkRange(1, 2, false) ?? checkRange(4, 5, false);
    case "poll_oneoff":
      return checkPollOneoff();
    default: {
      const _exhaustive: never = name;
      return {
        code: "memory-region-violation",
        message: `WASI ${String(_exhaustive)} memory effects are not modeled for linear-memory sub-regions`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-regions",
      };
    }
  }
}

function checkBrowserHostImportMemory(
  spec: BrowserHostImportSpec,
  args: readonly AbsVal[],
  memories: readonly WasmMemoryBound[],
  maxInputBytes: number,
  allowMemoryGrow: boolean,
  insn: WasmInsn,
  subRegions: readonly WasmMemorySubRegion[],
  isMemory64: boolean = false,
  allowReadOnlyMem1: boolean = false,
): Failure | null {
  if (spec.memoryEffect === "none") return null;
  for (let i = 0; i < spec.declaredSpans.length; i++) {
    const sp = spec.declaredSpans[i]!;
    const memIdx = sp.memIdx ?? 0;
    const mem = memories[memIdx];
    if (mem === undefined) {
      return {
        code: "wasm-unknown-memory",
        message: `host import ${spec.module}.${spec.name} declares span on memory ${String(memIdx)}, which is absent`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "memory-bounds",
      };
    }
    const memBytes = mem.minBytes;
    const maxMemBytes = maxPossibleMemBytes(mem, allowMemoryGrow);
    const spanIs64 = mem.isMemory64 ?? isMemory64;
    const ptr = args[sp.ptrParam] ?? makeTop();
    const len = args[sp.lenParam] ?? makeTop();
    const err = checkBulkMemoryRange(
      ptr,
      len,
      memBytes,
      maxInputBytes,
      insn,
      sp.access === "write" ? "write" : "read",
      subRegions,
      spanIs64,
      maxMemBytes,
      memIdx,
      allowReadOnlyMem1,
    );
    if (err !== null) return err;
  }
  return null;
}

function checkImportedCalleeMemory(
  callee: WasmCalleeSpec,
  args: readonly AbsVal[],
  memories: readonly WasmMemoryBound[],
  maxInputBytes: number,
  allowMemoryGrow: boolean,
  insn: WasmInsn,
  subRegions: readonly WasmMemorySubRegion[],
  isMemory64: boolean = false,
  allowReadOnlyMem1: boolean = false,
): Failure | null {
  if (callee.isImport !== true) return null;
  if (callee.browserHostImport !== undefined) {
    return checkBrowserHostImportMemory(
      callee.browserHostImport,
      args,
      memories,
      maxInputBytes,
      allowMemoryGrow,
      insn,
      subRegions,
      isMemory64,
      allowReadOnlyMem1,
    );
  }
  if (subRegions.length === 0) return null;
  if (callee.wasiImport === undefined) {
    return {
      code: "memory-region-violation",
      message: `${insn.mnemonic} invokes unmodeled imported function ${String(callee.index)} whose memory accesses cannot be proven within linear-memory sub-regions`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-regions",
    };
  }
  return checkWasiMemoryAccess(
    callee.wasiImport,
    args,
    memories[0],
    maxInputBytes,
    allowMemoryGrow,
    insn,
    subRegions,
    isMemory64,
  );
}

/**
 * Checks whether one guard condition `(guardCmp, guardNegated, directCondLocal)` certifies
 * termination for induction local `v` moving with `sign` (`+1` or `-1`) and step `maxStep`.
 */
function guardCertifiesLocal(
  v: number,
  vWidth: 32 | 64,
  sign: number,
  maxStep: number,
  guardCmp: CmpMeta | null,
  guardNegated: boolean,
  directCondLocal: number,
  mutatedLocals: ReadonlySet<number>,
  lenLocalIdx: number,
  maxInputBytes: number,
  maxLoopUpperBound64: number,
  ptrMaxMemBytes: number,
  forbidNeGuard: boolean,
  entryLocals: readonly AbsVal[] | null,
  isTopExitGuard: boolean,
  insn: WasmInsn,
  lenLocalByBuf: readonly number[] | null = null,
  maxLenByBuf: readonly number[] | null = null,
): { ok: true; boundMax: number | null } | { ok: false; wrapFailure: Failure | null } {
  const is64 = vWidth === 64;
  const ev = entryLocals !== null ? entryLocals[v] : undefined;
  const isPtr = ev !== undefined && ev.kind === "ptr";
  const wrapMax = is64 ? SAFE_U64_MAX : U32_MAX;
  const signedMax = is64 ? SAFE_U64_MAX : I32_MAX;

  // On i64 loops, ALWAYS require a statically known, bounded initial counter value on entry
  // (`0 <= ev.lo <= ev.hi <= maxLoopUpperBound64`). Reject whenever the start is unknown (`top`).
  if (is64) {
    if (ev === undefined || (ev.kind !== "int" && ev.kind !== "len" && ev.kind !== "ptr") || ev.hi > maxLoopUpperBound64) {
      return { ok: false, wrapFailure: null };
    }
  }

  if (guardCmp === null && directCondLocal === v) {
    if (is64 || isPtr || forbidNeGuard) {
      // `br_if` / `if` conditions are always i32, never directly an i64/ptr/variable-step local.
      return { ok: false, wrapFailure: null };
    }
    if (sign === -1 && maxStep === 1 && !guardNegated) {
      const bm = ev !== undefined && (ev.kind === "int" || ev.kind === "len") ? ev.hi : null;
      return { ok: true, boundMax: bm };
    }
    if (sign === -1 && maxStep > 1) {
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `loop decrement step -${String(maxStep)} on local ${String(v)} with nonzero test can underflow past 0`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
    return { ok: false, wrapFailure: null };
  }
  if (guardCmp === null || guardCmp.width !== vWidth) {
    return { ok: false, wrapFailure: null };
  }

  // Handle `i32.eqz(v)` / `i64.eqz(v)` negated (i.e. `v != 0`) for step -1.
  if (guardCmp.op === 0x45) {
    if (isPtr || forbidNeGuard) {
      return { ok: false, wrapFailure: null };
    }
    if (guardCmp.lhsLocal === v && guardNegated && sign === -1 && maxStep > 1) {
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `loop decrement step -${String(maxStep)} on local ${String(v)} with nonzero test can underflow past 0`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
    if (guardCmp.lhsLocal === v && guardNegated && sign === -1 && maxStep === 1) {
      if (is64 && !isTopExitGuard && ev!.lo < 1) {
        return {
          ok: false,
          wrapFailure: {
            code: "loop-wrap-unsafe",
            message: `bottom-tested i64 countdown on local ${String(v)} can start at 0 and wrap to 2^64-1`,
            offset: insn.offset,
            bytesHex: insn.bytesHex,
            invariant: "bounded-loops",
          },
        };
      }
      const bm = ev !== undefined && (ev.kind === "int" || ev.kind === "len") ? ev.hi : null;
      return { ok: true, boundMax: bm };
    }
    return { ok: false, wrapFailure: null };
  }

  const op = guardNegated ? negateCmpOp(guardCmp.op) : guardCmp.op;
  const vOnLhs = guardCmp.lhsLocal === v;
  const vOnRhs = guardCmp.rhsLocal === v;
  if (!vOnLhs && !vOnRhs) {
    return { ok: false, wrapFailure: null };
  }

  let normOp = op;
  const boundConst = vOnLhs ? guardCmp.rhsConst : guardCmp.lhsConst;
  const boundIsLen = vOnLhs ? guardCmp.rhsIsLen : guardCmp.lhsIsLen;
  const boundLenBufIds = vOnLhs ? guardCmp.rhsLenBufIds : guardCmp.lhsLenBufIds;
  const boundLocal = vOnLhs ? guardCmp.rhsLocal : guardCmp.lhsLocal;
  const boundOffset = vOnLhs ? guardCmp.rhsOffset : guardCmp.lhsOffset;
  const vOffset = vOnLhs ? guardCmp.lhsOffset : guardCmp.rhsOffset;
  if (vOnRhs) {
    if (normOp === 0x48) normOp = 0x4a;
    else if (normOp === 0x4a) normOp = 0x48;
    else if (normOp === 0x49) normOp = 0x4b;
    else if (normOp === 0x4b) normOp = 0x49;
    else if (normOp === 0x4c) normOp = 0x4e;
    else if (normOp === 0x4e) normOp = 0x4c;
    else if (normOp === 0x4d) normOp = 0x4f;
    else if (normOp === 0x4f) normOp = 0x4d;
  }

  const boundMutated = boundConst === null && boundLocal >= 0 && mutatedLocals.has(boundLocal);
  if (boundMutated || boundOffset < 0 || vOffset < 0) {
    return { ok: false, wrapFailure: null };
  }

  // Single-base loop-carried pointer induction variable (`p` vs loop-invariant `end = ptr + ...` or `ptr`).
  if (isPtr) {
    if (ptrMaxMemBytes < 0 || boundLocal < 0 || entryLocals === null) {
      return { ok: false, wrapFailure: null };
    }
    const bv = entryLocals[boundLocal];
    if (bv === undefined || bv.kind !== "ptr" || bv.width !== vWidth) {
      return { ok: false, wrapFailure: null };
    }
    const ptrBoundMax = bv.hi <= wrapMax - boundOffset ? bv.hi + boundOffset : null;
    const ptrBoundMin = bv.lo + boundOffset;
    if (ptrBoundMax === null) {
      return { ok: false, wrapFailure: null };
    }
    const evNoWrap =
      ptrMaxMemBytes <= wrapMax - maxStep - vOffset &&
      ((ev!.maxMinusLen !== null && ev!.maxMinusLen <= 0) || ev!.hi <= wrapMax - ptrMaxMemBytes - maxStep - vOffset);
    const bvNoWrap =
      ptrMaxMemBytes <= wrapMax - maxStep - vOffset - boundOffset &&
      ((bv.maxMinusLen !== null && bv.maxMinusLen + boundOffset <= 0) ||
        ptrBoundMax <= wrapMax - ptrMaxMemBytes - maxStep - vOffset);
    if (!evNoWrap || !bvNoWrap) {
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `pointer loop step on local ${String(v)} can wrap ${String(vWidth)}-bit linear memory address`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
    if (sign > 0) {
      if (is64 && (ptrBoundMax > maxLoopUpperBound64 || ev!.hi > ptrBoundMax)) {
        return { ok: false, wrapFailure: null };
      }
      if (normOp === 0x49 || normOp === 0x4d) {
        return { ok: true, boundMax: ptrBoundMax };
      }
      if (
        normOp === 0x47 &&
        !forbidNeGuard &&
        maxStep === 1 &&
        vOffset === 0 &&
        ((ev!.hi <= ptrBoundMin && (isTopExitGuard || ev!.hi < ptrBoundMin)) ||
          (ev!.hi === 0 && bv.maxMinusLen !== null && bv.maxMinusLen + boundOffset <= 0 && isTopExitGuard))
      ) {
        return { ok: true, boundMax: ptrBoundMax };
      }
      return { ok: false, wrapFailure: null };
    }
    // Descending pointer (`sign < 0`)
    if (!isTopExitGuard && ev!.lo < ptrBoundMin + maxStep) {
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `bottom-tested pointer countdown on local ${String(v)} can underflow past base pointer`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
    if (normOp === 0x4b && (maxStep === 1 || ptrBoundMin >= maxStep - 1)) {
      return { ok: true, boundMax: ev!.hi };
    }
    if (normOp === 0x4f && ptrBoundMin >= maxStep) {
      return { ok: true, boundMax: ev!.hi };
    }
    if (normOp === 0x47 && !forbidNeGuard && maxStep === 1 && vOffset === 0 && ev!.lo >= ptrBoundMax && (isTopExitGuard || ev!.lo > ptrBoundMax)) {
      return { ok: true, boundMax: ev!.hi };
    }
    return { ok: false, wrapFailure: null };
  }

  const effBoundLenBufIds: readonly number[] =
    boundLenBufIds !== undefined && boundLenBufIds.length > 0 ? boundLenBufIds : [0];
  let boundMaxKnown: number | null = boundConst !== null ? boundConst : null;
  if (boundMaxKnown === null && boundIsLen) {
    for (let bi = 0; bi < effBoundLenBufIds.length; bi++) {
      const bid = effBoundLenBufIds[bi] as number;
      const bMax = maxLenByBuf !== null && maxLenByBuf[bid] !== undefined ? (maxLenByBuf[bid] as number) : maxInputBytes;
      const cand = bMax + boundOffset;
      if (boundMaxKnown === null || cand < boundMaxKnown) boundMaxKnown = cand;
    }
  }
  let boundMinKnown: number | null = boundConst !== null ? boundConst : null;
  if (boundMinKnown === null && boundIsLen) {
    let bestLo = 0;
    for (let bi = 0; bi < effBoundLenBufIds.length; bi++) {
      const bid = effBoundLenBufIds[bi] as number;
      const ll = lenLocalByBuf !== null ? (lenLocalByBuf[bid] ?? -1) : (bid === 0 ? lenLocalIdx : -1);
      const lv = entryLocals !== null && ll >= 0 ? entryLocals[ll] : undefined;
      if (isEntryLenParamForBuf(lv, ll, bid) && lv!.lo > bestLo) bestLo = lv!.lo;
    }
    boundMinKnown = bestLo + boundOffset;
  }
  if (boundLocal >= 0 && entryLocals !== null) {
    const bv = entryLocals[boundLocal];
    if (bv !== undefined && (bv.kind === "int" || bv.kind === "len")) {
      if (boundMaxKnown === null && bv.hi <= wrapMax - boundOffset) {
        boundMaxKnown = bv.hi + boundOffset;
      }
      if (boundMinKnown === null) {
        boundMinKnown = bv.lo + boundOffset;
      }
    }
  }
  if (boundOffset > 0 && boundMaxKnown === null) {
    return { ok: false, wrapFailure: null };
  }

  const startAtMostLimit64 = (strict: boolean): boolean => {
    const slack = strict ? 1 : 0;
    if (boundMinKnown !== null && ev!.hi + slack <= boundMinKnown) return true;
    if (boundIsLen) {
      for (let bi = 0; bi < effBoundLenBufIds.length; bi++) {
        const rel = getMaxMinusLenForBuf(ev!, effBoundLenBufIds[bi] as number);
        if (rel !== null && rel + slack <= boundOffset) return true;
      }
      if (!strict && ev!.hi === 0 && boundOffset >= 0) return true;
    }
    return false;
  };

  if (sign > 0) {
    // On i64 loops, require a statically bounded upper limit <= maxLoopUpperBound64
    // and ensure the initial counter is on the correct side of the limit without wrapping.
    if (is64) {
      if (boundMaxKnown === null || boundMaxKnown > maxLoopUpperBound64) {
        return { ok: false, wrapFailure: null };
      }
      if (ev!.hi > boundMaxKnown || ev!.hi > wrapMax - maxStep - vOffset) {
        return {
          ok: false,
          wrapFailure: {
            code: "loop-wrap-unsafe",
            message: `ascending i64 loop on local ${String(v)} starts at ${String(ev!.hi)} past upper limit ${String(boundMaxKnown)}`,
            offset: insn.offset,
            bytesHex: insn.bytesHex,
            invariant: "bounded-loops",
          },
        };
      }
    }
    if (normOp === 0x49) {
      if (!is64 && maxStep === 1 && vOffset === 0) return { ok: true, boundMax: boundMaxKnown };
      if (boundMaxKnown !== null && boundMaxKnown <= wrapMax - maxStep - vOffset) return { ok: true, boundMax: boundMaxKnown };
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `loop increment +${String(maxStep)} on local ${String(v)} can wrap ${String(vWidth)} bits against unbounded upper limit`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
    if (normOp === 0x4d) {
      if (boundMaxKnown !== null && boundMaxKnown <= wrapMax - maxStep - vOffset) return { ok: true, boundMax: boundMaxKnown };
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `loop guard <=u on local ${String(v)} with step +${String(maxStep)} can wrap ${String(vWidth)} bits`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
    if (normOp === 0x48 || normOp === 0x4c) {
      if (boundMaxKnown !== null && boundMaxKnown <= signedMax - maxStep - vOffset) return { ok: true, boundMax: boundMaxKnown };
      if (!is64 && normOp === 0x48 && maxStep === 1 && vOffset === 0) return { ok: true, boundMax: boundMaxKnown };
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `signed loop guard on local ${String(v)} with step +${String(maxStep)} can overflow i${String(vWidth)}`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
    if (
      normOp === 0x47 &&
      !forbidNeGuard &&
      maxStep === 1 &&
      vOffset === 0 &&
      boundMaxKnown !== null &&
      boundMaxKnown <= (is64 ? maxLoopUpperBound64 : maxInputBytes)
    ) {
      if (is64 && !startAtMostLimit64(!isTopExitGuard)) {
        return {
          ok: false,
          wrapFailure: {
            code: "loop-wrap-unsafe",
            message: `ascending i64 != loop on local ${String(v)} is not proven to start ${isTopExitGuard ? "<=" : "<"} its limit`,
            offset: insn.offset,
            bytesHex: insn.bytesHex,
            invariant: "bounded-loops",
          },
        };
      }
      return { ok: true, boundMax: boundMaxKnown };
    }
    return { ok: false, wrapFailure: null };
  }

  // sign < 0
  const descBoundMax = ev !== undefined && (ev.kind === "int" || ev.kind === "len") ? ev.hi : null;
  if (is64 && !isTopExitGuard) {
    // Bottom-tested countdown executes `v -= maxStep` before checking the guard:
    // require `ev.lo >= maxStep` (and `ev.lo >= boundConst + maxStep` for `!=`) so entry never wraps to 2^64-1.
    const minStart = boundConst !== null && normOp === 0x47 ? boundConst + maxStep : maxStep;
    if (ev!.lo < minStart) {
      return {
        ok: false,
        wrapFailure: {
          code: "loop-wrap-unsafe",
          message: `bottom-tested i64 countdown on local ${String(v)} (start lower bound ${String(ev!.lo)}) can underflow past 0 and wrap to 2^64-1`,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          invariant: "bounded-loops",
        },
      };
    }
  }
  if (normOp === 0x4b) {
    if (maxStep === 1) return { ok: true, boundMax: descBoundMax };
    if (boundConst !== null && boundConst >= maxStep - 1) return { ok: true, boundMax: descBoundMax };
    return {
      ok: false,
      wrapFailure: {
        code: "loop-wrap-unsafe",
        message: `loop decrement -${String(maxStep)} on local ${String(v)} with >u guard can underflow past 0`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "bounded-loops",
      },
    };
  }
  if (normOp === 0x4f) {
    if (boundConst !== null && boundConst >= maxStep) return { ok: true, boundMax: descBoundMax };
    return {
      ok: false,
      wrapFailure: {
        code: "loop-wrap-unsafe",
        message: `loop guard >=u on local ${String(v)} with step -${String(maxStep)} can underflow or never terminate`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "bounded-loops",
      },
    };
  }
  if (normOp === 0x4a || normOp === 0x4e) {
    if (boundConst !== null) {
      if (is64) {
        if (normOp === 0x4a && (maxStep === 1 || boundConst >= maxStep - 1)) return { ok: true, boundMax: descBoundMax };
        if (normOp === 0x4e && boundConst >= maxStep) return { ok: true, boundMax: descBoundMax };
      } else {
        const signedBound = boundConst | 0;
        if (normOp === 0x4a && (maxStep === 1 || signedBound >= I32_MIN + maxStep)) return { ok: true, boundMax: descBoundMax };
        if (normOp === 0x4e && signedBound >= I32_MIN + maxStep) return { ok: true, boundMax: descBoundMax };
      }
    }
    return {
      ok: false,
      wrapFailure: {
        code: "loop-wrap-unsafe",
        message: `signed decrement guard on local ${String(v)} can underflow i${String(vWidth)}`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        invariant: "bounded-loops",
      },
    };
  }
  if (normOp === 0x47 && !forbidNeGuard && maxStep === 1 && boundConst === 0) {
    return { ok: true, boundMax: descBoundMax };
  }
  return { ok: false, wrapFailure: null };
}

type CertifiedInduction = {
  localIdx: number;
  width: 32 | 64;
  sign: number;
  minStep: number;
  totalStep: number;
  firstUpdatePc: number;
  singleUncondPc: number;
  isPtr: boolean;
  hasInnerLoopStep: boolean;
  provenBoundMax: number | null;
  lastInnerUpdateEndPc: number;
  outerStepAfterInner: number;
  /** Non-null when a top-tested guard before `firstUpdatePc` certifies `v >= topGuardMinLo`, or when bottom-tested guards certify `v >= bottomGuardMinLo`. */
  topGuardMinLo: number;
  topGuardPc: number;
  bottomGuardMinLo: number;
};

type LoopStepSummary = {
  width: 32 | 64;
  sign: number;
  minStep: number;
  totalStep: number;
  firstUpdatePc: number;
  singleUncondPc: number;
  hasInnerLoopStep: boolean;
};

function smallSignedI64Step(lo: number, hi: number): number | null {
  const uLo = lo >>> 0;
  const uHi = hi >>> 0;
  if (uHi === 0 && uLo <= MAX_STEP_MAGNITUDE) {
    return uLo;
  }
  if (uHi === 0xffffffff && uLo >= 0x100000000 - MAX_STEP_MAGNITUDE) {
    return uLo | 0;
  }
  return null;
}

type StepDpBackEdgeStat = {
  minStep: number;
  maxStep: number;
  postInnerMax: number;
  passedInner: boolean;
};

type StepDpResult = {
  backEdgeStats: Map<number, StepDpBackEdgeStat>;
  maxStepOverflowInsn: WasmInsn | null;
};

function computeLoopStepDp(
  insns: readonly WasmInsn[],
  loop: LoopRange,
  targetLocal: number,
  stepDeltaByPc: ReadonlyMap<number, number>,
  realInnerLoopByHeaderPc: ReadonlyMap<number, number>,
  mutatedInnerLoopsForV: ReadonlySet<number>,
  lastInnerUpdateEndPc: number,
): StepDpResult {
  type DpFrame = {
    kind: "loop_self" | "block" | "inner_loop" | "if" | "else";
    innerMutatesV: boolean;
    entryMin: number;
    entryMax: number;
    entryPostInnerMax: number;
    entryPassedInner: boolean;
    entryReachable: boolean;
    thenMin: number;
    thenMax: number;
    thenPostInnerMax: number;
    thenPassedInner: boolean;
    thenReachable: boolean;
    exitMin: number;
    exitMax: number;
    exitPostInnerMax: number;
    exitPassedInner: boolean;
    exitReachable: boolean;
  };

  const makeFrame = (
    kind: DpFrame["kind"],
    innerMutatesV: boolean,
    mn: number,
    mx: number,
    postMx: number,
    passedInner: boolean,
    reach: boolean,
  ): DpFrame => ({
    kind,
    innerMutatesV,
    entryMin: mn,
    entryMax: mx,
    entryPostInnerMax: postMx,
    entryPassedInner: passedInner,
    entryReachable: reach,
    thenMin: Infinity,
    thenMax: 0,
    thenPostInnerMax: 0,
    thenPassedInner: false,
    thenReachable: false,
    exitMin: Infinity,
    exitMax: 0,
    exitPostInnerMax: 0,
    exitPassedInner: false,
    exitReachable: false,
  });

  const backEdgeStats = new Map<number, StepDpBackEdgeStat>();
  let maxStepOverflowInsn: WasmInsn | null = null;
  const dpStack: DpFrame[] = [makeFrame("loop_self", false, 0, 0, 0, false, true)];
  let curMin = 0;
  let curMax = 0;
  let curPostInnerMax = 0;
  let curPassedInner = false;
  let curReachable = true;
  let insideMutatingInnerLoopDepth = 0;

  const recordBranchDepth = (depth: number, pc: number): void => {
    if (!curReachable) return;
    const tIdx = dpStack.length - 1 - depth;
    if (tIdx < 0) return;
    if (tIdx === 0) {
      const prev = backEdgeStats.get(pc);
      if (prev === undefined) {
        backEdgeStats.set(pc, {
          minStep: curMin,
          maxStep: curMax,
          postInnerMax: curPostInnerMax,
          passedInner: curPassedInner,
        });
      } else {
        if (curMin < prev.minStep) prev.minStep = curMin;
        if (curMax > prev.maxStep) prev.maxStep = curMax;
        if (curPostInnerMax > prev.postInnerMax) prev.postInnerMax = curPostInnerMax;
        if (curPassedInner) prev.passedInner = true;
      }
      return;
    }
    const tf = dpStack[tIdx]!;
    if (tf.kind === "inner_loop") return;
    if (!tf.exitReachable) {
      tf.exitReachable = true;
      tf.exitMin = curMin;
      tf.exitMax = curMax;
      tf.exitPostInnerMax = curPostInnerMax;
      tf.exitPassedInner = curPassedInner;
    } else {
      if (curMin < tf.exitMin) tf.exitMin = curMin;
      if (curMax > tf.exitMax) tf.exitMax = curMax;
      if (curPostInnerMax > tf.exitPostInnerMax) tf.exitPostInnerMax = curPostInnerMax;
      if (curPassedInner) tf.exitPassedInner = true;
    }
  };

  for (let pc = loop.headerPc + 1; pc < loop.endPc; pc++) {
    const insn = insns[pc] as WasmInsn;
    const op = insn.opcode;
    if (op === 0x02) {
      dpStack.push(makeFrame("block", false, curMin, curMax, curPostInnerMax, curPassedInner, curReachable));
    } else if (op === 0x03) {
      const innerLi = realInnerLoopByHeaderPc.get(pc);
      const isRealInner = innerLi !== undefined;
      const mutatesV = isRealInner && mutatedInnerLoopsForV.has(innerLi);
      if (mutatesV) {
        insideMutatingInnerLoopDepth += 1;
        if (curReachable) curPassedInner = true;
      }
      dpStack.push(
        makeFrame(
          isRealInner ? "inner_loop" : "block",
          mutatesV,
          curMin,
          curMax,
          curPostInnerMax,
          curPassedInner,
          curReachable,
        ),
      );
    } else if (op === 0x04) {
      dpStack.push(makeFrame("if", false, curMin, curMax, curPostInnerMax, curPassedInner, curReachable));
    } else if (op === 0x05) {
      const top = dpStack[dpStack.length - 1];
      if (top !== undefined && top.kind === "if") {
        top.thenMin = curMin;
        top.thenMax = curMax;
        top.thenPostInnerMax = curPostInnerMax;
        top.thenPassedInner = curPassedInner;
        top.thenReachable = curReachable;
        top.kind = "else";
        curMin = top.entryMin;
        curMax = top.entryMax;
        curPostInnerMax = top.entryPostInnerMax;
        curPassedInner = top.entryPassedInner;
        curReachable = top.entryReachable;
      }
    } else if (op === WASM_END_BYTE) {
      if (dpStack.length <= 1) break;
      const frame = dpStack.pop()!;
      if (frame.kind === "inner_loop" && frame.innerMutatesV && insideMutatingInnerLoopDepth > 0) {
        insideMutatingInnerLoopDepth -= 1;
      }
      let jMin = Infinity;
      let jMax = 0;
      let jPostMax = 0;
      let jPassed = false;
      let jReach = false;
      const joinArm = (mn: number, mx: number, pmx: number, passed: boolean, reach: boolean): void => {
        if (!reach) return;
        if (!jReach) {
          jReach = true;
          jMin = mn;
          jMax = mx;
          jPostMax = pmx;
          jPassed = passed;
        } else {
          if (mn < jMin) jMin = mn;
          if (mx > jMax) jMax = mx;
          if (pmx > jPostMax) jPostMax = pmx;
          if (passed) jPassed = true;
        }
      };
      if (frame.kind === "if") {
        joinArm(
          frame.entryMin,
          frame.entryMax,
          frame.entryPostInnerMax,
          frame.entryPassedInner,
          frame.entryReachable,
        );
        joinArm(curMin, curMax, curPostInnerMax, curPassedInner, curReachable);
        joinArm(frame.exitMin, frame.exitMax, frame.exitPostInnerMax, frame.exitPassedInner, frame.exitReachable);
      } else if (frame.kind === "else") {
        joinArm(frame.thenMin, frame.thenMax, frame.thenPostInnerMax, frame.thenPassedInner, frame.thenReachable);
        joinArm(curMin, curMax, curPostInnerMax, curPassedInner, curReachable);
        joinArm(frame.exitMin, frame.exitMax, frame.exitPostInnerMax, frame.exitPassedInner, frame.exitReachable);
      } else if (frame.kind === "inner_loop") {
        joinArm(curMin, curMax, curPostInnerMax, curPassedInner, curReachable);
      } else {
        joinArm(curMin, curMax, curPostInnerMax, curPassedInner, curReachable);
        joinArm(frame.exitMin, frame.exitMax, frame.exitPostInnerMax, frame.exitPassedInner, frame.exitReachable);
      }
      curMin = jReach ? jMin : 0;
      curMax = jReach ? jMax : 0;
      curPostInnerMax = jReach ? jPostMax : 0;
      curPassedInner = jReach ? jPassed : false;
      curReachable = jReach;
    } else if (op === 0x0c && insn.imm.kind === "u32") {
      recordBranchDepth(insn.imm.value, pc);
      curReachable = false;
    } else if (op === 0x0d && insn.imm.kind === "u32") {
      recordBranchDepth(insn.imm.value, pc);
    } else if (op === 0x0e && insn.imm.kind === "br_table") {
      if (curReachable) {
        const seen = new Set<number>();
        for (let ti = 0; ti < insn.imm.targets.length; ti++) {
          const d = insn.imm.targets[ti] as number;
          if (!seen.has(d)) {
            seen.add(d);
            recordBranchDepth(d, pc);
          }
        }
        if (!seen.has(insn.imm.defaultTarget)) {
          recordBranchDepth(insn.imm.defaultTarget, pc);
        }
      }
      curReachable = false;
    } else if (op === 0x00 || op === 0x0f || op === 0x12 || op === 0x13) {
      curReachable = false;
    } else if ((op === 0x21 || op === 0x22) && insn.imm.kind === "u32" && insn.imm.value === targetLocal) {
      if (curReachable) {
        const delta = stepDeltaByPc.get(pc);
        if (delta !== undefined) {
          const mag = Math.abs(delta);
          curMin += mag;
          if (insideMutatingInnerLoopDepth === 0) {
            curMax += mag;
            if (curMax > MAX_STEP_MAGNITUDE && maxStepOverflowInsn === null) {
              maxStepOverflowInsn = insn;
            }
            if (lastInnerUpdateEndPc >= 0 && pc > lastInnerUpdateEndPc) {
              curPostInnerMax += mag;
            }
          }
        }
      }
    }
  }

  return { backEdgeStats, maxStepOverflowInsn };
}

function certifyWasmLoops(
  insns: readonly WasmInsn[],
  loops: readonly LoopRange[],
  loopMutatedLocals: readonly ReadonlySet<number>[],
  localTypes: readonly number[],
  lenLocalIdx: number,
  maxInputBytes: number,
  maxLoopUpperBound64: number,
  ptrMaxMemBytes: number,
  loopEntrySnapshots: ReadonlyMap<number, readonly AbsVal[]>,
  certifiedOut: Map<number, CertifiedInduction[]>,
  stepSummariesOut: Map<number, Map<number, LoopStepSummary>>,
  funcIndex: number = -1,
  waiverChecker: WasmWaiverChecker | null = null,
  waivedOut: WasmWaivedSite[] | null = null,
  workBudget: { remaining: number } | null = null,
  lenLocalByBuf: readonly number[] | null = null,
  maxLenByBuf: readonly number[] | null = null,
): Failure | null {
  const makeBudgetFailure = (insn: WasmInsn): Failure => ({
    code: "wasm-verify-budget",
    message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    invariant: "capacity",
  });

  // Map every real loop (one with >= 1 back edge) by its header PC.
  const realInnerLoopByHeaderPc = new Map<number, number>();
  const loopOrder: number[] = [];
  for (let li = 0; li < loops.length; li++) {
    loopOrder.push(li);
    if (loops[li]!.backEdges.length > 0) {
      realInnerLoopByHeaderPc.set(loops[li]!.headerPc, li);
    }
  }
  // Certify loops innermost-first so every nested loop's certified IVs are already available
  // when certifying an outer loop that permits same-direction bounded inner updates.
  loopOrder.sort((a, b) => {
    const spanA = loops[a]!.endPc - loops[a]!.headerPc;
    const spanB = loops[b]!.endPc - loops[b]!.headerPc;
    return spanA !== spanB ? spanA - spanB : a - b;
  });

  const certifiedByLoopAndLocal = new Map<number, Map<number, CertifiedInduction>>();

  for (let oi = 0; oi < loopOrder.length; oi++) {
    const li = loopOrder[oi]!;
    const loop = loops[li]!;
    if (loop.backEdges.length === 0) {
      continue;
    }
    const hdrInsn = insns[loop.headerPc] as WasmInsn;
    if (workBudget !== null) {
      workBudget.remaining -= loop.endPc - loop.headerPc + loop.exitGuards.length;
      if (workBudget.remaining < 0) return makeBudgetFailure(hdrInsn);
    }

    const updatesByLocal = new Map<number, StepUpdate[]>();
    const innerLoopsMutatingLocal = new Map<number, Set<number>>();
    const innerStepSignsByLocal = new Map<number, { sign: number; conflictInsn: WasmInsn | null }>();
    const stepDeltaByLocalAndPc = new Map<number, Map<number, number>>();
    const nonStepLocals = new Set<number>();
    const mutatedSet = loopMutatedLocals[li]!;

    let relDepth = 0;
    const innerRealLoopStack: number[] = [];
    const innerKinds: number[] = [];
    for (let pc = loop.headerPc + 1; pc < loop.endPc; pc++) {
      const insn = insns[pc] as WasmInsn;
      const op = insn.opcode;
      if (op === 0x02 || op === 0x03 || op === 0x04) {
        relDepth += 1;
        if (op === 0x03) {
          const innerLi = realInnerLoopByHeaderPc.get(pc);
          if (innerLi !== undefined) {
            innerKinds.push(0x03);
            innerRealLoopStack.push(innerLi);
          } else {
            innerKinds.push(0x02);
          }
        } else {
          innerKinds.push(op);
        }
        continue;
      }
      if (op === 0x0b) {
        if (relDepth > 0) relDepth -= 1;
        const popped = innerKinds.pop();
        if (popped === 0x03 && innerRealLoopStack.length > 0) innerRealLoopStack.pop();
        continue;
      }
      if ((op === 0x21 || op === 0x22) && insn.imm.kind === "u32") {
        const v = insn.imm.value;
        const lt = localTypes[v];
        if (lt !== VAL_I32 && lt !== VAL_I64) continue;
        let delta: number | null = null;
        if (pc >= loop.headerPc + 4) {
          const i1 = insns[pc - 3] as WasmInsn;
          const i2 = insns[pc - 2] as WasmInsn;
          const i3 = insns[pc - 1] as WasmInsn;
          if (lt === VAL_I32) {
            if (i3.opcode === 0x6a) {
              if (i1.opcode === 0x20 && i1.imm.kind === "u32" && i1.imm.value === v && i2.opcode === 0x41 && i2.imm.kind === "i32") {
                delta = i2.imm.value;
              } else if (i2.opcode === 0x20 && i2.imm.kind === "u32" && i2.imm.value === v && i1.opcode === 0x41 && i1.imm.kind === "i32") {
                delta = i1.imm.value;
              }
            } else if (i3.opcode === 0x6b) {
              if (i1.opcode === 0x20 && i1.imm.kind === "u32" && i1.imm.value === v && i2.opcode === 0x41 && i2.imm.kind === "i32") {
                delta = -i2.imm.value;
              }
            }
          } else if (lt === VAL_I64) {
            if (i3.opcode === 0x7c) {
              if (i1.opcode === 0x20 && i1.imm.kind === "u32" && i1.imm.value === v && i2.opcode === 0x42 && i2.imm.kind === "i64") {
                delta = smallSignedI64Step(i2.imm.lo, i2.imm.hi);
              } else if (i2.opcode === 0x20 && i2.imm.kind === "u32" && i2.imm.value === v && i1.opcode === 0x42 && i1.imm.kind === "i64") {
                delta = smallSignedI64Step(i1.imm.lo, i1.imm.hi);
              }
            } else if (i3.opcode === 0x7d) {
              if (i1.opcode === 0x20 && i1.imm.kind === "u32" && i1.imm.value === v && i2.opcode === 0x42 && i2.imm.kind === "i64") {
                const s = smallSignedI64Step(i2.imm.lo, i2.imm.hi);
                delta = s === null ? null : -s;
              }
            }
          }
        }
        if (delta === null || delta === 0 || Math.abs(delta) > MAX_STEP_MAGNITUDE) {
          nonStepLocals.add(v);
        } else {
          let pcMap = stepDeltaByLocalAndPc.get(v);
          if (pcMap === undefined) {
            pcMap = new Map<number, number>();
            stepDeltaByLocalAndPc.set(v, pcMap);
          }
          pcMap.set(pc, delta);

          if (innerRealLoopStack.length > 0) {
            let iSet = innerLoopsMutatingLocal.get(v);
            if (iSet === undefined) {
              iSet = new Set<number>();
              innerLoopsMutatingLocal.set(v, iSet);
            }
            for (let k = 0; k < innerRealLoopStack.length; k++) {
              iSet.add(innerRealLoopStack[k]!);
            }
            const dSign = delta > 0 ? 1 : -1;
            const prevSign = innerStepSignsByLocal.get(v);
            if (prevSign === undefined) {
              innerStepSignsByLocal.set(v, { sign: dSign, conflictInsn: null });
            } else if (prevSign.sign !== dSign && prevSign.conflictInsn === null) {
              prevSign.conflictInsn = insn;
            }
          } else {
            let list = updatesByLocal.get(v);
            if (list === undefined) {
              list = [];
              updatesByLocal.set(v, list);
            }
            list.push({ pc, delta, insn, inBranch: relDepth > 0 });
          }
        }
      }
    }

    // Index exit guards by referenced local once per loop so each induction local
    // inspects only guards mentioning it instead of rescanning all exit guards per back edge.
    const exitGuardsByLocal = new Map<number, ExitGuard[]>();
    const disjExitGuards: ExitGuard[] = [];
    const addExitGuardFor = (loc: number, eg: ExitGuard): void => {
      if (loc < 0) return;
      let list = exitGuardsByLocal.get(loc);
      if (list === undefined) {
        list = [];
        exitGuardsByLocal.set(loc, list);
      }
      list.push(eg);
    };
    for (let ei = 0; ei < loop.exitGuards.length; ei++) {
      const eg = loop.exitGuards[ei]!;
      if (eg.disjGuards !== undefined && eg.disjGuards.length > 0) {
        disjExitGuards.push(eg);
      }
      if (eg.guardCmp !== null) {
        if (eg.guardCmp.lhsLocal >= 0) addExitGuardFor(eg.guardCmp.lhsLocal, eg);
        if (eg.guardCmp.rhsLocal >= 0 && eg.guardCmp.rhsLocal !== eg.guardCmp.lhsLocal) {
          addExitGuardFor(eg.guardCmp.rhsLocal, eg);
        }
      } else if (eg.directCondLocal >= 0) {
        addExitGuardFor(eg.directCondLocal, eg);
      }
    }

    const candidateLocals = new Set<number>();
    updatesByLocal.forEach((_u, v) => {
      if (!nonStepLocals.has(v)) candidateLocals.add(v);
    });
    innerLoopsMutatingLocal.forEach((_s, v) => {
      if (!nonStepLocals.has(v)) candidateLocals.add(v);
    });

    type CandidateStepMeta = {
      v: number;
      vWidth: 32 | 64;
      sign: number;
      minStep: number;
      maxStep: number;
      firstUpdatePc: number;
      singleUncondPc: number;
      isPtr: boolean;
      hasInnerLoopStep: boolean;
      lastInnerUpdateEndPc: number;
      outerStepAfterInner: number;
      allBackEdgesStepped: boolean;
    };
    const candidateMetas = new Map<number, CandidateStepMeta>();
    const certifiedList: CertifiedInduction[] = [];
    const certifiedByLocal = new Map<number, CertifiedInduction>();
    const stepSummaryMap = new Map<number, LoopStepSummary>();
    let specificFailure: Failure | null = null;
    let budgetFailure: Failure | null = null;
    const entrySnap = loopEntrySnapshots.get(li) ?? null;

    candidateLocals.forEach((v) => {
      if (budgetFailure !== null) return;
      const updates = updatesByLocal.get(v) ?? [];
      const innerLoopSet = innerLoopsMutatingLocal.get(v) ?? new Set<number>();
      const hasInnerLoopStep = innerLoopSet.size > 0;
      if (updates.length === 0 && !hasInnerLoopStep) return;

      const vWidth: 32 | 64 = localTypes[v] === VAL_I64 ? 64 : 32;
      const wrapMax = vWidth === 64 ? SAFE_U64_MAX : U32_MAX;
      const ev = entrySnap !== null ? entrySnap[v] : undefined;
      const isPtr = ev !== undefined && ev.kind === "ptr";

      const innerSignInfo = innerStepSignsByLocal.get(v);
      if (innerSignInfo !== undefined && innerSignInfo.conflictInsn !== null) {
        if (certifiedList.length === 0) {
          specificFailure = {
            code: "non-monotone-back-edge",
            message: `loop induction local ${String(v)} moves in opposite directions across loop paths`,
            offset: innerSignInfo.conflictInsn.offset,
            bytesHex: innerSignInfo.conflictInsn.bytesHex,
            invariant: "bounded-loops",
          };
        }
        return;
      }

      const sign = updates.length > 0 ? (updates[0]!.delta > 0 ? 1 : -1) : innerSignInfo!.sign;
      if (innerSignInfo !== undefined && innerSignInfo.sign !== sign) {
        const refUpd = updates[0]!;
        if (certifiedList.length === 0) {
          specificFailure = {
            code: "non-monotone-back-edge",
            message: `loop induction local ${String(v)} moves in opposite directions across nested loop paths`,
            offset: refUpd.insn.offset,
            bytesHex: refUpd.insn.bytesHex,
            invariant: "bounded-loops",
          };
        }
        return;
      }
      for (let u = 0; u < updates.length; u++) {
        const upd = updates[u]!;
        if ((upd.delta > 0 ? 1 : -1) !== sign) {
          if (certifiedList.length === 0) {
            specificFailure = {
              code: "non-monotone-back-edge",
              message: `loop induction local ${String(v)} moves in opposite directions across loop paths`,
              offset: upd.insn.offset,
              bytesHex: upd.insn.bytesHex,
              invariant: "bounded-loops",
            };
          }
          return;
        }
      }

      // If `v` is mutated inside any inner loop, EVERY such inner loop MUST already certify `v`
      // in the exact same direction (and with a known upper bound for ascending updates).
      let innerMaxBoundVal = -1;
      let hasInnerMaxBound = false;
      let innerMaxStep = 0;
      let lastInnerUpdateEndPc = -1;
      let innerCertsOk = true;
      if (hasInnerLoopStep) {
        innerLoopSet.forEach((innerLi) => {
          const innerCert = certifiedByLoopAndLocal.get(innerLi)?.get(v);
          if (innerCert === undefined || innerCert.sign !== sign) {
            innerCertsOk = false;
            return;
          }
          if (sign > 0 && innerCert.provenBoundMax === null) {
            innerCertsOk = false;
            return;
          }
          if (innerCert.provenBoundMax !== null && (!hasInnerMaxBound || innerCert.provenBoundMax > innerMaxBoundVal)) {
            innerMaxBoundVal = innerCert.provenBoundMax;
            hasInnerMaxBound = true;
          }
          if (innerCert.totalStep > innerMaxStep) innerMaxStep = innerCert.totalStep;
          const iEnd = loops[innerLi]!.endPc;
          if (iEnd > lastInnerUpdateEndPc) lastInnerUpdateEndPc = iEnd;
        });
      }

      if (workBudget !== null) {
        workBudget.remaining -= loop.endPc - loop.headerPc;
        if (workBudget.remaining < 0) {
          budgetFailure = makeBudgetFailure(hdrInsn);
          return;
        }
      }

      const dpRes = computeLoopStepDp(
        insns,
        loop,
        v,
        stepDeltaByLocalAndPc.get(v)!,
        realInnerLoopByHeaderPc,
        innerLoopSet,
        lastInnerUpdateEndPc,
      );
      if (dpRes.maxStepOverflowInsn !== null) {
        if (certifiedList.length === 0) {
          specificFailure = {
            code: "loop-wrap-unsafe",
            message: `aggregate loop step on local ${String(v)} exceeds safe bound (${String(MAX_STEP_MAGNITUDE)})`,
            offset: dpRes.maxStepOverflowInsn.offset,
            bytesHex: dpRes.maxStepOverflowInsn.bytesHex,
            invariant: "bounded-loops",
          };
        }
        return;
      }

      let overallMinStep = Infinity;
      let overallMaxStep = 0;
      let outerStepAfterInner = 0;
      let allBackEdgesStepped = true;
      for (let bi = 0; bi < loop.backEdges.length; bi++) {
        const be = loop.backEdges[bi]!;
        const st = dpRes.backEdgeStats.get(be.pc);
        if (st === undefined) {
          allBackEdgesStepped = false;
        } else {
          if (st.maxStep > overallMaxStep) overallMaxStep = st.maxStep;
          if (st.postInnerMax > outerStepAfterInner) outerStepAfterInner = st.postInnerMax;
          if (st.minStep < 1) {
            allBackEdgesStepped = false;
          } else if (st.minStep < overallMinStep) {
            overallMinStep = st.minStep;
          }
        }
      }
      const effectiveMaxStep = overallMaxStep > 0 ? overallMaxStep : innerMaxStep > 0 ? innerMaxStep : 1;
      const effectiveMinStep = overallMinStep === Infinity ? 0 : overallMinStep;

      let firstUpdatePc = loop.endPc;
      for (let u = 0; u < updates.length; u++) {
        if (updates[u]!.pc < firstUpdatePc) firstUpdatePc = updates[u]!.pc;
      }
      if (hasInnerLoopStep) {
        innerLoopSet.forEach((innerLi) => {
          const iHdr = loops[innerLi]!.headerPc;
          if (iHdr < firstUpdatePc) firstUpdatePc = iHdr;
        });
      }
      const singleUncondPc =
        !hasInnerLoopStep && updates.length === 1 && !updates[0]!.inBranch ? updates[0]!.pc : -1;

      stepSummaryMap.set(v, {
        width: vWidth,
        sign,
        minStep: effectiveMinStep,
        totalStep: overallMaxStep > 0 ? overallMaxStep : effectiveMaxStep,
        firstUpdatePc,
        singleUncondPc,
        hasInnerLoopStep,
      });

      if (hasInnerLoopStep && !innerCertsOk) {
        return;
      }

      candidateMetas.set(v, {
        v,
        vWidth,
        sign,
        minStep: effectiveMinStep,
        maxStep: effectiveMaxStep,
        firstUpdatePc,
        singleUncondPc,
        isPtr,
        hasInnerLoopStep,
        lastInnerUpdateEndPc,
        outerStepAfterInner,
        allBackEdgesStepped,
      });

      if (!allBackEdgesStepped) {
        return;
      }

      const forbidNeGuard = hasInnerLoopStep || effectiveMinStep !== effectiveMaxStep;
      const vExits = exitGuardsByLocal.get(v);
      if (workBudget !== null) {
        workBudget.remaining -= 1 + loop.backEdges.length + (vExits !== undefined ? vExits.length : 0);
        if (workBudget.remaining < 0) {
          budgetFailure = makeBudgetFailure(hdrInsn);
          return;
        }
      }

      const checkGuardAtom = (
        atom: GuardAtom,
        stepForCheck: number,
        isTop: boolean,
        refInsn: WasmInsn,
      ): { ok: true; boundMax: number | null } | { ok: false; wrapFailure: Failure | null } =>
        guardCertifiesLocal(
          v,
          vWidth,
          sign,
          stepForCheck,
          atom.guardCmp,
          atom.guardNegated,
          atom.directCondLocal,
          mutatedSet,
          lenLocalIdx,
          maxInputBytes,
          maxLoopUpperBound64,
          ptrMaxMemBytes,
          forbidNeGuard,
          entrySnap,
          isTop,
          refInsn,
          lenLocalByBuf,
          maxLenByBuf,
        );

      const checkDisjForSameLocal = (
        atoms: readonly GuardAtom[],
        stepForCheck: number,
        isTop: boolean,
        refInsn: WasmInsn,
      ): { ok: true; boundMax: number | null } | { ok: false; wrapFailure: Failure | null } => {
        if (atoms.length === 0) return { ok: false, wrapFailure: null };
        let worstBound: number | null = null;
        let allKnown = true;
        for (let ai = 0; ai < atoms.length; ai++) {
          const r = checkGuardAtom(atoms[ai]!, stepForCheck, isTop, refInsn);
          if (!r.ok) return r;
          if (r.boundMax === null) allKnown = false;
          else if (worstBound === null || r.boundMax > worstBound) worstBound = r.boundMax;
        }
        return { ok: true, boundMax: allKnown ? worstBound : null };
      };

      // Precompute earliest exit guard certifying `v`.
      let earliestCertExitPc = loop.endPc + 1;
      let earliestCertExitBoundMax: number | null = null;
      let exitWrapFailure: Failure | null = null;
      const refInsn0 = loop.backEdges[0]!.insn;
      if (vExits !== undefined && vExits.length > 0) {
        for (let ei = 0; ei < vExits.length; ei++) {
          const eg = vExits[ei]!;
          if (eg.pc >= earliestCertExitPc) continue;
          const egRes = checkGuardAtom(
            { guardCmp: eg.guardCmp, guardNegated: eg.guardNegated, directCondLocal: eg.directCondLocal },
            effectiveMaxStep,
            eg.pc < firstUpdatePc,
            refInsn0,
          );
          if (egRes.ok) {
            earliestCertExitPc = eg.pc;
            earliestCertExitBoundMax = egRes.boundMax;
          } else if (egRes.wrapFailure !== null && exitWrapFailure === null) {
            exitWrapFailure = egRes.wrapFailure;
          }
        }
      }
      for (let ei = 0; ei < disjExitGuards.length; ei++) {
        const eg = disjExitGuards[ei]!;
        if (eg.pc >= earliestCertExitPc) continue;
        const egRes = checkDisjForSameLocal(eg.disjGuards!, effectiveMaxStep, eg.pc < firstUpdatePc, refInsn0);
        if (egRes.ok) {
          earliestCertExitPc = eg.pc;
          earliestCertExitBoundMax = egRes.boundMax;
        } else if (egRes.wrapFailure !== null && exitWrapFailure === null) {
          exitWrapFailure = egRes.wrapFailure;
        }
      }

      // For descending `v` with inner-loop updates AND post-inner outer decrements, require a
      // dominating guard strictly between `lastInnerUpdateEndPc` and the first post-inner decrement.
      if (hasInnerLoopStep && sign < 0 && outerStepAfterInner > 0) {
        let firstPostInnerUpdPc = loop.endPc;
        for (let u = 0; u < updates.length; u++) {
          const upc = updates[u]!.pc;
          if (upc > lastInnerUpdateEndPc && upc < firstPostInnerUpdPc) firstPostInnerUpdPc = upc;
        }
        let postInnerGuarded = false;
        if (vExits !== undefined) {
          for (let ei = 0; ei < vExits.length; ei++) {
            const eg = vExits[ei]!;
            if (eg.pc <= lastInnerUpdateEndPc || eg.pc >= firstPostInnerUpdPc) continue;
            const egRes = checkGuardAtom(
              { guardCmp: eg.guardCmp, guardNegated: eg.guardNegated, directCondLocal: eg.directCondLocal },
              outerStepAfterInner,
              true,
              refInsn0,
            );
            if (egRes.ok) {
              postInnerGuarded = true;
              break;
            }
          }
        }
        if (!postInnerGuarded) {
          return;
        }
      }

      let allBackEdgesGuarded = true;
      let provenBoundMaxVal = -1;
      let hasProvenBoundMax = false;
      let allBoundsKnown = true;
      const mergeBound = (bm: number | null): void => {
        if (bm === null) {
          allBoundsKnown = false;
        } else if (!hasProvenBoundMax || bm > provenBoundMaxVal) {
          provenBoundMaxVal = bm;
          hasProvenBoundMax = true;
        }
      };

      for (let bi = 0; bi < loop.backEdges.length; bi++) {
        const be = loop.backEdges[bi]!;
        const beStep = dpRes.backEdgeStats.get(be.pc)!.maxStep;
        const stepForEdge = beStep > 0 ? beStep : effectiveMaxStep;

        // 1. Check primary guard + all conjunctive guards (`&` compound, negated `|`, enclosing `if`/`else`).
        //    Note: for `br_table`, primary guard is always `{ null, false, -1 }` (selector never trusted).
        let edgeCertified = false;
        let edgeWrapFailure: Failure | null = null;
        const directRes = checkGuardAtom(
          { guardCmp: be.guardCmp, guardNegated: be.guardNegated, directCondLocal: be.directCondLocal },
          stepForEdge,
          false,
          be.insn,
        );
        if (directRes.ok) {
          edgeCertified = true;
          mergeBound(directRes.boundMax);
        } else if (directRes.wrapFailure !== null) {
          edgeWrapFailure = directRes.wrapFailure;
        }

        if (!edgeCertified && be.extraConjGuards !== undefined) {
          for (let ci = 0; ci < be.extraConjGuards.length; ci++) {
            const cRes = checkGuardAtom(be.extraConjGuards[ci]!, stepForEdge, false, be.insn);
            if (cRes.ok) {
              edgeCertified = true;
              mergeBound(cRes.boundMax);
              break;
            }
            if (cRes.wrapFailure !== null && edgeWrapFailure === null) {
              edgeWrapFailure = cRes.wrapFailure;
            }
          }
        }

        // 2. Check same-variable complete disjunction (`(i < a) | (i < b)`).
        if (!edgeCertified && be.disjGuards !== undefined && be.disjGuards.length > 0) {
          const dRes = checkDisjForSameLocal(be.disjGuards, stepForEdge, false, be.insn);
          if (dRes.ok) {
            edgeCertified = true;
            mergeBound(dRes.boundMax);
          } else if (dRes.wrapFailure !== null && edgeWrapFailure === null) {
            edgeWrapFailure = dRes.wrapFailure;
          }
        }

        // 3. Check dominating top-of-loop exit guard (sound for `br`, `br_if`, and fuel-guarded `br_table`!).
        if (!edgeCertified) {
          if (earliestCertExitPc < be.pc) {
            edgeCertified = true;
            mergeBound(earliestCertExitBoundMax);
          } else if (exitWrapFailure !== null && edgeWrapFailure === null) {
            edgeWrapFailure = exitWrapFailure;
          }
        }

        if (!edgeCertified) {
          if (edgeWrapFailure !== null && certifiedList.length === 0) {
            specificFailure = edgeWrapFailure;
          }
          allBackEdgesGuarded = false;
          break;
        }
      }

      // For ascending `v` with inner-loop updates, enforce combined non-wrapping across inner + outer steps.
      const finalBoundMax: number | null = allBoundsKnown && hasProvenBoundMax ? provenBoundMaxVal : null;
      if (allBackEdgesGuarded && hasInnerLoopStep && sign > 0) {
        if (finalBoundMax === null || !hasInnerMaxBound) {
          allBackEdgesGuarded = false;
        } else {
          const combinedBound = finalBoundMax > innerMaxBoundVal ? finalBoundMax : innerMaxBoundVal;
          const combinedStep = overallMaxStep + innerMaxStep;
          if (combinedBound > wrapMax - combinedStep) {
            allBackEdgesGuarded = false;
          } else if (vWidth === 64 && combinedBound > maxLoopUpperBound64) {
            allBackEdgesGuarded = false;
          } else if (isPtr && (ptrMaxMemBytes < 0 || ptrMaxMemBytes > wrapMax - combinedStep)) {
            allBackEdgesGuarded = false;
          }
        }
      }

      if (allBackEdgesGuarded) {
        const cert: CertifiedInduction = {
          localIdx: v,
          width: vWidth,
          sign,
          minStep: effectiveMinStep,
          totalStep: overallMaxStep > 0 ? overallMaxStep : effectiveMaxStep,
          firstUpdatePc,
          singleUncondPc,
          isPtr,
          hasInnerLoopStep,
          provenBoundMax:
            hasInnerLoopStep && sign > 0 && finalBoundMax !== null && hasInnerMaxBound
              ? (finalBoundMax > innerMaxBoundVal ? finalBoundMax : innerMaxBoundVal)
              : finalBoundMax,
          lastInnerUpdateEndPc,
          outerStepAfterInner,
          topGuardMinLo: 0,
          topGuardPc: -1,
          bottomGuardMinLo: 0,
        };
        certifiedList.push(cert);
        certifiedByLocal.set(v, cert);
      }
    });

    // Cross-variable monotone disjunctive guard certification (e.g., `br_if $L ((i <u n) | (j <u m))`
    // or `br_if $exit ((i >=u n) & (j >=u m))`): collect participating counters across EVERY back edge
    // and require whole-loop progress — every participating counter must be strictly monotone across
    // all back edges and non-wrapping over the global maximum iteration bound across all back edges.
    if (budgetFailure === null && certifiedList.length === 0 && candidateMetas.size >= 2) {
      const collectCrossDisjAtoms = (
        atoms: readonly GuardAtom[],
        isTop: boolean,
        refInsn: WasmInsn,
      ): { ok: true; matched: Map<number, CandidateStepMeta>; maxIters: number } | { ok: false } => {
        if (atoms.length < 2) return { ok: false };
        const matched = new Map<number, CandidateStepMeta>();
        let maxIters = 0;
        for (let ai = 0; ai < atoms.length; ai++) {
          const atom = atoms[ai]!;
          if (atom.guardCmp === null) return { ok: false };
          // Refuse offset guards (`counter + k` or `bound + k`) in cross-variable disjunctive
          // certificates so wrapping offset expressions near UINT_MAX cannot understate
          // iteration bounds or bypass whole-loop wrap checks.
          if (atom.guardCmp.lhsOffset !== 0 || atom.guardCmp.rhsOffset !== 0) {
            return { ok: false };
          }
          const effOp = atom.guardNegated ? negateCmpOp(atom.guardCmp.op) : atom.guardCmp.op;
          // Restrict cross-variable disjunctive certificates to unsigned order comparisons
          // so sign-bit overflow cannot re-enable a previously exhausted signed disjunct.
          if (effOp !== 0x49 && effOp !== 0x4d && effOp !== 0x4b && effOp !== 0x4f) {
            return { ok: false };
          }
          let found = false;
          candidateMetas.forEach((meta) => {
            if (found || !meta.allBackEdgesStepped || meta.hasInnerLoopStep || meta.isPtr) return;
            const res = guardCertifiesLocal(
              meta.v,
              meta.vWidth,
              meta.sign,
              meta.maxStep,
              atom.guardCmp,
              atom.guardNegated,
              atom.directCondLocal,
              mutatedSet,
              lenLocalIdx,
              maxInputBytes,
              maxLoopUpperBound64,
              ptrMaxMemBytes,
              true,
              entrySnap,
              isTop,
              refInsn,
            );
            if (res.ok && res.boundMax !== null) {
              const ev = entrySnap !== null ? entrySnap[meta.v] : undefined;
              if (ev === undefined || (ev.kind !== "int" && ev.kind !== "len")) return;
              const iters =
                meta.sign > 0
                  ? Math.ceil(Math.max(0, res.boundMax - ev.lo + 1) / meta.minStep)
                  : Math.ceil(Math.max(0, ev.hi + 1) / meta.minStep);
              if (iters > maxIters) maxIters = iters;
              matched.set(meta.v, meta);
              found = true;
            }
          });
          if (!found) return { ok: false };
        }
        return matched.size > 0 ? { ok: true, matched, maxIters } : { ok: false };
      };

      let earliestCrossDisjExitPc = loop.endPc + 1;
      let crossExitMatched: Map<number, CandidateStepMeta> | null = null;
      let crossExitMaxIters = 0;
      const refInsn0 = loop.backEdges[0]!.insn;
      for (let ei = 0; ei < disjExitGuards.length; ei++) {
        const eg = disjExitGuards[ei]!;
        if (eg.pc >= earliestCrossDisjExitPc) continue;
        const r = collectCrossDisjAtoms(eg.disjGuards!, true, refInsn0);
        if (r.ok) {
          earliestCrossDisjExitPc = eg.pc;
          crossExitMatched = r.matched;
          crossExitMaxIters = r.maxIters;
        }
      }

      // Pass 1: gather the union of ALL participating counters and global max iterations across EVERY back edge.
      let allEdgesCrossCertified = true;
      const unionMatched = new Map<number, CandidateStepMeta>();
      let globalMaxIters = 0;
      for (let bi = 0; bi < loop.backEdges.length; bi++) {
        const be = loop.backEdges[bi]!;
        let edgeMatched: Map<number, CandidateStepMeta> | null = null;
        let edgeMaxIters = 0;
        if (be.disjGuards !== undefined && be.disjGuards.length >= 2) {
          const r = collectCrossDisjAtoms(be.disjGuards, false, be.insn);
          if (r.ok) {
            edgeMatched = r.matched;
            edgeMaxIters = r.maxIters;
          }
        }
        if (edgeMatched === null && earliestCrossDisjExitPc < be.pc && crossExitMatched !== null) {
          edgeMatched = crossExitMatched;
          edgeMaxIters = crossExitMaxIters;
        }
        if (edgeMatched === null) {
          allEdgesCrossCertified = false;
          break;
        }
        if (edgeMaxIters > globalMaxIters) globalMaxIters = edgeMaxIters;
        edgeMatched.forEach((meta, vIdx) => {
          unionMatched.set(vIdx, meta);
        });
      }

      // Pass 2: verify whole-loop wrap-safety of EVERY counter in `unionMatched` across `globalMaxIters + 1` iterations.
      if (allEdgesCrossCertified && unionMatched.size > 0) {
        let wholeLoopWrapSafe = true;
        const provenByLocal = new Map<number, number>();
        unionMatched.forEach((meta) => {
          const ev = entrySnap !== null ? entrySnap[meta.v] : undefined;
          if (ev === undefined || (ev.kind !== "int" && ev.kind !== "len")) {
            wholeLoopWrapSafe = false;
            return;
          }
          const wrapMax = meta.vWidth === 64 ? SAFE_U64_MAX : U32_MAX;
          const totalDelta = (globalMaxIters + 1) * meta.maxStep;
          if (!Number.isSafeInteger(totalDelta) || totalDelta > wrapMax) {
            wholeLoopWrapSafe = false;
            return;
          }
          if (meta.sign > 0) {
            if (ev.hi > wrapMax - totalDelta) {
              wholeLoopWrapSafe = false;
              return;
            }
            if (meta.vWidth === 64 && ev.hi + totalDelta > maxLoopUpperBound64) {
              wholeLoopWrapSafe = false;
              return;
            }
            provenByLocal.set(meta.v, ev.hi + totalDelta);
          } else {
            if (ev.lo < totalDelta) {
              wholeLoopWrapSafe = false;
              return;
            }
            provenByLocal.set(meta.v, ev.hi);
          }
        });

        if (wholeLoopWrapSafe) {
          provenByLocal.forEach((bm, vIdx) => {
            const meta = unionMatched.get(vIdx)!;
            const cert: CertifiedInduction = {
              localIdx: meta.v,
              width: meta.vWidth,
              sign: meta.sign,
              minStep: meta.minStep,
              totalStep: meta.maxStep,
              firstUpdatePc: meta.firstUpdatePc,
              singleUncondPc: meta.singleUncondPc,
              isPtr: false,
              hasInnerLoopStep: false,
              provenBoundMax: bm,
              lastInnerUpdateEndPc: -1,
              outerStepAfterInner: 0,
              topGuardMinLo: 0,
              topGuardPc: -1,
              bottomGuardMinLo: 0,
            };
            certifiedList.push(cert);
            certifiedByLocal.set(meta.v, cert);
          });
        }
      }
    }

    if (budgetFailure !== null) {
      return budgetFailure;
    }

    stepSummariesOut.set(li, stepSummaryMap);
    if (certifiedList.length > 0) {
      certifiedOut.set(li, certifiedList);
      certifiedByLoopAndLocal.set(li, certifiedByLocal);
      continue;
    }

    if (specificFailure !== null) {
      const sf: Failure = specificFailure;
      if (waiverChecker !== null && sf.offset !== null) {
        const exId = waiverChecker({
          funcIndex,
          offset: sf.offset,
          code: sf.code,
          message: sf.message,
          bytesHex: sf.bytesHex,
        });
        if (exId !== null) {
          if (waivedOut !== null) {
            waivedOut.push({
              funcIndex,
              offset: sf.offset,
              code: sf.code,
              message: sf.message,
              bytesHex: sf.bytesHex,
              exceptionId: exId,
            });
          }
          continue;
        }
      }
      return sf;
    }
    return {
      code: "unbounded-loop",
      message: `loop at offset ${String(hdrInsn.offset)} has no certified monotone induction variable with a wrap-safe back-edge guard`,
      offset: hdrInsn.offset,
      bytesHex: hdrInsn.bytesHex,
      invariant: "bounded-loops",
    };
  }
  return null;
}

type LoopRestoreSum = {
  p: number;
  r: number;
  bound: number;
  restorePc: number;
};

type FrameEntry = {
  opcode: number;
  headerPc: number;
  startTypes: readonly number[];
  endTypes: readonly number[];
  height: number;
  unreachable: boolean;
  /** True when the enclosing frame was already unreachable on entry to this block. */
  entryUnreachable: boolean;
  preIfLocals: AbsVal[] | null;
  preIfVersions: number[] | null;
  preIfRel: RelState | null;
  preIfMinPages: readonly number[] | null;
  preIfDroppedData: ReadonlySet<number> | null;
  preIfDroppedElem: ReadonlySet<number> | null;
  entryParamAbs: AbsVal[] | null;
  thenEndLocals: AbsVal[] | null;
  thenEndRel: RelState | null;
  thenEndMinPages: readonly number[] | null;
  thenEndDroppedData: ReadonlySet<number> | null;
  thenEndDroppedElem: ReadonlySet<number> | null;
  thenEndResults: AbsVal[] | null;
  blockExitLocals: AbsVal[] | null;
  blockExitRel: RelState | null;
  blockExitMinPages: readonly number[] | null;
  blockExitDroppedData: ReadonlySet<number> | null;
  blockExitDroppedElem: ReadonlySet<number> | null;
  blockExitResults: AbsVal[] | null;
  ifCondCmp: CmpMeta | null;
  ifCondCompoundOp: "and" | "or" | null;
  ifCondCompoundCmps: readonly CmpMeta[] | null;
  ifCondCompoundComplete: boolean;
  ifCondGrowGuard: GrowGuardMeta | null;
  ifCondLocal: number;
  ifCondLocalVersion: number;
  /** True if the `then` arm of an `if`/`else` contained any branch back to an enclosing loop. */
  thenBranchedToLoop: boolean;
  /** True if the currently executing arm of this frame contained any branch back to an enclosing loop. */
  curArmBranchedToLoop: boolean;
  loopIdx: number;
  loopRestoreSums: LoopRestoreSum[] | null;
};

type WasmDataSegmentBound = {
  readonly mode: "active" | "passive";
  readonly dataLength: number;
};

type WasmElementSegmentBound = {
  readonly mode: "active" | "passive" | "declarative";
  readonly refType: WasmRefType;
  readonly length: number;
};

type WasmMemoryBound = {
  minBytes: number;
  maxPages: number;
  hasExplicitMax: boolean;
  /** True when the memory may start larger than `minPages` or be grown externally (imported, exported, shared, or standalone leaf context). */
  canGrowExternally?: boolean;
  /** True when the linear memory is declared shared (`0x03`/`0x07`). */
  isShared?: boolean;
  /** True when the linear memory is imported rather than locally defined. */
  isImported?: boolean;
  /** True when this specific linear memory uses 64-bit addressing (`memory64`). */
  isMemory64?: boolean;
};

function funcTypesEqual(a: WasmFuncType, b: WasmFuncType): boolean {
  if (a.params.length !== b.params.length || a.results.length !== b.results.length) return false;
  for (let i = 0; i < a.params.length; i++) {
    if (a.params[i] !== b.params[i]) return false;
  }
  for (let i = 0; i < a.results.length; i++) {
    if (a.results[i] !== b.results[i]) return false;
  }
  return true;
}

function checkTableAccess(
  idx: AbsVal,
  tableSize: number,
  insn: WasmInsn,
): Failure | null {
  if (idx.kind === "ref") {
    return {
      code: "wasm-type-mismatch",
      message: `${insn.mnemonic} index cannot be an opaque reference value`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "type-safety",
    };
  }
  if (tableSize <= 0) {
    return {
      code: "table-out-of-bounds",
      message: `${insn.mnemonic} accesses empty table (size 0)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "table-bounds",
    };
  }
  if ((idx.kind === "int" || idx.kind === "len") && idx.hi < tableSize) {
    return null;
  }
  return {
    code: "table-out-of-bounds",
    message: `${insn.mnemonic} index is not proven within local table size (${String(tableSize)})`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    invariant: "table-bounds",
  };
}

function checkTableBulkRange(
  base: AbsVal,
  count: AbsVal,
  bound: number,
  insn: WasmInsn,
  label: string,
  wasDropped: boolean = false,
): Failure | null {
  if (base.kind === "ref" || count.kind === "ref") {
    return {
      code: "wasm-type-mismatch",
      message: `${insn.mnemonic} ${label} operand cannot be an opaque reference value`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "type-safety",
    };
  }
  if (
    (base.kind !== "int" && base.kind !== "len") ||
    (count.kind !== "int" && count.kind !== "len") ||
    base.lo < 0 ||
    base.hi < base.lo ||
    count.lo < 0 ||
    count.hi < count.lo
  ) {
    return {
      code: "table-out-of-bounds",
      message: `${insn.mnemonic} ${label} range is not proven within size (${String(bound)})`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "table-bounds",
    };
  }
  if (base.hi + count.hi > U32_MAX + 1) {
    return {
      code: "table-out-of-bounds",
      message: `${insn.mnemonic} ${label} range upper bound (${String(base.hi)} + ${String(count.hi)}) can wrap 32 bits`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "table-bounds",
    };
  }
  if (count.hi <= bound && base.hi <= bound - count.hi) {
    return null;
  }
  return {
    code: "table-out-of-bounds",
    message: wasDropped
      ? `${insn.mnemonic} ${label} may already be dropped (effective size 0)`
      : `${insn.mnemonic} ${label} range is not proven within size (${String(bound)})`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    invariant: "table-bounds",
  };
}

function checkDataSegmentBulkRange(
  src: AbsVal,
  count: AbsVal,
  bound: number,
  insn: WasmInsn,
  dataIdx: number,
  wasDropped: boolean,
): Failure | null {
  if (src.kind === "ref" || count.kind === "ref") {
    return {
      code: "opaque-ref-memory-access",
      message: `${insn.mnemonic} cannot use an opaque reference value as a data segment operand`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "type-safety",
    };
  }
  if (
    (src.kind !== "int" && src.kind !== "len") ||
    (count.kind !== "int" && count.kind !== "len") ||
    src.lo < 0 ||
    src.hi < src.lo ||
    count.lo < 0 ||
    count.hi < count.lo
  ) {
    return {
      code: "memory-out-of-bounds",
      message: `${insn.mnemonic} source range is not proven within data segment ${String(dataIdx)} (${String(bound)} bytes)`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (src.hi + count.hi > U32_MAX + 1) {
    return {
      code: "memory-wrap-unsafe",
      message: `${insn.mnemonic} source range upper bound (${String(src.hi)} + ${String(count.hi)}) can wrap 32 bits`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
      invariant: "memory-bounds",
    };
  }
  if (count.hi <= bound && src.hi <= bound - count.hi) {
    return null;
  }
  return {
    code: "memory-out-of-bounds",
    message: wasDropped
      ? `${insn.mnemonic} accesses data segment ${String(dataIdx)} which may already be dropped (effective size 0)`
      : `${insn.mnemonic} source range exceeds data segment ${String(dataIdx)} (${String(bound)} bytes)`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    invariant: "memory-bounds",
  };
}

function isNegOneI32(v: AbsVal): boolean {
  return v.width === 32 && v.kind === "int" && v.lo === U32_MAX && v.hi === U32_MAX;
}

function isNegOneI64(v: AbsVal): boolean {
  return (
    v.width === 64 &&
    v.tnum64 !== undefined &&
    v.tnum64.mLo === 0 &&
    v.tnum64.mHi === 0 &&
    (v.tnum64.vLo >>> 0) === 0xffffffff &&
    (v.tnum64.vHi >>> 0) === 0xffffffff
  );
}

function isZeroConstAbs(v: AbsVal): boolean {
  return v.kind === "int" && v.lo === 0 && v.hi === 0;
}

/**
 * Recognizes comparisons that prove a `memory.grow` return value succeeded (`prev != -1` or
 * `prev >=s 0`, and their negations `prev == -1` / `prev <s 0`, in both operand orders).
 */
function detectGrowGuard(
  op: number,
  width: 32 | 64,
  lhs: AbsVal,
  rhs: AbsVal,
  lhsLoc: number,
  lhsVer: number,
  rhsLoc: number,
  rhsVer: number,
): GrowGuardMeta | null {
  const isNegOne = width === 32 ? isNegOneI32 : isNegOneI64;
  // Normalize i64 comparison opcodes (`0x51..0x5a`) to i32 comparison opcodes (`0x46..0x4f`).
  const normOp = width === 64 ? op - 11 : op;
  const lhsGm = lhs.growMeta !== undefined && lhs.growMeta !== null && lhs.growMeta.width === width ? lhs.growMeta : null;
  const rhsGm = rhs.growMeta !== undefined && rhs.growMeta !== null && rhs.growMeta.width === width ? rhs.growMeta : null;

  const make = (gm: GrowResultMeta, onTrue: boolean, srcLocal: number, srcVersion: number): GrowGuardMeta => ({
    memIdx: gm.memIdx,
    prevMinPages: gm.prevMinPages,
    newMinPages: gm.newMinPages,
    maxPages: gm.maxPages,
    deltaLo: gm.deltaLo,
    onTrue,
    width,
    srcLocal,
    srcVersion,
  });

  if (lhsGm !== null) {
    if (normOp === 0x47 && isNegOne(rhs)) return make(lhsGm, true, lhsLoc, lhsVer);  // prev != -1
    if (normOp === 0x46 && isNegOne(rhs)) return make(lhsGm, false, lhsLoc, lhsVer); // prev == -1
    if (normOp === 0x4e && isZeroConstAbs(rhs)) return make(lhsGm, true, lhsLoc, lhsVer);  // prev >=s 0
    if (normOp === 0x48 && isZeroConstAbs(rhs)) return make(lhsGm, false, lhsLoc, lhsVer); // prev <s 0
  }
  if (rhsGm !== null) {
    if (normOp === 0x47 && isNegOne(lhs)) return make(rhsGm, true, rhsLoc, rhsVer);  // -1 != prev
    if (normOp === 0x46 && isNegOne(lhs)) return make(rhsGm, false, rhsLoc, rhsVer); // -1 == prev
    if (normOp === 0x4c && isZeroConstAbs(lhs)) return make(rhsGm, true, rhsLoc, rhsVer);  // 0 <=s prev
    if (normOp === 0x4a && isZeroConstAbs(lhs)) return make(rhsGm, false, rhsLoc, rhsVer); // 0 >s prev
  }
  return null;
}

/**
 * Checks whether a non-constant `call_indirect` index `idxVal` can reach a `null` slot
 * (or an out-of-bounds index) on an immutable table that contains `ref.null` holes.
 * Returns `false` ONLY when `idxVal` is statically proven within `[0, immTable.size - 1]`
 * and every concrete slot matching its `[lo, hi]`, `tnum32`, and `alignMod` is non-null.
 */
function canIndirectIndexReachNullSlot(
  idxVal: AbsVal,
  immTable: WasmImmutableTable,
  workBudget: { remaining: number },
): "no" | "yes" | "budget" {
  if (!immTable.hasNullSlots) return "no";
  if ((idxVal.kind !== "int" && idxVal.kind !== "len") || idxVal.lo < 0 || idxVal.hi >= immTable.size) {
    return "yes";
  }
  const t32 = idxVal.tnum32;
  const alignMask = idxVal.alignMod > 1 ? idxVal.alignMod - 1 : 0;
  for (let s = idxVal.lo; s <= idxVal.hi; s++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return "budget";
    if (alignMask !== 0 && (s & alignMask) !== 0) continue;
    if (t32 !== undefined && !tnumContains32(t32, s)) continue;
    if (immTable.slots[s] === null || immTable.slots[s] === undefined) {
      return "yes";
    }
  }
  return "no";
}

function joinMinPagesArrays(a: readonly number[], b: readonly number[]): readonly number[] {
  if (a === b) return a;
  let allA = true;
  let allB = true;
  for (let i = 0; i < a.length; i++) {
    const va = a[i] as number;
    const vb = b[i] as number;
    if (va > vb) allA = false;
    if (vb > va) allB = false;
  }
  if (allA) return a;
  if (allB) return b;
  const out: number[] = new Array<number>(a.length);
  for (let i = 0; i < a.length; i++) {
    const va = a[i] as number;
    const vb = b[i] as number;
    out[i] = va < vb ? va : vb;
  }
  return out;
}

function verifyFunctionBody(
  insns: readonly WasmInsn[],
  rawBytesLength: number,
  localsDecls: readonly WasmLocalDecl[],
  sig: WasmFuncType,
  profile: WasmProfile,
  memories: readonly WasmMemoryBound[],
  callCtx: WasmCallContext | null,
  moduleTypes: readonly WasmFuncType[],
  moduleGlobals: readonly { valType: WasmValType; mutable: boolean }[],
  allowImplicitReturnEnd: boolean,
  grantLeafAbiBounds: boolean,
  prebuiltCalleeMap: ReadonlyMap<number, WasmCalleeSpec> | null = null,
  workBudget: { remaining: number } | null = null,
  subRegions: readonly WasmMemorySubRegion[] = [],
  immutableTables: ReadonlyMap<number, WasmImmutableTable> | null = null,
  moduleTypeSigIds: readonly number[] | null = null,
  moduleTables: readonly WasmTableBound[] = [],
  totalFuncCount: number = 0,
  declaredFuncs: ReadonlySet<number> | null = null,
  waiverChecker: WasmWaiverChecker | null = null,
  waivedOut: WasmWaivedSite[] | null = null,
  ptrAlign: AlignMod = 1,
  workerOnly: boolean = false,
  entryPrecondition: WasmEntryAbiPrecondition | null = null,
  allowBoundedMemoryGrow: boolean = false,
  allowRelaxedSimd: boolean = false,
  allowWideArithmetic: boolean = false,
  structBounds: WasmStructBoundsSpec | null = null,
  forbidMemoryGrow: boolean = false,
  allowReadOnlyMem1: boolean = false,
  moduleDataSegments: readonly WasmDataSegmentBound[] | null = null,
  hasDataCount: boolean = false,
  initialDroppedDataSegs: ReadonlySet<number> | null = null,
  moduleElements: readonly WasmElementSegmentBound[] | null = null,
  initialDroppedElemSegs: ReadonlySet<number> | null = null,
): { ok: true; facts: WasmLeafFacts; indirectNullTrapPossible?: true } | { ok: false; failure: Failure } {
  const allowSimd = profile.simd;
  const allowThreads = profile.threads === true;
  const isStrictKernel = profile.strictKernel === true;
  const allowMemoryGrow = forbidMemoryGrow ? false : resolveEffectiveAllowMemoryGrow(profile, allowBoundedMemoryGrow);
  const isMemory64 = profile.memory.addressType === "i64";
  const memAddrType = isMemory64 ? VAL_I64 : VAL_I32;
  const memAddrWidth: 32 | 64 = isMemory64 ? 64 : 32;
  const mem0MinBytes = memories.length > 0 ? memories[0]!.minBytes : 0;
  const ptrMaxMemBytes = memories.length > 0 ? maxPossibleMemBytes(memories[0]!, allowMemoryGrow) : -1;
  let effectiveMaxInputBytes = profile.maxInputBytes;
  if (entryPrecondition !== null) {
    if (entryPrecondition.kind === "ptr_len") {
      effectiveMaxInputBytes = entryPrecondition.maxLen;
    } else if (entryPrecondition.kind === "multi_ptr_len") {
      let maxB = 0;
      for (let bi = 0; bi < entryPrecondition.buffers.length; bi++) {
        const ml = entryPrecondition.buffers[bi]!.maxLen;
        if (ml > maxB) maxB = ml;
      }
      effectiveMaxInputBytes = maxB;
    }
  }
  const rawMaxLoopUpperBound64 = Math.max(U32_MAX, effectiveMaxInputBytes, mem0MinBytes);
  const maxLoopUpperBound64 =
    rawMaxLoopUpperBound64 > SAFE_U64_MAX - MAX_STEP_MAGNITUDE
      ? SAFE_U64_MAX - MAX_STEP_MAGNITUDE
      : rawMaxLoopUpperBound64;
  const pureOnly = profile.allowedSideEffects.length === 1 && profile.allowedSideEffects[0] === "pure";
  const allowWasiCalls =
    profile.imports.allowWasi === true && profile.allowedSideEffects.indexOf("wasi:preview1") >= 0;

  // Finding 9: Check declared local count against profile cap BEFORE allocating `localTypes`.
  let declaredTotalLocals = sig.params.length;
  if (declaredTotalLocals > profile.maxLocals) {
    return {
      ok: false,
      failure: {
        code: "wasm-locals-limit",
        message: `total locals (${String(declaredTotalLocals)}) exceed profile limit of ${String(profile.maxLocals)}`,
        offset: 0,
        bytesHex: null,
        invariant: "allowlist",
      },
    };
  }
  for (let i = 0; i < localsDecls.length; i++) {
    const decl = localsDecls[i]!;
    if (decl.valType === "v128" && !allowSimd) {
      return {
        ok: false,
        failure: {
          code: "simd-disallowed",
          message: "v128 local is disallowed by profile",
          offset: 0,
          bytesHex: null,
          invariant: "allowlist",
        },
      };
    }
    declaredTotalLocals += decl.count;
    if (declaredTotalLocals > profile.maxLocals) {
      return {
        ok: false,
        failure: {
          code: "wasm-locals-limit",
          message: `total locals (${String(declaredTotalLocals)}) exceed profile limit of ${String(profile.maxLocals)}`,
          offset: 0,
          bytesHex: null,
          invariant: "allowlist",
        },
      };
    }
  }

  const localTypes: number[] = [];
  for (let i = 0; i < sig.params.length; i++) {
    const pt = sig.params[i] as WasmValType;
    if (pt === "v128" && !allowSimd) {
      return {
        ok: false,
        failure: {
          code: "simd-disallowed",
          message: "v128 parameter is disallowed by profile",
          offset: 0,
          bytesHex: null,
          invariant: "allowlist",
        },
      };
    }
    localTypes.push(valTypeCode(pt));
  }
  for (let i = 0; i < localsDecls.length; i++) {
    const decl = localsDecls[i]!;
    const code = valTypeCode(decl.valType);
    for (let j = 0; j < decl.count; j++) {
      localTypes.push(code);
    }
  }

  const fnResults: number[] = [];
  for (let i = 0; i < sig.results.length; i++) {
    const rt = sig.results[i] as WasmValType;
    if (rt === "v128" && !allowSimd) {
      return {
        ok: false,
        failure: {
          code: "simd-disallowed",
          message: "v128 result is disallowed by profile",
          offset: 0,
          bytesHex: null,
          invariant: "allowlist",
        },
      };
    }
    fnResults.push(valTypeCode(rt));
  }

  let calleeMap: ReadonlyMap<number, WasmCalleeSpec>;
  if (prebuiltCalleeMap !== null) {
    calleeMap = prebuiltCalleeMap;
  } else {
    const built = new Map<number, WasmCalleeSpec>();
    if (callCtx !== null) {
      for (let i = 0; i < callCtx.callees.length; i++) {
        const c = callCtx.callees[i]!;
        built.set(c.index, c);
      }
      propagateCalleeEffects(built);
    }
    calleeMap = built;
  }

  // Finding 1: Only grant `(ptr, len <= maxLen)` ABI bounds when explicitly authorized by
  // `entryPrecondition` (contract-derived) or `grantLeafAbiBounds` (CLI default on non-catalog leaves).
  // Never infer `(ptr, len <= 4096)` when `entryPrecondition` is `{ kind: "none" }`.
  const abiParamType: WasmValType = isMemory64 ? "i64" : "i32";
  const structByName = new Map<string, WasmStructTypeSpec>();
  const paramStructMap = new Map<number, WasmStructTypeSpec>();
  if (structBounds !== null) {
    const structCheck = validateWasmStructBoundsStructure(structBounds, isMemory64);
    if (structCheck.ok === false) {
      return {
        ok: false,
        failure: {
          code: "invalid-struct-bounds",
          message: structCheck.message,
          offset: 0,
          bytesHex: null,
          invariant: "memory-bounds",
        },
      };
    }
    for (let i = 0; i < structBounds.structs.length; i++) {
      const s = structBounds.structs[i]!;
      structByName.set(s.name, s);
    }
    for (let i = 0; i < structBounds.params.length; i++) {
      const pb = structBounds.params[i]!;
      if (pb.param >= sig.params.length) {
        return {
          ok: false,
          failure: {
            code: "invalid-struct-bounds",
            message: `struct-bounds param ${String(pb.param)} out of range for function with ${String(sig.params.length)} parameter(s)`,
            offset: 0,
            bytesHex: null,
            invariant: "memory-bounds",
          },
        };
      }
      if (sig.params[pb.param] !== abiParamType) {
        return {
          ok: false,
          failure: {
            code: "invalid-struct-bounds",
            message: `struct-bounds param ${String(pb.param)} requires ${abiParamType} parameter, got ${sig.params[pb.param] as string}`,
            offset: 0,
            bytesHex: null,
            invariant: "memory-bounds",
          },
        };
      }
      paramStructMap.set(pb.param, structByName.get(pb.struct)!);
    }
  }

  const entryBuffers: WasmEntryBufferPrecondition[] = [];
  const ptrBufByParam = new Map<number, number>();
  const lenBufIdsByParam = new Map<number, number[]>();
  const maxLenByLenLocal = new Map<number, number>();
  const lenLocalByBuf: number[] = [];
  const maxLenByBuf: number[] = [];
  const ptrRegionByBuf: (WasmMemorySubRegion | null)[] = [];

  if (entryPrecondition !== null) {
    let rawBuffers: readonly WasmEntryBufferPrecondition[];
    if (entryPrecondition.kind === "ptr_len") {
      const oneBuf: WasmEntryBufferPrecondition = {
        ptrParam: entryPrecondition.ptrParam,
        lenParam: entryPrecondition.lenParam,
        maxLen: entryPrecondition.maxLen,
        ptrAlign: entryPrecondition.ptrAlign,
      };
      if (entryPrecondition.ptrRegion !== undefined) oneBuf.ptrRegion = entryPrecondition.ptrRegion;
      rawBuffers = [oneBuf];
    } else if (entryPrecondition.kind === "multi_ptr_len") {
      rawBuffers = entryPrecondition.buffers;
    } else {
      rawBuffers = [];
    }
    if (entryPrecondition.kind === "multi_ptr_len" && (rawBuffers.length === 0 || rawBuffers.length > MAX_WASM_ENTRY_BUFFERS)) {
      return {
        ok: false,
        failure: {
          code: "contract-violation",
          message: `multi_ptr_len entry_preconditions requires 1..${String(MAX_WASM_ENTRY_BUFFERS)} buffers`,
          offset: 0,
          bytesHex: null,
          invariant: "allowlist",
        },
      };
    }
    for (let bi = 0; bi < rawBuffers.length; bi++) {
      const buf = rawBuffers[bi]!;
      if (
        buf.ptrParam < 0 ||
        buf.ptrParam >= sig.params.length ||
        buf.lenParam < 0 ||
        buf.lenParam >= sig.params.length ||
        buf.ptrParam === buf.lenParam ||
        sig.params[buf.ptrParam] !== abiParamType ||
        sig.params[buf.lenParam] !== abiParamType ||
        buf.maxLen < 0 ||
        buf.maxLen > profile.maxInputBytes ||
        buf.maxLen > mem0MinBytes ||
        (buf.ptrAlign !== 1 && buf.ptrAlign !== 2 && buf.ptrAlign !== 4 && buf.ptrAlign !== 8 && buf.ptrAlign !== 16)
      ) {
        return {
          ok: false,
          failure: {
            code: "contract-violation",
            message: "declared entry_preconditions do not match function parameter types, alignment, profile cap, or memory 0 bounds",
            offset: 0,
            bytesHex: null,
            invariant: "allowlist",
          },
        };
      }
      if (ptrBufByParam.has(buf.ptrParam)) {
        return {
          ok: false,
          failure: {
            code: "contract-violation",
            message: `duplicate ptr_param ${String(buf.ptrParam)} in entry_preconditions`,
            offset: 0,
            bytesHex: null,
            invariant: "allowlist",
          },
        };
      }
      if (paramStructMap.has(buf.ptrParam) || paramStructMap.has(buf.lenParam)) {
        return {
          ok: false,
          failure: {
            code: "invalid-struct-bounds",
            message: "struct-bounds parameter cannot overlap ptr_len entry precondition",
            offset: 0,
            bytesHex: null,
            invariant: "memory-bounds",
          },
        };
      }
      let boundRegion: WasmMemorySubRegion | null = null;
      if (buf.ptrRegion !== undefined) {
        for (let ri = 0; ri < subRegions.length; ri++) {
          const r = subRegions[ri]!;
          if ((r.memIdx ?? 0) === 0 && r.name === buf.ptrRegion) {
            boundRegion = r;
            break;
          }
        }
        if (boundRegion === null) {
          return {
            ok: false,
            failure: {
              code: "invalid-memory-region",
              message: `entry_preconditions ptr_region "${buf.ptrRegion}" does not match any declared memory-0 linear-memory sub-region`,
              offset: 0,
              bytesHex: null,
              invariant: "memory-regions",
            },
          };
        }
        if (buf.maxLen > boundRegion.size) {
          return {
            ok: false,
            failure: {
              code: "invalid-memory-region",
              message: `entry_preconditions max_len (${String(buf.maxLen)}) exceeds bound ptr_region "${buf.ptrRegion}" size (${String(boundRegion.size)})`,
              offset: 0,
              bytesHex: null,
              invariant: "memory-regions",
            },
          };
        }
      }
      entryBuffers.push(buf);
      ptrBufByParam.set(buf.ptrParam, bi);
      lenLocalByBuf.push(buf.lenParam);
      maxLenByBuf.push(buf.maxLen);
      ptrRegionByBuf.push(boundRegion);
      let list = lenBufIdsByParam.get(buf.lenParam);
      if (list === undefined) {
        list = [];
        lenBufIdsByParam.set(buf.lenParam, list);
      }
      list.push(bi);
      const prevMax = maxLenByLenLocal.get(buf.lenParam);
      if (prevMax === undefined || buf.maxLen < prevMax) {
        maxLenByLenLocal.set(buf.lenParam, buf.maxLen);
      }
    }
    // Fail closed if any len_param collides with any buffer's ptr_param.
    for (const lp of lenBufIdsByParam.keys()) {
      if (ptrBufByParam.has(lp)) {
        return {
          ok: false,
          failure: {
            code: "contract-violation",
            message: `parameter ${String(lp)} cannot be both ptr_param and len_param in entry_preconditions`,
            offset: 0,
            bytesHex: null,
            invariant: "allowlist",
          },
        };
      }
    }
    // Validate disjoint_pairs against declared ptr_param entries.
    if (entryPrecondition.kind === "multi_ptr_len" && entryPrecondition.disjointPairs !== undefined) {
      for (let pi = 0; pi < entryPrecondition.disjointPairs.length; pi++) {
        const pair = entryPrecondition.disjointPairs[pi]!;
        const a = pair[0];
        const b = pair[1];
        if (a === b || !ptrBufByParam.has(a) || !ptrBufByParam.has(b)) {
          return {
            ok: false,
            failure: {
              code: "contract-violation",
              message: `disjoint_pairs[${String(pi)}] must reference two distinct declared ptr_param indices`,
              offset: 0,
              bytesHex: null,
              invariant: "allowlist",
            },
          };
        }
      }
    }
  } else if (structBounds === null) {
    const isPtrLenAbi =
      grantLeafAbiBounds &&
      sig.params.length >= 2 &&
      sig.params[0] === abiParamType &&
      sig.params[1] === abiParamType;
    if (isPtrLenAbi) {
      entryBuffers.push({ ptrParam: 0, lenParam: 1, maxLen: effectiveMaxInputBytes, ptrAlign });
      ptrBufByParam.set(0, 0);
      lenLocalByBuf.push(1);
      maxLenByBuf.push(effectiveMaxInputBytes);
      ptrRegionByBuf.push(null);
      lenBufIdsByParam.set(1, [0]);
      maxLenByLenLocal.set(1, effectiveMaxInputBytes);
    }
  }

  const lenLocalIdx = lenLocalByBuf.length > 0 ? (lenLocalByBuf[0] as number) : -1;
  const effectivePtrAlign: AlignMod = entryBuffers.length > 0 ? entryBuffers[0]!.ptrAlign : ptrAlign;

  const initLocals = (): AbsVal[] => {
    const arr: AbsVal[] = [];
    for (let i = 0; i < localTypes.length; i++) {
      const lt = localTypes[i] as number;
      if (i < sig.params.length) {
        const boundStruct = paramStructMap.get(i);
        const ptrBufId = ptrBufByParam.get(i);
        const lenBufIds = lenBufIdsByParam.get(i);
        if (boundStruct !== undefined) {
          arr.push(
            makeStructPtr(
              boundStruct.name,
              boundStruct.size,
              boundStruct.access,
              0,
              0,
              i,
              0,
              memAddrWidth,
              effectivePtrAlign,
            ),
          );
        } else if (ptrBufId !== undefined) {
          const bSpec = entryBuffers[ptrBufId]!;
          arr.push(makePtr(0, 0, bSpec.lenParam >= 0 ? 0 : null, i, 0, memAddrWidth, bSpec.ptrAlign, undefined, undefined, ptrBufId));
        } else if (lenBufIds !== undefined) {
          const maxL = maxLenByLenLocal.get(i) ?? effectiveMaxInputBytes;
          arr.push(makeLen(0, maxL, i, 0, memAddrWidth, 1, undefined, undefined, lenBufIds));
        } else {
          const p = defaultAbsForType(lt, i, 0);
          p.localIdx = i;
          p.localVersion = 0;
          arr.push(p);
        }
      } else if (lt === VAL_I32) {
        arr.push(makeInt(0, 0, null, i, 0, 0));
      } else if (lt === VAL_I64) {
        arr.push(makeInt64(0, 0, null, i, 0, 0));
      } else {
        arr.push(defaultAbsForType(lt, i, 0));
      }
    }
    return arr;
  };

  const loopRanges: LoopRange[] = [];
  const loopMutatedLocals: Set<number>[] = [];
  const loopHasBackEdgeCandidate: boolean[] = [];
  const loopHeaderToIdx = new Map<number, number>();
  {
    const openLoops: { loopIdx: number; depth: number }[] = [];
    const openLoopByDepth = new Map<number, number>();
    let depth = 0;
    for (let pc = 0; pc < insns.length; pc++) {
      if (workBudget !== null) {
        workBudget.remaining -= 1;
        if (workBudget.remaining < 0) {
          const curInsn = insns[pc] as WasmInsn;
          return {
            ok: false,
            failure: {
              code: "wasm-verify-budget",
              message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
              offset: curInsn.offset,
              bytesHex: curInsn.bytesHex,
              invariant: "capacity",
            },
          };
        }
      }
      const insn = insns[pc] as WasmInsn;
      const op = insn.opcode;
      if (op === 0x03) {
        depth += 1;
        const idx = loopRanges.length;
        loopRanges.push({
          headerPc: pc,
          endPc: insns.length - 1,
          ctrlDepth: depth,
          backEdges: [],
          exitGuards: [],
        });
        loopMutatedLocals.push(new Set<number>());
        loopHasBackEdgeCandidate.push(false);
        loopHeaderToIdx.set(pc, idx);
        openLoops.push({ loopIdx: idx, depth });
        openLoopByDepth.set(depth, idx);
      } else if (op === 0x02 || op === 0x04) {
        depth += 1;
      } else if (op === WASM_END_BYTE) {
        if (openLoops.length > 0 && openLoops[openLoops.length - 1]!.depth === depth) {
          const top = openLoops.pop()!;
          openLoopByDepth.delete(top.depth);
          loopRanges[top.loopIdx]!.endPc = pc;
        }
        if (depth > 0) depth -= 1;
      } else if ((op === 0x0c || op === 0x0d) && insn.imm.kind === "u32") {
        const hitLoop = openLoopByDepth.get(depth - insn.imm.value);
        if (hitLoop !== undefined) {
          loopHasBackEdgeCandidate[hitLoop] = true;
        }
      } else if (op === 0x0e && insn.imm.kind === "br_table") {
        const defHit = openLoopByDepth.get(depth - insn.imm.defaultTarget);
        if (defHit !== undefined) loopHasBackEdgeCandidate[defHit] = true;
        if (openLoopByDepth.size > 0) {
          for (let ti = 0; ti < insn.imm.targets.length; ti++) {
            const tHit = openLoopByDepth.get(depth - (insn.imm.targets[ti] as number));
            if (tHit !== undefined) loopHasBackEdgeCandidate[tHit] = true;
          }
        }
      } else if ((op === 0x21 || op === 0x22) && insn.imm.kind === "u32") {
        for (let k = 0; k < openLoops.length; k++) {
          loopMutatedLocals[openLoops[k]!.loopIdx]!.add(insn.imm.value);
        }
      }
    }
  }

  // Precompute 2-pass sound loop-header alignment & `tnum` residue rules per loop:
  // A mutated local keeps its trailing-zero alignment (and exact low-bit residue when all writes
  // are pure additive steps) ONLY when EVERY write to it anywhere inside the loop (and nested
  // loops) is a constant additive step, a loop-invariant stride local, a constant-shifted/scaled
  // additive step, a constant-masked alignment write (`expr & mask`), or an aligned constant.
  type LoopAlignRule = {
    constAlign: AlignMod;
    strideLocals: Set<number>;
    pureAdditive: boolean;
  };
  const loopAlignStepByLoop: Map<number, LoopAlignRule>[] = [];
  for (let li = 0; li < loopRanges.length; li++) {
    const loop = loopRanges[li]!;
    const mutatedSet = loopMutatedLocals[li]!;
    const stepAlign = new Map<number, LoopAlignRule>();
    const nonStepAlign = new Set<number>();
    const recordRule = (v: number, align: AlignMod, strideLocal: number, pureAdditive: boolean): void => {
      let rule = stepAlign.get(v);
      if (rule === undefined) {
        rule = { constAlign: align, strideLocals: new Set<number>(), pureAdditive };
        stepAlign.set(v, rule);
      } else {
        rule.constAlign = minAlign(rule.constAlign, align);
        if (!pureAdditive) rule.pureAdditive = false;
      }
      if (strideLocal >= 0) rule.strideLocals.add(strideLocal);
    };
    for (let pc = loop.headerPc + 1; pc < loop.endPc; pc++) {
      const insn = insns[pc] as WasmInsn;
      const op = insn.opcode;
      if ((op === 0x21 || op === 0x22) && insn.imm.kind === "u32") {
        const v = insn.imm.value;
        const lt = localTypes[v];
        if (lt !== VAL_I32 && lt !== VAL_I64) {
          nonStepAlign.add(v);
          continue;
        }
        let matched = false;
        const isI32 = lt === VAL_I32;
        const addOp = isI32 ? 0x6a : 0x7c;
        const subOp = isI32 ? 0x6b : 0x7d;
        const mulOp = isI32 ? 0x6c : 0x7e;
        const andOp = isI32 ? 0x71 : 0x83;
        const shlOp = isI32 ? 0x74 : 0x86;
        const constOp = isI32 ? 0x41 : 0x42;
        const readConstLo = (ci: WasmInsn): number | null => {
          if (ci.opcode !== constOp) return null;
          if (isI32 && ci.imm.kind === "i32") return ci.imm.value >>> 0;
          if (!isI32 && ci.imm.kind === "i64") return ci.imm.lo >>> 0;
          return null;
        };
        const readLocalGet = (liInsn: WasmInsn): number =>
          liInsn.opcode === 0x20 && liInsn.imm.kind === "u32" ? liInsn.imm.value : -1;

        // Pattern 1: `v = v +/- const` or `v = v +/- invariantLocal`
        if (pc >= loop.headerPc + 4) {
          const i1 = insns[pc - 3] as WasmInsn;
          const i2 = insns[pc - 2] as WasmInsn;
          const i3 = insns[pc - 1] as WasmInsn;
          if (i3.opcode === addOp || i3.opcode === subOp) {
            const g1 = readLocalGet(i1);
            const g2 = readLocalGet(i2);
            const c1 = readConstLo(i1);
            const c2 = readConstLo(i2);
            if (g1 === v && c2 !== null) {
              recordRule(v, gcd16(c2), -1, true);
              matched = true;
            } else if (i3.opcode === addOp && g2 === v && c1 !== null) {
              recordRule(v, gcd16(c1), -1, true);
              matched = true;
            } else if (g1 === v && g2 >= 0 && g2 !== v && !mutatedSet.has(g2) && localTypes[g2] === lt) {
              recordRule(v, 16, g2, true);
              matched = true;
            } else if (i3.opcode === addOp && g2 === v && g1 >= 0 && g1 !== v && !mutatedSet.has(g1) && localTypes[g1] === lt) {
              recordRule(v, 16, g1, true);
              matched = true;
            }
          }
        }
        // Pattern 2: `v = v +/- (s << const_k)` or `v = v +/- (s * const_c)`
        if (!matched && pc >= loop.headerPc + 6) {
          const i1 = insns[pc - 5] as WasmInsn;
          const i2 = insns[pc - 4] as WasmInsn;
          const i3 = insns[pc - 3] as WasmInsn;
          const i4 = insns[pc - 2] as WasmInsn;
          const i5 = insns[pc - 1] as WasmInsn;
          if (i5.opcode === addOp || i5.opcode === subOp) {
            if (readLocalGet(i1) === v && readLocalGet(i2) >= 0) {
              const c3 = readConstLo(i3);
              if (c3 !== null && i4.opcode === shlOp) {
                const shift = isI32 ? (c3 & 31) : (c3 & 63);
                recordRule(v, shlAlign(1, shift), -1, true);
                matched = true;
              } else if (c3 !== null && i4.opcode === mulOp) {
                recordRule(v, gcd16(c3), -1, true);
                matched = true;
              }
            } else if (i5.opcode === addOp && readLocalGet(i4) === v && readLocalGet(i1) >= 0) {
              const c2 = readConstLo(i2);
              if (c2 !== null && i3.opcode === shlOp) {
                const shift = isI32 ? (c2 & 31) : (c2 & 63);
                recordRule(v, shlAlign(1, shift), -1, true);
                matched = true;
              } else if (c2 !== null && i3.opcode === mulOp) {
                recordRule(v, gcd16(c2), -1, true);
                matched = true;
              }
            }
          }
        }
        // Pattern 3: `v = <expr> & const_mask` (trailing zeros of mask force alignment)
        if (!matched && pc >= loop.headerPc + 3) {
          const iMask = insns[pc - 2] as WasmInsn;
          const iAnd = insns[pc - 1] as WasmInsn;
          if (iAnd.opcode === andOp) {
            const cMask = readConstLo(iMask);
            if (cMask !== null) {
              recordRule(v, gcd16(cMask), -1, false);
              matched = true;
            }
          }
        }
        // Pattern 4: `v = const_c`
        if (!matched && pc >= loop.headerPc + 2) {
          const cVal = readConstLo(insns[pc - 1] as WasmInsn);
          if (cVal !== null) {
            recordRule(v, gcd16(cVal), -1, false);
            matched = true;
          }
        }
        if (!matched) {
          nonStepAlign.add(v);
        }
      }
    }
    nonStepAlign.forEach((v) => stepAlign.delete(v));
    loopAlignStepByLoop.push(stepAlign);
  }

  type LoopEntryRef = {
    width: 32 | 64;
    lo: number;
    hi: number;
    maxMinusLen: number | null;
    maxMinusLenByBuf?: readonly (number | null)[];
    sign: number;
    isPtr?: boolean;
    bufId?: number;
    reqEntryLo?: number;
  };
  const loopEntryRefinements = new Map<number, Map<number, LoopEntryRef>>();
  const loopEntrySnapshots = new Map<number, AbsVal[]>();
  const loopCertifiedInductions = new Map<number, CertifiedInduction[]>();
  const loopStepSummaries = new Map<number, Map<number, LoopStepSummary>>();
  const loopCertifiedDescending = new Map<
    number,
    Map<number, { totalStep: number; singleUncondPc: number; topGuardPc: number; topGuardMinLo: number; bottomGuardMinLo: number }>
  >();

  let finalFacts: WasmLeafFacts | null = null;
  let finalFailure: Failure | null = null;
  let finalIndirectNullTrapPossible = false;

  const lenMutatedSet = new Set<number>();
  if (lenBufIdsByParam.size > 0) {
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i]!;
      if ((insn.opcode === 0x21 || insn.opcode === 0x22) && insn.imm.kind === "u32" && lenBufIdsByParam.has(insn.imm.value)) {
        lenMutatedSet.add(insn.imm.value);
      }
    }
  }
  const lenMutatedAnywhere = lenLocalIdx >= 0 && lenMutatedSet.has(lenLocalIdx);
  const effectiveLenLocalByBuf: readonly number[] | null = lenLocalByBuf.length > 0 ? lenLocalByBuf : null;
  const effectiveMaxLenByBuf: readonly number[] | null = maxLenByBuf.length > 0 ? maxLenByBuf : null;
  const effectivePtrRegionByBuf: readonly (WasmMemorySubRegion | null)[] | null = ptrRegionByBuf.length > 0 ? ptrRegionByBuf : null;

  type CachedCallSig = {
    readonly params: readonly number[];
    readonly results: readonly number[];
    readonly resultsMatchFn: boolean;
  };
  const bodyWorkBudget = workBudget ?? { remaining: MAX_MODULE_VERIFY_WORK };
  const calleeSigCache = new Map<number, CachedCallSig>();
  const typeSigCache = new Map<number, CachedCallSig>();
  const getCachedSig = (
    cache: Map<number, CachedCallSig>,
    key: number,
    rawParams: readonly WasmValType[],
    rawResults: readonly WasmValType[],
  ): CachedCallSig => {
    const hit = cache.get(key);
    if (hit !== undefined) return hit;
    const params: number[] = [];
    for (let i = 0; i < rawParams.length; i++) params.push(valTypeCode(rawParams[i]!));
    const results: number[] = [];
    for (let i = 0; i < rawResults.length; i++) results.push(valTypeCode(rawResults[i]!));
    const entry: CachedCallSig = { params, results, resultsMatchFn: valTypeListEqual(results, fnResults) };
    cache.set(key, entry);
    return entry;
  };

  const MAX_STRUCT_STORE_HISTORY = 64;
  type StructStoreEvent = {
    structName: string;
    baseLocalIdx: number;
    baseLocalVer: number;
    wStart: number;
    wEnd: number;
  };
  const loopStructStores: StructStoreEvent[][] = [];
  const loopInvalidatesAllStructs: boolean[] = [];
  const loopDroppedDataByLoop: (Set<number> | null)[] = [];
  const loopDroppedElemByLoop: (Set<number> | null)[] = [];
  for (let li = 0; li < loopRanges.length; li++) {
    loopStructStores.push([]);
    loopInvalidatesAllStructs.push(false);
    loopDroppedDataByLoop.push(null);
    loopDroppedElemByLoop.push(null);
  }
  if (loopRanges.length > 0) {
    // Single O(insns) pass to collect data.drop / elem.drop per enclosing loop, charged to bodyWorkBudget.
    const openBlockLoops: number[] = [];
    const activeLoops: number[] = [];
    for (let pi = 0; pi < insns.length; pi++) {
      const insn = insns[pi]!;
      const op = insn.opcode;
      if (op === 0x02 || op === 0x03 || op === 0x04) {
        const lIdx = op === 0x03 ? (loopHeaderToIdx.get(pi) ?? -1) : -1;
        openBlockLoops.push(lIdx);
        if (lIdx >= 0) activeLoops.push(lIdx);
      } else if (op === WASM_END_BYTE) {
        const popped = openBlockLoops.pop();
        if (popped !== undefined && popped >= 0) {
          activeLoops.pop();
        }
      } else if (op === 0xfc && activeLoops.length > 0) {
        if (insn.subOpcode === 9 && insn.imm.kind === "u32") {
          const dIdx = insn.imm.value;
          const isPassive =
            moduleDataSegments !== null &&
            dIdx < moduleDataSegments.length &&
            moduleDataSegments[dIdx]!.mode === "passive";
          if (isPassive && (initialDroppedDataSegs === null || !initialDroppedDataSegs.has(dIdx))) {
            bodyWorkBudget.remaining -= activeLoops.length;
            if (bodyWorkBudget.remaining < 0) {
              return {
                ok: false,
                failure: {
                  code: "wasm-verify-budget",
                  message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
                  offset: insn.offset,
                  bytesHex: insn.bytesHex,
                  invariant: "capacity",
                },
              };
            }
            for (let ai = 0; ai < activeLoops.length; ai++) {
              const li = activeLoops[ai] as number;
              let s = loopDroppedDataByLoop[li]!;
              if (s === null) {
                s = new Set<number>();
                loopDroppedDataByLoop[li] = s;
              }
              s.add(dIdx);
            }
          }
        } else if (insn.subOpcode === 13 && insn.imm.kind === "u32") {
          const eIdx = insn.imm.value;
          const isPassive =
            moduleElements !== null &&
            eIdx < moduleElements.length &&
            moduleElements[eIdx]!.mode === "passive";
          if (isPassive && (initialDroppedElemSegs === null || !initialDroppedElemSegs.has(eIdx))) {
            bodyWorkBudget.remaining -= activeLoops.length;
            if (bodyWorkBudget.remaining < 0) {
              return {
                ok: false,
                failure: {
                  code: "wasm-verify-budget",
                  message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
                  offset: insn.offset,
                  bytesHex: insn.bytesHex,
                  invariant: "capacity",
                },
              };
            }
            for (let ai = 0; ai < activeLoops.length; ai++) {
              const li = activeLoops[ai] as number;
              let s = loopDroppedElemByLoop[li]!;
              if (s === null) {
                s = new Set<number>();
                loopDroppedElemByLoop[li] = s;
              }
              s.add(eIdx);
            }
          }
        }
      }
    }
  }

  const baseDroppedData: ReadonlySet<number> | null = initialDroppedDataSegs;
  const baseDroppedElem: ReadonlySet<number> | null = initialDroppedElemSegs;

  // Bounded widening + narrowing rounds (Cousot & Cousot 1977):
  //   pass 0: discovery/widening pass, certifies loops and derives initial IV refinements.
  //   pass 1..MAX_NARROWING_ROUNDS: optional narrowing rounds when multi-cursor IVs, loop-carried
  //     pointers, or nested loops can tighten further; exits early on fixpoint.
  //   final pass (`isFinalPass === true`): runs all memory, table, import, and strict-kernel checks.
  const MAX_NARROWING_ROUNDS = 3;
  let isFinalPass = false;
  for (let pass = 0; pass <= MAX_NARROWING_ROUNDS + 1; pass++) {
    const activeAlignFacts = new Map<number, AlignFact>();
    const activeStructStores: StructStoreEvent[] = [];
    let allStructsInvalidated = false;
    let indirectNullTrapPossible = false;
    const initMinPages: number[] = [];
    for (let mi = 0; mi < memories.length; mi++) {
      initMinPages.push(Math.floor(memories[mi]!.minBytes / WASM_PAGE_BYTES));
    }
    let curMinPages: readonly number[] = initMinPages;
    // Copy-on-write sets holding ONLY passive segments dynamically dropped along the current path
    // in this function (active/declarative segments and `baseDropped*` are shared read-only).
    let droppedDataSegs: ReadonlySet<number> | null = null;
    let droppedElemSegs: ReadonlySet<number> | null = null;
    bodyWorkBudget.remaining -= insns.length;
    if (bodyWorkBudget.remaining < 0) {
      return {
        ok: false,
        failure: {
          code: "wasm-verify-budget",
          message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
          offset: 0,
          bytesHex: null,
          invariant: "capacity",
        },
      };
    }
    const valTypes: number[] = [];
    const valAbs: AbsVal[] = [];
    const locals: AbsVal[] = initLocals();
    const localVersions: number[] = new Array<number>(localTypes.length).fill(0);
    let relState: RelState = makeRelState();
    const ctrlStack: FrameEntry[] = [
      {
        opcode: 0x00,
        headerPc: -1,
        startTypes: [],
        endTypes: fnResults,
        height: 0,
        unreachable: false,
        entryUnreachable: false,
        preIfLocals: null,
        preIfVersions: null,
        preIfRel: null,
        preIfMinPages: null,
        preIfDroppedData: null,
        preIfDroppedElem: null,
        entryParamAbs: null,
        thenEndLocals: null,
        thenEndRel: null,
        thenEndMinPages: null,
        thenEndDroppedData: null,
        thenEndDroppedElem: null,
        thenEndResults: null,
        blockExitLocals: null,
        blockExitRel: null,
        blockExitMinPages: null,
        blockExitDroppedData: null,
        blockExitDroppedElem: null,
        blockExitResults: null,
        ifCondCmp: null,
        ifCondCompoundOp: null,
        ifCondCompoundCmps: null,
        ifCondCompoundComplete: false,
        ifCondGrowGuard: null,
        ifCondLocal: -1,
        ifCondLocalVersion: -1,
        thenBranchedToLoop: false,
        curArmBranchedToLoop: false,
        loopIdx: -1,
        loopRestoreSums: null,
      },
    ];

    const curMemMinBytes = (memIdx: number): number => {
      const mem = memories[memIdx];
      if (mem === undefined) return 0;
      const grownBytes = (curMinPages[memIdx] ?? 0) * WASM_PAGE_BYTES;
      return grownBytes > mem.minBytes ? grownBytes : mem.minBytes;
    };

    const effectiveMemoriesForCallee = (): readonly WasmMemoryBound[] => {
      let anyGrown = false;
      for (let mi = 0; mi < memories.length; mi++) {
        if ((curMinPages[mi] ?? 0) * WASM_PAGE_BYTES > memories[mi]!.minBytes) {
          anyGrown = true;
          break;
        }
      }
      if (!anyGrown) return memories;
      const out: WasmMemoryBound[] = [];
      for (let mi = 0; mi < memories.length; mi++) {
        const m = memories[mi]!;
        const minB = curMemMinBytes(mi);
        out.push(minB > m.minBytes ? { ...m, minBytes: minB } : m);
      }
      return out;
    };

    const applyGrowGuard = (
      guard: GrowGuardMeta | null,
      branchTaken: boolean,
      targetMinPages: readonly number[],
      targetLocals: AbsVal[] | null,
      refVersions: readonly number[] | null,
    ): readonly number[] => {
      if (guard === null) return targetMinPages;
      if (branchTaken !== guard.onTrue) return targetMinPages;
      let nextMinPages: readonly number[] = targetMinPages;
      const mIdx = guard.memIdx;
      if (mIdx >= 0 && mIdx < targetMinPages.length) {
        const cur = targetMinPages[mIdx] as number;
        if (guard.newMinPages > cur) {
          const copy = targetMinPages.slice();
          copy[mIdx] = guard.newMinPages;
          nextMinPages = copy;
        }
      }
      if (
        targetLocals !== null &&
        refVersions !== null &&
        guard.srcLocal >= 0 &&
        guard.srcLocal < targetLocals.length &&
        refVersions[guard.srcLocal] === guard.srcVersion
      ) {
        const maxPrev = guard.maxPages - guard.deltaLo;
        if (guard.prevMinPages >= 0 && maxPrev >= guard.prevMinPages) {
          const prevVal = targetLocals[guard.srcLocal]!;
          const baseRefined =
            guard.width === 64
              ? makeInt64(guard.prevMinPages, maxPrev)
              : makeInt(guard.prevMinPages, maxPrev);
          const refined: AbsVal = {
            ...baseRefined,
            maxMinusLen: null,
            localIdx: prevVal.localIdx,
            localOffset: 0,
            localVersion: prevVal.localVersion,
            ...(prevVal.growMeta !== undefined ? { growMeta: prevVal.growMeta } : {}),
          };
          targetLocals[guard.srcLocal] = refined;
        }
      }
      return nextMinPages;
    };

    const bumpLocalVersion = (idx: number): void => {
      if (idx >= 0 && idx < localVersions.length) {
        localVersions[idx] = (localVersions[idx] as number) + 1;
      }
    };

    const snapshotLenVersions = (): readonly number[] | undefined => {
      if (lenLocalByBuf.length === 0) return undefined;
      const out: number[] = [];
      for (let bi = 0; bi < lenLocalByBuf.length; bi++) {
        const ll = lenLocalByBuf[bi] as number;
        out.push(ll >= 0 ? (localVersions[ll] as number) : -1);
      }
      return out;
    };

    const currentLenLoByBuf = (memIdx: number): readonly number[] | null => {
      if (memIdx !== 0 || lenLocalByBuf.length === 0) return null;
      const out: number[] = [];
      for (let bi = 0; bi < lenLocalByBuf.length; bi++) {
        const ll = lenLocalByBuf[bi] as number;
        if (!lenMutatedSet.has(ll) && isEntryLenParamForBuf(locals[ll], ll, bi)) {
          out.push(locals[ll]!.lo);
        } else {
          out.push(0);
        }
      }
      return out;
    };

    const applyCondRefinement = (
      targetLocals: AbsVal[],
      targetRel: RelState | null,
      cmp: CmpMeta | null,
      compoundOp: "and" | "or" | null | undefined,
      compoundCmps: readonly CmpMeta[] | null | undefined,
      truth: boolean,
      cmpVersions: readonly number[] | null,
      alignOut: Map<number, AlignFact> | null,
      factVersions: readonly number[] | null,
    ): void => {
      if (cmp !== null) {
        refineLocalsFromCmp(
          targetLocals,
          cmp,
          truth,
          lenLocalIdx,
          effectiveMaxInputBytes,
          cmpVersions,
          false,
          alignOut,
          factVersions,
          targetRel,
          ptrMaxMemBytes,
          effectiveLenLocalByBuf,
          effectiveMaxLenByBuf,
        );
      }
      if (compoundCmps !== undefined && compoundCmps !== null && compoundCmps.length > 0) {
        if ((truth && compoundOp === "and") || (!truth && compoundOp === "or")) {
          for (let ci = 0; ci < compoundCmps.length; ci++) {
            refineLocalsFromCmp(
              targetLocals,
              compoundCmps[ci]!,
              truth,
              lenLocalIdx,
              effectiveMaxInputBytes,
              cmpVersions,
              false,
              alignOut,
              factVersions,
              targetRel,
              ptrMaxMemBytes,
              effectiveLenLocalByBuf,
              effectiveMaxLenByBuf,
            );
          }
        }
      }
    };

    const recordLoopStoreInvalidation = (
      ev: StructStoreEvent | null,
      invalidateAll: boolean,
    ): void => {
      if (pass !== 0) return;
      for (let ci = 0; ci < ctrlStack.length; ci++) {
        const lIdx = ctrlStack[ci]!.loopIdx;
        if (lIdx < 0) continue;
        if (invalidateAll) {
          loopInvalidatesAllStructs[lIdx] = true;
        } else if (ev !== null) {
          // Inside a loop, local versions may differ across iterations unless loop-invariant;
          // invalidate all structs conservatively if the base local is mutated in this loop
          // or if loop store history exceeds the cap.
          const mutated = loopMutatedLocals[lIdx];
          const lList = loopStructStores[lIdx]!;
          if (
            (mutated !== undefined && mutated.has(ev.baseLocalIdx)) ||
            loopInvalidatesAllStructs[lIdx] ||
            lList.length >= MAX_STRUCT_STORE_HISTORY
          ) {
            loopInvalidatesAllStructs[lIdx] = true;
            lList.length = 0;
          } else {
            lList.push(ev);
          }
        }
      }
    };

    const invalidateAllWritableStructs = (): void => {
      if (structByName.size === 0) return;
      allStructsInvalidated = true;
      activeStructStores.length = 0;
      recordLoopStoreInvalidation(null, true);
    };

    const invalidateAllStructs = (): void => {
      if (structByName.size === 0) return;
      allStructsInvalidated = true;
      activeStructStores.length = 0;
      recordLoopStoreInvalidation(null, true);
    };

    const dropAllStructPtrs = (): void => {
      if (structByName.size === 0) return;
      for (let li = 0; li < locals.length; li++) {
        const lv = locals[li]!;
        if (lv.kind === "struct_ptr") {
          locals[li] = makeTop(lv.width, lv.alignMod);
          bumpLocalVersion(li);
        }
      }
      for (let vi = 0; vi < valAbs.length; vi++) {
        const vv = valAbs[vi]!;
        if (vv.kind === "struct_ptr") {
          valAbs[vi] = makeTop(vv.width, vv.alignMod);
        }
      }
    };

    const recordStructStore = (
      addr: AbsVal,
      memOffset: number,
      memOffsetHi: number,
      storeWidth: number,
    ): void => {
      if (structByName.size === 0) return;
      if (allStructsInvalidated) {
        recordLoopStoreInvalidation(null, true);
        return;
      }
      const offHi = memOffsetHi >>> 0;
      const effOff =
        isMemory64 && offHi <= SAFE_U64_MAX_HI32
          ? offHi * 4294967296 + (memOffset >>> 0)
          : offHi === 0
            ? memOffset
            : -1;
      if (
        addr.kind === "struct_ptr" &&
        addr.structName !== undefined &&
        addr.localIdx >= 0 &&
        addr.localVersion >= 0 &&
        addr.lo === addr.hi &&
        effOff >= 0 &&
        Number.isSafeInteger(effOff) &&
        effOff <= SAFE_U64_MAX - storeWidth &&
        addr.lo <= SAFE_U64_MAX - storeWidth - effOff
      ) {
        const st = structByName.get(addr.structName);
        if (st !== undefined) {
          if (activeStructStores.length >= MAX_STRUCT_STORE_HISTORY) {
            invalidateAllStructs();
            return;
          }
          const ev: StructStoreEvent = {
            structName: st.name,
            baseLocalIdx: addr.localIdx,
            baseLocalVer: addr.localVersion,
            wStart: addr.lo + effOff,
            wEnd: addr.lo + effOff + storeWidth,
          };
          activeStructStores.push(ev);
          recordLoopStoreInvalidation(ev, false);
          return;
        }
      }
      invalidateAllStructs();
    };

    const mayAliasMem0 = (memIdx: number): boolean => {
      if (memIdx === 0) return true;
      const m0 = memories[0];
      const m = memories[memIdx];
      // Two imported linear memories can be linked to the exact same host WebAssembly.Memory instance.
      return m0 !== undefined && m !== undefined && m0.isImported === true && m.isImported === true;
    };

    const isStructFieldTrusted = (
      loadAddr: AbsVal,
      st: WasmStructTypeSpec,
      fieldOffset: number,
      fieldWidth: number,
      insn: WasmInsn,
    ): boolean => {
      if (memories[0]?.isShared === true || profile.threads === true) return false;
      if (memories[0]?.isImported === true) {
        for (let mi = 1; mi < memories.length; mi++) {
          if (memories[mi]!.isImported === true && memories[mi]!.isShared === true) {
            return false;
          }
        }
      }
      if (allStructsInvalidated) return false;
      if (activeStructStores.length > 0) {
        bodyWorkBudget.remaining -= activeStructStores.length;
        if (bodyWorkBudget.remaining < 0) {
          fail(
            "wasm-verify-budget",
            `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
            insn,
            "capacity",
          );
          return false;
        }
      }
      for (let i = 0; i < activeStructStores.length; i++) {
        const sw = activeStructStores[i]!;
        if (
          loadAddr.localIdx >= 0 &&
          loadAddr.localVersion >= 0 &&
          sw.baseLocalVer >= 0 &&
          loadAddr.localIdx === sw.baseLocalIdx &&
          loadAddr.localVersion === sw.baseLocalVer &&
          st.name === sw.structName
        ) {
          if (sw.wStart < fieldOffset + fieldWidth && sw.wEnd > fieldOffset) {
            return false;
          }
        } else {
          // Different base pointer, unknown version (-1), or different struct view: may alias.
          return false;
        }
      }
      return true;
    };

    const stripResultLocalMeta = (v: AbsVal): AbsVal => {
      const c = cloneAbs(v);
      c.localIdx = -1;
      c.localVersion = -1;
      c.localOffset = 0;
      c.cmp = null;
      c.alignMask = null;
      c.compoundOp = undefined;
      c.compoundCmps = undefined;
      if (c.growGuard !== undefined && c.growGuard !== null && c.growGuard.srcLocal >= 0) {
        c.growGuard = { ...c.growGuard, srcLocal: -1, srcVersion: -1 };
      }
      return c;
    };

    const joinResultsInto = (acc: AbsVal[] | null, incoming: readonly AbsVal[] | null): AbsVal[] | null => {
      if (incoming === null) return acc;
      if (acc === null) return incoming.map(stripResultLocalMeta);
      const out: AbsVal[] = new Array<AbsVal>(acc.length);
      for (let i = 0; i < acc.length; i++) {
        out[i] = joinAbs(acc[i]!, incoming[i]!);
      }
      return out;
    };

    const directCalls: number[] = [];
    let callCount = 0;
    let indirectCallCount = 0;
    let memOpCount = 0;
    let peakStack = 0;
    let usesSimd = false;
    let usesTailCalls = false;
    let writesMemory = false;
    let totalGrownPages = 0;
    const totalGrownPagesByMem = new Map<number, number>();
    let retainedSnapshotSlots = 0;
    let failure: Failure | null = null;

    const fail = (code: string, message: string, insn: WasmInsn | null, invariant: string): void => {
      if (failure === null) {
        failure = {
          code,
          message,
          offset: insn === null ? null : insn.offset,
          bytesHex: insn === null ? null : insn.bytesHex,
          invariant,
        };
      }
    };

    const chargeSnapshotWork = (slots: number, insn: WasmInsn | null, retained: boolean): boolean => {
      if (slots <= 0) return true;
      bodyWorkBudget.remaining -= slots;
      if (bodyWorkBudget.remaining < 0) {
        fail(
          "wasm-verify-budget",
          `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
          insn,
          "capacity",
        );
        return false;
      }
      if (retained) {
        retainedSnapshotSlots += slots;
        if (retainedSnapshotSlots > MAX_LOCAL_SNAPSHOT_SLOTS) {
          fail(
            "wasm-verify-budget",
            `retained local snapshot budget (${String(MAX_LOCAL_SNAPSHOT_SLOTS)} slots) exceeded`,
            insn,
            "capacity",
          );
          return false;
        }
      }
      return true;
    };

    const releaseSnapshotSlots = (slots: number): void => {
      if (slots <= 0) return;
      retainedSnapshotSlots = retainedSnapshotSlots > slots ? retainedSnapshotSlots - slots : 0;
    };

    const cowAddDroppedSeg = (
      cur: ReadonlySet<number> | null,
      base: ReadonlySet<number> | null,
      segIdx: number,
      insn: WasmInsn | null,
    ): ReadonlySet<number> | null => {
      if ((base !== null && base.has(segIdx)) || (cur !== null && cur.has(segIdx))) {
        return cur;
      }
      const nextSize = (cur !== null ? cur.size : 0) + 1;
      if (!chargeSnapshotWork(nextSize, insn, true)) return cur;
      const next = cur !== null ? new Set<number>(cur) : new Set<number>();
      next.add(segIdx);
      return next;
    };

    const cowUnionDroppedSegs = (
      a: ReadonlySet<number> | null,
      b: ReadonlySet<number> | null,
      insn: WasmInsn | null,
    ): ReadonlySet<number> | null => {
      if (a === b) return a;
      if (a === null || a.size === 0) return b !== null && b.size > 0 ? b : null;
      if (b === null || b.size === 0) return a;
      const small = a.size <= b.size ? a : b;
      const large = a.size <= b.size ? b : a;
      if (!chargeSnapshotWork(small.size, insn, false)) return large;
      let allInLarge = true;
      small.forEach((v) => {
        if (!large.has(v)) allInLarge = false;
      });
      if (allInLarge) return large;
      if (!chargeSnapshotWork(large.size + small.size, insn, true)) return large;
      const out = new Set<number>(large);
      small.forEach((v) => out.add(v));
      return out;
    };

    const joinIntoBlockExit = (
      target: FrameEntry,
      state: readonly AbsVal[],
      stateRel: RelState,
      stateVersions: readonly number[],
      results: readonly AbsVal[] | null = null,
      stateMinPages: readonly number[] = curMinPages,
      stateDroppedData: ReadonlySet<number> | null = droppedDataSegs,
      stateDroppedElem: ReadonlySet<number> | null = droppedElemSegs,
    ): void => {
      if (target.opcode === 0x03) return; // branching to a loop jumps to its header, not its exit
      const freshRel = cloneRelState(stateRel, stateVersions);
      if (target.blockExitLocals === null) {
        if (!chargeSnapshotWork(state.length, null, true)) return;
        target.blockExitLocals = state.map(cloneAbs);
        target.blockExitRel = freshRel;
        target.blockExitMinPages = stateMinPages;
        target.blockExitDroppedData = stateDroppedData;
        target.blockExitDroppedElem = stateDroppedElem;
      } else {
        if (!chargeSnapshotWork(state.length, null, false)) return;
        for (let i = 0; i < state.length; i++) {
          target.blockExitLocals[i] = joinAbs(target.blockExitLocals[i]!, state[i]!);
        }
        target.blockExitRel =
          target.blockExitRel !== null ? joinRelState(target.blockExitRel, freshRel) : makeRelState();
        target.blockExitMinPages =
          target.blockExitMinPages !== null
            ? joinMinPagesArrays(target.blockExitMinPages, stateMinPages)
            : stateMinPages;
        target.blockExitDroppedData = cowUnionDroppedSegs(target.blockExitDroppedData, stateDroppedData, null);
        target.blockExitDroppedElem = cowUnionDroppedSegs(target.blockExitDroppedElem, stateDroppedElem, null);
      }
      if (results !== null) {
        target.blockExitResults = joinResultsInto(target.blockExitResults, results);
      }
    };

    if (!isFinalPass) {
      for (let li = 0; li < loopRanges.length; li++) {
        loopRanges[li]!.backEdges.length = 0;
        loopRanges[li]!.exitGuards.length = 0;
      }
      loopEntrySnapshots.clear();
    }

    const chargeCalleeGrow = (
      growMap: ReadonlyMap<number, number>,
      insn: WasmInsn,
      label: string,
    ): boolean => {
      let inLoop = false;
      for (let ci = 0; ci < ctrlStack.length; ci++) {
        if (ctrlStack[ci]!.opcode === 0x03) {
          inLoop = true;
          break;
        }
      }
      for (const [mIdx, delta] of growMap.entries()) {
        if (delta <= 0) continue;
        const m = memories[mIdx];
        if (!allowMemoryGrow || m === undefined || m.isShared === true) {
          fail(
            "memory-grow-disallowed",
            `${label} grows linear memory ${String(mIdx)}, which is disallowed by profile ${profile.id}`,
            insn,
            "allowlist",
          );
          return false;
        }
        if (!m.hasExplicitMax || m.maxPages > profile.memory.maxPages) {
          fail(
            "memory-grow-unbounded",
            `${label} grows linear memory ${String(mIdx)} without an explicit maximum <= ${String(profile.memory.maxPages)} pages`,
            insn,
            "memory-bounds",
          );
          return false;
        }
        if (inLoop) {
          fail(
            "memory-grow-unbounded",
            `calling memory-growing ${label} inside a loop is disallowed`,
            insn,
            "memory-bounds",
          );
          return false;
        }
        const growRoom = m.maxPages - Math.floor(m.minBytes / WASM_PAGE_BYTES);
        const nextTotal = (totalGrownPagesByMem.get(mIdx) ?? 0) + delta;
        totalGrownPagesByMem.set(mIdx, nextTotal);
        totalGrownPages += delta;
        if (nextTotal > growRoom) {
          fail(
            "memory-grow-unbounded",
            `cumulative memory.grow on memory ${String(mIdx)} across callees (${String(nextTotal)} pages) exceeds remaining capacity (${String(growRoom)} pages)`,
            insn,
            "memory-bounds",
          );
          return false;
        }
      }
      return true;
    };
    const topCtrl = (): FrameEntry => ctrlStack[ctrlStack.length - 1] as FrameEntry;
    const labelTypes = (frame: FrameEntry): readonly number[] =>
      frame.opcode === 0x03 ? frame.startTypes : frame.endTypes;

    const push = (t: number, a: AbsVal, insn: WasmInsn): void => {
      valTypes.push(t);
      valAbs.push(a);
      if (valTypes.length > peakStack) peakStack = valTypes.length;
      if (valTypes.length > profile.maxStackDepth) {
        fail(
          "wasm-stack-depth-limit",
          `operand stack depth ${String(valTypes.length)} exceeds profile limit of ${String(profile.maxStackDepth)}`,
          insn,
          "stack-depth",
        );
      }
    };

    const pop = (insn: WasmInsn): { t: number; a: AbsVal } => {
      const ctrl = topCtrl();
      if (valTypes.length === ctrl.height) {
        if (ctrl.unreachable) return { t: VAL_UNKNOWN, a: makeTop() };
        fail("wasm-type-mismatch", "type mismatch: operand stack underflow", insn, "type-safety");
        return { t: VAL_UNKNOWN, a: makeTop() };
      }
      return { t: valTypes.pop() as number, a: valAbs.pop() as AbsVal };
    };

    const popExpect = (expect: number, insn: WasmInsn): AbsVal => {
      const p = pop(insn);
      if (p.t !== VAL_UNKNOWN && expect !== VAL_UNKNOWN && p.t !== expect) {
        fail(
          "wasm-type-mismatch",
          `type mismatch: expected ${valTypeName(expect)}, got ${valTypeName(p.t)}`,
          insn,
          "type-safety",
        );
        return defaultAbsForType(expect);
      }
      if (p.t === VAL_UNKNOWN && isRefTypeCode(expect)) {
        return makeRef();
      }
      return p.a;
    };

    const popVals = (ts: readonly number[], insn: WasmInsn): void => {
      for (let i = ts.length - 1; i >= 0; i--) {
        popExpect(ts[i] as number, insn);
        if (failure !== null) return;
      }
    };

    const popValsWithAbs = (ts: readonly number[], insn: WasmInsn): AbsVal[] => {
      const out: AbsVal[] = new Array<AbsVal>(ts.length);
      for (let i = ts.length - 1; i >= 0; i--) {
        out[i] = popExpect(ts[i] as number, insn);
        if (failure !== null) return out;
      }
      return out;
    };

    const pushValsTop = (ts: readonly number[], insn: WasmInsn): void => {
      for (let i = 0; i < ts.length; i++) {
        const t = ts[i] as number;
        push(t, defaultAbsForType(t), insn);
        if (failure !== null) return;
      }
    };

    const pushValsAbs = (ts: readonly number[], absList: readonly AbsVal[], insn: WasmInsn): void => {
      for (let i = 0; i < ts.length; i++) {
        const t = ts[i] as number;
        const a = absList[i];
        push(t, a !== undefined ? cloneAbs(a) : defaultAbsForType(t), insn);
        if (failure !== null) return;
      }
    };

    const setUnreachable = (): void => {
      const ctrl = topCtrl();
      valTypes.length = ctrl.height;
      valAbs.length = ctrl.height;
      ctrl.unreachable = true;
    };

    const resolveBlock = (bt: WasmBlockType, insn: WasmInsn): { params: readonly number[]; results: readonly number[] } | null => {
      if (bt.kind === "empty") return { params: [], results: [] };
      if (bt.kind === "valtype") {
        if (bt.valType === "v128" && !allowSimd) {
          fail("simd-disallowed", "v128 block type is disallowed by profile", insn, "allowlist");
          return null;
        }
        return { params: [], results: [valTypeCode(bt.valType)] };
      }
      const ft = moduleTypes[bt.typeIndex];
      if (ft === undefined) {
        fail("wasm-unknown-type", `unknown block type index ${String(bt.typeIndex)}`, insn, "type-safety");
        return null;
      }
      const params: number[] = [];
      const results: number[] = [];
      for (let i = 0; i < ft.params.length; i++) {
        const pt = ft.params[i]!;
        if (pt === "v128" && !allowSimd) {
          fail("simd-disallowed", "v128 block parameter type is disallowed by profile", insn, "allowlist");
          return null;
        }
        params.push(valTypeCode(pt));
      }
      for (let i = 0; i < ft.results.length; i++) {
        const rt = ft.results[i]!;
        if (rt === "v128" && !allowSimd) {
          fail("simd-disallowed", "v128 block result type is disallowed by profile", insn, "allowlist");
          return null;
        }
        results.push(valTypeCode(rt));
      }
      return { params, results };
    };

const MAX_LOOP_BACK_EDGES = 1024;

    const recordBranchToLoop = (
      target: FrameEntry,
      pc: number,
      kind: "br" | "br_if" | "br_table",
      insn: WasmInsn,
      condVal: AbsVal | null,
      branchLocals: readonly AbsVal[],
    ): void => {
      if (target.opcode !== 0x03 || target.loopIdx < 0) return;
      for (let ci = ctrlStack.length - 1; ci >= 0; ci--) {
        const cf = ctrlStack[ci]!;
        if (cf === target) break;
        cf.curArmBranchedToLoop = true;
      }
      if (isFinalPass) return;
      const loop = loopRanges[target.loopIdx]!;
      if (loop.backEdges.length >= MAX_LOOP_BACK_EDGES) {
        fail(
          "wasm-verify-budget",
          `loop back-edge count exceeds limit of ${String(MAX_LOOP_BACK_EDGES)}`,
          insn,
          "capacity",
        );
        return;
      }
      if (!chargeSnapshotWork(branchLocals.length, insn, true)) {
        return;
      }
      let guardCmp: CmpMeta | null = null;
      let guardNegated = false;
      let directCondLocal = -1;
      const extraConjGuards: GuardAtom[] = [];
      let disjGuards: GuardAtom[] | undefined = undefined;

      const pushConj = (atom: GuardAtom): void => {
        if (guardCmp === null && directCondLocal < 0 && kind !== "br_table") {
          guardCmp = atom.guardCmp;
          guardNegated = atom.guardNegated;
          directCondLocal = atom.directCondLocal;
        } else {
          extraConjGuards.push(atom);
        }
      };

      if (condVal !== null && kind !== "br_table") {
        // Require the branch guard comparison/local to still be fresh at the exact back-edge PC.
        if (condVal.cmp !== null && cmpStillFresh(condVal.cmp, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
          guardCmp = condVal.cmp;
        }
        if (
          guardCmp === null &&
          condVal.localIdx >= 0 &&
          condVal.localOffset === 0 &&
          condVal.localVersion === localVersions[condVal.localIdx]
        ) {
          directCondLocal = condVal.localIdx;
        }
        if (condVal.compoundOp === "and" && condVal.compoundCmps !== undefined) {
          for (let ci = 0; ci < condVal.compoundCmps.length; ci++) {
            const c = condVal.compoundCmps[ci]!;
            if (cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
              pushConj({ guardCmp: c, guardNegated: false, directCondLocal: -1 });
            }
          }
        } else if (
          condVal.compoundOp === "or" &&
          condVal.compoundComplete === true &&
          condVal.compoundCmps !== undefined &&
          condVal.compoundCmps.length > 0
        ) {
          const dList: GuardAtom[] = [];
          let allFresh = true;
          for (let ci = 0; ci < condVal.compoundCmps.length; ci++) {
            const c = condVal.compoundCmps[ci]!;
            if (cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
              dList.push({ guardCmp: c, guardNegated: false, directCondLocal: -1 });
            } else {
              allFresh = false;
              break;
            }
          }
          if (allFresh && dList.length > 0) {
            disjGuards = dList;
          }
        }
      }

      // Collect ALL enclosing `if`/`else` guards between `target` and this back edge (conjunctive!).
      for (let ci = ctrlStack.length - 1; ci >= 0; ci--) {
        const cf = ctrlStack[ci]!;
        if (cf === target) break;
        if (cf.opcode === 0x04) {
          if (cf.ifCondCmp !== null && cmpStillFresh(cf.ifCondCmp, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
            pushConj({ guardCmp: cf.ifCondCmp, guardNegated: false, directCondLocal: -1 });
          } else if (cf.ifCondLocal >= 0 && cf.ifCondLocalVersion === localVersions[cf.ifCondLocal]) {
            pushConj({ guardCmp: null, guardNegated: false, directCondLocal: cf.ifCondLocal });
          }
          if (cf.ifCondCompoundOp === "and" && cf.ifCondCompoundCmps !== null) {
            for (let k = 0; k < cf.ifCondCompoundCmps.length; k++) {
              const c = cf.ifCondCompoundCmps[k]!;
              if (cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
                pushConj({ guardCmp: c, guardNegated: false, directCondLocal: -1 });
              }
            }
          } else if (
            disjGuards === undefined &&
            cf.ifCondCompoundOp === "or" &&
            cf.ifCondCompoundComplete &&
            cf.ifCondCompoundCmps !== null &&
            cf.ifCondCompoundCmps.length > 0
          ) {
            const dList: GuardAtom[] = [];
            let allFresh = true;
            for (let k = 0; k < cf.ifCondCompoundCmps.length; k++) {
              const c = cf.ifCondCompoundCmps[k]!;
              if (cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
                dList.push({ guardCmp: c, guardNegated: false, directCondLocal: -1 });
              } else {
                allFresh = false;
                break;
              }
            }
            if (allFresh && dList.length > 0) disjGuards = dList;
          }
        } else if (cf.opcode === 0x05) {
          if (cf.ifCondCmp !== null && cmpStillFresh(cf.ifCondCmp, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
            pushConj({ guardCmp: cf.ifCondCmp, guardNegated: true, directCondLocal: -1 });
          } else if (cf.ifCondLocal >= 0 && cf.ifCondLocalVersion === localVersions[cf.ifCondLocal]) {
            pushConj({ guardCmp: null, guardNegated: true, directCondLocal: cf.ifCondLocal });
          }
          if (cf.ifCondCompoundOp === "or" && cf.ifCondCompoundCmps !== null) {
            for (let k = 0; k < cf.ifCondCompoundCmps.length; k++) {
              const c = cf.ifCondCompoundCmps[k]!;
              if (cmpStillFresh(c, localVersions, lenLocalIdx)) {
                pushConj({ guardCmp: c, guardNegated: true, directCondLocal: -1 });
              }
            }
          } else if (
            disjGuards === undefined &&
            cf.ifCondCompoundOp === "and" &&
            cf.ifCondCompoundComplete &&
            cf.ifCondCompoundCmps !== null &&
            cf.ifCondCompoundCmps.length > 0
          ) {
            const dList: GuardAtom[] = [];
            let allFresh = true;
            for (let k = 0; k < cf.ifCondCompoundCmps.length; k++) {
              const c = cf.ifCondCompoundCmps[k]!;
              if (cmpStillFresh(c, localVersions, lenLocalIdx)) {
                dList.push({ guardCmp: c, guardNegated: true, directCondLocal: -1 });
              } else {
                allFresh = false;
                break;
              }
            }
            if (allFresh && dList.length > 0) disjGuards = dList;
          }
        }
      }
      loop.backEdges.push({
        pc,
        kind,
        insn,
        guardCmp,
        guardNegated,
        directCondLocal,
        ...(extraConjGuards.length > 0 ? { extraConjGuards } : {}),
        ...(disjGuards !== undefined ? { disjGuards } : {}),
        backEdgeLocals: branchLocals.map(cloneAbs),
      });
    };

    for (let pc = 0; pc < insns.length && failure === null; pc++) {
      const insn = insns[pc] as WasmInsn;
      const op = insn.opcode;

      if (op === 0x00) {
        if (isStrictKernel && !topCtrl().unreachable) {
          fail(
            "trapping-op-disallowed",
            `reachable unreachable is disallowed by strict kernel profile ${profile.id}`,
            insn,
            "allowlist",
          );
          break;
        }
        setUnreachable();
      } else if (op === 0x01) {
        // nop
      } else if (op === 0x02 || op === 0x03 || op === 0x04) {
        if (ctrlStack.length >= MAX_CTRL_DEPTH) {
          fail("wasm-control-depth", `control nesting exceeds ${String(MAX_CTRL_DEPTH)}`, insn, "control-flow");
          break;
        }
        let condVal: AbsVal | null = null;
        if (op === 0x04) {
          condVal = popExpect(VAL_I32, insn);
          if (failure !== null) break;
        }
        if (insn.imm.kind !== "blocktype") {
          fail("wasm-invalid-blocktype", "missing blocktype immediate", insn, "decoding");
          break;
        }
        const bt = resolveBlock(insn.imm.blockType, insn);
        if (bt === null) break;
        const entryParamAbs = popValsWithAbs(bt.params, insn);
        if (failure !== null) break;

        let preIfLocals: AbsVal[] | null = null;
        let preIfVersions: number[] | null = null;
        let preIfRel: RelState | null = null;
        let preIfMinPages: readonly number[] | null = null;
        let preIfDroppedData: ReadonlySet<number> | null = null;
        let preIfDroppedElem: ReadonlySet<number> | null = null;
        let ifCondCmp: CmpMeta | null = null;
        let ifCondCompoundOp: "and" | "or" | null = null;
        let ifCondCompoundCmps: readonly CmpMeta[] | null = null;
        let ifCondCompoundComplete = false;
        let ifCondGrowGuard: GrowGuardMeta | null = null;
        let ifCondLocal = -1;
        let ifCondLocalVersion = -1;
        let loopIdx = -1;
        let loopRestoreSums: LoopRestoreSum[] | null = null;
        const parentUnreachable = topCtrl().unreachable;

        if (!parentUnreachable) {
          if (op === 0x04 && condVal !== null) {
            if (!chargeSnapshotWork(locals.length, insn, true)) break;
            preIfLocals = locals.map(cloneAbs);
            preIfVersions = localVersions.slice();
            preIfRel = cloneRelState(relState, localVersions);
            // Copy-on-write: share immutable minPages & dropped-segment references in O(1).
            preIfMinPages = curMinPages;
            preIfDroppedData = droppedDataSegs;
            preIfDroppedElem = droppedElemSegs;
            if (condVal.growGuard !== undefined && condVal.growGuard !== null) {
              ifCondGrowGuard = condVal.growGuard;
            }
            if (condVal.cmp !== null && cmpStillFresh(condVal.cmp, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
              ifCondCmp = condVal.cmp;
            }
            if (condVal.compoundOp !== undefined && condVal.compoundCmps !== undefined) {
              const freshList: CmpMeta[] = [];
              let allFresh = true;
              for (let ci = 0; ci < condVal.compoundCmps.length; ci++) {
                const c = condVal.compoundCmps[ci]!;
                if (cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) freshList.push(c);
                else allFresh = false;
              }
              if (freshList.length > 0) {
                ifCondCompoundOp = condVal.compoundOp;
                ifCondCompoundCmps = freshList;
                ifCondCompoundComplete = allFresh && condVal.compoundComplete === true;
              }
            }
            if (
              ifCondCmp === null &&
              condVal.alignMask !== null &&
              condVal.alignMask.localVersion === localVersions[condVal.alignMask.localIdx]
            ) {
              ifCondCmp = {
                op: 0x47,
                width: 32,
                lhsLocal: -1,
                rhsLocal: -1,
                lhsVersion: -1,
                rhsVersion: -1,
                lenVersion: -1,
                lhsConst: null,
                rhsConst: 0,
                lhsIsLen: false,
                rhsIsLen: false,
                lhsOffset: 0,
                rhsOffset: 0,
                alignGuard: {
                  localIdx: condVal.alignMask.localIdx,
                  localVersion: condVal.alignMask.localVersion,
                  localOffset: condVal.alignMask.localOffset,
                  align: condVal.alignMask.align,
                  eqZero: false,
                },
              };
            }
            if (
              ifCondCmp === null &&
              condVal.localIdx >= 0 &&
              condVal.localOffset === 0 &&
              condVal.localVersion === localVersions[condVal.localIdx]
            ) {
              ifCondLocal = condVal.localIdx;
              ifCondLocalVersion = condVal.localVersion;
              ifCondCmp = {
                op: 0x47,
                width: 32,
                lhsLocal: ifCondLocal,
                rhsLocal: -1,
                lhsVersion: ifCondLocalVersion,
                rhsVersion: -1,
                lenVersion: lenLocalIdx >= 0 ? (localVersions[lenLocalIdx] as number) : -1,
                lhsConst: null,
                rhsConst: 0,
                lhsIsLen: condVal.kind === "len",
                rhsIsLen: false,
                lhsOffset: 0,
                rhsOffset: 0,
              };
              if (condVal.kind === "len") ifCondCmp.lhsLenBufIds = getLenBufIds(condVal);
              if (lenLocalByBuf.length > 0) ifCondCmp.lenVersions = snapshotLenVersions();
            }
            applyCondRefinement(
              locals,
              relState,
              ifCondCmp,
              ifCondCompoundOp,
              ifCondCompoundCmps,
              true,
              localVersions,
              activeAlignFacts,
              localVersions,
            );
            curMinPages = applyGrowGuard(ifCondGrowGuard, true, curMinPages, locals, localVersions);
          } else if (op === 0x03) {
            activeAlignFacts.clear();
            loopIdx = loopHeaderToIdx.get(pc) ?? -1;
            if (loopIdx >= 0) {
              // Any data.drop / elem.drop executed inside the loop body may have run on a prior iteration.
              const lDropData = loopDroppedDataByLoop[loopIdx]!;
              if (lDropData !== null) {
                droppedDataSegs = cowUnionDroppedSegs(droppedDataSegs, lDropData, insn);
                if (failure !== null) break;
              }
              const lDropElem = loopDroppedElemByLoop[loopIdx]!;
              if (lDropElem !== null) {
                droppedElemSegs = cowUnionDroppedSegs(droppedElemSegs, lDropElem, insn);
                if (failure !== null) break;
              }
              if (pass > 0 && structByName.size > 0) {
                if (loopInvalidatesAllStructs[loopIdx]) {
                  allStructsInvalidated = true;
                  activeStructStores.length = 0;
                } else if (!allStructsInvalidated) {
                  const lStores = loopStructStores[loopIdx]!;
                  if (activeStructStores.length + lStores.length > MAX_STRUCT_STORE_HISTORY) {
                    allStructsInvalidated = true;
                    activeStructStores.length = 0;
                  } else {
                    for (let si = 0; si < lStores.length; si++) {
                      activeStructStores.push(lStores[si]!);
                    }
                  }
                }
              }
              const mutated = loopMutatedLocals[loopIdx]!;
              const refined = loopEntryRefinements.get(loopIdx);
              const stepAlignMap = loopAlignStepByLoop[loopIdx]!;
              const preLoopRel = cloneRelState(relState, localVersions);
              const preLoopVersions = pass > 0 ? localVersions.slice() : null;
              const preLoopEntries = pass > 0 ? new Map<number, AbsVal>() : null;
              if (preLoopEntries !== null) {
                mutated.forEach((mIdx) => {
                  const mv = locals[mIdx];
                  if (mv !== undefined) preLoopEntries.set(mIdx, cloneAbs(mv));
                });
              }
              if (!isFinalPass && loopHasBackEdgeCandidate[loopIdx] === true) {
                if (!chargeSnapshotWork(locals.length, insn, true)) break;
                loopEntrySnapshots.set(loopIdx, locals.map(cloneAbs));
              }
              const strideAligns = new Map<number, AlignMod>();
              stepAlignMap.forEach((rule) => {
                rule.strideLocals.forEach((sIdx) => {
                  if (!strideAligns.has(sIdx)) {
                    const sv = locals[sIdx];
                    strideAligns.set(sIdx, sv !== undefined ? sv.alignMod : 1);
                  }
                });
              });
              const descMapForEntry = pass > 0 ? loopCertifiedDescending.get(loopIdx) : undefined;
              const descPreLo = descMapForEntry !== undefined ? new Map<number, number>() : null;
              if (descMapForEntry !== undefined && descPreLo !== null) {
                descMapForEntry.forEach((_sr, rIdx) => {
                  const rv = locals[rIdx];
                  if (rv !== undefined && (rv.kind === "int" || rv.kind === "len")) {
                    descPreLo.set(rIdx, rv.lo);
                  }
                });
              }
              mutated.forEach((lIdx) => {
                const cur = locals[lIdx];
                if (cur === undefined) return;
                const alignRule = stepAlignMap.get(lIdx);
                let stepAlign: AlignMod = 1;
                if (alignRule !== undefined) {
                  stepAlign = alignRule.constAlign;
                  alignRule.strideLocals.forEach((sIdx) => {
                    const sa = strideAligns.get(sIdx);
                    stepAlign = sa !== undefined ? minAlign(stepAlign, sa) : 1;
                  });
                }
                const loopAlign: AlignMod = alignRule !== undefined ? minAlign(cur.alignMod, stepAlign) : 1;
                const lt = localTypes[lIdx] as number;
                let loopT32: Tnum32 | undefined = undefined;
                let loopT64: Tnum64 | undefined = undefined;
                if (alignRule !== undefined && alignRule.pureAdditive && stepAlign >= 2) {
                  const lowMask = (stepAlign - 1) >>> 0;
                  if (lt === VAL_I32) {
                    const ct = absTnum32(cur);
                    loopT32 = { v: (ct.v & lowMask) >>> 0, m: ((~lowMask) | (ct.m & lowMask)) >>> 0 };
                  } else if (lt === VAL_I64) {
                    const ct = absTnum64(cur);
                    loopT64 = { vLo: (ct.vLo & lowMask) >>> 0, mLo: ((~lowMask) | (ct.mLo & lowMask)) >>> 0, vHi: 0, mHi: 0xffffffff };
                  }
                } else if (loopAlign >= 2) {
                  if (lt === VAL_I32) loopT32 = tnumFromAlign32(loopAlign);
                  else if (lt === VAL_I64) loopT64 = tnumFromAlign64(loopAlign);
                }
                bumpLocalVersion(lIdx);
                const ver = localVersions[lIdx] as number;
                if (refined !== undefined && refined.has(lIdx)) {
                  const ref = refined.get(lIdx)!;
                  if (ref.isPtr === true) {
                    const pBuf = ref.bufId ?? 0;
                    const pLenLocal = lenLocalByBuf[pBuf] ?? (pBuf === 0 ? lenLocalIdx : -1);
                    const entryFitsPtr =
                      cur.kind === "ptr" &&
                      (cur.bufId ?? 0) === pBuf &&
                      cur.width === ref.width &&
                      cur.hi <= ref.hi &&
                      (ref.reqEntryLo === undefined || cur.lo >= ref.reqEntryLo) &&
                      (ref.maxMinusLen === null ||
                        (cur.maxMinusLen !== null && cur.maxMinusLen <= ref.maxMinusLen) ||
                        (cur.hi === 0 &&
                          !lenMutatedSet.has(pLenLocal) &&
                          isEntryLenParamForBuf(locals[pLenLocal], pLenLocal, pBuf) &&
                          locals[pLenLocal]!.lo >= -ref.maxMinusLen));
                    if (entryFitsPtr) {
                      const entryLo = ref.sign > 0 ? cur.lo : Math.min(cur.lo, ref.lo);
                      locals[lIdx] = makePtr(entryLo, ref.hi, ref.maxMinusLen, lIdx, ver, ref.width, loopAlign, loopT32, loopT64, pBuf);
                      return;
                    }
                  } else {
                    const entryFitsHi = (cur.kind === "int" || cur.kind === "len") && cur.hi <= ref.hi;
                    const entryFitsLo =
                      ref.reqEntryLo === undefined ||
                      ((cur.kind === "int" || cur.kind === "len") && cur.lo >= ref.reqEntryLo);
                    const hasMultiRel =
                      ref.maxMinusLenByBuf !== undefined && ref.maxMinusLenByBuf.length > 0;
                    let filteredRelMap: (number | null)[] | undefined = undefined;
                    let entryFitsRel = true;
                    if (hasMultiRel) {
                      const kept: (number | null)[] = [];
                      let anyKept = false;
                      for (let bid = 0; bid < ref.maxMinusLenByBuf!.length; bid++) {
                        const rVal = ref.maxMinusLenByBuf![bid];
                        if (rVal === undefined || rVal === null) {
                          kept.push(null);
                          continue;
                        }
                        const curRel = getMaxMinusLenForBuf(cur, bid);
                        const ll = lenLocalByBuf[bid] ?? -1;
                        const fitsThis =
                          (curRel !== null && curRel <= rVal) ||
                          (cur.hi === 0 &&
                            !lenMutatedSet.has(ll) &&
                            isEntryLenParamForBuf(locals[ll], ll, bid) &&
                            locals[ll]!.lo >= -rVal);
                        if (fitsThis) {
                          kept.push(rVal);
                          anyKept = true;
                        } else {
                          kept.push(null);
                        }
                      }
                      if (anyKept) filteredRelMap = kept;
                      const vMaxBound = ref.width === 64 ? SAFE_U64_MAX : U32_MAX;
                      if (ref.hi >= vMaxBound && !anyKept) entryFitsRel = false;
                    } else {
                      entryFitsRel =
                        ref.maxMinusLen === null ||
                        (cur.maxMinusLen !== null && cur.maxMinusLen <= ref.maxMinusLen) ||
                        (cur.hi === 0 &&
                          !lenMutatedSet.has(lenLocalIdx) &&
                          isEntryLenParamForBuf(locals[lenLocalIdx], lenLocalIdx, 0) &&
                          locals[lenLocalIdx]!.lo >= -ref.maxMinusLen);
                    }
                    if (entryFitsHi && entryFitsLo && entryFitsRel) {
                      const entryLo = ref.sign > 0 ? cur.lo : Math.min(cur.lo, ref.lo);
                      // Never restore a rejected multi-buffer relative bound: when every entry in
                      // `maxMinusLenByBuf` fails on first entry, leave the loop with no relative bound.
                      const effRel0 = hasMultiRel
                        ? (filteredRelMap !== undefined ? (filteredRelMap[0] ?? null) : null)
                        : ref.maxMinusLen;
                      locals[lIdx] = withMaxMinusLenByBuf(
                        makeIntW(ref.width, entryLo, ref.hi, effRel0, lIdx, 0, ver, loopAlign, loopT32, loopT64),
                        filteredRelMap,
                      );
                      return;
                    }
                  }
                }
                if (lt === VAL_I32) {
                  locals[lIdx] = makeInt(0, U32_MAX, null, lIdx, 0, ver, loopAlign, loopT32);
                } else if (lt === VAL_I64) {
                  const top64 = makeTop(64, loopAlign, undefined, loopT64);
                  top64.localIdx = lIdx;
                  top64.localVersion = ver;
                  locals[lIdx] = top64;
                } else {
                  locals[lIdx] = withAlign(defaultAbsForType(lt, lIdx, ver), loopAlign);
                }
              });

              // Preserve loop-invariant relational facts, sound lockstep `p + r <= M`,
              // ascending 2-cursor dominance `j - i <= bound`, and lockstep `ptr` invariants.
              const nextRel = makeRelState();
              preLoopRel.diffUpper.forEach((df) => {
                if (!mutated.has(df.a) && !mutated.has(df.b)) {
                  addDiffUpperFact(nextRel, df.a, df.b, df.bound, localVersions, false);
                }
              });
              const stepMap = pass > 0 ? loopStepSummaries.get(loopIdx) : undefined;
              const descMap = pass > 0 ? loopCertifiedDescending.get(loopIdx) : undefined;
              const certListForLoop = pass > 0 ? loopCertifiedInductions.get(loopIdx) : undefined;
              if (stepMap !== undefined && preLoopEntries !== null) {
                // 1. Ascending two-cursor / single-base ptr lockstep: if `j` only steps upward by at most
                //    `sj.totalStep` per iteration, `i` is a certified ascending IV with `ci.minStep >= sj.totalStep`,
                //    and `j <= i + bound` holds on entry, then `j - i <= bound` holds at the loop header.
                if (certListForLoop !== undefined) {
                  for (let ci = 0; ci < certListForLoop.length; ci++) {
                    const certI = certListForLoop[ci]!;
                    if (certI.sign <= 0 || certI.hasInnerLoopStep || certI.isPtr) continue;
                    const iIdx = certI.localIdx;
                    const entryI = preLoopEntries.get(iIdx);
                    const curI = locals[iIdx];
                    if (entryI === undefined || curI === undefined) continue;
                    if (entryI.kind !== "int" && entryI.kind !== "len") continue;
                    const wrapMaxI = certI.width === 64 ? SAFE_U64_MAX : U32_MAX;
                    if (
                      entryI.hi > wrapMaxI - certI.totalStep ||
                      certI.provenBoundMax === null ||
                      certI.provenBoundMax > wrapMaxI - certI.totalStep
                    ) {
                      continue;
                    }
                    stepMap.forEach((sj, jIdx) => {
                      if (jIdx === iIdx || sj.sign <= 0 || sj.hasInnerLoopStep || sj.width !== certI.width) return;
                      if (certI.minStep < sj.totalStep) return;
                      const entryJ = preLoopEntries.get(jIdx);
                      if (entryJ === undefined) return;
                      let entryBound: number | null = null;
                      if (entryJ.kind === "ptr" && entryJ.lo === 0 && entryJ.hi === 0) {
                        // `ptr` offset starts at 0, and `entryI.lo >= 0`, so `ptr_off - i <= 0`.
                        entryBound = 0;
                      } else if (entryJ.kind === "int" || entryJ.kind === "len") {
                        const relB = preLoopVersions !== null ? getDiffUpper(preLoopRel, jIdx, iIdx, preLoopVersions) : null;
                        if (relB !== null) entryBound = relB;
                        if (entryJ.hi <= entryI.lo) {
                          const directB = entryJ.hi - entryI.lo;
                          if (entryBound === null || directB < entryBound) entryBound = directB;
                        }
                      }
                      if (entryBound === null || entryBound > 0) return;
                      if (entryJ.kind === "ptr") {
                        const jBufId = entryJ.bufId ?? 0;
                        const jBufMaxLen = maxLenByBuf[jBufId] ?? effectiveMaxInputBytes;
                        const curIRel = getMaxMinusLenForBuf(curI, jBufId);
                        const wrapMax = sj.width === 64 ? SAFE_U64_MAX : U32_MAX;
                        if (
                          ptrMaxMemBytes >= 0 &&
                          ptrMaxMemBytes <= wrapMax - sj.totalStep &&
                          (curI.kind === "int" || curI.kind === "len") &&
                          curI.hi <= jBufMaxLen
                        ) {
                          const curJ = locals[jIdx]!;
                          const jHi = curI.hi + entryBound >= 0 ? curI.hi + entryBound : 0;
                          const jRel = curIRel !== null ? curIRel + entryBound : null;
                          locals[jIdx] = makePtr(
                            0,
                            jHi,
                            jRel,
                            jIdx,
                            localVersions[jIdx] as number,
                            sj.width,
                            curJ.alignMod,
                            curJ.tnum32,
                            curJ.tnum64,
                            jBufId,
                          );
                          addDiffUpperFact(nextRel, jIdx, iIdx, entryBound, localVersions, false);
                        }
                      } else {
                        addDiffUpperFact(nextRel, jIdx, iIdx, entryBound, localVersions, false);
                      }
                    });
                  }
                }

                // 2. Single-base `ptr` lockstep with certified descending counter `rem` (`ptr_off + rem <= len[pBufId]`):
                if (descMap !== undefined && lenLocalByBuf.length > 0) {
                  stepMap.forEach((sp, pIdx) => {
                    if (sp.sign <= 0 || sp.hasInnerLoopStep || sp.singleUncondPc < 0) return;
                    const entryP = preLoopEntries.get(pIdx);
                    if (entryP === undefined || entryP.kind !== "ptr" || entryP.lo !== 0 || entryP.hi !== 0) return;
                    const pBufId = entryP.bufId ?? 0;
                    const pLenLocal = lenLocalByBuf[pBufId] ?? -1;
                    if (pLenLocal < 0) return;
                    const pBufMaxLen = maxLenByBuf[pBufId] ?? effectiveMaxInputBytes;
                    const wrapMax = sp.width === 64 ? SAFE_U64_MAX : U32_MAX;
                    if (ptrMaxMemBytes < 0 || ptrMaxMemBytes > wrapMax - sp.totalStep) return;
                    descMap.forEach((sr, rIdx) => {
                      if (rIdx === pIdx || sr.singleUncondPc < 0 || sr.totalStep < sp.totalStep) return;
                      const entryR = preLoopEntries.get(rIdx);
                      if (entryR === undefined || entryR.width !== sp.width) return;
                      const rRelForP = getMaxMinusLenForBuf(entryR, pBufId);
                      const rStartsAtMostLen =
                        (entryR.kind === "len" && getLenBufIds(entryR).indexOf(pBufId) >= 0) ||
                        ((entryR.kind === "int" || entryR.kind === "len") && rRelForP !== null && rRelForP <= 0);
                      if (!rStartsAtMostLen) return;
                      const topOk =
                        sr.topGuardMinLo >= sr.totalStep &&
                        sr.topGuardPc >= 0 &&
                        sr.topGuardPc < sp.singleUncondPc &&
                        sr.topGuardPc < sr.singleUncondPc;
                      const preRLo = descPreLo !== null ? descPreLo.get(rIdx) : undefined;
                      const botOk =
                        sr.bottomGuardMinLo >= sr.totalStep &&
                        preRLo !== undefined &&
                        preRLo >= sr.totalStep;
                      if (!topOk && !botOk) return;
                      const curP = locals[pIdx]!;
                      const curR = locals[rIdx]!;
                      const rLo = curR.kind === "int" || curR.kind === "len" ? curR.lo : 0;
                      const pHi = pBufMaxLen >= rLo ? pBufMaxLen - rLo : 0;
                      locals[pIdx] = makePtr(
                        0,
                        pHi,
                        -rLo,
                        pIdx,
                        localVersions[pIdx] as number,
                        sp.width,
                        curP.alignMod,
                        curP.tnum32,
                        curP.tnum64,
                        pBufId,
                      );
                      addSumUpperFact(nextRel, pIdx, rIdx, pBufMaxLen, localVersions, null, false, true, pBufId);
                    });
                  });
                }
              }

              preLoopRel.sumUpper.forEach((sf) => {
                if (!mutated.has(sf.a) && !mutated.has(sf.b)) {
                  addSumUpperFact(
                    nextRel,
                    sf.a,
                    sf.b,
                    sf.bound,
                    localVersions,
                    locals,
                    true,
                    sf.boundIsLen === true,
                    sf.boundBufId ?? 0,
                  );
                  return;
                }
                if (stepMap === undefined || descMap === undefined || sf.boundIsLen === true) return;
                const tryLockstep = (p: number, r: number): boolean => {
                  const sp = stepMap.get(p);
                  const sr = descMap.get(r);
                  if (sp === undefined || sr === undefined) return false;
                  if (sp.width !== 32 || sp.sign <= 0 || sp.singleUncondPc < 0) return false;
                  if (sr.singleUncondPc < 0 || sr.totalStep < sp.totalStep) return false;
                  const topOk =
                    sr.topGuardMinLo >= sr.totalStep &&
                    sr.topGuardPc >= 0 &&
                    sr.topGuardPc < sp.singleUncondPc &&
                    sr.topGuardPc < sr.singleUncondPc;
                  const preRLo = descPreLo !== null ? descPreLo.get(r) : undefined;
                  const botOk =
                    sr.bottomGuardMinLo >= sr.totalStep &&
                    preRLo !== undefined &&
                    preRLo >= sr.totalStep;
                  if (!topOk && !botOk) return false;
                  addSumUpperFact(nextRel, p, r, sf.bound, localVersions, locals);
                  if (loopRestoreSums === null) loopRestoreSums = [];
                  loopRestoreSums.push({
                    p,
                    r,
                    bound: sf.bound,
                    restorePc: sp.singleUncondPc > sr.singleUncondPc ? sp.singleUncondPc : sr.singleUncondPc,
                  });
                  return true;
                };
                if (!tryLockstep(sf.a, sf.b)) {
                  tryLockstep(sf.b, sf.a);
                }
              });
              tightenLocalsFromDiffUpper(nextRel, locals, localVersions);
              tightenLocalsFromSumUpper(nextRel, locals, localVersions);
              relState = nextRel;
            }
          }
        }

        ctrlStack.push({
          opcode: op,
          headerPc: pc,
          startTypes: bt.params,
          endTypes: bt.results,
          height: valTypes.length,
          unreachable: parentUnreachable,
          entryUnreachable: parentUnreachable,
          preIfLocals,
          preIfVersions,
          preIfRel,
          preIfMinPages,
          preIfDroppedData,
          preIfDroppedElem,
          entryParamAbs: op === 0x03 || parentUnreachable ? null : entryParamAbs.map(cloneAbs),
          thenEndLocals: null,
          thenEndRel: null,
          thenEndMinPages: null,
          thenEndDroppedData: null,
          thenEndDroppedElem: null,
          thenEndResults: null,
          blockExitLocals: null,
          blockExitRel: null,
          blockExitMinPages: null,
          blockExitDroppedData: null,
          blockExitDroppedElem: null,
          blockExitResults: null,
          ifCondCmp,
          ifCondCompoundOp,
          ifCondCompoundCmps,
          ifCondCompoundComplete,
          ifCondGrowGuard,
          ifCondLocal,
          ifCondLocalVersion,
          thenBranchedToLoop: false,
          curArmBranchedToLoop: false,
          loopIdx,
          loopRestoreSums,
        });
        if (op === 0x03 || parentUnreachable) {
          pushValsTop(bt.params, insn);
        } else {
          pushValsAbs(bt.params, entryParamAbs, insn);
        }
      } else if (op === 0x05) {
        const frame = ctrlStack.pop();
        if (frame === undefined || frame.opcode !== 0x04) {
          fail("wasm-unmatched-else", "else without matching if", insn, "control-flow");
          break;
        }
        ctrlStack.push(frame);
        const thenRes = popValsWithAbs(frame.endTypes, insn);
        if (failure !== null) break;
        if (valTypes.length !== frame.height) {
          fail("wasm-type-mismatch", "extra values on operand stack at else", insn, "type-safety");
          break;
        }
        // Finding 7: Capture the `then`-arm ending locals and results BEFORE restoring `preIfLocals` for `else`!
        if (!frame.unreachable && !chargeSnapshotWork(locals.length, insn, true)) break;
        const thenEndLocals = frame.unreachable ? null : locals.map(cloneAbs);
        const thenEndRel = frame.unreachable ? null : cloneRelState(relState, localVersions);
        const thenEndMinPages = frame.unreachable ? null : curMinPages;
        const thenEndDroppedData = frame.unreachable ? null : droppedDataSegs;
        const thenEndDroppedElem = frame.unreachable ? null : droppedElemSegs;
        const thenEndResults = frame.unreachable ? null : thenRes.map(stripResultLocalMeta);
        ctrlStack.pop();
        if (!frame.entryUnreachable && frame.preIfLocals !== null && frame.preIfVersions !== null) {
          activeAlignFacts.clear();
          for (let i = 0; i < locals.length; i++) {
            locals[i] = cloneAbs(frame.preIfLocals[i]!);
            bumpLocalVersion(i);
          }
          relState =
            frame.preIfRel !== null
              ? cloneRelState(frame.preIfRel, frame.preIfVersions, localVersions)
              : makeRelState();
          curMinPages = frame.preIfMinPages !== null ? frame.preIfMinPages : curMinPages;
          droppedDataSegs = frame.preIfDroppedData;
          droppedElemSegs = frame.preIfDroppedElem;
          applyCondRefinement(
            locals,
            relState,
            frame.ifCondCmp,
            frame.ifCondCompoundOp,
            frame.ifCondCompoundCmps,
            false,
            frame.preIfVersions,
            activeAlignFacts,
            localVersions,
          );
          curMinPages = applyGrowGuard(frame.ifCondGrowGuard, false, curMinPages, locals, frame.preIfVersions);
          for (let i = 0; i < locals.length; i++) {
            const sm = locals[i]!.sumMeta;
            if (sm !== undefined && sm !== null) {
              if (sm.aVer === frame.preIfVersions[sm.aLocal] && sm.bVer === frame.preIfVersions[sm.bLocal]) {
                locals[i]!.sumMeta = {
                  aLocal: sm.aLocal,
                  aVer: localVersions[sm.aLocal] as number,
                  bLocal: sm.bLocal,
                  bVer: localVersions[sm.bLocal] as number,
                  noWrap: sm.noWrap,
                };
              } else {
                locals[i]!.sumMeta = null;
              }
            }
          }
        }
        ctrlStack.push({
          opcode: 0x05,
          headerPc: frame.headerPc,
          startTypes: frame.startTypes,
          endTypes: frame.endTypes,
          height: frame.height,
          unreachable: frame.entryUnreachable,
          entryUnreachable: frame.entryUnreachable,
          preIfLocals: frame.preIfLocals,
          preIfVersions: frame.preIfVersions,
          preIfRel: frame.preIfRel,
          preIfMinPages: frame.preIfMinPages,
          preIfDroppedData: frame.preIfDroppedData,
          preIfDroppedElem: frame.preIfDroppedElem,
          entryParamAbs: frame.entryParamAbs,
          thenEndLocals,
          thenEndRel,
          thenEndMinPages,
          thenEndDroppedData,
          thenEndDroppedElem,
          thenEndResults,
          blockExitLocals: frame.blockExitLocals,
          blockExitRel: frame.blockExitRel,
          blockExitMinPages: frame.blockExitMinPages,
          blockExitDroppedData: frame.blockExitDroppedData,
          blockExitDroppedElem: frame.blockExitDroppedElem,
          blockExitResults: frame.blockExitResults,
          ifCondCmp: frame.ifCondCmp,
          ifCondCompoundOp: frame.ifCondCompoundOp,
          ifCondCompoundCmps: frame.ifCondCompoundCmps,
          ifCondCompoundComplete: frame.ifCondCompoundComplete,
          ifCondGrowGuard: frame.ifCondGrowGuard,
          ifCondLocal: frame.ifCondLocal,
          ifCondLocalVersion: frame.ifCondLocalVersion,
          thenBranchedToLoop: frame.curArmBranchedToLoop,
          curArmBranchedToLoop: false,
          loopIdx: -1,
          loopRestoreSums: null,
        });
        if (!frame.entryUnreachable && frame.entryParamAbs !== null) {
          pushValsAbs(frame.startTypes, frame.entryParamAbs, insn);
        } else {
          pushValsTop(frame.startTypes, insn);
        }
      } else if (op === WASM_END_BYTE) {
        if (ctrlStack.length === 0) {
          fail("wasm-unmatched-end", "unexpected end", insn, "control-flow");
          break;
        }
        const frame = topCtrl();
        if (frame.opcode === 0x04) {
          if (frame.startTypes.length !== frame.endTypes.length) {
            fail("wasm-type-mismatch", "if without else must have matching param and result types", insn, "type-safety");
            break;
          }
          for (let i = 0; i < frame.startTypes.length; i++) {
            if (frame.startTypes[i] !== frame.endTypes[i]) {
              fail("wasm-type-mismatch", "if without else must have matching param and result types", insn, "type-safety");
              break;
            }
          }
          if (failure !== null) break;
        }
        const endRes = popValsWithAbs(frame.endTypes, insn);
        if (failure !== null) break;
        if (valTypes.length !== frame.height) {
          fail("wasm-type-mismatch", "extra values on operand stack at end", insn, "type-safety");
          break;
        }
        ctrlStack.pop();
        if (frame.preIfLocals !== null) releaseSnapshotSlots(frame.preIfLocals.length);
        if (frame.thenEndLocals !== null) releaseSnapshotSlots(frame.thenEndLocals.length);
        if (frame.blockExitLocals !== null) releaseSnapshotSlots(frame.blockExitLocals.length);
        if (
          !isFinalPass &&
          frame.opcode === 0x03 &&
          frame.loopIdx >= 0 &&
          loopRanges[frame.loopIdx]!.backEdges.length === 0
        ) {
          const deadSnap = loopEntrySnapshots.get(frame.loopIdx);
          if (deadSnap !== undefined) {
            loopEntrySnapshots.delete(frame.loopIdx);
            releaseSnapshotSlots(deadSnap.length);
          }
        }
        // Record dominating `if (cmp) br $exit` and `if (cmp) { ... } else { br $exit }` exit guards
        // when directly inside an enclosing loop.
        if (
          !isFinalPass &&
          !frame.entryUnreachable &&
          ctrlStack.length > 0 &&
          topCtrl().opcode === 0x03 &&
          topCtrl().loopIdx >= 0
        ) {
          const parentLoop = loopRanges[topCtrl().loopIdx]!;
          const recordIfExitGuard = (guardPc: number, negated: boolean): void => {
            if (frame.ifCondCmp !== null || frame.ifCondLocal >= 0) {
              parentLoop.exitGuards.push({
                pc: guardPc,
                guardCmp: frame.ifCondCmp,
                guardNegated: negated,
                directCondLocal: frame.ifCondLocal,
              });
            }
            if (frame.ifCondCompoundCmps !== null && frame.ifCondCompoundCmps.length > 0) {
              const conjOp = negated ? "or" : "and";
              const disjOp = negated ? "and" : "or";
              if (frame.ifCondCompoundOp === conjOp) {
                for (let ci = 0; ci < frame.ifCondCompoundCmps.length; ci++) {
                  parentLoop.exitGuards.push({
                    pc: guardPc,
                    guardCmp: frame.ifCondCompoundCmps[ci]!,
                    guardNegated: negated,
                    directCondLocal: -1,
                  });
                }
              } else if (frame.ifCondCompoundOp === disjOp && frame.ifCondCompoundComplete) {
                parentLoop.exitGuards.push({
                  pc: guardPc,
                  guardCmp: null,
                  guardNegated: negated,
                  directCondLocal: -1,
                  disjGuards: frame.ifCondCompoundCmps.map((c): GuardAtom => ({
                    guardCmp: c,
                    guardNegated: negated,
                    directCondLocal: -1,
                  })),
                });
              }
            }
          };
          if (
            frame.opcode === 0x04 &&
            frame.unreachable &&
            frame.blockExitLocals === null &&
            !frame.curArmBranchedToLoop
          ) {
            recordIfExitGuard(pc, true);
          } else if (
            frame.opcode === 0x05 &&
            frame.unreachable &&
            frame.blockExitLocals === null &&
            frame.thenEndLocals !== null &&
            !frame.curArmBranchedToLoop
          ) {
            recordIfExitGuard(frame.headerPc, false);
          } else if (
            frame.opcode === 0x05 &&
            frame.thenEndLocals === null &&
            frame.blockExitLocals === null &&
            !frame.unreachable &&
            !frame.thenBranchedToLoop
          ) {
            recordIfExitGuard(frame.headerPc, true);
          }
        }

        // Findings 6 & 7: Join ONLY reachable exit paths of this block/if/else.
        // Dead code after `br`/`return`/`unreachable` never overwrites live local bounds.
        let mergedResults: AbsVal[] | null = null;
        if (ctrlStack.length > 0 && !frame.entryUnreachable) {
          let merged: AbsVal[] | null = null;
          let mergedRel: RelState | null = null;
          let mergedMinPages: readonly number[] | null = null;
          let mergedDroppedData: ReadonlySet<number> | null = null;
          let mergedDroppedElem: ReadonlySet<number> | null = null;
          let singleFallthrough = false;
          const mergeArm = (
            arm: readonly AbsVal[] | null,
            armRel: RelState | null,
            armMinPages: readonly number[] | null,
            armDroppedData: ReadonlySet<number> | null,
            armDroppedElem: ReadonlySet<number> | null,
          ): void => {
            if (arm === null || failure !== null) return;
            if (!chargeSnapshotWork(arm.length, insn, false)) return;
            if (merged === null) {
              merged = arm.map(cloneAbs);
              mergedRel = armRel !== null ? armRel : makeRelState();
              mergedMinPages = armMinPages !== null ? armMinPages : curMinPages;
              mergedDroppedData = armDroppedData;
              mergedDroppedElem = armDroppedElem;
            } else {
              for (let i = 0; i < arm.length; i++) {
                merged[i] = joinAbs(merged[i]!, arm[i]!);
              }
              mergedRel =
                mergedRel !== null && armRel !== null ? joinRelState(mergedRel, armRel) : makeRelState();
              if (armMinPages !== null) {
                mergedMinPages =
                  mergedMinPages !== null ? joinMinPagesArrays(mergedMinPages, armMinPages) : armMinPages;
              }
              mergedDroppedData = cowUnionDroppedSegs(mergedDroppedData, armDroppedData, insn);
              mergedDroppedElem = cowUnionDroppedSegs(mergedDroppedElem, armDroppedElem, insn);
            }
          };

          if (frame.opcode === 0x04 && frame.preIfLocals !== null && frame.preIfVersions !== null) {
            // `if` without `else`: false arm is always reachable from pre-if state, plus live `then` fallthrough + live `br` exits.
            if (!chargeSnapshotWork(frame.preIfLocals.length, insn, false)) break;
            const falseLocals = frame.preIfLocals.map(cloneAbs);
            const falseRel =
              frame.preIfRel !== null
                ? cloneRelState(frame.preIfRel, frame.preIfVersions)
                : makeRelState();
            const falseMinPages = applyGrowGuard(
              frame.ifCondGrowGuard,
              false,
              frame.preIfMinPages !== null ? frame.preIfMinPages : curMinPages,
              falseLocals,
              frame.preIfVersions,
            );
            applyCondRefinement(
              falseLocals,
              falseRel,
              frame.ifCondCmp,
              frame.ifCondCompoundOp,
              frame.ifCondCompoundCmps,
              false,
              frame.preIfVersions,
              null,
              frame.preIfVersions,
            );
            mergeArm(falseLocals, falseRel, falseMinPages, frame.preIfDroppedData, frame.preIfDroppedElem);
            mergedResults = joinResultsInto(mergedResults, frame.entryParamAbs);
            if (!frame.unreachable) {
              mergeArm(locals, cloneRelState(relState, localVersions), curMinPages, droppedDataSegs, droppedElemSegs);
              mergedResults = joinResultsInto(mergedResults, endRes);
            }
            mergeArm(
              frame.blockExitLocals,
              frame.blockExitRel,
              frame.blockExitMinPages,
              frame.blockExitDroppedData,
              frame.blockExitDroppedElem,
            );
            mergedResults = joinResultsInto(mergedResults, frame.blockExitResults);
          } else if (frame.opcode === 0x05) {
            // `if`/`else`: join live `then` arm, live `else` arm, and any live `br` exits to this `if`.
            mergeArm(
              frame.thenEndLocals,
              frame.thenEndRel,
              frame.thenEndMinPages,
              frame.thenEndDroppedData,
              frame.thenEndDroppedElem,
            );
            mergedResults = joinResultsInto(mergedResults, frame.thenEndResults);
            if (!frame.unreachable) {
              mergeArm(locals, cloneRelState(relState, localVersions), curMinPages, droppedDataSegs, droppedElemSegs);
              mergedResults = joinResultsInto(mergedResults, endRes);
            }
            mergeArm(
              frame.blockExitLocals,
              frame.blockExitRel,
              frame.blockExitMinPages,
              frame.blockExitDroppedData,
              frame.blockExitDroppedElem,
            );
            mergedResults = joinResultsInto(mergedResults, frame.blockExitResults);
          } else if (!frame.unreachable && frame.blockExitLocals === null) {
            // Single-fallthrough `block` / `loop` with zero `br` exits: `locals` and `relState`
            // already hold the exact fallthrough state (zero O(locals) clone needed).
            singleFallthrough = true;
            activeAlignFacts.clear();
            mergedResults = joinResultsInto(mergedResults, endRes);
          } else {
            // `block` / `loop`: join live fallthrough and live `br` exits into this block.
            if (!frame.unreachable) {
              mergeArm(locals, cloneRelState(relState, localVersions), curMinPages, droppedDataSegs, droppedElemSegs);
              mergedResults = joinResultsInto(mergedResults, endRes);
            }
            mergeArm(
              frame.blockExitLocals,
              frame.blockExitRel,
              frame.blockExitMinPages,
              frame.blockExitDroppedData,
              frame.blockExitDroppedElem,
            );
            mergedResults = joinResultsInto(mergedResults, frame.blockExitResults);
          }
          if (failure !== null) break;

          if (singleFallthrough) {
            tightenLocalsFromDiffUpper(relState, locals, localVersions);
            tightenLocalsFromSumUpper(relState, locals, localVersions);
          } else if (merged !== null) {
            const finalMerged = merged as AbsVal[];
            activeAlignFacts.clear();
            for (let i = 0; i < locals.length; i++) {
              locals[i] = finalMerged[i]!;
              bumpLocalVersion(i);
            }
            if (mergedMinPages !== null) {
              curMinPages = mergedMinPages;
            }
            droppedDataSegs = mergedDroppedData;
            droppedElemSegs = mergedDroppedElem;
            const nextRel = makeRelState();
            if (mergedRel !== null) {
              (mergedRel as RelState).sumUpper.forEach((f, k) => {
                const nextFact: {
                  a: number;
                  b: number;
                  verA: number;
                  verB: number;
                  bound: number;
                  boundIsLen?: boolean;
                  boundBufId?: number;
                } = {
                  a: f.a,
                  b: f.b,
                  verA: localVersions[f.a] as number,
                  verB: localVersions[f.b] as number,
                  bound: f.bound,
                };
                if (f.boundIsLen === true) {
                  nextFact.boundIsLen = true;
                  nextFact.boundBufId = f.boundBufId ?? 0;
                }
                nextRel.sumUpper.set(k, nextFact);
              });
              (mergedRel as RelState).diffUpper.forEach((f, k) => {
                nextRel.diffUpper.set(k, {
                  a: f.a,
                  b: f.b,
                  verA: localVersions[f.a] as number,
                  verB: localVersions[f.b] as number,
                  bound: f.bound,
                });
              });
            }
            relState = nextRel;
            if (
              frame.opcode === 0x04 &&
              frame.preIfLocals !== null &&
              frame.preIfVersions !== null &&
              frame.unreachable &&
              frame.blockExitLocals === null
            ) {
              // Remap any fresh `sumMeta` on single-path fallthrough locals to post-bump versions.
              for (let i = 0; i < locals.length; i++) {
                const sm = locals[i]!.sumMeta;
                if (sm !== undefined && sm !== null) {
                  if (sm.aVer === frame.preIfVersions[sm.aLocal] && sm.bVer === frame.preIfVersions[sm.bLocal]) {
                    locals[i]!.sumMeta = {
                      aLocal: sm.aLocal,
                      aVer: localVersions[sm.aLocal] as number,
                      bLocal: sm.bLocal,
                      bVer: localVersions[sm.bLocal] as number,
                      noWrap: sm.noWrap,
                    };
                  } else {
                    locals[i]!.sumMeta = null;
                  }
                }
              }
              applyCondRefinement(
                locals,
                null,
                frame.ifCondCmp,
                frame.ifCondCompoundOp,
                frame.ifCondCompoundCmps,
                false,
                frame.preIfVersions,
                activeAlignFacts,
                localVersions,
              );
            }
            tightenLocalsFromDiffUpper(relState, locals, localVersions);
            tightenLocalsFromSumUpper(relState, locals, localVersions);
          } else {
            // Every path through this block diverged: enclosing frame becomes unreachable.
            mergedResults = null;
            setUnreachable();
          }
        }
        if (ctrlStack.length > 0) {
          if (mergedResults !== null && mergedResults.length === frame.endTypes.length) {
            pushValsAbs(frame.endTypes, mergedResults, insn);
          } else {
            pushValsTop(frame.endTypes, insn);
          }
        }
      } else if (op === 0x0c) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected label index for br", insn, "decoding");
          break;
        }
        const depth = insn.imm.value;
        if (depth >= ctrlStack.length) {
          fail("wasm-unknown-label", `branch label depth ${String(depth)} out of range`, insn, "control-flow");
          break;
        }
        const target = ctrlStack[ctrlStack.length - 1 - depth] as FrameEntry;
        const brVals = popValsWithAbs(labelTypes(target), insn);
        if (failure !== null) break;
        if (!topCtrl().unreachable) {
          recordBranchToLoop(target, pc, "br", insn, null, locals);
          joinIntoBlockExit(target, locals, relState, localVersions, target.opcode !== 0x03 ? brVals : null);
        }
        setUnreachable();
      } else if (op === 0x0d) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected label index for br_if", insn, "decoding");
          break;
        }
        const depth = insn.imm.value;
        if (depth >= ctrlStack.length) {
          fail("wasm-unknown-label", `br_if label depth ${String(depth)} out of range`, insn, "control-flow");
          break;
        }
        const condVal = popExpect(VAL_I32, insn);
        if (failure !== null) break;
        const targetIdx = ctrlStack.length - 1 - depth;
        const target = ctrlStack[targetIdx] as FrameEntry;
        const lt = labelTypes(target);
        const brVals = popValsWithAbs(lt, insn);
        if (failure !== null) break;
        let freshCmp = condVal.cmp !== null && cmpStillFresh(condVal.cmp, localVersions, lenLocalIdx, effectiveLenLocalByBuf) ? condVal.cmp : null;
        if (
          freshCmp === null &&
          condVal.alignMask !== null &&
          condVal.alignMask.localVersion === localVersions[condVal.alignMask.localIdx]
        ) {
          freshCmp = {
            op: 0x47,
            width: 32,
            lhsLocal: -1,
            rhsLocal: -1,
            lhsVersion: -1,
            rhsVersion: -1,
            lenVersion: -1,
            lhsConst: null,
            rhsConst: 0,
            lhsIsLen: false,
            rhsIsLen: false,
            lhsOffset: 0,
            rhsOffset: 0,
            alignGuard: {
              localIdx: condVal.alignMask.localIdx,
              localVersion: condVal.alignMask.localVersion,
              localOffset: condVal.alignMask.localOffset,
              align: condVal.alignMask.align,
              eqZero: false,
            },
          };
        }
        let freshCompoundOp: "and" | "or" | null = null;
        let freshCompoundCmps: readonly CmpMeta[] | null = null;
        let freshCompoundComplete = false;
        if (condVal.compoundOp !== undefined && condVal.compoundCmps !== undefined) {
          const list: CmpMeta[] = [];
          let allFresh = true;
          for (let ci = 0; ci < condVal.compoundCmps.length; ci++) {
            const c = condVal.compoundCmps[ci]!;
            if (cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) list.push(c);
            else allFresh = false;
          }
          if (list.length > 0) {
            freshCompoundOp = condVal.compoundOp;
            freshCompoundCmps = list;
            freshCompoundComplete = allFresh && condVal.compoundComplete === true;
          }
        }
        const freshDirectLocal =
          freshCmp === null &&
          condVal.localIdx >= 0 &&
          condVal.localOffset === 0 &&
          condVal.localVersion === localVersions[condVal.localIdx]
            ? condVal.localIdx
            : -1;
        const condForGuard: AbsVal = cloneAbs(condVal);
        condForGuard.cmp = freshCmp;
        condForGuard.localIdx = freshDirectLocal;
        if (freshCompoundOp !== null && freshCompoundCmps !== null) {
          condForGuard.compoundOp = freshCompoundOp;
          condForGuard.compoundCmps = freshCompoundCmps;
          condForGuard.compoundComplete = freshCompoundComplete;
        } else {
          condForGuard.compoundOp = undefined;
          condForGuard.compoundCmps = undefined;
          condForGuard.compoundComplete = undefined;
        }

        const freshGrowGuard: GrowGuardMeta | null =
          condVal.growGuard !== undefined && condVal.growGuard !== null ? condVal.growGuard : null;
        if (!topCtrl().unreachable) {
          if (!chargeSnapshotWork(locals.length, insn, false)) break;
          const takenLocals = locals.map(cloneAbs);
          const takenRel = cloneRelState(relState, localVersions);
          applyCondRefinement(
            takenLocals,
            takenRel,
            freshCmp,
            freshCompoundOp,
            freshCompoundCmps,
            true,
            localVersions,
            null,
            localVersions,
          );
          const takenMinPages = applyGrowGuard(freshGrowGuard, true, curMinPages, takenLocals, localVersions);
          recordBranchToLoop(target, pc, "br_if", insn, condForGuard, takenLocals);
          // Taken branch exits into `target` with `freshCmp === true`.
          if (target.opcode !== 0x03) {
            const takenBrVals = brVals.map((bv) =>
              bv.localIdx >= 0 && bv.localOffset === 0 && bv.localVersion === localVersions[bv.localIdx]
                ? takenLocals[bv.localIdx]!
                : bv,
            );
            joinIntoBlockExit(
              target,
              takenLocals,
              takenRel,
              localVersions,
              takenBrVals,
              takenMinPages,
              droppedDataSegs,
              droppedElemSegs,
            );
          }

          if (!isFinalPass && topCtrl().opcode === 0x03 && topCtrl().loopIdx >= 0 && targetIdx < ctrlStack.length - 1) {
            const loop = loopRanges[topCtrl().loopIdx]!;
            if (freshCmp !== null || freshDirectLocal >= 0) {
              loop.exitGuards.push({
                pc,
                guardCmp: freshCmp,
                guardNegated: true,
                directCondLocal: freshDirectLocal,
              });
            }
            if (freshCompoundOp === "or" && freshCompoundCmps !== null) {
              for (let ci = 0; ci < freshCompoundCmps.length; ci++) {
                loop.exitGuards.push({
                  pc,
                  guardCmp: freshCompoundCmps[ci]!,
                  guardNegated: true,
                  directCondLocal: -1,
                });
              }
            } else if (freshCompoundOp === "and" && freshCompoundComplete && freshCompoundCmps !== null) {
              loop.exitGuards.push({
                pc,
                guardCmp: null,
                guardNegated: true,
                directCondLocal: -1,
                disjGuards: freshCompoundCmps.map((c): GuardAtom => ({
                  guardCmp: c,
                  guardNegated: true,
                  directCondLocal: -1,
                })),
              });
            }
          }
        }

        if (!topCtrl().unreachable) {
          pushValsAbs(lt, brVals, insn);
        } else {
          pushValsTop(lt, insn);
        }
        if (failure !== null) break;
        if (!topCtrl().unreachable) {
          applyCondRefinement(
            locals,
            relState,
            freshCmp,
            freshCompoundOp,
            freshCompoundCmps,
            false,
            localVersions,
            activeAlignFacts,
            localVersions,
          );
          curMinPages = applyGrowGuard(freshGrowGuard, false, curMinPages, locals, localVersions);
        }
      } else if (op === 0x0e) {
        popExpect(VAL_I32, insn);
        if (failure !== null) break;
        if (insn.imm.kind !== "br_table") {
          fail("wasm-invalid-immediate", "expected br_table immediate", insn, "decoding");
          break;
        }
        const allTargets = [...insn.imm.targets, insn.imm.defaultTarget];
        if (workBudget !== null) {
          workBudget.remaining -= allTargets.length;
          if (workBudget.remaining < 0) {
            fail(
              "wasm-verify-budget",
              `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
              insn,
              "capacity",
            );
            break;
          }
        }
        if (insn.imm.defaultTarget >= ctrlStack.length) {
          fail("wasm-unknown-label", "br_table default depth out of range", insn, "control-flow");
          break;
        }
        const defTypes = labelTypes(ctrlStack[ctrlStack.length - 1 - insn.imm.defaultTarget] as FrameEntry);
        const seenDepths = new Set<number>();
        const uniqueTargets: FrameEntry[] = [];
        for (let i = 0; i < allTargets.length; i++) {
          const d = allTargets[i] as number;
          if (d >= ctrlStack.length) {
            fail("wasm-unknown-label", `br_table label depth ${String(d)} out of range`, insn, "control-flow");
            break;
          }
          if (seenDepths.has(d)) continue;
          seenDepths.add(d);
          const target = ctrlStack[ctrlStack.length - 1 - d] as FrameEntry;
          const lt = labelTypes(target);
          if (lt.length !== defTypes.length) {
            fail("wasm-type-mismatch", "br_table targets have different arities", insn, "type-safety");
            break;
          }
          for (let j = 0; j < lt.length; j++) {
            if (lt[j] !== defTypes[j]) {
              fail("wasm-type-mismatch", "br_table targets have different types", insn, "type-safety");
              break;
            }
          }
          if (failure !== null) break;
          uniqueTargets.push(target);
        }
        if (failure !== null) break;
        const tableVals = popValsWithAbs(defTypes, insn);
        if (failure !== null) break;
        if (!topCtrl().unreachable) {
          for (let i = 0; i < uniqueTargets.length; i++) {
            const target = uniqueTargets[i]!;
            // Finding 5: Never pass `br_table` selector as a conditional loop guard!
            recordBranchToLoop(target, pc, "br_table", insn, null, locals);
            if (failure !== null) break;
            joinIntoBlockExit(target, locals, relState, localVersions, target.opcode !== 0x03 ? tableVals : null);
          }
        }
        if (failure !== null) break;
        setUnreachable();
      } else if (op === 0x0f) {
        popVals(fnResults, insn);
        if (failure !== null) break;
        setUnreachable();
      } else if (op === 0x10 || op === 0x12) {
        const isTail = op === 0x12;
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", isTail ? "expected func index for return_call" : "expected func index for call", insn, "decoding");
          break;
        }
        const calleeIdx = insn.imm.value;
        const callee = calleeMap.get(calleeIdx);
        if (callee === undefined) {
          fail(
            "call-target-unknown",
            `direct ${isTail ? "tail " : ""}call to unknown function index ${String(calleeIdx)}`,
            insn,
            "acyclic-calls",
          );
          break;
        }
        bodyWorkBudget.remaining -= 1 + callee.params.length + callee.results.length;
        if (bodyWorkBudget.remaining < 0) {
          fail(
            "wasm-verify-budget",
            `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
            insn,
            "capacity",
          );
          break;
        }
        const cachedSig = getCachedSig(calleeSigCache, calleeIdx, callee.params, callee.results);
        const cParams = cachedSig.params;
        const cResults = cachedSig.results;
        if (isTail && !cachedSig.resultsMatchFn) {
          fail(
            "wasm-type-mismatch",
            "type mismatch: return_call callee result types do not match caller function return types",
            insn,
            "type-safety",
          );
          break;
        }
        if (pureOnly && !callee.pure) {
          fail(
            "side-effect-disallowed",
            `pure profile ${profile.id} forbids calling impure function ${String(calleeIdx)}`,
            insn,
            "allowlist",
          );
          break;
        }
        if (callee.isImport === true && !allowWasiCalls && callee.browserHostImport === undefined && callee.allowedForeignImport !== true) {
          fail(
            "side-effect-disallowed",
            `profile ${profile.id} forbids calling host/WASI import function ${String(calleeIdx)}`,
            insn,
            "allowlist",
          );
          break;
        }
        const argVals = popValsWithAbs(cParams, insn);
        if (failure !== null) break;
        const calleeMayWrite = calleeMayWriteMemory(callee);
        if (calleeMayWrite) {
          writesMemory = true;
        }
        if (calleeMayWrite || !callee.pure || callee.isImport === true) {
          invalidateAllStructs();
        }
        if (isFinalPass && callee.isImport === true && (subRegions.length > 0 || callee.browserHostImport !== undefined)) {
          const impErr = checkImportedCalleeMemory(
            callee,
            argVals,
            effectiveMemoriesForCallee(),
            effectiveMaxInputBytes,
            allowMemoryGrow,
            insn,
            subRegions,
            isMemory64,
            allowReadOnlyMem1,
          );
          if (impErr !== null) {
            failure = impErr;
            break;
          }
        }
        const calleeGrowMap: ReadonlyMap<number, number> | null =
          callee.maxGrowPagesByMem !== undefined && callee.maxGrowPagesByMem.size > 0
            ? callee.maxGrowPagesByMem
            : (callee.maxGrowPages ?? 0) > 0
              ? new Map<number, number>([[0, callee.maxGrowPages ?? 0]])
              : null;
        if (calleeGrowMap !== null) {
          writesMemory = true;
          invalidateAllStructs();
          dropAllStructPtrs();
          if (isFinalPass && !chargeCalleeGrow(calleeGrowMap, insn, `callee ${String(calleeIdx)}`)) {
            break;
          }
        }
        if (isTail) {
          usesTailCalls = true;
          setUnreachable();
        } else {
          pushValsTop(cResults, insn);
        }
        callCount += 1;
        if (directCalls.indexOf(calleeIdx) < 0) directCalls.push(calleeIdx);
      } else if (op === 0x11 || op === 0x13) {
        const isTailIndirect = op === 0x13;
        if (insn.imm.kind !== "call_indirect") {
          fail(
            "wasm-invalid-immediate",
            isTailIndirect
              ? "return_call_indirect requires (typeIdx, tableIdx) immediate"
              : "call_indirect requires (typeIdx, tableIdx) immediate",
            insn,
            "decoding",
          );
          break;
        }
        const typeIdx = insn.imm.typeIndex;
        const tableIdx = insn.imm.tableIndex;
        const immTable = immutableTables !== null ? immutableTables.get(tableIdx) : undefined;
        if (immTable === undefined) {
          fail(
            "indirect-call-disallowed",
            `call_indirect through table ${String(tableIdx)} is disallowed: table is not a provably immutable local funcref table`,
            insn,
            "acyclic-calls",
          );
          break;
        }
        const sigType = moduleTypes[typeIdx];
        if (sigType === undefined) {
          fail("wasm-unknown-type", `call_indirect references unknown type index ${String(typeIdx)}`, insn, "type-safety");
          break;
        }
        bodyWorkBudget.remaining -= 1 + sigType.params.length + sigType.results.length;
        if (bodyWorkBudget.remaining < 0) {
          fail(
            "wasm-verify-budget",
            `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
            insn,
            "capacity",
          );
          break;
        }
        const idxVal = popExpect(VAL_I32, insn);
        const cachedSig = getCachedSig(typeSigCache, typeIdx, sigType.params, sigType.results);
        const cParams = cachedSig.params;
        const cResults = cachedSig.results;
        if (isTailIndirect && !cachedSig.resultsMatchFn) {
          fail(
            "wasm-type-mismatch",
            "type mismatch: return_call_indirect callee result types do not match caller function return types",
            insn,
            "type-safety",
          );
          break;
        }
        const argVals = popValsWithAbs(cParams, insn);
        if (failure !== null) break;

        // Every table slot whose signature matches `sigType` (or the exact constant slot) must be
        // an already-verified callee in `calleeMap`, acyclic, and side-effect compatible!
        const wantSigId = moduleTypeSigIds !== null ? moduleTypeSigIds[typeIdx] : undefined;
        let matchedTargets = 0;
        const maxIndirectGrowByMem = new Map<number, number>();
        const recordIndirectGrow = (c: WasmCalleeSpec): void => {
          if (c.maxGrowPagesByMem !== undefined && c.maxGrowPagesByMem.size > 0) {
            for (const [mIdx, delta] of c.maxGrowPagesByMem.entries()) {
              if (delta > (maxIndirectGrowByMem.get(mIdx) ?? 0)) {
                maxIndirectGrowByMem.set(mIdx, delta);
              }
            }
          } else if ((c.maxGrowPages ?? 0) > 0) {
            const delta = c.maxGrowPages ?? 0;
            if (delta > (maxIndirectGrowByMem.get(0) ?? 0)) {
              maxIndirectGrowByMem.set(0, delta);
            }
          }
        };
        const isConstSlot = idxVal.kind === "int" && idxVal.lo === idxVal.hi;
        if (isConstSlot) {
          const s = idxVal.lo;
          if (s < 0 || s >= immTable.slots.length) {
            fail(
              "indirect-call-disallowed",
              `call_indirect index is out of bounds for immutable table ${String(tableIdx)} (size ${String(immTable.size)})`,
              insn,
              "acyclic-calls",
            );
            break;
          }
          const targetFn = immTable.slots[s];
          if (targetFn === null || targetFn === undefined) {
            fail(
              "indirect-call-disallowed",
              `call_indirect constant slot ${String(s)} in table ${String(tableIdx)} is uninitialized`,
              insn,
              "acyclic-calls",
            );
            break;
          }
          const slotSigId = immTable.slotSigIds[s];
          if (wantSigId !== undefined && slotSigId !== wantSigId) {
            fail(
              "wasm-type-mismatch",
              `call_indirect constant slot ${String(s)} target function ${String(targetFn)} does not match signature ${String(typeIdx)}`,
              insn,
              "type-safety",
            );
            break;
          }
          const callee = calleeMap.get(targetFn);
          if (callee === undefined) {
            fail(
              "wasm-unknown-func",
              `call_indirect target function ${String(targetFn)} in table ${String(tableIdx)} is not verified`,
              insn,
              "acyclic-calls",
            );
            break;
          }
          if (wantSigId === undefined) {
            const calleeType: WasmFuncType = { params: callee.params, results: callee.results };
            if (!funcTypesEqual(calleeType, sigType)) {
              fail(
                "wasm-type-mismatch",
                `call_indirect constant slot ${String(s)} target function ${String(targetFn)} does not match signature ${String(typeIdx)}`,
                insn,
                "type-safety",
              );
              break;
            }
          }
          if (
            callCtx !== null &&
            targetFn === callCtx.selfIndex &&
            !(callCtx.certifiedCyclicScc !== undefined && callCtx.certifiedCyclicScc.has(targetFn))
          ) {
            fail(
              "call-cycle",
              `call_indirect through table ${String(tableIdx)} can invoke self (function ${String(targetFn)})`,
              insn,
              "acyclic-calls",
            );
            break;
          }
          if (pureOnly && !callee.pure) {
            fail(
              "side-effect-disallowed",
              `pure profile ${profile.id} forbids call_indirect to impure function ${String(targetFn)}`,
              insn,
              "allowlist",
            );
            break;
          }
          if (callee.isImport === true && !allowWasiCalls && callee.browserHostImport === undefined) {
            fail(
              "side-effect-disallowed",
              `profile ${profile.id} forbids call_indirect to host/WASI import function ${String(targetFn)}`,
              insn,
              "allowlist",
            );
            break;
          }
          const calleeMayWriteConst = calleeMayWriteMemory(callee);
          if (calleeMayWriteConst) {
            writesMemory = true;
          }
          if (calleeMayWriteConst || !callee.pure || callee.isImport === true) {
            invalidateAllStructs();
          }
          if (isFinalPass && callee.isImport === true && (subRegions.length > 0 || callee.browserHostImport !== undefined)) {
            const impErr = checkImportedCalleeMemory(
              callee,
              argVals,
              effectiveMemoriesForCallee(),
              effectiveMaxInputBytes,
              allowMemoryGrow,
              insn,
              subRegions,
              isMemory64,
              allowReadOnlyMem1,
            );
            if (impErr !== null) {
              failure = impErr;
              break;
            }
          }
          recordIndirectGrow(callee);
          matchedTargets = 1;
          if (directCalls.indexOf(targetFn) < 0) directCalls.push(targetFn);
        } else {
          if (immTable.slots.length === 0) {
            fail(
              "indirect-call-disallowed",
              `call_indirect index is out of bounds for immutable table ${String(tableIdx)} (size ${String(immTable.size)})`,
              insn,
              "acyclic-calls",
            );
            break;
          }
          if (isFinalPass && !topCtrl().unreachable && immTable.hasNullSlots) {
            const reachNull = canIndirectIndexReachNullSlot(idxVal, immTable, bodyWorkBudget);
            if (reachNull === "budget") {
              fail(
                "wasm-verify-budget",
                `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
                insn,
                "capacity",
              );
              break;
            }
            if (reachNull === "yes") {
              if (isStrictKernel) {
                fail(
                  "indirect-call-null-slot",
                  `call_indirect through immutable table ${String(tableIdx)} may reach a ref.null slot in strict kernel profile ${profile.id}`,
                  insn,
                  "acyclic-calls",
                );
                break;
              }
              indirectNullTrapPossible = true;
            }
          }
          const matchingTargets = wantSigId !== undefined ? immTable.targetsBySigId.get(wantSigId) : undefined;
          if (matchingTargets !== undefined) {
            for (let ti = 0; ti < matchingTargets.length; ti++) {
              if (workBudget !== null) {
                workBudget.remaining -= 1;
                if (workBudget.remaining < 0) {
                  fail(
                    "wasm-verify-budget",
                    `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
                    insn,
                    "capacity",
                  );
                  break;
                }
              }
              const targetFn = matchingTargets[ti] as number;
              const callee = calleeMap.get(targetFn);
              if (callee === undefined) {
                fail(
                  "wasm-unknown-func",
                  `call_indirect target function ${String(targetFn)} in table ${String(tableIdx)} is not verified`,
                  insn,
                  "acyclic-calls",
                );
                break;
              }
              if (
                callCtx !== null &&
                targetFn === callCtx.selfIndex &&
                !(callCtx.certifiedCyclicScc !== undefined && callCtx.certifiedCyclicScc.has(targetFn))
              ) {
                fail(
                  "call-cycle",
                  `call_indirect through table ${String(tableIdx)} can invoke self (function ${String(targetFn)})`,
                  insn,
                  "acyclic-calls",
                );
                break;
              }
              if (pureOnly && !callee.pure) {
                fail(
                  "side-effect-disallowed",
                  `pure profile ${profile.id} forbids call_indirect to impure function ${String(targetFn)}`,
                  insn,
                  "allowlist",
                );
                break;
              }
              if (callee.isImport === true && !allowWasiCalls && callee.browserHostImport === undefined) {
                fail(
                  "side-effect-disallowed",
                  `profile ${profile.id} forbids call_indirect to host/WASI import function ${String(targetFn)}`,
                  insn,
                  "allowlist",
                );
                break;
              }
              const calleeMayWriteDyn = calleeMayWriteMemory(callee);
              if (calleeMayWriteDyn) {
                writesMemory = true;
              }
              if (calleeMayWriteDyn || !callee.pure || callee.isImport === true) {
                invalidateAllStructs();
              }
              if (isFinalPass && callee.isImport === true && (subRegions.length > 0 || callee.browserHostImport !== undefined)) {
                const impErr = checkImportedCalleeMemory(
                  callee,
                  argVals,
                  effectiveMemoriesForCallee(),
                  effectiveMaxInputBytes,
                  allowMemoryGrow,
                  insn,
                  subRegions,
                  isMemory64,
                  allowReadOnlyMem1,
                );
                if (impErr !== null) {
                  failure = impErr;
                  break;
                }
              }
              recordIndirectGrow(callee);
              matchedTargets += 1;
              if (directCalls.indexOf(targetFn) < 0) directCalls.push(targetFn);
            }
          }
        }
        if (failure !== null) break;
        if (matchedTargets === 0) {
          fail(
            "indirect-call-disallowed",
            `call_indirect through table ${String(tableIdx)} has no matching callee for type ${String(typeIdx)}`,
            insn,
            "acyclic-calls",
          );
          break;
        }
        if (maxIndirectGrowByMem.size > 0) {
          writesMemory = true;
          invalidateAllStructs();
          dropAllStructPtrs();
          if (isFinalPass && !chargeCalleeGrow(maxIndirectGrowByMem, insn, "call_indirect target")) {
            break;
          }
        }
        if (isTailIndirect) {
          usesTailCalls = true;
          setUnreachable();
        } else {
          pushValsTop(cResults, insn);
        }
        callCount += 1;
        indirectCallCount += 1;
      } else if (op === 0x1a) {
        pop(insn);
      } else if (op === 0x1b) {
        const condVal = popExpect(VAL_I32, insn);
        const v2 = pop(insn);
        const v1 = pop(insn);
        if (failure !== null) break;
        if ((v1.t !== VAL_UNKNOWN && !isNumOrVecType(v1.t)) || (v2.t !== VAL_UNKNOWN && !isNumOrVecType(v2.t))) {
          fail("wasm-type-mismatch", "untyped select does not accept reference types", insn, "type-safety");
          break;
        }
        if (v1.t !== VAL_UNKNOWN && v2.t !== VAL_UNKNOWN && v1.t !== v2.t) {
          fail("wasm-type-mismatch", "select operand types differ", insn, "type-safety");
          break;
        }
        const selAbs = !topCtrl().unreachable
          ? evalSelectWithCond(
              v1.a,
              v2.a,
              condVal,
              locals,
              localVersions,
              lenLocalIdx,
              effectiveMaxInputBytes,
              effectiveLenLocalByBuf,
              effectiveMaxLenByBuf,
            )
          : joinAbs(v1.a, v2.a);
        push(v1.t === VAL_UNKNOWN ? v2.t : v1.t, selAbs, insn);
      } else if (op === 0x1c) {
        if (insn.imm.kind !== "select_typed" || insn.imm.valTypes.length !== 1) {
          fail("wasm-invalid-immediate", "typed select requires one value type", insn, "decoding");
          break;
        }
        const vtName = insn.imm.valTypes[0]!;
        if (vtName === "v128" && !allowSimd) {
          fail("simd-disallowed", "typed select with v128 is disallowed by profile", insn, "allowlist");
          break;
        }
        const vt = valTypeCode(vtName);
        const condVal = popExpect(VAL_I32, insn);
        const a2 = popExpect(vt, insn);
        const a1 = popExpect(vt, insn);
        if (failure !== null) break;
        const selAbs = isRefTypeCode(vt)
          ? makeRef()
          : !topCtrl().unreachable
            ? evalSelectWithCond(
                a1,
                a2,
                condVal,
                locals,
                localVersions,
                lenLocalIdx,
                effectiveMaxInputBytes,
                effectiveLenLocalByBuf,
                effectiveMaxLenByBuf,
              )
            : joinAbs(a1, a2);
        push(vt, selAbs, insn);
      } else if (op === 0x20 || op === 0x21 || op === 0x22) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected local index", insn, "decoding");
          break;
        }
        const idx = insn.imm.value;
        if (idx >= localTypes.length) {
          fail("wasm-unknown-local", `unknown local index ${String(idx)}`, insn, "type-safety");
          break;
        }
        const lt = localTypes[idx] as number;
        if (op === 0x20) {
          const cur = topCtrl().unreachable ? defaultAbsForType(lt) : cloneAbs(locals[idx]!);
          if (!topCtrl().unreachable) {
            cur.localIdx = idx;
            cur.localVersion = localVersions[idx] as number;
            cur.localOffset = 0;
          }
          push(lt, cur, insn);
        } else {
          const v = popExpect(lt, insn);
          if (failure !== null) break;
          if (!topCtrl().unreachable) {
            const copiedFrom =
              lt === VAL_I32 &&
              v.localIdx >= 0 &&
              v.localIdx !== idx &&
              v.localOffset === 0 &&
              v.localVersion === localVersions[v.localIdx]
                ? v.localIdx
                : -1;
            const subDiff =
              lt === VAL_I32 &&
              v.subDiffMeta !== undefined &&
              v.subDiffMeta !== null &&
              v.subDiffMeta.aLocal !== idx &&
              v.subDiffMeta.aVer === localVersions[v.subDiffMeta.aLocal]
                ? v.subDiffMeta
                : null;
            const andSrc =
              lt === VAL_I32 &&
              v.andSrcMeta !== undefined &&
              v.andSrcMeta !== null &&
              v.andSrcMeta.srcLocal !== idx &&
              v.andSrcMeta.srcVer === localVersions[v.andSrcMeta.srcLocal]
                ? v.andSrcMeta
                : null;
            bumpLocalVersion(idx);
            const ver = localVersions[idx] as number;
            const stored = isRefTypeCode(lt) ? makeRef(idx, ver) : cloneAbs(v);
            stored.localIdx = idx;
            stored.localVersion = ver;
            stored.localOffset = 0;
            delete stored.entryLenParam;
            stored.subDiffMeta = null;
            stored.subFromMeta = null;
            stored.andSrcMeta = null;
            if (
              stored.sumMeta !== undefined &&
              stored.sumMeta !== null &&
              (stored.sumMeta.aLocal === idx ||
                stored.sumMeta.bLocal === idx ||
                stored.sumMeta.aVer !== localVersions[stored.sumMeta.aLocal] ||
                stored.sumMeta.bVer !== localVersions[stored.sumMeta.bLocal])
            ) {
              stored.sumMeta = null;
            }
            locals[idx] = stored;
            if (copiedFrom >= 0) {
              addDiffUpperFact(relState, idx, copiedFrom, 0, localVersions);
              addDiffUpperFact(relState, copiedFrom, idx, 0, localVersions);
            } else if (subDiff !== null) {
              addDiffUpperFact(relState, idx, subDiff.aLocal, -subDiff.minSub, localVersions);
            } else if (andSrc !== null) {
              addDiffUpperFact(relState, idx, andSrc.srcLocal, 0, localVersions);
            }
            const curFrame = topCtrl();
            if (curFrame.opcode === 0x03 && curFrame.loopRestoreSums !== null) {
              for (let ri = 0; ri < curFrame.loopRestoreSums.length; ri++) {
                const rs = curFrame.loopRestoreSums[ri]!;
                if (rs.restorePc === pc) {
                  addSumUpperFact(relState, rs.p, rs.r, rs.bound, localVersions, locals);
                }
              }
            }
            if (op === 0x22) {
              push(lt, cloneAbs(locals[idx]!), insn);
            }
          } else if (op === 0x22) {
            push(lt, defaultAbsForType(lt), insn);
          }
        }
      } else if (op === 0x23) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected global index", insn, "decoding");
          break;
        }
        const g = moduleGlobals[insn.imm.value];
        if (g === undefined) {
          fail("wasm-unknown-global", `unknown global index ${String(insn.imm.value)}`, insn, "type-safety");
          break;
        }
        const gt = valTypeCode(g.valType);
        push(gt, defaultAbsForType(gt), insn);
      } else if (op === 0x24) {
        if (pureOnly) {
          fail("side-effect-disallowed", `pure profile ${profile.id} forbids global.set`, insn, "allowlist");
          break;
        }
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected global index", insn, "decoding");
          break;
        }
        const g = moduleGlobals[insn.imm.value];
        if (g === undefined) {
          fail("wasm-unknown-global", `unknown global index ${String(insn.imm.value)}`, insn, "type-safety");
          break;
        }
        if (!g.mutable) {
          fail("wasm-immutable-global", `global ${String(insn.imm.value)} is immutable`, insn, "type-safety");
          break;
        }
        popExpect(valTypeCode(g.valType), insn);
      } else if (op === 0x25 || op === 0x26) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", `expected table index for ${insn.mnemonic}`, insn, "decoding");
          break;
        }
        const tblIdx = insn.imm.value;
        const tbl = moduleTables[tblIdx];
        if (tbl === undefined) {
          fail("wasm-unknown-table", `unknown table index ${String(tblIdx)}`, insn, "type-safety");
          break;
        }
        if (!tbl.isLocal) {
          fail("table-import-disallowed", `${insn.mnemonic} requires a locally defined table (table ${String(tblIdx)} is imported)`, insn, "allowlist");
          break;
        }
        const elemCode = valTypeCode(tbl.elemType);
        if (op === 0x25) {
          const idxVal = popExpect(VAL_I32, insn);
          if (failure !== null) break;
          const tblErr = checkTableAccess(idxVal, tbl.min, insn);
          if (tblErr !== null && isFinalPass) {
            failure = tblErr;
            break;
          }
          push(elemCode, makeRef(), insn);
        } else {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids table.set`, insn, "allowlist");
            break;
          }
          popExpect(elemCode, insn);
          const idxVal = popExpect(VAL_I32, insn);
          if (failure !== null) break;
          const tblErr = checkTableAccess(idxVal, tbl.min, insn);
          if (tblErr !== null && isFinalPass) {
            failure = tblErr;
            break;
          }
        }
      } else if (op >= 0x28 && op <= 0x3e) {
        if (insn.imm.kind !== "memarg") {
          fail("wasm-invalid-immediate", "expected memarg immediate", insn, "decoding");
          break;
        }
        const spec = scalarMemInfo(op);
        if (spec.isStore && pureOnly) {
          fail("side-effect-disallowed", `pure profile ${profile.id} forbids ${insn.mnemonic}`, insn, "allowlist");
          break;
        }
        if (insn.imm.align > spec.maxAlign) {
          fail("wasm-alignment-exceeded", `alignment ${String(insn.imm.align)} exceeds natural alignment ${String(spec.maxAlign)}`, insn, "type-safety");
          break;
        }
        const memIdx = insn.imm.memIdx;
        const mem = memories[memIdx];
        if (mem === undefined) {
          fail("wasm-unknown-memory", `memory index ${String(memIdx)} is not declared`, insn, "memory-bounds");
          break;
        }
        const thisMemIs64 = mem.isMemory64 ?? isMemory64;
        const thisMemAddrType = thisMemIs64 ? VAL_I64 : VAL_I32;
        let addrVal: AbsVal;
        if (spec.isStore) {
          writesMemory = true;
          popExpect(spec.valType, insn);
          addrVal = popExpect(thisMemAddrType, insn);
        } else {
          addrVal = popExpect(thisMemAddrType, insn);
        }
        if (failure !== null) break;
        const curLenLo =
          memIdx === 0 && !lenMutatedAnywhere && isEntryLenParamForBuf(locals[lenLocalIdx], lenLocalIdx, 0)
            ? locals[lenLocalIdx]!.lo
            : 0;
        const curLenLoMap = currentLenLoByBuf(memIdx);
        const memErr = checkMemoryAccess(
          addrVal,
          insn.imm.offset,
          spec.width,
          curMemMinBytes(memIdx),
          effectiveMaxInputBytes,
          insn,
          spec.isStore ? "write" : "read",
          subRegions,
          insn.imm.offsetHi,
          thisMemIs64,
          curLenLo,
          maxPossibleMemBytes(mem, allowMemoryGrow),
          memIdx,
          allowReadOnlyMem1,
          curLenLoMap,
          effectiveMaxLenByBuf,
          effectivePtrRegionByBuf,
        );
        if (memErr !== null && isFinalPass) {
          failure = memErr;
          break;
        }
        memOpCount += 1;
        if (spec.isStore) {
          if (memIdx === 0) {
            recordStructStore(addrVal, insn.imm.offset, insn.imm.offsetHi, spec.width);
          } else if (mayAliasMem0(memIdx)) {
            invalidateAllStructs();
          }
        }
        if (!spec.isStore) {
          let loaded: AbsVal | null = null;
          const loadOffHi = insn.imm.offsetHi >>> 0;
          const loadEffOff =
            isMemory64 && loadOffHi <= SAFE_U64_MAX_HI32
              ? loadOffHi * 4294967296 + (insn.imm.offset >>> 0)
              : loadOffHi === 0
                ? insn.imm.offset
                : -1;
          if (
            memIdx === 0 &&
            addrVal.kind === "struct_ptr" &&
            addrVal.lo === addrVal.hi &&
            loadEffOff >= 0 &&
            Number.isSafeInteger(loadEffOff) &&
            addrVal.lo <= SAFE_U64_MAX - loadEffOff &&
            addrVal.structName !== undefined
          ) {
            const parentStruct = structByName.get(addrVal.structName);
            if (parentStruct !== undefined) {
              const effOff = addrVal.lo + loadEffOff;
              if (isStructFieldTrusted(addrVal, parentStruct, effOff, spec.width, insn)) {
                const isPtrLoad = (!isMemory64 && op === 0x28) || (isMemory64 && op === 0x29);
                if (isPtrLoad) {
                  for (let pi = 0; pi < parentStruct.pointerFields.length; pi++) {
                    const pf = parentStruct.pointerFields[pi]!;
                    if (pf.offset === effOff) {
                      const targetStruct = structByName.get(pf.target);
                      if (targetStruct !== undefined) {
                        loaded = makeStructPtr(
                          targetStruct.name,
                          targetStruct.size,
                          targetStruct.access,
                          0,
                          0,
                          -1,
                          -1,
                          memAddrWidth,
                        );
                      }
                      break;
                    }
                  }
                }
                if (loaded === null && (op === 0x28 || op === 0x2d || op === 0x2f || op === 0x31 || op === 0x33 || op === 0x35)) {
                  for (let ii = 0; ii < parentStruct.intFields.length; ii++) {
                    const inf = parentStruct.intFields[ii]!;
                    if (inf.offset === effOff && inf.width === spec.width) {
                      loaded = spec.valType === VAL_I64 ? makeInt64(inf.lo, inf.hi) : makeInt(inf.lo, inf.hi);
                      break;
                    }
                  }
                }
              }
            }
          }
          if (loaded === null) {
            loaded =
              op === 0x2d ? makeInt(0, 0xff) :
              op === 0x2f ? makeInt(0, 0xffff) :
              op === 0x31 ? makeInt64(0, 0xff) :
              op === 0x33 ? makeInt64(0, 0xffff) :
              op === 0x35 ? makeInt64(0, U32_MAX) :
              defaultAbsForType(spec.valType);
          }
          push(spec.valType, loaded, insn);
        }
      } else if (op === 0x3f) {
        const memIdx = insn.imm.kind === "mem_zero" ? insn.imm.memIdx : 0;
        const mem = memories[memIdx];
        if (mem === undefined) {
          fail("wasm-unknown-memory", `memory index ${String(memIdx)} is not declared`, insn, "memory-bounds");
          break;
        }
        const thisMemIs64 = mem.isMemory64 ?? isMemory64;
        const thisMemAddrType = thisMemIs64 ? VAL_I64 : VAL_I32;
        const thisMemAddrWidth: 32 | 64 = thisMemIs64 ? 64 : 32;
        const baseMinPages = Math.floor(mem.minBytes / WASM_PAGE_BYTES);
        const curPages = curMinPages[memIdx] ?? baseMinPages;
        const minPages = curPages > baseMinPages ? curPages : baseMinPages;
        if (!mem.hasExplicitMax) {
          // A memory without an explicit declared maximum can be grown by the host up to the
          // architectural WebAssembly limit (65536 pages on wasm32, unbounded on wasm64).
          push(
            thisMemAddrType,
            thisMemIs64 ? makeTop(64) : makeInt(minPages, 65536),
            insn,
          );
        } else if (allowMemoryGrow || mem.canGrowExternally === true) {
          const maxPages = mem.maxPages > minPages ? mem.maxPages : minPages;
          push(
            thisMemAddrType,
            maxPages === minPages
              ? thisMemIs64
                ? makeConst64(minPages)
                : makeConst(minPages)
              : makeIntW(thisMemAddrWidth, minPages, maxPages),
            insn,
          );
        } else {
          push(thisMemAddrType, thisMemIs64 ? makeConst64(minPages) : makeConst(minPages), insn);
        }
      } else if (op === 0x40) {
        const memIdx = insn.imm.kind === "mem_zero" ? insn.imm.memIdx : insn.imm.kind === "u32" ? insn.imm.value : 0;
        const mem = memories[memIdx];
        if (!allowMemoryGrow || (mem !== undefined && mem.isShared === true)) {
          fail("memory-grow-disallowed", `profile ${profile.id} forbids memory.grow`, insn, "allowlist");
          break;
        }
        if (mem === undefined) {
          fail("wasm-unknown-memory", `memory index ${String(memIdx)} is not declared`, insn, "memory-bounds");
          break;
        }
        const thisMemIs64 = mem.isMemory64 ?? isMemory64;
        const thisMemAddrType = thisMemIs64 ? VAL_I64 : VAL_I32;
        const thisMemAddrWidth: 32 | 64 = thisMemIs64 ? 64 : 32;
        writesMemory = true;
        if (mayAliasMem0(memIdx)) {
          invalidateAllStructs();
          dropAllStructPtrs();
        }
        const deltaVal = popExpect(thisMemAddrType, insn);
        if (failure !== null) break;
        if (isFinalPass) {
          if (!mem.hasExplicitMax || mem.maxPages > profile.memory.maxPages) {
            fail(
              "memory-grow-unbounded",
              `memory.grow on memory ${String(memIdx)} requires an explicit maximum <= ${String(profile.memory.maxPages)} pages`,
              insn,
              "memory-bounds",
            );
            break;
          }
          let inLoop = false;
          for (let ci = 0; ci < ctrlStack.length; ci++) {
            if (ctrlStack[ci]!.opcode === 0x03) {
              inLoop = true;
              break;
            }
          }
          if (inLoop) {
            fail(
              "memory-grow-unbounded",
              "memory.grow is disallowed inside a loop",
              insn,
              "memory-bounds",
            );
            break;
          }
          const minPages = Math.floor(mem.minBytes / WASM_PAGE_BYTES);
          const growRoom = mem.maxPages - minPages;
          if ((deltaVal.kind !== "int" && deltaVal.kind !== "len") || deltaVal.hi < 0 || deltaVal.hi > growRoom) {
            fail(
              "memory-grow-unbounded",
              `memory.grow delta on memory ${String(memIdx)} is not proven <= remaining memory capacity (${String(growRoom)} pages)`,
              insn,
              "memory-bounds",
            );
            break;
          }
          const nextTotal = (totalGrownPagesByMem.get(memIdx) ?? 0) + deltaVal.hi;
          totalGrownPagesByMem.set(memIdx, nextTotal);
          totalGrownPages += deltaVal.hi;
          if (nextTotal > growRoom) {
            fail(
              "memory-grow-unbounded",
              `cumulative memory.grow on memory ${String(memIdx)} (${String(nextTotal)} pages) exceeds remaining capacity (${String(growRoom)} pages)`,
              insn,
              "memory-bounds",
            );
            break;
          }
        }
        // Width-exact result: i32 (-1 = 0xffffffff) for memory32, i64 (-1 = 0xffffffffffffffff) for memory64.
        if (failure === null) {
          const growRes = makeTop(thisMemAddrWidth);
          if (
            !topCtrl().unreachable &&
            mem.hasExplicitMax &&
            (deltaVal.kind === "int" || deltaVal.kind === "len") &&
            deltaVal.lo > 0
          ) {
            const baseMin = Math.floor(mem.minBytes / WASM_PAGE_BYTES);
            const curMin = curMinPages[memIdx] !== undefined && curMinPages[memIdx]! > baseMin ? curMinPages[memIdx]! : baseMin;
            const grown = curMin + deltaVal.lo;
            const newMinPages = grown > mem.maxPages ? mem.maxPages : grown;
            growRes.growMeta = {
              memIdx,
              prevMinPages: curMin,
              newMinPages,
              maxPages: mem.maxPages,
              deltaLo: deltaVal.lo,
              width: thisMemAddrWidth,
            };
          }
          push(thisMemAddrType, growRes, insn);
        }
      } else if (op === 0x41) {
        const c = insn.imm.kind === "i32" ? (insn.imm.value >>> 0) : 0;
        push(VAL_I32, makeConst(c), insn);
      } else if (op === 0x42) {
        if (insn.imm.kind === "i64" && (insn.imm.hi >>> 0) <= SAFE_U64_MAX_HI32) {
          push(VAL_I64, makeConst64((insn.imm.hi >>> 0) * 0x100000000 + (insn.imm.lo >>> 0)), insn);
        } else if (insn.imm.kind === "i64") {
          const al: AlignMod = gcd16(insn.imm.lo >>> 0);
          push(VAL_I64, makeTop(64, al, undefined, tnumConst64Parts(insn.imm.lo >>> 0, insn.imm.hi >>> 0)), insn);
        } else {
          push(VAL_I64, makeTop(64, 1), insn);
        }
      } else if (op === 0x43) {
        push(VAL_F32, makeTop(), insn);
      } else if (op === 0x44) {
        push(VAL_F64, makeTop(), insn);
      } else if (op === 0x45) {
        const v = popExpect(VAL_I32, insn);
        if (failure !== null) break;
        const res = makeInt(0, 1);
        if (!topCtrl().unreachable) {
          const negateOneCmp = (c: CmpMeta): CmpMeta | null => {
            if (!cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) return null;
            const flippedAg: AlignGuardMeta | null =
              c.alignGuard !== undefined && c.alignGuard !== null
                ? {
                    localIdx: c.alignGuard.localIdx,
                    localVersion: c.alignGuard.localVersion,
                    localOffset: c.alignGuard.localOffset,
                    align: c.alignGuard.align,
                    eqZero: !c.alignGuard.eqZero,
                  }
                : null;
            const buildNeg = (nextOp: number, nextRhsConst: number | null): CmpMeta => {
              const out: CmpMeta = {
                op: nextOp,
                width: c.width,
                lhsLocal: c.lhsLocal,
                rhsLocal: c.rhsLocal,
                lhsVersion: c.lhsVersion,
                rhsVersion: c.rhsVersion,
                lenVersion: c.lenVersion,
                rhsConst: nextRhsConst,
                rhsIsLen: c.rhsIsLen,
                lhsConst: c.lhsConst,
                lhsIsLen: c.lhsIsLen,
                lhsOffset: c.lhsOffset,
                rhsOffset: c.rhsOffset,
                alignGuard: flippedAg,
                lhsSumMeta: c.lhsSumMeta,
                rhsSumMeta: c.rhsSumMeta,
                lhsSubFromMeta: c.lhsSubFromMeta,
                rhsSubFromMeta: c.rhsSubFromMeta,
              };
              if (c.lhsLenBufIds !== undefined) out.lhsLenBufIds = c.lhsLenBufIds;
              if (c.rhsLenBufIds !== undefined) out.rhsLenBufIds = c.rhsLenBufIds;
              if (c.lenVersions !== undefined) out.lenVersions = c.lenVersions;
              return out;
            };
            if (c.op === 0x45) {
              return buildNeg(0x47, 0);
            }
            if (c.op >= 0x46 && c.op <= 0x4f) {
              return buildNeg(negateCmpOp(c.op), c.rhsConst);
            }
            return null;
          };
          const ag: AlignGuardMeta | null =
            v.alignMask !== null && v.alignMask.localVersion === localVersions[v.alignMask.localIdx]
              ? {
                  localIdx: v.alignMask.localIdx,
                  localVersion: v.alignMask.localVersion,
                  localOffset: v.alignMask.localOffset,
                  align: v.alignMask.align,
                  eqZero: true,
                }
              : null;
          if (v.growGuard !== undefined && v.growGuard !== null) {
            res.growGuard = { ...v.growGuard, onTrue: !v.growGuard.onTrue };
          }
          if (v.localIdx >= 0 && v.localOffset === 0 && v.localVersion === localVersions[v.localIdx]) {
            const cmp0: CmpMeta = {
              op: 0x45,
              width: 32,
              lhsLocal: v.localIdx,
              rhsLocal: -1,
              lhsVersion: v.localVersion,
              rhsVersion: -1,
              lenVersion: lenLocalIdx >= 0 ? (localVersions[lenLocalIdx] as number) : -1,
              rhsConst: 0,
              rhsIsLen: false,
              lhsConst: null,
              lhsIsLen: v.kind === "len",
              lhsOffset: 0,
              rhsOffset: 0,
              alignGuard: ag,
            };
            if (v.kind === "len") cmp0.lhsLenBufIds = getLenBufIds(v);
            if (lenLocalByBuf.length > 0) cmp0.lenVersions = snapshotLenVersions();
            res.cmp = cmp0;
          } else if (v.cmp !== null) {
            const neg = negateOneCmp(v.cmp);
            if (neg !== null) res.cmp = neg;
          } else if (v.compoundOp !== undefined && v.compoundCmps !== undefined && v.compoundCmps.length > 0) {
            const negList: CmpMeta[] = [];
            let allOk = true;
            for (let ci = 0; ci < v.compoundCmps.length; ci++) {
              const nc = negateOneCmp(v.compoundCmps[ci]!);
              if (nc === null) {
                allOk = false;
                break;
              }
              negList.push(nc);
            }
            if (allOk && negList.length > 0) {
              res.compoundOp = v.compoundOp === "or" ? "and" : "or";
              res.compoundCmps = negList;
              res.compoundComplete = v.compoundComplete === true;
            }
          } else if (ag !== null) {
            res.cmp = {
              op: 0x45,
              width: 32,
              lhsLocal: -1,
              rhsLocal: -1,
              lhsVersion: -1,
              rhsVersion: -1,
              lenVersion: -1,
              rhsConst: 0,
              rhsIsLen: false,
              lhsConst: null,
              lhsIsLen: false,
              lhsOffset: 0,
              rhsOffset: 0,
              alignGuard: ag,
            };
          }
        }
        push(VAL_I32, res, insn);
      } else if (op >= 0x46 && op <= 0x4f) {
        const rhs = popExpect(VAL_I32, insn);
        const lhs = popExpect(VAL_I32, insn);
        if (failure !== null) break;
        const res = makeInt(0, 1);
        if (!topCtrl().unreachable) {
          const lhsFresh = lhs.localIdx >= 0 && lhs.localVersion === localVersions[lhs.localIdx];
          const rhsFresh = rhs.localIdx >= 0 && rhs.localVersion === localVersions[rhs.localIdx];
          const lhsLoc = lhsFresh ? lhs.localIdx : -1;
          const rhsLoc = rhsFresh ? rhs.localIdx : -1;
          const lhsConst = lhs.kind === "int" && lhs.lo === lhs.hi ? lhs.lo : null;
          const rhsConst = rhs.kind === "int" && rhs.lo === rhs.hi ? rhs.lo : null;
          let ag: AlignGuardMeta | null = null;
          if (op === 0x46 || op === 0x47) {
            if (lhs.alignMask !== null && rhsConst === 0 && lhs.alignMask.localVersion === localVersions[lhs.alignMask.localIdx]) {
              ag = {
                localIdx: lhs.alignMask.localIdx,
                localVersion: lhs.alignMask.localVersion,
                localOffset: lhs.alignMask.localOffset,
                align: lhs.alignMask.align,
                eqZero: op === 0x46,
              };
            } else if (rhs.alignMask !== null && lhsConst === 0 && rhs.alignMask.localVersion === localVersions[rhs.alignMask.localIdx]) {
              ag = {
                localIdx: rhs.alignMask.localIdx,
                localVersion: rhs.alignMask.localVersion,
                localOffset: rhs.alignMask.localOffset,
                align: rhs.alignMask.align,
                eqZero: op === 0x46,
              };
            }
          }
          const lhsSumMeta =
            lhs.sumMeta !== undefined &&
            lhs.sumMeta !== null &&
            localVersions[lhs.sumMeta.aLocal] === lhs.sumMeta.aVer &&
            localVersions[lhs.sumMeta.bLocal] === lhs.sumMeta.bVer
              ? lhs.sumMeta
              : null;
          const rhsSumMeta =
            rhs.sumMeta !== undefined &&
            rhs.sumMeta !== null &&
            localVersions[rhs.sumMeta.aLocal] === rhs.sumMeta.aVer &&
            localVersions[rhs.sumMeta.bLocal] === rhs.sumMeta.bVer
              ? rhs.sumMeta
              : null;
          const lhsSubFromMeta =
            lhs.subFromMeta !== undefined &&
            lhs.subFromMeta !== null &&
            localVersions[lhs.subFromMeta.subLocal] === lhs.subFromMeta.subVer
              ? lhs.subFromMeta
              : null;
          const rhsSubFromMeta =
            rhs.subFromMeta !== undefined &&
            rhs.subFromMeta !== null &&
            localVersions[rhs.subFromMeta.subLocal] === rhs.subFromMeta.subVer
              ? rhs.subFromMeta
              : null;
          const cmp32: CmpMeta = {
            op,
            width: 32,
            lhsLocal: lhsLoc,
            rhsLocal: rhsLoc,
            lhsVersion: lhsFresh ? lhs.localVersion : -1,
            rhsVersion: rhsFresh ? rhs.localVersion : -1,
            lenVersion: lenLocalIdx >= 0 ? (localVersions[lenLocalIdx] as number) : -1,
            lhsConst,
            rhsConst,
            lhsIsLen: lhs.kind === "len",
            rhsIsLen: rhs.kind === "len",
            lhsOffset: lhsFresh ? lhs.localOffset : 0,
            rhsOffset: rhsFresh ? rhs.localOffset : 0,
            alignGuard: ag,
            lhsSumMeta,
            rhsSumMeta,
            lhsSubFromMeta,
            rhsSubFromMeta,
          };
          if (lhs.kind === "len") cmp32.lhsLenBufIds = getLenBufIds(lhs);
          if (rhs.kind === "len") cmp32.rhsLenBufIds = getLenBufIds(rhs);
          if (lenLocalByBuf.length > 0) cmp32.lenVersions = snapshotLenVersions();
          res.cmp = cmp32;
          const gg32 = detectGrowGuard(
            op,
            32,
            lhs,
            rhs,
            lhsLoc,
            lhsFresh ? lhs.localVersion : -1,
            rhsLoc,
            rhsFresh ? rhs.localVersion : -1,
          );
          if (gg32 !== null) res.growGuard = gg32;
        }
        push(VAL_I32, res, insn);
      } else if (op === 0x50) {
        const v = popExpect(VAL_I64, insn);
        if (failure !== null) break;
        const res = makeInt(0, 1);
        if (!topCtrl().unreachable) {
          const ag: AlignGuardMeta | null =
            v.alignMask !== null && v.alignMask.localVersion === localVersions[v.alignMask.localIdx]
              ? {
                  localIdx: v.alignMask.localIdx,
                  localVersion: v.alignMask.localVersion,
                  localOffset: v.alignMask.localOffset,
                  align: v.alignMask.align,
                  eqZero: true,
                }
              : null;
          if (v.localIdx >= 0 && v.localOffset === 0 && v.localVersion === localVersions[v.localIdx]) {
            const cmp64z: CmpMeta = {
              op: 0x45,
              width: 64,
              lhsLocal: v.localIdx,
              rhsLocal: -1,
              lhsVersion: v.localVersion,
              rhsVersion: -1,
              lenVersion: lenLocalIdx >= 0 ? (localVersions[lenLocalIdx] as number) : -1,
              rhsConst: 0,
              rhsIsLen: false,
              lhsConst: null,
              lhsIsLen: v.kind === "len",
              lhsOffset: 0,
              rhsOffset: 0,
              alignGuard: ag,
            };
            if (v.kind === "len") cmp64z.lhsLenBufIds = getLenBufIds(v);
            if (lenLocalByBuf.length > 0) cmp64z.lenVersions = snapshotLenVersions();
            res.cmp = cmp64z;
          } else if (ag !== null) {
            res.cmp = {
              op: 0x45,
              width: 64,
              lhsLocal: -1,
              rhsLocal: -1,
              lhsVersion: -1,
              rhsVersion: -1,
              lenVersion: -1,
              rhsConst: 0,
              rhsIsLen: false,
              lhsConst: null,
              lhsIsLen: false,
              lhsOffset: 0,
              rhsOffset: 0,
              alignGuard: ag,
            };
          }
        }
        push(VAL_I32, res, insn);
      } else if (op >= 0x51 && op <= 0x5a) {
        const rhs = popExpect(VAL_I64, insn);
        const lhs = popExpect(VAL_I64, insn);
        if (failure !== null) break;
        const res = makeInt(0, 1);
        if (!topCtrl().unreachable) {
          const lhsFresh = lhs.localIdx >= 0 && lhs.localVersion === localVersions[lhs.localIdx];
          const rhsFresh = rhs.localIdx >= 0 && rhs.localVersion === localVersions[rhs.localIdx];
          const lhsLoc = lhsFresh ? lhs.localIdx : -1;
          const rhsLoc = rhsFresh ? rhs.localIdx : -1;
          const lhsConst = lhs.kind === "int" && lhs.lo === lhs.hi ? lhs.lo : null;
          const rhsConst = rhs.kind === "int" && rhs.lo === rhs.hi ? rhs.lo : null;
          let ag: AlignGuardMeta | null = null;
          if (op === 0x51 || op === 0x52) {
            if (lhs.alignMask !== null && rhsConst === 0 && lhs.alignMask.localVersion === localVersions[lhs.alignMask.localIdx]) {
              ag = {
                localIdx: lhs.alignMask.localIdx,
                localVersion: lhs.alignMask.localVersion,
                localOffset: lhs.alignMask.localOffset,
                align: lhs.alignMask.align,
                eqZero: op === 0x51,
              };
            } else if (rhs.alignMask !== null && lhsConst === 0 && rhs.alignMask.localVersion === localVersions[rhs.alignMask.localIdx]) {
              ag = {
                localIdx: rhs.alignMask.localIdx,
                localVersion: rhs.alignMask.localVersion,
                localOffset: rhs.alignMask.localOffset,
                align: rhs.alignMask.align,
                eqZero: op === 0x51,
              };
            }
          }
          const cmp64: CmpMeta = {
            op: op - 11,
            width: 64,
            lhsLocal: lhsLoc,
            rhsLocal: rhsLoc,
            lhsVersion: lhsFresh ? lhs.localVersion : -1,
            rhsVersion: rhsFresh ? rhs.localVersion : -1,
            lenVersion: lenLocalIdx >= 0 ? (localVersions[lenLocalIdx] as number) : -1,
            lhsConst,
            rhsConst,
            lhsIsLen: lhs.kind === "len",
            rhsIsLen: rhs.kind === "len",
            lhsOffset: lhsFresh ? lhs.localOffset : 0,
            rhsOffset: rhsFresh ? rhs.localOffset : 0,
            alignGuard: ag,
          };
          if (lhs.kind === "len") cmp64.lhsLenBufIds = getLenBufIds(lhs);
          if (rhs.kind === "len") cmp64.rhsLenBufIds = getLenBufIds(rhs);
          if (lenLocalByBuf.length > 0) cmp64.lenVersions = snapshotLenVersions();
          res.cmp = cmp64;
          const gg64 = detectGrowGuard(
            op,
            64,
            lhs,
            rhs,
            lhsLoc,
            lhsFresh ? lhs.localVersion : -1,
            rhsLoc,
            rhsFresh ? rhs.localVersion : -1,
          );
          if (gg64 !== null) res.growGuard = gg64;
        }
        push(VAL_I32, res, insn);
      } else if (op >= 0x5b && op <= 0x60) {
        popExpect(VAL_F32, insn);
        popExpect(VAL_F32, insn);
        if (failure === null) push(VAL_I32, makeInt(0, 1), insn);
      } else if (op >= 0x61 && op <= 0x66) {
        popExpect(VAL_F64, insn);
        popExpect(VAL_F64, insn);
        if (failure === null) push(VAL_I32, makeInt(0, 1), insn);
      } else if (op >= 0x67 && op <= 0x69) {
        popExpect(VAL_I32, insn);
        if (failure === null) push(VAL_I32, makeInt(0, 32), insn);
      } else if (op >= 0x6a && op <= 0x78) {
        const rhs = popExpect(VAL_I32, insn);
        const lhs = popExpect(VAL_I32, insn);
        if (failure !== null) break;
        if (isStrictKernel && isFinalPass && !topCtrl().unreachable) {
          if ((op === 0x6e || op === 0x70) && !isDivU32NonTrapping(rhs)) {
            fail(
              "trapping-op-disallowed",
              `trapping scalar instruction ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id} without proven non-zero divisor`,
              insn,
              "allowlist",
            );
            break;
          }
          if ((op === 0x6d || op === 0x6f) && !isDivS32NonTrapping(lhs, rhs)) {
            fail(
              "trapping-op-disallowed",
              `trapping scalar instruction ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id} without proven non-zero divisor and non-overflowing operands`,
              insn,
              "allowlist",
            );
            break;
          }
        }
        let out: AbsVal = makeTop();
        if (op === 0x6a) out = evalI32Add(lhs, rhs, effectiveMaxInputBytes, relState, localVersions);
        else if (op === 0x6b) out = evalI32Sub(lhs, rhs, relState, localVersions);
        else if (op === 0x6c) out = evalI32Mul(lhs, rhs);
        else if (op === 0x6d) out = evalI32DivS(lhs, rhs);
        else if (op === 0x6e) out = evalI32DivU(lhs, rhs);
        else if (op === 0x6f) out = evalI32RemS(lhs, rhs);
        else if (op === 0x70) out = evalI32RemU(lhs, rhs);
        else if (op === 0x71 || op === 0x72) {
          out = op === 0x71 ? evalI32And(lhs, rhs) : evalI32Or(lhs, rhs);
          if (!topCtrl().unreachable) {
            const wantOp: "and" | "or" = op === 0x71 ? "and" : "or";
            const terms: CmpMeta[] = [];
            const collectTerms = (side: AbsVal): { added: boolean; complete: boolean } => {
              if (side.cmp !== null && cmpStillFresh(side.cmp, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
                terms.push(side.cmp);
                return { added: true, complete: true };
              }
              if (side.compoundOp === wantOp && side.compoundCmps !== undefined && side.compoundCmps.length > 0) {
                let added = false;
                let allFresh = true;
                for (let ci = 0; ci < side.compoundCmps.length; ci++) {
                  const c = side.compoundCmps[ci]!;
                  if (cmpStillFresh(c, localVersions, lenLocalIdx, effectiveLenLocalByBuf)) {
                    terms.push(c);
                    added = true;
                  } else {
                    allFresh = false;
                  }
                }
                return { added, complete: added && allFresh && side.compoundComplete === true };
              }
              return { added: false, complete: false };
            };
            const lRes = collectTerms(lhs);
            const rRes = collectTerms(rhs);
            if ((lRes.added || rRes.added) && terms.length <= MAX_COMPOUND_CMPS) {
              out.compoundOp = wantOp;
              out.compoundCmps = terms;
              out.compoundComplete = lRes.complete && rRes.complete;
            }
          }
        }
        else if (op === 0x73) out = evalI32Xor(lhs, rhs);
        else if (op === 0x74) out = evalI32Shl(lhs, rhs);
        else if (op === 0x75) out = evalI32ShrS(lhs, rhs);
        else if (op === 0x76) out = evalI32ShrU(lhs, rhs);
        push(VAL_I32, out, insn);
      } else if (op >= 0x79 && op <= 0x7b) {
        popExpect(VAL_I64, insn);
        if (failure === null) push(VAL_I64, makeInt64(0, 64), insn);
      } else if (op >= 0x7c && op <= 0x8a) {
        const rhs = popExpect(VAL_I64, insn);
        const lhs = popExpect(VAL_I64, insn);
        if (failure !== null) break;
        if (isStrictKernel && isFinalPass && !topCtrl().unreachable) {
          if ((op === 0x80 || op === 0x82) && !isDivU64NonTrapping(rhs)) {
            fail(
              "trapping-op-disallowed",
              `trapping scalar instruction ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id} without proven non-zero divisor`,
              insn,
              "allowlist",
            );
            break;
          }
          if ((op === 0x7f || op === 0x81) && !isDivS64NonTrapping(lhs, rhs)) {
            fail(
              "trapping-op-disallowed",
              `trapping scalar instruction ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id} without proven non-zero divisor and non-overflowing operands`,
              insn,
              "allowlist",
            );
            break;
          }
        }
        let out: AbsVal = makeTop(64);
        if (op === 0x7c) out = evalI64Add(lhs, rhs, effectiveMaxInputBytes, localVersions);
        else if (op === 0x7d) out = evalI64Sub(lhs, rhs, localVersions);
        else if (op === 0x7e) out = evalI64Mul(lhs, rhs);
        else if (op === 0x7f) out = evalI64DivS(lhs, rhs);
        else if (op === 0x80) out = evalI64DivU(lhs, rhs);
        else if (op === 0x81) out = evalI64RemS(lhs, rhs);
        else if (op === 0x82) out = evalI64RemU(lhs, rhs);
        else if (op === 0x83) out = evalI64And(lhs, rhs);
        else if (op === 0x84) out = evalI64Or(lhs, rhs);
        else if (op === 0x85) out = evalI64Xor(lhs, rhs);
        else if (op === 0x86) out = evalI64Shl(lhs, rhs);
        else if (op === 0x87) out = evalI64ShrS(lhs, rhs);
        else if (op === 0x88) out = evalI64ShrU(lhs, rhs);
        push(VAL_I64, out, insn);
      } else if (op >= 0x8b && op <= 0x91) {
        popExpect(VAL_F32, insn);
        if (failure === null) push(VAL_F32, makeTop(), insn);
      } else if (op >= 0x92 && op <= 0x98) {
        popExpect(VAL_F32, insn);
        popExpect(VAL_F32, insn);
        if (failure === null) push(VAL_F32, makeTop(), insn);
      } else if (op >= 0x99 && op <= 0x9f) {
        popExpect(VAL_F64, insn);
        if (failure === null) push(VAL_F64, makeTop(), insn);
      } else if (op >= 0xa0 && op <= 0xa6) {
        popExpect(VAL_F64, insn);
        popExpect(VAL_F64, insn);
        if (failure === null) push(VAL_F64, makeTop(), insn);
      } else if (op === 0xa7) {
        // i32.wrap_i64 drops pointer provenance while preserving low-32 tnum/bounds and alignment.
        const v = popExpect(VAL_I64, insn);
        if (failure === null) push(VAL_I32, evalI32WrapI64(v), insn);
      } else if (op === 0xa8 || op === 0xa9 || op === 0xbc) {
        if (isStrictKernel && (op === 0xa8 || op === 0xa9)) {
          fail(
            "trapping-op-disallowed",
            `trapping float conversion ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id}`,
            insn,
            "allowlist",
          );
          break;
        }
        popExpect(VAL_F32, insn);
        if (failure === null) push(VAL_I32, makeTop(), insn);
      } else if (op === 0xaa || op === 0xab) {
        if (isStrictKernel) {
          fail(
            "trapping-op-disallowed",
            `trapping float conversion ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id}`,
            insn,
            "allowlist",
          );
          break;
        }
        popExpect(VAL_F64, insn);
        if (failure === null) push(VAL_I32, makeTop(), insn);
      } else if (op === 0xac) {
        const v = popExpect(VAL_I32, insn);
        if (failure === null) push(VAL_I64, evalI64ExtendI32S(v), insn);
      } else if (op === 0xad) {
        const v = popExpect(VAL_I32, insn);
        if (failure === null) push(VAL_I64, evalI64ExtendI32U(v), insn);
      } else if (op === 0xae || op === 0xaf) {
        if (isStrictKernel) {
          fail(
            "trapping-op-disallowed",
            `trapping float conversion ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id}`,
            insn,
            "allowlist",
          );
          break;
        }
        popExpect(VAL_F32, insn);
        if (failure === null) push(VAL_I64, makeTop(), insn);
      } else if (op === 0xb0 || op === 0xb1 || op === 0xbd) {
        if (isStrictKernel && (op === 0xb0 || op === 0xb1)) {
          fail(
            "trapping-op-disallowed",
            `trapping float conversion ${insn.mnemonic} is disallowed by strict kernel profile ${profile.id}`,
            insn,
            "allowlist",
          );
          break;
        }
        popExpect(VAL_F64, insn);
        if (failure === null) push(VAL_I64, makeTop(), insn);
      } else if (op === 0xb2 || op === 0xb3 || op === 0xbe) {
        popExpect(VAL_I32, insn);
        if (failure === null) push(VAL_F32, makeTop(), insn);
      } else if (op === 0xb4 || op === 0xb5) {
        popExpect(VAL_I64, insn);
        if (failure === null) push(VAL_F32, makeTop(), insn);
      } else if (op === 0xb6) {
        popExpect(VAL_F64, insn);
        if (failure === null) push(VAL_F32, makeTop(), insn);
      } else if (op === 0xb7 || op === 0xb8) {
        popExpect(VAL_I32, insn);
        if (failure === null) push(VAL_F64, makeTop(), insn);
      } else if (op === 0xb9 || op === 0xba || op === 0xbf) {
        popExpect(VAL_I64, insn);
        if (failure === null) push(VAL_F64, makeTop(), insn);
      } else if (op === 0xbb) {
        popExpect(VAL_F32, insn);
        if (failure === null) push(VAL_F64, makeTop(), insn);
      } else if (op === 0xc0 || op === 0xc1) {
        const v = popExpect(VAL_I32, insn);
        if (failure === null) push(VAL_I32, evalI32ExtendS(v, op === 0xc0 ? 8 : 16), insn);
      } else if (op === 0xc2 || op === 0xc3 || op === 0xc4) {
        const v = popExpect(VAL_I64, insn);
        if (failure === null) push(VAL_I64, evalI64ExtendS(v, op === 0xc2 ? 8 : op === 0xc3 ? 16 : 32), insn);
      } else if (op === 0xd0) {
        if (insn.imm.kind !== "reftype") {
          fail("wasm-invalid-immediate", "expected reftype immediate for ref.null", insn, "decoding");
          break;
        }
        push(valTypeCode(insn.imm.refType), makeRef(), insn);
      } else if (op === 0xd1) {
        const v = pop(insn);
        if (failure !== null) break;
        if (v.t !== VAL_UNKNOWN && !isRefTypeCode(v.t)) {
          fail("wasm-type-mismatch", `type mismatch: ref.is_null requires reference type, got ${valTypeName(v.t)}`, insn, "type-safety");
          break;
        }
        push(VAL_I32, makeInt(0, 1), insn);
      } else if (op === 0xd2) {
        if (insn.imm.kind !== "u32") {
          fail("wasm-invalid-immediate", "expected func index for ref.func", insn, "decoding");
          break;
        }
        const fnIdx = insn.imm.value;
        if (fnIdx >= totalFuncCount) {
          fail("wasm-unknown-func", `unknown function index ${String(fnIdx)} in ref.func`, insn, "type-safety");
          break;
        }
        if (declaredFuncs === null || !declaredFuncs.has(fnIdx)) {
          fail("wasm-undeclared-func-ref", `undeclared function reference ${String(fnIdx)} in ref.func`, insn, "type-safety");
          break;
        }
        push(VAL_FUNCREF, makeRef(), insn);
      } else if (op === 0xfc) {
        const sub = insn.subOpcode;
        if (sub === 0 || sub === 1) {
          popExpect(VAL_F32, insn);
          if (failure === null) push(VAL_I32, makeTop(), insn);
        } else if (sub === 2 || sub === 3) {
          popExpect(VAL_F64, insn);
          if (failure === null) push(VAL_I32, makeTop(), insn);
        } else if (sub === 4 || sub === 5) {
          popExpect(VAL_F32, insn);
          if (failure === null) push(VAL_I64, makeTop(), insn);
        } else if (sub === 6 || sub === 7) {
          popExpect(VAL_F64, insn);
          if (failure === null) push(VAL_I64, makeTop(), insn);
        } else if (sub === 8) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids memory.init`, insn, "allowlist");
            break;
          }
          if (!hasDataCount || moduleDataSegments === null) {
            fail("wasm-datacount-required", "memory.init requires a DataCount section", insn, "decoding");
            break;
          }
          if (insn.imm.kind !== "mem_init") {
            fail("wasm-invalid-immediate", "expected data and memory indices for memory.init", insn, "decoding");
            break;
          }
          const dataIdx = insn.imm.dataIndex;
          const memIdx = insn.imm.memIdx;
          const seg = moduleDataSegments[dataIdx];
          if (seg === undefined) {
            fail("wasm-unknown-data", `unknown data segment ${String(dataIdx)}`, insn, "memory-bounds");
            break;
          }
          const mem = memories[memIdx];
          if (mem === undefined) {
            fail("wasm-unknown-memory", `memory index ${String(memIdx)} is not declared`, insn, "memory-bounds");
            break;
          }
          const thisMemIs64 = mem.isMemory64 ?? isMemory64;
          const nVal = popExpect(VAL_I32, insn);
          const srcVal = popExpect(VAL_I32, insn);
          const dstVal = popExpect(thisMemIs64 ? VAL_I64 : VAL_I32, insn);
          if (failure !== null) break;
          writesMemory = true;
          if (mayAliasMem0(memIdx)) {
            invalidateAllWritableStructs();
          }
          memOpCount += 1;
          if (isFinalPass) {
            const e1 = checkBulkMemoryRange(
              dstVal,
              nVal,
              curMemMinBytes(memIdx),
              effectiveMaxInputBytes,
              insn,
              "write",
              subRegions,
              thisMemIs64,
              maxPossibleMemBytes(mem, allowMemoryGrow),
              memIdx,
              allowReadOnlyMem1,
              currentLenLoByBuf(memIdx),
              effectiveMaxLenByBuf,
              effectivePtrRegionByBuf,
            );
            if (e1 !== null) {
              failure = e1;
              break;
            }
            const wasDropped =
              seg.mode === "active" ||
              (baseDroppedData !== null && baseDroppedData.has(dataIdx)) ||
              (droppedDataSegs !== null && droppedDataSegs.has(dataIdx));
            const effDataLen = wasDropped ? 0 : seg.dataLength;
            const e2 = checkDataSegmentBulkRange(srcVal, nVal, effDataLen, insn, dataIdx, wasDropped);
            if (e2 !== null) {
              failure = e2;
              break;
            }
          }
        } else if (sub === 9) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids data.drop`, insn, "allowlist");
            break;
          }
          if (!hasDataCount || moduleDataSegments === null) {
            fail("wasm-datacount-required", "data.drop requires a DataCount section", insn, "decoding");
            break;
          }
          if (insn.imm.kind !== "u32") {
            fail("wasm-invalid-immediate", "expected data index for data.drop", insn, "decoding");
            break;
          }
          const dataIdx = insn.imm.value;
          if (dataIdx >= moduleDataSegments.length) {
            fail("wasm-unknown-data", `unknown data segment ${String(dataIdx)}`, insn, "memory-bounds");
            break;
          }
          if (!topCtrl().unreachable && moduleDataSegments[dataIdx]!.mode === "passive") {
            droppedDataSegs = cowAddDroppedSeg(droppedDataSegs, baseDroppedData, dataIdx, insn);
            if (failure !== null) break;
          }
        } else if (sub === 10) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids memory.copy`, insn, "allowlist");
            break;
          }
          const dstMemIdx = insn.imm.kind === "mem_copy" ? insn.imm.dstMemIdx : 0;
          const srcMemIdx = insn.imm.kind === "mem_copy" ? insn.imm.srcMemIdx : 0;
          const dstMem = memories[dstMemIdx];
          if (dstMem === undefined) {
            fail("wasm-unknown-memory", `memory index ${String(dstMemIdx)} is not declared`, insn, "memory-bounds");
            break;
          }
          const srcMem = memories[srcMemIdx];
          if (srcMem === undefined) {
            fail("wasm-unknown-memory", `memory index ${String(srcMemIdx)} is not declared`, insn, "memory-bounds");
            break;
          }
          const dstIs64 = dstMem.isMemory64 ?? isMemory64;
          const srcIs64 = srcMem.isMemory64 ?? isMemory64;
          const nType = dstIs64 && srcIs64 ? VAL_I64 : VAL_I32;
          const nVal = popExpect(nType, insn);
          const srcVal = popExpect(srcIs64 ? VAL_I64 : VAL_I32, insn);
          const dstVal = popExpect(dstIs64 ? VAL_I64 : VAL_I32, insn);
          if (failure !== null) break;
          writesMemory = true;
          if (mayAliasMem0(dstMemIdx)) {
            invalidateAllWritableStructs();
          }
          memOpCount += 1;
          if (isFinalPass) {
            const dstSubSpan = maxPossibleMemBytes(dstMem, allowMemoryGrow);
            const e1 = checkBulkMemoryRange(
              dstVal,
              nVal,
              curMemMinBytes(dstMemIdx),
              effectiveMaxInputBytes,
              insn,
              "write",
              subRegions,
              dstIs64,
              dstSubSpan,
              dstMemIdx,
              allowReadOnlyMem1,
              currentLenLoByBuf(dstMemIdx),
              effectiveMaxLenByBuf,
              effectivePtrRegionByBuf,
            );
            if (e1 !== null) {
              failure = e1;
              break;
            }
            const srcSubSpan = maxPossibleMemBytes(srcMem, allowMemoryGrow);
            const e2 = checkBulkMemoryRange(
              srcVal,
              nVal,
              curMemMinBytes(srcMemIdx),
              effectiveMaxInputBytes,
              insn,
              "read",
              subRegions,
              srcIs64,
              srcSubSpan,
              srcMemIdx,
              allowReadOnlyMem1,
              currentLenLoByBuf(srcMemIdx),
              effectiveMaxLenByBuf,
              effectivePtrRegionByBuf,
            );
            if (e2 !== null) {
              failure = e2;
              break;
            }
          }
        } else if (sub === 11) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids memory.fill`, insn, "allowlist");
            break;
          }
          const memIdx = insn.imm.kind === "mem_zero" ? insn.imm.memIdx : 0;
          const mem = memories[memIdx];
          if (mem === undefined) {
            fail("wasm-unknown-memory", `memory index ${String(memIdx)} is not declared`, insn, "memory-bounds");
            break;
          }
          const thisMemIs64 = mem.isMemory64 ?? isMemory64;
          const thisMemAddrType = thisMemIs64 ? VAL_I64 : VAL_I32;
          const nVal = popExpect(thisMemAddrType, insn);
          popExpect(VAL_I32, insn);
          const dstVal = popExpect(thisMemAddrType, insn);
          if (failure !== null) break;
          writesMemory = true;
          if (mayAliasMem0(memIdx)) {
            invalidateAllWritableStructs();
          }
          memOpCount += 1;
          if (isFinalPass) {
            const e1 = checkBulkMemoryRange(
              dstVal,
              nVal,
              curMemMinBytes(memIdx),
              effectiveMaxInputBytes,
              insn,
              "write",
              subRegions,
              thisMemIs64,
              maxPossibleMemBytes(mem, allowMemoryGrow),
              memIdx,
              allowReadOnlyMem1,
              currentLenLoByBuf(memIdx),
              effectiveMaxLenByBuf,
              effectivePtrRegionByBuf,
            );
            if (e1 !== null) {
              failure = e1;
              break;
            }
          }
        } else if (sub === 12) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids table.init`, insn, "allowlist");
            break;
          }
          if (insn.imm.kind !== "u32_pair") {
            fail("wasm-invalid-immediate", "expected elem/table indices for table.init", insn, "decoding");
            break;
          }
          const elemIdx = insn.imm.first;
          const tblIdx = insn.imm.second;
          const elem = moduleElements !== null ? moduleElements[elemIdx] : undefined;
          if (elem === undefined) {
            fail("wasm-unknown-elem", `unknown elem segment ${String(elemIdx)}`, insn, "type-safety");
            break;
          }
          const tbl = moduleTables[tblIdx];
          if (tbl === undefined) {
            fail("wasm-unknown-table", `unknown table index ${String(tblIdx)}`, insn, "type-safety");
            break;
          }
          if (!tbl.isLocal) {
            fail("table-import-disallowed", `table.init requires a locally defined table (table ${String(tblIdx)} is imported)`, insn, "allowlist");
            break;
          }
          if (valTypeCode(elem.refType) !== valTypeCode(tbl.elemType)) {
            fail("wasm-type-mismatch", "table.init element type mismatch", insn, "type-safety");
            break;
          }
          const nVal = popExpect(VAL_I32, insn);
          const srcVal = popExpect(VAL_I32, insn);
          const dstVal = popExpect(VAL_I32, insn);
          if (failure !== null) break;
          if (isFinalPass) {
            const e1 = checkTableBulkRange(dstVal, nVal, tbl.min, insn, `table ${String(tblIdx)}`);
            if (e1 !== null) {
              failure = e1;
              break;
            }
            const wasDropped =
              elem.mode !== "passive" ||
              (baseDroppedElem !== null && baseDroppedElem.has(elemIdx)) ||
              (droppedElemSegs !== null && droppedElemSegs.has(elemIdx));
            const effElemLen = wasDropped ? 0 : elem.length;
            const e2 = checkTableBulkRange(srcVal, nVal, effElemLen, insn, `element segment ${String(elemIdx)}`, wasDropped);
            if (e2 !== null) {
              failure = e2;
              break;
            }
          }
        } else if (sub === 13) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids elem.drop`, insn, "allowlist");
            break;
          }
          if (insn.imm.kind !== "u32") {
            fail("wasm-invalid-immediate", "expected elem index for elem.drop", insn, "decoding");
            break;
          }
          const elemIdx = insn.imm.value;
          if (moduleElements === null || elemIdx >= moduleElements.length) {
            fail("wasm-unknown-elem", `unknown elem segment ${String(elemIdx)}`, insn, "type-safety");
            break;
          }
          if (!topCtrl().unreachable && moduleElements[elemIdx]!.mode === "passive") {
            droppedElemSegs = cowAddDroppedSeg(droppedElemSegs, baseDroppedElem, elemIdx, insn);
            if (failure !== null) break;
          }
        } else if (sub === 14) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids table.copy`, insn, "allowlist");
            break;
          }
          if (insn.imm.kind !== "u32_pair") {
            fail("wasm-invalid-immediate", "expected dst/src table indices for table.copy", insn, "decoding");
            break;
          }
          const dstIdx = insn.imm.first;
          const srcIdx = insn.imm.second;
          const dstTbl = moduleTables[dstIdx];
          const srcTbl = moduleTables[srcIdx];
          if (dstTbl === undefined) {
            fail("wasm-unknown-table", `unknown table index ${String(dstIdx)}`, insn, "type-safety");
            break;
          }
          if (srcTbl === undefined) {
            fail("wasm-unknown-table", `unknown table index ${String(srcIdx)}`, insn, "type-safety");
            break;
          }
          if (!dstTbl.isLocal) {
            fail("table-import-disallowed", `table.copy requires a locally defined destination table (table ${String(dstIdx)} is imported)`, insn, "allowlist");
            break;
          }
          if (!srcTbl.isLocal) {
            fail("table-import-disallowed", `table.copy requires a locally defined source table (table ${String(srcIdx)} is imported)`, insn, "allowlist");
            break;
          }
          if (valTypeCode(dstTbl.elemType) !== valTypeCode(srcTbl.elemType)) {
            fail("wasm-type-mismatch", "table.copy element type mismatch", insn, "type-safety");
            break;
          }
          const nVal = popExpect(VAL_I32, insn);
          const srcVal = popExpect(VAL_I32, insn);
          const dstVal = popExpect(VAL_I32, insn);
          if (failure !== null) break;
          if (isFinalPass) {
            const e1 = checkTableBulkRange(dstVal, nVal, dstTbl.min, insn, `destination table ${String(dstIdx)}`);
            if (e1 !== null) {
              failure = e1;
              break;
            }
            const e2 = checkTableBulkRange(srcVal, nVal, srcTbl.min, insn, `source table ${String(srcIdx)}`);
            if (e2 !== null) {
              failure = e2;
              break;
            }
          }
        } else if (sub === 16) {
          if (insn.imm.kind !== "u32") {
            fail("wasm-invalid-immediate", "expected table index for table.size", insn, "decoding");
            break;
          }
          const tblIdx = insn.imm.value;
          const tbl = moduleTables[tblIdx];
          if (tbl === undefined) {
            fail("wasm-unknown-table", `unknown table index ${String(tblIdx)}`, insn, "type-safety");
            break;
          }
          if (!tbl.isLocal) {
            fail("table-import-disallowed", `table.size requires a locally defined table (table ${String(tblIdx)} is imported)`, insn, "allowlist");
            break;
          }
          const fixedByLimits = tbl.max !== null && tbl.max === tbl.min;
          const mayGrow = !fixedByLimits && tbl.canGrow !== false;
          if (mayGrow) {
            const upper = tbl.max !== null ? (tbl.max > U32_MAX ? U32_MAX : tbl.max) : U32_MAX;
            push(VAL_I32, makeInt(tbl.min, upper > tbl.min ? upper : tbl.min), insn);
          } else {
            push(VAL_I32, makeConst(tbl.min), insn);
          }
        } else if (sub === 17) {
          if (pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids table.fill`, insn, "allowlist");
            break;
          }
          if (insn.imm.kind !== "u32") {
            fail("wasm-invalid-immediate", "expected table index for table.fill", insn, "decoding");
            break;
          }
          const tblIdx = insn.imm.value;
          const tbl = moduleTables[tblIdx];
          if (tbl === undefined) {
            fail("wasm-unknown-table", `unknown table index ${String(tblIdx)}`, insn, "type-safety");
            break;
          }
          if (!tbl.isLocal) {
            fail("table-import-disallowed", `table.fill requires a locally defined table (table ${String(tblIdx)} is imported)`, insn, "allowlist");
            break;
          }
          const nVal = popExpect(VAL_I32, insn);
          popExpect(valTypeCode(tbl.elemType), insn);
          const dstVal = popExpect(VAL_I32, insn);
          if (failure !== null) break;
          if (isFinalPass) {
            const e1 = checkTableBulkRange(dstVal, nVal, tbl.min, insn, `table ${String(tblIdx)}`);
            if (e1 !== null) {
              failure = e1;
              break;
            }
          }
        } else if (allowWideArithmetic && (sub === 19 || sub === 20)) {
          // Opt-in Wide Arithmetic (i64.add128, i64.sub128): pure non-trapping [i64, i64, i64, i64] -> [i64, i64]
          popExpect(VAL_I64, insn);
          popExpect(VAL_I64, insn);
          popExpect(VAL_I64, insn);
          popExpect(VAL_I64, insn);
          if (failure === null) {
            push(VAL_I64, makeTop(64), insn);
            if (failure === null) push(VAL_I64, makeTop(64), insn);
          }
        } else if (allowWideArithmetic && (sub === 21 || sub === 22)) {
          // Opt-in Wide Arithmetic (i64.mul_wide_s, i64.mul_wide_u): pure non-trapping [i64, i64] -> [i64, i64]
          popExpect(VAL_I64, insn);
          popExpect(VAL_I64, insn);
          if (failure === null) {
            push(VAL_I64, makeTop(64), insn);
            if (failure === null) push(VAL_I64, makeTop(64), insn);
          }
        } else {
          fail("opcode-not-allowed", `0xfc opcode ${insn.mnemonic} is disallowed in verified wasm leaves`, insn, "allowlist");
          break;
        }
      } else if (op === 0xfd) {
        usesSimd = true;
        if (!allowSimd) {
          fail("simd-disallowed", `SIMD instruction ${insn.mnemonic} is disallowed by profile ${profile.id}`, insn, "allowlist");
          break;
        }
        const sub = insn.subOpcode;
        if (sub === null) {
          fail("wasm-unknown-opcode", "missing 0xfd sub-opcode", insn, "decoding");
          break;
        }
        const memInfo = simdMemInfo(sub);
        if (memInfo !== null) {
          if (memInfo.isStore && pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids ${insn.mnemonic}`, insn, "allowlist");
            break;
          }
          const align = insn.imm.kind === "memarg" || insn.imm.kind === "memarg_lane" ? insn.imm.align : 99;
          const memOffset = insn.imm.kind === "memarg" || insn.imm.kind === "memarg_lane" ? insn.imm.offset : -1;
          const memOffsetHi = insn.imm.kind === "memarg" || insn.imm.kind === "memarg_lane" ? insn.imm.offsetHi : 0;
          const memIdx = insn.imm.kind === "memarg" || insn.imm.kind === "memarg_lane" ? insn.imm.memIdx : 0;
          if (align > memInfo.maxAlign) {
            fail("wasm-alignment-exceeded", `alignment ${String(align)} exceeds natural alignment ${String(memInfo.maxAlign)}`, insn, "type-safety");
            break;
          }
          const mem = memories[memIdx];
          if (mem === undefined) {
            fail("wasm-unknown-memory", `memory index ${String(memIdx)} is not declared`, insn, "memory-bounds");
            break;
          }
          const thisMemIs64 = mem.isMemory64 ?? isMemory64;
          const thisMemAddrType = thisMemIs64 ? VAL_I64 : VAL_I32;
          let addrVal: AbsVal;
          if (memInfo.isStore || memInfo.isLane) {
            if (memInfo.isStore) writesMemory = true;
            popExpect(VAL_V128, insn);
            addrVal = popExpect(thisMemAddrType, insn);
            if (memInfo.isStore && failure === null) {
              if (memIdx === 0) {
                recordStructStore(addrVal, memOffset, memOffsetHi, memInfo.width);
              } else if (mayAliasMem0(memIdx)) {
                invalidateAllStructs();
              }
            }
          } else {
            addrVal = popExpect(thisMemAddrType, insn);
          }
          if (failure !== null) break;
          const curLenLo =
            memIdx === 0 && !lenMutatedAnywhere && isEntryLenParamForBuf(locals[lenLocalIdx], lenLocalIdx, 0)
              ? locals[lenLocalIdx]!.lo
              : 0;
          const curLenLoMap = currentLenLoByBuf(memIdx);
          const memErr = checkMemoryAccess(
            addrVal,
            memOffset,
            memInfo.width,
            curMemMinBytes(memIdx),
            effectiveMaxInputBytes,
            insn,
            memInfo.isStore ? "write" : "read",
            subRegions,
            memOffsetHi,
            thisMemIs64,
            curLenLo,
            maxPossibleMemBytes(mem, allowMemoryGrow),
            memIdx,
            allowReadOnlyMem1,
            curLenLoMap,
            effectiveMaxLenByBuf,
            effectivePtrRegionByBuf,
          );
          if (memErr !== null && isFinalPass) {
            failure = memErr;
            break;
          }
          memOpCount += 1;
          if (!memInfo.isStore) {
            push(VAL_V128, makeTop(), insn);
          }
        } else if (sub === 12) {
          push(VAL_V128, makeTop(), insn);
        } else if (sub === 13 || sub === 14) {
          popExpect(VAL_V128, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 15 || sub === 16 || sub === 17) {
          popExpect(VAL_I32, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 18) {
          popExpect(VAL_I64, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 19) {
          popExpect(VAL_F32, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 20) {
          popExpect(VAL_F64, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 21 || sub === 22 || sub === 24 || sub === 25 || sub === 27) {
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_I32, evalSimdI32Range(sub), insn);
        } else if (sub === 23 || sub === 26 || sub === 28) {
          popExpect(VAL_I32, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 29) {
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_I64, makeTop(), insn);
        } else if (sub === 30) {
          popExpect(VAL_I64, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 31) {
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_F32, makeTop(), insn);
        } else if (sub === 32) {
          popExpect(VAL_F32, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 33) {
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_F64, makeTop(), insn);
        } else if (sub === 34) {
          popExpect(VAL_F64, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (sub === 82) {
          popExpect(VAL_V128, insn);
          popExpect(VAL_V128, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (
          sub === 83 ||
          sub === 99 || sub === 100 ||
          sub === 131 || sub === 132 ||
          sub === 163 || sub === 164 ||
          sub === 195 || sub === 196
        ) {
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_I32, evalSimdI32Range(sub), insn);
        } else if (
          sub === 107 || sub === 108 || sub === 109 ||
          sub === 139 || sub === 140 || sub === 141 ||
          sub === 171 || sub === 172 || sub === 173 ||
          sub === 203 || sub === 204 || sub === 205
        ) {
          popExpect(VAL_I32, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (isSimdUnary(sub)) {
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (isSimdBinary(sub)) {
          popExpect(VAL_V128, insn);
          popExpect(VAL_V128, insn);
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else if (allowRelaxedSimd && sub >= 0x100 && sub <= 0x113) {
          // Opt-in Relaxed SIMD (W3C Core 3.0, 11 Dec 2026 CRD): all 20 ops are non-trapping.
          if (sub >= 0x101 && sub <= 0x104) {
            popExpect(VAL_V128, insn);
          } else if (sub === 0x100 || (sub >= 0x10d && sub <= 0x112)) {
            popExpect(VAL_V128, insn);
            popExpect(VAL_V128, insn);
          } else {
            popExpect(VAL_V128, insn);
            popExpect(VAL_V128, insn);
            popExpect(VAL_V128, insn);
          }
          if (failure === null) push(VAL_V128, makeTop(), insn);
        } else {
          fail("wasm-unknown-opcode", `unknown 0xfd sub-opcode ${String(sub)}`, insn, "decoding");
          break;
        }
      } else if (op === 0xfe) {
        if (!allowThreads) {
          fail("threads-disallowed", `atomic instruction ${insn.mnemonic} is disallowed by profile ${profile.id}`, insn, "allowlist");
          break;
        }
        const sub = insn.subOpcode;
        if (sub === null) {
          fail("wasm-unknown-opcode", "missing 0xfe sub-opcode", insn, "decoding");
          break;
        }
        if (sub === 0x03) {
          // atomic.fence: stack-neutral ordering barrier.
          continue;
        }
        if (insn.imm.kind !== "memarg") {
          fail("wasm-invalid-immediate", `expected memarg immediate for ${insn.mnemonic}`, insn, "decoding");
          break;
        }
        const memIdx = insn.imm.memIdx;
        const mem = memories[memIdx];
        if (mem === undefined) {
          fail("wasm-unknown-memory", `memory index ${String(memIdx)} is not declared`, insn, "memory-bounds");
          break;
        }
        const thisMemIs64 = mem.isMemory64 ?? isMemory64;
        const thisMemAddrType = thisMemIs64 ? VAL_I64 : VAL_I32;
        const curLenLo =
          memIdx === 0 && !lenMutatedAnywhere && isEntryLenParamForBuf(locals[lenLocalIdx], lenLocalIdx, 0)
            ? locals[lenLocalIdx]!.lo
            : 0;
        const curLenLoMap = currentLenLoByBuf(memIdx);
        const memOffset = insn.imm.offset;
        const memOffsetHi = insn.imm.offsetHi;
        const checkAtomicAlign = (addrVal: AbsVal, width: 1 | 2 | 4 | 8): boolean => {
          if (width === 1) return true;
          const offHi = memOffsetHi >>> 0;
          const offHiSafe = isMemory64 ? offHi <= SAFE_U64_MAX_HI32 : offHi === 0;
          // 2^32 is divisible by 16, so `(offHi * 2^32 + offLo) mod width === offLo mod width` for width in {2, 4, 8}.
          if (offHiSafe && minAlign(addrVal.alignMod, gcd16(memOffset >>> 0)) >= width) {
            return true;
          }
          if (offHiSafe) {
            if (addrVal.width === 64) {
              const effTnum = tnumAdd64(absTnum64(addrVal), tnumConst64Parts(memOffset >>> 0, offHi));
              if (tnumAlignMod64(effTnum) >= width) return true;
            } else {
              const effTnum = tnumAdd32(absTnum32(addrVal), tnumConst32(memOffset >>> 0));
              if (tnumAlignMod32(effTnum) >= width) return true;
            }
          }
          if (offHiSafe && addrVal.localIdx >= 0 && addrVal.localVersion === localVersions[addrVal.localIdx]) {
            const fact = activeAlignFacts.get(addrVal.localIdx);
            if (
              fact !== undefined &&
              fact.version === localVersions[addrVal.localIdx] &&
              fact.align >= width
            ) {
              const rem =
                (((addrVal.localOffset % width) + ((memOffset >>> 0) % width) - (fact.offset % width)) % width + width) %
                width;
              if (rem === 0) return true;
            }
          }
          return false;
        };

        if (sub === 0x00) {
          // memory.atomic.notify: [addr, count: i32] -> [i32]
          if (insn.imm.align !== 2) {
            fail("wasm-atomic-alignment-mismatch", `${insn.mnemonic} requires exact alignment 2, got ${String(insn.imm.align)}`, insn, "type-safety");
            break;
          }
          const countVal = popExpect(VAL_I32, insn);
          const addrVal = popExpect(thisMemAddrType, insn);
          if (failure !== null) break;
          if (isFinalPass) {
            const memErr = checkMemoryAccess(addrVal, memOffset, 4, curMemMinBytes(memIdx), effectiveMaxInputBytes, insn, "atomic_wait_notify", subRegions, memOffsetHi, thisMemIs64, curLenLo, maxPossibleMemBytes(mem, allowMemoryGrow), memIdx, allowReadOnlyMem1, curLenLoMap, effectiveMaxLenByBuf, effectivePtrRegionByBuf);
            if (memErr !== null) {
              failure = memErr;
              break;
            }
            if (!checkAtomicAlign(addrVal, 4)) {
              fail("unaligned-atomic-access", `${insn.mnemonic} address is not proven 4-byte aligned`, insn, "atomic-alignment");
              break;
            }
          }
          memOpCount += 1;
          const maxWoken = countVal.kind === "int" || countVal.kind === "len" ? countVal.hi : U32_MAX;
          push(VAL_I32, makeInt(0, maxWoken), insn);
        } else if (sub === 0x01 || sub === 0x02) {
          // memory.atomic.wait32 / wait64: [addr, expected: i32|i64, timeout: i64] -> [i32]
          const isWait64 = sub === 0x02;
          const width: 4 | 8 = isWait64 ? 8 : 4;
          const wantAlign = isWait64 ? 3 : 2;
          if (insn.imm.align !== wantAlign) {
            fail("wasm-atomic-alignment-mismatch", `${insn.mnemonic} requires exact alignment ${String(wantAlign)}, got ${String(insn.imm.align)}`, insn, "type-safety");
            break;
          }
          const timeoutVal = popExpect(VAL_I64, insn);
          popExpect(isWait64 ? VAL_I64 : VAL_I32, insn);
          const addrVal = popExpect(thisMemAddrType, insn);
          if (failure !== null) break;
          if (isFinalPass) {
            if (mem.isShared !== true) {
              fail("unshared-atomic-wait", `${insn.mnemonic} traps unconditionally on unshared linear memory ${String(memIdx)}`, insn, "atomic-wait");
              break;
            }
            if (
              (profile.target === "wasm32-browser-threads" || profile.target === "wasm64-browser-threads") &&
              !workerOnly
            ) {
              fail(
                "browser-main-thread-wait-disallowed",
                `${insn.mnemonic} cannot block on the browser main thread ([[CanBlock]] = false) on ${profile.target}: declare the module worker-only with --worker-only if it only runs in a worker`,
                insn,
                "atomic-wait",
              );
              break;
            }
            const maxWaitNs = profile.memory.maxWaitTimeoutNs ?? 0;
            if (
              timeoutVal.kind !== "int" ||
              timeoutVal.lo < 0 ||
              timeoutVal.hi > maxWaitNs
            ) {
              fail(
                "unbounded-atomic-wait",
                `${insn.mnemonic} timeout is not proven non-negative and <= ${String(maxWaitNs)} ns`,
                insn,
                "atomic-wait",
              );
              break;
            }
            const memErr = checkMemoryAccess(addrVal, memOffset, width, curMemMinBytes(memIdx), effectiveMaxInputBytes, insn, "atomic_wait_notify", subRegions, memOffsetHi, thisMemIs64, curLenLo, maxPossibleMemBytes(mem, allowMemoryGrow), memIdx, allowReadOnlyMem1, curLenLoMap, effectiveMaxLenByBuf, effectivePtrRegionByBuf);
            if (memErr !== null) {
              failure = memErr;
              break;
            }
            if (!checkAtomicAlign(addrVal, width)) {
              fail("unaligned-atomic-access", `${insn.mnemonic} address is not proven ${String(width)}-byte aligned`, insn, "atomic-alignment");
              break;
            }
          }
          memOpCount += 1;
          push(VAL_I32, makeInt(0, 2), insn);
        } else if (sub >= 0x10 && sub <= 0x4e) {
          const slot = (sub - 0x10) % 7;
          const slotWidths: readonly (1 | 2 | 4 | 8)[] = [4, 8, 1, 2, 1, 2, 4];
          const slotAligns: readonly number[] = [2, 3, 0, 1, 0, 1, 2];
          const slotValTypes: readonly number[] = [VAL_I32, VAL_I64, VAL_I32, VAL_I32, VAL_I64, VAL_I64, VAL_I64];
          const width = slotWidths[slot] as 1 | 2 | 4 | 8;
          const wantAlign = slotAligns[slot] as number;
          const valType = slotValTypes[slot] as number;
          if (insn.imm.align !== wantAlign) {
            fail("wasm-atomic-alignment-mismatch", `${insn.mnemonic} requires exact alignment ${String(wantAlign)}, got ${String(insn.imm.align)}`, insn, "type-safety");
            break;
          }
          const isLoad = sub <= 0x16;
          const isStore = sub >= 0x17 && sub <= 0x1d;
          const isCmpxchg = sub >= 0x48;
          const accessKind: WasmMemoryAccessKind = isLoad
            ? "atomic_read"
            : isStore
              ? "atomic_write"
              : "atomic_rmw";
          if (!isLoad && pureOnly) {
            fail("side-effect-disallowed", `pure profile ${profile.id} forbids ${insn.mnemonic}`, insn, "allowlist");
            break;
          }
          if (!isLoad) {
            writesMemory = true;
            if (mayAliasMem0(memIdx)) {
              invalidateAllStructs();
            }
          }
          if (isCmpxchg) {
            popExpect(valType, insn); // replacement
            popExpect(valType, insn); // expected
          } else if (!isLoad) {
            popExpect(valType, insn); // value
          }
          const addrVal = popExpect(thisMemAddrType, insn);
          if (failure !== null) break;
          if (isFinalPass) {
            const memErr = checkMemoryAccess(addrVal, memOffset, width, curMemMinBytes(memIdx), effectiveMaxInputBytes, insn, accessKind, subRegions, memOffsetHi, thisMemIs64, curLenLo, maxPossibleMemBytes(mem, allowMemoryGrow), memIdx, allowReadOnlyMem1, curLenLoMap, effectiveMaxLenByBuf, effectivePtrRegionByBuf);
            if (memErr !== null) {
              failure = memErr;
              break;
            }
            if (!checkAtomicAlign(addrVal, width)) {
              fail("unaligned-atomic-access", `${insn.mnemonic} address is not proven ${String(width)}-byte aligned`, insn, "atomic-alignment");
              break;
            }
          }
          memOpCount += 1;
          if (!isStore) {
            // Preserve ONLY width/zero-extension bounds (never previously stored values).
            const loaded =
              slot === 2 ? makeInt(0, 0xff) :
              slot === 3 ? makeInt(0, 0xffff) :
              slot === 4 ? makeInt64(0, 0xff) :
              slot === 5 ? makeInt64(0, 0xffff) :
              slot === 6 ? makeInt64(0, U32_MAX) :
              defaultAbsForType(valType);
            push(valType, loaded, insn);
          }
        } else {
          fail("wasm-unknown-opcode", `unknown 0xfe sub-opcode ${String(sub)}`, insn, "decoding");
          break;
        }
      } else {
        fail("wasm-unknown-opcode", `unknown opcode 0x${op.toString(16)}`, insn, "decoding");
        break;
      }
    }

    if (failure === null && ctrlStack.length === 1 && allowImplicitReturnEnd && topCtrl().unreachable) {
      ctrlStack.pop();
    }
    if (failure === null && ctrlStack.length !== 0) {
      fail("wasm-missing-end", "function body ended without closing 0x0b (end) or return", null, "control-flow");
    }

    if (failure !== null) {
      finalFailure = failure;
      break;
    }

    if (!isFinalPass) {
      if (pass === 0) {
        if (directCalls.length > 0 && callCtx !== null && prebuiltCalleeMap === null) {
          const adj = new Map<number, readonly number[]>();
          adj.set(callCtx.selfIndex, directCalls);
          for (let i = 0; i < callCtx.callees.length; i++) {
            const c = callCtx.callees[i]!;
            adj.set(c.index, c.index === callCtx.selfIndex ? directCalls : c.calls);
          }
          const callErr = checkWasmCallGraphAcyclic(callCtx.selfIndex, adj, profile.maxCallDepth);
          if (callErr !== null) {
            finalFailure = callErr;
            break;
          }
        }

        loopCertifiedInductions.clear();
        loopStepSummaries.clear();
        loopCertifiedDescending.clear();
        const loopErr = certifyWasmLoops(
          insns,
          loopRanges,
          loopMutatedLocals,
          localTypes,
          lenLocalIdx,
          effectiveMaxInputBytes,
          maxLoopUpperBound64,
          ptrMaxMemBytes,
          loopEntrySnapshots,
          loopCertifiedInductions,
          loopStepSummaries,
          callCtx !== null ? callCtx.selfIndex : -1,
          waiverChecker,
          waivedOut,
          bodyWorkBudget,
          effectiveLenLocalByBuf,
          effectiveMaxLenByBuf,
        );
        if (loopErr !== null) {
          finalFailure = loopErr;
          break;
        }
      }

      const chargeRefinementBudget = (cost: number, insn: WasmInsn): boolean => {
        bodyWorkBudget.remaining -= cost;
        if (bodyWorkBudget.remaining < 0) {
          finalFailure = {
            code: "wasm-verify-budget",
            message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
            offset: insn.offset,
            bytesHex: insn.bytesHex,
            invariant: "capacity",
          };
          return false;
        }
        return true;
      };

      const refEqual = (a: LoopEntryRef | undefined, b: LoopEntryRef | undefined): boolean => {
        if (a === undefined && b === undefined) return true;
        if (a === undefined || b === undefined) return false;
        return (
          a.width === b.width &&
          a.lo === b.lo &&
          a.hi === b.hi &&
          a.maxMinusLen === b.maxMinusLen &&
          a.sign === b.sign &&
          (a.isPtr === true) === (b.isPtr === true) &&
          (a.bufId ?? 0) === (b.bufId ?? 0) &&
          a.reqEntryLo === b.reqEntryLo &&
          ((a.maxMinusLenByBuf === undefined && b.maxMinusLenByBuf === undefined) ||
            (a.maxMinusLenByBuf !== undefined &&
              b.maxMinusLenByBuf !== undefined &&
              a.maxMinusLenByBuf.length === b.maxMinusLenByBuf.length &&
              a.maxMinusLenByBuf.every((v, idx) => v === b.maxMinusLenByBuf![idx])))
        );
      };

      let refinementsChanged = false;
      let anyPtrSeeded = false;
      let hasNestedActiveLoops = false;
      let anyLoopHasMultiCursor = false;

      for (let li = 0; li < loopRanges.length && finalFailure === null; li++) {
        const loop = loopRanges[li]!;
        if (loop.backEdges.length === 0) continue;
        if (loop.ctrlDepth > 1) hasNestedActiveLoops = true;
        const certList = loopCertifiedInductions.get(li);
        if (certList === undefined || certList.length === 0) continue;
        if (certList.length >= 2 || loopMutatedLocals[li]!.size >= 2) {
          anyLoopHasMultiCursor = true;
        }
        const hdrInsn = insns[loop.headerPc] as WasmInsn;
        const entrySnap = loopEntrySnapshots.get(li) ?? null;
        const prevRefMap = loopEntryRefinements.get(li);

        const makeLoopScratch = (backEdgeLocals: readonly AbsVal[], resetTargetLocal: number = -1): AbsVal[] => {
          const scratch: AbsVal[] = [];
          for (let k = 0; k < localTypes.length; k++) {
            const existing = backEdgeLocals[k];
            const kLenBufIds = lenBufIdsByParam.get(k);
            if (kLenBufIds !== undefined) {
              const kMaxLen = maxLenByLenLocal.get(k) ?? effectiveMaxInputBytes;
              scratch.push(
                !lenMutatedSet.has(k)
                  ? makeLen(0, kMaxLen, k, -1, memAddrWidth, 1, undefined, undefined, kLenBufIds)
                  : isMemory64
                    ? makeTop(64)
                    : makeInt(0, U32_MAX, null, k, 0),
              );
            } else if (loopMutatedLocals[li]!.has(k)) {
              const lt = localTypes[k] as number;
              const prevK = pass > 0 && k !== resetTargetLocal ? prevRefMap?.get(k) : undefined;
              const entryK = entrySnap !== null ? entrySnap[k] : undefined;
              if (prevK !== undefined) {
                if (prevK.isPtr === true) {
                  scratch.push(
                    makePtr(prevK.lo, prevK.hi, prevK.maxMinusLen, k, 0, prevK.width, 1, undefined, undefined, prevK.bufId ?? 0),
                  );
                } else {
                  scratch.push(
                    withMaxMinusLenByBuf(
                      makeIntW(prevK.width, prevK.lo, prevK.hi, prevK.maxMinusLen, k, 0, 0),
                      prevK.maxMinusLenByBuf,
                    ),
                  );
                }
              } else if (entryK !== undefined && entryK.kind === "ptr") {
                const maxB = entryK.width === 64 ? SAFE_U64_MAX : U32_MAX;
                scratch.push(makePtr(entryK.lo, maxB, null, k, 0, entryK.width, 1, undefined, undefined, entryK.bufId ?? 0));
              } else {
                scratch.push(lt === VAL_I32 ? makeInt(0, U32_MAX, null, k, 0) : defaultAbsForType(lt, k, 0));
              }
            } else if (existing !== undefined) {
              scratch.push(cloneAbs(existing));
            } else {
              scratch.push(defaultAbsForType(localTypes[k] as number));
            }
          }
          return scratch;
        };

        // Precompute exit-guard refinements ONCE per loop across all certified counters using a
        // single joined scratch state, charging every build and guard evaluation to `bodyWorkBudget`.
        type ExitGuardFact = {
          pc: number;
          lo: number;
          hi: number;
          maxMinusLen: number | null;
          isInt: boolean;
          isPtr: boolean;
        };
        const egFactsByLocal = new Map<number, ExitGuardFact[]>();
        const pushEgFact = (loc: number, fact: ExitGuardFact): void => {
          let list = egFactsByLocal.get(loc);
          if (list === undefined) {
            list = [];
            egFactsByLocal.set(loc, list);
          }
          list.push(fact);
        };

        if (loop.exitGuards.length > 0) {
          const joinCost = localTypes.length * loop.backEdges.length;
          if (!chargeRefinementBudget(joinCost > 0 ? joinCost : 1, hdrInsn)) break;
          const joinedScratch = makeLoopScratch(loop.backEdges[0]!.backEdgeLocals);
          for (let bi = 1; bi < loop.backEdges.length; bi++) {
            const beLocs = loop.backEdges[bi]!.backEdgeLocals;
            for (let k = 0; k < localTypes.length; k++) {
              if (lenBufIdsByParam.has(k) || loopMutatedLocals[li]!.has(k)) continue;
              const bv = beLocs[k];
              if (bv !== undefined) {
                joinedScratch[k] = joinAbs(joinedScratch[k]!, bv);
              }
            }
          }

          for (let ei = 0; ei < loop.exitGuards.length; ei++) {
            const eg = loop.exitGuards[ei]!;
            if (!chargeRefinementBudget(1, hdrInsn)) break;
            if (eg.guardCmp !== null) {
              const cmp = eg.guardCmp;
              const truth = !eg.guardNegated;
              const lhs = cmp.lhsLocal;
              const rhs = cmp.rhsLocal;
              const agLoc =
                cmp.alignGuard !== undefined && cmp.alignGuard !== null ? cmp.alignGuard.localIdx : -1;
              const touchesAllZeroLocals = cmp.op === 0x45 && !truth && cmp.lhsIsLen;
              let workScratch: AbsVal[];
              let origLhs: AbsVal | undefined;
              let origRhs: AbsVal | undefined;
              let origAg: AbsVal | undefined;
              if (touchesAllZeroLocals) {
                if (!chargeRefinementBudget(localTypes.length, hdrInsn)) break;
                workScratch = joinedScratch.map(cloneAbs);
              } else {
                workScratch = joinedScratch;
                if (lhs >= 0 && lhs < workScratch.length) {
                  origLhs = workScratch[lhs];
                  workScratch[lhs] = cloneAbs(origLhs!);
                }
                if (rhs >= 0 && rhs < workScratch.length && rhs !== lhs) {
                  origRhs = workScratch[rhs];
                  workScratch[rhs] = cloneAbs(origRhs!);
                }
                if (agLoc >= 0 && agLoc < workScratch.length && agLoc !== lhs && agLoc !== rhs) {
                  origAg = workScratch[agLoc];
                  workScratch[agLoc] = cloneAbs(origAg!);
                }
              }
              refineLocalsFromCmp(
                workScratch,
                cmp,
                truth,
                lenLocalIdx,
                effectiveMaxInputBytes,
                null,
                true,
                null,
                null,
                null,
                ptrMaxMemBytes,
                effectiveLenLocalByBuf,
                effectiveMaxLenByBuf,
              );
              if (lhs >= 0 && lhs < workScratch.length) {
                const sv = workScratch[lhs]!;
                if (sv.kind === "int" || sv.kind === "len" || sv.kind === "ptr") {
                  pushEgFact(lhs, {
                    pc: eg.pc,
                    lo: sv.lo,
                    hi: sv.hi,
                    maxMinusLen: sv.maxMinusLen,
                    isInt: sv.kind === "int",
                    isPtr: sv.kind === "ptr",
                  });
                }
              }
              if (rhs >= 0 && rhs < workScratch.length && rhs !== lhs) {
                const sv = workScratch[rhs]!;
                if (sv.kind === "int" || sv.kind === "len" || sv.kind === "ptr") {
                  pushEgFact(rhs, {
                    pc: eg.pc,
                    lo: sv.lo,
                    hi: sv.hi,
                    maxMinusLen: sv.maxMinusLen,
                    isInt: sv.kind === "int",
                    isPtr: sv.kind === "ptr",
                  });
                }
              }
              if (!touchesAllZeroLocals) {
                if (origLhs !== undefined) workScratch[lhs] = origLhs;
                if (origRhs !== undefined) workScratch[rhs] = origRhs;
                if (origAg !== undefined) workScratch[agLoc] = origAg;
              }
            } else if (eg.disjGuards !== undefined && eg.disjGuards.length > 0) {
              // Join refinements across all disjuncts of a complete disjunctive exit guard.
              const touchedLocals = new Set<number>();
              for (let di = 0; di < eg.disjGuards.length; di++) {
                const da = eg.disjGuards[di]!;
                if (da.guardCmp !== null) {
                  if (da.guardCmp.lhsLocal >= 0) touchedLocals.add(da.guardCmp.lhsLocal);
                  if (da.guardCmp.rhsLocal >= 0) touchedLocals.add(da.guardCmp.rhsLocal);
                }
              }
              if (touchedLocals.size > 0) {
                if (!chargeRefinementBudget(eg.disjGuards.length * localTypes.length, hdrInsn)) break;
                const joinedByLoc = new Map<number, AbsVal>();
                for (let di = 0; di < eg.disjGuards.length; di++) {
                  const da = eg.disjGuards[di]!;
                  const dScratch = joinedScratch.map(cloneAbs);
                  if (da.guardCmp !== null) {
                    refineLocalsFromCmp(
                      dScratch,
                      da.guardCmp,
                      !da.guardNegated,
                      lenLocalIdx,
                      effectiveMaxInputBytes,
                      null,
                      true,
                      null,
                      null,
                      null,
                      ptrMaxMemBytes,
                      effectiveLenLocalByBuf,
                      effectiveMaxLenByBuf,
                    );
                  }
                  touchedLocals.forEach((loc) => {
                    if (loc >= 0 && loc < dScratch.length) {
                      const prev = joinedByLoc.get(loc);
                      joinedByLoc.set(loc, prev === undefined ? dScratch[loc]! : joinAbs(prev, dScratch[loc]!));
                    }
                  });
                }
                joinedByLoc.forEach((sv, loc) => {
                  if (sv.kind === "int" || sv.kind === "len" || sv.kind === "ptr") {
                    pushEgFact(loc, {
                      pc: eg.pc,
                      lo: sv.lo,
                      hi: sv.hi,
                      maxMinusLen: sv.maxMinusLen,
                      isInt: sv.kind === "int",
                      isPtr: sv.kind === "ptr",
                    });
                  }
                });
              }
            } else if (eg.directCondLocal >= 0 && !eg.guardNegated) {
              pushEgFact(eg.directCondLocal, {
                pc: eg.pc,
                lo: 1,
                hi: U32_MAX,
                maxMinusLen: null,
                isInt: true,
                isPtr: false,
              });
            }
          }
          if (finalFailure !== null) break;
        }

        // Precompute guarded back-edge refinements ONCE per back edge (including compound & enclosing guards).
        const beRefinedByEdge: (Map<number, AbsVal> | null)[] = new Array<Map<number, AbsVal> | null>(
          loop.backEdges.length,
        ).fill(null);
        for (let bi = 0; bi < loop.backEdges.length; bi++) {
          const be = loop.backEdges[bi]!;
          const hasPrimary = be.guardCmp !== null;
          const hasExtra = be.extraConjGuards !== undefined && be.extraConjGuards.length > 0;
          const hasDisj = be.disjGuards !== undefined && be.disjGuards.length > 0;
          if (!hasPrimary && !hasExtra && !hasDisj) continue;
          if (!chargeRefinementBudget(1 + localTypes.length, be.insn)) break;
          const scratch = makeLoopScratch(be.backEdgeLocals);
          const touched = new Set<number>();
          const applyOneAtom = (targetScratch: AbsVal[], atom: GuardAtom): void => {
            if (atom.guardCmp !== null) {
              refineLocalsFromCmp(
                targetScratch,
                atom.guardCmp,
                !atom.guardNegated,
                lenLocalIdx,
                effectiveMaxInputBytes,
                null,
                true,
                null,
                null,
                null,
                ptrMaxMemBytes,
                effectiveLenLocalByBuf,
                effectiveMaxLenByBuf,
              );
              if (atom.guardCmp.lhsLocal >= 0) touched.add(atom.guardCmp.lhsLocal);
              if (atom.guardCmp.rhsLocal >= 0) touched.add(atom.guardCmp.rhsLocal);
            } else if (atom.directCondLocal >= 0 && !atom.guardNegated) {
              const cur = targetScratch[atom.directCondLocal];
              if (cur !== undefined && cur.kind === "int" && cur.lo < 1) {
                targetScratch[atom.directCondLocal] = withMaxMinusLenByBuf(
                  makeInt(1, cur.hi, cur.maxMinusLen, atom.directCondLocal, 0, cur.localVersion, cur.alignMod, cur.tnum32),
                  cur.maxMinusLenByBuf,
                );
                touched.add(atom.directCondLocal);
              }
            }
          };
          if (hasPrimary) {
            applyOneAtom(scratch, {
              guardCmp: be.guardCmp,
              guardNegated: be.guardNegated,
              directCondLocal: be.directCondLocal,
            });
          }
          if (hasExtra) {
            for (let ei = 0; ei < be.extraConjGuards!.length; ei++) {
              applyOneAtom(scratch, be.extraConjGuards![ei]!);
            }
          }
          if (hasDisj) {
            const disjTouched = new Set<number>();
            for (let di = 0; di < be.disjGuards!.length; di++) {
              const da = be.disjGuards![di]!;
              if (da.guardCmp !== null) {
                if (da.guardCmp.lhsLocal >= 0) disjTouched.add(da.guardCmp.lhsLocal);
                if (da.guardCmp.rhsLocal >= 0) disjTouched.add(da.guardCmp.rhsLocal);
              }
            }
            if (disjTouched.size > 0 && chargeRefinementBudget(be.disjGuards!.length * localTypes.length, be.insn)) {
              const joined = new Map<number, AbsVal>();
              for (let di = 0; di < be.disjGuards!.length; di++) {
                const dScratch = scratch.map(cloneAbs);
                applyOneAtom(dScratch, be.disjGuards![di]!);
                disjTouched.forEach((loc) => {
                  if (loc >= 0 && loc < dScratch.length) {
                    const prev = joined.get(loc);
                    joined.set(loc, prev === undefined ? dScratch[loc]! : joinAbs(prev, dScratch[loc]!));
                  }
                });
              }
              joined.forEach((sv, loc) => {
                scratch[loc] = sv;
                touched.add(loc);
              });
            }
          }
          if (finalFailure !== null) break;
          const refinedMap = new Map<number, AbsVal>();
          touched.forEach((loc) => {
            if (loc >= 0 && loc < scratch.length) refinedMap.set(loc, scratch[loc]!);
          });
          if (refinedMap.size > 0) {
            beRefinedByEdge[bi] = refinedMap;
          }
        }
        if (finalFailure !== null) break;

        const refMap = new Map<number, LoopEntryRef>();
        const descMap = new Map<
          number,
          { totalStep: number; singleUncondPc: number; topGuardPc: number; topGuardMinLo: number; bottomGuardMinLo: number }
        >();

        for (let ci = 0; ci < certList.length; ci++) {
          const cert = certList[ci]!;
          const v = cert.localIdx;
          const vWidth: 32 | 64 = cert.width;
          const vMaxBound = vWidth === 64 ? SAFE_U64_MAX : U32_MAX;
          const vEgFacts = egFactsByLocal.get(v);
          if (
            !chargeRefinementBudget(
              1 + loop.backEdges.length + (vEgFacts !== undefined ? vEgFacts.length : 0),
              hdrInsn,
            )
          ) {
            break;
          }

          if (cert.sign < 0) {
            // Descending induction local: check underflow-free top-tested and bottom-tested lower guards.
            let topGuardMinLo = 0;
            let topGuardPc = -1;
            if (vEgFacts !== undefined) {
              for (let ei = 0; ei < vEgFacts.length; ei++) {
                const f = vEgFacts[ei]!;
                if (f.pc >= cert.firstUpdatePc) continue;
                if (f.lo > topGuardMinLo) {
                  topGuardMinLo = f.lo;
                }
                if (f.lo >= cert.totalStep && (topGuardPc < 0 || f.pc < topGuardPc)) {
                  topGuardPc = f.pc;
                }
              }
            }

            let bottomGuardMinLo: number | null = null;
            for (let bi = 0; bi < loop.backEdges.length; bi++) {
              const be = loop.backEdges[bi]!;
              let beLo = 0;
              const sv = beRefinedByEdge[bi]?.get(v);
              if (sv !== undefined && (sv.kind === "int" || sv.kind === "len" || sv.kind === "ptr")) {
                beLo = sv.lo;
              } else if (be.directCondLocal === v && !be.guardNegated) {
                beLo = 1;
              }
              bottomGuardMinLo = bottomGuardMinLo === null || beLo < bottomGuardMinLo ? beLo : bottomGuardMinLo;
            }
            const effBotLo = bottomGuardMinLo ?? 0;

            if (!cert.isPtr && !cert.hasInnerLoopStep && (topGuardMinLo >= cert.totalStep || effBotLo >= cert.totalStep)) {
              descMap.set(v, {
                totalStep: cert.totalStep,
                singleUncondPc: cert.singleUncondPc,
                topGuardPc,
                topGuardMinLo,
                bottomGuardMinLo: effBotLo,
              });
            }

            const ev = entrySnap !== null ? entrySnap[v] : undefined;
            if (
              ev !== undefined &&
              ((cert.isPtr && ev.kind === "ptr") || (!cert.isPtr && (ev.kind === "int" || ev.kind === "len"))) &&
              ev.hi < vMaxBound
            ) {
              const evRelMap = !cert.isPtr ? copyMaxMinusLenByBuf(ev) : undefined;
              const evBufId = cert.isPtr ? (ev.bufId ?? 0) : 0;
              if (topGuardMinLo >= cert.totalStep) {
                const cand: LoopEntryRef = {
                  width: vWidth,
                  lo: 0,
                  hi: ev.hi,
                  maxMinusLen: ev.maxMinusLen,
                  sign: -1,
                };
                if (evRelMap !== undefined) cand.maxMinusLenByBuf = evRelMap;
                if (cert.isPtr) {
                  cand.isPtr = true;
                  cand.bufId = evBufId;
                }
                if (!cert.isPtr || pass === 0) {
                  refMap.set(v, cand);
                  if (cert.isPtr && pass === 0) anyPtrSeeded = true;
                } else {
                  let ptrBackOk = true;
                  for (let bi = 0; bi < loop.backEdges.length; bi++) {
                    const bs = loop.backEdges[bi]!.backEdgeLocals[v];
                    if (
                      bs === undefined ||
                      bs.kind !== "ptr" ||
                      (bs.bufId ?? 0) !== evBufId ||
                      bs.hi > cand.hi ||
                      (cand.maxMinusLen !== null && (bs.maxMinusLen === null || bs.maxMinusLen > cand.maxMinusLen))
                    ) {
                      ptrBackOk = false;
                      break;
                    }
                  }
                  if (ptrBackOk) refMap.set(v, cand);
                }
              } else if (effBotLo >= cert.totalStep && ev.lo >= cert.totalStep) {
                const cand: LoopEntryRef = {
                  width: vWidth,
                  lo: effBotLo,
                  hi: ev.hi,
                  maxMinusLen: ev.maxMinusLen,
                  sign: -1,
                  reqEntryLo: cert.totalStep,
                };
                if (evRelMap !== undefined) cand.maxMinusLenByBuf = evRelMap;
                if (cert.isPtr) {
                  cand.isPtr = true;
                  cand.bufId = evBufId;
                }
                if (!cert.isPtr || pass === 0) {
                  refMap.set(v, cand);
                  if (cert.isPtr && pass === 0) anyPtrSeeded = true;
                } else {
                  let ptrBackOk = true;
                  for (let bi = 0; bi < loop.backEdges.length; bi++) {
                    const bs = loop.backEdges[bi]!.backEdgeLocals[v];
                    if (
                      bs === undefined ||
                      bs.kind !== "ptr" ||
                      (bs.bufId ?? 0) !== evBufId ||
                      bs.lo < cand.lo ||
                      bs.hi > cand.hi ||
                      (cand.maxMinusLen !== null && (bs.maxMinusLen === null || bs.maxMinusLen > cand.maxMinusLen))
                    ) {
                      ptrBackOk = false;
                      break;
                    }
                  }
                  if (ptrBackOk) refMap.set(v, cand);
                }
              }
            }
            continue;
          }

          // Ascending induction local: derive an entry invariant ONLY for `v` verified across EVERY back edge.
          let allBackEdgesBounded = true;
          let worstLo: number | null = null;
          let worstHi: number | null = null;
          const evAsc = entrySnap !== null ? entrySnap[v] : undefined;
          const ascPtrBufId = cert.isPtr && evAsc !== undefined && evAsc.kind === "ptr" ? (evAsc.bufId ?? 0) : 0;
          const bufCount = lenLocalByBuf.length > 0 ? lenLocalByBuf.length : 1;
          const worstRelByBuf: (number | null)[] = new Array<number | null>(bufCount).fill(null);
          const relAvailByBuf: boolean[] = new Array<boolean>(bufCount).fill(true);
          let ptrWorstRel: number | null = null;
          let ptrRelAvail = true;

          const findBestExitGuard = (bePc: number): { backHi: number; backRel: number | null } | null => {
            if (vEgFacts === undefined || vEgFacts.length === 0) return null;
            let bestHi: number | null = null;
            let bestRel: number | null = null;
            for (let ei = 0; ei < vEgFacts.length; ei++) {
              const f = vEgFacts[ei]!;
              if (f.pc >= bePc) continue;
              if (cert.isPtr ? !f.isPtr : !f.isInt) continue;
              if (f.hi >= vMaxBound && f.maxMinusLen === null) continue;
              let stepAfterGuard = cert.totalStep;
              if (cert.hasInnerLoopStep) {
                if (f.pc > cert.lastInnerUpdateEndPc) {
                  stepAfterGuard = cert.outerStepAfterInner;
                } else {
                  // An inner loop mutating `v` sits after this guard; use proven combined bound instead.
                  if (cert.provenBoundMax === null) continue;
                  const candHi =
                    (cert.provenBoundMax > f.hi ? cert.provenBoundMax : f.hi) +
                    cert.outerStepAfterInner +
                    cert.totalStep;
                  if (candHi <= vMaxBound && (bestHi === null || candHi < bestHi)) {
                    bestHi = candHi;
                    bestRel = null;
                  }
                  continue;
                }
              } else if (f.pc >= cert.firstUpdatePc) {
                continue;
              }
              const candHi = f.hi + stepAfterGuard;
              if (candHi > vMaxBound) continue;
              const candRel = f.maxMinusLen !== null ? f.maxMinusLen + stepAfterGuard : null;
              if (bestHi === null || candHi < bestHi || (candHi === bestHi && candRel !== null && (bestRel === null || candRel < bestRel))) {
                bestHi = candHi;
                bestRel = candRel;
              }
            }
            return bestHi !== null ? { backHi: bestHi, backRel: bestRel } : null;
          };

          for (let bi = 0; bi < loop.backEdges.length; bi++) {
            const be = loop.backEdges[bi]!;
            const sv = beRefinedByEdge[bi]?.get(v);
            const svKindOk =
              sv !== undefined &&
              (cert.isPtr ? sv.kind === "ptr" && (sv.bufId ?? 0) === ascPtrBufId : sv.kind === "int");
            if (svKindOk && (sv!.hi < vMaxBound || hasAnyMaxMinusLen(sv!))) {
              worstLo = worstLo === null || sv!.lo < worstLo ? sv!.lo : worstLo;
              worstHi = worstHi === null || sv!.hi > worstHi ? sv!.hi : worstHi;
              if (cert.isPtr) {
                if (sv!.maxMinusLen === null) {
                  ptrRelAvail = false;
                  ptrWorstRel = null;
                } else if (ptrRelAvail) {
                  ptrWorstRel = ptrWorstRel === null || sv!.maxMinusLen > ptrWorstRel ? sv!.maxMinusLen : ptrWorstRel;
                }
              } else {
                for (let bid = 0; bid < bufCount; bid++) {
                  const svRel = getMaxMinusLenForBuf(sv!, bid);
                  if (svRel === null) {
                    relAvailByBuf[bid] = false;
                    worstRelByBuf[bid] = null;
                  } else if (relAvailByBuf[bid]) {
                    const prev = worstRelByBuf[bid] ?? null;
                    worstRelByBuf[bid] = prev === null || svRel > prev ? svRel : prev;
                  }
                }
              }
            } else {
              const egBound = findBestExitGuard(be.pc);
              if (egBound === null) {
                allBackEdgesBounded = false;
                break;
              }
              worstLo = 0;
              worstHi = worstHi === null || egBound.backHi > worstHi ? egBound.backHi : worstHi;
              if (cert.isPtr) {
                if (egBound.backRel === null) {
                  ptrRelAvail = false;
                  ptrWorstRel = null;
                } else if (ptrRelAvail) {
                  ptrWorstRel = ptrWorstRel === null || egBound.backRel > ptrWorstRel ? egBound.backRel : ptrWorstRel;
                }
              } else {
                if (egBound.backRel === null) {
                  relAvailByBuf[0] = false;
                  worstRelByBuf[0] = null;
                } else if (relAvailByBuf[0]) {
                  const prev0 = worstRelByBuf[0] ?? null;
                  worstRelByBuf[0] = prev0 === null || egBound.backRel > prev0 ? egBound.backRel : prev0;
                }
                for (let bid = 1; bid < bufCount; bid++) {
                  relAvailByBuf[bid] = false;
                  worstRelByBuf[bid] = null;
                }
              }
            }
          }

          let anyRelAvail = false;
          if (cert.isPtr) {
            anyRelAvail = ptrRelAvail && ptrWorstRel !== null;
          } else {
            for (let bid = 0; bid < bufCount; bid++) {
              if (relAvailByBuf[bid] && worstRelByBuf[bid] !== null) {
                anyRelAvail = true;
                break;
              }
            }
          }

          if (allBackEdgesBounded && worstHi !== null && (worstHi < vMaxBound || anyRelAvail)) {
            if (cert.isPtr && pass === 0) {
              // Seed single-base `ptr` loop-header invariant from certified wrap-safe guards;
              // Narrowing Round 1 will verify EVERY back-edge state against this invariant!
              const startLo = evAsc !== undefined && evAsc.kind === "ptr" ? evAsc.lo : 0;
              const seeded: LoopEntryRef = {
                width: vWidth,
                lo: startLo,
                hi: worstHi,
                maxMinusLen: ptrRelAvail ? ptrWorstRel : null,
                sign: cert.sign,
                isPtr: true,
                bufId: ascPtrBufId,
              };
              refMap.set(v, seeded);
              anyPtrSeeded = true;
            } else {
              // Verify that the derived loop-entry bound actually covers EVERY live back-edge state
              // of the certified induction variable `v`; reject any entry bound that omits a back-edge state.
              let coversAllBackStates = true;
              let refinedLo = worstLo === null ? 0 : worstLo;
              const wantKind = cert.isPtr ? "ptr" : "int";
              for (let bi = 0; bi < loop.backEdges.length; bi++) {
                const be = loop.backEdges[bi]!;
                const beState = be.backEdgeLocals[v];
                if (beState === undefined) {
                  coversAllBackStates = false;
                  break;
                }
                if (cert.isPtr && (beState.kind !== "ptr" || (beState.bufId ?? 0) !== ascPtrBufId)) {
                  coversAllBackStates = false;
                  break;
                }
                if (beState.kind === wantKind && beState.lo < refinedLo) {
                  refinedLo = beState.lo;
                }
                if (beState.kind === wantKind && beState.hi > worstHi) {
                  coversAllBackStates = false;
                  break;
                }
                if (beState.kind === wantKind) {
                  if (cert.isPtr) {
                    if (ptrRelAvail && ptrWorstRel !== null) {
                      if (beState.maxMinusLen === null || beState.maxMinusLen > ptrWorstRel) {
                        ptrRelAvail = false;
                        ptrWorstRel = null;
                      }
                    }
                  } else {
                    for (let bid = 0; bid < bufCount; bid++) {
                      const wr = worstRelByBuf[bid] ?? null;
                      if (relAvailByBuf[bid] && wr !== null) {
                        const bRel = getMaxMinusLenForBuf(beState, bid);
                        if (bRel === null || bRel > wr) {
                          relAvailByBuf[bid] = false;
                          worstRelByBuf[bid] = null;
                        }
                      }
                    }
                  }
                }
              }
              if (cert.isPtr) {
                if (coversAllBackStates && (worstHi < vMaxBound || (ptrRelAvail && ptrWorstRel !== null))) {
                  const ptrRef: LoopEntryRef = {
                    width: vWidth,
                    lo: refinedLo,
                    hi: worstHi,
                    maxMinusLen: ptrRelAvail ? ptrWorstRel : null,
                    sign: cert.sign,
                    isPtr: true,
                    bufId: ascPtrBufId,
                  };
                  refMap.set(v, ptrRef);
                }
              } else {
                let finalRelMap: (number | null)[] | undefined = undefined;
                let anyFinalRel = false;
                for (let bid = 0; bid < bufCount; bid++) {
                  if (relAvailByBuf[bid] && worstRelByBuf[bid] !== null) {
                    anyFinalRel = true;
                  } else {
                    worstRelByBuf[bid] = null;
                  }
                }
                if (anyFinalRel && bufCount > 1) {
                  finalRelMap = worstRelByBuf.slice();
                }
                const finalRel0 = relAvailByBuf[0] ? (worstRelByBuf[0] ?? null) : null;
                if (coversAllBackStates && (worstHi < vMaxBound || anyFinalRel)) {
                  const intRef: LoopEntryRef = {
                    width: vWidth,
                    lo: refinedLo,
                    hi: worstHi,
                    maxMinusLen: finalRel0,
                    sign: cert.sign,
                  };
                  if (finalRelMap !== undefined) intRef.maxMinusLenByBuf = finalRelMap;
                  refMap.set(v, intRef);
                }
              }
            }
          }
        }
        if (finalFailure !== null) break;

        // Check whether `refMap` changed relative to `prevRefMap`.
        const prevSize = prevRefMap !== undefined ? prevRefMap.size : 0;
        if (refMap.size !== prevSize) {
          refinementsChanged = true;
        } else {
          refMap.forEach((rv, k) => {
            if (!refEqual(rv, prevRefMap?.get(k))) refinementsChanged = true;
          });
        }
        if (refMap.size > 0) {
          loopEntryRefinements.set(li, refMap);
        } else {
          loopEntryRefinements.delete(li);
        }
        if (descMap.size > 0) {
          loopCertifiedDescending.set(li, descMap);
        } else {
          loopCertifiedDescending.delete(li);
        }
        // Drop per-loop snapshots immediately once loop `li` is refined so heap stays bounded.
        const doneSnap = loopEntrySnapshots.get(li);
        if (doneSnap !== undefined) {
          loopEntrySnapshots.delete(li);
          releaseSnapshotSlots(doneSnap.length);
        }
        for (let bi = 0; bi < loop.backEdges.length; bi++) {
          const be = loop.backEdges[bi]!;
          if (be.backEdgeLocals.length > 0) {
            releaseSnapshotSlots(be.backEdgeLocals.length);
            be.backEdgeLocals = [];
          }
        }
      }
      // Release any leftover entry snapshots (for loops without certified IVs).
      loopEntrySnapshots.forEach((snap) => {
        releaseSnapshotSlots(snap.length);
      });
      loopEntrySnapshots.clear();
      if (finalFailure !== null) break;

      const shouldNarrowAgain =
        pass === 0
          ? anyPtrSeeded || hasNestedActiveLoops || anyLoopHasMultiCursor
          : refinementsChanged && pass < MAX_NARROWING_ROUNDS;
      if (!shouldNarrowAgain) {
        isFinalPass = true;
      }
    } else {
      finalIndirectNullTrapPossible = indirectNullTrapPossible;
      finalFacts = {
        bytes: rawBytesLength,
        instructions: insns.length,
        locals: localTypes.length,
        loops: loopRanges.length,
        boundedLoops: loopRanges.length,
        calls: callCount,
        indirectCalls: indirectCallCount,
        memoryOps: memOpCount,
        maxStackDepth: peakStack,
        usesSimd,
        writesMemory,
        memoryBytes: memories.length > 0 ? memories[0]!.minBytes : 0,
        maxGrowPages: totalGrownPages,
        ...(totalGrownPagesByMem.size > 0 ? { maxGrowPagesByMem: totalGrownPagesByMem } : {}),
        ...(usesTailCalls ? { usesTailCalls: true as const } : {}),
      };
      break;
    }
  }

  if (finalFailure !== null) {
    return { ok: false, failure: finalFailure };
  }
  return finalIndirectNullTrapPossible
    ? { ok: true, facts: finalFacts!, indirectNullTrapPossible: true }
    : { ok: true, facts: finalFacts! };
}

function summarizeStructBounds(spec: WasmStructBoundsSpec): WasmStructBoundAssumption {
  const params: { param: number; struct: string }[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    params.push({ param: p.param, struct: p.struct });
  }
  const structs: {
    name: string;
    size: number;
    access: WasmStructAccess;
    pointerFields: number;
    intFields: number;
  }[] = [];
  for (let i = 0; i < spec.structs.length; i++) {
    const s = spec.structs[i]!;
    structs.push({
      name: s.name,
      size: s.size,
      access: s.access,
      pointerFields: s.pointerFields.length,
      intFields: s.intFields.length,
    });
  }
  return { params, structs };
}

/**
 * Verifies a standalone raw WebAssembly leaf function body (`vec(locals)` + instructions).
 */
export function verifyWasmLeaf(
  bytes: readonly number[],
  options: WasmLeafVerifyOptions = {},
): WasmLeafVerifyResult {
  const profile = options.profile ?? WASM32_LEAF_PROFILE;
  const isMemory64 = profile.memory.addressType === "i64";
  const sig: WasmFuncType =
    options.signature ??
    (isMemory64 ? { params: ["i64", "i64"], results: ["i64"] } : { params: ["i32", "i32"], results: ["i32"] });
  // Raw-leaf `--hex` memory defaults to 1 page on wasm64-* so wasm64-browser does not assume 4 GiB.
  const defaultPages = isMemory64 ? (profile.memory.maxPages >= 1 ? 1 : 0) : profile.memory.maxPages;
  const pages = options.memoryPages ?? defaultPages;
  const memoryBytes = pages * WASM_PAGE_BYTES;
  const skipOracle = options.skipOracle ?? false;
  const features = normalizeWasmFeatures(options.features);

  const base: WasmLeafVerifyResult = {
    ok: false,
    code: "rejected",
    message: "",
    profile: profile.id,
    target: profile.target,
    leaf: {
      bytes: bytes.length,
      sha256: sha256Hex(bytes),
      funcIndex: null,
    },
    facts: null,
    oracle: { used: false, name: null, checked: 0 },
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    disagreements: [],
  };

  const featErr = unsupportedWasmFeatureMessage(features);
  if (featErr !== null) {
    return {
      ...base,
      code: "wasm-feature-unsupported",
      message: featErr,
      offset: 0,
      violatedInvariant: "allowlist",
    };
  }

  if (profile.threads === true) {
    return {
      ...base,
      code: "target-not-implemented",
      message: `WebAssembly threads static leaf verification is not yet implemented for profile ${profile.id}`,
      offset: 0,
      violatedInvariant: "allowlist",
    };
  }
  if (profile.strictKernel === true) {
    return {
      ...base,
      code: "target-not-implemented",
      message: `strict kernel profile ${profile.id} requires module verification (--wasm)`,
      offset: 0,
      violatedInvariant: "allowlist",
    };
  }

  if (bytes.length > profile.maxSlotBytes) {
    return {
      ...base,
      code: "capacity-overflow",
      message: `leaf is ${String(bytes.length)} bytes, past the ${String(profile.maxSlotBytes)}-byte slot profile ${profile.id} reserves`,
      offset: profile.maxSlotBytes,
      violatedInvariant: "capacity",
    };
  }

  if (!Number.isInteger(pages) || pages < 0 || pages > profile.memory.maxPages) {
    return {
      ...base,
      code: "memory-limit-exceeded",
      message: `memory pages (${String(pages)}) exceed profile ${profile.id} ceiling of ${String(profile.memory.maxPages)}`,
      offset: 0,
      violatedInvariant: "memory-bounds",
    };
  }

  const locRes = decodeLocalsPrefix(bytes, profile.maxLocals, profile.simd);
  if (locRes.ok === false) {
    return {
      ...base,
      code: locRes.failure.code,
      message: locRes.failure.message,
      offset: locRes.failure.offset,
      bytesHex: locRes.failure.bytesHex,
      violatedInvariant: locRes.failure.invariant,
    };
  }

  const decoded = decodeWasmInstructions(bytes, {
    simd: true,
    memory64: isMemory64,
    features,
    startOffset: locRes.insnsOffset,
    endOffset: bytes.length,
    requireEnd: false,
  });
  if (decoded.ok === false) {
    return {
      ...base,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      violatedInvariant: "decoding",
    };
  }

  let oracleInfo: { used: boolean; name: string | null; checked: number } = {
    used: false,
    name: null,
    checked: 0,
  };
  if (!skipOracle) {
    const check = crossCheckWasmInstructions(bytes, decoded.insns, {
      simd: true,
      memory64: isMemory64,
      features,
      startOffset: locRes.insnsOffset,
      endOffset: bytes.length,
      requireEnd: false,
    });
    if (check.ok === false) {
      const first = check.disagreements.length > 0 ? check.disagreements[0]! : null;
      return {
        ...base,
        code: check.code,
        message: check.message,
        offset: first === null ? null : first.offset,
        violatedInvariant: "oracle-cross-check",
        oracle: { used: true, name: WASM_ORACLE_NAME, checked: 0 },
        disagreements: check.disagreements,
      };
    }
    oracleInfo = { used: true, name: WASM_ORACLE_NAME, checked: check.checkedInstructions };
  }

  const subRegionCheck = validateSubRegions(options.memorySubRegions, memoryBytes, isMemory64);
  if (subRegionCheck.ok === false) {
    return {
      ...base,
      code: subRegionCheck.code,
      message: subRegionCheck.message,
      violatedInvariant: "memory-regions",
      oracle: oracleInfo,
    };
  }
  if (
    options.memoryMaxPages !== undefined &&
    (!Number.isInteger(options.memoryMaxPages) || options.memoryMaxPages < pages)
  ) {
    return {
      ...base,
      code: "memory-limit-invalid",
      message: `memory max pages (${String(options.memoryMaxPages)}) must be an integer >= memoryPages (${String(pages)})`,
      offset: 0,
      violatedInvariant: "memory-bounds",
      oracle: oracleInfo,
    };
  }
  const effectiveAllowMemoryGrow = resolveEffectiveAllowMemoryGrow(profile, options.allowBoundedMemoryGrow);
  const hasExplicitMax = options.memoryMaxPages !== undefined ? true : !effectiveAllowMemoryGrow;
  const maxPages = options.memoryMaxPages ?? profile.memory.maxPages;
  const leafTables = options.tables ?? [];
  const leafDeclared = new Set<number>();
  let leafTotalFuncs = 0;
  if (options.callContext !== undefined && options.callContext !== null) {
    if (options.callContext.selfIndex + 1 > leafTotalFuncs) leafTotalFuncs = options.callContext.selfIndex + 1;
    for (let i = 0; i < options.callContext.callees.length; i++) {
      const idx = options.callContext.callees[i]!.index;
      if (idx + 1 > leafTotalFuncs) leafTotalFuncs = idx + 1;
    }
  }
  if (options.declaredFuncs !== undefined) {
    for (let i = 0; i < options.declaredFuncs.length; i++) {
      const fnIdx = options.declaredFuncs[i] as number;
      leafDeclared.add(fnIdx);
      if (fnIdx + 1 > leafTotalFuncs) leafTotalFuncs = fnIdx + 1;
    }
  }

  const structBounds = options.structBounds ?? null;
  let structBoundAssumptions: WasmStructBoundAssumption | undefined = undefined;
  if (structBounds !== null) {
    const sbCheck = validateWasmStructBoundsStructure(structBounds, isMemory64);
    if (sbCheck.ok === false) {
      return {
        ...base,
        code: "invalid-struct-bounds",
        message: sbCheck.message,
        offset: 0,
        violatedInvariant: "memory-bounds",
        oracle: oracleInfo,
      };
    }
    structBoundAssumptions = summarizeStructBounds(structBounds);
  }

  const verified = verifyFunctionBody(
    decoded.insns,
    bytes.length,
    locRes.locals,
    sig,
    profile,
    [{ minBytes: memoryBytes, maxPages, hasExplicitMax, canGrowExternally: true }],
    options.callContext ?? null,
    [],
    [],
    true,
    structBounds === null,
    null,
    { remaining: MAX_MODULE_VERIFY_WORK },
    subRegionCheck.regions,
    null,
    null,
    leafTables,
    leafTotalFuncs,
    leafDeclared,
    null,
    null,
    1,
    false,
    null,
    options.allowBoundedMemoryGrow === true,
    features.relaxedSimd,
    features.wideArithmetic,
    structBounds,
  );
  const leafAssumptions: WasmLeafAssumptions | undefined =
    structBoundAssumptions !== undefined
      ? {
          entryAbiGranted: false,
          ptrAlign: 1,
          workerOnly: false,
          structBounds: structBoundAssumptions,
        }
      : undefined;
  if (verified.ok === false) {
    const out: WasmLeafVerifyResult = {
      ...base,
      code: verified.failure.code,
      message: verified.failure.message,
      offset: verified.failure.offset,
      bytesHex: verified.failure.bytesHex,
      violatedInvariant: verified.failure.invariant,
      oracle: oracleInfo,
    };
    if (leafAssumptions !== undefined) out.assumptions = leafAssumptions;
    return out;
  }

  const okOut: WasmLeafVerifyResult = {
    ...base,
    ok: true,
    code: "verified",
    message: `verified ${isMemory64 ? "wasm64" : "wasm32"} leaf under profile ${profile.id}`,
    facts: verified.facts,
    oracle: oracleInfo,
  };
  if (leafAssumptions !== undefined) okOut.assumptions = leafAssumptions;
  return okOut;
}

export type WasmModuleVerifyOptions = {
  profile?: WasmProfile;
  funcSelector?: string | number | null;
  memorySubRegions?: readonly WasmMemorySubRegion[];
  skipOracle?: boolean;
  waiverChecker?: WasmWaiverChecker | null;
  /** Opt-in leaf `(ptr, len)` ABI precondition for threads profiles (defaults to false under `profile.threads`). Explicitly passing `false` disables implied leaf ABI bounds on all profiles. */
  assumeLeafAbi?: boolean;
  /** Explicit contract-derived entry ABI precondition (overrides implied leaf ABI bounds; `{ kind: "none" }` grants zero entry bounds on all profiles). */
  entryAbiPrecondition?: WasmEntryAbiPrecondition | null;
  /** Exported function name eligible to receive `entryAbiPrecondition` when `{ kind: "ptr_len" }` or `{ kind: "multi_ptr_len" }` is supplied. */
  entryExportName?: string | null;
  /** Explicit per-export entry ABI preconditions for multi-export contracts (`exports[]`). */
  entryPreconditionsByExport?: readonly WasmEntryPreconditionByExport[] | null;
  /** Assumed alignment of entry parameter 0 (`ptr`) when `assumeLeafAbi` is true (`1 | 2 | 4 | 8 | 16`, default `1`). */
  ptrAlign?: AlignMod;
  /** Declares that a `wasm*-browser-threads` module runs exclusively inside a Worker (`[[CanBlock]] = true`). */
  workerOnly?: boolean;
  /** Opt-in bounded linear recursion specification applied to cyclic SCC members. */
  recursion?: WasmRecursionSpec | null;
  /** Opt-in per-function bounded linear recursion specifications keyed by function index. */
  recursionByFunc?: Map<number, WasmRecursionSpec> | null;
  /** Opt-in module-wide static data-race freedom verification (`--check-race-freedom`). */
  checkRaceFreedom?: boolean;
  /** Declared disjoint linear-memory ownership partition (`--ownership <file.json>`). */
  ownership?: WasmOwnershipSpec | null;
  /** Opt-in WebAssembly extension authorizations (default empty). */
  features?: WasmFeatureSet;
  /** Opt in to statically bounded `memory.grow` on non-leaf, non-shared module profiles (refused on leaf & shared profiles). */
  allowBoundedMemoryGrow?: boolean;
  /** Optional operator-attested browser host imports (`wasm32-browser` / `wasm64-browser` only). */
  hostImports?: readonly BrowserHostImportSpec[];
  /** Optional explicit WASI preview1 capability grants (`fs-write`, `poll`; `wasm32-wasi` / `wasm64-wasi` only). */
  wasiGrants?: readonly WasiCapabilityGrant[];
  /** Optional shared verification work budget (defaults to `{ remaining: MAX_MODULE_VERIFY_WORK }`). */
  workBudget?: { remaining: number };
  /** Optional out-parameter populated with the decoded module once `decodeWasmModule` succeeds. */
  decodedModuleOut?: { module: WasmDecodedModule | null };
  /** Optional authenticated read-only verify cache capability (`verify` / `verify-wasm-leaf` only). */
  verifyCache?: VerifyCacheCapability | null;
  /** Opt-in per-function patch mode for verifying a single replaced function inside a third-party host module. Requires `funcSelector`. */
  patchMode?: boolean;
  /** Exact `<module>.<name>` foreign host imports allowed when `patchMode` is true. */
  allowedImports?: readonly string[];
  /** Explicit callee contracts (`--calls`) trusted as opaque host callees in `patchMode`. */
  callContext?: WasmCallContext | null;
  /** Declared struct/pointer-bounds assumptions for entry parameters and nested pointer fields. */
  structBounds?: WasmStructBoundsSpec | null;
  /** Opt in to LLVM-style non-shared memories without an explicit max limit (forbidden alongside `allowBoundedMemoryGrow`). */
  allowUnboundedMemory?: boolean;
  /** Opt-in whole-module execution-lifecycle gate (`src/wasm/lifecycle-gate.ts`, `P3.1` / `A2-04`). */
  lifecyclePolicy?: WasmLifecyclePolicy | null;
  /** Opt-in static store-freedom proof for WebAssembly multi-memory `#1` (`src/wasm/rodata-memory.ts`). */
  requireReadOnlyMemory1?: boolean;
};

export type WasmModuleVerifyCliFlags = {
  profile: WasmProfile;
  funcSelector: string | null;
  memorySubRegions: readonly WasmMemorySubRegion[] | undefined;
  assumeLeafAbi: boolean;
  ptrAlignArg: string | null;
  workerOnly: boolean;
  recursionArg?: string | null;
  checkRaceFreedom?: boolean;
  ownership?: WasmOwnershipSpec | null;
  allowBoundedMemoryGrow?: boolean;
  allowUnboundedMemory?: boolean;
  hostImports?: readonly BrowserHostImportSpec[];
  wasiGrants?: readonly WasiCapabilityGrant[];
  features?: WasmFeatureSet;
  patchMode?: boolean;
  allowedImports?: readonly string[];
  callContext?: WasmCallContext | null;
  structBounds?: WasmStructBoundsSpec | null;
};

export type WasmModuleVerifyOptionsBuildResult =
  | { ok: true; options: WasmModuleVerifyOptions }
  | { ok: false; message: string };

/**
 * Shared CLI option builder for `zero verify-wasm-leaf --wasm` (both unscoped and `--scope`).
 * Always sets explicit `assumeLeafAbi`, `ptrAlign`, and `workerOnly` so scoped and unscoped
 * module verification evaluate the exact same entry-ABI and worker policy.
 */
export function buildWasmModuleVerifyOptions(
  flags: WasmModuleVerifyCliFlags,
): WasmModuleVerifyOptionsBuildResult {
  let ptrAlign: AlignMod = 1;
  if (flags.ptrAlignArg !== null) {
    if (flags.ptrAlignArg === "1") ptrAlign = 1;
    else if (flags.ptrAlignArg === "2") ptrAlign = 2;
    else if (flags.ptrAlignArg === "4") ptrAlign = 4;
    else if (flags.ptrAlignArg === "8") ptrAlign = 8;
    else if (flags.ptrAlignArg === "16") ptrAlign = 16;
    else {
      return { ok: false, message: `--ptr-align must be 1, 2, 4, 8, or 16, got "${flags.ptrAlignArg}"` };
    }
  }
  let recursion: WasmRecursionSpec | null = null;
  if (flags.recursionArg !== undefined && flags.recursionArg !== null) {
    const parsedRec = parseWasmRecursionFlag(flags.recursionArg);
    if (parsedRec === null) {
      return {
        ok: false,
        message: `--recursion requires <paramIdx>:<maxDepth> (e.g. 0:16), got "${flags.recursionArg}"`,
      };
    }
    recursion = parsedRec;
  }
  const patchMode = flags.patchMode === true;
  const rawAllowedImports = flags.allowedImports ?? [];
  if (rawAllowedImports.length > 0 && !patchMode) {
    return { ok: false, message: "--allow-import requires --patch-mode" };
  }
  if (patchMode) {
    if (flags.profile.threads === true) {
      return { ok: false, message: "--patch-mode is not supported on threads profiles" };
    }
    if (flags.funcSelector === null || flags.funcSelector === "") {
      return { ok: false, message: "--patch-mode requires --func <index|export>" };
    }
  }
  const impCheck = validateWasmAllowedImports(rawAllowedImports);
  if (impCheck.ok === false) {
    return { ok: false, message: impCheck.message };
  }
  if (flags.allowUnboundedMemory === true && flags.allowBoundedMemoryGrow === true) {
    return { ok: false, message: "--allow-unbounded-memory cannot be combined with --allow-bounded-memory-grow" };
  }
  const opts: WasmModuleVerifyOptions = {
    profile: flags.profile,
    funcSelector: flags.funcSelector,
    memorySubRegions: flags.memorySubRegions,
    assumeLeafAbi: flags.assumeLeafAbi,
    ptrAlign,
    workerOnly: flags.workerOnly,
    recursion,
    checkRaceFreedom: flags.checkRaceFreedom === true,
    ownership: flags.ownership ?? null,
    allowBoundedMemoryGrow: flags.allowBoundedMemoryGrow === true,
    allowUnboundedMemory: flags.allowUnboundedMemory === true,
    hostImports: flags.hostImports,
    wasiGrants: flags.wasiGrants,
    features: flags.features,
  };
  if (patchMode) opts.patchMode = true;
  if (impCheck.imports.length > 0) opts.allowedImports = impCheck.imports;
  if (flags.callContext !== undefined && flags.callContext !== null) opts.callContext = flags.callContext;
  if (flags.structBounds !== undefined && flags.structBounds !== null) opts.structBounds = flags.structBounds;
  return { ok: true, options: opts };
}

/**
 * Verifies one or all defined functions inside a `.wasm` binary module under a wasm32 or wasm64 profile.
 */
export function verifyWasmModuleLeaf(
  moduleBytes: readonly number[],
  options: WasmModuleVerifyOptions = {},
): WasmLeafVerifyResult {
  const profile = options.profile ?? WASM32_LEAF_PROFILE;
  const isMemory64 = profile.memory.addressType === "i64";
  const isThreads = profile.threads === true;
  const isStrictKernel = profile.strictKernel === true;
  const skipOracle = options.skipOracle ?? false;
  const features = normalizeWasmFeatures(options.features);
  const waiverChecker = options.waiverChecker ?? null;
  const assumeLeafAbiOpt = options.assumeLeafAbi;
  const assumeLeafAbi = assumeLeafAbiOpt === true;
  const entryAbiPrecondition = options.entryAbiPrecondition ?? null;
  const entryExportName = options.entryExportName ?? null;
  const entryPreconditionsByExport = options.entryPreconditionsByExport ?? null;
  const rawPtrAlign = options.ptrAlign ?? 1;
  const workerOnly = options.workerOnly === true;
  const patchMode = options.patchMode === true;
  const rawAllowedImports = options.allowedImports ?? [];
  const patchCallContext = options.callContext ?? null;
  const structBounds = options.structBounds ?? null;
  const waivedSites: WasmWaivedSite[] = [];
  const preconditionGrantsAbi = (pre: WasmEntryAbiPrecondition | null): boolean =>
    pre !== null && (pre.kind === "ptr_len" || (pre.kind === "multi_ptr_len" && pre.buffers.length > 0));
  const preconditionMaxAlign = (pre: WasmEntryAbiPrecondition | null): AlignMod => {
    if (pre === null || pre.kind === "none") return 1;
    if (pre.kind === "ptr_len") return pre.ptrAlign;
    let best: AlignMod = 1;
    for (let i = 0; i < pre.buffers.length; i++) {
      const al = pre.buffers[i]!.ptrAlign;
      if (al > best) best = al;
    }
    return best;
  };
  let byExportGrantsAbi = false;
  let byExportMaxAlign: AlignMod = 1;
  if (entryPreconditionsByExport !== null) {
    for (let i = 0; i < entryPreconditionsByExport.length; i++) {
      const p = entryPreconditionsByExport[i]!.precondition;
      if (preconditionGrantsAbi(p)) byExportGrantsAbi = true;
      const al = preconditionMaxAlign(p);
      if (al > byExportMaxAlign) byExportMaxAlign = al;
    }
  }
  const effectiveThreadsEntryAbiGranted =
    entryPreconditionsByExport !== null
      ? byExportGrantsAbi
      : entryAbiPrecondition !== null
        ? preconditionGrantsAbi(entryAbiPrecondition)
        : assumeLeafAbi;
  const effectiveThreadsPtrAlign: AlignMod =
    entryPreconditionsByExport !== null
      ? byExportMaxAlign
      : entryAbiPrecondition !== null && preconditionGrantsAbi(entryAbiPrecondition)
        ? preconditionMaxAlign(entryAbiPrecondition)
        : rawPtrAlign === 1 || rawPtrAlign === 2 || rawPtrAlign === 4 || rawPtrAlign === 8 || rawPtrAlign === 16
          ? rawPtrAlign
          : 1;
  const threadsAssumptions: WasmLeafAssumptions | undefined = isThreads
    ? {
        entryAbiGranted: effectiveThreadsEntryAbiGranted,
        ptrAlign: effectiveThreadsPtrAlign,
        workerOnly,
      }
    : undefined;

  const base: WasmLeafVerifyResult = {
    ok: false,
    code: "rejected",
    message: "",
    profile: profile.id,
    target: profile.target,
    leaf: {
      bytes: moduleBytes.length,
      sha256: sha256Hex(moduleBytes),
      funcIndex: null,
    },
    facts: null,
    oracle: { used: false, name: null, checked: 0 },
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    disagreements: [],
    ...(isThreads ? { assumptions: threadsAssumptions, race_freedom: "not-checked" as const } : {}),
  };

  if (rawAllowedImports.length > 0 && !patchMode) {
    return {
      ...base,
      code: "invalid-patch-mode",
      message: "allowedImports requires patchMode: true (--patch-mode)",
      offset: 0,
      violatedInvariant: "import-policy",
    };
  }
  if (patchMode) {
    if (isThreads) {
      return {
        ...base,
        code: "target-not-implemented",
        message: `patch mode is not supported on threads profile ${profile.id}`,
        offset: 0,
        violatedInvariant: "allowlist",
      };
    }
    if (options.funcSelector === undefined || options.funcSelector === null || options.funcSelector === "") {
      return {
        ...base,
        code: "invalid-patch-mode",
        message: "patch mode requires funcSelector (--func <index|export>)",
        offset: 0,
        violatedInvariant: "allowlist",
      };
    }
  }
  const allowedImpCheck = validateWasmAllowedImports(rawAllowedImports);
  if (allowedImpCheck.ok === false) {
    return {
      ...base,
      code: "invalid-import-allowlist",
      message: allowedImpCheck.message,
      offset: 0,
      violatedInvariant: "import-policy",
    };
  }
  const allowedImportList = allowedImpCheck.imports;
  const allowedImportSet = new Set<string>(allowedImportList);
  let structBoundAssumptions: WasmStructBoundAssumption | undefined = undefined;
  if (structBounds !== null) {
    const sbCheck = validateWasmStructBoundsStructure(structBounds, isMemory64);
    if (sbCheck.ok === false) {
      return {
        ...base,
        code: "invalid-struct-bounds",
        message: sbCheck.message,
        offset: 0,
        violatedInvariant: "memory-bounds",
      };
    }
    structBoundAssumptions = summarizeStructBounds(structBounds);
  }

  if (rawPtrAlign !== 1 && rawPtrAlign !== 2 && rawPtrAlign !== 4 && rawPtrAlign !== 8 && rawPtrAlign !== 16) {
    return {
      ...base,
      code: "invalid-ptr-align",
      message: `ptrAlign must be 1, 2, 4, 8, or 16, got ${String(rawPtrAlign)}`,
      offset: 0,
      violatedInvariant: "allowlist",
    };
  }
  if (rawPtrAlign > 1 && isThreads && !assumeLeafAbi) {
    return {
      ...base,
      code: "invalid-ptr-align",
      message: "ptrAlign > 1 on a threads profile requires assumeLeafAbi: true (--assume-leaf-abi)",
      offset: 0,
      violatedInvariant: "allowlist",
    };
  }
  const ptrAlign: AlignMod = rawPtrAlign;

  const featErr = unsupportedWasmFeatureMessage(features);
  if (featErr !== null) {
    return {
      ...base,
      code: "wasm-feature-unsupported",
      message: featErr,
      offset: 0,
      violatedInvariant: "allowlist",
    };
  }

  const effectiveMaxModuleBytes =
    profile.maxModuleBytes > WASM_HARD_MAX_MODULE_BYTES ? WASM_HARD_MAX_MODULE_BYTES : profile.maxModuleBytes;
  if (moduleBytes.length > effectiveMaxModuleBytes) {
    return {
      ...base,
      code: "module-too-large",
      message: `module (${String(moduleBytes.length)} bytes) exceeds cap of ${String(effectiveMaxModuleBytes)} bytes`,
      offset: 0,
      violatedInvariant: "capacity",
    };
  }

  // Never cache around callers that need `decodedModuleOut` (such as `verifyProject` data-range validation).
  const bypassCacheForPatchOrBounds =
    patchMode ||
    options.allowUnboundedMemory === true ||
    profile.maxModuleBytes !== WASM_MAX_MODULE_BYTES ||
    structBounds !== null ||
    (options.allowedImports !== undefined && options.allowedImports.length > 0) ||
    (options.callContext !== undefined && options.callContext !== null) ||
    (options.lifecyclePolicy !== undefined && options.lifecyclePolicy !== null) ||
    options.requireReadOnlyMemory1 === true;
  const verifyCache =
    options.decodedModuleOut !== undefined || bypassCacheForPatchOrBounds
      ? null
      : (options.verifyCache ?? null);
  let wasmCacheKey: string | null = null;
  if (verifyCache !== null) {
    if (waiverChecker !== null) {
      // Hard bypass whenever a waiverChecker is present (records bypass, zero cache I/O).
      verifyCache.get("", "wasm-mod-v1", { waived: true });
    } else {
      wasmCacheKey = buildWasmModuleCacheKey(verifyCache, profile, base.leaf.sha256, options, features);
      if (wasmCacheKey !== null) {
        const hitRaw = verifyCache.get(wasmCacheKey, "wasm-mod-v1");
        if (hitRaw !== null) {
          const cached = parseCachedWasmPayload(hitRaw);
          if (cached !== null) {
            return reconstructWasmCacheResult(base, cached);
          }
        }
      }
    }
  }

  const decoded = decodeWasmModule(moduleBytes, { simd: true, memory64: isMemory64, threads: isThreads, features });
  if (decoded.ok === false) {
    return {
      ...base,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      violatedInvariant: "decoding",
    };
  }
  if (options.decodedModuleOut !== undefined) {
    options.decodedModuleOut.module = decoded.module;
  }

  let oracleInfo: { used: boolean; name: string | null; checked: number } = {
    used: false,
    name: null,
    checked: 0,
  };
  if (!skipOracle) {
    const check = crossCheckWasmModule(moduleBytes, decoded.module, { simd: true, memory64: isMemory64, threads: isThreads, features });
    if (check.ok === false) {
      const first = check.disagreements.length > 0 ? check.disagreements[0]! : null;
      return {
        ...base,
        code: check.code,
        message: check.message,
        offset: first === null ? null : first.offset,
        violatedInvariant: "oracle-cross-check",
        oracle: { used: true, name: WASM_ORACLE_NAME, checked: 0 },
        disagreements: check.disagreements,
      };
    }
    oracleInfo = { used: true, name: WASM_ORACLE_NAME, checked: check.checkedInstructions };
  }

  const mod: WasmDecodedModule = decoded.module;
  let importedFuncs = 0;
  const allowUnboundedMemory = options.allowUnboundedMemory === true;
  if (allowUnboundedMemory && options.allowBoundedMemoryGrow === true) {
    return {
      ...base,
      code: "memory-grow-unbounded",
      message: "cannot combine allowUnboundedMemory with allowBoundedMemoryGrow",
      violatedInvariant: "memory-bounds",
      oracle: oracleInfo,
    };
  }
  let hostMemoryUnboundedMax = false;
  const memories: WasmMemoryBound[] = [];
  const allTables: WasmTableBound[] = [];
  const hostImports = options.hostImports;
  if (hostImports !== undefined && hostImports.length > 0 && !isBrowserHostImportsProfile(profile)) {
    return {
      ...base,
      code: "host-imports-disallowed",
      message: `profile ${profile.id} does not support browser --host-imports-file`,
      violatedInvariant: "import-policy",
      oracle: oracleInfo,
    };
  }
  const normWasiGrants = normalizeWasiGrants(options.wasiGrants);
  if (normWasiGrants.ok === false) {
    return {
      ...base,
      code: "wasi-grant-disallowed",
      message: normWasiGrants.message,
      violatedInvariant: "import-policy",
      oracle: oracleInfo,
    };
  }
  const wasiGrants = normWasiGrants.grants;
  if (wasiGrants.length > 0 && !isWasiProfile(profile)) {
    return {
      ...base,
      code: "wasi-grant-disallowed",
      message: `profile ${profile.id} does not support --wasi-grant`,
      violatedInvariant: "import-policy",
      oracle: oracleInfo,
    };
  }
  const allFuncTypes: WasmFuncType[] = [];
  const allFuncTypeIndices: number[] = [];
  const importedWasiNames: (WasiKnownFunction | undefined)[] = [];
  const importedBrowserHosts: (BrowserHostImportSpec | undefined)[] = [];
  const usedBrowserHosts: BrowserHostImportSpec[] = [];
  let hasHostTableWriter = false;
  const importedForeignAllowed: boolean[] = [];
  const importedGlobals: { valType: WasmValType; mutable: boolean }[] = [];
  const importedGlobalSigs: WasmConstExprGlobalSig[] = [];
  const allGlobals: { valType: WasmValType; mutable: boolean }[] = [];
  const declaredFuncs = new Set<number>();

  const workBudget = options.workBudget ?? { remaining: MAX_MODULE_VERIFY_WORK };
  const budgetExceeded = (offset: number | null): WasmLeafVerifyResult => ({
    ...base,
    code: "wasm-verify-budget",
    message: `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded`,
    offset,
    violatedInvariant: "capacity",
    oracle: oracleInfo,
  });
  if (workBudget.remaining < 0) return budgetExceeded(null);

  for (let i = 0; i < mod.imports.length; i++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) {
      return budgetExceeded(null);
    }
    const imp = mod.imports[i]!;
    const impFt = imp.desc.kind === "func" ? (mod.types[imp.desc.typeIndex] ?? null) : null;
    const impCheck = validateWasmImportForProfile(
      imp,
      impFt,
      profile,
      hostImports,
      allowUnboundedMemory,
      wasiGrants,
    );
    const impKey = imp.module + "." + imp.name;
    let isAllowedForeign = false;
    if (impCheck.ok === false) {
      if (patchMode && allowedImportSet.has(impKey)) {
        isAllowedForeign = true;
      } else {
        return {
          ...base,
          code: impCheck.code,
          message: impCheck.message,
          violatedInvariant: "import-policy",
          oracle: oracleInfo,
        };
      }
    }
    if (imp.desc.kind === "func") {
      if (impFt === null) {
        return {
          ...base,
          code: "wasm-unknown-type",
          message: `import ${imp.module}.${imp.name}: unknown type index`,
          violatedInvariant: "type-safety",
          oracle: oracleInfo,
        };
      }
      const hostSpec = findBrowserHostImport(hostImports, imp.module, imp.name);
      if (hostSpec !== null) {
        if (hostSpec.reentry === "may_reenter") {
          return {
            ...base,
            code: "host-import-reentry-disallowed",
            message: `browser host import ${hostSpec.module}.${hostSpec.name} declares reentry: "may_reenter", which violates acyclic verification`,
            violatedInvariant: "acyclic-calls",
            oracle: oracleInfo,
          };
        }
        if (hostSpec.tableEffect === "write") {
          hasHostTableWriter = true;
        }
        usedBrowserHosts.push(hostSpec);
      }
      allFuncTypes.push(impFt);
      allFuncTypeIndices.push(imp.desc.typeIndex);
      let wasiName: WasiKnownFunction | undefined = undefined;
      if (imp.module === WASI_PREVIEW1_MODULE) {
        const wasiSpec = findWasiImport(imp.name);
        if (wasiSpec !== null) {
          wasiName = wasiSpec.name;
        } else {
          const optSpec = findWasiOptInImport(imp.name);
          if (optSpec !== null) {
            wasiName = optSpec.name;
          }
        }
      }
      importedWasiNames.push(wasiName);
      importedBrowserHosts.push(hostSpec !== null ? hostSpec : undefined);
      importedForeignAllowed.push(isAllowedForeign);
      importedFuncs += 1;
    } else if (imp.desc.kind === "table") {
      const lim = imp.desc.tableType.limits;
      allTables.push({
        elemType: imp.desc.tableType.elemType,
        min: lim.min,
        max: lim.max,
        isLocal: false,
      });
    } else if (imp.desc.kind === "memory") {
      if (memories.length > 0) {
        return {
          ...base,
          code: "memory-import-alias-disallowed",
          message: `import ${imp.module}.${imp.name}: multiple imported linear memories are disallowed because host memory imports can alias; declare additional memories locally`,
          violatedInvariant: "memory-regions",
          oracle: oracleInfo,
        };
      }
      const lim = imp.desc.memoryType.limits;
      const minPages64 = safeU64Pages(lim.min, lim.minHi ?? 0);
      const maxPages64 = lim.max !== null ? safeU64Pages(lim.max, lim.maxHi ?? 0) : null;
      const memCheck = validateWasmMemoryLimits(lim, profile, false, memories.length);
      if (memCheck.ok === false) {
        const allowHostUnbounded =
          (patchMode || (allowUnboundedMemory && profile.threads !== true && options.allowBoundedMemoryGrow !== true)) &&
          lim.max === null &&
          lim.shared !== true &&
          (lim.memory64 === true) === isMemory64 &&
          minPages64 !== null &&
          minPages64 >= (patchMode && !allowUnboundedMemory ? 1 : 0) &&
          minPages64 <= profile.memory.maxPages;
        if (!allowHostUnbounded) {
          return {
            ...base,
            code: memCheck.code,
            message: memCheck.message,
            violatedInvariant: "memory-bounds",
            oracle: oracleInfo,
          };
        }
        hostMemoryUnboundedMax = true;
      }
      if (minPages64 === null || (lim.max !== null && maxPages64 === null)) {
        return {
          ...base,
          code: "memory-limit-exceeded",
          message: `imported memory page limit exceeds exact safe-u64 ceiling (${String(WASM64_SAFE_MAX_PAGES)} pages)`,
          violatedInvariant: "memory-bounds",
          oracle: oracleInfo,
        };
      }
      memories.push({
        minBytes: minPages64 * WASM_PAGE_BYTES,
        maxPages: maxPages64 !== null ? maxPages64 : (lim.memory64 === true ? WASM64_SAFE_MAX_PAGES : 65536),
        hasExplicitMax: lim.max !== null,
        canGrowExternally: true,
        isShared: lim.shared === true,
        isImported: true,
        isMemory64: lim.memory64 === true,
      });
    } else if (imp.desc.kind === "global") {
      importedGlobals.push(imp.desc.globalType);
      importedGlobalSigs.push({
        type: valTypeCode(imp.desc.globalType.valType),
        mutable: imp.desc.globalType.mutable,
      });
      allGlobals.push(imp.desc.globalType);
    }
  }

  for (let i = 0; i < mod.memories.length; i++) {
    const lim = mod.memories[i]!.limits;
    const minPages64 = safeU64Pages(lim.min, lim.minHi ?? 0);
    const maxPages64 = lim.max !== null ? safeU64Pages(lim.max, lim.maxHi ?? 0) : null;
    const memCheck = validateWasmMemoryLimits(lim, profile, false, memories.length);
    if (memCheck.ok === false) {
      const allowHostUnbounded =
        (patchMode || (allowUnboundedMemory && profile.threads !== true && options.allowBoundedMemoryGrow !== true)) &&
        lim.max === null &&
        lim.shared !== true &&
        (lim.memory64 === true) === isMemory64 &&
        minPages64 !== null &&
        minPages64 >= (patchMode && !allowUnboundedMemory ? 1 : 0) &&
        minPages64 <= profile.memory.maxPages;
      if (!allowHostUnbounded) {
        return {
          ...base,
          code: memCheck.code,
          message: memCheck.message,
          violatedInvariant: "memory-bounds",
          oracle: oracleInfo,
        };
      }
      hostMemoryUnboundedMax = true;
    }
    if (minPages64 === null || (lim.max !== null && maxPages64 === null)) {
      return {
        ...base,
        code: "memory-limit-exceeded",
        message: `memory page limit exceeds exact safe-u64 ceiling (${String(WASM64_SAFE_MAX_PAGES)} pages)`,
        violatedInvariant: "memory-bounds",
        oracle: oracleInfo,
      };
    }
    memories.push({
      minBytes: minPages64 * WASM_PAGE_BYTES,
      maxPages: maxPages64 !== null ? maxPages64 : (lim.memory64 === true ? WASM64_SAFE_MAX_PAGES : 65536),
      hasExplicitMax: lim.max !== null,
      canGrowExternally: lim.shared === true || lim.max === null || patchMode,
      isShared: lim.shared === true,
      isImported: false,
      isMemory64: lim.memory64 === true,
    });
  }

  if (memories.length > profile.memory.maxMemories) {
    return {
      ...base,
      code: "memory-multiple-disallowed",
      message: `module declares ${String(memories.length)} memories, exceeding profile ${profile.id} limit of ${String(profile.memory.maxMemories)}`,
      violatedInvariant: "memory-bounds",
      oracle: oracleInfo,
    };
  }

  const subRegionCheck = validateSubRegions(
    options.memorySubRegions,
    memories,
    isMemory64,
  );
  if (subRegionCheck.ok === false) {
    return {
      ...base,
      code: subRegionCheck.code,
      message: subRegionCheck.message,
      violatedInvariant: "memory-regions",
      oracle: oracleInfo,
    };
  }

  if (mod.functions.length !== mod.codes.length) {
    return {
      ...base,
      code: "wasm-func-code-mismatch",
      message: `function section count (${String(mod.functions.length)}) does not match code section count (${String(mod.codes.length)})`,
      violatedInvariant: "decoding",
      oracle: oracleInfo,
    };
  }

  for (let i = 0; i < mod.functions.length; i++) {
    const ft = mod.types[mod.functions[i] as number];
    if (ft === undefined) {
      return {
        ...base,
        code: "wasm-unknown-type",
        message: `function ${String(importedFuncs + i)}: unknown type index ${String(mod.functions[i])}`,
        violatedInvariant: "type-safety",
        oracle: oracleInfo,
      };
    }
    allFuncTypes.push(ft);
    allFuncTypeIndices.push(mod.functions[i] as number);
  }

  for (let i = 0; i < mod.tables.length; i++) {
    const tt = mod.tables[i]!;
    if (
      !Number.isInteger(tt.limits.min) ||
      tt.limits.min < 0 ||
      tt.limits.min > MAX_TABLE_ELEMENTS ||
      (tt.limits.max !== null && (!Number.isInteger(tt.limits.max) || tt.limits.max < 0 || tt.limits.min > tt.limits.max))
    ) {
      return {
        ...base,
        code: "wasm-table-limit-invalid",
        message: `table ${String(i)}: invalid table limits`,
        violatedInvariant: "type-safety",
        oracle: oracleInfo,
      };
    }
    allTables.push({
      elemType: tt.elemType,
      min: tt.limits.min,
      max: tt.limits.max,
      isLocal: true,
    });
  }

  for (let i = 0; i < mod.globals.length; i++) {
    const g = mod.globals[i]!;
    workBudget.remaining -= 1 + g.init.length;
    if (workBudget.remaining < 0) {
      return budgetExceeded(g.init[0]?.offset ?? null);
    }
    if (isStrictKernel && g.globalType.mutable) {
      return {
        ...base,
        code: "wasm-mutable-global-disallowed",
        message: `global ${String(i)}: mutable globals are disallowed by strict kernel profile ${profile.id}`,
        violatedInvariant: "module-policy",
        oracle: oracleInfo,
      };
    }
    if (g.globalType.valType === "v128" && !profile.simd) {
      return {
        ...base,
        code: "simd-disallowed",
        message: `global ${String(i)}: v128 global is disallowed by profile`,
        violatedInvariant: "allowlist",
        oracle: oracleInfo,
      };
    }
    const initErr = validateLeafConstExpr(
      g.init,
      valTypeCode(g.globalType.valType),
      importedGlobalSigs,
      allFuncTypes.length,
      profile.simd,
      `global ${String(i)}`,
    );
    if (initErr !== null) {
      return {
        ...base,
        code: initErr.code,
        message: initErr.message,
        offset: initErr.offset,
        bytesHex: initErr.bytesHex,
        violatedInvariant: initErr.invariant,
        oracle: oracleInfo,
      };
    }
    for (let k = 0; k < g.init.length; k++) {
      const insn = g.init[k]!;
      if (insn.opcode === 0xd2 && insn.imm.kind === "u32") {
        declaredFuncs.add(insn.imm.value);
      }
    }
    allGlobals.push(g.globalType);
  }

  const seenExports = new Set<string>();
  const exportedTables = new Set<number>();
  const exportedFuncIndices = new Set<number>();
  const tableReferencedFuncs = new Set<number>();
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (seenExports.has(exp.name)) {
      return {
        ...base,
        code: "wasm-duplicate-export",
        message: `duplicate export name "${exp.name}"`,
        violatedInvariant: "type-safety",
        oracle: oracleInfo,
      };
    }
    seenExports.add(exp.name);
    if (exp.kind === "func") {
      if (exp.index >= allFuncTypes.length) {
        return {
          ...base,
          code: "wasm-unknown-func",
          message: `export "${exp.name}": unknown func ${String(exp.index)}`,
          violatedInvariant: "type-safety",
          oracle: oracleInfo,
        };
      }
      declaredFuncs.add(exp.index);
      exportedFuncIndices.add(exp.index);
    } else if (exp.kind === "table") {
      if (exp.index >= allTables.length) {
        return {
          ...base,
          code: "wasm-unknown-table",
          message: `export "${exp.name}": unknown table ${String(exp.index)}`,
          violatedInvariant: "type-safety",
          oracle: oracleInfo,
        };
      }
      exportedTables.add(exp.index);
    } else if (exp.kind === "memory") {
      if (exp.index >= memories.length) {
        return {
          ...base,
          code: "wasm-unknown-memory",
          message: `export "${exp.name}": unknown memory ${String(exp.index)}`,
          violatedInvariant: "type-safety",
          oracle: oracleInfo,
        };
      }
      memories[exp.index]!.canGrowExternally = true;
    } else if (exp.kind === "global" && exp.index >= allGlobals.length) {
      return {
        ...base,
        code: "wasm-unknown-global",
        message: `export "${exp.name}": unknown global ${String(exp.index)}`,
        violatedInvariant: "type-safety",
        oracle: oracleInfo,
      };
    }
  }

  for (let i = 0; i < mod.elements.length; i++) {
    const el = mod.elements[i]!;
    const elType = valTypeCode(el.refType);
    if (el.mode === "active") {
      const tblIdx = el.tableIndex ?? 0;
      const tbl = allTables[tblIdx];
      if (tbl === undefined) {
        return {
          ...base,
          code: "wasm-unknown-table",
          message: `element ${String(i)}: unknown table ${String(tblIdx)}`,
          violatedInvariant: "type-safety",
          oracle: oracleInfo,
        };
      }
      if (!tbl.isLocal) {
        return {
          ...base,
          code: "table-import-disallowed",
          message: `element ${String(i)}: active element segment targets imported table ${String(tblIdx)}`,
          violatedInvariant: "allowlist",
          oracle: oracleInfo,
        };
      }
      if (valTypeCode(tbl.elemType) !== elType) {
        return {
          ...base,
          code: "wasm-type-mismatch",
          message: `element ${String(i)}: element type mismatch with table ${String(tblIdx)}`,
          violatedInvariant: "type-safety",
          oracle: oracleInfo,
        };
      }
      if (el.offsetExpr === null) {
        return {
          ...base,
          code: "wasm-invalid-const-expr",
          message: `element ${String(i)}: active element segment missing offset expression`,
          violatedInvariant: "decoding",
          oracle: oracleInfo,
        };
      }
      workBudget.remaining -= 1 + el.offsetExpr.length;
      if (workBudget.remaining < 0) {
        return budgetExceeded(null);
      }
      const offErr = validateLeafConstExpr(
        el.offsetExpr,
        VAL_I32,
        importedGlobalSigs,
        allFuncTypes.length,
        profile.simd,
        `element ${String(i)} offset`,
      );
      if (offErr !== null) {
        return {
          ...base,
          code: offErr.code,
          message: offErr.message,
          offset: offErr.offset,
          bytesHex: offErr.bytesHex,
          violatedInvariant: offErr.invariant,
          oracle: oracleInfo,
        };
      }
    }
    if (el.funcIndices !== null) {
      if (el.refType !== "funcref") {
        return {
          ...base,
          code: "wasm-type-mismatch",
          message: `element ${String(i)}: function index list requires funcref element type`,
          violatedInvariant: "type-safety",
          oracle: oracleInfo,
        };
      }
      workBudget.remaining -= el.funcIndices.length;
      if (workBudget.remaining < 0) {
        return budgetExceeded(null);
      }
      for (let j = 0; j < el.funcIndices.length; j++) {
        const fnIdx = el.funcIndices[j] as number;
        if (fnIdx >= allFuncTypes.length) {
          return {
            ...base,
            code: "wasm-unknown-func",
            message: `element ${String(i)} item ${String(j)}: unknown function index ${String(fnIdx)}`,
            violatedInvariant: "type-safety",
            oracle: oracleInfo,
          };
        }
        declaredFuncs.add(fnIdx);
        tableReferencedFuncs.add(fnIdx);
      }
    }
    if (el.initExprs !== null) {
      for (let j = 0; j < el.initExprs.length; j++) {
        const expr = el.initExprs[j]!;
        workBudget.remaining -= 1 + expr.length;
        if (workBudget.remaining < 0) {
          return budgetExceeded(null);
        }
        const itemErr = validateLeafConstExpr(
          expr,
          elType,
          importedGlobalSigs,
          allFuncTypes.length,
          profile.simd,
          `element ${String(i)} item ${String(j)}`,
        );
        if (itemErr !== null) {
          return {
            ...base,
            code: itemErr.code,
            message: itemErr.message,
            offset: itemErr.offset,
            bytesHex: itemErr.bytesHex,
            violatedInvariant: itemErr.invariant,
            oracle: oracleInfo,
          };
        }
        for (let k = 0; k < expr.length; k++) {
          const insn = expr[k]!;
          if (insn.opcode === 0xd2 && insn.imm.kind === "u32") {
            declaredFuncs.add(insn.imm.value);
            tableReferencedFuncs.add(insn.imm.value);
          }
        }
      }
    }
  }

  // Validate data count and active data segments (offset expression type + instantiation bounds).
  if (mod.dataCount !== null && mod.dataCount !== mod.data.length) {
    return {
      ...base,
      code: "wasm-data-count-mismatch",
      message: `data count section (${String(mod.dataCount)}) does not match data section count (${String(mod.data.length)})`,
      violatedInvariant: "decoding",
      oracle: oracleInfo,
    };
  }
  for (let i = 0; i < mod.data.length; i++) {
    const seg = mod.data[i]!;
    if (seg.mode !== "active") continue;
    if (seg.memoryIndex === null || seg.memoryIndex >= memories.length) {
      return {
        ...base,
        code: "wasm-unknown-memory",
        message: `data ${String(i)}: unknown memory index ${String(seg.memoryIndex)}`,
        violatedInvariant: "memory-bounds",
        oracle: oracleInfo,
      };
    }
    if (seg.offsetExpr === null) {
      return {
        ...base,
        code: "wasm-invalid-const-expr",
        message: `data ${String(i)}: active data segment missing offset expression`,
        violatedInvariant: "decoding",
        oracle: oracleInfo,
      };
    }
    workBudget.remaining -= 1 + seg.offsetExpr.length;
    if (workBudget.remaining < 0) {
      return budgetExceeded(null);
    }
    const segMem = memories[seg.memoryIndex]!;
    const segMemIs64 = segMem.isMemory64 ?? isMemory64;
    const offType = segMemIs64 ? VAL_I64 : VAL_I32;
    const offErr = validateLeafConstExpr(
      seg.offsetExpr,
      offType,
      importedGlobalSigs,
      allFuncTypes.length,
      profile.simd,
      `data ${String(i)} offset`,
    );
    if (offErr !== null) {
      return {
        ...base,
        code: offErr.code,
        message: offErr.message,
        offset: offErr.offset,
        bytesHex: offErr.bytesHex,
        violatedInvariant: offErr.invariant,
        oracle: oracleInfo,
      };
    }
    if (isStrictKernel) {
      return {
        ...base,
        code: "wasm-active-data-disallowed",
        message: `data ${String(i)}: active data segments are disallowed by strict kernel profile ${profile.id}`,
        offset: seg.offsetExpr[0]?.offset ?? null,
        bytesHex: seg.offsetExpr[0]?.bytesHex ?? null,
        violatedInvariant: "module-policy",
        oracle: oracleInfo,
      };
    }
    if (segMem.isImported === true && segMem.isShared === true) {
      return {
        ...base,
        code: "wasm-shared-active-data",
        message: `data ${String(i)}: active data segments on imported shared linear memory ${String(seg.memoryIndex)} race with running workers on re-instantiation`,
        offset: seg.offsetExpr[0]?.offset ?? null,
        bytesHex: seg.offsetExpr[0]?.bytesHex ?? null,
        violatedInvariant: "shared-instantiation",
        oracle: oracleInfo,
      };
    }
    const offInsn = seg.offsetExpr[0]!;
    if (segMemIs64) {
      const eval64 = evalWasmConstExprI64(seg.offsetExpr);
      if (eval64 === null) {
        return {
          ...base,
          code: "memory-out-of-bounds",
          message: `data ${String(i)}: active data offset must be a constant i64 within linear memory ${String(seg.memoryIndex)}`,
          offset: offInsn.offset,
          bytesHex: offInsn.bytesHex,
          violatedInvariant: "memory-bounds",
          oracle: oracleInfo,
        };
      }
      const offHi = eval64.hi >>> 0;
      const offLo = eval64.lo >>> 0;
      const off64 = offHi <= SAFE_U64_MAX_HI32 ? offHi * 4294967296 + offLo : -1;
      if (off64 < 0 || !Number.isSafeInteger(off64) || seg.dataLength > segMem.minBytes || off64 > segMem.minBytes - seg.dataLength) {
        return {
          ...base,
          code: "memory-out-of-bounds",
          message: `data ${String(i)}: active data segment [${off64 >= 0 ? String(off64) : `hi=0x${offHi.toString(16)},lo=0x${offLo.toString(16)}`}, +${String(seg.dataLength)}) exceeds linear memory ${String(seg.memoryIndex)} (${String(segMem.minBytes)} bytes)`,
          offset: offInsn.offset,
          bytesHex: offInsn.bytesHex,
          violatedInvariant: "memory-bounds",
          oracle: oracleInfo,
        };
      }
    } else {
      const off32 = evalWasmConstExprI32(seg.offsetExpr);
      if (off32 === null) {
        return {
          ...base,
          code: "memory-out-of-bounds",
          message: `data ${String(i)}: active data offset must be a constant i32 within linear memory ${String(seg.memoryIndex)}`,
          offset: offInsn.offset,
          bytesHex: offInsn.bytesHex,
          violatedInvariant: "memory-bounds",
          oracle: oracleInfo,
        };
      }
      if (seg.dataLength > segMem.minBytes || off32 > segMem.minBytes - seg.dataLength) {
        return {
          ...base,
          code: "memory-out-of-bounds",
          message: `data ${String(i)}: active data segment [${String(off32)}, +${String(seg.dataLength)}) exceeds linear memory ${String(seg.memoryIndex)} (${String(segMem.minBytes)} bytes)`,
          offset: offInsn.offset,
          bytesHex: offInsn.bytesHex,
          violatedInvariant: "memory-bounds",
          oracle: oracleInfo,
        };
      }
    }
  }
  workBudget.remaining -= mod.data.length + mod.elements.length;
  if (workBudget.remaining < 0) {
    return budgetExceeded(null);
  }
  const moduleDataBounds: WasmDataSegmentBound[] = [];
  for (let i = 0; i < mod.data.length; i++) {
    const seg = mod.data[i]!;
    moduleDataBounds.push({ mode: seg.mode, dataLength: seg.dataLength });
  }
  const moduleElemBounds: WasmElementSegmentBound[] = [];
  for (let i = 0; i < mod.elements.length; i++) {
    const el = mod.elements[i]!;
    const len = el.funcIndices !== null ? el.funcIndices.length : el.initExprs !== null ? el.initExprs.length : 0;
    moduleElemBounds.push({ mode: el.mode, refType: el.refType, length: len });
  }
  const hasModuleDataCount = mod.dataCount !== null;
  if (mod.start !== null) {
    if (isStrictKernel) {
      return {
        ...base,
        code: "wasm-start-disallowed",
        message: `start function ${String(mod.start)} is disallowed by strict kernel profile ${profile.id}`,
        violatedInvariant: "module-policy",
        oracle: oracleInfo,
      };
    }
    const startFt = allFuncTypes[mod.start];
    if (startFt === undefined) {
      return {
        ...base,
        code: "wasm-unknown-func",
        message: `start function ${String(mod.start)} out of range`,
        violatedInvariant: "type-safety",
        oracle: oracleInfo,
      };
    }
    if (startFt.params.length !== 0 || startFt.results.length !== 0) {
      return {
        ...base,
        code: "wasm-invalid-start",
        message: "start function must have type () -> ()",
        violatedInvariant: "type-safety",
        oracle: oracleInfo,
      };
    }
  }

  if (patchMode) {
    const sel = options.funcSelector!;
    let resolved = -1;
    if (typeof sel === "number") {
      resolved = sel;
    } else if (/^[0-9]+$/.test(sel)) {
      resolved = parseInt(sel, 10);
    } else {
      for (let i = 0; i < mod.exports.length; i++) {
        const exp = mod.exports[i]!;
        if (exp.kind === "func" && exp.name === sel) {
          resolved = exp.index;
          break;
        }
      }
    }
    if (resolved < importedFuncs || resolved >= importedFuncs + mod.codes.length) {
      return {
        ...base,
        code: "wasm-unknown-func",
        message: `function "${String(sel)}" is not a defined function in this module`,
        violatedInvariant: "decoding",
        oracle: oracleInfo,
      };
    }
    const targetCi = resolved - importedFuncs;
    const targetBody = mod.codes[targetCi]!;
    if (targetBody.bodySize > profile.maxSlotBytes) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: resolved },
        code: "capacity-overflow",
        message: `function ${String(resolved)} body is ${String(targetBody.bodySize)} bytes, exceeding profile ${profile.id} cap of ${String(profile.maxSlotBytes)} bytes`,
        offset: targetBody.bodyOffset,
        violatedInvariant: "capacity",
        oracle: oracleInfo,
      };
    }
    const patchCalleeMap = new Map<number, WasmCalleeSpec>();
    for (let i = 0; i < importedFuncs; i++) {
      const ft = allFuncTypes[i]!;
      patchCalleeMap.set(i, {
        index: i,
        params: ft.params,
        results: ft.results,
        calls: [],
        pure: false,
        isImport: true,
        wasiImport: importedWasiNames[i],
        allowedForeignImport: importedForeignAllowed[i] === true,
      });
    }
    const assumedCallees: number[] = [];
    if (patchCallContext !== null) {
      const seenAssumed = new Set<number>();
      for (let i = 0; i < patchCallContext.callees.length; i++) {
        const c = patchCallContext.callees[i]!;
        if (c.index === resolved) {
          return {
            ...base,
            leaf: { ...base.leaf, funcIndex: resolved },
            code: "call-cycle",
            message: `patch-mode --calls entry cannot list target function ${String(resolved)} as its own callee`,
            violatedInvariant: "acyclic-calls",
            oracle: oracleInfo,
          };
        }
        const actualFt = allFuncTypes[c.index];
        if (actualFt === undefined) {
          return {
            ...base,
            leaf: { ...base.leaf, funcIndex: resolved },
            code: "wasm-unknown-func",
            message: `patch-mode --calls entry references unknown function index ${String(c.index)}`,
            violatedInvariant: "acyclic-calls",
            oracle: oracleInfo,
          };
        }
        if (!funcTypesEqual({ params: c.params, results: c.results }, actualFt)) {
          return {
            ...base,
            leaf: { ...base.leaf, funcIndex: resolved },
            code: "wasm-type-mismatch",
            message: `patch-mode --calls entry for function ${String(c.index)} does not match module signature`,
            violatedInvariant: "type-safety",
            oracle: oracleInfo,
          };
        }
        if (c.index >= importedFuncs) {
          patchCalleeMap.set(c.index, {
            index: c.index,
            params: c.params,
            results: c.results,
            calls: c.calls,
            pure: c.pure,
          });
          if (!seenAssumed.has(c.index)) {
            seenAssumed.add(c.index);
            assumedCallees.push(c.index);
          }
        }
      }
      assumedCallees.sort((a, b) => a - b);
    }
    propagateCalleeEffects(patchCalleeMap);

    // Finding 3: enforce acyclic call graph and maxCallDepth across the replacement's own
    // direct calls plus all transitive edges declared in --calls before returning.
    const patchAdj = new Map<number, readonly number[]>();
    const targetDirectSet = new Set<number>();
    const targetDirectList: number[] = [];
    for (let i = 0; i < targetBody.insns.length; i++) {
      const ins = targetBody.insns[i]!;
      if ((ins.opcode === 0x10 || ins.opcode === 0x12) && ins.imm.kind === "u32") {
        if (!targetDirectSet.has(ins.imm.value)) {
          targetDirectSet.add(ins.imm.value);
          targetDirectList.push(ins.imm.value);
        }
      }
    }
    patchAdj.set(resolved, targetDirectList);
    patchCalleeMap.forEach((spec, idx) => {
      patchAdj.set(idx, spec.calls);
    });
    const patchDepthMemo = new Map<number, number>();
    const patchVisiting = new Set<number>();
    const checkPatchCallGraph = (node: number): { ok: true; depth: number } | { ok: false; code: string; message: string } => {
      const cached = patchDepthMemo.get(node);
      if (cached !== undefined) return { ok: true, depth: cached };
      if (patchVisiting.has(node)) {
        return {
          ok: false,
          code: "call-cycle",
          message: `patch-mode call graph contains a cycle involving function ${String(node)}`,
        };
      }
      patchVisiting.add(node);
      const edges = patchAdj.get(node) ?? [];
      let maxSub = 0;
      for (let ei = 0; ei < edges.length; ei++) {
        const next = edges[ei] as number;
        if (next < 0 || next >= allFuncTypes.length) {
          patchVisiting.delete(node);
          return {
            ok: false,
            code: "wasm-unknown-func",
            message: `patch-mode call edge references unknown function index ${String(next)}`,
          };
        }
        const sub = checkPatchCallGraph(next);
        if (!sub.ok) {
          patchVisiting.delete(node);
          return sub;
        }
        const d = 1 + sub.depth;
        if (d > maxSub) maxSub = d;
        if (d > profile.maxCallDepth) {
          patchVisiting.delete(node);
          return {
            ok: false,
            code: "call-depth-exceeded",
            message: `patch-mode call depth ${String(d)} exceeds profile ${profile.id} cap of ${String(profile.maxCallDepth)}`,
          };
        }
      }
      patchVisiting.delete(node);
      patchDepthMemo.set(node, maxSub);
      return { ok: true, depth: maxSub };
    };
    const cgRes = checkPatchCallGraph(resolved);
    if (!cgRes.ok) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: resolved },
        code: cgRes.code,
        message: cgRes.message,
        violatedInvariant: "acyclic-calls",
        oracle: oracleInfo,
      };
    }

    const targetFt = allFuncTypes[resolved]!;
    const grantPatchEntryAbi =
      entryAbiPrecondition !== null
        ? preconditionGrantsAbi(entryAbiPrecondition)
        : structBounds === null && assumeLeafAbi;
    const patchEntryPrecond: WasmEntryAbiPrecondition | null =
      entryAbiPrecondition !== null
        ? entryAbiPrecondition
        : grantPatchEntryAbi
          ? null
          : { kind: "none" };
    const patchAssumptions: WasmLeafAssumptions = {
      entryAbiGranted: grantPatchEntryAbi,
      ptrAlign: grantPatchEntryAbi ? ptrAlign : 1,
      workerOnly,
      patchMode: true,
      allowedImports: allowedImportList,
      assumedCallees,
      hostMemoryUnboundedMax,
    };
    if (structBoundAssumptions !== undefined) {
      patchAssumptions.structBounds = structBoundAssumptions;
    }
    const patchDroppedData = new Set<number>();
    const patchDroppedElem = new Set<number>();
    for (let ci = 0; ci < mod.codes.length; ci++) {
      const cb = mod.codes[ci]!;
      workBudget.remaining -= cb.insns.length + 1;
      if (workBudget.remaining < 0) {
        return budgetExceeded(cb.bodyOffset);
      }
      for (let ki = 0; ki < cb.insns.length; ki++) {
        const insn = cb.insns[ki]!;
        if (insn.opcode === 0xfc && insn.subOpcode === 9 && insn.imm.kind === "u32") {
          const dIdx = insn.imm.value;
          if (dIdx < moduleDataBounds.length && moduleDataBounds[dIdx]!.mode === "passive") {
            patchDroppedData.add(dIdx);
          }
        } else if (insn.opcode === 0xfc && insn.subOpcode === 13 && insn.imm.kind === "u32") {
          const eIdx = insn.imm.value;
          if (eIdx < moduleElemBounds.length && moduleElemBounds[eIdx]!.mode === "passive") {
            patchDroppedElem.add(eIdx);
          }
        }
      }
    }
    const res = verifyFunctionBody(
      targetBody.insns,
      targetBody.bodySize,
      targetBody.locals,
      targetFt,
      profile,
      memories,
      { selfIndex: resolved, callees: [] },
      mod.types,
      allGlobals,
      false,
      grantPatchEntryAbi,
      patchCalleeMap,
      workBudget,
      subRegionCheck.regions,
      null,
      null,
      allTables,
      allFuncTypes.length,
      declaredFuncs,
      waiverChecker,
      waivedSites,
      grantPatchEntryAbi ? ptrAlign : 1,
      workerOnly,
      patchEntryPrecond,
      options.allowBoundedMemoryGrow === true,
      features.relaxedSimd,
      features.wideArithmetic,
      structBounds,
      allowUnboundedMemory,
      options.requireReadOnlyMemory1 === true,
      moduleDataBounds,
      hasModuleDataCount,
      patchDroppedData,
      moduleElemBounds,
      patchDroppedElem,
    );
    if (res.ok === false) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: resolved },
        code: res.failure.code,
        message: res.failure.message,
        offset: res.failure.offset,
        bytesHex: res.failure.bytesHex,
        violatedInvariant: res.failure.invariant,
        oracle: oracleInfo,
        waived: waivedSites.length > 0 ? waivedSites : undefined,
        assumptions: patchAssumptions,
      };
    }
    if (res.indirectNullTrapPossible === true) {
      patchAssumptions.indirect_null_trap_possible = true;
    }
    let patchLifecycleField: WasmLifecycleGateReport | undefined = undefined;
    if (options.lifecyclePolicy !== undefined && options.lifecyclePolicy !== null) {
      const lcReport = evaluateWasmLifecycleGate(moduleBytes, options.lifecyclePolicy, {
        simd: profile.simd,
        memory64: isMemory64,
        threads: isThreads,
        features,
        profile,
        allowBoundedMemoryGrow: options.allowBoundedMemoryGrow,
        allowUnboundedMemory: options.allowUnboundedMemory,
        hostImports: options.hostImports,
        wasiGrants: wasiGrants.length > 0 ? wasiGrants : undefined,
        skipOracle,
      });
      if (!lcReport.ok) {
        const first = lcReport.violations[0];
        return {
          ...base,
          leaf: { ...base.leaf, funcIndex: resolved },
          code: first !== undefined ? first.code : "wasm-lifecycle-gate-failed",
          message: lcReport.violations.map((v) => `${v.code}: ${v.message}`).join("; "),
          violatedInvariant: "wasm-lifecycle",
          oracle: oracleInfo,
          waived: waivedSites.length > 0 ? waivedSites : undefined,
          assumptions: patchAssumptions,
          lifecycle_gate: lcReport,
        };
      }
      if (mod.start !== null && mod.start !== resolved) {
        return {
          ...base,
          leaf: { ...base.leaf, funcIndex: resolved },
          code: "wasm-unverified-start-function",
          message: `start function ${String(mod.start)} was not statically verified in patchMode (only function ${String(resolved)} was checked)`,
          violatedInvariant: "wasm-lifecycle",
          oracle: oracleInfo,
          waived: waivedSites.length > 0 ? waivedSites : undefined,
          assumptions: patchAssumptions,
          lifecycle_gate: lcReport,
        };
      }
      patchLifecycleField = lcReport;
    }

    let patchRoMem1Field: WasmRoMem1ProofOk | undefined = undefined;
    if (options.requireReadOnlyMemory1 === true) {
      const roRes = verifyDecodedWasmReadOnlyMemory1(mod, {
        memory64: isMemory64,
        hostImports,
      });
      if (!roRes.ok) {
        return {
          ...base,
          leaf: { ...base.leaf, funcIndex: resolved },
          code: roRes.code,
          message: roRes.message,
          offset: roRes.offset,
          violatedInvariant: "rodata-memory1",
          oracle: oracleInfo,
          waived: waivedSites.length > 0 ? waivedSites : undefined,
          assumptions: patchAssumptions,
        };
      }
      patchRoMem1Field = roRes;
    }

    const patchOut: WasmLeafVerifyResult = {
      ...base,
      ok: true,
      code: "verified",
      message: `verified ${isMemory64 ? "wasm64" : "wasm32"} patched function ${String(resolved)} under profile ${profile.id}`,
      leaf: { ...base.leaf, funcIndex: resolved },
      facts: res.facts,
      oracle: oracleInfo,
      waived: waivedSites.length > 0 ? waivedSites : undefined,
      assumptions: patchAssumptions,
      lifecycle_gate: patchLifecycleField,
      rodata_memory1: patchRoMem1Field,
    };
    if (wasiGrants.length > 0) patchOut.wasiGrants = wasiGrants;
    return patchOut;
  }

  // Single budgeted pass over all function bodies to detect table mutations, collect direct
  // call edges and deduplicated indirect call sites, track data.drop/elem.drop, and classify purity.
  const mutatedTables = new Set<number>();
  const referencedIndirectTables = new Set<number>();
  const grownTables = new Set<number>();
  const tableMutFlags = {
    allTablesVetoed: hasHostTableWriter,
    allTablesGrow: false,
  };
  const dataDropByCode: Set<number>[] = [];
  const elemDropByCode: Set<number>[] = [];
  const directCallsByCode: number[][] = [];
  const seenCallsByCode: Set<number>[] = [];
  const indirectSitesByCode: { tableIdx: number; typeIdx: number; offset: number }[][] = [];
  const pureByCode: boolean[] = [];
  const directWritesMemByCode: boolean[] = [];
  const hasNonAtomicMemWriteByCode: boolean[] = [];

  for (let i = 0; i < mod.codes.length; i++) {
    const body = mod.codes[i]!;
    workBudget.remaining -= body.insns.length + 1;
    if (workBudget.remaining < 0) {
      return budgetExceeded(body.bodyOffset);
    }
    const calls: number[] = [];
    const seenCalls = new Set<number>();
    const indirectSites: { tableIdx: number; typeIdx: number; offset: number }[] = [];
    const seenIndirect = new Set<string>();
    const droppedDataInBody = new Set<number>();
    const droppedElemInBody = new Set<number>();
    let pure = true;
    let directWritesMem = false;
    let hasNonAtomicMemWrite = false;
    for (let k = 0; k < body.insns.length; k++) {
      const insn = body.insns[k]!;
      recordTableMutationInsn(insn, mutatedTables, grownTables, tableMutFlags);
      if (insn.opcode === 0xfc) {
        if (insn.subOpcode === 9 && insn.imm.kind === "u32") {
          droppedDataInBody.add(insn.imm.value);
        } else if (insn.subOpcode === 13 && insn.imm.kind === "u32") {
          droppedElemInBody.add(insn.imm.value);
        }
      } else {
        const edge = callEdgesOf(insn);
        if (edge !== null && edge.kind === "direct") {
          const target = edge.target;
          if (!seenCalls.has(target)) {
            seenCalls.add(target);
            calls.push(target);
          }
        } else if (edge !== null && edge.kind === "indirect") {
          referencedIndirectTables.add(edge.tableIdx);
          const siteKey = String(edge.tableIdx) + ":" + String(edge.typeIdx);
          if (!seenIndirect.has(siteKey)) {
            seenIndirect.add(siteKey);
            indirectSites.push({
              tableIdx: edge.tableIdx,
              typeIdx: edge.typeIdx,
              offset: insn.offset,
            });
          }
        }
      }
      const isNonAtomicWrite =
        (insn.opcode >= 0x36 && insn.opcode <= 0x3e) ||
        (insn.opcode === 0xfc && (insn.subOpcode === 8 || insn.subOpcode === 10 || insn.subOpcode === 11)) ||
        (insn.opcode === 0xfd && (insn.subOpcode === 11 || (insn.subOpcode !== null && insn.subOpcode >= 88 && insn.subOpcode <= 91)));
      if (isNonAtomicWrite) {
        hasNonAtomicMemWrite = true;
      }
      const isDirectMemWrite =
        isNonAtomicWrite ||
        insn.opcode === 0x40 ||
        (insn.opcode === 0xfe && insn.subOpcode !== null && (insn.subOpcode <= 0x02 || (insn.subOpcode >= 0x17 && insn.subOpcode <= 0x4e)));
      if (isDirectMemWrite) {
        directWritesMem = true;
      }
      if (
        isDirectMemWrite ||
        insn.opcode === 0x24 ||
        insn.opcode === 0x26 ||
        (insn.opcode === 0xfc &&
          (insn.subOpcode === 9 ||
            insn.subOpcode === 12 ||
            insn.subOpcode === 13 ||
            insn.subOpcode === 14 ||
            insn.subOpcode === 15 ||
            insn.subOpcode === 17)) ||
        (insn.opcode === 0xfe && insn.subOpcode === 0x03)
      ) {
        pure = false;
      }
    }
    dataDropByCode.push(droppedDataInBody);
    elemDropByCode.push(droppedElemInBody);
    directCallsByCode.push(calls);
    seenCallsByCode.push(seenCalls);
    indirectSitesByCode.push(indirectSites);
    pureByCode.push(pure);
    directWritesMemByCode.push(directWritesMem);
    hasNonAtomicMemWriteByCode.push(hasNonAtomicMemWrite);
  }
  const allTablesGrow = tableMutFlags.allTablesGrow;

  // Only build immutable-table metadata and intern type signatures when the module actually
  // contains `call_indirect`. All work is charged to `workBudget`, table/slot counts are capped,
  // and active element segments are processed in a single pass.
  if (hasHostTableWriter) {
    tableMutFlags.allTablesVetoed = true;
    if (referencedIndirectTables.size > 0) {
      return {
        ...base,
        code: "host-import-table-mutation-disallowed",
        message: "browser host import declares table_effect: \"write\", which is incompatible with immutable-table call_indirect certification",
        violatedInvariant: "acyclic-calls",
        oracle: oracleInfo,
      };
    }
  }
  const immutableTables = new Map<number, WasmImmutableTable>();
  let moduleTypeSigIds: number[] | null = null;
  const MAX_IMMUTABLE_TABLES = 64;
  const MAX_IMMUTABLE_TABLE_SIZE = 1024;
  const MAX_TOTAL_IMMUTABLE_SLOTS = 8192;

  if (referencedIndirectTables.size > 0 && !tableMutFlags.allTablesVetoed) {
    const typeSigIds: number[] = [];
    const sigKeyToId = new Map<string, number>();
    let nextSigId = 0;
    for (let i = 0; i < mod.types.length; i++) {
      const ft = mod.types[i]!;
      workBudget.remaining -= 1 + ft.params.length + ft.results.length;
      if (workBudget.remaining < 0) {
        return budgetExceeded(0);
      }
      let key = "";
      for (let p = 0; p < ft.params.length; p++) {
        key += String(valTypeCode(ft.params[p]!)) + ",";
      }
      key += "|";
      for (let r = 0; r < ft.results.length; r++) {
        key += String(valTypeCode(ft.results[r]!)) + ",";
      }
      let id = sigKeyToId.get(key);
      if (id === undefined) {
        id = nextSigId;
        nextSigId += 1;
        sigKeyToId.set(key, id);
      }
      typeSigIds.push(id);
    }
    moduleTypeSigIds = typeSigIds;

    workBudget.remaining -= mod.imports.length + mod.exports.length + mod.tables.length + 1;
    if (workBudget.remaining < 0) {
      return budgetExceeded(0);
    }

    let importedTables = 0;
    for (let i = 0; i < mod.imports.length; i++) {
      if (mod.imports[i]!.desc.kind === "table") importedTables += 1;
    }

    const candidateSlots = new Map<number, { size: number; slots: (number | null)[] }>();
    let totalSlots = 0;
    for (let i = 0; i < mod.tables.length; i++) {
      const ti = importedTables + i;
      if (!referencedIndirectTables.has(ti)) continue;
      const tbl = mod.tables[i]!;
      if (
        tbl.elemType !== "funcref" ||
        exportedTables.has(ti) ||
        mutatedTables.has(ti) ||
        tbl.limits.max === null ||
        tbl.limits.min !== tbl.limits.max ||
        tbl.limits.min <= 0 ||
        tbl.limits.min > MAX_IMMUTABLE_TABLE_SIZE
      ) {
        continue;
      }
      const size = tbl.limits.min;
      if (candidateSlots.size + 1 > MAX_IMMUTABLE_TABLES || totalSlots + size > MAX_TOTAL_IMMUTABLE_SLOTS) {
        return budgetExceeded(0);
      }
      workBudget.remaining -= size;
      if (workBudget.remaining < 0) {
        return budgetExceeded(0);
      }
      totalSlots += size;
      const slots: (number | null)[] = [];
      for (let s = 0; s < size; s++) slots.push(null);
      candidateSlots.set(ti, { size, slots });
    }

    if (candidateSlots.size > 0) {
      // Single pass over active element segments, routed directly to candidate tables.
      for (let ei = 0; ei < mod.elements.length; ei++) {
        workBudget.remaining -= 1;
        if (workBudget.remaining < 0) {
          return budgetExceeded(0);
        }
        const elem = mod.elements[ei]!;
        if (elem.mode !== "active") continue;
        const targetTbl = elem.tableIndex ?? 0;
        const cand = candidateSlots.get(targetTbl);
        if (cand === undefined) continue;
        if (elem.refType !== "funcref" || elem.offsetExpr === null) {
          candidateSlots.delete(targetTbl);
          continue;
        }
        const offsetConst = evalWasmConstExprI32(elem.offsetExpr);
        if (offsetConst === null) {
          candidateSlots.delete(targetTbl);
          continue;
        }
        if (elem.funcIndices !== null) {
          workBudget.remaining -= elem.funcIndices.length;
          if (workBudget.remaining < 0) {
            return budgetExceeded(0);
          }
          if (offsetConst + elem.funcIndices.length > cand.size) {
            candidateSlots.delete(targetTbl);
            continue;
          }
          let okSeg = true;
          for (let j = 0; j < elem.funcIndices.length; j++) {
            const fn = elem.funcIndices[j] as number;
            if (fn < 0 || fn >= allFuncTypes.length) {
              okSeg = false;
              break;
            }
            cand.slots[offsetConst + j] = fn;
          }
          if (!okSeg) candidateSlots.delete(targetTbl);
        } else if (elem.initExprs !== null) {
          workBudget.remaining -= elem.initExprs.length;
          if (workBudget.remaining < 0) {
            return budgetExceeded(0);
          }
          if (offsetConst + elem.initExprs.length > cand.size) {
            candidateSlots.delete(targetTbl);
            continue;
          }
          let okSeg = true;
          for (let j = 0; j < elem.initExprs.length; j++) {
            const expr = elem.initExprs[j]!;
            const ev = evalWasmConstExprFuncref(expr);
            if (ev === null) {
              okSeg = false;
              break;
            }
            if (ev.kind === "null") {
              cand.slots[offsetConst + j] = null;
            } else {
              const fn = ev.funcIndex;
              if (fn < 0 || fn >= allFuncTypes.length) {
                okSeg = false;
                break;
              }
              cand.slots[offsetConst + j] = fn;
            }
          }
          if (!okSeg) candidateSlots.delete(targetTbl);
        } else {
          candidateSlots.delete(targetTbl);
        }
      }

      // Build per-slot canonical signature IDs and deduplicated target lists per signature.
      for (const [ti, cand] of candidateSlots.entries()) {
        workBudget.remaining -= cand.size + 1;
        if (workBudget.remaining < 0) {
          return budgetExceeded(0);
        }
        const slotSigIds: (number | null)[] = [];
        const targetsBySigId = new Map<number, number[]>();
        const seenBySig = new Map<number, Set<number>>();
        let hasNullSlots = false;
        for (let s = 0; s < cand.slots.length; s++) {
          const fn = cand.slots[s];
          if (fn === null || fn === undefined) {
            hasNullSlots = true;
            slotSigIds.push(null);
            continue;
          }
          const fnTypeIdx = allFuncTypeIndices[fn];
          const sigId = fnTypeIdx !== undefined ? typeSigIds[fnTypeIdx] : undefined;
          if (sigId === undefined) {
            hasNullSlots = true;
            slotSigIds.push(null);
            continue;
          }
          slotSigIds.push(sigId);
          let seen = seenBySig.get(sigId);
          let list = targetsBySigId.get(sigId);
          if (seen === undefined || list === undefined) {
            seen = new Set<number>();
            list = [];
            seenBySig.set(sigId, seen);
            targetsBySigId.set(sigId, list);
          }
          if (!seen.has(fn)) {
            seen.add(fn);
            list.push(fn);
          }
        }
        immutableTables.set(ti, {
          tableIndex: ti,
          size: cand.size,
          slots: cand.slots,
          hasNullSlots,
          slotSigIds,
          targetsBySigId,
        });
      }
    }
  }

  const calleesByIndex = new Map<number, WasmCalleeSpec>();
  const callAdj = new Map<number, number[]>();
  const internallyCalled = new Set<number>();

  for (let i = 0; i < importedFuncs; i++) {
    const ft = allFuncTypes[i]!;
    const wasiName = importedWasiNames[i];
    const browserHost = importedBrowserHosts[i];
    const isHostPure =
      browserHost !== undefined &&
      browserHost.memoryEffect === "none" &&
      browserHost.globalEffect !== "write" &&
      browserHost.tableEffect !== "write" &&
      browserHost.reentry === "none";
    calleesByIndex.set(i, {
      index: i,
      params: ft.params,
      results: ft.results,
      calls: [],
      pure: isHostPure,
      isImport: true,
      wasiImport: wasiName,
      browserHostImport: browserHost,
    });
    callAdj.set(i, []);
  }
  for (let i = 0; i < mod.codes.length; i++) {
    const fnIdx = importedFuncs + i;
    const ft = allFuncTypes[fnIdx]!;
    const calls = directCallsByCode[i]!;
    const seenCalls = seenCallsByCode[i]!;
    for (let j = 0; j < calls.length; j++) {
      internallyCalled.add(calls[j] as number);
    }
    let hasUnresolvedIndirect = false;
    const indirectSites = indirectSitesByCode[i]!;
    if (indirectSites.length > 0) {
      if (moduleTypeSigIds === null) {
        hasUnresolvedIndirect = true;
      } else {
        const seenTableSig = new Set<string>();
        for (let j = 0; j < indirectSites.length; j++) {
          const site = indirectSites[j]!;
          const immTable = immutableTables.get(site.tableIdx);
          const sigId = moduleTypeSigIds[site.typeIdx];
          if (immTable === undefined || sigId === undefined) {
            hasUnresolvedIndirect = true;
            continue;
          }
          const tsKey = String(site.tableIdx) + ":" + String(sigId);
          if (seenTableSig.has(tsKey)) continue;
          seenTableSig.add(tsKey);
          const targets = immTable.targetsBySigId.get(sigId);
          if (targets === undefined) continue;
          workBudget.remaining -= targets.length + 1;
          if (workBudget.remaining < 0) {
            return budgetExceeded(site.offset);
          }
          for (let t = 0; t < targets.length; t++) {
            const target = targets[t] as number;
            if (!seenCalls.has(target)) {
              seenCalls.add(target);
              calls.push(target);
              internallyCalled.add(target);
            }
          }
        }
      }
    }
    calleesByIndex.set(fnIdx, {
      index: fnIdx,
      params: ft.params,
      results: ft.results,
      calls,
      pure: (pureByCode[i] as boolean) && !hasUnresolvedIndirect,
      writesMemory: (directWritesMemByCode[i] as boolean) || hasUnresolvedIndirect,
    });
    callAdj.set(fnIdx, calls);
  }
  propagateCalleeEffects(calleesByIndex);

  for (let ti = 0; ti < allTables.length; ti++) {
    const tbl = allTables[ti]!;
    const fixedByLimits = tbl.max !== null && tbl.max === tbl.min;
    tbl.canGrow = !fixedByLimits && (allTablesGrow || grownTables.has(ti) || exportedTables.has(ti));
  }

  const rootCodeIndices: number[] = [];
  let selectedFuncIndex: number | null = null;
  if (options.funcSelector !== undefined && options.funcSelector !== null && options.funcSelector !== "") {
    const sel = options.funcSelector;
    const resolvedSel = resolveWasmDefinedFuncSelector(mod, sel);
    if (resolvedSel.ok === false) {
      return {
        ...base,
        code: resolvedSel.code,
        message: resolvedSel.message,
        violatedInvariant: "decoding",
        oracle: oracleInfo,
      };
    }
    selectedFuncIndex = resolvedSel.funcIndex;
    if (mod.start !== null && mod.start >= importedFuncs && mod.start < importedFuncs + mod.codes.length) {
      const startCi = mod.start - importedFuncs;
      if (startCi !== resolvedSel.codeIndex) {
        rootCodeIndices.push(startCi);
      }
    }
    rootCodeIndices.push(resolvedSel.codeIndex);
  } else {
    for (let i = 0; i < mod.codes.length; i++) {
      rootCodeIndices.push(i);
    }
  }

  if (rootCodeIndices.length === 0) {
    return {
      ...base,
      code: "empty-leaf",
      message: "module contains no defined functions to verify",
      violatedInvariant: "decoding",
      oracle: oracleInfo,
    };
  }

  // Run cheap body-capacity checks on all roots BEFORE any call-graph traversal so an
  // oversized function fails fast without scanning shared helpers.
  for (let ri = 0; ri < rootCodeIndices.length; ri++) {
    const ci = rootCodeIndices[ri] as number;
    const body = mod.codes[ci]!;
    if (body.bodySize > profile.maxSlotBytes) {
      const fnIdx = importedFuncs + ci;
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: fnIdx },
        code: "capacity-overflow",
        message: `function ${String(fnIdx)} body is ${String(body.bodySize)} bytes, exceeding profile ${profile.id} cap of ${String(profile.maxSlotBytes)} bytes`,
        offset: body.bodyOffset,
        violatedInvariant: "capacity",
        oracle: oracleInfo,
      };
    }
  }

  // Single memoized O(V + E) iterative DFS across all roots: verifies body-size capacity on
  // reachable helpers, checks acyclicity and maxCallDepth once per node via shared `depthMemo`,
  const orderedRoots: number[] = [];
  for (let ri = 0; ri < rootCodeIndices.length; ri++) {
    orderedRoots.push(importedFuncs + (rootCodeIndices[ri] as number));
  }
  const EMPTY_INDIRECT_TARGETS: readonly number[] = [];
  const resolveIndirectTargets = (typeIndex: number, tableIndex: number): readonly number[] => {
    const immTable = immutableTables.get(tableIndex);
    if (immTable === undefined || moduleTypeSigIds === null) return EMPTY_INDIRECT_TARGETS;
    const wantSigId = moduleTypeSigIds[typeIndex];
    if (wantSigId === undefined) return EMPTY_INDIRECT_TARGETS;
    const list = immTable.targetsBySigId.get(wantSigId);
    return list !== undefined ? list : EMPTY_INDIRECT_TARGETS;
  };
  const callGraphPublicEntries = new Set<number>(exportedFuncIndices);
  if (selectedFuncIndex !== null) {
    callGraphPublicEntries.add(selectedFuncIndex);
  }
  const cgRes = certifyWasmCallGraph({
    roots: orderedRoots,
    adjacency: callAdj,
    maxCallDepth: profile.maxCallDepth,
    maxLocals: profile.maxLocals,
    maxSlotBytes: profile.maxSlotBytes,
    maxControlDepth: MAX_CTRL_DEPTH,
    maxStackDepth: profile.maxStackDepth,
    importedFuncs,
    mod,
    allFuncTypes,
    exportedFuncs: callGraphPublicEntries,
    startFunc: mod.start,
    resolveIndirectTargets,
    recursion: options.recursion ?? null,
    recursionByFunc: options.recursionByFunc ?? null,
    workBudget,
  });
  if (cgRes.ok === false) {
    return {
      ...base,
      leaf: { ...base.leaf, funcIndex: cgRes.failure.funcIndex },
      code: cgRes.failure.code,
      message: cgRes.failure.message,
      offset: cgRes.failure.offset,
      bytesHex: cgRes.failure.bytesHex,
      violatedInvariant: cgRes.failure.invariant,
      oracle: oracleInfo,
    };
  }
  const orderedCodeIndices = cgRes.graph.orderedCodeIndices;
  const cyclicSccByFunc = cgRes.graph.cyclicSccByFunc;

  // Seed verified callee map with imported functions ONLY; defined helpers are added ONLY
  // after their own body verifies cleanly (callee-first post-order).
  let hasImportedSharedMemory = false;
  for (let mi = 0; mi < memories.length; mi++) {
    if (memories[mi]!.isImported === true && memories[mi]!.isShared === true) {
      hasImportedSharedMemory = true;
      break;
    }
  }
  if (mod.start !== null && hasImportedSharedMemory) {
    const startSeen = new Set<number>();
    const startQueue: number[] = [mod.start];
    while (startQueue.length > 0) {
      const fn = startQueue.pop() as number;
      if (startSeen.has(fn)) continue;
      startSeen.add(fn);
      if (fn < importedFuncs) {
        return {
          ...base,
          leaf: { ...base.leaf, funcIndex: mod.start },
          code: "wasm-shared-start-non-atomic-write",
          message: `start function ${String(mod.start)} calls imported function ${String(fn)} on imported shared linear memory`,
          violatedInvariant: "shared-instantiation",
          oracle: oracleInfo,
        };
      }
      const codeIdx = fn - importedFuncs;
      if (codeIdx >= 0 && codeIdx < hasNonAtomicMemWriteByCode.length && hasNonAtomicMemWriteByCode[codeIdx]) {
        return {
          ...base,
          leaf: { ...base.leaf, funcIndex: fn },
          code: "wasm-shared-start-non-atomic-write",
          message: `start function ${String(mod.start)} reaches non-atomic memory write in function ${String(fn)} on imported shared linear memory`,
          offset: mod.codes[codeIdx]?.bodyOffset ?? null,
          violatedInvariant: "shared-instantiation",
          oracle: oracleInfo,
        };
      }
      const edges = callAdj.get(fn);
      if (edges !== undefined) {
        for (let ei = 0; ei < edges.length; ei++) {
          startQueue.push(edges[ei] as number);
        }
      }
    }
  }
  const verifiedCalleeMap = new Map<number, WasmCalleeSpec>();
  for (let i = 0; i < importedFuncs; i++) {
    verifiedCalleeMap.set(i, calleesByIndex.get(i)!);
  }

  const combined: WasmLeafFacts = {
    bytes: 0,
    instructions: 0,
    locals: 0,
    loops: 0,
    boundedLoops: 0,
    calls: 0,
    indirectCalls: 0,
    memoryOps: 0,
    maxStackDepth: 0,
    usesSimd: false,
    writesMemory: false,
    memoryBytes: memories.length > 0 ? memories[0]!.minBytes : 0,
    maxGrowPages: 0,
  };
  let hasHostFuncrefEscape = false;
  if (!allowUnboundedMemory && resolveEffectiveAllowMemoryGrow(profile, options.allowBoundedMemoryGrow)) {
    for (let ti = 0; ti < allTables.length; ti++) {
      workBudget.remaining -= 1;
      if (workBudget.remaining < 0) return budgetExceeded(null);
      const tbl = allTables[ti]!;
      if (tbl.elemType === "funcref" && (!tbl.isLocal || exportedTables.has(ti))) {
        hasHostFuncrefEscape = true;
        break;
      }
    }
    if (!hasHostFuncrefEscape) {
      for (let gi = 0; gi < importedGlobals.length; gi++) {
        workBudget.remaining -= 1;
        if (workBudget.remaining < 0) return budgetExceeded(null);
        if (importedGlobals[gi]!.valType === "funcref") {
          hasHostFuncrefEscape = true;
          break;
        }
      }
    }
    if (!hasHostFuncrefEscape) {
      for (let ei = 0; ei < mod.exports.length; ei++) {
        workBudget.remaining -= 1;
        if (workBudget.remaining < 0) return budgetExceeded(null);
        const exp = mod.exports[ei]!;
        if (exp.kind === "global") {
          const g = allGlobals[exp.index];
          if (g !== undefined && g.valType === "funcref") {
            hasHostFuncrefEscape = true;
            break;
          }
        }
      }
    }
    if (!hasHostFuncrefEscape) {
      const checkedResultTypes = new Set<WasmFuncType>();
      for (const fnIdx of exportedFuncIndices) {
        workBudget.remaining -= 1;
        if (workBudget.remaining < 0) return budgetExceeded(null);
        const ft = allFuncTypes[fnIdx];
        if (ft === undefined || checkedResultTypes.has(ft)) continue;
        checkedResultTypes.add(ft);
        workBudget.remaining -= ft.results.length;
        if (workBudget.remaining < 0) return budgetExceeded(null);
        if (ft.results.indexOf("funcref") >= 0) {
          hasHostFuncrefEscape = true;
          break;
        }
      }
    }
    if (!hasHostFuncrefEscape) {
      const checkedParamTypes = new Set<WasmFuncType>();
      for (let fi = 0; fi < importedFuncs; fi++) {
        workBudget.remaining -= 1;
        if (workBudget.remaining < 0) return budgetExceeded(null);
        const ft = allFuncTypes[fi];
        if (ft === undefined || checkedParamTypes.has(ft)) continue;
        checkedParamTypes.add(ft);
        workBudget.remaining -= ft.params.length;
        if (workBudget.remaining < 0) return budgetExceeded(null);
        if (ft.params.indexOf("funcref") >= 0) {
          hasHostFuncrefEscape = true;
          break;
        }
      }
    }
  }
  let startGrowPages = 0;
  let maxEntryGrowPages = 0;
  let maxAnyGrowPages = 0;
  const startGrowPagesByMem = new Map<number, number>();
  const maxEntryGrowPagesByMem = new Map<number, number>();
  const maxAnyGrowPagesByMem = new Map<number, number>();

  const explicitEntryPrecondByFunc = new Map<number, WasmEntryAbiPrecondition>();
  const hasExplicitEntryPolicy = entryPreconditionsByExport !== null || entryAbiPrecondition !== null;
  if (entryPreconditionsByExport !== null) {
    for (let i = 0; i < entryPreconditionsByExport.length; i++) {
      const entry = entryPreconditionsByExport[i]!;
      let targetIdx: number | null = null;
      for (let ei = 0; ei < mod.exports.length; ei++) {
        const exp = mod.exports[ei]!;
        if (exp.kind === "func" && exp.name === entry.exportName) {
          targetIdx = exp.index;
          break;
        }
      }
      if (targetIdx === null || targetIdx < importedFuncs) {
        return {
          ...base,
          code: "contract-violation",
          message: `entry_preconditions target export "${entry.exportName}" is not a locally defined exported function`,
          offset: 0,
          violatedInvariant: "allowlist",
          oracle: oracleInfo,
        };
      }
      if (preconditionGrantsAbi(entry.precondition)) {
        if (
          internallyCalled.has(targetIdx) ||
          tableReferencedFuncs.has(targetIdx) ||
          targetIdx === mod.start
        ) {
          return {
            ...base,
            leaf: { ...base.leaf, funcIndex: targetIdx },
            code: "contract-violation",
            message: `entry_preconditions for export "${entry.exportName}" may only be granted to a non-start exported entry function that is neither internally called nor table-referenced`,
            offset: 0,
            violatedInvariant: "allowlist",
            oracle: oracleInfo,
          };
        }
      }
      if (explicitEntryPrecondByFunc.has(targetIdx)) {
        return {
          ...base,
          leaf: { ...base.leaf, funcIndex: targetIdx },
          code: "contract-violation",
          message: `multiple contract exports alias function ${String(targetIdx)} with separate entry_preconditions`,
          offset: 0,
          violatedInvariant: "allowlist",
          oracle: oracleInfo,
        };
      }
      explicitEntryPrecondByFunc.set(targetIdx, entry.precondition);
    }
  } else if (entryAbiPrecondition !== null && preconditionGrantsAbi(entryAbiPrecondition)) {
    let explicitEntryFuncIndex: number | null = null;
    if (entryExportName !== null) {
      for (let ei = 0; ei < mod.exports.length; ei++) {
        const exp = mod.exports[ei]!;
        if (exp.kind === "func" && exp.name === entryExportName) {
          explicitEntryFuncIndex = exp.index;
          break;
        }
      }
      if (explicitEntryFuncIndex === null || explicitEntryFuncIndex < importedFuncs) {
        return {
          ...base,
          code: "contract-violation",
          message: `entry_preconditions target export "${entryExportName}" is not a locally defined exported function`,
          offset: 0,
          violatedInvariant: "allowlist",
          oracle: oracleInfo,
        };
      }
    } else if (selectedFuncIndex !== null) {
      explicitEntryFuncIndex = selectedFuncIndex;
    } else if (exportedFuncIndices.size === 1) {
      for (const idx of exportedFuncIndices) explicitEntryFuncIndex = idx;
    }
    if (
      explicitEntryFuncIndex === null ||
      internallyCalled.has(explicitEntryFuncIndex) ||
      tableReferencedFuncs.has(explicitEntryFuncIndex) ||
      explicitEntryFuncIndex === mod.start
    ) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: explicitEntryFuncIndex },
        code: "contract-violation",
        message: "entry_preconditions may only be granted to a non-start exported entry function that is neither internally called nor table-referenced",
        offset: 0,
        violatedInvariant: "allowlist",
        oracle: oracleInfo,
      };
    }
    explicitEntryPrecondByFunc.set(explicitEntryFuncIndex, entryAbiPrecondition);
  }

  // Build each certified cyclic SCC's membership Set once and share it across all members of
  // that SCC, charging SCC setup to `workBudget` so large cyclic SCCs stay strictly O(N).
  const sharedCyclicSccByFunc = new Map<number, ReadonlySet<number>>();
  if (cyclicSccByFunc.size > 0) {
    const builtSccSets = new Map<readonly number[], ReadonlySet<number>>();
    for (const [memberFn, sccMembers] of cyclicSccByFunc.entries()) {
      let sharedSet = builtSccSets.get(sccMembers);
      if (sharedSet === undefined) {
        workBudget.remaining -= sccMembers.length + 1;
        if (workBudget.remaining < 0) {
          return budgetExceeded(0);
        }
        const fresh = new Set<number>();
        for (let sm = 0; sm < sccMembers.length; sm++) {
          const mFn = sccMembers[sm] as number;
          fresh.add(mFn);
          if (!verifiedCalleeMap.has(mFn)) {
            const spec = calleesByIndex.get(mFn);
            if (spec !== undefined) verifiedCalleeMap.set(mFn, spec);
          }
        }
        sharedSet = fresh;
        builtSccSets.set(sccMembers, sharedSet);
      }
      sharedCyclicSccByFunc.set(memberFn, sharedSet);
    }
  }

  if (structBounds !== null) {
    const sbTargetIdx =
      selectedFuncIndex !== null
        ? selectedFuncIndex
        : rootCodeIndices.length === 1
          ? importedFuncs + (rootCodeIndices[0] as number)
          : null;
    if (sbTargetIdx === null) {
      return {
        ...base,
        code: "invalid-struct-bounds",
        message: "struct-bounds outside --patch-mode requires a single entry function (pass --func <index|export>)",
        violatedInvariant: "memory-bounds",
        oracle: oracleInfo,
      };
    }
    if (
      internallyCalled.has(sbTargetIdx) ||
      tableReferencedFuncs.has(sbTargetIdx) ||
      sbTargetIdx === mod.start
    ) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: sbTargetIdx },
        code: "invalid-struct-bounds",
        message: `struct-bounds cannot be assumed on function ${String(sbTargetIdx)} because it has internal callers, table references, or is the start function`,
        violatedInvariant: "memory-bounds",
        oracle: oracleInfo,
      };
    }
  }

  const isUniqueStartFunc =
    mod.start !== null &&
    mod.start >= importedFuncs &&
    !exportedFuncIndices.has(mod.start) &&
    !tableReferencedFuncs.has(mod.start) &&
    !declaredFuncs.has(mod.start) &&
    !internallyCalled.has(mod.start);
  const droppedDataForStart = new Set<number>();
  const droppedDataForOther = new Set<number>();
  const droppedElemForStart = new Set<number>();
  const droppedElemForOther = new Set<number>();
  for (let i = 0; i < mod.codes.length; i++) {
    const codeFnIdx = importedFuncs + i;
    const isStartCode = isUniqueStartFunc && codeFnIdx === mod.start;
    const dSet = dataDropByCode[i]!;
    const eSet = elemDropByCode[i]!;
    if (dSet.size > 0 || eSet.size > 0) {
      workBudget.remaining -= dSet.size + eSet.size;
      if (workBudget.remaining < 0) {
        return budgetExceeded(mod.codes[i]!.bodyOffset);
      }
      dSet.forEach((dIdx) => {
        if (dIdx < moduleDataBounds.length && moduleDataBounds[dIdx]!.mode === "passive") {
          droppedDataForOther.add(dIdx);
          if (!isStartCode) droppedDataForStart.add(dIdx);
        }
      });
      eSet.forEach((eIdx) => {
        if (eIdx < moduleElemBounds.length && moduleElemBounds[eIdx]!.mode === "passive") {
          droppedElemForOther.add(eIdx);
          if (!isStartCode) droppedElemForStart.add(eIdx);
        }
      });
    }
  }
  let anyIndirectNullTrapPossible = false;

  for (let ti = 0; ti < orderedCodeIndices.length; ti++) {
    const ci = orderedCodeIndices[ti] as number;
    const body = mod.codes[ci]!;
    const fnIdx = importedFuncs + ci;
    if (body.bodySize > profile.maxSlotBytes) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: fnIdx },
        code: "capacity-overflow",
        message: `function ${String(fnIdx)} body is ${String(body.bodySize)} bytes, exceeding profile ${profile.id} cap of ${String(profile.maxSlotBytes)} bytes`,
        offset: body.bodyOffset,
        violatedInvariant: "capacity",
        oracle: oracleInfo,
      };
    }
    const ft = allFuncTypes[fnIdx]!;
    // Security Review Finding 1: when `entryAbiPrecondition` is provided (always true for catalog
    // verification), NEVER grant implied `(ptr, len <= 4096)` leaf ABI preconditions; only grant
    // the exact contract-declared `entryAbiPrecondition` on the single verified exported entry
    // function, and `{ kind: "none" }` everywhere else. Likewise, explicit `assumeLeafAbi: false`
    // disables implied entry ABI bounds on all profiles (not only threads).
    const fnEntryPrecondition: WasmEntryAbiPrecondition | null =
      hasExplicitEntryPolicy
        ? (explicitEntryPrecondByFunc.get(fnIdx) ?? { kind: "none" })
        : assumeLeafAbiOpt === false
          ? { kind: "none" }
          : null;
    const grantEntryAbi =
      fnEntryPrecondition !== null
        ? preconditionGrantsAbi(fnEntryPrecondition)
        : isThreads || isStrictKernel
          ? assumeLeafAbi &&
            !internallyCalled.has(fnIdx) &&
            !tableReferencedFuncs.has(fnIdx) &&
            fnIdx !== mod.start &&
            (selectedFuncIndex !== null
              ? fnIdx === selectedFuncIndex
              : exportedFuncIndices.size === 1 && exportedFuncIndices.has(fnIdx))
          : isMemory64
            ? !internallyCalled.has(fnIdx) &&
              !tableReferencedFuncs.has(fnIdx) &&
              fnIdx !== mod.start &&
              (selectedFuncIndex !== null
                ? fnIdx === selectedFuncIndex
                : exportedFuncIndices.size === 1 && exportedFuncIndices.has(fnIdx))
            : !internallyCalled.has(fnIdx);
    const certifiedCyclicScc = sharedCyclicSccByFunc.get(fnIdx);
    const applyStructBounds =
      structBounds !== null &&
      (selectedFuncIndex !== null
        ? fnIdx === selectedFuncIndex
        : rootCodeIndices.length === 1 && fnIdx === importedFuncs + (rootCodeIndices[0] as number))
        ? structBounds
        : null;
    const fnInitialDroppedData =
      isUniqueStartFunc && fnIdx === mod.start ? droppedDataForStart : droppedDataForOther;
    const fnInitialDroppedElem =
      isUniqueStartFunc && fnIdx === mod.start ? droppedElemForStart : droppedElemForOther;
    const res = verifyFunctionBody(
      body.insns,
      body.bodySize,
      body.locals,
      ft,
      profile,
      memories,
      certifiedCyclicScc !== undefined
        ? { selfIndex: fnIdx, callees: [], certifiedCyclicScc }
        : { selfIndex: fnIdx, callees: [] },
      mod.types,
      allGlobals,
      false,
      grantEntryAbi,
      verifiedCalleeMap,
      workBudget,
      subRegionCheck.regions,
      immutableTables,
      moduleTypeSigIds,
      allTables,
      allFuncTypes.length,
      declaredFuncs,
      waiverChecker,
      waivedSites,
      grantEntryAbi ? ptrAlign : 1,
      workerOnly,
      fnEntryPrecondition,
      options.allowBoundedMemoryGrow === true,
      features.relaxedSimd,
      features.wideArithmetic,
      applyStructBounds,
      allowUnboundedMemory,
      options.requireReadOnlyMemory1 === true,
      moduleDataBounds,
      hasModuleDataCount,
      fnInitialDroppedData,
      moduleElemBounds,
      fnInitialDroppedElem,
    );
    if (res.ok === false) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: fnIdx },
        code: res.failure.code,
        message: res.failure.message,
        offset: res.failure.offset,
        bytesHex: res.failure.bytesHex,
        violatedInvariant: res.failure.invariant,
        oracle: oracleInfo,
        waived: waivedSites.length > 0 ? waivedSites : undefined,
      };
    }
    if (res.indirectNullTrapPossible === true) {
      anyIndirectNullTrapPossible = true;
    }
    // Helper verified cleanly: propagate its proved worst-case growth summary to callers.
    const fnGrow = res.facts.maxGrowPages ?? 0;
    const fnGrowByMem: ReadonlyMap<number, number> =
      res.facts.maxGrowPagesByMem !== undefined && res.facts.maxGrowPagesByMem.size > 0
        ? res.facts.maxGrowPagesByMem
        : fnGrow > 0
          ? new Map<number, number>([[0, fnGrow]])
          : new Map<number, number>();
    const baseSpec = calleesByIndex.get(fnIdx)!;
    verifiedCalleeMap.set(fnIdx, {
      index: baseSpec.index,
      params: baseSpec.params,
      results: baseSpec.results,
      calls: baseSpec.calls,
      pure: baseSpec.pure && !res.facts.writesMemory,
      writesMemory: baseSpec.writesMemory === true || res.facts.writesMemory,
      isImport: baseSpec.isImport,
      wasiImport: baseSpec.wasiImport,
      browserHostImport: baseSpec.browserHostImport,
      maxGrowPages: fnGrow,
      ...(fnGrowByMem.size > 0 ? { maxGrowPagesByMem: fnGrowByMem } : {}),
    });
    if (mod.start !== null && fnIdx === mod.start) {
      startGrowPages = fnGrow;
      for (const [mIdx, delta] of fnGrowByMem.entries()) {
        startGrowPagesByMem.set(mIdx, delta);
      }
    }
    const isHostFuncrefEntry =
      hasHostFuncrefEscape &&
      (tableReferencedFuncs.has(fnIdx) || declaredFuncs.has(fnIdx));
    const isEntryFunc =
      selectedFuncIndex !== null
        ? fnIdx === selectedFuncIndex
        : exportedFuncIndices.has(fnIdx) || isHostFuncrefEntry;
    if (isEntryFunc) {
      if (fnGrow > maxEntryGrowPages) maxEntryGrowPages = fnGrow;
      for (const [mIdx, delta] of fnGrowByMem.entries()) {
        if (delta > (maxEntryGrowPagesByMem.get(mIdx) ?? 0)) {
          maxEntryGrowPagesByMem.set(mIdx, delta);
        }
      }
    }
    if (fnGrow > maxAnyGrowPages) {
      maxAnyGrowPages = fnGrow;
    }
    for (const [mIdx, delta] of fnGrowByMem.entries()) {
      if (delta > (maxAnyGrowPagesByMem.get(mIdx) ?? 0)) {
        maxAnyGrowPagesByMem.set(mIdx, delta);
      }
    }
    combined.bytes += res.facts.bytes;
    combined.instructions += res.facts.instructions;
    if (res.facts.locals > combined.locals) combined.locals = res.facts.locals;
    combined.loops += res.facts.loops;
    combined.boundedLoops += res.facts.boundedLoops;
    combined.calls += res.facts.calls;
    combined.indirectCalls = (combined.indirectCalls ?? 0) + (res.facts.indirectCalls ?? 0);
    combined.memoryOps += res.facts.memoryOps;
    if (res.facts.maxStackDepth > combined.maxStackDepth) combined.maxStackDepth = res.facts.maxStackDepth;
    if (res.facts.usesSimd) combined.usesSimd = true;
    if (res.facts.writesMemory) combined.writesMemory = true;
    if (res.facts.usesTailCalls) combined.usesTailCalls = true;
  }

  const hasEntryOrStart =
    selectedFuncIndex !== null ||
    exportedFuncIndices.size > 0 ||
    hasHostFuncrefEscape ||
    mod.start !== null;
  const totalModuleGrowPages = hasEntryOrStart ? startGrowPages + maxEntryGrowPages : maxAnyGrowPages;
  for (let mIdx = 0; mIdx < memories.length; mIdx++) {
    const sg = startGrowPagesByMem.get(mIdx) ?? 0;
    const eg = maxEntryGrowPagesByMem.get(mIdx) ?? 0;
    if (sg > 0 && eg > 0) {
      const m = memories[mIdx]!;
      const growRoom = m.maxPages - Math.floor(m.minBytes / WASM_PAGE_BYTES);
      if (sg + eg > growRoom) {
        return {
          ...base,
          leaf: { ...base.leaf, funcIndex: mod.start },
          code: "memory-grow-unbounded",
          message: `combined start (${String(sg)} pages) + entry (${String(eg)} pages) memory.grow on memory ${String(mIdx)} exceeds remaining capacity (${String(growRoom)} pages)`,
          violatedInvariant: "memory-bounds",
          oracle: oracleInfo,
        };
      }
    }
  }
  combined.maxGrowPages = totalModuleGrowPages;

  let raceFreedomField: "not-checked" | "verified-static-conditional" | undefined = base.race_freedom;
  let ownershipPartitionField: WasmOwnershipSpec | undefined = undefined;
  let raceFreedomAssumptionsField: readonly string[] | undefined = undefined;
  if (options.checkRaceFreedom === true || (options.ownership !== undefined && options.ownership !== null)) {
    if (options.ownership === undefined || options.ownership === null) {
      return {
        ...base,
        code: "invalid-ownership-spec",
        message: "--check-race-freedom requires --ownership <path.json>",
        violatedInvariant: "race-freedom",
        oracle: oracleInfo,
      };
    }
    const ownRes = verifyWasmThreadsOwnership(mod, options.ownership, profile, {
      codeIndices: orderedCodeIndices,
    });
    if (ownRes.ok === false) {
      return {
        ...base,
        leaf: { ...base.leaf, funcIndex: ownRes.funcIndex },
        code: ownRes.code,
        message: ownRes.message,
        offset: ownRes.offset,
        violatedInvariant: "race-freedom",
        oracle: oracleInfo,
        waived: waivedSites.length > 0 ? waivedSites : undefined,
      };
    }
    raceFreedomField = ownRes.race_freedom;
    ownershipPartitionField = ownRes.ownership_partition;
    raceFreedomAssumptionsField = ownRes.assumptions;
  }

  let lifecycleGateField: WasmLifecycleGateReport | undefined = undefined;
  if (options.lifecyclePolicy !== undefined && options.lifecyclePolicy !== null) {
    if (patchMode || orderedCodeIndices.length !== mod.codes.length) {
      return {
        ...base,
        code: "wasm-lifecycle-partial-verification",
        message: "lifecyclePolicy requires whole-module verification of every defined function (incompatible with patchMode or partial funcSelector scope)",
        violatedInvariant: "wasm-lifecycle",
        oracle: oracleInfo,
        waived: waivedSites.length > 0 ? waivedSites : undefined,
      };
    }
    const lcReport = evaluateWasmLifecycleGate(moduleBytes, options.lifecyclePolicy, {
      simd: profile.simd,
      memory64: isMemory64,
      threads: isThreads,
      features,
      profile,
      allowBoundedMemoryGrow: options.allowBoundedMemoryGrow,
      allowUnboundedMemory: options.allowUnboundedMemory,
      hostImports: options.hostImports,
      wasiGrants: wasiGrants.length > 0 ? wasiGrants : undefined,
      skipOracle,
    });
    if (!lcReport.ok) {
      const first = lcReport.violations[0];
      return {
        ...base,
        code: first !== undefined ? first.code : "wasm-lifecycle-gate-failed",
        message: lcReport.violations.map((v) => `${v.code}: ${v.message}`).join("; "),
        violatedInvariant: "wasm-lifecycle",
        oracle: oracleInfo,
        waived: waivedSites.length > 0 ? waivedSites : undefined,
        lifecycle_gate: lcReport,
      };
    }
    if (mod.start !== null) {
      const startDefIdx = mod.start - importedFuncs;
      if (startDefIdx < 0 || orderedCodeIndices.indexOf(startDefIdx) < 0) {
        return {
          ...base,
          code: "wasm-unverified-start-function",
          message: `start function ${String(mod.start)} was not statically verified in the active verification scope`,
          violatedInvariant: "wasm-lifecycle",
          oracle: oracleInfo,
          waived: waivedSites.length > 0 ? waivedSites : undefined,
          lifecycle_gate: lcReport,
        };
      }
    }
    lifecycleGateField = lcReport;
  }

  let roMem1Field: WasmRoMem1ProofOk | undefined = undefined;
  if (options.requireReadOnlyMemory1 === true) {
    const roRes = verifyDecodedWasmReadOnlyMemory1(mod, {
      memory64: isMemory64,
      hostImports,
    });
    if (!roRes.ok) {
      return {
        ...base,
        code: roRes.code,
        message: roRes.message,
        offset: roRes.offset,
        violatedInvariant: "rodata-memory1",
        oracle: oracleInfo,
        waived: waivedSites.length > 0 ? waivedSites : undefined,
      };
    }
    roMem1Field = roRes;
  }

  const finalFuncIndex =
    selectedFuncIndex !== null
      ? selectedFuncIndex
      : rootCodeIndices.length === 1
        ? importedFuncs + (rootCodeIndices[0] as number)
        : null;
  const finalMessage = `verified ${String(orderedCodeIndices.length)} ${isMemory64 ? "wasm64" : "wasm32"} function(s) under profile ${profile.id}`;

  if (
    verifyCache !== null &&
    wasmCacheKey !== null &&
    waiverChecker === null &&
    waivedSites.length === 0 &&
    usedBrowserHosts.length === 0 &&
    !anyIndirectNullTrapPossible
  ) {
    verifyCache.set(
      wasmCacheKey,
      "wasm-mod-v1",
      serializeCachedWasmPayload({
        message: finalMessage,
        funcIndex: finalFuncIndex,
        facts: combined,
        oracleUsed: oracleInfo.used,
        oracleName: oracleInfo.name,
        oracleChecked: oracleInfo.checked,
      }),
    );
  }

  let finalAssumptions: WasmLeafAssumptions | undefined = threadsAssumptions;
  if (structBoundAssumptions !== undefined || hostMemoryUnboundedMax || anyIndirectNullTrapPossible) {
    finalAssumptions = {
      entryAbiGranted: threadsAssumptions !== undefined ? threadsAssumptions.entryAbiGranted : false,
      ptrAlign: threadsAssumptions !== undefined ? threadsAssumptions.ptrAlign : 1,
      workerOnly: threadsAssumptions !== undefined ? threadsAssumptions.workerOnly : workerOnly,
      ...(structBoundAssumptions !== undefined ? { structBounds: structBoundAssumptions } : {}),
      ...(hostMemoryUnboundedMax ? { hostMemoryUnboundedMax: true } : {}),
      ...(anyIndirectNullTrapPossible ? { indirect_null_trap_possible: true as const } : {}),
    };
  }

  const finalOut: WasmLeafVerifyResult = {
    ...base,
    ok: true,
    code: "verified",
    message: finalMessage,
    leaf: {
      ...base.leaf,
      funcIndex: finalFuncIndex,
    },
    facts: combined,
    oracle: oracleInfo,
    waived: waivedSites.length > 0 ? waivedSites : undefined,
    hostImportAssumptions: usedBrowserHosts.length > 0 ? buildHostImportAssumptions(usedBrowserHosts) : undefined,
    race_freedom: raceFreedomField,
    ownership_partition: ownershipPartitionField,
    race_freedom_assumptions: raceFreedomAssumptionsField,
    lifecycle_gate: lifecycleGateField,
    rodata_memory1: roMem1Field,
  };
  if (wasiGrants.length > 0) finalOut.wasiGrants = wasiGrants;
  if (finalAssumptions !== undefined) finalOut.assumptions = finalAssumptions;
  return finalOut;
}
