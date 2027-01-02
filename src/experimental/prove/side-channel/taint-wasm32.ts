/**
 * WebAssembly (`wasm32`) constant-time and secret-erasure taint verifier.
 *
 * Operates on decoded `.wasm` modules that have already passed `verifyWasmModuleLeaf`.
 * Tracks operand-stack slots (with exact WebAssembly structured-branch stack unwinding),
 * locals, mutable globals, pointer/address provenance, and linear-memory taint using a
 * monotone two-point lattice (`0 = Public < 1 = Secret`) over the structured WebAssembly CFG.
 *
 * Parameter and return bindings are resolved through the exact same `buildWasmBindings`
 * helper used by `smt-wasm32.ts` so taint seeding and functional proving can never disagree.
 *
 * Host JIT spill slots and native CPU registers cannot be observed at the WebAssembly
 * bytecode level, so every receipt records `host_jit_erasure_unverified: true`.
 */
import { createHash } from "node:crypto";
import {
  decodeWasmModule,
  type WasmBlockType,
  type WasmDecodedCodeBody,
  type WasmDecodedModule,
  type WasmInsn,
} from "../../../wasm/decode.ts";
import type { WasmFeatureSet, WasmFuncType, WasmValType } from "../../../wasm/types.ts";
import type { ProofHints } from "../hints.ts";
import {
  buildWasmBindings,
  parseCanonicalWasmLocalIndex,
  parseWasmU32Hex,
  parseWasmU64Hex,
  resolveWasmFuncBody,
  wasmTypeToSym,
  type WasmSymType,
} from "../smt-wasm32.ts";
import type {
  RoutineSpec,
  SpecCmpOp,
  SpecExpr,
  SpecParam,
  SpecSecretClassification,
  SpecSecretEraseMemory,
  SpecSecretOutput,
  SpecSecrets,
  SpecSort,
  U65,
} from "../types.ts";
import {
  assumedCpuFeatureForWasm32Model,
  latencyTableWasm32Sha256,
  lookupWasm32Latency,
  transferTablesWasm32Sha256,
  type Wasm32CtModelId,
  type Wasm64CtModelId,
  type WasmCtModelId,
  type WasmThreadsCtModelId,
} from "./tables-wasm32.ts";
import {
  BYTES_PER_TAINT_INTERVAL,
  EMPTY_REGION_TAINT,
  UNIFORM_REGION_TAINT,
  firstUncoveredTaintedByte,
  normalizeByteIntervals,
  regionTaintAddRange,
  regionTaintEquals,
  regionTaintIsDirty,
  regionTaintJoin,
  regionTaintOverlapsRange,
  regionTaintSubtractRange,
  type ByteInterval as TaintByteInterval,
  type RegionTaintMap,
} from "./interval-map.ts";
import type {
  DeclassifiedEntry,
  SideChannelResult,
  SideChannelViolation,
  Tier2EraseObligation,
  WasmCalleeSideChannelSummary,
  WasmSideChannelCallOptions,
} from "./types.ts";

const MAX_RPO_PASSES = 64;
const MAX_WASM_STACK = 1024;
const MAX_WASM_LOCALS = 1024;
const MAX_WASM_GLOBALS = 256;
/** Per-function body byte cap for Wasm CT analysis (128 KiB to admit unrolled CT crypto kernels). */
const MAX_WASM_CT_BODY_BYTES = 131_072;
/** Aggregate lazily-allocated taint-state slot budget `(locals + globals + stack) * leaderStates`. */
const MAX_WASM_CT_STATE_SLOTS = 1_048_576;
/** Aggregate byte budget across all lazily allocated region interval taint maps (16 MiB). */
const MAX_TAINT_TOTAL_BYTES = 16 * 1024 * 1024;

// Address & parameter provenance kinds for tracking linear-memory store targets and exact span lengths.
const PROV_UNKNOWN = 0;
const PROV_PARAM_PTR = 1;
const PROV_CONST_ADDR = 2;
const PROV_PARAM_INT = 3;

const EMPTY_U8 = new Uint8Array(0);

type WasmByteBudget = {
  allocated: number;
  limit: number;
  exceeded: boolean;
};

function chargeWasmIntervalsBudget(budget: WasmByteBudget, map: RegionTaintMap): boolean {
  if (map.uniform || map.intervals.length === 0) return true;
  const bytes = map.intervals.length * BYTES_PER_TAINT_INTERVAL;
  budget.allocated += bytes;
  if (budget.allocated > budget.limit) {
    budget.exceeded = true;
    return false;
  }
  return true;
}

type WasmRegionMeta = {
  paramIdx: number;
  paramName: string;
  writable: boolean;
  fixedSpan: number | null;
  spanParam: string | null;
  spanParamIdx: number;
  fixedBase: number;
};

type WasmTaintState = {
  stack: Uint8Array;
  stackProvKind: Uint8Array;
  stackProvParam: Int16Array;
  stackProvOffLo: Uint32Array;
  stackProvOffHi: Uint32Array;
  stackLen: number;
  locals: Uint8Array;
  localProvKind: Uint8Array;
  localProvParam: Int16Array;
  localProvOffLo: Uint32Array;
  localProvOffHi: Uint32Array;
  globals: Uint8Array;
  memTaint: number;
  wroteSecretMem: number;
  unauthorizedSecretWrite: number;
  regions: Uint8Array;
  regionMaps: RegionTaintMap[];
};

function allocRegionU8(len: number, budget: WasmByteBudget): Uint8Array {
  if (len <= 0) return EMPTY_U8;
  budget.allocated += len;
  if (budget.allocated > budget.limit) {
    budget.exceeded = true;
    return EMPTY_U8;
  }
  return new Uint8Array(len);
}

function cloneRegionU8(src: Uint8Array, budget: WasmByteBudget): Uint8Array {
  if (src.length === 0) return EMPTY_U8;
  const out = allocRegionU8(src.length, budget);
  if (budget.exceeded) return EMPTY_U8;
  for (let i = 0; i < src.length; i++) out[i] = src[i] as number;
  return out;
}

function allocState(
  localCount: number,
  globalCount: number,
  regionsMeta: readonly WasmRegionMeta[],
  budget: WasmByteBudget,
): WasmTaintState {
  const stackProvParam = new Int16Array(MAX_WASM_STACK);
  stackProvParam.fill(-1);
  const localProvParam = new Int16Array(localCount);
  localProvParam.fill(-1);
  const regionMaps: RegionTaintMap[] = [];
  for (let i = 0; i < regionsMeta.length; i++) {
    regionMaps.push(EMPTY_REGION_TAINT);
  }
  return {
    stack: new Uint8Array(MAX_WASM_STACK),
    stackProvKind: new Uint8Array(MAX_WASM_STACK),
    stackProvParam,
    stackProvOffLo: new Uint32Array(MAX_WASM_STACK),
    stackProvOffHi: new Uint32Array(MAX_WASM_STACK),
    stackLen: 0,
    locals: new Uint8Array(localCount),
    localProvKind: new Uint8Array(localCount),
    localProvParam,
    localProvOffLo: new Uint32Array(localCount),
    localProvOffHi: new Uint32Array(localCount),
    globals: new Uint8Array(globalCount),
    memTaint: 0,
    wroteSecretMem: 0,
    unauthorizedSecretWrite: 0,
    regions: allocRegionU8(regionsMeta.length, budget),
    regionMaps,
  };
}

function cloneU8(src: Uint8Array): Uint8Array {
  const out = new Uint8Array(src.length);
  for (let i = 0; i < src.length; i++) out[i] = src[i] as number;
  return out;
}

function cloneI16(src: Int16Array): Int16Array {
  const out = new Int16Array(src.length);
  for (let i = 0; i < src.length; i++) out[i] = src[i] as number;
  return out;
}

function cloneU32(src: Uint32Array): Uint32Array {
  const out = new Uint32Array(src.length);
  for (let i = 0; i < src.length; i++) out[i] = src[i] as number;
  return out;
}

function cloneState(src: WasmTaintState, budget: WasmByteBudget): WasmTaintState {
  const rm: RegionTaintMap[] = [];
  for (let i = 0; i < src.regionMaps.length; i++) {
    rm.push(src.regionMaps[i] as RegionTaintMap);
  }
  return {
    stack: cloneU8(src.stack),
    stackProvKind: cloneU8(src.stackProvKind),
    stackProvParam: cloneI16(src.stackProvParam),
    stackProvOffLo: cloneU32(src.stackProvOffLo),
    stackProvOffHi: cloneU32(src.stackProvOffHi),
    stackLen: src.stackLen,
    locals: cloneU8(src.locals),
    localProvKind: cloneU8(src.localProvKind),
    localProvParam: cloneI16(src.localProvParam),
    localProvOffLo: cloneU32(src.localProvOffLo),
    localProvOffHi: cloneU32(src.localProvOffHi),
    globals: cloneU8(src.globals),
    memTaint: src.memTaint,
    wroteSecretMem: src.wroteSecretMem,
    unauthorizedSecretWrite: src.unauthorizedSecretWrite,
    regions: cloneRegionU8(src.regions, budget),
    regionMaps: rm,
  };
}

function recomputeWasmMemTaint(st: WasmTaintState): void {
  let any = st.unauthorizedSecretWrite !== 0 ? 1 : 0;
  for (let i = 0; i < st.regions.length; i++) {
    any |= st.regions[i] as number;
  }
  st.memTaint = any;
}

function joinStateInto(
  dst: WasmTaintState,
  src: WasmTaintState,
  regionsMeta: readonly WasmRegionMeta[],
  budget: WasmByteBudget,
): { ok: true; changed: boolean } | { ok: false } {
  if (dst.stackLen !== src.stackLen) return { ok: false };
  let changed = false;
  for (let i = 0; i < dst.stackLen; i++) {
    const n = (dst.stack[i] as number) | (src.stack[i] as number);
    if (n !== dst.stack[i]) { dst.stack[i] = n; changed = true; }
    const dk = dst.stackProvKind[i] as number;
    const sk = src.stackProvKind[i] as number;
    if (dk !== PROV_UNKNOWN) {
      if (
        dk !== sk ||
        (dst.stackProvParam[i] as number) !== (src.stackProvParam[i] as number) ||
        (dst.stackProvOffLo[i] as number) !== (src.stackProvOffLo[i] as number) ||
        (dst.stackProvOffHi[i] as number) !== (src.stackProvOffHi[i] as number)
      ) {
        dst.stackProvKind[i] = PROV_UNKNOWN;
        dst.stackProvParam[i] = -1;
        dst.stackProvOffLo[i] = 0;
        dst.stackProvOffHi[i] = 0;
        changed = true;
      }
    }
  }
  for (let i = 0; i < dst.locals.length; i++) {
    const n = (dst.locals[i] as number) | (src.locals[i] as number);
    if (n !== dst.locals[i]) { dst.locals[i] = n; changed = true; }
    const dk = dst.localProvKind[i] as number;
    const sk = src.localProvKind[i] as number;
    if (dk !== PROV_UNKNOWN) {
      if (
        dk !== sk ||
        (dst.localProvParam[i] as number) !== (src.localProvParam[i] as number) ||
        (dst.localProvOffLo[i] as number) !== (src.localProvOffLo[i] as number) ||
        (dst.localProvOffHi[i] as number) !== (src.localProvOffHi[i] as number)
      ) {
        dst.localProvKind[i] = PROV_UNKNOWN;
        dst.localProvParam[i] = -1;
        dst.localProvOffLo[i] = 0;
        dst.localProvOffHi[i] = 0;
        changed = true;
      }
    }
  }
  for (let i = 0; i < dst.globals.length; i++) {
    const n = (dst.globals[i] as number) | (src.globals[i] as number);
    if (n !== dst.globals[i]) { dst.globals[i] = n; changed = true; }
  }
  const nm = dst.memTaint | src.memTaint;
  if (nm !== dst.memTaint) { dst.memTaint = nm; changed = true; }
  const nw = dst.wroteSecretMem | src.wroteSecretMem;
  if (nw !== dst.wroteSecretMem) { dst.wroteSecretMem = nw; changed = true; }
  const nu = dst.unauthorizedSecretWrite | src.unauthorizedSecretWrite;
  if (nu !== dst.unauthorizedSecretWrite) { dst.unauthorizedSecretWrite = nu; changed = true; }
  for (let i = 0; i < dst.regionMaps.length; i++) {
    const dm = dst.regionMaps[i] as RegionTaintMap;
    const sm = src.regionMaps[i] as RegionTaintMap;
    if (dm === sm) continue;
    const joined = regionTaintJoin(dm, sm, (regionsMeta[i] as WasmRegionMeta).fixedSpan);
    if (!regionTaintEquals(dm, joined)) {
      if (!chargeWasmIntervalsBudget(budget, joined)) return { ok: true, changed: true };
      dst.regionMaps[i] = joined;
      dst.regions[i] = regionTaintIsDirty(joined) ? 1 : 0;
      changed = true;
    }
  }
  return { ok: true, changed };
}

function fail(
  code: string,
  insn: WasmInsn | null,
  invariant: string,
  detail: string,
  message: string,
): SideChannelViolation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    opName: insn === null ? "" : insn.mnemonic,
    violatedInvariant: invariant,
    detail,
    message,
  };
}

type BlockArity = { params: number; results: number };

function blockArity(bt: WasmBlockType, types: readonly WasmFuncType[]): BlockArity | null {
  if (bt.kind === "empty") return { params: 0, results: 0 };
  if (bt.kind === "valtype") return { params: 0, results: 1 };
  const t = types[bt.typeIndex];
  if (t === undefined) return null;
  return { params: t.params.length, results: t.results.length };
}

type CtrlFrame = {
  kind: "func" | "block" | "loop" | "if";
  startPc: number;
  elsePc: number;
  endPc: number;
  params: number;
  results: number;
  stackBase: number;
};

type BranchEdge = {
  targetPc: number;
  arity: number;
  targetBase: number;
  isReturn: boolean;
};

type WasmCfg = {
  branchEdges: BranchEdge[][];
  ifElsePc: Int32Array;
  ifEndPc: Int32Array;
  elseEndPc: Int32Array;
  funcEndPc: number;
  funcResultCount: number;
};

function opStackArity(mnemonic: string): { pops: number; pushes: number } | null {
  if (mnemonic === "atomic.fence") return { pops: 0, pushes: 0 };
  if (mnemonic === "memory.atomic.notify") return { pops: 2, pushes: 1 };
  if (mnemonic === "memory.atomic.wait32" || mnemonic === "memory.atomic.wait64") return { pops: 3, pushes: 1 };
  if (mnemonic.indexOf(".atomic.load") >= 0) return { pops: 1, pushes: 1 };
  if (mnemonic.indexOf(".atomic.store") >= 0) return { pops: 2, pushes: 0 };
  if (mnemonic.indexOf(".cmpxchg") >= 0) return { pops: 3, pushes: 1 };
  if (mnemonic.indexOf(".atomic.rmw") >= 0) return { pops: 2, pushes: 1 };
  switch (mnemonic) {
    case "nop":
    case "block":
    case "loop":
    case "else":
    case "end":
    case "br":
    case "return":
      return { pops: 0, pushes: 0 };
    case "if":
    case "br_if":
    case "br_table":
    case "drop":
    case "local.set":
    case "global.set":
      return { pops: 1, pushes: 0 };
    case "local.get":
    case "global.get":
    case "i32.const":
    case "i64.const":
    case "f32.const":
    case "f64.const":
    case "v128.const":
    case "memory.size":
      return { pops: 0, pushes: 1 };
    case "local.tee":
    case "memory.grow":
    case "i32.eqz":
    case "i64.eqz":
    case "i32.clz":
    case "i32.ctz":
    case "i32.popcnt":
    case "i64.clz":
    case "i64.ctz":
    case "i64.popcnt":
    case "i32.wrap_i64":
    case "i64.extend_i32_s":
    case "i64.extend_i32_u":
    case "i32.extend8_s":
    case "i32.extend16_s":
    case "i64.extend8_s":
    case "i64.extend16_s":
    case "i64.extend32_s":
    case "f32.sqrt":
    case "f64.sqrt":
    case "v128.not":
    case "v128.any_true":
    case "i8x16.splat":
    case "i16x8.splat":
    case "i32x4.splat":
    case "i64x2.splat":
    case "i8x16.bitmask":
      return { pops: 1, pushes: 1 };
    case "select":
    case "select_t":
    case "v128.bitselect":
      return { pops: 3, pushes: 1 };
    case "memory.copy":
    case "memory.fill":
      return { pops: 3, pushes: 0 };
    case "i32.load":
    case "i64.load":
    case "f32.load":
    case "f64.load":
    case "i32.load8_s":
    case "i32.load8_u":
    case "i32.load16_s":
    case "i32.load16_u":
    case "i64.load8_s":
    case "i64.load8_u":
    case "i64.load16_s":
    case "i64.load16_u":
    case "i64.load32_s":
    case "i64.load32_u":
    case "v128.load":
      return { pops: 1, pushes: 1 };
    case "i32.store":
    case "i64.store":
    case "f32.store":
    case "f64.store":
    case "i32.store8":
    case "i32.store16":
    case "i64.store8":
    case "i64.store16":
    case "i64.store32":
    case "v128.store":
      return { pops: 2, pushes: 0 };
    case "i32.eq": case "i32.ne": case "i32.lt_s": case "i32.lt_u":
    case "i32.gt_s": case "i32.gt_u": case "i32.le_s": case "i32.le_u":
    case "i32.ge_s": case "i32.ge_u":
    case "i32.add": case "i32.sub": case "i32.mul": case "i32.and":
    case "i32.or": case "i32.xor": case "i32.shl": case "i32.shr_s":
    case "i32.shr_u": case "i32.rotl": case "i32.rotr":
    case "i32.div_s": case "i32.div_u": case "i32.rem_s": case "i32.rem_u":
    case "i64.eq": case "i64.ne": case "i64.lt_s": case "i64.lt_u":
    case "i64.gt_s": case "i64.gt_u": case "i64.le_s": case "i64.le_u":
    case "i64.ge_s": case "i64.ge_u":
    case "i64.add": case "i64.sub": case "i64.mul": case "i64.and":
    case "i64.or": case "i64.xor": case "i64.shl": case "i64.shr_s":
    case "i64.shr_u": case "i64.rotl": case "i64.rotr":
    case "i64.div_s": case "i64.div_u": case "i64.rem_s": case "i64.rem_u":
    case "f32.add": case "f32.sub": case "f32.mul": case "f32.div":
    case "f32.min": case "f32.max": case "f32.eq": case "f32.ne":
    case "f32.lt": case "f32.gt": case "f32.le": case "f32.ge":
    case "f64.add": case "f64.sub": case "f64.mul": case "f64.div":
    case "f64.min": case "f64.max": case "f64.eq": case "f64.ne":
    case "f64.lt": case "f64.gt": case "f64.le": case "f64.ge":
    case "v128.and": case "v128.andnot": case "v128.or": case "v128.xor":
    case "i8x16.eq": case "i8x16.ne": case "i8x16.add": case "i8x16.sub":
    case "i8x16.swizzle": case "i8x16.shuffle":
    case "i8x16.shl": case "i8x16.shr_s": case "i8x16.shr_u":
    case "i16x8.add": case "i16x8.sub":
    case "i16x8.shl": case "i16x8.shr_s": case "i16x8.shr_u":
    case "i32x4.add": case "i32x4.sub": case "i32x4.mul":
    case "i32x4.shl": case "i32x4.shr_s": case "i32x4.shr_u":
    case "i64x2.add": case "i64x2.sub":
    case "i64x2.shl": case "i64x2.shr_s": case "i64x2.shr_u":
      return { pops: 2, pushes: 1 };
    default:
      return null;
  }
}

function hashU32Le(h: ReturnType<typeof createHash>, v: number): void {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v >>> 0, 0);
  h.update(b);
}

type WasmCalleeClosureAnalysis = {
  sha256: string;
  hasCycle: boolean;
};

/**
 * Traverses the transitive direct-call closure (`call` / `return_call`) starting at `rootFuncIdx`,
 * detecting bytecode call cycles (including cycles back to `callerFuncIndex` when >= 0) and
 * computing a canonical SHA-256 digest over `importedFuncCount`, `rootFuncIdx`, every reachable
 * defined function's index, type signature, and raw code body bytes, every global read by the
 * closure (including immutable global initializers and any globals transitively read by those
 * init expressions), plus any external/indirect call references.
 */
function analyzeWasmCalleeClosure(
  moduleBytes: readonly number[],
  mod: WasmDecodedModule,
  importedFuncCount: number,
  rootFuncIdx: number,
  callerFuncIndex: number,
): WasmCalleeClosureAnalysis {
  const reachable: number[] = [];
  const externalRefs = new Set<string>();
  const color = new Map<number, number>(); // 1 = active on DFS stack, 2 = finished
  let hasCycle = callerFuncIndex >= 0 && rootFuncIdx === callerFuncIndex;

  const collectDirectEdges = (fIdx: number): number[] => {
    const defIdx = fIdx - importedFuncCount;
    if (defIdx < 0 || defIdx >= mod.codes.length) return [];
    const body = mod.codes[defIdx] as WasmDecodedCodeBody;
    const targets: number[] = [];
    const seenEdge = new Set<number>();
    for (let i = 0; i < body.insns.length; i++) {
      const ins = body.insns[i] as WasmInsn;
      const m = ins.mnemonic;
      if ((m === "call" || m === "return_call") && ins.imm.kind === "u32") {
        const tgt = ins.imm.value;
        if (tgt < importedFuncCount || tgt - importedFuncCount >= mod.codes.length) {
          externalRefs.add(m + ":" + String(tgt));
        } else if (!seenEdge.has(tgt)) {
          seenEdge.add(tgt);
          targets.push(tgt);
        }
      } else if (m === "call_indirect" || m === "return_call_indirect") {
        externalRefs.add(m);
      }
    }
    return targets;
  };

  const stackNode: number[] = [];
  const stackEdges: number[][] = [];
  const stackPos: number[] = [];
  if (rootFuncIdx >= importedFuncCount && rootFuncIdx - importedFuncCount < mod.codes.length) {
    color.set(rootFuncIdx, 1);
    reachable.push(rootFuncIdx);
    stackNode.push(rootFuncIdx);
    stackEdges.push(collectDirectEdges(rootFuncIdx));
    stackPos.push(0);
  } else {
    externalRefs.add("root:" + String(rootFuncIdx));
  }

  while (stackNode.length > 0) {
    const top = stackNode.length - 1;
    const u = stackNode[top] as number;
    const edges = stackEdges[top] as number[];
    const pos = stackPos[top] as number;
    if (pos < edges.length) {
      stackPos[top] = pos + 1;
      const v = edges[pos] as number;
      if ((callerFuncIndex >= 0 && v === callerFuncIndex) || color.get(v) === 1) {
        hasCycle = true;
      }
      if (color.get(v) === undefined) {
        color.set(v, 1);
        reachable.push(v);
        stackNode.push(v);
        stackEdges.push(collectDirectEdges(v));
        stackPos.push(0);
      }
    } else {
      color.set(u, 2);
      stackNode.pop();
      stackEdges.pop();
      stackPos.pop();
    }
  }

  const importedGlobals: { readonly module: string; readonly name: string; readonly valType: string; readonly mutable: boolean }[] = [];
  for (let i = 0; i < mod.imports.length; i++) {
    const im = mod.imports[i] as (typeof mod.imports)[number];
    if (im.desc.kind === "global") {
      importedGlobals.push({
        module: im.module,
        name: im.name,
        valType: String(im.desc.globalType.valType),
        mutable: im.desc.globalType.mutable,
      });
    }
  }
  const importedGlobalCount = importedGlobals.length;

  const readGlobalsSet = new Set<number>();
  const globalWorklist: number[] = [];
  const enqueueGlobal = (gIdx: number): void => {
    if (!readGlobalsSet.has(gIdx)) {
      readGlobalsSet.add(gIdx);
      globalWorklist.push(gIdx);
    }
  };

  reachable.sort((a, b) => a - b);
  const h = createHash("sha256");
  h.update("zerolang-wasm-callee-closure-v2\0");
  hashU32Le(h, importedFuncCount);
  hashU32Le(h, rootFuncIdx);
  hashU32Le(h, reachable.length);
  for (let i = 0; i < reachable.length; i++) {
    const fIdx = reachable[i] as number;
    const defIdx = fIdx - importedFuncCount;
    const body = mod.codes[defIdx] as WasmDecodedCodeBody;
    const ft = resolveWasmFuncTypeByIndex(mod, importedFuncCount, fIdx);
    hashU32Le(h, fIdx);
    if (ft !== null) {
      hashU32Le(h, ft.params.length);
      for (let p = 0; p < ft.params.length; p++) {
        h.update(String(ft.params[p]) + "\0");
      }
      hashU32Le(h, ft.results.length);
      for (let r = 0; r < ft.results.length; r++) {
        h.update(String(ft.results[r]) + "\0");
      }
    } else {
      hashU32Le(h, 0xffffffff);
    }
    hashU32Le(h, body.bodySize);
    const buf = Buffer.alloc(body.bodySize);
    for (let k = 0; k < body.bodySize; k++) {
      buf[k] = (moduleBytes[body.bodyOffset + k] as number) & 0xff;
    }
    h.update(buf);
    for (let j = 0; j < body.insns.length; j++) {
      const ins = body.insns[j] as WasmInsn;
      if (ins.mnemonic === "global.get" && ins.imm.kind === "u32") {
        enqueueGlobal(ins.imm.value);
      }
    }
  }
  // Follow any `global.get` inside immutable defined global initializers (extended const exprs).
  let gHead = 0;
  while (gHead < globalWorklist.length) {
    const gIdx = globalWorklist[gHead] as number;
    gHead += 1;
    const defGIdx = gIdx - importedGlobalCount;
    if (defGIdx >= 0 && defGIdx < mod.globals.length) {
      const g = mod.globals[defGIdx] as (typeof mod.globals)[number];
      if (!g.globalType.mutable) {
        for (let k = 0; k < g.init.length; k++) {
          const initIns = g.init[k] as WasmInsn;
          if (initIns.mnemonic === "global.get" && initIns.imm.kind === "u32") {
            enqueueGlobal(initIns.imm.value);
          }
        }
      }
    }
  }
  const readGlobalsSorted = Array.from(readGlobalsSet).sort((a, b) => a - b);
  hashU32Le(h, readGlobalsSorted.length);
  for (let i = 0; i < readGlobalsSorted.length; i++) {
    const gIdx = readGlobalsSorted[i] as number;
    hashU32Le(h, gIdx);
    if (gIdx >= 0 && gIdx < importedGlobalCount) {
      const ig = importedGlobals[gIdx]!;
      h.update((ig.mutable ? "imp-mut" : "imp-imm") + "\0");
      h.update(ig.module + "\0");
      h.update(ig.name + "\0");
      h.update(ig.valType + "\0");
    } else {
      const defGIdx = gIdx - importedGlobalCount;
      if (defGIdx >= 0 && defGIdx < mod.globals.length) {
        const g = mod.globals[defGIdx] as (typeof mod.globals)[number];
        if (!g.globalType.mutable) {
          h.update("def-imm\0");
          h.update(String(g.globalType.valType) + "\0");
          hashU32Le(h, g.init.length);
          for (let k = 0; k < g.init.length; k++) {
            const initIns = g.init[k] as WasmInsn;
            const len = initIns.length;
            const off = initIns.offset;
            const safeLen = off >= 0 && len >= 0 && off + len <= moduleBytes.length ? len : 0;
            hashU32Le(h, safeLen);
            if (safeLen > 0) {
              const initBuf = Buffer.alloc(safeLen);
              for (let b = 0; b < safeLen; b++) {
                initBuf[b] = (moduleBytes[off + b] as number) & 0xff;
              }
              h.update(initBuf);
            }
          }
        } else {
          h.update("def-mut\0");
          h.update(String(g.globalType.valType) + "\0");
        }
      } else {
        h.update("oob\0");
      }
    }
  }
  const extSorted = Array.from(externalRefs).sort();
  hashU32Le(h, extSorted.length);
  for (let i = 0; i < extSorted.length; i++) {
    h.update((extSorted[i] as string) + "\0");
  }
  return {
    sha256: "sha256:" + h.digest("hex"),
    hasCycle,
  };
}

/**
 * Computes the canonical `"sha256:..."` digest of a defined WebAssembly function's transitive
 * callee closure (its own type signature and code body plus every transitively reachable callee)
 * for pinning `WasmCalleeSideChannelSummary.bodySha256` / `closureSha256`.
 */
export function wasmFuncClosureSha256(
  moduleBytes: readonly number[],
  funcSelector: string,
  options?: { memory64?: boolean; threads?: boolean; features?: WasmFeatureSet },
): string | null {
  const decoded = decodeWasmModule(moduleBytes, {
    simd: true,
    memory64: options?.memory64 === true,
    threads: options?.threads === true,
    features: options?.features,
  });
  if (!decoded.ok) return null;
  const resolved = resolveWasmFuncBody(decoded.module, funcSelector);
  if (!resolved.ok) return null;
  const importedFuncCount = countImportedFuncs(decoded.module);
  return analyzeWasmCalleeClosure(moduleBytes, decoded.module, importedFuncCount, resolved.funcIndex, -1).sha256;
}

/**
 * Computes the canonical transitive-closure `"sha256:..."` digest of a defined WebAssembly
 * function for pinning `WasmCalleeSideChannelSummary.bodySha256`.
 */
export function wasmFuncBodySha256(
  moduleBytes: readonly number[],
  funcSelector: string,
  options?: { memory64?: boolean; threads?: boolean; features?: WasmFeatureSet },
): string | null {
  return wasmFuncClosureSha256(moduleBytes, funcSelector, options);
}

function countImportedFuncs(mod: WasmDecodedModule): number {
  let n = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if ((mod.imports[i] as (typeof mod.imports)[number]).desc.kind === "func") n += 1;
  }
  return n;
}

function resolveWasmFuncTypeByIndex(mod: WasmDecodedModule, importedFuncCount: number, funcIdx: number): WasmFuncType | null {
  if (funcIdx < 0) return null;
  if (funcIdx < importedFuncCount) {
    let seen = 0;
    for (let i = 0; i < mod.imports.length; i++) {
      const im = mod.imports[i] as (typeof mod.imports)[number];
      if (im.desc.kind === "func") {
        if (seen === funcIdx) return mod.types[im.desc.typeIndex] ?? null;
        seen += 1;
      }
    }
    return null;
  }
  const defIdx = funcIdx - importedFuncCount;
  if (defIdx < 0 || defIdx >= mod.functions.length) return null;
  const typeIdx = mod.functions[defIdx] as number;
  return mod.types[typeIdx] ?? null;
}

function buildWasmCfg(
  insns: readonly WasmInsn[],
  funcType: WasmFuncType,
  mod: WasmDecodedModule,
  importedFuncCount: number,
): WasmCfg | null {
  const types = mod.types;
  const n = insns.length;
  if (n === 0) return null;
  const ifElsePc = new Int32Array(n).fill(-1);
  const ifEndPc = new Int32Array(n).fill(-1);
  const elseEndPc = new Int32Array(n).fill(-1);

  // Pass 1: match structured control-flow frames AND compute exact WebAssembly entry stackBase.
  const open: CtrlFrame[] = [
    { kind: "func", startPc: -1, elsePc: -1, endPc: n - 1, params: 0, results: funcType.results.length, stackBase: 0 },
  ];
  const frameAtPc: CtrlFrame[][] = [];
  for (let i = 0; i < n; i++) frameAtPc.push([]);

  let curHeight = 0;
  let polymorphic = false;

  for (let pc = 0; pc < n; pc++) {
    const ins = insns[pc] as WasmInsn;
    const snap: CtrlFrame[] = [];
    for (let k = 0; k < open.length; k++) snap.push(open[k] as CtrlFrame);
    frameAtPc[pc] = snap;

    const m = ins.mnemonic;
    if (m === "block" || m === "loop" || m === "if") {
      if (ins.imm.kind !== "blocktype") return null;
      const ar = blockArity(ins.imm.blockType, types);
      if (ar === null) return null;
      if (m === "if" && !polymorphic) {
        if (curHeight < 1) return null;
        curHeight -= 1;
      }
      const top = open[open.length - 1] as CtrlFrame;
      const base = polymorphic ? top.stackBase : curHeight - ar.params;
      if (base < 0) return null;
      const kind = m === "block" ? "block" : m === "loop" ? "loop" : "if";
      open.push({ kind, startPc: pc, elsePc: -1, endPc: -1, params: ar.params, results: ar.results, stackBase: base });
      if (!polymorphic) curHeight = base + ar.params;
    } else if (m === "else") {
      if (open.length < 2) return null;
      const top = open[open.length - 1] as CtrlFrame;
      if (top.kind !== "if" || top.elsePc >= 0) return null;
      top.elsePc = pc;
      ifElsePc[top.startPc] = pc;
      curHeight = top.stackBase + top.params;
      polymorphic = false;
    } else if (m === "end") {
      if (open.length === 0) return null;
      const top = open.pop() as CtrlFrame;
      top.endPc = pc;
      if (top.kind === "if") {
        ifEndPc[top.startPc] = pc;
        if (top.elsePc >= 0) elseEndPc[top.elsePc] = pc;
      }
      curHeight = top.stackBase + top.results;
      polymorphic = false;
    } else if (
      m === "br" ||
      m === "br_table" ||
      m === "return" ||
      m === "return_call" ||
      m === "return_call_indirect" ||
      m === "unreachable"
    ) {
      polymorphic = true;
    } else if (!polymorphic) {
      if (m === "call") {
        if (ins.imm.kind !== "u32") return null;
        const ct = resolveWasmFuncTypeByIndex(mod, importedFuncCount, ins.imm.value);
        if (ct === null || curHeight < ct.params.length) return null;
        curHeight = curHeight - ct.params.length + ct.results.length;
      } else if (m === "call_indirect") {
        if (ins.imm.kind !== "call_indirect") return null;
        const ct = types[ins.imm.typeIndex];
        if (ct === undefined || curHeight < ct.params.length + 1) return null;
        curHeight = curHeight - (ct.params.length + 1) + ct.results.length;
      } else {
        const ar = opStackArity(m);
        if (ar !== null) {
          if (curHeight < ar.pops) return null;
          curHeight = curHeight - ar.pops + ar.pushes;
        }
      }
    }
  }
  if (open.length !== 0) return null;

  // Pass 2: build branch target lists with exact targetBase and arity for stack unwinding.
  const branchEdges: BranchEdge[][] = [];
  for (let pc = 0; pc < n; pc++) {
    const ins = insns[pc] as WasmInsn;
    const edges: BranchEdge[] = [];
    const stack = frameAtPc[pc] as CtrlFrame[];
    const resolveDepth = (depth: number): BranchEdge | null => {
      const idx = stack.length - 1 - depth;
      if (idx < 0 || idx >= stack.length) return null;
      const frame = stack[idx] as CtrlFrame;
      if (frame.kind === "func") {
        return { targetPc: frame.endPc, arity: frame.results, targetBase: 0, isReturn: true };
      }
      if (frame.kind === "loop") {
        return { targetPc: frame.startPc + 1, arity: frame.params, targetBase: frame.stackBase, isReturn: false };
      }
      return { targetPc: frame.endPc + 1, arity: frame.results, targetBase: frame.stackBase, isReturn: false };
    };
    if (ins.mnemonic === "br" || ins.mnemonic === "br_if") {
      if (ins.imm.kind !== "u32") return null;
      const e = resolveDepth(ins.imm.value);
      if (e === null) return null;
      edges.push(e);
    } else if (ins.mnemonic === "br_table") {
      if (ins.imm.kind !== "br_table") return null;
      for (let t = 0; t < ins.imm.targets.length; t++) {
        const e = resolveDepth(ins.imm.targets[t] as number);
        if (e === null) return null;
        edges.push(e);
      }
      const def = resolveDepth(ins.imm.defaultTarget);
      if (def === null) return null;
      edges.push(def);
    }
    branchEdges.push(edges);
  }

  return { branchEdges, ifElsePc, ifEndPc, elseEndPc, funcEndPc: n - 1, funcResultCount: funcType.results.length };
}

function isLoadMnemonic(m: string): boolean {
  return m.indexOf(".load") >= 0;
}

function isStoreMnemonic(m: string): boolean {
  return m.indexOf(".store") >= 0;
}

function storeWidthBytes(m: string): number {
  if (m === "i32.store8" || m === "i64.store8" || m === "i32.atomic.store8" || m === "i64.atomic.store8" || m.indexOf(".atomic.rmw8.") >= 0) return 1;
  if (m === "i32.store16" || m === "i64.store16" || m === "i32.atomic.store16" || m === "i64.atomic.store16" || m.indexOf(".atomic.rmw16.") >= 0) return 2;
  if (m === "i32.store" || m === "f32.store" || m === "i64.store32" || m === "i32.atomic.store" || m === "i64.atomic.store32" || m.indexOf(".atomic.rmw32.") >= 0 || m.startsWith("i32.atomic.rmw.")) return 4;
  if (m === "i64.store" || m === "f64.store" || m === "i64.atomic.store" || m.startsWith("i64.atomic.rmw.")) return 8;
  if (m === "v128.store") return 16;
  return 0;
}

type ByteInterval = { start: number; end: number };

function rangeCoveredBySpans(
  paramName: string,
  spanParam: string | null,
  fixedSpan: number | null,
  start: number,
  end: number,
  outputs: readonly SpecSecretOutput[],
  erases: readonly SpecSecretEraseMemory[],
): boolean {
  if (start < 0 || end <= start) return false;
  if (fixedSpan !== null && end > fixedSpan) return false;
  const intervals: ByteInterval[] = [];
  for (let i = 0; i < outputs.length; i++) {
    const o = outputs[i] as SpecSecretOutput;
    if (o.ptr !== paramName) continue;
    if (o.offBytes.kind === "const" && o.lenBytes.kind === "const") {
      const s = o.offBytes.value;
      const e = s + o.lenBytes.value;
      if (s < e) intervals.push({ start: s, end: e });
    } else if (
      spanParam !== null &&
      fixedSpan === null &&
      o.offBytes.kind === "const" && o.offBytes.value === 0 &&
      o.lenBytes.kind === "param" && o.lenBytes.name === spanParam
    ) {
      // Dynamic full-span output requires verified bounds (only constant spans authorize exact static writes here)
      return false;
    }
  }
  for (let i = 0; i < erases.length; i++) {
    const e = erases[i] as SpecSecretEraseMemory;
    if (e.ptr !== paramName) continue;
    if (e.offBytes.kind === "const" && e.lenBytes.kind === "const") {
      const s = e.offBytes.value;
      const en = s + e.lenBytes.value;
      if (s < en) intervals.push({ start: s, end: en });
    }
  }
  if (intervals.length === 0) return false;
  for (let i = 1; i < intervals.length; i++) {
    const cur = intervals[i] as ByteInterval;
    let j = i - 1;
    while (j >= 0 && (intervals[j] as ByteInterval).start > cur.start) {
      intervals[j + 1] = intervals[j] as ByteInterval;
      j -= 1;
    }
    intervals[j + 1] = cur;
  }
  let reach = start;
  for (let i = 0; i < intervals.length; i++) {
    const iv = intervals[i] as ByteInterval;
    if (iv.end <= start) continue;
    if (iv.start > reach) return false;
    if (iv.end > reach) reach = iv.end;
    if (reach >= end) return true;
  }
  return reach >= end;
}

function writableParamCovered(
  param: SpecParam & { kind: "ptr" },
  outputs: readonly SpecSecretOutput[],
  erases: readonly SpecSecretEraseMemory[],
): boolean {
  // Refuse conflicting dual span declarations fail-closed and follow canonical `spanExpr` order.
  if (param.spanParam !== null && param.fixedSpan !== null) return false;
  const se = param.spanExpr;
  if (se !== null) {
    if (se.op === "param") {
      for (let i = 0; i < outputs.length; i++) {
        const o = outputs[i] as SpecSecretOutput;
        if (
          o.ptr === param.name &&
          o.offBytes.kind === "const" && o.offBytes.value === 0 &&
          o.lenBytes.kind === "param" && o.lenBytes.name === se.name
        ) {
          return true;
        }
      }
      for (let i = 0; i < erases.length; i++) {
        const e = erases[i] as SpecSecretEraseMemory;
        if (
          e.ptr === param.name &&
          e.offBytes.kind === "const" && e.offBytes.value === 0 &&
          e.lenBytes.kind === "param" && e.lenBytes.name === se.name
        ) {
          return true;
        }
      }
      return false;
    }
    if (se.op === "const") {
      if (se.value === 0) return true;
      return rangeCoveredBySpans(param.name, null, se.value, 0, se.value, outputs, erases);
    }
    return false;
  }
  if (param.spanParam !== null) {
    for (let i = 0; i < outputs.length; i++) {
      const o = outputs[i] as SpecSecretOutput;
      if (
        o.ptr === param.name &&
        o.offBytes.kind === "const" && o.offBytes.value === 0 &&
        o.lenBytes.kind === "param" && o.lenBytes.name === param.spanParam
      ) {
        return true;
      }
    }
    for (let i = 0; i < erases.length; i++) {
      const e = erases[i] as SpecSecretEraseMemory;
      if (
        e.ptr === param.name &&
        e.offBytes.kind === "const" && e.offBytes.value === 0 &&
        e.lenBytes.kind === "param" && e.lenBytes.name === param.spanParam
      ) {
        return true;
      }
    }
    return false;
  }
  if (param.fixedSpan !== null) {
    if (param.fixedSpan === 0) return true;
    return rangeCoveredBySpans(param.name, null, param.fixedSpan, 0, param.fixedSpan, outputs, erases);
  }
  return false;
}

const SAFE_U64_MAX_HI32 = 0x001fffff;

function isAuthorizedSecretStore(
  provKind: number,
  provParam: number,
  provOffLo: number,
  provOffHi: number,
  memOffsetLo: number,
  memOffsetHi: number,
  width: number,
  isMemory64: boolean,
  spec: RoutineSpec,
  secrets: SpecSecrets,
  fixedPtrBases: readonly number[],
): boolean {
  if (width <= 0 || !Number.isSafeInteger(width)) return false;
  const loSum = (provOffLo >>> 0) + (memOffsetLo >>> 0);
  const carry = loSum >= 0x100000000 ? 1 : 0;
  const effLo = loSum >>> 0;
  const effHi = (provOffHi >>> 0) + (memOffsetHi >>> 0) + carry;
  if (!isMemory64) {
    if (effHi !== 0) return false;
    if (effLo + width > 0x1_0000_0000) return false;
  } else {
    // Reject any 64-bit wraparound or offset outside exact safe integers (2^53 - 1).
    if (effHi > SAFE_U64_MAX_HI32) return false;
  }
  const eff = effHi * 0x100000000 + effLo;
  if (eff > Number.MAX_SAFE_INTEGER - width) return false;

  if (provKind === PROV_PARAM_PTR && provParam >= 0 && provParam < spec.params.length) {
    const p = spec.params[provParam] as SpecParam;
    if (p.kind !== "ptr" || p.access === "read") return false;
    if (p.spanParam !== null && p.fixedSpan !== null) return false;
    const fixed = p.spanExpr !== null && p.spanExpr.op === "const" ? p.spanExpr.value : p.spanParam === null ? p.fixedSpan : null;
    const sp = p.spanExpr !== null && p.spanExpr.op === "param" ? p.spanExpr.name : p.spanParam;
    return rangeCoveredBySpans(p.name, sp, fixed, eff, eff + width, secrets.outputs, secrets.erase.memory);
  }
  if (provKind === PROV_CONST_ADDR) {
    for (let i = 0; i < spec.params.length; i++) {
      const base = fixedPtrBases[i] as number;
      if (base < 0) continue;
      const p = spec.params[i] as SpecParam;
      if (p.kind !== "ptr" || p.access === "read") continue;
      if (p.spanParam !== null && p.fixedSpan !== null) continue;
      const fixed = p.spanExpr !== null && p.spanExpr.op === "const" ? p.spanExpr.value : p.spanParam === null ? p.fixedSpan : null;
      const sp = p.spanExpr !== null && p.spanExpr.op === "param" ? p.spanExpr.name : p.spanParam;
      if (eff >= base) {
        const rel = eff - base;
        if (rangeCoveredBySpans(p.name, sp, fixed, rel, rel + width, secrets.outputs, secrets.erase.memory)) {
          return true;
        }
      }
    }
  }
  return false;
}

function lookupReturnClassification(
  secrets: SpecSecrets,
  name: string,
): { classification: SpecSecretClassification; reason: string | null } {
  for (let i = 0; i < secrets.returns.length; i++) {
    const r = secrets.returns[i] as (typeof secrets.returns)[number];
    if (r.name === name) return { classification: r.classification, reason: r.reason };
  }
  return { classification: "public", reason: null };
}

type PoppedSlot = { taint: number; provKind: number; provParam: number; provOffLo: number; provOffHi: number };

function pushSlot(
  st: WasmTaintState,
  taint: number,
  provKind: number,
  provParam: number,
  provOffLo: number,
  provOffHi: number = 0,
): boolean {
  if (st.stackLen >= MAX_WASM_STACK) return false;
  const i = st.stackLen;
  st.stack[i] = taint & 1;
  st.stackProvKind[i] = provKind;
  st.stackProvParam[i] = provParam;
  st.stackProvOffLo[i] = provOffLo >>> 0;
  st.stackProvOffHi[i] = provOffHi >>> 0;
  st.stackLen = i + 1;
  return true;
}

function popSlot(st: WasmTaintState): PoppedSlot | null {
  if (st.stackLen <= 0) return null;
  const i = st.stackLen - 1;
  st.stackLen = i;
  return {
    taint: st.stack[i] as number,
    provKind: st.stackProvKind[i] as number,
    provParam: st.stackProvParam[i] as number,
    provOffLo: st.stackProvOffLo[i] as number,
    provOffHi: st.stackProvOffHi[i] as number,
  };
}

function unwindStack(st: WasmTaintState, targetBase: number, arity: number): boolean {
  if (targetBase < 0 || arity < 0 || st.stackLen < targetBase + arity) return false;
  const srcStart = st.stackLen - arity;
  if (srcStart !== targetBase) {
    for (let k = 0; k < arity; k++) {
      st.stack[targetBase + k] = st.stack[srcStart + k] as number;
      st.stackProvKind[targetBase + k] = st.stackProvKind[srcStart + k] as number;
      st.stackProvParam[targetBase + k] = st.stackProvParam[srcStart + k] as number;
      st.stackProvOffLo[targetBase + k] = st.stackProvOffLo[srcStart + k] as number;
      st.stackProvOffHi[targetBase + k] = st.stackProvOffHi[srcStart + k] as number;
    }
  }
  st.stackLen = targetBase + arity;
  return true;
}

type WasmCallCtx = {
  moduleBytes: readonly number[];
  mod: WasmDecodedModule;
  importedFuncCount: number;
  callerFuncIndex: number;
  expectedLatSha: string;
  expectedTransferSha: string;
  callOpts: WasmSideChannelCallOptions | null;
  regionsMeta: readonly WasmRegionMeta[];
  aliasMatrix: readonly (readonly boolean[])[];
  byteBudget: WasmByteBudget;
  transitiveDeclassified: DeclassifiedEntry[] | null;
};

function isWasmDisjointPair(pairs: readonly [string, string][], a: string, b: string): boolean {
  for (let i = 0; i < pairs.length; i++) {
    const p = pairs[i] as [string, string];
    if ((p[0] === a && p[1] === b) || (p[0] === b && p[1] === a)) return true;
  }
  return false;
}

function hasOtherWasmSecretAlias(
  regions: Uint8Array,
  rIdx: number,
  aliasMatrix: readonly (readonly boolean[])[],
): boolean {
  const row = aliasMatrix[rIdx] as readonly boolean[];
  for (let j = 0; j < regions.length; j++) {
    if (j !== rIdx && row[j] === true && (regions[j] as number) !== 0) return true;
  }
  return false;
}

function loadWidthBytes(m: string): number {
  if (m === "i32.load8_s" || m === "i32.load8_u" || m === "i64.load8_s" || m === "i64.load8_u" || m.indexOf(".atomic.load8_") >= 0) return 1;
  if (m === "i32.load16_s" || m === "i32.load16_u" || m === "i64.load16_s" || m === "i64.load16_u" || m.indexOf(".atomic.load16_") >= 0) return 2;
  if (m === "i32.load" || m === "f32.load" || m === "i64.load32_s" || m === "i64.load32_u" || m === "i32.atomic.load" || m === "i64.atomic.load32_u") return 4;
  if (m === "i64.load" || m === "f64.load" || m === "i64.atomic.load") return 8;
  if (m === "v128.load") return 16;
  return 0;
}

function computeExactWasmEff(
  provOffLo: number,
  provOffHi: number,
  memOffsetLo: number,
  memOffsetHi: number,
  width: number,
  isMemory64: boolean,
): number | null {
  if (width < 0 || !Number.isSafeInteger(width)) return null;
  const loSum = (provOffLo >>> 0) + (memOffsetLo >>> 0);
  const carry = loSum >= 0x100000000 ? 1 : 0;
  const effLo = loSum >>> 0;
  const effHi = (provOffHi >>> 0) + (memOffsetHi >>> 0) + carry;
  if (!isMemory64) {
    if (effHi !== 0) return null;
    if (effLo + width > 0x1_0000_0000) return null;
  } else if (effHi > SAFE_U64_MAX_HI32) {
    return null;
  }
  const eff = effHi * 0x100000000 + effLo;
  if (eff > Number.MAX_SAFE_INTEGER - width) return null;
  return eff;
}

/**
 * Resolves a linear-memory address provenance to an unambiguous parameter region & byte offset.
 * Precedent: Reps, Balakrishnan, Lim (VSA, VMCAI 2006 / TOPLAS 2010) & Cousot & Cousot (1977)
 * region-partitioned abstract store with strong updates on singleton offsets of non-aliasing regions.
 */
function resolveWasmAddrRegion(
  provKind: number,
  provParam: number,
  provOffLo: number,
  provOffHi: number,
  memOffsetLo: number,
  memOffsetHi: number,
  width: number,
  isMemory64: boolean,
  regionsMeta: readonly WasmRegionMeta[],
): { rIdx: number; eff: number } | null {
  const eff = computeExactWasmEff(provOffLo, provOffHi, memOffsetLo, memOffsetHi, width, isMemory64);
  if (eff === null) return null;
  if (provKind === PROV_PARAM_PTR) {
    for (let i = 0; i < regionsMeta.length; i++) {
      if ((regionsMeta[i] as WasmRegionMeta).paramIdx === provParam) {
        return { rIdx: i, eff };
      }
    }
    return null;
  }
  if (provKind === PROV_CONST_ADDR) {
    let matchedIdx = -1;
    let matchedRel = 0;
    for (let i = 0; i < regionsMeta.length; i++) {
      const rm = regionsMeta[i] as WasmRegionMeta;
      if (rm.fixedBase < 0 || eff < rm.fixedBase) continue;
      const rel = eff - rm.fixedBase;
      if (rm.fixedSpan !== null) {
        if (rel + width > rm.fixedSpan) continue;
      } else if (width !== 0 || rel !== 0) {
        // Dynamic-span fixed-base regions only match exact base offset (width === 0, rel === 0).
        continue;
      }
      if (matchedIdx >= 0) return null; // ambiguous fixed bases
      matchedIdx = i;
      matchedRel = rel;
    }
    if (matchedIdx >= 0) return { rIdx: matchedIdx, eff: matchedRel };
  }
  return null;
}

function readWasmMemTaint(
  st: WasmTaintState,
  provKind: number,
  provParam: number,
  provOffLo: number,
  provOffHi: number,
  memOffsetLo: number,
  memOffsetHi: number,
  width: number,
  isMemory64: boolean,
  regionsMeta: readonly WasmRegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
): number {
  if (st.memTaint === 0) return 0;
  if (st.unauthorizedSecretWrite === 0 && width > 0) {
    const resolved = resolveWasmAddrRegion(
      provKind,
      provParam,
      provOffLo,
      provOffHi,
      memOffsetLo,
      memOffsetHi,
      width,
      isMemory64,
      regionsMeta,
    );
    if (resolved !== null) {
      const { rIdx, eff } = resolved;
      const rm = regionsMeta[rIdx] as WasmRegionMeta;
      // Check span containment FIRST before trusting a clean region or per-region interval map:
      // an out-of-span or unproven dynamic-span load in flat linear memory can read a separate
      // secret buffer and must fail closed to `st.memTaint`.
      if (
        rm.fixedSpan !== null &&
        eff >= 0 &&
        eff + width <= rm.fixedSpan &&
        !hasOtherWasmSecretAlias(st.regions, rIdx, aliasMatrix)
      ) {
        const curMap = st.regionMaps[rIdx] as RegionTaintMap;
        if (!regionTaintIsDirty(curMap)) return 0;
        return regionTaintOverlapsRange(curMap, eff, eff + width) ? 1 : 0;
      }
    }
  }
  return st.memTaint;
}

function writeWasmSecretRegionStore(
  st: WasmTaintState,
  provKind: number,
  provParam: number,
  provOffLo: number,
  provOffHi: number,
  memOffsetLo: number,
  memOffsetHi: number,
  width: number,
  isMemory64: boolean,
  spec: RoutineSpec,
  secrets: SpecSecrets,
  fixedPtrBases: readonly number[],
  regionsMeta: readonly WasmRegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  budget: WasmByteBudget,
): void {
  st.memTaint = 1;
  st.wroteSecretMem = 1;
  if (width > 0) {
    const resolved = resolveWasmAddrRegion(
      provKind,
      provParam,
      provOffLo,
      provOffHi,
      memOffsetLo,
      memOffsetHi,
      width,
      isMemory64,
      regionsMeta,
    );
    if (resolved !== null) {
      const { rIdx, eff } = resolved;
      const rm = regionsMeta[rIdx] as WasmRegionMeta;
      if (rm.writable && rm.fixedSpan !== null && eff + width <= rm.fixedSpan) {
        const row = aliasMatrix[rIdx] as readonly boolean[];
        for (let j = 0; j < regionsMeta.length; j++) {
          if (row[j] !== true) continue;
          const jm = regionsMeta[j] as WasmRegionMeta;
          if (j === rIdx) {
            const updated = regionTaintAddRange(st.regionMaps[j] as RegionTaintMap, eff, eff + width, jm.fixedSpan);
            if (!chargeWasmIntervalsBudget(budget, updated)) return;
            st.regionMaps[j] = updated;
            st.regions[j] = 1;
          } else {
            st.regions[j] = 1;
            st.regionMaps[j] = UNIFORM_REGION_TAINT;
          }
        }
        return;
      }
    }
  }
  if (
    width <= 0 ||
    !isAuthorizedSecretStore(
      provKind,
      provParam,
      provOffLo,
      provOffHi,
      memOffsetLo,
      memOffsetHi,
      width,
      isMemory64,
      spec,
      secrets,
      fixedPtrBases,
    )
  ) {
    st.unauthorizedSecretWrite = 1;
    for (let j = 0; j < regionsMeta.length; j++) {
      st.regions[j] = 1;
      st.regionMaps[j] = UNIFORM_REGION_TAINT;
    }
  } else {
    const resolved = resolveWasmAddrRegion(
      provKind,
      provParam,
      provOffLo,
      provOffHi,
      memOffsetLo,
      memOffsetHi,
      width,
      isMemory64,
      regionsMeta,
    );
    if (resolved !== null) {
      const row = aliasMatrix[resolved.rIdx] as readonly boolean[];
      for (let j = 0; j < regionsMeta.length; j++) {
        if (row[j] === true) {
          st.regions[j] = 1;
          st.regionMaps[j] = UNIFORM_REGION_TAINT;
        }
      }
    } else {
      // Unresolved authorized store (e.g., constant-address write to a dynamic-span region or
      // ambiguous fixed bases): fail closed by tainting every region so no in-span load through
      // any parameter can observe stale Public state.
      const eff = computeExactWasmEff(provOffLo, provOffHi, memOffsetLo, memOffsetHi, width, isMemory64);
      let matchedAny = false;
      if (eff !== null) {
        for (let rIdx = 0; rIdx < regionsMeta.length; rIdx++) {
          const rm = regionsMeta[rIdx] as WasmRegionMeta;
          if (
            (provKind === PROV_PARAM_PTR && rm.paramIdx === provParam) ||
            (provKind === PROV_CONST_ADDR &&
              rm.fixedBase >= 0 &&
              eff >= rm.fixedBase &&
              (rm.fixedSpan === null || eff - rm.fixedBase + width <= rm.fixedSpan))
          ) {
            matchedAny = true;
            break;
          }
        }
      }
      for (let j = 0; j < regionsMeta.length; j++) {
        st.regions[j] = 1;
        st.regionMaps[j] = UNIFORM_REGION_TAINT;
      }
      if (!matchedAny) {
        st.unauthorizedSecretWrite = 1;
      }
    }
  }
}

function writeWasmPublicRegionClear(
  st: WasmTaintState,
  provKind: number,
  provParam: number,
  provOffLo: number,
  provOffHi: number,
  memOffsetLo: number,
  memOffsetHi: number,
  width: number,
  lenProvKind: number,
  lenProvParam: number,
  isMemory64: boolean,
  regionsMeta: readonly WasmRegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
  budget: WasmByteBudget,
): void {
  const checkWidth = width > 0 ? width : 0;
  const resolved = resolveWasmAddrRegion(
    provKind,
    provParam,
    provOffLo,
    provOffHi,
    memOffsetLo,
    memOffsetHi,
    checkWidth,
    isMemory64,
    regionsMeta,
  );
  if (resolved === null) return;
  const { rIdx, eff } = resolved;
  const rm = regionsMeta[rIdx] as WasmRegionMeta;
  if (!rm.writable) return;
  if (hasOtherWasmSecretAlias(st.regions, rIdx, aliasMatrix)) return;

  if (width > 0) {
    const curMap = st.regionMaps[rIdx] as RegionTaintMap;
    if (rm.fixedSpan !== null && eff === 0 && width >= rm.fixedSpan) {
      st.regions[rIdx] = 0;
      st.regionMaps[rIdx] = EMPTY_REGION_TAINT;
      recomputeWasmMemTaint(st);
      return;
    }
    if (
      rm.fixedSpan !== null &&
      eff >= 0 &&
      eff + width <= rm.fixedSpan &&
      regionTaintIsDirty(curMap)
    ) {
      const updated = regionTaintSubtractRange(curMap, eff, eff + width, rm.fixedSpan);
      if (!chargeWasmIntervalsBudget(budget, updated)) return;
      st.regionMaps[rIdx] = updated;
      st.regions[rIdx] = regionTaintIsDirty(updated) ? 1 : 0;
      recomputeWasmMemTaint(st);
    }
  } else if (
    eff === 0 &&
    lenProvKind === PROV_PARAM_INT &&
    rm.spanParamIdx >= 0 &&
    lenProvParam === rm.spanParamIdx
  ) {
    // Variable-length full-span clear (`memory.fill(buf, 0, len)` where `len` is exact unmodified `spanParam`).
    st.regions[rIdx] = 0;
    st.regionMaps[rIdx] = EMPTY_REGION_TAINT;
    recomputeWasmMemTaint(st);
  }
}

function wasmCalleeOutputsOverlapErase(
  calleeSecOuts: readonly SpecSecretOutput[],
  ptrName: string,
  eraseOff: SpecSecretEraseMemory["offBytes"],
  eraseLen: SpecSecretEraseMemory["lenBytes"],
): boolean {
  for (let i = 0; i < calleeSecOuts.length; i++) {
    const o = calleeSecOuts[i] as SpecSecretOutput;
    if (o.ptr !== ptrName) continue;
    if (
      o.offBytes.kind === "const" &&
      o.lenBytes.kind === "const" &&
      eraseOff.kind === "const" &&
      eraseLen.kind === "const"
    ) {
      const oEnd = o.offBytes.value + o.lenBytes.value;
      const eEnd = eraseOff.value + eraseLen.value;
      if (o.offBytes.value < eEnd && eraseOff.value < oEnd) return true;
    } else {
      return true;
    }
  }
  return false;
}

function findWasmCalleeSummary(
  summaries: readonly WasmCalleeSideChannelSummary[] | undefined,
  funcIdx: number,
): WasmCalleeSideChannelSummary | null {
  if (summaries === undefined) return null;
  for (let i = 0; i < summaries.length; i++) {
    const s = summaries[i] as WasmCalleeSideChannelSummary;
    if (s.funcIndex === funcIdx) return s;
  }
  return null;
}

function hasWasmSummaryCycle(
  callerFuncIndex: number,
  targetFuncIndex: number,
  summaries: readonly WasmCalleeSideChannelSummary[] | undefined,
): boolean {
  if (targetFuncIndex === callerFuncIndex) return true;
  if (summaries === undefined) return false;
  const byIdx = new Map<number, readonly number[]>();
  for (let i = 0; i < summaries.length; i++) {
    const s = summaries[i] as WasmCalleeSideChannelSummary;
    if (s.callees !== undefined && s.callees.length > 0) {
      byIdx.set(s.funcIndex, s.callees);
    }
  }
  // Iterative DFS cycle detection from `targetFuncIndex` checking reachability to `callerFuncIndex` or any back-edge.
  const color = new Map<number, number>(); // 1 = active, 2 = done
  const stackNode: number[] = [targetFuncIndex];
  const stackPos: number[] = [0];
  color.set(targetFuncIndex, 1);
  while (stackNode.length > 0) {
    const top = stackNode.length - 1;
    const u = stackNode[top] as number;
    const pos = stackPos[top] as number;
    const edges = byIdx.get(u);
    if (edges !== undefined && pos < edges.length) {
      stackPos[top] = pos + 1;
      const v = edges[pos] as number;
      if (v === callerFuncIndex || color.get(v) === 1) return true;
      if (color.get(v) === undefined) {
        color.set(v, 1);
        stackNode.push(v);
        stackPos.push(0);
      }
    } else {
      color.set(u, 2);
      stackNode.pop();
      stackPos.pop();
    }
  }
  return false;
}

function parseFixedAddrProv(
  loc: string,
  isMemory64: boolean,
): { provKind: number; offLo: number; offHi: number } | null {
  if (isMemory64) {
    const h = parseWasmU64Hex(loc);
    if (h === null || h.hi > SAFE_U64_MAX_HI32) return null;
    return { provKind: PROV_CONST_ADDR, offLo: h.lo >>> 0, offHi: h.hi >>> 0 };
  }
  const u = parseWasmU32Hex(loc);
  if (u === null) return null;
  return { provKind: PROV_CONST_ADDR, offLo: u >>> 0, offHi: 0 };
}

function resolveCanonicalWasmPtrSpan(
  p: SpecParam,
): { fixedSpan: number | null; spanParam: string | null } | null {
  if (p.kind !== "ptr") return null;
  if (p.spanParam !== null && p.fixedSpan !== null) return null;
  if (p.spanExpr !== null) {
    if (p.spanExpr.op === "const") return { fixedSpan: p.spanExpr.value, spanParam: null };
    if (p.spanExpr.op === "param") return { fixedSpan: null, spanParam: p.spanExpr.name };
    return null;
  }
  return { fixedSpan: p.fixedSpan, spanParam: p.spanParam };
}

type WasmArgProv = { provKind: number; provParam: number; offLo: number; offHi: number };

/**
 * Proves that two actual caller pointer arguments satisfy a callee `disjointPairs` precondition
 * `[nameA, nameB]` in flat WebAssembly linear memory. Fails closed (`false`) whenever disjointness
 * cannot be statically established.
 */
function proveWasmCalleePairDisjoint(
  nameA: string,
  nameB: string,
  calleeSpec: RoutineSpec,
  resolveArgProv: (pName: string) => WasmArgProv | null,
  isMemory64: boolean,
  regionsMeta: readonly WasmRegionMeta[],
  aliasMatrix: readonly (readonly boolean[])[],
): boolean {
  if (nameA === nameB) return false;
  let paramA: SpecParam | null = null;
  let paramB: SpecParam | null = null;
  for (let i = 0; i < calleeSpec.params.length; i++) {
    const p = calleeSpec.params[i] as SpecParam;
    if (p.name === nameA) paramA = p;
    if (p.name === nameB) paramB = p;
  }
  if (paramA === null || paramB === null) return false;
  const spanA = resolveCanonicalWasmPtrSpan(paramA);
  const spanB = resolveCanonicalWasmPtrSpan(paramB);
  if (spanA === null || spanB === null) return false;

  const provA = resolveArgProv(nameA);
  const provB = resolveArgProv(nameB);
  if (provA === null || provB === null) return false;

  // Helper: prove that a callee pointer argument lies strictly inside a caller region `rIdx`.
  const resolveContainedRegion = (
    prov: WasmArgProv,
    span: { fixedSpan: number | null; spanParam: string | null },
  ): { rIdx: number; eff: number } | null => {
    if (span.fixedSpan !== null && span.fixedSpan > 0) {
      const r = resolveWasmAddrRegion(
        prov.provKind,
        prov.provParam,
        prov.offLo,
        prov.offHi,
        0,
        0,
        span.fixedSpan,
        isMemory64,
        regionsMeta,
      );
      if (r === null) return null;
      const rm = regionsMeta[r.rIdx] as WasmRegionMeta;
      if (rm.fixedSpan !== null && r.eff >= 0 && r.eff + span.fixedSpan <= rm.fixedSpan) {
        return r;
      }
      return null;
    }
    if (span.spanParam !== null) {
      const lenProv = resolveArgProv(span.spanParam);
      if (lenProv === null || lenProv.provKind !== PROV_PARAM_INT) return null;
      const r = resolveWasmAddrRegion(
        prov.provKind,
        prov.provParam,
        prov.offLo,
        prov.offHi,
        0,
        0,
        0,
        isMemory64,
        regionsMeta,
      );
      if (r === null || r.eff !== 0) return null;
      const rm = regionsMeta[r.rIdx] as WasmRegionMeta;
      if (rm.spanParamIdx >= 0 && lenProv.provParam === rm.spanParamIdx) {
        return r;
      }
      return null;
    }
    return null;
  };

  // Rule 1: Distinct caller parameter regions proven disjoint by caller's `disjointPairs` (`aliasMatrix`).
  const regA = resolveContainedRegion(provA, spanA);
  const regB = resolveContainedRegion(provB, spanB);
  if (regA !== null && regB !== null && regA.rIdx !== regB.rIdx) {
    if ((aliasMatrix[regA.rIdx] as readonly boolean[])[regB.rIdx] === false) {
      return true;
    }
  }

  // Rule 2: Non-overlapping constant sub-spans within the same caller pointer parameter.
  if (
    spanA.fixedSpan !== null &&
    spanA.fixedSpan > 0 &&
    spanB.fixedSpan !== null &&
    spanB.fixedSpan > 0 &&
    provA.provKind === PROV_PARAM_PTR &&
    provB.provKind === PROV_PARAM_PTR &&
    provA.provParam === provB.provParam
  ) {
    const effA = computeExactWasmEff(provA.offLo, provA.offHi, 0, 0, spanA.fixedSpan, isMemory64);
    const effB = computeExactWasmEff(provB.offLo, provB.offHi, 0, 0, spanB.fixedSpan, isMemory64);
    if (effA !== null && effB !== null) {
      let callerSpanOk = true;
      for (let i = 0; i < regionsMeta.length; i++) {
        const rm = regionsMeta[i] as WasmRegionMeta;
        if (rm.paramIdx === provA.provParam) {
          if (rm.fixedSpan !== null && (effA + spanA.fixedSpan > rm.fixedSpan || effB + spanB.fixedSpan > rm.fixedSpan)) {
            callerSpanOk = false;
          }
          break;
        }
      }
      if (callerSpanOk && (effA + spanA.fixedSpan <= effB || effB + spanB.fixedSpan <= effA)) {
        return true;
      }
    }
  }

  // Rule 3: Two concrete constant linear-memory addresses with non-overlapping constant spans.
  if (
    spanA.fixedSpan !== null &&
    spanA.fixedSpan > 0 &&
    spanB.fixedSpan !== null &&
    spanB.fixedSpan > 0 &&
    provA.provKind === PROV_CONST_ADDR &&
    provB.provKind === PROV_CONST_ADDR
  ) {
    const addrA = computeExactWasmEff(provA.offLo, provA.offHi, 0, 0, spanA.fixedSpan, isMemory64);
    const addrB = computeExactWasmEff(provB.offLo, provB.offHi, 0, 0, spanB.fixedSpan, isMemory64);
    if (addrA !== null && addrB !== null && (addrA + spanA.fixedSpan <= addrB || addrB + spanB.fixedSpan <= addrA)) {
      return true;
    }
  }

  return false;
}

const MAX_REQUIRES_EXPR_DEPTH = 32;
const MAX_REQUIRES_WORK_NODES = 4_096;

type RequiresWorkBudget = { remaining: number };

function consumeRequiresWork(budget: RequiresWorkBudget): boolean {
  if (budget.remaining <= 0) return false;
  budget.remaining -= 1;
  return true;
}

function u65Cmp(a: U65, b: U65): number {
  const ab = a.bit64 & 1;
  const bb = b.bit64 & 1;
  if (ab !== bb) return ab < bb ? -1 : 1;
  const ah = a.hi >>> 0;
  const bh = b.hi >>> 0;
  if (ah !== bh) return ah < bh ? -1 : 1;
  const al = a.lo >>> 0;
  const bl = b.lo >>> 0;
  if (al !== bl) return al < bl ? -1 : 1;
  return 0;
}

function u65MaxVal(a: U65, b: U65): U65 {
  return u65Cmp(a, b) >= 0 ? a : b;
}

function u65MinVal(a: U65, b: U65): U65 {
  return u65Cmp(a, b) <= 0 ? a : b;
}

function u65Add1(x: U65, max: U65): U65 | null {
  if (u65Cmp(x, max) >= 0) return null;
  const lo = ((x.lo >>> 0) + 1) >>> 0;
  if (lo !== 0) return { lo, hi: x.hi >>> 0, bit64: x.bit64 & 1 };
  const hi = ((x.hi >>> 0) + 1) >>> 0;
  if (hi !== 0) return { lo: 0, hi, bit64: x.bit64 & 1 };
  return { lo: 0, hi: 0, bit64: (x.bit64 & 1) + 1 };
}

function u65Sub1(x: U65): U65 | null {
  const lo = x.lo >>> 0;
  const hi = x.hi >>> 0;
  const b64 = x.bit64 & 1;
  if (lo === 0 && hi === 0 && b64 === 0) return null;
  if (lo > 0) return { lo: (lo - 1) >>> 0, hi, bit64: b64 };
  if (hi > 0) return { lo: 0xffffffff, hi: (hi - 1) >>> 0, bit64: b64 };
  return { lo: 0xffffffff, hi: 0xffffffff, bit64: 0 };
}

function sortMaxU65(sort: SpecSort): U65 | null {
  if (sort === "u8") return { lo: 0xff, hi: 0, bit64: 0 };
  if (sort === "u32") return { lo: 0xffffffff, hi: 0, bit64: 0 };
  if (sort === "u64") return { lo: 0xffffffff, hi: 0xffffffff, bit64: 0 };
  if (sort === "u65") return { lo: 0xffffffff, hi: 0xffffffff, bit64: 1 };
  return null;
}

function maskU65ForSort(lo: number, hi: number, bit64: number, sort: SpecSort): U65 | null {
  if (sort === "u8") return { lo: lo & 0xff, hi: 0, bit64: 0 };
  if (sort === "u32") return { lo: lo >>> 0, hi: 0, bit64: 0 };
  if (sort === "u64") return { lo: lo >>> 0, hi: hi >>> 0, bit64: 0 };
  if (sort === "u65") return { lo: lo >>> 0, hi: hi >>> 0, bit64: bit64 & 1 };
  return null;
}

function flipCmpOp(op: SpecCmpOp): SpecCmpOp {
  if (op === "eq") return "eq";
  if (op === "ne") return "ne";
  if (op === "ult") return "ugt";
  if (op === "ule") return "uge";
  if (op === "ugt") return "ult";
  return "ule";
}

function foldIfConstExpr(expr: SpecExpr, budget: RequiresWorkBudget): SpecExpr {
  if (expr.op === "lit") return expr;
  const u = evalConstU65(expr, budget);
  if (u !== null) {
    return { op: "lit", sort: u.sort, raw: "", value: u.value, boolValue: false };
  }
  const b = evalConstBool(expr, budget);
  if (b !== null) {
    return { op: "lit", sort: "bool", raw: "", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: b };
  }
  return expr;
}

function inlinePureCallerExpr(
  expr: SpecExpr,
  callerSpec: RoutineSpec,
  depth: number,
  seenLets: ReadonlySet<string>,
  letCache: Map<string, SpecExpr | null>,
  budget: RequiresWorkBudget,
): SpecExpr | null {
  if (depth > MAX_REQUIRES_EXPR_DEPTH || !consumeRequiresWork(budget)) return null;
  if (expr.op === "lit" || expr.op === "param") return expr;
  if (expr.op === "let") {
    if (letCache.has(expr.name)) return letCache.get(expr.name) ?? null;
    if (seenLets.has(expr.name)) return null;
    for (let i = 0; i < callerSpec.lets.length; i++) {
      const l = callerSpec.lets[i] as (typeof callerSpec.lets)[number];
      if (l.name === expr.name) {
        const nextSeen = new Set<string>(seenLets);
        nextSeen.add(expr.name);
        const resolved = inlinePureCallerExpr(l.expr, callerSpec, depth + 1, nextSeen, letCache, budget);
        const cached = resolved === null ? null : foldIfConstExpr(resolved, budget);
        letCache.set(expr.name, cached);
        return cached;
      }
    }
    letCache.set(expr.name, null);
    return null;
  }
  if (expr.op === "not") {
    const x = inlinePureCallerExpr(expr.x, callerSpec, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: "not", x };
  }
  if (expr.op === "and" || expr.op === "or") {
    const args: SpecExpr[] = [];
    for (let i = 0; i < expr.args.length; i++) {
      const a = inlinePureCallerExpr(expr.args[i] as SpecExpr, callerSpec, depth + 1, seenLets, letCache, budget);
      if (a === null) return null;
      args.push(a);
    }
    return expr.op === "and" ? { op: "and", args } : { op: "or", args };
  }
  if (expr.op === "ite") {
    const c = inlinePureCallerExpr(expr.cond, callerSpec, depth + 1, seenLets, letCache, budget);
    const t = inlinePureCallerExpr(expr.thenExpr, callerSpec, depth + 1, seenLets, letCache, budget);
    const e = inlinePureCallerExpr(expr.elseExpr, callerSpec, depth + 1, seenLets, letCache, budget);
    if (c === null || t === null || e === null) return null;
    return { op: "ite", cond: c, thenExpr: t, elseExpr: e };
  }
  if (expr.op === "cmp") {
    const a = inlinePureCallerExpr(expr.a, callerSpec, depth + 1, seenLets, letCache, budget);
    const b = inlinePureCallerExpr(expr.b, callerSpec, depth + 1, seenLets, letCache, budget);
    if (a === null || b === null) return null;
    return { op: "cmp", cmpOp: expr.cmpOp, a, b };
  }
  if (expr.op === "bin") {
    const a = inlinePureCallerExpr(expr.a, callerSpec, depth + 1, seenLets, letCache, budget);
    const b = inlinePureCallerExpr(expr.b, callerSpec, depth + 1, seenLets, letCache, budget);
    if (a === null || b === null) return null;
    return { op: "bin", binOp: expr.binOp, a, b };
  }
  if (expr.op === "bitnot") {
    const x = inlinePureCallerExpr(expr.x, callerSpec, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: "bitnot", x };
  }
  if (expr.op === "zext" || expr.op === "sext") {
    const x = inlinePureCallerExpr(expr.x, callerSpec, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: expr.op, target: expr.target, x };
  }
  if (expr.op === "trunc") {
    const x = inlinePureCallerExpr(expr.x, callerSpec, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: "trunc", target: expr.target, x };
  }
  return null;
}

function substituteCalleeRequiresExpr(
  expr: SpecExpr,
  calleeSpec: RoutineSpec,
  callerSpec: RoutineSpec,
  resolveArgProv: (pName: string) => WasmArgProv | null,
  isMemory64: boolean,
  depth: number,
  seenLets: ReadonlySet<string>,
  letCache: Map<string, SpecExpr | null>,
  budget: RequiresWorkBudget,
): SpecExpr | null {
  if (depth > MAX_REQUIRES_EXPR_DEPTH || !consumeRequiresWork(budget)) return null;
  if (expr.op === "lit") return expr;
  if (expr.op === "param") {
    let cp: SpecParam | null = null;
    for (let i = 0; i < calleeSpec.params.length; i++) {
      const p = calleeSpec.params[i] as SpecParam;
      if (p.name === expr.name) {
        cp = p;
        break;
      }
    }
    if (cp === null) return null;
    const prov = resolveArgProv(expr.name);
    if (prov === null) return null;
    if (prov.provKind === PROV_CONST_ADDR) {
      let sort: SpecSort | null = null;
      if (cp.kind === "int") sort = cp.sort;
      else if (cp.kind === "ptr") sort = isMemory64 ? "u64" : "u32";
      if (sort === null) return null;
      const value = maskU65ForSort(prov.offLo, prov.offHi, 0, sort);
      if (value === null) return null;
      return { op: "lit", sort, raw: "", value, boolValue: false };
    }
    if (prov.provKind === PROV_PARAM_INT && cp.kind === "int") {
      const callerP = callerSpec.params[prov.provParam];
      if (callerP !== undefined && callerP.kind === "int" && callerP.sort === cp.sort) {
        return { op: "param", name: callerP.name };
      }
      return null;
    }
    if (prov.provKind === PROV_PARAM_PTR && cp.kind === "ptr" && prov.offLo === 0 && prov.offHi === 0) {
      const callerP = callerSpec.params[prov.provParam];
      if (callerP !== undefined && callerP.kind === "ptr") {
        return { op: "param", name: callerP.name };
      }
      return null;
    }
    return null;
  }
  if (expr.op === "let") {
    if (letCache.has(expr.name)) return letCache.get(expr.name) ?? null;
    if (seenLets.has(expr.name)) return null;
    for (let i = 0; i < calleeSpec.lets.length; i++) {
      const l = calleeSpec.lets[i] as (typeof calleeSpec.lets)[number];
      if (l.name === expr.name) {
        const nextSeen = new Set<string>(seenLets);
        nextSeen.add(expr.name);
        const resolved = substituteCalleeRequiresExpr(
          l.expr,
          calleeSpec,
          callerSpec,
          resolveArgProv,
          isMemory64,
          depth + 1,
          nextSeen,
          letCache,
          budget,
        );
        const cached = resolved === null ? null : foldIfConstExpr(resolved, budget);
        letCache.set(expr.name, cached);
        return cached;
      }
    }
    letCache.set(expr.name, null);
    return null;
  }
  if (expr.op === "not") {
    const x = substituteCalleeRequiresExpr(expr.x, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: "not", x };
  }
  if (expr.op === "and" || expr.op === "or") {
    const args: SpecExpr[] = [];
    for (let i = 0; i < expr.args.length; i++) {
      const a = substituteCalleeRequiresExpr(expr.args[i] as SpecExpr, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
      if (a === null) return null;
      args.push(a);
    }
    return expr.op === "and" ? { op: "and", args } : { op: "or", args };
  }
  if (expr.op === "ite") {
    const c = substituteCalleeRequiresExpr(expr.cond, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    const t = substituteCalleeRequiresExpr(expr.thenExpr, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    const e = substituteCalleeRequiresExpr(expr.elseExpr, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    if (c === null || t === null || e === null) return null;
    return { op: "ite", cond: c, thenExpr: t, elseExpr: e };
  }
  if (expr.op === "cmp") {
    const a = substituteCalleeRequiresExpr(expr.a, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    const b = substituteCalleeRequiresExpr(expr.b, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    if (a === null || b === null) return null;
    return { op: "cmp", cmpOp: expr.cmpOp, a, b };
  }
  if (expr.op === "bin") {
    const a = substituteCalleeRequiresExpr(expr.a, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    const b = substituteCalleeRequiresExpr(expr.b, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    if (a === null || b === null) return null;
    return { op: "bin", binOp: expr.binOp, a, b };
  }
  if (expr.op === "bitnot") {
    const x = substituteCalleeRequiresExpr(expr.x, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: "bitnot", x };
  }
  if (expr.op === "zext" || expr.op === "sext") {
    const x = substituteCalleeRequiresExpr(expr.x, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: expr.op, target: expr.target, x };
  }
  if (expr.op === "trunc") {
    const x = substituteCalleeRequiresExpr(expr.x, calleeSpec, callerSpec, resolveArgProv, isMemory64, depth + 1, seenLets, letCache, budget);
    return x === null ? null : { op: "trunc", target: expr.target, x };
  }
  return null;
}

function evalConstU65(expr: SpecExpr, budget: RequiresWorkBudget): { value: U65; sort: SpecSort } | null {
  if (!consumeRequiresWork(budget)) return null;
  if (expr.op === "lit") {
    const v = maskU65ForSort(expr.value.lo, expr.value.hi, expr.value.bit64, expr.sort);
    return v === null ? null : { value: v, sort: expr.sort };
  }
  if (expr.op === "zext") {
    const inner = evalConstU65(expr.x, budget);
    if (inner === null) return null;
    const v = maskU65ForSort(inner.value.lo, inner.value.hi, inner.value.bit64, expr.target);
    return v === null ? null : { value: v, sort: expr.target };
  }
  if (expr.op === "trunc") {
    const inner = evalConstU65(expr.x, budget);
    if (inner === null) return null;
    const v = maskU65ForSort(inner.value.lo, inner.value.hi, inner.value.bit64, expr.target);
    return v === null ? null : { value: v, sort: expr.target };
  }
  if (expr.op === "bin") {
    const a = evalConstU65(expr.a, budget);
    const b = evalConstU65(expr.b, budget);
    if (a === null || b === null || a.sort !== b.sort) return null;
    const sort = a.sort;
    if (expr.binOp === "bitand") {
      const v = maskU65ForSort((a.value.lo & b.value.lo) >>> 0, (a.value.hi & b.value.hi) >>> 0, a.value.bit64 & b.value.bit64, sort);
      return v === null ? null : { value: v, sort };
    }
    if (expr.binOp === "bitor") {
      const v = maskU65ForSort((a.value.lo | b.value.lo) >>> 0, (a.value.hi | b.value.hi) >>> 0, a.value.bit64 | b.value.bit64, sort);
      return v === null ? null : { value: v, sort };
    }
    if (expr.binOp === "bitxor") {
      const v = maskU65ForSort((a.value.lo ^ b.value.lo) >>> 0, (a.value.hi ^ b.value.hi) >>> 0, a.value.bit64 ^ b.value.bit64, sort);
      return v === null ? null : { value: v, sort };
    }
    if (expr.binOp === "add") {
      const loSum = (a.value.lo >>> 0) + (b.value.lo >>> 0);
      const c0 = loSum >= 0x100000000 ? 1 : 0;
      const hiSum = (a.value.hi >>> 0) + (b.value.hi >>> 0) + c0;
      const c1 = hiSum >= 0x100000000 ? 1 : 0;
      const v = maskU65ForSort(loSum >>> 0, hiSum >>> 0, ((a.value.bit64 & 1) + (b.value.bit64 & 1) + c1) & 1, sort);
      return v === null ? null : { value: v, sort };
    }
    if (expr.binOp === "sub") {
      const aLo = a.value.lo >>> 0;
      const bLo = b.value.lo >>> 0;
      const borrow0 = aLo < bLo ? 1 : 0;
      const loDiff = (aLo - bLo) >>> 0;
      const aHi = a.value.hi >>> 0;
      const bHi = b.value.hi >>> 0;
      const bHiWithBorrow = bHi + borrow0;
      const borrow1 = aHi < bHiWithBorrow ? 1 : 0;
      const hiDiff = (aHi - bHiWithBorrow) >>> 0;
      const b64Diff = ((a.value.bit64 & 1) - (b.value.bit64 & 1) - borrow1) & 1;
      const v = maskU65ForSort(loDiff, hiDiff, b64Diff, sort);
      return v === null ? null : { value: v, sort };
    }
    return null;
  }
  return null;
}

function evalConstBool(expr: SpecExpr, budget: RequiresWorkBudget): boolean | null {
  if (!consumeRequiresWork(budget)) return null;
  if (expr.op === "lit") return expr.sort === "bool" ? expr.boolValue : null;
  if (expr.op === "not") {
    const x = evalConstBool(expr.x, budget);
    return x === null ? null : !x;
  }
  if (expr.op === "and") {
    let allTrue = true;
    for (let i = 0; i < expr.args.length; i++) {
      const v = evalConstBool(expr.args[i] as SpecExpr, budget);
      if (v === false) return false;
      if (v === null) allTrue = false;
    }
    return allTrue ? true : null;
  }
  if (expr.op === "or") {
    let allFalse = true;
    for (let i = 0; i < expr.args.length; i++) {
      const v = evalConstBool(expr.args[i] as SpecExpr, budget);
      if (v === true) return true;
      if (v === null) allFalse = false;
    }
    return allFalse ? false : null;
  }
  if (expr.op === "ite") {
    const c = evalConstBool(expr.cond, budget);
    if (c === null) return null;
    return evalConstBool(c ? expr.thenExpr : expr.elseExpr, budget);
  }
  if (expr.op === "cmp") {
    const a = evalConstU65(expr.a, budget);
    const b = evalConstU65(expr.b, budget);
    if (a === null || b === null) return null;
    const c = u65Cmp(a.value, b.value);
    if (expr.cmpOp === "eq") return c === 0;
    if (expr.cmpOp === "ne") return c !== 0;
    if (expr.cmpOp === "ult") return c < 0;
    if (expr.cmpOp === "ule") return c <= 0;
    if (expr.cmpOp === "ugt") return c > 0;
    return c >= 0;
  }
  return null;
}

function specExprEquals(a: SpecExpr, b: SpecExpr, budget: RequiresWorkBudget): boolean {
  if (!consumeRequiresWork(budget)) return false;
  if (a === b) return true;
  if (a.op !== b.op) return false;
  if (a.op === "param" && b.op === "param") return a.name === b.name;
  if (a.op === "lit" && b.op === "lit") {
    if (a.sort !== b.sort) return false;
    if (a.sort === "bool") return a.boolValue === b.boolValue;
    return u65Cmp(a.value, b.value) === 0;
  }
  if (a.op === "not" && b.op === "not") return specExprEquals(a.x, b.x, budget);
  if (a.op === "bitnot" && b.op === "bitnot") return specExprEquals(a.x, b.x, budget);
  if ((a.op === "zext" && b.op === "zext") || (a.op === "sext" && b.op === "sext") || (a.op === "trunc" && b.op === "trunc")) {
    return a.target === b.target && specExprEquals(a.x, b.x, budget);
  }
  if (a.op === "cmp" && b.op === "cmp") {
    return a.cmpOp === b.cmpOp && specExprEquals(a.a, b.a, budget) && specExprEquals(a.b, b.b, budget);
  }
  if (a.op === "bin" && b.op === "bin") {
    return a.binOp === b.binOp && specExprEquals(a.a, b.a, budget) && specExprEquals(a.b, b.b, budget);
  }
  if ((a.op === "and" && b.op === "and") || (a.op === "or" && b.op === "or")) {
    if (a.args.length !== b.args.length) return false;
    for (let i = 0; i < a.args.length; i++) {
      if (!specExprEquals(a.args[i] as SpecExpr, b.args[i] as SpecExpr, budget)) return false;
    }
    return true;
  }
  if (a.op === "ite" && b.op === "ite") {
    return specExprEquals(a.cond, b.cond, budget) && specExprEquals(a.thenExpr, b.thenExpr, budget) && specExprEquals(a.elseExpr, b.elseExpr, budget);
  }
  return false;
}

function specExprEntailsAtomic(premise: SpecExpr, goal: SpecExpr, budget: RequiresWorkBudget): boolean {
  if (specExprEquals(premise, goal, budget)) return true;
  if (premise.op === "cmp" && goal.op === "cmp") {
    if (flipCmpOp(premise.cmpOp) === goal.cmpOp && specExprEquals(premise.a, goal.b, budget) && specExprEquals(premise.b, goal.a, budget)) {
      return true;
    }
  }
  return false;
}

type CallerParamInterval = { lo: U65; hi: U65; max: U65 };

function flattenAndConjuncts(expr: SpecExpr, out: SpecExpr[], budget: RequiresWorkBudget): boolean {
  if (!consumeRequiresWork(budget)) return false;
  if (expr.op === "and") {
    for (let i = 0; i < expr.args.length; i++) {
      if (!flattenAndConjuncts(expr.args[i] as SpecExpr, out, budget)) return false;
    }
    return true;
  }
  out.push(expr);
  return true;
}

function narrowIntervalFromCmp(
  bounds: Map<string, CallerParamInterval>,
  paramName: string,
  cmpOp: SpecCmpOp,
  lit: U65,
): void {
  const cur = bounds.get(paramName);
  if (cur === undefined) return;
  if (cmpOp === "eq") {
    cur.lo = u65MaxVal(cur.lo, lit);
    cur.hi = u65MinVal(cur.hi, lit);
  } else if (cmpOp === "ule") {
    cur.hi = u65MinVal(cur.hi, lit);
  } else if (cmpOp === "ult") {
    const prev = u65Sub1(lit);
    if (prev !== null) {
      cur.hi = u65MinVal(cur.hi, prev);
    } else {
      cur.lo = { lo: 1, hi: 0, bit64: 0 };
      cur.hi = { lo: 0, hi: 0, bit64: 0 };
    }
  } else if (cmpOp === "uge") {
    cur.lo = u65MaxVal(cur.lo, lit);
  } else if (cmpOp === "ugt") {
    const next = u65Add1(lit, cur.max);
    if (next !== null) {
      cur.lo = u65MaxVal(cur.lo, next);
    } else {
      cur.lo = { lo: 1, hi: 0, bit64: 0 };
      cur.hi = { lo: 0, hi: 0, bit64: 0 };
    }
  }
}

function exprInterval(
  expr: SpecExpr,
  callerBounds: ReadonlyMap<string, CallerParamInterval>,
  budget: RequiresWorkBudget,
): { lo: U65; hi: U65 } | null {
  const c = evalConstU65(expr, budget);
  if (c !== null) return { lo: c.value, hi: c.value };
  if (expr.op === "param") {
    const b = callerBounds.get(expr.name);
    if (b === undefined || u65Cmp(b.lo, b.hi) > 0) return null;
    return { lo: b.lo, hi: b.hi };
  }
  return null;
}

function proveCallerExpr(
  goal: SpecExpr,
  callerConjuncts: readonly SpecExpr[],
  callerBounds: ReadonlyMap<string, CallerParamInterval>,
  budget: RequiresWorkBudget,
): boolean {
  if (!consumeRequiresWork(budget)) return false;
  if (goal.op === "and") {
    for (let i = 0; i < goal.args.length; i++) {
      if (!proveCallerExpr(goal.args[i] as SpecExpr, callerConjuncts, callerBounds, budget)) return false;
    }
    return true;
  }
  if (goal.op === "or") {
    for (let i = 0; i < goal.args.length; i++) {
      if (proveCallerExpr(goal.args[i] as SpecExpr, callerConjuncts, callerBounds, budget)) return true;
    }
    return false;
  }
  const constVal = evalConstBool(goal, budget);
  if (constVal !== null) return constVal;
  if (budget.remaining <= 0) return false;
  for (let i = 0; i < callerConjuncts.length; i++) {
    if (specExprEntailsAtomic(callerConjuncts[i] as SpecExpr, goal, budget)) return true;
    if (budget.remaining <= 0) return false;
  }
  if (goal.op === "cmp") {
    if (goal.cmpOp === "eq" || goal.cmpOp === "ule" || goal.cmpOp === "uge") {
      if (specExprEquals(goal.a, goal.b, budget)) return true;
      if (budget.remaining <= 0) return false;
    }
    const ia = exprInterval(goal.a, callerBounds, budget);
    const ib = exprInterval(goal.b, callerBounds, budget);
    if (ia !== null && ib !== null) {
      if (goal.cmpOp === "eq") {
        return u65Cmp(ia.lo, ia.hi) === 0 && u65Cmp(ib.lo, ib.hi) === 0 && u65Cmp(ia.lo, ib.lo) === 0;
      }
      if (goal.cmpOp === "ne") return u65Cmp(ia.hi, ib.lo) < 0 || u65Cmp(ib.hi, ia.lo) < 0;
      if (goal.cmpOp === "ult") return u65Cmp(ia.hi, ib.lo) < 0;
      if (goal.cmpOp === "ule") return u65Cmp(ia.hi, ib.lo) <= 0;
      if (goal.cmpOp === "ugt") return u65Cmp(ia.lo, ib.hi) > 0;
      if (goal.cmpOp === "uge") return u65Cmp(ia.lo, ib.hi) >= 0;
    }
  }
  return false;
}

/**
 * Proves that a callee specification's `requires` clauses and scalar parameter bounds hold at the
 * current call site given argument provenance and the caller's pure `requires` / parameter bounds.
 * Memoizes `let` resolution to preserve DAG sharing and enforces a strict aggregate work budget,
 * failing closed (`false`) whenever any precondition cannot be statically discharged within budget.
 */
function proveWasmCalleeRequires(
  calleeSpec: RoutineSpec,
  callerSpec: RoutineSpec,
  resolveArgProv: (pName: string) => WasmArgProv | null,
  isMemory64: boolean,
): boolean {
  let hasParamBounds = false;
  for (let i = 0; i < calleeSpec.params.length; i++) {
    const cp = calleeSpec.params[i] as SpecParam;
    if (cp.kind === "int" && (cp.min !== null || cp.max !== null)) {
      hasParamBounds = true;
      break;
    }
  }
  if (calleeSpec.requires.length === 0 && !hasParamBounds) return true;

  const budget: RequiresWorkBudget = { remaining: MAX_REQUIRES_WORK_NODES };
  const callerLetCache = new Map<string, SpecExpr | null>();
  const calleeLetCache = new Map<string, SpecExpr | null>();

  const callerBounds = new Map<string, CallerParamInterval>();
  for (let i = 0; i < callerSpec.params.length; i++) {
    const p = callerSpec.params[i] as SpecParam;
    if (p.kind !== "int") continue;
    const max = sortMaxU65(p.sort);
    if (max === null) continue;
    callerBounds.set(p.name, {
      lo: p.min ?? { lo: 0, hi: 0, bit64: 0 },
      hi: p.max ?? max,
      max,
    });
  }

  const callerConjuncts: SpecExpr[] = [];
  const emptySet = new Set<string>();
  for (let i = 0; i < callerSpec.requires.length; i++) {
    const pure = inlinePureCallerExpr(callerSpec.requires[i] as SpecExpr, callerSpec, 0, emptySet, callerLetCache, budget);
    if (budget.remaining <= 0) return false;
    if (pure !== null && !flattenAndConjuncts(pure, callerConjuncts, budget)) return false;
  }
  for (let i = 0; i < callerConjuncts.length; i++) {
    const c = callerConjuncts[i] as SpecExpr;
    if (c.op !== "cmp") continue;
    if (c.a.op === "param") {
      const lit = evalConstU65(c.b, budget);
      if (budget.remaining <= 0) return false;
      if (lit !== null) narrowIntervalFromCmp(callerBounds, c.a.name, c.cmpOp, lit.value);
    } else if (c.b.op === "param") {
      const lit = evalConstU65(c.a, budget);
      if (budget.remaining <= 0) return false;
      if (lit !== null) narrowIntervalFromCmp(callerBounds, c.b.name, flipCmpOp(c.cmpOp), lit.value);
    }
  }

  for (let i = 0; i < calleeSpec.requires.length; i++) {
    const sub = substituteCalleeRequiresExpr(
      calleeSpec.requires[i] as SpecExpr,
      calleeSpec,
      callerSpec,
      resolveArgProv,
      isMemory64,
      0,
      emptySet,
      calleeLetCache,
      budget,
    );
    if (sub === null || !proveCallerExpr(sub, callerConjuncts, callerBounds, budget)) return false;
  }

  for (let i = 0; i < calleeSpec.params.length; i++) {
    const cp = calleeSpec.params[i] as SpecParam;
    if (cp.kind !== "int") continue;
    if (cp.min !== null) {
      const minGoal: SpecExpr = {
        op: "cmp",
        cmpOp: "uge",
        a: { op: "param", name: cp.name },
        b: { op: "lit", sort: cp.sort, raw: "", value: cp.min, boolValue: false },
      };
      const sub = substituteCalleeRequiresExpr(minGoal, calleeSpec, callerSpec, resolveArgProv, isMemory64, 0, emptySet, calleeLetCache, budget);
      if (sub === null || !proveCallerExpr(sub, callerConjuncts, callerBounds, budget)) return false;
    }
    if (cp.max !== null) {
      const maxGoal: SpecExpr = {
        op: "cmp",
        cmpOp: "ule",
        a: { op: "param", name: cp.name },
        b: { op: "lit", sort: cp.sort, raw: "", value: cp.max, boolValue: false },
      };
      const sub = substituteCalleeRequiresExpr(maxGoal, calleeSpec, callerSpec, resolveArgProv, isMemory64, 0, emptySet, calleeLetCache, budget);
      if (sub === null || !proveCallerExpr(sub, callerConjuncts, callerBounds, budget)) return false;
    }
  }

  return true;
}

/**
 * Modular constant-time summary step for direct WebAssembly `call` and `return_call`.
 *
 * Precedent: Almeida et al. (`ct-verif`, USENIX Security 2016) and Barthe et al. (CCS 2014)
 * adapted to WebAssembly's isolated operand stack / locals + shared globals & linear memory.
 */
function stepWasmDirectCall(
  pre: WasmTaintState,
  pc: number,
  ins: WasmInsn,
  isTailCall: boolean,
  cfg: WasmCfg,
  spec: RoutineSpec,
  secrets: SpecSecrets,
  fixedPtrBases: readonly number[],
  model: WasmCtModelId,
  enforceCt: boolean,
  isMemory64: boolean,
  callCtx: WasmCallCtx,
): StepResult {
  const m = ins.mnemonic;
  const summaries = callCtx.callOpts?.calleeSummaries;
  if (summaries === undefined || summaries.length === 0) {
    return fail(
      isTailCall ? "ct-tail-call-unsupported" : "ct-call-unsupported",
      ins,
      "constant-time",
      m,
      isTailCall
        ? `tail calls inside secret-annotated wasm routines require verified calleeSummaries at offset 0x${ins.offset.toString(16)}`
        : `calls inside secret-annotated wasm routines require verified calleeSummaries at offset 0x${ins.offset.toString(16)}`,
    );
  }
  if (ins.imm.kind !== "u32") {
    return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `wasm '${m}' missing function index immediate at offset 0x${ins.offset.toString(16)}`);
  }
  const funcIdx = ins.imm.value;
  if (funcIdx < callCtx.importedFuncCount) {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      `func:${String(funcIdx)}`,
      `wasm ${isTailCall ? "tail call" : "call"} to imported function ${String(funcIdx)} cannot be verified constant-time at offset 0x${ins.offset.toString(16)}`,
    );
  }
  const defIdx = funcIdx - callCtx.importedFuncCount;
  if (defIdx < 0 || defIdx >= callCtx.mod.codes.length || defIdx >= callCtx.mod.functions.length) {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      `func:${String(funcIdx)}`,
      `wasm ${isTailCall ? "tail call" : "call"} target function ${String(funcIdx)} is out of module range at offset 0x${ins.offset.toString(16)}`,
    );
  }
  if (hasWasmSummaryCycle(callCtx.callerFuncIndex, funcIdx, summaries)) {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      "call-cycle",
      `wasm ${isTailCall ? "tail call" : "call"} to function ${String(funcIdx)} forms a call cycle at offset 0x${ins.offset.toString(16)}`,
    );
  }

  const summary = findWasmCalleeSummary(summaries, funcIdx);
  if (summary === null) {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      `func:${String(funcIdx)}`,
      `wasm callee function ${String(funcIdx)} has no verified side-channel summary at offset 0x${ins.offset.toString(16)}`,
    );
  }
  if (!summary.constantTime || summary.secretErasure !== "proved") {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      `func:${String(funcIdx)}`,
      `wasm callee function ${String(funcIdx)} is not proved constant-time and secret-erasing at offset 0x${ins.offset.toString(16)}`,
    );
  }
  const calleeBody = callCtx.mod.codes[defIdx] as WasmDecodedCodeBody;
  const closure = analyzeWasmCalleeClosure(
    callCtx.moduleBytes,
    callCtx.mod,
    callCtx.importedFuncCount,
    funcIdx,
    callCtx.callerFuncIndex,
  );
  if (closure.hasCycle) {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      "call-cycle",
      `wasm ${isTailCall ? "tail call" : "call"} to function ${String(funcIdx)} forms a call cycle at offset 0x${ins.offset.toString(16)}`,
    );
  }
  if (
    summary.bodySha256 !== closure.sha256 ||
    (summary.closureSha256 !== undefined && summary.closureSha256 !== closure.sha256)
  ) {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      `func:${String(funcIdx)}`,
      `wasm callee function ${String(funcIdx)} summary transitive closure digest disagrees with module bytecode at offset 0x${ins.offset.toString(16)}`,
    );
  }
  if (
    summary.model !== model ||
    summary.latencyTableSha256 !== callCtx.expectedLatSha ||
    summary.transferTablesSha256 !== callCtx.expectedTransferSha
  ) {
    return fail(
      "ct-callee-model-mismatch",
      ins,
      "interprocedural",
      `func:${String(funcIdx)}`,
      `wasm callee function ${String(funcIdx)} summary timing model or table digest disagrees with caller model '${model}' at offset 0x${ins.offset.toString(16)}`,
    );
  }

  const calleeFuncType = resolveWasmFuncTypeByIndex(callCtx.mod, callCtx.importedFuncCount, funcIdx);
  if (calleeFuncType === null) {
    return fail("ct-callee-unverified", ins, "interprocedural", `func:${String(funcIdx)}`, `missing type signature for wasm callee ${String(funcIdx)}`);
  }
  if (isTailCall && calleeFuncType.results.length !== cfg.funcResultCount) {
    return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `return_call callee result arity disagrees with caller at offset 0x${ins.offset.toString(16)}`);
  }

  // Build callee local & result sym types and resolve bindings via shared `buildWasmBindings`.
  const calleeLocalTypes: WasmSymType[] = [];
  for (let i = 0; i < calleeFuncType.params.length; i++) {
    const t = wasmTypeToSym(calleeFuncType.params[i] as WasmValType);
    if (t === null) return fail("ct-callee-unverified", ins, "interprocedural", `func:${String(funcIdx)}`, `unmodeled param type in wasm callee ${String(funcIdx)}`);
    calleeLocalTypes.push(t);
  }
  for (let i = 0; i < calleeBody.locals.length; i++) {
    const ld = calleeBody.locals[i] as (typeof calleeBody.locals)[number];
    const t = wasmTypeToSym(ld.valType);
    if (t === null) return fail("ct-callee-unverified", ins, "interprocedural", `func:${String(funcIdx)}`, `unmodeled local type in wasm callee ${String(funcIdx)}`);
    for (let k = 0; k < ld.count; k++) calleeLocalTypes.push(t);
  }
  const calleeResultTypes: WasmSymType[] = [];
  for (let i = 0; i < calleeFuncType.results.length; i++) {
    const rt = wasmTypeToSym(calleeFuncType.results[i] as WasmValType);
    if (rt === null) return fail("ct-callee-unverified", ins, "interprocedural", `func:${String(funcIdx)}`, `unmodeled result type in wasm callee ${String(funcIdx)}`);
    calleeResultTypes.push(rt);
  }
  const calleeBindings = buildWasmBindings(
    summary.spec,
    summary.hints ?? null,
    calleeFuncType.params.length,
    calleeResultTypes,
    calleeLocalTypes,
    isMemory64,
  );
  if (!calleeBindings.ok) {
    return fail("ct-callee-unverified", ins, "interprocedural", calleeBindings.code, `wasm callee ${String(funcIdx)} binding failed: ${calleeBindings.message}`);
  }
  if (calleeBindings.retExprs.size > 0) {
    return fail("ct-callee-unverified", ins, "interprocedural", "ret_exprs", `wasm callee ${String(funcIdx)} uses ret_exprs, which is not supported for side-channel summaries`);
  }

  const next = cloneState(pre, callCtx.byteBudget);
  if (callCtx.byteBudget.exceeded) {
    return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
  }

  const paramCount = calleeFuncType.params.length;
  const args: PoppedSlot[] = new Array<PoppedSlot>(paramCount);
  for (let i = paramCount - 1; i >= 0; i--) {
    const slot = popSlot(next);
    if (slot === null) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m} (0x${ins.offset.toString(16)})`);
    }
    args[i] = slot;
  }

  const calleeSecrets = summary.spec.secrets ?? null;
  const calleeSecParams = calleeSecrets !== null ? calleeSecrets.params : [];
  const calleeSecRets = calleeSecrets !== null ? calleeSecrets.returns : [];
  const calleeSecOuts = calleeSecrets !== null ? calleeSecrets.outputs : [];
  const calleeErases = calleeSecrets !== null ? calleeSecrets.erase.memory : [];

  // Helper to resolve a callee param name to its caller argument provenance.
  const resolveCalleeArgProv = (pName: string): WasmArgProv | null => {
    const loc = calleeBindings.paramBindings.get(pName);
    if (loc === undefined) return null;
    const localIdx = parseCanonicalWasmLocalIndex(loc);
    if (localIdx !== null && localIdx < paramCount) {
      const a = args[localIdx] as PoppedSlot;
      return { provKind: a.provKind, provParam: a.provParam, offLo: a.provOffLo, offHi: a.provOffHi };
    }
    const fixed = parseFixedAddrProv(loc, isMemory64);
    if (fixed !== null) {
      return { provKind: fixed.provKind, provParam: -1, offLo: fixed.offLo, offHi: fixed.offHi };
    }
    return null;
  };

  if (enforceCt) {
    const kindLabel = isTailCall ? "tail-call" : "call";
    // 1. Cleanliness: all globals must be Public (callee seeds globals Public).
    for (let g = 0; g < pre.globals.length; g++) {
      if ((pre.globals[g] as number) !== 0) {
        return fail(
          "ct-callee-dirty-call-site",
          ins,
          "interprocedural",
          "global" + String(g),
          `wasm global${String(g)} holds secret taint at ${kindLabel} to func ${String(funcIdx)} (0x${ins.offset.toString(16)})`,
        );
      }
    }
    // 1b. On tail-call (`return_call`), caller frame exits immediately: every caller local and
    // discarded stack slot below the arguments must already be Public.
    if (isTailCall) {
      for (let l = 0; l < pre.locals.length; l++) {
        if ((pre.locals[l] as number) !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            ins,
            "secret-erasure",
            "local" + String(l),
            `wasm local${String(l)} retains secret taint at return_call to func ${String(funcIdx)} (0x${ins.offset.toString(16)})`,
          );
        }
      }
      for (let s = 0; s < next.stackLen; s++) {
        if ((next.stack[s] as number) !== 0) {
          return fail(
            "ct-secret-reg-not-erased",
            ins,
            "secret-erasure",
            "stack" + String(s),
            `discarded operand stack slot ${String(s)} retains secret taint at return_call to func ${String(funcIdx)} (0x${ins.offset.toString(16)})`,
          );
        }
      }
    }
    // 1c. Shared linear memory cleanliness: if caller linear memory holds secret taint,
    // callee must have been verified under `entry.memTaint = 1` (i.e. accepts at least one secret pointee).
    let calleeAcceptsAnyPointee = false;
    for (let j = 0; j < calleeSecParams.length; j++) {
      const sp = calleeSecParams[j] as (typeof calleeSecParams)[number];
      if (sp.scope === "pointee" || sp.scope === "both") {
        calleeAcceptsAnyPointee = true;
        break;
      }
    }
    if (pre.memTaint !== 0 && !calleeAcceptsAnyPointee) {
      return fail(
        "ct-callee-dirty-call-site",
        ins,
        "interprocedural",
        `func:${String(funcIdx)}:linear-memory`,
        `secret linear memory is live at ${kindLabel} to public-memory wasm callee func ${String(funcIdx)} (0x${ins.offset.toString(16)})`,
      );
    }

    // 2. Argument classification checks (value + pointee).
    const argCoveredBySpec = new Uint8Array(paramCount);
    for (let i = 0; i < summary.spec.params.length; i++) {
      const cp = summary.spec.params[i] as SpecParam;
      let acceptsValue = false;
      let acceptsPointee = false;
      for (let j = 0; j < calleeSecParams.length; j++) {
        const sp = calleeSecParams[j] as (typeof calleeSecParams)[number];
        if (sp.name === cp.name) {
          if (sp.scope === "value" || sp.scope === "both") acceptsValue = true;
          if (sp.scope === "pointee" || sp.scope === "both") acceptsPointee = true;
        }
      }
      const loc = calleeBindings.paramBindings.get(cp.name);
      if (loc === undefined) {
        return fail("ct-callee-unverified", ins, "interprocedural", cp.name, `callee param '${cp.name}' has no resolved binding`);
      }
      const localIdx = parseCanonicalWasmLocalIndex(loc);
      let argProvKind = PROV_UNKNOWN;
      let argProvParam = -1;
      let argProvOffLo = 0;
      let argProvOffHi = 0;
      if (localIdx !== null) {
        if (localIdx >= paramCount) {
          return fail("ct-callee-unverified", ins, "interprocedural", cp.name, `callee param '${cp.name}' local${String(localIdx)} exceeds arity ${String(paramCount)}`);
        }
        argCoveredBySpec[localIdx] = 1;
        const arg = args[localIdx] as PoppedSlot;
        if (arg.taint !== 0 && !acceptsValue) {
          return fail(
            "ct-callee-secret-arg",
            ins,
            "interprocedural",
            `func:${String(funcIdx)}:${cp.name}`,
            `secret value passed to public parameter '${cp.name}' of wasm callee func ${String(funcIdx)} at offset 0x${ins.offset.toString(16)}`,
          );
        }
        argProvKind = arg.provKind;
        argProvParam = arg.provParam;
        argProvOffLo = arg.provOffLo;
        argProvOffHi = arg.provOffHi;
      } else {
        const fixed = parseFixedAddrProv(loc, isMemory64);
        if (fixed !== null) {
          argProvKind = fixed.provKind;
          argProvOffLo = fixed.offLo;
          argProvOffHi = fixed.offHi;
        }
      }
      if (cp.kind === "ptr") {
        let pointeeSecret = false;
        if (pre.unauthorizedSecretWrite !== 0) {
          pointeeSecret = true;
        } else if (pre.memTaint !== 0) {
          const cpSpan = resolveCanonicalWasmPtrSpan(cp);
          let containedInRIdx = -1;
          if (cpSpan !== null && cpSpan.fixedSpan !== null && cpSpan.fixedSpan > 0) {
            const resolved = resolveWasmAddrRegion(
              argProvKind,
              argProvParam,
              argProvOffLo,
              argProvOffHi,
              0,
              0,
              cpSpan.fixedSpan,
              isMemory64,
              callCtx.regionsMeta,
            );
            if (resolved !== null) {
              const rm = callCtx.regionsMeta[resolved.rIdx] as WasmRegionMeta;
              if (rm.fixedSpan !== null && resolved.eff >= 0 && resolved.eff + cpSpan.fixedSpan <= rm.fixedSpan) {
                containedInRIdx = resolved.rIdx;
              }
            }
          } else if (cpSpan !== null && cpSpan.spanParam !== null) {
            const lenProv = resolveCalleeArgProv(cpSpan.spanParam);
            const resolved = resolveWasmAddrRegion(
              argProvKind,
              argProvParam,
              argProvOffLo,
              argProvOffHi,
              0,
              0,
              0,
              isMemory64,
              callCtx.regionsMeta,
            );
            if (
              resolved !== null &&
              resolved.eff === 0 &&
              lenProv !== null &&
              lenProv.provKind === PROV_PARAM_INT &&
              (callCtx.regionsMeta[resolved.rIdx] as WasmRegionMeta).spanParamIdx >= 0 &&
              lenProv.provParam === (callCtx.regionsMeta[resolved.rIdx] as WasmRegionMeta).spanParamIdx
            ) {
              containedInRIdx = resolved.rIdx;
            }
          }
          if (containedInRIdx >= 0) {
            const row = callCtx.aliasMatrix[containedInRIdx] as readonly boolean[];
            for (let j = 0; j < callCtx.regionsMeta.length; j++) {
              if (row[j] === true && (pre.regions[j] as number) !== 0) pointeeSecret = true;
            }
          } else {
            pointeeSecret = true;
          }
        }
        if (pointeeSecret && !acceptsPointee) {
          return fail(
            "ct-callee-secret-arg",
            ins,
            "interprocedural",
            `func:${String(funcIdx)}:*${cp.name}`,
            `pointer to secret memory passed to public pointee parameter '${cp.name}' of wasm callee func ${String(funcIdx)} at offset 0x${ins.offset.toString(16)}`,
          );
        }
      }
    }
    // Fail closed if any unnamed positional argument carries secret taint.
    for (let k = 0; k < paramCount; k++) {
      if ((argCoveredBySpec[k] as number) === 0 && (args[k] as PoppedSlot).taint !== 0) {
        return fail(
          "ct-callee-secret-arg",
          ins,
          "interprocedural",
          `func:${String(funcIdx)}:arg${String(k)}`,
          `secret value passed in unbound argument ${String(k)} to wasm callee func ${String(funcIdx)} at offset 0x${ins.offset.toString(16)}`,
        );
      }
    }
  }

  // Verify every callee `disjointPairs` precondition against the actual call-site arguments
  // before applying the summary (fail closed on any unproven pair).
  let failedDisjointPair: [string, string] | null = null;
  for (let dp = 0; dp < summary.spec.disjointPairs.length; dp++) {
    const pair = summary.spec.disjointPairs[dp] as [string, string];
    if (
      !proveWasmCalleePairDisjoint(
        pair[0],
        pair[1],
        summary.spec,
        resolveCalleeArgProv,
        isMemory64,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
      )
    ) {
      failedDisjointPair = pair;
      break;
    }
  }
  if (enforceCt && failedDisjointPair !== null) {
    return fail(
      "ct-callee-unverified",
      ins,
      "interprocedural",
      `func:${String(funcIdx)}:disjoint:${failedDisjointPair[0]}:${failedDisjointPair[1]}`,
      `wasm ${isTailCall ? "tail call" : "call"} to func ${String(funcIdx)} does not prove callee disjoint_pairs precondition (${failedDisjointPair[0]}, ${failedDisjointPair[1]}) at offset 0x${ins.offset.toString(16)}`,
    );
  }

  // Apply callee summary effects:
  // If a disjointness precondition failed during fixpoint iteration (`!enforceCt`), refuse to
  // apply the callee's erasure/public-return summary and conservatively mark results Secret.
  if (failedDisjointPair !== null) {
    for (let ri = 0; ri < calleeFuncType.results.length; ri++) {
      if (!pushSlot(next, 1, PROV_UNKNOWN, -1, 0, 0)) {
        return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
      }
    }
    if (isTailCall) {
      if (!unwindStack(next, 0, cfg.funcResultCount)) {
        return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack unwind failed at return_call (0x${ins.offset.toString(16)})`);
      }
      return { ok: true, outs: [], returned: next };
    }
    return { ok: true, outs: [{ pc: pc + 1, state: next }], returned: null };
  }

  // 1. Callee proved all globals Public on exit.
  for (let g = 0; g < next.globals.length; g++) next.globals[g] = 0;

  // 2. Push callee results onto operand stack (both "secret" and "declassified" stay Secret in caller!).
  const calleeStackRetNames = new Map<number, string>();
  for (const [rName, rLoc] of calleeBindings.retBindings.entries()) {
    if (rLoc.startsWith("ret")) {
      const rest = rLoc.slice(3);
      const ri = /^(?:0|[1-9][0-9]*)$/.test(rest) ? Number(rest) : -1;
      if (ri >= 0) calleeStackRetNames.set(ri, rName);
    }
  }
  for (let ri = 0; ri < calleeFuncType.results.length; ri++) {
    const rName = calleeStackRetNames.get(ri);
    if (rName === undefined) {
      return fail("ct-callee-unverified", ins, "interprocedural", `func:${String(funcIdx)}:ret${String(ri)}`, `wasm callee ${String(funcIdx)} ret${String(ri)} has no spec return binding`);
    }
    let cls: SpecSecretClassification = "public";
    let reason: string | null = null;
    for (let j = 0; j < calleeSecRets.length; j++) {
      const sr = calleeSecRets[j] as (typeof calleeSecRets)[number];
      if (sr.name === rName) { cls = sr.classification; reason = sr.reason; break; }
    }
    if (!pushSlot(next, cls === "public" ? 0 : 1, PROV_UNKNOWN, -1, 0, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    if (enforceCt && cls === "declassified" && reason !== null && callCtx.transitiveDeclassified !== null) {
      callCtx.transitiveDeclassified.push({ target: `callee:func${String(funcIdx)}:return:${rName}`, reason });
    }
  }

  // 3. Propagate callee `secrets.outputs` into caller linear memory.
  for (let i = 0; i < calleeSecOuts.length; i++) {
    const co = calleeSecOuts[i] as SpecSecretOutput;
    const argProv = resolveCalleeArgProv(co.ptr);
    if (argProv !== null && co.offBytes.kind === "const" && co.lenBytes.kind === "const") {
      const offLo = co.offBytes.value >>> 0;
      const offHi = Math.floor(co.offBytes.value / 0x100000000) >>> 0;
      writeWasmSecretRegionStore(
        next,
        argProv.provKind,
        argProv.provParam,
        argProv.offLo,
        argProv.offHi,
        offLo,
        offHi,
        co.lenBytes.value,
        isMemory64,
        spec,
        secrets,
        fixedPtrBases,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
        callCtx.byteBudget,
      );
      if (callCtx.byteBudget.exceeded) {
        return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
      }
    } else {
      // Dynamic output span: check if it maps cleanly to a caller full-span writable param, else unauthorized.
      let handled = false;
      if (argProv !== null && co.offBytes.kind === "const" && co.offBytes.value === 0 && co.lenBytes.kind === "param") {
        const lenProv = resolveCalleeArgProv(co.lenBytes.name);
        const resolved = resolveWasmAddrRegion(
          argProv.provKind,
          argProv.provParam,
          argProv.offLo,
          argProv.offHi,
          0,
          0,
          0,
          isMemory64,
          callCtx.regionsMeta,
        );
        if (
          resolved !== null &&
          resolved.eff === 0 &&
          lenProv !== null &&
          lenProv.provKind === PROV_PARAM_INT &&
          (callCtx.regionsMeta[resolved.rIdx] as WasmRegionMeta).writable &&
          (callCtx.regionsMeta[resolved.rIdx] as WasmRegionMeta).spanParamIdx === lenProv.provParam
        ) {
          const row = callCtx.aliasMatrix[resolved.rIdx] as readonly boolean[];
          for (let j = 0; j < callCtx.regionsMeta.length; j++) {
            if (row[j] === true) {
              next.regions[j] = 1;
              next.regionMaps[j] = UNIFORM_REGION_TAINT;
            }
          }
          next.memTaint = 1;
          next.wroteSecretMem = 1;
          handled = true;
        }
      }
      if (!handled) {
        next.memTaint = 1;
        next.wroteSecretMem = 1;
        next.unauthorizedSecretWrite = 1;
      }
    }
    if (enforceCt && co.classification === "declassified" && co.reason !== null && callCtx.transitiveDeclassified !== null) {
      callCtx.transitiveDeclassified.push({ target: `callee:func${String(funcIdx)}:output:${co.ptr}`, reason: co.reason });
    }
  }

  // 4. Strong-clear spans independently proved zeroed by callee (`secretErasure === "proved"`).
  // Callee memory-erasure proofs hold under `summary.spec.requires` (and scalar param bounds),
  // so discharge those preconditions at the call site before clearing taint; otherwise keep taint.
  if (
    summary.constantTime &&
    summary.secretErasure === "proved" &&
    calleeErases.length > 0 &&
    proveWasmCalleeRequires(summary.spec, spec, resolveCalleeArgProv, isMemory64)
  ) {
    for (let i = 0; i < calleeErases.length; i++) {
      const em = calleeErases[i] as SpecSecretEraseMemory;
      if (wasmCalleeOutputsOverlapErase(calleeSecOuts, em.ptr, em.offBytes, em.lenBytes)) continue;
      const argProv = resolveCalleeArgProv(em.ptr);
      if (argProv === null) continue;
      if (em.offBytes.kind === "const" && em.lenBytes.kind === "const" && em.lenBytes.value > 0) {
        const offLo = em.offBytes.value >>> 0;
        const offHi = Math.floor(em.offBytes.value / 0x100000000) >>> 0;
        writeWasmPublicRegionClear(
          next,
          argProv.provKind,
          argProv.provParam,
          argProv.offLo,
          argProv.offHi,
          offLo,
          offHi,
          em.lenBytes.value,
          PROV_UNKNOWN,
          -1,
          isMemory64,
          callCtx.regionsMeta,
          callCtx.aliasMatrix,
          callCtx.byteBudget,
        );
        if (callCtx.byteBudget.exceeded) {
          return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
        }
      } else if (em.offBytes.kind === "const" && em.offBytes.value === 0 && em.lenBytes.kind === "param") {
        const lenProv = resolveCalleeArgProv(em.lenBytes.name);
        if (lenProv !== null && lenProv.provKind === PROV_PARAM_INT) {
          writeWasmPublicRegionClear(
            next,
            argProv.provKind,
            argProv.provParam,
            argProv.offLo,
            argProv.offHi,
            0,
            0,
            0,
            lenProv.provKind,
            lenProv.provParam,
            isMemory64,
            callCtx.regionsMeta,
            callCtx.aliasMatrix,
            callCtx.byteBudget,
          );
        }
      }
    }
  }

  if (enforceCt && callCtx.transitiveDeclassified !== null) {
    for (let i = 0; i < summary.declassified.length; i++) {
      const d = summary.declassified[i] as DeclassifiedEntry;
      callCtx.transitiveDeclassified.push({ target: `callee:func${String(funcIdx)}:${d.target}`, reason: d.reason });
    }
  }

  if (isTailCall) {
    if (!unwindStack(next, 0, cfg.funcResultCount)) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack unwind failed at return_call (0x${ins.offset.toString(16)})`);
    }
    return { ok: true, outs: [], returned: next };
  }
  return { ok: true, outs: [{ pc: pc + 1, state: next }], returned: null };
}

type OutEdge = { pc: number; state: WasmTaintState };
type StepResult = { ok: true; outs: OutEdge[]; returned: WasmTaintState | null } | SideChannelViolation;

function stepWasmInsn(
  pre: WasmTaintState,
  pc: number,
  ins: WasmInsn,
  cfg: WasmCfg,
  spec: RoutineSpec,
  secrets: SpecSecrets,
  fixedPtrBases: readonly number[],
  model: WasmCtModelId,
  enforceCt: boolean,
  isMemory64: boolean,
  callCtx: WasmCallCtx,
): StepResult {
  const m = ins.mnemonic;

  if (m === "call_indirect") {
    return fail("ct-call-unsupported", ins, "constant-time", m, `indirect calls inside secret-annotated wasm routines are not supported at offset 0x${ins.offset.toString(16)}`);
  }
  if (m === "return_call_indirect") {
    return fail("ct-tail-call-unsupported", ins, "constant-time", m, `indirect tail calls inside secret-annotated wasm routines are not supported at offset 0x${ins.offset.toString(16)}`);
  }
  if (m === "call") {
    return stepWasmDirectCall(pre, pc, ins, false, cfg, spec, secrets, fixedPtrBases, model, enforceCt, isMemory64, callCtx);
  }
  if (m === "return_call") {
    return stepWasmDirectCall(pre, pc, ins, true, cfg, spec, secrets, fixedPtrBases, model, enforceCt, isMemory64, callCtx);
  }
  if (m === "unreachable") {
    return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `unreachable instruction is not supported in secret-annotated wasm32 routines at offset 0x${ins.offset.toString(16)}`);
  }

  const latency = lookupWasm32Latency(m, model);
  if (latency === null) {
    return fail("ct-unclassified-insn", ins, "latency-table", m, `wasm32 instruction '${m}' is absent from latency table '${model}' at offset 0x${ins.offset.toString(16)}`);
  }
  const arity = opStackArity(m);
  if (arity === null) {
    return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `wasm32 instruction '${m}' has no taint stack-arity entry at offset 0x${ins.offset.toString(16)}`);
  }

  const next = cloneState(pre, callCtx.byteBudget);
  if (callCtx.byteBudget.exceeded) {
    return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
  }
  const nextPc = pc + 1;

  // Control-flow transfers (with exact WebAssembly operand-stack unwinding)
  if (m === "return") {
    if (!unwindStack(next, 0, cfg.funcResultCount)) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at return (0x${ins.offset.toString(16)})`);
    }
    return { ok: true, outs: [], returned: next };
  }
  if (m === "end") {
    if (pc === cfg.funcEndPc) {
      if (!unwindStack(next, 0, cfg.funcResultCount)) {
        return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at function end (0x${ins.offset.toString(16)})`);
      }
      return { ok: true, outs: [], returned: next };
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "else") {
    const endPc = cfg.elseEndPc[pc] as number;
    return { ok: true, outs: [{ pc: endPc + 1, state: next }], returned: null };
  }
  if (m === "block" || m === "loop" || m === "nop") {
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "if") {
    const cond = popSlot(next);
    if (cond === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at if (0x${ins.offset.toString(16)})`);
    if (enforceCt && cond.taint !== 0) {
      return fail("ct-secret-branch", ins, "constant-time", "if", `wasm32 'if' condition depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const elsePc = cfg.ifElsePc[pc] as number;
    const endPc = cfg.ifEndPc[pc] as number;
    const falseTarget = elsePc >= 0 ? elsePc + 1 : endPc + 1;
    const falseState = cloneState(next, callCtx.byteBudget);
    if (callCtx.byteBudget.exceeded) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
    }
    return {
      ok: true,
      outs: [
        { pc: nextPc, state: next },
        { pc: falseTarget, state: falseState },
      ],
      returned: null,
    };
  }
  if (m === "br") {
    const edges = cfg.branchEdges[pc] as BranchEdge[];
    const edge = edges[0];
    if (edge === undefined) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `missing br target at 0x${ins.offset.toString(16)}`);
    if (!unwindStack(next, edge.targetBase, edge.arity)) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack unwind failed at br (0x${ins.offset.toString(16)})`);
    }
    if (edge.isReturn) {
      return { ok: true, outs: [], returned: next };
    }
    return { ok: true, outs: [{ pc: edge.targetPc, state: next }], returned: null };
  }
  if (m === "br_if") {
    const cond = popSlot(next);
    if (cond === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at br_if (0x${ins.offset.toString(16)})`);
    if (enforceCt && cond.taint !== 0) {
      return fail("ct-secret-branch", ins, "constant-time", "br_if", `wasm32 'br_if' condition depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const edges = cfg.branchEdges[pc] as BranchEdge[];
    const edge = edges[0];
    if (edge === undefined) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `missing br_if target at 0x${ins.offset.toString(16)}`);
    const takenState = cloneState(next, callCtx.byteBudget);
    if (callCtx.byteBudget.exceeded) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
    }
    if (!unwindStack(takenState, edge.targetBase, edge.arity)) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack unwind failed at br_if (0x${ins.offset.toString(16)})`);
    }
    if (edge.isReturn) {
      return { ok: true, outs: [{ pc: nextPc, state: next }], returned: takenState };
    }
    return {
      ok: true,
      outs: [
        { pc: nextPc, state: next },
        { pc: edge.targetPc, state: takenState },
      ],
      returned: null,
    };
  }
  if (m === "br_table") {
    const idx = popSlot(next);
    if (idx === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at br_table (0x${ins.offset.toString(16)})`);
    if (enforceCt && idx.taint !== 0) {
      return fail("ct-secret-indirect-branch", ins, "constant-time", "br_table", `wasm32 'br_table' index depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const edges = cfg.branchEdges[pc] as BranchEdge[];
    const outs: OutEdge[] = [];
    let returned: WasmTaintState | null = null;
    for (let i = 0; i < edges.length; i++) {
      const edge = edges[i] as BranchEdge;
      const targetState = cloneState(next, callCtx.byteBudget);
      if (callCtx.byteBudget.exceeded) {
        return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
      }
      if (!unwindStack(targetState, edge.targetBase, edge.arity)) {
        return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack unwind failed at br_table (0x${ins.offset.toString(16)})`);
      }
      if (edge.isReturn) {
        if (returned === null) {
          returned = targetState;
        } else {
          const jr = joinStateInto(returned, targetState, callCtx.regionsMeta, callCtx.byteBudget);
          if (!jr.ok) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `inconsistent return stack height at br_table (0x${ins.offset.toString(16)})`);
          if (callCtx.byteBudget.exceeded) {
            return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
          }
        }
      } else {
        outs.push({ pc: edge.targetPc, state: targetState });
      }
    }
    return { ok: true, outs, returned };
  }

  // Constants with address provenance (fail closed on unexpected immediate kind)
  if (m === "i32.const") {
    if (ins.imm.kind !== "i32") {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `i32.const missing i32 immediate at 0x${ins.offset.toString(16)}`);
    }
    if (!pushSlot(next, 0, PROV_CONST_ADDR, -1, ins.imm.value >>> 0, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "i64.const") {
    if (ins.imm.kind !== "i64") {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `i64.const missing i64 immediate at 0x${ins.offset.toString(16)}`);
    }
    if (!pushSlot(next, 0, PROV_CONST_ADDR, -1, ins.imm.lo >>> 0, ins.imm.hi >>> 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // Locals and globals
  if (m === "local.get") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.locals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range local.get at 0x${ins.offset.toString(16)}`);
    }
    const li = ins.imm.value;
    if (
      !pushSlot(
        next,
        next.locals[li] as number,
        next.localProvKind[li] as number,
        next.localProvParam[li] as number,
        next.localProvOffLo[li] as number,
        next.localProvOffHi[li] as number,
      )
    ) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "local.set") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.locals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range local.set at 0x${ins.offset.toString(16)}`);
    }
    const v = popSlot(next);
    if (v === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at local.set`);
    const li = ins.imm.value;
    next.locals[li] = v.taint;
    next.localProvKind[li] = v.provKind;
    next.localProvParam[li] = v.provParam;
    next.localProvOffLo[li] = v.provOffLo;
    next.localProvOffHi[li] = v.provOffHi;
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "local.tee") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.locals.length || next.stackLen <= 0) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `invalid local.tee at 0x${ins.offset.toString(16)}`);
    }
    const li = ins.imm.value;
    const top = next.stackLen - 1;
    next.locals[li] = next.stack[top] as number;
    next.localProvKind[li] = next.stackProvKind[top] as number;
    next.localProvParam[li] = next.stackProvParam[top] as number;
    next.localProvOffLo[li] = next.stackProvOffLo[top] as number;
    next.localProvOffHi[li] = next.stackProvOffHi[top] as number;
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "global.get") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.globals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range global.get at 0x${ins.offset.toString(16)}`);
    }
    if (!pushSlot(next, next.globals[ins.imm.value] as number, PROV_UNKNOWN, -1, 0, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "global.set") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.globals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range global.set at 0x${ins.offset.toString(16)}`);
    }
    const v = popSlot(next);
    if (v === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at global.set`);
    next.globals[ins.imm.value] = v.taint;
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // Pointer-offset addition provenance (`i32.add` / `i64.add`)
  if (m === "i32.add") {
    const b = popSlot(next);
    const a = popSlot(next);
    if (a === null || b === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at i32.add`);
    const tOut = a.taint | b.taint;
    let pKind = PROV_UNKNOWN;
    let pParam = -1;
    let pOffLo = 0;
    if (tOut === 0 && a.provOffHi === 0 && b.provOffHi === 0) {
      if (a.provKind === PROV_PARAM_PTR && b.provKind === PROV_CONST_ADDR) {
        const sum = (a.provOffLo >>> 0) + (b.provOffLo >>> 0);
        if (sum <= 0xffffffff) { pKind = PROV_PARAM_PTR; pParam = a.provParam; pOffLo = sum >>> 0; }
      } else if (b.provKind === PROV_PARAM_PTR && a.provKind === PROV_CONST_ADDR) {
        const sum = (b.provOffLo >>> 0) + (a.provOffLo >>> 0);
        if (sum <= 0xffffffff) { pKind = PROV_PARAM_PTR; pParam = b.provParam; pOffLo = sum >>> 0; }
      } else if (a.provKind === PROV_CONST_ADDR && b.provKind === PROV_CONST_ADDR) {
        pKind = PROV_CONST_ADDR;
        pOffLo = ((a.provOffLo >>> 0) + (b.provOffLo >>> 0)) >>> 0;
      }
    }
    if (!pushSlot(next, tOut, pKind, pParam, pOffLo, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "i64.add") {
    const b = popSlot(next);
    const a = popSlot(next);
    if (a === null || b === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at i64.add`);
    const tOut = a.taint | b.taint;
    let pKind = PROV_UNKNOWN;
    let pParam = -1;
    let pOffLo = 0;
    let pOffHi = 0;
    if (tOut === 0) {
      const loSum = (a.provOffLo >>> 0) + (b.provOffLo >>> 0);
      const carry = loSum >= 0x100000000 ? 1 : 0;
      const hiSum = (a.provOffHi >>> 0) + (b.provOffHi >>> 0) + carry;
      if (a.provKind === PROV_PARAM_PTR && b.provKind === PROV_CONST_ADDR) {
        if (hiSum < 0x100000000) { pKind = PROV_PARAM_PTR; pParam = a.provParam; pOffLo = loSum >>> 0; pOffHi = hiSum >>> 0; }
      } else if (b.provKind === PROV_PARAM_PTR && a.provKind === PROV_CONST_ADDR) {
        if (hiSum < 0x100000000) { pKind = PROV_PARAM_PTR; pParam = b.provParam; pOffLo = loSum >>> 0; pOffHi = hiSum >>> 0; }
      } else if (a.provKind === PROV_CONST_ADDR && b.provKind === PROV_CONST_ADDR) {
        pKind = PROV_CONST_ADDR;
        pOffLo = loSum >>> 0;
        pOffHi = hiSum >>> 0;
      }
    }
    if (!pushSlot(next, tOut, pKind, pParam, pOffLo, pOffHi)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // Fail closed on multi-memory index != 0 until side-channel verifier tracks per-memory taint.
  if (
    ((ins.imm.kind === "memarg" || ins.imm.kind === "memarg_lane" || ins.imm.kind === "mem_zero" || ins.imm.kind === "mem_init") &&
      ins.imm.memIdx !== 0) ||
    (ins.imm.kind === "mem_copy" && (ins.imm.dstMemIdx !== 0 || ins.imm.srcMemIdx !== 0))
  ) {
    return fail(
      "ct-unmodeled-insn",
      ins,
      "taint-transfer",
      m,
      `multi-memory access in '${m}' is not modeled in side-channel verifier at offset 0x${ins.offset.toString(16)}`,
    );
  }

  // WebAssembly Threads & Atomics (0xfe) on unshared memory
  if (ins.opcode === 0xfe) {
    const sub = ins.subOpcode;
    if (sub === 0x03) {
      // atomic.fence: stack-neutral barrier
      return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
    }
    if (sub === 0x00) {
      // memory.atomic.notify: [addr, count] -> [i32]
      const cnt = popSlot(next);
      const addr = popSlot(next);
      if (cnt === null || addr === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
      if (enforceCt && addr.taint !== 0) {
        return fail("ct-secret-mem-addr", ins, "constant-time", m, `atomic notify '${m}' address depends on secret data at offset 0x${ins.offset.toString(16)}`);
      }
      if (enforceCt && latency === "variable" && (cnt.taint !== 0 || next.memTaint !== 0)) {
        return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency '${m}' operates on secret count or secret memory at offset 0x${ins.offset.toString(16)}`);
      }
      if (!pushSlot(next, 0, PROV_UNKNOWN, -1, 0, 0)) {
        return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
      }
      return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
    }
    if (sub === 0x01 || sub === 0x02) {
      // memory.atomic.wait32 / wait64: [addr, expected, timeout] -> [i32]
      const timeout = popSlot(next);
      const exp = popSlot(next);
      const addr = popSlot(next);
      if (timeout === null || exp === null || addr === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
      if (enforceCt && addr.taint !== 0) {
        return fail("ct-secret-mem-addr", ins, "constant-time", m, `atomic wait '${m}' address depends on secret data at offset 0x${ins.offset.toString(16)}`);
      }
      if (enforceCt && latency === "variable" && (timeout.taint !== 0 || exp.taint !== 0 || next.memTaint !== 0)) {
        return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency '${m}' depends on secret operand or secret memory at offset 0x${ins.offset.toString(16)}`);
      }
      if (!pushSlot(next, 0, PROV_UNKNOWN, -1, 0, 0)) {
        return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
      }
      return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
    }
    if (sub !== null && sub >= 0x1e && sub <= 0x4e) {
      // Atomic RMW (0x1e..0x47) and cmpxchg (0x48..0x4e)
      const isCmpxchg = sub >= 0x48;
      const val = popSlot(next);
      const exp = isCmpxchg ? popSlot(next) : null;
      const addr = popSlot(next);
      if (val === null || addr === null || (isCmpxchg && exp === null)) {
        return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
      }
      if (enforceCt && addr.taint !== 0) {
        return fail("ct-secret-mem-addr", ins, "constant-time", m, `atomic '${m}' address depends on secret data at offset 0x${ins.offset.toString(16)}`);
      }
      const expTaint = exp !== null ? exp.taint : 0;
      const oldMemTaint = next.memTaint;
      // Implicit old-memory taint (`oldMemTaint`) or any secret explicit operand fails variable-latency CT!
      if (enforceCt && latency === "variable" && (val.taint !== 0 || expTaint !== 0 || oldMemTaint !== 0)) {
        return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency atomic '${m}' depends on secret operand or secret memory at offset 0x${ins.offset.toString(16)}`);
      }
      if (val.taint !== 0) {
        if (ins.imm.kind !== "memarg") {
          return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `atomic '${m}' missing memarg immediate at offset 0x${ins.offset.toString(16)}`);
        }
        if (!isMemory64 && ins.imm.offsetHi !== 0) {
          return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `64-bit memarg offset is disallowed in wasm32 side-channel verifier at offset 0x${ins.offset.toString(16)}`);
        }
        const width = storeWidthBytes(m);
        writeWasmSecretRegionStore(
          next,
          addr.provKind,
          addr.provParam,
          addr.provOffLo,
          addr.provOffHi,
          ins.imm.offset,
          ins.imm.offsetHi,
          width,
          isMemory64,
          spec,
          secrets,
          fixedPtrBases,
          callCtx.regionsMeta,
          callCtx.aliasMatrix,
          callCtx.byteBudget,
        );
        if (callCtx.byteBudget.exceeded) {
          return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
        }
      }
      if (!pushSlot(next, oldMemTaint, PROV_UNKNOWN, -1, 0, 0)) {
        return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
      }
      return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
    }
    // Atomic loads (0x10..0x16) and stores (0x17..0x1d) fall through to isLoadMnemonic / isStoreMnemonic below.
  }

  // Memory loads and stores
  if (isLoadMnemonic(m)) {
    const addr = popSlot(next);
    if (addr === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && addr.taint !== 0) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `${isMemory64 ? "wasm64" : "wasm32"} load '${m}' address depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const memOffLo = ins.imm.kind === "memarg" || ins.imm.kind === "memarg_lane" ? ins.imm.offset : 0;
    const memOffHi = ins.imm.kind === "memarg" || ins.imm.kind === "memarg_lane" ? ins.imm.offsetHi : 0;
    const lWidth = loadWidthBytes(m);
    const loadedTaint = readWasmMemTaint(
      next,
      addr.provKind,
      addr.provParam,
      addr.provOffLo,
      addr.provOffHi,
      memOffLo,
      memOffHi,
      lWidth,
      isMemory64,
      callCtx.regionsMeta,
      callCtx.aliasMatrix,
    );
    if (enforceCt && latency === "variable" && loadedTaint !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency load '${m}' reads secret memory at offset 0x${ins.offset.toString(16)}`);
    }
    if (!pushSlot(next, loadedTaint, PROV_UNKNOWN, -1, 0, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (isStoreMnemonic(m)) {
    const val = popSlot(next);
    const addr = popSlot(next);
    if (val === null || addr === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && addr.taint !== 0) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `${isMemory64 ? "wasm64" : "wasm32"} store '${m}' address depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (enforceCt && latency === "variable" && val.taint !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency store '${m}' writes secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (ins.imm.kind !== "memarg" && ins.imm.kind !== "memarg_lane") {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `store '${m}' missing memarg immediate at offset 0x${ins.offset.toString(16)}`);
    }
    if (!isMemory64 && ins.imm.offsetHi !== 0) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `64-bit memarg offset is disallowed in wasm32 side-channel verifier at offset 0x${ins.offset.toString(16)}`);
    }
    const width = storeWidthBytes(m);
    if (val.taint !== 0) {
      writeWasmSecretRegionStore(
        next,
        addr.provKind,
        addr.provParam,
        addr.provOffLo,
        addr.provOffHi,
        ins.imm.offset,
        ins.imm.offsetHi,
        width,
        isMemory64,
        spec,
        secrets,
        fixedPtrBases,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
        callCtx.byteBudget,
      );
    } else if (width > 0) {
      writeWasmPublicRegionClear(
        next,
        addr.provKind,
        addr.provParam,
        addr.provOffLo,
        addr.provOffHi,
        ins.imm.offset,
        ins.imm.offsetHi,
        width,
        PROV_UNKNOWN,
        -1,
        isMemory64,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
        callCtx.byteBudget,
      );
    }
    if (callCtx.byteBudget.exceeded) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "memory.copy") {
    const len = popSlot(next);
    const src = popSlot(next);
    const dst = popSlot(next);
    if (len === null || src === null || dst === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at memory.copy`);
    if (enforceCt && (src.taint !== 0 || dst.taint !== 0)) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `memory.copy address depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (enforceCt && len.taint !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `memory.copy length depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const w =
      len.provKind === PROV_CONST_ADDR && len.provOffHi <= SAFE_U64_MAX_HI32
        ? len.provOffHi * 0x100000000 + (len.provOffLo >>> 0)
        : 0;
    const srcTaint =
      w > 0
        ? readWasmMemTaint(
            next,
            src.provKind,
            src.provParam,
            src.provOffLo,
            src.provOffHi,
            0,
            0,
            w,
            isMemory64,
            callCtx.regionsMeta,
            callCtx.aliasMatrix,
          )
        : next.memTaint;
    if (srcTaint !== 0) {
      writeWasmSecretRegionStore(
        next,
        dst.provKind,
        dst.provParam,
        dst.provOffLo,
        dst.provOffHi,
        0,
        0,
        w,
        isMemory64,
        spec,
        secrets,
        fixedPtrBases,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
        callCtx.byteBudget,
      );
    } else {
      writeWasmPublicRegionClear(
        next,
        dst.provKind,
        dst.provParam,
        dst.provOffLo,
        dst.provOffHi,
        0,
        0,
        w,
        len.provKind,
        len.provParam,
        isMemory64,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
        callCtx.byteBudget,
      );
    }
    if (callCtx.byteBudget.exceeded) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "memory.fill") {
    const len = popSlot(next);
    const val = popSlot(next);
    const dst = popSlot(next);
    if (len === null || val === null || dst === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at memory.fill`);
    if (enforceCt && dst.taint !== 0) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `memory.fill destination depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (enforceCt && len.taint !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `memory.fill length depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const w =
      len.provKind === PROV_CONST_ADDR && len.provOffHi <= SAFE_U64_MAX_HI32
        ? len.provOffHi * 0x100000000 + (len.provOffLo >>> 0)
        : 0;
    if (val.taint !== 0) {
      writeWasmSecretRegionStore(
        next,
        dst.provKind,
        dst.provParam,
        dst.provOffLo,
        dst.provOffHi,
        0,
        0,
        w,
        isMemory64,
        spec,
        secrets,
        fixedPtrBases,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
        callCtx.byteBudget,
      );
    } else {
      writeWasmPublicRegionClear(
        next,
        dst.provKind,
        dst.provParam,
        dst.provOffLo,
        dst.provOffHi,
        0,
        0,
        w,
        len.provKind,
        len.provParam,
        isMemory64,
        callCtx.regionsMeta,
        callCtx.aliasMatrix,
        callCtx.byteBudget,
      );
    }
    if (callCtx.byteBudget.exceeded) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(callCtx.byteBudget.limit)} bytes)`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // select / select_t: top of stack is condition
  if (m === "select" || m === "select_t") {
    const cond = popSlot(next);
    const v2 = popSlot(next);
    const v1 = popSlot(next);
    if (cond === null || v2 === null || v1 === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && latency === "fixed_public_ctrl" && cond.taint !== 0) {
      return fail(
        "ct-secret-var-latency",
        ins,
        "constant-time",
        m + ":cond",
        `model '${model}' refuses secret-conditioned '${m}' at offset 0x${ins.offset.toString(16)}`,
      );
    }
    if (!pushSlot(next, cond.taint | v1.taint | v2.taint, PROV_UNKNOWN, -1, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // Binary shifts/rotates (fixed_public_ctrl: top of stack is count operand)
  if (latency === "fixed_public_ctrl" && arity.pops === 2 && arity.pushes === 1) {
    const cnt = popSlot(next);
    const val = popSlot(next);
    if (cnt === null || val === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && cnt.taint !== 0) {
      return fail(
        "ct-secret-var-latency",
        ins,
        "constant-time",
        m + ":count",
        `instruction '${m}' uses secret shift/rotate count at offset 0x${ins.offset.toString(16)}`,
      );
    }
    if (!pushSlot(next, val.taint | cnt.taint, PROV_UNKNOWN, -1, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // General dataflow op
  let tOut = 0;
  for (let i = 0; i < arity.pops; i++) {
    const v = popSlot(next);
    if (v === null) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    tOut |= v.taint;
  }
  if (enforceCt && latency === "variable" && tOut !== 0) {
    return fail(
      "ct-secret-var-latency",
      ins,
      "constant-time",
      m,
      `variable-latency wasm32 instruction '${m}' receives secret operand at offset 0x${ins.offset.toString(16)}`,
    );
  }
  for (let i = 0; i < arity.pushes; i++) {
    if (!pushSlot(next, tOut, PROV_UNKNOWN, -1, 0)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
  }
  return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
}

export function verifySideChannelWasm32(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: Wasm32CtModelId = "wasm32-ct-v1",
  features?: WasmFeatureSet,
  callOpts: WasmSideChannelCallOptions | null = null,
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, false, false, features, callOpts);
}

export function verifySideChannelWasm64(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: Wasm64CtModelId = "wasm64-ct-v1",
  features?: WasmFeatureSet,
  callOpts: WasmSideChannelCallOptions | null = null,
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, true, false, features, callOpts);
}

export function verifySideChannelWasm32Threads(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: WasmThreadsCtModelId = "wasm32-threads-ct-v1",
  features?: WasmFeatureSet,
  callOpts: WasmSideChannelCallOptions | null = null,
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, false, true, features, callOpts);
}

export function verifySideChannelWasm64Threads(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: WasmThreadsCtModelId = "wasm64-threads-ct-v1",
  features?: WasmFeatureSet,
  callOpts: WasmSideChannelCallOptions | null = null,
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, true, true, features, callOpts);
}

function verifySideChannelWasmImpl(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: WasmCtModelId,
  isMemory64: boolean,
  allowThreads: boolean,
  features?: WasmFeatureSet,
  callOpts: WasmSideChannelCallOptions | null = null,
): SideChannelResult {
  const targetName = allowThreads
    ? (isMemory64 ? "wasm64-threads" : "wasm32-threads")
    : (isMemory64 ? "wasm64" : "wasm32");
  const secrets = spec.secrets ?? null;
  if (secrets === null) {
    return fail("prove-no-secrets-declared", null, "spec", "secrets", "spec.json has no secrets block");
  }
  if (hints !== null && hints.target !== targetName) {
    return fail("ct-binding-mismatch", null, "entry-binding", hints.target, `${targetName} side-channel verifier requires hints.target '${targetName}', got '${hints.target}'`);
  }
  const decoded = decodeWasmModule(moduleBytes, { simd: true, memory64: isMemory64, threads: allowThreads, features });
  if (!decoded.ok) {
    return fail("ct-unmodeled-insn", null, "decode", decoded.code, decoded.message);
  }
  const mod = decoded.module;
  let hasMemory0 = false;
  let mem0Is64 = false;
  for (let i = 0; i < mod.imports.length; i++) {
    const im = mod.imports[i] as (typeof mod.imports)[number];
    if (im.desc.kind === "memory") {
      if (im.desc.memoryType.limits.shared === true) {
        return fail(
          "ct-shared-memory-unsupported",
          null,
          "constant-time",
          "shared-memory",
          "side-channel verification unconditionally refuses shared linear memory modules",
        );
      }
      if (!hasMemory0) { hasMemory0 = true; mem0Is64 = im.desc.memoryType.limits.memory64 === true; }
      if (!isMemory64 && im.desc.memoryType.limits.memory64 === true) {
        return fail("ct-unmodeled-insn", null, "decode", "memory64", "wasm64 (memory64) modules are not supported by the wasm32 side-channel verifier");
      }
    }
  }
  for (let i = 0; i < mod.memories.length; i++) {
    const lim = (mod.memories[i] as (typeof mod.memories)[number]).limits;
    if (lim.shared === true) {
      return fail(
        "ct-shared-memory-unsupported",
        null,
        "constant-time",
        "shared-memory",
        "side-channel verification unconditionally refuses shared linear memory modules",
      );
    }
    if (!hasMemory0) { hasMemory0 = true; mem0Is64 = lim.memory64 === true; }
    if (!isMemory64 && lim.memory64 === true) {
      return fail("ct-unmodeled-insn", null, "decode", "memory64", "wasm64 (memory64) modules are not supported by the wasm32 side-channel verifier");
    }
  }
  if (isMemory64 && hasMemory0 && !mem0Is64) {
    return fail("ct-unmodeled-insn", null, "decode", "memory32", "wasm64 side-channel verifier requires a memory64 module");
  }
  const resolved = resolveWasmFuncBody(mod, funcSelector);
  if (!resolved.ok) {
    return fail("ct-binding-mismatch", null, "entry-binding", funcSelector, resolved.message);
  }
  const body = resolved.body;
  const funcType = resolved.funcType;
  const insns = body.insns;
  if (insns.length === 0) {
    return fail("ct-unmodeled-insn", null, "decode", "empty", "empty wasm32 function body");
  }
  if (body.bodySize > MAX_WASM_CT_BODY_BYTES) {
    return fail(
      "ct-analysis-budget",
      insns[0] as WasmInsn,
      "entry-binding",
      "body-size",
      `${targetName} function body (${String(body.bodySize)} bytes) exceeds side-channel size cap (${String(MAX_WASM_CT_BODY_BYTES)} bytes)`,
    );
  }
  if (funcType.results.length > MAX_WASM_STACK) {
    return fail("ct-analysis-budget", insns[0] as WasmInsn, "entry-binding", "multi-value", `${targetName} return arity (${String(funcType.results.length)}) exceeds operand stack cap ${String(MAX_WASM_STACK)}`);
  }

  // Build exact local & result type arrays matching `smt-wasm32.ts`
  const localTypes: WasmSymType[] = [];
  for (let i = 0; i < funcType.params.length; i++) {
    const t = wasmTypeToSym(funcType.params[i] as WasmValType);
    if (t === null) return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "entry-binding", "param-type", `unmodeled wasm param type '${String(funcType.params[i])}'`);
    localTypes.push(t);
    if (localTypes.length > MAX_WASM_LOCALS) {
      return fail("ct-analysis-budget", insns[0] as WasmInsn, "entry-binding", "locals", `wasm32 local count exceeds cap ${String(MAX_WASM_LOCALS)}`);
    }
  }
  for (let i = 0; i < body.locals.length; i++) {
    const ld = body.locals[i] as (typeof body.locals)[number];
    const t = wasmTypeToSym(ld.valType);
    if (t === null) return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "entry-binding", "local-type", `unmodeled wasm local type '${ld.valType}'`);
    if (ld.count < 0 || localTypes.length + ld.count > MAX_WASM_LOCALS) {
      return fail("ct-analysis-budget", insns[0] as WasmInsn, "entry-binding", "locals", `wasm32 local count exceeds cap ${String(MAX_WASM_LOCALS)}`);
    }
    for (let k = 0; k < ld.count; k++) localTypes.push(t);
  }
  const localCount = localTypes.length;

  const resultTypes: WasmSymType[] = [];
  for (let i = 0; i < funcType.results.length; i++) {
    const rt = wasmTypeToSym(funcType.results[i] as WasmValType);
    if (rt === null) return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "entry-binding", "result-type", `unmodeled wasm result type '${String(funcType.results[i])}'`);
    resultTypes.push(rt);
  }

  let importedGlobals = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if ((mod.imports[i] as (typeof mod.imports)[number]).desc.kind === "global") importedGlobals += 1;
  }
  const globalCount = importedGlobals + mod.globals.length;
  if (globalCount > MAX_WASM_GLOBALS) {
    return fail("ct-analysis-budget", insns[0] as WasmInsn, "entry-binding", "globals", `wasm32 global count (${String(globalCount)}) exceeds cap ${String(MAX_WASM_GLOBALS)}`);
  }

  // Shared binding resolution identical to `smt-wasm32.ts`
  const bindings = buildWasmBindings(spec, hints, funcType.params.length, resultTypes, localTypes, isMemory64);
  if (!bindings.ok) {
    return fail("ct-binding-mismatch", insns[0] as WasmInsn, "entry-binding", bindings.code, bindings.message);
  }
  const { paramBindings, retBindings, retExprs } = bindings;
  if (retExprs.size > 0) {
    return fail("ct-binding-mismatch", insns[0] as WasmInsn, "entry-binding", "ret_exprs", "wasm side-channel verifier requires direct ret0..retN or local bindings, not ret_exprs");
  }

  // Resolve the exact `spec.returns` entries bound to `ret0..retN` (and any `localK`-bound results).
  const stackReturnNames = new Map<number, string>();
  const localReturnNames = new Map<number, string>();
  for (const [rName, rLoc] of retBindings.entries()) {
    if (rLoc.startsWith("ret")) {
      const rest = rLoc.slice(3);
      const ri = /^(?:0|[1-9][0-9]*)$/.test(rest) ? Number(rest) : -1;
      if (ri >= 0) stackReturnNames.set(ri, rName);
    } else {
      const li = parseCanonicalWasmLocalIndex(rLoc);
      if (li !== null) localReturnNames.set(li, rName);
    }
  }
  for (let ri = 0; ri < funcType.results.length; ri++) {
    if (!stackReturnNames.has(ri)) {
      const slot = "ret" + String(ri);
      return fail(
        "ct-binding-mismatch",
        insns[0] as WasmInsn,
        "entry-binding",
        slot,
        `wasm32 function returns a value on the operand stack (${slot}) but spec.returns declares no result bound to '${slot}'`,
      );
    }
  }

  const importedFuncCount = countImportedFuncs(mod);
  const cfg = buildWasmCfg(insns, funcType, mod, importedFuncCount);
  if (cfg === null) {
    return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "cfg", "unbalanced", "unbalanced wasm32 structured control flow");
  }

  // Build per-parameter region metadata and symmetric aliasing matrix from `spec.disjointPairs`.
  const fixedPtrBases: number[] = [];
  const regionsMeta: WasmRegionMeta[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const loc = paramBindings.get(p.name);
    if (loc === undefined) {
      return fail("ct-binding-mismatch", insns[0] as WasmInsn, "entry-binding", p.name, `parameter '${p.name}' has no resolved ${targetName} binding`);
    }
    const localIdx = parseCanonicalWasmLocalIndex(loc);
    let fixedBase = -1;
    if (localIdx !== null) {
      fixedPtrBases.push(-1);
    } else if (isMemory64) {
      const h = parseWasmU64Hex(loc);
      fixedBase = h !== null && h.hi <= SAFE_U64_MAX_HI32 ? h.hi * 0x100000000 + h.lo : -1;
      fixedPtrBases.push(fixedBase);
    } else {
      const hexBase = parseWasmU32Hex(loc);
      fixedBase = hexBase !== null ? hexBase : -1;
      fixedPtrBases.push(fixedBase);
    }
    if (p.kind === "ptr") {
      // Refuse conflicting dual span declarations fail-closed and follow canonical `spanExpr` order.
      let fixedSpan: number | null = null;
      let spanParam: string | null = null;
      if (!(p.spanParam !== null && p.fixedSpan !== null)) {
        if (p.spanExpr !== null) {
          if (p.spanExpr.op === "const") fixedSpan = p.spanExpr.value;
          else if (p.spanExpr.op === "param") spanParam = p.spanExpr.name;
        } else {
          fixedSpan = p.fixedSpan;
          spanParam = p.spanParam;
        }
      }
      let spanParamIdx = -1;
      if (spanParam !== null) {
        for (let j = 0; j < spec.params.length; j++) {
          const sp = spec.params[j] as SpecParam;
          if (sp.name === spanParam && sp.kind === "int") {
            spanParamIdx = j;
            break;
          }
        }
      }
      regionsMeta.push({
        paramIdx: i,
        paramName: p.name,
        writable: p.access !== "read",
        fixedSpan,
        spanParam,
        spanParamIdx,
        fixedBase,
      });
    }
  }
  const aliasMatrix: boolean[][] = [];
  for (let i = 0; i < regionsMeta.length; i++) {
    const row: boolean[] = [];
    const a = (regionsMeta[i] as WasmRegionMeta).paramName;
    for (let j = 0; j < regionsMeta.length; j++) {
      const b = (regionsMeta[j] as WasmRegionMeta).paramName;
      row.push(i === j || !isWasmDisjointPair(spec.disjointPairs, a, b));
    }
    aliasMatrix.push(row);
  }

  const byteBudget: WasmByteBudget = { allocated: 0, limit: MAX_TAINT_TOTAL_BYTES, exceeded: false };

  // Initialize entry taint state and pointer/int parameter provenance using resolved bindings
  const entry = allocState(localCount, globalCount, regionsMeta, byteBudget);
  if (byteBudget.exceeded) {
    return fail("ct-analysis-budget", insns[0] as WasmInsn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(byteBudget.limit)} bytes)`);
  }
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const loc = paramBindings.get(p.name);
    if (loc === undefined) continue;
    const localIdx = parseCanonicalWasmLocalIndex(loc);
    if (localIdx !== null) {
      if (p.kind === "ptr") {
        entry.localProvKind[localIdx] = PROV_PARAM_PTR;
        entry.localProvParam[localIdx] = i;
        entry.localProvOffLo[localIdx] = 0;
        entry.localProvOffHi[localIdx] = 0;
      } else if (p.kind === "int") {
        entry.localProvKind[localIdx] = PROV_PARAM_INT;
        entry.localProvParam[localIdx] = i;
        entry.localProvOffLo[localIdx] = 0;
        entry.localProvOffHi[localIdx] = 0;
      }
    }
  }

  for (let i = 0; i < secrets.params.length; i++) {
    const sp = secrets.params[i] as (typeof secrets.params)[number];
    let paramIdx = -1;
    for (let j = 0; j < spec.params.length; j++) {
      if ((spec.params[j] as SpecParam).name === sp.name) {
        paramIdx = j;
        break;
      }
    }
    if (paramIdx < 0) {
      return fail("ct-unmapped-secret-region", insns[0] as WasmInsn, "entry-binding", sp.name, `secret parameter '${sp.name}' is absent from spec.params`);
    }
    const resolvedLoc = paramBindings.get(sp.name);
    if (resolvedLoc === undefined) {
      return fail("ct-binding-mismatch", insns[0] as WasmInsn, "entry-binding", sp.name, `secret parameter '${sp.name}' has no resolved wasm32 binding`);
    }
    const localIdx = parseCanonicalWasmLocalIndex(resolvedLoc);
    if (sp.scope === "value" || sp.scope === "both") {
      if (localIdx === null || localIdx >= localCount) {
        return fail("ct-binding-mismatch", insns[0] as WasmInsn, "entry-binding", sp.name, `value-secret parameter '${sp.name}' bound to non-local '${resolvedLoc}'`);
      }
      entry.locals[localIdx] = 1;
      entry.localProvKind[localIdx] = PROV_UNKNOWN;
      entry.localProvParam[localIdx] = -1;
      entry.localProvOffLo[localIdx] = 0;
      entry.localProvOffHi[localIdx] = 0;
    }
    if (sp.scope === "pointee" || sp.scope === "both") {
      entry.memTaint = 1;
      let rIdx = -1;
      for (let r = 0; r < regionsMeta.length; r++) {
        if ((regionsMeta[r] as WasmRegionMeta).paramIdx === paramIdx) {
          rIdx = r;
          break;
        }
      }
      if (rIdx >= 0) {
        const row = aliasMatrix[rIdx] as readonly boolean[];
        for (let j = 0; j < regionsMeta.length; j++) {
          if (row[j] !== true) continue;
          entry.regions[j] = 1;
          entry.regionMaps[j] = UNIFORM_REGION_TAINT;
        }
      }
    }
  }

  const expectedLatSha = latencyTableWasm32Sha256(model);
  const expectedTransferSha = transferTablesWasm32Sha256(model);
  const fixpointCallCtx: WasmCallCtx = {
    moduleBytes,
    mod,
    importedFuncCount,
    callerFuncIndex: resolved.funcIndex,
    expectedLatSha,
    expectedTransferSha,
    callOpts,
    regionsMeta,
    aliasMatrix,
    byteBudget,
    transitiveDeclassified: null,
  };

  // Identify CFG basic-block leaders so straight-line unrolled kernels (up to 128 KiB) persist
  // states only at merge/branch headers while preserving exact per-instruction CT enforcement.
  const isLeader = new Uint8Array(insns.length);
  isLeader[0] = 1;
  for (let p = 0; p < insns.length; p++) {
    const mn = (insns[p] as WasmInsn).mnemonic;
    if ((mn === "if" || mn === "br_if" || mn === "loop") && p + 1 < insns.length) {
      isLeader[p + 1] = 1;
    }
    const ep = cfg.ifElsePc[p] as number;
    if (ep >= 0 && ep + 1 < insns.length) isLeader[ep + 1] = 1;
    const ie = cfg.ifEndPc[p] as number;
    if (ie >= 0 && ie + 1 < insns.length) isLeader[ie + 1] = 1;
    const ee = cfg.elseEndPc[p] as number;
    if (ee >= 0 && ee + 1 < insns.length) isLeader[ee + 1] = 1;
    const edges = cfg.branchEdges[p] as BranchEdge[];
    for (let e = 0; e < edges.length; e++) {
      const edge = edges[e] as BranchEdge;
      if (!edge.isReturn && edge.targetPc >= 0 && edge.targetPc < insns.length) {
        isLeader[edge.targetPc] = 1;
      }
    }
  }
  const leaders: number[] = [];
  for (let p = 0; p < insns.length; p++) {
    if ((isLeader[p] as number) !== 0) leaders.push(p);
  }

  // Fixpoint over CFG leaders with bounded lazy state allocation.
  const inStates: (WasmTaintState | null)[] = new Array<WasmTaintState | null>(insns.length).fill(null);
  inStates[0] = entry;
  const slotsPerState = localCount + globalCount + MAX_WASM_STACK;
  let allocatedStateSlots = slotsPerState;
  if (allocatedStateSlots > MAX_WASM_CT_STATE_SLOTS) {
    return fail(
      "ct-analysis-budget",
      insns[0] as WasmInsn,
      "taint-fixpoint",
      "state-budget",
      `${targetName} taint state allocation budget (${String(MAX_WASM_CT_STATE_SLOTS)} slots) exceeded`,
    );
  }

  const maxSteps = Math.min(2_000_000, Math.max(4096, insns.length * MAX_RPO_PASSES));
  let totalSteps = 0;
  let converged = false;

  for (let pass = 0; pass < MAX_RPO_PASSES; pass++) {
    let changed = false;
    for (let li = 0; li < leaders.length; li++) {
      const startPc = leaders[li] as number;
      const startSt = inStates[startPc];
      if (startSt === null || startSt === undefined) continue;
      let curPc = startPc;
      let curSt = startSt;
      while (curPc >= 0 && curPc < insns.length) {
        totalSteps += 1;
        if (totalSteps > maxSteps) {
          return fail("ct-analysis-budget", insns[curPc] as WasmInsn, "taint-fixpoint", "steps:" + String(totalSteps), `wasm32 taint fixpoint exceeded step budget (${String(maxSteps)})`);
        }
        const stepRes = stepWasmInsn(curSt, curPc, insns[curPc] as WasmInsn, cfg, spec, secrets, fixedPtrBases, model, false, isMemory64, fixpointCallCtx);
        if (!stepRes.ok) return stepRes;
        if (
          stepRes.returned === null &&
          stepRes.outs.length === 1 &&
          (stepRes.outs[0] as OutEdge).pc === curPc + 1 &&
          curPc + 1 < insns.length &&
          (isLeader[curPc + 1] as number) === 0
        ) {
          curSt = (stepRes.outs[0] as OutEdge).state;
          curPc = curPc + 1;
          continue;
        }
        for (let e = 0; e < stepRes.outs.length; e++) {
          const out = stepRes.outs[e] as OutEdge;
          if (out.pc < 0 || out.pc >= insns.length) continue;
          const existing = inStates[out.pc];
          if (existing === null || existing === undefined) {
            allocatedStateSlots += slotsPerState;
            if (allocatedStateSlots > MAX_WASM_CT_STATE_SLOTS) {
              return fail(
                "ct-analysis-budget",
                insns[out.pc] as WasmInsn,
                "taint-fixpoint",
                "state-budget",
                `${targetName} taint state allocation budget (${String(MAX_WASM_CT_STATE_SLOTS)} slots) exceeded`,
              );
            }
            inStates[out.pc] = cloneState(out.state, byteBudget);
            if (byteBudget.exceeded) {
              return fail("ct-analysis-budget", insns[out.pc] as WasmInsn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(byteBudget.limit)} bytes)`);
            }
            changed = true;
          } else {
            const jr = joinStateInto(existing, out.state, regionsMeta, byteBudget);
            if (!jr.ok) {
              return fail("ct-unmodeled-insn", insns[out.pc] as WasmInsn, "taint-fixpoint", "stack-mismatch", `inconsistent operand stack height at pc ${String(out.pc)}`);
            }
            if (byteBudget.exceeded) {
              return fail("ct-analysis-budget", insns[out.pc] as WasmInsn, "taint-fixpoint", "byte-budget", `taint buffer budget exceeded (${String(byteBudget.limit)} bytes)`);
            }
            if (jr.changed) changed = true;
          }
        }
        break;
      }
    }
    if (!changed) {
      converged = true;
      break;
    }
  }

  if (!converged) {
    return fail("ct-analysis-budget", insns[0] as WasmInsn, "taint-fixpoint", "passes:" + String(MAX_RPO_PASSES), `wasm32 taint fixpoint did not converge within ${String(MAX_RPO_PASSES)} passes`);
  }

  const tier2Obligations: Tier2EraseObligation[] = [];
  for (let i = 0; i < secrets.erase.memory.length; i++) {
    const em = secrets.erase.memory[i] as SpecSecretEraseMemory;
    tier2Obligations.push({ ptr: em.ptr, offBytes: em.offBytes, lenBytes: em.lenBytes });
  }
  const declassified: DeclassifiedEntry[] = [];
  for (let i = 0; i < secrets.returns.length; i++) {
    const sr = secrets.returns[i] as (typeof secrets.returns)[number];
    if (sr.classification === "declassified" && sr.reason !== null) {
      declassified.push({ target: "return:" + sr.name, reason: sr.reason });
    }
  }
  for (let i = 0; i < secrets.outputs.length; i++) {
    const so = secrets.outputs[i] as SpecSecretOutput;
    if (so.classification === "declassified" && so.reason !== null) {
      declassified.push({ target: "output:" + so.ptr, reason: so.reason });
    }
  }

  const finalCallCtx: WasmCallCtx = {
    ...fixpointCallCtx,
    transitiveDeclassified: declassified,
  };

  // Final deterministic pass: enforce constant-time checks and exit-site erasure on every reachable block.
  for (let li = 0; li < leaders.length; li++) {
    const startPc = leaders[li] as number;
    const startSt = inStates[startPc];
    if (startSt === null || startSt === undefined) continue;
    let pc = startPc;
    let st = startSt;
    while (pc >= 0 && pc < insns.length) {
      const ins = insns[pc] as WasmInsn;
      const checked = stepWasmInsn(st, pc, ins, cfg, spec, secrets, fixedPtrBases, model, true, isMemory64, finalCallCtx);
      if (!checked.ok) return checked;

      if (checked.returned !== null) {
        const retSt = checked.returned;
        // 1. Check stack return values (`ret0..retN`, including multi-value) classification via validated `retBindings`
        for (let ri = 0; ri < funcType.results.length; ri++) {
          const slot = "ret" + String(ri);
          const rName = stackReturnNames.get(ri);
          if (rName === undefined) {
            return fail(
              "ct-binding-mismatch",
              ins,
              "secret-erasure",
              slot,
              `wasm32 function returns a value on ${slot} with no bound declaration in spec.returns at offset 0x${ins.offset.toString(16)}`,
            );
          }
          const cls = lookupReturnClassification(secrets, rName).classification;
          const stackIdx = retSt.stackLen - funcType.results.length + ri;
          const retTaint = stackIdx >= 0 && stackIdx < retSt.stackLen ? (retSt.stack[stackIdx] as number) : 0;
          if (cls === "public" && retTaint !== 0) {
            return fail(
              "ct-secret-return-leak",
              ins,
              "secret-erasure",
              slot,
              `public wasm32 return '${rName}' (${slot}) holds secret taint at offset 0x${ins.offset.toString(16)}`,
            );
          }
        }
        // 1b. Check any `localK`-bound return classified public
        for (const [lIdx, rName] of localReturnNames.entries()) {
          const cls = lookupReturnClassification(secrets, rName).classification;
          if (cls === "public" && lIdx >= 0 && lIdx < retSt.locals.length && (retSt.locals[lIdx] as number) !== 0) {
            return fail(
              "ct-secret-return-leak",
              ins,
              "secret-erasure",
              "local" + String(lIdx),
              `public wasm32 return '${rName}' (local${String(lIdx)}) holds secret taint at offset 0x${ins.offset.toString(16)}`,
            );
          }
        }
        // 2. Check all locals are Public on exit
        for (let l = 0; l < retSt.locals.length; l++) {
          if ((retSt.locals[l] as number) !== 0) {
            return fail(
              "ct-secret-reg-not-erased",
              ins,
              "secret-erasure",
              "local" + String(l),
              `wasm32 local${String(l)} retains secret taint on return at offset 0x${ins.offset.toString(16)}`,
            );
          }
        }
        // 3. Check all globals are Public on exit
        for (let g = 0; g < retSt.globals.length; g++) {
          if ((retSt.globals[g] as number) !== 0) {
            return fail(
              "ct-secret-reg-not-erased",
              ins,
              "secret-erasure",
              "global" + String(g),
              `wasm32 global${String(g)} retains secret taint on return at offset 0x${ins.offset.toString(16)}`,
            );
          }
        }
        // 4. Refuse any unauthorized secret store to linear memory (arbitrary address, out-of-span, or no writable param)
        if (retSt.unauthorizedSecretWrite !== 0) {
          return fail(
            "ct-secret-mem-not-erased",
            ins,
            "secret-erasure",
            "linear-memory:unauthorized-secret-store",
            `wasm32 routine stores secret data to linear memory outside declared writable secrets.outputs / secrets.erase.memory spans at offset 0x${ins.offset.toString(16)}`,
          );
        }
        // 5. Check writable parameter memory regions via symbolic byte-interval coverage
        let writableCount = 0;
        for (let r = 0; r < regionsMeta.length; r++) {
          const meta = regionsMeta[r] as WasmRegionMeta;
          if (!meta.writable) continue;
          writableCount += 1;
          const rmap = retSt.regionMaps[r] as RegionTaintMap;
          if (!regionTaintIsDirty(rmap)) continue;
          const param = spec.params[meta.paramIdx] as SpecParam & { kind: "ptr" };
          if (rmap.uniform) {
            if (!writableParamCovered(param, secrets.outputs, secrets.erase.memory)) {
              return fail(
                "ct-secret-mem-not-erased",
                ins,
                "secret-erasure",
                "region:" + param.name,
                `writable wasm32 parameter '${param.name}' retains secret memory taint and is not fully covered by secrets.outputs and secrets.erase.memory at offset 0x${ins.offset.toString(16)}`,
              );
            }
            continue;
          }
          if (writableParamCovered(param, secrets.outputs, secrets.erase.memory)) continue;
          const rawCovered: TaintByteInterval[] = [];
          for (let oi = 0; oi < secrets.outputs.length; oi++) {
            const o = secrets.outputs[oi] as SpecSecretOutput;
            if (o.ptr === param.name && o.offBytes.kind === "const" && o.lenBytes.kind === "const") {
              rawCovered.push({ start: o.offBytes.value, end: o.offBytes.value + o.lenBytes.value });
            }
          }
          for (let ei = 0; ei < secrets.erase.memory.length; ei++) {
            const e = secrets.erase.memory[ei] as SpecSecretEraseMemory;
            if (e.ptr === param.name && e.offBytes.kind === "const" && e.lenBytes.kind === "const") {
              rawCovered.push({ start: e.offBytes.value, end: e.offBytes.value + e.lenBytes.value });
            }
          }
          const uncovered = firstUncoveredTaintedByte(rmap, normalizeByteIntervals(rawCovered));
          if (uncovered >= 0) {
            return fail(
              "ct-secret-mem-not-erased",
              ins,
              "secret-erasure",
              `${param.name}[${String(uncovered)}]`,
              `writable wasm32 parameter '${param.name}' byte ${String(uncovered)} retains secret taint and is neither declared in secrets.outputs nor in secrets.erase.memory at offset 0x${ins.offset.toString(16)}`,
            );
          }
        }
        if (retSt.wroteSecretMem !== 0 && writableCount === 0) {
          return fail(
            "ct-secret-mem-not-erased",
            ins,
            "secret-erasure",
            "linear-memory:no-writable-param",
            `wasm32 routine writes secret data to linear memory with no declared writable output/erase span at offset 0x${ins.offset.toString(16)}`,
          );
        }
      }

      if (
        checked.returned === null &&
        checked.outs.length === 1 &&
        (checked.outs[0] as OutEdge).pc === pc + 1 &&
        pc + 1 < insns.length &&
        (isLeader[pc + 1] as number) === 0
      ) {
        st = (checked.outs[0] as OutEdge).state;
        pc = pc + 1;
        continue;
      }
      break;
    }
  }

  return {
    ok: true,
    model,
    assumedCpuFeature: assumedCpuFeatureForWasm32Model(model),
    cpuTimingModeAttested: false,
    hostJitErasureUnverified: true,
    latencyTableSha256: latencyTableWasm32Sha256(model),
    transferTablesSha256: transferTablesWasm32Sha256(model),
    declassified,
    erasedRegsChecked: localCount + globalCount,
    erasedStackBytes: 0,
    erasedMemorySpans: tier2Obligations.length,
    tier2EraseObligations: tier2Obligations,
  };
}
