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
import {
  decodeWasmModule,
  type WasmBlockType,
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
  SpecParam,
  SpecSecretClassification,
  SpecSecretEraseMemory,
  SpecSecretOutput,
  SpecSecrets,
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
import type {
  DeclassifiedEntry,
  SideChannelResult,
  SideChannelViolation,
  Tier2EraseObligation,
} from "./types.ts";

const MAX_RPO_PASSES = 64;
const MAX_WASM_STACK = 256;
const MAX_WASM_LOCALS = 256;
const MAX_WASM_GLOBALS = 256;
/** Per-function body byte cap matching the leaf verifier (`WASM_MODULE_SLOT_MAX_BYTES = 8192`). */
const MAX_WASM_CT_BODY_BYTES = 8192;
/** Aggregate lazily-allocated taint-state slot budget `(locals + globals + stack) * states`. */
const MAX_WASM_CT_STATE_SLOTS = 262_144;

// Address provenance kinds for tracking linear-memory store targets
const PROV_UNKNOWN = 0;
const PROV_PARAM_PTR = 1;
const PROV_CONST_ADDR = 2;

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
};

function allocState(localCount: number, globalCount: number): WasmTaintState {
  const stackProvParam = new Int16Array(MAX_WASM_STACK);
  stackProvParam.fill(-1);
  const localProvParam = new Int16Array(localCount);
  localProvParam.fill(-1);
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

function cloneState(src: WasmTaintState): WasmTaintState {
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
  };
}

function joinStateInto(dst: WasmTaintState, src: WasmTaintState): { ok: true; changed: boolean } | { ok: false } {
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

function buildWasmCfg(
  insns: readonly WasmInsn[],
  funcType: WasmFuncType,
  types: readonly WasmFuncType[],
): WasmCfg | null {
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
    } else if (m === "br" || m === "br_table" || m === "return" || m === "unreachable") {
      polymorphic = true;
    } else if (!polymorphic) {
      const ar = opStackArity(m);
      if (ar !== null) {
        if (curHeight < ar.pops) return null;
        curHeight = curHeight - ar.pops + ar.pushes;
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
): StepResult {
  const m = ins.mnemonic;

  if (m === "call" || m === "call_indirect") {
    return fail("ct-call-unsupported", ins, "constant-time", m, `calls inside secret-annotated wasm32 routines are not yet supported at offset 0x${ins.offset.toString(16)}`);
  }
  if (m === "return_call" || m === "return_call_indirect") {
    return fail("ct-tail-call-unsupported", ins, "constant-time", m, `tail calls inside secret-annotated wasm routines are not supported for constant-time verification at offset 0x${ins.offset.toString(16)}`);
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

  const next = cloneState(pre);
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
    return {
      ok: true,
      outs: [
        { pc: nextPc, state: next },
        { pc: falseTarget, state: cloneState(next) },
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
    const takenState = cloneState(next);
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
      const targetState = cloneState(next);
      if (!unwindStack(targetState, edge.targetBase, edge.arity)) {
        return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack unwind failed at br_table (0x${ins.offset.toString(16)})`);
      }
      if (edge.isReturn) {
        if (returned === null) {
          returned = targetState;
        } else {
          const jr = joinStateInto(returned, targetState);
          if (!jr.ok) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `inconsistent return stack height at br_table (0x${ins.offset.toString(16)})`);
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
        next.memTaint = 1;
        next.wroteSecretMem = 1;
        if (ins.imm.kind !== "memarg") {
          return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `atomic '${m}' missing memarg immediate at offset 0x${ins.offset.toString(16)}`);
        }
        if (!isMemory64 && ins.imm.offsetHi !== 0) {
          return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `64-bit memarg offset is disallowed in wasm32 side-channel verifier at offset 0x${ins.offset.toString(16)}`);
        }
        const width = storeWidthBytes(m);
        if (
          !isAuthorizedSecretStore(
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
          )
        ) {
          next.unauthorizedSecretWrite = 1;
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
    if (enforceCt && latency === "variable" && next.memTaint !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency load '${m}' reads secret memory at offset 0x${ins.offset.toString(16)}`);
    }
    if (!pushSlot(next, next.memTaint, PROV_UNKNOWN, -1, 0, 0)) {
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
    if (val.taint !== 0) {
      next.memTaint = 1;
      next.wroteSecretMem = 1;
      if (ins.imm.kind !== "memarg" && ins.imm.kind !== "memarg_lane") {
        return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `store '${m}' missing memarg immediate at offset 0x${ins.offset.toString(16)}`);
      }
      if (!isMemory64 && ins.imm.offsetHi !== 0) {
        return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `64-bit memarg offset is disallowed in wasm32 side-channel verifier at offset 0x${ins.offset.toString(16)}`);
      }
      const width = storeWidthBytes(m);
      if (
        !isAuthorizedSecretStore(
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
        )
      ) {
        next.unauthorizedSecretWrite = 1;
      }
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
    if (next.memTaint !== 0) {
      next.wroteSecretMem = 1;
      const w =
        len.provKind === PROV_CONST_ADDR && len.provOffHi <= SAFE_U64_MAX_HI32
          ? len.provOffHi * 0x100000000 + (len.provOffLo >>> 0)
          : 0;
      if (
        w <= 0 ||
        !isAuthorizedSecretStore(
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
        )
      ) {
        next.unauthorizedSecretWrite = 1;
      }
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
    if (val.taint !== 0) {
      next.memTaint = 1;
      next.wroteSecretMem = 1;
      const w =
        len.provKind === PROV_CONST_ADDR && len.provOffHi <= SAFE_U64_MAX_HI32
          ? len.provOffHi * 0x100000000 + (len.provOffLo >>> 0)
          : 0;
      if (
        w <= 0 ||
        !isAuthorizedSecretStore(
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
        )
      ) {
        next.unauthorizedSecretWrite = 1;
      }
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
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, false, false, features);
}

export function verifySideChannelWasm64(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: Wasm64CtModelId = "wasm64-ct-v1",
  features?: WasmFeatureSet,
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, true, false, features);
}

export function verifySideChannelWasm32Threads(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: WasmThreadsCtModelId = "wasm32-threads-ct-v1",
  features?: WasmFeatureSet,
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, false, true, features);
}

export function verifySideChannelWasm64Threads(
  moduleBytes: readonly number[],
  funcSelector: string,
  spec: RoutineSpec,
  hints: ProofHints | null,
  model: WasmThreadsCtModelId = "wasm64-threads-ct-v1",
  features?: WasmFeatureSet,
): SideChannelResult {
  return verifySideChannelWasmImpl(moduleBytes, funcSelector, spec, hints, model, true, true, features);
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
  if (funcType.results.length > 1) {
    return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "entry-binding", "multi-value", "multi-value wasm32 returns are not supported");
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

  const cfg = buildWasmCfg(insns, funcType, mod.types);
  if (cfg === null) {
    return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "cfg", "unbalanced", "unbalanced wasm32 structured control flow");
  }

  // Initialize entry taint state and pointer-parameter provenance using resolved bindings
  const entry = allocState(localCount, globalCount);
  const fixedPtrBases: number[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    const loc = paramBindings.get(p.name);
    if (loc === undefined) {
      return fail("ct-binding-mismatch", insns[0] as WasmInsn, "entry-binding", p.name, `parameter '${p.name}' has no resolved ${targetName} binding`);
    }
    const localIdx = parseCanonicalWasmLocalIndex(loc);
    if (localIdx !== null) {
      fixedPtrBases.push(-1);
      if (p.kind === "ptr") {
        entry.localProvKind[localIdx] = PROV_PARAM_PTR;
        entry.localProvParam[localIdx] = i;
        entry.localProvOffLo[localIdx] = 0;
        entry.localProvOffHi[localIdx] = 0;
      }
    } else if (isMemory64) {
      const h = parseWasmU64Hex(loc);
      fixedPtrBases.push(h !== null && h.hi <= SAFE_U64_MAX_HI32 ? h.hi * 0x100000000 + h.lo : -1);
    } else {
      const hexBase = parseWasmU32Hex(loc);
      fixedPtrBases.push(hexBase !== null ? hexBase : -1);
    }
  }

  let hasWritableSecretInput = false;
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
    const param = spec.params[paramIdx] as SpecParam;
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
      if (param.kind === "ptr" && param.access !== "read") {
        hasWritableSecretInput = true;
      }
    }
  }

  // Fixpoint over instruction indices 0..insns.length-1 with bounded lazy state allocation.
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

  const maxSteps = Math.min(1_000_000, Math.max(4096, insns.length * MAX_RPO_PASSES));
  let totalSteps = 0;
  let converged = false;

  for (let pass = 0; pass < MAX_RPO_PASSES; pass++) {
    let changed = false;
    for (let pc = 0; pc < insns.length; pc++) {
      const st = inStates[pc];
      if (st === null || st === undefined) continue;
      totalSteps += 1;
      if (totalSteps > maxSteps) {
        return fail("ct-analysis-budget", insns[pc] as WasmInsn, "taint-fixpoint", "steps:" + String(totalSteps), `wasm32 taint fixpoint exceeded step budget (${String(maxSteps)})`);
      }
      const stepRes = stepWasmInsn(st, pc, insns[pc] as WasmInsn, cfg, spec, secrets, fixedPtrBases, model, false, isMemory64);
      if (!stepRes.ok) return stepRes;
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
          inStates[out.pc] = cloneState(out.state);
          changed = true;
        } else {
          const jr = joinStateInto(existing, out.state);
          if (!jr.ok) {
            return fail("ct-unmodeled-insn", insns[out.pc] as WasmInsn, "taint-fixpoint", "stack-mismatch", `inconsistent operand stack height at pc ${String(out.pc)}`);
          }
          if (jr.changed) changed = true;
        }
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

  // Final deterministic pass: enforce constant-time checks and exit-site erasure.
  for (let pc = 0; pc < insns.length; pc++) {
    const st = inStates[pc];
    if (st === null || st === undefined) continue;
    const ins = insns[pc] as WasmInsn;
    const checked = stepWasmInsn(st, pc, ins, cfg, spec, secrets, fixedPtrBases, model, true, isMemory64);
    if (!checked.ok) return checked;

    if (checked.returned !== null) {
      const retSt = checked.returned;
      // 1. Check stack return values (`ret0..retN`) classification via validated `retBindings`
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
      // 5. Check writable parameter memory coverage when secret memory may exist in writable params
      if (retSt.wroteSecretMem !== 0 || hasWritableSecretInput) {
        let writableCount = 0;
        for (let p = 0; p < spec.params.length; p++) {
          const param = spec.params[p] as SpecParam;
          if (param.kind !== "ptr" || param.access === "read") continue;
          writableCount += 1;
          if (!writableParamCovered(param, secrets.outputs, secrets.erase.memory)) {
            return fail(
              "ct-secret-mem-not-erased",
              ins,
              "secret-erasure",
              "region:" + param.name,
              `writable wasm32 parameter '${param.name}' retains secret memory taint and is not fully covered by secrets.outputs and secrets.erase.memory at offset 0x${ins.offset.toString(16)}`,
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
