/**
 * WebAssembly (`wasm32`) constant-time and secret-erasure taint verifier.
 *
 * Operates on decoded `.wasm` modules that have already passed `verifyWasmModuleLeaf`.
 * Tracks operand-stack slots, locals, mutable globals, and a conservative linear-memory
 * taint bit using a monotone two-point lattice (`0 = Public < 1 = Secret`) over the
 * structured WebAssembly CFG.
 *
 * Host JIT spill slots and native CPU registers cannot be observed at the WebAssembly
 * bytecode level, so every receipt records `host_jit_erasure_unverified: true`.
 */
import {
  decodeWasmModule,
  type WasmBlockType,
  type WasmDecodedCodeBody,
  type WasmDecodedModule,
  type WasmInsn,
} from "../../../wasm/decode.ts";
import type { WasmFuncType } from "../../../wasm/types.ts";
import type { ProofHints } from "../hints.ts";
import type {
  RoutineSpec,
  SpecParam,
  SpecResult,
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

type WasmTaintState = {
  stack: Uint8Array;
  stackLen: number;
  locals: Uint8Array;
  globals: Uint8Array;
  memTaint: number;
  wroteSecretMem: number;
};

function allocState(localCount: number, globalCount: number): WasmTaintState {
  return {
    stack: new Uint8Array(MAX_WASM_STACK),
    stackLen: 0,
    locals: new Uint8Array(localCount),
    globals: new Uint8Array(globalCount),
    memTaint: 0,
    wroteSecretMem: 0,
  };
}

function cloneU8(src: Uint8Array): Uint8Array {
  const out = new Uint8Array(src.length);
  for (let i = 0; i < src.length; i++) out[i] = src[i] as number;
  return out;
}

function cloneState(src: WasmTaintState): WasmTaintState {
  return {
    stack: cloneU8(src.stack),
    stackLen: src.stackLen,
    locals: cloneU8(src.locals),
    globals: cloneU8(src.globals),
    memTaint: src.memTaint,
    wroteSecretMem: src.wroteSecretMem,
  };
}

function joinStateInto(dst: WasmTaintState, src: WasmTaintState): boolean {
  let changed = false;
  const len = dst.stackLen < src.stackLen ? dst.stackLen : src.stackLen;
  for (let i = 0; i < len; i++) {
    const n = (dst.stack[i] as number) | (src.stack[i] as number);
    if (n !== dst.stack[i]) { dst.stack[i] = n; changed = true; }
  }
  for (let i = 0; i < dst.locals.length; i++) {
    const n = (dst.locals[i] as number) | (src.locals[i] as number);
    if (n !== dst.locals[i]) { dst.locals[i] = n; changed = true; }
  }
  for (let i = 0; i < dst.globals.length; i++) {
    const n = (dst.globals[i] as number) | (src.globals[i] as number);
    if (n !== dst.globals[i]) { dst.globals[i] = n; changed = true; }
  }
  const nm = dst.memTaint | src.memTaint;
  if (nm !== dst.memTaint) { dst.memTaint = nm; changed = true; }
  const nw = dst.wroteSecretMem | src.wroteSecretMem;
  if (nw !== dst.wroteSecretMem) { dst.wroteSecretMem = nw; changed = true; }
  return changed;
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

function resolveFuncBody(
  mod: WasmDecodedModule,
  selector: string,
): { ok: true; body: WasmDecodedCodeBody; funcType: WasmFuncType } | { ok: false; message: string } {
  let importedFuncs = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if ((mod.imports[i] as (typeof mod.imports)[number]).desc.kind === "func") importedFuncs += 1;
  }
  let funcIndex = -1;
  if (/^(?:0|[1-9][0-9]*)$/.test(selector)) {
    funcIndex = Number(selector);
  } else {
    for (let i = 0; i < mod.exports.length; i++) {
      const ex = mod.exports[i] as (typeof mod.exports)[number];
      if (ex.kind === "func" && ex.name === selector) {
        funcIndex = ex.index;
        break;
      }
    }
  }
  if (funcIndex < 0) return { ok: false, message: `wasm32 function '${selector}' not found` };
  const localIdx = funcIndex - importedFuncs;
  if (localIdx < 0 || localIdx >= mod.codes.length || localIdx >= mod.functions.length) {
    return { ok: false, message: `wasm32 function index ${String(funcIndex)} is imported or out of range` };
  }
  const typeIdx = mod.functions[localIdx] as number;
  const funcType = mod.types[typeIdx];
  if (funcType === undefined) {
    return { ok: false, message: `wasm32 function '${selector}' has invalid type index ${String(typeIdx)}` };
  }
  return { ok: true, body: mod.codes[localIdx] as WasmDecodedCodeBody, funcType };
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
  /** For each pc, the label targets reachable by `br`/`br_if`/`br_table` depth. */
  branchEdges: BranchEdge[][];
  /** Matching `elsePc` (-1 if none) and `endPc` for every `if`/`else`/`block`/`loop`. */
  ifElsePc: Int32Array;
  ifEndPc: Int32Array;
  elseEndPc: Int32Array;
  funcEndPc: number;
};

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

  // Pass 1: match block/loop/if/else/end indices.
  const open: CtrlFrame[] = [
    { kind: "func", startPc: -1, elsePc: -1, endPc: n - 1, params: 0, results: funcType.results.length, stackBase: 0 },
  ];
  const frameAtPc: CtrlFrame[][] = [];
  for (let i = 0; i < n; i++) frameAtPc.push([]);

  for (let pc = 0; pc < n; pc++) {
    const ins = insns[pc] as WasmInsn;
    // Snapshot active frame stack (shallow copies of references, filled with endPc below)
    const snap: CtrlFrame[] = [];
    for (let k = 0; k < open.length; k++) snap.push(open[k] as CtrlFrame);
    frameAtPc[pc] = snap;

    if (ins.mnemonic === "block" || ins.mnemonic === "loop" || ins.mnemonic === "if") {
      if (ins.imm.kind !== "blocktype") return null;
      const ar = blockArity(ins.imm.blockType, types);
      if (ar === null) return null;
      const kind = ins.mnemonic === "block" ? "block" : ins.mnemonic === "loop" ? "loop" : "if";
      open.push({ kind, startPc: pc, elsePc: -1, endPc: -1, params: ar.params, results: ar.results, stackBase: 0 });
    } else if (ins.mnemonic === "else") {
      if (open.length < 2) return null;
      const top = open[open.length - 1] as CtrlFrame;
      if (top.kind !== "if" || top.elsePc >= 0) return null;
      top.elsePc = pc;
      ifElsePc[top.startPc] = pc;
    } else if (ins.mnemonic === "end") {
      if (open.length === 0) return null;
      const top = open.pop() as CtrlFrame;
      top.endPc = pc;
      if (top.kind === "if") {
        ifEndPc[top.startPc] = pc;
        if (top.elsePc >= 0) elseEndPc[top.elsePc] = pc;
      }
    }
  }
  if (open.length !== 0) return null;

  // Pass 2: build branch target lists for br / br_if / br_table.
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
        return { targetPc: frame.startPc + 1, arity: frame.params, targetBase: -1, isReturn: false };
      }
      return { targetPc: frame.endPc + 1, arity: frame.results, targetBase: -1, isReturn: false };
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

  return { branchEdges, ifElsePc, ifEndPc, elseEndPc, funcEndPc: n - 1 };
}

function opStackArity(mnemonic: string): { pops: number; pushes: number } | null {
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

function isLoadMnemonic(m: string): boolean {
  return m.indexOf(".load") >= 0;
}

function isStoreMnemonic(m: string): boolean {
  return m.indexOf(".store") >= 0;
}

type ByteInterval = { start: number; end: number };

function writableParamCovered(
  param: SpecParam & { kind: "ptr" },
  outputs: readonly SpecSecretOutput[],
  erases: readonly SpecSecretEraseMemory[],
): boolean {
  if (param.fixedSpan !== null) {
    if (param.fixedSpan === 0) return true;
    const intervals: ByteInterval[] = [];
    for (let i = 0; i < outputs.length; i++) {
      const o = outputs[i] as SpecSecretOutput;
      if (o.ptr === param.name && o.offBytes.kind === "const" && o.lenBytes.kind === "const") {
        const start = o.offBytes.value;
        const rawEnd = start + o.lenBytes.value;
        const end = rawEnd < param.fixedSpan ? rawEnd : param.fixedSpan;
        if (start < end) intervals.push({ start, end });
      }
    }
    for (let i = 0; i < erases.length; i++) {
      const e = erases[i] as SpecSecretEraseMemory;
      if (e.ptr === param.name && e.offBytes.kind === "const" && e.lenBytes.kind === "const") {
        const start = e.offBytes.value;
        const rawEnd = start + e.lenBytes.value;
        const end = rawEnd < param.fixedSpan ? rawEnd : param.fixedSpan;
        if (start < end) intervals.push({ start, end });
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
    let reach = 0;
    for (let i = 0; i < intervals.length; i++) {
      const iv = intervals[i] as ByteInterval;
      if (iv.start > reach) return false;
      if (iv.end > reach) reach = iv.end;
      if (reach >= param.fixedSpan) return true;
    }
    return reach >= param.fixedSpan;
  }
  if (param.spanParam === null) return false;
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

function pushStack(st: WasmTaintState, val: number): boolean {
  if (st.stackLen >= MAX_WASM_STACK) return false;
  st.stack[st.stackLen] = val & 1;
  st.stackLen += 1;
  return true;
}

function popStack(st: WasmTaintState): number {
  if (st.stackLen <= 0) return -1;
  st.stackLen -= 1;
  return st.stack[st.stackLen] as number;
}

type OutEdge = { pc: number; state: WasmTaintState };
type StepResult = { ok: true; outs: OutEdge[]; returned: WasmTaintState | null } | SideChannelViolation;

function stepWasmInsn(
  pre: WasmTaintState,
  pc: number,
  ins: WasmInsn,
  cfg: WasmCfg,
  model: Wasm32CtModelId,
  enforceCt: boolean,
): StepResult {
  const m = ins.mnemonic;

  if (m === "call" || m === "call_indirect") {
    return fail("ct-call-unsupported", ins, "constant-time", m, `calls inside secret-annotated wasm32 routines are not yet supported at offset 0x${ins.offset.toString(16)}`);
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

  // Control-flow transfers
  if (m === "return") {
    return { ok: true, outs: [], returned: next };
  }
  if (m === "end") {
    if (pc === cfg.funcEndPc) {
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
    const cond = popStack(next);
    if (cond < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at if (0x${ins.offset.toString(16)})`);
    if (enforceCt && cond !== 0) {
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
    if (edge.isReturn) {
      return { ok: true, outs: [], returned: next };
    }
    return { ok: true, outs: [{ pc: edge.targetPc, state: next }], returned: null };
  }
  if (m === "br_if") {
    const cond = popStack(next);
    if (cond < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at br_if (0x${ins.offset.toString(16)})`);
    if (enforceCt && cond !== 0) {
      return fail("ct-secret-branch", ins, "constant-time", "br_if", `wasm32 'br_if' condition depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const edges = cfg.branchEdges[pc] as BranchEdge[];
    const edge = edges[0];
    if (edge === undefined) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `missing br_if target at 0x${ins.offset.toString(16)}`);
    if (edge.isReturn) {
      return { ok: true, outs: [{ pc: nextPc, state: next }], returned: cloneState(next) };
    }
    return {
      ok: true,
      outs: [
        { pc: nextPc, state: next },
        { pc: edge.targetPc, state: cloneState(next) },
      ],
      returned: null,
    };
  }
  if (m === "br_table") {
    const idx = popStack(next);
    if (idx < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at br_table (0x${ins.offset.toString(16)})`);
    if (enforceCt && idx !== 0) {
      return fail("ct-secret-indirect-branch", ins, "constant-time", "br_table", `wasm32 'br_table' index depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    const edges = cfg.branchEdges[pc] as BranchEdge[];
    const outs: OutEdge[] = [];
    let returned: WasmTaintState | null = null;
    for (let i = 0; i < edges.length; i++) {
      const edge = edges[i] as BranchEdge;
      if (edge.isReturn) {
        returned = cloneState(next);
      } else {
        outs.push({ pc: edge.targetPc, state: cloneState(next) });
      }
    }
    return { ok: true, outs, returned };
  }

  // Locals and globals
  if (m === "local.get") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.locals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range local.get at 0x${ins.offset.toString(16)}`);
    }
    if (!pushStack(next, next.locals[ins.imm.value] as number)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "local.set") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.locals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range local.set at 0x${ins.offset.toString(16)}`);
    }
    const v = popStack(next);
    if (v < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at local.set`);
    next.locals[ins.imm.value] = v;
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "local.tee") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.locals.length || next.stackLen <= 0) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `invalid local.tee at 0x${ins.offset.toString(16)}`);
    }
    next.locals[ins.imm.value] = next.stack[next.stackLen - 1] as number;
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "global.get") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.globals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range global.get at 0x${ins.offset.toString(16)}`);
    }
    if (!pushStack(next, next.globals[ins.imm.value] as number)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "global.set") {
    if (ins.imm.kind !== "u32" || ins.imm.value >= next.globals.length) {
      return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `out-of-range global.set at 0x${ins.offset.toString(16)}`);
    }
    const v = popStack(next);
    if (v < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at global.set`);
    next.globals[ins.imm.value] = v;
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // Memory loads and stores
  if (isLoadMnemonic(m)) {
    const addr = popStack(next);
    if (addr < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && addr !== 0) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `wasm32 load '${m}' address depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (enforceCt && latency === "variable" && next.memTaint !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency load '${m}' reads secret memory at offset 0x${ins.offset.toString(16)}`);
    }
    if (!pushStack(next, next.memTaint)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (isStoreMnemonic(m)) {
    const val = popStack(next);
    const addr = popStack(next);
    if (val < 0 || addr < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && addr !== 0) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `wasm32 store '${m}' address depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (enforceCt && latency === "variable" && val !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `variable-latency store '${m}' writes secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (val !== 0) {
      next.memTaint = 1;
      next.wroteSecretMem = 1;
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "memory.copy") {
    const len = popStack(next);
    const src = popStack(next);
    const dst = popStack(next);
    if (len < 0 || src < 0 || dst < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at memory.copy`);
    if (enforceCt && (src !== 0 || dst !== 0)) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `memory.copy address depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (enforceCt && len !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `memory.copy length depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (next.memTaint !== 0) next.wroteSecretMem = 1;
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }
  if (m === "memory.fill") {
    const len = popStack(next);
    const val = popStack(next);
    const dst = popStack(next);
    if (len < 0 || val < 0 || dst < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at memory.fill`);
    if (enforceCt && dst !== 0) {
      return fail("ct-secret-mem-addr", ins, "constant-time", m, `memory.fill destination depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (enforceCt && len !== 0) {
      return fail("ct-secret-var-latency", ins, "constant-time", m, `memory.fill length depends on secret data at offset 0x${ins.offset.toString(16)}`);
    }
    if (val !== 0) {
      next.memTaint = 1;
      next.wroteSecretMem = 1;
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // select / select_t: top of stack is condition
  if (m === "select" || m === "select_t") {
    const cond = popStack(next);
    const v2 = popStack(next);
    const v1 = popStack(next);
    if (cond < 0 || v2 < 0 || v1 < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && latency === "fixed_public_ctrl" && cond !== 0) {
      return fail(
        "ct-secret-var-latency",
        ins,
        "constant-time",
        m + ":cond",
        `model '${model}' refuses secret-conditioned '${m}' at offset 0x${ins.offset.toString(16)}`,
      );
    }
    if (!pushStack(next, cond | v1 | v2)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // Binary shifts/rotates (fixed_public_ctrl: top of stack is count operand)
  if (latency === "fixed_public_ctrl" && arity.pops === 2 && arity.pushes === 1) {
    const cnt = popStack(next);
    const val = popStack(next);
    if (cnt < 0 || val < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    if (enforceCt && cnt !== 0) {
      return fail(
        "ct-secret-var-latency",
        ins,
        "constant-time",
        m + ":count",
        `instruction '${m}' uses secret shift/rotate count at offset 0x${ins.offset.toString(16)}`,
      );
    }
    if (!pushStack(next, val | cnt)) {
      return fail("ct-analysis-budget", ins, "taint-fixpoint", "stack-cap", `operand stack exceeded ${String(MAX_WASM_STACK)}`);
    }
    return { ok: true, outs: [{ pc: nextPc, state: next }], returned: null };
  }

  // General dataflow op (consts, drop, unary, binary, ternary)
  let tOut = 0;
  for (let i = 0; i < arity.pops; i++) {
    const v = popStack(next);
    if (v < 0) return fail("ct-unmodeled-insn", ins, "taint-transfer", m, `stack underflow at ${m}`);
    tOut |= v;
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
    if (!pushStack(next, tOut)) {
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
): SideChannelResult {
  void hints;
  const secrets = spec.secrets ?? null;
  if (secrets === null) {
    return fail("prove-no-secrets-declared", null, "spec", "secrets", "spec.json has no secrets block");
  }
  const decoded = decodeWasmModule(moduleBytes, { simd: true });
  if (!decoded.ok) {
    return fail("ct-unmodeled-insn", null, "decode", decoded.code, decoded.message);
  }
  const mod = decoded.module;
  const resolved = resolveFuncBody(mod, funcSelector);
  if (!resolved.ok) {
    return fail("ct-unmodeled-insn", null, "entry-binding", funcSelector, resolved.message);
  }
  const body = resolved.body;
  const funcType = resolved.funcType;
  const insns = body.insns;
  if (insns.length === 0) {
    return fail("ct-unmodeled-insn", null, "decode", "empty", "empty wasm32 function body");
  }
  if (funcType.results.length > 1) {
    return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "entry-binding", "multi-value", "multi-value wasm32 returns are not supported");
  }

  let localCount = funcType.params.length;
  for (let i = 0; i < body.locals.length; i++) {
    localCount += (body.locals[i] as (typeof body.locals)[number]).count;
  }
  if (localCount > MAX_WASM_LOCALS) {
    return fail("ct-analysis-budget", insns[0] as WasmInsn, "entry-binding", "locals", `wasm32 local count (${String(localCount)}) exceeds cap ${String(MAX_WASM_LOCALS)}`);
  }
  let importedGlobals = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if ((mod.imports[i] as (typeof mod.imports)[number]).desc.kind === "global") importedGlobals += 1;
  }
  const globalCount = importedGlobals + mod.globals.length;
  if (globalCount > MAX_WASM_GLOBALS) {
    return fail("ct-analysis-budget", insns[0] as WasmInsn, "entry-binding", "globals", `wasm32 global count (${String(globalCount)}) exceeds cap ${String(MAX_WASM_GLOBALS)}`);
  }
  if (spec.params.length > funcType.params.length) {
    return fail("ct-unmapped-secret-region", insns[0] as WasmInsn, "entry-binding", "params", "spec declares more parameters than wasm32 function signature");
  }

  const cfg = buildWasmCfg(insns, funcType, mod.types);
  if (cfg === null) {
    return fail("ct-unmodeled-insn", insns[0] as WasmInsn, "cfg", "unbalanced", "unbalanced wasm32 structured control flow");
  }

  // Initialize entry taint state
  const entry = allocState(localCount, globalCount);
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
    if (paramIdx < 0 || paramIdx >= localCount) {
      return fail("ct-unmapped-secret-region", insns[0] as WasmInsn, "entry-binding", sp.name, `secret parameter '${sp.name}' has no wasm32 parameter index`);
    }
    const param = spec.params[paramIdx] as SpecParam;
    if (sp.scope === "value" || sp.scope === "both") {
      entry.locals[paramIdx] = 1;
    }
    if (sp.scope === "pointee" || sp.scope === "both") {
      entry.memTaint = 1;
      if (param.kind === "ptr" && param.access !== "read") {
        hasWritableSecretInput = true;
      }
    }
  }

  // Fixpoint over instruction indices 0..insns.length-1
  const inStates: WasmTaintState[] = [];
  const hasInState: boolean[] = [];
  for (let i = 0; i < insns.length; i++) {
    inStates.push(i === 0 ? entry : allocState(localCount, globalCount));
    hasInState.push(i === 0);
  }

  const maxSteps = Math.min(1_000_000, Math.max(4096, insns.length * MAX_RPO_PASSES));
  let totalSteps = 0;
  let converged = false;

  for (let pass = 0; pass < MAX_RPO_PASSES; pass++) {
    let changed = false;
    for (let pc = 0; pc < insns.length; pc++) {
      if (hasInState[pc] !== true) continue;
      totalSteps += 1;
      if (totalSteps > maxSteps) {
        return fail("ct-analysis-budget", insns[pc] as WasmInsn, "taint-fixpoint", "steps:" + String(totalSteps), `wasm32 taint fixpoint exceeded step budget (${String(maxSteps)})`);
      }
      const stepRes = stepWasmInsn(inStates[pc] as WasmTaintState, pc, insns[pc] as WasmInsn, cfg, model, false);
      if (!stepRes.ok) return stepRes;
      for (let e = 0; e < stepRes.outs.length; e++) {
        const out = stepRes.outs[e] as OutEdge;
        if (out.pc < 0 || out.pc >= insns.length) continue;
        if (hasInState[out.pc] !== true) {
          inStates[out.pc] = cloneState(out.state);
          hasInState[out.pc] = true;
          changed = true;
        } else if (joinStateInto(inStates[out.pc] as WasmTaintState, out.state)) {
          changed = true;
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
    if (hasInState[pc] !== true) continue;
    const ins = insns[pc] as WasmInsn;
    const checked = stepWasmInsn(inStates[pc] as WasmTaintState, pc, ins, cfg, model, true);
    if (!checked.ok) return checked;

    if (checked.returned !== null) {
      const retSt = checked.returned;
      // 1. Check return value classification
      if (funcType.results.length === 1 && spec.returns.length > 0) {
        const retDecl = spec.returns[0] as SpecResult;
        const cls = lookupReturnClassification(secrets, retDecl.name).classification;
        const retTaint = retSt.stackLen > 0 ? (retSt.stack[retSt.stackLen - 1] as number) : 0;
        if (cls === "public" && retTaint !== 0) {
          return fail(
            "ct-secret-return-leak",
            ins,
            "secret-erasure",
            "ret0",
            `public wasm32 return '${retDecl.name}' holds secret taint at offset 0x${ins.offset.toString(16)}`,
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
      // 4. Check writable parameter memory coverage when secret memory may exist in writable params
      if (retSt.wroteSecretMem !== 0 || hasWritableSecretInput) {
        for (let p = 0; p < spec.params.length; p++) {
          const param = spec.params[p] as SpecParam;
          if (param.kind !== "ptr" || param.access === "read") continue;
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
    transferTablesSha256: transferTablesWasm32Sha256(),
    declassified,
    erasedRegsChecked: localCount + globalCount,
    erasedStackBytes: 0,
    erasedMemorySpans: tier2Obligations.length,
    tier2EraseObligations: tier2Obligations,
  };
}
