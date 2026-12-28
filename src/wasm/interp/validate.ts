/**
 * WebAssembly 2.0 (Core + Fixed-Width SIMD) module and function-body type validator.
 *
 * Runs before instantiation on every global initializer, element segment, data segment,
 * export, start function, and function body. Enforces operand stack types, polymorphic
 * unreachable control flow, local/global/table/memory/reference type rules, alignment
 * bounds, and branch label depths without expanding compact `localRuns`.
 */
import {
  WASM64_SPEC_MAX_PAGES_HI,
  WASM64_SPEC_MAX_PAGES_LO,
  valTypeCode,
  type WasmFuncType,
  type WasmLimits,
} from "../types.ts";
import {
  MAX_BLOCK_DEPTH,
  type ConstInsn,
  type WasmFuncBody,
  type WasmInsn,
  type WasmLocalRun,
  type WasmModule,
} from "./decode.ts";
import {
  VAL_EXTERNREF,
  VAL_F32,
  VAL_F64,
  VAL_FUNCREF,
  VAL_I32,
  VAL_I64,
  VAL_V128,
  WASM_MAX_PAGES,
  valTypeName,
} from "./types.ts";

/** Wildcard type produced when popping from an unreachable polymorphic stack. */
const VAL_UNKNOWN: number = 0;

/**
 * Aggregate work budget across module validation, counting type-vector walks,
 * operand stack vector pops/pushes, `br_table` target checks, and instructions.
 */
export const MAX_VALIDATION_WORK: number = 4_000_000;

export type ValidationResult =
  | { ok: true }
  | { ok: false; detail: string; funcIndex: number; byteOffset: number };

type FuncSig = {
  readonly params: readonly number[];
  readonly results: readonly number[];
  readonly resultsSigId: number;
};

const EMPTY_TYPES: readonly number[] = [];
const SINGLE_I32: readonly number[] = [VAL_I32];
const SINGLE_I64: readonly number[] = [VAL_I64];
const SINGLE_F32: readonly number[] = [VAL_F32];
const SINGLE_F64: readonly number[] = [VAL_F64];
const SINGLE_V128: readonly number[] = [VAL_V128];
const SINGLE_FUNCREF: readonly number[] = [VAL_FUNCREF];
const SINGLE_EXTERNREF: readonly number[] = [VAL_EXTERNREF];

const EMPTY_SIG: FuncSig = { params: EMPTY_TYPES, results: EMPTY_TYPES, resultsSigId: -1 };
const SINGLE_I32_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_I32, resultsSigId: -1 };
const SINGLE_I64_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_I64, resultsSigId: -1 };
const SINGLE_F32_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_F32, resultsSigId: -1 };
const SINGLE_F64_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_F64, resultsSigId: -1 };
const SINGLE_V128_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_V128, resultsSigId: -1 };
const SINGLE_FUNCREF_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_FUNCREF, resultsSigId: -1 };
const SINGLE_EXTERNREF_SIG: FuncSig = { params: EMPTY_TYPES, results: SINGLE_EXTERNREF, resultsSigId: -1 };

function singleResultSig(valType: number): FuncSig | null {
  if (valType === VAL_I32) return SINGLE_I32_SIG;
  if (valType === VAL_I64) return SINGLE_I64_SIG;
  if (valType === VAL_F32) return SINGLE_F32_SIG;
  if (valType === VAL_F64) return SINGLE_F64_SIG;
  if (valType === VAL_V128) return SINGLE_V128_SIG;
  if (valType === VAL_FUNCREF) return SINGLE_FUNCREF_SIG;
  if (valType === VAL_EXTERNREF) return SINGLE_EXTERNREF_SIG;
  return null;
}

type GlobalSig = {
  type: number;
  mutable: boolean;
};

type TableSig = {
  elemType: number;
};

type CtrlFrame = {
  opcode: number;
  startTypes: readonly number[];
  endTypes: readonly number[];
  height: number;
  unreachable: boolean;
};

type ValidationCtx = {
  mod: WasmModule;
  types: FuncSig[];
  funcs: FuncSig[];
  globals: GlobalSig[];
  tables: TableSig[];
  memCount: number;
  mem0Is64: boolean;
  dataCount: number;
  hasDataCount: boolean;
  elemCount: number;
  declaredFuncs: Set<number>;
  allowRelaxedSimd: boolean;
  allowWideArithmetic: boolean;
  workRemaining: number;
  brTableSeen: Uint32Array;
  brTableStamp: number;
};

function isRefType(t: number): boolean {
  return t === VAL_FUNCREF || t === VAL_EXTERNREF;
}

function isNumOrVecType(t: number): boolean {
  return (
    t === VAL_I32 ||
    t === VAL_I64 ||
    t === VAL_F32 ||
    t === VAL_F64 ||
    t === VAL_V128
  );
}

function toFuncSig(ft: WasmFuncType, resultsIntern: Map<string, number>): FuncSig {
  let params: readonly number[] = EMPTY_TYPES;
  if (ft.params.length > 0) {
    const arr: number[] = [];
    for (let i = 0; i < ft.params.length; i++) {
      arr.push(valTypeCode(ft.params[i]!));
    }
    params = arr;
  }
  let results: readonly number[] = EMPTY_TYPES;
  let resultsKey = "";
  if (ft.results.length > 0) {
    const arr: number[] = [];
    for (let i = 0; i < ft.results.length; i++) {
      arr.push(valTypeCode(ft.results[i]!));
    }
    results = arr;
    resultsKey = arr.join(",");
  }
  let resultsSigId = resultsIntern.get(resultsKey);
  if (resultsSigId === undefined) {
    resultsSigId = resultsIntern.size;
    resultsIntern.set(resultsKey, resultsSigId);
  }
  return { params, results, resultsSigId };
}

function typeListEqual(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/** O(log(runs)) local type lookup over compact `localRuns` without expanding runs. */
function buildLocalLookup(
  params: readonly number[],
  runs: readonly WasmLocalRun[],
): { total: number; runEnds: number[]; runTypes: number[] } {
  const runEnds: number[] = [];
  const runTypes: number[] = [];
  let acc = params.length;
  for (let i = 0; i < runs.length; i++) {
    const run = runs[i] as WasmLocalRun;
    acc += run.count;
    runEnds.push(acc);
    runTypes.push(run.valType);
  }
  return { total: acc, runEnds, runTypes };
}

function localTypeAt(
  params: readonly number[],
  runEnds: readonly number[],
  runTypes: readonly number[],
  total: number,
  index: number,
): number {
  if (index < 0 || index >= total) return -1;
  if (index < params.length) return params[index] as number;
  let lo = 0;
  let hi = runEnds.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (index < (runEnds[mid] as number)) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  return runTypes[lo] as number;
}

function validateConstExpr(
  expr: readonly ConstInsn[],
  expectedType: number,
  importedGlobals: readonly GlobalSig[],
  totalFuncs: number,
  context: string,
): string | null {
  const stack: number[] = [];
  for (let i = 0; i < expr.length; i++) {
    const insn = expr[i] as ConstInsn;
    const op = insn.opcode;
    if (op === 0x41) {
      stack.push(VAL_I32);
    } else if (op === 0x42) {
      stack.push(VAL_I64);
    } else if (op === 0x43) {
      stack.push(VAL_F32);
    } else if (op === 0x44) {
      stack.push(VAL_F64);
    } else if (op === 0xfd && insn.subOpcode === 12) {
      stack.push(VAL_V128);
    } else if (op === 0xd0) {
      if (!isRefType(insn.a)) return `${context}: invalid ref.null type`;
      stack.push(insn.a);
    } else if (op === 0xd2) {
      if (insn.a >= totalFuncs) return `${context}: ref.func index ${insn.a} out of range`;
      stack.push(VAL_FUNCREF);
    } else if (op === 0x23) {
      const g = importedGlobals[insn.a];
      if (g === undefined) return `${context}: global.get ${insn.a} must reference an imported global`;
      if (g.mutable) return `${context}: global.get ${insn.a} in constant expression must be immutable`;
      stack.push(g.type);
    } else if (op === 0x6a || op === 0x6b || op === 0x6c) {
      if (stack.length < 2 || stack[stack.length - 1] !== VAL_I32 || stack[stack.length - 2] !== VAL_I32) {
        return `${context}: i32 constant expression operand type mismatch`;
      }
      stack.pop();
    } else if (op === 0x7c || op === 0x7d || op === 0x7e) {
      if (stack.length < 2 || stack[stack.length - 1] !== VAL_I64 || stack[stack.length - 2] !== VAL_I64) {
        return `${context}: i64 constant expression operand type mismatch`;
      }
      stack.pop();
    } else {
      return `${context}: disallowed opcode 0x${op.toString(16)} in constant expression`;
    }
  }
  if (stack.length !== 1 || stack[0] !== expectedType) {
    const got = stack.length === 1 ? valTypeName(stack[0] as number) : `${stack.length} values`;
    return `${context}: constant expression type mismatch (expected ${valTypeName(expectedType)}, got ${got})`;
  }
  return null;
}

function u64Gt(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  const ah = aHi >>> 0;
  const bh = bHi >>> 0;
  if (ah !== bh) return ah > bh;
  return (aLo >>> 0) > (bLo >>> 0);
}

function isValidMemoryLimits(lim: WasmLimits): boolean {
  if (lim.shared === true && lim.max === null) return false;
  if (lim.memory64 === true) {
    const minLo = lim.min >>> 0;
    const minHi = (lim.minHi ?? 0) >>> 0;
    if (u64Gt(minLo, minHi, WASM64_SPEC_MAX_PAGES_LO, WASM64_SPEC_MAX_PAGES_HI)) return false;
    if (lim.max !== null) {
      const maxLo = lim.max >>> 0;
      const maxHi = (lim.maxHi ?? 0) >>> 0;
      if (
        u64Gt(maxLo, maxHi, WASM64_SPEC_MAX_PAGES_LO, WASM64_SPEC_MAX_PAGES_HI) ||
        u64Gt(minLo, minHi, maxLo, maxHi)
      ) {
        return false;
      }
    }
    return true;
  }
  if ((lim.minHi ?? 0) > 0 || (lim.maxHi ?? 0) > 0) return false;
  return !(lim.min > WASM_MAX_PAGES || (lim.max !== null && (lim.max > WASM_MAX_PAGES || lim.min > lim.max)));
}

function scalarMemSpec(op: number): { isStore: boolean; valType: number; maxAlign: number } {
  switch (op) {
    case 0x28: return { isStore: false, valType: VAL_I32, maxAlign: 2 };
    case 0x29: return { isStore: false, valType: VAL_I64, maxAlign: 3 };
    case 0x2a: return { isStore: false, valType: VAL_F32, maxAlign: 2 };
    case 0x2b: return { isStore: false, valType: VAL_F64, maxAlign: 3 };
    case 0x2c:
    case 0x2d: return { isStore: false, valType: VAL_I32, maxAlign: 0 };
    case 0x2e:
    case 0x2f: return { isStore: false, valType: VAL_I32, maxAlign: 1 };
    case 0x30:
    case 0x31: return { isStore: false, valType: VAL_I64, maxAlign: 0 };
    case 0x32:
    case 0x33: return { isStore: false, valType: VAL_I64, maxAlign: 1 };
    case 0x34:
    case 0x35: return { isStore: false, valType: VAL_I64, maxAlign: 2 };
    case 0x36: return { isStore: true, valType: VAL_I32, maxAlign: 2 };
    case 0x37: return { isStore: true, valType: VAL_I64, maxAlign: 3 };
    case 0x38: return { isStore: true, valType: VAL_F32, maxAlign: 2 };
    case 0x39: return { isStore: true, valType: VAL_F64, maxAlign: 3 };
    case 0x3a: return { isStore: true, valType: VAL_I32, maxAlign: 0 };
    case 0x3b: return { isStore: true, valType: VAL_I32, maxAlign: 1 };
    case 0x3c: return { isStore: true, valType: VAL_I64, maxAlign: 0 };
    case 0x3d: return { isStore: true, valType: VAL_I64, maxAlign: 1 };
    default: return { isStore: true, valType: VAL_I64, maxAlign: 2 }; // 0x3e i64.store32
  }
}

function simdMemMaxAlign(sub: number): number {
  if (sub === 0 || sub === 11) return 4; // v128.load, v128.store (16 B)
  if ((sub >= 1 && sub <= 6) || sub === 10 || sub === 87 || sub === 91 || sub === 93) return 3; // 8 B
  if (sub === 9 || sub === 86 || sub === 90 || sub === 92) return 2; // 4 B
  if (sub === 8 || sub === 85 || sub === 89) return 1; // 2 B
  return 0; // 1 B (7, 84, 88)
}

function validateFuncBody(ctx: ValidationCtx, body: WasmFuncBody): ValidationResult {
  const fnSig = ctx.types[body.typeIdx];
  if (fnSig === undefined) {
    return { ok: false, detail: `invalid function type index ${body.typeIdx}`, funcIndex: body.funcIndex, byteOffset: body.codeOffset };
  }

  const loc = buildLocalLookup(fnSig.params, body.localRuns);
  ctx.workRemaining -= body.localRuns.length;
  if (ctx.workRemaining < 0) {
    return {
      ok: false,
      detail: `validation work budget (${MAX_VALIDATION_WORK}) exceeded`,
      funcIndex: body.funcIndex,
      byteOffset: body.codeOffset,
    };
  }
  const valStack: number[] = [];
  const ctrlStack: CtrlFrame[] = [
    {
      opcode: 0x00,
      startTypes: EMPTY_TYPES,
      endTypes: fnSig.results,
      height: 0,
      unreachable: false,
    },
  ];

  let errMsg = "";
  let errOffset = body.codeOffset;

  const failAt = (msg: string, off: number): void => {
    if (errMsg === "") {
      errMsg = msg;
      errOffset = off;
    }
  };

  const chargeWork = (units: number, off: number): boolean => {
    ctx.workRemaining -= units;
    if (ctx.workRemaining < 0) {
      failAt(`validation work budget (${MAX_VALIDATION_WORK}) exceeded`, off);
      return false;
    }
    return true;
  };

  const topCtrl = (): CtrlFrame => ctrlStack[ctrlStack.length - 1] as CtrlFrame;

  const labelTypes = (frame: CtrlFrame): readonly number[] =>
    frame.opcode === 0x03 ? frame.startTypes : frame.endTypes;

  const pushVal = (t: number): void => {
    valStack.push(t);
  };

  const pushVals = (ts: readonly number[], off: number): void => {
    if (ts.length === 0) return;
    if (!chargeWork(ts.length, off)) return;
    for (let i = 0; i < ts.length; i++) {
      valStack.push(ts[i] as number);
    }
  };

  const popVal = (off: number): number => {
    const ctrl = topCtrl();
    if (valStack.length === ctrl.height) {
      if (ctrl.unreachable) return VAL_UNKNOWN;
      failAt("type mismatch: operand stack underflow", off);
      return VAL_UNKNOWN;
    }
    return valStack.pop() as number;
  };

  const popExpect = (expect: number, off: number): number => {
    const actual = popVal(off);
    if (actual !== VAL_UNKNOWN && expect !== VAL_UNKNOWN && actual !== expect) {
      failAt(
        `type mismatch: expected ${valTypeName(expect)}, got ${valTypeName(actual)}`,
        off,
      );
      return VAL_UNKNOWN;
    }
    return actual === VAL_UNKNOWN ? expect : actual;
  };

  const popVals = (ts: readonly number[], off: number): void => {
    if (ts.length === 0) return;
    if (!chargeWork(ts.length, off)) return;
    for (let i = ts.length - 1; i >= 0; i--) {
      popExpect(ts[i] as number, off);
      if (errMsg !== "") return;
    }
  };

  const setUnreachable = (): void => {
    const ctrl = topCtrl();
    valStack.length = ctrl.height;
    ctrl.unreachable = true;
  };

  const resolveBlockTypes = (immA: number): FuncSig | null => {
    if (immA === -1) return EMPTY_SIG;
    if (immA < -1) return singleResultSig(-immA);
    const sig = ctx.types[immA];
    return sig === undefined ? null : sig;
  };

  const validateSimdOp = (insn: WasmInsn): void => {
    const sub = insn.subOpcode;
    const off = insn.byteOffset;
    const memAddrType = ctx.mem0Is64 ? VAL_I64 : VAL_I32;
    // Memory loads: (addrType) -> (v128)
    if ((sub >= 0 && sub <= 10) || sub === 92 || sub === 93) {
      if (ctx.memCount === 0) {
        failAt("unknown memory 0", off);
        return;
      }
      if (insn.immB > simdMemMaxAlign(sub)) {
        failAt(`alignment ${insn.immB} exceeds natural alignment for SIMD load`, off);
        return;
      }
      popExpect(memAddrType, off);
      pushVal(VAL_V128);
      return;
    }
    // v128.store: (addrType, v128) -> ()
    if (sub === 11) {
      if (ctx.memCount === 0) {
        failAt("unknown memory 0", off);
        return;
      }
      if (insn.immB > 4) {
        failAt(`alignment ${insn.immB} exceeds natural alignment for v128.store`, off);
        return;
      }
      popExpect(VAL_V128, off);
      popExpect(memAddrType, off);
      return;
    }
    // v128.load*_lane: (addrType, v128) -> (v128)
    if (sub >= 84 && sub <= 87) {
      if (ctx.memCount === 0) {
        failAt("unknown memory 0", off);
        return;
      }
      if (insn.immB > simdMemMaxAlign(sub)) {
        failAt(`alignment ${insn.immB} exceeds natural alignment for SIMD lane load`, off);
        return;
      }
      popExpect(VAL_V128, off);
      popExpect(memAddrType, off);
      pushVal(VAL_V128);
      return;
    }
    // v128.store*_lane: (addrType, v128) -> ()
    if (sub >= 88 && sub <= 91) {
      if (ctx.memCount === 0) {
        failAt("unknown memory 0", off);
        return;
      }
      if (insn.immB > simdMemMaxAlign(sub)) {
        failAt(`alignment ${insn.immB} exceeds natural alignment for SIMD lane store`, off);
        return;
      }
      popExpect(VAL_V128, off);
      popExpect(memAddrType, off);
      return;
    }
    // v128.const: () -> (v128)
    if (sub === 12) {
      pushVal(VAL_V128);
      return;
    }
    // i8x16.shuffle / i8x16.swizzle: (v128, v128) -> (v128)
    if (sub === 13 || sub === 14) {
      popExpect(VAL_V128, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    // Splat: (scalar) -> (v128)
    if (sub === 15 || sub === 16 || sub === 17) {
      popExpect(VAL_I32, off);
      pushVal(VAL_V128);
      return;
    }
    if (sub === 18) {
      popExpect(VAL_I64, off);
      pushVal(VAL_V128);
      return;
    }
    if (sub === 19) {
      popExpect(VAL_F32, off);
      pushVal(VAL_V128);
      return;
    }
    if (sub === 20) {
      popExpect(VAL_F64, off);
      pushVal(VAL_V128);
      return;
    }
    // Extract / replace lane (21..34)
    if (sub === 21 || sub === 22 || sub === 24 || sub === 25 || sub === 27) {
      popExpect(VAL_V128, off);
      pushVal(VAL_I32);
      return;
    }
    if (sub === 23 || sub === 26 || sub === 28) {
      popExpect(VAL_I32, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    if (sub === 29) {
      popExpect(VAL_V128, off);
      pushVal(VAL_I64);
      return;
    }
    if (sub === 30) {
      popExpect(VAL_I64, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    if (sub === 31) {
      popExpect(VAL_V128, off);
      pushVal(VAL_F32);
      return;
    }
    if (sub === 32) {
      popExpect(VAL_F32, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    if (sub === 33) {
      popExpect(VAL_V128, off);
      pushVal(VAL_F64);
      return;
    }
    if (sub === 34) {
      popExpect(VAL_F64, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    // v128.bitselect: (v128, v128, v128) -> (v128)
    if (sub === 82) {
      popExpect(VAL_V128, off);
      popExpect(VAL_V128, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    // Reductions returning i32: any_true, all_true, bitmask: (v128) -> (i32)
    if (
      sub === 83 ||
      sub === 99 || sub === 100 ||
      sub === 131 || sub === 132 ||
      sub === 163 || sub === 164 ||
      sub === 195 || sub === 196
    ) {
      popExpect(VAL_V128, off);
      pushVal(VAL_I32);
      return;
    }
    // Vector shifts: (v128, i32) -> (v128)
    if (
      sub === 107 || sub === 108 || sub === 109 ||
      sub === 139 || sub === 140 || sub === 141 ||
      sub === 171 || sub === 172 || sub === 173 ||
      sub === 203 || sub === 204 || sub === 205
    ) {
      popExpect(VAL_I32, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    // Unary v128 -> v128
    if (
      sub === 77 ||
      sub === 94 || sub === 95 ||
      sub === 96 || sub === 97 || sub === 98 ||
      sub === 103 || sub === 104 || sub === 105 || sub === 106 ||
      sub === 116 || sub === 117 || sub === 122 ||
      sub === 124 || sub === 125 || sub === 126 || sub === 127 ||
      sub === 128 || sub === 129 ||
      sub === 135 || sub === 136 || sub === 137 || sub === 138 ||
      sub === 148 ||
      sub === 160 || sub === 161 ||
      sub === 167 || sub === 168 || sub === 169 || sub === 170 ||
      sub === 192 || sub === 193 ||
      sub === 199 || sub === 200 || sub === 201 || sub === 202 ||
      sub === 224 || sub === 225 || sub === 227 ||
      sub === 236 || sub === 237 || sub === 239 ||
      (sub >= 248 && sub <= 255)
    ) {
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    if (
      (sub >= 35 && sub <= 76) ||
      (sub >= 78 && sub <= 81) ||
      sub === 101 || sub === 102 ||
      (sub >= 110 && sub <= 115) ||
      (sub >= 118 && sub <= 121) || sub === 123 ||
      sub === 130 || sub === 133 || sub === 134 ||
      (sub >= 142 && sub <= 147) || (sub >= 149 && sub <= 153) || (sub >= 155 && sub <= 159) ||
      sub === 174 || sub === 177 || (sub >= 181 && sub <= 186) || (sub >= 188 && sub <= 191) ||
      sub === 206 || sub === 209 || (sub >= 213 && sub <= 223) ||
      (sub >= 228 && sub <= 235) ||
      (sub >= 240 && sub <= 247)
    ) {
      popExpect(VAL_V128, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    if (ctx.allowRelaxedSimd && sub >= 0x100 && sub <= 0x113) {
      if (sub >= 0x101 && sub <= 0x104) {
        popExpect(VAL_V128, off);
        pushVal(VAL_V128);
        return;
      }
      if (sub === 0x100 || (sub >= 0x10d && sub <= 0x112)) {
        popExpect(VAL_V128, off);
        popExpect(VAL_V128, off);
        pushVal(VAL_V128);
        return;
      }
      popExpect(VAL_V128, off);
      popExpect(VAL_V128, off);
      popExpect(VAL_V128, off);
      pushVal(VAL_V128);
      return;
    }
    failAt(`unknown 0xFD SIMD sub-opcode ${sub}`, off);
  };

  for (let pc = 0; pc < body.insns.length && errMsg === ""; pc++) {
    const insn = body.insns[pc] as WasmInsn;
    const op = insn.opcode;
    const off = insn.byteOffset;
    if (!chargeWork(1, off)) break;

    if (op === 0x00) {
      // unreachable
      setUnreachable();
    } else if (op === 0x01) {
      // nop
    } else if (op === 0x02 || op === 0x03 || op === 0x04) {
      // block, loop, if
      if (op === 0x04) {
        popExpect(VAL_I32, off);
        if (errMsg !== "") break;
      }
      const bt = resolveBlockTypes(insn.immA);
      if (bt === null) {
        failAt(`invalid block type ${insn.immA}`, off);
        break;
      }
      popVals(bt.params, off);
      if (errMsg !== "") break;
      ctrlStack.push({
        opcode: op,
        startTypes: bt.params,
        endTypes: bt.results,
        height: valStack.length,
        unreachable: false,
      });
      pushVals(bt.params, off);
    } else if (op === 0x05) {
      // else
      const frame = ctrlStack.pop();
      if (frame === undefined || frame.opcode !== 0x04) {
        failAt("else without matching if", off);
        break;
      }
      ctrlStack.push(frame);
      popVals(frame.endTypes, off);
      if (errMsg !== "") break;
      if (valStack.length !== frame.height) {
        failAt("type mismatch: extra values on operand stack at else", off);
        break;
      }
      ctrlStack.pop();
      ctrlStack.push({
        opcode: 0x05,
        startTypes: frame.startTypes,
        endTypes: frame.endTypes,
        height: frame.height,
        unreachable: false,
      });
      pushVals(frame.startTypes, off);
    } else if (op === 0x0b) {
      // end
      const frame = topCtrl();
      if (frame.opcode === 0x04 && frame.startTypes !== frame.endTypes) {
        if (frame.startTypes.length !== frame.endTypes.length) {
          failAt("type mismatch: if without else must have matching param and result types", off);
          break;
        }
        if (frame.startTypes.length > 0 && !chargeWork(frame.startTypes.length, off)) {
          break;
        }
        if (!typeListEqual(frame.startTypes, frame.endTypes)) {
          failAt("type mismatch: if without else must have matching param and result types", off);
          break;
        }
      }
      popVals(frame.endTypes, off);
      if (errMsg !== "") break;
      if (valStack.length !== frame.height) {
        failAt("type mismatch: extra values on operand stack at end", off);
        break;
      }
      ctrlStack.pop();
      if (ctrlStack.length > 0) {
        pushVals(frame.endTypes, off);
      }
    } else if (op === 0x0c) {
      // br
      const depth = insn.immA;
      if (depth >= ctrlStack.length) {
        failAt(`branch label depth ${depth} out of range`, off);
        break;
      }
      const target = ctrlStack[ctrlStack.length - 1 - depth] as CtrlFrame;
      popVals(labelTypes(target), off);
      if (errMsg !== "") break;
      setUnreachable();
    } else if (op === 0x0d) {
      // br_if
      const depth = insn.immA;
      if (depth >= ctrlStack.length) {
        failAt(`br_if label depth ${depth} out of range`, off);
        break;
      }
      popExpect(VAL_I32, off);
      if (errMsg !== "") break;
      const target = ctrlStack[ctrlStack.length - 1 - depth] as CtrlFrame;
      const lt = labelTypes(target);
      popVals(lt, off);
      if (errMsg !== "") break;
      pushVals(lt, off);
    } else if (op === 0x0e) {
      // br_table
      popExpect(VAL_I32, off);
      if (errMsg !== "") break;
      const tbl = insn.brTable;
      if (tbl === null || tbl.length === 0) {
        failAt("malformed br_table", off);
        break;
      }
      if (!chargeWork(tbl.length, off)) break;
      const defDepth = tbl[tbl.length - 1] as number;
      if (defDepth >= ctrlStack.length) {
        failAt(`br_table default label depth ${defDepth} out of range`, off);
        break;
      }
      const defTypes = labelTypes(ctrlStack[ctrlStack.length - 1 - defDepth] as CtrlFrame);
      const arity = defTypes.length;
      const ctrl = topCtrl();
      const avail = valStack.length - ctrl.height;
      if (ctrlStack.length > ctx.brTableSeen.length) {
        ctx.brTableSeen = new Uint32Array(ctrlStack.length);
        ctx.brTableStamp = 0;
      }
      ctx.brTableStamp += 1;
      if (ctx.brTableStamp >= 0xffffffff) {
        for (let j = 0; j < ctx.brTableSeen.length; j++) {
          ctx.brTableSeen[j] = 0;
        }
        ctx.brTableStamp = 1;
      }
      const stamp = ctx.brTableStamp;
      const seen = ctx.brTableSeen;
      // Validate each distinct target depth once against the current operand stack without
      // materializing polymorphic VAL_UNKNOWN slots into concrete types from earlier targets.
      for (let i = 0; i < tbl.length; i++) {
        const d = tbl[i] as number;
        if (d >= ctrlStack.length) {
          failAt(`br_table label depth ${d} out of range`, off);
          break;
        }
        if ((seen[d] as number) === stamp) continue;
        seen[d] = stamp;
        const lt = labelTypes(ctrlStack[ctrlStack.length - 1 - d] as CtrlFrame);
        if (lt.length !== arity) {
          failAt("type mismatch: br_table targets have different arities", off);
          break;
        }
        if (avail < arity && !ctrl.unreachable) {
          failAt("type mismatch: operand stack underflow", off);
          break;
        }
        const checkCount = avail < arity ? avail : arity;
        if (checkCount > 0) {
          if (!chargeWork(checkCount, off)) break;
          const minK = arity - checkCount;
          for (let k = arity - 1; k >= minK; k--) {
            const stackIdx = valStack.length - (arity - k);
            const actual = valStack[stackIdx] as number;
            const expect = lt[k] as number;
            if (actual !== VAL_UNKNOWN && expect !== VAL_UNKNOWN && actual !== expect) {
              failAt(
                `type mismatch: expected ${valTypeName(expect)}, got ${valTypeName(actual)}`,
                off,
              );
              break;
            }
          }
        }
        if (errMsg !== "") break;
      }
      if (errMsg !== "") break;
      setUnreachable();
    } else if (op === 0x0f) {
      // return
      popVals(fnSig.results, off);
      if (errMsg !== "") break;
      setUnreachable();
    } else if (op === 0x10) {
      // call
      const callee = ctx.funcs[insn.immA];
      if (callee === undefined) {
        failAt(`unknown function index ${insn.immA}`, off);
        break;
      }
      popVals(callee.params, off);
      if (errMsg !== "") break;
      pushVals(callee.results, off);
    } else if (op === 0x11) {
      // call_indirect
      const sig = ctx.types[insn.immA];
      if (sig === undefined) {
        failAt(`unknown type index ${insn.immA}`, off);
        break;
      }
      const tbl = ctx.tables[insn.immB];
      if (tbl === undefined) {
        failAt(`unknown table index ${insn.immB}`, off);
        break;
      }
      if (tbl.elemType !== VAL_FUNCREF) {
        failAt("call_indirect requires a funcref table", off);
        break;
      }
      popExpect(VAL_I32, off);
      if (errMsg !== "") break;
      popVals(sig.params, off);
      if (errMsg !== "") break;
      pushVals(sig.results, off);
    } else if (op === 0x12) {
      // return_call
      const callee = ctx.funcs[insn.immA];
      if (callee === undefined) {
        failAt(`unknown function index ${insn.immA}`, off);
        break;
      }
      if (!chargeWork(1 + callee.results.length, off)) break;
      if (callee.resultsSigId !== fnSig.resultsSigId) {
        failAt("type mismatch: return_call callee result types do not match caller function return types", off);
        break;
      }
      popVals(callee.params, off);
      if (errMsg !== "") break;
      setUnreachable();
    } else if (op === 0x13) {
      // return_call_indirect
      const sig = ctx.types[insn.immA];
      if (sig === undefined) {
        failAt(`unknown type index ${insn.immA}`, off);
        break;
      }
      const tbl = ctx.tables[insn.immB];
      if (tbl === undefined) {
        failAt(`unknown table index ${insn.immB}`, off);
        break;
      }
      if (tbl.elemType !== VAL_FUNCREF) {
        failAt("return_call_indirect requires a funcref table", off);
        break;
      }
      if (!chargeWork(1 + sig.results.length, off)) break;
      if (sig.resultsSigId !== fnSig.resultsSigId) {
        failAt("type mismatch: return_call_indirect callee result types do not match caller function return types", off);
        break;
      }
      popExpect(VAL_I32, off);
      if (errMsg !== "") break;
      popVals(sig.params, off);
      if (errMsg !== "") break;
      setUnreachable();
    } else if (op === 0x1a) {
      // drop
      popVal(off);
    } else if (op === 0x1b) {
      // untyped select: numeric or vector types only (reference types require 0x1c typed select).
      popExpect(VAL_I32, off);
      if (errMsg !== "") break;
      const t2 = popVal(off);
      const t1 = popVal(off);
      if (errMsg !== "") break;
      if ((t1 !== VAL_UNKNOWN && !isNumOrVecType(t1)) || (t2 !== VAL_UNKNOWN && !isNumOrVecType(t2))) {
        failAt("type mismatch: untyped select does not accept reference types", off);
        break;
      }
      if (t1 !== VAL_UNKNOWN && t2 !== VAL_UNKNOWN && t1 !== t2) {
        failAt(`type mismatch: select operands ${valTypeName(t1)} and ${valTypeName(t2)} differ`, off);
        break;
      }
      pushVal(t1 === VAL_UNKNOWN ? t2 : t1);
    } else if (op === 0x1c) {
      // typed select t
      const t = insn.immA;
      popExpect(VAL_I32, off);
      popExpect(t, off);
      popExpect(t, off);
      if (errMsg !== "") break;
      pushVal(t);
    } else if (op === 0x20) {
      // local.get
      const lt = localTypeAt(fnSig.params, loc.runEnds, loc.runTypes, loc.total, insn.immA);
      if (lt < 0) {
        failAt(`unknown local index ${insn.immA}`, off);
        break;
      }
      pushVal(lt);
    } else if (op === 0x21) {
      // local.set
      const lt = localTypeAt(fnSig.params, loc.runEnds, loc.runTypes, loc.total, insn.immA);
      if (lt < 0) {
        failAt(`unknown local index ${insn.immA}`, off);
        break;
      }
      popExpect(lt, off);
    } else if (op === 0x22) {
      // local.tee
      const lt = localTypeAt(fnSig.params, loc.runEnds, loc.runTypes, loc.total, insn.immA);
      if (lt < 0) {
        failAt(`unknown local index ${insn.immA}`, off);
        break;
      }
      popExpect(lt, off);
      if (errMsg !== "") break;
      pushVal(lt);
    } else if (op === 0x23) {
      // global.get
      const g = ctx.globals[insn.immA];
      if (g === undefined) {
        failAt(`unknown global index ${insn.immA}`, off);
        break;
      }
      pushVal(g.type);
    } else if (op === 0x24) {
      // global.set
      const g = ctx.globals[insn.immA];
      if (g === undefined) {
        failAt(`unknown global index ${insn.immA}`, off);
        break;
      }
      if (!g.mutable) {
        failAt(`global ${insn.immA} is immutable`, off);
        break;
      }
      popExpect(g.type, off);
    } else if (op === 0x25) {
      // table.get
      const tbl = ctx.tables[insn.immA];
      if (tbl === undefined) {
        failAt(`unknown table index ${insn.immA}`, off);
        break;
      }
      popExpect(VAL_I32, off);
      if (errMsg !== "") break;
      pushVal(tbl.elemType);
    } else if (op === 0x26) {
      // table.set
      const tbl = ctx.tables[insn.immA];
      if (tbl === undefined) {
        failAt(`unknown table index ${insn.immA}`, off);
        break;
      }
      popExpect(tbl.elemType, off);
      popExpect(VAL_I32, off);
    } else if (op >= 0x28 && op <= 0x3e) {
      // scalar load / store
      if (ctx.memCount === 0) {
        failAt("unknown memory 0", off);
        break;
      }
      const spec = scalarMemSpec(op);
      if (insn.immB > spec.maxAlign) {
        failAt(`alignment ${insn.immB} exceeds natural alignment ${spec.maxAlign}`, off);
        break;
      }
      const memAddrType = ctx.mem0Is64 ? VAL_I64 : VAL_I32;
      if (spec.isStore) {
        popExpect(spec.valType, off);
        popExpect(memAddrType, off);
      } else {
        popExpect(memAddrType, off);
        if (errMsg !== "") break;
        pushVal(spec.valType);
      }
    } else if (op === 0x3f) {
      // memory.size
      if (ctx.memCount === 0) {
        failAt("unknown memory 0", off);
        break;
      }
      pushVal(ctx.mem0Is64 ? VAL_I64 : VAL_I32);
    } else if (op === 0x40) {
      // memory.grow
      if (ctx.memCount === 0) {
        failAt("unknown memory 0", off);
        break;
      }
      const memAddrType = ctx.mem0Is64 ? VAL_I64 : VAL_I32;
      popExpect(memAddrType, off);
      if (errMsg !== "") break;
      pushVal(memAddrType);
    } else if (op === 0x41) {
      pushVal(VAL_I32);
    } else if (op === 0x42) {
      pushVal(VAL_I64);
    } else if (op === 0x43) {
      pushVal(VAL_F32);
    } else if (op === 0x44) {
      pushVal(VAL_F64);
    } else if (op === 0x45) {
      popExpect(VAL_I32, off);
      pushVal(VAL_I32);
    } else if (op >= 0x46 && op <= 0x4f) {
      popExpect(VAL_I32, off);
      popExpect(VAL_I32, off);
      pushVal(VAL_I32);
    } else if (op === 0x50) {
      popExpect(VAL_I64, off);
      pushVal(VAL_I32);
    } else if (op >= 0x51 && op <= 0x5a) {
      popExpect(VAL_I64, off);
      popExpect(VAL_I64, off);
      pushVal(VAL_I32);
    } else if (op >= 0x5b && op <= 0x60) {
      popExpect(VAL_F32, off);
      popExpect(VAL_F32, off);
      pushVal(VAL_I32);
    } else if (op >= 0x61 && op <= 0x66) {
      popExpect(VAL_F64, off);
      popExpect(VAL_F64, off);
      pushVal(VAL_I32);
    } else if (op >= 0x67 && op <= 0x69) {
      popExpect(VAL_I32, off);
      pushVal(VAL_I32);
    } else if (op >= 0x6a && op <= 0x78) {
      popExpect(VAL_I32, off);
      popExpect(VAL_I32, off);
      pushVal(VAL_I32);
    } else if (op >= 0x79 && op <= 0x7b) {
      popExpect(VAL_I64, off);
      pushVal(VAL_I64);
    } else if (op >= 0x7c && op <= 0x8a) {
      popExpect(VAL_I64, off);
      popExpect(VAL_I64, off);
      pushVal(VAL_I64);
    } else if (op >= 0x8b && op <= 0x91) {
      popExpect(VAL_F32, off);
      pushVal(VAL_F32);
    } else if (op >= 0x92 && op <= 0x98) {
      popExpect(VAL_F32, off);
      popExpect(VAL_F32, off);
      pushVal(VAL_F32);
    } else if (op >= 0x99 && op <= 0x9f) {
      popExpect(VAL_F64, off);
      pushVal(VAL_F64);
    } else if (op >= 0xa0 && op <= 0xa6) {
      popExpect(VAL_F64, off);
      popExpect(VAL_F64, off);
      pushVal(VAL_F64);
    } else if (op === 0xa7) {
      popExpect(VAL_I64, off);
      pushVal(VAL_I32);
    } else if (op === 0xa8 || op === 0xa9 || op === 0xbc) {
      popExpect(VAL_F32, off);
      pushVal(VAL_I32);
    } else if (op === 0xaa || op === 0xab) {
      popExpect(VAL_F64, off);
      pushVal(VAL_I32);
    } else if (op === 0xac || op === 0xad) {
      popExpect(VAL_I32, off);
      pushVal(VAL_I64);
    } else if (op === 0xae || op === 0xaf) {
      popExpect(VAL_F32, off);
      pushVal(VAL_I64);
    } else if (op === 0xb0 || op === 0xb1 || op === 0xbd) {
      popExpect(VAL_F64, off);
      pushVal(VAL_I64);
    } else if (op === 0xb2 || op === 0xb3 || op === 0xbe) {
      popExpect(VAL_I32, off);
      pushVal(VAL_F32);
    } else if (op === 0xb4 || op === 0xb5) {
      popExpect(VAL_I64, off);
      pushVal(VAL_F32);
    } else if (op === 0xb6) {
      popExpect(VAL_F64, off);
      pushVal(VAL_F32);
    } else if (op === 0xb7 || op === 0xb8) {
      popExpect(VAL_I32, off);
      pushVal(VAL_F64);
    } else if (op === 0xb9 || op === 0xba || op === 0xbf) {
      popExpect(VAL_I64, off);
      pushVal(VAL_F64);
    } else if (op === 0xbb) {
      popExpect(VAL_F32, off);
      pushVal(VAL_F64);
    } else if (op === 0xc0 || op === 0xc1) {
      popExpect(VAL_I32, off);
      pushVal(VAL_I32);
    } else if (op === 0xc2 || op === 0xc3 || op === 0xc4) {
      popExpect(VAL_I64, off);
      pushVal(VAL_I64);
    } else if (op === 0xd0) {
      // ref.null
      if (!isRefType(insn.immA)) {
        failAt("invalid ref.null type", off);
        break;
      }
      pushVal(insn.immA);
    } else if (op === 0xd1) {
      // ref.is_null
      const t = popVal(off);
      if (errMsg !== "") break;
      if (t !== VAL_UNKNOWN && !isRefType(t)) {
        failAt(`type mismatch: ref.is_null requires reference type, got ${valTypeName(t)}`, off);
        break;
      }
      pushVal(VAL_I32);
    } else if (op === 0xd2) {
      // ref.func
      if (insn.immA >= ctx.funcs.length) {
        failAt(`unknown function index ${insn.immA} in ref.func`, off);
        break;
      }
      if (!ctx.declaredFuncs.has(insn.immA)) {
        failAt(`undeclared function reference ${insn.immA} in ref.func`, off);
        break;
      }
      pushVal(VAL_FUNCREF);
    } else if (op === 0xfc) {
      const sub = insn.subOpcode;
      if (sub === 0 || sub === 1) {
        popExpect(VAL_F32, off);
        pushVal(VAL_I32);
      } else if (sub === 2 || sub === 3) {
        popExpect(VAL_F64, off);
        pushVal(VAL_I32);
      } else if (sub === 4 || sub === 5) {
        popExpect(VAL_F32, off);
        pushVal(VAL_I64);
      } else if (sub === 6 || sub === 7) {
        popExpect(VAL_F64, off);
        pushVal(VAL_I64);
      } else if (sub === 8) {
        // memory.init
        if (!ctx.hasDataCount) {
          failAt("data count section required", off);
          break;
        }
        if (ctx.memCount === 0) {
          failAt("unknown memory 0", off);
          break;
        }
        if (insn.immA >= ctx.dataCount) {
          failAt(`unknown data segment ${insn.immA}`, off);
          break;
        }
        // memory.init: (d: addrType, s: i32, n: i32) -> ()
        popExpect(VAL_I32, off);
        popExpect(VAL_I32, off);
        popExpect(ctx.mem0Is64 ? VAL_I64 : VAL_I32, off);
      } else if (sub === 9) {
        // data.drop
        if (!ctx.hasDataCount) {
          failAt("data count section required", off);
          break;
        }
        if (insn.immA >= ctx.dataCount) {
          failAt(`unknown data segment ${insn.immA}`, off);
          break;
        }
      } else if (sub === 10) {
        // memory.copy: (d: addrType, s: addrType, n: addrType) -> ()
        if (ctx.memCount === 0) {
          failAt("unknown memory 0", off);
          break;
        }
        const memAddrType = ctx.mem0Is64 ? VAL_I64 : VAL_I32;
        popExpect(memAddrType, off);
        popExpect(memAddrType, off);
        popExpect(memAddrType, off);
      } else if (sub === 11) {
        // memory.fill: (d: addrType, val: i32, n: addrType) -> ()
        if (ctx.memCount === 0) {
          failAt("unknown memory 0", off);
          break;
        }
        const memAddrType = ctx.mem0Is64 ? VAL_I64 : VAL_I32;
        popExpect(memAddrType, off);
        popExpect(VAL_I32, off);
        popExpect(memAddrType, off);
      } else if (sub === 12) {
        // table.init elemIdx tableIdx
        const elem = ctx.mod.elements[insn.immA];
        const tbl = ctx.tables[insn.immB];
        if (elem === undefined) {
          failAt(`unknown elem segment ${insn.immA}`, off);
          break;
        }
        if (tbl === undefined) {
          failAt(`unknown table ${insn.immB}`, off);
          break;
        }
        if (valTypeCode(elem.elemType) !== tbl.elemType) {
          failAt("table.init element type mismatch", off);
          break;
        }
        popExpect(VAL_I32, off);
        popExpect(VAL_I32, off);
        popExpect(VAL_I32, off);
      } else if (sub === 13) {
        // elem.drop
        if (insn.immA >= ctx.elemCount) {
          failAt(`unknown elem segment ${insn.immA}`, off);
          break;
        }
      } else if (sub === 14) {
        // table.copy dst src
        const dst = ctx.tables[insn.immA];
        const src = ctx.tables[insn.immB];
        if (dst === undefined || src === undefined) {
          failAt("unknown table in table.copy", off);
          break;
        }
        if (dst.elemType !== src.elemType) {
          failAt("table.copy element type mismatch", off);
          break;
        }
        popExpect(VAL_I32, off);
        popExpect(VAL_I32, off);
        popExpect(VAL_I32, off);
      } else if (sub === 15) {
        // table.grow
        const tbl = ctx.tables[insn.immA];
        if (tbl === undefined) {
          failAt(`unknown table ${insn.immA}`, off);
          break;
        }
        popExpect(VAL_I32, off);
        popExpect(tbl.elemType, off);
        if (errMsg !== "") break;
        pushVal(VAL_I32);
      } else if (sub === 16) {
        // table.size
        if (ctx.tables[insn.immA] === undefined) {
          failAt(`unknown table ${insn.immA}`, off);
          break;
        }
        pushVal(VAL_I32);
      } else if (sub === 17) {
        // table.fill
        const tbl = ctx.tables[insn.immA];
        if (tbl === undefined) {
          failAt(`unknown table ${insn.immA}`, off);
          break;
        }
        popExpect(VAL_I32, off);
        popExpect(tbl.elemType, off);
        popExpect(VAL_I32, off);
      } else if (ctx.allowWideArithmetic && (sub === 19 || sub === 20)) {
        // Opt-in Wide Arithmetic (i64.add128, i64.sub128): [i64, i64, i64, i64] -> [i64, i64]
        popExpect(VAL_I64, off);
        popExpect(VAL_I64, off);
        popExpect(VAL_I64, off);
        popExpect(VAL_I64, off);
        if (errMsg === "") {
          pushVal(VAL_I64);
          pushVal(VAL_I64);
        }
      } else if (ctx.allowWideArithmetic && (sub === 21 || sub === 22)) {
        // Opt-in Wide Arithmetic (i64.mul_wide_s, i64.mul_wide_u): [i64, i64] -> [i64, i64]
        popExpect(VAL_I64, off);
        popExpect(VAL_I64, off);
        if (errMsg === "") {
          pushVal(VAL_I64);
          pushVal(VAL_I64);
        }
      } else {
        failAt(`unknown 0xFC sub-opcode ${sub}`, off);
        break;
      }
    } else if (op === 0xfd) {
      validateSimdOp(insn);
    } else if (op === 0xfe) {
      const sub = insn.subOpcode;
      if (sub === 0x03) {
        // atomic.fence: [] -> [], no memory required.
      } else {
        if (ctx.memCount === 0) {
          failAt(`unknown memory 0 for 0xfe sub-opcode ${String(sub)}`, off);
          break;
        }
        const memAddrType = ctx.mem0Is64 ? VAL_I64 : VAL_I32;
        const slotAligns: readonly number[] = [2, 3, 0, 1, 0, 1, 2];
        if (sub === 0x00) {
          if (insn.immB !== 2) {
            failAt(`memory.atomic.notify requires exact alignment 2, got ${String(insn.immB)}`, off);
            break;
          }
          popExpect(VAL_I32, off);
          popExpect(memAddrType, off);
          if (errMsg !== "") break;
          pushVal(VAL_I32);
        } else if (sub === 0x01) {
          if (insn.immB !== 2) {
            failAt(`memory.atomic.wait32 requires exact alignment 2, got ${String(insn.immB)}`, off);
            break;
          }
          popExpect(VAL_I64, off);
          popExpect(VAL_I32, off);
          popExpect(memAddrType, off);
          if (errMsg !== "") break;
          pushVal(VAL_I32);
        } else if (sub === 0x02) {
          if (insn.immB !== 3) {
            failAt(`memory.atomic.wait64 requires exact alignment 3, got ${String(insn.immB)}`, off);
            break;
          }
          popExpect(VAL_I64, off);
          popExpect(VAL_I64, off);
          popExpect(memAddrType, off);
          if (errMsg !== "") break;
          pushVal(VAL_I32);
        } else if (sub >= 0x10 && sub <= 0x16) {
          const slot = sub - 0x10;
          const exactAlign = slotAligns[slot] as number;
          if (insn.immB !== exactAlign) {
            failAt(`atomic load requires exact alignment ${String(exactAlign)}, got ${String(insn.immB)}`, off);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(memAddrType, off);
          if (errMsg !== "") break;
          pushVal(valType);
        } else if (sub >= 0x17 && sub <= 0x1d) {
          const slot = sub - 0x17;
          const exactAlign = slotAligns[slot] as number;
          if (insn.immB !== exactAlign) {
            failAt(`atomic store requires exact alignment ${String(exactAlign)}, got ${String(insn.immB)}`, off);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(valType, off);
          popExpect(memAddrType, off);
        } else if (sub >= 0x1e && sub <= 0x47) {
          const slot = (sub - 0x1e) % 7;
          const exactAlign = slotAligns[slot] as number;
          if (insn.immB !== exactAlign) {
            failAt(`atomic RMW requires exact alignment ${String(exactAlign)}, got ${String(insn.immB)}`, off);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(valType, off);
          popExpect(memAddrType, off);
          if (errMsg !== "") break;
          pushVal(valType);
        } else if (sub >= 0x48 && sub <= 0x4e) {
          const slot = sub - 0x48;
          const exactAlign = slotAligns[slot] as number;
          if (insn.immB !== exactAlign) {
            failAt(`atomic cmpxchg requires exact alignment ${String(exactAlign)}, got ${String(insn.immB)}`, off);
            break;
          }
          const valType = slot === 0 || slot === 2 || slot === 3 ? VAL_I32 : VAL_I64;
          popExpect(valType, off);
          popExpect(valType, off);
          popExpect(memAddrType, off);
          if (errMsg !== "") break;
          pushVal(valType);
        } else {
          failAt(`unknown 0xFE sub-opcode ${String(sub)}`, off);
          break;
        }
      }
    } else {
      failAt(`unknown opcode 0x${op.toString(16)}`, off);
      break;
    }
  }

  if (errMsg !== "") {
    return { ok: false, detail: errMsg, funcIndex: body.funcIndex, byteOffset: errOffset };
  }
  if (ctrlStack.length !== 0) {
    return { ok: false, detail: "unclosed control block at end of function", funcIndex: body.funcIndex, byteOffset: body.codeOffset };
  }
  return { ok: true };
}

/**
 * Validates a decoded WebAssembly module (sections, indices, limits, constant
 * expressions, exports, start signature, and every function body's operand/control/reference
 * types) before instantiation.
 */
export function validateWasmModule(
  mod: WasmModule,
  features?: { readonly relaxedSimd?: boolean; readonly wideArithmetic?: boolean } | null,
): ValidationResult {
  let workRemaining = MAX_VALIDATION_WORK;
  const types: FuncSig[] = [];
  const resultsIntern = new Map<string, number>();
  for (let i = 0; i < mod.types.length; i++) {
    const ft = mod.types[i] as WasmFuncType;
    workRemaining -= 1 + ft.params.length + ft.results.length;
    if (workRemaining < 0) {
      return {
        ok: false,
        detail: `validation work budget (${MAX_VALIDATION_WORK}) exceeded`,
        funcIndex: -1,
        byteOffset: 0,
      };
    }
    types.push(toFuncSig(ft, resultsIntern));
  }

  const funcs: FuncSig[] = [];
  const importedGlobals: GlobalSig[] = [];
  const globals: GlobalSig[] = [];
  const tables: TableSig[] = [];
  let memCount = 0;
  let mem0Is64 = false;

  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i] as WasmModule["imports"][number];
    if (imp.desc.kind === "func") {
      const sig = types[imp.desc.typeIndex];
      if (sig === undefined) {
        return { ok: false, detail: `import ${imp.module}.${imp.name}: unknown type index ${imp.desc.typeIndex}`, funcIndex: -1, byteOffset: 0 };
      }
      funcs.push(sig);
    } else if (imp.desc.kind === "memory") {
      const lim = imp.desc.memoryType.limits;
      if (!isValidMemoryLimits(lim)) {
        return { ok: false, detail: `import ${imp.module}.${imp.name}: invalid memory limits`, funcIndex: -1, byteOffset: 0 };
      }
      if (memCount === 0) mem0Is64 = lim.memory64 === true;
      memCount += 1;
    } else if (imp.desc.kind === "table") {
      const lim = imp.desc.tableType.limits;
      if (lim.shared === true || lim.memory64 === true || (lim.max !== null && lim.min > lim.max)) {
        return { ok: false, detail: `import ${imp.module}.${imp.name}: invalid table limits`, funcIndex: -1, byteOffset: 0 };
      }
      tables.push({ elemType: valTypeCode(imp.desc.tableType.elemType) });
    } else if (imp.desc.kind === "global") {
      const gs: GlobalSig = {
        type: valTypeCode(imp.desc.globalType.valType),
        mutable: imp.desc.globalType.mutable,
      };
      importedGlobals.push(gs);
      globals.push(gs);
    }
  }

  for (let i = 0; i < mod.funcTypeIndices.length; i++) {
    const tIdx = mod.funcTypeIndices[i] as number;
    const sig = types[tIdx];
    if (sig === undefined) {
      return { ok: false, detail: `function ${mod.importedFuncCount + i}: unknown type index ${tIdx}`, funcIndex: mod.importedFuncCount + i, byteOffset: 0 };
    }
    funcs.push(sig);
  }

  for (let i = 0; i < mod.memories.length; i++) {
    const lim = (mod.memories[i] as WasmModule["memories"][number]).limits;
    if (!isValidMemoryLimits(lim)) {
      return { ok: false, detail: `memory ${i}: invalid memory limits`, funcIndex: -1, byteOffset: 0 };
    }
    if (memCount === 0) mem0Is64 = lim.memory64 === true;
    memCount += 1;
  }
  if (memCount > 1) {
    return { ok: false, detail: "multiple memories are not supported in wasm32 core", funcIndex: -1, byteOffset: 0 };
  }
  if (mod.funcTypeIndices.length !== mod.codes.length) {
    return {
      ok: false,
      detail: `function section count (${mod.funcTypeIndices.length}) does not match code section count (${mod.codes.length})`,
      funcIndex: -1,
      byteOffset: 0,
    };
  }
  if (mod.dataCount !== null && mod.dataCount !== mod.data.length) {
    return {
      ok: false,
      detail: `data count (${mod.data.length}) does not match DataCount section (${mod.dataCount})`,
      funcIndex: -1,
      byteOffset: 0,
    };
  }

  for (let i = 0; i < mod.tables.length; i++) {
    const tt = mod.tables[i] as WasmModule["tables"][number];
    if (tt.limits.shared === true || tt.limits.memory64 === true || (tt.limits.max !== null && tt.limits.min > tt.limits.max)) {
      return { ok: false, detail: `table ${i}: invalid table limits`, funcIndex: -1, byteOffset: 0 };
    }
    tables.push({ elemType: valTypeCode(tt.elemType) });
  }

  const declaredFuncs = new Set<number>();

  for (let i = 0; i < mod.globals.length; i++) {
    const g = mod.globals[i] as WasmModule["globals"][number];
    workRemaining -= 1 + g.init.length;
    if (workRemaining < 0) {
      return {
        ok: false,
        detail: `validation work budget (${MAX_VALIDATION_WORK}) exceeded`,
        funcIndex: -1,
        byteOffset: 0,
      };
    }
    const gType = valTypeCode(g.type.valType);
    const err = validateConstExpr(g.init, gType, importedGlobals, funcs.length, `global ${i}`);
    if (err !== null) {
      return { ok: false, detail: err, funcIndex: -1, byteOffset: 0 };
    }
    for (let k = 0; k < g.init.length; k++) {
      const ci = g.init[k] as ConstInsn;
      if (ci.opcode === 0xd2) declaredFuncs.add(ci.a);
    }
    globals.push({ type: gType, mutable: g.type.mutable });
  }

  // Exports: unique names and valid indices.
  const exportNames = new Set<string>();
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i] as WasmModule["exports"][number];
    if (exportNames.has(exp.name)) {
      return { ok: false, detail: `duplicate export name "${exp.name}"`, funcIndex: -1, byteOffset: 0 };
    }
    exportNames.add(exp.name);
    if (exp.kind === "func") {
      if (exp.index >= funcs.length) {
        return { ok: false, detail: `export "${exp.name}": unknown func ${exp.index}`, funcIndex: -1, byteOffset: 0 };
      }
      declaredFuncs.add(exp.index);
    }
    if (exp.kind === "table" && exp.index >= tables.length) {
      return { ok: false, detail: `export "${exp.name}": unknown table ${exp.index}`, funcIndex: -1, byteOffset: 0 };
    }
    if (exp.kind === "memory" && exp.index >= memCount) {
      return { ok: false, detail: `export "${exp.name}": unknown memory ${exp.index}`, funcIndex: -1, byteOffset: 0 };
    }
    if (exp.kind === "global" && exp.index >= globals.length) {
      return { ok: false, detail: `export "${exp.name}": unknown global ${exp.index}`, funcIndex: -1, byteOffset: 0 };
    }
  }

  if (mod.startFunc !== null) {
    const startSig = funcs[mod.startFunc];
    if (startSig === undefined) {
      return { ok: false, detail: `start function ${mod.startFunc} out of range`, funcIndex: -1, byteOffset: 0 };
    }
    if (startSig.params.length !== 0 || startSig.results.length !== 0) {
      return { ok: false, detail: "start function must have type () -> ()", funcIndex: mod.startFunc, byteOffset: 0 };
    }
  }

  for (let i = 0; i < mod.elements.length; i++) {
    const el = mod.elements[i] as WasmModule["elements"][number];
    const elType = valTypeCode(el.elemType);
    if (el.mode === "active") {
      const tbl = tables[el.tableIdx];
      if (tbl === undefined) {
        return { ok: false, detail: `element ${i}: unknown table ${el.tableIdx}`, funcIndex: -1, byteOffset: 0 };
      }
      if (tbl.elemType !== elType) {
        return { ok: false, detail: `element ${i}: element type mismatch with table ${el.tableIdx}`, funcIndex: -1, byteOffset: 0 };
      }
      if (el.offsetExpr !== null) {
        workRemaining -= 1 + el.offsetExpr.length;
        if (workRemaining < 0) {
          return {
            ok: false,
            detail: `validation work budget (${MAX_VALIDATION_WORK}) exceeded`,
            funcIndex: -1,
            byteOffset: 0,
          };
        }
        const err = validateConstExpr(el.offsetExpr, VAL_I32, importedGlobals, funcs.length, `element ${i} offset`);
        if (err !== null) return { ok: false, detail: err, funcIndex: -1, byteOffset: 0 };
        for (let k = 0; k < el.offsetExpr.length; k++) {
          const ci = el.offsetExpr[k] as ConstInsn;
          if (ci.opcode === 0xd2) declaredFuncs.add(ci.a);
        }
      }
    }
    if (el.funcIndices !== null) {
      workRemaining -= el.funcIndices.length;
      if (workRemaining < 0) {
        return {
          ok: false,
          detail: `validation work budget (${MAX_VALIDATION_WORK}) exceeded`,
          funcIndex: -1,
          byteOffset: 0,
        };
      }
      if (elType !== VAL_FUNCREF) {
        return {
          ok: false,
          detail: `element ${i}: function index vector requires funcref element type`,
          funcIndex: -1,
          byteOffset: 0,
        };
      }
      for (let j = 0; j < el.funcIndices.length; j++) {
        const fnIdx = el.funcIndices[j] as number;
        if (fnIdx >= funcs.length) {
          return {
            ok: false,
            detail: `element ${i} item ${j}: unknown function ${fnIdx}`,
            funcIndex: -1,
            byteOffset: 0,
          };
        }
        declaredFuncs.add(fnIdx);
      }
    } else if (el.initExprs !== null) {
      for (let j = 0; j < el.initExprs.length; j++) {
        const expr = el.initExprs[j]!;
        workRemaining -= 1 + expr.length;
        if (workRemaining < 0) {
          return {
            ok: false,
            detail: `validation work budget (${MAX_VALIDATION_WORK}) exceeded`,
            funcIndex: -1,
            byteOffset: 0,
          };
        }
        const err = validateConstExpr(expr, elType, importedGlobals, funcs.length, `element ${i} item ${j}`);
        if (err !== null) return { ok: false, detail: err, funcIndex: -1, byteOffset: 0 };
        for (let k = 0; k < expr.length; k++) {
          const ci = expr[k] as ConstInsn;
          if (ci.opcode === 0xd2) declaredFuncs.add(ci.a);
        }
      }
    }
  }

  for (let i = 0; i < mod.data.length; i++) {
    const seg = mod.data[i] as WasmModule["data"][number];
    if (seg.mode === "active") {
      if (seg.memIdx >= memCount) {
        return { ok: false, detail: `data ${i}: unknown memory ${seg.memIdx}`, funcIndex: -1, byteOffset: 0 };
      }
      if (seg.offsetExpr !== null) {
        workRemaining -= 1 + seg.offsetExpr.length;
        if (workRemaining < 0) {
          return {
            ok: false,
            detail: `validation work budget (${MAX_VALIDATION_WORK}) exceeded`,
            funcIndex: -1,
            byteOffset: 0,
          };
        }
        const err = validateConstExpr(
          seg.offsetExpr,
          mem0Is64 ? VAL_I64 : VAL_I32,
          importedGlobals,
          funcs.length,
          `data ${i} offset`,
        );
        if (err !== null) return { ok: false, detail: err, funcIndex: -1, byteOffset: 0 };
      }
    }
  }

  const ctx: ValidationCtx = {
    mod,
    types,
    funcs,
    globals,
    tables,
    memCount,
    mem0Is64,
    dataCount: mod.dataCount !== null ? mod.dataCount : mod.data.length,
    hasDataCount: mod.dataCount !== null,
    elemCount: mod.elements.length,
    declaredFuncs,
    allowRelaxedSimd: features !== undefined && features !== null && features.relaxedSimd === true,
    allowWideArithmetic: features !== undefined && features !== null && features.wideArithmetic === true,
    workRemaining,
    brTableSeen: new Uint32Array(MAX_BLOCK_DEPTH + 1),
    brTableStamp: 0,
  };

  for (let i = 0; i < mod.codes.length; i++) {
    const res = validateFuncBody(ctx, mod.codes[i] as WasmFuncBody);
    if (!res.ok) return res;
  }

  return { ok: true };
}

