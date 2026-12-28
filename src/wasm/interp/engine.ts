/**
 * Stepping WebAssembly interpreter (wasm32 Core + Fixed-Width SIMD).
 *
 * Built for deterministic execution with fuel, wall-clock timeouts, memory caps,
 * and first-class stepping hooks so trace, breakpoints, watchpoints, and profiling
 * can drive it cleanly. Compiles under `scriptc --strict` with zero third-party
 * dependencies.
 */
import {
  normalizeRelaxedSimdMode,
  unsupportedWasmFeatureMessage,
  valTypeCode,
  type RelaxedSimdMode,
  type WasmFuncType,
} from "../types.ts";
import type {
  ConstInsn,
  WasmFuncBody,
  WasmInsn,
  WasmLocalRun,
  WasmModule,
} from "./decode.ts";
import { validateWasmModule } from "./validate.ts";
import {
  F64_OUT,
  FLOAT_OK,
  FLOAT_TRAP_INVALID_CONV,
  I32_OUT,
  f32Abs,
  f32Add,
  f32Ceil,
  f32ConvertI32S,
  f32ConvertI32U,
  f32ConvertI64S,
  f32ConvertI64U,
  f32Copysign,
  f32DemoteF64,
  f32Div,
  f32Eq,
  f32Floor,
  f32Ge,
  f32Gt,
  f32Le,
  f32Lt,
  f32Max,
  f32Min,
  f32Mul,
  f32Ne,
  f32Nearest,
  f32Neg,
  f32Sqrt,
  f32Sub,
  f32Trunc,
  f64Abs,
  f64Add,
  f64Ceil,
  f64ConvertI32S,
  f64ConvertI32U,
  f64ConvertI64S,
  f64ConvertI64U,
  f64Copysign,
  f64Div,
  f64Eq,
  f64Floor,
  f64Ge,
  f64Gt,
  f64Le,
  f64Lt,
  f64Max,
  f64Min,
  f64Mul,
  f64Ne,
  f64Nearest,
  f64Neg,
  f64PromoteF32,
  f64Sqrt,
  f64Sub,
  f64Trunc,
  i32TruncF32S,
  i32TruncF32U,
  i32TruncF64S,
  i32TruncF64U,
  i32TruncSatF32S,
  i32TruncSatF32U,
  i32TruncSatF64S,
  i32TruncSatF64U,
  i64TruncF32S,
  i64TruncF32U,
  i64TruncF64S,
  i64TruncF64U,
  i64TruncSatF32S,
  i64TruncSatF32U,
  i64TruncSatF64S,
  i64TruncSatF64U,
} from "./float.ts";
import {
  I128_OUT,
  I64_OK,
  I64_OUT,
  I64_TRAP_DIV_ZERO,
  ctz32,
  i64Add,
  i64Add128,
  i64Clz,
  i64Ctz,
  i64DivS,
  i64DivU,
  i64GeS,
  i64GeU,
  i64GtS,
  i64GtU,
  i64LeS,
  i64LeU,
  i64LtS,
  i64LtU,
  i64Mul,
  i64MulWideS,
  i64MulWideU,
  i64Popcnt,
  i64RemS,
  i64RemU,
  i64Rotl,
  i64Rotr,
  i64Shl,
  i64ShrS,
  i64ShrU,
  i64Sub,
  i64Sub128,
  popcnt32,
  rotl32,
  rotr32,
} from "./i64.ts";
import {
  VA_I16,
  VA_I32,
  VA_I8,
  VA_U16,
  VA_U32,
  VA_U8,
  VR_I16,
  VR_I32,
  VR_U16,
  VR_U32,
  VR_U8,
  execSimdCoreOp,
  loadVA,
  loadVB,
  loadVC,
  simdCoreArity,
  simdShuffle,
} from "./simd.ts";
import {
  DEFAULT_LIMITS,
  DEFAULT_MAX_VIRTUAL_WAIT_NS,
  VAL_EXTERNREF,
  VAL_F32,
  VAL_F64,
  VAL_FUNCREF,
  VAL_I32,
  VAL_I64,
  VAL_V128,
  WASM_HARD_MAX_MEMORY_BYTES,
  WASM_MAX_PAGES,
  WASM_PAGE_BYTES,
  type BreakpointHit,
  type BreakpointSpec,
  type DebugHooks,
  type FrameSnapshot,
  type HostCallMeter,
  type HostFunc,
  type HostFuncResult,
  type HostGlobal,
  type HostMeterResult,
  type ImportEntry,
  type InstantiateOptions,
  type InterferenceOptions,
  type RaceAccessKind,
  type RuntimeLimits,
  type SchedulerWaitBridge,
  type StateSnapshot,
  type StepResult,
  type StopReason,
  type TrapKind,
  type WasmValue,
  type WatchKind,
  type WatchpointHit,
  type WatchpointSpec,
} from "./types.ts";

type RuntimeMemory = {
  bytes: Uint8Array;
  maxPages: number | null;
  maxPagesHi?: number | null;
  isMemory64?: boolean;
  isShared?: boolean;
};

type InterferenceState = {
  rng: number;
  mutateBytes: boolean;
  injectWaitNotify: boolean;
  growMemory: boolean;
};

function nextInterfereU32(st: InterferenceState): number {
  let x = st.rng >>> 0;
  if (x === 0) x = 0x9e3779b9;
  x ^= (x << 13) >>> 0;
  x ^= x >>> 17;
  x ^= (x << 5) >>> 0;
  st.rng = x >>> 0;
  return st.rng;
}

function effectiveMemoryCap(limits: RuntimeLimits): number {
  if (limits.maxMemoryBytes <= 0) return 0;
  return limits.maxMemoryBytes > WASM_HARD_MAX_MEMORY_BYTES
    ? WASM_HARD_MAX_MEMORY_BYTES
    : limits.maxMemoryBytes;
}

function u64Gt(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  const ah = aHi >>> 0;
  const bh = bHi >>> 0;
  if (ah !== bh) return ah > bh;
  return (aLo >>> 0) > (bLo >>> 0);
}

/**
 * Computes an exact non-wrapping effective linear memory address in unbounded integer arithmetic.
 * Returns `-1` if `addr + offset` overflows 64 bits or `ea + width > bytesLen`.
 */
function effectiveAddr(
  isMem64: boolean,
  addrLo: number,
  addrHi: number,
  offLo: number,
  offHi: number,
  width: number,
  bytesLen: number,
): number {
  if (width > bytesLen) return -1;
  if (!isMem64) {
    const ea = (addrLo >>> 0) + (offLo >>> 0);
    return ea <= bytesLen - width ? ea : -1;
  }
  const loSum = (addrLo >>> 0) + (offLo >>> 0);
  const carry0 = loSum >= 0x100000000 ? 1 : 0;
  const eaLo = loSum >>> 0;
  const hiSum = (addrHi >>> 0) + (offHi >>> 0) + carry0;
  if (hiSum >= 0x100000000) return -1;
  if (hiSum > 1) return -1;
  const ea = hiSum * 0x100000000 + eaLo;
  return ea <= bytesLen - width ? ea : -1;
}

/**
 * Validates a bulk linear-memory range `[base, base + len)` in unbounded integer arithmetic.
 * Fails (returns `null`) even when `len === 0` if `base > bytesLen`, matching the Wasm spec.
 */
function checkBulkRange(
  isMem64: boolean,
  baseLo: number,
  baseHi: number,
  lenLo: number,
  lenHi: number,
  bytesLen: number,
): { base: number; len: number } | null {
  if (!isMem64) {
    const base = baseLo >>> 0;
    const len = lenLo >>> 0;
    if (base > bytesLen || len > bytesLen - base) return null;
    return { base, len };
  }
  const bh = baseHi >>> 0;
  const lh = lenHi >>> 0;
  if (bh > 1 || lh > 1) return null;
  const base = bh * 0x100000000 + (baseLo >>> 0);
  const len = lh * 0x100000000 + (lenLo >>> 0);
  if (base > bytesLen || len > bytesLen - base) return null;
  return { base, len };
}

type RuntimeGlobal = HostGlobal;

type RuntimeTable = {
  elemType: number;
  max: number | null;
  a: Uint32Array;
  b: Uint8Array;
  len: number;
};

/**
 * Control label pushed on block/loop/if/func entry.
 * `kind`: `0` = block/if, `1` = loop, `2` = function.
 */
type Label = {
  kind: number;
  targetPc: number;
  arity: number;
  stackHeight: number;
};

type CallFrame = {
  funcIndex: number;
  body: WasmFuncBody;
  pc: number;
  returnArity: number;
  stackBase: number;
  localTag: Uint8Array;
  localA: Uint32Array;
  localB: Uint32Array;
  localC: Uint32Array;
  localD: Uint32Array;
  labels: Label[];
};

type NumericFuncType = {
  params: Uint8Array;
  results: Uint8Array;
};

function toNumericFuncType(ft: WasmFuncType): NumericFuncType {
  const params = new Uint8Array(ft.params.length);
  for (let i = 0; i < ft.params.length; i++) {
    params[i] = valTypeCode(ft.params[i] as WasmFuncType["params"][number]);
  }
  const results = new Uint8Array(ft.results.length);
  for (let i = 0; i < ft.results.length; i++) {
    results[i] = valTypeCode(ft.results[i] as WasmFuncType["results"][number]);
  }
  return { params, results };
}

export type WasmInstance = {
  module: WasmModule;
  limits: RuntimeLimits;
  hooks: DebugHooks | null;
  relaxedSimdMode: RelaxedSimdMode;
  hostFuncs: (HostFunc | null)[];
  moduleTypes: NumericFuncType[];
  funcTypes: NumericFuncType[];
  memories: RuntimeMemory[];
  globals: RuntimeGlobal[];
  tables: RuntimeTable[];
  dataSegments: (Uint8Array | null)[];
  elemSegments: (WasmValue[] | null)[];

  // Flat operand stack
  valTag: Uint8Array;
  valA: Uint32Array;
  valB: Uint32Array;
  valC: Uint32Array;
  valD: Uint32Array;
  sp: number;

  // Call frames
  frames: CallFrame[];
  activeLocals: number;
  totalTableElements: number;

  // Execution & metering state
  running: boolean;
  fuelRemaining: number;
  fuelConsumed: number;
  steps: number;
  startWallMs: number;
  deadlineWallMs: number;
  virtualWaitNsLo: number;
  virtualWaitNsHi: number;
  interference: InterferenceState | null;
  schedulerBridge: SchedulerWaitBridge | null;
  onRaceEvent: ((addr: number, width: number, kind: RaceAccessKind) => void) | null;

  // Debuggers
  breakpoints: BreakpointSpec[];
  nextBreakpointId: number;
  skipBreakpointOnce: boolean;
  watchpoints: WatchpointSpec[];
  nextWatchpointId: number;
  pendingWatchHit: WatchpointHit | null;
};

export type InstantiateResult =
  | { ok: true; instance: WasmInstance }
  | { ok: false; error: string; detail: string; trap: TrapKind | null };

export type PrepareResult =
  | { ok: true }
  | { ok: false; error: string; detail: string };

const TIMEOUT_CHECK_MASK: number = 1023;

function mergeLimits(partial: Partial<RuntimeLimits> | null): RuntimeLimits {
  if (partial === null) {
    return {
      fuel: DEFAULT_LIMITS.fuel,
      timeoutMs: DEFAULT_LIMITS.timeoutMs,
      maxMemoryBytes: DEFAULT_LIMITS.maxMemoryBytes,
      maxCallDepth: DEFAULT_LIMITS.maxCallDepth,
      maxValueStack: DEFAULT_LIMITS.maxValueStack,
      maxTableElements: DEFAULT_LIMITS.maxTableElements,
      maxVirtualWaitNs: DEFAULT_MAX_VIRTUAL_WAIT_NS,
    };
  }
  return {
    fuel: partial.fuel !== undefined ? partial.fuel : DEFAULT_LIMITS.fuel,
    timeoutMs: partial.timeoutMs !== undefined ? partial.timeoutMs : DEFAULT_LIMITS.timeoutMs,
    maxMemoryBytes: partial.maxMemoryBytes !== undefined ? partial.maxMemoryBytes : DEFAULT_LIMITS.maxMemoryBytes,
    maxCallDepth: partial.maxCallDepth !== undefined ? partial.maxCallDepth : DEFAULT_LIMITS.maxCallDepth,
    maxValueStack: partial.maxValueStack !== undefined ? partial.maxValueStack : DEFAULT_LIMITS.maxValueStack,
    maxTableElements: partial.maxTableElements !== undefined ? partial.maxTableElements : DEFAULT_LIMITS.maxTableElements,
    maxVirtualWaitNs: partial.maxVirtualWaitNs !== undefined ? partial.maxVirtualWaitNs : DEFAULT_MAX_VIRTUAL_WAIT_NS,
  };
}

function funcTypesEqual(a: NumericFuncType, b: NumericFuncType): boolean {
  if (a.params.length !== b.params.length || a.results.length !== b.results.length) {
    return false;
  }
  for (let i = 0; i < a.params.length; i++) {
    if (a.params[i] !== b.params[i]) return false;
  }
  for (let i = 0; i < a.results.length; i++) {
    if (a.results[i] !== b.results[i]) return false;
  }
  return true;
}

function buildImportIndex(imports: ImportEntry[] | null): Map<string, Map<string, ImportEntry>> | null {
  if (imports === null || imports.length === 0) return null;
  const byMod = new Map<string, Map<string, ImportEntry>>();
  for (let i = 0; i < imports.length; i++) {
    const entry = imports[i] as ImportEntry;
    let modMap = byMod.get(entry.module);
    if (modMap === undefined) {
      modMap = new Map<string, ImportEntry>();
      byMod.set(entry.module, modMap);
    }
    if (!modMap.has(entry.name)) {
      modMap.set(entry.name, entry);
    }
  }
  return byMod;
}

function lookupImport(
  index: Map<string, Map<string, ImportEntry>> | null,
  mod: string,
  name: string,
): ImportEntry | null {
  if (index === null) return null;
  const modMap = index.get(mod);
  if (modMap === undefined) return null;
  return modMap.get(name) ?? null;
}

function evalConstExpr(expr: ConstInsn[], globals: RuntimeGlobal[]): WasmValue | null {
  const stack: WasmValue[] = [];
  for (let i = 0; i < expr.length; i++) {
    const insn = expr[i] as ConstInsn;
    if (insn.opcode === 0x41) {
      stack.push({ tag: VAL_I32, a: insn.a >>> 0, b: 0, c: 0, d: 0 });
    } else if (insn.opcode === 0x42) {
      stack.push({ tag: VAL_I64, a: insn.a >>> 0, b: insn.b >>> 0, c: 0, d: 0 });
    } else if (insn.opcode === 0x43) {
      stack.push({ tag: VAL_F32, a: insn.a >>> 0, b: 0, c: 0, d: 0 });
    } else if (insn.opcode === 0x44) {
      stack.push({ tag: VAL_F64, a: insn.a >>> 0, b: insn.b >>> 0, c: 0, d: 0 });
    } else if (insn.opcode === 0xd0) {
      stack.push({ tag: insn.a, a: 0, b: 0, c: 0, d: 0 });
    } else if (insn.opcode === 0xd2) {
      stack.push({ tag: VAL_FUNCREF, a: insn.a >>> 0, b: 1, c: 0, d: 0 });
    } else if (insn.opcode === 0x23) {
      const g = globals[insn.a];
      if (g === undefined) return null;
      const v = g.value;
      stack.push({ tag: g.type, a: v.a >>> 0, b: v.b >>> 0, c: v.c >>> 0, d: v.d >>> 0 });
    } else if (insn.opcode === 0xfd && insn.subOpcode === 12 && insn.bytes16 !== null) {
      const b16 = insn.bytes16;
      const w0 = ((b16[0] as number) | ((b16[1] as number) << 8) | ((b16[2] as number) << 16) | ((b16[3] as number) << 24)) >>> 0;
      const w1 = ((b16[4] as number) | ((b16[5] as number) << 8) | ((b16[6] as number) << 16) | ((b16[7] as number) << 24)) >>> 0;
      const w2 = ((b16[8] as number) | ((b16[9] as number) << 8) | ((b16[10] as number) << 16) | ((b16[11] as number) << 24)) >>> 0;
      const w3 = ((b16[12] as number) | ((b16[13] as number) << 8) | ((b16[14] as number) << 16) | ((b16[15] as number) << 24)) >>> 0;
      stack.push({ tag: VAL_V128, a: w0, b: w1, c: w2, d: w3 });
    } else if (insn.opcode === 0x6a || insn.opcode === 0x6b || insn.opcode === 0x6c) {
      const rhs = stack.pop();
      const lhs = stack.pop();
      if (lhs === undefined || rhs === undefined) return null;
      let res = 0;
      if (insn.opcode === 0x6a) res = ((lhs.a | 0) + (rhs.a | 0)) >>> 0;
      else if (insn.opcode === 0x6b) res = ((lhs.a | 0) - (rhs.a | 0)) >>> 0;
      else res = Math.imul(lhs.a | 0, rhs.a | 0) >>> 0;
      stack.push({ tag: VAL_I32, a: res, b: 0, c: 0, d: 0 });
    } else if (insn.opcode === 0x7c || insn.opcode === 0x7d || insn.opcode === 0x7e) {
      const rhs = stack.pop();
      const lhs = stack.pop();
      if (lhs === undefined || rhs === undefined) return null;
      if (insn.opcode === 0x7c) i64Add(lhs.a, lhs.b, rhs.a, rhs.b);
      else if (insn.opcode === 0x7d) i64Sub(lhs.a, lhs.b, rhs.a, rhs.b);
      else i64Mul(lhs.a, lhs.b, rhs.a, rhs.b);
      stack.push({ tag: VAL_I64, a: I64_OUT[0] as number, b: I64_OUT[1] as number, c: 0, d: 0 });
    } else {
      return null;
    }
  }
  if (stack.length !== 1) return null;
  return stack[0] as WasmValue;
}

/** Instantiate a decoded WebAssembly module under explicit limits, imports, and debug hooks. */
export function instantiateModule(
  mod: WasmModule,
  options: InstantiateOptions | null = null,
): InstantiateResult {
  const featErr = unsupportedWasmFeatureMessage(options !== null ? options.features : null);
  if (featErr !== null) {
    return {
      ok: false,
      error: "wasm-feature-unsupported",
      detail: featErr,
      trap: null,
    };
  }
  const validated = validateWasmModule(mod, options !== null ? options.features : null);
  if (!validated.ok) {
    return {
      ok: false,
      error: "validation-failed",
      detail: validated.detail,
      trap: null,
    };
  }

  const limits = mergeLimits(options !== null ? options.limits : null);
  const imports = options !== null ? options.imports : null;
  const hooks = options !== null ? options.hooks : null;

  const hostFuncs: (HostFunc | null)[] = [];
  const moduleTypes: NumericFuncType[] = [];
  for (let i = 0; i < mod.types.length; i++) {
    moduleTypes.push(toNumericFuncType(mod.types[i] as WasmFuncType));
  }
  const funcTypes: NumericFuncType[] = [];
  const memories: RuntimeMemory[] = [];
  const globals: RuntimeGlobal[] = [];
  const tables: RuntimeTable[] = [];
  let totalTableElements = 0;

  // 1. Resolve imports in O(N + M) time and charge import linking against bounded fuel budgets.
  if (limits.fuel >= 0 && mod.imports.length > limits.fuel) {
    return {
      ok: false,
      error: "fuel-exhausted",
      detail: `module declares ${String(mod.imports.length)} imports, exceeding fuel budget ${String(limits.fuel)}`,
      trap: null,
    };
  }
  const importIndex = buildImportIndex(imports);
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i] as WasmModule["imports"][number];
    const provided = lookupImport(importIndex, imp.module, imp.name);
    if (provided === null) {
      return {
        ok: false,
        error: "missing-import",
        detail: `missing import ${imp.module}.${imp.name}`,
        trap: null,
      };
    }
    if (imp.desc.kind === "func") {
      if (provided.kind !== "func" || provided.func === null) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} is not a function`, trap: null };
      }
      const wantType = moduleTypes[imp.desc.typeIndex] as NumericFuncType;
      const gotType: NumericFuncType = {
        params: Uint8Array.from(provided.func.params),
        results: Uint8Array.from(provided.func.results),
      };
      if (!funcTypesEqual(wantType, gotType)) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} signature mismatch`, trap: null };
      }
      hostFuncs.push(provided.func);
      funcTypes.push(wantType);
    } else if (imp.desc.kind === "memory") {
      if (provided.kind !== "memory" || provided.memory === null) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} is not a memory`, trap: null };
      }
      const memLim = imp.desc.memoryType.limits;
      const wantIs64 = memLim.memory64 === true;
      const gotIs64 = provided.memory.isMemory64 === true;
      if (wantIs64 !== gotIs64) {
        return {
          ok: false,
          error: "import-mismatch",
          detail: `${imp.module}.${imp.name} memory address type mismatch`,
          trap: null,
        };
      }
      const wantShared = memLim.shared === true;
      const gotShared = provided.memory.isShared === true;
      if (wantShared !== gotShared) {
        return {
          ok: false,
          error: "import-mismatch",
          detail: `${imp.module}.${imp.name} memory shared state mismatch (declared=${wantShared ? "shared" : "unshared"}, imported=${gotShared ? "shared" : "unshared"})`,
          trap: null,
        };
      }
      if (provided.memory.bytes.length % WASM_PAGE_BYTES !== 0) {
        return { ok: false, error: "import-mismatch", detail: "imported memory byte length is not page-aligned", trap: null };
      }
      const pages = Math.floor(provided.memory.bytes.length / WASM_PAGE_BYTES);
      const minHi = (memLim.minHi ?? 0) >>> 0;
      if (minHi > 0 || pages < memLim.min) {
        return { ok: false, error: "import-mismatch", detail: `imported memory too small`, trap: null };
      }
      if (memLim.max !== null) {
        if (provided.memory.maxPages === null) {
          return { ok: false, error: "import-mismatch", detail: `imported memory max exceeds limit`, trap: null };
        }
        const gotMaxHi = (provided.memory.maxPagesHi ?? 0) >>> 0;
        const wantMaxHi = (memLim.maxHi ?? 0) >>> 0;
        if (u64Gt(provided.memory.maxPages >>> 0, gotMaxHi, memLim.max >>> 0, wantMaxHi)) {
          return { ok: false, error: "import-mismatch", detail: `imported memory max exceeds limit`, trap: null };
        }
      }
      const effCap = effectiveMemoryCap(limits);
      if (provided.memory.bytes.length > effCap) {
        return {
          ok: false,
          error: "memory-cap",
          detail: `imported memory (${provided.memory.bytes.length} bytes) exceeds cap (${effCap} bytes)`,
          trap: null,
        };
      }
      // Share the caller's HostMemory object directly so `memory.grow` updates the
      // buffer seen by the host and every other instance importing this memory.
      memories.push(provided.memory);
    } else if (imp.desc.kind === "global") {
      if (provided.kind !== "global" || provided.global === null) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} is not a global`, trap: null };
      }
      const wantGlobalType = valTypeCode(imp.desc.globalType.valType);
      if (
        provided.global.type !== wantGlobalType ||
        provided.global.mutable !== imp.desc.globalType.mutable
      ) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} global type mismatch`, trap: null };
      }
      if (provided.global.value.tag !== wantGlobalType) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} global value tag mismatch`, trap: null };
      }
      if (imp.desc.globalType.mutable) {
        if (wantGlobalType === VAL_FUNCREF || wantGlobalType === VAL_EXTERNREF) {
          return {
            ok: false,
            error: "import-mismatch",
            detail: `${imp.module}.${imp.name} mutable reference global imports are not supported`,
            trap: null,
          };
        }
        // Share the caller's HostGlobal cell directly so `global.set` updates are
        // visible to the host and peer instances, and host updates reach the guest.
        globals.push(provided.global);
      } else {
        const v = provided.global.value;
        if (wantGlobalType === VAL_FUNCREF && v.b !== 0) {
          return {
            ok: false,
            error: "import-mismatch",
            detail: `${imp.module}.${imp.name} non-null funcref global imports are not supported`,
            trap: null,
          };
        }
        const isRef = wantGlobalType === VAL_FUNCREF || wantGlobalType === VAL_EXTERNREF;
        globals.push({
          type: wantGlobalType,
          mutable: false,
          value: isRef
            ? {
                tag: wantGlobalType,
                a: v.b === 0 ? 0 : v.a >>> 0,
                b: v.b === 0 ? 0 : 1,
                c: 0,
                d: 0,
              }
            : {
                tag: wantGlobalType,
                a: v.a >>> 0,
                b: v.b >>> 0,
                c: v.c >>> 0,
                d: v.d >>> 0,
              },
        });
      }
    } else if (imp.desc.kind === "table") {
      if (provided.kind !== "table" || provided.table === null) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} is not a table`, trap: null };
      }
      const wantElemCode = valTypeCode(imp.desc.tableType.elemType);
      if (provided.table.elemType !== wantElemCode) {
        return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} table elemType mismatch`, trap: null };
      }
      const tableLim = imp.desc.tableType.limits;
      if (provided.table.elements.length < tableLim.min) {
        return { ok: false, error: "import-mismatch", detail: `imported table too small`, trap: null };
      }
      if (provided.table.max !== null && provided.table.max < provided.table.elements.length) {
        return { ok: false, error: "import-mismatch", detail: `imported table max is smaller than current length`, trap: null };
      }
      if (tableLim.max !== null) {
        if (provided.table.max === null || provided.table.max > tableLim.max) {
          return { ok: false, error: "import-mismatch", detail: `imported table max exceeds limit`, trap: null };
        }
      }
      if (provided.table.elements.length > limits.maxTableElements || totalTableElements + provided.table.elements.length > limits.maxTableElements) {
        return { ok: false, error: "table-cap", detail: `imported table exceeds cap`, trap: null };
      }
      const len = provided.table.elements.length;
      const a = new Uint32Array(len);
      const b = new Uint8Array(len);
      for (let j = 0; j < len; j++) {
        const el = provided.table.elements[j] as WasmValue;
        if (el.tag !== provided.table.elemType) {
          return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} table element ${j} tag mismatch`, trap: null };
        }
        if (provided.table.elemType === VAL_FUNCREF && el.b !== 0) {
          return { ok: false, error: "import-mismatch", detail: `${imp.module}.${imp.name} non-null funcref table imports are not supported`, trap: null };
        }
        a[j] = el.b === 0 ? 0 : el.a >>> 0;
        b[j] = el.b === 0 ? 0 : 1;
      }
      tables.push({ elemType: provided.table.elemType, max: provided.table.max, a, b, len });
      totalTableElements += len;
    }
  }

  // Register locally defined functions.
  for (let i = 0; i < mod.funcTypeIndices.length; i++) {
    const tIdx = mod.funcTypeIndices[i] as number;
    hostFuncs.push(null);
    funcTypes.push(moduleTypes[tIdx] as NumericFuncType);
  }

  // 2. Allocate locally defined memories under effective maxMemoryBytes cap (hard-capped at 4 GiB).
  const effCap = effectiveMemoryCap(limits);
  const interfereOpt: InterferenceOptions | null =
    options !== null && options.interference !== undefined ? options.interference : null;
  const interference: InterferenceState | null =
    interfereOpt !== null
      ? {
          rng: (interfereOpt.seed >>> 0) === 0 ? 0x9e3779b9 : (interfereOpt.seed >>> 0),
          mutateBytes: interfereOpt.mutateBytes !== false,
          injectWaitNotify: interfereOpt.injectWaitNotify !== false,
          growMemory: interfereOpt.growMemory !== false,
        }
      : null;

  const capPages = Math.floor(effCap / WASM_PAGE_BYTES);
  for (let i = 0; i < mod.memories.length; i++) {
    const lim = (mod.memories[i] as WasmModule["memories"][number]).limits;
    const minHi = (lim.minHi ?? 0) >>> 0;
    let initPages = lim.min;
    if (
      interference !== null &&
      interference.growMemory &&
      lim.shared === true &&
      minHi === 0 &&
      lim.max !== null
    ) {
      const maxCapPages =
        (lim.maxHi ?? 0) > 0 || lim.max > capPages ? capPages : lim.max;
      if (maxCapPages > initPages) {
        const extra = nextInterfereU32(interference) % (maxCapPages - initPages + 1);
        initPages += extra;
      }
    }
    if (minHi > 0 || initPages > capPages) {
      return {
        ok: false,
        error: "memory-cap",
        detail: `initial memory (${String(initPages)} pages, hi=${String(minHi)}) exceeds cap (${String(effCap)} bytes)`,
        trap: null,
      };
    }
    const byteLen = initPages * WASM_PAGE_BYTES;
    if (byteLen > effCap) {
      return {
        ok: false,
        error: "memory-cap",
        detail: `initial memory (${byteLen} bytes) exceeds cap (${effCap} bytes)`,
        trap: null,
      };
    }
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(byteLen);
    } catch {
      return {
        ok: false,
        error: "memory-cap",
        detail: `failed to allocate initial memory (${byteLen} bytes)`,
        trap: null,
      };
    }
    memories.push({
      bytes,
      maxPages: lim.max,
      maxPagesHi: lim.max !== null ? ((lim.maxHi ?? 0) >>> 0) : null,
      isMemory64: lim.memory64 === true,
      isShared: lim.shared === true,
    });
  }

  // 3. Allocate locally defined tables.
  for (let i = 0; i < mod.tables.length; i++) {
    const tt = mod.tables[i] as WasmModule["tables"][number];
    if (tt.limits.min > limits.maxTableElements || totalTableElements + tt.limits.min > limits.maxTableElements) {
      return {
        ok: false,
        error: "table-cap",
        detail: `initial table (${tt.limits.min} elements) exceeds cap (${limits.maxTableElements})`,
        trap: null,
      };
    }
    const len = tt.limits.min;
    tables.push({
      elemType: valTypeCode(tt.elemType),
      max: tt.limits.max,
      a: new Uint32Array(len),
      b: new Uint8Array(len),
      len,
    });
    totalTableElements += len;
  }

  // 4. Evaluate global initializers.
  for (let i = 0; i < mod.globals.length; i++) {
    const gdef = mod.globals[i] as WasmModule["globals"][number];
    const val = evalConstExpr(gdef.init, globals);
    if (val === null) {
      return { ok: false, error: "invalid-global-init", detail: `failed to evaluate global ${i} initializer`, trap: null };
    }
    const gType = valTypeCode(gdef.type.valType);
    globals.push({
      type: gType,
      mutable: gdef.type.mutable,
      value: {
        tag: gType,
        a: val.a >>> 0,
        b: val.b >>> 0,
        c: val.c >>> 0,
        d: val.d >>> 0,
      },
    });
  }

  // 5. Evaluate element segments (skipping declarative segments, which are dropped immediately).
  const elemSegments: (WasmValue[] | null)[] = [];
  for (let i = 0; i < mod.elements.length; i++) {
    const seg = mod.elements[i] as WasmModule["elements"][number];
    if (seg.mode === "declarative") {
      elemSegments.push(null);
      continue;
    }
    const vals: WasmValue[] = [];
    if (seg.funcIndices !== null) {
      for (let j = 0; j < seg.funcIndices.length; j++) {
        vals.push({ tag: VAL_FUNCREF, a: (seg.funcIndices[j] as number) >>> 0, b: 1, c: 0, d: 0 });
      }
    } else if (seg.initExprs !== null) {
      for (let j = 0; j < seg.initExprs.length; j++) {
        const v = evalConstExpr(seg.initExprs[j] as ConstInsn[], globals);
        if (v === null) {
          return { ok: false, error: "invalid-elem-init", detail: `failed to evaluate element ${i}[${j}]`, trap: null };
        }
        vals.push(v);
      }
    }
    elemSegments.push(vals);
  }

  const dataSegments: (Uint8Array | null)[] = [];
  for (let i = 0; i < mod.data.length; i++) {
    dataSegments.push((mod.data[i] as WasmModule["data"][number]).bytes);
  }

  // 6. Apply active element segments (bounds-checked, then dropped).
  for (let i = 0; i < mod.elements.length; i++) {
    const seg = mod.elements[i] as WasmModule["elements"][number];
    if (seg.mode === "declarative") {
      elemSegments[i] = null;
      continue;
    }
    if (seg.mode !== "active") continue;
    const tbl = tables[seg.tableIdx];
    if (tbl === undefined || seg.offsetExpr === null) {
      return { ok: false, error: "invalid-elem", detail: `invalid table index ${seg.tableIdx}`, trap: null };
    }
    const offVal = evalConstExpr(seg.offsetExpr, globals);
    if (offVal === null) {
      return { ok: false, error: "invalid-elem", detail: `invalid element offset expression`, trap: null };
    }
    const offset = offVal.a >>> 0;
    const vals = elemSegments[i] as WasmValue[];
    if (offset + vals.length > tbl.len) {
      return {
        ok: false,
        error: "trap",
        detail: `active element segment ${i} out of bounds (${offset} + ${vals.length} > ${tbl.len})`,
        trap: "out-of-bounds-table-access",
      };
    }
    for (let j = 0; j < vals.length; j++) {
      const v = vals[j] as WasmValue;
      tbl.a[offset + j] = v.a >>> 0;
      tbl.b[offset + j] = v.b & 1;
    }
    elemSegments[i] = null;
  }

  // 7. Apply active data segments (bounds-checked, then dropped).
  for (let i = 0; i < mod.data.length; i++) {
    const seg = mod.data[i] as WasmModule["data"][number];
    if (seg.mode !== "active") continue;
    const mem = memories[seg.memIdx];
    if (mem === undefined || seg.offsetExpr === null) {
      return { ok: false, error: "invalid-data", detail: `invalid memory index ${seg.memIdx}`, trap: null };
    }
    const offVal = evalConstExpr(seg.offsetExpr, globals);
    if (offVal === null) {
      return { ok: false, error: "invalid-data", detail: `invalid data offset expression`, trap: null };
    }
    const isMem64 = mem.isMemory64 === true;
    const offLo = offVal.a >>> 0;
    const offHi = isMem64 ? (offVal.b >>> 0) : 0;
    const checked = checkBulkRange(isMem64, offLo, offHi, seg.bytes.length, 0, mem.bytes.length);
    if (checked === null) {
      return {
        ok: false,
        error: "trap",
        detail: `active data segment ${i} out of bounds (hi=${String(offHi)}, lo=${String(offLo)}, len=${seg.bytes.length} > ${mem.bytes.length})`,
        trap: "out-of-bounds-memory-access",
      };
    }
    if (seg.bytes.length > 0) {
      mem.bytes.set(seg.bytes, checked.base);
    }
    dataSegments[i] = null;
  }

  const stackCap = limits.maxValueStack;
  const inst: WasmInstance = {
    module: mod,
    limits,
    hooks,
    relaxedSimdMode: normalizeRelaxedSimdMode(options !== null ? options.relaxedSimdMode : null),
    hostFuncs,
    moduleTypes,
    funcTypes,
    memories,
    globals,
    tables,
    dataSegments,
    elemSegments,
    valTag: new Uint8Array(stackCap),
    valA: new Uint32Array(stackCap),
    valB: new Uint32Array(stackCap),
    valC: new Uint32Array(stackCap),
    valD: new Uint32Array(stackCap),
    sp: 0,
    frames: [],
    activeLocals: 0,
    totalTableElements,
    running: false,
    fuelRemaining: limits.fuel,
    fuelConsumed: 0,
    steps: 0,
    startWallMs: 0,
    deadlineWallMs: -1,
    virtualWaitNsLo: 0,
    virtualWaitNsHi: 0,
    interference,
    schedulerBridge: null,
    onRaceEvent: null,
    breakpoints: [],
    nextBreakpointId: 1,
    skipBreakpointOnce: false,
    watchpoints: [],
    nextWatchpointId: 1,
    pendingWatchHit: null,
  };

  // 8. Execute start function if present (unless deferred to a cooperative multi-thread scheduler).
  if (mod.startFunc !== null && !(options !== null && options.deferStart === true)) {
    const prep = prepareCallByIndex(inst, mod.startFunc, []);
    if (!prep.ok) {
      return { ok: false, error: prep.error, detail: prep.detail, trap: null };
    }
    const res = run(inst);
    if (res.status === "trapped") {
      return { ok: false, error: "trap", detail: res.detail, trap: res.trap };
    }
    if (res.status === "stopped") {
      return { ok: false, error: res.reason, detail: res.detail, trap: null };
    }
  }

  return { ok: true, instance: inst };
}

// ---------------------------------------------------------------------------
// Breakpoints, watchpoints, fuel & state inspection
// ---------------------------------------------------------------------------

export function addBreakpointAtOffset(inst: WasmInstance, byteOffset: number): number {
  const id = inst.nextBreakpointId;
  inst.nextBreakpointId += 1;
  inst.breakpoints.push({ id, byteOffset, funcIndex: -1, pc: -1, enabled: true });
  return id;
}

export function addBreakpointAtPc(inst: WasmInstance, funcIndex: number, pc: number): number {
  const id = inst.nextBreakpointId;
  inst.nextBreakpointId += 1;
  inst.breakpoints.push({ id, byteOffset: -1, funcIndex, pc, enabled: true });
  return id;
}

export function removeBreakpoint(inst: WasmInstance, id: number): boolean {
  for (let i = 0; i < inst.breakpoints.length; i++) {
    if ((inst.breakpoints[i] as BreakpointSpec).id === id) {
      inst.breakpoints.splice(i, 1);
      return true;
    }
  }
  return false;
}

export function clearBreakpoints(inst: WasmInstance): void {
  inst.breakpoints.length = 0;
}

export function addWatchpoint(
  inst: WasmInstance,
  memIndex: number,
  addr: number,
  len: number,
  kind: WatchKind,
): number {
  const id = inst.nextWatchpointId;
  inst.nextWatchpointId += 1;
  const safeAddr = Number.isSafeInteger(addr) && addr >= 0 ? addr : 0;
  const safeLen = Number.isSafeInteger(len) && len >= 0 ? len : 0;
  inst.watchpoints.push({ id, memIndex, addr: safeAddr, len: safeLen, kind, enabled: true });
  return id;
}

export function removeWatchpoint(inst: WasmInstance, id: number): boolean {
  for (let i = 0; i < inst.watchpoints.length; i++) {
    if ((inst.watchpoints[i] as WatchpointSpec).id === id) {
      inst.watchpoints.splice(i, 1);
      return true;
    }
  }
  return false;
}

export function clearWatchpoints(inst: WasmInstance): void {
  inst.watchpoints.length = 0;
}

export function refuel(inst: WasmInstance, amount: number): void {
  inst.fuelRemaining = amount;
}

export function resetTimeout(inst: WasmInstance, timeoutMs: number): void {
  const now = Date.now();
  inst.startWallMs = now;
  inst.deadlineWallMs = timeoutMs < 0 ? -1 : now + timeoutMs;
}

export function readMemory(inst: WasmInstance, memIndex: number, offset: number, length: number): Uint8Array | null {
  const mem = inst.memories[memIndex];
  if (mem === undefined) return null;
  if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0) {
    return null;
  }
  if (offset > mem.bytes.length || length > mem.bytes.length - offset) return null;
  return mem.bytes.slice(offset, offset + length);
}

export function readGlobal(inst: WasmInstance, globalIndex: number): WasmValue | null {
  const g = inst.globals[globalIndex];
  if (g === undefined) return null;
  const v = g.value;
  return { tag: g.type, a: v.a >>> 0, b: v.b >>> 0, c: v.c >>> 0, d: v.d >>> 0 };
}

export function inspectState(inst: WasmInstance, maxStackTop: number = 16): StateSnapshot {
  const topFrame = inst.frames.length > 0 ? (inst.frames[inst.frames.length - 1] as CallFrame) : null;
  const funcIndex = topFrame !== null ? topFrame.funcIndex : -1;
  const pc = topFrame !== null ? topFrame.pc : -1;
  let byteOffset = -1;
  if (topFrame !== null && pc >= 0 && pc < topFrame.body.insns.length) {
    byteOffset = (topFrame.body.insns[pc] as WasmInsn).byteOffset;
  }

  const stackTop: WasmValue[] = [];
  const start = inst.sp > maxStackTop ? inst.sp - maxStackTop : 0;
  for (let i = start; i < inst.sp; i++) {
    stackTop.push({
      tag: inst.valTag[i] as number,
      a: inst.valA[i] as number,
      b: inst.valB[i] as number,
      c: inst.valC[i] as number,
      d: inst.valD[i] as number,
    });
  }

  const locals: WasmValue[] = [];
  if (topFrame !== null) {
    for (let i = 0; i < topFrame.localTag.length; i++) {
      locals.push({
        tag: topFrame.localTag[i] as number,
        a: topFrame.localA[i] as number,
        b: topFrame.localB[i] as number,
        c: topFrame.localC[i] as number,
        d: topFrame.localD[i] as number,
      });
    }
  }

  const frames: FrameSnapshot[] = [];
  for (let i = 0; i < inst.frames.length; i++) {
    const f = inst.frames[i] as CallFrame;
    const fOff = f.pc >= 0 && f.pc < f.body.insns.length ? (f.body.insns[f.pc] as WasmInsn).byteOffset : -1;
    frames.push({
      funcIndex: f.funcIndex,
      pc: f.pc,
      byteOffset: fOff,
      localCount: f.localTag.length,
    });
  }

  const memoryBytes: number[] = [];
  for (let i = 0; i < inst.memories.length; i++) {
    memoryBytes.push((inst.memories[i] as RuntimeMemory).bytes.length);
  }

  return {
    running: inst.running,
    funcIndex,
    pc,
    byteOffset,
    callDepth: inst.frames.length,
    stackDepth: inst.sp,
    fuelConsumed: inst.fuelConsumed,
    fuelRemaining: inst.fuelRemaining,
    steps: inst.steps,
    memoryBytes,
    stackTop,
    locals,
    frames,
  };
}

// ---------------------------------------------------------------------------
// Stack and frame helpers
// ---------------------------------------------------------------------------

function pushVal(inst: WasmInstance, tag: number, a: number, b: number, c: number, d: number): boolean {
  if (inst.sp >= inst.limits.maxValueStack) return false;
  const idx = inst.sp;
  inst.valTag[idx] = tag;
  inst.valA[idx] = a >>> 0;
  inst.valB[idx] = b >>> 0;
  inst.valC[idx] = c >>> 0;
  inst.valD[idx] = d >>> 0;
  inst.sp = idx + 1;
  return true;
}

function makeCallFrame(
  inst: WasmInstance,
  funcIndex: number,
  body: WasmFuncBody,
  fnType: NumericFuncType,
  argStackStart: number,
  stackBase: number = argStackStart,
  freedLocals: number = 0,
): CallFrame | null {
  const paramCount = fnType.params.length;
  const totalLocals = paramCount + body.localCount;
  const netActiveLocals = Math.max(0, inst.activeLocals - freedLocals);
  if (totalLocals > inst.limits.maxValueStack || netActiveLocals + totalLocals > inst.limits.maxValueStack) {
    return null;
  }
  const localTag = new Uint8Array(totalLocals);
  const localA = new Uint32Array(totalLocals);
  const localB = new Uint32Array(totalLocals);
  const localC = new Uint32Array(totalLocals);
  const localD = new Uint32Array(totalLocals);

  for (let i = 0; i < paramCount; i++) {
    const sIdx = argStackStart + i;
    localTag[i] = fnType.params[i] as number;
    localA[i] = inst.valA[sIdx] as number;
    localB[i] = inst.valB[sIdx] as number;
    localC[i] = inst.valC[sIdx] as number;
    localD[i] = inst.valD[sIdx] as number;
  }
  let cursor = paramCount;
  for (let i = 0; i < body.localRuns.length; i++) {
    const run = body.localRuns[i] as WasmLocalRun;
    localTag.fill(run.valType, cursor, cursor + run.count);
    cursor += run.count;
  }

  return {
    funcIndex,
    body,
    pc: 0,
    returnArity: fnType.results.length,
    stackBase,
    localTag,
    localA,
    localB,
    localC,
    localD,
    labels: [
      {
        kind: 2,
        targetPc: body.insns.length,
        arity: fnType.results.length,
        stackHeight: stackBase,
      },
    ],
  };
}

function findExportFuncIndex(mod: WasmModule, name: string): number {
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i] as WasmModule["exports"][number];
    if (exp.kind === "func" && exp.name === name) return exp.index;
  }
  return -1;
}

/** Prepare a call by function index so the caller can drive it instruction-by-instruction via `step()`. */
export function prepareCallByIndex(
  inst: WasmInstance,
  funcIndex: number,
  args: WasmValue[],
): PrepareResult {
  const fnType = inst.funcTypes[funcIndex];
  if (fnType === undefined) {
    return { ok: false, error: "invalid-func", detail: `function index ${funcIndex} out of range` };
  }
  if (args.length !== fnType.params.length) {
    return {
      ok: false,
      error: "arity-mismatch",
      detail: `expected ${fnType.params.length} argument(s), got ${args.length}`,
    };
  }
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as WasmValue;
    if (a.tag !== fnType.params[i]) {
      return {
        ok: false,
        error: "type-mismatch",
        detail: `argument ${i} type mismatch`,
      };
    }
  }

  inst.sp = 0;
  inst.frames.length = 0;
  inst.activeLocals = 0;
  inst.pendingWatchHit = null;
  inst.skipBreakpointOnce = false;
  inst.fuelRemaining = inst.limits.fuel;
  inst.fuelConsumed = 0;
  inst.steps = 0;
  inst.virtualWaitNsLo = 0;
  inst.virtualWaitNsHi = 0;
  const now = Date.now();
  inst.startWallMs = now;
  inst.deadlineWallMs = inst.limits.timeoutMs < 0 ? -1 : now + inst.limits.timeoutMs;

  for (let i = 0; i < args.length; i++) {
    const a = args[i] as WasmValue;
    if (!pushVal(inst, a.tag, a.a, a.b, a.c, a.d)) {
      return { ok: false, error: "stack-overflow", detail: "value stack exceeded during call setup" };
    }
  }

  const hostFn = inst.hostFuncs[funcIndex];
  if (hostFn !== null && hostFn !== undefined) {
    // Host export: wrap execution via immediate invocation inside a synthetic empty check?
    // Better: reject direct stepping of a pure re-exported host function? No — support it cleanly!
    inst.running = false;
    return { ok: false, error: "host-export", detail: "direct preparation of re-exported host function is not supported" };
  }

  const localIdx = funcIndex - inst.module.importedFuncCount;
  const body = inst.module.codes[localIdx];
  if (body === undefined) {
    return { ok: false, error: "invalid-func", detail: `missing body for function ${funcIndex}` };
  }

  const frame = makeCallFrame(inst, funcIndex, body, fnType, 0);
  if (frame === null) {
    return { ok: false, error: "stack-overflow", detail: "function local count exceeds frame allocation budget" };
  }
  inst.sp = 0;
  inst.frames.push(frame);
  inst.activeLocals += frame.localTag.length;
  inst.running = true;

  if (inst.hooks !== null && inst.hooks.onCall !== null) {
    inst.hooks.onCall({
      callerFunc: -1,
      calleeFunc: funcIndex,
      callDepth: 1,
      byteOffset: body.codeOffset,
      isHost: false,
      stepIndex: 0,
    });
  }

  return { ok: true };
}

/** Prepare a call to an exported function by name. */
export function prepareCall(inst: WasmInstance, exportName: string, args: WasmValue[]): PrepareResult {
  const funcIndex = findExportFuncIndex(inst.module, exportName);
  if (funcIndex < 0) {
    return { ok: false, error: "missing-export", detail: `exported function '${exportName}' not found` };
  }
  return prepareCallByIndex(inst, funcIndex, args);
}

// ---------------------------------------------------------------------------
// Memory access, watchpoints, and breakpoints
// ---------------------------------------------------------------------------

function checkBreakpoint(inst: WasmInstance, frame: CallFrame, insn: WasmInsn): BreakpointHit | null {
  const bps = inst.breakpoints;
  if (bps.length === 0) return null;
  for (let i = 0; i < bps.length; i++) {
    const bp = bps[i] as BreakpointSpec;
    if (!bp.enabled) continue;
    const match =
      bp.byteOffset >= 0
        ? bp.byteOffset === insn.byteOffset
        : bp.funcIndex === frame.funcIndex && bp.pc === frame.pc;
    if (match) {
      return {
        id: bp.id,
        funcIndex: frame.funcIndex,
        pc: frame.pc,
        byteOffset: insn.byteOffset,
        stepIndex: inst.steps,
      };
    }
  }
  return null;
}

function noteMemoryAccess(
  inst: WasmInstance,
  memIndex: number,
  addr: number,
  len: number,
  isWrite: boolean,
  frame: CallFrame,
  insn: WasmInsn,
  suppressPlainRace: boolean = false,
): void {
  if (len === 0) return;
  if (!suppressPlainRace && memIndex === 0 && inst.onRaceEvent !== null) {
    inst.onRaceEvent(addr, len, isWrite ? "plain-write" : "plain-read");
  }
  if (inst.hooks !== null && inst.hooks.onMemoryAccess !== null) {
    inst.hooks.onMemoryAccess({
      memIndex,
      addr,
      len,
      isWrite,
      funcIndex: frame.funcIndex,
      pc: frame.pc,
      byteOffset: insn.byteOffset,
      stepIndex: inst.steps,
    });
  }
  const wps = inst.watchpoints;
  if (wps.length === 0 || inst.pendingWatchHit !== null) return;
  const accessEnd = addr + len;
  for (let i = 0; i < wps.length; i++) {
    const wp = wps[i] as WatchpointSpec;
    if (!wp.enabled || wp.memIndex !== memIndex) continue;
    if (isWrite && wp.kind === "read") continue;
    if (!isWrite && wp.kind === "write") continue;
    const wpEnd = wp.addr + wp.len;
    if (addr < wpEnd && wp.addr < accessEnd) {
      inst.pendingWatchHit = {
        id: wp.id,
        kind: isWrite ? "write" : "read",
        memIndex,
        addr,
        len,
        funcIndex: frame.funcIndex,
        pc: frame.pc,
        byteOffset: insn.byteOffset,
        stepIndex: inst.steps,
      };
      return;
    }
  }
}

function readU16Le(bytes: Uint8Array, ea: number): number {
  return (bytes[ea] as number) | ((bytes[ea + 1] as number) << 8);
}

function readU32Le(bytes: Uint8Array, ea: number): number {
  return (
    (bytes[ea] as number) |
    ((bytes[ea + 1] as number) << 8) |
    ((bytes[ea + 2] as number) << 16) |
    ((bytes[ea + 3] as number) << 24)
  ) >>> 0;
}

function writeU16Le(bytes: Uint8Array, ea: number, v: number): void {
  bytes[ea] = v & 0xff;
  bytes[ea + 1] = (v >>> 8) & 0xff;
}

function writeU32Le(bytes: Uint8Array, ea: number, v: number): void {
  bytes[ea] = v & 0xff;
  bytes[ea + 1] = (v >>> 8) & 0xff;
  bytes[ea + 2] = (v >>> 16) & 0xff;
  bytes[ea + 3] = (v >>> 24) & 0xff;
}

// ---------------------------------------------------------------------------
// Control flow unwinding & returns
// ---------------------------------------------------------------------------

function unwindValues(inst: WasmInstance, targetHeight: number, arity: number): void {
  const srcStart = inst.sp - arity;
  if (srcStart !== targetHeight) {
    for (let i = 0; i < arity; i++) {
      inst.valTag[targetHeight + i] = inst.valTag[srcStart + i] as number;
      inst.valA[targetHeight + i] = inst.valA[srcStart + i] as number;
      inst.valB[targetHeight + i] = inst.valB[srcStart + i] as number;
      inst.valC[targetHeight + i] = inst.valC[srcStart + i] as number;
      inst.valD[targetHeight + i] = inst.valD[srcStart + i] as number;
    }
  }
  inst.sp = targetHeight + arity;
}

function returnFromFrame(inst: WasmInstance, frame: CallFrame): WasmValue[] | null {
  unwindValues(inst, frame.stackBase, frame.returnArity);
  inst.frames.pop();
  inst.activeLocals = Math.max(0, inst.activeLocals - frame.localTag.length);
  if (inst.hooks !== null && inst.hooks.onReturn !== null) {
    inst.hooks.onReturn({
      funcIndex: frame.funcIndex,
      callDepth: inst.frames.length,
      fuelConsumed: inst.fuelConsumed,
      stepIndex: inst.steps,
    });
  }
  if (inst.frames.length === 0) {
    const out: WasmValue[] = [];
    for (let i = 0; i < frame.returnArity; i++) {
      out.push({
        tag: inst.valTag[i] as number,
        a: inst.valA[i] as number,
        b: inst.valB[i] as number,
        c: inst.valC[i] as number,
        d: inst.valD[i] as number,
      });
    }
    inst.sp = 0;
    inst.running = false;
    return out;
  }
  return null;
}

function doBranch(inst: WasmInstance, frame: CallFrame, depth: number): WasmValue[] | null {
  const idx = frame.labels.length - 1 - depth;
  const label = frame.labels[idx] as Label;
  unwindValues(inst, label.stackHeight, label.arity);
  if (label.kind === 1) {
    // Loop: keep label, jump back to loop entry.
    frame.labels.length = idx + 1;
    frame.pc = label.targetPc;
    return null;
  }
  if (label.kind === 2) {
    // Function-level branch: return from frame.
    frame.labels.length = 0;
    return returnFromFrame(inst, frame);
  }
  // Block or if: pop label, jump past matching end.
  frame.labels.length = idx;
  frame.pc = label.targetPc;
  return null;
}

function makeTrap(
  inst: WasmInstance,
  frame: CallFrame,
  insn: WasmInsn,
  trap: TrapKind,
  detail: string,
): StepResult {
  inst.running = false;
  return {
    status: "trapped",
    trap,
    detail,
    funcIndex: frame.funcIndex,
    pc: frame.pc,
    byteOffset: insn.byteOffset,
    fuelConsumed: inst.fuelConsumed,
    steps: inst.steps,
    wallMs: Date.now() - inst.startWallMs,
  };
}

function makeStop(
  inst: WasmInstance,
  frame: CallFrame,
  insn: WasmInsn,
  reason: StopReason,
  detail: string,
  bpHit: BreakpointHit | null,
  wpHit: WatchpointHit | null,
): StepResult {
  return {
    status: "stopped",
    reason,
    detail,
    funcIndex: frame.funcIndex,
    pc: frame.pc,
    byteOffset: insn.byteOffset,
    fuelConsumed: inst.fuelConsumed,
    steps: inst.steps,
    wallMs: Date.now() - inst.startWallMs,
    breakpointHit: bpHit,
    watchpointHit: wpHit,
  };
}

// ---------------------------------------------------------------------------
// Single-instruction execution (`step`)
// ---------------------------------------------------------------------------

/**
 * Execute one WebAssembly instruction.
 *
 * Checks breakpoints, fuel, and timeouts before running the instruction, then runs
 * the instruction and checks watchpoints/hooks. Returns `"stepped"`, `"returned"`,
 * `"trapped"`, or `"stopped"`.
 */
export function step(inst: WasmInstance): StepResult {
  if (!inst.running || inst.frames.length === 0) {
    return {
      status: "trapped",
      trap: "unreachable",
      detail: "instance is not running; call prepareCall first",
      funcIndex: -1,
      pc: -1,
      byteOffset: -1,
      fuelConsumed: inst.fuelConsumed,
      steps: inst.steps,
      wallMs: 0,
    };
  }

  const frame = inst.frames[inst.frames.length - 1] as CallFrame;
  const insn = frame.body.insns[frame.pc] as WasmInsn;

  // 1. Breakpoint check (before executing instruction).
  if (inst.skipBreakpointOnce) {
    inst.skipBreakpointOnce = false;
  } else if (inst.breakpoints.length > 0) {
    const bpHit = checkBreakpoint(inst, frame, insn);
    if (bpHit !== null) {
      inst.skipBreakpointOnce = true;
      return makeStop(inst, frame, insn, "breakpoint", `hit breakpoint ${bpHit.id}`, bpHit, null);
    }
  }

  // 2. Fuel check.
  if (inst.fuelRemaining === 0) {
    return makeStop(inst, frame, insn, "out-of-fuel", `fuel exhausted after ${inst.fuelConsumed} instructions`, null, null);
  }

  // 3. Wall-clock timeout check (checked periodically for low overhead).
  if (inst.deadlineWallMs >= 0 && (inst.steps & TIMEOUT_CHECK_MASK) === 0) {
    if (Date.now() > inst.deadlineWallMs) {
      return makeStop(inst, frame, insn, "timeout", `wall-clock timeout (${inst.limits.timeoutMs} ms) exceeded`, null, null);
    }
  }

  // Consume 1 unit of fuel and advance step counter.
  if (inst.fuelRemaining > 0) inst.fuelRemaining -= 1;
  inst.fuelConsumed += 1;
  const stepIndex = inst.steps;
  inst.steps += 1;

  if (inst.hooks !== null && inst.hooks.onStep !== null) {
    inst.hooks.onStep({
      stepIndex,
      funcIndex: frame.funcIndex,
      pc: frame.pc,
      byteOffset: insn.byteOffset,
      opcode: insn.opcode,
      subOpcode: insn.subOpcode,
      callDepth: inst.frames.length,
      stackDepth: inst.sp,
      fuelConsumed: inst.fuelConsumed,
    });
  }

  const execPc = frame.pc;
  const execByteOffset = insn.byteOffset;
  const execFunc = frame.funcIndex;
  const op = insn.opcode;
  let returnedVals: WasmValue[] | null = null;

  // Dispatch instruction.
  if (op <= 0x1c) {
    // Control & parametric instructions
    switch (op) {
      case 0x00: // unreachable
        return makeTrap(inst, frame, insn, "unreachable", "unreachable instruction executed");

      case 0x01: // nop
        frame.pc += 1;
        break;

      case 0x02: // block
        frame.labels.push({
          kind: 0,
          targetPc: insn.endPc + 1,
          arity: insn.resultArity,
          stackHeight: inst.sp - insn.paramArity,
        });
        frame.pc += 1;
        break;

      case 0x03: // loop
        frame.labels.push({
          kind: 1,
          targetPc: frame.pc + 1,
          arity: insn.paramArity,
          stackHeight: inst.sp - insn.paramArity,
        });
        frame.pc += 1;
        break;

      case 0x04: {
        // if
        inst.sp -= 1;
        const cond = inst.valA[inst.sp] as number;
        if (inst.hooks !== null && inst.hooks.onBranch !== undefined && inst.hooks.onBranch !== null) {
          inst.hooks.onBranch({
            funcIndex: frame.funcIndex,
            pc: execPc,
            byteOffset: insn.byteOffset,
            opcode: 0x04,
            arm: cond !== 0 ? 1 : 0,
          });
        }
        if (cond !== 0) {
          frame.labels.push({
            kind: 0,
            targetPc: insn.endPc + 1,
            arity: insn.resultArity,
            stackHeight: inst.sp - insn.paramArity,
          });
          frame.pc += 1;
        } else if (insn.elsePc !== -1) {
          frame.labels.push({
            kind: 0,
            targetPc: insn.endPc + 1,
            arity: insn.resultArity,
            stackHeight: inst.sp - insn.paramArity,
          });
          frame.pc = insn.elsePc + 1;
        } else {
          frame.pc = insn.endPc + 1;
        }
        break;
      }

      case 0x05: // else (end of taken `then` branch)
        frame.labels.pop();
        frame.pc = insn.endPc + 1;
        break;

      case 0x0b: {
        // end
        frame.labels.pop();
        if (frame.labels.length === 0) {
          returnedVals = returnFromFrame(inst, frame);
        } else {
          frame.pc += 1;
        }
        break;
      }

      case 0x0c: // br
        returnedVals = doBranch(inst, frame, insn.immA);
        break;

      case 0x0d: {
        // br_if
        inst.sp -= 1;
        const cond = inst.valA[inst.sp] as number;
        if (inst.hooks !== null && inst.hooks.onBranch !== undefined && inst.hooks.onBranch !== null) {
          inst.hooks.onBranch({
            funcIndex: frame.funcIndex,
            pc: execPc,
            byteOffset: insn.byteOffset,
            opcode: 0x0d,
            arm: cond !== 0 ? 1 : 0,
          });
        }
        if (cond !== 0) {
          returnedVals = doBranch(inst, frame, insn.immA);
        } else {
          frame.pc += 1;
        }
        break;
      }

      case 0x0e: {
        // br_table
        inst.sp -= 1;
        const idx = inst.valA[inst.sp] as number;
        const tbl = insn.brTable as Uint32Array;
        const arm = idx < tbl.length - 1 ? idx : tbl.length - 1;
        if (inst.hooks !== null && inst.hooks.onBranch !== undefined && inst.hooks.onBranch !== null) {
          inst.hooks.onBranch({
            funcIndex: frame.funcIndex,
            pc: execPc,
            byteOffset: insn.byteOffset,
            opcode: 0x0e,
            arm,
          });
        }
        const depth = tbl[arm] as number;
        returnedVals = doBranch(inst, frame, depth);
        break;
      }

      case 0x0f: // return
        returnedVals = returnFromFrame(inst, frame);
        break;

      case 0x10: // call
      case 0x11: // call_indirect
      case 0x12: // return_call
      case 0x13: {
        // return_call_indirect
        const isTail = op === 0x12 || op === 0x13;
        const isIndirect = op === 0x11 || op === 0x13;
        const savedSp = inst.sp;
        let calleeIdx = insn.immA;
        if (isIndirect) {
          const wantType = inst.moduleTypes[insn.immA] as NumericFuncType;
          const tbl = inst.tables[insn.immB];
          inst.sp -= 1;
          const elemIdx = inst.valA[inst.sp] as number;
          if (tbl === undefined || elemIdx >= tbl.len) {
            return makeTrap(inst, frame, insn, "out-of-bounds-table-access", `${isTail ? "return_call_indirect" : "call_indirect"} index ${elemIdx} out of bounds`);
          }
          if ((tbl.b[elemIdx] as number) === 0) {
            return makeTrap(inst, frame, insn, "undefined-element", `${isTail ? "return_call_indirect" : "call_indirect"} table slot ${elemIdx} is null`);
          }
          calleeIdx = tbl.a[elemIdx] as number;
          const gotType = inst.funcTypes[calleeIdx];
          if (gotType === undefined || !funcTypesEqual(wantType, gotType)) {
            return makeTrap(inst, frame, insn, "indirect-call-type-mismatch", `${isTail ? "return_call_indirect" : "call_indirect"} signature mismatch at slot ${elemIdx}`);
          }
        }

        const calleeType = inst.funcTypes[calleeIdx] as NumericFuncType;
        const hostFn = inst.hostFuncs[calleeIdx];
        if (hostFn !== null && hostFn !== undefined) {
          const pCount = calleeType.params.length;
          if (inst.sp < pCount) {
            return makeTrap(inst, frame, insn, "host-trap", "operand stack underflow before host call");
          }
          const argStart = inst.sp - pCount;
          const hostArgs: WasmValue[] = [];
          for (let i = 0; i < pCount; i++) {
            const sIdx = argStart + i;
            const actualTag = inst.valTag[sIdx] as number;
            const wantTag = calleeType.params[i] as number;
            if (actualTag !== wantTag) {
              return makeTrap(inst, frame, insn, "host-trap", `host call argument ${i} type mismatch`);
            }
            hostArgs.push({
              tag: actualTag,
              a: inst.valA[sIdx] as number,
              b: inst.valB[sIdx] as number,
              c: inst.valC[sIdx] as number,
              d: inst.valD[sIdx] as number,
            });
          }
          inst.sp = argStart;
          if (inst.hooks !== null && inst.hooks.onCall !== null) {
            inst.hooks.onCall({
              callerFunc: frame.funcIndex,
              calleeFunc: calleeIdx,
              callDepth: isTail ? inst.frames.length : inst.frames.length + 1,
              byteOffset: insn.byteOffset,
              isHost: true,
              stepIndex,
              ...(isTail ? { tail: true as const } : {}),
            });
          }
          const mem0 = inst.memories.length > 0 ? (inst.memories[0] as RuntimeMemory).bytes : null;
          const chargeHostFuel: HostCallMeter = (units: number, opName: string): HostMeterResult => {
            if (inst.deadlineWallMs >= 0 && Date.now() > inst.deadlineWallMs) {
              return {
                ok: false,
                reason: "timeout",
                detail: `wall-clock timeout (${inst.limits.timeoutMs} ms) exceeded during host call ${opName}`,
              };
            }
            const cost = units > 0 ? Math.ceil(units) : 0;
            if (cost === 0) return { ok: true };
            if (inst.fuelRemaining >= 0) {
              if (cost > inst.fuelRemaining) {
                inst.fuelConsumed += inst.fuelRemaining;
                inst.fuelRemaining = 0;
                return {
                  ok: false,
                  reason: "out-of-fuel",
                  detail: `fuel exhausted during host call ${opName} after ${inst.fuelConsumed} units`,
                };
              }
              inst.fuelRemaining -= cost;
            }
            inst.fuelConsumed += cost;
            return { ok: true };
          };
          const hostRes: HostFuncResult = hostFn.call(hostArgs, mem0, chargeHostFuel);
          if (!hostRes.ok) {
            if (hostRes.stop !== undefined) {
              inst.sp = savedSp;
              return makeStop(inst, frame, insn, hostRes.stop, hostRes.detail, null, null);
            }
            return makeTrap(inst, frame, insn, hostRes.trap, hostRes.detail);
          }
          if (hostRes.values.length !== calleeType.results.length) {
            return makeTrap(inst, frame, insn, "host-trap", "host call return arity mismatch");
          }
          for (let i = 0; i < hostRes.values.length; i++) {
            const v = hostRes.values[i] as WasmValue;
            if (v.tag !== calleeType.results[i]) {
              return makeTrap(inst, frame, insn, "host-trap", `host call return ${i} type mismatch`);
            }
          }
          if (isTail) {
            inst.sp = frame.stackBase;
          }
          for (let i = 0; i < hostRes.values.length; i++) {
            const v = hostRes.values[i] as WasmValue;
            if (!pushVal(inst, v.tag, v.a, v.b, v.c, v.d)) {
              return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
            }
          }
          if (inst.hooks !== null && inst.hooks.onReturn !== null) {
            inst.hooks.onReturn({
              funcIndex: calleeIdx,
              callDepth: inst.frames.length,
              fuelConsumed: inst.fuelConsumed,
              stepIndex,
            });
          }
          if (isTail) {
            returnedVals = returnFromFrame(inst, frame);
          } else {
            frame.pc += 1;
          }
        } else if (isTail) {
          const localIdx = calleeIdx - inst.module.importedFuncCount;
          const calleeBody = inst.module.codes[localIdx] as WasmFuncBody;
          const pCount = calleeType.params.length;
          const argStart = inst.sp - pCount;
          const calleeFrame = makeCallFrame(
            inst,
            calleeIdx,
            calleeBody,
            calleeType,
            argStart,
            frame.stackBase,
            frame.localTag.length,
          );
          if (calleeFrame === null) {
            return makeTrap(inst, frame, insn, "call-stack-exhausted", "callee local count exceeds frame allocation budget");
          }
          if (inst.hooks !== null && inst.hooks.onReturn !== null) {
            inst.hooks.onReturn({
              funcIndex: frame.funcIndex,
              callDepth: inst.frames.length - 1,
              fuelConsumed: inst.fuelConsumed,
              stepIndex,
            });
          }
          inst.activeLocals = Math.max(0, inst.activeLocals - frame.localTag.length) + calleeFrame.localTag.length;
          inst.sp = frame.stackBase;
          inst.frames[inst.frames.length - 1] = calleeFrame;
          if (inst.hooks !== null && inst.hooks.onCall !== null) {
            inst.hooks.onCall({
              callerFunc: execFunc,
              calleeFunc: calleeIdx,
              callDepth: inst.frames.length,
              byteOffset: calleeBody.codeOffset,
              isHost: false,
              stepIndex,
              tail: true,
            });
          }
        } else {
          if (inst.frames.length >= inst.limits.maxCallDepth) {
            return makeTrap(inst, frame, insn, "call-stack-exhausted", `call depth limit (${inst.limits.maxCallDepth}) reached`);
          }
          const localIdx = calleeIdx - inst.module.importedFuncCount;
          const calleeBody = inst.module.codes[localIdx] as WasmFuncBody;
          const pCount = calleeType.params.length;
          const argStart = inst.sp - pCount;
          const calleeFrame = makeCallFrame(inst, calleeIdx, calleeBody, calleeType, argStart);
          if (calleeFrame === null) {
            return makeTrap(inst, frame, insn, "call-stack-exhausted", "callee local count exceeds frame allocation budget");
          }
          frame.pc += 1;
          inst.sp = argStart;
          inst.frames.push(calleeFrame);
          inst.activeLocals += calleeFrame.localTag.length;
          if (inst.hooks !== null && inst.hooks.onCall !== null) {
            inst.hooks.onCall({
              callerFunc: execFunc,
              calleeFunc: calleeIdx,
              callDepth: inst.frames.length,
              byteOffset: calleeBody.codeOffset,
              isHost: false,
              stepIndex,
            });
          }
        }
        break;
      }

      case 0x1a: // drop
        inst.sp -= 1;
        frame.pc += 1;
        break;

      case 0x1b: // select
      case 0x1c: {
        // select t*
        inst.sp -= 1;
        const c = inst.valA[inst.sp] as number;
        if (inst.hooks !== null && inst.hooks.onBranch !== undefined && inst.hooks.onBranch !== null) {
          inst.hooks.onBranch({
            funcIndex: frame.funcIndex,
            pc: execPc,
            byteOffset: insn.byteOffset,
            opcode: op,
            arm: c !== 0 ? 1 : 0,
          });
        }
        const bIdx = inst.sp - 1;
        const aIdx = inst.sp - 2;
        if (c === 0) {
          inst.valTag[aIdx] = inst.valTag[bIdx] as number;
          inst.valA[aIdx] = inst.valA[bIdx] as number;
          inst.valB[aIdx] = inst.valB[bIdx] as number;
          inst.valC[aIdx] = inst.valC[bIdx] as number;
          inst.valD[aIdx] = inst.valD[bIdx] as number;
        }
        inst.sp = bIdx;
        frame.pc += 1;
        break;
      }

      default:
        return makeTrap(inst, frame, insn, "unreachable", `unhandled opcode 0x${op.toString(16)}`);
    }
  } else if (op <= 0x26) {
    // Variable & table get/set instructions
    const idx = insn.immA;
    switch (op) {
      case 0x20: // local.get
        if (
          !pushVal(
            inst,
            frame.localTag[idx] as number,
            frame.localA[idx] as number,
            frame.localB[idx] as number,
            frame.localC[idx] as number,
            frame.localD[idx] as number,
          )
        ) {
          return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
        }
        break;
      case 0x21: {
        // local.set
        inst.sp -= 1;
        const s = inst.sp;
        frame.localA[idx] = inst.valA[s] as number;
        frame.localB[idx] = inst.valB[s] as number;
        frame.localC[idx] = inst.valC[s] as number;
        frame.localD[idx] = inst.valD[s] as number;
        break;
      }
      case 0x22: {
        // local.tee
        const s = inst.sp - 1;
        frame.localA[idx] = inst.valA[s] as number;
        frame.localB[idx] = inst.valB[s] as number;
        frame.localC[idx] = inst.valC[s] as number;
        frame.localD[idx] = inst.valD[s] as number;
        break;
      }
      case 0x23: {
        // global.get
        const g = inst.globals[idx] as RuntimeGlobal;
        const v = g.value;
        if (!pushVal(inst, g.type, v.a >>> 0, v.b >>> 0, v.c >>> 0, v.d >>> 0)) {
          return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
        }
        break;
      }
      case 0x24: {
        // global.set
        inst.sp -= 1;
        const s = inst.sp;
        const g = inst.globals[idx] as RuntimeGlobal;
        g.value = {
          tag: g.type,
          a: (inst.valA[s] as number) >>> 0,
          b: (inst.valB[s] as number) >>> 0,
          c: (inst.valC[s] as number) >>> 0,
          d: (inst.valD[s] as number) >>> 0,
        };
        break;
      }
      case 0x25: {
        // table.get
        const tbl = inst.tables[idx] as RuntimeTable;
        inst.sp -= 1;
        const i = inst.valA[inst.sp] as number;
        if (i >= tbl.len) {
          return makeTrap(inst, frame, insn, "out-of-bounds-table-access", `table.get index ${i} out of bounds`);
        }
        pushVal(inst, tbl.elemType, tbl.a[i] as number, tbl.b[i] as number, 0, 0);
        break;
      }
      case 0x26: {
        // table.set
        const tbl = inst.tables[idx] as RuntimeTable;
        const valIdx = inst.sp - 1;
        const idxSlot = inst.sp - 2;
        const i = inst.valA[idxSlot] as number;
        if (i >= tbl.len) {
          return makeTrap(inst, frame, insn, "out-of-bounds-table-access", `table.set index ${i} out of bounds`);
        }
        tbl.a[i] = inst.valA[valIdx] as number;
        tbl.b[i] = inst.valB[valIdx] as number;
        inst.sp = idxSlot;
        break;
      }
    }
    frame.pc += 1;
  } else if (op <= 0x40) {
    // Scalar memory loads, stores, size, grow
    const mem = inst.memories[0] as RuntimeMemory;
    const bytes = mem.bytes;
    const isMem64 = mem.isMemory64 === true;
    if (op <= 0x35) {
      // Loads
      const sIdx = inst.sp - 1;
      let width = 4;
      if (op === 0x2c || op === 0x2d || op === 0x30 || op === 0x31) width = 1;
      else if (op === 0x2e || op === 0x2f || op === 0x32 || op === 0x33) width = 2;
      else if (op === 0x29 || op === 0x2b) width = 8;
      const addrLo = inst.valA[sIdx] as number;
      const addrHi = isMem64 ? (inst.valB[sIdx] as number) : 0;
      const ea = effectiveAddr(isMem64, addrLo, addrHi, insn.immA, insn.immC, width, bytes.length);
      if (ea < 0) {
        return makeTrap(inst, frame, insn, "out-of-bounds-memory-access", `load out of bounds (${bytes.length})`);
      }
      switch (op) {
        case 0x28: // i32.load
          inst.valTag[sIdx] = VAL_I32;
          inst.valA[sIdx] = readU32Le(bytes, ea);
          inst.valB[sIdx] = 0;
          break;
        case 0x29: // i64.load
          inst.valTag[sIdx] = VAL_I64;
          inst.valA[sIdx] = readU32Le(bytes, ea);
          inst.valB[sIdx] = readU32Le(bytes, ea + 4);
          break;
        case 0x2a: // f32.load
          inst.valTag[sIdx] = VAL_F32;
          inst.valA[sIdx] = readU32Le(bytes, ea);
          inst.valB[sIdx] = 0;
          break;
        case 0x2b: // f64.load
          inst.valTag[sIdx] = VAL_F64;
          inst.valA[sIdx] = readU32Le(bytes, ea);
          inst.valB[sIdx] = readU32Le(bytes, ea + 4);
          break;
        case 0x2c: {
          // i32.load8_s
          const v = (((bytes[ea] as number) << 24) >> 24) >>> 0;
          inst.valTag[sIdx] = VAL_I32;
          inst.valA[sIdx] = v;
          break;
        }
        case 0x2d: // i32.load8_u
          inst.valTag[sIdx] = VAL_I32;
          inst.valA[sIdx] = bytes[ea] as number;
          break;
        case 0x2e: {
          // i32.load16_s
          const v = ((readU16Le(bytes, ea) << 16) >> 16) >>> 0;
          inst.valTag[sIdx] = VAL_I32;
          inst.valA[sIdx] = v;
          break;
        }
        case 0x2f: // i32.load16_u
          inst.valTag[sIdx] = VAL_I32;
          inst.valA[sIdx] = readU16Le(bytes, ea);
          break;
        case 0x30: {
          // i64.load8_s
          const v = ((bytes[ea] as number) << 24) >> 24;
          inst.valTag[sIdx] = VAL_I64;
          inst.valA[sIdx] = v >>> 0;
          inst.valB[sIdx] = (v >> 31) >>> 0;
          break;
        }
        case 0x31: // i64.load8_u
          inst.valTag[sIdx] = VAL_I64;
          inst.valA[sIdx] = bytes[ea] as number;
          inst.valB[sIdx] = 0;
          break;
        case 0x32: {
          // i64.load16_s
          const v = (readU16Le(bytes, ea) << 16) >> 16;
          inst.valTag[sIdx] = VAL_I64;
          inst.valA[sIdx] = v >>> 0;
          inst.valB[sIdx] = (v >> 31) >>> 0;
          break;
        }
        case 0x33: // i64.load16_u
          inst.valTag[sIdx] = VAL_I64;
          inst.valA[sIdx] = readU16Le(bytes, ea);
          inst.valB[sIdx] = 0;
          break;
        case 0x34: {
          // i64.load32_s
          const v = readU32Le(bytes, ea) | 0;
          inst.valTag[sIdx] = VAL_I64;
          inst.valA[sIdx] = v >>> 0;
          inst.valB[sIdx] = (v >> 31) >>> 0;
          break;
        }
        case 0x35: // i64.load32_u
          inst.valTag[sIdx] = VAL_I64;
          inst.valA[sIdx] = readU32Le(bytes, ea);
          inst.valB[sIdx] = 0;
          break;
      }
      noteMemoryAccess(inst, 0, ea, width, false, frame, insn);
    } else if (op <= 0x3e) {
      // Stores
      const valSlot = inst.sp - 1;
      const addrSlot = inst.sp - 2;
      const vLo = inst.valA[valSlot] as number;
      const vHi = inst.valB[valSlot] as number;
      let width = 4;
      if (op === 0x3a || op === 0x3c) width = 1;
      else if (op === 0x3b || op === 0x3d) width = 2;
      else if (op === 0x37 || op === 0x39) width = 8;
      const addrLo = inst.valA[addrSlot] as number;
      const addrHi = isMem64 ? (inst.valB[addrSlot] as number) : 0;
      const ea = effectiveAddr(isMem64, addrLo, addrHi, insn.immA, insn.immC, width, bytes.length);
      if (ea < 0) {
        return makeTrap(inst, frame, insn, "out-of-bounds-memory-access", `store out of bounds (${bytes.length})`);
      }
      inst.sp = addrSlot;
      if (width === 1) {
        bytes[ea] = vLo & 0xff;
      } else if (width === 2) {
        writeU16Le(bytes, ea, vLo);
      } else if (width === 4) {
        writeU32Le(bytes, ea, vLo);
      } else {
        writeU32Le(bytes, ea, vLo);
        writeU32Le(bytes, ea + 4, vHi);
      }
      noteMemoryAccess(inst, 0, ea, width, true, frame, insn);
    } else if (op === 0x3f) {
      // memory.size
      const pages = Math.floor(bytes.length / WASM_PAGE_BYTES);
      const pLo = pages >>> 0;
      const pHi = isMem64 ? (Math.floor(pages / 0x100000000) >>> 0) : 0;
      if (!pushVal(inst, isMem64 ? VAL_I64 : VAL_I32, pLo, pHi, 0, 0)) {
        return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
      }
    } else if (op === 0x40) {
      // memory.grow
      const sIdx = inst.sp - 1;
      const deltaLo = (inst.valA[sIdx] as number) >>> 0;
      const deltaHi = isMem64 ? ((inst.valB[sIdx] as number) >>> 0) : 0;
      const oldPages = Math.floor(bytes.length / WASM_PAGE_BYTES);
      const effCap = effectiveMemoryCap(inst.limits);
      const capPages = Math.floor(effCap / WASM_PAGE_BYTES);
      const newPages = oldPages + deltaLo;
      const maxLimExceeded =
        mem.maxPages !== null &&
        ((mem.maxPagesHi ?? 0) === 0 ? newPages > mem.maxPages : false);
      const failed =
        deltaHi > 0 ||
        newPages > capPages ||
        (!isMem64 && newPages > WASM_MAX_PAGES) ||
        maxLimExceeded ||
        newPages * WASM_PAGE_BYTES > effCap;
      if (failed) {
        inst.valTag[sIdx] = isMem64 ? VAL_I64 : VAL_I32;
        inst.valA[sIdx] = 0xffffffff;
        inst.valB[sIdx] = isMem64 ? 0xffffffff : 0;
      } else {
        let allocOk = true;
        if (deltaLo > 0) {
          try {
            const grown = new Uint8Array(newPages * WASM_PAGE_BYTES);
            grown.set(bytes, 0);
            mem.bytes = grown;
          } catch {
            allocOk = false;
          }
        }
        inst.valTag[sIdx] = isMem64 ? VAL_I64 : VAL_I32;
        if (allocOk) {
          inst.valA[sIdx] = oldPages >>> 0;
          inst.valB[sIdx] = isMem64 ? (Math.floor(oldPages / 0x100000000) >>> 0) : 0;
        } else {
          inst.valA[sIdx] = 0xffffffff;
          inst.valB[sIdx] = isMem64 ? 0xffffffff : 0;
        }
      }
    }
    frame.pc += 1;
  } else if (op <= 0x44) {
    // Constants
    if (op === 0x41) {
      if (!pushVal(inst, VAL_I32, insn.immA, 0, 0, 0)) {
        return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
      }
    } else if (op === 0x42) {
      if (!pushVal(inst, VAL_I64, insn.immA, insn.immB, 0, 0)) {
        return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
      }
    } else if (op === 0x43) {
      if (!pushVal(inst, VAL_F32, insn.immA, 0, 0, 0)) {
        return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
      }
    } else {
      if (!pushVal(inst, VAL_F64, insn.immA, insn.immB, 0, 0)) {
        return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
      }
    }
    frame.pc += 1;
  } else if (op <= 0xc4) {
    // Core numeric, comparison, conversion, and sign-extension instructions
    const err = execCoreNumeric(inst, op);
    if (err !== null) {
      return makeTrap(inst, frame, insn, err.trap, err.detail);
    }
    frame.pc += 1;
  } else if (op === 0xd0) {
    // ref.null
    if (!pushVal(inst, insn.immA, 0, 0, 0, 0)) {
      return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
    }
    frame.pc += 1;
  } else if (op === 0xd1) {
    // ref.is_null
    const sIdx = inst.sp - 1;
    inst.valTag[sIdx] = VAL_I32;
    inst.valA[sIdx] = (inst.valB[sIdx] as number) === 0 ? 1 : 0;
    inst.valB[sIdx] = 0;
    frame.pc += 1;
  } else if (op === 0xd2) {
    // ref.func
    if (!pushVal(inst, VAL_FUNCREF, insn.immA, 1, 0, 0)) {
      return makeTrap(inst, frame, insn, "call-stack-exhausted", "value stack exhausted");
    }
    frame.pc += 1;
  } else if (op === 0xfc) {
    const fcRes = execPrefixFC(inst, frame, insn);
    if (fcRes !== null) {
      if (fcRes.kind === "trap") {
        return makeTrap(inst, frame, insn, fcRes.trap, fcRes.detail);
      }
      if (fcRes.kind === "stop-after-pc") {
        frame.pc += 1;
      }
      return makeStop(inst, frame, insn, fcRes.reason, fcRes.detail, null, null);
    }
    frame.pc += 1;
  } else if (op === 0xfd) {
    const err = execPrefixFD(inst, frame, insn);
    if (err !== null) {
      return makeTrap(inst, frame, insn, err.trap, err.detail);
    }
    frame.pc += 1;
  } else if (op === 0xfe) {
    const feRes = execPrefixFE(inst, frame, insn);
    if (feRes !== null) {
      if (feRes.kind === "trap") {
        return makeTrap(inst, frame, insn, feRes.trap, feRes.detail);
      }
      return makeStop(inst, frame, insn, feRes.reason, feRes.detail, null, null);
    }
    frame.pc += 1;
  } else {
    return makeTrap(inst, frame, insn, "unreachable", `unhandled opcode 0x${op.toString(16)}`);
  }

  if (inst.interference !== null && returnedVals === null) {
    applySharedInterferenceStep(inst);
  }

  // Check if a watchpoint triggered during this instruction.
  if (inst.pendingWatchHit !== null) {
    const wpHit = inst.pendingWatchHit;
    inst.pendingWatchHit = null;
    return makeStop(
      inst,
      frame,
      insn,
      "watchpoint",
      `watchpoint ${wpHit.id} (${wpHit.kind}) at 0x${wpHit.addr.toString(16)}`,
      null,
      wpHit,
    );
  }

  if (returnedVals !== null) {
    return {
      status: "returned",
      values: returnedVals,
      fuelConsumed: inst.fuelConsumed,
      steps: inst.steps,
      wallMs: Date.now() - inst.startWallMs,
    };
  }

  return {
    status: "stepped",
    funcIndex: execFunc,
    pc: execPc,
    byteOffset: execByteOffset,
    opcode: op,
    subOpcode: insn.subOpcode,
    fuelConsumed: inst.fuelConsumed,
    steps: inst.steps,
  };
}

/** Run until the prepared invocation returns, traps, or stops on a limit/breakpoint/watchpoint. */
export function run(inst: WasmInstance): StepResult {
  while (true) {
    const res = step(inst);
    if (res.status !== "stepped") return res;
  }
}

/** Convenience helper: prepare an export call and run it to completion/trap/stop. */
export function callExport(
  inst: WasmInstance,
  exportName: string,
  args: WasmValue[] = [],
): StepResult {
  const prep = prepareCall(inst, exportName, args);
  if (!prep.ok) {
    return {
      status: "trapped",
      trap: "unreachable",
      detail: `${prep.error}: ${prep.detail}`,
      funcIndex: -1,
      pc: -1,
      byteOffset: -1,
      fuelConsumed: 0,
      steps: 0,
      wallMs: 0,
    };
  }
  return run(inst);
}

// ---------------------------------------------------------------------------
// Core numeric opcode dispatcher (0x45 .. 0xC4)
// ---------------------------------------------------------------------------

type TrapErr = { trap: TrapKind; detail: string };

function execCoreNumeric(inst: WasmInstance, op: number): TrapErr | null {
  const valTag = inst.valTag;
  const valA = inst.valA;
  const valB = inst.valB;
  const sp = inst.sp;

  // i32 comparisons (0x45..0x4F)
  if (op === 0x45) {
    valA[sp - 1] = (valA[sp - 1] as number) === 0 ? 1 : 0;
    return null;
  }
  if (op >= 0x46 && op <= 0x4f) {
    const b = valA[sp - 1] as number;
    const a = valA[sp - 2] as number;
    inst.sp = sp - 1;
    let r = 0;
    switch (op) {
      case 0x46: r = a === b ? 1 : 0; break;
      case 0x47: r = a !== b ? 1 : 0; break;
      case 0x48: r = (a | 0) < (b | 0) ? 1 : 0; break;
      case 0x49: r = a < b ? 1 : 0; break;
      case 0x4a: r = (a | 0) > (b | 0) ? 1 : 0; break;
      case 0x4b: r = a > b ? 1 : 0; break;
      case 0x4c: r = (a | 0) <= (b | 0) ? 1 : 0; break;
      case 0x4d: r = a <= b ? 1 : 0; break;
      case 0x4e: r = (a | 0) >= (b | 0) ? 1 : 0; break;
      case 0x4f: r = a >= b ? 1 : 0; break;
    }
    valTag[sp - 2] = VAL_I32;
    valA[sp - 2] = r;
    valB[sp - 2] = 0;
    return null;
  }

  // i64 comparisons (0x50..0x5A)
  if (op === 0x50) {
    const i = sp - 1;
    valTag[i] = VAL_I32;
    valA[i] = (valA[i] as number) === 0 && (valB[i] as number) === 0 ? 1 : 0;
    valB[i] = 0;
    return null;
  }
  if (op >= 0x51 && op <= 0x5a) {
    const bLo = valA[sp - 1] as number;
    const bHi = valB[sp - 1] as number;
    const aLo = valA[sp - 2] as number;
    const aHi = valB[sp - 2] as number;
    inst.sp = sp - 1;
    let r = 0;
    switch (op) {
      case 0x51: r = aLo === bLo && aHi === bHi ? 1 : 0; break;
      case 0x52: r = aLo !== bLo || aHi !== bHi ? 1 : 0; break;
      case 0x53: r = i64LtS(aLo, aHi, bLo, bHi); break;
      case 0x54: r = i64LtU(aLo, aHi, bLo, bHi); break;
      case 0x55: r = i64GtS(aLo, aHi, bLo, bHi); break;
      case 0x56: r = i64GtU(aLo, aHi, bLo, bHi); break;
      case 0x57: r = i64LeS(aLo, aHi, bLo, bHi); break;
      case 0x58: r = i64LeU(aLo, aHi, bLo, bHi); break;
      case 0x59: r = i64GeS(aLo, aHi, bLo, bHi); break;
      case 0x5a: r = i64GeU(aLo, aHi, bLo, bHi); break;
    }
    valTag[sp - 2] = VAL_I32;
    valA[sp - 2] = r;
    valB[sp - 2] = 0;
    return null;
  }

  // f32 comparisons (0x5B..0x60)
  if (op >= 0x5b && op <= 0x60) {
    const b = valA[sp - 1] as number;
    const a = valA[sp - 2] as number;
    inst.sp = sp - 1;
    let r = 0;
    switch (op) {
      case 0x5b: r = f32Eq(a, b); break;
      case 0x5c: r = f32Ne(a, b); break;
      case 0x5d: r = f32Lt(a, b); break;
      case 0x5e: r = f32Gt(a, b); break;
      case 0x5f: r = f32Le(a, b); break;
      case 0x60: r = f32Ge(a, b); break;
    }
    valTag[sp - 2] = VAL_I32;
    valA[sp - 2] = r;
    valB[sp - 2] = 0;
    return null;
  }

  // f64 comparisons (0x61..0x66)
  if (op >= 0x61 && op <= 0x66) {
    const bLo = valA[sp - 1] as number;
    const bHi = valB[sp - 1] as number;
    const aLo = valA[sp - 2] as number;
    const aHi = valB[sp - 2] as number;
    inst.sp = sp - 1;
    let r = 0;
    switch (op) {
      case 0x61: r = f64Eq(aLo, aHi, bLo, bHi); break;
      case 0x62: r = f64Ne(aLo, aHi, bLo, bHi); break;
      case 0x63: r = f64Lt(aLo, aHi, bLo, bHi); break;
      case 0x64: r = f64Gt(aLo, aHi, bLo, bHi); break;
      case 0x65: r = f64Le(aLo, aHi, bLo, bHi); break;
      case 0x66: r = f64Ge(aLo, aHi, bLo, bHi); break;
    }
    valTag[sp - 2] = VAL_I32;
    valA[sp - 2] = r;
    valB[sp - 2] = 0;
    return null;
  }

  // i32 unary (0x67..0x69)
  if (op === 0x67) {
    valA[sp - 1] = Math.clz32(valA[sp - 1] as number);
    return null;
  }
  if (op === 0x68) {
    valA[sp - 1] = ctz32(valA[sp - 1] as number);
    return null;
  }
  if (op === 0x69) {
    valA[sp - 1] = popcnt32(valA[sp - 1] as number);
    return null;
  }

  // i32 binary (0x6A..0x78)
  if (op >= 0x6a && op <= 0x78) {
    const b = valA[sp - 1] as number;
    const a = valA[sp - 2] as number;
    inst.sp = sp - 1;
    switch (op) {
      case 0x6a: valA[sp - 2] = ((a | 0) + (b | 0)) >>> 0; break;
      case 0x6b: valA[sp - 2] = ((a | 0) - (b | 0)) >>> 0; break;
      case 0x6c: valA[sp - 2] = Math.imul(a | 0, b | 0) >>> 0; break;
      case 0x6d: {
        // i32.div_s
        const bi = b | 0;
        const ai = a | 0;
        if (bi === 0) return { trap: "integer-divide-by-zero", detail: "i32.div_s by zero" };
        if (ai === -2147483648 && bi === -1) return { trap: "integer-overflow", detail: "i32.div_s overflow" };
        valA[sp - 2] = (Math.trunc(ai / bi) | 0) >>> 0;
        break;
      }
      case 0x6e: // i32.div_u
        if (b === 0) return { trap: "integer-divide-by-zero", detail: "i32.div_u by zero" };
        valA[sp - 2] = Math.floor(a / b) >>> 0;
        break;
      case 0x6f: {
        // i32.rem_s
        const bi = b | 0;
        const ai = a | 0;
        if (bi === 0) return { trap: "integer-divide-by-zero", detail: "i32.rem_s by zero" };
        if (ai === -2147483648 && bi === -1) {
          valA[sp - 2] = 0;
        } else {
          valA[sp - 2] = ((ai % bi) | 0) >>> 0;
        }
        break;
      }
      case 0x70: // i32.rem_u
        if (b === 0) return { trap: "integer-divide-by-zero", detail: "i32.rem_u by zero" };
        valA[sp - 2] = (a % b) >>> 0;
        break;
      case 0x71: valA[sp - 2] = (a & b) >>> 0; break;
      case 0x72: valA[sp - 2] = (a | b) >>> 0; break;
      case 0x73: valA[sp - 2] = (a ^ b) >>> 0; break;
      case 0x74: valA[sp - 2] = (a << (b & 31)) >>> 0; break;
      case 0x75: valA[sp - 2] = ((a | 0) >> (b & 31)) >>> 0; break;
      case 0x76: valA[sp - 2] = (a >>> (b & 31)) >>> 0; break;
      case 0x77: valA[sp - 2] = rotl32(a, b); break;
      case 0x78: valA[sp - 2] = rotr32(a, b); break;
    }
    return null;
  }

  // i64 unary (0x79..0x7B)
  if (op === 0x79) {
    valA[sp - 1] = i64Clz(valA[sp - 1] as number, valB[sp - 1] as number);
    valB[sp - 1] = 0;
    return null;
  }
  if (op === 0x7a) {
    valA[sp - 1] = i64Ctz(valA[sp - 1] as number, valB[sp - 1] as number);
    valB[sp - 1] = 0;
    return null;
  }
  if (op === 0x7b) {
    valA[sp - 1] = i64Popcnt(valA[sp - 1] as number, valB[sp - 1] as number);
    valB[sp - 1] = 0;
    return null;
  }

  // i64 binary (0x7C..0x8A)
  if (op >= 0x7c && op <= 0x8a) {
    const bLo = valA[sp - 1] as number;
    const bHi = valB[sp - 1] as number;
    const aLo = valA[sp - 2] as number;
    const aHi = valB[sp - 2] as number;
    inst.sp = sp - 1;
    switch (op) {
      case 0x7c:
        i64Add(aLo, aHi, bLo, bHi);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      case 0x7d:
        i64Sub(aLo, aHi, bLo, bHi);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      case 0x7e:
        i64Mul(aLo, aHi, bLo, bHi);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      case 0x7f: {
        const st = i64DivS(aLo, aHi, bLo, bHi);
        if (st === I64_TRAP_DIV_ZERO) return { trap: "integer-divide-by-zero", detail: "i64.div_s by zero" };
        if (st !== I64_OK) return { trap: "integer-overflow", detail: "i64.div_s overflow" };
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      }
      case 0x80: {
        const st = i64DivU(aLo, aHi, bLo, bHi);
        if (st !== I64_OK) return { trap: "integer-divide-by-zero", detail: "i64.div_u by zero" };
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      }
      case 0x81: {
        const st = i64RemS(aLo, aHi, bLo, bHi);
        if (st !== I64_OK) return { trap: "integer-divide-by-zero", detail: "i64.rem_s by zero" };
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      }
      case 0x82: {
        const st = i64RemU(aLo, aHi, bLo, bHi);
        if (st !== I64_OK) return { trap: "integer-divide-by-zero", detail: "i64.rem_u by zero" };
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      }
      case 0x83:
        valA[sp - 2] = (aLo & bLo) >>> 0;
        valB[sp - 2] = (aHi & bHi) >>> 0;
        break;
      case 0x84:
        valA[sp - 2] = (aLo | bLo) >>> 0;
        valB[sp - 2] = (aHi | bHi) >>> 0;
        break;
      case 0x85:
        valA[sp - 2] = (aLo ^ bLo) >>> 0;
        valB[sp - 2] = (aHi ^ bHi) >>> 0;
        break;
      case 0x86:
        i64Shl(aLo, aHi, bLo);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      case 0x87:
        i64ShrS(aLo, aHi, bLo);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      case 0x88:
        i64ShrU(aLo, aHi, bLo);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      case 0x89:
        i64Rotl(aLo, aHi, bLo);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
      case 0x8a:
        i64Rotr(aLo, aHi, bLo);
        valA[sp - 2] = I64_OUT[0] as number;
        valB[sp - 2] = I64_OUT[1] as number;
        break;
    }
    return null;
  }

  // f32 unary (0x8B..0x91)
  if (op >= 0x8b && op <= 0x91) {
    const a = valA[sp - 1] as number;
    switch (op) {
      case 0x8b: valA[sp - 1] = f32Abs(a); break;
      case 0x8c: valA[sp - 1] = f32Neg(a); break;
      case 0x8d: valA[sp - 1] = f32Ceil(a); break;
      case 0x8e: valA[sp - 1] = f32Floor(a); break;
      case 0x8f: valA[sp - 1] = f32Trunc(a); break;
      case 0x90: valA[sp - 1] = f32Nearest(a); break;
      case 0x91: valA[sp - 1] = f32Sqrt(a); break;
    }
    return null;
  }

  // f32 binary (0x92..0x98)
  if (op >= 0x92 && op <= 0x98) {
    const b = valA[sp - 1] as number;
    const a = valA[sp - 2] as number;
    inst.sp = sp - 1;
    switch (op) {
      case 0x92: valA[sp - 2] = f32Add(a, b); break;
      case 0x93: valA[sp - 2] = f32Sub(a, b); break;
      case 0x94: valA[sp - 2] = f32Mul(a, b); break;
      case 0x95: valA[sp - 2] = f32Div(a, b); break;
      case 0x96: valA[sp - 2] = f32Min(a, b); break;
      case 0x97: valA[sp - 2] = f32Max(a, b); break;
      case 0x98: valA[sp - 2] = f32Copysign(a, b); break;
    }
    return null;
  }

  // f64 unary (0x99..0x9F)
  if (op >= 0x99 && op <= 0x9f) {
    const aLo = valA[sp - 1] as number;
    const aHi = valB[sp - 1] as number;
    switch (op) {
      case 0x99: f64Abs(aLo, aHi); break;
      case 0x9a: f64Neg(aLo, aHi); break;
      case 0x9b: f64Ceil(aLo, aHi); break;
      case 0x9c: f64Floor(aLo, aHi); break;
      case 0x9d: f64Trunc(aLo, aHi); break;
      case 0x9e: f64Nearest(aLo, aHi); break;
      case 0x9f: f64Sqrt(aLo, aHi); break;
    }
    valA[sp - 1] = F64_OUT[0] as number;
    valB[sp - 1] = F64_OUT[1] as number;
    return null;
  }

  // f64 binary (0xA0..0xA6)
  if (op >= 0xa0 && op <= 0xa6) {
    const bLo = valA[sp - 1] as number;
    const bHi = valB[sp - 1] as number;
    const aLo = valA[sp - 2] as number;
    const aHi = valB[sp - 2] as number;
    inst.sp = sp - 1;
    switch (op) {
      case 0xa0: f64Add(aLo, aHi, bLo, bHi); break;
      case 0xa1: f64Sub(aLo, aHi, bLo, bHi); break;
      case 0xa2: f64Mul(aLo, aHi, bLo, bHi); break;
      case 0xa3: f64Div(aLo, aHi, bLo, bHi); break;
      case 0xa4: f64Min(aLo, aHi, bLo, bHi); break;
      case 0xa5: f64Max(aLo, aHi, bLo, bHi); break;
      case 0xa6: f64Copysign(aLo, aHi, bHi); break;
    }
    valA[sp - 2] = F64_OUT[0] as number;
    valB[sp - 2] = F64_OUT[1] as number;
    return null;
  }

  // Conversions, reinterpretations, and sign-extensions (0xA7..0xC4)
  const i = sp - 1;
  const aLo = valA[i] as number;
  const aHi = valB[i] as number;
  switch (op) {
    case 0xa7: // i32.wrap_i64
      valTag[i] = VAL_I32;
      valB[i] = 0;
      return null;
    case 0xa8: {
      // i32.trunc_f32_s
      const st = i32TruncF32S(aLo);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i32.trunc_f32_s NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i32.trunc_f32_s overflow" };
      valTag[i] = VAL_I32;
      valA[i] = I32_OUT[0] as number;
      return null;
    }
    case 0xa9: {
      // i32.trunc_f32_u
      const st = i32TruncF32U(aLo);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i32.trunc_f32_u NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i32.trunc_f32_u overflow" };
      valTag[i] = VAL_I32;
      valA[i] = I32_OUT[0] as number;
      return null;
    }
    case 0xaa: {
      // i32.trunc_f64_s
      const st = i32TruncF64S(aLo, aHi);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i32.trunc_f64_s NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i32.trunc_f64_s overflow" };
      valTag[i] = VAL_I32;
      valA[i] = I32_OUT[0] as number;
      valB[i] = 0;
      return null;
    }
    case 0xab: {
      // i32.trunc_f64_u
      const st = i32TruncF64U(aLo, aHi);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i32.trunc_f64_u NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i32.trunc_f64_u overflow" };
      valTag[i] = VAL_I32;
      valA[i] = I32_OUT[0] as number;
      valB[i] = 0;
      return null;
    }
    case 0xac: // i64.extend_i32_s
      valTag[i] = VAL_I64;
      valB[i] = ((aLo | 0) >> 31) >>> 0;
      return null;
    case 0xad: // i64.extend_i32_u
      valTag[i] = VAL_I64;
      valB[i] = 0;
      return null;
    case 0xae: {
      // i64.trunc_f32_s
      const st = i64TruncF32S(aLo);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i64.trunc_f32_s NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i64.trunc_f32_s overflow" };
      valTag[i] = VAL_I64;
      valA[i] = I64_OUT[0] as number;
      valB[i] = I64_OUT[1] as number;
      return null;
    }
    case 0xaf: {
      // i64.trunc_f32_u
      const st = i64TruncF32U(aLo);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i64.trunc_f32_u NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i64.trunc_f32_u overflow" };
      valTag[i] = VAL_I64;
      valA[i] = I64_OUT[0] as number;
      valB[i] = I64_OUT[1] as number;
      return null;
    }
    case 0xb0: {
      // i64.trunc_f64_s
      const st = i64TruncF64S(aLo, aHi);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i64.trunc_f64_s NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i64.trunc_f64_s overflow" };
      valTag[i] = VAL_I64;
      valA[i] = I64_OUT[0] as number;
      valB[i] = I64_OUT[1] as number;
      return null;
    }
    case 0xb1: {
      // i64.trunc_f64_u
      const st = i64TruncF64U(aLo, aHi);
      if (st === FLOAT_TRAP_INVALID_CONV) return { trap: "invalid-conversion-to-integer", detail: "i64.trunc_f64_u NaN" };
      if (st !== FLOAT_OK) return { trap: "integer-overflow", detail: "i64.trunc_f64_u overflow" };
      valTag[i] = VAL_I64;
      valA[i] = I64_OUT[0] as number;
      valB[i] = I64_OUT[1] as number;
      return null;
    }
    case 0xb2: // f32.convert_i32_s
      valTag[i] = VAL_F32;
      valA[i] = f32ConvertI32S(aLo);
      return null;
    case 0xb3: // f32.convert_i32_u
      valTag[i] = VAL_F32;
      valA[i] = f32ConvertI32U(aLo);
      return null;
    case 0xb4: // f32.convert_i64_s
      valTag[i] = VAL_F32;
      valA[i] = f32ConvertI64S(aLo, aHi);
      valB[i] = 0;
      return null;
    case 0xb5: // f32.convert_i64_u
      valTag[i] = VAL_F32;
      valA[i] = f32ConvertI64U(aLo, aHi);
      valB[i] = 0;
      return null;
    case 0xb6: // f32.demote_f64
      valTag[i] = VAL_F32;
      valA[i] = f32DemoteF64(aLo, aHi);
      valB[i] = 0;
      return null;
    case 0xb7: // f64.convert_i32_s
      f64ConvertI32S(aLo);
      valTag[i] = VAL_F64;
      valA[i] = F64_OUT[0] as number;
      valB[i] = F64_OUT[1] as number;
      return null;
    case 0xb8: // f64.convert_i32_u
      f64ConvertI32U(aLo);
      valTag[i] = VAL_F64;
      valA[i] = F64_OUT[0] as number;
      valB[i] = F64_OUT[1] as number;
      return null;
    case 0xb9: // f64.convert_i64_s
      f64ConvertI64S(aLo, aHi);
      valTag[i] = VAL_F64;
      valA[i] = F64_OUT[0] as number;
      valB[i] = F64_OUT[1] as number;
      return null;
    case 0xba: // f64.convert_i64_u
      f64ConvertI64U(aLo, aHi);
      valTag[i] = VAL_F64;
      valA[i] = F64_OUT[0] as number;
      valB[i] = F64_OUT[1] as number;
      return null;
    case 0xbb: // f64.promote_f32
      f64PromoteF32(aLo);
      valTag[i] = VAL_F64;
      valA[i] = F64_OUT[0] as number;
      valB[i] = F64_OUT[1] as number;
      return null;
    case 0xbc: // i32.reinterpret_f32
      valTag[i] = VAL_I32;
      return null;
    case 0xbd: // i64.reinterpret_f64
      valTag[i] = VAL_I64;
      return null;
    case 0xbe: // f32.reinterpret_i32
      valTag[i] = VAL_F32;
      return null;
    case 0xbf: // f64.reinterpret_i64
      valTag[i] = VAL_F64;
      return null;
    case 0xc0: // i32.extend8_s
      valA[i] = ((aLo << 24) >> 24) >>> 0;
      return null;
    case 0xc1: // i32.extend16_s
      valA[i] = ((aLo << 16) >> 16) >>> 0;
      return null;
    case 0xc2: {
      // i64.extend8_s
      const s = (aLo << 24) >> 24;
      valA[i] = s >>> 0;
      valB[i] = (s >> 31) >>> 0;
      return null;
    }
    case 0xc3: {
      // i64.extend16_s
      const s = (aLo << 16) >> 16;
      valA[i] = s >>> 0;
      valB[i] = (s >> 31) >>> 0;
      return null;
    }
    case 0xc4: {
      // i64.extend32_s
      const s = aLo | 0;
      valA[i] = s >>> 0;
      valB[i] = (s >> 31) >>> 0;
      return null;
    }
    default:
      return { trap: "unreachable", detail: `unhandled numeric opcode 0x${op.toString(16)}` };
  }
}

// ---------------------------------------------------------------------------
// 0xFC prefix dispatcher (saturating truncations, bulk memory, bulk table)
// ---------------------------------------------------------------------------

type PrefixFCResult =
  | null
  | { kind: "trap"; trap: TrapKind; detail: string }
  | { kind: "stop"; reason: "out-of-fuel" | "timeout"; detail: string }
  | { kind: "stop-after-pc"; reason: "out-of-fuel" | "timeout"; detail: string };

const BULK_OP_CHUNK_SIZE = 4096;

/**
 * Checks wall-clock timeout and computes the next resumable chunk size for a bulk
 * memory/table operation while keeping operands intact on the value stack until completion.
 * Returns a positive chunk size to execute, or a stop result (leaving stack/PC resumable).
 */
function nextBulkChunkSize(
  inst: WasmInstance,
  remaining: number,
): { ok: true; chunk: number } | { ok: false; stop: PrefixFCResult } {
  if (inst.deadlineWallMs >= 0 && Date.now() > inst.deadlineWallMs) {
    return {
      ok: false,
      stop: {
        kind: "stop",
        reason: "timeout",
        detail: `wall-clock timeout (${inst.limits.timeoutMs} ms) exceeded during bulk operation`,
      },
    };
  }
  let chunk = remaining < BULK_OP_CHUNK_SIZE ? remaining : BULK_OP_CHUNK_SIZE;
  if (inst.fuelRemaining >= 0) {
    if (inst.fuelRemaining === 0) {
      return {
        ok: false,
        stop: {
          kind: "stop",
          reason: "out-of-fuel",
          detail: `fuel exhausted during bulk operation after ${inst.fuelConsumed} units`,
        },
      };
    }
    if (chunk > inst.fuelRemaining) {
      chunk = inst.fuelRemaining;
    }
    inst.fuelRemaining -= chunk;
  }
  inst.fuelConsumed += chunk;
  return { ok: true, chunk };
}

function checkBulkEndTimeout(inst: WasmInstance): PrefixFCResult {
  if (inst.deadlineWallMs >= 0 && Date.now() > inst.deadlineWallMs) {
    return {
      kind: "stop-after-pc",
      reason: "timeout",
      detail: `wall-clock timeout (${inst.limits.timeoutMs} ms) exceeded during bulk operation`,
    };
  }
  return null;
}

function execPrefixFC(inst: WasmInstance, frame: CallFrame, insn: WasmInsn): PrefixFCResult {
  const sub = insn.subOpcode;
  const valTag = inst.valTag;
  const valA = inst.valA;
  const valB = inst.valB;

  if (sub <= 7) {
    const i = inst.sp - 1;
    const lo = valA[i] as number;
    const hi = valB[i] as number;
    switch (sub) {
      case 0:
        valTag[i] = VAL_I32;
        valA[i] = i32TruncSatF32S(lo);
        valB[i] = 0;
        break;
      case 1:
        valTag[i] = VAL_I32;
        valA[i] = i32TruncSatF32U(lo);
        valB[i] = 0;
        break;
      case 2:
        valTag[i] = VAL_I32;
        valA[i] = i32TruncSatF64S(lo, hi);
        valB[i] = 0;
        break;
      case 3:
        valTag[i] = VAL_I32;
        valA[i] = i32TruncSatF64U(lo, hi);
        valB[i] = 0;
        break;
      case 4:
        i64TruncSatF32S(lo);
        valTag[i] = VAL_I64;
        valA[i] = I64_OUT[0] as number;
        valB[i] = I64_OUT[1] as number;
        break;
      case 5:
        i64TruncSatF32U(lo);
        valTag[i] = VAL_I64;
        valA[i] = I64_OUT[0] as number;
        valB[i] = I64_OUT[1] as number;
        break;
      case 6:
        i64TruncSatF64S(lo, hi);
        valTag[i] = VAL_I64;
        valA[i] = I64_OUT[0] as number;
        valB[i] = I64_OUT[1] as number;
        break;
      case 7:
        i64TruncSatF64U(lo, hi);
        valTag[i] = VAL_I64;
        valA[i] = I64_OUT[0] as number;
        valB[i] = I64_OUT[1] as number;
        break;
    }
    return null;
  }

  if (sub === 8) {
    // memory.init: (d: addrType, s: i32, n: i32) -> (). Keep [d, s, n] on stack and update
    // both limbs in-place per chunk so fuel/timeout stops are cleanly resumable.
    const mem = inst.memories[insn.immB] as RuntimeMemory;
    const isMem64 = mem.isMemory64 === true;
    const nLo = (valA[inst.sp - 1] as number) >>> 0;
    const sLo = (valA[inst.sp - 2] as number) >>> 0;
    const dLo = (valA[inst.sp - 3] as number) >>> 0;
    const dHi = isMem64 ? ((valB[inst.sp - 3] as number) >>> 0) : 0;
    const seg = inst.dataSegments[insn.immA];
    const segLen = seg !== null && seg !== undefined ? seg.length : 0;
    const sRange = checkBulkRange(false, sLo, 0, nLo, 0, segLen);
    const dRange = checkBulkRange(isMem64, dLo, dHi, nLo, 0, mem.bytes.length);
    if (sRange === null || dRange === null) {
      inst.sp -= 3;
      return { kind: "trap", trap: "out-of-bounds-memory-access", detail: "memory.init out of bounds" };
    }
    let curD = dRange.base;
    let curS = sRange.base;
    let rem = sRange.len;
    if (rem > 0 && seg !== null && seg !== undefined) {
      while (rem > 0) {
        const next = nextBulkChunkSize(inst, rem);
        if (!next.ok) return next.stop;
        const chunk = next.chunk;
        for (let k = 0; k < chunk; k++) {
          mem.bytes[curD + k] = seg[curS + k] as number;
        }
        noteMemoryAccess(inst, insn.immB, curD, chunk, true, frame, insn);
        curD += chunk;
        curS += chunk;
        rem -= chunk;
        valA[inst.sp - 3] = curD >>> 0;
        valB[inst.sp - 3] = isMem64 ? (Math.floor(curD / 0x100000000) >>> 0) : 0;
        valA[inst.sp - 2] = curS >>> 0;
        valA[inst.sp - 1] = rem >>> 0;
      }
      inst.sp -= 3;
      return checkBulkEndTimeout(inst);
    }
    inst.sp -= 3;
    return null;
  }

  if (sub === 9) {
    // data.drop
    inst.dataSegments[insn.immA] = null;
    return null;
  }

  if (sub === 10) {
    // memory.copy: (d: addrType, s: addrType, n: addrType) -> (). Keep [d, s, n] on stack
    // and update both limbs in-place per chunk (forward and backward overlapping).
    const dstMem = inst.memories[insn.immA] as RuntimeMemory;
    const srcMem = inst.memories[insn.immB] as RuntimeMemory;
    const dst64 = dstMem.isMemory64 === true;
    const src64 = srcMem.isMemory64 === true;
    const n64 = dst64 || src64;
    const nLo = (valA[inst.sp - 1] as number) >>> 0;
    const nHi = n64 ? ((valB[inst.sp - 1] as number) >>> 0) : 0;
    const sLo = (valA[inst.sp - 2] as number) >>> 0;
    const sHi = src64 ? ((valB[inst.sp - 2] as number) >>> 0) : 0;
    const dLo = (valA[inst.sp - 3] as number) >>> 0;
    const dHi = dst64 ? ((valB[inst.sp - 3] as number) >>> 0) : 0;
    const sRange = checkBulkRange(src64, sLo, sHi, nLo, nHi, srcMem.bytes.length);
    const dRange = checkBulkRange(dst64, dLo, dHi, nLo, nHi, dstMem.bytes.length);
    if (sRange === null || dRange === null) {
      inst.sp -= 3;
      return { kind: "trap", trap: "out-of-bounds-memory-access", detail: "memory.copy out of bounds" };
    }
    let curD = dRange.base;
    let curS = sRange.base;
    let rem = dRange.len;
    if (rem > 0) {
      const backward = dstMem === srcMem && curD > curS && curD < curS + rem;
      while (rem > 0) {
        const next = nextBulkChunkSize(inst, rem);
        if (!next.ok) return next.stop;
        const chunk = next.chunk;
        if (backward) {
          const endIdx = rem - 1;
          const startIdx = rem - chunk;
          for (let k = endIdx; k >= startIdx; k--) {
            dstMem.bytes[curD + k] = srcMem.bytes[curS + k] as number;
          }
          noteMemoryAccess(inst, insn.immB, curS + startIdx, chunk, false, frame, insn);
          noteMemoryAccess(inst, insn.immA, curD + startIdx, chunk, true, frame, insn);
          rem -= chunk;
          valA[inst.sp - 1] = rem >>> 0;
          valB[inst.sp - 1] = n64 ? (Math.floor(rem / 0x100000000) >>> 0) : 0;
        } else {
          for (let k = 0; k < chunk; k++) {
            dstMem.bytes[curD + k] = srcMem.bytes[curS + k] as number;
          }
          noteMemoryAccess(inst, insn.immB, curS, chunk, false, frame, insn);
          noteMemoryAccess(inst, insn.immA, curD, chunk, true, frame, insn);
          curD += chunk;
          curS += chunk;
          rem -= chunk;
          valA[inst.sp - 3] = curD >>> 0;
          valB[inst.sp - 3] = dst64 ? (Math.floor(curD / 0x100000000) >>> 0) : 0;
          valA[inst.sp - 2] = curS >>> 0;
          valB[inst.sp - 2] = src64 ? (Math.floor(curS / 0x100000000) >>> 0) : 0;
          valA[inst.sp - 1] = rem >>> 0;
          valB[inst.sp - 1] = n64 ? (Math.floor(rem / 0x100000000) >>> 0) : 0;
        }
      }
      inst.sp -= 3;
      return checkBulkEndTimeout(inst);
    }
    inst.sp -= 3;
    return null;
  }

  if (sub === 11) {
    // memory.fill: (d: addrType, val: i32, n: addrType) -> (). Keep [d, v, n] on stack and
    // update both limbs of [d, n] in-place per chunk.
    const mem = inst.memories[insn.immA] as RuntimeMemory;
    const isMem64 = mem.isMemory64 === true;
    const nLo = (valA[inst.sp - 1] as number) >>> 0;
    const nHi = isMem64 ? ((valB[inst.sp - 1] as number) >>> 0) : 0;
    const v = (valA[inst.sp - 2] as number) & 0xff;
    const dLo = (valA[inst.sp - 3] as number) >>> 0;
    const dHi = isMem64 ? ((valB[inst.sp - 3] as number) >>> 0) : 0;
    const dRange = checkBulkRange(isMem64, dLo, dHi, nLo, nHi, mem.bytes.length);
    if (dRange === null) {
      inst.sp -= 3;
      return { kind: "trap", trap: "out-of-bounds-memory-access", detail: "memory.fill out of bounds" };
    }
    let curD = dRange.base;
    let rem = dRange.len;
    if (rem > 0) {
      while (rem > 0) {
        const next = nextBulkChunkSize(inst, rem);
        if (!next.ok) return next.stop;
        const chunk = next.chunk;
        mem.bytes.fill(v, curD, curD + chunk);
        noteMemoryAccess(inst, insn.immA, curD, chunk, true, frame, insn);
        curD += chunk;
        rem -= chunk;
        valA[inst.sp - 3] = curD >>> 0;
        valB[inst.sp - 3] = isMem64 ? (Math.floor(curD / 0x100000000) >>> 0) : 0;
        valA[inst.sp - 1] = rem >>> 0;
        valB[inst.sp - 1] = isMem64 ? (Math.floor(rem / 0x100000000) >>> 0) : 0;
      }
      inst.sp -= 3;
      return checkBulkEndTimeout(inst);
    }
    inst.sp -= 3;
    return null;
  }

  if (sub === 12) {
    // table.init: keep [d, s, n] on the stack and update in-place per chunk.
    let rem = valA[inst.sp - 1] as number;
    let curS = valA[inst.sp - 2] as number;
    let curD = valA[inst.sp - 3] as number;
    const tbl = inst.tables[insn.immB] as RuntimeTable;
    const seg = inst.elemSegments[insn.immA];
    const segLen = seg !== null && seg !== undefined ? seg.length : 0;
    if (curS + rem > segLen || curD + rem > tbl.len) {
      inst.sp -= 3;
      return { kind: "trap", trap: "out-of-bounds-table-access", detail: "table.init out of bounds" };
    }
    if (rem > 0 && seg !== null && seg !== undefined) {
      while (rem > 0) {
        const next = nextBulkChunkSize(inst, rem);
        if (!next.ok) return next.stop;
        const chunk = next.chunk;
        for (let k = 0; k < chunk; k++) {
          const el = seg[curS + k] as WasmValue;
          tbl.a[curD + k] = el.a >>> 0;
          tbl.b[curD + k] = el.b & 1;
        }
        curD += chunk;
        curS += chunk;
        rem -= chunk;
        valA[inst.sp - 3] = curD >>> 0;
        valA[inst.sp - 2] = curS >>> 0;
        valA[inst.sp - 1] = rem >>> 0;
      }
      inst.sp -= 3;
      return checkBulkEndTimeout(inst);
    }
    inst.sp -= 3;
    return null;
  }

  if (sub === 13) {
    // elem.drop
    inst.elemSegments[insn.immA] = null;
    return null;
  }

  if (sub === 14) {
    // table.copy: keep [d, s, n] on the stack and update in-place per chunk.
    let rem = valA[inst.sp - 1] as number;
    let curS = valA[inst.sp - 2] as number;
    let curD = valA[inst.sp - 3] as number;
    const dstTbl = inst.tables[insn.immA] as RuntimeTable;
    const srcTbl = inst.tables[insn.immB] as RuntimeTable;
    if (curS + rem > srcTbl.len || curD + rem > dstTbl.len) {
      inst.sp -= 3;
      return { kind: "trap", trap: "out-of-bounds-table-access", detail: "table.copy out of bounds" };
    }
    if (rem > 0) {
      const backward = dstTbl === srcTbl && curD > curS && curD < curS + rem;
      while (rem > 0) {
        const next = nextBulkChunkSize(inst, rem);
        if (!next.ok) return next.stop;
        const chunk = next.chunk;
        if (backward) {
          const endIdx = rem - 1;
          const startIdx = rem - chunk;
          for (let k = endIdx; k >= startIdx; k--) {
            dstTbl.a[curD + k] = srcTbl.a[curS + k] as number;
            dstTbl.b[curD + k] = srcTbl.b[curS + k] as number;
          }
          rem -= chunk;
          valA[inst.sp - 1] = rem >>> 0;
        } else {
          for (let k = 0; k < chunk; k++) {
            dstTbl.a[curD + k] = srcTbl.a[curS + k] as number;
            dstTbl.b[curD + k] = srcTbl.b[curS + k] as number;
          }
          curD += chunk;
          curS += chunk;
          rem -= chunk;
          valA[inst.sp - 3] = curD >>> 0;
          valA[inst.sp - 2] = curS >>> 0;
          valA[inst.sp - 1] = rem >>> 0;
        }
      }
      inst.sp -= 3;
      return checkBulkEndTimeout(inst);
    }
    inst.sp -= 3;
    return null;
  }

  if (sub === 15) {
    // table.grow: verify fuel and deadline BEFORE popping [initVal, delta] or mutating table
    // so refuel/timeout resume always sees the original typed reference value intact.
    const tbl = inst.tables[insn.immA] as RuntimeTable;
    const delta = valA[inst.sp - 1] as number;
    const initA = valA[inst.sp - 2] as number;
    const initB = valB[inst.sp - 2] as number;
    const oldLen = tbl.len;
    const newLen = oldLen + delta;
    const maxLen = tbl.max !== null ? tbl.max : inst.limits.maxTableElements;
    if (
      newLen > maxLen ||
      newLen > inst.limits.maxTableElements ||
      inst.totalTableElements + delta > inst.limits.maxTableElements
    ) {
      inst.sp -= 1;
      valTag[inst.sp - 1] = VAL_I32;
      valA[inst.sp - 1] = 0xffffffff;
      valB[inst.sp - 1] = 0;
      return null;
    }
    if (delta > 0) {
      if (inst.deadlineWallMs >= 0 && Date.now() > inst.deadlineWallMs) {
        return {
          kind: "stop",
          reason: "timeout",
          detail: `wall-clock timeout (${inst.limits.timeoutMs} ms) exceeded during table.grow`,
        };
      }
      if (inst.fuelRemaining >= 0 && delta > inst.fuelRemaining) {
        inst.fuelConsumed += inst.fuelRemaining;
        inst.fuelRemaining = 0;
        return {
          kind: "stop",
          reason: "out-of-fuel",
          detail: `fuel exhausted during table.grow after ${inst.fuelConsumed} units`,
        };
      }
      if (inst.fuelRemaining >= 0) inst.fuelRemaining -= delta;
      inst.fuelConsumed += delta;
      const na = new Uint32Array(newLen);
      const nb = new Uint8Array(newLen);
      na.set(tbl.a, 0);
      nb.set(tbl.b, 0);
      for (let k = oldLen; k < newLen; k++) {
        na[k] = initA;
        nb[k] = initB;
      }
      tbl.a = na;
      tbl.b = nb;
      tbl.len = newLen;
      inst.totalTableElements += delta;
      inst.sp -= 1;
      valTag[inst.sp - 1] = VAL_I32;
      valA[inst.sp - 1] = oldLen >>> 0;
      valB[inst.sp - 1] = 0;
      return checkBulkEndTimeout(inst);
    }
    inst.sp -= 1;
    valTag[inst.sp - 1] = VAL_I32;
    valA[inst.sp - 1] = oldLen >>> 0;
    valB[inst.sp - 1] = 0;
    return null;
  }

  if (sub === 16) {
    // table.size
    const tbl = inst.tables[insn.immA] as RuntimeTable;
    if (!pushVal(inst, VAL_I32, tbl.len, 0, 0, 0)) {
      return { kind: "trap", trap: "call-stack-exhausted", detail: "value stack exhausted" };
    }
    return null;
  }

  if (sub === 17) {
    // table.fill: keep [d, refVal, n] on the stack with refVal's exact tag/a/b untouched
    // across fuel/timeout stops so resume can NEVER read a numeric slot as a reference.
    const tbl = inst.tables[insn.immA] as RuntimeTable;
    let rem = valA[inst.sp - 1] as number;
    const vA = valA[inst.sp - 2] as number;
    const vB = valB[inst.sp - 2] as number;
    let curD = valA[inst.sp - 3] as number;
    if (curD + rem > tbl.len) {
      inst.sp -= 3;
      return { kind: "trap", trap: "out-of-bounds-table-access", detail: "table.fill out of bounds" };
    }
    if (rem > 0) {
      while (rem > 0) {
        const next = nextBulkChunkSize(inst, rem);
        if (!next.ok) return next.stop;
        const chunk = next.chunk;
        for (let k = 0; k < chunk; k++) {
          tbl.a[curD + k] = vA;
          tbl.b[curD + k] = vB;
        }
        curD += chunk;
        rem -= chunk;
        valA[inst.sp - 3] = curD >>> 0;
        valA[inst.sp - 1] = rem >>> 0;
      }
      inst.sp -= 3;
      return checkBulkEndTimeout(inst);
    }
    inst.sp -= 3;
    return null;
  }

  if (sub === 19 || sub === 20) {
    // Opt-in Wide Arithmetic: i64.add128 (19) / i64.sub128 (20)
    // Stack: [..., lhs_lo, lhs_hi, rhs_lo, rhs_hi] -> [..., res_lo, res_hi]
    const i0 = inst.sp - 4;
    const i1 = inst.sp - 3;
    const i2 = inst.sp - 2;
    const i3 = inst.sp - 1;
    if (sub === 19) {
      i64Add128(
        valA[i0] as number,
        valB[i0] as number,
        valA[i1] as number,
        valB[i1] as number,
        valA[i2] as number,
        valB[i2] as number,
        valA[i3] as number,
        valB[i3] as number,
      );
    } else {
      i64Sub128(
        valA[i0] as number,
        valB[i0] as number,
        valA[i1] as number,
        valB[i1] as number,
        valA[i2] as number,
        valB[i2] as number,
        valA[i3] as number,
        valB[i3] as number,
      );
    }
    valTag[i0] = VAL_I64;
    valA[i0] = I128_OUT[0] as number;
    valB[i0] = I128_OUT[1] as number;
    valTag[i1] = VAL_I64;
    valA[i1] = I128_OUT[2] as number;
    valB[i1] = I128_OUT[3] as number;
    inst.sp = i2;
    return null;
  }

  if (sub === 21 || sub === 22) {
    // Opt-in Wide Arithmetic: i64.mul_wide_s (21) / i64.mul_wide_u (22)
    // Stack: [..., lhs, rhs] -> [..., res_lo, res_hi]
    const i0 = inst.sp - 2;
    const i1 = inst.sp - 1;
    if (sub === 21) {
      i64MulWideS(valA[i0] as number, valB[i0] as number, valA[i1] as number, valB[i1] as number);
    } else {
      i64MulWideU(valA[i0] as number, valB[i0] as number, valA[i1] as number, valB[i1] as number);
    }
    valTag[i0] = VAL_I64;
    valA[i0] = I128_OUT[0] as number;
    valB[i0] = I128_OUT[1] as number;
    valTag[i1] = VAL_I64;
    valA[i1] = I128_OUT[2] as number;
    valB[i1] = I128_OUT[3] as number;
    return null;
  }

  return { kind: "trap", trap: "unreachable", detail: `unhandled 0xFC sub-opcode ${sub}` };
}

// ---------------------------------------------------------------------------
// 0xFD SIMD dispatcher (memory, const, shuffle, splat, lanes, and core SIMD)
// ---------------------------------------------------------------------------

function execPrefixFD(inst: WasmInstance, frame: CallFrame, insn: WasmInsn): TrapErr | null {
  const sub = insn.subOpcode;
  const valTag = inst.valTag;
  const valA = inst.valA;
  const valB = inst.valB;
  const valC = inst.valC;
  const valD = inst.valD;

  // 1. SIMD memory operations: 0..11, 84..93
  if ((sub >= 0 && sub <= 11) || (sub >= 84 && sub <= 93)) {
    const mem = inst.memories[0] as RuntimeMemory;
    const bytes = mem.bytes;
    const isMem64 = mem.isMemory64 === true;

    if (sub === 11) {
      // v128.store
      const vSlot = inst.sp - 1;
      const addrSlot = inst.sp - 2;
      const ea = effectiveAddr(
        isMem64,
        valA[addrSlot] as number,
        isMem64 ? (valB[addrSlot] as number) : 0,
        insn.immA,
        insn.immC,
        16,
        bytes.length,
      );
      if (ea < 0) {
        return { trap: "out-of-bounds-memory-access", detail: "v128.store out of bounds" };
      }
      writeU32Le(bytes, ea, valA[vSlot] as number);
      writeU32Le(bytes, ea + 4, valB[vSlot] as number);
      writeU32Le(bytes, ea + 8, valC[vSlot] as number);
      writeU32Le(bytes, ea + 12, valD[vSlot] as number);
      inst.sp = addrSlot;
      noteMemoryAccess(inst, 0, ea, 16, true, frame, insn);
      return null;
    }

    if (sub >= 88 && sub <= 91) {
      // v128.store{8,16,32,64}_lane
      const vSlot = inst.sp - 1;
      const addrSlot = inst.sp - 2;
      const lane = insn.paramArity;
      const width = sub === 88 ? 1 : sub === 89 ? 2 : sub === 90 ? 4 : 8;
      const ea = effectiveAddr(
        isMem64,
        valA[addrSlot] as number,
        isMem64 ? (valB[addrSlot] as number) : 0,
        insn.immA,
        insn.immC,
        width,
        bytes.length,
      );
      if (ea < 0) {
        return { trap: "out-of-bounds-memory-access", detail: "v128.store_lane out of bounds" };
      }
      loadVA(valA[vSlot] as number, valB[vSlot] as number, valC[vSlot] as number, valD[vSlot] as number);
      if (sub === 88) {
        bytes[ea] = VA_U8[lane] as number;
      } else if (sub === 89) {
        writeU16Le(bytes, ea, VA_U16[lane] as number);
      } else if (sub === 90) {
        writeU32Le(bytes, ea, VA_U32[lane] as number);
      } else {
        writeU32Le(bytes, ea, VA_U32[lane * 2] as number);
        writeU32Le(bytes, ea + 4, VA_U32[lane * 2 + 1] as number);
      }
      inst.sp = addrSlot;
      noteMemoryAccess(inst, 0, ea, width, true, frame, insn);
      return null;
    }

    if (sub >= 84 && sub <= 87) {
      // v128.load{8,16,32,64}_lane
      const vSlot = inst.sp - 1;
      const addrSlot = inst.sp - 2;
      const lane = insn.paramArity;
      const width = sub === 84 ? 1 : sub === 85 ? 2 : sub === 86 ? 4 : 8;
      const ea = effectiveAddr(
        isMem64,
        valA[addrSlot] as number,
        isMem64 ? (valB[addrSlot] as number) : 0,
        insn.immA,
        insn.immC,
        width,
        bytes.length,
      );
      if (ea < 0) {
        return { trap: "out-of-bounds-memory-access", detail: "v128.load_lane out of bounds" };
      }
      VR_U32[0] = valA[vSlot] as number;
      VR_U32[1] = valB[vSlot] as number;
      VR_U32[2] = valC[vSlot] as number;
      VR_U32[3] = valD[vSlot] as number;
      if (sub === 84) {
        VR_U8[lane] = bytes[ea] as number;
      } else if (sub === 85) {
        VR_U16[lane] = readU16Le(bytes, ea);
      } else if (sub === 86) {
        VR_U32[lane] = readU32Le(bytes, ea);
      } else {
        VR_U32[lane * 2] = readU32Le(bytes, ea);
        VR_U32[lane * 2 + 1] = readU32Le(bytes, ea + 4);
      }
      valTag[addrSlot] = VAL_V128;
      valA[addrSlot] = VR_U32[0] as number;
      valB[addrSlot] = VR_U32[1] as number;
      valC[addrSlot] = VR_U32[2] as number;
      valD[addrSlot] = VR_U32[3] as number;
      inst.sp = vSlot;
      noteMemoryAccess(inst, 0, ea, width, false, frame, insn);
      return null;
    }

    // Remaining SIMD loads (0..10, 92, 93)
    const sIdx = inst.sp - 1;
    let width = 16;
    if (sub === 7) width = 1;
    else if (sub === 8) width = 2;
    else if (sub === 9 || sub === 92) width = 4;
    else if ((sub >= 1 && sub <= 6) || sub === 10 || sub === 93) width = 8;
    const ea = effectiveAddr(
      isMem64,
      valA[sIdx] as number,
      isMem64 ? (valB[sIdx] as number) : 0,
      insn.immA,
      insn.immC,
      width,
      bytes.length,
    );
    if (ea < 0) {
      return { trap: "out-of-bounds-memory-access", detail: `v128.load(${sub}) out of bounds` };
    }

    if (sub === 0) {
      VR_U32[0] = readU32Le(bytes, ea);
      VR_U32[1] = readU32Le(bytes, ea + 4);
      VR_U32[2] = readU32Le(bytes, ea + 8);
      VR_U32[3] = readU32Le(bytes, ea + 12);
    } else if (sub === 1) {
      for (let i = 0; i < 8; i++) VR_I16[i] = ((bytes[ea + i] as number) << 24) >> 24;
    } else if (sub === 2) {
      for (let i = 0; i < 8; i++) VR_U16[i] = bytes[ea + i] as number;
    } else if (sub === 3) {
      for (let i = 0; i < 4; i++) VR_I32[i] = (readU16Le(bytes, ea + i * 2) << 16) >> 16;
    } else if (sub === 4) {
      for (let i = 0; i < 4; i++) VR_U32[i] = readU16Le(bytes, ea + i * 2);
    } else if (sub === 5) {
      const v0 = readU32Le(bytes, ea) | 0;
      const v1 = readU32Le(bytes, ea + 4) | 0;
      VR_U32[0] = v0 >>> 0;
      VR_U32[1] = (v0 >> 31) >>> 0;
      VR_U32[2] = v1 >>> 0;
      VR_U32[3] = (v1 >> 31) >>> 0;
    } else if (sub === 6) {
      VR_U32[0] = readU32Le(bytes, ea);
      VR_U32[1] = 0;
      VR_U32[2] = readU32Le(bytes, ea + 4);
      VR_U32[3] = 0;
    } else if (sub === 7) {
      const b = bytes[ea] as number;
      const w = (b | (b << 8) | (b << 16) | (b << 24)) >>> 0;
      VR_U32[0] = w;
      VR_U32[1] = w;
      VR_U32[2] = w;
      VR_U32[3] = w;
    } else if (sub === 8) {
      const h = readU16Le(bytes, ea);
      const w = (h | (h << 16)) >>> 0;
      VR_U32[0] = w;
      VR_U32[1] = w;
      VR_U32[2] = w;
      VR_U32[3] = w;
    } else if (sub === 9) {
      const w = readU32Le(bytes, ea);
      VR_U32[0] = w;
      VR_U32[1] = w;
      VR_U32[2] = w;
      VR_U32[3] = w;
    } else if (sub === 10) {
      const lo = readU32Le(bytes, ea);
      const hi = readU32Le(bytes, ea + 4);
      VR_U32[0] = lo;
      VR_U32[1] = hi;
      VR_U32[2] = lo;
      VR_U32[3] = hi;
    } else if (sub === 92) {
      VR_U32[0] = readU32Le(bytes, ea);
      VR_U32[1] = 0;
      VR_U32[2] = 0;
      VR_U32[3] = 0;
    } else if (sub === 93) {
      VR_U32[0] = readU32Le(bytes, ea);
      VR_U32[1] = readU32Le(bytes, ea + 4);
      VR_U32[2] = 0;
      VR_U32[3] = 0;
    }

    valTag[sIdx] = VAL_V128;
    valA[sIdx] = VR_U32[0] as number;
    valB[sIdx] = VR_U32[1] as number;
    valC[sIdx] = VR_U32[2] as number;
    valD[sIdx] = VR_U32[3] as number;
    noteMemoryAccess(inst, 0, ea, width, false, frame, insn);
    return null;
  }

  // 2. v128.const
  if (sub === 12) {
    const b16 = insn.bytes16 as Uint8Array;
    const w0 = readU32Le(b16, 0);
    const w1 = readU32Le(b16, 4);
    const w2 = readU32Le(b16, 8);
    const w3 = readU32Le(b16, 12);
    if (!pushVal(inst, VAL_V128, w0, w1, w2, w3)) {
      return { trap: "call-stack-exhausted", detail: "value stack exhausted" };
    }
    return null;
  }

  // 3. i8x16.shuffle
  if (sub === 13) {
    const bSlot = inst.sp - 1;
    const aSlot = inst.sp - 2;
    loadVA(valA[aSlot] as number, valB[aSlot] as number, valC[aSlot] as number, valD[aSlot] as number);
    loadVB(valA[bSlot] as number, valB[bSlot] as number, valC[bSlot] as number, valD[bSlot] as number);
    simdShuffle(insn.bytes16 as Uint8Array);
    valA[aSlot] = VR_U32[0] as number;
    valB[aSlot] = VR_U32[1] as number;
    valC[aSlot] = VR_U32[2] as number;
    valD[aSlot] = VR_U32[3] as number;
    inst.sp = bSlot;
    return null;
  }

  // 4. Splats (15..20)
  if (sub >= 15 && sub <= 20) {
    const sIdx = inst.sp - 1;
    const a = valA[sIdx] as number;
    const b = valB[sIdx] as number;
    valTag[sIdx] = VAL_V128;
    if (sub === 15) {
      const byte = a & 0xff;
      const w = (byte | (byte << 8) | (byte << 16) | (byte << 24)) >>> 0;
      valA[sIdx] = w;
      valB[sIdx] = w;
      valC[sIdx] = w;
      valD[sIdx] = w;
    } else if (sub === 16) {
      const h = a & 0xffff;
      const w = (h | (h << 16)) >>> 0;
      valA[sIdx] = w;
      valB[sIdx] = w;
      valC[sIdx] = w;
      valD[sIdx] = w;
    } else if (sub === 17 || sub === 19) {
      valA[sIdx] = a;
      valB[sIdx] = a;
      valC[sIdx] = a;
      valD[sIdx] = a;
    } else {
      valA[sIdx] = a;
      valB[sIdx] = b;
      valC[sIdx] = a;
      valD[sIdx] = b;
    }
    return null;
  }

  // 5. Extract / replace lane (21..34)
  if (sub >= 21 && sub <= 34) {
    const lane = insn.immA;
    if (
      sub === 21 ||
      sub === 22 ||
      sub === 24 ||
      sub === 25 ||
      sub === 27 ||
      sub === 29 ||
      sub === 31 ||
      sub === 33
    ) {
      // extract_lane
      const sIdx = inst.sp - 1;
      loadVA(valA[sIdx] as number, valB[sIdx] as number, valC[sIdx] as number, valD[sIdx] as number);
      if (sub === 21) {
        valTag[sIdx] = VAL_I32;
        valA[sIdx] = (VA_I8[lane] as number) >>> 0;
        valB[sIdx] = 0;
      } else if (sub === 22) {
        valTag[sIdx] = VAL_I32;
        valA[sIdx] = VA_U8[lane] as number;
        valB[sIdx] = 0;
      } else if (sub === 24) {
        valTag[sIdx] = VAL_I32;
        valA[sIdx] = (VA_I16[lane] as number) >>> 0;
        valB[sIdx] = 0;
      } else if (sub === 25) {
        valTag[sIdx] = VAL_I32;
        valA[sIdx] = VA_U16[lane] as number;
        valB[sIdx] = 0;
      } else if (sub === 27) {
        valTag[sIdx] = VAL_I32;
        valA[sIdx] = VA_U32[lane] as number;
        valB[sIdx] = 0;
      } else if (sub === 29) {
        valTag[sIdx] = VAL_I64;
        valA[sIdx] = VA_U32[lane * 2] as number;
        valB[sIdx] = VA_U32[lane * 2 + 1] as number;
      } else if (sub === 31) {
        valTag[sIdx] = VAL_F32;
        valA[sIdx] = VA_U32[lane] as number;
        valB[sIdx] = 0;
      } else {
        valTag[sIdx] = VAL_F64;
        valA[sIdx] = VA_U32[lane * 2] as number;
        valB[sIdx] = VA_U32[lane * 2 + 1] as number;
      }
      valC[sIdx] = 0;
      valD[sIdx] = 0;
      return null;
    }

    // replace_lane
    const scalarSlot = inst.sp - 1;
    const vecSlot = inst.sp - 2;
    VR_U32[0] = valA[vecSlot] as number;
    VR_U32[1] = valB[vecSlot] as number;
    VR_U32[2] = valC[vecSlot] as number;
    VR_U32[3] = valD[vecSlot] as number;
    const sA = valA[scalarSlot] as number;
    const sB = valB[scalarSlot] as number;
    if (sub === 23) VR_U8[lane] = sA & 0xff;
    else if (sub === 26) VR_U16[lane] = sA & 0xffff;
    else if (sub === 28 || sub === 32) VR_U32[lane] = sA;
    else {
      VR_U32[lane * 2] = sA;
      VR_U32[lane * 2 + 1] = sB;
    }
    valA[vecSlot] = VR_U32[0] as number;
    valB[vecSlot] = VR_U32[1] as number;
    valC[vecSlot] = VR_U32[2] as number;
    valD[vecSlot] = VR_U32[3] as number;
    inst.sp = scalarSlot;
    return null;
  }

  // 6. All remaining SIMD operations via `execSimdCoreOp`
  const arity = simdCoreArity(sub);
  let outSlot = 0;
  let shift = 0;
  if (arity === 1) {
    outSlot = inst.sp - 1;
    loadVA(valA[outSlot] as number, valB[outSlot] as number, valC[outSlot] as number, valD[outSlot] as number);
  } else if (arity === 2) {
    const bSlot = inst.sp - 1;
    outSlot = inst.sp - 2;
    loadVA(valA[outSlot] as number, valB[outSlot] as number, valC[outSlot] as number, valD[outSlot] as number);
    loadVB(valA[bSlot] as number, valB[bSlot] as number, valC[bSlot] as number, valD[bSlot] as number);
    inst.sp = bSlot;
  } else if (arity === 3) {
    const sSlot = inst.sp - 1;
    outSlot = inst.sp - 2;
    shift = valA[sSlot] as number;
    loadVA(valA[outSlot] as number, valB[outSlot] as number, valC[outSlot] as number, valD[outSlot] as number);
    inst.sp = sSlot;
  } else {
    const cSlot = inst.sp - 1;
    const bSlot = inst.sp - 2;
    outSlot = inst.sp - 3;
    loadVA(valA[outSlot] as number, valB[outSlot] as number, valC[outSlot] as number, valD[outSlot] as number);
    loadVB(valA[bSlot] as number, valB[bSlot] as number, valC[bSlot] as number, valD[bSlot] as number);
    loadVC(valA[cSlot] as number, valB[cSlot] as number, valC[cSlot] as number, valD[cSlot] as number);
    inst.sp = bSlot;
  }

  const resKind = execSimdCoreOp(sub, shift, inst.relaxedSimdMode);
  if (resKind < 0) {
    return { trap: "unreachable", detail: `unhandled SIMD sub-opcode ${sub}` };
  }
  if (resKind === 1) {
    valTag[outSlot] = VAL_I32;
    valA[outSlot] = VR_U32[0] as number;
    valB[outSlot] = 0;
    valC[outSlot] = 0;
    valD[outSlot] = 0;
  } else {
    valTag[outSlot] = VAL_V128;
    valA[outSlot] = VR_U32[0] as number;
    valB[outSlot] = VR_U32[1] as number;
    valC[outSlot] = VR_U32[2] as number;
    valD[outSlot] = VR_U32[3] as number;
  }
  return null;
}

type FeOutcome =
  | null
  | { kind: "trap"; trap: TrapKind; detail: string }
  | { kind: "stop"; reason: StopReason; detail: string };

const ATOMIC_SLOT_WIDTHS: readonly number[] = [4, 8, 1, 2, 1, 2, 4];

function checkAtomicAccess(
  mem: RuntimeMemory,
  addrLo: number,
  addrHi: number,
  offLo: number,
  offHi: number,
  width: number,
): { ok: true; ea: number } | { ok: false; trap: TrapKind; detail: string } {
  const mask = width - 1;
  if (mask !== 0 && (((addrLo & mask) + (offLo & mask)) & mask) !== 0) {
    return {
      ok: false,
      trap: "unaligned-atomic-access",
      detail: `unaligned ${String(width)}-byte atomic access`,
    };
  }
  const ea = effectiveAddr(mem.isMemory64 === true, addrLo, addrHi, offLo, offHi, width, mem.bytes.length);
  if (ea < 0) {
    return {
      ok: false,
      trap: "out-of-bounds-memory-access",
      detail: `atomic memory access out of bounds (width=${String(width)}, memBytes=${String(mem.bytes.length)})`,
    };
  }
  return { ok: true, ea };
}

function readAtomicLe(bytes: Uint8Array, ea: number, width: number, out: Uint32Array): void {
  if (width === 1) {
    out[0] = bytes[ea] as number;
    out[1] = 0;
  } else if (width === 2) {
    out[0] = readU16Le(bytes, ea);
    out[1] = 0;
  } else if (width === 4) {
    out[0] = readU32Le(bytes, ea);
    out[1] = 0;
  } else {
    out[0] = readU32Le(bytes, ea);
    out[1] = readU32Le(bytes, ea + 4);
  }
}

function writeAtomicLe(bytes: Uint8Array, ea: number, width: number, lo: number, hi: number): void {
  if (width === 1) {
    bytes[ea] = lo & 0xff;
  } else if (width === 2) {
    writeU16Le(bytes, ea, lo);
  } else if (width === 4) {
    writeU32Le(bytes, ea, lo);
  } else {
    writeU32Le(bytes, ea, lo);
    writeU32Le(bytes, ea + 4, hi);
  }
}

const ATOMIC_OLD_OUT = new Uint32Array(2);

function applySharedInterferenceStep(inst: WasmInstance): void {
  const st = inst.interference;
  if (st === null || inst.memories.length === 0) return;
  const mem = inst.memories[0] as RuntimeMemory;
  if (mem.isShared !== true || mem.bytes.length === 0) return;

  const r0 = nextInterfereU32(st);
  if (st.mutateBytes && (r0 & 3) === 0) {
    const idx = nextInterfereU32(st) % mem.bytes.length;
    const pick = nextInterfereU32(st);
    const kind = pick & 3;
    const val = kind === 0 ? 0x00 : kind === 1 ? 0xff : kind === 2 ? 0x01 : (pick >>> 8) & 0xff;
    mem.bytes[idx] = val;
  }
  if (st.growMemory && (r0 & 31) === 15 && mem.maxPages !== null) {
    const curPages = Math.floor(mem.bytes.length / WASM_PAGE_BYTES);
    const capPages = Math.floor(effectiveMemoryCap(inst.limits) / WASM_PAGE_BYTES);
    const limitPages =
      (mem.maxPagesHi ?? 0) > 0 || mem.maxPages > capPages ? capPages : mem.maxPages;
    if (curPages < limitPages) {
      try {
        const grown = new Uint8Array((curPages + 1) * WASM_PAGE_BYTES);
        grown.set(mem.bytes, 0);
        mem.bytes = grown;
      } catch {
        // Ignore allocation failure in sampled interference growth.
      }
    }
  }
}

function execPrefixFE(inst: WasmInstance, frame: CallFrame, insn: WasmInsn): FeOutcome {
  const sub = insn.subOpcode;
  if (sub === 0x03) {
    // atomic.fence: sequential-consistency barrier (no-op for Wasm relaxed happens-before)
    if (inst.onRaceEvent !== null) inst.onRaceEvent(0, 0, "atomic-fence");
    return null;
  }

  const mem = inst.memories[0];
  if (mem === undefined) {
    return { kind: "trap", trap: "out-of-bounds-memory-access", detail: "memory 0 is not declared" };
  }

  const valTag = inst.valTag;
  const valA = inst.valA;
  const valB = inst.valB;
  const valC = inst.valC;
  const valD = inst.valD;
  const offLo = insn.immA >>> 0;
  const offHi = insn.immC >>> 0;

  if (sub === 0x00) {
    // memory.atomic.notify: [addr, count: i32] -> [i32]
    const count = (valA[inst.sp - 1] as number) >>> 0;
    const addrLo = (valA[inst.sp - 2] as number) >>> 0;
    const addrHi = mem.isMemory64 === true ? ((valB[inst.sp - 2] as number) >>> 0) : 0;
    inst.sp -= 2;
    const acc = checkAtomicAccess(mem, addrLo, addrHi, offLo, offHi, 4);
    if (!acc.ok) return { kind: "trap", trap: acc.trap, detail: acc.detail };
    noteMemoryAccess(inst, 0, acc.ea, 4, false, frame, insn, true);
    let woken = 0;
    if (mem.isShared === true && inst.schedulerBridge !== null) {
      woken = inst.schedulerBridge.notifyWaiters(acc.ea, count);
    } else if (mem.isShared === true && inst.interference !== null && inst.interference.injectWaitNotify && count > 0) {
      const bound = count < 4 ? count + 1 : 4;
      woken = nextInterfereU32(inst.interference) % bound;
    }
    const out = inst.sp;
    inst.sp = out + 1;
    valTag[out] = VAL_I32;
    valA[out] = woken >>> 0;
    valB[out] = 0;
    valC[out] = 0;
    valD[out] = 0;
    return null;
  }

  if (sub === 0x01 || sub === 0x02) {
    // memory.atomic.wait32 / wait64: [addr, expected: i32|i64, timeout: i64] -> [i32]
    const width: 4 | 8 = sub === 0x01 ? 4 : 8;
    const timeoutLo = (valA[inst.sp - 1] as number) >>> 0;
    const timeoutHi = (valB[inst.sp - 1] as number) >>> 0;
    const expLo = (valA[inst.sp - 2] as number) >>> 0;
    const expHi = width === 8 ? ((valB[inst.sp - 2] as number) >>> 0) : 0;
    const addrLo = (valA[inst.sp - 3] as number) >>> 0;
    const addrHi = mem.isMemory64 === true ? ((valB[inst.sp - 3] as number) >>> 0) : 0;
    const acc = checkAtomicAccess(mem, addrLo, addrHi, offLo, offHi, width);
    if (!acc.ok) {
      inst.sp -= 3;
      return { kind: "trap", trap: acc.trap, detail: acc.detail };
    }
    if (mem.isShared !== true) {
      inst.sp -= 3;
      return {
        kind: "trap",
        trap: "atomic-wait-on-unshared-memory",
        detail: "atomic wait on non-shared memory",
      };
    }
    if (inst.schedulerBridge !== null && inst.schedulerBridge.mainThreadNoWait) {
      inst.sp -= 3;
      return {
        kind: "trap",
        trap: "atomic-wait-on-main-thread",
        detail: "blocking atomic wait is disallowed on the main thread (tid 0, [[CanBlock]] = false): declare the module worker-only or run waits on a worker thread",
      };
    }
    readAtomicLe(mem.bytes, acc.ea, width, ATOMIC_OLD_OUT);
    const curLo = ATOMIC_OLD_OUT[0] as number;
    const curHi = ATOMIC_OLD_OUT[1] as number;
    const equal = width === 4 ? curLo === expLo : curLo === expLo && curHi === expHi;
    let result = 1; // 1 = not-equal
    if (equal) {
      const isNegativeTimeout = (timeoutHi & 0x80000000) !== 0;
      if (inst.schedulerBridge !== null) {
        if (timeoutLo === 0 && timeoutHi === 0) {
          result = 2; // 2 = timed-out immediately
        } else {
          noteMemoryAccess(inst, 0, acc.ea, width, false, frame, insn, true);
          if (inst.onRaceEvent !== null) inst.onRaceEvent(acc.ea, width, "atomic-read");
          const waitErr = inst.schedulerBridge.enqueueWait(acc.ea, width, timeoutLo, timeoutHi);
          if (waitErr !== null) {
            inst.sp -= 3;
            return { kind: "trap", trap: "host-trap", detail: waitErr };
          }
          // Consume operands and advance PC past `wait`; scheduler pushes wake result (0 or 2) on resume.
          inst.sp -= 3;
          frame.pc += 1;
          return { kind: "stop", reason: "blocked-wait", detail: "worker blocked on atomic wait" };
        }
      } else if (inst.interference !== null && inst.interference.injectWaitNotify) {
        // Per WebAssembly Threads spec, a negative timeout (infinite wait) can never return 2 (timed-out).
        result = isNegativeTimeout ? 0 : (nextInterfereU32(inst.interference) & 1) === 0 ? 0 : 2;
      } else if (timeoutLo === 0 && timeoutHi === 0) {
        result = 2; // 2 = timed-out immediately
      } else if (isNegativeTimeout) {
        // Leave operands on the stack and PC unchanged so resuming after an external write works cleanly.
        return {
          kind: "stop",
          reason: "blocked-wait",
          detail: "atomic wait with negative timeout blocks indefinitely in single-thread mode",
        };
      } else {
        const budget = inst.limits.maxVirtualWaitNs !== undefined ? inst.limits.maxVirtualWaitNs : DEFAULT_MAX_VIRTUAL_WAIT_NS;
        if (budget >= 0) {
          const bLo = budget >>> 0;
          const bHi = Math.floor(budget / 0x100000000) >>> 0;
          const sumLo = (inst.virtualWaitNsLo >>> 0) + timeoutLo;
          const carry = sumLo >= 0x100000000 ? 1 : 0;
          const sumHi = (inst.virtualWaitNsHi >>> 0) + timeoutHi + carry;
          if (sumHi >= 0x100000000 || u64Gt(sumLo >>> 0, sumHi >>> 0, bLo, bHi)) {
            return {
              kind: "stop",
              reason: "timeout",
              detail: `atomic wait exceeded deterministic virtual wait budget (${String(budget)} ns)`,
            };
          }
          inst.virtualWaitNsLo = sumLo >>> 0;
          inst.virtualWaitNsHi = sumHi >>> 0;
        }
        result = 2; // 2 = timed-out within virtual budget
      }
    }
    noteMemoryAccess(inst, 0, acc.ea, width, false, frame, insn, true);
    if (inst.onRaceEvent !== null) inst.onRaceEvent(acc.ea, width, "atomic-read");
    const out = inst.sp - 3;
    inst.sp = out + 1;
    valTag[out] = VAL_I32;
    valA[out] = result >>> 0;
    valB[out] = 0;
    valC[out] = 0;
    valD[out] = 0;
    return null;
  }

  if (sub >= 0x10 && sub <= 0x16) {
    // Atomic loads: [addr] -> [i32 | i64]
    const slot = sub - 0x10;
    const width = ATOMIC_SLOT_WIDTHS[slot] as number;
    const isI64 = slot === 1 || slot >= 4;
    const addrLo = (valA[inst.sp - 1] as number) >>> 0;
    const addrHi = mem.isMemory64 === true ? ((valB[inst.sp - 1] as number) >>> 0) : 0;
    inst.sp -= 1;
    const acc = checkAtomicAccess(mem, addrLo, addrHi, offLo, offHi, width);
    if (!acc.ok) return { kind: "trap", trap: acc.trap, detail: acc.detail };
    noteMemoryAccess(inst, 0, acc.ea, width, false, frame, insn, true);
    if (inst.onRaceEvent !== null) inst.onRaceEvent(acc.ea, width, "atomic-read");
    readAtomicLe(mem.bytes, acc.ea, width, ATOMIC_OLD_OUT);
    const out = inst.sp;
    inst.sp = out + 1;
    valTag[out] = isI64 ? VAL_I64 : VAL_I32;
    valA[out] = ATOMIC_OLD_OUT[0] as number;
    valB[out] = isI64 ? (ATOMIC_OLD_OUT[1] as number) : 0;
    valC[out] = 0;
    valD[out] = 0;
    return null;
  }

  if (sub >= 0x17 && sub <= 0x1d) {
    // Atomic stores: [addr, val] -> []
    const slot = sub - 0x17;
    const width = ATOMIC_SLOT_WIDTHS[slot] as number;
    const vLo = (valA[inst.sp - 1] as number) >>> 0;
    const vHi = width === 8 ? ((valB[inst.sp - 1] as number) >>> 0) : 0;
    const addrLo = (valA[inst.sp - 2] as number) >>> 0;
    const addrHi = mem.isMemory64 === true ? ((valB[inst.sp - 2] as number) >>> 0) : 0;
    inst.sp -= 2;
    const acc = checkAtomicAccess(mem, addrLo, addrHi, offLo, offHi, width);
    if (!acc.ok) return { kind: "trap", trap: acc.trap, detail: acc.detail };
    writeAtomicLe(mem.bytes, acc.ea, width, vLo, vHi);
    noteMemoryAccess(inst, 0, acc.ea, width, true, frame, insn, true);
    if (inst.onRaceEvent !== null) inst.onRaceEvent(acc.ea, width, "atomic-write");
    return null;
  }

  if (sub >= 0x1e && sub <= 0x47) {
    // Atomic RMW (add=0, sub=1, and=2, or=3, xor=4, xchg=5): [addr, arg] -> [old]
    const rel = sub - 0x1e;
    const rmwOp = Math.floor(rel / 7);
    const slot = rel % 7;
    const width = ATOMIC_SLOT_WIDTHS[slot] as number;
    const isI64 = slot === 1 || slot >= 4;
    const argLo = (valA[inst.sp - 1] as number) >>> 0;
    const argHi = width === 8 ? ((valB[inst.sp - 1] as number) >>> 0) : 0;
    const addrLo = (valA[inst.sp - 2] as number) >>> 0;
    const addrHi = mem.isMemory64 === true ? ((valB[inst.sp - 2] as number) >>> 0) : 0;
    inst.sp -= 2;
    const acc = checkAtomicAccess(mem, addrLo, addrHi, offLo, offHi, width);
    if (!acc.ok) return { kind: "trap", trap: acc.trap, detail: acc.detail };
    readAtomicLe(mem.bytes, acc.ea, width, ATOMIC_OLD_OUT);
    const oldLo = ATOMIC_OLD_OUT[0] as number;
    const oldHi = ATOMIC_OLD_OUT[1] as number;
    let newLo = 0;
    let newHi = 0;
    if (width === 8) {
      if (rmwOp === 0) {
        i64Add(oldLo, oldHi, argLo, argHi);
        newLo = I64_OUT[0] as number;
        newHi = I64_OUT[1] as number;
      } else if (rmwOp === 1) {
        i64Sub(oldLo, oldHi, argLo, argHi);
        newLo = I64_OUT[0] as number;
        newHi = I64_OUT[1] as number;
      } else if (rmwOp === 2) {
        newLo = (oldLo & argLo) >>> 0;
        newHi = (oldHi & argHi) >>> 0;
      } else if (rmwOp === 3) {
        newLo = (oldLo | argLo) >>> 0;
        newHi = (oldHi | argHi) >>> 0;
      } else if (rmwOp === 4) {
        newLo = (oldLo ^ argLo) >>> 0;
        newHi = (oldHi ^ argHi) >>> 0;
      } else {
        newLo = argLo;
        newHi = argHi;
      }
    } else {
      const mask = width === 1 ? 0xff : width === 2 ? 0xffff : 0xffffffff;
      if (rmwOp === 0) newLo = ((oldLo + argLo) & mask) >>> 0;
      else if (rmwOp === 1) newLo = ((oldLo - argLo) & mask) >>> 0;
      else if (rmwOp === 2) newLo = ((oldLo & argLo) & mask) >>> 0;
      else if (rmwOp === 3) newLo = ((oldLo | argLo) & mask) >>> 0;
      else if (rmwOp === 4) newLo = ((oldLo ^ argLo) & mask) >>> 0;
      else newLo = (argLo & mask) >>> 0;
    }
    writeAtomicLe(mem.bytes, acc.ea, width, newLo, newHi);
    noteMemoryAccess(inst, 0, acc.ea, width, false, frame, insn, true);
    noteMemoryAccess(inst, 0, acc.ea, width, true, frame, insn, true);
    if (inst.onRaceEvent !== null) inst.onRaceEvent(acc.ea, width, "atomic-rmw");
    const out = inst.sp;
    inst.sp = out + 1;
    valTag[out] = isI64 ? VAL_I64 : VAL_I32;
    valA[out] = oldLo;
    valB[out] = isI64 ? oldHi : 0;
    valC[out] = 0;
    valD[out] = 0;
    return null;
  }

  if (sub >= 0x48 && sub <= 0x4e) {
    // Atomic cmpxchg: [addr, expected, replacement] -> [old]
    const slot = sub - 0x48;
    const width = ATOMIC_SLOT_WIDTHS[slot] as number;
    const isI64 = slot === 1 || slot >= 4;
    const repLo = (valA[inst.sp - 1] as number) >>> 0;
    const repHi = width === 8 ? ((valB[inst.sp - 1] as number) >>> 0) : 0;
    const expLo = (valA[inst.sp - 2] as number) >>> 0;
    const expHi = width === 8 ? ((valB[inst.sp - 2] as number) >>> 0) : 0;
    const addrLo = (valA[inst.sp - 3] as number) >>> 0;
    const addrHi = mem.isMemory64 === true ? ((valB[inst.sp - 3] as number) >>> 0) : 0;
    inst.sp -= 3;
    const acc = checkAtomicAccess(mem, addrLo, addrHi, offLo, offHi, width);
    if (!acc.ok) return { kind: "trap", trap: acc.trap, detail: acc.detail };
    readAtomicLe(mem.bytes, acc.ea, width, ATOMIC_OLD_OUT);
    const oldLo = ATOMIC_OLD_OUT[0] as number;
    const oldHi = ATOMIC_OLD_OUT[1] as number;
    const mask = width === 1 ? 0xff : width === 2 ? 0xffff : 0xffffffff;
    const matched = width === 8 ? oldLo === expLo && oldHi === expHi : oldLo === ((expLo & mask) >>> 0);
    noteMemoryAccess(inst, 0, acc.ea, width, false, frame, insn, true);
    if (matched) {
      writeAtomicLe(mem.bytes, acc.ea, width, repLo, repHi);
      noteMemoryAccess(inst, 0, acc.ea, width, true, frame, insn, true);
      if (inst.onRaceEvent !== null) inst.onRaceEvent(acc.ea, width, "atomic-cas-ok");
    } else {
      // Failed CAS is strictly read-only for conflict lint & release/acquire!
      if (inst.onRaceEvent !== null) inst.onRaceEvent(acc.ea, width, "atomic-cas-fail");
    }
    const out = inst.sp;
    inst.sp = out + 1;
    valTag[out] = isI64 ? VAL_I64 : VAL_I32;
    valA[out] = oldLo;
    valB[out] = isI64 ? oldHi : 0;
    valC[out] = 0;
    valD[out] = 0;
    return null;
  }

  return { kind: "trap", trap: "unreachable", detail: `unhandled 0xfe sub-opcode ${String(sub)}` };
}

/**
 * Push the `i32` wake result (`0` = woken by notify, `2` = timed-out) onto a worker instance
 * that blocked in `execPrefixFE` via `schedulerBridge.enqueueWait`.
 */
export function completeBlockedWait(inst: WasmInstance, wakeResult: 0 | 2): void {
  const out = inst.sp;
  inst.sp = out + 1;
  inst.valTag[out] = VAL_I32;
  inst.valA[out] = wakeResult >>> 0;
  inst.valB[out] = 0;
  inst.valC[out] = 0;
  inst.valD[out] = 0;
}

// Keep unused reference-type constant referenced if callers inspect it from engine.
export const ENGINE_REF_TYPES: readonly number[] = [VAL_FUNCREF, VAL_EXTERNREF];
