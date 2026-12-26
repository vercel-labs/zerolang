/**
 * Core runtime value and stepping types for the zerolang WebAssembly (wasm32 Core + SIMD)
 * stepping interpreter.
 *
 * Shared module structure types (`WasmValType`, `WasmFuncType`, `WasmLimits`, `WasmImport`,
 * `WasmExport`, `WasmProfile`, `WASM_PAGE_BYTES`) come from `../types.ts`. Runtime values
 * use compact numeric tags and plain 32-bit integers/typed arrays (no BigInt, no DataView)
 * so Node and `scriptc --strict` compile cleanly and agree bit-for-bit on every i64, f32,
 * f64, NaN payload, and v128 lane.
 */
import {
  WASM_PAGE_BYTES,
  valTypeFromCode,
  type RelaxedSimdMode,
  type WasmFeatureSet,
  type WasmImportKind,
  type WasmProfile,
} from "../types.ts";

export { WASM_PAGE_BYTES };

/** Compact numeric tag matching WebAssembly binary value type encodings. */
export const VAL_I32: number = 0x7f;
export const VAL_I64: number = 0x7e;
export const VAL_F32: number = 0x7d;
export const VAL_F64: number = 0x7c;
export const VAL_V128: number = 0x7b;
export const VAL_FUNCREF: number = 0x70;
export const VAL_EXTERNREF: number = 0x6f;

export type ValType =
  | typeof VAL_I32
  | typeof VAL_I64
  | typeof VAL_F32
  | typeof VAL_F64
  | typeof VAL_V128
  | typeof VAL_FUNCREF
  | typeof VAL_EXTERNREF;

/**
 * Public value exchanged at call boundaries, host imports, and debugger inspection.
 *
 * - `i32`: `a` holds the unsigned 32-bit pattern (`a | 0` for signed).
 * - `i64`: `a` = low 32 bits (u32), `b` = high 32 bits (u32).
 * - `f32`: `a` = exact IEEE-754 binary32 bit pattern (u32), preserving NaN payloads.
 * - `f64`: `a` = low 32 bits (u32), `b` = high 32 bits (u32), preserving NaN payloads.
 * - `v128`: `a`, `b`, `c`, `d` = four little-endian u32 words (128 bits total).
 * - `funcref` / `externref`: `b === 0` means null; `b === 1` means non-null handle `a`.
 */
export type WasmValue = {
  tag: number;
  a: number;
  b: number;
  c: number;
  d: number;
};

export function i32Val(n: number): WasmValue {
  return { tag: VAL_I32, a: n >>> 0, b: 0, c: 0, d: 0 };
}

export function i64Val(lo: number, hi: number): WasmValue {
  return { tag: VAL_I64, a: lo >>> 0, b: hi >>> 0, c: 0, d: 0 };
}

export function f32BitsVal(bits: number): WasmValue {
  return { tag: VAL_F32, a: bits >>> 0, b: 0, c: 0, d: 0 };
}

export function f64BitsVal(lo: number, hi: number): WasmValue {
  return { tag: VAL_F64, a: lo >>> 0, b: hi >>> 0, c: 0, d: 0 };
}

export function v128Val(w0: number, w1: number, w2: number, w3: number): WasmValue {
  return { tag: VAL_V128, a: w0 >>> 0, b: w1 >>> 0, c: w2 >>> 0, d: w3 >>> 0 };
}

export function funcRefVal(funcIndex: number | null): WasmValue {
  if (funcIndex === null) {
    return { tag: VAL_FUNCREF, a: 0, b: 0, c: 0, d: 0 };
  }
  return { tag: VAL_FUNCREF, a: funcIndex >>> 0, b: 1, c: 0, d: 0 };
}

export function externRefVal(handle: number | null): WasmValue {
  if (handle === null) {
    return { tag: VAL_EXTERNREF, a: 0, b: 0, c: 0, d: 0 };
  }
  return { tag: VAL_EXTERNREF, a: handle >>> 0, b: 1, c: 0, d: 0 };
}

export function defaultVal(tag: number): WasmValue {
  return { tag, a: 0, b: 0, c: 0, d: 0 };
}

export function valTypeName(tag: number): string {
  const name = valTypeFromCode(tag);
  return name !== null ? name : "unknown";
}

export type TrapKind =
  | "unreachable"
  | "integer-divide-by-zero"
  | "integer-overflow"
  | "invalid-conversion-to-integer"
  | "out-of-bounds-memory-access"
  | "out-of-bounds-table-access"
  | "undefined-element"
  | "indirect-call-type-mismatch"
  | "call-stack-exhausted"
  | "uninitialized-element"
  | "unaligned-atomic-access"
  | "atomic-wait-on-unshared-memory"
  | "atomic-wait-on-main-thread"
  | "host-trap";

export type StopReason =
  | "out-of-fuel"
  | "timeout"
  | "blocked-wait"
  | "breakpoint"
  | "watchpoint";

export type WatchKind = "read" | "write" | "read-write";

export type BreakpointSpec = {
  id: number;
  /** Module-absolute byte offset, or -1 to match by `(funcIndex, pc)`. */
  byteOffset: number;
  /** Function index when `byteOffset === -1`. */
  funcIndex: number;
  /** Instruction index inside `funcIndex` when `byteOffset === -1`. */
  pc: number;
  enabled: boolean;
};

export type BreakpointHit = {
  id: number;
  funcIndex: number;
  pc: number;
  byteOffset: number;
  stepIndex: number;
};

export type WatchpointSpec = {
  id: number;
  memIndex: number;
  addr: number;
  len: number;
  kind: WatchKind;
  enabled: boolean;
};

export type WatchpointHit = {
  id: number;
  kind: "read" | "write";
  memIndex: number;
  addr: number;
  len: number;
  funcIndex: number;
  pc: number;
  byteOffset: number;
  stepIndex: number;
};

export type StepTraceEvent = {
  stepIndex: number;
  funcIndex: number;
  pc: number;
  byteOffset: number;
  opcode: number;
  subOpcode: number;
  callDepth: number;
  stackDepth: number;
  fuelConsumed: number;
};

export type CallEvent = {
  callerFunc: number;
  calleeFunc: number;
  callDepth: number;
  byteOffset: number;
  isHost: boolean;
  stepIndex: number;
  /** Emitted only on tail transfers (`return_call` / `return_call_indirect`). */
  tail?: true;
};

export type ReturnEvent = {
  funcIndex: number;
  callDepth: number;
  fuelConsumed: number;
  stepIndex: number;
};

export type MemoryAccessEvent = {
  memIndex: number;
  addr: number;
  len: number;
  isWrite: boolean;
  funcIndex: number;
  pc: number;
  byteOffset: number;
  stepIndex: number;
};

export type BranchEvent = {
  funcIndex: number;
  pc: number;
  byteOffset: number;
  opcode: number;
  /** Executed branch arm index (0=fallthrough/else/false, 1=taken/then/true, 0..N for br_table). */
  arm: number;
};

/**
 * Optional hooks invoked by the stepping loop for trace, profiling, coverage, and
 * external debuggers. Leave null or fields null for zero-overhead execution.
 */
export type DebugHooks = {
  onStep: ((ev: StepTraceEvent) => void) | null;
  onCall: ((ev: CallEvent) => void) | null;
  onReturn: ((ev: ReturnEvent) => void) | null;
  onMemoryAccess: ((ev: MemoryAccessEvent) => void) | null;
  onBranch?: ((ev: BranchEvent) => void) | null;
};

export type RuntimeLimits = {
  /** Maximum instructions before stopping with `"out-of-fuel"`. -1 means unlimited. */
  fuel: number;
  /** Maximum wall-clock milliseconds before stopping with `"timeout"`. -1 means unlimited. */
  timeoutMs: number;
  /** Maximum linear memory size in bytes across any single memory. */
  maxMemoryBytes: number;
  /** Maximum WebAssembly call-frame depth before trapping with `"call-stack-exhausted"`. */
  maxCallDepth: number;
  /** Maximum operand stack slots. */
  maxValueStack: number;
  /** Maximum elements allowed in a single table. */
  maxTableElements: number;
  /** Deterministic virtual wait budget (in nanoseconds) for finite single-thread atomic waits. */
  maxVirtualWaitNs?: number;
};

export const WASM_MAX_PAGES: number = 65536;

/** Hard upper bound on interpreter linear memory allocation (4 GiB = 65,536 pages). */
export const WASM_HARD_MAX_MEMORY_BYTES: number = 4 * 1024 * 1024 * 1024;

export const DEFAULT_MAX_VIRTUAL_WAIT_NS: number = 1_000_000_000;

export const DEFAULT_LIMITS: RuntimeLimits = {
  fuel: 10_000_000,
  timeoutMs: 5_000,
  maxMemoryBytes: 64 * 1024 * 1024,
  maxCallDepth: 1024,
  maxValueStack: 65536,
  maxTableElements: 65536,
  maxVirtualWaitNs: DEFAULT_MAX_VIRTUAL_WAIT_NS,
};

/** Derive interpreter runtime limits from a wave-0 `WasmProfile` specification. */
export function limitsFromProfile(
  profile: WasmProfile,
  fuel: number = DEFAULT_LIMITS.fuel,
  timeoutMs: number = DEFAULT_LIMITS.timeoutMs,
): RuntimeLimits {
  const maxMemoryBytes =
    profile.memory.addressType === "i64"
      ? DEFAULT_LIMITS.maxMemoryBytes
      : profile.memory.maxPages * WASM_PAGE_BYTES;
  return {
    fuel,
    timeoutMs,
    maxMemoryBytes,
    maxCallDepth: profile.maxCallDepth,
    maxValueStack: profile.maxStackDepth,
    maxTableElements: DEFAULT_LIMITS.maxTableElements,
  };
}

export type HostMeterResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: "out-of-fuel" | "timeout"; readonly detail: string };

export type HostCallMeter = (units: number, opName: string) => HostMeterResult;

export type HostFuncResult =
  | { ok: true; values: WasmValue[] }
  | { ok: false; trap: TrapKind; stop?: undefined; detail: string }
  | { ok: false; stop: "out-of-fuel" | "timeout"; trap?: undefined; detail: string };

export type HostFunc = {
  params: number[];
  results: number[];
  call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter) => HostFuncResult;
};

export type HostMemory = {
  bytes: Uint8Array;
  maxPages: number | null;
  /** High 32 bits of `maxPages` for memory64 when `maxPages !== null` (defaults to 0). */
  maxPagesHi?: number | null;
  /** True for 64-bit Memory64 linear memory (defaults to false). */
  isMemory64?: boolean;
  /** True for shared linear memory (`0x03` / `0x07`, defaults to false). */
  isShared?: boolean;
};

/**
 * Deterministic seeded shared-memory interference injector for complementary sampled
 * testing of concurrent byte mutations, shared memory growth, and legal wait/notify outcomes.
 */
export type InterferenceOptions = {
  /** Non-zero 32-bit PRNG seed (0 is mapped to 0x9e3779b9). */
  seed: number;
  /** Mutate shared memory bytes between steps (defaults to true). */
  mutateBytes?: boolean;
  /** Inject legal `wait` (`0|2`) and `notify` (`0..count`) return outcomes (defaults to true). */
  injectWaitNotify?: boolean;
  /** Optionally start shared memory larger than `min` and grow up to `max` (defaults to true). */
  growMemory?: boolean;
};

export type HostGlobal = {
  type: number;
  mutable: boolean;
  value: WasmValue;
};

export type HostTable = {
  elemType: number;
  max: number | null;
  elements: WasmValue[];
};

export type ImportEntry = {
  module: string;
  name: string;
  kind: WasmImportKind;
  func: HostFunc | null;
  memory: HostMemory | null;
  global: HostGlobal | null;
  table: HostTable | null;
};

export type RaceAccessKind =
  | "plain-read"
  | "plain-write"
  | "atomic-read"
  | "atomic-write"
  | "atomic-rmw"
  | "atomic-cas-ok"
  | "atomic-cas-fail"
  | "atomic-fence";

export type SchedulerWaitBridge = {
  mainThreadNoWait: boolean;
  notifyWaiters: (ea: number, count: number) => number;
  enqueueWait: (ea: number, width: 4 | 8, timeoutLo: number, timeoutHi: number) => string | null;
};

export type InstantiateOptions = {
  limits: Partial<RuntimeLimits> | null;
  imports: ImportEntry[] | null;
  hooks: DebugHooks | null;
  interference?: InterferenceOptions | null;
  /** Opt-in WebAssembly extension authorizations (default empty). */
  features?: WasmFeatureSet;
  /** Nondeterminism parameter tuple for opt-in Relaxed SIMD (`0xfd 0x100..0x113`). */
  relaxedSimdMode?: Partial<RelaxedSimdMode> | null;
  /** When true, do not synchronously execute `mod.startFunc` inside `instantiateModule` (used by `WasmScheduler`). */
  deferStart?: boolean;
};

export type StepResult =
  | {
      status: "stepped";
      funcIndex: number;
      pc: number;
      byteOffset: number;
      opcode: number;
      subOpcode: number;
      fuelConsumed: number;
      steps: number;
    }
  | {
      status: "returned";
      values: WasmValue[];
      fuelConsumed: number;
      steps: number;
      wallMs: number;
    }
  | {
      status: "trapped";
      trap: TrapKind;
      detail: string;
      funcIndex: number;
      pc: number;
      byteOffset: number;
      fuelConsumed: number;
      steps: number;
      wallMs: number;
    }
  | {
      status: "stopped";
      reason: StopReason;
      detail: string;
      funcIndex: number;
      pc: number;
      byteOffset: number;
      fuelConsumed: number;
      steps: number;
      wallMs: number;
      breakpointHit: BreakpointHit | null;
      watchpointHit: WatchpointHit | null;
    };

export type FrameSnapshot = {
  funcIndex: number;
  pc: number;
  byteOffset: number;
  localCount: number;
};

export type StateSnapshot = {
  running: boolean;
  funcIndex: number;
  pc: number;
  byteOffset: number;
  callDepth: number;
  stackDepth: number;
  fuelConsumed: number;
  fuelRemaining: number;
  steps: number;
  memoryBytes: number[];
  stackTop: WasmValue[];
  locals: WasmValue[];
  frames: FrameSnapshot[];
};

/** Format an unsigned 32-bit integer as 8-digit lowercase hex. */
export function hex32(n: number): string {
  const s = (n >>> 0).toString(16);
  if (s.length >= 8) return s;
  return "00000000".slice(0, 8 - s.length) + s;
}

/** Format a 64-bit `(lo, hi)` pair as 16-digit lowercase hex. */
export function hex64(lo: number, hi: number): string {
  return hex32(hi) + hex32(lo);
}

/** Format a 128-bit `(w0, w1, w2, w3)` vector as 32-digit lowercase hex (byte 0..15 LE). */
export function hex128Bytes(w0: number, w1: number, w2: number, w3: number): string {
  const words = [w0 >>> 0, w1 >>> 0, w2 >>> 0, w3 >>> 0];
  let out = "";
  for (let i = 0; i < 4; i++) {
    const w = words[i] as number;
    for (let b = 0; b < 4; b++) {
      const byte = (w >>> (b * 8)) & 0xff;
      const h = byte.toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
  }
  return out;
}
