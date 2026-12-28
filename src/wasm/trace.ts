/**
 * `zero trace`: WebAssembly (`.wasm`) stepping execution trace on the zerolang TypeScript
 * interpreter (`src/wasm/interp/`).
 *
 * Executes a `.wasm` binary module inside the built-in stepping interpreter with fuel,
 * wall-clock timeout, call-depth, and linear-memory caps, recording per-instruction step
 * events (with decoded mnemonics, raw bytes, stack/call depths, and optional hex source line
 * mapping), call/return events, memory-access events, breakpoint and watchpoint hits,
 * return values, and final VM state snapshots.
 *
 * Nothing in this module links an external WebAssembly engine or modifies the `.wasm` bytes.
 */
import { asArr, asObj, asString, objGet, parseJson } from "../catalog/json.ts";
import { sourceForOffset, type SourceContext } from "../host/source-json.ts";
import type { ByteSourceMap } from "../verify/source-map.ts";
import { decodeWasmInstructions } from "./decode.ts";
import { checkWasmSourceImage } from "./source.ts";
import { normalizeWasmFeatures, type WasmFeatureSet } from "./types.ts";
import type { WasiCapabilityGrant } from "./wasi.ts";
import {
  DEFAULT_LIMITS,
  F64_OUT,
  I64_OUT,
  VAL_EXTERNREF,
  VAL_F32,
  VAL_F64,
  VAL_FUNCREF,
  VAL_I32,
  VAL_I64,
  VAL_V128,
  WASM_HARD_MAX_MEMORY_BYTES,
  WASM_PAGE_BYTES,
  WasiPreview1Host,
  addBreakpointAtOffset,
  addBreakpointAtPc,
  addWatchpoint,
  buildWasiPreview1Imports,
  decodeWasmModule,
  externRefVal,
  f32BitsVal,
  f64BitsVal,
  funcRefVal,
  hex128Bytes,
  hex32,
  hex64,
  i32Val,
  i64ToDecimal,
  i64Val,
  inspectState,
  instantiateModule,
  numToF32Bits,
  numToF64Bits,
  parseI64Text,
  prepareCall,
  readMemory,
  run,
  runCooperativeThreads,
  v128Val,
  valTypeName,
  type BreakpointHit,
  type CallEvent,
  type DebugHooks,
  type FrameSnapshot,
  type HostMemory,
  type ImportEntry,
  type MemoryAccessEvent,
  type RaceLintReport,
  type ReturnEvent,
  type RuntimeLimits,
  type SchedulePolicy,
  type SchedulerStatus,
  type StepTraceEvent,
  type ThreadPlanEntry,
  type TrapKind,
  type VirtualClock96,
  type WasiRunSummary,
  type WatchKind,
  type WatchpointHit,
  type WasmModule,
  type WasmValue,
} from "./interp/index.ts";

export const DEFAULT_TRACE_MAX_STEPS = 1024;
export const MAX_TRACE_MAX_STEPS = 65536;
export const DEFAULT_TRACE_STACK_TOP = 16;
/** Hard cap on aggregate serialized trace payload bytes to prevent DoS from large repeated instructions. */
export const DEFAULT_MAX_TRACE_BYTES = 2 * 1024 * 1024;
/** Maximum inline byte count echoed on each step record; larger instructions are stored once in `instructionBytes`. */
const MAX_INLINE_STEP_HEX_CHARS = 71; // 24 bytes ("xx xx ... xx")

export type SerializedWasmValue = {
  type: string;
  hex: string;
  dec: string;
};

export type WasmTraceStep = {
  stepIndex: number;
  funcIndex: number;
  pc: number;
  byteOffset: number;
  opcode: number;
  subOpcode: number;
  mnemonic: string;
  bytesHex: string;
  callDepth: number;
  stackDepth: number;
  fuelConsumed: number;
  source: SourceContext | null;
};

export type WasmTraceMemoryWrite = {
  offset: number;
  bytes: readonly number[];
};

export type WasmTraceWatchSpec = {
  addr: number;
  len: number;
  kind: WatchKind;
};

export type WasmTracePcBreak = {
  funcIndex: number;
  pc: number;
};

export type WasmTraceOptions = {
  exportName?: string | null;
  args?: readonly WasmValue[];
  stdinBytes?: readonly number[] | null;
  memoryWrites?: readonly WasmTraceMemoryWrite[];
  sourceMap?: ByteSourceMap | null;
  features?: WasmFeatureSet;
  maxSteps?: number;
  /** Maximum aggregate serialized bytes across trace entries and deduplicated instruction bytes. */
  maxTraceBytes?: number;
  fuel?: number;
  timeoutMs?: number;
  maxMemoryBytes?: number;
  maxCallDepth?: number;
  breakOffsets?: readonly number[];
  breakPcs?: readonly WasmTracePcBreak[];
  watchpoints?: readonly WasmTraceWatchSpec[];
  memDump?: { offset: number; len: number } | null;
  recordMemoryEvents?: boolean;
  stackTop?: number;
  argv?: readonly string[];
  fixtureDir?: string | null;
  outputDir?: string | null;
  wasiGrants?: readonly WasiCapabilityGrant[];
  allowRuntimeWasi?: boolean;
  wasiTestSeed?: number | null;
  wasiClockStartNs?: bigint | null;
  stdoutCap?: number;
  stderrCap?: number;
};

export type WasmStateReport = {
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
  stackTop: SerializedWasmValue[];
  locals: SerializedWasmValue[];
  frames: FrameSnapshot[];
};

export type WasmTraceReport = {
  ok: boolean;
  code: string;
  status: string;
  exportName: string | null;
  values: SerializedWasmValue[];
  trap: TrapKind | null;
  reason: string | null;
  detail: string | null;
  funcIndex: number | null;
  pc: number | null;
  byteOffset: number | null;
  source: SourceContext | null;
  steps: number;
  fuelConsumed: number;
  limits: {
    fuel: number;
    timeoutMs: number;
    maxMemoryBytes: number;
    maxCallDepth: number;
    maxSteps: number;
  };
  traceCount: number;
  traceTruncated: boolean;
  /** Deduplicated full hex encodings for instructions larger than the inline cap. */
  instructionBytes: { byteOffset: number; bytesHex: string }[];
  trace: WasmTraceStep[];
  calls: CallEvent[];
  returns: ReturnEvent[];
  memoryAccesses: MemoryAccessEvent[];
  breakpointHit: BreakpointHit | null;
  watchpointHit: WatchpointHit | null;
  memDumpHex: string | null;
  state: WasmStateReport | null;
  /** Present only when the module imports `wasi_snapshot_preview1`. */
  wasi?: WasiRunSummary;
};

export function serializeWasmValue(v: WasmValue): SerializedWasmValue {
  if (v.tag === VAL_I32) {
    return { type: "i32", hex: "0x" + hex32(v.a), dec: (v.a | 0).toString(10) };
  }
  if (v.tag === VAL_I64) {
    return { type: "i64", hex: "0x" + hex64(v.a, v.b), dec: i64ToDecimal(v.a, v.b) };
  }
  if (v.tag === VAL_F32) {
    return { type: "f32", hex: "0x" + hex32(v.a), dec: "" };
  }
  if (v.tag === VAL_F64) {
    return { type: "f64", hex: "0x" + hex64(v.a, v.b), dec: "" };
  }
  if (v.tag === VAL_V128) {
    return { type: "v128", hex: "0x" + hex128Bytes(v.a, v.b, v.c, v.d), dec: "" };
  }
  if (v.tag === VAL_FUNCREF) {
    return {
      type: "funcref",
      hex: v.b === 0 ? "null" : "0x" + hex32(v.a),
      dec: v.b === 0 ? "null" : v.a.toString(10),
    };
  }
  if (v.tag === VAL_EXTERNREF) {
    return {
      type: "externref",
      hex: v.b === 0 ? "null" : "0x" + hex32(v.a),
      dec: v.b === 0 ? "null" : v.a.toString(10),
    };
  }
  return { type: valTypeName(v.tag), hex: "0x0", dec: "0" };
}

function parseHexU32(text: string): number | null {
  const s = text.startsWith("0x") || text.startsWith("0X") ? text.slice(2) : text;
  if (s.length === 0 || s.length > 8) return null;
  let val = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    let d = -1;
    if (ch >= 48 && ch <= 57) d = ch - 48;
    else if (ch >= 97 && ch <= 102) d = ch - 87;
    else if (ch >= 65 && ch <= 70) d = ch - 55;
    else return null;
    val = ((val << 4) | d) >>> 0;
  }
  return val >>> 0;
}

/** Parses one CLI `--arg <type:val>` specification into a runtime `WasmValue`. */
export function parseWasmTypedArg(spec: string): WasmValue | null {
  const colon = spec.indexOf(":");
  if (colon < 0) return null;
  const kind = spec.slice(0, colon);
  const raw = spec.slice(colon + 1);
  if (kind === "i32") {
    if (raw.startsWith("0x") || raw.startsWith("0X")) {
      const h = parseHexU32(raw);
      return h === null ? null : i32Val(h);
    }
    if (!/^-?[0-9]+$/.test(raw)) return null;
    const n = Number.parseInt(raw, 10);
    if (Number.isNaN(n)) return null;
    return i32Val(n);
  }
  if (kind === "i64") {
    if (!parseI64Text(raw)) return null;
    return i64Val(I64_OUT[0] as number, I64_OUT[1] as number);
  }
  if (kind === "f32bits") {
    const h = parseHexU32(raw);
    return h === null ? null : f32BitsVal(h);
  }
  if (kind === "f32") {
    const n = Number.parseFloat(raw);
    if (Number.isNaN(n) && raw.toLowerCase() !== "nan") return null;
    return f32BitsVal(numToF32Bits(n));
  }
  if (kind === "f64bits") {
    const s = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
    if (s.length !== 16) return null;
    const hi = parseHexU32(s.slice(0, 8));
    const lo = parseHexU32(s.slice(8, 16));
    if (hi === null || lo === null) return null;
    return f64BitsVal(lo, hi);
  }
  if (kind === "f64") {
    const n = Number.parseFloat(raw);
    if (Number.isNaN(n) && raw.toLowerCase() !== "nan") return null;
    numToF64Bits(n);
    return f64BitsVal(F64_OUT[0] as number, F64_OUT[1] as number);
  }
  if (kind === "v128hex") {
    const s = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
    if (s.length !== 32) return null;
    const bytes = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      const b = parseHexU32(s.slice(i * 2, i * 2 + 2));
      if (b === null) return null;
      bytes[i] = b;
    }
    const w0 = ((bytes[0] as number) | ((bytes[1] as number) << 8) | ((bytes[2] as number) << 16) | ((bytes[3] as number) << 24)) >>> 0;
    const w1 = ((bytes[4] as number) | ((bytes[5] as number) << 8) | ((bytes[6] as number) << 16) | ((bytes[7] as number) << 24)) >>> 0;
    const w2 = ((bytes[8] as number) | ((bytes[9] as number) << 8) | ((bytes[10] as number) << 16) | ((bytes[11] as number) << 24)) >>> 0;
    const w3 = ((bytes[12] as number) | ((bytes[13] as number) << 8) | ((bytes[14] as number) << 16) | ((bytes[15] as number) << 24)) >>> 0;
    return v128Val(w0, w1, w2, w3);
  }
  if (kind === "externref") {
    if (raw === "null") return externRefVal(null);
    if (raw.startsWith("0x") || raw.startsWith("0X")) {
      const h = parseHexU32(raw);
      return h === null ? null : externRefVal(h);
    }
    if (!/^[0-9]+$/.test(raw)) return null;
    const n = Number.parseInt(raw, 10);
    if (Number.isNaN(n) || n < 0 || n > 0xffffffff) return null;
    return externRefVal(n);
  }
  if (kind === "funcref") {
    if (raw === "null") return funcRefVal(null);
    return null;
  }
  return null;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const h = (bytes[i] as number).toString(16);
    out += h.length === 1 ? "0" + h : h;
  }
  return out;
}

function sliceBytesHex(rawBytes: Uint8Array, start: number, len: number): string {
  let out = "";
  const end = start + len <= rawBytes.length ? start + len : rawBytes.length;
  for (let i = start; i < end; i++) {
    const h = (rawBytes[i] as number).toString(16);
    if (i > start) out += " ";
    out += h.length === 1 ? "0" + h : h;
  }
  return out;
}

/**
 * Resolves a single instruction's WebAssembly mnemonic directly from the already-decoded
 * interpreter module + raw bytes, caching by `(opcode, subOpcode)` without re-decoding
 * the whole module (avoiding zero-count local group or custom-section amplification).
 */
function resolveTraceMnemonic(
  rawBytes: Uint8Array,
  mod: WasmModule,
  funcIndex: number,
  pc: number,
  opcode: number,
  subOpcode: number,
  cache: Map<number, string>,
  features: WasmFeatureSet,
): string {
  const opKey = (opcode << 16) | (subOpcode < 0 ? 0xffff : subOpcode & 0xffff);
  const hit = cache.get(opKey);
  if (hit !== undefined) return hit;
  let mnem = "0x" + opcode.toString(16).padStart(2, "0");
  if (opcode === 0x0e) {
    mnem = "br_table";
  } else {
    const body = mod.codes[funcIndex - mod.importedFuncCount];
    const insn = body !== undefined ? body.insns[pc] : undefined;
    if (insn !== undefined && insn.length > 0 && insn.length <= 64 && insn.byteOffset + insn.length <= rawBytes.length) {
      const slice: number[] = [];
      for (let i = 0; i < insn.length; i++) slice.push(rawBytes[insn.byteOffset + i] as number);
      const dec = decodeWasmInstructions(slice, { simd: true, memory64: mod.memory0Is64, threads: true, features, requireEnd: false });
      if (dec.ok && dec.insns.length > 0) {
        mnem = dec.insns[0]!.mnemonic;
      }
    }
  }
  cache.set(opKey, mnem);
  return mnem;
}

function resolveDefaultExport(
  exports: readonly { name: string; kind: string; index: number }[],
): string | null {
  const funcExports: string[] = [];
  for (let i = 0; i < exports.length; i++) {
    const exp = exports[i]!;
    if (exp.kind === "func") funcExports.push(exp.name);
  }
  if (funcExports.length === 1) return funcExports[0]!;
  for (const preferred of ["_start", "leaf_main", "simd_main", "run", "main"]) {
    if (funcExports.indexOf(preferred) >= 0) return preferred;
  }
  return null;
}

function isWasiReactorModule(mod: WasmModule): boolean {
  let hasStart = false;
  let initFuncIndex = -1;
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind !== "func") continue;
    if (exp.name === "_start") {
      hasStart = true;
    } else if (exp.name === "_initialize") {
      initFuncIndex = exp.index;
    }
  }
  if (hasStart || initFuncIndex < mod.importedFuncCount) {
    return false;
  }
  const typeIdx = mod.funcTypeIndices[initFuncIndex - mod.importedFuncCount];
  const ft = typeIdx !== undefined ? mod.types[typeIdx] : undefined;
  return ft !== undefined && ft.params.length === 0 && ft.results.length === 0;
}

/**
 * Provisions a zero-filled `HostMemory` for each linear memory imported by the module,
 * honoring its declared `min`/`max`/`shared`/`memory64` limits. Any memory whose `min`
 * exceeds `maxMemoryBytes` (or cannot be allocated) is left unsupplied so instantiation
 * fails closed.
 */
export function buildHostMemoryImports(
  mod: WasmModule,
  maxMemoryBytes: number,
): ImportEntry[] | null {
  const capPages = Math.floor(maxMemoryBytes / WASM_PAGE_BYTES);
  const imports: ImportEntry[] = [];
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind !== "memory") continue;
    const lim = imp.desc.memoryType.limits;
    const minHi = (lim.minHi ?? 0) >>> 0;
    const minPages = lim.min;
    if (minHi > 0 || minPages < 0 || minPages > capPages) {
      continue;
    }
    const byteLen = minPages * WASM_PAGE_BYTES;
    if (byteLen > maxMemoryBytes) {
      continue;
    }
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(byteLen);
    } catch {
      continue;
    }
    const memory: HostMemory = {
      bytes,
      maxPages: lim.max,
      maxPagesHi: lim.max !== null ? ((lim.maxHi ?? 0) >>> 0) : null,
      isMemory64: lim.memory64 === true,
      isShared: lim.shared === true,
    };
    imports.push({
      module: imp.module,
      name: imp.name,
      kind: "memory",
      func: null,
      memory,
      global: null,
      table: null,
    });
  }
  return imports.length > 0 ? imports : null;
}

/**
 * Decodes, validates, instantiates, and runs a `.wasm` binary module on the built-in
 * stepping interpreter, returning a complete structured trace report.
 */
export function traceWasmModule(
  rawBytes: Uint8Array,
  options: WasmTraceOptions = {},
): WasmTraceReport {
  const maxSteps =
    options.maxSteps !== undefined && options.maxSteps >= 0
      ? (options.maxSteps > MAX_TRACE_MAX_STEPS ? MAX_TRACE_MAX_STEPS : options.maxSteps)
      : DEFAULT_TRACE_MAX_STEPS;
  const maxTraceBytes =
    options.maxTraceBytes !== undefined && options.maxTraceBytes >= 0
      ? (options.maxTraceBytes > DEFAULT_MAX_TRACE_BYTES ? DEFAULT_MAX_TRACE_BYTES : options.maxTraceBytes)
      : DEFAULT_MAX_TRACE_BYTES;
  const fuel = options.fuel ?? DEFAULT_LIMITS.fuel;
  const timeoutMs = options.timeoutMs ?? DEFAULT_LIMITS.timeoutMs;
  const rawMaxMem = options.maxMemoryBytes ?? DEFAULT_LIMITS.maxMemoryBytes;
  const maxMemoryBytes =
    rawMaxMem < 0
      ? 0
      : rawMaxMem > WASM_HARD_MAX_MEMORY_BYTES
        ? WASM_HARD_MAX_MEMORY_BYTES
        : rawMaxMem;
  const maxCallDepth = options.maxCallDepth ?? DEFAULT_LIMITS.maxCallDepth;
  const stackTop = options.stackTop ?? DEFAULT_TRACE_STACK_TOP;
  const sourceMap = options.sourceMap ?? null;
  const recordMemoryEvents = options.recordMemoryEvents ?? true;

  const limitEcho = { fuel, timeoutMs, maxMemoryBytes, maxCallDepth, maxSteps };

  const failReport = (
    code: string,
    status: string,
    detail: string,
    extra: Partial<WasmTraceReport> = {},
  ): WasmTraceReport => ({
    ok: false,
    code,
    status,
    exportName: options.exportName ?? null,
    values: [],
    trap: null,
    reason: null,
    detail,
    funcIndex: null,
    pc: null,
    byteOffset: null,
    source: null,
    steps: 0,
    fuelConsumed: 0,
    limits: limitEcho,
    traceCount: 0,
    traceTruncated: false,
    instructionBytes: [],
    trace: [],
    calls: [],
    returns: [],
    memoryAccesses: [],
    breakpointHit: null,
    watchpointHit: null,
    memDumpHex: null,
    state: null,
    ...extra,
  });

  // A step or a trap names the line its bytes came from, so the source and the module
  // have to hold the same byte there. A source left over from another module is refused
  // before the module runs.
  if (sourceMap !== null) {
    const problem = checkWasmSourceImage(rawBytes, sourceMap);
    if (problem !== null) {
      return failReport(problem.code, problem.code, problem.detail, {
        byteOffset: problem.offset >= 0 ? problem.offset : null,
        source: problem.offset >= 0 ? sourceForOffset(sourceMap, problem.offset) : null,
      });
    }
  }

  const features = normalizeWasmFeatures(options.features);
  const decoded = decodeWasmModule(rawBytes, { features });
  if (!decoded.ok) {
    return failReport("decode-error", "decode-error", decoded.error, {
      byteOffset: decoded.offset,
      source: sourceMap !== null ? sourceForOffset(sourceMap, decoded.offset) : null,
    });
  }

  const mnemonicCache = new Map<number, string>();
  const trace: WasmTraceStep[] = [];
  const calls: CallEvent[] = [];
  const returns: ReturnEvent[] = [];
  const memoryAccesses: MemoryAccessEvent[] = [];
  let traceTruncated = false;
  let hookSteps = 0;
  let hookFuelConsumed = 0;
  let lastExecFuncIndex = -1;
  let lastExecPc = -1;
  let lastExecByteOffset = -1;
  let traceBytesUsed = 0;
  const instructionBytes: { byteOffset: number; bytesHex: string }[] = [];
  const seenOffsetBytes = new Set<number>();

  const sourceContextCost = (src: SourceContext | null): number => {
    if (src === null) return 0;
    let cost = 160 + src.authorComment.length + (src.label !== null ? src.label.length : 0);
    for (let i = 0; i < src.contextLines.length; i++) {
      cost += 32 + src.contextLines[i]!.text.length;
    }
    return cost;
  };

  const hooks: DebugHooks = {
    onStep: (ev: StepTraceEvent) => {
      hookSteps += 1;
      hookFuelConsumed = ev.fuelConsumed;
      lastExecFuncIndex = ev.funcIndex;
      lastExecPc = ev.pc;
      lastExecByteOffset = ev.byteOffset;
      if (trace.length < maxSteps && !traceTruncated) {
        const mnem = resolveTraceMnemonic(
          rawBytes,
          decoded.module,
          ev.funcIndex,
          ev.pc,
          ev.opcode,
          ev.subOpcode,
          mnemonicCache,
          features,
        );
        const body = decoded.module.codes[ev.funcIndex - decoded.module.importedFuncCount];
        const insn = body !== undefined ? body.insns[ev.pc] : undefined;
        const insnLen = insn !== undefined && insn.length > 0 ? insn.length : 0;
        const fullHexLen = insnLen > 0 ? insnLen * 3 - 1 : 0;
        const isLarge = fullHexLen > MAX_INLINE_STEP_HEX_CHARS;
        const inlineHexLen = isLarge ? MAX_INLINE_STEP_HEX_CHARS + 3 : fullHexLen;
        const needFullRecord = isLarge && !seenOffsetBytes.has(ev.byteOffset);
        const extraCost = needFullRecord ? fullHexLen + 48 : 0;
        const src = sourceMap !== null ? sourceForOffset(sourceMap, ev.byteOffset) : null;
        const srcCost = sourceContextCost(src);
        const stepCost = 220 + mnem.length + inlineHexLen + srcCost + extraCost;
        if (traceBytesUsed + stepCost > maxTraceBytes) {
          traceTruncated = true;
          return;
        }
        traceBytesUsed += stepCost;
        let inlineHex = "";
        if (insn !== undefined && insnLen > 0) {
          if (isLarge) {
            const prefixBytes = Math.ceil((MAX_INLINE_STEP_HEX_CHARS + 1) / 3);
            inlineHex = sliceBytesHex(rawBytes, insn.byteOffset, prefixBytes).slice(0, MAX_INLINE_STEP_HEX_CHARS) + "...";
            if (needFullRecord) {
              seenOffsetBytes.add(ev.byteOffset);
              instructionBytes.push({
                byteOffset: ev.byteOffset,
                bytesHex: sliceBytesHex(rawBytes, insn.byteOffset, insnLen),
              });
            }
          } else {
            inlineHex = sliceBytesHex(rawBytes, insn.byteOffset, insnLen);
          }
        }
        trace.push({
          stepIndex: ev.stepIndex,
          funcIndex: ev.funcIndex,
          pc: ev.pc,
          byteOffset: ev.byteOffset,
          opcode: ev.opcode,
          subOpcode: ev.subOpcode,
          mnemonic: mnem,
          bytesHex: inlineHex,
          callDepth: ev.callDepth,
          stackDepth: ev.stackDepth,
          fuelConsumed: ev.fuelConsumed,
          source: src,
        });
      } else {
        traceTruncated = true;
      }
    },
    onCall: (ev: CallEvent) => {
      if (calls.length < maxSteps && traceBytesUsed + 128 <= maxTraceBytes) {
        traceBytesUsed += 128;
        calls.push(ev);
      }
    },
    onReturn: (ev: ReturnEvent) => {
      if (returns.length < maxSteps && traceBytesUsed + 128 <= maxTraceBytes) {
        traceBytesUsed += 128;
        returns.push(ev);
      }
    },
    onMemoryAccess: recordMemoryEvents
      ? (ev: MemoryAccessEvent) => {
          if (memoryAccesses.length < maxSteps && traceBytesUsed + 144 <= maxTraceBytes) {
            traceBytesUsed += 144;
            memoryAccesses.push(ev);
          }
        }
      : null,
  };

  const limits: Partial<RuntimeLimits> = {
    fuel,
    timeoutMs,
    maxMemoryBytes,
    maxCallDepth,
  };

  const memImports = buildHostMemoryImports(decoded.module, maxMemoryBytes);
  const stdinBytesForWasi =
    options.stdinBytes !== undefined && options.stdinBytes !== null
      ? new Uint8Array(options.stdinBytes)
      : new Uint8Array(0);
  const wasiRes = buildWasiPreview1Imports(decoded.module, {
    argv: options.argv,
    stdin: stdinBytesForWasi,
    fixtureDir: options.fixtureDir ?? null,
    outputDir: options.outputDir ?? null,
    grants: options.wasiGrants,
    allowTraceRuntimeImports: true,
    allowFuzzRuntimeImports: options.allowRuntimeWasi === true,
    testSeed: options.wasiTestSeed ?? null,
    clockStartNs: options.wasiClockStartNs ?? null,
    stdoutCap: options.stdoutCap,
    stderrCap: options.stderrCap,
  });
  if (!wasiRes.ok) {
    return failReport(wasiRes.code, "instantiate-error", wasiRes.detail);
  }
  const wasiHost: WasiPreview1Host | null = wasiRes.host;
  const combinedImports: ImportEntry[] = [];
  if (memImports !== null) {
    for (let i = 0; i < memImports.length; i++) combinedImports.push(memImports[i]!);
  }
  for (let i = 0; i < wasiRes.imports.length; i++) combinedImports.push(wasiRes.imports[i]!);
  const imports: ImportEntry[] | null = combinedImports.length > 0 ? combinedImports : null;

  const tryExportOutput = (): string | null => {
    if (
      wasiHost !== null &&
      options.outputDir !== undefined &&
      options.outputDir !== null &&
      options.outputDir.length > 0 &&
      wasiHost.summary().outputGranted === true
    ) {
      if (!wasiHost.exportOutputToDir(options.outputDir)) {
        return "failed to export confined /output tree to --output-dir";
      }
    }
    return null;
  };

  try {
  const instRes = instantiateModule(decoded.module, { limits, imports, hooks, features });
  if (!instRes.ok) {
    const faultSource =
      sourceMap !== null && lastExecByteOffset >= 0 ? sourceForOffset(sourceMap, lastExecByteOffset) : null;
    if (wasiHost !== null && wasiHost.exited) {
      const wasiSummary = wasiHost.summary();
      const exitOk = wasiSummary.exitCode === 0;
      const exportErr = exitOk ? tryExportOutput() : null;
      if (exportErr !== null) {
        return failReport("output-export-failed", "exited", exportErr, { wasi: wasiSummary });
      }
      return {
        ok: exitOk,
        code: exitOk ? "exited" : "wasi-exit",
        status: "exited",
        exportName: options.exportName ?? null,
        values: [],
        trap: null,
        reason: null,
        detail: exitOk ? null : `proc_exit(${String(wasiSummary.exitCode)})`,
        funcIndex: lastExecFuncIndex >= 0 ? lastExecFuncIndex : null,
        pc: lastExecPc >= 0 ? lastExecPc : null,
        byteOffset: lastExecByteOffset >= 0 ? lastExecByteOffset : null,
        source: faultSource,
        steps: hookSteps,
        fuelConsumed: hookFuelConsumed,
        limits: limitEcho,
        traceCount: trace.length,
        traceTruncated,
        instructionBytes,
        trace,
        calls,
        returns,
        memoryAccesses,
        breakpointHit: null,
        watchpointHit: null,
        memDumpHex: null,
        state: null,
        wasi: wasiSummary,
      };
    }
    return failReport(
      instRes.trap !== null ? "trapped" : "instantiate-error",
      instRes.trap !== null ? "trapped" : "instantiate-error",
      instRes.detail,
      {
        trap: instRes.trap,
        funcIndex: lastExecFuncIndex >= 0 ? lastExecFuncIndex : null,
        pc: lastExecPc >= 0 ? lastExecPc : null,
        byteOffset: lastExecByteOffset >= 0 ? lastExecByteOffset : null,
        source: faultSource,
        steps: hookSteps,
        fuelConsumed: hookFuelConsumed,
        traceCount: trace.length,
        traceTruncated,
        instructionBytes,
        trace,
        calls,
        returns,
        memoryAccesses,
        ...(wasiHost !== null ? { wasi: wasiHost.summary() } : {}),
      },
    );
  }

  // Start function succeeded: reset invocation trace buffers so the selected export gets a
  // fresh trace budget and monotonically increasing step indexes from 0.
  trace.length = 0;
  calls.length = 0;
  returns.length = 0;
  memoryAccesses.length = 0;
  instructionBytes.length = 0;
  seenOffsetBytes.clear();
  traceTruncated = false;
  traceBytesUsed = 0;
  hookSteps = 0;
  hookFuelConsumed = 0;
  lastExecFuncIndex = -1;
  lastExecPc = -1;
  lastExecByteOffset = -1;

  const inst = instRes.instance;

  // Resolve export name.
  let exportName = options.exportName ?? null;
  if (exportName === null || exportName === "") {
    exportName = resolveDefaultExport(decoded.module.exports);
    if (exportName === null) {
      return failReport(
        "no-export",
        "prepare-error",
        "no function export specified and module has no single or standard entrypoint export",
      );
    }
  }

  // Per the WASI Application ABI, reactor modules export `_initialize: () -> ()` (and no `_start`)
  // and require `_initialize()` once after instantiation before invoking another export.
  if (wasiHost !== null && exportName !== "_initialize" && isWasiReactorModule(decoded.module)) {
    const savedHooks = inst.hooks;
    inst.hooks = null;
    const initPrep = prepareCall(inst, "_initialize", []);
    if (!initPrep.ok) {
      inst.hooks = savedHooks;
      return failReport("prepare-error", "prepare-error", initPrep.detail, { exportName: "_initialize" });
    }
    const initRes = run(inst);
    inst.hooks = savedHooks;
    if (initRes.status !== "returned") {
      if (initRes.status === "trapped" && wasiHost.exited) {
        const wasiSummary = wasiHost.summary();
        const exitOk = wasiSummary.exitCode === 0;
        const exportErr = exitOk ? tryExportOutput() : null;
        if (exportErr !== null) {
          return failReport("output-export-failed", "exited", exportErr, {
            exportName: "_initialize",
            wasi: wasiSummary,
          });
        }
        return {
          ok: exitOk,
          code: exitOk ? "exited" : "wasi-exit",
          status: "exited",
          exportName: "_initialize",
          values: [],
          trap: null,
          reason: null,
          detail: exitOk ? null : `proc_exit(${String(wasiSummary.exitCode)})`,
          funcIndex: initRes.funcIndex,
          pc: initRes.pc,
          byteOffset: initRes.byteOffset,
          source: sourceMap !== null ? sourceForOffset(sourceMap, initRes.byteOffset) : null,
          steps: initRes.steps,
          fuelConsumed: initRes.fuelConsumed,
          limits: limitEcho,
          traceCount: 0,
          traceTruncated: false,
          instructionBytes: [],
          trace: [],
          calls: [],
          returns: [],
          memoryAccesses: [],
          breakpointHit: null,
          watchpointHit: null,
          memDumpHex: null,
          state: null,
          wasi: wasiSummary,
        };
      }
      if (initRes.status === "trapped") {
        return failReport("trapped", "trapped", initRes.detail, {
          exportName: "_initialize",
          trap: initRes.trap,
          funcIndex: initRes.funcIndex,
          pc: initRes.pc,
          byteOffset: initRes.byteOffset,
          source: sourceMap !== null ? sourceForOffset(sourceMap, initRes.byteOffset) : null,
          steps: initRes.steps,
          fuelConsumed: initRes.fuelConsumed,
          wasi: wasiHost.summary(),
        });
      }
      if (initRes.status === "stopped") {
        return failReport(initRes.reason, "stopped", initRes.detail, {
          exportName: "_initialize",
          reason: initRes.reason,
          funcIndex: initRes.funcIndex,
          pc: initRes.pc,
          byteOffset: initRes.byteOffset,
          source: sourceMap !== null ? sourceForOffset(sourceMap, initRes.byteOffset) : null,
          steps: initRes.steps,
          fuelConsumed: initRes.fuelConsumed,
          wasi: wasiHost.summary(),
        });
      }
      return failReport("stopped", "stopped", "reactor _initialize stopped unexpectedly", {
        exportName: "_initialize",
        wasi: wasiHost.summary(),
      });
    }
  }

  // Write stdin into linear memory 0 for non-WASI modules; WASI modules read stdin via fd_read(0).
  const stdinBytes = options.stdinBytes ?? null;
  if (wasiHost === null && stdinBytes !== null && stdinBytes.length > 0) {
    if (inst.memories.length === 0) {
      return failReport("no-memory", "prepare-error", "cannot write --stdin bytes: module defines no linear memory");
    }
    const mem0 = inst.memories[0]!.bytes;
    if (stdinBytes.length > mem0.length) {
      return failReport(
        "memory-out-of-bounds",
        "prepare-error",
        `stdin (${String(stdinBytes.length)} bytes) exceeds linear memory 0 (${String(mem0.length)} bytes)`,
      );
    }
    for (let i = 0; i < stdinBytes.length; i++) {
      mem0[i] = (stdinBytes[i] as number) & 0xff;
    }
  }

  const memWrites = options.memoryWrites ?? [];
  for (let wi = 0; wi < memWrites.length; wi++) {
    const w = memWrites[wi]!;
    if (inst.memories.length === 0) {
      return failReport("no-memory", "prepare-error", "cannot apply --mem-write: module defines no linear memory");
    }
    const mem0 = inst.memories[0]!.bytes;
    if (w.offset < 0 || w.offset + w.bytes.length > mem0.length) {
      return failReport(
        "memory-out-of-bounds",
        "prepare-error",
        `--mem-write range [${String(w.offset)}, ${String(w.offset + w.bytes.length)}) exceeds linear memory 0 (${String(mem0.length)} bytes)`,
      );
    }
    for (let i = 0; i < w.bytes.length; i++) {
      mem0[w.offset + i] = (w.bytes[i] as number) & 0xff;
    }
  }

  // Install breakpoints and watchpoints.
  const breakOffsets = options.breakOffsets ?? [];
  for (let i = 0; i < breakOffsets.length; i++) {
    addBreakpointAtOffset(inst, breakOffsets[i] as number);
  }
  const breakPcs = options.breakPcs ?? [];
  for (let i = 0; i < breakPcs.length; i++) {
    const bp = breakPcs[i]!;
    addBreakpointAtPc(inst, bp.funcIndex, bp.pc);
  }
  const watchpoints = options.watchpoints ?? [];
  for (let i = 0; i < watchpoints.length; i++) {
    const wp = watchpoints[i]!;
    addWatchpoint(inst, 0, wp.addr, wp.len, wp.kind);
  }

  // Build argument list. If --stdin was provided without explicit --arg and the export
  // has signature `(i32, i32) -> ...`, pass `(0, stdinBytes.length)`.
  const args: WasmValue[] = [];
  if (options.args !== undefined && options.args.length > 0) {
    for (let i = 0; i < options.args.length; i++) args.push(options.args[i]!);
  } else if (stdinBytes !== null) {
    let expFuncIdx = -1;
    for (let i = 0; i < decoded.module.exports.length; i++) {
      const exp = decoded.module.exports[i]!;
      if (exp.kind === "func" && exp.name === exportName) {
        expFuncIdx = exp.index;
        break;
      }
    }
    if (expFuncIdx >= decoded.module.importedFuncCount) {
      const typeIdx = decoded.module.funcTypeIndices[expFuncIdx - decoded.module.importedFuncCount];
      const ft = typeIdx !== undefined ? decoded.module.types[typeIdx] : undefined;
      if (ft !== undefined && ft.params.length === 2) {
        if (decoded.module.memory0Is64 && ft.params[0] === "i64" && ft.params[1] === "i64") {
          args.push(i64Val(0, 0));
          args.push(i64Val(stdinBytes.length >>> 0, Math.floor(stdinBytes.length / 0x100000000) >>> 0));
        } else if (!decoded.module.memory0Is64 && ft.params[0] === "i32" && ft.params[1] === "i32") {
          args.push(i32Val(0));
          args.push(i32Val(stdinBytes.length));
        }
      }
    }
  }

  const prep = prepareCall(inst, exportName, args);
  if (!prep.ok) {
    return failReport("prepare-error", "prepare-error", prep.detail, { exportName });
  }

  const res = run(inst);

  let memDumpHex: string | null = null;
  if (options.memDump !== undefined && options.memDump !== null) {
    const slice = readMemory(inst, 0, options.memDump.offset, options.memDump.len);
    memDumpHex = slice !== null ? bytesToHex(slice) : null;
  }

  const snap = inspectState(inst, stackTop);
  const stateReport: WasmStateReport = {
    running: snap.running,
    funcIndex: snap.funcIndex,
    pc: snap.pc,
    byteOffset: snap.byteOffset,
    callDepth: snap.callDepth,
    stackDepth: snap.stackDepth,
    fuelConsumed: snap.fuelConsumed,
    fuelRemaining: snap.fuelRemaining,
    steps: snap.steps,
    memoryBytes: snap.memoryBytes,
    stackTop: snap.stackTop.map(serializeWasmValue),
    locals: snap.locals.map(serializeWasmValue),
    frames: snap.frames,
  };

  if (res.status === "returned") {
    const exportErr = tryExportOutput();
    if (exportErr !== null) {
      return failReport("output-export-failed", "returned", exportErr, {
        exportName,
        ...(wasiHost !== null ? { wasi: wasiHost.summary() } : {}),
      });
    }
    return {
      ok: true,
      code: "traced",
      status: "returned",
      exportName,
      values: res.values.map(serializeWasmValue),
      trap: null,
      reason: null,
      detail: null,
      funcIndex: null,
      pc: null,
      byteOffset: null,
      source: null,
      steps: res.steps,
      fuelConsumed: res.fuelConsumed,
      limits: limitEcho,
      traceCount: trace.length,
      traceTruncated,
      instructionBytes,
      trace,
      calls,
      returns,
      memoryAccesses,
      breakpointHit: null,
      watchpointHit: null,
      memDumpHex,
      state: stateReport,
      ...(wasiHost !== null ? { wasi: wasiHost.summary() } : {}),
    };
  }

  if (res.status === "trapped") {
    if (wasiHost !== null && wasiHost.exited) {
      const wasiSummary = wasiHost.summary();
      const exitOk = wasiSummary.exitCode === 0;
      const exportErr = exitOk ? tryExportOutput() : null;
      if (exportErr !== null) {
        return failReport("output-export-failed", "exited", exportErr, {
          exportName,
          wasi: wasiSummary,
        });
      }
      return {
        ok: exitOk,
        code: exitOk ? "exited" : "wasi-exit",
        status: "exited",
        exportName,
        values: [],
        trap: null,
        reason: null,
        detail: exitOk ? null : `proc_exit(${String(wasiSummary.exitCode)})`,
        funcIndex: res.funcIndex,
        pc: res.pc,
        byteOffset: res.byteOffset,
        source: sourceMap !== null ? sourceForOffset(sourceMap, res.byteOffset) : null,
        steps: res.steps,
        fuelConsumed: res.fuelConsumed,
        limits: limitEcho,
        traceCount: trace.length,
        traceTruncated,
        instructionBytes,
        trace,
        calls,
        returns,
        memoryAccesses,
        breakpointHit: null,
        watchpointHit: null,
        memDumpHex,
        state: stateReport,
        wasi: wasiSummary,
      };
    }
    return {
      ok: false,
      code: "trapped",
      status: "trapped",
      exportName,
      values: [],
      trap: res.trap,
      reason: null,
      detail: res.detail,
      funcIndex: res.funcIndex,
      pc: res.pc,
      byteOffset: res.byteOffset,
      source: sourceMap !== null ? sourceForOffset(sourceMap, res.byteOffset) : null,
      steps: res.steps,
      fuelConsumed: res.fuelConsumed,
      limits: limitEcho,
      traceCount: trace.length,
      traceTruncated,
      instructionBytes,
      trace,
      calls,
      returns,
      memoryAccesses,
      breakpointHit: null,
      watchpointHit: null,
      memDumpHex,
      state: stateReport,
      ...(wasiHost !== null ? { wasi: wasiHost.summary() } : {}),
    };
  }

  if (res.status === "stopped") {
    return {
      ok: false,
      code: res.reason,
      status: "stopped",
      exportName,
      values: [],
      trap: null,
      reason: res.reason,
      detail: res.detail,
      funcIndex: res.funcIndex,
      pc: res.pc,
      byteOffset: res.byteOffset,
      source: sourceMap !== null ? sourceForOffset(sourceMap, res.byteOffset) : null,
      steps: res.steps,
      fuelConsumed: res.fuelConsumed,
      limits: limitEcho,
      traceCount: trace.length,
      traceTruncated,
      instructionBytes,
      trace,
      calls,
      returns,
      memoryAccesses,
      breakpointHit: res.breakpointHit,
      watchpointHit: res.watchpointHit,
      memDumpHex,
      state: stateReport,
      ...(wasiHost !== null ? { wasi: wasiHost.summary() } : {}),
    };
  }

  return failReport("stopped", "stopped", "execution stopped unexpectedly", {
    exportName,
    state: stateReport,
    ...(wasiHost !== null ? { wasi: wasiHost.summary() } : {}),
  });
  } finally {
    if (wasiHost !== null) {
      wasiHost.closeAll();
    }
  }
}

// ---------------------------------------------------------------------------
// Cooperative multi-thread trace (`zero trace --wasm --workers N | --thread-plan`)
// ---------------------------------------------------------------------------

export type WasmThreadsTraceOptions = {
  workers?: number;
  threadPlan?: readonly ThreadPlanEntry[];
  exportName?: string | null;
  args?: readonly WasmValue[];
  memoryWrites?: readonly WasmTraceMemoryWrite[];
  features?: WasmFeatureSet;
  schedule?: SchedulePolicy;
  scheduleSeed?: number;
  quantum?: number;
  nsPerStep?: number;
  fuel?: number;
  timeoutMs?: number;
  maxMemoryBytes?: number;
  abortOnTrap?: boolean;
  mainThreadNoWait?: boolean;
  detectRaces?: boolean;
  maxRaceShadowBytes?: number;
  memDump?: { offset: number; len: number } | null;
};

export type WasmThreadsTraceWorkerReport = {
  tid: number;
  exportName: string;
  status: string;
  steps: number;
  values: SerializedWasmValue[];
  trap: TrapKind | null;
  trapDetail: string | null;
};

export type WasmThreadsTraceReport =
  | {
      ok: true;
      mode: "cooperative-threads";
      status: SchedulerStatus;
      totalSteps: number;
      virtualClockNs: VirtualClock96;
      workers: WasmThreadsTraceWorkerReport[];
      raceLint: RaceLintReport | null;
      memDumpHex: string | null;
      scheduleTrace: number[];
    }
  | {
      ok: false;
      mode: "cooperative-threads";
      code: string;
      message: string;
    };

export function parseThreadPlanJson(
  text: string,
): { ok: true; plan: ThreadPlanEntry[] } | { ok: false; message: string } {
  const parsed = parseJson(text);
  if (!parsed.ok) {
    return { ok: false, message: `invalid --thread-plan JSON: ${parsed.message}` };
  }
  const arr = asArr(parsed.value);
  if (arr === null) {
    return { ok: false, message: "--thread-plan must be a JSON array of { export, args? } entries" };
  }
  const out: ThreadPlanEntry[] = [];
  for (let i = 0; i < arr.length; i++) {
    const obj = asObj(arr[i] ?? null);
    if (obj === null) {
      return { ok: false, message: `--thread-plan[${String(i)}] must be an object` };
    }
    const expVal = asString(objGet(obj, "export"));
    if (expVal === null || expVal.length === 0) {
      return { ok: false, message: `--thread-plan[${String(i)}].export must be a non-empty string` };
    }
    const argsVal = objGet(obj, "args");
    const args: WasmValue[] = [];
    if (argsVal !== null) {
      const argsArr = asArr(argsVal);
      if (argsArr === null) {
        return { ok: false, message: `--thread-plan[${String(i)}].args must be an array of typed arg strings` };
      }
      for (let j = 0; j < argsArr.length; j++) {
        const a = asString(argsArr[j] ?? null);
        if (a === null) {
          return { ok: false, message: `--thread-plan[${String(i)}].args[${String(j)}] must be a string like "i32:0"` };
        }
        const v = parseWasmTypedArg(a);
        if (v === null) {
          return { ok: false, message: `--thread-plan[${String(i)}].args[${String(j)}] invalid typed arg "${a}"` };
        }
        args.push(v);
      }
    }
    out.push({ tid: i, exportName: expVal, args });
  }
  return { ok: true, plan: out };
}

export function traceWasmThreadsModule(
  rawBytes: Uint8Array,
  options: WasmThreadsTraceOptions = {},
): WasmThreadsTraceReport {
  const features = normalizeWasmFeatures(options.features);
  const dec = decodeWasmModule(rawBytes, { features });
  if (!dec.ok) {
    return {
      ok: false,
      mode: "cooperative-threads",
      code: "wasm-decode-error",
      message: `${dec.error} (at offset ${String(dec.offset)})`,
    };
  }
  const mod = dec.module;

  let defaultExport = options.exportName ?? null;
  if ((defaultExport === null || defaultExport === "") && options.threadPlan === undefined) {
    defaultExport = resolveDefaultExport(mod.exports);
    if (defaultExport === null) {
      return {
        ok: false,
        mode: "cooperative-threads",
        code: "no-export",
        message: "module has no default exported function; pass --invoke <name> or --thread-plan",
      };
    }
  }

  const res = runCooperativeThreads(mod, {
    workers: options.workers,
    threadPlan: options.threadPlan,
    exportName: defaultExport ?? "",
    defaultArgs: options.args,
    initialWrites: options.memoryWrites,
    schedule: options.schedule,
    scheduleSeed: options.scheduleSeed,
    quantum: options.quantum,
    nsPerStep: options.nsPerStep,
    aggregateFuel: options.fuel,
    timeoutMs: options.timeoutMs,
    maxMemoryBytes: options.maxMemoryBytes,
    abortOnTrap: options.abortOnTrap,
    mainThreadNoWait: options.mainThreadNoWait,
    detectRaces: options.detectRaces,
    maxRaceShadowBytes: options.maxRaceShadowBytes,
    features,
  });
  if (!res.ok) {
    return { ok: false, mode: "cooperative-threads", code: res.code, message: res.message };
  }

  let memDumpHex: string | null = null;
  if (options.memDump !== undefined && options.memDump !== null) {
    const off = options.memDump.offset;
    const len = options.memDump.len;
    const mem = res.sharedMemory.bytes;
    if (off >= 0 && off + len <= mem.length) {
      let hex = "";
      for (let i = 0; i < len; i++) {
        const b = mem[off + i] as number;
        hex += (b < 16 ? "0" : "") + b.toString(16);
      }
      memDumpHex = hex;
    }
  }

  const workers: WasmThreadsTraceWorkerReport[] = [];
  for (let i = 0; i < res.workers.length; i++) {
    const w = res.workers[i]!;
    const vals: SerializedWasmValue[] = [];
    for (let j = 0; j < w.values.length; j++) {
      vals.push(serializeWasmValue(w.values[j] as WasmValue));
    }
    workers.push({
      tid: w.tid,
      exportName: w.exportName,
      status: w.status,
      steps: w.steps,
      values: vals,
      trap: w.trap,
      trapDetail: w.trapDetail,
    });
  }

  return {
    ok: true,
    mode: "cooperative-threads",
    status: res.status,
    totalSteps: res.totalSteps,
    virtualClockNs: res.virtualClockNs,
    workers,
    raceLint: res.raceLint,
    memDumpHex,
    scheduleTrace: res.scheduleTrace,
  };
}
