/**
 * `zero profile --wasm <path>`: instruction-level profiling of `.wasm` modules on the
 * built-in WebAssembly stepping interpreter (`src/wasm/interp/`) with fuel, wall-clock
 * timeout, call-depth, and linear-memory caps.
 *
 * Counts exact executed steps per function, per opcode/mnemonic, and per module byte
 * offset, tracks memory reads/writes and peak linear memory, and maps hot offsets back
 * to hex source lines when `--source <hex>` is supplied.
 *
 * Nothing in this module links an external WebAssembly engine or modifies the `.wasm` bytes.
 */
import { CONTEXT_RADIUS, type SourceContext, type SourceContextLine } from "../host/source-json.ts";
import { lineAtOffset, type ByteSourceMap, type SourceLine } from "../verify/source-map.ts";
import { decodeWasmInstructions } from "./decode.ts";
import { checkWasmSourceImage } from "./source.ts";
import { buildHostMemoryImports } from "./trace.ts";
import { normalizeWasmFeatures, type WasmFeatureSet } from "./types.ts";
import {
  DEFAULT_LIMITS,
  F64_OUT,
  I64_OUT,
  WASM_HARD_MAX_MEMORY_BYTES,
  WasiPreview1Host,
  buildWasiPreview1Imports,
  decodeWasmModule,
  externRefVal,
  f32BitsVal,
  f64BitsVal,
  funcRefVal,
  i32Val,
  i64Val,
  instantiateModule,
  numToF32Bits,
  numToF64Bits,
  parseI64Text,
  prepareCall,
  run,
  v128Val,
  type CallEvent,
  type DebugHooks,
  type ImportEntry,
  type MemoryAccessEvent,
  type RuntimeLimits,
  type StepTraceEvent,
  type TrapKind,
  type WasiRunSummary,
  type WasmModule,
  type WasmValue,
} from "./interp/index.ts";

export const DEFAULT_WASM_PROFILE_TOP = 16;
/** Maximum distinct tracked offset/opcode/function buckets inside the profiler. */
export const MAX_WASM_PROFILE_BUCKETS = 262_144;
/** Separate post-processing work budget (source label indexing and top-K assembly). */
export const MAX_WASM_PROFILE_POSTPROCESS_WORK = 1_000_000;
/** Maximum UTF-8 bytes kept for a single author comment in a profile report. */
export const MAX_WASM_PROFILE_COMMENT_BYTES = 512;
/** Maximum UTF-8 bytes kept for a single raw source context line in a profile report. */
export const MAX_WASM_PROFILE_CONTEXT_LINE_BYTES = 512;
/** Maximum aggregate estimated serialized JSON bytes for a single profile report. */
export const MAX_WASM_PROFILE_REPORT_BYTES = 1_048_576;
/** Maximum per-stream WASI stdout/stderr capture cap accepted by profileWasmModule. */
export const MAX_WASM_PROFILE_WASI_STDIO_CAP = 65_536;

function clampProfileWasiCap(requested: number | undefined, maxReportBytes: number): number | undefined {
  const reportHalf = Math.floor(maxReportBytes / 2);
  const ceiling = reportHalf < MAX_WASM_PROFILE_WASI_STDIO_CAP ? reportHalf : MAX_WASM_PROFILE_WASI_STDIO_CAP;
  if (requested === undefined) {
    return ceiling;
  }
  if (!Number.isFinite(requested) || requested < 0) return 0;
  const floored = Math.floor(requested);
  return floored > ceiling ? ceiling : floored;
}

function budgetWasiSummary(
  summary: WasiRunSummary,
  budget: { remaining: number; truncated: boolean },
): WasiRunSummary {
  let metaCost = 220;
  for (let i = 0; i < summary.importedFunctions.length; i++) {
    metaCost += jsonStringByteLength(summary.importedFunctions[i]!) + 2;
  }
  if (summary.grants !== undefined) {
    metaCost += 120;
    for (let i = 0; i < summary.grants.length; i++) {
      metaCost += jsonStringByteLength(summary.grants[i]!) + 2;
    }
  }
  if (budget.remaining < metaCost) {
    budget.remaining = 0;
    budget.truncated = true;
  } else {
    budget.remaining -= metaCost;
  }

  let stdoutHex = summary.stdoutHex;
  let stdoutTruncated = summary.stdoutTruncated;
  const maxStdoutHex = budget.remaining - (budget.remaining % 2);
  if (stdoutHex.length > maxStdoutHex) {
    stdoutHex = stdoutHex.slice(0, maxStdoutHex);
    stdoutTruncated = true;
    budget.truncated = true;
  }
  budget.remaining -= stdoutHex.length;

  let stderrHex = summary.stderrHex;
  let stderrTruncated = summary.stderrTruncated;
  const maxStderrHex = budget.remaining - (budget.remaining % 2);
  if (stderrHex.length > maxStderrHex) {
    stderrHex = stderrHex.slice(0, maxStderrHex);
    stderrTruncated = true;
    budget.truncated = true;
  }
  budget.remaining -= stderrHex.length;

  if (summary.grants !== undefined || summary.outputGranted !== undefined) {
    return {
      exited: summary.exited,
      exitCode: summary.exitCode,
      stdoutHex,
      stderrHex,
      stdoutTruncated,
      stderrTruncated,
      fixtureGranted: summary.fixtureGranted,
      outputGranted: summary.outputGranted,
      outputBytesWritten: summary.outputBytesWritten,
      outputInodesCreated: summary.outputInodesCreated,
      grants: summary.grants,
      importedFunctions: summary.importedFunctions,
    };
  }
  return {
    exited: summary.exited,
    exitCode: summary.exitCode,
    stdoutHex,
    stderrHex,
    stdoutTruncated,
    stderrTruncated,
    fixtureGranted: summary.fixtureGranted,
    importedFunctions: summary.importedFunctions,
  };
}

/**
 * Exact UTF-8 byte length of `JSON.stringify(text)` (including surrounding quotes and
 * 6-byte `\uXXXX` escapes for JSON control characters and lone surrogates).
 */
export function jsonStringByteLength(text: string): number {
  let bytes = 2; // surrounding quotes
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      code === 0x22 ||
      code === 0x5c ||
      code === 0x08 ||
      code === 0x09 ||
      code === 0x0a ||
      code === 0x0c ||
      code === 0x0d
    ) {
      bytes += 2;
    } else if (code < 0x20) {
      bytes += 6; // \u00XX
    } else if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < text.length) {
        const low = text.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          bytes += 4;
          i += 1;
          continue;
        }
      }
      bytes += 6; // lone high surrogate -> \uXXXX
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      bytes += 6; // lone low surrogate -> \uXXXX
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

export function truncateUtf8(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    let step = 1;
    let inc = 1;
    if (code < 0x80) inc = 1;
    else if (code < 0x800) inc = 2;
    else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      inc = 4;
      step = 2;
    } else inc = 3;
    if (bytes + inc > maxBytes) {
      const suffix = maxBytes >= 3 ? "..." : "";
      const target = maxBytes - suffix.length;
      let cut = 0;
      let used = 0;
      while (cut < text.length) {
        const c = text.charCodeAt(cut);
        let s = 1;
        let n = 1;
        if (c < 0x80) n = 1;
        else if (c < 0x800) n = 2;
        else if (c >= 0xd800 && c <= 0xdbff && cut + 1 < text.length) {
          n = 4;
          s = 2;
        } else n = 3;
        if (used + n > target) break;
        used += n;
        cut += s;
      }
      return text.slice(0, cut) + suffix;
    }
    bytes += inc;
    if (step === 2) i += 1;
  }
  return text;
}

type IndexedLabels = {
  separateByOffset: Map<number, SourceLine>;
  sortedLabels: { startByte: number; label: string }[];
};

/** Pre-indexes source labels once in O(L) so each top-K offset resolves in O(log L). */
function buildLabelIndex(map: ByteSourceMap, workCap: number): IndexedLabels {
  const separateByOffset = new Map<number, SourceLine>();
  const sortedLabels: { startByte: number; label: string }[] = [];
  const limit = map.lines.length < workCap ? map.lines.length : workCap;
  for (let i = 0; i < limit; i++) {
    const rec = map.lines[i]!;
    if (rec.label !== null) {
      sortedLabels.push({ startByte: rec.startByte, label: rec.label });
      if (rec.startByte === rec.endByte && !separateByOffset.has(rec.startByte)) {
        separateByOffset.set(rec.startByte, rec);
      }
    }
  }
  return { separateByOffset, sortedLabels };
}

function nearestLabelIndexed(labels: readonly { startByte: number; label: string }[], offset: number): string | null {
  let lo = 0;
  let hi = labels.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (labels[mid]!.startByte <= offset) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo === 0 ? null : labels[lo - 1]!.label;
}

function indexedSourceForOffset(
  map: ByteSourceMap,
  labels: IndexedLabels,
  offset: number,
  seenContextLines: Set<number>,
  budget: { remaining: number; truncated: boolean },
): SourceContext | null {
  const safeFile = truncateUtf8(map.file, 256);
  const held = lineAtOffset(map, offset);
  const separate = labels.separateByOffset.get(offset) ?? null;
  if (held === null && separate === null) {
    const emptyCost = 160 + jsonStringByteLength(safeFile);
    if (budget.remaining < emptyCost) {
      budget.truncated = true;
      return null;
    }
    budget.remaining -= emptyCost;
    return {
      file: safeFile,
      line: null,
      label: null,
      rangeId: null,
      offset,
      authorComment: "",
      contextLines: [],
      fromLabelLine: false,
    };
  }
  const lineNumber = held !== null ? held.line : separate !== null ? separate.line : null;
  if (lineNumber === null) return null;
  const own = held !== null ? held.label : null;
  const rawLabel = own !== null ? own : separate !== null ? separate.label : nearestLabelIndexed(labels.sortedLabels, offset);
  const label = rawLabel !== null ? truncateUtf8(rawLabel, 256) : null;
  const rawComment = held !== null && held.comment !== "" ? held.comment : separate !== null ? separate.comment : "";
  const comment = truncateUtf8(rawComment, MAX_WASM_PROFILE_COMMENT_BYTES);
  const fileAndLabelCost =
    160 +
    jsonStringByteLength(safeFile) +
    (label !== null ? jsonStringByteLength(label) : 4);
  const commentCost = jsonStringByteLength(comment);
  if (budget.remaining < fileAndLabelCost + commentCost) {
    budget.truncated = true;
    // Try omitting the comment if metadata itself fits; otherwise omit source context completely.
    if (budget.remaining < fileAndLabelCost + 2) {
      return null;
    }
    budget.remaining -= fileAndLabelCost + 2;
    return {
      file: safeFile,
      line: lineNumber,
      label,
      rangeId: null,
      offset,
      authorComment: "",
      contextLines: [],
      fromLabelLine: own === null && separate !== null,
    };
  }
  budget.remaining -= fileAndLabelCost + commentCost;

  // Deduplicate shared source context lines across hot offsets: each source line number
  // is emitted at most once in the report, with every line capped to MAX_WASM_PROFILE_CONTEXT_LINE_BYTES.
  const contextLines: SourceContextLine[] = [];
  const first = lineNumber - CONTEXT_RADIUS;
  const last = lineNumber + CONTEXT_RADIUS;
  for (let l = first; l <= last; l++) {
    if (l < 1 || l > map.sourceLines.length) continue;
    if (seenContextLines.has(l)) continue;
    const rawLine = map.sourceLines[l - 1] as string;
    const text = truncateUtf8(rawLine, MAX_WASM_PROFILE_CONTEXT_LINE_BYTES);
    const lineCost = 36 + jsonStringByteLength(text);
    if (budget.remaining < lineCost) {
      budget.truncated = true;
      break;
    }
    budget.remaining -= lineCost;
    seenContextLines.add(l);
    contextLines.push({ line: l, text });
  }
  return {
    file: safeFile,
    line: lineNumber,
    label,
    rangeId: null,
    offset,
    authorComment: comment,
    contextLines,
    fromLabelLine: own === null && separate !== null,
  };
}

export type WasmProfileOptions = {
  exportName?: string | null;
  args?: readonly WasmValue[];
  stdinBytes?: readonly number[] | null;
  sourceMap?: ByteSourceMap | null;
  top?: number;
  features?: WasmFeatureSet;
  maxBuckets?: number;
  maxReportBytes?: number;
  fuel?: number;
  timeoutMs?: number;
  maxMemoryBytes?: number;
  maxCallDepth?: number;
  argv?: readonly string[];
  fixtureDir?: string | null;
  wasiTestSeed?: number | null;
  stdoutCap?: number;
  stderrCap?: number;
};

export type WasmHotFunc = {
  funcIndex: number;
  exportName: string | null;
  steps: number;
  calls: number;
  sharePermille: number;
};

export type WasmHotOpcode = {
  mnemonic: string;
  opcode: number;
  subOpcode: number;
  steps: number;
  sharePermille: number;
};

export type WasmHotOffset = {
  funcIndex: number;
  byteOffset: number;
  mnemonic: string;
  steps: number;
  sharePermille: number;
  source: SourceContext | null;
};

export type WasmProfileReport = {
  ok: boolean;
  code: string;
  status: string;
  file: string;
  exportName: string | null;
  trap: TrapKind | null;
  reason: string | null;
  detail: string | null;
  steps: number;
  fuelConsumed: number;
  memoryReads: number;
  memoryWrites: number;
  peakMemoryBytes: number;
  limits: {
    fuel: number;
    timeoutMs: number;
    maxMemoryBytes: number;
    maxCallDepth: number;
    top: number;
    maxBuckets: number;
  };
  hotOffsetsTruncated: boolean;
  droppedHotOffsetSteps: number;
  opcodesTruncated: boolean;
  droppedOpcodeSteps: number;
  reportTruncated: boolean;
  functions: WasmHotFunc[];
  opcodes: WasmHotOpcode[];
  hotOffsets: WasmHotOffset[];
  wasi?: WasiRunSummary;
};

function sharePermille(part: number, total: number): number {
  return total === 0 ? 0 : Math.round((part / total) * 1000);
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

export function parseProfileTypedArg(spec: string): WasmValue | null {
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
    return Number.isNaN(n) ? null : i32Val(n);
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
    return Number.isNaN(n) && raw.toLowerCase() !== "nan" ? null : f32BitsVal(numToF32Bits(n));
  }
  if (kind === "f64bits") {
    const s = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
    if (s.length !== 16) return null;
    const hi = parseHexU32(s.slice(0, 8));
    const lo = parseHexU32(s.slice(8, 16));
    return hi === null || lo === null ? null : f64BitsVal(lo, hi);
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

/**
 * Resolves an instruction's WebAssembly mnemonic directly from the already-decoded
 * interpreter module + raw bytes, caching by `(opcode, subOpcode)` without re-decoding
 * the entire module or retaining custom sections.
 */
function resolveInsnMnemonic(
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

/**
 * Profiles a `.wasm` binary module on the built-in stepping interpreter with explicit
 * fuel, timeout, call-depth, and linear-memory caps.
 */
export function profileWasmModule(
  rawBytes: Uint8Array,
  fileLabel: string,
  options: WasmProfileOptions = {},
): WasmProfileReport {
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
  const top = options.top ?? DEFAULT_WASM_PROFILE_TOP;
  const maxBuckets =
    options.maxBuckets !== undefined && options.maxBuckets >= 1
      ? (options.maxBuckets > MAX_WASM_PROFILE_BUCKETS ? MAX_WASM_PROFILE_BUCKETS : options.maxBuckets)
      : MAX_WASM_PROFILE_BUCKETS;
  const maxReportBytes =
    options.maxReportBytes !== undefined && options.maxReportBytes >= 1024
      ? (options.maxReportBytes > MAX_WASM_PROFILE_REPORT_BYTES ? MAX_WASM_PROFILE_REPORT_BYTES : options.maxReportBytes)
      : MAX_WASM_PROFILE_REPORT_BYTES;
  const sourceMap = options.sourceMap ?? null;

  const limitEcho = { fuel, timeoutMs, maxMemoryBytes, maxCallDepth, top, maxBuckets };

  const failReport = (
    code: string,
    status: string,
    detail: string,
    extra: Partial<WasmProfileReport> = {},
  ): WasmProfileReport => ({
    ok: false,
    code,
    status,
    file: fileLabel,
    exportName: options.exportName ?? null,
    trap: null,
    reason: null,
    detail,
    steps: 0,
    fuelConsumed: 0,
    memoryReads: 0,
    memoryWrites: 0,
    peakMemoryBytes: 0,
    limits: limitEcho,
    hotOffsetsTruncated: false,
    droppedHotOffsetSteps: 0,
    opcodesTruncated: false,
    droppedOpcodeSteps: 0,
    reportTruncated: false,
    functions: [],
    opcodes: [],
    hotOffsets: [],
    ...extra,
  });

  // A hot offset names the line its bytes came from, so the source and the module have
  // to hold the same byte there. A source left over from another module is refused
  // before the module runs.
  if (sourceMap !== null) {
    const problem = checkWasmSourceImage(rawBytes, sourceMap);
    if (problem !== null) {
      return failReport(problem.code, problem.code, problem.detail);
    }
  }

  const features = normalizeWasmFeatures(options.features);
  const decoded = decodeWasmModule(rawBytes, { features });
  if (!decoded.ok) {
    return failReport("decode-error", "decode-error", decoded.error);
  }

  const mnemonicCache = new Map<number, string>();
  const exportNameByFunc = new Map<number, string>();
  for (let i = 0; i < decoded.module.exports.length; i++) {
    const exp = decoded.module.exports[i]!;
    if (exp.kind === "func" && !exportNameByFunc.has(exp.index)) {
      exportNameByFunc.set(exp.index, exp.name);
    }
  }

  const funcSteps = new Map<number, number>();
  const funcCalls = new Map<number, number>();
  const opCounts = new Map<number, { opcode: number; subOpcode: number; mnemonic: string; steps: number }>();
  const offCounts = new Map<number, { funcIndex: number; byteOffset: number; mnemonic: string; steps: number }>();
  let hotOffsetsTruncated = false;
  let droppedHotOffsetSteps = 0;
  let opcodesTruncated = false;
  let droppedOpcodeSteps = 0;
  let memoryReads = 0;
  let memoryWrites = 0;

  const hooks: DebugHooks = {
    onStep: (ev: StepTraceEvent) => {
      funcSteps.set(ev.funcIndex, (funcSteps.get(ev.funcIndex) ?? 0) + 1);
      const mnem = resolveInsnMnemonic(
        rawBytes,
        decoded.module,
        ev.funcIndex,
        ev.pc,
        ev.opcode,
        ev.subOpcode,
        mnemonicCache,
        features,
      );
      const opKey = (ev.opcode << 16) | (ev.subOpcode < 0 ? 0xffff : ev.subOpcode & 0xffff);
      const existingOp = opCounts.get(opKey);
      if (existingOp !== undefined) {
        existingOp.steps += 1;
      } else if (opCounts.size < maxBuckets) {
        opCounts.set(opKey, { opcode: ev.opcode, subOpcode: ev.subOpcode, mnemonic: mnem, steps: 1 });
      } else {
        opcodesTruncated = true;
        droppedOpcodeSteps += 1;
      }
      const existingOff = offCounts.get(ev.byteOffset);
      if (existingOff !== undefined) {
        existingOff.steps += 1;
      } else if (offCounts.size < maxBuckets) {
        offCounts.set(ev.byteOffset, { funcIndex: ev.funcIndex, byteOffset: ev.byteOffset, mnemonic: mnem, steps: 1 });
      } else {
        hotOffsetsTruncated = true;
        droppedHotOffsetSteps += 1;
      }
    },
    onCall: (ev: CallEvent) => {
      funcCalls.set(ev.calleeFunc, (funcCalls.get(ev.calleeFunc) ?? 0) + 1);
    },
    onReturn: null,
    onMemoryAccess: (ev: MemoryAccessEvent) => {
      if (ev.isWrite) memoryWrites += 1;
      else memoryReads += 1;
    },
  };

  const limits: Partial<RuntimeLimits> = { fuel, timeoutMs, maxMemoryBytes, maxCallDepth };
  const memImports = buildHostMemoryImports(decoded.module, maxMemoryBytes);
  const stdinBytesForWasi =
    options.stdinBytes !== undefined && options.stdinBytes !== null
      ? new Uint8Array(options.stdinBytes)
      : new Uint8Array(0);
  const wasiRes = buildWasiPreview1Imports(decoded.module, {
    argv: options.argv,
    stdin: stdinBytesForWasi,
    fixtureDir: options.fixtureDir ?? null,
    testSeed: options.wasiTestSeed ?? null,
    stdoutCap: clampProfileWasiCap(options.stdoutCap, maxReportBytes),
    stderrCap: clampProfileWasiCap(options.stderrCap, maxReportBytes),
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

  try {
  const instRes = instantiateModule(decoded.module, { limits, imports, hooks, features });
  if (!instRes.ok) {
    const startExportName = options.exportName ?? null;
    const startOverhead =
      768 +
      jsonStringByteLength(fileLabel) +
      (startExportName !== null ? jsonStringByteLength(startExportName) : 4);
    const startBudget = {
      remaining: maxReportBytes > startOverhead ? maxReportBytes - startOverhead : 0,
      truncated: false,
    };
    const startWasi = wasiHost !== null ? budgetWasiSummary(wasiHost.summary(), startBudget) : undefined;
    if (wasiHost !== null && wasiHost.exited && startWasi !== undefined) {
      const exitOk = startWasi.exitCode === 0;
      return {
        ok: exitOk,
        code: exitOk ? "profiled" : "wasi-exit",
        status: "exited",
        file: fileLabel,
        exportName: startExportName,
        trap: null,
        reason: null,
        detail: exitOk ? null : `proc_exit(${String(startWasi.exitCode)})`,
        steps: 0,
        fuelConsumed: 0,
        memoryReads,
        memoryWrites,
        peakMemoryBytes: 0,
        limits: limitEcho,
        hotOffsetsTruncated,
        droppedHotOffsetSteps,
        opcodesTruncated,
        droppedOpcodeSteps,
        reportTruncated: startBudget.truncated,
        functions: [],
        opcodes: [],
        hotOffsets: [],
        wasi: startWasi,
      };
    }
    return failReport(
      instRes.trap !== null ? "trapped" : "instantiate-error",
      instRes.trap !== null ? "trapped" : "instantiate-error",
      instRes.detail,
      {
        trap: instRes.trap,
        reportTruncated: startBudget.truncated,
        ...(startWasi !== undefined ? { wasi: startWasi } : {}),
      },
    );
  }

  const inst = instRes.instance;
  // Reset hot counters after start-function initialization so the export invocation's
  // per-function, per-opcode, and per-offset shares sum accurately against `res.steps`.
  funcSteps.clear();
  funcCalls.clear();
  opCounts.clear();
  offCounts.clear();
  hotOffsetsTruncated = false;
  droppedHotOffsetSteps = 0;
  opcodesTruncated = false;
  droppedOpcodeSteps = 0;
  memoryReads = 0;
  memoryWrites = 0;
  let exportName = options.exportName ?? null;
  if (exportName === null || exportName === "") {
    exportName = resolveDefaultExport(decoded.module.exports);
    if (exportName === null) {
      return failReport("no-export", "prepare-error", "no function export specified and module has no single or standard entrypoint");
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
      return failReport("memory-out-of-bounds", "prepare-error", `stdin (${String(stdinBytes.length)} B) exceeds linear memory 0 (${String(mem0.length)} B)`);
    }
    for (let i = 0; i < stdinBytes.length; i++) mem0[i] = (stdinBytes[i] as number) & 0xff;
  }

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
  const peakMemoryBytes = inst.memories.length > 0 ? inst.memories[0]!.bytes.length : 0;
  const totalSteps = res.status === "returned" || res.status === "trapped" || res.status === "stopped" ? res.steps : 0;
  const fuelConsumed = res.status === "returned" || res.status === "trapped" || res.status === "stopped" ? res.fuelConsumed : 0;

  const functions: WasmHotFunc[] = [];
  funcSteps.forEach((steps, funcIndex) => {
    functions.push({
      funcIndex,
      exportName: exportNameByFunc.get(funcIndex) ?? null,
      steps,
      calls: funcCalls.get(funcIndex) ?? 0,
      sharePermille: sharePermille(steps, totalSteps),
    });
  });
  functions.sort((a, b) => (b.steps !== a.steps ? b.steps - a.steps : a.funcIndex - b.funcIndex));

  const opcodes: WasmHotOpcode[] = [];
  opCounts.forEach((entry) => {
    opcodes.push({
      mnemonic: entry.mnemonic,
      opcode: entry.opcode,
      subOpcode: entry.subOpcode,
      steps: entry.steps,
      sharePermille: sharePermille(entry.steps, totalSteps),
    });
  });
  opcodes.sort((a, b) => (b.steps !== a.steps ? b.steps - a.steps : a.opcode - b.opcode));

  // Sort raw offset counts and clip to `--top` FIRST so source context is resolved only for
  // the top K offsets using a single pre-built O(log L) label index and a separate work budget.
  const rawOffs: { funcIndex: number; byteOffset: number; mnemonic: string; steps: number }[] = [];
  let postWork = MAX_WASM_PROFILE_POSTPROCESS_WORK;
  offCounts.forEach((entry) => {
    if (postWork > 0) {
      postWork -= 1;
      rawOffs.push(entry);
    }
  });
  rawOffs.sort((a, b) => (b.steps !== a.steps ? b.steps - a.steps : a.byteOffset - b.byteOffset));
  const topRawOffs = rawOffs.slice(0, top);

  const labelIndex: IndexedLabels | null =
    sourceMap !== null && topRawOffs.length > 0
      ? buildLabelIndex(sourceMap, postWork > 0 ? postWork : 0)
      : null;

  // Enforce an aggregate report byte budget BEFORE serializing, deduplicating shared
  // source context lines across hot offsets and accounting for exact JSON string escaping.
  const headerOverhead =
    768 +
    jsonStringByteLength(fileLabel) +
    (exportName !== null ? jsonStringByteLength(exportName) : 4);
  const reportBudget = { remaining: maxReportBytes - headerOverhead, truncated: false };
  if (reportBudget.remaining < 0) reportBudget.remaining = 0;

  const clippedFuncs: WasmHotFunc[] = [];
  const funcLimit = functions.length < top ? functions.length : top;
  for (let i = 0; i < funcLimit; i++) {
    const f = functions[i]!;
    const safeName = f.exportName !== null ? truncateUtf8(f.exportName, 256) : null;
    const cost = 128 + (safeName !== null ? jsonStringByteLength(safeName) : 4);
    if (reportBudget.remaining < cost) {
      reportBudget.truncated = true;
      break;
    }
    reportBudget.remaining -= cost;
    clippedFuncs.push({ ...f, exportName: safeName });
  }

  const clippedOps: WasmHotOpcode[] = [];
  const opLimit = opcodes.length < top ? opcodes.length : top;
  for (let i = 0; i < opLimit; i++) {
    const o = opcodes[i]!;
    const cost = 112 + jsonStringByteLength(o.mnemonic);
    if (reportBudget.remaining < cost) {
      reportBudget.truncated = true;
      break;
    }
    reportBudget.remaining -= cost;
    clippedOps.push(o);
  }

  const seenContextLines = new Set<number>();
  const clippedOffs: WasmHotOffset[] = [];
  for (let i = 0; i < topRawOffs.length; i++) {
    const entry = topRawOffs[i]!;
    const entryCost = 144 + jsonStringByteLength(entry.mnemonic);
    if (reportBudget.remaining < entryCost) {
      reportBudget.truncated = true;
      hotOffsetsTruncated = true;
      break;
    }
    reportBudget.remaining -= entryCost;
    clippedOffs.push({
      funcIndex: entry.funcIndex,
      byteOffset: entry.byteOffset,
      mnemonic: entry.mnemonic,
      steps: entry.steps,
      sharePermille: sharePermille(entry.steps, totalSteps),
      source:
        sourceMap !== null && labelIndex !== null
          ? indexedSourceForOffset(sourceMap, labelIndex, entry.byteOffset, seenContextLines, reportBudget)
          : null,
    });
  }

  const budgetedWasi = wasiHost !== null ? budgetWasiSummary(wasiHost.summary(), reportBudget) : undefined;

  if (res.status === "returned") {
    return {
      ok: true,
      code: "profiled",
      status: "returned",
      file: fileLabel,
      exportName,
      trap: null,
      reason: null,
      detail: null,
      steps: totalSteps,
      fuelConsumed,
      memoryReads,
      memoryWrites,
      peakMemoryBytes,
      limits: limitEcho,
      hotOffsetsTruncated,
      droppedHotOffsetSteps,
      opcodesTruncated,
      droppedOpcodeSteps,
      reportTruncated: reportBudget.truncated,
      functions: clippedFuncs,
      opcodes: clippedOps,
      hotOffsets: clippedOffs,
      ...(budgetedWasi !== undefined ? { wasi: budgetedWasi } : {}),
    };
  }

  if (res.status === "trapped") {
    if (wasiHost !== null && wasiHost.exited && budgetedWasi !== undefined) {
      const exitOk = budgetedWasi.exitCode === 0;
      return {
        ok: exitOk,
        code: exitOk ? "profiled" : "wasi-exit",
        status: "exited",
        file: fileLabel,
        exportName,
        trap: null,
        reason: null,
        detail: exitOk ? null : `proc_exit(${String(budgetedWasi.exitCode)})`,
        steps: totalSteps,
        fuelConsumed,
        memoryReads,
        memoryWrites,
        peakMemoryBytes,
        limits: limitEcho,
        hotOffsetsTruncated,
        droppedHotOffsetSteps,
        opcodesTruncated,
        droppedOpcodeSteps,
        reportTruncated: reportBudget.truncated,
        functions: clippedFuncs,
        opcodes: clippedOps,
        hotOffsets: clippedOffs,
        wasi: budgetedWasi,
      };
    }
    return {
      ok: false,
      code: "trapped",
      status: "trapped",
      file: fileLabel,
      exportName,
      trap: res.trap,
      reason: null,
      detail: res.detail,
      steps: totalSteps,
      fuelConsumed,
      memoryReads,
      memoryWrites,
      peakMemoryBytes,
      limits: limitEcho,
      hotOffsetsTruncated,
      droppedHotOffsetSteps,
      opcodesTruncated,
      droppedOpcodeSteps,
      reportTruncated: reportBudget.truncated,
      functions: clippedFuncs,
      opcodes: clippedOps,
      hotOffsets: clippedOffs,
      ...(budgetedWasi !== undefined ? { wasi: budgetedWasi } : {}),
    };
  }

  if (res.status === "stopped") {
    return {
      ok: false,
      code: res.reason,
      status: "stopped",
      file: fileLabel,
      exportName,
      trap: null,
      reason: res.reason,
      detail: res.detail,
      steps: totalSteps,
      fuelConsumed,
      memoryReads,
      memoryWrites,
      peakMemoryBytes,
      limits: limitEcho,
      hotOffsetsTruncated,
      droppedHotOffsetSteps,
      opcodesTruncated,
      droppedOpcodeSteps,
      reportTruncated: reportBudget.truncated,
      functions: clippedFuncs,
      opcodes: clippedOps,
      hotOffsets: clippedOffs,
      ...(budgetedWasi !== undefined ? { wasi: budgetedWasi } : {}),
    };
  }

  return failReport("stopped", "stopped", "execution stopped unexpectedly", {
    exportName,
    reportTruncated: reportBudget.truncated,
    ...(budgetedWasi !== undefined ? { wasi: budgetedWasi } : {}),
  });
  } finally {
    if (wasiHost !== null) {
      wasiHost.closeAll();
    }
  }
}
