/**
 * `zero fuzz --wasm <path>`: deterministic seeded fuzzer running `.wasm` modules inside the
 * built-in WebAssembly stepping interpreter (`src/wasm/interp/`) with fuel, wall-clock
 * timeout, call-depth, and linear-memory caps.
 *
 * Uses `src/fuzz/inputs.ts` (`createRng`, `caseInput`, `shrinkInput`) so every fuzzing run
 * is 100% reproducible across Node and `scriptc --strict` from `(seed, iterations)` alone.
 * Each iteration runs in a fresh `WasmInstance` so linear memory and mutable globals never
 * leak across cases. Distinct traps are deduplicated by `(trap, funcIndex, byteOffset)` and
 * shrunk towards the shortest reproducing input.
 *
 * Nothing in this module links an external WebAssembly engine or modifies the `.wasm` bytes.
 */
import { caseInput, createRng, shrinkInput } from "../fuzz/inputs.ts";
import { SHRINK_BUDGET, type FuzzOutcomeCount } from "../fuzz/runner.ts";
import { sourceForOffset, type SourceContext, type SourceContextLine } from "../host/source-json.ts";
import type { ByteSourceMap } from "../verify/source-map.ts";
import { decodeWasmInstructions } from "./decode.ts";
import { truncateUtf8 } from "./profile.ts";
import { checkWasmSourceImage } from "./source.ts";
import { buildHostMemoryImports } from "./trace.ts";
import {
  DEFAULT_LIMITS,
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
  prepareCall,
  run,
  v128Val,
  type DebugHooks,
  type ImportEntry,
  type RuntimeLimits,
  type TrapKind,
  type WasmModule,
  type WasmValue,
} from "./interp/index.ts";
import { EMPTY_WASM_FEATURES, normalizeWasmFeatures, type WasmFeatureSet, type WasmFuncType } from "./types.ts";

export const DEFAULT_WASM_FUZZ_ITERATIONS = 100;
export const DEFAULT_WASM_FUZZ_SEED = 1;
export const DEFAULT_WASM_FUZZ_MAX_INPUT = 4096;
export const DEFAULT_WASM_FUZZ_SHOW = 64;
/** Maximum bytes of a shrunk input echoed as hex per fault entry. */
export const MAX_WASM_FUZZ_SHOW = 4096;
/** Maximum distinct deduplicated trap entries stored in a single fuzz report. */
export const MAX_WASM_FUZZ_FAULTS = 256;
/** Maximum UTF-8 bytes kept for a single author comment in a fuzz report. */
export const MAX_WASM_FUZZ_COMMENT_BYTES = 512;
/** Maximum UTF-8 bytes kept for a single raw source context line in a fuzz report. */
export const MAX_WASM_FUZZ_CONTEXT_LINE_BYTES = 512;
/** Maximum source context lines kept for a single fault entry. */
export const MAX_WASM_FUZZ_CONTEXT_LINES = 3;
/** Maximum UTF-8 bytes kept for a source file path in a fuzz report. */
export const MAX_WASM_FUZZ_FILE_BYTES = 256;
/** Maximum UTF-8 bytes kept for a source label in a fuzz report. */
export const MAX_WASM_FUZZ_LABEL_BYTES = 256;
/** Maximum UTF-8 bytes kept for the export name and paths the report echoes back. */
export const MAX_WASM_FUZZ_NAME_BYTES = 256;
/** The smallest report budget a caller can ask for, which still has to hold the header. */
export const MIN_WASM_FUZZ_REPORT_BYTES = 4096;
/** Maximum aggregate serialized JSON bytes for a single fuzz report. */
export const MAX_WASM_FUZZ_REPORT_BYTES = 1_048_576;

export type WasmFuzzOracle = {
  assertStdoutContains?: readonly string[];
  assertStdoutNotContains?: readonly string[];
  assertExit?: number | null;
};

export type WasmFuzzOptions = {
  wasmBytes: Uint8Array;
  filePath: string;
  exportName?: string | null;
  sourcePath?: string | null;
  sourceMap?: ByteSourceMap | null;
  seed?: number;
  iterations?: number;
  seeds?: readonly (readonly number[])[];
  maxInput?: number;
  show?: number;
  shrink?: boolean;
  fuel?: number;
  timeoutMs?: number;
  maxMemoryBytes?: number;
  maxCallDepth?: number;
  /** Optional cap on distinct tracked fault entries (clamped to MAX_WASM_FUZZ_FAULTS). */
  maxFaults?: number;
  /** Optional aggregate JSON byte budget for the report (clamped to MAX_WASM_FUZZ_REPORT_BYTES). */
  maxReportBytes?: number;
  /** Optional per-case DebugHooks factory for coverage collection (main iterations only, never shrinks). */
  coverageHooksFactory?: (() => DebugHooks | null) | null;
  /** Optional callback after each main iteration finishes with its outcome kind. */
  onCaseComplete?: ((outcome: string) => void) | null;
  /** Opt-in WebAssembly extension authorizations (default empty). */
  features?: WasmFeatureSet;
  /** Optional argv passed to WASI `args_get` / `args_sizes_get`. */
  argv?: readonly string[];
  /** Optional read-only `/fixture` directory for WASI modules. */
  fixtureDir?: string | null;
  /** Optional deterministic seed for WASI `clock_time_get` and `random_get`. */
  wasiTestSeed?: number | null;
  /** When true, treat fuel exhaustion / timeout stops as fuzz crashes (opt-in; default false). */
  crashOnExhaustion?: boolean;
  /** Optional stdout/exit-code invariant assertions; any violation on a clean exit is recorded and shrunk as a crash. */
  oracle?: WasmFuzzOracle | null;
};

export type WasmFuzzFault = {
  trap: TrapKind;
  detail: string;
  funcIndex: number;
  pc: number;
  byteOffset: number;
  mnemonic: string;
  source: SourceContext | null;
  /** True when the byte budget dropped part of this fault's source context. */
  sourceTruncated: boolean;
  input: string;
  inputLength: number;
  inputTruncated: boolean;
  iteration: number;
  occurrences: number;
};

export type WasmFuzzReport = {
  ok: boolean;
  code: string;
  mode: "wasm-interp";
  file: string;
  exportName: string;
  source: string | null;
  seed: number;
  iterations: number;
  cases: number;
  crashes: number;
  shrinkCases: number;
  fuelExhausted: number;
  timeouts: number;
  outcomes: FuzzOutcomeCount[];
  limits: {
    fuel: number;
    timeoutMs: number;
    maxMemoryBytes: number;
    maxCallDepth: number;
    maxInput: number;
  };
  faultsTruncated: boolean;
  omittedFaults: number;
  /** True when the aggregate byte budget dropped fault entries or their source context. */
  reportTruncated: boolean;
  faults: WasmFuzzFault[];
};

export type WasmFuzzResult =
  | { kind: "report"; report: WasmFuzzReport }
  | {
      kind: "refusal";
      code: string;
      detail: string;
      status: number;
      /** The source line that carries the refused byte, when the refusal has one. */
      line?: number;
    };

function inputHex(input: readonly number[], show: number): string {
  let out = "";
  const limit = input.length < show ? input.length : show;
  for (let i = 0; i < limit; i++) {
    out += (input[i] as number).toString(16).padStart(2, "0");
  }
  return out;
}

function boundFuzzSource(
  ctx: SourceContext,
  seenCommentLines: Set<number>,
  seenContextLines: Set<number>,
): SourceContext {
  let authorComment = "";
  if (ctx.authorComment !== "") {
    if (ctx.line === null || !seenCommentLines.has(ctx.line)) {
      authorComment = truncateUtf8(ctx.authorComment, MAX_WASM_FUZZ_COMMENT_BYTES);
      if (ctx.line !== null) {
        seenCommentLines.add(ctx.line);
      }
    }
  }
  const contextLines: SourceContextLine[] = [];
  for (let i = 0; i < ctx.contextLines.length; i++) {
    if (contextLines.length >= MAX_WASM_FUZZ_CONTEXT_LINES) break;
    const cl = ctx.contextLines[i]!;
    if (seenContextLines.has(cl.line)) continue;
    seenContextLines.add(cl.line);
    contextLines.push({
      line: cl.line,
      text: truncateUtf8(cl.text, MAX_WASM_FUZZ_CONTEXT_LINE_BYTES),
    });
  }
  return {
    file: truncateUtf8(ctx.file, MAX_WASM_FUZZ_FILE_BYTES),
    line: ctx.line,
    label: ctx.label !== null ? truncateUtf8(ctx.label, MAX_WASM_FUZZ_LABEL_BYTES) : null,
    rangeId: ctx.rangeId !== null ? truncateUtf8(ctx.rangeId, MAX_WASM_FUZZ_LABEL_BYTES) : null,
    offset: ctx.offset,
    authorComment,
    contextLines,
    fromLabelLine: ctx.fromLabelLine,
  };
}

/** The UTF-8 byte length of a string, the way a written JSON file measures it. */
function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      bytes += 4;
      i += 1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/** The exact serialized size of one fault entry, escapes and all. */
function faultBytes(fault: WasmFuzzFault): number {
  const text = JSON.stringify(fault);
  return text === undefined ? 4 : utf8ByteLength(text);
}

/** The exact serialized size of the report's fields other than its fault entries. */
function headerBytes(report: WasmFuzzReport): number {
  const text = JSON.stringify(report);
  return text === undefined ? 4 : utf8ByteLength(text);
}

/** Resolves a faulting instruction's mnemonic from the already-decoded interpreter module without re-decoding custom sections. */
function resolveFuzzFaultMnemonic(
  rawBytes: Uint8Array,
  mod: WasmModule,
  funcIndex: number,
  pc: number,
  cache: Map<number, string>,
  features: WasmFeatureSet,
): string {
  const body = mod.codes[funcIndex - mod.importedFuncCount];
  const insn = body !== undefined ? body.insns[pc] : undefined;
  if (insn === undefined) return "unknown";
  const opKey = (insn.opcode << 16) | (insn.subOpcode < 0 ? 0xffff : insn.subOpcode & 0xffff);
  const hit = cache.get(opKey);
  if (hit !== undefined) return hit;
  let mnem = "0x" + insn.opcode.toString(16).padStart(2, "0");
  if (insn.opcode === 0x0e) {
    mnem = "br_table";
  } else if (insn.length > 0 && insn.length <= 64 && insn.byteOffset + insn.length <= rawBytes.length) {
    const slice: number[] = [];
    for (let i = 0; i < insn.length; i++) slice.push(rawBytes[insn.byteOffset + i] as number);
    const dec = decodeWasmInstructions(slice, { simd: true, memory64: mod.memory0Is64, threads: true, features, requireEnd: false });
    if (dec.ok && dec.insns.length > 0) {
      mnem = dec.insns[0]!.mnemonic;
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

function readU32Padded(bytes: readonly number[], offset: number): number {
  const b0 = offset < bytes.length ? (bytes[offset] as number) : 0;
  const b1 = offset + 1 < bytes.length ? (bytes[offset + 1] as number) : 0;
  const b2 = offset + 2 < bytes.length ? (bytes[offset + 2] as number) : 0;
  const b3 = offset + 3 < bytes.length ? (bytes[offset + 3] as number) : 0;
  return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
}

function buildFuzzArgs(
  ft: WasmFuncType,
  input: readonly number[],
  hasMemory: boolean,
  isMemory64: boolean,
): WasmValue[] {
  // Standard `(ptr, len) -> ...` leaf ABI passes `(0, input.length)` when linear memory exists,
  // gated on memory address width so wasm32 `(i64, i64)` exports stay untouched.
  if (hasMemory && ft.params.length === 2) {
    if (isMemory64 && ft.params[0] === "i64" && ft.params[1] === "i64") {
      return [i64Val(0, 0), i64Val(input.length >>> 0, Math.floor(input.length / 0x100000000) >>> 0)];
    }
    if (!isMemory64 && ft.params[0] === "i32" && ft.params[1] === "i32") {
      return [i32Val(0), i32Val(input.length)];
    }
  }
  const out: WasmValue[] = [];
  let cursor = 0;
  for (let i = 0; i < ft.params.length; i++) {
    const pt = ft.params[i]!;
    if (pt === "i32") {
      out.push(i32Val(readU32Padded(input, cursor)));
      cursor += 4;
    } else if (pt === "i64") {
      const lo = readU32Padded(input, cursor);
      const hi = readU32Padded(input, cursor + 4);
      out.push(i64Val(lo, hi));
      cursor += 8;
    } else if (pt === "f32") {
      out.push(f32BitsVal(readU32Padded(input, cursor)));
      cursor += 4;
    } else if (pt === "f64") {
      out.push(f64BitsVal(readU32Padded(input, cursor), readU32Padded(input, cursor + 4)));
      cursor += 8;
    } else if (pt === "v128") {
      out.push(
        v128Val(
          readU32Padded(input, cursor),
          readU32Padded(input, cursor + 4),
          readU32Padded(input, cursor + 8),
          readU32Padded(input, cursor + 12),
        ),
      );
      cursor += 16;
    } else if (pt === "externref") {
      const handle = readU32Padded(input, cursor);
      out.push(handle === 0 ? externRefVal(null) : externRefVal(handle));
      cursor += 4;
    } else if (pt === "funcref") {
      out.push(funcRefVal(null));
    } else {
      out.push(i32Val(0));
    }
  }
  return out;
}

type SingleCaseOutcome =
  | { kind: "returned" }
  | { kind: "trapped"; trap: TrapKind; detail: string; funcIndex: number; pc: number; byteOffset: number }
  | { kind: "out-of-fuel" }
  | { kind: "timeout" }
  | { kind: "refusal"; code: string; detail: string };

type WasmFuzzWasiConfig = {
  argv?: readonly string[];
  fixtureDir?: string | null;
  testSeed?: number | null;
};

function combineWasmFuzzImports(
  memImports: readonly ImportEntry[] | null,
  wasiImports: readonly ImportEntry[],
): ImportEntry[] | null {
  const out: ImportEntry[] = [];
  if (memImports !== null) {
    for (let i = 0; i < memImports.length; i++) out.push(memImports[i]!);
  }
  for (let i = 0; i < wasiImports.length; i++) out.push(wasiImports[i]!);
  return out.length > 0 ? out : null;
}

function isPanicWasiExitCode(code: number): boolean {
  return code === 101 || (code >= 128 && code <= 255);
}

function checkWasiOracle(
  wasiHost: WasiPreview1Host | null,
  oracle: WasmFuzzOracle | null | undefined,
): string | null {
  if (oracle === undefined || oracle === null) return null;
  const exitCode = wasiHost !== null && wasiHost.exited && wasiHost.exitCode !== null ? wasiHost.exitCode : 0;
  if (oracle.assertExit !== undefined && oracle.assertExit !== null && exitCode !== oracle.assertExit) {
    return "oracle-exit:" + String(exitCode) + "!=" + String(oracle.assertExit);
  }
  const hasContains = oracle.assertStdoutContains !== undefined && oracle.assertStdoutContains.length > 0;
  const hasNotContains = oracle.assertStdoutNotContains !== undefined && oracle.assertStdoutNotContains.length > 0;
  if (!hasContains && !hasNotContains) return null;
  const summary = wasiHost !== null ? wasiHost.summary() : null;
  const stdoutHex = summary !== null ? summary.stdoutHex : "";
  const stdoutTruncated = summary !== null ? summary.stdoutTruncated : false;
  const stdoutText = Buffer.from(stdoutHex, "hex").toString("utf8");
  if (hasNotContains && oracle.assertStdoutNotContains !== undefined) {
    for (let i = 0; i < oracle.assertStdoutNotContains.length; i++) {
      const forbidden = oracle.assertStdoutNotContains[i] as string;
      if (stdoutText.indexOf(forbidden) >= 0) {
        return "oracle-stdout-forbidden:" + String(i);
      }
    }
    if (stdoutTruncated) {
      return "oracle-stdout-truncated";
    }
  }
  if (hasContains && oracle.assertStdoutContains !== undefined) {
    for (let i = 0; i < oracle.assertStdoutContains.length; i++) {
      const required = oracle.assertStdoutContains[i] as string;
      if (stdoutText.indexOf(required) < 0) {
        return stdoutTruncated ? "oracle-stdout-truncated" : "oracle-stdout-missing:" + String(i);
      }
    }
  }
  return null;
}

function runOneFuzzCase(
  mod: WasmModule,
  exportName: string,
  funcType: WasmFuncType,
  input: readonly number[],
  limits: Partial<RuntimeLimits>,
  hooks: DebugHooks | null = null,
  wasiCfg: WasmFuzzWasiConfig = {},
  oracle: WasmFuzzOracle | null = null,
  crashOnExhaustion: boolean = false,
  features: WasmFeatureSet = EMPTY_WASM_FEATURES,
): SingleCaseOutcome {
  const maxMemBytes = limits.maxMemoryBytes ?? DEFAULT_LIMITS.maxMemoryBytes;
  const memImports = buildHostMemoryImports(mod, maxMemBytes);
  const stdinBytes = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i++) stdinBytes[i] = (input[i] as number) & 0xff;
  const wasiRes = buildWasiPreview1Imports(mod, {
    argv: wasiCfg.argv,
    stdin: stdinBytes,
    fixtureDir: wasiCfg.fixtureDir ?? null,
    testSeed: wasiCfg.testSeed ?? null,
    stdoutCap: 65536,
    stderrCap: 65536,
    allowTraceRuntimeImports: true,
    allowFuzzRuntimeImports: true,
  });
  if (!wasiRes.ok) {
    return { kind: "refusal", code: wasiRes.code, detail: wasiRes.detail };
  }
  const wasiHost: WasiPreview1Host | null = wasiRes.host;
  const imports = combineWasmFuzzImports(memImports, wasiRes.imports);
  try {
    const instRes = instantiateModule(mod, { limits, imports, hooks, features });
    if (!instRes.ok) {
      if (wasiHost !== null && wasiHost.exited) {
        if (wasiHost.exitCode !== null && isPanicWasiExitCode(wasiHost.exitCode)) {
          return {
            kind: "trapped",
            trap: "unreachable",
            detail: `wasi proc_exit(${String(wasiHost.exitCode)}) panic`,
            funcIndex: -1,
            pc: -1,
            byteOffset: 0,
          };
        }
        const viol = checkWasiOracle(wasiHost, oracle);
        if (viol !== null) {
          return { kind: "trapped", trap: "unreachable", detail: viol, funcIndex: -1, pc: -1, byteOffset: 0 };
        }
        return { kind: "returned" };
      }
      if (instRes.trap !== null) {
        return { kind: "trapped", trap: instRes.trap, detail: instRes.detail, funcIndex: -1, pc: -1, byteOffset: 0 };
      }
      return { kind: "refusal", code: "instantiate-error", detail: instRes.detail };
    }
    const inst = instRes.instance;
    // For non-WASI modules, seed linear memory 0 with input bytes; WASI modules read stdin via fd_read(0).
    if (wasiHost === null && inst.memories.length > 0 && input.length > 0) {
      const mem0 = inst.memories[0]!.bytes;
      const n = input.length < mem0.length ? input.length : mem0.length;
      for (let i = 0; i < n; i++) {
        mem0[i] = (input[i] as number) & 0xff;
      }
    }
    const args = buildFuzzArgs(funcType, input, inst.memories.length > 0, mod.memory0Is64);
    const prep = prepareCall(inst, exportName, args);
    if (!prep.ok) {
      return { kind: "refusal", code: "prepare-error", detail: prep.detail };
    }
    const res = run(inst);
    if (res.status === "returned") {
      const viol = checkWasiOracle(wasiHost, oracle);
      if (viol !== null) {
        return { kind: "trapped", trap: "unreachable", detail: viol, funcIndex: -1, pc: -1, byteOffset: 0 };
      }
      return { kind: "returned" };
    }
    if (res.status === "trapped") {
      if (wasiHost !== null && wasiHost.exited) {
        if (wasiHost.exitCode !== null && isPanicWasiExitCode(wasiHost.exitCode)) {
          return {
            kind: "trapped",
            trap: "unreachable",
            detail: `wasi proc_exit(${String(wasiHost.exitCode)}) panic`,
            funcIndex: res.funcIndex,
            pc: res.pc,
            byteOffset: res.byteOffset,
          };
        }
        const viol = checkWasiOracle(wasiHost, oracle);
        if (viol !== null) {
          return { kind: "trapped", trap: "unreachable", detail: viol, funcIndex: -1, pc: -1, byteOffset: 0 };
        }
        return { kind: "returned" };
      }
      return {
        kind: "trapped",
        trap: res.trap,
        detail: res.detail,
        funcIndex: res.funcIndex,
        pc: res.pc,
        byteOffset: res.byteOffset,
      };
    }
    if (res.status === "stopped") {
      if (crashOnExhaustion && (res.reason === "out-of-fuel" || res.reason === "timeout")) {
        return {
          kind: "trapped",
          trap: "unreachable",
          detail: "exhaustion: " + res.reason,
          funcIndex: res.funcIndex,
          pc: res.pc,
          byteOffset: res.byteOffset,
        };
      }
      if (res.reason === "out-of-fuel") return { kind: "out-of-fuel" };
      if (res.reason === "timeout") return { kind: "timeout" };
      return { kind: "returned" };
    }
    return { kind: "returned" };
  } finally {
    if (wasiHost !== null) {
      wasiHost.closeAll();
    }
  }
}

/**
 * Fuzzes a `.wasm` binary module inside the stepping interpreter with fuel, timeout, and
 * memory caps, shrinking each distinct trap input to a minimal reproducer.
 */
export function runWasmFuzz(options: WasmFuzzOptions): WasmFuzzResult {
  const seed = options.seed ?? DEFAULT_WASM_FUZZ_SEED;
  const iterations = options.iterations ?? DEFAULT_WASM_FUZZ_ITERATIONS;
  const seeds = options.seeds ?? [];
  const maxInput = options.maxInput ?? DEFAULT_WASM_FUZZ_MAX_INPUT;
  const rawShow = options.show ?? DEFAULT_WASM_FUZZ_SHOW;
  const show = rawShow < 0 ? 0 : rawShow > MAX_WASM_FUZZ_SHOW ? MAX_WASM_FUZZ_SHOW : rawShow;
  const shrink = options.shrink ?? true;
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
  const sourceMap = options.sourceMap ?? null;
  const requestedMaxFaults = options.maxFaults ?? MAX_WASM_FUZZ_FAULTS;
  const maxFaults =
    requestedMaxFaults < 1
      ? 1
      : requestedMaxFaults > MAX_WASM_FUZZ_FAULTS
        ? MAX_WASM_FUZZ_FAULTS
        : requestedMaxFaults;
  const requestedReportBytes = options.maxReportBytes ?? MAX_WASM_FUZZ_REPORT_BYTES;
  const maxReportBytes =
    requestedReportBytes < MIN_WASM_FUZZ_REPORT_BYTES
      ? MIN_WASM_FUZZ_REPORT_BYTES
      : requestedReportBytes > MAX_WASM_FUZZ_REPORT_BYTES
        ? MAX_WASM_FUZZ_REPORT_BYTES
        : requestedReportBytes;

  // A line is only evidence about a fault when the source and the module hold the same
  // byte at that offset, so a source that disagrees is refused before any case runs.
  if (sourceMap !== null) {
    const problem = checkWasmSourceImage(options.wasmBytes, sourceMap);
    if (problem !== null) {
      return { kind: "refusal", code: problem.code, detail: problem.detail, status: 1, line: problem.line };
    }
  }

  const features = normalizeWasmFeatures(options.features);
  const decoded = decodeWasmModule(options.wasmBytes, { features });
  if (!decoded.ok) {
    return { kind: "refusal", code: "decode-error", detail: decoded.error, status: 1 };
  }

  const mod = decoded.module;
  let exportName = options.exportName ?? null;
  if (exportName === null || exportName === "") {
    exportName = resolveDefaultExport(mod.exports);
    if (exportName === null) {
      return {
        kind: "refusal",
        code: "no-export",
        detail: "no function export specified and module has no single or standard entrypoint",
        status: 1,
      };
    }
  }

  // Locate export's function type.
  let expFuncIdx = -1;
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind === "func" && exp.name === exportName) {
      expFuncIdx = exp.index;
      break;
    }
  }
  if (expFuncIdx < mod.importedFuncCount) {
    return {
      kind: "refusal",
      code: "export-not-found",
      detail: `exported function "${exportName}" not found in module`,
      status: 1,
    };
  }
  const typeIdx = mod.funcTypeIndices[expFuncIdx - mod.importedFuncCount];
  const funcType = typeIdx !== undefined ? mod.types[typeIdx] : undefined;
  if (funcType === undefined) {
    return { kind: "refusal", code: "export-not-found", detail: `invalid type for export "${exportName}"`, status: 1 };
  }

  const limits: Partial<RuntimeLimits> = { fuel, timeoutMs, maxMemoryBytes, maxCallDepth };
  const wasiCfg: WasmFuzzWasiConfig = {
    argv: options.argv,
    fixtureDir: options.fixtureDir ?? null,
    testSeed: options.wasiTestSeed ?? seed,
  };

  // Probe instantiation once up-front so memory-cap / validation / missing-import errors fail closed immediately.
  const probeMemImports = buildHostMemoryImports(mod, maxMemoryBytes);
  const probeWasi = buildWasiPreview1Imports(mod, {
    argv: wasiCfg.argv,
    stdin: new Uint8Array(0),
    fixtureDir: wasiCfg.fixtureDir ?? null,
    testSeed: wasiCfg.testSeed ?? null,
    stdoutCap: 65536,
    stderrCap: 65536,
    allowTraceRuntimeImports: true,
    allowFuzzRuntimeImports: true,
  });
  if (!probeWasi.ok) {
    return { kind: "refusal", code: probeWasi.code, detail: probeWasi.detail, status: 1 };
  }
  const probeImports = combineWasmFuzzImports(probeMemImports, probeWasi.imports);
  try {
    const probe = instantiateModule(mod, { limits, imports: probeImports, hooks: null, features });
    if (!probe.ok && !(probeWasi.host !== null && probeWasi.host.exited)) {
      // If a WASI module's (start) function trapped on empty stdin, let the fuzz loop
      // record and shrink the crashing input instead of aborting up-front with a refusal.
      if (!(probeWasi.host !== null && probe.trap !== null)) {
        return {
          kind: "refusal",
          code: probe.trap !== null ? "trapped" : "instantiate-error",
          detail: probe.detail,
          status: 1,
        };
      }
    }
  } finally {
    if (probeWasi.host !== null) {
      probeWasi.host.closeAll();
    }
  }

  const mnemonicCache = new Map<number, string>();
  const rng = createRng(seed);
  const counts = new Map<string, number>();
  const faults = new Map<string, WasmFuzzFault>();
  const seenCommentLines = new Set<number>();
  const seenContextLines = new Set<number>();
  let totalCases = 0;
  let shrinkCases = 0;
  let fuelExhausted = 0;
  let timeouts = 0;
  let faultsTruncated = false;
  let omittedFaults = 0;

  const bumpOutcome = (name: string): void => {
    counts.set(name, (counts.get(name) ?? 0) + 1);
  };

  for (let iteration = 1; iteration <= iterations; iteration++) {
    const input = caseInput(iteration - 1, seeds, rng, maxInput);
    const covHooks =
      options.coverageHooksFactory !== undefined && options.coverageHooksFactory !== null
        ? options.coverageHooksFactory()
        : null;
    const res = runOneFuzzCase(
      mod,
      exportName,
      funcType,
      input,
      limits,
      covHooks,
      wasiCfg,
      options.oracle ?? null,
      options.crashOnExhaustion === true,
      features,
    );
    totalCases += 1;

    if (res.kind === "refusal") {
      if (options.onCaseComplete !== undefined && options.onCaseComplete !== null) {
        options.onCaseComplete("refusal");
      }
      return { kind: "refusal", code: res.code, detail: res.detail, status: 1 };
    }

    if (options.onCaseComplete !== undefined && options.onCaseComplete !== null) {
      options.onCaseComplete(res.kind);
    }

    if (res.kind === "out-of-fuel") {
      fuelExhausted += 1;
      bumpOutcome("out-of-fuel");
      continue;
    }
    if (res.kind === "timeout") {
      timeouts += 1;
      bumpOutcome("timeout");
      continue;
    }
    if (res.kind === "returned") {
      bumpOutcome("returned");
      continue;
    }

    // Trapped!
    bumpOutcome("trapped");
    const isOracleViolation = res.detail.startsWith("oracle-");
    const isWasiPanic = res.detail.startsWith("wasi proc_exit(");
    const key = isOracleViolation
      ? "oracle:" + res.detail
      : isWasiPanic
        ? res.detail + ":" + String(res.funcIndex) + ":" + String(res.byteOffset)
        : res.trap + ":" + String(res.funcIndex) + ":" + String(res.byteOffset);
    const existing = faults.get(key);
    if (existing !== undefined) {
      existing.occurrences += 1;
      continue;
    }
    if (faults.size >= maxFaults) {
      faultsTruncated = true;
      omittedFaults += 1;
      continue;
    }

    let minimal: readonly number[] = input;
    if (shrink && input.length > 0) {
      const shrunk = shrinkInput(
        input,
        (candidate) => {
          const probeRes = runOneFuzzCase(
            mod,
            exportName,
            funcType,
            candidate,
            limits,
            null,
            wasiCfg,
            options.oracle ?? null,
            options.crashOnExhaustion === true,
            features,
          );
          if (probeRes.kind !== "trapped") return false;
          if (isOracleViolation) {
            return probeRes.detail === res.detail;
          }
          if (isWasiPanic) {
            return (
              probeRes.detail === res.detail &&
              probeRes.funcIndex === res.funcIndex &&
              probeRes.byteOffset === res.byteOffset
            );
          }
          return (
            probeRes.trap === res.trap &&
            probeRes.funcIndex === res.funcIndex &&
            probeRes.byteOffset === res.byteOffset
          );
        },
        SHRINK_BUDGET,
      );
      minimal = shrunk.input;
      shrinkCases += shrunk.runs;
      totalCases += shrunk.runs;
    }

    faults.set(key, {
      trap: res.trap,
      detail: res.detail,
      funcIndex: res.funcIndex,
      pc: res.pc,
      byteOffset: res.byteOffset,
      mnemonic: resolveFuzzFaultMnemonic(options.wasmBytes, mod, res.funcIndex, res.pc, mnemonicCache, features),
      source: sourceMap !== null ? boundFuzzSource(sourceForOffset(sourceMap, res.byteOffset), seenCommentLines, seenContextLines) : null,
      sourceTruncated: false,
      input: inputHex(minimal, show),
      inputLength: minimal.length,
      inputTruncated: minimal.length > show,
      iteration,
      occurrences: 1,
    });
  }

  const outcomes: FuzzOutcomeCount[] = [];
  counts.forEach((n, outcome) => {
    outcomes.push({ outcome, cases: n });
  });
  outcomes.sort((a, b) => (a.outcome < b.outcome ? -1 : a.outcome > b.outcome ? 1 : 0));

  const faultList: WasmFuzzFault[] = [];
  faults.forEach((f) => {
    faultList.push(f);
  });
  faultList.sort((a, b) => a.iteration - b.iteration);

  const crashes = faultList.length;

  // The report is serialized as one JSON object, so the bound has to hold for the whole
  // document, not for one entry: a hostile source lets every fault carry its own long
  // label or comment, and the entries then add up past any per-field cap. Spend the
  // budget as entries are admitted, cheapest form first, and say so when it runs out.
  let reportTruncated = false;
  const reportExportName = exportName !== null && exportName !== undefined ? exportName : "";
  const report: WasmFuzzReport = {
    ok: crashes === 0,
    code: crashes === 0 ? "fuzz-clean" : "fuzz-crashed",
    mode: "wasm-interp",
    file: truncateUtf8(options.filePath, MAX_WASM_FUZZ_NAME_BYTES),
    exportName: truncateUtf8(reportExportName, MAX_WASM_FUZZ_NAME_BYTES),
    source:
      options.sourcePath !== null && options.sourcePath !== undefined
        ? truncateUtf8(options.sourcePath, MAX_WASM_FUZZ_NAME_BYTES)
        : null,
    seed,
    iterations,
    cases: totalCases,
    crashes,
    shrinkCases,
    fuelExhausted,
    timeouts,
    outcomes,
    limits: { fuel, timeoutMs, maxMemoryBytes, maxCallDepth, maxInput },
    faultsTruncated,
    omittedFaults,
    reportTruncated: false,
    faults: [],
  };
  // The counters above change by a few digits as the budget drops entries, so the header
  // is measured again before the last answer is given.
  let usedBytes = headerBytes(report);
  for (const fault of faultList) {
    let entry = fault;
    let cost = faultBytes(entry) + 1;
    if (usedBytes + cost > maxReportBytes && fault.source !== null) {
      const stripped: SourceContext = {
        file: fault.source.file,
        line: fault.source.line,
        label: fault.source.label,
        rangeId: fault.source.rangeId,
        offset: fault.source.offset,
        authorComment: "",
        contextLines: [],
        fromLabelLine: fault.source.fromLabelLine,
      };
      const reduced = copyFault(fault, stripped, true);
      const reducedCost = faultBytes(reduced) + 1;
      if (reducedCost < cost) {
        entry = reduced;
        cost = reducedCost;
        reportTruncated = true;
      }
    }
    if (usedBytes + cost > maxReportBytes && entry.source !== null) {
      const bare = copyFault(fault, null, true);
      const bareCost = faultBytes(bare) + 1;
      if (bareCost < cost) {
        entry = bare;
        cost = bareCost;
        reportTruncated = true;
      }
    }
    if (usedBytes + cost > maxReportBytes) {
      reportTruncated = true;
      report.omittedFaults += 1;
      continue;
    }
    usedBytes += cost;
    report.faults.push(entry);
  }
  report.reportTruncated = reportTruncated;
  // The document has to fit whatever the entries cost, so the header is measured again and
  // shed, faults first, until the answer is inside the budget. A caller that asks for less
  // than the header sheds the echoed names too, and the flag says the answer was cut.
  while (headerBytes(report) > maxReportBytes) {
    if (report.faults.length > 0) {
      report.faults.pop();
      report.omittedFaults += 1;
      report.reportTruncated = true;
      continue;
    }
    if (report.source !== null) {
      report.source = null;
      report.reportTruncated = true;
      continue;
    }
    if (report.file !== "") {
      report.file = "";
      report.reportTruncated = true;
      continue;
    }
    if (report.exportName !== "") {
      report.exportName = "";
      report.reportTruncated = true;
      continue;
    }
    break;
  }

  return { kind: "report", report };
}

/** One fault entry with a different source context, for the byte budget's cheaper forms. */
function copyFault(fault: WasmFuzzFault, source: SourceContext | null, sourceTruncated: boolean): WasmFuzzFault {
  return {
    trap: fault.trap,
    detail: fault.detail,
    funcIndex: fault.funcIndex,
    pc: fault.pc,
    byteOffset: fault.byteOffset,
    mnemonic: fault.mnemonic,
    source,
    sourceTruncated,
    input: fault.input,
    inputLength: fault.inputLength,
    inputTruncated: fault.inputTruncated,
    iteration: fault.iteration,
    occurrences: fault.occurrences,
  };
}
