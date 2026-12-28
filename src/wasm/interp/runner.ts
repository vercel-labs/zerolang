/**
 * Standalone `scriptc --strict` runner entry point for the WebAssembly stepping interpreter.
 *
 * Used to compile and verify the entire `src/wasm/interp/` module tree under
 * `scriptc --strict`, test Node vs native parity, and drive the CI lockstep harness
 * against Wasmtime 51.0.1 and V8.
 */
import { parseWasmFeaturesFlags } from "../types.ts";
import { readWasmFileBounded } from "./io.ts";
import {
  DEFAULT_LIMITS,
  I64_OUT,
  MAX_DECODE_MODULE_BYTES,
  VAL_EXTERNREF,
  VAL_F32,
  VAL_F64,
  VAL_FUNCREF,
  VAL_I32,
  VAL_I64,
  VAL_V128,
  WASM_HARD_MAX_MEMORY_BYTES,
  addBreakpointAtOffset,
  addWatchpoint,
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
  instantiateModule,
  numToF32Bits,
  numToF64Bits,
  parseI64Text,
  prepareCall,
  readMemory,
  run,
  v128Val,
  valTypeName,
  F64_OUT,
  type DebugHooks,
  type RuntimeLimits,
  type StepTraceEvent,
  type WasmValue,
} from "./index.ts";

type SerializedVal = {
  type: string;
  hex: string;
  dec: string;
};

function serializeVal(v: WasmValue): SerializedVal {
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
    return { type: "funcref", hex: v.b === 0 ? "null" : "0x" + hex32(v.a), dec: v.b === 0 ? "null" : v.a.toString(10) };
  }
  if (v.tag === VAL_EXTERNREF) {
    return { type: "externref", hex: v.b === 0 ? "null" : "0x" + hex32(v.a), dec: v.b === 0 ? "null" : v.a.toString(10) };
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

function parseTypedArg(spec: string): WasmValue | null {
  const colon = spec.indexOf(":");
  if (colon < 0) return null;
  const kind = spec.slice(0, colon);
  const raw = spec.slice(colon + 1);
  if (kind === "i32") {
    if (raw.startsWith("0x") || raw.startsWith("0X")) {
      const h = parseHexU32(raw);
      return h === null ? null : i32Val(h);
    }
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

function main(argv: readonly string[]): number {
  let wasmPath = "";
  let exportName = "";
  const argValues: WasmValue[] = [];
  let fuel = DEFAULT_LIMITS.fuel;
  let timeoutMs = DEFAULT_LIMITS.timeoutMs;
  let maxMemoryBytes = DEFAULT_LIMITS.maxMemoryBytes;
  let maxCallDepth = DEFAULT_LIMITS.maxCallDepth;
  let traceLimit = 0;
  let enableProfile = false;
  let bpOffset = -1;
  let watchWriteAddr = -1;
  let watchWriteLen = 0;
  let dumpOffset = -1;
  let dumpLen = 0;
  const wasmFeatureArgs: string[] = [];

  for (let i = 2; i < argv.length; i++) {
    const flag = argv[i] as string;
    if (flag === "--wasm" && i + 1 < argv.length) {
      i += 1;
      wasmPath = argv[i] as string;
    } else if (flag === "--invoke" && i + 1 < argv.length) {
      i += 1;
      exportName = argv[i] as string;
    } else if (flag === "--arg" && i + 1 < argv.length) {
      i += 1;
      const parsed = parseTypedArg(argv[i] as string);
      if (parsed === null) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `invalid --arg ${argv[i]}` }) + "\n");
        return 2;
      }
      argValues.push(parsed);
    } else if (flag === "--fuel" && i + 1 < argv.length) {
      i += 1;
      fuel = Number.parseInt(argv[i] as string, 10);
    } else if (flag === "--timeout-ms" && i + 1 < argv.length) {
      i += 1;
      timeoutMs = Number.parseInt(argv[i] as string, 10);
    } else if (flag === "--max-memory" && i + 1 < argv.length) {
      i += 1;
      maxMemoryBytes = Number.parseInt(argv[i] as string, 10);
      if (!Number.isSafeInteger(maxMemoryBytes) || maxMemoryBytes < 0 || maxMemoryBytes > WASM_HARD_MAX_MEMORY_BYTES) {
        process.stderr.write(
          JSON.stringify({
            ok: false,
            error: "usage",
            detail: `invalid --max-memory ${argv[i]} (must be 0..${String(WASM_HARD_MAX_MEMORY_BYTES)})`,
          }) + "\n",
        );
        return 2;
      }
    } else if (flag === "--max-depth" && i + 1 < argv.length) {
      i += 1;
      maxCallDepth = Number.parseInt(argv[i] as string, 10);
    } else if (flag === "--trace" && i + 1 < argv.length) {
      i += 1;
      traceLimit = Number.parseInt(argv[i] as string, 10);
    } else if (flag === "--profile") {
      enableProfile = true;
    } else if (flag === "--breakpoint" && i + 1 < argv.length) {
      i += 1;
      bpOffset = Number.parseInt(argv[i] as string, 10);
    } else if (flag === "--watch-write" && i + 1 < argv.length) {
      i += 1;
      const spec = argv[i] as string;
      const colon = spec.indexOf(":");
      if (colon < 0) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `invalid --watch-write ${spec}` }) + "\n");
        return 2;
      }
      watchWriteAddr = Number.parseInt(spec.slice(0, colon), 10);
      watchWriteLen = Number.parseInt(spec.slice(colon + 1), 10);
    } else if (flag === "--wasm-features" && i + 1 < argv.length) {
      i += 1;
      wasmFeatureArgs.push(argv[i] as string);
    } else if (flag === "--mem-dump" && i + 1 < argv.length) {
      i += 1;
      const spec = argv[i] as string;
      const colon = spec.indexOf(":");
      if (colon < 0) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `invalid --mem-dump ${spec}` }) + "\n");
        return 2;
      }
      dumpOffset = Number.parseInt(spec.slice(0, colon), 10);
      dumpLen = Number.parseInt(spec.slice(colon + 1), 10);
    } else {
      process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `unknown flag ${flag}` }) + "\n");
      return 2;
    }
  }

  if (wasmPath === "") {
    process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--wasm <path> is required" }) + "\n");
    return 2;
  }

  const read = readWasmFileBounded(wasmPath, MAX_DECODE_MODULE_BYTES);
  if (!read.ok) {
    if (read.kind === "too-large") {
      process.stdout.write(
        JSON.stringify({
          ok: false,
          status: "decode-error",
          error: `WebAssembly module (${read.size} bytes) exceeds decode byte limit (${MAX_DECODE_MODULE_BYTES} bytes)`,
          offset: 0,
        }) + "\n",
      );
      return 1;
    }
    process.stderr.write(JSON.stringify({ ok: false, error: "io", detail: read.detail }) + "\n");
    return 2;
  }
  const rawBytes = read.bytes;

  const parsedFeatures = parseWasmFeaturesFlags(wasmFeatureArgs);
  if (!parsedFeatures.ok) {
    process.stderr.write(JSON.stringify({ ok: false, error: parsedFeatures.code, detail: parsedFeatures.message }) + "\n");
    return parsedFeatures.code === "usage" ? 2 : 1;
  }

  const decoded = decodeWasmModule(rawBytes, { features: parsedFeatures.features });
  if (!decoded.ok) {
    process.stdout.write(JSON.stringify({ ok: false, status: "decode-error", error: decoded.error, offset: decoded.offset }) + "\n");
    return 1;
  }

  const traceEntries: StepTraceEvent[] = [];
  const profileFuncCounts: number[] = [];
  let hooks: DebugHooks | null = null;
  if (traceLimit > 0 || enableProfile) {
    hooks = {
      onStep: (ev: StepTraceEvent) => {
        if (traceLimit > 0 && traceEntries.length < traceLimit) {
          traceEntries.push(ev);
        }
        if (enableProfile) {
          while (profileFuncCounts.length <= ev.funcIndex) profileFuncCounts.push(0);
          profileFuncCounts[ev.funcIndex] = (profileFuncCounts[ev.funcIndex] as number) + 1;
        }
      },
      onCall: null,
      onReturn: null,
      onMemoryAccess: null,
    };
  }

  const limits: Partial<RuntimeLimits> = {
    fuel,
    timeoutMs,
    maxMemoryBytes,
    maxCallDepth,
  };
  const instRes = instantiateModule(decoded.module, { limits, imports: null, hooks, features: parsedFeatures.features });
  if (!instRes.ok) {
    process.stdout.write(
      JSON.stringify({
        ok: false,
        status: instRes.trap !== null ? "trapped" : "instantiate-error",
        error: instRes.error,
        trap: instRes.trap,
        detail: instRes.detail,
      }) + "\n",
    );
    return 1;
  }

  const inst = instRes.instance;
  if (exportName === "") {
    process.stdout.write(JSON.stringify({ ok: true, status: "instantiated" }) + "\n");
    return 0;
  }

  if (bpOffset >= 0) addBreakpointAtOffset(inst, bpOffset);
  if (watchWriteAddr >= 0 && watchWriteLen > 0) {
    addWatchpoint(inst, 0, watchWriteAddr, watchWriteLen, "write");
  }

  const prep = prepareCall(inst, exportName, argValues);
  if (!prep.ok) {
    process.stdout.write(JSON.stringify({ ok: false, status: "prepare-error", error: prep.error, detail: prep.detail }) + "\n");
    return 1;
  }

  const res = run(inst);
  let memDumpHex: string | null = null;
  if (dumpOffset >= 0 && dumpLen > 0) {
    const slice = readMemory(inst, 0, dumpOffset, dumpLen);
    memDumpHex = slice !== null ? bytesToHex(slice) : null;
  }

  if (res.status === "returned") {
    const outVals: SerializedVal[] = [];
    for (let i = 0; i < res.values.length; i++) {
      outVals.push(serializeVal(res.values[i] as WasmValue));
    }
    process.stdout.write(
      JSON.stringify({
        ok: true,
        status: "returned",
        values: outVals,
        steps: res.steps,
        fuelConsumed: res.fuelConsumed,
        memDumpHex,
        traceCount: traceEntries.length,
        profileFuncCounts: enableProfile ? profileFuncCounts : null,
      }) + "\n",
    );
    return 0;
  }

  if (res.status === "trapped") {
    process.stdout.write(
      JSON.stringify({
        ok: false,
        status: "trapped",
        trap: res.trap,
        detail: res.detail,
        funcIndex: res.funcIndex,
        pc: res.pc,
        byteOffset: res.byteOffset,
        steps: res.steps,
        fuelConsumed: res.fuelConsumed,
        memDumpHex,
      }) + "\n",
    );
    return 1;
  }

  if (res.status === "stopped") {
    process.stdout.write(
      JSON.stringify({
        ok: false,
        status: "stopped",
        reason: res.reason,
        detail: res.detail,
        funcIndex: res.funcIndex,
        pc: res.pc,
        byteOffset: res.byteOffset,
        steps: res.steps,
        fuelConsumed: res.fuelConsumed,
        breakpointHit: res.breakpointHit,
        watchpointHit: res.watchpointHit,
        memDumpHex,
      }) + "\n",
    );
    return 1;
  }

  return 1;
}

process.exitCode = main(process.argv);
