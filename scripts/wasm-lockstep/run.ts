/**
 * CI-only WebAssembly lockstep verifier.
 *
 * Executes every case in `buildLockstepCorpus()` across four engines:
 *   1. zerolang TS interpreter under Node
 *   2. zerolang TS interpreter compiled with `scriptc --strict`
 *   3. Wasmtime 51.0.1
 *   4. V8 (Node's built-in WebAssembly engine)
 *
 * Exits 0 when every engine agrees on every return value, NaN bit pattern rule, and
 * trap edge case, 1 on any disagreement, and 2 when Wasmtime 51.0.1 or the compiled
 * binary is unavailable.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  I64_OUT,
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  i64ToDecimal,
  i64Val,
  instantiateModule,
  parseI64Text,
  type WasmValue,
} from "../../src/wasm/interp/index.ts";
import { buildLockstepCorpus, type ArgSpec, type CorpusCase, type ValueCheckMode } from "./corpus.ts";
import { runV8Export } from "./v8.ts";

const EXPECTED_WASMTIME_VERSION = "51.0.1";
const ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

type EngineOutcome =
  | { trapped: false; values: bigint[] }
  | { trapped: true; detail: string };

type Mismatch = {
  id: string;
  category: string;
  reason: string;
  nodeInterp: string;
  strictInterp: string;
  wasmtime: string;
  v8: string;
};

function fmtOutcome(o: EngineOutcome): string {
  if (o.trapped) return `TRAP(${o.detail})`;
  return `[${o.values.map((v) => v.toString(10)).join(", ")}]`;
}

function checkNanMode(v: bigint, mode: ValueCheckMode): boolean {
  if (mode === "canon-nan-f32") {
    const bits = Number(BigInt.asUintN(32, v));
    return ((bits & 0x7fffffff) >>> 0) === 0x7fc00000;
  }
  if (mode === "arith-nan-f32") {
    const bits = Number(BigInt.asUintN(32, v));
    return ((bits & 0x7fc00000) >>> 0) === 0x7fc00000;
  }
  if (mode === "canon-nan-f64") {
    const u = BigInt.asUintN(64, v);
    return (u & 0x7fffffffffffffffn) === 0x7ff8000000000000n;
  }
  if (mode === "arith-nan-f64") {
    const u = BigInt.asUintN(64, v);
    return (u & 0x7ff8000000000000n) === 0x7ff8000000000000n;
  }
  return false;
}

function runNodeInterp(c: CorpusCase): EngineOutcome {
  const features =
    c.wasmFeatures !== undefined && c.wasmFeatures.length > 0
      ? {
          tailCall: c.wasmFeatures.includes("tail-call"),
          relaxedSimd: c.wasmFeatures.includes("relaxed-simd"),
          wideArithmetic: c.wasmFeatures.includes("wide-arithmetic"),
        }
      : undefined;
  const decoded = decodeWasmModule(c.wasm, features !== undefined ? { features } : undefined);
  if (!decoded.ok) return { trapped: true, detail: `decode: ${decoded.error}` };
  const instRes = instantiateModule(decoded.module, {
    limits: { fuel: 5_000_000, timeoutMs: 10_000, maxMemoryBytes: 16 * 1024 * 1024, maxCallDepth: 256 },
    imports: null,
    hooks: null,
  });
  if (!instRes.ok) {
    return { trapped: true, detail: instRes.trap ?? instRes.error };
  }
  const wasmArgs: WasmValue[] = c.args.map((a: ArgSpec) => {
    if (a.type === "i32") return i32Val(a.value);
    parseI64Text(a.value.toString(10));
    return i64Val(I64_OUT[0] as number, I64_OUT[1] as number);
  });
  const res = callExport(instRes.instance, c.exportName, wasmArgs);
  if (res.status === "trapped") return { trapped: true, detail: res.trap };
  if (res.status !== "returned") return { trapped: true, detail: `stopped:${res.status}` };
  const values: bigint[] = [];
  for (const v of res.values) {
    if (v.tag === VAL_I32) values.push(BigInt(v.a | 0));
    else if (v.tag === VAL_I64) values.push(BigInt(i64ToDecimal(v.a, v.b)));
    else return { trapped: true, detail: `unexpected tag ${v.tag}` };
  }
  return { trapped: false, values };
}

function runStrictInterp(strictBin: string, wasmPath: string, c: CorpusCase): EngineOutcome {
  const args: string[] = [
    "--wasm",
    wasmPath,
    "--invoke",
    c.exportName,
    "--fuel",
    "5000000",
    "--timeout-ms",
    "10000",
    "--max-depth",
    "256",
  ];
  if (c.wasmFeatures !== undefined && c.wasmFeatures.length > 0) {
    args.push("--wasm-features", c.wasmFeatures.join(","));
  }
  for (const a of c.args) {
    const formatted = a.type === "i64" ? BigInt.asIntN(64, a.value).toString(10) : String(a.value | 0);
    args.push("--arg", `${a.type}:${formatted}`);
  }
  const proc = spawnSync(strictBin, args, { encoding: "utf8", timeout: 15_000 });
  const text = (proc.stdout ?? "").trim();
  if (text.length === 0) {
    return { trapped: true, detail: `empty stdout (exit ${proc.status}, stderr: ${(proc.stderr ?? "").trim()})` };
  }
  let parsed: { ok: boolean; status: string; trap?: string; error?: string; values?: { type: string; dec: string }[] };
  try {
    parsed = JSON.parse(text) as typeof parsed;
  } catch {
    return { trapped: true, detail: `bad json: ${text}` };
  }
  if (!parsed.ok || parsed.status !== "returned") {
    return { trapped: true, detail: parsed.trap ?? parsed.error ?? parsed.status };
  }
  const values = (parsed.values ?? []).map((v) => BigInt(v.dec));
  return { trapped: false, values };
}

function runWasmtime(wasmtimeBin: string, wasmPath: string, c: CorpusCase): EngineOutcome {
  const args: string[] = [
    "run",
    "-W",
    "threads=y,shared-memory=y,memory64=y,tail-call=y",
    "--invoke",
    c.exportName,
    "--",
    wasmPath,
  ];
  for (const a of c.args) {
    // Wasmtime CLI parses i64 arguments as signed 64-bit integers (rejecting >= 2^63).
    args.push(a.type === "i64" ? BigInt.asIntN(64, a.value).toString(10) : String(a.value | 0));
  }
  const proc = spawnSync(wasmtimeBin, args, { encoding: "utf8", timeout: 15_000 });
  if (proc.status !== 0) {
    const errLines = (proc.stderr ?? "").trim().split("\n");
    const summary = errLines.join(" | ").trim() || `exit ${proc.status}`;
    return { trapped: true, detail: summary };
  }
  const lines = (proc.stdout ?? "")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const values: bigint[] = [];
  for (const line of lines) {
    values.push(BigInt(line));
  }
  return { trapped: false, values };
}

export type TrapClass =
  | "oob-memory"
  | "oob-table"
  | "unreachable"
  | "div-zero"
  | "int-overflow"
  | "call-indirect"
  | "stack-overflow"
  | "unaligned-atomic"
  | "wait-on-unshared"
  | "non-trap-error";

/** Classifies a trapped engine outcome so CLI/decode/compile errors never mask a runtime trap. */
export function classifyTrap(detail: string): TrapClass {
  const d = detail.toLowerCase();
  if (
    d.includes("decode:") ||
    d.includes("compileerror") ||
    d.includes("number too large") ||
    d.includes("missing export") ||
    d.includes("empty stdout") ||
    d.includes("bad json") ||
    d.includes("memory-cap") ||
    d.includes("usage")
  ) {
    return "non-trap-error";
  }
  if (
    d.includes("unaligned-atomic-access") ||
    d.includes("unaligned atomic") ||
    d.includes("unaligned accesses")
  ) {
    return "unaligned-atomic";
  }
  if (
    d.includes("atomic-wait-on-unshared-memory") ||
    d.includes("atomic wait on non-shared memory") ||
    d.includes("atomics.wait cannot be called in this context")
  ) {
    return "wait-on-unshared";
  }
  if (
    d.includes("out-of-bounds-memory-access") ||
    d.includes("memory access out of bounds") ||
    d.includes("out of bounds memory") ||
    d.includes("data segment")
  ) {
    return "oob-memory";
  }
  if (
    d.includes("out-of-bounds-table-access") ||
    d.includes("table access out of bounds") ||
    d.includes("out of bounds table") ||
    d.includes("table index is out of bounds") ||
    d.includes("element segment")
  ) {
    return "oob-table";
  }
  if (d.includes("unreachable")) {
    return "unreachable";
  }
  if (d.includes("divide-by-zero") || d.includes("divide by zero") || d.includes("remainder by zero")) {
    return "div-zero";
  }
  if (
    d.includes("integer-overflow") ||
    d.includes("integer overflow") ||
    d.includes("divide result unrepresentable") ||
    d.includes("invalid-conversion") ||
    d.includes("invalid conversion") ||
    d.includes("unable to convert float") ||
    d.includes("float unrepresentable") ||
    d.includes("truncat")
  ) {
    return "int-overflow";
  }
  if (
    d.includes("indirect") ||
    d.includes("undefined-element") ||
    d.includes("undefined element") ||
    d.includes("uninitialized-element") ||
    d.includes("uninitialized element") ||
    d.includes("null function") ||
    d.includes("signature mismatch") ||
    d.includes("function signature")
  ) {
    return "call-indirect";
  }
  if (d.includes("call-stack-exhausted") || d.includes("call stack") || d.includes("stack size")) {
    return "stack-overflow";
  }
  return "non-trap-error";
}

function runV8(c: CorpusCase): EngineOutcome {
  return runV8Export(c.wasm, c.exportName, c.args);
}

function compareCase(
  c: CorpusCase,
  nodeO: EngineOutcome,
  strictO: EngineOutcome,
  wtO: EngineOutcome,
  v8O: EngineOutcome,
): string | null {
  if (c.expectTrap) {
    if (!nodeO.trapped || !strictO.trapped || !wtO.trapped || !v8O.trapped) {
      return "expected trap across all four engines";
    }
    const nc = classifyTrap(nodeO.detail);
    const sc = classifyTrap(strictO.detail);
    const wc = classifyTrap(wtO.detail);
    const vc = classifyTrap(v8O.detail);
    if (nc === "non-trap-error" || sc === "non-trap-error" || wc === "non-trap-error" || vc === "non-trap-error") {
      return `non-trap failure masked as trap (node=${nc}, strict=${sc}, wasmtime=${wc}, v8=${vc})`;
    }
    if (c.expectTrapSet !== undefined) {
      if (nc !== sc) {
        return `node vs strict trap class mismatch (node=${nc}, strict=${sc})`;
      }
      if (
        !c.expectTrapSet.includes(nc) ||
        !c.expectTrapSet.includes(wc) ||
        !c.expectTrapSet.includes(vc)
      ) {
        return `trap class outside allowed set [${c.expectTrapSet.join(",")}] (node=${nc}, strict=${sc}, wasmtime=${wc}, v8=${vc})`;
      }
      return null;
    }
    if (nc !== sc || nc !== wc || nc !== vc) {
      return `trap class mismatch (node=${nc}, strict=${sc}, wasmtime=${wc}, v8=${vc})`;
    }
    return null;
  }

  if (nodeO.trapped || strictO.trapped || wtO.trapped || v8O.trapped) {
    return "unexpected trap on at least one engine";
  }

  const len = nodeO.values.length;
  if (strictO.values.length !== len || wtO.values.length !== len || v8O.values.length !== len) {
    return "return arity mismatch";
  }

  for (let i = 0; i < len; i++) {
    const nv = nodeO.values[i] as bigint;
    const sv = strictO.values[i] as bigint;
    const wv = wtO.values[i] as bigint;
    const vv = v8O.values[i] as bigint;

    // Node interpreter and scriptc --strict binary must ALWAYS agree bit-for-bit!
    if (nv !== sv) {
      return `result[${i}] Node vs scriptc --strict mismatch (${nv} vs ${sv})`;
    }

    const mode: ValueCheckMode = c.checkModes?.[i] ?? "exact";
    if (mode === "exact") {
      if (nv !== wv || nv !== vv) {
        return `result[${i}] exact value mismatch (interp=${nv}, wasmtime=${wv}, v8=${vv})`;
      }
    } else {
      if (!checkNanMode(nv, mode) || !checkNanMode(wv, mode) || !checkNanMode(vv, mode)) {
        return `result[${i}] failed WebAssembly ${mode} check (interp=${nv}, wasmtime=${wv}, v8=${vv})`;
      }
    }
  }
  return null;
}

function main(): number {
  let wasmtimeBin = process.env.WASMTIME_BIN ?? "wasmtime";
  let strictBin = process.env.WASM_INTERP_STRICT_BIN ?? "";

  for (let i = 2; i < process.argv.length; i++) {
    const arg = process.argv[i] as string;
    if (arg === "--wasmtime" && i + 1 < process.argv.length) {
      i += 1;
      wasmtimeBin = process.argv[i] as string;
    } else if (arg === "--strict-bin" && i + 1 < process.argv.length) {
      i += 1;
      strictBin = process.argv[i] as string;
    }
  }

  // Verify Wasmtime 51.0.1 is present.
  const verProc = spawnSync(wasmtimeBin, ["--version"], { encoding: "utf8", timeout: 10_000 });
  if (verProc.status !== 0) {
    console.error(`wasm-lockstep: cannot run '${wasmtimeBin} --version' (install Wasmtime ${EXPECTED_WASMTIME_VERSION})`);
    return 2;
  }
  const wasmtimeVersion = (verProc.stdout ?? "").trim();
  if (!wasmtimeVersion.includes(EXPECTED_WASMTIME_VERSION)) {
    console.error(`wasm-lockstep: expected Wasmtime ${EXPECTED_WASMTIME_VERSION}, got '${wasmtimeVersion}'`);
    return 2;
  }

  const tempDir = mkdtempSync(join(tmpdir(), "zerolang-wasm-lockstep-"));
  try {
    // Build the scriptc --strict binary if not provided.
    if (strictBin === "") {
      strictBin = join(tempDir, "wasm-interp");
      const scriptcBin = join(ROOT, "node_modules", ".bin", "scriptc");
      const buildProc = spawnSync(
        scriptcBin,
        ["build", "--strict", "--no-keep-llvm", join(ROOT, "src/wasm/interp/runner.ts"), "-o", strictBin],
        { cwd: ROOT, encoding: "utf8", timeout: 120_000 },
      );
      if (buildProc.status !== 0 || !existsSync(strictBin)) {
        console.error(`wasm-lockstep: scriptc --strict build failed:\n${buildProc.stderr ?? ""}\n${buildProc.stdout ?? ""}`);
        return 2;
      }
    }

    const corpus = buildLockstepCorpus();
    const mismatches: Mismatch[] = [];
    const categoryCounts: Record<string, number> = { core: 0, simd: 0, nan: 0, trap: 0 };

    // Deduplicate identical wasm byte blobs on disk for fast Wasmtime/strict execution.
    const wasmFileByRef = new Map<Uint8Array, string>();
    let fileCounter = 0;

    for (const c of corpus) {
      categoryCounts[c.category] = (categoryCounts[c.category] ?? 0) + 1;
      let wasmPath = wasmFileByRef.get(c.wasm);
      if (wasmPath === undefined) {
        wasmPath = join(tempDir, `mod-${fileCounter++}.wasm`);
        writeFileSync(wasmPath, c.wasm);
        wasmFileByRef.set(c.wasm, wasmPath);
      }

      const nodeO = runNodeInterp(c);
      const strictO = runStrictInterp(strictBin, wasmPath, c);
      const wtO = runWasmtime(wasmtimeBin, wasmPath, c);
      const v8O = runV8(c);

      const err = compareCase(c, nodeO, strictO, wtO, v8O);
      if (err !== null) {
        mismatches.push({
          id: c.id,
          category: c.category,
          reason: err,
          nodeInterp: fmtOutcome(nodeO),
          strictInterp: fmtOutcome(strictO),
          wasmtime: fmtOutcome(wtO),
          v8: fmtOutcome(v8O),
        });
      }
    }

    const summary = {
      ok: mismatches.length === 0,
      wasmtimeVersion,
      v8Version: process.versions.v8,
      nodeVersion: process.versions.node,
      totalCases: corpus.length,
      categories: categoryCounts,
      mismatched: mismatches.length,
      mismatches,
    };
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
    return mismatches.length === 0 ? 0 : 1;
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

process.exitCode = main();
