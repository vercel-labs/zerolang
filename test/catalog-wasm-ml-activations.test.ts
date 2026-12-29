import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";

type WasmInstanceLike = {
  exports: Record<string, unknown>;
};
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => WasmInstanceLike;
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

const SILU_DIR = join(ROOT, "catalog/wasm/silu_f32@0.0.0/wasm32");
const RMS_DIR = join(ROOT, "catalog/wasm/rmsnorm_f32@0.0.0/wasm32");
const SOFTMAX_DIR = join(ROOT, "catalog/wasm/softmax_f32@0.0.0/wasm32");

function loadBytes(hexPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

function f32Bits(x: number): number {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setFloat32(0, x, true);
  return new DataView(buf).getUint32(0, true);
}

function resealTempBundle(dir: string): void {
  const mPath = join(dir, "manifest.json");
  const m = JSON.parse(readFileSync(mPath, "utf8")) as {
    schema: string;
    kind: "routine";
    id: string;
    version: string;
    files: Record<string, string>;
    bundle_digest: string;
    tests_digest: string | null;
  };
  const entries: { path: string; sha256: string }[] = [];
  for (const rel of Object.keys(m.files).sort()) {
    const h = sha256Buffer(readFileSync(join(dir, rel)));
    m.files[rel] = h;
    entries.push({ path: rel, sha256: h });
  }
  m.bundle_digest = computeBundleDigest(entries, m.kind);
  m.tests_digest = computeTestsDigest(entries);
  writeFileSync(mPath, JSON.stringify(m, null, 2) + "\n", "utf8");
}

test("silu_f32, rmsnorm_f32, and softmax_f32 validate, verify, pass fmt/lint, and fail closed on tamper", () => {
  const bundles = [
    { dir: SILU_DIR, hex: join(SILU_DIR, "src/wasm32/silu_f32.hex"), bytes: 669, loops: 2, cases: 4 },
    { dir: RMS_DIR, hex: join(RMS_DIR, "src/wasm32/rmsnorm_f32.hex"), bytes: 664, loops: 4, cases: 3 },
    { dir: SOFTMAX_DIR, hex: join(SOFTMAX_DIR, "src/wasm32/softmax_f32.hex"), bytes: 941, loops: 6, cases: 4 },
  ];
  for (const b of bundles) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, val.stdout + val.stderr);
    const valRep = JSON.parse(val.stdout) as { ok: boolean; codeBytes: number };
    assert.equal(valRep.ok, true);
    assert.equal(valRep.codeBytes, b.bytes);

    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const verRep = JSON.parse(ver.stdout) as { ok: boolean; facts: { loops: number }; cases: { executed: number; failed: number } };
    assert.equal(verRep.ok, true);
    assert.equal(verRep.facts.loops, b.loops);
    assert.equal(verRep.cases.executed, b.cases);
    assert.equal(verRep.cases.failed, 0);

    assert.equal(runCli(["fmt", "--target", "wasm32-browser", "--file", b.hex, "--check"]).status, 0);
    assert.equal(runCli(["lint", "--target", "wasm32-browser", "--file", b.hex]).status, 0);
  }

  // Negative tamper check on softmax_f32
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-ml-act-"));
  try {
    const copy = join(tmp, "softmax_f32@0.0.0");
    copyCatalogBundle(SOFTMAX_DIR, copy);
    const hPath = join(copy, "src/wasm32/softmax_f32.hex");
    const mutated = readFileSync(hPath, "utf8").replace("43 00 00 00 00 38 02 00", "43 00 00 80 3f 38 02 00");
    assert.notEqual(mutated, readFileSync(hPath, "utf8"));
    writeFileSync(hPath, mutated, "utf8");
    assert.notEqual(runCli(["catalog", "validate", "--dir", copy, "--json"]).status, 0);

    const parsedMut = parseHexInput(mutated);
    assert.equal(parsedMut.ok, true);
    if (parsedMut.ok) {
      const cPath = join(copy, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { code_sha256: string };
      c.code_sha256 = sha256Buffer(Buffer.from(parsedMut.bytes));
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    }
    resealTempBundle(copy);
    assert.notEqual(runCli(["catalog", "verify", "--dir", copy, "--json"]).status, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("silu_f32 matches f64 oracle within 1e-5 across odd lengths, extremes, in-place alias, and guard canaries", () => {
  const bytes = loadBytes(join(SILU_DIR, "src/wasm32/silu_f32.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8View = new DataView(v8Mem.buffer);
  const v8Fn = v8Inst.exports.silu_f32 as (s: number, d: number, n: number) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;
  const zView = new DataView(zMem.buffer, zMem.byteOffset);

  const inputs = [-1e30, -1e38, -2.5, -0.5, 0, 1e-30, 0.25, 1.0, 3.5, 12.0, 50.0, -0.125, 0.75, -1.75, 2.25, -4.0, -1e30];
  const n = inputs.length; // 17 (4x SIMD + 1 scalar tail)
  const srcPtr = 128;
  const dstPtr = 512;
  v8View.setUint32(dstPtr - 4, 0xdeadbeef, true);
  v8View.setUint32(dstPtr + n * 4, 0xcafebabe, true);
  zView.setUint32(dstPtr - 4, 0xdeadbeef, true);
  zView.setUint32(dstPtr + n * 4, 0xcafebabe, true);

  for (let i = 0; i < n; i++) {
    v8View.setFloat32(srcPtr + i * 4, inputs[i]!, true);
    zView.setFloat32(srcPtr + i * 4, inputs[i]!, true);
  }
  assert.equal(v8Fn(srcPtr, dstPtr, n), 0);
  const zr = callExport(zInst, "silu_f32", [i32Val(srcPtr), i32Val(dstPtr), i32Val(n)]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  for (let i = 0; i < n; i++) {
    const x = Math.fround(inputs[i]!);
    const ref = x / (1 + Math.exp(-x));
    const gotV8 = v8View.getFloat32(dstPtr + i * 4, true);
    const gotZ = zView.getFloat32(dstPtr + i * 4, true);
    const tol = 1e-5 * (1 + Math.abs(ref));
    assert.ok(Math.abs(gotV8 - ref) <= tol, `V8 silu[${i}] x=${x}: got=${gotV8} ref=${ref}`);
    assert.ok(Math.abs(gotZ - ref) <= tol, `interp silu[${i}] x=${x}: got=${gotZ} ref=${ref}`);
  }
  assert.equal(v8View.getUint32(dstPtr - 4, true), 0xdeadbeef);
  assert.equal(v8View.getUint32(dstPtr + n * 4, true), 0xcafebabe);
  assert.equal(zView.getUint32(dstPtr - 4, true), 0xdeadbeef);
  assert.equal(zView.getUint32(dstPtr + n * 4, true), 0xcafebabe);

  // Exact in-place (dst == src)
  assert.equal(v8Fn(srcPtr, srcPtr, n), 0);
  for (let i = 0; i < n; i++) {
    assert.equal(v8View.getUint32(srcPtr + i * 4, true), v8View.getUint32(dstPtr + i * 4, true));
  }

  // Edge values: -1e30 -> 0.0, -Inf -> 0.0, +Inf -> +Inf, NaN -> NaN (both SIMD and scalar tail)
  const edges = [-1e30, -Infinity, Infinity, Number.NaN, -1e30];
  for (let i = 0; i < edges.length; i++) {
    v8View.setFloat32(srcPtr + i * 4, edges[i]!, true);
    zView.setFloat32(srcPtr + i * 4, edges[i]!, true);
  }
  assert.equal(v8Fn(srcPtr, dstPtr, edges.length), 0);
  const zrEdge = callExport(zInst, "silu_f32", [i32Val(srcPtr), i32Val(dstPtr), i32Val(edges.length)]);
  assert.equal(zrEdge.status, "returned", JSON.stringify(zrEdge));
  assert.equal(v8View.getFloat32(dstPtr + 0, true), 0);
  assert.equal(v8View.getFloat32(dstPtr + 4, true), 0);
  assert.equal(v8View.getFloat32(dstPtr + 8, true), Infinity);
  assert.ok(Number.isNaN(v8View.getFloat32(dstPtr + 12, true)));
  assert.equal(v8View.getFloat32(dstPtr + 16, true), 0);
  assert.equal(zView.getFloat32(dstPtr + 0, true), 0);
  assert.equal(zView.getFloat32(dstPtr + 4, true), 0);
  assert.equal(zView.getFloat32(dstPtr + 8, true), Infinity);
  assert.ok(Number.isNaN(zView.getFloat32(dstPtr + 12, true)));
  assert.equal(zView.getFloat32(dstPtr + 16, true), 0);
});

test("rmsnorm_f32 matches f64 oracle within 1e-5 across odd lengths and in-place alias in V8 and interpreter", () => {
  const bytes = loadBytes(join(RMS_DIR, "src/wasm32/rmsnorm_f32.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8View = new DataView(v8Mem.buffer);
  const v8Fn = v8Inst.exports.rmsnorm_f32 as (s: number, w: number, d: number, n: number, eps: number) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;
  const zView = new DataView(zMem.buffer, zMem.byteOffset);

  const xs = [-2.0, 0.5, 1.5, -0.25, 3.0, -1.0, 0.75, 2.25, -0.5, 1.25, 4.0]; // n=11 (2x SIMD + 3 tail)
  const ws = [1.0, 0.5, 1.5, 2.0, 0.25, 1.25, 0.75, 1.1, 0.9, 1.3, 0.8];
  const n = xs.length;
  const eps = 1e-5;
  const epsBits = f32Bits(eps);
  const srcPtr = 128;
  const wPtr = 512;
  const dstPtr = 1024;

  let sumSq = 0;
  for (let i = 0; i < n; i++) {
    const x = Math.fround(xs[i]!);
    const w = Math.fround(ws[i]!);
    sumSq += x * x;
    v8View.setFloat32(srcPtr + i * 4, x, true);
    zView.setFloat32(srcPtr + i * 4, x, true);
    v8View.setFloat32(wPtr + i * 4, w, true);
    zView.setFloat32(wPtr + i * 4, w, true);
  }
  const invRms = 1.0 / Math.sqrt(sumSq / n + eps);

  assert.equal(v8Fn(srcPtr, wPtr, dstPtr, n, epsBits), 0);
  const zr = callExport(zInst, "rmsnorm_f32", [i32Val(srcPtr), i32Val(wPtr), i32Val(dstPtr), i32Val(n), i32Val(epsBits)]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  for (let i = 0; i < n; i++) {
    const ref = Math.fround(xs[i]!) * invRms * Math.fround(ws[i]!);
    const tol = 1e-5 * (1 + Math.abs(ref));
    assert.ok(Math.abs(v8View.getFloat32(dstPtr + i * 4, true) - ref) <= tol);
    assert.ok(Math.abs(zView.getFloat32(dstPtr + i * 4, true) - ref) <= tol);
  }

  // Exact in-place (dst == src)
  assert.equal(v8Fn(srcPtr, wPtr, srcPtr, n, epsBits), 0);
  for (let i = 0; i < n; i++) {
    assert.equal(v8View.getUint32(srcPtr + i * 4, true), v8View.getUint32(dstPtr + i * 4, true));
  }
});

test("softmax_f32 matches f64 oracle within 1e-5, handles mixed -Inf and all-masked -Inf rows with zero NaN", () => {
  const bytes = loadBytes(join(SOFTMAX_DIR, "src/wasm32/softmax_f32.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8View = new DataView(v8Mem.buffer);
  const v8Fn = v8Inst.exports.softmax_f32 as (s: number, d: number, n: number) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;
  const zView = new DataView(zMem.buffer, zMem.byteOffset);

  // Mixed valid + -Inf causal-masked logits with large positive shift (+1000) and odd length n=9
  const xs = [1000.0, 1001.0, 999.0, -Infinity, 1000.5, -Infinity, 998.0, 1002.0, -Infinity];
  const n = xs.length;
  const srcPtr = 128;
  const dstPtr = 512;
  for (let i = 0; i < n; i++) {
    v8View.setFloat32(srcPtr + i * 4, xs[i]!, true);
    zView.setFloat32(srcPtr + i * 4, xs[i]!, true);
  }

  assert.equal(v8Fn(srcPtr, dstPtr, n), 0);
  const zr = callExport(zInst, "softmax_f32", [i32Val(srcPtr), i32Val(dstPtr), i32Val(n)]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  const m = Math.max(...xs);
  const exps = xs.map((x) => (Number.isFinite(x) ? Math.exp(x - m) : 0));
  const sum = exps.reduce((a, b) => a + b, 0);
  for (let i = 0; i < n; i++) {
    const ref = exps[i]! / sum;
    const gotV8 = v8View.getFloat32(dstPtr + i * 4, true);
    const gotZ = zView.getFloat32(dstPtr + i * 4, true);
    assert.ok(!Number.isNaN(gotV8) && !Number.isNaN(gotZ));
    if (xs[i] === -Infinity) {
      assert.equal(gotV8, 0);
      assert.equal(gotZ, 0);
    } else {
      assert.ok(Math.abs(gotV8 - ref) <= 1e-5, `V8 softmax[${i}]: got=${gotV8} ref=${ref}`);
      assert.ok(Math.abs(gotZ - ref) <= 1e-5, `interp softmax[${i}]: got=${gotZ} ref=${ref}`);
    }
  }

  // Exact in-place (dst == src)
  assert.equal(v8Fn(srcPtr, srcPtr, n), 0);
  for (let i = 0; i < n; i++) {
    assert.equal(v8View.getUint32(srcPtr + i * 4, true), v8View.getUint32(dstPtr + i * 4, true));
  }

  // All-masked -Inf row -> deterministic 0.0 (zero NaN)
  for (let i = 0; i < n; i++) {
    v8View.setFloat32(srcPtr + i * 4, -Infinity, true);
    v8View.setUint32(dstPtr + i * 4, 0xdeadbeef, true);
  }
  assert.equal(v8Fn(srcPtr, dstPtr, n), 0);
  for (let i = 0; i < n; i++) {
    assert.equal(v8View.getUint32(dstPtr + i * 4, true), 0);
  }
});

test("security regression: oversized and wrapping n returns 1 with all 64 KiB memory untouched across silu_f32, rmsnorm_f32, and softmax_f32", () => {
  const oversizedNs = [8193, 16384, 0x40000001, 0x7fffffff, 0xffffe001, 0xffffffff];
  const epsBits = f32Bits(1e-5);

  const checkKernel = (
    hexPath: string,
    exportName: string,
    callV8: (fn: (...args: number[]) => number, n: number) => number,
    interpArgs: (n: number) => ReturnType<typeof i32Val>[],
  ): void => {
    const bytes = loadBytes(hexPath);
    const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const v8Fn = v8Inst.exports[exportName] as (...args: number[]) => number;

    const dec = decodeWasmModule(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const zInstRes = instantiateModule(dec.module);
    assert.equal(zInstRes.ok, true);
    if (!zInstRes.ok) return;
    const zInst = zInstRes.instance;
    const zMem = zInst.memories[0]!.bytes;

    // Fill entire 64 KiB linear memory with a deterministic non-zero canary pattern
    const snapshot = new Uint8Array(65536);
    for (let i = 0; i < 65536; i++) snapshot[i] = ((i * 73 + 0x5a) & 0xff);
    v8Mem.set(snapshot);
    zMem.set(snapshot);

    for (const n of oversizedNs) {
      assert.equal(callV8(v8Fn, n), 1, `${exportName} V8 must reject n=${n}`);
      assert.equal(Buffer.compare(v8Mem, snapshot), 0, `${exportName} V8 mutated memory on n=${n}`);

      const zr = callExport(zInst, exportName, interpArgs(n));
      assert.equal(zr.status, "returned", JSON.stringify(zr));
      assert.equal((zr.values[0] as { a: number }).a, 1, `${exportName} interp must reject n=${n}`);
      assert.equal(Buffer.compare(zMem, snapshot), 0, `${exportName} interp mutated memory on n=${n}`);
    }
  };

  checkKernel(
    join(SILU_DIR, "src/wasm32/silu_f32.hex"),
    "silu_f32",
    (fn, n) => fn(0, 64, n),
    (n) => [i32Val(0), i32Val(64), i32Val(n)],
  );
  checkKernel(
    join(RMS_DIR, "src/wasm32/rmsnorm_f32.hex"),
    "rmsnorm_f32",
    (fn, n) => fn(0, 64, 128, n, epsBits),
    (n) => [i32Val(0), i32Val(64), i32Val(128), i32Val(n), i32Val(epsBits)],
  );
  checkKernel(
    join(SOFTMAX_DIR, "src/wasm32/softmax_f32.hex"),
    "softmax_f32",
    (fn, n) => fn(0, 64, n),
    (n) => [i32Val(0), i32Val(64), i32Val(n)],
  );
});
