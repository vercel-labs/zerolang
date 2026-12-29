import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { type RelaxedSimdMode, type WasmFeatureSet } from "../src/wasm/index.ts";
import {
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { ROOT, runCli } from "./harness.ts";

type WasmInstanceLike = { exports: Record<string, unknown> };
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => WasmInstanceLike;
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

const RELAXED: WasmFeatureSet = { tailCall: false, relaxedSimd: true, wideArithmetic: false };
const Q4_RELAXED_DIR = join(ROOT, "catalog/wasm/wasm32/dot_q4_0_q8_0_relaxed@0.0.0");
const Q4K_RELAXED_DIR = join(ROOT, "catalog/wasm/wasm32/dot_q4_k_q8_k_relaxed@0.0.0");
const Q4_FIXED_HEX = join(ROOT, "catalog/wasm/wasm32/dot_q4_0_q8_0@0.0.0/src/wasm32/dot_q4_0_q8_0.hex");
const Q4K_FIXED_HEX = join(ROOT, "catalog/wasm/wasm32/dot_q4_k_q8_k@0.0.0/src/wasm32/dot_q4_k_q8_k.hex");

function loadBytes(hexPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

function xorshift32(state: { s: number }): number {
  let x = state.s >>> 0;
  x ^= x << 13;
  x ^= x >>> 17;
  x ^= x << 5;
  state.s = x >>> 0;
  return state.s;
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

test("dot_q4_0_q8_0_relaxed and dot_q4_k_q8_k_relaxed validate, refuse default verify without --wasm-features, verify with relaxed-simd, pass fmt/lint, and fail closed on tamper", () => {
  const bundles = [
    { dir: Q4_RELAXED_DIR, hex: join(Q4_RELAXED_DIR, "src/wasm32/dot_q4_0_q8_0_relaxed.hex"), bytes: 474, loops: 1, cases: 3 },
    { dir: Q4K_RELAXED_DIR, hex: join(Q4K_RELAXED_DIR, "src/wasm32/dot_q4_k_q8_k_relaxed.hex"), bytes: 625, loops: 2, cases: 2 },
  ];
  for (const b of bundles) {
    const val = runCli(["catalog", "validate", "--dir", b.dir, "--json"]);
    assert.equal(val.status, 0, val.stdout + val.stderr);
    const valRep = JSON.parse(val.stdout) as { ok: boolean; codeBytes: number };
    assert.equal(valRep.ok, true);
    assert.equal(valRep.codeBytes, b.bytes);

    // Fail-closed without --wasm-features relaxed-simd
    const unauth = runCli(["catalog", "verify", "--dir", b.dir, "--json"]);
    assert.equal(unauth.status, 1, unauth.stdout + unauth.stderr);
    assert.equal((JSON.parse(unauth.stdout) as { code: string }).code, "wasm-feature-unauthorized");

    // Opt-in verification with --wasm-features relaxed-simd
    const ver = runCli(["catalog", "verify", "--dir", b.dir, "--wasm-features", "relaxed-simd", "--json"]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const verRep = JSON.parse(ver.stdout) as {
      ok: boolean;
      facts: { loops: number };
      cases: { executed: number; failed: number };
    };
    assert.equal(verRep.ok, true);
    assert.equal(verRep.facts.loops, b.loops);
    assert.equal(verRep.cases.executed, b.cases);
    assert.equal(verRep.cases.failed, 0);

    assert.equal(runCli(["fmt", "--target", "wasm32-browser", "--wasm-features", "relaxed-simd", "--file", b.hex, "--check"]).status, 0);
    assert.equal(runCli(["lint", "--target", "wasm32-browser", "--wasm-features", "relaxed-simd", "--file", b.hex]).status, 0);
  }

  // Tamper check on dot_q4_0_q8_0_relaxed
  const tmp = mkdtempSync(join(tmpdir(), "zl-ml-rel-dot-"));
  try {
    const copy = join(tmp, "dot_q4_0_q8_0_relaxed@0.0.0");
    cpSync(Q4_RELAXED_DIR, copy, { recursive: true });
    const hPath = join(copy, "src/wasm32/dot_q4_0_q8_0_relaxed.hex");
    const mutated = readFileSync(hPath, "utf8").replace("41 00 0b", "41 01 0b");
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
    assert.notEqual(runCli(["catalog", "verify", "--dir", copy, "--wasm-features", "relaxed-simd", "--json"]).status, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("dot_q4_0_q8_0_relaxed is a drop-in 0-ULP match to Fixed SIMD128 wasm/dot_q4_0_q8_0 and V8 on identical 18B/34B buffers across all 8 W3C tuples", () => {
  const relBytes = loadBytes(join(Q4_RELAXED_DIR, "src/wasm32/dot_q4_0_q8_0_relaxed.hex"));
  const fixBytes = loadBytes(Q4_FIXED_HEX);
  const v8Rel = new WASM_API.Instance(new WASM_API.Module(relBytes));
  const v8RelMem = new Uint8Array((v8Rel.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8RelView = new DataView(v8RelMem.buffer);
  const v8RelFn = v8Rel.exports.dot_row_q4_0_q8_0_relaxed as (w: number, x: number, o: number, nb: number) => number;

  const v8Fix = new WASM_API.Instance(new WASM_API.Module(fixBytes));
  const v8FixMem = new Uint8Array((v8Fix.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8FixView = new DataView(v8FixMem.buffer);
  const v8FixFn = v8Fix.exports.dot_row_q4_0_q8_0 as (w: number, x: number, o: number, nb: number) => number;

  const dec = decodeWasmModule(relBytes, { features: RELAXED });
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const nb = 32;
  const wPtr = 128;
  const xPtr = 2048;
  const outPtr = 8192;
  const rng = { s: 0x12345678 };
  const wData = new Uint8Array(nb * 18);
  const xData = new Uint8Array(nb * 34);
  const expected = new Int32Array(nb);
  for (let b = 0; b < nb; b++) {
    // 2-byte f16 scale header (arbitrary non-zero bytes to prove header is skipped identically)
    wData[b * 18] = 0x00; wData[b * 18 + 1] = 0x3c;
    xData[b * 34] = 0x55; xData[b * 34 + 1] = 0x3c;
    let sum = 0;
    for (let j = 0; j < 16; j++) {
      const wb = b === 0 ? 0x00 : b === 1 ? 0xff : (xorshift32(rng) & 0xff);
      wData[b * 18 + 2 + j] = wb;
      const xl = b <= 1 ? 0x80 : (xorshift32(rng) & 0xff);
      const xh = b <= 1 ? 0x80 : (xorshift32(rng) & 0xff);
      xData[b * 34 + 2 + j] = xl;
      xData[b * 34 + 18 + j] = xh;
      sum += ((wb & 0x0f) - 8) * ((xl << 24) >> 24);
      sum += (((wb >>> 4) & 0x0f) - 8) * ((xh << 24) >> 24);
    }
    expected[b] = sum | 0;
  }
  assert.equal(expected[0], 32768);
  assert.equal(expected[1], -28672);

  // Drop-in comparison: identical raw ggml Q4_0/Q8_0 buffers fed to Fixed SIMD128 dot_q4_0_q8_0
  v8FixMem.set(wData, wPtr);
  v8FixMem.set(xData, xPtr);
  assert.equal(v8FixFn(wPtr, xPtr, outPtr, nb), 0);

  v8RelMem.set(wData, wPtr);
  v8RelMem.set(xData, xPtr);
  v8RelView.setUint32(outPtr - 4, 0xdeadbeef, true);
  v8RelView.setUint32(outPtr + nb * 4, 0xcafebabe, true);
  assert.equal(v8RelFn(wPtr, xPtr, outPtr, nb), 0);

  for (let b = 0; b < nb; b++) {
    assert.equal(v8FixView.getInt32(outPtr + b * 4, true), expected[b], `Fixed block ${b}`);
    assert.equal(v8RelView.getInt32(outPtr + b * 4, true), expected[b], `Relaxed V8 block ${b}`);
  }
  assert.equal(v8RelView.getUint32(outPtr - 4, true), 0xdeadbeef);
  assert.equal(v8RelView.getUint32(outPtr + nb * 4, true), 0xcafebabe);

  // Enumerate all 8 (rSwizzle, rIdot, rIdotAdd) W3C hardware tuples in the interpreter
  for (const rSwizzle of [0, 1] as const) {
    for (const rIdot of [0, 1] as const) {
      for (const rIdotAdd of [0, 1] as const) {
        const mode: Partial<RelaxedSimdMode> = { rSwizzle, rIdot, rIdotAdd };
        const instRes = instantiateModule(dec.module, {
          limits: null,
          imports: null,
          hooks: null,
          features: RELAXED,
          relaxedSimdMode: mode,
        });
        assert.equal(instRes.ok, true);
        if (!instRes.ok) return;
        const mem = instRes.instance.memories[0]!.bytes;
        const view = new DataView(mem.buffer, mem.byteOffset);
        mem.set(wData, wPtr);
        mem.set(xData, xPtr);
        const r = callExport(instRes.instance, "dot_row_q4_0_q8_0_relaxed", [
          i32Val(wPtr), i32Val(xPtr), i32Val(outPtr), i32Val(nb),
        ]);
        assert.equal(r.status, "returned");
        assert.equal((r.values[0] as { a: number }).a, 0);
        for (let b = 0; b < nb; b++) {
          assert.equal(
            view.getInt32(outPtr + b * 4, true),
            expected[b],
            `tuple(${rSwizzle},${rIdot},${rIdotAdd}) block ${b}`,
          );
        }
      }
    }
  }
});

test("dot_q4_k_q8_k_relaxed matches Fixed SIMD128 dot_q4_k_q8_k and V8 bit-for-bit (0 ULP) across all 8 W3C tuples and -30,965,760 extreme", () => {
  const relBytes = loadBytes(join(Q4K_RELAXED_DIR, "src/wasm32/dot_q4_k_q8_k_relaxed.hex"));
  const fixBytes = loadBytes(Q4K_FIXED_HEX);
  const v8Rel = new WASM_API.Instance(new WASM_API.Module(relBytes));
  const v8RelMem = new Uint8Array((v8Rel.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8RelView = new DataView(v8RelMem.buffer);
  const v8RelFn = v8Rel.exports.dot_superblock_q4_k_q8_k_relaxed as (
    qs: number, q8: number, sc: number, o: number, nsb: number,
  ) => number;

  const v8Fix = new WASM_API.Instance(new WASM_API.Module(fixBytes));
  const v8FixMem = new Uint8Array((v8Fix.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8FixView = new DataView(v8FixMem.buffer);
  const v8FixFn = v8Fix.exports.dot_superblock_q4_k_q8_k as (
    qs: number, q8: number, sc: number, o: number, nsb: number,
  ) => number;

  const dec = decodeWasmModule(relBytes, { features: RELAXED });
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const nsb = 16;
  const qsPtr = 128;
  const q8Ptr = 4096;
  const scPtr = 16384;
  const outPtr = 20480;
  const rng = { s: 0x9e3779b9 };
  const qsData = new Uint8Array(nsb * 128);
  const q8Data = new Uint8Array(nsb * 256);
  const scData = new Uint8Array(nsb * 8);
  for (let sb = 0; sb < nsb; sb++) {
    for (let j = 0; j < 128; j++) qsData[sb * 128 + j] = sb === 0 ? 0xff : (xorshift32(rng) & 0xff);
    for (let j = 0; j < 256; j++) q8Data[sb * 256 + j] = sb === 0 ? 0x80 : (xorshift32(rng) & 0xff);
    for (let j = 0; j < 8; j++) scData[sb * 8 + j] = sb === 0 ? 0xff : (xorshift32(rng) & 0xff);
  }

  v8FixMem.set(qsData, qsPtr);
  v8FixMem.set(q8Data, q8Ptr);
  v8FixMem.set(scData, scPtr);
  assert.equal(v8FixFn(qsPtr, q8Ptr, scPtr, outPtr, nsb), 0);
  assert.equal(v8FixView.getInt32(outPtr, true), -30965760);

  v8RelMem.set(qsData, qsPtr);
  v8RelMem.set(q8Data, q8Ptr);
  v8RelMem.set(scData, scPtr);
  v8RelView.setUint32(outPtr - 4, 0xdeadbeef, true);
  v8RelView.setUint32(outPtr + nsb * 4, 0xcafebabe, true);
  assert.equal(v8RelFn(qsPtr, q8Ptr, scPtr, outPtr, nsb), 0);
  for (let sb = 0; sb < nsb; sb++) {
    assert.equal(v8RelView.getInt32(outPtr + sb * 4, true), v8FixView.getInt32(outPtr + sb * 4, true), `V8 sb ${sb}`);
  }
  assert.equal(v8RelView.getUint32(outPtr - 4, true), 0xdeadbeef);
  assert.equal(v8RelView.getUint32(outPtr + nsb * 4, true), 0xcafebabe);

  for (const rSwizzle of [0, 1] as const) {
    for (const rIdot of [0, 1] as const) {
      for (const rIdotAdd of [0, 1] as const) {
        const instRes = instantiateModule(dec.module, {
          limits: null,
          imports: null,
          hooks: null,
          features: RELAXED,
          relaxedSimdMode: { rSwizzle, rIdot, rIdotAdd },
        });
        assert.equal(instRes.ok, true);
        if (!instRes.ok) return;
        const mem = instRes.instance.memories[0]!.bytes;
        const view = new DataView(mem.buffer, mem.byteOffset);
        mem.set(qsData, qsPtr);
        mem.set(q8Data, q8Ptr);
        mem.set(scData, scPtr);
        const r = callExport(instRes.instance, "dot_superblock_q4_k_q8_k_relaxed", [
          i32Val(qsPtr), i32Val(q8Ptr), i32Val(scPtr), i32Val(outPtr), i32Val(nsb),
        ]);
        assert.equal(r.status, "returned");
        assert.equal((r.values[0] as { a: number }).a, 0);
        for (let sb = 0; sb < nsb; sb++) {
          assert.equal(
            view.getInt32(outPtr + sb * 4, true),
            v8FixView.getInt32(outPtr + sb * 4, true),
            `tuple(${rSwizzle},${rIdot},${rIdotAdd}) sb ${sb}`,
          );
        }
      }
    }
  }
});

test("security regression: oversized and wrapping args leave all 64 KiB memory untouched for relaxed dot kernels", () => {
  const snapshot = new Uint8Array(65536);
  for (let i = 0; i < 65536; i++) snapshot[i] = ((i * 59 + 0x3c) & 0xff);

  {
    const inst = new WASM_API.Instance(new WASM_API.Module(loadBytes(join(Q4_RELAXED_DIR, "src/wasm32/dot_q4_0_q8_0_relaxed.hex"))));
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const fn = inst.exports.dot_row_q4_0_q8_0_relaxed as (w: number, x: number, o: number, n: number) => number;
    mem.set(snapshot);
    for (const bad of [1025, 0x40000001, 0xffffffff]) {
      assert.equal(fn(0, 256, 1024, bad), 1);
      assert.equal(Buffer.compare(mem, snapshot), 0);
    }
  }
  {
    const inst = new WASM_API.Instance(new WASM_API.Module(loadBytes(join(Q4K_RELAXED_DIR, "src/wasm32/dot_q4_k_q8_k_relaxed.hex"))));
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const fn = inst.exports.dot_superblock_q4_k_q8_k_relaxed as (qs: number, q8: number, sc: number, o: number, n: number) => number;
    mem.set(snapshot);
    for (const bad of [129, 0x40000001, 0xffffffff]) {
      assert.equal(fn(0, 256, 1024, 2048, bad), 1);
      assert.equal(Buffer.compare(mem, snapshot), 0);
    }
  }
});
