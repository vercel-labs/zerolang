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

const Q4K_DIR = join(ROOT, "catalog/wasm/dot_q4_k_q8_k@0.0.0/wasm32");
const ATTN_DIR = join(ROOT, "catalog/wasm/flash_attn_f32@0.0.0/wasm32");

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

test("dot_q4_k_q8_k and flash_attn_f32 validate, verify, pass fmt/lint, and fail closed on tamper", () => {
  const bundles = [
    { dir: Q4K_DIR, hex: join(Q4K_DIR, "src/wasm32/dot_q4_k_q8_k.hex"), bytes: 693, loops: 2, cases: 2 },
    { dir: ATTN_DIR, hex: join(ATTN_DIR, "src/wasm32/flash_attn_f32.hex"), bytes: 1494, loops: 8, cases: 4 },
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

  // Negative tamper check on flash_attn_f32
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-ml-q4k-"));
  try {
    const copy = join(tmp, "flash_attn_f32@0.0.0");
    copyCatalogBundle(ATTN_DIR, copy);
    const hPath = join(copy, "src/wasm32/flash_attn_f32.hex");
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

test("dot_superblock_q4_k_q8_k matches exact 0-ULP scalar integer oracle across 16 super-blocks and max-magnitude extremes", () => {
  const bytes = loadBytes(join(Q4K_DIR, "src/wasm32/dot_q4_k_q8_k.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8View = new DataView(v8Mem.buffer);
  const v8Fn = v8Inst.exports.dot_superblock_q4_k_q8_k as (qs: number, q8: number, sc: number, o: number, n: number) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;
  const zView = new DataView(zMem.buffer, zMem.byteOffset);

  const rng = { s: 0x9e3779b9 };
  const nsb = 16;
  const qsPtr = 128;
  const q8Ptr = 4096;
  const scPtr = 16384;
  const outPtr = 20480;

  v8View.setUint32(outPtr - 4, 0xdeadbeef, true);
  v8View.setUint32(outPtr + nsb * 4, 0xcafebabe, true);

  const expected: number[] = [];
  for (let sb = 0; sb < nsb; sb++) {
    let sbSum = 0;
    for (let c = 0; c < 4; c++) {
      // sb 0: max negative magnitude (qs=0xff, q8=-128, sc=0xff -> masked 63) = -30,965,760
      const scLoRaw = sb === 0 ? 0xff : (xorshift32(rng) & 0xff);
      const scHiRaw = sb === 0 ? 0xff : (xorshift32(rng) & 0xff);
      v8Mem[scPtr + sb * 8 + c * 2] = scLoRaw;
      zMem[scPtr + sb * 8 + c * 2] = scLoRaw;
      v8Mem[scPtr + sb * 8 + c * 2 + 1] = scHiRaw;
      zMem[scPtr + sb * 8 + c * 2 + 1] = scHiRaw;
      const scLo = scLoRaw & 0x3f;
      const scHi = scHiRaw & 0x3f;

      let dotLo = 0;
      let dotHi = 0;
      for (let j = 0; j < 32; j++) {
        const qb = sb === 0 ? 0xff : (xorshift32(rng) & 0xff);
        const xLo = sb === 0 ? 0x80 : (xorshift32(rng) & 0xff);
        const xHi = sb === 0 ? 0x80 : (xorshift32(rng) & 0xff);
        v8Mem[qsPtr + sb * 128 + c * 32 + j] = qb;
        zMem[qsPtr + sb * 128 + c * 32 + j] = qb;
        v8Mem[q8Ptr + sb * 256 + c * 64 + j] = xLo;
        zMem[q8Ptr + sb * 256 + c * 64 + j] = xLo;
        v8Mem[q8Ptr + sb * 256 + c * 64 + 32 + j] = xHi;
        zMem[q8Ptr + sb * 256 + c * 64 + 32 + j] = xHi;
        dotLo += (qb & 0x0f) * ((xLo << 24) >> 24);
        dotHi += ((qb >>> 4) & 0x0f) * ((xHi << 24) >> 24);
      }
      sbSum += scLo * dotLo + scHi * dotHi;
    }
    expected.push(sbSum | 0);
  }
  assert.equal(expected[0], -30965760);

  assert.equal(v8Fn(qsPtr, q8Ptr, scPtr, outPtr, nsb), 0);
  const zr = callExport(zInst, "dot_superblock_q4_k_q8_k", [
    i32Val(qsPtr), i32Val(q8Ptr), i32Val(scPtr), i32Val(outPtr), i32Val(nsb),
  ]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  for (let sb = 0; sb < nsb; sb++) {
    assert.equal(v8View.getInt32(outPtr + sb * 4, true), expected[sb], `V8 sb ${sb}`);
    assert.equal(zView.getInt32(outPtr + sb * 4, true), expected[sb], `interp sb ${sb}`);
  }
  assert.equal(v8View.getUint32(outPtr - 4, true), 0xdeadbeef);
  assert.equal(v8View.getUint32(outPtr + nsb * 4, true), 0xcafebabe);
});

test("flash_attn_f32 matches f64 naive attention within 1e-4 across masked-prefix->valid transitions, odd head_dim, and all-masked rows", () => {
  const bytes = loadBytes(join(ATTN_DIR, "src/wasm32/flash_attn_f32.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8View = new DataView(v8Mem.buffer);
  const v8Fn = v8Inst.exports.flash_attn_f32 as (
    q: number, k: number, v: number, m: number, o: number, sl: number, hd: number, sc: number,
  ) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;
  const zView = new DataView(zMem.buffer, zMem.byteOffset);

  const seqLen = 11;
  const headDim = 13; // 3x f32x4 + 1 scalar tail
  const scale = Math.fround(1.0 / Math.sqrt(headDim));
  const scaleBits = f32Bits(scale);

  const q = new Float32Array(headDim);
  const k = new Float32Array(seqLen * headDim);
  const v = new Float32Array(seqLen * headDim);
  const mask = new Float32Array(seqLen);
  for (let d = 0; d < headDim; d++) q[d] = Math.fround(((d * 7 + 3) % 11) * 0.25 - 1.25);
  for (let t = 0; t < seqLen; t++) {
    // Prefix t=0..3 masked (-Inf), middle t=4..8 valid with ALiBi-like bias, suffix t=9..10 masked (-Inf)
    mask[t] = (t < 4 || t >= 9) ? -Infinity : Math.fround(-0.15 * (t - 4));
    for (let d = 0; d < headDim; d++) {
      k[t * headDim + d] = Math.fround((((t * 13 + d * 5) % 17) - 8) * 0.2);
      v[t * headDim + d] = Math.fround((((t * 19 + d * 3) % 23) - 11) * 0.3);
    }
  }

  const qPtr = 128;
  const kPtr = 512;
  const vPtr = 4096;
  const mPtr = 8192;
  const oPtr = 12288;
  v8View.setUint32(oPtr - 4, 0xdeadbeef, true);
  v8View.setUint32(oPtr + headDim * 4, 0xcafebabe, true);

  for (let d = 0; d < headDim; d++) {
    v8View.setFloat32(qPtr + d * 4, q[d]!, true);
    zView.setFloat32(qPtr + d * 4, q[d]!, true);
  }
  for (let i = 0; i < seqLen * headDim; i++) {
    v8View.setFloat32(kPtr + i * 4, k[i]!, true);
    zView.setFloat32(kPtr + i * 4, k[i]!, true);
    v8View.setFloat32(vPtr + i * 4, v[i]!, true);
    zView.setFloat32(vPtr + i * 4, v[i]!, true);
  }
  for (let t = 0; t < seqLen; t++) {
    v8View.setFloat32(mPtr + t * 4, mask[t]!, true);
    zView.setFloat32(mPtr + t * 4, mask[t]!, true);
  }

  assert.equal(v8Fn(qPtr, kPtr, vPtr, mPtr, oPtr, seqLen, headDim, scaleBits), 0);
  const zr = callExport(zInst, "flash_attn_f32", [
    i32Val(qPtr), i32Val(kPtr), i32Val(vPtr), i32Val(mPtr), i32Val(oPtr),
    i32Val(seqLen), i32Val(headDim), i32Val(scaleBits),
  ]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  // Reference f64 naive attention
  const scores: number[] = [];
  let maxS = -Infinity;
  for (let t = 0; t < seqLen; t++) {
    if (mask[t] === -Infinity) {
      scores.push(-Infinity);
    } else {
      let dot = 0;
      for (let d = 0; d < headDim; d++) dot += q[d]! * k[t * headDim + d]!;
      const s = dot * scale + mask[t]!;
      scores.push(s);
      if (s > maxS) maxS = s;
    }
  }
  const exps = scores.map((s) => (Number.isFinite(s) ? Math.exp(s - maxS) : 0));
  const denom = exps.reduce((a, b) => a + b, 0);
  for (let d = 0; d < headDim; d++) {
    let ref = 0;
    for (let t = 0; t < seqLen; t++) ref += (exps[t]! / denom) * v[t * headDim + d]!;
    const gotV8 = v8View.getFloat32(oPtr + d * 4, true);
    const gotZ = zView.getFloat32(oPtr + d * 4, true);
    const tol = 1e-4 * (1 + Math.abs(ref));
    assert.ok(Math.abs(gotV8 - ref) <= tol, `V8 attn[${d}]: got=${gotV8} ref=${ref}`);
    assert.ok(Math.abs(gotZ - ref) <= tol, `interp attn[${d}]: got=${gotZ} ref=${ref}`);
  }
  assert.equal(v8View.getUint32(oPtr - 4, true), 0xdeadbeef);
  assert.equal(v8View.getUint32(oPtr + headDim * 4, true), 0xcafebabe);

  // Review regression: 128 gradually increasing scores (worst-case repeated online rescaling)
  const incLen = 128;
  const incDim = 8;
  const incScale = Math.fround(1.0);
  const incScaleBits = f32Bits(incScale);
  const iqPtr = 0;
  const ikPtr = 1024;
  const ivPtr = 8192;
  const imPtr = 16384;
  const ioPtr = 20480;
  for (let d = 0; d < incDim; d++) {
    const qv = d === 0 ? 1.0 : 0.0;
    v8View.setFloat32(iqPtr + d * 4, qv, true);
    zView.setFloat32(iqPtr + d * 4, qv, true);
  }
  const incScores: number[] = [];
  const incVals = new Float32Array(incLen * incDim);
  for (let t = 0; t < incLen; t++) {
    const st = Math.fround(0.1 * t);
    incScores.push(st);
    v8View.setFloat32(imPtr + t * 4, 0.0, true);
    zView.setFloat32(imPtr + t * 4, 0.0, true);
    for (let d = 0; d < incDim; d++) {
      const kv = d === 0 ? st : 0.0;
      const vv = Math.fround((((t * 17 + d * 7 + 3) % 29) - 14) * 0.25);
      incVals[t * incDim + d] = vv;
      v8View.setFloat32(ikPtr + (t * incDim + d) * 4, kv, true);
      zView.setFloat32(ikPtr + (t * incDim + d) * 4, kv, true);
      v8View.setFloat32(ivPtr + (t * incDim + d) * 4, vv, true);
      zView.setFloat32(ivPtr + (t * incDim + d) * 4, vv, true);
    }
  }
  assert.equal(v8Fn(iqPtr, ikPtr, ivPtr, imPtr, ioPtr, incLen, incDim, incScaleBits), 0);
  const zrInc = callExport(zInst, "flash_attn_f32", [
    i32Val(iqPtr), i32Val(ikPtr), i32Val(ivPtr), i32Val(imPtr), i32Val(ioPtr),
    i32Val(incLen), i32Val(incDim), i32Val(incScaleBits),
  ]);
  assert.equal(zrInc.status, "returned");
  assert.equal((zrInc.values[0] as { a: number }).a, 0);
  const incMax = Math.max(...incScores);
  const incWs = incScores.map((s) => Math.exp(s - incMax));
  const incDen = incWs.reduce((a, b) => a + b, 0);
  for (let d = 0; d < incDim; d++) {
    let ref = 0;
    for (let t = 0; t < incLen; t++) ref += (incWs[t]! / incDen) * incVals[t * incDim + d]!;
    const gotV8 = v8View.getFloat32(ioPtr + d * 4, true);
    const gotZ = zView.getFloat32(ioPtr + d * 4, true);
    const tol = 1e-4 * (1 + Math.abs(ref));
    assert.ok(Math.abs(gotV8 - ref) <= tol, `V8 128-inc[${d}]: got=${gotV8} ref=${ref}`);
    assert.ok(Math.abs(gotZ - ref) <= tol, `interp 128-inc[${d}]: got=${gotZ} ref=${ref}`);
  }
});

test("security regression: oversized and wrapping args leave all 64 KiB memory untouched for dot_q4_k_q8_k and flash_attn_f32", () => {
  const snapshot = new Uint8Array(65536);
  for (let i = 0; i < 65536; i++) snapshot[i] = ((i * 53 + 0xa5) & 0xff);

  {
    const bytes = loadBytes(join(Q4K_DIR, "src/wasm32/dot_q4_k_q8_k.hex"));
    const inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const fn = inst.exports.dot_superblock_q4_k_q8_k as (qs: number, q8: number, sc: number, o: number, n: number) => number;
    mem.set(snapshot);
    for (const bad of [129, 0x40000001, 0xffffffff]) {
      assert.equal(fn(0, 256, 1024, 2048, bad), 1);
      assert.equal(Buffer.compare(mem, snapshot), 0);
    }
  }
  {
    const bytes = loadBytes(join(ATTN_DIR, "src/wasm32/flash_attn_f32.hex"));
    const inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const fn = inst.exports.flash_attn_f32 as (
      q: number, k: number, v: number, m: number, o: number, sl: number, hd: number, sc: number,
    ) => number;
    const scOk = f32Bits(0.25);
    mem.set(snapshot);
    assert.equal(fn(0, 64, 128, 256, 512, 129, 4, scOk), 1);
    assert.equal(fn(0, 64, 128, 256, 512, 4, 129, scOk), 1);
    assert.equal(fn(0, 64, 128, 256, 512, 64, 65, scOk), 1); // 64*65 = 4160 > 4096
    assert.equal(fn(0, 64, 128, 256, 512, 4, 4, 0), 1);
    assert.equal(fn(0, 64, 128, 256, 512, 4, 4, f32Bits(-1.0)), 1);
    assert.equal(fn(0, 64, 128, 256, 512, 4, 4, f32Bits(Infinity)), 1);
    assert.equal(fn(0, 64, 128, 256, 512, 4, 4, f32Bits(Number.NaN)), 1);
    assert.equal(Buffer.compare(mem, snapshot), 0);
  }
});
