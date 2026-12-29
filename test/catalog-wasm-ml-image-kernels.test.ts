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

const LN_DIR = join(ROOT, "catalog/wasm/layernorm_f32@0.0.0/wasm32");
const IM2COL_DIR = join(ROOT, "catalog/wasm/im2col_tile_f32@0.0.0/wasm32");
const GEMM_DIR = join(ROOT, "catalog/wasm/gemm_tile_f32@0.0.0/wasm32");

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

test("layernorm_f32, im2col_tile_f32, and gemm_tile_f32 validate, verify, pass fmt/lint, and fail closed on tamper", () => {
  const bundles = [
    { dir: LN_DIR, hex: join(LN_DIR, "src/wasm32/layernorm_f32.hex"), bytes: 1012, loops: 6, cases: 3 },
    { dir: IM2COL_DIR, hex: join(IM2COL_DIR, "src/wasm32/im2col_tile_f32.hex"), bytes: 525, loops: 4, cases: 3 },
    { dir: GEMM_DIR, hex: join(GEMM_DIR, "src/wasm32/gemm_tile_f32.hex"), bytes: 551, loops: 4, cases: 3 },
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

  // Negative tamper check on gemm_tile_f32
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-ml-img-"));
  try {
    const copy = join(tmp, "gemm_tile_f32@0.0.0");
    copyCatalogBundle(GEMM_DIR, copy);
    const hPath = join(copy, "src/wasm32/gemm_tile_f32.hex");
    const mutated = readFileSync(hPath, "utf8").replace("fd e6 01", "fd e4 01");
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

test("layernorm_f32 matches f64 oracle within 1e-5 across odd length, in-place alias, and guard canaries", () => {
  const bytes = loadBytes(join(LN_DIR, "src/wasm32/layernorm_f32.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8View = new DataView(v8Mem.buffer);
  const v8Fn = v8Inst.exports.layernorm_f32 as (s: number, g: number, b: number, d: number, n: number, eps: number) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;
  const zView = new DataView(zMem.buffer, zMem.byteOffset);

  const xs = [100.5, 102.0, 99.25, 101.75, 98.0, 103.5, 100.0, 101.25, 99.5, 104.0, 97.75, 100.25, 102.5]; // n=13
  const gs = xs.map((_, i) => Math.fround(0.5 + i * 0.1));
  const bs = xs.map((_, i) => Math.fround(-1.0 + i * 0.25));
  const n = xs.length;
  const eps = 1e-5;
  const epsBits = f32Bits(eps);
  const srcPtr = 128;
  const gPtr = 512;
  const bPtr = 1024;
  const dstPtr = 2048;

  v8View.setUint32(dstPtr - 4, 0xdeadbeef, true);
  v8View.setUint32(dstPtr + n * 4, 0xcafebabe, true);

  let sum = 0;
  for (let i = 0; i < n; i++) {
    const x = Math.fround(xs[i]!);
    sum += x;
    v8View.setFloat32(srcPtr + i * 4, x, true);
    zView.setFloat32(srcPtr + i * 4, x, true);
    v8View.setFloat32(gPtr + i * 4, gs[i]!, true);
    zView.setFloat32(gPtr + i * 4, gs[i]!, true);
    v8View.setFloat32(bPtr + i * 4, bs[i]!, true);
    zView.setFloat32(bPtr + i * 4, bs[i]!, true);
  }
  const mean = sum / n;
  let vsum = 0;
  for (let i = 0; i < n; i++) {
    const d = Math.fround(xs[i]!) - mean;
    vsum += d * d;
  }
  const invStd = 1.0 / Math.sqrt(vsum / n + eps);

  assert.equal(v8Fn(srcPtr, gPtr, bPtr, dstPtr, n, epsBits), 0);
  const zr = callExport(zInst, "layernorm_f32", [i32Val(srcPtr), i32Val(gPtr), i32Val(bPtr), i32Val(dstPtr), i32Val(n), i32Val(epsBits)]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  for (let i = 0; i < n; i++) {
    const ref = ((Math.fround(xs[i]!) - mean) * invStd) * gs[i]! + bs[i]!;
    const tol = 1e-5 * (1 + Math.abs(ref));
    assert.ok(Math.abs(v8View.getFloat32(dstPtr + i * 4, true) - ref) <= tol);
    assert.ok(Math.abs(zView.getFloat32(dstPtr + i * 4, true) - ref) <= tol);
  }
  assert.equal(v8View.getUint32(dstPtr - 4, true), 0xdeadbeef);
  assert.equal(v8View.getUint32(dstPtr + n * 4, true), 0xcafebabe);

  // Exact in-place (dst == src)
  assert.equal(v8Fn(srcPtr, gPtr, bPtr, srcPtr, n, epsBits), 0);
  for (let i = 0; i < n; i++) {
    assert.equal(v8View.getUint32(srcPtr + i * 4, true), v8View.getUint32(dstPtr + i * 4, true));
  }

  // Review regression: 4,096 copies of f32(100.1) must yield exact 0.0 (no f32 mean accumulation drift)
  const longN = 4096;
  const lSrc = 0;
  const lG = 16384;
  const lB = 32768;
  const lDst = 49152;
  const cVal = Math.fround(100.1);
  for (let i = 0; i < longN; i++) {
    v8View.setFloat32(lSrc + i * 4, cVal, true);
    v8View.setFloat32(lG + i * 4, 1.0, true);
    v8View.setFloat32(lB + i * 4, 0.0, true);
    zView.setFloat32(lSrc + i * 4, cVal, true);
    zView.setFloat32(lG + i * 4, 1.0, true);
    zView.setFloat32(lB + i * 4, 0.0, true);
  }
  assert.equal(v8Fn(lSrc, lG, lB, lDst, longN, epsBits), 0);
  const zrLong = callExport(zInst, "layernorm_f32", [
    i32Val(lSrc), i32Val(lG), i32Val(lB), i32Val(lDst), i32Val(longN), i32Val(epsBits),
  ]);
  assert.equal(zrLong.status, "returned");
  assert.equal((zrLong.values[0] as { a: number }).a, 0);
  for (let i = 0; i < longN; i++) {
    assert.equal(v8View.getFloat32(lDst + i * 4, true), 0.0, `V8 long const[${i}]`);
    assert.equal(zView.getFloat32(lDst + i * 4, true), 0.0, `interp long const[${i}]`);
  }
});

test("tiled im2col_3x3_f32 + gemm_f32 matches direct f64 Conv2D across stride 1/2, pad 0/1, odd HxW, and tile seams", () => {
  const imBytes = loadBytes(join(IM2COL_DIR, "src/wasm32/im2col_tile_f32.hex"));
  const gmBytes = loadBytes(join(GEMM_DIR, "src/wasm32/gemm_tile_f32.hex"));

  const imV8 = new WASM_API.Instance(new WASM_API.Module(imBytes));
  const imMem = new Uint8Array((imV8.exports.memory as { buffer: ArrayBuffer }).buffer);
  const imView = new DataView(imMem.buffer);
  const imFn = imV8.exports.im2col_3x3_f32 as (s: number, d: number, h: number, w: number, y0: number, oh: number, st: number, p: number) => number;

  const gmV8 = new WASM_API.Instance(new WASM_API.Module(gmBytes));
  const gmMem = new Uint8Array((gmV8.exports.memory as { buffer: ArrayBuffer }).buffer);
  const gmView = new DataView(gmMem.buffer);
  const gmFn = gmV8.exports.gemm_f32 as (a: number, b: number, c: number, m: number, n: number, k: number) => number;

  // Also check built-in Wasm interpreter on both modules
  const imDec = decodeWasmModule(imBytes);
  const gmDec = decodeWasmModule(gmBytes);
  assert.equal(imDec.ok && gmDec.ok, true);
  if (!imDec.ok || !gmDec.ok) return;
  const imZRes = instantiateModule(imDec.module);
  const gmZRes = instantiateModule(gmDec.module);
  assert.equal(imZRes.ok && gmZRes.ok, true);
  if (!imZRes.ok || !gmZRes.ok) return;
  const imZ = imZRes.instance;
  const gmZ = gmZRes.instance;
  const imZView = new DataView(imZ.memories[0]!.bytes.buffer, imZ.memories[0]!.bytes.byteOffset);
  const gmZView = new DataView(gmZ.memories[0]!.bytes.buffer, gmZ.memories[0]!.bytes.byteOffset);

  const H = 7;
  const W = 9;
  const Cout = 5;
  const img = new Float32Array(H * W);
  for (let i = 0; i < img.length; i++) img[i] = Math.fround(((i * 17) % 23) * 0.25 - 2.5);
  const filters = new Float32Array(Cout * 9);
  for (let i = 0; i < filters.length; i++) filters[i] = Math.fround(((i * 11 + 3) % 13) * 0.125 - 0.75);

  const configs: readonly [number, number][] = [
    [1, 1],
    [1, 0],
    [2, 1],
  ];

  for (const [stride, pad] of configs) {
    const outH = Math.floor((H + 2 * pad - 3) / stride) + 1;
    const outW = Math.floor((W + 2 * pad - 3) / stride) + 1;

    // Copy input plane into im2col memory & filters into gemm memory
    for (let i = 0; i < img.length; i++) {
      imView.setFloat32(64 + i * 4, img[i]!, true);
      imZView.setFloat32(64 + i * 4, img[i]!, true);
    }
    for (let i = 0; i < filters.length; i++) {
      gmView.setFloat32(8192 + i * 4, filters[i]!, true);
      gmZView.setFloat32(8192 + i * 4, filters[i]!, true);
    }

    // Tile across output rows in chunks of 2 to verify exact tile-seam stitching!
    for (let y0 = 0; y0 < outH; y0 += 2) {
      const tileH = Math.min(2, outH - y0);
      const colPtr = 2048;
      assert.equal(imFn(64, colPtr, H, W, y0, tileH, stride, pad), 0);
      const ir = callExport(imZ, "im2col_3x3_f32", [
        i32Val(64), i32Val(colPtr), i32Val(H), i32Val(W), i32Val(y0), i32Val(tileH), i32Val(stride), i32Val(pad),
      ]);
      assert.equal(ir.status, "returned", JSON.stringify(ir));
      assert.equal((ir.values[0] as { a: number }).a, 0);

      const m = tileH * outW;
      // Copy im2col tile [m x 9] into gemm A buffer at offset 64
      for (let idx = 0; idx < m * 9; idx++) {
        const vV8 = imView.getUint32(colPtr + idx * 4, true);
        const vZ = imZView.getUint32(colPtr + idx * 4, true);
        assert.equal(vV8, vZ, "V8 vs interp im2col bit-exact");
        gmView.setUint32(64 + idx * 4, vV8, true);
        gmZView.setUint32(64 + idx * 4, vZ, true);
      }

      const outPtr = 16384;
      assert.equal(gmFn(64, 8192, outPtr, m, Cout, 9), 0);
      const gr = callExport(gmZ, "gemm_f32", [
        i32Val(64), i32Val(8192), i32Val(outPtr), i32Val(m), i32Val(Cout), i32Val(9),
      ]);
      assert.equal(gr.status, "returned", JSON.stringify(gr));
      assert.equal((gr.values[0] as { a: number }).a, 0);

      // Compare every pixel & channel against direct f64 Conv2D!
      for (let ty = 0; ty < tileH; ty++) {
        const oy = y0 + ty;
        for (let ox = 0; ox < outW; ox++) {
          for (let co = 0; co < Cout; co++) {
            let ref = 0;
            for (let ky = 0; ky < 3; ky++) {
              for (let kx = 0; kx < 3; kx++) {
                const iy = oy * stride + ky - pad;
                const ix = ox * stride + kx - pad;
                const pix = iy >= 0 && iy < H && ix >= 0 && ix < W ? img[iy * W + ix]! : 0;
                ref += pix * filters[co * 9 + ky * 3 + kx]!;
              }
            }
            const off = outPtr + ((ty * outW + ox) * Cout + co) * 4;
            const gotV8 = gmView.getFloat32(off, true);
            const gotZ = gmZView.getFloat32(off, true);
            const tol = 1e-5 * (1 + Math.abs(ref));
            assert.ok(Math.abs(gotV8 - ref) <= tol, `V8 conv s=${stride} p=${pad} (${oy},${ox},${co})`);
            assert.ok(Math.abs(gotZ - ref) <= tol, `interp conv s=${stride} p=${pad} (${oy},${ox},${co})`);
          }
        }
      }
    }
  }
});

test("security regression: oversized and wrapping args leave all 64 KiB memory untouched across layernorm_f32, im2col_3x3_f32, and gemm_f32", () => {
  const snapshot = new Uint8Array(65536);
  for (let i = 0; i < 65536; i++) snapshot[i] = ((i * 97 + 0x3c) & 0xff);
  const epsBits = f32Bits(1e-5);

  // layernorm_f32
  {
    const bytes = loadBytes(join(LN_DIR, "src/wasm32/layernorm_f32.hex"));
    const inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const fn = inst.exports.layernorm_f32 as (s: number, g: number, b: number, d: number, n: number, eps: number) => number;
    mem.set(snapshot);
    for (const n of [8193, 0x40000001, 0xffffffff]) {
      assert.equal(fn(0, 64, 128, 192, n, epsBits), 1);
      assert.equal(Buffer.compare(mem, snapshot), 0);
    }
  }
  // im2col_3x3_f32
  {
    const bytes = loadBytes(join(IM2COL_DIR, "src/wasm32/im2col_tile_f32.hex"));
    const inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const fn = inst.exports.im2col_3x3_f32 as (s: number, d: number, h: number, w: number, y0: number, oh: number, st: number, p: number) => number;
    mem.set(snapshot);
    assert.equal(fn(0, 256, 129, 8, 0, 1, 1, 0), 1);
    assert.equal(fn(0, 256, 8, 129, 0, 1, 1, 0), 1);
    assert.equal(fn(0, 256, 128, 128, 0, 128, 1, 1), 1); // dst_elems > 16384
    assert.equal(fn(0, 256, 8, 8, 6, 4, 1, 0), 1); // out_y0 + out_h > oh_tot
    assert.equal(Buffer.compare(mem, snapshot), 0);
  }
  // gemm_f32
  {
    const bytes = loadBytes(join(GEMM_DIR, "src/wasm32/gemm_tile_f32.hex"));
    const inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const fn = inst.exports.gemm_f32 as (a: number, b: number, c: number, m: number, n: number, k: number) => number;
    mem.set(snapshot);
    for (const bad of [129, 0x40000001, 0xffffffff]) {
      assert.equal(fn(0, 64, 128, bad, 4, 4), 1);
      assert.equal(fn(0, 64, 128, 4, bad, 4), 1);
      assert.equal(fn(0, 64, 128, 4, 4, bad), 1);
      assert.equal(Buffer.compare(mem, snapshot), 0);
    }
  }
});
