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
  f32BitsVal,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { ROOT, runCli } from "./harness.ts";

type WasmInstanceLike = {
  exports: Record<string, unknown>;
};
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => WasmInstanceLike;
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

const BUNDLES = [
  { rel: "catalog/gfx2d-wasm/fb_blend_u32@0.0.0", hex: "src/wasm32/fb_blend_u32.hex", bytes: 192, loops: 0, cases: 6 },
  { rel: "catalog/gfx2d-wasm/fb_hline_u32@0.0.0", hex: "src/wasm32/fb_hline_u32.hex", bytes: 181, loops: 1, cases: 4 },
  { rel: "catalog/shade-wasm/sdf_smin@0.0.0", hex: "src/wasm32/sdf_smin.hex", bytes: 109, loops: 0, cases: 4 },
  { rel: "catalog/shade-wasm/sdf_aa_coverage@0.0.0", hex: "src/wasm32/sdf_aa_coverage.hex", bytes: 92, loops: 0, cases: 5 },
  { rel: "catalog/shade-wasm/doppler_beaming@0.0.0", hex: "src/wasm32/doppler_beaming.hex", bytes: 104, loops: 0, cases: 4 },
  { rel: "catalog/img-wasm/bloom_thresh_vec4@0.0.0", hex: "src/wasm32/bloom_thresh_vec4.hex", bytes: 227, loops: 0, cases: 4 },
] as const;

function loadBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

function f32Bits(x: number): number {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setFloat32(0, Math.fround(x), true);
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

test("gfx2d-wasm, shade-wasm, and img-wasm bundles validate, verify, pass fmt/lint, and fail closed on tamper", () => {
  for (const b of BUNDLES) {
    const dir = join(ROOT, b.rel);
    const hexPath = join(dir, b.hex);

    const val = runCli(["catalog", "validate", "--dir", dir, "--json"]);
    assert.equal(val.status, 0, val.stdout + val.stderr);
    const valRep = JSON.parse(val.stdout) as { ok: boolean; codeBytes: number };
    assert.equal(valRep.ok, true);
    assert.equal(valRep.codeBytes, b.bytes);

    const ver = runCli(["catalog", "verify", "--dir", dir, "--json"]);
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

    assert.equal(runCli(["fmt", "--target", "wasm32-core", "--file", hexPath, "--check"]).status, 0);
    assert.equal(runCli(["lint", "--target", "wasm32-core", "--file", hexPath]).status, 0);
  }

  // Negative tamper check on img-wasm/bloom_thresh_vec4: changing threshold-knee constant breaks digest & cases.
  const srcDir = join(ROOT, "catalog/img-wasm/bloom_thresh_vec4@0.0.0");
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-gfx-wasm-"));
  try {
    const copy = join(tmp, "bloom_thresh_vec4@0.0.0");
    cpSync(srcDir, copy, { recursive: true });
    const hPath = join(copy, "src/wasm32/bloom_thresh_vec4.hex");
    const orig = readFileSync(hPath, "utf8");
    const mutated = orig.replace("43 00 00 80 40 94 95", "43 00 00 00 40 94 95");
    assert.notEqual(mutated, orig);
    writeFileSync(hPath, mutated, "utf8");

    // Unresealed tamper fails validate immediately.
    assert.notEqual(runCli(["catalog", "validate", "--dir", copy, "--json"]).status, 0);

    // Resealed tamper still fails verify on public.json oracle cases.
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

test("gfx2d-wasm, shade-wasm, and img-wasm match V8 WebAssembly bit-for-bit on interpreter", () => {
  // fb_blend_u32
  {
    const bytes = loadBytes("catalog/gfx2d-wasm/fb_blend_u32@0.0.0/src/wasm32/fb_blend_u32.hex");
    const v8Fn = new WASM_API.Instance(new WASM_API.Module(bytes)).exports.fb_blend_u32 as (d: number, s: number, a: number) => number;
    const dec = decodeWasmModule(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const inst = instantiateModule(dec.module);
    assert.equal(inst.ok, true);
    if (!inst.ok) return;
    const samples: readonly (readonly [number, number, number])[] = [
      [0x00112233, 0x00aabbcc, 0],
      [0x00112233, 0x00aabbcc, 1],
      [0x00112233, 0x00aabbcc, 128],
      [0x00112233, 0x00aabbcc, 254],
      [0x00112233, 0x00aabbcc, 255],
      [0xff00ff00, 0x00ffffff, 64],
      [0x12345678, 0x87654321, 0xffffffff],
    ];
    for (const [d, s, a] of samples) {
      const gotV8 = v8Fn(d, s, a) >>> 0;
      const gotInterp = callExport(inst.instance, "fb_blend_u32", [i32Val(d), i32Val(s), i32Val(a)]);
      assert.equal(gotInterp.status, "returned");
      if (gotInterp.status === "returned") {
        assert.equal(gotInterp.values[0]!.a >>> 0, gotV8);
      }
    }
  }

  // fb_hline_u32 (with guard canaries + OOB/unaligned refusal)
  {
    const bytes = loadBytes("catalog/gfx2d-wasm/fb_hline_u32@0.0.0/src/wasm32/fb_hline_u32.hex");
    const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const v8Fn = v8Inst.exports.fb_hline_u32 as (dst: number, len: number, color: number) => number;
    const dec = decodeWasmModule(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const inst = instantiateModule(dec.module);
    assert.equal(inst.ok, true);
    if (!inst.ok) return;
    const iMem = inst.instance.memories[0]!.bytes;
    v8Mem.fill(0xa5);
    iMem.fill(0xa5);
    assert.equal(v8Fn(128, 7, 0x00123456) >>> 0, 7);
    const r = callExport(inst.instance, "fb_hline_u32", [i32Val(128), i32Val(7), i32Val(0x00123456)]);
    assert.equal(r.status, "returned");
    if (r.status === "returned") assert.equal(r.values[0]!.a >>> 0, 7);
    assert.deepEqual(iMem.slice(120, 168), v8Mem.slice(120, 168));
    assert.equal(v8Fn(126, 2, 0xffffffff) >>> 0, 0);
    assert.equal(v8Fn(65532, 2, 0xffffffff) >>> 0, 0);
  }

  // sdf_smin, sdf_aa_coverage, doppler_beaming
  const scalarFloatChecks = [
    {
      rel: "catalog/shade-wasm/sdf_smin@0.0.0/src/wasm32/sdf_smin.hex",
      fn: "sdf_smin",
      args: [
        [0.1, 0.3, 0.5],
        [1.0, -0.5, 0.2],
        [0.5, 0.5, 0.0],
        [0.5, 0.5, -2.0],
      ],
    },
    {
      rel: "catalog/shade-wasm/sdf_aa_coverage@0.0.0/src/wasm32/sdf_aa_coverage.hex",
      fn: "sdf_aa_coverage",
      args: [
        [0.0, 0.1],
        [-0.05, 0.1],
        [0.05, 0.1],
        [0.2, 0.0],
      ],
    },
    {
      rel: "catalog/shade-wasm/doppler_beaming@0.0.0/src/wasm32/doppler_beaming.hex",
      fn: "doppler_beaming",
      args: [
        [0.0, 0.5],
        [1.0, 0.7],
        [-1.0, 0.95],
        [3.0, -1.0],
      ],
    },
  ] as const;

  for (const sc of scalarFloatChecks) {
    const bytes = loadBytes(sc.rel);
    const v8Fn = new WASM_API.Instance(new WASM_API.Module(bytes)).exports[sc.fn] as (...a: number[]) => number;
    const dec = decodeWasmModule(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const inst = instantiateModule(dec.module);
    assert.equal(inst.ok, true);
    if (!inst.ok) return;
    for (const a of sc.args) {
      const gotV8 = f32Bits(v8Fn(...a));
      const gotInterp = callExport(inst.instance, sc.fn, a.map((x) => f32BitsVal(f32Bits(x))));
      assert.equal(gotInterp.status, "returned");
      if (gotInterp.status === "returned") {
        assert.equal(gotInterp.values[0]!.a >>> 0, gotV8, `${sc.fn}(${a.join(",")})`);
      }
    }
  }

  // bloom_thresh_vec4 (v128 SIMD)
  {
    const bytes = loadBytes("catalog/img-wasm/bloom_thresh_vec4@0.0.0/src/wasm32/bloom_thresh_vec4.hex");
    const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
    const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const v8Dv = new DataView(v8Mem.buffer);
    const v8Fn = v8Inst.exports.bloom_thresh_vec4 as (src: number, dst: number, t: number, k: number) => number;
    const dec = decodeWasmModule(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const inst = instantiateModule(dec.module);
    assert.equal(inst.ok, true);
    if (!inst.ok) return;
    const iMem = inst.instance.memories[0]!.bytes;
    const iDv = new DataView(iMem.buffer, iMem.byteOffset, iMem.byteLength);

    const pixels: readonly (readonly [number, number, number, number, number, number])[] = [
      [0.2, 0.3, 0.4, 1.0, 1.0, 0.5],
      [1.0, 0.5, 0.25, 1.0, 1.0, 0.5],
      [3.5, 1.8, 0.9, 0.75, 1.0, 0.5],
      [0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
    ];
    for (const [r, g, b, a, t, k] of pixels) {
      v8Dv.setFloat32(0, r, true);
      v8Dv.setFloat32(4, g, true);
      v8Dv.setFloat32(8, b, true);
      v8Dv.setFloat32(12, a, true);
      iDv.setFloat32(0, r, true);
      iDv.setFloat32(4, g, true);
      iDv.setFloat32(8, b, true);
      iDv.setFloat32(12, a, true);
      assert.equal(v8Fn(0, 32, t, k) >>> 0, 0);
      const res = callExport(inst.instance, "bloom_thresh_vec4", [
        i32Val(0),
        i32Val(32),
        f32BitsVal(f32Bits(t)),
        f32BitsVal(f32Bits(k)),
      ]);
      assert.equal(res.status, "returned");
      if (res.status === "returned") assert.equal(res.values[0]!.a >>> 0, 0);
      assert.deepEqual(iMem.slice(32, 48), v8Mem.slice(32, 48));
    }
  }
});
