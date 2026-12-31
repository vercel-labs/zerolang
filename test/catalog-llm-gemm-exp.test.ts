import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(import.meta.dirname ?? ".", "..");
const CLI = join(ROOT, "src", "cli.ts");
const ZERO_BIN = process.env.ZERO_BIN;

function runZero(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const cmd = ZERO_BIN ? ZERO_BIN : process.execPath;
  const argv = ZERO_BIN ? args : [CLI, ...args];
  const res = spawnSync(cmd, argv, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function z3Available(): boolean {
  const res = spawnSync("z3", ["--version"], { encoding: "utf8" });
  return res.status === 0;
}

const ROUTINES = ["gemm_tile_4x4_f32", "exp_f32_vec"] as const;
const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

type WasmInstanceLike = { exports: Record<string, unknown> };
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => WasmInstanceLike;
};

function instantiateWasm(routine: string): WasmInstanceLike {
  const hex = readFileSync(join(ROOT, "catalog", "llm", `${routine}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.ok(parsed.ok, `parseHexInput failed for ${routine}`);
  const bytes = new Uint8Array(parsed.bytes);
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  return new wasm.Instance(new wasm.Module(bytes));
}

const f32Buf = new ArrayBuffer(4);
const f32Dv = new DataView(f32Buf);
function f2u(x: number): number {
  f32Dv.setFloat32(0, Math.fround(x), true);
  return f32Dv.getUint32(0, true);
}
function u2f(u: number): number {
  f32Dv.setUint32(0, u >>> 0, true);
  return f32Dv.getFloat32(0, true);
}

// Clean-room two-rounding IEEE-754 RNE reference for gemm_tile_4x4_f32.
function refGemmTile4x4(a: Float32Array, b: Float32Array, c: Float32Array, k: number): Float32Array {
  const out = new Float32Array(c);
  for (let p = 0; p < k; p++) {
    for (let r = 0; r < 4; r++) {
      const ar = a[p * 4 + r] as number;
      for (let col = 0; col < 4; col++) {
        const prod = Math.fround(ar * (b[p * 4 + col] as number));
        out[r * 4 + col] = Math.fround((out[r * 4 + col] as number) + prod);
      }
    }
  }
  return out;
}

// Clean-room reference for exp_f32_vec (Cody-Waite ln(2) + magic rounding + deg-7 Horner + 2-stage 2^k).
const EXP_LO = u2f(0xc2d00000);
const EXP_HI = u2f(0x42b20000);
const EXP_LOG2E = u2f(0x3fb8aa3b);
const EXP_MAGIC = u2f(0x4b400000);
const EXP_LN2_HI = u2f(0x3f317200);
const EXP_LN2_LO = u2f(0x35bfbe8e);
const EXP_C = [0x39500d01, 0x3ab60b61, 0x3c088889, 0x3d2aaaab, 0x3e2aaaab, 0x3f000000, 0x3f800000, 0x3f800000].map(u2f);

function refExpF32Bits(u: number): number {
  const x = u2f(u);
  let xc = x < EXP_LO ? EXP_LO : x;
  xc = xc > EXP_HI ? EXP_HI : xc;
  const t = Math.fround(Math.fround(xc * EXP_LOG2E) + EXP_MAGIC);
  const kf = Math.fround(t - EXP_MAGIC);
  const k = (f2u(t) - 0x4b400000) | 0;
  const r = Math.fround(Math.fround(xc - Math.fround(kf * EXP_LN2_HI)) - Math.fround(kf * EXP_LN2_LO));
  let p = EXP_C[0] as number;
  for (let i = 1; i < EXP_C.length; i++) p = Math.fround(Math.fround(p * r) + (EXP_C[i] as number));
  const k1 = k >> 1;
  const k2 = (k - k1) | 0;
  const s1 = u2f(((k1 + 127) << 23) >>> 0);
  const s2 = u2f(((k2 + 127) << 23) >>> 0);
  return f2u(Math.fround(Math.fround(p * s1) * s2));
}

describe("catalog/llm f32 GEMM tile and vectorized exp_f32", () => {
  it("validates, verifies, and qualifies all 6 bundles", () => {
    for (const routine of ROUTINES) {
      const dir = join("catalog", "llm", `${routine}@0.0.0`);
      const val = runZero(["catalog", "validate", "--dir", dir, "--json"]);
      assert.equal(val.status, 0, `${routine} validate failed: ${val.stdout} ${val.stderr}`);
      for (const arch of ARCHES) {
        const ver = runZero(["catalog", "verify", "--dir", join(dir, arch), "--json"]);
        assert.equal(ver.status, 0, `${routine}/${arch} verify failed: ${ver.stdout} ${ver.stderr}`);
        assert.equal(JSON.parse(ver.stdout).ok, true);
      }
    }
    const qual = qualifyCatalog(join(ROOT, "catalog"));
    assert.equal(qual.ok, true);
    assert.equal(qual.unqualified, 0);
    const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
    for (const routine of ROUTINES) {
      assert.equal(qualIds.has(`llm/${routine}`), true, `llm/${routine} must be qualified`);
      assert.equal(qualIds.has(`llm-arm64/${routine}`), true, `llm-arm64/${routine} must be qualified`);
    }
  });

  it("matches exact two-rounding RNE reference for gemm_tile_4x4_f32 on wasm32", () => {
    const inst = instantiateWasm("gemm_tile_4x4_f32");
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const dv = new DataView(mem.buffer);
    const fn = inst.exports.gemm_tile_4x4_f32 as (a: number, b: number, c: number, k: number) => number;

    let seed = 0x13579bdf;
    const nextF32 = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return Math.fround(((seed >>> 8) / 8388608.0 - 1.0) * 3.0);
    };

    for (const k of [0, 1, 2, 4, 8, 16, 64]) {
      const aOff = 0x100;
      const bOff = 0x1000;
      const cOff = 0x2000;
      mem.fill(0x5a, cOff - 16, cOff);
      mem.fill(0x5a, cOff + 64, cOff + 80);

      const a = new Float32Array(k * 4);
      const b = new Float32Array(k * 4);
      const c = new Float32Array(16);
      for (let i = 0; i < a.length; i++) {
        a[i] = nextF32();
        dv.setFloat32(aOff + i * 4, a[i] as number, true);
      }
      for (let i = 0; i < b.length; i++) {
        b[i] = nextF32();
        dv.setFloat32(bOff + i * 4, b[i] as number, true);
      }
      for (let i = 0; i < 16; i++) {
        c[i] = nextF32();
        dv.setFloat32(cOff + i * 4, c[i] as number, true);
      }

      assert.equal(fn(aOff, bOff, cOff, k), 0);
      const exp = refGemmTile4x4(a, b, c, k);
      for (let i = 0; i < 16; i++) {
        assert.equal(
          dv.getUint32(cOff + i * 4, true),
          f2u(exp[i] as number),
          `gemm_tile_4x4_f32 k=${k} idx=${i} bit mismatch`,
        );
      }
      for (let j = cOff - 16; j < cOff; j++) assert.equal(mem[j], 0x5a);
      for (let j = cOff + 64; j < cOff + 80; j++) assert.equal(mem[j], 0x5a);
    }
  });

  it("passes >1M-input dense ULP sweep (<= 1 ULP) and bit-exact reference check for exp_f32_vec on wasm32", () => {
    const inst = instantiateWasm("exp_f32_vec");
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const dv = new DataView(mem.buffer);
    const fn = inst.exports.exp_f32_vec as (src: number, dst: number, nVecs: number) => number;

    const edges = [
      0x00000000, 0x80000000, 0xff800000, 0x7f800000,
      0xc2d00000, 0x42b20000, 0x3f800000, 0xbf800000,
      0x3f000000, 0xbf000000, 0xc2aeac50, 0x42b17218,
      0x00800000, 0x80800000, 0x00000001, 0x80000001,
    ];
    for (const nVecs of [0, 1, 2, 4, 17]) {
      const srcOff = 0x100;
      const dstOff = 0x2000;
      mem.fill(0xa5, dstOff - 16, dstOff + nVecs * 16 + 16);
      for (let i = 0; i < nVecs * 4; i++) {
        dv.setUint32(srcOff + i * 4, edges[i % edges.length] as number, true);
      }
      assert.equal(fn(srcOff, dstOff, nVecs), 0);
      for (let i = 0; i < nVecs * 4; i++) {
        const u = edges[i % edges.length] as number;
        assert.equal(dv.getUint32(dstOff + i * 4, true), refExpF32Bits(u), `nVecs=${nVecs} i=${i} bit mismatch`);
      }
      for (let j = dstOff - 16; j < dstOff; j++) assert.equal(mem[j], 0xa5);
      for (let j = dstOff + nVecs * 16; j < dstOff + nVecs * 16 + 16; j++) assert.equal(mem[j], 0xa5);
    }

    let total = 0;
    let maxNormUlp = 0;
    let maxSubUlp = 0;
    let infBad = 0;
    const runBatch = (uList: number[]): void => {
      const n = uList.length;
      for (let i = 0; i < n; i++) dv.setUint32(i * 4, (uList[i] as number) >>> 0, true);
      assert.equal(fn(0, 16384, n / 4), 0);
      for (let i = 0; i < n; i++) {
        const u = uList[i] as number;
        const gotU = dv.getUint32(16384 + i * 4, true);
        assert.equal(gotU, refExpF32Bits(u), `dense sweep bit mismatch at 0x${u.toString(16)}`);
        const refU = f2u(Math.fround(Math.exp(u2f(u))));
        const ulp = Math.abs(gotU - refU);
        total++;
        if (refU >= 0x00800000 && refU < 0x7f800000) {
          if (ulp > maxNormUlp) maxNormUlp = ulp;
        } else if (refU < 0x00800000) {
          if (ulp > maxSubUlp) maxSubUlp = ulp;
        } else if (refU === 0x7f800000 && gotU !== 0x7f800000) {
          infBad++;
        }
      }
    };
    let batch: number[] = [];
    for (let u = 0; u <= 0x42b20000; u += 2048) {
      batch.push(u);
      if (batch.length === 4096) {
        runBatch(batch);
        batch = [];
      }
    }
    for (let u = 0x80000000; u <= 0xc2d00000; u += 2048) {
      batch.push(u);
      if (batch.length === 4096) {
        runBatch(batch);
        batch = [];
      }
    }
    while (batch.length % 4 !== 0) batch.push(0);
    if (batch.length > 0) runBatch(batch);

    assert.ok(total >= 1_000_000, `expected >= 1M sweep inputs, got ${total}`);
    assert.ok(maxNormUlp <= 1, `expected maxNormUlp <= 1, got ${maxNormUlp}`);
    assert.ok(maxSubUlp <= 1, `expected maxSubUlp <= 1, got ${maxSubUlp}`);
    assert.equal(infBad, 0, `expected 0 overflow mismatches, got ${infBad}`);
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-llm-p2-tamper-"));
    try {
      const dst = join(tmp, "exp_f32_vec@0.0.0");
      cpSync(join(ROOT, "catalog", "llm", "exp_f32_vec@0.0.0"), dst, { recursive: true });
      const specPath = join(dst, "x86_64", "spec.json");
      writeFileSync(specPath, readFileSync(specPath, "utf8") + "\n ");
      const res = runZero(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(res.status, 0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 6 bundles live with Z3 when available", { skip: !z3Available() }, () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-llm-p2-prove-"));
    try {
      for (const routine of ROUTINES) {
        const base = join("catalog", "llm", `${routine}@0.0.0`);
        for (const [arch, target] of [
          ["x86_64", "linux-x86_64"],
          ["arm64", "linux-aarch64"],
        ] as const) {
          const res = runZero([
            "prove", "--target", target, "--dir", join(base, arch),
            "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--no-cache", "--json",
          ]);
          assert.equal(res.status, 0, `${routine}/${arch} prove failed: ${res.stdout} ${res.stderr}`);
          const parsed = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
          assert.equal(parsed.ok, true, `${routine}/${arch} not ok: ${res.stdout}`);
          assert.equal(parsed.verdict, "PROVED");
        }
        const hex = readFileSync(join(ROOT, base, "wasm32", "code.hex"), "utf8");
        const parsedHex = parseHexInput(hex);
        assert.ok(parsedHex.ok, `parseHexInput failed for ${routine}`);
        const wp = join(tmp, `${routine}.wasm`);
        writeFileSync(wp, Buffer.from(parsedHex.bytes));
        const res = runZero([
          "prove", "--target", "wasm32", "--wasm", wp, "--func", routine,
          "--spec", join(base, "wasm32", "spec.json"), "--hints", join(base, "wasm32", "proof.json"),
          "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--no-cache", "--json",
        ]);
        assert.equal(res.status, 0, `${routine}/wasm32 prove failed: ${res.stdout} ${res.stderr}`);
        const parsed = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
        assert.equal(parsed.ok, true, `${routine}/wasm32 not ok: ${res.stdout}`);
        assert.equal(parsed.verdict, "PROVED");
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
