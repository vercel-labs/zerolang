import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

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

const ROUTINES = ["rmsnorm_f32", "softmax_row_f32"] as const;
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

// Clean-room IEEE-754 RNE reference for rmsnorm_f32.
function refRmsNorm(x: Float32Array, w: Float32Array, epsBits: number): Uint32Array {
  const n = x.length;
  const out = new Uint32Array(n);
  if (n === 0) return out;
  let ss = Math.fround(0);
  for (let i = 0; i < n; i++) {
    const v = x[i] as number;
    ss = Math.fround(ss + Math.fround(v * v));
  }
  const meanEps = Math.fround(Math.fround(ss / Math.fround(n)) + u2f(epsBits));
  const inv = Math.fround(Math.fround(1) / Math.fround(Math.sqrt(meanEps)));
  for (let i = 0; i < n; i++) {
    out[i] = f2u(Math.fround(Math.fround((x[i] as number) * inv) * (w[i] as number)));
  }
  return out;
}

// Clean-room IEEE-754 RNE reference for softmax_row_f32.
const EXP_LO = u2f(0xc2d00000);
const EXP_HI = u2f(0x42b20000);
const EXP_LOG2E = u2f(0x3fb8aa3b);
const EXP_MAGIC = u2f(0x4b400000);
const EXP_LN2_HI = u2f(0x3f317200);
const EXP_LN2_LO = u2f(0x35bfbe8e);
const EXP_C = [0x39500d01, 0x3ab60b61, 0x3c088889, 0x3d2aaaab, 0x3e2aaaab, 0x3f000000, 0x3f800000, 0x3f800000].map(u2f);

function refExpF32(x: number): number {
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
  return Math.fround(Math.fround(p * u2f(((k1 + 127) << 23) >>> 0)) * u2f(((k2 + 127) << 23) >>> 0));
}

function refSoftmaxRow(x: Float32Array): Uint32Array {
  const n = x.length;
  const out = new Uint32Array(n);
  if (n === 0) return out;
  let m = x[0] as number;
  for (let i = 1; i < n; i++) {
    const v = x[i] as number;
    if (v > m) m = v;
  }
  const ex = new Float32Array(n);
  let sum = Math.fround(0);
  for (let i = 0; i < n; i++) {
    const e = refExpF32(Math.fround((x[i] as number) - m));
    ex[i] = e;
    sum = Math.fround(sum + e);
  }
  const inv = Math.fround(Math.fround(1) / sum);
  for (let i = 0; i < n; i++) out[i] = f2u(Math.fround((ex[i] as number) * inv));
  return out;
}

describe("catalog/llm rmsnorm_f32 and softmax_row_f32", () => {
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

  it("matches exact IEEE-754 RNE reference for rmsnorm_f32 across n = 0..1024 on wasm32", () => {
    const inst = instantiateWasm("rmsnorm_f32");
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const dv = new DataView(mem.buffer);
    const fn = inst.exports.rmsnorm_f32 as (x: number, w: number, out: number, n: number, epsBits: number) => number;

    let seed = 0x2468ace1;
    const nextF32 = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return Math.fround(((seed >>> 8) / 8388608.0 - 1.0) * 4.0);
    };

    for (const n of [0, 1, 2, 3, 4, 7, 16, 128, 1024]) {
      const xOff = 0x100;
      const wOff = 0x4100;
      const outOff = 0x8100;
      mem.fill(0x5a, outOff - 16, outOff + n * 4 + 16);
      const x = new Float32Array(n);
      const w = new Float32Array(n);
      for (let i = 0; i < n; i++) {
        x[i] = nextF32();
        w[i] = nextF32();
        dv.setFloat32(xOff + i * 4, x[i] as number, true);
        dv.setFloat32(wOff + i * 4, w[i] as number, true);
      }
      const epsBits = n === 1 ? 0x00000000 : 0x3727c5ac;
      assert.equal(fn(xOff, wOff, outOff, n, epsBits), 0);
      const exp = refRmsNorm(x, w, epsBits);
      for (let i = 0; i < n; i++) {
        assert.equal(dv.getUint32(outOff + i * 4, true), exp[i], `rmsnorm n=${n} i=${i} bit mismatch`);
      }
      for (let j = outOff - 16; j < outOff; j++) assert.equal(mem[j], 0x5a);
      for (let j = outOff + n * 4; j < outOff + n * 4 + 16; j++) assert.equal(mem[j], 0x5a);
    }
  });

  it("matches exact reference, sums to 1, and stays overflow-free for softmax_row_f32 across n = 0..1024 on wasm32", () => {
    const inst = instantiateWasm("softmax_row_f32");
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const dv = new DataView(mem.buffer);
    const fn = inst.exports.softmax_row_f32 as (x: number, out: number, n: number) => number;

    let seed = 0x13572468;
    const nextF32 = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return Math.fround(((seed >>> 8) / 8388608.0 - 1.0) * 10.0);
    };

    for (const [n, shift] of [[0, 0], [1, 1000], [2, 100], [3, -100], [7, 0], [32, 500], [256, -500], [1024, 0]] as const) {
      const xOff = 0x100;
      const outOff = 0x4100;
      mem.fill(0xa5, outOff - 16, outOff + n * 4 + 16);
      const x = new Float32Array(n);
      for (let i = 0; i < n; i++) {
        x[i] = Math.fround(nextF32() + shift);
        dv.setFloat32(xOff + i * 4, x[i] as number, true);
      }
      assert.equal(fn(xOff, outOff, n), 0);
      const exp = refSoftmaxRow(x);
      let sum = 0;
      let maxAbsErr = 0;
      const m = n > 0 ? Math.max(...x) : 0;
      const refD = Array.from(x, (v) => Math.exp(v - m));
      const refSum = refD.reduce((a, b) => a + b, 0);
      for (let i = 0; i < n; i++) {
        const gotU = dv.getUint32(outOff + i * 4, true);
        assert.equal(gotU, exp[i], `softmax n=${n} i=${i} bit mismatch`);
        const gotF = u2f(gotU);
        assert.ok(Number.isFinite(gotF) && gotF >= 0 && gotF <= 1, `softmax prob out of [0,1]: ${gotF}`);
        sum += gotF;
        const err = Math.abs(gotF - (refD[i] as number) / refSum);
        if (err > maxAbsErr) maxAbsErr = err;
      }
      if (n > 0) {
        assert.ok(Math.abs(sum - 1.0) < 1e-5, `softmax n=${n} sum=${sum} drifted from 1`);
        assert.ok(maxAbsErr < 1e-6, `softmax n=${n} maxAbsErr=${maxAbsErr}`);
      }
      for (let j = outOff - 16; j < outOff; j++) assert.equal(mem[j], 0xa5);
      for (let j = outOff + n * 4; j < outOff + n * 4 + 16; j++) assert.equal(mem[j], 0xa5);
    }
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-llm-p3-tamper-"));
    try {
      const dst = join(tmp, "softmax_row_f32@0.0.0");
      cpSync(join(ROOT, "catalog", "llm", "softmax_row_f32@0.0.0"), dst, { recursive: true });
      const specPath = join(dst, "arm64", "spec.json");
      writeFileSync(specPath, readFileSync(specPath, "utf8") + "\n ");
      const res = runZero(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(res.status, 0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 6 bundles live with Z3 when available", { skip: !z3Available() }, () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-llm-p3-prove-"));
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
