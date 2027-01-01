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

const ROUTINES = ["rope_f32", "silu_f32", "swiglu_f32"] as const;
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

function refSiluBits(xU: number): number {
  const x = u2f(xU);
  const nx = u2f((xU ^ 0x80000000) >>> 0);
  const e = refExpF32(nx);
  return f2u(Math.fround(x / Math.fround(e + Math.fround(1))));
}

describe("catalog/llm rope_f32, silu_f32, and swiglu_f32", () => {
  it("validates, verifies, and qualifies all 9 bundles", () => {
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

  it("matches exact IEEE-754 RNE reference and preserves pair norms for rope_f32 on wasm32", () => {
    const inst = instantiateWasm("rope_f32");
    const mem = new Uint8Array((inst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const dv = new DataView(mem.buffer);
    const fn = inst.exports.rope_f32 as (x: number, cs: number, out: number, nPairs: number) => number;

    let seed = 0x9e3779b9;
    const nextF32 = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return Math.fround(((seed >>> 8) / 8388608.0 - 1.0) * 5.0);
    };

    for (const nPairs of [0, 1, 2, 7, 64, 512]) {
      const xOff = 0x100;
      const csOff = 0x4100;
      const outOff = 0x8100;
      mem.fill(0x5a, outOff - 16, outOff + nPairs * 8 + 16);
      const x = new Float32Array(nPairs * 2);
      const cs = new Float32Array(nPairs * 2);
      for (let i = 0; i < nPairs; i++) {
        const theta = (i + 1) * 0.137;
        x[2 * i] = nextF32();
        x[2 * i + 1] = nextF32();
        cs[2 * i] = Math.fround(Math.cos(theta));
        cs[2 * i + 1] = Math.fround(Math.sin(theta));
        dv.setFloat32(xOff + i * 8, x[2 * i] as number, true);
        dv.setFloat32(xOff + i * 8 + 4, x[2 * i + 1] as number, true);
        dv.setFloat32(csOff + i * 8, cs[2 * i] as number, true);
        dv.setFloat32(csOff + i * 8 + 4, cs[2 * i + 1] as number, true);
      }
      assert.equal(fn(xOff, csOff, outOff, nPairs), 0);
      for (let i = 0; i < nPairs; i++) {
        const x0 = x[2 * i] as number;
        const x1 = x[2 * i + 1] as number;
        const c = cs[2 * i] as number;
        const s = cs[2 * i + 1] as number;
        const exp0 = f2u(Math.fround(Math.fround(x0 * c) - Math.fround(x1 * s)));
        const exp1 = f2u(Math.fround(Math.fround(x0 * s) + Math.fround(x1 * c)));
        const got0 = dv.getUint32(outOff + i * 8, true);
        const got1 = dv.getUint32(outOff + i * 8 + 4, true);
        assert.equal(got0, exp0, `rope nPairs=${nPairs} i=${i} y0 mismatch`);
        assert.equal(got1, exp1, `rope nPairs=${nPairs} i=${i} y1 mismatch`);
        const normIn = x0 * x0 + x1 * x1;
        const normOut = u2f(got0) ** 2 + u2f(got1) ** 2;
        assert.ok(Math.abs(normIn - normOut) <= 1e-4 * (1 + normIn), `rope norm drift at i=${i}`);
      }
      for (let j = outOff - 16; j < outOff; j++) assert.equal(mem[j], 0x5a);
      for (let j = outOff + nPairs * 8; j < outOff + nPairs * 8 + 16; j++) assert.equal(mem[j], 0x5a);
    }
  });

  it("matches exact reference and math accuracy for silu_f32 and swiglu_f32 on wasm32", () => {
    const siluInst = instantiateWasm("silu_f32");
    const siluMem = new Uint8Array((siluInst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const siluDv = new DataView(siluMem.buffer);
    const siluFn = siluInst.exports.silu_f32 as (x: number, out: number, n: number) => number;

    const swigInst = instantiateWasm("swiglu_f32");
    const swigMem = new Uint8Array((swigInst.exports.memory as { buffer: ArrayBuffer }).buffer);
    const swigDv = new DataView(swigMem.buffer);
    const swigFn = swigInst.exports.swiglu_f32 as (g: number, u: number, out: number, n: number) => number;

    let seed = 0x55aa33cc;
    const nextF32 = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return Math.fround(((seed >>> 8) / 8388608.0 - 1.0) * 12.0);
    };

    for (const n of [0, 1, 2, 3, 17, 256, 1024]) {
      const gOff = 0x100;
      const uOff = 0x4100;
      const outOff = 0x8100;
      siluMem.fill(0xa5, outOff - 16, outOff + n * 4 + 16);
      swigMem.fill(0x5a, outOff - 16, outOff + n * 4 + 16);
      const gate = new Float32Array(n);
      const up = new Float32Array(n);
      for (let i = 0; i < n; i++) {
        gate[i] = i === 0 ? 100.0 : i === 1 ? -100.0 : nextF32();
        up[i] = nextF32();
        siluDv.setFloat32(gOff + i * 4, gate[i] as number, true);
        swigDv.setFloat32(gOff + i * 4, gate[i] as number, true);
        swigDv.setFloat32(uOff + i * 4, up[i] as number, true);
      }
      assert.equal(siluFn(gOff, outOff, n), 0);
      assert.equal(swigFn(gOff, uOff, outOff, n), 0);
      for (let i = 0; i < n; i++) {
        const g = gate[i] as number;
        const u = up[i] as number;
        const expSiluU = refSiluBits(f2u(g));
        const expSwigU = f2u(Math.fround(u2f(expSiluU) * u));
        const gotSiluU = siluDv.getUint32(outOff + i * 4, true);
        const gotSwigU = swigDv.getUint32(outOff + i * 4, true);
        assert.equal(gotSiluU, expSiluU, `silu n=${n} i=${i} bit mismatch`);
        assert.equal(gotSwigU, expSwigU, `swiglu n=${n} i=${i} bit mismatch`);
        const refSiluD = g / (1.0 + Math.exp(-g));
        assert.ok(Math.abs(u2f(gotSiluU) - refSiluD) <= 1e-5 * (1 + Math.abs(refSiluD)), `silu accuracy drift at g=${g}`);
      }
      for (let j = outOff - 16; j < outOff; j++) {
        assert.equal(siluMem[j], 0xa5);
        assert.equal(swigMem[j], 0x5a);
      }
      for (let j = outOff + n * 4; j < outOff + n * 4 + 16; j++) {
        assert.equal(siluMem[j], 0xa5);
        assert.equal(swigMem[j], 0x5a);
      }
    }
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-llm-p4-tamper-"));
    try {
      const dst = join(tmp, "swiglu_f32@0.0.0");
      cpSync(join(ROOT, "catalog", "llm", "swiglu_f32@0.0.0"), dst, { recursive: true });
      const specPath = join(dst, "wasm32", "spec.json");
      writeFileSync(specPath, readFileSync(specPath, "utf8") + "\n ");
      const res = runZero(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(res.status, 0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 9 bundles live with Z3 when available", { skip: !z3Available() }, () => {
    const tmp = mkdtempSync(join(tmpdir(), "zl-llm-p4-prove-"));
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
