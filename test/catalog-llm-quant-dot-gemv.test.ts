import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const LLM_QUANT_ROUTINES = [
  "dot_q8_0_q8_0",
  "dot_q4_0_q8_0",
  "gemv_q8_0_q8_0",
  "gemv_q4_0_q8_0",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function f16ToF32Ref(h: number): number {
  const sign = (h & 0x8000) << 16;
  const exp = (h >>> 10) & 0x1f;
  const mant = h & 0x03ff;
  const buf = new ArrayBuffer(4);
  const dv = new DataView(buf);
  if (exp === 0) {
    if (mant === 0) {
      dv.setUint32(0, sign >>> 0, true);
      return dv.getFloat32(0, true);
    }
    const v = mant * Math.pow(2, -24);
    return Math.fround(sign !== 0 ? -v : v);
  }
  const f32Exp = exp === 31 ? 255 : exp + 112;
  dv.setUint32(0, (sign | (f32Exp << 23) | (mant << 13)) >>> 0, true);
  return dv.getFloat32(0, true);
}

function f32ToBits(v: number): number {
  const buf = new ArrayBuffer(4);
  const dv = new DataView(buf);
  dv.setFloat32(0, Math.fround(v), true);
  return dv.getUint32(0, true);
}

type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => { exports: Record<string, unknown> };
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

function instantiateWasm(name: (typeof LLM_QUANT_ROUTINES)[number]): {
  mem: Uint8Array;
  dv: DataView;
  fn: (...args: number[]) => number;
} {
  const hexPath = join("catalog", "llm", `${name}@0.0.0`, "wasm32", "code.hex");
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
  assert.equal(parsed.ok, true, `${hexPath} must parse`);
  const mod = new WASM_API.Module(new Uint8Array(parsed.bytes));
  const inst = new WASM_API.Instance(mod);
  const memory = inst.exports["memory"] as { buffer: ArrayBuffer };
  const fn = inst.exports[name] as (...args: number[]) => number;
  return { mem: new Uint8Array(memory.buffer), dv: new DataView(memory.buffer), fn };
}

test("all 4 quantized LLM dot/GEMV routines validate and verify across x86_64, arm64, and wasm32", () => {
  for (const name of LLM_QUANT_ROUTINES) {
    const rootVal = validateBundleDir(join("catalog", "llm", `${name}@0.0.0`));
    assert.equal(rootVal.ok, true, `llm/${name} root validate failed: ${rootVal.ok ? "" : JSON.stringify(rootVal.errors)}`);
    for (const arch of ARCHES) {
      const dir = join("catalog", "llm", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `llm/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `llm/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 quantized LLM native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of LLM_QUANT_ROUTINES) {
    assert.equal(qualIds.has(`llm/${name}`), true, `llm/${name} must be qualified`);
    assert.equal(qualIds.has(`llm-arm64/${name}`), true, `llm-arm64/${name} must be qualified`);
  }
});

test("dot_q8_0_q8_0 wasm32 matches IEEE-754 binary16 decode across all 65,536 half-precision scales", () => {
  const { mem, dv, fn } = instantiateWasm("dot_q8_0_q8_0");
  mem.fill(0);
  // x block at offset 64: d = 1.0h (0x3c00), qs[0] = 1, qs[1..31] = 0
  dv.setUint16(64, 0x3c00, true);
  mem[64 + 2] = 1;
  // w block at offset 0: qs[0] = 1, qs[1..31] = 0; sweep all 65,536 u16 values for w.d
  mem[2] = 1;
  for (let h = 0; h < 65536; h++) {
    dv.setUint16(0, h, true);
    const got = fn(0, 64, 1) >>> 0;
    const expected = f16ToF32Ref(h);
    const expectedBits = f32ToBits(Math.fround(0.0 + Math.fround(Math.fround(expected * 1.0) * 1.0)));
    if (Number.isNaN(expected)) {
      // Any quiet/signaling NaN satisfies exponent == 0xff && mantissa != 0
      assert.equal((got & 0x7f800000) === 0x7f800000 && (got & 0x007fffff) !== 0, true, `h=0x${h.toString(16)} must produce NaN`);
    } else {
      assert.equal(got, expectedBits, `f16 decode mismatch at h=0x${h.toString(16)}: got 0x${got.toString(16)} expected 0x${expectedBits.toString(16)}`);
    }
  }
});

test("all 4 quantized LLM wasm32 kernels match GGML f32 reference across randomized multi-block inputs and out-of-range guards", () => {
  let seed = 0x13579bdf;
  const nextU32 = (): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  const randFiniteF16 = (): number => {
    const sign = (nextU32() & 1) << 15;
    const exp = nextU32() % 23; // 0..22 (subnormals, zeros, and normals without overflow)
    const mant = nextU32() & 0x3ff;
    return sign | (exp << 10) | mant;
  };

  // 1. dot_q8_0_q8_0
  {
    const { mem, dv, fn } = instantiateWasm("dot_q8_0_q8_0");
    assert.equal(fn(0, 0, 121) >>> 0, 0, "nb > 120 must return 0");
    for (let trial = 0; trial < 20; trial++) {
      const nb = (trial % 6) + 1;
      let acc = Math.fround(0);
      for (let b = 0; b < nb; b++) {
        const wd = randFiniteF16();
        const xd = randFiniteF16();
        dv.setUint16(b * 34, wd, true);
        dv.setUint16(4096 + b * 34, xd, true);
        let isum = 0;
        for (let j = 0; j < 32; j++) {
          const wq = ((nextU32() & 0xff) << 24) >> 24;
          const xq = ((nextU32() & 0xff) << 24) >> 24;
          mem[b * 34 + 2 + j] = wq & 0xff;
          mem[4096 + b * 34 + 2 + j] = xq & 0xff;
          isum = (isum + Math.imul(wq, xq)) | 0;
        }
        acc = Math.fround(acc + Math.fround(Math.fround(f16ToF32Ref(wd) * f16ToF32Ref(xd)) * Math.fround(isum)));
      }
      assert.equal(fn(0, 4096, nb) >>> 0, f32ToBits(acc), `dot_q8_0_q8_0 trial ${trial}`);
    }
  }

  // 2. dot_q4_0_q8_0 (split-half GGML nibble order)
  {
    const { mem, dv, fn } = instantiateWasm("dot_q4_0_q8_0");
    assert.equal(fn(0, 0, 121) >>> 0, 0, "nb > 120 must return 0");
    for (let trial = 0; trial < 20; trial++) {
      const nb = (trial % 6) + 1;
      let acc = Math.fround(0);
      for (let b = 0; b < nb; b++) {
        const wd = randFiniteF16();
        const xd = randFiniteF16();
        dv.setUint16(b * 18, wd, true);
        dv.setUint16(4096 + b * 34, xd, true);
        let isum = 0;
        for (let k = 0; k < 16; k++) {
          const byte = nextU32() & 0xff;
          const xlo = ((nextU32() & 0xff) << 24) >> 24;
          const xhi = ((nextU32() & 0xff) << 24) >> 24;
          mem[b * 18 + 2 + k] = byte;
          mem[4096 + b * 34 + 2 + k] = xlo & 0xff;
          mem[4096 + b * 34 + 18 + k] = xhi & 0xff;
          isum = (isum + Math.imul((byte & 0x0f) - 8, xlo) + Math.imul((byte >>> 4) - 8, xhi)) | 0;
        }
        acc = Math.fround(acc + Math.fround(Math.fround(f16ToF32Ref(wd) * f16ToF32Ref(xd)) * Math.fround(isum)));
      }
      assert.equal(fn(0, 4096, nb) >>> 0, f32ToBits(acc), `dot_q4_0_q8_0 trial ${trial}`);
    }
  }

  // 3. gemv_q8_0_q8_0 (2-row fused tile)
  {
    const { mem, dv, fn } = instantiateWasm("gemv_q8_0_q8_0");
    assert.equal(fn(0, 0, 8192, 121) >>> 0, 0, "nb > 120 must return 0");
    for (let trial = 0; trial < 15; trial++) {
      const nb = (trial % 5) + 1;
      let acc0 = Math.fround(0);
      let acc1 = Math.fround(0);
      for (let b = 0; b < nb; b++) {
        const w0d = randFiniteF16();
        const w1d = randFiniteF16();
        const xd = randFiniteF16();
        dv.setUint16(b * 68, w0d, true);
        dv.setUint16(b * 68 + 34, w1d, true);
        dv.setUint16(16384 + b * 34, xd, true);
        let isum0 = 0;
        let isum1 = 0;
        for (let j = 0; j < 32; j++) {
          const w0q = ((nextU32() & 0xff) << 24) >> 24;
          const w1q = ((nextU32() & 0xff) << 24) >> 24;
          const xq = ((nextU32() & 0xff) << 24) >> 24;
          mem[b * 68 + 2 + j] = w0q & 0xff;
          mem[b * 68 + 36 + j] = w1q & 0xff;
          mem[16384 + b * 34 + 2 + j] = xq & 0xff;
          isum0 = (isum0 + Math.imul(w0q, xq)) | 0;
          isum1 = (isum1 + Math.imul(w1q, xq)) | 0;
        }
        acc0 = Math.fround(acc0 + Math.fround(Math.fround(f16ToF32Ref(w0d) * f16ToF32Ref(xd)) * Math.fround(isum0)));
        acc1 = Math.fround(acc1 + Math.fround(Math.fround(f16ToF32Ref(w1d) * f16ToF32Ref(xd)) * Math.fround(isum1)));
      }
      assert.equal(fn(0, 16384, 32768, nb) >>> 0, 0);
      assert.equal(dv.getUint32(32768, true), f32ToBits(acc0), `gemv_q8_0_q8_0 row0 trial ${trial}`);
      assert.equal(dv.getUint32(32772, true), f32ToBits(acc1), `gemv_q8_0_q8_0 row1 trial ${trial}`);
    }
  }

  // 4. gemv_q4_0_q8_0 (2-row fused tile)
  {
    const { mem, dv, fn } = instantiateWasm("gemv_q4_0_q8_0");
    assert.equal(fn(0, 0, 8192, 121) >>> 0, 0, "nb > 120 must return 0");
    for (let trial = 0; trial < 15; trial++) {
      const nb = (trial % 5) + 1;
      let acc0 = Math.fround(0);
      let acc1 = Math.fround(0);
      for (let b = 0; b < nb; b++) {
        const w0d = randFiniteF16();
        const w1d = randFiniteF16();
        const xd = randFiniteF16();
        dv.setUint16(b * 36, w0d, true);
        dv.setUint16(b * 36 + 18, w1d, true);
        dv.setUint16(16384 + b * 34, xd, true);
        let isum0 = 0;
        let isum1 = 0;
        for (let k = 0; k < 16; k++) {
          const b0 = nextU32() & 0xff;
          const b1 = nextU32() & 0xff;
          const xlo = ((nextU32() & 0xff) << 24) >> 24;
          const xhi = ((nextU32() & 0xff) << 24) >> 24;
          mem[b * 36 + 2 + k] = b0;
          mem[b * 36 + 20 + k] = b1;
          mem[16384 + b * 34 + 2 + k] = xlo & 0xff;
          mem[16384 + b * 34 + 18 + k] = xhi & 0xff;
          isum0 = (isum0 + Math.imul((b0 & 0x0f) - 8, xlo) + Math.imul((b0 >>> 4) - 8, xhi)) | 0;
          isum1 = (isum1 + Math.imul((b1 & 0x0f) - 8, xlo) + Math.imul((b1 >>> 4) - 8, xhi)) | 0;
        }
        acc0 = Math.fround(acc0 + Math.fround(Math.fround(f16ToF32Ref(w0d) * f16ToF32Ref(xd)) * Math.fround(isum0)));
        acc1 = Math.fround(acc1 + Math.fround(Math.fround(f16ToF32Ref(w1d) * f16ToF32Ref(xd)) * Math.fround(isum1)));
      }
      assert.equal(fn(0, 16384, 32768, nb) >>> 0, 0);
      assert.equal(dv.getUint32(32768, true), f32ToBits(acc0), `gemv_q4_0_q8_0 row0 trial ${trial}`);
      assert.equal(dv.getUint32(32772, true), f32ToBits(acc1), `gemv_q4_0_q8_0 row1 trial ${trial}`);
    }
  }
});

test("tampered catalog/llm code.hex fails closed across x86_64, arm64, and wasm32", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-llm-tamper-"));
  try {
    const copyDir = join(tmp, "gemv_q4_0_q8_0@0.0.0");
    cpSync(join("catalog", "llm", "gemv_q4_0_q8_0@0.0.0"), copyDir, { recursive: true });

    const x64Hex = join(copyDir, "x86_64", "code.hex");
    writeFileSync(x64Hex, readFileSync(x64Hex, "utf8").replace("31 c0", "31 c9"));
    assert.equal(validateBundleDir(join(copyDir, "x86_64")).ok, false, "tampered x86_64 must fail");

    const armHex = join(copyDir, "arm64", "code.hex");
    writeFileSync(armHex, readFileSync(armHex, "utf8").replace("00 00 80 d2", "20 00 80 d2"));
    assert.equal(validateBundleDir(join(copyDir, "arm64")).ok, false, "tampered arm64 must fail");

    const wasmHex = join(copyDir, "wasm32", "code.hex");
    writeFileSync(wasmHex, readFileSync(wasmHex, "utf8").replace("41 00 0b", "41 01 0b"));
    assert.equal(validateBundleDir(join(copyDir, "wasm32")).ok, false, "tampered wasm32 must fail");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

const ZERO_BIN = process.env.ZERO_BIN;
function runZero(args: string[]): { status: number | null; stdout: string; stderr: string } {
  if (ZERO_BIN) {
    return spawnSync(ZERO_BIN, args, { encoding: "utf8" });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8" });
}

test("all 12 quantized LLM dot/GEMV bundles prove live under Z3", (t) => {
  if (!HAS_Z3) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-llm-prove-"));
  try {
    for (const name of LLM_QUANT_ROUTINES) {
      const base = join("catalog", "llm", `${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const res = runZero([
          "prove", "--target", target, "--dir", join(base, arch),
          "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
        ]);
        assert.equal(res.status, 0, `prove ${name}/${arch} exited ${res.status}: ${res.stderr}`);
        const payload = JSON.parse(res.stdout) as { ok?: boolean; verdict?: string };
        assert.equal(payload.ok, true, `prove ${name}/${arch} not ok: ${res.stdout}`);
        assert.equal(payload.verdict, "PROVED", `prove ${name}/${arch} verdict: ${payload.verdict}`);
      }

      const parsed = parseHexInput(readFileSync(join(base, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const res = runZero([
        "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", name,
        "--spec", join(base, "wasm32", "spec.json"), "--hints", join(base, "wasm32", "proof.json"),
        "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
      ]);
      assert.equal(res.status, 0, `prove ${name}/wasm32 exited ${res.status}: ${res.stderr}`);
      const payload = JSON.parse(res.stdout) as { ok?: boolean; verdict?: string };
      assert.equal(payload.ok, true, `prove ${name}/wasm32 not ok: ${res.stdout}`);
      assert.equal(payload.verdict, "PROVED", `prove ${name}/wasm32 verdict: ${payload.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
