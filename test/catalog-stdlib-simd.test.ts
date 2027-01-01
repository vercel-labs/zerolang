import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const ROUTINES = [
  "xor16",
  "and16",
  "or16",
  "andnot16",
  "add_u16x8",
  "sub_u16x8",
  "add_u32x4",
  "sub_u32x4",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}
interface WasmApi {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  const cmd = zeroBin ? zeroBin : process.execPath;
  const cmdArgs = zeroBin ? args : [join(ROOT, "src/cli.ts"), ...args];
  const res = spawnSync(cmd, cmdArgs, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

function instantiateWasm(routine: (typeof ROUTINES)[number]): WasmInstanceLike {
  const hex = readFileSync(join(ROOT, "catalog", "simd", `${routine}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `failed to parse wasm32 hex for ${routine}`);
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  return new wasm.Instance(new wasm.Module(new Uint8Array(parsed.bytes)));
}

describe("catalog/simd stdlib area (Area 34: 128-bit SSE2 / NEON / Wasm SIMD128 vector kernels)", () => {
  it("validates, verifies, and executes all public cases across x86_64, arm64, and wasm32", () => {
    for (const routine of ROUTINES) {
      const base = join("catalog", "simd", `${routine}@0.0.0`);
      const val = runCli(["catalog", "validate", "--dir", base, "--json"]);
      assert.equal(val.status, 0, `catalog validate failed for ${routine}: ${val.stdout}${val.stderr}`);
      const valJson = JSON.parse(val.stdout) as { ok: boolean };
      assert.equal(valJson.ok, true);

      for (const arch of ARCHES) {
        const ver = runCli(["catalog", "verify", "--dir", join(base, arch), "--json"]);
        assert.equal(ver.status, 0, `catalog verify failed for ${routine}/${arch}: ${ver.stdout}${ver.stderr}`);
        const verJson = JSON.parse(ver.stdout) as {
          ok: boolean;
          cases?: { executed: number; skipped: number; failed: number };
        };
        assert.equal(verJson.ok, true, `catalog verify returned ok=false for ${routine}/${arch}`);
        assert.equal(verJson.cases?.failed ?? 0, 0, `failed cases for ${routine}/${arch}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.ok((verJson.cases?.executed ?? 0) > 0, `expected executed cases for ${routine}/${arch}`);
          assert.equal(verJson.cases?.skipped ?? 0, 0, `expected zero skipped cases for ${routine}/${arch}`);
        }
      }
    }
  });

  it("matches scalar reference across deterministic sweeps, in-place aliasing, and IEEE-754 edge cases", () => {
    let seed = 0x13579bdf;
    const nextU32 = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };

    for (const routine of ["xor16", "and16", "or16", "andnot16"] as const) {
      const inst = instantiateWasm(routine);
      const mem = new Uint8Array((inst.exports.memory as WasmMemoryLike).buffer);
      const fn = inst.exports[routine] as (dst: number, a: number, b: number) => number;
      // OOB guard returns 1 without modifying memory
      mem.fill(0xaa, 0, 64);
      assert.equal(fn(65521, 0, 16), 1);
      assert.equal(mem[0], 0xaa);
      for (let trial = 0; trial < 32; trial++) {
        const aOff = 64, bOff = 96, dstOff = trial % 2 === 0 ? 128 : 64; // test both disjoint and in-place dst==a
        const aCopy = new Uint8Array(16);
        const bCopy = new Uint8Array(16);
        for (let i = 0; i < 16; i++) {
          aCopy[i] = nextU32() & 0xff;
          bCopy[i] = nextU32() & 0xff;
          mem[aOff + i] = aCopy[i]!;
          mem[bOff + i] = bCopy[i]!;
        }
        assert.equal(fn(dstOff, aOff, bOff), 0);
        for (let i = 0; i < 16; i++) {
          const av = aCopy[i]!;
          const bv = bCopy[i]!;
          const exp =
            routine === "xor16" ? av ^ bv
            : routine === "and16" ? av & bv
            : routine === "or16" ? av | bv
            : av & (~bv & 0xff);
          assert.equal(mem[dstOff + i], exp, `${routine} trial ${trial} byte ${i}`);
        }
      }
    }

    for (const routine of ["add_u32x4", "sub_u32x4"] as const) {
      const inst = instantiateWasm(routine);
      const u32 = new Uint32Array((inst.exports.memory as WasmMemoryLike).buffer);
      const fn = inst.exports[routine] as (dst: number, a: number, b: number) => number;
      for (let trial = 0; trial < 32; trial++) {
        const a = [nextU32(), nextU32(), 0xffffffff, 0];
        const b = [nextU32(), nextU32(), 1, 1];
        for (let i = 0; i < 4; i++) {
          u32[16 + i] = a[i]!;
          u32[24 + i] = b[i]!;
        }
        assert.equal(fn(128, 64, 96), 0);
        for (let i = 0; i < 4; i++) {
          const exp = routine === "add_u32x4" ? (a[i]! + b[i]!) >>> 0 : (a[i]! - b[i]!) >>> 0;
          assert.equal(u32[32 + i], exp, `${routine} lane ${i}`);
        }
      }
    }

    for (const routine of ["add_u16x8", "sub_u16x8"] as const) {
      const inst = instantiateWasm(routine);
      const u16 = new Uint16Array((inst.exports.memory as WasmMemoryLike).buffer);
      const fn = inst.exports[routine] as (dst: number, a: number, b: number) => number;
      for (let trial = 0; trial < 32; trial++) {
        const a = [nextU32() & 0xffff, 0xffff, 0x8000, 0, nextU32() & 0xffff, 1234, 65535, 1];
        const b = [nextU32() & 0xffff, 1, 0x8000, 1, nextU32() & 0xffff, 5678, 65535, 1];
        for (let i = 0; i < 8; i++) {
          u16[32 + i] = a[i]!;
          u16[48 + i] = b[i]!;
        }
        assert.equal(fn(128, 64, 96), 0);
        for (let i = 0; i < 8; i++) {
          const exp = routine === "add_u16x8" ? (a[i]! + b[i]!) & 0xffff : (a[i]! - b[i]!) & 0xffff;
          assert.equal(u16[64 + i], exp, `${routine} lane ${i}`);
        }
      }
    }
  });

  it("qualifies all 8 catalog/simd routines across x86_64 and arm64", () => {
    const qual = qualifyCatalog(join(ROOT, "catalog"));
    assert.equal(qual.ok, true);
    assert.equal(qual.unqualified, 0);
    const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
    for (const routine of ROUTINES) {
      assert.equal(qualIds.has(`simd/${routine}`), true, `simd/${routine} not qualified`);
      assert.equal(qualIds.has(`simd-arm64/${routine}`), true, `simd-arm64/${routine} not qualified`);
    }
  });

  it("rejects tampered bundles", () => {
    const tmp = mkdtempSync(join(tmpdir(), "simd-tamper-"));
    try {
      const dst = join(tmp, "xor16@0.0.0");
      cpSync(join(ROOT, "catalog/simd/xor16@0.0.0"), dst, { recursive: true });
      const hexPath = join(dst, "x86_64/code.hex");
      writeFileSync(hexPath, readFileSync(hexPath, "utf8").replace("66 0f ef c1", "66 0f db c1"));
      const val = runCli(["catalog", "validate", "--dir", dst, "--json"]);
      assert.notEqual(val.status, 0, "tampered bundle must fail catalog validate");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proves all 24 catalog/simd bundles live with Z3 when available", () => {
    const probe = spawnSync("z3", ["--version"], { encoding: "utf8" });
    if (probe.status !== 0) return;
    const tmp = mkdtempSync(join(tmpdir(), "simd-z3-"));
    try {
      for (const routine of ROUTINES) {
        const dir = join(ROOT, "catalog/simd", `${routine}@0.0.0`);
        const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
          arches: Record<string, { contract: unknown }>;
        };
        for (const [arch, tgt] of [
          ["x86_64", "linux-x86_64"],
          ["arm64", "linux-aarch64"],
          ["wasm32", "wasm32"],
        ] as const) {
          const args = [
            "prove",
            "--target",
            tgt,
            "--hex",
            join(dir, arch, "code.hex"),
            "--spec",
            join(dir, arch, "spec.json"),
            "--rlimit",
            "100000000",
            "--timeout-ms",
            "60000",
            "--no-cache",
            "--json",
          ];
          if (arch !== "wasm32") {
            const cf = join(tmp, `${routine}-${arch}-contract.json`);
            writeFileSync(cf, JSON.stringify(manifest.arches[arch]!.contract));
            args.push("--contract", cf);
          } else {
            args.push("--func", routine);
          }
          const res = runCli(args);
          assert.equal(res.status, 0, `prove failed for ${routine}/${arch}: ${res.stdout}${res.stderr}`);
          const j = JSON.parse(res.stdout) as { verdict?: string };
          assert.equal(j.verdict, "PROVED", `expected PROVED for ${routine}/${arch}, got ${String(j.verdict)}`);
        }
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
