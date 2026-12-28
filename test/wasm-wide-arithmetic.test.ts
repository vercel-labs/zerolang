/**
 * Tests for the opt-in WebAssembly Wide Arithmetic proposal (`--wasm-features wide-arithmetic`):
 * `0xfc 0x13` (`i64.add128`), `0xfc 0x14` (`i64.sub128`), `0xfc 0x15` (`i64.mul_wide_s`),
 * and `0xfc 0x16` (`i64.mul_wide_u`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  crossCheckWasmModule,
  decodeWasmModule,
  decodeWasmModuleWithOracle,
  parseWasmFeaturesArg,
  requiredWasmFeatureForOpcode,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import {
  callExport,
  decodeWasmModule as decodeInterpModule,
  i64Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

const WIDE_FEAT = { tailCall: false, relaxedSimd: false, wideArithmetic: true } as const;

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const arr: number[] = [];
  for (let i = 0; i < b.length; i++) arr.push(b[i] as number);
  return [...uleb(arr.length), ...arr];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(body: readonly number[]): number[] {
  const payload: number[] = [0x00, ...body, 0x0b];
  return [...uleb(payload.length), ...payload];
}

function wasm(...sections: (readonly number[])[]): Uint8Array {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return new Uint8Array(out);
}

const I64 = 0x7e;
const I32 = 0x7f;

function buildWideModule(): Uint8Array {
  return wasm(
    sec(1, [
      2,
      ...funcType([I64, I64, I64, I64], [I64, I64]), // type 0
      ...funcType([I64, I64], [I64, I64]),           // type 1
    ]),
    sec(3, [4, 0, 0, 1, 1]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [
      4,
      ...str("add128"), 0x00, 0,
      ...str("sub128"), 0x00, 1,
      ...str("mul_wide_s"), 0x00, 2,
      ...str("mul_wide_u"), 0x00, 3,
    ]),
    sec(10, [
      4,
      ...codeBody([0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0xfc, 0x13]),
      ...codeBody([0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0xfc, 0x14]),
      ...codeBody([0x20, 0x00, 0x20, 0x01, 0xfc, 0x15]),
      ...codeBody([0x20, 0x00, 0x20, 0x01, 0xfc, 0x16]),
    ]),
  );
}

function u64ToLimbs(v: bigint): [number, number] {
  const m = BigInt.asUintN(64, v);
  return [Number(m & 0xffffffffn), Number((m >> 32n) & 0xffffffffn)];
}

function limbsToU64(lo: number, hi: number): bigint {
  return (BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0);
}

function toI64Arg(v: bigint) {
  const [lo, hi] = u64ToLimbs(v);
  return i64Val(lo, hi);
}

test("wide-arithmetic feature flag parses cleanly and rejects duplicates/unknowns", () => {
  const ok = parseWasmFeaturesArg("wide-arithmetic");
  assert.equal(ok.ok, true);
  if (ok.ok) assert.equal(ok.features.wideArithmetic, true);

  const combo = parseWasmFeaturesArg("tail-call,relaxed-simd,wide-arithmetic");
  assert.equal(combo.ok, true);
  if (combo.ok) {
    assert.equal(combo.features.tailCall, true);
    assert.equal(combo.features.relaxedSimd, true);
    assert.equal(combo.features.wideArithmetic, true);
  }

  assert.equal(parseWasmFeaturesArg("wide-arithmetic,wide-arithmetic").ok, false);
  for (let sub = 0x13; sub <= 0x16; sub++) {
    assert.equal(requiredWasmFeatureForOpcode(0xfc, sub), "wide-arithmetic");
  }
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 0x12), null);
  assert.equal(requiredWasmFeatureForOpcode(0xfc, 0x17), null);
});

test("wide-arithmetic opcodes fail closed by default and pass dual-decoder + validator + verifier when enabled", () => {
  const modBytes = buildWideModule();
  const arr = Array.from(modBytes);

  // Refused without feature flag across all layers.
  assert.equal(decodeWasmModule(arr).ok, false);
  assert.equal(decodeWasmModuleWithOracle(arr).ok, false);
  assert.equal(validateWasmModuleBytes(arr).ok, false);
  assert.equal(verifyWasmModuleLeaf(arr).ok, false);

  // Accepted when opted in, with zero dual-decoder disagreements.
  const dec = decodeWasmModule(arr, { features: WIDE_FEAT });
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (dec.ok) {
    const xcheck = crossCheckWasmModule(arr, dec.module, { features: WIDE_FEAT });
    assert.equal(xcheck.ok, true, xcheck.ok ? "" : xcheck.message);
  }
  const val = validateWasmModuleBytes(arr, { features: WIDE_FEAT });
  assert.equal(val.ok, true, val.message);
  const ver = verifyWasmModuleLeaf(arr, { features: WIDE_FEAT });
  assert.equal(ver.ok, true, ver.message);

  // Negative type-check: i64.add128 given (i32, i64, i64, i64) fails closed even with feature enabled.
  const badTypeMod = wasm(
    sec(1, [1, ...funcType([I32, I64, I64, I64], [I64, I64])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...str("bad"), 0x00, 0]),
    sec(10, [1, ...codeBody([0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0xfc, 0x13])]),
  );
  assert.equal(validateWasmModuleBytes(Array.from(badTypeMod), { features: WIDE_FEAT }).ok, false);
  assert.equal(verifyWasmModuleLeaf(Array.from(badTypeMod), { features: WIDE_FEAT }).ok, false);

  // Negative arity-check: i64.mul_wide_u returning only 1 result fails closed.
  const badResMod = wasm(
    sec(1, [1, ...funcType([I64, I64], [I64])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...str("bad"), 0x00, 0]),
    sec(10, [1, ...codeBody([0x20, 0x00, 0x20, 0x01, 0xfc, 0x16])]),
  );
  assert.equal(validateWasmModuleBytes(Array.from(badResMod), { features: WIDE_FEAT }).ok, false);
});

test("wide-arithmetic executes exact 128-bit add, sub, signed/unsigned mul_wide against BigInt oracle", () => {
  const modBytes = buildWideModule();
  const dec = decodeInterpModule(modBytes, { features: WIDE_FEAT });
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  // Interpreter instantiation refuses without feature flag.
  assert.equal(instantiateModule(dec.module).ok, false);

  const instRes = instantiateModule(dec.module, { limits: {}, imports: null, hooks: null, features: WIDE_FEAT });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;
  const inst = instRes.instance;

  const U64_MAX = 0xffffffffffffffffn;
  const U128_MASK = (1n << 128n) - 1n;
  const I64_MIN = -(1n << 63n);
  const I64_MAX = (1n << 63n) - 1n;

  const pairCases: readonly (readonly [bigint, bigint, bigint, bigint])[] = [
    [0n, 0n, 0n, 0n],
    [U64_MAX, 0n, 1n, 0n],
    [U64_MAX, U64_MAX, 1n, 0n],
    [0n, 0n, 1n, 0n],
    [0x123456789abcdef0n, 0xfedcba9876543210n, 0x0fedcba987654321n, 0x0123456789abcdefn],
    [0x8000000000000000n, 0x7fffffffffffffffn, 0x8000000000000000n, 0x0000000000000001n],
  ];

  for (const [aLo, aHi, bLo, bHi] of pairCases) {
    const a = (aHi << 64n) | aLo;
    const b = (bHi << 64n) | bLo;

    const wantAdd = (a + b) & U128_MASK;
    const addRes = callExport(inst, "add128", [toI64Arg(aLo), toI64Arg(aHi), toI64Arg(bLo), toI64Arg(bHi)]);
    assert.equal(addRes.status, "returned");
    if (addRes.status === "returned") {
      const got = (limbsToU64(addRes.values[1]!.a, addRes.values[1]!.b) << 64n) | limbsToU64(addRes.values[0]!.a, addRes.values[0]!.b);
      assert.equal(got, wantAdd, `add128(${a}, ${b})`);
    }

    const wantSub = (a - b) & U128_MASK;
    const subRes = callExport(inst, "sub128", [toI64Arg(aLo), toI64Arg(aHi), toI64Arg(bLo), toI64Arg(bHi)]);
    assert.equal(subRes.status, "returned");
    if (subRes.status === "returned") {
      const got = (limbsToU64(subRes.values[1]!.a, subRes.values[1]!.b) << 64n) | limbsToU64(subRes.values[0]!.a, subRes.values[0]!.b);
      assert.equal(got, wantSub, `sub128(${a}, ${b})`);
    }
  }

  const mulCases: readonly (readonly [bigint, bigint])[] = [
    [0n, 0n],
    [1n, U64_MAX],
    [U64_MAX, 2n],
    [U64_MAX, U64_MAX],
    [BigInt.asUintN(64, I64_MIN), BigInt.asUintN(64, I64_MIN)],
    [BigInt.asUintN(64, I64_MIN), BigInt.asUintN(64, -1n)],
    [BigInt.asUintN(64, I64_MIN), 1n],
    [BigInt.asUintN(64, I64_MAX), BigInt.asUintN(64, I64_MIN)],
    [BigInt.asUintN(64, I64_MAX), BigInt.asUintN(64, I64_MAX)],
    [BigInt.asUintN(64, -1n), BigInt.asUintN(64, -1n)],
    [0xffffffff0000ffffn, 0xffff0000ffffffffn],
    [0x0123456789abcdefn, 0xfedcba9876543210n],
  ];

  for (const [aU, bU] of mulCases) {
    const wantU = (aU * bU) & U128_MASK;
    const uRes = callExport(inst, "mul_wide_u", [toI64Arg(aU), toI64Arg(bU)]);
    assert.equal(uRes.status, "returned");
    if (uRes.status === "returned") {
      const gotU = (limbsToU64(uRes.values[1]!.a, uRes.values[1]!.b) << 64n) | limbsToU64(uRes.values[0]!.a, uRes.values[0]!.b);
      assert.equal(gotU, wantU, `mul_wide_u(${aU.toString(16)}, ${bU.toString(16)})`);
    }

    const aS = BigInt.asIntN(64, aU);
    const bS = BigInt.asIntN(64, bU);
    const wantS = BigInt.asUintN(128, aS * bS);
    const sRes = callExport(inst, "mul_wide_s", [toI64Arg(aU), toI64Arg(bU)]);
    assert.equal(sRes.status, "returned");
    if (sRes.status === "returned") {
      const gotS = (limbsToU64(sRes.values[1]!.a, sRes.values[1]!.b) << 64n) | limbsToU64(sRes.values[0]!.a, sRes.values[0]!.b);
      assert.equal(gotS, wantS, `mul_wide_s(${aS}, ${bS})`);
    }
  }

  // CLI end-to-end check (refused without flag, accepted with --wasm-features wide-arithmetic).
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wide-arith-"));
  try {
    const wasmPath = join(dir, "wide.wasm");
    writeFileSync(wasmPath, modBytes);
    assert.notEqual(runCli(["validate-wasm", "--wasm", wasmPath, "--json"]).status, 0);
    assert.equal(runCli(["validate-wasm", "--wasm", wasmPath, "--wasm-features", "wide-arithmetic", "--json"]).status, 0);
    assert.equal(runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--wasm-features", "wide-arithmetic", "--json"]).status, 0);
    const tr = runCli([
      "trace", "--wasm", wasmPath,
      "--wasm-features", "wide-arithmetic",
      "--invoke", "mul_wide_u",
      "--arg", "i64:0xffffffffffffffff",
      "--arg", "i64:0xffffffffffffffff",
      "--json",
    ]);
    assert.equal(tr.status, 0, tr.stdout + tr.stderr);
    const rep = JSON.parse(tr.stdout) as { ok: boolean; values: { hex: string }[] };
    assert.equal(rep.ok, true);
    assert.equal(rep.values[0]?.hex, "0x0000000000000001");
    assert.equal(rep.values[1]?.hex, "0xfffffffffffffffe");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
