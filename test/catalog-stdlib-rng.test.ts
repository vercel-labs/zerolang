import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule } from "../src/wasm/interp/decode.ts";
import { callExport, instantiateModule } from "../src/wasm/interp/engine.ts";
import { VAL_I32, VAL_I64, type WasmValue } from "../src/wasm/interp/types.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { ROOT } from "./harness.ts";

const ALL_INT_RNG_ROUTINES = [
  "lcg64_mmix",
  "pcg32_next",
  "pcg32_setseq",
  "splitmix64",
  "splitmix64_mix",
  "uniform_lemire_hi32",
  "uniform_lemire_lo32",
  "xoroshiro128plus_next",
  "xorshift32_next",
  "xorshift64_next",
  "xorshift64star",
  "xoshiro256pp_next",
  "xoshiro256ss_next",
] as const;

const NEW_RNG_ROUTINES = [
  "pcg32_setseq",
  "splitmix64_mix",
  "uniform_lemire_hi32",
  "uniform_lemire_lo32",
  "xorshift64_next",
  "xoshiro256ss_next",
] as const;

function i32Val(v: number): WasmValue {
  return { tag: VAL_I32, a: v >>> 0, b: 0, c: 0, d: 0 };
}

function i64Val(v: bigint): WasmValue {
  const u = BigInt.asUintN(64, v);
  return { tag: VAL_I64, a: Number(u & 0xffffffffn), b: Number((u >> 32n) & 0xffffffffn), c: 0, d: 0 };
}

function readI64(v: WasmValue): bigint {
  return BigInt(v.a >>> 0) | (BigInt(v.b >>> 0) << 32n);
}

test("all 13 integer rng routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_INT_RNG_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "rng", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 6 new native rng routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_RNG_ROUTINES) {
    assert.equal(qualIds.has(`rng/${name}`), true, `rng/${name} must be qualified`);
    assert.equal(qualIds.has(`rng-arm64/${name}`), true, `rng-arm64/${name} must be qualified`);
  }
});

test("wasm32 pcg32_setseq + pcg32_next + uniform_lemire_hi32 compose deterministically", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "rng", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const setseq = loadInst("pcg32_setseq");
  const next = loadInst("pcg32_next");
  const lemire = loadInst("uniform_lemire_hi32");

  const sRes = callExport(setseq, "pcg32_setseq", [i32Val(32), i64Val(42n), i64Val(54n)]);
  assert.equal(sRes.status === "returned" && readI64(sRes.values[0]!) === 0n, true);
  next.memories[0]!.bytes.set(setseq.memories[0]!.bytes.subarray(32, 48), 32);

  for (let i = 0; i < 4; i++) {
    const nRes = callExport(next, "pcg32_next", [i32Val(32)]);
    assert.equal(nRes.status, "returned");
    if (nRes.status !== "returned") return;
    const u32 = readI64(nRes.values[0]!);
    const bRes = callExport(lemire, "uniform_lemire_hi32", [i64Val(u32), i64Val(100n)]);
    assert.equal(bRes.status, "returned");
    if (bRes.status !== "returned") return;
    const bounded = readI64(bRes.values[0]!);
    assert.equal(bounded < 100n, true);
  }
});
