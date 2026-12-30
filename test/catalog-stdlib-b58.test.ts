import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule } from "../src/wasm/interp/decode.ts";
import { callExport, instantiateModule } from "../src/wasm/interp/engine.ts";
import { VAL_I64, type WasmValue } from "../src/wasm/interp/types.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { ROOT } from "./harness.ts";

const ALL_B58_ROUTINES = [
  "base58_max_encoded_len",
  "bech32_is_char",
  "bech32_is_hrp_char",
  "bech32_is_valid_sep_pos",
  "bech32_polymod_step",
  "decode_char",
  "encode_char",
  "is_char",
  "is_valid",
  "leading_ones",
] as const;

const NEW_B58_ROUTINES = [
  "base58_max_encoded_len",
  "bech32_is_hrp_char",
  "bech32_is_valid_sep_pos",
  "bech32_polymod_step",
] as const;

function i64Val(v: bigint): WasmValue {
  const u = BigInt.asUintN(64, v);
  return { tag: VAL_I64, a: Number(u & 0xffffffffn), b: Number((u >> 32n) & 0xffffffffn), c: 0, d: 0 };
}

function readI64(v: WasmValue): bigint {
  return BigInt(v.a >>> 0) | (BigInt(v.b >>> 0) << 32n);
}

test("all 10 b58 routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_B58_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "b58", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native b58 routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_B58_ROUTINES) {
    assert.equal(qualIds.has(`b58/${name}`), true, `b58/${name} must be qualified`);
    assert.equal(qualIds.has(`b58-arm64/${name}`), true, `b58-arm64/${name} must be qualified`);
  }
});

test("wasm32 encode_char/decode_char round-trip all 58 digits and bech32_polymod_step verifies BIP-173 'a12uel5l'", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "b58", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const enc = loadInst("encode_char");
  const dec = loadInst("decode_char");
  const poly = loadInst("bech32_polymod_step");

  for (let i = 0n; i < 58n; i++) {
    const c = readI64((callExport(enc, "encode_char", [i64Val(i)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const d = readI64((callExport(dec, "decode_char", [i64Val(c)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    assert.equal(d, i);
  }

  // BIP-173 test vector: "a12uel5l" -> hrp="a" (0x61 -> hi=3, 0, lo=1), data="2uel5l" -> [10,28,25,31,20,31]? Wait: "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
  const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const vals = [3n, 0n, 1n, ...Array.from("2uel5l", (ch) => BigInt(charset.indexOf(ch)))];
  let chk = 1n;
  for (const v of vals) {
    chk = readI64((callExport(poly, "bech32_polymod_step", [i64Val(chk), i64Val(v)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
  }
  assert.equal(chk, 1n);
});
