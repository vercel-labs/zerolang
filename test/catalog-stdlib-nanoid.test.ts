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

const ALL_NANOID_ROUTINES = [
  "alphabet_bits",
  "alphabet_mask",
  "encode_url_bytes",
  "entropy_bits_url",
  "is_hex_lower_char",
  "is_url_char",
  "is_valid_default",
  "is_valid_str",
  "url_char_from_idx",
  "url_idx_from_char",
] as const;

const NEW_NANOID_ROUTINES = [
  "alphabet_bits",
  "entropy_bits_url",
  "is_hex_lower_char",
  "url_idx_from_char",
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

test("all 10 nanoid routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_NANOID_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "nanoid", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native nanoid routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_NANOID_ROUTINES) {
    assert.equal(qualIds.has(`nanoid/${name}`), true, `nanoid/${name} must be qualified`);
    assert.equal(qualIds.has(`nanoid-arm64/${name}`), true, `nanoid-arm64/${name} must be qualified`);
  }
});

test("wasm32 url_char_from_idx/url_idx_from_char round-trip all 64 symbols and alphabet_bits matches alphabet_mask", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "nanoid", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const enc = loadInst("url_char_from_idx");
  const dec = loadInst("url_idx_from_char");
  const isUrl = loadInst("is_url_char");
  const abits = loadInst("alphabet_bits");
  const amask = loadInst("alphabet_mask");
  const encBuf = loadInst("encode_url_bytes");
  const valDef = loadInst("is_valid_default");

  const seen = new Set<bigint>();
  for (let i = 0; i < 64; i++) {
    const ch = readI64((callExport(enc, "url_char_from_idx", [i64Val(BigInt(i))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    seen.add(ch);
    assert.equal(readI64((callExport(isUrl, "is_url_char", [i64Val(ch)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);
    assert.equal(BigInt.asIntN(64, readI64((callExport(dec, "url_idx_from_char", [i64Val(ch)]) as { status: "returned"; values: WasmValue[] }).values[0]!)), BigInt(i));
  }
  assert.equal(seen.size, 64);
  for (let b = 0; b < 256; b++) {
    if (!seen.has(BigInt(b))) {
      assert.equal(BigInt.asIntN(64, readI64((callExport(dec, "url_idx_from_char", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!)), -1n);
    }
  }
  for (let n = 2; n <= 256; n++) {
    const bits = readI64((callExport(abits, "alphabet_bits", [i64Val(BigInt(n))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const mask = readI64((callExport(amask, "alphabet_mask", [i64Val(BigInt(n))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    assert.equal((1n << bits) - 1n, mask, `alpha_len=${n}`);
  }
  // End-of-page 21-byte NanoID encode + validate round-trip (offset 65515..65536).
  const raw = Uint8Array.from({ length: 21 }, (_, i) => (i * 13 + 7) & 0xff);
  encBuf.memories[0]!.bytes.set(raw, 65490);
  assert.equal(readI64((callExport(encBuf, "encode_url_bytes", [i32Val(65490), i32Val(65515), i64Val(21n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);
  valDef.memories[0]!.bytes.set(encBuf.memories[0]!.bytes.subarray(65515, 65536), 65515);
  assert.equal(readI64((callExport(valDef, "is_valid_default", [i32Val(65515), i64Val(21n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);
});
