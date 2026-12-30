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

const ALL_VARINT_ROUTINES = [
  "leb128_is_last",
  "leb128_u32_decode",
  "leb128_u32_encode",
  "leb128_u32_peek_len",
  "quic_varint_len",
  "quic_varint_peek_len",
  "sleb128_i32_len",
  "sleb128_i64_len",
  "u32_leb128_len",
  "u64_leb128_len",
  "zigzag_decode_u32",
  "zigzag_decode_u64",
  "zigzag_encode_i32",
  "zigzag_encode_i64",
] as const;

const NEW_VARINT_ROUTINES = [
  "leb128_u32_decode",
  "leb128_u32_encode",
  "quic_varint_len",
  "quic_varint_peek_len",
  "sleb128_i32_len",
  "sleb128_i64_len",
  "zigzag_decode_u64",
  "zigzag_encode_i64",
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

test("all 14 varint routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_VARINT_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "varint", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 8 new native varint routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_VARINT_ROUTINES) {
    assert.equal(qualIds.has(`varint/${name}`), true, `varint/${name} must be qualified`);
    assert.equal(qualIds.has(`varint-arm64/${name}`), true, `varint-arm64/${name} must be qualified`);
  }
});

test("wasm32 leb128_u32_encode + leb128_u32_peek_len + leb128_u32_decode round-trip cleanly", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "varint", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const enc = loadInst("leb128_u32_encode");
  const peek = loadInst("leb128_u32_peek_len");
  const dec = loadInst("leb128_u32_decode");

  for (const v of [0n, 1n, 127n, 128n, 300n, 624485n, 0x0fffffffn, 0xffffffffn]) {
    const eRes = callExport(enc, "leb128_u32_encode", [i32Val(32), i64Val(v)]);
    assert.equal(eRes.status, "returned");
    if (eRes.status !== "returned") return;
    const written = readI64(eRes.values[0]!);
    peek.memories[0]!.bytes.set(enc.memories[0]!.bytes.subarray(32, 37), 32);
    dec.memories[0]!.bytes.set(enc.memories[0]!.bytes.subarray(32, 37), 32);
    const pRes = callExport(peek, "leb128_u32_peek_len", [i32Val(32), i64Val(written)]);
    assert.equal(pRes.status === "returned" && readI64(pRes.values[0]!) === written, true);
    const dRes = callExport(dec, "leb128_u32_decode", [i32Val(32), i64Val(written)]);
    assert.equal(dRes.status === "returned" && readI64(dRes.values[0]!) === v, true);
  }
});
