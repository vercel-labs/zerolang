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

const ALL_ENDIAN_ROUTINES = [
  "bswap_u16",
  "bswap_u32",
  "bswap_u64",
  "read_i16_be",
  "read_i16_le",
  "read_i24_be",
  "read_i24_le",
  "read_i32_be",
  "read_i32_le",
  "read_u16_be",
  "read_u16_le",
  "read_u24_be",
  "read_u24_le",
  "read_u32_be",
  "read_u32_le",
  "read_u48_be",
  "read_u48_le",
  "read_u64_be",
  "read_u64_le",
  "write_u16_be",
  "write_u16_le",
  "write_u24_be",
  "write_u24_le",
  "write_u32_be",
  "write_u32_le",
  "write_u48_be",
  "write_u48_le",
  "write_u64_be",
  "write_u64_le",
] as const;

const NEW_ENDIAN_ROUTINES = [
  "read_i24_be",
  "read_i24_le",
  "read_u48_be",
  "read_u48_le",
  "write_u48_be",
  "write_u48_le",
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

test("all 29 endian routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_ENDIAN_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "endian", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 6 new native endian routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_ENDIAN_ROUTINES) {
    assert.equal(qualIds.has(`endian/${name}`), true, `endian/${name} must be qualified`);
    assert.equal(qualIds.has(`endian-arm64/${name}`), true, `endian-arm64/${name} must be qualified`);
  }
});

test("wasm32 write_u48_be and read_u48_be round-trip 48-bit values cleanly", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "endian", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const wr = loadInst("write_u48_be");
  const rd = loadInst("read_u48_be");
  const val = 0x0194aabbccddn;
  const wRes = callExport(wr, "write_u48_be", [i32Val(32), i64Val(val)]);
  assert.equal(wRes.status === "returned" && readI64(wRes.values[0]!) === 6n, true);
  rd.memories[0]!.bytes.set(wr.memories[0]!.bytes.subarray(32, 38), 32);
  const rRes = callExport(rd, "read_u48_be", [i32Val(32)]);
  assert.equal(rRes.status === "returned" && readI64(rRes.values[0]!) === val, true);
});
