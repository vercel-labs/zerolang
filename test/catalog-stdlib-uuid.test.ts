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

const ALL_UUID_ROUTINES = [
  "clock_seq",
  "cmp",
  "eq",
  "fmt_simple",
  "fmt_str",
  "fmt_urn",
  "is_max",
  "is_nil",
  "is_rfc9562",
  "is_valid_simple",
  "is_valid_str",
  "is_valid_urn",
  "node_id",
  "parse",
  "parse_simple",
  "set_v3_bits",
  "set_v4_bits",
  "set_v5_bits",
  "set_v7_bits",
  "set_v8_bits",
  "v7_set_timestamp_ms",
  "v7_stamp",
  "v7_timestamp_ms",
  "variant",
  "version",
  "write_max",
  "write_nil",
] as const;

const NEW_UUID_ROUTINES = [
  "set_v3_bits",
  "set_v5_bits",
  "write_max",
  "write_nil",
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

test("all 27 uuid routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_UUID_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "uuid", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native uuid routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_UUID_ROUTINES) {
    assert.equal(qualIds.has(`uuid/${name}`), true, `uuid/${name} must be qualified`);
    assert.equal(qualIds.has(`uuid-arm64/${name}`), true, `uuid-arm64/${name} must be qualified`);
  }
});

test("wasm32 v7_stamp + fmt_urn + is_valid_urn + parse + eq compose end-to-end", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "uuid", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const stamp = loadInst("v7_stamp");
  const fmtUrn = loadInst("fmt_urn");
  const validUrn = loadInst("is_valid_urn");
  const parse = loadInst("parse");
  const eq = loadInst("eq");

  const seed = Uint8Array.from([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x12, 0x34, 0x56, 0x78]);
  stamp.memories[0]!.bytes.set(seed, 32);
  const stRes = callExport(stamp, "v7_stamp", [i32Val(32), i64Val(0x019412345678n)]);
  assert.equal(stRes.status === "returned" && readI64(stRes.values[0]!) === 0n, true);

  fmtUrn.memories[0]!.bytes.set(stamp.memories[0]!.bytes.subarray(32, 48), 32);
  const fRes = callExport(fmtUrn, "fmt_urn", [i32Val(32), i32Val(64)]);
  assert.equal(fRes.status === "returned" && readI64(fRes.values[0]!) === 45n, true);

  validUrn.memories[0]!.bytes.set(fmtUrn.memories[0]!.bytes.subarray(64, 109), 64);
  const vRes = callExport(validUrn, "is_valid_urn", [i32Val(64), i64Val(45n)]);
  assert.equal(vRes.status === "returned" && readI64(vRes.values[0]!) === 1n, true);

  parse.memories[0]!.bytes.set(fmtUrn.memories[0]!.bytes.subarray(73, 109), 64);
  const pRes = callExport(parse, "parse", [i32Val(64), i32Val(128)]);
  assert.equal(pRes.status === "returned" && readI64(pRes.values[0]!) === 0n, true);

  eq.memories[0]!.bytes.set(stamp.memories[0]!.bytes.subarray(32, 48), 32);
  eq.memories[0]!.bytes.set(parse.memories[0]!.bytes.subarray(128, 144), 64);
  const eRes = callExport(eq, "eq", [i32Val(32), i32Val(64)]);
  assert.equal(eRes.status === "returned" && readI64(eRes.values[0]!) === 1n, true);
});
