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

const ALL_KSUID_ROUTINES = [
  "cmp",
  "eq",
  "is_max",
  "is_nil",
  "is_valid_base62",
  "set_timestamp_unix",
  "timestamp_raw",
  "timestamp_unix",
  "write_max",
  "write_nil",
] as const;

const NEW_KSUID_ROUTINES = [
  "is_max",
  "timestamp_raw",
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

test("all 10 ksuid routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_KSUID_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "ksuid", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native ksuid routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_KSUID_ROUTINES) {
    assert.equal(qualIds.has(`ksuid/${name}`), true, `ksuid/${name} must be qualified`);
    assert.equal(qualIds.has(`ksuid-arm64/${name}`), true, `ksuid-arm64/${name} must be qualified`);
  }
});

test("wasm32 write_nil + set_timestamp_unix + timestamp_unix + timestamp_raw + cmp compose cleanly", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "ksuid", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const wNil = loadInst("write_nil");
  const wMax = loadInst("write_max");
  const setTs = loadInst("set_timestamp_unix");
  const getTs = loadInst("timestamp_unix");
  const getRaw = loadInst("timestamp_raw");
  const cmp = loadInst("cmp");

  assert.equal(readI64((callExport(wNil, "write_nil", [i32Val(32)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);
  setTs.memories[0]!.bytes.set(wNil.memories[0]!.bytes.subarray(32, 52), 32);
  assert.equal(readI64((callExport(setTs, "set_timestamp_unix", [i32Val(32), i64Val(1700000000n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);

  getTs.memories[0]!.bytes.set(setTs.memories[0]!.bytes.subarray(32, 52), 32);
  assert.equal(readI64((callExport(getTs, "timestamp_unix", [i32Val(32)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1700000000n);

  getRaw.memories[0]!.bytes.set(setTs.memories[0]!.bytes.subarray(32, 52), 32);
  assert.equal(readI64((callExport(getRaw, "timestamp_raw", [i32Val(32)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 300000000n);

  assert.equal(readI64((callExport(wMax, "write_max", [i32Val(64)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);
  cmp.memories[0]!.bytes.set(setTs.memories[0]!.bytes.subarray(32, 52), 32);
  cmp.memories[0]!.bytes.set(wMax.memories[0]!.bytes.subarray(64, 84), 64);
  assert.equal(BigInt.asIntN(64, readI64((callExport(cmp, "cmp", [i32Val(32), i32Val(64)]) as { status: "returned"; values: WasmValue[] }).values[0]!)), -1n);
});
