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

const ALL_BUF_ROUTINES = [
  "bitset_clear",
  "bitset_first_set",
  "bitset_popcount",
  "bitset_set",
  "bitset_test",
  "bitset_toggle",
  "deque_u64_init",
  "deque_u64_is_empty",
  "deque_u64_is_full",
  "deque_u64_len",
  "deque_u64_pop_back",
  "deque_u64_pop_front",
  "deque_u64_push_back",
  "deque_u64_push_front",
  "heap_u64_sift_down",
  "heap_u64_sift_up",
  "htab_u64_count",
  "htab_u64_delete",
  "htab_u64_find",
  "htab_u64_init",
  "htab_u64_insert_slot",
  "u64_all_zero",
  "u64_count_eq",
  "u64_fill",
  "u64_index_of",
  "u64_max",
  "u64_total",
] as const;

const NEW_BUF_ROUTINES = [
  "bitset_toggle",
  "deque_u64_is_empty",
  "deque_u64_is_full",
  "deque_u64_len",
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

test("all 27 buf routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_BUF_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "buf", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native buf routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_BUF_ROUTINES) {
    assert.equal(qualIds.has(`buf/${name}`), true, `buf/${name} must be qualified`);
    assert.equal(qualIds.has(`buf-arm64/${name}`), true, `buf-arm64/${name} must be qualified`);
  }
});

test("wasm32 deque lifecycle init + push_front + push_back + len + is_full + pop_front composes cleanly", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "buf", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const init = loadInst("deque_u64_init");
  const isEmpty = loadInst("deque_u64_is_empty");
  const pushBack = loadInst("deque_u64_push_back");
  const pushFront = loadInst("deque_u64_push_front");
  const isFull = loadInst("deque_u64_is_full");
  const popFront = loadInst("deque_u64_pop_front");

  assert.equal(readI64((callExport(init, "deque_u64_init", [i32Val(32), i64Val(2n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);
  isEmpty.memories[0]!.bytes.set(init.memories[0]!.bytes.subarray(32, 56), 32);
  assert.equal(readI64((callExport(isEmpty, "deque_u64_is_empty", [i32Val(32), i64Val(2n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);

  pushBack.memories[0]!.bytes.set(init.memories[0]!.bytes.subarray(32, 56), 32);
  assert.equal(readI64((callExport(pushBack, "deque_u64_push_back", [i32Val(32), i32Val(128), i64Val(2n), i64Val(11n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);

  pushFront.memories[0]!.bytes.set(pushBack.memories[0]!.bytes.subarray(32, 160), 32);
  assert.equal(readI64((callExport(pushFront, "deque_u64_push_front", [i32Val(32), i32Val(128), i64Val(2n), i64Val(22n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);

  isFull.memories[0]!.bytes.set(pushFront.memories[0]!.bytes.subarray(32, 56), 32);
  assert.equal(readI64((callExport(isFull, "deque_u64_is_full", [i32Val(32), i64Val(2n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);

  popFront.memories[0]!.bytes.set(pushFront.memories[0]!.bytes.subarray(32, 160), 32);
  assert.equal(readI64((callExport(popFront, "deque_u64_pop_front", [i32Val(32), i32Val(128), i64Val(2n), i32Val(256)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0n);
  const dv = new DataView(popFront.memories[0]!.bytes.buffer);
  assert.equal(dv.getBigUint64(256, true), 22n);
});
