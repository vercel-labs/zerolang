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

const ALL_GIT_ROUTINES = [
  "idx_v2_has_magic",
  "index_has_magic",
  "obj_type_kind",
  "pack_entry_has_more",
  "pack_entry_size_lo4",
  "pack_has_magic",
  "pack_is_delta_type",
  "pack_num_objects_be",
  "pack_obj_type_of",
  "pack_obj_type_valid",
] as const;

const NEW_GIT_ROUTINES = [
  "pack_entry_has_more",
  "pack_entry_size_lo4",
  "pack_is_delta_type",
  "pack_num_objects_be",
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

test("all 10 git routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_GIT_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "git", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native git routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_GIT_ROUTINES) {
    assert.equal(qualIds.has(`git/${name}`), true, `git/${name} must be qualified`);
    assert.equal(qualIds.has(`git-arm64/${name}`), true, `git-arm64/${name} must be qualified`);
  }
});

test("wasm32 pack entry header bitfields reconstruct every byte and pack_num_objects_be parses at end-of-page", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "git", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const more = loadInst("pack_entry_has_more");
  const typ = loadInst("pack_obj_type_of");
  const lo4 = loadInst("pack_entry_size_lo4");
  const isDelta = loadInst("pack_is_delta_type");
  const valid = loadInst("pack_obj_type_valid");
  const numObj = loadInst("pack_num_objects_be");

  for (let b = 0; b < 256; b++) {
    const m = readI64((callExport(more, "pack_entry_has_more", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const t = readI64((callExport(typ, "pack_obj_type_of", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const s = readI64((callExport(lo4, "pack_entry_size_lo4", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    assert.equal((m << 7n) | (t << 4n) | s, BigInt(b));
    const d = readI64((callExport(isDelta, "pack_is_delta_type", [i64Val(t)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const v = readI64((callExport(valid, "pack_obj_type_valid", [i64Val(t)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    if (d === 1n) assert.equal(v, 1n);
  }
  const hdr = Buffer.from("5041434b000000020001e240", "hex"); // PACK v2, 123456 objects
  numObj.memories[0]!.bytes.set(hdr, 65524);
  assert.equal(readI64((callExport(numObj, "pack_num_objects_be", [i32Val(65524), i64Val(12n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 123456n);
});
