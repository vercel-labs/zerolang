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

const ALL_ZSTD_ROUTINES = [
  "block_is_last",
  "block_type_valid",
  "bzip2_has_magic",
  "fcs_flag_of",
  "fhd_checksum_flag",
  "fhd_dict_id_bytes",
  "fhd_single_segment",
  "has_magic",
  "is_skippable_magic",
  "xz_has_magic",
] as const;

const NEW_ZSTD_ROUTINES = [
  "block_is_last",
  "fhd_checksum_flag",
  "fhd_dict_id_bytes",
  "fhd_single_segment",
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

test("all 10 zstd routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_ZSTD_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "zstd", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native zstd routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_ZSTD_ROUTINES) {
    assert.equal(qualIds.has(`zstd/${name}`), true, `zstd/${name} must be qualified`);
    assert.equal(qualIds.has(`zstd-arm64/${name}`), true, `zstd-arm64/${name} must be qualified`);
  }
});

test("wasm32 FHD descriptor bitfields and magic detectors work across all 256 bytes and end-of-page offsets", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "zstd", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const fcs = loadInst("fcs_flag_of");
  const sseg = loadInst("fhd_single_segment");
  const csum = loadInst("fhd_checksum_flag");
  const dict = loadInst("fhd_dict_id_bytes");
  const magic = loadInst("has_magic");
  const skip = loadInst("is_skippable_magic");

  const dictMap = [0n, 1n, 2n, 4n];
  for (let b = 0; b < 256; b++) {
    assert.equal(readI64((callExport(fcs, "fcs_flag_of", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!), BigInt((b >> 6) & 3));
    assert.equal(readI64((callExport(sseg, "fhd_single_segment", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!), BigInt((b >> 5) & 1));
    assert.equal(readI64((callExport(csum, "fhd_checksum_flag", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!), BigInt((b >> 2) & 1));
    assert.equal(readI64((callExport(dict, "fhd_dict_id_bytes", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!), dictMap[b & 3]);
  }
  magic.memories[0]!.bytes.set(Uint8Array.from([0x28, 0xb5, 0x2f, 0xfd]), 65532);
  assert.equal(readI64((callExport(magic, "has_magic", [i32Val(65532), i64Val(4n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);
  skip.memories[0]!.bytes.set(Uint8Array.from([0x5f, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]), 65528);
  assert.equal(readI64((callExport(skip, "is_skippable_magic", [i32Val(65528), i64Val(8n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);
});
