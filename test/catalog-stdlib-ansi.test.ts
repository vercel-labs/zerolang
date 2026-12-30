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

const ALL_ANSI_ROUTINES = [
  "csi_seq_len",
  "first_esc_off",
  "has_escape",
  "is_c0_control",
  "is_csi_final",
  "is_csi_inter",
  "is_csi_param",
  "osc_seq_len",
  "sgr_is_basic_bg",
  "sgr_is_basic_fg",
] as const;

const NEW_ANSI_ROUTINES = [
  "is_c0_control",
  "is_csi_inter",
  "sgr_is_basic_bg",
  "sgr_is_basic_fg",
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

test("all 10 ansi routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_ANSI_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "ansi", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native ansi routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_ANSI_ROUTINES) {
    assert.equal(qualIds.has(`ansi/${name}`), true, `ansi/${name} must be qualified`);
    assert.equal(qualIds.has(`ansi-arm64/${name}`), true, `ansi-arm64/${name} must be qualified`);
  }
});

test("wasm32 ansi classifiers and sequence scanners partition ECMA-48 bytes accurately", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "ansi", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const inter = loadInst("is_csi_inter");
  const param = loadInst("is_csi_param");
  const fin = loadInst("is_csi_final");
  const c0 = loadInst("is_c0_control");
  const fg = loadInst("sgr_is_basic_fg");
  const bg = loadInst("sgr_is_basic_bg");
  const csi = loadInst("csi_seq_len");

  for (let b = 0; b < 256; b++) {
    const rInter = readI64((callExport(inter, "is_csi_inter", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const rParam = readI64((callExport(param, "is_csi_param", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const rFin = readI64((callExport(fin, "is_csi_final", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const rC0 = readI64((callExport(c0, "is_c0_control", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    assert.equal(rInter + rParam + rFin + rC0, b < 128 ? 1n : 0n, `ASCII byte ${b} belongs to exactly one ECMA-48 class`);
    const rFg = readI64((callExport(fg, "sgr_is_basic_fg", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const rBg = readI64((callExport(bg, "sgr_is_basic_bg", [i64Val(BigInt(b))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    assert.equal(rFg, ((b >= 30 && b <= 37) || (b >= 90 && b <= 97)) ? 1n : 0n);
    assert.equal(rBg, ((b >= 40 && b <= 47) || (b >= 100 && b <= 107)) ? 1n : 0n);
  }
  const sample = Buffer.from("\x1b[38;2;255;128;0mhello");
  csi.memories[0]!.bytes.set(sample, 32);
  assert.equal(readI64((callExport(csi, "csi_seq_len", [i32Val(32), i64Val(BigInt(sample.length))]) as { status: "returned"; values: WasmValue[] }).values[0]!), 17n);
  // High-offset (> 49152) buffer ending at the very end of the 64 KiB page (offset 65536 - len).
  const hiOff = 65536 - sample.length;
  csi.memories[0]!.bytes.set(sample, hiOff);
  assert.equal(readI64((callExport(csi, "csi_seq_len", [i32Val(hiOff), i64Val(BigInt(sample.length))]) as { status: "returned"; values: WasmValue[] }).values[0]!), 17n);
});
