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

const ALL_TAP_ROUTINES = [
  "assert_abs_diff_le_u64",
  "assert_eq_u64",
  "assert_in_range_u64",
  "assert_le_u64",
  "assert_lt_u64",
  "assert_ne_u64",
  "fault_should_inject",
  "is_version_line",
  "line_kind",
  "shrink_step_u64",
] as const;

const NEW_TAP_ROUTINES = [
  "assert_abs_diff_le_u64",
  "assert_le_u64",
  "assert_lt_u64",
  "assert_ne_u64",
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

test("all 10 tap routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_TAP_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "tap", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native tap routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_TAP_ROUTINES) {
    assert.equal(qualIds.has(`tap/${name}`), true, `tap/${name} must be qualified`);
    assert.equal(qualIds.has(`tap-arm64/${name}`), true, `tap-arm64/${name} must be qualified`);
  }
});

test("wasm32 tap assertions satisfy total-order laws and line parsers accept end-of-page inputs", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "tap", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const eq = loadInst("assert_eq_u64");
  const ne = loadInst("assert_ne_u64");
  const lt = loadInst("assert_lt_u64");
  const le = loadInst("assert_le_u64");
  const ad = loadInst("assert_abs_diff_le_u64");
  const lk = loadInst("line_kind");

  const vals = [0n, 1n, 42n, 0x7fffffffffffffffn, 0xffffffffffffffffn];
  for (const a of vals) {
    for (const b of vals) {
      const rEq = readI64((callExport(eq, "assert_eq_u64", [i64Val(a), i64Val(b)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
      const rNe = readI64((callExport(ne, "assert_ne_u64", [i64Val(a), i64Val(b)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
      const rLt = readI64((callExport(lt, "assert_lt_u64", [i64Val(a), i64Val(b)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
      const rLe = readI64((callExport(le, "assert_le_u64", [i64Val(a), i64Val(b)]) as { status: "returned"; values: WasmValue[] }).values[0]!);
      assert.equal(rEq + rNe, 1n);
      assert.equal(rLe, (rLt | rEq));
      assert.equal(readI64((callExport(ad, "assert_abs_diff_le_u64", [i64Val(a), i64Val(b), i64Val(0n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), rEq);
    }
  }
  const bail = Buffer.from("Bail out!");
  lk.memories[0]!.bytes.set(bail, 65536 - bail.length);
  assert.equal(readI64((callExport(lk, "line_kind", [i32Val(65536 - bail.length), i64Val(BigInt(bail.length))]) as { status: "returned"; values: WasmValue[] }).values[0]!), 5n);
});
