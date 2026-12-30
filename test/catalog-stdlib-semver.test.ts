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
import { ROOT } from "./harness.ts";

const ALL_SEMVER_ROUTINES = [
  "build_meta_valid",
  "bump",
  "caret_matches",
  "cmp",
  "cmp_numeric_ident",
  "core_prefix_len",
  "eq",
  "has_v_prefix",
  "is_compatible",
  "is_numeric_ident",
  "is_stable",
  "is_valid_core",
  "is_zero",
  "next_ident_len",
  "parse_core",
  "prerelease_valid",
  "suffix_kind",
  "tilde_matches",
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

test("all 18 semver routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_SEMVER_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "semver", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("wasm32 parse_core + bump + caret_matches + cmp compose cleanly", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "semver", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const parse = loadInst("parse_core");
  const bump = loadInst("bump");
  const caret = loadInst("caret_matches");
  const cmp = loadInst("cmp");

  const s = new TextEncoder().encode("1.2.3");
  parse.memories[0]!.bytes.set(s, 32);
  const pRes = callExport(parse, "parse_core", [i32Val(32), i64Val(5n), i32Val(64)]);
  assert.equal(pRes.status === "returned" && readI64(pRes.values[0]!) === 1n, true);

  const reqBytes = parse.memories[0]!.bytes.slice(64, 76);
  bump.memories[0]!.bytes.set(reqBytes, 64);
  const bRes = callExport(bump, "bump", [i32Val(64), i64Val(1n)]); // 1.3.0
  assert.equal(bRes.status === "returned" && readI64(bRes.values[0]!) === 0n, true);

  const candBytes = bump.memories[0]!.bytes.slice(64, 76);
  caret.memories[0]!.bytes.set(reqBytes, 32);
  caret.memories[0]!.bytes.set(candBytes, 64);
  const cRes = callExport(caret, "caret_matches", [i32Val(32), i32Val(64)]);
  assert.equal(cRes.status === "returned" && readI64(cRes.values[0]!) === 1n, true);

  cmp.memories[0]!.bytes.set(reqBytes, 32);
  cmp.memories[0]!.bytes.set(candBytes, 64);
  const oRes = callExport(cmp, "cmp", [i32Val(32), i32Val(64)]);
  assert.equal(oRes.status === "returned" && BigInt.asIntN(64, readI64(oRes.values[0]!)) === -1n, true);
});
