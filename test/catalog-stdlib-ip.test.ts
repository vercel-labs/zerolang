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

const ALL_IP_ROUTINES = [
  "dscp_of",
  "ecn_of",
  "v4_df_flag",
  "v4_frag_offset_bytes",
  "v4_ihl_bytes",
  "v4_is_fragment",
  "v4_mf_flag",
  "v4_proto_kind",
  "v6_payload_len_be",
  "version_of",
] as const;

const NEW_IP_ROUTINES = [
  "ecn_of",
  "v4_df_flag",
  "v4_frag_offset_bytes",
  "v4_mf_flag",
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

test("all 10 ip routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of ALL_IP_ROUTINES) {
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const dir = join(ROOT, "catalog", "ip", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 4 new native ip routines pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of NEW_IP_ROUTINES) {
    assert.equal(qualIds.has(`ip/${name}`), true, `ip/${name} must be qualified`);
    assert.equal(qualIds.has(`ip-arm64/${name}`), true, `ip-arm64/${name} must be qualified`);
  }
});

test("wasm32 dscp_of/ecn_of reconstruct every TOS byte and IPv4/IPv6 headers parse at end-of-page", () => {
  const loadInst = (name: string) => {
    const hex = readFileSync(join(ROOT, "catalog", "ip", `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
    const parsed = parseHexInput(hex);
    if (!parsed.ok) assert.fail(JSON.stringify(parsed.error));
    const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
    if (!decoded.ok) assert.fail(decoded.error);
    const inst = instantiateModule(decoded.module);
    if (!inst.ok) assert.fail(inst.error);
    return inst.instance;
  };
  const dscp = loadInst("dscp_of");
  const ecn = loadInst("ecn_of");
  const df = loadInst("v4_df_flag");
  const mf = loadInst("v4_mf_flag");
  const foff = loadInst("v4_frag_offset_bytes");
  const ihl = loadInst("v4_ihl_bytes");
  const v6p = loadInst("v6_payload_len_be");

  for (let tos = 0; tos < 256; tos++) {
    const d = readI64((callExport(dscp, "dscp_of", [i64Val(BigInt(tos))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    const e = readI64((callExport(ecn, "ecn_of", [i64Val(BigInt(tos))]) as { status: "returned"; values: WasmValue[] }).values[0]!);
    assert.equal((d << 2n) | e, BigInt(tos));
  }
  const ff = 0x6000 | 185; // DF=1, MF=1, offset=185*8=1480
  assert.equal(readI64((callExport(df, "v4_df_flag", [i64Val(BigInt(ff))]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);
  assert.equal(readI64((callExport(mf, "v4_mf_flag", [i64Val(BigInt(ff))]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1n);
  assert.equal(readI64((callExport(foff, "v4_frag_offset_bytes", [i64Val(BigInt(ff))]) as { status: "returned"; values: WasmValue[] }).values[0]!), 1480n);

  ihl.memories[0]!.bytes.set(Uint8Array.from([0x4f, ...new Array(19).fill(0)]), 65516);
  assert.equal(readI64((callExport(ihl, "v4_ihl_bytes", [i32Val(65516), i64Val(20n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 60n);

  const v6 = new Uint8Array(40);
  v6[0] = 0x60; v6[4] = 0x12; v6[5] = 0x34;
  v6p.memories[0]!.bytes.set(v6, 65496);
  assert.equal(readI64((callExport(v6p, "v6_payload_len_be", [i32Val(65496), i64Val(40n)]) as { status: "returned"; values: WasmValue[] }).values[0]!), 0x1234n);
});
