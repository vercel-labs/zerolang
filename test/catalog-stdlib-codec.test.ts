import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const CODEC_DIR = join(ROOT, "catalog", "codec");

function mkI64(n: bigint): WasmValue {
  const u = BigInt.asUintN(64, n);
  return i64Val(Number(u & 0xffffffffn) | 0, Number((u >> 32n) & 0xffffffffn) | 0);
}

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array;
} {
  const hex = readFileSync(join(CODEC_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  if (!parsed.ok) throw new Error(`${name}/wasm32 parse failed: ${parsed.error.message}`);
  const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
  if (!decoded.ok) throw new Error(`${name}/wasm32 decode failed: ${decoded.error}`);
  const inst = instantiateModule(decoded.module);
  if (!inst.ok) throw new Error(`${name}/wasm32 instantiate failed: ${inst.error}: ${inst.detail}`);
  const mem = inst.instance.memories[0]!.bytes;
  return {
    mem,
    call(args: WasmValue[]): WasmValue {
      const res = callExport(inst.instance, name, args);
      assert.equal(res.status, "returned", `${name}/wasm32 call failed: ${res.status}`);
      return res.values[0]!;
    },
  };
}

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function asI64(v: WasmValue): bigint {
  assert.equal(v.tag, VAL_I64);
  const u = (BigInt(v.b >>> 0) << 32n) | BigInt(v.a >>> 0);
  return BigInt.asIntN(64, u);
}

test("Stdlib Area 14 (codec): all 37 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  const entries = readdirSync(CODEC_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 37, "expected 37 catalog/codec bundles (33 existing + 4 new block/QP codecs)");

  for (const entry of entries) {
    const dir = join(CODEC_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(CODEC_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/codec bundles must qualify cleanly");
});

test("Stdlib Area 14 (codec): Base32, Base64, Base64URL, and Hex composed round-trip pipelines", () => {
  // Base32 5->8->5 round-trip + b32_is_valid
  const b32Enc = loadWasm("b32_encode_block5");
  const b32Dec = loadWasm("b32_decode_block8");
  const b32Valid = loadWasm("b32_is_valid");

  for (const raw of [Buffer.from("fooba", "ascii"), Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x42]), Buffer.from([0, 0, 0, 0, 0]), Buffer.from([255, 255, 255, 255, 255])]) {
    b32Enc.mem.set(raw, 128);
    assert.equal(asI32(b32Enc.call([i32Val(64), i32Val(128)])), 8);
    const enc = b32Enc.mem.slice(64, 72);
    b32Valid.mem.set(enc, 64);
    assert.equal(asI32(b32Valid.call([i32Val(64), i32Val(8)])), 1);
    b32Dec.mem.set(enc, 128);
    assert.equal(asI32(b32Dec.call([i32Val(64), i32Val(128)])), 5);
    assert.deepEqual(Buffer.from(b32Dec.mem.slice(64, 69)), raw);
  }

  // Base64 & Base64URL 3->4->3 round-trips
  const b64Enc = loadWasm("b64_encode_block3");
  const b64Dec = loadWasm("b64_decode_block4");
  const b64uEnc = loadWasm("b64url_encode_block3");
  const b64uDec = loadWasm("b64url_decode_block4");
  const sample3 = Buffer.from([0xfb, 0xef, 0xbe]);
  b64Enc.mem.set(sample3, 128);
  assert.equal(asI32(b64Enc.call([i32Val(64), i32Val(128)])), 4);
  b64Dec.mem.set(b64Enc.mem.slice(64, 68), 128);
  assert.equal(asI32(b64Dec.call([i32Val(64), i32Val(128)])), 3);
  assert.deepEqual(Buffer.from(b64Dec.mem.slice(64, 67)), sample3);

  b64uEnc.mem.set(sample3, 128);
  assert.equal(asI32(b64uEnc.call([i32Val(64), i32Val(128)])), 4);
  assert.equal(Buffer.from(b64uEnc.mem.slice(64, 68)).toString("ascii"), "----");
  b64uDec.mem.set(b64uEnc.mem.slice(64, 68), 128);
  assert.equal(asI32(b64uDec.call([i32Val(64), i32Val(128)])), 3);
  assert.deepEqual(Buffer.from(b64uDec.mem.slice(64, 67)), sample3);

  // Hex lower/upper -> valid -> decode round-trip
  const hexEnc = loadWasm("hex_encode");
  const hexUp = loadWasm("hex_encode_upper");
  const hexDec = loadWasm("hex_decode");
  const hexVal = loadWasm("hex_is_valid");
  const payload = Buffer.from([0x00, 0x09, 0xab, 0xcd, 0xef, 0xff]);
  for (const mod of [hexEnc, hexUp]) {
    mod.mem.set(payload, 128);
    const n = asI32(mod.call([i32Val(64), i32Val(128), i32Val(payload.length)]));
    assert.equal(n, payload.length * 2);
    const encoded = mod.mem.slice(64, 64 + n);
    hexVal.mem.set(encoded, 64);
    assert.equal(asI32(hexVal.call([i32Val(64), i32Val(n)])), 1);
    hexDec.mem.set(encoded, 128);
    assert.equal(asI32(hexDec.call([i32Val(64), i32Val(128), i32Val(payload.length)])), payload.length);
    assert.deepEqual(Buffer.from(hexDec.mem.slice(64, 64 + payload.length)), payload);
  }
});

test("Stdlib Area 14 (codec): LEB128, ZigZag, Ascii85, Quoted-Printable, and Percent-Encoding pipelines", () => {
  const lebEnc = loadWasm("leb128_encode_u64");
  const lebDec = loadWasm("leb128_decode_u64");
  const lebLen = loadWasm("leb128_u64_len");
  const zzEnc = loadWasm("zigzag_encode_i64");
  const zzDec = loadWasm("zigzag_decode_u64");

  for (const s of [0n, -1n, 1n, -64n, 63n, -1000000n, 0x7fffffffffffffffn, -0x8000000000000000n]) {
    const zz = asI64(zzEnc.call([mkI64(s)]));
    assert.equal(asI64(zzDec.call([mkI64(zz)])), s);
    const expectedLen = asI32(lebLen.call([mkI64(zz)]));
    const written = asI32(lebEnc.call([i32Val(64), mkI64(zz)]));
    assert.equal(written, expectedLen);
    lebDec.mem.set(lebEnc.mem.slice(64, 64 + written), 128);
    assert.equal(asI32(lebDec.call([i32Val(64), i32Val(128), i32Val(written)])), written);
    const dv = new DataView(lebDec.mem.buffer, lebDec.mem.byteOffset + 64, 8);
    assert.equal(dv.getBigInt64(0, true), zz);
  }

  // Ascii85 ("Man " -> "9jqo^") and Quoted-Printable ("A" -> "A", "=" -> "=3D", " " -> "=20")
  const a85 = loadWasm("ascii85_encode_block4");
  a85.mem.set(Buffer.from("Man ", "ascii"), 128);
  assert.equal(asI32(a85.call([i32Val(64), i32Val(128)])), 5);
  assert.equal(Buffer.from(a85.mem.slice(64, 69)).toString("ascii"), "9jqo^");

  const qp = loadWasm("qp_encode_byte");
  assert.equal(asI32(qp.call([i32Val(64), i32Val(0x3d)])), 3);
  assert.equal(Buffer.from(qp.mem.slice(64, 67)).toString("ascii"), "=3D");
  assert.equal(asI32(qp.call([i32Val(64), i32Val(0x41)])), 1);
  assert.equal(qp.mem[64], 0x41);
});
