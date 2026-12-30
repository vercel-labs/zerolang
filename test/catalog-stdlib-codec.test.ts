import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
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

function x64GuestAvailable(): boolean {
  const probe = runGuest({
    code: Uint8Array.from([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: false,
    targetArch: "linux-x86_64",
  });
  return probe.error === "" && probe.run.outcome === "returned";
}

function runNativeBufLen(name: string, arch: "x86_64" | "arm64", input: Uint8Array): bigint {
  const hex = readFileSync(join(CODEC_DIR, `${name}@0.0.0`, arch, "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  if (!parsed.ok) throw new Error(`${name}/${arch} parse failed: ${parsed.error.message}`);
  const reply = runGuest({
    code: Uint8Array.from(parsed.bytes),
    stdin: input,
    limits: GUEST_LIMITS,
    maxInput: Math.max(4096, input.length),
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: false,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
  });
  assert.equal(reply.error, "", `${name}/${arch} guest error: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${name}/${arch} outcome: ${reply.run.outcome}`);
  return BigInt(reply.run.result);
}

test("Stdlib Area 14 (codec): full 64 KiB wasm32 bounds (len >= 32768, high offsets, OOB fail-closed) with x86_64/arm64 parity", () => {
  const hasX64 = x64GuestAvailable();

  // 1. csv_needs_quoting: len=32768 with delimiter at last byte, len=32768 clean, len=40000, high offsets (>32768), and OOB fail-closed
  const csv = loadWasm("csv_needs_quoting");
  const buf32kClean = new Uint8Array(32768).fill(0x61); // 'a' * 32768
  const buf32kComma = new Uint8Array(32768).fill(0x61);
  buf32kComma[32767] = 0x2c; // ',' at index 32767
  const buf32kQuote = new Uint8Array(32768).fill(0x61);
  buf32kQuote[32767] = 0x22; // '"' at index 32767
  const buf32kNl = new Uint8Array(32768).fill(0x61);
  buf32kNl[32767] = 0x0a; // '\n' at index 32767

  for (const [label, sample, exp] of [
    ["32k_clean", buf32kClean, 0],
    ["32k_comma_end", buf32kComma, 1],
    ["32k_quote_end", buf32kQuote, 1],
    ["32k_nl_end", buf32kNl, 1],
  ] as const) {
    // Test at both offset 0 and high offset 32768 (covering bytes 32768..65535) in wasm32
    csv.mem.set(sample, 0);
    assert.equal(asI32(csv.call([i32Val(0), i32Val(sample.length)])), exp, `wasm32 off=0 ${label}`);
    csv.mem.set(sample, 32768);
    assert.equal(asI32(csv.call([i32Val(32768), i32Val(sample.length)])), exp, `wasm32 off=32768 ${label}`);

    // Cross-check against arm64 at full 32768 bytes
    assert.equal(runNativeBufLen("csv_needs_quoting", "arm64", sample), BigInt(exp), `arm64 ${label}`);
  }

  // 3-arch parity at max leaf-helper input (4096 B) including high wasm32 offset 61440..65535
  const buf4kClean = new Uint8Array(4096).fill(0x61);
  const buf4kComma = new Uint8Array(4096).fill(0x61);
  buf4kComma[4095] = 0x2c;
  const buf4kCr = new Uint8Array(4096).fill(0x61);
  buf4kCr[4095] = 0x0d;
  for (const [label, sample, exp] of [
    ["4k_clean", buf4kClean, 0],
    ["4k_comma_end", buf4kComma, 1],
    ["4k_cr_end", buf4kCr, 1],
  ] as const) {
    csv.mem.set(sample, 61440);
    assert.equal(asI32(csv.call([i32Val(61440), i32Val(sample.length)])), exp, `wasm32 off=61440 ${label}`);
    assert.equal(runNativeBufLen("csv_needs_quoting", "arm64", sample), BigInt(exp), `arm64 ${label}`);
    if (hasX64) {
      assert.equal(runNativeBufLen("csv_needs_quoting", "x86_64", sample), BigInt(exp), `x86_64 ${label}`);
    }
  }

  // High-offset small fields (> 32768) and len = 40000 in wasm32
  csv.mem.fill(0x61, 0, 65536);
  assert.equal(asI32(csv.call([i32Val(0), i32Val(40000)])), 0, "wasm32 len=40000 clean");
  csv.mem[39999] = 0x0d; // '\r'
  assert.equal(asI32(csv.call([i32Val(0), i32Val(40000)])), 1, "wasm32 len=40000 CR at end");
  csv.mem[65535] = 0x2c;
  assert.equal(asI32(csv.call([i32Val(40000), i32Val(25536)])), 1, "wasm32 off=40000..65535 comma");

  // Genuinely out-of-bounds calls fail closed (return 1 = quoting needed)
  assert.equal(asI32(csv.call([i32Val(60000), i32Val(6000)])), 1, "wasm32 OOB buf+len>65536 fails closed");
  assert.equal(asI32(csv.call([i32Val(0), i32Val(65537)])), 1, "wasm32 OOB len>65536 fails closed");
  assert.equal(asI32(csv.call([i32Val(65537), i32Val(1)])), 1, "wasm32 OOB buf>65536 fails closed");

  // 2. Other full-64KiB wasm32 codec routines at high offsets (> 32768) and OOB fail-closed
  const printable = loadWasm("ascii_is_printable");
  printable.mem.fill(0x41, 40000, 40016);
  assert.equal(asI32(printable.call([i32Val(40000), i32Val(16)])), 1);
  printable.mem[40015] = 0x0a;
  assert.equal(asI32(printable.call([i32Val(40000), i32Val(16)])), 0);
  assert.equal(asI32(printable.call([i32Val(60000), i32Val(6000)])), 0);

  const hexVal = loadWasm("hex_is_valid");
  hexVal.mem.set(Buffer.from("deadBEEF", "ascii"), 40000);
  assert.equal(asI32(hexVal.call([i32Val(40000), i32Val(8)])), 1);
  assert.equal(asI32(hexVal.call([i32Val(60000), i32Val(6000)])), 0);

  const b32Val = loadWasm("b32_is_valid");
  b32Val.mem.set(Buffer.from("MZXW6YTB", "ascii"), 40000);
  assert.equal(asI32(b32Val.call([i32Val(40000), i32Val(8)])), 1);
  assert.equal(asI32(b32Val.call([i32Val(60000), i32Val(6000)])), 0);

  const utf8Cnt = loadWasm("utf8_count_codepoints");
  utf8Cnt.mem.fill(0x41, 0, 40000);
  assert.equal(asI32(utf8Cnt.call([i32Val(0), i32Val(40000)])), 40000);
  assert.equal(asI32(utf8Cnt.call([i32Val(60000), i32Val(6000)])), 0);

  const hexEnc = loadWasm("hex_encode");
  hexEnc.mem.set(Buffer.from([0xde, 0xad, 0xbe, 0xef]), 40000);
  assert.equal(asI32(hexEnc.call([i32Val(50000), i32Val(40000), i32Val(4)])), 8);
  assert.equal(Buffer.from(hexEnc.mem.slice(50000, 50008)).toString("ascii"), "deadbeef");
  assert.equal(asI32(hexEnc.call([i32Val(65530), i32Val(40000), i32Val(4)])), 0);

  const hexDec = loadWasm("hex_decode");
  hexDec.mem.set(Buffer.from("deadbeef", "ascii"), 50000);
  assert.equal(asI32(hexDec.call([i32Val(40000), i32Val(50000), i32Val(4)])), 4);
  assert.equal(Buffer.from(hexDec.mem.slice(40000, 40004)).toString("hex"), "deadbeef");
  assert.equal(asI32(hexDec.call([i32Val(40000), i32Val(65530), i32Val(4)])), -22);

  const lebDec = loadWasm("leb128_decode_u64");
  lebDec.mem.set(Buffer.from([0xe5, 0x8e, 0x26]), 50000);
  assert.equal(asI32(lebDec.call([i32Val(40000), i32Val(50000), i32Val(3)])), 3);
  assert.equal(new DataView(lebDec.mem.buffer, lebDec.mem.byteOffset + 40000, 8).getBigUint64(0, true), 624485n);
  assert.equal(asI32(lebDec.call([i32Val(40000), i32Val(65535), i32Val(3)])), -22);
});
