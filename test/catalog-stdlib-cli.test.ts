import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const CLI_DIR = join(ROOT, "catalog", "cli");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array;
} {
  const hex = readFileSync(join(CLI_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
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

test("Stdlib Area 30 (cli): all 34 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  const entries = readdirSync(CLI_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 34, "expected 34 catalog/cli bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(CLI_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(CLI_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/cli bundles must qualify cleanly");
});

test("Stdlib Area 30 (cli): composed CLI flag, envz, ANSI CSI, and integer parsing pipelines", () => {
  // Long flag + value split + port/bool/color/level/signal/size parsers
  const longLen = loadWasm("long_flag_name_len");
  const splitEq = loadWasm("opt_split_eq");
  const parsePort = loadWasm("parse_port_u16");
  const parseBool = loadWasm("parse_bool_ascii");
  const parseColor = loadWasm("parse_color_mode");
  const parseLvl = loadWasm("parse_log_level");
  const parseSig = loadWasm("parse_signal_name");
  const parseSize = loadWasm("parse_size_unit_shift");

  const flagArg = Buffer.from("--listen-port=8080", "ascii");
  longLen.mem.set(flagArg, 64);
  assert.equal(asI32(longLen.call([i32Val(64), i32Val(flagArg.length)])), 11);
  splitEq.mem.set(flagArg, 64);
  const eq = asI32(splitEq.call([i32Val(64), i32Val(flagArg.length)]));
  assert.equal(eq, 13);
  parsePort.mem.set(flagArg.subarray(eq + 1), 64);
  assert.equal(asI32(parsePort.call([i32Val(64), i32Val(flagArg.length - eq - 1)])), 8080);

  for (const [mod, s, exp] of [
    [parseBool, "TrUe", 1],
    [parseBool, "OFF", 0],
    [parseColor, "Always", 2],
    [parseLvl, "WaRn", 2],
    [parseSig, "SigTerm", 15],
    [parseSize, "GiB", 30],
  ] as const) {
    const b = Buffer.from(s, "ascii");
    mod.mem.set(b, 64);
    assert.equal(asI32(mod.call([i32Val(64), i32Val(b.length)])), exp);
  }

  // ANSI CSI length + display cols + strip_ansi_csi consistency
  const csiLen = loadWasm("ansi_csi_len");
  const dispCols = loadWasm("ascii_display_cols");
  const stripCsi = loadWasm("strip_ansi_csi");
  const colored = Buffer.from("\x1b[1;32mREADY\x1b[0m", "ascii");
  csiLen.mem.set(colored, 64);
  assert.equal(asI32(csiLen.call([i32Val(64), i32Val(colored.length)])), 7);
  dispCols.mem.set(colored, 64);
  assert.equal(asI32(dispCols.call([i32Val(64), i32Val(colored.length)])), 5);
  stripCsi.mem.set(colored, 128);
  assert.equal(asI32(stripCsi.call([i32Val(64), i32Val(128), i32Val(colored.length)])), 5);
  assert.equal(Buffer.from(stripCsi.mem.slice(64, 69)).toString("ascii"), "READY");

  // 64-bit integer parsers: dec, signed dec, hex, oct
  const pU64 = loadWasm("parse_u64_dec");
  const pI64 = loadWasm("parse_i64_dec");
  const pHex = loadWasm("parse_u64_hex");
  const pOct = loadWasm("parse_u64_oct");

  const maxU = Buffer.from("18446744073709551615", "ascii");
  pU64.mem.set(maxU, 64);
  assert.equal(asI32(pU64.call([i32Val(64), i32Val(maxU.length), i32Val(256)])), 0);
  assert.equal(new DataView(pU64.mem.buffer, pU64.mem.byteOffset + 256, 8).getBigUint64(0, true), 0xffffffffffffffffn);

  const minI = Buffer.from("-9223372036854775808", "ascii");
  pI64.mem.set(minI, 64);
  assert.equal(asI32(pI64.call([i32Val(64), i32Val(minI.length), i32Val(256)])), 0);
  assert.equal(new DataView(pI64.mem.buffer, pI64.mem.byteOffset + 256, 8).getBigInt64(0, true), -0x8000000000000000n);

  const hexS = Buffer.from("0xCAFE_0".slice(0, 6), "ascii"); // "0xCAFE"
  pHex.mem.set(hexS, 64);
  assert.equal(asI32(pHex.call([i32Val(64), i32Val(hexS.length), i32Val(256)])), 0);
  assert.equal(new DataView(pHex.mem.buffer, pHex.mem.byteOffset + 256, 8).getBigUint64(0, true), 0xcafen);

  const octS = Buffer.from("0o755", "ascii");
  pOct.mem.set(octS, 64);
  assert.equal(asI32(pOct.call([i32Val(64), i32Val(octS.length), i32Val(256)])), 0);
  assert.equal(new DataView(pOct.mem.buffer, pOct.mem.byteOffset + 256, 8).getBigUint64(0, true), 0o755n);
});

test("Stdlib Area 30 (cli): full 64 KiB wasm32 bounds (high offsets > 32768, len >= 32768, OOB fail-closed)", () => {
  const sws = loadWasm("shell_word_safe");
  sws.mem.fill(0x61, 0, 65536);
  assert.equal(asI32(sws.call([i32Val(0), i32Val(40000)])), 1);
  sws.mem[39999] = 0x3b; // ';'
  assert.equal(asI32(sws.call([i32Val(0), i32Val(40000)])), 0);
  assert.equal(asI32(sws.call([i32Val(40000), i32Val(25536)])), 1);
  assert.equal(asI32(sws.call([i32Val(60000), i32Val(6000)])), 0);

  const csvCnt = loadWasm("csv_list_count");
  csvCnt.mem.fill(0x61, 0, 65536);
  csvCnt.mem[32767] = 0x2c;
  csvCnt.mem[65535] = 0x2c;
  assert.equal(asI32(csvCnt.call([i32Val(0), i32Val(65536)])), 3);
  assert.equal(asI32(csvCnt.call([i32Val(60000), i32Val(6000)])), 0);

  const split = loadWasm("opt_split_eq");
  split.mem.fill(0x61, 40000, 65536);
  split.mem[65535] = 0x3d;
  assert.equal(asI32(split.call([i32Val(40000), i32Val(25536)])), 25535);
  assert.equal(asI32(split.call([i32Val(60000), i32Val(6000)])), -1);

  const truthy = loadWasm("env_val_truthy");
  truthy.mem.set(Buffer.from("false", "ascii"), 65531);
  assert.equal(asI32(truthy.call([i32Val(65531), i32Val(5)])), 0);
  assert.equal(asI32(truthy.call([i32Val(65532), i32Val(5)])), 0); // OOB fails closed to 0
});
