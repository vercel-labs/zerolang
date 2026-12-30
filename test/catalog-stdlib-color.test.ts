import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const COLOR_DIR = join(ROOT, "catalog", "color");

function loadWasm(name: string): {
  call: (args: WasmValue[]) => WasmValue;
  mem: Uint8Array | null;
} {
  const hex = readFileSync(join(COLOR_DIR, `${name}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  if (!parsed.ok) throw new Error(`${name}/wasm32 parse failed: ${parsed.error.message}`);
  const decoded = decodeWasmModule(Uint8Array.from(parsed.bytes));
  if (!decoded.ok) throw new Error(`${name}/wasm32 decode failed: ${decoded.error}`);
  const inst = instantiateModule(decoded.module);
  if (!inst.ok) throw new Error(`${name}/wasm32 instantiate failed: ${inst.error}: ${inst.detail}`);
  const mem = inst.instance.memories[0]?.bytes ?? null;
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
  return (BigInt(v.b >>> 0) << 32n) | BigInt(v.a >>> 0);
}

test("Stdlib Area (color): all 29 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  const entries = readdirSync(COLOR_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 29, "expected 29 catalog/color bundles at 100% 3-arch parity");

  for (const entry of entries) {
    const dir = join(COLOR_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(COLOR_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/color bundles must qualify cleanly");
});

test("Stdlib Area (color): composed CSS hex, packing, BT.709/BT.2020 luma, LUT, Q14 3x3 matrix, premultiply, and ICC pipelines", () => {
  const hexVal = loadWasm("hex_valid");
  const hexParse = loadWasm("rgb_hex_parse");
  const packRgb = loadWasm("rgb_pack_u32");
  const packRgba = loadWasm("rgba_pack_u32");
  const luma709 = loadWasm("rgb_luma_bt709");
  const isDark = loadWasm("rgb_is_dark");

  const s = Buffer.from("#1a2B3c", "ascii");
  hexVal.mem!.set(s, 64);
  assert.equal(asI32(hexVal.call([i32Val(64), i32Val(s.length)])), 1);
  hexParse.mem!.set(s, 64);
  const rgb = asI32(hexParse.call([i32Val(64), i32Val(s.length)]));
  assert.equal(rgb, 0x1a2b3c);
  const r = (rgb >> 16) & 0xff;
  const g = (rgb >> 8) & 0xff;
  const b = rgb & 0xff;
  assert.equal(asI32(packRgb.call([i32Val(r), i32Val(g), i32Val(b)])) >>> 0, 0xff1a2b3c);
  assert.equal(asI32(packRgba.call([i32Val(r), i32Val(g), i32Val(b), i32Val(0x80)])) >>> 0, 0x801a2b3c);
  assert.equal(asI32(luma709.call([i32Val(r), i32Val(g), i32Val(b)])), (54 * r + 183 * g + 19 * b) >> 8);
  assert.equal(asI32(isDark.call([i32Val(r), i32Val(g), i32Val(b)])), 1);

  // LUT1D u8 -> u16 -> Q14 identity matrix -> u16_to_u8_round roundtrip
  const lut16 = loadWasm("lut1d_u8_to_u16_apply");
  const mat16 = loadWasm("rgb16_matrix3x3_q14");
  const quant = loadWasm("u16_to_u8_round");
  const dvLut = new DataView(lut16.mem!.buffer, lut16.mem!.byteOffset + 1024, 512);
  for (let i = 0; i < 256; i++) dvLut.setUint16(i * 2, i * 257, true);
  const srcRgb = Buffer.from([0, 128, 255, 64, 192, 32]);
  lut16.mem!.set(srcRgb, 512);
  assert.equal(asI32(lut16.call([i32Val(64), i32Val(512), i32Val(6), i32Val(1024)])), 0);
  const expanded = lut16.mem!.slice(64, 76);

  // Identity Q14 matrix (16384 on diagonal)
  const dvMat = new DataView(mat16.mem!.buffer, mat16.mem!.byteOffset + 1024, 36);
  [16384, 0, 0, 0, 16384, 0, 0, 0, 16384].forEach((v, idx) => dvMat.setInt32(idx * 4, v, true));
  mat16.mem!.set(expanded, 512);
  assert.equal(asI32(mat16.call([i32Val(64), i32Val(512), i32Val(2), i32Val(1024)])), 0);

  quant.mem!.set(mat16.mem!.slice(64, 76), 512);
  assert.equal(asI32(quant.call([i32Val(64), i32Val(512), i32Val(6)])), 0);
  assert.deepEqual(Buffer.from(quant.mem!.slice(64, 70)), srcRgb);

  // ICC v4 RGB/XYZ header
  const icc = loadWasm("icc_header_parse");
  const hdr = Buffer.alloc(128);
  hdr.writeUInt32BE(3144, 0);
  hdr[8] = 4;
  hdr.write("RGB ", 16, "ascii");
  hdr.write("XYZ ", 20, "ascii");
  hdr.write("acsp", 36, "ascii");
  icc.mem!.set(hdr, 64);
  assert.equal(asI64(icc.call([i32Val(64), i32Val(128)])), (1n << 40n) | (1n << 36n) | (4n << 32n) | 3144n);
});

test("Stdlib Area (color): full 64 KiB wasm32 bounds (high offsets > 32768, OOB fail-closed)", () => {
  const hv = loadWasm("hex_valid");
  hv.mem!.set(Buffer.from("#a1B2c3D4", "ascii"), 65527);
  assert.equal(asI32(hv.call([i32Val(65527), i32Val(9)])), 1);
  assert.equal(asI32(hv.call([i32Val(65528), i32Val(9)])), 0);

  const l8 = loadWasm("lut1d_u8_apply");
  for (let i = 0; i < 256; i++) l8.mem![65280 + i] = 255 - i;
  l8.mem!.fill(0x10, 0, 32768);
  assert.equal(asI32(l8.call([i32Val(32768), i32Val(0), i32Val(32512), i32Val(65280)])), 0);
  assert.equal(l8.mem![32768], 0xef);
  assert.equal(l8.mem![65279], 0xef);
  assert.equal(asI32(l8.call([i32Val(60000), i32Val(0), i32Val(6000), i32Val(65280)])), -1);

  const premul = loadWasm("rgba8_premultiply");
  premul.mem!.set(Buffer.from([255, 100, 50, 128]), 65532);
  assert.equal(asI32(premul.call([i32Val(65532), i32Val(65532), i32Val(1)])), 0);
  assert.deepEqual(Array.from(premul.mem!.slice(65532, 65536)), [128, 50, 25, 128]);
  assert.equal(asI32(premul.call([i32Val(65533), i32Val(0), i32Val(1)])), -1);
});

test("Stdlib Area (color): all 4 scalar formal specs prove across x86_64, arm64, and wasm32 when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-color-z3-"));
  try {
    for (const name of ["rgb_pack_u32", "rgba_pack_u32", "rgb_luma_bt709", "rgb_is_dark"]) {
      const dir = join(COLOR_DIR, `${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync("node", ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"], {
            cwd: ROOT,
            encoding: "utf8",
          }),
        );
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const hex = readFileSync(join(dir, "wasm32", "code.hex"), "utf8");
      const parsed = parseHexInput(hex);
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            "wasm32",
            "--wasm",
            wasmPath,
            "--func",
            name,
            "--spec",
            join(dir, "wasm32", "spec.json"),
            "--solver",
            "z3",
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
