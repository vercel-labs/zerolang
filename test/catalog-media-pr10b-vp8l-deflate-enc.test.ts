import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { inflateRawSync } from "node:zlib";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule as decodeWasmModuleAst } from "../src/wasm/decode.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";

const ROOT = join(import.meta.dirname, "..");

const PR10B_BUNDLES = [
  "catalog/img/vp8_coeff_tree_decode@0.0.0",
  "catalog/compress/deflate_compress_lz77_huff@0.0.0",
  "catalog/img/webp_vp8l_encode@0.0.0",
  "catalog/img/webp_vp8l_decode@0.0.0",
] as const;

function loadWasm(bundleRel: string, exportName: string) {
  const hex = readFileSync(join(ROOT, bundleRel, "wasm32/code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.ok(parsed.ok, `parse ${bundleRel}/wasm32`);
  const mod = decodeWasmModule(new Uint8Array(parsed.bytes));
  assert.ok(mod.ok, `decode ${bundleRel}/wasm32`);
  const inst = instantiateModule(mod.module);
  assert.ok(inst.ok, `instantiate ${bundleRel}/wasm32`);
  const mem = inst.instance.memories[0]!;
  return {
    mem: mem.bytes,
    dv: new DataView(mem.bytes.buffer, mem.bytes.byteOffset, mem.bytes.byteLength),
    call(args: number[]): number {
      const vals: WasmValue[] = args.map((v) => i32Val(v | 0));
      const res = callExport(inst.instance, exportName, vals);
      assert.equal(res.status, "returned", `${exportName} did not return: ${res.status}`);
      assert.equal(res.values[0]?.tag, VAL_I32);
      return res.values[0]!.a | 0;
    },
  };
}

describe("Phase 1 PR-10b: VP8 coeff tree + DEFLATE LZ77/Huff compressor + Lossless WebP VP8L encode/decode", () => {
  it("validates, statically verifies (x86_64, arm64, wasm32), and passes public tests + SLEB128 audit for all 4 bundles", () => {
    for (const rel of PR10B_BUNDLES) {
      const dir = join(ROOT, rel);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel} validateBundleDir failed: ${JSON.stringify(val.errors)}`);

      // Audit Wasm32 SLEB128 constants: no unexpected negative i32.const values
      const wb = parseHexInput(readFileSync(join(dir, "wasm32/code.hex"), "utf8"));
      assert.ok(wb.ok);
      const ast = decodeWasmModuleAst(new Uint8Array(wb.bytes));
      assert.ok(ast.ok);
      for (const body of ast.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            assert.ok(
              typeof v !== "number" || v >= 0 || v === -1 || v === -16777216,
              `${rel}/wasm32 off ${ins.offset}: unexpected negative i32.const ${v} (${ins.bytesHex})`,
            );
          }
        }
      }

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const adir = join(dir, arch);
        const rep = verifyCatalogBundle(adir, true);
        assert.equal(rep.ok, true, `${rel}/${arch} verifyCatalogBundle failed: ${rep.code} — ${rep.message}`);
        assert.equal(rep.cases?.failed ?? 0, 0, `${rel}/${arch} had failing cases`);
        if (arch !== "wasm32") {
          const qual = qualifyCatalogBundle(adir, join(ROOT, "catalog"));
          assert.equal(qual.status, "qualified", `${rel}/${arch} qualifyCatalogBundle failed: ${qual.status}`);
        }
      }
    }
  });

  it("compress/deflate_compress_lz77_huff round-trips through Node zlib.inflateRawSync on empty, RLE, prose, and incompressible inputs", () => {
    const comp = loadWasm("catalog/compress/deflate_compress_lz77_huff@0.0.0", "deflate_compress_lz77_huff");
    const samples: Array<[string, Uint8Array]> = [
      ["empty", new Uint8Array(0)],
      ["single_byte", new Uint8Array([0x42])],
      ["rle_1024", new Uint8Array(1024).fill(0x5a)],
      [
        "prose_repeat",
        Buffer.from(
          "zerolang verified machine-code catalog: RFC 1951 DEFLATE LZ77 + fixed Huffman compressor! ".repeat(12),
          "utf8",
        ),
      ],
      [
        "pseudorandom_fallback",
        Uint8Array.from({ length: 512 }, (_, i) => ((i * 197 + 31) ^ (i >>> 1) ^ ((i * 73) & 0xff)) & 0xff),
      ],
    ];
    for (const [label, src] of samples) {
      const srcOff = 65536;
      const dstOff = 131072;
      const scrOff = 262144;
      const dstCap = src.length + 128;
      comp.mem.fill(0, dstOff, dstOff + dstCap);
      comp.mem.fill(0, scrOff, scrOff + 16384);
      comp.mem.set(src, srcOff);
      const n = comp.call([srcOff, src.length, dstOff, dstCap, scrOff]);
      assert.ok(n > 0 && n <= dstCap, `${label}: unexpected compressed size ${n}`);
      const compressed = Buffer.from(comp.mem.subarray(dstOff, dstOff + n));
      const inflated = inflateRawSync(compressed);
      assert.deepEqual(inflated, Buffer.from(src), `${label}: zlib.inflateRawSync round-trip mismatch`);
    }
    // Fail closed on undersized dst_cap
    comp.mem.set(new Uint8Array(64).fill(0x41), 65536);
    assert.equal(comp.call([65536, 64, 131072, 2, 262144]), -1);
  });

  it("img/webp_vp8l_encode -> img/webp_vp8l_decode round-trips flat, alpha checker, gradient, and mixed-alpha RGBA images bit-exactly", () => {
    const enc = loadWasm("catalog/img/webp_vp8l_encode@0.0.0", "webp_vp8l_encode");
    const dec = loadWasm("catalog/img/webp_vp8l_decode@0.0.0", "webp_vp8l_decode");

    const cases: Array<[string, number, number, (x: number, y: number) => [number, number, number, number]]> = [
      ["flat_opaque_16x16", 16, 16, () => [40, 120, 200, 255]],
      ["checker_alpha_12x12", 12, 12, (x, y) => ((((x >> 1) + (y >> 1)) & 1) !== 0 ? [255, 0, 0, 128] : [0, 255, 0, 255])],
      ["gradient_16x8", 16, 8, (x, y) => [(x * 16) & 255, (y * 32) & 255, ((x + y) * 9) & 255, 255]],
      ["mixed_alpha_8x8", 8, 8, (x, y) => [(x * 37 + y * 13) & 255, (x * 71 + y * 29) & 255, (x * 19 + y * 53) & 255, (x * 11 + y * 7) & 255]],
    ];

    for (const [name, w, h, fn] of cases) {
      const raw = new Uint8Array(w * h * 4);
      for (let y = 0; y < h; y++) {
        for (let x = 0; x < w; x++) {
          const [r, g, b, a] = fn(x, y);
          const o = (y * w + x) * 4;
          raw[o] = r;
          raw[o + 1] = g;
          raw[o + 2] = b;
          raw[o + 3] = a;
        }
      }
      enc.mem.set(raw, 65536);
      enc.dv.setUint32(131072, w, true);
      enc.dv.setUint32(131076, h, true);
      enc.dv.setUint32(131080, 0, true);
      enc.dv.setUint32(131084, 0, true);
      const wlen = enc.call([65536, raw.length, 131072, 262144, 65536, 196608]);
      assert.ok(wlen > 25, `${name}: encode failed (${wlen})`);
      const webp = Buffer.from(enc.mem.subarray(262144, 262144 + wlen));
      assert.equal(webp.subarray(0, 4).toString("ascii"), "RIFF");
      assert.equal(webp.subarray(8, 16).toString("ascii"), "WEBPVP8L");

      dec.mem.fill(0, 196608, 196608 + 65536);
      dec.mem.set(webp, 65536);
      const dlen = dec.call([65536, webp.length, 262144, raw.length, 131072, 196608]);
      assert.equal(dlen, raw.length, `${name}: decode returned ${dlen}`);
      assert.equal(dec.dv.getUint32(131072, true), w);
      assert.equal(dec.dv.getUint32(131076, true), h);
      assert.deepEqual(Buffer.from(dec.mem.subarray(262144, 262144 + dlen)), Buffer.from(raw), `${name}: pixel mismatch`);
    }

    // Fail-closed negative checks on webp_vp8l_decode
    const badMagic = Buffer.from("NOPE\x20\x00\x00\x00WEBPVP8L\x0c\x00\x00\x00\x2f\x00\x00\x00\x00\x00\x00\x00\x00", "latin1");
    dec.mem.set(badMagic, 65536);
    assert.equal(dec.call([65536, badMagic.length, 262144, 1024, 131072, 196608]), -1);
    // Out-of-bounds buffer / wraparound rejection
    assert.equal(dec.call([65536, 10, 262144, 1024, 131072, 196608]), -1);
    assert.equal(dec.call([0x01000000 - 8, 64, 262144, 1024, 131072, 196608]), -1);

    // Strict EOF regression: every truncation of a multi-pixel VP8L stream (from 25 B up to len-1)
    // and any stream whose VP8L chunk size truncates the bitstream before trailing bytes MUST fail (-1).
    const raw8 = new Uint8Array(8 * 8 * 4);
    for (let i = 0; i < 64; i++) {
      raw8[i * 4] = (i * 37 + 11) & 255;
      raw8[i * 4 + 1] = (i * 71 + 29) & 255;
      raw8[i * 4 + 2] = (i * 19 + 53) & 255;
      raw8[i * 4 + 3] = (i * 11 + 7) & 255;
    }
    enc.mem.set(raw8, 65536);
    enc.dv.setUint32(131072, 8, true);
    enc.dv.setUint32(131076, 8, true);
    enc.dv.setUint32(131080, 0, true);
    enc.dv.setUint32(131084, 0, true);
    const fullLen = enc.call([65536, raw8.length, 131072, 262144, 65536, 196608]);
    assert.ok(fullLen > 30);
    const fullBuf = Buffer.from(enc.mem.subarray(262144, 262144 + fullLen));
    for (const cutLen of [25, 26, Math.floor(fullLen / 2), fullLen - 4, fullLen - 2, fullLen - 1]) {
      const tb = Buffer.from(fullBuf.subarray(0, cutLen));
      tb.writeUInt32LE(cutLen - 8, 4);
      tb.writeUInt32LE(cutLen - 20, 16);
      dec.mem.fill(0, 196608, 196608 + 65536);
      dec.mem.set(tb, 65536);
      assert.equal(dec.call([65536, tb.length, 262144, raw8.length, 131072, 196608]), -1, `truncated len=${cutLen} must fail`);
    }
    // Truncated VP8L chunk size with trailing padding bytes past vp8l_end
    const padded = Buffer.concat([fullBuf.subarray(0, fullLen - 2), Buffer.from([0, 0, 0, 0])]);
    padded.writeUInt32LE(padded.length - 8, 4);
    padded.writeUInt32LE(fullLen - 2 - 20, 16);
    dec.mem.fill(0, 196608, 196608 + 65536);
    dec.mem.set(padded, 65536);
    assert.equal(dec.call([65536, padded.length, 262144, raw8.length, 131072, 196608]), -1, "truncated vp8l_end with trailing pad must fail");
  });
});
