import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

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
import { qualifyCatalogBundle } from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

const NEW_BUNDLES = [
  "webp_riff_vp8_write",
  "vp8_quantize_4x4",
  "vp8_fdct4x4_wht",
  "vp8_bool_encode",
  "vp8_coeff_tree_encode",
] as const;

type WasmHandle = {
  mem: { buffer: ArrayBuffer };
  u8: () => Uint8Array;
  i16: () => Int16Array;
  u32: () => Uint32Array;
  fn: (...args: number[]) => number;
};

async function loadWasmRoutine(name: string): Promise<WasmHandle> {
  const hexPath = join(ROOT, "catalog", "img", `${name}@0.0.0`, "wasm32", "code.hex");
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${hexPath}`);
  const dec = decodeWasmModule(new Uint8Array(parsed.bytes));
  assert.equal(dec.ok, true, `failed to decode wasm ${name}`);
  const inst = instantiateModule(dec.module);
  assert.equal(inst.ok, true, `failed to instantiate wasm ${name}`);
  const memBytes = inst.instance.memories[0]!.bytes;
  return {
    mem: { buffer: memBytes.buffer as ArrayBuffer },
    u8: () => memBytes,
    i16: () => new Int16Array(memBytes.buffer, memBytes.byteOffset, memBytes.byteLength >> 1),
    u32: () => new Uint32Array(memBytes.buffer, memBytes.byteOffset, memBytes.byteLength >> 2),
    fn: (...args: number[]): number => {
      const vals: WasmValue[] = args.map((a) => i32Val(a));
      const res = callExport(inst.instance, name, vals);
      assert.equal(res.status, "returned", `${name} did not return: ${res.status}`);
      assert.equal(res.values[0]?.tag, VAL_I32);
      return res.values[0]!.a | 0;
    },
  };
}

// RFC 6386 §14.1 quantization lookup tables (indices 0..127)
const DC_QLOOKUP = new Uint16Array([
  4, 5, 6, 7, 8, 9, 10, 10, 11, 12, 13, 14, 15, 16, 17, 17,
  18, 19, 20, 20, 21, 21, 22, 22, 23, 23, 24, 25, 25, 26, 27, 28,
  29, 30, 31, 32, 33, 34, 35, 36, 37, 37, 38, 39, 40, 41, 42, 43,
  44, 45, 46, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58,
  59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74,
  75, 76, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
  91, 93, 95, 96, 98, 100, 101, 102, 104, 106, 108, 110, 112, 114, 116, 118,
  122, 124, 126, 128, 130, 132, 134, 136, 138, 140, 143, 145, 148, 151, 154, 157,
]);

const AC_QLOOKUP = new Uint16Array([
  4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
  20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
  36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
  52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67,
  68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83,
  84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99,
  100, 101, 102, 104, 106, 108, 110, 112, 114, 116, 118, 120, 122, 124, 126, 128,
  130, 132, 134, 136, 138, 140, 142, 144, 146, 148, 150, 152, 155, 158, 161, 164,
]);

// RFC 6386 §13.4 default_coef_probs[4][8][3][11]
const DEFAULT_COEFF_PROBS = new Uint8Array([
  // Plane 0: Y1 (after Y2)
  128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128,
  253,136,254,255,228,219,128,128,128,128,128, 189,129,242,255,227,213,255,219,128,128,128, 106,126,227,252,214,209,255,255,128,128,128,
  1,98,248,255,236,226,255,255,128,128,128, 181,133,238,254,221,234,255,154,128,128,128, 78,134,202,247,198,180,255,219,128,128,128,
  1,185,249,255,243,255,128,128,128,128,128, 184,150,247,255,236,224,128,128,128,128,128, 77,110,216,255,236,230,128,128,128,128,128,
  1,101,251,255,241,255,128,128,128,128,128, 170,139,241,252,236,209,255,255,128,128,128, 37,116,196,243,228,255,255,255,128,128,128,
  1,204,254,255,245,255,128,128,128,128,128, 207,160,250,255,238,128,128,128,128,128,128, 102,103,231,255,211,171,128,128,128,128,128,
  1,152,252,255,240,255,128,128,128,128,128, 177,135,243,255,234,225,128,128,128,128,128, 80,129,211,255,194,224,128,128,128,128,128,
  1,1,255,128,128,128,128,128,128,128,128, 246,1,255,128,128,128,128,128,128,128,128, 255,128,128,128,128,128,128,128,128,128,128,
  // Plane 1: Y2
  198,35,237,223,193,187,162,160,145,155,62, 131,45,198,221,172,176,220,157,252,221,1, 68,47,146,208,149,167,221,162,255,223,128,
  1,149,241,255,221,224,255,255,128,128,128, 184,141,234,253,222,220,255,199,128,128,128, 81,99,181,242,176,190,249,202,255,255,128,
  1,129,232,253,214,197,242,196,255,255,128, 99,121,210,250,201,198,255,202,128,128,128, 23,91,163,242,170,187,247,210,255,255,128,
  1,200,246,255,234,255,128,128,128,128,128, 109,178,241,255,231,245,255,255,128,128,128, 44,130,201,253,205,192,255,255,128,128,128,
  1,132,239,251,219,209,255,165,128,128,128, 94,136,225,251,218,190,255,255,128,128,128, 22,100,174,245,186,161,255,199,128,128,128,
  1,182,249,255,232,235,128,128,128,128,128, 124,143,241,255,227,234,128,128,128,128,128, 35,77,181,251,193,211,255,205,128,128,128,
  1,157,247,255,236,231,255,255,128,128,128, 121,141,235,255,225,227,255,255,128,128,128, 45,99,188,251,195,217,255,224,128,128,128,
  1,1,251,255,213,255,128,128,128,128,128, 203,1,248,255,255,128,128,128,128,128,128, 137,1,177,255,224,255,128,128,128,128,128,
  // Plane 2: UV
  253,9,248,251,207,208,255,192,128,128,128, 175,13,224,243,193,185,249,198,255,255,128, 73,17,171,221,161,179,236,167,255,234,128,
  1,95,247,253,212,183,255,255,128,128,128, 239,90,244,250,211,209,255,255,128,128,128, 155,77,195,248,188,195,255,255,128,128,128,
  1,24,239,251,218,219,255,205,128,128,128, 201,51,219,255,196,186,128,128,128,128,128, 69,46,190,239,201,218,255,228,128,128,128,
  1,191,251,255,255,128,128,128,128,128,128, 223,165,249,255,213,255,128,128,128,128,128, 141,124,248,255,255,128,128,128,128,128,128,
  1,16,248,255,255,128,128,128,128,128,128, 190,36,230,255,236,255,128,128,128,128,128, 149,1,255,128,128,128,128,128,128,128,128,
  1,226,255,128,128,128,128,128,128,128,128, 247,192,255,128,128,128,128,128,128,128,128, 240,128,255,128,128,128,128,128,128,128,128,
  1,134,252,255,255,128,128,128,128,128,128, 213,62,250,255,255,128,128,128,128,128,128, 55,93,255,128,128,128,128,128,128,128,128,
  128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128, 128,128,128,128,128,128,128,128,128,128,128,
  // Plane 3: Y (no Y2)
  202,24,213,235,186,191,220,160,240,175,255, 126,38,182,232,169,184,228,174,255,187,128, 61,46,138,219,151,178,240,170,255,216,128,
  1,112,230,250,199,191,247,159,255,255,128, 166,109,228,252,211,215,255,174,128,128,128, 39,77,162,232,172,180,245,178,255,255,128,
  1,52,220,246,198,199,249,220,255,255,128, 124,74,191,243,183,193,250,221,255,255,128, 24,71,130,219,154,170,243,182,255,255,128,
  1,182,225,249,219,240,255,224,128,128,128, 149,150,226,252,216,205,255,171,128,128,128, 28,108,170,242,183,194,254,223,255,255,128,
  1,81,230,252,204,203,255,192,128,128,128, 123,102,209,247,188,196,255,233,128,128,128, 20,95,153,243,164,173,255,203,128,128,128,
  1,222,248,255,216,213,128,128,128,128,128, 168,175,246,252,235,205,255,255,128,128,128, 47,116,215,255,211,212,255,255,128,128,128,
  1,121,236,253,212,214,255,255,128,128,128, 141,84,213,252,201,202,255,219,128,128,128, 42,80,160,240,162,185,255,205,128,128,128,
  1,1,255,128,128,128,128,128,128,128,128, 244,1,255,128,128,128,128,128,128,128,128, 238,1,255,128,128,128,128,128,128,128,128,
]);

// RFC 6386 §13.4 coeff_update_probs[4][8][3][11]
const COEFF_UPDATE_PROBS = new Uint8Array([
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  176,246,255,255,255,255,255,255,255,255,255, 223,241,252,255,255,255,255,255,255,255,255, 249,253,253,255,255,255,255,255,255,255,255,
  255,244,252,255,255,255,255,255,255,255,255, 234,254,254,255,255,255,255,255,255,255,255, 253,255,255,255,255,255,255,255,255,255,255,
  255,246,254,255,255,255,255,255,255,255,255, 239,253,254,255,255,255,255,255,255,255,255, 254,255,254,255,255,255,255,255,255,255,255,
  255,248,254,255,255,255,255,255,255,255,255, 251,255,254,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,253,254,255,255,255,255,255,255,255,255, 251,254,254,255,255,255,255,255,255,255,255, 254,255,254,255,255,255,255,255,255,255,255,
  255,254,253,255,254,255,255,255,255,255,255, 250,255,254,255,254,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  217,255,255,255,255,255,255,255,255,255,255, 225,252,241,253,255,255,254,255,255,255,255, 234,250,241,250,253,255,253,254,255,255,255,
  255,254,255,255,255,255,255,255,255,255,255, 223,254,254,255,255,255,255,255,255,255,255, 238,253,254,254,255,255,255,255,255,255,255,
  255,248,254,255,255,255,255,255,255,255,255, 249,254,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,253,255,255,255,255,255,255,255,255,255, 247,254,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,253,254,255,255,255,255,255,255,255,255, 252,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,254,254,255,255,255,255,255,255,255,255, 253,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,254,253,255,255,255,255,255,255,255,255, 250,255,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  186,251,250,255,255,255,255,255,255,255,255, 234,251,244,254,255,255,255,255,255,255,255, 251,251,243,253,254,255,254,255,255,255,255,
  255,253,254,255,255,255,255,255,255,255,255, 236,253,254,255,255,255,255,255,255,255,255, 251,253,253,254,254,255,255,255,255,255,255,
  255,254,254,255,255,255,255,255,255,255,255, 254,254,254,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,254,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  248,255,255,255,255,255,255,255,255,255,255, 250,254,252,254,255,255,255,255,255,255,255, 248,254,249,253,255,255,255,255,255,255,255,
  255,253,253,255,255,255,255,255,255,255,255, 246,253,253,255,255,255,255,255,255,255,255, 252,254,251,254,254,255,255,255,255,255,255,
  255,254,252,255,255,255,255,255,255,255,255, 248,254,253,255,255,255,255,255,255,255,255, 253,255,254,254,255,255,255,255,255,255,255,
  255,251,254,255,255,255,255,255,255,255,255, 245,251,254,255,255,255,255,255,255,255,255, 253,253,254,255,255,255,255,255,255,255,255,
  255,251,253,255,255,255,255,255,255,255,255, 252,253,254,255,255,255,255,255,255,255,255, 255,254,255,255,255,255,255,255,255,255,255,
  255,252,255,255,255,255,255,255,255,255,255, 249,255,254,255,255,255,255,255,255,255,255, 255,255,254,255,255,255,255,255,255,255,255,
  255,255,253,255,255,255,255,255,255,255,255, 250,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
  255,255,255,255,255,255,255,255,255,255,255, 254,255,255,255,255,255,255,255,255,255,255, 255,255,255,255,255,255,255,255,255,255,255,
]);
// Fix exact RFC 6386 §13.4 index 639 (plane 2, band 3, ctx 1, prob 0 = 254)
COEFF_UPDATE_PROBS[639] = 254;

const ZIGZAG = [0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15];
const BAND = [0, 1, 2, 3, 6, 4, 5, 6, 6, 6, 6, 6, 6, 6, 6, 7];
const CAT_BASE = [5, 7, 11, 19, 35, 67];
const CAT_PROBS: readonly (readonly number[])[] = [
  [159],
  [165, 145],
  [173, 148, 140],
  [176, 155, 140, 135],
  [180, 157, 141, 134, 130],
  [254, 254, 243, 230, 196, 177, 153, 140, 133, 130, 129],
];

// Independent pure-TS RFC 6386 VP8 keyframe reference decoder (used as oracle alongside catalog decode kernels + dwebp)
function refDecodeWebpKeyframe(webp: Uint8Array): {
  width: number;
  height: number;
  y: Uint8Array;
  u: Uint8Array;
  v: Uint8Array;
} {
  const dv = new DataView(webp.buffer, webp.byteOffset, webp.byteLength);
  assert.equal(String.fromCharCode(webp[0]!, webp[1]!, webp[2]!, webp[3]!), "RIFF");
  assert.equal(String.fromCharCode(webp[8]!, webp[9]!, webp[10]!, webp[11]!), "WEBP");
  assert.equal(String.fromCharCode(webp[12]!, webp[13]!, webp[14]!, webp[15]!), "VP8 ");
  const vp8Len = dv.getUint32(16, true);
  assert.ok(20 + vp8Len <= webp.length);
  const tag = webp[20]! | (webp[21]! << 8) | (webp[22]! << 16);
  assert.equal(tag & 1, 0, "expected VP8 keyframe");
  const firstPartLen = tag >>> 5;
  assert.equal(webp[23], 0x9d);
  assert.equal(webp[24], 0x01);
  assert.equal(webp[25], 0x2a);
  const width = dv.getUint16(26, true) & 0x3fff;
  const height = dv.getUint16(28, true) & 0x3fff;

  const makeReader = (buf: Uint8Array) => {
    let pos = 0;
    let range = 255;
    let value = ((buf[pos++] ?? 0) << 8) | (buf[pos++] ?? 0);
    let bc = 0;
    const getBit = (prob: number): number => {
      const split = 1 + (((range - 1) * prob) >> 8);
      const splitScaled = split << 8;
      let bit: number;
      if (value >= splitScaled) {
        bit = 1;
        range -= split;
        value -= splitScaled;
      } else {
        bit = 0;
        range = split;
      }
      while (range < 128) {
        range <<= 1;
        value <<= 1;
        if (++bc === 8) {
          bc = 0;
          value |= pos < buf.length ? buf[pos++]! : 0;
        }
      }
      return bit;
    };
    const getLit = (n: number): number => {
      let v = 0;
      for (let i = 0; i < n; i++) v = (v << 1) | getBit(128);
      return v;
    };
    return { getBit, getLit };
  };

  const p0 = makeReader(webp.subarray(30, 30 + firstPartLen));
  p0.getBit(128); // color_space
  p0.getBit(128); // clamping_type
  assert.equal(p0.getBit(128), 0); // segmentation_enabled
  p0.getBit(128); // filter_type
  assert.equal(p0.getLit(6), 0); // loop_filter_level
  p0.getLit(3); // sharpness_level
  assert.equal(p0.getBit(128), 0); // mode_ref_lf_delta_enabled
  assert.equal(p0.getLit(2), 0); // log2_nbr_of_dct_partitions
  const qIndex = p0.getLit(7);
  for (let i = 0; i < 5; i++) assert.equal(p0.getBit(128), 0);
  p0.getBit(128); // refresh_entropy_probs
  for (let i = 0; i < 1056; i++) assert.equal(p0.getBit(COEFF_UPDATE_PROBS[i]!), 0);
  assert.equal(p0.getBit(128), 0); // mb_no_skip_coeff

  const mbW = Math.ceil(width / 16);
  const mbH = Math.ceil(height / 16);
  for (let m = 0; m < mbW * mbH; m++) {
    assert.equal(p0.getBit(145), 1);
    assert.equal(p0.getBit(156), 0);
    assert.equal(p0.getBit(163), 0); // DC_PRED Y
    assert.equal(p0.getBit(142), 0); // DC_PRED UV
  }

  const p1 = makeReader(webp.subarray(30 + firstPartLen, 20 + vp8Len));
  const decBlock = (plane: number, firstCoeff: number, initCtx: number, dcQ: number, acQ: number) => {
    const out = new Int16Array(16);
    let ctx = initCtx;
    let skipEob = false;
    let hasNz = 0;
    for (let i = firstCoeff; i < 16; i++) {
      const base = ((plane * 8 + BAND[i]!) * 3 + ctx) * 11;
      if (!skipEob && p1.getBit(DEFAULT_COEFF_PROBS[base]!) === 0) break;
      if (p1.getBit(DEFAULT_COEFF_PROBS[base + 1]!) === 0) {
        ctx = 0;
        skipEob = true;
        continue;
      }
      skipEob = false;
      hasNz = 1;
      let mag: number;
      if (p1.getBit(DEFAULT_COEFF_PROBS[base + 2]!) === 0) {
        mag = 1;
        ctx = 1;
      } else {
        ctx = 2;
        if (p1.getBit(DEFAULT_COEFF_PROBS[base + 3]!) === 0) {
          if (p1.getBit(DEFAULT_COEFF_PROBS[base + 4]!) === 0) mag = 2;
          else mag = p1.getBit(DEFAULT_COEFF_PROBS[base + 5]!) === 0 ? 3 : 4;
        } else {
          let cat: number;
          if (p1.getBit(DEFAULT_COEFF_PROBS[base + 6]!) === 0) {
            cat = p1.getBit(DEFAULT_COEFF_PROBS[base + 7]!) === 0 ? 0 : 1;
          } else if (p1.getBit(DEFAULT_COEFF_PROBS[base + 8]!) === 0) {
            cat = p1.getBit(DEFAULT_COEFF_PROBS[base + 9]!) === 0 ? 2 : 3;
          } else {
            cat = p1.getBit(DEFAULT_COEFF_PROBS[base + 10]!) === 0 ? 4 : 5;
          }
          const cp = CAT_PROBS[cat]!;
          let extra = 0;
          for (let b = 0; b < cp.length; b++) extra = (extra << 1) | p1.getBit(cp[b]!);
          mag = CAT_BASE[cat]! + extra;
        }
      }
      const sign = p1.getBit(128);
      const val = sign ? -mag : mag;
      const pos = ZIGZAG[i]!;
      out[pos] = val * (pos === 0 ? dcQ : acQ);
    }
    return { hasNz, out };
  };

  const refIwht = (inp: Int16Array): Int16Array => {
    const t = new Int32Array(16);
    const out = new Int16Array(16);
    for (let r = 0; r < 4; r++) {
      const a1 = inp[r * 4]! + inp[r * 4 + 3]!;
      const b1 = inp[r * 4 + 1]! + inp[r * 4 + 2]!;
      const c1 = inp[r * 4 + 1]! - inp[r * 4 + 2]!;
      const d1 = inp[r * 4]! - inp[r * 4 + 3]!;
      t[r * 4] = a1 + b1;
      t[r * 4 + 1] = c1 + d1;
      t[r * 4 + 2] = a1 - b1;
      t[r * 4 + 3] = d1 - c1;
    }
    for (let c = 0; c < 4; c++) {
      const a1 = t[c]! + t[12 + c]!;
      const b1 = t[4 + c]! + t[8 + c]!;
      const c1 = t[4 + c]! - t[8 + c]!;
      const d1 = t[c]! - t[12 + c]!;
      out[c] = (a1 + b1 + 3) >> 3;
      out[4 + c] = (c1 + d1 + 3) >> 3;
      out[8 + c] = (a1 - b1 + 3) >> 3;
      out[12 + c] = (d1 - c1 + 3) >> 3;
    }
    return out;
  };

  const refIdct = (inp: Int16Array): Int16Array => {
    const C1 = 20091;
    const C2 = 35468;
    const t = new Int32Array(16);
    const out = new Int16Array(16);
    for (let c = 0; c < 4; c++) {
      const x0 = inp[c]!;
      const x1 = inp[4 + c]!;
      const x2 = inp[8 + c]!;
      const x3 = inp[12 + c]!;
      const a1 = x0 + x2;
      const b1 = x0 - x2;
      const t1 = (x1 * C2) >> 16;
      const t2 = x3 + ((x3 * C1) >> 16);
      const c1 = t1 - t2;
      const t3 = x1 + ((x1 * C1) >> 16);
      const t4 = (x3 * C2) >> 16;
      const d1 = t3 + t4;
      t[c] = a1 + d1;
      t[12 + c] = a1 - d1;
      t[4 + c] = b1 + c1;
      t[8 + c] = b1 - c1;
    }
    for (let r = 0; r < 4; r++) {
      const x0 = t[r * 4]!;
      const x1 = t[r * 4 + 1]!;
      const x2 = t[r * 4 + 2]!;
      const x3 = t[r * 4 + 3]!;
      const a1 = x0 + x2;
      const b1 = x0 - x2;
      const t1 = (x1 * C2) >> 16;
      const t2 = x3 + ((x3 * C1) >> 16);
      const c1 = t1 - t2;
      const t3 = x1 + ((x1 * C1) >> 16);
      const t4 = (x3 * C2) >> 16;
      const d1 = t3 + t4;
      out[r * 4] = (a1 + d1 + 4) >> 3;
      out[r * 4 + 3] = (a1 - d1 + 4) >> 3;
      out[r * 4 + 1] = (b1 + c1 + 4) >> 3;
      out[r * 4 + 2] = (b1 - c1 + 4) >> 3;
    }
    return out;
  };

  const pW = mbW * 16;
  const pH = mbH * 16;
  const cW = pW >> 1;
  const cH = pH >> 1;
  const yPlane = new Uint8Array(pW * pH);
  const uPlane = new Uint8Array(cW * cH);
  const vPlane = new Uint8Array(cW * cH);

  const dcPred = (pl: Uint8Array, stride: number, x0: number, y0: number, sz: number): number => {
    const hasA = y0 > 0;
    const hasL = x0 > 0;
    if (!hasA && !hasL) return 128;
    let sum = 0;
    if (hasA) for (let i = 0; i < sz; i++) sum += pl[(y0 - 1) * stride + x0 + i]!;
    if (hasL) for (let i = 0; i < sz; i++) sum += pl[(y0 + i) * stride + x0 - 1]!;
    const shift = (sz === 16 ? 4 : 3) + (hasA && hasL ? 1 : 0);
    return (sum + (1 << (shift - 1))) >> shift;
  };

  const yDcQ = DC_QLOOKUP[qIndex]!;
  const yAcQ = AC_QLOOKUP[qIndex]!;
  const y2DcQ = Math.min(2048, yDcQ * 2);
  const y2AcQ = Math.max(8, Math.floor((yAcQ * 155) / 100));
  const uvDcQ = Math.min(132, yDcQ);
  const uvAcQ = yAcQ;

  const aboveY2 = new Uint8Array(mbW);
  const aboveY = new Uint8Array(mbW * 4);
  const aboveU = new Uint8Array(mbW * 2);
  const aboveV = new Uint8Array(mbW * 2);

  for (let mby = 0; mby < mbH; mby++) {
    let leftY2 = 0;
    const leftY = new Uint8Array(4);
    const leftU = new Uint8Array(2);
    const leftV = new Uint8Array(2);
    for (let mbx = 0; mbx < mbW; mbx++) {
      const yDc = dcPred(yPlane, pW, mbx * 16, mby * 16, 16);
      const y2 = decBlock(1, 0, aboveY2[mbx]! + leftY2, y2DcQ, y2AcQ);
      aboveY2[mbx] = leftY2 = y2.hasNz;
      const y2Rec = refIwht(y2.out);
      for (let by = 0; by < 4; by++) {
        for (let bx = 0; bx < 4; bx++) {
          const y1 = decBlock(0, 1, aboveY[mbx * 4 + bx]! + leftY[by]!, yDcQ, yAcQ);
          aboveY[mbx * 4 + bx] = leftY[by] = y1.hasNz;
          y1.out[0] = y2Rec[by * 4 + bx]!;
          const res = refIdct(y1.out);
          for (let r = 0; r < 4; r++) {
            for (let c = 0; c < 4; c++) {
              const px = yDc + res[r * 4 + c]!;
              yPlane[(mby * 16 + by * 4 + r) * pW + (mbx * 16 + bx * 4 + c)] =
                px < 0 ? 0 : px > 255 ? 255 : px;
            }
          }
        }
      }
      for (const [pl, abv, lft] of [
        [uPlane, aboveU, leftU],
        [vPlane, aboveV, leftV],
      ] as const) {
        const uvDc = dcPred(pl, cW, mbx * 8, mby * 8, 8);
        for (let by = 0; by < 2; by++) {
          for (let bx = 0; bx < 2; bx++) {
            const blk = decBlock(2, 0, abv[mbx * 2 + bx]! + lft[by]!, uvDcQ, uvAcQ);
            abv[mbx * 2 + bx] = lft[by] = blk.hasNz;
            const res = refIdct(blk.out);
            for (let r = 0; r < 4; r++) {
              for (let c = 0; c < 4; c++) {
                const px = uvDc + res[r * 4 + c]!;
                pl[(mby * 8 + by * 4 + r) * cW + (mbx * 8 + bx * 4 + c)] =
                  px < 0 ? 0 : px > 255 ? 255 : px;
              }
            }
          }
        }
      }
    }
  }

  const uW = Math.ceil(width / 2);
  const uH = Math.ceil(height / 2);
  const yOut = new Uint8Array(width * height);
  const uOut = new Uint8Array(uW * uH);
  const vOut = new Uint8Array(uW * uH);
  for (let y = 0; y < height; y++) yOut.set(yPlane.subarray(y * pW, y * pW + width), y * width);
  for (let y = 0; y < uH; y++) {
    uOut.set(uPlane.subarray(y * cW, y * cW + uW), y * uW);
    vOut.set(vPlane.subarray(y * cW, y * cW + uW), y * uW);
  }
  return { width, height, y: yOut, u: uOut, v: vOut };
}

test("VP8 keyframe encode catalog bundles validate, verify, qualify, and pass live cases on x86_64, arm64, and wasm32", () => {
  for (const name of NEW_BUNDLES) {
    const dir = join(ROOT, "catalog", "img", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${name} validateBundleDir failed: ${JSON.stringify(v.errors)}`);

    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const archDir = join(dir, arch);
      const rep = verifyCatalogBundle(archDir, true);
      assert.equal(rep.ok, true, `${name}/${arch} verify failed: ${rep.message}`);
      assert.ok(rep.cases !== undefined && rep.cases !== null, `${name}/${arch} live results missing`);
      assert.equal(rep.cases.failed, 0, `${name}/${arch} live case failures`);
      assert.ok(rep.cases.executed >= 5, `${name}/${arch} expected >= 5 live cases`);

      if (arch !== "wasm32") {
        const qual = qualifyCatalogBundle(archDir, join(ROOT, "catalog"));
        assert.equal(qual.status, "qualified", `${name}/${arch} qualify failed (${qual.status})`);
      }
    }
  }
});

test("VP8 keyframe encode end-to-end Lossy WebP round-trip: catalog encode -> catalog decode -> independent reference -> dwebp", async () => {
  const encRiff = await loadWasmRoutine("webp_riff_vp8_write");
  const encQuant = await loadWasmRoutine("vp8_quantize_4x4");
  const encFdct = await loadWasmRoutine("vp8_fdct4x4_wht");
  const encBool = await loadWasmRoutine("vp8_bool_encode");
  const encCoeff = await loadWasmRoutine("vp8_coeff_tree_encode");

  const decRiff = await loadWasmRoutine("webp_riff_vp8_parse");
  const decBool = await loadWasmRoutine("vp8_bool_decode");
  const decCoeff = await loadWasmRoutine("vp8_coeff_tree_decode");
  const decIdct = await loadWasmRoutine("vp8_idct4x4_wht");
  const decPred = await loadWasmRoutine("vp8_intra_pred_16x16_4x4");

  const runFdct = (in16: Int16Array, mode: number): Int16Array => {
    encFdct.i16().set(in16, 0x1000 >> 1);
    assert.equal(encFdct.fn(0x1000, 0x1100, mode, 0x1200), 0);
    return new Int16Array(encFdct.i16().slice(0x1100 >> 1, (0x1100 >> 1) + 16));
  };
  const runIdct = (in16: Int16Array, mode: number): Int16Array => {
    decIdct.i16().set(in16, 0x1000 >> 1);
    assert.equal(decIdct.fn(0x1000, 0x1100, mode, 0x1200), 0);
    return new Int16Array(decIdct.i16().slice(0x1100 >> 1, (0x1100 >> 1) + 16));
  };
  const runQuant = (coef: Int16Array, dcQ: number, acQ: number, fc: number) => {
    encQuant.i16().set(coef, 0x1000 >> 1);
    const cfg = encQuant.u32();
    cfg[0x1100 >> 2] = dcQ;
    cfg[(0x1100 >> 2) + 1] = acQ;
    cfg[(0x1100 >> 2) + 2] = dcQ >> 1;
    cfg[(0x1100 >> 2) + 3] = acQ >> 1;
    cfg[(0x1100 >> 2) + 4] = fc;
    const nz = encQuant.fn(0x1000, 0x1100, 0x1200, 0x1300);
    assert.ok(nz >= 0 && nz <= 16);
    return {
      nz,
      q: new Int16Array(encQuant.i16().slice(0x1200 >> 1, (0x1200 >> 1) + 16)),
      dq: new Int16Array(encQuant.i16().slice(0x1300 >> 1, (0x1300 >> 1) + 16)),
    };
  };
  const runPredDC = (plane: Uint8Array, stride: number, x0: number, y0: number, size: number): Uint8Array => {
    const hasA = y0 > 0;
    const hasL = x0 > 0;
    const u8 = decPred.u8();
    if (!hasA && !hasL) {
      u8.fill(127, 0x1000, 0x1000 + size);
      u8.fill(129, 0x1040, 0x1040 + size);
    } else if (hasA && !hasL) {
      for (let i = 0; i < size; i++) {
        const v = plane[(y0 - 1) * stride + x0 + i]!;
        u8[0x1000 + i] = v;
        u8[0x1040 + i] = v;
      }
    } else if (!hasA && hasL) {
      for (let i = 0; i < size; i++) {
        const v = plane[(y0 + i) * stride + x0 - 1]!;
        u8[0x1000 + i] = v;
        u8[0x1040 + i] = v;
      }
    } else {
      for (let i = 0; i < size; i++) {
        u8[0x1000 + i] = plane[(y0 - 1) * stride + x0 + i]!;
        u8[0x1040 + i] = plane[(y0 + i) * stride + x0 - 1]!;
      }
    }
    assert.equal(decPred.fn(0x1000, 0x1040, 128, 0x1100, size, 0), 0);
    return u8.slice(0x1100, 0x1100 + size * size);
  };

  let hasDwebp = false;
  try {
    execFileSync("dwebp", ["-version"], { stdio: "pipe" });
    hasDwebp = true;
  } catch {
    hasDwebp = false;
  }

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-vp8-enc-"));
  try {
    const cases: readonly { name: string; width: number; height: number; qIndex: number; minPsnrY: number }[] = [
      { name: "16x16_single_mb_q10", width: 16, height: 16, qIndex: 10, minPsnrY: 45 },
      { name: "32x16_horiz_mbs_q10", width: 32, height: 16, qIndex: 10, minPsnrY: 45 },
      { name: "16x32_vert_mbs_q10", width: 16, height: 32, qIndex: 10, minPsnrY: 45 },
      { name: "32x32_multi_mb_q10", width: 32, height: 32, qIndex: 10, minPsnrY: 45 },
      { name: "24x20_odd_crop_q10", width: 24, height: 20, qIndex: 10, minPsnrY: 45 },
      { name: "32x32_high_quality_q4", width: 32, height: 32, qIndex: 4, minPsnrY: 48 },
      { name: "32x32_medium_quality_q40", width: 32, height: 32, qIndex: 40, minPsnrY: 35 },
    ];

    for (const tc of cases) {
      const { width, height, qIndex } = tc;
      const mbW = Math.ceil(width / 16);
      const mbH = Math.ceil(height / 16);
      const pW = mbW * 16;
      const pH = mbH * 16;
      const cW = pW >> 1;
      const cH = pH >> 1;

      const ySrc = new Uint8Array(pW * pH);
      const uSrc = new Uint8Array(cW * cH);
      const vSrc = new Uint8Array(cW * cH);
      for (let y = 0; y < pH; y++) {
        for (let x = 0; x < pW; x++) {
          ySrc[y * pW + x] = Math.min(255, 32 + x * 3 + y * 3 + (((x >> 2) ^ (y >> 2)) & 1 ? 24 : 0));
        }
      }
      for (let y = 0; y < cH; y++) {
        for (let x = 0; x < cW; x++) {
          uSrc[y * cW + x] = 80 + x * 5;
          vSrc[y * cW + x] = 170 - y * 4;
        }
      }

      // 1. Encode Partition 0 via img/vp8_bool_encode@0.0.0
      const p0Cmds: number[] = [];
      const pushBit = (prob: number, bit: number) => p0Cmds.push(((bit & 1) << 8) | (prob & 0xff));
      const pushLit = (val: number, nbits: number) => {
        for (let i = nbits - 1; i >= 0; i--) pushBit(128, (val >> i) & 1);
      };
      pushBit(128, 0); // color_space
      pushBit(128, 0); // clamping_type
      pushBit(128, 0); // segmentation_enabled
      pushBit(128, 0); // filter_type
      pushLit(0, 6); // loop_filter_level
      pushLit(0, 3); // sharpness_level
      pushBit(128, 0); // mode_ref_lf_delta_enabled
      pushLit(0, 2); // log2_nbr_of_dct_partitions
      pushLit(qIndex, 7);
      for (let i = 0; i < 5; i++) pushBit(128, 0);
      pushBit(128, 0); // refresh_entropy_probs
      for (let i = 0; i < 1056; i++) pushBit(COEFF_UPDATE_PROBS[i]!, 0);
      pushBit(128, 0); // mb_no_skip_coeff
      for (let m = 0; m < mbW * mbH; m++) {
        pushBit(145, 1);
        pushBit(156, 0);
        pushBit(163, 0); // DC_PRED Y
        pushBit(142, 0); // DC_PRED UV
      }

      encBool.u32().fill(0, 0x1000 >> 2, (0x1000 >> 2) + 4);
      new Uint16Array(encBool.mem.buffer, 0x2000, p0Cmds.length).set(p0Cmds);
      const p0Len = encBool.fn(0x10000, 32768, 0x1000, 0x2000, p0Cmds.length, 1);
      assert.ok(p0Len > 0);
      const part0 = encBool.u8().slice(0x10000, 0x10000 + p0Len);

      // 2. Encode Partition 1 via img/vp8_fdct4x4_wht + img/vp8_quantize_4x4 + img/vp8_coeff_tree_encode
      const yRec = new Uint8Array(pW * pH);
      const uRec = new Uint8Array(cW * cH);
      const vRec = new Uint8Array(cW * cH);
      const yDcQ = DC_QLOOKUP[qIndex]!;
      const yAcQ = AC_QLOOKUP[qIndex]!;
      const y2DcQ = Math.min(2048, yDcQ * 2);
      const y2AcQ = Math.max(8, Math.floor((yAcQ * 155) / 100));
      const uvDcQ = Math.min(132, yDcQ);
      const uvAcQ = yAcQ;

      encCoeff.u32().fill(0, 0x1000 >> 2, (0x1000 >> 2) + 4);
      encCoeff.u8().set(DEFAULT_COEFF_PROBS, 0x2000);
      const encBlock = (plane: number, fc: number, ctx: number, q: Int16Array): number => {
        const cfg = encCoeff.u32();
        cfg[0x3000 >> 2] = plane;
        cfg[(0x3000 >> 2) + 1] = fc;
        cfg[(0x3000 >> 2) + 2] = ctx;
        cfg[(0x3000 >> 2) + 3] = 0;
        encCoeff.i16().set(q, 0x3100 >> 1);
        const nz = encCoeff.fn(0x10000, 65536, 0x1000, 0x2000, 0x3000, 0x3100);
        assert.ok(nz === 0 || nz === 1);
        return nz;
      };

      const expectedBlocks: { plane: number; fc: number; ctx: number; dcQ: number; acQ: number; dq: Int16Array; nz: number }[] = [];
      const aboveY2 = new Uint8Array(mbW);
      const aboveY = new Uint8Array(mbW * 4);
      const aboveU = new Uint8Array(mbW * 2);
      const aboveV = new Uint8Array(mbW * 2);

      for (let mby = 0; mby < mbH; mby++) {
        let leftY2 = 0;
        const leftY = new Uint8Array(4);
        const leftU = new Uint8Array(2);
        const leftV = new Uint8Array(2);
        for (let mbx = 0; mbx < mbW; mbx++) {
          const yPred = runPredDC(yRec, pW, mbx * 16, mby * 16, 16);
          const y2In = new Int16Array(16);
          const y1Q: Int16Array[] = [];
          const y1Dq: Int16Array[] = [];
          for (let by = 0; by < 4; by++) {
            for (let bx = 0; bx < 4; bx++) {
              const res = new Int16Array(16);
              for (let r = 0; r < 4; r++) {
                for (let c = 0; c < 4; c++) {
                  res[r * 4 + c] =
                    ySrc[(mby * 16 + by * 4 + r) * pW + (mbx * 16 + bx * 4 + c)]! -
                    yPred[(by * 4 + r) * 16 + (bx * 4 + c)]!;
                }
              }
              const dct = runFdct(res, 0);
              y2In[by * 4 + bx] = dct[0]!;
              const { q, dq } = runQuant(dct, yDcQ, yAcQ, 1);
              y1Q.push(q);
              y1Dq.push(dq);
            }
          }
          const y2Res = runQuant(runFdct(y2In, 1), y2DcQ, y2AcQ, 0);
          const y2Ctx = aboveY2[mbx]! + leftY2;
          const y2Nz = encBlock(1, 0, y2Ctx, y2Res.q);
          aboveY2[mbx] = leftY2 = y2Nz;
          expectedBlocks.push({ plane: 1, fc: 0, ctx: y2Ctx, dcQ: y2DcQ, acQ: y2AcQ, dq: y2Res.dq, nz: y2Nz });
          const y2Rec = runIdct(y2Res.dq, 1);

          for (let by = 0; by < 4; by++) {
            for (let bx = 0; bx < 4; bx++) {
              const bi = by * 4 + bx;
              const y1Ctx = aboveY[mbx * 4 + bx]! + leftY[by]!;
              const nz = encBlock(0, 1, y1Ctx, y1Q[bi]!);
              aboveY[mbx * 4 + bx] = leftY[by] = nz;
              expectedBlocks.push({ plane: 0, fc: 1, ctx: y1Ctx, dcQ: yDcQ, acQ: yAcQ, dq: new Int16Array(y1Dq[bi]!), nz });
              y1Dq[bi]![0] = y2Rec[bi]!;
              const idct = runIdct(y1Dq[bi]!, 0);
              for (let r = 0; r < 4; r++) {
                for (let c = 0; c < 4; c++) {
                  const px = yPred[(by * 4 + r) * 16 + (bx * 4 + c)]! + idct[r * 4 + c]!;
                  yRec[(mby * 16 + by * 4 + r) * pW + (mbx * 16 + bx * 4 + c)] =
                    px < 0 ? 0 : px > 255 ? 255 : px;
                }
              }
            }
          }

          for (const [src, rec, abv, lft] of [
            [uSrc, uRec, aboveU, leftU],
            [vSrc, vRec, aboveV, leftV],
          ] as const) {
            const pred = runPredDC(rec, cW, mbx * 8, mby * 8, 8);
            for (let by = 0; by < 2; by++) {
              for (let bx = 0; bx < 2; bx++) {
                const res = new Int16Array(16);
                for (let r = 0; r < 4; r++) {
                  for (let c = 0; c < 4; c++) {
                    res[r * 4 + c] =
                      src[(mby * 8 + by * 4 + r) * cW + (mbx * 8 + bx * 4 + c)]! -
                      pred[(by * 4 + r) * 8 + (bx * 4 + c)]!;
                  }
                }
                const { q, dq } = runQuant(runFdct(res, 0), uvDcQ, uvAcQ, 0);
                const uvCtx = abv[mbx * 2 + bx]! + lft[by]!;
                const nz = encBlock(2, 0, uvCtx, q);
                abv[mbx * 2 + bx] = lft[by] = nz;
                expectedBlocks.push({ plane: 2, fc: 0, ctx: uvCtx, dcQ: uvDcQ, acQ: uvAcQ, dq, nz });
                const idct = runIdct(dq, 0);
                for (let r = 0; r < 4; r++) {
                  for (let c = 0; c < 4; c++) {
                    const px = pred[(by * 4 + r) * 8 + (bx * 4 + c)]! + idct[r * 4 + c]!;
                    rec[(mby * 8 + by * 4 + r) * cW + (mbx * 8 + bx * 4 + c)] =
                      px < 0 ? 0 : px > 255 ? 255 : px;
                  }
                }
              }
            }
          }
        }
      }

      // Flush Partition 1 via img/vp8_bool_encode@0.0.0
      const curPos = encCoeff.u32()[0x1000 >> 2]!;
      encBool.u8().set(encCoeff.u8().slice(0x10000, 0x10000 + curPos), 0x10000);
      encBool.u32().set(encCoeff.u32().slice(0x1000 >> 2, (0x1000 >> 2) + 4), 0x1000 >> 2);
      const p1Len = encBool.fn(0x10000, 65536, 0x1000, 0x2000, 0, 1);
      assert.ok(p1Len > 0);
      const part1 = encBool.u8().slice(0x10000, 0x10000 + p1Len);

      // 3. Wrap into RIFF WEBP container via img/webp_riff_vp8_write@0.0.0
      const payload = new Uint8Array(part0.length + part1.length);
      payload.set(part0, 0);
      payload.set(part1, part0.length);
      const rCfg = encRiff.u32();
      rCfg[0x1000 >> 2] = width;
      rCfg[(0x1000 >> 2) + 1] = height;
      rCfg[(0x1000 >> 2) + 2] = part0.length;
      rCfg[(0x1000 >> 2) + 3] = 0; // version
      rCfg[(0x1000 >> 2) + 4] = 1; // show_frame
      rCfg[(0x1000 >> 2) + 5] = 0; // h_scale
      rCfg[(0x1000 >> 2) + 6] = 0; // v_scale
      rCfg[(0x1000 >> 2) + 7] = 0; // flags=0 (RIFF WEBP)
      encRiff.u8().set(payload, 0x2000);
      const webpLen = encRiff.fn(0x1000, 0x2000, payload.length, 0x20000, 65536);
      assert.equal(webpLen, 30 + payload.length + (payload.length & 1));
      const webp = encRiff.u8().slice(0x20000, 0x20000 + webpLen);

      // 4. Verify against existing catalog decode kernels: webp_riff_vp8_parse + vp8_bool_decode + vp8_coeff_tree_decode
      decRiff.u8().set(webp, 0x20000);
      assert.equal(decRiff.fn(0x20000, webp.length, 0x10000, 0), payload.length + 10, `${tc.name}: webp_riff_vp8_parse failed`);
      const parsed = decRiff.u32();
      assert.equal(parsed[0x10000 >> 2], width);
      assert.equal(parsed[(0x10000 >> 2) + 1], height);
      assert.equal(parsed[(0x10000 >> 2) + 6], part0.length); // first_part_size
      assert.equal(parsed[(0x10000 >> 2) + 7], 20); // vp8_chunk_data_offset (RIFF+WEBP+VP8 +len = 20; +10 = 30)

      // Decode every single Partition 0 bit via img/vp8_bool_decode@0.0.0 and assert 100% bit-exact match
      decBool.u32().fill(0, 0x10000 >> 2, (0x10000 >> 2) + 4);
      decBool.u8().set(webp.subarray(30, 30 + part0.length), 0x20000);
      const p0Probs = new Uint8Array(p0Cmds.length);
      for (let i = 0; i < p0Cmds.length; i++) p0Probs[i] = p0Cmds[i]! & 0xff;
      decBool.u8().set(p0Probs, 0x30000);
      assert.equal(decBool.fn(0x20000, part0.length, 0x10000, 0x30000, p0Cmds.length, 0x40000), p0Cmds.length);
      for (let i = 0; i < p0Cmds.length; i++) {
        assert.equal(decBool.u8()[0x40000 + i], (p0Cmds[i]! >> 8) & 1, `${tc.name} part0 bit ${i} mismatch`);
      }

      decCoeff.u8().set(part1, 0x10000);
      decCoeff.u8().set(DEFAULT_COEFF_PROBS, 0x2000);
      decCoeff.u32().fill(0, 0x1000 >> 2, (0x1000 >> 2) + 4);
      for (let bi = 0; bi < expectedBlocks.length; bi++) {
        const eb = expectedBlocks[bi]!;
        const cfg = decCoeff.u32();
        cfg[0x3000 >> 2] = eb.plane;
        cfg[(0x3000 >> 2) + 1] = eb.fc;
        cfg[(0x3000 >> 2) + 2] = eb.ctx;
        cfg[(0x3000 >> 2) + 3] = eb.dcQ;
        cfg[(0x3000 >> 2) + 4] = eb.acQ;
        decCoeff.i16().fill(0, 0x3100 >> 1, (0x3100 >> 1) + 16);
        const nz = decCoeff.fn(0x10000, part1.length, 0x1000, 0x2000, 0x3000, 0x3100);
        assert.equal(nz, eb.nz, `${tc.name} block ${bi} nz mismatch`);
        const got = decCoeff.i16().slice(0x3100 >> 1, (0x3100 >> 1) + 16);
        assert.deepEqual(Array.from(got), Array.from(eb.dq), `${tc.name} block ${bi} dq mismatch`);
      }

      // 5. Verify pixel-exact against independent pure-TS RFC 6386 reference decoder
      const ref = refDecodeWebpKeyframe(webp);
      assert.equal(ref.width, width);
      assert.equal(ref.height, height);
      const uW = Math.ceil(width / 2);
      const uH = Math.ceil(height / 2);
      let sseY = 0;
      for (let y = 0; y < height; y++) {
        for (let x = 0; x < width; x++) {
          assert.equal(ref.y[y * width + x], yRec[y * pW + x], `${tc.name} ref Y mismatch at (${x},${y})`);
          const err = ref.y[y * width + x]! - ySrc[y * pW + x]!;
          sseY += err * err;
        }
      }
      for (let y = 0; y < uH; y++) {
        for (let x = 0; x < uW; x++) {
          assert.equal(ref.u[y * uW + x], uRec[y * cW + x], `${tc.name} ref U mismatch at (${x},${y})`);
          assert.equal(ref.v[y * uW + x], vRec[y * cW + x], `${tc.name} ref V mismatch at (${x},${y})`);
        }
      }
      const psnrY = 10 * Math.log10((255 * 255) / (sseY / (width * height)));
      assert.ok(psnrY >= tc.minPsnrY, `${tc.name}: PSNR ${psnrY.toFixed(2)} dB < ${tc.minPsnrY} dB`);

      // 6. Verify pixel-exact against libwebp dwebp when available on PATH
      if (hasDwebp) {
        const webpPath = join(tmpDir, `${tc.name}.webp`);
        const yuvPath = join(tmpDir, `${tc.name}.yuv`);
        writeFileSync(webpPath, webp);
        execFileSync("dwebp", [webpPath, "-yuv", "-o", yuvPath], { stdio: "pipe" });
        const yuv = readFileSync(yuvPath);
        assert.equal(yuv.length, width * height + 2 * uW * uH);
        for (let i = 0; i < width * height; i++) {
          assert.equal(yuv[i], ref.y[i], `${tc.name} dwebp Y mismatch at ${i}`);
        }
        for (let i = 0; i < uW * uH; i++) {
          assert.equal(yuv[width * height + i], ref.u[i], `${tc.name} dwebp U mismatch at ${i}`);
          assert.equal(yuv[width * height + uW * uH + i], ref.v[i], `${tc.name} dwebp V mismatch at ${i}`);
        }
      }
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("VP8 keyframe encode fail-closed negative boundary checks across all 5 routines", async () => {
  const encRiff = await loadWasmRoutine("webp_riff_vp8_write");
  const encQuant = await loadWasmRoutine("vp8_quantize_4x4");
  const encFdct = await loadWasmRoutine("vp8_fdct4x4_wht");
  const encBool = await loadWasmRoutine("vp8_bool_encode");
  const encCoeff = await loadWasmRoutine("vp8_coeff_tree_encode");

  // webp_riff_vp8_write: width=0, first_part > payload_len, dst_cap too small -> -1
  const rCfg = encRiff.u32();
  rCfg.set([0, 16, 4, 0, 1, 0, 0, 0], 0x1000 >> 2);
  assert.equal(encRiff.fn(0x1000, 0x2000, 8, 0x3000, 64), -1);
  rCfg.set([16, 16, 9, 0, 1, 0, 0, 0], 0x1000 >> 2);
  assert.equal(encRiff.fn(0x1000, 0x2000, 8, 0x3000, 64), -1);
  rCfg.set([16, 16, 4, 0, 1, 0, 0, 0], 0x1000 >> 2);
  assert.equal(encRiff.fn(0x1000, 0x2000, 8, 0x3000, 37), -1); // needs 38

  // vp8_quantize_4x4: dc_q=0, bias>=q, first_coeff=2 -> -1
  const qCfg = encQuant.u32();
  qCfg.set([0, 10, 0, 0, 0, 0, 0, 0], 0x1100 >> 2);
  assert.equal(encQuant.fn(0x1000, 0x1100, 0x1200, 0x1300), -1);
  qCfg.set([10, 10, 10, 0, 0, 0, 0, 0], 0x1100 >> 2);
  assert.equal(encQuant.fn(0x1000, 0x1100, 0x1200, 0x1300), -1);
  qCfg.set([10, 10, 5, 5, 2, 0, 0, 0], 0x1100 >> 2);
  assert.equal(encQuant.fn(0x1000, 0x1100, 0x1200, 0x1300), -1);

  // vp8_fdct4x4_wht: mode > 1 -> -1
  assert.equal(encFdct.fn(0x1000, 0x1100, 2, 0x1200), -1);

  // vp8_bool_encode: prob=0, flags>1, out_cap overflow -> -1
  encBool.u32().fill(0, 0x1000 >> 2, (0x1000 >> 2) + 4);
  new Uint16Array(encBool.mem.buffer, 0x2000, 1)[0] = 0; // prob = 0 invalid
  assert.equal(encBool.fn(0x10000, 64, 0x1000, 0x2000, 1, 0), -1);
  new Uint16Array(encBool.mem.buffer, 0x2000, 1)[0] = 128;
  assert.equal(encBool.fn(0x10000, 64, 0x1000, 0x2000, 1, 2), -1);
  encBool.u32().fill(0, 0x1000 >> 2, (0x1000 >> 2) + 4);
  assert.equal(encBool.fn(0x10000, 2, 0x1000, 0x2000, 1, 1), -1); // flush needs >= 4 bytes

  // vp8_coeff_tree_encode: plane=4, init_ctx=3, |qcoef|>2114 -> -1
  encCoeff.u32().fill(0, 0x1000 >> 2, (0x1000 >> 2) + 4);
  encCoeff.u8().set(DEFAULT_COEFF_PROBS, 0x2000);
  encCoeff.i16().fill(0, 0x3100 >> 1, (0x3100 >> 1) + 16);
  const cCfg = encCoeff.u32();
  cCfg.set([4, 0, 0, 0], 0x3000 >> 2);
  assert.equal(encCoeff.fn(0x10000, 64, 0x1000, 0x2000, 0x3000, 0x3100), -1);
  cCfg.set([0, 1, 3, 0], 0x3000 >> 2);
  assert.equal(encCoeff.fn(0x10000, 64, 0x1000, 0x2000, 0x3000, 0x3100), -1);
  cCfg.set([1, 0, 0, 0], 0x3000 >> 2);
  encCoeff.i16()[0x3100 >> 1] = 2115;
  assert.equal(encCoeff.fn(0x10000, 64, 0x1000, 0x2000, 0x3000, 0x3100), -1);
});

test("sealed Z3 proof for img/webp_riff_vp8_write@0.0.0/wasm32 proves when z3 is installed", () => {
  let hasZ3 = false;
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
    hasZ3 = true;
  } catch {
    hasZ3 = false;
  }
  if (!hasZ3) return;
  const out = execFileSync(
    process.execPath,
    [
      join(ROOT, "src", "cli.ts"),
      "prove",
      "--target",
      "wasm32",
      "--func",
      "webp_riff_vp8_write",
      "--dir",
      join(ROOT, "catalog", "img", "webp_riff_vp8_write@0.0.0", "wasm32"),
      "--solver",
      "z3",
      "--json",
    ],
    { encoding: "utf8" },
  );
  const receipt = JSON.parse(out) as { ok: boolean; verdict: string; vcs: { name: string; status: string }[] };
  assert.equal(receipt.ok, true);
  assert.equal(receipt.verdict, "PROVED");
  assert.ok(receipt.vcs.length > 0);
});
