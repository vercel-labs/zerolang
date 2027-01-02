import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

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

const ROOT = join(import.meta.dirname, "..");

const PR12_BUNDLES = [
  "catalog/audio/fft_radix2_inplace_f32@0.0.0",
  "catalog/audio/rfft_f32@0.0.0",
  "catalog/audio/sinc_kaiser_taps_f32@0.0.0",
  "catalog/img/fft2d_f32@0.0.0",
  "catalog/img/blur_gaussian_rgba8@0.0.0",
  "catalog/img/resize_lanczos3_2d_rgba8@0.0.0",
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
    f32: new Float32Array(mem.bytes.buffer, mem.bytes.byteOffset, mem.bytes.byteLength >> 2),
    call(args: number[]): number {
      const vals: WasmValue[] = args.map((v) => i32Val(v | 0));
      const res = callExport(inst.instance, exportName, vals);
      assert.equal(res.status, "returned", `${exportName} did not return: ${res.status}`);
      assert.equal(res.values[0]?.tag, VAL_I32);
      return res.values[0]!.a | 0;
    },
  };
}

describe("Phase 1 PR-12: Spectral DSP (FFT, RFFT, Kaiser-sinc, 2D FFT) & 2D filtering (Gaussian blur, Lanczos-3 resize)", () => {
  it("validates, statically verifies (x86_64, arm64, wasm32), and passes public tests + SLEB128 audit for all 6 bundles", () => {
    for (const rel of PR12_BUNDLES) {
      const abs = join(ROOT, rel);
      const val = validateBundleDir(abs);
      assert.equal(val.ok, true, `${rel} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);

      const parsed = parseHexInput(readFileSync(join(abs, "wasm32/code.hex"), "utf8"));
      assert.ok(parsed.ok, `${rel}/wasm32 hex parse`);
      const dec = decodeWasmModuleAst(new Uint8Array(parsed.bytes));
      assert.equal(dec.ok, true, `${rel}/wasm32 ast decode`);
      for (const body of dec.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            assert.ok(
              typeof v !== "number" || v >= 0 || v === -1 || v === -32768,
              `${rel}/wasm32 off ${ins.offset}: unexpected negative i32.const ${v} (${ins.bytesHex})`,
            );
          }
        }
      }

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const rep = verifyCatalogBundle(join(abs, arch), true);
        assert.equal(rep.ok, true, `${rel} (${arch}) verify failed: ${rep.code} ${rep.message}`);
      }
    }
  });

  it("Kill Gate 1: audio/fft_radix2_inplace_f32 and audio/rfft_f32 achieve < 1e-5 relative L2 accuracy and satisfy Parseval's theorem", () => {
    const fft = loadWasm("catalog/audio/fft_radix2_inplace_f32@0.0.0", "fft_radix2_inplace_f32");
    const rfft = loadWasm("catalog/audio/rfft_f32@0.0.0", "rfft_f32");

    // N=256 complex FFT forward + Parseval + inverse round-trip
    const n1 = 256;
    const orig = new Float32Array(n1 * 2);
    let eTime = 0;
    for (let i = 0; i < n1; i++) {
      const re = Math.sin(0.27 * i + 0.4) + 0.3 * Math.cos(1.19 * i);
      const im = Math.cos(0.53 * i - 0.8) - 0.2 * Math.sin(0.91 * i);
      orig[2 * i] = re;
      orig[2 * i + 1] = im;
      eTime += orig[2 * i]! * orig[2 * i]! + orig[2 * i + 1]! * orig[2 * i + 1]!;
    }
    fft.f32.set(orig, 65536 >> 2);
    assert.equal(fft.call([65536, n1 * 8, n1, 0]), 0);
    let eFreq = 0;
    for (let i = 0; i < n1 * 2; i++) {
      const v = fft.f32[(65536 >> 2) + i]!;
      eFreq += v * v;
    }
    assert.ok(Math.abs(eFreq / n1 - eTime) / eTime < 1e-5, `Parseval mismatch: ${eFreq / n1} vs ${eTime}`);
    assert.equal(fft.call([65536, n1 * 8, n1, 1]), 0);
    let errNum = 0;
    for (let i = 0; i < n1 * 2; i++) {
      const d = fft.f32[(65536 >> 2) + i]! - orig[i]!;
      errNum += d * d;
    }
    assert.ok(Math.sqrt(errNum / eTime) < 1e-5, "FFT N=256 round-trip error >= 1e-5");

    // N=256 real FFT -> inverse round-trip
    const n2 = 256;
    const rx = new Float32Array(n2);
    let rDen = 0;
    for (let i = 0; i < n2; i++) {
      rx[i] = Math.sin(0.19 * i) + 0.5 * Math.cos(0.73 * i + 0.3);
      rDen += rx[i]! * rx[i]!;
    }
    rfft.f32.set(rx, 65536 >> 2);
    assert.equal(rfft.call([65536, n2 * 4, 196608, (n2 + 2) * 4, n2, 0]), 0);
    assert.equal(rfft.call([196608, (n2 + 2) * 4, 327680, n2 * 4, n2, 1]), 0);
    let rNum = 0;
    for (let i = 0; i < n2; i++) {
      const d = rfft.f32[(327680 >> 2) + i]! - rx[i]!;
      rNum += d * d;
    }
    assert.ok(Math.sqrt(rNum / rDen) < 1e-5, "RFFT N=256 round-trip error >= 1e-5");
    // Fail-closed wraparound & invalid N
    assert.equal(fft.call([65536, 48, 6, 0]), -1);
    assert.equal(rfft.call([0x01000000 - 4, 64, 196608, 72, 16, 0]), -1);
  });

  it("audio/sinc_kaiser_taps_f32 generates symmetric unity-DC Kaiser-Bessel FIR kernels with > 80 dB stopband attenuation", () => {
    const kaiser = loadWasm("catalog/audio/sinc_kaiser_taps_f32@0.0.0", "sinc_kaiser_taps_f32");
    const nt = 63;
    kaiser.dv.setUint32(65536, nt, true);
    kaiser.dv.setFloat32(65540, 0.2, true);
    kaiser.dv.setFloat32(65544, 8.6, true);
    kaiser.dv.setUint32(65548, 0, true);
    assert.equal(kaiser.call([65536, 131072, nt * 4]), 0);
    const taps = Array.from(kaiser.f32.subarray(131072 >> 2, (131072 >> 2) + nt));
    const dc = taps.reduce((a, b) => a + b, 0);
    assert.ok(Math.abs(dc - 1.0) < 1e-5, `DC gain=${dc}`);
    for (let i = 0; i < nt; i++) {
      assert.ok(Math.abs(taps[i]! - taps[nt - 1 - i]!) < 1e-6, `asymmetric tap ${i}`);
    }
    let re = 0;
    let im = 0;
    for (let i = 0; i < nt; i++) {
      const ang = -2 * Math.PI * 0.4 * i;
      re += taps[i]! * Math.cos(ang);
      im += taps[i]! * Math.sin(ang);
    }
    const magDb = 20 * Math.log10(Math.hypot(re, im));
    assert.ok(magDb < -80, `stopband attenuation ${magDb.toFixed(1)} dB expected < -80 dB`);
    kaiser.dv.setFloat32(65540, Number.NaN, true);
    assert.equal(kaiser.call([65536, 131072, nt * 4]), -1);
  });

  it("img/fft2d_f32 round-trips 16x8 complex grids with < 1e-5 relative L2 error", () => {
    const f2d = loadWasm("catalog/img/fft2d_f32@0.0.0", "fft2d_f32");
    const w = 16;
    const h = 8;
    const orig = new Float32Array(w * h * 2);
    let den = 0;
    for (let i = 0; i < w * h; i++) {
      orig[2 * i] = Math.sin(0.21 * i) * Math.cos(0.07 * i);
      orig[2 * i + 1] = Math.cos(0.37 * i) * 0.5;
      den += orig[2 * i]! * orig[2 * i]! + orig[2 * i + 1]! * orig[2 * i + 1]!;
    }
    f2d.f32.set(orig, 65536 >> 2);
    assert.equal(f2d.call([65536, w * h * 8, w, h, 0]), 0);
    assert.equal(f2d.call([65536, w * h * 8, w, h, 1]), 0);
    let num = 0;
    for (let i = 0; i < orig.length; i++) {
      const d = f2d.f32[(65536 >> 2) + i]! - orig[i]!;
      num += d * d;
    }
    assert.ok(Math.sqrt(num / den) < 1e-5);
  });

  it("img/blur_gaussian_rgba8 and img/resize_lanczos3_2d_rgba8 preserve flat colors, symmetry, and 1:1 identity bit-exactly", () => {
    const gblur = loadWasm("catalog/img/blur_gaussian_rgba8@0.0.0", "blur_gaussian_rgba8");
    const l3 = loadWasm("catalog/img/resize_lanczos3_2d_rgba8@0.0.0", "resize_lanczos3_2d_rgba8");

    const w = 9;
    const h = 9;
    const src = new Uint8Array(w * h * 4);
    for (let i = 0; i < w * h; i++) src[i * 4 + 3] = 255;
    src[(4 * w + 4) * 4] = 255;
    gblur.mem.set(src, 65536);
    gblur.dv.setUint32(393216, w, true);
    gblur.dv.setUint32(393220, h, true);
    gblur.dv.setFloat32(393224, 1.5, true);
    gblur.dv.setUint32(393228, 3, true);
    assert.equal(gblur.call([65536, src.length, 131072, src.length, 393216, 458752]), 0);
    assert.equal(gblur.mem[131072 + (4 * w + 3) * 4], gblur.mem[131072 + (4 * w + 5) * 4]);
    assert.equal(gblur.mem[131072 + (3 * w + 4) * 4], gblur.mem[131072 + (5 * w + 4) * 4]);
    assert.ok(gblur.mem[131072 + (4 * w + 4) * 4]! > gblur.mem[131072 + (4 * w + 3) * 4]!);

    const sw = 8;
    const sh = 6;
    const img = new Uint8Array(sw * sh * 4);
    for (let i = 0; i < img.length; i++) img[i] = (i * 53 + 19) & 255;
    l3.mem.set(img, 65536);
    l3.dv.setUint32(393216, sw, true);
    l3.dv.setUint32(393220, sh, true);
    l3.dv.setUint32(393224, sw, true);
    l3.dv.setUint32(393228, sh, true);
    assert.equal(l3.call([65536, img.length, 131072, img.length, 393216, 458752]), 0);
    assert.deepEqual(Buffer.from(l3.mem.subarray(131072, 131072 + img.length)), Buffer.from(img));

    const flat = new Uint8Array(4 * 4 * 4);
    for (let i = 0; i < 16; i++) flat.set([77, 144, 211, 230], i * 4);
    l3.mem.set(flat, 65536);
    l3.dv.setUint32(393216, 4, true);
    l3.dv.setUint32(393220, 4, true);
    l3.dv.setUint32(393224, 9, true);
    l3.dv.setUint32(393228, 7, true);
    assert.equal(l3.call([65536, flat.length, 131072, 9 * 7 * 4, 393216, 458752]), 0);
    for (let i = 0; i < 9 * 7; i++) {
      assert.deepEqual(Array.from(l3.mem.subarray(131072 + i * 4, 131072 + i * 4 + 4)), [77, 144, 211, 230]);
    }
    assert.equal(l3.call([0x01000000 - 4, 64, 131072, 64, 393216, 458752]), -1);
    assert.equal(gblur.call([0x01000000 - 4, 64, 131072, 64, 393216, 458752]), -1);
  });
});
