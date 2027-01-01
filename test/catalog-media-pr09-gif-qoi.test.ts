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
import { qualifyCatalogBundle } from "../src/xplat/index.ts";

const ROOT = join(import.meta.dirname, "..");

const PR09_BUNDLES = [
  "catalog/img/qoi_decode_rgba@0.0.0",
  "catalog/img/qoi_encode_rgba@0.0.0",
  "catalog/img/gif_lzw_decode@0.0.0",
  "catalog/img/gif_lzw_encode@0.0.0",
  "catalog/img/gif_frame_composite_rgba@0.0.0",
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

describe("Phase 1 PR-09: Production GIF89a LZW + Compositor & QOI Codec (5 bundles x 3 arches = 15 bundles)", () => {
  it("validates, statically verifies, executes live cases, audits wasm32 SLEB128 bounds, and qualifies all 15 bundles", () => {
    for (const rel of PR09_BUNDLES) {
      const dir = join(ROOT, rel);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${rel}: validate failed`);

      // Audit every wasm32 i32.const immediate: no misencoded negative bounds (only -1 sentinel and 0xFF000000 alpha mask allowed).
      const hex = readFileSync(join(dir, "wasm32/code.hex"), "utf8");
      const parsed = parseHexInput(hex);
      assert.ok(parsed.ok, `parse ${rel}/wasm32`);
      const ast = decodeWasmModuleAst(new Uint8Array(parsed.bytes));
      assert.ok(ast.ok, `decode ${rel}/wasm32`);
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
        const res = verifyCatalogBundle(adir, true);
        assert.equal(res.ok, true, `${rel}/${arch}: ${res.code} ${res.message ?? ""}`);
        assert.equal(res.cases?.failed ?? 0, 0, `${rel}/${arch} had failing cases`);
        if (arch !== "wasm32") {
          const q = qualifyCatalogBundle(adir, join(ROOT, "catalog"));
          assert.equal(q.status, "qualified", `${rel}/${arch}: qualify failed (${q.status})`);
        }
      }
    }
  });

  it("round-trips a 16x16 RGBA image losslessly through img/qoi_encode_rgba -> img/qoi_decode_rgba (all 6 QOI opcodes)", () => {
    const qenc = loadWasm("catalog/img/qoi_encode_rgba@0.0.0", "qoi_encode_rgba");
    const qdec = loadWasm("catalog/img/qoi_decode_rgba@0.0.0", "qoi_decode_rgba");

    const W = 16;
    const H = 16;
    const src = Buffer.alloc(W * H * 4);
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        const o = (y * W + x) * 4;
        if (y < 4) {
          // Constant band -> exercises QOI_OP_RUN up to 62 & 64!
          src[o] = 10; src[o + 1] = 20; src[o + 2] = 30; src[o + 3] = 255;
        } else if (y < 8) {
          // Gentle +/-1..2 gradient -> exercises QOI_OP_DIFF & QOI_OP_LUMA!
          src[o] = (10 + x) & 255; src[o + 1] = (20 + y * 2) & 255; src[o + 2] = (30 + x - y) & 255; src[o + 3] = 255;
        } else if (y < 12) {
          // Repeating palette -> exercises QOI_OP_INDEX & QOI_OP_RGB!
          const p = (x ^ y) & 3;
          src[o] = p * 70; src[o + 1] = (3 - p) * 60; src[o + 2] = (p * 91) & 255; src[o + 3] = 255;
        } else {
          // Varying alpha -> exercises QOI_OP_RGBA!
          src[o] = (x * 16) & 255; src[o + 1] = (y * 16) & 255; src[o + 2] = 200; src[o + 3] = (x * 17) & 255;
        }
      }
    }

    // Encode RGBA -> QOI
    qenc.dv.setUint32(65536 + 0, W, true);
    qenc.dv.setUint32(65536 + 4, H, true);
    qenc.dv.setUint32(65536 + 8, 4, true);
    qenc.dv.setUint32(65536 + 12, 0, true);
    qenc.mem.set(src, 131072);
    const encCap = 4096;
    const encLen = qenc.call([131072, src.length, 262144, encCap, 393216, 65536]);
    assert.ok(encLen > 22 && encLen < src.length, `expected QOI compression, got ${encLen} vs ${src.length}`);
    const qoiBytes = Buffer.from(qenc.mem.subarray(262144, 262144 + encLen));

    // Decode QOI -> RGBA and assert 100% bit-exact lossless match!
    qdec.mem.set(qoiBytes, 131072);
    const pxDecoded = qdec.call([131072, qoiBytes.length, 262144, src.length, 393216, 65536]);
    assert.equal(pxDecoded, W * H);
    assert.equal(qdec.dv.getUint32(65536 + 0, true), W);
    assert.equal(qdec.dv.getUint32(65536 + 4, true), H);
    assert.equal(qdec.dv.getUint32(65536 + 8, true), 4);
    assert.equal(qdec.dv.getUint32(65536 + 12, true), 0);
    assert.deepEqual(Buffer.from(qdec.mem.subarray(262144, 262144 + src.length)), src);
  });

  it("round-trips a 2-frame animated 4-pass interlaced GIF89a pipeline (gif_lzw_encode -> gif_lzw_decode -> gif_frame_composite_rgba)", () => {
    const lzwEnc = loadWasm("catalog/img/gif_lzw_encode@0.0.0", "gif_lzw_encode");
    const lzwDec = loadWasm("catalog/img/gif_lzw_decode@0.0.0", "gif_lzw_decode");
    const comp = loadWasm("catalog/img/gif_frame_composite_rgba@0.0.0", "gif_frame_composite_rgba");

    // 16-color palette (min_code_size = 4)
    const pal = Buffer.alloc(768);
    for (let i = 0; i < 16; i++) {
      pal[i * 3] = (i * 17) & 255;
      pal[i * 3 + 1] = ((15 - i) * 17) & 255;
      pal[i * 3 + 2] = ((i * 53) + 20) & 255;
    }

    // Frame 0: 16x16 full canvas, 4-pass interlaced, opaque (trans_idx=256), disposal=2
    const cw = 16;
    const ch = 16;
    const frame0 = Buffer.alloc(cw * ch);
    for (let i = 0; i < frame0.length; i++) frame0[i] = (i + (i >> 4)) & 15;

    // Compress Frame 0 via gif_lzw_encode, then decompress via gif_lzw_decode
    lzwEnc.mem.set(frame0, 65536);
    const enc0Len = lzwEnc.call([65536, frame0.length, 131072, 4096, 4, 262144]);
    assert.ok(enc0Len > 0 && enc0Len < frame0.length);
    const enc0 = Buffer.from(lzwEnc.mem.subarray(131072, 131072 + enc0Len));

    lzwDec.mem.set(enc0, 65536);
    const dec0Len = lzwDec.call([65536, enc0.length, 131072, frame0.length, 4, 262144]);
    assert.equal(dec0Len, frame0.length);
    const dec0 = Buffer.from(lzwDec.mem.subarray(131072, 131072 + dec0Len));
    assert.deepEqual(dec0, frame0);

    // Composite Frame 0 (4-pass interlaced!) onto canvas
    const canvasLen = cw * ch * 4;
    comp.mem.fill(0, 131072, 131072 + canvasLen);
    comp.mem.set(dec0, 262144);
    comp.mem.set(pal, 393216);
    const cfg0 = [cw, ch, 0, 0, cw, ch, 256, 1, 2, 0xff000000, 16, 0];
    for (let i = 0; i < 12; i++) comp.dv.setUint32(65536 + i * 4, cfg0[i]!, true);
    assert.equal(comp.call([131072, canvasLen, 262144, dec0.length, 393216, 65536]), cw * ch);
    const afterFrame0 = Buffer.from(comp.mem.subarray(131072, 131072 + canvasLen));

    // Frame 1: 8x8 animated overlay at (4, 4), progressive, trans_idx=0 (keeps Frame 0 pixels where idx==0!), disposal=1
    const frame1 = Buffer.alloc(64);
    let nonTrans = 0;
    for (let i = 0; i < 64; i++) {
      frame1[i] = (i % 3 === 0) ? 0 : ((i % 15) + 1);
      if (frame1[i] !== 0) nonTrans++;
    }
    lzwEnc.mem.set(frame1, 65536);
    const enc1Len = lzwEnc.call([65536, frame1.length, 131072, 4096, 4, 262144]);
    assert.ok(enc1Len > 0);
    lzwDec.mem.set(lzwEnc.mem.subarray(131072, 131072 + enc1Len), 65536);
    assert.equal(lzwDec.call([65536, enc1Len, 131072, frame1.length, 4, 262144]), frame1.length);
    const dec1 = Buffer.from(lzwDec.mem.subarray(131072, 131072 + frame1.length));
    assert.deepEqual(dec1, frame1);

    comp.mem.set(dec1, 262144);
    const cfg1 = [cw, ch, 4, 4, 8, 8, 0, 0, 1, 0, 16, 0];
    for (let i = 0; i < 12; i++) comp.dv.setUint32(65536 + i * 4, cfg1[i]!, true);
    assert.equal(comp.call([131072, canvasLen, 262144, dec1.length, 393216, 65536]), nonTrans);
    const afterFrame1 = Buffer.from(comp.mem.subarray(131072, 131072 + canvasLen));

    // Pixel (4,4) had frame1[0]==0 (transparent) -> MUST preserve Frame 0 pixel!
    const p44 = (4 * cw + 4) * 4;
    assert.deepEqual(afterFrame1.subarray(p44, p44 + 4), afterFrame0.subarray(p44, p44 + 4));
    // Pixel (5,4) had frame1[1]==2 (opaque) -> MUST equal pal[2]!
    const p54 = (4 * cw + 5) * 4;
    assert.deepEqual(Array.from(afterFrame1.subarray(p54, p54 + 4)), [pal[6]!, pal[7]!, pal[8]!, 255]);
  });

  it("review regressions (PR #1939): gif_lzw_encode widens EOI on code-width boundary and qoi_decode_rgba updates index on RUN", () => {
    const lzwEnc = loadWasm("catalog/img/gif_lzw_encode@0.0.0", "gif_lzw_encode");
    const lzwDec = loadWasm("catalog/img/gif_lzw_decode@0.0.0", "gif_lzw_decode");
    const edgeData = Buffer.from([0, 1, 2]);
    lzwEnc.mem.set(edgeData, 65536);
    const encLen = lzwEnc.call([65536, edgeData.length, 131072, 64, 2, 262144]);
    assert.equal(encLen, 2);
    assert.deepEqual(Array.from(lzwEnc.mem.subarray(131072, 131072 + encLen)), [0x44, 0x54]);
    lzwDec.mem.set(lzwEnc.mem.subarray(131072, 131072 + encLen), 65536);
    const decLen = lzwDec.call([65536, encLen, 131072, 16, 2, 262144]);
    assert.equal(decLen, edgeData.length);
    assert.deepEqual(Buffer.from(lzwDec.mem.subarray(131072, 131072 + decLen)), edgeData);

    const qdec = loadWasm("catalog/img/qoi_decode_rgba@0.0.0", "qoi_decode_rgba");
    const qoiRunIdx = Buffer.concat([
      Buffer.from("qoif"),
      Buffer.from([0, 0, 0, 2, 0, 0, 0, 1, 4, 0]),
      Buffer.from([0xc0, 0x35]),
      Buffer.from([0, 0, 0, 0, 0, 0, 0, 1]),
    ]);
    qdec.mem.set(qoiRunIdx, 131072);
    assert.equal(qdec.call([131072, qoiRunIdx.length, 262144, 8, 393216, 65536]), 2);
    assert.deepEqual(Array.from(qdec.mem.subarray(262144, 262144 + 8)), [0, 0, 0, 255, 0, 0, 0, 255]);
  });
});
