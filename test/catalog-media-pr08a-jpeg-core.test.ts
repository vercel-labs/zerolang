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

const PR08A_BUNDLES = [
  "catalog/jpeg/marker_scan_parse@0.0.0",
  "catalog/jpeg/huffman_table_build@0.0.0",
  "catalog/jpeg/huffman_mcu_decode@0.0.0",
  "catalog/jpeg/idct_8x8_islow_i16@0.0.0",
  "catalog/jpeg/mcu_chroma_resample@0.0.0",
] as const;

const ITU_ZIGZAG = [
   0,  1,  8, 16,  9,  2,  3, 10, 17, 24, 32, 25, 18, 11,  4,  5,
  12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13,  6,  7, 14, 21, 28,
  35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
  58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function loadWasm(rel: string, exportName: string): {
  call: (args: number[]) => number;
  mem: Uint8Array;
  dv: DataView;
} {
  const hex = parseHexInput(readFileSync(join(ROOT, rel, "wasm32/code.hex"), "utf8"));
  assert.equal(hex.ok, true);
  const decoded = decodeWasmModule(Uint8Array.from(hex.bytes));
  assert.equal(decoded.ok, true);
  const inst = instantiateModule(decoded.module);
  assert.equal(inst.ok, true);
  const mem = inst.instance.memories[0]?.bytes ?? null;
  assert.ok(mem !== null);
  return {
    call: (args: number[]): number => {
      const r = callExport(inst.instance, exportName, args.map((n) => i32Val(n)));
      assert.equal(r.status, "returned", `${exportName} failed: ${r.status}`);
      assert.ok(r.values.length >= 1);
      return asI32(r.values[0]!);
    },
    mem,
    dv: new DataView(mem.buffer, mem.byteOffset, mem.byteLength),
  };
}

function makeJpegSeg(marker: number, payload: Uint8Array): Buffer {
  const out = Buffer.alloc(4 + payload.length);
  out[0] = 0xff;
  out[1] = marker;
  out.writeUInt16BE(payload.length + 2, 2);
  Buffer.from(payload).copy(out, 4);
  return out;
}

function buildEncMap(bits: Uint8Array, vals: Uint8Array): Map<number, [number, number]> {
  const m = new Map<number, [number, number]>();
  let code = 0;
  let off = 0;
  for (let l = 1; l <= 16; l++) {
    const c = bits[l - 1]!;
    for (let j = 0; j < c; j++) m.set(vals[off + j]!, [code + j, l]);
    code = (code + c) << 1;
    off += c;
  }
  return m;
}

function catBits(v: number): [number, number] {
  if (v === 0) return [0, 0];
  const av = Math.abs(v);
  let s = 0;
  while ((1 << s) <= av) s++;
  return [s, v > 0 ? v : v + ((1 << s) - 1)];
}

function encodeScan(
  blocks: ReadonlyArray<{ comp: number; coef: number[] }>,
  dcEnc: Map<number, [number, number]>,
  acEnc: Map<number, [number, number]>,
): Buffer {
  const stream: Array<[number, number]> = [];
  const preds = [0, 0, 0];
  for (const { comp, coef } of blocks) {
    const diff = coef[0]! - preds[comp]!;
    preds[comp] = coef[0]!;
    const [ds, db] = catBits(diff);
    stream.push(dcEnc.get(ds)!);
    if (ds > 0) stream.push([db, ds]);
    const zz = ITU_ZIGZAG.map((idx) => coef[idx]!);
    let last = 63;
    while (last > 0 && zz[last] === 0) last--;
    let k = 1;
    while (k <= last) {
      let run = 0;
      while (k <= last && zz[k] === 0) { run++; k++; }
      while (run >= 16) { stream.push(acEnc.get(0xf0)!); run -= 16; }
      const [as, ab] = catBits(zz[k]!);
      stream.push(acEnc.get((run << 4) | as)!);
      stream.push([ab, as]);
      k++;
    }
    if (last < 63) stream.push(acEnc.get(0x00)!);
  }
  const out: number[] = [];
  let buf = 0;
  let cnt = 0;
  for (const [v, n] of stream) {
    for (let i = n - 1; i >= 0; i--) {
      buf = (buf << 1) | ((v >>> i) & 1);
      cnt++;
      if (cnt === 8) {
        out.push(buf);
        if (buf === 0xff) out.push(0x00);
        buf = 0;
        cnt = 0;
      }
    }
  }
  if (cnt > 0) {
    const b = (buf << (8 - cnt)) | ((1 << (8 - cnt)) - 1);
    out.push(b);
    if (b === 0xff) out.push(0x00);
  }
  return Buffer.from(out);
}

describe("Phase 1 PR-08a: Production JPEG Core Decode Pipeline (5 bundles x 3 arches = 15 bundles)", () => {
  it("validates, statically verifies, executes live cases, and qualifies all 15 bundles across x86_64, arm64, and 16 MiB wasm32", () => {
    for (const rel of PR08A_BUNDLES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const dir = join(ROOT, rel, arch);
        const val = validateBundleDir(dir);
        assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
        const ver = verifyCatalogBundle(dir, true);
        assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.code}: ${ver.message}`);
        assert.equal(ver.cases?.failed ?? 0, 0, `${rel}/${arch} had failing cases`);
        if (arch !== "wasm32") {
          const qual = qualifyCatalogBundle(dir, join(ROOT, "catalog"));
          assert.equal(qual.status, "qualified", `${rel}/${arch} xplat failed: ${JSON.stringify(qual)}`);
        }
      }
    }
  });

  it("decodes a complete real compressed 16x16 4:2:0 JFIF JPEG end-to-end through all 5 verified routines with libjpeg-turbo ISLOW accuracy", () => {
    const msp = loadWasm("catalog/jpeg/marker_scan_parse@0.0.0", "marker_scan_parse");
    const htb = loadWasm("catalog/jpeg/huffman_table_build@0.0.0", "huffman_table_build");
    const hmd = loadWasm("catalog/jpeg/huffman_mcu_decode@0.0.0", "huffman_mcu_decode");
    const idct = loadWasm("catalog/jpeg/idct_8x8_islow_i16@0.0.0", "idct_8x8_islow_i16");
    const mcu = loadWasm("catalog/jpeg/mcu_chroma_resample@0.0.0", "mcu_chroma_resample");

    // 1. Construct a real JFIF 16x16 4:2:0 JPEG stream (4 Y blocks + 1 Cb + 1 Cr, including 0xFF00 byte stuffing!)
    const qLuma = Buffer.alloc(64, 16);
    const qChroma = Buffer.alloc(64, 16);
    const dcBits = Buffer.from([0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]);
    const dcVals = Buffer.from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    const acBits = Buffer.from([0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    const acVals = Buffer.from([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x11, 0x12, 0x13, 0x21, 0x22, 0x31, 0xf0, 0x07, 0x08]);

    // 4 distinct Y quadrants: TL bright (+30 -> Y=188), TR dark (-30 -> Y=68), BL gradient, BR neutral (0 -> Y=128)
    // Cb = -20 (YCbCr Cb=88 -> warm), Cr = +25 (YCbCr Cr=178 -> reddish)
    const mkBlk = (dc: number, ac1 = 0, ac8 = 0): number[] => {
      const b = new Array<number>(64).fill(0);
      b[0] = dc;
      b[1] = ac1;
      b[8] = ac8;
      return b;
    };
    const mcuBlocks = [
      { comp: 0, coef: mkBlk(30, 12, -8) },   // Y TL
      { comp: 0, coef: mkBlk(-30, -6, 4) },   // Y TR
      { comp: 0, coef: mkBlk(10, 255, 255) }, // Y BL (two 255s guarantee 0xFF00 byte stuffing!)
      { comp: 0, coef: mkBlk(0) },            // Y BR (pure flat Y=128!)
      { comp: 1, coef: mkBlk(-20) },          // Cb (flat 88)
      { comp: 2, coef: mkBlk(25) },           // Cr (flat 178)
    ];
    const scanBytes = encodeScan(mcuBlocks, buildEncMap(dcBits, dcVals), buildEncMap(acBits, acVals));
    assert.ok(scanBytes.includes(Buffer.from([0xff, 0x00])), "expected 0xFF00 byte stuffing in JPEG scan");

    const dqtPayload = Buffer.concat([Buffer.from([0x00]), qLuma, Buffer.from([0x01]), qChroma]);
    const dhtPayload = Buffer.concat([Buffer.from([0x00]), dcBits, dcVals, Buffer.from([0x10]), acBits, acVals]);
    const sof0Payload = Buffer.from([8, 0, 16, 0, 16, 3,  1, 0x22, 0,  2, 0x11, 1,  3, 0x11, 1]);
    const sosPayload = Buffer.from([3, 1, 0x00, 2, 0x00, 3, 0x00, 0, 63, 0]);
    const jpegStream = Buffer.concat([
      Buffer.from([0xff, 0xd8]),
      makeJpegSeg(0xe0, Buffer.from("JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00", "latin1")),
      makeJpegSeg(0xdb, dqtPayload),
      makeJpegSeg(0xc4, dhtPayload),
      makeJpegSeg(0xc0, sof0Payload),
      makeJpegSeg(0xda, sosPayload),
      scanBytes,
      Buffer.from([0xff, 0xd9]),
    ]);

    // Step 1: Parse JPEG markers, DQT, DHT, SOF0, SOS via jpeg/marker_scan_parse
    msp.mem.set(jpegStream, 131072);
    const parsedScanLen = msp.call([131072, jpegStream.length, 262144, 65536]);
    assert.equal(parsedScanLen, scanBytes.length);
    assert.equal(msp.dv.getUint32(65536 + 0, true), 16); // width
    assert.equal(msp.dv.getUint32(65536 + 4, true), 16); // height
    assert.equal(msp.dv.getUint32(65536 + 12, true), 3); // n_comp
    assert.equal(msp.dv.getUint32(65536 + 16, true), 0); // baseline SOF0
    const scanOff = msp.dv.getUint32(65536 + 24, true);
    const parsedScan = Buffer.from(jpegStream.subarray(scanOff, scanOff + parsedScanLen));
    assert.deepEqual(parsedScan, scanBytes);

    // Step 2: Build DC0 & AC0 canonical Huffman decode tables via jpeg/huffman_table_build
    const tablesBuf = Buffer.from(msp.mem.subarray(262144, 262144 + 2816));
    htb.mem.set(tablesBuf.subarray(512, 528), 65536);
    htb.mem.set(tablesBuf.subarray(528, 528 + 12), 131072);
    assert.equal(htb.call([65536, 131072, 12, 262144]), 12);
    const dcTbl = Buffer.from(htb.mem.subarray(262144, 262144 + 400));

    const acBase = 512 + 4 * 288;
    htb.mem.set(tablesBuf.subarray(acBase, acBase + 16), 65536);
    htb.mem.set(tablesBuf.subarray(acBase + 16, acBase + 32), 131072);
    assert.equal(htb.call([65536, 131072, 16, 262144]), 16);
    const acTbl = Buffer.from(htb.mem.subarray(262144, 262144 + 400));

    // Step 3 + 4: Decode all 6 blocks via jpeg/huffman_mcu_decode + ISLOW IDCT via jpeg/idct_8x8_islow_i16!
    hmd.mem.set(parsedScan, 131072);
    hmd.mem.set(dcTbl, 262144);
    hmd.mem.set(acTbl, 262656);
    const preds = [0, 0, 0];
    let bytePos = 0;
    let bitBuf = 0;
    let bitCnt = 0;
    const ySpatial = Buffer.alloc(256);
    const cbSpatial = Buffer.alloc(64);
    const crSpatial = Buffer.alloc(64);

    for (let bi = 0; bi < 6; bi++) {
      const comp = bi < 4 ? 0 : bi === 4 ? 1 : 2;
      hmd.dv.setUint32(65536 + 0, bytePos, true);
      hmd.dv.setUint32(65536 + 4, bitBuf, true);
      hmd.dv.setUint32(65536 + 8, bitCnt, true);
      hmd.dv.setInt32(65536 + 12, preds[comp]!, true);
      assert.equal(hmd.call([131072, parsedScan.length, 262144, 262656, 65536, 393216]), 0);
      bytePos = hmd.dv.getUint32(65536 + 0, true);
      bitBuf = hmd.dv.getUint32(65536 + 4, true);
      bitCnt = hmd.dv.getUint32(65536 + 8, true);
      preds[comp] = hmd.dv.getInt32(65536 + 12, true);

      // Verify decoded coefficients match original 64/64!
      for (let k = 0; k < 64; k++) {
        assert.equal(hmd.dv.getInt16(393216 + k * 2, true), mcuBlocks[bi]!.coef[k], `block ${bi} coef[${k}]`);
      }

      // Run pinned libjpeg-turbo ISLOW 8x8 integer IDCT!
      const qOff = comp === 0 ? 0 : 128;
      idct.mem.set(hmd.mem.subarray(393216, 393216 + 128), 65536);
      idct.mem.set(tablesBuf.subarray(qOff, qOff + 128), 66048);
      assert.equal(idct.call([65536, 66048, 131072, 262144]), 0);
      const spatial = Buffer.from(idct.mem.subarray(131072, 131072 + 64));
      if (bi < 4) spatial.copy(ySpatial, bi * 64);
      else if (bi === 4) spatial.copy(cbSpatial, 0);
      else spatial.copy(crSpatial, 0);
    }

    // Step 5: Resample 4:2:0 MCU -> strided RGBA8 via jpeg/mcu_chroma_resample!
    const dstStride = 16 * 4 + 8; // padded stride!
    const cfg = [16, 16, dstStride, 0, 0, 2, 2, 0];
    for (let i = 0; i < 8; i++) mcu.dv.setUint32(65536 + i * 4, cfg[i]!, true);
    mcu.mem.fill(0, 131072, 131072 + 16 * dstStride);
    mcu.mem.set(ySpatial, 262144);
    mcu.mem.set(cbSpatial, 262656);
    mcu.mem.set(crSpatial, 262912);
    assert.equal(mcu.call([131072, 16 * dstStride, 262144, 262656, 262912, 65536]), 256);

    // Check BR quadrant (flat Y=128, Cb=88 (-40), Cr=178 (+50)):
    // R = 128 + ((91881*50 + 32768) >> 16) = 198
    // G = 128 - ((22554*(-40) + 46802*50 + 32768) >> 16) = 106
    // B = 128 + ((116130*(-40) + 32768) >> 16) = 57
    const brOff = 131072 + 12 * dstStride + 12 * 4;
    assert.deepEqual(Array.from(mcu.mem.subarray(brOff, brOff + 4)), [198, 106, 57, 255]);
  });

  it("security regression (PR #1930): wasm32 SLEB128 bounds (+64 / +1 MiB) reject malformed ZRL-flood blocks fast and contain zero misencoded negative bounds", () => {
    // 1. Audit every i32.const across all 5 PR-08a wasm32 modules: none may decode to < 0 except -1 error sentinel.
    for (const rel of PR08A_BUNDLES) {
      const hex = readFileSync(join(ROOT, rel, "wasm32/code.hex"), "utf8");
      const parsed = parseHexInput(hex);
      assert.ok(parsed.ok, `parse ${rel}/wasm32`);
      const decoded = decodeWasmModuleAst(new Uint8Array(parsed.bytes));
      assert.ok(decoded.ok, `decode ${rel}/wasm32`);
      for (const body of decoded.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            assert.ok(
              typeof v !== "number" || v >= 0 || v === -1,
              `${rel}/wasm32 offset ${ins.offset}: unexpected negative i32.const ${v} (${ins.bytesHex})`,
            );
          }
        }
      }
    }

    // 2. Build 1-bit DC=0 table & 1-bit AC=0xF0 (ZRL) table and feed a 64 KiB all-zero ZRL-flood stream.
    //    With properly encoded +64 (0xC0 0x00), the 4th ZRL overflows k > 64 and returns -1 immediately.
    const htb = loadWasm("catalog/jpeg/huffman_table_build@0.0.0", "huffman_table_build");
    const hmd = loadWasm("catalog/jpeg/huffman_mcu_decode@0.0.0", "huffman_mcu_decode");
    const msp = loadWasm("catalog/jpeg/marker_scan_parse@0.0.0", "marker_scan_parse");

    htb.mem.fill(0, 65536, 65536 + 16);
    htb.mem[65536] = 1; // 1 code of length 1
    htb.mem[131072] = 0x00; // DC sym 0
    assert.equal(htb.call([65536, 131072, 1, 262144]), 1);
    const dcTbl = Buffer.from(htb.mem.subarray(262144, 262144 + 400));

    htb.mem.fill(0, 65536, 65536 + 16);
    htb.mem[65536] = 1; // length 1 -> 0xF0 (ZRL)
    htb.mem[65537] = 1; // length 2 -> 0x00 (EOB)
    htb.mem[131072] = 0xf0;
    htb.mem[131073] = 0x00;
    assert.equal(htb.call([65536, 131072, 2, 262144]), 2);
    const acTbl = Buffer.from(htb.mem.subarray(262144, 262144 + 400));

    const floodLen = 65536;
    hmd.mem.fill(0, 131072, 131072 + floodLen); // 524,288 consecutive 1-bit ZRL symbols!
    hmd.mem.set(dcTbl, 262144);
    hmd.mem.set(acTbl, 262656);
    hmd.mem.fill(0, 65536, 65536 + 24);
    const t0 = performance.now();
    assert.equal(hmd.call([131072, floodLen, 262144, 262656, 65536, 393216]), -1);
    assert.ok(performance.now() - t0 < 200, "malformed ZRL-flood block must fail closed immediately");

    // 3. Over-1-MiB input length (> 1048576) fails closed immediately on both wasm32 decoders.
    assert.equal(hmd.call([131072, 1048577, 262144, 262656, 65536, 393216]), -1);
    assert.equal(msp.call([131072, 1048577, 262144, 65536]), -1);
  });
});
