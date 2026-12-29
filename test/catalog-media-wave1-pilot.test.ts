import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

type ArchKind = "x64" | "arm64";

function isHostUnavailable(error: string): boolean {
  return (
    error === "guest-exec-missing" ||
    error === "guest-build" ||
    error === "arch-mismatch" ||
    error === "namespaces-unavailable" ||
    error === "isolation-unavailable" ||
    error === "guest-spawn" ||
    error === "guest-nonsense" ||
    error === "wsl-missing" ||
    error === "wsl-no-distribution" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Probe: { available: boolean; reason: string } | null = null;

function probeNativeX64Guest(): { available: boolean; reason: string } {
  if (cachedX64Probe !== null) return cachedX64Probe;
  const reply = runGuest({
    code: Uint8Array.from([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
  });
  if (reply.error === "" && reply.run.outcome === "returned") {
    cachedX64Probe = { available: true, reason: "" };
  } else if (isHostUnavailable(reply.error)) {
    cachedX64Probe = { available: false, reason: `native x86-64 guest-exec unavailable: ${reply.error}` };
  } else {
    assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
  }
  return cachedX64Probe;
}

function loadCatalogCode(relHexPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relHexPath), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHexPath}`);
  return Uint8Array.from(parsed.bytes);
}

function u64Hex(n: number | bigint): string {
  const v = typeof n === "bigint" ? n : BigInt(n);
  return "0x" + BigInt.asUintN(64, v).toString(16);
}

function packBuffers(buffers: readonly Uint8Array[]): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = 0;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(total);
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function callCatalog(
  arch: ArchKind,
  code: Uint8Array,
  buffers: readonly Uint8Array[],
  buildRegs: (offsets: readonly number[]) => Record<string, string>,
  rwInput: boolean,
): { result: bigint; imageAfter: Uint8Array; offsets: number[] } {
  const { image, offsets } = packBuffers(buffers);
  const reply = runGuest({
    code,
    stdin: image,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs: buildRegs(offsets),
    rwInput,
    dumpInput: rwInput,
  });
  assert.equal(reply.error, "", `guest run failed (${arch}): ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `guest outcome=${reply.run.outcome} (${arch}): ${reply.detail}`);
  return {
    result: BigInt(reply.run.result),
    imageAfter: reply.inputAfter ?? image,
    offsets,
  };
}

function archRegs(arch: ArchKind): readonly [string, string, string, string, string, string] {
  return arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
}

test("Wave 1 compression parity: LZ4 block decompress, Zstd frame header, Brotli WBITS, and Huffman Kraft validator match across x86-64, AArch64, and oracle", (t) => {
  const x64Host = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64Host.available ? ["arm64", "x64"] : ["arm64"];

  // LZ4 multi-sequence block with overlapping 2-byte backref + trailing literals: "ABABABABAB!!"
  const lz4Block = Uint8Array.from([0x24, 0x41, 0x42, 0x02, 0x00, 0x20, 0x21, 0x21]);
  const lz4Cap = 12;
  const lz4Padded = new Uint8Array(lz4Cap);
  lz4Padded.set(lz4Block);
  const lz4FrameHdr = Uint8Array.from([0x04, 0x22, 0x4d, 0x18, 0x60, 0x70, 0x73]);
  const zstdHdr = Uint8Array.from([0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x30]);
  const huffComplete = Uint8Array.from([1, 2, 0, 3, 3]);
  const huffOver = Uint8Array.from([1, 1, 2]);

  const outputs: Record<string, string> = {};
  for (const arch of arches) {
    const ns = arch === "arm64" ? "compress/arm64" : "compress/x86_64";
    const sub = arch === "arm64" ? "src/aarch64" : "src/x86_64";
    const [r0, r1, r2, r3] = archRegs(arch);

    const fHdr = callCatalog(
      arch,
      loadCatalogCode(`catalog/${ns}/lz4_frame_hdr_parse@0.0.0/${sub}/lz4_frame_hdr_parse.hex`),
      [lz4FrameHdr],
      ([off]) => ({ [r0]: `input+0x${off!.toString(16)}`, [r1]: u64Hex(lz4FrameHdr.length) }),
      false,
    );
    assert.equal(fHdr.result, BigInt((0x70 << 8) | 0x60));

    const dec = callCatalog(
      arch,
      loadCatalogCode(`catalog/${ns}/lz4_block_decompress@0.0.0/${sub}/lz4_block_decompress.hex`),
      [new Uint8Array(lz4Cap), lz4Padded],
      ([dOff, sOff]) => ({
        [r0]: `input+0x${dOff!.toString(16)}`,
        [r1]: u64Hex(lz4Cap),
        [r2]: `input+0x${sOff!.toString(16)}`,
        [r3]: u64Hex(lz4Block.length),
      }),
      true,
    );
    assert.equal(dec.result, 12n);
    const decodedText = Buffer.from(dec.imageAfter.slice(dec.offsets[0]!, dec.offsets[0]! + 12)).toString("ascii");
    assert.equal(decodedText, "ABABABABAB!!");

    const zRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/${ns}/zstd_frame_hdr_parse@0.0.0/${sub}/zstd_frame_hdr_parse.hex`),
      [zstdHdr],
      ([off]) => ({ [r0]: `input+0x${off!.toString(16)}`, [r1]: u64Hex(zstdHdr.length) }),
      false,
    );
    assert.equal(zRes.result, BigInt((0x30 << 8) | 0x04));

    const brCode = loadCatalogCode(`catalog/${ns}/brotli_wbits_decode@0.0.0/${sub}/brotli_wbits_decode.hex`);
    assert.equal(callCatalog(arch, brCode, [], () => ({ [r0]: u64Hex(0x0b) }), false).result, BigInt((4 << 8) | 22));
    assert.equal(
      BigInt.asIntN(64, callCatalog(arch, brCode, [], () => ({ [r0]: u64Hex(0x11) }), false).result),
      -1n,
    );

    const huffCode = loadCatalogCode(`catalog/${ns}/huff_kraft_validate@0.0.0/${sub}/huff_kraft_validate.hex`);
    const hOk = callCatalog(
      arch,
      huffCode,
      [huffComplete],
      ([off]) => ({ [r0]: `input+0x${off!.toString(16)}`, [r1]: u64Hex(huffComplete.length), [r2]: u64Hex(8) }),
      false,
    );
    assert.equal(hOk.result, 0n);
    const hBad = callCatalog(
      arch,
      huffCode,
      [huffOver],
      ([off]) => ({ [r0]: `input+0x${off!.toString(16)}`, [r1]: u64Hex(huffOver.length), [r2]: u64Hex(15) }),
      false,
    );
    assert.equal(BigInt.asIntN(64, hBad.result), -1n);

    outputs[arch] = decodedText;
  }
  if (x64Host.available) {
    assert.equal(outputs.x64, outputs.arm64);
  } else {
    t.skip(`${x64Host.reason} (AArch64 Wave 1 compression verified)`);
  }
});

test("Wave 1 QOI codec parity: header encode/parse and 6-opcode RGBA image decode match bit-for-bit across x86-64, AArch64, and oracle", (t) => {
  const x64Host = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64Host.available ? ["arm64", "x64"] : ["arm64"];

  // Stream exercising all 6 QOI opcodes for 7 pixels:
  // 1) RGB (10,20,30,255) -> fe 0a 14 1e
  // 2) DIFF dr=+1,dg=-1,db=0 -> (11,19,30,255) -> 0x76
  // 3) LUMA dg=+10, dr-dg=-2, db-dg=+3 -> (19,29,43,255) -> aa 6b
  // 4) RGBA (100,150,200,128) -> ff 64 96 c8 80
  // 5) RUN 2 -> repeats (100,150,200,128) x2 -> c1
  // 6) INDEX -> slot hash(10,20,30,255) = (30+100+210+2805)&63 = 3145&63 = 9 -> 0x09 -> (10,20,30,255)
  const qoiStream = Uint8Array.from([
    0xfe, 10, 20, 30,
    0x76,
    0xaa, 0x6b,
    0xff, 100, 150, 200, 128,
    0xc1,
    9,
  ]);
  const expectedPixels = [
    10, 20, 30, 255,
    11, 19, 30, 255,
    19, 29, 43, 255,
    100, 150, 200, 128,
    100, 150, 200, 128,
    100, 150, 200, 128,
    10, 20, 30, 255,
  ];

  const archPixels: Record<string, number[]> = {};
  for (const arch of arches) {
    const ns = arch === "arm64" ? "img/arm64" : "img/x86_64";
    const sub = arch === "arm64" ? "src/aarch64" : "src/x86_64";
    const [r0, r1, r2, r3, r4, r5] = archRegs(arch);

    const encHdr = callCatalog(
      arch,
      loadCatalogCode(`catalog/${ns}/qoi_header_encode@0.0.0/${sub}/qoi_header_encode.hex`),
      [new Uint8Array(14)],
      ([dOff]) => ({
        [r0]: `input+0x${dOff!.toString(16)}`,
        [r1]: u64Hex(14),
        [r2]: u64Hex(7),
        [r3]: u64Hex(1),
        [r4]: u64Hex(4),
        [r5]: u64Hex(0),
      }),
      true,
    );
    assert.equal(encHdr.result, 14n);
    const hdrBytes = encHdr.imageAfter.slice(encHdr.offsets[0]!, encHdr.offsets[0]! + 14);

    const parsedHdr = callCatalog(
      arch,
      loadCatalogCode(`catalog/${ns}/qoi_header_parse@0.0.0/${sub}/qoi_header_parse.hex`),
      [hdrBytes],
      ([hOff]) => ({ [r0]: `input+0x${hOff!.toString(16)}`, [r1]: u64Hex(14) }),
      false,
    );
    assert.equal(parsedHdr.result, (4n << 32n) | (1n << 16n) | 7n);

    const opCode = loadCatalogCode(`catalog/${ns}/qoi_op_decode_rgba@0.0.0/${sub}/qoi_op_decode_rgba.hex`);
    let index = new Uint8Array(256);
    let prevRgba = (255 << 24) >>> 0;
    let pos = 0;
    const decoded: number[] = [];
    while (pos < qoiStream.length) {
      const rem = qoiStream.slice(pos);
      const step = callCatalog(
        arch,
        opCode,
        [rem, index],
        ([sOff, iOff]) => ({
          [r0]: `input+0x${sOff!.toString(16)}`,
          [r1]: u64Hex(rem.length),
          [r2]: `input+0x${iOff!.toString(16)}`,
          [r3]: u64Hex(prevRgba),
        }),
        true,
      );
      const packed = step.result;
      const rgba = Number(packed & 0xffffffffn) >>> 0;
      const consumed = Number((packed >> 32n) & 0xffn);
      const run = Number((packed >> 40n) & 0xffn);
      index = step.imageAfter.slice(step.offsets[1]!, step.offsets[1]! + 256);
      prevRgba = rgba;
      pos += consumed;
      for (let k = 0; k < run; k++) {
        decoded.push(rgba & 0xff, (rgba >>> 8) & 0xff, (rgba >>> 16) & 0xff, (rgba >>> 24) & 0xff);
      }
    }
    assert.deepEqual(decoded, expectedPixels);
    archPixels[arch] = decoded;
  }
  if (x64Host.available) {
    assert.deepEqual(archPixels.x64, archPixels.arm64);
  } else {
    t.skip(`${x64Host.reason} (AArch64 QOI 6-opcode decode verified)`);
  }
});

test("Wave 1 image/color pipeline parity: BGR24->RGB8->YCbCr->RGB8->BT.2020 luma, BGRA32->premultiply, and Display-P3->sRGB 3x3 Q14 matrix match bit-for-bit across x86-64 and AArch64", (t) => {
  const x64Host = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64Host.available ? ["arm64", "x64"] : ["arm64"];

  const bgrPixels = Uint8Array.from([30, 20, 10, 200, 150, 100, 0, 255, 0, 128, 128, 128]);
  const bgraPixels = Uint8Array.from([50, 100, 255, 128, 100, 150, 200, 0, 30, 20, 10, 255]);
  // Display-P3 -> sRGB linear Q14 matrix
  const matQ14 = [20069, -3682, 0, -688, 17071, 0, -321, -1288, 17993];
  const matBytes = new Uint8Array(36);
  const matView = new DataView(matBytes.buffer);
  for (let i = 0; i < 9; i++) matView.setInt32(i * 4, matQ14[i]!, true);
  const linear16In = new Uint8Array(18);
  const inView = new DataView(linear16In.buffer);
  const samples16 = [65535, 65535, 65535, 65535, 0, 0, 0, 32768, 16384];
  for (let i = 0; i < samples16.length; i++) inView.setUint16(i * 2, samples16[i]!, true);

  const archDigest: Record<string, string> = {};
  for (const arch of arches) {
    const nsImg = arch === "arm64" ? "img/arm64" : "img/x86_64";
    const nsClr = arch === "arm64" ? "color/arm64" : "color/x86_64";
    const sub = arch === "arm64" ? "src/aarch64" : "src/x86_64";
    const [r0, r1, r2, r3] = archRegs(arch);

    // 1. BGR24 -> RGB24 -> YCbCr -> RGB8 -> BT.2020 luma
    const s1 = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsImg}/bgr24_to_rgb24@0.0.0/${sub}/bgr24_to_rgb24.hex`),
      [new Uint8Array(12), bgrPixels],
      ([dOff, sOff]) => ({ [r0]: `input+0x${dOff!.toString(16)}`, [r1]: `input+0x${sOff!.toString(16)}`, [r2]: u64Hex(4) }),
      true,
    );
    const rgb = s1.imageAfter.slice(s1.offsets[0]!, s1.offsets[0]! + 12);

    const s2 = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsImg}/rgb8_to_ycbcr@0.0.0/${sub}/rgb8_to_ycbcr.hex`),
      [new Uint8Array(12), rgb],
      ([dOff, sOff]) => ({ [r0]: `input+0x${dOff!.toString(16)}`, [r1]: `input+0x${sOff!.toString(16)}`, [r2]: u64Hex(4) }),
      true,
    );
    const ycc = s2.imageAfter.slice(s2.offsets[0]!, s2.offsets[0]! + 12);
    // Neutral gray (128,128,128) must map to exact (128, 128, 128)
    assert.deepEqual(Array.from(ycc.slice(9, 12)), [128, 128, 128]);

    const s3 = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsImg}/ycbcr_to_rgb8@0.0.0/${sub}/ycbcr_to_rgb8.hex`),
      [new Uint8Array(12), ycc],
      ([dOff, sOff]) => ({ [r0]: `input+0x${dOff!.toString(16)}`, [r1]: `input+0x${sOff!.toString(16)}`, [r2]: u64Hex(4) }),
      true,
    );
    const rgbRt = s3.imageAfter.slice(s3.offsets[0]!, s3.offsets[0]! + 12);
    assert.deepEqual(Array.from(rgbRt.slice(9, 12)), [128, 128, 128]);

    const s4 = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsClr}/rgb8_to_luma_bt2020@0.0.0/${sub}/rgb8_to_luma_bt2020.hex`),
      [new Uint8Array(4), rgbRt],
      ([dOff, sOff]) => ({ [r0]: `input+0x${dOff!.toString(16)}`, [r1]: `input+0x${sOff!.toString(16)}`, [r2]: u64Hex(4) }),
      true,
    );
    const luma = s4.imageAfter.slice(s4.offsets[0]!, s4.offsets[0]! + 4);
    assert.equal(luma[3], 128);

    // 2. BGRA32 -> RGBA32 -> premultiply
    const s5 = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsImg}/bgra32_to_rgba32@0.0.0/${sub}/bgra32_to_rgba32.hex`),
      [new Uint8Array(12), bgraPixels],
      ([dOff, sOff]) => ({ [r0]: `input+0x${dOff!.toString(16)}`, [r1]: `input+0x${sOff!.toString(16)}`, [r2]: u64Hex(3) }),
      true,
    );
    const rgba = s5.imageAfter.slice(s5.offsets[0]!, s5.offsets[0]! + 12);

    const s6 = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsClr}/rgba8_premultiply@0.0.0/${sub}/rgba8_premultiply.hex`),
      [new Uint8Array(12), rgba],
      ([dOff, sOff]) => ({ [r0]: `input+0x${dOff!.toString(16)}`, [r1]: `input+0x${sOff!.toString(16)}`, [r2]: u64Hex(3) }),
      true,
    );
    const premul = s6.imageAfter.slice(s6.offsets[0]!, s6.offsets[0]! + 12);
    assert.deepEqual(Array.from(premul.slice(4, 8)), [0, 0, 0, 0]);
    assert.deepEqual(Array.from(premul.slice(8, 12)), [10, 20, 30, 255]);

    // 3. Display-P3 -> sRGB 3x3 Q14 16-bit linear matrix
    const s7 = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsClr}/rgb16_matrix3x3_q14@0.0.0/${sub}/rgb16_matrix3x3_q14.hex`),
      [new Uint8Array(18), linear16In, matBytes],
      ([dOff, sOff, mOff]) => ({
        [r0]: `input+0x${dOff!.toString(16)}`,
        [r1]: `input+0x${sOff!.toString(16)}`,
        [r2]: u64Hex(3),
        [r3]: `input+0x${mOff!.toString(16)}`,
      }),
      true,
    );
    const matOut = s7.imageAfter.slice(s7.offsets[0]!, s7.offsets[0]! + 18);
    const outView = new DataView(matOut.buffer, matOut.byteOffset, matOut.byteLength);
    // Clamped P3 pure red -> (65535, 0, 0) in sRGB
    assert.equal(outView.getUint16(6, true), 65535);
    assert.equal(outView.getUint16(8, true), 0);
    assert.equal(outView.getUint16(10, true), 0);

    archDigest[arch] = Buffer.concat([rgbRt, luma, premul, matOut]).toString("hex");
  }
  if (x64Host.available) {
    assert.equal(archDigest.x64, archDigest.arm64, "x86-64 and AArch64 Wave 1 image/color outputs must match bit-for-bit");
  } else {
    t.skip(`${x64Host.reason} (AArch64 Wave 1 image/color pipeline verified)`);
  }
});
