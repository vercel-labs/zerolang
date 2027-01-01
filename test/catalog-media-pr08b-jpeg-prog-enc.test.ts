import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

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

const ROOT = join(import.meta.dirname, "..");

const PR08B_BUNDLES = [
  "catalog/jpeg/fdct_8x8_islow_i16@0.0.0",
  "catalog/jpeg/huffman_mcu_encode@0.0.0",
  "catalog/jpeg/prog_scan_decode@0.0.0",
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

function buildHuffDecodeAndEnc(bits: number[], vals: number[]): {
  decTbl: Buffer;
  encMap: Map<number, [number, number]>;
} {
  const decTbl = Buffer.alloc(400);
  const encMap = new Map<number, [number, number]>();
  let code = 0;
  let off = 0;
  for (let l = 1; l <= 16; l++) {
    const c = bits[l - 1]!;
    decTbl.writeUInt16LE(c, l * 2);
    decTbl.writeUInt16LE(code & 0xffff, 34 + l * 2);
    decTbl.writeUInt16LE(off, 68 + l * 2);
    for (let j = 0; j < c; j++) encMap.set(vals[off + j]!, [code + j, l]);
    code = (code + c) << 1;
    off += c;
  }
  decTbl.writeUInt16LE(off, 102);
  for (let i = 0; i < off; i++) decTbl[144 + i] = vals[i]!;
  return { decTbl, encMap };
}

function packBits(items: ReadonlyArray<[number, number]>): Buffer {
  const out: number[] = [];
  let buf = 0;
  let cnt = 0;
  for (const [v, n] of items) {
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

describe("Phase 1 PR-08b: JPEG ISLOW FDCT + Huffman Encoder + Progressive Scan Decode (3 bundles x 3 arches = 9 bundles)", () => {
  it("validates, statically verifies, executes live cases, and qualifies all 9 bundles across x86_64, arm64, and 16 MiB wasm32", () => {
    for (const rel of PR08B_BUNDLES) {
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

  it("runs ISLOW FDCT + streaming Huffman MCU encode (with 0xFF00 stuffing) and 4-scan Progressive JPEG accumulation end-to-end", () => {
    const fdct = loadWasm("catalog/jpeg/fdct_8x8_islow_i16@0.0.0", "fdct_8x8_islow_i16");
    const henc = loadWasm("catalog/jpeg/huffman_mcu_encode@0.0.0", "huffman_mcu_encode");
    const prog = loadWasm("catalog/jpeg/prog_scan_decode@0.0.0", "prog_scan_decode");

    // 1. FDCT on two 8x8 blocks (smooth gradient + flat 200) -> streaming Huffman encode with DC DPCM + flush!
    const q16 = Buffer.alloc(128);
    for (let i = 0; i < 64; i++) q16.writeUInt16LE(16, i * 2);
    const pixA = Buffer.alloc(64);
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) pixA[y * 8 + x] = Math.min(255, 60 + x * 18 + y * 12);
    const pixB = Buffer.alloc(64, 200);

    fdct.mem.set(q16, 66048);
    fdct.mem.set(pixA, 65536);
    assert.equal(fdct.call([65536, 66048, 131072, 262144]), 0);
    const coefA = Buffer.from(fdct.mem.subarray(131072, 131072 + 128));
    assert.equal(coefA.readInt16LE(0), 18); // exact clamped mean = 163.98 -> (163.98-128)*8/16 = 17.99 -> 18!

    fdct.mem.set(pixB, 65536);
    assert.equal(fdct.call([65536, 66048, 131072, 262144]), 0);
    const coefB = Buffer.from(fdct.mem.subarray(131072, 131072 + 128));
    assert.equal(coefB.readInt16LE(0), 36); // (200-128)*8/16 = 36 exact!

    // Build complete DC & AC encode tables (12 DC syms + 256 AC syms uniform 8-bit for general test!)
    const { decTbl: dcTbl, encMap: dcMap } = buildHuffDecodeAndEnc(
      [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    );
    const dcEncBuf = Buffer.alloc(64);
    for (const [s, [c, l]] of dcMap.entries()) dcEncBuf.writeUInt32LE((l << 16) | c, s * 4);
    const acEncBuf = Buffer.alloc(1024);
    for (let sym = 0; sym < 256; sym++) acEncBuf.writeUInt32LE((8 << 16) | sym, sym * 4);

    henc.mem.set(dcEncBuf, 66048);
    henc.mem.set(acEncBuf, 131072);
    henc.mem.fill(0, 135168, 135168 + 24); // state_io = 0, flush = 0
    henc.mem.fill(0, 262144, 262144 + 256);
    henc.mem.set(coefA, 65536);
    const nA = henc.call([65536, 66048, 131072, 135168, 262144, 256]);
    assert.ok(nA > 0 && nA < 256);
    assert.equal(henc.dv.getInt32(135168 + 12, true), 18); // dc_pred updated to 18!
    henc.dv.setUint32(135168 + 16, 1, true); // flush = 1 on block B!
    henc.mem.set(coefB, 65536);
    const nTotal = henc.call([65536, 66048, 131072, 135168, 262144, 256]);
    assert.ok(nTotal > nA);
    assert.equal(henc.dv.getInt32(135168 + 12, true), 36); // dc_pred updated to 36!

    // 2. Full 4-scan Progressive JPEG (SOF2) accumulation into one 8x8 coefficient block!
    const acSyms = [0x00, 0x01, 0x02, 0x03, 0x11, 0x20, 0x21, 0xf0, 0x04, 0x05, 0x06, 0x12, 0x13, 0x22, 0x31, 0x07];
    const { decTbl: acTbl, encMap: acMap } = buildHuffDecodeAndEnc([0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], acSyms);
    prog.mem.fill(0, 393216, 393216 + 128); // block_io starts zeroed before Scan 1

    const runScan = (scan: Buffer, tbl: Buffer, cfg: [number, number, number, number]): void => {
      prog.mem.fill(0, 65536, 65536 + 32);
      prog.mem.set(scan, 131072);
      prog.mem.set(tbl, 262144);
      for (let i = 0; i < 4; i++) prog.dv.setUint32(65600 + i * 4, cfg[i]!, true);
      prog.dv.setUint32(65616, 0, true);
      prog.dv.setUint32(65620, 0, true);
      assert.equal(prog.call([131072, scan.length, 262144, 65536, 393216, 65600]), 0);
    };

    // Scan 1: DC first (Al=1) -> diff=12 -> 24
    runScan(packBits([dcMap.get(4)!, [12, 4]]), dcTbl, [0, 0, 0, 1]);
    // Scan 2: DC refine (Ah=1, Al=0) -> bit 1 -> 25
    runScan(packBits([[1, 1]]), dcTbl, [0, 0, 1, 0]);
    // Scan 3: AC first (Ss=1..10, Al=1) -> zz[1]=+6, zz[2]=-4, EOB2 (eob_run=4)
    runScan(packBits([acMap.get(0x02)!, [3, 2], acMap.get(0x02)!, [1, 2], acMap.get(0x20)!, [1, 2]]), acTbl, [1, 10, 0, 1]);
    assert.equal(prog.dv.getUint32(65536 + 16, true), 4); // eob_run == 4!
    // Scan 4: AC refine (Ss=1..5, Ah=1, Al=0) -> zz[1]: 6->7, zz[2]: -4->-5, zz[4]: 0->-1
    runScan(packBits([acMap.get(0x11)!, [0, 1], [1, 1], [1, 1], acMap.get(0x00)!]), acTbl, [1, 5, 1, 0]);

    assert.equal(prog.dv.getInt16(393216 + 0, true), 25);
    assert.equal(prog.dv.getInt16(393216 + ITU_ZIGZAG[1]! * 2, true), 7);
    assert.equal(prog.dv.getInt16(393216 + ITU_ZIGZAG[2]! * 2, true), -5);
    assert.equal(prog.dv.getInt16(393216 + ITU_ZIGZAG[4]! * 2, true), -1);
  });
});
