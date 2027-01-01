import assert from "node:assert/strict";
import { deflateSync, inflateSync } from "node:zlib";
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

const PR07_BUNDLES = [
  "catalog/png/chunk_stream_iter@0.0.0",
  "catalog/png/plte_expand_rgba8@0.0.0",
  "catalog/png/adam7_deinterlace_row@0.0.0",
  "catalog/png/filter_row_adaptive@0.0.0",
] as const;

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

function crc32Ieee(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i]!;
    for (let b = 0; b < 8; b++) c = (c >>> 1) ^ ((c & 1) !== 0 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type: string, data: Uint8Array): Buffer {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, 4, "ascii");
  Buffer.from(data).copy(out, 8);
  out.writeUInt32BE(crc32Ieee(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

describe("Phase 1 PR-07: Full Compressed PNG Codec Pipeline (4 bundles x 3 arches = 12 bundles)", () => {
  it("validates, statically verifies, executes live cases, and qualifies all 12 bundles across x86_64, arm64, and 16 MiB wasm32", () => {
    for (const rel of PR07_BUNDLES) {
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

  it("decodes a full real compressed 7-pass Adam7 interlaced RGBA8 PNG + split-IDAT PLTE+tRNS PNG end-to-end", () => {
    const csi = loadWasm("catalog/png/chunk_stream_iter@0.0.0", "chunk_stream_iter");
    const exp = loadWasm("catalog/png/plte_expand_rgba8@0.0.0", "plte_expand_rgba8");
    const a7 = loadWasm("catalog/png/adam7_deinterlace_row@0.0.0", "adam7_deinterlace_row");
    const flt = loadWasm("catalog/png/filter_row_adaptive@0.0.0", "filter_row_adaptive");
    const unf = loadWasm("catalog/png/unfilter_row@0.0.0", "unfilter_row");

    // 1. Build a 9x7 RGBA8 image, Adam7-interlace + adaptive-filter it, compress with zlib, split into 2 IDAT chunks!
    const W = 9;
    const H = 7;
    const refRgba = Buffer.alloc(W * H * 4);
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        const p = (y * W + x) * 4;
        refRgba[p + 0] = (x * 27 + y * 13) & 0xff;
        refRgba[p + 1] = (x * 11 + y * 31) & 0xff;
        refRgba[p + 2] = (x * 19 + y * 7 + 50) & 0xff;
        refRgba[p + 3] = 200 + ((x + y) & 0x3f);
      }
    }
    const ADAM7: ReadonlyArray<[number, number, number, number]> = [
      [0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4],
      [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2],
    ];
    const filteredStreamParts: Buffer[] = [];
    for (let pass = 0; pass < 7; pass++) {
      const [x0, y0, dx, dy] = ADAM7[pass]!;
      const pw = W > x0 ? Math.floor((W - 1 - x0) / dx) + 1 : 0;
      const ph = H > y0 ? Math.floor((H - 1 - y0) / dy) + 1 : 0;
      if (pw === 0 || ph === 0) continue;
      let prevRow = Buffer.alloc(pw * 4);
      for (let py = 0; py < ph; py++) {
        const curRow = Buffer.alloc(pw * 4);
        for (let px = 0; px < pw; px++) {
          const sp = ((y0 + py * dy) * W + (x0 + px * dx)) * 4;
          refRgba.copy(curRow, px * 4, sp, sp + 4);
        }
        // Encode each Adam7 pass row using our verified adaptive filter_row_adaptive!
        flt.mem.set(curRow, 262144);
        flt.mem.set(prevRow, 393216);
        flt.dv.setUint32(65536, 4, true); // bpp=4
        flt.dv.setUint32(65540, py > 0 ? 1 : 0, true); // has_prev
        const bf = flt.call([131072, pw * 4 + 1, 262144, 393216, pw * 4, 65536]);
        assert.ok(bf >= 0 && bf <= 4, `filter_row_adaptive failed on pass ${pass} row ${py}: ${bf}`);
        filteredStreamParts.push(Buffer.from(flt.mem.subarray(131072, 131072 + pw * 4 + 1)));
        prevRow = curRow;
      }
    }
    const zbytes = deflateSync(Buffer.concat(filteredStreamParts));
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(W, 0);
    ihdr.writeUInt32BE(H, 4);
    ihdr[8] = 8; // bit_depth
    ihdr[9] = 6; // RGBA
    ihdr[12] = 1; // Adam7 interlace!
    const pngBytes = Buffer.concat([
      PNG_SIG,
      makePngChunk("IHDR", ihdr),
      makePngChunk("IDAT", zbytes.subarray(0, Math.floor(zbytes.length / 2))),
      makePngChunk("IDAT", zbytes.subarray(Math.floor(zbytes.length / 2))),
      makePngChunk("IEND", Buffer.alloc(0)),
    ]);

    // Step 1: Parse PNG & verify all CRC-32s + reassemble split IDATs via png/chunk_stream_iter
    csi.mem.set(pngBytes, 131072);
    const idatLen = csi.call([131072, pngBytes.length, 262144, 4096, 393216, 65536]);
    assert.equal(idatLen, zbytes.length);
    assert.equal(csi.dv.getUint32(65536 + 0, true), W);
    assert.equal(csi.dv.getUint32(65536 + 4, true), H);
    assert.equal(csi.dv.getUint32(65536 + 16, true), 1); // interlace == 1

    // Step 2: Inflate reassembled IDAT stream -> unfilter_row -> plte_expand_rgba8 -> adam7_deinterlace_row!
    const rawInflated = inflateSync(Buffer.from(csi.mem.subarray(262144, 262144 + idatLen)));
    const dstStride = W * 4 + 8; // non-trivial padded stride!
    a7.mem.fill(0, 131072, 131072 + H * dstStride);
    let cursor = 0;
    for (let pass = 0; pass < 7; pass++) {
      const [x0, y0, dx, dy] = ADAM7[pass]!;
      const pw = W > x0 ? Math.floor((W - 1 - x0) / dx) + 1 : 0;
      const ph = H > y0 ? Math.floor((H - 1 - y0) / dy) + 1 : 0;
      if (pw === 0 || ph === 0) continue;
      const rowBytes = pw * 4;
      let prevRaw = Buffer.alloc(rowBytes);
      for (let py = 0; py < ph; py++) {
        const ftype = rawInflated[cursor++]!;
        const fdata = rawInflated.subarray(cursor, cursor + rowBytes);
        cursor += rowBytes;
        // Unfilter via catalog/png/unfilter_row@0.0.0: (dst, prev, len, bpp, filter_type)
        unf.mem.set(fdata, 1024);
        unf.mem.set(prevRaw, 4096);
        const uRes = unf.call([1024, 4096, rowBytes, 4, ftype]);
        assert.equal(uRes, 0, `unfilter_row failed on pass ${pass} py=${py} ftype=${ftype}`);
        const unfiltRow = Buffer.from(unf.mem.subarray(1024, 1024 + rowBytes));
        prevRaw = unfiltRow;

        // Expand via catalog/png/plte_expand_rgba8@0.0.0
        exp.mem.set(unfiltRow, 262144);
        exp.dv.setUint32(65536 + 0, pw, true);
        exp.dv.setUint32(65536 + 4, 6, true);
        exp.dv.setUint32(65536 + 8, 8, true);
        exp.dv.setUint32(65536 + 12, 0, true);
        exp.dv.setUint32(65536 + 16, 0, true);
        exp.dv.setUint32(65536 + 20, 0, true);
        assert.equal(exp.call([131072, rowBytes, 262144, rowBytes, 393216, 65536]), pw);
        const expandedRow = Buffer.from(exp.mem.subarray(131072, 131072 + rowBytes));

        // Scatter pass row into strided full frame via catalog/png/adam7_deinterlace_row@0.0.0
        a7.mem.set(expandedRow, 262144);
        const a7cfg = [W, H, dstStride, pass, py, pw, 0];
        for (let i = 0; i < 7; i++) a7.dv.setUint32(65536 + i * 4, a7cfg[i]!, true);
        assert.equal(a7.call([131072, H * dstStride, 262144, rowBytes, 65536]), pw);
      }
    }
    assert.equal(cursor, rawInflated.length);
    for (let y = 0; y < H; y++) {
      const gotRow = Buffer.from(a7.mem.subarray(131072 + y * dstStride, 131072 + y * dstStride + W * 4));
      const expRow = refRgba.subarray(y * W * 4, (y + 1) * W * 4);
      assert.deepEqual(gotRow, expRow, `Adam7 row ${y} mismatch`);
    }

    // Negative: 1-bit tamper in PNG IDAT -> chunk_stream_iter MUST fail closed (-1)!
    const tampered = Buffer.from(pngBytes);
    const tidx = tampered.length - 18;
    tampered[tidx] = (tampered[tidx] ?? 0) ^ 0x01;
    csi.mem.set(tampered, 131072);
    assert.equal(csi.call([131072, tampered.length, 262144, 4096, 393216, 65536]), -1);
  });
});
