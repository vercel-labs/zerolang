import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { deflateSync } from "node:zlib";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { resolveSolver } from "../src/experimental/prove/solver.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule as decodeWasmModuleAst } from "../src/wasm/decode.ts";
import {
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src/cli.ts");

const WOFF1_BUNDLES = [
  "catalog/font/woff1_header_parse@0.0.0",
  "catalog/font/woff1_table_dir_decode@0.0.0",
  "catalog/font/woff1_table_to_sfnt@0.0.0",
  "catalog/font/woff1_table_checksum_verify@0.0.0",
] as const;

const PROVED_OBLIGATIONS: ReadonlyArray<{
  readonly rel: string;
  readonly arch: "x86_64" | "arm64" | "wasm32";
  readonly target: "linux-x86_64" | "linux-aarch64" | "wasm32";
  readonly func?: string;
}> = [
  { rel: "catalog/font/woff1_header_parse@0.0.0", arch: "x86_64", target: "linux-x86_64" },
  { rel: "catalog/font/woff1_header_parse@0.0.0", arch: "arm64", target: "linux-aarch64" },
  { rel: "catalog/font/woff1_header_parse@0.0.0", arch: "wasm32", target: "wasm32", func: "woff1_header_parse" },
  { rel: "catalog/font/woff1_table_to_sfnt@0.0.0", arch: "wasm32", target: "wasm32", func: "woff1_table_to_sfnt" },
  { rel: "catalog/font/woff1_table_checksum_verify@0.0.0", arch: "x86_64", target: "linux-x86_64" },
  { rel: "catalog/font/woff1_table_checksum_verify@0.0.0", arch: "arm64", target: "linux-aarch64" },
  { rel: "catalog/font/woff1_table_checksum_verify@0.0.0", arch: "wasm32", target: "wasm32", func: "woff1_table_checksum_verify" },
];

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function loadWasm(rel: string, exportName: string): {
  call: (args: number[]) => number;
  callRaw: (args: number[]) => WasmValue;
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
      const r = callExport(inst.instance, exportName, args.map((n) => i32Val(n | 0)));
      assert.equal(r.status, "returned", `${exportName} failed: ${r.status}`);
      assert.ok(r.values.length >= 1);
      return asI32(r.values[0]!);
    },
    callRaw: (args: number[]): WasmValue => {
      const r = callExport(inst.instance, exportName, args.map((n) => i32Val(n | 0)));
      assert.equal(r.status, "returned", `${exportName} failed: ${r.status}`);
      assert.ok(r.values.length >= 1);
      return r.values[0]!;
    },
    mem,
    dv: new DataView(mem.buffer, mem.byteOffset, mem.byteLength),
  };
}

function tagU32(tag: string): number {
  return (
    ((tag.charCodeAt(0) & 0xff) << 24) |
    ((tag.charCodeAt(1) & 0xff) << 16) |
    ((tag.charCodeAt(2) & 0xff) << 8) |
    (tag.charCodeAt(3) & 0xff)
  ) >>> 0;
}

function sfntChecksum(buf: Uint8Array, zeroHeadAdj: boolean): number {
  let sum = 0;
  for (let i = 0; i < buf.length; i++) {
    if (zeroHeadAdj && i >= 8 && i < 12) continue;
    const shift = ((i & 3) ^ 3) << 3;
    sum = (sum + ((buf[i]! & 0xff) << shift)) >>> 0;
  }
  return sum >>> 0;
}

function buildReferenceSfntAndWoff1(): {
  sfnt: Buffer;
  woff1: Buffer;
  tables: ReadonlyArray<{ tag: string; tagId: number; data: Buffer; checksum: number; sfntOffset: number; compressed: boolean }>;
  metaOffset: number;
  metaLength: number;
  metaOrigLength: number;
  privOffset: number;
  privLength: number;
} {
  // 5 tables sorted strictly ascending by ASCII tag: cmap, glyf, head, hhea, name
  const cmapData = Buffer.from(Array.from({ length: 57 }, (_, i) => (i * 13 + 7) & 0xff)); // odd len -> 3B pad
  const glyfData = Buffer.concat([
    Buffer.from([0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00]),
    Buffer.from("contour-repeat-0123456789! ".repeat(10), "ascii"),
  ]); // highly compressible dynamic Huffman + LZ77
  const headData = Buffer.alloc(54, 0);
  headData.writeUInt32BE(0x00010000, 0); // majorVersion=1, minorVersion=0
  headData.writeUInt32BE(0x00010000, 4); // fontRevision
  headData.writeUInt32BE(0x00000000, 8); // checkSumAdjustment (filled below)
  headData.writeUInt32BE(0x5f0f3cf5, 12); // magicNumber
  headData.writeUInt16BE(1000, 18); // unitsPerEm
  const hheaData = Buffer.alloc(36, 0);
  hheaData.writeUInt32BE(0x00010000, 0);
  hheaData.writeInt16BE(800, 4);
  hheaData.writeInt16BE(-200, 6);
  const nameData = Buffer.from("Zerolang WOFF1 Test Font 1.0", "ascii");

  const specs: Array<{ tag: string; data: Buffer; compressLevel: number | null }> = [
    { tag: "cmap", data: cmapData, compressLevel: 6 },
    { tag: "glyf", data: glyfData, compressLevel: 9 },
    { tag: "head", data: headData, compressLevel: null }, // uncompressed (compLength == origLength)
    { tag: "hhea", data: hheaData, compressLevel: null }, // uncompressed
    { tag: "name", data: nameData, compressLevel: 0 }, // stored zlib block
  ];

  const n = specs.length;
  let sfntOff = 12 + n * 16;
  const tableRecords = specs.map((s) => {
    const off = sfntOff;
    sfntOff += (s.data.length + 3) & ~3;
    return {
      tag: s.tag,
      tagId: tagU32(s.tag),
      data: s.data,
      compressLevel: s.compressLevel,
      checksum: sfntChecksum(s.data, s.tag === "head"),
      sfntOffset: off,
    };
  });
  const totalSfntSize = sfntOff;

  // Assemble reference SFNT with OpenType header (n=5 -> maxPow2=4, searchRange=64, entrySelector=2, rangeShift=16)
  const sfnt = Buffer.alloc(totalSfntSize, 0);
  sfnt.writeUInt32BE(0x00010000, 0);
  sfnt.writeUInt16BE(n, 4);
  sfnt.writeUInt16BE(64, 6);
  sfnt.writeUInt16BE(2, 8);
  sfnt.writeUInt16BE(16, 10);
  for (let i = 0; i < n; i++) {
    const t = tableRecords[i]!;
    const p = 12 + i * 16;
    sfnt.writeUInt32BE(t.tagId, p);
    sfnt.writeUInt32BE(t.checksum, p + 4);
    sfnt.writeUInt32BE(t.sfntOffset, p + 8);
    sfnt.writeUInt32BE(t.data.length, p + 12);
    t.data.copy(sfnt, t.sfntOffset);
  }

  // Compute OpenType head.checkSumAdjustment = 0xB1B0AFBA - sum(sfnt) mod 2^32
  const wholeSum = sfntChecksum(sfnt, false);
  const checkSumAdj = (0xb1b0afba - wholeSum) >>> 0;
  const headRec = tableRecords.find((t) => t.tag === "head")!;
  headRec.data.writeUInt32BE(checkSumAdj, 8);
  sfnt.writeUInt32BE(checkSumAdj, headRec.sfntOffset + 8);
  assert.equal(sfntChecksum(sfnt, false), 0xb1b0afba);

  // Build WOFF 1.0 container (header 44B + dir 5*20B + 4B-padded table payloads + meta + priv)
  const dirEnd = 44 + n * 20;
  let woffCursor = dirEnd;
  const woffPayloads: Array<{ offset: number; comp: Buffer; compressed: boolean }> = [];
  for (const t of tableRecords) {
    let comp: Buffer = t.data;
    let compressed = false;
    if (t.compressLevel !== null) {
      const z = deflateSync(t.data, { level: t.compressLevel });
      if (z.length < t.data.length) {
        comp = z;
        compressed = true;
      }
    }
    woffPayloads.push({ offset: woffCursor, comp, compressed });
    woffCursor += (comp.length + 3) & ~3;
  }

  const metaXml = Buffer.from("<metadata version=\"1.0\"/>", "ascii");
  const metaComp = deflateSync(metaXml);
  const metaOffset = woffCursor;
  const metaLength = metaComp.length;
  const metaOrigLength = metaXml.length;
  woffCursor += (metaLength + 3) & ~3;

  const privBytes = Buffer.from("PRIVDATA", "ascii");
  const privOffset = woffCursor;
  const privLength = privBytes.length;
  woffCursor += privLength;

  const woff1 = Buffer.alloc(woffCursor, 0);
  woff1.write("wOFF", 0, 4, "ascii");
  woff1.writeUInt32BE(0x00010000, 4);
  woff1.writeUInt32BE(woffCursor, 8);
  woff1.writeUInt16BE(n, 12);
  woff1.writeUInt16BE(0, 14);
  woff1.writeUInt32BE(totalSfntSize, 16);
  woff1.writeUInt16BE(1, 20);
  woff1.writeUInt16BE(3, 22);
  woff1.writeUInt32BE(metaOffset, 24);
  woff1.writeUInt32BE(metaLength, 28);
  woff1.writeUInt32BE(metaOrigLength, 32);
  woff1.writeUInt32BE(privOffset, 36);
  woff1.writeUInt32BE(privLength, 40);
  for (let i = 0; i < n; i++) {
    const t = tableRecords[i]!;
    const wp = woffPayloads[i]!;
    const p = 44 + i * 20;
    woff1.writeUInt32BE(t.tagId, p);
    woff1.writeUInt32BE(wp.offset, p + 4);
    woff1.writeUInt32BE(wp.comp.length, p + 8);
    woff1.writeUInt32BE(t.data.length, p + 12);
    woff1.writeUInt32BE(t.checksum, p + 16);
    wp.comp.copy(woff1, wp.offset);
  }
  metaComp.copy(woff1, metaOffset);
  privBytes.copy(woff1, privOffset);

  return {
    sfnt,
    woff1,
    tables: tableRecords.map((t, i) => ({
      tag: t.tag,
      tagId: t.tagId,
      data: t.data,
      checksum: t.checksum,
      sfntOffset: t.sfntOffset,
      compressed: woffPayloads[i]!.compressed,
    })),
    metaOffset,
    metaLength,
    metaOrigLength,
    privOffset,
    privLength,
  };
}

describe("WOFF 1.0 Font Catalog Routines (4 bundles x 3 arches = 12 bundles)", () => {
  it("validates, statically verifies (primary + IR), executes live cases, audits SLEB128, and qualifies all 12 bundles", () => {
    for (const rel of WOFF1_BUNDLES) {
      const bundleDir = join(ROOT, rel);
      const rootVal = validateBundleDir(bundleDir);
      assert.equal(rootVal.ok, true, `${rel} validate failed: ${JSON.stringify(rootVal.errors)}`);

      const wb = parseHexInput(readFileSync(join(bundleDir, "wasm32/code.hex"), "utf8"));
      assert.equal(wb.ok, true);
      const ast = decodeWasmModuleAst(new Uint8Array(wb.bytes));
      assert.equal(ast.ok, true);
      for (const body of ast.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            assert.ok(
              typeof v !== "number" || v >= 0 || v === -1,
              `${rel}/wasm32 off ${ins.offset}: unexpected negative i32.const ${v} (${ins.bytesHex})`,
            );
          }
        }
      }

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const adir = join(bundleDir, arch);
        const val = validateBundleDir(adir);
        assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${JSON.stringify(val.errors)}`);
        const ver = verifyCatalogBundle(adir, true);
        assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.code}: ${ver.message}`);
        assert.equal(ver.cases?.failed ?? 0, 0, `${rel}/${arch} had failing live cases`);
        assert.ok((ver.cases?.executed ?? 0) >= 7, `${rel}/${arch} expected >= 7 live cases`);
        if (arch !== "wasm32") {
          const qual = qualifyCatalogBundle(adir, join(ROOT, "catalog"));
          assert.equal(qual.status, "qualified", `${rel}/${arch} qualify failed: ${JSON.stringify(qual)}`);
        }
      }
    }
  });

  it("decodes a real 5-table WOFF 1.0 font into a byte-exact SFNT reusing compress/zlib_stream_frame + compress/deflate_inflate_stream", () => {
    const hdr = loadWasm("catalog/font/woff1_header_parse@0.0.0", "woff1_header_parse");
    const dir = loadWasm("catalog/font/woff1_table_dir_decode@0.0.0", "woff1_table_dir_decode");
    const toSfnt = loadWasm("catalog/font/woff1_table_to_sfnt@0.0.0", "woff1_table_to_sfnt");
    const csum = loadWasm("catalog/font/woff1_table_checksum_verify@0.0.0", "woff1_table_checksum_verify");
    const zf = loadWasm("catalog/compress/zlib_stream_frame@0.0.0", "zlib_stream_frame");
    const inf = loadWasm("catalog/compress/deflate_inflate_stream@0.0.0", "deflate_inflate_stream");
    const sfntKind = loadWasm("catalog/font/sfnt_kind@0.0.0", "sfnt_kind");
    const sfntFind = loadWasm("catalog/font/sfnt_table_find@0.0.0", "sfnt_table_find");

    const fixture = buildReferenceSfntAndWoff1();
    assert.ok(fixture.tables.some((t) => t.compressed), "expected at least one zlib-compressed table");
    assert.ok(fixture.tables.some((t) => !t.compressed), "expected at least one uncompressed table");

    // Step 1: Parse WOFF1 header
    hdr.mem.fill(0);
    hdr.mem.set(fixture.woff1, 128);
    const numTables = hdr.call([16, 128, fixture.woff1.length]);
    assert.equal(numTables, 5);
    const flavor = hdr.dv.getUint32(16 + 0, true);
    const woffLen = hdr.dv.getUint32(16 + 4, true);
    const totalSfntSize = hdr.dv.getUint32(16 + 12, true);
    const version = hdr.dv.getUint32(16 + 16, true);
    assert.equal(flavor, 0x00010000);
    assert.equal(woffLen, fixture.woff1.length);
    assert.equal(totalSfntSize, fixture.sfnt.length);
    assert.equal(version, 0x00010003);
    assert.equal(hdr.dv.getUint32(16 + 20, true), fixture.metaOffset);
    assert.equal(hdr.dv.getUint32(16 + 24, true), fixture.metaLength);
    assert.equal(hdr.dv.getUint32(16 + 28, true), fixture.metaOrigLength);
    assert.equal(hdr.dv.getUint32(16 + 32, true), fixture.privOffset);
    assert.equal(hdr.dv.getUint32(16 + 36, true), fixture.privLength);

    // Step 2: Decode WOFF1 table directory
    dir.mem.fill(0);
    dir.mem.set(fixture.woff1, 512);
    const dirCount = dir.call([16, 24 * numTables, 512, fixture.woff1.length]);
    assert.equal(dirCount, numTables);

    // Step 3: Per-table zlib decompress (via compress/) + checksum verify + SFNT assembly
    toSfnt.mem.fill(0);
    const sfntOutOff = 1024;
    let maxEnd = 0;

    for (let i = 0; i < numTables; i++) {
      const recOff = 16 + i * 24;
      const tag = dir.dv.getUint32(recOff + 0, true);
      const woffOff = dir.dv.getUint32(recOff + 4, true);
      const compLen = dir.dv.getUint32(recOff + 8, true);
      const origLen = dir.dv.getUint32(recOff + 12, true);
      const origCsum = dir.dv.getUint32(recOff + 16, true);
      const sfntOff = dir.dv.getUint32(recOff + 20, true);

      const rawSlice = fixture.woff1.subarray(woffOff, woffOff + compLen);
      let tableBytes: Buffer;
      if (compLen < origLen) {
        // Parse RFC 1950 zlib header
        zf.mem.fill(0);
        zf.mem.set(rawSlice, 64);
        const defLen = zf.call([64, rawSlice.length, 4096, 0, 0, 8192]);
        assert.ok(defLen >= 0, `table ${i}: zlib_stream_frame header failed`);
        const defOff = zf.dv.getUint32(8192, true);
        const fdict = zf.dv.getUint32(8192 + 8, true) & 0xff;
        assert.equal(fdict, 0, "WOFF1 zlib stream must not set FDICT");

        // Inflate RFC 1951 DEFLATE payload using compress/deflate_inflate_stream
        inf.mem.fill(0);
        inf.mem.set(rawSlice.subarray(defOff, defOff + defLen), 64);
        const written = inf.call([64, defLen, 8192, origLen, 32768, 40960]);
        assert.equal(written, origLen, `table ${i}: inflate length mismatch`);
        tableBytes = Buffer.from(inf.mem.subarray(8192, 8192 + written));

        // Verify RFC 1950 Adler-32 trailer
        zf.mem.set(tableBytes, 4096);
        const adlerOk = zf.call([64, rawSlice.length, 4096, tableBytes.length, 1, 8192]);
        assert.equal(adlerOk, defLen, `table ${i}: Adler-32 verify failed`);
      } else {
        tableBytes = Buffer.from(rawSlice);
      }

      // Verify per-table OpenType checksum (zeroing bytes 8..11 for 'head')
      const isHead = tag === tagU32("head") ? 1 : 0;
      csum.mem.fill(0);
      csum.mem.set(tableBytes, 64);
      assert.equal(csum.call([64, tableBytes.length, origCsum | 0, isHead]), 1, `table ${i}: checksum verify failed`);

      // Place table + header + directory record into SFNT
      const metaOff = 16;
      const srcOff = 16384;
      toSfnt.dv.setUint32(metaOff + 0, flavor, true);
      toSfnt.dv.setUint32(metaOff + 4, numTables, true);
      toSfnt.dv.setUint32(metaOff + 8, i, true);
      toSfnt.dv.setUint32(metaOff + 12, tag, true);
      toSfnt.dv.setUint32(metaOff + 16, origCsum, true);
      toSfnt.dv.setUint32(metaOff + 20, sfntOff, true);
      toSfnt.dv.setUint32(metaOff + 24, origLen, true);
      toSfnt.dv.setUint32(metaOff + 28, totalSfntSize, true);
      toSfnt.mem.set(tableBytes, srcOff);
      const endOff = toSfnt.call([sfntOutOff, totalSfntSize, srcOff, tableBytes.length, metaOff]);
      assert.equal(endOff, sfntOff + ((origLen + 3) & ~3));
      if (endOff > maxEnd) maxEnd = endOff;
    }

    assert.equal(maxEnd, totalSfntSize);
    const reconstructedSfnt = Buffer.from(toSfnt.mem.subarray(sfntOutOff, sfntOutOff + totalSfntSize));
    assert.deepEqual(reconstructedSfnt, fixture.sfnt, "reconstructed SFNT must match reference byte-for-byte");

    // Step 4: Verify whole-SFNT checksum adjustment (sum == 0xB1B0AFBA) and existing catalog SFNT parsers
    csum.mem.fill(0);
    csum.mem.set(reconstructedSfnt, 64);
    assert.equal(csum.call([64, reconstructedSfnt.length, 0xb1b0afba | 0, 0]), 1);

    sfntKind.mem.set(reconstructedSfnt, 64);
    assert.equal(sfntKind.call([64, reconstructedSfnt.length]), 1); // TrueType

    sfntFind.mem.set(reconstructedSfnt, 64);
    for (const t of fixture.tables) {
      const span = sfntFind.callRaw([64, reconstructedSfnt.length, t.tagId | 0]);
      assert.equal(span.tag, VAL_I64);
      const gotLen = span.a >>> 0;
      const gotOff = span.b >>> 0;
      assert.equal(gotOff, t.sfntOffset, `${t.tag} offset mismatch`);
      assert.equal(gotLen, t.data.length, `${t.tag} length mismatch`);
    }

    // Negative: tamper head.checkSumAdjustment -> per-table 'head' checksum still passes (bytes 8..11 ignored),
    // but whole-SFNT 0xB1B0AFBA checksum MUST fail (returns 0)!
    const tamperedSfnt = Buffer.from(reconstructedSfnt);
    const headTable = fixture.tables.find((t) => t.tag === "head")!;
    tamperedSfnt[headTable.sfntOffset + 8] = (tamperedSfnt[headTable.sfntOffset + 8] ?? 0) ^ 0x01;
    csum.mem.fill(0);
    csum.mem.set(tamperedSfnt.subarray(headTable.sfntOffset, headTable.sfntOffset + headTable.data.length), 64);
    assert.equal(csum.call([64, headTable.data.length, headTable.checksum | 0, 1]), 1);
    csum.mem.set(tamperedSfnt, 64);
    assert.equal(csum.call([64, tamperedSfnt.length, 0xb1b0afba | 0, 0]), 0);
  });

  it("regression: rejects sfnt_offset > total_sfnt_size without unsigned underflow or out-of-bounds linear memory writes", () => {
    const toSfnt = loadWasm("catalog/font/woff1_table_to_sfnt@0.0.0", "woff1_table_to_sfnt");
    const sfntOutOff = 64;
    const totalSfntSize = 36;
    const metaOff = 16;
    const srcOff = 512;
    const badOffsets = [40, 100, 4096, 0xfffffffc];

    for (const badOff of badOffsets) {
      toSfnt.mem.fill(0xcc);
      const before = Buffer.from(toSfnt.mem);
      toSfnt.mem.set(Buffer.from("deadbeef42", "hex"), srcOff);
      toSfnt.dv.setUint32(metaOff + 0, 0x00010000, true);
      toSfnt.dv.setUint32(metaOff + 4, 1, true);
      toSfnt.dv.setUint32(metaOff + 8, 0, true);
      toSfnt.dv.setUint32(metaOff + 12, tagU32("cmap"), true);
      toSfnt.dv.setUint32(metaOff + 16, 0, true);
      toSfnt.dv.setUint32(metaOff + 20, badOff >>> 0, true);
      toSfnt.dv.setUint32(metaOff + 24, 5, true);
      toSfnt.dv.setUint32(metaOff + 28, totalSfntSize, true);

      const snapshot = Buffer.from(toSfnt.mem);
      const rc = toSfnt.call([sfntOutOff, totalSfntSize, srcOff, 5, metaOff]);
      assert.equal(rc, -1, `expected -1 for sfnt_offset=${String(badOff)}`);
      assert.deepEqual(Buffer.from(toSfnt.mem), snapshot, `linear memory must be untouched for sfnt_offset=${String(badOff)}`);
      assert.equal(toSfnt.mem[sfntOutOff + 100], before[sfntOutOff + 100]);
    }
  });

  it("discharges all 7 sealed Z3 proofs (woff1_header_parse x3, woff1_table_to_sfnt wasm32, woff1_table_checksum_verify x3)", () => {
    const z3 = resolveSolver("z3");
    if (process.env["ZERO_REQUIRE_Z3"] === "1") {
      assert.equal(z3.ok, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");
    }
    if (!z3.ok) return;

    for (const ob of PROVED_OBLIGATIONS) {
      const args = [
        CLI,
        "prove",
        "--dir",
        join(ROOT, ob.rel, ob.arch),
        "--target",
        ob.target,
        ...(ob.func ? ["--func", ob.func] : []),
        "--solver",
        "z3",
        "--no-cache",
      ];
      const r = spawnSync(process.execPath, args, {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 60_000,
        maxBuffer: 16 * 1024 * 1024,
      });
      assert.equal(r.status, 0, `${ob.rel}/${ob.arch} prove exited ${String(r.status)}: ${r.stderr || r.stdout}`);
      const parsed = JSON.parse(r.stdout) as { ok?: boolean; verdict?: string };
      assert.equal(parsed.ok, true, `${ob.rel}/${ob.arch} prove not ok`);
      assert.equal(parsed.verdict, "PROVED", `${ob.rel}/${ob.arch} expected PROVED`);
    }
  });
});
