import assert from "node:assert/strict";
import { deflateRawSync, deflateSync } from "node:zlib";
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

const PR06_BUNDLES = [
  "catalog/compress/huff_canon_build@0.0.0",
  "catalog/compress/zlib_stream_frame@0.0.0",
  "catalog/compress/deflate_inflate_stream@0.0.0",
] as const;

function asI32(v: WasmValue): number {
  assert.equal(v.tag, VAL_I32);
  return v.a | 0;
}

function loadWasmExport(rel: string, exportName: string): {
  call: (args: number[]) => number;
  mem: Uint8Array;
  readU32: (off: number) => number;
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
    readU32: (off: number): number =>
      ((mem[off] ?? 0) | ((mem[off + 1] ?? 0) << 8) | ((mem[off + 2] ?? 0) << 16) | ((mem[off + 3] ?? 0) << 24)) >>> 0,
  };
}

describe("Phase 1 PR-06: Full RFC 1950 + RFC 1951 DEFLATE Inflate (3 bundles x 3 arches)", () => {
  it("validates, statically verifies, executes live cases, and qualifies all 9 bundles across x86_64, arm64, and wasm32", () => {
    for (const rel of PR06_BUNDLES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const dir = join(ROOT, rel, arch);
        const val = validateBundleDir(dir);
        assert.equal(val.ok, true, `${rel}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
        const ver = verifyCatalogBundle(dir, true);
        assert.equal(ver.ok, true, `${rel}/${arch} verify failed: ${ver.code}: ${ver.message}`);
        assert.equal(ver.cases?.failed ?? 0, 0, `${rel}/${arch} had failing cases`);
        if (arch !== "x86_64") {
          assert.ok((ver.cases?.executed ?? 0) >= 4, `${rel}/${arch} expected >= 4 executed live cases`);
        }
        if (arch !== "wasm32") {
          const qual = qualifyCatalogBundle(dir, join(ROOT, "catalog"));
          assert.equal(qual.status, "qualified", `${rel}/${arch} xplat failed: ${JSON.stringify(qual)}`);
        }
      }
    }
  });

  it("composes zlib_stream_frame + deflate_inflate_stream end-to-end on real node:zlib streams (stored, fixed RLE, dynamic prose, PNG-like scanlines)", () => {
    const zf = loadWasmExport("catalog/compress/zlib_stream_frame@0.0.0", "zlib_stream_frame");
    const inf = loadWasmExport("catalog/compress/deflate_inflate_stream@0.0.0", "deflate_inflate_stream");

    const payloads: Array<{ name: string; data: Buffer; level: number }> = [
      { name: "stored_level0", data: Buffer.from("Uncompressed RFC 1950+1951 level-0 block!", "ascii"), level: 0 },
      { name: "fixed_overlap_rle", data: Buffer.from("AB" + "A".repeat(64) + "XYZ" + "ABC".repeat(20), "ascii"), level: 9 },
      {
        name: "dynamic_prose_and_binary",
        data: Buffer.concat([
          Buffer.from("The quick brown fox jumps over the lazy dog. 0123456789! ".repeat(8), "ascii"),
          Buffer.from(Array.from({ length: 240 }, (_, i) => (i * 53 + 17) & 0xff)),
          Buffer.from("zerolang verified RFC 1951 DEFLATE inflation! ".repeat(6), "ascii"),
        ]),
        level: 9,
      },
      {
        name: "png_like_filtered_scanlines",
        data: Buffer.from(Array.from({ length: 1024 }, (_, i) => (i % 33 === 0 ? 1 : (i * 7 + (i >> 5)) & 0x3f))),
        level: 6,
      },
    ];

    for (const p of payloads) {
      const zstream = deflateSync(p.data, { level: p.level });

      // Step 1: Parse zlib RFC 1950 header & trailer (verify_adler = 0)
      zf.mem.fill(0);
      zf.mem.set(zstream, 64);
      const defLen = zf.call([64, zstream.length, 4096, 0, 0, 8192]);
      assert.equal(defLen, zstream.length - 6, `${p.name}: expected deflate_len`);
      const defOff = zf.readU32(8192);
      assert.equal(defOff, 2);

      // Step 2: Inflate raw RFC 1951 DEFLATE payload
      inf.mem.fill(0);
      const rawDef = zstream.subarray(defOff, defOff + defLen);
      inf.mem.set(rawDef, 64);
      const outLen = inf.call([64, rawDef.length, 8192, p.data.length, 32768, 40960]);
      assert.equal(outLen, p.data.length, `${p.name}: inflated length mismatch`);
      const inflated = Buffer.from(inf.mem.subarray(8192, 8192 + outLen));
      assert.deepEqual(inflated, p.data, `${p.name}: inflated payload byte mismatch`);

      // Step 3: Verify RFC 1950 Adler-32 trailer over the inflated payload (verify_adler = 1)
      zf.mem.fill(0);
      zf.mem.set(zstream, 64);
      zf.mem.set(inflated, 16384);
      const verifiedLen = zf.call([64, zstream.length, 16384, inflated.length, 1, 8192]);
      assert.equal(verifiedLen, defLen, `${p.name}: Adler-32 verification should succeed`);

      // Negative Step 3b: Corrupt 1 payload byte -> Adler-32 verification MUST fail closed (-1)!
      zf.mem[16384] = (zf.mem[16384] ?? 0) ^ 0x01;
      const badAdler = zf.call([64, zstream.length, 16384, inflated.length, 1, 8192]);
      assert.equal(badAdler, -1, `${p.name}: tampered payload must fail Adler-32`);
    }
  });

  it("negative: fails closed on invalid BTYPE=3, bad stored NLEN, truncated dynamic block, and dst overflow", () => {
    const inf = loadWasmExport("catalog/compress/deflate_inflate_stream@0.0.0", "deflate_inflate_stream");
    const runRaw = (raw: Buffer, dstCap: number): number => {
      inf.mem.fill(0);
      inf.mem.set(raw, 64);
      return inf.call([64, raw.length, 8192, dstCap, 32768, 40960]);
    };

    assert.equal(runRaw(Buffer.from([0x07, 0x00]), 64), -1);
    assert.equal(runRaw(Buffer.from([0x01, 0x02, 0x00, 0x00, 0x00, 0x41, 0x42]), 64), -1);
    const dyn = deflateRawSync(Buffer.from("dynamic truncation test! ".repeat(20), "ascii"), { level: 9 });
    assert.equal(runRaw(dyn.subarray(0, 6), 512), -1);
    assert.equal(runRaw(dyn, 16), -1);
  });
});
