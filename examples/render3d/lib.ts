import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { inflateSync } from "node:zlib";

import { validateBundleDir } from "../../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../../src/catalog/verify.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";

function writeU16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function writeU32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, off: number, val: number): void {
  writeU32(buf, off, val >>> 0);
  writeU32(buf, off + 4, Math.floor(val / 0x1_0000_0000) >>> 0);
}

function writePhdr(
  buf: Uint8Array,
  idx: number,
  pType: number,
  pFlags: number,
  pOff: number,
  pVaddr: number,
  pFilesz: number,
  pMemsz: number,
): void {
  const at = 64 + idx * 56;
  writeU32(buf, at, pType);
  writeU32(buf, at + 4, pFlags);
  writeU64(buf, at + 8, pOff);
  writeU64(buf, at + 16, pVaddr);
  writeU64(buf, at + 24, pVaddr);
  writeU64(buf, at + 32, pFilesz);
  writeU64(buf, at + 40, pMemsz);
  writeU64(buf, at + 48, 0x1000);
}

function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    c ^= data[i] as number;
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function buildRender3dElf(repoRoot: string): {
  elf: Uint8Array;
  authorBytes: number;
  catalogBytes: number;
} {
  const callerParsed = parseHexInput(readFileSync(join(repoRoot, "examples/render3d/src/x86_64/caller.hex"), "utf8"));
  assert.equal(callerParsed.ok, true);
  if (!callerParsed.ok) throw new Error("caller.hex parse failed");

  const placements: readonly { dir: string; va: number; roVa?: number }[] = [
    { dir: "catalog/rng/pcg32@0.0.0", va: 0x401380 },
    { dir: "catalog/rng/sample_disk@0.0.0", va: 0x401400, roVa: 0x402000 },
    { dir: "catalog/img/tonemap_aces@0.0.0", va: 0x401500, roVa: 0x402080 },
    { dir: "catalog/img/linear_to_srgb@0.0.0", va: 0x401580, roVa: 0x402100 },
    { dir: "catalog/img/write_png_stored@0.0.0", va: 0x401700 },
    { dir: "catalog/sys/write_all@0.0.0", va: 0x401980 },
    { dir: "catalog/sys/exit@0.0.0", va: 0x4019c0 },
  ];

  const elf = new Uint8Array(0x3000);
  elf.fill(0xcc, 0x1000, 0x2000);

  elf.set([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00], 0);
  writeU16(elf, 0x10, 2);
  writeU16(elf, 0x12, 0x3e);
  writeU32(elf, 0x14, 1);
  writeU64(elf, 0x18, 0x401000);
  writeU64(elf, 0x20, 64);
  writeU16(elf, 0x34, 64);
  writeU16(elf, 0x36, 56);
  writeU16(elf, 0x38, 4);

  writePhdr(elf, 0, 1, 4, 0x0000, 0x400000, 0x1000, 0x1000);
  writePhdr(elf, 1, 1, 5, 0x1000, 0x401000, 0x1000, 0x1000);
  writePhdr(elf, 2, 1, 4, 0x2000, 0x402000, 0x1000, 0x1000);
  writePhdr(elf, 3, 1, 6, 0x3000, 0x403000, 0x0000, 0x20000);

  elf.set(callerParsed.bytes, 0x1000);

  let catalogBytes = 0;
  for (const p of placements) {
    const abs = join(repoRoot, p.dir);
    const val = validateBundleDir(abs);
    assert.equal(val.ok, true, `${p.dir}: ${val.code} ${val.message}`);
    const v = verifyCatalogBundle(abs);
    if (p.dir === "catalog/img/write_png_stored@0.0.0") {
      // Output span is a non-linear 2D formula `(3*w + 6)*h + 67`; the linear catalog
      // verifier fails closed on it while bundle validation checks exact digests.
      assert.equal(v.ok, false, `${p.dir}: expected fail-closed refusal on non-linear span`);
      assert.equal(v.code, "illegal-memory-access");
    } else {
      assert.equal(v.ok, true, `${p.dir}: ${v.code} ${v.message}`);
    }
    const codeParsed = parseHexInput(readFileSync(join(abs, "x86_64", "code.hex"), "utf8"));
    assert.equal(codeParsed.ok, true, `${p.dir}: bad code.hex`);
    if (!codeParsed.ok) throw new Error(`${p.dir}: bad code.hex`);
    elf.set(codeParsed.bytes, 0x1000 + (p.va - 0x401000));
    catalogBytes += codeParsed.bytes.length;
    if (p.roVa !== undefined) {
      const roParsed = parseHexInput(readFileSync(join(abs, "x86_64", "rodata.hex"), "utf8"));
      assert.equal(roParsed.ok, true, `${p.dir}: bad rodata.hex`);
      if (!roParsed.ok) throw new Error(`${p.dir}: bad rodata.hex`);
      elf.set(roParsed.bytes, 0x2000 + (p.roVa - 0x402000));
    }
  }

  const sunLen = Math.hypot(3, 4, 2);
  const sceneFloats = new Float32Array([
    0.5, 0.0625, -1.0, 1.0,
    0.0, 0.0, -1.5, 0.0,
    2.5, 5.44, 1.0 / 0.9, -0.9,
    3 / sunLen, 4 / sunLen, 2 / sunLen, 0.0,
    0.85, 0.30, 0.15, 0.0,
    1.20, 1.15, 1.05, 0.0,
    0.12, 2.2, 0.25, 30.0,
    0.85, 0.80, 0.72, 0.0,
    0.22, 0.25, 0.30, 0.0,
    0.95, 0.82, 0.68, 0.0,
    0.18, 0.42, 0.88, 0.0,
  ]);
  elf.set(new Uint8Array(sceneFloats.buffer), 0x2180);

  return { elf, authorBytes: callerParsed.bytes.length, catalogBytes };
}

export function decodeAndVerifyPng(png: Uint8Array): { width: number; height: number; rgb: Uint8Array } {
  assert.ok(png.length > 60, `PNG too small: ${png.length}`);
  assert.deepEqual(Array.from(png.slice(0, 8)), [137, 80, 78, 71, 13, 10, 26, 10], "bad PNG signature");
  const dv = new DataView(png.buffer, png.byteOffset, png.byteLength);
  let off = 8;
  let width = 0;
  let height = 0;
  const idatParts: Uint8Array[] = [];
  let sawIend = false;
  while (off + 12 <= png.length) {
    const len = dv.getUint32(off, false);
    const type = String.fromCharCode(png[off + 4]!, png[off + 5]!, png[off + 6]!, png[off + 7]!);
    const body = png.slice(off + 8, off + 8 + len);
    const storedCrc = dv.getUint32(off + 8 + len, false);
    const calcCrc = crc32(png.slice(off + 4, off + 8 + len));
    assert.equal(storedCrc, calcCrc, `CRC mismatch in chunk ${type}`);
    if (type === "IHDR") {
      const ihdr = new DataView(body.buffer, body.byteOffset, body.byteLength);
      width = ihdr.getUint32(0, false);
      height = ihdr.getUint32(4, false);
      assert.equal(body[8], 8, "expected 8-bit depth");
      assert.equal(body[9], 2, "expected RGB color type");
    } else if (type === "IDAT") {
      idatParts.push(body);
    } else if (type === "IEND") {
      sawIend = true;
      break;
    }
    off += 12 + len;
  }
  assert.equal(sawIend, true, "missing IEND chunk");
  const totalIdat = idatParts.reduce((s, p) => s + p.length, 0);
  const zbuf = new Uint8Array(totalIdat);
  let zoff = 0;
  for (const part of idatParts) {
    zbuf.set(part, zoff);
    zoff += part.length;
  }
  const raw = inflateSync(zbuf);
  assert.equal(raw.length, height * (1 + width * 3));
  const rgb = new Uint8Array(width * height * 3);
  for (let y = 0; y < height; y++) {
    assert.equal(raw[y * (1 + width * 3)], 0, "expected filter type 0");
    rgb.set(raw.subarray(y * (1 + width * 3) + 1, (y + 1) * (1 + width * 3)), y * width * 3);
  }
  return { width, height, rgb };
}
