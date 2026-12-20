import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { buildGuest, DEFAULT_LIMITS, runElf } from "../../../src/host/guest-exec.ts";
import { buildRender3dElf, decodeAndVerifyPng } from "../lib.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const ROOT = join(DIR, "..", "..", "..");

test("render3d composes 7 catalog bundles into a W^X ELF64 and emits a verified 32x32 lossless PNG under guest-exec", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }
  const built = buildGuest();
  assert.equal(built.error, "", `guest-exec build failed: ${built.detail}`);

  const { elf, authorBytes, catalogBytes } = buildRender3dElf(ROOT);
  assert.equal(authorBytes, 783);
  assert.equal(catalogBytes, 1194);

  const reply = runElf({
    elf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits: DEFAULT_LIMITS,
    maxCode: 16 * 1024 * 1024,
    maxInput: 1024 * 1024,
    stackBytes: 64 * 1024,
    requireNamespaces: false,
  });
  assert.equal(reply.error, "", `runElf error: ${reply.error} ${reply.detail}`);
  assert.equal(reply.run.ok, true);
  assert.equal(reply.run.exit, 0);

  const pngBytes = Buffer.from(reply.run.stdout, "hex");
  const { width, height, rgb } = decodeAndVerifyPng(pngBytes);
  assert.equal(width, 32);
  assert.equal(height, 32);

  const skyR = rgb[0]!;
  const skyB = rgb[2]!;
  assert.ok(skyB > skyR, `expected blue sky at (0,0), got R=${skyR} B=${skyB}`);

  const cOff = (16 * 32 + 16) * 3;
  const sphR = rgb[cOff]!;
  const sphB = rgb[cOff + 2]!;
  assert.ok(sphR > sphB && sphR > 100, `expected warm lit sphere at (16,16), got R=${sphR} B=${sphB}`);

  let minLum = 255;
  let maxLum = 0;
  for (let x = 0; x < 32; x++) {
    const o = (31 * 32 + x) * 3;
    const lum = Math.round((rgb[o]! + rgb[o + 1]! + rgb[o + 2]!) / 3);
    if (lum < minLum) minLum = lum;
    if (lum > maxLum) maxLum = lum;
  }
  assert.ok(maxLum - minLum > 40, `expected checkered contrast on bottom row, got ${minLum}..${maxLum}`);
});
