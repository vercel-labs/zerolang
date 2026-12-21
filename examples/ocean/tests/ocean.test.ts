import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { formatSource } from "../../../src/fmt/format.ts";
import { buildGuest, DEFAULT_LIMITS, runElf } from "../../../src/host/guest-exec.ts";
import { lintSource } from "../../../src/lint/lint.ts";
import { parseHexInput } from "../../../src/verify/parse-hex.ts";
import { parseHexWithMap } from "../../../src/verify/source-map.ts";
import { decodeAndVerifyPng } from "../../render3d/lib.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const EXAMPLE_DIR = dirname(DIR);
const HEX_PATH = join(EXAMPLE_DIR, "src", "x86_64", "ocean.hex");
const EXPECTED_BYTES = 16_384;
const EXPECTED_SHA256 = "64cb31eaf9dee4bd4daa9c1322022809fe099cdd411722d8578e3260a6570b9c";

function readU16LE(bytes: readonly number[], off: number): number {
  return (bytes[off] as number) | ((bytes[off + 1] as number) << 8);
}

function readU32LE(bytes: readonly number[], off: number): number {
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

function buildInput(width: number, height: number, timeSec: number, flags: number, outPath?: string): Buffer {
  const hdr = Buffer.alloc(16);
  hdr.writeUInt32LE(width, 0);
  hdr.writeUInt32LE(height, 4);
  hdr.writeFloatLE(timeSec, 8);
  hdr.writeUInt32LE(flags, 12);
  if (outPath === undefined) {
    return hdr;
  }
  return Buffer.concat([hdr, Buffer.from(`${outPath}\0`, "utf8")]);
}

test("ocean.hex passes lint, canonical fmt check, W^X ELF64 checks, and matches the 16 KB digest", () => {
  const text = readFileSync(HEX_PATH, "utf8");
  const parsed = parseHexInput(text);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `hex parse error: ${parsed.error.message}`);
  const bytes = parsed.bytes;
  assert.equal(bytes.length, EXPECTED_BYTES);

  const digest = createHash("sha256").update(Buffer.from(bytes)).digest("hex");
  assert.equal(digest, EXPECTED_SHA256);

  // Static ET_EXEC ELF64, EM_X86_64, 4 program headers (R, RX, RW BSS, non-exec GNU_STACK)
  assert.deepEqual(bytes.slice(0, 7), [0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01]);
  assert.equal(readU16LE(bytes, 0x10), 2);
  assert.equal(readU16LE(bytes, 0x12), 0x3e);
  assert.equal(readU16LE(bytes, 0x38), 4);
  assert.equal(readU32LE(bytes, 0x40), 1);
  assert.equal(readU32LE(bytes, 0x44), 4);
  assert.equal(readU32LE(bytes, 0x78), 1);
  assert.equal(readU32LE(bytes, 0x7c), 5);
  assert.equal(readU32LE(bytes, 0xb0), 1);
  assert.equal(readU32LE(bytes, 0xb4), 6);
  assert.equal(readU32LE(bytes, 0xe8), 0x6474e551);
  assert.equal(readU32LE(bytes, 0xec), 6);

  const mapped = parseHexWithMap(text);
  assert.equal(mapped.ok, true);
  if (!mapped.ok) return;

  const lint = lintSource(mapped.map);
  assert.equal(lint.ok, true, lint.ok ? "" : `lint failed: ${lint.code}`);
  if (lint.ok) {
    assert.equal(lint.report.problems.length, 0);
    assert.equal(lint.report.instructions, 1835);
  }

  const formatted = formatSource(mapped.map, text);
  assert.equal(formatted.ok, true, formatted.ok ? "" : `fmt failed: ${formatted.code}`);
  if (formatted.ok) {
    assert.equal(formatted.changed, false, "ocean.hex is not in canonical zero fmt form");
  }
});

test("ocean runs under guest-exec (default 16 MiB RSS) and emits a verified seamless-loop PNG", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }
  const built = buildGuest();
  assert.equal(built.error, "", `guest-exec build failed: ${built.detail}`);

  const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const elf = Uint8Array.from(parsed.bytes);

  const dryInput = buildInput(32, 32, 0.0, 1);
  const reply = runElf({
    elf,
    argv: [],
    stdin: dryInput,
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

  const tempDir = mkdtempSync(join(tmpdir(), "zerolang-ex-ocean-"));
  try {
    const binPath = join(tempDir, "ocean");
    const png0Path = join(tempDir, "t0.png");
    const png10Path = join(tempDir, "t10.png");
    writeFileSync(binPath, elf);
    chmodSync(binPath, 0o755);

    const r0 = spawnSync(binPath, [], { input: buildInput(64, 64, 0.0, 0, png0Path), timeout: 15_000 });
    assert.equal(r0.status, 0, `ocean t=0 exited ${String(r0.status)}`);
    const r10 = spawnSync(binPath, [], { input: buildInput(64, 64, 10.0, 0, png10Path), timeout: 15_000 });
    assert.equal(r10.status, 0, `ocean t=10 exited ${String(r10.status)}`);

    const png0 = readFileSync(png0Path);
    const png10 = readFileSync(png10Path);
    assert.equal(Buffer.compare(png0, png10), 0, "expected bit-exact 10.0 s seamless loop wrap");

    const { width, height, rgb } = decodeAndVerifyPng(png0);
    assert.equal(width, 64);
    assert.equal(height, 64);

    // Top-left pixel is sky (blue > red); lower-center pixel is ocean water
    const skyR = rgb[0]!;
    const skyB = rgb[2]!;
    assert.ok(skyB > skyR, `expected blue sky at (0,0), got R=${skyR} B=${skyB}`);

    const seaOff = (54 * 64 + 20) * 3;
    const seaR = rgb[seaOff]!;
    const seaB = rgb[seaOff + 2]!;
    assert.ok(seaB > seaR, `expected blue-green ocean at (20,54), got R=${seaR} B=${seaB}`);

    // Wide images (2400x16, 3840x16, and max-width 21840x1) must not overflow Adler-32 or scanline/stream buffers
    for (const [w, h] of [[2400, 16], [3840, 16], [21_840, 1]] as const) {
      const widePath = join(tempDir, `wide_${w}x${h}.png`);
      const rw = spawnSync(binPath, [], { input: buildInput(w, h, 0.0, 0, widePath), timeout: 15_000 });
      assert.equal(rw.status, 0, `ocean ${w}x${h} exited ${String(rw.status)}`);
      const decoded = decodeAndVerifyPng(readFileSync(widePath));
      assert.equal(decoded.width, w);
      assert.equal(decoded.height, h);
    }

    // Open failure, write failure (/dev/full), and invalid dimensions must exit non-zero
    const rBadOpen = spawnSync(binPath, [], {
      input: buildInput(16, 16, 0.0, 0, join(tempDir, "no-such-dir", "out.png")),
      timeout: 5_000,
    });
    assert.equal(rBadOpen.status, 1, `expected exit 1 on openat failure, got ${String(rBadOpen.status)}`);

    const rBadWrite = spawnSync(binPath, [], {
      input: buildInput(16, 16, 0.0, 0, "/dev/full"),
      timeout: 5_000,
    });
    assert.equal(rBadWrite.status, 1, `expected exit 1 on write failure (/dev/full), got ${String(rBadWrite.status)}`);

    const rZeroW = spawnSync(binPath, [], { input: buildInput(0, 16, 0.0, 1), timeout: 5_000 });
    assert.equal(rZeroW.status, 1, `expected exit 1 on width=0, got ${String(rZeroW.status)}`);

    const rOverMaxW = spawnSync(binPath, [], { input: buildInput(21_841, 1, 0.0, 1), timeout: 5_000 });
    assert.equal(rOverMaxW.status, 1, `expected exit 1 on width=21841, got ${String(rOverMaxW.status)}`);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});
