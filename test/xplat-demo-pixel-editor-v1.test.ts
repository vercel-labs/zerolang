import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  packAppPayloadV1,
  packLinuxPortableElf,
  runArm64PortableEmulated,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

function encodeStrokes(strokes: readonly { x: number; y: number; color: number }[]): Uint8Array {
  const buf = new Uint8Array(strokes.length * 8);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < strokes.length; i++) {
    const s = strokes[i]!;
    buf[i * 8] = s.x & 0xff;
    buf[i * 8 + 1] = s.y & 0xff;
    dv.setUint32(i * 8 + 4, s.color >>> 0, true);
  }
  return buf;
}

function oracleCanvas(strokes: readonly { x: number; y: number; color: number }[]): { fnv32: number; nonBg: number } {
  const bg = 0xff101820;
  const canvas = new Uint32Array(1024).fill(bg);
  for (let i = 0; i < Math.min(strokes.length, 32); i++) {
    const s = strokes[i]!;
    if (s.x < 32 && s.y < 32) {
      canvas[s.y * 32 + s.x] = (s.color | 0xff000000) >>> 0;
    }
  }
  let h = 0x811c9dc5 >>> 0;
  let nonBg = 0;
  for (let i = 0; i < 1024; i++) {
    const p = canvas[i]!;
    h = Math.imul((h ^ p) >>> 0, 0x01000193) >>> 0;
    if (p !== bg) nonBg += 1;
  }
  return { fnv32: h, nonBg };
}

test("examples/app-pixel-editor-v1 paired cores verify statically, clip OOB strokes, match reference oracle, and achieve bit-for-bit x86-64/AArch64 parity", () => {
  const x64Parsed = parseHexInput(readFileSync(join(ROOT, "examples/app-pixel-editor-v1/x86_64/core.hex"), "utf8"));
  const armParsed = parseHexInput(readFileSync(join(ROOT, "examples/app-pixel-editor-v1/aarch64/core.hex"), "utf8"));
  assert.equal(x64Parsed.ok, true);
  assert.equal(armParsed.ok, true);
  if (!x64Parsed.ok || !armParsed.ok) return;

  const slots = ["host_exit", "host_read", "host_write"];
  const wsX64 = verifyWriteSafety({ isa: "x86_64", bytes: x64Parsed.bytes, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsX64.ok, true, wsX64.ok ? "" : `x64 failed @0x${wsX64.offset.toString(16)}: ${wsX64.message}`);
  const wsArm = verifyWriteSafety({ isa: "aarch64", bytes: armParsed.bytes, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsArm.ok, true, wsArm.ok ? "" : `arm64 failed @0x${wsArm.offset.toString(16)}: ${wsArm.message}`);

  const payloadRes = packAppPayloadV1({ coreBytes: armParsed.bytes, allowedSlotIndices: [0, 1, 2], ftzDaz: false });
  assert.equal(payloadRes.ok, true, payloadRes.ok ? "" : payloadRes.message);

  // Script 1: 3 valid in-bounds strokes + 2 out-of-bounds strokes (99,5) & (4,40) that MUST be clipped!
  const script1 = [
    { x: 0, y: 0, color: 0x00ff3344 },
    { x: 15, y: 15, color: 0x0022ee88 },
    { x: 31, y: 31, color: 0x005588ff },
    { x: 99, y: 5, color: 0x00ffffff },
    { x: 4, y: 40, color: 0x00ffffff },
  ];
  // Script 2: different stroke pattern -> must produce a distinct canvas digest!
  const script2 = [
    { x: 1, y: 2, color: 0x00aa44cc },
    { x: 10, y: 10, color: 0x00ffaa00 },
  ];

  const runArm = (strokes: readonly { x: number; y: number; color: number }[]) => {
    const res = runArm64PortableEmulated({
      coreBytes: armParsed.bytes,
      allowedHostSlots: slots,
      stdin: encodeStrokes(strokes),
    });
    assert.equal(res.ok, true);
    assert.equal(res.outcome, "exited");
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout.length, 8);
    const dv = new DataView(res.stdout.buffer, res.stdout.byteOffset, res.stdout.byteLength);
    return { raw: res.stdout, fnv32: dv.getUint32(0, true), nonBg: dv.getUint32(4, true) };
  };

  const out1 = runArm(script1);
  const exp1 = oracleCanvas(script1);
  assert.equal(out1.fnv32, exp1.fnv32, "script1 FNV-1a canvas digest must match oracle");
  assert.equal(out1.nonBg, 3, "only the 3 in-bounds strokes must modify the canvas (2 OOB clipped)");

  const out2 = runArm(script2);
  const exp2 = oracleCanvas(script2);
  assert.equal(out2.fnv32, exp2.fnv32, "script2 FNV-1a canvas digest must match oracle");
  assert.equal(out2.nonBg, 2);
  assert.notEqual(out1.fnv32, out2.fnv32, "distinct stroke scripts must produce distinct canvases");

  // Native Linux x86-64 execution parity against AArch64!
  if (process.platform === "linux" && process.arch === "x64") {
    const packedElf = packLinuxPortableElf({ coreBytes: x64Parsed.bytes, allowedHostSlots: slots });
    assert.equal(packedElf.ok, true, packedElf.ok ? "" : packedElf.message);
    if (!packedElf.ok) return;
    const tmp = mkdtempSync(join(tmpdir(), "zl-pixel-ed-"));
    try {
      const elfPath = join(tmp, "pixel-editor");
      writeFileSync(elfPath, packedElf.image, { mode: 0o755 });
      const run = spawnSync(elfPath, [], { input: Buffer.from(encodeStrokes(script1)) });
      assert.equal(run.status, 0);
      assert.deepEqual(Array.from(run.stdout), Array.from(out1.raw), "x86-64 native canvas output must match AArch64 bit-for-bit!");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Negative fixture: removing BOTH the `cmp r9, 0x20; jae` (`0x6c..0x6d`) y-clip check AND the
  // `cmp r9, 0x400; jae` (`0x7c..0x7d`) bounds check while widening `shl r9, 5` -> `shl r9, 8`
  // (`0x71`) lets `y = 255` reach offset `255 * 256 * 4 = 261120 > 65536` scratch -> MUST fail closed!
  const badX64 = [...x64Parsed.bytes];
  badX64[0x6c] = 0x90;
  badX64[0x6d] = 0x90;
  badX64[0x71] = 0x08;
  badX64[0x7c] = 0x90;
  badX64[0x7d] = 0x90;
  const wsBad = verifyWriteSafety({ isa: "x86_64", bytes: badX64, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsBad.ok, false, "unclipped canvas pixel store must fail write-safety closed");
});
