import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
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
  VIRTUAL_HOST_LAYOUT,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

/** The demo paints a 32x16 grid of little-endian 0xffffe040 pixels into scratch+0. */
const FRAMEBUFFER_BYTES = 32 * 16 * 4;
const FRAMEBUFFER_PIXEL = 0xffffe040;

/** Reads one painted pixel of the rendered grid. */
function pixelAt(framebuffer: Uint8Array, x: number, y: number): number {
  const dv = new DataView(framebuffer.buffer, framebuffer.byteOffset, framebuffer.byteLength);
  return dv.getUint32((y * 32 + x) * 4, true);
}

function oracleArcade(ticks: Uint8Array): { ballX: number; ballY: number; paddleX: number; score: number } {
  const n = Math.min(ticks.length, 64);
  let ballX = 16;
  let ballY = 8;
  let vx = 1;
  let vy = 1;
  let paddleX = 14;
  let score = 0;
  for (let t = 0; t < n; t++) {
    const cmd = ticks[t]!;
    if (cmd === 1 && paddleX > 0) paddleX -= 1;
    if (cmd === 2 && paddleX < 26) paddleX += 1;
    ballX += vx;
    ballY += vy;
    if (ballX <= 0) { ballX = 0; vx = 1; }
    if (ballX >= 31) { ballX = 31; vx = -1; }
    if (ballY <= 0) { ballY = 0; vy = 1; }
    if (ballY >= 15) {
      if (ballX >= paddleX && ballX < paddleX + 6) {
        ballY = 14;
        vy = -1;
        score += 10;
      } else {
        ballX = 16;
        ballY = 4;
        vy = 1;
      }
    }
  }
  return { ballX, ballY, paddleX, score };
}

test("examples/app-arcade-v1 paired cores verify statically, match physics oracle across catch/miss scripts, animate deterministically, and achieve bit-for-bit x86-64/AArch64 parity", () => {
  const x64Parsed = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/x86_64/core.hex"), "utf8"));
  const armParsed = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/aarch64/core.hex"), "utf8"));
  assert.equal(x64Parsed.ok, true);
  assert.equal(armParsed.ok, true);
  if (!x64Parsed.ok || !armParsed.ok) return;

  const slots = ["host_exit", "host_read", "host_write"];
  const wsX64 = verifyWriteSafety({ isa: "x86_64", bytes: x64Parsed.bytes, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsX64.ok, true, wsX64.ok ? "" : `x64 failed @0x${wsX64.offset.toString(16)}: ${wsX64.message}`);
  const wsArm = verifyWriteSafety({ isa: "aarch64", bytes: armParsed.bytes, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsArm.ok, true, wsArm.ok ? "" : `arm64 failed @0x${wsArm.offset.toString(16)}: ${wsArm.message}`);

  const packedApp = packAppPayloadV1({ coreBytes: armParsed.bytes, allowedSlotIndices: [0, 1, 2], ftzDaz: false });
  assert.equal(packedApp.ok, true, packedApp.ok ? "" : packedApp.message);

  // Script A: steer right for 10 ticks -> catches ball at (23, 15) on tick 7 and scores >= 10!
  const catchTicks = new Uint8Array(40);
  catchTicks.fill(2, 0, 10);
  // Script B: steer left for 12 ticks -> moves paddle away to 2 and misses (score === 0)!
  const missTicks = new Uint8Array(12);
  missTicks.fill(1, 0, 12);

  const runArm = (ticks: Uint8Array) => {
    const res = runArm64PortableEmulated({
      coreBytes: armParsed.bytes,
      allowedHostSlots: slots,
      stdin: ticks,
      snapshotRegions: [{ va: VIRTUAL_HOST_LAYOUT.scratchVa, length: FRAMEBUFFER_BYTES }],
    });
    assert.equal(res.ok, true);
    assert.equal(res.outcome, "exited");
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout.length, 16);
    const dv = new DataView(res.stdout.buffer, res.stdout.byteOffset, res.stdout.byteLength);
    return {
      raw: res.stdout,
      framebuffer: res.snapshots?.[0] ?? new Uint8Array(0),
      ballX: dv.getUint32(0, true),
      ballY: dv.getUint32(4, true),
      paddleX: dv.getUint32(8, true),
      score: dv.getUint32(12, true),
    };
  };

  const outCatch = runArm(catchTicks);
  const expCatch = oracleArcade(catchTicks);
  assert.deepEqual(
    { ballX: outCatch.ballX, ballY: outCatch.ballY, paddleX: outCatch.paddleX, score: outCatch.score },
    expCatch,
    "catch script must match physics oracle",
  );
  assert.ok(outCatch.score >= 10, `expected catch script score >= 10, got ${String(outCatch.score)}`);

  const outMiss = runArm(missTicks);
  const expMiss = oracleArcade(missTicks);
  assert.deepEqual(
    { ballX: outMiss.ballX, ballY: outMiss.ballY, paddleX: outMiss.paddleX, score: outMiss.score },
    expMiss,
    "miss script must match physics oracle",
  );
  assert.equal(outMiss.score, 0, "miss script must score 0");

  // Native Linux x86-64 bit-for-bit parity against AArch64!
  if (process.platform === "linux" && process.arch === "x64") {
    const packedElf = packLinuxPortableElf({ coreBytes: x64Parsed.bytes, allowedHostSlots: slots });
    assert.equal(packedElf.ok, true, packedElf.ok ? "" : packedElf.message);
    if (!packedElf.ok) return;
    const tmp = mkdtempSync(join(tmpdir(), "zl-arcade-v1-"));
    try {
      const elfPath = join(tmp, "arcade-v1");
      writeFileSync(elfPath, packedElf.image, { mode: 0o755 });
      const r1 = spawnSync(elfPath, [], { input: Buffer.from(catchTicks) });
      assert.equal(r1.status, 0);
      assert.deepEqual(Array.from(r1.stdout), Array.from(outCatch.raw), "x86-64 native catch output must match AArch64 bit-for-bit");
      const r2 = spawnSync(elfPath, [], { input: Buffer.from(missTicks) });
      assert.equal(r2.status, 0);
      assert.deepEqual(Array.from(r2.stdout), Array.from(outMiss.raw), "x86-64 native miss output must match AArch64 bit-for-bit");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Measure real multi-frame animation and deterministic two-run replay directly (no supplied/hardcoded gate metrics):
  const frameDigests = new Set<string>();
  let nonBlankFrames = 0;
  for (let nTicks = 1; nTicks <= 4; nTicks++) {
    const slice = catchTicks.subarray(0, nTicks);
    const rA = runArm(slice);
    const rB = runArm(slice);
    const shaA = createHash("sha256").update(rA.raw).digest("hex");
    const shaB = createHash("sha256").update(rB.raw).digest("hex");
    assert.equal(shaA, shaB, `replay digest mismatch at tick ${String(nTicks)}`);
    if (rA.raw.some((b) => b !== 0)) nonBlankFrames += 1;
    frameDigests.add(shaA);
  }
  assert.equal(nonBlankFrames, 4, "all 4 measured frames must be non-blank");
  assert.equal(frameDigests.size, 4, "all 4 measured frames must produce distinct state digests");

  // Rendered pixels, not only the 16-byte physics words: every tick paints the ball at the grid
  // cell the physics reports, so a blank framebuffer cannot pass this test.
  const renderedCells = new Set<number>();
  for (let nTicks = 1; nTicks <= 4; nTicks++) {
    const frame = runArm(catchTicks.subarray(0, nTicks));
    assert.equal(frame.framebuffer.length, FRAMEBUFFER_BYTES, "framebuffer snapshot must cover the 32x16 grid");
    assert.equal(
      pixelAt(frame.framebuffer, frame.ballX, frame.ballY),
      FRAMEBUFFER_PIXEL,
      `tick ${String(nTicks)} must paint the rendered ball at (${String(frame.ballX)},${String(frame.ballY)})`,
    );
    for (let i = 0; i < FRAMEBUFFER_BYTES; i += 4) {
      const px = pixelAt(frame.framebuffer, (i / 4) % 32, Math.floor(i / 4 / 32));
      if (px !== 0) {
        assert.equal(px, FRAMEBUFFER_PIXEL, "only the ball pixel colour may appear in the grid");
        renderedCells.add(i);
      }
    }
  }
  assert.equal(renderedCells.size, 4, "four animated ticks must paint four distinct cells");

  // Negative fixture: blanking the framebuffer store leaves the physics words correct and the
  // rendered grid empty, so the pixel assertions above are what catches a blank framebuffer.
  const blankedCore = [...armParsed.bytes];
  blankedCore.splice(0x124, 4, 0x1f, 0x20, 0x03, 0xd5); // str w9,[x19,x12,lsl #2] -> nop
  const blankRun = runArm64PortableEmulated({
    coreBytes: blankedCore,
    allowedHostSlots: slots,
    stdin: catchTicks,
    snapshotRegions: [{ va: VIRTUAL_HOST_LAYOUT.scratchVa, length: FRAMEBUFFER_BYTES }],
  });
  assert.equal(blankRun.ok, true);
  if (blankRun.ok) {
    assert.equal(blankRun.outcome, "exited");
    const dv = new DataView(blankRun.stdout.buffer, blankRun.stdout.byteOffset, blankRun.stdout.byteLength);
    assert.deepEqual(
      {
        ballX: dv.getUint32(0, true),
        ballY: dv.getUint32(4, true),
        paddleX: dv.getUint32(8, true),
        score: dv.getUint32(12, true),
      },
      expCatch,
      "blanking the renderer must leave the physics words unchanged",
    );
    const blank = blankRun.snapshots?.[0] ?? new Uint8Array(0);
    assert.equal(blank.length, FRAMEBUFFER_BYTES);
    assert.equal(
      blank.some((b) => b !== 0),
      false,
      "a blanked framebuffer must report no painted pixels",
    );
  }

  // Negative fixture: removing the framebuffer `cmp rax, 0x200; jae` guard fails write-safety closed!
  const badX64 = [...x64Parsed.bytes];
  badX64[0x102] = 0x90;
  badX64[0x103] = 0x90;
  const wsBad = verifyWriteSafety({ isa: "x86_64", bytes: badX64, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsBad.ok, false, "unbounded framebuffer render store must fail write-safety closed");
});
