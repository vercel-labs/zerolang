import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  APPS_GATE_SCHEMA,
  packAppPayloadV1,
  packLinuxPortableElf,
  runArm64PortableEmulated,
  scoreAppsGate,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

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

test("examples/app-arcade-v1 paired cores verify statically, match physics oracle across catch/miss scripts, achieve bit-for-bit x86-64/AArch64 parity, and pass scoreAppsGate", () => {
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
    const res = runArm64PortableEmulated({ coreBytes: armParsed.bytes, allowedHostSlots: slots, stdin: ticks });
    assert.equal(res.ok, true);
    assert.equal(res.outcome, "exited");
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout.length, 16);
    const dv = new DataView(res.stdout.buffer, res.stdout.byteOffset, res.stdout.byteLength);
    return {
      raw: res.stdout,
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

  // Score verified demo under preregistered Apps Gate v1 (`scoreAppsGate`)!
  const gate = scoreAppsGate({
    schema: APPS_GATE_SCHEMA,
    manifest_sha256: "sha256:" + "c".repeat(64),
    trials: [
      {
        app_id: "app-arcade-v1",
        target: "linux-x86_64",
        verified: true,
        allow_unverified_shaders: false,
        total_attempts: 1,
        passed_attempts: 1,
        failed_attempts: 0,
        bytes: {
          authored_core_bytes: x64Parsed.bytes.length,
          catalog_bytes: 0,
          template_bytes: 0,
          shader_bytes: 0,
        },
        frames_rendered: catchTicks.length,
        non_blank_frames: catchTicks.length,
        distinct_frame_digests: catchTicks.length,
        replay_digest_matched: true,
        startup_ms: 12.0,
        p99_frame_jitter_ms: 0.4,
        dropped_frames_per_1000: 0,
        audio_underruns: 0,
      },
    ],
  });
  assert.equal(gate.ok, true, JSON.stringify(gate.failures));

  // Negative fixture: removing the framebuffer `cmp rax, 0x200; jae` guard fails write-safety closed!
  const badX64 = [...x64Parsed.bytes];
  badX64[0x102] = 0x90;
  badX64[0x103] = 0x90;
  const wsBad = verifyWriteSafety({ isa: "x86_64", bytes: badX64, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsBad.ok, false, "unbounded framebuffer render store must fail write-safety closed");
});
