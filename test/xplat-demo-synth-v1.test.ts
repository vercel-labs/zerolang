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
  verifyAppPayloadV1,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

test("examples/app-synth-v1 paired x86_64 and aarch64 cores verify statically, execute identically bit-for-bit across ISAs, and produce 4 distinct non-blank animated frames", () => {
  const x64Hex = readFileSync(join(ROOT, "examples/app-synth-v1/x86_64/core.hex"), "utf8");
  const armHex = readFileSync(join(ROOT, "examples/app-synth-v1/aarch64/core.hex"), "utf8");
  const x64Parsed = parseHexInput(x64Hex);
  const armParsed = parseHexInput(armHex);
  assert.equal(x64Parsed.ok, true);
  assert.equal(armParsed.ok, true);
  if (!x64Parsed.ok || !armParsed.ok) return;

  // 1. Static write-safety verification on BOTH ISAs!
  const wsX64 = verifyWriteSafety({
    isa: "x86_64",
    bytes: x64Parsed.bytes,
    allowedHostSlots: ["host_exit", "host_write"],
    entryMode: "core-program",
  });
  assert.equal(wsX64.ok, true, wsX64.ok ? "" : `x64 failed @0x${wsX64.offset.toString(16)}: ${wsX64.message}`);

  const wsArm = verifyWriteSafety({
    isa: "aarch64",
    bytes: armParsed.bytes,
    allowedHostSlots: ["host_exit", "host_write"],
    entryMode: "core-program",
  });
  assert.equal(wsArm.ok, true, wsArm.ok ? "" : `arm64 failed @0x${wsArm.offset.toString(16)}: ${wsArm.message}`);

  // 2. Pack AArch64 core into verified ZLAPPV1 payload (macOS Apple Silicon app template container)!
  const payloadRes = packAppPayloadV1({
    coreBytes: armParsed.bytes,
    allowedSlotIndices: [0, 2],
    ftzDaz: false,
  });
  assert.equal(payloadRes.ok, true, payloadRes.ok ? "" : payloadRes.message);
  if (payloadRes.ok) {
    const ver = verifyAppPayloadV1(payloadRes.payload);
    assert.equal(ver.ok, true);
  }

  // 3. Execute AArch64 core deterministically in virtual host!
  const armRun = runArm64PortableEmulated({
    coreBytes: armParsed.bytes,
    allowedHostSlots: ["host_exit", "host_write"],
  });
  assert.equal(armRun.ok, true, armRun.ok ? "" : armRun.message);
  if (!armRun.ok) return;
  assert.equal(armRun.outcome, "exited");
  assert.equal(armRun.exitCode, 0);
  assert.equal(armRun.stdout.length, 32, "must emit 32-byte 4-frame waveform+pixel summary");

  // Verify all 4 frames are non-blank (alpha=0xff, non-zero RGB) and strictly distinct!
  const dv = new DataView(armRun.stdout.buffer, armRun.stdout.byteOffset, armRun.stdout.byteLength);
  const framePixels = new Set<number>();
  for (let f = 0; f < 4; f++) {
    const px = dv.getUint32(f * 4, true);
    const phase = dv.getUint32(16 + f * 4, true);
    const expectedPhase = (((f + 1) * 0x01020305) * 512) >>> 0;
    const expectedPx = (expectedPhase | 0xff000000) >>> 0;
    assert.equal(phase, expectedPhase, `frame ${String(f)} final phase mismatch`);
    assert.equal(px, expectedPx, `frame ${String(f)} final pixel mismatch`);
    framePixels.add(px);
  }
  assert.equal(framePixels.size, 4, "all 4 animated frames must have distinct pixel values");

  // 4. On Linux x86-64, pack & execute the x86_64 core NATIVELY and prove bit-for-bit cross-ISA parity!
  if (process.platform === "linux" && process.arch === "x64") {
    const packedElf = packLinuxPortableElf({
      coreBytes: x64Parsed.bytes,
      allowedHostSlots: ["host_exit", "host_write"],
    });
    assert.equal(packedElf.ok, true, packedElf.ok ? "" : packedElf.message);
    if (!packedElf.ok) return;
    const tmp = mkdtempSync(join(tmpdir(), "zl-synth-v1-"));
    try {
      const elfPath = join(tmp, "synth-v1");
      writeFileSync(elfPath, packedElf.image, { mode: 0o755 });
      const run = spawnSync(elfPath, [], { encoding: "buffer" });
      assert.equal(run.status, 0);
      assert.deepEqual(Array.from(run.stdout), Array.from(armRun.stdout), "x86-64 native stdout must match AArch64 bit-for-bit!");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // 5. Negative fixture: removing the loop bound check in x86_64 core fails write-safety closed!
  const badX64 = [...x64Parsed.bytes];
  badX64[0x20] = 0x90; // replace jae 0x3d (73 1b) with nop; nop -> unbounded scratch overflow
  badX64[0x21] = 0x90;
  const wsBad = verifyWriteSafety({
    isa: "x86_64",
    bytes: badX64,
    allowedHostSlots: ["host_exit", "host_write"],
    entryMode: "core-program",
  });
  assert.equal(wsBad.ok, false, "unbounded store loop must fail write-safety closed");
});
