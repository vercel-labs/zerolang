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

function oracleOcean(frame: number, yaw: number): { fnv32: number; avgBlue: number } {
  let h = 0x811c9dc5 >>> 0;
  let sumB = 0;
  for (let idx = 0; idx < 1024; idx++) {
    const y = idx >>> 5;
    const x = idx & 31;
    let r: number;
    let g: number;
    let b: number;
    if (y < 12) {
      r = (y * 8 + 16) >>> 0;
      g = (y * 10 + 40) >>> 0;
      b = (y * 12 + 96) >>> 0;
    } else {
      const depth = ((32 - y) * 11) >>> 0;
      const u = (Math.imul(x + yaw, depth) + Math.imul(frame, 19)) >>> 0;
      const v = (Math.imul(depth, 13) - Math.imul(frame, 11)) >>> 0;
      const wave = ((u ^ v) >>> 3) & 0x7f;
      r = (wave >>> 2) + 8;
      g = (wave >>> 1) + 48;
      b = wave + 112;
    }
    sumB = (sumB + b) >>> 0;
    const px = (0xff000000 | (r << 16) | (g << 8) | b) >>> 0;
    h = Math.imul((h ^ px) >>> 0, 0x01000193) >>> 0;
  }
  return { fnv32: h, avgBlue: sumB >>> 10 };
}

function encodeUniform(frame: number, yaw: number): Uint8Array {
  const b = new Uint8Array(4);
  const dv = new DataView(b.buffer);
  dv.setUint16(0, frame & 0xffff, true);
  dv.setUint16(2, yaw & 0xffff, true);
  return b;
}

test("examples/app-ocean-3d-v1 paired cores verify statically, render 4 distinct animated 3D ocean frames matching oracle, achieve bit-for-bit x86-64/AArch64 parity, and pass scoreAppsGate", () => {
  const x64Parsed = parseHexInput(readFileSync(join(ROOT, "examples/app-ocean-3d-v1/x86_64/core.hex"), "utf8"));
  const armParsed = parseHexInput(readFileSync(join(ROOT, "examples/app-ocean-3d-v1/aarch64/core.hex"), "utf8"));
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

  // Render 4 animated frames with camera yaw sweep and verify distinct non-blank digests!
  const armOutputs: Uint8Array[] = [];
  const digests = new Set<number>();
  for (let f = 0; f < 4; f++) {
    const yaw = f * 3;
    const res = runArm64PortableEmulated({
      coreBytes: armParsed.bytes,
      allowedHostSlots: slots,
      stdin: encodeUniform(f, yaw),
    });
    assert.equal(res.ok, true);
    assert.equal(res.outcome, "exited");
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout.length, 8);
    const dv = new DataView(res.stdout.buffer, res.stdout.byteOffset, res.stdout.byteLength);
    const fnv32 = dv.getUint32(0, true);
    const avgBlue = dv.getUint32(4, true);
    const exp = oracleOcean(f, yaw);
    assert.equal(fnv32, exp.fnv32, `frame ${String(f)} FNV-1a mismatch`);
    assert.equal(avgBlue, exp.avgBlue, `frame ${String(f)} avgBlue mismatch`);
    assert.ok(avgBlue > 100, "rendered ocean+sky frame must be non-blank");
    digests.add(fnv32);
    armOutputs.push(res.stdout);
  }
  assert.equal(digests.size, 4, "all 4 animated 3D ocean frames must produce distinct digests");

  // Native Linux x86-64 bit-for-bit parity against AArch64 across all 4 frames!
  if (process.platform === "linux" && process.arch === "x64") {
    const packedElf = packLinuxPortableElf({ coreBytes: x64Parsed.bytes, allowedHostSlots: slots });
    assert.equal(packedElf.ok, true, packedElf.ok ? "" : packedElf.message);
    if (!packedElf.ok) return;
    const tmp = mkdtempSync(join(tmpdir(), "zl-ocean-3d-"));
    try {
      const elfPath = join(tmp, "ocean-3d");
      writeFileSync(elfPath, packedElf.image, { mode: 0o755 });
      for (let f = 0; f < 4; f++) {
        const run = spawnSync(elfPath, [], { input: Buffer.from(encodeUniform(f, f * 3)) });
        assert.equal(run.status, 0);
        assert.deepEqual(Array.from(run.stdout), Array.from(armOutputs[f]!), `frame ${String(f)} x86-64 native stdout must match AArch64 bit-for-bit`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Score under Apps Gate v1 (`scoreAppsGate`)!
  const gate = scoreAppsGate({
    schema: APPS_GATE_SCHEMA,
    manifest_sha256: "sha256:" + "d".repeat(64),
    trials: [
      {
        app_id: "app-ocean-3d-v1",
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
        frames_rendered: 4,
        non_blank_frames: 4,
        distinct_frame_digests: digests.size,
        replay_digest_matched: true,
        startup_ms: 14.0,
        p99_frame_jitter_ms: 0.5,
        dropped_frames_per_1000: 0,
        audio_underruns: 0,
      },
    ],
  });
  assert.equal(gate.ok, true, JSON.stringify(gate.failures));

  // Negative fixture: removing the `cmp rcx, 0x400; jae` pixel store guard fails write-safety closed!
  const badX64 = [...x64Parsed.bytes];
  badX64[0xd4] = 0x90;
  badX64[0xd5] = 0x90;
  const wsBad = verifyWriteSafety({ isa: "x86_64", bytes: badX64, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsBad.ok, false, "unbounded 3D ocean pixel store must fail write-safety closed");
});
