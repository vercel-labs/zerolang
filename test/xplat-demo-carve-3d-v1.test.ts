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
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

type ChiselOp = { readonly cx: number; readonly cy: number; readonly cz: number; readonly rSq: number };

function encodeChisels(ops: readonly ChiselOp[]): Uint8Array {
  const b = new Uint8Array(ops.length * 4);
  for (let i = 0; i < ops.length; i++) {
    const o = ops[i]!;
    b[i * 4] = o.cx & 0xff;
    b[i * 4 + 1] = o.cy & 0xff;
    b[i * 4 + 2] = o.cz & 0xff;
    b[i * 4 + 3] = o.rSq & 0xff;
  }
  return b;
}

function oracleCarve3d(ops: readonly ChiselOp[]): { fnv32: number; solidVoxels: number } {
  const grid = new Uint8Array(4096);
  for (let idx = 0; idx < 4096; idx++) {
    const dx = (idx & 15) - 8;
    const dy = ((idx >>> 4) & 15) - 8;
    const dz = (idx >>> 8) - 8;
    grid[idx] = dx * dx + dy * dy + dz * dz <= 36 ? 1 : 0;
  }
  for (let k = 0; k < Math.min(ops.length, 16); k++) {
    const o = ops[k]!;
    for (let idx = 0; idx < 4096; idx++) {
      const dx = (idx & 15) - o.cx;
      const dy = ((idx >>> 4) & 15) - o.cy;
      const dz = (idx >>> 8) - o.cz;
      if (dx * dx + dy * dy + dz * dz <= o.rSq) grid[idx] = 0;
    }
  }
  let solidVoxels = 0;
  for (let i = 0; i < 4096; i++) solidVoxels += grid[i]!;

  let h = 0x811c9dc5 >>> 0;
  for (let p = 0; p < 256; p++) {
    let px = 0xff101420 >>> 0;
    for (let z = 15; z >= 0; z--) {
      if (grid[(z << 8) | p] !== 0) {
        const shade = (16 - z) * 14;
        px = (0xff000040 | (shade << 16) | ((shade >>> 1) << 8)) >>> 0;
      }
    }
    h = Math.imul((h ^ px) >>> 0, 0x01000193) >>> 0;
  }
  return { fnv32: h, solidVoxels };
}

test("examples/app-carve-3d-v1 paired cores verify statically, carve 3D voxels and ray-cast identically to oracle, replay deterministically, and achieve bit-for-bit x86-64/AArch64 parity", () => {
  const x64Parsed = parseHexInput(readFileSync(join(ROOT, "examples/app-carve-3d-v1/x86_64/core.hex"), "utf8"));
  const armParsed = parseHexInput(readFileSync(join(ROOT, "examples/app-carve-3d-v1/aarch64/core.hex"), "utf8"));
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

  const scripts: readonly (readonly ChiselOp[])[] = [
    [], // intact 3D sphere
    [{ cx: 8, cy: 8, cz: 4, rSq: 12 }], // front dimple carved out
    [
      { cx: 8, cy: 8, cz: 4, rSq: 12 },
      { cx: 5, cy: 6, cz: 6, rSq: 16 },
    ], // deeper dual-chisel sculpture
  ];

  const armOutputs: Uint8Array[] = [];
  const digests = new Set<number>();
  let prevVoxels = Infinity;

  for (let s = 0; s < scripts.length; s++) {
    const ops = scripts[s]!;
    const stdin = encodeChisels(ops);
    const res1 = runArm64PortableEmulated({ coreBytes: armParsed.bytes, allowedHostSlots: slots, stdin });
    const res2 = runArm64PortableEmulated({ coreBytes: armParsed.bytes, allowedHostSlots: slots, stdin });
    assert.equal(res1.ok, true);
    assert.equal(res2.ok, true);
    assert.equal(res1.outcome, "exited");
    assert.equal(res1.exitCode, 0);
    assert.equal(res1.stdout.length, 8);
    assert.equal(
      createHash("sha256").update(res1.stdout).digest("hex"),
      createHash("sha256").update(res2.stdout).digest("hex"),
      `script ${String(s)} deterministic replay mismatch`,
    );

    const dv = new DataView(res1.stdout.buffer, res1.stdout.byteOffset, res1.stdout.byteLength);
    const fnv32 = dv.getUint32(0, true);
    const solidVoxels = dv.getUint32(4, true);
    const exp = oracleCarve3d(ops);
    assert.equal(fnv32, exp.fnv32, `script ${String(s)} 3D ray-cast FNV-1a mismatch`);
    assert.equal(solidVoxels, exp.solidVoxels, `script ${String(s)} solid voxel count mismatch`);
    assert.ok(solidVoxels < prevVoxels, "each 3D chisel script must remove material");
    prevVoxels = solidVoxels;
    digests.add(fnv32);
    armOutputs.push(res1.stdout);
  }
  assert.equal(digests.size, 3, "unsculpted and carved 3D scenes must produce distinct ray-cast digests");

  // Native Linux x86-64 bit-for-bit parity against AArch64!
  if (process.platform === "linux" && process.arch === "x64") {
    const packedElf = packLinuxPortableElf({ coreBytes: x64Parsed.bytes, allowedHostSlots: slots });
    assert.equal(packedElf.ok, true, packedElf.ok ? "" : packedElf.message);
    if (!packedElf.ok) return;
    const tmp = mkdtempSync(join(tmpdir(), "zl-carve-3d-"));
    try {
      const elfPath = join(tmp, "carve-3d");
      writeFileSync(elfPath, packedElf.image, { mode: 0o755 });
      for (let s = 0; s < scripts.length; s++) {
        const run = spawnSync(elfPath, [], { input: Buffer.from(encodeChisels(scripts[s]!)) });
        assert.equal(run.status, 0);
        assert.deepEqual(Array.from(run.stdout), Array.from(armOutputs[s]!), `script ${String(s)} x86-64 native output must match AArch64 bit-for-bit`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Negative fixture: removing the `cmp rcx, 0x1000; jae` voxel store guard fails write-safety closed!
  const badX64 = [...x64Parsed.bytes];
  badX64[0x0d] = 0x90;
  badX64[0x0e] = 0x90;
  const wsBad = verifyWriteSafety({ isa: "x86_64", bytes: badX64, allowedHostSlots: slots, entryMode: "core-program" });
  assert.equal(wsBad.ok, false, "unbounded 3D voxel grid store must fail write-safety closed");
});
