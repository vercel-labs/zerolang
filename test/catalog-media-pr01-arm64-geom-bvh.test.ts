import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { type RoutineContract } from "../src/catalog/schema.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT, readCatalogContract } from "./harness.ts";

const PR01_BUNDLES: readonly (readonly [string, number])[] = [
  ["catalog/geom/bvh_build_sah@0.0.1", 2],
  ["catalog/geom/bvh_traverse@0.0.0", 1],
  ["catalog/geom/grid_traverse@0.0.0", 1],
  ["catalog/geom/ray_heightfield@0.0.0", 2],
];

describe("Phase 0 PR-01: AArch64 ports for 4 geom/ BVH/DDA/heightfield kernels", () => {
  it("validates, statically verifies, executes live arm64 cases, and qualifies all 4 bundles for xplat", () => {
    for (const [rel, expectedCases] of PR01_BUNDLES) {
      const rootDir = join(ROOT, rel);
      const valRoot = validateBundleDir(rootDir);
      assert.equal(valRoot.ok, true, `${rel} root validate: ${valRoot.errors.join("; ")}`);

      const armDir = join(rootDir, "arm64");
      const valArm = validateBundleDir(armDir);
      assert.equal(valArm.ok, true, `${rel}/arm64 validate: ${valArm.errors.join("; ")}`);

      const verArm = verifyCatalogBundle(armDir, true);
      assert.equal(
        verArm.ok,
        true,
        `${rel}/arm64 verify: ${verArm.code}: ${verArm.message} at ${String(verArm.offset)}`,
      );
      assert.equal(verArm.cases?.failed ?? 0, 0, `${rel}/arm64 cases: ${JSON.stringify(verArm.cases)}`);
      assert.equal(
        verArm.cases?.executed ?? 0,
        expectedCases,
        `${rel}/arm64 expected ${String(expectedCases)} live executed cases`,
      );

      const qualArm = qualifyCatalogBundle(armDir, join(ROOT, "catalog"));
      assert.equal(
        qualArm.status,
        "qualified",
        `${rel}/arm64 xplat: ${qualArm.reason_code}: ${qualArm.reason_message}`,
      );
      assert.deepEqual(qualArm.portable_targets, ["linux-aarch64", "darwin-aarch64", "win32-aarch64"]);
    }
  });

  it("exercises multi-split 8-bin SAH partitioning on 6 spatially separated triangles in bvh_build_sah/arm64", () => {
    const f32h = (...vals: number[]): string => {
      const b = Buffer.alloc(vals.length * 4);
      vals.forEach((v, i) => b.writeFloatLE(v, i * 4));
      return b.toString("hex");
    };
    // 6 triangles spread along X in shuffled order to exercise binning, SAH sweep, and 2-pointer swap partitioning:
    const xs = [10, 0, 12, 2, 14, 4];
    const trisHex = xs
      .map((x) => f32h(x, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0))
      .join("");
    const nodesHex = "00".repeat(6 * 64);
    const scratchHex = "00".repeat(2048);

    const armDir = join(ROOT, "catalog/geom/bvh_build_sah@0.0.1/arm64");
    const armHex = parseHexInput(readFileSync(join(armDir, "code.hex"), "utf8"));
    assert.equal(armHex.ok, true);
    if (!armHex.ok) return;
    const contract = readCatalogContract<RoutineContract>(armDir);

    const tmp = mkdtempSync(join(tmpdir(), "zl-pr01-bvh6-"));
    try {
      mkdirSync(join(tmp, "tests"), { recursive: true });
      writeFileSync(
        join(tmp, "tests/public.json"),
        JSON.stringify({
          schema: "zerolang-catalog-cases-v2",
          cases: [
            {
              name: "six_triangles_sah_split",
              buffers: { tris: trisHex, nodes: nodesHex, scratch: scratchHex },
              params: {
                tris: { buffer: "tris", offset: 0, len: 6 * 48 },
                n_tris: 6,
                nodes_out: { buffer: "nodes", offset: 0, len: 6 * 64 },
                scratch: { buffer: "scratch", offset: 0, len: 2048 },
              },
              returns: { n_nodes: 7 },
            },
          ],
        }),
      );
      const res = verifyContractBytes(contract, armHex.bytes, tmp);
      assert.equal(res.ok, true, `bvh_build_sah 6-tri split: ${res.code}: ${res.message}`);
      assert.equal(res.cases?.executed ?? 0, 1);
      assert.equal(res.cases?.failed ?? 0, 0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("negative: fails closed on shrunk scratch/stack/header spans and tampered code bytes", () => {
    {
      const dir = join(ROOT, "catalog/geom/bvh_build_sah@0.0.1/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[3] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 1024 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/geom/bvh_traverse@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[4] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 128 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/geom/ray_heightfield@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const contract = readCatalogContract<RoutineContract>(dir);
      const bad = [...hex.bytes];
      bad[0] = (bad[0] ?? 0) ^ 0x01;
      assert.equal(verifyContractBytes(contract, bad).ok, false);
    }
  });
});
