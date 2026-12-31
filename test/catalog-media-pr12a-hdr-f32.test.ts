import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import { type RoutineContract } from "../src/catalog/schema.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT, readCatalogContract } from "./harness.ts";

const PR12A_BUNDLES: readonly (readonly [string, number])[] = [
  ["catalog/tex/sample_bilinear_f32@0.0.0", 4],
  ["catalog/img/hdr_downsample_box_f32@0.0.0", 3],
  ["catalog/img/bloom_hdr_f32@0.0.0", 6],
  ["catalog/img/tonemap_hdr_camera_f32@0.0.0", 3],
  ["catalog/gfx2d/splat_streak_hdr_f32@0.0.0", 4],
];

describe("Wave 1A PR-12a: linear float32 HDR image & splat pipeline (5 routines × 3 arches)", () => {
  it("validates, statically verifies, executes live arm64+wasm32 cases, and qualifies all 5 bundles for xplat", () => {
    for (const [rel, expectedCases] of PR12A_BUNDLES) {
      const rootDir = join(ROOT, rel);
      const valRoot = validateBundleDir(rootDir);
      assert.equal(valRoot.ok, true, `${rel} root validate: ${valRoot.errors.join("; ")}`);

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archDir = join(rootDir, arch);
        const valArch = validateBundleDir(archDir);
        assert.equal(valArch.ok, true, `${rel}/${arch} validate: ${valArch.errors.join("; ")}`);
        const verArch = verifyCatalogBundle(archDir, true);
        assert.equal(
          verArch.ok,
          true,
          `${rel}/${arch} verify: ${verArch.code}: ${verArch.message} at ${String(verArch.offset)}`,
        );
        assert.equal(verArch.cases?.failed ?? 0, 0, `${rel}/${arch} cases: ${JSON.stringify(verArch.cases)}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.equal(
            verArch.cases?.executed ?? 0,
            expectedCases,
            `${rel}/${arch} expected ${String(expectedCases)} live executed cases`,
          );
        }
      }

      const qualX64 = qualifyCatalogBundle(join(rootDir, "x86_64"), join(ROOT, "catalog"));
      assert.equal(qualX64.status, "qualified", `${rel}/x86_64 xplat: ${qualX64.reason_code}: ${qualX64.reason_message}`);
      assert.deepEqual(qualX64.portable_targets, ["linux-x86_64", "win32-x86_64"]);

      const qualArm = qualifyCatalogBundle(join(rootDir, "arm64"), join(ROOT, "catalog"));
      assert.equal(qualArm.status, "qualified", `${rel}/arm64 xplat: ${qualArm.reason_code}: ${qualArm.reason_message}`);
      assert.deepEqual(qualArm.portable_targets, ["linux-aarch64", "darwin-aarch64", "win32-aarch64"]);
    }
  });

  it("negative: fails closed on shrunk HDR buffer spans and tampered code bytes", () => {
    // 1. Shrunk src_rgba32f span on tex/sample_bilinear_f32 (x86_64)
    {
      const dir = join(ROOT, "catalog/tex/sample_bilinear_f32@0.0.0/x86_64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[0] as unknown as { span_bytes: unknown }).span_bytes = {
        op: "mul",
        a: { op: "mul", a: { op: "param", reg: "rsi" }, b: { op: "param", reg: "rdx" } },
        b: { op: "const", value: 8 },
      };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }

    // 2. Shrunk dst_rgba32f span on img/hdr_downsample_box_f32 (arm64)
    {
      const dir = join(ROOT, "catalog/img/hdr_downsample_box_f32@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[1] as unknown as { span_bytes: unknown }).span_bytes = {
        op: "mul",
        a: { op: "mul", a: { op: "param", reg: "x2" }, b: { op: "param", reg: "x3" } },
        b: { op: "const", value: 8 },
      };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }

    // 3. Shrunk dst_px8 span on img/tonemap_hdr_camera_f32 (arm64)
    {
      const dir = join(ROOT, "catalog/img/tonemap_hdr_camera_f32@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[1] as unknown as { span_bytes: unknown }).span_bytes = {
        op: "mul",
        a: { op: "mul", a: { op: "param", reg: "x2" }, b: { op: "param", reg: "x3" } },
        b: { op: "const", value: 2 },
      };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }

    // 4. Shrunk fb_rgba32f span on gfx2d/splat_streak_hdr_f32 (x86_64)
    {
      const dir = join(ROOT, "catalog/gfx2d/splat_streak_hdr_f32@0.0.0/x86_64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[0] as unknown as { span_bytes: unknown }).span_bytes = {
        op: "mul",
        a: { op: "mul", a: { op: "param", reg: "rsi" }, b: { op: "param", reg: "rdx" } },
        b: { op: "const", value: 8 },
      };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }

    // 5. Tampered code byte on img/bloom_hdr_f32 (arm64) fails digest check
    {
      const dir = join(ROOT, "catalog/img/bloom_hdr_f32@0.0.0/arm64");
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
