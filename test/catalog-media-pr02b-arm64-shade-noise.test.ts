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

const PR02B_BUNDLES: readonly (readonly [string, number])[] = [
  ["catalog/shade/bump_perturb@0.0.0", 2],
  ["catalog/shade/noise_grad_2d@0.0.0", 2],
  ["catalog/shade/noise_grad_3d@0.0.0", 2],
  ["catalog/shade/fbm_ridged_2d@0.0.0", 1],
  ["catalog/shade/brdf_ggx_eval@0.0.0", 1],
  ["catalog/shade/brdf_ggx_sample@0.0.0", 1],
];

describe("Phase 0 PR-02b: AArch64 ports for 6 shade/ BRDF & noise routines", () => {
  it("validates, statically verifies, executes live arm64 cases, and qualifies all 6 bundles for xplat", () => {
    for (const [rel, expectedCases] of PR02B_BUNDLES) {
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

  it("negative: fails closed on shrunk mat_pbr_v1/ray_v1 spans and tampered code bytes", () => {
    {
      const dir = join(ROOT, "catalog/shade/brdf_ggx_eval@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[0] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 32 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/shade/brdf_ggx_sample@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[1] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 32 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/shade/fbm_ridged_2d@0.0.0/arm64");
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
