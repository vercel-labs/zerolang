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

const PR02C_BUNDLES: readonly (readonly [string, number])[] = [
  ["catalog/shade/sky_nishita@0.0.0", 2],
  ["catalog/shade/sky_atmosphere@0.0.0", 2],
  ["catalog/img/denoise_atrous@0.0.1", 1],
  ["catalog/rast/tri_raster_z@0.0.0", 1],
  ["catalog/img/write_png_stored@0.0.0", 5],
  ["catalog/img/write_png_stream@0.0.0", 3],
];

describe("Phase 0 PR-02c: AArch64 ports for final 6 arm64-missing media routines", () => {
  it("validates, statically verifies, executes live arm64 cases, and qualifies all 6 bundles for xplat", () => {
    for (const [rel, expectedCases] of PR02C_BUNDLES) {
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

  it("negative: fails closed on shrunk consts/params/tri/state spans and tampered code bytes", () => {
    {
      const dir = join(ROOT, "catalog/shade/sky_nishita@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[0] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 64 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/rast/tri_raster_z@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[2] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 64 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/img/write_png_stream@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[0] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 16 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/img/write_png_stored@0.0.0/arm64");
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
