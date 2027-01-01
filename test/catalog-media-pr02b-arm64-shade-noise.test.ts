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

  it("matches exact quintic 6t^5-15t^4+10t^3 / 30t^2(t-1)^2 outputs at non-midpoint fractional coords", () => {
    const f32h = (...vals: number[]): string => {
      const b = Buffer.alloc(vals.length * 4);
      vals.forEach((v, i) => b.writeFloatLE(v, i * 4));
      return b.toString("hex");
    };
    // Exact outputs cross-checked against wasm32 V8 at (1.37, -2.71, 0.23), seed=42:
    const checks: readonly {
      readonly rel: string;
      readonly retName: string;
      readonly params: Record<string, unknown>;
      readonly expected: string;
    }[] = [
      {
        rel: "catalog/shade/noise_grad_2d@0.0.0",
        retName: "val_and_grad",
        params: { p: { bytes: f32h(1.37, -2.71, 0, 0) }, seed: 42 },
        expected: f32h(-0.22088, 0.29629, -0.30016, 0),
      },
      {
        rel: "catalog/shade/noise_grad_3d@0.0.0",
        retName: "val_grad",
        params: { p: { bytes: f32h(1.37, -2.71, 0.23, 0) }, seed: 42 },
        expected: f32h(-0.020929, 0.568808, -0.018031, 0.067499),
      },
      {
        rel: "catalog/shade/fbm_ridged_2d@0.0.0",
        retName: "height_and_grad",
        params: {
          p_freq: { bytes: f32h(1.37, -2.71, 2.0, 0.5) },
          style: { bytes: f32h(0.6, 0.4, 0, 0) },
          octaves: 4,
          seed: 42,
        },
        expected: f32h(0.512368, 0.995458, -1.615516, 1.059873),
      },
    ];
    for (const c of checks) {
      const armDir = join(ROOT, c.rel, "arm64");
      const armHex = parseHexInput(readFileSync(join(armDir, "code.hex"), "utf8"));
      assert.equal(armHex.ok, true);
      if (!armHex.ok) return;
      const contract = readCatalogContract<RoutineContract>(armDir);

      const tmp = mkdtempSync(join(tmpdir(), "zl-pr02b-noise-"));
      try {
        mkdirSync(join(tmp, "tests"), { recursive: true });
        writeFileSync(
          join(tmp, "tests/public.json"),
          JSON.stringify({
            schema: "zerolang-catalog-cases-v2",
            cases: [
              {
                name: "non_midpoint_fractional",
                buffers: {},
                params: c.params,
                returns: { [c.retName]: { bytes: c.expected, tolerance: 1e-4 } },
              },
            ],
          }),
        );
        const res = verifyContractBytes(contract, armHex.bytes, tmp);
        assert.equal(res.ok, true, `${c.rel}/arm64 non-midpoint: ${res.code}: ${res.message}`);
        assert.equal(res.cases?.executed ?? 0, 1);
        assert.equal(res.cases?.failed ?? 0, 0);
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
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
