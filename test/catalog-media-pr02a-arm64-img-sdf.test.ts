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

const PR02A_BUNDLES: readonly (readonly [string, number])[] = [
  ["catalog/geom/sdf_round_box@0.0.0", 3],
  ["catalog/img/fmt_ppm_header@0.0.0", 6],
  ["catalog/img/linear_to_srgb@0.0.0", 1],
  ["catalog/img/tonemap_agx@0.0.0", 2],
  ["catalog/img/aa_resolve@0.0.0", 2],
];

describe("Phase 0 PR-02a: AArch64 ports for 5 Demo 0 graphics routines", () => {
  it("validates 3-arch manifests, passes live AArch64 emulator cases, and qualifies for xplat", () => {
    for (const [rel, expectedArmCases] of PR02A_BUNDLES) {
      const rootDir = join(ROOT, rel);
      const valRoot = validateBundleDir(rootDir);
      assert.equal(valRoot.ok, true, `${rel} root validate: ${valRoot.errors.join("; ")}`);

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archDir = join(rootDir, arch);
        const valArch = validateBundleDir(archDir);
        assert.equal(valArch.ok, true, `${rel}/${arch} validate: ${valArch.errors.join("; ")}`);
        const verArch = verifyCatalogBundle(archDir, true);
        assert.equal(verArch.ok, true, `${rel}/${arch} verify: ${verArch.code}: ${verArch.message} at ${String(verArch.offset)}`);
        assert.equal(verArch.cases?.failed ?? 0, 0, `${rel}/${arch} cases: ${JSON.stringify(verArch.cases)}`);
        if (arch === "arm64") {
          assert.equal(
            verArch.cases?.executed ?? 0,
            expectedArmCases,
            `${rel}/arm64 expected ${String(expectedArmCases)} executed emulator cases`,
          );
        }
      }

      const qual = qualifyCatalogBundle(join(rootDir, "arm64"), join(ROOT, "catalog"));
      assert.equal(qual.status, "qualified", `${rel}/arm64 xplat: ${qual.reason_code}: ${qual.reason_message}`);
      assert.deepEqual(qual.portable_targets, ["linux-aarch64", "darwin-aarch64", "win32-aarch64"]);
    }
  });

  it("negative: fails closed on shrunk output spans and tampered code bytes", () => {
    // 1. Shrunk dst_rgb8 span on linear_to_srgb/arm64 -> illegal-memory-access
    const srgbDir = join(ROOT, "catalog/img/linear_to_srgb@0.0.0/arm64");
    const srgbHex = parseHexInput(readFileSync(join(srgbDir, "code.hex"), "utf8"));
    assert.equal(srgbHex.ok, true);
    if (!srgbHex.ok) return;
    const srgbShrunk = readCatalogContract<RoutineContract>(srgbDir);
    (srgbShrunk.abi.params[1] as unknown as { span_bytes: unknown }).span_bytes = {
      op: "mul",
      a: { op: "param", reg: "x2" },
      b: { op: "const", value: 2 },
    };
    const rSrgb = verifyContractBytes(srgbShrunk, srgbHex.bytes);
    assert.equal(rSrgb.ok, false);
    assert.equal(rSrgb.code, "illegal-memory-access");

    // 2. Shrunk dst_lo span on aa_resolve/arm64 -> illegal-memory-access
    const aaDir = join(ROOT, "catalog/img/aa_resolve@0.0.0/arm64");
    const aaHex = parseHexInput(readFileSync(join(aaDir, "code.hex"), "utf8"));
    assert.equal(aaHex.ok, true);
    if (!aaHex.ok) return;
    const aaShrunk = readCatalogContract<RoutineContract>(aaDir);
    (aaShrunk.abi.params[1] as unknown as { span_bytes: unknown }).span_bytes = {
      op: "mul",
      a: { op: "mul", a: { op: "param", reg: "x2" }, b: { op: "param", reg: "x3" } },
      b: { op: "const", value: 8 },
    };
    const rAa = verifyContractBytes(aaShrunk, aaHex.bytes);
    assert.equal(rAa.ok, false);
    assert.equal(rAa.code, "illegal-memory-access");

    // 3. Tampered code byte on sdf_round_box/arm64 fails digest verification
    const sdfDir = join(ROOT, "catalog/geom/sdf_round_box@0.0.0/arm64");
    const sdfHex = parseHexInput(readFileSync(join(sdfDir, "code.hex"), "utf8"));
    assert.equal(sdfHex.ok, true);
    if (!sdfHex.ok) return;
    const sdfContract = readCatalogContract<RoutineContract>(sdfDir);
    const badSdf = [...sdfHex.bytes];
    badSdf[0] = (badSdf[0] ?? 0) ^ 0x01;
    assert.equal(verifyContractBytes(sdfContract, badSdf).ok, false);

    // 4. Tampered code byte on tonemap_agx/arm64 fails digest verification
    const agxDir = join(ROOT, "catalog/img/tonemap_agx@0.0.0/arm64");
    const agxHex = parseHexInput(readFileSync(join(agxDir, "code.hex"), "utf8"));
    assert.equal(agxHex.ok, true);
    if (!agxHex.ok) return;
    const agxContract = readCatalogContract<RoutineContract>(agxDir);
    const badAgx = [...agxHex.bytes];
    badAgx[0] = (badAgx[0] ?? 0) ^ 0x01;
    assert.equal(verifyContractBytes(agxContract, badAgx).ok, false);
  });
});
