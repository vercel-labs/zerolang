import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const IMG_DIR = join(ROOT, "catalog", "img");

const PROVED_ENTRIES: readonly [string, readonly ("x86_64" | "arm64" | "wasm32")[]][] = [
  ["bgr24_to_rgb24", ["x86_64", "arm64"]],
  ["bgra32_to_rgba32", ["x86_64", "arm64", "wasm32"]],
  ["blur_gaussian_1d_u8", ["arm64", "wasm32"]],
  ["box_downsample2x_rgb8", ["x86_64", "arm64"]],
  ["chromatic_aberration_rgb8", ["wasm32"]],
  ["film_grain_rgb8", ["wasm32"]],
  ["glitch_scanline_rgb8", ["wasm32"]],
  ["glow_bloom_rgb8", ["arm64", "wasm32"]],
  ["halation_rgb8", ["arm64", "wasm32"]],
  ["jpeg_dequant_i16", ["x86_64", "arm64", "wasm32"]],
  ["rgb8_to_rgba8", ["x86_64", "arm64", "wasm32"]],
  ["rgb8_to_ycbcr", ["arm64"]],
  ["rgba8_alpha_over", ["arm64"]],
  ["rgba8_to_rgb8", ["x86_64", "arm64", "wasm32"]],
  ["rgbe_to_rgb16_exp", ["arm64"]],
  ["sse_u8", ["x86_64", "arm64", "wasm32"]],
  ["unsharp_mask_u8", ["arm64", "wasm32"]],
  ["upscale_bicubic_1d_u8", ["wasm32"]],
  ["vignette_rgb8", ["arm64", "wasm32"]],
  ["ycbcr_to_rgb8", ["arm64"]],
];

describe("catalog/img Wave 5a FX & pixel loop Z3 proofs (37 new proofs across 20 routines)", () => {
  it("validates all 20 routines with 37 sealed spec+proof entries", () => {
    let totalSpecs = 0;
    for (const [name, arches] of PROVED_ENTRIES) {
      const dir = join(IMG_DIR, `${name}@0.0.0`);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${name} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of arches) {
        const files = manifest.arches[arch]?.files ?? {};
        const archSpec = `${arch}/spec.json`;
        const hasSpec =
          archSpec in files || (arch !== "wasm32" && "spec.json" in files);
        assert.equal(hasSpec, true, `${name}/${arch} missing sealed spec in manifest`);
        const specPath = archSpec in files ? join(dir, archSpec) : join(dir, "spec.json");
        assert.ok(existsSync(specPath), `${name}/${arch} spec file missing`);
        assert.ok(existsSync(join(dir, arch, "proof.json")), `${name}/${arch} proof.json missing`);
        totalSpecs++;
      }
    }
    assert.equal(totalSpecs, 37);
  });

  it("verifies all 20 routines x 3 arches (60/60) via verifyCatalogBundle", () => {
    for (const [name] of PROVED_ENTRIES) {
      const dir = join(IMG_DIR, `${name}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
