import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const COLOR_DIR = join(ROOT, "catalog", "color");

const PROVED_ENTRIES: readonly [string, readonly ("x86_64" | "arm64" | "wasm32")[]][] = [
  ["cube_lut_parse", ["wasm32"]],
  ["curve_eval_u8", ["arm64", "wasm32"]],
  ["histogram_rgb8", ["x86_64", "arm64", "wasm32"]],
  ["lut1d_u8_apply", ["x86_64", "arm64", "wasm32"]],
  ["lut1d_u8_to_u16_apply", ["x86_64", "arm64", "wasm32"]],
  ["rgb8_to_luma_bt2020", ["x86_64", "arm64", "wasm32"]],
  ["rgb_parade_rgb8", ["arm64", "wasm32"]],
  ["rgba8_premultiply", ["x86_64", "arm64", "wasm32"]],
  ["u16_to_u8_round", ["x86_64", "arm64", "wasm32"]],
  ["vectorscope_cbcr_rgb8", ["arm64", "wasm32"]],
  ["waveform_luma_rgb8", ["arm64", "wasm32"]],
  ["white_balance_rgb8", ["arm64", "wasm32"]],
];

describe("catalog/color Wave 5a grading, LUT & scope Z3 proofs (26 new proofs across 12 routines)", () => {
  it("validates all 12 routines with 29 sealed spec+proof entries (26 new + 3 pre-existing x86_64)", () => {
    let totalSpecs = 0;
    for (const [name, arches] of PROVED_ENTRIES) {
      const dir = join(COLOR_DIR, `${name}@0.0.0`);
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
    assert.equal(totalSpecs, 29);
  });

  it("verifies all 12 routines x 3 arches (36/36) via verifyCatalogBundle", () => {
    for (const [name] of PROVED_ENTRIES) {
      const dir = join(COLOR_DIR, `${name}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
