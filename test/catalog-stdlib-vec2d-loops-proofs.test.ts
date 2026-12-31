import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VEC2D_DIR = join(ROOT, "catalog", "vec2d");

const PROVED_ENTRIES: readonly [string, readonly ("x86_64" | "arm64" | "wasm32")[]][] = [
  ["clip_mask_apply_rgba8", ["arm64", "wasm32"]],
  ["cubic_bezier_split", ["wasm32"]],
  ["grad_conic_t", ["wasm32"]],
  ["grad_linear_span", ["arm64", "wasm32"]],
  ["grad_radial_t", ["wasm32"]],
  ["path_bool_combine", ["x86_64", "arm64"]],
  ["point_in_poly_winding", ["arm64", "wasm32"]],
  ["porter_duff_rgba8", ["wasm32"]],
  ["quad_bezier_flatten", ["x86_64", "wasm32"]],
  ["raster_scanline_sweep", ["x86_64", "arm64", "wasm32"]],
  ["svg_path_next_cmd", ["x86_64", "arm64"]],
  ["svg_path_parse_flag", ["x86_64", "arm64", "wasm32"]],
];

describe("catalog/vec2d Wave 2a geometry, gradient & raster Z3 proofs (21 new proofs across 12 routines)", () => {
  it("validates all 12 routines with 22 sealed spec+proof entries (21 new + 1 pre-existing x86_64)", () => {
    let totalSpecs = 0;
    for (const [name, arches] of PROVED_ENTRIES) {
      const dir = join(VEC2D_DIR, `${name}@0.0.0`);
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
    assert.equal(totalSpecs, 22);
  });

  it("verifies all 12 routines x 3 arches (36/36) via verifyCatalogBundle", () => {
    for (const [name] of PROVED_ENTRIES) {
      const dir = join(VEC2D_DIR, `${name}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
