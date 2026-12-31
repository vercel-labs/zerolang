import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FONT_DIR = join(ROOT, "catalog", "font");

const PROVED_ENTRIES: readonly [string, readonly ("x86_64" | "arm64" | "wasm32")[]][] = [
  ["cff_index_entry", ["x86_64", "arm64", "wasm32"]],
  ["cmap_fmt12_lookup", ["x86_64", "arm64", "wasm32"]],
  ["cmap_fmt4_lookup", ["x86_64", "arm64"]],
  ["coverage_to_alpha_u8", ["x86_64", "arm64", "wasm32"]],
  ["fvar_axis_normalize", ["arm64"]],
  ["gvar_delta_apply", ["x86_64", "arm64", "wasm32"]],
  ["gvar_tuple_scalar", ["arm64"]],
  ["kern_fmt0_lookup", ["x86_64", "arm64", "wasm32"]],
  ["line_wrap_greedy", ["x86_64", "arm64", "wasm32"]],
  ["sfnt_table_find", ["x86_64", "arm64", "wasm32"]],
  ["woff2_u128_decode", ["x86_64", "arm64", "wasm32"]],
];

describe("catalog/font Wave 2b looped & shaping Z3 proofs (28 new proofs across 11 routines)", () => {
  it("validates all 11 routines with 28 sealed spec entries", () => {
    let totalSpecs = 0;
    for (const [name, arches] of PROVED_ENTRIES) {
      const dir = join(FONT_DIR, `${name}@0.0.0`);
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
        totalSpecs++;
      }
    }
    assert.equal(totalSpecs, 28);
  });

  it("verifies all 11 routines x 3 arches (33/33) via verifyCatalogBundle", () => {
    for (const [name] of PROVED_ENTRIES) {
      const dir = join(FONT_DIR, `${name}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
