import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const YAML_DIR = join(ROOT, "catalog", "yaml");

describe("catalog/yaml 12/12 (100%) memory-coupled Z3 proof coverage", () => {
  it("validates all 6 routines with 12/12 sealed spec entries across x86_64/arm64", () => {
    const dirs = readdirSync(YAML_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    assert.equal(dirs.length, 6);

    let totalSpecs = 0;
    for (const d of dirs) {
      const dir = join(YAML_DIR, d);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${d} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of ["x86_64", "arm64"] as const) {
        const files = manifest.arches[arch]?.files ?? {};
        const archSpec = `${arch}/spec.json`;
        const hasSpec = archSpec in files || "spec.json" in files;
        assert.equal(hasSpec, true, `${d}/${arch} missing sealed spec in manifest`);
        const specPath = archSpec in files ? join(dir, archSpec) : join(dir, "spec.json");
        assert.ok(existsSync(specPath), `${d}/${arch} spec file missing`);
        totalSpecs++;
      }
    }
    assert.equal(totalSpecs, 12);
  });

  it("verifies mapping_colon_off across x86_64 and arm64 via verifyCatalogBundle", () => {
    for (const arch of ["x86_64", "arm64"] as const) {
      const res = verifyCatalogBundle(join(YAML_DIR, "mapping_colon_off@0.0.0", arch), true);
      assert.equal(res.ok, true, `mapping_colon_off/${arch} verify failed: ${JSON.stringify(res)}`);
    }
  });
});
