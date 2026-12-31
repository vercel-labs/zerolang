import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ANSI_DIR = join(ROOT, "catalog", "ansi");

describe("catalog/ansi 30/30 (100%) 3-arch memory-coupled Z3 proof coverage", () => {
  it("validates all 10 routines with 30/30 sealed spec entries across x86_64/arm64/wasm32", () => {
    const dirs = readdirSync(ANSI_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    assert.equal(dirs.length, 10);

    let totalSpecs = 0;
    for (const d of dirs) {
      const dir = join(ANSI_DIR, d);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${d} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const files = manifest.arches[arch]?.files ?? {};
        const archSpec = `${arch}/spec.json`;
        const hasSpec =
          archSpec in files || (arch !== "wasm32" && "spec.json" in files);
        assert.equal(hasSpec, true, `${d}/${arch} missing sealed spec in manifest`);
        const specPath = archSpec in files ? join(dir, archSpec) : join(dir, "spec.json");
        assert.ok(existsSync(specPath), `${d}/${arch} spec file missing`);
        totalSpecs++;
      }
    }
    assert.equal(totalSpecs, 30);
  });

  it("verifies all 10 routines x 3 arches (30/30) via verifyCatalogBundle", () => {
    const dirs = readdirSync(ANSI_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    for (const d of dirs) {
      const dir = join(ANSI_DIR, d);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${d}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
