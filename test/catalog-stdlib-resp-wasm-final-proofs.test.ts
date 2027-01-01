import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const RESP_DIR = join(ROOT, "catalog", "resp");

describe("catalog/resp 54/54 (100%) 3-arch memory-coupled Z3 proof coverage", () => {
  it("validates all 18 routines with 54/54 sealed spec entries across x86_64/arm64/wasm32", () => {
    const dirs = readdirSync(RESP_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    assert.equal(dirs.length, 18);

    let totalSpecs = 0;
    for (const d of dirs) {
      const dir = join(RESP_DIR, d);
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
    assert.equal(totalSpecs, 54);
  });

  it("verifies all 18 routines x 3 arches (54/54) via verifyCatalogBundle", () => {
    const dirs = readdirSync(RESP_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    for (const d of dirs) {
      const dir = join(RESP_DIR, d);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${d}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
