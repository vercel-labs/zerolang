import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PATH_DIR = join(ROOT, "catalog", "path");

describe("catalog/path 99/99 (100%) 3-arch memory-coupled Z3 proof coverage", () => {
  it("validates all 33 routines with 99/99 sealed spec entries across x86_64/arm64/wasm32", () => {
    const dirs = readdirSync(PATH_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    assert.equal(dirs.length, 33);

    let totalSpecs = 0;
    for (const d of dirs) {
      const dir = join(PATH_DIR, d);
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
    assert.equal(totalSpecs, 99);
  });

  it("verifies all 4 newly proved wasm32 routines via verifyCatalogBundle", () => {
    for (const r of ["basename_off", "dirname_len", "ext_off", "has_dotdot"]) {
      const res = verifyCatalogBundle(join(PATH_DIR, `${r}@0.0.0`, "wasm32"), true);
      assert.equal(res.ok, true, `${r}/wasm32 verify failed: ${JSON.stringify(res)}`);
    }
  });
});
