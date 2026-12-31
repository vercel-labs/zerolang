import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VIDEO_DIR = join(ROOT, "catalog", "video");

describe("catalog/video Z3 proof coverage (>=39/96 proved across 21+ routines)", () => {
  it("validates all 32 routines with >= 39 sealed spec entries across x86_64/arm64/wasm32", () => {
    const dirs = readdirSync(VIDEO_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    assert.equal(dirs.length, 32);

    let totalSpecs = 0;
    for (const d of dirs) {
      const dir = join(VIDEO_DIR, d);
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
        if (hasSpec) {
          totalSpecs++;
          const specPath = archSpec in files ? join(dir, archSpec) : join(dir, "spec.json");
          assert.ok(existsSync(specPath), `${d}/${arch} spec must exist`);
        }
      }
    }
    assert.ok(totalSpecs >= 39, `expected >= 39 sealed catalog/video specs, got ${String(totalSpecs)}`);
  });

  it("verifies all 32 routines x 3 arches (96/96) via verifyCatalogBundle", () => {
    const dirs = readdirSync(VIDEO_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .sort();
    for (const d of dirs) {
      const dir = join(VIDEO_DIR, d);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${d}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
