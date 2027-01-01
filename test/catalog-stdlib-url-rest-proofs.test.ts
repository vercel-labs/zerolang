import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const URL_DIR = join(ROOT, "catalog", "url");

const TARGET_ROUTINES: readonly string[] = [
  "host_end",
  "path_end",
  "query_end",
  "query_split_eq",
  "scheme_len",
  "userinfo_end_off",
];

describe("catalog/url RFC 3986 scanner Z3 proofs (8 new memory-coupled proofs completing 6 routines to 3/3)", () => {
  it("validates all 6 routines with 18/18 sealed spec+proof entries across x86_64/arm64/wasm32", () => {
    let totalSpecs = 0;
    for (const name of TARGET_ROUTINES) {
      const dir = join(URL_DIR, `${name}@0.0.0`);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${name} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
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
    assert.equal(totalSpecs, 18);
  });

  it("verifies all 6 routines x 3 arches (18/18) via verifyCatalogBundle", () => {
    for (const name of TARGET_ROUTINES) {
      const dir = join(URL_DIR, `${name}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
