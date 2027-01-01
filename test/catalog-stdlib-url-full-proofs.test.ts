import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const URL_DIR = join(ROOT, "catalog", "url");
const HARDENED = ["percent_encode", "query_encode", "parse_rfc3986"] as const;

describe("catalog/url x86_64 0-safety-only memory-coupled Z3 proof coverage", () => {
  it("validates and verifies all 3 hardened bundles with arch-local x86_64 specs", () => {
    for (const name of HARDENED) {
      const dir = join(URL_DIR, `${name}@0.0.0`);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${name} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      assert.ok("x86_64/spec.json" in (manifest.arches.x86_64?.files ?? {}), `${name} missing x86_64/spec.json`);
      assert.ok(existsSync(join(dir, "x86_64", "spec.json")));
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });

  it("reports zero x86_64 safety-only obligations across catalog/url", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const x64UrlSafetyOnly = scan.safetyOnlyIds.filter(
      (id) => id.startsWith("url/") && id.endsWith(":linux-x86_64"),
    );
    assert.deepEqual(x64UrlSafetyOnly, []);
  });
});
