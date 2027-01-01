import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const HTTP_DIR = join(ROOT, "catalog", "http");
const HARDENED = ["req_line_end", "header_count", "chunk_frame_end", "find_header"] as const;

describe("catalog/http wave 2: final 8/8 native bit-exact DFA Z3 proofs (0 native safety-only left in catalog/http)", () => {
  it("validates and verifies req_line_end, header_count, chunk_frame_end, and find_header across x86_64, arm64, and wasm32", () => {
    for (const name of HARDENED) {
      const dir = join(HTTP_DIR, `${name}@0.0.0`);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${name} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      assert.ok("spec.json" in (manifest.arches.x86_64?.files ?? {}), `${name}/x86_64 missing spec.json`);
      assert.ok("spec.json" in (manifest.arches.arm64?.files ?? {}), `${name}/arm64 missing spec.json`);
      assert.ok(existsSync(join(dir, "spec.json")));
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });

  it("reports zero native safety-only obligations across all of catalog/http/", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const nativeHttpWeak = scan.safetyOnlyIds.filter(
      (id) =>
        id.startsWith("http/") &&
        (id.endsWith(":linux-x86_64") || id.endsWith(":linux-aarch64")),
    );
    assert.deepEqual(nativeHttpWeak, []);
  });
});
