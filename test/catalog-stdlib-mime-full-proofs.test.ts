import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MIME_DIR = join(ROOT, "catalog", "mime");
const HARDENED = [
  "media_type_parse",
  "qprint_decode",
  "qprint_encode",
  "rfc2047_q_decode",
  "rfc2047_q_encode",
] as const;

describe("catalog/mime x86_64 0-safety-only memory-coupled Z3 proof coverage", () => {
  it("validates and verifies all 5 hardened bundles with arch-local x86_64 specs", () => {
    for (const name of HARDENED) {
      const dir = join(MIME_DIR, `${name}@0.0.0`);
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

  it("reports zero x86_64 safety-only obligations across catalog/mime", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const x64MimeSafetyOnly = scan.safetyOnlyIds.filter(
      (id) => id.startsWith("mime/") && id.endsWith(":linux-x86_64"),
    );
    assert.deepEqual(x64MimeSafetyOnly, []);
  });
});
