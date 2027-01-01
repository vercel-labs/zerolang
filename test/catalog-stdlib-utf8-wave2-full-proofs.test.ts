import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const UTF8_DIR = join(ROOT, "catalog", "utf8");
const HARDENED = ["utf16_len", "valid_prefix_len", "nth_char_off"] as const;

describe("catalog/utf8 wave 2: 6/6 bit-exact RFC 3629 UTF-8 DFA native Z3 proofs", () => {
  it("validates and verifies utf16_len, valid_prefix_len, and nth_char_off across x86_64, arm64, and wasm32", () => {
    for (const name of HARDENED) {
      const dir = join(UTF8_DIR, `${name}@0.0.0`);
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

  it("reports zero safety-only native obligations on utf16_len, valid_prefix_len, and nth_char_off", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter(
      (id) =>
        (id.startsWith("utf8/utf16_len@0.0.0:") ||
          id.startsWith("utf8/valid_prefix_len@0.0.0:") ||
          id.startsWith("utf8/nth_char_off@0.0.0:")) &&
        (id.endsWith(":linux-x86_64") || id.endsWith(":linux-aarch64")),
    );
    assert.deepEqual(hits, []);
  });
});
