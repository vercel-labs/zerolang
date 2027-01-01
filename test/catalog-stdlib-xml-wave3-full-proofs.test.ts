import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const XML_DIR = join(ROOT, "catalog", "xml");
const HARDENED = ["decode_entity", "attr_count", "tag_end_off"] as const;

describe("catalog/xml wave 3: 6/6 bit-exact XML 1.0 DFA native Z3 proofs", () => {
  it("validates and verifies decode_entity, attr_count, and tag_end_off across x86_64, arm64, and wasm32", () => {
    for (const name of HARDENED) {
      const dir = join(XML_DIR, `${name}@0.0.0`);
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

  it("reports zero safety-only native obligations on decode_entity, attr_count, and tag_end_off", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter(
      (id) =>
        (id.startsWith("xml/decode_entity@0.0.0:") ||
          id.startsWith("xml/attr_count@0.0.0:") ||
          id.startsWith("xml/tag_end_off@0.0.0:")) &&
        (id.endsWith(":linux-x86_64") || id.endsWith(":linux-aarch64")),
    );
    assert.deepEqual(hits, []);
  });
});
