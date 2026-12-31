import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MD_DIR = join(ROOT, "catalog", "md");
const HARDENED = ["code_span_end", "is_thematic_break"] as const;

describe("catalog/md wave 2: 4/4 bit-exact CommonMark DFA native Z3 proofs", () => {
  it("validates and verifies code_span_end and is_thematic_break across x86_64, arm64, and wasm32", () => {
    for (const name of HARDENED) {
      const dir = join(MD_DIR, `${name}@0.0.0`);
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

  it("reports zero safety-only native obligations on code_span_end and is_thematic_break", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter(
      (id) =>
        (id.startsWith("md/code_span_end@0.0.0:") || id.startsWith("md/is_thematic_break@0.0.0:")) &&
        (id.endsWith(":linux-x86_64") || id.endsWith(":linux-aarch64")),
    );
    assert.deepEqual(hits, []);
  });
});
