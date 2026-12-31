import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CODEC_DIR = join(ROOT, "catalog", "codec");
const HARDENED = ["hex_encode", "hex_encode_upper"] as const;

describe("catalog/codec hex_encode + hex_encode_upper 100% bit-exact native Z3 proofs", () => {
  it("validates and verifies both bundles across x86_64, arm64, and wasm32", () => {
    for (const name of HARDENED) {
      const dir = join(CODEC_DIR, `${name}@0.0.0`);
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

  it("reports zero safety-only native obligations on hex_encode and hex_encode_upper", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter(
      (id) =>
        id.startsWith("codec/hex_encode@0.0.0:") ||
        id.startsWith("codec/hex_encode_upper@0.0.0:"),
    );
    assert.deepEqual(hits, []);
  });
});
