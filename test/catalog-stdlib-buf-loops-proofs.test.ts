import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BUF_DIR = join(ROOT, "catalog", "buf");

const PROVED_ENTRIES: readonly [string, readonly ("x86_64" | "arm64" | "wasm32")[]][] = [
  ["heap_u64_sift_down", ["wasm32"]],
  ["heap_u64_sift_up", ["x86_64", "arm64", "wasm32"]],
  ["htab_u64_count", ["x86_64", "arm64", "wasm32"]],
  ["htab_u64_delete", ["x86_64", "arm64", "wasm32"]],
  ["htab_u64_find", ["x86_64", "arm64", "wasm32"]],
  ["htab_u64_insert_slot", ["x86_64", "arm64", "wasm32"]],
  ["u64_all_zero", ["x86_64", "arm64", "wasm32"]],
  ["u64_count_eq", ["x86_64", "arm64", "wasm32"]],
  ["u64_fill", ["x86_64", "arm64", "wasm32"]],
  ["u64_index_of", ["x86_64", "arm64", "wasm32"]],
  ["u64_max", ["x86_64", "arm64", "wasm32"]],
  ["u64_total", ["x86_64", "arm64", "wasm32"]],
];

describe("catalog/buf heap, hash-table & u64 loop Z3 proofs (20 new proofs across 12 routines)", () => {
  it("validates all 12 routines with 34 sealed spec entries (20 new + 14 pre-existing native)", () => {
    let totalSpecs = 0;
    for (const [name, arches] of PROVED_ENTRIES) {
      const dir = join(BUF_DIR, `${name}@0.0.0`);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${name} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of arches) {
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
    assert.equal(totalSpecs, 34);
  });

  it("verifies all 12 routines x 3 arches (36/36) via verifyCatalogBundle", () => {
    for (const [name] of PROVED_ENTRIES) {
      const dir = join(BUF_DIR, `${name}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
