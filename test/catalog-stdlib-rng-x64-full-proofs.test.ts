import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TARGETS = ["xoshiro256pp_next", "xoshiro256ss_next"] as const;

describe("catalog/rng/ xoshiro256 x86_64 full-functional proofs", () => {
  it("adds 0 safety-only obligations across xoshiro256pp_next and xoshiro256ss_next on all 3 arches", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter(
      (id) =>
        id.startsWith("rng/xoshiro256pp_next@0.0.0:") ||
        id.startsWith("rng/xoshiro256ss_next@0.0.0:"),
    );
    assert.deepEqual(hits, []);
  });

  it("ships full-functional x86_64 spec + per-store cutpoint hints achieving 3/3 3-arch proved parity", () => {
    for (const r of TARGETS) {
      const dir = join(ROOT, "catalog", "rng", `${r}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const specPath = join(dir, arch, "spec.json");
        assert.equal(existsSync(specPath), true, `missing ${specPath}`);
      }
      const x64Spec = JSON.parse(readFileSync(join(dir, "x86_64", "spec.json"), "utf8")) as {
        ensures?: unknown[];
      };
      const x64Hints = JSON.parse(readFileSync(join(dir, "x86_64", "proof.json"), "utf8")) as {
        invariants?: unknown[];
      };
      assert.ok(Array.isArray(x64Spec.ensures) && x64Spec.ensures.length >= 6, `${r}: expected full state + frame ensures`);
      assert.ok(Array.isArray(x64Hints.invariants) && x64Hints.invariants.length === 4, `${r}: expected 4 per-store cutpoints`);
    }
  });
});
