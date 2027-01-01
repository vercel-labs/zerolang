import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/vec2d/ quad_bezier_flatten arm64 3-arch parity proof", () => {
  it("adds 0 safety-only obligations across vec2d/quad_bezier_flatten", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter((id) => id.startsWith("vec2d/quad_bezier_flatten@0.0.0:"));
    assert.deepEqual(hits, []);
  });

  it("reaches 3/3 full-functional arch spec parity with matching arm64/x86_64 specs and 3 arm64 cutpoints", () => {
    const dir = join(ROOT, "catalog", "vec2d", "quad_bezier_flatten@0.0.0");
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      assert.equal(existsSync(join(dir, arch, "spec.json")), true, `missing ${arch}/spec.json`);
    }
    const x64SpecRaw = readFileSync(join(dir, "x86_64", "spec.json"), "utf8");
    const armSpecRaw = readFileSync(join(dir, "arm64", "spec.json"), "utf8");
    assert.equal(armSpecRaw, x64SpecRaw, "arm64 and x86_64 specs must match");
    const proof = JSON.parse(readFileSync(join(dir, "arm64", "proof.json"), "utf8")) as { invariants?: unknown[] };
    assert.ok(Array.isArray(proof.invariants) && proof.invariants.length === 3, "expected 3 cutpoints");
  });
});
