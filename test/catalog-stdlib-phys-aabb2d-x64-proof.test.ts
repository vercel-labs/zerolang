import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/phys/ aabb2d_overlap_mtv x86_64 3-arch parity proof", () => {
  it("adds 0 safety-only obligations across phys/aabb2d_overlap_mtv", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter((id) => id.startsWith("phys/aabb2d_overlap_mtv@0.0.0:"));
    assert.deepEqual(hits, []);
  });

  it("reaches 3/3 full-functional arch spec parity and passes concrete evaluation", () => {
    const dir = join(ROOT, "catalog", "phys", "aabb2d_overlap_mtv@0.0.0");
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      assert.equal(existsSync(join(dir, arch, "spec.json")), true, `missing ${arch}/spec.json`);
    }
    const x64SpecRaw = readFileSync(join(dir, "x86_64", "spec.json"), "utf8");
    const armSpecRaw = readFileSync(join(dir, "arm64", "spec.json"), "utf8");
    assert.equal(x64SpecRaw, armSpecRaw, "x86_64 and arm64 specs must match");
    const proof = JSON.parse(readFileSync(join(dir, "x86_64", "proof.json"), "utf8")) as { invariants?: unknown[] };
    assert.ok(Array.isArray(proof.invariants) && proof.invariants.length === 4, "expected 4 cutpoints");
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: Record<string, unknown> }>;
    };
    const x64Contract = manifest.arches.x86_64?.contract;
    assert.ok(x64Contract, "missing x86_64 contract");
    assert.equal(x64Contract.isa_profile, "zerolang-func-v2", "166-byte x86_64 routine requires zerolang-func-v2 profile");
    const loaded = parseAndValidateSpec(x64SpecRaw, JSON.stringify(x64Contract));
    assert.equal(loaded.ok, true, loaded.ok ? "" : loaded.message);
    // Disjoint boxes: [0,0,10,10] vs [20,0,10,10] -> hit=0, mtv=(0,0)
    // Overlapping boxes: [0,0,10,10] vs [7,0,10,10] -> hit=1, mtv=(-3,0)
    const report = evaluateCasesJson(
      loaded.spec,
      JSON.stringify({
        cases: [
          {
            name: "disjoint_boxes",
            inputs: {
              a_hex: "00000000000000000a0000000a000000",
              b_hex: "14000000000000000a0000000a000000",
              mtv_hex: "ffffffffffffffff",
            },
            expected: {
              hit: 0,
              mtv_post_hex: "0000000000000000",
            },
          },
          {
            name: "overlap_x_neg3",
            inputs: {
              a_hex: "00000000000000000a0000000a000000",
              b_hex: "07000000000000000a0000000a000000",
              mtv_hex: "0000000000000000",
            },
            expected: {
              hit: 1,
              mtv_post_hex: "fdffffff00000000",
            },
          },
        ],
      }),
    );
    assert.equal(report.ok, true, `concrete eval failed: ${report.message}`);
    assert.equal(report.passed, 2);
  });
});
