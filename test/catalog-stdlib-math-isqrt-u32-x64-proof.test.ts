import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/math/ isqrt_u32 x86_64 full-functional proof", () => {
  it("adds 0 safety-only obligations across math/isqrt_u32", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter((id) => id.startsWith("math/isqrt_u32@0.0.0:"));
    assert.deepEqual(hits, []);
  });

  it("proves exact floor(sqrt(n)) (r^2 <= n < (r+1)^2) and passes concrete evaluation", () => {
    const dir = join(ROOT, "catalog", "math", "isqrt_u32@0.0.0");
    assert.equal(existsSync(join(dir, "x86_64", "spec.json")), true);
    assert.equal(existsSync(join(dir, "x86_64", "proof.json")), true);
    const man = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: Record<string, unknown> }>;
    };
    const contract = man.arches.x86_64?.contract;
    assert.ok(contract, "missing x86_64 contract");
    const loaded = parseAndValidateSpec(
      readFileSync(join(dir, "x86_64", "spec.json"), "utf8"),
      JSON.stringify(contract),
    );
    assert.equal(loaded.ok, true, loaded.ok ? "" : loaded.message);
    const report = evaluateCasesJson(
      loaded.spec,
      JSON.stringify({
        cases: [
          { name: "zero", inputs: { n: 0 }, expected: { root: 0 } },
          { name: "one", inputs: { n: 1 }, expected: { root: 1 } },
          { name: "three", inputs: { n: 3 }, expected: { root: 1 } },
          { name: "four", inputs: { n: 4 }, expected: { root: 2 } },
          { name: "million", inputs: { n: 1000000 }, expected: { root: 1000 } },
          { name: "u32_max", inputs: { n: 0xffffffff }, expected: { root: 65535 } },
        ],
      }),
    );
    assert.equal(report.ok, true, `concrete eval failed: ${report.message}`);
    assert.equal(report.passed, 6);
  });
});
