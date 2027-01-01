import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/math/ popcnt_u64 & catalog/core/ adler32 pure parity proofs", () => {
  it("adds 0 safety-only obligations across math/popcnt_u64 and core/adler32", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    for (const prefix of ["math/popcnt_u64@0.0.0:", "core/adler32@0.0.0:"]) {
      const hits = scan.safetyOnlyIds.filter((id) => id.startsWith(prefix));
      assert.deepEqual(hits, [], `unexpected safety-only obligation for ${prefix}`);
    }
  });

  it("reaches 3/3 popcnt_u64 and 2/2 native adler32 parity and passes concrete evaluation", () => {
    const popDir = join(ROOT, "catalog", "math", "popcnt_u64@0.0.0");
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      assert.equal(existsSync(join(popDir, arch, "spec.json")), true, `missing popcnt_u64/${arch}/spec.json`);
    }
    const popMan = JSON.parse(readFileSync(join(popDir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: Record<string, unknown> }>;
    };
    for (const arch of ["x86_64", "arm64"] as const) {
      const specRaw = readFileSync(join(popDir, arch, "spec.json"), "utf8");
      const contract = popMan.arches[arch]?.contract;
      assert.ok(contract, `missing popcnt_u64 ${arch} contract`);
      const loaded = parseAndValidateSpec(specRaw, JSON.stringify(contract));
      assert.equal(loaded.ok, true, loaded.ok ? "" : loaded.message);
      const report = evaluateCasesJson(
        loaded.spec,
        JSON.stringify({
          cases: [
            { name: "zero", inputs: { x: 0 }, expected: { count: 0 } },
            { name: "all_ones", inputs: { x: "0xffffffffffffffff" }, expected: { count: 64 } },
            { name: "alt_bits", inputs: { x: "0x5555555555555555" }, expected: { count: 32 } },
            { name: "single_msb", inputs: { x: "0x8000000000000000" }, expected: { count: 1 } },
          ],
        }),
      );
      assert.equal(report.ok, true, `popcnt_u64/${arch} concrete eval failed: ${report.message}`);
      assert.equal(report.passed, 4);
    }

    const adlerDir = join(ROOT, "catalog", "core", "adler32@0.0.0");
    for (const arch of ["x86_64", "arm64"] as const) {
      assert.equal(existsSync(join(adlerDir, arch, "spec.json")), true, `missing adler32/${arch}/spec.json`);
    }
    const adlerMan = JSON.parse(readFileSync(join(adlerDir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: Record<string, unknown> }>;
    };
    const adlerContract = adlerMan.arches.x86_64?.contract;
    assert.ok(adlerContract, "missing adler32 x86_64 contract");
    const adlerLoaded = parseAndValidateSpec(
      readFileSync(join(adlerDir, "x86_64", "spec.json"), "utf8"),
      JSON.stringify(adlerContract),
    );
    assert.equal(adlerLoaded.ok, true, adlerLoaded.ok ? "" : adlerLoaded.message);
    // "Wikipedia" -> standard Adler-32 = 0x11e60398; empty buffer -> seed unchanged
    const adlerReport = evaluateCasesJson(
      adlerLoaded.spec,
      JSON.stringify({
        cases: [
          { name: "empty", inputs: { buf_hex: "", len: 0, seed: 1 }, expected: { adler: 1 } },
          { name: "wikipedia", inputs: { buf_hex: "57696b697065646961", len: 9, seed: 1 }, expected: { adler: 0x11e60398 } },
        ],
      }),
    );
    assert.equal(adlerReport.ok, true, `adler32/x86_64 concrete eval failed: ${adlerReport.message}`);
    assert.equal(adlerReport.passed, 2);
  });
});
