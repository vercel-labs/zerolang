import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/core/ crc32 native full-functional proofs", () => {
  it("adds 0 safety-only obligations across core/crc32", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter((id) => id.startsWith("core/crc32@0.0.0:"));
    assert.deepEqual(hits, []);
  });

  it("reaches 2/2 native full-functional IEEE 802.3 CRC-32 parity and passes standard check vector", () => {
    const dir = join(ROOT, "catalog", "core", "crc32@0.0.0");
    const man = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: Record<string, unknown> }>;
    };
    const x64Raw = readFileSync(join(dir, "x86_64", "spec.json"), "utf8");
    const armRaw = readFileSync(join(dir, "arm64", "spec.json"), "utf8");
    assert.equal(armRaw, x64Raw, "x86_64 and arm64 core/crc32 specs must match");
    for (const arch of ["x86_64", "arm64"] as const) {
      assert.equal(existsSync(join(dir, arch, "proof.json")), true, `missing ${arch}/proof.json`);
      const contract = man.arches[arch]?.contract;
      assert.ok(contract, `missing ${arch} contract`);
      const loaded = parseAndValidateSpec(readFileSync(join(dir, arch, "spec.json"), "utf8"), JSON.stringify(contract));
      assert.equal(loaded.ok, true, loaded.ok ? "" : loaded.message);
      // Official IEEE 802.3 CRC-32 check vector: "123456789" (seed=0) -> 0xcbf43926
      const report = evaluateCasesJson(
        loaded.spec,
        JSON.stringify({
          cases: [
            { name: "empty_seed0", inputs: { buf_hex: "", len: 0, seed: 0 }, expected: { crc: 0 } },
            { name: "empty_seed", inputs: { buf_hex: "", len: 0, seed: 0x12345678 }, expected: { crc: 0x12345678 } },
            { name: "ieee_123456789", inputs: { buf_hex: "313233343536373839", len: 9, seed: 0 }, expected: { crc: 0xcbf43926 } },
          ],
        }),
      );
      assert.equal(report.ok, true, `core/crc32/${arch} concrete eval failed: ${report.message}`);
      assert.equal(report.passed, 3);
    }
  });
});
