import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/vec2d/ cubic_flatness_l1 3-arch full-functional proofs", () => {
  it("adds 0 safety-only obligations across vec2d/cubic_flatness_l1", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter((id) => id.startsWith("vec2d/cubic_flatness_l1@0.0.0:"));
    assert.deepEqual(hits, []);
  });

  it("reaches 3/3 full-functional arch spec parity and passes concrete evaluation on all 3 archs", () => {
    const dir = join(ROOT, "catalog", "vec2d", "cubic_flatness_l1@0.0.0");
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      assert.equal(existsSync(join(dir, arch, "spec.json")), true, `missing ${arch}/spec.json`);
    }
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: Record<string, unknown> }>;
    };
    // Points: P0=(0,0), P1=(10,0), P2=(20,0), P3=(30,0) -> straight line -> err=0
    // Points: P0=(0,0), P1=(0,10), P2=(10,10), P3=(10,0) -> d0=-10, d1=10, d2=10, d3=10 -> err=10
    const ctrlLine = "00000000000000000a0000000000000014000000000000001e00000000000000";
    const ctrlArch = "0000000000000000000000000a0000000a0000000a0000000a00000000000000";
    for (const arch of ["x86_64", "arm64"] as const) {
      const specRaw = readFileSync(join(dir, arch, "spec.json"), "utf8");
      const contract = manifest.arches[arch]?.contract;
      assert.ok(contract, `missing ${arch} contract`);
      const loaded = parseAndValidateSpec(specRaw, JSON.stringify(contract));
      assert.equal(loaded.ok, true, loaded.ok ? "" : loaded.message);
      const report = evaluateCasesJson(
        loaded.spec,
        JSON.stringify({
          cases: [
            { name: "straight_line", inputs: { ctrl_hex: ctrlLine }, expected: { err: 0 } },
            { name: "arch_10", inputs: { ctrl_hex: ctrlArch }, expected: { err: 10 } },
          ],
        }),
      );
      assert.equal(report.ok, true, `${arch} concrete eval failed: ${report.message}`);
      assert.equal(report.passed, 2);
    }
    // Wasm32 concrete eval (includes out-of-bounds guard ctrl > 65504 -> 0xffffffff)
    const wasmSpecRaw = readFileSync(join(dir, "wasm32", "spec.json"), "utf8");
    const wasmLoaded = parseAndValidateSpec(wasmSpecRaw, null);
    assert.equal(wasmLoaded.ok, true, wasmLoaded.ok ? "" : wasmLoaded.message);
    const wasmReport = evaluateCasesJson(
      wasmLoaded.spec,
      JSON.stringify({
        cases: [
          { name: "wasm_line", inputs: { ctrl_hex: ctrlLine, ctrl_base: 1024 }, expected: { err: 0 } },
          { name: "wasm_arch", inputs: { ctrl_hex: ctrlArch, ctrl_base: 1024 }, expected: { err: 10 } },
          { name: "wasm_oob", inputs: { ctrl_hex: "00".repeat(32), ctrl_base: 65520 }, expected: { err: "0xffffffff" } },
        ],
      }),
    );
    assert.equal(wasmReport.ok, true, `wasm32 concrete eval failed: ${wasmReport.message}`);
    assert.equal(wasmReport.passed, 3);
  });
});
