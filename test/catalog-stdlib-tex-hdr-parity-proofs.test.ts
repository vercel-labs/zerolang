import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ROUTINES = ["dds_header_parse", "ktx2_header_parse"] as const;

describe("catalog/tex/ DDS & KTX2 header 3-arch parity proofs", () => {
  it("adds 0 safety-only obligations across tex/dds_header_parse and tex/ktx2_header_parse", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    for (const r of ROUTINES) {
      const hits = scan.safetyOnlyIds.filter((id) => id.startsWith(`tex/${r}@0.0.0:`));
      assert.deepEqual(hits, [], `unexpected safety-only obligation for ${r}`);
    }
  });

  it("reaches 3/3 full-functional arch spec parity on both dds_header_parse and ktx2_header_parse", () => {
    for (const r of ROUTINES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const sp = join(ROOT, "catalog", "tex", `${r}@0.0.0`, arch, "spec.json");
        assert.equal(existsSync(sp), true, `missing ${sp}`);
      }
    }
    for (const [r, arch] of [
      ["dds_header_parse", "arm64"],
      ["ktx2_header_parse", "x86_64"],
      ["ktx2_header_parse", "arm64"],
    ] as const) {
      const pf = join(ROOT, "catalog", "tex", `${r}@0.0.0`, arch, "proof.json");
      assert.equal(existsSync(pf), true, `missing ${pf}`);
      const hints = JSON.parse(readFileSync(pf, "utf8")) as { invariants?: unknown[] };
      assert.ok(Array.isArray(hints.invariants) && hints.invariants.length >= 6, `expected cutpoints in ${pf}`);
    }
  });

  it("guards all ktx2_header_parse header loads with ok_len and accepts -1 on short buffers (< 96 B)", () => {
    const ktxDir = join(ROOT, "catalog", "tex", "ktx2_header_parse@0.0.0");
    const manifest = JSON.parse(readFileSync(join(ktxDir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: Record<string, unknown> }>;
    };
    const x64Raw = readFileSync(join(ktxDir, "x86_64", "spec.json"), "utf8");
    const armRaw = readFileSync(join(ktxDir, "arm64", "spec.json"), "utf8");
    assert.equal(armRaw, x64Raw, "arm64 and x86_64 ktx2_header_parse specs must match");
    const parsedArm = JSON.parse(armRaw) as { lets: Record<string, { op: string; cond?: { op: string; name?: string } }> };
    for (const k of ["q0", "q8", "q20", "q28", "q36", "q44", "q80", "q88"] as const) {
      assert.equal(parsedArm.lets[k]?.op, "ite", `${k} must be ite-guarded by ok_len`);
      assert.equal(parsedArm.lets[k]?.cond?.op, "let", `${k} cond must reference ok_len`);
      assert.equal(parsedArm.lets[k]?.cond?.name, "ok_len", `${k} cond must be ok_len`);
    }
    const armContract = manifest.arches.arm64?.contract;
    assert.ok(armContract, "missing arm64 contract");
    const loaded = parseAndValidateSpec(armRaw, JSON.stringify(armContract));
    assert.equal(loaded.ok, true, loaded.ok ? "" : loaded.message);
    const shortCases = [0, 16, 95, 103].map((shortLen) => ({
      name: `short_${shortLen}`,
      inputs: {
        len: shortLen,
        file_len: shortLen,
        buf_hex: "00".repeat(shortLen),
        out_hex: "00".repeat(36),
      },
      expected: {
        level_count: "0xffffffffffffffff",
        out_hex: "00".repeat(36),
      },
    }));
    const report = evaluateCasesJson(loaded.spec, JSON.stringify({ cases: shortCases }));
    assert.equal(report.ok, true, `short buffer concrete eval failed: ${report.message} ${JSON.stringify(report.cases)}`);
    assert.equal(report.passed, shortCases.length);
    assert.equal(report.failed, 0);
  });
});
