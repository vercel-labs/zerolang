import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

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
});
