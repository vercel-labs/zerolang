import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ROUTINES = ["stl_classify_and_count", "glb_header_chunk_parse"] as const;

describe("catalog/mesh3d/ arm64 header & classifier full-functional proofs", () => {
  it("adds 0 safety-only obligations across mesh3d/stl_classify_and_count and mesh3d/glb_header_chunk_parse", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    for (const r of ROUTINES) {
      const hits = scan.safetyOnlyIds.filter((id) => id.startsWith(`mesh3d/${r}@0.0.0:`));
      assert.deepEqual(hits, [], `unexpected safety-only obligation for ${r}`);
    }
  });

  it("ships matching 2/2 native arch specs and arm64 cutpoint proofs for both routines", () => {
    for (const r of ROUTINES) {
      for (const arch of ["x86_64", "arm64"] as const) {
        const sp = join(ROOT, "catalog", "mesh3d", `${r}@0.0.0`, arch, "spec.json");
        assert.equal(existsSync(sp), true, `missing ${sp}`);
      }
      const armProof = join(ROOT, "catalog", "mesh3d", `${r}@0.0.0`, "arm64", "proof.json");
      assert.equal(existsSync(armProof), true, `missing ${armProof}`);
      const hints = JSON.parse(readFileSync(armProof, "utf8")) as { invariants?: unknown[] };
      assert.ok(Array.isArray(hints.invariants) && hints.invariants.length >= 2, `expected cutpoints in ${armProof}`);
    }
  });
});
