import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ROUTINES = [
  "ivf_frame_hdr_parse",
  "ivf_header_parse",
  "isobmff_box_hdr_parse",
  "smpte_tc_to_frames",
] as const;

describe("catalog/video/ header & SMPTE timecode 3-arch parity proofs", () => {
  it("adds 0 safety-only obligations across all 4 catalog/video/ routines", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    for (const r of ROUTINES) {
      const hits = scan.safetyOnlyIds.filter((id) => id.startsWith(`video/${r}@0.0.0:`));
      assert.deepEqual(hits, [], `unexpected safety-only obligation for ${r}`);
    }
  });

  it("reaches 3/3 full-functional arch spec parity across all 4 routines", () => {
    for (const r of ROUTINES) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const sp = join(ROOT, "catalog", "video", `${r}@0.0.0`, arch, "spec.json");
        assert.equal(existsSync(sp), true, `missing ${sp}`);
      }
    }
    for (const [r, arch] of [
      ["ivf_frame_hdr_parse", "x86_64"],
      ["ivf_header_parse", "x86_64"],
      ["ivf_header_parse", "arm64"],
      ["isobmff_box_hdr_parse", "x86_64"],
      ["isobmff_box_hdr_parse", "arm64"],
      ["smpte_tc_to_frames", "arm64"],
    ] as const) {
      const pf = join(ROOT, "catalog", "video", `${r}@0.0.0`, arch, "proof.json");
      assert.equal(existsSync(pf), true, `missing ${pf}`);
      const hints = JSON.parse(readFileSync(pf, "utf8")) as { invariants?: unknown[] };
      assert.ok(Array.isArray(hints.invariants) && hints.invariants.length >= 2, `expected cutpoints in ${pf}`);
    }
  });
});
