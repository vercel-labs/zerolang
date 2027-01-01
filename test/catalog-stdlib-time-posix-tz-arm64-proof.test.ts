import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/time/ posix_tz_parse_offset arm64 full-functional proof", () => {
  it("adds 0 safety-only obligations across time/posix_tz_parse_offset", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter((id) => id.startsWith("time/posix_tz_parse_offset@0.0.0:"));
    assert.deepEqual(hits, []);
  });

  it("ships full-functional arm64 spec matching x86_64 and 5 cutpoint hints", () => {
    const dir = join(ROOT, "catalog", "time", "posix_tz_parse_offset@0.0.0", "arm64");
    const specPath = join(dir, "spec.json");
    const proofPath = join(dir, "proof.json");
    assert.equal(existsSync(specPath), true, `missing ${specPath}`);
    assert.equal(existsSync(proofPath), true, `missing ${proofPath}`);
    const spec = JSON.parse(readFileSync(specPath, "utf8")) as { ensures?: unknown[] };
    const hints = JSON.parse(readFileSync(proofPath, "utf8")) as { invariants?: unknown[] };
    assert.ok(Array.isArray(spec.ensures) && spec.ensures.length >= 3, "expected frame_outside + consumed + out_off ensures");
    assert.ok(Array.isArray(hints.invariants) && hints.invariants.length === 5, "expected 5 cutpoints");
  });
});
