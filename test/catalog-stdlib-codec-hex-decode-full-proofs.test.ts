import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("catalog/codec/ hex_decode full-functional x86_64 proof", () => {
  it("burns down codec/hex_decode@0.0.0:linux-x86_64 from safety-only", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const hits = scan.safetyOnlyIds.filter((id) => id === "codec/hex_decode@0.0.0:linux-x86_64");
    assert.deepEqual(hits, []);
  });

  it("ships non-empty full-functional forall_u64 + exists_u64 + frame_outside spec and hints for x86_64", () => {
    const dir = join(ROOT, "catalog", "codec", "hex_decode@0.0.0", "x86_64");
    const specPath = join(dir, "spec.json");
    const proofPath = join(dir, "proof.json");
    assert.equal(existsSync(specPath), true, `missing ${specPath}`);
    assert.equal(existsSync(proofPath), true, `missing ${proofPath}`);
    const spec = JSON.parse(readFileSync(specPath, "utf8")) as { ensures?: unknown[] };
    const hints = JSON.parse(readFileSync(proofPath, "utf8")) as { invariants?: unknown[] };
    assert.ok(Array.isArray(spec.ensures) && spec.ensures.length >= 2, "expected frame_outside + decoded ensures");
    assert.ok(Array.isArray(hints.invariants) && hints.invariants.length >= 4, "expected 4 cutpoints");
  });
});
