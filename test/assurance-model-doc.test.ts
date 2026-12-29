import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { ALL_ASSURANCE_AXES } from "../src/verify/assurance-policy.ts";
import { PIE_CET_ENVELOPE_SHA256 } from "../src/verify/elf.ts";
import { ROOT } from "./harness.ts";

test("docs/assurance-model.md instantiates 3 real catalog bundles + 1 whole-image envelope with exact digests", () => {
  const docPath = join(ROOT, "docs", "assurance-model.md");
  assert.equal(existsSync(docPath), true, "docs/assurance-model.md must exist");
  const doc = readFileSync(docPath, "utf8");

  for (const axis of ALL_ASSURANCE_AXES) {
    assert.ok(doc.includes(`\`${axis}\``), `docs/assurance-model.md must document axis '${axis}'`);
  }

  for (const pol of ["local-replay", "conditional-release", "deployed-execution"]) {
    assert.ok(doc.includes(`\`${pol}\``), `docs/assurance-model.md must document policy '${pol}'`);
  }

  const citedBundles = [
    "catalog/crypto/x86_64/ct_is_zero@0.0.0",
    "catalog/core/x86_64/memchr@0.0.0",
    "catalog/wasm/wasm32/is_leap_year@0.0.0",
  ];
  for (const rel of citedBundles) {
    const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as { bundle_digest: string };
    const c = JSON.parse(readFileSync(join(ROOT, rel, "contract.json"), "utf8")) as { code_sha256: string };
    assert.ok(doc.includes(`\`${rel}\``), `docs/assurance-model.md must cite ${rel}`);
    assert.ok(doc.includes(m.bundle_digest), `docs/assurance-model.md must match bundle_digest of ${rel}`);
    assert.ok(doc.includes(c.code_sha256), `docs/assurance-model.md must match code_sha256 of ${rel}`);
  }

  assert.ok(
    doc.includes(PIE_CET_ENVELOPE_SHA256),
    "docs/assurance-model.md must match live PIE_CET_ENVELOPE_SHA256 constant",
  );
});
