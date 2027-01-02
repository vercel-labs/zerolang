import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const SHADE_SDF_BLOOM_BUNDLE_DIRS = [
  "catalog/shade/sdf_smin@0.0.0",
  "catalog/shade/sdf_aa_coverage@0.0.0",
  "catalog/shade/thin_film_irid@0.0.0",
  "catalog/img/bloom_thresh_vec4@0.0.0",
] as const;

test("all 4 shade/img SDF, iridescence, and bloom bundles validate, statically verify, and pass public cases", () => {
  const root = process.cwd();
  for (let i = 0; i < SHADE_SDF_BLOOM_BUNDLE_DIRS.length; i++) {
    const rel = SHADE_SDF_BLOOM_BUNDLE_DIRS[i]!;
    const dir = join(root, rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel}: ${val.message}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${rel}: ${ver.message}`);
    assert.ok(ver.cases !== undefined && ver.cases !== null, `${rel} must report case results`);
    assert.equal(ver.cases.failed, 0, `${rel} had failing public cases`);
    assert.ok(ver.cases.executed + ver.cases.skipped > 0, `${rel} must declare >=1 public case`);
    if (ver.cases.host === "") {
      assert.ok(ver.cases.executed > 0, `${rel} must execute >=1 case when runner is available`);
    }
  }
});

test("shade/sdf_smin fails closed on 1-byte tamper", () => {
  const root = process.cwd();
  const tmp = mkdtempSync(join(tmpdir(), "zl-shade-tamper-"));
  try {
    const copyDir = join(tmp, "sdf_smin@0.0.0");
    cpSync(join(root, "catalog/shade/sdf_smin@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "x86_64/code.hex");
    const orig = readFileSync(hexPath, "utf8");
    const mutated = orig.replace("0f 5f", "0f 5d");
    assert.notEqual(mutated, orig, "tamper fixture must mutate one instruction byte");
    writeFileSync(hexPath, mutated);
    const tampered = validateBundleDir(copyDir);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
