import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, cpSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { copyCatalogBundle } from "./harness.ts";

const APP_CATALOG_SLICE2_DIRS = [
  "catalog/math/mat4_mul@0.0.0/arm64",
  "catalog/phys/verlet_step_2d@0.0.0/x86_64",
  "catalog/phys/verlet_step_2d@0.0.0/arm64",
  "catalog/phys/aabb2d_overlap_mtv@0.0.0/x86_64",
  "catalog/phys/aabb2d_overlap_mtv@0.0.0/arm64",
  "catalog/audio/biquad_filter_stereo@0.0.0/x86_64",
  "catalog/audio/biquad_filter_stereo@0.0.0/arm64",
] as const;

test("all 7 slice-2 math/phys/audio catalog bundles validate, statically verify, and pass public cases", () => {
  const root = process.cwd();
  for (let i = 0; i < APP_CATALOG_SLICE2_DIRS.length; i++) {
    const rel = APP_CATALOG_SLICE2_DIRS[i]!;
    const dir = join(root, rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel}: ${val.message}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${rel}: ${ver.message}`);
    assert.ok(ver.cases !== undefined && ver.cases !== null, `${rel} must report case results`);
    assert.equal(ver.cases.failed, 0, `${rel} had failing public cases`);
    assert.ok(ver.cases.executed + ver.cases.skipped > 0, `${rel} must declare >=1 public case`);
    if (rel.includes("-arm64/") || ver.cases.host === "") {
      assert.ok(ver.cases.executed > 0, `${rel} must execute >=1 case when runner is available`);
    }
  }
});

test("all 7 slice-2 catalog bundles qualify under xplat-qualify and reject 1-byte tamper fail-closed", () => {
  const root = process.cwd();
  const q = qualifyCatalog(join(root, "catalog"));
  assert.equal(q.ok, true);
  const byId = new Set<string>(q.entries.filter((e) => e.status === "qualified").map((e) => `${e.id}@${e.version}`));
  const expectedIds = [
    "math-arm64/mat4_mul@0.0.0",
    "phys/verlet_step_2d@0.0.0",
    "phys-arm64/verlet_step_2d@0.0.0",
    "phys/aabb2d_overlap_mtv@0.0.0",
    "phys-arm64/aabb2d_overlap_mtv@0.0.0",
    "audio/biquad_filter_stereo@0.0.0",
    "audio-arm64/biquad_filter_stereo@0.0.0",
  ];
  for (let i = 0; i < expectedIds.length; i++) {
    assert.equal(byId.has(expectedIds[i]!), true, `expected ${expectedIds[i]!} to qualify under xplat-qualify`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-cat2-tamper-"));
  try {
    const copyDir = join(tmp, "biquad_filter_stereo@0.0.0");
    copyCatalogBundle(join(root, "catalog/audio/biquad_filter_stereo@0.0.0/arm64"), copyDir);
    const hexPath = join(copyDir, "src/aarch64/biquad_filter_stereo.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("e0 03 03 aa", "e0 03 02 aa"));
    const tampered = validateBundleDir(copyDir);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
