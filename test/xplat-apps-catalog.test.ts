import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, cpSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { copyCatalogBundle } from "./harness.ts";

const APP_CATALOG_DIRS = [
  "catalog/gfx2d/fb_clear_u32@0.0.0/x86_64",
  "catalog/gfx2d/fb_clear_u32@0.0.0/arm64",
  "catalog/ui/ui_hit_rect@0.0.0/x86_64",
  "catalog/ui/ui_hit_rect@0.0.0/arm64",
  "catalog/ui/ui_slider_step@0.0.0/x86_64",
  "catalog/ui/ui_slider_step@0.0.0/arm64",
  "catalog/rng/pcg32@0.0.0/arm64",
  "catalog/audio/mix_add_gain_f32@0.0.0/x86_64",
  "catalog/audio/mix_add_gain_f32@0.0.0/arm64",
  "catalog/audio/f32_to_s16_stereo@0.0.0/x86_64",
  "catalog/audio/f32_to_s16_stereo@0.0.0/arm64",
] as const;

test("all 11 paired-ISA app catalog bundles validate, statically verify, and pass all public test cases", () => {
  const root = process.cwd();
  for (let i = 0; i < APP_CATALOG_DIRS.length; i++) {
    const rel = APP_CATALOG_DIRS[i]!;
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

test("all 11 app catalog bundles qualify under xplat-qualify and reject 1-byte tamper fail-closed", () => {
  const root = process.cwd();
  const q = qualifyCatalog(join(root, "catalog"));
  assert.equal(q.ok, true);
  const byId = new Set<string>(q.entries.filter((e) => e.status === "qualified").map((e) => `${e.id}@${e.version}`));
  const expectedIds = [
    "gfx2d/fb_clear_u32@0.0.0",
    "gfx2d-arm64/fb_clear_u32@0.0.0",
    "ui/ui_hit_rect@0.0.0",
    "ui-arm64/ui_hit_rect@0.0.0",
    "ui/ui_slider_step@0.0.0",
    "ui-arm64/ui_slider_step@0.0.0",
    "rng-arm64/pcg32@0.0.0",
    "audio/mix_add_gain_f32@0.0.0",
    "audio-arm64/mix_add_gain_f32@0.0.0",
    "audio/f32_to_s16_stereo@0.0.0",
    "audio-arm64/f32_to_s16_stereo@0.0.0",
  ];
  for (let i = 0; i < expectedIds.length; i++) {
    assert.equal(byId.has(expectedIds[i]!), true, `expected ${expectedIds[i]!} to qualify under xplat-qualify`);
  }

  // Negative fixture: 1-byte tamper in code.hex fails closed!
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-tamper-"));
  try {
    const copyDir = join(tmp, "fb_clear_u32@0.0.0");
    copyCatalogBundle(join(root, "catalog/gfx2d/fb_clear_u32@0.0.0/x86_64"), copyDir);
    const hexPath = join(copyDir, "x86_64/code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("48 89 f8", "48 89 f9"));
    const tampered = validateBundleDir(copyDir);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
