import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const GFX2D_DRAWING_BUNDLE_DIRS = [
  "catalog/gfx2d/fb_blend_u32@0.0.0",
  "catalog/gfx2d-arm64/fb_blend_u32@0.0.0",
  "catalog/gfx2d/fb_hline_u32@0.0.0",
  "catalog/gfx2d-arm64/fb_hline_u32@0.0.0",
  "catalog/gfx2d/fb_vline_u32@0.0.0",
  "catalog/gfx2d-arm64/fb_vline_u32@0.0.0",
  "catalog/gfx2d/fb_fill_rect_u32@0.0.0",
  "catalog/gfx2d-arm64/fb_fill_rect_u32@0.0.0",
  "catalog/gfx2d/fb_stroke_rect_u32@0.0.0",
  "catalog/gfx2d-arm64/fb_stroke_rect_u32@0.0.0",
] as const;

test("all 10 paired-ISA gfx2d drawing bundles validate, statically verify, and pass public cases", () => {
  const root = process.cwd();
  for (let i = 0; i < GFX2D_DRAWING_BUNDLE_DIRS.length; i++) {
    const rel = GFX2D_DRAWING_BUNDLE_DIRS[i]!;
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

test("all 10 gfx2d drawing bundles qualify under xplat-qualify and fail closed on 1-byte tamper", () => {
  const root = process.cwd();
  const q = qualifyCatalog(join(root, "catalog"));
  assert.equal(q.ok, true);
  const byId = new Set<string>(q.entries.filter((e) => e.status === "qualified").map((e) => `${e.id}@${e.version}`));
  for (let i = 0; i < GFX2D_DRAWING_BUNDLE_DIRS.length; i++) {
    const id = GFX2D_DRAWING_BUNDLE_DIRS[i]!.replace(/^catalog\//, "");
    assert.equal(byId.has(id), true, `expected ${id} to qualify under xplat-qualify`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-gfx2d-draw-tamper-"));
  try {
    const copyDir = join(tmp, "fb_blend_u32@0.0.0");
    cpSync(join(root, "catalog/gfx2d/fb_blend_u32@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "x86_64/code.hex");
    const orig = readFileSync(hexPath, "utf8");
    const mutated = orig.replace("41 b8 00 01 00 00", "41 b8 ff 00 00 00");
    assert.notEqual(mutated, orig, "tamper fixture must mutate one instruction byte");
    writeFileSync(hexPath, mutated);
    const tampered = validateBundleDir(copyDir);
    assert.equal(tampered.ok, false);
    assert.equal(tampered.code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
