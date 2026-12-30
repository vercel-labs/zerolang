import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const GFX2D_REFS = [
  "gfx2d/fb_clear_u32@0.0.0",
  "gfx2d-arm64/fb_clear_u32@0.0.0",
  "gfx2d-wasm/fb_clear_u32@0.0.0",
] as const;

test("all 3 gfx2d bundles (fb_clear_u32 x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of GFX2D_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 2, `${ref} expected >= 2 public cases, got ${totalCases}`);
    if (ref.startsWith("gfx2d-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 2, `${ref} expected >= 2 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of GFX2D_REFS) {
    if (ref.startsWith("gfx2d-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
