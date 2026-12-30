import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const RAST_REFS = [
  "rast/tri_raster_z@0.0.0",
  "rast-wasm/tri_raster_z@0.0.0",
] as const;

test("rast/tri_raster_z x86_64 and wasm32 bundles validate and verify with live cases", () => {
  for (const ref of RAST_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    if (ref.startsWith("rast-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 1, `${ref} expected executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
});
