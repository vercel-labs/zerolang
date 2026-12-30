import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const GEOM_WASM_REFS = [
  "geom-wasm/sdf_round_box@0.0.0",
  "geom-wasm/mesh_aabb@0.0.0",
  "geom-wasm/mesh_smooth_normals@0.0.0",
  "geom-wasm/mesh_tangents_accum@0.0.0",
  "geom-wasm/mesh_tangents_ortho@0.0.0",
] as const;

test("all 5 new geom wasm32 bundles validate and verify with live cases", () => {
  for (const ref of GEOM_WASM_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    assert.ok((ver.cases?.executed ?? 0) >= 1, `${ref} expected executed wasm cases`);
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
});
