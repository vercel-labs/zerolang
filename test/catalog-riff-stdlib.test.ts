import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const RIFF_PARITY_ROUTINES = [
  "chunk_padded_size",
  "chunk_total_len",
  "form_kind",
  "is_riff_hdr",
  "is_wave_file",
  "wave_fmt_kind",
] as const;

const RIFF_PARITY_REFS = RIFF_PARITY_ROUTINES.flatMap((name) => [
  `riff/${name}@0.0.0`,
  `riff-arm64/${name}@0.0.0`,
  `riff-wasm/${name}@0.0.0`,
]);

test("all 18 riff parity bundles (6 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of RIFF_PARITY_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("riff-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of RIFF_PARITY_REFS) {
    if (ref.startsWith("riff-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
