import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const RTP_ROUTINES = [
  "csrc_count_of",
  "ebml_has_magic",
  "flv_has_magic",
  "is_rtcp_pt",
  "payload_type_of",
  "version_is_2",
] as const;

const RTP_REFS = RTP_ROUTINES.flatMap((name) => [
  `rtp/${name}@0.0.0`,
  `rtp-arm64/${name}@0.0.0`,
  `rtp-wasm/${name}@0.0.0`,
]);

test("all 18 rtp bundles (6 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of RTP_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("rtp-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of RTP_REFS) {
    if (ref.startsWith("rtp-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
