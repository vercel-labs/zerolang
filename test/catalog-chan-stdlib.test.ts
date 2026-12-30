import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const CHAN_STDLIB_ROUTINES = [
  "batch_clamp",
  "can_recv",
  "can_send",
  "is_closed_empty",
  "is_empty",
  "is_full",
  "recv_status",
  "ring_advance",
  "ring_contig_read",
  "ring_free",
  "ring_mask",
  "ring_next_idx",
  "ring_used",
  "select_rr_pick",
  "send_status",
  "try_recv_slot",
  "try_send_slot",
  "watermark_state",
] as const;

const CHAN_STDLIB_REFS = CHAN_STDLIB_ROUTINES.flatMap((name) => [
  `chan/${name}@0.0.0`,
  `chan-arm64/${name}@0.0.0`,
  `chan-wasm/${name}@0.0.0`,
]);

test("all 54 chan stdlib bundles (18 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of CHAN_STDLIB_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("chan-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed: ${JSON.stringify(qual.entries.filter((e) => e.status !== "qualified").slice(0, 5))}`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of CHAN_STDLIB_REFS) {
    if (ref.startsWith("chan-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
