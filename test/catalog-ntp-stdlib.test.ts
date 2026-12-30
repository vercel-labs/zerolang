import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const NTP_STDLIB_ROUTINES = [
  "frac_to_ns",
  "is_kod",
  "is_sync_leap",
  "is_valid_client_req",
  "is_valid_server_resp",
  "leap_of",
  "make_li_vn_mode",
  "mode_is_valid",
  "mode_of",
  "ntp_to_unix_sec",
  "poll_is_valid",
  "short_to_us",
  "stratum_is_synced",
  "stratum_kind",
  "tx_frac_be",
  "tx_sec_be",
  "unix_to_ntp_sec",
  "version_of",
] as const;

const NTP_STDLIB_REFS = NTP_STDLIB_ROUTINES.flatMap((name) => [
  `ntp/${name}@0.0.0`,
  `ntp-arm64/${name}@0.0.0`,
  `ntp-wasm/${name}@0.0.0`,
]);

test("all 54 ntp stdlib bundles (18 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of NTP_STDLIB_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("ntp-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed: ${JSON.stringify(qual.entries.filter((e) => e.status !== "qualified").slice(0, 5))}`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of NTP_STDLIB_REFS) {
    if (ref.startsWith("ntp-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
