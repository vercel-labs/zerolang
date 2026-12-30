import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const ICMP_STDLIB_ROUTINES = [
  "echo_id_be",
  "echo_seq_be",
  "hdr_checksum_be",
  "v4_is_echo",
  "v4_is_error",
  "v4_next_hop_mtu_be",
  "v4_redirect_code_valid",
  "v4_time_ex_code_valid",
  "v4_type_kind",
  "v4_unreach_code_valid",
  "v6_is_echo",
  "v6_is_error",
  "v6_is_info",
  "v6_is_ndp",
  "v6_ptb_mtu_be",
  "v6_type_kind",
  "v6_unreach_code_valid",
  "write_echo_hdr",
] as const;

const ICMP_STDLIB_REFS = ICMP_STDLIB_ROUTINES.flatMap((name) => [
  `icmp/${name}@0.0.0`,
  `icmp-arm64/${name}@0.0.0`,
  `icmp-wasm/${name}@0.0.0`,
]);

test("all 54 icmp stdlib bundles (18 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of ICMP_STDLIB_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("icmp-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed: ${JSON.stringify(qual.entries.filter((e) => e.status !== "qualified").slice(0, 5))}`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of ICMP_STDLIB_REFS) {
    if (ref.startsWith("icmp-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
