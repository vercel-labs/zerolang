import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const SSH_STDLIB_BUNDLES = [
  "ssh/bool_read@0.0.0",
  "ssh/chan_open_failure_valid@0.0.0",
  "ssh/disconnect_reason_valid@0.0.0",
  "ssh/ident_is_v2_or_compat@0.0.0",
  "ssh/is_ident_compat@0.0.0",
  "ssh/is_ident_v2@0.0.0",
  "ssh/kex_msg_valid@0.0.0",
  "ssh/mpint_canonical@0.0.0",
  "ssh/msg_is_conn@0.0.0",
  "ssh/msg_is_transport@0.0.0",
  "ssh/msg_is_userauth@0.0.0",
  "ssh/msg_kind@0.0.0",
  "ssh/pkt_msg_type@0.0.0",
  "ssh/pkt_padding_len@0.0.0",
  "ssh/pkt_payload_len@0.0.0",
  "ssh/pkt_total_len@0.0.0",
  "ssh/str_total_len@0.0.0",
  "ssh/u32_be_read@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 18 SSH2 stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of SSH_STDLIB_BUNDLES) {
    const slash = rel.indexOf("/");
    const area = rel.slice(0, slash);
    const rest = rel.slice(slash + 1);
    for (const suffix of ARCH_SUFFIXES) {
      const ref = `${area}${suffix}/${rest}`;
      allRefs.push(ref);
      const dir = resolveCatalogRef(ref);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of allRefs) {
    if (ref.includes("-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
