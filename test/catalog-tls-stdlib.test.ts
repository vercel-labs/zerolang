import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const TLS_STDLIB_BUNDLES = [
  "tls/aead_nonce_xor@0.0.0",
  "tls/alert_desc_fatal_only@0.0.0",
  "tls/alert_level_valid@0.0.0",
  "tls/alert_parse@0.0.0",
  "tls/alpn_next_len@0.0.0",
  "tls/cipher_suite_13_kind@0.0.0",
  "tls/client_hello_min_check@0.0.0",
  "tls/content_type_kind@0.0.0",
  "tls/ext_find@0.0.0",
  "tls/ext_tlv_next@0.0.0",
  "tls/ext_type_kind@0.0.0",
  "tls/handshake_hdr_len@0.0.0",
  "tls/handshake_hdr_write@0.0.0",
  "tls/handshake_type_valid@0.0.0",
  "tls/inner_plaintext_unpad@0.0.0",
  "tls/is_client_hello@0.0.0",
  "tls/is_grease_u16@0.0.0",
  "tls/named_group_kind@0.0.0",
  "tls/record_hdr_write@0.0.0",
  "tls/record_payload_len@0.0.0",
  "tls/server_hello_is_hrr@0.0.0",
  "tls/sig_scheme_kind@0.0.0",
  "tls/sni_hostname_span@0.0.0",
  "tls/version_kind@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 24 TLS 1.3/record/handshake/extension bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of TLS_STDLIB_BUNDLES) {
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
