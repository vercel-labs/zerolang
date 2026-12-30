import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const SMTP_STDLIB_BUNDLES = [
  "smtp/enh_status_class_valid@0.0.0",
  "smtp/is_crlf_terminated@0.0.0",
  "smtp/is_data_cmd@0.0.0",
  "smtp/is_dot_stuffed@0.0.0",
  "smtp/is_ehlo_verb@0.0.0",
  "smtp/is_end_of_data@0.0.0",
  "smtp/is_final_reply@0.0.0",
  "smtp/is_intermediate_reply@0.0.0",
  "smtp/is_multiline_reply@0.0.0",
  "smtp/is_permanent_err@0.0.0",
  "smtp/is_positive_reply@0.0.0",
  "smtp/is_quit_cmd@0.0.0",
  "smtp/is_rset_cmd@0.0.0",
  "smtp/is_transient_err@0.0.0",
  "smtp/line_len_ok@0.0.0",
  "smtp/reply_category@0.0.0",
  "smtp/reply_class@0.0.0",
  "smtp/reply_code_parse@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 18 SMTP stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of SMTP_STDLIB_BUNDLES) {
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
