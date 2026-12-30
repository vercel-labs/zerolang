import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const IMAP_ROUTINES = [
  "ftp_code_class",
  "irc_line_kind",
  "is_crlf_end",
  "pop3_status_kind",
  "resp_kind",
  "telnet_is_iac_cmd",
] as const;

const IMAP_REFS = IMAP_ROUTINES.flatMap((name) => [
  `imap/${name}@0.0.0`,
  `imap-arm64/${name}@0.0.0`,
  `imap-wasm/${name}@0.0.0`,
]);

test("all 18 imap bundles (6 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of IMAP_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("imap-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of IMAP_REFS) {
    if (ref.startsWith("imap-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
