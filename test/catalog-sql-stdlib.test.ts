import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const SQL_STDLIB_BUNDLES = [
  "sql/block_comment_end@0.0.0",
  "sql/double_quote_end@0.0.0",
  "sql/ident_valid@0.0.0",
  "sql/is_block_comment_start@0.0.0",
  "sql/is_ident_cont@0.0.0",
  "sql/is_ident_start@0.0.0",
  "sql/is_kw_from@0.0.0",
  "sql/is_kw_null@0.0.0",
  "sql/is_kw_select@0.0.0",
  "sql/is_line_comment_start@0.0.0",
  "sql/is_op_char@0.0.0",
  "sql/is_punct@0.0.0",
  "sql/is_quote@0.0.0",
  "sql/is_ws@0.0.0",
  "sql/line_comment_len@0.0.0",
  "sql/op2_kind@0.0.0",
  "sql/placeholder_off@0.0.0",
  "sql/single_quote_end@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 18 SQL stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of SQL_STDLIB_BUNDLES) {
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
