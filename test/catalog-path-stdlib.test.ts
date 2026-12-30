import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const PATH_STDLIB_BUNDLES = [
  "path/basename_len@0.0.0",
  "path/basename_off@0.0.0",
  "path/common_prefix_len@0.0.0",
  "path/count_components@0.0.0",
  "path/depth@0.0.0",
  "path/dirname_len@0.0.0",
  "path/ext_len@0.0.0",
  "path/ext_off@0.0.0",
  "path/filename_valid_posix@0.0.0",
  "path/first_component_len@0.0.0",
  "path/glob_has_meta@0.0.0",
  "path/glob_literal_prefix_len@0.0.0",
  "path/glob_match_q@0.0.0",
  "path/has_backslash@0.0.0",
  "path/has_ctrl_or_nul@0.0.0",
  "path/has_dotdot@0.0.0",
  "path/has_single_dot@0.0.0",
  "path/is_abs@0.0.0",
  "path/is_clean@0.0.0",
  "path/is_hidden_name@0.0.0",
  "path/is_root_only@0.0.0",
  "path/is_safe_rel@0.0.0",
  "path/is_unc_root@0.0.0",
  "path/is_win_drive_abs@0.0.0",
  "path/join_sep_needed@0.0.0",
  "path/normalize_slashes@0.0.0",
  "path/rel_escapes@0.0.0",
  "path/search_list_count@0.0.0",
  "path/search_list_next_off@0.0.0",
  "path/skip_leading_slashes@0.0.0",
  "path/stem_len@0.0.0",
  "path/strip_trailing_slashes@0.0.0",
  "path/win_to_posix_slashes@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 33 path stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of PATH_STDLIB_BUNDLES) {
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
