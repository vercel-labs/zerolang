import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const BUNDLES = [
  "align_up_u64",
  "alloc",
  "alloc_aligned",
  "buddy_order_for_size",
  "buddy_peer_offset",
  "capacity",
  "checkpoint",
  "freelist_block_coalesce",
  "freelist_block_split",
  "gen_handle_gen",
  "gen_handle_idx",
  "gen_handle_pack",
  "gen_slot_acquire",
  "gen_slot_is_live",
  "gen_slot_release",
  "init",
  "pages_for_bytes",
  "pool64_alloc",
  "pool64_free",
  "pool64_init",
  "pool64_is_live",
  "pool64_used",
  "remaining",
  "reset",
  "rewind",
  "size_class_index",
  "slab_alloc",
  "slab_free",
  "slab_init",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("arena-final-proofs: all 29 catalog/arena bundles validate in v3 layout with 85/86 specs and pass qualifyCatalog", () => {
  for (const name of BUNDLES) {
    const dir = join("catalog", "arena", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
  }
  for (const name of ["init", "pool64_init"] as const) {
    const dir = join("catalog", "arena", `${name}@0.0.0`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const hasSpec = existsSync(join(dir, "spec.json")) || existsSync(join(dir, arch, "spec.json"));
      assert.equal(hasSpec, true, `${dir}/${arch} missing spec.json`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("arena-final-proofs: init/x86_64 and pool64_init/x86_64 prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  for (const name of ["init", "pool64_init"] as const) {
    const dir = join("catalog", "arena", `${name}@0.0.0`, "x86_64");
    const out = JSON.parse(
      execFileSync(
        "node",
        [
          "src/cli.ts",
          "prove",
          "--target",
          "linux-x86_64",
          "--dir",
          dir,
          "--solver",
          "z3",
          "--timeout-ms",
          "60000",
          "--rlimit",
          "100000000",
          "--json",
        ],
        { encoding: "utf8" },
      ),
    );
    assert.equal(out.verdict, "PROVED", `arena/${name}/x86_64 expected PROVED, got ${out.verdict}`);
  }
});
