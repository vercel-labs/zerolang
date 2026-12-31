import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const BUNDLES = [
  "idx_v2_has_magic",
  "index_has_magic",
  "obj_type_kind",
  "pack_entry_has_more",
  "pack_entry_size_lo4",
  "pack_has_magic",
  "pack_is_delta_type",
  "pack_num_objects_be",
  "pack_obj_type_of",
  "pack_obj_type_valid",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("git-final-proofs: all 10 catalog/git bundles validate in v3 layout with 30/30 specs and pass qualifyCatalog", () => {
  for (const name of BUNDLES) {
    const dir = join("catalog", "git", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const hasSpec = existsSync(join(dir, "spec.json")) || existsSync(join(dir, arch, "spec.json"));
      assert.equal(hasSpec, true, `${dir}/${arch} missing spec.json`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("git-final-proofs: pack_obj_type_valid proves live across all 3 archs when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  const targets: ReadonlyArray<readonly [string, string]> = [
    ["x86_64", "linux-x86_64"],
    ["arm64", "linux-aarch64"],
    ["wasm32", "wasm32"],
  ];

  for (const [arch, target] of targets) {
    const dir = join("catalog", "git", "pack_obj_type_valid@0.0.0", arch);
    const args = [
      "src/cli.ts",
      "prove",
      "--target",
      target,
      "--dir",
      dir,
      "--solver",
      "z3",
      "--timeout-ms",
      "60000",
      "--json",
    ];
    if (target === "wasm32") args.push("--func", "pack_obj_type_valid");
    const out = JSON.parse(execFileSync("node", args, { encoding: "utf8" }));
    assert.equal(out.verdict, "PROVED", `git/pack_obj_type_valid/${arch} expected PROVED, got ${out.verdict}`);
  }
});
