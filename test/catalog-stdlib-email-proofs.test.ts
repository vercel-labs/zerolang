import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const HARDENED: ReadonlyArray<readonly [string, string, string, string | null]> = [
  ["domain_valid", "x86_64", "linux-x86_64", null],
  ["domain_valid", "arm64", "linux-aarch64", null],
  ["domain_valid", "wasm32", "wasm32", "domain_valid"],
  ["local_part_valid", "wasm32", "wasm32", "local_part_valid"],
  ["plus_tag_off", "wasm32", "wasm32", "plus_tag_off"],
  ["header_colon_off", "wasm32", "wasm32", "header_colon_off"],
  ["at_split_off", "wasm32", "wasm32", "at_split_off"],
  ["angle_addr_off", "wasm32", "wasm32", "angle_addr_off"],
  ["angle_addr_end_off", "wasm32", "wasm32", "angle_addr_end_off"],
];

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("email-full-proofs: all 7 hardened catalog/email bundles validate in v3 layout and pass qualifyCatalog", () => {
  for (const name of new Set(HARDENED.map(([b]) => b))) {
    const dir = join("catalog", "email", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("email-full-proofs: all 9 hardened catalog/email obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  for (const [bundle, arch, target, funcName] of HARDENED) {
    const dir = join("catalog", "email", `${bundle}@0.0.0`, arch);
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
      "--rlimit",
      "100000000",
      "--json",
    ];
    if (funcName !== null) args.push("--func", funcName);
    const out = JSON.parse(execFileSync("node", args, { encoding: "utf8" }));
    assert.equal(out.verdict, "PROVED", `email/${bundle}/${arch} expected PROVED, got ${out.verdict}`);
  }
});
