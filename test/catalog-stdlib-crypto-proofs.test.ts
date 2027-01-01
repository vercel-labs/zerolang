import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("crypto-final-proofs: ct_xor_buf validates in v3 layout with x86_64 spec+proof and passes qualifyCatalog", () => {
  const dir = join("catalog", "crypto", "ct_xor_buf@0.0.0");
  const v = validateBundleDir(dir);
  assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
  assert.equal(existsSync(join(dir, "x86_64", "spec.json")), true);
  assert.equal(existsSync(join(dir, "x86_64", "proof.json")), true);

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("crypto-final-proofs: ct_xor_buf/x86_64 proves live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  const dir = join("catalog", "crypto", "ct_xor_buf@0.0.0", "x86_64");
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
  assert.equal(out.verdict, "PROVED", `crypto/ct_xor_buf/x86_64 expected PROVED, got ${out.verdict}`);
});
