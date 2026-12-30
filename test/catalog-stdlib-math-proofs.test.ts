import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const MATH_DIR = join(ROOT, "catalog", "math");

const BOTH_NATIVE = [
  "abs_diff_u64",
  "abs_i64_sat",
  "align_down_u64",
  "align_up_u64",
  "bit_extract_u64",
  "clamp_i64",
  "is_pow2_u64",
  "midpoint_u64",
  "next_pow2_u64",
  "sat_add_i64",
  "sat_sub_i64",
  "u128_cmp",
] as const;

const ARM64_ONLY = ["u128_add", "u128_sub", "u128_shl1", "u128_shr1"] as const;

test("Stdlib Area 5 (math-proofs): all 16 proved integer/u128 bundles validate and verify across x86_64, arm64, wasm32", () => {
  for (const name of [...BOTH_NATIVE, ...ARM64_ONLY]) {
    const dir = join(MATH_DIR, `${name}@0.0.0`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${name}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(MATH_DIR);
  assert.equal(qual.unqualified, 0, "all catalog/math bundles must qualify cleanly");
});

test("Stdlib Area 5 (math-proofs): all 28 new native obligations prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }

  for (const name of BOTH_NATIVE) {
    const dir = join(MATH_DIR, `${name}@0.0.0`);
    for (const [arch, target] of [
      ["x86_64", "linux-x86_64"],
      ["arm64", "linux-aarch64"],
    ] as const) {
      const out = JSON.parse(
        execFileSync(
          "node",
          ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
    }
  }

  for (const name of ARM64_ONLY) {
    const dir = join(MATH_DIR, `${name}@0.0.0`);
    const out = JSON.parse(
      execFileSync(
        "node",
        ["src/cli.ts", "prove", "--target", "linux-aarch64", "--dir", join(dir, "arm64"), "--solver", "z3", "--json"],
        { cwd: ROOT, encoding: "utf8" },
      ),
    );
    assert.equal(out.verdict, "PROVED", `${name}/arm64 expected PROVED`);
  }
});
