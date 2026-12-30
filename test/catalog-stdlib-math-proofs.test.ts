import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";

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

function runZero(args: readonly string[]): string {
  const bin = process.env.ZERO_BIN;
  if (bin && bin.length > 0) {
    return execFileSync(bin, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

test("Stdlib Area 5 (math-proofs): all 16 bundles seal and validate their 28 new native proof specs", () => {
  for (const name of BOTH_NATIVE) {
    const dir = join(MATH_DIR, `${name}@0.0.0`);
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const val = validateBundleDir(join(dir, arch));
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
    }
    assert.ok(m.arches.x86_64.files["spec.json"], `${name}/x86_64 missing sealed spec.json`);
    assert.ok(m.arches.arm64.files["spec.json"], `${name}/arm64 missing sealed spec.json`);
  }

  for (const name of ARM64_ONLY) {
    const dir = join(MATH_DIR, `${name}@0.0.0`);
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const val = validateBundleDir(join(dir, arch));
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
    }
    assert.ok(m.arches.arm64.files["arm64/spec.json"], `${name}/arm64 missing sealed arm64/spec.json`);
  }
});

test("Stdlib Area 5 (math-proofs): all 28 new native obligations prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch (err) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") throw err;
    t.skip("z3 not available on PATH");
    return;
  }

  for (const name of BOTH_NATIVE) {
    const dir = join(MATH_DIR, `${name}@0.0.0`);
    for (const [arch, target] of [
      ["x86_64", "linux-x86_64"],
      ["arm64", "linux-aarch64"],
    ] as const) {
      const out = JSON.parse(runZero(["prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"]));
      assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
    }
  }

  for (const name of ARM64_ONLY) {
    const dir = join(MATH_DIR, `${name}@0.0.0`);
    const out = JSON.parse(runZero(["prove", "--target", "linux-aarch64", "--dir", join(dir, "arm64"), "--solver", "z3", "--json"]));
    assert.equal(out.verdict, "PROVED", `${name}/arm64 expected PROVED`);
  }
});
