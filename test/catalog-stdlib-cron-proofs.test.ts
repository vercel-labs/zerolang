import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const CRON_ROUTINES = [
  "bit_test",
  "count_bits",
  "dow_normalize",
  "field_chars_valid",
  "first_set",
  "last_set",
  "matches_5field",
  "next_set",
  "prev_set",
  "range_mask",
  "sched_init_any",
  "sched_is_empty",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("cron-proofs: all 12 catalog/cron bundles validate in v3 layout and pass qualifyCatalog", () => {
  for (const name of CRON_ROUTINES) {
    const dir = join("catalog", "cron", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    assert.equal(existsSync(join(dir, "spec.json")), true, `${dir}/spec.json missing`);
    assert.equal(existsSync(join(dir, "wasm32", "spec.json")), true, `${dir}/wasm32/spec.json missing`);
  }
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("cron-proofs: all 12 catalog/cron routines (36/36 arch obligations) prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  let proved = 0;
  for (const name of CRON_ROUTINES) {
    const dir = join("catalog", "cron", `${name}@0.0.0`);
    for (const [arch, target] of [
      ["x86_64", "linux-x86_64"],
      ["arm64", "linux-aarch64"],
    ] as const) {
      const out = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            target,
            "--dir",
            join(dir, arch),
            "--solver",
            "z3",
            "--timeout-ms",
            "60000",
            "--json",
          ],
          { encoding: "utf8" },
        ),
      );
      assert.equal(out.verdict, "PROVED", `cron/${name}/${arch} expected PROVED, got ${out.verdict}`);
      proved++;
    }

    const wOut = JSON.parse(
      execFileSync(
        "node",
        [
          "src/cli.ts",
          "prove",
          "--target",
          "wasm32",
          "--dir",
          join(dir, "wasm32"),
          "--func",
          name,
          "--solver",
          "z3",
          "--timeout-ms",
          "60000",
          "--json",
        ],
        { encoding: "utf8" },
      ),
    );
    assert.equal(wOut.verdict, "PROVED", `cron/${name}/wasm32 expected PROVED, got ${wOut.verdict}`);
    proved++;
  }
  assert.equal(proved, 36);
});
