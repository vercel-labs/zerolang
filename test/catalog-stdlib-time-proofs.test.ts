import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const TARGETS: ReadonlyArray<readonly [string, string, string]> = [
  ["civil_from_days", "x86_64", "linux-x86_64"],
  ["posix_tz_parse_offset", "x86_64", "linux-x86_64"],
  ["tzif_hdr_parse", "arm64", "linux-aarch64"],
];

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("time-final-proofs: updated catalog/time bundles validate in v3 layout and pass qualifyCatalog", () => {
  for (const [name, arch] of TARGETS) {
    const dir = join("catalog", "time", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    assert.equal(existsSync(join(dir, arch, "spec.json")), true, `${dir}/${arch}/spec.json missing`);
    assert.equal(existsSync(join(dir, arch, "proof.json")), true, `${dir}/${arch}/proof.json missing`);
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("time-final-proofs: all 3 new catalog/time native obligations prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  for (const [name, arch, target] of TARGETS) {
    const dir = join("catalog", "time", `${name}@0.0.0`, arch);
    const out = JSON.parse(
      execFileSync(
        "node",
        [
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
        ],
        { encoding: "utf8" },
      ),
    );
    assert.equal(out.verdict, "PROVED", `time/${name}/${arch} expected PROVED, got ${out.verdict}`);
  }
});
