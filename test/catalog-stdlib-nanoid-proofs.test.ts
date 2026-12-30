import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const NEW_3ARCH_ROUTINES = [
  "encode_url_bytes",
  "is_valid_default",
  "is_valid_str",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("nanoid-proofs: all 10 catalog/nanoid bundles have 100% 3-arch specs (30/30), validate in v3 layout, and pass qualifyCatalog", () => {
  const dirs = readdirSync(join("catalog", "nanoid")).sort();
  assert.equal(dirs.length, 10, `expected 10 catalog/nanoid bundles, got ${dirs.length}`);
  for (const entry of dirs) {
    const dir = join("catalog", "nanoid", entry);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    const hasShared = existsSync(join(dir, "spec.json"));
    assert.equal(hasShared || existsSync(join(dir, "x86_64", "spec.json")), true, `${dir} missing x86_64 spec`);
    assert.equal(hasShared || existsSync(join(dir, "arm64", "spec.json")), true, `${dir} missing arm64 spec`);
    assert.equal(hasShared || existsSync(join(dir, "wasm32", "spec.json")), true, `${dir} missing wasm32 spec`);
  }
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("nanoid-proofs: all 9 newly-added catalog/nanoid arch obligations prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  let proved = 0;
  for (const name of NEW_3ARCH_ROUTINES) {
    const dir = join("catalog", "nanoid", `${name}@0.0.0`);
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
      assert.equal(out.verdict, "PROVED", `nanoid/${name}/${arch} expected PROVED, got ${out.verdict}`);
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
    assert.equal(wOut.verdict, "PROVED", `nanoid/${name}/wasm32 expected PROVED, got ${wOut.verdict}`);
    proved++;
  }

  assert.equal(proved, 9);
});
