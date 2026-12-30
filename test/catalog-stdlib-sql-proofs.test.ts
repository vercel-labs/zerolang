import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ALL_SQL_ROUTINES = [
  "block_comment_end",
  "double_quote_end",
  "ident_valid",
  "is_block_comment_start",
  "is_ident_cont",
  "is_ident_start",
  "is_kw_from",
  "is_kw_null",
  "is_kw_select",
  "is_line_comment_start",
  "is_op_char",
  "is_punct",
  "is_quote",
  "is_ws",
  "line_comment_len",
  "op2_kind",
  "placeholder_off",
  "single_quote_end",
] as const;

const NEW_3ARCH_ROUTINES = [
  "block_comment_end",
  "double_quote_end",
  "placeholder_off",
  "single_quote_end",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("sql-proofs: all 18 catalog/sql bundles have 100% 3-arch specs (54/54), validate in v3 layout, and pass qualifyCatalog", () => {
  for (const name of ALL_SQL_ROUTINES) {
    const dir = join("catalog", "sql", `${name}@0.0.0`);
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

test("sql-proofs: all 13 newly-added catalog/sql arch obligations prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  let proved = 0;

  // 1. ident_valid/wasm32
  {
    const out = JSON.parse(
      execFileSync(
        "node",
        [
          "src/cli.ts",
          "prove",
          "--target",
          "wasm32",
          "--dir",
          join("catalog", "sql", "ident_valid@0.0.0", "wasm32"),
          "--func",
          "ident_valid",
          "--solver",
          "z3",
          "--timeout-ms",
          "60000",
          "--json",
        ],
        { encoding: "utf8" },
      ),
    );
    assert.equal(out.verdict, "PROVED", `sql/ident_valid/wasm32 expected PROVED, got ${out.verdict}`);
    proved++;
  }

  // 2. 4 full 3-arch SQL scanners (12 obligations)
  for (const name of NEW_3ARCH_ROUTINES) {
    const dir = join("catalog", "sql", `${name}@0.0.0`);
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
      assert.equal(out.verdict, "PROVED", `sql/${name}/${arch} expected PROVED, got ${out.verdict}`);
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
    assert.equal(wOut.verdict, "PROVED", `sql/${name}/wasm32 expected PROVED, got ${wOut.verdict}`);
    proved++;
  }

  assert.equal(proved, 13);
});
