import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";

const ROOT = resolve(import.meta.dirname, "..");

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const HARDENED_PROOFS: ReadonlyArray<{
  routine: string;
  arch: "x86_64" | "arm64";
}> = [
  { routine: "cmap_fmt12_lookup", arch: "x86_64" },
  { routine: "cmap_fmt12_lookup", arch: "arm64" },
  { routine: "sfnt_table_find", arch: "x86_64" },
  { routine: "sfnt_table_find", arch: "arm64" },
];

describe("catalog/font final 4 safety-only burn-down live Z3 proofs", () => {
  it("proves all 4 final catalog/font obligations under CI rlimit", (t) => {
    if (!hasZ3()) {
      if (process.env.ZERO_REQUIRE_Z3 === "1") {
        assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
      }
      t.skip("z3 not available on PATH");
      return;
    }
    for (const { routine, arch } of HARDENED_PROOFS) {
      const target = arch === "x86_64" ? "linux-x86_64" : "linux-aarch64";
      const dir = join(ROOT, "catalog", "font", `${routine}@0.0.0`, arch);
      const out = execFileSync(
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
          "--rlimit",
          "100000000",
          "--timeout-ms",
          "60000",
          "--json",
        ],
        { cwd: ROOT, encoding: "utf8" },
      );
      const receipt = JSON.parse(out);
      assert.equal(receipt.verdict, "PROVED", `expected PROVED for font/${routine}/${arch}`);
    }
  });
});
