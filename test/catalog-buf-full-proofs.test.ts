import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const BUF_DIR = join(ROOT, "catalog", "buf");

const ROUTINES = [
  "deque_u64_pop_front",
  "deque_u64_push_back",
  "deque_u64_push_front",
] as const;

test("all 9 touched catalog/buf bundles validate, verify live, and qualify cleanly", () => {
  for (const name of ROUTINES) {
    const base = join(BUF_DIR, `${name}@0.0.0`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(base, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${name}/${arch} had failing cases`);
    }
  }
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, "xplat-qualify failed");
});

test("all 3 final catalog/buf arm64 obligations prove live under CI --rlimit 100000000", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }

  for (const name of ROUTINES) {
    const dir = join(BUF_DIR, `${name}@0.0.0`, "arm64");
    const out = JSON.parse(
      execFileSync(
        "node",
        [
          "src/cli.ts",
          "prove",
          "--target",
          "linux-aarch64",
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
      ),
    );
    assert.equal(out.verdict, "PROVED", `${name}/arm64 expected PROVED`);
  }
});
