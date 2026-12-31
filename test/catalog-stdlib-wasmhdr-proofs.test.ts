import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const BUNDLES = [
  "export_kind_valid",
  "has_magic",
  "is_version_1",
  "limits_has_max",
  "section_id_valid",
  "valtype_kind",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("wasmhdr-final-proofs: all 6 catalog/wasmhdr bundles validate in v3 layout and pass qualifyCatalog", () => {
  for (const name of BUNDLES) {
    const dir = join("catalog", "wasmhdr", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const hasSpec = existsSync(join(dir, "spec.json")) || existsSync(join(dir, arch, "spec.json"));
      assert.equal(hasSpec, true, `${dir}/${arch} missing spec.json`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("wasmhdr-final-proofs: all 18 catalog/wasmhdr obligations (6 bundles x 3 archs) prove live with Z3", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  const targets: ReadonlyArray<readonly [string, string]> = [
    ["x86_64", "linux-x86_64"],
    ["arm64", "linux-aarch64"],
    ["wasm32", "wasm32"],
  ];

  for (const name of BUNDLES) {
    for (const [arch, target] of targets) {
      const dir = join("catalog", "wasmhdr", `${name}@0.0.0`, arch);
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
        "--json",
      ];
      if (target === "wasm32") args.push("--func", name);
      const out = JSON.parse(execFileSync("node", args, { encoding: "utf8" }));
      assert.equal(out.verdict, "PROVED", `wasmhdr/${name}/${arch} expected PROVED, got ${out.verdict}`);
    }
  }
});
