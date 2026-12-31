import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const BUNDLES = [
  "leb128_is_last",
  "leb128_u32_decode",
  "leb128_u32_encode",
  "leb128_u32_peek_len",
  "quic_varint_len",
  "quic_varint_peek_len",
  "sleb128_i32_len",
  "sleb128_i64_len",
  "u32_leb128_len",
  "u64_leb128_len",
  "zigzag_decode_u32",
  "zigzag_decode_u64",
  "zigzag_encode_i32",
  "zigzag_encode_i64",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("varint-final-proofs: all 14 catalog/varint bundles validate in v3 layout with 42/42 specs and pass qualifyCatalog", () => {
  for (const name of BUNDLES) {
    const dir = join("catalog", "varint", `${name}@0.0.0`);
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

test("varint-final-proofs: leb128_is_last proves live across all 3 archs when Z3 is available", (t) => {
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

  for (const [arch, target] of targets) {
    const dir = join("catalog", "varint", "leb128_is_last@0.0.0", arch);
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
    if (target === "wasm32") args.push("--func", "leb128_is_last");
    const out = JSON.parse(execFileSync("node", args, { encoding: "utf8" }));
    assert.equal(out.verdict, "PROVED", `varint/leb128_is_last/${arch} expected PROVED, got ${out.verdict}`);
  }
});
