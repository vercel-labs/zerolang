import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const FULL_3ARCH_RIFF = [
  "aiff_comm_parse",
  "chunk_find",
] as const;

const NATIVE_2ARCH_RIFF = [
  "wav_fmt_parse",
  "wav_hdr_write",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("riff-proofs: all 5 updated catalog/riff bundles validate in v3 layout and pass qualifyCatalog", () => {
  for (const name of [...FULL_3ARCH_RIFF, ...NATIVE_2ARCH_RIFF, "chunk_write"]) {
    const dir = join("catalog", "riff", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
  }
  for (const name of FULL_3ARCH_RIFF) {
    const dir = join("catalog", "riff", `${name}@0.0.0`);
    assert.equal(
      existsSync(join(dir, "spec.json")) ||
        (existsSync(join(dir, "x86_64", "spec.json")) && existsSync(join(dir, "arm64", "spec.json"))),
      true,
      `${dir} native spec missing`,
    );
    assert.equal(existsSync(join(dir, "wasm32", "spec.json")), true, `${dir}/wasm32/spec.json missing`);
  }
  for (const name of NATIVE_2ARCH_RIFF) {
    const dir = join("catalog", "riff", `${name}@0.0.0`);
    assert.equal(existsSync(join(dir, "spec.json")), true, `${dir}/spec.json missing`);
  }
  assert.equal(existsSync(join("catalog", "riff", "chunk_write@0.0.0", "x86_64", "spec.json")), true);

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("riff-proofs: all 11 catalog/riff arch obligations across the 5 routines prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  let proved = 0;
  for (const name of [...FULL_3ARCH_RIFF, ...NATIVE_2ARCH_RIFF]) {
    const dir = join("catalog", "riff", `${name}@0.0.0`);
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
      assert.equal(out.verdict, "PROVED", `riff/${name}/${arch} expected PROVED, got ${out.verdict}`);
      proved++;
    }
  }

  for (const name of FULL_3ARCH_RIFF) {
    const dir = join("catalog", "riff", `${name}@0.0.0`);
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
    assert.equal(wOut.verdict, "PROVED", `riff/${name}/wasm32 expected PROVED, got ${wOut.verdict}`);
    proved++;
  }

  // chunk_write x86_64 (full forall_u64 payload copy + header + odd pad + frame_outside)
  {
    const dir = join("catalog", "riff", "chunk_write@0.0.0");
    const xOut = JSON.parse(
      execFileSync(
        "node",
        [
          "src/cli.ts",
          "prove",
          "--target",
          "linux-x86_64",
          "--dir",
          join(dir, "x86_64"),
          "--solver",
          "z3",
          "--timeout-ms",
          "60000",
          "--json",
        ],
        { encoding: "utf8" },
      ),
    );
    assert.equal(xOut.verdict, "PROVED", `riff/chunk_write/x86_64 expected PROVED, got ${xOut.verdict}`);
    proved++;
  }

  assert.equal(proved, 11);
});
