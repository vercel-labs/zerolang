import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const FULL_3ARCH_CAPTION = [
  "ass_time_parse",
  "srt_time_format",
  "srt_time_parse",
  "vtt_time_format",
  "vtt_time_parse",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("caption-proofs: all 6 updated catalog/caption bundles validate in v3 layout and pass qualifyCatalog", () => {
  for (const name of FULL_3ARCH_CAPTION) {
    const dir = join("catalog", "caption", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    assert.equal(existsSync(join(dir, "spec.json")), true, `${dir}/spec.json missing`);
    assert.equal(existsSync(join(dir, "wasm32", "spec.json")), true, `${dir}/wasm32/spec.json missing`);
  }
  const cueDir = join("catalog", "caption", "cue_timing_parse@0.0.0");
  const vCue = validateBundleDir(cueDir);
  assert.equal(vCue.ok, true, `${cueDir} failed validateBundleDir: ${JSON.stringify(vCue.errors)}`);
  assert.equal(existsSync(join(cueDir, "x86_64", "spec.json")), true);
  assert.equal(existsSync(join(cueDir, "wasm32", "spec.json")), true);

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("caption-proofs: all 17 catalog/caption arch obligations across the 6 timestamp/cue routines prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  let proved = 0;
  for (const name of FULL_3ARCH_CAPTION) {
    const dir = join("catalog", "caption", `${name}@0.0.0`);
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
      assert.equal(out.verdict, "PROVED", `caption/${name}/${arch} expected PROVED, got ${out.verdict}`);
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
    assert.equal(wOut.verdict, "PROVED", `caption/${name}/wasm32 expected PROVED, got ${wOut.verdict}`);
    proved++;
  }

  // cue_timing_parse x86_64 + wasm32
  {
    const dir = join("catalog", "caption", "cue_timing_parse@0.0.0");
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
    assert.equal(xOut.verdict, "PROVED", `caption/cue_timing_parse/x86_64 expected PROVED, got ${xOut.verdict}`);
    proved++;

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
          "cue_timing_parse",
          "--solver",
          "z3",
          "--timeout-ms",
          "60000",
          "--json",
        ],
        { encoding: "utf8" },
      ),
    );
    assert.equal(wOut.verdict, "PROVED", `caption/cue_timing_parse/wasm32 expected PROVED, got ${wOut.verdict}`);
    proved++;
  }

  assert.equal(proved, 17);
});
