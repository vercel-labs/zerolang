import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");
const PHYS_DIR = join(ROOT, "catalog", "phys");

function runZero(args: readonly string[]): string {
  const bin = process.env.ZERO_BIN;
  if (bin && bin.length > 0) {
    return execFileSync(bin, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

test("Stdlib Area (phys-proofs): aabb2d_overlap_mtv seals and validates arm64 and wasm32 specs", () => {
  const dir = join(PHYS_DIR, "aabb2d_overlap_mtv@0.0.0");
  const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
  for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
    const val = validateBundleDir(join(dir, arch));
    assert.equal(val.ok, true, `aabb2d_overlap_mtv/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
  }
  assert.ok(m.arches.arm64.files["arm64/spec.json"], "aabb2d_overlap_mtv/arm64 missing sealed arm64/spec.json");
  assert.ok(m.arches.wasm32.files["wasm32/spec.json"], "aabb2d_overlap_mtv/wasm32 missing sealed wasm32/spec.json");
});

test("Stdlib Area (phys-proofs): aabb2d_overlap_mtv/{arm64,wasm32} prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch (err) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") throw err;
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-phys-z3-"));
  try {
    const dir = join(PHYS_DIR, "aabb2d_overlap_mtv@0.0.0");
    const outA = JSON.parse(
      runZero(["prove", "--target", "linux-aarch64", "--dir", join(dir, "arm64"), "--solver", "z3", "--json"]),
    );
    assert.equal(outA.verdict, "PROVED", "aabb2d_overlap_mtv/arm64 expected PROVED");

    const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    const wp = join(tmp, "aabb2d_overlap_mtv.wasm");
    writeFileSync(wp, Buffer.from(parsed.bytes));
    const outW = JSON.parse(
      runZero([
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wp,
        "--func",
        "aabb2d_overlap_mtv",
        "--spec",
        join(dir, "wasm32", "spec.json"),
        "--solver",
        "z3",
        "--json",
      ]),
    );
    assert.equal(outW.verdict, "PROVED", "aabb2d_overlap_mtv/wasm32 expected PROVED");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
