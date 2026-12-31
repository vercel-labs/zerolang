import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "font");

const ZERO_BIN = process.env.ZERO_BIN;
function runZero(args: string[]): string {
  if (ZERO_BIN) {
    return execFileSync(ZERO_BIN, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("Stdlib Area (font-kern-proofs): hardened kern_fmt0_lookup bundle seals and validates", () => {
  const res = validateBundleDir(join(AREA_DIR, "kern_fmt0_lookup@0.0.0"));
  assert.equal(res.ok, true, `font/kern_fmt0_lookup: ${res.errors.join("; ")}`);
});

test("Stdlib Area (font-kern-proofs): kern_fmt0_lookup passes spec-eval on malformed, negative/positive hit, and absent cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-font-kern-se-"));
  try {
    const dir = join(AREA_DIR, "kern_fmt0_lookup@0.0.0");
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: { x86_64: { contract: unknown } };
    };
    const cPath = join(tmp, "kern-c.json");
    const casesPath = join(tmp, "kern-cases.json");
    writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract));
    const kernHex = "0002000000000000" + "00010002ffce" + "000300040078";
    writeFileSync(casesPath, JSON.stringify({
      cases: [
        { id: "short", inputs: { buf_hex: "0001", len: 2, left_gid: 1, right_gid: 2 }, expected: { kern: "18446744073709518847" } },
        { id: "neg_hit", inputs: { buf_hex: kernHex, len: 20, left_gid: 1, right_gid: 2 }, expected: { kern: "18446744073709551566" } },
        { id: "pos_hit", inputs: { buf_hex: kernHex, len: 20, left_gid: 3, right_gid: 4 }, expected: { kern: 120 } },
        { id: "absent", inputs: { buf_hex: kernHex, len: 20, left_gid: 5, right_gid: 6 }, expected: { kern: 0 } },
      ],
    }));
    const out = runZero([
      "spec-eval",
      "--spec", join(dir, "x86_64/spec.json"),
      "--contract", cPath,
      "--target", "linux-x86_64",
      "--cases", casesPath,
      "--json",
    ]);
    const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
    assert.equal(res.ok, true, "font/kern_fmt0_lookup spec-eval failed");
    assert.equal(res.passed, res.total);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (font-kern-proofs): kern_fmt0_lookup/x86_64 proves live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const dir = join(AREA_DIR, "kern_fmt0_lookup@0.0.0", "x86_64");
  const out = runZero(["prove", "--target", "linux-x86_64", "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--json"]);
  const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
  assert.equal(receipt.ok, true, "font/kern_fmt0_lookup/x86_64 prove failed");
  assert.equal(receipt.verdict, "PROVED", `font/kern_fmt0_lookup/x86_64 verdict=${receipt.verdict}`);
});
