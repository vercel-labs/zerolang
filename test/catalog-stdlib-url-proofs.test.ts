import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "url");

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

test("Stdlib Area (url-proofs): userinfo_end_off seals and validates", () => {
  const res = validateBundleDir(join(AREA_DIR, "userinfo_end_off@0.0.0"));
  assert.equal(res.ok, true, `url/userinfo_end_off: ${res.errors.join("; ")}`);
});

test("Stdlib Area (url-proofs): userinfo_end_off/x86_64 spec passes spec-eval on edge cases", () => {
  const dir = join(AREA_DIR, "userinfo_end_off@0.0.0");
  const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
    arches: { x86_64: { contract: unknown } };
  };
  const tmp = mkdtempSync(join(tmpdir(), "zl-url-se-"));
  try {
    const cPath = join(tmp, "contract.json");
    const casesPath = join(tmp, "cases.json");
    writeFileSync(cPath, JSON.stringify(manifest.arches.x86_64.contract));
    const hex = (s: string) => Buffer.from(s, "utf8").toString("hex");
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [
          { id: "empty", inputs: { auth_hex: "", len: 0 }, expected: { at_off: "0xffffffffffffffff" } },
          { id: "simple", inputs: { auth_hex: hex("user@host"), len: 9 }, expected: { at_off: 4 } },
          { id: "multi_at_before_slash", inputs: { auth_hex: hex("a@b@c/d@e"), len: 9 }, expected: { at_off: 3 } },
          { id: "at_only_after_slash", inputs: { auth_hex: hex("no-at/a@b"), len: 9 }, expected: { at_off: "0xffffffffffffffff" } },
          { id: "at_only_after_qmark", inputs: { auth_hex: hex("host?x@y"), len: 8 }, expected: { at_off: "0xffffffffffffffff" } },
          { id: "at_only_after_hash", inputs: { auth_hex: hex("host#x@y"), len: 8 }, expected: { at_off: "0xffffffffffffffff" } },
        ],
      }),
    );
    const out = runZero([
      "spec-eval",
      "--spec", join(dir, "x86_64", "spec.json"),
      "--contract", cPath,
      "--target", "linux-x86_64",
      "--cases", casesPath,
      "--json",
    ]);
    const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
    assert.equal(res.ok, true, "url/userinfo_end_off/x86_64 spec-eval failed");
    assert.equal(res.passed, res.total);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (url-proofs): userinfo_end_off/x86_64 proves live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const dir = join(AREA_DIR, "userinfo_end_off@0.0.0", "x86_64");
  const out = runZero(["prove", "--target", "linux-x86_64", "--dir", dir, "--solver", "z3", "--json"]);
  const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
  assert.equal(receipt.ok, true, "url/userinfo_end_off/x86_64 prove failed");
  assert.equal(receipt.verdict, "PROVED", `url/userinfo_end_off/x86_64 verdict=${receipt.verdict}`);
});
