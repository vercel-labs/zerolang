import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "color");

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

const PROVED_X64_ROUTINES = [
  "lut1d_u8_apply",
  "lut1d_u8_to_u16_apply",
  "u16_to_u8_round",
] as const;

test("Stdlib Area (color-loops-proofs): all 3 proved color loop bundles seal and validate", () => {
  for (const name of PROVED_X64_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `color/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (color-loops-proofs): all 3 bit-exact x86_64 color loops prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const name of PROVED_X64_ROUTINES) {
    const dir = join(AREA_DIR, `${name}@0.0.0`, "x86_64");
    const out = runZero(["prove", "--target", "linux-x86_64", "--dir", dir, "--solver", "z3", "--json"]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, `color/${name}/x86_64 prove failed`);
    assert.equal(receipt.verdict, "PROVED", `color/${name}/x86_64 verdict=${receipt.verdict}`);
  }
});
