import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "nanoid");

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

test("Stdlib Area (nanoid-full-proofs): nanoid/is_valid_default@0.0.0 seals and validates", () => {
  const res = validateBundleDir(join(AREA_DIR, "is_valid_default@0.0.0"));
  assert.equal(res.ok, true, `nanoid/is_valid_default: ${res.errors.join("; ")}`);
});

test("Stdlib Area (nanoid-full-proofs): nanoid/is_valid_default proves live across all 3 arches under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const [arch, target] of [["x86_64", "linux-x86_64"], ["arm64", "linux-aarch64"]] as const) {
    const dir = join(AREA_DIR, "is_valid_default@0.0.0", arch);
    const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--json"]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, `nanoid/is_valid_default/${arch} prove failed`);
    assert.equal(receipt.verdict, "PROVED", `nanoid/is_valid_default/${arch} verdict=${receipt.verdict}`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-nanoid-z3-"));
  try {
    const dir = join(AREA_DIR, "is_valid_default@0.0.0");
    const wasmPath = join(tmp, "is_valid_default.wasm");
    const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
    if (!parsed.ok) assert.fail("parseHexInput failed for nanoid/is_valid_default/wasm32");
    writeFileSync(wasmPath, Buffer.from(parsed.bytes));
    const out = runZero([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "is_valid_default",
      "--spec", join(dir, "wasm32", "spec.json"),
      "--hints", join(dir, "wasm32", "proof.json"),
      "--solver", "z3", "--rlimit", "100000000", "--json",
    ]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, "nanoid/is_valid_default/wasm32 prove failed");
    assert.equal(receipt.verdict, "PROVED", `nanoid/is_valid_default/wasm32 verdict=${receipt.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
