import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "der");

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

test("Stdlib Area (der-full-proofs): der/len_write@0.0.0 seals and validates", () => {
  const res = validateBundleDir(join(AREA_DIR, "len_write@0.0.0"));
  assert.equal(res.ok, true, `der/len_write: ${res.errors.join("; ")}`);
});

test("Stdlib Area (der-full-proofs): der/len_write proves live across all 3 arches under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const [arch, target] of [["x86_64", "linux-x86_64"], ["arm64", "linux-aarch64"]] as const) {
    const dir = join(AREA_DIR, "len_write@0.0.0", arch);
    const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--json"]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, `der/len_write/${arch} prove failed`);
    assert.equal(receipt.verdict, "PROVED", `der/len_write/${arch} verdict=${receipt.verdict}`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-der-z3-"));
  try {
    const dir = join(AREA_DIR, "len_write@0.0.0");
    const wasmPath = join(tmp, "len_write.wasm");
    const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
    if (!parsed.ok) assert.fail("parseHexInput failed for der/len_write/wasm32");
    writeFileSync(wasmPath, Buffer.from(parsed.bytes));
    const out = runZero([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "len_write",
      "--spec", join(dir, "wasm32", "spec.json"),
      "--solver", "z3", "--rlimit", "100000000", "--json",
    ]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, "der/len_write/wasm32 prove failed");
    assert.equal(receipt.verdict, "PROVED", `der/len_write/wasm32 verdict=${receipt.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
