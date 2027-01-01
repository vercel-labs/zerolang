import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const BUNDLE_DIR = join(ROOT, "catalog", "phys", "aabb2d_overlap_mtv@0.0.0");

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

function hexToBuf(txt: string): Buffer {
  const bytes: number[] = [];
  for (const raw of txt.split("\n")) {
    const line = raw.replace(/;.*$/, "").replace(/^[0-9a-fA-F]+:/, "").trim();
    if (!line) continue;
    for (const tok of line.split(/\s+/)) bytes.push(parseInt(tok, 16));
  }
  return Buffer.from(bytes);
}

test("Stdlib Area (phys-full-proofs): hardened aabb2d_overlap_mtv bundle seals and validates", () => {
  const res = validateBundleDir(BUNDLE_DIR);
  assert.equal(res.ok, true, `phys/aabb2d_overlap_mtv: ${res.errors.join("; ")}`);
});

test("Stdlib Area (phys-full-proofs): final catalog/phys/ wasm32 obligation (aabb2d_overlap_mtv/wasm32) proves live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-phys-z3-"));
  try {
    const wasmPath = join(tmp, "aabb2d_overlap_mtv.wasm");
    writeFileSync(wasmPath, hexToBuf(readFileSync(join(BUNDLE_DIR, "wasm32", "code.hex"), "utf8")));
    const out = runZero([
      "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "aabb2d_overlap_mtv",
      "--spec", join(BUNDLE_DIR, "wasm32", "spec.json"),
      "--solver", "z3",
      "--rlimit", "100000000",
      "--json",
    ]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, "phys/aabb2d_overlap_mtv/wasm32 prove failed");
    assert.equal(receipt.verdict, "PROVED", `phys/aabb2d_overlap_mtv/wasm32 verdict=${receipt.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
