import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const ROUTINES = [
  "gzip_stored_encode",
  "lz77_copy_backref",
  "zlib_stored_encode",
] as const;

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

test("Stdlib Area (compress-full-proofs): all 3 hardened catalog/compress bundles seal and validate", () => {
  for (const name of ROUTINES) {
    const dir = join(ROOT, "catalog", "compress", `${name}@0.0.0`);
    const res = validateBundleDir(dir);
    assert.equal(res.ok, true, `compress/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (compress-full-proofs): all 3 final x86_64 catalog/compress/ obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-cmp-z3-"));
  try {
    for (const name of ROUTINES) {
      const dir = join(ROOT, "catalog", "compress", `${name}@0.0.0`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { contract: unknown }>;
      };
      const cPath = join(tmp, `${name}_x86_64.contract.json`);
      writeFileSync(cPath, JSON.stringify(manifest.arches.x86_64?.contract ?? {}, null, 2));
      const out = runZero([
        "prove",
        "--target", "linux-x86_64",
        "--hex", join(dir, "x86_64", "code.hex"),
        "--contract", cPath,
        "--spec", join(dir, "x86_64", "spec.json"),
        "--hints", join(dir, "x86_64", "proof.json"),
        "--solver", "z3",
        "--rlimit", "100000000",
        "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `compress/${name}/x86_64 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `compress/${name}/x86_64 verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
