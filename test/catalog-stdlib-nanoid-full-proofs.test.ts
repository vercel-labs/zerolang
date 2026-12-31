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

const BUNDLES = [
  { dir: "is_valid_default@0.0.0", func: "is_valid_default" },
  { dir: "is_valid_str@0.0.0", func: "is_valid_str" },
  { dir: "encode_url_bytes@0.0.0", func: "encode_url_bytes" },
] as const;

test("Stdlib Area (nanoid-full-proofs): hardened nanoid bundles seal and validate", () => {
  for (const b of BUNDLES) {
    const res = validateBundleDir(join(AREA_DIR, b.dir));
    assert.equal(res.ok, true, `nanoid/${b.dir}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (nanoid-full-proofs): hardened nanoid bundles prove live across all 3 arches under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const b of BUNDLES) {
    for (const [arch, target] of [["x86_64", "linux-x86_64"], ["arm64", "linux-aarch64"]] as const) {
      const dir = join(AREA_DIR, b.dir, arch);
      const out = runZero([
        "prove", "--target", target, "--dir", dir,
        "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `nanoid/${b.dir}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `nanoid/${b.dir}/${arch} verdict=${receipt.verdict}`);
    }

    const tmp = mkdtempSync(join(tmpdir(), "zl-nanoid-z3-"));
    try {
      const dir = join(AREA_DIR, b.dir);
      const wasmPath = join(tmp, `${b.func}.wasm`);
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      if (!parsed.ok) assert.fail(`parseHexInput failed for nanoid/${b.dir}/wasm32`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const out = runZero([
        "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", b.func,
        "--spec", join(dir, "wasm32", "spec.json"),
        "--hints", join(dir, "wasm32", "proof.json"),
        "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `nanoid/${b.dir}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `nanoid/${b.dir}/wasm32 verdict=${receipt.verdict}`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});
