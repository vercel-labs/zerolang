import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { describe, it } from "node:test";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");
const ZERO_BIN = process.env["ZERO_BIN"] ?? "";

function runZero(args: readonly string[]): string {
  if (ZERO_BIN.length > 0) {
    return execFileSync(ZERO_BIN, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync(process.execPath, [CLI, ...args], { cwd: ROOT, encoding: "utf8" });
}

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const HARDENED: ReadonlyArray<{ bundle: string; arch: "x86_64" | "arm64" | "wasm32"; target: string; func?: string }> = [
  { bundle: "bare_key_valid", arch: "wasm32", target: "wasm32", func: "bare_key_valid" },
  { bundle: "basic_str_end", arch: "wasm32", target: "wasm32", func: "basic_str_end" },
  { bundle: "classify_line", arch: "wasm32", target: "wasm32", func: "classify_line" },
  { bundle: "dotted_bare_key_valid", arch: "wasm32", target: "wasm32", func: "dotted_bare_key_valid" },
  { bundle: "int_bin_valid", arch: "wasm32", target: "wasm32", func: "int_bin_valid" },
  { bundle: "int_dec_valid", arch: "wasm32", target: "wasm32", func: "int_dec_valid" },
  { bundle: "int_hex_valid", arch: "wasm32", target: "wasm32", func: "int_hex_valid" },
  { bundle: "int_oct_valid", arch: "wasm32", target: "wasm32", func: "int_oct_valid" },
  { bundle: "literal_str_end", arch: "wasm32", target: "wasm32", func: "literal_str_end" },
  { bundle: "local_time_valid", arch: "x86_64", target: "linux-x86_64" },
  { bundle: "local_time_valid", arch: "arm64", target: "linux-aarch64" },
  { bundle: "local_time_valid", arch: "wasm32", target: "wasm32", func: "local_time_valid" },
  { bundle: "skip_ws_comment", arch: "wasm32", target: "wasm32", func: "skip_ws_comment" },
];

describe("catalog/toml full Z3 proofs (0 safety-only across catalog/toml/)", () => {
  it("burns down all 13 remaining safety-only catalog/toml/ obligations to 0 safety-only", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const tomlSafety = scan.safetyOnlyIds.filter((id) => id.startsWith("toml/"));
    assert.deepEqual(tomlSafety, [], `expected 0 safety-only obligations in catalog/toml/, got: ${tomlSafety.join(", ")}`);
  });

  it("proves all 13 hardened catalog/toml/ obligations cold with Z3 under CI rlimit", (t) => {
    if (!hasZ3()) {
      if (process.env["ZERO_REQUIRE_Z3"] === "1") {
        assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
      }
      t.skip("z3 not available on PATH");
      return;
    }
    for (const { bundle, arch, target, func } of HARDENED) {
      const dir = join(ROOT, "catalog", "toml", `${bundle}@0.0.0`, arch);
      const args = ["prove", "--target", target, "--dir", dir, "--solver", "z3", "--no-cache", "--timeout-ms", "60000", "--rlimit", "100000000", "--json"];
      if (func) args.push("--func", func);
      const raw = runZero(args);
      const receipt = JSON.parse(raw) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `toml/${bundle}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `toml/${bundle}/${arch} verdict=${receipt.verdict}`);
    }
  });
});
