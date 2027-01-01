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
  { bundle: "count_byte", arch: "wasm32", target: "wasm32", func: "count_byte" },
  { bundle: "count_lines", arch: "wasm32", target: "wasm32", func: "count_lines" },
  { bundle: "fill_u64", arch: "wasm32", target: "wasm32", func: "fill_u64" },
  { bundle: "reverse_bytes", arch: "arm64", target: "linux-aarch64" },
  { bundle: "reverse_bytes", arch: "wasm32", target: "wasm32", func: "reverse_bytes" },
  { bundle: "rfind_byte", arch: "wasm32", target: "wasm32", func: "rfind_byte" },
  { bundle: "split_lines", arch: "x86_64", target: "linux-x86_64" },
  { bundle: "split_lines", arch: "arm64", target: "linux-aarch64" },
  { bundle: "split_lines", arch: "wasm32", target: "wasm32", func: "split_lines" },
];

describe("catalog/mem full Z3 proofs (0 safety-only across catalog/mem/)", () => {
  it("burns down all 9 remaining safety-only catalog/mem/ obligations to 0 safety-only", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const memSafety = scan.safetyOnlyIds.filter((id) => id.startsWith("mem/"));
    assert.deepEqual(memSafety, [], `expected 0 safety-only obligations in catalog/mem/, got: ${memSafety.join(", ")}`);
  });

  it("proves all 9 hardened catalog/mem/ obligations cold with Z3 under CI rlimit", (t) => {
    if (!hasZ3()) {
      if (process.env["ZERO_REQUIRE_Z3"] === "1") {
        assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
      }
      t.skip("z3 not available on PATH");
      return;
    }
    for (const { bundle, arch, target, func } of HARDENED) {
      const dir = join(ROOT, "catalog", "mem", `${bundle}@0.0.0`, arch);
      const args = ["prove", "--target", target, "--dir", dir, "--solver", "z3", "--no-cache", "--timeout-ms", "60000", "--rlimit", "100000000", "--json"];
      if (func) args.push("--func", func);
      const raw = runZero(args);
      const receipt = JSON.parse(raw) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `mem/${bundle}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `mem/${bundle}/${arch} verdict=${receipt.verdict}`);
    }
  });
});
