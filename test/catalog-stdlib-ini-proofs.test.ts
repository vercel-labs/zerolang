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
  { bundle: "dotenv_export_off", arch: "wasm32", target: "wasm32", func: "dotenv_export_off" },
  { bundle: "inline_comment_off", arch: "wasm32", target: "wasm32", func: "inline_comment_off" },
  { bundle: "is_comment_or_blank", arch: "wasm32", target: "wasm32", func: "is_comment_or_blank" },
  { bundle: "key_valid", arch: "wasm32", target: "wasm32", func: "key_valid" },
  { bundle: "kv_sep_off", arch: "wasm32", target: "wasm32", func: "kv_sep_off" },
  { bundle: "line_kind", arch: "wasm32", target: "wasm32", func: "line_kind" },
  { bundle: "quoted_val_end", arch: "wasm32", target: "wasm32", func: "quoted_val_end" },
  { bundle: "section_end_off", arch: "wasm32", target: "wasm32", func: "section_end_off" },
  { bundle: "trim_rws_len", arch: "wasm32", target: "wasm32", func: "trim_rws_len" },
  { bundle: "unescape_dquote", arch: "x86_64", target: "linux-x86_64" },
  { bundle: "unescape_dquote", arch: "arm64", target: "linux-aarch64" },
  { bundle: "unescape_dquote", arch: "wasm32", target: "wasm32", func: "unescape_dquote" },
];

describe("catalog/ini full Z3 proofs (0 safety-only across catalog/ini/)", () => {
  it("burns down all 12 remaining safety-only catalog/ini/ obligations to 0 safety-only", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const iniSafety = scan.safetyOnlyIds.filter((id) => id.startsWith("ini/"));
    assert.deepEqual(iniSafety, [], `expected 0 safety-only obligations in catalog/ini/, got: ${iniSafety.join(", ")}`);
  });

  it("proves all 12 hardened catalog/ini/ obligations cold with Z3 under CI rlimit", (t) => {
    if (!hasZ3()) {
      if (process.env["ZERO_REQUIRE_Z3"] === "1") {
        assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
      }
      t.skip("z3 not available on PATH");
      return;
    }
    for (const { bundle, arch, target, func } of HARDENED) {
      const dir = join(ROOT, "catalog", "ini", `${bundle}@0.0.0`, arch);
      const args = ["prove", "--target", target, "--dir", dir, "--solver", "z3", "--no-cache", "--timeout-ms", "60000", "--rlimit", "100000000", "--json"];
      if (func) args.push("--func", func);
      const raw = runZero(args);
      const receipt = JSON.parse(raw) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `ini/${bundle}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `ini/${bundle}/${arch} verdict=${receipt.verdict}`);
    }
  });
});
