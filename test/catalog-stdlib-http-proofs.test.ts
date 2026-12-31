import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const HARDENED: ReadonlyArray<readonly [string, string, string, string | null]> = [
  ["method_id", "x86_64", "linux-x86_64", null],
  ["method_id", "arm64", "linux-aarch64", null],
  ["method_id", "wasm32", "wasm32", "method_id"],
  ["method_is_safe", "wasm32", "wasm32", "method_is_safe"],
  ["status_code_parse", "wasm32", "wasm32", "status_code_parse"],
  ["status_line_code", "x86_64", "linux-x86_64", null],
  ["status_line_code", "arm64", "linux-aarch64", null],
  ["status_line_code", "wasm32", "wasm32", "status_line_code"],
  ["version_parse", "wasm32", "wasm32", "version_parse"],
  ["req_line_method", "arm64", "linux-aarch64", null],
  ["eoh_scan", "arm64", "linux-aarch64", null],
  ["eoh_scan", "wasm32", "wasm32", "eoh_scan"],
  ["header_colon", "arm64", "linux-aarch64", null],
  ["header_colon", "wasm32", "wasm32", "header_colon"],
  ["find_crlf", "wasm32", "wasm32", "find_crlf"],
  ["skip_ows", "wasm32", "wasm32", "skip_ows"],
  ["token_len", "wasm32", "wasm32", "token_len"],
  ["etag_valid", "wasm32", "wasm32", "etag_valid"],
  ["request_target_len", "wasm32", "wasm32", "request_target_len"],
  ["header_val_valid", "wasm32", "wasm32", "header_val_valid"],
];

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("http-full-proofs: all 14 hardened catalog/http bundles validate in v3 layout and pass qualifyCatalog", () => {
  for (const name of new Set(HARDENED.map(([b]) => b))) {
    const dir = join("catalog", "http", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${dir} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `qualifyCatalog failed: ${JSON.stringify(qual)}`);
  assert.equal(qual.unqualified, 0);
});

test("http-full-proofs: all 20 hardened catalog/http obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }

  for (const [bundle, arch, target, funcName] of HARDENED) {
    const dir = join("catalog", "http", `${bundle}@0.0.0`, arch);
    const args = [
      "src/cli.ts",
      "prove",
      "--target",
      target,
      "--dir",
      dir,
      "--solver",
      "z3",
      "--timeout-ms",
      "60000",
      "--rlimit",
      "100000000",
      "--json",
    ];
    if (funcName !== null) args.push("--func", funcName);
    const out = JSON.parse(execFileSync("node", args, { encoding: "utf8" }));
    assert.equal(out.verdict, "PROVED", `http/${bundle}/${arch} expected PROVED, got ${out.verdict}`);
  }
});
