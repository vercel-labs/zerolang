import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const GQL_DIR = join(ROOT, "catalog", "gql");

const ROUTINES = ["block_string_end_off", "string_end_off"] as const;

test("both final catalog/gql bundles validate, verify live, and qualify cleanly", () => {
  for (const name of ROUTINES) {
    const base = join(GQL_DIR, `${name}@0.0.0`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(base, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${name}/${arch} had failing cases`);
    }
  }
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, "xplat-qualify failed");
});

test("both final catalog/gql wasm32 obligations prove live under CI --rlimit 100000000", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-gql-full-z3-"));
  try {
    for (const name of ROUTINES) {
      const dir = join(GQL_DIR, `${name}@0.0.0`);
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            "wasm32",
            "--wasm",
            wasmPath,
            "--func",
            name,
            "--spec",
            join(dir, "wasm32", "spec.json"),
            "--hints",
            join(dir, "wasm32", "proof.json"),
            "--solver",
            "z3",
            "--rlimit",
            "100000000",
            "--timeout-ms",
            "60000",
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
