import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const SF_DIR = join(ROOT, "catalog", "snowflake");

test("Stdlib Area (snowflake-proofs): all 6 bundles validate and verify across x86_64, arm64, wasm32 with sealed specs", () => {
  const entries = readdirSync(SF_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 6, "expected 6 catalog/snowflake bundles");

  for (const entry of entries) {
    const dir = join(SF_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(SF_DIR);
  assert.equal(qual.unqualified, 0, "all 6 catalog/snowflake bundles must qualify cleanly");
});

test("Stdlib Area (snowflake-proofs): all 6 routines (18/18 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-sf-z3-"));
  let proved = 0;
  try {
    const entries = readdirSync(SF_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
    for (const entry of entries) {
      const name = entry.replace("@0.0.0", "");
      const dir = join(SF_DIR, entry);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync("node", ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"], {
            cwd: ROOT,
            encoding: "utf8",
          }),
        );
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
        proved++;
      }
      const hex = readFileSync(join(dir, "wasm32", "code.hex"), "utf8");
      const parsed = parseHexInput(hex);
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
            "--solver",
            "z3",
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
      proved++;
    }
    assert.equal(proved, 18, "expected 18/18 live Z3 proofs across catalog/snowflake");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
