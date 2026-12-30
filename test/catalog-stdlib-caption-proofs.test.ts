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
const CAP_DIR = join(ROOT, "catalog", "caption");

test("Stdlib Area (caption-proofs): all 7 bundles validate and verify across x86_64, arm64, wasm32", () => {
  const entries = readdirSync(CAP_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 7, "expected 7 catalog/caption bundles");

  for (const entry of entries) {
    const dir = join(CAP_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(CAP_DIR);
  assert.equal(qual.unqualified, 0, "all 7 catalog/caption bundles must qualify cleanly");
});

test("Stdlib Area (caption-proofs): srt_time_format and vtt_time_format wasm32 prove live with frame_outside + exact 12-byte post proofs when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-cap-z3-"));
  try {
    for (const name of ["srt_time_format", "vtt_time_format"]) {
      const dir = join(CAP_DIR, `${name}@0.0.0`);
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
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
