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
const WASMHDR_DIR = join(ROOT, "catalog", "wasmhdr");

test("Stdlib Area (wasmhdr-proofs): all 6 bundles validate and verify across x86_64, arm64, wasm32", () => {
  const entries = readdirSync(WASMHDR_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 6, "expected 6 catalog/wasmhdr bundles");

  for (const entry of entries) {
    const dir = join(WASMHDR_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(WASMHDR_DIR);
  assert.equal(qual.unqualified, 0, "all 6 catalog/wasmhdr bundles must qualify cleanly");
});

test("Stdlib Area (wasmhdr-proofs): has_magic and is_version_1 specs guard load_u8 on short spans via spec-eval", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-wh-se-"));
  try {
    for (const name of ["has_magic", "is_version_1"] as const) {
      const dir = join(WASMHDR_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cp = join(tmp, `${name}-contract.json`);
      const sp = join(tmp, `${name}-cases.json`);
      writeFileSync(cp, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(
        sp,
        JSON.stringify(
          {
            cases: [
              { id: "len_0", inputs: { buf_hex: "", len: 0 }, expected: { result: 0 } },
              { id: "len_4_magic", inputs: { buf_hex: "0061736d", len: 4 }, expected: { result: 0 } },
              { id: "len_7", inputs: { buf_hex: "0061736d010000", len: 7 }, expected: { result: 0 } },
              { id: "valid_v1", inputs: { buf_hex: "0061736d01000000", len: 8 }, expected: { result: 1 } },
            ],
          },
          null,
          2,
        ),
      );
      const r = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "spec-eval",
            "--spec",
            join(dir, "spec.json"),
            "--contract",
            cp,
            "--target",
            "linux-x86_64",
            "--cases",
            sp,
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(r.ok, true, `${name} spec-eval failed`);
      assert.equal(r.failed, 0, `${name} spec-eval had failures`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (wasmhdr-proofs): has_magic and is_version_1 prove live across all 3 arches when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-wh-z3-"));
  try {
    for (const name of ["has_magic", "is_version_1"] as const) {
      const dir = join(WASMHDR_DIR, `${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync(
            "node",
            ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"],
            { cwd: ROOT, encoding: "utf8" },
          ),
        );
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wp = join(tmp, `${name}.wasm`);
      writeFileSync(wp, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            "wasm32",
            "--wasm",
            wp,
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
