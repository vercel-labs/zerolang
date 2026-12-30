import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const SQLITE_DIR = join(ROOT, "catalog", "sqlite");

test("Stdlib Area (sqlite-proofs): all 18 bundles validate and verify across x86_64, arm64, wasm32 with sealed specs", () => {
  const entries = readdirSync(SQLITE_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 18, "expected 18 catalog/sqlite bundles");

  for (const entry of entries) {
    const dir = join(SQLITE_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(SQLITE_DIR);
  assert.equal(qual.unqualified, 0, "all 18 catalog/sqlite bundles must qualify cleanly");
});

test("Stdlib Area (sqlite-proofs): native buffer specs evaluate cleanly under spec-eval on short spans and edge cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-sqlite-speceval-"));
  try {
    const bufRoutines: Array<[string, string, string, number, number | string]> = [
      ["has_magic", "buf", "valid", 99, 0],
      ["hdr_is_wal_mode", "buf", "mode", 99, "0xffffffffffffffff"],
      ["hdr_page_count", "buf", "pages", 99, "0xffffffffffffffff"],
      ["hdr_schema_version", "buf", "fmt", 99, "0xffffffffffffffff"],
      ["page_size_from_hdr", "buf", "ps", 99, "0xffffffffffffffff"],
      ["hdr_usable_size", "buf", "usable", 99, "0xffffffffffffffff"],
      ["wal_hdr_valid", "buf", "endian_kind", 31, 0],
      ["btree_right_child", "page", "child_pgno", 11, "0xffffffffffffffff"],
      ["btree_cell_count", "page", "count", 7, "0xffffffffffffffff"],
      ["varint_decode_u64", "buf", "val", 0, 0],
    ];
    for (const [name, ptrName, retName, shortLen, exp] of bufRoutines) {
      const dir = join(SQLITE_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cPath = join(tmp, `${name}.contract.json`);
      const casesPath = join(tmp, `${name}.cases.json`);
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(
        casesPath,
        JSON.stringify({
          cases: [
            { name: "empty_0b", inputs: { [`${ptrName}_hex`]: "", len: 0 }, expected: { [retName]: exp } },
            { name: "short", inputs: { [`${ptrName}_hex`]: "00".repeat(shortLen), len: shortLen }, expected: { [retName]: exp } },
          ],
        }),
      );
      const ev = JSON.parse(
        execFileSync(
          "node",
          ["src/cli.ts", "spec-eval", "--spec", join(dir, "spec.json"), "--contract", cPath, "--cases", casesPath, "--json"],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(ev.ok, true, `${name} spec-eval failed`);
      assert.equal(ev.failed, 0, `${name} spec-eval had failures`);
    }
    // btree_cell_ptr: verify empty, short (7B), and out-of-range idx all evaluate to -1 without out-of-span-load.
    {
      const dir = join(SQLITE_DIR, "btree_cell_ptr@0.0.0");
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cPath = join(tmp, "btree_cell_ptr.contract.json");
      const casesPath = join(tmp, "btree_cell_ptr.cases.json");
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(
        casesPath,
        JSON.stringify({
          cases: [
            { name: "empty_0b", inputs: { page_hex: "", len: 0, idx: 0 }, expected: { cell_off: "0xffffffffffffffff" } },
            { name: "short_7b", inputs: { page_hex: "0d000000010000", len: 7, idx: 0 }, expected: { cell_off: "0xffffffffffffffff" } },
            { name: "oob_idx", inputs: { page_hex: "0d00000001000000000c000000000000", len: 16, idx: 99 }, expected: { cell_off: "0xffffffffffffffff" } },
          ],
        }),
      );
      const ev = JSON.parse(
        execFileSync(
          "node",
          ["src/cli.ts", "spec-eval", "--spec", join(dir, "spec.json"), "--contract", cPath, "--cases", casesPath, "--json"],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(ev.ok, true, `btree_cell_ptr spec-eval failed: ${JSON.stringify(ev)}`);
      assert.equal(ev.failed, 0, `btree_cell_ptr spec-eval had failures: ${JSON.stringify(ev)}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (sqlite-proofs): all 53 sealed Z3 obligations prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-sqlite-z3-"));
  let proved = 0;
  try {
    const entries = readdirSync(SQLITE_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
    for (const entry of entries) {
      const name = entry.replace("@0.0.0", "");
      const dir = join(SQLITE_DIR, entry);
      if (existsSync(join(dir, "spec.json"))) {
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
      }
      if (existsSync(join(dir, "wasm32", "spec.json"))) {
        const hex = readFileSync(join(dir, "wasm32", "code.hex"), "utf8");
        const parsed = parseHexInput(hex);
        assert.equal(parsed.ok, true);
        const wasmPath = join(tmp, `${name}.wasm`);
        writeFileSync(wasmPath, Buffer.from(parsed.bytes));
        const hintsPath = join(dir, "wasm32", "proof.json");
        const wasmArgs = [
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
          ...(existsSync(hintsPath) ? ["--hints", hintsPath] : []),
          "--solver",
          "z3",
          "--json",
        ];
        const outW = JSON.parse(
          execFileSync("node", wasmArgs, { cwd: ROOT, encoding: "utf8" }),
        );
        assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
        proved++;
      }
    }
    assert.equal(proved, 53, "expected 53 live Z3 proofs across catalog/sqlite");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
