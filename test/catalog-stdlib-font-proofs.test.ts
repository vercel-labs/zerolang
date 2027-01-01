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
const FONT_DIR = join(ROOT, "catalog", "font");

const NEW_PROOFS: ReadonlyArray<{ name: string; arch: "arm64" | "wasm32" }> = [
  { name: "uax14_break_class", arch: "wasm32" },
  { name: "hmtx_lookup", arch: "arm64" },
  { name: "hmtx_lookup", arch: "wasm32" },
  { name: "loca_glyph_span", arch: "wasm32" },
  { name: "glyf_header_parse", arch: "arm64" },
  { name: "glyf_header_parse", arch: "wasm32" },
  { name: "cff_t2_num_decode", arch: "wasm32" },
];

test("Stdlib Area (font-proofs): all catalog/font bundles validate and verify across x86_64, arm64, wasm32", () => {
  const entries = readdirSync(FONT_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.ok(entries.length >= 28, `expected at least 28 catalog/font bundles, got ${entries.length}`);

  for (const entry of entries) {
    const dir = join(FONT_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(FONT_DIR);
  assert.equal(qual.unqualified, 0, "all 28 catalog/font bundles must qualify cleanly");
});

test("Stdlib Area (font-proofs): native buffer specs guard load_u8 on short spans via spec-eval", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-font-se-"));
  try {
    const z20 = "00".repeat(20);
    const suites: Record<string, object> = {
      hmtx_lookup: {
        cases: [
          { id: "short_0", inputs: { buf_hex: "", len: 0, nhm: 0, gid: 0 }, expected: { packed: "0xffffffffffffffff" } },
          { id: "short_2", inputs: { buf_hex: "0102", len: 2, nhm: 1, gid: 0 }, expected: { packed: "0xffffffffffffffff" } },
          { id: "valid_gid0", inputs: { buf_hex: "01020304", len: 4, nhm: 1, gid: 0 }, expected: { packed: (0x0102 << 16) | 0x0304 } },
        ],
      },
      glyf_header_parse: {
        cases: [
          { id: "short_0", inputs: { out_hex: z20, buf_hex: "", len: 0 }, expected: { contours: "0xffffffffffff7fff" } },
          { id: "short_9", inputs: { out_hex: z20, buf_hex: "000100000000000100", len: 9 }, expected: { contours: "0xffffffffffff7fff" } },
        ],
      },
    };
    for (const [name, suite] of Object.entries(suites)) {
      const dir = join(FONT_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cp = join(tmp, `${name}-contract.json`);
      const sp = join(tmp, `${name}-cases.json`);
      writeFileSync(cp, JSON.stringify(m.arches.arm64.contract, null, 2));
      writeFileSync(sp, JSON.stringify(suite, null, 2));
      const r = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "spec-eval",
            "--spec",
            join(dir, "arm64", "spec.json"),
            "--contract",
            cp,
            "--target",
            "linux-aarch64",
            "--cases",
            sp,
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      );
      assert.equal(r.ok, true, `${name}/arm64 spec-eval failed`);
      assert.equal(r.failed, 0, `${name}/arm64 spec-eval had failures`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (font-proofs): all 7 new obligations prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-font-z3-"));
  try {
    for (const { name, arch } of NEW_PROOFS) {
      const dir = join(FONT_DIR, `${name}@0.0.0`);
      if (arch === "wasm32") {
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
      } else {
        const outA = JSON.parse(
          execFileSync(
            "node",
            ["src/cli.ts", "prove", "--target", "linux-aarch64", "--dir", join(dir, "arm64"), "--solver", "z3", "--json"],
            { cwd: ROOT, encoding: "utf8" },
          ),
        );
        assert.equal(outA.verdict, "PROVED", `${name}/arm64 expected PROVED`);
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
