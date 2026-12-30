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
const CODEC_DIR = join(ROOT, "catalog", "codec");

const STRAIGHT_LINE_PROVED = [
  "b32_decode_char",
  "b32_encode_char",
  "hex_nibble",
  "hex_nibble_decode",
  "hex_nibble_encode",
  "leb128_u32_len",
  "qp_encode_byte",
  "url_is_unreserved",
  "url_percent_encode_byte",
  "utf8_lead_len",
  "zigzag_decode_u32",
  "zigzag_decode_u64",
  "zigzag_encode_i32",
  "zigzag_encode_i64",
] as const;

test("Stdlib Area 14 (codec-proofs): all 37 bundles validate and verify across x86_64, arm64, wasm32 with sealed specs", () => {
  const entries = readdirSync(CODEC_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 37, "expected 37 catalog/codec bundles");

  for (const entry of entries) {
    const dir = join(CODEC_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(CODEC_DIR);
  assert.equal(qual.unqualified, 0, "all 37 catalog/codec bundles must qualify cleanly");
});

test("Stdlib Area 14 (codec-proofs): all 14 straight-line routines (42/42 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-codec-z3-"));
  let proved = 0;
  try {
    for (const name of STRAIGHT_LINE_PROVED) {
      const dir = join(CODEC_DIR, `${name}@0.0.0`);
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
    assert.equal(proved, 42, "expected 42/42 live Z3 proofs across catalog/codec");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
