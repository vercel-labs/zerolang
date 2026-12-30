import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");
const PNG_DIR = join(ROOT, "catalog", "png");

function runZero(args: readonly string[]): string {
  const bin = process.env.ZERO_BIN;
  if (bin && bin.length > 0) {
    return execFileSync(bin, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

test("Stdlib Area (png-proofs): ihdr_parse_dims seals and validates 3-arch specs", () => {
  const dir = join(PNG_DIR, "ihdr_parse_dims@0.0.0");
  const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
  for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
    const val = validateBundleDir(join(dir, arch));
    assert.equal(val.ok, true, `ihdr_parse_dims/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
  }
  assert.ok(m.arches.x86_64.files["spec.json"], "ihdr_parse_dims/x86_64 missing sealed spec.json");
  assert.ok(m.arches.arm64.files["spec.json"], "ihdr_parse_dims/arm64 missing sealed spec.json");
  assert.ok(m.arches.wasm32.files["wasm32/spec.json"], "ihdr_parse_dims/wasm32 missing sealed wasm32/spec.json");
});

test("Stdlib Area (png-proofs): ihdr_parse_dims guards loads on short spans via spec-eval", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-png-se-"));
  try {
    const dir = join(PNG_DIR, "ihdr_parse_dims@0.0.0");
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    const cp = join(tmp, "contract.json");
    const sp = join(tmp, "cases.json");
    writeFileSync(cp, JSON.stringify(m.arches.x86_64.contract, null, 2));
    // Valid 33-byte PNG IHDR: 16x32, bit_depth=8, color_type=6 (RGBA)
    const validHex =
      "89504e470d0a1a0a" +
      "0000000d49484452" +
      "0000001000000020" +
      "0806000000" +
      "00000000";
    const expectedPacked = ((6n << 40n) | (8n << 32n) | (32n << 16n) | 16n).toString();
    writeFileSync(
      sp,
      JSON.stringify(
        {
          cases: [
            { id: "len_0", inputs: { buf_hex: "", len: 0 }, expected: { packed: "0xffffffffffffffff" } },
            { id: "len_8", inputs: { buf_hex: "89504e470d0a1a0a", len: 8 }, expected: { packed: "0xffffffffffffffff" } },
            { id: "len_32", inputs: { buf_hex: validHex.slice(0, 64), len: 32 }, expected: { packed: "0xffffffffffffffff" } },
            { id: "valid_16x32_rgba8", inputs: { buf_hex: validHex, len: 33 }, expected: { packed: expectedPacked } },
          ],
        },
        null,
        2,
      ),
    );
    const r = JSON.parse(
      runZero([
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
      ]),
    );
    assert.equal(r.ok, true);
    assert.equal(r.failed, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (png-proofs): ihdr_parse_dims proves live across all 3 arches when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch (err) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") throw err;
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-png-z3-"));
  try {
    const dir = join(PNG_DIR, "ihdr_parse_dims@0.0.0");
    for (const [arch, target] of [
      ["x86_64", "linux-x86_64"],
      ["arm64", "linux-aarch64"],
    ] as const) {
      const out = JSON.parse(runZero(["prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"]));
      assert.equal(out.verdict, "PROVED", `ihdr_parse_dims/${arch} expected PROVED`);
    }
    const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    const wp = join(tmp, "ihdr_parse_dims.wasm");
    writeFileSync(wp, Buffer.from(parsed.bytes));
    const outW = JSON.parse(
      runZero([
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wp,
        "--func",
        "ihdr_parse_dims",
        "--spec",
        join(dir, "wasm32", "spec.json"),
        "--solver",
        "z3",
        "--json",
      ]),
    );
    assert.equal(outW.verdict, "PROVED", "ihdr_parse_dims/wasm32 expected PROVED");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
