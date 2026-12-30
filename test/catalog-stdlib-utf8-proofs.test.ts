import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");
const UTF8_DIR = join(ROOT, "catalog", "utf8");

function runZero(args: readonly string[]): string {
  const bin = process.env.ZERO_BIN;
  if (bin && bin.length > 0) {
    return execFileSync(bin, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

test("Stdlib Area (utf8-proofs): decode_one and encode_one seal and validate 3-arch specs", () => {
  for (const name of ["decode_one", "encode_one"] as const) {
    const dir = join(UTF8_DIR, `${name}@0.0.0`);
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const val = validateBundleDir(join(dir, arch));
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
    }
    assert.ok(m.arches.wasm32.files["wasm32/spec.json"], `${name}/wasm32 missing sealed wasm32/spec.json`);
  }
  const mDec = JSON.parse(readFileSync(join(UTF8_DIR, "decode_one@0.0.0", "manifest.json"), "utf8"));
  assert.ok(mDec.arches.arm64.files["arm64/spec.json"], "decode_one/arm64 missing sealed arm64/spec.json");
});

test("Stdlib Area (utf8-proofs): decode_one/arm64 guards load_u8 on short spans via spec-eval", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-u8-se-"));
  try {
    const dir = join(UTF8_DIR, "decode_one@0.0.0");
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    const cp = join(tmp, "contract.json");
    const sp = join(tmp, "cases.json");
    writeFileSync(cp, JSON.stringify(m.arches.arm64.contract, null, 2));
    writeFileSync(
      sp,
      JSON.stringify(
        {
          cases: [
            { id: "len_0", inputs: { buf_hex: "", len: 0 }, expected: { packed: "0xffffffffffffffff" } },
            { id: "len_1_lead2", inputs: { buf_hex: "c3", len: 1 }, expected: { packed: "0xffffffffffffffff" } },
            { id: "len_2_lead3", inputs: { buf_hex: "e282", len: 2 }, expected: { packed: "0xffffffffffffffff" } },
            { id: "len_3_lead4", inputs: { buf_hex: "f09f98", len: 3 }, expected: { packed: "0xffffffffffffffff" } },
            { id: "ascii_A", inputs: { buf_hex: "41", len: 1 }, expected: { packed: (0x41 << 3) | 1 } },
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
        join(dir, "arm64", "spec.json"),
        "--contract",
        cp,
        "--target",
        "linux-aarch64",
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

test("Stdlib Area (utf8-proofs): decode_one/{arm64,wasm32} and encode_one/wasm32 prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch (err) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") throw err;
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-u8-z3-"));
  try {
    const outA = JSON.parse(
      runZero([
        "prove",
        "--target",
        "linux-aarch64",
        "--dir",
        join(UTF8_DIR, "decode_one@0.0.0", "arm64"),
        "--solver",
        "z3",
        "--json",
      ]),
    );
    assert.equal(outA.verdict, "PROVED", "decode_one/arm64 expected PROVED");

    for (const name of ["decode_one", "encode_one"] as const) {
      const dir = join(UTF8_DIR, `${name}@0.0.0`);
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wp = join(tmp, `${name}.wasm`);
      writeFileSync(wp, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        runZero([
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
        ]),
      );
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
