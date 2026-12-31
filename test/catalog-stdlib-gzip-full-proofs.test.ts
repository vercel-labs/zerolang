import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const BUNDLE_DIR = join(ROOT, "catalog", "gzip", "header_end_off@0.0.0");

const ZERO_BIN = process.env.ZERO_BIN;
function runZero(args: string[]): string {
  if (ZERO_BIN) {
    return execFileSync(ZERO_BIN, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function hexToBuf(txt: string): Buffer {
  const bytes: number[] = [];
  for (const raw of txt.split("\n")) {
    const line = raw.replace(/;.*$/, "").replace(/^[0-9a-fA-F]+:/, "").trim();
    if (!line) continue;
    for (const tok of line.split(/\s+/)) bytes.push(parseInt(tok, 16));
  }
  return Buffer.from(bytes);
}

test("Stdlib Area (gzip-full-proofs): hardened gzip/header_end_off bundle seals and validates", () => {
  const res = validateBundleDir(BUNDLE_DIR);
  assert.equal(res.ok, true, `gzip/header_end_off: ${res.errors.join("; ")}`);
});

test("Stdlib Area (gzip-full-proofs): hardened spec passes spec-eval on minimal, FEXTRA, FNAME, FCOMMENT, FHCRC, and invalid headers", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-gzip-se-"));
  try {
    const m = JSON.parse(readFileSync(join(BUNDLE_DIR, "manifest.json"), "utf8")) as {
      arches: { x86_64: { contract: unknown } };
    };
    const cPath = join(tmp, "c.json");
    const casesPath = join(tmp, "cases.json");
    writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract));
    const NEG1 = "18446744073709551615";
    const mkHdr = (flg: number, tailHex: string) =>
      "1f8b08" + flg.toString(16).padStart(2, "0") + "000000000003" + tailHex;
    const fextra = mkHdr(0x04, "0300aabbcc");
    const fname = mkHdr(0x08, "612e74787400");
    const allFlags = mkHdr(0x1e, "0200abcd" + "6600" + "6300" + "1234");
    const truncHcrc = mkHdr(0x0a, "610012");
    writeFileSync(casesPath, JSON.stringify({
      cases: [
        { id: "short", inputs: { buf_hex: "1f8b0800", len: 4 }, expected: { off: NEG1 } },
        { id: "bad_magic", inputs: { buf_hex: "1f8b0900000000000003", len: 10 }, expected: { off: NEG1 } },
        { id: "bad_flg", inputs: { buf_hex: mkHdr(0x20, ""), len: 10 }, expected: { off: NEG1 } },
        { id: "minimal", inputs: { buf_hex: mkHdr(0x00, ""), len: 10 }, expected: { off: 10 } },
        { id: "fextra", inputs: { buf_hex: fextra, len: 15 }, expected: { off: 15 } },
        { id: "fname", inputs: { buf_hex: fname, len: 16 }, expected: { off: 16 } },
        { id: "all_flags", inputs: { buf_hex: allFlags, len: 20 }, expected: { off: 20 } },
        { id: "trunc_hcrc", inputs: { buf_hex: truncHcrc, len: 13 }, expected: { off: NEG1 } },
      ],
    }));
    const out = runZero([
      "spec-eval",
      "--spec", join(BUNDLE_DIR, "spec.json"),
      "--contract", cPath,
      "--target", "linux-x86_64",
      "--cases", casesPath,
      "--json",
    ]);
    const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
    assert.equal(res.ok, true, "gzip/header_end_off spec-eval failed");
    assert.equal(res.passed, res.total);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (gzip-full-proofs): all 3 arches of gzip/header_end_off prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const [arch, target] of [["x86_64", "linux-x86_64"], ["arm64", "linux-aarch64"]] as const) {
    const out = runZero(["prove", "--target", target, "--dir", join(BUNDLE_DIR, arch), "--solver", "z3", "--rlimit", "100000000", "--json"]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, `gzip/header_end_off/${arch} prove failed`);
    assert.equal(receipt.verdict, "PROVED", `gzip/header_end_off/${arch} verdict=${receipt.verdict}`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-gzip-z3-"));
  try {
    const wasmPath = join(tmp, "header_end_off.wasm");
    writeFileSync(wasmPath, hexToBuf(readFileSync(join(BUNDLE_DIR, "wasm32", "code.hex"), "utf8")));
    const out = runZero([
      "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "header_end_off",
      "--spec", join(BUNDLE_DIR, "wasm32", "spec.json"),
      "--hints", join(BUNDLE_DIR, "wasm32", "proof.json"),
      "--solver", "z3",
      "--rlimit", "100000000",
      "--json",
    ]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, "gzip/header_end_off/wasm32 prove failed");
    assert.equal(receipt.verdict, "PROVED", `gzip/header_end_off/wasm32 verdict=${receipt.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
