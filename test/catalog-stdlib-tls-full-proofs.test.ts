import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "tls");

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

const HARDENED_ROUTINES = [
  "aead_nonce_xor",
  "client_hello_min_check",
  "inner_plaintext_unpad",
] as const;

test("Stdlib Area (tls-full-proofs): all 3 hardened TLS bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `tls/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (tls-full-proofs): hardened specs pass spec-eval on empty, short, boundary, and valid cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-tls-se-"));
  try {
    const evalRoutine = (
      name: string,
      cases: Array<{ id: string; inputs: Record<string, unknown>; expected: Record<string, unknown> }>,
    ) => {
      const dir = join(AREA_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: { x86_64: { contract: unknown } };
      };
      const cPath = join(tmp, `${name}-c.json`);
      const casesPath = join(tmp, `${name}-cases.json`);
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract));
      writeFileSync(casesPath, JSON.stringify({ cases }));
      const out = runZero([
        "spec-eval",
        "--spec", join(dir, "x86_64", "spec.json"),
        "--contract", cPath,
        "--target", "linux-x86_64",
        "--cases", casesPath,
        "--json",
      ]);
      const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
      assert.equal(res.ok, true, `tls/${name} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    // Minimal valid TLS 1.2/1.3 ClientHello prefix: ver=0303 (2B) + random (32B) + sid_len=0 (1B) + cs_len=2 (4B) + cm_len=1 (2B) = 41B
    const validChHex = "0303" + "00".repeat(32) + "00" + "00021301" + "0100";
    evalRoutine("client_hello_min_check", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { ext_off: "0xffffffffffffffff" } },
      { id: "short_40", inputs: { buf_hex: validChHex.slice(0, 80), len: 40 }, expected: { ext_off: "0xffffffffffffffff" } },
      { id: "valid_41", inputs: { buf_hex: validChHex, len: 41 }, expected: { ext_off: 41 } },
    ]);
    evalRoutine("inner_plaintext_unpad", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { inner_len: "0xffffffffffffffff" } },
      { id: "all_zero", inputs: { buf_hex: "000000", len: 3 }, expected: { inner_len: "0xffffffffffffffff" } },
      { id: "app_data_pad", inputs: { buf_hex: "4142170000", len: 5 }, expected: { inner_len: 2 } },
      { id: "bad_ct", inputs: { buf_hex: "41421900", len: 4 }, expected: { inner_len: "0xffffffffffffffff" } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (tls-full-proofs): all 7 hardened TLS obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const name of HARDENED_ROUTINES) {
    for (const [arch, target] of [["x86_64", "linux-x86_64"], ["arm64", "linux-aarch64"]] as const) {
      const dir = join(AREA_DIR, `${name}@0.0.0`, arch);
      const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--json"]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `tls/${name}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `tls/${name}/${arch} verdict=${receipt.verdict}`);
    }
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-tls-z3-"));
  try {
    const dir = join(AREA_DIR, "client_hello_min_check@0.0.0");
    const wasmPath = join(tmp, "client_hello_min_check.wasm");
    const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
    if (!parsed.ok) assert.fail("parseHexInput failed for tls/client_hello_min_check/wasm32");
    writeFileSync(wasmPath, Buffer.from(parsed.bytes));
    const out = runZero([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "client_hello_min_check",
      "--spec", join(dir, "wasm32", "spec.json"),
      "--solver", "z3", "--rlimit", "100000000", "--json",
    ]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, "tls/client_hello_min_check/wasm32 prove failed");
    assert.equal(receipt.verdict, "PROVED", `tls/client_hello_min_check/wasm32 verdict=${receipt.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
