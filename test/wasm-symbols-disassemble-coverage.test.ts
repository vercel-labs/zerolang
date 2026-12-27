/**
 * Toolchain-free tests for WebAssembly `--wasm` parity across `zero symbols`, `zero disassemble`,
 * and `--func`-scoped `zero coverage --wasm`.
 *
 * Uses a minimal hand-encoded `.wasm` module containing two exported functions:
 * - `add_one(x: i64) -> i64`: pure verified leaf
 * - `unbounded()`: contains an uncertified infinite loop (fails whole-module verification)
 *
 * Verifies:
 * - `zero symbols --wasm` lists defined/exported functions with signatures and offsets, supports `--match`
 * - `zero disassemble --wasm [--func]` decodes instructions in JSON and `--raw` modes
 * - `zero coverage --wasm --func add_one` succeeds on `add_one` even when `unbounded` fails whole-module
 *   verification, and reports `whole_run_complete: false` and `whole_image_verified: false`
 * - negative cases: malformed wasm, unknown `--func`, conflicting `--elf --wasm`
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "./harness.ts";

/**
 * Minimal valid wasm32 module with:
 * - memory (min=1, max=1)
 * - func 0 (`add_one`): (i64) -> (i64) => local.get 0; i64.const 1; i64.add; end
 * - func 1 (`unbounded`): () -> () => loop; br 0; end; end
 */
function buildTwoFuncWasm(): Uint8Array {
  const bytes: number[] = [
    // magic + version
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section (id=1): 2 types
    //   type 0: (i64) -> (i64)
    //   type 1: () -> ()
    0x01, 0x09,
    0x02,
    0x60, 0x01, 0x7e, 0x01, 0x7e,
    0x60, 0x00, 0x00,
    // Function section (id=3): 2 funcs -> type 0, type 1
    0x03, 0x03,
    0x02, 0x00, 0x01,
    // Memory section (id=5): 1 memory, has max=1, min=1
    0x05, 0x04,
    0x01, 0x01, 0x01, 0x01,
    // Export section (id=7): "add_one" -> func 0, "unbounded" -> func 1
    0x07, 0x17,
    0x02,
    0x07, 0x61, 0x64, 0x64, 0x5f, 0x6f, 0x6e, 0x65, 0x00, 0x00,
    0x09, 0x75, 0x6e, 0x62, 0x6f, 0x75, 0x6e, 0x64, 0x65, 0x64, 0x00, 0x01,
    // Code section (id=10): 2 bodies
    //   body 0 (len 7): 0 locals, local.get 0 (20 00), i64.const 1 (42 01), i64.add (7c), end (0b)
    //   body 1 (len 7): 0 locals, loop void (03 40), br 0 (0c 00), end (0b), end (0b)
    0x0a, 0x11,
    0x02,
    0x07, 0x00, 0x20, 0x00, 0x42, 0x01, 0x7c, 0x0b,
    0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
  ];
  return Uint8Array.from(bytes);
}

test("CLI: zero symbols --wasm lists functions, supports --match, and refuses malformed/conflicting flags", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-sym-"));
  try {
    const wasmPath = join(dir, "two.wasm");
    writeFileSync(wasmPath, buildTwoFuncWasm());

    const res = runCli(["symbols", "--wasm", wasmPath]);
    assert.equal(res.status, 0, res.stderr + res.stdout);
    const json = JSON.parse(res.stdout) as {
      ok: boolean;
      format: string;
      defined_func_count: number;
      symbols: { name: string; func_index: number; params: string[]; results: string[]; exported: boolean }[];
    };
    assert.equal(json.ok, true);
    assert.equal(json.format, "wasm");
    assert.equal(json.defined_func_count, 2);
    assert.equal(json.symbols.length, 2);
    assert.equal(json.symbols[0]!.name, "add_one");
    assert.deepEqual(json.symbols[0]!.params, ["i64"]);
    assert.deepEqual(json.symbols[0]!.results, ["i64"]);
    assert.equal(json.symbols[0]!.exported, true);

    const matched = runCli(["symbols", "--wasm", wasmPath, "--match", "unbounded"]);
    assert.equal(matched.status, 0, matched.stderr + matched.stdout);
    const mJson = JSON.parse(matched.stdout) as { symbols: { name: string }[] };
    assert.equal(mJson.symbols.length, 1);
    assert.equal(mJson.symbols[0]!.name, "unbounded");

    const badCombo = runCli(["symbols", "--wasm", wasmPath, "--elf", wasmPath]);
    assert.equal(badCombo.status, 2);

    const badFile = join(dir, "bad.wasm");
    writeFileSync(badFile, "not wasm");
    const badRes = runCli(["symbols", "--wasm", badFile]);
    assert.equal(badRes.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: zero disassemble --wasm [--func] decodes instructions in JSON and --raw and refuses unknown func", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-disasm-"));
  try {
    const wasmPath = join(dir, "two.wasm");
    writeFileSync(wasmPath, buildTwoFuncWasm());

    const res = runCli(["disassemble", "--wasm", wasmPath, "--func", "add_one"]);
    assert.equal(res.status, 0, res.stderr + res.stdout);
    const json = JSON.parse(res.stdout) as {
      ok: boolean;
      target: string;
      func_count: number;
      instructions: { mnemonic: string; func_name: string }[];
    };
    assert.equal(json.ok, true);
    assert.equal(json.target, "wasm32");
    assert.equal(json.func_count, 1);
    assert.equal(json.instructions.some((i) => i.mnemonic.includes("i64.add")), true);

    const raw = runCli(["disassemble", "--wasm", wasmPath, "--func", "add_one", "--raw"]);
    assert.equal(raw.status, 0, raw.stderr + raw.stdout);
    assert.match(raw.stdout, /func add_one/);
    assert.match(raw.stdout, /i64\.add/);

    const missing = runCli(["disassemble", "--wasm", wasmPath, "--func", "nope"]);
    assert.equal(missing.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: zero coverage --wasm --func scopes verification and coverage to one function with whole_run_complete=false", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-cov-"));
  try {
    const wasmPath = join(dir, "two.wasm");
    const casesPath = join(dir, "cases.json");
    writeFileSync(wasmPath, buildTwoFuncWasm());
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [{ name: "c1", invoke: "add_one", args: ["i64:41"], expect: ["i64:42"] }],
      }),
    );

    // Whole-module coverage fails because `unbounded` fails verification.
    const whole = runCli(["coverage", "--wasm", wasmPath, "--cases", casesPath, "--format", "json"]);
    assert.equal(whole.status, 1);

    // `--func add_one` succeeds, covers `add_one` 100%, and explicitly sets whole_run_complete=false.
    const scoped = runCli(["coverage", "--wasm", wasmPath, "--func", "add_one", "--cases", casesPath, "--format", "json"]);
    assert.equal(scoped.status, 0, scoped.stderr + scoped.stdout);
    const json = JSON.parse(scoped.stdout) as {
      ok: boolean;
      whole_run_complete: boolean;
      whole_image_verified: boolean;
      summary: { instructions: { covered: number; total: number }; routines: { covered: number; total: number } };
    };
    assert.equal(json.ok, true);
    assert.equal(json.whole_run_complete, false);
    assert.equal(json.whole_image_verified, false);
    assert.equal(json.summary.routines.total, 1);
    assert.equal(json.summary.routines.covered, 1);
    assert.equal(json.summary.instructions.covered, json.summary.instructions.total);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
