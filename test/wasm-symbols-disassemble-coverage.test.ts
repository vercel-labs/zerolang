/**
 * Toolchain-free tests for WebAssembly `--wasm` parity across `zero symbols`, `zero disassemble`,
 * and `--func`-scoped `zero coverage --wasm`.
 *
 * Verifies:
 * - `zero symbols --wasm` emits a deduplicated `types[]` table referenced by `type_index` per symbol
 *   (preventing quadratic type expansion), supports `--match`, and refuses malformed/conflicting flags
 * - `zero disassemble --wasm [--func]` emits function names once in `functions[]` (capped and
 *   sanitized, never repeated per instruction), decodes instruction operands (`local.get 0`,
 *   `i64.const 1`, `br 0`, etc.) in both JSON and `--raw` modes
 * - `zero coverage --wasm --func add_one` scopes verification and coverage to one function with
 *   `whole_run_complete: false` and `whole_image_verified: false`
 * - security regression: a numeric export name `"0"` pointing to unverified function 1 is refused
 *   fail-closed (`wasm-ambiguous-func`) identically by `verify-wasm-leaf`, `coverage --wasm --func`,
 *   and `disassemble --wasm --func`
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "./harness.ts";
import { buildWasmCoverageMap } from "../src/coverage/map.ts";
import { CoverageAccumulator } from "../src/coverage/collect.ts";
import { makeWasmDebugHooks } from "../src/coverage/wasm-collect.ts";
import { decodeWasmModule, i64Val, instantiateModule, prepareCall, run } from "../src/wasm/interp/index.ts";
import { buildWasiPreview1Imports } from "../src/wasm/interp/wasi-host.ts";

/**
 * Minimal valid wasm32 module with:
 * - memory (min=1, max=1)
 * - func 0 (`add_one`): (i64) -> (i64) => local.get 0; i64.const 1; i64.add; end
 * - func 1 (`unbounded`): () -> () => loop; br 0; end; end
 */
function buildTwoFuncWasm(): Uint8Array {
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section (id=1): 2 types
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
    0x0a, 0x11,
    0x02,
    0x07, 0x00, 0x20, 0x00, 0x42, 0x01, 0x7c, 0x0b,
    0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
  ]);
}

/**
 * Security test module where export `"0"` points to unverified function 1 (`unbounded`), while
 * verified function 0 (`add_one`) sits at index 0. Selecting `--func 0` is ambiguous and must fail closed.
 */
function buildAmbiguousNumericExportWasm(): Uint8Array {
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x09,
    0x02,
    0x60, 0x01, 0x7e, 0x01, 0x7e,
    0x60, 0x00, 0x00,
    0x03, 0x03,
    0x02, 0x00, 0x01,
    0x05, 0x04,
    0x01, 0x01, 0x01, 0x01,
    // Export section: "add_one" -> func 0, "0" -> func 1
    0x07, 0x0f,
    0x02,
    0x07, 0x61, 0x64, 0x64, 0x5f, 0x6f, 0x6e, 0x65, 0x00, 0x00,
    0x01, 0x30, 0x00, 0x01,
    0x0a, 0x11,
    0x02,
    0x07, 0x00, 0x20, 0x00, 0x42, 0x01, 0x7c, 0x0b,
    0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
  ]);
}

test("CLI: zero symbols --wasm emits deduplicated types table + type_index, supports --match, refuses bad flags", () => {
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
      types: { type_index: number; params: string[]; results: string[] }[];
      symbols: { name: string; func_index: number; type_index: number; exported: boolean; params?: unknown }[];
    };
    assert.equal(json.ok, true);
    assert.equal(json.format, "wasm");
    assert.equal(json.defined_func_count, 2);
    assert.equal(json.types.length, 2);
    assert.deepEqual(json.types[0]!.params, ["i64"]);
    assert.deepEqual(json.types[0]!.results, ["i64"]);
    assert.equal(json.symbols.length, 2);
    assert.equal(json.symbols[0]!.name, "add_one");
    assert.equal(json.symbols[0]!.type_index, 0);
    assert.equal(json.symbols[0]!.exported, true);
    // Shared type arrays are referenced by type_index rather than duplicated into each symbol.
    assert.equal(json.symbols[0]!.params, undefined);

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

test("CLI: zero disassemble --wasm emits functions once and includes decoded operands in JSON and --raw", () => {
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
      functions: { func_index: number; name: string }[];
      instructions: { mnemonic: string; operands: string; func_index: number; func_name?: unknown }[];
    };
    assert.equal(json.ok, true);
    assert.equal(json.target, "wasm32");
    assert.equal(json.func_count, 1);
    assert.equal(json.functions.length, 1);
    assert.equal(json.functions[0]!.name, "add_one");
    // Export name is emitted once in functions[], not repeated on every instruction.
    assert.equal(json.instructions[0]!.func_name, undefined);
    // Decoded operands are present in JSON.
    const localGet = json.instructions.find((i) => i.mnemonic === "local.get");
    const i64Const = json.instructions.find((i) => i.mnemonic === "i64.const");
    assert.equal(localGet?.operands, "0");
    assert.equal(i64Const?.operands, "1");

    const raw = runCli(["disassemble", "--wasm", wasmPath, "--func", "add_one", "--raw"]);
    assert.equal(raw.status, 0, raw.stderr + raw.stdout);
    assert.match(raw.stdout, /func add_one/);
    assert.match(raw.stdout, /local\.get 0/);
    assert.match(raw.stdout, /i64\.const 1/);
    assert.match(raw.stdout, /i64\.add/);

    const missing = runCli(["disassemble", "--wasm", wasmPath, "--func", "nope"]);
    assert.equal(missing.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: zero coverage --wasm --func scopes verification/coverage and refuses ambiguous numeric export names", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-cov-"));
  try {
    const wasmPath = join(dir, "two.wasm");
    const ambigPath = join(dir, "ambig.wasm");
    const casesPath = join(dir, "cases.json");
    writeFileSync(wasmPath, buildTwoFuncWasm());
    writeFileSync(ambigPath, buildAmbiguousNumericExportWasm());
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [{ name: "c1", invoke: "add_one", args: ["i64:41"], expect: ["i64:42"] }],
      }),
    );

    const whole = runCli(["coverage", "--wasm", wasmPath, "--cases", casesPath, "--format", "json"]);
    assert.equal(whole.status, 1);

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

    // Security regression: numeric export "0" -> func 1 (unverified) must fail closed on all 3 tools.
    const covAmbig = runCli(["coverage", "--wasm", ambigPath, "--func", "0", "--cases", casesPath, "--format", "json"]);
    assert.equal(covAmbig.status, 1);
    assert.equal((JSON.parse(covAmbig.stdout) as { code: string }).code, "wasm-ambiguous-func");

    const verAmbig = runCli(["verify-wasm-leaf", "--wasm", ambigPath, "--func", "0"]);
    assert.equal(verAmbig.status, 1);
    assert.equal((JSON.parse(verAmbig.stdout) as { code: string }).code, "wasm-ambiguous-func");

    const disAmbig = runCli(["disassemble", "--wasm", ambigPath, "--func", "0"]);
    assert.equal(disAmbig.status, 1);
    assert.equal((JSON.parse(disAmbig.stdout) as { code: string }).code, "wasm-ambiguous-func");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Valid wasm32-wasi module with 1 imported function (`wasi_snapshot_preview1.proc_exit`, func 0)
 * and 2 defined functions:
 * - func 1 (internal): (i64) -> (i64) => local.get 0; i64.const 1; i64.add; end
 * - func 2 (exported "add_two"): (i64) -> (i64) => local.get 0; i64.const 2; i64.add; end
 * - memory (min=1, max=1) exported as "memory"
 */
function buildImportedWasiWasm(): Uint8Array {
  const modName = Array.from("wasi_snapshot_preview1").map((c) => c.charCodeAt(0));
  const fieldName = Array.from("proc_exit").map((c) => c.charCodeAt(0));
  const importPayload = [
    0x01,
    modName.length, ...modName,
    fieldName.length, ...fieldName,
    0x00, 0x00, // func import, type 0: (i32) -> ()
  ];
  const exportPayload = [
    0x02,
    0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, // "memory" -> mem 0
    0x07, 0x61, 0x64, 0x64, 0x5f, 0x74, 0x77, 0x6f, 0x00, 0x02, // "add_two" -> func 2
  ];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section (id=1): type 0 = (i32)->(), type 1 = (i64)->(i64)
    0x01, 0x0a,
    0x02,
    0x60, 0x01, 0x7f, 0x00,
    0x60, 0x01, 0x7e, 0x01, 0x7e,
    // Import section (id=2)
    0x02, importPayload.length, ...importPayload,
    // Function section (id=3): 2 defined funcs (func 1, func 2) -> both type 1
    0x03, 0x03,
    0x02, 0x01, 0x01,
    // Memory section (id=5): 1 memory, min=1, max=1
    0x05, 0x04,
    0x01, 0x01, 0x01, 0x01,
    // Export section (id=7)
    0x07, exportPayload.length, ...exportPayload,
    // Code section (id=10): 2 bodies
    0x0a, 0x11,
    0x02,
    0x07, 0x00, 0x20, 0x00, 0x42, 0x01, 0x7c, 0x0b, // func 1: +1
    0x07, 0x00, 0x20, 0x00, 0x42, 0x02, 0x7c, 0x0b, // func 2 ("add_two"): +2
  ]);
}

test("regression: symbols, disassemble, and coverage --wasm use module-space function indices when imports precede defined functions", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-imp-idx-"));
  try {
    const wasmPath = join(dir, "wasi.wasm");
    const casesPath = join(dir, "cases.json");
    writeFileSync(wasmPath, buildImportedWasiWasm());
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [{ name: "c1", invoke: "add_two", args: ["i64:40"], expect: ["i64:42"] }],
      }),
    );

    // 1. symbols --wasm: func 0 is import, func 1 & 2 are defined, export "add_two" attaches to func 2
    const symRes = runCli(["symbols", "--wasm", wasmPath, "--compact"]);
    assert.equal(symRes.status, 0, symRes.stderr + symRes.stdout);
    const symJson = JSON.parse(symRes.stdout) as {
      imported_func_count: number;
      defined_func_count: number;
      symbols: { func_index: number; name: string; kind: string; export_names: string[] }[];
    };
    assert.equal(symJson.imported_func_count, 1);
    assert.equal(symJson.defined_func_count, 2);
    assert.deepEqual(
      symJson.symbols.map((s) => [s.func_index, s.kind, s.name]),
      [
        [0, "import", "wasi_snapshot_preview1.proc_exit"],
        [1, "defined", "func_1"],
        [2, "defined", "add_two"],
      ],
    );

    // 2. disassemble --wasm --func add_two (and --func 2) resolves func 2 (+2), NOT func 1 (+1)
    const disRes = runCli(["disassemble", "--wasm", wasmPath, "--func", "add_two", "--compact"]);
    assert.equal(disRes.status, 0, disRes.stderr + disRes.stdout);
    const disJson = JSON.parse(disRes.stdout) as {
      functions: { func_index: number; name: string }[];
      instructions: { func_index: number; mnemonic: string; operands: string }[];
    };
    assert.equal(disJson.functions.length, 1);
    assert.equal(disJson.functions[0]?.func_index, 2);
    assert.equal(disJson.functions[0]?.name, "add_two");
    assert.equal(disJson.instructions.some((i) => i.mnemonic === "i64.const" && i.operands === "2"), true);
    assert.equal(disJson.instructions.every((i) => i.func_index === 2), true);

    // Negative: imported function index 0 is refused fail-closed
    const disImp = runCli(["disassemble", "--wasm", wasmPath, "--func", "0"]);
    assert.equal(disImp.status, 1);
    assert.equal((JSON.parse(disImp.stdout) as { code: string }).code, "wasm-unknown-func");

    // 3. buildWasmCoverageMap + makeWasmDebugHooks maps func 2 (module space) and credits entry + insns
    const wasmBytes = buildImportedWasiWasm();
    const mapRes = buildWasmCoverageMap(wasmBytes, "wasm32-wasi", "wasi.wasm", null, undefined, "add_two");
    if (mapRes.ok === false) assert.fail(mapRes.message);
    assert.equal(mapRes.map.routines.length, 1);
    assert.equal(mapRes.map.routines[0]?.range_id, "add_two");
    assert.equal(mapRes.map.routines[0]?.wasm_func_index, 2);

    const dec = decodeWasmModule(wasmBytes);
    if (!dec.ok) assert.fail(dec.error);
    const acc = new CoverageAccumulator(mapRes.map);
    acc.beginCase();
    const hooks = makeWasmDebugHooks(acc, mapRes.map);
    const wasiRes = buildWasiPreview1Imports(dec.module);
    if (!wasiRes.ok) assert.fail(wasiRes.detail);
    const instRes = instantiateModule(dec.module, { limits: null, imports: wasiRes.imports, hooks });
    if (!instRes.ok) assert.fail(instRes.detail);
    const prep = prepareCall(instRes.instance, "add_two", [i64Val(40, 0)]);
    if (!prep.ok) assert.fail(prep.detail);
    const done = run(instRes.instance);
    assert.equal(done.status, "returned");
    acc.commitCase("test");
    const raw = acc.finalize({
      provenance: "direct",
      sliceOffset: 0,
      sliceLength: wasmBytes.length,
      wasmFuncIndex: 2,
      exclusionsDigest: null,
      manifest: {
        tests_digest: null,
        expected_cases: 1,
        completed_cases: 1,
        expected_shards: 1,
        completed_shards: 1,
        all_cases_passed: true,
        complete: true,
        truncated: false,
        tool_version: "0.15.0",
        backend: "wasm-interp",
        whole_run_complete: false,
      },
      evaluatorKey: null,
    });
    assert.equal(raw.entries.length, 1);
    assert.equal(raw.entries[0]?.range_id, "add_two");
    assert.equal(raw.entries[0]?.test_entries, 1);
    assert.ok(raw.insns.length >= 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
