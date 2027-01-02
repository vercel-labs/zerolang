/**
 * Toolchain-free unit + CLI tests for `zero syscalls-inventory --wasm <path>`
 * (`src/foreign/wasm-syscall-inventory.ts`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  buildForeignWasmSyscallInventory,
  FORBIDDEN_WASM_IMPORT_NAMES,
  WASI_PREVIEW1_CATALOG,
} from "../src/foreign/wasm-syscall-inventory.ts";
import { runCli } from "./harness.ts";

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function encStr(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

/**
 * Builds a minimal valid Wasm32 module with configurable imported functions `() -> ()`
 * and defined exported functions calling specific imported function indices.
 */
function buildWasmWithImports(opts: {
  readonly imports: readonly { readonly mod: string; readonly name: string }[];
  readonly funcs: readonly { readonly exportName: string; readonly callIndices: readonly number[]; readonly indirect?: boolean }[];
}): Uint8Array {
  // Type 0: () -> ()
  const typeSec = section(1, [0x01, 0x60, 0x00, 0x00]);
  const impBody: number[] = [...uleb(opts.imports.length)];
  for (const imp of opts.imports) {
    impBody.push(...encStr(imp.mod), ...encStr(imp.name), 0x00, 0x00); // func, type 0
  }
  const impSec = section(2, impBody);

  const fnBody: number[] = [...uleb(opts.funcs.length)];
  for (let i = 0; i < opts.funcs.length; i++) fnBody.push(0x00); // type 0
  const fnSec = section(3, fnBody);

  // Table 0 (funcref, min 1) if any function uses call_indirect
  const needsTable = opts.funcs.some((f) => f.indirect === true);
  const tableSec = needsTable ? section(4, [0x01, 0x70, 0x00, 0x01]) : [];

  const expBody: number[] = [...uleb(opts.funcs.length)];
  for (let i = 0; i < opts.funcs.length; i++) {
    expBody.push(...encStr(opts.funcs[i]!.exportName), 0x00, ...uleb(opts.imports.length + i));
  }
  const expSec = section(7, expBody);

  const codeBody: number[] = [...uleb(opts.funcs.length)];
  for (const f of opts.funcs) {
    const insns: number[] = [0x00]; // 0 local decls
    for (const target of f.callIndices) {
      insns.push(0x10, ...uleb(target)); // call target
    }
    if (f.indirect) {
      insns.push(0x41, 0x00, 0x11, 0x00, 0x00); // i32.const 0; call_indirect type=0 table=0
    }
    insns.push(0x0b); // end
    codeBody.push(...uleb(insns.length), ...insns);
  }
  const codeSec = section(10, codeBody);

  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...impSec, ...fnSec, ...tableSec, ...expSec, ...codeSec]);
}

test("syscalls-inventory --wasm classifies WASI Preview 1 tiers, flags non-WASI escapes, and attributes call sites", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-sysinv-"));
  try {
    const wasmBytes = buildWasmWithImports({
      imports: [
        { mod: "wasi_snapshot_preview1", name: "fd_write" },
        { mod: "wasi_snapshot_preview1", name: "path_open" },
        { mod: "wasi_snapshot_preview1", name: "path_unlink_file" },
        { mod: "wasi_snapshot_preview1", name: "sock_recv" },
        { mod: "env", name: "host_exec" },
      ],
      funcs: [
        { exportName: "write_msg", callIndices: [0, 0] },
        { exportName: "touch_fs", callIndices: [1, 2], indirect: true },
        { exportName: "escape_host", callIndices: [4] },
      ],
    });
    const wasmPath = join(dir, "wasi_sample.wasm");
    writeFileSync(wasmPath, wasmBytes);

    // 1. Direct library call + CLI call
    const rep = buildForeignWasmSyscallInventory(wasmBytes);
    assert.equal(rep.ok, true);
    assert.equal(rep.verified, false);
    assert.equal(rep.whole_image_status, "unknown");
    assert.equal(rep.inventory_status, "conditional");
    assert.equal(rep.imported_func_count, 5);
    assert.equal(rep.defined_func_count, 3);
    assert.equal(rep.call_site_count, 5);
    assert.equal(rep.indirect_call_count, 1);
    assert.equal(rep.non_wasi_import_count, 1);
    assert.equal(rep.forbidden_import_count, 1);
    assert.deepEqual(rep.conditional_syscalls, ["fd_write", "path_open", "path_unlink_file", "sock_recv"]);
    assert.deepEqual(rep.forbidden_imports, ["env.host_exec"]);

    const cliOk = runCli(["syscalls-inventory", "--wasm", wasmPath, "--compact"]);
    assert.equal(cliOk.status, 0, cliOk.stderr + cliOk.stdout);
    const cliJson = JSON.parse(cliOk.stdout) as {
      ok: boolean;
      target: string;
      forbidden_imports: string[];
      imports: { name: string; tier: string; call_count: number }[];
    };
    assert.equal(cliJson.ok, true);
    assert.equal(cliJson.target, "wasm32-wasi");
    assert.deepEqual(cliJson.forbidden_imports, ["env.host_exec"]);
    const fdWrite = cliJson.imports.find((i) => i.name === "fd_write");
    assert.equal(fdWrite?.tier, "t0-safe");
    assert.equal(fdWrite?.call_count, 2);
    const pathUnlink = cliJson.imports.find((i) => i.name === "path_unlink_file");
    assert.equal(pathUnlink?.tier, "t2-fs-rw");

    // 2. --match filter narrows to caller function
    const cliMatch = runCli(["syscalls-inventory", "--wasm", wasmPath, "--match", "write_msg", "--compact"]);
    assert.equal(cliMatch.status, 0, cliMatch.stderr + cliMatch.stdout);
    const matchJson = JSON.parse(cliMatch.stdout) as { call_site_count: number; conditional_syscalls: string[] };
    assert.equal(matchJson.call_site_count, 2);
    assert.deepEqual(matchJson.conditional_syscalls, ["fd_write"]);

    // 3b. --match matches substrings beyond char 256 in raw import/module/caller names while keeping output clipped.
    const longMod = "m".repeat(270) + "_NEEDLE_MOD";
    const longImp = "i".repeat(270) + "_NEEDLE_IMP";
    const longCaller = "c".repeat(270) + "_NEEDLE_CALLER";
    const longWasm = buildWasmWithImports({
      imports: [{ mod: longMod, name: longImp }],
      funcs: [{ exportName: longCaller, callIndices: [0] }],
    });
    const byImp = buildForeignWasmSyscallInventory(longWasm, { matchFilter: "NEEDLE_IMP" });
    assert.equal(byImp.ok, true);
    assert.equal(byImp.call_site_count, 1);
    assert.equal(byImp.imports.length, 1);
    assert.ok(byImp.imports[0]!.name.length <= 256);

    const byMod = buildForeignWasmSyscallInventory(longWasm, { matchFilter: "NEEDLE_MOD" });
    assert.equal(byMod.ok, true);
    assert.equal(byMod.call_site_count, 1);

    const byCaller = buildForeignWasmSyscallInventory(longWasm, { matchFilter: "NEEDLE_CALLER" });
    assert.equal(byCaller.ok, true);
    assert.equal(byCaller.call_site_count, 1);

    // 3c. Security regression: 12 KiB import name called 50,000 times uses O(1) cached match per import (no DoS),
    //     and >16 KiB raw import name is refused fail-closed (`wasm-name-too-long`).
    const bigValidName = "x".repeat(12000) + "_TAIL_TOKEN";
    const manyCalls = new Array<number>(50000).fill(0);
    const stressWasm = buildWasmWithImports({
      imports: [{ mod: "env", name: bigValidName }],
      funcs: [{ exportName: "caller", callIndices: manyCalls }],
    });
    const t0 = Date.now();
    const stressRep = buildForeignWasmSyscallInventory(stressWasm, { matchFilter: "TAIL_TOKEN" });
    const elapsedMs = Date.now() - t0;
    assert.equal(stressRep.ok, true);
    assert.equal(stressRep.imports.length, 1);
    assert.equal(stressRep.imports[0]!.call_count, 50000);
    assert.equal(stressRep.truncated, true); // call_sites capped at 4096
    assert.ok(elapsedMs < 5000, `expected O(1) cached match under 5s, took ${String(elapsedMs)}ms`);

    const oversizedWasm = buildWasmWithImports({
      imports: [{ mod: "env", name: "z".repeat(20000) }],
      funcs: [{ exportName: "caller", callIndices: [0] }],
    });
    const overRep = buildForeignWasmSyscallInventory(oversizedWasm, { matchFilter: "z" });
    assert.equal(overRep.ok, false);
    assert.equal(overRep.code, "wasm-name-too-long");

    // 4. Negative controls: malformed wasm (exit 1), symlink (exit 2), conflicting --elf + --wasm (exit 2)
    const badPath = join(dir, "bad.wasm");
    writeFileSync(badPath, "not wasm");
    assert.equal(runCli(["syscalls-inventory", "--wasm", badPath]).status, 1);

    const linkPath = join(dir, "link.wasm");
    symlinkSync(wasmPath, linkPath);
    assert.equal(runCli(["syscalls-inventory", "--wasm", linkPath]).status, 2);

    assert.equal(runCli(["syscalls-inventory", "--elf", wasmPath, "--wasm", wasmPath]).status, 2);
    assert.equal(runCli(["syscalls-inventory", "--wasm", wasmPath, "--match", "a".repeat(5000)]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("syscalls-inventory --wasm separates non-wasi-unmodeled (WASI P2 and custom env.*) from permanently forbidden escapes", () => {
  // Catalog disjointness invariant: no canonical WASI Preview 1 function is in FORBIDDEN_WASM_IMPORT_NAMES.
  const forbiddenSet = new Set(FORBIDDEN_WASM_IMPORT_NAMES);
  for (const entry of WASI_PREVIEW1_CATALOG) {
    assert.equal(forbiddenSet.has(entry.name), false, `WASI P1 function ${entry.name} must not be in forbidden set`);
  }

  const wasmBytes = buildWasmWithImports({
    imports: [
      { mod: "wasi_snapshot_preview1", name: "fd_write" },
      { mod: "wasi_snapshot_preview1", name: "future_p1_op" },
      { mod: "wasi:cli/stdout@0.2.0", name: "get-stdout" },
      { mod: "wasi:io/streams@0.2.0", name: "[method]output-stream.blocking-write-and-flush" },
      { mod: "env", name: "log_metric" },
      { mod: "app", name: "render_frame" },
      { mod: "env", name: "emscripten_run_script" },
      { mod: "wasix_32v1", name: "proc_exec" },
      { mod: "env", name: "execve" },
      { mod: "wasi_snapshot_preview1", name: "fork" },
    ],
    funcs: [
      { exportName: "run_all", callIndices: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9] },
    ],
  });

  const rep = buildForeignWasmSyscallInventory(wasmBytes);
  assert.equal(rep.ok, true);
  if (!rep.ok) return;

  assert.equal(rep.verified, false);
  assert.equal(rep.whole_image_status, "unknown");
  assert.equal(rep.inventory_status, "conditional");
  assert.equal(rep.memory64, false);
  assert.equal(rep.target, "wasm32-wasi");

  // Partition invariant: non_wasi_import_count == unmodeled_import_count + forbidden_import_count
  assert.equal(rep.imported_func_count, 10);
  assert.equal(rep.non_wasi_import_count, 9);
  assert.equal(rep.unmodeled_import_count, 5);
  assert.equal(rep.forbidden_import_count, 4);
  assert.equal(rep.non_wasi_import_count, rep.unmodeled_import_count + rep.forbidden_import_count);

  assert.deepEqual(rep.conditional_syscalls, ["fd_write"]);
  assert.deepEqual(rep.unmodeled_imports, [
    "app.render_frame",
    "env.log_metric",
    "wasi:cli/stdout@0.2.0.get-stdout",
    "wasi:io/streams@0.2.0.[method]output-stream.blocking-write-and-flush",
    "wasi_snapshot_preview1.future_p1_op",
  ]);
  assert.deepEqual(rep.forbidden_imports, [
    "env.emscripten_run_script",
    "env.execve",
    "wasi_snapshot_preview1.fork",
    "wasix_32v1.proc_exec",
  ]);

  const byKey = new Map(rep.imports.map((imp) => [`${imp.module}.${imp.name}`, imp]));
  assert.equal(byKey.get("wasi_snapshot_preview1.fd_write")?.tier, "t0-safe");
  assert.equal(byKey.get("wasi_snapshot_preview1.future_p1_op")?.tier, "unknown");
  assert.equal(byKey.get("wasi_snapshot_preview1.future_p1_op")?.permanently_forbidden, false);
  assert.equal(byKey.get("wasi:cli/stdout@0.2.0.get-stdout")?.tier, "non-wasi-unmodeled");
  assert.equal(byKey.get("wasi:cli/stdout@0.2.0.get-stdout")?.permanently_forbidden, false);
  assert.equal(byKey.get("env.log_metric")?.tier, "non-wasi-unmodeled");
  assert.equal(byKey.get("env.log_metric")?.permanently_forbidden, false);
  assert.equal(byKey.get("env.emscripten_run_script")?.tier, "forbidden");
  assert.equal(byKey.get("env.emscripten_run_script")?.permanently_forbidden, true);
  assert.equal(byKey.get("wasix_32v1.proc_exec")?.tier, "forbidden");
  assert.equal(byKey.get("wasi_snapshot_preview1.fork")?.tier, "forbidden");
});

function uleb64(lo: number, hi: number = 0): number[] {
  const out: number[] = [];
  let curLo = lo >>> 0;
  let curHi = hi >>> 0;
  while (true) {
    let b = curLo & 0x7f;
    curLo = ((curLo >>> 7) | ((curHi & 0x7f) << 25)) >>> 0;
    curHi = curHi >>> 7;
    if (curLo !== 0 || curHi !== 0) b |= 0x80;
    out.push(b);
    if (curLo === 0 && curHi === 0) break;
  }
  return out;
}

/**
 * Builds a minimal Wasm64 module (either defined or imported memory64) with an `i64.load`
 * carrying a `u64` memarg offset and calls to imported functions.
 */
function buildMemory64Wasm(opts: {
  readonly memoryMode: "defined-min" | "defined-minmax" | "imported";
  readonly memoryLimitsFlagOverride?: number;
  readonly imports: readonly { readonly mod: string; readonly name: string }[];
}): Uint8Array {
  // Type 0: () -> ()
  const typeSec = section(1, [0x01, 0x60, 0x00, 0x00]);
  const impCount = opts.imports.length + (opts.memoryMode === "imported" ? 1 : 0);
  const impBody: number[] = [...uleb(impCount)];
  if (opts.memoryMode === "imported") {
    const fl = opts.memoryLimitsFlagOverride ?? 0x05;
    impBody.push(...encStr("env"), ...encStr("memory"), 0x02, fl, ...uleb64(1), ...uleb64(16));
  }
  for (const imp of opts.imports) {
    impBody.push(...encStr(imp.mod), ...encStr(imp.name), 0x00, 0x00);
  }
  const impSec = section(2, impBody);
  const fnSec = section(3, [0x01, 0x00]);
  let memSec: number[] = [];
  if (opts.memoryMode === "defined-min") {
    const fl = opts.memoryLimitsFlagOverride ?? 0x04;
    memSec = section(5, [0x01, fl, ...uleb64(1)]);
  } else if (opts.memoryMode === "defined-minmax") {
    const fl = opts.memoryLimitsFlagOverride ?? 0x05;
    memSec = section(5, [0x01, fl, ...uleb64(1), ...uleb64(16)]);
  }
  const expSec = section(7, [0x01, ...encStr("entry64"), 0x00, ...uleb(opts.imports.length)]);
  const body: number[] = [
    0x00, // 0 locals
    0x42, 0x00, // i64.const 0
    0x29, 0x03, ...uleb64(0x10, 0x01), // i64.load align=3 offset=0x1_0000_0010 (requires u64 memarg)
    0x1a, // drop
  ];
  for (let i = 0; i < opts.imports.length; i++) {
    body.push(0x10, ...uleb(i));
  }
  body.push(0x0b);
  const codeSec = section(10, [0x01, ...uleb(body.length), ...body]);
  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...impSec, ...fnSec, ...memSec, ...expSec, ...codeSec]);
}

test("syscalls-inventory --wasm auto-detects memory64 modules and fails closed on invalid limits or component binaries", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm64-sysinv-"));
  try {
    // 1. Defined memory64 (flag 0x04) with WASI P1 + WASI P2 + custom env import
    const m64Defined = buildMemory64Wasm({
      memoryMode: "defined-min",
      imports: [
        { mod: "wasi_snapshot_preview1", name: "fd_write" },
        { mod: "wasi:clocks/wall-clock@0.2.0", name: "now" },
        { mod: "env", name: "trace_point" },
      ],
    });
    const repDef = buildForeignWasmSyscallInventory(m64Defined);
    assert.equal(repDef.ok, true);
    if (!repDef.ok) return;
    assert.equal(repDef.memory64, true);
    assert.equal(repDef.target, "wasm64-wasi");
    assert.equal(repDef.call_site_count, 3);
    assert.deepEqual(repDef.conditional_syscalls, ["fd_write"]);
    assert.deepEqual(repDef.unmodeled_imports, ["env.trace_point", "wasi:clocks/wall-clock@0.2.0.now"]);
    assert.deepEqual(repDef.forbidden_imports, []);

    // CLI auto-detects memory64 without any extra flag
    const m64Path = join(dir, "mod64.wasm");
    writeFileSync(m64Path, m64Defined);
    const cli64 = runCli(["syscalls-inventory", "--wasm", m64Path, "--compact"]);
    assert.equal(cli64.status, 0, cli64.stderr + cli64.stdout);
    const cli64Json = JSON.parse(cli64.stdout) as {
      ok: boolean;
      memory64: boolean;
      target: string;
      unmodeled_imports: string[];
      forbidden_imports: string[];
    };
    assert.equal(cli64Json.ok, true);
    assert.equal(cli64Json.memory64, true);
    assert.equal(cli64Json.target, "wasm64-wasi");
    assert.deepEqual(cli64Json.unmodeled_imports, ["env.trace_point", "wasi:clocks/wall-clock@0.2.0.now"]);
    assert.deepEqual(cli64Json.forbidden_imports, []);

    // 2. Imported memory64 (flag 0x05)
    const m64Imported = buildMemory64Wasm({
      memoryMode: "imported",
      imports: [{ mod: "wasi_snapshot_preview1", name: "proc_exit" }],
    });
    const repImp = buildForeignWasmSyscallInventory(m64Imported);
    assert.equal(repImp.ok, true);
    if (!repImp.ok) return;
    assert.equal(repImp.memory64, true);
    assert.equal(repImp.target, "wasm64-wasi");
    assert.deepEqual(repImp.conditional_syscalls, ["proc_exit"]);

    // 3. Negative: explicit memory64: false refuses memory64 module fail-closed
    const refusedOpt = buildForeignWasmSyscallInventory(m64Defined, { memory64: false });
    assert.equal(refusedOpt.ok, false);
    if (refusedOpt.ok) return;
    assert.equal(refusedOpt.code, "wasm-invalid-limits");

    // 4. Negative: malformed memory64 limits flags (0x06 invalid, 0x07 shared without threads) fail closed
    const badFlag6 = buildMemory64Wasm({
      memoryMode: "defined-min",
      memoryLimitsFlagOverride: 0x06,
      imports: [{ mod: "wasi_snapshot_preview1", name: "fd_write" }],
    });
    const repBad6 = buildForeignWasmSyscallInventory(badFlag6);
    assert.equal(repBad6.ok, false);
    if (!repBad6.ok) assert.equal(repBad6.code, "wasm-invalid-limits");

    const badFlag7 = buildMemory64Wasm({
      memoryMode: "defined-minmax",
      memoryLimitsFlagOverride: 0x07,
      imports: [{ mod: "wasi_snapshot_preview1", name: "fd_write" }],
    });
    const repBad7 = buildForeignWasmSyscallInventory(badFlag7);
    assert.equal(repBad7.ok, false);
    if (!repBad7.ok) assert.equal(repBad7.code, "wasm-invalid-limits");

    // 5. Negative: Wasm Component Model binary header (version 0x0d 0x00 0x01 0x00) still fails closed
    const componentHeader = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);
    const repComp = buildForeignWasmSyscallInventory(componentHeader);
    assert.equal(repComp.ok, false);
    if (!repComp.ok) assert.equal(repComp.code, "wasm-bad-version");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
