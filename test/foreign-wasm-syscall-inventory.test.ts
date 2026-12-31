/**
 * Toolchain-free unit + CLI tests for `zero syscalls-inventory --wasm <path>`
 * (`src/foreign/wasm-syscall-inventory.ts`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildForeignWasmSyscallInventory } from "../src/foreign/wasm-syscall-inventory.ts";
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
