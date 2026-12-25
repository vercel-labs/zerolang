import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, cli, runCli } from "./harness.ts";
import { analyzeHexText } from "../src/hex-index/analyze.ts";
import { isLocationInScope } from "../src/hex-index/scope.ts";
import { estimateTokens } from "../src/hex-index/tokens.ts";

function runCliWithEnv(args: readonly string[], env: Record<string, string>) {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
    env: { ...process.env, ...env },
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

// ---------------------------------------------------------------------------
// 1. Stable CLI surface (promoted out of --experimental)
// ---------------------------------------------------------------------------

test("index, search, slice, and --scope are stable commands listed in --help without opt-in", () => {
  const help = runCli(["--help", "--json"]);
  assert.equal(help.status, 0);
  const helpObj = JSON.parse(help.stdout) as { commands: string[]; experimental?: unknown };
  assert.equal(helpObj.commands.includes("index"), true);
  assert.equal(helpObj.commands.includes("search"), true);
  assert.equal(helpObj.commands.includes("slice"), true);
  assert.equal("experimental" in helpObj, false);

  const idxRes = runCli(["index", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "arm64"]);
  assert.equal(idxRes.status, 0, idxRes.stderr);
  assert.equal(idxRes.stdout.trimEnd().includes("\n"), false, "JSON report is one line");
  const idxOut = JSON.parse(idxRes.stdout) as { ok: boolean; routineCount: number; experimental?: string };
  assert.equal(idxOut.ok, true);
  assert.equal(idxOut.routineCount, 1);
  assert.equal("experimental" in idxOut, false);

  // Unknown flags on promoted commands fail closed with exit 2.
  const badFlag = runCli(["search", "--file", "examples/ls/src/x86_64/ls.hex", "--no-such-flag"]);
  assert.equal(badFlag.status, 2);

  // Unscoped check command runs unchanged without a scope object.
  const unscoped = runCli(["lint", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "linux-aarch64"]);
  assert.equal(unscoped.status, 0, unscoped.stderr);
  const unscopedObj = JSON.parse(unscoped.stdout) as { ok: boolean; scope?: unknown };
  assert.equal(unscopedObj.ok, true);
  assert.equal("scope" in unscopedObj, false);
});

// ---------------------------------------------------------------------------
// 2. zero index: x86-64, arm64, wasm32 (positive and negative)
// ---------------------------------------------------------------------------

test("zero index indexes x86-64 multi-routine ELF files (ls.hex and ocean.hex) with call graph and syscalls", () => {
  const lsRes = runCli(["index", "--file", "examples/ls/src/x86_64/ls.hex"]);
  assert.equal(lsRes.status, 0, lsRes.stderr);
  const ls = JSON.parse(lsRes.stdout) as {
    ok: boolean;
    target: string;
    routineCount: number;
    totalTokens: number;
    routines: Array<{
      name: string;
      span: { startLine: number; endLine: number; startOffset: number; endOffset: number; bytes: number; instructions: number };
      tokens: number;
      callers: string[];
      callees: string[];
      registers: { read: string[]; written: string[] };
      stack: { touched: boolean; minDelta: number; maxDelta: number; netDelta: number; usesFrame: boolean };
      memory: { reads: boolean; writes: boolean; readCount: number; writeCount: number; bases: string[] };
      syscalls: Array<{ offset: number; line: number; instruction: string; number: number | null; name: string | null }>;
    }>;
  };
  assert.equal(ls.ok, true);
  assert.equal(ls.target, "linux-x86_64");
  assert.ok(ls.routineCount >= 8, "ls.hex has multiple routines");
  assert.ok(ls.totalTokens > 0);

  const start = ls.routines.find((r) => r.name === "_start");
  assert.ok(start !== undefined, "_start routine present");
  assert.ok(start.callees.includes("list_dir"));
  assert.ok(start.callees.includes("open_dir"));
  assert.ok(start.callees.includes("strlen"));
  assert.equal(start.stack.touched, true);
  assert.equal(start.memory.reads, true);
  assert.equal(start.memory.writes, true);
  assert.ok(start.syscalls.some((s) => s.name === "openat" && s.number === 257));
  assert.ok(start.syscalls.some((s) => s.name === "exit_group" && s.number === 231));

  const openDir = ls.routines.find((r) => r.name === "open_dir");
  assert.ok(openDir !== undefined);
  assert.ok(openDir.callers.includes("_start"));
  assert.ok(openDir.syscalls.some((s) => s.name === "openat" && s.number === 257));

  const oceanRes = runCli(["index", "--file", "examples/ocean/src/x86_64/ocean.hex", "--compact"]);
  assert.equal(oceanRes.status, 0, oceanRes.stderr);
  assert.equal(oceanRes.stdout.trimEnd().includes("\n"), false, "--compact emits one line");

  // --raw emits a concise routine map (>15x smaller than full JSON on ocean.hex) with optional --limit.
  const oceanRawRes = runCli(["index", "--file", "examples/ocean/src/x86_64/ocean.hex", "--raw"]);
  assert.equal(oceanRawRes.status, 0, oceanRawRes.stderr);
  assert.ok(oceanRawRes.stdout.startsWith("# examples/ocean/src/x86_64/ocean.hex (linux-x86_64, "));
  assert.ok(oceanRawRes.stdout.length * 15 < oceanRes.stdout.length, "--raw index is >15x smaller on ocean.hex");
  const oceanLimitRes = runCli(["index", "--file", "examples/ocean/src/x86_64/ocean.hex", "--raw", "--limit", "5"]);
  assert.equal(oceanLimitRes.status, 0, oceanLimitRes.stderr);
  assert.ok(oceanLimitRes.stdout.includes("5/"));
  assert.ok(oceanLimitRes.stdout.includes("more routines"));

  // Negative: --limit on index without --raw exits 2; bad --limit exits 2; undecodable file exits 1.
  assert.equal(runCli(["index", "--file", "examples/wc/src/x86_64/wc.hex", "--limit", "5"]).status, 2);
  assert.equal(runCli(["index", "--file", "examples/wc/src/x86_64/wc.hex", "--raw", "--limit", "0"]).status, 2);
  const badDir = makeTempDir("zerolang-idx-raw-bad-");
  const badPath = join(badDir, "bad.hex");
  writeFileSync(badPath, "0000: 31 c0 ; xor eax, eax\n0002: cc ; int3\n");
  const badRaw = runCli(["index", "--file", badPath, "--raw"]);
  assert.equal(badRaw.status, 1);
  assert.equal((JSON.parse(badRaw.stdout) as { ok: boolean }).ok, false);

  // search --raw emits concise grep-style line-numbered matches (~2.5x+ smaller than JSON) + context lines.
  const searchJson = runCli(["search", "--file", "examples/wc/src/x86_64/wc.hex", "--mnemonic", "call"]);
  const searchRaw = runCli(["search", "--file", "examples/wc/src/x86_64/wc.hex", "--mnemonic", "call", "--raw"]);
  assert.equal(searchJson.status, 0, searchJson.stderr);
  assert.equal(searchRaw.status, 0, searchRaw.stderr);
  assert.ok(searchRaw.stdout.startsWith("# examples/wc/src/x86_64/wc.hex ("));
  assert.ok(searchRaw.stdout.includes("[print_one]"));
  assert.ok(searchRaw.stdout.length * 2 < searchJson.stdout.length, "search --raw is >2x smaller than JSON");
  const searchRawCtx = runCli(["search", "--file", "examples/wc/src/x86_64/wc.hex", "--label", "print_one", "--context", "1", "--raw"]);
  assert.equal(searchRawCtx.status, 0, searchRawCtx.stderr);
  assert.ok(searchRawCtx.stdout.includes("\n  "));
  const ocean = JSON.parse(oceanRes.stdout) as {
    ok: boolean;
    routineCount: number;
    routines: Array<{ name: string; callers: string[]; callees: string[]; syscalls: Array<{ name: string | null; number: number | null }> }>;
  };
  assert.equal(ocean.ok, true);
  assert.ok(ocean.routineCount >= 50);
  const mmap = ocean.routines.find((r) => r.name === "sys_mmap");
  assert.ok(mmap !== undefined);
  assert.ok(mmap.callers.includes("ocean_main"));
  assert.ok(mmap.syscalls.some((s) => s.name === "mmap" && s.number === 9));
});

test("zero index indexes arm64 leaves, syscalls, and multi-routine stack frames", () => {
  const nlRes = runCli([
    "index",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "linux-aarch64",
  ]);
  assert.equal(nlRes.status, 0, nlRes.stderr);
  const nl = JSON.parse(nlRes.stdout) as {
    ok: boolean;
    target: string;
    routineCount: number;
    routines: Array<{
      registers: { read: string[]; written: string[] };
      memory: { reads: boolean; writes: boolean; bases: string[] };
      internalLabels: string[];
    }>;
  };
  assert.equal(nl.ok, true);
  assert.equal(nl.target, "linux-aarch64");
  assert.equal(nl.routineCount, 1);
  assert.equal(nl.routines[0]!.memory.reads, true);
  assert.deepEqual(nl.routines[0]!.memory.bases, ["x0"]);
  assert.deepEqual(nl.routines[0]!.internalLabels, ["loop", "skip", "done"]);

  const sysRes = runCli([
    "index",
    "--file",
    "catalog/sys-arm64/openat@0.0.0/aarch64/code.hex",
    "--target",
    "arm64",
  ]);
  assert.equal(sysRes.status, 0, sysRes.stderr);
  const sys = JSON.parse(sysRes.stdout) as {
    routines: Array<{ syscalls: Array<{ instruction: string; number: number | null; name: string | null }> }>;
  };
  assert.equal(sys.routines[0]!.syscalls.length, 1);
  assert.equal(sys.routines[0]!.syscalls[0]!.instruction, "svc");
  assert.equal(sys.routines[0]!.syscalls[0]!.number, 56);
  assert.equal(sys.routines[0]!.syscalls[0]!.name, "openat");

  // Multi-routine arm64 with bl call + stp/ldp stack frame.
  const dir = makeTempDir("zero-arm64-idx-");
  const file = join(dir, "multi.hex");
  writeFileSync(
    file,
    [
      "; caller:",
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0004: 03 00 00 94 ; bl helper",
      "0008: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "000c: c0 03 5f d6 ; ret",
      "; helper:",
      "0010: 00 04 00 91 ; add x0, x0, #1",
      "0014: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const multiRes = runCli(["index", "--file", file, "--target", "arm64"]);
  assert.equal(multiRes.status, 0, multiRes.stderr);
  const multi = JSON.parse(multiRes.stdout) as {
    routineCount: number;
    routines: Array<{
      name: string;
      callers: string[];
      callees: string[];
      stack: { touched: boolean; minDelta: number; netDelta: number; usesFrame: boolean };
    }>;
  };
  assert.equal(multi.routineCount, 2);
  const caller = multi.routines.find((r) => r.name === "caller")!;
  const helper = multi.routines.find((r) => r.name === "helper")!;
  assert.deepEqual(caller.callees, ["helper"]);
  assert.deepEqual(helper.callers, ["caller"]);
  assert.equal(caller.stack.touched, true);
  assert.equal(caller.stack.minDelta, -16);
  assert.equal(caller.stack.netDelta, 0);
  assert.equal(caller.stack.usesFrame, true);
});

test("zero index indexes wasm32 modules (ocean-wasm), standalone streams, and WASI imports", () => {
  const oceanRes = runCli([
    "index",
    "--file",
    "examples/ocean-wasm/src/wasm32/ocean.hex",
    "--target",
    "wasm32",
  ]);
  assert.equal(oceanRes.status, 0, oceanRes.stderr);
  const ocean = JSON.parse(oceanRes.stdout) as {
    ok: boolean;
    target: string;
    routineCount: number;
    routines: Array<{
      name: string;
      funcIndex: number | null;
      exports: string[];
      callers: string[];
      callees: string[];
      registers: { read: string[]; written: string[] };
      memory: { reads: boolean; writes: boolean; bases: string[] };
    }>;
  };
  assert.equal(ocean.ok, true);
  assert.equal(ocean.target, "wasm32");
  assert.equal(ocean.routineCount, 14);
  const sincos = ocean.routines.find((r) => r.name === "sincos")!;
  assert.equal(sincos.funcIndex, 0);
  assert.ok(sincos.callers.includes("init_twiddles"));
  assert.ok(sincos.registers.read.includes("local.0"));
  assert.equal(sincos.memory.writes, true);
  const prepare = ocean.routines.find((r) => r.name === "prepare")!;
  assert.deepEqual(prepare.exports, ["prepare"]);

  // Standalone wasm32 instruction stream.
  const sumRes = runCli([
    "index",
    "--file",
    "test/fixtures/wasm/sum-loop.hex",
    "--target",
    "wasm32-core",
  ]);
  assert.equal(sumRes.status, 0, sumRes.stderr);
  const sum = JSON.parse(sumRes.stdout) as { ok: boolean; routineCount: number };
  assert.equal(sum.ok, true);
  assert.equal(sum.routineCount, 1);

  // Minimal wasm32-wasi module importing wasi_snapshot_preview1.proc_exit and calling it.
  const dir = makeTempDir("zero-wasi-idx-");
  const wasiFile = join(dir, "wasi.hex");
  writeFileSync(
    wasiFile,
    [
      "0000: 00 61 73 6d 01 00 00 00 ; magic + version",
      // Type section: 2 types: T0=(i32)->(), T1=()->()
      "0008: 01 08 02 60 01 7f 00 60 00 00 ; type section",
      // Import section: 1 import: "wasi_snapshot_preview1" (22) "proc_exit" (9) func type 0 (payload = 36 = 0x24 bytes)
      "0012: 02 24 01",
      "0015: 16 77 61 73 69 5f 73 6e 61 70 73 68 6f 74 5f 70 72 65 76 69 65 77 31",
      "002c: 09 70 72 6f 63 5f 65 78 69 74",
      "0036: 00 00 ; func idx 0 -> type 0",
      // Function section: 1 defined func (func 1) -> type 1
      "0038: 03 02 01 01 ; func section",
      // Export section: "_start" -> func 1
      "003c: 07 0a 01 06 5f 73 74 61 72 74 00 01 ; export _start",
      // Code section: 1 body: 0 locals, i32.const 0, call 0, end
      "0048: 0a 08 01 06 00 41 00 10 00 0b ; body",
      "",
    ].join("\n"),
  );
  const wasiRes = runCli(["index", "--file", wasiFile, "--target", "wasm32-wasi"]);
  assert.equal(wasiRes.status, 0, wasiRes.stderr);
  const wasi = JSON.parse(wasiRes.stdout) as {
    routines: Array<{
      name: string;
      funcIndex: number;
      callees: string[];
      syscalls: Array<{ name: string | null; number: number | null }>;
    }>;
  };
  assert.equal(wasi.routines.length, 1);
  assert.equal(wasi.routines[0]!.name, "_start");
  assert.equal(wasi.routines[0]!.funcIndex, 1);
  assert.deepEqual(wasi.routines[0]!.callees, ["wasi_snapshot_preview1.proc_exit"]);
  assert.equal(wasi.routines[0]!.syscalls.length, 1);
  assert.equal(wasi.routines[0]!.syscalls[0]!.name, "wasi_snapshot_preview1.proc_exit");
});

test("zero index fails closed on undecodable bytes, target mismatch, and symlinks", () => {
  const dir = makeTempDir("zero-idx-neg-");

  // Undecodable x86-64 trap byte in code span.
  const badX64 = join(dir, "bad-x64.hex");
  writeFileSync(badX64, "0000: 31 c0 ; xor eax, eax\n0002: cc ; int3\n");
  const badX64Res = runCli(["index", "--file", badX64]);
  assert.equal(badX64Res.status, 1);
  const badX64Out = JSON.parse(badX64Res.stdout) as { ok: boolean; code: string; line: number };
  assert.equal(badX64Out.ok, false);
  assert.equal(badX64Out.line, 2);

  // Undecodable arm64 truncated bytes.
  const badArm64 = join(dir, "bad-arm64.hex");
  writeFileSync(badArm64, "0000: c0 03 5f ; truncated\n");
  const badArm64Res = runCli(["index", "--file", badArm64, "--target", "arm64"]);
  assert.equal(badArm64Res.status, 1);
  assert.equal((JSON.parse(badArm64Res.stdout) as { ok: boolean }).ok, false);

  // Undecodable wasm32 illegal opcode.
  const badWasm = join(dir, "bad-wasm.hex");
  writeFileSync(badWasm, "0000: ff ; reserved opcode\n");
  const badWasmRes = runCli(["index", "--file", badWasm, "--target", "wasm32"]);
  assert.equal(badWasmRes.status, 1);
  assert.equal((JSON.parse(badWasmRes.stdout) as { ok: boolean }).ok, false);

  // Target mismatch on ELF64 header.
  const mismatch = runCli(["index", "--file", "examples/ls/src/x86_64/ls.hex", "--target", "arm64"]);
  assert.equal(mismatch.status, 1);
  assert.equal((JSON.parse(mismatch.stdout) as { code: string }).code, "target-mismatch");

  // Symlink refused.
  const linkPath = join(dir, "link.hex");
  symlinkSync(join(ROOT, "examples/ls/src/x86_64/ls.hex"), linkPath);
  const symRes = runCli(["index", "--file", linkPath]);
  assert.equal(symRes.status, 2);
});

// ---------------------------------------------------------------------------
// 3. zero search across x86-64, arm64, wasm32
// ---------------------------------------------------------------------------

test("zero search finds syscalls, mnemonics, bytes, registers, callers, callees, and comments across architectures", () => {
  // x86-64 syscall + routine caller search.
  const scRes = runCli(["search", "--file", "examples/ls/src/x86_64/ls.hex", "--syscall", "openat"]);
  assert.equal(scRes.status, 0, scRes.stderr);
  const sc = JSON.parse(scRes.stdout) as { ok: boolean; totalMatches: number; matches: Array<{ routine: string; mnemonic: string }> };
  assert.equal(sc.ok, true);
  assert.equal(sc.totalMatches, 2);
  assert.ok(sc.matches.some((m) => m.routine === "open_dir" && m.mnemonic === "syscall"));

  // x86-64 callers of sys_mmap in ocean.hex.
  const callsRes = runCli(["search", "--file", "examples/ocean/src/x86_64/ocean.hex", "--calls", "sys_mmap"]);
  assert.equal(callsRes.status, 0, callsRes.stderr);
  const calls = JSON.parse(callsRes.stdout) as { matches: Array<{ routine: string }> };
  assert.ok(calls.matches.some((m) => m.routine === "ocean_main"));

  // x86-64 exact byte search (`0f 05`).
  const bytesRes = runCli(["search", "--file", "examples/ls/src/x86_64/ls.hex", "--bytes", "0f 05", "--limit", "3"]);
  assert.equal(bytesRes.status, 0, bytesRes.stderr);
  const bytesOut = JSON.parse(bytesRes.stdout) as { totalMatches: number; returned: number; truncated: boolean };
  assert.ok(bytesOut.totalMatches > 3);
  assert.equal(bytesOut.returned, 3);
  assert.equal(bytesOut.truncated, true);

  // arm64 mnemonic + register search.
  const armRes = runCli([
    "search",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "arm64",
    "--mnemonic",
    "ldrb",
    "--reg",
    "w3",
  ]);
  assert.equal(armRes.status, 0, armRes.stderr);
  const armOut = JSON.parse(armRes.stdout) as { totalMatches: number; matches: Array<{ line: number }> };
  assert.equal(armOut.totalMatches, 1);
  assert.equal(armOut.matches[0]!.line, 3);

  // wasm32 mnemonic + label search.
  const wasmRes = runCli([
    "search",
    "--file",
    "examples/ocean-wasm/src/wasm32/ocean.hex",
    "--target",
    "wasm32",
    "--label",
    "sincos",
    "--mnemonic",
    "f32.store",
  ]);
  assert.equal(wasmRes.status, 0, wasmRes.stderr);
  const wasmOut = JSON.parse(wasmRes.stdout) as { totalMatches: number; matches: Array<{ routine: string }> };
  assert.equal(wasmOut.totalMatches, 2);
  assert.equal(wasmOut.matches[0]!.routine, "sincos");

  // Negative: no filter -> exit 2.
  const noFilter = runCli(["search", "--file", "examples/ls/src/x86_64/ls.hex"]);
  assert.equal(noFilter.status, 2);

  // Negative: bad --bytes -> exit 2.
  const badBytes = runCli(["search", "--file", "examples/ls/src/x86_64/ls.hex", "--bytes", "zz"]);
  assert.equal(badBytes.status, 2);

  // --query matching a routine name hits call sites and header line only, not every body line.
  const qRoutine = runCli(["search", "--file", "examples/wc/src/x86_64/wc.hex", "--query", "print_one"]);
  assert.equal(qRoutine.status, 0, qRoutine.stderr);
  const qObj = JSON.parse(qRoutine.stdout) as { totalMatches: number };
  assert.ok(qObj.totalMatches <= 5, `expected <=5 matches for --query print_one, got ${String(qObj.totalMatches)}`);
});

// ---------------------------------------------------------------------------
// 4. zero slice across x86-64, arm64, wasm32 (read-only proof)
// ---------------------------------------------------------------------------

test("zero slice extracts routine, label, line range, and byte range without modifying bytes", () => {
  const beforeHash = sha256File(join(ROOT, "examples/ocean/src/x86_64/ocean.hex"));

  // Slice by routine with disassembly.
  const rRes = runCli([
    "slice",
    "--file",
    "examples/ocean/src/x86_64/ocean.hex",
    "--routine",
    "sys_mmap",
    "--with-disasm",
  ]);
  assert.equal(rRes.status, 0, rRes.stderr);
  const rOut = JSON.parse(rRes.stdout) as {
    ok: boolean;
    tokens: number;
    fileTokens: number;
    text: string;
    lines: Array<{ decoded: string | null }>;
  };
  assert.equal(rOut.ok, true);
  assert.ok(rOut.tokens < rOut.fileTokens / 100);
  assert.match(rOut.text, /sys_mmap/);
  assert.equal(rOut.lines.length, 4);
  assert.equal(rOut.lines[2]!.decoded, "syscall");

  // Slice raw text output.
  const rawRes = runCli([
    "slice",
    "--file",
    "examples/ocean/src/x86_64/ocean.hex",
    "--routine",
    "sys_mmap",
    "--raw",
  ]);
  assert.equal(rawRes.status, 0);
  assert.equal(rawRes.stdout.trimEnd(), rOut.text);

  // Slice wasm32 function by export name.
  const wRes = runCli([
    "slice",
    "--file",
    "examples/ocean-wasm/src/wasm32/ocean.hex",
    "--target",
    "wasm32",
    "--routine",
    "buffer_table_ptr",
  ]);
  assert.equal(wRes.status, 0, wRes.stderr);
  const wOut = JSON.parse(wRes.stdout) as { ok: boolean; routine: { name: string }; span: { lineCount: number } };
  assert.equal(wOut.ok, true);
  assert.equal(wOut.routine.name, "buffer_table_ptr");
  assert.ok(wOut.span.lineCount > 0);

  // Slice arm64 by byte range and line range.
  const aRange = runCli([
    "slice",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "arm64",
    "--range",
    "0x08..0x18",
  ]);
  assert.equal(aRange.status, 0, aRange.stderr);
  const aRangeOut = JSON.parse(aRange.stdout) as { span: { startLine: number; endLine: number } };
  assert.equal(aRangeOut.span.startLine, 3);
  assert.equal(aRangeOut.span.endLine, 6);

  // Slice by internal label.
  const aLabel = runCli([
    "slice",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "arm64",
    "--label",
    "done",
  ]);
  assert.equal(aLabel.status, 0, aLabel.stderr);
  assert.match((JSON.parse(aLabel.stdout) as { text: string }).text, /ret/);

  // Negative: missing routine -> exit 1.
  const missing = runCli(["slice", "--file", "examples/ocean/src/x86_64/ocean.hex", "--routine", "no_such_fn"]);
  assert.equal(missing.status, 1);
  assert.equal((JSON.parse(missing.stdout) as { code: string }).code, "routine-not-found");

  // Negative: multiple selectors -> exit 2.
  const multiSel = runCli([
    "slice",
    "--file",
    "examples/ocean/src/x86_64/ocean.hex",
    "--routine",
    "sys_mmap",
    "--lines",
    "1..5",
  ]);
  assert.equal(multiSel.status, 2);

  // Verify no byte was written or moved.
  assert.equal(sha256File(join(ROOT, "examples/ocean/src/x86_64/ocean.hex")), beforeHash);
});

// ---------------------------------------------------------------------------
// 5. --scope on check commands (full check always runs, reports broken elsewhere)
// ---------------------------------------------------------------------------

test("zero lint --scope suppresses outside advisories but ALWAYS reports problems broken elsewhere", () => {
  const dir = makeTempDir("zero-scope-lint-");

  // x86-64 file with a long-encoding advisory in routine_b (outside scope) and clean routine_a (in scope).
  // `e9 00 00 00 00` is jmp rel32 +0 (long-encoding advisory, fits in rel8).
  const advFile = join(dir, "adv.hex");
  writeFileSync(
    advFile,
    [
      "; routine_a:",
      "0000: 31 c0 ; xor eax, eax",
      "0002: c3 ; ret",
      "; routine_b:",
      "0003: e9 00 00 00 00 ; jmp done",
      "; done:",
      "0008: c3 ; ret",
      "",
    ].join("\n"),
  );

  // Unscoped lint sees the advisory in routine_b.
  const fullAdv = runCli(["lint", "--file", advFile]);
  assert.equal(fullAdv.status, 0);
  const fullAdvOut = JSON.parse(fullAdv.stdout) as { advisories: unknown[] };
  assert.ok(fullAdvOut.advisories.length >= 1, "unscoped lint reports advisory in routine_b");

  // Scoped to routine_a: exit 0, outside advisory suppressed.
  const scopedAdv = runCli(["lint", "--file", advFile, "--scope", "routine_a"]);
  assert.equal(scopedAdv.status, 0, scopedAdv.stderr);
  const scopedAdvOut = JSON.parse(scopedAdv.stdout) as {
    ok: boolean;
    advisories: unknown[];
    scope: { fullCheckRan: boolean; suppressedAdvisories: number; brokenElsewhere: boolean };
  };
  assert.equal(scopedAdvOut.ok, true);
  assert.equal(scopedAdvOut.scope.fullCheckRan, true);
  assert.equal(scopedAdvOut.advisories.length, 0);
  assert.ok(scopedAdvOut.scope.suppressedAdvisories >= 1);
  assert.equal(scopedAdvOut.scope.brokenElsewhere, false);

  // Now break routine_b (comment-disagreement problem OUTSIDE routine_a).
  const brokenOutside = join(dir, "broken-outside.hex");
  writeFileSync(
    brokenOutside,
    [
      "; routine_a:",
      "0000: 31 c0 ; xor eax, eax",
      "0002: c3 ; ret",
      "; routine_b:",
      "0003: 31 c0 ; add rbx, rcx",
      "0005: c3 ; ret",
      "",
    ].join("\n"),
  );
  const brokenRes = runCli([
    "lint",
    "--file",
    brokenOutside,
    "--scope",
    "routine_a",
  ]);
  assert.equal(brokenRes.status, 1, "full check MUST fail even when breakage is outside --scope");
  const brokenOut = JSON.parse(brokenRes.stdout) as {
    ok: boolean;
    problems: Array<{ code: string; line: number }>;
    problems_in_scope: unknown[];
    problems_outside_scope: Array<{ code: string; line: number }>;
    scope: { fullCheckRan: boolean; brokenElsewhere: boolean; outsideScopeProblems: number };
  };
  assert.equal(brokenOut.ok, false);
  assert.equal(brokenOut.scope.fullCheckRan, true);
  assert.equal(brokenOut.scope.brokenElsewhere, true);
  assert.equal(brokenOut.problems_in_scope.length, 0);
  assert.equal(brokenOut.problems_outside_scope.length, 1);
  assert.equal(brokenOut.problems[0]!.code, "comment-disagreement");

  // arm64 lint --scope with broken outside comment.
  const armBroken = join(dir, "arm-broken.hex");
  writeFileSync(
    armBroken,
    [
      "; fn_a:",
      "0000: 00 00 80 d2 ; movz x0, #0",
      "0004: c0 03 5f d6 ; ret",
      "; fn_b:",
      "0008: 00 00 80 d2 ; add x1, x2, x3",
      "000c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const armLint = runCli([
    "lint",
    "--file",
    armBroken,
    "--target",
    "linux-aarch64",
    "--scope",
    "fn_a",
  ]);
  assert.equal(armLint.status, 1);
  const armLintOut = JSON.parse(armLint.stdout) as { scope: { brokenElsewhere: boolean } };
  assert.equal(armLintOut.scope.brokenElsewhere, true);

  // wasm32 lint-offsets --scope with broken ruler outside scope.
  const wasmBroken = join(dir, "wasm-broken.hex");
  writeFileSync(
    wasmBroken,
    [
      "0000: 20 00 ; local.get 0",
      "0099: 0f ; return",
      "",
    ].join("\n"),
  );
  const wasmOff = runCli([
    "lint-offsets",
    "--file",
    wasmBroken,
    "--target",
    "wasm32",
    "--scope",
    "lines:1..1",
  ]);
  assert.equal(wasmOff.status, 1);
  const wasmOffOut = JSON.parse(wasmOff.stdout) as {
    problems: Array<{ code: string }>;
    scope: { fullCheckRan: boolean; brokenElsewhere: boolean };
  };
  assert.equal(wasmOffOut.scope.fullCheckRan, true);
  assert.equal(wasmOffOut.scope.brokenElsewhere, true);
  assert.equal(wasmOffOut.problems[0]!.code, "ruler-mismatch");
});

test("verify-leaf, verify-elf, validate-wasm, and verify-wasm-leaf honor --scope without skipping full checks", () => {
  // verify-leaf: passing x86-64 leaf scoped to first 2 bytes omits later instructions.
  const leafOk = runCli([
    "verify-leaf",
    "--hex",
    "31 c0 48 83 c0 01 c3",
    "--scope",
    "0x0..0x2",
  ]);
  assert.equal(leafOk.status, 0, leafOk.stderr);
  const leafOkOut = JSON.parse(leafOk.stdout) as {
    ok: boolean;
    instructions: Array<{ offset: number }>;
    scope: { fullCheckRan: boolean; omittedInstructions: number; brokenElsewhere: boolean };
  };
  assert.equal(leafOkOut.ok, true);
  assert.equal(leafOkOut.scope.fullCheckRan, true);
  assert.equal(leafOkOut.instructions.length, 1);
  assert.equal(leafOkOut.scope.omittedInstructions, 2);

  // verify-leaf: failing x86-64 leaf where `syscall` (0f 05) is OUTSIDE scope MUST still fail!
  const leafFail = runCli([
    "verify-leaf",
    "--hex",
    "31 c0 0f 05 c3",
    "--scope",
    "0x0..0x2",
  ]);
  assert.equal(leafFail.status, 1);
  const leafFailOut = JSON.parse(leafFail.stdout) as {
    ok: boolean;
    offset: number;
    scope: { fullCheckRan: boolean; failureInScope: boolean; brokenElsewhere: boolean };
  };
  assert.equal(leafFailOut.ok, false);
  assert.equal(leafFailOut.offset, 2);
  assert.equal(leafFailOut.scope.fullCheckRan, true);
  assert.equal(leafFailOut.scope.failureInScope, false);
  assert.equal(leafFailOut.scope.brokenElsewhere, true);

  // verify-leaf arm64: passing leaf with --scope.
  const armLeafOk = runCli([
    "verify-leaf",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "linux-aarch64",
    "--scope",
    "0x0..0x10",
  ]);
  assert.equal(armLeafOk.status, 0, armLeafOk.stderr);
  assert.equal((JSON.parse(armLeafOk.stdout) as { ok: boolean }).ok, true);

  // verify-elf: create an elf64-pie project and run verify-elf --scope leaf_main.
  const dir = makeTempDir("zero-scope-elf-");
  const projDir = join(dir, "proj");
  const createRes = runCli(["create", projDir, "--template", "elf64-pie"]);
  assert.equal(createRes.status, 0, createRes.stderr);
  const elfRes = runCli([
    "verify-elf",
    "--elf",
    join(projDir, "app"),
    "--project",
    projDir,
    "--scope",
    "leaf_main",
  ]);
  assert.equal(elfRes.status, 0, elfRes.stderr);
  const elfOut = JSON.parse(elfRes.stdout) as {
    ok: boolean;
    scope: { fullCheckRan: boolean; omittedRegions: number; brokenElsewhere: boolean };
  };
  assert.equal(elfOut.ok, true);
  assert.equal(elfOut.scope.fullCheckRan, true);
  assert.ok(elfOut.scope.omittedRegions > 0, "unrelated ELF regions omitted");

  // validate-wasm: passing module with --scope prepare.
  const vwRes = runCli([
    "validate-wasm",
    "--file",
    "examples/ocean-wasm/src/wasm32/ocean.hex",
    "--scope",
    "prepare",
  ]);
  assert.equal(vwRes.status, 0, vwRes.stderr);
  const vwOut = JSON.parse(vwRes.stdout) as { ok: boolean; scope: { fullCheckRan: boolean; name: string } };
  assert.equal(vwOut.ok, true);
  assert.equal(vwOut.scope.fullCheckRan, true);
  assert.equal(vwOut.scope.name, "prepare");

  // verify-wasm-leaf: passing leaf body (`00 20 00 20 01 6a 0b` = (i32, i32) -> i32 add) with --scope,
  // and failing leaf where violation is OUTSIDE --scope must still fail.
  const vwlRes = runCli([
    "verify-wasm-leaf",
    "--hex",
    "00 20 00 20 01 6a 0b",
    "--scope",
    "0x0..0x4",
  ]);
  assert.equal(vwlRes.status, 0, vwlRes.stderr);
  assert.equal((JSON.parse(vwlRes.stdout) as { ok: boolean }).ok, true);

  const vwlFail = runCli([
    "verify-wasm-leaf",
    "--hex",
    "00 20 00 20 01 6a 40 00 0b",
    "--scope",
    "0x0..0x4",
  ]);
  assert.equal(vwlFail.status, 1);
  const vwlFailOut = JSON.parse(vwlFail.stdout) as {
    ok: boolean;
    scope: { fullCheckRan: boolean; brokenElsewhere: boolean };
  };
  assert.equal(vwlFailOut.ok, false);
  assert.equal(vwlFailOut.scope.fullCheckRan, true);
  assert.equal(vwlFailOut.scope.brokenElsewhere, true);

  // Negative: unknown routine name in --scope refuses with scope-not-found (exit 1).
  const badScope = runCli([
    "lint",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "linux-aarch64",
    "--scope",
    "missing_routine",
  ]);
  assert.equal(badScope.status, 1);
  assert.equal((JSON.parse(badScope.stdout) as { code: string }).code, "scope-not-found");

  // Negative: invalid --scope syntax refuses with exit 2.
  const syntaxScope = runCli([
    "lint",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "linux-aarch64",
    "--scope",
    "0x20..0x10",
  ]);
  assert.equal(syntaxScope.status, 2);

  // Negative: verify-leaf --scope refuses unsupported foreign-ABI / ELF / rodata flags fail-closed (exit 2).
  for (const extra of [
    ["--abi", "sysv-x86_64"],
    ["--signature", "u64(u64)"],
    ["--caller-stack-bytes", "16"],
    ["--rodata-hex", "00"],
    ["--elf", "examples/wc/src/x86_64/wc.hex"],
  ]) {
    const badCombo = runCli([
      "verify-leaf",
      "--hex",
      "31 c0 c3",
      "--scope",
      "0x0..0x2",
      ...extra,
    ]);
    assert.equal(badCombo.status, 2, `verify-leaf --scope with ${extra[0]} must fail closed`);
    assert.ok(badCombo.stderr.includes(extra[0] as string));
  }
});

// ---------------------------------------------------------------------------
// 6. 0grep-size (~367k tokens) scaling & navigation measurement
// ---------------------------------------------------------------------------

function buildZeroGrepScaleFixture(routineCount: number, targetRoutineIdx: number): string {
  // Each routine is ~85 lines of valid decodable x86-64 instructions (~1,650 tokens),
  // so 222 routines yields ~367k tokens in a single .hex file.
  const lines: string[] = [];
  lines.push("; Synthetic 0grep-scale single .hex benchmark fixture (Linux x86-64)");
  lines.push("; code:");
  let offset = 0;

  function emit(hex: string, comment: string): void {
    const byteCount = hex.trim().split(/\s+/).length;
    lines.push(`${offset.toString(16).padStart(6, "0")}: ${hex.padEnd(28, " ")} ; ${comment}`);
    offset += byteCount;
  }

  for (let r = 0; r < routineCount; r++) {
    const name = r === targetRoutineIdx ? "scan_open_input" : `worker_pass_${String(r).padStart(3, "0")}`;
    lines.push(`; ${name}:`);
    emit("55", "push rbp");
    emit("48 89 e5", "mov rbp, rsp");
    emit("48 83 ec 10", "sub rsp, 16");
    emit("48 89 7d f8", "mov [rbp-8], rdi");
    emit("48 89 75 f0", "mov [rbp-16], rsi");
    emit("31 c0", "xor eax, eax");
    if (r === targetRoutineIdx) {
      // Unique openat syscall inside the needle routine.
      emit("b8 01 01 00 00", "mov eax, 257 ; SYS_openat");
      emit("bf 9c ff ff ff", "mov edi, -100 ; AT_FDCWD");
      emit("31 d2", "xor edx, edx ; O_RDONLY");
      emit("45 31 d2", "xor r10d, r10d");
      emit("0f 05", "syscall");
    }
    // 70 realistic body instructions per routine.
    for (let k = 0; k < 70; k++) {
      const m = k % 7;
      if (m === 0) emit("48 83 c0 01", `add rax, 1 ; step ${String(k)} in ${name}`);
      else if (m === 1) emit("48 01 f0", `add rax, rsi ; accumulate byte count ${String(k)}`);
      else if (m === 2) emit("48 31 d0", `xor rax, rdx ; mix state word ${String(k)}`);
      else if (m === 3) emit("48 8b 4d f8", `mov rcx, [rbp-8] ; reload base ptr ${String(k)}`);
      else if (m === 4) emit("48 83 c1 08", `add rcx, 8 ; advance window cursor ${String(k)}`);
      else if (m === 5) emit("48 89 4d f8", `mov [rbp-8], rcx ; store updated cursor ${String(k)}`);
      else emit("48 39 f0", `cmp rax, rsi ; compare remaining length ${String(k)}`);
    }
    emit("48 83 c4 10", "add rsp, 16");
    emit("5d", "pop rbp");
    emit("c3", "ret");
  }
  return lines.join("\n") + "\n";
}

test("0grep-size (~367k tokens) single .hex navigation reads dramatically fewer tokens", () => {
  const dir = makeTempDir("zero-0grep-scale-");
  const bigFile = join(dir, "0grep-scale.hex");
  const content = buildZeroGrepScaleFixture(127, 83);
  writeFileSync(bigFile, content);

  const wholeFileTokens = estimateTokens(content);
  assert.ok(wholeFileTokens >= 355_000 && wholeFileTokens <= 380_000, `expected ~367k tokens, got ${String(wholeFileTokens)}`);
  const beforeHash = sha256File(bigFile);

  // Navigation task: locate the routine issuing `openat` and read only that routine's code.
  const searchRes = runCli([
    "search",
    "--file",
    bigFile,
    "--syscall",
    "openat",
    "--compact",
  ]);
  assert.equal(searchRes.status, 0, searchRes.stderr);
  const searchOut = JSON.parse(searchRes.stdout) as {
    totalMatches: number;
    matches: Array<{ routine: string; line: number }>;
  };
  assert.equal(searchOut.totalMatches, 1);
  assert.equal(searchOut.matches[0]!.routine, "scan_open_input");

  const sliceRes = runCli([
    "slice",
    "--file",
    bigFile,
    "--routine",
    searchOut.matches[0]!.routine,
    "--compact",
  ]);
  assert.equal(sliceRes.status, 0, sliceRes.stderr);
  const sliceOut = JSON.parse(sliceRes.stdout) as {
    ok: boolean;
    routine: { name: string; syscalls: Array<{ name: string | null }> };
    tokens: number;
  };
  assert.equal(sliceOut.ok, true);
  assert.equal(sliceOut.routine.name, "scan_open_input");
  assert.equal(sliceOut.routine.syscalls[0]!.name, "openat");

  const afterTokens = estimateTokens(searchRes.stdout) + estimateTokens(sliceRes.stdout);
  assert.ok(afterTokens < wholeFileTokens / 50, `expected >=50x token reduction, got ${String(wholeFileTokens)} -> ${String(afterTokens)}`);

  // Verify index also succeeds cleanly on the full ~367k-token file.
  const idxRes = runCli(["index", "--file", bigFile, "--compact"]);
  assert.equal(idxRes.status, 0, idxRes.stderr);
  const idxOut = JSON.parse(idxRes.stdout) as { ok: boolean; routineCount: number; totalTokens: number };
  assert.equal(idxOut.ok, true);
  assert.equal(idxOut.routineCount, 127);
  assert.equal(idxOut.totalTokens, wholeFileTokens);

  // Confirm read-only: file untouched.
  assert.equal(sha256File(bigFile), beforeHash);
});

// ---------------------------------------------------------------------------
// 7. Regression tests for PR #610 Security Review & code review findings
// ---------------------------------------------------------------------------

test("security regression 1: single long source line with thousands of call targets runs in linear time", () => {
  // 2,500 chained `call +0` instructions (`e8 00 00 00 00`) + `ret` (`c3`) packed on ONE line:
  // creates 2,501 distinct routine entries sharing line 1.
  const callCount = 2500;
  const lineBody = "e8 00 00 00 00 ".repeat(callCount) + "c3";
  const text = `0000: ${lineBody} ; packed calls\n`;
  const expectedLineTokens = estimateTokens(`0000: ${lineBody} ; packed calls`);

  const t0 = performance.now();
  const analyzed = analyzeHexText(text, "packed.hex", "linux-x86_64", null);
  const elapsedMs = performance.now() - t0;

  assert.equal(analyzed.ok, true);
  if (analyzed.ok) {
    assert.equal(analyzed.analyzed.summary.routineCount, callCount + 1);
    assert.equal(analyzed.analyzed.summary.routines[0]!.tokens, expectedLineTokens);
    assert.equal(analyzed.analyzed.summary.routines[callCount]!.tokens, expectedLineTokens);
    assert.ok(elapsedMs < 5000, `expected linear-time analysis under 5000ms, took ${String(Math.round(elapsedMs))}ms`);
  }
});

test("security regression 2: scoped verify-wasm-leaf reads `self` and refuses nonzero self-recursion and missing `self`", () => {
  const dir = makeTempDir("zero-wasm-self-");

  // Call context declaring `self: 2` with callee 2 matching (i32, i32) -> i32.
  const validCalls = join(dir, "calls-self2.json");
  writeFileSync(
    validCalls,
    JSON.stringify({
      self: 2,
      callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: true }],
    }),
  );

  // Leaf body calling function 2 (`00` locals, `local.get 0`, `local.get 1`, `call 2`, `end`).
  const selfCallRes = runCli([
    "verify-wasm-leaf",
    "--hex",
    "00 20 00 20 01 10 02 0b",
    "--calls",
    validCalls,
    "--scope",
    "0x0..0x8",
  ]);
  assert.equal(selfCallRes.status, 1, "self-calling body at nonzero self=2 MUST be refused");
  const selfCallOut = JSON.parse(selfCallRes.stdout) as { ok: boolean; code: string };
  assert.equal(selfCallOut.ok, false);
  assert.equal(selfCallOut.code, "call-cycle");

  // Malformed call context using `selfIndex` instead of `self` MUST be refused (exit 2), never default to 0.
  const badCalls = join(dir, "calls-missing-self.json");
  writeFileSync(
    badCalls,
    JSON.stringify({
      selfIndex: 2,
      callees: [{ index: 2, params: ["i32", "i32"], results: ["i32"], calls: [], pure: true }],
    }),
  );
  const badCallsRes = runCli([
    "verify-wasm-leaf",
    "--hex",
    "00 20 00 20 01 10 02 0b",
    "--calls",
    badCalls,
    "--scope",
    "0x0..0x8",
  ]);
  assert.equal(badCallsRes.status, 2, "missing `self` field MUST be rejected as usage error");
});

test("review regression 1: byte-range scopes exclude out-of-range offsets on an overlapping source line", () => {
  // Direct unit check on isLocationInScope.
  const byteScope = {
    spec: "0x0..0x2",
    kind: "bytes" as const,
    name: null,
    origin: 0,
    startOffset: 0,
    endOffset: 2,
    startLine: 1,
    endLine: 1,
  };
  assert.equal(isLocationInScope(byteScope, 1, 0), true);
  assert.equal(isLocationInScope(byteScope, 1, 2), false);

  // CLI end-to-end check: line 1 holds `e9 00 00 00 00` (long-encoding advisory at offset 0)
  // followed by `c3` (offset 5) on the SAME line. Scoping to 0x5..0x6 overlaps line 1 but excludes offset 0.
  const dir = makeTempDir("zero-scope-bytes-");
  const file = join(dir, "same-line.hex");
  writeFileSync(file, "0000: e9 00 00 00 00 c3 ; packed\n");

  const outOfRange = runCli(["lint", "--file", file, "--scope", "0x5..0x6"]);
  assert.equal(outOfRange.status, 0, outOfRange.stderr);
  const outObj = JSON.parse(outOfRange.stdout) as {
    advisories: unknown[];
    scope: { suppressedAdvisories: number };
  };
  assert.equal(outObj.advisories.length, 0);
  assert.equal(outObj.scope.suppressedAdvisories, 1);

  const inRange = runCli(["lint", "--file", file, "--scope", "0x0..0x5"]);
  assert.equal(inRange.status, 0, inRange.stderr);
  const inObj = JSON.parse(inRange.stdout) as {
    advisories: Array<{ instructionOffset: number }>;
    scope: { suppressedAdvisories: number };
  };
  assert.equal(inObj.advisories.length, 1);
  assert.equal(inObj.advisories[0]!.instructionOffset, 0);
  assert.equal(inObj.scope.suppressedAdvisories, 0);
});

test("review regression 2: combining --bytes with --mnemonic, --reg, or --syscall enforces logical AND", () => {
  // All `0f 05` bytes in ls.hex vs those specifically invoking `openat`.
  const allSyscalls = runCli(["search", "--file", "examples/ls/src/x86_64/ls.hex", "--bytes", "0f 05"]);
  assert.equal(allSyscalls.status, 0, allSyscalls.stderr);
  const allCount = (JSON.parse(allSyscalls.stdout) as { totalMatches: number }).totalMatches;
  assert.ok(allCount > 2);

  const onlyOpenat = runCli([
    "search",
    "--file",
    "examples/ls/src/x86_64/ls.hex",
    "--bytes",
    "0f 05",
    "--syscall",
    "openat",
  ]);
  assert.equal(onlyOpenat.status, 0, onlyOpenat.stderr);
  const openatOut = JSON.parse(onlyOpenat.stdout) as {
    totalMatches: number;
    matches: Array<{ routine: string; mnemonic: string | null }>;
  };
  assert.equal(openatOut.totalMatches, 2);
  assert.equal(openatOut.matches[0]!.mnemonic, "syscall");

  // Contradictory conjunction (`0f 05` is `syscall`, not `add`) must return 0 matches.
  const impossible = runCli([
    "search",
    "--file",
    "examples/ls/src/x86_64/ls.hex",
    "--bytes",
    "0f 05",
    "--mnemonic",
    "add",
  ]);
  assert.equal(impossible.status, 0, impossible.stderr);
  assert.equal((JSON.parse(impossible.stdout) as { totalMatches: number }).totalMatches, 0);

  // Register conjunction on `31 c0` (`xor eax, eax` touches `rax`, not `rbx`).
  const dir = makeTempDir("zero-search-conj-");
  const leaf = join(dir, "leaf.hex");
  writeFileSync(leaf, "0000: 31 c0 ; xor eax, eax\n0002: c3 ; ret\n");
  const wrongReg = runCli([
    "search",
    "--file",
    leaf,
    "--bytes",
    "31 c0",
    "--reg",
    "rbx",
  ]);
  assert.equal(wrongReg.status, 0);
  assert.equal((JSON.parse(wrongReg.stdout) as { totalMatches: number }).totalMatches, 0);

  const rightReg = runCli([
    "search",
    "--file",
    leaf,
    "--bytes",
    "31 c0",
    "--mnemonic",
    "xor",
    "--reg",
    "rax",
  ]);
  assert.equal(rightReg.status, 0);
  const rightOut = JSON.parse(rightReg.stdout) as {
    totalMatches: number;
    matches: Array<{ mnemonic: string | null }>;
  };
  assert.equal(rightOut.totalMatches, 1);
  assert.equal(rightOut.matches[0]!.mnemonic, "xor");
});

test("review regression 3: verify-leaf --scope aligns nonzero byte rulers with zero-based verifier offsets", () => {
  const dir = makeTempDir("zero-ruler-scope-");

  // Valid leaf starting at ruler 0x1000: 3 instructions at 0x1000 (2B), 0x1002 (4B), 0x1006 (1B).
  const okFile = join(dir, "ok-1000.hex");
  writeFileSync(
    okFile,
    [
      "1000: 31 c0 ; xor eax, eax",
      "1002: 48 83 c0 01 ; add rax, 1",
      "1006: c3 ; ret",
      "",
    ].join("\n"),
  );
  const okRes = runCli([
    "verify-leaf",
    "--file",
    okFile,
    "--scope",
    "0x1000..0x1006",
  ]);
  assert.equal(okRes.status, 0, okRes.stderr);
  const okOut = JSON.parse(okRes.stdout) as {
    ok: boolean;
    instructions: Array<{ offset: number }>;
    scope: { omittedInstructions: number; brokenElsewhere: boolean };
  };
  assert.equal(okOut.ok, true);
  assert.deepEqual(okOut.instructions.map((i) => i.offset), [0, 2]);
  assert.equal(okOut.scope.omittedInstructions, 1);
  assert.equal(okOut.scope.brokenElsewhere, false);

  // Failing leaf starting at ruler 0x1000 with disallowed `syscall` (`0f 05`) at ruler 0x1002 (verifier offset 2).
  const failFile = join(dir, "fail-1000.hex");
  writeFileSync(
    failFile,
    [
      "1000: 31 c0 ; xor eax, eax",
      "1002: 0f 05 ; syscall",
      "1004: c3 ; ret",
      "",
    ].join("\n"),
  );
  const failIn = runCli([
    "verify-leaf",
    "--file",
    failFile,
    "--scope",
    "0x1000..0x1004",
  ]);
  assert.equal(failIn.status, 1);
  const failInOut = JSON.parse(failIn.stdout) as {
    scope: { failureInScope: boolean; brokenElsewhere: boolean };
  };
  assert.equal(failInOut.scope.failureInScope, true);
  assert.equal(failInOut.scope.brokenElsewhere, false);

  const failOut = runCli([
    "verify-leaf",
    "--file",
    failFile,
    "--scope",
    "0x1000..0x1002",
  ]);
  assert.equal(failOut.status, 1);
  const failOutObj = JSON.parse(failOut.stdout) as {
    scope: { failureInScope: boolean; brokenElsewhere: boolean };
  };
  assert.equal(failOutObj.scope.failureInScope, false);
  assert.equal(failOutObj.scope.brokenElsewhere, true);
});

test("scoped verify-elf enforces project ISA profile allowlist identically to unscoped verify-elf", () => {
  const dir = makeTempDir("zero-scope-elf-profile-");
  const proj = join(dir, "proj");
  const created = runCli(["new", proj, "--template", "elf64-pie"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  // Patch leaf_main directly in proj/app with an instruction disallowed under zerolang-leaf-v1:
  // `66 0f ef c0 c3` (`pxor xmm0, xmm0; ret`, SSE2 not permitted in scalar leaf profile).
  const projJsonPath = join(proj, "project.json");
  const projJson = JSON.parse(readFileSync(projJsonPath, "utf8")) as {
    ranges: Array<{ range_id: string; file_offset: number; capacity: number; used_length: number }>;
  };
  const range = projJson.ranges.find((r) => r.range_id === "leaf_main");
  assert.ok(range !== undefined, "elf64-pie template has leaf_main range");
  const appPath = join(proj, "app");
  const appBytes = Buffer.from(readFileSync(appPath));
  const disallowed = [0x66, 0x0f, 0xef, 0xc0, 0xc3];
  for (let i = 0; i < range.capacity; i++) {
    appBytes[range.file_offset + i] = i < disallowed.length ? disallowed[i]! : 0xcc;
  }
  writeFileSync(appPath, appBytes);
  range.used_length = disallowed.length;
  writeFileSync(projJsonPath, JSON.stringify(projJson, null, 2));

  const unscoped = runCli(["verify-elf", "--elf", appPath, "--project", proj]);
  assert.equal(unscoped.status, 1, unscoped.stdout + unscoped.stderr);
  const unscopedBody = JSON.parse(unscoped.stdout) as { ok: boolean; code: string };
  assert.equal(unscopedBody.ok, false);

  const scoped = runCli(["verify-elf", "--elf", appPath, "--project", proj, "--scope", "leaf_main"]);
  assert.equal(scoped.status, 1, scoped.stdout + scoped.stderr);
  const scopedBody = JSON.parse(scoped.stdout) as {
    ok: boolean;
    code: string;
    scope: { fullCheckRan: boolean };
  };
  assert.equal(scopedBody.ok, false);
  assert.equal(scopedBody.code, unscopedBody.code);
  assert.equal(scopedBody.scope.fullCheckRan, true);
});

test("scoped verify-wasm-leaf refuses unchecked parameter dereference identically to unscoped CLI", () => {
  const dir = makeTempDir("zero-scope-wasm-abi-");
  // Exported read_byte(ptr: i32, len: i32) -> i32:
  //   local.get 1; if (result i32) local.get 0; i32.load8_u 0 0; else i32.const 0; end; end
  // Without explicit --assume-leaf-abi, ptr is unchecked and must be refused both unscoped and scoped.
  const hexSrc = [
    "0000: 00 61 73 6d 01 00 00 00",
    "0008: 01 07 01 60 02 7f 7f 01 7f",
    "0011: 03 02 01 00",
    "0015: 05 04 01 01 01 01",
    "001b: 07 0d 01 09 72 65 61 64 5f 62 79 74 65 00 00",
    "002a: 0a 11 01 0f 00 20 01 04 7f 20 00 2d 00 00 05 41 00 0b 0b",
    "",
  ].join("\n");
  const hexPath = join(dir, "unchecked.hex");
  const wasmPath = join(dir, "unchecked.wasm");
  writeFileSync(hexPath, hexSrc);
  const packed = runCli(["pack", "--file", hexPath, "--out", wasmPath]);
  assert.equal(packed.status, 0, packed.stdout + packed.stderr);
  assert.equal(
    runCli(["validate-wasm", "--target", "wasm32-core", "--wasm", wasmPath]).status,
    0,
    "fixture must be a valid wasm32-core module",
  );

  const unscoped = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-core"]);
  assert.equal(unscoped.status, 1, unscoped.stdout + unscoped.stderr);
  const unscopedBody = JSON.parse(unscoped.stdout) as { ok: boolean; code: string; violatedInvariant?: string | null };
  assert.equal(unscopedBody.ok, false);
  assert.equal(unscopedBody.code, "memory-out-of-bounds");

  const scoped = runCli([
    "verify-wasm-leaf",
    "--wasm",
    wasmPath,
    "--target",
    "wasm32-core",
    "--scope",
    "read_byte",
  ]);
  assert.equal(scoped.status, 1, scoped.stdout + scoped.stderr);
  const scopedBody = JSON.parse(scoped.stdout) as {
    ok: boolean;
    code: string;
    scope: { fullCheckRan: boolean };
  };
  assert.equal(scopedBody.ok, false);
  assert.equal(scopedBody.code, unscopedBody.code);
  assert.equal(scopedBody.scope.fullCheckRan, true);
});

test("zero index reports direct and transitive routine clobber sets excluding saved-and-restored registers", () => {
  const dir = makeTempDir("zl-index-clobbers-");
  const armPath = join(dir, "clobbers-arm64.hex");
  writeFileSync(
    armPath,
    [
      "; caller:",
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0004: 8a 00 80 d2 ; movz x10, #4",
      "0008: 03 00 00 94 ; bl mid",
      "000c: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0010: c0 03 5f d6 ; ret",
      "; mid:",
      "0014: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0018: 03 00 00 94 ; bl leaf",
      "001c: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0020: c0 03 5f d6 ; ret",
      "; leaf:",
      "0024: ea 00 80 d2 ; movz x10, #7",
      "0028: 33 01 80 d2 ; movz x19, #9",
      "002c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );

  const res = runCli(["index", "--file", armPath, "--target", "linux-aarch64"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const body = JSON.parse(res.stdout) as {
    ok: boolean;
    routines: Array<{ name: string; registers: { read: string[]; written: string[]; clobbers: string[] } }>;
  };
  assert.equal(body.ok, true);
  const caller = body.routines.find((r) => r.name === "caller");
  const mid = body.routines.find((r) => r.name === "mid");
  const leaf = body.routines.find((r) => r.name === "leaf");
  assert.ok(caller && mid && leaf);

  // leaf writes x10 and x19 without saving either.
  assert.deepEqual(leaf.registers.clobbers, ["x10", "x19"]);
  // mid saves/restores x19 and x30, so only leaf's x10 propagates out of mid.
  assert.deepEqual(mid.registers.clobbers, ["x10"]);
  // caller saves/restores x29 and x30, and writes/inherits x10.
  assert.deepEqual(caller.registers.clobbers, ["x10"]);

  // Narrow 32-bit w19 save/reload does not preserve 64-bit x19, and tail-call callee clobbers escape
  // even when a routine restores x19 along its own ret path.
  const edgePath = join(dir, "clobbers-edge-arm64.hex");
  writeFileSync(
    edgePath,
    [
      "; narrow_helper:",
      "0000: ff 43 00 d1 ; sub sp, sp, #16",
      "0004: f3 03 00 b9 ; str w19, [sp]",
      "0008: 33 01 80 d2 ; movz x19, #9",
      "000c: f3 03 40 b9 ; ldr w19, [sp]",
      "0010: ff 43 00 91 ; add sp, sp, #16",
      "0014: c0 03 5f d6 ; ret",
      "; tail_leaf:",
      "0018: 33 01 80 d2 ; movz x19, #9",
      "001c: c0 03 5f d6 ; ret",
      "; mid_tail:",
      "0020: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0024: 80 00 00 b4 ; cbz x0, fast_tail",
      "0028: 33 01 80 d2 ; movz x19, #9",
      "002c: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0030: c0 03 5f d6 ; ret",
      "; fast_tail:",
      "0034: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0038: f8 ff ff 17 ; b tail_leaf",
      "",
    ].join("\n"),
  );
  const edgeRes = runCli(["index", "--file", edgePath, "--target", "linux-aarch64"]);
  assert.equal(edgeRes.status, 0, edgeRes.stdout + edgeRes.stderr);
  const edgeBody = JSON.parse(edgeRes.stdout) as {
    ok: boolean;
    routines: Array<{ name: string; callees: string[]; registers: { clobbers: string[] } }>;
  };
  const narrowHelper = edgeBody.routines.find((r) => r.name === "narrow_helper");
  const midTail = edgeBody.routines.find((r) => r.name === "mid_tail");
  assert.ok(narrowHelper && midTail);
  assert.ok(midTail.callees.includes("tail_leaf"), "mid_tail must record tail_leaf as a separate callee");
  assert.ok(narrowHelper.registers.clobbers.includes("x19"), "32-bit w19 save/load must not preserve x19");
  assert.ok(midTail.registers.clobbers.includes("x19"), "tail callee x19 clobber must propagate through mid_tail");

  // x86-64 push/pop preservation excludes saved-and-restored rbx from clobbers while keeping rax.
  const x64Path = join(dir, "clobbers-x64.hex");
  writeFileSync(
    x64Path,
    [
      "; preserve_rbx:",
      "0000: 53          ; push rbx",
      "0001: bb 07 00 00 00 ; mov ebx, 7",
      "0006: b8 01 00 00 00 ; mov eax, 1",
      "000b: 5b          ; pop rbx",
      "000c: c3          ; ret",
      "",
    ].join("\n"),
  );
  const x64Res = runCli(["index", "--file", x64Path, "--target", "linux-x86_64"]);
  assert.equal(x64Res.status, 0, x64Res.stdout + x64Res.stderr);
  const x64Body = JSON.parse(x64Res.stdout) as {
    ok: boolean;
    routines: Array<{ name: string; registers: { written: string[]; clobbers: string[] } }>;
  };
  const x64Routine = x64Body.routines.find((r) => r.name === "preserve_rbx");
  assert.ok(x64Routine);
  assert.ok(x64Routine.registers.written.includes("rbx"));
  assert.deepEqual(x64Routine.registers.clobbers, ["rax"]);

  // Exhausting the clobber-propagation work budget fails closed instead of returning partial clobbers.
  const armText = readFileSync(armPath, "utf8");
  const budgetFail = analyzeHexText(armText, armPath, "linux-aarch64", null, 1);
  assert.equal(budgetFail.ok, false);
  if (budgetFail.ok === false) {
    assert.equal(budgetFail.code, "analysis-budget-exceeded");
    assert.match(budgetFail.message, /analysis budget exceeded/);
  }
});
