import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, cli, runCli } from "../harness.ts";
import { EXPERIMENTAL_ENV } from "../../src/experimental/registry.ts";
import { analyzeHexText } from "../../src/experimental/hex-index/analyze.ts";
import { isLocationInScope } from "../../src/experimental/hex-index/scope.ts";
import { estimateTokens } from "../../src/experimental/hex-index/tokens.ts";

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
// 1. Experimental flag gate
// ---------------------------------------------------------------------------

test("hex-index commands stay hidden without opt-in and appear in --help with --experimental=hex-index", () => {
  for (const cmd of ["index", "search", "slice"]) {
    const res = runCli([cmd, "--file", "examples/ls/src/x86_64/ls.hex"]);
    assert.equal(res.status, 2, `${cmd} without experimental flag exits 2`);
    assert.equal(res.stdout, "");
    const err = JSON.parse(res.stderr) as { ok: boolean; error: string; command: string };
    assert.equal(err.ok, false);
    assert.equal(err.error, "unknown-command");
    assert.equal(err.command, cmd);
  }

  // Stable --help --json must not include experimental commands or experimental array.
  const help = runCli(["--help", "--json"]);
  assert.equal(help.status, 0);
  const helpObj = JSON.parse(help.stdout) as { commands: string[]; experimental?: unknown };
  assert.equal(helpObj.commands.includes("index"), false);
  assert.equal(helpObj.commands.includes("search"), false);
  assert.equal(helpObj.commands.includes("slice"), false);
  assert.equal("experimental" in helpObj, false);

  // With --experimental=hex-index, --help --json lists hex-index under experimental.
  const optInHelp = runCli(["--experimental=hex-index", "--help", "--json"]);
  assert.equal(optInHelp.status, 0);
  const optInObj = JSON.parse(optInHelp.stdout) as {
    commands: string[];
    experimental: Array<{ name: string; commands: string[] }>;
  };
  assert.deepEqual(optInObj.commands, helpObj.commands);
  assert.equal(optInObj.experimental.length, 1);
  assert.equal(optInObj.experimental[0]!.name, "hex-index");
  assert.deepEqual(optInObj.experimental[0]!.commands, ["index", "search", "slice"]);
});

test("--experimental=hex-index works before/after command, in env, and stamps experimental field", () => {
  const forms: readonly (readonly string[])[] = [
    ["--experimental=hex-index", "index", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "arm64"],
    ["index", "--experimental=hex-index", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "arm64"],
    ["--experimental=hex-index,hex-index", "index", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "arm64"],
  ];
  for (const argv of forms) {
    const res = runCli(argv);
    assert.equal(res.status, 0, `expected exit 0 for ${argv.join(" ")}, stderr=${res.stderr}`);
    assert.equal(res.stdout.trimEnd().includes("\n"), false, "experimental JSON report is one line");
    const out = JSON.parse(res.stdout) as { ok: boolean; routineCount: number; experimental: string };
    assert.equal(out.ok, true);
    assert.equal(out.routineCount, 1);
    assert.equal(out.experimental, "hex-index");
  }

  // Env var opt-in via ZERO_EXPERIMENTAL=hex-index.
  const envRes = runCliWithEnv(
    ["index", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "arm64"],
    { [EXPERIMENTAL_ENV]: "hex-index" },
  );
  assert.equal(envRes.status, 0, envRes.stderr);
  const envOut = JSON.parse(envRes.stdout) as { ok: boolean; experimental: string };
  assert.equal(envOut.ok, true);
  assert.equal(envOut.experimental, "hex-index");

  // Unscoped check command under --experimental=hex-index falls through to stable lint unchanged.
  const fallthrough = runCli([
    "--experimental=hex-index",
    "lint",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "linux-aarch64",
  ]);
  assert.equal(fallthrough.status, 0, fallthrough.stderr);
  const ftObj = JSON.parse(fallthrough.stdout) as { ok: boolean; scope?: unknown };
  assert.equal(ftObj.ok, true);
  assert.equal("scope" in ftObj, false);
});

// ---------------------------------------------------------------------------
// 2. zero index: x86-64, arm64, wasm32 (positive and negative)
// ---------------------------------------------------------------------------

test("zero index indexes x86-64 multi-routine ELF files (ls.hex and ocean.hex) with call graph and syscalls", () => {
  const lsRes = runCli(["--experimental=hex-index", "index", "--file", "examples/ls/src/x86_64/ls.hex"]);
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

  const oceanRes = runCli(["--experimental=hex-index", "index", "--file", "examples/ocean/src/x86_64/ocean.hex", "--compact"]);
  assert.equal(oceanRes.status, 0, oceanRes.stderr);
  assert.equal(oceanRes.stdout.trimEnd().includes("\n"), false, "--compact emits one line");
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
  const multiRes = runCli(["--experimental=hex-index", "index", "--file", file, "--target", "arm64"]);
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
  const wasiRes = runCli(["--experimental=hex-index", "index", "--file", wasiFile, "--target", "wasm32-wasi"]);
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
  const badX64Res = runCli(["--experimental=hex-index", "index", "--file", badX64]);
  assert.equal(badX64Res.status, 1);
  const badX64Out = JSON.parse(badX64Res.stdout) as { ok: boolean; code: string; line: number };
  assert.equal(badX64Out.ok, false);
  assert.equal(badX64Out.line, 2);

  // Undecodable arm64 truncated bytes.
  const badArm64 = join(dir, "bad-arm64.hex");
  writeFileSync(badArm64, "0000: c0 03 5f ; truncated\n");
  const badArm64Res = runCli(["--experimental=hex-index", "index", "--file", badArm64, "--target", "arm64"]);
  assert.equal(badArm64Res.status, 1);
  assert.equal((JSON.parse(badArm64Res.stdout) as { ok: boolean }).ok, false);

  // Undecodable wasm32 illegal opcode.
  const badWasm = join(dir, "bad-wasm.hex");
  writeFileSync(badWasm, "0000: ff ; reserved opcode\n");
  const badWasmRes = runCli(["--experimental=hex-index", "index", "--file", badWasm, "--target", "wasm32"]);
  assert.equal(badWasmRes.status, 1);
  assert.equal((JSON.parse(badWasmRes.stdout) as { ok: boolean }).ok, false);

  // Target mismatch on ELF64 header.
  const mismatch = runCli(["--experimental=hex-index", "index", "--file", "examples/ls/src/x86_64/ls.hex", "--target", "arm64"]);
  assert.equal(mismatch.status, 1);
  assert.equal((JSON.parse(mismatch.stdout) as { code: string }).code, "target-mismatch");

  // Symlink refused.
  const linkPath = join(dir, "link.hex");
  symlinkSync(join(ROOT, "examples/ls/src/x86_64/ls.hex"), linkPath);
  const symRes = runCli(["--experimental=hex-index", "index", "--file", linkPath]);
  assert.equal(symRes.status, 2);
});

// ---------------------------------------------------------------------------
// 3. zero search across x86-64, arm64, wasm32
// ---------------------------------------------------------------------------

test("zero search finds syscalls, mnemonics, bytes, registers, callers, callees, and comments across architectures", () => {
  // x86-64 syscall + routine caller search.
  const scRes = runCli(["--experimental=hex-index", "search", "--file", "examples/ls/src/x86_64/ls.hex", "--syscall", "openat"]);
  assert.equal(scRes.status, 0, scRes.stderr);
  const sc = JSON.parse(scRes.stdout) as { ok: boolean; totalMatches: number; matches: Array<{ routine: string; mnemonic: string }> };
  assert.equal(sc.ok, true);
  assert.equal(sc.totalMatches, 2);
  assert.ok(sc.matches.some((m) => m.routine === "open_dir" && m.mnemonic === "syscall"));

  // x86-64 callers of sys_mmap in ocean.hex.
  const callsRes = runCli(["--experimental=hex-index", "search", "--file", "examples/ocean/src/x86_64/ocean.hex", "--calls", "sys_mmap"]);
  assert.equal(callsRes.status, 0, callsRes.stderr);
  const calls = JSON.parse(callsRes.stdout) as { matches: Array<{ routine: string }> };
  assert.ok(calls.matches.some((m) => m.routine === "ocean_main"));

  // x86-64 exact byte search (`0f 05`).
  const bytesRes = runCli(["--experimental=hex-index", "search", "--file", "examples/ls/src/x86_64/ls.hex", "--bytes", "0f 05", "--limit", "3"]);
  assert.equal(bytesRes.status, 0, bytesRes.stderr);
  const bytesOut = JSON.parse(bytesRes.stdout) as { totalMatches: number; returned: number; truncated: boolean };
  assert.ok(bytesOut.totalMatches > 3);
  assert.equal(bytesOut.returned, 3);
  assert.equal(bytesOut.truncated, true);

  // arm64 mnemonic + register search.
  const armRes = runCli([
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
  const noFilter = runCli(["--experimental=hex-index", "search", "--file", "examples/ls/src/x86_64/ls.hex"]);
  assert.equal(noFilter.status, 2);

  // Negative: bad --bytes -> exit 2.
  const badBytes = runCli(["--experimental=hex-index", "search", "--file", "examples/ls/src/x86_64/ls.hex", "--bytes", "zz"]);
  assert.equal(badBytes.status, 2);
});

// ---------------------------------------------------------------------------
// 4. zero slice across x86-64, arm64, wasm32 (read-only proof)
// ---------------------------------------------------------------------------

test("zero slice extracts routine, label, line range, and byte range without modifying bytes", () => {
  const beforeHash = sha256File(join(ROOT, "examples/ocean/src/x86_64/ocean.hex"));

  // Slice by routine with disassembly.
  const rRes = runCli([
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
  const missing = runCli(["--experimental=hex-index", "slice", "--file", "examples/ocean/src/x86_64/ocean.hex", "--routine", "no_such_fn"]);
  assert.equal(missing.status, 1);
  assert.equal((JSON.parse(missing.stdout) as { code: string }).code, "routine-not-found");

  // Negative: multiple selectors -> exit 2.
  const multiSel = runCli([
    "--experimental=hex-index",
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
  const scopedAdv = runCli(["--experimental=hex-index", "lint", "--file", advFile, "--scope", "routine_a"]);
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
    "verify-wasm-leaf",
    "--hex",
    "00 20 00 20 01 6a 0b",
    "--scope",
    "0x0..0x4",
  ]);
  assert.equal(vwlRes.status, 0, vwlRes.stderr);
  assert.equal((JSON.parse(vwlRes.stdout) as { ok: boolean }).ok, true);

  const vwlFail = runCli([
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
    "lint",
    "--file",
    "test/fixtures/arm64/count-newlines.hex",
    "--target",
    "linux-aarch64",
    "--scope",
    "0x20..0x10",
  ]);
  assert.equal(syntaxScope.status, 2);
});

test("scoped verify-wasm-leaf keeps the ABI grant, refuses a flag it does not read, and names it on early refusals", () => {
  const scoped = (...args: string[]) => runCli(["--experimental=hex-index", "verify-wasm-leaf", ...args]);

  // A body read at `len` passes only through the grant, and the scoped report names it.
  const granted = scoped("--hex", "00 20 01 2d 00 00 0b", "--target", "wasm32-browser", "--memory-pages", "1", "--scope", "0x0..0x4", "--json");
  assert.equal(granted.status, 0, granted.stdout + granted.stderr);
  const grantedBody = JSON.parse(granted.stdout) as {
    abiGrant: { applied: boolean; maxInputBytes: number | null; functions: unknown };
    scope: { fullCheckRan: boolean };
  };
  assert.equal(grantedBody.scope.fullCheckRan, true);
  assert.equal(grantedBody.abiGrant.applied, true);
  assert.equal(grantedBody.abiGrant.maxInputBytes, 4096);
  assert.deepEqual(grantedBody.abiGrant.functions, [
    { funcIndex: null, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] },
  ]);

  // The scoped form honors --no-abi-grant the same way the unscoped one does.
  const refused = scoped("--hex", "00 20 01 2d 00 00 0b", "--target", "wasm32-browser", "--memory-pages", "1", "--no-abi-grant", "--scope", "0x0..0x4", "--json");
  assert.equal(refused.status, 1, refused.stdout + refused.stderr);
  const refusedBody = JSON.parse(refused.stdout) as { code: string; abiGrant: unknown };
  assert.equal(refusedBody.code, "memory-out-of-bounds");
  assert.deepEqual(refusedBody.abiGrant, { applied: false, maxInputBytes: null, functions: [] });

  // --file is a body mode too, so the scoped report names no function index.
  const fromFile = scoped("--file", "test/fixtures/wasm/ptr-len-read.hex", "--target", "wasm32-browser", "--memory-pages", "1", "--scope", "0x0..0x4", "--json");
  assert.equal(fromFile.status, 0, fromFile.stdout + fromFile.stderr);
  assert.deepEqual((JSON.parse(fromFile.stdout) as { abiGrant: { functions: unknown } }).abiGrant.functions, [
    { funcIndex: null, params: [{ index: 0, role: "ptr" }, { index: 1, role: "len" }] },
  ]);

  // wasm64 body mode: same grant, same refusal.
  const granted64 = scoped("--hex", "00 20 01 29 03 00 0b", "--target", "wasm64-core", "--scope", "0x0..0x2", "--json");
  assert.equal(granted64.status, 0, granted64.stdout + granted64.stderr);
  assert.equal((JSON.parse(granted64.stdout) as { abiGrant: { applied: boolean } }).abiGrant.applied, true);
  const refused64 = scoped("--hex", "00 20 01 29 03 00 0b", "--target", "wasm64-core", "--no-abi-grant", "--scope", "0x0..0x2", "--json");
  assert.equal(refused64.status, 1, refused64.stdout + refused64.stderr);
  assert.deepEqual((JSON.parse(refused64.stdout) as { abiGrant: unknown }).abiGrant, {
    applied: false,
    maxInputBytes: null,
    functions: [],
  });

  // A typo the command does not read exits 2 scoped, exactly as it does unscoped.
  const typo = scoped("--hex", "00 20 01 2d 00 00 0b", "--target", "wasm32-browser", "--scope", "0x0..0x4", "--no-abi-grants");
  assert.equal(typo.status, 2);
  assert.match(typo.stderr, /verify-wasm-leaf has no flag --no-abi-grants/);

  // Early exit-1 refusals carry the empty grant too: malformed hex and an unresolved scope.
  const badHex = scoped("--hex", "zz", "--scope", "0x0..0x1", "--json");
  assert.equal(badHex.status, 1);
  assert.deepEqual((JSON.parse(badHex.stdout) as { abiGrant: unknown }).abiGrant, {
    applied: false,
    maxInputBytes: null,
    functions: [],
  });
  const badScope = scoped("--wasm", "examples/ocean-wasm/ocean.wasm", "--target", "wasm32-core", "--scope", "missing_export");
  assert.equal(badScope.status, 1);
  const badScopeBody = JSON.parse(badScope.stdout) as { code: string; abiGrant: unknown };
  assert.equal(badScopeBody.code, "scope-not-found");
  assert.deepEqual(badScopeBody.abiGrant, { applied: false, maxInputBytes: null, functions: [] });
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
  const idxRes = runCli(["--experimental=hex-index", "index", "--file", bigFile, "--compact"]);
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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

  const outOfRange = runCli(["--experimental=hex-index", "lint", "--file", file, "--scope", "0x5..0x6"]);
  assert.equal(outOfRange.status, 0, outOfRange.stderr);
  const outObj = JSON.parse(outOfRange.stdout) as {
    advisories: unknown[];
    scope: { suppressedAdvisories: number };
  };
  assert.equal(outObj.advisories.length, 0);
  assert.equal(outObj.scope.suppressedAdvisories, 1);

  const inRange = runCli(["--experimental=hex-index", "lint", "--file", file, "--scope", "0x0..0x5"]);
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
  const allSyscalls = runCli(["--experimental=hex-index", "search", "--file", "examples/ls/src/x86_64/ls.hex", "--bytes", "0f 05"]);
  assert.equal(allSyscalls.status, 0, allSyscalls.stderr);
  const allCount = (JSON.parse(allSyscalls.stdout) as { totalMatches: number }).totalMatches;
  assert.ok(allCount > 2);

  const onlyOpenat = runCli([
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
    "--experimental=hex-index",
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
