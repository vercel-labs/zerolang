/**
 * Toolchain-free positive and negative tests for WASI preview1 host imports in `zero fuzz --wasm`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runWasmFuzz } from "../src/wasm/fuzz.ts";
import { runCli } from "./harness.ts";

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function strBytes(s: string): number[] {
  const out = uleb(s.length);
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

/**
 * Builds a WASI preview1 `_start` module that:
 * - imports `wasi_snapshot_preview1.fd_read` (func 0) and `wasi_snapshot_preview1.proc_exit` (func 1)
 * - reads up to 16 bytes from fd 0 into memory[64..80] (iov at memory[0..8], nread at memory[16])
 * - if `trapOnBang` is true and nread > 0 and memory[64] == 0x21 ('!'), executes `unreachable`
 * - otherwise calls `proc_exit(0)`.
 */
function buildWasiStdinFuzzModule(opts: { trapOnBang?: boolean; panicOnBang?: boolean; echoExitByte?: boolean; loopOnBang?: boolean; exitCode?: number; badImport?: boolean } = {}): Uint8Array {
  const trapOnBang = opts.trapOnBang ?? false;
  const panicOnBang = opts.panicOnBang ?? false;
  const echoExitByte = opts.echoExitByte ?? false;
  const loopOnBang = opts.loopOnBang ?? false;
  const exitCode = opts.exitCode ?? 0;
  const badImport = opts.badImport ?? false;

  const typeSec = section(1, [
    3,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // type 0: fd_read(i32,i32,i32,i32)->i32
    0x60, 1, 0x7f, 0, // type 1: proc_exit(i32)->()
    0x60, 0, 0, // type 2: _start()->()
  ]);

  const impName0 = badImport ? "sock_accept" : "fd_read";
  const impSec = section(2, [
    2,
    ...strBytes("wasi_snapshot_preview1"), ...strBytes(impName0), 0x00, 0,
    ...strBytes("wasi_snapshot_preview1"), ...strBytes("proc_exit"), 0x00, 1,
  ]);

  const funcSec = section(3, [1, 2]);
  const memSec = section(5, [1, 1, 1, 2]); // min 1, max 2
  const expSec = section(7, [
    2,
    ...strBytes("memory"), 0x02, 0,
    ...strBytes("_start"), 0x00, 2,
  ]);

  // Body of _start:
  // iov.buf = 32 (0x20) at addr 0; iov.len = 16 at addr 4
  const bodyInsns: number[] = [
    0x00, // 0 locals
    0x41, 0x00, 0x41, 0x20, 0x36, 0x02, 0x00, // i32.store [0] = 32
    0x41, 0x04, 0x41, 0x10, 0x36, 0x02, 0x00, // i32.store [4] = 16
    0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00, 0x1a, // call fd_read(0,0,1,16); drop
  ];
  if (trapOnBang || panicOnBang || loopOnBang) {
    // if (i32.load[16] > 0 && i32.load8_u[32] == 0x21) unreachable / proc_exit(101) / infinite loop
    bodyInsns.push(
      0x41, 0x10, 0x28, 0x02, 0x00, // i32.load [16] (nread)
      0x41, 0x00, 0x4a, // i32.gt_s 0
      0x04, 0x40, // if
      0x41, 0x20, 0x2d, 0x00, 0x00, // i32.load8_u [32]
      0x41, 0x21, 0x46, // i32.eq 0x21
      0x04, 0x40, // if
      ...(panicOnBang ? [0x41, 0xe5, 0x00, 0x10, 0x01] : loopOnBang ? [0x03, 0x40, 0x0c, 0x00, 0x0b] : [0x00]),
      0x0b, // end
      0x0b, // end
    );
  }
  if (echoExitByte) {
    // Call ONE shared proc_exit site with (nread > 0 ? buf[0] : 0) so different panic codes share funcIndex/byteOffset.
    bodyInsns.push(
      0x41, 0x10, 0x28, 0x02, 0x00, // i32.load [16] (nread)
      0x41, 0x00, 0x4a, // i32.gt_s 0
      0x04, 0x7f, // if (result i32)
      0x41, 0x20, 0x2d, 0x00, 0x00, // i32.load8_u [32]
      0x05, // else
      0x41, 0x00, // i32.const 0
      0x0b, // end
      0x10, 0x01, 0x0b, // call proc_exit(code); end
    );
  } else {
    bodyInsns.push(0x41, exitCode & 0x3f, 0x10, 0x01, 0x0b); // call proc_exit(exitCode); end
  }

  const codeSec = section(10, [1, ...uleb(bodyInsns.length), ...bodyInsns]);
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...impSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ]);
}

test("fuzz --wasm binds WASI preview1 host imports, handles clean proc_exit(0), catches stdin-triggered traps, and refuses unlisted imports", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-fuzz-wasi-"));
  try {
    // 1. Clean WASI module using fd_read + proc_exit(0) fuzzes with 0 crashes.
    const cleanWasm = buildWasiStdinFuzzModule({ trapOnBang: false });
    const cleanPath = join(dir, "clean_wasi.wasm");
    writeFileSync(cleanPath, cleanWasm);

    const cliOk = runCli(["fuzz", "--wasm", cleanPath, "--iterations", "20", "--seed", "1"]);
    assert.equal(cliOk.status, 0, cliOk.stderr + cliOk.stdout);
    const okJson = JSON.parse(cliOk.stdout) as { ok: boolean; crashes: number; cases: number; exportName: string };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.crashes, 0);
    assert.equal(okJson.cases, 20);
    assert.equal(okJson.exportName, "_start");

    // 2. WASI module that traps on stdin starting with '!' (0x21) catches & shrinks reproducer to "21".
    const crashWasm = buildWasiStdinFuzzModule({ trapOnBang: true });
    const seedPath = join(dir, "bang.seed");
    writeFileSync(seedPath, Buffer.from("!hello world"));
    const crashPath = join(dir, "crash_wasi.wasm");
    writeFileSync(crashPath, crashWasm);

    const cliCrash = runCli([
      "fuzz",
      "--wasm", crashPath,
      "--stdin-seed", seedPath,
      "--iterations", "5",
      "--seed", "1",
    ]);
    assert.equal(cliCrash.status, 1, cliCrash.stderr + cliCrash.stdout);
    const crashJson = JSON.parse(cliCrash.stdout) as {
      ok: boolean;
      crashes: number;
      faults: { trap: string; input: string }[];
    };
    assert.equal(crashJson.ok, false);
    assert.ok(crashJson.crashes >= 1);
    assert.equal(crashJson.faults[0]!.trap, "unreachable");
    assert.equal(crashJson.faults[0]!.input, "21");

    // 3. WASI proc_exit(101) panic is counted & shrunk as a crash, while normal exit code 1 is not.
    const panicWasm = buildWasiStdinFuzzModule({ panicOnBang: true });
    const panicRes = runWasmFuzz({
      wasmBytes: panicWasm,
      filePath: "panic_wasi.wasm",
      seeds: [[0x21, 0x61, 0x62]],
      iterations: 3,
      seed: 1,
    });
    assert.equal(panicRes.kind, "report");
    if (panicRes.kind === "report") {
      assert.equal(panicRes.report.ok, false);
      assert.equal(panicRes.report.crashes, 1);
      assert.equal(panicRes.report.faults[0]!.input, "21");
      assert.match(panicRes.report.faults[0]!.detail, /proc_exit\(101\)/);
    }
    const errExitWasm = buildWasiStdinFuzzModule({ exitCode: 1 });
    const errExitRes = runWasmFuzz({ wasmBytes: errExitWasm, filePath: "exit1.wasm", iterations: 3, seed: 1 });
    assert.equal(errExitRes.kind, "report");
    if (errExitRes.kind === "report") {
      assert.equal(errExitRes.report.ok, true);
      assert.equal(errExitRes.report.crashes, 0);
    }
    // Distinct panic exit codes reaching the SAME proc_exit call site must stay distinct and preserve their exit code while shrinking.
    const multiPanicWasm = buildWasiStdinFuzzModule({ echoExitByte: true });
    const multiPanicRes = runWasmFuzz({
      wasmBytes: multiPanicWasm,
      filePath: "multi_panic.wasm",
      seeds: [[101, 0x41], [134, 0x42]],
      iterations: 3,
      seed: 1,
    });
    assert.equal(multiPanicRes.kind, "report");
    if (multiPanicRes.kind === "report") {
      assert.equal(multiPanicRes.report.ok, false);
      assert.equal(multiPanicRes.report.crashes, 2);
      const byDetail = new Map(multiPanicRes.report.faults.map((f) => [f.detail, f.input]));
      assert.equal(byDetail.get("wasi proc_exit(101) panic"), "65");
      assert.equal(byDetail.get("wasi proc_exit(134) panic"), "86");
    }

    // 4. Opt-in --crash-on-exhaustion flags fuel exhaustion as a crash and shrinks the reproducer,
    //    while default mode continues treating fuel exhaustion as non-crash.
    const loopWasm = buildWasiStdinFuzzModule({ loopOnBang: true });
    const loopPath = join(dir, "loop_wasi.wasm");
    writeFileSync(loopPath, loopWasm);
    const defLoop = runCli([
      "fuzz",
      "--wasm", loopPath,
      "--stdin-seed", seedPath,
      "--iterations", "3",
      "--fuel", "500",
      "--seed", "1",
    ]);
    const defLoopJson = JSON.parse(defLoop.stdout) as { crashes: number };
    assert.equal(defLoopJson.crashes, 0, "default fuzz --wasm must not count fuel exhaustion as a crash");

    const crashLoop = runCli([
      "fuzz",
      "--wasm", loopPath,
      "--stdin-seed", seedPath,
      "--iterations", "3",
      "--fuel", "500",
      "--seed", "1",
      "--crash-on-exhaustion",
    ]);
    assert.equal(crashLoop.status, 1, crashLoop.stderr + crashLoop.stdout);
    const crashLoopJson = JSON.parse(crashLoop.stdout) as {
      ok: boolean;
      crashes: number;
      faults: { detail: string; input: string; funcIndex: number; byteOffset: number }[];
    };
    assert.equal(crashLoopJson.ok, false);
    assert.equal(crashLoopJson.crashes, 1);
    assert.equal(crashLoopJson.faults[0]!.input, "21");
    assert.match(crashLoopJson.faults[0]!.detail, /out-of-fuel/);
    assert.ok(crashLoopJson.faults[0]!.funcIndex >= 0, "exhaustion fault must preserve stopping funcIndex");
    assert.ok(crashLoopJson.faults[0]!.byteOffset > 0, "exhaustion fault must preserve stopping byteOffset");

    // 5. Oracle flags catch non-zero exit (or forbidden stdout) cleanly and reject invalid bounds.
    const exitOracle = runWasmFuzz({
      wasmBytes: cleanWasm,
      filePath: "clean.wasm",
      iterations: 3,
      seed: 1,
      oracle: { assertExit: 7 },
    });
    assert.equal(exitOracle.kind, "report");
    if (exitOracle.kind === "report") {
      assert.equal(exitOracle.report.ok, false);
      assert.equal(exitOracle.report.crashes, 1);
      assert.match(exitOracle.report.faults[0]!.detail, /oracle-exit:0!=7/);
    }
    assert.equal(runCli(["fuzz", "--wasm", crashPath, "--assert-exit", "300"]).status, 2);

    // 6. Runtime WASI imports (`sched_yield`, `fd_fdstat_set_flags`) bind in fuzz --wasm while
    //    rejecting signature mismatches and keeping unallowlisted imports (`sock_accept`) refused.
    const rtTypeSec = section(1, [
      3,
      0x60, 0, 1, 0x7f, // type 0: sched_yield() -> i32
      0x60, 2, 0x7f, 0x7f, 1, 0x7f, // type 1: fd_fdstat_set_flags(i32, i32) -> i32
      0x60, 0, 0, // type 2: _start() -> ()
    ]);
    const rtImpSec = section(2, [
      2,
      ...strBytes("wasi_snapshot_preview1"), ...strBytes("sched_yield"), 0x00, 0,
      ...strBytes("wasi_snapshot_preview1"), ...strBytes("fd_fdstat_set_flags"), 0x00, 1,
    ]);
    const rtFuncSec = section(3, [1, 2]);
    const rtMemSec = section(5, [1, 1, 1, 2]);
    const rtExpSec = section(7, [2, ...strBytes("memory"), 0x02, 0, ...strBytes("_start"), 0x00, 2]);
    // Verify sched_yield() == 0, fd_fdstat_set_flags(1, 0) == 58 (ENOTSUP), fd_fdstat_set_flags(99, 0) == 8 (EBADF), fd_fdstat_set_flags(1, 0x80) == 28 (EINVAL)
    const rtBodyOk = [
      0x00,
      0x10, 0x00, 0x41, 0x00, 0x47, 0x04, 0x40, 0x00, 0x0b, // if (sched_yield() != 0) unreachable
      0x41, 0x01, 0x41, 0x00, 0x10, 0x01, 0x41, 58, 0x47, 0x04, 0x40, 0x00, 0x0b, // if (set_flags(1, 0) != 58) unreachable
      0x41, 0xe3, 0x00, 0x41, 0x00, 0x10, 0x01, 0x41, 8, 0x47, 0x04, 0x40, 0x00, 0x0b, // if (set_flags(99, 0) != 8) unreachable
      0x41, 0x01, 0x41, 0x80, 0x01, 0x10, 0x01, 0x41, 28, 0x47, 0x04, 0x40, 0x00, 0x0b, // if (set_flags(1, 128) != 28) unreachable
      0x0b,
    ];
    const rtWasm = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...rtTypeSec, ...rtImpSec, ...rtFuncSec, ...rtMemSec, ...rtExpSec,
      ...section(10, [1, ...uleb(rtBodyOk.length), ...rtBodyOk]),
    ]);
    const rtRes = runWasmFuzz({ wasmBytes: rtWasm, filePath: "rt_wasi.wasm", iterations: 2, seed: 1 });
    assert.equal(rtRes.kind, "report", rtRes.kind === "report" ? "" : rtRes.detail);
    if (rtRes.kind === "report") {
      assert.equal(rtRes.report.ok, true);
      assert.equal(rtRes.report.crashes, 0);
    }
    // Negative: bad signature on fd_fdstat_set_flags fails closed.
    const badSigWasm = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [2, 0x60, 0, 1, 0x7f, 0x60, 0, 0]),
      ...section(2, [1, ...strBytes("wasi_snapshot_preview1"), ...strBytes("fd_fdstat_set_flags"), 0x00, 0]),
      ...section(3, [1, 1]),
      ...section(5, [1, 1, 1, 2]),
      ...section(7, [2, ...strBytes("memory"), 0x02, 0, ...strBytes("_start"), 0x00, 1]),
      ...section(10, [1, 2, 0x00, 0x0b]),
    ]);
    const badSigRes = runWasmFuzz({ wasmBytes: badSigWasm, filePath: "bad_sig.wasm", iterations: 2, seed: 1 });
    assert.equal(badSigRes.kind, "refusal");
    if (badSigRes.kind === "refusal") assert.equal(badSigRes.code, "import-signature-mismatch");

    // 7. Negative: unallowlisted WASI import (`sock_accept`) fails closed.
    const badWasm = buildWasiStdinFuzzModule({ badImport: true });
    const badRes = runWasmFuzz({ wasmBytes: badWasm, filePath: "bad.wasm", iterations: 5 });
    assert.equal(badRes.kind, "refusal");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
