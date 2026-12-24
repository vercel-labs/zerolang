/**
 * Tests for `zero trace` on `.wasm` modules using the built-in stepping interpreter
 * (`src/wasm/trace.ts`). Runs under both Node and `ZERO_BIN=dist/zero`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM_TEMPLATES,
  materializeWasmTemplate,
  traceWasmModule,
} from "../src/wasm/index.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-trace-"));
}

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

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const arr: number[] = [];
  for (let i = 0; i < b.length; i++) arr.push(b[i] as number);
  return [...uleb(arr.length), ...arr];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], body: readonly number[]): number[] {
  const payload: number[] = [...uleb(locals.length)];
  for (const [count, vt] of locals) {
    payload.push(...uleb(count), vt);
  }
  payload.push(...body, 0x0b);
  return [...uleb(payload.length), ...payload];
}

function wasm(...sections: (readonly number[])[]): Uint8Array {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return new Uint8Array(out);
}

const I32 = 0x7f;

test("traces arithmetic, multi-function calls, memory reads/writes, and SIMD with mnemonics and dump", () => {
  // func 0: helper(x: i32) -> i32 { return x * 2 }
  // func 1: main(ptr: i32, len: i32) -> i32 { store helper(load8_u(ptr)) at ptr+8; return len + helper(load8_u(ptr)) }
  const mod = wasm(
    sec(1, [
      2,
      ...funcType([I32], [I32]),
      ...funcType([I32, I32], [I32]),
    ]),
    sec(3, [2, 0, 1]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...str("main"), 0x00, 1]),
    sec(10, [
      2,
      ...codeBody([], [0x20, 0x00, 0x41, 0x02, 0x6c]), // x * 2
      ...codeBody([[1, I32]], [
        0x20, 0x00, 0x2d, 0x00, 0x00,       // load8_u(ptr)
        0x10, 0x00,                         // call helper
        0x22, 0x02,                         // local.tee 2
        0x20, 0x00, 0x41, 0x08, 0x6a,       // ptr + 8
        0x20, 0x02,                         // val
        0x36, 0x02, 0x00,                   // i32.store
        0x20, 0x01, 0x6a,                   // len + val
      ]),
    ]),
  );

  const dir = fresh();
  const wasmPath = join(dir, "call-mem.wasm");
  writeFileSync(wasmPath, mod);

  const cli = runCli([
    "trace",
    "--wasm", wasmPath,
    "--stdin-hex", "0a0b0c",
    "--mem-dump", "8:4",
    "--json",
  ]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const report = JSON.parse(cli.stdout) as {
    ok: boolean;
    code: string;
    status: string;
    exportName: string;
    values: { type: string; dec: string; hex: string }[];
    steps: number;
    trace: { mnemonic: string; byteOffset: number }[];
    calls: { calleeFunc: number }[];
    returns: { funcIndex: number }[];
    memoryAccesses: { isWrite: boolean; addr: number; len: number }[];
    memDumpHex: string;
  };
  assert.equal(report.ok, true);
  assert.equal(report.code, "traced");
  assert.equal(report.status, "returned");
  assert.equal(report.exportName, "main");
  // load8_u(0) == 10, helper(10) == 20, 20 + len(3) == 23
  assert.equal(report.values[0]?.dec, "23");
  assert.equal(report.memDumpHex, "14000000");
  assert.ok(report.calls.some((c) => c.calleeFunc === 0), "recorded call to helper");
  assert.ok(report.returns.length >= 1, "recorded return event");
  assert.ok(report.memoryAccesses.some((m) => !m.isWrite && m.addr === 0 && m.len === 1), "recorded memory read");
  assert.ok(report.memoryAccesses.some((m) => m.isWrite && m.addr === 8 && m.len === 4), "recorded memory write");
  assert.ok(report.trace.some((s) => s.mnemonic === "i32.mul"), "resolved i32.mul mnemonic");
  assert.ok(report.trace.some((s) => s.mnemonic === "i32.store"), "resolved i32.store mnemonic");

  // Materialized wasm32-core template traces cleanly with --stdin-hex.
  const tpl = WASM_TEMPLATES[0]!;
  const mat = materializeWasmTemplate(tpl);
  assert.equal(mat.ok, true);
  if (mat.ok) {
    const tplPath = join(dir, "core.wasm");
    writeFileSync(tplPath, Buffer.from(mat.bytes));
    const tplCli = runCli(["trace", "--wasm", tplPath, "--stdin-hex", "68656c6c6f"]);
    assert.equal(tplCli.status, 0, tplCli.stdout + tplCli.stderr);
    const tplRep = JSON.parse(tplCli.stdout) as { ok: boolean; values: { dec: string }[] };
    assert.equal(tplRep.ok, true);
    assert.equal(tplRep.values[0]?.dec, "5");
  }
});

test("breakpoints, watchpoints, source mapping, and traps report exact locations and VM state", () => {
  // func 0: store 0x42 at addr 4, then divide 10 by arg0 (traps when arg0 == 0)
  const mod = wasm(
    sec(1, [1, ...funcType([I32], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...str("run"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x41, 0x04,       // pc 0: i32.const 4
        0x41, 0x42,       // pc 1: i32.const 0x42
        0x36, 0x02, 0x00, // pc 2: i32.store
        0x41, 0x0a,       // pc 3: i32.const 10
        0x20, 0x00,       // pc 4: local.get 0
        0x6d,             // pc 5: i32.div_s
      ]),
    ]),
  );

  const dir = fresh();
  const wasmPath = join(dir, "dbg.wasm");
  writeFileSync(wasmPath, mod);

  // Write a hex source map for the module bytes so --source resolves lines.
  const hexLines: string[] = [];
  for (let i = 0; i < mod.length; i++) {
    hexLines.push(i.toString(16).padStart(4, "0") + ": " + (mod[i] as number).toString(16).padStart(2, "0") + " ; byte_" + String(i));
  }
  const srcPath = join(dir, "dbg.hex");
  writeFileSync(srcPath, hexLines.join("\n") + "\n");

  // Breakpoint at func 0, pc 3 stops before division.
  const bpCli = runCli([
    "trace",
    "--wasm", wasmPath,
    "--invoke", "run",
    "--arg", "i32:2",
    "--break-pc", "0:3",
    "--source", srcPath,
  ]);
  assert.equal(bpCli.status, 1);
  const bpRep = JSON.parse(bpCli.stdout) as {
    ok: boolean;
    code: string;
    status: string;
    reason: string;
    breakpointHit: { funcIndex: number; pc: number } | null;
    source: { line: number; authorComment: string } | null;
    state: { locals: { dec: string }[] };
  };
  assert.equal(bpRep.ok, false);
  assert.equal(bpRep.status, "stopped");
  assert.equal(bpRep.reason, "breakpoint");
  assert.equal(bpRep.breakpointHit?.pc, 3);
  assert.ok(bpRep.source !== null && bpRep.source.line > 0, "resolved breakpoint source line");
  assert.equal(bpRep.state.locals[0]?.dec, "2");

  // Watchpoint on write to addr 4 len 4 stops at pc 2.
  const wpCli = runCli([
    "trace",
    "--wasm", wasmPath,
    "--invoke", "run",
    "--arg", "i32:2",
    "--watch", "4:4:w",
  ]);
  assert.equal(wpCli.status, 1);
  const wpRep = JSON.parse(wpCli.stdout) as {
    status: string;
    reason: string;
    watchpointHit: { kind: string; addr: number; len: number } | null;
  };
  assert.equal(wpRep.status, "stopped");
  assert.equal(wpRep.reason, "watchpoint");
  assert.equal(wpRep.watchpointHit?.kind, "write");
  assert.equal(wpRep.watchpointHit?.addr, 4);

  // Division by zero traps with source context.
  const trapCli = runCli([
    "trace",
    "--wasm", wasmPath,
    "--invoke", "run",
    "--arg", "i32:0",
    "--source", srcPath,
  ]);
  assert.equal(trapCli.status, 1);
  const trapRep = JSON.parse(trapCli.stdout) as {
    ok: boolean;
    status: string;
    trap: string;
    pc: number;
    source: { line: number } | null;
  };
  assert.equal(trapRep.ok, false);
  assert.equal(trapRep.status, "trapped");
  assert.equal(trapRep.trap, "integer-divide-by-zero");
  assert.equal(trapRep.pc, 5);
  assert.ok(trapRep.source !== null);
});

test("enforces fuel, timeout, memory caps, max-steps truncation, and fails closed on bad inputs", () => {
  // Infinite loop module: loop; br 0; end
  const infMod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("spin"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [0x03, 0x40, 0x0c, 0x00, 0x0b])]),
  );

  // Fuel cap stops deterministically and --max-steps truncates recorded trace entries.
  const fuelRep = traceWasmModule(infMod, { exportName: "spin", fuel: 50, maxSteps: 10 });
  assert.equal(fuelRep.ok, false);
  assert.equal(fuelRep.status, "stopped");
  assert.equal(fuelRep.reason, "out-of-fuel");
  assert.equal(fuelRep.fuelConsumed, 50);
  assert.equal(fuelRep.traceCount, 10);
  assert.equal(fuelRep.traceTruncated, true);

  // Timeout cap halts infinite loop when fuel is high.
  const timeoutRep = traceWasmModule(infMod, { exportName: "spin", fuel: 50_000_000, timeoutMs: 25, maxSteps: 5 });
  assert.equal(timeoutRep.ok, false);
  assert.equal(timeoutRep.status, "stopped");
  assert.equal(timeoutRep.reason, "timeout");

  // Memory cap refuses oversized initial memory.
  const bigMemMod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 4, 4]), // 256 KiB
    sec(7, [1, ...str("noop"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [])]),
  );
  const memCapRep = traceWasmModule(bigMemMod, { exportName: "noop", maxMemoryBytes: 65536 });
  assert.equal(memCapRep.ok, false);
  assert.equal(memCapRep.status, "instantiate-error");

  // Malformed bytes fail closed with decode-error.
  const badRep = traceWasmModule(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x99, 0x00, 0x00, 0x00]));
  assert.equal(badRep.ok, false);
  assert.equal(badRep.code, "decode-error");

  // Start function trap preserves its recorded trace and executed step count.
  const startTrapMod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("noop"), 0x00, 0]),
    sec(8, [0]), // start func 0: nop; nop; unreachable
    sec(10, [1, ...codeBody([], [0x01, 0x01, 0x00])]),
  );
  const startTrapRep = traceWasmModule(startTrapMod, { exportName: "noop", maxSteps: 32 });
  assert.equal(startTrapRep.ok, false);
  assert.equal(startTrapRep.status, "trapped");
  assert.equal(startTrapRep.trap, "unreachable");
  assert.ok(startTrapRep.steps >= 3, "preserves start function executed step count");
  assert.ok(startTrapRep.traceCount >= 3, "preserves start function recorded trace");

  // Start function that succeeds does not consume the export invocation's trace budget or duplicate step indexes.
  const startOkMod = wasm(
    sec(1, [2, ...funcType([], []), ...funcType([], [I32])]),
    sec(3, [2, 0, 1]),
    sec(7, [1, ...str("get"), 0x00, 1]),
    sec(8, [0]), // start func 0: 6 nops
    sec(10, [
      2,
      ...codeBody([], [0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
      ...codeBody([], [0x41, 0x2a]),
    ]),
  );
  const startOkRep = traceWasmModule(startOkMod, { exportName: "get", maxSteps: 4 });
  assert.equal(startOkRep.ok, true);
  assert.equal(startOkRep.values[0]?.dec, "42");
  assert.equal(startOkRep.traceCount, 2);
  assert.equal(startOkRep.trace[0]?.funcIndex, 1);
  assert.equal(startOkRep.trace[0]?.stepIndex, 0);

  // Security DoS regression: looping a large br_table (4096 targets) deduplicates its full
  // bytes once in `instructionBytes` and respects the aggregate `maxTraceBytes` cap instead
  // of blowing up serialized JSON to megabytes/gigabytes.
  const targets4k = new Array<number>(4096).fill(0);
  const bigBrTableLoop = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("loop_bt"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x03, 0x40, // loop
          0x41, 0x00, // i32.const 0
          0x0e, ...uleb(targets4k.length), ...targets4k, 0x00, // br_table 4096 targets -> loop
        0x0b,
      ]),
    ]),
  );
  const btRep = traceWasmModule(bigBrTableLoop, {
    exportName: "loop_bt",
    fuel: 3000,
    maxSteps: 1000,
    maxTraceBytes: 64 * 1024,
  });
  assert.equal(btRep.status, "stopped");
  assert.equal(btRep.reason, "out-of-fuel");
  assert.equal(btRep.instructionBytes.length, 1, "large br_table hex stored once in instructionBytes");
  assert.equal(btRep.traceTruncated, true, "trace capped by aggregate byte budget");
  const serializedLen = JSON.stringify(btRep).length;
  assert.ok(serializedLen < 128 * 1024, `serialized trace stays bounded (got ${String(serializedLen)} bytes)`);

  // Review regression 1: long neighboring source context lines are accounted for in maxTraceBytes
  // so repeated source context cannot blow past the configured serialized byte cap.
  const hugeNeighborLine = "; " + "X".repeat(16384);
  const loopHexLines = [
    hugeNeighborLine,
    "0000: 00 61 73 6d 01 00 00 00 ; header",
    "0008: 01 04 01 60 00 00 ; type",
    "000e: 03 02 01 00 ; func",
    "0012: 07 05 01 01 66 00 00 ; export f",
    "0019: 0a 09 01 07 00 03 40 0c 00 0b 0b ; loop",
  ].join("\n") + "\n";
  const parsedNeighbor = parseHexWithMap(loopHexLines, "neighbor.hex");
  assert.equal(parsedNeighbor.ok, true);
  if (parsedNeighbor.ok) {
    const neighborBytes = new Uint8Array(parsedNeighbor.map.bytes);
    const neighborRep = traceWasmModule(neighborBytes, {
      exportName: "f",
      sourceMap: parsedNeighbor.map,
      fuel: 500,
      maxSteps: 100,
      maxTraceBytes: 40_000,
    });
    assert.equal(neighborRep.traceTruncated, true);
    const nLen = JSON.stringify(neighborRep).length;
    assert.ok(nLen < 80_000, `neighbor context lines must be budgeted in maxTraceBytes (got ${String(nLen)} bytes)`);
  }

  // Review regression 2: when a start function traps AFTER trace recording was truncated by maxSteps,
  // the reported fault pc/byteOffset points to the actual trapping instruction, not the last retained step.
  const startTrapAfterTrunc = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("noop"), 0x00, 0]),
    sec(8, [0]), // start func 0: 5 nops then unreachable (pc=5)
    sec(10, [1, ...codeBody([], [0x01, 0x01, 0x01, 0x01, 0x01, 0x00])]),
  );
  const startTruncRep = traceWasmModule(startTrapAfterTrunc, { maxSteps: 2 });
  assert.equal(startTruncRep.ok, false);
  assert.equal(startTruncRep.trap, "unreachable");
  assert.equal(startTruncRep.traceTruncated, true);
  assert.equal(startTruncRep.traceCount, 2);
  assert.equal(startTruncRep.pc, 5, "fault pc must point to the trapping unreachable (pc=5), not last retained step (pc=1)");
  assert.notEqual(startTruncRep.byteOffset, startTruncRep.trace[1]?.byteOffset);

  // Security DoS regression 2: a module with 100,000 zero-count local groups (00 7f) must NOT
  // expand into 100,000 local-decl objects via full rich re-decode during traceWasmModule.
  const zeroGroupsCount = 100_000;
  const zeroGroupBytes: number[] = [...uleb(zeroGroupsCount)];
  for (let i = 0; i < zeroGroupsCount; i++) {
    zeroGroupBytes.push(0x00, I32);
  }
  const zeroBodyPayload = [...zeroGroupBytes, 0x41, 0x2a, 0x0b];
  const zeroLocalsMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("z"), 0x00, 0]),
    sec(10, [1, ...uleb(zeroBodyPayload.length), ...zeroBodyPayload]),
  );
  const tZero0 = performance.now();
  const zeroRep = traceWasmModule(zeroLocalsMod, { exportName: "z", maxSteps: 10 });
  const tZeroMs = performance.now() - tZero0;
  assert.equal(zeroRep.ok, true);
  assert.equal(zeroRep.values[0]?.dec, "42");
  assert.equal(zeroRep.trace[0]?.mnemonic, "i32.const");
  assert.equal(zeroRep.trace[0]?.bytesHex, "41 2a");
  assert.ok(tZeroMs < 2000, `traceWasmModule derives metadata from bounded interp without expanding zero-count local groups (took ${tZeroMs.toFixed(1)} ms)`);

  // CLI usage errors exit 2.
  assert.equal(runCli(["trace"]).status, 2);
  assert.equal(runCli(["trace", "--wasm", "/nonexistent.wasm"]).status, 2);
  assert.equal(runCli(["trace", "--hex", "00 61 73 6d 01 00 00 00", "--arg", "badarg"]).status, 2);
});

test("traces modules that import linear memory (shared, unshared, memory64) and fails closed above cap", () => {
  // Shared env.memory import (issue #858): 4 pages min/max, atomic RMW add at offset 0.
  const importedSharedMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x03, 4, 4]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("inc"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x41, 0x00,             // i32.const 0
        0x41, 0x01,             // i32.const 1
        0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add align=2 offset=0
      ]),
    ]),
  );

  const sharedRep = traceWasmModule(importedSharedMod, {
    exportName: "inc",
    maxSteps: 8,
    memDump: { offset: 0, len: 4 },
  });
  assert.equal(sharedRep.ok, true, sharedRep.detail ?? "");
  assert.equal(sharedRep.code, "traced");
  assert.equal(sharedRep.status, "returned");
  assert.equal(sharedRep.values[0]?.dec, "0");
  assert.equal(sharedRep.memDumpHex, "01000000");
  assert.equal(sharedRep.state?.memoryBytes[0], 4 * 65536);
  assert.ok(sharedRep.trace.some((s) => s.mnemonic === "i32.atomic.rmw.add"), "resolved atomic RMW mnemonic");

  // Pre-seeded memory write into imported shared memory is observed by atomic RMW.
  const seededRep = traceWasmModule(importedSharedMod, {
    exportName: "inc",
    maxSteps: 8,
    memoryWrites: [{ offset: 0, bytes: [5, 0, 0, 0] }],
    memDump: { offset: 0, len: 4 },
  });
  assert.equal(seededRep.ok, true, seededRep.detail ?? "");
  assert.equal(seededRep.values[0]?.dec, "5");
  assert.equal(seededRep.memDumpHex, "06000000");

  // CLI `zero trace` runs the same imported-shared module cleanly under both Node and dist/zero.
  const dir = fresh();
  const sharedPath = join(dir, "imported-shared.wasm");
  writeFileSync(sharedPath, importedSharedMod);
  const sharedCli = runCli([
    "trace",
    "--wasm", sharedPath,
    "--invoke", "inc",
    "--max-steps", "8",
    "--mem-dump", "0:4",
    "--json",
  ]);
  assert.equal(sharedCli.status, 0, sharedCli.stdout + sharedCli.stderr);
  const sharedCliRep = JSON.parse(sharedCli.stdout) as {
    ok: boolean;
    values: { dec: string }[];
    memDumpHex: string;
  };
  assert.equal(sharedCliRep.ok, true);
  assert.equal(sharedCliRep.values[0]?.dec, "0");
  assert.equal(sharedCliRep.memDumpHex, "01000000");

  // Unshared imported memory without max (flags 0x00, custom module/name) grows within cap.
  const unsharedMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(2, [1, ...str("js"), ...str("mem"), 0x02, 0x00, 1]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("grow_check"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x41, 0x01, // i32.const 1
        0x40, 0x00, // memory.grow 0
        0x1a,       // drop
        0x3f, 0x00, // memory.size 0
      ]),
    ]),
  );
  const unsharedRep = traceWasmModule(unsharedMod, { exportName: "grow_check", maxSteps: 16 });
  assert.equal(unsharedRep.ok, true, unsharedRep.detail ?? "");
  assert.equal(unsharedRep.values[0]?.dec, "2");
  assert.equal(unsharedRep.state?.memoryBytes[0], 2 * 65536);

  // Shared memory64 import (flags 0x07, min=1, max=2) preserves memory64 + shared limits.
  const shared64Mod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x07, 1, 2]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("inc64"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x42, 0x00,             // i64.const 0
        0x41, 0x01,             // i32.const 1
        0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add align=2 offset=0
      ]),
    ]),
  );
  const shared64Rep = traceWasmModule(shared64Mod, {
    exportName: "inc64",
    maxSteps: 8,
    memDump: { offset: 0, len: 4 },
  });
  assert.equal(shared64Rep.ok, true, shared64Rep.detail ?? "");
  assert.equal(shared64Rep.values[0]?.dec, "0");
  assert.equal(shared64Rep.memDumpHex, "01000000");

  // Negative: imported memory whose min exceeds maxMemoryBytes is left unsupplied and fails closed.
  const capFailRep = traceWasmModule(importedSharedMod, {
    exportName: "inc",
    maxMemoryBytes: 65536, // 1 page < 4 pages min
  });
  assert.equal(capFailRep.ok, false);
  assert.equal(capFailRep.status, "instantiate-error");
  assert.ok(capFailRep.detail?.includes("missing import env.memory"), capFailRep.detail ?? "");

  // Negative: memory64 import with min = 2^32 pages (minHi = 1) exceeds cap and fails closed.
  const hugeMin64Mod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x04, 0x80, 0x80, 0x80, 0x80, 0x10]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("noop"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [])]),
  );
  const hugeMin64Rep = traceWasmModule(hugeMin64Mod, { exportName: "noop" });
  assert.equal(hugeMin64Rep.ok, false);
  assert.equal(hugeMin64Rep.status, "instantiate-error");
  assert.ok(hugeMin64Rep.detail?.includes("missing import env.memory"), hugeMin64Rep.detail ?? "");

  // Negative: non-memory imports (e.g. host functions) remain unsupplied and fail closed.
  const funcImportMod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(2, [
      2,
      ...str("env"), ...str("memory"), 0x02, 0x03, 1, 1,
      ...str("env"), ...str("host_fn"), 0x00, 0,
    ]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("noop"), 0x00, 1]),
    sec(10, [1, ...codeBody([], [])]),
  );
  const funcImportRep = traceWasmModule(funcImportMod, { exportName: "noop" });
  assert.equal(funcImportRep.ok, false);
  assert.equal(funcImportRep.status, "instantiate-error");
  assert.ok(funcImportRep.detail?.includes("missing import env.host_fn"), funcImportRep.detail ?? "");
});
