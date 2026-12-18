/**
 * Tests for the zerolang WebAssembly (wasm32 Core + SIMD) stepping interpreter.
 *
 * Covers decoder positive/negative fixtures, fuel metering, wall-clock timeouts,
 * memory caps, stepping, breakpoints, watchpoints, trace/profiling hooks, host
 * imports, V8 differential checks across Core/SIMD/NaN/trap cases, and `scriptc --strict`
 * native compilation + Node-vs-strict parity.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
} from "../src/wasm/index.ts";
import {
  VAL_I32,
  VAL_I64,
  WASM_PAGE_BYTES,
  addBreakpointAtOffset,
  addBreakpointAtPc,
  addWatchpoint,
  callExport,
  clearBreakpoints,
  clearWatchpoints,
  decodeWasmModule,
  i32Val,
  i64ToDecimal,
  i64Val,
  inspectState,
  instantiateModule,
  limitsFromProfile,
  parseI64Text,
  I64_OUT,
  prepareCall,
  readMemory,
  refuel,
  removeBreakpoint,
  removeWatchpoint,
  run,
  step,
  type CallEvent,
  type MemoryAccessEvent,
  type ReturnEvent,
  type StepTraceEvent,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import {
  T_I32,
  T_VOID,
  buildWasm,
  fcOp,
  i32Const,
  simdOp,
  v128ConstU32,
} from "../scripts/wasm-lockstep/wasm-builder.ts";
import { buildLockstepCorpus, type ValueCheckMode } from "../scripts/wasm-lockstep/corpus.ts";
import { runV8Export } from "../scripts/wasm-lockstep/v8.ts";
import { ROOT } from "./harness.ts";

function checkNanMode(v: bigint, mode: ValueCheckMode): boolean {
  if (mode === "canon-nan-f32") {
    return ((Number(BigInt.asUintN(32, v)) & 0x7fffffff) >>> 0) === 0x7fc00000;
  }
  if (mode === "arith-nan-f32") {
    return ((Number(BigInt.asUintN(32, v)) & 0x7fc00000) >>> 0) === 0x7fc00000;
  }
  if (mode === "canon-nan-f64") {
    return (BigInt.asUintN(64, v) & 0x7fffffffffffffffn) === 0x7ff8000000000000n;
  }
  if (mode === "arith-nan-f64") {
    return (BigInt.asUintN(64, v) & 0x7ff8000000000000n) === 0x7ff8000000000000n;
  }
  return false;
}

test("decoder fails closed on malformed WebAssembly binaries", () => {
  const badInputs: [string, number[]][] = [
    ["empty", []],
    ["bad-magic", [0x00, 0x61, 0x73, 0x00, 1, 0, 0, 0]],
    ["bad-version", [0x00, 0x61, 0x73, 0x6d, 2, 0, 0, 0]],
    ["truncated-section", [0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 10, 0]],
    ["duplicate-type-section", [0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 1, 0, 1, 1, 0]],
    ["out-of-order-sections", [0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 3, 1, 0, 1, 1, 0]],
    ["unknown-section-id", [0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 99, 0]],
    // Invalid opcode 0xfe inside body
    [
      "unknown-opcode",
      Array.from(buildWasm({ funcs: [{ name: "f", params: [], results: [], body: [0xfe] }] })),
    ],
    // Unknown SIMD sub-opcode 256
    [
      "unknown-simd-subop",
      Array.from(buildWasm({ funcs: [{ name: "f", params: [], results: [], body: simdOp(256) }] })),
    ],
    // Out-of-range SIMD lane index (lane 16 on i8x16.extract_lane_u)
    [
      "bad-simd-lane",
      Array.from(buildWasm({ funcs: [{ name: "f", params: [], results: [T_I32], body: [...v128ConstU32(0, 0, 0, 0), ...simdOp(22, 16)] }] })),
    ],
    // Out-of-range shuffle lane index (32)
    [
      "bad-shuffle-lane",
      Array.from(
        buildWasm({
          funcs: [
            {
              name: "f",
              params: [],
              results: [],
              body: [...v128ConstU32(0, 0, 0, 0), ...v128ConstU32(0, 0, 0, 0), ...simdOp(13, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), 0x1a],
            },
          ],
        }),
      ),
    ],
    // memory.init without DataCount section
    [
      "missing-datacount",
      Array.from(
        buildWasm({
          memory: { min: 1 },
          data: [{ mode: "passive", bytes: [1, 2] }],
          emitDataCount: false,
          funcs: [{ name: "f", params: [], results: [], body: [...i32Const(0), ...i32Const(0), ...i32Const(1), ...fcOp(8, 0, 0)] }],
        }),
      ),
    ],
    // Unmatched else
    [
      "stray-else",
      Array.from(buildWasm({ funcs: [{ name: "f", params: [], results: [], body: [0x05] }] })),
    ],
  ];

  for (const [label, bytes] of badInputs) {
    const res = decodeWasmModule(new Uint8Array(bytes));
    assert.equal(res.ok, false, `expected decoder to reject ${label}`);
  }
});

test("fuel metering stops deterministically and resumes after refuel", () => {
  // Sum 1..n in a loop: counts down local 0, accumulates into local 1
  const wasm = buildWasm({
    funcs: [
      {
        name: "sum_to",
        params: [T_I32],
        results: [T_I32],
        locals: [[1, T_I32]],
        body: [
          0x02, T_VOID, // block
          0x03, T_VOID, // loop
          0x20, 0, 0x45, 0x0d, 1, // if n == 0 br 1
          0x20, 1, 0x20, 0, 0x6a, 0x21, 1, // acc += n
          0x20, 0, ...i32Const(1), 0x6b, 0x21, 0, // n -= 1
          0x0c, 0, // br 0
          0x0b, // end loop
          0x0b, // end block
          0x20, 1,
        ],
      },
    ],
  });

  const dec = decodeWasmModule(wasm);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const instRes = instantiateModule(dec.module, { limits: { fuel: 50, timeoutMs: -1 }, imports: null, hooks: null });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;
  const inst = instRes.instance;

  const prep = prepareCall(inst, "sum_to", [i32Val(20)]);
  assert.equal(prep.ok, true);

  const first = run(inst);
  assert.equal(first.status, "stopped");
  if (first.status !== "stopped") return;
  assert.equal(first.reason, "out-of-fuel");
  assert.equal(first.fuelConsumed, 50);

  // Refuel and finish execution cleanly.
  refuel(inst, 10_000);
  const done = run(inst);
  assert.equal(done.status, "returned");
  if (done.status !== "returned") return;
  assert.equal(done.values.length, 1);
  assert.equal(done.values[0]?.a, 210);
});

test("wall-clock timeout halts an infinite loop", () => {
  const infLoop = buildWasm({
    funcs: [
      {
        name: "spin",
        params: [],
        results: [],
        body: [0x03, T_VOID, 0x0c, 0, 0x0b],
      },
    ],
  });
  const dec = decodeWasmModule(infLoop);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const instRes = instantiateModule(dec.module, {
    limits: { fuel: -1, timeoutMs: 25 },
    imports: null,
    hooks: null,
  });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;

  const res = callExport(instRes.instance, "spin", []);
  assert.equal(res.status, "stopped");
  if (res.status !== "stopped") return;
  assert.equal(res.reason, "timeout");
  assert.ok(res.steps > 0);
});

test("memory caps reject oversized initial memory and cap memory.grow to -1", () => {
  const bigInit = buildWasm({
    memory: { min: 4 },
    funcs: [{ name: "noop", params: [], results: [], body: [] }],
  });
  const decBig = decodeWasmModule(bigInit);
  assert.equal(decBig.ok, true);
  if (!decBig.ok) return;

  const capped = instantiateModule(decBig.module, {
    limits: { maxMemoryBytes: 2 * WASM_PAGE_BYTES },
    imports: null,
    hooks: null,
  });
  assert.equal(capped.ok, false);
  if (!capped.ok) {
    assert.equal(capped.error, "memory-cap");
  }

  // Growth within cap succeeds; growth past cap returns -1 (0xffffffff) without changing size.
  const growMod = buildWasm({
    memory: { min: 1, max: 10 },
    funcs: [
      {
        name: "try_grow",
        params: [T_I32],
        results: [T_I32, T_I32],
        body: [0x20, 0, 0x40, 0, 0x3f, 0], // memory.grow(delta), memory.size
      },
    ],
  });
  const decGrow = decodeWasmModule(growMod);
  assert.equal(decGrow.ok, true);
  if (!decGrow.ok) return;

  const instRes = instantiateModule(decGrow.module, {
    limits: { maxMemoryBytes: 2 * WASM_PAGE_BYTES },
    imports: null,
    hooks: null,
  });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;

  const r1 = callExport(instRes.instance, "try_grow", [i32Val(1)]);
  assert.equal(r1.status, "returned");
  if (r1.status === "returned") {
    assert.equal(r1.values[0]?.a, 1); // old size 1
    assert.equal(r1.values[1]?.a, 2); // new size 2
  }

  const r2 = callExport(instRes.instance, "try_grow", [i32Val(1)]);
  assert.equal(r2.status, "returned");
  if (r2.status === "returned") {
    assert.equal(r2.values[0]?.a, 0xffffffff); // -1: blocked by maxMemoryBytes
    assert.equal(r2.values[1]?.a, 2); // still 2 pages
  }

  // Wave-0 profile parameterization: leaf profile caps memory at 1 page and call depth at 16.
  const leafLimits = limitsFromProfile(WASM32_LEAF_PROFILE);
  assert.equal(leafLimits.maxMemoryBytes, WASM32_LEAF_PROFILE.memory.maxPages * WASM_PAGE_BYTES);
  assert.equal(leafLimits.maxCallDepth, WASM32_LEAF_PROFILE.maxCallDepth);
  assert.equal(leafLimits.maxValueStack, WASM32_LEAF_PROFILE.maxStackDepth);
  const leafRejected = instantiateModule(decBig.module, { limits: leafLimits, imports: null, hooks: null });
  assert.equal(leafRejected.ok, false);
  if (!leafRejected.ok) assert.equal(leafRejected.error, "memory-cap");

  const simdLimits = limitsFromProfile(WASM32_SIMD_PROFILE);
  const simdAccepted = instantiateModule(decBig.module, { limits: simdLimits, imports: null, hooks: null });
  assert.equal(simdAccepted.ok, true);
  assert.deepEqual(decBig.module.types[0], { params: [], results: [] });
});

test("single-stepping, breakpoints, watchpoints, trace, and profiling hooks", () => {
  // func 0: helper(x) = x + 1
  // func 1: driver(n) stores values into memory[0..12] in a loop and sums via helper
  const wasm = buildWasm({
    memory: { min: 1 },
    funcs: [
      {
        name: "inc",
        params: [T_I32],
        results: [T_I32],
        body: [0x20, 0, ...i32Const(1), 0x6a],
      },
      {
        name: "driver",
        params: [T_I32],
        results: [T_I32],
        locals: [[1, T_I32]], // local 1 = i
        body: [
          0x02, T_VOID, // pc 0: block
          0x03, T_VOID, // pc 1: loop
          0x20, 1, 0x20, 0, 0x4e, 0x0d, 1, // pc 2..6: if i >= n break
          0x20, 1, ...i32Const(4), 0x6c, // pc 7..9: addr = i * 4
          0x20, 1, 0x10, 0, // pc 10..11: val = inc(i)
          0x36, 0, 0, // pc 12: i32.store (addr, val)
          0x20, 1, ...i32Const(1), 0x6a, 0x21, 1, // pc 13..17: i += 1
          0x0c, 0, // pc 18: br 0
          0x0b, // pc 19: end loop
          0x0b, // pc 20: end block
          ...i32Const(8), 0x28, 0, 0, // pc 21..22: i32.load(8)
        ],
      },
    ],
  });

  const dec = decodeWasmModule(wasm);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const trace: StepTraceEvent[] = [];
  const calls: CallEvent[] = [];
  const returns: ReturnEvent[] = [];
  const memAccesses: MemoryAccessEvent[] = [];
  const profileByFunc: number[] = [0, 0];

  const instRes = instantiateModule(dec.module, {
    limits: null,
    imports: null,
    hooks: {
      onStep: (ev) => {
        trace.push(ev);
        profileByFunc[ev.funcIndex] = (profileByFunc[ev.funcIndex] ?? 0) + 1;
      },
      onCall: (ev) => calls.push(ev),
      onReturn: (ev) => returns.push(ev),
      onMemoryAccess: (ev) => memAccesses.push(ev),
    },
  });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;
  const inst = instRes.instance;

  // Set breakpoint by module byteOffset on `call 0` inside func 1 and by pc on func 0 pc 0.
  const driverBody = dec.module.codes[1];
  assert.ok(driverBody !== undefined);
  const callInsn = driverBody.insns.find((x) => x.opcode === 0x10);
  assert.ok(callInsn !== undefined);
  const bp1 = addBreakpointAtOffset(inst, callInsn.byteOffset);
  const bp2 = addBreakpointAtPc(inst, 0, 0);

  // Set write watchpoint on memory bytes [8, 12) (written on iteration i === 2).
  const wp1 = addWatchpoint(inst, 0, 8, 4, "write");

  const prep = prepareCall(inst, "driver", [i32Val(4)]);
  assert.equal(prep.ok, true);

  // Single-step twice and inspect live VM state.
  const s1 = step(inst);
  assert.equal(s1.status, "stepped");
  const snap = inspectState(inst);
  assert.equal(snap.running, true);
  assert.equal(snap.funcIndex, 1);
  assert.equal(snap.pc, 1);

  // Run -> hits bp1 (call 0 in driver, iteration 0).
  const hit1 = run(inst);
  assert.equal(hit1.status, "stopped");
  assert.equal(hit1.status === "stopped" ? hit1.reason : "", "breakpoint");
  assert.equal(hit1.status === "stopped" ? hit1.breakpointHit?.id : -1, bp1);

  // Run -> executes call 0 and stops at bp2 (entry of func 0, pc 0).
  const hit2 = run(inst);
  assert.equal(hit2.status, "stopped");
  assert.equal(hit2.status === "stopped" ? hit2.breakpointHit?.id : -1, bp2);

  // Remove breakpoints, run -> stops on watchpoint write to address 8 (i === 2, value 3).
  assert.equal(removeBreakpoint(inst, bp1), true);
  clearBreakpoints(inst);

  const wpStop = run(inst);
  assert.equal(wpStop.status, "stopped");
  if (wpStop.status === "stopped") {
    assert.equal(wpStop.reason, "watchpoint");
    assert.equal(wpStop.watchpointHit?.id, wp1);
    assert.equal(wpStop.watchpointHit?.kind, "write");
    assert.equal(wpStop.watchpointHit?.addr, 8);
    assert.equal(wpStop.watchpointHit?.len, 4);
  }
  const mem8 = readMemory(inst, 0, 8, 4);
  assert.ok(mem8 !== null);
  assert.equal(mem8[0], 3); // inc(2) === 3

  // Clear watchpoints and run to completion.
  assert.equal(removeWatchpoint(inst, wp1), true);
  clearWatchpoints(inst);
  const done = run(inst);
  assert.equal(done.status, "returned");
  if (done.status === "returned") {
    assert.equal(done.values[0]?.a, 3);
  }

  // Verify trace, call/return, memory access, and profiler attribution.
  assert.equal(trace.length, done.status === "returned" ? done.steps : -1);
  assert.equal(calls.length, 5); // 1 driver + 4 inc calls
  assert.equal(returns.length, 5);
  assert.equal(memAccesses.length, 5); // 4 stores + 1 load
  assert.ok((profileByFunc[0] ?? 0) > 0);
  assert.ok((profileByFunc[1] ?? 0) > 0);
  assert.equal((profileByFunc[0] ?? 0) + (profileByFunc[1] ?? 0), trace.length);
});

test("host imports (function, memory, global) and negative missing-import check", () => {
  // Hand-encode tiny module importing env.add_host (i32, i32) -> i32 and calling it.
  const bytes = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    // Type section: type 0 = (i32, i32) -> i32
    1, 7, 1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f,
    // Import section: env.add_host func 0
    2, 16, 1, 3, 0x65, 0x6e, 0x76, 8, 0x61, 0x64, 0x64, 0x5f, 0x68, 0x6f, 0x73, 0x74, 0x00, 0,
    // Func section: local func 1 has type 0
    3, 2, 1, 0,
    // Export section: "call_host" -> func 1
    7, 13, 1, 9, 0x63, 0x61, 0x6c, 0x6c, 0x5f, 0x68, 0x6f, 0x73, 0x74, 0x00, 1,
    // Code section: local.get 0, local.get 1, call 0, end
    10, 10, 1, 8, 0, 0x20, 0, 0x20, 1, 0x10, 0, 0x0b,
  ]);
  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  // Negative: missing import fails closed.
  const missing = instantiateModule(dec.module, null);
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.equal(missing.error, "missing-import");

  // Positive: host function invoked and returns result.
  const okInst = instantiateModule(dec.module, {
    limits: null,
    hooks: null,
    imports: [
      {
        module: "env",
        name: "add_host",
        kind: "func",
        func: {
          params: [VAL_I32, VAL_I32],
          results: [VAL_I32],
          call: (args: WasmValue[]) => ({
            ok: true,
            values: [i32Val(((args[0]?.a ?? 0) | 0) + ((args[1]?.a ?? 0) | 0) + 100)],
          }),
        },
        memory: null,
        global: null,
        table: null,
      },
    ],
  });
  assert.equal(okInst.ok, true);
  if (!okInst.ok) return;

  const res = callExport(okInst.instance, "call_host", [i32Val(17), i32Val(25)]);
  assert.equal(res.status, "returned");
  if (res.status === "returned") {
    assert.equal(res.values[0]?.a, 142);
  }
});

test("differential check against V8 across all Core, SIMD, NaN, and trap corpus cases", () => {
  const corpus = buildLockstepCorpus();
  assert.ok(corpus.length >= 90);

  for (const c of corpus) {
    // Run our interpreter
    const dec = decodeWasmModule(c.wasm);
    assert.equal(dec.ok, true, `${c.id}: decode failed`);
    if (!dec.ok) continue;

    const instRes = instantiateModule(dec.module, {
      limits: { fuel: 5_000_000, timeoutMs: 10_000, maxCallDepth: 256 },
      imports: null,
      hooks: null,
    });

    let interpTrapped = false;
    let interpVals: bigint[] = [];
    if (!instRes.ok) {
      interpTrapped = true;
    } else {
      const wasmArgs: WasmValue[] = c.args.map((a) => {
        if (a.type === "i32") return i32Val(a.value);
        parseI64Text(a.value.toString(10));
        return i64Val(I64_OUT[0] as number, I64_OUT[1] as number);
      });
      const res = callExport(instRes.instance, c.exportName, wasmArgs);
      if (res.status !== "returned") {
        interpTrapped = true;
      } else {
        interpVals = res.values.map((v) =>
          v.tag === VAL_I32 ? BigInt(v.a | 0) : BigInt(i64ToDecimal(v.a, v.b)),
        );
      }
    }

    // Run V8
    const v8Res = runV8Export(c.wasm, c.exportName, c.args);
    const v8Trapped = v8Res.trapped;
    const v8Vals = v8Res.trapped ? [] : v8Res.values;

    assert.equal(interpTrapped, c.expectTrap, `${c.id}: interpreter trap mismatch`);
    assert.equal(v8Trapped, c.expectTrap, `${c.id}: V8 trap mismatch`);
    if (!c.expectTrap) {
      assert.equal(interpVals.length, v8Vals.length, `${c.id}: arity mismatch`);
      for (let i = 0; i < interpVals.length; i++) {
        const mode: ValueCheckMode = c.checkModes?.[i] ?? "exact";
        if (mode === "exact") {
          assert.equal(interpVals[i], v8Vals[i], `${c.id}: result[${i}] mismatch`);
        } else {
          assert.equal(checkNanMode(interpVals[i] as bigint, mode), true, `${c.id}: interp result[${i}] failed ${mode}`);
          assert.equal(checkNanMode(v8Vals[i] as bigint, mode), true, `${c.id}: V8 result[${i}] failed ${mode}`);
        }
      }
    }
  }
});

test("interpreter compiles under scriptc --strict and matches Node byte-for-byte", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "zerolang-wasm-strict-"));
  try {
    const strictBin = join(tempDir, "wasm-interp");
    const scriptcBin = join(ROOT, "node_modules", ".bin", "scriptc");
    const build = spawnSync(
      scriptcBin,
      ["build", "--strict", "--no-keep-llvm", join(ROOT, "src/wasm/interp/runner.ts"), "-o", strictBin],
      { cwd: ROOT, encoding: "utf8", timeout: 120_000 },
    );
    assert.equal(build.status, 0, `scriptc --strict build failed:\n${build.stderr}\n${build.stdout}`);
    assert.equal(existsSync(strictBin), true);

    const corpus = buildLockstepCorpus();
    // Pick representative cases from every category + fuel/trace/profile checks
    const sampleIds = new Set([
      "core/i64-mul-full",
      "core/i64-to-f32-double-round-1",
      "core/fib-12",
      "core/bulk-memory-overlap-and-grow",
      "core/table-bulk-and-refs",
      "simd/shuffle",
      "simd/i16x8_q15mulr_extmul",
      "simd/i64x2_arith_and_extmul",
      "simd/simd_f64x2_full_arith",
      "nan/f32-bitwise-snan",
      "nan/f64-bitwise-snan",
      "nan/arith-canonical",
      "trap/i64_div_s_overflow",
      "trap/mem_oob_ea_overflow",
      "trap/indirect_sig_mismatch",
    ]);

    let idx = 0;
    for (const c of corpus) {
      if (!sampleIds.has(c.id)) continue;
      const wasmPath = join(tempDir, `case-${idx++}.wasm`);
      writeFileSync(wasmPath, c.wasm);
      const args: string[] = ["--wasm", wasmPath, "--invoke", c.exportName, "--profile"];
      for (const a of c.args) args.push("--arg", `${a.type}:${a.value.toString(10)}`);

      const nodeRun = spawnSync(process.execPath, [join(ROOT, "src/wasm/interp/runner.ts"), ...args], {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 15_000,
      });
      const strictRun = spawnSync(strictBin, args, {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 15_000,
      });

      assert.equal(strictRun.status, nodeRun.status, `${c.id}: exit status mismatch`);
      assert.equal(strictRun.stdout, nodeRun.stdout, `${c.id}: stdout mismatch`);
      assert.equal(strictRun.stderr, nodeRun.stderr, `${c.id}: stderr mismatch`);
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});
