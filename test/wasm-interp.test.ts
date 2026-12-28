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
import { existsSync, mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
} from "../src/wasm/index.ts";
import { readWasmFileBounded } from "../src/wasm/interp/io.ts";
import {
  MAX_BLOCK_DEPTH,
  MAX_DECODE_MODULE_BYTES,
  MAX_FUNC_LOCALS,
  MAX_MODULE_LOCALS,
  MAX_VALIDATION_WORK,
  VAL_EXTERNREF,
  VAL_FUNCREF,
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
  externRefVal,
  funcRefVal,
  i32Val,
  i64ToDecimal,
  i64Val,
  inspectState,
  instantiateModule,
  limitsFromProfile,
  parseI64Text,
  I64_OUT,
  prepareCall,
  readGlobal,
  readMemory,
  refuel,
  removeBreakpoint,
  removeWatchpoint,
  resetTimeout,
  run,
  step,
  validateWasmModule,
  type HostGlobal,
  type HostMemory,
  type HostTable,
  type CallEvent,
  type MemoryAccessEvent,
  type ReturnEvent,
  type StepTraceEvent,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import {
  T_I32,
  T_I64,
  T_VOID,
  buildWasm,
  fcOp,
  i32Const,
  simdOp,
  uleb,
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
    const features =
      c.wasmFeatures !== undefined && c.wasmFeatures.length > 0
        ? {
            tailCall: c.wasmFeatures.includes("tail-call"),
            relaxedSimd: c.wasmFeatures.includes("relaxed-simd"),
            wideArithmetic: c.wasmFeatures.includes("wide-arithmetic"),
          }
        : undefined;
    const dec = decodeWasmModule(c.wasm, features !== undefined ? { features } : undefined);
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
      "tail-call/deep-recursion-2000",
    ]);

    let idx = 0;
    for (const c of corpus) {
      if (!sampleIds.has(c.id)) continue;
      const wasmPath = join(tempDir, `case-${idx++}.wasm`);
      writeFileSync(wasmPath, c.wasm);
      const args: string[] = ["--wasm", wasmPath, "--invoke", c.exportName, "--profile"];
      if (c.wasmFeatures !== undefined && c.wasmFeatures.length > 0) {
        args.push("--wasm-features", c.wasmFeatures.join(","));
      }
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

    // Bounded runner input parity: oversized regular file, symlink to valid file, FIFO, /dev/zero.
    const validPath = join(tempDir, "valid-minimal.wasm");
    writeFileSync(validPath, buildWasm({ funcs: [{ name: "f", params: [], results: [T_I32], body: i32Const(7) }] }));
    const validLink = join(tempDir, "valid-link.wasm");
    symlinkSync(validPath, validLink);

    const oversizedPath = join(tempDir, "oversized.wasm");
    writeFileSync(oversizedPath, new Uint8Array(0));
    truncateSync(oversizedPath, MAX_DECODE_MODULE_BYTES + 1);

    const ioParityPaths: { label: string; args: string[]; expectedStatus: number }[] = [
      { label: "symlink-valid", args: ["--wasm", validLink, "--invoke", "f"], expectedStatus: 0 },
      { label: "oversized-file", args: ["--wasm", oversizedPath], expectedStatus: 1 },
      { label: "directory", args: ["--wasm", tempDir], expectedStatus: 2 },
    ];
    if (process.platform !== "win32") {
      const fifoPath = join(tempDir, "input.fifo");
      const mkfifoRes = spawnSync("mkfifo", [fifoPath], { encoding: "utf8", timeout: 5_000 });
      assert.equal(mkfifoRes.status, 0, `mkfifo failed: ${mkfifoRes.stderr}`);
      const fifoLink = join(tempDir, "fifo-link.wasm");
      symlinkSync(fifoPath, fifoLink);
      const devZeroLink = join(tempDir, "dev-zero-link.wasm");
      symlinkSync("/dev/zero", devZeroLink);
      ioParityPaths.push(
        { label: "fifo", args: ["--wasm", fifoPath], expectedStatus: 2 },
        { label: "symlink-fifo", args: ["--wasm", fifoLink], expectedStatus: 2 },
        { label: "symlink-dev-zero", args: ["--wasm", devZeroLink], expectedStatus: 2 },
      );
    }

    for (const item of ioParityPaths) {
      const nodeRun = spawnSync(process.execPath, [join(ROOT, "src/wasm/interp/runner.ts"), ...item.args], {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 5_000,
      });
      const strictRun = spawnSync(strictBin, item.args, {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 5_000,
      });
      assert.equal(nodeRun.status, item.expectedStatus, `${item.label}: unexpected Node exit status`);
      assert.equal(strictRun.status, nodeRun.status, `${item.label}: exit status mismatch`);
      assert.equal(strictRun.stdout, nodeRun.stdout, `${item.label}: stdout mismatch`);
      assert.equal(strictRun.stderr, nodeRun.stderr, `${item.label}: stderr mismatch`);
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

function buildModule(spec: {
  types?: { params: number[]; results: number[] }[];
  imports?: (
    | { module: string; name: string; kind: "func"; typeIdx: number }
    | { module: string; name: string; kind: "memory"; min: number; max?: number }
    | { module: string; name: string; kind: "global"; valType: number; mutable: boolean }
    | { module: string; name: string; kind: "table"; elemType: number; min: number; max?: number }
  )[];
  tables?: { elemType: number; min: number; max?: number }[];
  globals?: { type: number; mutable: boolean; init: number[] }[];
  declarativeElems?: number[][];
  funcs?: { typeIdx: number; locals?: { count: number; type: number }[]; body: number[] }[];
  exports?: { name: string; kind: "func"; index: number }[];
}): Uint8Array {
  const sec = (id: number, payload: number[]): number[] => [id, ...uleb(payload.length), ...payload];
  const str = (s: string): number[] => {
    const b = Array.from(Buffer.from(s, "utf8"));
    return [...uleb(b.length), ...b];
  };
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  if (spec.types && spec.types.length > 0) {
    const p: number[] = [...uleb(spec.types.length)];
    for (const t of spec.types) {
      p.push(0x60, ...uleb(t.params.length), ...t.params, ...uleb(t.results.length), ...t.results);
    }
    out.push(...sec(1, p));
  }
  if (spec.imports && spec.imports.length > 0) {
    const p: number[] = [...uleb(spec.imports.length)];
    for (const imp of spec.imports) {
      p.push(...str(imp.module), ...str(imp.name));
      if (imp.kind === "func") {
        p.push(0x00, ...uleb(imp.typeIdx));
      } else if (imp.kind === "table") {
        if (imp.max !== undefined) {
          p.push(0x01, imp.elemType, 0x01, ...uleb(imp.min), ...uleb(imp.max));
        } else {
          p.push(0x01, imp.elemType, 0x00, ...uleb(imp.min));
        }
      } else if (imp.kind === "global") {
        p.push(0x03, imp.valType, imp.mutable ? 0x01 : 0x00);
      } else if (imp.max !== undefined) {
        p.push(0x02, 0x01, ...uleb(imp.min), ...uleb(imp.max));
      } else {
        p.push(0x02, 0x00, ...uleb(imp.min));
      }
    }
    out.push(...sec(2, p));
  }
  if (spec.funcs && spec.funcs.length > 0) {
    const p: number[] = [...uleb(spec.funcs.length)];
    for (const fn of spec.funcs) p.push(...uleb(fn.typeIdx));
    out.push(...sec(3, p));
  }
  if (spec.tables && spec.tables.length > 0) {
    const p: number[] = [...uleb(spec.tables.length)];
    for (const tbl of spec.tables) {
      if (tbl.max !== undefined) {
        p.push(tbl.elemType, 0x01, ...uleb(tbl.min), ...uleb(tbl.max));
      } else {
        p.push(tbl.elemType, 0x00, ...uleb(tbl.min));
      }
    }
    out.push(...sec(4, p));
  }
  if (spec.globals && spec.globals.length > 0) {
    const p: number[] = [...uleb(spec.globals.length)];
    for (const g of spec.globals) {
      p.push(g.type, g.mutable ? 1 : 0, ...g.init, 0x0b);
    }
    out.push(...sec(6, p));
  }
  if (spec.exports && spec.exports.length > 0) {
    const p: number[] = [...uleb(spec.exports.length)];
    for (const ex of spec.exports) {
      p.push(...str(ex.name), 0x00, ...uleb(ex.index));
    }
    out.push(...sec(7, p));
  }
  if (spec.declarativeElems && spec.declarativeElems.length > 0) {
    const p: number[] = [...uleb(spec.declarativeElems.length)];
    for (const idxs of spec.declarativeElems) {
      p.push(0x03, 0x00, ...uleb(idxs.length));
      for (const idx of idxs) p.push(...uleb(idx));
    }
    out.push(...sec(9, p));
  }
  if (spec.funcs && spec.funcs.length > 0) {
    const p: number[] = [...uleb(spec.funcs.length)];
    for (const fn of spec.funcs) {
      const locs = fn.locals ?? [];
      const body: number[] = [...uleb(locs.length)];
      for (const l of locs) body.push(...uleb(l.count), l.type);
      body.push(...fn.body, 0x0b);
      p.push(...uleb(body.length), ...body);
    }
    out.push(...sec(10, p));
  }
  return Uint8Array.from(out);
}

test("memory.grow on an imported memory updates the shared HostMemory for host and peer instances", () => {
  const sharedMem: HostMemory = {
    bytes: new Uint8Array(WASM_PAGE_BYTES),
    maxPages: 4,
  };
  const memImport = {
    module: "env",
    name: "mem",
    kind: "memory" as const,
    func: null,
    memory: sharedMem,
    global: null,
    table: null,
  };

  // Module A imports env.mem (1..4), grows by 1 page, and writes 0x42 at byte 65536.
  const modABytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    imports: [{ module: "env", name: "mem", kind: "memory", min: 1, max: 4 }],
    funcs: [
      {
        typeIdx: 0,
        body: [
          0x41, 0x01, // i32.const 1
          0x40, 0x00, // memory.grow 0 -> old pages (1)
          0x1a, // drop
          0x41, 0x80, 0x80, 0x04, // i32.const 65536
          0x41, 0x2a, // i32.const 0x2a
          0x3a, 0x00, 0x00, // i32.store8
          0x3f, 0x00, // memory.size 0 -> 2
        ],
      },
    ],
    exports: [{ name: "grow_and_write", kind: "func", index: 0 }],
  });

  // Module B imports the same env.mem (1..4) and reads memory.size + byte at 65536.
  const modBBytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    imports: [{ module: "env", name: "mem", kind: "memory", min: 1, max: 4 }],
    funcs: [
      {
        typeIdx: 0,
        body: [
          0x3f, 0x00, // memory.size -> 2
          0x41, 0x08, // i32.const 8
          0x74, // i32.shl -> 2 << 8
          0x41, 0x80, 0x80, 0x04, // i32.const 65536
          0x2d, 0x00, 0x00, // i32.load8_u -> 0x42
          0x72, // i32.or -> (2 << 8) | 0x42
        ],
      },
    ],
    exports: [{ name: "read_shared", kind: "func", index: 0 }],
  });

  const decA = decodeWasmModule(modABytes);
  const decB = decodeWasmModule(modBBytes);
  if (!decA.ok) assert.fail(decA.error);
  if (!decB.ok) assert.fail(decB.error);

  const instA = instantiateModule(decA.module, { limits: null, imports: [memImport], hooks: null });
  const instB = instantiateModule(decB.module, { limits: null, imports: [memImport], hooks: null });
  if (!instA.ok) assert.fail(instA.detail);
  if (!instB.ok) assert.fail(instB.detail);

  const resA = callExport(instA.instance, "grow_and_write", []);
  assert.equal(resA.status, "returned");
  if (resA.status === "returned") assert.equal(resA.values[0]?.a, 2);

  // Host observes grown buffer and written byte directly.
  assert.equal(sharedMem.bytes.length, 2 * WASM_PAGE_BYTES);
  assert.equal(sharedMem.bytes[WASM_PAGE_BYTES], 0x2a);

  // Peer instance B observes the grown size and written byte without trapping.
  const resB = callExport(instB.instance, "read_shared", []);
  assert.equal(resB.status, "returned");
  if (resB.status === "returned") assert.equal(resB.values[0]?.a, (2 << 8) | 0x2a);
});

test("out-of-range label depths in br, br_if, and br_table fail closed during decoding", () => {
  const badBr = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [{ typeIdx: 0, body: [0x0c, 0x01] }], // br 1 at depth 0
  });
  assert.equal(decodeWasmModule(badBr).ok, false);

  const badBrIf = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [{ typeIdx: 0, body: [0x02, 0x40, 0x41, 0x01, 0x0d, 0x02, 0x0b] }], // br_if 2 at depth 1
  });
  assert.equal(decodeWasmModule(badBrIf).ok, false);

  const badBrTableTarget = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [{ typeIdx: 0, body: [0x41, 0x00, 0x0e, 0x01, 0x05, 0x00] }], // br_table [5] default=0
  });
  assert.equal(decodeWasmModule(badBrTableTarget).ok, false);

  const badBrTableDefault = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [{ typeIdx: 0, body: [0x41, 0x00, 0x0e, 0x01, 0x00, 0x02] }], // br_table [0] default=2
  });
  assert.equal(decodeWasmModule(badBrTableDefault).ok, false);
});

test("validator rejects forged externref handles, type/control/reference mismatches, and guards host calls", () => {
  // Forged externref attack: store i32 into externref local and pass to host import.
  let sinkCalled = false;
  const forgedModBytes = buildModule({
    types: [
      { params: [VAL_EXTERNREF], results: [T_I32] },
      { params: [], results: [T_I32] },
    ],
    imports: [{ module: "env", name: "sink", kind: "func", typeIdx: 0 }],
    funcs: [
      {
        typeIdx: 1,
        locals: [{ count: 1, type: VAL_EXTERNREF }],
        body: [
          0x41, 0x07, // i32.const 7
          0x21, 0x00, // local.set 0 (externref local!) — must be rejected
          0x20, 0x00, // local.get 0
          0x10, 0x00, // call env.sink
        ],
      },
    ],
    exports: [{ name: "forge", kind: "func", index: 1 }],
  });
  const forgedDec = decodeWasmModule(forgedModBytes);
  if (!forgedDec.ok) assert.fail(forgedDec.error);
  const forgedVal = validateWasmModule(forgedDec.module);
  assert.equal(forgedVal.ok, false);
  const forgedInst = instantiateModule(forgedDec.module, {
    limits: null,
    imports: [
      {
        module: "env",
        name: "sink",
        kind: "func",
        func: {
          params: [VAL_EXTERNREF],
          results: [VAL_I32],
          call: () => {
            sinkCalled = true;
            return { ok: true, values: [i32Val(1)] };
          },
        },
        memory: null,
        global: null,
        table: null,
      },
    ],
    hooks: null,
  });
  assert.equal(forgedInst.ok, false);
  if (!forgedInst.ok) assert.equal(forgedInst.error, "validation-failed");
  assert.equal(sinkCalled, false);

  // Valid externref pass-through succeeds cleanly.
  const validExtBytes = buildModule({
    types: [
      { params: [VAL_EXTERNREF], results: [T_I32] },
      { params: [VAL_EXTERNREF], results: [T_I32] },
    ],
    imports: [{ module: "env", name: "sink", kind: "func", typeIdx: 0 }],
    funcs: [
      {
        typeIdx: 1,
        body: [0x20, 0x00, 0x10, 0x00],
      },
    ],
    exports: [{ name: "pass", kind: "func", index: 1 }],
  });
  const validExtDec = decodeWasmModule(validExtBytes);
  if (!validExtDec.ok) assert.fail(validExtDec.error);
  const validExtInst = instantiateModule(validExtDec.module, {
    limits: null,
    imports: [
      {
        module: "env",
        name: "sink",
        kind: "func",
        func: {
          params: [VAL_EXTERNREF],
          results: [VAL_I32],
          call: (args) => ({ ok: true, values: [i32Val(args[0]!.b === 1 ? args[0]!.a : 0)] }),
        },
        memory: null,
        global: null,
        table: null,
      },
    ],
    hooks: null,
  });
  if (!validExtInst.ok) assert.fail(validExtInst.detail);
  const passRes = callExport(validExtInst.instance, "pass", [externRefVal(99)]);
  assert.equal(passRes.status, "returned");
  if (passRes.status === "returned") assert.equal(passRes.values[0]?.a, 99);

  // Additional invalid operand/control/reference bodies must fail validation.
  const invalidBodies: Uint8Array[] = [
    // i32 fed to i64.add
    buildModule({
      types: [{ params: [], results: [T_I64] }],
      funcs: [{ typeIdx: 0, body: [0x41, 0x01, 0x41, 0x02, 0x7c] }],
    }),
    // non-void if without else
    buildModule({
      types: [{ params: [], results: [T_I32] }],
      funcs: [{ typeIdx: 0, body: [0x41, 0x01, 0x04, T_I32, 0x41, 0x02, 0x0b] }],
    }),
    // untyped select on externref
    buildModule({
      types: [{ params: [VAL_EXTERNREF, VAL_EXTERNREF], results: [VAL_EXTERNREF] }],
      funcs: [{ typeIdx: 0, body: [0x20, 0x00, 0x20, 0x01, 0x41, 0x01, 0x1b] }],
    }),
    // ref.is_null on i32
    buildModule({
      types: [{ params: [], results: [T_I32] }],
      funcs: [{ typeIdx: 0, body: [0x41, 0x00, 0xd1] }],
    }),
    // global.set on immutable global
    buildModule({
      types: [{ params: [], results: [] }],
      globals: [{ type: T_I32, mutable: false, init: [0x41, 0x00] }],
      funcs: [{ typeIdx: 0, body: [0x41, 0x01, 0x24, 0x00] }],
    }),
    // out-of-range local.get
    buildModule({
      types: [{ params: [], results: [T_I32] }],
      funcs: [{ typeIdx: 0, body: [0x20, 0x05] }],
    }),
  ];
  for (let i = 0; i < invalidBodies.length; i++) {
    const dec = decodeWasmModule(invalidBodies[i]!);
    if (!dec.ok) assert.fail(`invalidBodies[${i}] failed decode unexpectedly: ${dec.error}`);
    const inst = instantiateModule(dec.module);
    assert.equal(inst.ok, false, `invalidBodies[${i}] must fail validation`);
    if (!inst.ok) assert.equal(inst.error, "validation-failed");
  }

  // Defense-in-depth: host function returning wrong value tag traps with host-trap.
  const badHostInst = instantiateModule(validExtDec.module, {
    limits: null,
    imports: [
      {
        module: "env",
        name: "sink",
        kind: "func",
        func: {
          params: [VAL_EXTERNREF],
          results: [VAL_I32],
          call: () => ({ ok: true, values: [i64Val(1, 0)] }), // wrong return type!
        },
        memory: null,
        global: null,
        table: null,
      },
    ],
    hooks: null,
  });
  if (!badHostInst.ok) assert.fail(badHostInst.detail);
  const badHostRes = callExport(badHostInst.instance, "pass", [externRefVal(1)]);
  assert.equal(badHostRes.status, "trapped");
  if (badHostRes.status === "trapped") assert.equal(badHostRes.trap, "host-trap");
});

test("decoder keeps local runs compact, enforces aggregate locals budget, and bounds frame expansion", () => {
  // 1) Aggregate module locals bomb: 10 tiny functions each declaring 40,000 locals (400,000 > MAX_MODULE_LOCALS).
  const bombFuncs: { typeIdx: number; locals: { count: number; type: number }[]; body: number[] }[] = [];
  for (let i = 0; i < 10; i++) {
    bombFuncs.push({ typeIdx: 0, locals: [{ count: 40_000, type: T_I32 }], body: [] });
  }
  const bombBytes = buildModule({
    types: [{ params: [], results: [] }],
    funcs: bombFuncs,
  });
  assert.equal(40_000 * 10 > MAX_MODULE_LOCALS, true);
  const bombDec = decodeWasmModule(bombBytes);
  assert.equal(bombDec.ok, false, "aggregate locals bomb must be refused before expansion");

  // 2) Single function exceeding MAX_FUNC_LOCALS is refused immediately.
  const hugeFuncBytes = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [{ typeIdx: 0, locals: [{ count: MAX_FUNC_LOCALS + 1, type: T_I32 }], body: [] }],
  });
  assert.equal(decodeWasmModule(hugeFuncBytes).ok, false);

  // 3) Valid function with 20,000 locals stays a single compact run in decoded form and
  // respects the runtime frame allocation budget (`maxValueStack`).
  const compactBytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    funcs: [
      {
        typeIdx: 0,
        locals: [{ count: 20_000, type: T_I32 }],
        body: [0x41, 0x2a, 0x21, 0x9f, 0x9c, 0x01, 0x20, 0x9f, 0x9c, 0x01], // set/get local 19999
      },
    ],
    exports: [{ name: "last_local", kind: "func", index: 0 }],
  });
  const compactDec = decodeWasmModule(compactBytes);
  if (!compactDec.ok) assert.fail(compactDec.error);
  assert.equal(compactDec.module.codes[0]?.localRuns.length, 1);
  assert.equal(compactDec.module.codes[0]?.localCount, 20_000);

  // Succeeds within default frame budget.
  const okInst = instantiateModule(compactDec.module);
  if (!okInst.ok) assert.fail(okInst.detail);
  const okRes = callExport(okInst.instance, "last_local", []);
  assert.equal(okRes.status, "returned");
  if (okRes.status === "returned") assert.equal(okRes.values[0]?.a, 42);

  // Refused cleanly when maxValueStack is smaller than the frame's local count.
  const tightInst = instantiateModule(compactDec.module, {
    limits: { maxValueStack: 64 },
    imports: null,
    hooks: null,
  });
  if (!tightInst.ok) assert.fail(tightInst.detail);
  const prep = prepareCall(tightInst.instance, "last_local", []);
  assert.equal(prep.ok, false);
  if (!prep.ok) assert.equal(prep.error, "stack-overflow");
});

test("unreachable br_table with equal-arity targets of different result types matches WebAssembly.validate", () => {
  const v8Validate = (bytes: Uint8Array): boolean =>
    (globalThis as unknown as { WebAssembly: { validate(buf: Uint8Array): boolean } }).WebAssembly.validate(bytes);
  // 1) Unreachable empty polymorphic stack: block(i64) { block(i32) { unreachable; br_table 0 1 } drop; unreachable } drop
  const emptyPoly = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [
      {
        typeIdx: 0,
        body: [0x02, 0x7e, 0x02, 0x7f, 0x00, 0x0e, 0x01, 0x00, 0x01, 0x0b, 0x1a, 0x00, 0x0b, 0x1a],
      },
    ],
  });
  assert.equal(v8Validate(emptyPoly), true);
  const emptyPolyDec = decodeWasmModule(emptyPoly);
  if (!emptyPolyDec.ok) assert.fail(emptyPolyDec.error);
  assert.equal(validateWasmModule(emptyPolyDec.module).ok, true);
  assert.equal(instantiateModule(emptyPolyDec.module).ok, true);

  // 2) Partial concrete stack: top i32 matches both [f32, i32] and [i64, i32], lower slot is polymorphic.
  const partialPoly = buildModule({
    types: [
      { params: [], results: [] },
      { params: [], results: [0x7e, 0x7f] },
      { params: [], results: [0x7d, 0x7f] },
    ],
    funcs: [
      {
        typeIdx: 0,
        body: [
          0x02, 0x01,
          0x02, 0x02,
          0x00,
          0x41, 0x00,
          0x41, 0x00,
          0x0e, 0x01, 0x00, 0x01,
          0x0b, 0x1a, 0x1a, 0x00,
          0x0b, 0x1a, 0x1a,
        ],
      },
    ],
  });
  assert.equal(v8Validate(partialPoly), true);
  const partialPolyDec = decodeWasmModule(partialPoly);
  if (!partialPolyDec.ok) assert.fail(partialPolyDec.error);
  assert.equal(validateWasmModule(partialPolyDec.module).ok, true);

  // 3) Unreachable polymorphic value from select stays unknown across targets.
  const selectPoly = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [
      {
        typeIdx: 0,
        body: [0x02, 0x7e, 0x02, 0x7f, 0x00, 0x1b, 0x41, 0x00, 0x0e, 0x01, 0x00, 0x01, 0x0b, 0x1a, 0x00, 0x0b, 0x1a],
      },
    ],
  });
  assert.equal(v8Validate(selectPoly), true);
  const selectPolyDec = decodeWasmModule(selectPoly);
  if (!selectPolyDec.ok) assert.fail(selectPolyDec.error);
  assert.equal(validateWasmModule(selectPolyDec.module).ok, true);

  // 4) Negative: unreachable with concrete i32 payload cannot satisfy i64 default target.
  const concreteMismatch = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [
      {
        typeIdx: 0,
        body: [0x02, 0x7e, 0x02, 0x7f, 0x00, 0x41, 0x00, 0x41, 0x00, 0x0e, 0x01, 0x00, 0x01, 0x0b, 0x1a, 0x00, 0x0b, 0x1a],
      },
    ],
  });
  assert.equal(v8Validate(concreteMismatch), false);
  const concreteMismatchDec = decodeWasmModule(concreteMismatch);
  if (!concreteMismatchDec.ok) assert.fail(concreteMismatchDec.error);
  assert.equal(validateWasmModule(concreteMismatchDec.module).ok, false);

  // 5) Negative: reachable mismatched targets fail validation.
  const reachableMismatch = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [
      {
        typeIdx: 0,
        body: [0x02, 0x7e, 0x02, 0x7f, 0x41, 0x00, 0x41, 0x00, 0x0e, 0x01, 0x00, 0x01, 0x0b, 0x1a, 0x00, 0x0b, 0x1a],
      },
    ],
  });
  assert.equal(v8Validate(reachableMismatch), false);
  const reachableMismatchDec = decodeWasmModule(reachableMismatch);
  if (!reachableMismatchDec.ok) assert.fail(reachableMismatchDec.error);
  assert.equal(validateWasmModule(reachableMismatchDec.module).ok, false);

  // 6) Negative: unreachable targets with different arities fail validation.
  const arityMismatch = buildModule({
    types: [
      { params: [], results: [] },
      { params: [], results: [0x7e, 0x7f] },
    ],
    funcs: [
      {
        typeIdx: 0,
        body: [0x02, 0x01, 0x02, 0x7f, 0x00, 0x0e, 0x01, 0x00, 0x01, 0x0b, 0x1a, 0x00, 0x0b, 0x1a, 0x1a],
      },
    ],
  });
  assert.equal(v8Validate(arityMismatch), false);
  const arityMismatchDec = decodeWasmModule(arityMismatch);
  if (!arityMismatchDec.ok) assert.fail(arityMismatchDec.error);
  assert.equal(validateWasmModule(arityMismatchDec.module).ok, false);
});

test("decoder and runtime enforce module size, block depth, memory count, active locals, and aggregate table caps", () => {
  // 1) Oversized binary fails decode immediately.
  const oversized = new Uint8Array(MAX_DECODE_MODULE_BYTES + 1);
  oversized[0] = 0x00;
  oversized[1] = 0x61;
  oversized[2] = 0x73;
  oversized[3] = 0x6d;
  oversized[4] = 0x01;
  assert.equal(decodeWasmModule(oversized).ok, false);

  // 2) Excessive block nesting depth fails decode.
  const deepBody: number[] = [];
  for (let i = 0; i < MAX_BLOCK_DEPTH; i++) deepBody.push(0x02, 0x40);
  for (let i = 0; i < MAX_BLOCK_DEPTH; i++) deepBody.push(0x0b);
  const deepMod = buildModule({
    types: [{ params: [], results: [] }],
    funcs: [{ typeIdx: 0, body: deepBody }],
  });
  assert.equal(decodeWasmModule(deepMod).ok, false);

  // 3) Multiple imported memories with no memory section fail decode.
  const twoImportedMems = buildModule({
    imports: [
      { module: "env", name: "m0", kind: "memory", min: 1 },
      { module: "env", name: "m1", kind: "memory", min: 1 },
    ],
  });
  assert.equal(decodeWasmModule(twoImportedMems).ok, false);

  // 4) DataCount section without matching Data section fails decode.
  const badDataCount = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x0c, 0x01, 0x01, // DataCount = 1, no Data section
  ]);
  assert.equal(decodeWasmModule(badDataCount).ok, false);

  // 5) Recursive function with many locals traps when aggregate activeLocals exceeds maxValueStack.
  const recLocalsMod = buildModule({
    types: [{ params: [T_I32], results: [] }],
    funcs: [
      {
        typeIdx: 0,
        locals: [{ count: 100, type: T_I32 }],
        body: [
          0x20, 0x00, // local.get 0
          0x45, // i32.eqz
          0x04, 0x40, // if
          0x0f, // return
          0x0b, // end
          0x20, 0x00, // local.get 0
          0x41, 0x01, // i32.const 1
          0x6b, // i32.sub
          0x10, 0x00, // call 0
        ],
      },
    ],
    exports: [{ name: "rec", kind: "func", index: 0 }],
  });
  const recDec = decodeWasmModule(recLocalsMod);
  if (!recDec.ok) assert.fail(recDec.error);
  const recInst = instantiateModule(recDec.module, {
    limits: { maxValueStack: 250, maxCallDepth: 64 },
    imports: null,
    hooks: null,
  });
  if (!recInst.ok) assert.fail(recInst.detail);
  const recRes = callExport(recInst.instance, "rec", [i32Val(10)]);
  assert.equal(recRes.status, "trapped");
  if (recRes.status === "trapped") assert.equal(recRes.trap, "call-stack-exhausted");

  // 6) Multiple tables whose combined initial size exceeds maxTableElements fail instantiation.
  const multiTable = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x04, 0x07, 0x02, // Table section, 2 tables
    0x70, 0x00, 0x0a, // funcref min=10
    0x70, 0x00, 0x0a, // funcref min=10
  ]);
  const multiTableDec = decodeWasmModule(multiTable);
  if (!multiTableDec.ok) assert.fail(multiTableDec.error);
  const multiTableInst = instantiateModule(multiTableDec.module, {
    limits: { maxTableElements: 15 },
    imports: null,
    hooks: null,
  });
  assert.equal(multiTableInst.ok, false);
  if (!multiTableInst.ok) assert.equal(multiTableInst.error, "table-cap");
});

test("standalone runner rejects non-regular files and oversized inputs without blocking or over-reading", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "zerolang-wasm-runner-io-"));
  const runnerPath = join(ROOT, "src/wasm/interp/runner.ts");
  try {
    // 1) Oversized sparse regular file (1 GiB) and MAX_DECODE_MODULE_BYTES + 1 fail via fstat before reading.
    const hugePath = join(tempDir, "huge.wasm");
    writeFileSync(hugePath, new Uint8Array(0));
    truncateSync(hugePath, 1024 * 1024 * 1024);

    const overOnePath = join(tempDir, "over-one.wasm");
    writeFileSync(overOnePath, new Uint8Array(0));
    truncateSync(overOnePath, MAX_DECODE_MODULE_BYTES + 1);

    const t0 = Date.now();
    const hugeRead = readWasmFileBounded(hugePath, MAX_DECODE_MODULE_BYTES);
    assert.equal(hugeRead.ok, false);
    if (!hugeRead.ok) {
      assert.equal(hugeRead.kind, "too-large");
      if (hugeRead.kind === "too-large") assert.equal(hugeRead.size, 1024 * 1024 * 1024);
    }

    const overOneRead = readWasmFileBounded(overOnePath, MAX_DECODE_MODULE_BYTES);
    assert.equal(overOneRead.ok, false);
    if (!overOneRead.ok) assert.equal(overOneRead.kind, "too-large");

    // 2) Symlink to a valid regular wasm file still reads cleanly up to exact cap.
    const validBytes = buildWasm({ funcs: [{ name: "f", params: [], results: [T_I32], body: i32Const(123) }] });
    const validPath = join(tempDir, "ok.wasm");
    writeFileSync(validPath, validBytes);
    const validLink = join(tempDir, "ok-link.wasm");
    symlinkSync(validPath, validLink);
    const validRead = readWasmFileBounded(validLink, validBytes.length);
    assert.equal(validRead.ok, true);
    if (validRead.ok) assert.deepEqual(validRead.bytes, validBytes);
    const tighterRead = readWasmFileBounded(validLink, validBytes.length - 1);
    assert.equal(tighterRead.ok, false);
    if (!tighterRead.ok) assert.equal(tighterRead.kind, "too-large");

    // 3) Bounded read loop stops at cap + 1 even when fstat reports size 0 (e.g. Linux /proc/self/stat).
    if (process.platform === "linux" && existsSync("/proc/self/stat")) {
      const growingRead = readWasmFileBounded("/proc/self/stat", 16);
      assert.equal(growingRead.ok, false);
      if (!growingRead.ok) {
        assert.equal(growingRead.kind, "too-large");
        if (growingRead.kind === "too-large") assert.equal(growingRead.size, 17);
      }
    }

    // 4) Non-regular files (FIFO, symlink to FIFO, symlink to /dev/zero, directory) fail immediately.
    if (process.platform !== "win32") {
      const fifoPath = join(tempDir, "pipe.fifo");
      const mk = spawnSync("mkfifo", [fifoPath], { encoding: "utf8", timeout: 5_000 });
      assert.equal(mk.status, 0, `mkfifo failed: ${mk.stderr}`);
      const fifoLink = join(tempDir, "pipe-link.wasm");
      symlinkSync(fifoPath, fifoLink);
      const devZeroLink = join(tempDir, "zero-link.wasm");
      symlinkSync("/dev/zero", devZeroLink);

      for (const target of [fifoPath, fifoLink, devZeroLink, tempDir]) {
        const res = readWasmFileBounded(target, MAX_DECODE_MODULE_BYTES);
        assert.equal(res.ok, false, `${target}: must be rejected`);
        if (!res.ok) {
          assert.equal(res.kind, "unreadable", `${target}: expected unreadable`);
          if (res.kind === "unreadable") {
            assert.ok(res.detail.includes("not a regular file"), `${target}: expected non-regular error`);
          }
        }
      }
    }

    assert.ok(Date.now() - t0 < 1_000, "bounded file reads must finish in under 1s");

    // End-to-end runner CLI check on symlink-to-FIFO (does not block).
    if (process.platform !== "win32") {
      const fifoLink = join(tempDir, "pipe-link.wasm");
      const cliFifo = spawnSync(process.execPath, [runnerPath, "--wasm", fifoLink], {
        cwd: ROOT,
        encoding: "utf8",
        timeout: 5_000,
      });
      assert.equal(cliFifo.status, 2);
      const errOut = JSON.parse(cliFifo.stderr) as { ok: boolean; error: string; detail: string };
      assert.equal(errOut.ok, false);
      assert.equal(errOut.error, "io");
      assert.ok(errOut.detail.includes("not a regular file"));
    }

    // End-to-end runner CLI check on oversized file (returns decode-error).
    const cliHuge = spawnSync(process.execPath, [runnerPath, "--wasm", hugePath], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 5_000,
    });
    assert.equal(cliHuge.status, 1);
    const hugeOut = JSON.parse(cliHuge.stdout) as { ok: boolean; status: string; error: string };
    assert.equal(hugeOut.ok, false);
    assert.equal(hugeOut.status, "decode-error");
    assert.ok(hugeOut.error.includes("exceeds decode byte limit"));
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("validator deduplicates repeated br_table targets and enforces aggregate validation work budget", () => {
  const v8Validate = (bytes: Uint8Array): boolean =>
    (globalThis as unknown as { WebAssembly: { validate(buf: Uint8Array): boolean } }).WebAssembly.validate(bytes);

  // 1) Positive: 50,000 repeated labels targeting a 1,000-result block (50M naive comparisons)
  // validates cleanly once each distinct target depth is checked only once.
  const repeatedArity = 1_000;
  const repeatedCount = 50_000;
  const wideTypes: number[] = [];
  for (let i = 0; i < repeatedArity; i++) wideTypes.push(T_I32);
  const repeatedBody: number[] = [
    0x00, // unreachable
    0x02, 0x01, // block (type 1): puts 4,000 concrete i32s on the operand stack
    0x41, 0x00, // i32.const 0
    0x0e, ...uleb(repeatedCount), // br_table with 50,000 cases + 1 default
  ];
  for (let i = 0; i <= repeatedCount; i++) repeatedBody.push(0x00);
  repeatedBody.push(0x0b, 0x00); // end block, unreachable for func result ()
  const repeatedMod = buildModule({
    types: [
      { params: [], results: [] },
      { params: wideTypes, results: wideTypes },
    ],
    funcs: [{ typeIdx: 0, body: repeatedBody }],
  });
  assert.equal(v8Validate(repeatedMod), true);
  const t0 = Date.now();
  const repeatedDec = decodeWasmModule(repeatedMod);
  if (!repeatedDec.ok) assert.fail(repeatedDec.error);
  const repeatedVal = validateWasmModule(repeatedDec.module);
  assert.equal(repeatedVal.ok, true);
  assert.ok(Date.now() - t0 < 1_000, "deduplicated br_table validation must stay well under 1s");

  // 2) Negative: distinct mismatched target after many repeated valid labels is still rejected.
  const mismatchBody: number[] = [
    0x02, 0x02, // outer block: () -> (i32, i64)
    0x02, 0x01, // inner block: () -> (i32, i32)
    0x41, 0x00, 0x41, 0x00, // concrete (i32, i32)
    0x41, 0x00, // br_table selector
    0x0e, ...uleb(101),
  ];
  for (let i = 0; i < 100; i++) mismatchBody.push(0x00); // 100 valid repeated depth 0
  mismatchBody.push(0x01, 0x00); // distinct mismatched depth 1, default depth 0
  mismatchBody.push(0x0b, 0x1a, 0x1a, 0x00, 0x0b, 0x1a, 0x1a);
  const mismatchMod = buildModule({
    types: [
      { params: [], results: [] },
      { params: [], results: [T_I32, T_I32] },
      { params: [], results: [T_I32, T_I64] },
    ],
    funcs: [{ typeIdx: 0, body: mismatchBody }],
  });
  assert.equal(v8Validate(mismatchMod), false);
  const mismatchDec = decodeWasmModule(mismatchMod);
  if (!mismatchDec.ok) assert.fail(mismatchDec.error);
  assert.equal(validateWasmModule(mismatchDec.module).ok, false);

  // 3) Negative: distinct br_table targets whose result-vector walks exceed MAX_VALIDATION_WORK
  // fail cleanly without hanging.
  const distinctArity = 10_000;
  const distinctDepths = Math.floor(MAX_VALIDATION_WORK / distinctArity) + 100; // 500 distinct targets -> 5M walks
  const tenK: number[] = [];
  for (let i = 0; i < distinctArity; i++) tenK.push(T_I32);
  const budgetBody: number[] = [];
  // 0-param blocks enter in O(1); unreachable + innermost block puts 10,000 concrete i32s on the stack.
  for (let i = 0; i < distinctDepths; i++) budgetBody.push(0x02, 0x01);
  budgetBody.push(0x00, 0x02, 0x02); // unreachable; innermost (10k i32) -> (10k i32)
  budgetBody.push(0x41, 0x00); // selector
  budgetBody.push(0x0e, ...uleb(distinctDepths));
  for (let i = 0; i <= distinctDepths; i++) budgetBody.push(...uleb(i));
  for (let i = 0; i <= distinctDepths; i++) budgetBody.push(0x0b);
  budgetBody.push(0x00);
  const budgetMod = buildModule({
    types: [
      { params: [], results: [] },
      { params: [], results: tenK },
      { params: tenK, results: tenK },
    ],
    funcs: [{ typeIdx: 0, body: budgetBody }],
  });
  const t1 = Date.now();
  const budgetDec = decodeWasmModule(budgetMod);
  if (!budgetDec.ok) assert.fail(budgetDec.error);
  const budgetVal = validateWasmModule(budgetDec.module);
  assert.equal(budgetVal.ok, false);
  if (!budgetVal.ok) assert.ok(budgetVal.detail.includes("validation work budget"));
  assert.ok(Date.now() - t1 < 1_000, "validation work budget rejection must stay well under 1s");
  const budgetInst = instantiateModule(budgetDec.module);
  assert.equal(budgetInst.ok, false);
  if (!budgetInst.ok) assert.equal(budgetInst.error, "validation-failed");
});

test("validator shares immutable block signatures and bounds nested indexed block work", () => {
  const v8Validate = (bytes: Uint8Array): boolean =>
    (globalThis as unknown as { WebAssembly: { validate(buf: Uint8Array): boolean } }).WebAssembly.validate(bytes);

  // 1) Positive: 200 nested indexed blocks with 500-element signatures validate cleanly and fast.
  const midArity = 500;
  const midDepth = 200;
  const midTypes: number[] = [];
  for (let i = 0; i < midArity; i++) midTypes.push(T_I32);
  const midBody: number[] = [0x00];
  for (let i = 0; i < midDepth; i++) midBody.push(0x02, 0x01);
  midBody.push(0x00);
  for (let i = 0; i < midDepth; i++) midBody.push(0x0b);
  midBody.push(0x00);
  const midMod = buildModule({
    types: [
      { params: [], results: [] },
      { params: midTypes, results: midTypes },
    ],
    funcs: [{ typeIdx: 0, body: midBody }],
  });
  assert.equal(v8Validate(midMod), true);
  const t0 = Date.now();
  const midDec = decodeWasmModule(midMod);
  if (!midDec.ok) assert.fail(midDec.error);
  assert.equal(validateWasmModule(midDec.module).ok, true);
  assert.ok(Date.now() - t0 < 1_000, "nested indexed blocks within budget must validate fast");

  // 2) Negative: deeply nested indexed blocks referencing a 50,000-element signature (~112 KB module)
  // neither copy signature vectors into control frames nor exceed the aggregate validation budget.
  const hugeArity = 50_000;
  const hugeDepth = MAX_BLOCK_DEPTH - 1;
  const fiftyK: number[] = [];
  for (let i = 0; i < hugeArity; i++) fiftyK.push(T_I32);
  const nestedBody: number[] = [0x00];
  for (let i = 0; i < hugeDepth; i++) nestedBody.push(0x02, 0x01);
  nestedBody.push(0x00);
  for (let i = 0; i < hugeDepth; i++) nestedBody.push(0x0b);
  nestedBody.push(0x00);
  const nestedMod = buildModule({
    types: [
      { params: [], results: [] },
      { params: fiftyK, results: fiftyK },
    ],
    funcs: [{ typeIdx: 0, body: nestedBody }],
  });
  const t1 = Date.now();
  const nestedDec = decodeWasmModule(nestedMod);
  if (!nestedDec.ok) assert.fail(nestedDec.error);
  const nestedVal = validateWasmModule(nestedDec.module);
  assert.equal(nestedVal.ok, false);
  if (!nestedVal.ok) assert.ok(nestedVal.detail.includes("validation work budget"));
  assert.ok(Date.now() - t1 < 1_000, "nested wide-signature bomb must fail cleanly in under 1s");

  // 3) Negative: 0-param, 50,000-result nested blocks share endTypes without copying and fail
  // cleanly on the validation work budget when closing frames.
  const resultOnlyBody: number[] = [0x00];
  for (let i = 0; i < 100; i++) resultOnlyBody.push(0x02, 0x01);
  resultOnlyBody.push(0x00);
  for (let i = 0; i < 100; i++) resultOnlyBody.push(0x0b);
  resultOnlyBody.push(0x00);
  const resultOnlyMod = buildModule({
    types: [
      { params: [], results: [] },
      { params: [], results: fiftyK },
    ],
    funcs: [{ typeIdx: 0, body: resultOnlyBody }],
  });
  const t2 = Date.now();
  const resultOnlyDec = decodeWasmModule(resultOnlyMod);
  if (!resultOnlyDec.ok) assert.fail(resultOnlyDec.error);
  const resultOnlyVal = validateWasmModule(resultOnlyDec.module);
  assert.equal(resultOnlyVal.ok, false);
  if (!resultOnlyVal.ok) assert.ok(resultOnlyVal.detail.includes("validation work budget"));
  assert.ok(Date.now() - t2 < 1_000, "result-only wide-signature bomb must fail cleanly in under 1s");
});

test("imported mutable globals share one cell across host and peer instances", () => {
  const sharedI32: HostGlobal = {
    type: VAL_I32,
    mutable: true,
    value: i32Val(10),
  };
  const sharedI64: HostGlobal = {
    type: VAL_I64,
    mutable: true,
    value: i64Val(0x11223344, 0x55667788),
  };
  const globalImports = [
    {
      module: "env",
      name: "g32",
      kind: "global" as const,
      func: null,
      memory: null,
      global: sharedI32,
      table: null,
    },
    {
      module: "env",
      name: "g64",
      kind: "global" as const,
      func: null,
      memory: null,
      global: sharedI64,
      table: null,
    },
  ];

  // Module A writes and reads both shared mutable globals.
  const modABytes = buildModule({
    types: [
      { params: [T_I32], results: [] },
      { params: [], results: [T_I32] },
      { params: [T_I64], results: [] },
      { params: [], results: [T_I64] },
    ],
    imports: [
      { module: "env", name: "g32", kind: "global", valType: T_I32, mutable: true },
      { module: "env", name: "g64", kind: "global", valType: T_I64, mutable: true },
    ],
    funcs: [
      { typeIdx: 0, body: [0x20, 0x00, 0x24, 0x00] }, // set32(x): global.set 0
      { typeIdx: 1, body: [0x23, 0x00] }, // get32(): global.get 0
      { typeIdx: 2, body: [0x20, 0x00, 0x24, 0x01] }, // set64(x): global.set 1
      { typeIdx: 3, body: [0x23, 0x01] }, // get64(): global.get 1
    ],
    exports: [
      { name: "set32", kind: "func", index: 0 },
      { name: "get32", kind: "func", index: 1 },
      { name: "set64", kind: "func", index: 2 },
      { name: "get64", kind: "func", index: 3 },
    ],
  });

  // Module B imports the same shared mutable globals and reads/updates them.
  const modBBytes = buildModule({
    types: [
      { params: [], results: [T_I32] },
      { params: [T_I32], results: [T_I32] },
      { params: [], results: [T_I64] },
    ],
    imports: [
      { module: "env", name: "g32", kind: "global", valType: T_I32, mutable: true },
      { module: "env", name: "g64", kind: "global", valType: T_I64, mutable: true },
    ],
    funcs: [
      { typeIdx: 0, body: [0x23, 0x00] }, // get32(): global.get 0
      { typeIdx: 1, body: [0x23, 0x00, 0x20, 0x00, 0x6a, 0x24, 0x00, 0x23, 0x00] }, // add32(d): g0 += d; return g0
      { typeIdx: 2, body: [0x23, 0x01] }, // get64(): global.get 1
    ],
    exports: [
      { name: "get32", kind: "func", index: 0 },
      { name: "add32", kind: "func", index: 1 },
      { name: "get64", kind: "func", index: 2 },
    ],
  });

  const decA = decodeWasmModule(modABytes);
  const decB = decodeWasmModule(modBBytes);
  if (!decA.ok) assert.fail(decA.error);
  if (!decB.ok) assert.fail(decB.error);

  const instA = instantiateModule(decA.module, { limits: null, imports: globalImports, hooks: null });
  const instB = instantiateModule(decB.module, { limits: null, imports: globalImports, hooks: null });
  if (!instA.ok) assert.fail(instA.detail);
  if (!instB.ok) assert.fail(instB.detail);

  // Guest A global.set -> visible to host and peer instance B.
  const setA = callExport(instA.instance, "set32", [i32Val(42)]);
  assert.equal(setA.status, "returned");
  assert.equal(sharedI32.value.a, 42);
  const getB1 = callExport(instB.instance, "get32", []);
  assert.equal(getB1.status, "returned");
  if (getB1.status === "returned") assert.equal(getB1.values[0]?.a, 42);
  assert.equal(readGlobal(instB.instance, 0)?.a, 42);

  // Peer instance B global.set -> visible to host and instance A.
  const addB = callExport(instB.instance, "add32", [i32Val(8)]);
  assert.equal(addB.status, "returned");
  if (addB.status === "returned") assert.equal(addB.values[0]?.a, 50);
  assert.equal(sharedI32.value.a, 50);
  const getA1 = callExport(instA.instance, "get32", []);
  assert.equal(getA1.status, "returned");
  if (getA1.status === "returned") assert.equal(getA1.values[0]?.a, 50);

  // Host replacing sharedGlobal.value -> visible to both instances.
  sharedI32.value = i32Val(99);
  const getA2 = callExport(instA.instance, "get32", []);
  const getB2 = callExport(instB.instance, "get32", []);
  assert.equal(getA2.status, "returned");
  assert.equal(getB2.status, "returned");
  if (getA2.status === "returned") assert.equal(getA2.values[0]?.a, 99);
  if (getB2.status === "returned") assert.equal(getB2.values[0]?.a, 99);
  assert.equal(readGlobal(instA.instance, 0)?.a, 99);

  // Host mutating sharedGlobal.value in place -> visible to both instances.
  sharedI32.value.a = 123;
  const getA3 = callExport(instA.instance, "get32", []);
  assert.equal(getA3.status, "returned");
  if (getA3.status === "returned") assert.equal(getA3.values[0]?.a, 123);

  // Multi-word i64 global: guest set -> host & peer see both words; host update -> guest sees both words.
  const set64A = callExport(instA.instance, "set64", [i64Val(0xdeadbeef, 0xcafebabe)]);
  assert.equal(set64A.status, "returned");
  assert.equal(sharedI64.value.a, 0xdeadbeef);
  assert.equal(sharedI64.value.b, 0xcafebabe);
  const get64B = callExport(instB.instance, "get64", []);
  assert.equal(get64B.status, "returned");
  if (get64B.status === "returned") {
    assert.equal(get64B.values[0]?.a, 0xdeadbeef);
    assert.equal(get64B.values[0]?.b, 0xcafebabe);
  }
  sharedI64.value = i64Val(0x01020304, 0x05060708);
  const get64A = callExport(instA.instance, "get64", []);
  assert.equal(get64A.status, "returned");
  if (get64A.status === "returned") {
    assert.equal(get64A.values[0]?.a, 0x01020304);
    assert.equal(get64A.values[0]?.b, 0x05060708);
  }

  // Negative: mutability mismatch fails closed at link time.
  const immHost: HostGlobal = { type: VAL_I32, mutable: false, value: i32Val(1) };
  const mismatch = instantiateModule(decA.module, {
    limits: null,
    imports: [
      { module: "env", name: "g32", kind: "global", func: null, memory: null, global: immHost, table: null },
      globalImports[1] as (typeof globalImports)[number],
    ],
    hooks: null,
  });
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) assert.equal(mismatch.error, "import-mismatch");
});

test("table import limits enforce declared maximum at link time per spec", () => {
  const makeHostTable = (len: number, max: number | null): HostTable => ({
    elemType: VAL_FUNCREF,
    max,
    elements: Array.from({ length: len }, () => funcRefVal(null)),
  });

  // Module importing table (min=2, max=4) funcref, exporting grow(delta) -> old_size | -1.
  const boundedModBytes = buildModule({
    types: [{ params: [T_I32], results: [T_I32] }],
    imports: [{ module: "env", name: "tbl", kind: "table", elemType: VAL_FUNCREF, min: 2, max: 4 }],
    funcs: [
      {
        typeIdx: 0,
        body: [
          0xd0, VAL_FUNCREF, // ref.null funcref
          0x20, 0x00, // local.get 0 (delta)
          ...fcOp(15, 0), // table.grow 0
        ],
      },
    ],
    exports: [{ name: "grow", kind: "func", index: 0 }],
  });

  // Module importing table (min=2, no max) funcref.
  const unboundedModBytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    imports: [{ module: "env", name: "tbl", kind: "table", elemType: VAL_FUNCREF, min: 2 }],
    funcs: [{ typeIdx: 0, body: fcOp(16, 0) }], // table.size 0
    exports: [{ name: "size", kind: "func", index: 0 }],
  });

  const decBounded = decodeWasmModule(boundedModBytes);
  const decUnbounded = decodeWasmModule(unboundedModBytes);
  if (!decBounded.ok) assert.fail(decBounded.error);
  if (!decUnbounded.ok) assert.fail(decUnbounded.error);

  const link = (mod: typeof decBounded.module, tbl: HostTable) =>
    instantiateModule(mod, {
      limits: null,
      imports: [{ module: "env", name: "tbl", kind: "table", func: null, memory: null, global: null, table: tbl }],
      hooks: null,
    });

  // Negative: import declares max=4, host table has no max -> must reject.
  const noMaxRes = link(decBounded.module, makeHostTable(2, null));
  assert.equal(noMaxRes.ok, false);
  if (!noMaxRes.ok) assert.equal(noMaxRes.error, "import-mismatch");

  // Negative: import declares max=4, host table has larger max=5 -> must reject.
  const largerMaxRes = link(decBounded.module, makeHostTable(2, 5));
  assert.equal(largerMaxRes.ok, false);
  if (!largerMaxRes.ok) assert.equal(largerMaxRes.error, "import-mismatch");

  // Negative: host table smaller than import min -> must reject.
  const tooSmallRes = link(decBounded.module, makeHostTable(1, 4));
  assert.equal(tooSmallRes.ok, false);
  if (!tooSmallRes.ok) assert.equal(tooSmallRes.error, "import-mismatch");

  // Negative: malformed host table with max < current length -> must reject.
  const invalidHostMaxRes = link(decBounded.module, makeHostTable(2, 1));
  assert.equal(invalidHostMaxRes.ok, false);
  if (!invalidHostMaxRes.ok) assert.equal(invalidHostMaxRes.error, "import-mismatch");

  // Positive: host table max equal to import max (4) -> accepted, growth capped at 4.
  const equalMaxRes = link(decBounded.module, makeHostTable(2, 4));
  assert.equal(equalMaxRes.ok, true);
  if (equalMaxRes.ok) {
    const g1 = callExport(equalMaxRes.instance, "grow", [i32Val(2)]);
    assert.equal(g1.status, "returned");
    if (g1.status === "returned") assert.equal(g1.values[0]?.a, 2);
    const g2 = callExport(equalMaxRes.instance, "grow", [i32Val(1)]);
    assert.equal(g2.status, "returned");
    if (g2.status === "returned") assert.equal(g2.values[0]?.a, 0xffffffff);
  }

  // Positive: host table max smaller than import max (3 <= 4) -> accepted, growth capped at 3.
  const smallerMaxRes = link(decBounded.module, makeHostTable(2, 3));
  assert.equal(smallerMaxRes.ok, true);
  if (smallerMaxRes.ok) {
    const g1 = callExport(smallerMaxRes.instance, "grow", [i32Val(1)]);
    assert.equal(g1.status, "returned");
    if (g1.status === "returned") assert.equal(g1.values[0]?.a, 2);
    const g2 = callExport(smallerMaxRes.instance, "grow", [i32Val(1)]);
    assert.equal(g2.status, "returned");
    if (g2.status === "returned") assert.equal(g2.values[0]?.a, 0xffffffff);
  }

  // Positive: import declares no max -> accepts host tables with no max or any max >= min.
  const unboundedAcceptsNoMax = link(decUnbounded.module, makeHostTable(2, null));
  assert.equal(unboundedAcceptsNoMax.ok, true);
  const unboundedAcceptsBounded = link(decUnbounded.module, makeHostTable(2, 5));
  assert.equal(unboundedAcceptsBounded.ok, true);

  // Cross-check link rules against V8 WebAssembly engine.
  const WA = (globalThis as unknown as {
    WebAssembly: {
      Module: new (b: Uint8Array) => object;
      Instance: new (m: object, imports: object) => object;
      Table: new (desc: { element: string; initial: number; maximum?: number }) => object;
    };
  }).WebAssembly;
  const v8Bounded = new WA.Module(boundedModBytes);
  const v8Unbounded = new WA.Module(unboundedModBytes);
  assert.throws(() => new WA.Instance(v8Bounded, { env: { tbl: new WA.Table({ element: "anyfunc", initial: 2 }) } }));
  assert.throws(() => new WA.Instance(v8Bounded, { env: { tbl: new WA.Table({ element: "anyfunc", initial: 2, maximum: 5 }) } }));
  assert.doesNotThrow(() => new WA.Instance(v8Bounded, { env: { tbl: new WA.Table({ element: "anyfunc", initial: 2, maximum: 4 }) } }));
  assert.doesNotThrow(() => new WA.Instance(v8Bounded, { env: { tbl: new WA.Table({ element: "anyfunc", initial: 2, maximum: 3 }) } }));
  assert.doesNotThrow(() => new WA.Instance(v8Unbounded, { env: { tbl: new WA.Table({ element: "anyfunc", initial: 2 }) } }));
  assert.doesNotThrow(() => new WA.Instance(v8Unbounded, { env: { tbl: new WA.Table({ element: "anyfunc", initial: 2, maximum: 5 }) } }));
});

test("shared mutable reference globals cannot confuse module-local funcref indices across instances", () => {
  const sharedFuncRef: HostGlobal = {
    type: VAL_FUNCREF,
    mutable: true,
    value: funcRefVal(null),
  };
  const funcRefImport = {
    module: "env",
    name: "fn",
    kind: "global" as const,
    func: null,
    memory: null,
    global: sharedFuncRef,
    table: null,
  };

  // Guest A writes its own function index 0 into the shared mutable funcref global.
  const guestABytes = buildModule({
    types: [
      { params: [], results: [T_I32] },
      { params: [], results: [] },
    ],
    imports: [{ module: "env", name: "fn", kind: "global", valType: VAL_FUNCREF, mutable: true }],
    declarativeElems: [[0]],
    funcs: [
      { typeIdx: 0, body: [0x41, 0x6f] }, // func 0: i32.const 111
      { typeIdx: 1, body: [0xd2, 0x00, 0x24, 0x00] }, // publish(): global.set 0 (ref.func 0)
    ],
    exports: [{ name: "publish", kind: "func", index: 1 }],
  });

  // Peer B has a private function at index 0 (not exported, not in any element segment)
  // and calls whatever funcref is in the shared global via call_indirect.
  const peerBBytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    imports: [{ module: "env", name: "fn", kind: "global", valType: VAL_FUNCREF, mutable: true }],
    tables: [{ elemType: VAL_FUNCREF, min: 1, max: 1 }],
    funcs: [
      { typeIdx: 0, body: [0x41, 0x8f, 0xce, 0x00] }, // private func 0: i32.const 9999 (0x270f)
      {
        typeIdx: 0,
        body: [
          0x41, 0x00, // i32.const 0
          0x23, 0x00, // global.get 0
          0x26, 0x00, // table.set 0
          0x41, 0x00, // i32.const 0
          0x11, 0x00, 0x00, // call_indirect type=0 table=0
        ],
      },
    ],
    exports: [{ name: "invoke", kind: "func", index: 1 }],
  });

  // Peer C has a private host import at index 0 and invokes the shared funcref global.
  let secretHostCalled = false;
  const peerCBytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    imports: [
      { module: "env", name: "secret", kind: "func", typeIdx: 0 },
      { module: "env", name: "fn", kind: "global", valType: VAL_FUNCREF, mutable: true },
    ],
    tables: [{ elemType: VAL_FUNCREF, min: 1, max: 1 }],
    funcs: [
      {
        typeIdx: 0,
        body: [
          0x41, 0x00,
          0x23, 0x00,
          0x26, 0x00,
          0x41, 0x00,
          0x11, 0x00, 0x00,
        ],
      },
    ],
    exports: [{ name: "invoke", kind: "func", index: 1 }],
  });

  // Confirm all three modules are valid WebAssembly per V8.
  const WA = (globalThis as unknown as {
    WebAssembly: { validate: (b: Uint8Array) => boolean };
  }).WebAssembly;
  assert.equal(WA.validate(guestABytes), true);
  assert.equal(WA.validate(peerBBytes), true);
  assert.equal(WA.validate(peerCBytes), true);

  const decA = decodeWasmModule(guestABytes);
  const decB = decodeWasmModule(peerBBytes);
  const decC = decodeWasmModule(peerCBytes);
  if (!decA.ok) assert.fail(decA.error);
  if (!decB.ok) assert.fail(decB.error);
  if (!decC.ok) assert.fail(decC.error);

  const instA = instantiateModule(decA.module, { limits: null, imports: [funcRefImport], hooks: null });
  const instB = instantiateModule(decB.module, { limits: null, imports: [funcRefImport], hooks: null });
  const instC = instantiateModule(decC.module, {
    limits: null,
    imports: [
      {
        module: "env",
        name: "secret",
        kind: "func",
        func: {
          params: [],
          results: [VAL_I32],
          call: () => {
            secretHostCalled = true;
            return { ok: true, values: [i32Val(777)] };
          },
        },
        memory: null,
        global: null,
        table: null,
      },
      funcRefImport,
    ],
    hooks: null,
  });

  if (instA.ok && instB.ok) {
    const pub = callExport(instA.instance, "publish", []);
    assert.equal(pub.status, "returned");
    const invB = callExport(instB.instance, "invoke", []);
    const gotB = invB.status === "returned" ? invB.values[0]?.a : -1;
    assert.notEqual(gotB, 9999, "guest write to shared funcref global must not invoke peer private function");
  }
  if (instA.ok && instC.ok) {
    const pub = callExport(instA.instance, "publish", []);
    assert.equal(pub.status, "returned");
    callExport(instC.instance, "invoke", []);
    assert.equal(secretHostCalled, false, "guest write to shared funcref global must not invoke peer host import");
  }

  // Mutable funcref global imports are rejected at link time.
  assert.equal(instA.ok, false);
  assert.equal(instB.ok, false);
  assert.equal(instC.ok, false);
  if (!instA.ok) assert.equal(instA.error, "import-mismatch");
  if (!instB.ok) assert.equal(instB.error, "import-mismatch");
  if (!instC.ok) assert.equal(instC.error, "import-mismatch");

  // Mutable externref global imports are also rejected at link time.
  const extModBytes = buildModule({
    types: [{ params: [], results: [VAL_EXTERNREF] }],
    imports: [{ module: "env", name: "ext", kind: "global", valType: VAL_EXTERNREF, mutable: true }],
    funcs: [{ typeIdx: 0, body: [0x23, 0x00] }],
    exports: [{ name: "get", kind: "func", index: 0 }],
  });
  const decExt = decodeWasmModule(extModBytes);
  if (!decExt.ok) assert.fail(decExt.error);
  const sharedExt: HostGlobal = { type: VAL_EXTERNREF, mutable: true, value: externRefVal(null) };
  const extInst = instantiateModule(decExt.module, {
    limits: null,
    imports: [{ module: "env", name: "ext", kind: "global", func: null, memory: null, global: sharedExt, table: null }],
    hooks: null,
  });
  assert.equal(extInst.ok, false);
  if (!extInst.ok) assert.equal(extInst.error, "import-mismatch");

  // Immutable funcref global import: null is accepted, non-null module-local index is rejected.
  const immFuncModBytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    imports: [{ module: "env", name: "fn", kind: "global", valType: VAL_FUNCREF, mutable: false }],
    funcs: [{ typeIdx: 0, body: [0x23, 0x00, 0xd1] }], // ref.is_null (global.get 0)
    exports: [{ name: "is_null", kind: "func", index: 0 }],
  });
  const decImmFunc = decodeWasmModule(immFuncModBytes);
  if (!decImmFunc.ok) assert.fail(decImmFunc.error);
  const nullImmInst = instantiateModule(decImmFunc.module, {
    limits: null,
    imports: [
      {
        module: "env",
        name: "fn",
        kind: "global",
        func: null,
        memory: null,
        global: { type: VAL_FUNCREF, mutable: false, value: funcRefVal(null) },
        table: null,
      },
    ],
    hooks: null,
  });
  assert.equal(nullImmInst.ok, true);
  if (nullImmInst.ok) {
    const r = callExport(nullImmInst.instance, "is_null", []);
    assert.equal(r.status, "returned");
    if (r.status === "returned") assert.equal(r.values[0]?.a, 1);
  }
  const nonNullImmInst = instantiateModule(decImmFunc.module, {
    limits: null,
    imports: [
      {
        module: "env",
        name: "fn",
        kind: "global",
        func: null,
        memory: null,
        global: { type: VAL_FUNCREF, mutable: false, value: funcRefVal(0) },
        table: null,
      },
    ],
    hooks: null,
  });
  assert.equal(nonNullImmInst.ok, false);
  if (!nonNullImmInst.ok) assert.equal(nonNullImmInst.error, "import-mismatch");

  // Imported funcref table with a non-null module-local index is rejected at link time.
  const tblImportModBytes = buildModule({
    types: [{ params: [], results: [T_I32] }],
    imports: [{ module: "env", name: "tbl", kind: "table", elemType: VAL_FUNCREF, min: 1, max: 1 }],
    funcs: [{ typeIdx: 0, body: [0x41, 0x00, 0x11, 0x00, 0x00] }],
    exports: [{ name: "call0", kind: "func", index: 0 }],
  });
  const decTblImport = decodeWasmModule(tblImportModBytes);
  if (!decTblImport.ok) assert.fail(decTblImport.error);
  const badTblInst = instantiateModule(decTblImport.module, {
    limits: null,
    imports: [
      {
        module: "env",
        name: "tbl",
        kind: "table",
        func: null,
        memory: null,
        global: null,
        table: { elemType: VAL_FUNCREF, max: 1, elements: [funcRefVal(0)] },
      },
    ],
    hooks: null,
  });
  assert.equal(badTblInst.ok, false);
  if (!badTblInst.ok) assert.equal(badTblInst.error, "import-mismatch");
});

test("security limits: element decoding caps, compact funcIndices, and bulk memory/table fuel + deadline enforcement", () => {
  // (a1) Compact function-index element vector stores funcIndices as Uint32Array without expanding
  // each entry into a per-index ConstInsn[] object.
  const nElems = 5000;
  const elemVecPayload: number[] = [
    1, // 1 segment
    0x03, // declarative, func indices (flags = 3)
    0x00, // elemkind = funcref
    ...uleb(nElems),
  ];
  for (let i = 0; i < nElems; i++) elemVecPayload.push(0x00);
  const compactElemWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x09, ...uleb(elemVecPayload.length), ...elemVecPayload,
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
  ]);
  const decCompact = decodeWasmModule(compactElemWasm);
  assert.equal(decCompact.ok, true);
  if (decCompact.ok) {
    assert.equal(decCompact.module.elements.length, 1);
    const seg = decCompact.module.elements[0]!;
    assert.ok(seg.funcIndices instanceof Uint32Array, "function-index element vector stays compact Uint32Array");
    assert.equal(seg.funcIndices.length, nElems);
    assert.equal(seg.initExprs, null);
    assert.equal(validateWasmModule(decCompact.module).ok, true);
  }

  // (a2) Aggregate element item cap rejects > 1,000,000 element items BEFORE allocating.
  const overItems = 1_000_001;
  const hugeElemPayload = new Uint8Array(1 + 1 + 1 + 3 + overItems);
  let p = 0;
  hugeElemPayload[p++] = 1; // 1 segment
  hugeElemPayload[p++] = 0x03; // declarative func indices
  hugeElemPayload[p++] = 0x00; // elemkind
  for (const b of uleb(overItems)) hugeElemPayload[p++] = b;
  const hugeHeader = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x09, ...uleb(hugeElemPayload.length),
  ];
  const hugeTail = [0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b];
  const hugeElemWasm = new Uint8Array(hugeHeader.length + hugeElemPayload.length + hugeTail.length);
  hugeElemWasm.set(hugeHeader, 0);
  hugeElemWasm.set(hugeElemPayload, hugeHeader.length);
  hugeElemWasm.set(hugeTail, hugeHeader.length + hugeElemPayload.length);
  const decOver = decodeWasmModule(hugeElemWasm);
  assert.equal(decOver.ok, false, "aggregate element item limit rejects > 1,000,000 items");
  if (!decOver.ok) assert.match(decOver.error, /element item|limit/i);

  // (a3) Element expression instruction cap rejects > 262,144 element const-expr insns.
  const exprCount = 132_000; // each ref.null funcref + end = 2 bytes, 2 units -> > 262,144
  const exprSecLen = 1 + 1 + 1 + 3 + exprCount * 3;
  const exprBuf = new Uint8Array(8 + 6 + 4 + 1 + uleb(exprSecLen).length + exprSecLen + 6);
  let ep = 0;
  for (const b of [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0x09, ...uleb(exprSecLen)]) {
    exprBuf[ep++] = b;
  }
  exprBuf[ep++] = 1; // 1 segment
  exprBuf[ep++] = 0x07; // declarative + exprs
  exprBuf[ep++] = 0x70; // funcref
  for (const b of uleb(exprCount)) exprBuf[ep++] = b;
  for (let i = 0; i < exprCount; i++) {
    exprBuf[ep++] = 0xd0; // ref.null
    exprBuf[ep++] = 0x70; // funcref
    exprBuf[ep++] = 0x0b; // end
  }
  for (const b of [0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b]) exprBuf[ep++] = b;
  const decOverExpr = decodeWasmModule(exprBuf.subarray(0, ep));
  assert.equal(decOverExpr.ok, false, "aggregate element expression instruction limit rejects huge expr vectors");
  if (!decOverExpr.ok) assert.match(decOverExpr.error, /element expression|limit/i);

  // (b1) Bulk memory ops (memory.fill and memory.copy) MUST charge execution fuel per byte
  // instead of costing 1 step regardless of byte count.
  const bulkMemBytes = buildWasm({
    memory: { min: 2, max: 2 }, // 131,072 bytes
    funcs: [
      {
        name: "fill_big",
        params: [T_I32],
        results: [],
        body: [
          ...i32Const(0),
          ...i32Const(0x5a),
          0x20, 0x00, // local.get n
          0xfc, 0x0b, 0x00, // memory.fill 0
        ],
      },
      {
        name: "copy_big",
        params: [T_I32],
        results: [],
        body: [
          ...i32Const(100),
          ...i32Const(0),
          0x20, 0x00, // local.get n
          0xfc, 0x0a, 0x00, 0x00, // memory.copy 0 0 (overlapping forward/backward test too)
        ],
      },
    ],
  });
  const decBulk = decodeWasmModule(bulkMemBytes);
  assert.equal(decBulk.ok, true);
  if (!decBulk.ok) return;

  // With fuel=5000, filling 65536 bytes MUST stop with out-of-fuel instead of bypassing budget.
  const instFill = instantiateModule(decBulk.module, {
    limits: { fuel: 5000, timeoutMs: 5000 },
    imports: null,
    hooks: null,
  });
  assert.equal(instFill.ok, true);
  if (instFill.ok) {
    const resFill = callExport(instFill.instance, "fill_big", [i32Val(65536)]);
    assert.equal(resFill.status, "stopped", "memory.fill(65536) must not bypass fuel=5000");
    if (resFill.status === "stopped") assert.equal(resFill.reason, "out-of-fuel");
  }

  // With fuel=5000, copying 65536 bytes MUST stop with out-of-fuel instead of bypassing budget.
  const instCopy = instantiateModule(decBulk.module, {
    limits: { fuel: 5000, timeoutMs: 5000 },
    imports: null,
    hooks: null,
  });
  assert.equal(instCopy.ok, true);
  if (instCopy.ok) {
    const resCopy = callExport(instCopy.instance, "copy_big", [i32Val(65536)]);
    assert.equal(resCopy.status, "stopped", "memory.copy(65536) must not bypass fuel=5000");
    if (resCopy.status === "stopped") assert.equal(resCopy.reason, "out-of-fuel");
  }

  // Overlapping backward memory.copy across multiple 4096-byte chunks still preserves exact bytes.
  const instOverlap = instantiateModule(decBulk.module, {
    limits: { fuel: 200_000, timeoutMs: 5000 },
    imports: null,
    hooks: null,
  });
  assert.equal(instOverlap.ok, true);
  if (instOverlap.ok) {
    const mem = instOverlap.instance.memories[0]!.bytes;
    for (let i = 0; i < 10_000; i++) mem[i] = (i * 7 + 3) & 0xff;
    const resCopy = callExport(instOverlap.instance, "copy_big", [i32Val(10_000)]);
    assert.equal(resCopy.status, "returned");
    for (let i = 0; i < 10_000; i++) {
      assert.equal(mem[100 + i], (i * 7 + 3) & 0xff, `chunked backward memory.copy mismatch at ${i}`);
    }
  }

  // (b2) Bulk memory ops check wall-clock deadline during chunks and before returning.
  const instTimeout = instantiateModule(decBulk.module, {
    limits: { fuel: 10_000_000, timeoutMs: 5000 },
    imports: null,
    hooks: null,
  });
  assert.equal(instTimeout.ok, true);
  if (instTimeout.ok) {
    const prep = prepareCall(instTimeout.instance, "fill_big", [i32Val(65536)]);
    assert.equal(prep.ok, true);
    // Advance past the 3 i32.const instructions so the next step is memory.fill (steps=3, not on TIMEOUT_CHECK_MASK),
    // then expire deadlineWallMs to prove memory.fill itself enforces the deadline!
    step(instTimeout.instance);
    step(instTimeout.instance);
    step(instTimeout.instance);
    instTimeout.instance.deadlineWallMs = Date.now() - 10;
    const runRes = run(instTimeout.instance);
    assert.equal(runRes.status, "stopped");
    if (runRes.status === "stopped") assert.equal(runRes.reason, "timeout");
  }

  // (b3) Bulk table ops (table.fill) ALSO charge execution fuel per element.
  const bulkTblBytes = buildWasm({
    tables: [{ elemType: VAL_FUNCREF, min: 10_000, max: 10_000 }],
    funcs: [
      {
        name: "tfill",
        params: [T_I32],
        results: [],
        body: [
          ...i32Const(0),
          0xd0, 0x70, // ref.null funcref
          0x20, 0x00, // local.get n
          0xfc, 0x11, 0x00, // table.fill 0
        ],
      },
    ],
  });
  const decBulkTbl = decodeWasmModule(bulkTblBytes);
  assert.equal(decBulkTbl.ok, true);
  if (decBulkTbl.ok) {
    const instTbl = instantiateModule(decBulkTbl.module, {
      limits: { fuel: 1000, timeoutMs: 5000 },
      imports: null,
      hooks: null,
    });
    assert.equal(instTbl.ok, true);
    if (instTbl.ok) {
      const resTbl = callExport(instTbl.instance, "tfill", [i32Val(10_000)]);
      assert.equal(resTbl.status, "stopped", "table.fill(10000) must not bypass fuel=1000");
      if (resTbl.status === "stopped") assert.equal(resTbl.reason, "out-of-fuel");
    }
  }
});

test("resumable bulk memory and table ops preserve operand stack and externref isolation across refuel and timeout", () => {
  // Helper: drive an instance to completion across repeated small refuels and assert stop count > 0.
  function runWithSmallRefuels(
    inst: Parameters<typeof run>[0],
    chunkFuel: number,
  ) {
    let stops = 0;
    let res = run(inst);
    while (res.status === "stopped" && res.reason === "out-of-fuel") {
      stops += 1;
      assert.ok(stops < 200, "resumed bulk op must make steady forward progress");
      refuel(inst, chunkFuel);
      res = run(inst);
    }
    return { res, stops };
  }

  // 1. memory.init, memory.copy (forward + overlapping backward), memory.fill:
  // Each pushes a numeric sentinel (0x12345678) BELOW the 3 bulk operands so any stack shift
  // or double-pop on resume immediately corrupts the return value or traps!
  const passiveData = new Uint8Array(6000);
  for (let i = 0; i < passiveData.length; i++) passiveData[i] = (i * 13 + 5) & 0xff;
  // Build module with passive data segment + DataCount section manually via raw sections:
  const memBulkSections = [
    // Type section: type 0 = () -> i32, type 1 = (i32, i32, i32) -> i32
    0x01, ...uleb(1 + 4 + 7), 2,
    0x60, 0, 1, T_I32,
    0x60, 3, T_I32, T_I32, T_I32, 1, T_I32,
    // Function section: 3 functions (init, copy, fill)
    0x03, 4, 3, 0, 1, 1,
    // Memory section: 1 memory, min 2 max 2
    0x05, 4, 1, 0x01, 2, 2,
    // Export section
    0x07, ...uleb(1 + (5 + 2) + (5 + 2) + (5 + 2)), 3,
    4, 0x69, 0x6e, 0x69, 0x74, 0x00, 0, // "init" -> func 0
    4, 0x63, 0x6f, 0x70, 0x79, 0x00, 1, // "copy" -> func 1
    4, 0x66, 0x69, 0x6c, 0x6c, 0x00, 2, // "fill" -> func 2
    // DataCount section: 1 data segment
    0x0c, 1, 1,
  ];
  const initBody = [
    0x00, // 0 locals
    ...i32Const(0x12345678), // sentinel below bulk operands
    ...i32Const(256), // dst
    ...i32Const(0), // src
    ...i32Const(6000), // len
    0xfc, 0x08, 0x00, 0x00, // memory.init seg=0 mem=0
    0x0b, // end (returns sentinel)
  ];
  const copyBody = [
    0x00,
    ...i32Const(0x12345678), // sentinel
    0x20, 0x00, // d
    0x20, 0x01, // s
    0x20, 0x02, // n
    0xfc, 0x0a, 0x00, 0x00, // memory.copy 0 0
    0x0b,
  ];
  const fillBody = [
    0x00,
    ...i32Const(0x12345678), // sentinel
    0x20, 0x00, // d
    0x20, 0x01, // v
    0x20, 0x02, // n
    0xfc, 0x0b, 0x00, // memory.fill 0
    0x0b,
  ];
  const codePayload = [3, ...uleb(initBody.length), ...initBody, ...uleb(copyBody.length), ...copyBody, ...uleb(fillBody.length), ...fillBody];
  const dataPayload = [1, 0x01, ...uleb(passiveData.length), ...passiveData]; // 1 passive segment
  const memBulkWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...memBulkSections,
    0x0a, ...uleb(codePayload.length), ...codePayload,
    0x0b, ...uleb(dataPayload.length), ...dataPayload,
  ]);
  const decMemBulk = decodeWasmModule(memBulkWasm);
  assert.equal(decMemBulk.ok, true);
  if (!decMemBulk.ok) return;
  assert.equal(validateWasmModule(decMemBulk.module).ok, true);

  // 1a. memory.init: refuel/resume + timeout/resetTimeout resume
  {
    const instRes = instantiateModule(decMemBulk.module, { limits: { fuel: 1500, timeoutMs: 5000 }, imports: null, hooks: null });
    assert.equal(instRes.ok, true);
    if (instRes.ok) {
      assert.equal(prepareCall(instRes.instance, "init", []).ok, true);
      const { res, stops } = runWithSmallRefuels(instRes.instance, 1500);
      assert.ok(stops >= 3, "memory.init stopped and resumed across multiple small refuels");
      assert.equal(res.status, "returned");
      if (res.status === "returned") assert.equal(res.values[0]!.a, 0x12345678);
      for (let i = 0; i < passiveData.length; i++) {
        assert.equal(instRes.instance.memories[0]!.bytes[256 + i], passiveData[i], `memory.init byte ${i}`);
      }
      // Timeout resume on memory.init
      assert.equal(prepareCall(instRes.instance, "init", []).ok, true);
      refuel(instRes.instance, 50_000);
      step(instRes.instance); step(instRes.instance); step(instRes.instance); step(instRes.instance);
      instRes.instance.deadlineWallMs = Date.now() - 10;
      const tStop = run(instRes.instance);
      assert.equal(tStop.status, "stopped");
      if (tStop.status === "stopped") assert.equal(tStop.reason, "timeout");
      resetTimeout(instRes.instance, 5000);
      const tDone = run(instRes.instance);
      assert.equal(tDone.status, "returned");
      if (tDone.status === "returned") assert.equal(tDone.values[0]!.a, 0x12345678);
    }
  }

  // 1b. memory.copy (forward AND overlapping backward): refuel/resume + timeout/resume
  {
    const instRes = instantiateModule(decMemBulk.module, { limits: { fuel: 1500, timeoutMs: 5000 }, imports: null, hooks: null });
    assert.equal(instRes.ok, true);
    if (instRes.ok) {
      const mem = instRes.instance.memories[0]!.bytes;
      for (let i = 0; i < 6000; i++) mem[i] = (i * 17 + 11) & 0xff;
      // Forward copy: [0..6000) -> [10000..16000)
      assert.equal(prepareCall(instRes.instance, "copy", [i32Val(10000), i32Val(0), i32Val(6000)]).ok, true);
      const fwd = runWithSmallRefuels(instRes.instance, 1200);
      assert.ok(fwd.stops >= 4);
      assert.equal(fwd.res.status, "returned");
      if (fwd.res.status === "returned") assert.equal(fwd.res.values[0]!.a, 0x12345678);
      for (let i = 0; i < 6000; i++) assert.equal(mem[10000 + i], (i * 17 + 11) & 0xff);

      // Overlapping backward copy across chunks: [0..6000) -> [200..6200)
      assert.equal(prepareCall(instRes.instance, "copy", [i32Val(200), i32Val(0), i32Val(6000)]).ok, true);
      refuel(instRes.instance, 1300);
      const bwd = runWithSmallRefuels(instRes.instance, 1300);
      assert.ok(bwd.stops >= 4);
      assert.equal(bwd.res.status, "returned");
      if (bwd.res.status === "returned") assert.equal(bwd.res.values[0]!.a, 0x12345678);
      for (let i = 0; i < 6000; i++) assert.equal(mem[200 + i], (i * 17 + 11) & 0xff, `backward memory.copy byte ${i}`);

      // Timeout resume on memory.copy
      assert.equal(prepareCall(instRes.instance, "copy", [i32Val(20000), i32Val(10000), i32Val(6000)]).ok, true);
      refuel(instRes.instance, 50_000);
      step(instRes.instance); step(instRes.instance); step(instRes.instance); step(instRes.instance);
      instRes.instance.deadlineWallMs = Date.now() - 10;
      const tStop = run(instRes.instance);
      assert.equal(tStop.status, "stopped");
      if (tStop.status === "stopped") assert.equal(tStop.reason, "timeout");
      resetTimeout(instRes.instance, 5000);
      const tDone = run(instRes.instance);
      assert.equal(tDone.status, "returned");
      if (tDone.status === "returned") assert.equal(tDone.values[0]!.a, 0x12345678);
      for (let i = 0; i < 6000; i++) assert.equal(mem[20000 + i], (i * 17 + 11) & 0xff);
    }
  }

  // 1c. memory.fill: refuel/resume + timeout/resume
  {
    const instRes = instantiateModule(decMemBulk.module, { limits: { fuel: 1000, timeoutMs: 5000 }, imports: null, hooks: null });
    assert.equal(instRes.ok, true);
    if (instRes.ok) {
      assert.equal(prepareCall(instRes.instance, "fill", [i32Val(128), i32Val(0xa5), i32Val(5500)]).ok, true);
      const resFill = runWithSmallRefuels(instRes.instance, 1000);
      assert.ok(resFill.stops >= 5);
      assert.equal(resFill.res.status, "returned");
      if (resFill.res.status === "returned") assert.equal(resFill.res.values[0]!.a, 0x12345678);
      for (let i = 0; i < 5500; i++) assert.equal(instRes.instance.memories[0]!.bytes[128 + i], 0xa5);

      // Timeout resume on memory.fill
      assert.equal(prepareCall(instRes.instance, "fill", [i32Val(7000), i32Val(0x3c), i32Val(5000)]).ok, true);
      refuel(instRes.instance, 50_000);
      step(instRes.instance); step(instRes.instance); step(instRes.instance); step(instRes.instance);
      instRes.instance.deadlineWallMs = Date.now() - 10;
      const tStop = run(instRes.instance);
      assert.equal(tStop.status, "stopped");
      if (tStop.status === "stopped") assert.equal(tStop.reason, "timeout");
      resetTimeout(instRes.instance, 5000);
      const tDone = run(instRes.instance);
      assert.equal(tDone.status, "returned");
      if (tDone.status === "returned") assert.equal(tDone.values[0]!.a, 0x12345678);
      for (let i = 0; i < 5000; i++) assert.equal(instRes.instance.memories[0]!.bytes[7000 + i], 0x3c);
    }
  }

  // 2. Bulk table ops: table.init (funcref), table.copy (forward + overlapping backward externref),
  // table.fill (externref reference isolation with numeric sentinel on stack!), and table.grow (externref).
  const nElem = 3000;
  const passiveElemPayload: number[] = [1, 0x01, 0x00, ...uleb(nElem)]; // passive funcref elem segment of 3000 funcs
  for (let i = 0; i < nElem; i++) passiveElemPayload.push(i & 1); // alternates func 0 and func 1

  // Types:
  // 0: () -> i32
  // 1: (i32, i32, i32) -> i32
  // 2: (externref, i32) -> i32
  // 3: (i32) -> externref
  const tblTypes = [
    4,
    0x60, 0, 1, T_I32,
    0x60, 3, T_I32, T_I32, T_I32, 1, T_I32,
    0x60, 2, 0x6f, T_I32, 1, T_I32,
    0x60, 1, T_I32, 1, 0x6f,
  ];
  // Functions: 0 (dummy0), 1 (dummy1), 2 (tinit), 3 (tcopy), 4 (tfill_ext), 5 (tgrow_ext), 6 (tget_ext)
  const tblFuncs = [7, 0, 0, 0, 1, 2, 2, 3];
  // Tables: table 0 = funcref min 4000 max 4000; table 1 = externref min 4000 max 8000
  const tblSec = [
    2,
    0x70, 0x01, ...uleb(4000), ...uleb(4000),
    0x6f, 0x01, ...uleb(4000), ...uleb(8000),
  ];
  const tblExpNames: [string, number][] = [
    ["tinit", 2],
    ["tcopy", 3],
    ["tfill_ext", 4],
    ["tgrow_ext", 5],
    ["tget_ext", 6],
  ];
  const tblExp: number[] = [tblExpNames.length];
  for (const [name, idx] of tblExpNames) {
    tblExp.push(name.length);
    for (let i = 0; i < name.length; i++) tblExp.push(name.charCodeAt(i));
    tblExp.push(0x00, idx);
  }
  const bDummy0 = [0x00, ...i32Const(100), 0x0b];
  const bDummy1 = [0x00, ...i32Const(200), 0x0b];
  const bTinit = [
    0x00,
    ...i32Const(0x23456789), // sentinel below operands
    ...i32Const(100), // dst
    ...i32Const(0), // src
    ...i32Const(nElem), // n
    0xfc, 0x0c, 0x00, 0x00, // table.init elem=0 tbl=0
    0x0b,
  ];
  const bTcopy = [
    0x00,
    ...i32Const(0x23456789), // sentinel
    0x20, 0x00, // d
    0x20, 0x01, // s
    0x20, 0x02, // n
    0xfc, 0x0e, 0x01, 0x01, // table.copy dst=1 src=1 (externref table!)
    0x0b,
  ];
  // CRITICAL EXPLOIT REGRESSION: numeric sentinel 0xdeadbeef sits immediately below [d, externref, n]
  // on the value stack! Before the fix, popping [d, ref, n] before stopping mid-table.fill caused
  // resume to read the numeric slot 0xdeadbeef as an externref handle (forged externref!).
  const bTfillExt = [
    0x00,
    ...i32Const(0xdeadbeef | 0), // numeric sentinel right under table.fill's operands!
    ...i32Const(0), // d = 0
    0x20, 0x00, // local.get 0 (externref)
    0x20, 0x01, // local.get 1 (n)
    0xfc, 0x11, 0x01, // table.fill tbl=1
    0x0b, // returns sentinel (0xdeadbeef)
  ];
  const bTgrowExt = [
    0x00,
    ...i32Const(0x0badc0de), // sentinel under table.grow operands
    0x20, 0x00, // local.get 0 (externref init)
    0x20, 0x01, // local.get 1 (delta)
    0xfc, 0x0f, 0x01, // table.grow tbl=1 -> pushes oldLen
    0x6a, // i32.add (sentinel + oldLen) -> proves sentinel was untouched!
    0x0b,
  ];
  const bTgetExt = [
    0x00,
    0x20, 0x00, // idx
    0x25, 0x01, // table.get 1 -> externref
    0x0b,
  ];
  const tblBodies = [bDummy0, bDummy1, bTinit, bTcopy, bTfillExt, bTgrowExt, bTgetExt];
  const tblCodePayload: number[] = [tblBodies.length];
  for (const b of tblBodies) tblCodePayload.push(...uleb(b.length), ...b);

  const tblBulkWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, ...uleb(tblTypes.length), ...tblTypes,
    0x03, ...uleb(tblFuncs.length), ...tblFuncs,
    0x04, ...uleb(tblSec.length), ...tblSec,
    0x07, ...uleb(tblExp.length), ...tblExp,
    0x09, ...uleb(passiveElemPayload.length), ...passiveElemPayload,
    0x0a, ...uleb(tblCodePayload.length), ...tblCodePayload,
  ]);
  const decTblBulk = decodeWasmModule(tblBulkWasm);
  assert.equal(decTblBulk.ok, true);
  if (!decTblBulk.ok) return;
  assert.equal(validateWasmModule(decTblBulk.module).ok, true);

  const instTblRes = instantiateModule(decTblBulk.module, { limits: { fuel: 800, timeoutMs: 5000 }, imports: null, hooks: null });
  assert.equal(instTblRes.ok, true);
  if (!instTblRes.ok) return;
  const ti = instTblRes.instance;

  // 2a. table.init: refuel/resume + timeout/resume
  assert.equal(prepareCall(ti, "tinit", []).ok, true);
  const tinitRun = runWithSmallRefuels(ti, 800);
  assert.ok(tinitRun.stops >= 3);
  assert.equal(tinitRun.res.status, "returned");
  if (tinitRun.res.status === "returned") assert.equal(tinitRun.res.values[0]!.a, 0x23456789);
  for (let k = 0; k < nElem; k++) {
    assert.equal(ti.tables[0]!.a[100 + k], k & 1);
    assert.equal(ti.tables[0]!.b[100 + k], 1);
  }
  assert.equal(prepareCall(ti, "tinit", []).ok, true);
  refuel(ti, 50_000);
  step(ti); step(ti); step(ti); step(ti);
  ti.deadlineWallMs = Date.now() - 10;
  const tiTStop = run(ti);
  assert.equal(tiTStop.status, "stopped");
  if (tiTStop.status === "stopped") assert.equal(tiTStop.reason, "timeout");
  resetTimeout(ti, 5000);
  const tiTDone = run(ti);
  assert.equal(tiTDone.status, "returned");

  // 2b. table.fill with externref + numeric sentinel (0xdeadbeef) below on stack!
  // Tests BOTH refuel/resume AND timeout/resume and proves ZERO externref handle forgery!
  const validExt = externRefVal(77);
  assert.equal(prepareCall(ti, "tfill_ext", [validExt, i32Val(3500)]).ok, true);
  refuel(ti, 700);
  const tfillRun = runWithSmallRefuels(ti, 700);
  assert.ok(tfillRun.stops >= 4, "table.fill stopped and resumed cleanly across 5+ small refuels");
  assert.equal(tfillRun.res.status, "returned");
  if (tfillRun.res.status === "returned") assert.equal(tfillRun.res.values[0]!.a, 0xdeadbeef >>> 0);
  for (let k = 0; k < 3500; k++) {
    assert.equal(ti.tables[1]!.a[k], 77, `table.fill slot ${k} must hold genuine externref 77, never numeric sentinel`);
    assert.equal(ti.tables[1]!.b[k], 1);
  }
  // Timeout resume on table.fill with null externref (must NEVER turn sentinel 0xdeadbeef into non-null externref!)
  const nullExt = { tag: VAL_EXTERNREF, a: 0, b: 0, c: 0, d: 0 };
  assert.equal(prepareCall(ti, "tfill_ext", [nullExt, i32Val(1000)]).ok, true);
  refuel(ti, 50_000);
  step(ti); step(ti); step(ti); step(ti);
  ti.deadlineWallMs = Date.now() - 10;
  const tfTStop = run(ti);
  assert.equal(tfTStop.status, "stopped");
  if (tfTStop.status === "stopped") assert.equal(tfTStop.reason, "timeout");
  resetTimeout(ti, 5000);
  const tfTDone = run(ti);
  assert.equal(tfTDone.status, "returned");
  if (tfTDone.status === "returned") assert.equal(tfTDone.values[0]!.a, 0xdeadbeef >>> 0);
  for (let k = 0; k < 1000; k++) {
    assert.equal(ti.tables[1]!.a[k], 0);
    assert.equal(ti.tables[1]!.b[k], 0, "null externref fill after timeout resume stays null");
  }

  // 2c. table.copy (forward AND overlapping backward on externref table): refuel/resume + timeout/resume
  for (let k = 0; k < 2000; k++) {
    ti.tables[1]!.a[k] = 1000 + k;
    ti.tables[1]!.b[k] = 1;
  }
  assert.equal(prepareCall(ti, "tcopy", [i32Val(200), i32Val(0), i32Val(2000)]).ok, true);
  refuel(ti, 600);
  const tcopyRun = runWithSmallRefuels(ti, 600);
  assert.ok(tcopyRun.stops >= 3);
  assert.equal(tcopyRun.res.status, "returned");
  if (tcopyRun.res.status === "returned") assert.equal(tcopyRun.res.values[0]!.a, 0x23456789);
  for (let k = 0; k < 2000; k++) {
    assert.equal(ti.tables[1]!.a[200 + k], 1000 + k, `backward table.copy slot ${k}`);
    assert.equal(ti.tables[1]!.b[200 + k], 1);
  }
  assert.equal(prepareCall(ti, "tcopy", [i32Val(2000), i32Val(200), i32Val(1500)]).ok, true);
  refuel(ti, 50_000);
  step(ti); step(ti); step(ti); step(ti);
  ti.deadlineWallMs = Date.now() - 10;
  const tcTStop = run(ti);
  assert.equal(tcTStop.status, "stopped");
  if (tcTStop.status === "stopped") assert.equal(tcTStop.reason, "timeout");
  resetTimeout(ti, 5000);
  const tcTDone = run(ti);
  assert.equal(tcTDone.status, "returned");
  for (let k = 0; k < 1500; k++) assert.equal(ti.tables[1]!.a[2000 + k], 1000 + k);

  // 2d. table.grow with externref: refuel/resume + timeout/resume preserving externref + sentinel!
  const growExt = externRefVal(999);
  assert.equal(prepareCall(ti, "tgrow_ext", [growExt, i32Val(1500)]).ok, true);
  refuel(ti, 500); // insufficient for delta=1500 -> stops cleanly BEFORE popping!
  const tgFuelStop = run(ti);
  assert.equal(tgFuelStop.status, "stopped");
  if (tgFuelStop.status === "stopped") assert.equal(tgFuelStop.reason, "out-of-fuel");
  assert.equal(ti.tables[1]!.len, 4000, "table not mutated when table.grow stops out-of-fuel");
  refuel(ti, 2000);
  const tgFuelDone = run(ti);
  assert.equal(tgFuelDone.status, "returned");
  if (tgFuelDone.status === "returned") assert.equal(tgFuelDone.values[0]!.a, (0x0badc0de + 4000) >>> 0);
  assert.equal(ti.tables[1]!.len, 5500);
  assert.equal(ti.tables[1]!.a[5499], 999);
  assert.equal(ti.tables[1]!.b[5499], 1);

  // Timeout resume on table.grow
  assert.equal(prepareCall(ti, "tgrow_ext", [externRefVal(555), i32Val(500)]).ok, true);
  refuel(ti, 50_000);
  step(ti); step(ti); step(ti);
  ti.deadlineWallMs = Date.now() - 10;
  const tgTStop = run(ti);
  assert.equal(tgTStop.status, "stopped");
  if (tgTStop.status === "stopped") assert.equal(tgTStop.reason, "timeout");
  resetTimeout(ti, 5000);
  const tgTDone = run(ti);
  assert.equal(tgTDone.status, "returned");
  if (tgTDone.status === "returned") assert.equal(tgTDone.values[0]!.a, (0x0badc0de + 5500) >>> 0);
  assert.equal(ti.tables[1]!.len, 6000);
  const readGrown = callExport(ti, "tget_ext", [i32Val(5999)]);
  assert.equal(readGrown.status, "returned");
  if (readGrown.status === "returned") {
    assert.equal(readGrown.values[0]!.tag, VAL_EXTERNREF);
    assert.equal(readGrown.values[0]!.a, 555);
    assert.equal(readGrown.values[0]!.b, 1);
  }
});
