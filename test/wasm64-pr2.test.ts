/**
 * PR 2 tests for WebAssembly Memory64 (`wasm64`) execution in the built-in stepping interpreter:
 *   1. Two-limb 64-bit addressing across scalar loads/stores, all SIMD memory forms (load, store,
 *      splat, load_zero, load_lane, store_lane), active data segments (including empty OOB),
 *      `memory.size`, `memory.grow`, and resumable bulk ops (`memory.fill`, `memory.copy`,
 *      `memory.init`) across fuel stops and backward overlap.
 *   2. High-limb (`2^32`, `hi=1, lo=0`) and 64-bit wraparound (`2^64 - 1 + 1`) trap tests on every
 *      path, cross-checked against Node 24 / V8.
 *   3. Runtime memory caps: 64 MiB default preserved (`min=256/257`, `min=1, max=65536`),
 *      pre-multiplication rejection of `2^48` pages, and 4 GiB hard `--max-memory` CLI ceiling.
 *   4. Watchpoints and `--mem-dump` at `2^32` do not truncate to 0; `(i64, i64)` ABI seeding in
 *      `trace`, `profile --wasm`, and `fuzz --wasm` is gated on `memory64` so `wasm32` stays intact.
 *   5. Imported `HostMemory` enforces `isMemory64` matching and shares `memory.grow`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  T_I32,
  T_I64,
  buildWasm,
  fcOp,
  i32Const,
  i64Const,
  simdOp,
  uleb64,
  v128ConstU32,
} from "../scripts/wasm-lockstep/wasm-builder.ts";
import { runV8Export } from "../scripts/wasm-lockstep/v8.ts";
import {
  DEFAULT_LIMITS,
  WASM_HARD_MAX_MEMORY_BYTES,
  WASM_PAGE_BYTES,
  addWatchpoint,
  callExport,
  decodeWasmModule,
  i64ToDecimal,
  i64Val,
  instantiateModule,
  prepareCall,
  readMemory,
  refuel,
  run,
  type HostMemory,
} from "../src/wasm/interp/index.ts";
import { WASM_END_BYTE, WASM_MAGIC, WASM_VERSION } from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm64-pr2-"));
}

function json(res: { stdout: string }): Record<string, unknown> {
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

function runSingle(
  wasm: Uint8Array,
  exportName: string,
  args: readonly { lo: number; hi: number }[] = [],
  maxMemoryBytes: number = DEFAULT_LIMITS.maxMemoryBytes,
) {
  const dec = decodeWasmModule(wasm);
  if (!dec.ok) {
    assert.fail(dec.error);
  }
  const instRes = instantiateModule(dec.module, {
    limits: { maxMemoryBytes },
    imports: null,
    hooks: null,
  });
  if (!instRes.ok) return { instantiated: false as const, instRes };
  const callRes = callExport(
    instRes.instance,
    exportName,
    args.map((a) => i64Val(a.lo, a.hi)),
  );
  return { instantiated: true as const, instance: instRes.instance, callRes };
}

test("two-limb 64-bit addressing catches hi=1/lo=0 (2^32) and 64-bit wraparound across scalar, SIMD, bulk, and active data paths", () => {
  const probeMod = buildWasm({
    memory: { min: 1, max: 2, memory64: true },
    emitDataCount: true,
    data: [{ mode: "passive", bytes: [0x10, 0x20, 0x30, 0x40] }],
    funcs: [
      { name: "s_load", params: [T_I64], results: [T_I32], body: [0x20, 0, 0x2d, 0, 0] },
      { name: "s_store", params: [T_I64], results: [], body: [0x20, 0, ...i32Const(0x77), 0x3a, 0, 0] },
      { name: "s_load_wrap", params: [T_I64], results: [T_I32], body: [0x20, 0, 0x2d, 0, 1] },
      { name: "s_load_off_hi", params: [T_I64], results: [T_I32], body: [0x20, 0, 0x2d, 0, ...uleb64(0x1_0000_0000n)] },
      { name: "s_load_off_max", params: [T_I64], results: [T_I32], body: [0x20, 0, 0x2d, 0, ...uleb64(0xffff_ffff_ffff_ffffn)] },
      { name: "v_load", params: [T_I64], results: [T_I32], body: [0x20, 0, ...simdOp(0, 0, 0), ...simdOp(27, 0)] },
      { name: "v_store", params: [T_I64], results: [], body: [0x20, 0, ...v128ConstU32(1, 2, 3, 4), ...simdOp(11, 0, 0)] },
      { name: "v_splat", params: [T_I64], results: [T_I32], body: [0x20, 0, ...simdOp(7, 0, 0), ...simdOp(21, 0)] },
      { name: "v_zero", params: [T_I64], results: [T_I32], body: [0x20, 0, ...simdOp(92, 0, 0), ...simdOp(27, 0)] },
      { name: "v_load_lane", params: [T_I64], results: [T_I32], body: [0x20, 0, ...v128ConstU32(0, 0, 0, 0), ...simdOp(84, 0, 0, 0), ...simdOp(21, 0)] },
      { name: "v_store_lane", params: [T_I64], results: [], body: [0x20, 0, ...v128ConstU32(1, 2, 3, 4), ...simdOp(88, 0, 0, 0)] },
      { name: "b_fill_d", params: [T_I64], results: [], body: [0x20, 0, ...i32Const(0xaa), ...i64Const(1n), ...fcOp(11, 0)] },
      { name: "b_fill_n", params: [T_I64], results: [], body: [...i64Const(0n), ...i32Const(0xaa), 0x20, 0, ...fcOp(11, 0)] },
      { name: "b_copy_d", params: [T_I64], results: [], body: [0x20, 0, ...i64Const(0n), ...i64Const(1n), ...fcOp(10, 0, 0)] },
      { name: "b_copy_s", params: [T_I64], results: [], body: [...i64Const(0n), 0x20, 0, ...i64Const(1n), ...fcOp(10, 0, 0)] },
      { name: "b_copy_n", params: [T_I64], results: [], body: [...i64Const(0n), ...i64Const(0n), 0x20, 0, ...fcOp(10, 0, 0)] },
      { name: "b_init_d", params: [T_I64], results: [], body: [0x20, 0, ...i32Const(0), ...i32Const(1), ...fcOp(8, 0, 0)] },
      { name: "b_fill_zero_at_end", params: [], results: [], body: [...i64Const(65536n), ...i32Const(0), ...i64Const(0n), ...fcOp(11, 0)] },
      { name: "b_fill_zero_past_end", params: [], results: [], body: [...i64Const(65537n), ...i32Const(0), ...i64Const(0n), ...fcOp(11, 0)] },
    ],
  });

  // Zero-length fill at exact end succeeds; at end+1 traps (matching V8).
  const zOk = runSingle(probeMod, "b_fill_zero_at_end");
  assert.equal(zOk.instantiated && zOk.callRes.status === "returned", true);
  assert.equal(runV8Export(probeMod, "b_fill_zero_at_end", []).trapped, false);

  const zTrap = runSingle(probeMod, "b_fill_zero_past_end");
  assert.equal(zTrap.instantiated && zTrap.callRes.status === "trapped" && zTrap.callRes.trap === "out-of-bounds-memory-access", true);
  assert.equal(runV8Export(probeMod, "b_fill_zero_past_end", []).trapped, true);

  // Every path called with 2^32 (lo=0, hi=1) MUST trap OOB (never truncate to 0!), matching V8.
  for (const fn of [
    "s_load",
    "s_store",
    "v_load",
    "v_store",
    "v_splat",
    "v_zero",
    "v_load_lane",
    "v_store_lane",
    "b_fill_d",
    "b_fill_n",
    "b_copy_d",
    "b_copy_s",
    "b_copy_n",
    "b_init_d",
  ]) {
    const r = runSingle(probeMod, fn, [{ lo: 0, hi: 1 }]);
    assert.equal(r.instantiated, true, fn);
    if (r.instantiated) {
      assert.equal(r.callRes.status, "trapped", fn);
      if (r.callRes.status === "trapped") {
        assert.equal(r.callRes.trap, "out-of-bounds-memory-access", fn);
      }
    }
    assert.equal(runV8Export(probeMod, fn, [{ type: "i64", value: 0x1_0000_0000n }]).trapped, true, `v8 ${fn}`);
  }

  // 64-bit wraparound (UINT64_MAX + 1), offset = 2^32, and offset = UINT64_MAX all trap OOB.
  for (const [fn, arg, v8Arg] of [
    ["s_load_wrap", { lo: 0xffffffff, hi: 0xffffffff }, -1n],
    ["s_load_off_hi", { lo: 0, hi: 0 }, 0n],
    ["s_load_off_max", { lo: 1, hi: 0 }, 1n],
    ["s_load_off_max", { lo: 0xffffffff, hi: 0xffffffff }, -1n],
  ] as const) {
    const r = runSingle(probeMod, fn, [arg]);
    assert.equal(r.instantiated && r.callRes.status === "trapped" && r.callRes.trap === "out-of-bounds-memory-access", true, fn);
    assert.equal(runV8Export(probeMod, fn, [{ type: "i64", value: v8Arg }]).trapped, true, `v8 ${fn}`);
  }

  // Empty active data segment with offset = 2^32 (hi=1, lo=0) MUST trap at instantiation.
  const emptyOobData = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    data: [{ mode: "active", offsetExpr: i64Const(0x1_0000_0000n), bytes: [] }],
    funcs: [{ name: "noop", params: [], results: [], body: [] }],
  });
  const emptyRes = runSingle(emptyOobData, "noop");
  assert.equal(emptyRes.instantiated, false);
  if (!emptyRes.instantiated) assert.equal(emptyRes.instRes.trap, "out-of-bounds-memory-access");
  assert.equal(runV8Export(emptyOobData, "noop", []).trapped, true);
});

test("resumable Memory64 bulk ops (fill, forward/backward copy, init) preserve both limbs across fuel stops", () => {
  const bulkMod = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    emitDataCount: true,
    data: [{ mode: "passive", bytes: Array.from({ length: 100 }, (_, i) => (i + 1) & 0xff) }],
    funcs: [
      {
        name: "run_bulk",
        params: [],
        results: [T_I64],
        body: [
          // Fill 9000 bytes (> 2 x 4096 chunks) at offset 100 with 0x3c
          ...i64Const(100n), ...i32Const(0x3c), ...i64Const(9000n), ...fcOp(11, 0),
          // Init 100 bytes from passive segment 0 into offset 1000
          ...i64Const(1000n), ...i32Const(0), ...i32Const(100), ...fcOp(8, 0, 0),
          // Backward overlapping copy: 9000 bytes from 1000 -> 1050 (overlaps by 8950 bytes, >2 chunks)
          ...i64Const(1050n), ...i64Const(1000n), ...i64Const(9000n), ...fcOp(10, 0, 0),
          // Return i64 at 1050 (must be bytes 1..8 = 0x0807060504030201)
          ...i64Const(1050n), 0x29, 0, 0,
        ],
      },
    ],
  });

  const dec = decodeWasmModule(bulkMod);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  // Tight fuel budget forces multiple out-of-fuel stops mid-fill and mid-backward-copy!
  const instRes = instantiateModule(dec.module, {
    limits: { fuel: 3000 },
    imports: null,
    hooks: null,
  });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;

  assert.equal(prepareCall(instRes.instance, "run_bulk", []).ok, true);
  let stops = 0;
  let res = run(instRes.instance);
  while (res.status === "stopped" && res.reason === "out-of-fuel") {
    stops += 1;
    refuel(instRes.instance, 3000);
    res = run(instRes.instance);
  }
  assert.equal(stops >= 4, true, `expected >=4 fuel stops, got ${String(stops)}`);
  assert.equal(res.status, "returned");
  if (res.status === "returned") {
    const got = BigInt(i64ToDecimal(res.values[0]!.a, res.values[0]!.b));
    const v8Res = runV8Export(bulkMod, "run_bulk", []);
    assert.equal(v8Res.trapped, false);
    if (!v8Res.trapped) assert.equal(got, v8Res.values[0]);
  }
});

test("runtime caps preserve 64 MiB default, check limits before multiplying, and enforce 4 GiB CLI hard cap", () => {
  assert.equal(DEFAULT_LIMITS.maxMemoryBytes, 64 * 1024 * 1024);
  assert.equal(WASM_HARD_MAX_MEMORY_BYTES, 4 * 1024 * 1024 * 1024);

  // min=256 (16 MiB) and min=257 (>16 MiB, <=64 MiB) both instantiate under default 64 MiB cap.
  for (const minPages of [256, 257]) {
    const m = buildWasm({
      memory: { min: minPages, max: minPages, memory64: true },
      funcs: [{ name: "sz", params: [], results: [T_I64], body: [0x3f, 0] }],
    });
    const r = runSingle(m, "sz");
    assert.equal(r.instantiated, true, `min=${String(minPages)}`);
    if (r.instantiated && r.callRes.status === "returned") {
      assert.equal(i64ToDecimal(r.callRes.values[0]!.a, r.callRes.values[0]!.b), String(minPages));
    }
  }

  // min=1, max=65536 (4 GiB declared max) instantiates with 64 KiB and grows cleanly up to runtime cap.
  const sparse4g = buildWasm({
    memory: { min: 1, max: 65536, memory64: true },
    funcs: [
      { name: "grow", params: [T_I64], results: [T_I64], body: [0x20, 0, 0x40, 0] },
    ],
  });
  const okGrow = runSingle(sparse4g, "grow", [{ lo: 1, hi: 0 }], 2 * WASM_PAGE_BYTES);
  assert.equal(okGrow.instantiated && okGrow.callRes.status === "returned", true);
  if (okGrow.instantiated && okGrow.callRes.status === "returned") {
    assert.equal(i64ToDecimal(okGrow.callRes.values[0]!.a, okGrow.callRes.values[0]!.b), "1");
  }
  // Growing past runtime cap returns -1 (0xffffffff_ffffffff).
  const failGrow = runSingle(sparse4g, "grow", [{ lo: 2, hi: 0 }], 2 * WASM_PAGE_BYTES);
  assert.equal(failGrow.instantiated && failGrow.callRes.status === "returned", true);
  if (failGrow.instantiated && failGrow.callRes.status === "returned") {
    assert.equal(failGrow.callRes.values[0]!.a, 0xffffffff);
    assert.equal(failGrow.callRes.values[0]!.b, 0xffffffff);
  }

  // min = 2^48 pages rejected cleanly as memory-cap without multiplying/overflowing.
  const hugeMin = new Uint8Array([
    ...WASM_MAGIC,
    ...WASM_VERSION,
    0x05, 0x09, 0x01, 0x04, ...uleb64(1n << 48n),
  ]);
  const hugeRes = runSingle(hugeMin, "none");
  assert.equal(hugeRes.instantiated, false);
  if (!hugeRes.instantiated) assert.equal(hugeRes.instRes.error, "memory-cap");

  // CLI: --max-memory > 4 GiB rejected with exit 2 in trace, profile --wasm, and fuzz --wasm.
  const dir = fresh();
  const wasmPath = join(dir, "sparse4g.wasm");
  writeFileSync(wasmPath, sparse4g);
  const over4g = String(WASM_HARD_MAX_MEMORY_BYTES + 1);
  assert.equal(runCli(["trace", "--wasm", wasmPath, "--invoke", "grow", "--arg", "i64:0", "--max-memory", over4g]).status, 2);
  assert.equal(runCli(["profile", "--wasm", wasmPath, "--invoke", "grow", "--arg", "i64:0", "--max-memory", over4g]).status, 2);
  assert.equal(runCli(["fuzz", "--wasm", wasmPath, "--invoke", "grow", "--iterations", "1", "--max-memory", over4g]).status, 2);
});

test("watchpoints and --mem-dump at 2^32 do not wrap to 0, and (i64, i64) ABI seeding is gated on memory64", () => {
  const dir = fresh();

  // 1. Memory64 leaf `(ptr: i64, len: i64) -> i64`: reads byte at ptr and returns len.
  const leaf64 = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    funcs: [
      {
        name: "run",
        params: [T_I64, T_I64],
        results: [T_I64],
        body: [
          // write 0x42 at addr 0 so any watchpoint at 0 would fire, while watchpoint at 2^32 must NOT fire!
          ...i64Const(0n), ...i32Const(0x42), 0x3a, 0, 0,
          // return len (param 1)
          0x20, 1,
        ],
      },
    ],
  });
  const leaf64Path = join(dir, "leaf64.wasm");
  writeFileSync(leaf64Path, leaf64);

  // trace with --stdin-hex seeds (0n, 3n) on memory64; --watch 4294967296:1:w does NOT fire at 0; --mem-dump 4294967296:4 is null!
  const tr = runCli([
    "trace",
    "--wasm", leaf64Path,
    "--invoke", "run",
    "--stdin-hex", "616263",
    "--watch", "4294967296:1:w",
    "--mem-dump", "4294967296:4",
    "--json",
  ]);
  assert.equal(tr.status, 0, tr.stdout + tr.stderr);
  const trJson = json(tr);
  assert.equal(trJson.status, "returned");
  assert.equal(trJson.memDumpHex, null);
  assert.equal((trJson.watchpointHit as unknown) === null, true);
  const vals = trJson.values as { type: string; dec: string }[];
  assert.equal(vals[0]?.type, "i64");
  assert.equal(vals[0]?.dec, "3");

  // Direct API readMemory / addWatchpoint at 2^32 also never wrap to 0.
  const dec = decodeWasmModule(leaf64);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const ir = instantiateModule(dec.module);
    assert.equal(ir.ok, true);
    if (ir.ok) {
      addWatchpoint(ir.instance, 0, 0x1_0000_0000, 1, "write");
      const cr = callExport(ir.instance, "run", [i64Val(0, 0), i64Val(3, 0)]);
      assert.equal(cr.status, "returned");
      assert.equal(readMemory(ir.instance, 0, 0x1_0000_0000, 4), null);
      assert.deepEqual(Array.from(readMemory(ir.instance, 0, 0, 1) ?? []), [0x42]);
    }
  }

  // profile --wasm with --stdin-hex on memory64 (i64, i64) succeeds and resolves mnemonics.
  const pr = runCli(["profile", "--wasm", leaf64Path, "--invoke", "run", "--stdin-hex", "616263", "--json"]);
  assert.equal(pr.status, 0, pr.stdout + pr.stderr);
  assert.equal(json(pr).status, "returned");

  // fuzz --wasm on memory64 (i64, i64) passes (0n, input.length) so safe dereference at ptr has 0 crashes!
  const fz = runCli(["fuzz", "--wasm", leaf64Path, "--invoke", "run", "--iterations", "20", "--seed", "1", "--json"]);
  assert.equal(fz.status, 0, fz.stdout + fz.stderr);
  assert.equal(json(fz).crashes, 0);

  // 2. Regression: wasm32 export taking (i64, i64) must NOT be seeded as (0, stdin.length).
  const wasm32I64 = buildWasm({
    memory: { min: 1, max: 1, memory64: false },
    funcs: [{ name: "pair64", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 1] }],
  });
  const w32Path = join(dir, "w32-i64.wasm");
  writeFileSync(w32Path, wasm32I64);
  const trW32 = runCli(["trace", "--wasm", w32Path, "--invoke", "pair64", "--stdin-hex", "616263", "--json"]);
  assert.equal(trW32.status, 1);
  assert.equal(json(trW32).code, "prepare-error");
});

test("imported HostMemory enforces isMemory64 matching and shares memory.grow", () => {
  // Module importing env.mem (flags=0x05, min=1, max=2) and growing by 1.
  const impMod = new Uint8Array([
    ...WASM_MAGIC,
    ...WASM_VERSION,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7e, // type 0: () -> (i64)
    0x02, 0x0d, 0x01,
      0x03, 0x65, 0x6e, 0x76, // "env"
      0x03, 0x6d, 0x65, 0x6d, // "mem"
      0x02, 0x05, 0x01, 0x02, // memory64 min=1 max=2
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x05, 0x01, 0x01, 0x67, 0x00, 0x00, // export "g" -> func 0
    0x0a, 0x08, 0x01, 0x06, 0x00, 0x42, 0x01, 0x40, 0x00, WASM_END_BYTE,
  ]);
  const dec = decodeWasmModule(impMod);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  // Negative: importing a wasm32 HostMemory (isMemory64 false/omitted) fails with import-mismatch.
  const badMem: HostMemory = { bytes: new Uint8Array(WASM_PAGE_BYTES), maxPages: 2 };
  const badInst = instantiateModule(dec.module, {
    limits: null,
    hooks: null,
    imports: [{ module: "env", name: "mem", kind: "memory", func: null, memory: badMem, global: null, table: null }],
  });
  assert.equal(badInst.ok, false);
  if (!badInst.ok) assert.equal(badInst.error, "import-mismatch");

  // Positive: importing a memory64 HostMemory succeeds and updates shared buffer on memory.grow.
  const okMem: HostMemory = { bytes: new Uint8Array(WASM_PAGE_BYTES), maxPages: 2, maxPagesHi: 0, isMemory64: true };
  const okInst = instantiateModule(dec.module, {
    limits: null,
    hooks: null,
    imports: [{ module: "env", name: "mem", kind: "memory", func: null, memory: okMem, global: null, table: null }],
  });
  assert.equal(okInst.ok, true);
  if (okInst.ok) {
    const res = callExport(okInst.instance, "g", []);
    assert.equal(res.status, "returned");
    if (res.status === "returned") {
      assert.equal(i64ToDecimal(res.values[0]!.a, res.values[0]!.b), "1");
    }
    assert.equal(okMem.bytes.length, 2 * WASM_PAGE_BYTES);
  }
});
