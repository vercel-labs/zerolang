/**
 * End-to-end tests for opt-in WebAssembly Tail Calls (`--wasm-features tail-call`):
 * - Both independent decoders + cross-check (0x12 return_call, 0x13 return_call_indirect; 0x14/0x15 refused)
 * - Exact Core 3.0 typing in all three validators (enclosing function return types, unreachable, leftovers, multi-value)
 * - Unified call-graph soundness in verify-leaf (entry ABI revocation on tail-called helper, acyclicity, indirect tables, host/WASI imports)
 * - Stepping interpreter O(1) frame replacement (depth > maxCallDepth), V8 parity, host tail calls + refuel/resume
 * - CLI tools (validate-wasm, verify-wasm-leaf, trace, profile, fuzz, coverage, lint, lint-offsets, fmt, index, search, slice, prove functional + CT refusals)
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildWasm, i32Const, T_FUNCREF, T_I32, T_I64, T_VOID } from "../scripts/wasm-lockstep/wasm-builder.ts";
import { buildHexIndex } from "../src/hex-index/index-cmd.ts";
import { searchHexText } from "../src/hex-index/search-cmd.ts";
import {
  EMPTY_WASM_FEATURES,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_WASI_PROFILE,
  crossCheckWasmInstructions,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmInstructionsWithOracle,
  decodeWasmModule,
  decodeWasmModuleWithOracle,
  parseWasmFeaturesArg,
  parseWasmFeaturesFlags,
  validateWasmModuleBytes,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type WasmFeatureSet,
} from "../src/wasm/index.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule as decodeInterpModule,
  i32Val,
  instantiateModule,
  prepareCall,
  refuel,
  run,
  validateWasmModule,
  type CallEvent,
  type HostFunc,
  type ReturnEvent,
} from "../src/wasm/interp/index.ts";
import { traceWasmModule } from "../src/wasm/trace.ts";
import { verifySideChannelWasm32 } from "../src/experimental/prove/side-channel/taint-wasm32.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { emitWasm32ProofVcs } from "../src/experimental/prove/smt-wasm32.ts";
import { runCli } from "./harness.ts";

const TAIL_FEATURES: WasmFeatureSet = { tailCall: true, relaxedSimd: false, wideArithmetic: false };

function toHexLines(bytes: readonly number[] | Uint8Array): string {
  const arr: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    arr.push((bytes[i] as number).toString(16).padStart(2, "0"));
  }
  const lines: string[] = [];
  for (let off = 0; off < arr.length; off += 16) {
    lines.push(`${off.toString(16).padStart(4, "0")}: ${arr.slice(off, off + 16).join(" ")}`);
  }
  return lines.join("\n") + "\n";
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

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const buf = Buffer.from(s, "utf8");
  return [...uleb(buf.length), ...buf];
}

test("parseWasmFeaturesArg / parseWasmFeaturesFlags accept tail-call and reject malformed or duplicate inputs", () => {
  assert.deepEqual(parseWasmFeaturesArg(null), { ok: true, features: EMPTY_WASM_FEATURES });
  assert.deepEqual(parseWasmFeaturesArg("tail-call"), { ok: true, features: TAIL_FEATURES });
  assert.equal(parseWasmFeaturesArg("").ok, false);
  assert.equal(parseWasmFeaturesArg("bogus").ok, false);
  assert.equal(parseWasmFeaturesArg("tail-call,tail-call").ok, false);
  assert.equal(parseWasmFeaturesFlags(["tail-call", "tail-call"]).ok, false);
  const rs = parseWasmFeaturesArg("relaxed-simd");
  assert.deepEqual(rs, { ok: true, features: { tailCall: false, relaxedSimd: true, wideArithmetic: false } });
  assert.equal(parseWasmFeaturesArg("relaxed-simd,relaxed-simd").ok, false);
  const wa = parseWasmFeaturesArg("wide-arithmetic");
  assert.deepEqual(wa, { ok: true, features: { tailCall: false, relaxedSimd: false, wideArithmetic: true } });
  assert.equal(parseWasmFeaturesArg("wide-arithmetic,wide-arithmetic").ok, false);
});

test("both independent decoders + cross-check accept 0x12/0x13 under tail-call and always refuse 0x14/0x15", () => {
  // Non-minimal legal 2-byte LEB for func 0 (0x80 0x00) and minimal for return_call_indirect (type 1, table 0)
  const stream = [0x12, 0x80, 0x00, 0x13, 0x01, 0x00, 0x0b];

  // Default off -> refused
  const dOff = decodeWasmInstructions(stream, { simd: true });
  assert.equal(dOff.ok, false);
  if (!dOff.ok) {
    assert.equal(dOff.code, "wasm-unknown-opcode");
    assert.equal(dOff.requiredFeature, "tail-call");
  }

  // Opted in -> both decoders agree bit-for-bit
  const dOn = decodeWasmInstructions(stream, { simd: true, features: TAIL_FEATURES });
  assert.equal(dOn.ok, true);
  if (dOn.ok) {
    assert.equal(dOn.insns[0]!.mnemonic, "return_call");
    assert.equal(dOn.insns[0]!.length, 3);
    assert.equal(dOn.insns[1]!.mnemonic, "return_call_indirect");
    assert.deepEqual(dOn.insns[1]!.imm, { kind: "call_indirect", typeIndex: 1, tableIndex: 0 });
  }
  const oOn = decodeWasmInstructionsWithOracle(stream, { simd: true, features: TAIL_FEATURES });
  assert.equal(oOn.ok, true);
  const xOn = crossCheckWasmInstructions(stream, dOn.ok ? dOn.insns : undefined, { simd: true, features: TAIL_FEATURES });
  assert.equal(xOn.ok, true);

  // 0x14 (call_ref) and 0x15 (return_call_ref) remain unconditionally refused even with tailCall: true
  for (const bad of [[0x14, 0x00, 0x0b], [0x15, 0x00, 0x0b], [0x12], [0x13, 0x00]]) {
    assert.equal(decodeWasmInstructions(bad, { features: TAIL_FEATURES }).ok, false);
    assert.equal(decodeWasmInstructionsWithOracle(bad, { features: TAIL_FEATURES }).ok, false);
  }
});

test("all three validators enforce Core 3.0 tail-call typing including unreachable result mismatch and nested block leftovers", () => {
  // Valid: nested block returns void, enclosing function returns i32, leftover values on stack, dead code after return_call
  const validMod = Array.from(
    buildWasm({
      funcs: [
        { params: [T_I32], results: [T_I32], body: [0x20, 0x00, ...i32Const(1), 0x6a] },
        {
          name: "entry",
          params: [T_I32],
          results: [T_I32],
          body: [
            0x02, T_VOID, // block () -> ()
            ...i32Const(999), // leftover below arg
            0x20, 0x00,
            0x12, 0x00, // return_call 0 (returns i32 = enclosing fn return, NOT block's void!)
            ...i32Const(42), 0x1a, // dead code after return_call (balanced to void at block end)
            0x0b,
            ...i32Const(0),
          ],
        },
      ],
    }),
  );

  const valOk = validateWasmModuleBytes(validMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(valOk.ok, true, valOk.message);
  assert.equal(valOk.facts?.usesTailCalls, true);
  assert.equal(crossCheckWasmModule(validMod, undefined, { features: TAIL_FEATURES }).ok, true);
  assert.equal(decodeInterpModule(Uint8Array.from(validMod), { features: TAIL_FEATURES }).ok, true);
  const leafOk = verifyWasmModuleLeaf(validMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(leafOk.ok, true, leafOk.message);
  assert.equal(leafOk.facts?.usesTailCalls, true);

  // Feature-free module must NOT emit usesTailCalls
  const plainMod = Array.from(buildWasm({ funcs: [{ name: "f", params: [], results: [T_I32], body: [...i32Const(7)] }] }));
  const valPlain = validateWasmModuleBytes(plainMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(valPlain.ok, true);
  assert.equal("usesTailCalls" in (valPlain.facts ?? {}), false);

  // Negative 1: return_call to callee whose result (i64) mismatches enclosing function's return (i32) EVEN AFTER unreachable!
  const unreachableMismatchMod = Array.from(
    buildWasm({
      funcs: [
        { params: [], results: [T_I64], body: [0x42, 0x00] },
        {
          name: "bad",
          params: [],
          results: [T_I32],
          body: [0x00, 0x12, 0x00], // unreachable; return_call 0 (i64 != i32)
        },
      ],
    }),
  );
  assert.equal(validateWasmModuleBytes(unreachableMismatchMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES }).ok, false);
  const decBad1 = decodeInterpModule(Uint8Array.from(unreachableMismatchMod), { features: TAIL_FEATURES });
  assert.equal(decBad1.ok, true);
  if (decBad1.ok) {
    assert.equal(validateWasmModule(decBad1.module).ok, false);
    assert.equal(instantiateModule(decBad1.module).ok, false);
  }
  assert.equal(verifyWasmModuleLeaf(unreachableMismatchMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES }).ok, false);

  // Negative 2: return_call_indirect whose type result mismatches enclosing function's return even after unreachable
  const indirectMismatchMod = Array.from(
    buildWasm({
      tables: [{ elemType: T_FUNCREF, min: 1, max: 1 }],
      elems: [{ mode: "active", tableIdx: 0, offsetExpr: i32Const(0), funcIndices: [0] }],
      funcs: [
        { params: [], results: [T_I64], body: [0x42, 0x01] },
        {
          name: "bad_ind",
          params: [],
          results: [T_I32],
          body: [0x00, 0x41, 0x00, 0x13, 0x00, 0x00],
        },
      ],
    }),
  );
  assert.equal(validateWasmModuleBytes(indirectMismatchMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES }).ok, false);
  const decBad2 = decodeInterpModule(Uint8Array.from(indirectMismatchMod), { features: TAIL_FEATURES });
  assert.equal(decBad2.ok, true);
  if (decBad2.ok) {
    assert.equal(validateWasmModule(decBad2.module).ok, false);
    assert.equal(instantiateModule(decBad2.module).ok, false);
  }
  assert.equal(verifyWasmModuleLeaf(indirectMismatchMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES }).ok, false);
});

test("verifier soundness: tail-call edges revoke entry ABI on helpers and enforce acyclicity + indirect table rules", () => {
  // CRITICAL regression: func 0 reads mem[ptr] where ptr is param 0 (unbounded unless granted entry ABI).
  // Exported func 1 does `i32.const 0x100000; i32.const 1; return_call 0`.
  // Because func 0 is tail-called internally, func 0 MUST NOT receive the entry (ptr, len <= 4096) grant!
  const entryAbiBypassMod = Array.from(
    buildWasm({
      memory: { min: 1, max: 1 },
      funcs: [
        // func 0: (ptr: i32, len: i32) -> i32: i32.load8_u(ptr)
        {
          params: [T_I32, T_I32],
          results: [T_I32],
          body: [0x20, 0x00, 0x2d, 0x00, 0x00],
        },
        // func 1 (exported): () -> i32: i32.const 0x100000; i32.const 1; return_call 0
        {
          name: "exploit",
          params: [],
          results: [T_I32],
          body: [...i32Const(0x100000), ...i32Const(1), 0x12, 0x00],
        },
      ],
    }),
  );
  const bypassRes = verifyWasmModuleLeaf(entryAbiBypassMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(bypassRes.ok, false, "tail-called helper must not retain entry ABI grant for OOB read");

  // Self-recursive tail call -> call-cycle refused in verifier
  const selfRecMod = Array.from(
    buildWasm({
      funcs: [
        {
          name: "self_rec",
          params: [T_I32],
          results: [T_I32],
          body: [0x20, 0x00, 0x12, 0x00],
        },
      ],
    }),
  );
  const selfRes = verifyWasmModuleLeaf(selfRecMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(selfRes.ok, false);
  assert.equal(selfRes.code, "call-cycle");

  // Mutual tail-call cycle -> call-cycle refused in verifier
  const mutualRecMod = Array.from(
    buildWasm({
      funcs: [
        { name: "a", params: [T_I32], results: [T_I32], body: [0x20, 0x00, 0x12, 0x01] },
        { name: "b", params: [T_I32], results: [T_I32], body: [0x20, 0x00, 0x12, 0x00] },
      ],
    }),
  );
  const mutRes = verifyWasmModuleLeaf(mutualRecMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(mutRes.ok, false);
  assert.equal(mutRes.code, "call-cycle");

  // Acyclic return_call_indirect through immutable funcref table verifies cleanly
  const acyclicIndMod = Array.from(
    buildWasm({
      tables: [{ elemType: T_FUNCREF, min: 2, max: 2 }],
      elems: [{ mode: "active", tableIdx: 0, offsetExpr: i32Const(0), funcIndices: [0, 1] }],
      funcs: [
        { params: [T_I32], results: [T_I32], body: [0x20, 0x00, ...i32Const(10), 0x6a] },
        { params: [T_I32], results: [T_I32], body: [0x20, 0x00, ...i32Const(2), 0x6c] },
        {
          name: "dispatch",
          params: [T_I32, T_I32],
          results: [T_I32],
          body: [0x20, 0x00, 0x20, 0x01, 0x13, 0x00, 0x00],
        },
      ],
    }),
  );
  const indRes = verifyWasmModuleLeaf(acyclicIndMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(indRes.ok, true, indRes.message);
  assert.equal(indRes.facts?.usesTailCalls, true);
  assert.equal(indRes.facts?.indirectCalls, 1);

  // Indirect tail-call cycle (handler in table tail-calls through table matching its own signature) -> call-cycle refused!
  const indCycleMod = Array.from(
    buildWasm({
      tables: [{ elemType: T_FUNCREF, min: 1, max: 1 }],
      elems: [{ mode: "active", tableIdx: 0, offsetExpr: i32Const(0), funcIndices: [0] }],
      funcs: [
        {
          name: "loop_handler",
          params: [T_I32],
          results: [T_I32],
          body: [0x20, 0x00, ...i32Const(0), 0x13, 0x00, 0x00],
        },
      ],
    }),
  );
  const indCycleRes = verifyWasmModuleLeaf(indCycleMod, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEATURES });
  assert.equal(indCycleRes.ok, false);
  assert.equal(indCycleRes.code, "call-cycle");
});

test("interpreter executes deep tail recursion in O(1) stack frames, matches V8, and forwards host tail calls + refuel", () => {
  // Tail-recursive sum(n, acc) depth 2000 with maxCallDepth = 4
  const deepMod = buildWasm({
    funcs: [
      {
        name: "sum_tail",
        params: [T_I32, T_I32],
        results: [T_I32],
        locals: [[2, T_I32]],
        body: [
          0x20, 0x00, ...i32Const(0), 0x4c,
          0x04, T_VOID,
          0x20, 0x01, 0x0f,
          0x0b,
          0x20, 0x00, ...i32Const(1), 0x6b, 0x21, 0x02,
          0x20, 0x01, 0x20, 0x00, 0x6a, 0x21, 0x03,
          0x20, 0x02, 0x20, 0x03, 0x12, 0x00,
        ],
      },
    ],
  });

  // Check V8 parity on the exact same bytes
  const wasmGlobal = (globalThis as unknown as {
    WebAssembly: {
      Module: new (bytes: Uint8Array) => unknown;
      Instance: new (mod: unknown) => { exports: Record<string, unknown> };
    };
  }).WebAssembly;
  const v8Inst = new wasmGlobal.Instance(new wasmGlobal.Module(deepMod));
  const v8Res = (v8Inst.exports.sum_tail as (n: number, acc: number) => number)(2000, 0);
  assert.equal(v8Res, 2001000);

  const dec = decodeInterpModule(deepMod, { features: TAIL_FEATURES });
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  let tailCallCount = 0;
  let maxObservedDepth = 0;
  let returnCount = 0;
  const instRes = instantiateModule(dec.module, {
    limits: { fuel: 500_000, maxCallDepth: 4, maxValueStack: 64 },
    imports: null,
    hooks: {
      onStep: null,
      onBranch: null,
      onMemoryAccess: null,
      onCall: (ev: CallEvent) => {
        if (ev.tail === true) tailCallCount += 1;
        if (ev.callDepth > maxObservedDepth) maxObservedDepth = ev.callDepth;
      },
      onReturn: (_ev: ReturnEvent) => {
        returnCount += 1;
      },
    },
  });
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;
  const out = callExport(instRes.instance, "sum_tail", [i32Val(2000), i32Val(0)]);
  assert.equal(out.status, "returned");
  if (out.status === "returned") {
    assert.equal(out.values[0]!.a | 0, v8Res);
  }
  assert.equal(tailCallCount, 2000);
  assert.equal(maxObservedDepth, 1, "tail calls must replace frame in place at depth 1");
  assert.equal(returnCount, 2001);

  // Host tail call (both top-level entry and nested caller) + host-call stop/refuel resumption!
  // Module imports env.add10(i32) -> i32 (func 0), defines tail_host(x) -> return_call 0(x),
  // and defines wrapper(x) -> call tail_host(x) + 1.
  const hostTailMod = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [0x01, 0x60, 0x01, T_I32, 0x01, T_I32]), // type 0: (i32) -> i32
    ...section(2, [0x01, ...str("env"), ...str("add10"), 0x00, 0x00]), // func 0: env.add10
    ...section(3, [0x02, 0x00, 0x00]), // func 1: tail_host, func 2: wrapper
    ...section(7, [0x02, ...str("tail_host"), 0x00, 0x01, ...str("wrapper"), 0x00, 0x02]),
    ...section(10, [
      0x02,
      // body 1 (tail_host): push garbage 77, local.get 0, return_call 0 (8 bytes)
      0x08, 0x00, 0x41, 0x4d, 0x20, 0x00, 0x12, 0x00, 0x0b,
      // body 2 (wrapper): local.get 0, call 1, i32.const 1, i32.add (9 bytes)
      0x09, 0x00, 0x20, 0x00, 0x10, 0x01, 0x41, 0x01, 0x6a, 0x0b,
    ]),
  ]);

  const decHost = decodeInterpModule(hostTailMod, { features: TAIL_FEATURES });
  assert.equal(decHost.ok, true);
  if (!decHost.ok) return;

  const hostAdd10: HostFunc = {
    params: [VAL_I32],
    results: [VAL_I32],
    call: (args, _mem0, meter) => {
      if (meter !== undefined) {
        const m = meter(50, "env.add10");
        if (!m.ok) return { ok: false, stop: m.reason, detail: m.detail };
      }
      return { ok: true, values: [i32Val(((args[0]!.a | 0) + 10) | 0)] };
    },
  };
  const hInstRes = instantiateModule(decHost.module, {
    limits: { fuel: 10 },
    imports: [{ module: "env", name: "add10", kind: "func", func: hostAdd10, memory: null, global: null, table: null }],
    hooks: null,
  });
  assert.equal(hInstRes.ok, true);
  if (!hInstRes.ok) return;

  // Test refuel/resume on host tail call inside nested caller `wrapper(5)` -> (5 + 10) + 1 = 16
  assert.equal(prepareCall(hInstRes.instance, "wrapper", [i32Val(5)]).ok, true);
  const stopRes = run(hInstRes.instance);
  assert.equal(stopRes.status, "stopped");
  if (stopRes.status === "stopped") assert.equal(stopRes.reason, "out-of-fuel");
  refuel(hInstRes.instance, 1000);
  const resumedRes = run(hInstRes.instance);
  assert.equal(resumedRes.status, "returned");
  if (resumedRes.status === "returned") {
    assert.equal(resumedRes.values[0]!.a | 0, 16);
  }

  // Test top-level host tail call `tail_host(32)` -> 42
  assert.equal(prepareCall(hInstRes.instance, "tail_host", [i32Val(32)]).ok, true);
  refuel(hInstRes.instance, 1000);
  const topHostRes = run(hInstRes.instance);
  assert.equal(topHostRes.status, "returned");
  if (topHostRes.status === "returned") {
    assert.equal(topHostRes.values[0]!.a | 0, 42);
  }

  // Regression: host tail call returning 2 values when leftover operands fill maxValueStack
  // must discard outgoing frame leftovers (rewind sp = frame.stackBase) BEFORE pushing results.
  const multiHostTailMod = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [0x01, 0x60, 0x00, 0x02, T_I32, T_I32]), // type 0: () -> (i32, i32)
    ...section(2, [0x01, ...str("env"), ...str("pair"), 0x00, 0x00]), // func 0: env.pair() -> (i32, i32)
    ...section(3, [0x01, 0x00]), // func 1: () -> (i32, i32)
    ...section(7, [0x01, ...str("f"), 0x00, 0x01]),
    ...section(10, [
      0x01,
      // body: push 2 leftover i32s (filling maxValueStack=2), then return_call 0 (returns 2 i32s)
      0x08, 0x00, 0x41, 0x01, 0x41, 0x02, 0x12, 0x00, 0x0b,
    ]),
  ]);
  const decMultiHost = decodeInterpModule(multiHostTailMod, { features: TAIL_FEATURES });
  assert.equal(decMultiHost.ok, true);
  if (decMultiHost.ok) {
    const pairHost: HostFunc = {
      params: [],
      results: [VAL_I32, VAL_I32],
      call: () => ({ ok: true, values: [i32Val(11), i32Val(22)] }),
    };
    const mInst = instantiateModule(decMultiHost.module, {
      limits: { fuel: 1000, maxValueStack: 2 },
      imports: [{ module: "env", name: "pair", kind: "func", func: pairHost, memory: null, global: null, table: null }],
      hooks: null,
    });
    assert.equal(mInst.ok, true);
    if (mInst.ok) {
      const mOut = callExport(mInst.instance, "f", []);
      assert.equal(mOut.status, "returned", "host tail call must unwind outgoing leftovers before pushing results");
      if (mOut.status === "returned") {
        assert.equal(mOut.values[0]!.a | 0, 11);
        assert.equal(mOut.values[1]!.a | 0, 22);
      }
    }
  }
});

test("CLI tools, hex-index, trace, profile, fuzz, coverage, and prove enforce --wasm-features tail-call end-to-end", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-tail-cli-"));
  try {
    const mod = buildWasm({
      funcs: [
        { params: [T_I32], results: [T_I32], body: [0x20, 0x00, ...i32Const(11), 0x6a] },
        { name: "entry", params: [T_I32], results: [T_I32], body: [0x20, 0x00, 0x12, 0x00] },
      ],
    });
    const wasmPath = join(tmp, "tail.wasm");
    const hexPath = join(tmp, "tail.hex");
    const casesPath = join(tmp, "cases.json");
    writeFileSync(wasmPath, mod);
    writeFileSync(hexPath, toHexLines(mod));
    writeFileSync(casesPath, JSON.stringify({ cases: [{ name: "basic", invoke: "entry", args: ["i32:5"], expect: ["i32:16"] }] }));

    // validate-wasm: fails without flag, succeeds with --wasm-features tail-call
    assert.equal(runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-core"]).status, 1);
    const valRes = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-core", "--wasm-features", "tail-call"]);
    assert.equal(valRes.status, 0, valRes.stdout + valRes.stderr);
    assert.equal(JSON.parse(valRes.stdout).facts.usesTailCalls, true);

    // verify-wasm-leaf: fails without flag, succeeds with --wasm-features tail-call
    assert.equal(runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-core"]).status, 1);
    const verRes = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-core", "--wasm-features", "tail-call"]);
    assert.equal(verRes.status, 0, verRes.stdout + verRes.stderr);
    assert.equal(JSON.parse(verRes.stdout).facts.usesTailCalls, true);

    // trace: fails without flag, succeeds with --wasm-features tail-call and records return_call mnemonic + tail: true call event
    assert.equal(runCli(["trace", "--wasm", wasmPath, "--invoke", "entry", "--arg", "i32:5"]).status, 1);
    const trRes = runCli(["trace", "--wasm", wasmPath, "--invoke", "entry", "--arg", "i32:5", "--wasm-features", "tail-call"]);
    assert.equal(trRes.status, 0, trRes.stdout + trRes.stderr);
    const trJson = JSON.parse(trRes.stdout);
    assert.equal(trJson.ok, true);
    assert.equal(trJson.values[0].dec, "16");
    assert.equal(trJson.trace.some((e: { mnemonic: string }) => e.mnemonic === "return_call"), true);
    assert.equal(trJson.calls.some((c: { tail?: boolean }) => c.tail === true), true);

    // profile & fuzz & coverage: succeed with --wasm-features tail-call
    const profRes = runCli(["profile", "--wasm", wasmPath, "--invoke", "entry", "--arg", "i32:5", "--wasm-features", "tail-call"]);
    assert.equal(profRes.status, 0, profRes.stdout + profRes.stderr);
    const fuzzRes = runCli(["fuzz", "--wasm", wasmPath, "--invoke", "entry", "--iterations", "5", "--wasm-features", "tail-call"]);
    assert.equal(fuzzRes.status, 0, fuzzRes.stdout + fuzzRes.stderr);
    const covRes = runCli(["coverage", "--wasm", wasmPath, "--cases", casesPath, "--target", "wasm32-core", "--wasm-features", "tail-call"]);
    assert.equal(covRes.status, 0, covRes.stdout + covRes.stderr);
    const covJson = JSON.parse(covRes.stdout);
    assert.equal(covJson.ok, true);
    // Tail-called helper func 0 must receive entry coverage credit!
    assert.equal(covJson.summary.routines.covered, 2);

    // lint, lint-offsets, fmt, index, search, slice
    assert.equal(runCli(["lint", "--file", hexPath, "--target", "wasm32"]).status, 1);
    assert.equal(runCli(["lint", "--file", hexPath, "--target", "wasm32", "--wasm-features", "tail-call"]).status, 0);
    assert.equal(runCli(["lint-offsets", "--file", hexPath, "--target", "wasm32"]).status, 1);
    assert.equal(runCli(["lint-offsets", "--file", hexPath, "--target", "wasm32", "--wasm-features", "tail-call"]).status, 0);
    assert.equal(runCli(["fmt", "--check", "--file", hexPath, "--target", "wasm32", "--wasm-features", "tail-call"]).status <= 1, true);

    // hex-index API + CLI: tail-call edges populate calls & called-by
    const hexText = toHexLines(mod);
    const idxRes = buildHexIndex(hexText, hexPath, "wasm32", null, false, TAIL_FEATURES);
    assert.equal(idxRes.ok, true);
    if (idxRes.ok) {
      const entryRoutine = idxRes.routines.find((r) => r.name === "entry");
      assert.ok(entryRoutine?.callees.includes("func_0"), "entry routine callees must include tail-called func_0");
    }
    const srchRes = searchHexText(hexText, hexPath, "wasm32", {
      query: null, label: null, mnemonic: "return_call", bytes: null, reg: null,
      syscall: null, calls: null, calledBy: null, comment: null,
      readsMem: false, writesMem: false, limit: 20, context: 0,
    }, null, TAIL_FEATURES);
    assert.equal(srchRes.ok, true);
    if (srchRes.ok) assert.equal(srchRes.totalMatches, 1);

    assert.equal(runCli(["index", "--file", hexPath, "--target", "wasm32", "--wasm-features", "tail-call"]).status, 0);
    assert.equal(runCli(["search", "--file", hexPath, "--target", "wasm32", "--mnemonic", "return_call", "--wasm-features", "tail-call"]).status, 0);
    assert.equal(runCli(["slice", "--file", hexPath, "--target", "wasm32", "--routine", "entry", "--wasm-features", "tail-call"]).status, 0);

    // Invalid --wasm-features usage checks -> exit 2
    assert.equal(runCli(["validate-wasm", "--wasm", wasmPath, "--wasm-features", "unknown"]).status, 2);
    assert.equal(runCli(["validate-wasm", "--wasm", wasmPath, "--wasm-features", "tail-call,tail-call"]).status, 2);
    assert.equal(runCli(["lint", "--file", hexPath, "--target", "linux-x86_64", "--wasm-features", "tail-call"]).status, 2);

    // Prover functional mode refuses tail calls with prove-unmodeled-insn;
    // CT side-channel and full-with-secrets modes refuse with ct-tail-call-unsupported!
    const funcSpecObj = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 11 } } }],
    };
    const parsedFuncSpec = parseAndValidateSpec(JSON.stringify(funcSpecObj), null);
    assert.equal(parsedFuncSpec.ok, true);
    if (parsedFuncSpec.ok) {
      const vcRes = emitWasm32ProofVcs(Array.from(mod), "entry", parsedFuncSpec.spec, null, false, { features: TAIL_FEATURES });
      assert.equal(vcRes.ok, false);
      if (!vcRes.ok) assert.equal(vcRes.code, "prove-unmodeled-insn");
    }

    const secretSpecObj = {
      ...funcSpecObj,
      secrets: {
        params: [{ name: "x", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        outputs: [],
        erase: { memory: [] },
      },
    };
    const parsedSecretSpec = parseAndValidateSpec(JSON.stringify(secretSpecObj), null);
    assert.equal(parsedSecretSpec.ok, true);
    if (parsedSecretSpec.ok) {
      const scRes = verifySideChannelWasm32(Array.from(mod), "entry", parsedSecretSpec.spec, null, "wasm32-ct-v1", TAIL_FEATURES);
      assert.equal(scRes.ok, false);
      if (!scRes.ok) assert.equal(scRes.code, "ct-tail-call-unsupported");
    }

    // CLI prove --mode side-channel and --mode full with secrets both refuse with ct-tail-call-unsupported
    const specPath = join(tmp, "secret-spec.json");
    writeFileSync(specPath, JSON.stringify(secretSpecObj));
    for (const mode of ["side-channel", "full"]) {
      const pRes = runCli([
        "--experimental=prove", "prove",
        "--target", "wasm32",
        "--wasm", wasmPath,
        "--func", "entry",
        "--spec", specPath,
        "--mode", mode,
        "--solver", "none",
        "--wasm-features", "tail-call",
      ]);
      assert.equal(pRes.status, 1);
      assert.equal(JSON.parse(pRes.stdout).code, "ct-tail-call-unsupported");
    }

    // WASI trace smoke check via traceWasmModule API with tail call
    const trApi = traceWasmModule(mod, { exportName: "entry", args: [i32Val(9)], features: TAIL_FEATURES });
    assert.equal(trApi.ok, true);
    assert.equal(trApi.values?.[0]?.dec, "20");
    assert.ok(WASM32_SIMD_PROFILE.simd);
    assert.ok(WASM32_WASI_PROFILE.imports.allowWasi);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("security regression: repeated wide-signature tail calls in unreachable code hit validation and verifier work budgets quickly", () => {
  // Type 0: () -> (1000 x i32). Func 0 returns via unreachable; Func 1 repeats 5,000 unreachable return_call 0
  // (5,000 * 1,000 = 5,000,000 > WASM_MAX_VALIDATION_WORK = 4,000,000) in a ~11 KiB module.
  const wideResults = new Array<number>(1000).fill(T_I32);
  const repeatBody: number[] = [0x00]; // unreachable
  for (let i = 0; i < 5000; i++) {
    repeatBody.push(0x12, 0x00); // return_call 0
  }
  const directHostile = Array.from(
    buildWasm({
      funcs: [
        { params: [], results: wideResults, body: [0x00] },
        { name: "spam", params: [], results: wideResults, body: repeatBody },
      ],
    }),
  );

  // Also test return_call_indirect variant (5,000 unreachable return_call_indirect type=0 table=0)
  const repeatIndBody: number[] = [0x00];
  for (let i = 0; i < 5000; i++) {
    repeatIndBody.push(0x13, 0x00, 0x00);
  }
  const indirectHostile = Array.from(
    buildWasm({
      tables: [{ elemType: T_FUNCREF, min: 1, max: 1 }],
      elems: [{ mode: "active", tableIdx: 0, offsetExpr: i32Const(0), funcIndices: [0] }],
      funcs: [
        { params: [], results: wideResults, body: [0x00] },
        { name: "spam_ind", params: [], results: wideResults, body: repeatIndBody },
      ],
    }),
  );

  for (const [label, bytes] of [
    ["direct return_call", directHostile],
    ["indirect return_call_indirect", indirectHostile],
  ] as const) {
    const t0 = Date.now();
    const v1 = validateWasmModuleBytes(bytes, { features: TAIL_FEATURES });
    assert.equal(v1.ok, false, `${label}: validateWasmModuleBytes must refuse over-budget module`);
    assert.equal(v1.code, "wasm-validation-budget", `${label}: validateWasmModuleBytes budget code`);

    const dec = decodeInterpModule(Uint8Array.from(bytes), { features: TAIL_FEATURES });
    assert.equal(dec.ok, true, `${label}: interp decode should succeed before validation`);
    const v2 = dec.ok ? validateWasmModule(dec.module) : null;
    if (v2 !== null) {
      assert.equal(v2.ok, false, `${label}: interp validateWasmModule must refuse over-budget module`);
      if (!v2.ok) assert.ok(v2.detail.includes("budget"), `${label}: expected budget detail, got ${v2.detail}`);
    }
    assert.ok(Date.now() - t0 < 5000, `${label}: over-budget validation refusal must finish quickly`);
  }

  // Test verifyWasmModuleLeaf work budget (MAX_MODULE_VERIFY_WORK = 4,000,000) with a ~8.4 KiB body
  // (4,200 unreachable wide tail calls * 1,000 results = 4,200,000 > 4,000,000; fits well within 64 KiB SIMD slot cap).
  const modVerifyBody: number[] = [0x00];
  for (let i = 0; i < 4200; i++) modVerifyBody.push(0x12, 0x00);
  const modVerifyHostile = Array.from(
    buildWasm({
      funcs: [
        { params: [], results: wideResults, body: [0x00] },
        { name: "spam_ver", params: [], results: wideResults, body: modVerifyBody },
      ],
    }),
  );
  const modVerifyIndBody: number[] = [0x00];
  for (let i = 0; i < 4200; i++) modVerifyIndBody.push(0x13, 0x00, 0x00);
  const modVerifyIndHostile = Array.from(
    buildWasm({
      tables: [{ elemType: T_FUNCREF, min: 1, max: 1 }],
      elems: [{ mode: "active", tableIdx: 0, offsetExpr: i32Const(0), funcIndices: [0] }],
      funcs: [
        { params: [], results: wideResults, body: [0x00] },
        { name: "spam_ver_ind", params: [], results: wideResults, body: modVerifyIndBody },
      ],
    }),
  );
  for (const [label, bytes] of [
    ["module direct return_call", modVerifyHostile],
    ["module indirect return_call_indirect", modVerifyIndHostile],
  ] as const) {
    const t0 = Date.now();
    const v3 = verifyWasmModuleLeaf(bytes, { profile: WASM32_SIMD_PROFILE, features: TAIL_FEATURES });
    assert.equal(v3.ok, false, `${label}: verifyWasmModuleLeaf must refuse over-budget module`);
    assert.equal(v3.code, "wasm-verify-budget", `${label}: expected wasm-verify-budget, got ${v3.code}`);
    assert.ok(Date.now() - t0 < 5000, `${label}: verifier over-budget refusal must finish quickly`);
  }

  // Also directly exercise verifyWasmLeaf standalone verifier work budget (4200 * 1000 = 4,200,000 > 4,000,000).
  const wideValTypes = new Array<"i32">(1000).fill("i32");
  const leafBodyBytes: number[] = [0x00, 0x00]; // 0 locals, unreachable
  for (let i = 0; i < 4200; i++) leafBodyBytes.push(0x12, 0x01);
  leafBodyBytes.push(0x0b);
  const standaloneRes = verifyWasmLeaf(leafBodyBytes, {
    profile: WASM32_SIMD_PROFILE,
    features: TAIL_FEATURES,
    signature: { params: [], results: wideValTypes },
    callContext: {
      selfIndex: 0,
      callees: [{ index: 1, params: [], results: wideValTypes, pure: true, calls: [] }],
    },
  });
  assert.equal(standaloneRes.ok, false, "standalone verifyWasmLeaf must refuse over-budget wide tail calls");
  assert.equal(standaloneRes.code, "wasm-verify-budget");
});
