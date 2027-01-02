/**
 * Positive proofs and negative fail-closed tests for WebAssembly SMT instruction parity,
 * Relaxed-SIMD FP parameterized models, Wasm hint parity (`forall_stride`, per-invariant `unroll`,
 * `vec_*`, `entry_reg`, `ret_exprs`, 256 locals), and exact `U65` `wasm64` memory-byte bounds.
 *
 * Precedents:
 * - W3C WebAssembly Core Specification 2.0 / 3.0 (§§4.3.2, 4.3.5.10, 4.4.7, 4.4.8) and WasmCert
 *   (Watt et al., CPP 2018 / FM 2021) for core bit ops, signed div/rem trap conditions, overlapping
 *   `memory.copy`, `br_table`, `global.get`, Relaxed-SIMD per-site choice models, and Memory64 `2^48` pages.
 * - Sound goal-side quantifier unrolling (`forall_stride` / `unroll`) matching `smt-x64.ts` and `smt-arm64.ts`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildWasm, i32Const, i64Const, T_F32, T_F64, T_I32, T_I64, T_V128, uleb } from "../../scripts/wasm-lockstep/wasm-builder.ts";
import {
  emitWasm32ProofVcs,
  emitWasm64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  type RelaxedDivergenceReport,
} from "../../src/experimental/prove/index.ts";
import { wasmMemPagesToBytesU65 } from "../../src/experimental/prove/smt-wasm32.ts";
import { runCli } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

type ProveJsonReport = {
  ok: boolean;
  verdict: string;
  code: string;
  message?: string;
  relaxed_divergence?: RelaxedDivergenceReport;
};

function runProveWasm(
  target: "wasm32" | "wasm64",
  wasmBytes: Uint8Array,
  funcName: string,
  specObj: Record<string, unknown>,
  hintsObj: Record<string, unknown> | null = null,
  extraArgs: readonly string[] = [],
): { status: number; raw: string; json: ProveJsonReport } {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-smt-parity-"));
  try {
    const wasmPath = join(dir, "k.wasm");
    const specPath = join(dir, "k.spec.json");
    writeFileSync(wasmPath, wasmBytes);
    writeFileSync(specPath, JSON.stringify(specObj, null, 2), "utf8");
    const args = [
      "prove", "--no-cache",
      "--target", target,
      "--wasm", wasmPath,
      "--func", funcName,
      "--spec", specPath,
      "--solver", "z3",
      "--json",
    ];
    if (hintsObj !== null) {
      const hintsPath = join(dir, "k.proof.json");
      writeFileSync(hintsPath, JSON.stringify(hintsObj, null, 2), "utf8");
      args.push("--hints", hintsPath);
    }
    args.push(...extraArgs);
    const res = runCli(args);
    const raw = res.stdout.trim().length > 0 ? res.stdout : res.stderr;
    return { status: res.status, raw, json: JSON.parse(raw) as ProveJsonReport };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function buildWasmWithGlobals(
  globals: readonly { valType: number; mutable: boolean; init: readonly number[] }[],
  params: readonly number[],
  results: readonly number[],
  bodyInsns: readonly number[],
  locals: readonly number[] = [0x00],
): Uint8Array {
  const typePayload = [0x01, 0x60, params.length, ...params, results.length, ...results];
  const typeSec = [0x01, ...uleb(typePayload.length), ...typePayload];
  const funcSec = [0x03, 0x02, 0x01, 0x00];
  const memSec = [0x05, 0x04, 0x01, 0x01, 0x01, 0x01];
  const globalEntries: number[] = [globals.length];
  for (let i = 0; i < globals.length; i++) {
    const g = globals[i]!;
    globalEntries.push(g.valType, g.mutable ? 0x01 : 0x00, ...g.init, 0x0b);
  }
  const globalSec = globals.length > 0 ? [0x06, ...uleb(globalEntries.length), ...globalEntries] : [];
  const exportPayload = [0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, 0x01, 0x66, 0x00, 0x00];
  const exportSec = [0x07, ...uleb(exportPayload.length), ...exportPayload];
  const body = [...locals, ...bodyInsns, 0x0b];
  const codePayload = [0x01, ...uleb(body.length), ...body];
  const codeSec = [0x0a, ...uleb(codePayload.length), ...codePayload];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...globalSec,
    ...exportSec,
    ...codeSec,
  ]);
}

// ---------------------------------------------------------------------------
// 1. i32/i64 rotl / rotr
// ---------------------------------------------------------------------------

test("wasm32/wasm64 rotl and rotr prove exact round-trip and SHA-256 shift identity, and refute wrong rotation", { skip: !HAS_Z3 }, () => {
  // f32_rt(x: i32, k: i32) -> i32: i32.rotr(i32.rotl(x, k), k) == x
  // f32_rot7(x: i32) -> i32: i32.rotl(x, 7) == (x << 7) | (x >>> 25)
  // f64_rt(x: i64, k: i64) -> i64: i64.rotr(i64.rotl(x, k), k) == x
  const wasm = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f32_rt",
        params: [T_I32, T_I32],
        results: [T_I32],
        body: [0x20, 0x00, 0x20, 0x01, 0x77, 0x20, 0x01, 0x78], // i32.rotl; i32.rotr
      },
      {
        name: "f32_rot7",
        params: [T_I32],
        results: [T_I32],
        body: [0x20, 0x00, ...i32Const(7), 0x77], // i32.rotl(x, 7)
      },
      {
        name: "f64_rt",
        params: [T_I64, T_I64],
        results: [T_I64],
        body: [0x20, 0x00, 0x20, 0x01, 0x89, 0x20, 0x01, 0x8a], // i64.rotl; i64.rotr
      },
    ],
  });

  const rt32 = runProveWasm("wasm32", wasm, "f32_rt", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "x", kind: "int", sort: "u32" },
      { name: "k", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
  });
  assert.equal(rt32.status, 0, rt32.raw);
  assert.equal(rt32.json.verdict, "PROVED");

  const rot7 = runProveWasm("wasm32", wasm, "f32_rot7", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: {
          op: "bitor",
          a: { op: "shl", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 7 } },
          b: { op: "lshr", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 25 } },
        },
      },
    ],
  });
  assert.equal(rot7.status, 0, rot7.raw);
  assert.equal(rot7.json.verdict, "PROVED");

  // Negative: wrong rotation amount (8 vs 7) must be REFUTED
  const rotBad = runProveWasm("wasm32", wasm, "f32_rot7", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: {
          op: "bitor",
          a: { op: "shl", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 8 } },
          b: { op: "lshr", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 24 } },
        },
      },
    ],
  });
  assert.equal(rotBad.status, 1, rotBad.raw);
  assert.equal(rotBad.json.verdict, "REFUTED");

  const rt64 = runProveWasm("wasm32", wasm, "f64_rt", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "x", kind: "int", sort: "u64" },
      { name: "k", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
  });
  assert.equal(rt64.status, 0, rt64.raw);
  assert.equal(rt64.json.verdict, "PROVED");
});

// ---------------------------------------------------------------------------
// 2. i32.popcnt / i64.popcnt / i64.clz
// ---------------------------------------------------------------------------

test("i32.popcnt, i64.popcnt, and i64.clz prove exact identities and refute unsound bounds", { skip: !HAS_Z3 }, () => {
  const wasm = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "pop32_comp",
        params: [T_I32],
        results: [T_I32],
        // popcnt(x) + popcnt(x ^ -1) == 32
        body: [0x20, 0x00, 0x69, 0x20, 0x00, ...i32Const(-1), 0x73, 0x69, 0x6a],
      },
      {
        name: "pop32_raw",
        params: [T_I32],
        results: [T_I32],
        body: [0x20, 0x00, 0x69],
      },
      {
        name: "pop64_comp",
        params: [T_I64],
        results: [T_I64],
        // popcnt(x) + popcnt(x ^ -1) == 64
        body: [0x20, 0x00, 0x7b, 0x20, 0x00, ...i64Const(-1n), 0x85, 0x7b, 0x7c],
      },
      {
        name: "clz64",
        params: [T_I64],
        results: [T_I64],
        body: [0x20, 0x00, 0x79],
      },
    ],
  });

  const p32 = runProveWasm("wasm32", wasm, "pop32_comp", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 32 } }],
  });
  assert.equal(p32.status, 0, p32.raw);
  assert.equal(p32.json.verdict, "PROVED");

  // Negative: popcnt(x) < 32 is refuted by x = 0xffffffff
  const p32Bad = runProveWasm("wasm32", wasm, "pop32_raw", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "ult", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 32 } }],
  });
  assert.equal(p32Bad.status, 1, p32Bad.raw);
  assert.equal(p32Bad.json.verdict, "REFUTED");

  const p64 = runProveWasm("wasm32", wasm, "pop64_comp", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 64 } }],
  });
  assert.equal(p64.status, 0, p64.raw);
  assert.equal(p64.json.verdict, "PROVED");

  // i64.clz exact characterization: x == 0 => r == 64; x != 0 => (x >>> (63 - r)) == 1 && r < 64
  const c64 = runProveWasm("wasm32", wasm, "clz64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "ite",
        cond: { op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 0 } },
        then: { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 64 } },
        else: {
          op: "and",
          args: [
            { op: "ult", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 64 } },
            {
              op: "eq",
              a: {
                op: "lshr",
                a: { op: "param", name: "x" },
                b: { op: "sub", a: { op: "lit", sort: "u64", v: 63 }, b: { op: "result", name: "r" } },
              },
              b: { op: "lit", sort: "u64", v: 1 },
            },
          ],
        },
      },
    ],
  });
  assert.equal(c64.status, 0, c64.raw);
  assert.equal(c64.json.verdict, "PROVED");

  // Negative: claiming clz64(x) < 64 must be REFUTED by x = 0
  const c64Bad = runProveWasm("wasm32", wasm, "clz64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [{ op: "ult", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 64 } }],
  });
  assert.equal(c64Bad.status, 1, c64Bad.raw);
  assert.equal(c64Bad.json.verdict, "REFUTED");
});

// ---------------------------------------------------------------------------
// 3. i32/i64 div_s / rem_s (with INT_MIN / -1 trap vs rem_s non-trap!)
// ---------------------------------------------------------------------------

test("i32/i64 div_s and rem_s enforce exact Wasm trap conditions (INT_MIN/-1 traps on div_s, yields 0 on rem_s)", { skip: !HAS_Z3 }, () => {
  const wasm = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "divrem32_id",
        params: [T_I32, T_I32],
        results: [T_I32],
        // (a /_s b) * b + (a %_s b) == a
        body: [0x20, 0x00, 0x20, 0x01, 0x6d, 0x20, 0x01, 0x6c, 0x20, 0x00, 0x20, 0x01, 0x6f, 0x6a],
      },
      {
        name: "div32",
        params: [T_I32, T_I32],
        results: [T_I32],
        body: [0x20, 0x00, 0x20, 0x01, 0x6d],
      },
      {
        name: "rem32",
        params: [T_I32, T_I32],
        results: [T_I32],
        body: [0x20, 0x00, 0x20, 0x01, 0x6f],
      },
      {
        name: "divrem64_id",
        params: [T_I64, T_I64],
        results: [T_I64],
        // (a /_s b) * b + (a %_s b) == a
        body: [0x20, 0x00, 0x20, 0x01, 0x7f, 0x20, 0x01, 0x7e, 0x20, 0x00, 0x20, 0x01, 0x81, 0x7c],
      },
      {
        name: "div64",
        params: [T_I64, T_I64],
        results: [T_I64],
        body: [0x20, 0x00, 0x20, 0x01, 0x7f],
      },
      {
        name: "rem64",
        params: [T_I64, T_I64],
        results: [T_I64],
        body: [0x20, 0x00, 0x20, 0x01, 0x81],
      },
    ],
  });

  // Positive: fully guarded i32.div_s + i32.rem_s over all 2^32 dividends a with negative divisor b = -3
  const dr32Ok = runProveWasm("wasm32", wasm, "divrem32_id", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "b", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u32", v: 0xfffffffd } }, // b == -3
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "a" } }],
  });
  assert.equal(dr32Ok.status, 0, dr32Ok.raw);
  assert.equal(dr32Ok.json.verdict, "PROVED");

  // Negative: missing INT32_MIN / -1 guard MUST be REFUTED
  const dr32NoOvfGuard = runProveWasm("wasm32", wasm, "div32", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "b", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [{ op: "ne", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u32", v: 0 } }],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  });
  assert.equal(dr32NoOvfGuard.status, 1, dr32NoOvfGuard.raw);
  assert.equal(dr32NoOvfGuard.json.verdict, "REFUTED");

  // Positive: i32.rem_s(INT32_MIN, -1) does NOT trap and equals 0 per W3C Wasm 2.0 §4.3.2
  const rem32Min = runProveWasm("wasm32", wasm, "rem32", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "b", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u32", v: 0x80000000 } },
      { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u32", v: 0xffffffff } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
  });
  assert.equal(rem32Min.status, 0, rem32Min.raw);
  assert.equal(rem32Min.json.verdict, "PROVED");

  // Negative: unguarded i32.rem_s(a, b) with b possibly 0 MUST be REFUTED
  const rem32Zero = runProveWasm("wasm32", wasm, "rem32", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u32" },
      { name: "b", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  });
  assert.equal(rem32Zero.status, 1, rem32Zero.raw);
  assert.equal(rem32Zero.json.verdict, "REFUTED");

  // Positive: fully guarded i64.div_s + i64.rem_s over all 2^64 dividends a with negative divisor b = -2
  const dr64Ok = runProveWasm("wasm32", wasm, "divrem64_id", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [
      { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u64", v: "0xfffffffffffffffe" } }, // b == -2
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "a" } }],
  });
  assert.equal(dr64Ok.status, 0, dr64Ok.raw);
  assert.equal(dr64Ok.json.verdict, "PROVED");

  // Positive: exact non-power-of-2 signed truncation toward zero on i64 (-7 /_s 3 == -2, -7 %_s 3 == -1)
  const div64Neg = runProveWasm("wasm32", wasm, "div64", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [
      { op: "eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u64", v: "0xfffffffffffffff9" } }, // -7
      { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u64", v: 3 } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: "0xfffffffffffffffe" } }], // -2
  });
  assert.equal(div64Neg.status, 0, div64Neg.raw);
  assert.equal(div64Neg.json.verdict, "PROVED");

  // Negative: i64.div_s missing INT64_MIN / -1 guard MUST be REFUTED
  const dr64NoOvf = runProveWasm("wasm32", wasm, "div64", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [{ op: "ne", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u64", v: 0 } }],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  });
  assert.equal(dr64NoOvf.status, 1, dr64NoOvf.raw);
  assert.equal(dr64NoOvf.json.verdict, "REFUTED");

  // Positive: i64.rem_s(INT64_MIN, -1) does NOT trap and equals 0
  const rem64Min = runProveWasm("wasm32", wasm, "rem64", {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u64" }],
    requires: [
      { op: "eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u64", v: "0x8000000000000000" } },
      { op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u64", v: "0xffffffffffffffff" } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
  });
  assert.equal(rem64Min.status, 0, rem64Min.raw);
  assert.equal(rem64Min.json.verdict, "PROVED");
});

// ---------------------------------------------------------------------------
// 4. i32/i64 extend8_s / extend16_s / extend32_s
// ---------------------------------------------------------------------------

test("i32/i64 extend*_s ops prove exact sign-extension and refute zero-extension", { skip: !HAS_Z3 }, () => {
  const wasm = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      { name: "ext8_32", params: [T_I32], results: [T_I32], body: [0x20, 0x00, 0xc0] },
      { name: "ext16_32", params: [T_I32], results: [T_I32], body: [0x20, 0x00, 0xc1] },
      { name: "ext8_64", params: [T_I64], results: [T_I64], body: [0x20, 0x00, 0xc2] },
      { name: "ext16_64", params: [T_I64], results: [T_I64], body: [0x20, 0x00, 0xc3] },
      { name: "ext32_64", params: [T_I64], results: [T_I64], body: [0x20, 0x00, 0xc4] },
    ],
  });

  const e8_32 = runProveWasm("wasm32", wasm, "ext8_32", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "sext", target: "u32", x: { op: "trunc", target: "u8", x: { op: "param", name: "x" } } } }],
  });
  assert.equal(e8_32.status, 0, e8_32.raw);
  assert.equal(e8_32.json.verdict, "PROVED");

  // Negative: claiming extend8_s equals zero-extension must be REFUTED
  const e8_32Bad = runProveWasm("wasm32", wasm, "ext8_32", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "zext", target: "u32", x: { op: "trunc", target: "u8", x: { op: "param", name: "x" } } } }],
  });
  assert.equal(e8_32Bad.status, 1, e8_32Bad.raw);
  assert.equal(e8_32Bad.json.verdict, "REFUTED");

  // i32.extend16_s == (x << 16) >>_s 16
  const e16_32 = runProveWasm("wasm32", wasm, "ext16_32", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "ashr", a: { op: "shl", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 16 } }, b: { op: "lit", sort: "u32", v: 16 } },
      },
    ],
  });
  assert.equal(e16_32.status, 0, e16_32.raw);
  assert.equal(e16_32.json.verdict, "PROVED");

  // i64.extend8_s, i64.extend16_s, i64.extend32_s
  const e8_64 = runProveWasm("wasm32", wasm, "ext8_64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "sext", target: "u64", x: { op: "trunc", target: "u8", x: { op: "param", name: "x" } } } }],
  });
  assert.equal(e8_64.status, 0, e8_64.raw);
  assert.equal(e8_64.json.verdict, "PROVED");

  const e16_64 = runProveWasm("wasm32", wasm, "ext16_64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "ashr", a: { op: "shl", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 48 } }, b: { op: "lit", sort: "u64", v: 48 } },
      },
    ],
  });
  assert.equal(e16_64.status, 0, e16_64.raw);
  assert.equal(e16_64.json.verdict, "PROVED");

  const e32_64 = runProveWasm("wasm32", wasm, "ext32_64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "sext", target: "u64", x: { op: "trunc", target: "u32", x: { op: "param", name: "x" } } } }],
  });
  assert.equal(e32_64.status, 0, e32_64.raw);
  assert.equal(e32_64.json.verdict, "PROVED");
});

// ---------------------------------------------------------------------------
// 5. memory.copy (overlapping memmove semantics + OOB refutation, wasm32 & wasm64)
// ---------------------------------------------------------------------------

test("memory.copy proves exact overlapping memmove semantics and refutes OOB and forward-copy aliasing", { skip: !HAS_Z3 }, () => {
  // shift_right1(ptr: i32): memory.copy(ptr + 1, ptr, 4)
  const wasm32 = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "shift_right1",
        params: [T_I32],
        results: [],
        body: [
          0x20, 0x00, ...i32Const(1), 0x6a, // dst = ptr + 1
          0x20, 0x00,                       // src = ptr
          ...i32Const(4),                   // len = 4
          0xfc, ...uleb(10), 0x00, 0x00,    // memory.copy 0 0
        ],
      },
    ],
  });

  // Positive: overlapping dst = ptr + 1, src = ptr, len = 4 preserves pre-copy source bytes!
  const cpOk = runProveWasm("wasm32", wasm32, "shift_right1", {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 5 }],
    returns: [],
    requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65531 } }],
    ensures: [
      { op: "frame_outside", ptr: "p", off: { op: "lit", sort: "u64", v: 1 }, len: { op: "lit", sort: "u64", v: 4 } },
      {
        op: "forall_u64",
        var: "j",
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "lit", sort: "u64", v: 4 },
        body: {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "p", off: { op: "add", a: { op: "var", name: "j" }, b: { op: "lit", sort: "u64", v: 1 } } },
          b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } },
        },
      },
    ],
  });
  assert.equal(cpOk.status, 0, cpOk.raw);
  assert.equal(cpOk.json.verdict, "PROVED");

  // Negative 1: naive forward-copy bug assumption post[p + 2] == pre[p + 0] MUST be REFUTED
  const cpForwardBug = runProveWasm("wasm32", wasm32, "shift_right1", {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 5 }],
    returns: [],
    requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65531 } }],
    ensures: [
      {
        op: "eq",
        a: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: 2 } },
        b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
      },
    ],
  });
  assert.equal(cpForwardBug.status, 1, cpForwardBug.raw);
  assert.equal(cpForwardBug.json.verdict, "REFUTED");

  // Negative 2: OOB ptr = 65532 (dst = 65533, dst + 4 = 65537 > 65536) MUST be REFUTED
  const cpOob = runProveWasm("wasm32", wasm32, "shift_right1", {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 5 }],
    returns: [],
    requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65532 } }],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  });
  assert.equal(cpOob.status, 1, cpOob.raw);
  assert.equal(cpOob.json.verdict, "REFUTED");

  // Positive on wasm64: overlapping memory.copy
  const wasm64 = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "shift_right1_64",
        params: [T_I64],
        results: [],
        body: [
          0x20, 0x00, ...i64Const(1n), 0x7c, // dst = ptr + 1
          0x20, 0x00,                        // src = ptr
          ...i64Const(4n),                   // len = 4
          0xfc, ...uleb(10), 0x00, 0x00,     // memory.copy 0 0
        ],
      },
    ],
  });
  const cp64Ok = runProveWasm("wasm64", wasm64, "shift_right1_64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 5 }],
    returns: [],
    requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65531 } }],
    ensures: [
      { op: "frame_outside", ptr: "p", off: { op: "lit", sort: "u64", v: 1 }, len: { op: "lit", sort: "u64", v: 4 } },
      {
        op: "eq",
        a: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: 3 } },
        b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 2 } },
      },
    ],
  });
  assert.equal(cp64Ok.status, 0, cp64Ok.raw);
  assert.equal(cp64Ok.json.verdict, "PROVED");
});

// ---------------------------------------------------------------------------
// 6. br_table
// ---------------------------------------------------------------------------

test("br_table proves multi-way switch dispatch and refutes mutated target arm", { skip: !HAS_Z3 }, () => {
  // dispatch(k: i32) -> i32: 0 -> 10, 1 -> 20, 2 -> 30, default -> 99
  const makeDispatch = (arm1Val: number): Uint8Array =>
    buildWasm({
      memory: { min: 1, max: 1, exportName: "memory" },
      funcs: [
        {
          name: "dispatch",
          params: [T_I32],
          results: [T_I32],
          body: [
            0x02, 0x40, // block $b3 (default)
              0x02, 0x40, // block $b2
                0x02, 0x40, // block $b1
                  0x02, 0x40, // block $b0
                    0x20, 0x00, // local.get 0
                    0x0e, 0x03, 0x00, 0x01, 0x02, 0x03, // br_table 0 1 2 3
                  0x0b,
                  ...i32Const(10), 0x0f, // return 10
                0x0b,
                ...i32Const(arm1Val), 0x0f, // return 20 (or mutated 21)
              0x0b,
              ...i32Const(30), 0x0f, // return 30
            0x0b,
            ...i32Const(99), // return 99
          ],
        },
      ],
    });

  const spec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "k", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: {
          op: "ite",
          cond: { op: "eq", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u32", v: 0 } },
          then: { op: "lit", sort: "u32", v: 10 },
          else: {
            op: "ite",
            cond: { op: "eq", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u32", v: 1 } },
            then: { op: "lit", sort: "u32", v: 20 },
            else: {
              op: "ite",
              cond: { op: "eq", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u32", v: 2 } },
              then: { op: "lit", sort: "u32", v: 30 },
              else: { op: "lit", sort: "u32", v: 99 },
            },
          },
        },
      },
    ],
  };

  const ok = runProveWasm("wasm32", makeDispatch(20), "dispatch", spec);
  assert.equal(ok.status, 0, ok.raw);
  assert.equal(ok.json.verdict, "PROVED");

  const bad = runProveWasm("wasm32", makeDispatch(21), "dispatch", spec);
  assert.equal(bad.status, 1, bad.raw);
  assert.equal(bad.json.verdict, "REFUTED");
});

// ---------------------------------------------------------------------------
// 7. global.get (immutable constant exactness + mutable global soundness)
// ---------------------------------------------------------------------------

test("global.get folds immutable globals exactly, keeps mutable globals symbolic (refuting init assumptions), and keeps global.set unmodeled", { skip: !HAS_Z3 }, () => {
  // Immutable i32 global = 0x12345678
  const immWasm = buildWasmWithGlobals(
    [{ valType: T_I32, mutable: false, init: i32Const(0x12345678) }],
    [],
    [T_I32],
    [0x23, 0x00], // global.get 0
  );
  const immOk = runProveWasm("wasm32", immWasm, "f", {
    schema: "zerolang-spec-v1",
    params: [],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0x12345678 } }],
  });
  assert.equal(immOk.status, 0, immOk.raw);
  assert.equal(immOk.json.verdict, "PROVED");

  // Mutable i32 global initialized to 42:
  // 1) global.get 0 - global.get 0 == 0 proves (consistent within function)
  const mutSelfWasm = buildWasmWithGlobals(
    [{ valType: T_I32, mutable: true, init: i32Const(42) }],
    [],
    [T_I32],
    [0x23, 0x00, 0x23, 0x00, 0x6b], // global.get 0; global.get 0; i32.sub
  );
  const mutSelfOk = runProveWasm("wasm32", mutSelfWasm, "f", {
    schema: "zerolang-spec-v1",
    params: [],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
  });
  assert.equal(mutSelfOk.status, 0, mutSelfOk.raw);
  assert.equal(mutSelfOk.json.verdict, "PROVED");

  // 2) Negative soundness check: claiming mutable global.get 0 == 42 MUST be REFUTED!
  const mutReadWasm = buildWasmWithGlobals(
    [{ valType: T_I32, mutable: true, init: i32Const(42) }],
    [],
    [T_I32],
    [0x23, 0x00],
  );
  const mutBad = runProveWasm("wasm32", mutReadWasm, "f", {
    schema: "zerolang-spec-v1",
    params: [],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 42 } }],
  });
  assert.equal(mutBad.status, 1, mutBad.raw);
  assert.equal(mutBad.json.verdict, "REFUTED");

  // 3) Negative: global.set stays unmodeled fail-closed
  const mutSetWasm = buildWasmWithGlobals(
    [{ valType: T_I32, mutable: true, init: i32Const(42) }],
    [T_I32],
    [],
    [0x20, 0x00, 0x24, 0x00], // local.get 0; global.set 0
  );
  const sp = parseAndValidateSpec(
    JSON.stringify({ schema: "zerolang-spec-v1", params: [{ name: "x", kind: "int", sort: "u32" }], returns: [], requires: [], ensures: [{ op: "mem_unchanged_all" }] }),
    null,
  );
  assert.equal(sp.ok, true);
  if (sp.ok) {
    const setRes = emitWasm32ProofVcs(Array.from(mutSetWasm), "f", sp.spec, null);
    assert.equal(setRes.ok, false);
    if (!setRes.ok) assert.equal(setRes.code, "prove-unmodeled-insn");
  }
});

// ---------------------------------------------------------------------------
// 8. Relaxed-SIMD FP: relaxed_min, relaxed_max, relaxed_trunc_*
// ---------------------------------------------------------------------------

test("Relaxed-SIMD FP ops (relaxed_min/max and relaxed_trunc_*) prove parameter-independent cases and flag divergent NaN/zero/OOR inputs", { skip: !HAS_Z3 }, () => {
  // f32x4.relaxed_min(splat(a), splat(b)) -> lane0
  const rMinF32 = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f",
        params: [T_F32, T_F32],
        results: [T_F32],
        body: [0x20, 0x00, 0xfd, 0x13, 0x20, 0x01, 0xfd, 0x13, 0xfd, ...uleb(0x10d), 0xfd, 0x1f, 0x00],
      },
    ],
  });

  // Positive: strictly positive finite inputs -> no NaN, no opposite-signed zeros -> PROVED & independent!
  const rMinOk = runProveWasm(
    "wasm32",
    rMinF32,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
        { op: "fp_ge", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } }, // >= 1.0
        { op: "fp_ge", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } }, // >= 1.0
      ],
      ensures: [
        { op: "fp_le", a: { op: "result", name: "r" }, b: { op: "param", name: "a" } },
        { op: "fp_le", a: { op: "result", name: "r" }, b: { op: "param", name: "b" } },
      ],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rMinOk.status, 0, rMinOk.raw);
  assert.equal(rMinOk.json.verdict, "PROVED");
  assert.equal(rMinOk.json.relaxed_divergence?.status, "independent");

  // Negative 1: opposite-signed zeros (-0.0, +0.0) diverge across x86 vs ARM -> prove-relaxed-divergence!
  const rMinZeroDiv = runProveWasm(
    "wasm32",
    rMinF32,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x80000000" } }, // -0.0
        { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x00000000" } }, // +0.0
      ],
      ensures: [{ op: "fp_is_zero", x: { op: "result", name: "r" } }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rMinZeroDiv.status, 1, rMinZeroDiv.raw);
  assert.equal(rMinZeroDiv.json.code, "prove-relaxed-divergence");
  assert.equal(rMinZeroDiv.json.relaxed_divergence?.status, "divergent");

  // Negative 2: NaN + finite input (NaN, 1.0) diverges -> prove-relaxed-divergence!
  const rMinNanDiv = runProveWasm(
    "wasm32",
    rMinF32,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_is_nan", x: { op: "param", name: "a" } },
        { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } },
      ],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rMinNanDiv.status, 1, rMinNanDiv.raw);
  assert.equal(rMinNanDiv.json.code, "prove-relaxed-divergence");

  // Positive: f64x2.relaxed_max on finite positive inputs
  const rMaxF64 = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f",
        params: [T_F64, T_F64],
        results: [T_F64],
        body: [0x20, 0x00, 0xfd, 0x14, 0x20, 0x01, 0xfd, 0x14, 0xfd, ...uleb(0x110), 0xfd, 0x21, 0x00],
      },
    ],
  });
  const rMax64Ok = runProveWasm(
    "wasm32",
    rMaxF64,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
        { op: "fp_ge", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: "0x3ff0000000000000" } },
        { op: "fp_ge", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f64", v: "0x3ff0000000000000" } },
      ],
      ensures: [
        { op: "fp_ge", a: { op: "result", name: "r" }, b: { op: "param", name: "a" } },
        { op: "fp_ge", a: { op: "result", name: "r" }, b: { op: "param", name: "b" } },
      ],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rMax64Ok.status, 0, rMax64Ok.raw);
  assert.equal(rMax64Ok.json.verdict, "PROVED");
  assert.equal(rMax64Ok.json.relaxed_divergence?.status, "independent");

  // i32x4.relaxed_trunc_f32x4_s(splat(a)) -> lane0
  const rTruncF32S = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f",
        params: [T_F32],
        results: [T_I32],
        body: [0x20, 0x00, 0xfd, 0x13, 0xfd, ...uleb(0x101), 0xfd, 0x1b, 0x00],
      },
    ],
  });
  // Positive: in-range finite input [0.0, 100.0] -> PROVED & independent!
  const rTruncSOk = runProveWasm(
    "wasm32",
    rTruncF32S,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_ge", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x00000000" } },
        { op: "fp_le", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x42c80000" } }, // 100.0
      ],
      ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 100 } }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rTruncSOk.status, 0, rTruncSOk.raw);
  assert.equal(rTruncSOk.json.verdict, "PROVED");
  assert.equal(rTruncSOk.json.relaxed_divergence?.status, "independent");

  // Negative: out-of-range positive overflow (a = 2^31) diverges (0x7fffffff vs 0x80000000) -> prove-relaxed-divergence!
  const rTruncSDiv = runProveWasm(
    "wasm32",
    rTruncF32S,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x4f000000" } }], // 2^31
      ensures: [{ op: "lit", sort: "bool", v: true }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rTruncSDiv.status, 1, rTruncSDiv.raw);
  assert.equal(rTruncSDiv.json.code, "prove-relaxed-divergence");

  // i32x4.relaxed_trunc_f64x2_u_zero(splat(a)) -> lane0 + lane2 (verifies lane 2 is zero!)
  const rTruncF64U = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f",
        params: [T_F64],
        results: [T_I32],
        locals: [[1, T_V128]],
        body: [
          0x20, 0x00, 0xfd, 0x14,          // f64x2.splat(a)
          0xfd, ...uleb(0x104),            // i32x4.relaxed_trunc_f64x2_u_zero
          0x22, 0x01,                      // local.tee 1
          0xfd, 0x1b, 0x00,                // i32x4.extract_lane 0
          0x20, 0x01, 0xfd, 0x1b, 0x02,    // i32x4.extract_lane 2 (must be 0)
          0x6a,                            // i32.add
        ],
      },
    ],
  });
  const rTrunc64UOk = runProveWasm(
    "wasm32",
    rTruncF64U,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f64" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: "0x4045800000000000" } }, // 43.0
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 43 } }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rTrunc64UOk.status, 0, rTrunc64UOk.raw);
  assert.equal(rTrunc64UOk.json.verdict, "PROVED");
  assert.equal(rTrunc64UOk.json.relaxed_divergence?.status, "independent");

  // Negative: negative input (-5.0) to unsigned relaxed trunc diverges (0 vs 0xffffffff)
  const rTrunc64UDiv = runProveWasm(
    "wasm32",
    rTruncF64U,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f64" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: "0xc014000000000000" } }, // -5.0
      ],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(rTrunc64UDiv.status, 1, rTrunc64UDiv.raw);
  assert.equal(rTrunc64UDiv.json.code, "prove-relaxed-divergence");

  // Negative: under default --fp-model refuse, Relaxed-SIMD FP ops stay refused
  const sp = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f32" }, { name: "b", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(sp.ok, true);
  if (sp.ok) {
    const refRes = emitWasm32ProofVcs(Array.from(rMinF32), "f", sp.spec, null, false, {
      fpModel: "refuse",
      features: { relaxedSimd: true },
    });
    assert.equal(refRes.ok, false);
    if (!refRes.ok) assert.equal(refRes.code, "prove-unmodeled-insn");
  }

  // Security Review regression: opposite-ordered zero lanes a = [-0.0, +0.0, 1.0, 1.0],
  // b = [+0.0, -0.0, 2.0, 2.0]. Under a single site-level operand-order bit, both x86_order
  // ([+0.0, -0.0]) and pminmax ([-0.0, +0.0]) yield `lane0_bits ^ lane1_bits == 0x80000000`,
  // missing IEEE `fmin` (`[-0.0, -0.0]`, xor == 0). With independent per-lane choices:
  // (a) asserting `r == 0x80000000` MUST be REFUTED, and
  // (b) a weak spec MUST be flagged with `prove-relaxed-divergence`.
  const oppZeroF32 = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f",
        params: [T_F32, T_F32], // a0 = -0.0, b0 = +0.0
        results: [T_I32],
        locals: [[1, T_V128]], // local2 = result v128
        body: [
          // vecA = [a0, b0, 1.0, 1.0]
          0x43, 0x00, 0x00, 0x80, 0x3f, 0xfd, 0x13, // f32x4.splat(1.0)
          0x20, 0x00, 0xfd, 0x20, 0x00,             // f32x4.replace_lane 0 (a0)
          0x20, 0x01, 0xfd, 0x20, 0x01,             // f32x4.replace_lane 1 (b0)
          // vecB = [b0, a0, 2.0, 2.0]
          0x43, 0x00, 0x00, 0x00, 0x40, 0xfd, 0x13, // f32x4.splat(2.0)
          0x20, 0x01, 0xfd, 0x20, 0x00,             // f32x4.replace_lane 0 (b0)
          0x20, 0x00, 0xfd, 0x20, 0x01,             // f32x4.replace_lane 1 (a0)
          // r = f32x4.relaxed_min(vecA, vecB)
          0xfd, ...uleb(0x10d),
          0x22, 0x02,                               // local.tee 2
          0xfd, 0x1f, 0x00, 0xbc,                   // i32.reinterpret_f32(extract_lane 0)
          0x20, 0x02, 0xfd, 0x1f, 0x01, 0xbc,       // i32.reinterpret_f32(extract_lane 1)
          0x73,                                     // i32.xor
        ],
      },
    ],
  });
  const oppZeroRefuted = runProveWasm(
    "wasm32",
    oppZeroF32,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a0", kind: "float", sort: "f32" },
        { name: "b0", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a0" }, b: { op: "lit", sort: "f32", v: "0x80000000" } }, // -0.0
        { op: "fp_bit_eq", a: { op: "param", name: "b0" }, b: { op: "lit", sort: "f32", v: "0x00000000" } }, // +0.0
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0x80000000 } }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(oppZeroRefuted.status, 1, oppZeroRefuted.raw);
  assert.equal(oppZeroRefuted.json.verdict, "REFUTED");

  const oppZeroDiv = runProveWasm(
    "wasm32",
    oppZeroF32,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a0", kind: "float", sort: "f32" },
        { name: "b0", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a0" }, b: { op: "lit", sort: "f32", v: "0x80000000" } }, // -0.0
        { op: "fp_bit_eq", a: { op: "param", name: "b0" }, b: { op: "lit", sort: "f32", v: "0x00000000" } }, // +0.0
      ],
      ensures: [
        {
          op: "or",
          args: [
            { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } },
            { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0x80000000 } },
          ],
        },
      ],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(oppZeroDiv.status, 1, oppZeroDiv.raw);
  assert.equal(oppZeroDiv.json.code, "prove-relaxed-divergence");
  assert.equal(oppZeroDiv.json.relaxed_divergence?.status, "divergent");

  // Same opposite-ordered zero-lane regression for f64x2.relaxed_max: [-0.0, +0.0] vs [+0.0, -0.0]
  const oppZeroF64 = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f",
        params: [T_F64, T_F64],
        results: [T_I64],
        locals: [[1, T_V128]],
        body: [
          0x20, 0x00, 0xfd, 0x14, 0x20, 0x01, 0xfd, 0x22, 0x01, // [a0, b0]
          0x20, 0x01, 0xfd, 0x14, 0x20, 0x00, 0xfd, 0x22, 0x01, // [b0, a0]
          0xfd, ...uleb(0x110),                                 // f64x2.relaxed_max
          0x22, 0x02,
          0xfd, 0x21, 0x00, 0xbd,                               // i64.reinterpret_f64(lane 0)
          0x20, 0x02, 0xfd, 0x21, 0x01, 0xbd,                   // i64.reinterpret_f64(lane 1)
          0x85,                                                 // i64.xor
        ],
      },
    ],
  });
  const oppZeroF64Refuted = runProveWasm(
    "wasm32",
    oppZeroF64,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a0", kind: "float", sort: "f64" },
        { name: "b0", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a0" }, b: { op: "lit", sort: "f64", v: "0x8000000000000000" } }, // -0.0
        { op: "fp_bit_eq", a: { op: "param", name: "b0" }, b: { op: "lit", sort: "f64", v: "0x0000000000000000" } }, // +0.0
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: "0x8000000000000000" } }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(oppZeroF64Refuted.status, 1, oppZeroF64Refuted.raw);
  assert.equal(oppZeroF64Refuted.json.verdict, "REFUTED");

  // Opposite-ordered NaN lanes: a = [NaN, 1.0, 1.0, 1.0], b = [1.0, NaN, 2.0, 2.0]
  // ARM fminnm returns [1.0, 1.0] (neither NaN -> xor == 0), so asserting exactly one lane is NaN MUST be REFUTED!
  const oppNanF32 = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "f",
        params: [T_F32, T_F32], // a0 = NaN, b0 = 1.0
        results: [T_I32],
        locals: [[1, T_V128]],
        body: [
          0x43, 0x00, 0x00, 0x80, 0x3f, 0xfd, 0x13,
          0x20, 0x00, 0xfd, 0x20, 0x00,
          0x20, 0x01, 0xfd, 0x20, 0x01,
          0x43, 0x00, 0x00, 0x00, 0x40, 0xfd, 0x13,
          0x20, 0x01, 0xfd, 0x20, 0x00,
          0x20, 0x00, 0xfd, 0x20, 0x01,
          0xfd, ...uleb(0x10d),
          0x22, 0x02,
          // (lane0 != lane0) ^ (lane1 != lane1)
          0xfd, 0x1f, 0x00, 0x20, 0x02, 0xfd, 0x1f, 0x00, 0x5c,
          0x20, 0x02, 0xfd, 0x1f, 0x01, 0x20, 0x02, 0xfd, 0x1f, 0x01, 0x5c,
          0x73,
        ],
      },
    ],
  });
  const oppNanRefuted = runProveWasm(
    "wasm32",
    oppNanF32,
    "f",
    {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a0", kind: "float", sort: "f32" },
        { name: "b0", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "fp_is_nan", x: { op: "param", name: "a0" } },
        { op: "fp_bit_eq", a: { op: "param", name: "b0" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } },
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
    },
    null,
    ["--wasm-features", "relaxed-simd", "--fp-model", "ieee"],
  );
  assert.equal(oppNanRefuted.status, 1, oppNanRefuted.raw);
  assert.equal(oppNanRefuted.json.verdict, "REFUTED");
});

// ---------------------------------------------------------------------------
// 9. Wasm hint parity: forall_stride / unroll, vec_*, entry_reg, ret_exprs, 256 locals
// ---------------------------------------------------------------------------

test("Wasm hint parity: forall_stride/unroll, vec_* predicates, entry_reg, ret_exprs, and 64..255 locals prove live and fail closed on invalid refs", { skip: !HAS_Z3 }, () => {
  // 9a. 4-byte-strided loop checking all bytes in [p, p + n) are non-zero (n % 4 == 0) using forall_stride: 4
  const makeStridedScan = (skipByte3: boolean): Uint8Array =>
    buildWasm({
      memory: { min: 1, max: 1, exportName: "memory" },
      funcs: [
        {
          name: "all_nz4",
          params: [T_I32, T_I32], // local0 = p, local1 = n
          results: [T_I32],
          locals: [[1, T_I32]], // local2 = i = 0
          body: [
            0x02, 0x40, // block $done
              0x03, 0x40, // loop $lp (insn index 2)
                // if i >= n: break
                0x20, 0x02, 0x20, 0x01, 0x4f, 0x0d, 0x01, // local.get 2; local.get 1; i32.ge_u; br_if 1
                // check byte 0..3 at p + i
                0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00, 0x45, 0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
                0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x01, 0x45, 0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
                0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x02, 0x45, 0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
                ...(skipByte3
                  ? [0x01] // bug: skip checking byte +3!
                  : [0x20, 0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x03, 0x45, 0x04, 0x40, ...i32Const(0), 0x0f, 0x0b]),
                // i += 4
                0x20, 0x02, ...i32Const(4), 0x6a, 0x21, 0x02,
                0x0c, 0x00, // br 0 (loop)
              0x0b,
            0x0b,
            ...i32Const(1),
          ],
        },
      ],
    });

  const stridedSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "n" },
      { name: "n", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "ok", sort: "u32" }],
    requires: [
      { op: "ule", a: { op: "add", a: { op: "param", name: "p" }, b: { op: "zext", target: "u64", x: { op: "param", name: "n" } } }, b: { op: "lit", sort: "u64", v: 65536 } },
      { op: "eq", a: { op: "bitand", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u32", v: 3 } }, b: { op: "lit", sort: "u32", v: 0 } },
    ],
    ensures: [
      { op: "mem_unchanged_all" },
      {
        op: "or",
        args: [
          { op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "u32", v: 0 } },
          {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "zext", target: "u64", x: { op: "param", name: "n" } },
            body: { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 0 } },
          },
        ],
      },
    ],
  };

  const stridedHints = {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    forall_stride: 4,
    invariants: [
      {
        offset: 2,
        unroll: 4,
        expr: {
          op: "and",
          args: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "reg", name: "local0", sort: "u32" }, b: { op: "entry_reg", name: "local0", sort: "u32" } },
            { op: "eq", a: { op: "reg", name: "local1", sort: "u32" }, b: { op: "entry_reg", name: "local1", sort: "u32" } },
            { op: "ule", a: { op: "reg", name: "local2", sort: "u32" }, b: { op: "param", name: "n" } },
            { op: "eq", a: { op: "bitand", a: { op: "reg", name: "local2", sort: "u32" }, b: { op: "lit", sort: "u32", v: 3 } }, b: { op: "lit", sort: "u32", v: 0 } },
            {
              op: "forall_u64",
              var: "j",
              lo: { op: "lit", sort: "u64", v: 0 },
              hi: { op: "zext", target: "u64", x: { op: "reg", name: "local2", sort: "u32" } },
              body: { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 0 } },
            },
          ],
        },
        ranking: {
          op: "sub",
          a: { op: "zext", target: "u64", x: { op: "param", name: "n" } },
          b: { op: "zext", target: "u64", x: { op: "reg", name: "local2", sort: "u32" } },
        },
      },
    ],
  };

  const strideOk = runProveWasm("wasm32", makeStridedScan(false), "all_nz4", stridedSpec, stridedHints);
  assert.equal(strideOk.status, 0, strideOk.raw);
  assert.equal(strideOk.json.verdict, "PROVED");

  // Negative: skipping byte +3 MUST be REFUTED even with forall_stride/unroll!
  const strideBad = runProveWasm("wasm32", makeStridedScan(true), "all_nz4", stridedSpec, stridedHints);
  assert.equal(strideBad.status, 1, strideBad.raw);
  assert.equal(strideBad.json.verdict, "REFUTED");

  // 9b. vec_broadcast_eq / vec_eq / vec_lane / vec_lane_sum on v128 local + ret_exprs + entry_reg
  const vecHintWasm = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "vec_loop",
        params: [T_I32], // local0 = b (byte)
        results: [T_I32],
        locals: [
          [1, T_V128], // local1 = splat(b)
          [1, T_I32],  // local2 = i
        ],
        body: [
          // local1 = i8x16.splat(local0)
          0x20, 0x00, 0xfd, 0x0f, 0x21, 0x01,
          0x02, 0x40,
            0x03, 0x40, // loop (insn index 6)
              0x20, 0x02, ...i32Const(1), 0x4f, 0x0d, 0x01, // if i >= 1 break
              0x20, 0x02, ...i32Const(1), 0x6a, 0x21, 0x02,
              0x0c, 0x00,
            0x0b,
          0x0b,
          // return i8x16.extract_lane_u 3 (local1) + local0
          0x20, 0x01, 0xfd, 0x16, 0x03, 0x20, 0x00, 0x6a,
        ],
      },
    ],
  });

  const vecOk = runProveWasm(
    "wasm32",
    vecHintWasm,
    "vec_loop",
    {
      schema: "zerolang-spec-v1",
      params: [{ name: "b", kind: "int", sort: "u32" }],
      returns: [{ name: "diff", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u32", v: 0xff } }],
      ensures: [{ op: "eq", a: { op: "result", name: "diff" }, b: { op: "param", name: "b" } }],
    },
    {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      ret_exprs: {
        // diff = ret0 - entry_reg(local0) == (b + b) - b == b
        diff: { op: "sub", a: { op: "reg", name: "ret0", sort: "u32" }, b: { op: "entry_reg", name: "local0", sort: "u32" } },
      },
      invariants: [
        {
          offset: 5,
          expr: {
            op: "and",
            args: [
              { op: "eq", a: { op: "reg", name: "local0", sort: "u32" }, b: { op: "entry_reg", name: "local0", sort: "u32" } },
              { op: "ule", a: { op: "reg", name: "local2", sort: "u32" }, b: { op: "lit", sort: "u32", v: 1 } },
              { op: "vec_broadcast_eq", reg: "local1", value: { op: "trunc", target: "u8", x: { op: "param", name: "b" } } },
              { op: "eq", a: { op: "vec_lane", reg: "local1", lane_bits: 8, index: 3 }, b: { op: "trunc", target: "u8", x: { op: "param", name: "b" } } },
              {
                op: "eq",
                a: { op: "vec_lane_sum", reg: "local1", lane_bits: 8 },
                b: { op: "mul", a: { op: "zext", target: "u64", x: { op: "param", name: "b" } }, b: { op: "lit", sort: "u64", v: 16 } },
              },
            ],
          },
          ranking: {
            op: "sub",
            a: { op: "lit", sort: "u64", v: 1 },
            b: { op: "zext", target: "u64", x: { op: "reg", name: "local2", sort: "u32" } },
          },
        },
      ],
    },
  );
  assert.equal(vecOk.status, 0, vecOk.raw);
  assert.equal(vecOk.json.verdict, "PROVED");

  // 9c. Negative: vec_lane on scalar i32 local0 must fail closed (`prove-lower-error`)
  const scalarVecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "b", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(scalarVecSpec.ok, true);
  if (scalarVecSpec.ok) {
    const badVecHints = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        invariants: [
          {
            offset: 5,
            expr: { op: "vec_eq", reg: "local0", hex: "00000000000000000000000000000000" },
            ranking: { op: "lit", sort: "u64", v: 0 },
          },
        ],
      }),
      scalarVecSpec.spec,
    );
    assert.equal(badVecHints.ok, true, badVecHints.ok ? "" : badVecHints.message);
    if (badVecHints.ok) {
      const lowered = emitWasm32ProofVcs(Array.from(vecHintWasm), "vec_loop", scalarVecSpec.spec, badVecHints.hints);
      assert.equal(lowered.ok, false);
      if (!lowered.ok) assert.equal(lowered.code, "prove-lower-error");
    }

    // Negative: entry_reg referencing ret0 or local256 refused at parseProofHints
    const badEntryRet = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        invariants: [{ offset: 6, expr: { op: "eq", a: { op: "entry_reg", name: "ret0", sort: "u32" }, b: { op: "lit", sort: "u32", v: 0 } } }],
      }),
      scalarVecSpec.spec,
    );
    assert.equal(badEntryRet.ok, false);
    if (!badEntryRet.ok) assert.equal(badEntryRet.code, "hints-invalid");

    const badLocal256 = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        ret_bindings: { r: "local256" },
        invariants: [],
      }),
      scalarVecSpec.spec,
    );
    assert.equal(badLocal256.ok, false);
    if (!badLocal256.ok) assert.equal(badLocal256.code, "hints-invalid-reg");
  }

  // 9d. 256 locals parity: routine with 70 locals referencing local69 in ret_bindings & proof!
  const manyLocalsWasm = buildWasm({
    memory: { min: 1, max: 1, exportName: "memory" },
    funcs: [
      {
        name: "use_local69",
        params: [T_I32],
        results: [T_I32],
        locals: [[69, T_I32]], // local1..local69
        body: [0x20, 0x00, ...i32Const(5), 0x6a, 0x22, 69], // local69 = local0 + 5; return local69
      },
    ],
  });
  const manyOk = runProveWasm(
    "wasm32",
    manyLocalsWasm,
    "use_local69",
    {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 5 } } }],
    },
    {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      ret_bindings: { r: "local69" },
      invariants: [],
    },
  );
  assert.equal(manyOk.status, 0, manyOk.raw);
  assert.equal(manyOk.json.verdict, "PROVED");
});

// ---------------------------------------------------------------------------
// 10. wasm64 memPages * 65536 in exact U65 (above 4 GiB / 65536 pages)
// ---------------------------------------------------------------------------

test("wasm64 memPages * 65536 uses exact U65 arithmetic and proves >4 GiB memory64 accesses while refuting OOB", { skip: !HAS_Z3 }, () => {
  // Exact U65 unit checks (zero BigInt, zero IEEE-754 precision loss)
  assert.deepEqual(wasmMemPagesToBytesU65(0, 0), { lo: 0, hi: 0, bit64: 0 });
  assert.deepEqual(wasmMemPagesToBytesU65(1, 0), { lo: 65536, hi: 0, bit64: 0 });
  assert.deepEqual(wasmMemPagesToBytesU65(65536, 0), { lo: 0, hi: 1, bit64: 0 }); // 4 GiB
  assert.deepEqual(wasmMemPagesToBytesU65(65537, 0), { lo: 65536, hi: 1, bit64: 0 }); // 4 GiB + 64 KiB
  assert.deepEqual(wasmMemPagesToBytesU65(131072, 0), { lo: 0, hi: 2, bit64: 0 }); // 8 GiB
  assert.deepEqual(wasmMemPagesToBytesU65(0, 1), { lo: 0, hi: 0x00010000, bit64: 0 }); // 2^48 bytes
  assert.deepEqual(wasmMemPagesToBytesU65(0, 0x00010000), { lo: 0, hi: 0, bit64: 1 }); // 2^64 bytes (max W3C Memory64)
  assert.equal(wasmMemPagesToBytesU65(1, 0x00010000), null); // > 2^48 pages refused fail-closed!
  assert.equal(wasmMemPagesToBytesU65(0, 0x00010001), null);

  // Live Z3 proof on an 8 GiB (131072 pages) wasm64 module!
  const wasm64_8g = buildWasm({
    memory: { min: 131072, max: 131072, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "load_u8_64",
        params: [T_I64],
        results: [T_I32],
        body: [0x20, 0x00, 0x2d, 0x00, 0x00], // i32.load8_u align=0 offset=0
      },
    ],
  });

  // Positive: addr = 0x1_0000_0000 (4 GiB) is strictly in-bounds of 8 GiB!
  const ok8g = runProveWasm("wasm64", wasm64_8g, "load_u8_64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1 }],
    returns: [{ name: "v", sort: "u32" }],
    requires: [{ op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "0x100000000" } }],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "v" }, b: { op: "zext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } } } },
    ],
  });
  assert.equal(ok8g.status, 0, ok8g.raw);
  assert.equal(ok8g.json.verdict, "PROVED");

  // Negative: addr = 0x2_0000_0000 (8 GiB, OOB by 1 byte!) MUST be REFUTED by Z3!
  const oob8g = runProveWasm("wasm64", wasm64_8g, "load_u8_64", {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1 }],
    returns: [{ name: "v", sort: "u32" }],
    requires: [{ op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "0x200000000" } }],
    ensures: [{ op: "mem_unchanged_all" }],
  });
  assert.equal(oob8g.status, 1, oob8g.raw);
  assert.equal(oob8g.json.verdict, "REFUTED");
});
