/**
 * Tests for `zero --experimental=prove prove --target wasm32`:
 *   - Verified recursive `--callee <func>:<spec>[:<hints>]` summaries (pure & stateful)
 *   - Assumed opaque `--callee assume:<func>:<spec>[:<hints>]` summaries recorded in `assumed_callees`
 *   - Fail-closed checks: missing `--callee`, refuted callee, violated callee precondition, self-call, `--callee-tail`
 *   - Hash-consed `load` lowering (`wload_*`) and per-VC term budgets on multi-exit functions
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  computeProofReceiptSeal,
  resolveSolver,
  validateProveReportV2,
  type ProofSealPayload,
} from "../../src/experimental/prove/index.ts";
import type { WasmCalleeSummaryHint } from "../../src/experimental/prove/hints.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { runCli } from "../harness.ts";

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
  const out: number[] = [s.length];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function bodyOf(raw: readonly number[]): number[] {
  return [...uleb(raw.length), ...raw];
}

function writeJson(dir: string, name: string, obj: unknown): string {
  const p = join(dir, name);
  writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", "utf8");
  return p;
}

/**
 * Module with 4 functions and 1 page of memory:
 *   func 0 ("add1"):       (i32) -> i32  => x + 1
 *   func 1 ("caller_add"): (i32) -> i32  => if (x < 100) add1(x) + 1 else 0
 *   func 2 ("bad_caller"): (i32) -> i32  => add1(x) (no guard on x!)
 *   func 3 ("write_b"):    (i32, i32) -> i32 => mem[ptr] = val; return val & 0xff
 *   func 4 ("call_write"): (i32, i32) -> i32 => drop(write_b(ptr, val)); return mem[ptr]
 *   func 5 ("opaque_f32"): (i32) -> i32  => uses unmodeled f32.const + i32.reinterpret_f32
 *   func 6 ("fast_wrap"):  (i32) -> i32  => if (x <= 10) return x * 2; else return opaque_f32(x)
 */
function buildCalleeTestModule(): Uint8Array {
  const types = [
    2,
    ...funcType([0x7f], [0x7f]), // type 0: (i32) -> i32
    ...funcType([0x7f, 0x7f], [0x7f]), // type 1: (i32, i32) -> i32
  ];
  const funcs = [7, 0, 0, 0, 1, 1, 0, 0];
  const mem = [1, 0x01, 1, 1];
  const exportsPayload = [
    8,
    ...strBytes("memory"), 0x02, 0x00,
    ...strBytes("add1"), 0x00, 0x00,
    ...strBytes("caller_add"), 0x00, 0x01,
    ...strBytes("bad_caller"), 0x00, 0x02,
    ...strBytes("write_b"), 0x00, 0x03,
    ...strBytes("call_write"), 0x00, 0x04,
    ...strBytes("opaque_f32"), 0x00, 0x05,
    ...strBytes("fast_wrap"), 0x00, 0x06,
  ];
  // func 0: local.get 0; i32.const 1; i32.add; end
  const f0 = [0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b];
  // func 1: if (local0 <u 100) return call 0 (local0) + 1; return 0
  const f1 = [
    0x00,
    0x20, 0x00, 0x41, 0xe4, 0x00, 0x49, // local.get 0; i32.const 100; i32.lt_u
    0x04, 0x40,
    0x20, 0x00, 0x10, 0x00, 0x41, 0x01, 0x6a, 0x0f, // return add1(x) + 1
    0x0b,
    0x41, 0x00,
    0x0b,
  ];
  // func 2: call 0 (local0) unconditionally
  const f2 = [0x00, 0x20, 0x00, 0x10, 0x00, 0x0b];
  // func 3: mem[local0] = local1 (store8); return local1 & 0xff
  const f3 = [
    0x00,
    0x20, 0x00, 0x20, 0x01, 0x3a, 0x00, 0x00,
    0x20, 0x01, 0x41, 0xff, 0x01, 0x71,
    0x0b,
  ];
  // func 4: drop(call 3(local0, local1)); return i32.load8_u(local0)
  const f4 = [
    0x00,
    0x20, 0x00, 0x20, 0x01, 0x10, 0x03, 0x1a,
    0x20, 0x00, 0x2d, 0x00, 0x00,
    0x0b,
  ];
  // func 5: f32.const 0.0; i32.reinterpret_f32 (unmodeled by smt-wasm32)
  const f5 = [0x00, 0x43, 0x00, 0x00, 0x00, 0x00, 0xbc, 0x0b];
  // func 6: if (x <=u 10) return x + x; else return call 5(x)
  const f6 = [
    0x00,
    0x20, 0x00, 0x41, 0x0a, 0x4d, // local.get 0; i32.const 10; i32.le_u
    0x04, 0x40,
    0x20, 0x00, 0x20, 0x00, 0x6a, 0x0f,
    0x0b,
    0x20, 0x00, 0x10, 0x05,
    0x0b,
  ];

  const code = [7, ...bodyOf(f0), ...bodyOf(f1), ...bodyOf(f2), ...bodyOf(f3), ...bodyOf(f4), ...bodyOf(f5), ...bodyOf(f6)];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...sec(3, funcs),
    ...sec(5, mem),
    ...sec(7, exportsPayload),
    ...sec(10, code),
  ]);
}

/**
 * 8-exit function exercising multiple `load_u64` requires + ensures so per-VC term budgets
 * and hash-consed `wload_*` lowering are stressed end-to-end.
 */
function buildMultiExitLoadModule(): Uint8Array {
  const types = [1, ...funcType([0x7f], [0x7f])];
  const funcs = [1, 0];
  const mem = [1, 0x01, 1, 1];
  const exportsPayload = [
    2,
    ...strBytes("memory"), 0x02, 0x00,
    ...strBytes("multi_exit"), 0x00, 0x00,
  ];
  // 8 branches on x == 0..6 plus default: on default writes (mem64[0x100] | 1) to mem64[0x108] and returns 0, else returns 1
  const body: number[] = [0x00, 0x02, 0x40];
  for (let c = 0; c < 7; c++) {
    body.push(0x20, 0x00, 0x41, c, 0x46, 0x0d, 0x00); // local.get 0; i32.const c; i32.eq; br_if 0
  }
  // commit path: mem64[0x108] = mem64[0x100] | 1; return 0
  body.push(
    0x41, 0x88, 0x02, // i32.const 0x108 (264)
    0x41, 0x80, 0x02, // i32.const 0x100 (256)
    0x29, 0x03, 0x00, // i64.load
    0x42, 0x01, // i64.const 1
    0x84, // i64.or
    0x37, 0x03, 0x00, // i64.store
    0x41, 0x00, 0x0f, // return 0
    0x0b, // end block
    0x41, 0x01, // return 1
    0x0b, // end func
  );
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...sec(3, funcs),
    ...sec(5, mem),
    ...sec(7, exportsPayload),
    ...sec(10, [1, ...bodyOf(body)]),
  ]);
}

test("wasm32 prove --callee: verified pure/stateful callees, assumed fallback, and fail-closed checks", () => {
  const solverCheck = resolveSolver("z3");
  if (!solverCheck.ok) return;

  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-callee-"));
  try {
    const wasmPath = join(dir, "callees.wasm");
    writeFileSync(wasmPath, buildCalleeTestModule());

    const add1Spec = writeJson(dir, "add1.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ult", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 100 } }],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 1 } } },
      ],
    });
    const add1WrongSpec = writeJson(dir, "add1-wrong.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ult", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 100 } }],
      ensures: [
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 2 } } },
      ],
    });
    const callerAddSpec = writeJson(dir, "caller_add.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "ite",
          cond: { op: "ult", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 100 } },
          then: { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 2 } } },
          else: { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } },
        },
      ],
    });

    // 1. Positive: verified recursive pure callee `add1`
    const okPure = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "caller_add",
      "--spec", callerAddSpec,
      "--callee", `add1:${add1Spec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okPure.status, 0, okPure.stdout + okPure.stderr);
    const jPure = JSON.parse(okPure.stdout) as {
      ok: boolean;
      verdict: string;
      assumed_callees?: unknown;
      solved_queries: { callee_target: string | null }[];
    };
    assert.equal(jPure.ok, true);
    assert.equal(jPure.verdict, "PROVED");
    assert.equal(jPure.assumed_callees, undefined);
    assert.equal(jPure.solved_queries.some((q) => q.callee_target === "func:0"), true);

    // 1b. Same verified pure callee under `--fp-model ieee`: the direct `call` must still
    // reach callee-summary dispatch (and not be rejected before it as an unmodeled FP
    // instruction). Regression for the ieee FP block short-circuiting non-FP opcodes.
    const okPureIeee = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "caller_add",
      "--spec", callerAddSpec,
      "--callee", `add1:${add1Spec}`,
      "--fp-model", "ieee",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okPureIeee.status, 0, okPureIeee.stdout + okPureIeee.stderr);
    const jPureIeee = JSON.parse(okPureIeee.stdout) as { ok: boolean; verdict: string };
    assert.equal(jPureIeee.ok, true);
    assert.equal(jPureIeee.verdict, "PROVED");

    // 2. Negative: missing --callee fails closed with UNMODELED
    const noCallee = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "caller_add",
      "--spec", callerAddSpec,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(noCallee.status, 1);
    const jNoCallee = JSON.parse(noCallee.stdout) as { ok: boolean; verdict: string; code: string };
    assert.equal(jNoCallee.ok, false);
    assert.equal(jNoCallee.verdict, "UNMODELED");
    assert.equal(jNoCallee.code, "prove-unmodeled-insn");

    // 3. Negative: false callee spec fails closed with prove-unverified-callee
    const badCallee = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "caller_add",
      "--spec", callerAddSpec,
      "--callee", `add1:${add1WrongSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(badCallee.status, 1);
    const jBadCallee = JSON.parse(badCallee.stdout) as { ok: boolean; code: string };
    assert.equal(jBadCallee.ok, false);
    assert.equal(jBadCallee.code, "prove-unverified-callee");

    // 4. Negative: caller violating callee `requires` (bad_caller does not guard x < 100) -> REFUTED
    const badCallerSpec = writeJson(dir, "bad_caller.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    });
    const violatedReq = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "bad_caller",
      "--spec", badCallerSpec,
      "--callee", `add1:${add1Spec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(violatedReq.status, 1);
    const jViolated = JSON.parse(violatedReq.stdout) as { ok: boolean; verdict: string };
    assert.equal(jViolated.ok, false);
    assert.equal(jViolated.verdict, "REFUTED");

    // 5. Positive: verified stateful callee `write_b` mutating linear memory
    const writeBSpec = writeJson(dir, "write_b.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "ptr", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "val", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "ptr" }, b: { op: "lit", sort: "u64", v: 4096 } }],
      ensures: [
        {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "ptr", off: { op: "lit", sort: "u64", v: 0 } },
          b: { op: "trunc", target: "u8", x: { op: "param", name: "val" } },
        },
      ],
    });
    const callWriteSpec = writeJson(dir, "call_write.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "ptr", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "val", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "ptr" }, b: { op: "lit", sort: "u64", v: 4096 } }],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: { op: "bitand", a: { op: "param", name: "val" }, b: { op: "lit", sort: "u32", v: 255 } },
        },
      ],
    });
    const okStateful = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "call_write",
      "--spec", callWriteSpec,
      "--callee", `write_b:${writeBSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okStateful.status, 0, okStateful.stdout + okStateful.stderr);
    assert.equal((JSON.parse(okStateful.stdout) as { verdict: string }).verdict, "PROVED");

    // 6. Positive: assumed opaque fallback callee (`assume:5:...`) recorded in `assumed_callees`
    const opaqueSpec = writeJson(dir, "opaque.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ugt", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 10 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } } }],
    });
    const fastWrapSpec = writeJson(dir, "fast_wrap.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } } }],
    });
    const okAssume = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "fast_wrap",
      "--spec", fastWrapSpec,
      "--callee", `assume:5:${opaqueSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(okAssume.status, 0, okAssume.stdout + okAssume.stderr);
    const jAssume = JSON.parse(okAssume.stdout) as {
      ok: boolean;
      verdict: string;
      assumed_callees?: { func_index: number; spec_sha256: string; hints_sha256: string | null }[];
    };
    assert.equal(jAssume.ok, true);
    assert.equal(jAssume.verdict, "CONDITIONAL_PROVED");
    assert.equal(jAssume.assumed_callees?.length, 1);
    assert.equal(jAssume.assumed_callees?.[0]?.func_index, 5);

    // 7. Negative: self-recursion and --callee-tail rejected
    const selfCall = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "add1",
      "--spec", add1Spec,
      "--callee", `add1:${add1Spec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(selfCall.status, 1);
    assert.equal((JSON.parse(selfCall.stdout) as { code: string }).code, "prove-unverified-callee");

    const tailErr = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "caller_add",
      "--spec", callerAddSpec,
      "--callee-tail", `add1:${add1Spec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(tailErr.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm32 prove: hash-consed load_u64 lowering and per-VC term budgets on 8-exit function", () => {
  const solverCheck = resolveSolver("z3");
  if (!solverCheck.ok) return;

  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-load-budget-"));
  try {
    const wasmPath = join(dir, "multi_exit.wasm");
    writeFileSync(wasmPath, buildMultiExitLoadModule());

    const specPath = writeJson(dir, "multi_exit.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "x", kind: "int", sort: "u32" },
        { name: "src", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 },
        { name: "dst", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8 },
      ],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [],
      ensures: [
        {
          op: "ite",
          cond: { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 1 } },
          then: { op: "mem_unchanged_all" },
          else: {
            op: "and",
            args: [
              { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
              {
                op: "eq",
                a: { op: "load_u64", mem: "post", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 } },
                b: {
                  op: "bitor",
                  a: { op: "load_u64", mem: "pre", ptr: "src", off: { op: "lit", sort: "u64", v: 0 } },
                  b: { op: "lit", sort: "u64", v: 1 },
                },
              },
            ],
          },
        },
      ],
    });
    const hintsPath = writeJson(dir, "multi_exit.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { x: "local0", src: "0x100", dst: "0x108" },
      ret_bindings: { rc: "ret0" },
      invariants: [],
    });

    const res = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "multi_exit",
      "--spec", specPath,
      "--hints", hintsPath,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: { status: string }[] };
    assert.equal(j.ok, true);
    assert.equal(j.verdict, "PROVED");
    assert.equal(j.vcs.length, 9); // 1 non_vacuity + 8 exit VCs
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regressions: sealed assumed_callees, callee ret local isolation, pre-before-post, transitive assumes", () => {
  const solverCheck = resolveSolver("z3");
  if (!solverCheck.ok) return;

  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-callee-sec-"));
  try {
    // Module with:
    //   func 0 ("leaf_opaque"): (i32) -> i32  => unmodeled f32 op
    //   func 1 ("mid_wrap"):    (i32) -> i32  => if (x > 10) call 0(x) else x + x
    //   func 2 ("top_caller"):  (i32) -> i32  => call 1(x)
    //   func 3 ("bad_pre_call"):(i32) -> i32  => call 0(x) (violates leaf requires x == 42!)
    //   func 4 ("id_fn"):       (i32) -> i32  => local.get 0
    //   func 5 ("ret_local_caller"): (i32, i32) -> i32 => drop(call 4(local0)); return local1
    const types = [
      2,
      ...funcType([0x7f], [0x7f]), // type 0: (i32) -> i32
      ...funcType([0x7f, 0x7f], [0x7f]), // type 1: (i32, i32) -> i32
    ];
    const funcs = [6, 0, 0, 0, 0, 0, 1];
    const mem = [1, 0x01, 1, 1];
    const exps = [
      7,
      ...strBytes("memory"), 0x02, 0x00,
      ...strBytes("leaf_opaque"), 0x00, 0x00,
      ...strBytes("mid_wrap"), 0x00, 0x01,
      ...strBytes("top_caller"), 0x00, 0x02,
      ...strBytes("bad_pre_call"), 0x00, 0x03,
      ...strBytes("id_fn"), 0x00, 0x04,
      ...strBytes("ret_local_caller"), 0x00, 0x05,
    ];
    const f0 = [0x00, 0x43, 0x00, 0x00, 0x00, 0x00, 0xbc, 0x0b];
    const f1 = [
      0x00,
      0x20, 0x00, 0x41, 0x0a, 0x4d, // x <=u 10
      0x04, 0x40,
      0x20, 0x00, 0x20, 0x00, 0x6a, 0x0f,
      0x0b,
      0x20, 0x00, 0x10, 0x00,
      0x0b,
    ];
    const f2 = [0x00, 0x20, 0x00, 0x10, 0x01, 0x0b];
    const f3 = [0x00, 0x20, 0x00, 0x10, 0x00, 0x0b];
    const f4 = [0x00, 0x20, 0x00, 0x0b];
    const f5 = [0x00, 0x20, 0x00, 0x10, 0x04, 0x1a, 0x20, 0x01, 0x0b];
    const wasmPath = join(dir, "sec.wasm");
    writeFileSync(
      wasmPath,
      Uint8Array.from([
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        ...sec(1, types),
        ...sec(3, funcs),
        ...sec(5, mem),
        ...sec(7, exps),
        ...sec(10, [6, ...bodyOf(f0), ...bodyOf(f1), ...bodyOf(f2), ...bodyOf(f3), ...bodyOf(f4), ...bodyOf(f5)]),
      ]),
    );

    // Finding 5: assumed callee has contradictory postcondition (0 == 1) and precondition (x == 42).
    // Calling it with unconstrained x MUST be REFUTED (precondition proved BEFORE assuming postcondition).
    const contraLeafSpec = writeJson(dir, "contra_leaf.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 42 } }],
      ensures: [{ op: "eq", a: { op: "lit", sort: "u32", v: 0 }, b: { op: "lit", sort: "u32", v: 1 } }],
    });
    const badPreCallerSpec = writeJson(dir, "bad_pre_caller.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    });
    const rPre = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "bad_pre_call",
      "--spec", badPreCallerSpec,
      "--callee", `assume:0:${contraLeafSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rPre.status, 1, "caller violating callee requires must be REFUTED even if callee ensures is contradictory");
    assert.equal((JSON.parse(rPre.stdout) as { verdict: string }).verdict, "REFUTED");

    // Finding 4: callee ret_binding referencing `local0` instead of `ret0` must be refused
    const idSpec = writeJson(dir, "id.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
    });
    const badRetHints = writeJson(dir, "bad_ret.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { x: "local0" },
      ret_bindings: { r: "local0" },
      invariants: [],
    });
    const callerLocalSpec = writeJson(dir, "ret_local_caller.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u32" },
        { name: "b", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "b" } }],
    });
    const rRetLocal = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "ret_local_caller",
      "--spec", callerLocalSpec,
      "--callee", `id_fn:${idSpec}:${badRetHints}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rRetLocal.status, 1, "callee ret_binding referencing a local must be refused");

    // Finding 6 + Finding 3: transitive assumed leaf under verified wrapper MUST appear in assumed_callees,
    // emit verdict CONDITIONAL_PROVED, be rejected by verify-receipt without --allow-conditional,
    // pass verify-receipt WITH --allow-conditional, and fail seal verification if assumed_callees is stripped!
    const leafSpec = writeJson(dir, "leaf.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ugt", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 10 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } } }],
    });
    const wrapSpec = writeJson(dir, "wrap.spec.json", {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } } }],
    });
    const rTrans = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "top_caller",
      "--spec", wrapSpec,
      "--callee", `mid_wrap:${wrapSpec}|assume:0:${leafSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rTrans.status, 0, rTrans.stdout + rTrans.stderr);
    const jTrans = JSON.parse(rTrans.stdout) as {
      ok: boolean;
      verdict: string;
      seal: string | null;
      assumed_callees?: { func_index: number; spec_sha256: string; hints_sha256: string | null }[];
    };
    assert.equal(jTrans.ok, true);
    assert.equal(jTrans.verdict, "CONDITIONAL_PROVED");
    assert.equal(jTrans.assumed_callees?.length, 1, "nested assumed callee must be tracked transitively");
    assert.equal(jTrans.assumed_callees?.[0]?.func_index, 0);

    // Seal + schema + verify-receipt checks for Finding 3 (run unconditionally using a temp key if unsealed)
    const v2Check = validateProveReportV2(rTrans.stdout);
    assert.equal(v2Check.ok, true, `receipt must pass validateProveReportV2: ${v2Check.ok ? "" : v2Check.message}`);

    const receiptObj = JSON.parse(rTrans.stdout) as Record<string, unknown>;
    const extraKeyArgs: string[] = [];
    if (jTrans.seal === null) {
      const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
      const keyPath = join(dir, "eval.key");
      writeFileSync(keyPath, testKey + "\n", "utf8");
      const sealPayload: ProofSealPayload = {
        schema: receiptObj.schema as string,
        lowering: receiptObj.lowering as string,
        ir_schema: receiptObj.ir_schema as string | null,
        ok: receiptObj.ok as boolean,
        verdict: receiptObj.verdict as string,
        target: receiptObj.target as string,
        proof_mode: receiptObj.proof_mode as string,
        profile: receiptObj.profile as string,
        code_sha256: receiptObj.code_sha256 as string,
        rodata_sha256: receiptObj.rodata_sha256 as string | null,
        contract_sha256: receiptObj.contract_sha256 as string | null,
        spec_sha256: receiptObj.spec_sha256 as string,
        hints_sha256: receiptObj.hints_sha256 as string | null,
        bindings_sha256: (receiptObj.bindings_sha256 as string | null) ?? null,
        vc_set_sha256: receiptObj.vc_set_sha256 as string,
        solved_query_set_sha256: receiptObj.solved_query_set_sha256 as string | null,
        solver: receiptObj.solver as string,
        solver_version: receiptObj.solver_version as string | null,
        solver_mode: receiptObj.solver_mode as string,
        solver_binary_sha256: receiptObj.solver_binary_sha256 as string | null,
        solver_trusted: receiptObj.solver_trusted as boolean,
        rlimit: receiptObj.rlimit as number | null,
        side_channel: receiptObj.side_channel as ProofSealPayload["side_channel"],
        subject: receiptObj.subject as ProofSealPayload["subject"],
        path_coverage: receiptObj.path_coverage as ProofSealPayload["path_coverage"],
        threads: null,
        assumed_callees: jTrans.assumed_callees ?? null,
      };
      receiptObj.seal = computeProofReceiptSeal(sealPayload, testKey);
      extraKeyArgs.push("--key", keyPath);
    }

    const receiptPath = join(dir, "cond.receipt.json");
    writeFileSync(receiptPath, JSON.stringify(receiptObj, null, 2) + "\n", "utf8");

    // Default verify-receipt refuses conditional assumed-callee receipt
    const vrRefused = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", receiptPath,
      "--wasm", wasmPath,
      "--spec", wrapSpec,
      ...extraKeyArgs,
    ]);
    assert.equal(vrRefused.status, 1, "verify-receipt without --allow-conditional must refuse assumed-callee receipt");
    assert.equal((JSON.parse(vrRefused.stdout) as { code: string }).code, "verify-receipt-conditional-refused");

    // verify-receipt --allow-conditional accepts unmodified sealed receipt
    const vrOk = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", receiptPath,
      "--wasm", wasmPath,
      "--spec", wrapSpec,
      "--allow-conditional",
      ...extraKeyArgs,
    ]);
    assert.equal(vrOk.status, 0, vrOk.stdout + vrOk.stderr);

    // Stripping assumed_callees and changing verdict to PROVED must break the HMAC seal
    const tampered = { ...receiptObj };
    delete tampered.assumed_callees;
    tampered.verdict = "PROVED";
    const tamperedPath = join(dir, "tampered.receipt.json");
    writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2) + "\n", "utf8");
    const vrTampered = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", tamperedPath,
      "--wasm", wasmPath,
      "--spec", wrapSpec,
      ...extraKeyArgs,
    ]);
    assert.equal(vrTampered.status, 1, "stripping assumed_callees must fail seal verification");
    assert.equal((JSON.parse(vrTampered.stdout) as { code: string }).code, "verify-receipt-bad-seal");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("review regressions: caller+callee span_param and loop+postcondition repeated load_u64 avoid SMT redeclaration", () => {
  const solverCheck = resolveSolver("z3");
  if (!solverCheck.ok) return;

  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-smt-disjoint-"));
  try {
    // 1. Caller + callee both using `span_param`: must not redeclare `wspan_0`
    //   func 0 ("read_first"): (ptr, len) -> i32 => i32.load8_u(ptr)
    //   func 1 ("call_first"): (ptr, len) -> i32 => call 0(ptr, len)
    const types = [1, ...funcType([0x7f, 0x7f], [0x7f])];
    const funcs = [2, 0, 0];
    const mem = [1, 0x01, 1, 1];
    const exps = [
      3,
      ...strBytes("memory"), 0x02, 0x00,
      ...strBytes("read_first"), 0x00, 0x00,
      ...strBytes("call_first"), 0x00, 0x01,
    ];
    const f0 = [0x00, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b];
    const f1 = [0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0b];
    const spanWasm = join(dir, "span_call.wasm");
    writeFileSync(
      spanWasm,
      Uint8Array.from([
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        ...sec(1, types),
        ...sec(3, funcs),
        ...sec(5, mem),
        ...sec(7, exps),
        ...sec(10, [2, ...bodyOf(f0), ...bodyOf(f1)]),
      ]),
    );
    const spanSpec = writeJson(dir, "span.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: 1 } },
        { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: 1024 } },
        { op: "ule", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 4096 } },
      ],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: { op: "zext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "buf", off: { op: "lit", sort: "u64", v: 0 } } },
        },
      ],
    });
    const rSpan = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", spanWasm,
      "--func", "call_first",
      "--spec", spanSpec,
      "--callee", `read_first:${spanSpec}`,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rSpan.status, 0, rSpan.stdout + rSpan.stderr);
    assert.equal((JSON.parse(rSpan.stdout) as { verdict: string }).verdict, "PROVED");

    // 2. Loop invariant + postcondition both referencing repeated `load_u64` (triggers `wload_0` in both lpDecls & vcDecls)
    //   func 0 ("spin_eq"): (ptr, n) -> i32 => while (n > 0) n--; return 0
    const loopBody = [
      0x00,
      0x03, 0x40, // loop (insn 0, offset 0)
      0x20, 0x01, 0x45, // local.get 1; i32.eqz
      0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if return 0 end
      0x20, 0x01, 0x41, 0x01, 0x6b, 0x21, 0x01, // local1 = local1 - 1
      0x0c, 0x00, // br 0
      0x0b, // end loop
      0x41, 0x00, // i32.const 0
      0x0b,
    ];
    const loopWasm = join(dir, "loop_load64.wasm");
    writeFileSync(
      loopWasm,
      Uint8Array.from([
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        ...sec(1, types),
        ...sec(3, [1, 0]),
        ...sec(5, mem),
        ...sec(7, [2, ...strBytes("memory"), 0x02, 0x00, ...strBytes("spin_eq"), 0x00, 0x00]),
        ...sec(10, [1, ...bodyOf(loopBody)]),
      ]),
    );
    const load64Expr = { op: "load_u64", mem: "post", ptr: "buf", off: { op: "lit", sort: "u64", v: 0 } };
    const loopSpec = writeJson(dir, "loop_load64.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 },
        { name: "n", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 4096 } }],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: load64Expr, b: load64Expr },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } },
      ],
    });
    const loopHints = writeJson(dir, "loop_load64.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { buf: "local0", n: "local1" },
      ret_bindings: { r: "ret0" },
      invariants: [
        {
          offset: 1,
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: load64Expr, b: load64Expr },
            ],
          },
          ranking: { op: "reg", name: "local1" },
        },
      ],
    });
    const rLoop = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", loopWasm,
      "--func", "spin_eq",
      "--spec", loopSpec,
      "--hints", loopHints,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rLoop.status, 0, rLoop.stdout + rLoop.stderr);
    assert.equal((JSON.parse(rLoop.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Regression for the `--fp-model ieee` FP block short-circuiting non-FP opcodes:
 * under ieee, a direct `call` must reach callee-summary dispatch rather than being
 * rejected (before dispatch) as an unmodeled FP instruction. Runs without a solver,
 * since it inspects VC emission diagnostics only.
 */
test("wasm32 ieee: direct call reaches callee dispatch (not 'unsupported under ieee')", () => {
  // func 0:(i32)->i32, func 1:(i32)->i32; caller(0): local.get 0; call 1; callee(1): local.get 0
  function buildCallerModule(): Uint8Array {
    const types = [1, ...funcType([0x7f], [0x7f])];
    const funcs = [2, 0, 0];
    const mem = [1, 0x01, 1, 1];
    const exportsPayload = [2, ...strBytes("caller"), 0x00, 0x00, ...strBytes("callee"), 0x00, 0x01];
    const callerBody = [0x00, 0x20, 0x00, 0x10, 0x01, 0x0b];
    const calleeBody = [0x00, 0x20, 0x00, 0x0b];
    const code = [2, ...bodyOf(callerBody), ...bodyOf(calleeBody)];
    return Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, types), ...sec(3, funcs), ...sec(5, mem), ...sec(7, exportsPayload), ...sec(10, code),
    ]);
  }
  const specObj = {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "mem_unchanged_all" }],
  };
  const parsed = parseAndValidateSpec(JSON.stringify(specObj), null);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const wasm = Array.from(buildCallerModule());
  for (const fpModel of ["refuse", "opaque-bv", "ieee"] as const) {
    const e = emitWasm32ProofVcs(wasm, "caller", parsed.spec, null, false, { fpModel });
    // No summary is supplied, so the call must fail at callee dispatch (func 1 has no
    // --callee summary) in every mode. Before the fix, ieee rejected it earlier with
    // "unsupported wasm instruction 'call' under --fp-model ieee", never reaching dispatch.
    assert.equal(e.ok, false);
    assert.equal(e.code, "prove-unmodeled-insn");
    assert.match(e.message, /func 1 has no -{2}callee summary/);
    assert.doesNotMatch(e.message, /unsupported wasm instruction 'call' under --fp-model ieee/);
  }
});

/**
 * Regression: a Wasm callee summary whose spec contains FP arithmetic (e.g. `fp_fma`) must not
 * emit references to undeclared `spec_fpnan_*` symbols in the caller's SMT query. The callee FP
 * lowering writes fresh NaN declarations into the isolated `calleeFrameState`; those must be
 * forwarded into the caller query, or the caller's VC references symbols it never declares and
 * valid caller proofs fail. Runs without a solver (inspects VC emission only).
 */
test("wasm32 ieee: callee FP summary emits declared spec_fpnan symbols in caller VC", () => {
  // func0 caller:(f32)->f32 = local.get 0; call 1;  func1 callee:(f32)->f32 = local.get 0; f32.add 0,0
  function buildFpCalleeModule(): Uint8Array {
    const t = [2, ...funcType([0x7d], [0x7d]), ...funcType([0x7d], [0x7d])];
    const f = [2, 0, 1];
    const mem = [1, 0x01, 1, 1];
    const ex = [2, ...strBytes("caller"), 0x00, 0x00, ...strBytes("callee"), 0x00, 0x01];
    const fc = [0x00, 0x20, 0x00, 0x10, 0x01, 0x0b];
    const f1 = [0x00, 0x20, 0x00, 0x20, 0x00, 0x92, 0x0b];
    const code = [2, ...bodyOf(fc), ...bodyOf(f1)];
    return Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, t), ...sec(3, f), ...sec(5, mem), ...sec(7, ex), ...sec(10, code),
    ]);
  }
  const callerSpecJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "float", sort: "f32" }],
    returns: [{ name: "r", sort: "f32" }],
    requires: [],
    ensures: [{ op: "mem_unchanged_all" }],
  });
  const callerParsed = parseAndValidateSpec(callerSpecJson, null);
  assert.equal(callerParsed.ok, true);
  if (callerParsed.ok !== true) return;

  // Callee summary with an FP `fp_fma` ensure: triggers the NaN-symbol path, which registers
  // `spec_fpnan_*` declarations in the isolated callee frame.
  const calleeSpecJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "float", sort: "f32" }],
    returns: [{ name: "r", sort: "f32" }],
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      {
        op: "fp_bit_eq",
        a: { op: "result", name: "r" },
        b: {
          op: "fp_fma", rm: "RNE",
          a: { op: "param", name: "x" },
          b: { op: "lit", sort: "f32", v: "0x3f800000" },
          c: { op: "lit", sort: "f32", v: "0x00000000" },
        },
      },
    ],
  });
  const calleeParsed = parseAndValidateSpec(calleeSpecJson, null);
  assert.equal(calleeParsed.ok, true);
  if (calleeParsed.ok !== true) return;

  const calleeHint: WasmCalleeSummaryHint = {
    funcIndex: 1,
    assumed: false,
    spec: calleeParsed.spec as never,
    specSha256: "0".repeat(64),
    hintsSha256: "0".repeat(64),
    paramTypes: ["f32"] as never,
    resultTypes: ["f32"] as never,
    paramBindings: [{ param: "x", loc: "local0" }],
    retBindings: [{ result: "r", loc: "ret0" }],
  } as unknown as WasmCalleeSummaryHint;
  const hints = {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    regBindings: [],
    retBindings: [],
    invariants: [],
    wasmCalleeSummaries: [calleeHint],
  };
  const e = emitWasm32ProofVcs(Array.from(buildFpCalleeModule()), "caller", callerParsed.spec, hints as never, false, { fpModel: "ieee" });
  assert.equal(e.ok, true, e.ok ? "" : `${e.code}: ${e.message}`);
  if (!e.ok) return;
  const vcs = (e as { vcs?: { name: string; smt2?: string; smt?: string }[] }).vcs ?? [];
  assert.ok(vcs.length > 0, "caller must emit at least one VC");
  let sawFpVc = false;
  for (const vc of vcs) {
    const text = (vc.smt2 ?? vc.smt ?? "").slice(0, 8000);
    const decls = text.match(/declare-const (spec_fpbv_\w+)/g) ?? [];
    const uses = text.match(/\bspec_fpbv_\w+/g) ?? [];
    if (uses.length > 0) {
      sawFpVc = true;
      assert.ok(decls.length >= new Set(uses).size, `${vc.name}: every used spec_fpbv symbol must be declared (used ${new Set(uses).size}, declared ${decls.length})`);
    }
  }
  // The callee FP ensure must actually lower into at least one VC that references a witness symbol.
  assert.equal(sawFpVc, true, "the callee FP ensure must surface a spec_fpbv reference in some caller VC");
});
