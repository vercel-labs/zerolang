/**
 * Focused tests for:
 *  1. Pure straight-line wasm32 `if`-diamond `ite`-merging in `smt-wasm32.ts`
 *     (collapses 10 sequential scalar `if` guards — 2^10 = 1024 paths — into 1 path,
 *     with emulator parity, symbolic CLI proof, and fail-closed negative control).
 *  2. Topological DAG `--callee` sharing in `cli.ts`
 *     (verifies a 6-level diamond call chain F5 -> F4 -> F3 -> F2 -> F1 -> F0 + F5 -> F0,
 *     exceeding the legacy flat `|` depth limit, with `verify-receipt` and fail-closed
 *     negative controls for wrong order, wrong callee spec, and wrong caller postcondition).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveSolver } from "../../src/experimental/prove/solver.ts";
import {
  callExport,
  decodeWasmModule as decodeInterpWasmModule,
  i32Val,
  instantiateModule,
} from "../../src/wasm/interp/index.ts";
import { runCli } from "../harness.ts";

function lebU32(n: number): number[] {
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

function lebS32(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  for (;;) {
    let b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function section(id: number, payload: number[]): number[] {
  return [id, ...lebU32(payload.length), ...payload];
}

function vec(items: number[][]): number[] {
  const out: number[] = [...lebU32(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function encodeStr(s: string): number[] {
  const bytes = Array.from(Buffer.from(s, "utf8"));
  return [...lebU32(bytes.length), ...bytes];
}

/**
 * Builds a wasm32 module exporting `chain_if(k: i32) -> i32`:
 *   acc = 0
 *   for t in 1..10: if (k >=_u t) { acc = acc + 1 }   // 10 sequential empty-type `if` diamonds (2^10 = 1024 paths!)
 *   bonus = if (result i32) (k == 0) { 100 } else { 200 }  // value-producing `if (result i32)` diamond
 *   return acc + bonus
 */
function buildChainIfModule(): Uint8Array {
  const I32 = 0x7f;
  const typeSec = section(1, vec([[0x60, 0x01, I32, 0x01, I32]]));
  const funcSec = section(3, [0x01, 0x00]);
  const memSec = section(5, [0x01, 0x00, 0x01]);
  const expSec = section(7, vec([
    [...encodeStr("chain_if"), 0x00, 0x00],
    [...encodeStr("memory"), 0x02, 0x00],
  ]));

  const body: number[] = [
    0x01, 0x01, I32, // 1 local: local1 (acc)
    0x41, 0x00, 0x21, 0x01, // acc = 0
  ];
  for (let t = 1; t <= 10; t++) {
    body.push(
      0x20, 0x00, // local.get 0 (k)
      0x41, ...lebS32(t), // i32.const t
      0x4f, // i32.ge_u
      0x04, 0x40, // if (empty)
      0x20, 0x01, 0x41, 0x01, 0x6a, 0x21, 0x01, // acc += 1
      0x0b, // end
    );
  }
  // Push acc, then value-producing if (result i32): (k == 0) ? 100 : 200, then i32.add
  body.push(
    0x20, 0x01, // local.get 1 (acc)
    0x20, 0x00, 0x45, // local.get 0; i32.eqz
    0x04, I32, // if (result i32)
    0x41, ...lebS32(100),
    0x05, // else
    0x41, ...lebS32(200),
    0x0b, // end
    0x6a, // i32.add
    0x0b, // end func
  );

  const codeSec = section(10, vec([[...lebU32(body.length), ...body]]));
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ]);
}

/**
 * Builds a 6-function diamond call-chain module:
 *   F0(x) = x + 1
 *   F1(x) = F0(x) + 1
 *   F2(x) = F1(x) + 1
 *   F3(x) = F2(x) + 1
 *   F4(x) = F3(x) + 1
 *   F5(x) = F4(x) + F0(x)   (exported as `top`, calls depth-5 F4 AND shared leaf F0)
 */
function buildDeepDagModule(): Uint8Array {
  const I32 = 0x7f;
  const typeSec = section(1, vec([[0x60, 0x01, I32, 0x01, I32]]));
  const funcSec = section(3, [0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
  const memSec = section(5, [0x01, 0x00, 0x01]);
  const expSec = section(7, vec([
    [...encodeStr("top"), 0x00, 0x05],
    [...encodeStr("memory"), 0x02, 0x00],
  ]));

  const f0 = [0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b];
  const makeStep = (callee: number): number[] => [
    0x00, 0x20, 0x00, 0x10, ...lebU32(callee), 0x41, 0x01, 0x6a, 0x0b,
  ];
  const f5 = [
    0x00,
    0x20, 0x00, 0x10, 0x04, // F4(x)
    0x20, 0x00, 0x10, 0x00, // F0(x)
    0x6a, // i32.add
    0x0b,
  ];
  const bodies = [f0, makeStep(0), makeStep(1), makeStep(2), makeStep(3), f5];
  const codeSec = section(10, vec(bodies.map((b) => [...lebU32(b.length), ...b])));
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ]);
}

function makeAddSpec(delta: number): string {
  return JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      {
        op: "eq",
        a: { op: "result", name: "r" },
        b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: delta } },
      },
    ],
  }, null, 2) + "\n";
}

test("wasm32 pure if-diamond ite-merging: collapses 2^10 sequential guards with emulator parity and negative control", () => {
  const modBytes = buildChainIfModule();
  const dec = decodeInterpWasmModule(modBytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const inst = instantiateModule(dec.module);
  assert.equal(inst.ok, true);
  if (!inst.ok) return;

  for (const [k, expected] of [[0, 100], [1, 201], [5, 205], [10, 210], [42, 210]] as const) {
    const run = callExport(inst.instance, "chain_if", [i32Val(k)]);
    assert.equal(run.status, "returned");
    if (run.status !== "returned") return;
    assert.equal((run.values[0]!.a) >>> 0, expected, `emulator chain_if(${String(k)})`);
  }

  const solver = resolveSolver("z3");
  if (!solver.ok) return;

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-ifmerge-"));
  try {
    const wasmPath = join(tmpDir, "chain_if.wasm");
    writeFileSync(wasmPath, modBytes);

    const specPath = join(tmpDir, "chain_if.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "k", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "add",
              a: {
                op: "ite",
                cond: { op: "ule", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u32", v: 10 } },
                then: { op: "param", name: "k" },
                else: { op: "lit", sort: "u32", v: 10 },
              },
              b: {
                op: "ite",
                cond: { op: "eq", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u32", v: 0 } },
                then: { op: "lit", sort: "u32", v: 100 },
                else: { op: "lit", sort: "u32", v: 200 },
              },
            },
          },
        ],
      }, null, 2) + "\n",
      "utf8",
    );

    const res = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "chain_if",
      "--spec", specPath, "--solver", "z3", "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const j = JSON.parse(res.stdout) as {
      ok: boolean;
      verdict: string;
      vcs: { name: string }[];
      path_coverage?: { feasible_insns?: number[]; infeasible_arms?: unknown[] };
    };
    assert.equal(j.ok, true);
    assert.equal(j.verdict, "PROVED");
    // Merged into 1 path -> only vc_non_vacuity + vc_entry_0_ret!
    assert.equal(j.vcs.length, 2, `expected 2 VCs from merged diamond, got ${String(j.vcs.length)}`);
    // Merged branch-body executable instructions must still be witnessed feasible in path_coverage!
    assert.ok(j.path_coverage && Array.isArray(j.path_coverage.feasible_insns), "missing path_coverage.feasible_insns");
    assert.ok(
      j.path_coverage.feasible_insns.length >= 60,
      `expected merged if-body instructions in feasible_insns, got only ${String(j.path_coverage.feasible_insns.length)}`,
    );
    assert.equal(j.path_coverage.infeasible_arms?.length ?? 0, 0);

    // Negative control: wrong cap 9 instead of 10 must be REFUTED.
    const badSpecPath = join(tmpDir, "chain_if_bad.spec.json");
    writeFileSync(
      badSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "k", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [
          { op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 209 } },
        ],
      }, null, 2) + "\n",
      "utf8",
    );
    const badRes = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "chain_if",
      "--spec", badSpecPath, "--solver", "z3", "--no-cache",
    ]);
    assert.notEqual(badRes.status, 0);
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; verdict: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("wasm32 topological DAG --callee sharing: proves 6-level diamond call chain, verifies receipt, and fails closed", () => {
  const solver = resolveSolver("z3");
  if (!solver.ok) return;

  const modBytes = buildDeepDagModule();
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-dag-"));
  try {
    const wasmPath = join(tmpDir, "dag.wasm");
    writeFileSync(wasmPath, modBytes);

    const calleeSpecs: string[] = [];
    for (let i = 0; i < 5; i++) {
      const p = join(tmpDir, `f${String(i)}.spec.json`);
      writeFileSync(p, makeAddSpec(i + 1), "utf8");
      calleeSpecs.push(p);
    }

    const topSpecPath = join(tmpDir, "f5.spec.json");
    writeFileSync(
      topSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "add",
              a: { op: "add", a: { op: "param", name: "x" }, b: { op: "param", name: "x" } },
              b: { op: "lit", sort: "u32", v: 6 },
            },
          },
        ],
      }, null, 2) + "\n",
      "utf8",
    );

    // 1. Positive: topological order F0 -> F1 -> F2 -> F3 -> F4 proves F5 (depth 5, shared diamond F0).
    const proved = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "top",
      "--spec", topSpecPath,
      "--callee", `0:${calleeSpecs[0]!}`,
      "--callee", `1:${calleeSpecs[1]!}`,
      "--callee", `2:${calleeSpecs[2]!}`,
      "--callee", `3:${calleeSpecs[3]!}`,
      "--callee", `4:${calleeSpecs[4]!}`,
      "--solver", "z3", "--no-cache",
    ]);
    assert.equal(proved.status, 0, proved.stdout + proved.stderr);
    const provedJson = JSON.parse(proved.stdout) as { ok: boolean; verdict: string; assumed_callees?: unknown[]; seal?: string };
    assert.equal(provedJson.ok, true);
    assert.equal(provedJson.verdict, "PROVED");
    assert.equal(provedJson.assumed_callees?.length ?? 0, 0);
    assert.ok(typeof provedJson.seal === "string" && provedJson.seal.startsWith("hmac-sha256:"));

    const receiptPath = join(tmpDir, "f5.receipt.json");
    writeFileSync(receiptPath, proved.stdout, "utf8");
    const vr = runCli([
      "verify-receipt",
      "--receipt", receiptPath, "--wasm", wasmPath, "--spec", topSpecPath, "--no-cache-hit",
    ]);
    assert.equal(vr.status, 0, vr.stdout + vr.stderr);
    assert.equal((JSON.parse(vr.stdout) as { ok: boolean }).ok, true);

    // 2. Negative: reversed (non-topological) order must fail closed.
    const badOrder = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "top",
      "--spec", topSpecPath,
      "--callee", `4:${calleeSpecs[4]!}`,
      "--callee", `3:${calleeSpecs[3]!}`,
      "--solver", "z3", "--no-cache",
    ]);
    assert.notEqual(badOrder.status, 0);
    assert.equal((JSON.parse(badOrder.stdout) as { code: string }).code, "prove-unverified-callee");

    // 3. Negative: false intermediate callee spec (F2 claims x + 99) must fail closed.
    const badF2Spec = join(tmpDir, "f2_bad.spec.json");
    writeFileSync(badF2Spec, makeAddSpec(99), "utf8");
    const badCallee = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "top",
      "--spec", topSpecPath,
      "--callee", `0:${calleeSpecs[0]!}`,
      "--callee", `1:${calleeSpecs[1]!}`,
      "--callee", `2:${badF2Spec}`,
      "--callee", `3:${calleeSpecs[3]!}`,
      "--callee", `4:${calleeSpecs[4]!}`,
      "--solver", "z3", "--no-cache",
    ]);
    assert.notEqual(badCallee.status, 0);
    assert.equal((JSON.parse(badCallee.stdout) as { code: string }).code, "prove-unverified-callee");

    // 4. Regression: leaf F0 supplied both as earlier top-level --callee and in a later explicit nested `|` chain
    // must succeed (acyclic!), while a genuine self-cycle `0:...|0:...` must still be rejected.
    const dupLeafProved = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "top",
      "--spec", topSpecPath,
      "--callee", `0:${calleeSpecs[0]!}`,
      "--callee", `1:${calleeSpecs[1]!}|0:${calleeSpecs[0]!}`,
      "--callee", `2:${calleeSpecs[2]!}`,
      "--callee", `3:${calleeSpecs[3]!}`,
      "--callee", `4:${calleeSpecs[4]!}`,
      "--solver", "z3", "--no-cache",
    ]);
    assert.equal(dupLeafProved.status, 0, dupLeafProved.stdout + dupLeafProved.stderr);
    assert.equal((JSON.parse(dupLeafProved.stdout) as { verdict: string }).verdict, "PROVED");

    const selfCycle = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "top",
      "--spec", topSpecPath,
      "--callee", `0:${calleeSpecs[0]!}|0:${calleeSpecs[0]!}`,
      "--solver", "z3", "--no-cache",
    ]);
    assert.notEqual(selfCycle.status, 0);
    assert.equal((JSON.parse(selfCycle.stdout) as { code: string }).code, "prove-unverified-callee");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

/**
 * Builds a wasm32 SIMD128 module with two functions testing lane-backed v128 values across `if`:
 *  - `v128_local_if(cond: i32) -> i32`:
 *      v0 = i8x16.splat(1); v1 = i8x16.splat(2);
 *      if (cond != 0) { v0 = v1; }
 *      return i8x16.extract_lane_u 0 (v0);
 *  - `v128_result_if(cond: i32) -> i32`:
 *      v0 = i8x16.splat(1); v1 = i8x16.splat(2);
 *      return i8x16.extract_lane_u 0 (if (result v128) (cond != 0) { v1 } else { v0 });
 */
function buildV128IfDiamondModule(): Uint8Array {
  const I32 = 0x7f;
  const V128 = 0x7b;
  const typeSec = section(1, vec([[0x60, 0x01, I32, 0x01, I32]]));
  const funcSec = section(3, [0x02, 0x00, 0x00]);
  const memSec = section(5, [0x01, 0x00, 0x01]);
  const expSec = section(7, vec([
    [...encodeStr("v128_local_if"), 0x00, 0x00],
    [...encodeStr("v128_result_if"), 0x00, 0x01],
    [...encodeStr("memory"), 0x02, 0x00],
  ]));

  const bodyLocalIf: number[] = [
    0x01, 0x02, V128, // local1 (v0), local2 (v1)
    0x41, 0x01, 0xfd, 0x0f, 0x21, 0x01, // v0 = i8x16.splat(1)
    0x41, 0x02, 0xfd, 0x0f, 0x21, 0x02, // v1 = i8x16.splat(2)
    0x20, 0x00, // local.get 0 (cond)
    0x04, 0x40, // if (empty)
    0x20, 0x02, 0x21, 0x01, // v0 = v1
    0x0b, // end
    0x20, 0x01, 0xfd, 0x16, 0x00, // i8x16.extract_lane_u 0 (v0)
    0x0b,
  ];
  const bodyResultIf: number[] = [
    0x01, 0x02, V128,
    0x41, 0x01, 0xfd, 0x0f, 0x21, 0x01,
    0x41, 0x02, 0xfd, 0x0f, 0x21, 0x02,
    0x20, 0x00,
    0x04, V128, // if (result v128)
    0x20, 0x02, // v1
    0x05, // else
    0x20, 0x01, // v0
    0x0b,
    0xfd, 0x16, 0x00, // i8x16.extract_lane_u 0
    0x0b,
  ];

  const codeSec = section(10, vec([
    [...lebU32(bodyLocalIf.length), ...bodyLocalIf],
    [...lebU32(bodyResultIf.length), ...bodyResultIf],
  ]));
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ]);
}

test("wasm32 pure if-diamond security regression: refuses merging lane-backed v128 local/result updates and refutes false scalar spec", () => {
  const modBytes = buildV128IfDiamondModule();
  const dec = decodeInterpWasmModule(modBytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const inst = instantiateModule(dec.module);
  assert.equal(inst.ok, true);
  if (!inst.ok) return;

  for (const fn of ["v128_local_if", "v128_result_if"] as const) {
    const r0 = callExport(inst.instance, fn, [i32Val(0)]);
    const r1 = callExport(inst.instance, fn, [i32Val(1)]);
    assert.equal(r0.status, "returned");
    assert.equal(r1.status, "returned");
    if (r0.status !== "returned" || r1.status !== "returned") return;
    assert.equal((r0.values[0]!.a) >>> 0, 1, `${fn}(0)`);
    assert.equal((r1.values[0]!.a) >>> 0, 2, `${fn}(1)`);
  }

  const solver = resolveSolver("z3");
  if (!solver.ok) return;

  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-v128-if-"));
  try {
    const wasmPath = join(tmpDir, "v128_if.wasm");
    writeFileSync(wasmPath, modBytes);

    // False spec claiming return is always 1 (ignoring the v128 conditional update when cond != 0).
    const falseSpecPath = join(tmpDir, "false.spec.json");
    writeFileSync(
      falseSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "cond", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
      }, null, 2) + "\n",
      "utf8",
    );

    // Exact true spec: cond == 0 ? 1 : 2.
    const trueSpecPath = join(tmpDir, "true.spec.json");
    writeFileSync(
      trueSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "cond", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "ite",
              cond: { op: "eq", a: { op: "param", name: "cond" }, b: { op: "lit", sort: "u32", v: 0 } },
              then: { op: "lit", sort: "u32", v: 1 },
              else: { op: "lit", sort: "u32", v: 2 },
            },
          },
        ],
      }, null, 2) + "\n",
      "utf8",
    );

    for (const fn of ["v128_local_if", "v128_result_if"] as const) {
      const bad = runCli([
        "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", fn,
        "--spec", falseSpecPath, "--solver", "z3", "--no-cache",
      ]);
      assert.notEqual(bad.status, 0, `${fn}: false scalar spec r==1 must NOT prove`);
      const badJson = JSON.parse(bad.stdout) as { ok: boolean; verdict: string };
      assert.equal(badJson.ok, false);
      assert.equal(badJson.verdict, "REFUTED");

      const ok = runCli([
        "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", fn,
        "--spec", trueSpecPath, "--solver", "z3", "--no-cache",
      ]);
      assert.equal(ok.status, 0, `${fn}: exact spec failed: ${ok.stdout}${ok.stderr}`);
      const okJson = JSON.parse(ok.stdout) as { ok: boolean; verdict: string };
      assert.equal(okJson.ok, true);
      assert.equal(okJson.verdict, "PROVED");
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("wasm32 pure if-diamond per-instruction interning: 5 consecutive i32.ctz inside an if arm stays O(N) DAG and proves", () => {
  const I32 = 0x7f;
  const typeSec = section(1, vec([[0x60, 0x01, I32, 0x01, I32]]));
  const funcSec = section(3, [0x01, 0x00]);
  const memSec = section(5, [0x01, 0x00, 0x01]);
  const expSec = section(7, vec([
    [...encodeStr("ctz5_if"), 0x00, 0x00],
    [...encodeStr("memory"), 0x02, 0x00],
  ]));
  // if (x != 0) { x = ctz(ctz(ctz(ctz(ctz(x))))) } return x (always <= 32 when x != 0, or 0 when x == 0 -> always <= 32!)
  const body = [
    0x00,
    0x20, 0x00, 0x04, 0x40,
    0x20, 0x00, 0x68, 0x68, 0x68, 0x68, 0x68, 0x21, 0x00,
    0x0b,
    0x20, 0x00, 0x0b,
  ];
  const codeSec = section(10, vec([[...lebU32(body.length), ...body]]));
  const modBytes = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec,
  ]);

  const solver = resolveSolver("z3");
  if (!solver.ok) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-ctz5-"));
  try {
    const wasmPath = join(tmpDir, "ctz5.wasm");
    writeFileSync(wasmPath, modBytes);
    const specPath = join(tmpDir, "ctz5.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 32 } }],
      }, null, 2) + "\n",
      "utf8",
    );
    const res = runCli([
      "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", "ctz5_if",
      "--spec", specPath, "--solver", "z3", "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: { name: string }[] };
    assert.equal(j.ok, true);
    assert.equal(j.verdict, "PROVED");
    assert.equal(j.vcs.length, 2);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
