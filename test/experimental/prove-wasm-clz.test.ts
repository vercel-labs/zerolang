/**
 * Focused tests for wasm32 `i32.clz` (opcode 0x67) SMT modeling in `smt-wasm32.ts`:
 *  - Verifies exact agreement between the wasm32 interpreter/emulator and SMT proofs
 *    for `clz(0) = 32` plus representative bit patterns across all 32 bit positions.
 *  - Proves the full symbolic defining identity for all `x: u32` via `zero prove`
 *    (runs under both Node and `dist/zero` in strict/parity suites).
 *  - Verifies fail-closed refutation when an incorrect `clz` expectation is claimed.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { resolveSolver, runSmt2 } from "../../src/experimental/prove/solver.ts";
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

/** Builds a minimal wasm32 module exporting `clz32(x: i32) -> i32` (`local.get 0; i32.clz`). */
function buildClz32Module(): Uint8Array {
  const I32 = 0x7f;
  const typeSec = section(1, vec([[0x60, 0x01, I32, 0x01, I32]]));
  const funcSec = section(3, [0x01, 0x00]);
  const memSec = section(5, [0x01, 0x00, 0x01]);
  const expSec = section(7, vec([
    [...encodeStr("clz32"), 0x00, 0x00],
    [...encodeStr("memory"), 0x02, 0x00],
  ]));
  // body: 0 locals, local.get 0 (0x20 0x00), i32.clz (0x67), end (0x0b)
  const inner = [0x00, 0x20, 0x00, 0x67, 0x0b];
  const codeSec = section(10, vec([[...lebU32(inner.length), ...inner]]));
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ]);
}

function makePointSpec(input: number, expected: number): string {
  return JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: input >>> 0 } },
    ],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: expected >>> 0 } },
    ],
  });
}

test("wasm32 i32.clz (0x67): emulator parity, symbolic identity proof, and negative refutation", () => {
  const modBytes = buildClz32Module();
  const interpMod = decodeInterpWasmModule(modBytes);
  assert.equal(interpMod.ok, true);
  if (!interpMod.ok) return;
  const inst = instantiateModule(interpMod.module);
  assert.equal(inst.ok, true);
  if (!inst.ok) return;

  const cases: readonly { readonly input: number; readonly expected: number }[] = [
    { input: 0x00000000, expected: 32 },
    { input: 0x80000000, expected: 0 },
    { input: 0xffffffff, expected: 0 },
    { input: 0x40000000, expected: 1 },
    { input: 0x00f00000, expected: 8 },
    { input: 0x00010000, expected: 15 },
    { input: 0x00008000, expected: 16 },
    { input: 0x0000ffff, expected: 16 },
    { input: 0x00000080, expected: 24 },
    { input: 0x00000002, expected: 30 },
    { input: 0x00000001, expected: 31 },
  ];

  const solver = resolveSolver("z3");
  const modArr = Array.from(modBytes);

  for (const tc of cases) {
    // 1. Check emulator result first.
    const execRes = callExport(inst.instance, "clz32", [i32Val(tc.input)]);
    assert.equal(execRes.status, "returned", `emulator failed on 0x${(tc.input >>> 0).toString(16)} (${execRes.status})`);
    if (execRes.status !== "returned") return;
    assert.equal(execRes.values.length, 1);
    const emuOut = (execRes.values[0]!.a) >>> 0;
    assert.equal(emuOut, tc.expected, `emulator clz(0x${(tc.input >>> 0).toString(16)})`);

    // 2. Emit SMT VCs and prove exact agreement with the emulator.
    const parsed = parseAndValidateSpec(makePointSpec(tc.input, emuOut), null);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const emitted = emitWasm32ProofVcs(modArr, "clz32", parsed.spec, null);
    assert.equal(emitted.ok, true, `VC emission failed for 0x${(tc.input >>> 0).toString(16)}`);
    if (!emitted.ok) return;
    assert.ok(emitted.vcs.length >= 2);
    if (solver.ok) {
      for (const vc of emitted.vcs) {
        const sr = runSmt2(solver.solver, vc.smt2, 10_000);
        if (vc.name === "vc_non_vacuity") {
          assert.equal(sr.status, "sat", `${vc.name} on 0x${(tc.input >>> 0).toString(16)}: ${sr.detail}`);
        } else {
          assert.equal(sr.status, "unsat", `${vc.name} on 0x${(tc.input >>> 0).toString(16)}: ${sr.detail}`);
        }
      }
    }
  }

  // 3. Full symbolic CLI proof (exercised under both Node and dist/zero) + negative control.
  if (!solver.ok) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-clz-"));
  try {
    const wasmPath = join(tmpDir, "clz32.wasm");
    writeFileSync(wasmPath, modBytes);

    const symSpecPath = join(tmpDir, "clz32.spec.json");
    writeFileSync(
      symSpecPath,
      JSON.stringify(
        {
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u32" }],
          returns: [{ name: "r", sort: "u32" }],
          requires: [],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 32 } },
            {
              op: "ite",
              cond: { op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 0 } },
              then: { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 32 } },
              else: {
                op: "and",
                args: [
                  { op: "ult", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 32 } },
                  {
                    op: "eq",
                    a: {
                      op: "lshr",
                      a: { op: "param", name: "x" },
                      b: { op: "sub", a: { op: "lit", sort: "u32", v: 31 }, b: { op: "result", name: "r" } },
                    },
                    b: { op: "lit", sort: "u32", v: 1 },
                  },
                ],
              },
            },
          ],
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    const proved = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm32",
      "--wasm",
      wasmPath,
      "--func",
      "clz32",
      "--spec",
      symSpecPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(proved.status, 0, proved.stdout + proved.stderr);
    const provedJson = JSON.parse(proved.stdout) as { ok: boolean; verdict: string };
    assert.equal(provedJson.ok, true);
    assert.equal(provedJson.verdict, "PROVED");

    // Negative control: false claim clz(0) == 31 must be REFUTED.
    const badSpecPath = join(tmpDir, "clz32-bad.spec.json");
    writeFileSync(badSpecPath, makePointSpec(0, 31) + "\n", "utf8");
    const refuted = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm32",
      "--wasm",
      wasmPath,
      "--func",
      "clz32",
      "--spec",
      badSpecPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.notEqual(refuted.status, 0, "wrong clz(0)==31 spec must be refuted");
    const refutedJson = JSON.parse(refuted.stdout) as { ok: boolean; verdict: string };
    assert.equal(refutedJson.ok, false);
    assert.equal(refutedJson.verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
