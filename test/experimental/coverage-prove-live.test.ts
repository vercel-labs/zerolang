/**
 * End-to-end live tests for `entry-witness` proof path coverage emitted by `zero prove`
 * and audited by `zero coverage report` (issue #863).
 *
 * Covers:
 * - Branch-free Wasm32 routine: live sealed receipt earns 100% proof-coverage bytes
 * - Negative: editing `path_coverage` on a live receipt without resealing fails audit
 * - Negative: vacuous spec (`VACUOUS`) emits `routine-only` and earns 0 bytes
 * - Negative: failed/refuted proof (`REFUTED`) emits `routine-only` and earns 0 bytes
 * - Branching Wasm32 `if/else`: both arms feasible (100% bytes, 2/2 branches)
 * - Branching Wasm32 `if/else` with `requires` making one arm infeasible (dead arm excluded
 *   from bytes, marked `infeasible_arms`)
 * - Wasm32 `select` instruction arms (both feasible, and one infeasible under `requires`)
 * - Negative: `unknown` arm (live `--rlimit` on a nonlinear branch AND deterministic unit
 *   check + crosscheck disagreement) never earns bytes or branch credit
 * - Native `linux-x86_64` ELF routine (branch-free and branching with non-zero `slice_offset`)
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildProjectCoverageMap, buildWasmCoverageMap } from "../../src/coverage/map.ts";
import {
  attestSolverBinary,
  buildEntryWitnessPathCoverage,
  computeProofReceiptSeal,
  SOLVER_CONFIG_ENV,
  type ProofPathCoverage,
  type ProofSealPayload,
} from "../../src/experimental/prove/attestation.ts";
import {
  evaluateEntryWitnessPlanAsync,
  evaluateEntryWitnessPlanSync,
  isEligibleForEntryWitness,
  type EntryWitnessPlan,
} from "../../src/experimental/prove/path-coverage.ts";
import { parseAndValidateSpec, validateProveReportV2 } from "../../src/experimental/prove/schema.ts";
import { emitArm64ProofVcs } from "../../src/experimental/prove/smt-arm64.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { solveVcBatchWithEvidence, type SmtCheckResult, type SolvedQueryRecord } from "../../src/experimental/prove/solver.ts";
import type { RoutineSpec } from "../../src/experimental/prove/types.ts";
import { loadProject } from "../../src/project/project.ts";
import { KEY_PATH_ENV, openEvaluatorKey } from "../../src/receipt/key.ts";
import { runCli } from "../harness.ts";

// (func (export "inc") (param i32) (result i32) (i32.add (local.get 0) (i32.const 1)))
const INC_WASM = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x07, 0x01, 0x03, 0x69, 0x6e, 0x63, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b,
]);

// (func (export "bfn") (param i32) (result i32)
//   (if (result i32) (i32.gt_u (local.get 0) (i32.const 0))
//     (then (i32.add (local.get 0) (i32.const 1)))
//     (else (i32.const 0))))
const BRANCH_IF_WASM = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x07, 0x01, 0x03, 0x62, 0x66, 0x6e, 0x00, 0x00,
  0x0a, 0x14, 0x01, 0x12, 0x00,
  0x20, 0x00,       // local.get 0 (2B)
  0x41, 0x00,       // i32.const 0 (2B)
  0x4b,             // i32.gt_u    (1B)
  0x04, 0x7f,       // if i32      (2B)
  0x20, 0x00,       // local.get 0 (2B)
  0x41, 0x01,       // i32.const 1 (2B)
  0x6a,             // i32.add     (1B)
  0x05,             // else        (delimiter)
  0x41, 0x00,       // i32.const 0 (2B)
  0x0b,             // end if      (delimiter)
  0x0b,             // end func    (delimiter)
]);

// (func (export "sel") (param i32) (result i32)
//   (select (i32.const 10) (i32.const 20) (local.get 0)))
const SELECT_WASM = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x07, 0x01, 0x03, 0x73, 0x65, 0x6c, 0x00, 0x00,
  0x0a, 0x0b, 0x01, 0x09, 0x00,
  0x41, 0x0a,       // i32.const 10 (2B)
  0x41, 0x14,       // i32.const 20 (2B)
  0x20, 0x00,       // local.get 0  (2B)
  0x1b,             // select       (1B)
  0x0b,             // end          (delimiter)
]);

// (func (export "hard") (param i32 i32) (result i32)
//   (if (result i32)
//     (i32.eq (i32.mul (i32.mul (local.get 0) (local.get 1)) (i32.xor (local.get 0) (local.get 1))) (i32.const 0x12345679))
//     (then (i32.const 1))
//     (else (i32.const 0))))
const HARD_BRANCH_WASM = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x08, 0x01, 0x04, 0x68, 0x61, 0x72, 0x64, 0x00, 0x00,
  0x0a, 0x1e, 0x01, 0x1c, 0x00,
  0x20, 0x00,                         // local.get 0 (2B)
  0x20, 0x01,                         // local.get 1 (2B)
  0x6c,                               // i32.mul     (1B)
  0x20, 0x00,                         // local.get 0 (2B)
  0x20, 0x01,                         // local.get 1 (2B)
  0x73,                               // i32.xor     (1B)
  0x6c,                               // i32.mul     (1B)
  0x41, 0xf9, 0xac, 0xd1, 0x91, 0x01, // i32.const 0x12345679 (6B)
  0x46,                               // i32.eq      (1B)
  0x04, 0x7f,                         // if i32      (2B)
  0x41, 0x01,                         // i32.const 1 (2B)
  0x05,                               // else        (delimiter)
  0x41, 0x00,                         // i32.const 0 (2B)
  0x0b,                               // end if      (delimiter)
  0x0b,                               // end func    (delimiter)
]);

// (func (export "countdown") (param i32) (result i32)
//   (block
//     (loop
//       (br_if 1 (i32.eqz (local.get 0)))
//       (local.set 0 (i32.sub (local.get 0) (i32.const 1)))
//       (br 0)))
//   (local.get 0))
const LOOP_COUNTDOWN_WASM = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x0d, 0x01, 0x09, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x64, 0x6f, 0x77, 0x6e, 0x00, 0x00,
  0x0a, 0x1a, 0x01, 0x18, 0x00,
  0x02, 0x40,       // block (delimiter)
  0x03, 0x40,       // loop (delimiter)
  0x20, 0x00,       // local.get 0 (cutpoint, 2B)
  0x45,             // i32.eqz (1B)
  0x0d, 0x01,       // br_if 1 (2B)
  0x20, 0x00,       // local.get 0 (2B)
  0x41, 0x01,       // i32.const 1 (2B)
  0x6b,             // i32.sub (1B)
  0x21, 0x00,       // local.set 0 (2B)
  0x0c, 0x00,       // br 0 (2B)
  0x0b,             // end loop (delimiter)
  0x0b,             // end block (delimiter)
  0x20, 0x00,       // local.get 0 (2B)
  0x0b,             // end func (delimiter)
]);

const xParam = { op: "param", name: "x" };
const INC_SPEC = {
  schema: "zerolang-spec-v1",
  params: [{ name: "x", kind: "int", sort: "u32" }],
  returns: [{ name: "r", sort: "u32" }],
  requires: [],
  ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: xParam, b: { op: "lit", sort: "u32", v: 1 } } }],
};

type CoverageReportJson = {
  ok: boolean;
  code?: string;
  proved: {
    bytes: { covered: number; total: number; pct: number };
    branches: { covered: number; infeasible_under_spec: number; total: number };
    routines: { covered: number; total: number };
  };
  audits: { status: string; reason: string }[];
  routines: { range_id: string; routine_spec_proved: boolean; all_instructions_proved: boolean }[];
};

type LiveProveReceipt = Record<string, unknown> & {
  ok: boolean;
  verdict: string;
  path_coverage: ProofPathCoverage;
  seal: string | null;
};

function withPinnedZ3Env<T>(fn: (work: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-live-"));
  const saved = [KEY_PATH_ENV, SOLVER_CONFIG_ENV].map((k) => [k, process.env[k]] as const);
  try {
    const found = attestSolverBinary("z3");
    assert.ok(found.path !== null && found.sha256 !== null, "z3 on PATH");
    const solvers = join(work, "solvers.json");
    writeFileSync(
      solvers,
      JSON.stringify({ z3: { path: realpathSync(found.path), sha256: found.sha256 } }),
      { mode: 0o600 },
    );
    process.env[SOLVER_CONFIG_ENV] = solvers;
    process.env[KEY_PATH_ENV] = join(work, "evaluator");
    return fn(work);
  } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    rmSync(work, { recursive: true, force: true });
  }
}

function proveWasm(
  work: string,
  wasmBytes: Uint8Array,
  funcName: string,
  specObj: unknown,
  extraArgs: readonly string[] = [],
): {
  status: number | null;
  receipt: LiveProveReceipt;
  rawStdout: string;
  wasmPath: string;
  specPath: string;
  gate: (receiptToCheck: unknown, minProved?: string) => { status: number | null; report: CoverageReportJson };
} {
  const wasmPath = join(work, funcName + ".wasm");
  const specPath = join(work, funcName + ".spec.json");
  writeFileSync(wasmPath, wasmBytes);
  writeFileSync(specPath, JSON.stringify(specObj), "utf8");
  const proved = runCli([
    "--experimental=prove",
    "prove",
    "--target",
    "wasm32",
    "--wasm",
    wasmPath,
    "--func",
    funcName,
    "--spec",
    specPath,
    "--solver",
    "z3",
    "--no-cache",
    ...extraArgs,
  ]);
  const receipt = JSON.parse(proved.stdout) as LiveProveReceipt;
  const gate = (receiptToCheck: unknown, minProved: string = "100") => {
    const proofPath = join(work, funcName + ".receipt.json");
    writeFileSync(proofPath, JSON.stringify(receiptToCheck), "utf8");
    const rep = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--wasm",
      wasmPath,
      "--proof",
      proofPath,
      "--spec",
      specPath,
      "--min-proved",
      minProved,
    ]);
    return { status: rep.status, report: JSON.parse(rep.stdout) as CoverageReportJson };
  };
  return { status: proved.status, receipt, rawStdout: proved.stdout, wasmPath, specPath, gate };
}

const noZ3 = attestSolverBinary("z3").path === null && process.env["ZERO_REQUIRE_Z3"] !== "1";

test("issue #863: live zero prove receipt passes --min-proved 100 on a branch-free wasm function", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const { status, receipt, rawStdout, gate } = proveWasm(work, INC_WASM, "inc", INC_SPEC);
    assert.equal(status, 0, rawStdout);
    const v2 = validateProveReportV2(rawStdout);
    assert.equal(v2.ok, true, v2.ok ? "" : v2.message);
    assert.equal(receipt.verdict, "PROVED");
    assert.equal(receipt.path_coverage.mode, "entry-witness");
    assert.equal(receipt.path_coverage.feasible_insns.length, 3);
    assert.deepEqual(receipt.path_coverage.feasible_arms, []);
    assert.deepEqual(receipt.path_coverage.infeasible_arms, []);
    assert.deepEqual(receipt.path_coverage.unknown_arms, []);
    assert.ok(typeof receipt.seal === "string" && receipt.seal.startsWith("hmac-sha256:"));

    const rep = gate(receipt, "100");
    assert.deepEqual(rep.report.audits.map((a) => [a.status, a.reason]), [["proved", "ok"]]);
    assert.deepEqual(rep.report.proved.bytes, { covered: 5, total: 5, pct: 100 });
    assert.equal(rep.report.routines[0]!.all_instructions_proved, true);
    assert.equal(rep.status, 0);
  });
});

test("negative: editing path_coverage on a live receipt without resealing fails audit with 0 proved bytes", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const { status, receipt, gate } = proveWasm(work, INC_WASM, "inc", INC_SPEC);
    assert.equal(status, 0);

    const map = buildWasmCoverageMap(INC_WASM, "wasm32-core", "inc.wasm");
    assert.equal(map.ok, true);
    if (!map.ok) throw new Error("unreachable");

    // Tamper with path_coverage without resealing: must fail seal verification and earn 0 bytes.
    const editedPc = buildEntryWitnessPathCoverage({
      feasibleInsns: map.map.routines[0]!.insns.slice(0, 2).map((i) => i.image_offset),
      feasibleArms: [],
      infeasibleArms: [],
      unknownArms: [],
    });
    const unsealed = gate({ ...receipt, path_coverage: editedPc }, "1");
    assert.equal(unsealed.status, 1);
    assert.equal(unsealed.report.audits[0]!.status, "claimed");
    assert.equal(unsealed.report.audits[0]!.reason, "unsealed-or-invalid-seal");
    assert.equal(unsealed.report.proved.bytes.covered, 0);

    // Control: resealing with the evaluator key passes at the edited coverage level.
    const key = openEvaluatorKey();
    assert.equal(key.ok, true);
    if (!key.ok) throw new Error("unreachable");
    const edited = { ...receipt, path_coverage: editedPc };
    const resealed = gate(
      { ...edited, seal: computeProofReceiptSeal(edited as unknown as ProofSealPayload, key.key) },
      "50",
    );
    assert.equal(resealed.status, 0);
    assert.equal(resealed.report.proved.bytes.covered, 4);
  });
});

test("negative: vacuous spec emits routine-only and never earns proof-coverage bytes", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const vacuousSpec = {
      ...INC_SPEC,
      requires: [
        { op: "ult", a: xParam, b: { op: "lit", sort: "u32", v: 5 } },
        { op: "ugt", a: xParam, b: { op: "lit", sort: "u32", v: 10 } },
      ],
    };
    const { status, receipt, gate } = proveWasm(work, INC_WASM, "inc", vacuousSpec);
    assert.equal(status, 1);
    assert.equal(receipt.ok, false);
    assert.equal(receipt.verdict, "VACUOUS");
    assert.equal(receipt.path_coverage.mode, "routine-only");
    assert.deepEqual(receipt.path_coverage.feasible_insns, []);
    assert.equal(receipt.seal, null);

    const rep = gate(receipt, "1");
    assert.equal(rep.status, 1);
    assert.equal(rep.report.audits[0]!.status, "rejected");
    assert.equal(rep.report.audits[0]!.reason, "verdict-not-proved");
    assert.equal(rep.report.proved.bytes.covered, 0);
  });
});

test("negative: refuted proof emits routine-only and never earns proof-coverage bytes", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const wrongSpec = {
      ...INC_SPEC,
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: xParam, b: { op: "lit", sort: "u32", v: 2 } } }],
    };
    const { status, receipt, gate } = proveWasm(work, INC_WASM, "inc", wrongSpec);
    assert.equal(status, 1);
    assert.equal(receipt.ok, false);
    assert.equal(receipt.verdict, "REFUTED");
    assert.equal(receipt.path_coverage.mode, "routine-only");
    assert.deepEqual(receipt.path_coverage.feasible_insns, []);
    assert.equal(receipt.seal, null);

    const rep = gate(receipt, "1");
    assert.equal(rep.status, 1);
    assert.equal(rep.report.audits[0]!.status, "rejected");
    assert.equal(rep.report.proved.bytes.covered, 0);
  });
});

test("branching wasm if/else: both arms feasible earn 100% bytes and 2/2 branches; infeasible arm under requires is excluded from bytes", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const map = buildWasmCoverageMap(BRANCH_IF_WASM, "wasm32-core", "bfn.wasm");
    assert.equal(map.ok, true);
    if (!map.ok) throw new Error("unreachable");
    const routine = map.map.routines[0]!;
    assert.equal(routine.branches.length, 1);
    const ifOffset = routine.branches[0]!.image_offset;

    // 1. Both arms feasible
    const specBoth = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "ite",
            cond: { op: "ugt", a: xParam, b: { op: "lit", sort: "u32", v: 0 } },
            then: { op: "add", a: xParam, b: { op: "lit", sort: "u32", v: 1 } },
            else: { op: "lit", sort: "u32", v: 0 },
          },
        },
      ],
    };
    const both = proveWasm(work, BRANCH_IF_WASM, "bfn", specBoth);
    assert.equal(both.status, 0, both.rawStdout);
    assert.equal(both.receipt.path_coverage.mode, "entry-witness");
    assert.deepEqual(both.receipt.path_coverage.feasible_arms, [
      { image_offset: ifOffset, arm: 0 },
      { image_offset: ifOffset, arm: 1 },
    ]);
    assert.deepEqual(both.receipt.path_coverage.infeasible_arms, []);
    assert.deepEqual(both.receipt.path_coverage.unknown_arms, []);
    const bothRep = both.gate(both.receipt, "100");
    assert.equal(bothRep.status, 0);
    assert.deepEqual(bothRep.report.proved.bytes, { covered: 14, total: 14, pct: 100 });
    assert.equal(bothRep.report.proved.branches.covered, 2);
    assert.equal(bothRep.report.proved.branches.infeasible_under_spec, 0);
    assert.equal(bothRep.report.proved.branches.total, 2);

    // 2. Requires x > 0: else arm (arm 0) and its 2-byte `i32.const 0` are infeasible
    const specPos = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ugt", a: xParam, b: { op: "lit", sort: "u32", v: 0 } }],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: { op: "add", a: xParam, b: { op: "lit", sort: "u32", v: 1 } },
        },
      ],
    };
    const pos = proveWasm(work, BRANCH_IF_WASM, "bfn", specPos);
    assert.equal(pos.status, 0, pos.rawStdout);
    assert.equal(pos.receipt.path_coverage.mode, "entry-witness");
    assert.deepEqual(pos.receipt.path_coverage.feasible_arms, [{ image_offset: ifOffset, arm: 1 }]);
    assert.deepEqual(pos.receipt.path_coverage.infeasible_arms, [{ image_offset: ifOffset, arm: 0 }]);
    assert.deepEqual(pos.receipt.path_coverage.unknown_arms, []);
    const posRep = pos.gate(pos.receipt, "80");
    assert.equal(posRep.status, 0);
    assert.equal(posRep.report.proved.bytes.covered, 12);
    assert.equal(posRep.report.proved.bytes.total, 14);
    assert.equal(posRep.report.proved.branches.covered, 1);
    assert.equal(posRep.report.proved.branches.infeasible_under_spec, 1);
    assert.equal(posRep.report.proved.branches.total, 2);
  });
});

test("wasm select: classifies both arms soundly when feasible and when one arm is infeasible", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const map = buildWasmCoverageMap(SELECT_WASM, "wasm32-core", "sel.wasm");
    assert.equal(map.ok, true);
    if (!map.ok) throw new Error("unreachable");
    const selOffset = map.map.routines[0]!.branches[0]!.image_offset;

    const specBoth = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "ite",
            cond: { op: "ne", a: xParam, b: { op: "lit", sort: "u32", v: 0 } },
            then: { op: "lit", sort: "u32", v: 10 },
            else: { op: "lit", sort: "u32", v: 20 },
          },
        },
      ],
    };
    const both = proveWasm(work, SELECT_WASM, "sel", specBoth);
    assert.equal(both.status, 0, both.rawStdout);
    assert.deepEqual(both.receipt.path_coverage.feasible_arms, [
      { image_offset: selOffset, arm: 0 },
      { image_offset: selOffset, arm: 1 },
    ]);
    const bothRep = both.gate(both.receipt, "100");
    assert.equal(bothRep.status, 0);
    assert.deepEqual(bothRep.report.proved.bytes, { covered: 7, total: 7, pct: 100 });
    assert.equal(bothRep.report.proved.branches.covered, 2);

    const specNonZero = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ne", a: xParam, b: { op: "lit", sort: "u32", v: 0 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 10 } }],
    };
    const nz = proveWasm(work, SELECT_WASM, "sel", specNonZero);
    assert.equal(nz.status, 0, nz.rawStdout);
    assert.deepEqual(nz.receipt.path_coverage.feasible_arms, [{ image_offset: selOffset, arm: 1 }]);
    assert.deepEqual(nz.receipt.path_coverage.infeasible_arms, [{ image_offset: selOffset, arm: 0 }]);
    const nzRep = nz.gate(nz.receipt, "100");
    assert.equal(nzRep.status, 0);
    assert.equal(nzRep.report.proved.branches.covered, 1);
    assert.equal(nzRep.report.proved.branches.infeasible_under_spec, 1);
  });
});

test("negative: live unknown arm under tight --rlimit never earns bytes or branch credit", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const map = buildWasmCoverageMap(HARD_BRANCH_WASM, "wasm32-core", "hard.wasm");
    assert.equal(map.ok, true);
    if (!map.ok) throw new Error("unreachable");
    const routine = map.map.routines[0]!;
    const ifOffset = routine.branches[0]!.image_offset;
    const thenInsnOffset = routine.insns.find((i) => i.image_offset > ifOffset)!.image_offset;

    const spec = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "x", kind: "int", sort: "u32" },
        { name: "y", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    };
    const res = proveWasm(work, HARD_BRANCH_WASM, "hard", spec, ["--rlimit", "50"]);
    assert.equal(res.status, 0, res.rawStdout);
    assert.equal(res.receipt.verdict, "PROVED");
    assert.equal(res.receipt.path_coverage.mode, "entry-witness");
    // Under rlimit 50, the nonlinear equality arm (arm 1) cannot be decided by Z3 -> must land in unknown_arms
    assert.ok(
      res.receipt.path_coverage.unknown_arms.some((a) => a.image_offset === ifOffset && a.arm === 1),
      "expected nonlinear arm 1 to be classified as unknown_arms: " + JSON.stringify(res.receipt.path_coverage),
    );
    assert.equal(
      res.receipt.path_coverage.feasible_arms.some((a) => a.image_offset === ifOffset && a.arm === 1),
      false,
    );
    assert.equal(
      res.receipt.path_coverage.infeasible_arms.some((a) => a.image_offset === ifOffset && a.arm === 1),
      false,
    );
    // The instruction inside the unknown `then` arm MUST NOT be in feasible_insns!
    assert.equal(res.receipt.path_coverage.feasible_insns.includes(thenInsnOffset), false);

    const rep = res.gate(res.receipt, "100");
    assert.equal(rep.status, 1);
    assert.equal(rep.report.audits[0]!.status, "proved");
    assert.ok(rep.report.proved.bytes.covered < rep.report.proved.bytes.total);
    assert.ok(rep.report.proved.branches.covered < rep.report.proved.branches.total);
  });
});

test("unit: unknown arm, cutpoint arm, and crosscheck disagreement never earn credit", async () => {
  const plan: EntryWitnessPlan = {
    offsetsAreAbsolute: false,
    unconditionalInsns: [0, 4],
    entryPaths: [
      { insns: [0, 4, 8], arms: [{ image_offset: 4, arm: 1 }], smt2: "QUERY_ARM_1", truncatedByApprox: false },
      { insns: [0, 4, 12], arms: [{ image_offset: 4, arm: 0 }], smt2: "QUERY_ARM_0", truncatedByApprox: false },
    ],
    selectArmQueries: [],
    armPrefixQueries: [],
    allBranchArms: [
      { image_offset: 4, arm: 0 },
      { image_offset: 4, arm: 1 },
      { image_offset: 20, arm: 0 },
      { image_offset: 20, arm: 1 },
    ],
    mayReachViaCutpointOrApprox: [
      { image_offset: 20, arm: 0 },
      { image_offset: 20, arm: 1 },
    ],
  };

  const stubResult = (status: "sat" | "unsat" | "unknown"): SmtCheckResult => ({
    status,
    ms: 1,
    detail: status,
  });

  // 1. Arm 1 is sat, Arm 0 is unknown, offset 20 is behind a cutpoint -> only Arm 1 & insn 8 earn credit.
  const pcSync = evaluateEntryWitnessPlanSync({
    plan,
    sliceOffset: 0x100,
    solver: "z3",
    timeoutMs: 1000,
    runQuery: (_solver, smt2) => (smt2 === "QUERY_ARM_1" ? stubResult("sat") : stubResult("unknown")),
  });
  assert.equal(pcSync.mode, "entry-witness");
  assert.deepEqual(pcSync.feasible_insns, [0x100, 0x104, 0x108]);
  assert.deepEqual(pcSync.feasible_arms, [{ image_offset: 0x104, arm: 1 }]);
  assert.deepEqual(pcSync.infeasible_arms, []);
  assert.deepEqual(pcSync.unknown_arms, [
    { image_offset: 0x104, arm: 0 },
    { image_offset: 0x114, arm: 0 },
    { image_offset: 0x114, arm: 1 },
  ]);

  // 2. Async crosscheck disagreement (z3 says sat, bitwuzla says unsat) -> fails closed to unknown!
  const pcDisagree = await evaluateEntryWitnessPlanAsync({
    plan,
    sliceOffset: 0x100,
    solver: "z3",
    solverMode: "single",
    secondarySolver: "bitwuzla",
    crosscheckSolver: true,
    timeoutMs: 1000,
    startQuery: (solver, _smt2) => ({
      solver,
      promise: Promise.resolve(stubResult(solver === "z3" ? "sat" : "unsat")),
      cancel: () => {},
    }),
  });
  assert.deepEqual(pcDisagree.feasible_insns, [0x100, 0x104]);
  assert.deepEqual(pcDisagree.feasible_arms, []);
  assert.deepEqual(pcDisagree.infeasible_arms, []);
  assert.equal(pcDisagree.unknown_arms.length, 4);
});

test("native linux-x86_64 ELF routine: live zero prove earns entry-witness coverage with slice_offset shifting", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const projDir = join(work, "x64-proj");
    // test rdi, rdi (3B); je +6 (2B); mov eax, 1 (5B); ret (1B); xor eax, eax (2B); ret (1B) => 14B
    const hex = "48 85 ff 74 06 b8 01 00 00 00 c3 31 c0 c3";
    const created = runCli(["new", projDir, "--template", "elf64-pie", "--leaf", hex]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) throw new Error("unreachable");
    const built = buildProjectCoverageMap(loaded.project);
    assert.equal(built.ok, true);
    if (!built.ok) throw new Error("unreachable");
    const routine = built.map.routines[0]!;
    assert.ok(routine.file_offset > 0, "ELF routine has non-zero file_offset");

    const specPath = join(work, "x64-spec.json");
    const spec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [{ op: "ugt", a: xParam, b: { op: "lit", sort: "u64", v: 0 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 1 } }],
    };
    writeFileSync(specPath, JSON.stringify(spec), "utf8");

    const appHexPath = join(work, "app.hex");
    const appHex = Array.from(loaded.project.app)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    writeFileSync(appHexPath, appHex + "\n", "utf8");

    const proved = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      appHexPath,
      "--offset",
      String(routine.file_offset),
      "--length",
      String(routine.used_length),
      "--spec",
      specPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(proved.status, 0, proved.stderr || proved.stdout);
    const receipt = JSON.parse(proved.stdout) as LiveProveReceipt;
    assert.equal(receipt.verdict, "PROVED");
    assert.equal(receipt.path_coverage.mode, "entry-witness");
    const jeImageOffset = routine.file_offset + 3;
    assert.deepEqual(receipt.path_coverage.feasible_arms, [{ image_offset: jeImageOffset, arm: 0 }]);
    assert.deepEqual(receipt.path_coverage.infeasible_arms, [{ image_offset: jeImageOffset, arm: 1 }]);

    const proofPath = join(work, "x64-receipt.json");
    writeFileSync(proofPath, proved.stdout, "utf8");
    const rep = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--proof",
      proofPath,
      "--spec",
      specPath,
      "--min-proved",
      "75",
    ]);
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    const rj = JSON.parse(rep.stdout) as CoverageReportJson;
    assert.deepEqual(rj.audits.map((a) => [a.status, a.reason]), [["proved", "ok"]]);
    // Reachable: test(3) + je(2) + mov(5) + ret(1) = 11 bytes; dead zero_path: xor(2) + ret(1) = 3 bytes
    assert.equal(rj.proved.bytes.covered, 11);
    assert.equal(rj.proved.bytes.total, 14);
    assert.equal(rj.proved.branches.covered, 1);
    assert.equal(rj.proved.branches.infeasible_under_spec, 1);
    assert.equal(rj.proved.branches.total, 2);
  });
});

test("negative: wasm loop cutpoint branches stay in unknown_arms and never earn cutpoint-SAT credit", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const map = buildWasmCoverageMap(LOOP_COUNTDOWN_WASM, "wasm32-core", "countdown.wasm");
    assert.equal(map.ok, true);
    if (!map.ok) throw new Error("unreachable");
    const routine = map.map.routines[0]!;
    const ifOffset = routine.branches[0]!.image_offset;
    const cutOffset = routine.insns[0]!.image_offset;

    const spec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
    };
    const hintsPath = join(work, "countdown.hints.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        invariants: [
          {
            offset: cutOffset,
            expr: { op: "ule", a: { op: "reg", name: "local0", sort: "u32" }, b: xParam },
            ranking: { op: "zext", target: "u64", x: { op: "reg", name: "local0", sort: "u32" } },
          },
        ],
      }),
      "utf8",
    );

    const res = proveWasm(work, LOOP_COUNTDOWN_WASM, "countdown", spec, ["--hints", hintsPath]);
    assert.equal(res.status, 0, res.rawStdout);
    assert.equal(res.receipt.verdict, "PROVED");
    assert.equal(res.receipt.path_coverage.mode, "entry-witness");
    // Entry stops at the loop cutpoint: only the cutpoint entry instruction is entry-witnessed;
    // the loop body branch arms MUST be in unknown_arms (never feasible_arms or infeasible_arms).
    assert.deepEqual(res.receipt.path_coverage.feasible_insns, [cutOffset]);
    assert.deepEqual(res.receipt.path_coverage.feasible_arms, []);
    assert.deepEqual(res.receipt.path_coverage.infeasible_arms, []);
    assert.deepEqual(res.receipt.path_coverage.unknown_arms, [
      { image_offset: ifOffset, arm: 0 },
      { image_offset: ifOffset, arm: 1 },
    ]);

    const rep = res.gate(res.receipt, "100");
    assert.equal(rep.status, 1);
    assert.equal(rep.report.audits[0]!.status, "proved");
    assert.equal(rep.report.proved.bytes.covered, 2);
    assert.equal(rep.report.proved.branches.covered, 0);
    assert.equal(rep.report.proved.branches.infeasible_under_spec, 0);
  });
});

test("native linux-aarch64 ELF routine: live zero prove earns entry-witness coverage with slice_offset shifting", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    const projDir = join(work, "arm64-proj");
    // cbz x0, +12 (4B); movz x0, #1 (4B); ret (4B); movz x0, #0 (4B); ret (4B) => 20B
    const hex = "60 00 00 b4 20 00 80 d2 c0 03 5f d6 00 00 80 d2 c0 03 5f d6";
    const created = runCli(["new", projDir, "--template", "elf64-pie-arm64", "--leaf", hex]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) throw new Error("unreachable");
    const built = buildProjectCoverageMap(loaded.project);
    assert.equal(built.ok, true);
    if (!built.ok) throw new Error("unreachable");
    const routine = built.map.routines[0]!;
    assert.ok(routine.file_offset > 0, "ARM64 ELF routine has non-zero file_offset");

    const specPath = join(work, "arm64-spec.json");
    const spec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [{ op: "ugt", a: xParam, b: { op: "lit", sort: "u64", v: 0 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 1 } }],
    };
    writeFileSync(specPath, JSON.stringify(spec), "utf8");

    const appHexPath = join(work, "arm64-app.hex");
    const appHex = Array.from(loaded.project.app)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    writeFileSync(appHexPath, appHex + "\n", "utf8");

    const proved = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "linux-aarch64",
      "--hex",
      appHexPath,
      "--offset",
      String(routine.file_offset),
      "--length",
      String(routine.used_length),
      "--spec",
      specPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(proved.status, 0, proved.stderr || proved.stdout);
    const receipt = JSON.parse(proved.stdout) as LiveProveReceipt;
    assert.equal(receipt.verdict, "PROVED");
    assert.equal(receipt.path_coverage.mode, "entry-witness");
    const cbzImageOffset = routine.file_offset;
    assert.deepEqual(receipt.path_coverage.feasible_arms, [{ image_offset: cbzImageOffset, arm: 0 }]);
    assert.deepEqual(receipt.path_coverage.infeasible_arms, [{ image_offset: cbzImageOffset, arm: 1 }]);

    const proofPath = join(work, "arm64-receipt.json");
    writeFileSync(proofPath, proved.stdout, "utf8");
    const rep = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--proof",
      proofPath,
      "--spec",
      specPath,
      "--min-proved",
      "60",
    ]);
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    const rj = JSON.parse(rep.stdout) as CoverageReportJson;
    assert.deepEqual(rj.audits.map((a) => [a.status, a.reason]), [["proved", "ok"]]);
    // Reachable: cbz(4) + movz #1(4) + ret(4) = 12 bytes; dead zero_path: movz #0(4) + ret(4) = 8 bytes
    assert.equal(rj.proved.bytes.covered, 12);
    assert.equal(rj.proved.bytes.total, 20);
    assert.equal(rj.proved.branches.covered, 1);
    assert.equal(rj.proved.branches.infeasible_under_spec, 1);
    assert.equal(rj.proved.branches.total, 2);
  });
});

test("negative: x86-64 disjoint_pairs with equal non-empty pointers stays VACUOUS with 0 coverage bytes", { skip: noZ3 }, () => {
  withPinnedZ3Env((work) => {
    // 1. Direct x86-64 emitter + solver check: RoutineSpec with disjointPairs: [["dst", "src"]]
    //    and requires forcing dst == src on non-empty 4-byte spans MUST be classified VACUOUS
    //    and rejected by isEligibleForEntryWitness (never crediting entry-witness bytes).
    const equalPtrSpec: RoutineSpec = {
      schema: "zerolang-spec-v1",
      contractId: "core/disjoint_equal_ptr",
      params: [
        { name: "dst", kind: "ptr", elem: "u8", access: "write", spanExpr: null, spanParam: null, fixedSpan: 4, nullable: false, abiReg: "rdi" },
        { name: "src", kind: "ptr", elem: "u8", access: "read", spanExpr: null, spanParam: null, fixedSpan: 4, nullable: false, abiReg: "rsi" },
      ],
      returns: [{ name: "r", sort: "u64", abiReg: "rax" }],
      lets: [],
      folds: [],
      requires: [
        { op: "cmp", cmpOp: "eq", a: { op: "param", name: "dst" }, b: { op: "param", name: "src" } },
      ],
      ensures: [
        { op: "cmp", cmpOp: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false } },
      ],
      stackBytes: 0,
      redZoneBytes: 0,
      disjointPairs: [["dst", "src"]],
    };
    const emitted = emitX64ProofVcs([0x31, 0xc0, 0xc3], equalPtrSpec, null);
    assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
    if (!emitted.ok) throw new Error("unreachable");
    const evidence: SolvedQueryRecord[] = [];
    const batch = solveVcBatchWithEvidence({
      solver: "z3",
      vcs: emitted.vcs,
      timeoutMs: 10_000,
      evidenceSink: evidence,
    });
    assert.equal(batch.ok, false);
    assert.equal(batch.verdict, "VACUOUS");
    assert.equal(
      isEligibleForEntryWitness({ ok: batch.ok, verdict: batch.verdict, smtOnlyGate: false, vcResults: batch.vcResults }),
      false,
    );

    // 2. Live CLI end-to-end: contracted x86-64 branching routine where `disjoint_pairs: [["rdi", "rsi"]]`
    //    makes the `cmp rdi, rsi; je equal_path` arm infeasible (whereas without `disjoint_pairs`
    //    `r == 1` would be REFUTED and `equal_path` would be feasible).
    const projDir = join(work, "x64-disjoint-contract");
    // cmp rdi, rsi (3B); je +6 (2B); mov eax, 1 (5B); ret (1B); xor eax, eax (2B); ret (1B) => 14B
    const branchBytes = [0x48, 0x39, 0xf7, 0x74, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3];
    const hex = branchBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    const created = runCli(["new", projDir, "--template", "elf64-pie", "--leaf", hex]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) throw new Error("unreachable");
    const built = buildProjectCoverageMap(loaded.project);
    assert.equal(built.ok, true);
    if (!built.ok) throw new Error("unreachable");
    const routine = built.map.routines[0]!;
    const codeSha = "sha256:" + createHash("sha256").update(Uint8Array.from(branchBytes)).digest("hex");

    const contractPath = join(work, "contract.json");
    writeFileSync(
      contractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "core/disjoint_branch",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        verification_mode: "self_verified",
        code_sha256: codeSha,
        code_bytes: branchBytes.length,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [
            {
              reg: "rdi",
              name: "dst",
              kind: "ptr",
              access: "write",
              regions: ["scratch", "arena", "stack"],
              span_bytes: { op: "const", value: 4 },
              align: 1,
              nullable: false,
            },
            {
              reg: "rsi",
              name: "src",
              kind: "ptr",
              access: "read",
              regions: ["buf", "scratch", "arena", "stack"],
              span_bytes: { op: "const", value: 4 },
              align: 1,
              nullable: false,
            },
          ],
          returns: [
            { reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 1 },
          ],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: {
          side_effect_class: "mem_write",
          disjoint_pairs: [["rdi", "rsi"]],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line", max_iterations: null },
      }),
      "utf8",
    );

    const specPath = join(work, "spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 1 } },
        ],
      }),
      "utf8",
    );

    const appHexPath = join(work, "app.hex");
    const appHex = Array.from(loaded.project.app)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    writeFileSync(appHexPath, appHex + "\n", "utf8");

    const proved = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      appHexPath,
      "--offset",
      String(routine.file_offset),
      "--length",
      String(routine.used_length),
      "--contract",
      contractPath,
      "--spec",
      specPath,
      "--solver",
      "z3",
      "--no-cache",
    ]);
    assert.equal(proved.status, 0, proved.stderr || proved.stdout);
    const receipt = JSON.parse(proved.stdout) as LiveProveReceipt;
    assert.equal(receipt.ok, true, proved.stdout);
    assert.equal(receipt.verdict, "PROVED", proved.stdout);
    assert.equal(receipt.path_coverage.mode, "entry-witness");
    const jeImageOffset = routine.file_offset + 3;
    assert.deepEqual(receipt.path_coverage.feasible_arms, [{ image_offset: jeImageOffset, arm: 0 }]);
    assert.deepEqual(receipt.path_coverage.infeasible_arms, [{ image_offset: jeImageOffset, arm: 1 }]);

    const proofPath = join(work, "disjoint-branch-receipt.json");
    writeFileSync(proofPath, proved.stdout, "utf8");
    const rep = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--proof",
      proofPath,
      "--spec",
      specPath,
      "--contract",
      contractPath,
      "--min-proved",
      "75",
    ]);
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    const rj = JSON.parse(rep.stdout) as CoverageReportJson;
    assert.deepEqual(rj.audits.map((a) => [a.status, a.reason]), [["proved", "ok"]]);
    // Equal-pointer arm (xor eax, eax; ret = 3B) is infeasible under disjoint_pairs and earns 0 bytes.
    assert.equal(rj.proved.bytes.covered, 11);
    assert.equal(rj.proved.bytes.total, 14);
    assert.equal(rj.proved.branches.covered, 1);
    assert.equal(rj.proved.branches.infeasible_under_spec, 1);
    assert.equal(rj.proved.branches.total, 2);
  });
});

test("wasm32 entry-witness coverage plan counts select-arm queries against aggregate VC budget and fails closed even with --solver none", () => {
  const encodeUleb = (n: number): number[] => {
    const out: number[] = [];
    let v = n;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v !== 0) b |= 0x80;
      out.push(b);
    } while (v !== 0);
    return out;
  };

  // Build valid Wasm module exporting `selmany(i32) -> i32` with 350 `select` instructions
  // (1752 instructions < MAX_ACYCLIC_STEPS = 4096, 1 symbolic exit, 700 select-arm coverage queries).
  const bodyPayload: number[] = [0x00]; // 0 local groups
  for (let i = 0; i < 350; i++) {
    bodyPayload.push(0x41, 0x01, 0x41, 0x02, 0x20, 0x00, 0x1b, 0x1a); // i32.const 1; i32.const 2; local.get 0; select; drop
  }
  bodyPayload.push(0x20, 0x00, 0x0b); // local.get 0; end
  const codeSectionPayload: number[] = [0x01, ...encodeUleb(bodyPayload.length), ...bodyPayload];
  const wasmNums: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x0b, 0x01, 0x07, 0x73, 0x65, 0x6c, 0x6d, 0x61, 0x6e, 0x79, 0x00, 0x00,
    0x0a, ...encodeUleb(codeSectionPayload.length), ...codeSectionPayload,
  ];
  const wasmBytes = Uint8Array.from(wasmNums);

  // Large valid precondition (~115 KB in SMT-LIB2, well within MAX_TERM_CHARS and MAX_VC_CHARS):
  // proof VCs alone stay ~230 KB (<< 64 MiB), while 700 select-arm queries exceed MAX_TOTAL_SMT_CHARS (64 MiB).
  const largeRequires: unknown[] = [];
  for (let i = 0; i < 3200; i++) {
    largeRequires.push({
      op: "ne",
      a: { op: "param", name: "x" },
      b: { op: "lit", sort: "u32", v: i + 1 },
    });
  }
  const bigSpecJson = {
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: largeRequires,
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
  };
  const checkedBig = parseAndValidateSpec(JSON.stringify(bigSpecJson), null);
  assert.equal(checkedBig.ok, true, checkedBig.ok ? "" : checkedBig.message);
  if (!checkedBig.ok) return;

  // Direct emitter check: must fail closed with `prove-vc-budget`.
  const emittedBig = emitWasm32ProofVcs(wasmNums, "selmany", checkedBig.spec, null);
  assert.equal(emittedBig.ok, false, "expected aggregate entry-witness query budget to fail closed");
  if (!emittedBig.ok) {
    assert.equal(emittedBig.code, "prove-vc-budget");
  }

  // CLI check with `--solver none`: must also fail closed before running any solver.
  const work = mkdtempSync(join(tmpdir(), "zl-wasm-cov-budget-"));
  try {
    const wasmPath = join(work, "selmany.wasm");
    const specPath = join(work, "selmany.spec.json");
    writeFileSync(wasmPath, wasmBytes);
    writeFileSync(specPath, JSON.stringify(bigSpecJson), "utf8");
    const cliRes = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm32",
      "--wasm",
      wasmPath,
      "--func",
      "selmany",
      "--spec",
      specPath,
      "--solver",
      "none",
      "--no-cache",
    ]);
    assert.equal(cliRes.status, 1, cliRes.stdout + cliRes.stderr);
    const parsed = JSON.parse(cliRes.stdout) as { ok?: boolean; code?: string };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, "prove-vc-budget");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  // Positive control: same 350-select Wasm function with a small precondition stays within budget.
  const checkedSmall = parseAndValidateSpec(
    JSON.stringify({
      ...bigSpecJson,
      requires: [{ op: "ne", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 1 } }],
    }),
    null,
  );
  assert.equal(checkedSmall.ok, true);
  if (!checkedSmall.ok) return;
  const emittedSmall = emitWasm32ProofVcs(wasmNums, "selmany", checkedSmall.spec, null);
  assert.equal(emittedSmall.ok, true, emittedSmall.ok ? "" : emittedSmall.message);
  if (emittedSmall.ok) {
    assert.ok(emittedSmall.pathCoveragePlan !== null && emittedSmall.pathCoveragePlan !== undefined);
    assert.equal(emittedSmall.pathCoveragePlan.selectArmQueries.length, 700);
  }
});

test("security review: wasm callee summaries and NaN over-approximation count as approximate, never exact coverage", { skip: noZ3 }, () => {
  const uleb = (n: number): number[] => {
    const out: number[] = [];
    let v = n >>> 0;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v !== 0) b |= 0x80;
      out.push(b);
    } while (v !== 0);
    return out;
  };
  const sec = (id: number, payload: readonly number[]): number[] => [id, ...uleb(payload.length), ...payload];
  const bodyOf = (raw: readonly number[]): number[] => [...uleb(raw.length), ...raw];
  const str = (s: string): number[] => [s.length, ...Array.from(s, (c) => c.charCodeAt(0))];

  // 1. Wasm callee summary over-approximation:
  //    func 0 ("callee"): (x: i32) -> i32 { i32.const 0; end } with weak summary `ret >= 0`
  //    func 1 ("caller"): (x: i32) -> i32 {
  //      local.get 0; call 0; i32.const 1; i32.eq;
  //      if (result i32) i32.const 42 else i32.const 0 end; end
  //    }
  //    `if` true-arm (`i32.const 42`) is UNREACHABLE in real execution, yet SAT under the weak summary.
  //    It must count as approximate (`unknown_arms`), NEVER exact (`feasible_arms` / `feasible_insns`).
  const calleeMod: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, 1, 0x7f, 1, 0x7f]),
    ...sec(3, [2, 0, 0]),
    ...sec(7, [2, ...str("callee"), 0x00, 0, ...str("caller"), 0x00, 1]),
    ...sec(10, [
      2,
      ...bodyOf([0x00, 0x41, 0x00, 0x0b]),
      ...bodyOf([
        0x00,
        0x20, 0x00, // local.get 0
        0x10, 0x00, // call 0 (callee summary!)
        0x41, 0x01, // i32.const 1
        0x46,       // i32.eq
        0x04, 0x7f, // if (result i32)
        0x41, 0x2a, //   i32.const 42 (UNREACHABLE!)
        0x05,       // else
        0x41, 0x00, //   i32.const 0
        0x0b,       // end
        0x0b,       // end
      ]),
    ]),
  ];
  const calleeSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
    }),
    null,
  );
  assert.equal(calleeSpecRes.ok, true);
  if (!calleeSpecRes.ok) return;

  const emittedCallee = emitWasm32ProofVcs(calleeMod, "caller", calleeSpecRes.spec, {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    regBindings: [],
    retBindings: [],
    invariants: [],
    wasmCalleeSummaries: [
      {
        funcIndex: 0,
        spec: calleeSpecRes.spec,
        assumed: false,
        specSha256: "0".repeat(64),
        hintsSha256: null,
        paramTypes: ["i32"],
        resultTypes: ["i32"],
        paramBindings: [{ param: "x", loc: "local0" }],
        retBindings: [{ result: "r", loc: "ret0" }],
      },
    ],
  });
  assert.equal(emittedCallee.ok, true, emittedCallee.ok ? "" : emittedCallee.message);
  if (!emittedCallee.ok) return;
  assert.ok(emittedCallee.pathCoveragePlan !== null && emittedCallee.pathCoveragePlan !== undefined);
  const pcCallee = evaluateEntryWitnessPlanSync({
    plan: emittedCallee.pathCoveragePlan,
    sliceOffset: 0,
    solver: "z3",
    timeoutMs: 5000,
    rlimit: 0,
  });
  assert.deepEqual(pcCallee.feasible_arms, [], "branches after wasm callee summary must never earn exact feasible_arms credit");
  assert.deepEqual(pcCallee.infeasible_arms, [], "branches after wasm callee summary must never be marked infeasible_arms");
  assert.equal(pcCallee.unknown_arms.length, 2, "both arms after wasm callee summary must be approximate (unknown_arms)");

  // 2. Wasm NaN over-approximation:
  //    `f32.add` emits a fresh unconstrained NaN symbol; branching on `(i32.reinterpret_f32(a + b) == 0x7fc01234)`
  //    must count as approximate (`unknown_arms`), NOT exact (`feasible_arms`).
  const sleb32 = (n: number): number[] => {
    const out: number[] = [];
    let v = n | 0;
    while (true) {
      const b = v & 0x7f;
      v >>= 7;
      if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
        out.push(b);
        break;
      }
      out.push(b | 0x80);
    }
    return out;
  };
  const nanWasmMod: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, 2, 0x7d, 0x7d, 1, 0x7f]),
    ...sec(3, [1, 0]),
    ...sec(7, [1, ...str("nan_branch"), 0x00, 0]),
    ...sec(10, [
      1,
      ...bodyOf([
        0x00,
        0x20, 0x00,       // local.get 0 (f32)
        0x20, 0x01,       // local.get 1 (f32)
        0x92,             // f32.add (introduces fresh NaN over-approximation!)
        0xbc,             // i32.reinterpret_f32
        0x41, ...sleb32(0x7fc01234), // i32.const 0x7fc01234
        0x46,             // i32.eq
        0x04, 0x7f,       // if (result i32)
        0x41, 0x01,       //   i32.const 1
        0x05,             // else
        0x41, 0x00,       //   i32.const 0
        0x0b,             // end
        0x0b,             // end
      ]),
    ]),
  ];
  const nanWasmSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
    }),
    null,
  );
  assert.equal(nanWasmSpec.ok, true, nanWasmSpec.ok ? "" : nanWasmSpec.message);
  if (!nanWasmSpec.ok) return;
  const emittedNanWasm = emitWasm32ProofVcs(nanWasmMod, "nan_branch", nanWasmSpec.spec, null, false, { fpModel: "ieee" });
  assert.equal(emittedNanWasm.ok, true, emittedNanWasm.ok ? "" : emittedNanWasm.message);
  if (!emittedNanWasm.ok) return;
  assert.ok(emittedNanWasm.pathCoveragePlan !== null && emittedNanWasm.pathCoveragePlan !== undefined);
  const pcNanWasm = evaluateEntryWitnessPlanSync({
    plan: emittedNanWasm.pathCoveragePlan,
    sliceOffset: 0,
    solver: "z3",
    timeoutMs: 5000,
    rlimit: 0,
  });
  assert.deepEqual(pcNanWasm.feasible_arms, [], "branches after wasm NaN over-approximation must never earn exact feasible_arms credit");
  assert.equal(pcNanWasm.unknown_arms.length, 2, "both arms after wasm NaN over-approximation must be approximate (unknown_arms)");

  // 3. Native x86-64 NaN over-approximation:
  //    addss xmm0, xmm1; movd eax, xmm0; cmp eax, 0x7fc01234; je .one; xor eax, eax; ret; .one: mov eax, 1; ret
  const x64NanBytes = [
    0xf3, 0x0f, 0x58, 0xc1,             // 00: addss xmm0, xmm1
    0x66, 0x0f, 0x7e, 0xc0,             // 04: movd eax, xmm0
    0x3d, 0x34, 0x12, 0xc0, 0x7f,       // 08: cmp eax, 0x7fc01234
    0x74, 0x03,                         // 0d: je +3 -> 0x12 (.one)
    0x31, 0xc0,                         // 0f: xor eax, eax
    0xc3,                               // 11: ret
    0xb8, 0x01, 0x00, 0x00, 0x00,       // 12: mov eax, 1
    0xc3,                               // 17: ret
  ];
  const nativeFpSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
    }),
    null,
  );
  assert.equal(nativeFpSpec.ok, true, nativeFpSpec.ok ? "" : nativeFpSpec.message);
  if (!nativeFpSpec.ok) return;
  const x64FpHints = {
    schema: "zerolang-proof-hints-v1" as const,
    target: "linux-x86_64" as const,
    regBindings: [
      { param: "a", reg: "xmm0" },
      { param: "b", reg: "xmm1" },
    ],
    retBindings: [{ result: "r", loc: "eax" }],
    invariants: [],
  };
  const emittedNanX64 = emitX64ProofVcs(x64NanBytes, nativeFpSpec.spec, x64FpHints, false, false, [], null, null, "ieee");
  assert.equal(emittedNanX64.ok, true, emittedNanX64.ok ? "" : emittedNanX64.message);
  if (!emittedNanX64.ok) return;
  assert.ok(emittedNanX64.pathCoveragePlan !== null && emittedNanX64.pathCoveragePlan !== undefined);
  const pcNanX64 = evaluateEntryWitnessPlanSync({
    plan: emittedNanX64.pathCoveragePlan,
    sliceOffset: 0,
    solver: "z3",
    timeoutMs: 5000,
    rlimit: 0,
  });
  assert.deepEqual(pcNanX64.feasible_arms, [], "branches after x64 NaN over-approximation must never earn exact feasible_arms credit");
  assert.equal(pcNanX64.unknown_arms.length, 2, "both arms after x64 NaN over-approximation must be approximate (unknown_arms)");

  // 4. Native AArch64 NaN over-approximation:
  //    fadd s0, s0, s1; fmov w0, s0; cbz w0, +8 (.z); mov w0, #1; ret; .z: ret
  const arm64NanBytes = [
    0x00, 0x28, 0x21, 0x1e, // 00: fadd s0, s0, s1
    0x00, 0x00, 0x26, 0x1e, // 04: fmov w0, s0
    0x40, 0x00, 0x00, 0x34, // 08: cbz w0, +8 -> 0x10 (.z)
    0x20, 0x00, 0x80, 0x52, // 0c: mov w0, #1
    0xc0, 0x03, 0x5f, 0xd6, // 10: ret
  ];
  const arm64FpHints = {
    schema: "zerolang-proof-hints-v1" as const,
    target: "linux-aarch64" as const,
    regBindings: [
      { param: "a", reg: "s0" },
      { param: "b", reg: "s1" },
    ],
    retBindings: [{ result: "r", loc: "w0" }],
    invariants: [],
  };
  const emittedNanArm64 = emitArm64ProofVcs(arm64NanBytes, nativeFpSpec.spec, arm64FpHints, false, false, [], null, null, "ieee");
  assert.equal(emittedNanArm64.ok, true, emittedNanArm64.ok ? "" : emittedNanArm64.message);
  if (!emittedNanArm64.ok) return;
  assert.ok(emittedNanArm64.pathCoveragePlan !== null && emittedNanArm64.pathCoveragePlan !== undefined);
  const pcNanArm64 = evaluateEntryWitnessPlanSync({
    plan: emittedNanArm64.pathCoveragePlan,
    sliceOffset: 0,
    solver: "z3",
    timeoutMs: 5000,
    rlimit: 0,
  });
  assert.deepEqual(pcNanArm64.feasible_arms, [], "branches after arm64 NaN over-approximation must never earn exact feasible_arms credit");
  assert.equal(pcNanArm64.unknown_arms.length, 2, "both arms after arm64 NaN over-approximation must be approximate (unknown_arms)");
});

