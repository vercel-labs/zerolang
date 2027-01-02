/**
 * Focused positive and negative tests for:
 *   1. Standard SMT-LIB2 `((_ to_fp eb sb) w)` bit-vector witness lowering (eliminating Z3-only
 *      `fp.to_ieee_bv` across x86-64, AArch64, and WebAssembly) + sound dead-witness pruning.
 *   2. `cvc5` as a third `ActiveSolver` (`--solver cvc5`, portfolio/crosscheck on FP and quantified
 *      VCs, deterministic `--rlimit`, unweakened counterexamples, receipt verification, policy
 *      `solver_crosschecked`, and fail-closed solver binary attestation).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import test from "node:test";

import {
  SOLVER_CONFIG_ENV,
  attestSolverBinary,
  hashBinaryFileSha256,
} from "../../src/experimental/prove/attestation.ts";
import { proveEquivOrig } from "../../src/experimental/prove/equiv-orig.ts";
import {
  buildFpToBvWitness,
  fpBitsToSmtLit,
  fpFromBvSmt,
  fpToBvWitnessConstraint,
  pruneDeadFpWitnesses,
  selectFpSmtLogic,
  upgradeSmtLogicForFp,
} from "../../src/experimental/prove/fp-smt.ts";
import {
  crosscheckSolversSideBySide,
  isBitwuzlaEligible,
  isCvc5Eligible,
  isSolverEligible,
  parseCvc5StatsOutput,
  raceSolversSideBySide,
  resolveSolver,
  resolveSolverPlan,
  runSmt2,
  solveVcBatchWithEvidenceAsync,
  sha256Smt,
  type ActiveSolver,
  type AsyncSolverHandle,
  type SmtCheckResult,
  type SolvedQueryRecord,
} from "../../src/experimental/prove/solver.ts";
import { emitArm64ProofVcs } from "../../src/experimental/prove/smt-arm64.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { parseAndValidateSpec, validateProveReportV2 } from "../../src/experimental/prove/schema.ts";
import { receiptToAssuranceInput } from "../../src/experimental/prove/policy-adapter.ts";
import { runCli } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const HAS_BW = spawnSync("bitwuzla", ["--version"], { encoding: "utf8" }).status === 0;
const HAS_CVC5 = spawnSync("cvc5", ["--version"], { encoding: "utf8" }).status === 0;

function buildWasmSingleFunc(
  params: readonly number[],
  results: readonly number[],
  bodyInsns: readonly number[],
): number[] {
  const typePayload = [0x01, 0x60, params.length, ...params, results.length, ...results];
  const funcPayload = [0x01, 0x00];
  const exportPayload = [0x01, 0x01, 0x66, 0x00, 0x00];
  const body = [0x00, ...bodyInsns, 0x0b];
  const codePayload = [0x01, body.length, ...body];
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, typePayload.length, ...typePayload,
    0x03, funcPayload.length, ...funcPayload,
    0x07, exportPayload.length, ...exportPayload,
    0x0a, codePayload.length, ...codePayload,
  ];
}

test("to_fp witness semantics: exact non-NaN bijection, signed-zero distinction, conservative NaN payloads, and Skolemized quantifiers", () => {
  const solvers: ActiveSolver[] = [];
  if (HAS_Z3) solvers.push("z3");
  if (HAS_BW) solvers.push("bitwuzla");
  if (HAS_CVC5) solvers.push("cvc5");

  // 1. Over all 2^32 f32 bit patterns: two witnesses w1, w2 bound to the same non-NaN FP term
  //    must be bit-for-bit equal (uniqueness / bijection), and NaN witnesses must satisfy fp.isNaN.
  const bijectionSmt = [
    "(set-logic QF_BVFP)",
    "(declare-const a (_ BitVec 32))",
    "(declare-const b (_ BitVec 32))",
    "(declare-const w1 (_ BitVec 32))",
    "(declare-const w2 (_ BitVec 32))",
    `(assert ${fpToBvWitnessConstraint("f32", "w1", `(fp.add RNE ${fpFromBvSmt("f32", "a")} ${fpFromBvSmt("f32", "b")})`)})`,
    `(assert ${fpToBvWitnessConstraint("f32", "w2", `(fp.add RNE ${fpFromBvSmt("f32", "a")} ${fpFromBvSmt("f32", "b")})`)})`,
    `(assert (not (fp.isNaN (fp.add RNE ${fpFromBvSmt("f32", "a")} ${fpFromBvSmt("f32", "b")}))))`,
    "(assert (not (= w1 w2)))",
    "(check-sat)",
  ].join("\n") + "\n";
  assert.equal(isBitwuzlaEligible(bijectionSmt), true);
  assert.equal(isCvc5Eligible(bijectionSmt), true);

  // 2. Signed zero distinction: (-0.0) + (-0.0) == -0.0 (#x80000000); unsound claim == +0.0 (#x00000000) MUST refute (sat).
  const negZeroExact = [
    "(set-logic QF_BVFP)",
    "(declare-const w (_ BitVec 32))",
    `(assert ${fpToBvWitnessConstraint("f32", "w", `(fp.add RNE ${fpBitsToSmtLit("f32", 0x80000000, 0)} ${fpBitsToSmtLit("f32", 0x80000000, 0)})`)})`,
    "(assert (not (= w #x80000000)))",
    "(check-sat)",
  ].join("\n") + "\n";
  const negZeroWrong = [
    "(set-logic QF_BVFP)",
    "(declare-const w (_ BitVec 32))",
    `(assert ${fpToBvWitnessConstraint("f32", "w", `(fp.add RNE ${fpBitsToSmtLit("f32", 0x80000000, 0)} ${fpBitsToSmtLit("f32", 0x80000000, 0)})`)})`,
    "(assert (not (= w #x00000000)))",
    "(check-sat)",
  ].join("\n") + "\n";

  // 3. Negative NaN payload test: unsound claim that Inf + (-Inf) produces canonical qNaN #x7fc00000 MUST refute (sat).
  const nanCanonicalWrong = [
    "(set-logic QF_BVFP)",
    "(declare-const w (_ BitVec 32))",
    `(assert ${fpToBvWitnessConstraint("f32", "w", `(fp.add RNE ${fpBitsToSmtLit("f32", 0x7f800000, 0)} ${fpBitsToSmtLit("f32", 0xff800000, 0)})`)})`,
    "(assert (not (= w #x7fc00000)))",
    "(check-sat)",
  ].join("\n") + "\n";
  // Positive NaN classification test: Inf + (-Inf) witness is guaranteed NaN (unsat).
  const nanIsNan = [
    "(set-logic QF_BVFP)",
    "(declare-const w (_ BitVec 32))",
    `(assert ${fpToBvWitnessConstraint("f32", "w", `(fp.add RNE ${fpBitsToSmtLit("f32", 0x7f800000, 0)} ${fpBitsToSmtLit("f32", 0xff800000, 0)})`)})`,
    "(assert (not (fp.isNaN ((_ to_fp 8 24) w))))",
    "(check-sat)",
  ].join("\n") + "\n";

  for (const s of solvers) {
    assert.equal(runSmt2(s, bijectionSmt, 10_000).status, "unsat", `${s}: non-NaN witness must be unique`);
    assert.equal(runSmt2(s, negZeroExact, 5_000).status, "unsat", `${s}: -0.0 + -0.0 must fix w = #x80000000`);
    assert.equal(runSmt2(s, negZeroWrong, 5_000).status, "sat", `${s}: claiming -0.0 + -0.0 == +0.0 must be refuted`);
    assert.equal(runSmt2(s, nanCanonicalWrong, 5_000).status, "sat", `${s}: claiming canonical NaN payload must be refuted`);
    assert.equal(runSmt2(s, nanIsNan, 5_000).status, "unsat", `${s}: NaN witness must always satisfy fp.isNaN`);
  }

  // 4. Quantified Skolem witness helper (`buildFpToBvWitness`) produces valid standard SMT-LIB2 with zero unbound variables.
  const skolem = buildFpToBvWitness(
    "f32",
    "sk_fp_0",
    "(fp.add RNE ((_ to_fp 8 24) (select mem qv_0)) ((_ to_fp 8 24) #x00000000))",
    [{ smtVar: "qv_0", smtSort: "(_ BitVec 64)" }],
  );
  assert.ok(skolem.decl.startsWith("(declare-fun sk_fp_0 ((_ BitVec 64)) (_ BitVec 32))"));
  assert.ok(skolem.constraint.startsWith("(forall ((qv_0 (_ BitVec 64))) (= ((_ to_fp 8 24) (sk_fp_0 qv_0))"));
  assert.equal(skolem.term, "(sk_fp_0 qv_0)");
  const quantSmt = [
    "(set-logic ALL)",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 32)))",
    skolem.decl,
    `(assert ${skolem.constraint})`,
    "(assert (= (select mem #x0000000000000000) #x3f800000))",
    `(assert (not (= (sk_fp_0 #x0000000000000000) #x3f800000)))`,
    "(check-sat)",
  ].join("\n") + "\n";
  assert.equal(isCvc5Eligible(quantSmt), true);
  assert.equal(isBitwuzlaEligible(quantSmt), false);
  if (HAS_Z3) assert.equal(runSmt2("z3", quantSmt, 5_000).status, "unsat");
  if (HAS_CVC5) assert.equal(runSmt2("cvc5", quantSmt, 5_000).status, "unsat");

  // 4b. Dependent nested quantifiers: inner guard references outer variable not directly in fpTerm.
  //     Transitive closure must bind BOTH outer and inner variables so no guard emits an unbound symbol!
  const nestedSkolem = buildFpToBvWitness(
    "f32",
    "sk_nested_0",
    "(fp.add RNE ((_ to_fp 8 24) (select mem qv_1)) ((_ to_fp 8 24) #x00000000))",
    [
      { smtVar: "qv_0", smtSort: "(_ BitVec 32)", guard: "(bvult qv_0 #x00000004)" },
      { smtVar: "qv_1", smtSort: "(_ BitVec 32)", guard: "(and (bvule qv_0 qv_1) (bvult qv_1 #x00000004))" },
    ],
  );
  assert.equal(nestedSkolem.decl, "(declare-fun sk_nested_0 ((_ BitVec 32) (_ BitVec 32)) (_ BitVec 32))");
  assert.equal(nestedSkolem.term, "(sk_nested_0 qv_0 qv_1)");
  assert.ok(
    nestedSkolem.constraint.startsWith(
      "(forall ((qv_0 (_ BitVec 32)) (qv_1 (_ BitVec 32))) (=> (and (bvult qv_0 #x00000004) (and (bvule qv_0 qv_1) (bvult qv_1 #x00000004)))",
    ),
    `unexpected nested Skolem constraint: ${nestedSkolem.constraint}`,
  );
  const nestedQuantSmt = [
    "(set-logic ALL)",
    "(declare-const mem (Array (_ BitVec 32) (_ BitVec 32)))",
    nestedSkolem.decl,
    `(assert ${nestedSkolem.constraint})`,
    "(assert (= (select mem #x00000002) #x3f800000))",
    "(assert (not (= (sk_nested_0 #x00000001 #x00000002) #x3f800000)))",
    "(check-sat)",
  ].join("\n") + "\n";
  if (HAS_Z3) assert.equal(runSmt2("z3", nestedQuantSmt, 5_000).status, "unsat");
  if (HAS_CVC5) assert.equal(runSmt2("cvc5", nestedQuantSmt, 5_000).status, "unsat");

  // 5. Legacy QF_FPBV alias upgrades cleanly to standard QF_BVFP for Bitwuzla/cvc5 compatibility.
  assert.equal(selectFpSmtLogic("(declare-const x Float32)\n(assert (fp.isZero x))\n"), "QF_BVFP");
  assert.ok(
    upgradeSmtLogicForFp("(set-logic QF_FPBV)\n(declare-const x Float32)\n(assert (fp.isZero x))\n(check-sat)\n")
      .startsWith("(set-logic QF_BVFP)\n"),
  );
});

test("pruneDeadFpWitnesses: prunes dead SIMD lanes soundly and never drops live, cyclic, pinned, or user symbols", () => {
  const lines = [
    "(set-logic QF_BVFP)",
    "(declare-const p_a (_ BitVec 32))",
    "(declare-const we_fp_1 (_ BitVec 32))",
    "(declare-const we_fp_2 (_ BitVec 32))",
    "(declare-const we_fp_3 (_ BitVec 32))",
    "(declare-const we_fp_4 (_ BitVec 32))",
    "(declare-const ret (_ BitVec 32))",
    "(assert (= ((_ to_fp 8 24) we_fp_1) (fp.add RNE ((_ to_fp 8 24) p_a) ((_ to_fp 8 24) #x3f800000))))",
    "(assert (= ((_ to_fp 8 24) we_fp_2) (fp.mul RNE ((_ to_fp 8 24) p_a) ((_ to_fp 8 24) #x40000000))))",
    "(assert (= ((_ to_fp 8 24) we_fp_3) (fp.add RNE ((_ to_fp 8 24) we_fp_2) ((_ to_fp 8 24) #x3f800000))))",
    // Cyclic self-reference must NEVER be pruned
    "(assert (= ((_ to_fp 8 24) we_fp_4) (fp.add RNE ((_ to_fp 8 24) we_fp_4) ((_ to_fp 8 24) #x3f800000))))",
    "(assert (= ret we_fp_1))",
    "(check-sat)",
  ];
  const pruned = pruneDeadFpWitnesses(lines, []);
  const text = pruned.join("\n");
  assert.ok(text.includes("we_fp_1"), "live witness we_fp_1 must be kept");
  assert.ok(!text.includes("we_fp_2"), "dead witness we_fp_2 feeding only dead we_fp_3 must be pruned");
  assert.ok(!text.includes("we_fp_3"), "dead witness we_fp_3 must be pruned");
  assert.ok(text.includes("we_fp_4"), "cyclic witness we_fp_4 must never be pruned");

  // Pinned witness must NOT be pruned even if otherwise dead
  const prunedPinned = pruneDeadFpWitnesses(lines, ["(assert (= probe we_fp_3))"]);
  const pinnedText = prunedPinned.join("\n");
  assert.ok(pinnedText.includes("we_fp_3"), "pinned witness must never be pruned");
  assert.ok(pinnedText.includes("we_fp_2"), "transitive dependency of pinned witness must never be pruned");
});

test("3-arch parity (x86-64, AArch64, WASM32): emitted FP VCs have zero fp.to_ieee_bv and prove/refute across z3, bitwuzla, and cvc5", () => {
  const addSpecOk = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [
        {
          op: "fp_bit_eq",
          a: { op: "result", name: "r" },
          b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
        },
      ],
    }),
    null,
  );
  const addSpecBad = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } },
        { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } },
      ],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: "0x40400000" } }, // wrong: 1+1 != 3
      ],
    }),
    null,
  );
  assert.equal(addSpecOk.ok, true);
  assert.equal(addSpecBad.ok, true);
  if (!addSpecOk.ok || !addSpecBad.ok) return;

  // x86-64: addss xmm0, xmm1; ret (f3 0f 58 c1 c3)
  // AArch64: fadd s0, s0, s1; ret (00 28 21 1e c0 03 5f d6)
  // WASM32: local.get 0; local.get 1; f32.add
  const targets = [
    {
      name: "x86-64",
      ok: emitX64ProofVcs([0xf3, 0x0f, 0x58, 0xc1, 0xc3], addSpecOk.spec, null, false),
      bad: emitX64ProofVcs([0xf3, 0x0f, 0x58, 0xc1, 0xc3], addSpecBad.spec, null, false),
    },
    {
      name: "aarch64",
      ok: emitArm64ProofVcs([0x00, 0x28, 0x21, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], addSpecOk.spec, null, false),
      bad: emitArm64ProofVcs([0x00, 0x28, 0x21, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], addSpecBad.spec, null, false),
    },
    {
      name: "wasm32",
      ok: emitWasm32ProofVcs(buildWasmSingleFunc([0x7d, 0x7d], [0x7d], [0x20, 0x00, 0x20, 0x01, 0x92]), "f", addSpecOk.spec, null, false, { fpModel: "ieee" }),
      bad: emitWasm32ProofVcs(buildWasmSingleFunc([0x7d, 0x7d], [0x7d], [0x20, 0x00, 0x20, 0x01, 0x92]), "f", addSpecBad.spec, null, false, { fpModel: "ieee" }),
    },
  ];

  // Also test int -> float conversion (`cvtsi2ss` / `scvtf` / `f32.convert_i32_s`) across all 3 targets!
  const cvtSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [{ op: "eq", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u32", v: 42 } }],
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: "0x42280000" } }],
    }),
    null,
  );
  assert.equal(cvtSpec.ok, true);
  if (cvtSpec.ok) {
    // x86-64: cvtsi2ss xmm0, edi; ret (f3 0f 2a c7 c3)
    // AArch64: scvtf s0, w0; ret (00 00 22 1e c0 03 5f d6)
    // WASM32: local.get 0; f32.convert_i32_s (20 00 b2)
    const cvtTargets = [
      { name: "x86-64-cvtsi2ss", res: emitX64ProofVcs([0xf3, 0x0f, 0x2a, 0xc7, 0xc3], cvtSpec.spec, null, false) },
      { name: "arm64-scvtf", res: emitArm64ProofVcs([0x00, 0x00, 0x22, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], cvtSpec.spec, null, false) },
      { name: "wasm32-convert", res: emitWasm32ProofVcs(buildWasmSingleFunc([0x7f], [0x7d], [0x20, 0x00, 0xb2]), "f", cvtSpec.spec, null, false, { fpModel: "ieee" }) },
    ];
    for (const ct of cvtTargets) {
      assert.equal(ct.res.ok, true, `${ct.name}: ${ct.res.ok ? "" : ct.res.message}`);
      if (!ct.res.ok) continue;
      for (const vc of ct.res.vcs) {
        assert.ok(!vc.smt2.includes("fp.to_ieee_bv"), `${ct.name} ${vc.name}: must not emit fp.to_ieee_bv`);
        assert.equal(isBitwuzlaEligible(vc.smt2), true, `${ct.name} ${vc.name}: must be Bitwuzla-eligible`);
        assert.equal(isCvc5Eligible(vc.smt2), true, `${ct.name} ${vc.name}: must be cvc5-eligible`);
        for (const s of (["z3", "bitwuzla", "cvc5"] as const)) {
          if ((s === "z3" && !HAS_Z3) || (s === "bitwuzla" && !HAS_BW) || (s === "cvc5" && !HAS_CVC5)) continue;
          const expected = vc.kind === "non_vacuity" ? "sat" : "unsat";
          assert.equal(runSmt2(s, vc.smt2, 5_000).status, expected, `${ct.name} ${vc.name} on ${s}`);
        }
      }
    }
  }

  for (const t of targets) {
    assert.equal(t.ok.ok, true, `${t.name} ok emit failed`);
    assert.equal(t.bad.ok, true, `${t.name} bad emit failed`);
    if (!t.ok.ok || !t.bad.ok) continue;
    for (const vc of t.ok.vcs) {
      assert.ok(!vc.smt2.includes("fp.to_ieee_bv"), `${t.name} ${vc.name}: must never emit fp.to_ieee_bv`);
      assert.equal(isBitwuzlaEligible(vc.smt2), true, `${t.name} ${vc.name}: must be Bitwuzla-eligible`);
      assert.equal(isCvc5Eligible(vc.smt2), true, `${t.name} ${vc.name}: must be cvc5-eligible`);
      for (const s of (["z3", "bitwuzla", "cvc5"] as const)) {
        if ((s === "z3" && !HAS_Z3) || (s === "bitwuzla" && !HAS_BW) || (s === "cvc5" && !HAS_CVC5)) continue;
        const expected = vc.kind === "non_vacuity" ? "sat" : "unsat";
        assert.equal(runSmt2(s, vc.smt2, 10_000).status, expected, `${t.name} ${vc.name} on ${s}`);
      }
    }
    const badProofVc = t.bad.vcs.find((v) => v.kind === "proof")!;
    for (const s of (["z3", "bitwuzla", "cvc5"] as const)) {
      if ((s === "z3" && !HAS_Z3) || (s === "bitwuzla" && !HAS_BW) || (s === "cvc5" && !HAS_CVC5)) continue;
      assert.equal(runSmt2(s, badProofVc.smt2, 10_000).status, "sat", `${t.name} unsound spec must be REFUTED on ${s}`);
    }
  }
});

test("cvc5 unit checks: parseCvc5StatsOutput fail-closed, eligibility, resolveSolverPlan, and side-by-side disagreement", async () => {
  // 1. parseCvc5StatsOutput positive and fail-closed negative cases
  const okStats = parseCvc5StatsOutput(
    "unsat\n",
    "driver::filename = <stdin>\nglobal::totalTime = 4ms\nresource::resourceUnitsUsed = 3869\n",
  );
  assert.equal(okStats.verdict, "unsat");
  assert.equal(okStats.steps, 3869);
  assert.equal(okStats.unexpected, null);

  assert.equal(parseCvc5StatsOutput("unsat\nunsat\n", "").verdict, null, "multi-line stdout must fail closed");
  assert.equal(parseCvc5StatsOutput("unsat\n", "Parse Error: bad\n").verdict, null, "non-stat stderr line must fail closed");
  assert.equal(parseCvc5StatsOutput("", "").verdict, null, "empty stdout must fail closed");

  // 2. Eligibility checks
  assert.equal(isSolverEligible("cvc5", "(set-logic ALL)\n(assert (forall ((x (_ BitVec 64))) (= x x)))\n(check-sat)\n"), true);
  assert.equal(isSolverEligible("cvc5", "(set-logic QF_BVFP)\n(declare-const a Float32)\n(assert (= (fp.to_ieee_bv a) #x00000000))\n(check-sat)\n"), false);
  assert.equal(isSolverEligible("cvc5", "(unclosed"), false);

  // 3. resolveSolverPlan with cvc5: lazy probing & fail-closed behavior
  const probed: ActiveSolver[] = [];
  const onlyCvc5 = (bin: ActiveSolver): string | null => {
    probed.push(bin);
    return bin === "cvc5" ? "cvc5 1.3.2" : null;
  };
  probed.length = 0;
  const singleCvc5 = resolveSolverPlan("cvc5", false, onlyCvc5, 4);
  assert.equal(singleCvc5.ok, true);
  assert.deepEqual(probed, ["cvc5"], "--solver cvc5 must probe ONLY cvc5");

  probed.length = 0;
  const autoFallback = resolveSolverPlan("auto", false, onlyCvc5, 4);
  assert.equal(autoFallback.ok, true);
  if (autoFallback.ok) {
    assert.equal(autoFallback.primary, "cvc5");
    assert.equal(autoFallback.mode, "single");
  }

  const singleOnlyPortfolio = resolveSolverPlan("portfolio", false, onlyCvc5, 4);
  assert.equal(singleOnlyPortfolio.ok, false, "portfolio with only cvc5 must fail closed");

  const z3AndCvc5 = (bin: ActiveSolver): string | null =>
    bin === "z3" ? "Z3 5.4.1" : bin === "cvc5" ? "cvc5 1.3.2" : null;
  const pZ3Cvc5 = resolveSolverPlan("portfolio", false, z3AndCvc5, 4);
  assert.equal(pZ3Cvc5.ok, true);
  if (pZ3Cvc5.ok) {
    assert.equal(pZ3Cvc5.mode, "portfolio");
    assert.equal(pZ3Cvc5.primary, "z3");
    assert.equal(pZ3Cvc5.secondary, "cvc5");
  }

  const ccCvc5 = resolveSolverPlan("cvc5", true, z3AndCvc5, 4);
  assert.equal(ccCvc5.ok, true);
  if (ccCvc5.ok) {
    assert.equal(ccCvc5.primary, "cvc5");
    assert.equal(ccCvc5.secondary, "z3");
  }

  // 4. Side-by-side race and crosscheck disagreement fail-closed with cvc5
  const smt = "(set-logic QF_BV)\n(declare-const x (_ BitVec 32))\n(assert (not (= x x)))\n(check-sat)\n";
  const makeInstant = (solver: ActiveSolver, res: SmtCheckResult): AsyncSolverHandle => ({
    solver,
    promise: Promise.resolve(res),
    cancel: () => {},
  });
  const race = await raceSolversSideBySide(
    smt,
    5_000,
    (s) => makeInstant(s, s === "cvc5" ? { status: "unsat", ms: 2, detail: "unsat" } : { status: "unknown", ms: 5, detail: "unknown" }),
    null,
    "z3",
    "cvc5",
  );
  assert.equal(race.winner, "cvc5");
  assert.equal(race.result.status, "unsat");

  const disagree = await crosscheckSolversSideBySide(
    smt,
    5_000,
    (s) => makeInstant(s, s === "cvc5" ? { status: "unsat", ms: 2, detail: "unsat" } : { status: "sat", ms: 3, detail: "sat" }),
    null,
    "cvc5",
    "z3",
  );
  assert.equal(disagree.disagreed, true);
  assert.equal(disagree.agreed, false);
  assert.equal(disagree.combined.status, "error");
  assert.ok(disagree.combined.detail.includes("solver disagreement"));

  // Batch execution with cvc5 + z3 on a quantified VC must crosscheck (0 ineligible!)
  const quantVc = "(set-logic ALL)\n(assert (forall ((x (_ BitVec 64))) (= x x)))\n(assert false)\n(check-sat)\n";
  const sink: SolvedQueryRecord[] = [];
  const batch = await solveVcBatchWithEvidenceAsync({
    solver: "cvc5",
    solverMode: "single",
    secondarySolver: "z3",
    crosscheckSolver: true,
    parallelism: 4,
    vcs: [{ name: "vc_quant", kind: "proof", smt2: quantVc, sha256: sha256Smt(quantVc) }],
    timeoutMs: 5_000,
    evidenceSink: sink,
    startQuery: (s) => makeInstant(s, { status: "unsat", ms: 1, detail: "unsat" }),
  });
  assert.equal(batch.ok, true);
  assert.equal(batch.crosscheck.agreed, 1);
  assert.equal(batch.crosscheck.ineligible, 0);
  assert.deepEqual(sink.map((r) => r.solver), ["cvc5", "z3"]);
});

test("live cvc5: deterministic --rlimit exhaustion fails closed and valid --rlimit reports steps", { skip: !HAS_CVC5 }, () => {
  const smt = [
    "(set-logic QF_BVFP)",
    "(declare-const w (_ BitVec 32))",
    `(assert ${fpToBvWitnessConstraint("f32", "w", `(fp.add RNE ${fpBitsToSmtLit("f32", 0x3f800000, 0)} ${fpBitsToSmtLit("f32", 0x3f800000, 0)})`)})`,
    "(assert (not (= w #x40000000)))",
    "(check-sat)",
  ].join("\n") + "\n";

  const okRes = runSmt2("cvc5", smt, 5_000, 100_000);
  assert.equal(okRes.status, "unsat", `expected unsat with rlimit=100000: ${okRes.detail}`);
  assert.ok(typeof okRes.steps === "number" && okRes.steps > 0, `expected positive cvc5 step count, got ${String(okRes.steps)}`);

  const exhausted = runSmt2("cvc5", smt, 5_000, 1);
  assert.equal(exhausted.status, "unknown", `expected unknown on rlimit=1, got ${exhausted.status}: ${exhausted.detail}`);
  assert.ok(exhausted.detail.includes("rlimit"), `expected rlimit detail, got ${exhausted.detail}`);
});

test("live CLI: zero prove --solver cvc5, FP & quantified --crosscheck-solver, counterexample, verify-receipt, and policy solver_crosschecked", { skip: !(HAS_CVC5 && HAS_Z3) }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-cvc5-cli-"));
  try {
    // 1. x86-64 IEEE-754 FP routine proved with `--solver cvc5 --crosscheck-solver` (cvc5 + z3)
    const hexPath = join(dir, "addss.hex");
    const specPath = join(dir, "addss.spec.json");
    const badSpecPath = join(dir, "addss_bad.spec.json");
    const receiptPath = join(dir, "addss.receipt.json");
    writeFileSync(hexPath, "f3 0f 58 c1 c3\n", "utf8");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_is_finite", x: { op: "param", name: "a" } },
          { op: "fp_is_finite", x: { op: "param", name: "b" } },
        ],
        ensures: [
          {
            op: "fp_bit_eq",
            a: { op: "result", name: "r" },
            b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
          },
        ],
      }),
      "utf8",
    );
    writeFileSync(
      badSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "f32" }],
        requires: [
          { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } },
          { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } },
        ],
        ensures: [
          { op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: "0x40400000" } },
        ],
      }),
      "utf8",
    );

    const ccRun = runCli([
      "prove", "--hex", hexPath, "--spec", specPath, "--profile", "zerolang-simd-v1",
      "--solver", "cvc5", "--crosscheck-solver", "--no-cache",
    ]);
    assert.equal(ccRun.status, 0, ccRun.stdout + ccRun.stderr);
    const ccJson = JSON.parse(ccRun.stdout) as {
      ok: boolean;
      verdict: string;
      solver: string;
      secondary_solver: string | null;
      crosscheck: { enabled: boolean; agreed: number; disagreed: number; ineligible: number };
      solved_queries: SolvedQueryRecord[];
    };
    assert.equal(ccJson.ok, true);
    assert.equal(ccJson.verdict, "PROVED");
    assert.equal(ccJson.solver, "cvc5");
    assert.equal(ccJson.secondary_solver, "z3");
    assert.equal(ccJson.crosscheck.enabled, true);
    assert.ok(ccJson.crosscheck.agreed >= 2, "both non_vacuity and proof VC must be crosschecked");
    assert.equal(ccJson.crosscheck.disagreed, 0);
    assert.equal(ccJson.crosscheck.ineligible, 0, "standard to_fp witness FP VC must have 0 ineligible crosschecks");

    const schemaCheck = validateProveReportV2(ccRun.stdout);
    assert.equal(schemaCheck.ok, true, schemaCheck.ok ? "" : schemaCheck.message);

    // Policy adapter must recognize dual-solver agreement across cvc5 + z3 as solver_crosschecked!
    writeFileSync(receiptPath, ccRun.stdout, "utf8");
    const policyEv = receiptToAssuranceInput(ccRun.stdout);
    assert.equal(policyEv.ok, true, policyEv.ok ? "" : policyEv.message);
    if (policyEv.ok) {
      assert.ok(
        policyEv.input.axes.functional.includes("solver_crosschecked"),
        `expected solver_crosschecked in functional facts, got ${JSON.stringify(policyEv.input.axes.functional)}`,
      );
    }

    // verify-receipt must verify the cvc5+z3 sealed receipt cleanly!
    const vr = runCli([
      "verify-receipt", "--receipt", receiptPath, "--hex", hexPath, "--spec", specPath,
    ]);
    assert.equal(vr.status, 0, vr.stdout + vr.stderr);

    // 2. Unsound spec with `--solver cvc5`: must REFUTE and emit an unweakened cvc5 counterexample!
    const badRun = runCli([
      "prove", "--hex", hexPath, "--spec", badSpecPath, "--profile", "zerolang-simd-v1",
      "--solver", "cvc5", "--no-cache",
    ]);
    assert.equal(badRun.status, 1, badRun.stdout + badRun.stderr);
    const badJson = JSON.parse(badRun.stdout) as {
      ok: boolean;
      verdict: string;
      solver: string;
      counterexample: { solver: string; unweakened: boolean; assignments: { name: string; value: string }[] } | null;
    };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.verdict, "REFUTED");
    assert.equal(badJson.solver, "cvc5");
    assert.ok(badJson.counterexample !== null, "cvc5 REFUTED must extract unweakened counterexample");
    assert.equal(badJson.counterexample.solver, "cvc5");
    assert.equal(badJson.counterexample.unweakened, true);
    assert.ok(badJson.counterexample.assignments.length > 0);
    assert.equal(validateProveReportV2(badRun.stdout).ok, true);

    // 3. Bitwuzla also proves the exact same x86-64 FP routine end-to-end!
    if (HAS_BW) {
      const bwRun = runCli([
        "prove", "--hex", hexPath, "--spec", specPath, "--profile", "zerolang-simd-v1",
        "--solver", "bitwuzla", "--no-cache",
      ]);
      assert.equal(bwRun.status, 0, bwRun.stdout + bwRun.stderr);
      const bwJson = JSON.parse(bwRun.stdout) as { ok: boolean; verdict: string; solver: string };
      assert.equal(bwJson.ok, true);
      assert.equal(bwJson.verdict, "PROVED");
      assert.equal(bwJson.solver, "bitwuzla");
    }

    // 4. Quantified catalog routine (`ct_is_zero`) crosschecked with `--solver cvc5 --crosscheck-solver`
    //    (cvc5 + z3): 0 ineligible quantified queries AND policy solver_crosschecked = true!
    const quantCc = runCli([
      "prove", "--dir", "catalog/crypto/ct_is_zero@0.0.0/x86_64",
      "--solver", "cvc5", "--crosscheck-solver", "--no-cache",
    ]);
    assert.equal(quantCc.status, 0, quantCc.stdout + quantCc.stderr);
    const qJson = JSON.parse(quantCc.stdout) as {
      ok: boolean;
      verdict: string;
      solver: string;
      secondary_solver: string | null;
      crosscheck: { enabled: boolean; agreed: number; disagreed: number; ineligible: number };
    };
    assert.equal(qJson.ok, true);
    assert.equal(qJson.verdict, "PROVED");
    assert.equal(qJson.solver, "cvc5");
    assert.equal(qJson.secondary_solver, "z3");
    assert.equal(qJson.crosscheck.enabled, true);
    assert.ok(qJson.crosscheck.agreed >= 5, `expected >= 5 crosschecked quantified VCs, got ${String(qJson.crosscheck.agreed)}`);
    assert.equal(qJson.crosscheck.disagreed, 0);
    assert.equal(qJson.crosscheck.ineligible, 0, "cvc5 + z3 must crosscheck quantified VCs with 0 ineligible");
    const qPol = receiptToAssuranceInput(quantCc.stdout);
    assert.equal(qPol.ok, true, qPol.ok ? "" : qPol.message);
    if (qPol.ok) {
      assert.ok(qPol.input.axes.functional.includes("solver_crosschecked"));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("live CLI attestation: cvc5 pinning with --require-trusted-solver fails closed on unpinned/mismatched pins and stays honest on deployed-execution", { skip: !HAS_CVC5 }, () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-cvc5-attest-"));
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  try {
    const routine = "catalog/crypto/ct_is_zero@0.0.0/x86_64";
    // 1. Unpinned cvc5 on PATH MUST fail closed with prove-untrusted-solver
    delete process.env[SOLVER_CONFIG_ENV];
    const unpinned = runCli([
      "prove", "--dir", routine, "--solver", "cvc5", "--no-cache", "--require-trusted-solver",
    ]);
    assert.equal(unpinned.status, 1, unpinned.stdout + unpinned.stderr);
    assert.equal((JSON.parse(unpinned.stdout) as { code: string }).code, "prove-untrusted-solver");

    // 2. Tampered sha256 pin for cvc5 MUST fail closed with prove-solver-attestation-failed
    const whichCvc5 = spawnSync("which", ["cvc5"], { encoding: "utf8" });
    assert.equal(whichCvc5.status, 0);
    const cvc5Path = whichCvc5.stdout.trim();
    const h = hashBinaryFileSha256(cvc5Path);
    assert.equal(h.ok, true);
    if (!h.ok) return;

    const badCfgPath = join(tmpDir, "bad-solvers.json");
    writeFileSync(badCfgPath, JSON.stringify({ cvc5: { path: cvc5Path, sha256: "sha256:" + "0".repeat(64) } }), "utf8");
    chmodSync(badCfgPath, 0o600);
    process.env[SOLVER_CONFIG_ENV] = badCfgPath;
    const tampered = runCli([
      "prove", "--dir", routine, "--solver", "cvc5", "--no-cache", "--require-trusted-solver",
    ]);
    assert.equal(tampered.status, 1, tampered.stdout + tampered.stderr);
    assert.equal((JSON.parse(tampered.stdout) as { code: string }).code, "prove-solver-attestation-failed");

    // 3. Valid pinned cvc5 succeeds with solver_trusted: true, solver_provenance: "local_self_pinned",
    //    and deployed-execution policy STILL refuses local_self_pinned (honest attestation).
    const goodCfgPath = join(tmpDir, "good-solvers.json");
    writeFileSync(goodCfgPath, JSON.stringify({ cvc5: { path: cvc5Path, sha256: h.sha256 } }), "utf8");
    chmodSync(goodCfgPath, 0o600);
    process.env[SOLVER_CONFIG_ENV] = goodCfgPath;

    const att = attestSolverBinary("cvc5", goodCfgPath, null);
    assert.equal(att.trusted, true);
    assert.equal(att.provenance, "local_self_pinned");

    const pinned = runCli([
      "prove", "--dir", routine, "--solver", "cvc5", "--no-cache", "--require-trusted-solver",
    ]);
    assert.equal(pinned.status, 0, pinned.stdout + pinned.stderr);
    const jPinned = JSON.parse(pinned.stdout) as {
      ok: boolean;
      verdict: string;
      solver: string;
      solver_trusted: boolean;
      solver_provenance: string;
    };
    assert.equal(jPinned.ok, true);
    assert.equal(jPinned.verdict, "PROVED");
    assert.equal(jPinned.solver, "cvc5");
    assert.equal(jPinned.solver_trusted, true);
    assert.equal(jPinned.solver_provenance, "local_self_pinned");

    const receiptPath = join(tmpDir, "cvc5.receipt.json");
    writeFileSync(receiptPath, pinned.stdout, "utf8");
    const deployedCheck = runCli([
      "verify-receipt", "--receipt", receiptPath, "--dir", routine, "--policy", "deployed-execution",
    ]);
    assert.equal(deployedCheck.status, 1, "deployed-execution must still refuse local_self_pinned cvc5 receipt");
  } finally {
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Security Review regression: with z3+cvc5 pinned and fake bitwuzla on PATH, --require-trusted-solver NEVER executes fake bitwuzla", { skip: !(HAS_Z3 && HAS_CVC5) }, () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-trusted-no-probe-"));
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  const prevPath = process.env["PATH"];
  try {
    const whichZ3 = spawnSync("which", ["z3"], { encoding: "utf8" });
    const whichCvc5 = spawnSync("which", ["cvc5"], { encoding: "utf8" });
    assert.equal(whichZ3.status, 0);
    assert.equal(whichCvc5.status, 0);
    const z3Path = whichZ3.stdout.trim();
    const cvc5Path = whichCvc5.stdout.trim();
    const hz = hashBinaryFileSha256(z3Path);
    const hc = hashBinaryFileSha256(cvc5Path);
    assert.equal(hz.ok, true);
    assert.equal(hc.ok, true);
    if (!hz.ok || !hc.ok) return;

    // Pin ONLY z3 and cvc5 (NOT bitwuzla)
    const cfgPath = join(tmpDir, "solvers.json");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        z3: { path: z3Path, sha256: hz.sha256 },
        cvc5: { path: cvc5Path, sha256: hc.sha256 },
      }),
      "utf8",
    );
    chmodSync(cfgPath, 0o600);

    // Place a fake `bitwuzla` executable FIRST on PATH that creates a sentinel file if ever executed!
    const fakeBinDir = join(tmpDir, "fake-bin");
    const sentinelPath = join(tmpDir, "fake-bitwuzla-ran.txt");
    spawnSync("mkdir", ["-p", fakeBinDir]);
    const fakeBwPath = join(fakeBinDir, "bitwuzla");
    writeFileSync(fakeBwPath, `#!/bin/sh\necho RAN > "${sentinelPath}"\necho "0.99.9-fake"\nexit 0\n`, "utf8");
    chmodSync(fakeBwPath, 0o755);

    process.env[SOLVER_CONFIG_ENV] = cfgPath;
    process.env["PATH"] = fakeBinDir + delimiter + (prevPath ?? "");

    // 1. Direct planner with requireTrusted = true must skip unpinned bitwuzla without spawning it!
    const planAuto = resolveSolverPlan("auto", true, undefined, 4, true);
    assert.equal(planAuto.ok, true, planAuto.ok ? "" : planAuto.message);
    if (planAuto.ok) {
      assert.equal(planAuto.primary, "z3");
      assert.equal(planAuto.secondary, "cvc5");
    }
    const planZ3 = resolveSolverPlan("z3", true, undefined, 4, true);
    assert.equal(planZ3.ok, true, planZ3.ok ? "" : planZ3.message);
    if (planZ3.ok) {
      assert.equal(planZ3.primary, "z3");
      assert.equal(planZ3.secondary, "cvc5");
    }
    assert.equal(existsSync(sentinelPath), false, "fake bitwuzla on PATH must NEVER be executed during solver planning");

    // 2. Equivalence crosscheck (`proveEquivOrig`) with requireTrustedSolver = true must use z3+cvc5 and NEVER spawn fake bitwuzla!
    const eqRes = proveEquivOrig({
      target: "linux-x86_64",
      abi: "zerolang-leaf-v1",
      targetSymbol: "zero_fn",
      targetVaddr: "0x1000",
      inputBinarySha256: "sha256:" + "a".repeat(64),
      expectedOutputSha256: "sha256:" + "b".repeat(64),
      codeSpliceSha256: "sha256:" + "c".repeat(64),
      verificationSubjectDigest: "sha256:" + "d".repeat(64),
      origBytes: [0x31, 0xc0, 0xc3], // xor eax, eax; ret
      newBytes: [0xb8, 0x00, 0x00, 0x00, 0x00, 0xc3], // mov eax, 0; ret
      argContractKind: "opaque-ints",
      solverChoice: "auto",
      crosscheckSolver: true,
      requireTrustedSolver: true,
      timeoutMs: 10_000,
    });
    assert.equal(eqRes.ok, true, eqRes.ok ? "" : eqRes.message);
    assert.equal(eqRes.verdict, "proved");
    assert.ok(eqRes.solver.includes("z3") && eqRes.solver.includes("cvc5"), `expected z3+cvc5, got ${eqRes.solver}`);
    assert.equal(existsSync(sentinelPath), false, "fake bitwuzla on PATH must NEVER be executed during proveEquivOrig crosscheck");

    // 3. CLI `zero prove --solver auto --crosscheck-solver --require-trusted-solver` must use z3+cvc5 and NEVER spawn fake bitwuzla!
    const cliRes = runCli([
      "prove", "--dir", "catalog/crypto/ct_is_zero@0.0.0/x86_64",
      "--solver", "auto", "--crosscheck-solver", "--require-trusted-solver", "--no-cache",
    ]);
    assert.equal(cliRes.status, 0, cliRes.stdout + cliRes.stderr);
    const j = JSON.parse(cliRes.stdout) as { ok: boolean; verdict: string; secondary_solver: string | null; solver_trusted: boolean };
    assert.equal(j.ok, true);
    assert.equal(j.verdict, "PROVED");
    assert.equal(j.secondary_solver, "cvc5");
    assert.equal(j.solver_trusted, true);
    assert.equal(existsSync(sentinelPath), false, "fake bitwuzla on PATH must NEVER be executed during CLI prove");
  } finally {
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
    if (prevPath === undefined) delete process.env["PATH"];
    else process.env["PATH"] = prevPath;
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Review regressions: native FP fold steps Skolemize fold index (x64 & arm64) and --callee receipt: accepts cvc5 receipts", { skip: !(HAS_Z3 && HAS_CVC5) }, () => {
  // 1. Native x86-64 and AArch64 fold step containing FP arithmetic (`fp_add`) must Skolemize `fn_0`
  //    (zero unbound fold index!) and discharge cleanly on both z3 and cvc5.
  const fpFoldSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", sort: "u64", span_param: "n" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [
        {
          name: "fsum",
          ptr: "p",
          count: "n",
          elem: "u64le",
          init: { op: "lit", sort: "u64", v: 0 },
          step: {
            op: "fp_to_bv",
            x: {
              op: "fp_add",
              a: { op: "fp_from_bv", x: { op: "acc" } },
              b: { op: "fp_from_bv", x: { op: "elem" } },
            },
          },
        },
      ],
      requires: [{ op: "eq", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 0 } }],
      ensures: [
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "fsum", index: { op: "param", name: "n" } } },
      ],
    }),
    null,
  );
  assert.equal(fpFoldSpec.ok, true, fpFoldSpec.ok ? "" : fpFoldSpec.message);
  if (fpFoldSpec.ok) {
    // x64: xor eax, eax; ret (31 c0 c3); arm64: mov x0, #0; ret (00 00 80 d2 c0 03 5f d6)
    const x64Fold = emitX64ProofVcs([0x31, 0xc0, 0xc3], fpFoldSpec.spec, null, false);
    const arm64Fold = emitArm64ProofVcs([0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6], fpFoldSpec.spec, null, false);
    assert.equal(x64Fold.ok, true, x64Fold.ok ? "" : x64Fold.message);
    assert.equal(arm64Fold.ok, true, arm64Fold.ok ? "" : arm64Fold.message);
    for (const [label, emitted] of [["x64", x64Fold], ["arm64", arm64Fold]] as const) {
      if (!emitted.ok) continue;
      const proofVc = emitted.vcs.find((v) => v.kind === "proof")!;
      assert.ok(proofVc.smt2.includes("((_ BitVec 64)) (_ BitVec 64))"), `${label}: FP fold witness must be Skolemized over fn_0`);
      assert.ok(proofVc.smt2.includes("(forall ((fn_0 (_ BitVec 64)))"), `${label}: FP fold witness constraint must bind fn_0`);
      for (const s of ["z3", "cvc5"] as const) {
        for (const vc of emitted.vcs) {
          const expected = vc.kind === "non_vacuity" ? "sat" : "unsat";
          const res = runSmt2(s, vc.smt2, 10_000);
          assert.equal(res.status, expected, `${label} ${vc.name} on ${s}: ${res.detail}`);
        }
      }
    }
  }

  // 1b. Post-state native FP fold (`mem: "post"`) must Skolemize `pfn_0` on both x86-64 and AArch64!
  const fpPostFoldSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", sort: "u64", span_param: "n" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [
        {
          name: "fsum_post",
          ptr: "p",
          mem: "post",
          count: "n",
          elem: "u64le",
          init: { op: "lit", sort: "u64", v: 0 },
          step: {
            op: "fp_to_bv",
            x: {
              op: "fp_add",
              a: { op: "fp_from_bv", x: { op: "acc" } },
              b: { op: "fp_from_bv", x: { op: "elem" } },
            },
          },
        },
      ],
      requires: [{ op: "eq", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 0 } }],
      ensures: [
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "fsum_post", index: { op: "param", name: "n" } } },
      ],
    }),
    null,
  );
  assert.equal(fpPostFoldSpec.ok, true, fpPostFoldSpec.ok ? "" : fpPostFoldSpec.message);
  if (fpPostFoldSpec.ok) {
    const x64PostFold = emitX64ProofVcs([0x31, 0xc0, 0xc3], fpPostFoldSpec.spec, null, false);
    const arm64PostFold = emitArm64ProofVcs([0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6], fpPostFoldSpec.spec, null, false);
    assert.equal(x64PostFold.ok, true, x64PostFold.ok ? "" : x64PostFold.message);
    assert.equal(arm64PostFold.ok, true, arm64PostFold.ok ? "" : arm64PostFold.message);
    for (const [label, emitted] of [["x64-post", x64PostFold], ["arm64-post", arm64PostFold]] as const) {
      if (!emitted.ok) continue;
      const proofVc = emitted.vcs.find((v) => v.name === "vc_entry_0_ret")!;
      assert.ok(proofVc.smt2.includes("((_ BitVec 64)) (_ BitVec 64))"), `${label}: post-state FP fold witness must be Skolemized over pfn_0`);
      assert.ok(proofVc.smt2.includes("(forall ((pfn_0 (_ BitVec 64)))"), `${label}: post-state FP fold witness constraint must bind pfn_0`);
      for (const s of ["z3", "cvc5"] as const) {
        for (const vc of emitted.vcs) {
          const expected = vc.kind === "non_vacuity" ? "sat" : "unsat";
          const res = runSmt2(s, vc.smt2, 10_000);
          assert.equal(res.status, expected, `${label} ${vc.name} on ${s}: ${res.detail}`);
        }
      }
    }
  }

  // 2. Sealed receipt produced with `--solver cvc5` must be accepted by `--callee receipt:` composition!
  const dir = mkdtempSync(join(tmpdir(), "zl-cvc5-callee-rcpt-"));
  try {
    const calleeHex = join(dir, "inc1.hex");
    const callerHex = join(dir, "inc2.hex");
    const calleeSpec = join(dir, "inc1.spec.json");
    const callerSpec = join(dir, "inc2.spec.json");
    const rcptPath = join(dir, "inc1.cvc5.receipt.json");
    writeFileSync(calleeHex, "48 8d 47 01 c3\n", "utf8"); // lea rax, [rdi+1]; ret
    writeFileSync(callerHex, "e8 05 00 00 00 48 8d 40 01 c3 48 8d 47 01 c3\n", "utf8");
    writeFileSync(
      calleeSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
        ],
      }),
      "utf8",
    );
    writeFileSync(
      callerSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 2 } } },
        ],
      }),
      "utf8",
    );
    const calleeRun = runCli([
      "prove", "--hex", calleeHex, "--spec", calleeSpec, "--solver", "cvc5", "--no-cache",
    ]);
    assert.equal(calleeRun.status, 0, calleeRun.stdout + calleeRun.stderr);
    const calleeJson = JSON.parse(calleeRun.stdout) as { ok: boolean; solver: string };
    assert.equal(calleeJson.ok, true);
    assert.equal(calleeJson.solver, "cvc5");
    writeFileSync(rcptPath, calleeRun.stdout, "utf8");

    const composeRun = runCli([
      "prove", "--hex", callerHex, "--offset", "0", "--length", "10",
      "--spec", callerSpec, "--callee", `receipt:10:${rcptPath}:${calleeSpec}`,
      "--smt-only", "--solver", "cvc5", "--no-cache",
    ]);
    assert.equal(composeRun.status, 0, composeRun.stdout + composeRun.stderr);
    const composeJson = JSON.parse(composeRun.stdout) as { ok: boolean; verdict: string; solver: string };
    assert.equal(composeJson.ok, true);
    assert.equal(composeJson.verdict, "PROVED");
    assert.equal(composeJson.solver, "cvc5");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
