import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  PROOF_RECEIPT_SCHEMA,
  checkVcReduction,
  emitX64ProofVcs,
  parseAndValidateProofReceipt,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
} from "../../src/experimental/prove/index.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { createConcreteState, evalX64Ir } from "../../src/verify/eval-x64-ir.ts";
import { liftX64Insns } from "../../src/verify/lift-x64.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, "..", "..");
const FIXTURES = join(__dirname, "fixtures", "prove");
const CLI = join(REPO_ROOT, "src", "cli.ts");

function runZero(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  if (zeroBin) {
    const r = spawnSync(zeroBin, args, { encoding: "utf8", cwd: REPO_ROOT, maxBuffer: 32 * 1024 * 1024 });
    return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
  }
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: REPO_ROOT, maxBuffer: 32 * 1024 * 1024 });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function readFixture(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

test("0grep find_lf_sse2 and standalone AVX-512 kernels prove natively on x64-ir-v1", () => {
  const hasZ3 = resolveSolver("z3").ok;
  const kernels: readonly { name: string; spec: string }[] = [
    { name: "find_lf_sse2", spec: "0grep-find_lf_sse2.spec.json" },
    { name: "find_lf_avx512", spec: "0grep-find_lf_avx512.spec.json" },
    { name: "find_byte_avx512", spec: "0grep-find_byte_avx512-abi.spec.json" },
    { name: "count_lf_avx512", spec: "0grep-count_lf_avx512.spec.json" },
  ];

  for (const k of kernels) {
    const parsed = parseAndValidateSpec(readFixture(k.spec), null);
    assert.equal(parsed.ok, true, `${k.name} spec parse failed`);
    if (!parsed.ok) continue;
    const hRes = parseProofHints(readFixture(`0grep-${k.name}.x86_64.proof.json`), parsed.spec);
    assert.equal(hRes.ok, true, `${k.name} hints parse failed`);

    const res = runZero([
      "--experimental=prove", "prove",
      "--hex", join(FIXTURES, `0grep-${k.name}.hex`),
      "--spec", join(FIXTURES, k.spec),
      "--hints", join(FIXTURES, `0grep-${k.name}.x86_64.proof.json`),
      "--smt-only",
      "--solver", hasZ3 ? "z3" : "none",
      "--timeout-ms", "60000",
    ]);
    assert.equal(res.status, hasZ3 ? 0 : 1, `${k.name} prove failed: ${res.stdout} ${res.stderr}`);
    const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string; schema: string; lowering: string; ir_schema: string };
    assert.equal(j.ok, hasZ3);
    assert.equal(j.verdict, hasZ3 ? "PROVED" : "UNPROVED");
    assert.equal(j.schema, PROOF_RECEIPT_SCHEMA);
    assert.equal(j.lowering, "x64-ir-v1");
    assert.equal(j.ir_schema, "zerolang-ir-x64-v1");
    assert.equal(parseAndValidateProofReceipt(res.stdout).ok, true);
  }
});

test("0grep-has_nul_256b_avx512 proves with --fragment-exit and refutes missing len >= 256", () => {
  const hasZ3 = resolveSolver("z3").ok;
  const hexPath = join(FIXTURES, "0grep-has_nul_256b_avx512.hex");
  const specPath = join(FIXTURES, "0grep-has_nul_256b_avx512.spec.json");
  const hintsPath = join(FIXTURES, "0grep-has_nul_256b_avx512.x86_64.proof.json");
  const specText = readFixture("0grep-has_nul_256b_avx512.spec.json");

  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", hexPath, "--spec", specPath, "--hints", hintsPath,
    "--fragment-exit", "0xa5",
    "--smt-only",
    "--solver", hasZ3 ? "z3" : "none",
    "--timeout-ms", "60000",
  ]);
  assert.equal(res.status, hasZ3 ? 0 : 1, `0grep-has_nul_256b_avx512 failed: ${res.stdout} ${res.stderr}`);
  const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string; schema: string };
  assert.equal(j.ok, hasZ3);
  assert.equal(j.verdict, hasZ3 ? "PROVED" : "UNPROVED");
  assert.equal(j.schema, PROOF_RECEIPT_SCHEMA);

  // Without `--fragment-exit 0xa5`, out-of-slice branch must fail closed.
  const noExit = runZero([
    "--experimental=prove", "prove",
    "--hex", hexPath, "--spec", specPath, "--hints", hintsPath,
    "--smt-only", "--solver", "none",
  ]);
  assert.equal(noExit.status, 1);
  assert.equal((JSON.parse(noExit.stdout) as { code: string }).code, "prove-invalid-target");

  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-has-nul-256b-neg-"));
    try {
      const badSpec = JSON.parse(specText) as { ensures: Array<Record<string, unknown>> };
      badSpec.ensures = [
        badSpec.ensures[0]!,
        { op: "eq", a: { op: "result", name: "scanned" }, b: { op: "lit", sort: "u64", v: 1 } },
      ];
      const negSpec = join(tmpDir, "has_nul_256b_bad_ensures.spec.json");
      writeFileSync(negSpec, JSON.stringify(badSpec), "utf8");
      const negRes = runZero([
        "--experimental=prove", "prove",
        "--hex", hexPath, "--spec", negSpec, "--hints", hintsPath,
        "--fragment-exit", "0xa5", "--smt-only", "--solver", "z3", "--timeout-ms", "60000",
      ]);
      assert.equal(negRes.status, 1, `has_nul_256b with broken ensures must refute: ${negRes.stdout}`);
      const negJ = JSON.parse(negRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(negJ.ok, false);
      assert.equal(negJ.verdict, "REFUTED");
      assert.equal(negJ.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("0grep-has_nul_avx512 proves with exact repne scasb and refuses bare scasb", () => {
  const hasZ3 = resolveSolver("z3").ok;
  // `f2 ae` (`repne scasb`) lifts exact; bare `ae` (`scasb`) stays havoc.
  const repneDec = decodeLeaf([0xf2, 0xae, 0xc3]);
  assert.equal(repneDec.ok, true);
  if (repneDec.ok) {
    const lifted = liftX64Insns(repneDec.insns);
    assert.equal(lifted[0]?.tier, "exact");
    assert.equal(lifted[0]?.stmts[0]?.kind, "repneScasb");
    // Concrete IR evaluator: `DF=1` scans downward and updates `PF` from `(al - b) & 0xff`.
    const stRev = createConcreteState(16, { lo: 0x1000, hi: 0 });
    stRev.mem[2] = 0x00;
    stRev.mem[3] = 0x41;
    stRev.mem[4] = 0x42;
    stRev.regs[0] = { lo: 0x00, hi: 0 }; // rax: al = 0
    stRev.regs[1] = { lo: 4, hi: 0 }; // rcx = 4
    stRev.regs[7] = { lo: 0x1004, hi: 0 }; // rdi = 0x1004
    stRev.flags.df = true;
    stRev.flags.pf = false;
    const revRes = evalX64Ir(lifted[0]!, stRev);
    assert.equal(revRes.ok, true);
    if (revRes.ok) {
      assert.equal(revRes.state.regs[7]?.lo, 0x1001); // stopped after scanning 0x1004, 0x1003, 0x1002
      assert.equal(revRes.state.regs[1]?.lo, 1);
      assert.equal(revRes.state.flags.zf, true);
      assert.equal(revRes.state.flags.pf, true); // diff == 0 -> even parity
    }
    // Non-matching scan updates `PF` on last comparison (`0x00 - 0x01 = 0xff`, 8 ones -> even; `0x00 - 0x02 = 0xfe`, 7 ones -> odd).
    const stPf = createConcreteState(16, { lo: 0x1000, hi: 0 });
    stPf.mem[0] = 0x02;
    stPf.regs[0] = { lo: 0x00, hi: 0 };
    stPf.regs[1] = { lo: 1, hi: 0 };
    stPf.regs[7] = { lo: 0x1000, hi: 0 };
    stPf.flags.pf = true;
    const pfRes = evalX64Ir(lifted[0]!, stPf);
    assert.equal(pfRes.ok, true);
    if (pfRes.ok) {
      assert.equal(pfRes.state.flags.zf, false);
      assert.equal(pfRes.state.flags.pf, false); // 0xfe has 7 set bits -> odd parity
    }
  }
  const bareDec = decodeLeaf([0xae, 0xc3]);
  assert.equal(bareDec.ok, true);
  if (bareDec.ok) {
    const lifted = liftX64Insns(bareDec.insns);
    assert.equal(lifted[0]?.tier, "havoc");
  }

  const hexPath = join(FIXTURES, "0grep-has_nul_avx512.hex");
  const specPath = join(FIXTURES, "0grep-has_nul_avx512-abi.spec.json");
  const hintsPath = join(FIXTURES, "0grep-has_nul_avx512.x86_64.proof.json");

  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", hexPath, "--spec", specPath, "--hints", hintsPath,
    "--smt-only",
    "--solver", hasZ3 ? "z3" : "none",
    "--timeout-ms", "60000",
  ]);
  assert.equal(res.status, hasZ3 ? 0 : 1, `0grep-has_nul_avx512 failed: ${res.stdout} ${res.stderr}`);
  const j = JSON.parse(res.stdout) as { ok: boolean; verdict: string; schema: string };
  assert.equal(j.ok, hasZ3);
  assert.equal(j.verdict, hasZ3 ? "PROVED" : "UNPROVED");
  assert.equal(j.schema, PROOF_RECEIPT_SCHEMA);
});

test("0grep-single_lit_prefilter_avx512 proves natively on x64-ir-v1 and refutes corrupted ensures", () => {
  const hasZ3 = resolveSolver("z3").ok;
  const hexPath = join(FIXTURES, "0grep-single_lit_prefilter_avx512.hex");
  const specPath = join(FIXTURES, "0grep-single_lit_prefilter_avx512.spec.json");
  const hintsPath = join(FIXTURES, "0grep-single_lit_prefilter_avx512.x86_64.proof.json");
  const specText = readFixture("0grep-single_lit_prefilter_avx512.spec.json");

  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", hexPath, "--spec", specPath, "--hints", hintsPath,
    "--fragment-exit", "-0x10", "--fragment-exit", "-0x231b6",
    "--smt-only",
    "--solver", hasZ3 ? "z3" : "none",
    "--jobs", "4",
    "--timeout-ms", "60000",
    "--no-cache",
  ]);
  assert.equal(res.status, hasZ3 ? 0 : 1, `0grep-single_lit_prefilter_avx512 failed: ${res.stdout} ${res.stderr}`);
  const j = JSON.parse(res.stdout) as {
    ok: boolean;
    verdict: string;
    schema: string;
    vcs: Array<{ name: string; status: string; reduction_status: string; solved_query_digests: string[] }>;
  };
  assert.equal(j.ok, hasZ3);
  assert.equal(j.verdict, hasZ3 ? "PROVED" : "UNPROVED");
  assert.equal(j.schema, PROOF_RECEIPT_SCHEMA);
  if (hasZ3) {
    assert.equal(j.vcs.length, 23);
    for (const vc of j.vcs) {
      if (vc.name === "vc_non_vacuity") {
        assert.equal(vc.status, "sat");
      } else {
        assert.equal(vc.status, "unsat", `${vc.name} expected unsat`);
        assert.equal(vc.reduction_status, "checked", `${vc.name} expected checked reduction`);
      }
    }
    const deadRet = j.vcs.find((v) => v.name === "vc_loop_30_6_ret");
    const deadInv = j.vcs.find((v) => v.name === "vc_loop_30_7_inv_30");
    assert.equal(deadRet?.solved_query_digests.length, 2, "dead path vc_loop_30_6_ret should discharge via 2-part checked BV contradiction");
    assert.equal(deadInv?.solved_query_digests.length, 2, "dead path vc_loop_30_7_inv_30 should discharge via 2-part checked BV contradiction");
  }

  if (hasZ3) {
    const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-slp-avx512-neg-"));
    try {
      // Negative control: asserting `pos == 1` unconditionally must REFUTE live on Z3 (`len = 0 -> pos = 0`).
      const badSpec = JSON.parse(specText) as { ensures: Array<Record<string, unknown>> };
      badSpec.ensures = [
        badSpec.ensures[0]!,
        { op: "eq", a: { op: "result", name: "pos" }, b: { op: "lit", sort: "u64", v: 1 } },
      ];
      const negSpec = join(tmpDir, "slp_bad_pos.spec.json");
      writeFileSync(negSpec, JSON.stringify(badSpec), "utf8");
      const negRes = runZero([
        "--experimental=prove", "prove",
        "--hex", hexPath, "--spec", negSpec, "--hints", hintsPath,
        "--fragment-exit", "-0x10", "--fragment-exit", "-0x231b6",
        "--smt-only", "--solver", "z3", "--timeout-ms", "45000",
      ]);
      assert.equal(negRes.status, 1, `single_lit_prefilter_avx512 with pos == 1 must refute: ${negRes.stdout}`);
      const negJ = JSON.parse(negRes.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(negJ.ok, false);
      assert.equal(negJ.verdict, "REFUTED");
      assert.equal(negJ.code, "prove-refuted");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("reduction checker (g3): exhaustive non-zero bitmask split accepts complete splits and rejects missing bits", () => {
  const orig = [
    "(set-logic QF_BV)",
    "(declare-const m (_ BitVec 16))",
    "(declare-const y (_ BitVec 16))",
    "(assert (not (= y y)))",
    "(check-sat)",
  ].join("\n");
  const mkPart = (cond: string): string => [
    "(set-logic QF_BV)",
    "(declare-const m (_ BitVec 16))",
    "(declare-const y (_ BitVec 16))",
    `(assert (not (=> ${cond} (= y y))))`,
    "(check-sat)",
  ].join("\n");
  const parts: string[] = [mkPart("(= m #x0000)")];
  for (let k = 0; k < 16; k++) {
    parts.push(mkPart(`(= ((_ extract ${String(k)} ${String(k)}) m) #b1)`));
  }
  assert.equal(checkVcReduction(orig, parts).ok, true);
  assert.equal(checkVcReduction(orig, parts.slice(1)).ok, false);
  assert.equal(checkVcReduction(orig, [...parts.slice(0, 8), ...parts.slice(9)]).ok, false);
});

test("reduction checker security: (g1)/(g2)/(g3) reject cross-part alias and existential-witness spoofing", () => {
  // 1. (g1) Two parts sharing fresh alias name `a` with different definitions (`#x01` vs `#x00`)
  //    each vacuously prove their guard for an invalid original goal `(= y #x01)` and MUST be rejected.
  {
    const orig = [
      "(set-logic QF_BV)",
      "(declare-const y (_ BitVec 8))",
      "(assert (not (= y #x01)))",
      "(check-sat)",
    ].join("\n");
    const p0 = [
      "(set-logic QF_BV)",
      "(declare-const y (_ BitVec 8))",
      "(declare-const a (_ BitVec 8))",
      "(assert (= a #x01))",
      "(assert (not (=> (= a #x00) (= y #x01))))",
      "(check-sat)",
    ].join("\n");
    const p1 = [
      "(set-logic QF_BV)",
      "(declare-const y (_ BitVec 8))",
      "(declare-const a (_ BitVec 8))",
      "(assert (= a #x00))",
      "(assert (not (=> (bvuge a #x01) (= y #x01))))",
      "(check-sat)",
    ].join("\n");
    const r = checkVcReduction(orig, [p0, p1]);
    assert.equal(r.ok, false, "conflicting fresh alias `a` across (g1) parts must be rejected");
  }

  // 2. (g2) Conflicting fresh alias `b` across Skolemized interval partition parts MUST be rejected.
  {
    const orig = [
      "(set-logic AUFBV)",
      "(declare-const y (_ BitVec 64))",
      "(assert (not (forall ((i (_ BitVec 64))) (= i y))))",
      "(check-sat)",
    ].join("\n");
    const pLt = [
      "(set-logic QF_BV)",
      "(declare-const y (_ BitVec 64))",
      "(declare-const sk_0 (_ BitVec 64))",
      "(declare-const b (_ BitVec 64))",
      "(assert (= b #x0000000000000000))",
      "(assert (not (=> (bvult sk_0 b) (= sk_0 y))))",
      "(check-sat)",
    ].join("\n");
    const pEq = [
      "(set-logic QF_BV)",
      "(declare-const y (_ BitVec 64))",
      "(declare-const sk_0 (_ BitVec 64))",
      "(declare-const b (_ BitVec 64))",
      "(assert (= b (bvadd sk_0 #x0000000000000001)))",
      "(assert (not (=> (= sk_0 b) (= sk_0 y))))",
      "(check-sat)",
    ].join("\n");
    const pGe = [
      "(set-logic QF_BV)",
      "(declare-const y (_ BitVec 64))",
      "(declare-const sk_0 (_ BitVec 64))",
      "(declare-const b (_ BitVec 64))",
      "(assert (= b sk_0))",
      "(assert (not (=> (and (bvuge sk_0 b) (bvuge (bvsub sk_0 b) #x0000000000000001)) (= sk_0 y))))",
      "(check-sat)",
    ].join("\n");
    const r = checkVcReduction(orig, [pLt, pEq, pGe]);
    assert.equal(r.ok, false, "conflicting fresh alias `b` across (g2) interval parts must be rejected");
  }

  // 3. (g3) Conflicting fresh alias `m` (`#x0001` in zero branch vs `#x0000` in bit branches) MUST be rejected.
  {
    const orig = [
      "(set-logic QF_BV)",
      "(declare-const y (_ BitVec 8))",
      "(assert (not (= y #x01)))",
      "(check-sat)",
    ].join("\n");
    const parts: string[] = [
      [
        "(set-logic QF_BV)",
        "(declare-const y (_ BitVec 8))",
        "(declare-const m (_ BitVec 16))",
        "(assert (= m #x0001))",
        "(assert (not (=> (= m #x0000) (= y #x01))))",
        "(check-sat)",
      ].join("\n"),
    ];
    for (let k = 0; k < 16; k++) {
      parts.push([
        "(set-logic QF_BV)",
        "(declare-const y (_ BitVec 8))",
        "(declare-const m (_ BitVec 16))",
        "(assert (= m #x0000))",
        `(assert (not (=> (= ((_ extract ${String(k)} ${String(k)}) m) #b1) (= y #x01))))`,
        "(check-sat)",
      ].join("\n"));
    }
    const r = checkVcReduction(orig, parts);
    assert.equal(r.ok, false, "conflicting fresh alias `m` across (g3) mask parts must be rejected");
  }

  // 4. (g3) Existential witnesses with the same name `ew_0` drawn from different `(exists ...)` hypotheses
  //    across parts MUST NOT be pooled as the same mask term.
  {
    const orig = [
      "(set-logic AUFBV)",
      "(declare-const y (_ BitVec 8))",
      "(assert (exists ((e (_ BitVec 16))) (= e #x0001)))",
      "(assert (exists ((e (_ BitVec 16))) (= e #x0000)))",
      "(assert (not (= y #x01)))",
      "(check-sat)",
    ].join("\n");
    const parts: string[] = [
      [
        "(set-logic QF_BV)",
        "(declare-const y (_ BitVec 8))",
        "(declare-const ew_0 (_ BitVec 16))",
        "(assert (= ew_0 #x0001))",
        "(assert (not (=> (= ew_0 #x0000) (= y #x01))))",
        "(check-sat)",
      ].join("\n"),
    ];
    for (let k = 0; k < 16; k++) {
      parts.push([
        "(set-logic QF_BV)",
        "(declare-const y (_ BitVec 8))",
        "(declare-const ew_0 (_ BitVec 16))",
        "(assert (= ew_0 #x0000))",
        `(assert (not (=> (= ((_ extract ${String(k)} ${String(k)}) ew_0) #b1) (= y #x01))))`,
        "(check-sat)",
      ].join("\n"));
    }
    const r = checkVcReduction(orig, parts);
    assert.equal(r.ok, false, "same-named existential witnesses from distinct hypotheses must not pool in (g3)");
  }

  // (5) Security Review on ce82317: input declaring `__SK__` must not collide with (g2) Skolem normalization.
  // Original VC has an INVALID goal `forall x. x != b` (false at x == b) and declares `__SK__ != b`.
  // All three parts are genuinely UNSAT, yet the middle part splits on original-VC `__SK__` instead of `sk_1`.
  {
    const orig = [
      "(set-logic AUFBV)",
      "(declare-const b (_ BitVec 64))",
      "(declare-const __SK__ (_ BitVec 64))",
      "(assert (not (= __SK__ b)))",
      "(assert (not (forall ((x (_ BitVec 64))) (not (= x b)))))",
      "(check-sat)",
    ].join("\n");
    const parts = [
      [
        "(set-logic QF_BV)",
        "(declare-const b (_ BitVec 64))",
        "(declare-const __SK__ (_ BitVec 64))",
        "(declare-const sk_0 (_ BitVec 64))",
        "(assert (not (= __SK__ b)))",
        "(assert (not (=> (bvult sk_0 b) (not (= sk_0 b)))))",
        "(check-sat)",
      ].join("\n"),
      [
        "(set-logic QF_BV)",
        "(declare-const b (_ BitVec 64))",
        "(declare-const __SK__ (_ BitVec 64))",
        "(declare-const sk_1 (_ BitVec 64))",
        "(assert (not (= __SK__ b)))",
        "(assert (not (=> (= __SK__ b) (not (= sk_1 b)))))",
        "(check-sat)",
      ].join("\n"),
      [
        "(set-logic QF_BV)",
        "(declare-const b (_ BitVec 64))",
        "(declare-const __SK__ (_ BitVec 64))",
        "(declare-const sk_2 (_ BitVec 64))",
        "(assert (not (= __SK__ b)))",
        "(assert (not (=> (and (bvuge sk_2 b) (bvuge (bvsub sk_2 b) #x0000000000000001)) (not (= sk_2 b)))))",
        "(check-sat)",
      ].join("\n"),
    ];
    const r = checkVcReduction(orig, parts);
    assert.equal(r.ok, false, "original-VC symbol named __SK__ must not collide with (g2) Skolem normalization");
  }
});

test("omitSelectsInTail regression: reduced tail parts keep every scalar defining assertion", () => {
  const hasZ3 = resolveSolver("z3").ok;
  const kernels: readonly { name: string; spec: string; vcName: string; requiredAssert: string }[] = [
    {
      name: "find_lf_avx512",
      spec: "0grep-find_lf_avx512.spec.json",
      vcName: "vc_loop_5_1_ret",
      requiredAssert: "(assert (= t_8 (bvand t_7 t_7)))",
    },
    {
      name: "find_byte_avx512",
      spec: "0grep-find_byte_avx512-abi.spec.json",
      vcName: "vc_loop_5_1_ret",
      requiredAssert: "(assert (= t_8 (bvand t_7 t_7)))",
    },
    {
      name: "find_lf_sse2",
      spec: "0grep-find_lf_sse2.spec.json",
      vcName: "vc_loop_10_1_ret",
      requiredAssert: "(assert (= t_15 ((_ zero_extend 16) ",
    },
  ];

  for (const k of kernels) {
    const hexParsed = parseHexInput(readFixture(`0grep-${k.name}.hex`));
    assert.equal(hexParsed.ok, true, `${k.name} hex parse failed`);
    if (!hexParsed.ok) continue;
    const specParsed = parseAndValidateSpec(readFixture(k.spec), null);
    assert.equal(specParsed.ok, true, `${k.name} spec parse failed`);
    if (!specParsed.ok) continue;
    const hintsParsed = parseProofHints(readFixture(`0grep-${k.name}.x86_64.proof.json`), specParsed.spec);
    assert.equal(hintsParsed.ok, true, `${k.name} hints parse failed`);
    if (!hintsParsed.ok) continue;

    const emitted = emitX64ProofVcs(hexParsed.bytes, specParsed.spec, hintsParsed.hints, false, true, []);
    assert.equal(emitted.ok, true, `${k.name} VC emit failed`);
    if (!emitted.ok) continue;

    const vc = emitted.vcs.find((v) => v.name === k.vcName);
    assert.ok(vc !== undefined, `${k.name} missing ${k.vcName}`);
    assert.ok(vc.qfParts !== undefined && vc.qfParts.length > 0, `${k.name} ${k.vcName} expected qfParts`);
    const rc = checkVcReduction(vc.smt2, vc.qfParts);
    assert.equal(rc.ok, true, `${k.name} ${k.vcName} checkVcReduction failed`);

    // Map every original defining assertion `(= sym rhs)` and wide-vector declarations in the VC.
    const origDefs = new Map<string, string>();
    const wideVecSyms = new Set<string>();
    for (const line of vc.smt2.split("\n")) {
      const mW = line.match(/^\(declare-const (t_\d+) \(_ BitVec (?:128|256|512)\)\)$/);
      if (mW !== null) wideVecSyms.add(mW[1] as string);
      const mD = line.match(/^\(assert \(= (tb?_\d+) (.+)\)\)$/);
      if (mD !== null) origDefs.set(mD[1] as string, mD[2] as string);
    }

    // Locate the Skolemized tail guard parts (`skAddr < base` and `skAddr >= base + stride`).
    const tailIndices: number[] = [];
    for (let pi = 0; pi < vc.qfParts.length; pi++) {
      const part = vc.qfParts[pi] as string;
      const goalLine = part.trim().split("\n").at(-2) ?? "";
      if (
        part.includes("sk_0") &&
        (goalLine.includes("(bvult (bvadd s0_rdi sk_0)") || goalLine.includes("(bvuge (bvsub (bvadd s0_rdi sk_0)"))
      ) {
        tailIndices.push(pi);
      }
    }
    assert.equal(tailIndices.length, 2, `${k.name} ${k.vcName} expected 2 Skolemized tail guard parts, got ${String(tailIndices.length)}`);

    // Check every `QF_ABV` reduced part (excluding standalone `QF_BV` chained helper lemmas):
    // any referenced symbol whose original definition does not read memory `(select ...)` and
    // does not reference a wide vector (128/256/512-bit) MUST keep its defining assertion.
    for (let pi = 0; pi < vc.qfParts.length; pi++) {
      const part = vc.qfParts[pi] as string;
      if (part.startsWith("(set-logic QF_BV)\n")) continue;
      const partDefs = new Set<string>();
      const partRefs = new Set<string>();
      for (const line of part.split("\n")) {
        if (!line.startsWith("(assert ")) continue;
        const mD = line.match(/^\(assert \(= (tb?_\d+) (.+)\)\)$/);
        if (mD !== null) {
          partDefs.add(mD[1] as string);
          const toks = (mD[2] as string).match(/\btb?_\d+\b/g);
          if (toks !== null) for (const tok of toks) partRefs.add(tok);
        } else {
          const toks = line.match(/\btb?_\d+\b/g);
          if (toks !== null) for (const tok of toks) partRefs.add(tok);
        }
      }
      for (const ref of partRefs) {
        if (partDefs.has(ref)) continue;
        const origRhs = origDefs.get(ref);
        if (origRhs === undefined) continue;
        const readsMem = origRhs.includes("(select ");
        const toks = origRhs.match(/\btb?_\d+\b/g) ?? [];
        const readsWideVec = toks.some((t) => wideVecSyms.has(t));
        assert.equal(
          readsMem || readsWideVec,
          true,
          `${k.name} ${k.vcName} part ${String(pi)} dropped scalar defining assertion (= ${ref} ${origRhs})`,
        );
      }
    }

    // Explicit regression check for the tail guard parts:
    // defining assertions needed to constrain the `bsf` input mask MUST be retained.
    for (const tailIdx of tailIndices) {
      const tailPart = vc.qfParts[tailIdx] as string;
      assert.equal(
        tailPart.includes(k.requiredAssert),
        true,
        `${k.name} ${k.vcName} part ${String(tailIdx)} must retain ${k.requiredAssert}`,
      );
    }

    if (hasZ3) {
      const hiTailIdx = tailIndices[tailIndices.length - 1] as number;
      const rTail = spawnSync("z3", ["-in"], { input: vc.qfParts[hiTailIdx] as string, encoding: "utf8", timeout: 30_000 });
      assert.equal(rTail.status, 0, `${k.name} part ${String(hiTailIdx)} z3 exited ${String(rTail.status)}: ${rTail.stderr}`);
      assert.equal(rTail.stdout.trim(), "unsat", `${k.name} ${k.vcName} part ${String(hiTailIdx)} must be unsat (was ${rTail.stdout.trim()})`);
    }
  }
});
