import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  evaluateAssurancePolicyWithMechanizedCert,
  type AssuranceEvaluationInput,
} from "../src/verify/assurance-policy.ts";
import { X64_SCALAR_LEAF_V1_FRAGMENT } from "../src/verify/certified-fragments.ts";
import { computeDimacsCnfSha256, serializeDimacsCnf } from "../src/verify/dimacs-lrat.ts";
import {
  HOL_CHECKER_LOCK_SCHEMA,
  parseHolCheckerLockfile,
  verifyMechanizedFragmentBundle,
  type HolCheckerLockfile,
  type MechanizedVcProofItem,
} from "../src/verify/mechanized-cert.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

function shaText(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function shaFile(path: string): string {
  return "sha256:" + createHash("sha256").update(readFileSync(path)).digest("hex");
}

const GOOD_CNF = serializeDimacsCnf({
  numVars: 2,
  clauses: [
    [1, 2],
    [-1, 2],
    [-2],
  ],
});
const GOOD_CNF_SHA = computeDimacsCnfSha256(GOOD_CNF);
const GOOD_LRAT = [
  "4 2 0 1 2 0",
  "5 0 4 3 0",
  "",
].join("\n");

const GOOD_SMT2 = [
  "(set-logic QF_UF)",
  "(declare-const p1 Bool)",
  "(declare-const p2 Bool)",
  "(assert (or p1 p2))",
  "(assert (or (not p1) p2))",
  "(assert (not p2))",
  "(check-sat)",
  "",
].join("\n");

function makeVc(vcId: string, overrides?: Partial<MechanizedVcProofItem>): MechanizedVcProofItem {
  return {
    vcId,
    smt2Text: GOOD_SMT2,
    cnfText: GOOD_CNF,
    expectedCnfSha256: GOOD_CNF_SHA,
    lratText: GOOD_LRAT,
    ...overrides,
  };
}

function loadHexNibbleBytes(): readonly number[] {
  const p = join(REPO_ROOT, "catalog/codec/hex_nibble@0.0.0/x86_64/code.hex");
  const parsed = parseHexWithMap(readFileSync(p, "utf8"), p);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("unreachable");
  return parsed.map.bytes;
}

test("native/lrat-check.c compiles cleanly under clang -Werror, validates real LRAT proofs for kernel_checked, and refuses mechanized_certified", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-lrat-c-ref-"));
  try {
    const trustedDir = join(work, "trusted-root");
    const producerDir = join(work, "producer-repo");
    mkdirSync(trustedDir, { recursive: true });
    mkdirSync(producerDir, { recursive: true });

    const outBin = join(trustedDir, "lrat-check");
    const lockPath = join(trustedDir, "lrat-check.lock.json");
    const build = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, "scripts/build-hol-check.ts"),
        "--mode",
        "native-ref",
        "--out",
        outBin,
        "--lock-out",
        lockPath,
      ],
      { encoding: "utf8" },
    );
    assert.equal(build.status, 0, `build-hol-check failed: ${build.stderr}`);

    const lockText = readFileSync(lockPath, "utf8");
    const parsedLock = parseHolCheckerLockfile(lockText);
    assert.equal(parsedLock.ok, true, parsedLock.ok ? "" : parsedLock.message);
    if (!parsedLock.ok) return;

    const bytes = loadHexNibbleBytes();
    const spec = {
      checkerId: parsedLock.lock.checker_id,
      binaryPath: outBin,
      expectedBinarySha256: parsedLock.lock.binary_sha256,
      basisFfiSha256: parsedLock.lock.basis_ffi_sha256,
      lockfilePath: lockPath,
      expectedLockfileSha256: shaText(lockText),
      producerWritableRoots: [producerDir],
      allowCache: false,
    };

    // Honest kernel_checked path succeeds via live compiled C LRAT checker.
    const kc = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_post"],
      vcs: [makeVc("vc_post")],
      checkerSpec: spec,
      requireMechanizedCertified: false,
    });
    assert.equal(kc.ok, true, kc.ok ? "" : kc.message);
    if (kc.ok) {
      assert.equal(kc.assuranceLevel, "kernel_checked");
      assert.equal(kc.assuranceFact, "kernel_checked_native_lrat");
      assert.equal(kc.checkerOrigin, "unproved_native");
      assert.equal(kc.verifiedVcs.length, 1);
      assert.equal(kc.verifiedVcs[0]!.lratStepsChecked, 2);
    }

    // Honesty invariant: unproved_native MUST fail closed when requireMechanizedCertified: true.
    const deniedMech = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_post"],
      vcs: [makeVc("vc_post")],
      checkerSpec: spec,
      requireMechanizedCertified: true,
    });
    assert.equal(deniedMech.ok, false);
    if (!deniedMech.ok) {
      assert.equal(deniedMech.code, "cert-checker-not-mechanized");
    }

    // Direct negative check against compiled native/lrat-check binary: bad LRAT hint MUST exit non-zero with empty stdout.
    const badCnfPath = join(producerDir, "good.cnf");
    const badLratPath = join(producerDir, "bad.lrat");
    writeFileSync(badCnfPath, GOOD_CNF, "utf8");
    writeFileSync(badLratPath, "4 0 1 0\n", "utf8");
    const badRun = spawnSync(outBin, [badCnfPath, badLratPath], { encoding: "utf8" });
    assert.notEqual(badRun.status, 0);
    assert.equal(badRun.stdout, "");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("verifyMechanizedFragmentBundle emits mechanized_certified for hol4_cakeml_compiled lockfile and enforces all P1.1 negative controls", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-mech-cert-test-"));
  try {
    const trustedDir = join(work, "trusted-root");
    const producerDir = join(work, "producer-repo");
    mkdirSync(trustedDir, { recursive: true });
    mkdirSync(producerDir, { recursive: true });

    // Compile the real LRAT checker binary and lock it as a simulated HOL4/CakeML compiled binary
    // to exercise the full verified-checker lockfile + execution contract end-to-end.
    const holBin = join(trustedDir, "zero-hol-check");
    const cc = spawnSync(
      "clang",
      [
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        join(REPO_ROOT, "native/lrat-check.c"),
        "-o",
        holBin,
      ],
      { encoding: "utf8" },
    );
    assert.equal(cc.status, 0, cc.stderr);
    chmodSync(holBin, 0o755);

    const basisFfiPath = join(trustedDir, "basis_ffi.c");
    writeFileSync(basisFfiPath, "/* pinned CakeML basis_ffi.c fixture */\n", "utf8");

    const lockPath = join(trustedDir, "zero-hol-check.lock.json");
    const lockBuild = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, "scripts/build-hol-check.ts"),
        "--mode",
        "hol4-lock",
        "--binary",
        holBin,
        "--basis-ffi",
        basisFfiPath,
        "--backend",
        "cake_lpr",
        "--hol4-commit",
        "1".repeat(40),
        "--cakeml-commit",
        "2".repeat(40),
        "--lock-out",
        lockPath,
      ],
      { encoding: "utf8" },
    );
    assert.equal(lockBuild.status, 0, lockBuild.stderr);

    const lockText = readFileSync(lockPath, "utf8");
    const lockObj = JSON.parse(lockText) as HolCheckerLockfile;
    assert.equal(lockObj.schema, HOL_CHECKER_LOCK_SCHEMA);

    const bytes = loadHexNibbleBytes();
    const baseSpec = {
      checkerId: lockObj.checker_id,
      binaryPath: holBin,
      expectedBinarySha256: shaFile(holBin),
      basisFfiSha256: shaFile(basisFfiPath),
      lockfilePath: lockPath,
      expectedLockfileSha256: shaText(lockText),
      producerWritableRoots: [producerDir],
      allowCache: false,
    };

    // Positive control: hol4_cakeml_compiled awards `mechanized_certified:x64-scalar-leaf-v1`.
    const ok = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_1", "vc_2"],
      vcs: [makeVc("vc_1"), makeVc("vc_2")],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
    if (ok.ok) {
      assert.equal(ok.assuranceLevel, "mechanized_certified");
      assert.equal(ok.assuranceFact, "mechanized_certified:x64-scalar-leaf-v1");
      assert.equal(ok.theoryDigest, X64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest);
      assert.equal(ok.verifiedVcs.length, 2);
    }

    // Negative 1: unadmitted memory load instruction -> status "unsupported".
    const negMem = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes: [0x48, 0x8b, 0x07, 0xc3], // mov rax, [rdi]; ret
      expectedVcIds: ["vc_1"],
      vcs: [makeVc("vc_1")],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negMem.ok, false);
    if (!negMem.ok) assert.equal(negMem.status, "unsupported");

    // Negative 2: sampled ISA reference (avx512) blocks mechanized_certified with explicit premise.
    const negAvx512 = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base", "avx512"],
      bytes,
      expectedVcIds: ["vc_1"],
      vcs: [makeVc("vc_1")],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negAvx512.ok, false);
    if (!negAvx512.ok) {
      assert.equal(negAvx512.code, "cert-isa-reference-not-specification-grade");
      assert.ok(negAvx512.premises?.includes("isa_reference_sampled:avx512"));
    }

    // Negative 3: floating-point VC capped at solver_crosschecked.
    const negFp = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_fp"],
      vcs: [makeVc("vc_fp", { smt2Text: "(declare-const x Float64)\n(assert (fp.eq x x))\n" })],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negFp.ok, false);
    if (!negFp.ok) assert.equal(negFp.code, "cert-vc-fp-capped");

    // Negative 4: cache-enabled spec or cacheHit VC refused fail-closed.
    const negCacheSpec = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_1"],
      vcs: [makeVc("vc_1")],
      checkerSpec: { ...baseSpec, allowCache: true },
      requireMechanizedCertified: true,
    });
    assert.equal(negCacheSpec.ok, false);
    if (!negCacheSpec.ok) assert.equal(negCacheSpec.code, "cert-cache-forbidden");

    const negCacheVc = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_1"],
      vcs: [makeVc("vc_1", { cacheHit: true })],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negCacheVc.ok, false);
    if (!negCacheVc.ok) assert.equal(negCacheVc.code, "cert-cache-forbidden");

    // Negative 5: dropped VC refused fail-closed.
    const negDrop = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_1", "vc_2"],
      vcs: [makeVc("vc_1")],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negDrop.ok, false);
    if (!negDrop.ok) assert.equal(negDrop.code, "cert-vc-set-mismatch");

    // Negative 6: wrong CNF digest / truncated DIMACS / bad LRAT proof refused fail-closed.
    const negTrunc = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_1"],
      vcs: [makeVc("vc_1", { cnfText: "p cnf 2 3\n1 2 0\n" })],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negTrunc.ok, false);
    if (!negTrunc.ok) assert.equal(negTrunc.code, "cert-dimacs-invalid");

    const negBadLrat = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_1"],
      vcs: [makeVc("vc_1", { lratText: "4 0 1 0\n" })],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negBadLrat.ok, false);
    if (!negBadLrat.ok) assert.equal(negBadLrat.code, "cert-lrat-failed");

    // Negative 7: lockfile theory_digest mismatch refused fail-closed.
    const badTheoryLock = JSON.stringify({ ...lockObj, theory_digest: "sha256:" + "0".repeat(64) }) + "\n";
    const badTheoryPath = join(trustedDir, "bad-theory.lock.json");
    writeFileSync(badTheoryPath, badTheoryLock, "utf8");
    const negTheory = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_1"],
      vcs: [makeVc("vc_1")],
      checkerSpec: {
        ...baseSpec,
        lockfilePath: badTheoryPath,
        expectedLockfileSha256: shaText(badTheoryLock),
      },
      requireMechanizedCertified: true,
    });
    assert.equal(negTheory.ok, false);
    if (!negTheory.ok) assert.equal(negTheory.code, "cert-theory-digest-mismatch");

    // Negative 8 (#discussion_r5088549091): satisfiable propositional SMT VC paired with an
    // unrelated valid CNF refutation MUST fail closed (`cert-smt-cnf-mismatch`).
    const negSatProp = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_sat_prop"],
      vcs: [
        makeVc("vc_sat_prop", {
          smt2Text: "(set-logic QF_UF)\n(declare-const p1 Bool)\n(assert p1)\n(check-sat)\n",
        }),
      ],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negSatProp.ok, false);
    if (!negSatProp.ok) assert.equal(negSatProp.code, "cert-smt-cnf-mismatch");

    // Negative 9 (#discussion_r5088549091): satisfiable BV SMT VC whose bit-blasting is not
    // verified against cnfText MUST fail closed (`cert-smt-cnf-binding-unproved`).
    const negSatBv = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_sat_bv"],
      vcs: [
        makeVc("vc_sat_bv", {
          smt2Text: "(set-logic QF_BV)\n(declare-const rdi (_ BitVec 64))\n(assert (= rdi rdi))\n(check-sat)\n",
        }),
      ],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negSatBv.ok, false);
    if (!negSatBv.ok) assert.equal(negSatBv.code, "cert-smt-cnf-binding-unproved");

    // Negative 10: post-(check-sat) assertion smuggling must fail closed
    const negPostCheckSat = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_post_cs"],
      vcs: [
        makeVc("vc_post_cs", {
          smt2Text: "(set-logic QF_UF)\n(declare-const p1 Bool)\n(assert p1)\n(check-sat)\n(assert (not p1))\n",
        }),
      ],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negPostCheckSat.ok, false);
    if (!negPostCheckSat.ok) assert.equal(negPostCheckSat.code, "cert-smt-cnf-binding-unproved");

    // Negative 11: deeply nested S-expr fails closed cleanly without stack overflow
    const deepSmt = "(".repeat(200) + "a" + ")".repeat(200);
    const negDeep = verifyMechanizedFragmentBundle({
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_deep"],
      vcs: [makeVc("vc_deep", { smt2Text: deepSmt })],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(negDeep.ok, false);
    if (!negDeep.ok) assert.equal(negDeep.code, "cert-smt-cnf-binding-unproved");

    // 12. Integration: evaluateAssurancePolicyWithMechanizedCert awards `mechanized_certified` +
    //     `proof_replayed` on verified hol4_cakeml_compiled bundle, fails closed with contradiction
    //     on rejected bundles, and refuses `mechanized_certified` on unproved_native bundles.
    const basePolicyInput: AssuranceEvaluationInput = {
      axes: {
        cf: ["static_decoded", "dual_decoder_checked", "cfg_closed"],
        spatial: ["spatial_checked"],
        temporal: ["temporal_checked"],
        syscalls: ["syscall_bounded"],
        functional: ["formula_checked", "solver_crosschecked"],
        ct_timing: [],
        secret_erasure: [],
      },
      premises: [],
      requireFunctional: true,
    };
    const mechPolicyOk = evaluateAssurancePolicyWithMechanizedCert("deployed-execution", basePolicyInput, {
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_policy_1"],
      vcs: [makeVc("vc_policy_1")],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(mechPolicyOk.decision.ok, true, JSON.stringify(mechPolicyOk.decision.failures));
    assert.ok(mechPolicyOk.decision.effectiveAxes.functional.includes("mechanized_certified"));
    assert.ok(mechPolicyOk.decision.effectiveAxes.functional.includes("proof_replayed"));

    // Rejected bundle invalidates every axis via contradiction_observed.
    const mechPolicyBad = evaluateAssurancePolicyWithMechanizedCert("deployed-execution", basePolicyInput, {
      isaArch: "x86_64",
      usedExtensions: ["base"],
      bytes,
      expectedVcIds: ["vc_sat_bv"],
      vcs: [
        makeVc("vc_sat_bv", {
          smt2Text: "(set-logic QF_BV)\n(declare-const rdi (_ BitVec 64))\n(assert (= rdi rdi))\n(check-sat)\n",
        }),
      ],
      checkerSpec: baseSpec,
      requireMechanizedCertified: true,
    });
    assert.equal(mechPolicyBad.decision.ok, false);
    assert.equal(mechPolicyBad.decision.contradicted, true);
    assert.deepEqual(mechPolicyBad.decision.effectiveAxes.functional, []);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
