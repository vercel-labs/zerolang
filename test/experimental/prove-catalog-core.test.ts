/**
 * Focused tests for:
 *  1. `lia-translate.ts` + `reduction-check.ts` speedups:
 *     - Alignment-mask lowering (`bvand x ~(2^k - 1)` -> `(* 2^k (div x 2^k))`).
 *     - Byte-concat equality (`(= v1 v2)`) and byte-concat zero-difference (`(= t_sub 0)` where
 *       `t_sub = bvsub(concatA, concatB)`) elimination to byte-wise equalities.
 *  2. Section 3 (Reach) catalog bundle proofs inside `catalog/`:
 *     - All 7 bundles (`arena/reset`, `core/memchr`, `core/find_byte`, `core/strlen`,
 *       `core/memcpy`, `core/memcmp`, `core/memset`) pass `zero catalog verify --dir` and prove
 *       `PROVED` under live Z3 with 0 `--smt-only` (`profile: zerolang-leaf-v1`), and refute
 *       1-byte code mutations.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { resolveBundleFileOnDisk } from "../../src/catalog/layout.ts";

import {
  checkBvToAufliaTranslation,
  checkConcatExtractSimplification,
  simplifyBvConcatExtracts,
  solveVcBatchWithEvidenceAsync,
  tryCheckedLowerQfBvToQfAuflia,
} from "../../src/experimental/prove/index.ts";
import { ROOT } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function runZeroCli(args: readonly string[], timeoutMs = 60_000) {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(ROOT, zeroBin), args, { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
}

test(
  "lia-translate + reduction-check: alignment masks and byte-concat zero-difference preserve exact satisfiability",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  async () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

    // 1. Alignment mask bvand x #xfffffffffffffff8 -> (* 8 (div x 8)): unsat + sat controls + independent checker
    const alignUnsat = [
      "(set-logic QF_BV)",
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 64))",
      "(declare-const y (_ BitVec 64))",
      "(assert (= y (bvand x #xfffffffffffffff8)))",
      "(assert (not (and (bvule y x) (= (bvand y #x0000000000000007) #x0000000000000000))))",
      "(check-sat)",
    ].join("\n");
    const alignLia = tryCheckedLowerQfBvToQfAuflia(alignUnsat);
    assert.ok(alignLia !== null, "expected alignment mask query to lower to QF_AUFLIA");
    assert.ok(alignLia.includes("(* 8 (div x 8))"), alignLia);
    assert.equal(checkBvToAufliaTranslation(alignUnsat, alignLia).ok, true);
    assert.equal(checkBvToAufliaTranslation(alignUnsat, alignLia.replace("(* 8 (div x 8))", "(* 4 (div x 8))")).ok, false);

    const rAlignUnsat = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "single",
      vcs: [{ name: "vc_align_unsat", kind: "proof", smt2: alignUnsat, qfParts: [alignUnsat], sha256: "sha256:" + "0".repeat(64) }],
      timeoutMs: 5_000,
      evidenceSink: [],
    });
    assert.equal(rAlignUnsat.ok, true);
    assert.equal(rAlignUnsat.verdict, "PROVED");

    const alignSat = [
      "(set-logic QF_BV)",
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 64))",
      "(assert (not (= (bvand x #xfffffffffffffff8) x)))",
      "(check-sat)",
    ].join("\n");
    const rAlignSat = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "single",
      vcs: [{ name: "vc_align_sat", kind: "proof", smt2: alignSat, qfParts: [alignSat], sha256: "sha256:" + "0".repeat(64) }],
      timeoutMs: 5_000,
      evidenceSink: [],
    });
    assert.equal(rAlignSat.ok, false);
    assert.equal(rAlignSat.verdict, "REFUTED");

    // 2. Byte-concat zero-difference (= t_sub #x0000) where t_sub = (bvsub t_a (concat b1 b0))
    const concatDiffUnsat = [
      "(set-logic QF_ABV)",
      "(set-option :produce-models false)",
      "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
      "(declare-const p (_ BitVec 64))",
      "(declare-const q (_ BitVec 64))",
      "(declare-const t_a (_ BitVec 16))",
      "(declare-const t_sub (_ BitVec 16))",
      "(assert (= t_a (concat (select mem (bvadd p #x0000000000000001)) (select mem p))))",
      "(assert (= t_sub (bvsub t_a (concat (select mem (bvadd q #x0000000000000001)) (select mem q)))))",
      "(assert (= t_sub #x0000))",
      "(assert (not (= (select mem p) (select mem q))))",
      "(check-sat)",
    ].join("\n");
    const simp = simplifyBvConcatExtracts(concatDiffUnsat);
    assert.equal(simp.includes("concat"), false, "concat temporaries should be eliminated: " + simp);
    assert.equal(simp.includes("bvsub"), false, "bvsub temporary should be eliminated: " + simp);
    assert.equal(checkConcatExtractSimplification(concatDiffUnsat, simp).ok, true);
    const liaDiff = tryCheckedLowerQfBvToQfAuflia(concatDiffUnsat);
    assert.ok(liaDiff !== null);
    const rDiff = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "single",
      vcs: [{ name: "vc_concat_diff", kind: "proof", smt2: concatDiffUnsat, qfParts: [concatDiffUnsat], sha256: "sha256:" + "0".repeat(64) }],
      timeoutMs: 5_000,
      evidenceSink: [],
    });
    assert.equal(rDiff.ok, true);

    // 3. Non-zero-lo byte extract ((_ extract 15 8) x) and constant (bvlshr x #x...8) lower identically
    const extractShiftUnsat = [
      "(set-logic QF_BV)",
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 64))",
      "(assert (not (= ((_ extract 15 8) x) ((_ extract 7 0) (bvlshr x #x0000000000000008)))))",
      "(check-sat)",
    ].join("\n");
    const extractShiftLia = tryCheckedLowerQfBvToQfAuflia(extractShiftUnsat);
    assert.ok(extractShiftLia !== null, "expected extract(15,8) and bvlshr 8 to lower to QF_AUFLIA");
    assert.equal(checkBvToAufliaTranslation(extractShiftUnsat, extractShiftLia).ok, true);
    const rExSh = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "single",
      vcs: [{ name: "vc_extract_shift", kind: "proof", smt2: extractShiftUnsat, qfParts: [extractShiftUnsat], sha256: "sha256:" + "0".repeat(64) }],
      timeoutMs: 5_000,
      evidenceSink: [],
    });
    assert.equal(rExSh.ok, true);
  },
);

test(
  "catalog bundle proofs: 7 integer x86-64 bundles pass catalog verify + live Z3 PROVED (0 --smt-only) and refute mutations",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

    const bundles = [
      "catalog/arena/x86_64/reset@0.0.0",
      "catalog/core/x86_64/memchr@0.0.0",
      "catalog/core/x86_64/find_byte@0.0.0",
      "catalog/core/x86_64/strlen@0.0.0",
      "catalog/core/x86_64/memcpy@0.0.0",
      "catalog/core/x86_64/memcmp@0.0.0",
      "catalog/core/x86_64/memset@0.0.0",
    ];

    for (const dir of bundles) {
      const cv = runZeroCli(["catalog", "verify", "--dir", dir]);
      assert.equal(cv.status, 0, `catalog verify failed for ${dir}: ${cv.stdout}${cv.stderr}`);
      const cvJson = JSON.parse(cv.stdout) as { ok: boolean };
      assert.equal(cvJson.ok, true);

      const pr = runZeroCli([
        "--experimental=prove",
        "prove",
        "--dir",
        dir,
        "--solver",
        "z3",
        "--no-cache",
      ]);
      assert.equal(pr.status, 0, `prove failed for ${dir}: ${pr.stdout}${pr.stderr}`);
      const prJson = JSON.parse(pr.stdout) as { ok: boolean; verdict: string; profile: string };
      assert.equal(prJson.ok, true, `${dir} not ok`);
      assert.equal(prJson.verdict, "PROVED", `${dir} not PROVED`);
      assert.notEqual(prJson.profile, "smt-only", `${dir} must not use smt-only`);
    }

    // Negative mutation controls: 1-byte mutation in arena/reset and core/find_byte must be REFUTED
    const tmpDir = mkdtempSync(join(tmpdir(), "zl-cat-mut-"));
    try {
      // Mutate arena/reset: `mov [rdi+8], rax` (48 89 47 08) -> `mov [rdi+16], rax` (48 89 47 10)
      const resetMutHex = join(tmpDir, "reset-mut.hex");
      const resetOrig = readFileSync(join(ROOT, "catalog/arena/x86_64/reset@0.0.0/x86_64/code.hex"), "utf8");
      writeFileSync(resetMutHex, resetOrig.replace("48 89 47 08", "48 89 47 10"), "utf8");
      const rResetMut = runZeroCli([
        "--experimental=prove",
        "prove",
        "--hex",
        resetMutHex,
        "--spec",
        resolveBundleFileOnDisk(join(ROOT, "catalog/arena/x86_64/reset@0.0.0"), "spec.json")!.path,
        "--contract",
        join(ROOT, "catalog/arena/x86_64/reset@0.0.0/contract.json"),
        "--solver",
        "z3",
        "--no-cache",
      ]);
      assert.equal(rResetMut.status, 1, rResetMut.stdout);
      assert.equal((JSON.parse(rResetMut.stdout) as { verdict: string }).verdict, "REFUTED");

      // Mutate core/find_byte: `cmp byte [rdi + rax], dl` (38 14 07) -> `je` flipped to `jne` (74 08 -> 75 08)
      const findMutHex = join(tmpDir, "find-mut.hex");
      const findOrig = readFileSync(join(ROOT, "catalog/core/x86_64/find_byte@0.0.0/x86_64/code.hex"), "utf8");
      writeFileSync(findMutHex, findOrig.replace("74 08", "75 08"), "utf8");
      const rFindMut = runZeroCli([
        "--experimental=prove",
        "prove",
        "--hex",
        findMutHex,
        "--spec",
        resolveBundleFileOnDisk(join(ROOT, "catalog/core/x86_64/find_byte@0.0.0"), "spec.json")!.path,
        "--contract",
        join(ROOT, "catalog/core/x86_64/find_byte@0.0.0/contract.json"),
        "--hints",
        join(ROOT, "catalog/core/x86_64/find_byte@0.0.0/proof/x86_64/proof.json"),
        "--solver",
        "z3",
        "--no-cache",
      ]);
      assert.equal(rFindMut.status, 1, rFindMut.stdout);
      assert.equal((JSON.parse(rFindMut.stdout) as { verdict: string }).verdict, "REFUTED");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);
