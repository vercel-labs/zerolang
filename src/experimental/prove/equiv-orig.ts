/**
 * SMT bit-vector equivalence prover (`zero --experimental=prove --equiv-orig`) comparing an
 * ELF64 target symbol's original bytes against an author-committed replacement in a native
 * patch manifest.
 *
 * Uses `emitX64EquivOrigSmt2` / `emitArm64EquivOrigSmt2` + Z3/Bitwuzla (`runSmt2`) to prove
 * `forall inputs . Out(new) == Out(orig)` across all acyclic return paths, emitting:
 *   - `verdict: "proved"` + evaluator-keyed HMAC-sealed `zerolang-native-patch-proof-v1`
 *     evidence (directly consumable by `zero native-patch-apply --proof-evidence`), OR
 *   - `verdict: "counterexample"` with concrete input/output register assignments extracted
 *     from the solver model on any semantic discrepancy, OR
 *   - `verdict: "unknown"` (fail closed) on timeout, solver unavailability, or unmodeled ops.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/foreign/`.
 */
import { createHash, createHmac } from "node:crypto";

import { openEvaluatorKey } from "../../receipt/key.ts";
import { emitArm64EquivOrigSmt2 } from "./smt-arm64.ts";
import { emitX64EquivOrigSmt2 } from "./smt-x64.ts";
import {
  resolveSolver,
  resolveSolverPlan,
  runSmt2,
  runSmt2Trusted,
  type ActiveSolver,
  type SolverChoice,
} from "./solver.ts";

export const NATIVE_PATCH_PROOF_SCHEMA = "zerolang-native-patch-proof-v1";
export const NATIVE_PATCH_PROVER_VERSION = "zerolang-equiv-orig-v1";

export type EquivOrigCounterexample = {
  pair_index: number;
  orig_path_index: number;
  new_path_index: number;
  input_regs: Record<string, string>;
  orig_result: string | null;
  new_result: string | null;
  orig_sp: string | null;
  new_sp: string | null;
};

/**
 * Strict `zerolang-native-patch-proof-v1` evidence object written to `--out <proof.json>`.
 * Matches PR 2.2's `parseProofEvidenceJson` schema and canonical digest verbatim.
 */
export type NativePatchProofEvidenceDoc = {
  schema: "zerolang-native-patch-proof-v1";
  ok: boolean;
  verdict: "proved" | "counterexample" | "unknown";
  solver: string;
  prover_version: string;
  target: "linux-x86_64" | "linux-aarch64";
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
  evidence_sha256: string;
  seal_hmac_sha256: string | null;
};

export type ProveEquivOrigReport = {
  schema: "zerolang-native-patch-proof-v1";
  ok: boolean;
  code: string;
  message: string;
  verdict: "proved" | "counterexample" | "unknown";
  solver: string;
  prover_version: string;
  target: "linux-x86_64" | "linux-aarch64";
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
  orig_paths: number;
  new_paths: number;
  pairs_checked: number;
  elapsed_ms: number;
  counterexample: EquivOrigCounterexample | null;
  evidence: NativePatchProofEvidenceDoc;
};

export type ProveEquivOrigInput = {
  target: "linux-x86_64" | "linux-aarch64";
  abi: string;
  targetSymbol: string;
  targetVaddr: string;
  inputBinarySha256: string;
  expectedOutputSha256: string;
  codeSpliceSha256: string;
  verificationSubjectDigest: string;
  origBytes: readonly number[];
  newBytes: readonly number[];
  argContractKind: "opaque-ints" | "buf-len-to-u64" | "bytes-slice-to-u64" | "string-to-u64";
  ptrReg?: string;
  lenReg?: string;
  preservedRegs?: readonly string[];
  watchInputRegs?: readonly string[];
  requireXmm15Zero?: boolean;
  solverChoice?: SolverChoice;
  crosscheckSolver?: boolean;
  requireTrustedSolver?: boolean;
  timeoutMs?: number;
  rlimit?: number | null;
};

function computeProofDigest(ev: {
  ok: boolean;
  verdict: "proved" | "counterexample" | "unknown";
  solver: string;
  prover_version: string;
  target: "linux-x86_64" | "linux-aarch64";
  abi: string;
  arg_contract_kind: string;
  target_symbol: string;
  target_vaddr: string;
  input_binary_sha256: string;
  expected_output_sha256: string;
  code_splice_sha256: string;
  verification_subject_digest: string;
}): string {
  const lines = [
    NATIVE_PATCH_PROOF_SCHEMA + ":abi-bound",
    ev.ok ? "1" : "0",
    ev.verdict,
    ev.solver,
    ev.prover_version,
    ev.target,
    ev.abi,
    ev.arg_contract_kind,
    ev.target_symbol,
    ev.target_vaddr,
    ev.input_binary_sha256,
    ev.expected_output_sha256,
    ev.code_splice_sha256,
    ev.verification_subject_digest,
  ];
  return "sha256:" + createHash("sha256").update(lines.join("\n"), "utf8").digest("hex");
}

function sealDigestHmac(evidenceSha256: string, evaluatorKey: string): string {
  return (
    "hmac-sha256:" +
    createHmac("sha256", evaluatorKey)
      .update("zerolang-native-patch-seal-v1\n" + evidenceSha256, "utf8")
      .digest("hex")
  );
}

function parseSmtHexBv(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("#x")) {
    const hex = trimmed.slice(2).replace(/^0+/, "");
    return "0x" + (hex.length === 0 ? "0" : hex.toLowerCase());
  }
  if (trimmed.startsWith("#b")) {
    const bits = trimmed.slice(2);
    // Convert 64-bit binary literal in two 32-bit halves without BigInt.
    const pad = bits.padStart(64, "0");
    const hi = parseInt(pad.slice(0, 32), 2) >>> 0;
    const lo = parseInt(pad.slice(32, 64), 2) >>> 0;
    if (hi === 0) return "0x" + lo.toString(16);
    return "0x" + hi.toString(16) + lo.toString(16).padStart(8, "0");
  }
  return trimmed;
}

/** Parses `(get-value (...))` output pairs `(varName #x...)` from Z3/Bitwuzla stdout. */
function parseGetValueBindings(detail: string): Map<string, string> {
  const map = new Map<string, string>();
  const re = /\(([a-zA-Z0-9_]+)\s+(#x[0-9a-fA-F]+|#b[01]+)\)/g;
  let m: RegExpExecArray | null = re.exec(detail);
  while (m !== null) {
    map.set(m[1] as string, parseSmtHexBv(m[2] as string));
    m = re.exec(detail);
  }
  return map;
}

function buildEvidenceDoc(
  input: ProveEquivOrigInput,
  ok: boolean,
  verdict: "proved" | "counterexample" | "unknown",
  solverLabel: string,
  sealKey: string | null,
): NativePatchProofEvidenceDoc {
  const evSha = computeProofDigest({
    ok,
    verdict,
    solver: solverLabel,
    prover_version: NATIVE_PATCH_PROVER_VERSION,
    target: input.target,
    abi: input.abi,
    arg_contract_kind: input.argContractKind,
    target_symbol: input.targetSymbol,
    target_vaddr: input.targetVaddr,
    input_binary_sha256: input.inputBinarySha256,
    expected_output_sha256: input.expectedOutputSha256,
    code_splice_sha256: input.codeSpliceSha256,
    verification_subject_digest: input.verificationSubjectDigest,
  });
  const seal = ok && verdict === "proved" && sealKey !== null ? sealDigestHmac(evSha, sealKey) : null;
  return {
    schema: NATIVE_PATCH_PROOF_SCHEMA,
    ok,
    verdict,
    solver: solverLabel,
    prover_version: NATIVE_PATCH_PROVER_VERSION,
    target: input.target,
    abi: input.abi,
    arg_contract_kind: input.argContractKind,
    target_symbol: input.targetSymbol,
    target_vaddr: input.targetVaddr,
    input_binary_sha256: input.inputBinarySha256,
    expected_output_sha256: input.expectedOutputSha256,
    code_splice_sha256: input.codeSpliceSha256,
    verification_subject_digest: input.verificationSubjectDigest,
    evidence_sha256: evSha,
    seal_hmac_sha256: seal,
  };
}

/**
 * Runs SMT bit-vector equivalence proving (`orig` vs `new`) via Z3/Bitwuzla and returns
 * a complete report plus evaluator-sealed `zerolang-native-patch-proof-v1` evidence on proof.
 */
export function proveEquivOrig(input: ProveEquivOrigInput): ProveEquivOrigReport {
  const startMs = Date.now();
  const solverChoice: SolverChoice = input.solverChoice ?? "auto";
  const timeoutMs = input.timeoutMs ?? 15_000;
  const rlimit = input.rlimit !== undefined ? input.rlimit : null;

  const makeFail = (
    code: string,
    message: string,
    verdict: "counterexample" | "unknown",
    solverLabel: string,
    origPaths = 0,
    newPaths = 0,
    pairsChecked = 0,
    counterexample: EquivOrigCounterexample | null = null,
  ): ProveEquivOrigReport => {
    const evidence = buildEvidenceDoc(input, false, verdict, solverLabel, null);
    return {
      schema: NATIVE_PATCH_PROOF_SCHEMA,
      ok: false,
      code,
      message,
      verdict,
      solver: solverLabel,
      prover_version: NATIVE_PATCH_PROVER_VERSION,
      target: input.target,
      abi: input.abi,
      arg_contract_kind: input.argContractKind,
      target_symbol: input.targetSymbol,
      target_vaddr: input.targetVaddr,
      input_binary_sha256: input.inputBinarySha256,
      expected_output_sha256: input.expectedOutputSha256,
      code_splice_sha256: input.codeSpliceSha256,
      verification_subject_digest: input.verificationSubjectDigest,
      orig_paths: origPaths,
      new_paths: newPaths,
      pairs_checked: pairsChecked,
      elapsed_ms: Date.now() - startMs,
      counterexample,
      evidence,
    };
  };

  const crosscheckEnabled = input.crosscheckSolver === true;
  const requireTrusted = input.requireTrustedSolver === true;
  let primarySolver: ActiveSolver;
  let secondarySolver: ActiveSolver | null = null;
  let solverLabel: string;

  if (crosscheckEnabled) {
    const planChoice: Exclude<SolverChoice, "none"> = solverChoice === "none" ? "auto" : solverChoice;
    const plan = resolveSolverPlan(planChoice, true, undefined, undefined, requireTrusted);
    if (plan.ok === false || plan.secondary === null || plan.secondaryVersion === null) {
      return makeFail(
        "prove-solver-unavailable",
        plan.ok === false
          ? plan.message
          : "--crosscheck-solver in equivalence mode requires two supported SMT solvers (z3, bitwuzla, or cvc5) on PATH",
        "unknown",
        "none",
      );
    }
    primarySolver = plan.primary;
    secondarySolver = plan.secondary;
    solverLabel = `${plan.primary}-${plan.primaryVersion}+${plan.secondary}-${plan.secondaryVersion}`;
  } else {
    const solverInfo = resolveSolver(solverChoice, requireTrusted);
    if (solverInfo.ok === false) {
      return makeFail(solverInfo.code, solverInfo.message, "unknown", "none");
    }
    primarySolver = solverInfo.solver;
    solverLabel = `${solverInfo.solver}-${solverInfo.version}`;
  }

  const emitted =
    input.target === "linux-aarch64"
      ? emitArm64EquivOrigSmt2(input.origBytes, input.newBytes, {
          argContractKind: input.argContractKind,
          ptrReg: input.ptrReg,
          lenReg: input.lenReg,
          preservedRegs: input.preservedRegs,
          watchInputRegs: input.watchInputRegs,
        })
      : emitX64EquivOrigSmt2(input.origBytes, input.newBytes, {
          argContractKind: input.argContractKind,
          ptrReg: input.ptrReg,
          lenReg: input.lenReg,
          preservedRegs: input.preservedRegs,
          watchInputRegs: input.watchInputRegs,
          requireXmm15Zero: input.requireXmm15Zero,
        });

  if (emitted.ok === false) {
    return makeFail(emitted.code, emitted.message, "unknown", solverLabel);
  }

  // 1. Non-vacuity check: at least one `(origPath, newPath)` pair must be satisfiable.
  const runEqSmt2 = requireTrusted ? runSmt2Trusted : runSmt2;
  const feasRes = runEqSmt2(primarySolver, emitted.feasibleSmt2, timeoutMs, rlimit);
  if (secondarySolver !== null) {
    const feasSec = runEqSmt2(secondarySolver, emitted.feasibleSmt2, timeoutMs, rlimit);
    if (
      (feasRes.status === "sat" && feasSec.status === "unsat") ||
      (feasRes.status === "unsat" && feasSec.status === "sat")
    ) {
      return makeFail(
        "prove-equiv-solver-disagreement",
        `solver disagreement on equivalence feasibility check: ${primarySolver}=${feasRes.status} vs ${secondarySolver}=${feasSec.status}`,
        "unknown",
        solverLabel,
        emitted.origPaths,
        emitted.newPaths,
        0,
      );
    }
    if (feasRes.status !== "sat" || feasSec.status !== "sat") {
      return makeFail(
        "prove-equiv-vacuous",
        `equivalence crosscheck feasibility check returned ${primarySolver}="${feasRes.status}", ${secondarySolver}="${feasSec.status}" (both must be "sat")`,
        "unknown",
        solverLabel,
        emitted.origPaths,
        emitted.newPaths,
        0,
      );
    }
  } else if (feasRes.status !== "sat") {
    return makeFail(
      "prove-equiv-vacuous",
      `equivalence feasibility check returned "${feasRes.status}" (expected "sat"): ${feasRes.detail}`,
      "unknown",
      solverLabel,
      emitted.origPaths,
      emitted.newPaths,
      0,
    );
  }

  // 2. Discharge every `(origPath, newPath)` bit-vector equivalence query.
  let pairsChecked = 0;
  for (let i = 0; i < emitted.pairQueries.length; i++) {
    const q = emitted.pairQueries[i]!;
    const res = runEqSmt2(primarySolver, q.smt2, timeoutMs, rlimit);
    pairsChecked += 1;

    let effectiveStatus = res.status;
    let effectiveDetail = res.detail;
    let satSolver: ActiveSolver = primarySolver;
    if (secondarySolver !== null) {
      const secRes = runEqSmt2(secondarySolver, q.smt2, timeoutMs, rlimit);
      if (
        (res.status === "unsat" && secRes.status === "sat") ||
        (res.status === "sat" && secRes.status === "unsat")
      ) {
        return makeFail(
          "prove-equiv-solver-disagreement",
          `solver disagreement on path pair ${String(q.pairIndex)}: ${primarySolver}=${res.status} vs ${secondarySolver}=${secRes.status}`,
          "unknown",
          solverLabel,
          emitted.origPaths,
          emitted.newPaths,
          pairsChecked,
        );
      }
      if (res.status === "unsat" && secRes.status === "unsat") {
        effectiveStatus = "unsat";
      } else if (res.status === "sat" && secRes.status === "sat") {
        effectiveStatus = "sat";
        satSolver = primarySolver;
      } else if (res.status === "sat") {
        effectiveStatus = "sat";
        satSolver = primarySolver;
      } else if (secRes.status === "sat") {
        effectiveStatus = "sat";
        satSolver = secondarySolver;
      } else {
        effectiveStatus = "unknown";
        effectiveDetail = `${primarySolver}=${res.status} (${res.detail}); ${secondarySolver}=${secRes.status} (${secRes.detail})`;
      }
    }

    if (effectiveStatus === "unsat") {
      continue;
    }

    if (effectiveStatus === "sat") {
      const modelRes = runSmt2(satSolver, q.modelSmt2, timeoutMs, rlimit);
      const vals = parseGetValueBindings(modelRes.detail);
      const inputRegs: Record<string, string> = {};
      const names =
        input.watchInputRegs ??
        (input.target === "linux-aarch64"
          ? ["x0", "x1", "x2", "x3"]
          : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]);
      for (let k = 0; k < names.length; k++) {
        const nm = names[k]!;
        const v = vals.get("s0_" + nm);
        if (v !== undefined) inputRegs[nm] = v;
      }
      const spName = input.target === "linux-aarch64" ? "sp" : "rsp";
      const spVal = vals.get("s0_" + spName);
      if (spVal !== undefined) inputRegs[spName] = spVal;
      const origRes =
        input.target === "linux-aarch64"
          ? vals.get("equiv_orig_x0") ?? null
          : vals.get("equiv_orig_rax") ?? null;
      const newRes =
        input.target === "linux-aarch64"
          ? vals.get("equiv_new_x0") ?? null
          : vals.get("equiv_new_rax") ?? null;
      const origSp =
        input.target === "linux-aarch64"
          ? vals.get("equiv_orig_sp") ?? null
          : vals.get("equiv_orig_rsp") ?? null;
      const newSp =
        input.target === "linux-aarch64"
          ? vals.get("equiv_new_sp") ?? null
          : vals.get("equiv_new_rsp") ?? null;

      const ce: EquivOrigCounterexample = {
        pair_index: q.pairIndex,
        orig_path_index: q.origPathIndex,
        new_path_index: q.newPathIndex,
        input_regs: inputRegs,
        orig_result: origRes,
        new_result: newRes,
        orig_sp: origSp,
        new_sp: newSp,
      };
      return makeFail(
        "prove-equiv-counterexample",
        `SMT solver found a bit-vector counterexample on path pair ${String(q.pairIndex)}: orig=${String(origRes)} vs new=${String(newRes)}`,
        "counterexample",
        solverLabel,
        emitted.origPaths,
        emitted.newPaths,
        pairsChecked,
        ce,
      );
    }

    return makeFail(
      "prove-equiv-unknown",
      `SMT solver returned "${effectiveStatus}" on path pair ${String(q.pairIndex)}: ${effectiveDetail}`,
      "unknown",
      solverLabel,
      emitted.origPaths,
      emitted.newPaths,
      pairsChecked,
    );
  }

  // 3. All pairs proved UNSAT and feasibility proved SAT -> seal evidence with evaluator key.
  const keyRes = openEvaluatorKey();
  if (keyRes.ok === false) {
    return makeFail(
      "evaluator-key-unavailable",
      keyRes.message,
      "unknown",
      solverLabel,
      emitted.origPaths,
      emitted.newPaths,
      pairsChecked,
    );
  }
  const evidence = buildEvidenceDoc(input, true, "proved", solverLabel, keyRes.key);

  return {
    schema: NATIVE_PATCH_PROOF_SCHEMA,
    ok: true,
    code: "proved",
    message: `proved bit-vector equivalence for "${input.targetSymbol}" across ${String(pairsChecked)} path pair(s) via ${solverLabel}`,
    verdict: "proved",
    solver: solverLabel,
    prover_version: NATIVE_PATCH_PROVER_VERSION,
    target: input.target,
    abi: input.abi,
    arg_contract_kind: input.argContractKind,
    target_symbol: input.targetSymbol,
    target_vaddr: input.targetVaddr,
    input_binary_sha256: input.inputBinarySha256,
    expected_output_sha256: input.expectedOutputSha256,
    code_splice_sha256: input.codeSpliceSha256,
    verification_subject_digest: input.verificationSubjectDigest,
    orig_paths: emitted.origPaths,
    new_paths: emitted.newPaths,
    pairs_checked: pairsChecked,
    elapsed_ms: Date.now() - startMs,
    counterexample: null,
    evidence,
  };
}
