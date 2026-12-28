/**
 * Frozen-generator blind first-attempt soundness recall gate (`P4.1` / `A2-17`).
 *
 * Evaluates a fixed suite of held-out negative-control soundness cases against live
 * verifier passes, reports first-attempt recall strictly separately from regression
 * suites, and emits a `BlindRecallEvidence` record consumable by `evaluateProfilePromotion`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { verifyWasmModuleLeaf } from "../wasm/verify-leaf.ts";
import { classifyX64ScalarLeafFragment } from "./certified-fragments.ts";
import { verifyLratProof } from "./dimacs-lrat.ts";
import { checkBytesFpEnvNoWrite } from "./fp-env.ts";
import type { BlindRecallEvidence } from "./profile-promotion.ts";

export type HeldOutSoundnessCase = {
  readonly id: string;
  readonly category: "decoder" | "fp_env" | "fragment" | "lrat" | "wasm";
  readonly description: string;
  /** Returns `true` when the verifier correctly REFUSES (detects) the unsound artifact on first attempt. */
  readonly runFirstAttempt: () => boolean;
};

export type HeldOutCaseOutcome = {
  readonly id: string;
  readonly category: HeldOutSoundnessCase["category"];
  readonly detected: boolean;
  readonly error?: string;
};

export type BlindRecallGateOptions = {
  readonly frozen_generator_commit: string;
  readonly separate_from_regressions: boolean;
  readonly min_recall_rate: number;
};

export type BlindRecallGateReport = {
  readonly ok: boolean;
  readonly evidence: BlindRecallEvidence;
  readonly blind_recall_rate: number;
  readonly report_sha256: string;
  readonly violations: readonly string[];
  readonly outcomes: readonly HeldOutCaseOutcome[];
};

const COMMIT40_RE = /^[0-9a-f]{40}$/;

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Built-in held-out soundness negative controls exercising live verifier passes across
 * x86-64 FP-env CFG smuggling, AArch64 non-LR return, scalar-fragment RIP-LEA,
 * LRAT tautology/forged RUP, and Wasm invalid-magic / OOB validation.
 */
export const BUILTIN_HELD_OUT_SOUNDNESS_CASES: readonly HeldOutSoundnessCase[] = [
  {
    id: "heldout-fpenv-mid-insn-ldmxcsr",
    category: "fp_env",
    description: "x86-64 jump into mov immediate smuggling ldmxcsr [rdi]; ret",
    runFirstAttempt: () =>
      !checkBytesFpEnvNoWrite("linux-x86_64", [0xeb, 0x01, 0xb8, 0x0f, 0xae, 0x17, 0xc3]).ok,
  },
  {
    id: "heldout-fpenv-arm64-ret-x0",
    category: "fp_env",
    description: "AArch64 non-LR indirect return ret x0",
    runFirstAttempt: () => !checkBytesFpEnvNoWrite("linux-aarch64", [0x00, 0x00, 0x5f, 0xd6]).ok,
  },
  {
    id: "heldout-fragment-rip-lea",
    category: "fragment",
    description: "x86-64 RIP-relative lea computing image address outside scalar leaf fragment",
    runFirstAttempt: () =>
      !classifyX64ScalarLeafFragment([0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3]).admitted,
  },
  {
    id: "heldout-lrat-tautology-forged-empty",
    category: "lrat",
    description: "Forged LRAT step claiming empty clause without RUP conflict",
    runFirstAttempt: () => !verifyLratProof("p cnf 1 2\n1 0\n-1 0\n", "3 1 -1 0 1 0\n4 0 3 0\n").ok,
  },
  {
    id: "heldout-wasm-invalid-magic",
    category: "wasm",
    description: "Malformed WebAssembly magic header refused fail-closed",
    runFirstAttempt: () => !verifyWasmModuleLeaf([0x00, 0x61, 0x73, 0x6e, 0x01, 0x00, 0x00, 0x00]).ok,
  },
];

/**
 * Runs a frozen held-out soundness suite once per case and evaluates the blind recall gate.
 * Fails closed on invalid commit SHA, mixed regression/blind reporting, duplicate or empty
 * case IDs, invalid threshold, throwing cases, or recall below `min_recall_rate`.
 */
export function evaluateBlindRecallGate(
  cases: readonly HeldOutSoundnessCase[],
  opts: BlindRecallGateOptions,
): BlindRecallGateReport {
  const violations: string[] = [];

  if (!COMMIT40_RE.test(opts.frozen_generator_commit)) {
    violations.push("frozen_generator_commit must be a 40-char lowercase hex commit SHA");
  }
  if (!opts.separate_from_regressions) {
    violations.push("blind recall must be reported separately from regression tests");
  }
  if (
    !Number.isFinite(opts.min_recall_rate) ||
    opts.min_recall_rate <= 0 ||
    opts.min_recall_rate > 1
  ) {
    violations.push("min_recall_rate must be a finite number in (0, 1]");
  }
  if (!Array.isArray(cases) || cases.length === 0) {
    violations.push("held-out soundness case list must be non-empty");
  }

  const seenIds = new Set<string>();
  const outcomes: HeldOutCaseOutcome[] = [];
  let detectedCount = 0;

  for (let i = 0; i < cases.length; i++) {
    const c = cases[i]!;
    const id = c.id.trim();
    if (id.length === 0) {
      violations.push(`empty case id at index ${String(i)}`);
      continue;
    }
    if (seenIds.has(id)) {
      violations.push(`duplicate held-out case id '${id}'`);
      continue;
    }
    seenIds.add(id);

    try {
      const detected = c.runFirstAttempt() === true;
      if (detected) detectedCount += 1;
      outcomes.push({ id, category: c.category, detected });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      outcomes.push({ id, category: c.category, detected: false, error: msg });
      violations.push(`case '${id}' threw during first-attempt evaluation: ${msg}`);
    }
  }

  const total = outcomes.length;
  const recallRate = total > 0 ? detectedCount / total : 0;
  if (total > 0 && Number.isFinite(opts.min_recall_rate) && recallRate < opts.min_recall_rate) {
    violations.push(
      `blind_recall_rate ${recallRate.toFixed(4)} (${String(detectedCount)}/${String(total)}) below threshold ${opts.min_recall_rate.toFixed(4)}`,
    );
  }

  const sortedForHash = outcomes
    .slice()
    .sort((a, b) => compareCodeUnits(a.id, b.id))
    .map((o) => ({ id: o.id, category: o.category, detected: o.detected }));

  const reportSha256 =
    "sha256:" +
    createHash("sha256")
      .update(
        JSON.stringify({
          frozen_generator_commit: opts.frozen_generator_commit,
          separate_from_regressions: opts.separate_from_regressions,
          outcomes: sortedForHash,
        }),
        "utf8",
      )
      .digest("hex");

  const evidence: BlindRecallEvidence = {
    frozen_generator_commit: opts.frozen_generator_commit,
    separate_from_regressions: opts.separate_from_regressions,
    held_out_total: total,
    first_attempt_detected: detectedCount,
  };

  return {
    ok: violations.length === 0,
    evidence,
    blind_recall_rate: recallRate,
    report_sha256: reportSha256,
    violations,
    outcomes,
  };
}
