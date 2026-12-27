/**
 * 3-part AArch64 exhaustive decoder gate & frozen acceptance-set regression tracker (`P1.2` / `A2-17`).
 *
 * Tracks the three distinct verification counts required by the assurance model:
 *   1. `in_process_dual`: primary `decode-arm64` vs secondary `oracle-arm64`.
 *   2. `llvm_mc_outside`: primary `decode-arm64` vs external `llvm-mc`.
 *   3. `arm_asl_reference`: field-level decode equality against Arm ASL formal A64 semantics.
 *
 * Also enforces:
 *   - Zero disagreements on every executed layer.
 *   - Exact stability of accepted/refused word counts against a frozen baseline (so accidental
 *     profile widening or narrowing fails CI immediately).
 *   - Nonzero per-class positive AND negative coverage across required AArch64 opcode classes.
 */

export type Arm64LayerCount = {
  readonly checked_words: number;
  readonly accepted_words: number;
  readonly refused_words: number;
  readonly disagreements: number;
};

export type Arm64ClassCoverage = {
  readonly positives: number;
  readonly negatives: number;
};

export type Arm64ThreePartReport = {
  readonly in_process_dual: Arm64LayerCount;
  readonly llvm_mc_outside: Arm64LayerCount;
  readonly arm_asl_reference: Arm64LayerCount | null;
  readonly per_class: Readonly<Record<string, Arm64ClassCoverage>>;
};

export type Arm64FrozenBaseline = {
  readonly expected_in_process_accepted: number;
  readonly expected_in_process_refused: number;
  readonly expected_llvm_mc_accepted: number;
  readonly required_classes: readonly string[];
  readonly require_arm_asl: boolean;
};

export type Arm64GateEvaluation = {
  readonly ok: boolean;
  readonly violations: readonly string[];
  readonly arm_asl_status: "verified" | "pending";
};

function checkLayerArithmetic(name: string, layer: Arm64LayerCount, violations: string[]): void {
  if (
    !Number.isSafeInteger(layer.checked_words) ||
    !Number.isSafeInteger(layer.accepted_words) ||
    !Number.isSafeInteger(layer.refused_words) ||
    !Number.isSafeInteger(layer.disagreements) ||
    layer.checked_words < 0 ||
    layer.accepted_words < 0 ||
    layer.refused_words < 0 ||
    layer.disagreements < 0
  ) {
    violations.push(`${name}: non-integer or negative count`);
    return;
  }
  if (layer.accepted_words + layer.refused_words !== layer.checked_words) {
    violations.push(
      `${name}: accepted (${String(layer.accepted_words)}) + refused (${String(layer.refused_words)}) !== checked (${String(layer.checked_words)})`,
    );
  }
  if (layer.disagreements !== 0) {
    violations.push(`${name}: ${String(layer.disagreements)} decoder disagreements (must be 0)`);
  }
}

export function evaluateArm64ThreePartGate(
  report: Arm64ThreePartReport,
  baseline: Arm64FrozenBaseline,
): Arm64GateEvaluation {
  const violations: string[] = [];

  checkLayerArithmetic("in_process_dual", report.in_process_dual, violations);
  checkLayerArithmetic("llvm_mc_outside", report.llvm_mc_outside, violations);

  if (report.in_process_dual.accepted_words !== baseline.expected_in_process_accepted) {
    violations.push(
      `in_process_dual acceptance drift: got ${String(report.in_process_dual.accepted_words)}, frozen baseline ${String(baseline.expected_in_process_accepted)}`,
    );
  }
  if (report.in_process_dual.refused_words !== baseline.expected_in_process_refused) {
    violations.push(
      `in_process_dual refused-word drift: got ${String(report.in_process_dual.refused_words)}, frozen baseline ${String(baseline.expected_in_process_refused)}`,
    );
  }
  if (report.llvm_mc_outside.accepted_words < baseline.expected_llvm_mc_accepted) {
    violations.push(
      `llvm_mc_outside accepted words ${String(report.llvm_mc_outside.accepted_words)} below baseline ${String(baseline.expected_llvm_mc_accepted)}`,
    );
  }

  let armAslStatus: "verified" | "pending" = "pending";
  if (report.arm_asl_reference !== null) {
    const aslBefore = violations.length;
    checkLayerArithmetic("arm_asl_reference", report.arm_asl_reference, violations);
    if (report.arm_asl_reference.checked_words === 0) {
      violations.push("arm_asl_reference: checked_words must be > 0 when present");
    } else if (violations.length === aslBefore && report.arm_asl_reference.disagreements === 0) {
      armAslStatus = "verified";
    }
  } else if (baseline.require_arm_asl) {
    violations.push("arm_asl_reference: required by baseline but absent");
  }

  for (let i = 0; i < baseline.required_classes.length; i++) {
    const cls = baseline.required_classes[i]!;
    const cov = report.per_class[cls];
    if (cov === undefined) {
      violations.push(`per_class: missing required opcode class '${cls}'`);
      continue;
    }
    if (!Number.isSafeInteger(cov.positives) || cov.positives <= 0) {
      violations.push(`per_class: opcode class '${cls}' has zero positive fixtures`);
    }
    if (!Number.isSafeInteger(cov.negatives) || cov.negatives <= 0) {
      violations.push(`per_class: opcode class '${cls}' has zero negative fixtures`);
    }
  }

  return {
    ok: violations.length === 0,
    violations,
    arm_asl_status: armAslStatus,
  };
}
