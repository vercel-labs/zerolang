/**
 * Frozen expected decoder acceptance-set & per-class coverage gate (`P1.2` / `A2-17`).
 *
 * Enforces:
 * 1. Every instruction class in the frozen baseline has nonzero positive AND negative tests.
 * 2. Exact class set equality (no silent class drop or unreviewed class addition).
 * 3. Zero unapproved drift in total accepted encodings and refused-word reference counts.
 * 4. Zero surviving single-field or dual-in-process decoder mutants.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

export type DecoderArchId = "x86_64" | "aarch64" | "wasm32" | "wasm64";

export type DecoderClassCoverage = {
  readonly opClass: string;
  readonly positives: number;
  readonly negatives: number;
};

export type DecoderAcceptanceSnapshot = {
  readonly arch: DecoderArchId;
  readonly acceptedCount: number;
  readonly refusedReferenceAccepted: number;
  readonly singleFieldMutantsTotal: number;
  readonly singleFieldMutantsKilled: number;
  readonly dualInProcessMutantsTotal: number;
  readonly dualInProcessMutantsKilled: number;
  readonly classes: readonly DecoderClassCoverage[];
};

export type DecoderAcceptanceBaseline = {
  readonly arch: DecoderArchId;
  readonly expectedAcceptedCount: number;
  readonly expectedRefusedReferenceAccepted: number;
  readonly expectedClasses: readonly string[];
};

export type DecoderGateViolation = {
  readonly code: string;
  readonly message: string;
};

export type DecoderAcceptanceGateReport = {
  readonly ok: boolean;
  readonly arch: DecoderArchId;
  readonly classCount: number;
  readonly snapshotSha256: string;
  readonly violations: readonly DecoderGateViolation[];
};

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isNonNegSafeInt(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 0;
}

function computeSnapshotDigest(snap: DecoderAcceptanceSnapshot): string {
  const sortedClasses = snap.classes
    .slice()
    .sort((a, b) => compareCodeUnits(a.opClass, b.opClass));
  const payload = JSON.stringify({
    arch: snap.arch,
    acceptedCount: snap.acceptedCount,
    refusedReferenceAccepted: snap.refusedReferenceAccepted,
    singleFieldMutantsTotal: snap.singleFieldMutantsTotal,
    singleFieldMutantsKilled: snap.singleFieldMutantsKilled,
    dualInProcessMutantsTotal: snap.dualInProcessMutantsTotal,
    dualInProcessMutantsKilled: snap.dualInProcessMutantsKilled,
    classes: sortedClasses,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

/**
 * Evaluates a `DecoderAcceptanceSnapshot` against its frozen `DecoderAcceptanceBaseline`.
 * Fails closed on any count drift, missing/extra class, duplicate class, zero positive
 * or negative class test count, or surviving decoder mutant.
 */
export function evaluateDecoderAcceptanceGate(
  snapshot: DecoderAcceptanceSnapshot,
  baseline: DecoderAcceptanceBaseline,
): DecoderAcceptanceGateReport {
  const violations: DecoderGateViolation[] = [];

  if (snapshot.arch !== baseline.arch) {
    violations.push({
      code: "decoder-gate-arch-mismatch",
      message: `snapshot arch '${snapshot.arch}' != baseline arch '${baseline.arch}'`,
    });
  }

  if (
    !isNonNegSafeInt(snapshot.acceptedCount) ||
    !isNonNegSafeInt(snapshot.refusedReferenceAccepted) ||
    !isNonNegSafeInt(baseline.expectedAcceptedCount) ||
    !isNonNegSafeInt(baseline.expectedRefusedReferenceAccepted)
  ) {
    violations.push({
      code: "decoder-gate-invalid-count",
      message: "acceptance and reference counts must be non-negative safe integers",
    });
  } else {
    if (snapshot.acceptedCount === 0) {
      violations.push({
        code: "decoder-gate-zero-accepted",
        message: "acceptedCount must be positive",
      });
    }
    if (snapshot.acceptedCount !== baseline.expectedAcceptedCount) {
      violations.push({
        code: "decoder-gate-accepted-drift",
        message: `acceptedCount ${String(snapshot.acceptedCount)} != frozen baseline ${String(baseline.expectedAcceptedCount)}`,
      });
    }
    if (snapshot.refusedReferenceAccepted !== baseline.expectedRefusedReferenceAccepted) {
      violations.push({
        code: "decoder-gate-refused-ref-drift",
        message: `refusedReferenceAccepted ${String(snapshot.refusedReferenceAccepted)} != frozen baseline ${String(baseline.expectedRefusedReferenceAccepted)}`,
      });
    }
  }

  if (
    !isNonNegSafeInt(snapshot.singleFieldMutantsTotal) ||
    !isNonNegSafeInt(snapshot.singleFieldMutantsKilled) ||
    snapshot.singleFieldMutantsTotal === 0 ||
    snapshot.singleFieldMutantsKilled !== snapshot.singleFieldMutantsTotal
  ) {
    violations.push({
      code: "decoder-gate-single-field-mutant-survived",
      message: `single-field mutants killed ${String(snapshot.singleFieldMutantsKilled)}/${String(snapshot.singleFieldMutantsTotal)} must be 100% and non-empty`,
    });
  }

  if (
    !isNonNegSafeInt(snapshot.dualInProcessMutantsTotal) ||
    !isNonNegSafeInt(snapshot.dualInProcessMutantsKilled) ||
    snapshot.dualInProcessMutantsTotal === 0 ||
    snapshot.dualInProcessMutantsKilled !== snapshot.dualInProcessMutantsTotal
  ) {
    violations.push({
      code: "decoder-gate-dual-mutant-survived",
      message: `dual-in-process mutants killed ${String(snapshot.dualInProcessMutantsKilled)}/${String(snapshot.dualInProcessMutantsTotal)} must be 100% and non-empty`,
    });
  }

  const expectedSet = new Set<string>();
  for (let i = 0; i < baseline.expectedClasses.length; i++) {
    const cls = baseline.expectedClasses[i]!;
    if (cls.trim().length === 0 || expectedSet.has(cls)) {
      violations.push({
        code: "decoder-gate-invalid-baseline-class",
        message: `invalid or duplicate baseline opClass '${cls}'`,
      });
      continue;
    }
    expectedSet.add(cls);
  }
  if (expectedSet.size === 0) {
    violations.push({
      code: "decoder-gate-empty-baseline",
      message: "frozen baseline must declare at least one instruction class",
    });
  }

  const seenSet = new Set<string>();
  for (let i = 0; i < snapshot.classes.length; i++) {
    const entry = snapshot.classes[i]!;
    if (entry.opClass.trim().length === 0 || seenSet.has(entry.opClass)) {
      violations.push({
        code: "decoder-gate-duplicate-class",
        message: `invalid or duplicate snapshot opClass '${entry.opClass}'`,
      });
      continue;
    }
    seenSet.add(entry.opClass);
    if (!expectedSet.has(entry.opClass)) {
      violations.push({
        code: "decoder-gate-unreviewed-class",
        message: `snapshot opClass '${entry.opClass}' is not in frozen baseline`,
      });
    }
    if (!isNonNegSafeInt(entry.positives) || entry.positives === 0) {
      violations.push({
        code: "decoder-gate-missing-positives",
        message: `opClass '${entry.opClass}' must have at least one positive test`,
      });
    }
    if (!isNonNegSafeInt(entry.negatives) || entry.negatives === 0) {
      violations.push({
        code: "decoder-gate-missing-negatives",
        message: `opClass '${entry.opClass}' must have at least one negative test`,
      });
    }
  }

  for (const req of expectedSet) {
    if (!seenSet.has(req)) {
      violations.push({
        code: "decoder-gate-missing-class",
        message: `frozen baseline opClass '${req}' missing from snapshot`,
      });
    }
  }

  return {
    ok: violations.length === 0,
    arch: snapshot.arch,
    classCount: seenSet.size,
    snapshotSha256: computeSnapshotDigest(snapshot),
    violations,
  };
}
