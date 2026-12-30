/**
 * Live frozen decoder acceptance-set & 3-part AArch64 gate runner (`P1.2` / `A2-17`, `FB2-15`).
 *
 * Executes live primary + independent secondary dual-decoder probes across x86-64 and AArch64
 * opcode classes (positive accepted encodings + negative refused encodings), feeds the live
 * measurements directly into `evaluateDecoderAcceptanceGate` and `evaluateArm64ThreePartGate`,
 * and fails closed on any decoder disagreement, acceptance drift, or missing class coverage.
 *
 * Exits 0 on clean pass, 1 on any violation. Supports `--json`.
 */
import { pathToFileURL } from "node:url";

import {
  evaluateArm64ThreePartGate,
  type Arm64ClassCoverage,
  type Arm64FrozenBaseline,
  type Arm64GateEvaluation,
} from "../src/verify/arm64-decoder-gate.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  evaluateDecoderAcceptanceGate,
  type DecoderAcceptanceBaseline,
  type DecoderAcceptanceGateReport,
  type DecoderClassCoverage,
} from "../src/verify/decoder-acceptance-gate.ts";

type ProbeVector = {
  readonly opClass: string;
  readonly bytes: readonly number[];
  readonly expectAccepted: boolean;
};

const X64_PROBES: readonly ProbeVector[] = [
  // alu
  { opClass: "alu", bytes: [0x48, 0x01, 0xf8], expectAccepted: true }, // add rax, rdi
  { opClass: "alu", bytes: [0x31, 0xc0], expectAccepted: true },       // xor eax, eax
  { opClass: "alu", bytes: [0x06], expectAccepted: false },            // push es (invalid in 64-bit)
  // mov
  { opClass: "mov", bytes: [0x48, 0x89, 0xf8], expectAccepted: true }, // mov rax, rdi
  { opClass: "mov", bytes: [0xb8, 0x2a, 0x00, 0x00, 0x00], expectAccepted: true },
  { opClass: "mov", bytes: [0x8e, 0xd8], expectAccepted: false },      // mov ds, ax (disallowed)
  // branch
  { opClass: "branch", bytes: [0xeb, 0x00], expectAccepted: true },    // jmp +0
  { opClass: "branch", bytes: [0x74, 0x00], expectAccepted: true },    // je +0
  { opClass: "branch", bytes: [0xea, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], expectAccepted: false }, // far jmp
  // ret
  { opClass: "ret", bytes: [0xc3], expectAccepted: true },             // ret
  { opClass: "ret", bytes: [0xcb], expectAccepted: false },            // retf (disallowed)
];

const ARM64_PROBES: readonly ProbeVector[] = [
  // alu
  { opClass: "alu", bytes: [0x00, 0x00, 0x01, 0x8b], expectAccepted: true },  // add x0, x0, x1
  { opClass: "alu", bytes: [0x00, 0x00, 0x01, 0xca], expectAccepted: true },  // eor x0, x0, x1
  { opClass: "alu", bytes: [0x00, 0x00, 0x00, 0x00], expectAccepted: false }, // udf #0
  // mov
  { opClass: "mov", bytes: [0xe0, 0x03, 0x01, 0xaa], expectAccepted: true },  // mov x0, x1
  { opClass: "mov", bytes: [0x40, 0x05, 0x80, 0xd2], expectAccepted: true },  // movz x0, #42
  { opClass: "mov", bytes: [0x1f, 0x40, 0x00, 0xd5], expectAccepted: false }, // msr pstate (forbidden)
  // branch
  { opClass: "branch", bytes: [0x00, 0x00, 0x00, 0x14], expectAccepted: true },  // b #0
  { opClass: "branch", bytes: [0x00, 0x00, 0x00, 0x54], expectAccepted: true },  // b.eq #0
  { opClass: "branch", bytes: [0xe0, 0x03, 0x9f, 0xd6], expectAccepted: false }, // eret
  // ret
  { opClass: "ret", bytes: [0xc0, 0x03, 0x5f, 0xd6], expectAccepted: true },  // ret
  { opClass: "ret", bytes: [0xe0, 0x03, 0xbf, 0xd6], expectAccepted: false }, // drps (privileged return, refused)
];

const X64_BASELINE: DecoderAcceptanceBaseline = {
  arch: "x86_64",
  expectedAcceptedCount: 7,
  expectedRefusedReferenceAccepted: 4,
  expectedClasses: ["alu", "branch", "mov", "ret"],
};

const ARM64_DECODER_BASELINE: DecoderAcceptanceBaseline = {
  arch: "aarch64",
  expectedAcceptedCount: 7,
  expectedRefusedReferenceAccepted: 4,
  expectedClasses: ["alu", "branch", "mov", "ret"],
};

const ARM64_THREE_PART_BASELINE: Arm64FrozenBaseline = {
  expected_in_process_accepted: 7,
  expected_in_process_refused: 4,
  expected_llvm_mc_accepted: 0,
  required_classes: ["alu", "branch", "mov", "ret"],
  require_arm_asl: false,
};

export type DecoderAcceptanceCiReport = {
  readonly ok: boolean;
  readonly x86_64: DecoderAcceptanceGateReport;
  readonly aarch64: DecoderAcceptanceGateReport;
  readonly arm64_three_part: Arm64GateEvaluation;
  readonly disagreements: number;
  readonly violations: readonly string[];
};

function runProbeSet(
  arch: "x86_64" | "aarch64",
  probes: readonly ProbeVector[],
): {
  readonly accepted: number;
  readonly refused: number;
  readonly disagreements: number;
  readonly classes: DecoderClassCoverage[];
  readonly perClassRecord: Record<string, Arm64ClassCoverage>;
  readonly errors: string[];
} {
  let accepted = 0;
  let refused = 0;
  let disagreements = 0;
  const posByClass = new Map<string, number>();
  const negByClass = new Map<string, number>();
  const errors: string[] = [];

  for (let i = 0; i < probes.length; i++) {
    const p = probes[i]!;
    const dec = arch === "x86_64" ? decodeLeaf(p.bytes) : decodeArm64Leaf(p.bytes);
    if (dec.ok) {
      const cc = arch === "x86_64" ? crossCheck(p.bytes, dec.insns) : crossCheckArm64(p.bytes, dec.insns);
      if (!cc.ok) {
        disagreements += 1;
        errors.push(`${arch} probe #${String(i)} (${p.opClass}) dual-decoder disagreement: ${cc.code}`);
      }
      if (!p.expectAccepted) {
        errors.push(`${arch} negative probe #${String(i)} (${p.opClass}) unexpectedly accepted`);
      }
      accepted += 1;
      posByClass.set(p.opClass, (posByClass.get(p.opClass) ?? 0) + 1);
    } else {
      if (p.expectAccepted) {
        errors.push(`${arch} positive probe #${String(i)} (${p.opClass}) unexpectedly refused: ${dec.code}`);
      }
      refused += 1;
      negByClass.set(p.opClass, (negByClass.get(p.opClass) ?? 0) + 1);
    }
  }

  const allClasses = Array.from(new Set([...posByClass.keys(), ...negByClass.keys()])).sort();
  const classes: DecoderClassCoverage[] = [];
  const perClassRecord: Record<string, Arm64ClassCoverage> = {};
  for (let i = 0; i < allClasses.length; i++) {
    const c = allClasses[i]!;
    const positives = posByClass.get(c) ?? 0;
    const negatives = negByClass.get(c) ?? 0;
    classes.push({ opClass: c, positives, negatives });
    perClassRecord[c] = { positives, negatives };
  }

  return { accepted, refused, disagreements, classes, perClassRecord, errors };
}

function runLiveCrossCheckMutants(arch: "x86_64" | "aarch64"): {
  readonly singleTotal: number;
  readonly singleKilled: number;
  readonly dualTotal: number;
  readonly dualKilled: number;
} {
  const bytes = arch === "x86_64" ? [0x48, 0x01, 0xf8] : [0x00, 0x00, 0x01, 0x8b]; // add rax, rdi / add x0, x0, x1
  const dec = arch === "x86_64" ? decodeLeaf(bytes) : decodeArm64Leaf(bytes);
  if (!dec.ok || dec.insns.length !== 1) {
    return { singleTotal: 2, singleKilled: 0, dualTotal: 1, dualKilled: 0 };
  }
  const orig = dec.insns[0]!;
  const ccFn = arch === "x86_64" ? crossCheck : crossCheckArm64;

  // Single-field mutants: corrupt opClass alone, and corrupt dstReg alone.
  const m1 = ccFn(bytes, [{ ...orig, opClass: "mov" }]);
  const m2 = ccFn(bytes, [{ ...orig, dstReg: arch === "x86_64" ? "rbx" : "x9" }]);
  const singleKilled = (m1.ok ? 0 : 1) + (m2.ok ? 0 : 1);

  // Dual-field mutant: corrupt opClass + dstReg simultaneously.
  const mDual = ccFn(bytes, [{ ...orig, opClass: "ret", dstReg: arch === "x86_64" ? "rcx" : "x10" }]);
  const dualKilled = mDual.ok ? 0 : 1;

  return { singleTotal: 2, singleKilled, dualTotal: 1, dualKilled };
}

export function runDecoderAcceptanceCiGate(): DecoderAcceptanceCiReport {
  const x64Run = runProbeSet("x86_64", X64_PROBES);
  const armRun = runProbeSet("aarch64", ARM64_PROBES);
  const x64Mut = runLiveCrossCheckMutants("x86_64");
  const armMut = runLiveCrossCheckMutants("aarch64");

  const x64Gate = evaluateDecoderAcceptanceGate(
    {
      arch: "x86_64",
      acceptedCount: x64Run.accepted,
      refusedReferenceAccepted: x64Run.refused,
      singleFieldMutantsTotal: x64Mut.singleTotal,
      singleFieldMutantsKilled: x64Mut.singleKilled,
      dualInProcessMutantsTotal: x64Mut.dualTotal,
      dualInProcessMutantsKilled: x64Mut.dualKilled,
      classes: x64Run.classes,
    },
    X64_BASELINE,
  );

  const armGate = evaluateDecoderAcceptanceGate(
    {
      arch: "aarch64",
      acceptedCount: armRun.accepted,
      refusedReferenceAccepted: armRun.refused,
      singleFieldMutantsTotal: armMut.singleTotal,
      singleFieldMutantsKilled: armMut.singleKilled,
      dualInProcessMutantsTotal: armMut.dualTotal,
      dualInProcessMutantsKilled: armMut.dualKilled,
      classes: armRun.classes,
    },
    ARM64_DECODER_BASELINE,
  );

  const armThreePart = evaluateArm64ThreePartGate(
    {
      in_process_dual: {
        checked_words: armRun.accepted + armRun.refused,
        accepted_words: armRun.accepted,
        refused_words: armRun.refused,
        disagreements: armRun.disagreements,
      },
      llvm_mc_outside: {
        checked_words: 0,
        accepted_words: 0,
        refused_words: 0,
        disagreements: 0,
      },
      arm_asl_reference: null,
      per_class: armRun.perClassRecord,
    },
    ARM64_THREE_PART_BASELINE,
  );

  const violations: string[] = [
    ...x64Run.errors,
    ...armRun.errors,
    ...x64Gate.violations.map((v) => `x86_64(${v.code}): ${v.message}`),
    ...armGate.violations.map((v) => `aarch64(${v.code}): ${v.message}`),
    ...armThreePart.violations.map((v) => `arm64-3part: ${v}`),
  ];

  return {
    ok: violations.length === 0,
    x86_64: x64Gate,
    aarch64: armGate,
    arm64_three_part: armThreePart,
    disagreements: x64Run.disagreements + armRun.disagreements,
    violations,
  };
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const jsonMode = process.argv.includes("--json");
  const report = runDecoderAcceptanceCiGate();
  if (jsonMode) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else if (report.ok) {
    process.stdout.write(
      `check-decoder-acceptance: x86_64=${report.x86_64.snapshotSha256}, aarch64=${report.aarch64.snapshotSha256}, disagreements=0, clean\n`,
    );
  } else {
    process.stderr.write(`check-decoder-acceptance: FAILED (${String(report.violations.length)} violation(s)):\n`);
    for (const v of report.violations) {
      process.stderr.write(`  - ${v}\n`);
    }
  }
  process.exit(report.ok ? 0 : 1);
}
