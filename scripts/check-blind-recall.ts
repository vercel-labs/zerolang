/**
 * CI blind soundness-recall & Wasm conformance-partition gate (`P4.1` / `A2-17`, `P3.1`).
 *
 * Runs:
 *  1. Sealed held-out blind-generator soundness archive (`src/verify/blind-generator-archive.ts`)
 *     requiring 100% first-attempt recall and zero overlap with regression fixture digests.
 *  2. WebAssembly 3-bucket conformance partition (`src/wasm/conformance-partition.ts`)
 *     requiring zero spec-invalid accepts (`soundness_violation_invalid_accepted === 0`).
 *
 * Exits 0 on clean pass, 1 on any violation. Supports `--json`.
 */
import { pathToFileURL } from "node:url";

import {
  buildFrozenBlindGeneratorArchive,
  evaluateBlindGeneratorArchive,
  validateBlindGeneratorArchive,
} from "../src/verify/blind-generator-archive.ts";
import { digestHeldOutArtifact } from "../src/verify/blind-recall-gate.ts";
import {
  runWasmConformancePartition,
  type WasmConformanceVector,
} from "../src/wasm/conformance-partition.ts";

const FROZEN_GENERATOR_COMMIT = "bc25bd1d3ef1b217c35ec5aee10f92488a2604c8";
const FROZEN_GENERATOR_SEED = 20261230;

const WASM_PARTITION_VECTORS: readonly WasmConformanceVector[] = [
  {
    id: "valid-i32-id",
    bytes: [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x06, 0x01, 0x02, 0x69, 0x64, 0x00, 0x00,
      0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
    ],
    expected_bucket: "spec_valid_profile_accepted",
  },
  {
    id: "valid-unguarded-loop",
    bytes: [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x08, 0x01, 0x04, 0x73, 0x70, 0x69, 0x6e, 0x00, 0x00,
      0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
    ],
    expected_bucket: "spec_valid_profile_refused",
  },
  {
    id: "invalid-magic",
    bytes: [0x00, 0x61, 0x73, 0x00, 0x01, 0x00, 0x00, 0x00],
    expected_bucket: "spec_invalid_refused",
  },
  {
    id: "invalid-type-mismatch",
    bytes: [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
      0x0a, 0x06, 0x01, 0x04, 0x00, 0x42, 0x00, 0x0b,
    ],
    expected_bucket: "spec_invalid_refused",
  },
];

export type BlindRecallCiReport = {
  readonly ok: boolean;
  readonly blind_entries: number;
  readonly blind_recall_rate: number;
  readonly archive_sha256: string;
  readonly wasm_vectors: number;
  readonly wasm_soundness_violations: number;
  readonly violations: readonly string[];
};

export function runBlindRecallCiGate(): BlindRecallCiReport {
  const violations: string[] = [];
  const archive = buildFrozenBlindGeneratorArchive({
    generator_id: "zerolang-soundness-mutator-v1",
    frozen_generator_commit: FROZEN_GENERATOR_COMMIT,
    generator_seed: FROZEN_GENERATOR_SEED,
  });

  const knownRegressions = new Set<string>([
    digestHeldOutArtifact([0x0f, 0xae, 0x17, 0xc3]),
    digestHeldOutArtifact([0x00, 0x61, 0x73, 0x6d]),
  ]);

  const val = validateBlindGeneratorArchive(archive, knownRegressions);
  if (!val.ok) {
    for (let i = 0; i < val.violations.length; i++) {
      violations.push(`blind-archive-validation: ${val.violations[i]!}`);
    }
  }

  const blindReport = evaluateBlindGeneratorArchive(archive, {
    min_recall_rate: 1.0,
    excluded_regression_digests: knownRegressions,
  });
  if (!blindReport.ok) {
    for (let i = 0; i < blindReport.violations.length; i++) {
      violations.push(`blind-archive-recall: ${blindReport.violations[i]!}`);
    }
  }

  const wasmReport = runWasmConformancePartition(WASM_PARTITION_VECTORS);
  if (!wasmReport.ok) {
    for (let i = 0; i < wasmReport.mismatches.length; i++) {
      violations.push(`wasm-conformance: ${wasmReport.mismatches[i]!}`);
    }
    if (wasmReport.counts.soundness_violation_invalid_accepted > 0) {
      violations.push(
        `wasm-conformance: ${String(wasmReport.counts.soundness_violation_invalid_accepted)} spec-invalid module(s) accepted`,
      );
    }
  }

  return {
    ok: violations.length === 0,
    blind_entries: archive.entries.length,
    blind_recall_rate: blindReport.blind_recall_rate,
    archive_sha256: archive.archive_sha256,
    wasm_vectors: WASM_PARTITION_VECTORS.length,
    wasm_soundness_violations: wasmReport.counts.soundness_violation_invalid_accepted,
    violations,
  };
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const jsonMode = process.argv.includes("--json");
  const report = runBlindRecallCiGate();
  if (jsonMode) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else if (report.ok) {
    process.stdout.write(
      `check-blind-recall: ${String(report.blind_entries)} blind mutants (recall=${String(report.blind_recall_rate)}), ${String(report.wasm_vectors)} wasm vectors (0 invalid accepts), archive=${report.archive_sha256}, clean\n`,
    );
  } else {
    process.stderr.write(`check-blind-recall: FAILED (${String(report.violations.length)} violation(s)):\n`);
    for (const v of report.violations) {
      process.stderr.write(`  - ${v}\n`);
    }
  }
  process.exit(report.ok ? 0 : 1);
}
