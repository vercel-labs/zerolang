/**
 * Differential fuzz harness comparing `decode-arm64.ts` and `oracle-arm64.ts` against `llvm-mc`.
 *
 * Usage:
 *   node scripts/arm64-third-decoder/fuzz.ts [--count N] [--seed S] [--mode mixed|structured|random] [--report PATH]
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { checkArm64Cases } from "./check.ts";
import { makeArm64Rng, mixedArm64Case, randomArm64Case, structuredArm64Case } from "./generate.ts";

type Mode = "mixed" | "structured" | "random";

function parseArgs(argv: readonly string[]): { count: number; seed: number; mode: Mode; report: string | null } {
  let count = 50_000;
  let seed = 1;
  let mode: Mode = "mixed";
  let report: string | null = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    const next = argv[i + 1];
    if (arg === "--count" && next !== undefined) {
      count = Number.parseInt(next, 10);
      i += 1;
    } else if (arg === "--seed" && next !== undefined) {
      seed = Number.parseInt(next, 10);
      i += 1;
    } else if (arg === "--mode" && (next === "mixed" || next === "structured" || next === "random")) {
      mode = next;
      i += 1;
    } else if (arg === "--report" && next !== undefined) {
      report = next;
      i += 1;
    }
  }
  return { count, seed, mode, report };
}

function main(): void {
  const { count, seed, mode, report } = parseArgs(process.argv.slice(2));
  const rng = makeArm64Rng(seed);
  const samples: number[][] = new Array(count);
  for (let i = 0; i < count; i++) {
    samples[i] =
      mode === "random"
        ? randomArm64Case(rng)
        : mode === "structured"
          ? structuredArm64Case(rng)
          : mixedArm64Case(rng);
  }

  const startMs = Date.now();
  const summary = checkArm64Cases(samples);
  const elapsedMs = Date.now() - startMs;
  if (summary.ok === false) {
    process.stderr.write(`${summary.message}\n`);
    process.exit(2);
  }

  if (report !== null) {
    mkdirSync(dirname(report), { recursive: true });
    writeFileSync(
      report,
      JSON.stringify(
        {
          version: summary.version,
          seed,
          mode,
          count,
          elapsedMs,
          accepted: summary.accepted,
          refused: summary.refused,
          disagreements: summary.disagreements,
          internalDisagreements: summary.internalDisagreements,
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
  }

  process.stdout.write(
    `arm64 fuzz (${summary.version}): ${String(summary.total)} words (${mode}, seed ${String(seed)}) in ${String(elapsedMs)} ms — ` +
      `${String(summary.accepted)} accepted, ${String(summary.refused)} refused, ` +
      `${String(summary.disagreements.length)} outside disagreements, ${String(summary.internalDisagreements.length)} internal disagreements\n`,
  );
  for (const d of summary.disagreements.slice(0, 20)) {
    process.stderr.write(`${d.message}\n`);
  }
  for (const d of summary.internalDisagreements.slice(0, 20)) {
    process.stderr.write(`internal: ${d}\n`);
  }
  if (summary.disagreements.length > 0 || summary.internalDisagreements.length > 0) {
    process.exit(1);
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  main();
}
