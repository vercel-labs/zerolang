/**
 * Fuzz target for the third-decoder cross-check.
 *
 * Generates encodings, runs each one through our decoder and, for every byte string
 * our decoder accepts, through the outside decoder, and reports every disagreement.
 *
 *   node scripts/third-decoder/fuzz.ts --count 200000 --seed 1
 *   node scripts/third-decoder/fuzz.ts --count 10000000 --mode mixed --report findings.json
 *
 * Modes: mixed (default, nine structured cases per random one), structured, random.
 * The run is reproducible: the same seed, count and mode generate the same cases.
 *
 * Exit status: 0 when every accepted case agreed, 1 when any disagreement was found,
 * 2 when the harness itself could not run.
 */
import { writeFileSync } from "node:fs";

import { checkCases } from "./check.ts";
import type { Disagreement } from "./compare.ts";
import { MAX_INSN_BYTES, makeRng, mixedCase, randomCase, structuredCase, type Rng } from "./generate.ts";
import { oracleBinary } from "./oracle.ts";

type Mode = "mixed" | "random" | "structured";

type Options = {
  count: number;
  seed: number;
  mode: Mode;
  batch: number;
  report: string | null;
  quiet: boolean;
  progressEvery: number;
};

function fail(message: string): never {
  process.stderr.write(`third-decoder fuzz: ${message}\n`);
  process.exit(2);
}

function parseOptions(argv: readonly string[]): Options {
  const options: Options = {
    count: 200_000,
    seed: 1,
    mode: "mixed",
    batch: 20_000,
    report: null,
    quiet: false,
    progressEvery: 10,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i] as string;
    const value = (): string => {
      i += 1;
      const next = argv[i];
      if (next === undefined) {
        fail(`${flag} needs a value`);
      }
      return next;
    };
    if (flag === "--count") {
      options.count = Number(value());
    } else if (flag === "--seed") {
      options.seed = Number(value());
    } else if (flag === "--mode") {
      const mode = value();
      if (mode !== "mixed" && mode !== "random" && mode !== "structured") {
        fail(`unknown mode ${mode}`);
      }
      options.mode = mode;
    } else if (flag === "--batch") {
      options.batch = Number(value());
    } else if (flag === "--report") {
      options.report = value();
    } else if (flag === "--quiet") {
      options.quiet = true;
    } else if (flag === "--progress-every") {
      options.progressEvery = Number(value());
    } else if (flag === "--help") {
      process.stdout.write(
        "usage: fuzz.ts [--count N] [--seed N] [--mode mixed|random|structured] [--batch N] " +
          "[--report FILE] [--quiet] [--progress-every N]\n",
      );
      process.exit(0);
    } else {
      fail(`unknown option ${flag}`);
    }
  }
  if (!Number.isInteger(options.count) || options.count <= 0) {
    fail("--count must be a positive integer");
  }
  if (!Number.isInteger(options.batch) || options.batch <= 0) {
    fail("--batch must be a positive integer");
  }
  return options;
}

function caseFor(mode: Mode, rng: Rng): number[] {
  if (mode === "random") {
    return randomCase(rng);
  }
  if (mode === "structured") {
    return structuredCase(rng);
  }
  return mixedCase(rng);
}

function main(): void {
  const options = parseOptions(process.argv.slice(2));
  const binary = oracleBinary();
  if (binary.ok === false) {
    fail(binary.message);
  }

  const rng = makeRng(options.seed);
  const started = Date.now();
  let generated = 0;
  let accepted = 0;
  let compared = 0;
  let total = 0;
  let batches = 0;
  const byField: Map<string, number> = new Map();
  const examples: Map<string, Disagreement[]> = new Map();
  const seen: Set<string> = new Set();

  while (generated < options.count) {
    const size = Math.min(options.batch, options.count - generated);
    const cases: number[][] = [];
    for (let i = 0; i < size; i++) {
      cases.push(caseFor(options.mode, rng).slice(0, MAX_INSN_BYTES));
    }
    const result = checkCases(cases);
    if (result.ok === false) {
      fail(result.message);
    }
    generated += size;
    batches += 1;
    accepted += result.batch.accepted;
    compared += result.batch.compared;
    for (const disagreement of result.batch.disagreements) {
      total += 1;
      byField.set(disagreement.field, (byField.get(disagreement.field) ?? 0) + 1);
      const key = `${disagreement.field}|${disagreement.message}`;
      if (!seen.has(key)) {
        seen.add(key);
        const list = examples.get(disagreement.field) ?? [];
        if (list.length < 5) {
          list.push(disagreement);
          examples.set(disagreement.field, list);
        }
      }
    }
    const percent = ((100 * generated) / options.count).toFixed(0);
    if (!options.quiet && (batches % options.progressEvery === 0 || generated === options.count)) {
      const elapsed = (Date.now() - started) / 1000;
      process.stderr.write(
        `third-decoder fuzz: ${generated} of ${options.count} cases (${percent}%), ` +
          `${accepted} accepted, ${total} disagreements, ${elapsed.toFixed(1)} s\n`,
      );
    }
  }

  const seconds = (Date.now() - started) / 1000;
  const summary = {
    oracle: "zydis",
    oracleVersion: binary.version,
    mode: options.mode,
    seed: options.seed,
    generated,
    accepted,
    refused: generated - accepted,
    compared,
    disagreements: total,
    byField: Object.fromEntries(byField),
    seconds: Number(seconds.toFixed(3)),
    casesPerSecond: Math.round(generated / Math.max(seconds, 0.001)),
  };

  if (!options.quiet) {
    process.stderr.write(
      `third-decoder fuzz: ${generated} cases, ${accepted} accepted, ${compared} compared, ` +
        `${total} disagreements, ${seconds.toFixed(1)} s\n`,
    );
    for (const [field, list] of examples) {
      process.stderr.write(`  ${field}: ${byField.get(field) ?? 0}\n`);
      for (const example of list) {
        process.stderr.write(`    ${example.hex}: ${example.message}\n`);
      }
    }
  }
  if (options.report !== null) {
    writeFileSync(
      options.report,
      JSON.stringify({ summary, examples: Object.fromEntries(examples) }, null, 2) + "\n",
    );
  }
  process.stdout.write(JSON.stringify(summary) + "\n");
  process.exit(total === 0 ? 0 : 1);
}

main();
