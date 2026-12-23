/**
 * Entry point for the `zero` command: the project tool, plus the evaluator commands
 * (`verify-leaf`, `run-leaf`, `trace-leaf`) so a person installs and runs one binary.
 *
 * This file is the only place outside `src/experimental` that knows about experimental
 * features. It removes the `--experimental` tokens from the command line, reports a name
 * the registry does not hold, and checks the experimental commands before the evaluator
 * and the project tool.
 */
import { runCli, VERSION } from "./cli/commands.ts";
import { EVALUATOR_COMMANDS, runEvaluator } from "./evaluator.ts";
import { serveMcp } from "./mcp/server.ts";
import {
  hasProofCoverageFlags,
  runExperimentalProofCoverage,
} from "./experimental/prove/coverage-bridge.ts";
import {
  EXPERIMENTAL_ENV,
  EXPERIMENTAL_FEATURES,
  EXPERIMENTAL_USAGE_STATUS,
  experimentalHelp,
  experimentalRunAsync,
  prepareExperimental,
  wantsHelp,
} from "./experimental/registry.ts";
import type { ExperimentalFeature } from "./experimental/registry.ts";

async function dispatch(argv: readonly string[], features: readonly ExperimentalFeature[]): Promise<number> {
  const command: string = argv.length > 2 ? (argv[2] as string) : "";
  if (features.length > 0) {
    if (wantsHelp(argv)) {
      const help = experimentalHelp(argv, features);
      process.stdout.write(help.stdout);
      return help.status;
    }
    const run = await experimentalRunAsync(argv, features);
    if (run.handled) {
      process.stdout.write(run.stdout);
      process.stderr.write(run.stderr);
      return run.status;
    }
    if (command === "coverage" && hasProofCoverageFlags(argv.slice(3))) {
      let hasProve = false;
      for (let i = 0; i < features.length; i++) {
        if (features[i]!.name === "prove") {
          hasProve = true;
          break;
        }
      }
      if (hasProve) {
        const pRes = runExperimentalProofCoverage(argv.slice(3));
        process.stdout.write(pRes.stdout);
        process.stderr.write(pRes.stderr);
        return pRes.status;
      }
    }
  }
  if (command === "mcp") {
    if (argv.length !== 3) {
      process.stderr.write(
        JSON.stringify({ ok: false, code: "usage", message: "zero mcp takes no arguments" }) + "\n",
      );
      return EXPERIMENTAL_USAGE_STATUS;
    }
    return serveMcp(VERSION);
  }
  if (EVALUATOR_COMMANDS.indexOf(command) >= 0) {
    return runEvaluator(argv);
  }
  return runCli(argv);
}

async function main(): Promise<void> {
  const prepared = prepareExperimental(
    process.argv,
    process.env[EXPERIMENTAL_ENV],
    EXPERIMENTAL_FEATURES,
  );

  if (prepared.ok === false) {
    process.stderr.write(prepared.error + "\n");
    process.exitCode = EXPERIMENTAL_USAGE_STATUS;
  } else {
    process.exitCode = await dispatch(prepared.argv, prepared.features);
  }
}

void main();
