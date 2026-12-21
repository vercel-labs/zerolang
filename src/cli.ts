/**
 * Entry point for the `zero` command: the project tool, plus the evaluator commands
 * (`verify-leaf`, `run-leaf`, `trace-leaf`) so a person installs and runs one binary.
 *
 * This file is the only place outside `src/experimental` that knows about experimental
 * features. It removes the `--experimental` tokens from the command line, reports a name
 * the registry does not hold, and checks the experimental commands before the evaluator
 * and the project tool.
 */
import { runCli } from "./cli/commands.ts";
import { EVALUATOR_COMMANDS, runEvaluator } from "./evaluator.ts";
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
  }
  if (EVALUATOR_COMMANDS.indexOf(command) >= 0) {
    return runEvaluator(argv);
  }
  return runCli(argv);
}

/** Absorbs a stdout write error: a consumer that closed the pipe is not a failure here. */
function ignoreClosedPipe(stream: NodeJS.WriteStream): void { // scriptc-allow SC6107 — the stream typings leave on("error") untyped
  stream.on("error", () => {});
}

async function main(): Promise<void> {
  /* A consumer that closes the pipe early (`zero skills | head -1`) makes the next write fail
   * with EPIPE. That is the consumer's choice, not a failure of this command, so the error is
   * absorbed instead of ending the process with a write error. */
  ignoreClosedPipe(process.stdout);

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
