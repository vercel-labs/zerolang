/**
 * Entry point for the `zero` command: the project tool, plus the evaluator commands
 * (`verify-leaf`, `run-leaf`, `trace-leaf`) so a person installs and runs one binary.
 */
import { runCli } from "./cli/commands.ts";
import { EVALUATOR_COMMANDS, runEvaluator } from "./evaluator.ts";

const command: string = process.argv.length > 2 ? (process.argv[2] as string) : "";

if (EVALUATOR_COMMANDS.indexOf(command) >= 0) {
  process.exitCode = runEvaluator(process.argv);
} else {
  process.exitCode = runCli(process.argv);
}
