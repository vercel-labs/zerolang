/**
 * The evaluator on its own, for development: `node src/index.ts verify-leaf ...`.
 * The shipped command is `zero`, which serves these commands from `src/cli.ts`.
 */
import { runEvaluator } from "./evaluator.ts";

process.exitCode = runEvaluator(process.argv);
