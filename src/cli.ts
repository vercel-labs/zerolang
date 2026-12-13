/**
 * Entry point for the `zerolang` command line. The evaluator's own commands live in
 * `src/index.ts`; this file is the project-facing tool.
 */
import { runCli } from "./cli/commands.ts";

process.exitCode = runCli(process.argv);
