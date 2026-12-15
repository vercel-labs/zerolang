/**
 * The evaluator, verifier, and benchmark harness for zerolang artifacts.
 *
 * The same source runs under Node for development and is built with
 * `scriptc --strict` for the shipped binary. Both must agree exactly on every
 * argument, every byte of output, and every exit code.
 */
import { readFileSync } from "node:fs";

import { hostCommand } from "./host/cli.ts";
import { parseHexInput } from "./verify/parse-hex.ts";
import { LEAF_PROFILE } from "./verify/isa-profile.ts";
import { verifyLeaf, type VerifyResult } from "./verify/index.ts";

const NAME: string = "zero";
const VERSION: string = "0.10.0";
const TARGET: string = "linux-x86_64";
const LEAF_ABI: string = "zerolang-leaf-v1";
const CONTRACT: string = "v1";

const EXIT_OK: number = 0;
const EXIT_REJECTED: number = 1;
const EXIT_USAGE: number = 2;

const USAGE: string = [
  `${NAME} ${VERSION}: build and change programs written as hex bytes`,
  "",
  "Usage:",
  `  ${NAME} --version [--json]                  evaluator version and target profile`,
  `  ${NAME} --help    [--json]                  this message, or the command list as JSON`,
  `  ${NAME} verify-leaf --hex "<hex>" [--json]  verify one leaf from hex bytes`,
  `  ${NAME} verify-leaf --file <path>  [--json]  verify one leaf from a hex file`,
  `  ${NAME} run-leaf   --code <path>  [--json]  run one leaf in an isolated guest`,
  `  ${NAME} trace-leaf --code <path>  [--json]  the same run, with an instruction trace`,
  "",
  "Hex input is instruction-framed or plain spaced pairs. Everything after `;` on a",
  "line is a comment and is ignored. Exit status is 0 on success, 1 when a leaf is",
  `rejected or a guest run ends in a fault, trap, or limit, and ${EXIT_USAGE} for a usage error.`,
].join("\n");

function versionReport(): string {
  return JSON.stringify({
    name: NAME,
    version: VERSION,
    target: TARGET,
    leafAbi: LEAF_ABI,
    contract: CONTRACT,
  });
}

function helpReport(): string {
  return JSON.stringify({
    name: NAME,
    version: VERSION,
    commands: ["--version", "--help", "verify-leaf", "run-leaf", "trace-leaf"],
  });
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, error: "usage", message }) + "\n");
  return EXIT_USAGE;
}

function flagValue(args: readonly string[], name: string): string | null {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === name) {
      const next = args[i + 1];
      return next === undefined ? null : next;
    }
    const prefix = name + "=";
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
  }
  return null;
}

function verifyCommand(args: readonly string[]): number {
  const hexArg = flagValue(args, "--hex");
  const fileArg = flagValue(args, "--file");

  if (hexArg !== null && fileArg !== null) {
    return usageError("pass either --hex or --file, not both");
  }
  if (hexArg === null && fileArg === null) {
    return usageError("verify-leaf needs --hex \"<bytes>\" or --file <path>");
  }

  let text = hexArg ?? "";
  if (fileArg !== null) {
    try {
      text = readFileSync(fileArg, "utf8");
    } catch (error) {
      return usageError(`cannot read ${fileArg}: ${(error as Error).message}`);
    }
  }

  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    process.stdout.write(
      JSON.stringify(
        {
          ok: false,
          code: parsed.error.code,
          message: parsed.error.message,
          line: parsed.error.line,
        },
        null,
        2,
      ) + "\n",
    );
    return EXIT_REJECTED;
  }

  const result: VerifyResult = verifyLeaf(parsed.bytes, LEAF_PROFILE, parsed.lines);
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  return result.ok ? EXIT_OK : EXIT_REJECTED;
}

/** The evaluator commands the `zero` entry point forwards to this module. */
export const EVALUATOR_COMMANDS: readonly string[] = ["verify-leaf", "run-leaf", "trace-leaf"];

export function runEvaluator(argv: readonly string[]): number {
  const args: readonly string[] = argv.slice(2);
  const wantsJson: boolean = args.includes("--json");
  const command: string = args.length > 0 ? (args[0] as string) : "";

  if (command === "--version" || command === "-v" || command === "version") {
    process.stdout.write((wantsJson ? versionReport() : `${NAME} ${VERSION} (${TARGET})`) + "\n");
    return EXIT_OK;
  }

  if (command === "--help" || command === "-h" || command === "help") {
    process.stdout.write((wantsJson ? helpReport() : USAGE) + "\n");
    return EXIT_OK;
  }

  if (command === "verify-leaf") {
    return verifyCommand(args.slice(1));
  }

  const hosted: number | null = hostCommand(command, args);
  if (hosted !== null) return hosted;

  if (command === "") {
    process.stderr.write(`${NAME}: no command given\n\n${USAGE}\n`);
    return EXIT_USAGE;
  }

  process.stderr.write(
    JSON.stringify({ ok: false, error: "unknown-command", command }) + "\n",
  );
  return EXIT_USAGE;
}


