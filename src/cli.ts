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
import { unknownFlagMessage } from "./cli/command-flags.ts";
import { maybeRunCommandHelp } from "./cli/command-help.ts";
import { EVALUATOR_COMMANDS, runEvaluator } from "./evaluator.ts";
import {
  HEX_INDEX_COMMANDS,
  interceptScopedCheck,
  runHexIndexCommand,
} from "./hex-index/cli.ts";
import { serveMcp } from "./mcp/server.ts";
import {
  hasProofCoverageFlags,
  runExperimentalProofCoverage,
} from "./experimental/prove/coverage-bridge.ts";
import { runExperimentalProveLsp } from "./experimental/prove/lsp-bridge.ts";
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

const XPLAT_COMMANDS: readonly string[] = [
  "xplat-abi",
  "xplat-verify",
  "xplat-pack",
  "xplat-verify-image",
  "xplat-run",
  "xplat-test",
  "xplat-qualify",
];

async function runPromotedXplatCommand(command: string, rest: readonly string[]): Promise<number> {
  const mod = await import("./xplat/cli-xplat.ts");
  const out =
    command === "xplat-abi"
      ? mod.runXplatAbiCommand(rest)
      : command === "xplat-verify"
        ? mod.runXplatVerifyCommand(rest)
        : command === "xplat-pack"
          ? mod.runXplatPackCommand(rest)
          : command === "xplat-verify-image"
            ? mod.runXplatVerifyImageCommand(rest)
            : command === "xplat-run"
              ? mod.runXplatRunCommand(rest)
              : command === "xplat-test"
                ? mod.runXplatTestCommand(rest)
                : mod.runXplatQualifyCommand(rest);
  if (out.json !== null) process.stdout.write(out.json + "\n");
  else if (out.text !== null) process.stdout.write(out.text);
  if (out.error.length > 0) process.stderr.write(out.error);
  return out.status;
}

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
  const cmdHelp = maybeRunCommandHelp(argv);
  if (cmdHelp !== null) {
    process.stdout.write(cmdHelp.stdout);
    process.stderr.write(cmdHelp.stderr);
    return cmdHelp.status;
  }
  if (features.length > 0) {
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
    if (command === "lsp") {
      let hasProve = false;
      for (let i = 0; i < features.length; i++) {
        if (features[i]!.name === "prove") {
          hasProve = true;
          break;
        }
      }
      if (hasProve) {
        return runExperimentalProveLsp(argv.slice(3), VERSION);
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
  const rest = argv.slice(3);
  if (XPLAT_COMMANDS.indexOf(command) >= 0) {
    return runPromotedXplatCommand(command, rest);
  }
  if (HEX_INDEX_COMMANDS.indexOf(command) >= 0) {
    const unknownFlag = unknownFlagMessage(command, rest);
    if (unknownFlag !== null) {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: unknownFlag }) + "\n");
      return EXPERIMENTAL_USAGE_STATUS;
    }
    const hexRes = runHexIndexCommand(command, rest);
    if (hexRes !== null) {
      process.stdout.write(hexRes.stdout);
      process.stderr.write(hexRes.stderr);
      return hexRes.status;
    }
  }
  const hasScope = rest.some((arg) => arg === "--scope" || arg.startsWith("--scope="));
  if (
    hasScope &&
    (command === "lint" ||
      command === "lint-offsets" ||
      command === "verify-leaf" ||
      command === "verify-wasm-leaf" ||
      command === "verify-elf" ||
      command === "validate-wasm")
  ) {
    const unknownFlag = unknownFlagMessage(command, rest);
    if (unknownFlag !== null) {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: unknownFlag }) + "\n");
      return EXPERIMENTAL_USAGE_STATUS;
    }
    const scopedRes = interceptScopedCheck(command, rest);
    if (scopedRes !== null) {
      process.stdout.write(scopedRes.stdout);
      process.stderr.write(scopedRes.stderr);
      return scopedRes.status;
    }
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
