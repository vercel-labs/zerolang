/**
 * Entry point for the `zero` command: the project tool, plus the evaluator commands
 * (`verify-leaf`, `run-leaf`, `trace-leaf`) so a person installs and runs one binary.
 *
 * This file is the only place outside `src/experimental` that knows about experimental
 * features. It removes the `--experimental` tokens from the command line, reports a name
 * the registry does not hold, and checks the experimental commands before the evaluator
 * and the project tool.
 */
import { unknownFlagMessage } from "./cli/command-flags.ts";
import { maybeRunCommandHelp } from "./cli/command-help.ts";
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

const VERSION = "0.21.1";
const NAME = "zero";
const TARGET = "linux-x86_64";
const LEAF_ABI = "zerolang-leaf-v1";

function cliHostPlatform(platform: string, arch: string): string {
  const cpu = arch === "x64" ? "x86_64" : arch === "arm64" ? "aarch64" : arch;
  return platform + "-" + cpu;
}

const HEX_INDEX_COMMANDS: readonly string[] = ["index", "search", "slice"];
const EVALUATOR_COMMANDS: readonly string[] = [
  "verify",
  "audit",
  "verify-leaf",
  "infer-contract",
  "symbols",
  "syscalls-inventory",
  "inspect-elf",
  "native-patch-check",
  "native-patch-fuzz",
  "native-patch-apply",
  "native-patch-revert",
  "verify-pe",
  "pe-patch-check",
  "verify-macho",
  "macho-patch-check",
  "verify-wasm-leaf",
  "verify-elf",
  "validate-wasm",
  "wasm-patch-check",
  "run-leaf",
  "trace-leaf",
  "trace",
  "run-elf",
  "fuzz",
  "catalog",
];

const XPLAT_COMMANDS: readonly string[] = [
  "xplat-abi",
  "xplat-verify",
  "xplat-pack",
  "xplat-verify-image",
  "xplat-run",
  "xplat-test",
  "xplat-qualify",
  "xplat-app-pack",
  "xplat-app-verify-image",
  "xplat-app-run",
];

const PROVE_COMMANDS: readonly string[] = [
  "prove",
  "prove-all",
  "spec-check",
  "spec-strength",
  "spec-fmt",
  "spec-parse",
  "spec-eval",
  "scaffold",
  "verify-receipt",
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
                : command === "xplat-app-pack"
                  ? mod.runXplatAppPackCommand(rest)
                  : command === "xplat-app-verify-image"
                    ? mod.runXplatAppVerifyImageCommand(rest)
                    : command === "xplat-app-run"
                      ? mod.runXplatAppRunCommand(rest)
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
  if (command === "--version" || command === "-v" || command === "version") {
    const wantsJson = argv.slice(3).includes("--json");
    const platform = cliHostPlatform(process.platform, process.arch);
    if (wantsJson) {
      process.stdout.write(
        JSON.stringify({ name: NAME, version: VERSION, platform, target: TARGET, leafAbi: LEAF_ABI, contract: "v1" }) + "\n",
      );
      return 0;
    }
    process.stdout.write(NAME + " " + VERSION + " (" + platform + ")\n");
    return 0;
  }
  const cmdHelp = maybeRunCommandHelp(argv);
  if (cmdHelp !== null) {
    process.stdout.write(cmdHelp.stdout);
    process.stderr.write(cmdHelp.stderr);
    return cmdHelp.status;
  }
  if (command === "coverage") {
    const covMod = await import("./experimental/prove/coverage-bridge.ts");
    if (covMod.hasProofCoverageFlags(argv.slice(3))) {
      const pRes = covMod.runExperimentalProofCoverage(argv.slice(3));
      process.stdout.write(pRes.stdout);
      process.stderr.write(pRes.stderr);
      return pRes.status;
    }
  }
  if (command === "lsp") {
    const lspArgs = argv.slice(3);
    if (lspArgs.indexOf("--with-proofs") >= 0) {
      const unknownFlag = unknownFlagMessage("lsp", lspArgs);
      if (unknownFlag !== null) {
        process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: unknownFlag }) + "\n");
        return EXPERIMENTAL_USAGE_STATUS;
      }
      const lspMod = await import("./experimental/prove/lsp-bridge.ts");
      return lspMod.runExperimentalProveLsp(lspArgs, VERSION);
    }
  }
  if (command === "mcp") {
    if (argv.length !== 3) {
      process.stderr.write(
        JSON.stringify({ ok: false, code: "usage", message: "zero mcp takes no arguments" }) + "\n",
      );
      return EXPERIMENTAL_USAGE_STATUS;
    }
    const mcpMod = await import("./mcp/server.ts");
    return mcpMod.serveMcp(VERSION);
  }
  const rest = argv.slice(3);
  if (PROVE_COMMANDS.indexOf(command) >= 0) {
    const unknownFlag = unknownFlagMessage(command, rest);
    if (unknownFlag !== null) {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: unknownFlag }) + "\n");
      return EXPERIMENTAL_USAGE_STATUS;
    }
    const proveMod = await import("./experimental/prove/cli.ts");
    const proveRes = await proveMod.runPromotedProveCommand(command, rest);
    process.stdout.write(proveRes.stdout);
    process.stderr.write(proveRes.stderr);
    return proveRes.status;
  }
  if (XPLAT_COMMANDS.indexOf(command) >= 0) {
    return runPromotedXplatCommand(command, rest);
  }
  if (HEX_INDEX_COMMANDS.indexOf(command) >= 0) {
    const unknownFlag = unknownFlagMessage(command, rest);
    if (unknownFlag !== null) {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: unknownFlag }) + "\n");
      return EXPERIMENTAL_USAGE_STATUS;
    }
    const hexMod = await import("./hex-index/cli.ts");
    const hexRes = hexMod.runHexIndexCommand(command, rest);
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
    const hexMod = await import("./hex-index/cli.ts");
    const scopedRes = hexMod.interceptScopedCheck(command, rest);
    if (scopedRes !== null) {
      process.stdout.write(scopedRes.stdout);
      process.stderr.write(scopedRes.stderr);
      return scopedRes.status;
    }
  }
  if (EVALUATOR_COMMANDS.indexOf(command) >= 0) {
    const evalMod = await import("./evaluator.ts");
    return evalMod.runEvaluator(argv);
  }
  const cmdMod = await import("./cli/commands.ts");
  return cmdMod.runCli(argv);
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
    if (prepared.warnings !== undefined) {
      for (let i = 0; i < prepared.warnings.length; i++) {
        process.stderr.write(prepared.warnings[i] as string);
      }
    }
    process.exitCode = await dispatch(prepared.argv, prepared.features);
  }
}

void main();
