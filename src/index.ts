/**
 * `zerolang-eval`: the evaluator, verifier, and benchmark harness for zerolang artifacts.
 *
 * The same source runs under Node for development and is built with
 * `scriptc --strict` for the shipped binary. Both must agree exactly on every
 * argument, every byte of output, and every exit code.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { parseJson } from "./catalog/json.ts";
import { validateContract } from "./catalog/schema.ts";
import { validateBundleDir, validateContractFile } from "./catalog/validate.ts";
import { parseCallContext, type CallContext } from "./verify/calls.ts";
import { verifyRoutineAgainstContract } from "./verify/contract-check.ts";
import { parseHexInput } from "./verify/parse-hex.ts";
import { LEAF_PROFILE, verifyLeaf, type VerifyResult } from "./verify/index.ts";

const NAME: string = "zerolang-eval";
const VERSION: string = "0.10.0";
const TARGET: string = "linux-x86_64";
const LEAF_ABI: string = "zerolang-leaf-v1";
const CONTRACT: string = "v1";

const EXIT_OK: number = 0;
const EXIT_REJECTED: number = 1;
const EXIT_USAGE: number = 2;

const USAGE: string = [
  `${NAME} ${VERSION}: evaluator and verifier for zerolang artifacts`,
  "",
  "Usage:",
  `  ${NAME} --version [--json]                                         evaluator version and target profile`,
  `  ${NAME} --help    [--json]                                         this message, or the command list as JSON`,
  `  ${NAME} verify-leaf --hex "<hex>" [--calls <json>] [--json]        verify one leaf from hex bytes`,
  `  ${NAME} verify-leaf --file <path> [--calls <json>] [--json]        verify one leaf from a hex file`,
  `  ${NAME} catalog validate --dir <bundle-dir> [--json]               validate a catalog bundle manifest, contract, and digests`,
  `  ${NAME} catalog validate --contract <contract.json> [--json]       validate a standalone catalog contract.json`,
  `  ${NAME} catalog verify --dir <bundle-dir> [--json]                 validate a bundle and statically verify x86_64.bin against contract.json`,
  `  ${NAME} catalog verify --contract <json> --hex "<hex>" [--fork]    statically verify routine bytes (or a catalog fork) against a contract`,
  "",
  "Hex input is instruction-framed or plain spaced pairs. Everything after `;` on a",
  "line is a comment and is ignored. Exit status is 0 when the input verifies, 1 when",
  `it is rejected, and ${EXIT_USAGE} for a usage error.`,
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
    commands: ["--version", "--help", "verify-leaf", "catalog"],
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

function parseNonNegativeInt(text: string): number | null {
  if (/^0x[0-9a-fA-F]+$/.test(text)) {
    const val = parseInt(text.slice(2), 16);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (/^[0-9]+$/.test(text)) {
    const val = parseInt(text, 10);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  return null;
}

function verifyCommand(args: readonly string[]): number {
  const hexArg = flagValue(args, "--hex");
  const fileArg = flagValue(args, "--file");
  const callsArg = flagValue(args, "--calls");
  const callerVaArg = flagValue(args, "--caller-va");

  if (hexArg !== null && fileArg !== null) {
    return usageError("pass either --hex or --file, not both");
  }
  if (hexArg === null && fileArg === null) {
    return usageError("verify-leaf needs --hex \"<bytes>\" or --file <path>");
  }

  let callerVaOverride: number | null = null;
  if (callerVaArg !== null) {
    callerVaOverride = parseNonNegativeInt(callerVaArg);
    if (callerVaOverride === null) {
      return usageError(`invalid --caller-va value: ${callerVaArg}`);
    }
  }

  let callCtx: CallContext | null = null;
  if (callsArg !== null) {
    let callsText: string;
    try {
      callsText = readFileSync(callsArg, "utf8");
    } catch (error) {
      return usageError(`cannot read ${callsArg}: ${(error as Error).message}`);
    }
    const callsParsed = parseJson(callsText);
    if (callsParsed.ok === false) {
      return usageError(`invalid JSON in ${callsArg} at offset ${String(callsParsed.offset)}: ${callsParsed.message}`);
    }
    const parsedCtx = parseCallContext(callsParsed.value, callerVaOverride);
    if (parsedCtx.ok === false) {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: "contract-violation",
            message: parsedCtx.message,
          },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    callCtx = parsedCtx.context;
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

  const result: VerifyResult = verifyLeaf(parsed.bytes, LEAF_PROFILE, callCtx);
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  return result.ok ? EXIT_OK : EXIT_REJECTED;
}

function catalogVerifyCommand(args: readonly string[]): number {
  const dirArg = flagValue(args, "--dir");
  const contractArg = flagValue(args, "--contract");
  const hexArg = flagValue(args, "--hex");
  const fileArg = flagValue(args, "--file");
  const isFork = args.includes("--fork");

  if (dirArg !== null && (contractArg !== null || hexArg !== null || fileArg !== null)) {
    return usageError("catalog verify takes either --dir <bundle-dir> OR --contract <json> with --hex/--file");
  }

  if (dirArg !== null) {
    const bundleReport = validateBundleDir(dirArg);
    if (bundleReport.ok === false) {
      process.stdout.write(JSON.stringify(bundleReport, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    const contractText = readFileSync(join(dirArg, "contract.json"), "utf8");
    const parsedJson = parseJson(contractText);
    if (parsedJson.ok === false) {
      return usageError(parsedJson.message);
    }
    const contractRes = validateContract(parsedJson.value);
    if (contractRes.ok === false) {
      return usageError("contract.json failed validation");
    }
    const rawBin = readFileSync(join(dirArg, "x86_64.bin"));
    const bytes: number[] = [];
    for (let i = 0; i < rawBin.length; i++) {
      bytes.push(rawBin[i] as number);
    }
    const verifyReport = verifyRoutineAgainstContract(bytes, contractRes.value, { isFork });
    process.stdout.write(JSON.stringify(verifyReport, null, 2) + "\n");
    return verifyReport.ok ? EXIT_OK : EXIT_REJECTED;
  }

  if (contractArg === null || (hexArg === null && fileArg === null) || (hexArg !== null && fileArg !== null)) {
    return usageError("catalog verify needs --dir <bundle-dir> or --contract <json> with one of --hex/--file");
  }

  let contractText: string;
  try {
    contractText = readFileSync(contractArg, "utf8");
  } catch (error) {
    return usageError(`cannot read ${contractArg}: ${(error as Error).message}`);
  }
  const parsedJson = parseJson(contractText);
  if (parsedJson.ok === false) {
    return usageError(`invalid JSON in ${contractArg}: ${parsedJson.message}`);
  }
  const contractRes = validateContract(parsedJson.value);
  if (contractRes.ok === false) {
    process.stdout.write(
      JSON.stringify(
        { ok: false, code: "contract-violation", message: "contract schema invalid", errors: contractRes.errors },
        null,
        2,
      ) + "\n",
    );
    return EXIT_REJECTED;
  }

  let hexText = hexArg ?? "";
  if (fileArg !== null) {
    try {
      hexText = readFileSync(fileArg, "utf8");
    } catch (error) {
      return usageError(`cannot read ${fileArg}: ${(error as Error).message}`);
    }
  }
  const parsedHex = parseHexInput(hexText);
  if (parsedHex.ok === false) {
    process.stdout.write(
      JSON.stringify(
        { ok: false, code: parsedHex.error.code, message: parsedHex.error.message, line: parsedHex.error.line },
        null,
        2,
      ) + "\n",
    );
    return EXIT_REJECTED;
  }

  const verifyReport = verifyRoutineAgainstContract(parsedHex.bytes, contractRes.value, { isFork });
  process.stdout.write(JSON.stringify(verifyReport, null, 2) + "\n");
  return verifyReport.ok ? EXIT_OK : EXIT_REJECTED;
}

function catalogCommand(args: readonly string[]): number {
  const sub = args.length > 0 ? (args[0] as string) : "";
  if (sub === "verify") {
    return catalogVerifyCommand(args.slice(1));
  }
  if (sub !== "validate") {
    return usageError(
      sub === ""
        ? "catalog needs a subcommand (validate, verify)"
        : `unknown catalog subcommand: ${sub}`,
    );
  }
  const rest = args.slice(1);
  const dirArg = flagValue(rest, "--dir");
  const contractArg = flagValue(rest, "--contract");
  if (dirArg !== null && contractArg !== null) {
    return usageError("pass either --dir or --contract, not both");
  }
  if (dirArg === null && contractArg === null) {
    return usageError("catalog validate needs --dir <bundle-dir> or --contract <contract.json>");
  }
  const report = dirArg !== null ? validateBundleDir(dirArg) : validateContractFile(contractArg as string);
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function main(argv: readonly string[]): number {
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

  if (command === "catalog") {
    return catalogCommand(args.slice(1));
  }

  if (command === "") {
    process.stderr.write(`${NAME}: no command given\n\n${USAGE}\n`);
    return EXIT_USAGE;
  }

  process.stderr.write(
    JSON.stringify({ ok: false, error: "unknown-command", command }) + "\n",
  );
  return EXIT_USAGE;
}

process.exitCode = main(process.argv);
