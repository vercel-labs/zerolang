import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

/** Repository root, so tests behave the same however they are invoked. */
export const ROOT: string = new URL("..", import.meta.url).pathname;

/** Set by `pnpm run test:strict` to point the suite at the shipped binary. */
export const BIN: string = process.env.ZEROLANG_EVAL_BIN ?? "";

export type CliResult = {
  status: number;
  stdout: string;
  stderr: string;
};

/** The command line that runs `zerolang-eval` for this test process. */
export function cli(): { file: string; prefix: string[] } {
  if (BIN !== "") {
    return { file: BIN, prefix: [] };
  }
  return { file: process.execPath, prefix: ["src/index.ts"] };
}

export function runCli(args: readonly string[]): CliResult {
  const { file, prefix } = cli();
  const result = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

/** The shipped `zerolang` project CLI, when the suite runs against built binaries. */
export const CLI_BIN: string = process.env.ZEROLANG_CLI_BIN ?? "";

/** The command line that runs the project CLI (`zerolang`) for this test process. */
export function runZerolang(args: readonly string[]): CliResult {
  const file = CLI_BIN !== "" ? CLI_BIN : process.execPath;
  const prefix = CLI_BIN !== "" ? [] : ["src/cli.ts"];
  const result = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

export type PackageJson = {
  name: string;
  version: string;
};

export function packageJson(): PackageJson {
  const text = readFileSync(new URL("../package.json", import.meta.url), "utf8");
  return JSON.parse(text) as PackageJson;
}

/** Argument lists exercised by both the Node build and the shipped binary. */
export const CASES: readonly (readonly string[])[] = [
  ["--version", "--json"],
  ["verify-leaf", "--hex", "31 c0 c3"],
  ["verify-leaf", "--hex", "0f 05 c3"],
  ["verify-leaf", "--hex", "31 c0 eb fd"],
  ["verify-leaf", "--hex", "31 c0 48 85 f6 74 13 31 d2 80 3c 17 0a 75 03 48 ff c0 48 ff c2 48 39 f2 72 ef c3"],
  ["verify-leaf", "--hex", "zz"],
  ["verify-leaf"],
  ["--version"],
  ["-v"],
  ["version"],
  ["--help"],
  ["--help", "--json"],
  ["-h"],
  [],
  ["bogus"],
  ["--version", "--json", "extra"],
];
