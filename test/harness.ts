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
