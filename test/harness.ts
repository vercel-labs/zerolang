import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Repository root, so tests behave the same however they are invoked. */
export const ROOT: string = new URL("..", import.meta.url).pathname;

/**
 * The evaluator's receipt key never lives in a project, so a suite keeps its own in a
 * temp file instead of the user's home. A test that needs its own key sets this first.
 */
if (process.env.ZEROLANG_KEY_FILE === undefined) {
  process.env.ZEROLANG_KEY_FILE = join(mkdtempSync(join(tmpdir(), "zerolang-key-")), "key");
}

/** The key file the tests use, created by the first `zero create`. */
export const KEY_FILE: string = process.env.ZEROLANG_KEY_FILE;

/** Set by `pnpm run test:strict` to point every suite at the shipped `zero` binary. */
export const BIN: string = process.env.ZERO_BIN ?? "";

export type CliResult = {
  status: number;
  stdout: string;
  stderr: string;
};

/** The command line that runs `zero` for this test process. */
export function cli(): { file: string; prefix: string[] } {
  if (BIN !== "") {
    return { file: BIN, prefix: [] };
  }
  return { file: process.execPath, prefix: ["src/cli.ts"] };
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
  ["verify-leaf", "--hex", "31 c0 c3"],
  ["verify-leaf", "--hex", "0f 05 c3"],
  ["verify-leaf", "--hex", "ff d0 c3"],
  ["verify-leaf", "--hex", "e8 00 00 00 00 c3"],
  ["verify-leaf", "--hex", "31 c0 eb fd"],
  ["verify-leaf", "--hex", "31 c0 48 85 f6 74 13 31 d2 80 3c 17 0a 75 03 48 ff c0 48 ff c2 48 39 f2 72 ef c3"],
  ["verify-leaf", "--hex", "zz"],
  ["verify-leaf"],
  ["verify-elf"],
  ["verify-elf", "--elf", "/nonexistent/image.elf", "--json"],
  ["verify-elf", "--elf", "/nonexistent/image.elf", "--project", "test/fixtures/nonexistent-project"],
  ["catalog"],
  ["catalog", "validate"],
  ["--version"],
  ["-v"],
  ["version"],
  ["--help"],
  ["--help", "--json"],
  ["-h"],
  [],
  ["bogus"],
  ["--version", "--json", "extra"],
  ["run-leaf", "--code-hex", "31c0c3"],
  ["run-leaf", "--code-hex", "31c0c3", "--allow-no-namespaces"],
  ["run-elf"],
  ["run-elf", "--elf", "/nonexistent/image.elf", "--json"],
  ["run-elf", "--allow-syscalls"],
  ["fuzz"],
  ["fuzz", "--elf", "/nonexistent/image.elf"],
  ["fuzz", "--elf", "/nonexistent/image.elf", "--iterations", "0"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/ip-period-event.perf-script.txt", "--load-va", "0x555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/default-script.perf-script.txt", "--load-va", "555555554000", "--top", "1"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/default-script.perf-script.txt"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/bad-sample.perf-script.txt", "--load-va", "555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/no-samples.perf-script.txt"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/no-samples.perf-script.txt", "--top", "0"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/recorded-ip-period-event.perf-script.txt", "--load-va", "0x555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/recorded-ip-period.perf-script.txt"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/ip-count.perf-script.txt", "--load-va", "555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex"],
  ["fmt"],
  ["fmt", "--file", "catalog/core/strlen@0.0.0/x86_64.hex", "--check"],
  ["lint"],
  ["lint", "--file", "catalog/core/strlen@0.0.0/x86_64.hex"],
  ["lint", "--file", "catalog/core/strlen@0.0.0/x86_64.hex", "--base", "0x1000"],
];
