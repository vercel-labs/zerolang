/**
 * Runs the outside decoder: a small C program in `native/xoracle` that decodes bytes
 * with Zydis and prints what it found.
 *
 * This module is development and CI tooling. Nothing in `src/` imports it, so the
 * verifier and the shipped binary gain no dependency on it.
 *
 * The program is compiled on demand into `.third-decoder/`, which is ignored by git.
 * Set `ZEROLANG_THIRD_DECODER` to the path of a prebuilt binary to skip the build.
 * Zydis comes from the system: `apt-get install libzydis-dev` on Debian and Ubuntu,
 * `brew install zydis` on macOS.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { toHex } from "../../src/verify/bytes.ts";

export const ORACLE_ENV = "ZEROLANG_THIRD_DECODER";

export type OracleOperand =
  | { kind: "register"; name: string; bits: number; highByte: boolean }
  | { kind: "memory"; base: string | null; index: string | null; scale: number; disp: number; bits: number }
  | { kind: "immediate"; signed: number; unsigned: bigint }
  | { kind: "other" };

export type OracleInsn = {
  offset: number;
  length: number;
  mnemonic: string;
  operands: OracleOperand[];
};

export type OracleCase = { ok: true; insns: OracleInsn[] } | { ok: false; reason: string };

export type OracleBatch = { ok: true; version: string; cases: OracleCase[] } | { ok: false; message: string };

export type OracleBinary = { ok: true; path: string; version: string } | { ok: false; message: string };

const HERE = dirname(fileURLToPath(import.meta.url));
export const ROOT = join(HERE, "..", "..");

let cached: OracleBinary | null = null;

function installHint(): string {
  return [
    "the third-decoder oracle needs the Zydis development library:",
    "  Debian and Ubuntu: apt-get install libzydis-dev",
    "  macOS: brew install zydis",
    `  or set ${ORACLE_ENV} to a prebuilt xoracle binary`,
  ].join("\n");
}

function run(path: string, args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(path, args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  // spawnSync leaves stdout and stderr null when the child runs, and undefined when it
  // cannot start at all (a missing compiler, for instance). Both are "nothing printed".
  return {
    status: result.status === null ? -1 : result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

/** The version line the oracle prints first. An empty input file is enough. */
function probeVersion(path: string): string | null {
  const dir = mkdtempSync(join(tmpdir(), "xoracle-probe-"));
  try {
    const file = join(dir, "empty.hex");
    writeFileSync(file, "");
    const result = run(path, [file]);
    if (result.status !== 0) {
      return null;
    }
    const first = result.stdout.split("\n")[0] ?? "";
    const match = /^V\t([0-9a-f]+)$/.exec(first);
    return match === null ? null : (match[1] as string);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function buildOracle(): string | null {
  const source = join(ROOT, "native", "xoracle", "xoracle.c");
  const output = join(ROOT, ".third-decoder", "xoracle");
  mkdirSync(dirname(output), { recursive: true });
  let sourceTime = 0;
  try {
    sourceTime = statSync(source).mtimeMs;
  } catch {
    return null;
  }
  let outputTime = 0;
  try {
    outputTime = statSync(output).mtimeMs;
  } catch {
    outputTime = 0;
  }
  if (outputTime >= sourceTime) {
    return output;
  }
  const compilers: string[] = [];
  if (process.env.CC !== undefined && process.env.CC.length > 0) {
    compilers.push(process.env.CC);
  }
  compilers.push("cc", "clang", "gcc");
  let lastError = "";
  for (const compiler of compilers) {
    const result = run(compiler, ["-O2", "-Wall", "-Wextra", "-Werror", "-o", output, source, "-lZydis"]);
    if (result.status === 0) {
      return output;
    }
    lastError = result.stderr.trim().split("\n").slice(-4).join("; ");
  }
  process.stderr.write(`xoracle build failed: ${lastError}\n${installHint()}\n`);
  return null;
}

/** The oracle binary, built if needed. The result is cached for this process. */
export function oracleBinary(): OracleBinary {
  if (cached !== null) {
    return cached;
  }
  const fromEnv = process.env[ORACLE_ENV];
  const path = fromEnv !== undefined && fromEnv.length > 0 ? fromEnv : buildOracle();
  if (path === null || path === undefined) {
    cached = { ok: false, message: installHint() };
    return cached;
  }
  const version = probeVersion(path);
  if (version === null) {
    cached = { ok: false, message: `${path} did not print a version; ${installHint()}` };
    return cached;
  }
  cached = { ok: true, path, version };
  return cached;
}

function parseOperand(token: string): OracleOperand {
  if (token.startsWith("r:")) {
    const parts = token.split(":");
    return {
      kind: "register",
      name: parts[1] as string,
      bits: Number(parts[2]),
      highByte: (parts[3] as string) === "1",
    };
  }
  if (token.startsWith("m:")) {
    const parts = token.split(":");
    const base = parts[1] as string;
    const index = parts[2] as string;
    return {
      kind: "memory",
      base: base === "-" ? null : base,
      index: index === "-" ? null : index,
      scale: Number(parts[3]),
      disp: Number(parts[4]),
      bits: Number(parts[5]),
    };
  }
  if (token.startsWith("i:")) {
    const parts = token.split(":");
    return { kind: "immediate", signed: Number(parts[1]), unsigned: BigInt("0x" + (parts[2] as string)) };
  }
  return { kind: "other" };
}

function parseOutput(text: string): OracleBatch {
  const lines = text.split("\n");
  if (lines.length === 0) {
    return { ok: false, message: "the oracle printed nothing" };
  }
  const versionLine = lines[0] as string;
  const versionMatch = /^V\t([0-9a-f]+)$/.exec(versionLine);
  if (versionMatch === null) {
    return { ok: false, message: `the oracle printed no version line: ${versionLine.slice(0, 80)}` };
  }
  const cases: OracleCase[] = [];
  let index = 1;
  while (index < lines.length) {
    const header = lines[index] as string;
    index += 1;
    if (header.length === 0) {
      continue;
    }
    const fields = header.split("\t");
    const kind = fields[0];
    if (kind === "R") {
      cases.push({ ok: false, reason: fields[1] ?? "does not decode" });
      continue;
    }
    if (kind === "E") {
      return { ok: false, message: `the oracle rejected the input file: ${fields[1] ?? ""}` };
    }
    if (kind !== "A") {
      return { ok: false, message: `unexpected oracle line: ${header.slice(0, 80)}` };
    }
    const count = Number(fields[1]);
    const insns: OracleInsn[] = [];
    for (let i = 0; i < count; i++) {
      const line = lines[index] as string;
      index += 1;
      const parts = line.split("\t");
      const operands: OracleOperand[] = [];
      for (let j = 4; j < parts.length; j++) {
        operands.push(parseOperand(parts[j] as string));
      }
      insns.push({
        offset: Number(parts[0]),
        length: Number(parts[1]),
        mnemonic: (parts[2] as string).toLowerCase(),
        operands,
      });
    }
    cases.push({ ok: true, insns });
  }
  return { ok: true, version: versionMatch[1] as string, cases };
}

/** Decodes each case with the outside decoder. Cases come back in input order. */
export function disassemble(cases: readonly (readonly number[])[]): OracleBatch {
  const binary = oracleBinary();
  if (binary.ok === false) {
    return binary;
  }
  const dir = mkdtempSync(join(tmpdir(), "xoracle-"));
  try {
    const file = join(dir, "cases.hex");
    const lines: string[] = [];
    for (const bytes of cases) {
      lines.push(toHex(bytes));
    }
    writeFileSync(file, lines.join("\n") + "\n");
    const result = run(binary.path, [file]);
    if (result.status !== 0) {
      return { ok: false, message: `xoracle exited ${result.status}: ${result.stderr.trim()}` };
    }
    const parsed = parseOutput(result.stdout);
    if (parsed.ok === false) {
      return parsed;
    }
    if (parsed.cases.length !== cases.length) {
      return { ok: false, message: `xoracle reported ${parsed.cases.length} cases for ${cases.length} inputs` };
    }
    return parsed;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
