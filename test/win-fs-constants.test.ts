import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

import { ROOT } from "./harness.ts";

/**
 * POSIX-only `node:fs` open flags that are `undefined` on Windows.
 *
 * `@types/node` types these properties as non-optional `number`, so `constants.O_NOFOLLOW ?? 0`
 * is compiled by `scriptc` into an unconditional number check that throws
 * `TypeError: expected number at $, got undefined` at module initialization on win32.
 * Every read under `src/` must therefore skip the property access behind a `win32` platform guard.
 */
const POSIX_ONLY_FS_CONSTANTS = new RegExp(
  "\\bconstants\\.(O_NOFOLLOW|O_NONBLOCK|O_DIRECTORY|O_SYMLINK|O_SYNC|O_DSYNC|O_DIRECT|O_NOATIME|O_NOCTTY|O_CLOEXEC)\\b",
);

const WIN32_GUARD =
  /process\.platform\s*===\s*["']win32["']\s*\?\s*0\s*:\s*constants\.\w+|process\.platform\s*!==\s*["']win32["']\s*\?\s*constants\.\w+\s*:\s*0/;

function stripComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\n]/g, " "))
    .replace(/\/\/[^\n]*/g, "");
}

function findUnguardedPosixFsConstants(source: string): string[] {
  const cleaned = stripComments(source);
  const lines = cleaned.split("\n");
  const violations: string[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const match = POSIX_ONLY_FS_CONSTANTS.exec(line);
    if (match === null) continue;
    if (WIN32_GUARD.test(line)) continue;
    violations.push(`line ${String(i + 1)}: ${line.trim()}`);
  }
  return violations;
}

function walkTsFiles(dir: string): string[] {
  const out: string[] = [];
  const entries = readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkTsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      out.push(full);
    }
  }
  out.sort();
  return out;
}

test("win32 guard check accepts guarded reads and rejects unguarded POSIX-only fs.constants", () => {
  const guarded = [
    'const A: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;',
    'const B: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;',
    'const C: number = process.platform !== "win32" ? constants.O_NOFOLLOW : 0;',
    "// constants.O_NOFOLLOW ?? 0 in a comment is ignored",
    "/* constants.O_NONBLOCK in a block comment is ignored */",
  ].join("\n");
  assert.deepEqual(findUnguardedPosixFsConstants(guarded), []);

  const unguardedNullish = "const HOST_O_NOFOLLOW: number = constants.O_NOFOLLOW ?? 0;";
  assert.equal(findUnguardedPosixFsConstants(unguardedNullish).length, 1);

  const unguardedTypeof =
    'const FLAGS: number = constants.O_RDONLY | (typeof constants.O_NONBLOCK === "number" ? constants.O_NONBLOCK : 0);';
  assert.equal(findUnguardedPosixFsConstants(unguardedTypeof).length, 1);

  const unguardedBare = "const FLAGS: number = constants.O_RDONLY | constants.O_DIRECTORY;";
  assert.equal(findUnguardedPosixFsConstants(unguardedBare).length, 1);
});

test("every POSIX-only fs.constants read under src/ is guarded against win32", () => {
  const srcDir = join(ROOT, "src");
  const files = walkTsFiles(srcDir);
  assert.ok(files.length > 0, "expected TypeScript sources under src/");

  const failures: string[] = [];
  for (const file of files) {
    const rel = relative(ROOT, file);
    const violations = findUnguardedPosixFsConstants(readFileSync(file, "utf8"));
    for (const v of violations) {
      failures.push(`${rel}: ${v}`);
    }
  }
  assert.deepEqual(failures, []);
});
