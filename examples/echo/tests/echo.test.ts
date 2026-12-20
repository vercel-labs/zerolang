import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_ECHO = gnuBin("echo");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "echo.hex"), "echo");
});

after(() => {
  example.cleanup();
});

function compare(args: readonly string[]): void {
  const ours = runBin(example.binPath, args);
  const gnu = runBin(GNU_ECHO, args);
  assert.equal(ours.stdoutText, gnu.stdoutText, `stdout differs for ${JSON.stringify(args)}`);
  assert.equal(ours.status, gnu.status, `status differs for ${JSON.stringify(args)}`);
}

test("echo verifies as 825-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 825);
  assert.equal(example.codeBytes, 649);
  assert.deepEqual(example.oracles, ["objdump", "llvm-mc"]);
});

test("echo with no arguments prints an empty line like GNU echo", () => {
  compare([]);
  assert.equal(runBin(example.binPath, []).stdoutText, "\n");
});

test("echo joins operands with single spaces like GNU echo", () => {
  compare(["hello"]);
  compare(["hello", "world"]);
  compare(["one", "", "two"]);
  compare([""]);
  compare(["", ""]);
  compare(["-", "--", "---"]);
  assert.equal(runBin(example.binPath, ["one", "", "two"]).stdoutText, "one  two\n");
});

test("echo honours the -n, -e and -E flags like GNU echo", () => {
  compare(["-n"]);
  compare(["-n", "abc"]);
  compare(["-n", "-n"]);
  compare(["-ne", "x"]);
  compare(["-en", "x"]);
  compare(["-nn", "x"]);
  compare(["-E", "-n", "a\\tb"]);
});

test("echo treats a word that is not a flag combination as text like GNU echo", () => {
  compare(["-nx", "y"]);
  compare(["--"]);
  compare(["--", "-n"]);
});

test("echo -e decodes escapes like GNU echo", () => {
  for (const text of ["a\\tb", "a\\nb", "a\\\\b", "\\a\\b\\f\\v\\r", "\\0101", "\\x41", "\\x4", "\\x", "\\q", "end\\"]) {
    compare(["-e", text]);
  }
  assert.equal(runBin(example.binPath, ["-e", "a\\tb"]).stdoutText, "a\tb\n");
  assert.equal(runBin(example.binPath, ["-E", "a\\tb"]).stdoutText, "a\\tb\n");
});

test("echo -e stops at \\c without a trailing newline like GNU echo", () => {
  compare(["-e", "x\\c y"]);
  compare(["-e", "\\c"]);
  assert.equal(runBin(example.binPath, ["-e", "x\\c y"]).stdoutText, "x");
});
