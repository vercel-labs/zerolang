import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_SEQ = gnuBin("seq");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "seq.hex"), "seq");
});

after(() => {
  example.cleanup();
});

test("seq verifies as 970-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 970);
  assert.equal(example.codeBytes, 794);
});

test("seq normal and edge cases match GNU seq byte-for-byte", () => {
  const cases: string[][] = [
    ["1"],
    ["5"],
    ["0"],
    ["-2"],
    ["3", "7"],
    ["-3", "2"],
    ["5", "2"],
    ["1", "2", "9"],
    ["1", "2", "10"],
    ["10", "-3", "0"],
    ["-1", "-2", "-7"],
    ["5", "-1", "5"],
    ["1", "-1", "5"],
    ["-s", ", ", "1", "5"],
    ["-s:", "3"],
    ["-s", "", "1", "4"],
    ["--", "-2", "1"],
    ["1", "1500"],
  ];
  for (const args of cases) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_SEQ, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(args)}`);
  }
});

test("seq invalid args match GNU seq exit code 1 and stderr", () => {
  const badCases: string[][] = [
    [],
    ["--"],
    ["1", "0", "5"],
    ["1", "2", "3", "4"],
    ["abc"],
    ["-"],
    ["-s"],
    ["-z", "5"],
  ];
  for (const args of badCases) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_SEQ, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.status, 1);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0);
    assert.ok(gnu.stderrText.length > 0);
  }
});
