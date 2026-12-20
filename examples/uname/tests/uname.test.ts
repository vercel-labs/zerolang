import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_UNAME = gnuBin("uname");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "uname.hex"), "uname");
});

after(() => {
  example.cleanup();
});

test("uname verifies as 732-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 732);
  assert.equal(example.codeBytes, 556);
});

test("uname flags and combinations match GNU uname byte-for-byte", () => {
  const cases: string[][] = [
    [],
    ["--"],
    ["-s"],
    ["-n"],
    ["-r"],
    ["-v"],
    ["-m"],
    ["-p"],
    ["-i"],
    ["-o"],
    ["-a"],
    ["-sm"],
    ["-rn"],
    ["-s", "-r", "-m"],
    ["-ss", "-m", "-m"],
    ["-osvnrm"],
    ["-m", "--"],
  ];
  for (const args of cases) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_UNAME, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(args)}`);
  }
});

test("uname rejects invalid options and extra operands like GNU uname", () => {
  const badCases: string[][] = [["-z"], ["-"], ["extra"], ["--", "extra"], ["-s", "extra"]];
  for (const args of badCases) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_UNAME, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.status, 1);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0);
    assert.ok(gnu.stderrText.length > 0);
  }
});
