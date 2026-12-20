import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_PRINTENV = gnuBin("printenv");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "printenv.hex"), "printenv");
});

after(() => {
  example.cleanup();
});

test("printenv verifies as 626-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 626);
  assert.equal(example.codeBytes, 450);
});

test("printenv dump, lookup, -0, missing vars, and edge cases match GNU printenv", () => {
  const env = { A: "1", B: "two=three", EMPTY: "", FOOBAR: "baz" };
  const cases: string[][] = [
    [],
    ["-0"],
    ["A"],
    ["A", "B", "EMPTY"],
    ["-0", "A", "B"],
    ["FOO"],
    ["A", "MISSING", "B"],
    ["A=1"],
    ["--", "A"],
  ];
  for (const args of cases) {
    const ours = runBin(example.binPath, args, { env });
    const gnu = runBin(GNU_PRINTENV, args, { env });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.deepEqual(ours.stdout, gnu.stdout, `stdout mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(args)}`);
  }
});

test("printenv exits 2 on invalid option like GNU printenv", () => {
  const ours = runBin(example.binPath, ["-Q"]);
  const gnu = runBin(GNU_PRINTENV, ["-Q"]);
  assert.equal(ours.status, gnu.status);
  assert.equal(ours.status, 2);
  assert.equal(ours.stdoutText, "");
  assert.ok(ours.stderrText.length > 0);
  assert.ok(gnu.stderrText.length > 0);
});
