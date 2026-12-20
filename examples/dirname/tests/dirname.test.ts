import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_DIRNAME = gnuBin("dirname");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "dirname.hex"), "dirname");
});

after(() => {
  example.cleanup();
});

test("dirname verifies as 586-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 586);
  assert.equal(example.codeBytes, 410);
});

test("dirname POSIX normal and edge cases match GNU dirname byte-for-byte", () => {
  const cases: string[][] = [
    ["/"],
    ["//"],
    ["///"],
    ["/a"],
    ["/a/"],
    ["/a/b"],
    ["/a/b/"],
    ["/a///b///"],
    ["a/b"],
    ["a/b/c"],
    ["a"],
    ["a/"],
    [""],
    ["."],
    [".."],
    ["-"],
    ["/usr/bin/env", "foo/bar", "baz", "/"],
    ["-z", "/a/b", "c/d"],
    ["--", "-x/y"],
  ];
  for (const args of cases) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_DIRNAME, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.deepEqual(ours.stdout, gnu.stdout, `stdout mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(args)}`);
  }
});

test("dirname rejects missing operands and invalid flags like GNU dirname", () => {
  for (const args of [[], ["--"], ["-Q", "/a/b"]]) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_DIRNAME, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.status, 1);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0);
  }
});
