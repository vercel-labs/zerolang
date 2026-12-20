import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_SLEEP = gnuBin("sleep");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "sleep.hex"), "sleep");
});

after(() => {
  example.cleanup();
});

test("sleep verifies as 580-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 580);
  assert.equal(example.codeBytes, 404);
});

test("sleep valid zero/fractional/suffixed/multi-arg cases match GNU sleep", () => {
  const cases: string[][] = [
    ["0"],
    ["0s"],
    ["0m"],
    ["0h"],
    ["0d"],
    ["0.0"],
    [".0"],
    ["0.01"],
    ["0.01s", "0.01s"],
    ["--"],
    ["--", "0.005"],
  ];
  for (const args of cases) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_SLEEP, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(args)}`);
  }
});

test("sleep actually delays for fractional durations", () => {
  const t0 = performance.now();
  const res = runBin(example.binPath, ["0.06"]);
  const dt = performance.now() - t0;
  assert.equal(res.status, 0);
  assert.ok(dt >= 45, `expected >= 45ms delay, got ${dt.toFixed(1)}ms`);
});

test("sleep invalid/missing args match GNU sleep exit code 1 and non-empty stderr", () => {
  const badCases: string[][] = [
    [],
    [""],
    ["."],
    ["abc"],
    ["-1"],
    ["1x"],
    ["1ss"],
    ["0.01", "bogus"],
  ];
  for (const args of badCases) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_SLEEP, args);
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.status, 1);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0, `expected stderr for ${JSON.stringify(args)}`);
    assert.ok(gnu.stderrText.length > 0);
  }
});
