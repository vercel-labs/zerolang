import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_TR = gnuBin("tr");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "tr.hex"), "tr");
});

after(() => {
  example.cleanup();
});

test("tr verifies as 1200-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1200);
  assert.equal(example.codeBytes, 1024);
});

test("tr translate, delete, squeeze, complement, ranges, and escapes match GNU tr", () => {
  const cases: { args: string[]; input: string | Buffer }[] = [
    { args: ["a-z", "A-Z"], input: "Hello, World! 123\n" },
    { args: ["a-z", "x"], input: "abc XYZ 123\n" },
    { args: ["abc", "12"], input: "aabbccdd\n" },
    { args: ["", ""], input: "unchanged\n" },
    { args: ["-d", "aeiou"], input: "beautiful day\n" },
    { args: ["-d", "0-9"], input: "a1b2c3\n" },
    { args: ["-s", " "], input: "too    many   spaces\n" },
    { args: ["-s", "a-z", "A-Z"], input: "aaabbbccc\n" },
    { args: ["-ds", "0-9", " "], input: "a  123  b  45  c\n" },
    { args: ["-cd", "a-z\\n"], input: "Hello 123 World!\n" },
    { args: ["-cs", "a-zA-Z", "\\n"], input: "one, two; three!!! four" },
    { args: ["\\t\\n", " ,"], input: "a\tb\nc\n" },
    { args: ["\\000", "X"], input: Buffer.from([0x61, 0x00, 0x62, 0x00, 0x0a]) },
    { args: ["-", "_"], input: "a-b-c\n" },
    { args: ["--", "-a", "_A"], input: "-a-b-\n" },
    { args: ["a-z", "A-Z"], input: "" },
  ];
  for (const c of cases) {
    const ours = runBin(example.binPath, c.args, { input: c.input });
    const gnu = runBin(GNU_TR, c.args, { input: c.input });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(c.args)}`);
    assert.deepEqual(ours.stdout, gnu.stdout, `stdout mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(c.args)}`);
  }
});

test("tr invalid invocations match GNU tr exit code 1 and stderr", () => {
  const badCases: string[][] = [
    [],
    ["abc"],
    ["a", "b", "c"],
    ["-d"],
    ["-d", "a", "b"],
    ["-ds", "a"],
    ["z-a", "0-9"],
    ["abc", ""],
    ["-z", "a", "b"],
  ];
  for (const args of badCases) {
    const ours = runBin(example.binPath, args, { input: "abc\n" });
    const gnu = runBin(GNU_TR, args, { input: "abc\n" });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.status, 1);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0);
    assert.ok(gnu.stderrText.length > 0);
  }
});
