import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_CUT = gnuBin("cut");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "cut.hex"), "cut");
});

after(() => {
  example.cleanup();
});

test("cut verifies as 1507-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1507);
  assert.equal(example.codeBytes, 1331);
});

test("cut -f, -b, -c, -d, -s, ranges, and edge cases match GNU cut byte-for-byte", () => {
  const cases: { args: string[]; input: string }[] = [
    { args: ["-f1"], input: "a\tb\tc\n1\t2\t3\n" },
    { args: ["-f2,3"], input: "a\tb\tc\n1\t2\t3\n" },
    { args: ["-d:", "-f1,3"], input: "root:x:0:0:root\nubuntu:x:1000:1000\n" },
    { args: ["-d:", "-f3,1,1"], input: "a:b:c:d\n" },
    { args: ["-d:", "-f2-"], input: "a:b:c:d\n" },
    { args: ["-d:", "-f-2"], input: "a:b:c:d\n" },
    { args: ["-d:", "-f2-3"], input: "a:b:c:d\n" },
    { args: ["-d:", "-f5"], input: "a:b\n" },
    { args: ["-d:", "-f2"], input: "no-delim\na:b:c\n\n" },
    { args: ["-d:", "-s", "-f2"], input: "no-delim\na:b:c\n\n" },
    { args: ["-d:", "-f2"], input: "a:b:c" },
    { args: ["-b1,3-5"], input: "abcdefg\n123\n" },
    { args: ["-c2-"], input: "hello\nx\n\n" },
    { args: ["-c-3"], input: "abcdef\n" },
    { args: ["-b1"], input: "" },
    { args: ["-d", ",", "-f", "2,4"], input: "one,two,three,four,five\n" },
  ];
  for (const c of cases) {
    const ours = runBin(example.binPath, c.args, { input: c.input });
    const gnu = runBin(GNU_CUT, c.args, { input: c.input });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(c.args)}`);
  }
});

test("cut reads multiple files and handles missing files like GNU cut", () => {
  const dir = mkdtempSync(join(tmpdir(), "cut-test-"));
  try {
    const f1 = join(dir, "f1");
    const f2 = join(dir, "f2");
    writeFileSync(f1, "a:1\nb:2\n");
    writeFileSync(f2, "c:3\n");
    const ours = runBin(example.binPath, ["-d:", "-f2", f1, f2]);
    const gnu = runBin(GNU_CUT, ["-d:", "-f2", f1, f2]);
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.stdoutText, gnu.stdoutText);

    const e1 = runBin(example.binPath, ["-d:", "-f2", "/no/such/file", f2]);
    const e2 = runBin(GNU_CUT, ["-d:", "-f2", "/no/such/file", f2]);
    assert.equal(e1.status, e2.status);
    assert.equal(e1.status, 1);
    assert.equal(e1.stdoutText, e2.stdoutText);
    assert.ok(e1.stderrText.length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cut rejects invalid options and ranges like GNU cut", () => {
  const badCases: string[][] = [
    [],
    ["-f0"],
    ["-f3-1"],
    ["-f", ""],
    ["-f", "-"],
    ["-b1", "-f1"],
    ["-b1", "-d:"],
    ["-b1", "-s"],
    ["-d", "ab", "-f1"],
    ["-z"],
  ];
  for (const args of badCases) {
    const ours = runBin(example.binPath, args, { input: "a:b\n" });
    const gnu = runBin(GNU_CUT, args, { input: "a:b\n" });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(ours.status, 1);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0);
    assert.ok(gnu.stderrText.length > 0);
  }
});
