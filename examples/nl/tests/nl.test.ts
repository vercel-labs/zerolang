import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_NL = gnuBin("nl");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "nl.hex"), "nl");
});

after(() => {
  example.cleanup();
});

test("nl verifies as 1453-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1453);
  assert.equal(example.codeBytes, 1277);
});

test("nl options and edge cases match GNU nl byte-for-byte", () => {
  const sample = "alpha\n\nbeta\ngamma\n";
  const cases: { args: string[]; input: string }[] = [
    { args: [], input: "" },
    { args: [], input: sample },
    { args: ["-b", "a"], input: sample },
    { args: ["-b", "n"], input: sample },
    { args: ["-bt"], input: sample },
    { args: ["-s", ": ", "-w", "3"], input: sample },
    { args: ["-w", "3", "-s", "::", "-b", "n"], input: "a\n\nb\n" },
    { args: ["-v", "10", "-i", "5"], input: "a\nb\nc\n" },
    { args: ["-v", "-2", "-i", "2"], input: "a\nb\nc\n" },
    { args: ["-n", "ln", "-w", "4"], input: "a\nb\n" },
    { args: ["-n", "rz", "-w", "4"], input: "a\nb\n" },
    { args: ["-n", "rz", "-w", "4", "-v", "-1"], input: "a\nb\n" },
    { args: [], input: "one\ntwo" },
  ];
  for (const c of cases) {
    const ours = runBin(example.binPath, c.args, { input: c.input });
    const gnu = runBin(GNU_NL, c.args, { input: c.input });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(c.args)}`);
  }
});

test("nl reads multiple files and handles errors like GNU nl", () => {
  const dir = mkdtempSync(join(tmpdir(), "nl-test-"));
  try {
    const f1 = join(dir, "f1");
    const f2 = join(dir, "f2");
    writeFileSync(f1, "a\nb\n");
    writeFileSync(f2, "c\n");
    const ours = runBin(example.binPath, [f1, f2]);
    const gnu = runBin(GNU_NL, [f1, f2]);
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.stdoutText, gnu.stdoutText);

    for (const bad of [["-Q"], ["-b", "x"], ["-w", "0"], ["-n", "xx"], ["/no/such/file"]]) {
      const r1 = runBin(example.binPath, bad);
      const r2 = runBin(GNU_NL, bad);
      assert.equal(r1.status, r2.status, `exit mismatch for ${JSON.stringify(bad)}`);
      assert.equal(r1.status, 1);
      assert.ok(r1.stderrText.length > 0);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
