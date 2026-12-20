import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_TAC = gnuBin("tac");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "tac.hex"), "tac");
});

after(() => {
  example.cleanup();
});

test("tac verifies as 902-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 902);
  assert.equal(example.codeBytes, 726);
});

test("tac normal, no-trailing-newline, -s, -b, and empty cases match GNU tac", () => {
  const cases: { args: string[]; input: string | Buffer }[] = [
    { args: [], input: "" },
    { args: [], input: "\n" },
    { args: [], input: "one\n" },
    { args: [], input: "a\nb\nc\n" },
    { args: [], input: "a\nb" },
    { args: [], input: "a\n\nb\n\n" },
    { args: ["-s", ":"], input: "a:b:c:" },
    { args: ["-s", "--"], input: "one--two--three--" },
    { args: ["-b"], input: "\na\nb\nc" },
    { args: ["-b"], input: "a\nb\nc\n" },
    { args: ["-b", "-s", ":"], input: ":1:2:3" },
    { args: ["-s", ""], input: Buffer.from("a\0b\0c\0") },
  ];
  for (const c of cases) {
    const ours = runBin(example.binPath, c.args, { input: c.input });
    const gnu = runBin(GNU_TAC, c.args, { input: c.input });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(c.args)}`);
    assert.deepEqual(ours.stdout, gnu.stdout, `stdout mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(c.args)}`);
  }
});

test("tac reverses multiple files independently and handles errors like GNU tac", () => {
  const dir = mkdtempSync(join(tmpdir(), "tac-test-"));
  try {
    const f1 = join(dir, "f1");
    const f2 = join(dir, "f2");
    writeFileSync(f1, "1\n2\n");
    writeFileSync(f2, "a\nb\n");
    const ours = runBin(example.binPath, [f1, f2]);
    const gnu = runBin(GNU_TAC, [f1, f2]);
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.stdoutText, gnu.stdoutText);

    const e1 = runBin(example.binPath, ["/no/such/file", f2]);
    const e2 = runBin(GNU_TAC, ["/no/such/file", f2]);
    assert.equal(e1.status, e2.status);
    assert.equal(e1.status, 1);
    assert.equal(e1.stdoutText, e2.stdoutText);
    assert.ok(e1.stderrText.length > 0);

    const b1 = runBin(example.binPath, ["-Q"]);
    const b2 = runBin(GNU_TAC, ["-Q"]);
    assert.equal(b1.status, b2.status);
    assert.equal(b1.status, 1);
    assert.ok(b1.stderrText.length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
