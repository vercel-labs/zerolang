import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_UNIQ = gnuBin("uniq");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "uniq.hex"), "uniq");
});

after(() => {
  example.cleanup();
});

test("uniq verifies as 1062-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1062);
  assert.equal(example.codeBytes, 886);
});

test("uniq default, -c, -d, -u, -i, and edge cases match GNU uniq byte-for-byte", () => {
  const sample = "a\na\nb\nc\nc\nc\na\n";
  const cases: { args: string[]; input: string }[] = [
    { args: [], input: "" },
    { args: [], input: "single\n" },
    { args: [], input: sample },
    { args: ["-c"], input: sample },
    { args: ["-d"], input: sample },
    { args: ["-u"], input: sample },
    { args: ["-cd"], input: sample },
    { args: ["-cu"], input: sample },
    { args: ["-du"], input: sample },
    { args: ["-i"], input: "Foo\nfoo\nFOO\nbar\nBAR\n" },
    { args: ["-ic"], input: "Foo\nfoo\nbar\n" },
    { args: [], input: "a\na\nb" },
    { args: [], input: "\n\n\nx\n\n" },
  ];
  for (const c of cases) {
    const ours = runBin(example.binPath, c.args, { input: c.input });
    const gnu = runBin(GNU_UNIQ, c.args, { input: c.input });
    assert.equal(ours.status, gnu.status, `exit mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stdoutText, gnu.stdoutText, `stdout mismatch for ${JSON.stringify(c.args)}`);
    assert.equal(ours.stderrText, gnu.stderrText, `stderr mismatch for ${JSON.stringify(c.args)}`);
  }
});

test("uniq supports INPUT and OUTPUT file operands like GNU uniq", () => {
  const dir = mkdtempSync(join(tmpdir(), "uniq-test-"));
  try {
    const inp = join(dir, "in");
    const out1 = join(dir, "out1");
    const out2 = join(dir, "out2");
    writeFileSync(inp, "x\nx\ny\nz\nz\n");
    const r1 = runBin(example.binPath, ["-c", inp, out1]);
    const r2 = runBin(GNU_UNIQ, ["-c", inp, out2]);
    assert.equal(r1.status, r2.status);
    assert.equal(readFileSync(out1, "utf8"), readFileSync(out2, "utf8"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("uniq rejects bad options, missing input, and >2 operands like GNU uniq", () => {
  for (const args of [["-Q"], ["/no/such/file"], ["a", "b", "c"]]) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_UNIQ, args);
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.status, 1);
    assert.ok(ours.stderrText.length > 0);
    assert.ok(gnu.stderrText.length > 0);
  }
});
