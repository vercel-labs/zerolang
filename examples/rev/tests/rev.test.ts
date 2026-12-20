import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const SYS_REV = gnuBin("rev");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "rev.hex"), "rev");
});

after(() => {
  example.cleanup();
});

test("rev verifies as 741-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 741);
  assert.equal(example.codeBytes, 565);
});

test("rev reverses lines and preserves edge cases matching system rev", () => {
  const cases: string[] = [
    "",
    "\n",
    "a\n",
    "abc\n",
    "hello world\n12345\n\nracecar\n",
    "no-trailing-nl",
    "first\nsecond",
  ];
  for (const input of cases) {
    const ours = runBin(example.binPath, [], { input });
    const ref = runBin(SYS_REV, [], { input });
    assert.equal(ours.status, ref.status);
    assert.equal(ours.stdoutText, ref.stdoutText);
    assert.equal(ours.stderrText, ref.stderrText);
  }
});

test("rev supports multiple files and error reporting like system rev", () => {
  const dir = mkdtempSync(join(tmpdir(), "rev-test-"));
  try {
    const f1 = join(dir, "f1");
    const f2 = join(dir, "f2");
    writeFileSync(f1, "ab\ncd\n");
    writeFileSync(f2, "xyz");
    const ours = runBin(example.binPath, [f1, f2]);
    const ref = runBin(SYS_REV, [f1, f2]);
    assert.equal(ours.status, ref.status);
    assert.equal(ours.stdoutText, ref.stdoutText);

    const e1 = runBin(example.binPath, ["/no/such/file", f1]);
    const e2 = runBin(SYS_REV, ["/no/such/file", f1]);
    assert.equal(e1.status, e2.status);
    assert.equal(e1.status, 1);
    assert.equal(e1.stdoutText, e2.stdoutText);
    assert.ok(e1.stderrText.length > 0);

    const b1 = runBin(example.binPath, ["-Q"]);
    const b2 = runBin(SYS_REV, ["-Q"]);
    assert.equal(b1.status, b2.status);
    assert.equal(b1.status, 1);
    assert.ok(b1.stderrText.length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
