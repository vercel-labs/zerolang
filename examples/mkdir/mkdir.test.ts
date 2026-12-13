import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_MKDIR = gnuBin("mkdir");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(DIR, "mkdir.hex"), "mkdir");
});

after(() => {
  example.cleanup();
});

test("mkdir verifies as 811-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 811);
  assert.equal(example.codeBytes, 635);
});

test("mkdir single, multiple, -p, -m, and edge cases match GNU mkdir", () => {
  const d1 = mkdtempSync(join(tmpdir(), "mkdir-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "mkdir-gnu-"));
  try {
    // Single & multiple dirs
    let r1 = runBin(example.binPath, [join(d1, "a"), join(d1, "b")]);
    let r2 = runBin(GNU_MKDIR, [join(d2, "a"), join(d2, "b")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.ok(statSync(join(d1, "a")).isDirectory());
    assert.ok(statSync(join(d1, "b")).isDirectory());

    // Duplicate without -p -> exit 1 + stderr
    r1 = runBin(example.binPath, [join(d1, "a")]);
    r2 = runBin(GNU_MKDIR, [join(d2, "a")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);

    // -p nested + idempotent
    r1 = runBin(example.binPath, ["-p", join(d1, "x/y/z")]);
    r2 = runBin(GNU_MKDIR, ["-p", join(d2, "x/y/z")]);
    assert.equal(r1.status, r2.status);
    assert.ok(statSync(join(d1, "x/y/z")).isDirectory());
    r1 = runBin(example.binPath, ["-p", join(d1, "x/y/z")]);
    r2 = runBin(GNU_MKDIR, ["-p", join(d2, "x/y/z")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);

    // -p on existing regular file -> exit 1!
    writeFileSync(join(d1, "reg"), "hi");
    writeFileSync(join(d2, "reg"), "hi");
    r1 = runBin(example.binPath, ["-p", join(d1, "reg")]);
    r2 = runBin(GNU_MKDIR, ["-p", join(d2, "reg")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);

    // -m octal mode
    r1 = runBin(example.binPath, ["-m", "700", join(d1, "priv")]);
    r2 = runBin(GNU_MKDIR, ["-m", "700", join(d2, "priv")]);
    assert.equal(r1.status, r2.status);
    assert.equal(statSync(join(d1, "priv")).mode & 0o777, statSync(join(d2, "priv")).mode & 0o777);
    assert.equal(statSync(join(d1, "priv")).mode & 0o777, 0o700);

    // Continues on error for remaining operands
    r1 = runBin(example.binPath, [join(d1, "no/parent"), join(d1, "after")]);
    r2 = runBin(GNU_MKDIR, [join(d2, "no/parent"), join(d2, "after")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(existsSync(join(d1, "after")));
    assert.ok(existsSync(join(d2, "after")));
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test("mkdir rejects missing operands and invalid flags like GNU mkdir", () => {
  for (const args of [[], ["--"], ["-Q", "x"], ["-m", "999", "x"]]) {
    const r1 = runBin(example.binPath, args);
    const r2 = runBin(GNU_MKDIR, args);
    assert.equal(r1.status, r2.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);
  }
});
