import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_TOUCH = gnuBin("touch");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(DIR, "touch.hex"), "touch");
});

after(() => {
  example.cleanup();
});

test("touch verifies as 668-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 668);
  assert.equal(example.codeBytes, 492);
});

test("touch creates files, updates timestamps, supports -c/-a/-m, matching GNU touch", () => {
  const d1 = mkdtempSync(join(tmpdir(), "touch-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "touch-gnu-"));
  try {
    // Create new empty files without truncating existing ones
    writeFileSync(join(d1, "exist"), "keep");
    writeFileSync(join(d2, "exist"), "keep");
    let r1 = runBin(example.binPath, [join(d1, "new1"), join(d1, "exist")]);
    let r2 = runBin(GNU_TOUCH, [join(d2, "new1"), join(d2, "exist")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.ok(existsSync(join(d1, "new1")));
    assert.equal(readFileSync(join(d1, "exist"), "utf8"), "keep");

    // -c does not create nonexistent file and exits 0
    r1 = runBin(example.binPath, ["-c", join(d1, "nope")]);
    r2 = runBin(GNU_TOUCH, ["-c", join(d2, "nope")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(existsSync(join(d1, "nope")), false);
    assert.equal(existsSync(join(d2, "nope")), false);

    // -m updates mtime while leaving atime untouched; -a updates atime while leaving mtime untouched
    const oldSec = 1_500_000_000;
    utimesSync(join(d1, "exist"), oldSec, oldSec);
    r1 = runBin(example.binPath, ["-m", join(d1, "exist")]);
    assert.equal(r1.status, 0);
    const stM = statSync(join(d1, "exist"));
    assert.equal(Math.floor(stM.atimeMs / 1000), oldSec);
    assert.ok(stM.mtimeMs / 1000 > oldSec + 100_000);

    utimesSync(join(d1, "exist"), oldSec, oldSec);
    r1 = runBin(example.binPath, ["-a", join(d1, "exist")]);
    assert.equal(r1.status, 0);
    const stA = statSync(join(d1, "exist"));
    assert.equal(Math.floor(stA.mtimeMs / 1000), oldSec);
    assert.ok(stA.atimeMs / 1000 > oldSec + 100_000);

    // Missing parent dir -> exit 1 + stderr
    r1 = runBin(example.binPath, [join(d1, "no/such/file")]);
    r2 = runBin(GNU_TOUCH, [join(d2, "no/such/file")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test("touch rejects missing operands and invalid flags like GNU touch", () => {
  for (const args of [[], ["--"], ["-Q", "x"]]) {
    const r1 = runBin(example.binPath, args);
    const r2 = runBin(GNU_TOUCH, args);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);
  }
});
