import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_RM = gnuBin("rm");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "rm.hex"), "rm");
});

after(() => {
  example.cleanup();
});

test("rm verifies as 878-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 878);
  assert.equal(example.codeBytes, 702);
});

test("rm files, -f, -d, -rf, and symlink safety match GNU rm", () => {
  const d1 = mkdtempSync(join(tmpdir(), "rm-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "rm-gnu-"));
  try {
    // Remove regular files
    writeFileSync(join(d1, "a"), "1");
    writeFileSync(join(d2, "a"), "1");
    let r1 = runBin(example.binPath, [join(d1, "a")]);
    let r2 = runBin(GNU_RM, [join(d2, "a")]);
    assert.equal(r1.status, r2.status);
    assert.equal(existsSync(join(d1, "a")), false);
    assert.equal(existsSync(join(d2, "a")), false);

    // Missing file without -f -> exit 1; with -f -> exit 0
    r1 = runBin(example.binPath, [join(d1, "missing")]);
    r2 = runBin(GNU_RM, [join(d2, "missing")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);

    r1 = runBin(example.binPath, ["-f", join(d1, "missing")]);
    r2 = runBin(GNU_RM, ["-f", join(d2, "missing")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(r1.stderrText, "");

    // -f with no operands -> exit 0; no args without -f -> exit 1
    r1 = runBin(example.binPath, ["-f"]);
    r2 = runBin(GNU_RM, ["-f"]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);

    r1 = runBin(example.binPath, []);
    r2 = runBin(GNU_RM, []);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);

    // Empty dir: fails without -d/-r, succeeds with -d
    mkdirSync(join(d1, "empty"));
    mkdirSync(join(d2, "empty"));
    r1 = runBin(example.binPath, [join(d1, "empty")]);
    r2 = runBin(GNU_RM, [join(d2, "empty")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);

    r1 = runBin(example.binPath, ["-d", join(d1, "empty")]);
    r2 = runBin(GNU_RM, ["-d", join(d2, "empty")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(existsSync(join(d1, "empty")), false);

    // Recursive -rf with nested dirs + symlink to external target (must NOT delete target!)
    for (const root of [d1, d2]) {
      mkdirSync(join(root, "keep"));
      writeFileSync(join(root, "keep/precious"), "stay");
      mkdirSync(join(root, "tree/sub/deep"), { recursive: true });
      writeFileSync(join(root, "tree/f1"), "x");
      writeFileSync(join(root, "tree/sub/deep/f2"), "y");
      symlinkSync(join(root, "keep"), join(root, "tree/link_to_keep"));
    }
    r1 = runBin(example.binPath, ["-rf", join(d1, "tree")]);
    r2 = runBin(GNU_RM, ["-rf", join(d2, "tree")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(existsSync(join(d1, "tree")), false);
    assert.equal(existsSync(join(d1, "keep/precious")), true);
    assert.equal(existsSync(join(d2, "keep/precious")), true);
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test("rm -rf refuses operands ending in . or .. without deleting contents", () => {
  const d1 = mkdtempSync(join(tmpdir(), "rm-dot-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "rm-dot-gnu-"));
  try {
    for (const root of [d1, d2]) {
      mkdirSync(join(root, "sub"));
      writeFileSync(join(root, "sub/keep"), "intact");
    }

    for (const op of [".", "sub/.", "sub/..", "sub/./", "sub/../"]) {
      const r1 = runBin(example.binPath, ["-rf", op], { cwd: d1 });
      const r2 = runBin(GNU_RM, ["-rf", op], { cwd: d2 });
      assert.equal(r1.status, r2.status, `exit mismatch for ${op}`);
      assert.equal(r1.status, 1);
      assert.ok(r1.stderrText.length > 0);
      assert.equal(existsSync(join(d1, "sub/keep")), true, `sub/keep deleted by ${op}!`);
      assert.equal(existsSync(join(d2, "sub/keep")), true);
    }

    // Refusing sub/. still processes subsequent valid operands
    writeFileSync(join(d1, "other"), "bye");
    writeFileSync(join(d2, "other"), "bye");
    const r1 = runBin(example.binPath, ["-rf", "sub/.", "other"], { cwd: d1 });
    const r2 = runBin(GNU_RM, ["-rf", "sub/.", "other"], { cwd: d2 });
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.equal(existsSync(join(d1, "sub/keep")), true);
    assert.equal(existsSync(join(d1, "other")), false);
    assert.equal(existsSync(join(d2, "other")), false);
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});
