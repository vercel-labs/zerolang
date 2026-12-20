import assert from "node:assert/strict";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_LN = gnuBin("ln");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "ln.hex"), "ln");
});

after(() => {
  example.cleanup();
});

test("ln verifies as 944-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 944);
  assert.equal(example.codeBytes, 768);
});

test("ln hard link, -s symlink, -f force, -sfn, and dir target match GNU ln", () => {
  const d1 = mkdtempSync(join(tmpdir(), "ln-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "ln-gnu-"));
  try {
    writeFileSync(join(d1, "orig"), "hello");
    writeFileSync(join(d2, "orig"), "hello");

    // Hard link
    let r1 = runBin(example.binPath, [join(d1, "orig"), join(d1, "hard")]);
    let r2 = runBin(GNU_LN, [join(d2, "orig"), join(d2, "hard")]);
    assert.equal(r1.status, r2.status);
    assert.equal(statSync(join(d1, "orig")).ino, statSync(join(d1, "hard")).ino);
    assert.equal(readFileSync(join(d1, "hard"), "utf8"), "hello");

    // Existing dest without -f -> exit 1
    r1 = runBin(example.binPath, [join(d1, "orig"), join(d1, "hard")]);
    r2 = runBin(GNU_LN, [join(d2, "orig"), join(d2, "hard")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);

    // Symlink (-s) and force overwrite (-sf)
    r1 = runBin(example.binPath, ["-s", "orig", join(d1, "sym")]);
    r2 = runBin(GNU_LN, ["-s", "orig", join(d2, "sym")]);
    assert.equal(r1.status, r2.status);
    assert.equal(readlinkSync(join(d1, "sym")), readlinkSync(join(d2, "sym")));

    r1 = runBin(example.binPath, ["-sf", "new-target", join(d1, "sym")]);
    r2 = runBin(GNU_LN, ["-sf", "new-target", join(d2, "sym")]);
    assert.equal(r1.status, r2.status);
    assert.equal(readlinkSync(join(d1, "sym")), readlinkSync(join(d2, "sym")));

    // Multi-target into existing directory
    mkdirSync(join(d1, "sub"));
    mkdirSync(join(d2, "sub"));
    writeFileSync(join(d1, "f2"), "two");
    writeFileSync(join(d2, "f2"), "two");
    r1 = runBin(example.binPath, [join(d1, "orig"), join(d1, "f2"), join(d1, "sub")]);
    r2 = runBin(GNU_LN, [join(d2, "orig"), join(d2, "f2"), join(d2, "sub")]);
    assert.equal(r1.status, r2.status);
    assert.equal(readFileSync(join(d1, "sub/orig"), "utf8"), "hello");
    assert.equal(readFileSync(join(d1, "sub/f2"), "utf8"), "two");

    // -sfn replaces symlink-to-directory itself instead of linking inside it
    r1 = runBin(example.binPath, ["-s", join(d1, "sub"), join(d1, "dlink")]);
    r2 = runBin(GNU_LN, ["-s", join(d2, "sub"), join(d2, "dlink")]);
    assert.equal(r1.status, 0);
    r1 = runBin(example.binPath, ["-sfn", "other", join(d1, "dlink")]);
    r2 = runBin(GNU_LN, ["-sfn", "other", join(d2, "dlink")]);
    assert.equal(r1.status, r2.status);
    assert.ok(lstatSync(join(d1, "dlink")).isSymbolicLink());
    assert.equal(readlinkSync(join(d1, "dlink")), readlinkSync(join(d2, "dlink")));
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test("ln -f/-sf refuses same-file overwrite without unlinking the source", () => {
  const d1 = mkdtempSync(join(tmpdir(), "ln-same-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "ln-same-gnu-"));
  try {
    writeFileSync(join(d1, "f"), "precious");
    writeFileSync(join(d2, "f"), "precious");

    // ln -f file file (single hard link)
    let r1 = runBin(example.binPath, ["-f", join(d1, "f"), join(d1, "f")]);
    let r2 = runBin(GNU_LN, ["-f", join(d2, "f"), join(d2, "f")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);
    assert.equal(readFileSync(join(d1, "f"), "utf8"), "precious");
    assert.equal(readFileSync(join(d2, "f"), "utf8"), "precious");

    // ln -f ./f f (different path spellings to same single-link inode)
    r1 = runBin(example.binPath, ["-f", "./f", "f"], { cwd: d1 });
    r2 = runBin(GNU_LN, ["-f", "./f", "f"], { cwd: d2 });
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.equal(readFileSync(join(d1, "f"), "utf8"), "precious");

    // ln -sf file file
    r1 = runBin(example.binPath, ["-sf", join(d1, "f"), join(d1, "f")]);
    r2 = runBin(GNU_LN, ["-sf", join(d2, "f"), join(d2, "f")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 1);
    assert.equal(readFileSync(join(d1, "f"), "utf8"), "precious");

    // Distinct hard link (st_nlink == 2): ln -f f h succeeds like GNU ln
    runBin(example.binPath, [join(d1, "f"), join(d1, "h")]);
    runBin(GNU_LN, [join(d2, "f"), join(d2, "h")]);
    r1 = runBin(example.binPath, ["-f", join(d1, "f"), join(d1, "h")]);
    r2 = runBin(GNU_LN, ["-f", join(d2, "f"), join(d2, "h")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(readFileSync(join(d1, "f"), "utf8"), "precious");
    assert.equal(readFileSync(join(d1, "h"), "utf8"), "precious");
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test("ln rejects missing operands, bad flags, and non-dir multi-target like GNU ln", () => {
  for (const args of [[], ["--"], ["-Q", "a", "b"], ["a", "b", "/no/such/dir"]]) {
    const r1 = runBin(example.binPath, args);
    const r2 = runBin(GNU_LN, args);
    assert.equal(r1.status, r2.status, `exit mismatch for ${JSON.stringify(args)}`);
    assert.equal(r1.status, 1);
    assert.ok(r1.stderrText.length > 0);
  }
});
