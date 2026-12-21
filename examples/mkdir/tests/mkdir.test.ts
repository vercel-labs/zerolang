import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { parseHexInput } from "../../../src/verify/parse-hex.ts";
import { ELF_HEADER_BYTES, gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_MKDIR = gnuBin("mkdir");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "mkdir.hex"), "mkdir");
});

after(() => {
  example.cleanup();
});

test("mkdir verifies as 1127-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 1127);
  assert.equal(example.codeBytes, 951);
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

test("mkdir never uses pathname SYS_chmod (90) or SYS_mkdir (83) and applies -m safely via dirfd", () => {
  // Verify the code contains no `mov eax, 90` (SYS_chmod) or `mov eax, 83` (pathname SYS_mkdir)
  // and instead uses SYS_openat (257) + SYS_mkdirat (258) + SYS_fchmod (91) on a pinned parent fd.
  const parsed = parseHexInput(readFileSync(join(dirname(DIR), "src", "x86_64", "mkdir.hex"), "utf8"));
  assert.equal(parsed.ok, true);
  const code = Buffer.from(parsed.bytes.slice(ELF_HEADER_BYTES));
  assert.equal(
    code.indexOf(Buffer.from([0xb8, 0x5a, 0x00, 0x00, 0x00])),
    -1,
    "mkdir must not invoke pathname SYS_chmod (90)",
  );
  assert.equal(
    code.indexOf(Buffer.from([0xb8, 0x53, 0x00, 0x00, 0x00])),
    -1,
    "mkdir must not invoke pathname SYS_mkdir (83)",
  );
  assert.ok(
    code.indexOf(Buffer.from([0xb8, 0x02, 0x01, 0x00, 0x00])) >= 0,
    "mkdir must invoke SYS_mkdirat (258)",
  );
  assert.ok(
    code.indexOf(Buffer.from([0xb8, 0x5b, 0x00, 0x00, 0x00])) >= 0,
    "mkdir must invoke SYS_fchmod (91)",
  );

  const d1 = mkdtempSync(join(tmpdir(), "mkdir-mode-ours-"));
  const d2 = mkdtempSync(join(tmpdir(), "mkdir-mode-gnu-"));
  try {
    // -m 000 (atomic creation with mode 0000, matching GNU mkdir)
    let r1 = runBin(example.binPath, ["-m", "000", join(d1, "zero")]);
    let r2 = runBin(GNU_MKDIR, ["-m", "000", join(d2, "zero")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(statSync(join(d1, "zero")).mode & 0o7777, statSync(join(d2, "zero")).mode & 0o7777);
    assert.equal(statSync(join(d1, "zero")).mode & 0o7777, 0o000);
    chmodSync(join(d1, "zero"), 0o700);
    chmodSync(join(d2, "zero"), 0o700);

    // -m 1700 (sticky bit applied via O_DIRECTORY|O_NOFOLLOW + fchmod, never pathname chmod)
    r1 = runBin(example.binPath, ["-m", "1700", join(d1, "sticky")]);
    r2 = runBin(GNU_MKDIR, ["-m", "1700", join(d2, "sticky")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(statSync(join(d1, "sticky")).mode & 0o7777, statSync(join(d2, "sticky")).mode & 0o7777);
    assert.equal(statSync(join(d1, "sticky")).mode & 0o7777, 0o1700);

    // -p -m 700: parents keep process umask, leaf gets exact 0700
    r1 = runBin(example.binPath, ["-p", "-m", "700", join(d1, "par/leaf")]);
    r2 = runBin(GNU_MKDIR, ["-p", "-m", "700", join(d2, "par/leaf")]);
    assert.equal(r1.status, r2.status);
    assert.equal(r1.status, 0);
    assert.equal(statSync(join(d1, "par")).mode & 0o777, statSync(join(d2, "par")).mode & 0o777);
    assert.equal(statSync(join(d1, "par/leaf")).mode & 0o777, statSync(join(d2, "par/leaf")).mode & 0o777);
    assert.equal(statSync(join(d1, "par/leaf")).mode & 0o777, 0o700);
  } finally {
    rmSync(d1, { recursive: true, force: true });
    rmSync(d2, { recursive: true, force: true });
  }
});

test("mkdir -m 2000 and -m 4000 set the special bits instead of leaving a 0000 directory", () => {
  const d = mkdtempSync(join(tmpdir(), "mkdir-special-"));
  try {
    // SYS_mkdir drops S_ISGID and S_ISUID from the mode, so the directory is created with
    // owner rwx added and then narrowed to the requested mode with SYS_fchmod. A mode without
    // owner access (2000) would otherwise fail to reopen and stay at 0000.
    let r = runBin(example.binPath, ["-m", "2000", join(d, "setgid")]);
    assert.equal(r.status, 0, r.stderrText);
    assert.equal(r.stderrText, "");
    assert.ok(statSync(join(d, "setgid")).isDirectory());
    assert.equal(statSync(join(d, "setgid")).mode & 0o7777, 0o2000);

    r = runBin(example.binPath, ["-m", "4000", join(d, "setuid")]);
    assert.equal(r.status, 0, r.stderrText);
    assert.equal(statSync(join(d, "setuid")).mode & 0o7777, 0o4000);

    // A mode with owner rwx keeps its exact bits, and every operand of one run gets that mode.
    r = runBin(example.binPath, ["-m", "2750", join(d, "setgid-rwx"), join(d, "second")]);
    assert.equal(r.status, 0, r.stderrText);
    assert.equal(statSync(join(d, "setgid-rwx")).mode & 0o7777, 0o2750);
    assert.equal(statSync(join(d, "second")).mode & 0o7777, 0o2750);

    // Nested -p -m with special bits and execute-only (0111) ancestor directory via O_PATH dirfd.
    r = runBin(example.binPath, ["-p", "-m", "2750", join(d, "nest/sub/leaf/")]);
    assert.equal(r.status, 0, r.stderrText);
    assert.equal(statSync(join(d, "nest/sub/leaf")).mode & 0o7777, 0o2750);

    const xonly = join(d, "xonly");
    const xonlyParent = join(xonly, "parent");
    r = runBin(example.binPath, ["-p", "-m", "755", xonlyParent]);
    assert.equal(r.status, 0, r.stderrText);
    chmodSync(xonly, 0o111);
    r = runBin(example.binPath, ["-m", "2750", join(xonlyParent, "child")]);
    assert.equal(r.status, 0, r.stderrText);
    assert.equal(statSync(join(xonlyParent, "child")).mode & 0o7777, 0o2750);
    chmodSync(xonly, 0o700);
  } finally {
    if (existsSync(join(d, "xonly"))) {
      chmodSync(join(d, "xonly"), 0o700);
    }
    for (const name of ["setgid", "setuid", "setgid-rwx", "second"]) {
      if (existsSync(join(d, name))) {
        chmodSync(join(d, name), 0o700);
      }
    }
    rmSync(d, { recursive: true, force: true });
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
