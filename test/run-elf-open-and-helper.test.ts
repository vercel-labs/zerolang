import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  guestReleaseAssetName,
  helperCandidates,
  resolveHelper,
} from "../src/host/guest-exec.ts";
import {
  RUN_ELF_DEFAULT_CEILING_ARM64,
  RUN_ELF_DEFAULT_CEILING_X64,
} from "../src/verify/syscall-catalog.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

test("elf-static syscall ceiling includes open(2) on x86-64 with seccomp guard parity and excludes it on AArch64", () => {
  assert.equal(RUN_ELF_DEFAULT_CEILING_X64.includes("open"), true);
  assert.equal(RUN_ELF_DEFAULT_CEILING_X64.includes("openat"), true);
  assert.equal(RUN_ELF_DEFAULT_CEILING_ARM64.includes("open"), false);
  assert.equal(RUN_ELF_DEFAULT_CEILING_ARM64.includes("openat"), true);

  // Confirm native/guest-exec.c + native/guest-seccomp-guards.h guard SYS_open with open_reject_mask.
  const cSrc = readFileSync(join(ROOT, "native", "guest-exec.c"), "utf8");
  const guardSrc = readFileSync(join(ROOT, "native", "guest-seccomp-guards.h"), "utf8");
  assert.ok(cSrc.includes('#ifdef SYS_open\n    "open",\n#endif'), "ELF_SYSCALLS must include guarded open");
  assert.ok(guardSrc.includes("if (nr == SYS_open) {\n        guard_open = 1;"), "SYS_open must use open_reject_mask guard");
});

test("helperCandidates resolves platform release-asset guest-exec beside zero and refuses symlinks", () => {
  assert.equal(guestReleaseAssetName("linux", "x64"), "guest-exec-linux-x64");
  assert.equal(guestReleaseAssetName("linux", "arm64"), "guest-exec-linux-arm64");
  assert.equal(guestReleaseAssetName("darwin", "arm64"), "");

  const dir = mkdtempSync(join(tmpdir(), "zerolang-helper-cand-"));
  try {
    const fakeZero = join(dir, "zero-linux-x64");
    const releaseHelper = join(dir, "guest-exec-linux-x64");
    writeFileSync(fakeZero, "zero");
    writeFileSync(releaseHelper, "helper");

    const cands = helperCandidates(fakeZero, "linux", "x64");
    assert.equal(cands[0], join(dir, "guest-exec"));
    assert.equal(cands[1], releaseHelper);
    assert.equal(resolveHelper(cands), releaseHelper);

    // Negative control: symlink named `guest-exec` must not be followed (`resolveHelper` skips it).
    const outside = join(dir, "outside-target");
    writeFileSync(outside, "evil");
    symlinkSync(outside, join(dir, "guest-exec"));
    assert.equal(resolveHelper([join(dir, "guest-exec")]), "");
    assert.equal(resolveHelper(cands), releaseHelper);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("install.sh source build installs guest-exec beside zero on Linux", () => {
  const sh = readFileSync(join(ROOT, "docs", "public", "install.sh"), "utf8");
  assert.ok(sh.includes('install -m 755 dist/guest-exec "$bin/guest-exec"'));
});
