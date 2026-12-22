/**
 * Platform handling for building and refusing the Linux-only `guest-exec` helper.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { GUEST_CLANG_ARGS, planGuestBuild, runBuildGuest } from "../scripts/build-guest.ts";
import {
  buildGuest,
  helperLaunch,
  missingHelperReply,
  platformSupportsGuest,
} from "../src/host/guest-exec.ts";

const ROOT: string = fileURLToPath(new URL("..", import.meta.url));
const SCRIPT: string = join(ROOT, "scripts", "build-guest.ts");

test("planGuestBuild compiles guest-exec only on Linux", () => {
  const linux = planGuestBuild("linux");
  assert.equal(linux.action, "build");
  if (linux.action === "build") {
    assert.equal(linux.command, "clang");
    assert.deepEqual(linux.args, GUEST_CLANG_ARGS);
  }

  for (const platform of ["darwin", "win32", "freebsd"]) {
    const plan = planGuestBuild(platform);
    assert.equal(plan.action, "skip", `expected skip on ${platform}`);
    if (plan.action === "skip") {
      assert.equal(plan.note.includes("\n"), false, "skip note is one line");
      assert.match(plan.note, new RegExp(platform));
      assert.match(plan.note, /Linux/);
    }
  }
});

test("runBuildGuest skips building dist/guest-exec on non-Linux platforms", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-build-guest-"));
  try {
    const lines: string[] = [];
    const status: number = runBuildGuest("darwin", dir, (line: string) => {
      lines.push(line);
    });
    assert.equal(status, 0);
    assert.equal(lines.length, 1);
    assert.match(lines[0] as string, /skipping dist\/guest-exec on darwin/);
    assert.equal(existsSync(join(dir, "dist", "guest-exec")), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("scripts/build-guest.ts exits 0 with a one-line note when --platform != linux", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-build-guest-cli-"));
  try {
    for (const platform of ["darwin", "win32"]) {
      const res = spawnSync(process.execPath, [SCRIPT, "--platform", platform], {
        cwd: dir,
        encoding: "utf8",
      });
      assert.equal(res.error, undefined);
      assert.equal(res.status, 0, res.stderr);
      assert.equal(res.stderr, "");
      const outLines: string[] = res.stdout.trim().split("\n");
      assert.equal(outLines.length, 1, `expected one-line note on ${platform}`);
      assert.match(outLines[0] as string, new RegExp(`skipping dist/guest-exec on ${platform}`));
      assert.equal(existsSync(join(dir, "dist", "guest-exec")), false);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("non-Linux non-Windows hosts report a clear error when guest-exec is requested", () => {
  assert.equal(platformSupportsGuest("linux"), true);
  assert.equal(platformSupportsGuest("win32"), true);
  assert.equal(platformSupportsGuest("darwin"), false);
  assert.equal(platformSupportsGuest("freebsd"), false);

  const candidates: string[] = ["/opt/zero/guest-exec", "/repo/dist/guest-exec"];
  const macReply = missingHelperReply(candidates, "darwin");
  assert.equal(macReply.error, "guest-exec-missing");
  assert.equal(macReply.run.ok, false);
  assert.equal(macReply.run.outcome, "setup");
  assert.match(macReply.detail, /requires Linux/);
  assert.match(macReply.detail, /darwin/);
  assert.doesNotMatch(macReply.detail, /clang/, "must not instruct macOS users to compile native/guest-exec.c");

  const linuxReply = missingHelperReply(candidates, "linux");
  assert.equal(linuxReply.error, "guest-exec-missing");
  assert.match(linuxReply.detail, /guest-exec\.c/);

  const macBuild = buildGuest("darwin");
  assert.equal(macBuild.error, "guest-build");
  assert.match(macBuild.detail, /Linux/);
  assert.match(macBuild.detail, /darwin/);

  const macLaunch = helperLaunch("/usr/bin/guest-exec", ["--code", "/tmp/code.bin"], "/tmp", "darwin");
  assert.equal(macLaunch.command, "");
  assert.equal(macLaunch.refusal.error, "guest-exec-missing");
  assert.match(macLaunch.refusal.detail, /requires Linux/);
  assert.match(macLaunch.refusal.detail, /darwin/);
});
