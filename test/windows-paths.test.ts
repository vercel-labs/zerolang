/**
 * Windows path handling, checked where a POSIX host can check it: the helpers that turn
 * a module URL into a path and a `file:///C:/...` path into `C:/...`.
 *
 * A Windows host is the only place the drive-letter case shows up in a real run, so the
 * helpers take the platform as an argument and both branches are covered here.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { pathToFileURL } from "node:url";

import { stripDriveLetterSlash } from "../src/host/guest-exec.ts";
import { ROOT, rootFromModuleUrl } from "./harness.ts";

test("the repository root is a path, not a URL pathname", () => {
  assert.equal(ROOT.endsWith(sep), true, ROOT);
  assert.equal(ROOT.includes("%"), false, "a pathname keeps percent-escapes; a path does not: " + ROOT);
});

test("a module URL whose directory holds a space decodes to that directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang path "));
  try {
    const moduleUrl = pathToFileURL(join(dir, "test", "harness.ts"));
    assert.equal(rootFromModuleUrl(moduleUrl), dir + sep);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a file URL keeps its percent-escapes until it is turned into a path", () => {
  // The source path has to exist in the URL's own form on the host: a literal POSIX path
  // becomes a drive-qualified path on Windows, so the expected value is built from
  // `tmpdir()` instead.
  const dir = join(tmpdir(), "zerolang path");
  const url = pathToFileURL(join(dir, "test", "harness.ts"));
  assert.equal(url.pathname.includes("%20"), true, "a pathname percent-escapes a space");
  assert.equal(rootFromModuleUrl(url), dir + sep);
});

test("a Windows file URL path loses the slash before the drive letter", () => {
  assert.equal(stripDriveLetterSlash("/C:/zerolang/dist", true), "C:/zerolang/dist");
  assert.equal(stripDriveLetterSlash("/c:/zerolang/dist", true), "c:/zerolang/dist");
});

test("a path with no drive letter is left alone", () => {
  assert.equal(stripDriveLetterSlash("/usr/local/zerolang", true), "/usr/local/zerolang");
  assert.equal(stripDriveLetterSlash("/zerolang/dist", true), "/zerolang/dist");
  assert.equal(stripDriveLetterSlash("/C", true), "/C");
  assert.equal(stripDriveLetterSlash("/1:/zerolang", true), "/1:/zerolang");
  assert.equal(stripDriveLetterSlash("C:/zerolang/dist", true), "C:/zerolang/dist");
});

test("a POSIX path that starts like a drive letter keeps its slash", () => {
  assert.equal(stripDriveLetterSlash("/C:/zerolang/dist", false), "/C:/zerolang/dist");
});
