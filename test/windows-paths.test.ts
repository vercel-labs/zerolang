/**
 * Windows path handling, checked where a POSIX host can check it: the helpers that turn
 * a module URL into a path and a `file:///C:/...` path into `C:/...`.
 *
 * A Windows host is the only place the drive-letter case shows up in a real run, so the
 * helpers take the platform as an argument and both branches are covered here.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { pathToFileURL } from "node:url";

import { stripDriveLetterSlash } from "../src/host/guest-exec.ts";
import { removeTempDir } from "../src/host/fs-util.ts";
import { resolvesOutside } from "../src/store/store.ts";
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

test("a resolved Windows path inside the project is inside it", () => {
  // `zero new` writes `tests\public.json`; the resolved parent is the project directory
  // plus `\tests`, which a check written with `/` did not recognize as inside.
  assert.equal(resolvesOutside("C:\\proj", "C:\\proj\\tests", "win32"), false);
  assert.equal(resolvesOutside("C:\\proj", "C:\\proj", "win32"), false);
  assert.equal(resolvesOutside("C:\\proj", "C:\\proj\\tests\\nested", "win32"), false);
  assert.equal(resolvesOutside("C:\\", "C:\\proj\\tests", "win32"), false);
  // A resolved path can carry either separator.
  assert.equal(resolvesOutside("C:\\proj", "C:/proj/tests", "win32"), false);
  assert.equal(resolvesOutside("C:/proj", "C:\\proj\\tests", "win32"), false);
  // Windows compares a path without regard to case.
  assert.equal(resolvesOutside("C:\\Proj", "c:\\proj\\tests", "win32"), false);
  assert.equal(resolvesOutside("c:\\proj", "C:\\PROJ\\Tests", "win32"), false);
});

test("a resolved Windows path outside the project is outside it", () => {
  assert.equal(resolvesOutside("C:\\proj", "C:\\proj2", "win32"), true);
  assert.equal(resolvesOutside("C:\\proj", "C:\\proj2\\tests", "win32"), true);
  assert.equal(resolvesOutside("C:\\proj", "C:\\proj-old\\tests", "win32"), true);
  assert.equal(resolvesOutside("C:\\proj", "D:\\proj\\tests", "win32"), true);
  assert.equal(resolvesOutside("C:\\proj", "C:\\", "win32"), true);
  assert.equal(resolvesOutside("C:\\", "D:\\proj", "win32"), true);
});

test("a resolved POSIX path is compared by component and case", () => {
  assert.equal(resolvesOutside("/tmp/proj", "/tmp/proj", "linux"), false);
  assert.equal(resolvesOutside("/tmp/proj", "/tmp/proj/tests", "linux"), false);
  assert.equal(resolvesOutside("/tmp/proj", "/tmp/proj2", "linux"), true);
  assert.equal(resolvesOutside("/tmp/proj", "/tmp/projx/tests", "linux"), true);
  assert.equal(resolvesOutside("/tmp/proj", "/tmp/Proj/tests", "linux"), true);
});

test("checked-out catalog sources hold no CR from a Windows checkout", () => {
  // `.gitattributes` keeps text at LF, and a catalog `.hex` file is parsed byte for byte,
  // so a CR that a checkout added changes the program. Walk the catalog and refuse one.
  const offenders: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir)) {
      const path = join(dir, entry);
      if (statSync(path).isDirectory()) {
        walk(path);
        continue;
      }
      if (readFileSync(path).includes(0x0d)) {
        offenders.push(path.slice(ROOT.length));
      }
    }
  };
  walk(join(ROOT, "catalog"));
  assert.deepEqual(offenders, [], "catalog files hold LF line endings");
});

test("removeTempDir removes an existing directory and ignores a missing one", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-rm-"));
  removeTempDir(dir);
  assert.equal(existsSync(dir), false);
  removeTempDir(dir);
});
