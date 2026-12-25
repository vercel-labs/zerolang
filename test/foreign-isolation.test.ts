/**
 * Tests for the foreign-binary isolation check and test-suite boundary.
 *
 * Runs with zero external compiler toolchains so the default suite always enforces the
 * import boundary and verifies that `test/foreign/` stays separate from `test:node` and
 * `test:strict:run`.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { ROOT } from "./harness.ts";

const SCRIPT: string = join(ROOT, "scripts", "check-foreign-isolation.ts");

function withTempTree(files: Record<string, string>, fn: (root: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-iso-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = join(dir, rel);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, content, "utf8");
    }
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function runCheck(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

test("the foreign isolation check passes on this tree", () => {
  const result = runCheck([]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  assert.match(
    result.stdout,
    /^check-foreign-isolation: \d+ files under src\/, \d+ under src\/foreign\/, \d+ allowed importer\(s\), clean\n$/,
  );
});

test("allowed CLI adapters may import from src/foreign/", () => {
  withTempTree(
    {
      "src/foreign/subject.ts": "export const KIND = 'foreign';\n",
      "src/evaluator.ts": "import { KIND } from './foreign/subject.ts';\nexport const X = KIND;\n",
      "src/verify/index.ts": "export const CORE = 1;\n",
    },
    (dir) => {
      const result = runCheck(["--root", dir]);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stderr, "");
      assert.match(result.stdout, /3 files under src\/, 1 under src\/foreign\/, 1 allowed importer\(s\), clean/);
    },
  );
});

test("core verifier modules cannot import from src/foreign/", () => {
  withTempTree(
    {
      "src/foreign/subject.ts": "export const KIND = 'foreign';\n",
      "src/verify/index.ts": "import { KIND } from '../foreign/subject.ts';\nexport const X = KIND;\n",
    },
    (dir) => {
      const result = runCheck(["--root", dir]);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /src\/verify\/index\.ts/);
      assert.match(result.stderr, /src\/foreign\/subject\.ts/);
      assert.match(result.stderr, /1 violation\(s\)/);
    },
  );
});

test("project modules cannot import from src/foreign/", () => {
  withTempTree(
    {
      "src/foreign/abi.ts": "export const ABI = 'sysv';\n",
      "src/project/project.ts": "import { ABI } from '../foreign/abi.ts';\nexport const Y = ABI;\n",
    },
    (dir) => {
      const result = runCheck(["--root", dir]);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /src\/project\/project\.ts/);
      assert.match(result.stderr, /src\/foreign\/abi\.ts/);
    },
  );
});

test("src/foreign/ cannot import from src/experimental/", () => {
  withTempTree(
    {
      "src/experimental/prove/cli.ts": "export const P = 1;\n",
      "src/foreign/elf-symbols.ts": "import { P } from '../experimental/prove/cli.ts';\nexport const Q = P;\n",
    },
    (dir) => {
      const result = runCheck(["--root", dir]);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /src\/foreign\/elf-symbols\.ts/);
      assert.match(result.stderr, /src\/experimental\/prove\/cli\.ts/);
    },
  );
});

test("default package test scripts exclude test/foreign/ so local runs need no external compilers", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    scripts: Record<string, string>;
  };
  const testNode = pkg.scripts["test:node"] ?? "";
  const testStrictRun = pkg.scripts["test:strict:run"] ?? "";
  const testForeign = pkg.scripts["test:foreign"] ?? "";

  assert.equal(testNode.includes("test/foreign"), false, "test:node must not run test/foreign/");
  assert.equal(testStrictRun.includes("test/foreign"), false, "test:strict:run must not run test/foreign/");
  assert.equal(testForeign.length > 0, true, "test:foreign script must be defined");
  assert.equal((pkg.scripts["check:foreign"] ?? "").includes("check-foreign-isolation.ts"), true);
});
