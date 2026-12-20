/**
 * Polyglot project test-script runner for `zero test --scripts` and anatomy directories.
 *
 * Runs TypeScript (`*.test.ts`, `*.test.mjs` via `node --test`, zero compile step on Node 24)
 * and Python (`test_*.py`, `*_test.py` via `pytest -q` when installed or `python3 -m unittest`)
 * scripts discovered under `tests/` and `author-tests/`.
 *
 * Security invariants (plan v3 §4.1):
 * - Never reads shell commands from `manifest.json` or `project.json`.
 * - Fixed runner dispatch only (no shell interpolation).
 * - Every script must be a non-symlink regular file strictly contained inside `rootDir`.
 * - Declarative `tests/public.json` and `spec.json` remain the evaluator's grading inputs;
 *   author test scripts never grade themselves.
 */
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readdirSync, realpathSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";

import { stripDriveLetterSlash } from "../host/guest-exec.ts";

const MODULE_URL: string = import.meta.url;
const DEFAULT_SUITE_TIMEOUT_MS = 30_000;
const MIN_SUITE_TIMEOUT_MS = 1_000;
const MAX_SUITE_TIMEOUT_MS = 120_000;
const MAX_CAPTURE_CHARS = 65_536;
const MAX_SUITES = 128;

export type ScriptRunnerKind = "node-test" | "pytest" | "python-unittest";

export type ScriptSuiteOutcome = {
  path: string;
  runner: ScriptRunnerKind;
  ok: boolean;
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
};

export type ScriptRunReport = {
  ok: boolean;
  code: string;
  message: string;
  mode: "scripts";
  root: string;
  passed: number;
  failed: number;
  durationMs: number;
  suites: ScriptSuiteOutcome[];
};

function repoRoot(): string {
  const path: string = MODULE_URL.startsWith("file://") ? MODULE_URL.slice("file://".length) : MODULE_URL;
  return dirname(dirname(dirname(stripDriveLetterSlash(path, process.platform === "win32"))));
}

function clampTimeout(ms: number): number {
  if (!Number.isFinite(ms)) return DEFAULT_SUITE_TIMEOUT_MS;
  const n = Math.trunc(ms);
  if (n < MIN_SUITE_TIMEOUT_MS) return MIN_SUITE_TIMEOUT_MS;
  if (n > MAX_SUITE_TIMEOUT_MS) return MAX_SUITE_TIMEOUT_MS;
  return n;
}

function truncateCapture(text: string): string {
  if (text.length <= MAX_CAPTURE_CHARS) return text;
  return text.slice(0, MAX_CAPTURE_CHARS) + "\n... (truncated)";
}

function isTsTestName(name: string): boolean {
  return name.endsWith(".test.ts") || name.endsWith(".test.mjs");
}

function isPyTestName(name: string): boolean {
  return (name.startsWith("test_") && name.endsWith(".py")) || name.endsWith("_test.py");
}

function detectPytest(): boolean {
  const res = spawnSync("pytest", ["--version"], { encoding: "utf8", timeout: 5_000 });
  return res.status === 0;
}

function isContainedDir(rootReal: string, dirPath: string): boolean {
  if (!existsSync(dirPath)) return false;
  let st;
  try {
    st = lstatSync(dirPath);
  } catch {
    return false;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) return false;
  let real: string;
  try {
    real = realpathSync(dirPath);
  } catch {
    return false;
  }
  return real === rootReal || real.startsWith(rootReal + sep);
}

function discoverScriptsInDir(
  rootReal: string,
  subDir: string,
  out: { absPath: string; relPath: string; lang: "ts" | "py" }[],
): { ok: true } | { ok: false; message: string } {
  const targetDir = join(rootReal, subDir);
  if (!existsSync(targetDir)) return { ok: true };
  if (!isContainedDir(rootReal, targetDir)) {
    return { ok: false, message: `test directory '${subDir}' must be a non-symlink directory inside ${rootReal}` };
  }
  const entries = readdirSync(targetDir).slice().sort();
  for (let i = 0; i < entries.length; i++) {
    const name = entries[i] as string;
    const lang: "ts" | "py" | null = isTsTestName(name) ? "ts" : isPyTestName(name) ? "py" : null;
    if (lang === null) continue;
    const full = join(targetDir, name);
    let st;
    try {
      st = lstatSync(full);
    } catch {
      return { ok: false, message: `cannot stat test script '${subDir}/${name}'` };
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      return { ok: false, message: `test script '${subDir}/${name}' must be a non-symlink regular file` };
    }
    let real: string;
    try {
      real = realpathSync(full);
    } catch {
      return { ok: false, message: `cannot resolve test script '${subDir}/${name}'` };
    }
    if (!real.startsWith(rootReal + sep)) {
      return { ok: false, message: `test script '${subDir}/${name}' escapes project root` };
    }
    if (out.length >= MAX_SUITES) {
      return { ok: false, message: `test script count exceeds cap of ${String(MAX_SUITES)}` };
    }
    out.push({ absPath: real, relPath: relative(rootReal, real).replaceAll("\\", "/"), lang });
  }
  return { ok: true };
}

export function runProjectTestScripts(dirPath: string, timeoutMs: number = DEFAULT_SUITE_TIMEOUT_MS): ScriptRunReport {
  const startedAt = Date.now();
  const limitMs = clampTimeout(timeoutMs);

  let rootReal: string;
  try {
    const st = lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      return {
        ok: false,
        code: "test-dir-invalid",
        message: `test root must be a non-symlink directory: ${dirPath}`,
        mode: "scripts",
        root: dirPath,
        passed: 0,
        failed: 0,
        durationMs: Date.now() - startedAt,
        suites: [],
      };
    }
    rootReal = realpathSync(dirPath);
  } catch {
    return {
      ok: false,
      code: "test-dir-missing",
      message: `test root directory does not exist: ${dirPath}`,
      mode: "scripts",
      root: dirPath,
      passed: 0,
      failed: 0,
      durationMs: Date.now() - startedAt,
      suites: [],
    };
  }

  const found: { absPath: string; relPath: string; lang: "ts" | "py" }[] = [];
  const subDirs: readonly string[] = ["tests", "author-tests"];
  for (let i = 0; i < subDirs.length; i++) {
    const r = discoverScriptsInDir(rootReal, subDirs[i] as string, found);
    if (!r.ok) {
      return {
        ok: false,
        code: "test-script-unsafe",
        message: r.message,
        mode: "scripts",
        root: rootReal,
        passed: 0,
        failed: 0,
        durationMs: Date.now() - startedAt,
        suites: [],
      };
    }
  }

  if (found.length === 0) {
    return {
      ok: false,
      code: "test-scripts-empty",
      message: `no *.test.ts, *.test.mjs, test_*.py, or *_test.py suites found under tests/ or author-tests/ in ${rootReal}`,
      mode: "scripts",
      root: rootReal,
      passed: 0,
      failed: 0,
      durationMs: Date.now() - startedAt,
      suites: [],
    };
  }

  const hasPy = found.some((s) => s.lang === "py");
  const usePytest = hasPy && detectPytest();
  const zRoot = repoRoot();
  const harnessDir = join(zRoot, "packages", "zerolang-test");
  const prevPyPath = process.env.PYTHONPATH ?? "";
  const pyPath = prevPyPath.length > 0 ? harnessDir + (process.platform === "win32" ? ";" : ":") + prevPyPath : harnessDir;

  const childEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && k !== "NODE_TEST_CONTEXT") childEnv[k] = v;
  }
  childEnv.PYTHONPATH = pyPath;
  childEnv.ZEROLANG_TEST_TS = join(harnessDir, "index.ts");
  childEnv.ZEROLANG_CLI = join(zRoot, "src", "cli.ts");
  childEnv.ZEROLANG_ROOT = zRoot;

  const suites: ScriptSuiteOutcome[] = [];
  let passed = 0;
  let failed = 0;

  for (let i = 0; i < found.length; i++) {
    const item = found[i] as { absPath: string; relPath: string; lang: "ts" | "py" };
    const t0 = Date.now();
    let cmd: string;
    let cmdArgs: string[];
    let runner: ScriptRunnerKind;
    if (item.lang === "ts") {
      cmd = process.execPath;
      cmdArgs = ["--test", item.absPath];
      runner = "node-test";
    } else if (usePytest) {
      cmd = "pytest";
      cmdArgs = ["-q", item.absPath];
      runner = "pytest";
    } else {
      cmd = "python3";
      cmdArgs = ["-m", "unittest", item.absPath];
      runner = "python-unittest";
    }
    const res = spawnSync(cmd, cmdArgs, {
      cwd: rootReal,
      env: childEnv,
      encoding: "utf8",
      timeout: limitMs,
      maxBuffer: 4 * 1024 * 1024,
    });
    const exitCode = res.status !== null ? res.status : 1;
    const ok = exitCode === 0 && res.error === undefined;
    if (ok) passed += 1;
    else failed += 1;
    const stderrExtra = res.error !== undefined ? `\n${res.error.message}` : "";
    suites.push({
      path: item.relPath,
      runner,
      ok,
      exitCode,
      durationMs: Date.now() - t0,
      stdout: truncateCapture(res.stdout ?? ""),
      stderr: truncateCapture((res.stderr ?? "") + stderrExtra),
    });
  }

  return {
    ok: failed === 0,
    code: failed === 0 ? "ok" : "test-scripts-failed",
    message: failed === 0
      ? `all ${String(passed)} test script suite(s) passed`
      : `${String(failed)} of ${String(suites.length)} test script suite(s) failed`,
    mode: "scripts",
    root: rootReal,
    passed,
    failed,
    durationMs: Date.now() - startedAt,
    suites,
  };
}
