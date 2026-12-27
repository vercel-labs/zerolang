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
import {
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

import {
  flushStagedCoverageDir,
  hasSafeFlushHelper,
  isWithinRoot,
  normalizeDarwinSystemPath,
  pinSafeDirIdentity,
  verifySafeDirIdentity,
} from "../coverage/safe-io.ts";
import { removeDirRecursiveWithRetry } from "../fs-cleanup.ts";
import { stripDriveLetterSlash } from "../host/guest-exec.ts";
import { KEY_PATH_ENV, evaluatorKeyPath } from "../receipt/key.ts";
import {
  CACHE_DIR_ENV,
  CACHE_KEY_PATH_ENV,
  defaultVerifyCacheDir,
  verifyCacheKeyPath,
} from "../verify/safe-cache-io.ts";

const CLEAN_ENV_ALLOWLIST: readonly string[] = [
  "PATH",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "TZ",
  "SYSTEMROOT",
  "PATHEXT",
  "COMSPEC",
];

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

/**
 * Resolve the Node executable for running TypeScript (`*.test.ts`) suites.
 * When `zero` is running as a standalone compiled binary, `process.execPath` points
 * to `zero` itself rather than `node`, so fall back to `"node"` on `PATH`.
 */
export function resolveNodeExecutable(execPath: string = process.execPath): string {
  const parts = execPath.split(/[\\/]/);
  const base = (parts[parts.length - 1] ?? "").toLowerCase();
  if (base === "node" || base === "node.exe" || /^node\d+(\.exe)?$/.test(base)) {
    return execPath;
  }
  return "node";
}

function detectPytest(
  sandbox: { kind: OsSandboxKind; bwrapPrefix: string[]; seatbeltProfile: string },
  childEnv: Record<string, string>,
  neutralCwd: string,
): boolean {
  // Security Review Finding 1 (HIGH): never run an unsandboxed pytest probe in the project
  // directory or with the evaluator's unsanitized environment (pytest loads conftest.py /
  // plugins on startup). Always run in the neutral empty scratch dir with the sanitized env,
  // `--noconftest -p no:cacheprovider -o addopts=`, and the active OS sandbox.
  const pytestArgs: readonly string[] = [
    "-p",
    "no:cacheprovider",
    "--noconftest",
    "-o",
    "addopts=",
    "--version",
  ];
  let probeCmd = "pytest";
  let probeArgs: string[] = [...pytestArgs];
  if (sandbox.kind === "bwrap") {
    probeCmd = "bwrap";
    probeArgs = [...sandbox.bwrapPrefix, "--", "pytest", ...pytestArgs];
  } else if (sandbox.kind === "seatbelt") {
    probeCmd = "/usr/bin/sandbox-exec";
    probeArgs = ["-p", sandbox.seatbeltProfile, "pytest", ...pytestArgs];
  }
  const res = spawnSync(probeCmd, probeArgs, {
    cwd: neutralCwd,
    env: childEnv,
    encoding: "utf8",
    timeout: 5_000,
    killSignal: "SIGKILL",
  });
  return res.status === 0 && res.error === undefined;
}

const MAX_SUITE_OUTPUT_BYTES = 4 * 1024 * 1024;

export const PG_SUPERVISOR_SCRIPT =
  "const { spawn } = require('node:child_process');" +
  "const limitMs = Number(process.argv[1]);" +
  "const maxBytes = Number(process.argv[2]);" +
  "const cmd = process.argv[3];" +
  "const args = process.argv.slice(4);" +
  "const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], detached: true });" +
  "let timedOut = false, capped = false, totalBytes = 0;" +
  "const killGroup = (sig) => { if (child.pid) { try { process.kill(-child.pid, sig); } catch {} try { process.kill(child.pid, sig); } catch {} } };" +
  "const onSig = () => { killGroup('SIGKILL'); process.exit(128); };" +
  "process.on('SIGTERM', onSig); process.on('SIGINT', onSig);" +
  "const onChunk = (dst) => (chunk) => {" +
  "  if (capped) return;" +
  "  const rem = maxBytes - totalBytes;" +
  "  if (chunk.length > rem) {" +
  "    if (rem > 0) dst.write(chunk.subarray(0, rem));" +
  "    capped = true;" +
  "    child.stdout.destroy(); child.stderr.destroy();" +
  "    killGroup('SIGKILL');" +
  "    process.stderr.write('\\noutput cap exceeded (' + String(maxBytes) + ' bytes)\\n');" +
  "    setTimeout(() => { killGroup('SIGKILL'); process.exit(125); }, 500).unref();" +
  "    return;" +
  "  }" +
  "  totalBytes += chunk.length;" +
  "  dst.write(chunk);" +
  "};" +
  "child.stdout.on('data', onChunk(process.stdout));" +
  "child.stderr.on('data', onChunk(process.stderr));" +
  "const t = setTimeout(() => { timedOut = true; killGroup('SIGTERM'); setTimeout(() => { killGroup('SIGKILL'); setTimeout(() => { killGroup('SIGKILL'); process.exit(124); }, 500).unref(); }, 250).unref(); }, limitMs);" +
  "t.unref();" +
  "const groupAlive = () => { if (!child.pid) return false; try { process.kill(-child.pid, 0); return true; } catch (e) { return e && e.code !== 'ESRCH'; } };" +
  "const drainGroup = (cb) => { killGroup('SIGKILL'); const deadline = Date.now() + 1000; const step = () => { if (!groupAlive()) { cb(true); return; } killGroup('SIGKILL'); if (Date.now() >= deadline) { cb(false); return; } setTimeout(step, 10); }; step(); };" +
  "child.on('error', (err) => { clearTimeout(t); drainGroup(() => { process.stderr.write(String(err.message || err) + '\\n'); process.exit(127); }); });" +
  "child.on('exit', (code, sig) => { clearTimeout(t); drainGroup((clean) => { if (!clean) { process.stderr.write('\\nsuite process group still active after SIGKILL\\n'); process.exit(126); } if (timedOut || capped) { process.exit(capped ? 125 : 124); } process.exit(code !== null ? code : (sig ? 128 : 1)); }); });";

function spawnSuiteWithHardTimeout(
  nodeExec: string,
  spawnCmd: string,
  spawnArgs: readonly string[],
  cwd: string,
  childEnv: Record<string, string>,
  limitMs: number,
) {
  // Security Review Findings (at cabecc0c + e5eb5095):
  // - Never let a SIGTERM-ignoring suite or forked grandchild hang the runner.
  // - Never let parent `spawnSync.maxBuffer` kill the supervisor before it kills the
  //   detached child process group: enforce `MAX_SUITE_OUTPUT_BYTES` inside the supervisor
  //   itself (killing `-pgid` with SIGKILL before exiting) and keep outer `maxBuffer` higher.
  if (process.platform !== "win32") {
    return spawnSync(
      nodeExec,
      ["-e", PG_SUPERVISOR_SCRIPT, "--", String(limitMs), String(MAX_SUITE_OUTPUT_BYTES), spawnCmd, ...spawnArgs],
      {
        cwd,
        env: childEnv,
        encoding: "utf8",
        timeout: limitMs + 2_000,
        killSignal: "SIGKILL",
        maxBuffer: MAX_SUITE_OUTPUT_BYTES + 256 * 1024,
      },
    );
  }
  return spawnSync(spawnCmd, [...spawnArgs], {
    cwd,
    env: childEnv,
    encoding: "utf8",
    timeout: limitMs,
    killSignal: "SIGKILL",
    maxBuffer: MAX_SUITE_OUTPUT_BYTES,
  });
}

/**
 * Collect every evaluator receipt key path reachable by the current process:
 * - explicit `ZEROLANG_KEY_FILE` (if set)
 * - `homedir()/.zerolang/key`, `$HOME/.zerolang/key`, `$USERPROFILE/.zerolang/key`
 * - any real OS home directory listed in `/etc/passwd` (POSIX) so spoofing `HOME`
 *   cannot hide the evaluator's default receipt key.
 */
/** The receipt key paths that the home directories in `/etc/passwd` imply. */
export function passwdHomeKeyPaths(passwdText: string): string[] {
  const out: string[] = [];
  const lines = passwdText.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = (lines[i] as string).trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    const fields = line.split(":");
    const pwHome = fields[5];
    if (pwHome !== undefined && pwHome.startsWith("/") && pwHome !== "/") {
      out.push(join(pwHome, ".zerolang", "key"));
    }
  }
  return out;
}

export function collectReachableReceiptKeyPaths(passwdText: string | null = null): {
  envKeyConfigured: boolean;
  existingPaths: string[];
  userCandidateKeys: string[];
  passwdCandidateKeys: string[];
  allCandidateDirs: string[];
} {
  const fromEnv = process.env[KEY_PATH_ENV];
  const envKeyConfigured = fromEnv !== undefined && fromEnv.length > 0;
  const candidateKeys: string[] = [];
  const userCandidateKeys: string[] = [];
  const passwdCandidateKeys: string[] = [];
  const candidateDirs: string[] = [];
  const seenKeys = new Set<string>();
  const seenUserKeys = new Set<string>();
  const seenPasswdKeys = new Set<string>();
  const seenDirs = new Set<string>();

  const addDir = (d: string): void => {
    if (d.length === 0 || seenDirs.has(d)) return;
    seenDirs.add(d);
    candidateDirs.push(d);
    // Also record the canonicalized path when the parent directory exists (e.g. /var -> /private/var on macOS).
    try {
      const parent = dirname(d);
      const base = basename(d);
      if (parent.length > 0 && parent !== d && base.length > 0) {
        const canon = join(realpathSync(parent), base);
        if (canon.length > 0 && !seenDirs.has(canon)) {
          seenDirs.add(canon);
          candidateDirs.push(canon);
        }
      }
    } catch {
      // ignore unresolvable parent
    }
  };

  const addKey = (p: string, kind: "user" | "passwd"): void => {
    if (p.length === 0) return;
    if (kind === "user" && !seenUserKeys.has(p)) {
      seenUserKeys.add(p);
      userCandidateKeys.push(p);
    }
    if (kind === "passwd" && !seenPasswdKeys.has(p)) {
      seenPasswdKeys.add(p);
      passwdCandidateKeys.push(p);
    }
    if (seenKeys.has(p)) return;
    seenKeys.add(p);
    candidateKeys.push(p);
    addDir(dirname(p));
  };

  addKey(evaluatorKeyPath(), "user");
  try {
    addKey(join(homedir(), ".zerolang", "key"), "user");
  } catch {
    // ignore homedir lookup failure
  }
  const envHome = process.env.HOME;
  if (envHome !== undefined && envHome.length > 0) {
    addKey(join(envHome, ".zerolang", "key"), "user");
  }
  const envProfile = process.env.USERPROFILE;
  if (envProfile !== undefined && envProfile.length > 0) {
    addKey(join(envProfile, ".zerolang", "key"), "user");
  }
  let passwdSource: string | null = passwdText;
  if (passwdSource === null && process.platform !== "win32") {
    try {
      passwdSource = readFileSync("/etc/passwd", "utf8");
    } catch {
      // ignore unreadable /etc/passwd
      passwdSource = null;
    }
  }
  if (passwdSource !== null) {
    const passwdKeys = passwdHomeKeyPaths(passwdSource);
    for (let i = 0; i < passwdKeys.length; i++) {
      addKey(passwdKeys[i] as string, "passwd");
    }
  }

  const existingPaths: string[] = [];
  for (let i = 0; i < candidateKeys.length; i++) {
    const kp = candidateKeys[i] as string;
    try {
      lstatSync(kp);
      existingPaths.push(kp);
    } catch {
      // path does not exist or is inaccessible to this process
    }
  }
  return { envKeyConfigured, existingPaths, userCandidateKeys, passwdCandidateKeys, allCandidateDirs: candidateDirs };
}

type OsSandboxKind = "none" | "bwrap" | "seatbelt";

function escapeSeatbeltString(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const ch = s.charAt(i);
    if (ch === "\\" || ch === "\"") out += "\\" + ch;
    else out += ch;
  }
  return out;
}

function buildSeatbeltProfile(denyPaths: readonly string[]): string {
  const rules: string[] = ["(version 1)", "(allow default)"];
  for (let i = 0; i < denyPaths.length; i++) {
    const p = denyPaths[i] as string;
    if (p.length === 0 || p.indexOf("\n") >= 0 || p.indexOf("\r") >= 0) continue;
    const esc = escapeSeatbeltString(p);
    rules.push(`(deny file-read* file-write* (literal "${esc}") (subpath "${esc}"))`);
  }
  return rules.join("\n");
}

function resolvePathOrNearestAncestor(targetPath: string): string {
  try {
    return realpathSync(targetPath);
  } catch {
    // Walk up until an existing ancestor can be resolved with realpathSync, then re-append tail segments.
  }
  const tail: string[] = [];
  let cur = targetPath;
  for (let depth = 0; depth < 32; depth++) {
    const parent = dirname(cur);
    if (parent === cur) break;
    tail.push(basename(cur));
    cur = parent;
    try {
      const baseReal = realpathSync(cur);
      let out = baseReal;
      for (let i = tail.length - 1; i >= 0; i--) {
        out = join(out, tail[i] as string);
      }
      return out;
    } catch {
      // continue walking up
    }
  }
  return targetPath;
}

export function buildBwrapPrefix(
  zRoot: string,
  rootReal: string,
  isolatedHome: string,
  existingKeyPaths: readonly string[],
  platform: string = process.platform,
  candidateKeyPaths: readonly string[] = [],
): string[] | null {
  if (platform !== "linux") return null;
  // Refuse to mount if any existing/configured receipt key lives inside read-only system dirs or the project/toolchain roots
  const exposedRoots: readonly string[] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", zRoot, rootReal, isolatedHome];
  for (let i = 0; i < existingKeyPaths.length; i++) {
    const kp = existingKeyPaths[i] as string;
    for (let j = 0; j < exposedRoots.length; j++) {
      const er = exposedRoots[j] as string;
      if (kp === er || kp.startsWith(er + "/")) return null;
    }
  }
  // Refuse to mount if any candidate receipt key path (even one not yet created) lies inside a writable mount.
  const writableRoots: readonly string[] = [rootReal, isolatedHome];
  for (let i = 0; i < candidateKeyPaths.length; i++) {
    const kp = candidateKeyPaths[i] as string;
    for (let j = 0; j < writableRoots.length; j++) {
      const wr = writableRoots[j] as string;
      if (kp === wr || kp.startsWith(wr + "/")) return null;
    }
  }
  // Require full namespace isolation (`--unshare-all`, which includes
  // `--unshare-pid` + `--unshare-net` + fresh `--proc /proc`) so same-UID host processes'
  // `/proc/<pid>/root` symlinks cannot be traversed back to the host filesystem or receipt key.
  const args: string[] = [
    "--unshare-all",
    "--die-with-parent",
    "--new-session",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--tmpfs",
    "/tmp",
  ];
  const roDirs: readonly string[] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"];
  for (let i = 0; i < roDirs.length; i++) {
    const d = roDirs[i] as string;
    if (existsSync(d)) {
      args.push("--ro-bind", d, d);
    }
  }
  args.push("--ro-bind", zRoot, zRoot);
  args.push("--bind", rootReal, rootReal);
  args.push("--bind", isolatedHome, isolatedHome);
  args.push("--chdir", rootReal);
  return args;
}

function probeOsSandbox(
  zRoot: string,
  rootReal: string,
  isolatedHome: string,
  existingKeyPaths: readonly string[],
  candidateKeyPaths: readonly string[],
  seatbeltDenyPaths: readonly string[],
  nodeExec: string,
): { kind: OsSandboxKind; bwrapPrefix: string[]; seatbeltProfile: string } {
  if (process.platform === "linux") {
    const prefix = buildBwrapPrefix(zRoot, rootReal, isolatedHome, existingKeyPaths, process.platform, candidateKeyPaths);
    if (prefix !== null) {
      const probeDir = mkdtempSync(join(tmpdir(), "zerolang-bwrap-probe-"));
      try {
        // Empirically verify that PID namespace isolation took effect (`process.pid <= 2`) AND
        // that neither direct access nor `/proc/*/root` traversal can reach a host path outside the sandbox.
        const probeCode = [
          'const fs = require("node:fs");',
          "const sentinel = process.argv[1];",
          "if (process.pid > 2) process.exit(1);",
          "if (fs.existsSync(sentinel)) process.exit(1);",
          'for (const e of fs.readdirSync("/proc")) {',
          '  if (!/^[0-9]+$/.test(e)) continue;',
          '  if (fs.existsSync("/proc/" + e + "/root" + sentinel)) process.exit(1);',
          "}",
          "process.exit(0);",
        ].join(" ");
        const probe = spawnSync("bwrap", [...prefix, "--", nodeExec, "-e", probeCode, probeDir], {
          encoding: "utf8",
          timeout: 5_000,
        });
        if (probe.status === 0 && probe.error === undefined) {
          return { kind: "bwrap", bwrapPrefix: prefix, seatbeltProfile: "" };
        }
      } finally {
        removeDirRecursiveWithRetry(probeDir);
      }
    }
  } else if (process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec")) {
    const profile = buildSeatbeltProfile(seatbeltDenyPaths);
    const probe = spawnSync("/usr/bin/sandbox-exec", ["-p", profile, "/usr/bin/true"], { encoding: "utf8", timeout: 5_000 });
    if (probe.status === 0 && probe.error === undefined) {
      return { kind: "seatbelt", bwrapPrefix: [], seatbeltProfile: profile };
    }
  }
  return { kind: "none", bwrapPrefix: [], seatbeltProfile: "" };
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

export function runProjectTestScripts(
  dirPath: string,
  timeoutMs: number = DEFAULT_SUITE_TIMEOUT_MS,
  coverageDir: string | null = null,
): ScriptRunReport {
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
  const zRoot = repoRoot();
  const harnessDir = join(zRoot, "packages", "zerolang-test");
  const isolatedHome = mkdtempSync(join(tmpdir(), "zerolang-script-home-"));

  // Untrusted author scripts run arbitrary Node/Python code and must never be able to read OR
  // create any evaluator receipt key (via ZEROLANG_KEY_FILE or default ~/.zerolang/key).
  // Collect all reachable key paths across ZEROLANG_KEY_FILE, homedir(), HOME, USERPROFILE, and
  // the homes /etc/passwd declares:
  //   1. Always refuse if any existing or candidate receipt key location lies inside the project root.
  //   2. Probe for an OS-enforced filesystem sandbox (bubblewrap on Linux, sandbox-exec on macOS)
  //      that hides/denies all receipt key paths and directories from the child process.
  //   3. Always fail closed (`test-script-unsafe`) when OS filesystem isolation is unavailable,
  //      regardless of whether a receipt key already exists on disk.
  const keyAudit = collectReachableReceiptKeyPaths();
  // Only existing receipt keys and an explicitly configured `ZEROLANG_KEY_FILE` affect read-only
  // system-dir bwrap eligibility (hypothetical nonexistent `/bin/.zerolang` dirs from `/etc/passwd`
  // system accounts must not reject sandboxing). Every candidate key path, passwd homes included,
  // is checked against `rootReal` and the writable mounts, and seatbelt rules deny all candidate
  // `.zerolang` dirs.
  const existingKeyPaths: string[] = [];
  const candidateKeyPaths: string[] = [];
  const seatbeltDenyPaths: string[] = [];
  for (let i = 0; i < keyAudit.existingPaths.length; i++) {
    const kp = keyAudit.existingPaths[i] as string;
    existingKeyPaths.push(kp);
    seatbeltDenyPaths.push(kp);
    const keyReal = resolvePathOrNearestAncestor(kp);
    if (keyReal !== kp) {
      existingKeyPaths.push(keyReal);
      seatbeltDenyPaths.push(keyReal);
    }
    if (keyReal === rootReal || keyReal.startsWith(rootReal + sep)) {
      removeDirRecursiveWithRetry(isolatedHome);
      return {
        ok: false,
        code: "test-script-unsafe",
        message: "refused to run author test scripts in a directory containing the evaluator receipt key",
        mode: "scripts",
        root: rootReal,
        passed: 0,
        failed: 0,
        durationMs: Date.now() - startedAt,
        suites: [],
      };
    }
  }
  for (let i = 0; i < keyAudit.userCandidateKeys.length; i++) {
    const kp = keyAudit.userCandidateKeys[i] as string;
    candidateKeyPaths.push(kp);
    const keyReal = resolvePathOrNearestAncestor(kp);
    if (keyReal !== kp) {
      candidateKeyPaths.push(keyReal);
    }
    if (keyReal === rootReal || keyReal.startsWith(rootReal + sep)) {
      removeDirRecursiveWithRetry(isolatedHome);
      return {
        ok: false,
        code: "test-script-unsafe",
        message: "refused to run author test scripts in a directory containing the evaluator receipt key location",
        mode: "scripts",
        root: rootReal,
        passed: 0,
        failed: 0,
        durationMs: Date.now() - startedAt,
        suites: [],
      };
    }
  }
  for (let i = 0; i < keyAudit.passwdCandidateKeys.length; i++) {
    const kp = keyAudit.passwdCandidateKeys[i] as string;
    candidateKeyPaths.push(kp);
    const keyReal = resolvePathOrNearestAncestor(kp);
    if (keyReal !== kp) {
      candidateKeyPaths.push(keyReal);
    }
    // `homedir()` follows HOME, so a run with an overridden HOME leaves a passwd account's
    // home unseen by the user-candidate checks above. The child can write anywhere under the
    // project root, and a project root that is or contains such a home would let an author
    // script plant a receipt key at `<home>/.zerolang/key`.
    if (keyReal === rootReal || keyReal.startsWith(rootReal + sep)) {
      removeDirRecursiveWithRetry(isolatedHome);
      return {
        ok: false,
        code: "test-script-unsafe",
        message: "refused to run author test scripts in a directory containing a passwd-home evaluator receipt key location",
        mode: "scripts",
        root: rootReal,
        passed: 0,
        failed: 0,
        durationMs: Date.now() - startedAt,
        suites: [],
      };
    }
  }
  for (let i = 0; i < keyAudit.allCandidateDirs.length; i++) {
    seatbeltDenyPaths.push(keyAudit.allCandidateDirs[i] as string);
  }
  const envKeyRaw = process.env[KEY_PATH_ENV];
  if (envKeyRaw !== undefined && envKeyRaw.length > 0) {
    existingKeyPaths.push(envKeyRaw);
    candidateKeyPaths.push(envKeyRaw);
    seatbeltDenyPaths.push(envKeyRaw);
    seatbeltDenyPaths.push(dirname(envKeyRaw));
    const envReal = resolvePathOrNearestAncestor(envKeyRaw);
    if (envReal !== envKeyRaw) {
      existingKeyPaths.push(envReal);
      candidateKeyPaths.push(envReal);
      seatbeltDenyPaths.push(envReal);
      seatbeltDenyPaths.push(dirname(envReal));
    }
  }
  // Deny author test scripts access to the verify cache directory and cache HMAC key on macOS Seatbelt.
  const verifyCacheKey = verifyCacheKeyPath();
  seatbeltDenyPaths.push(verifyCacheKey);
  seatbeltDenyPaths.push(dirname(verifyCacheKey));
  const verifyCacheKeyReal = resolvePathOrNearestAncestor(verifyCacheKey);
  if (verifyCacheKeyReal !== verifyCacheKey) {
    seatbeltDenyPaths.push(verifyCacheKeyReal);
    seatbeltDenyPaths.push(dirname(verifyCacheKeyReal));
  }
  const defaultCacheDir = defaultVerifyCacheDir();
  if (defaultCacheDir !== null) {
    seatbeltDenyPaths.push(defaultCacheDir);
    const cacheReal = resolvePathOrNearestAncestor(defaultCacheDir);
    if (cacheReal !== defaultCacheDir) {
      seatbeltDenyPaths.push(cacheReal);
    }
  }
  const envCacheDir = process.env[CACHE_DIR_ENV];
  if (envCacheDir !== undefined && envCacheDir.length > 0) {
    seatbeltDenyPaths.push(envCacheDir);
    const envCacheReal = resolvePathOrNearestAncestor(envCacheDir);
    if (envCacheReal !== envCacheDir) {
      seatbeltDenyPaths.push(envCacheReal);
    }
  }
  const envCacheKey = process.env[CACHE_KEY_PATH_ENV];
  if (envCacheKey !== undefined && envCacheKey.length > 0) {
    seatbeltDenyPaths.push(envCacheKey);
    seatbeltDenyPaths.push(dirname(envCacheKey));
  }

  // Prepare and validate coverage output BEFORE probeOsSandbox:
  // 1. Refuse any coverageDir overlapping an evaluator-key path or key parent dir.
  // 2. Pin safeCovDir by open(O_DIRECTORY|O_NOFOLLOW) and record (dev, ino) to detect ancestor swaps.
  // 3. Stage script coverage inside an evaluator-owned 0700 subdir of isolatedHome so bwrap NEVER
  //    mounts any author-reachable directory read/write and probeOsSandbox audits the exact mount set.
  let safeCovDir: string | null = null;
  let covRootBound: string | null = null;
  let covPinnedFd: number = -1;
  let covPinnedDev: number = -1;
  let covPinnedIno: number = -1;
  let covStageDir: string | null = null;
  let stagePinnedFd: number = -1;
  let stagePinnedDev: number = -1;
  let stagePinnedIno: number = -1;

  const closePinnedCovFd = (): void => {
    if (covPinnedFd >= 0) {
      try {
        closeSync(covPinnedFd);
      } catch {
        // ignore close failure
      }
      covPinnedFd = -1;
    }
    if (stagePinnedFd >= 0) {
      try {
        closeSync(stagePinnedFd);
      } catch {
        // ignore close failure
      }
      stagePinnedFd = -1;
    }
  };

  if (coverageDir !== null && coverageDir.trim().length > 0) {
    if (!hasSafeFlushHelper()) {
      removeDirRecursiveWithRetry(isolatedHome);
      return {
        ok: false,
        code: "cov-backend-unavailable",
        message: "script coverage requires Linux guest-exec for descriptor-anchored openat/unlinkat flushing",
        mode: "scripts",
        root: rootReal,
        passed: 0,
        failed: 0,
        durationMs: Date.now() - startedAt,
        suites: [],
      };
    }
    try {
      const normCov = normalizeDarwinSystemPath(resolve(coverageDir.trim()));
      // Refuse if normCov contains, equals, or sits inside any evaluator-key path
      // (or sits inside a dedicated `.zerolang`/`zerolang` evaluator key directory).
      const allKeyPaths: string[] = [...existingKeyPaths, ...candidateKeyPaths];
      for (let ki = 0; ki < allKeyPaths.length; ki++) {
        const kp = normalizeDarwinSystemPath(resolve(allKeyPaths[ki] as string));
        const kpDir = normalizeDarwinSystemPath(dirname(kp));
        const kpDirName = basename(kpDir);
        const dedicatedKeyDir = kpDirName === ".zerolang" || kpDirName === "zerolang";
        if (
          isWithinRoot(kp, normCov) ||
          isWithinRoot(normCov, kp) ||
          (dedicatedKeyDir && isWithinRoot(normCov, kpDir))
        ) {
          throw new Error("coverage directory overlaps evaluator key path: " + normCov);
        }
      }
      covRootBound = isWithinRoot(normCov, rootReal) ? rootReal : null;
      const pinned = pinSafeDirIdentity(normCov, covRootBound);
      safeCovDir = pinned.path;
      covPinnedFd = pinned.fd;
      covPinnedDev = pinned.dev;
      covPinnedIno = pinned.ino;
      covStageDir = join(isolatedHome, "zero-cov-stage");
      mkdirSync(covStageDir, { mode: 0o700 });
      const stagePinned = pinSafeDirIdentity(covStageDir, null, { extraTrustedRoot: isolatedHome });
      covStageDir = stagePinned.path;
      stagePinnedFd = stagePinned.fd;
      stagePinnedDev = stagePinned.dev;
      stagePinnedIno = stagePinned.ino;
    } catch (err) {
      closePinnedCovFd();
      removeDirRecursiveWithRetry(isolatedHome);
      return {
        ok: false,
        code: "cov-write-failed",
        message: "cannot prepare coverage directory: " + (err instanceof Error ? err.message : String(err)),
        mode: "scripts",
        root: rootReal,
        passed: 0,
        failed: 0,
        durationMs: Date.now() - startedAt,
        suites: [],
      };
    }
  }

  const nodeExec = resolveNodeExecutable();
  const sandbox = probeOsSandbox(
    zRoot,
    rootReal,
    isolatedHome,
    existingKeyPaths,
    candidateKeyPaths,
    seatbeltDenyPaths,
    nodeExec,
  );
  if (sandbox.kind === "none") {
    closePinnedCovFd();
    removeDirRecursiveWithRetry(isolatedHome);
    return {
      ok: false,
      code: "test-script-unsafe",
      message:
        "refused to run untrusted author test scripts without OS filesystem isolation (enable bubblewrap on Linux or sandbox-exec on macOS)",
      mode: "scripts",
      root: rootReal,
      passed: 0,
      failed: 0,
      durationMs: Date.now() - startedAt,
      suites: [],
    };
  }

  const childEnv: Record<string, string> = {};
  for (let i = 0; i < CLEAN_ENV_ALLOWLIST.length; i++) {
    const k = CLEAN_ENV_ALLOWLIST[i] as string;
    const v = process.env[k];
    if (v !== undefined) childEnv[k] = v;
  }
  childEnv.HOME = isolatedHome;
  childEnv.USERPROFILE = isolatedHome;
  childEnv.PYTHONPATH = harnessDir;
  childEnv.PYTHONDONTWRITEBYTECODE = "1";
  childEnv.ZEROLANG_TEST_TS = join(harnessDir, "index.ts");
  childEnv.ZEROLANG_CLI = join(zRoot, "src", "cli.ts");
  childEnv.ZEROLANG_ROOT = zRoot;
  if (covStageDir !== null) {
    childEnv.ZERO_COVERAGE_DIR = covStageDir;
    // Register our evaluator-owned 0700 staging dir so helper-absent hosts (e.g. macOS)
    // accept script coverage writes into covStageDir without weakening host-side policy.
    childEnv.ZERO_COVERAGE_TRUSTED_DIR = covStageDir;
  }

  const verifyPinnedCovDir = (): void => {
    if (safeCovDir !== null && covPinnedFd >= 0) {
      verifySafeDirIdentity(safeCovDir, covRootBound, covPinnedDev, covPinnedIno);
    }
    if (covStageDir !== null && stagePinnedFd >= 0) {
      verifySafeDirIdentity(covStageDir, null, stagePinnedDev, stagePinnedIno, {
        extraTrustedRoot: isolatedHome,
      });
    }
  };

  const flushStagedCoverage = (): void => {
    if (safeCovDir === null || covStageDir === null) return;
    flushStagedCoverageDir({
      stageDir: covStageDir,
      stageRoot: null,
      stageExtraTrustedRoot: isolatedHome,
      stageDev: stagePinnedDev,
      stageIno: stagePinnedIno,
      destDir: safeCovDir,
      destRoot: covRootBound,
      destDev: covPinnedDev,
      destIno: covPinnedIno,
    });
  };

  const usePytest = hasPy && detectPytest(sandbox, childEnv, isolatedHome);

  const suites: ScriptSuiteOutcome[] = [];
  let passed = 0;
  let failed = 0;
  let covError: string | null = null;

  try {
    for (let i = 0; i < found.length; i++) {
      try {
        verifyPinnedCovDir();
      } catch (err) {
        covError = err instanceof Error ? err.message : String(err);
        break;
      }
      const item = found[i] as { absPath: string; relPath: string; lang: "ts" | "py" };
      const t0 = Date.now();
      let cmd: string;
      let cmdArgs: string[];
      let runner: ScriptRunnerKind;
      if (item.lang === "ts") {
        cmd = nodeExec;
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
      let spawnCmd = cmd;
      let spawnArgs = cmdArgs;
      if (sandbox.kind === "bwrap") {
        spawnCmd = "bwrap";
        // bwrapPrefix ALREADY mounts isolatedHome (which contains covStageDir) and passed probeOsSandbox.
        // Never bind safeCovDir directly into bwrap.
        spawnArgs = [...sandbox.bwrapPrefix, "--", cmd, ...cmdArgs];
      } else if (sandbox.kind === "seatbelt") {
        spawnCmd = "/usr/bin/sandbox-exec";
        spawnArgs = ["-p", sandbox.seatbeltProfile, cmd, ...cmdArgs];
      }
      const res = spawnSuiteWithHardTimeout(nodeExec, spawnCmd, spawnArgs, rootReal, childEnv, limitMs);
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
      if (exitCode === 126 && safeCovDir !== null) {
        covError = "suite left live child processes; refusing coverage flush";
        break;
      }
      try {
        flushStagedCoverage();
      } catch (err) {
        covError = err instanceof Error ? err.message : String(err);
        break;
      }
    }
  } finally {
    closePinnedCovFd();
    removeDirRecursiveWithRetry(isolatedHome);
  }

  if (covError !== null) {
    return {
      ok: false,
      code: "cov-write-failed",
      message: "coverage directory tampered or unwritable: " + covError,
      mode: "scripts",
      root: rootReal,
      passed,
      failed,
      durationMs: Date.now() - startedAt,
      suites,
    };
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
