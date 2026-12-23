/**
 * Shared symlink-safe, descriptor-anchored file writer for `zero coverage` outputs.
 *
 * Security model (zero untrusted path-based fallback):
 * - On Linux when the evaluator's own `guest-exec` binary is present, every write
 *   delegates to `guest-exec --safe-write <absTarget> [--safe-write-root <absRoot>]`,
 *   performing the entire ancestor walk, directory creation, leaf check, exclusive
 *   temp-file creation, and atomic commit strictly via POSIX directory-descriptor
 *   syscalls (`openat(O_DIRECTORY|O_NOFOLLOW)`, `mkdirat(0700)`, `fstatat(AT_SYMLINK_NOFOLLOW)`,
 *   `openat(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW)`, `renameat`, `unlinkat`).
 * - When `guest-exec` is NOT present (non-Linux hosts, or Linux hosts without a built
 *   helper), writes NEVER fall back to path-based writes inside a project checkout or
 *   shared directory (including bare `/tmp`). They FAIL CLOSED unless the target lies
 *   strictly inside a private evaluator-owned `0700` directory outside any project tree
 *   (`zerolang-coverage-<uid>`, `~/.zerolang/coverage`, `ZERO_COVERAGE_HOME`, or
 *   `ZERO_COVERAGE_TRUSTED_DIR`), where the trusted root itself and every descendant are
 *   verified owned by `process.getuid()` with zero group/world permissions (`(mode & 0o077) === 0`).
 * - `defaultEvaluatorCoverageDir(projectDir)` places default `zero test --coverage` and
 *   `zero fuzz --coverage` outputs in that private `0700` evaluator-owned directory
 *   strictly outside the project checkout tree.
 */
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  renameSync,
  type Stats,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

import { guestBinaryPath } from "../host/guest-exec.ts";

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const TEMP_CREATE_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW_FLAG;

export type SafeDirHandle = {
  /** -1 when writes go through `guest-exec --safe-write` or strict evaluator-owned root. */
  fd: number;
  displayPath: string;
  rootBoundary: string | null;
};

/**
 * Normalizes macOS system root symlinks (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`)
 * purely lexically before validation so alias paths match canonical roots.
 */
export function normalizeDarwinSystemPath(absPath: string, platform: string = process.platform): string {
  if (platform !== "darwin") return absPath;
  if (absPath === "/tmp" || absPath.startsWith("/tmp/")) {
    return "/private" + absPath;
  }
  if (absPath === "/var" || absPath.startsWith("/var/")) {
    return "/private" + absPath;
  }
  return absPath;
}

function lstatOrNull(p: string): Stats | null {
  try {
    return lstatSync(p);
  } catch {
    return null;
  }
}

function isWithinRoot(candidate: string, root: string): boolean {
  const rel = relative(root, candidate);
  return rel === "" || (!rel.startsWith("..") && !rel.startsWith(sep));
}

function currentUidLabel(): string {
  return process.platform !== "win32" && typeof process.getuid === "function"
    ? String(process.getuid())
    : "user";
}

function defaultEvaluatorCoverageBase(platform: string = process.platform): string {
  return normalizeDarwinSystemPath(
    resolve(join(tmpdir(), "zerolang-coverage-" + currentUidLabel())),
    platform,
  );
}

/**
 * Returns the private evaluator-owned roots permitted when `guest-exec` is absent.
 * Deliberately excludes bare `tmpdir()` (`/tmp`) and `/` so untrusted project trees
 * living under `/tmp` can never trigger path-based fallback writes.
 */
function getTrustedEvaluatorRoots(platform: string = process.platform): string[] {
  const normTmp = normalizeDarwinSystemPath(resolve(tmpdir()), platform);
  const roots: string[] = [];
  const pushPrivate = (raw: string): void => {
    if (raw.length === 0) return;
    const norm = normalizeDarwinSystemPath(resolve(raw), platform);
    if (norm === "/" || norm === normTmp) return;
    if (roots.indexOf(norm) < 0) roots.push(norm);
  };
  pushPrivate(defaultEvaluatorCoverageBase(platform));
  pushPrivate(join(homedir(), ".zerolang", "coverage"));
  const covHome = process.env["ZERO_COVERAGE_HOME"];
  if (covHome !== undefined && covHome.trim().length > 0) {
    pushPrivate(covHome.trim());
  }
  const extra = process.env["ZERO_COVERAGE_TRUSTED_DIR"];
  if (extra !== undefined && extra.trim().length > 0) {
    pushPrivate(extra.trim());
  }
  return roots;
}

/**
 * Returns an evaluator-owned `0700` coverage output directory strictly outside `projectDir`
 * so default `zero test --coverage` and `zero fuzz --coverage` runs never write inside
 * an untrusted project's writable tree.
 */
export function defaultEvaluatorCoverageDir(projectDir: string): string {
  const envHome = process.env["ZERO_COVERAGE_HOME"];
  const normTmp = normalizeDarwinSystemPath(resolve(tmpdir()));
  let baseRoot = defaultEvaluatorCoverageBase();
  if (envHome !== undefined && envHome.trim().length > 0) {
    const candidate = normalizeDarwinSystemPath(resolve(envHome.trim()));
    if (candidate !== "/" && candidate !== normTmp) {
      baseRoot = candidate;
    }
  }
  const projectHash = createHash("sha256").update(resolve(projectDir), "utf8").digest("hex").slice(0, 16);
  return normalizeDarwinSystemPath(join(baseRoot, projectHash));
}

/** Returns true when `absPath` is inside one of the private evaluator-owned output roots. */
export function isTrustedEvaluatorRootPath(
  absPath: string,
  platform: string = process.platform,
  explicitRoots?: readonly string[],
): boolean {
  const norm = normalizeDarwinSystemPath(resolve(absPath), platform);
  const normTmp = normalizeDarwinSystemPath(resolve(tmpdir()), platform);
  const roots = explicitRoots !== undefined ? explicitRoots : getTrustedEvaluatorRoots(platform);
  for (let i = 0; i < roots.length; i++) {
    const nr = normalizeDarwinSystemPath(resolve(roots[i] as string), platform);
    if (nr === "/" || nr === normTmp) continue;
    if (isWithinRoot(norm, nr)) return true;
  }
  return false;
}

function splitPathSegments(absPath: string): { rootPart: string; segments: string[] } {
  if (absPath.startsWith("/")) {
    const segs: string[] = [];
    const parts = absPath.slice(1).split("/");
    for (let i = 0; i < parts.length; i++) {
      const s = parts[i] as string;
      if (s.length > 0) segs.push(s);
    }
    return { rootPart: "/", segments: segs };
  }
  const idx = absPath.indexOf(sep);
  if (idx < 0) return { rootPart: absPath, segments: [] };
  const rootPart = absPath.slice(0, idx + 1);
  const segs: string[] = [];
  const parts = absPath.slice(idx + 1).split(sep);
  for (let i = 0; i < parts.length; i++) {
    const s = parts[i] as string;
    if (s.length > 0) segs.push(s);
  }
  return { rootPart, segments: segs };
}

function validatePrivateEvaluatorDir(normDir: string, normRoot: string | null): void {
  if (normRoot !== null) {
    throw new Error(
      "refusing path-based coverage write inside project root without descriptor-anchored guest-exec helper: " +
        normDir,
    );
  }
  const trustedRoots = getTrustedEvaluatorRoots();
  let matchedTrustedRoot: string | null = null;
  for (let i = 0; i < trustedRoots.length; i++) {
    const tr = trustedRoots[i] as string;
    if (isWithinRoot(normDir, tr)) {
      matchedTrustedRoot = tr;
      break;
    }
  }
  if (matchedTrustedRoot === null) {
    throw new Error(
      "refusing path-based coverage write outside evaluator-owned 0700 directory without descriptor-anchored guest-exec helper: " +
        normDir,
    );
  }

  const myUid: number =
    process.platform !== "win32" && typeof process.getuid === "function" ? process.getuid() : -1;
  const split = splitPathSegments(normDir);
  let cur = split.rootPart;
  for (let i = 0; i < split.segments.length; i++) {
    const seg = split.segments[i] as string;
    cur = cur === "/" ? "/" + seg : join(cur, seg);
    const inPrivateRoot = isWithinRoot(cur, matchedTrustedRoot);
    const st = lstatOrNull(cur);
    if (st !== null) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error("refusing symlink or non-directory ancestor: " + cur);
      }
      if (myUid >= 0 && inPrivateRoot) {
        if (st.uid !== myUid || (st.mode & 0o077) !== 0) {
          throw new Error("refusing shared or non-0700 evaluator output directory: " + cur);
        }
      }
    } else {
      if (!inPrivateRoot) {
        throw new Error("parent of evaluator output root does not exist: " + cur);
      }
      try {
        mkdirSync(cur, { mode: 0o700 });
      } catch (err) {
        const msg: string = (err as Error).message;
        if (!msg.includes("EEXIST")) {
          throw new Error("cannot create evaluator output directory " + cur + ": " + msg);
        }
      }
      const created = lstatSync(cur);
      if (created.isSymbolicLink() || !created.isDirectory()) {
        throw new Error("refusing symlink or non-directory ancestor: " + cur);
      }
      if (myUid >= 0 && (created.uid !== myUid || (created.mode & 0o077) !== 0)) {
        throw new Error("refusing shared or non-0700 evaluator output directory: " + cur);
      }
    }
  }
}

/**
 * Writes `content` to `targetPath` safely without following symlinks at the leaf or any
 * ancestor directory.
 *
 * On Linux with `guest-exec` present, uses real C `openat(O_DIRECTORY|O_NOFOLLOW)` +
 * `mkdirat(0700)` + `fstatat(AT_SYMLINK_NOFOLLOW)` + `openat(O_EXCL|O_NOFOLLOW)` +
 * `renameat`. When `guest-exec` is absent (e.g. non-Linux or missing helper), fails
 * closed on any project or untrusted directory and only permits writes inside a strictly
 * `0700` evaluator-owned directory outside the project tree.
 */
export function writeFileSafeNoFollow(
  targetPath: string,
  content: string,
  rootBoundary: string | null = null,
  helperPathOverride?: string | null,
): string {
  const absTarget = normalizeDarwinSystemPath(resolve(targetPath));
  const absRoot = rootBoundary !== null ? normalizeDarwinSystemPath(resolve(rootBoundary)) : null;
  if (absRoot !== null && !isWithinRoot(absTarget, absRoot)) {
    throw new Error("output path escapes allowed root " + absRoot + ": " + absTarget);
  }
  const leaf = basename(absTarget);
  if (leaf.length === 0 || leaf === "." || leaf === "..") {
    throw new Error("invalid output filename: " + targetPath);
  }

  // Primary path: real C openat(O_DIRECTORY|O_NOFOLLOW) + mkdirat + fstatat + openat(O_EXCL|O_NOFOLLOW) + renameat!
  const helper =
    helperPathOverride !== undefined
      ? (helperPathOverride ?? "")
      : process.platform === "linux"
        ? guestBinaryPath()
        : "";
  if (helper.length > 0) {
    const args: string[] = ["--safe-write", absTarget];
    if (absRoot !== null) {
      args.push("--safe-write-root", absRoot);
    }
    const res = spawnSync(helper, args, {
      input: content,
      encoding: "utf8",
      maxBuffer: 65536,
    });
    if (res.error !== undefined) {
      throw new Error("safe-write helper failed: " + res.error.message);
    }
    if (res.status !== 0) {
      const detail = (res.stderr || res.stdout || "safe-write failed").trim();
      throw new Error(detail);
    }
    return absTarget;
  }

  // Helper absent: NEVER fall back to path-based writes in untrusted/project/shared directories!
  const parentDir = dirname(absTarget);
  validatePrivateEvaluatorDir(parentDir, absRoot);

  const existing = lstatOrNull(absTarget);
  if (existing !== null && (existing.isSymbolicLink() || existing.isDirectory())) {
    throw new Error("refusing to overwrite symlink or directory at " + absTarget);
  }
  const tmpName = ".zero-cov-" + String(process.pid) + "-" + randomBytes(6).toString("hex") + ".tmp";
  const tmpPath = join(parentDir, tmpName);
  let fd = -1;
  try {
    fd = openSync(tmpPath, TEMP_CREATE_FLAGS, 0o600);
    const buf = Buffer.from(content, "utf8");
    let written = 0;
    while (written < buf.length) {
      const n = writeSync(fd, buf, written, buf.length - written);
      if (n <= 0) throw new Error("short write to " + tmpPath);
      written += n;
    }
    closeSync(fd);
    fd = -1;

    const beforeRename = lstatOrNull(absTarget);
    if (beforeRename !== null && (beforeRename.isSymbolicLink() || beforeRename.isDirectory())) {
      throw new Error("refusing to overwrite symlink or directory at " + absTarget);
    }
    renameSync(tmpPath, absTarget);
    return absTarget;
  } catch (err) {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

/** Opens/validates a safe output directory handle for multi-file writers. */
export function openSafeDirFd(
  dir: string,
  rootBoundary: string | null = null,
  helperPathOverride?: string | null,
): SafeDirHandle {
  const normDir = normalizeDarwinSystemPath(resolve(dir));
  const normRoot = rootBoundary !== null ? normalizeDarwinSystemPath(resolve(rootBoundary)) : null;
  if (normRoot !== null && !isWithinRoot(normDir, normRoot)) {
    throw new Error("output directory escapes allowed root " + normRoot + ": " + normDir);
  }
  const helper =
    helperPathOverride !== undefined
      ? (helperPathOverride ?? "")
      : process.platform === "linux"
        ? guestBinaryPath()
        : "";
  if (helper.length === 0) {
    validatePrivateEvaluatorDir(normDir, normRoot);
  }
  return { fd: -1, displayPath: normDir, rootBoundary: normRoot };
}

/** Writes `filename` inside `handle` using `writeFileSafeNoFollow`. */
export function writeFileInSafeDirFd(
  handle: SafeDirHandle,
  filename: string,
  content: string,
  helperPathOverride?: string | null,
): string {
  if (
    filename.length === 0 ||
    filename.includes("/") ||
    filename.includes("\\") ||
    filename === "." ||
    filename === ".."
  ) {
    throw new Error("invalid filename for safe directory write: " + filename);
  }
  return writeFileSafeNoFollow(
    join(handle.displayPath, filename),
    content,
    handle.rootBoundary,
    helperPathOverride,
  );
}

/**
 * Creates a private `0700` scratch directory strictly inside the evaluator-owned coverage root
 * for `projectDir`, so one-step `--fuzz` works even when `guest-exec` is absent.
 */
export function createEvaluatorScratchDir(projectDir: string, prefix: string = "fuzz-"): string {
  const baseDir = defaultEvaluatorCoverageDir(projectDir);
  validatePrivateEvaluatorDir(baseDir, null);
  return mkdtempSync(join(baseDir, prefix));
}

/** Ensures a safe directory exists via `guest-exec --safe-mkdir` on Linux or strict 0700 root validation. */
export function ensureSafeDirNoSymlink(dir: string, rootBoundary: string | null = null): string {
  const normDir = normalizeDarwinSystemPath(resolve(dir));
  const normRoot = rootBoundary !== null ? normalizeDarwinSystemPath(resolve(rootBoundary)) : null;
  if (normRoot !== null && !isWithinRoot(normDir, normRoot)) {
    throw new Error("output directory escapes allowed root " + normRoot + ": " + normDir);
  }
  const helper = process.platform === "linux" ? guestBinaryPath() : "";
  if (helper.length > 0) {
    const args: string[] = ["--safe-mkdir", normDir];
    if (normRoot !== null) args.push("--safe-write-root", normRoot);
    const res = spawnSync(helper, args, { encoding: "utf8", maxBuffer: 65536 });
    if (res.error !== undefined) throw new Error("safe-mkdir helper failed: " + res.error.message);
    if (res.status !== 0) {
      throw new Error((res.stderr || res.stdout || "safe-mkdir failed").trim());
    }
    return normDir;
  }
  validatePrivateEvaluatorDir(normDir, normRoot);
  return normDir;
}
