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
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  type Stats,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { guestBinaryPath } from "../host/guest-exec.ts";

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_DIRECTORY_FLAG: number = process.platform === "win32" ? 0 : constants.O_DIRECTORY;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const DIR_PIN_FLAGS: number = constants.O_RDONLY | O_DIRECTORY_FLAG | O_NOFOLLOW_FLAG;
const FILE_READ_NOFOLLOW_FLAGS: number = constants.O_RDONLY | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;
const HELPER_TIMEOUT_MS = 10_000;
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

/** Returns true when `p` is absolute on POSIX or Windows (leading `/`, `\`, UNC `\\`, or `X:` drive prefix). */
export function isAbsoluteOrDriveQualified(p: string): boolean {
  if (p.length === 0) return false;
  if (p[0] === "/" || p[0] === "\\") return true;
  if (p.length >= 2 && p[1] === ":" && /^[A-Za-z]$/.test(p[0] as string)) return true;
  return isAbsolute(p);
}

/** Extracts normalized volume/root prefix (`"c:"`, `"//host/share"`, `"/"`) or `""` when unrooted. */
function pathVolumePrefix(p: string): string {
  const norm = p.replace(/\\/g, "/");
  if (norm.length >= 2 && norm[1] === ":" && /^[A-Za-z]$/.test(norm[0] as string)) {
    return norm.slice(0, 2).toLowerCase();
  }
  if (norm.startsWith("//")) {
    const rest = norm.slice(2);
    const parts = rest.split("/");
    if (parts.length >= 2 && (parts[0] as string).length > 0 && (parts[1] as string).length > 0) {
      return "//" + (parts[0] as string).toLowerCase() + "/" + (parts[1] as string).toLowerCase();
    }
    return "//";
  }
  if (norm.startsWith("/")) return "/";
  return "";
}

function isWindowsStylePath(p: string): boolean {
  if (p.length >= 2 && p[1] === ":" && /^[A-Za-z]$/.test(p[0] as string)) return true;
  if (p.startsWith("\\\\") || p.startsWith("//")) return true;
  return false;
}

function normalizeForContainment(rawPath: string, platform: string): string {
  if (isWindowsStylePath(rawPath)) {
    const slashed = rawPath.replace(/\\/g, "/");
    const vol = pathVolumePrefix(slashed);
    const rest = slashed.slice(vol.length);
    const parts = rest.split("/");
    const stack: string[] = [];
    for (let i = 0; i < parts.length; i++) {
      const seg = parts[i] as string;
      if (seg === "" || seg === ".") continue;
      if (seg === "..") {
        if (stack.length > 0) stack.pop();
        continue;
      }
      stack.push(seg);
    }
    return stack.length === 0 ? vol + "/" : vol + "/" + stack.join("/");
  }
  return normalizeDarwinSystemPath(resolve(rawPath), platform);
}

function isBareVolumeRoot(norm: string): boolean {
  if (norm === "/" || norm === "\\") return true;
  const vol = pathVolumePrefix(norm);
  if (vol === "" || vol === "/") return norm === "/";
  const trimmed = norm.replace(/\\/g, "/").replace(/\/+$/, "");
  return trimmed.toLowerCase() === vol;
}

/**
 * Returns true iff `candidate` is equal to or strictly inside `root` on the same
 * filesystem volume/drive. Fails closed on cross-drive Windows paths (`D:\...` vs `C:\...`),
 * UNC mismatches, drive-qualified `path.relative()` outputs, and `..` traversal segments.
 */
export function isWithinRoot(candidate: string, root: string): boolean {
  if (candidate.length === 0 || root.length === 0) return false;
  const winMode = isWindowsStylePath(candidate) || isWindowsStylePath(root);
  const normC = winMode ? normalizeForContainment(candidate, "win32") : candidate.replace(/\\/g, "/").replace(/\/+$/, "") || "/";
  const normR = winMode ? normalizeForContainment(root, "win32") : root.replace(/\\/g, "/").replace(/\/+$/, "") || "/";
  const volC = pathVolumePrefix(normC);
  const volR = pathVolumePrefix(normR);
  if (volC === "" || volR === "" || volC !== volR) return false;

  const cmpC = (winMode ? normC.toLowerCase() : normC).replace(/\/+$/, "") || volC;
  const cmpR = (winMode ? normR.toLowerCase() : normR).replace(/\/+$/, "") || volR;
  if (cmpC !== cmpR) {
    const prefix = cmpR.endsWith("/") ? cmpR : cmpR + "/";
    if (!cmpC.startsWith(prefix)) return false;
    const tail = cmpC.slice(prefix.length);
    if (isAbsoluteOrDriveQualified(tail)) return false;
    const segs = tail.split("/");
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i] as string;
      if (s === ".." || s === "." || s.includes(":")) return false;
    }
  }

  if (!winMode || process.platform === "win32") {
    const rel = relative(root, candidate);
    if (rel === "") return true;
    if (
      rel === ".." ||
      rel.startsWith(".." + sep) ||
      rel.startsWith("../") ||
      rel.startsWith("..\\") ||
      isAbsoluteOrDriveQualified(rel)
    ) {
      return false;
    }
  }
  return true;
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
  const norm = normalizeForContainment(absPath, platform);
  const normTmp = normalizeForContainment(tmpdir(), platform);
  const cmpTmp = platform === "win32" ? normTmp.toLowerCase() : normTmp;
  const roots = explicitRoots !== undefined ? explicitRoots : getTrustedEvaluatorRoots(platform);
  for (let i = 0; i < roots.length; i++) {
    const nr = normalizeForContainment(roots[i] as string, platform);
    const cmpNr = platform === "win32" ? nr.toLowerCase() : nr;
    if (isBareVolumeRoot(nr) || cmpNr === cmpTmp) continue;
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

function validatePrivateEvaluatorDir(
  normDir: string,
  normRoot: string | null,
  extraTrustedRoot: string | null = null,
): void {
  if (normRoot !== null) {
    throw new Error(
      "refusing path-based coverage write inside project root without descriptor-anchored guest-exec helper: " +
        normDir,
    );
  }
  const trustedRoots: string[] = [...getTrustedEvaluatorRoots()];
  if (extraTrustedRoot !== null && extraTrustedRoot.length > 0) {
    trustedRoots.push(normalizeDarwinSystemPath(resolve(extraTrustedRoot)));
  }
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
      timeout: HELPER_TIMEOUT_MS,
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

export type SafeDirOptions = {
  helperPathOverride?: string | null;
  extraTrustedRoot?: string | null;
};

/**
 * Ensures `dir` exists without following symlinks, opens it with `O_DIRECTORY | O_NOFOLLOW`,
 * and returns its open descriptor plus `(dev, ino)` identity for subsequent swap checks.
 */
export function pinSafeDirIdentity(
  dir: string,
  rootBoundary: string | null = null,
  options?: SafeDirOptions,
): { path: string; fd: number; dev: number; ino: number } {
  const safePath = ensureSafeDirNoSymlink(dir, rootBoundary, options);
  const fd = openSync(safePath, DIR_PIN_FLAGS);
  try {
    const st = fstatSync(fd);
    if (!st.isDirectory()) {
      throw new Error("coverage directory is not a directory: " + safePath);
    }
    return { path: safePath, fd, dev: st.dev, ino: st.ino };
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
    throw err;
  }
}

/**
 * Re-validates every ancestor of `safePath` without following symlinks and verifies that
 * opening `safePath` with `O_DIRECTORY | O_NOFOLLOW` yields the exact pinned `(dev, ino)`.
 */
export function verifySafeDirIdentity(
  safePath: string,
  rootBoundary: string | null,
  expectedDev: number,
  expectedIno: number,
  options?: SafeDirOptions,
): void {
  ensureSafeDirNoSymlink(safePath, rootBoundary, options);
  const fd = openSync(safePath, DIR_PIN_FLAGS);
  try {
    const st = fstatSync(fd);
    if (!st.isDirectory() || st.dev !== expectedDev || st.ino !== expectedIno) {
      throw new Error("coverage directory identity changed between launches: " + safePath);
    }
  } finally {
    closeSync(fd);
  }
}

/**
 * Moves regular `.covraw.json` files from a pinned staging directory into a pinned destination
 * directory without following symlinks at any ancestor or leaf.
 *
 * On Linux (`guest-exec` present), executes `--safe-flush-cov` so every ancestor walk, `(dev, ino)`
 * and ownership check, `fdopendir`, `openat`, `renameat`, and `unlinkat` happens strictly on
 * verified kernel directory descriptors.
 */
export function flushStagedCoverageDir(opts: {
  stageDir: string;
  stageRoot: string | null;
  stageExtraTrustedRoot?: string | null;
  stageDev: number;
  stageIno: number;
  destDir: string;
  destRoot: string | null;
  destDev: number;
  destIno: number;
  helperPathOverride?: string | null;
}): void {
  const normStage = normalizeDarwinSystemPath(resolve(opts.stageDir));
  const normDest = normalizeDarwinSystemPath(resolve(opts.destDir));
  const normDestRoot = opts.destRoot !== null ? normalizeDarwinSystemPath(resolve(opts.destRoot)) : null;
  if (normDestRoot !== null && !isWithinRoot(normDest, normDestRoot)) {
    throw new Error("destination directory escapes allowed root " + normDestRoot + ": " + normDest);
  }
  const helper =
    opts.helperPathOverride !== undefined
      ? opts.helperPathOverride ?? ""
      : process.platform === "linux"
        ? guestBinaryPath()
        : "";
  if (helper.length > 0) {
    const args: string[] = [
      "--safe-flush-cov",
      normStage,
      "--safe-flush-dest",
      normDest,
      "--safe-flush-stage-id",
      String(opts.stageDev) + ":" + String(opts.stageIno),
      "--safe-flush-dest-id",
      String(opts.destDev) + ":" + String(opts.destIno),
    ];
    if (normDestRoot !== null) {
      args.push("--safe-write-root", normDestRoot);
    }
    const res = spawnSync(helper, args, {
      encoding: "utf8",
      maxBuffer: 65536,
      timeout: HELPER_TIMEOUT_MS,
    });
    if (res.error !== undefined) throw new Error("safe-flush-cov helper failed: " + res.error.message);
    if (res.status !== 0) {
      throw new Error((res.stderr || res.stdout || "safe-flush-cov failed").trim());
    }
    return;
  }

  // Non-Linux / helper-absent fallback: re-verify pinned (dev, ino), ownership, and private 0700 mode
  // on both stageDir and destDir before touching any entry.
  const stageVerifyOpts: SafeDirOptions = {
    helperPathOverride: helper,
    extraTrustedRoot: opts.stageExtraTrustedRoot ?? null,
  };
  const destVerifyOpts: SafeDirOptions = { helperPathOverride: helper };
  verifySafeDirIdentity(normStage, opts.stageRoot, opts.stageDev, opts.stageIno, stageVerifyOpts);
  verifySafeDirIdentity(normDest, normDestRoot, opts.destDev, opts.destIno, destVerifyOpts);
  const names = readdirSync(normStage).slice().sort();
  for (let i = 0; i < names.length; i++) {
    const name = names[i] as string;
    if (!name.endsWith(".covraw.json")) continue;
    verifySafeDirIdentity(normStage, opts.stageRoot, opts.stageDev, opts.stageIno, stageVerifyOpts);
    const srcPath = join(normStage, name);
    const preSt: Stats = lstatSync(srcPath);
    if (!preSt.isFile()) {
      throw new Error("refusing symlink, FIFO, or non-regular staged coverage entry: " + name);
    }
    const fd: number = openSync(srcPath, FILE_READ_NOFOLLOW_FLAGS);
    let text = "";
    try {
      const st: Stats = fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1 || st.size > 16 * 1024 * 1024) {
        throw new Error("refusing non-regular, hardlinked, or oversized staged coverage file: " + name);
      }
      const chunks: Buffer[] = [];
      const buf = Buffer.alloc(65536);
      let total = 0;
      for (;;) {
        const nr: number = readSync(fd, buf, 0, buf.length, null);
        if (nr <= 0) break;
        total += nr;
        if (total > 16 * 1024 * 1024) {
          throw new Error("staged coverage file exceeds 16 MiB limit: " + name);
        }
        chunks.push(Buffer.from(buf.subarray(0, nr)));
      }
      text = Buffer.concat(chunks).toString("utf8");
    } finally {
      closeSync(fd);
    }
    writeFileSafeNoFollow(join(normDest, name), text, normDestRoot, helper);
    verifySafeDirIdentity(normStage, opts.stageRoot, opts.stageDev, opts.stageIno, stageVerifyOpts);
    unlinkSync(srcPath);
  }
}

/** Ensures a safe directory exists via `guest-exec --safe-mkdir` on Linux or strict 0700 root validation. */
export function ensureSafeDirNoSymlink(
  dir: string,
  rootBoundary: string | null = null,
  options?: SafeDirOptions,
): string {
  const normDir = normalizeDarwinSystemPath(resolve(dir));
  const normRoot = rootBoundary !== null ? normalizeDarwinSystemPath(resolve(rootBoundary)) : null;
  const normExtraTrusted =
    options?.extraTrustedRoot !== undefined && options.extraTrustedRoot !== null && options.extraTrustedRoot.length > 0
      ? normalizeDarwinSystemPath(resolve(options.extraTrustedRoot))
      : null;
  if (normRoot !== null && !isWithinRoot(normDir, normRoot)) {
    throw new Error("output directory escapes allowed root " + normRoot + ": " + normDir);
  }
  if (normExtraTrusted !== null && !isWithinRoot(normDir, normExtraTrusted)) {
    throw new Error("output directory escapes allowed root " + normExtraTrusted + ": " + normDir);
  }
  const helper =
    options?.helperPathOverride !== undefined
      ? (options.helperPathOverride ?? "")
      : process.platform === "linux"
        ? guestBinaryPath()
        : "";
  if (helper.length > 0) {
    const args: string[] = ["--safe-mkdir", normDir];
    const helperRoot = normRoot ?? normExtraTrusted;
    if (helperRoot !== null) args.push("--safe-write-root", helperRoot);
    const res = spawnSync(helper, args, { encoding: "utf8", maxBuffer: 65536, timeout: HELPER_TIMEOUT_MS });
    if (res.error !== undefined) throw new Error("safe-mkdir helper failed: " + res.error.message);
    if (res.status !== 0) {
      throw new Error((res.stderr || res.stdout || "safe-mkdir failed").trim());
    }
    return normDir;
  }
  validatePrivateEvaluatorDir(normDir, normRoot, normExtraTrusted);
  return normDir;
}
