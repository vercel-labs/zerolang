/**
 * Shared fd-anchored, symlink-safe file and directory writer for all `zero coverage`
 * outputs (`.covraw.json` counters, merged counters, LCOV tracefiles, listing `.hex` files,
 * and JSON reports).
 *
 * Guarantees:
 * - On Linux (`/proc/self/fd` available): walks every ancestor segment from `/` (or from
 *   `rootDir` when supplied) opening each directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`
 *   through `/proc/self/fd/<curFd>/<seg>`, creates missing directories via `/proc/self/fd/<curFd>/<seg>`
 *   (handling concurrent `EEXIST` and re-opening with `O_DIRECTORY | O_NOFOLLOW`), reads the
 *   display label directly from `readlinkSync("/proc/self/fd/<dirFd>")`, and performs leaf symlink
 *   rejection, temp-file creation (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`), atomic rename,
 *   and cleanup exclusively through `/proc/self/fd/<dirFd>/<name>`. Zero checked absolute paths
 *   are ever reused after validation.
 * - On platforms without `/proc/self/fd` (e.g. macOS): fails closed unless the target lies
 *   strictly inside a trusted evaluator-owned output root (`tmpdir()`, `~/.zerolang/coverage`,
 *   or `ZERO_COVERAGE_TRUSTED_DIR`), with every segment below that root verified symlink-free,
 *   owned by the current UID, non-group/world-writable, and `(dev, ino)`-pinned to an open
 *   `O_DIRECTORY | O_NOFOLLOW` directory descriptor.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readlinkSync,
  realpathSync,
  renameSync,
  type Stats,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, parse, resolve, sep } from "node:path";

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_DIRECTORY_FLAG: number = process.platform === "win32" ? 0 : constants.O_DIRECTORY;
const DIR_ROOT_OPEN_FLAGS: number = constants.O_RDONLY | O_DIRECTORY_FLAG;
const DIR_OPEN_FLAGS: number = constants.O_RDONLY | O_DIRECTORY_FLAG | O_NOFOLLOW_FLAG;
const EXCLUSIVE_WRITE_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW_FLAG;

export type SafeDirHandle = {
  /** Open `O_DIRECTORY | O_NOFOLLOW` descriptor pinning the directory inode (`-1` on Windows). */
  fd: number;
  /** Canonical display path of the directory (never re-traversed on Linux). */
  realPath: string;
};

/** Returns `lstatSync(path)` or `null` when `path` does not exist (never follows symlinks). */
export function lstatOrNull(path: string): Stats | null {
  try {
    return lstatSync(path);
  } catch {
    return null;
  }
}

/**
 * Normalizes macOS depth-1 system symlinks (`/tmp`, `/var`, `/etc`) to `/private/*` so
 * canonicalized roots and lexical paths agree on macOS without allowing user symlinks.
 */
export function normalizeDarwinSystemPath(p: string, platform: string = process.platform): string {
  if (platform !== "darwin") return p;
  if (p === "/tmp" || p.startsWith("/tmp/")) return "/private" + p;
  if (p === "/var" || p.startsWith("/var/")) return "/private" + p;
  if (p === "/etc" || p.startsWith("/etc/")) return "/private" + p;
  return p;
}

function isWithinRoot(candidate: string, root: string): boolean {
  if (candidate === root) return true;
  const prefix = root.endsWith(sep) ? root : root + sep;
  return candidate.startsWith(prefix);
}

/** Returns the trusted evaluator-owned output roots allowed on non-Linux hosts without `/proc/self/fd`. */
export function trustedEvaluatorOutputRoots(platform: string = process.platform): string[] {
  const roots: string[] = [];
  roots.push(normalizeDarwinSystemPath(resolve(tmpdir()), platform));
  roots.push(normalizeDarwinSystemPath(resolve(join(homedir(), ".zerolang", "coverage")), platform));
  const extra = process.env["ZERO_COVERAGE_TRUSTED_DIR"];
  if (extra !== undefined && extra.trim().length > 0) {
    roots.push(normalizeDarwinSystemPath(resolve(extra.trim()), platform));
  }
  return roots;
}

/**
 * Returns true when `candidatePath` lies strictly inside one of the trusted evaluator-owned
 * output roots (used to fail closed on platforms lacking Linux `/proc/self/fd` fd-anchoring).
 */
export function isTrustedEvaluatorRootPath(
  candidatePath: string,
  platform: string = process.platform,
  roots: readonly string[] | null = null,
): boolean {
  const norm = normalizeDarwinSystemPath(resolve(candidatePath), platform);
  const allowed = roots !== null ? roots : trustedEvaluatorOutputRoots(platform);
  for (let i = 0; i < allowed.length; i++) {
    const r = normalizeDarwinSystemPath(resolve(allowed[i] as string), platform);
    if (isWithinRoot(norm, r)) return true;
  }
  return false;
}

function splitPathSegments(absPath: string): { rootPart: string; parts: string[] } {
  const parsed = parse(absPath);
  const rootPart = parsed.root;
  const tail = absPath.slice(rootPart.length);
  const parts: string[] = [];
  if (tail.length > 0) {
    const raw = tail.split(sep);
    for (let i = 0; i < raw.length; i++) {
      const seg = raw[i] as string;
      if (seg.length > 0) parts.push(seg);
    }
  }
  return { rootPart, parts };
}

function closeQuietly(fd: number): void {
  if (fd < 0) return;
  try {
    closeSync(fd);
  } catch {
    // ignore close failure
  }
}

/**
 * Walks `parts` step by step on Linux relative to `startFd` using `/proc/self/fd/<curFd>/<seg>`
 * with `O_DIRECTORY | O_NOFOLLOW`. Creates missing directories one segment at a time (handling
 * concurrent `EEXIST`) and immediately re-opens them with `O_DIRECTORY | O_NOFOLLOW`.
 */
function walkLinuxDirFd(startFd: number, parts: readonly string[], createMissing: boolean): number {
  let curFd = startFd;
  try {
    for (let i = 0; i < parts.length; i++) {
      const seg = parts[i] as string;
      if (seg === "." || seg === ".." || seg.indexOf("/") >= 0 || seg.indexOf("\0") >= 0) {
        throw new Error("unsafe path segment: " + seg);
      }
      const nextAt = "/proc/self/fd/" + String(curFd) + "/" + seg;
      let nextFd = -1;
      try {
        nextFd = openSync(nextAt, DIR_OPEN_FLAGS);
      } catch (err) {
        const msg: string = (err as Error).message;
        if (createMissing && msg.indexOf("ENOENT") >= 0) {
          try {
            mkdirSync(nextAt, 0o700);
          } catch (mkErr) {
            if ((mkErr as Error).message.indexOf("EEXIST") < 0) {
              throw mkErr;
            }
          }
          // Always re-open with O_DIRECTORY | O_NOFOLLOW so any symlink planted in the race fails closed.
          nextFd = openSync(nextAt, DIR_OPEN_FLAGS);
        } else if (msg.indexOf("ELOOP") >= 0 || msg.indexOf("ENOTDIR") >= 0) {
          throw new Error("refusing symlink or non-directory ancestor segment '" + seg + "': " + msg);
        } else {
          throw err;
        }
      }
      closeQuietly(curFd);
      curFd = nextFd;
    }
    return curFd;
  } catch (err) {
    closeQuietly(curFd);
    throw err;
  }
}

/**
 * Walks every path segment of `dirPath`, opening each ancestor with `O_DIRECTORY | O_NOFOLLOW`
 * (anchored strictly to directory fds on Linux via `/proc/self/fd/<fd>/<seg>`, and failing
 * closed on non-Linux hosts outside trusted evaluator-owned output roots).
 */
export function openSafeDirFd(dirPath: string, rootDir: string | null = null): SafeDirHandle {
  const normDir = normalizeDarwinSystemPath(resolve(dirPath));

  if (process.platform === "linux") {
    if (rootDir !== null) {
      const normRoot = normalizeDarwinSystemPath(resolve(rootDir));
      if (!isWithinRoot(normDir, normRoot)) {
        throw new Error("refusing output directory outside root: " + dirPath);
      }
      const rootSplit = splitPathSegments(normRoot);
      const slashFd: number = openSync(rootSplit.rootPart, DIR_ROOT_OPEN_FLAGS);
      const rootFd: number = walkLinuxDirFd(slashFd, rootSplit.parts, false);
      const relTail: string =
        normDir === normRoot
          ? ""
          : normDir.slice(normRoot.endsWith(sep) ? normRoot.length : normRoot.length + 1);
      const relParts: string[] = [];
      if (relTail.length > 0) {
        const rawRel = relTail.split(sep);
        for (let i = 0; i < rawRel.length; i++) {
          const seg = rawRel[i] as string;
          if (seg.length > 0) relParts.push(seg);
        }
      }
      const finalFd: number = walkLinuxDirFd(rootFd, relParts, true);
      const realPath: string = readlinkSync("/proc/self/fd/" + String(finalFd));
      return { fd: finalFd, realPath };
    }
    const dirSplit = splitPathSegments(normDir);
    const slashFd: number = openSync(dirSplit.rootPart, DIR_ROOT_OPEN_FLAGS);
    const finalFd: number = walkLinuxDirFd(slashFd, dirSplit.parts, true);
    const realPath: string = readlinkSync("/proc/self/fd/" + String(finalFd));
    return { fd: finalFd, realPath };
  }

  // Non-Linux hosts lack `/proc/self/fd` fd-relative openat/renameat in Node's `node:fs`.
  // Fail closed unless writing strictly inside a trusted evaluator-owned output root.
  const trustedRoots = trustedEvaluatorOutputRoots();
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
      "refusing coverage write outside trusted evaluator-owned output directory on platform without /proc/self/fd: " +
        dirPath,
    );
  }

  let realRoot: string | null = null;
  if (rootDir !== null) {
    const normRoot: string = normalizeDarwinSystemPath(resolve(rootDir));
    if (!isWithinRoot(normDir, normRoot)) {
      throw new Error("refusing output directory outside root: " + dirPath);
    }
    const rootStat = lstatOrNull(normRoot);
    if (rootStat === null || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new Error("output root must be an existing real directory: " + rootDir);
    }
    realRoot = realpathSync(normRoot);
  }

  const split = splitPathSegments(normDir);
  const myUid: number = typeof process.getuid === "function" ? process.getuid() : -1;
  let cur: string = split.rootPart;
  for (let i = 0; i < split.parts.length; i++) {
    const seg = split.parts[i] as string;
    cur = cur.endsWith(sep) ? cur + seg : cur + sep + seg;
    const st = lstatOrNull(cur);
    if (st !== null) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error("refusing symlink or non-directory ancestor: " + cur);
      }
      if (myUid >= 0 && cur !== matchedTrustedRoot && isWithinRoot(cur, matchedTrustedRoot)) {
        if (st.uid !== myUid || (st.mode & 0o022) !== 0) {
          throw new Error("refusing shared or untrusted output directory ancestor: " + cur);
        }
      }
    } else {
      try {
        mkdirSync(cur, 0o700);
      } catch (mkErr) {
        if ((mkErr as Error).message.indexOf("EEXIST") < 0) {
          throw mkErr;
        }
      }
      const created = lstatSync(cur);
      if (created.isSymbolicLink() || !created.isDirectory()) {
        throw new Error("refusing symlink or non-directory ancestor: " + cur);
      }
      if (myUid >= 0 && cur !== matchedTrustedRoot && isWithinRoot(cur, matchedTrustedRoot)) {
        if (created.uid !== myUid || (created.mode & 0o022) !== 0) {
          throw new Error("refusing shared or untrusted output directory ancestor: " + cur);
        }
      }
    }
  }

  const realPath: string = realpathSync(normDir);
  if (realRoot !== null && !isWithinRoot(realPath, realRoot)) {
    throw new Error("resolved directory escapes output root: " + dirPath);
  }
  const fd: number = process.platform === "win32" ? -1 : openSync(realPath, DIR_OPEN_FLAGS);
  return { fd, realPath };
}

/**
 * Validates and ensures `dirPath` is a safe symlink-free directory, returning its canonical path.
 */
export function ensureSafeDirNoSymlink(dirPath: string, rootDir: string | null = null): string {
  const handle = openSafeDirFd(dirPath, rootDir);
  closeQuietly(handle.fd);
  return handle.realPath;
}

/**
 * Writes UTF-8 `content` to `fileName` directly inside an already-pinned `SafeDirHandle`.
 * On Linux, every syscall operates exclusively through `/proc/self/fd/<dirFd>/<name>` so
 * zero ancestor path strings are ever re-traversed after `openSafeDirFd`.
 */
export function writeFileInSafeDirFd(
  dir: SafeDirHandle,
  fileName: string,
  content: string,
): string {
  if (
    fileName.length === 0 ||
    fileName === "." ||
    fileName === ".." ||
    fileName.indexOf("/") >= 0 ||
    fileName.indexOf("\\") >= 0 ||
    fileName.indexOf("\0") >= 0
  ) {
    throw new Error("invalid output filename: " + fileName);
  }

  const opBase =
    process.platform === "linux" && dir.fd >= 0
      ? "/proc/self/fd/" + String(dir.fd)
      : dir.realPath;
  const destAt = opBase + "/" + fileName;
  const returnPath = join(dir.realPath, fileName);

  if (process.platform !== "linux" && dir.fd >= 0) {
    const fdStat = fstatSync(dir.fd);
    const pathStat = lstatSync(dir.realPath);
    if (pathStat.isSymbolicLink() || pathStat.dev !== fdStat.dev || pathStat.ino !== fdStat.ino) {
      throw new Error("directory changed concurrently during write: " + dir.realPath);
    }
  }

  const before = lstatOrNull(destAt);
  if (before !== null && (before.isSymbolicLink() || !before.isFile())) {
    throw new Error("refusing to overwrite symlink or non-regular file: " + returnPath);
  }

  const nonce = randomBytes(12).toString("hex");
  const tmpName = "." + fileName + ".tmp-" + nonce;
  const tmpAt = opBase + "/" + tmpName;
  const buf = Buffer.from(content, "utf8");
  let fd = -1;
  try {
    fd = openSync(tmpAt, EXCLUSIVE_WRITE_FLAGS, 0o600);
    let written = 0;
    while (written < buf.length) {
      const n = writeSync(fd, buf, written, buf.length - written);
      if (n <= 0) break;
      written += n;
    }
    closeSync(fd);
    fd = -1;

    if (process.platform !== "linux" && dir.fd >= 0) {
      const fdStat = fstatSync(dir.fd);
      const pathStat = lstatSync(dir.realPath);
      if (pathStat.isSymbolicLink() || pathStat.dev !== fdStat.dev || pathStat.ino !== fdStat.ino) {
        throw new Error("directory changed concurrently before rename: " + dir.realPath);
      }
    }

    const after = lstatOrNull(destAt);
    if (after !== null && (after.isSymbolicLink() || !after.isFile())) {
      throw new Error("refusing to overwrite symlink or non-regular file: " + returnPath);
    }
    renameSync(tmpAt, destAt);
    return returnPath;
  } catch (err) {
    closeQuietly(fd);
    try {
      if (lstatOrNull(tmpAt) !== null) unlinkSync(tmpAt);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

/**
 * Safely writes UTF-8 `content` to `destPath` using an fd-anchored directory walk
 * (`O_DIRECTORY | O_NOFOLLOW`), refusing any symlink at the leaf or in any ancestor,
 * enforcing optional `rootDir` containment, and staging via `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`.
 */
export function writeFileSafeNoFollow(
  destPath: string,
  content: string,
  rootDir: string | null = null,
): string {
  const normDest = normalizeDarwinSystemPath(resolve(destPath));
  const parentDir = dirname(normDest);
  const fileName = basename(normDest);
  const dirHandle = openSafeDirFd(parentDir, rootDir);
  try {
    return writeFileInSafeDirFd(dirHandle, fileName, content);
  } finally {
    closeQuietly(dirHandle.fd);
  }
}
