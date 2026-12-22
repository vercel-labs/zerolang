/**
 * Shared symlink-safe, ancestor-checked file and directory writer for all `zero coverage`
 * outputs (`.covraw.json` counters, merged counters, LCOV tracefiles, listing `.hex` files,
 * and JSON reports).
 *
 * Guarantees:
 * - Walks every path ancestor with `lstatSync` and refuses any symlink in an ancestor or at
 *   the leaf (including broken symlinks).
 * - When `rootDir` is supplied, verifies the resolved real path stays strictly inside the
 *   project or output root.
 * - Stages every write into a fresh random temp file opened with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`
 *   in the validated parent directory, re-checks the destination with `lstatSync`, and atomically
 *   renames it into place.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  lstatSync,
  mkdirSync,
  openSync,
  realpathSync,
  renameSync,
  type Stats,
  unlinkSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join, parse, resolve, sep } from "node:path";

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const EXCLUSIVE_WRITE_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW_FLAG;

/** Returns `lstatSync(path)` or `null` when `path` does not exist (never follows symlinks). */
export function lstatOrNull(path: string): Stats | null {
  try {
    return lstatSync(path);
  } catch {
    return null;
  }
}

/** macOS places `/tmp`, `/var`, and `/etc` as depth-1 system symlinks to `/private/*`. */
function isDarwinSystemLink(p: string): boolean {
  return process.platform === "darwin" && (p === "/tmp" || p === "/var" || p === "/etc");
}

function isWithinRoot(candidate: string, root: string): boolean {
  if (candidate === root) return true;
  const prefix = root.endsWith(sep) ? root : root + sep;
  return candidate.startsWith(prefix);
}

/**
 * Walks every path segment of `dirPath` from the filesystem root, refusing any symlink
 * (except macOS depth-1 system links) or non-directory ancestor, creating missing leaf
 * directories one level at a time, and enforcing `rootDir` containment when provided.
 */
export function ensureSafeDirNoSymlink(dirPath: string, rootDir: string | null = null): string {
  const resolvedDir = resolve(dirPath);
  let realRoot: string | null = null;

  if (rootDir !== null) {
    const resolvedRoot = resolve(rootDir);
    if (!isWithinRoot(resolvedDir, resolvedRoot)) {
      throw new Error("refusing output directory outside root: " + dirPath);
    }
    const rootStat = lstatOrNull(resolvedRoot);
    if (rootStat === null || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new Error("output root must be an existing real directory: " + rootDir);
    }
    realRoot = realpathSync(resolvedRoot);
  }

  const parsed = parse(resolvedDir);
  const rootPart = parsed.root;
  const tail = resolvedDir.slice(rootPart.length);
  const parts = tail.length === 0 ? [] : tail.split(sep).filter((p) => p.length > 0);

  let cur = rootPart;
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i] as string;
    cur = cur.endsWith(sep) ? cur + seg : cur + sep + seg;
    const st = lstatOrNull(cur);
    if (st !== null) {
      if (st.isSymbolicLink()) {
        if (!isDarwinSystemLink(cur)) {
          throw new Error("refusing symlink in path ancestor: " + cur);
        }
      } else if (!st.isDirectory()) {
        throw new Error("path ancestor is not a directory: " + cur);
      }
    } else {
      mkdirSync(cur);
      const created = lstatSync(cur);
      if (created.isSymbolicLink() || !created.isDirectory()) {
        throw new Error("created path is not a real directory: " + cur);
      }
    }
  }

  const realDir = realpathSync(resolvedDir);
  if (realRoot !== null && !isWithinRoot(realDir, realRoot)) {
    throw new Error("resolved directory escapes output root: " + dirPath);
  }
  return realDir;
}

/**
 * Safely writes UTF-8 `content` to `destPath`, refusing any symlink at the leaf or in any
 * ancestor directory, enforcing optional `rootDir` containment, and staging the write via
 * `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` before atomic rename.
 */
export function writeFileSafeNoFollow(
  destPath: string,
  content: string,
  rootDir: string | null = null,
): string {
  const resolvedDest = resolve(destPath);
  const parentDir = dirname(resolvedDest);
  const fileName = basename(resolvedDest);
  if (fileName.length === 0 || fileName === "." || fileName === "..") {
    throw new Error("invalid output filename: " + destPath);
  }

  const realParent = ensureSafeDirNoSymlink(parentDir, rootDir);
  const realDest = join(realParent, fileName);

  if (rootDir !== null) {
    const realRoot = realpathSync(resolve(rootDir));
    if (!isWithinRoot(realDest, realRoot)) {
      throw new Error("refusing to write outside root directory: " + destPath);
    }
  }

  const before = lstatOrNull(realDest);
  if (before !== null && (before.isSymbolicLink() || !before.isFile())) {
    throw new Error("refusing to overwrite symlink or non-regular file: " + destPath);
  }

  const nonce = randomBytes(12).toString("hex");
  const tmpPath = join(realParent, "." + fileName + ".tmp-" + nonce);
  const buf = Buffer.from(content, "utf8");
  let fd = -1;
  try {
    fd = openSync(tmpPath, EXCLUSIVE_WRITE_FLAGS, 0o600);
    let written = 0;
    while (written < buf.length) {
      const n = writeSync(fd, buf, written, buf.length - written);
      if (n <= 0) break;
      written += n;
    }
    closeSync(fd);
    fd = -1;

    const after = lstatOrNull(realDest);
    if (after !== null && (after.isSymbolicLink() || !after.isFile())) {
      throw new Error("refusing to overwrite symlink or non-regular file: " + destPath);
    }
    renameSync(tmpPath, realDest);
    return realDest;
  } catch (err) {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
    try {
      if (lstatOrNull(tmpPath) !== null) unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}
