/**
 * Symlink-safe, owner-verified directory, key, lockfile, and atomic staging I/O for
 * the authenticated verify cache (`src/verify/cache.ts`).
 *
 * Strictly zero `src/experimental/` imports so stable verifier code remains isolated.
 * Every cache directory and file open uses `O_NOFOLLOW` + descriptor `fstatSync` checks
 * (`uid === geteuid()` and `(mode & 0o077) === 0`) on POSIX, refuses any path resolving
 * inside an active project or git checkout, and bounds peak staging disk to a single
 * fixed `.verify-v3.staging` file per cache directory.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeSync,
  type Stats,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";

import { asObj, asSafeInt, objGet, parseJson } from "../catalog/json.ts";

/** Environment override for the cache HMAC key path (used by isolated tests). */
export const CACHE_KEY_PATH_ENV = "ZEROLANG_CACHE_KEY_FILE";
/** Environment override for the verify cache directory (must remain outside any project/repo). */
export const CACHE_DIR_ENV = "ZERO_CACHE_DIR";

export const VERIFY_CACHE_FILENAME = "verify-v3.cache";
export const VERIFY_CACHE_LOCK_FILENAME = ".verify-v3.lock";
export const VERIFY_CACHE_STAGING_FILENAME = ".verify-v3.staging";

const LOCK_STALE_MS = 30_000;
const MAX_KEY_FILE_BYTES = 1024;
const MAX_LOCK_FILE_BYTES = 512;

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_DIRECTORY_FLAG: number = process.platform === "win32" ? 0 : constants.O_DIRECTORY;
const DIR_PIN_FLAGS: number = constants.O_RDONLY | O_DIRECTORY_FLAG | O_NOFOLLOW_FLAG;
const FILE_READ_FLAGS: number = constants.O_RDONLY | O_NOFOLLOW_FLAG;
const FILE_CREATE_EXCL_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW_FLAG;

function currentPosixUid(): number {
  return process.platform !== "win32" && typeof process.getuid === "function" ? process.getuid() : -1;
}

function isOwnerPrivateMode(st: Stats): boolean {
  const uid = currentPosixUid();
  if (uid < 0) return true;
  if (st.uid !== uid) return false;
  return (st.mode & 0o077) === 0;
}

function readBoundedFromFd(fd: number, maxBytes: number): Buffer | null {
  const buf = Buffer.allocUnsafe(maxBytes + 1);
  let total = 0;
  while (total <= maxBytes) {
    const n = readSync(fd, buf, total, maxBytes + 1 - total, null);
    if (n <= 0) break;
    total += n;
  }
  if (total > maxBytes) {
    return null;
  }
  return buf.subarray(0, total);
}

/**
 * Resolves `target` via `realpathSync`, walking up to the nearest existing ancestor
 * when `target` does not yet exist so symlinked parents are canonicalized accurately.
 */
export function resolveCanonicalPath(target: string): string {
  const abs = resolve(target);
  try {
    return realpathSync(abs);
  } catch {
    // Walk up until an existing ancestor resolves.
    const tail: string[] = [];
    let cur = abs;
    while (true) {
      const parent = dirname(cur);
      if (parent === cur) return abs;
      tail.push(cur.slice(parent.length).replace(/^[/\\]+/, ""));
      cur = parent;
      try {
        const realAnc = realpathSync(cur);
        tail.reverse();
        return join(realAnc, ...tail);
      } catch {
        // continue walking up
      }
    }
  }
}

/** Returns true when `candidate` equals `root` or lies strictly inside `root`. */
export function pathIsInsideOrEqual(candidate: string, root: string): boolean {
  const c = resolveCanonicalPath(candidate);
  const r = resolveCanonicalPath(root);
  if (c === r) return true;
  const prefix = r.endsWith(sep) ? r : r + sep;
  return c.startsWith(prefix);
}

/** Walks upward from `startDir` to find the enclosing git checkout root (`.git`), if any. */
export function findEnclosingGitRoot(startDir: string): string | null {
  let cur = resolve(startDir);
  while (true) {
    if (existsSync(join(cur, ".git"))) {
      return cur;
    }
    const parent = dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

/** Returns true if `candidate` resolves inside any blocked project or git root. */
export function isPathInsideBlockedRoots(
  candidate: string,
  blockedRoots: readonly string[],
): boolean {
  for (let i = 0; i < blockedRoots.length; i++) {
    const root = blockedRoots[i] as string;
    if (root.length > 0 && pathIsInsideOrEqual(candidate, root)) {
      return true;
    }
  }
  return false;
}

/**
 * Default per-user verify cache directory outside every project checkout:
 * - Linux: `$XDG_CACHE_HOME/zerolang` (when absolute), else `~/.cache/zerolang`
 * - macOS: `~/Library/Caches/zerolang`
 * - Windows: `null` (disabled by default; `guest-exec-win32` lacks OS I/O sandboxing and `O_NOFOLLOW`)
 */
export function defaultVerifyCacheDir(platform: string = process.platform): string | null {
  if (platform === "win32") return null;
  if (platform === "darwin") {
    return join(homedir(), "Library", "Caches", "zerolang");
  }
  const xdg = process.env.XDG_CACHE_HOME;
  if (xdg !== undefined && xdg.length > 0 && isAbsolute(xdg)) {
    return join(xdg, "zerolang");
  }
  return join(homedir(), ".cache", "zerolang");
}

/** Path to the dedicated verify cache HMAC key (`ZEROLANG_CACHE_KEY_FILE` or `~/.zerolang/cache-key`). */
export function verifyCacheKeyPath(): string {
  const fromEnv = process.env[CACHE_KEY_PATH_ENV];
  if (fromEnv !== undefined && fromEnv.length > 0) {
    return resolve(fromEnv);
  }
  return join(homedir(), ".zerolang", "cache-key");
}

/**
 * Verifies an existing directory via `open(O_DIRECTORY | O_NOFOLLOW)` + `fstatSync`,
 * creating it with mode `0700` when absent. Fails closed on symlinks, wrong owner,
 * or group/world permissions (`(mode & 0o077) !== 0`).
 */
export function ensureSafePrivateDir(dirPath: string): { ok: true; path: string } | { ok: false; reason: string } {
  const abs = resolve(dirPath);
  // Check whether leaf already exists as a symlink before mkdirSync.
  try {
    const lst = lstatSync(abs);
    if (lst.isSymbolicLink()) {
      return { ok: false, reason: `refusing symlink directory: ${abs}` };
    }
    if (!lst.isDirectory()) {
      return { ok: false, reason: `not a directory: ${abs}` };
    }
  } catch {
    try {
      mkdirSync(abs, { recursive: true, mode: 0o700 });
    } catch {
      return { ok: false, reason: `cannot create directory ${abs}` };
    }
  }

  if (process.platform === "win32") {
    return { ok: true, path: abs };
  }

  let fd = -1;
  try {
    fd = openSync(abs, DIR_PIN_FLAGS);
    const st = fstatSync(fd);
    if (!st.isDirectory()) {
      return { ok: false, reason: `not a directory: ${abs}` };
    }
    if (!isOwnerPrivateMode(st)) {
      return {
        ok: false,
        reason: `directory ${abs} must be owned by current user with mode 0700`,
      };
    }
    return { ok: true, path: abs };
  } catch {
    return { ok: false, reason: `cannot verify directory ${abs}` };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

/**
 * Reads a regular file via `O_NOFOLLOW` + `fstatSync`, enforcing owner, `0600` (no group/world bits),
 * and a hard byte cap before allocating the buffer. Returns `null` when missing or rejected.
 */
export function readSafePrivateFile(
  filePath: string,
  maxBytes: number,
): { ok: true; data: Buffer } | { ok: false; missing: boolean; reason: string } {
  let fd = -1;
  try {
    fd = openSync(filePath, FILE_READ_FLAGS);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, missing: false, reason: `not a regular file: ${filePath}` };
    }
    if (!isOwnerPrivateMode(st)) {
      return { ok: false, missing: false, reason: `insecure ownership/permissions on ${filePath}` };
    }
    if (st.size > maxBytes) {
      return { ok: false, missing: false, reason: `file exceeds ${String(maxBytes)} B cap: ${filePath}` };
    }
    const data = readBoundedFromFd(fd, maxBytes);
    if (data === null) {
      return { ok: false, missing: false, reason: `file grew past ${String(maxBytes)} B cap: ${filePath}` };
    }
    return { ok: true, data };
  } catch {
    try {
      lstatSync(filePath);
      return { ok: false, missing: false, reason: `cannot open ${filePath}` };
    } catch {
      return { ok: false, missing: true, reason: "missing" };
    }
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Reads the cache HMAC key without creating it (`O_NOFOLLOW` + `fstatSync` + `0600` check).
 * Returns `null` when missing, empty, symlinked, or insecurely permissioned.
 */
export function readVerifyCacheKey(
  blockedRoots: readonly string[] = [],
  keyPathOverride?: string,
): string | null {
  const keyPath = keyPathOverride !== undefined ? resolve(keyPathOverride) : verifyCacheKeyPath();
  if (isPathInsideBlockedRoots(keyPath, blockedRoots)) {
    return null;
  }
  const dirCheck = verifyExistingSafeDir(dirname(keyPath));
  if (!dirCheck) return null;
  const read = readSafePrivateFile(keyPath, MAX_KEY_FILE_BYTES);
  if (!read.ok) return null;
  const text = read.data.toString("utf8").trim();
  return text.length >= 32 ? text : null;
}

function verifyExistingSafeDir(dirPath: string): boolean {
  if (process.platform === "win32") return existsSync(dirPath);
  let fd = -1;
  try {
    fd = openSync(dirPath, DIR_PIN_FLAGS);
    const st = fstatSync(fd);
    return st.isDirectory() && isOwnerPrivateMode(st);
  } catch {
    return false;
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Opens or creates the dedicated 32-byte random cache HMAC key at `~/.zerolang/cache-key`
 * (`0700` dir, `0600` file, `O_CREAT | O_EXCL | O_NOFOLLOW` + `fchmodSync`).
 * Fails closed (`null`) if the path lies inside a blocked project/repo root or fails safety checks.
 */
export function openVerifyCacheKey(
  blockedRoots: readonly string[] = [],
  keyPathOverride?: string,
): string | null {
  const keyPath = keyPathOverride !== undefined ? resolve(keyPathOverride) : verifyCacheKeyPath();
  if (isPathInsideBlockedRoots(keyPath, blockedRoots)) {
    return null;
  }
  const existing = readVerifyCacheKey(blockedRoots, keyPath);
  if (existing !== null) return existing;

  const dirRes = ensureSafePrivateDir(dirname(keyPath));
  if (!dirRes.ok) return null;

  const keyHex = randomBytes(32).toString("hex");
  let fd = -1;
  try {
    fd = openSync(keyPath, FILE_CREATE_EXCL_FLAGS, 0o600);
    if (process.platform !== "win32") {
      fchmodSync(fd, 0o600);
    }
    writeSync(fd, Buffer.from(keyHex + "\n", "utf8"));
    return keyHex;
  } catch {
    return readVerifyCacheKey(blockedRoots, keyPath);
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function isPidDead(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return true;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    const msg = (err as Error).message;
    return msg.indexOf("ESRCH") >= 0;
  }
}

function tryReclaimStaleLock(lockPath: string, nowMs: number): boolean {
  let fd = -1;
  try {
    fd = openSync(lockPath, FILE_READ_FLAGS);
    const st = fstatSync(fd);
    if (!st.isFile() || !isOwnerPrivateMode(st)) {
      return false;
    }
    if (st.size > MAX_LOCK_FILE_BYTES) {
      if (nowMs - st.mtimeMs > LOCK_STALE_MS) {
        unlinkSync(lockPath);
        return true;
      }
      return false;
    }
    const rawBuf = readBoundedFromFd(fd, MAX_LOCK_FILE_BYTES);
    let stale = false;
    if (rawBuf !== null) {
      const parsed = parseJson(rawBuf.toString("utf8").trim());
      const obj = parsed.ok ? asObj(parsed.value) : null;
      if (obj !== null) {
        const pidV = objGet(obj, "pid");
        const tsV = objGet(obj, "createdAtMs");
        const pid = pidV !== null ? (asSafeInt(pidV) ?? -1) : -1;
        const createdAtMs = tsV !== null ? (asSafeInt(tsV) ?? 0) : 0;
        if (isPidDead(pid) || nowMs - createdAtMs > LOCK_STALE_MS) {
          stale = true;
        }
      } else if (nowMs - st.mtimeMs > LOCK_STALE_MS) {
        stale = true;
      }
    } else if (nowMs - st.mtimeMs > LOCK_STALE_MS) {
      stale = true;
    }
    if (stale) {
      unlinkSync(lockPath);
      return true;
    }
    return false;
  } catch {
    try {
      lstatSync(lockPath);
      return false;
    } catch {
      return true;
    }
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Acquires the nonblocking `O_EXCL` cache lockfile (reclaiming dead-PID or >30 s stale locks),
 * executes `fn` with the verified cache directory, and releases the lockfile in `finally`.
 * Returns `false` when the lock is actively held by another live process or directory checks fail.
 */
export function withVerifyCacheLock(
  cacheDir: string,
  fn: (safeDir: string) => void,
  nowMs: number = Date.now(),
): boolean {
  const dirRes = ensureSafePrivateDir(cacheDir);
  if (!dirRes.ok) return false;

  const lockPath = join(dirRes.path, VERIFY_CACHE_LOCK_FILENAME);
  const acquire = (): boolean => {
    let fd = -1;
    try {
      fd = openSync(lockPath, FILE_CREATE_EXCL_FLAGS, 0o600);
      if (process.platform !== "win32") {
        fchmodSync(fd, 0o600);
      }
      const body = JSON.stringify({ pid: process.pid, createdAtMs: nowMs }) + "\n";
      writeSync(fd, Buffer.from(body, "utf8"));
      return true;
    } catch {
      return false;
    } finally {
      if (fd >= 0) {
        try {
          closeSync(fd);
        } catch {
          // ignore
        }
      }
    }
  };

  let locked = acquire();
  if (!locked && tryReclaimStaleLock(lockPath, nowMs)) {
    locked = acquire();
  }
  if (!locked) return false;

  try {
    fn(dirRes.path);
    return true;
  } finally {
    try {
      unlinkSync(lockPath);
    } catch {
      // ignore unlock error
    }
  }
}

/**
 * Atomically replaces `verify-v3.cache` using the single fixed `.verify-v3.staging` file
 * (bounded peak disk <= 2 × cap), `O_CREAT | O_EXCL | O_NOFOLLOW`, `fchmodSync(0o600)`, and `renameSync`.
 * Must be called while holding `withVerifyCacheLock`.
 */
export function writeSafeCacheAtomically(safeDir: string, data: Buffer): boolean {
  const stagingPath = join(safeDir, VERIFY_CACHE_STAGING_FILENAME);
  const targetPath = join(safeDir, VERIFY_CACHE_FILENAME);
  // Clean any leftover fixed staging file before writing.
  let stagingExists = false;
  try {
    const lst = lstatSync(stagingPath);
    stagingExists = true;
    if (lst.isSymbolicLink() || lst.isFile()) {
      unlinkSync(stagingPath);
    } else {
      return false;
    }
  } catch {
    if (stagingExists) return false;
  }

  let fd = -1;
  try {
    fd = openSync(stagingPath, FILE_CREATE_EXCL_FLAGS, 0o600);
    if (process.platform !== "win32") {
      fchmodSync(fd, 0o600);
    }
    let written = 0;
    while (written < data.length) {
      const n = writeSync(fd, data, written, data.length - written);
      if (n <= 0) return false;
      written += n;
    }
    closeSync(fd);
    fd = -1;

    // Refuse replacing a symlink at targetPath.
    let targetExists = false;
    try {
      const tStat = lstatSync(targetPath);
      targetExists = true;
      if (tStat.isSymbolicLink() || !tStat.isFile()) {
        unlinkSync(stagingPath);
        return false;
      }
    } catch {
      if (targetExists) {
        unlinkSync(stagingPath);
        return false;
      }
    }

    renameSync(stagingPath, targetPath);
    return true;
  } catch {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      unlinkSync(stagingPath);
    } catch {
      // ignore
    }
    return false;
  }
}
