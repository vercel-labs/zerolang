/**
 * Sandboxed 18-function `wasi_snapshot_preview1` host for the built-in WebAssembly
 * stepping interpreter (`src/wasm/interp/`).
 *
 * Mirrors the read-only `/fixture` + stdio + argv + empty environment + clock + random +
 * exit boundary of the Linux guest runner:
 * - Binds ONLY the exact `wasi_snapshot_preview1` functions a module imports, failing closed
 *   on any unlisted function or signature mismatch via `checkWasiImport`.
 * - Snapshots `--fixture-dir` (`/fixture`, preopen fd 3) into a bounded, immutable in-memory
 *   tree before guest execution starts and holds no live host pathnames or host descriptors
 *   after construction, closing mid-run rename/symlink TOCTOU races completely.
 * - Rejects `O_CREAT`, `O_TRUNC`, write rights in `fs_rights_base` or `fs_rights_inheriting`,
 *   absolute paths, `..` traversal, and symlinks in any path component.
 * - Validates every linear-memory span and nested `iovec` array before reading or writing.
 * - Keeps production CSPRNG (`crypto.randomBytes`) distinct from explicit `--wasi-test-seed`
 *   deterministic test randomness.
 *
 * Written in statically typed, erasable TypeScript for `scriptc --strict`.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  opendirSync,
  readSync,
  statSync,
  writeSync,
  type Dir,
  type Dirent,
  type Stats,
} from "node:fs";
import { basename, dirname, resolve } from "node:path";

import type { WasmFuncType } from "../types.ts";
import {
  WASI_FIXTURE_FD,
  WASI_FIXTURE_PATH,
  WASI_OUTPUT_FD,
  WASI_OUTPUT_PATH,
  WASI_PREVIEW1_MODULE,
  checkWasiImport,
  type WasiCapabilityGrant,
} from "../wasi.ts";
import type { WasmModule } from "./decode.ts";
import {
  VAL_I32,
  VAL_I64,
  i32Val,
  type HostCallMeter,
  type HostFunc,
  type HostFuncResult,
  type ImportEntry,
  type WasmValue,
} from "./types.ts";

// WASI preview1 errno constants
const WASI_ESUCCESS: number = 0;
const WASI_EACCES: number = 2;
const WASI_EBADF: number = 8;
const WASI_EEXIST: number = 20;
const WASI_EFAULT: number = 21;
const WASI_EFBIG: number = 22;
const WASI_EINVAL: number = 28;
const WASI_EISDIR: number = 31;
const WASI_EMFILE: number = 33;
const WASI_ENOENT: number = 44;
const WASI_ENOSPC: number = 51;
const WASI_ENOTDIR: number = 54;
const WASI_ENOTEMPTY: number = 55;
const WASI_ENOTSUP: number = 58;
const WASI_EROFS: number = 69;
const WASI_ESPIPE: number = 70;
const WASI_EXDEV: number = 75;
const WASI_ENOTCAPABLE: number = 76;

// WASI preview1 filetypes
const FILETYPE_CHARACTER_DEVICE: number = 2;
const FILETYPE_DIRECTORY: number = 3;
const FILETYPE_REGULAR_FILE: number = 4;

// WASI preview1 open flags (`oflags`)
const OFLAG_CREAT: number = 1;
const OFLAG_DIRECTORY: number = 2;
const OFLAG_EXCL: number = 4;
const OFLAG_TRUNC: number = 8;

// WASI preview1 read-only rights masks (low 32 bits)
const RIGHT_FD_READ: number = 1 << 1;
const RIGHT_FD_SEEK: number = 1 << 2;
const RIGHT_FD_FDSTAT_SET_FLAGS: number = 1 << 3;
const RIGHT_FD_SYNC: number = 1 << 4;
const RIGHT_FD_TELL: number = 1 << 5;
const RIGHT_FD_WRITE: number = 1 << 6;
const RIGHT_FD_ADVISE: number = 1 << 7;
const RIGHT_FD_ALLOCATE: number = 1 << 8;
const RIGHT_PATH_CREATE_DIRECTORY: number = 1 << 9;
const RIGHT_PATH_CREATE_FILE: number = 1 << 10;
const RIGHT_PATH_LINK_SOURCE: number = 1 << 11;
const RIGHT_PATH_LINK_TARGET: number = 1 << 12;
const RIGHT_PATH_OPEN: number = 1 << 13;
const RIGHT_FD_READDIR: number = 1 << 14;
const RIGHT_PATH_READLINK: number = 1 << 15;
const RIGHT_PATH_RENAME_SOURCE: number = 1 << 16;
const RIGHT_PATH_RENAME_TARGET: number = 1 << 17;
const RIGHT_PATH_FILESTAT_GET: number = 1 << 18;
const RIGHT_PATH_FILESTAT_SET_SIZE: number = 1 << 19;
const RIGHT_PATH_FILESTAT_SET_TIMES: number = 1 << 20;
const RIGHT_FD_FILESTAT_GET: number = 1 << 21;
const RIGHT_FD_FILESTAT_SET_SIZE: number = 1 << 22;
const RIGHT_FD_FILESTAT_SET_TIMES: number = 1 << 23;
const RIGHT_PATH_SYMLINK: number = 1 << 24;
const RIGHT_PATH_REMOVE_DIRECTORY: number = 1 << 25;
const RIGHT_PATH_UNLINK_FILE: number = 1 << 26;

const WRITE_RIGHTS_MASK_LO: number =
  (RIGHT_FD_FDSTAT_SET_FLAGS |
    RIGHT_FD_SYNC |
    RIGHT_FD_WRITE |
    RIGHT_FD_ALLOCATE |
    RIGHT_PATH_CREATE_DIRECTORY |
    RIGHT_PATH_CREATE_FILE |
    RIGHT_PATH_LINK_SOURCE |
    RIGHT_PATH_LINK_TARGET |
    RIGHT_PATH_RENAME_SOURCE |
    RIGHT_PATH_RENAME_TARGET |
    RIGHT_PATH_FILESTAT_SET_SIZE |
    RIGHT_PATH_FILESTAT_SET_TIMES |
    RIGHT_FD_FILESTAT_SET_SIZE |
    RIGHT_FD_FILESTAT_SET_TIMES |
    RIGHT_PATH_SYMLINK |
    RIGHT_PATH_REMOVE_DIRECTORY |
    RIGHT_PATH_UNLINK_FILE) >>>
  0;

const RO_DIR_RIGHTS_LO: number =
  (RIGHT_PATH_OPEN | RIGHT_FD_READDIR | RIGHT_PATH_FILESTAT_GET | RIGHT_FD_FILESTAT_GET | RIGHT_PATH_READLINK) >>> 0;
const RO_FILE_RIGHTS_LO: number =
  (RIGHT_FD_READ | RIGHT_FD_SEEK | RIGHT_FD_TELL | RIGHT_FD_ADVISE | RIGHT_FD_FILESTAT_GET) >>> 0;

const MAX_IOVECS: number = 1024;
/** Maximum total bytes per single `fd_read`, `fd_write`, or `fd_readdir` call (64 KiB). */
export const MAX_WASI_IO_BYTES: number = 64 * 1024;
/** Maximum bytes per single `random_get` call (64 KiB). */
export const MAX_WASI_RANDOM_BYTES: number = 64 * 1024;
const MAX_OPEN_FDS: number = 64;
const DEFAULT_STDIO_CAP: number = 65536;

// Bounded fixture snapshot caps (enforced before guest execution begins)
const MAX_FIXTURE_DEPTH: number = 32;
export const MAX_FIXTURE_ENTRIES: number = 1024;
const MAX_FIXTURE_TOTAL_BYTES: number = 64 * 1024 * 1024;

// Bounded /output virtual filesystem caps (enforced on every opt-in fs-write mutation)
export const MAX_OUTPUT_TOTAL_BYTES: number = 64 * 1024 * 1024;
export const MAX_OUTPUT_INODES: number = 256;
const MAX_OUTPUT_DEPTH: number = 32;
const MAX_POLL_SUBSCRIPTIONS: number = 64;

const FDFLAG_APPEND: number = 1;
const RW_FILE_RIGHTS_LO: number =
  (RO_FILE_RIGHTS_LO | RIGHT_FD_WRITE | RIGHT_FD_SYNC | RIGHT_FD_FILESTAT_SET_SIZE) >>> 0;
const RW_DIR_RIGHTS_LO: number =
  (RO_DIR_RIGHTS_LO |
    RIGHT_PATH_CREATE_DIRECTORY |
    RIGHT_PATH_CREATE_FILE |
    RIGHT_PATH_UNLINK_FILE |
    RIGHT_PATH_REMOVE_DIRECTORY |
    RIGHT_PATH_RENAME_SOURCE |
    RIGHT_PATH_RENAME_TARGET |
    RIGHT_FD_SYNC) >>>
  0;

const HOST_O_RDONLY: number = constants.O_RDONLY;
const HOST_O_WRONLY: number = constants.O_WRONLY;
const HOST_O_CREAT: number = constants.O_CREAT;
const HOST_O_EXCL: number = constants.O_EXCL;
const HOST_O_DIRECTORY: number = process.platform === "win32" ? 0 : constants.O_DIRECTORY;
const HOST_O_NOFOLLOW: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const HOST_O_NONBLOCK: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;

export const WASI_PROC_EXIT_PREFIX: string = "wasi:proc_exit:";
const WASI_FIXTURE_PATH_BYTES: Uint8Array = new TextEncoder().encode(WASI_FIXTURE_PATH);

export type WasiHostOptions = {
  readonly argv?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly fixtureDir?: string | null;
  readonly outputDir?: string | null;
  /** Explicit opt-in WASI capability grants (`fs-write`, `poll`). Empty by default. */
  readonly grants?: readonly WasiCapabilityGrant[];
  /**
   * Enables deterministic emulator-only WASI preview1 runtime imports (`sched_yield` as a
   * no-op and `poll_oneoff` for virtual clocks / in-memory fd readiness) in `zero trace`.
   * Kept false by default so strict WASI hosts and verifier checks remain unchanged.
   */
  readonly allowTraceRuntimeImports?: boolean;
  /**
   * Enables fail-closed fuzz-only WASI runtime stubs (`fd_fdstat_set_flags` returning
   * `EBADF`/`EINVAL`/`ENOTSUP` without mutating host fds) in `zero fuzz --wasm`.
   * Kept false in `zero trace` and strict WASI hosts.
   */
  readonly allowFuzzRuntimeImports?: boolean;
  readonly stdoutCap?: number;
  readonly stderrCap?: number;
  /**
   * Explicit deterministic seed for test/fuzz runs ONLY.
   * When omitted or null, `random_get` uses production CSPRNG (`crypto.randomBytes`).
   */
  readonly testSeed?: number | null;
  /** Optional starting timestamp (ns) for deterministic clock tests. */
  readonly clockStartNs?: bigint | null;
};

export type WasiRunSummary = {
  readonly exited: boolean;
  readonly exitCode: number | null;
  readonly stdoutHex: string;
  readonly stderrHex: string;
  readonly stdoutTruncated: boolean;
  readonly stderrTruncated: boolean;
  readonly fixtureGranted: boolean;
  readonly outputGranted?: boolean;
  readonly outputBytesWritten?: number;
  readonly outputInodesCreated?: number;
  readonly grants?: readonly WasiCapabilityGrant[];
  readonly importedFunctions: readonly string[];
};

type SnapshotFileNode = {
  readonly kind: "file";
  readonly ino: number;
  bytes: Uint8Array;
  backing?: Uint8Array;
  openFds: number;
  unlinked: boolean;
  readonly atimeNs: bigint;
  mtimeNs: bigint;
  readonly ctimeNs: bigint;
};

type SnapshotDirNode = {
  readonly kind: "dir";
  readonly ino: number;
  readonly entries: Map<string, SnapshotNode>;
  sortedNames: string[];
  openFds: number;
  unlinked: boolean;
  readonly atimeNs: bigint;
  mtimeNs: bigint;
  readonly ctimeNs: bigint;
};

type SnapshotSymlinkNode = {
  readonly kind: "symlink";
  readonly ino: number;
};

type SnapshotNode = SnapshotFileNode | SnapshotDirNode | SnapshotSymlinkNode;

type SnapshotBudget = {
  nextIno: number;
  entries: number;
  totalBytes: number;
};

type WasiFd =
  | { readonly kind: "stdin" }
  | { readonly kind: "stdout" }
  | { readonly kind: "stderr" }
  | { readonly kind: "preopen_dir"; readonly node: SnapshotDirNode; readonly preopenPath: string; readonly writable: boolean }
  | { readonly kind: "dir"; readonly node: SnapshotDirNode; readonly writable: boolean }
  | { readonly kind: "file"; readonly node: SnapshotFileNode; pos: number; readonly writable: boolean; readonly append: boolean };

function checkRange(mem: Uint8Array, ptr: number, len: number): boolean {
  const p = ptr >>> 0;
  const l = len >>> 0;
  return p + l <= mem.length;
}

function readU32(mem: Uint8Array, ptr: number): number {
  const p = ptr >>> 0;
  return (
    ((mem[p] as number) |
      ((mem[p + 1] as number) << 8) |
      ((mem[p + 2] as number) << 16) |
      ((mem[p + 3] as number) << 24)) >>>
    0
  );
}

function writeU32(mem: Uint8Array, ptr: number, val: number): void {
  const p = ptr >>> 0;
  mem[p] = val & 0xff;
  mem[p + 1] = (val >>> 8) & 0xff;
  mem[p + 2] = (val >>> 16) & 0xff;
  mem[p + 3] = (val >>> 24) & 0xff;
}

function writeU64Parts(mem: Uint8Array, ptr: number, lo: number, hi: number): void {
  writeU32(mem, ptr, lo >>> 0);
  writeU32(mem, ptr + 4, hi >>> 0);
}

function writeU64Number(mem: Uint8Array, ptr: number, val: number): void {
  const clamped = val < 0 ? 0 : Math.floor(val);
  const lo = clamped >>> 0;
  const hi = Math.floor(clamped / 4294967296) >>> 0;
  writeU64Parts(mem, ptr, lo, hi);
}

function writeU64BigInt(mem: Uint8Array, ptr: number, val: bigint): void {
  const u = BigInt.asUintN(64, val);
  const lo = Number(u & 0xffffffffn) >>> 0;
  const hi = Number((u >> 32n) & 0xffffffffn) >>> 0;
  writeU64Parts(mem, ptr, lo, hi);
}

function bytesToHex(bytes: readonly number[]): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = (bytes[i] as number) & 0xff;
    out += b < 16 ? "0" + b.toString(16) : b.toString(16);
  }
  return out;
}

function okErrno(errno: number): HostFuncResult {
  return { ok: true, values: [i32Val(errno >>> 0)] };
}

function chargeOrStop(
  chargeFuel: HostCallMeter | undefined,
  units: number,
  opName: string,
): HostFuncResult | null {
  if (chargeFuel === undefined) return null;
  const res = chargeFuel(units, opName);
  if (!res.ok) {
    return { ok: false, stop: res.reason, detail: res.detail };
  }
  return null;
}

function statTimeNs(ms: number): bigint {
  if (!Number.isFinite(ms) || ms < 0) return 0n;
  return BigInt(Math.floor(ms)) * 1_000_000n;
}

function isSingleSafeEntryName(name: string): boolean {
  if (name.length === 0 || name === "." || name === "..") return false;
  for (let i = 0; i < name.length; i++) {
    const ch = name.charCodeAt(i);
    if (ch === 0 || ch === 47 || ch === 92) return false;
  }
  return true;
}

function fdRelativePath(dirFd: number, entryName: string): string {
  return "/proc/self/fd/" + String(dirFd) + "/" + entryName;
}

function readRegularFileFromDirFd(
  dirFd: number,
  entryName: string,
  budget: SnapshotBudget,
): SnapshotFileNode | null {
  let fd = -1;
  try {
    fd = openSync(fdRelativePath(dirFd, entryName), HOST_O_RDONLY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK);
  } catch {
    return null;
  }
  try {
    const st: Stats = fstatSync(fd);
    if (!st.isFile()) return null;
    const remaining = MAX_FIXTURE_TOTAL_BYTES - budget.totalBytes;
    if (!Number.isFinite(st.size) || st.size < 0 || st.size > remaining) {
      return null;
    }
    const maxRead = remaining;
    const chunks: Uint8Array[] = [];
    let total = 0;
    const chunkBuf = new Uint8Array(65536);
    while (total <= maxRead) {
      const want = maxRead - total < chunkBuf.length ? maxRead - total : chunkBuf.length;
      if (want === 0) {
        const probe = new Uint8Array(1);
        const extra = readSync(fd, probe, 0, 1, null);
        if (extra > 0) return null;
        break;
      }
      const n = readSync(fd, chunkBuf, 0, want, null);
      if (n <= 0) break;
      const copy = new Uint8Array(n);
      copy.set(chunkBuf.subarray(0, n), 0);
      chunks.push(copy);
      total += n;
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (let i = 0; i < chunks.length; i++) {
      const c = chunks[i]!;
      merged.set(c, off);
      off += c.length;
    }
    budget.totalBytes += total;
    const ino = budget.nextIno++;
    return {
      kind: "file",
      ino,
      bytes: merged,
      openFds: 0,
      unlinked: false,
      atimeNs: statTimeNs(st.atimeMs),
      mtimeNs: statTimeNs(st.mtimeMs),
      ctimeNs: statTimeNs(st.ctimeMs),
    };
  } catch {
    return null;
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}

/**
 * Walks an already-open directory descriptor via `/proc/self/fd/<dirFd>/<entry>` so
 * ancestor renames or directory swaps cannot redirect any child open outside the opened
 * directory handle. Streams directory entries one at a time via `opendirSync` +
 * `dir.readSync()`, keeps `dirFd` open for the entire copy of its subtree, counts EVERY
 * visited entry (accepted or rejected) against `MAX_FIXTURE_ENTRIES`, fails closed as
 * soon as the entry cap is exceeded, and sorts only the bounded kept names.
 */
function snapshotOpenDirFd(
  dirFd: number,
  depth: number,
  budget: SnapshotBudget,
): SnapshotDirNode | null {
  if (depth > MAX_FIXTURE_DEPTH || budget.entries > MAX_FIXTURE_ENTRIES) {
    return null;
  }
  let dirStat: Stats;
  try {
    dirStat = fstatSync(dirFd);
  } catch {
    return null;
  }
  if (!dirStat.isDirectory()) {
    return null;
  }
  let dirHandle: Dir;
  try {
    dirHandle = opendirSync("/proc/self/fd/" + String(dirFd));
  } catch {
    return null;
  }
  const dirIno = budget.nextIno++;
  const entries = new Map<string, SnapshotNode>();
  const sortedNames: string[] = [];

  try {
    for (;;) {
      const dirent: Dirent | null = dirHandle.readSync();
      if (dirent === null) break;
      // Charge every directory entry seen (including unsafe or rejected names) against
      // MAX_FIXTURE_ENTRIES before filtering, and fail closed immediately when exceeded.
      budget.entries += 1;
      if (budget.entries > MAX_FIXTURE_ENTRIES) {
        return null;
      }
      const name = dirent.name;
      if (!isSingleSafeEntryName(name)) continue;

      const childRel = fdRelativePath(dirFd, name);
      let st: Stats;
      try {
        st = lstatSync(childRel);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        entries.set(name, { kind: "symlink", ino: budget.nextIno++ });
        sortedNames.push(name);
      } else if (st.isDirectory()) {
        if (depth + 1 > MAX_FIXTURE_DEPTH) return null;
        let childFd = -1;
        let childDir: SnapshotDirNode | null = null;
        try {
          childFd = openSync(childRel, HOST_O_RDONLY | HOST_O_DIRECTORY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK);
          childDir = snapshotOpenDirFd(childFd, depth + 1, budget);
        } catch {
          // Entry disappeared, was swapped for a symlink, or could not be opened as a directory.
          continue;
        } finally {
          if (childFd >= 0) {
            try {
              closeSync(childFd);
            } catch {
              // ignore close errors
            }
          }
        }
        if (childDir === null) {
          return null;
        }
        entries.set(name, childDir);
        sortedNames.push(name);
      } else if (st.isFile()) {
        const childFile = readRegularFileFromDirFd(dirFd, name, budget);
        if (childFile !== null) {
          entries.set(name, childFile);
          sortedNames.push(name);
        }
      }
    }
  } catch {
    return null;
  } finally {
    try {
      dirHandle.closeSync();
    } catch {
      // ignore close errors
    }
  }

  sortedNames.sort();
  return {
    kind: "dir",
    ino: dirIno,
    entries,
    sortedNames,
    openFds: 0,
    unlinked: false,
    atimeNs: statTimeNs(dirStat.atimeMs),
    mtimeNs: statTimeNs(dirStat.mtimeMs),
    ctimeNs: statTimeNs(dirStat.ctimeMs),
  };
}

/**
 * Normalizes `rawDir` (stripping trailing separators and `.` components so a symlink root
 * can never become an intermediate path component), opens its parent directory descriptor,
 * and opens the final component strictly via `/proc/self/fd/<parentFd>/<base>` with
 * `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` plus `fstat` / procfs inode verification.
 * Returns the opened root directory descriptor (caller must close it) or `-1` on failure.
 */
function openConfinedRootDirFd(rawDir: string): number {
  if (process.platform !== "linux" || rawDir.length === 0 || rawDir.indexOf("\0") >= 0) {
    return -1;
  }
  const normalized = resolve(rawDir);
  if (normalized === "/" || normalized.length === 0) {
    return -1;
  }
  const parentPath = dirname(normalized);
  const baseName = basename(normalized);
  if (!isSingleSafeEntryName(baseName)) {
    return -1;
  }
  let parentFd = -1;
  let rootFd = -1;
  try {
    parentFd = openSync(parentPath, HOST_O_RDONLY | HOST_O_DIRECTORY | HOST_O_NONBLOCK);
    const parentStat = fstatSync(parentFd);
    if (!parentStat.isDirectory()) return -1;
    const parentProcStat = statSync("/proc/self/fd/" + String(parentFd));
    if (parentProcStat.dev !== parentStat.dev || parentProcStat.ino !== parentStat.ino) {
      return -1;
    }
    rootFd = openSync(
      fdRelativePath(parentFd, baseName),
      HOST_O_RDONLY | HOST_O_DIRECTORY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK,
    );
    const fdStat = fstatSync(rootFd);
    if (!fdStat.isDirectory()) {
      closeSync(rootFd);
      rootFd = -1;
      return -1;
    }
    const procStat = statSync("/proc/self/fd/" + String(rootFd));
    if (procStat.dev !== fdStat.dev || procStat.ino !== fdStat.ino) {
      closeSync(rootFd);
      rootFd = -1;
      return -1;
    }
    const out = rootFd;
    rootFd = -1;
    return out;
  } catch {
    return -1;
  } finally {
    if (rootFd >= 0) {
      try {
        closeSync(rootFd);
      } catch {
        // ignore close errors
      }
    }
    if (parentFd >= 0) {
      try {
        closeSync(parentFd);
      } catch {
        // ignore close errors
      }
    }
  }
}

/**
 * Opens `fixtureDir` once as a directory descriptor (normalizing trailing slashes/dots and
 * refusing a symlink root via parent-fd-relative `O_NOFOLLOW`) and snapshots its contents
 * strictly through descriptor-relative Linux `/proc/self/fd/<fd>` opens. Fails closed on
 * platforms or environments where `/proc/self/fd` descriptor-relative confinement is unavailable.
 */
export function snapshotFixtureRoot(fixtureDir: string): SnapshotDirNode | null {
  const rootFd = openConfinedRootDirFd(fixtureDir);
  if (rootFd < 0) return null;
  try {
    const budget: SnapshotBudget = { nextIno: 1, entries: 1, totalBytes: 0 };
    return snapshotOpenDirFd(rootFd, 0, budget);
  } catch {
    return null;
  } finally {
    try {
      closeSync(rootFd);
    } catch {
      // ignore close errors
    }
  }
}

/**
 * Opens `outputDir` as a confined directory descriptor and returns its descriptor + `(dev, ino)`
 * identity so export can operate strictly relative to the kept descriptor without reopening by path.
 */
function openValidatedOutputRootDir(
  outputDir: string,
): { readonly fd: number; readonly dev: number; readonly ino: number } | null {
  const rootFd = openConfinedRootDirFd(outputDir);
  if (rootFd < 0) return null;
  try {
    const st = fstatSync(rootFd);
    if (!st.isDirectory()) {
      closeSync(rootFd);
      return null;
    }
    const procStat = statSync("/proc/self/fd/" + String(rootFd));
    if (procStat.dev !== st.dev || procStat.ino !== st.ino) {
      closeSync(rootFd);
      return null;
    }
    return { fd: rootFd, dev: st.dev, ino: st.ino };
  } catch {
    try {
      closeSync(rootFd);
    } catch {
      // ignore close errors
    }
    return null;
  }
}

function exportTreeToOpenDirFd(dirFd: number, dirNode: SnapshotDirNode, depth: number): boolean {
  if (depth > MAX_OUTPUT_DEPTH) return false;
  for (let i = 0; i < dirNode.sortedNames.length; i++) {
    const name = dirNode.sortedNames[i]!;
    if (!isSingleSafeEntryName(name)) return false;
    const child = dirNode.entries.get(name);
    if (child === undefined || child.kind === "symlink") return false;
    const childRel = fdRelativePath(dirFd, name);
    if (child.kind === "dir") {
      let subFd = -1;
      try {
        mkdirSync(childRel, { mode: 0o755 });
        subFd = openSync(childRel, HOST_O_RDONLY | HOST_O_DIRECTORY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK);
        const st = fstatSync(subFd);
        if (!st.isDirectory()) return false;
        const ok = exportTreeToOpenDirFd(subFd, child, depth + 1);
        if (!ok) return false;
      } catch {
        return false;
      } finally {
        if (subFd >= 0) {
          try {
            closeSync(subFd);
          } catch {
            // ignore close errors
          }
        }
      }
    } else {
      let fileFd = -1;
      try {
        fileFd = openSync(childRel, HOST_O_WRONLY | HOST_O_CREAT | HOST_O_EXCL | HOST_O_NOFOLLOW | HOST_O_NONBLOCK, 0o644);
        let written = 0;
        while (written < child.bytes.length) {
          const n = writeSync(fileFd, child.bytes, written, child.bytes.length - written);
          if (n <= 0) return false;
          written += n;
        }
      } catch {
        return false;
      } finally {
        if (fileFd >= 0) {
          try {
            closeSync(fileFd);
          } catch {
            // ignore close errors
          }
        }
      }
    }
  }
  return true;
}

function makeEmptyOutputDir(ino: number): SnapshotDirNode {
  return {
    kind: "dir",
    ino,
    entries: new Map<string, SnapshotNode>(),
    sortedNames: [],
    openFds: 0,
    unlinked: false,
    atimeNs: 0n,
    mtimeNs: 0n,
    ctimeNs: 0n,
  };
}

function findDirDepth(root: SnapshotDirNode, target: SnapshotDirNode, depth: number = 0): number {
  if (root === target) return depth;
  if (depth >= MAX_OUTPUT_DEPTH) return -1;
  for (const child of root.entries.values()) {
    if (child.kind === "dir") {
      const found = findDirDepth(child, target, depth + 1);
      if (found >= 0) return found;
    }
  }
  return -1;
}

function subtreeMaxDepth(node: SnapshotNode): number {
  if (node.kind !== "dir") return 0;
  let maxChild = 0;
  for (const child of node.entries.values()) {
    const d = 1 + subtreeMaxDepth(child);
    if (d > maxChild) maxChild = d;
  }
  return maxChild;
}

function refreshSortedNames(dir: SnapshotDirNode): void {
  const names: string[] = [];
  for (const k of dir.entries.keys()) names.push(k);
  names.sort();
  dir.sortedNames = names;
}

function isDirAncestor(ancestor: SnapshotDirNode, target: SnapshotDirNode): boolean {
  if (ancestor === target) return true;
  for (const child of ancestor.entries.values()) {
    if (child.kind === "dir" && isDirAncestor(child, target)) return true;
  }
  return false;
}

export class WasiPreview1Host {
  private readonly argvBytes: Uint8Array[];
  private readonly argvTotalBytes: number;
  private readonly stdin: Uint8Array;
  private stdinPos: number = 0;
  private readonly stdoutBuf: number[] = [];
  private readonly stderrBuf: number[] = [];
  public stdoutTruncated: boolean = false;
  public stderrTruncated: boolean = false;
  private readonly stdoutCap: number;
  private readonly stderrCap: number;
  private readonly fixtureSnapshot: SnapshotDirNode | null;
  private readonly outputRoot: SnapshotDirNode | null;
  private readonly outputDirBound: boolean;
  private outputDirFd: number = -1;
  private outputDirDev: number = -1;
  private outputDirIno: number = -1;
  private readonly grants: readonly WasiCapabilityGrant[];
  private readonly allowTraceRuntimeImports: boolean;
  private readonly allowFuzzRuntimeImports: boolean;
  private outputNextIno: number = 100_000;
  private outputTotalBytes: number = 0;
  private outputInodes: number = 0;
  private readonly fds: Map<number, WasiFd> = new Map<number, WasiFd>();
  private nextFd: number = 5;
  private testRngState: number | null;
  private readonly clockStartNs: bigint | null;
  private clockTicks: bigint = 0n;
  private pollClockOffsetNs: bigint = 0n;
  private lastMonotonicNs: bigint = 0n;
  public exited: boolean = false;
  public exitCode: number | null = null;
  public readonly importedFunctions: string[] = [];

  constructor(opts: WasiHostOptions = {}) {
    const enc = new TextEncoder();
    const rawArgv = opts.argv !== undefined && opts.argv.length > 0 ? opts.argv : ["program"];
    this.argvBytes = [];
    let totalArgvBytes = 0;
    for (let i = 0; i < rawArgv.length; i++) {
      const encoded = enc.encode(rawArgv[i]!);
      const nul = new Uint8Array(encoded.length + 1);
      nul.set(encoded, 0);
      this.argvBytes.push(nul);
      totalArgvBytes += nul.length;
    }
    this.argvTotalBytes = totalArgvBytes;
    this.stdin = opts.stdin ?? new Uint8Array(0);
    this.stdoutCap = opts.stdoutCap !== undefined && opts.stdoutCap >= 0 ? opts.stdoutCap : DEFAULT_STDIO_CAP;
    this.stderrCap = opts.stderrCap !== undefined && opts.stderrCap >= 0 ? opts.stderrCap : DEFAULT_STDIO_CAP;
    this.testRngState =
      opts.testSeed !== undefined && opts.testSeed !== null ? ((opts.testSeed >>> 0) || 0x9e3779b9) : null;
    this.clockStartNs = opts.clockStartNs ?? null;
    const dedupGrants: WasiCapabilityGrant[] = [];
    if (opts.grants !== undefined) {
      for (let i = 0; i < opts.grants.length; i++) {
        const g = opts.grants[i]!;
        if (dedupGrants.indexOf(g) < 0) dedupGrants.push(g);
      }
    }
    this.grants = dedupGrants;
    this.allowTraceRuntimeImports = opts.allowTraceRuntimeImports === true;
    this.allowFuzzRuntimeImports = opts.allowFuzzRuntimeImports === true;

    this.fds.set(0, { kind: "stdin" });
    this.fds.set(1, { kind: "stdout" });
    this.fds.set(2, { kind: "stderr" });

    let snap: SnapshotDirNode | null = null;
    if (opts.fixtureDir !== undefined && opts.fixtureDir !== null && opts.fixtureDir.length > 0) {
      snap = snapshotFixtureRoot(opts.fixtureDir);
      if (snap !== null) {
        this.fds.set(WASI_FIXTURE_FD, {
          kind: "preopen_dir",
          node: snap,
          preopenPath: WASI_FIXTURE_PATH,
          writable: false,
        });
      }
    }
    this.fixtureSnapshot = snap;

    let outRoot: SnapshotDirNode | null = null;
    const hasHostOutDir =
      opts.outputDir !== undefined && opts.outputDir !== null && opts.outputDir.length > 0;
    this.outputDirBound = this.hasGrant("fs-write") && hasHostOutDir;
    if (this.hasGrant("fs-write")) {
      let hostOutOk = true;
      if (hasHostOutDir) {
        const opened = openValidatedOutputRootDir(opts.outputDir as string);
        if (opened !== null) {
          this.outputDirFd = opened.fd;
          this.outputDirDev = opened.dev;
          this.outputDirIno = opened.ino;
        } else {
          hostOutOk = false;
        }
      }
      if (hostOutOk) {
        outRoot = makeEmptyOutputDir(this.outputNextIno++);
        this.fds.set(WASI_OUTPUT_FD, {
          kind: "preopen_dir",
          node: outRoot,
          preopenPath: WASI_OUTPUT_PATH,
          writable: true,
        });
      }
    }
    this.outputRoot = outRoot;
  }

  public hasGrant(grant: WasiCapabilityGrant): boolean {
    return this.grants.indexOf(grant) >= 0;
  }

  /**
   * Exports the in-memory `/output` virtual filesystem into the validated host output directory
   * strictly via descriptor-relative Linux `/proc/self/fd` opens (`O_CREAT | O_EXCL | O_NOFOLLOW`),
   * reusing the directory descriptor opened at construction (with `fstat` + procfs inode verification)
   * so ancestor symlink swaps between validation and export cannot redirect writes.
   */
  public exportOutputToDir(hostOutputDir?: string): boolean {
    if (this.outputRoot === null) return false;
    if (this.outputDirBound) {
      const rootFd = this.outputDirFd;
      const expectedDev = this.outputDirDev;
      const expectedIno = this.outputDirIno;
      if (rootFd < 0) return false;
      this.outputDirFd = -1;
      this.outputDirDev = -1;
      this.outputDirIno = -1;
      try {
        const fdStat = fstatSync(rootFd);
        if (!fdStat.isDirectory() || fdStat.dev !== expectedDev || fdStat.ino !== expectedIno) {
          return false;
        }
        const procStat = statSync("/proc/self/fd/" + String(rootFd));
        if (procStat.dev !== expectedDev || procStat.ino !== expectedIno) {
          return false;
        }
        return exportTreeToOpenDirFd(rootFd, this.outputRoot, 0);
      } catch {
        return false;
      } finally {
        try {
          closeSync(rootFd);
        } catch {
          // ignore close errors
        }
      }
    }
    if (hostOutputDir === undefined || hostOutputDir.length === 0) return false;
    const rootFd = openConfinedRootDirFd(hostOutputDir);
    if (rootFd < 0) return false;
    try {
      return exportTreeToOpenDirFd(rootFd, this.outputRoot, 0);
    } catch {
      return false;
    } finally {
      try {
        closeSync(rootFd);
      } catch {
        // ignore close errors
      }
    }
  }

  private reclaimFileNodeIfFinal(node: SnapshotFileNode): void {
    if (node.unlinked && node.openFds <= 0) {
      if (node.bytes.length > 0) {
        this.outputTotalBytes -= node.bytes.length;
        if (this.outputTotalBytes < 0) this.outputTotalBytes = 0;
        node.bytes = new Uint8Array(0);
      }
      node.backing = undefined;
      if (this.outputInodes > 0) this.outputInodes -= 1;
    }
  }

  /**
   * Resizes a writable `/output` file node to `targetLen` using amortized doubling (capped at
   * the remaining output byte quota) and charges fuel proportional to allocated/copied/zeroed
   * bytes BEFORE performing any buffer allocation or copy.
   */
  private resizeOutputFileNode(
    node: SnapshotFileNode,
    targetLen: number,
    chargeFuel: HostCallMeter | undefined,
    opName: string,
  ): { readonly ok: true } | { readonly ok: false; readonly res: HostFuncResult } {
    const oldLen = node.bytes.length;
    if (targetLen === oldLen) return { ok: true };
    if (targetLen > oldLen) {
      const growth = targetLen - oldLen;
      if (this.outputTotalBytes + growth > MAX_OUTPUT_TOTAL_BYTES) {
        return { ok: false, res: okErrno(WASI_EFBIG) };
      }
      const curBacking = node.backing;
      if (curBacking !== undefined && targetLen <= curBacking.length) {
        // Fits within existing amortized capacity: charge only the newly exposed bytes.
        const stop = chargeOrStop(chargeFuel, growth, opName);
        if (stop !== null) return { ok: false, res: stop };
        curBacking.fill(0, oldLen, targetLen);
        node.bytes = curBacking.subarray(0, targetLen);
        this.outputTotalBytes += growth;
        return { ok: true };
      }
      // Amortized doubling capped at the remaining byte quota.
      const maxAllowedCap = oldLen + (MAX_OUTPUT_TOTAL_BYTES - this.outputTotalBytes);
      let newCap = curBacking !== undefined ? curBacking.length : oldLen;
      if (newCap < 4096) newCap = 4096;
      while (newCap < targetLen) {
        newCap *= 2;
      }
      if (newCap > maxAllowedCap) newCap = maxAllowedCap;
      if (newCap < targetLen) newCap = targetLen;
      // Charge fuel for full allocation + copy BEFORE allocating or copying!
      const stop = chargeOrStop(chargeFuel, newCap + oldLen, opName);
      if (stop !== null) return { ok: false, res: stop };
      const resized = new Uint8Array(newCap);
      if (oldLen > 0) resized.set(node.bytes, 0);
      node.backing = resized;
      node.bytes = resized.subarray(0, targetLen);
      this.outputTotalBytes += growth;
      return { ok: true };
    }
    // Shrinking (`targetLen < oldLen`): zero/release reclaimed bytes without copying `[0, targetLen)`.
    const shrink = oldLen - targetLen;
    const stop = chargeOrStop(chargeFuel, shrink, opName);
    if (stop !== null) return { ok: false, res: stop };
    if (targetLen === 0) {
      node.backing = undefined;
      node.bytes = new Uint8Array(0);
    } else if (node.backing !== undefined && targetLen * 4 <= node.backing.length && node.backing.length > 65536) {
      // Compact oversized backing buffer once logical size drops below 25%; charge the copy first!
      const copyStop = chargeOrStop(chargeFuel, targetLen, opName);
      if (copyStop !== null) return { ok: false, res: copyStop };
      const shrunk = new Uint8Array(targetLen);
      shrunk.set(node.bytes.subarray(0, targetLen), 0);
      node.backing = shrunk;
      node.bytes = shrunk;
    } else if (node.backing !== undefined) {
      node.backing.fill(0, targetLen, oldLen);
      node.bytes = node.backing.subarray(0, targetLen);
    } else {
      node.bytes = node.bytes.subarray(0, targetLen);
    }
    this.outputTotalBytes = this.outputTotalBytes >= shrink ? this.outputTotalBytes - shrink : 0;
    return { ok: true };
  }

  private reclaimDirNodeIfFinal(node: SnapshotDirNode): void {
    if (node.unlinked && node.openFds <= 0) {
      if (this.outputInodes > 0) this.outputInodes -= 1;
    }
  }

  private readClockNs(clockId: number, bumpDeterministicTick: boolean): bigint {
    if (this.clockStartNs !== null) {
      if (bumpDeterministicTick) this.clockTicks += 1000n;
      return this.clockStartNs + this.clockTicks;
    }
    if (clockId === 0) {
      return BigInt(Date.now()) * 1_000_000n + this.pollClockOffsetNs;
    }
    const mono = BigInt(Math.floor(performance.now() * 1_000_000)) + this.pollClockOffsetNs;
    const ns = mono < this.lastMonotonicNs ? this.lastMonotonicNs : mono;
    this.lastMonotonicNs = ns;
    return ns;
  }

  public closeAll(): void {
    this.fds.clear();
    if (this.outputDirFd >= 0) {
      const fd = this.outputDirFd;
      this.outputDirFd = -1;
      this.outputDirDev = -1;
      this.outputDirIno = -1;
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }

  public summary(): WasiRunSummary {
    const base: WasiRunSummary = {
      exited: this.exited,
      exitCode: this.exitCode,
      stdoutHex: bytesToHex(this.stdoutBuf),
      stderrHex: bytesToHex(this.stderrBuf),
      stdoutTruncated: this.stdoutTruncated,
      stderrTruncated: this.stderrTruncated,
      fixtureGranted: this.fixtureSnapshot !== null,
      importedFunctions: this.importedFunctions.slice(),
    };
    if (this.grants.length > 0 || this.outputRoot !== null) {
      return {
        ...base,
        outputGranted: this.outputRoot !== null,
        outputBytesWritten: this.outputTotalBytes,
        outputInodesCreated: this.outputInodes,
        grants: this.grants.slice(),
      };
    }
    return base;
  }

  private appendStdio(buf: number[], cap: number, data: Uint8Array, isStderr: boolean): void {
    for (let i = 0; i < data.length; i++) {
      if (buf.length < cap) {
        buf.push(data[i] as number);
      } else {
        if (isStderr) this.stderrTruncated = true;
        else this.stdoutTruncated = true;
        break;
      }
    }
  }

  /**
   * Resolves a relative WASI path strictly inside an open preopen/directory node
   * (either immutable `/fixture` or opt-in `/output`). Never touches live host paths.
   */
  private resolveSnapshotNode(
    dirfd: number,
    rawRel: string,
  ): { ok: true; node: SnapshotFileNode | SnapshotDirNode; writable: boolean } | { ok: false; errno: number } {
    const baseFd = this.fds.get(dirfd);
    if (baseFd === undefined || (baseFd.kind !== "preopen_dir" && baseFd.kind !== "dir")) {
      return { ok: false, errno: WASI_EBADF };
    }
    if (rawRel.indexOf("\0") >= 0) return { ok: false, errno: WASI_EINVAL };
    if (rawRel.startsWith("/") || rawRel.startsWith("\\")) {
      return { ok: false, errno: WASI_ENOTCAPABLE };
    }
    const parts = rawRel.replace(/\\/g, "/").split("/");
    let cur: SnapshotFileNode | SnapshotDirNode = baseFd.node;
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i]!;
      if (part === "" || part === ".") continue;
      if (part === "..") return { ok: false, errno: WASI_ENOTCAPABLE };
      if (cur.kind !== "dir") return { ok: false, errno: WASI_ENOTDIR };
      const next = cur.entries.get(part);
      if (next === undefined) return { ok: false, errno: WASI_ENOENT };
      if (next.kind === "symlink") return { ok: false, errno: WASI_EACCES };
      cur = next;
    }
    return { ok: true, node: cur, writable: baseFd.writable };
  }

  /**
   * Resolves a relative WASI path into `(parentDir, leafName, depth)` for mutating
   * `/output` operations (`path_open` O_CREAT, `path_create_directory`, `path_unlink_file`,
   * `path_remove_directory`, `path_rename`). Refuses `/fixture` with `WASI_EROFS` and
   * enforces depth, non-empty leaf, and zero traversal.
   */
  private resolveParentForMutation(
    dirfd: number,
    rawRel: string,
  ): { ok: true; parent: SnapshotDirNode; leaf: string; depth: number } | { ok: false; errno: number } {
    const baseFd = this.fds.get(dirfd);
    if (baseFd === undefined || (baseFd.kind !== "preopen_dir" && baseFd.kind !== "dir")) {
      return { ok: false, errno: WASI_EBADF };
    }
    if (!baseFd.writable) return { ok: false, errno: WASI_EROFS };
    if (baseFd.node.unlinked || this.outputRoot === null) return { ok: false, errno: WASI_ENOENT };
    const baseDepth = findDirDepth(this.outputRoot, baseFd.node);
    if (baseDepth < 0) return { ok: false, errno: WASI_ENOENT };
    if (rawRel.indexOf("\0") >= 0) return { ok: false, errno: WASI_EINVAL };
    if (rawRel.startsWith("/") || rawRel.startsWith("\\")) {
      return { ok: false, errno: WASI_ENOTCAPABLE };
    }
    const rawParts = rawRel.replace(/\\/g, "/").split("/");
    const parts: string[] = [];
    for (let i = 0; i < rawParts.length; i++) {
      const p = rawParts[i]!;
      if (p === "" || p === ".") continue;
      if (p === "..") return { ok: false, errno: WASI_ENOTCAPABLE };
      parts.push(p);
    }
    if (parts.length === 0) return { ok: false, errno: WASI_EINVAL };
    const totalDepth = baseDepth + parts.length;
    if (totalDepth > MAX_OUTPUT_DEPTH) return { ok: false, errno: WASI_EINVAL };
    let cur: SnapshotDirNode = baseFd.node;
    for (let i = 0; i < parts.length - 1; i++) {
      const part = parts[i]!;
      const next = cur.entries.get(part);
      if (next === undefined) return { ok: false, errno: WASI_ENOENT };
      if (next.kind !== "dir") return { ok: false, errno: WASI_ENOTDIR };
      cur = next;
    }
    const leaf = parts[parts.length - 1]!;
    if (!isSingleSafeEntryName(leaf)) return { ok: false, errno: WASI_EINVAL };
    return { ok: true, parent: cur, leaf, depth: totalDepth };
  }

  private writeSnapshotFilestat(mem: Uint8Array, ptr: number, node: SnapshotFileNode | SnapshotDirNode): void {
    for (let i = 0; i < 64; i++) mem[(ptr >>> 0) + i] = 0;
    writeU64Number(mem, ptr + 0, 1);
    writeU64Number(mem, ptr + 8, node.ino);
    mem[(ptr >>> 0) + 16] = node.kind === "dir" ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE;
    writeU64Number(mem, ptr + 24, 1);
    writeU64Number(mem, ptr + 32, node.kind === "file" ? node.bytes.length : 0);
    writeU64BigInt(mem, ptr + 40, node.atimeNs);
    writeU64BigInt(mem, ptr + 48, node.mtimeNs);
    writeU64BigInt(mem, ptr + 56, node.ctimeNs);
  }

  private nextTestRandomByte(): number {
    let s = (this.testRngState ?? 0x9e3779b9) >>> 0;
    s = (s ^ (s << 13)) >>> 0;
    s = (s ^ (s >>> 17)) >>> 0;
    s = (s ^ (s << 5)) >>> 0;
    this.testRngState = s === 0 ? 0x9e3779b9 : s;
    return s & 0xff;
  }

  public makeHostFunc(name: string): HostFunc | null {
    if (name === "args_sizes_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, this.argvBytes.length, "args_sizes_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const argcPtr = args[0]!.a >>> 0;
          const sizePtr = args[1]!.a >>> 0;
          if (!checkRange(mem0, argcPtr, 4) || !checkRange(mem0, sizePtr, 4)) return okErrno(WASI_EFAULT);
          writeU32(mem0, argcPtr, this.argvBytes.length);
          writeU32(mem0, sizePtr, this.argvTotalBytes);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "args_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, this.argvBytes.length * 4 + this.argvTotalBytes, "args_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const argvPtr = args[0]!.a >>> 0;
          const bufPtr = args[1]!.a >>> 0;
          if (!checkRange(mem0, argvPtr, this.argvBytes.length * 4) || !checkRange(mem0, bufPtr, this.argvTotalBytes)) {
            return okErrno(WASI_EFAULT);
          }
          let cur = bufPtr;
          for (let i = 0; i < this.argvBytes.length; i++) {
            const b = this.argvBytes[i]!;
            writeU32(mem0, argvPtr + i * 4, cur);
            mem0.set(b, cur);
            cur += b.length;
          }
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "environ_sizes_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "environ_sizes_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const cntPtr = args[0]!.a >>> 0;
          const sizePtr = args[1]!.a >>> 0;
          if (!checkRange(mem0, cntPtr, 4) || !checkRange(mem0, sizePtr, 4)) return okErrno(WASI_EFAULT);
          writeU32(mem0, cntPtr, 0);
          writeU32(mem0, sizePtr, 0);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "environ_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (_args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "environ_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "clock_res_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "clock_res_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const clockId = args[0]!.a >>> 0;
          const outPtr = args[1]!.a >>> 0;
          if (clockId > 3) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, outPtr, 8)) return okErrno(WASI_EFAULT);
          const resNs = this.clockStartNs !== null ? 1000n : clockId === 0 ? 1_000_000n : 1n;
          writeU64BigInt(mem0, outPtr, resNs);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "clock_time_get") {
      return {
        params: [VAL_I32, VAL_I64, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "clock_time_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const clockId = args[0]!.a >>> 0;
          const outPtr = args[2]!.a >>> 0;
          if (clockId > 3) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, outPtr, 8)) return okErrno(WASI_EFAULT);
          const ns = this.readClockNs(clockId, true);
          writeU64BigInt(mem0, outPtr, ns);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "random_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const ptr = args[0]!.a >>> 0;
          const len = args[1]!.a >>> 0;
          const chargeLen = len > MAX_WASI_RANDOM_BYTES ? MAX_WASI_RANDOM_BYTES : len;
          const stop = chargeOrStop(chargeFuel, chargeLen, "random_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (len > MAX_WASI_RANDOM_BYTES) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, ptr, len)) return okErrno(WASI_EFAULT);
          if (this.testRngState !== null) {
            for (let i = 0; i < len; i++) {
              mem0[ptr + i] = this.nextTestRandomByte();
            }
          } else if (len > 0) {
            const raw = randomBytes(len);
            for (let i = 0; i < len; i++) {
              mem0[ptr + i] = raw[i] as number;
            }
          }
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "proc_exit") {
      return {
        params: [VAL_I32],
        results: [],
        call: (args: WasmValue[], _mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "proc_exit");
          if (stop !== null) return stop;
          const code = args[0]!.a >>> 0;
          this.exited = true;
          this.exitCode = code;
          return { ok: false, trap: "host-trap", detail: WASI_PROC_EXIT_PREFIX + String(code) };
        },
      };
    }

    if (name === "fd_close") {
      return {
        params: [VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], _mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "fd_close");
          if (stop !== null) return stop;
          const fd = args[0]!.a | 0;
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          this.fds.delete(fd);
          if (entry.kind === "file" && entry.writable) {
            if (entry.node.openFds > 0) entry.node.openFds -= 1;
            this.reclaimFileNodeIfFinal(entry.node);
          } else if (entry.kind === "dir" && entry.writable) {
            if (entry.node.openFds > 0) entry.node.openFds -= 1;
            this.reclaimDirNodeIfFinal(entry.node);
          }
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_fdstat_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "fd_fdstat_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const fd = args[0]!.a | 0;
          const outPtr = args[1]!.a >>> 0;
          if (!checkRange(mem0, outPtr, 24)) return okErrno(WASI_EFAULT);
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          for (let i = 0; i < 24; i++) mem0[outPtr + i] = 0;
          if (entry.kind === "stdin" || entry.kind === "stdout" || entry.kind === "stderr") {
            mem0[outPtr] = FILETYPE_CHARACTER_DEVICE;
            const rights = entry.kind === "stdin" ? RIGHT_FD_READ : RIGHT_FD_WRITE;
            writeU64Parts(mem0, outPtr + 8, rights, 0);
            writeU64Parts(mem0, outPtr + 16, 0, 0);
          } else if (entry.kind === "preopen_dir" || entry.kind === "dir") {
            mem0[outPtr] = FILETYPE_DIRECTORY;
            const dRights = entry.writable ? RW_DIR_RIGHTS_LO : RO_DIR_RIGHTS_LO;
            const fRights = entry.writable ? RW_FILE_RIGHTS_LO : RO_FILE_RIGHTS_LO;
            writeU64Parts(mem0, outPtr + 8, dRights, 0);
            writeU64Parts(mem0, outPtr + 16, (dRights | fRights) >>> 0, 0);
          } else {
            mem0[outPtr] = FILETYPE_REGULAR_FILE;
            writeU64Parts(mem0, outPtr + 8, entry.writable ? RW_FILE_RIGHTS_LO : RO_FILE_RIGHTS_LO, 0);
            writeU64Parts(mem0, outPtr + 16, 0, 0);
          }
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_filestat_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "fd_filestat_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const fd = args[0]!.a | 0;
          const outPtr = args[1]!.a >>> 0;
          if (!checkRange(mem0, outPtr, 64)) return okErrno(WASI_EFAULT);
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          if (entry.kind === "stdin" || entry.kind === "stdout" || entry.kind === "stderr") {
            for (let i = 0; i < 64; i++) mem0[outPtr + i] = 0;
            mem0[outPtr + 16] = FILETYPE_CHARACTER_DEVICE;
            return okErrno(WASI_ESUCCESS);
          }
          this.writeSnapshotFilestat(mem0, outPtr, entry.node);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_prestat_get") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "fd_prestat_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const fd = args[0]!.a | 0;
          const outPtr = args[1]!.a >>> 0;
          if (!checkRange(mem0, outPtr, 8)) return okErrno(WASI_EFAULT);
          const entry = this.fds.get(fd);
          if (entry === undefined || entry.kind !== "preopen_dir") return okErrno(WASI_EBADF);
          writeU32(mem0, outPtr, 0); // PREOPENTYPE_DIR
          writeU32(mem0, outPtr + 4, entry.preopenPath.length);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_prestat_dir_name") {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, WASI_FIXTURE_PATH_BYTES.length, "fd_prestat_dir_name");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const fd = args[0]!.a | 0;
          const pathPtr = args[1]!.a >>> 0;
          const pathLen = args[2]!.a >>> 0;
          const entry = this.fds.get(fd);
          if (entry === undefined || entry.kind !== "preopen_dir") return okErrno(WASI_EBADF);
          const enc = new TextEncoder().encode(entry.preopenPath);
          if (pathLen < enc.length) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, enc.length)) return okErrno(WASI_EFAULT);
          mem0.set(enc, pathPtr);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_write") {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const fd = args[0]!.a | 0;
          const iovsPtr = args[1]!.a >>> 0;
          const iovsLen = args[2]!.a >>> 0;
          const nwrittenPtr = args[3]!.a >>> 0;
          const iovCharge = iovsLen > MAX_IOVECS ? MAX_IOVECS : iovsLen;
          const iovStop = chargeOrStop(chargeFuel, iovCharge, "fd_write");
          if (iovStop !== null) return iovStop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (iovsLen > MAX_IOVECS) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, nwrittenPtr, 4) || !checkRange(mem0, iovsPtr, iovsLen * 8)) {
            return okErrno(WASI_EFAULT);
          }
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          if (entry.kind !== "stdout" && entry.kind !== "stderr" && !(entry.kind === "file" && entry.writable)) {
            return okErrno(entry.kind === "stdin" ? WASI_EBADF : WASI_EROFS);
          }
          const spans: { ptr: number; len: number }[] = [];
          let totalWant = 0;
          for (let i = 0; i < iovsLen; i++) {
            const ptr = readU32(mem0, iovsPtr + i * 8);
            const len = readU32(mem0, iovsPtr + i * 8 + 4);
            if (!checkRange(mem0, ptr, len)) return okErrno(WASI_EFAULT);
            if (totalWant + len > MAX_WASI_IO_BYTES) return okErrno(WASI_EINVAL);
            totalWant += len;
            spans.push({ ptr, len });
          }
          const byteStop = chargeOrStop(chargeFuel, totalWant, "fd_write");
          if (byteStop !== null) return byteStop;
          if (entry.kind === "file") {
            const node = entry.node;
            const writePos = entry.append ? node.bytes.length : entry.pos;
            const endPos = writePos + totalWant;
            if (endPos > node.bytes.length) {
              const resized = this.resizeOutputFileNode(node, endPos, chargeFuel, "fd_write");
              if (!resized.ok) return resized.res;
            }
            let cur = writePos;
            for (let i = 0; i < spans.length; i++) {
              const sp = spans[i]!;
              if (sp.len === 0) continue;
              node.bytes.set(mem0.subarray(sp.ptr, sp.ptr + sp.len), cur);
              cur += sp.len;
            }
            entry.pos = cur;
            writeU32(mem0, nwrittenPtr, totalWant);
            return okErrno(WASI_ESUCCESS);
          }
          let totalWritten = 0;
          for (let i = 0; i < spans.length; i++) {
            const sp = spans[i]!;
            if (sp.len === 0) continue;
            const slice = mem0.subarray(sp.ptr, sp.ptr + sp.len);
            if (entry.kind === "stdout") {
              this.appendStdio(this.stdoutBuf, this.stdoutCap, slice, false);
            } else {
              this.appendStdio(this.stderrBuf, this.stderrCap, slice, true);
            }
            totalWritten += sp.len;
          }
          writeU32(mem0, nwrittenPtr, totalWritten);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_read") {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const fd = args[0]!.a | 0;
          const iovsPtr = args[1]!.a >>> 0;
          const iovsLen = args[2]!.a >>> 0;
          const nreadPtr = args[3]!.a >>> 0;
          const iovCharge = iovsLen > MAX_IOVECS ? MAX_IOVECS : iovsLen;
          const iovStop = chargeOrStop(chargeFuel, iovCharge, "fd_read");
          if (iovStop !== null) return iovStop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (iovsLen > MAX_IOVECS) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, nreadPtr, 4) || !checkRange(mem0, iovsPtr, iovsLen * 8)) {
            return okErrno(WASI_EFAULT);
          }
          const entry = this.fds.get(fd);
          if (entry === undefined || (entry.kind !== "stdin" && entry.kind !== "file")) {
            return okErrno(WASI_EBADF);
          }
          const spans: { ptr: number; len: number }[] = [];
          let totalWant = 0;
          for (let i = 0; i < iovsLen; i++) {
            const ptr = readU32(mem0, iovsPtr + i * 8);
            const len = readU32(mem0, iovsPtr + i * 8 + 4);
            if (!checkRange(mem0, ptr, len)) return okErrno(WASI_EFAULT);
            if (totalWant + len > MAX_WASI_IO_BYTES) return okErrno(WASI_EINVAL);
            totalWant += len;
            spans.push({ ptr, len });
          }
          const totalAvail =
            entry.kind === "stdin"
              ? this.stdin.length - this.stdinPos
              : entry.pos < entry.node.bytes.length
                ? entry.node.bytes.length - entry.pos
                : 0;
          const plannedRead = totalWant < totalAvail ? totalWant : totalAvail;
          const byteStop = chargeOrStop(chargeFuel, plannedRead, "fd_read");
          if (byteStop !== null) return byteStop;
          let totalRead = 0;
          for (let i = 0; i < spans.length; i++) {
            const sp = spans[i]!;
            if (sp.len === 0) continue;
            if (entry.kind === "stdin") {
              const avail = this.stdin.length - this.stdinPos;
              const take = sp.len < avail ? sp.len : avail;
              for (let b = 0; b < take; b++) {
                mem0[sp.ptr + b] = this.stdin[this.stdinPos + b] as number;
              }
              this.stdinPos += take;
              totalRead += take;
              if (take < sp.len) break;
            } else {
              const src = entry.node.bytes;
              const avail = entry.pos < src.length ? src.length - entry.pos : 0;
              const take = sp.len < avail ? sp.len : avail;
              for (let b = 0; b < take; b++) {
                mem0[sp.ptr + b] = src[entry.pos + b] as number;
              }
              entry.pos += take;
              totalRead += take;
              if (take < sp.len) break;
            }
          }
          writeU32(mem0, nreadPtr, totalRead);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_pread") {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I64, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const fd = args[0]!.a | 0;
          const iovsPtr = args[1]!.a >>> 0;
          const iovsLen = args[2]!.a >>> 0;
          const offLo = args[3]!.a >>> 0;
          const offHi = args[3]!.b >>> 0;
          const nreadPtr = args[4]!.a >>> 0;
          const iovCharge = iovsLen > MAX_IOVECS ? MAX_IOVECS : iovsLen;
          const iovStop = chargeOrStop(chargeFuel, iovCharge, "fd_pread");
          if (iovStop !== null) return iovStop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (iovsLen > MAX_IOVECS) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, nreadPtr, 4) || !checkRange(mem0, iovsPtr, iovsLen * 8)) {
            return okErrno(WASI_EFAULT);
          }
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          if (entry.kind === "stdin" || entry.kind === "stdout" || entry.kind === "stderr") {
            return okErrno(WASI_ESPIPE);
          }
          if (entry.kind !== "file") return okErrno(WASI_EBADF);
          const spans: { ptr: number; len: number }[] = [];
          let totalWant = 0;
          for (let i = 0; i < iovsLen; i++) {
            const ptr = readU32(mem0, iovsPtr + i * 8);
            const len = readU32(mem0, iovsPtr + i * 8 + 4);
            if (!checkRange(mem0, ptr, len)) return okErrno(WASI_EFAULT);
            if (totalWant + len > MAX_WASI_IO_BYTES) return okErrno(WASI_EINVAL);
            totalWant += len;
            spans.push({ ptr, len });
          }
          const src = entry.node.bytes;
          const offsetBig = (BigInt(offHi) << 32n) | BigInt(offLo);
          let cur = offsetBig >= BigInt(src.length) ? src.length : Number(offsetBig);
          const totalAvail = cur < src.length ? src.length - cur : 0;
          const plannedRead = totalWant < totalAvail ? totalWant : totalAvail;
          const byteStop = chargeOrStop(chargeFuel, plannedRead, "fd_pread");
          if (byteStop !== null) return byteStop;
          let totalRead = 0;
          for (let i = 0; i < spans.length; i++) {
            const sp = spans[i]!;
            if (sp.len === 0) continue;
            const avail = cur < src.length ? src.length - cur : 0;
            const take = sp.len < avail ? sp.len : avail;
            for (let b = 0; b < take; b++) {
              mem0[sp.ptr + b] = src[cur + b] as number;
            }
            cur += take;
            totalRead += take;
            if (take < sp.len) break;
          }
          writeU32(mem0, nreadPtr, totalRead);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_tell") {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "fd_tell");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const fd = args[0]!.a | 0;
          const outPtr = args[1]!.a >>> 0;
          if (!checkRange(mem0, outPtr, 8)) return okErrno(WASI_EFAULT);
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          if (entry.kind === "stdin" || entry.kind === "stdout" || entry.kind === "stderr") {
            return okErrno(WASI_ESPIPE);
          }
          if (entry.kind !== "file") return okErrno(WASI_EBADF);
          writeU64Number(mem0, outPtr, entry.pos);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_seek") {
      return {
        params: [VAL_I32, VAL_I64, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, "fd_seek");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const fd = args[0]!.a | 0;
          const offLo = args[1]!.a >>> 0;
          const offHi = args[1]!.b >>> 0;
          const whence = args[2]!.a >>> 0;
          const outPtr = args[3]!.a >>> 0;
          if (!checkRange(mem0, outPtr, 8)) return okErrno(WASI_EFAULT);
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          if (entry.kind === "stdin" || entry.kind === "stdout" || entry.kind === "stderr") {
            return okErrno(WASI_ESPIPE);
          }
          if (entry.kind !== "file") return okErrno(WASI_EBADF);
          const offSigned = BigInt.asIntN(64, (BigInt(offHi) << 32n) | BigInt(offLo));
          let base: bigint;
          if (whence === 0) base = 0n;
          else if (whence === 1) base = BigInt(entry.pos);
          else if (whence === 2) base = BigInt(entry.node.bytes.length);
          else return okErrno(WASI_EINVAL);
          const next = base + offSigned;
          if (next < 0n || next > BigInt(Number.MAX_SAFE_INTEGER)) return okErrno(WASI_EINVAL);
          entry.pos = Number(next);
          writeU64BigInt(mem0, outPtr, next);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_readdir") {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I64, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const fd = args[0]!.a | 0;
          const bufPtr = args[1]!.a >>> 0;
          const bufLen = args[2]!.a >>> 0;
          const cookieLo = args[3]!.a >>> 0;
          const cookieHi = args[3]!.b >>> 0;
          const usedPtr = args[4]!.a >>> 0;
          const chargeLen = bufLen > MAX_WASI_IO_BYTES ? MAX_WASI_IO_BYTES : bufLen;
          const stop = chargeOrStop(chargeFuel, chargeLen, "fd_readdir");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (bufLen > MAX_WASI_IO_BYTES) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, usedPtr, 4) || !checkRange(mem0, bufPtr, bufLen)) return okErrno(WASI_EFAULT);
          const entry = this.fds.get(fd);
          if (entry === undefined || (entry.kind !== "preopen_dir" && entry.kind !== "dir")) {
            return okErrno(WASI_EBADF);
          }
          const names = entry.node.sortedNames;
          const startIdx = cookieHi !== 0 ? names.length : cookieLo;
          const enc = new TextEncoder();
          let written = 0;
          for (let i = startIdx; i < names.length; i++) {
            const room = bufLen - written;
            if (room <= 0) break;
            const nm = names[i]!;
            const nmBytes = enc.encode(nm);
            const recSize = 24 + nmBytes.length;
            const copyLen = recSize < room ? recSize : room;
            const child = entry.node.entries.get(nm);
            const rec = new Uint8Array(recSize);
            writeU64Number(rec, 0, i + 1); // d_next
            writeU64Number(rec, 8, child !== undefined ? child.ino : i + 1); // d_ino
            writeU32(rec, 16, nmBytes.length); // d_namlen
            rec[20] = child !== undefined && child.kind === "dir" ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE;
            rec.set(nmBytes, 24);
            mem0.set(rec.subarray(0, copyLen), bufPtr + written);
            written += copyLen;
            if (copyLen < recSize) break;
          }
          writeU32(mem0, usedPtr, written);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "path_filestat_get") {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const dirfd = args[0]!.a | 0;
          const pathPtr = args[2]!.a >>> 0;
          const pathLen = args[3]!.a >>> 0;
          const outPtr = args[4]!.a >>> 0;
          const pathCharge = pathLen > 4096 ? 4096 : pathLen;
          const stop = chargeOrStop(chargeFuel, pathCharge, "path_filestat_get");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (pathLen > 4096) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, pathLen) || !checkRange(mem0, outPtr, 64)) {
            return okErrno(WASI_EFAULT);
          }
          const rel = new TextDecoder().decode(mem0.subarray(pathPtr, pathPtr + pathLen));
          const resolved = this.resolveSnapshotNode(dirfd, rel);
          if (!resolved.ok) return okErrno(resolved.errno);
          this.writeSnapshotFilestat(mem0, outPtr, resolved.node);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "path_open") {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I64, VAL_I64, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const dirfd = args[0]!.a | 0;
          const pathPtr = args[2]!.a >>> 0;
          const pathLen = args[3]!.a >>> 0;
          const oflags = args[4]!.a >>> 0;
          const rightsBaseLo = args[5]!.a >>> 0;
          const rightsBaseHi = args[5]!.b >>> 0;
          const rightsInhLo = args[6]!.a >>> 0;
          const rightsInhHi = args[6]!.b >>> 0;
          const fdflags = args[7]!.a >>> 0;
          const fdOutPtr = args[8]!.a >>> 0;
          const pathCharge = pathLen > 4096 ? 4096 : pathLen;
          const stop = chargeOrStop(chargeFuel, pathCharge, "path_open");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (pathLen > 4096) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, pathLen) || !checkRange(mem0, fdOutPtr, 4)) {
            return okErrno(WASI_EFAULT);
          }
          const baseFd = this.fds.get(dirfd);
          if (baseFd === undefined || (baseFd.kind !== "preopen_dir" && baseFd.kind !== "dir")) {
            return okErrno(WASI_EBADF);
          }
          const wantsMut =
            (oflags & (OFLAG_CREAT | OFLAG_EXCL | OFLAG_TRUNC)) !== 0 ||
            rightsBaseHi !== 0 ||
            (rightsBaseLo & WRITE_RIGHTS_MASK_LO) !== 0 ||
            rightsInhHi !== 0 ||
            (rightsInhLo & WRITE_RIGHTS_MASK_LO) !== 0;
          if (wantsMut && !baseFd.writable) {
            return okErrno(WASI_EROFS);
          }
          if (this.fds.size >= MAX_OPEN_FDS) return okErrno(WASI_EMFILE);
          const rel = new TextDecoder().decode(mem0.subarray(pathPtr, pathPtr + pathLen));

          if (baseFd.writable && (oflags & (OFLAG_CREAT | OFLAG_EXCL | OFLAG_TRUNC)) !== 0) {
            if ((oflags & OFLAG_DIRECTORY) !== 0) return okErrno(WASI_EINVAL);
            const parentRes = this.resolveParentForMutation(dirfd, rel);
            if (!parentRes.ok) return okErrno(parentRes.errno);
            const existing = parentRes.parent.entries.get(parentRes.leaf);
            if (existing !== undefined) {
              if ((oflags & OFLAG_EXCL) !== 0) return okErrno(WASI_EEXIST);
              if (existing.kind === "dir") return okErrno(WASI_EISDIR);
              if (existing.kind === "symlink") return okErrno(WASI_EACCES);
              if ((oflags & OFLAG_TRUNC) !== 0) {
                const shrunk = this.resizeOutputFileNode(existing, 0, chargeFuel, "path_open");
                if (!shrunk.ok) return shrunk.res;
              }
              existing.openFds += 1;
              const fd = this.nextFd++;
              this.fds.set(fd, {
                kind: "file",
                node: existing,
                pos: 0,
                writable: true,
                append: (fdflags & FDFLAG_APPEND) !== 0,
              });
              writeU32(mem0, fdOutPtr, fd);
              return okErrno(WASI_ESUCCESS);
            }
            if ((oflags & OFLAG_CREAT) === 0) return okErrno(WASI_ENOENT);
            if (this.outputInodes + 1 > MAX_OUTPUT_INODES) return okErrno(WASI_ENOSPC);
            const created: SnapshotFileNode = {
              kind: "file",
              ino: this.outputNextIno++,
              bytes: new Uint8Array(0),
              openFds: 1,
              unlinked: false,
              atimeNs: 0n,
              mtimeNs: 0n,
              ctimeNs: 0n,
            };
            parentRes.parent.entries.set(parentRes.leaf, created);
            refreshSortedNames(parentRes.parent);
            this.outputInodes += 1;
            const fd = this.nextFd++;
            this.fds.set(fd, {
              kind: "file",
              node: created,
              pos: 0,
              writable: true,
              append: (fdflags & FDFLAG_APPEND) !== 0,
            });
            writeU32(mem0, fdOutPtr, fd);
            return okErrno(WASI_ESUCCESS);
          }

          const resolved = this.resolveSnapshotNode(dirfd, rel);
          if (!resolved.ok) return okErrno(resolved.errno);
          if (resolved.node.kind === "dir") {
            const fd = this.nextFd++;
            if (resolved.writable) resolved.node.openFds += 1;
            this.fds.set(fd, { kind: "dir", node: resolved.node, writable: resolved.writable });
            writeU32(mem0, fdOutPtr, fd);
            return okErrno(WASI_ESUCCESS);
          }
          if ((oflags & OFLAG_DIRECTORY) !== 0) return okErrno(WASI_ENOTDIR);
          if (resolved.writable) {
            resolved.node.openFds += 1;
          }
          const fd = this.nextFd++;
          this.fds.set(fd, {
            kind: "file",
            node: resolved.node,
            pos: 0,
            writable: resolved.writable,
            append: (fdflags & FDFLAG_APPEND) !== 0,
          });
          writeU32(mem0, fdOutPtr, fd);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_filestat_set_size" && this.hasGrant("fs-write")) {
      return {
        params: [VAL_I32, VAL_I64],
        results: [VAL_I32],
        call: (args: WasmValue[], _mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const baseStop = chargeOrStop(chargeFuel, 0, "fd_filestat_set_size");
          if (baseStop !== null) return baseStop;
          const fd = args[0]!.a | 0;
          const sizeLo = args[1]!.a >>> 0;
          const sizeHi = args[1]!.b >>> 0;
          const entry = this.fds.get(fd);
          if (entry === undefined || entry.kind !== "file") return okErrno(WASI_EBADF);
          if (!entry.writable) return okErrno(WASI_EROFS);
          if (sizeHi !== 0 || sizeLo > MAX_OUTPUT_TOTAL_BYTES) return okErrno(WASI_EFBIG);
          const resized = this.resizeOutputFileNode(entry.node, sizeLo, chargeFuel, "fd_filestat_set_size");
          if (!resized.ok) return resized.res;
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if ((name === "fd_sync" || name === "fd_datasync") && this.hasGrant("fs-write")) {
      return {
        params: [VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], _mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 0, name);
          if (stop !== null) return stop;
          const fd = args[0]!.a | 0;
          const entry = this.fds.get(fd);
          if (entry === undefined) return okErrno(WASI_EBADF);
          if (entry.kind === "stdin" || entry.kind === "stdout" || entry.kind === "stderr") {
            return okErrno(WASI_EINVAL);
          }
          if (!entry.writable) return okErrno(WASI_EROFS);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "path_create_directory" && this.hasGrant("fs-write")) {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const pathLen = args[2]!.a >>> 0;
          const stop = chargeOrStop(chargeFuel, pathLen > 4096 ? 4096 : pathLen, "path_create_directory");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const dirfd = args[0]!.a | 0;
          const pathPtr = args[1]!.a >>> 0;
          if (pathLen > 4096) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, pathLen)) return okErrno(WASI_EFAULT);
          const rel = new TextDecoder().decode(mem0.subarray(pathPtr, pathPtr + pathLen));
          const parentRes = this.resolveParentForMutation(dirfd, rel);
          if (!parentRes.ok) return okErrno(parentRes.errno);
          if (parentRes.parent.entries.has(parentRes.leaf)) return okErrno(WASI_EEXIST);
          if (this.outputInodes + 1 > MAX_OUTPUT_INODES) return okErrno(WASI_ENOSPC);
          parentRes.parent.entries.set(parentRes.leaf, makeEmptyOutputDir(this.outputNextIno++));
          refreshSortedNames(parentRes.parent);
          this.outputInodes += 1;
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "path_unlink_file" && this.hasGrant("fs-write")) {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const pathLen = args[2]!.a >>> 0;
          const stop = chargeOrStop(chargeFuel, pathLen > 4096 ? 4096 : pathLen, "path_unlink_file");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const dirfd = args[0]!.a | 0;
          const pathPtr = args[1]!.a >>> 0;
          if (pathLen > 4096) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, pathLen)) return okErrno(WASI_EFAULT);
          const rel = new TextDecoder().decode(mem0.subarray(pathPtr, pathPtr + pathLen));
          const parentRes = this.resolveParentForMutation(dirfd, rel);
          if (!parentRes.ok) return okErrno(parentRes.errno);
          const existing = parentRes.parent.entries.get(parentRes.leaf);
          if (existing === undefined) return okErrno(WASI_ENOENT);
          if (existing.kind === "dir") return okErrno(WASI_EISDIR);
          parentRes.parent.entries.delete(parentRes.leaf);
          refreshSortedNames(parentRes.parent);
          if (existing.kind === "file") {
            existing.unlinked = true;
            this.reclaimFileNodeIfFinal(existing);
          } else {
            if (this.outputInodes > 0) this.outputInodes -= 1;
          }
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "path_remove_directory" && this.hasGrant("fs-write")) {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const pathLen = args[2]!.a >>> 0;
          const stop = chargeOrStop(chargeFuel, pathLen > 4096 ? 4096 : pathLen, "path_remove_directory");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const dirfd = args[0]!.a | 0;
          const pathPtr = args[1]!.a >>> 0;
          if (pathLen > 4096) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, pathLen)) return okErrno(WASI_EFAULT);
          const rel = new TextDecoder().decode(mem0.subarray(pathPtr, pathPtr + pathLen));
          const parentRes = this.resolveParentForMutation(dirfd, rel);
          if (!parentRes.ok) return okErrno(parentRes.errno);
          const existing = parentRes.parent.entries.get(parentRes.leaf);
          if (existing === undefined) return okErrno(WASI_ENOENT);
          if (existing.kind !== "dir") return okErrno(WASI_ENOTDIR);
          if (existing.entries.size > 0) return okErrno(WASI_ENOTEMPTY);
          parentRes.parent.entries.delete(parentRes.leaf);
          refreshSortedNames(parentRes.parent);
          existing.unlinked = true;
          this.reclaimDirNodeIfFinal(existing);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "path_rename" && this.hasGrant("fs-write")) {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const oldLen = args[2]!.a >>> 0;
          const newLen = args[5]!.a >>> 0;
          const stop = chargeOrStop(
            chargeFuel,
            (oldLen > 4096 ? 4096 : oldLen) + (newLen > 4096 ? 4096 : newLen),
            "path_rename",
          );
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const oldFd = args[0]!.a | 0;
          const oldPtr = args[1]!.a >>> 0;
          const newFd = args[3]!.a | 0;
          const newPtr = args[4]!.a >>> 0;
          if (oldLen > 4096 || newLen > 4096) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, oldPtr, oldLen) || !checkRange(mem0, newPtr, newLen)) {
            return okErrno(WASI_EFAULT);
          }
          const dec = new TextDecoder();
          const oldParent = this.resolveParentForMutation(oldFd, dec.decode(mem0.subarray(oldPtr, oldPtr + oldLen)));
          if (!oldParent.ok) return okErrno(oldParent.errno);
          const newParent = this.resolveParentForMutation(newFd, dec.decode(mem0.subarray(newPtr, newPtr + newLen)));
          if (!newParent.ok) return okErrno(newParent.errno);
          const srcNode = oldParent.parent.entries.get(oldParent.leaf);
          if (srcNode === undefined) return okErrno(WASI_ENOENT);
          if (oldParent.parent === newParent.parent && oldParent.leaf === newParent.leaf) {
            // Self-rename is a no-op; never adjust byte or inode quotas.
            return okErrno(WASI_ESUCCESS);
          }
          if (srcNode.kind === "dir" && isDirAncestor(srcNode, newParent.parent)) {
            return okErrno(WASI_EINVAL);
          }
          if (newParent.depth + subtreeMaxDepth(srcNode) > MAX_OUTPUT_DEPTH) {
            return okErrno(WASI_EINVAL);
          }
          const dstNode = newParent.parent.entries.get(newParent.leaf);
          if (dstNode !== undefined) {
            if (dstNode.kind === "dir" && srcNode.kind !== "dir") return okErrno(WASI_EISDIR);
            if (dstNode.kind !== "dir" && srcNode.kind === "dir") return okErrno(WASI_ENOTDIR);
            if (dstNode.kind === "dir" && dstNode.entries.size > 0) return okErrno(WASI_ENOTEMPTY);
            if (dstNode.kind === "file") {
              dstNode.unlinked = true;
              this.reclaimFileNodeIfFinal(dstNode);
            } else if (dstNode.kind === "dir") {
              dstNode.unlinked = true;
              this.reclaimDirNodeIfFinal(dstNode);
            }
          }
          oldParent.parent.entries.delete(oldParent.leaf);
          refreshSortedNames(oldParent.parent);
          newParent.parent.entries.set(newParent.leaf, srcNode);
          refreshSortedNames(newParent.parent);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "sched_yield") {
      return {
        params: [],
        results: [VAL_I32],
        call: (_args: WasmValue[], _mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 1, "sched_yield");
          if (stop !== null) return stop;
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    if (name === "fd_fdstat_set_flags" && this.allowFuzzRuntimeImports) {
      return {
        params: [VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], _mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const stop = chargeOrStop(chargeFuel, 1, "fd_fdstat_set_flags");
          if (stop !== null) return stop;
          const fd = args[0]!.a | 0;
          const fdflags = args[1]!.a >>> 0;
          if (this.fds.get(fd) === undefined) return okErrno(WASI_EBADF);
          if ((fdflags & ~0x1f) !== 0) return okErrno(WASI_EINVAL);
          // Fail closed without mutating host file descriptor flags.
          return okErrno(WASI_ENOTSUP);
        },
      };
    }

    if (name === "poll_oneoff" && (this.hasGrant("poll") || this.allowTraceRuntimeImports)) {
      return {
        params: [VAL_I32, VAL_I32, VAL_I32, VAL_I32],
        results: [VAL_I32],
        call: (args: WasmValue[], mem0: Uint8Array | null, chargeFuel?: HostCallMeter): HostFuncResult => {
          const nsubs = args[2]!.a >>> 0;
          const pollCharge = (nsubs > MAX_POLL_SUBSCRIPTIONS ? MAX_POLL_SUBSCRIPTIONS : nsubs) * 48;
          const stop = chargeOrStop(chargeFuel, pollCharge, "poll_oneoff");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          const inPtr = args[0]!.a >>> 0;
          const outPtr = args[1]!.a >>> 0;
          const neventsPtr = args[3]!.a >>> 0;
          if (nsubs === 0 || nsubs > MAX_POLL_SUBSCRIPTIONS) return okErrno(WASI_EINVAL);
          if (
            !checkRange(mem0, inPtr, nsubs * 48) ||
            !checkRange(mem0, outPtr, nsubs * 32) ||
            !checkRange(mem0, neventsPtr, 4)
          ) {
            return okErrno(WASI_EFAULT);
          }
          // Pass 1: inspect all subscriptions to separate immediately ready events from pending timers
          // and find the earliest wakeup across pending clock subscriptions.
          let hasImmediate = false;
          let minPendingWaitNs: bigint | null = null;
          const subUdLo: number[] = [];
          const subUdHi: number[] = [];
          const subTag: number[] = [];
          const subClockErr: number[] = [];
          const subClockWaitNs: bigint[] = [];
          const subFd: number[] = [];

          for (let i = 0; i < nsubs; i++) {
            const subOff = inPtr + i * 48;
            subUdLo.push(readU32(mem0, subOff));
            subUdHi.push(readU32(mem0, subOff + 4));
            const tag = mem0[subOff + 8] as number;
            subTag.push(tag);
            if (tag === 0) {
              const clkId = readU32(mem0, subOff + 16);
              const tLo = readU32(mem0, subOff + 24);
              const tHi = readU32(mem0, subOff + 28);
              const subFlags = (mem0[subOff + 40]! | (mem0[subOff + 41]! << 8)) >>> 0;
              subFd.push(-1);
              if (clkId > 3) {
                subClockErr.push(WASI_EINVAL);
                subClockWaitNs.push(0n);
                hasImmediate = true;
              } else {
                const rawTimeout = (BigInt(tHi) << 32n) | BigInt(tLo);
                let remNs: bigint;
                if ((subFlags & 1) !== 0) {
                  // SUBSCRIPTION_CLOCK_ABSTIME: deadline relative to current observable clock
                  const nowNs = this.readClockNs(clkId, false);
                  remNs = rawTimeout > nowNs ? rawTimeout - nowNs : 0n;
                } else {
                  remNs = rawTimeout;
                }
                subClockErr.push(0);
                subClockWaitNs.push(remNs);
                if (remNs === 0n) {
                  hasImmediate = true;
                } else if (minPendingWaitNs === null || remNs < minPendingWaitNs) {
                  minPendingWaitNs = remNs;
                }
              }
            } else {
              subClockErr.push(0);
              subClockWaitNs.push(0n);
              subFd.push(tag === 1 || tag === 2 ? (readU32(mem0, subOff + 16) | 0) : -1);
              // All in-memory fd_read / fd_write / invalid-tag subscriptions resolve immediately.
              hasImmediate = true;
            }
          }

          // Pass 2: advance observable clock ONCE by the earliest wakeup (only when nothing is already ready)
          // and emit ONLY the events that are ready at that wakeup point.
          let wakeThresholdNs = 0n;
          if (!hasImmediate && minPendingWaitNs !== null) {
            wakeThresholdNs = minPendingWaitNs;
            if (this.clockStartNs !== null) {
              this.clockTicks += wakeThresholdNs;
            } else {
              this.pollClockOffsetNs += wakeThresholdNs;
            }
          }

          let emitted = 0;
          for (let i = 0; i < nsubs; i++) {
            const tag = subTag[i]!;
            if (tag === 0) {
              const err = subClockErr[i]!;
              const remNs = subClockWaitNs[i]!;
              if (err === 0 && remNs > wakeThresholdNs) continue;
              const evOff = outPtr + emitted * 32;
              for (let z = 0; z < 32; z++) mem0[evOff + z] = 0;
              writeU32(mem0, evOff, subUdLo[i]!);
              writeU32(mem0, evOff + 4, subUdHi[i]!);
              mem0[evOff + 8] = err & 0xff;
              mem0[evOff + 10] = 0;
              emitted += 1;
            } else if (tag === 1 || tag === 2) {
              const evOff = outPtr + emitted * 32;
              for (let z = 0; z < 32; z++) mem0[evOff + z] = 0;
              writeU32(mem0, evOff, subUdLo[i]!);
              writeU32(mem0, evOff + 4, subUdHi[i]!);
              mem0[evOff + 10] = tag;
              const entry = this.fds.get(subFd[i]!);
              if (entry === undefined) {
                mem0[evOff + 8] = WASI_EBADF & 0xff;
              } else if (tag === 1) {
                if (entry.kind === "stdin") {
                  const avail = this.stdin.length - this.stdinPos;
                  writeU64Number(mem0, evOff + 16, avail);
                  if (avail === 0) mem0[evOff + 24] = 1; // EVENTRWFLAGS_FD_READWRITE_HANGUP
                } else if (entry.kind === "file") {
                  const avail = entry.pos < entry.node.bytes.length ? entry.node.bytes.length - entry.pos : 0;
                  writeU64Number(mem0, evOff + 16, avail);
                } else {
                  mem0[evOff + 8] = WASI_EBADF & 0xff;
                }
              } else {
                if (entry.kind === "stdout" || entry.kind === "stderr") {
                  writeU64Number(mem0, evOff + 16, 4096);
                } else if (entry.kind === "file" && entry.writable) {
                  const room = MAX_OUTPUT_TOTAL_BYTES - this.outputTotalBytes;
                  writeU64Number(mem0, evOff + 16, room > 0 ? room : 0);
                } else {
                  mem0[evOff + 8] = WASI_EROFS & 0xff;
                }
              }
              emitted += 1;
            } else {
              const evOff = outPtr + emitted * 32;
              for (let z = 0; z < 32; z++) mem0[evOff + z] = 0;
              writeU32(mem0, evOff, subUdLo[i]!);
              writeU32(mem0, evOff + 4, subUdHi[i]!);
              mem0[evOff + 8] = WASI_EINVAL & 0xff;
              mem0[evOff + 10] = tag & 0xff;
              emitted += 1;
            }
          }
          writeU32(mem0, neventsPtr, emitted);
          return okErrno(WASI_ESUCCESS);
        },
      };
    }

    return null;
  }
}

export type BuildWasiImportsResult =
  | { readonly ok: true; readonly host: WasiPreview1Host | null; readonly imports: ImportEntry[] }
  | { readonly ok: false; readonly code: string; readonly detail: string };

function checkTraceRuntimeWasiImport(
  moduleName: string,
  fieldName: string,
  funcType: WasmFuncType,
  allowFuzzRuntimeImports: boolean,
): { ok: true } | { ok: false; code: string; message: string } | null {
  if (moduleName !== WASI_PREVIEW1_MODULE) return null;
  if (fieldName === "sched_yield") {
    if (funcType.params.length === 0 && funcType.results.length === 1 && funcType.results[0] === "i32") {
      return { ok: true };
    }
    return {
      ok: false,
      code: "import-signature-mismatch",
      message: `${moduleName}.${fieldName} signature does not match WASI preview1`,
    };
  }
  if (fieldName === "fd_fdstat_set_flags" && allowFuzzRuntimeImports) {
    if (
      funcType.params.length === 2 &&
      funcType.params[0] === "i32" &&
      funcType.params[1] === "i32" &&
      funcType.results.length === 1 &&
      funcType.results[0] === "i32"
    ) {
      return { ok: true };
    }
    return {
      ok: false,
      code: "import-signature-mismatch",
      message: `${moduleName}.${fieldName} signature does not match WASI preview1`,
    };
  }
  if (fieldName === "poll_oneoff") {
    if (
      funcType.params.length === 4 &&
      funcType.params[0] === "i32" &&
      funcType.params[1] === "i32" &&
      funcType.params[2] === "i32" &&
      funcType.params[3] === "i32" &&
      funcType.results.length === 1 &&
      funcType.results[0] === "i32"
    ) {
      return { ok: true };
    }
    return {
      ok: false,
      code: "import-signature-mismatch",
      message: `${moduleName}.${fieldName} signature does not match WASI preview1`,
    };
  }
  return null;
}

/**
 * Inspects a decoded WebAssembly module's imports and binds ONLY the exact allowlisted
 * `wasi_snapshot_preview1` functions it declares (plus any explicitly granted opt-in
 * `fs-write` / `poll` capabilities, and `sched_yield` / `poll_oneoff` when
 * `allowTraceRuntimeImports` is set by `zero trace`). Fails closed on any unlisted or
 * ungranted function, signature mismatch, or ungranted `--output-dir`, and returns
 * `host: null` for non-WASI modules.
 */
export function buildWasiPreview1Imports(
  mod: WasmModule,
  opts: WasiHostOptions = {},
): BuildWasiImportsResult {
  let hasWasi = false;
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.module === WASI_PREVIEW1_MODULE && imp.desc.kind === "func") {
      hasWasi = true;
      break;
    }
  }
  if (!hasWasi) {
    return { ok: true, host: null, imports: [] };
  }

  const wantsOutputDir = opts.outputDir !== undefined && opts.outputDir !== null && opts.outputDir.length > 0;
  const hasFsWrite = opts.grants !== undefined && opts.grants.indexOf("fs-write") >= 0;
  if (wantsOutputDir && !hasFsWrite) {
    return {
      ok: false,
      code: "capability-grant-required",
      detail: "--output-dir requires explicit --wasi-grant fs-write",
    };
  }

  const host = new WasiPreview1Host(opts);
  if (opts.fixtureDir !== undefined && opts.fixtureDir !== null && opts.fixtureDir.length > 0 && !host.summary().fixtureGranted) {
    host.closeAll();
    return {
      ok: false,
      code: "fixture-unavailable",
      detail: "cannot establish confined descriptor-relative snapshot for --fixture-dir",
    };
  }
  if (wantsOutputDir && host.summary().outputGranted !== true) {
    host.closeAll();
    return {
      ok: false,
      code: "output-unavailable",
      detail: "cannot establish confined descriptor-relative directory for --output-dir",
    };
  }
  const imports: ImportEntry[] = [];
  const seenNames = new Set<string>();
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.module !== WASI_PREVIEW1_MODULE || imp.desc.kind !== "func") continue;
    const funcType: WasmFuncType | undefined = mod.types[imp.desc.typeIndex];
    if (funcType === undefined) {
      host.closeAll();
      return {
        ok: false,
        code: "import-signature-mismatch",
        detail: `${imp.module}.${imp.name} has no resolved function type`,
      };
    }
    const traceRuntimeCheck =
      opts.allowTraceRuntimeImports === true
        ? checkTraceRuntimeWasiImport(imp.module, imp.name, funcType, opts.allowFuzzRuntimeImports === true)
        : null;
    if (traceRuntimeCheck !== null) {
      if (traceRuntimeCheck.ok === false) {
        host.closeAll();
        return { ok: false, code: traceRuntimeCheck.code, detail: traceRuntimeCheck.message };
      }
    } else {
      const checked = checkWasiImport(imp.module, imp.name, funcType, opts.grants);
      if (checked.ok === false) {
        host.closeAll();
        return { ok: false, code: checked.code, detail: checked.message };
      }
    }
    if (seenNames.has(imp.name)) continue;
    const fn = host.makeHostFunc(imp.name);
    if (fn === null) {
      host.closeAll();
      return {
        ok: false,
        code: "import-not-allowed",
        detail: `${imp.module}.${imp.name} is not enabled in the WASI preview1 host`,
      };
    }
    seenNames.add(imp.name);
    host.importedFunctions.push(imp.name);
    imports.push({
      module: imp.module,
      name: imp.name,
      kind: "func",
      func: fn,
      memory: null,
      global: null,
      table: null,
    });
  }
  return { ok: true, host, imports };
}
