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
  openSync,
  opendirSync,
  readSync,
  statSync,
  type Dir,
  type Dirent,
  type Stats,
} from "node:fs";

import type { WasmFuncType } from "../types.ts";
import { WASI_FIXTURE_FD, WASI_FIXTURE_PATH, WASI_PREVIEW1_MODULE, checkWasiImport } from "../wasi.ts";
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
const WASI_EFAULT: number = 21;
const WASI_EINVAL: number = 28;
const WASI_EMFILE: number = 33;
const WASI_ENOENT: number = 44;
const WASI_ENOTDIR: number = 54;
const WASI_EROFS: number = 69;
const WASI_ESPIPE: number = 70;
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

const HOST_O_RDONLY: number = constants.O_RDONLY;
const HOST_O_DIRECTORY: number = process.platform === "win32" ? 0 : constants.O_DIRECTORY;
const HOST_O_NOFOLLOW: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const HOST_O_NONBLOCK: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;

export const WASI_PROC_EXIT_PREFIX: string = "wasi:proc_exit:";
const WASI_FIXTURE_PATH_BYTES: Uint8Array = new TextEncoder().encode(WASI_FIXTURE_PATH);

export type WasiHostOptions = {
  readonly argv?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly fixtureDir?: string | null;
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
  readonly importedFunctions: readonly string[];
};

type SnapshotFileNode = {
  readonly kind: "file";
  readonly ino: number;
  readonly bytes: Uint8Array;
  readonly atimeNs: bigint;
  readonly mtimeNs: bigint;
  readonly ctimeNs: bigint;
};

type SnapshotDirNode = {
  readonly kind: "dir";
  readonly ino: number;
  readonly entries: ReadonlyMap<string, SnapshotNode>;
  readonly sortedNames: readonly string[];
  readonly atimeNs: bigint;
  readonly mtimeNs: bigint;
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
  | { readonly kind: "preopen_dir"; readonly node: SnapshotDirNode }
  | { readonly kind: "dir"; readonly node: SnapshotDirNode }
  | { readonly kind: "file"; readonly node: SnapshotFileNode; pos: number };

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
    atimeNs: statTimeNs(dirStat.atimeMs),
    mtimeNs: statTimeNs(dirStat.mtimeMs),
    ctimeNs: statTimeNs(dirStat.ctimeMs),
  };
}

/**
 * Opens `fixtureDir` once as a directory descriptor (refusing a symlink root via `O_NOFOLLOW`)
 * and snapshots its contents strictly through descriptor-relative Linux `/proc/self/fd/<fd>`
 * opens. Fails closed on platforms or environments where `/proc/self/fd` descriptor-relative
 * confinement is unavailable.
 */
export function snapshotFixtureRoot(fixtureDir: string): SnapshotDirNode | null {
  if (process.platform !== "linux") {
    return null;
  }
  let rootFd = -1;
  try {
    rootFd = openSync(fixtureDir, HOST_O_RDONLY | HOST_O_DIRECTORY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK);
    const fdStat = fstatSync(rootFd);
    if (!fdStat.isDirectory()) return null;
    // Verify procfs magic-link resolution points to the exact opened descriptor inode.
    const procStat = statSync("/proc/self/fd/" + String(rootFd));
    if (procStat.dev !== fdStat.dev || procStat.ino !== fdStat.ino) {
      return null;
    }
    const budget: SnapshotBudget = { nextIno: 1, entries: 1, totalBytes: 0 };
    return snapshotOpenDirFd(rootFd, 0, budget);
  } catch {
    return null;
  } finally {
    if (rootFd >= 0) {
      try {
        closeSync(rootFd);
      } catch {
        // ignore close errors
      }
    }
  }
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
  private readonly fds: Map<number, WasiFd> = new Map<number, WasiFd>();
  private nextFd: number = 4;
  private testRngState: number | null;
  private readonly clockStartNs: bigint | null;
  private clockTicks: bigint = 0n;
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

    this.fds.set(0, { kind: "stdin" });
    this.fds.set(1, { kind: "stdout" });
    this.fds.set(2, { kind: "stderr" });

    let snap: SnapshotDirNode | null = null;
    if (opts.fixtureDir !== undefined && opts.fixtureDir !== null && opts.fixtureDir.length > 0) {
      snap = snapshotFixtureRoot(opts.fixtureDir);
      if (snap !== null) {
        this.fds.set(WASI_FIXTURE_FD, { kind: "preopen_dir", node: snap });
      }
    }
    this.fixtureSnapshot = snap;
  }

  public closeAll(): void {
    this.fds.clear();
  }

  public summary(): WasiRunSummary {
    return {
      exited: this.exited,
      exitCode: this.exitCode,
      stdoutHex: bytesToHex(this.stdoutBuf),
      stderrHex: bytesToHex(this.stderrBuf),
      stdoutTruncated: this.stdoutTruncated,
      stderrTruncated: this.stderrTruncated,
      fixtureGranted: this.fixtureSnapshot !== null,
      importedFunctions: this.importedFunctions.slice(),
    };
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
   * Resolves a relative WASI path strictly inside the immutable in-memory fixture snapshot.
   * Never touches the live host filesystem after construction.
   */
  private resolveSnapshotNode(
    dirfd: number,
    rawRel: string,
  ): { ok: true; node: SnapshotFileNode | SnapshotDirNode } | { ok: false; errno: number } {
    if (this.fixtureSnapshot === null) return { ok: false, errno: WASI_EBADF };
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
    return { ok: true, node: cur };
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
          let ns: bigint;
          if (this.clockStartNs !== null) {
            this.clockTicks += 1000n;
            ns = this.clockStartNs + this.clockTicks;
          } else if (clockId === 0) {
            ns = BigInt(Date.now()) * 1_000_000n;
          } else {
            const mono = BigInt(Math.floor(performance.now() * 1_000_000));
            ns = mono < this.lastMonotonicNs ? this.lastMonotonicNs : mono;
            this.lastMonotonicNs = ns;
          }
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
            writeU64Parts(mem0, outPtr + 8, RO_DIR_RIGHTS_LO, 0);
            writeU64Parts(mem0, outPtr + 16, (RO_DIR_RIGHTS_LO | RO_FILE_RIGHTS_LO) >>> 0, 0);
          } else {
            mem0[outPtr] = FILETYPE_REGULAR_FILE;
            writeU64Parts(mem0, outPtr + 8, RO_FILE_RIGHTS_LO, 0);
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
          writeU32(mem0, outPtr + 4, WASI_FIXTURE_PATH.length);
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
          if (pathLen < WASI_FIXTURE_PATH_BYTES.length) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, WASI_FIXTURE_PATH_BYTES.length)) return okErrno(WASI_EFAULT);
          mem0.set(WASI_FIXTURE_PATH_BYTES, pathPtr);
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
          if (entry.kind !== "stdout" && entry.kind !== "stderr") {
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
          const fdOutPtr = args[8]!.a >>> 0;
          const pathCharge = pathLen > 4096 ? 4096 : pathLen;
          const stop = chargeOrStop(chargeFuel, pathCharge, "path_open");
          if (stop !== null) return stop;
          if (mem0 === null) return okErrno(WASI_EFAULT);
          if (pathLen > 4096) return okErrno(WASI_EINVAL);
          if (!checkRange(mem0, pathPtr, pathLen) || !checkRange(mem0, fdOutPtr, 4)) {
            return okErrno(WASI_EFAULT);
          }
          if ((oflags & (OFLAG_CREAT | OFLAG_EXCL | OFLAG_TRUNC)) !== 0) {
            return okErrno(WASI_EROFS);
          }
          if (
            rightsBaseHi !== 0 ||
            (rightsBaseLo & WRITE_RIGHTS_MASK_LO) !== 0 ||
            rightsInhHi !== 0 ||
            (rightsInhLo & WRITE_RIGHTS_MASK_LO) !== 0
          ) {
            return okErrno(WASI_EROFS);
          }
          if (this.fds.size >= MAX_OPEN_FDS) return okErrno(WASI_EMFILE);
          const rel = new TextDecoder().decode(mem0.subarray(pathPtr, pathPtr + pathLen));
          const resolved = this.resolveSnapshotNode(dirfd, rel);
          if (!resolved.ok) return okErrno(resolved.errno);
          if (resolved.node.kind === "dir") {
            const fd = this.nextFd++;
            this.fds.set(fd, { kind: "dir", node: resolved.node });
            writeU32(mem0, fdOutPtr, fd);
            return okErrno(WASI_ESUCCESS);
          }
          if ((oflags & OFLAG_DIRECTORY) !== 0) return okErrno(WASI_ENOTDIR);
          const fd = this.nextFd++;
          this.fds.set(fd, { kind: "file", node: resolved.node, pos: 0 });
          writeU32(mem0, fdOutPtr, fd);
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

/**
 * Inspects a decoded WebAssembly module's imports and binds ONLY the exact allowlisted
 * `wasi_snapshot_preview1` functions it declares. Fails closed on any unlisted WASI
 * function or signature mismatch, and returns `host: null` for non-WASI modules.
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

  const host = new WasiPreview1Host(opts);
  if (opts.fixtureDir !== undefined && opts.fixtureDir !== null && opts.fixtureDir.length > 0 && !host.summary().fixtureGranted) {
    host.closeAll();
    return {
      ok: false,
      code: "fixture-unavailable",
      detail: "cannot establish confined descriptor-relative snapshot for --fixture-dir",
    };
  }
  const imports: ImportEntry[] = [];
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
    const checked = checkWasiImport(imp.module, imp.name, funcType);
    if (checked.ok === false) {
      host.closeAll();
      return { ok: false, code: checked.code, detail: checked.message };
    }
    const fn = host.makeHostFunc(imp.name);
    if (fn === null) {
      host.closeAll();
      return {
        ok: false,
        code: "import-not-allowed",
        detail: `${imp.module}.${imp.name} is not implemented in the 18-function WASI preview1 host`,
      };
    }
    if (host.importedFunctions.indexOf(imp.name) < 0) {
      host.importedFunctions.push(imp.name);
    }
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
