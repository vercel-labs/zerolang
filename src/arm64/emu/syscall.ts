/**
 * Linux AArch64 (`asm-generic/unistd.h`) syscall allowlist and sandboxed emulation.
 *
 * Enforces the same `--allow-syscalls` profiles (`elf-static`, `leaf`, or explicit comma-
 * separated names) as `native/guest-exec.c`. Undeclared syscalls terminate the guest with
 * `seccomp` / `SIGSYS` (31). File operations are strictly confined to `/fixture` (read-only)
 * and `/output` (read-write, capped at 64 MiB); every other host path is invisible.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  ftruncateSync,
  lstatSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
  writeSync,
  type Stats,
} from "node:fs";
import { join, normalize, resolve, sep } from "node:path";

import { ARITH_OUT, addrToU64, u64ToAddr } from "./arith.ts";
import { EmuMemory, EMU_PAGE_SIZE, PERM_NONE, PERM_R, PERM_W, PERM_X } from "./memory.ts";
import type { Arm64Cpu } from "./state.ts";

export const SYS_RESULT_CONTINUE: number = 0;
export const SYS_RESULT_EXIT: number = 1;
export const SYS_RESULT_SECCOMP: number = 2;
export const SYS_RESULT_TIMEOUT: number = 3;
export const SYS_RESULT_SIGNAL: number = 4;

export const SIGSYS: number = 31;

const OUTPUT_FSIZE_LIMIT: number = 64 * 1024 * 1024;
const OUTPUT_TOTAL_LIMIT: number = 64 * 1024 * 1024;
const OUTPUT_INODE_LIMIT: number = 256;
const AT_FDCWD_32: number = -100;

const EPERM: number = 1;
const ENOENT: number = 2;
const EBADF: number = 9;
const EAGAIN: number = 11;
const ENOMEM: number = 12;
const EACCES: number = 13;
const EFAULT: number = 14;
const EINVAL: number = 22;
const EMFILE: number = 24;
const ENOTTY: number = 25;
const EFBIG: number = 27;
const ENOSPC: number = 28;
const EROFS: number = 30;
const EPIPE: number = 32;
const ERANGE: number = 34;
const ENOSYS: number = 38;
const ETIMEDOUT: number = 110;
const ESPIPE: number = 29;

const O_ACCMODE: number = 3;
const O_WRONLY: number = 1;
const O_RDWR: number = 2;
const O_CREAT: number = 0x40;
const O_EXCL: number = 0x80;
const O_TRUNC: number = 0x200;
const O_APPEND: number = 0x400;
const O_NONBLOCK_LINUX: number = 0x800;
const O_DIRECTORY: number = 0x4000; // Linux arm64 O_DIRECTORY (040000 octal)
const O_CLOEXEC_LINUX: number = 0x80000;
const MAX_GUEST_FDS: number = 64;
const MAX_PIPE_BYTES: number = 65536;
const F_DUPFD: number = 0;
const F_GETFD: number = 1;
const F_SETFD: number = 2;
const F_GETFL: number = 3;
const F_DUPFD_CLOEXEC: number = 1030;
const AT_EMPTY_PATH: number = 0x1000;

const HOST_O_RDONLY: number = constants.O_RDONLY;
const HOST_O_WRONLY: number = constants.O_WRONLY;
const HOST_O_RDWR: number = constants.O_RDWR;
const HOST_O_CREAT: number = constants.O_CREAT;
const HOST_O_EXCL: number = constants.O_EXCL;
const HOST_O_TRUNC: number = constants.O_TRUNC;
const HOST_O_APPEND: number = constants.O_APPEND;
const HOST_O_NOFOLLOW: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const HOST_O_NONBLOCK: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const MAX_SYSCALL_IO_BYTES: number = 4 * 1024 * 1024;
const MAX_GETDENTS_BYTES: number = 65536;

const PROT_READ: number = 1;
const PROT_WRITE: number = 2;
const PROT_EXEC: number = 4;
const MAP_ANONYMOUS: number = 0x20;
const MAP_FIXED: number = 0x10;

type SyscallEntry = { name: string; nr: number };

const ARM64_SYSCALL_TABLE: readonly SyscallEntry[] = [
  { name: "getcwd", nr: 17 },
  { name: "dup", nr: 23 },
  { name: "dup3", nr: 24 },
  { name: "fcntl", nr: 25 },
  { name: "ioctl", nr: 29 },
  { name: "ftruncate", nr: 46 },
  { name: "faccessat", nr: 48 },
  { name: "openat", nr: 56 },
  { name: "close", nr: 57 },
  { name: "pipe2", nr: 59 },
  { name: "getdents64", nr: 61 },
  { name: "lseek", nr: 62 },
  { name: "read", nr: 63 },
  { name: "write", nr: 64 },
  { name: "readv", nr: 65 },
  { name: "writev", nr: 66 },
  { name: "pread64", nr: 67 },
  { name: "pwrite64", nr: 68 },
  { name: "readlinkat", nr: 78 },
  { name: "newfstatat", nr: 79 },
  { name: "fstat", nr: 80 },
  { name: "fsync", nr: 82 },
  { name: "fdatasync", nr: 83 },
  { name: "exit", nr: 93 },
  { name: "exit_group", nr: 94 },
  { name: "set_tid_address", nr: 96 },
  { name: "futex", nr: 98 },
  { name: "set_robust_list", nr: 99 },
  { name: "nanosleep", nr: 101 },
  { name: "clock_gettime", nr: 113 },
  { name: "clock_getres", nr: 114 },
  { name: "clock_nanosleep", nr: 115 },
  { name: "sched_yield", nr: 124 },
  { name: "tgkill", nr: 131 },
  { name: "sigaltstack", nr: 132 },
  { name: "rt_sigaction", nr: 134 },
  { name: "rt_sigprocmask", nr: 135 },
  { name: "rt_sigreturn", nr: 139 },
  { name: "uname", nr: 160 },
  { name: "prctl", nr: 167 },
  { name: "getpid", nr: 172 },
  { name: "getppid", nr: 173 },
  { name: "getuid", nr: 174 },
  { name: "geteuid", nr: 175 },
  { name: "getgid", nr: 176 },
  { name: "getegid", nr: 177 },
  { name: "gettid", nr: 178 },
  { name: "sysinfo", nr: 179 },
  { name: "brk", nr: 214 },
  { name: "munmap", nr: 215 },
  { name: "mremap", nr: 216 },
  { name: "clone", nr: 220 },
  { name: "mmap", nr: 222 },
  { name: "fadvise64", nr: 223 },
  { name: "mprotect", nr: 226 },
  { name: "madvise", nr: 233 },
  { name: "prlimit64", nr: 261 },
  { name: "seccomp", nr: 277 },
  { name: "getrandom", nr: 278 },
  { name: "statx", nr: 291 },
  { name: "rseq", nr: 293 },
  { name: "faccessat2", nr: 439 },
];

/**
 * Unimplemented syscalls explicitly rejected at `--allow-syscalls` parse time with
 * `syscall-unavailable` rather than being admitted and silently returning `-ENOSYS`.
 */
const ARM64_UNAVAILABLE_SYSCALLS: ReadonlySet<string> = new Set<string>([
  "sigaltstack",
  "sysinfo",
  "mremap",
  "clone",
  "seccomp",
]);

const LEAF_PROFILE_SYSCALLS: readonly string[] = [
  "read", "write", "exit_group", "rt_sigreturn",
];

const ELF_STATIC_PROFILE_SYSCALLS: readonly string[] = [
  "read", "write", "writev", "openat", "close", "lseek", "fstat",
  "dup", "dup3", "fcntl", "newfstatat", "getdents64", "readlinkat",
  "mmap", "munmap", "mprotect", "brk",
  "set_tid_address", "set_robust_list", "rseq", "prlimit64", "getrandom",
  "futex", "rt_sigreturn", "ioctl", "exit", "exit_group",
];

const NAME_TO_NR: Map<string, number> = new Map<string, number>();
for (let i = 0; i < ARM64_SYSCALL_TABLE.length; i++) {
  const entry = ARM64_SYSCALL_TABLE[i] as SyscallEntry;
  NAME_TO_NR.set(entry.name, entry.nr);
}

export type DeclaredSyscallsResult =
  | { ok: true; names: string[]; numbers: Set<number> }
  | { ok: false; error: string; detail: string };

/** Parses `--allow-syscalls` into canonical Linux AArch64 syscall numbers and declared names. */
export function parseDeclaredArm64Syscalls(spec: string): DeclaredSyscallsResult {
  const trimmed: string = spec.trim();
  const names: string[] = [];
  const numbers: Set<number> = new Set<number>();

  const addName = (name: string): string | null => {
    const nr = NAME_TO_NR.get(name);
    if (nr === undefined) return name;
    if (!numbers.has(nr)) {
      numbers.add(nr);
      names.push(name);
    }
    return null;
  };

  if (trimmed === "" || trimmed === "elf-static") {
    for (const name of ELF_STATIC_PROFILE_SYSCALLS) addName(name);
    return { ok: true, names, numbers };
  }
  if (trimmed === "leaf" || trimmed === "leaf-v1") {
    for (const name of LEAF_PROFILE_SYSCALLS) addName(name);
    return { ok: true, names, numbers };
  }

  const tokens: string[] = trimmed.split(/[,\s]+/);
  for (const tok of tokens) {
    if (tok === "") continue;
    if (ARM64_UNAVAILABLE_SYSCALLS.has(tok)) {
      return { ok: false, error: "syscall-unavailable", detail: tok + " is unavailable on arm64-emu" };
    }
    const bad = addName(tok);
    if (bad !== null) {
      return { ok: false, error: "unknown-syscall", detail: bad };
    }
  }
  if (names.length === 0) {
    return { ok: false, error: "unknown-syscall", detail: "the declared list is empty" };
  }
  return { ok: true, names, numbers };
}

type FdReadResult =
  | { ok: true; data: Uint8Array }
  | { ok: false; errno: number };

function putU16Le(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function putU32Le(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function getU32Le(buf: Uint8Array, off: number): number {
  return (
    ((buf[off] as number) |
      ((buf[off + 1] as number) << 8) |
      ((buf[off + 2] as number) << 16) |
      ((buf[off + 3] as number) << 24)) >>>
    0
  );
}

function putFixedString(buf: Uint8Array, off: number, text: string): void {
  const b: Uint8Array = new TextEncoder().encode(text);
  for (let i = 0; i < b.length && i < 64; i++) {
    buf[off + i] = b[i] as number;
  }
}

type SharedFileState = {
  hostFd: number;
  hostPath: string;
  writable: boolean;
  append: boolean;
  pos: number;
  refCount: number;
  closed: boolean;
};

type SharedPipeState = {
  buf: number[];
  readers: number;
  writers: number;
  nonBlock: boolean;
};

type SharedDirState = {
  hostPath: string;
  entries: string[];
  cursor: number;
};

type GuestFd =
  | { kind: "stdin"; cloexec: boolean }
  | { kind: "stdout"; cloexec: boolean }
  | { kind: "stderr"; cloexec: boolean }
  | { kind: "file"; file: SharedFileState; cloexec: boolean }
  | { kind: "dir"; dir: SharedDirState; cloexec: boolean }
  | { kind: "pipe-read"; pipe: SharedPipeState; cloexec: boolean }
  | { kind: "pipe-write"; pipe: SharedPipeState; cloexec: boolean };

export class Arm64SyscallEnv {
  private readonly allowed: Set<number>;
  private readonly stdin: Uint8Array;
  private stdinPos: number = 0;
  private readonly stdoutBuf: number[] = [];
  private readonly stderrBuf: number[] = [];
  public stdoutTruncated: boolean = false;
  public stderrTruncated: boolean = false;
  private readonly stdoutCap: number;
  private readonly stderrCap: number;
  private readonly fixtureRoot: string | null;
  private readonly outputRoot: string | null;
  private readonly fds: Map<number, GuestFd> = new Map<number, GuestFd>();
  private totalOutputBytes: number = 0;
  private createdOutputFiles: number = 0;
  private lastMonotonicMs: number = 0;
  public exitCode: number = 0;
  public killedSignal: number | null = null;
  public wallDeadlineMs: number = 0;
  public blockedMs: number = 0;

  constructor(
    allowed: Set<number>,
    stdin: Uint8Array,
    stdoutCap: number,
    stderrCap: number,
    fixtureDir: string | null,
    outputDir: string | null,
  ) {
    this.allowed = allowed;
    this.stdin = stdin;
    this.stdoutCap = stdoutCap;
    this.stderrCap = stderrCap;
    this.fixtureRoot = fixtureDir !== null ? this.tryRealpath(fixtureDir) : null;
    this.outputRoot = outputDir !== null ? this.tryRealpath(outputDir) : null;
    this.fds.set(0, { kind: "stdin", cloexec: false });
    this.fds.set(1, { kind: "stdout", cloexec: false });
    this.fds.set(2, { kind: "stderr", cloexec: false });
  }

  private tryRealpath(dir: string): string | null {
    try {
      return realpathSync(dir);
    } catch {
      return null;
    }
  }

  public getStdoutHex(): string {
    let out: string = "";
    for (let i = 0; i < this.stdoutBuf.length; i++) {
      out += (this.stdoutBuf[i] as number).toString(16).padStart(2, "0");
    }
    return out;
  }

  public getStderrHex(): string {
    let out: string = "";
    for (let i = 0; i < this.stderrBuf.length; i++) {
      out += (this.stderrBuf[i] as number).toString(16).padStart(2, "0");
    }
    return out;
  }

  private allocLowestFd(minFd: number): number {
    const start: number = minFd < 0 ? 0 : minFd;
    for (let fd = start; fd < MAX_GUEST_FDS; fd++) {
      if (!this.fds.has(fd)) return fd;
    }
    return -EMFILE;
  }

  private closeGuestFd(fd: number): boolean {
    const entry = this.fds.get(fd);
    if (entry === undefined) return false;
    this.fds.delete(fd);
    if (entry.kind === "file") {
      entry.file.refCount -= 1;
      if (entry.file.refCount <= 0 && !entry.file.closed) {
        entry.file.closed = true;
        try {
          closeSync(entry.file.hostFd);
        } catch {
          // ignore close errors
        }
      }
    } else if (entry.kind === "pipe-read") {
      entry.pipe.readers -= 1;
    } else if (entry.kind === "pipe-write") {
      entry.pipe.writers -= 1;
    }
    return true;
  }

  private dupGuestFd(oldFd: number, targetFd: number, exactTarget: boolean, cloexec: boolean): number {
    const entry = this.fds.get(oldFd);
    if (entry === undefined) return -EBADF;
    let newFd: number;
    if (exactTarget) {
      if (targetFd < 0 || targetFd >= MAX_GUEST_FDS) return -EBADF;
      if (this.fds.has(targetFd)) {
        this.closeGuestFd(targetFd);
      }
      newFd = targetFd;
    } else {
      if (targetFd < 0 || targetFd >= MAX_GUEST_FDS) return -EINVAL;
      newFd = this.allocLowestFd(targetFd);
      if (newFd < 0) return newFd;
    }
    if (entry.kind === "file") {
      entry.file.refCount += 1;
      this.fds.set(newFd, { kind: "file", file: entry.file, cloexec });
    } else if (entry.kind === "pipe-read") {
      entry.pipe.readers += 1;
      this.fds.set(newFd, { kind: "pipe-read", pipe: entry.pipe, cloexec });
    } else if (entry.kind === "pipe-write") {
      entry.pipe.writers += 1;
      this.fds.set(newFd, { kind: "pipe-write", pipe: entry.pipe, cloexec });
    } else if (entry.kind === "dir") {
      this.fds.set(newFd, {
        kind: "dir",
        dir: entry.dir,
        cloexec,
      });
    } else if (entry.kind === "stdin") {
      this.fds.set(newFd, { kind: "stdin", cloexec });
    } else if (entry.kind === "stdout") {
      this.fds.set(newFd, { kind: "stdout", cloexec });
    } else {
      this.fds.set(newFd, { kind: "stderr", cloexec });
    }
    return newFd;
  }

  public closeAll(): void {
    const openFds: number[] = [];
    for (const fd of this.fds.keys()) openFds.push(fd);
    for (let i = 0; i < openFds.length; i++) {
      this.closeGuestFd(openFds[i] as number);
    }
    this.fds.clear();
  }

  private setRet(cpu: Arm64Cpu, val: number): void {
    addrToU64(val);
    cpu.setReg(0, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
  }

  private appendCapture(buf: number[], cap: number, data: Uint8Array, isStderr: boolean): void {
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

  /** Resolves a guest path strictly inside `/fixture` (read-only) or `/output` (read-write). */
  private resolveGuestPath(
    dirfd: number,
    rawPath: string,
  ): { ok: true; hostPath: string; writable: boolean } | { ok: false; errno: number } {
    let virtualPath: string = rawPath;
    if (!virtualPath.startsWith("/")) {
      if (dirfd === AT_FDCWD_32) {
        virtualPath = "/" + virtualPath;
      } else {
        const base = this.fds.get(dirfd);
        if (base === undefined || base.kind !== "dir") {
          return { ok: false, errno: EBADF };
        }
        // Derive virtual prefix from hostPath with explicit separator boundary.
        const dirPath: string = base.dir.hostPath;
        if (
          this.fixtureRoot !== null &&
          (dirPath === this.fixtureRoot || dirPath.startsWith(this.fixtureRoot + sep))
        ) {
          const rel: string = dirPath.slice(this.fixtureRoot.length);
          virtualPath = "/fixture" + rel + "/" + virtualPath;
        } else if (
          this.outputRoot !== null &&
          (dirPath === this.outputRoot || dirPath.startsWith(this.outputRoot + sep))
        ) {
          const rel: string = dirPath.slice(this.outputRoot.length);
          virtualPath = "/output" + rel + "/" + virtualPath;
        } else {
          return { ok: false, errno: ENOENT };
        }
      }
    }

    // Lexical normalization on the virtual root so `..` cannot escape `/fixture` or `/output`.
    const norm: string = normalize(virtualPath).replace(/\\/g, "/");
    let root: string | null = null;
    let rel: string = "";
    let writable: boolean = false;
    if (norm === "/fixture" || norm.startsWith("/fixture/")) {
      root = this.fixtureRoot;
      rel = norm === "/fixture" ? "" : norm.slice("/fixture/".length);
      writable = false;
    } else if (norm === "/output" || norm.startsWith("/output/")) {
      root = this.outputRoot;
      rel = norm === "/output" ? "" : norm.slice("/output/".length);
      writable = true;
    } else {
      return { ok: false, errno: ENOENT };
    }
    if (root === null) return { ok: false, errno: ENOENT };

    const candidate: string = rel === "" ? root : resolve(root, rel);
    if (candidate !== root && !candidate.startsWith(root + sep)) {
      return { ok: false, errno: EACCES };
    }
    // Walk every path component under root with lstatSync and reject symlinks in any component
    // (including dangling symlinks and intermediate directory symlinks).
    if (rel !== "") {
      const parts: string[] = rel.split("/");
      let cur: string = root;
      for (let i = 0; i < parts.length; i++) {
        const part: string = parts[i] as string;
        if (part === "" || part === ".") continue;
        if (part === "..") return { ok: false, errno: EACCES };
        cur = join(cur, part);
        if (cur !== root && !cur.startsWith(root + sep)) {
          return { ok: false, errno: EACCES };
        }
        const isLast: boolean = i === parts.length - 1;
        try {
          const st = lstatSync(cur);
          if (st.isSymbolicLink()) {
            return { ok: false, errno: EACCES };
          }
          if (!isLast && !st.isDirectory()) {
            return { ok: false, errno: ENOENT };
          }
        } catch {
          if (!isLast) {
            return { ok: false, errno: ENOENT };
          }
        }
      }
      return { ok: true, hostPath: cur, writable };
    }
    return { ok: true, hostPath: root, writable };
  }

  private writeStatStruct(mem: EmuMemory, bufAddr: number, st: Stats): boolean {
    const buf = new Uint8Array(128);
    putU32Le(buf, 0, 0);
    putU32Le(buf, 8, st.ino >>> 0);
    putU32Le(buf, 16, st.mode >>> 0);
    putU32Le(buf, 20, st.nlink >>> 0);
    putU32Le(buf, 24, 0);
    putU32Le(buf, 28, 0);
    const sizeLo: number = st.size >>> 0;
    const sizeHi: number = Math.floor(st.size / 4294967296) >>> 0;
    putU32Le(buf, 48, sizeLo);
    putU32Le(buf, 52, sizeHi);
    putU32Le(buf, 56, 4096);
    putU32Le(buf, 64, Math.ceil(st.size / 512) >>> 0);
    return mem.writeGuestBytes(bufAddr, buf, 128);
  }

  private writeStatxStruct(mem: EmuMemory, bufAddr: number, st: Stats): boolean {
    const buf = new Uint8Array(256);
    // stx_mask: STATX_BASIC_STATS (0x07ff)
    putU32Le(buf, 0, 0x07ff);
    // stx_blksize
    putU32Le(buf, 4, 4096);
    // stx_nlink
    putU32Le(buf, 16, st.nlink >>> 0);
    // stx_uid, stx_gid
    putU32Le(buf, 20, 1000);
    putU32Le(buf, 24, 1000);
    // stx_mode (u16 at offset 28)
    putU16Le(buf, 28, st.mode & 0xffff);
    // stx_ino (u64 at offset 32)
    putU32Le(buf, 32, st.ino >>> 0);
    putU32Le(buf, 36, Math.floor(st.ino / 4294967296) >>> 0);
    // stx_size (u64 at offset 40)
    putU32Le(buf, 40, st.size >>> 0);
    putU32Le(buf, 44, Math.floor(st.size / 4294967296) >>> 0);
    // stx_blocks (u64 at offset 48)
    putU32Le(buf, 48, Math.ceil(st.size / 512) >>> 0);
    return mem.writeGuestBytes(bufAddr, buf, 256);
  }

  private writeFromFd(fd: number, data: Uint8Array, explicitOffset: number | null = null): number {
    const entry = this.fds.get(fd);
    if (entry === undefined) return -EBADF;
    if (entry.kind === "stdout") {
      if (explicitOffset !== null) return -ESPIPE;
      this.appendCapture(this.stdoutBuf, this.stdoutCap, data, false);
      return data.length;
    }
    if (entry.kind === "stderr") {
      if (explicitOffset !== null) return -ESPIPE;
      this.appendCapture(this.stderrBuf, this.stderrCap, data, true);
      return data.length;
    }
    if (entry.kind === "pipe-write") {
      if (explicitOffset !== null) return -ESPIPE;
      if (entry.pipe.readers <= 0) return -EPIPE;
      const room: number = MAX_PIPE_BYTES - entry.pipe.buf.length;
      if (room <= 0) return -EAGAIN;
      const n: number = data.length < room ? data.length : room;
      for (let i = 0; i < n; i++) {
        entry.pipe.buf.push(data[i] as number);
      }
      return n;
    }
    if (entry.kind === "file") {
      const f = entry.file;
      if (!f.writable) return -EBADF;
      let curSize: number = 0;
      try {
        curSize = fstatSync(f.hostFd).size;
      } catch {
        return -EBADF;
      }
      if (explicitOffset !== null && explicitOffset < 0) return -EINVAL;
      // On Linux, O_APPEND always appends at EOF even for pwrite64(2), so compute effective
      // writePos from curSize before enforcing the per-file and per-run byte ceilings.
      const writePos: number = f.append ? curSize : explicitOffset !== null ? explicitOffset : f.pos;
      if (writePos < 0) return -EINVAL;
      if (writePos + data.length > OUTPUT_FSIZE_LIMIT) return -EFBIG;
      const targetSize: number = writePos + data.length > curSize ? writePos + data.length : curSize;
      const growth: number = targetSize > curSize ? targetSize - curSize : 0;
      const charge: number = growth > data.length ? growth : data.length;
      if (this.totalOutputBytes + charge > OUTPUT_TOTAL_LIMIT) return -EFBIG;
      try {
        const written: number = f.append
          ? writeSync(f.hostFd, data, 0, data.length)
          : writeSync(f.hostFd, data, 0, data.length, writePos);
        const afterSize: number = writePos + written > curSize ? writePos + written : curSize;
        const actualGrowth: number = afterSize > curSize ? afterSize - curSize : 0;
        const actualCharge: number = actualGrowth > written ? actualGrowth : written;
        this.totalOutputBytes += actualCharge;
        if (explicitOffset === null) {
          f.pos = writePos + written;
        }
        return written;
      } catch {
        return -EACCES;
      }
    }
    return -EBADF;
  }

  private readFromFd(fd: number, count: number, offset: number | null): FdReadResult {
    const entry = this.fds.get(fd);
    if (entry === undefined) return { ok: false, errno: EBADF };
    if (entry.kind === "stdin") {
      if (offset !== null) return { ok: false, errno: ESPIPE };
      const avail: number = this.stdin.length - this.stdinPos;
      const n: number = count < avail ? count : avail;
      const out: Uint8Array = this.stdin.slice(this.stdinPos, this.stdinPos + n);
      this.stdinPos += n;
      return { ok: true, data: out };
    }
    if (entry.kind === "pipe-read") {
      if (offset !== null) return { ok: false, errno: ESPIPE };
      const avail: number = entry.pipe.buf.length;
      if (avail === 0) {
        if (entry.pipe.writers <= 0) return { ok: true, data: new Uint8Array(0) };
        return { ok: false, errno: EAGAIN };
      }
      const n: number = count < avail ? count : avail;
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) out[i] = entry.pipe.buf[i] as number;
      entry.pipe.buf.splice(0, n);
      return { ok: true, data: out };
    }
    if (entry.kind === "file") {
      const f = entry.file;
      const cap: number = count > 4 * 1024 * 1024 ? 4 * 1024 * 1024 : count;
      const buf = new Uint8Array(cap);
      try {
        const pos: number = offset === null ? f.pos : offset;
        const n: number = readSync(f.hostFd, buf, 0, cap, pos);
        if (offset === null) f.pos += n;
        return { ok: true, data: buf.subarray(0, n) };
      } catch {
        return { ok: false, errno: EBADF };
      }
    }
    return { ok: false, errno: EBADF };
  }

  /** Dispatches one `svc` syscall using Linux AArch64 ABI (`x8`=nr, `x0..x5`=args, `x0`=ret). */
  public handleSyscall(cpu: Arm64Cpu, mem: EmuMemory): number {
    const nr: number = cpu.getRegLo(8, false);
    if (cpu.getRegHi(8, false) !== 0 || !this.allowed.has(nr)) {
      return SYS_RESULT_SECCOMP;
    }

    const a0: number = u64ToAddr(cpu.getRegLo(0, false), cpu.getRegHi(0, false));
    const a1: number = u64ToAddr(cpu.getRegLo(1, false), cpu.getRegHi(1, false));
    const a2: number = u64ToAddr(cpu.getRegLo(2, false), cpu.getRegHi(2, false));
    const a3: number = u64ToAddr(cpu.getRegLo(3, false), cpu.getRegHi(3, false));
    const a0Signed: number = cpu.getRegLo(0, false) | 0;

    // exit (93) / exit_group (94)
    if (nr === 93 || nr === 94) {
      this.exitCode = cpu.getRegLo(0, false) & 0xff;
      return SYS_RESULT_EXIT;
    }

    // read (63)
    if (nr === 63) {
      if (a2 < 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      const want: number = a2 > MAX_SYSCALL_IO_BYTES ? MAX_SYSCALL_IO_BYTES : a2;
      if (want > 0 && !mem.canWriteRange(a1, want)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const r: FdReadResult = this.readFromFd(a0Signed, want, null);
      if (r.ok === false) { this.setRet(cpu, -r.errno); return SYS_RESULT_CONTINUE; }
      if (r.data.length > 0 && !mem.writeGuestBytes(a1, r.data, r.data.length)) {
        this.setRet(cpu, -EFAULT);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, r.data.length);
      return SYS_RESULT_CONTINUE;
    }

    // pread64 (67)
    if (nr === 67) {
      if (a2 < 0 || a3 < 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      const want: number = a2 > MAX_SYSCALL_IO_BYTES ? MAX_SYSCALL_IO_BYTES : a2;
      if (want > 0 && !mem.canWriteRange(a1, want)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const r: FdReadResult = this.readFromFd(a0Signed, want, a3);
      if (r.ok === false) { this.setRet(cpu, -r.errno); return SYS_RESULT_CONTINUE; }
      if (r.data.length > 0 && !mem.writeGuestBytes(a1, r.data, r.data.length)) {
        this.setRet(cpu, -EFAULT);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, r.data.length);
      return SYS_RESULT_CONTINUE;
    }

    // write (64)
    if (nr === 64) {
      if (a2 < 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      const want: number = a2 > MAX_SYSCALL_IO_BYTES ? MAX_SYSCALL_IO_BYTES : a2;
      const bytes = mem.readGuestBytes(a1, want, MAX_SYSCALL_IO_BYTES);
      if (bytes === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      this.setRet(cpu, this.writeFromFd(a0Signed, bytes));
      return SYS_RESULT_CONTINUE;
    }

    // pwrite64 (68)
    if (nr === 68) {
      if (a2 < 0 || a3 < 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      const want: number = a2 > MAX_SYSCALL_IO_BYTES ? MAX_SYSCALL_IO_BYTES : a2;
      const bytes = mem.readGuestBytes(a1, want, MAX_SYSCALL_IO_BYTES);
      if (bytes === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      this.setRet(cpu, this.writeFromFd(a0Signed, bytes, a3));
      return SYS_RESULT_CONTINUE;
    }

    // writev (66)
    if (nr === 66) {
      const iovcnt: number = cpu.getRegLo(2, false) | 0;
      if (iovcnt < 0 || iovcnt > 1024) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      let total: number = 0;
      for (let i = 0; i < iovcnt; i++) {
        const entryAddr: number = a1 + i * 16;
        const raw = mem.readGuestBytes(entryAddr, 16, 16);
        if (raw === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
        const base: number = u64ToAddr(getU32Le(raw, 0), getU32Le(raw, 4));
        const len: number = u64ToAddr(getU32Le(raw, 8), getU32Le(raw, 12));
        if (len < 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
        if (len === 0) continue;
        const remaining: number = MAX_SYSCALL_IO_BYTES - total;
        if (remaining <= 0) break;
        const want: number = len > remaining ? remaining : len;
        const chunk = mem.readGuestBytes(base, want, MAX_SYSCALL_IO_BYTES);
        if (chunk === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
        const w: number = this.writeFromFd(a0Signed, chunk);
        if (w < 0) {
          if (total > 0) break;
          this.setRet(cpu, w);
          return SYS_RESULT_CONTINUE;
        }
        total += w;
        if (w < chunk.length) break;
      }
      this.setRet(cpu, total);
      return SYS_RESULT_CONTINUE;
    }

    // readv (65)
    if (nr === 65) {
      const iovcnt: number = cpu.getRegLo(2, false) | 0;
      if (iovcnt < 0 || iovcnt > 1024) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      let total: number = 0;
      for (let i = 0; i < iovcnt; i++) {
        const raw = mem.readGuestBytes(a1 + i * 16, 16, 16);
        if (raw === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
        const base: number = u64ToAddr(getU32Le(raw, 0), getU32Le(raw, 4));
        const len: number = u64ToAddr(getU32Le(raw, 8), getU32Le(raw, 12));
        if (len <= 0) continue;
        const remaining: number = MAX_SYSCALL_IO_BYTES - total;
        if (remaining <= 0) break;
        const want: number = len > remaining ? remaining : len;
        if (!mem.canWriteRange(base, want)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
        const r: FdReadResult = this.readFromFd(a0Signed, want, null);
        if (r.ok === false) {
          if (total > 0) break;
          this.setRet(cpu, -r.errno);
          return SYS_RESULT_CONTINUE;
        }
        if (r.data.length > 0 && !mem.writeGuestBytes(base, r.data, r.data.length)) {
          this.setRet(cpu, -EFAULT);
          return SYS_RESULT_CONTINUE;
        }
        total += r.data.length;
        if (r.data.length < want) break;
      }
      this.setRet(cpu, total);
      return SYS_RESULT_CONTINUE;
    }

    // openat (56)
    if (nr === 56) {
      const rawPath = mem.readCString(a1);
      if (rawPath === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const flags: number = cpu.getRegLo(2, false);
      const mode: number = cpu.getRegLo(3, false) & 0o777;
      const resolved = this.resolveGuestPath(a0Signed, rawPath);
      if (!resolved.ok) { this.setRet(cpu, -resolved.errno); return SYS_RESULT_CONTINUE; }
      const acc: number = flags & O_ACCMODE;
      const wantsWrite: boolean =
        acc === O_WRONLY || acc === O_RDWR ||
        (flags & (O_CREAT | O_TRUNC | O_APPEND)) !== 0;
      if (wantsWrite && !resolved.writable) {
        this.setRet(cpu, -EROFS);
        return SYS_RESULT_CONTINUE;
      }
      if (this.fds.size >= 64) {
        this.setRet(cpu, -EMFILE);
        return SYS_RESULT_CONTINUE;
      }
      // Check without following symlinks whether the target is a directory.
      let isDir: boolean = false;
      try {
        const st = lstatSync(resolved.hostPath);
        if (st.isSymbolicLink()) {
          this.setRet(cpu, -EACCES);
          return SYS_RESULT_CONTINUE;
        }
        isDir = st.isDirectory();
      } catch {
        isDir = false;
      }
      if (isDir) {
        if (wantsWrite) { this.setRet(cpu, -EACCES); return SYS_RESULT_CONTINUE; }
        try {
          const names: string[] = readdirSync(resolved.hostPath);
          const entries: string[] = [".", ".."];
          for (let i = 0; i < names.length; i++) entries.push(names[i] as string);
          const fd: number = this.allocLowestFd(3);
          if (fd < 0) { this.setRet(cpu, fd); return SYS_RESULT_CONTINUE; }
          this.fds.set(fd, {
            kind: "dir",
            dir: { hostPath: resolved.hostPath, entries, cursor: 0 },
            cloexec: (flags & O_CLOEXEC_LINUX) !== 0,
          });
          this.setRet(cpu, fd);
        } catch {
          this.setRet(cpu, -EACCES);
        }
        return SYS_RESULT_CONTINUE;
      }
      if ((flags & O_DIRECTORY) !== 0) {
        this.setRet(cpu, -ENOENT);
        return SYS_RESULT_CONTINUE;
      }
      let existedBefore: boolean = false;
      try {
        lstatSync(resolved.hostPath);
        existedBefore = true;
      } catch {
        existedBefore = false;
      }
      if ((flags & O_CREAT) !== 0 && !existedBefore && this.createdOutputFiles >= OUTPUT_INODE_LIMIT) {
        this.setRet(cpu, -ENOSPC);
        return SYS_RESULT_CONTINUE;
      }
      let hostFlags: number = HOST_O_RDONLY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK;
      if (acc === O_WRONLY) hostFlags = HOST_O_WRONLY | HOST_O_NOFOLLOW | HOST_O_NONBLOCK;
      else if (acc === O_RDWR) hostFlags = HOST_O_RDWR | HOST_O_NOFOLLOW | HOST_O_NONBLOCK;
      if ((flags & O_CREAT) !== 0) hostFlags |= HOST_O_CREAT;
      if ((flags & O_EXCL) !== 0) hostFlags |= HOST_O_EXCL;
      if ((flags & O_TRUNC) !== 0) hostFlags |= HOST_O_TRUNC;
      if ((flags & O_APPEND) !== 0) hostFlags |= HOST_O_APPEND;
      let hostFd: number = -1;
      try {
        hostFd = openSync(resolved.hostPath, hostFlags, mode === 0 ? 0o644 : mode);
        if ((flags & O_CREAT) !== 0 && !existedBefore) {
          this.createdOutputFiles += 1;
        }
        const st = fstatSync(hostFd);
        if (!st.isFile()) {
          closeSync(hostFd);
          this.setRet(cpu, -EACCES);
          return SYS_RESULT_CONTINUE;
        }
        const isAppend: boolean = (flags & O_APPEND) !== 0;
        const startPos: number = isAppend ? st.size : 0;
        const fd: number = this.allocLowestFd(3);
        if (fd < 0) {
          closeSync(hostFd);
          this.setRet(cpu, fd);
          return SYS_RESULT_CONTINUE;
        }
        const shared: SharedFileState = {
          hostFd,
          hostPath: resolved.hostPath,
          writable: resolved.writable && wantsWrite,
          append: isAppend,
          pos: startPos,
          refCount: 1,
          closed: false,
        };
        this.fds.set(fd, {
          kind: "file",
          file: shared,
          cloexec: (flags & O_CLOEXEC_LINUX) !== 0,
        });
        this.setRet(cpu, fd);
      } catch {
        if (hostFd >= 0) {
          try { closeSync(hostFd); } catch { /* ignore */ }
        }
        this.setRet(cpu, -ENOENT);
      }
      return SYS_RESULT_CONTINUE;
    }

    // close (57)
    if (nr === 57) {
      this.setRet(cpu, this.closeGuestFd(a0Signed) ? 0 : -EBADF);
      return SYS_RESULT_CONTINUE;
    }

    // dup (23)
    if (nr === 23) {
      this.setRet(cpu, this.dupGuestFd(a0Signed, 0, false, false));
      return SYS_RESULT_CONTINUE;
    }

    // dup3 (24)
    if (nr === 24) {
      const newFd: number = cpu.getRegLo(1, false) | 0;
      const flags: number = cpu.getRegLo(2, false);
      if (a0Signed === newFd || (flags & ~O_CLOEXEC_LINUX) !== 0) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, this.dupGuestFd(a0Signed, newFd, true, (flags & O_CLOEXEC_LINUX) !== 0));
      return SYS_RESULT_CONTINUE;
    }

    // fcntl (25): closed safe allowlist (F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_SETFD, F_GETFL)
    if (nr === 25) {
      const entry = this.fds.get(a0Signed);
      if (entry === undefined) { this.setRet(cpu, -EBADF); return SYS_RESULT_CONTINUE; }
      const cmd: number = cpu.getRegLo(1, false) | 0;
      const arg: number = cpu.getRegLo(2, false) | 0;
      if (cmd === F_DUPFD) {
        this.setRet(cpu, this.dupGuestFd(a0Signed, arg, false, false));
        return SYS_RESULT_CONTINUE;
      }
      if (cmd === F_DUPFD_CLOEXEC) {
        this.setRet(cpu, this.dupGuestFd(a0Signed, arg, false, true));
        return SYS_RESULT_CONTINUE;
      }
      if (cmd === F_GETFD) {
        this.setRet(cpu, entry.cloexec ? 1 : 0);
        return SYS_RESULT_CONTINUE;
      }
      if (cmd === F_SETFD) {
        entry.cloexec = (arg & 1) !== 0;
        this.setRet(cpu, 0);
        return SYS_RESULT_CONTINUE;
      }
      if (cmd === F_GETFL) {
        let fl: number = 0;
        if (entry.kind === "file") {
          fl = entry.file.writable ? O_RDWR : 0;
          if (entry.file.append) fl |= O_APPEND;
        } else if (entry.kind === "stdout" || entry.kind === "stderr") {
          fl = O_WRONLY;
        } else if (entry.kind === "pipe-read") {
          fl = entry.pipe.nonBlock ? O_NONBLOCK_LINUX : 0;
        } else if (entry.kind === "pipe-write") {
          fl = O_WRONLY | (entry.pipe.nonBlock ? O_NONBLOCK_LINUX : 0);
        }
        this.setRet(cpu, fl);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, -EINVAL);
      return SYS_RESULT_CONTINUE;
    }

    // pipe2 (59): in-memory bounded 64 KiB pipe
    if (nr === 59) {
      const flags: number = cpu.getRegLo(1, false);
      if ((flags & ~(O_CLOEXEC_LINUX | O_NONBLOCK_LINUX)) !== 0) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      const rfd: number = this.allocLowestFd(3);
      if (rfd < 0) { this.setRet(cpu, rfd); return SYS_RESULT_CONTINUE; }
      const pipe: SharedPipeState = {
        buf: [],
        readers: 1,
        writers: 1,
        nonBlock: (flags & O_NONBLOCK_LINUX) !== 0,
      };
      const cloexec: boolean = (flags & O_CLOEXEC_LINUX) !== 0;
      this.fds.set(rfd, { kind: "pipe-read", pipe, cloexec });
      const wfd: number = this.allocLowestFd(3);
      if (wfd < 0) {
        this.fds.delete(rfd);
        this.setRet(cpu, wfd);
        return SYS_RESULT_CONTINUE;
      }
      this.fds.set(wfd, { kind: "pipe-write", pipe, cloexec });
      const pair = new Uint8Array(8);
      putU32Le(pair, 0, rfd >>> 0);
      putU32Le(pair, 4, wfd >>> 0);
      if (!mem.writeGuestBytes(a0, pair, 8)) {
        this.fds.delete(rfd);
        this.fds.delete(wfd);
        this.setRet(cpu, -EFAULT);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }

    // ftruncate (46)
    if (nr === 46) {
      const entry = this.fds.get(a0Signed);
      if (entry === undefined || entry.kind !== "file") {
        this.setRet(cpu, -EBADF);
        return SYS_RESULT_CONTINUE;
      }
      if (!entry.file.writable) {
        this.setRet(cpu, -EROFS);
        return SYS_RESULT_CONTINUE;
      }
      if (a1 < 0) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      if (a1 > OUTPUT_FSIZE_LIMIT) {
        this.setRet(cpu, -EFBIG);
        return SYS_RESULT_CONTINUE;
      }
      try {
        const curSize: number = fstatSync(entry.file.hostFd).size;
        const growth: number = a1 > curSize ? a1 - curSize : 0;
        if (this.totalOutputBytes + growth > OUTPUT_TOTAL_LIMIT) {
          this.setRet(cpu, -EFBIG);
          return SYS_RESULT_CONTINUE;
        }
        ftruncateSync(entry.file.hostFd, a1);
        this.totalOutputBytes += growth;
        this.setRet(cpu, 0);
      } catch {
        this.setRet(cpu, -EACCES);
      }
      return SYS_RESULT_CONTINUE;
    }

    // fsync (82) / fdatasync (83)
    if (nr === 82 || nr === 83) {
      const entry = this.fds.get(a0Signed);
      if (entry === undefined) { this.setRet(cpu, -EBADF); return SYS_RESULT_CONTINUE; }
      if (entry.kind !== "file" && entry.kind !== "dir") {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }

    // faccessat (48) / faccessat2 (439)
    if (nr === 48 || nr === 439) {
      const rawPath = mem.readCString(a1);
      if (rawPath === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const mode: number = cpu.getRegLo(2, false);
      if ((mode & ~7) !== 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      const resolved = this.resolveGuestPath(a0Signed, rawPath);
      if (!resolved.ok) { this.setRet(cpu, -resolved.errno); return SYS_RESULT_CONTINUE; }
      try {
        const st = lstatSync(resolved.hostPath);
        if (st.isSymbolicLink()) { this.setRet(cpu, -EACCES); return SYS_RESULT_CONTINUE; }
      } catch {
        this.setRet(cpu, -ENOENT);
        return SYS_RESULT_CONTINUE;
      }
      if ((mode & 2) !== 0 && !resolved.writable) {
        this.setRet(cpu, -EROFS);
        return SYS_RESULT_CONTINUE;
      }
      if ((mode & 1) !== 0) {
        this.setRet(cpu, -EACCES);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }

    // statx (291)
    if (nr === 291) {
      const rawPath = mem.readCString(a1);
      if (rawPath === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const flags: number = cpu.getRegLo(2, false);
      const statxBufAddr: number = u64ToAddr(cpu.getRegLo(4, false), cpu.getRegHi(4, false));
      if (rawPath === "" && (flags & AT_EMPTY_PATH) !== 0) {
        const entry = this.fds.get(a0Signed);
        if (entry === undefined) { this.setRet(cpu, -EBADF); return SYS_RESULT_CONTINUE; }
        if (entry.kind === "file") {
          try {
            const st = fstatSync(entry.file.hostFd);
            this.setRet(cpu, this.writeStatxStruct(mem, statxBufAddr, st) ? 0 : -EFAULT);
          } catch {
            this.setRet(cpu, -EBADF);
          }
          return SYS_RESULT_CONTINUE;
        }
        if (entry.kind === "dir") {
          try {
            const st = lstatSync(entry.dir.hostPath);
            this.setRet(cpu, this.writeStatxStruct(mem, statxBufAddr, st) ? 0 : -EFAULT);
          } catch {
            this.setRet(cpu, -EBADF);
          }
          return SYS_RESULT_CONTINUE;
        }
        this.setRet(cpu, -EBADF);
        return SYS_RESULT_CONTINUE;
      }
      const resolved = this.resolveGuestPath(a0Signed, rawPath);
      if (!resolved.ok) { this.setRet(cpu, -resolved.errno); return SYS_RESULT_CONTINUE; }
      try {
        const st = lstatSync(resolved.hostPath);
        if (st.isSymbolicLink()) { this.setRet(cpu, -EACCES); return SYS_RESULT_CONTINUE; }
        this.setRet(cpu, this.writeStatxStruct(mem, statxBufAddr, st) ? 0 : -EFAULT);
      } catch {
        this.setRet(cpu, -ENOENT);
      }
      return SYS_RESULT_CONTINUE;
    }

    // lseek (62)
    if (nr === 62) {
      const entry = this.fds.get(a0Signed);
      if (entry === undefined || entry.kind !== "file") {
        this.setRet(cpu, -EBADF);
        return SYS_RESULT_CONTINUE;
      }
      const f = entry.file;
      const offLo: number = cpu.getRegLo(1, false);
      const offHi: number = cpu.getRegHi(1, false);
      let off: number;
      if (offHi === 0) off = offLo;
      else if (offHi === 0xffffffff && (offLo & 0x80000000) !== 0) off = offLo | 0;
      else { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      const whence: number = cpu.getRegLo(2, false);
      let next: number = f.pos;
      try {
        if (whence === 0) next = off;
        else if (whence === 1) next = f.pos + off;
        else if (whence === 2) next = fstatSync(f.hostFd).size + off;
        else { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      } catch {
        this.setRet(cpu, -EBADF);
        return SYS_RESULT_CONTINUE;
      }
      if (next < 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      f.pos = next;
      this.setRet(cpu, next);
      return SYS_RESULT_CONTINUE;
    }

    // fstat (80)
    if (nr === 80) {
      const entry = this.fds.get(a0Signed);
      if (entry === undefined) { this.setRet(cpu, -EBADF); return SYS_RESULT_CONTINUE; }
      if (entry.kind === "file") {
        try {
          const st = fstatSync(entry.file.hostFd);
          this.setRet(cpu, this.writeStatStruct(mem, a1, st) ? 0 : -EFAULT);
        } catch {
          this.setRet(cpu, -EBADF);
        }
        return SYS_RESULT_CONTINUE;
      }
      if (entry.kind === "dir") {
        try {
          const st = lstatSync(entry.dir.hostPath);
          this.setRet(cpu, this.writeStatStruct(mem, a1, st) ? 0 : -EFAULT);
        } catch {
          this.setRet(cpu, -EBADF);
        }
        return SYS_RESULT_CONTINUE;
      }
      // stdin/stdout/stderr synthetic char device stat
      const buf = new Uint8Array(128);
      putU32Le(buf, 16, 0o020666); // S_IFCHR
      putU32Le(buf, 56, 4096);
      this.setRet(cpu, mem.writeGuestBytes(a1, buf, 128) ? 0 : -EFAULT);
      return SYS_RESULT_CONTINUE;
    }

    // newfstatat (79)
    if (nr === 79) {
      const rawPath = mem.readCString(a1);
      if (rawPath === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const resolved = this.resolveGuestPath(a0Signed, rawPath);
      if (!resolved.ok) { this.setRet(cpu, -resolved.errno); return SYS_RESULT_CONTINUE; }
      try {
        const st = lstatSync(resolved.hostPath);
        this.setRet(cpu, this.writeStatStruct(mem, a2, st) ? 0 : -EFAULT);
      } catch {
        this.setRet(cpu, -ENOENT);
      }
      return SYS_RESULT_CONTINUE;
    }

    // getdents64 (61)
    if (nr === 61) {
      const entry = this.fds.get(a0Signed);
      if (entry === undefined || entry.kind !== "dir") {
        this.setRet(cpu, -EBADF);
        return SYS_RESULT_CONTINUE;
      }
      const d = entry.dir;
      const cap: number = a2 > MAX_GETDENTS_BYTES ? MAX_GETDENTS_BYTES : a2;
      if (cap <= 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      const out: number[] = [];
      const enc = new TextEncoder();
      while (d.cursor < d.entries.length) {
        const name: string = d.entries[d.cursor] as string;
        const nameBytes: Uint8Array = enc.encode(name);
        const recLen: number = Math.ceil((19 + nameBytes.length + 1) / 8) * 8;
        if (out.length + recLen > cap) {
          if (out.length === 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
          break;
        }
        let dType: number = 8; // DT_REG
        if (name === "." || name === "..") {
          dType = 4; // DT_DIR
        } else {
          try {
            const st = lstatSync(join(d.hostPath, name));
            if (st.isSymbolicLink()) dType = 10; // DT_LNK
            else if (st.isDirectory()) dType = 4;
          } catch { /* default DT_REG */ }
        }
        const rec = new Uint8Array(recLen);
        putU32Le(rec, 0, d.cursor + 1); // d_ino
        putU32Le(rec, 8, d.cursor + 1); // d_off
        putU16Le(rec, 16, recLen); // d_reclen
        rec[18] = dType;
        for (let b = 0; b < nameBytes.length; b++) rec[19 + b] = nameBytes[b] as number;
        for (let b = 0; b < recLen; b++) out.push(rec[b] as number);
        d.cursor++;
      }
      if (out.length > 0 && !mem.writeGuestBytes(a1, Uint8Array.from(out), out.length)) {
        this.setRet(cpu, -EFAULT);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, out.length);
      return SYS_RESULT_CONTINUE;
    }

    // getcwd (17)
    if (nr === 17) {
      const cwd = new Uint8Array(2);
      cwd[0] = 47;
      cwd[1] = 0;
      if (a1 < 2) { this.setRet(cpu, -ERANGE); return SYS_RESULT_CONTINUE; }
      if (!mem.writeGuestBytes(a0, cwd, 2)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      this.setRet(cpu, 2);
      return SYS_RESULT_CONTINUE;
    }

    // brk (214)
    if (nr === 214) {
      if (a0 === 0 || a0 < mem.brkBase) {
        this.setRet(cpu, mem.brkCurrent);
        return SYS_RESULT_CONTINUE;
      }
      if (a0 > mem.brkLimit) {
        this.setRet(cpu, mem.brkCurrent);
        return SYS_RESULT_CONTINUE;
      }
      const oldEnd: number = Math.ceil(mem.brkCurrent / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
      const newEnd: number = Math.ceil(a0 / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
      if (newEnd > oldEnd) {
        if (!mem.mapPages(oldEnd, newEnd - oldEnd, PERM_R | PERM_W, true)) {
          this.setRet(cpu, mem.brkCurrent);
          return SYS_RESULT_CONTINUE;
        }
      }
      mem.brkCurrent = a0;
      this.setRet(cpu, mem.brkCurrent);
      return SYS_RESULT_CONTINUE;
    }

    // mmap (222)
    if (nr === 222) {
      const length: number = a1;
      const prot: number = cpu.getRegLo(2, false);
      const flags: number = cpu.getRegLo(3, false);
      // Enforce mandatory no-PROT_EXEC parity with native/guest-exec.c: any executable
      // mmap traps immediately with seccomp / SIGSYS before kernel argument validation.
      if ((prot & PROT_EXEC) !== 0) {
        return SYS_RESULT_SECCOMP;
      }
      const offsetLo: number = cpu.getRegLo(5, false);
      if (length <= 0 || (offsetLo & (EMU_PAGE_SIZE - 1)) !== 0) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      if (length > mem.maxBytes) { this.setRet(cpu, -ENOMEM); return SYS_RESULT_CONTINUE; }
      let perms: number = PERM_NONE;
      if ((prot & PROT_READ) !== 0) perms |= PERM_R;
      if ((prot & PROT_WRITE) !== 0) perms |= PERM_W;
      if ((flags & MAP_ANONYMOUS) !== 0) {
        if ((flags & MAP_FIXED) !== 0 && a0 > 0) {
          if ((a0 & (EMU_PAGE_SIZE - 1)) !== 0) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
          if (mem.overlapsProtectedPage(a0, length)) {
            this.setRet(cpu, -EPERM);
            return SYS_RESULT_CONTINUE;
          }
          if (!mem.mapPages(a0, length, perms, true)) { this.setRet(cpu, -ENOMEM); return SYS_RESULT_CONTINUE; }
          this.setRet(cpu, a0);
        } else {
          const base: number = mem.allocAnonymous(length, perms);
          this.setRet(cpu, base < 0 ? -ENOMEM : base);
        }
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, -ENOSYS);
      return SYS_RESULT_CONTINUE;
    }

    // munmap (215)
    if (nr === 215) {
      if (a0 < 0 || (a0 & (EMU_PAGE_SIZE - 1)) !== 0 || a1 <= 0) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      mem.unmapPages(a0, a1);
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }

    // mprotect (226)
    if (nr === 226) {
      const prot: number = cpu.getRegLo(2, false);
      // Enforce mandatory no-PROT_EXEC parity with native/guest-exec.c: any executable
      // mprotect traps immediately with seccomp / SIGSYS.
      if ((prot & PROT_EXEC) !== 0) {
        return SYS_RESULT_SECCOMP;
      }
      let perms: number = PERM_NONE;
      if ((prot & PROT_READ) !== 0) perms |= PERM_R;
      if ((prot & PROT_WRITE) !== 0) perms |= PERM_W;
      this.setRet(cpu, mem.protectPages(a0, a1, perms) ? 0 : -ENOMEM);
      return SYS_RESULT_CONTINUE;
    }

    // getrandom (278)
    if (nr === 278) {
      if (a1 < 0 || a1 > 1048576) { this.setRet(cpu, -EINVAL); return SYS_RESULT_CONTINUE; }
      if (a1 > 0 && !mem.canWriteRange(a0, a1)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const raw = randomBytes(a1);
      const buf = new Uint8Array(a1);
      for (let i = 0; i < a1; i++) buf[i] = raw[i] as number;
      if (!mem.writeGuestBytes(a0, buf, a1)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      this.setRet(cpu, a1);
      return SYS_RESULT_CONTINUE;
    }

    // getpid (172) / gettid (178)
    if (nr === 172 || nr === 178) {
      this.setRet(cpu, 1000);
      return SYS_RESULT_CONTINUE;
    }

    // getppid (173)
    if (nr === 173) {
      this.setRet(cpu, 1);
      return SYS_RESULT_CONTINUE;
    }

    // tgkill (131): self-signal only (tgid == 1000 && tid == 1000); cross-PID traps with SIGSYS
    if (nr === 131) {
      const tgidLo: number = cpu.getRegLo(0, false);
      const tgidHi: number = cpu.getRegHi(0, false);
      const tidLo: number = cpu.getRegLo(1, false);
      const tidHi: number = cpu.getRegHi(1, false);
      const sigLo: number = cpu.getRegLo(2, false);
      const sigHi: number = cpu.getRegHi(2, false);
      if (tgidHi !== 0 || tidHi !== 0 || tgidLo !== 1000 || tidLo !== 1000) {
        return SYS_RESULT_SECCOMP;
      }
      if (sigHi !== 0 || sigLo > 64) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      if (sigLo === 0) {
        this.setRet(cpu, 0);
        return SYS_RESULT_CONTINUE;
      }
      this.killedSignal = sigLo;
      this.exitCode = (128 + sigLo) & 0xff;
      return SYS_RESULT_SIGNAL;
    }

    // getuid/geteuid/getgid/getegid (174..177)
    if (nr >= 174 && nr <= 177) {
      this.setRet(cpu, 1000);
      return SYS_RESULT_CONTINUE;
    }

    // set_tid_address (96)
    if (nr === 96) {
      this.setRet(cpu, 1000);
      return SYS_RESULT_CONTINUE;
    }

    // set_robust_list (99), rseq (293), rt_sigaction (134), rt_sigprocmask (135), sched_yield (124), madvise (233), fadvise64 (223)
    if (nr === 99 || nr === 124 || nr === 134 || nr === 135 || nr === 223 || nr === 233) {
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }
    if (nr === 293) {
      this.setRet(cpu, -ENOSYS);
      return SYS_RESULT_CONTINUE;
    }

    // ioctl (29)
    if (nr === 29) {
      this.setRet(cpu, -ENOTTY);
      return SYS_RESULT_CONTINUE;
    }

    // clock_gettime (113)
    if (nr === 113) {
      const clkId: number = cpu.getRegLo(0, false) | 0;
      let nowMs: number;
      if (clkId === 1 || clkId === 4 || clkId === 6) {
        // CLOCK_MONOTONIC*: non-decreasing monotonic clock backed by performance.now()
        const rawMono: number = performance.now() + this.blockedMs;
        nowMs = rawMono > this.lastMonotonicMs ? rawMono : this.lastMonotonicMs;
        this.lastMonotonicMs = nowMs;
      } else if (clkId === 0 || clkId === 5 || clkId === 7) {
        nowMs = Date.now() + this.blockedMs;
      } else {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      const sec: number = Math.floor(nowMs / 1000);
      const nsec: number = Math.floor((nowMs - sec * 1000) * 1_000_000);
      const buf = new Uint8Array(16);
      putU32Le(buf, 0, sec >>> 0);
      putU32Le(buf, 4, Math.floor(sec / 4294967296) >>> 0);
      putU32Le(buf, 8, nsec >>> 0);
      this.setRet(cpu, mem.writeGuestBytes(a1, buf, 16) ? 0 : -EFAULT);
      return SYS_RESULT_CONTINUE;
    }

    // clock_getres (114)
    if (nr === 114) {
      const clkId: number = cpu.getRegLo(0, false) | 0;
      if (clkId !== 0 && clkId !== 1 && clkId !== 4 && clkId !== 5 && clkId !== 6 && clkId !== 7) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      if (a1 !== 0) {
        const buf = new Uint8Array(16);
        putU32Le(buf, 8, 1_000_000); // 1 ms resolution
        if (!mem.writeGuestBytes(a1, buf, 16)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      }
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }

    // nanosleep (101) / clock_nanosleep (115)
    if (nr === 101 || nr === 115) {
      const reqAddr: number = nr === 101 ? a0 : a2;
      const remAddr: number = nr === 101 ? a1 : a3;
      if (nr === 115) {
        const clkId: number = cpu.getRegLo(0, false) | 0;
        const flags: number = cpu.getRegLo(1, false);
        if ((clkId !== 0 && clkId !== 1) || flags !== 0) {
          this.setRet(cpu, -EINVAL);
          return SYS_RESULT_CONTINUE;
        }
      }
      const tsRaw = mem.readGuestBytes(reqAddr, 16, 16);
      if (tsRaw === null) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      const tvSecLo: number = getU32Le(tsRaw, 0);
      const tvSecHi: number = getU32Le(tsRaw, 4);
      const tvNsecLo: number = getU32Le(tsRaw, 8);
      const tvNsecHi: number = getU32Le(tsRaw, 12);
      if ((tvSecHi & 0x80000000) !== 0 || (tvNsecHi & 0x80000000) !== 0 || tvNsecHi !== 0 || tvNsecLo >= 1_000_000_000) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      const waitMs: number =
        tvSecHi !== 0 || tvSecLo > 86_400_000
          ? Number.MAX_SAFE_INTEGER
          : tvSecLo * 1000 + Math.ceil(tvNsecLo / 1_000_000);
      const effectiveNowMs: number = Date.now() + this.blockedMs;
      if (waitMs > 0 && this.wallDeadlineMs > 0 && effectiveNowMs + waitMs >= this.wallDeadlineMs) {
        return SYS_RESULT_TIMEOUT;
      }
      this.blockedMs += waitMs;
      if (remAddr !== 0) {
        const zeroTs = new Uint8Array(16);
        if (!mem.writeGuestBytes(remAddr, zeroTs, 16)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      }
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }

    // uname (160)
    if (nr === 160) {
      const buf = new Uint8Array(390);
      putFixedString(buf, 0, "Linux");
      putFixedString(buf, 65, "zerolang");
      putFixedString(buf, 130, "6.1.0");
      putFixedString(buf, 195, "#1 SMP");
      putFixedString(buf, 260, "aarch64");
      this.setRet(cpu, mem.writeGuestBytes(a0, buf, 390) ? 0 : -EFAULT);
      return SYS_RESULT_CONTINUE;
    }

    // prlimit64 (261)
    if (nr === 261) {
      if (a3 !== 0) {
        const buf = new Uint8Array(16);
        putU32Le(buf, 0, 65536);
        putU32Le(buf, 8, 65536);
        if (!mem.writeGuestBytes(a3, buf, 16)) { this.setRet(cpu, -EFAULT); return SYS_RESULT_CONTINUE; }
      }
      this.setRet(cpu, 0);
      return SYS_RESULT_CONTINUE;
    }

    // futex (98): single-threaded FUTEX_WAIT / FUTEX_WAKE semantics
    if (nr === 98) {
      const opNoPriv: number = (a1 & ~0x80) >>> 0;
      if ((a0 & 3) !== 0) {
        this.setRet(cpu, -EINVAL);
        return SYS_RESULT_CONTINUE;
      }
      if (opNoPriv === 0) {
        // FUTEX_WAIT: validate optional timespec (a3) before checking *uaddr == val
        let waitMs: number = -1; // -1 means indefinite wait (a3 === 0)
        if (a3 !== 0) {
          const tsRaw = mem.readGuestBytes(a3, 16, 16);
          if (tsRaw === null) {
            this.setRet(cpu, -EFAULT);
            return SYS_RESULT_CONTINUE;
          }
          const tvSecLo: number = getU32Le(tsRaw, 0);
          const tvSecHi: number = getU32Le(tsRaw, 4);
          const tvNsecLo: number = getU32Le(tsRaw, 8);
          const tvNsecHi: number = getU32Le(tsRaw, 12);
          if ((tvSecHi & 0x80000000) !== 0 || (tvNsecHi & 0x80000000) !== 0 || tvNsecHi !== 0 || tvNsecLo >= 1_000_000_000) {
            this.setRet(cpu, -EINVAL);
            return SYS_RESULT_CONTINUE;
          }
          if (tvSecHi !== 0 || tvSecLo > 86_400_000) {
            waitMs = Number.MAX_SAFE_INTEGER;
          } else {
            waitMs = tvSecLo * 1000 + Math.ceil(tvNsecLo / 1_000_000);
          }
        }
        const raw = mem.readGuestBytes(a0, 4, 4);
        if (raw === null) {
          this.setRet(cpu, -EFAULT);
          return SYS_RESULT_CONTINUE;
        }
        const cur: number = getU32Le(raw, 0);
        const expected: number = a2 >>> 0;
        if (cur !== expected) {
          this.setRet(cpu, -EAGAIN);
          return SYS_RESULT_CONTINUE;
        }
        // Matching FUTEX_WAIT blocks in this single-threaded emulator (no peer can wake it).
        // If no timeout is given or the requested timeout meets/exceeds the runner's remaining
        // wall deadline, the runner times out rather than letting the guest take its timeout path.
        if (waitMs < 0) {
          return SYS_RESULT_TIMEOUT;
        }
        if (waitMs === 0) {
          this.setRet(cpu, -ETIMEDOUT);
          return SYS_RESULT_CONTINUE;
        }
        const effectiveNowMs: number = Date.now() + this.blockedMs;
        if (this.wallDeadlineMs > 0 && effectiveNowMs + waitMs >= this.wallDeadlineMs) {
          return SYS_RESULT_TIMEOUT;
        }
        this.blockedMs += waitMs;
        this.setRet(cpu, -ETIMEDOUT);
        return SYS_RESULT_CONTINUE;
      }
      if (opNoPriv === 1) {
        // FUTEX_WAKE: verify uaddr is readable; 0 other threads waiting
        const raw = mem.readGuestBytes(a0, 4, 4);
        if (raw === null) {
          this.setRet(cpu, -EFAULT);
          return SYS_RESULT_CONTINUE;
        }
        this.setRet(cpu, 0);
        return SYS_RESULT_CONTINUE;
      }
      this.setRet(cpu, -ENOSYS);
      return SYS_RESULT_CONTINUE;
    }

    // prctl (167): accept PR_SET_NO_NEW_PRIVS(38, 1, 0, 0, 0)
    if (nr === 167) {
      const a4: number = u64ToAddr(cpu.getRegLo(4, false), cpu.getRegHi(4, false));
      if (a0 === 38 && a1 === 1 && a2 === 0 && a3 === 0 && a4 === 0) {
        this.setRet(cpu, 0);
      } else {
        this.setRet(cpu, -EINVAL);
      }
      return SYS_RESULT_CONTINUE;
    }

    // readlinkat (78)
    if (nr === 78) {
      this.setRet(cpu, -ENOENT);
      return SYS_RESULT_CONTINUE;
    }

    this.setRet(cpu, -ENOSYS);
    return SYS_RESULT_CONTINUE;
  }
}
