/**
 * Canonical macOS (Darwin / XNU) x86-64 and AArch64 syscall rules, permanent deny-list,
 * register class decoding, and libSystem dylib wrapper-to-syscall mappings.
 *
 * macOS x86-64 syscall ABI (`0f 05` `syscall`):
 *   - High byte of `rax` encodes the syscall class:
 *       0x01000000 + N  -> Mach trap (`SYSCALL_CLASS_MACH = 1`)
 *       0x02000000 + N  -> BSD/UNIX syscall (`SYSCALL_CLASS_UNIX = 2`)
 *       0x03000000 + N  -> Machine-dependent (`SYSCALL_CLASS_MDEP = 3`)
 *
 * macOS AArch64 syscall ABI (`svc #0x80`):
 *   - `x16` holds a positive BSD syscall number (`> 0`) or a negative Mach trap (`< 0`).
 *
 * Plain static data and erasable TypeScript so Node 24 and `scriptc --strict` agree.
 */
import type { SyscallTier } from "./syscall-catalog.ts";

export type DarwinSyscallClass = "bsd" | "mach" | "mdep" | "unknown";

export type DarwinSyscallEntry = {
  readonly nr: number;
  readonly name: string;
  readonly syscallClass: "bsd" | "mach";
  readonly tier: SyscallTier;
};

export const DARWIN_SYSCALL_CLASS_SHIFT = 24;
export const DARWIN_SYSCALL_CLASS_MACH = 1;
export const DARWIN_SYSCALL_CLASS_UNIX = 2;
export const DARWIN_SYSCALL_CLASS_MDEP = 3;
export const DARWIN_UNIX_SYSCALL_BASE = 0x2000000;
export const DARWIN_MACH_SYSCALL_BASE = 0x1000000;
export const DARWIN_MDEP_SYSCALL_BASE = 0x3000000;

/** Canonical XNU BSD syscalls (`sys/syscall.h` / `bsd/kern/syscalls.master`). */
export const DARWIN_BSD_SYSCALL_CATALOG: readonly DarwinSyscallEntry[] = [
  // t0-safe: pure process / stream / memory lifecycle
  { nr: 1, name: "exit", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 3, name: "read", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 4, name: "write", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 6, name: "close", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 20, name: "getpid", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 24, name: "getuid", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 25, name: "geteuid", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 39, name: "getppid", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 43, name: "getegid", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 47, name: "getgid", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 73, name: "munmap", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 75, name: "madvise", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 116, name: "gettimeofday", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 117, name: "getrusage", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 120, name: "readv", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 121, name: "writev", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 153, name: "pread", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 154, name: "pwrite", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 197, name: "mmap", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 199, name: "lseek", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 372, name: "thread_selfid", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 396, name: "read_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 397, name: "write_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 399, name: "close_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 500, name: "getentropy", syscallClass: "bsd", tier: "t0-safe" },

  // t0-ext: extended process/signal/fd/memory/event controls
  { nr: 37, name: "kill", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 41, name: "dup", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 46, name: "sigaction", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 48, name: "sigprocmask", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 53, name: "sigaltstack", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 54, name: "ioctl", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 74, name: "mprotect", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 90, name: "dup2", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 92, name: "fcntl", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 93, name: "select", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 184, name: "sigreturn", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 194, name: "getrlimit", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 195, name: "setrlimit", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 202, name: "sysctl", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 230, name: "poll", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 274, name: "sysctlbyname", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 336, name: "proc_info", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 362, name: "kqueue", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 363, name: "kevent", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 369, name: "kevent64", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 374, name: "kevent_qos", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 406, name: "fcntl_nocancel", syscallClass: "bsd", tier: "t0-ext" },

  // t1-fs-ro: read-only filesystem metadata & open
  { nr: 5, name: "open", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 33, name: "access", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 58, name: "readlink", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 188, name: "stat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 189, name: "fstat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 190, name: "lstat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 338, name: "stat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 339, name: "fstat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 340, name: "lstat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 344, name: "getdirentries64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 398, name: "open_nocancel", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 463, name: "openat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 464, name: "openat_nocancel", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 466, name: "faccessat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 469, name: "fstatat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 473, name: "readlinkat", syscallClass: "bsd", tier: "t1-fs-ro" },

  // t2-fs-rw: mutating filesystem syscalls
  { nr: 10, name: "unlink", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 12, name: "chdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 13, name: "fchdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 15, name: "chmod", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 16, name: "chown", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 95, name: "fsync", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 128, name: "rename", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 136, name: "mkdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 137, name: "rmdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 200, name: "truncate", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 201, name: "ftruncate", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 465, name: "renameat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 467, name: "fchmodat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 472, name: "unlinkat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 475, name: "mkdirat", syscallClass: "bsd", tier: "t2-fs-rw" },

  // t3-ipc: local pipes & socketpair
  { nr: 42, name: "pipe", syscallClass: "bsd", tier: "t3-ipc" },
  { nr: 135, name: "socketpair", syscallClass: "bsd", tier: "t3-ipc" },
  { nr: 266, name: "shm_open", syscallClass: "bsd", tier: "t3-ipc" },

  // t4-threads: BSD threading & ulock synchronization
  { nr: 301, name: "psynch_mutexwait", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 302, name: "psynch_mutexdrop", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 303, name: "psynch_cvbroad", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 304, name: "psynch_cvsignal", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 305, name: "psynch_cvwait", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 360, name: "bsdthread_create", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 361, name: "bsdthread_terminate", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 366, name: "bsdthread_register", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 367, name: "workq_open", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 368, name: "workq_kernreturn", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 515, name: "ulock_wait", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 516, name: "ulock_wake", syscallClass: "bsd", tier: "t4-threads" },

  // t5-net: BSD sockets
  { nr: 29, name: "recvfrom", syscallClass: "bsd", tier: "t5-net" },
  { nr: 30, name: "accept", syscallClass: "bsd", tier: "t5-net" },
  { nr: 31, name: "getpeername", syscallClass: "bsd", tier: "t5-net" },
  { nr: 32, name: "getsockname", syscallClass: "bsd", tier: "t5-net" },
  { nr: 97, name: "socket", syscallClass: "bsd", tier: "t5-net" },
  { nr: 98, name: "connect", syscallClass: "bsd", tier: "t5-net" },
  { nr: 104, name: "bind", syscallClass: "bsd", tier: "t5-net" },
  { nr: 105, name: "setsockopt", syscallClass: "bsd", tier: "t5-net" },
  { nr: 106, name: "listen", syscallClass: "bsd", tier: "t5-net" },
  { nr: 118, name: "getsockopt", syscallClass: "bsd", tier: "t5-net" },
  { nr: 133, name: "sendto", syscallClass: "bsd", tier: "t5-net" },
  { nr: 134, name: "shutdown", syscallClass: "bsd", tier: "t5-net" },

  // forbidden: process spawning, ptrace/debugging, privilege escalation, mount/system control
  { nr: 2, name: "fork", syscallClass: "bsd", tier: "forbidden" },
  { nr: 23, name: "setuid", syscallClass: "bsd", tier: "forbidden" },
  { nr: 26, name: "ptrace", syscallClass: "bsd", tier: "forbidden" },
  { nr: 51, name: "acct", syscallClass: "bsd", tier: "forbidden" },
  { nr: 55, name: "reboot", syscallClass: "bsd", tier: "forbidden" },
  { nr: 59, name: "execve", syscallClass: "bsd", tier: "forbidden" },
  { nr: 61, name: "chroot", syscallClass: "bsd", tier: "forbidden" },
  { nr: 66, name: "vfork", syscallClass: "bsd", tier: "forbidden" },
  { nr: 85, name: "swapon", syscallClass: "bsd", tier: "forbidden" },
  { nr: 122, name: "settimeofday", syscallClass: "bsd", tier: "forbidden" },
  { nr: 126, name: "setreuid", syscallClass: "bsd", tier: "forbidden" },
  { nr: 127, name: "setregid", syscallClass: "bsd", tier: "forbidden" },
  { nr: 159, name: "unmount", syscallClass: "bsd", tier: "forbidden" },
  { nr: 167, name: "mount", syscallClass: "bsd", tier: "forbidden" },
  { nr: 169, name: "csops", syscallClass: "bsd", tier: "forbidden" },
  { nr: 170, name: "csops_audittoken", syscallClass: "bsd", tier: "forbidden" },
  { nr: 180, name: "kdebug_trace", syscallClass: "bsd", tier: "forbidden" },
  { nr: 181, name: "setgid", syscallClass: "bsd", tier: "forbidden" },
  { nr: 182, name: "setegid", syscallClass: "bsd", tier: "forbidden" },
  { nr: 183, name: "seteuid", syscallClass: "bsd", tier: "forbidden" },
  { nr: 244, name: "posix_spawn", syscallClass: "bsd", tier: "forbidden" },
  { nr: 381, name: "mac_syscall", syscallClass: "bsd", tier: "forbidden" },
  { nr: 433, name: "pid_suspend", syscallClass: "bsd", tier: "forbidden" },
  { nr: 434, name: "pid_resume", syscallClass: "bsd", tier: "forbidden" },
  { nr: 439, name: "kas_info", syscallClass: "bsd", tier: "forbidden" },
];

/** Canonical XNU Mach traps (positive trap numbers; `0x1000000 + nr` on x86-64, `-nr` on arm64). */
export const DARWIN_MACH_TRAP_CATALOG: readonly DarwinSyscallEntry[] = [
  { nr: 26, name: "mach_reply_port", syscallClass: "mach", tier: "t0-ext" },
  { nr: 27, name: "thread_self_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 28, name: "task_self_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 29, name: "host_self_trap", syscallClass: "mach", tier: "t0-ext" },
  { nr: 31, name: "mach_msg_trap", syscallClass: "mach", tier: "t3-ipc" },
  { nr: 33, name: "semaphore_signal_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 36, name: "semaphore_wait_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 44, name: "task_name_for_pid", syscallClass: "mach", tier: "forbidden" },
  { nr: 45, name: "task_for_pid", syscallClass: "mach", tier: "forbidden" },
  { nr: 46, name: "pid_for_task", syscallClass: "mach", tier: "forbidden" },
  { nr: 47, name: "mach_msg2_trap", syscallClass: "mach", tier: "t3-ipc" },
  { nr: 59, name: "swtch_pri", syscallClass: "mach", tier: "t4-threads" },
  { nr: 60, name: "swtch", syscallClass: "mach", tier: "t4-threads" },
  { nr: 61, name: "thread_switch", syscallClass: "mach", tier: "t4-threads" },
  { nr: 62, name: "clock_sleep_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 89, name: "mach_timebase_info_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 90, name: "mach_wait_until_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 91, name: "mk_timer_create_trap", syscallClass: "mach", tier: "t0-ext" },
];

const BSD_BY_NR = new Map<number, DarwinSyscallEntry>();
const BSD_BY_NAME = new Map<string, DarwinSyscallEntry>();
for (let i = 0; i < DARWIN_BSD_SYSCALL_CATALOG.length; i++) {
  const e = DARWIN_BSD_SYSCALL_CATALOG[i]!;
  BSD_BY_NR.set(e.nr, e);
  BSD_BY_NAME.set(e.name, e);
}

const MACH_BY_NR = new Map<number, DarwinSyscallEntry>();
const MACH_BY_NAME = new Map<string, DarwinSyscallEntry>();
for (let i = 0; i < DARWIN_MACH_TRAP_CATALOG.length; i++) {
  const e = DARWIN_MACH_TRAP_CATALOG[i]!;
  MACH_BY_NR.set(e.nr, e);
  MACH_BY_NAME.set(e.name, e);
}

export function lookupDarwinSyscallByName(name: string): DarwinSyscallEntry | null {
  return BSD_BY_NAME.get(name) ?? MACH_BY_NAME.get(name) ?? null;
}

export function isPermanentlyForbiddenDarwinSyscall(name: string): boolean {
  const entry = lookupDarwinSyscallByName(name);
  return entry !== null && entry.tier === "forbidden";
}

export type DecodedDarwinSyscall = {
  readonly syscallClass: DarwinSyscallClass;
  readonly rawNumber: number;
  readonly number: number | null;
  readonly name: string | null;
  readonly tier: SyscallTier | null;
  readonly permanentlyForbidden: boolean;
};

/**
 * Decodes a macOS x86-64 `rax` syscall register value (`0x2000000 + N` BSD,
 * `0x1000000 + N` Mach, `0x3000000 + N` machine-dependent).
 */
export function decodeDarwinX64SyscallReg(raw: number): DecodedDarwinSyscall {
  if (!Number.isSafeInteger(raw) || raw < 0) {
    return {
      syscallClass: "unknown",
      rawNumber: raw,
      number: null,
      name: null,
      tier: null,
      permanentlyForbidden: false,
    };
  }
  const cls = Math.floor(raw / 0x1000000);
  const num = raw & 0xffffff;
  if (cls === DARWIN_SYSCALL_CLASS_UNIX) {
    const entry = BSD_BY_NR.get(num) ?? null;
    return {
      syscallClass: "bsd",
      rawNumber: raw,
      number: num,
      name: entry !== null ? entry.name : null,
      tier: entry !== null ? entry.tier : null,
      permanentlyForbidden: entry !== null && entry.tier === "forbidden",
    };
  }
  if (cls === DARWIN_SYSCALL_CLASS_MACH) {
    const entry = MACH_BY_NR.get(num) ?? null;
    return {
      syscallClass: "mach",
      rawNumber: raw,
      number: num,
      name: entry !== null ? entry.name : null,
      tier: entry !== null ? entry.tier : null,
      permanentlyForbidden: entry !== null && entry.tier === "forbidden",
    };
  }
  if (cls === DARWIN_SYSCALL_CLASS_MDEP) {
    return {
      syscallClass: "mdep",
      rawNumber: raw,
      number: num,
      name: `mdep_${String(num)}`,
      tier: "t0-ext",
      permanentlyForbidden: false,
    };
  }
  return {
    syscallClass: "unknown",
    rawNumber: raw,
    number: null,
    name: null,
    tier: null,
    permanentlyForbidden: false,
  };
}

/**
 * Decodes a macOS AArch64 `x16` syscall register value (`> 0` BSD, `< 0` Mach trap).
 */
export function decodeDarwinArm64SyscallReg(raw: number): DecodedDarwinSyscall {
  if (!Number.isSafeInteger(raw) || raw === 0) {
    return {
      syscallClass: "unknown",
      rawNumber: raw,
      number: null,
      name: null,
      tier: null,
      permanentlyForbidden: false,
    };
  }
  if (raw > 0) {
    const entry = BSD_BY_NR.get(raw) ?? null;
    return {
      syscallClass: "bsd",
      rawNumber: raw,
      number: raw,
      name: entry !== null ? entry.name : null,
      tier: entry !== null ? entry.tier : null,
      permanentlyForbidden: entry !== null && entry.tier === "forbidden",
    };
  }
  const trapNr = -raw;
  const entry = MACH_BY_NR.get(trapNr) ?? null;
  return {
    syscallClass: "mach",
    rawNumber: raw,
    number: trapNr,
    name: entry !== null ? entry.name : null,
    tier: entry !== null ? entry.tier : null,
    permanentlyForbidden: entry !== null && entry.tier === "forbidden",
  };
}

/** Normalizes a Mach-O libSystem C symbol name (`_open$UNIX2003` -> `open`, `_read$NOCANCEL` -> `read`). */
export function normalizeDarwinSymbolName(raw: string): string {
  let s = raw.startsWith("_") ? raw.slice(1) : raw;
  const dollar = s.indexOf("$");
  if (dollar > 0) {
    s = s.slice(0, dollar);
  }
  return s;
}

const DARWIN_WRAPPER_TO_SYSCALLS: ReadonlyMap<string, readonly string[]> = new Map([
  // Stream / stdio / core exit
  ["exit", ["exit"]],
  ["_exit", ["exit"]],
  ["abort", ["kill"]],
  ["read", ["read"]],
  ["write", ["write"]],
  ["pread", ["pread"]],
  ["pwrite", ["pwrite"]],
  ["readv", ["readv"]],
  ["writev", ["writev"]],
  ["close", ["close"]],
  ["puts", ["write"]],
  ["fputs", ["write"]],
  ["putchar", ["write"]],
  ["printf", ["write"]],
  ["fprintf", ["write"]],
  ["vprintf", ["write"]],
  ["vfprintf", ["write"]],
  ["fwrite", ["write"]],
  ["fread", ["read"]],
  ["fgets", ["read"]],
  ["fflush", ["write"]],
  ["getline", ["read"]],
  ["lseek", ["lseek"]],
  ["fseek", ["lseek"]],
  ["getentropy", ["getentropy"]],
  ["arc4random", ["getentropy"]],
  ["arc4random_buf", ["getentropy"]],
  ["gettimeofday", ["gettimeofday"]],
  ["clock_gettime", ["gettimeofday"]],
  ["getpid", ["getpid"]],
  // Memory
  ["mmap", ["mmap"]],
  ["munmap", ["munmap"]],
  ["mprotect", ["mprotect"]],
  ["madvise", ["madvise"]],
  ["malloc", ["mmap"]],
  ["calloc", ["mmap"]],
  ["realloc", ["mmap"]],
  ["free", ["munmap"]],
  // Filesystem
  ["open", ["open"]],
  ["openat", ["openat"]],
  ["fopen", ["open"]],
  ["fdopen", ["fcntl"]],
  ["fclose", ["close"]],
  ["stat", ["stat64"]],
  ["fstat", ["fstat64"]],
  ["lstat", ["lstat64"]],
  ["access", ["access"]],
  ["readlink", ["readlink"]],
  ["unlink", ["unlink"]],
  ["remove", ["unlink"]],
  ["rename", ["rename"]],
  ["mkdir", ["mkdir"]],
  ["rmdir", ["rmdir"]],
  ["chmod", ["chmod"]],
  ["chdir", ["chdir"]],
  ["fsync", ["fsync"]],
  ["ftruncate", ["ftruncate"]],
  ["fcntl", ["fcntl"]],
  ["ioctl", ["ioctl"]],
  // IPC / Events / Threads
  ["pipe", ["pipe"]],
  ["dup", ["dup"]],
  ["dup2", ["dup2"]],
  ["kqueue", ["kqueue"]],
  ["kevent", ["kevent"]],
  ["kevent64", ["kevent64"]],
  ["poll", ["poll"]],
  ["select", ["select"]],
  ["pthread_create", ["bsdthread_create"]],
  ["pthread_mutex_lock", ["psynch_mutexwait"]],
  ["pthread_cond_wait", ["psynch_cvwait"]],
  // Network
  ["socket", ["socket"]],
  ["connect", ["connect"]],
  ["bind", ["bind"]],
  ["listen", ["listen"]],
  ["accept", ["accept"]],
  ["send", ["sendto"]],
  ["sendto", ["sendto"]],
  ["recv", ["recvfrom"]],
  ["recvfrom", ["recvfrom"]],
  ["shutdown", ["shutdown"]],
  ["setsockopt", ["setsockopt"]],
  ["getsockopt", ["getsockopt"]],
  // Forbidden process creation / dynamic loading / debugging / privilege
  ["fork", ["fork"]],
  ["vfork", ["vfork"]],
  ["execve", ["execve"]],
  ["execv", ["execve"]],
  ["execvp", ["execve"]],
  ["execl", ["execve"]],
  ["execlp", ["execve"]],
  ["posix_spawn", ["posix_spawn"]],
  ["posix_spawnp", ["posix_spawn"]],
  ["system", ["posix_spawn", "execve"]],
  ["popen", ["posix_spawn", "pipe"]],
  ["ptrace", ["ptrace"]],
  ["task_for_pid", ["task_for_pid"]],
  ["pid_for_task", ["pid_for_task"]],
  ["dlopen", ["open", "mmap"]],
  ["setuid", ["setuid"]],
  ["setgid", ["setgid"]],
  ["seteuid", ["seteuid"]],
  ["setegid", ["setegid"]],
  ["chroot", ["chroot"]],
  ["mount", ["mount"]],
  ["unmount", ["unmount"]],
  ["reboot", ["reboot"]],
  ["sysctl", ["sysctl"]],
  ["sysctlbyname", ["sysctlbyname"]],
  ["mach_msg", ["mach_msg_trap"]],
  ["mach_msg2", ["mach_msg2_trap"]],
]);

/**
 * Canonical macOS system dylibs trusted to provide modeled libSystem wrapper semantics under
 * two-level namespace binding (`MH_TWOLEVEL`). Any non-system dylib dependency fails closed.
 */
export const ALLOWED_DARWIN_SYSTEM_DYLIBS: ReadonlySet<string> = new Set<string>([
  "/usr/lib/libSystem.B.dylib",
  "/usr/lib/system/libsystem_kernel.dylib",
  "/usr/lib/system/libsystem_c.dylib",
  "/usr/lib/system/libsystem_malloc.dylib",
  "/usr/lib/system/libsystem_platform.dylib",
  "/usr/lib/system/libsystem_pthread.dylib",
  "/usr/lib/system/libsystem_info.dylib",
  "/usr/lib/system/libsystem_darwin.dylib",
  "/usr/lib/system/libdyld.dylib",
]);

export function isAllowedDarwinSystemDylib(path: string): boolean {
  return ALLOWED_DARWIN_SYSTEM_DYLIBS.has(path);
}

const FORBIDDEN_DARWIN_IMPORTS: ReadonlySet<string> = new Set<string>([
  "syscall",
  "__syscall",
  "___syscall",
  "dlopen",
  "dlsym",
  "dlopen_preflight",
  "fork",
  "vfork",
  "execve",
  "execv",
  "execvp",
  "execvP",
  "execl",
  "execlp",
  "execle",
  "posix_spawn",
  "posix_spawnp",
  "system",
  "popen",
  "ptrace",
  "task_for_pid",
  "task_name_for_pid",
  "thread_create",
  "thread_create_running",
  "mach_vm_protect",
  "vm_protect",
  "mprotect",
  "kdebug_trace",
]);

const PURE_USERSPACE_DARWIN_IMPORTS: ReadonlySet<string> = new Set<string>([
  "memcpy",
  "memmove",
  "memset",
  "memcmp",
  "memchr",
  "bzero",
  "__bzero",
  "strlen",
  "strnlen",
  "strcmp",
  "strncmp",
  "strcpy",
  "strncpy",
  "strchr",
  "strrchr",
  "strstr",
  "snprintf",
  "vsnprintf",
  "atoi",
  "strtol",
  "strtoll",
  "strtoul",
  "strtoull",
  "__stack_chk_fail",
  "__stack_chk_guard",
  "__memcpy_chk",
  "__memmove_chk",
  "__memset_chk",
  "__strcpy_chk",
  "__strncpy_chk",
  "__snprintf_chk",
  "abort",
  "__assert_rtn",
]);

/**
 * Darwin libSystem imports that invoke a caller-supplied function-pointer callback (arbitrary
 * indirect control transfer into attacker-chosen addresses).
 */
const CALLBACK_TAKING_DARWIN_IMPORTS: ReadonlySet<string> = new Set<string>([
  "qsort",
  "qsort_r",
  "qsort_b",
  "bsearch",
  "bsearch_b",
  "heapsort",
  "mergesort",
  "psort",
  "pthread_create",
  "atexit",
  "on_exit",
  "signal",
  "sigaction",
  "sigset",
  "scandir",
  "fts_open",
  "twalk",
  "tsearch",
  "tfind",
  "tdelete",
]);

/** Returns true if a Darwin import takes a function-pointer callback that can transfer control to an arbitrary VA. */
export function isCallbackTakingDarwinImport(rawName: string): boolean {
  return CALLBACK_TAKING_DARWIN_IMPORTS.has(normalizeDarwinSymbolName(rawName));
}

/**
 * macOS syscalls that transfer control to a kernel-chosen / signal-trampoline / thread-entry
 * address or remap executable/stack memory, making whole-image CFG incomplete even without `ret`.
 */
const CONTROL_TRANSFER_DARWIN_SYSCALLS: ReadonlySet<string> = new Set<string>([
  "sigaction",
  "sigreturn",
  "bsdthread_create",
  "bsdthread_register",
  "mprotect",
  "mmap",
]);

export function isControlTransferDarwinSyscall(name: string): boolean {
  return CONTROL_TRANSFER_DARWIN_SYSCALLS.has(name);
}

/**
 * macOS syscalls that write bytes into a caller-supplied user-memory buffer (which can point at
 * `[rsp]` / the stack frame, letting the kernel overwrite a return address without any userspace
 * store instruction in the binary).
 */
const MEMORY_WRITING_DARWIN_SYSCALLS: ReadonlySet<string> = new Set<string>([
  "read",
  "pread",
  "readv",
  "read_nocancel",
  "recvfrom",
  "getentropy",
  "gettimeofday",
  "getrusage",
  "ioctl",
  "fcntl",
  "fcntl_nocancel",
  "select",
  "poll",
  "kevent",
  "kevent64",
  "kevent_qos",
  "readlink",
  "readlinkat",
  "stat",
  "fstat",
  "lstat",
  "stat64",
  "fstat64",
  "lstat64",
  "fstatat64",
  "getdirentries64",
  "pipe",
  "socketpair",
  "accept",
  "getpeername",
  "getsockname",
  "getsockopt",
  "sysctl",
  "sysctlbyname",
  "proc_info",
  "getrlimit",
  "sigprocmask",
  "sigaltstack",
  "mach_msg_trap",
  "mach_msg2_trap",
  "mach_timebase_info_trap",
]);

export function isMemoryWritingDarwinSyscall(name: string): boolean {
  return MEMORY_WRITING_DARWIN_SYSCALLS.has(name);
}

/**
 * Modeled libSystem imports that can write into a caller-supplied user-memory buffer (e.g. `[rsp]`),
 * potentially overwriting a saved return address before a subsequent `ret`.
 */
const MEMORY_WRITING_DARWIN_IMPORTS: ReadonlySet<string> = new Set<string>([
  "memcpy",
  "memmove",
  "memset",
  "bzero",
  "__bzero",
  "strcpy",
  "strncpy",
  "snprintf",
  "vsnprintf",
  "printf",
  "fprintf",
  "vprintf",
  "vfprintf",
  "strtol",
  "strtoll",
  "strtoul",
  "strtoull",
  "__memcpy_chk",
  "__memmove_chk",
  "__memset_chk",
  "__strcpy_chk",
  "__strncpy_chk",
  "__snprintf_chk",
  "read",
  "pread",
  "readv",
  "fread",
  "fgets",
  "getline",
  "getentropy",
  "arc4random_buf",
  "gettimeofday",
  "clock_gettime",
  "stat",
  "fstat",
  "lstat",
  "readlink",
  "ioctl",
  "fcntl",
  "pipe",
  "kevent",
  "kevent64",
  "poll",
  "select",
  "accept",
  "recv",
  "recvfrom",
  "getsockopt",
  "sysctl",
  "sysctlbyname",
  "mach_msg",
  "mach_msg2",
  "mmap",
  "mprotect",
]);

export function isMemoryWritingDarwinImport(rawName: string): boolean {
  const norm = normalizeDarwinSymbolName(rawName);
  return MEMORY_WRITING_DARWIN_IMPORTS.has(norm) || MEMORY_WRITING_DARWIN_SYSCALLS.has(norm);
}

export type DarwinImportClassification =
  | { readonly kind: "forbidden"; readonly syscalls: readonly string[]; readonly reason: string }
  | { readonly kind: "modeled"; readonly syscalls: readonly string[] }
  | { readonly kind: "unmodeled"; readonly syscalls: readonly string[] };

/**
 * Classifies a Mach-O imported symbol into `forbidden` (generic syscall/dlopen/process dispatchers),
 * `modeled` (known libSystem wrappers or pure-userspace libc helpers), or `unmodeled` (fails closed).
 */
export function classifyDarwinImport(rawName: string): DarwinImportClassification {
  const norm = normalizeDarwinSymbolName(rawName);
  if (FORBIDDEN_DARWIN_IMPORTS.has(norm)) {
    return {
      kind: "forbidden",
      syscalls: [],
      reason: `generic syscall or forbidden process/code-loading dispatcher "${rawName}"`,
    };
  }
  const direct = DARWIN_WRAPPER_TO_SYSCALLS.get(norm);
  if (direct !== undefined) {
    if (direct.some((s) => isPermanentlyForbiddenDarwinSyscall(s))) {
      return {
        kind: "forbidden",
        syscalls: direct,
        reason: `import "${rawName}" invokes permanently forbidden macOS syscall`,
      };
    }
    return { kind: "modeled", syscalls: direct };
  }
  const catalog = lookupDarwinSyscallByName(norm);
  if (catalog !== null) {
    if (catalog.tier === "forbidden") {
      return {
        kind: "forbidden",
        syscalls: [catalog.name],
        reason: `import "${rawName}" invokes permanently forbidden macOS syscall "${catalog.name}"`,
      };
    }
    return { kind: "modeled", syscalls: [catalog.name] };
  }
  if (PURE_USERSPACE_DARWIN_IMPORTS.has(norm)) {
    return { kind: "modeled", syscalls: [] };
  }
  return { kind: "unmodeled", syscalls: [] };
}

/** Maps a Mach-O imported symbol name to its implied canonical macOS syscalls. */
export function impliedDarwinSyscallsForSymbol(rawName: string): readonly string[] {
  const norm = normalizeDarwinSymbolName(rawName);
  const direct = DARWIN_WRAPPER_TO_SYSCALLS.get(norm);
  if (direct !== undefined) return direct;
  const catalog = lookupDarwinSyscallByName(norm);
  if (catalog !== null) return [catalog.name];
  return [];
}
