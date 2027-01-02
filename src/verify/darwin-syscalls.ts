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
  { nr: 78, name: "mincore", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 79, name: "getgroups", syscallClass: "bsd", tier: "t0-safe" },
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
  { nr: 411, name: "readv_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 412, name: "writev_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 414, name: "pread_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 415, name: "pwrite_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 500, name: "getentropy", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 540, name: "preadv", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 541, name: "pwritev", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 542, name: "preadv_nocancel", syscallClass: "bsd", tier: "t0-safe" },
  { nr: 543, name: "pwritev_nocancel", syscallClass: "bsd", tier: "t0-safe" },

  // t0-ext: extended process/signal/fd/memory/event controls
  { nr: 37, name: "kill", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 41, name: "dup", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 46, name: "sigaction", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 48, name: "sigprocmask", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 52, name: "sigpending", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 53, name: "sigaltstack", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 54, name: "ioctl", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 60, name: "umask", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 65, name: "msync", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 74, name: "mprotect", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 90, name: "dup2", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 92, name: "fcntl", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 93, name: "select", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 111, name: "sigsuspend", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 131, name: "flock", syscallClass: "bsd", tier: "t0-ext" },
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
  { nr: 394, name: "pselect", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 395, name: "pselect_nocancel", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 405, name: "msync_nocancel", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 406, name: "fcntl_nocancel", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 407, name: "select_nocancel", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 410, name: "sigsuspend_nocancel", syscallClass: "bsd", tier: "t0-ext" },
  { nr: 417, name: "poll_nocancel", syscallClass: "bsd", tier: "t0-ext" },

  // t1-fs-ro: read-only filesystem metadata & open
  { nr: 5, name: "open", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 33, name: "access", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 58, name: "readlink", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 157, name: "statfs", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 158, name: "fstatfs", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 188, name: "stat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 189, name: "fstat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 190, name: "lstat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 234, name: "getxattr", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 235, name: "fgetxattr", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 240, name: "listxattr", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 241, name: "flistxattr", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 338, name: "stat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 339, name: "fstat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 340, name: "lstat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 344, name: "getdirentries64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 345, name: "statfs64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 346, name: "fstatfs64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 347, name: "getfsstat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 398, name: "open_nocancel", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 463, name: "openat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 464, name: "openat_nocancel", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 466, name: "faccessat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 469, name: "fstatat", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 470, name: "fstatat64", syscallClass: "bsd", tier: "t1-fs-ro" },
  { nr: 473, name: "readlinkat", syscallClass: "bsd", tier: "t1-fs-ro" },

  // t2-fs-rw: mutating filesystem syscalls
  { nr: 9, name: "link", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 10, name: "unlink", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 12, name: "chdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 13, name: "fchdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 15, name: "chmod", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 16, name: "chown", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 57, name: "symlink", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 95, name: "fsync", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 123, name: "fchown", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 124, name: "fchmod", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 128, name: "rename", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 136, name: "mkdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 137, name: "rmdir", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 138, name: "utimes", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 139, name: "futimes", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 187, name: "fdatasync", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 200, name: "truncate", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 201, name: "ftruncate", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 236, name: "setxattr", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 237, name: "fsetxattr", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 238, name: "removexattr", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 239, name: "fremovexattr", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 408, name: "fsync_nocancel", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 465, name: "renameat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 467, name: "fchmodat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 468, name: "fchownat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 471, name: "linkat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 472, name: "unlinkat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 474, name: "symlinkat", syscallClass: "bsd", tier: "t2-fs-rw" },
  { nr: 475, name: "mkdirat", syscallClass: "bsd", tier: "t2-fs-rw" },

  // t3-ipc: local pipes & socketpair
  { nr: 42, name: "pipe", syscallClass: "bsd", tier: "t3-ipc" },
  { nr: 135, name: "socketpair", syscallClass: "bsd", tier: "t3-ipc" },
  { nr: 266, name: "shm_open", syscallClass: "bsd", tier: "t3-ipc" },
  { nr: 267, name: "shm_unlink", syscallClass: "bsd", tier: "t3-ipc" },

  // t4-threads: BSD threading & ulock synchronization
  { nr: 301, name: "psynch_mutexwait", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 302, name: "psynch_mutexdrop", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 303, name: "psynch_cvbroad", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 304, name: "psynch_cvsignal", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 305, name: "psynch_cvwait", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 306, name: "psynch_rw_rdlock", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 307, name: "psynch_rw_wrlock", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 308, name: "psynch_rw_unlock", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 309, name: "psynch_rw_unlock2", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 360, name: "bsdthread_create", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 361, name: "bsdthread_terminate", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 366, name: "bsdthread_register", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 367, name: "workq_open", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 368, name: "workq_kernreturn", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 515, name: "ulock_wait", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 516, name: "ulock_wake", syscallClass: "bsd", tier: "t4-threads" },
  { nr: 544, name: "ulock_wait2", syscallClass: "bsd", tier: "t4-threads" },

  // t5-net: BSD sockets
  { nr: 27, name: "recvmsg", syscallClass: "bsd", tier: "t5-net" },
  { nr: 28, name: "sendmsg", syscallClass: "bsd", tier: "t5-net" },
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
  { nr: 337, name: "sendfile", syscallClass: "bsd", tier: "t5-net" },
  { nr: 401, name: "recvmsg_nocancel", syscallClass: "bsd", tier: "t5-net" },
  { nr: 402, name: "sendmsg_nocancel", syscallClass: "bsd", tier: "t5-net" },
  { nr: 403, name: "recvfrom_nocancel", syscallClass: "bsd", tier: "t5-net" },
  { nr: 404, name: "accept_nocancel", syscallClass: "bsd", tier: "t5-net" },
  { nr: 409, name: "connect_nocancel", syscallClass: "bsd", tier: "t5-net" },
  { nr: 413, name: "sendto_nocancel", syscallClass: "bsd", tier: "t5-net" },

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
  { nr: 3, name: "mach_absolute_time_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 4, name: "mach_continuous_time_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 26, name: "mach_reply_port", syscallClass: "mach", tier: "t0-ext" },
  { nr: 27, name: "thread_self_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 28, name: "task_self_trap", syscallClass: "mach", tier: "t0-safe" },
  { nr: 29, name: "host_self_trap", syscallClass: "mach", tier: "t0-ext" },
  { nr: 31, name: "mach_msg_trap", syscallClass: "mach", tier: "t3-ipc" },
  { nr: 33, name: "semaphore_signal_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 34, name: "semaphore_signal_all_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 35, name: "semaphore_signal_thread_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 36, name: "semaphore_wait_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 37, name: "semaphore_wait_signal_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 38, name: "semaphore_timedwait_trap", syscallClass: "mach", tier: "t4-threads" },
  { nr: 39, name: "semaphore_timedwait_signal_trap", syscallClass: "mach", tier: "t4-threads" },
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
  { nr: 92, name: "mk_timer_destroy_trap", syscallClass: "mach", tier: "t0-ext" },
  { nr: 93, name: "mk_timer_arm_trap", syscallClass: "mach", tier: "t0-ext" },
  { nr: 94, name: "mk_timer_cancel_trap", syscallClass: "mach", tier: "t0-ext" },
  { nr: 95, name: "mk_timer_arm_leeway_trap", syscallClass: "mach", tier: "t0-ext" },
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
  ["_Exit", ["exit"]],
  ["abort", ["kill"]],
  ["raise", ["kill"]],
  ["read", ["read"]],
  ["write", ["write"]],
  ["pread", ["pread"]],
  ["pwrite", ["pwrite"]],
  ["readv", ["readv"]],
  ["writev", ["writev"]],
  ["preadv", ["preadv"]],
  ["pwritev", ["pwritev"]],
  ["close", ["close"]],
  ["puts", ["write"]],
  ["fputs", ["write"]],
  ["putchar", ["write"]],
  ["putchar_unlocked", ["write"]],
  ["printf", ["write"]],
  ["fprintf", ["write"]],
  ["vprintf", ["write"]],
  ["vfprintf", ["write"]],
  ["dprintf", ["write"]],
  ["vdprintf", ["write"]],
  ["perror", ["write"]],
  ["fwrite", ["write"]],
  ["fread", ["read"]],
  ["fgets", ["read"]],
  ["getchar", ["read"]],
  ["getchar_unlocked", ["read"]],
  ["fflush", ["write"]],
  ["getline", ["read"]],
  ["scanf", ["read"]],
  ["vscanf", ["read"]],
  ["getopt", ["write"]],
  ["getopt_long", ["write"]],
  ["getopt_long_only", ["write"]],
  ["memset_s", ["write", "kill"]],
  ["lseek", ["lseek"]],
  ["fseek", ["lseek"]],
  ["compress", ["mmap", "munmap"]],
  ["compress2", ["mmap", "munmap"]],
  ["uncompress", ["mmap", "munmap"]],
  ["CCCrypt", ["mmap", "munmap"]],
  ["strcoll", ["mmap", "munmap"]],
  ["strxfrm", ["mmap", "munmap"]],
  ["getentropy", ["getentropy"]],
  ["arc4random", ["getentropy"]],
  ["arc4random_buf", ["getentropy"]],
  ["arc4random_uniform", ["getentropy"]],
  ["gettimeofday", ["gettimeofday"]],
  ["clock_gettime", ["gettimeofday"]],
  ["clock_getres", ["gettimeofday"]],
  ["clock_gettime_nsec_np", ["gettimeofday"]],
  ["time", ["gettimeofday"]],
  ["times", ["getrusage"]],
  ["clock", ["getrusage"]],
  ["mach_absolute_time", ["mach_absolute_time_trap"]],
  ["mach_continuous_time", ["mach_continuous_time_trap"]],
  ["mach_timebase_info", ["mach_timebase_info_trap"]],
  ["nanosleep", ["clock_sleep_trap"]],
  ["usleep", ["clock_sleep_trap"]],
  ["sleep", ["clock_sleep_trap"]],
  ["getpid", ["getpid"]],
  ["getppid", ["getppid"]],
  ["getuid", ["getuid"]],
  ["geteuid", ["geteuid"]],
  ["getgid", ["getgid"]],
  ["getegid", ["getegid"]],
  ["sysconf", ["sysctl"]],
  ["confstr", ["sysctl"]],
  ["getpagesize", ["sysctl"]],
  ["uname", ["sysctl"]],
  ["localtime", ["open", "read", "close"]],
  ["localtime_r", ["open", "read", "close"]],
  ["gmtime", ["open", "read", "close"]],
  ["gmtime_r", ["open", "read", "close"]],
  ["mktime", ["open", "read", "close"]],
  ["timegm", ["open", "read", "close"]],
  ["strftime", ["open", "read", "close"]],
  ["tzset", ["open", "read", "close"]],
  // Memory
  ["mmap", ["mmap"]],
  ["munmap", ["munmap"]],
  ["mprotect", ["mprotect"]],
  ["madvise", ["madvise"]],
  ["msync", ["msync"]],
  ["mincore", ["mincore"]],
  ["malloc", ["mmap"]],
  ["calloc", ["mmap"]],
  ["realloc", ["mmap"]],
  ["reallocf", ["mmap"]],
  ["valloc", ["mmap"]],
  ["aligned_alloc", ["mmap"]],
  ["posix_memalign", ["mmap"]],
  ["malloc_size", ["mmap"]],
  ["strdup", ["mmap"]],
  ["strndup", ["mmap"]],
  ["asprintf", ["mmap"]],
  ["vasprintf", ["mmap"]],
  ["setenv", ["mmap"]],
  ["unsetenv", ["mmap"]],
  ["free", ["munmap"]],
  // Filesystem
  ["open", ["open"]],
  ["openat", ["openat"]],
  ["fopen", ["open"]],
  ["fdopen", ["fcntl"]],
  ["fclose", ["close"]],
  ["tmpfile", ["open"]],
  ["mkstemp", ["open"]],
  ["mkostemp", ["open"]],
  ["mkdtemp", ["mkdir"]],
  ["opendir", ["open", "mmap"]],
  ["fdopendir", ["open", "mmap"]],
  ["readdir", ["getdirentries64"]],
  ["readdir_r", ["getdirentries64"]],
  ["closedir", ["close", "munmap"]],
  ["rewinddir", ["lseek"]],
  ["seekdir", ["lseek"]],
  ["telldir", ["lseek"]],
  ["dirfd", ["fcntl"]],
  ["getcwd", ["fcntl", "lstat64"]],
  ["realpath", ["fcntl", "lstat64"]],
  ["stat", ["stat64"]],
  ["fstat", ["fstat64"]],
  ["lstat", ["lstat64"]],
  ["statfs", ["statfs64"]],
  ["fstatfs", ["fstatfs64"]],
  ["access", ["access"]],
  ["readlink", ["readlink"]],
  ["link", ["link"]],
  ["symlink", ["symlink"]],
  ["unlink", ["unlink"]],
  ["remove", ["unlink"]],
  ["rename", ["rename"]],
  ["mkdir", ["mkdir"]],
  ["rmdir", ["rmdir"]],
  ["chmod", ["chmod"]],
  ["fchmod", ["fchmod"]],
  ["chown", ["chown"]],
  ["fchown", ["fchown"]],
  ["chdir", ["chdir"]],
  ["fchdir", ["fchdir"]],
  ["fsync", ["fsync"]],
  ["fdatasync", ["fdatasync"]],
  ["flock", ["flock"]],
  ["truncate", ["truncate"]],
  ["ftruncate", ["ftruncate"]],
  ["utime", ["utimes"]],
  ["utimes", ["utimes"]],
  ["futimes", ["futimes"]],
  ["utimensat", ["utimes"]],
  ["futimens", ["futimes"]],
  ["fcntl", ["fcntl"]],
  ["ioctl", ["ioctl"]],
  ["isatty", ["ioctl"]],
  ["tcgetattr", ["ioctl"]],
  ["tcsetattr", ["ioctl"]],
  // IPC / Events / Threads
  ["pipe", ["pipe"]],
  ["dup", ["dup"]],
  ["dup2", ["dup2"]],
  ["kqueue", ["kqueue"]],
  ["kevent", ["kevent"]],
  ["kevent64", ["kevent64"]],
  ["poll", ["poll"]],
  ["select", ["select"]],
  ["pselect", ["pselect"]],
  ["pthread_create", ["bsdthread_create"]],
  ["pthread_join", ["psynch_mutexwait"]],
  ["pthread_detach", ["psynch_mutexwait"]],
  ["pthread_yield_np", ["swtch"]],
  ["pthread_mutex_init", ["psynch_mutexdrop"]],
  ["pthread_mutex_destroy", ["psynch_mutexdrop"]],
  ["pthread_mutex_lock", ["psynch_mutexwait"]],
  ["pthread_mutex_trylock", ["psynch_mutexwait"]],
  ["pthread_mutex_unlock", ["psynch_mutexdrop"]],
  ["pthread_cond_init", ["psynch_cvsignal"]],
  ["pthread_cond_destroy", ["psynch_cvsignal"]],
  ["pthread_cond_wait", ["psynch_cvwait"]],
  ["pthread_cond_timedwait", ["psynch_cvwait"]],
  ["pthread_cond_signal", ["psynch_cvsignal"]],
  ["pthread_cond_broadcast", ["psynch_cvbroad"]],
  ["pthread_rwlock_init", ["psynch_rw_unlock"]],
  ["pthread_rwlock_destroy", ["psynch_rw_unlock"]],
  ["pthread_rwlock_rdlock", ["psynch_rw_rdlock"]],
  ["pthread_rwlock_tryrdlock", ["psynch_rw_rdlock"]],
  ["pthread_rwlock_wrlock", ["psynch_rw_wrlock"]],
  ["pthread_rwlock_trywrlock", ["psynch_rw_wrlock"]],
  ["pthread_rwlock_unlock", ["psynch_rw_unlock"]],
  ["os_unfair_lock_lock", ["ulock_wait", "ulock_wake"]],
  ["os_unfair_lock_trylock", ["ulock_wait", "ulock_wake"]],
  ["os_unfair_lock_unlock", ["ulock_wake"]],
  // Network
  ["socket", ["socket"]],
  ["connect", ["connect"]],
  ["bind", ["bind"]],
  ["listen", ["listen"]],
  ["accept", ["accept"]],
  ["send", ["sendto"]],
  ["sendto", ["sendto"]],
  ["sendmsg", ["sendmsg"]],
  ["recv", ["recvfrom"]],
  ["recvfrom", ["recvfrom"]],
  ["recvmsg", ["recvmsg"]],
  ["shutdown", ["shutdown"]],
  ["setsockopt", ["setsockopt"]],
  ["getsockopt", ["getsockopt"]],
  ["getaddrinfo", ["socket", "connect", "sendto", "recvfrom"]],
  ["getnameinfo", ["socket", "connect", "sendto", "recvfrom"]],
  ["freeaddrinfo", ["munmap"]],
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
 * Canonical macOS system dylibs trusted to provide modeled libSystem / standard C/C++ runtime
 * semantics under two-level namespace binding (`MH_TWOLEVEL`). Any non-system dylib dependency
 * fails closed. Precedent: Apple Libsystem umbrella sub-libraries in the macOS dyld shared cache.
 */
export const ALLOWED_DARWIN_SYSTEM_DYLIBS: ReadonlySet<string> = new Set<string>([
  "/usr/lib/libSystem.B.dylib",
  "/usr/lib/system/libsystem_kernel.dylib",
  "/usr/lib/system/libsystem_c.dylib",
  "/usr/lib/system/libsystem_m.dylib",
  "/usr/lib/system/libsystem_malloc.dylib",
  "/usr/lib/system/libsystem_platform.dylib",
  "/usr/lib/system/libsystem_pthread.dylib",
  "/usr/lib/system/libsystem_info.dylib",
  "/usr/lib/system/libsystem_darwin.dylib",
  "/usr/lib/system/libsystem_configuration.dylib",
  "/usr/lib/system/libsystem_coreservices.dylib",
  "/usr/lib/system/libsystem_dnssd.dylib",
  "/usr/lib/system/libsystem_notify.dylib",
  "/usr/lib/system/libsystem_sandbox.dylib",
  "/usr/lib/system/libsystem_trace.dylib",
  "/usr/lib/system/libcommonCrypto.dylib",
  "/usr/lib/system/libcompiler_rt.dylib",
  "/usr/lib/system/libdyld.dylib",
  "/usr/lib/libc++.1.dylib",
  "/usr/lib/libc++abi.dylib",
  "/usr/lib/libiconv.2.dylib",
  "/usr/lib/libz.1.dylib",
]);

export function isAllowedDarwinSystemDylib(path: string): boolean {
  return ALLOWED_DARWIN_SYSTEM_DYLIBS.has(path);
}

/**
 * Closed audited set of canonical public macOS system framework install names (`Versions/A` or
 * `Versions/C` per Apple macOS SDK `.tbd` definitions), admitted ONLY when the caller explicitly
 * opts in via `--allow-frameworks`. Non-system paths (`/Library/Frameworks/...`,
 * `/System/Library/PrivateFrameworks/...`, `@rpath/...`, relative or traversal paths) always fail
 * closed.
 */
export const ALLOWED_DARWIN_SYSTEM_FRAMEWORKS: ReadonlyMap<string, string> = new Map<string, string>([
  ["Accelerate", "/System/Library/Frameworks/Accelerate.framework/Versions/A/Accelerate"],
  ["AppKit", "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"],
  ["ApplicationServices", "/System/Library/Frameworks/ApplicationServices.framework/Versions/A/ApplicationServices"],
  ["AudioToolbox", "/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox"],
  ["CFNetwork", "/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork"],
  ["Cocoa", "/System/Library/Frameworks/Cocoa.framework/Versions/A/Cocoa"],
  ["CoreAudio", "/System/Library/Frameworks/CoreAudio.framework/Versions/A/CoreAudio"],
  ["CoreFoundation", "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"],
  ["CoreGraphics", "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"],
  ["CoreMedia", "/System/Library/Frameworks/CoreMedia.framework/Versions/A/CoreMedia"],
  ["CoreServices", "/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices"],
  ["CoreText", "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText"],
  ["CoreVideo", "/System/Library/Frameworks/CoreVideo.framework/Versions/A/CoreVideo"],
  ["DiskArbitration", "/System/Library/Frameworks/DiskArbitration.framework/Versions/A/DiskArbitration"],
  ["Foundation", "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"],
  ["IOKit", "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"],
  ["ImageIO", "/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO"],
  ["Metal", "/System/Library/Frameworks/Metal.framework/Versions/A/Metal"],
  ["QuartzCore", "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"],
  ["Security", "/System/Library/Frameworks/Security.framework/Versions/A/Security"],
  ["SystemConfiguration", "/System/Library/Frameworks/SystemConfiguration.framework/Versions/A/SystemConfiguration"],
  ["UniformTypeIdentifiers", "/System/Library/Frameworks/UniformTypeIdentifiers.framework/Versions/A/UniformTypeIdentifiers"],
]);

const DARWIN_FRAMEWORK_NAME_BY_PATH = new Map<string, string>();
const ALL_DARWIN_FRAMEWORK_PATHS = new Set<string>();
const ALL_DARWIN_FRAMEWORK_NAMES = new Set<string>();
for (const [fwName, fwPath] of ALLOWED_DARWIN_SYSTEM_FRAMEWORKS) {
  DARWIN_FRAMEWORK_NAME_BY_PATH.set(fwPath, fwName);
  ALL_DARWIN_FRAMEWORK_PATHS.add(fwPath);
  ALL_DARWIN_FRAMEWORK_NAMES.add(fwName);
}

const EMPTY_STRING_SET: ReadonlySet<string> = new Set<string>();

export type DarwinFrameworkPolicyResult =
  | {
      readonly ok: true;
      readonly allowedPaths: ReadonlySet<string>;
      readonly allowedNames: ReadonlySet<string>;
    }
  | {
      readonly ok: false;
      readonly invalidName: string;
    };

/**
 * Resolves an opt-in `--allow-frameworks` policy (`false`/`undefined` = none, `true` = all audited
 * canonical macOS system frameworks, or an explicit list of framework short names or canonical
 * install paths). Fails closed on any unknown, private, or non-system framework name/path.
 */
export function resolveAllowedDarwinFrameworks(
  spec: boolean | readonly string[] | undefined,
): DarwinFrameworkPolicyResult {
  if (spec === undefined || spec === false) {
    return { ok: true, allowedPaths: EMPTY_STRING_SET, allowedNames: EMPTY_STRING_SET };
  }
  if (spec === true) {
    return { ok: true, allowedPaths: ALL_DARWIN_FRAMEWORK_PATHS, allowedNames: ALL_DARWIN_FRAMEWORK_NAMES };
  }
  const allowedPaths = new Set<string>();
  const allowedNames = new Set<string>();
  for (let i = 0; i < spec.length; i++) {
    const raw = spec[i]!;
    const pathByName = ALLOWED_DARWIN_SYSTEM_FRAMEWORKS.get(raw);
    if (pathByName !== undefined) {
      allowedPaths.add(pathByName);
      allowedNames.add(raw);
      continue;
    }
    const nameByPath = DARWIN_FRAMEWORK_NAME_BY_PATH.get(raw);
    if (nameByPath !== undefined) {
      allowedPaths.add(raw);
      allowedNames.add(nameByPath);
      continue;
    }
    return { ok: false, invalidName: raw };
  }
  return { ok: true, allowedPaths, allowedNames };
}

export function isAllowedDarwinDylibPath(
  path: string,
  allowedFrameworkPaths: ReadonlySet<string>,
): boolean {
  return ALLOWED_DARWIN_SYSTEM_DYLIBS.has(path) || allowedFrameworkPaths.has(path);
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
  // Errno, stdio FILE* globals, rune/locale globals, stack/assert/compiler-rt helpers
  "__error",
  "__stdinp",
  "__stdoutp",
  "__stderrp",
  "_DefaultRuneLocale",
  "_CurrentRuneLocale",
  "__mb_cur_max",
  "environ",
  "optarg",
  "optind",
  "opterr",
  "optopt",
  "___chkstk_darwin",
  "__chkstk_darwin",
  "__stack_chk_fail",
  "__stack_chk_guard",
  "__assert_rtn",
  "abort",
  // Memory & string helpers (ISO C11 / POSIX / BSD)
  "memcpy",
  "memmove",
  "memset",
  "memset_pattern4",
  "memset_pattern8",
  "memset_pattern16",
  "memccpy",
  "memcmp",
  "memchr",
  "memrchr",
  "bzero",
  "__bzero",
  "explicit_bzero",
  "bcopy",
  "bcmp",
  "timingsafe_bcmp",
  "timingsafe_memcmp",
  "swab",
  "strlen",
  "strnlen",
  "strcmp",
  "strncmp",
  "strcasecmp",
  "strncasecmp",
  "strcpy",
  "strncpy",
  "stpcpy",
  "stpncpy",
  "strlcpy",
  "strcat",
  "strncat",
  "strlcat",
  "strchr",
  "strrchr",
  "index",
  "rindex",
  "strstr",
  "strcasestr",
  "strnstr",
  "strcspn",
  "strspn",
  "strpbrk",
  "strtok",
  "strtok_r",
  "strsep",
  "ffs",
  "ffsl",
  "ffsll",
  "fls",
  "flsl",
  "flsll",
  // Fortified _chk helpers
  "__memcpy_chk",
  "__memmove_chk",
  "__memset_chk",
  "__mempcpy_chk",
  "__strcpy_chk",
  "__strncpy_chk",
  "__stpcpy_chk",
  "__stpncpy_chk",
  "__strcat_chk",
  "__strncat_chk",
  "__strlcpy_chk",
  "__strlcat_chk",
  "__snprintf_chk",
  "__vsnprintf_chk",
  "__sprintf_chk",
  "__vsprintf_chk",
  // Pure buffer formatting/parsing & stdio accessors
  "snprintf",
  "vsnprintf",
  "sprintf",
  "vsprintf",
  "sscanf",
  "vsscanf",
  "fileno",
  "feof",
  "ferror",
  "clearerr",
  // Numeric conversion, stdlib, misc pure userspace helpers
  "atoi",
  "atol",
  "atoll",
  "atof",
  "strtol",
  "strtoll",
  "strtoul",
  "strtoull",
  "strtod",
  "strtof",
  "strtold",
  "strtoimax",
  "strtoumax",
  "strtoq",
  "strtouq",
  "abs",
  "labs",
  "llabs",
  "div",
  "ldiv",
  "lldiv",
  "imaxabs",
  "imaxdiv",
  "rand",
  "rand_r",
  "srand",
  "random",
  "srandom",
  "getenv",
  "strerror",
  "strerror_r",
  "gai_strerror",
  "htons",
  "htonl",
  "ntohs",
  "ntohl",
  "inet_pton",
  "inet_ntop",
  "inet_aton",
  "inet_addr",
  "inet_ntoa",
  "pthread_self",
  "pthread_equal",
  "pthread_getspecific",
  "pthread_setspecific",
  // Character classification & conversion (ISO C11 / macOS <ctype.h> & <wctype.h>)
  "isalnum",
  "isalpha",
  "isascii",
  "isblank",
  "iscntrl",
  "isdigit",
  "isgraph",
  "ishexnumber",
  "isideogram",
  "islower",
  "isnumber",
  "isphonogram",
  "isprint",
  "ispunct",
  "isrune",
  "isspace",
  "isspecial",
  "isupper",
  "isxdigit",
  "tolower",
  "toupper",
  "toascii",
  "digittoint",
  "__maskrune",
  "__istype",
  "__isctype",
  "__tolower",
  "__toupper",
  "iswalnum",
  "iswalpha",
  "iswblank",
  "iswcntrl",
  "iswdigit",
  "iswgraph",
  "iswlower",
  "iswprint",
  "iswpunct",
  "iswspace",
  "iswupper",
  "iswxdigit",
  "towlower",
  "towupper",
  "wcslen",
  "wcsnlen",
  "wcscmp",
  "wcsncmp",
  "wcschr",
  "wcsrchr",
  "wmemcmp",
  "wmemchr",
  "wmemcpy",
  "wmemmove",
  "wmemset",
  "wcscpy",
  "wcsncpy",
  "wcscat",
  "wcsncat",
  "mbrtowc",
  "wcrtomb",
  "mbsrtowcs",
  "wcsrtombs",
  "mbstowcs",
  "wcstombs",
  // Standard ISO C11 / POSIX libm (`libsystem_m.dylib` / `libSystem.B.dylib`)
  "sin",
  "sinf",
  "sinl",
  "cos",
  "cosf",
  "cosl",
  "tan",
  "tanf",
  "tanl",
  "asin",
  "asinf",
  "asinl",
  "acos",
  "acosf",
  "acosl",
  "atan",
  "atanf",
  "atanl",
  "atan2",
  "atan2f",
  "atan2l",
  "__sincos_stret",
  "__sincosf_stret",
  "sinh",
  "sinhf",
  "sinhl",
  "cosh",
  "coshf",
  "coshl",
  "tanh",
  "tanhf",
  "tanhl",
  "asinh",
  "asinhf",
  "asinhl",
  "acosh",
  "acoshf",
  "acoshl",
  "atanh",
  "atanhf",
  "atanhl",
  "exp",
  "expf",
  "expl",
  "exp2",
  "exp2f",
  "exp2l",
  "expm1",
  "expm1f",
  "expm1l",
  "log",
  "logf",
  "logl",
  "log2",
  "log2f",
  "log2l",
  "log10",
  "log10f",
  "log10l",
  "log1p",
  "log1pf",
  "log1pl",
  "logb",
  "logbf",
  "logbl",
  "ilogb",
  "ilogbf",
  "ilogbl",
  "ldexp",
  "ldexpf",
  "ldexpl",
  "frexp",
  "frexpf",
  "frexpl",
  "modf",
  "modff",
  "modfl",
  "scalbn",
  "scalbnf",
  "scalbnl",
  "scalbln",
  "scalblnf",
  "scalblnl",
  "pow",
  "powf",
  "powl",
  "sqrt",
  "sqrtf",
  "sqrtl",
  "cbrt",
  "cbrtf",
  "cbrtl",
  "hypot",
  "hypotf",
  "hypotl",
  "erf",
  "erff",
  "erfl",
  "erfc",
  "erfcf",
  "erfcl",
  "tgamma",
  "tgammaf",
  "tgammal",
  "lgamma",
  "lgammaf",
  "lgammal",
  "lgamma_r",
  "lgammaf_r",
  "lgammal_r",
  "ceil",
  "ceilf",
  "ceill",
  "floor",
  "floorf",
  "floorl",
  "trunc",
  "truncf",
  "truncl",
  "round",
  "roundf",
  "roundl",
  "lround",
  "lroundf",
  "lroundl",
  "llround",
  "llroundf",
  "llroundl",
  "rint",
  "rintf",
  "rintl",
  "lrint",
  "lrintf",
  "lrintl",
  "llrint",
  "llrintf",
  "llrintl",
  "nearbyint",
  "nearbyintf",
  "nearbyintl",
  "fmod",
  "fmodf",
  "fmodl",
  "remainder",
  "remainderf",
  "remainderl",
  "remquo",
  "remquof",
  "remquol",
  "fabs",
  "fabsf",
  "fabsl",
  "fma",
  "fmaf",
  "fmal",
  "fmax",
  "fmaxf",
  "fmaxl",
  "fmin",
  "fminf",
  "fminl",
  "fdim",
  "fdimf",
  "fdiml",
  "copysign",
  "copysignf",
  "copysignl",
  "nextafter",
  "nextafterf",
  "nextafterl",
  "nexttoward",
  "nexttowardf",
  "nexttowardl",
  "nan",
  "nanf",
  "nanl",
  "__fpclassifyf",
  "__fpclassifyd",
  "__fpclassify",
  "__isfinitef",
  "__isfinited",
  "__isfinite",
  "__isinff",
  "__isinfd",
  "__isinf",
  "__isnanf",
  "__isnand",
  "__isnan",
  "__isnormalf",
  "__isnormald",
  "__isnormal",
  "__signbitf",
  "__signbitd",
  "__signbit",
  "fegetround",
  "fesetround",
  "feclearexcept",
  "fetestexcept",
  "feraiseexcept",
  "fegetexceptflag",
  "fegetenv",
  "feholdexcept",
  // CommonCrypto & zlib pure computation helpers (`libcommonCrypto.dylib`, `libz.1.dylib`)
  "CC_SHA256_Init",
  "CC_SHA256_Update",
  "CC_SHA256_Final",
  "CC_SHA256",
  "CC_SHA512_Init",
  "CC_SHA512_Update",
  "CC_SHA512_Final",
  "CC_SHA512",
  "CC_SHA1_Init",
  "CC_SHA1_Update",
  "CC_SHA1_Final",
  "CC_SHA1",
  "CC_MD5_Init",
  "CC_MD5_Update",
  "CC_MD5_Final",
  "CC_MD5",
  "CCHmacInit",
  "CCHmacUpdate",
  "CCHmacFinal",
  "CCHmac",
  "crc32",
  "adler32",
  "compressBound",
]);

type DarwinFrameworkImportEntry = {
  readonly framework: string;
  readonly syscalls: readonly string[];
};

/**
 * Audited, strictly non-callback, non-ObjC-bridged public C symbols exported by macOS system
 * frameworks, admitted ONLY when the corresponding framework is enabled via `--allow-frameworks`.
 * Functions accepting `CFAllocatorRef`, toll-free-bridged `CFTypeRef` (which can dispatch through
 * `objc_msgSend`), or callback structs stay omitted and fail closed.
 */
const DARWIN_FRAMEWORK_IMPORTS: ReadonlyMap<string, DarwinFrameworkImportEntry> = new Map<
  string,
  DarwinFrameworkImportEntry
>([
  // CoreFoundation zero-pointer-arg / non-bridged type IDs, clock, and constants
  ["CFNullGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFBooleanGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFBooleanGetValue", { framework: "CoreFoundation", syscalls: [] }],
  ["CFNumberGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFStringGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFStringGetMaximumSizeForEncoding", { framework: "CoreFoundation", syscalls: [] }],
  ["CFDataGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFArrayGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFDictionaryGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFSetGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFErrorGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFURLGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFDateGetTypeID", { framework: "CoreFoundation", syscalls: [] }],
  ["CFAllocatorGetDefault", { framework: "CoreFoundation", syscalls: [] }],
  ["CFAbsoluteTimeGetCurrent", { framework: "CoreFoundation", syscalls: ["gettimeofday"] }],
  ["kCFAllocatorDefault", { framework: "CoreFoundation", syscalls: [] }],
  ["kCFAllocatorNull", { framework: "CoreFoundation", syscalls: [] }],
  ["kCFAllocatorMalloc", { framework: "CoreFoundation", syscalls: [] }],
  ["kCFBooleanTrue", { framework: "CoreFoundation", syscalls: [] }],
  ["kCFBooleanFalse", { framework: "CoreFoundation", syscalls: [] }],
  ["kCFNull", { framework: "CoreFoundation", syscalls: [] }],
  // Security CSPRNG
  ["SecRandomCopyBytes", { framework: "Security", syscalls: ["getentropy"] }],
  ["kSecRandomDefault", { framework: "Security", syscalls: [] }],
  // Accelerate (vDSP & CBLAS pure vector/matrix math)
  ["vDSP_vadd", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vaddD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vsub", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vsubD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vmul", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vmulD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vdiv", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vdivD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vma", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vmaD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vsma", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vsmaD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_dotpr", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_dotprD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_sve", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_sveD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_meanv", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_meanvD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_maxv", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_maxvD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_minv", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_minvD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vabs", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vabsD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vneg", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vnegD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vclr", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vclrD", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vfill", { framework: "Accelerate", syscalls: [] }],
  ["vDSP_vfillD", { framework: "Accelerate", syscalls: [] }],
  ["cblas_sgemm", { framework: "Accelerate", syscalls: ["mmap", "workq_open", "workq_kernreturn"] }],
  ["cblas_dgemm", { framework: "Accelerate", syscalls: ["mmap", "workq_open", "workq_kernreturn"] }],
  ["cblas_sgemv", { framework: "Accelerate", syscalls: ["mmap", "workq_open", "workq_kernreturn"] }],
  ["cblas_dgemv", { framework: "Accelerate", syscalls: ["mmap", "workq_open", "workq_kernreturn"] }],
  ["cblas_sdot", { framework: "Accelerate", syscalls: [] }],
  ["cblas_ddot", { framework: "Accelerate", syscalls: [] }],
  ["cblas_saxpy", { framework: "Accelerate", syscalls: [] }],
  ["cblas_daxpy", { framework: "Accelerate", syscalls: [] }],
  ["cblas_sscal", { framework: "Accelerate", syscalls: [] }],
  ["cblas_dscal", { framework: "Accelerate", syscalls: [] }],
  ["cblas_scopy", { framework: "Accelerate", syscalls: [] }],
  ["cblas_dcopy", { framework: "Accelerate", syscalls: [] }],
  // CoreGraphics & QuartzCore zero-pointer-arg helpers
  ["CGColorSpaceCreateDeviceRGB", { framework: "CoreGraphics", syscalls: ["mmap"] }],
  ["CGColorSpaceCreateDeviceGray", { framework: "CoreGraphics", syscalls: ["mmap"] }],
  ["CACurrentMediaTime", { framework: "QuartzCore", syscalls: ["mach_absolute_time_trap"] }],
]);

/**
 * Darwin libSystem / system-dylib imports that invoke a caller-supplied function-pointer callback
 * directly or through a caller-supplied struct (such as zlib `z_stream.zalloc`/`zfree`), allowing
 * arbitrary indirect control transfer into attacker-chosen addresses.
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
  "at_quick_exit",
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
  // zlib stream APIs take caller-supplied `z_stream` holding `zalloc`/`zfree` function pointers
  "deflateInit",
  "deflateInit_",
  "deflateInit2",
  "deflateInit2_",
  "deflate",
  "deflateEnd",
  "deflateReset",
  "deflateCopy",
  "inflateInit",
  "inflateInit_",
  "inflateInit2",
  "inflateInit2_",
  "inflate",
  "inflateEnd",
  "inflateReset",
  "inflateCopy",
  "inflateBackInit_",
  "inflateBack",
  "inflateBackEnd",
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
  "preadv",
  "read_nocancel",
  "pread_nocancel",
  "readv_nocancel",
  "preadv_nocancel",
  "recvfrom",
  "recvfrom_nocancel",
  "recvmsg",
  "recvmsg_nocancel",
  "sendfile",
  "getentropy",
  "gettimeofday",
  "getrusage",
  "mincore",
  "getgroups",
  "ioctl",
  "fcntl",
  "fcntl_nocancel",
  "select",
  "select_nocancel",
  "pselect",
  "pselect_nocancel",
  "poll",
  "poll_nocancel",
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
  "fstatat",
  "fstatat64",
  "statfs",
  "fstatfs",
  "statfs64",
  "fstatfs64",
  "getfsstat64",
  "getxattr",
  "fgetxattr",
  "listxattr",
  "flistxattr",
  "getdirentries64",
  "pipe",
  "socketpair",
  "accept",
  "accept_nocancel",
  "getpeername",
  "getsockname",
  "getsockopt",
  "sysctl",
  "sysctlbyname",
  "proc_info",
  "getrlimit",
  "sigpending",
  "sigprocmask",
  "sigaltstack",
  "ulock_wait",
  "ulock_wait2",
  "ulock_wake",
  "mach_msg_trap",
  "mach_msg2_trap",
  "mach_timebase_info_trap",
  "mk_timer_cancel_trap",
]);

export function isMemoryWritingDarwinSyscall(name: string): boolean {
  return MEMORY_WRITING_DARWIN_SYSCALLS.has(name);
}

/**
 * Modeled libSystem and framework imports that can write into a caller-supplied user-memory buffer
 * (e.g. `[rsp]`), potentially overwriting a saved return address before a subsequent `ret`.
 */
const MEMORY_WRITING_DARWIN_IMPORTS: ReadonlySet<string> = new Set<string>([
  "memcpy",
  "memmove",
  "memset",
  "memset_s",
  "memset_pattern4",
  "memset_pattern8",
  "memset_pattern16",
  "memccpy",
  "bzero",
  "__bzero",
  "explicit_bzero",
  "bcopy",
  "swab",
  "strcpy",
  "strncpy",
  "stpcpy",
  "stpncpy",
  "strlcpy",
  "strcat",
  "strncat",
  "strlcat",
  "strtok",
  "strtok_r",
  "strsep",
  "strxfrm",
  "wmemcpy",
  "wmemmove",
  "wmemset",
  "wcscpy",
  "wcsncpy",
  "wcscat",
  "wcsncat",
  "mbrtowc",
  "wcrtomb",
  "mbsrtowcs",
  "wcsrtombs",
  "mbstowcs",
  "wcstombs",
  "snprintf",
  "vsnprintf",
  "sprintf",
  "vsprintf",
  "sscanf",
  "vsscanf",
  "scanf",
  "vscanf",
  "getopt",
  "getopt_long",
  "getopt_long_only",
  "printf",
  "fprintf",
  "vprintf",
  "vfprintf",
  "dprintf",
  "vdprintf",
  "asprintf",
  "vasprintf",
  "strtol",
  "strtoll",
  "strtoul",
  "strtoull",
  "strtod",
  "strtof",
  "strtold",
  "strtoimax",
  "strtoumax",
  "strtoq",
  "strtouq",
  "rand_r",
  "__memcpy_chk",
  "__memmove_chk",
  "__memset_chk",
  "__mempcpy_chk",
  "__strcpy_chk",
  "__strncpy_chk",
  "__stpcpy_chk",
  "__stpncpy_chk",
  "__strcat_chk",
  "__strncat_chk",
  "__strlcpy_chk",
  "__strlcat_chk",
  "__snprintf_chk",
  "__vsnprintf_chk",
  "__sprintf_chk",
  "__vsprintf_chk",
  "modf",
  "modff",
  "modfl",
  "frexp",
  "frexpf",
  "frexpl",
  "remquo",
  "remquof",
  "remquol",
  "lgamma_r",
  "lgammaf_r",
  "lgammal_r",
  "fegetexceptflag",
  "fegetenv",
  "feholdexcept",
  "clearerr",
  "read",
  "pread",
  "readv",
  "preadv",
  "fread",
  "fgets",
  "getline",
  "getentropy",
  "arc4random_buf",
  "gettimeofday",
  "clock_gettime",
  "clock_getres",
  "time",
  "times",
  "mach_timebase_info",
  "nanosleep",
  "stat",
  "fstat",
  "lstat",
  "statfs",
  "fstatfs",
  "readlink",
  "opendir",
  "fdopendir",
  "readdir",
  "readdir_r",
  "closedir",
  "rewinddir",
  "seekdir",
  "telldir",
  "dirfd",
  "getcwd",
  "realpath",
  "mkstemp",
  "mkostemp",
  "mkdtemp",
  "posix_memalign",
  "realloc",
  "reallocf",
  "free",
  "ioctl",
  "fcntl",
  "tcgetattr",
  "confstr",
  "uname",
  "localtime_r",
  "gmtime_r",
  "mktime",
  "timegm",
  "strftime",
  "strerror_r",
  "pipe",
  "kevent",
  "kevent64",
  "poll",
  "select",
  "pselect",
  "accept",
  "recv",
  "recvfrom",
  "recvmsg",
  "getsockopt",
  "getaddrinfo",
  "getnameinfo",
  "freeaddrinfo",
  "inet_pton",
  "inet_ntop",
  "inet_aton",
  "pthread_join",
  "pthread_detach",
  "pthread_mutex_init",
  "pthread_mutex_destroy",
  "pthread_mutex_lock",
  "pthread_mutex_trylock",
  "pthread_mutex_unlock",
  "pthread_cond_init",
  "pthread_cond_destroy",
  "pthread_cond_wait",
  "pthread_cond_timedwait",
  "pthread_cond_signal",
  "pthread_cond_broadcast",
  "pthread_rwlock_init",
  "pthread_rwlock_destroy",
  "pthread_rwlock_rdlock",
  "pthread_rwlock_tryrdlock",
  "pthread_rwlock_wrlock",
  "pthread_rwlock_trywrlock",
  "pthread_rwlock_unlock",
  "os_unfair_lock_lock",
  "os_unfair_lock_trylock",
  "os_unfair_lock_unlock",
  "sysctl",
  "sysctlbyname",
  "mach_msg",
  "mach_msg2",
  "mmap",
  "mprotect",
  // CommonCrypto & zlib buffer-writing helpers
  "CC_SHA256_Init",
  "CC_SHA256_Update",
  "CC_SHA256_Final",
  "CC_SHA256",
  "CC_SHA512_Init",
  "CC_SHA512_Update",
  "CC_SHA512_Final",
  "CC_SHA512",
  "CC_SHA1_Init",
  "CC_SHA1_Update",
  "CC_SHA1_Final",
  "CC_SHA1",
  "CC_MD5_Init",
  "CC_MD5_Update",
  "CC_MD5_Final",
  "CC_MD5",
  "CCHmacInit",
  "CCHmacUpdate",
  "CCHmacFinal",
  "CCHmac",
  "CCCrypt",
  "compress",
  "compress2",
  "uncompress",
  // Framework imports that write caller-supplied memory buffers
  "SecRandomCopyBytes",
  "vDSP_vadd",
  "vDSP_vaddD",
  "vDSP_vsub",
  "vDSP_vsubD",
  "vDSP_vmul",
  "vDSP_vmulD",
  "vDSP_vdiv",
  "vDSP_vdivD",
  "vDSP_vma",
  "vDSP_vmaD",
  "vDSP_vsma",
  "vDSP_vsmaD",
  "vDSP_dotpr",
  "vDSP_dotprD",
  "vDSP_sve",
  "vDSP_sveD",
  "vDSP_meanv",
  "vDSP_meanvD",
  "vDSP_maxv",
  "vDSP_maxvD",
  "vDSP_minv",
  "vDSP_minvD",
  "vDSP_vabs",
  "vDSP_vabsD",
  "vDSP_vneg",
  "vDSP_vnegD",
  "vDSP_vclr",
  "vDSP_vclrD",
  "vDSP_vfill",
  "vDSP_vfillD",
  "cblas_sgemm",
  "cblas_dgemm",
  "cblas_sgemv",
  "cblas_dgemv",
  "cblas_saxpy",
  "cblas_daxpy",
  "cblas_sscal",
  "cblas_dscal",
  "cblas_scopy",
  "cblas_dcopy",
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
 * `modeled` (known libSystem wrappers, pure-userspace libc/libm helpers, or opt-in audited system
 * framework symbols), or `unmodeled` (fails closed).
 */
export function classifyDarwinImport(
  rawName: string,
  allowedFrameworkNames?: ReadonlySet<string>,
): DarwinImportClassification {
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
  if (allowedFrameworkNames !== undefined && allowedFrameworkNames.size > 0) {
    const fw = DARWIN_FRAMEWORK_IMPORTS.get(norm);
    if (fw !== undefined && allowedFrameworkNames.has(fw.framework)) {
      if (fw.syscalls.some((s) => isPermanentlyForbiddenDarwinSyscall(s))) {
        return {
          kind: "forbidden",
          syscalls: fw.syscalls,
          reason: `framework import "${rawName}" invokes permanently forbidden macOS syscall`,
        };
      }
      return { kind: "modeled", syscalls: fw.syscalls };
    }
  }
  return { kind: "unmodeled", syscalls: [] };
}

/** Maps a Mach-O imported symbol name to its implied canonical macOS syscalls. */
export function impliedDarwinSyscallsForSymbol(
  rawName: string,
  allowedFrameworkNames?: ReadonlySet<string>,
): readonly string[] {
  const norm = normalizeDarwinSymbolName(rawName);
  const direct = DARWIN_WRAPPER_TO_SYSCALLS.get(norm);
  if (direct !== undefined) return direct;
  const catalog = lookupDarwinSyscallByName(norm);
  if (catalog !== null) return [catalog.name];
  if (allowedFrameworkNames !== undefined && allowedFrameworkNames.size > 0) {
    const fw = DARWIN_FRAMEWORK_IMPORTS.get(norm);
    if (fw !== undefined && allowedFrameworkNames.has(fw.framework)) {
      return fw.syscalls;
    }
  }
  return [];
}
