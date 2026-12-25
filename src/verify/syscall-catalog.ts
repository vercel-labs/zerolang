/**
 * Canonical Linux syscall catalog, permanent deny-list, per-command default ceilings,
 * and fail-closed execution policy intersection (`resolveExecutionPolicy`).
 *
 * Separates four distinct layers:
 *   1. Catalog knowledge (`LINUX_SYSCALL_CATALOG`): canonical numbers, non-overlapping primary
 *      tiers, argument-guard metadata, and per-runner support classification.
 *   2. Static verification proof (`provedSyscalls` from `src/verify/syscalls.ts`).
 *   3. Runner enforcement status (`guestExec`, `arm64Emu`: `"supported" | "unavailable" | "forbidden"`).
 *   4. Operator grants (`core-ext`, `fs-ro`, `fs-rw`, `ipc`, `threads`, `net`).
 *
 * Plain static data and erasable TypeScript syntax so `scriptc --strict` compiles 100% statically.
 */

export type SyscallTier =
  | "t0-safe"
  | "t0-ext"
  | "t1-fs-ro"
  | "t2-fs-rw"
  | "t3-ipc"
  | "t4-threads"
  | "t5-net"
  | "forbidden";

export type SyscallRunnerStatus = "supported" | "unavailable" | "forbidden";

export type SyscallArgGuard =
  | "none"
  | "open-ro-or-rw"
  | "no-prot-exec"
  | "clone-thread-only"
  | "tgkill-self"
  | "prctl-allowlist"
  | "ioctl-allowlist"
  | "fcntl-allowlist"
  | "socket-domain-type"
  | "socketpair-unix"
  | "setsockopt-allowlist";

export type OperatorGrantId = "core-ext" | "fs-ro" | "fs-rw" | "ipc" | "threads" | "net";

export type RunnerCommandKind = "run-elf" | "fuzz" | "run-leaf";

export type RunnerBackendKind = "guest-exec" | "arm64-emu";

export type LinuxArchId = "linux-x86_64" | "linux-aarch64";

export type SyscallCatalogEntry = {
  readonly name: string;
  readonly x64Nr: number | null;
  readonly arm64Nr: number | null;
  readonly tier: SyscallTier;
  readonly argGuard: SyscallArgGuard;
  readonly guestExec: SyscallRunnerStatus;
  readonly arm64Emu: SyscallRunnerStatus;
};

/**
 * Single authoritative permanent deny-list (52 unique canonical Linux syscall names):
 *   - Process creation / image replacement (5)
 *   - Tracing & cross-process memory (8)
 *   - Seccomp-bypass & kernel surface (21)
 *   - Namespace / mount / device escape (14)
 *   - Cross-PID signals & wait (4)
 *
 * Argument-level permanent blocks (non-thread `clone`, `PROT_EXEC` on `mmap`/`mprotect`,
 * `SOCK_RAW`/`AF_NETLINK`, `SO_ATTACH_BPF`, `TIOCSTI`, `F_SETOWN*`, unlisted `prctl`,
 * non-self `tgkill`) are enforced separately via `argGuard`.
 */
export const PERMANENTLY_FORBIDDEN_SYSCALLS: readonly string[] = [
  // Process creation / image replacement (5)
  "fork",
  "vfork",
  "execve",
  "execveat",
  "clone3",
  // Tracing & cross-process memory (8)
  "ptrace",
  "process_vm_readv",
  "process_vm_writev",
  "userfaultfd",
  "kcmp",
  "pidfd_open",
  "pidfd_getfd",
  "perf_event_open",
  // Seccomp-bypass & kernel surface (21)
  "io_uring_setup",
  "io_uring_enter",
  "io_uring_register",
  "bpf",
  "keyctl",
  "add_key",
  "request_key",
  "personality",
  "modify_ldt",
  "ioperm",
  "iopl",
  "syslog",
  "kexec_load",
  "kexec_file_load",
  "init_module",
  "finit_module",
  "delete_module",
  "reboot",
  "acct",
  "swapon",
  "swapoff",
  // Namespace / mount / device escape (14)
  "unshare",
  "setns",
  "mount",
  "umount2",
  "pivot_root",
  "chroot",
  "open_by_handle_at",
  "name_to_handle_at",
  "mknod",
  "mknodat",
  "mount_setattr",
  "open_tree",
  "move_mount",
  "fsopen",
  // Cross-PID signals & wait (4)
  "kill",
  "tkill",
  "wait4",
  "waitid",
];

/** Exact default syscall ceiling for `zero run-elf` (`ELF_SYSCALLS` on x86-64: 30 names). */
export const RUN_ELF_DEFAULT_CEILING_X64: readonly string[] = [
  "read",
  "write",
  "writev",
  "open",
  "openat",
  "close",
  "lseek",
  "fstat",
  "dup",
  "dup2",
  "dup3",
  "fcntl",
  "newfstatat",
  "getdents64",
  "readlinkat",
  "mmap",
  "munmap",
  "mprotect",
  "brk",
  "arch_prctl",
  "set_tid_address",
  "set_robust_list",
  "rseq",
  "prlimit64",
  "getrandom",
  "futex",
  "rt_sigreturn",
  "ioctl",
  "exit",
  "exit_group",
];

/** Exact default syscall ceiling for `zero run-elf` (`ELF_SYSCALLS` on AArch64: 27 names). */
export const RUN_ELF_DEFAULT_CEILING_ARM64: readonly string[] = [
  "read",
  "write",
  "writev",
  "openat",
  "close",
  "lseek",
  "fstat",
  "dup",
  "dup3",
  "fcntl",
  "newfstatat",
  "getdents64",
  "readlinkat",
  "mmap",
  "munmap",
  "mprotect",
  "brk",
  "set_tid_address",
  "set_robust_list",
  "rseq",
  "prlimit64",
  "getrandom",
  "futex",
  "rt_sigreturn",
  "ioctl",
  "exit",
  "exit_group",
];

/** Exact default syscall ceiling for `zero fuzz --project` (`SAFE_DERIVED_SYSCALLS`: 23 names). */
export const FUZZ_DEFAULT_CEILING: readonly string[] = [
  "read",
  "write",
  "readv",
  "writev",
  "close",
  "fstat",
  "lseek",
  "pread64",
  "mmap",
  "mprotect",
  "munmap",
  "mremap",
  "brk",
  "ioctl",
  "pipe2",
  "statx",
  "clock_gettime",
  "futex",
  "prctl",
  "seccomp",
  "exit",
  "exit_group",
  "rt_sigreturn",
];

/** Exact default syscall ceiling for `zero run-leaf` (`LEAF_SYSCALLS`: 4 names). */
export const LEAF_DEFAULT_CEILING: readonly string[] = [
  "read",
  "write",
  "exit_group",
  "rt_sigreturn",
];

/** Trusted runner necessities required to finish/unwind cleanly, kept separate from user syscalls. */
export const TRUSTED_RUNNER_NECESSITIES: readonly string[] = [
  "exit_group",
  "rt_sigreturn",
];

function entry(
  name: string,
  x64Nr: number | null,
  arm64Nr: number | null,
  tier: SyscallTier,
  argGuard: SyscallArgGuard,
  guestExec: SyscallRunnerStatus,
  arm64Emu: SyscallRunnerStatus,
): SyscallCatalogEntry {
  return { name, x64Nr, arm64Nr, tier, argGuard, guestExec, arm64Emu };
}

/**
 * Canonical Linux syscall catalog covering:
 * - all 138 verifier-known x86-64 / 111 AArch64 syscalls (`src/verify/syscalls.ts`)
 * - the 8 `guest-exec.c` runtime syscalls not yet in the verifier table
 * - all 52 permanently forbidden syscalls (`PERMANENTLY_FORBIDDEN_SYSCALLS`)
 *
 * Each entry has one non-overlapping primary `tier`; `open`/`openat` carry `"open-ro-or-rw"`
 * argument rights so RO opens belong to T1 (`--fixture-dir`) and RW/CREAT opens require T2 (`--output-dir`).
 */
export const LINUX_SYSCALL_CATALOG: readonly SyscallCatalogEntry[] = [
  // T0-Safe (core stdio, memory, basic fd ops, futex, exit)
  entry("read", 0, 63, "t0-safe", "none", "supported", "supported"),
  entry("write", 1, 64, "t0-safe", "none", "supported", "supported"),
  entry("close", 3, 57, "t0-safe", "none", "supported", "supported"),
  entry("fstat", 5, 80, "t0-safe", "none", "supported", "supported"),
  entry("lseek", 8, 62, "t0-safe", "none", "supported", "supported"),
  entry("mmap", 9, 222, "t0-safe", "no-prot-exec", "supported", "supported"),
  entry("mprotect", 10, 226, "t0-safe", "no-prot-exec", "supported", "supported"),
  entry("munmap", 11, 215, "t0-safe", "none", "supported", "supported"),
  entry("brk", 12, 214, "t0-safe", "none", "supported", "supported"),
  entry("rt_sigreturn", 15, 139, "t0-safe", "none", "supported", "unavailable"),
  entry("ioctl", 16, 29, "t0-safe", "ioctl-allowlist", "supported", "supported"),
  entry("pread64", 17, 67, "t0-safe", "none", "supported", "supported"),
  entry("readv", 19, 65, "t0-safe", "none", "supported", "supported"),
  entry("writev", 20, 66, "t0-safe", "none", "supported", "supported"),
  entry("mremap", 25, 216, "t0-safe", "none", "supported", "unavailable"),
  entry("exit", 60, 93, "t0-safe", "none", "supported", "supported"),
  entry("prctl", 157, 167, "t0-safe", "prctl-allowlist", "supported", "supported"),
  entry("futex", 202, 98, "t0-safe", "none", "supported", "supported"),
  entry("clock_gettime", 228, 113, "t0-safe", "none", "supported", "supported"),
  entry("exit_group", 231, 94, "t0-safe", "none", "supported", "supported"),
  entry("seccomp", 317, 277, "t0-safe", "none", "supported", "unavailable"),
  entry("statx", 332, 291, "t0-safe", "none", "supported", "unavailable"),

  // T0-Extended (timers, signals, process metadata, startup runtime)
  entry("rt_sigaction", 13, 134, "t0-ext", "none", "supported", "supported"),
  entry("rt_sigprocmask", 14, 135, "t0-ext", "none", "supported", "supported"),
  entry("pwrite64", 18, 68, "t0-ext", "none", "supported", "unavailable"),
  entry("sched_yield", 24, 124, "t0-ext", "none", "supported", "supported"),
  entry("mincore", 27, 232, "t0-ext", "none", "supported", "unavailable"),
  entry("madvise", 28, 233, "t0-ext", "none", "supported", "supported"),
  entry("nanosleep", 35, 101, "t0-ext", "none", "supported", "unavailable"),
  entry("getpid", 39, 172, "t0-ext", "none", "supported", "supported"),
  entry("uname", 63, 160, "t0-ext", "none", "supported", "supported"),
  entry("fcntl", 72, 25, "t0-ext", "fcntl-allowlist", "supported", "unavailable"),
  entry("umask", 95, 166, "t0-ext", "none", "supported", "unavailable"),
  entry("gettimeofday", 96, 169, "t0-ext", "none", "supported", "unavailable"),
  entry("getrlimit", 97, null, "t0-ext", "none", "supported", "unavailable"),
  entry("sysinfo", 99, 179, "t0-ext", "none", "supported", "unavailable"),
  entry("getuid", 102, 174, "t0-ext", "none", "supported", "supported"),
  entry("getgid", 104, 176, "t0-ext", "none", "supported", "supported"),
  entry("geteuid", 107, 175, "t0-ext", "none", "supported", "supported"),
  entry("getegid", 108, 177, "t0-ext", "none", "supported", "supported"),
  entry("getppid", 110, 173, "t0-ext", "none", "unavailable", "unavailable"),
  entry("sigaltstack", 131, 132, "t0-ext", "none", "supported", "unavailable"),
  entry("mlock", 149, 228, "t0-ext", "none", "supported", "unavailable"),
  entry("arch_prctl", 158, null, "t0-ext", "none", "supported", "unavailable"),
  entry("setrlimit", 160, null, "t0-ext", "none", "unavailable", "unavailable"),
  entry("gettid", 186, 178, "t0-ext", "none", "supported", "supported"),
  entry("set_tid_address", 218, 96, "t0-ext", "none", "supported", "supported"),
  entry("restart_syscall", 219, 128, "t0-ext", "none", "supported", "unavailable"),
  entry("clock_getres", 229, 114, "t0-ext", "none", "unavailable", "unavailable"),
  entry("clock_nanosleep", 230, 115, "t0-ext", "none", "supported", "unavailable"),
  entry("tgkill", 234, 131, "t0-ext", "tgkill-self", "supported", "unavailable"),
  entry("set_robust_list", 273, 99, "t0-ext", "none", "supported", "supported"),
  entry("prlimit64", 302, 261, "t0-ext", "none", "supported", "supported"),
  entry("getrandom", 318, 278, "t0-ext", "none", "supported", "supported"),
  entry("rseq", 334, 293, "t0-ext", "none", "supported", "supported"),

  // T1 (Read-only filesystem / `/fixture`; `open`/`openat` carry argument-scoped RO-or-RW rights)
  entry("open", 2, null, "t1-fs-ro", "open-ro-or-rw", "supported", "unavailable"),
  entry("stat", 4, null, "t1-fs-ro", "none", "supported", "unavailable"),
  entry("lstat", 6, null, "t1-fs-ro", "none", "supported", "unavailable"),
  entry("access", 21, null, "t1-fs-ro", "none", "unavailable", "unavailable"),
  entry("dup", 32, 23, "t1-fs-ro", "none", "supported", "unavailable"),
  entry("dup2", 33, null, "t1-fs-ro", "none", "supported", "unavailable"),
  entry("getdents", 78, null, "t1-fs-ro", "none", "unavailable", "unavailable"),
  entry("getcwd", 79, 17, "t1-fs-ro", "none", "supported", "supported"),
  entry("readlink", 89, null, "t1-fs-ro", "none", "supported", "unavailable"),
  entry("statfs", 137, 43, "t1-fs-ro", "none", "unavailable", "unavailable"),
  entry("fstatfs", 138, 44, "t1-fs-ro", "none", "unavailable", "unavailable"),
  entry("getdents64", 217, 61, "t1-fs-ro", "none", "supported", "supported"),
  entry("fadvise64", 221, 223, "t1-fs-ro", "none", "supported", "supported"),
  entry("openat", 257, 56, "t1-fs-ro", "open-ro-or-rw", "supported", "supported"),
  entry("newfstatat", 262, 79, "t1-fs-ro", "none", "supported", "supported"),
  entry("readlinkat", 267, 78, "t1-fs-ro", "none", "supported", "supported"),
  entry("faccessat", 269, 48, "t1-fs-ro", "none", "supported", "unavailable"),
  entry("dup3", 292, 24, "t1-fs-ro", "none", "supported", "unavailable"),
  entry("faccessat2", 439, 439, "t1-fs-ro", "none", "supported", "unavailable"),

  // T2 (Writable filesystem / `/output` tmpfs mutations)
  entry("fsync", 74, 82, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("fdatasync", 75, 83, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("truncate", 76, 45, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("ftruncate", 77, 46, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("chdir", 80, 49, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("rename", 82, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("mkdir", 83, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("rmdir", 84, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("creat", 85, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("link", 86, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("unlink", 87, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("symlink", 88, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("chmod", 90, null, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("fchmod", 91, 52, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("mkdirat", 258, 34, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("unlinkat", 263, 35, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("renameat", 264, 38, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("linkat", 265, 37, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("symlinkat", 266, 36, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("fchmodat", 268, 53, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("utimensat", 280, 88, "t2-fs-rw", "none", "unavailable", "unavailable"),
  entry("renameat2", 316, 276, "t2-fs-rw", "none", "unavailable", "unavailable"),

  // T3 (Local IPC & event multiplexing)
  entry("poll", 7, null, "t3-ipc", "none", "supported", "unavailable"),
  entry("pipe", 22, null, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("select", 23, null, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("sendfile", 40, 71, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("socketpair", 53, 199, "t3-ipc", "socketpair-unix", "unavailable", "unavailable"),
  entry("epoll_create", 213, null, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("epoll_wait", 232, null, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("epoll_ctl", 233, 21, "t3-ipc", "none", "supported", "unavailable"),
  entry("pselect6", 270, 72, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("ppoll", 271, 73, "t3-ipc", "none", "supported", "unavailable"),
  entry("splice", 275, 76, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("epoll_pwait", 281, 22, "t3-ipc", "none", "supported", "unavailable"),
  entry("signalfd", 282, null, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("timerfd_create", 283, 85, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("eventfd", 284, null, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("timerfd_settime", 286, 86, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("timerfd_gettime", 287, 87, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("signalfd4", 289, 74, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("eventfd2", 290, 19, "t3-ipc", "none", "supported", "unavailable"),
  entry("epoll_create1", 291, 20, "t3-ipc", "none", "supported", "unavailable"),
  entry("pipe2", 293, 59, "t3-ipc", "none", "supported", "unavailable"),
  entry("copy_file_range", 326, 285, "t3-ipc", "none", "unavailable", "unavailable"),
  entry("epoll_pwait2", 441, 441, "t3-ipc", "none", "unavailable", "unavailable"),

  // T4 (In-process shared-VM threads)
  entry("clone", 56, 220, "t4-threads", "clone-thread-only", "supported", "unavailable"),
  entry("sched_getaffinity", 204, 123, "t4-threads", "none", "supported", "unavailable"),

  // T5 (Scoped networking; unavailable in `guest-exec` until PR 3 ships netns + isolated relay)
  entry("socket", 41, 198, "t5-net", "socket-domain-type", "unavailable", "unavailable"),
  entry("connect", 42, 203, "t5-net", "none", "unavailable", "unavailable"),
  entry("accept", 43, 202, "t5-net", "none", "unavailable", "unavailable"),
  entry("sendto", 44, 206, "t5-net", "none", "unavailable", "unavailable"),
  entry("recvfrom", 45, 207, "t5-net", "none", "unavailable", "unavailable"),
  entry("sendmsg", 46, 211, "t5-net", "none", "unavailable", "unavailable"),
  entry("recvmsg", 47, 212, "t5-net", "none", "unavailable", "unavailable"),
  entry("shutdown", 48, 210, "t5-net", "none", "unavailable", "unavailable"),
  entry("bind", 49, 200, "t5-net", "none", "unavailable", "unavailable"),
  entry("listen", 50, 201, "t5-net", "none", "unavailable", "unavailable"),
  entry("getsockname", 51, 204, "t5-net", "none", "unavailable", "unavailable"),
  entry("getpeername", 52, 205, "t5-net", "none", "unavailable", "unavailable"),
  entry("setsockopt", 54, 208, "t5-net", "setsockopt-allowlist", "unavailable", "unavailable"),
  entry("getsockopt", 55, 209, "t5-net", "none", "unavailable", "unavailable"),
  entry("accept4", 288, 242, "t5-net", "none", "unavailable", "unavailable"),
  entry("recvmmsg", 299, 243, "t5-net", "none", "unavailable", "unavailable"),
  entry("sendmmsg", 307, 269, "t5-net", "none", "unavailable", "unavailable"),

  // Permanently forbidden (52 names)
  entry("fork", 57, null, "forbidden", "none", "forbidden", "forbidden"),
  entry("vfork", 58, null, "forbidden", "none", "forbidden", "forbidden"),
  entry("execve", 59, 221, "forbidden", "none", "forbidden", "forbidden"),
  entry("execveat", 322, 281, "forbidden", "none", "forbidden", "forbidden"),
  entry("clone3", 435, 435, "forbidden", "none", "forbidden", "forbidden"),
  entry("ptrace", 101, 117, "forbidden", "none", "forbidden", "forbidden"),
  entry("process_vm_readv", 310, 270, "forbidden", "none", "forbidden", "forbidden"),
  entry("process_vm_writev", 311, 271, "forbidden", "none", "forbidden", "forbidden"),
  entry("userfaultfd", 323, 282, "forbidden", "none", "forbidden", "forbidden"),
  entry("kcmp", 312, 272, "forbidden", "none", "forbidden", "forbidden"),
  entry("pidfd_open", 434, 434, "forbidden", "none", "forbidden", "forbidden"),
  entry("pidfd_getfd", 438, 438, "forbidden", "none", "forbidden", "forbidden"),
  entry("perf_event_open", 298, 241, "forbidden", "none", "forbidden", "forbidden"),
  entry("io_uring_setup", 425, 425, "forbidden", "none", "forbidden", "forbidden"),
  entry("io_uring_enter", 426, 426, "forbidden", "none", "forbidden", "forbidden"),
  entry("io_uring_register", 427, 427, "forbidden", "none", "forbidden", "forbidden"),
  entry("bpf", 321, 280, "forbidden", "none", "forbidden", "forbidden"),
  entry("keyctl", 250, 219, "forbidden", "none", "forbidden", "forbidden"),
  entry("add_key", 248, 217, "forbidden", "none", "forbidden", "forbidden"),
  entry("request_key", 249, 218, "forbidden", "none", "forbidden", "forbidden"),
  entry("personality", 135, 92, "forbidden", "none", "forbidden", "forbidden"),
  entry("modify_ldt", 154, null, "forbidden", "none", "forbidden", "forbidden"),
  entry("ioperm", 173, null, "forbidden", "none", "forbidden", "forbidden"),
  entry("iopl", 172, null, "forbidden", "none", "forbidden", "forbidden"),
  entry("syslog", 103, 116, "forbidden", "none", "forbidden", "forbidden"),
  entry("kexec_load", 246, 104, "forbidden", "none", "forbidden", "forbidden"),
  entry("kexec_file_load", 320, 294, "forbidden", "none", "forbidden", "forbidden"),
  entry("init_module", 175, 105, "forbidden", "none", "forbidden", "forbidden"),
  entry("finit_module", 313, 273, "forbidden", "none", "forbidden", "forbidden"),
  entry("delete_module", 176, 106, "forbidden", "none", "forbidden", "forbidden"),
  entry("reboot", 169, 142, "forbidden", "none", "forbidden", "forbidden"),
  entry("acct", 163, 89, "forbidden", "none", "forbidden", "forbidden"),
  entry("swapon", 167, 224, "forbidden", "none", "forbidden", "forbidden"),
  entry("swapoff", 168, 225, "forbidden", "none", "forbidden", "forbidden"),
  entry("unshare", 272, 97, "forbidden", "none", "forbidden", "forbidden"),
  entry("setns", 308, 268, "forbidden", "none", "forbidden", "forbidden"),
  entry("mount", 165, 40, "forbidden", "none", "forbidden", "forbidden"),
  entry("umount2", 166, 39, "forbidden", "none", "forbidden", "forbidden"),
  entry("pivot_root", 155, 41, "forbidden", "none", "forbidden", "forbidden"),
  entry("chroot", 161, 51, "forbidden", "none", "forbidden", "forbidden"),
  entry("open_by_handle_at", 304, 265, "forbidden", "none", "forbidden", "forbidden"),
  entry("name_to_handle_at", 303, 264, "forbidden", "none", "forbidden", "forbidden"),
  entry("mknod", 133, null, "forbidden", "none", "forbidden", "forbidden"),
  entry("mknodat", 259, 33, "forbidden", "none", "forbidden", "forbidden"),
  entry("mount_setattr", 442, 442, "forbidden", "none", "forbidden", "forbidden"),
  entry("open_tree", 428, 428, "forbidden", "none", "forbidden", "forbidden"),
  entry("move_mount", 429, 429, "forbidden", "none", "forbidden", "forbidden"),
  entry("fsopen", 430, 430, "forbidden", "none", "forbidden", "forbidden"),
  entry("kill", 62, 129, "forbidden", "none", "forbidden", "forbidden"),
  entry("tkill", 200, 130, "forbidden", "none", "forbidden", "forbidden"),
  entry("wait4", 61, 260, "forbidden", "none", "forbidden", "forbidden"),
  entry("waitid", 247, 95, "forbidden", "none", "forbidden", "forbidden"),
];

const FORBIDDEN_SET: ReadonlySet<string> = new Set(PERMANENTLY_FORBIDDEN_SYSCALLS);

const CATALOG_BY_NAME: ReadonlyMap<string, SyscallCatalogEntry> = (() => {
  const m = new Map<string, SyscallCatalogEntry>();
  for (let i = 0; i < LINUX_SYSCALL_CATALOG.length; i++) {
    const e = LINUX_SYSCALL_CATALOG[i]!;
    m.set(e.name, e);
  }
  return m;
})();

/** True when `name` is in the canonical 52-name permanent deny-list. */
export function isPermanentlyForbiddenSyscall(name: string): boolean {
  return FORBIDDEN_SET.has(name);
}

/** Looks up one syscall descriptor by canonical Linux name, or null if unknown. */
export function lookupSyscallCatalog(name: string): SyscallCatalogEntry | null {
  return CATALOG_BY_NAME.get(name) ?? null;
}

/** Returns the exact legacy default syscall ceiling for a runner command and target architecture. */
export function baselineCeilingForCommand(
  command: RunnerCommandKind,
  arch: LinuxArchId,
): readonly string[] {
  if (command === "run-leaf") return LEAF_DEFAULT_CEILING;
  if (command === "fuzz") return FUZZ_DEFAULT_CEILING;
  return arch === "linux-aarch64" ? RUN_ELF_DEFAULT_CEILING_ARM64 : RUN_ELF_DEFAULT_CEILING_X64;
}

/** Maps a primary syscall tier to the explicit operator grant required above default baselines. */
export function grantRequiredForTier(tier: SyscallTier): OperatorGrantId | null {
  if (tier === "t0-ext") return "core-ext";
  if (tier === "t1-fs-ro") return "fs-ro";
  if (tier === "t2-fs-rw") return "fs-rw";
  if (tier === "t3-ipc") return "ipc";
  if (tier === "t4-threads") return "threads";
  if (tier === "t5-net") return "net";
  return null;
}

function tierForGrant(grant: OperatorGrantId): SyscallTier {
  if (grant === "core-ext") return "t0-ext";
  if (grant === "fs-ro") return "t1-fs-ro";
  if (grant === "fs-rw") return "t2-fs-rw";
  if (grant === "ipc") return "t3-ipc";
  if (grant === "threads") return "t4-threads";
  return "t5-net";
}

/** Returns the closed list of non-forbidden syscalls admitted by one explicit operator grant. */
export function closedAllowlistForGrant(grant: OperatorGrantId): string[] {
  const wantTier: SyscallTier = tierForGrant(grant);
  const out: string[] = [];
  for (let i = 0; i < LINUX_SYSCALL_CATALOG.length; i++) {
    const e = LINUX_SYSCALL_CATALOG[i]!;
    if (e.tier === wantTier) {
      out.push(e.name);
    } else if (grant === "core-ext" && e.tier === "t0-safe") {
      out.push(e.name);
    } else if (grant === "fs-rw" && e.argGuard === "open-ro-or-rw") {
      out.push(e.name);
    }
  }
  return out;
}

function runnerStatusFor(entryRec: SyscallCatalogEntry, runner: RunnerBackendKind): SyscallRunnerStatus {
  return runner === "arm64-emu" ? entryRec.arm64Emu : entryRec.guestExec;
}

function nrForArch(entryRec: SyscallCatalogEntry, arch: LinuxArchId): number | null {
  return arch === "linux-aarch64" ? entryRec.arm64Nr : entryRec.x64Nr;
}

export type ExecutionPolicyRequest = {
  readonly command: RunnerCommandKind;
  readonly runner: RunnerBackendKind;
  readonly arch: LinuxArchId;
  /** Statically proved syscall names required by the verified artifact. */
  readonly provedSyscalls: readonly string[];
  /** Explicit operator capability grants supplied at launch time. */
  readonly operatorGrants: readonly OperatorGrantId[];
  /**
   * Optional explicit `--allow-syscalls` override passed by the caller.
   * Absent/null means the flag was omitted (use the command's baseline ceiling).
   */
  readonly explicitAllowSyscalls?: readonly string[] | null;
  /** True when the image uses pinned TLS (ISA restriction excludes `arch_prctl` before grants). */
  readonly pinnedTls?: boolean;
};

export type ExecutionPolicyOk = {
  readonly ok: true;
  readonly effectiveSyscalls: readonly string[];
  readonly requiredGrants: readonly OperatorGrantId[];
};

export type ExecutionPolicyErrorCode =
  | "syscall-unknown"
  | "syscall-permanently-forbidden"
  | "syscall-isa-excluded"
  | "runner-capability-unavailable"
  | "capability-grant-required"
  | "syscall-exceeds-verified"
  | "syscall-missing-required"
  | "no-effective-syscalls";

export type ExecutionPolicyRefusal = {
  readonly ok: false;
  readonly code: ExecutionPolicyErrorCode;
  readonly message: string;
  readonly syscall: string | null;
  readonly missingGrants: readonly OperatorGrantId[];
};

export type ExecutionPolicyResult = ExecutionPolicyOk | ExecutionPolicyRefusal;

function pushUnique(arr: string[], value: string): void {
  if (arr.indexOf(value) < 0) arr.push(value);
}

function pushUniqueGrant(arr: OperatorGrantId[], value: OperatorGrantId): void {
  if (arr.indexOf(value) < 0) arr.push(value);
}

/**
 * Single fail-closed policy intersection consumed by `run-elf`, `fuzz --project`,
 * `run-leaf`, and `arm64-emu`.
 *
 * Applies ISA restrictions before grants, enforces per-command default ceilings without
 * silent widening, rejects any required-but-unsupported syscall even when other sites are
 * supported, and keeps pure-leaf runner necessities separate from `elf-static`.
 */
export function resolveExecutionPolicy(req: ExecutionPolicyRequest): ExecutionPolicyResult {
  // 1. ISA exclusions apply before grants.
  const isaExcluded = new Set<string>();
  if (req.pinnedTls === true) {
    isaExcluded.add("arch_prctl");
  }

  // 2. Build the closed operator-admitted set: baseline ceiling U explicit grants \ ISA exclusions \ forbidden.
  const baseline = baselineCeilingForCommand(req.command, req.arch);
  const allowedByOperator = new Set<string>();
  for (let i = 0; i < baseline.length; i++) {
    const name = baseline[i]!;
    if (!FORBIDDEN_SET.has(name) && !isaExcluded.has(name)) {
      allowedByOperator.add(name);
    }
  }
  const grantSet = new Set<OperatorGrantId>(req.operatorGrants);
  for (let i = 0; i < req.operatorGrants.length; i++) {
    const g = req.operatorGrants[i]!;
    const tierNames = closedAllowlistForGrant(g);
    for (let j = 0; j < tierNames.length; j++) {
      const name = tierNames[j]!;
      if (!FORBIDDEN_SET.has(name) && !isaExcluded.has(name)) {
        allowedByOperator.add(name);
      }
    }
  }

  // 3. Check every required proved syscall fail-closed (completeness across all sites).
  const missingGrants: OperatorGrantId[] = [];
  const missingNames: string[] = [];
  const requiredGrants: OperatorGrantId[] = [];
  const provedUnique: string[] = [];

  for (let i = 0; i < req.provedSyscalls.length; i++) {
    const name = req.provedSyscalls[i]!;
    const rec = lookupSyscallCatalog(name);
    if (rec === null) {
      return {
        ok: false,
        code: "syscall-unknown",
        message: 'unknown syscall "' + name + '"',
        syscall: name,
        missingGrants: [],
      };
    }
    if (rec.tier === "forbidden" || FORBIDDEN_SET.has(name)) {
      return {
        ok: false,
        code: "syscall-permanently-forbidden",
        message: 'syscall "' + name + '" is permanently forbidden',
        syscall: name,
        missingGrants: [],
      };
    }
    if (nrForArch(rec, req.arch) === null) {
      return {
        ok: false,
        code: "syscall-unknown",
        message: 'syscall "' + name + '" is not defined on target ' + req.arch,
        syscall: name,
        missingGrants: [],
      };
    }
    if (isaExcluded.has(name)) {
      return {
        ok: false,
        code: "syscall-isa-excluded",
        message: 'syscall "' + name + '" is excluded by target ISA policy',
        syscall: name,
        missingGrants: [],
      };
    }
    const rStatus = runnerStatusFor(rec, req.runner);
    if (rStatus !== "supported") {
      return {
        ok: false,
        code: "runner-capability-unavailable",
        message: 'syscall "' + name + '" is not supported by runner ' + req.runner,
        syscall: name,
        missingGrants: [],
      };
    }
    const tierGrant = grantRequiredForTier(rec.tier);
    if (tierGrant !== null && grantSet.has(tierGrant)) {
      pushUniqueGrant(requiredGrants, tierGrant);
    }
    if (!allowedByOperator.has(name)) {
      pushUnique(missingNames, name);
      if (tierGrant !== null) {
        pushUniqueGrant(missingGrants, tierGrant);
      } else {
        pushUniqueGrant(missingGrants, "core-ext");
      }
      continue;
    }
    pushUnique(provedUnique, name);
  }

  if (missingNames.length > 0) {
    return {
      ok: false,
      code: "capability-grant-required",
      message:
        "syscalls [" +
        missingNames.join(", ") +
        "] require explicit operator grant(s): " +
        missingGrants.join(", "),
      syscall: missingNames[0] ?? null,
      missingGrants,
    };
  }

  // 4. Handle explicit `--allow-syscalls` override (narrowing allowed; widening refused).
  if (req.explicitAllowSyscalls !== undefined && req.explicitAllowSyscalls !== null) {
    if (req.explicitAllowSyscalls.length === 0) {
      return {
        ok: false,
        code: "no-effective-syscalls",
        message: "explicit allowlist is empty",
        syscall: null,
        missingGrants: [],
      };
    }
    const explicitSet = new Set<string>();
    const provedSet = new Set<string>(provedUnique);
    for (let i = 0; i < req.explicitAllowSyscalls.length; i++) {
      const name = req.explicitAllowSyscalls[i]!;
      const rec = lookupSyscallCatalog(name);
      if (rec === null || nrForArch(rec, req.arch) === null) {
        return {
          ok: false,
          code: "syscall-unknown",
          message: 'unknown syscall "' + name + '" in explicit allowlist for ' + req.arch,
          syscall: name,
          missingGrants: [],
        };
      }
      if (rec.tier === "forbidden" || FORBIDDEN_SET.has(name)) {
        return {
          ok: false,
          code: "syscall-permanently-forbidden",
          message: 'syscall "' + name + '" is permanently forbidden',
          syscall: name,
          missingGrants: [],
        };
      }
      if (isaExcluded.has(name)) {
        return {
          ok: false,
          code: "syscall-isa-excluded",
          message: 'syscall "' + name + '" is excluded by target ISA policy',
          syscall: name,
          missingGrants: [],
        };
      }
      if (runnerStatusFor(rec, req.runner) !== "supported") {
        return {
          ok: false,
          code: "runner-capability-unavailable",
          message: 'syscall "' + name + '" is not supported by runner ' + req.runner,
          syscall: name,
          missingGrants: [],
        };
      }
      const isTrustedNecessity = TRUSTED_RUNNER_NECESSITIES.indexOf(name) >= 0;
      if (!allowedByOperator.has(name)) {
        const g = grantRequiredForTier(rec.tier) ?? "core-ext";
        return {
          ok: false,
          code: "capability-grant-required",
          message: 'explicit syscall "' + name + '" requires operator grant: ' + g,
          syscall: name,
          missingGrants: [g],
        };
      }
      if (!provedSet.has(name) && !isTrustedNecessity) {
        return {
          ok: false,
          code: "syscall-exceeds-verified",
          message: 'explicit syscall "' + name + '" was not proved in the verified image',
          syscall: name,
          missingGrants: [],
        };
      }
      explicitSet.add(name);
    }
    for (let i = 0; i < provedUnique.length; i++) {
      const reqName = provedUnique[i]!;
      if (!explicitSet.has(reqName)) {
        return {
          ok: false,
          code: "syscall-missing-required",
          message: 'explicit allowlist omits proved syscall "' + reqName + '"',
          syscall: reqName,
          missingGrants: [],
        };
      }
    }
    const effectiveExplicit: string[] = [];
    for (let i = 0; i < req.explicitAllowSyscalls.length; i++) {
      pushUnique(effectiveExplicit, req.explicitAllowSyscalls[i]!);
    }
    return { ok: true, effectiveSyscalls: effectiveExplicit, requiredGrants };
  }

  // 5. Pure leaf with no user syscalls keeps LEAF_DEFAULT_CEILING (never falls back to elf-static).
  if (req.command === "run-leaf" && provedUnique.length === 0) {
    return { ok: true, effectiveSyscalls: LEAF_DEFAULT_CEILING, requiredGrants };
  }
  if (provedUnique.length === 0) {
    return {
      ok: false,
      code: "no-effective-syscalls",
      message: "no proved syscalls to execute",
      syscall: null,
      missingGrants: [],
    };
  }

  const effective: string[] = [];
  for (let i = 0; i < provedUnique.length; i++) {
    pushUnique(effective, provedUnique[i]!);
  }
  for (let i = 0; i < TRUSTED_RUNNER_NECESSITIES.length; i++) {
    const nec = TRUSTED_RUNNER_NECESSITIES[i]!;
    const necRec = lookupSyscallCatalog(nec);
    if (necRec !== null && runnerStatusFor(necRec, req.runner) === "supported") {
      pushUnique(effective, nec);
    }
  }
  return { ok: true, effectiveSyscalls: effective, requiredGrants };
}
