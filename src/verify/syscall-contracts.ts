/**
 * Versioned relational Linux syscall contracts & static memory/thread policy gate
 * (`P3.2` / `A2-11`, `FB2-04`).
 *
 * Encodes explicit relational effect contracts for Linux syscalls (`read`, `write`, `mmap`,
 * `munmap`, `mprotect`, `clone`, `futex`, `seccomp`, `exit`, `exit_group`) and statically enforces:
 *   1. `mmap`: refuses `MAP_FIXED` (`0x10`) and `MAP_FIXED_NOREPLACE` (`0x100000`), refuses
 *      any `PROT_EXEC` (`0x4`) mapping, and requires flags in uint32 range `[0, 0xffffffff]`.
 *   2. `mprotect`: refuses any `PROT_EXEC` (`0x4`) transition and requires uint32 flags.
 *   3. `clone`: emits `native_threads_unmodeled` premise unless a verified concurrent model is
 *      explicitly enabled, and refuses any worker entry address not matching a verified routine
 *      entry offset (blocking jumps to data or instruction interiors).
 *   4. `read`/`write`: flags `short_io_possible` so callers cannot assume full-buffer completion.
 */

export const SYSCALL_CONTRACT_VERSION = "zerolang-syscall-contracts-v1";

export const PROT_EXEC = 0x4;
export const MAP_FIXED = 0x10;
export const MAP_FIXED_NOREPLACE = 0x100000;

export type SyscallRelationalSpec = {
  readonly name: string;
  readonly short_io_possible: boolean;
  readonly may_block: boolean;
  readonly mutates_mappings: boolean;
  readonly spawns_thread: boolean;
  readonly terminates_thread: boolean;
  readonly terminates_process: boolean;
};

function relSpec(
  name: string,
  short_io_possible: boolean,
  may_block: boolean,
  mutates_mappings: boolean = false,
  spawns_thread: boolean = false,
  terminates_thread: boolean = false,
  terminates_process: boolean = false,
): SyscallRelationalSpec {
  return {
    name,
    short_io_possible,
    may_block,
    mutates_mappings,
    spawns_thread,
    terminates_thread,
    terminates_process,
  };
}

/**
 * Relational contracts for modeled Linux syscalls.
 *
 * Rows beyond the six explicit policy-checked syscalls (`mmap`, `munmap`, `mprotect`, `clone`,
 * `futex`, `seccomp`) are admitted ONLY when paired with a proved synchronous flat-buffer or
 * scalar memory effect in `classifySyscallMemoryEffect` + `applySyscallMemoryEffect`.
 * Nested-vector (`readv`/`writev`/`*msg`), remapping (`mremap`), context-restoring
 * (`rt_sigreturn`), and retained-pointer (`set_tid_address`/`set_robust_list`/`rseq`) syscalls
 * remain unmodeled and refused fail-closed.
 */
export const SYSCALL_RELATIONAL_SPECS: Readonly<Record<string, SyscallRelationalSpec>> = {
  // Core I/O, mapping, concurrency, seccomp, and termination contracts
  read: relSpec("read", true, true),
  write: relSpec("write", true, true),
  mmap: relSpec("mmap", false, false, true),
  munmap: relSpec("munmap", false, false, true),
  mprotect: relSpec("mprotect", false, false, true),
  clone: relSpec("clone", false, false, false, true),
  futex: relSpec("futex", false, true),
  seccomp: relSpec("seccomp", false, false),
  exit: relSpec("exit", false, false, false, false, true, false),
  exit_group: relSpec("exit_group", false, false, false, false, true, true),

  // Paired pure scalar (`no_mem`) syscalls
  close: relSpec("close", false, true),
  lseek: relSpec("lseek", false, false),
  fsync: relSpec("fsync", false, true),
  fdatasync: relSpec("fdatasync", false, true),
  dup: relSpec("dup", false, false),
  dup2: relSpec("dup2", false, false),
  dup3: relSpec("dup3", false, false),
  shutdown: relSpec("shutdown", false, false),
  fchmod: relSpec("fchmod", false, true),
  ftruncate: relSpec("ftruncate", false, true),
  fadvise64: relSpec("fadvise64", false, false),
  getpid: relSpec("getpid", false, false),
  getppid: relSpec("getppid", false, false),
  getuid: relSpec("getuid", false, false),
  geteuid: relSpec("geteuid", false, false),
  getgid: relSpec("getgid", false, false),
  getegid: relSpec("getegid", false, false),
  gettid: relSpec("gettid", false, false),
  umask: relSpec("umask", false, false),
  sched_yield: relSpec("sched_yield", false, true),
  socket: relSpec("socket", false, false),
  listen: relSpec("listen", false, false),
  epoll_create: relSpec("epoll_create", false, false),
  epoll_create1: relSpec("epoll_create1", false, false),
  eventfd: relSpec("eventfd", false, false),
  eventfd2: relSpec("eventfd2", false, false),
  timerfd_create: relSpec("timerfd_create", false, false),

  // Paired flat buffer+length (`read_buf_len` / `write_buf_len`) syscalls
  pread64: relSpec("pread64", true, true),
  pwrite64: relSpec("pwrite64", true, true),
  getdents: relSpec("getdents", true, true),
  getdents64: relSpec("getdents64", true, true),
  getrandom: relSpec("getrandom", true, true),
  getcwd: relSpec("getcwd", false, false),
  bind: relSpec("bind", false, false),
  connect: relSpec("connect", false, true),
  setsockopt: relSpec("setsockopt", false, false),

  // Paired single C-string pathname (`read_cstr`) syscalls
  open: relSpec("open", false, true),
  openat: relSpec("openat", false, true),
  creat: relSpec("creat", false, true),
  access: relSpec("access", false, true),
  faccessat: relSpec("faccessat", false, true),
  faccessat2: relSpec("faccessat2", false, true),
  chdir: relSpec("chdir", false, true),
  mkdir: relSpec("mkdir", false, true),
  mkdirat: relSpec("mkdirat", false, true),
  rmdir: relSpec("rmdir", false, true),
  unlink: relSpec("unlink", false, true),
  unlinkat: relSpec("unlinkat", false, true),
  chmod: relSpec("chmod", false, true),
  fchmodat: relSpec("fchmodat", false, true),
  truncate: relSpec("truncate", false, true),

  // Paired fixed-size struct (`write_fixed` / `read_fixed`) syscalls
  fstat: relSpec("fstat", false, true),
  clock_gettime: relSpec("clock_gettime", false, false),
  clock_getres: relSpec("clock_getres", false, false),
  pipe: relSpec("pipe", false, false),
  pipe2: relSpec("pipe2", false, false),
  socketpair: relSpec("socketpair", false, false),
  uname: relSpec("uname", false, false),
  fstatfs: relSpec("fstatfs", false, true),
  timerfd_gettime: relSpec("timerfd_gettime", false, false),
  getrlimit: relSpec("getrlimit", false, false),
  setrlimit: relSpec("setrlimit", false, false),
  sysinfo: relSpec("sysinfo", false, false),
  epoll_ctl: relSpec("epoll_ctl", false, false),
  sendfile: relSpec("sendfile", true, true),

  // Paired multi-operand synchronous flat-buffer (`flat_mem`) syscalls
  stat: relSpec("stat", false, true),
  lstat: relSpec("lstat", false, true),
  newfstatat: relSpec("newfstatat", false, true),
  statx: relSpec("statx", false, true),
  statfs: relSpec("statfs", false, true),
  nanosleep: relSpec("nanosleep", false, true),
  clock_nanosleep: relSpec("clock_nanosleep", false, true),
  gettimeofday: relSpec("gettimeofday", false, false),
  timerfd_settime: relSpec("timerfd_settime", false, false),
  prlimit64: relSpec("prlimit64", false, false),
  sendto: relSpec("sendto", true, true),
  recvfrom: relSpec("recvfrom", true, true),
  readlink: relSpec("readlink", true, true),
  readlinkat: relSpec("readlinkat", true, true),
  rename: relSpec("rename", false, true),
  renameat: relSpec("renameat", false, true),
  renameat2: relSpec("renameat2", false, true),
  link: relSpec("link", false, true),
  linkat: relSpec("linkat", false, true),
  symlink: relSpec("symlink", false, true),
  symlinkat: relSpec("symlinkat", false, true),
  utimensat: relSpec("utimensat", false, true),
};

export type SyscallSiteCheck = {
  readonly site_id: string;
  readonly syscall: string;
  readonly prot_flags?: number;
  readonly map_flags?: number;
  readonly worker_entry_va?: number;
};

export type SyscallPolicyOptions = {
  readonly verified_entry_vas?: readonly number[];
  readonly allow_unmodeled_native_threads?: boolean;
};

export type SyscallContractEvaluation = {
  readonly ok: boolean;
  readonly version: typeof SYSCALL_CONTRACT_VERSION;
  readonly premises: readonly string[];
  readonly violations: readonly string[];
};

function isUint32(n: number | undefined): n is number {
  return n !== undefined && Number.isSafeInteger(n) && n >= 0 && n <= 0xffffffff;
}

export function evaluateSyscallSites(
  sites: readonly SyscallSiteCheck[],
  opts: SyscallPolicyOptions = {},
): SyscallContractEvaluation {
  const violations: string[] = [];
  const premiseSet = new Set<string>();
  const verifiedEntries = new Set<number>(opts.verified_entry_vas ?? []);

  for (let i = 0; i < sites.length; i++) {
    const s = sites[i]!;
    const spec = Object.prototype.hasOwnProperty.call(SYSCALL_RELATIONAL_SPECS, s.syscall)
      ? SYSCALL_RELATIONAL_SPECS[s.syscall]
      : undefined;
    if (spec === undefined) {
      violations.push(`${s.site_id}: unmodeled syscall '${s.syscall}'`);
      continue;
    }

    if (spec.short_io_possible) {
      premiseSet.add(`syscall_short_io:${spec.name}`);
    }

    if (spec.name === "mmap") {
      if (!isUint32(s.prot_flags)) {
        violations.push(`${s.site_id}: mmap requires static uint32 prot_flags`);
      } else if ((s.prot_flags & PROT_EXEC) !== 0) {
        violations.push(`${s.site_id}: mmap with PROT_EXEC (0x${s.prot_flags.toString(16)}) is statically refused`);
      }
      if (!isUint32(s.map_flags)) {
        violations.push(`${s.site_id}: mmap requires static uint32 map_flags`);
      } else if ((s.map_flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) !== 0) {
        violations.push(`${s.site_id}: mmap with MAP_FIXED/MAP_FIXED_NOREPLACE (0x${s.map_flags.toString(16)}) is statically refused`);
      }
    }

    if (spec.name === "mprotect") {
      if (!isUint32(s.prot_flags)) {
        violations.push(`${s.site_id}: mprotect requires static uint32 prot_flags`);
      } else if ((s.prot_flags & PROT_EXEC) !== 0) {
        violations.push(`${s.site_id}: mprotect with PROT_EXEC (0x${s.prot_flags.toString(16)}) is statically refused`);
      }
    }

    if (spec.name === "clone") {
      premiseSet.add("native_threads_unmodeled");
      if (opts.allow_unmodeled_native_threads !== true) {
        violations.push(`${s.site_id}: reachable clone carries native_threads_unmodeled (refused by strict policy)`);
      }
      if (
        s.worker_entry_va === undefined ||
        !Number.isSafeInteger(s.worker_entry_va) ||
        !verifiedEntries.has(s.worker_entry_va)
      ) {
        violations.push(`${s.site_id}: clone worker_entry_va does not match any verified routine entry VA`);
      }
    }
  }

  return {
    ok: violations.length === 0,
    version: SYSCALL_CONTRACT_VERSION,
    premises: Array.from(premiseSet).sort(),
    violations,
  };
}
