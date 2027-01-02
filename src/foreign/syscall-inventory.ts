/**
 * Conditional whole-image syscall inventory for foreign ELF64 binaries.
 *
 * Scans executable `PT_LOAD` (`PF_X`) segments byte-literally for raw syscall encodings
 * (`syscall`, `sysenter`, `int 0x80` on x86-64; `svc`, `hvc`, `smc` on AArch64), attributes
 * sites to enclosing ELF symbols when available, and recovers candidate constant syscall
 * numbers only along straight-line decoded basic blocks within an enclosing symbol.
 *
 * Whole foreign binaries are never verified here: every report sets `verified: false`,
 * `whole_image_status: "unknown"`, and `inventory_status: "conditional"`.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, DEFAULT_ARCH } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { toHex } from "../verify/bytes.ts";
import {
  isPermanentlyForbiddenSyscall,
  lookupSyscallCatalog,
  type SyscallTier,
} from "../verify/syscall-catalog.ts";
import { linuxSyscallNameForNumber } from "../verify/syscalls.ts";
import {
  parseForeignElf,
  type ElfSymbolEntry,
  type LoadSegment,
  type ParsedForeignElf,
} from "./elf-symbols.ts";
import type { ForeignElfType, ForeignTargetId } from "./subject.ts";

export const FOREIGN_SYSCALL_INVENTORY_SCHEMA = "zerolang-foreign-syscall-inventory-v1";
export const MAX_INVENTORY_SITES = 4096;
/** Per-symbol decode size cap (256 KiB, local engineering choice; fail-closed to "unknown"). */
export const MAX_SYMBOL_DECODE_BYTES = 262144;
const MAX_SYMBOL_DECODE_INSNS = 65536;
/** Whole-image read-only decode byte budget (16 MiB, local engineering choice, aligned with MAX_PLT_SCAN_BYTES). */
export const MAX_TOTAL_DECODED_BYTES = 16 * 1024 * 1024;
/** Whole-image read-only decode instruction budget (2M insns, local engineering choice, aligned with MAX_WASM_SCAN_INSNS). */
export const MAX_TOTAL_DECODED_INSNS = 2 * 1024 * 1024;
const PF_X = 1;

export type ForeignSyscallEncoding = "syscall" | "sysenter" | "int80" | "svc" | "hvc" | "smc";

export type ForeignSyscallSiteStatus = "conditional" | "unknown";

export type ForeignSyscallSite = {
  vaddr: string;
  file_offset: number;
  encoding: ForeignSyscallEncoding;
  bytes_hex: string;
  symbol: string | null;
  in_decoded_insn: boolean;
  status: ForeignSyscallSiteStatus;
  syscall_number: number | null;
  syscall_name: string | null;
  tier: SyscallTier | null;
  permanently_forbidden: boolean;
  reason: string;
};

export type ForeignPltCallSite = {
  vaddr: string;
  file_offset: number;
  caller_symbol: string | null;
  target_symbol: string;
  via: "plt" | "got";
  implied_syscalls: string[];
  permanently_forbidden: boolean;
};

export type ForeignImportedSymbolSummary = {
  symbol: string;
  via: "plt" | "got" | "plt+got";
  call_count: number;
  implied_syscalls: string[];
  permanently_forbidden: boolean;
};

export type ForeignSyscallInventoryReport = {
  schema: "zerolang-foreign-syscall-inventory-v1";
  ok: true;
  code: "inventory";
  verified: false;
  whole_image_status: "unknown";
  inventory_status: "conditional";
  elf_sha256: string;
  target: ForeignTargetId;
  elf_type: ForeignElfType;
  symtab_present: boolean;
  source_table: "symtab" | "dynsym" | "gopclntab" | "none";
  exec_bytes: number;
  reloc_count: number;
  reloc_audit_digest: string;
  site_count: number;
  false_positive_bytes_filtered: number;
  truncated: boolean;
  conditional_count: number;
  unknown_count: number;
  conditional_syscalls: string[];
  forbidden_candidates: string[];
  sites: ForeignSyscallSite[];
  plt_call_count: number;
  imported_symbols: ForeignImportedSymbolSummary[];
  plt_calls: ForeignPltCallSite[];
};

export type ForeignSyscallInventoryError = {
  ok: false;
  code: string;
  message: string;
};

export type ForeignSyscallInventoryResult =
  | ForeignSyscallInventoryReport
  | ForeignSyscallInventoryError;

type RawSiteHit = {
  vaddr: number;
  fileOffset: number;
  encoding: ForeignSyscallEncoding;
  bytesHex: string;
  svcImm: number | null;
};

const SHT_STRTAB = 3;
const SHT_RELA = 4;
const SHT_DYNSYM = 11;
const SHF_EXECINSTR = 4;
const R_X86_64_GLOB_DAT = 6;
const R_X86_64_JUMP_SLOT = 7;
const R_AARCH64_GLOB_DAT = 1025;
const R_AARCH64_JUMP_SLOT = 1026;
const MAX_PLT_SECTIONS = 4096;
/** Maximum relocation entries scanned across SHT_RELA sections (local engineering choice). */
const MAX_PLT_RELOCS = 65536;
const MAX_PLT_CALL_SITES = 4096;
const MAX_PLT_SCAN_BYTES = 16 * 1024 * 1024;

function readU16Le(bytes: Uint8Array, off: number): number {
  return (bytes[off] as number) | ((bytes[off + 1] as number) << 8);
}

function readI32Le(bytes: Uint8Array, off: number): number {
  const u = readU32Le(bytes, off);
  return u >= 0x80000000 ? u - 4294967296 : u;
}

function readU64LeSafe(bytes: Uint8Array, off: number): number | null {
  const lo = readU32Le(bytes, off);
  const hi = readU32Le(bytes, off + 4);
  if (hi > 0x1fffff) return null;
  return hi * 4294967296 + lo;
}

function readCStringBounded(bytes: Uint8Array, start: number, end: number, maxLen: number = 256): string {
  if (start < 0 || start >= end || end > bytes.length) return "";
  let out = "";
  const limit = start + maxLen < end ? start + maxLen : end;
  for (let i = start; i < limit; i++) {
    const b = bytes[i] as number;
    if (b === 0) break;
    out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : "?";
  }
  return out;
}

function stripSymbolVersion(name: string): string {
  const at = name.indexOf("@");
  return at >= 0 ? name.slice(0, at) : name;
}

/**
 * Audited glibc / musl / POSIX C-library wrapper -> canonical Linux syscall mapping
 * (precedent: Linux man 2 / man 3 syscall-wrapper contracts and GNU libc
 * `sysdeps/unix/sysv/linux/`). Every mapped syscall name belongs to `LINUX_SYSCALL_CATALOG`.
 * Dynamic dispatchers (`syscall(3)`) are intentionally omitted so they are never misattributed.
 */
export const LIBC_WRAPPER_SYSCALLS: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  // Stream & FD I/O (including _FORTIFY_SOURCE *_chk and *_unlocked variants)
  ["read", ["read"]],
  ["__read", ["read"]],
  ["__read_chk", ["read"]],
  ["fread", ["read"]],
  ["__fread_chk", ["read"]],
  ["fread_unlocked", ["read"]],
  ["__fread_unlocked_chk", ["read"]],
  ["fgets", ["read"]],
  ["__fgets_chk", ["read"]],
  ["fgets_unlocked", ["read"]],
  ["__fgets_unlocked_chk", ["read"]],
  ["fgetc", ["read"]],
  ["fgetc_unlocked", ["read"]],
  ["getc", ["read"]],
  ["getc_unlocked", ["read"]],
  ["getchar", ["read"]],
  ["getchar_unlocked", ["read"]],
  ["getline", ["read"]],
  ["getdelim", ["read"]],
  ["scanf", ["read"]],
  ["fscanf", ["read"]],
  ["vscanf", ["read"]],
  ["vfscanf", ["read"]],
  ["__isoc99_scanf", ["read"]],
  ["__isoc99_fscanf", ["read"]],
  ["__isoc23_scanf", ["read"]],
  ["__isoc23_fscanf", ["read"]],
  ["pread", ["pread64"]],
  ["pread64", ["pread64"]],
  ["__pread_chk", ["pread64"]],
  ["__pread64_chk", ["pread64"]],
  ["readv", ["readv"]],
  ["write", ["write"]],
  ["__write", ["write"]],
  ["fwrite", ["write"]],
  ["fwrite_unlocked", ["write"]],
  ["puts", ["write"]],
  ["fputs", ["write"]],
  ["fputs_unlocked", ["write"]],
  ["putchar", ["write"]],
  ["putchar_unlocked", ["write"]],
  ["fputc", ["write"]],
  ["fputc_unlocked", ["write"]],
  ["putc", ["write"]],
  ["putc_unlocked", ["write"]],
  ["printf", ["write"]],
  ["fprintf", ["write"]],
  ["vprintf", ["write"]],
  ["vfprintf", ["write"]],
  ["dprintf", ["write"]],
  ["vdprintf", ["write"]],
  ["__printf_chk", ["write"]],
  ["__fprintf_chk", ["write"]],
  ["__vprintf_chk", ["write"]],
  ["__vfprintf_chk", ["write"]],
  ["__dprintf_chk", ["write"]],
  ["__vdprintf_chk", ["write"]],
  ["fflush", ["write"]],
  ["fflush_unlocked", ["write"]],
  ["perror", ["write"]],
  ["err", ["write"]],
  ["errx", ["write"]],
  ["warn", ["write"]],
  ["warnx", ["write"]],
  ["verr", ["write"]],
  ["vwarn", ["write"]],
  ["pwrite", ["pwrite64"]],
  ["pwrite64", ["pwrite64"]],
  ["writev", ["writev"]],
  ["close", ["close"]],
  ["__close", ["close"]],
  ["fclose", ["close"]],
  ["closedir", ["close"]],
  ["lseek", ["lseek"]],
  ["lseek64", ["lseek"]],
  ["fseek", ["lseek"]],
  ["fseeko", ["lseek"]],
  ["fseeko64", ["lseek"]],
  ["ftell", ["lseek"]],
  ["ftello", ["lseek"]],
  ["ftello64", ["lseek"]],
  ["rewind", ["lseek"]],
  ["fgetpos", ["lseek"]],
  ["fsetpos", ["lseek"]],
  ["dup", ["dup"]],
  ["dup2", ["dup2"]],
  ["dup3", ["dup3"]],
  ["fcntl", ["fcntl"]],
  ["fcntl64", ["fcntl"]],
  ["__fcntl", ["fcntl"]],
  ["ioctl", ["ioctl"]],
  ["isatty", ["ioctl"]],
  ["tcgetattr", ["ioctl"]],
  ["tcsetattr", ["ioctl"]],
  ["posix_fadvise", ["fadvise64"]],
  ["posix_fadvise64", ["fadvise64"]],

  // Read-only filesystem & metadata
  ["open", ["openat"]],
  ["open64", ["openat"]],
  ["openat", ["openat"]],
  ["openat64", ["openat"]],
  ["fopen", ["openat"]],
  ["fopen64", ["openat"]],
  ["freopen", ["openat"]],
  ["freopen64", ["openat"]],
  ["__open_2", ["openat"]],
  ["__open64_2", ["openat"]],
  ["__openat_2", ["openat"]],
  ["__openat64_2", ["openat"]],
  ["opendir", ["openat"]],
  ["readdir", ["getdents64"]],
  ["readdir64", ["getdents64"]],
  ["readdir_r", ["getdents64"]],
  ["readdir64_r", ["getdents64"]],
  ["getdents64", ["getdents64"]],
  ["stat", ["newfstatat"]],
  ["stat64", ["newfstatat"]],
  ["lstat", ["newfstatat"]],
  ["lstat64", ["newfstatat"]],
  ["fstatat", ["newfstatat"]],
  ["fstatat64", ["newfstatat"]],
  ["__xstat", ["newfstatat"]],
  ["__xstat64", ["newfstatat"]],
  ["__lxstat", ["newfstatat"]],
  ["__lxstat64", ["newfstatat"]],
  ["__fxstatat", ["newfstatat"]],
  ["__fxstatat64", ["newfstatat"]],
  ["fstat", ["fstat"]],
  ["fstat64", ["fstat"]],
  ["__fxstat", ["fstat"]],
  ["__fxstat64", ["fstat"]],
  ["statx", ["statx"]],
  ["statfs", ["statfs"]],
  ["statfs64", ["statfs"]],
  ["statvfs", ["statfs"]],
  ["statvfs64", ["statfs"]],
  ["fstatfs", ["fstatfs"]],
  ["fstatfs64", ["fstatfs"]],
  ["fstatvfs", ["fstatfs"]],
  ["fstatvfs64", ["fstatfs"]],
  ["access", ["faccessat"]],
  ["eaccess", ["faccessat"]],
  ["euidaccess", ["faccessat"]],
  ["faccessat", ["faccessat"]],
  ["readlink", ["readlinkat"]],
  ["__readlink_chk", ["readlinkat"]],
  ["readlinkat", ["readlinkat"]],
  ["__readlinkat_chk", ["readlinkat"]],
  ["realpath", ["readlinkat"]],
  ["__realpath_chk", ["readlinkat"]],
  ["getcwd", ["getcwd"]],
  ["__getcwd_chk", ["getcwd"]],

  // Writable filesystem mutations
  ["creat", ["creat"]],
  ["creat64", ["creat"]],
  ["unlink", ["unlinkat"]],
  ["unlinkat", ["unlinkat"]],
  ["remove", ["unlinkat"]],
  ["rename", ["renameat2"]],
  ["renameat", ["renameat2"]],
  ["renameat2", ["renameat2"]],
  ["mkdir", ["mkdirat"]],
  ["mkdirat", ["mkdirat"]],
  ["rmdir", ["unlinkat"]],
  ["link", ["linkat"]],
  ["linkat", ["linkat"]],
  ["symlink", ["symlinkat"]],
  ["symlinkat", ["symlinkat"]],
  ["chmod", ["fchmodat"]],
  ["fchmod", ["fchmod"]],
  ["fchmodat", ["fchmodat"]],
  ["truncate", ["truncate"]],
  ["truncate64", ["truncate"]],
  ["ftruncate", ["ftruncate"]],
  ["ftruncate64", ["ftruncate"]],
  ["fsync", ["fsync"]],
  ["fdatasync", ["fdatasync"]],
  ["utime", ["utimensat"]],
  ["utimes", ["utimensat"]],
  ["lutimes", ["utimensat"]],
  ["futimes", ["utimensat"]],
  ["futimesat", ["utimensat"]],
  ["utimensat", ["utimensat"]],
  ["futimens", ["utimensat"]],
  ["chdir", ["chdir"]],
  ["umask", ["umask"]],
  ["mkstemp", ["openat"]],
  ["mkstemp64", ["openat"]],
  ["mkostemp", ["openat"]],
  ["mkostemp64", ["openat"]],
  ["tmpfile", ["openat"]],
  ["tmpfile64", ["openat"]],
  ["mkdtemp", ["mkdirat"]],

  // Memory management & dynamic loader
  ["mmap", ["mmap"]],
  ["mmap64", ["mmap"]],
  ["munmap", ["munmap"]],
  ["mprotect", ["mprotect"]],
  ["mremap", ["mremap"]],
  ["madvise", ["madvise"]],
  ["posix_madvise", ["madvise"]],
  ["brk", ["brk"]],
  ["sbrk", ["brk"]],
  ["mlock", ["mlock"]],
  ["mlock2", ["mlock"]],
  ["mincore", ["mincore"]],
  ["malloc", ["brk", "mmap"]],
  ["calloc", ["brk", "mmap"]],
  ["realloc", ["brk", "mmap"]],
  ["reallocarray", ["brk", "mmap"]],
  ["posix_memalign", ["brk", "mmap"]],
  ["aligned_alloc", ["brk", "mmap"]],
  ["valloc", ["brk", "mmap"]],
  ["memalign", ["brk", "mmap"]],
  ["free", ["munmap"]],
  ["dlopen", ["openat", "mmap", "mprotect"]],
  ["dlmopen", ["openat", "mmap", "mprotect"]],

  // Time, entropy, process metadata, limits, signals, threads
  ["clock_gettime", ["clock_gettime"]],
  ["time", ["clock_gettime"]],
  ["timespec_get", ["clock_gettime"]],
  ["clock_getres", ["clock_getres"]],
  ["clock_nanosleep", ["clock_nanosleep"]],
  ["nanosleep", ["clock_nanosleep", "nanosleep"]],
  ["sleep", ["clock_nanosleep", "nanosleep"]],
  ["usleep", ["clock_nanosleep", "nanosleep"]],
  ["gettimeofday", ["gettimeofday"]],
  ["getrandom", ["getrandom"]],
  ["getentropy", ["getrandom"]],
  ["arc4random", ["getrandom"]],
  ["arc4random_buf", ["getrandom"]],
  ["arc4random_uniform", ["getrandom"]],
  ["getpid", ["getpid"]],
  ["getppid", ["getppid"]],
  ["gettid", ["gettid"]],
  ["getuid", ["getuid"]],
  ["geteuid", ["geteuid"]],
  ["getgid", ["getgid"]],
  ["getegid", ["getegid"]],
  ["uname", ["uname"]],
  ["sysinfo", ["sysinfo"]],
  ["getrlimit", ["prlimit64"]],
  ["getrlimit64", ["prlimit64"]],
  ["setrlimit", ["prlimit64"]],
  ["setrlimit64", ["prlimit64"]],
  ["prlimit", ["prlimit64"]],
  ["prlimit64", ["prlimit64"]],
  ["prctl", ["prctl"]],
  ["seccomp", ["seccomp"]],
  ["sched_yield", ["sched_yield"]],
  ["pthread_yield", ["sched_yield"]],
  ["sched_getaffinity", ["sched_getaffinity"]],
  ["pthread_getaffinity_np", ["sched_getaffinity"]],
  ["sigaction", ["rt_sigaction"]],
  ["signal", ["rt_sigaction"]],
  ["bsd_signal", ["rt_sigaction"]],
  ["sysv_signal", ["rt_sigaction"]],
  ["sigprocmask", ["rt_sigprocmask"]],
  ["pthread_sigmask", ["rt_sigprocmask"]],
  ["sigaltstack", ["sigaltstack"]],
  ["raise", ["tgkill"]],
  ["tgkill", ["tgkill"]],
  ["pthread_kill", ["tgkill"]],
  ["pthread_create", ["clone"]],
  ["pthread_exit", ["exit"]],
  ["pthread_join", ["futex"]],
  ["pthread_mutex_lock", ["futex"]],
  ["pthread_mutex_unlock", ["futex"]],
  ["pthread_cond_wait", ["futex"]],
  ["pthread_cond_timedwait", ["futex"]],
  ["pthread_cond_signal", ["futex"]],
  ["pthread_cond_broadcast", ["futex"]],
  ["pthread_rwlock_rdlock", ["futex"]],
  ["pthread_rwlock_wrlock", ["futex"]],
  ["pthread_rwlock_unlock", ["futex"]],
  ["sem_wait", ["futex"]],
  ["sem_post", ["futex"]],
  ["sem_timedwait", ["futex"]],
  ["exit", ["exit_group"]],
  ["_exit", ["exit_group"]],
  ["_Exit", ["exit_group"]],
  ["abort", ["rt_sigprocmask", "tgkill"]],

  // IPC & event multiplexing
  ["pipe", ["pipe", "pipe2"]],
  ["pipe2", ["pipe2"]],
  ["poll", ["poll", "ppoll"]],
  ["__poll_chk", ["poll", "ppoll"]],
  ["ppoll", ["ppoll"]],
  ["__ppoll_chk", ["ppoll"]],
  ["select", ["select", "pselect6"]],
  ["pselect", ["pselect6"]],
  ["epoll_create", ["epoll_create", "epoll_create1"]],
  ["epoll_create1", ["epoll_create1"]],
  ["epoll_ctl", ["epoll_ctl"]],
  ["epoll_wait", ["epoll_wait", "epoll_pwait"]],
  ["epoll_pwait", ["epoll_pwait"]],
  ["epoll_pwait2", ["epoll_pwait2"]],
  ["eventfd", ["eventfd", "eventfd2"]],
  ["timerfd_create", ["timerfd_create"]],
  ["timerfd_settime", ["timerfd_settime"]],
  ["timerfd_gettime", ["timerfd_gettime"]],
  ["signalfd", ["signalfd", "signalfd4"]],
  ["sendfile", ["sendfile"]],
  ["sendfile64", ["sendfile"]],
  ["splice", ["splice"]],
  ["copy_file_range", ["copy_file_range"]],
  ["socketpair", ["socketpair"]],

  // Networking
  ["socket", ["socket"]],
  ["connect", ["connect"]],
  ["bind", ["bind"]],
  ["listen", ["listen"]],
  ["accept", ["accept4"]],
  ["accept4", ["accept4"]],
  ["send", ["sendto"]],
  ["sendto", ["sendto"]],
  ["recv", ["recvfrom"]],
  ["__recv_chk", ["recvfrom"]],
  ["recvfrom", ["recvfrom"]],
  ["__recvfrom_chk", ["recvfrom"]],
  ["sendmsg", ["sendmsg"]],
  ["recvmsg", ["recvmsg"]],
  ["sendmmsg", ["sendmmsg"]],
  ["recvmmsg", ["recvmmsg"]],
  ["shutdown", ["shutdown"]],
  ["getsockname", ["getsockname"]],
  ["getpeername", ["getpeername"]],
  ["setsockopt", ["setsockopt"]],
  ["getsockopt", ["getsockopt"]],
  ["getaddrinfo", ["socket", "connect", "sendto", "recvfrom", "openat"]],
  ["getnameinfo", ["socket", "connect", "sendto", "recvfrom", "openat"]],
  ["gethostbyname", ["socket", "connect", "sendto", "recvfrom", "openat"]],
  ["gethostbyaddr", ["socket", "connect", "sendto", "recvfrom", "openat"]],

  // Permanently forbidden syscall wrappers (process creation, tracing, namespaces, mounts, kernel surface)
  ["execve", ["execve"]],
  ["execvp", ["execve"]],
  ["execv", ["execve"]],
  ["execl", ["execve"]],
  ["execlp", ["execve"]],
  ["execle", ["execve"]],
  ["execvpe", ["execve"]],
  ["execveat", ["execveat"]],
  ["fexecve", ["execveat"]],
  ["system", ["execve", "clone"]],
  ["popen", ["execve", "clone"]],
  ["posix_spawn", ["execve", "clone"]],
  ["posix_spawnp", ["execve", "clone"]],
  ["fork", ["fork", "clone"]],
  ["vfork", ["vfork", "clone"]],
  ["clone", ["clone"]],
  ["clone3", ["clone3"]],
  ["wait", ["wait4"]],
  ["waitpid", ["wait4"]],
  ["wait3", ["wait4"]],
  ["wait4", ["wait4"]],
  ["waitid", ["waitid"]],
  ["kill", ["kill"]],
  ["killpg", ["kill"]],
  ["tkill", ["tkill"]],
  ["ptrace", ["ptrace"]],
  ["process_vm_readv", ["process_vm_readv"]],
  ["process_vm_writev", ["process_vm_writev"]],
  ["pidfd_open", ["pidfd_open"]],
  ["pidfd_getfd", ["pidfd_getfd"]],
  ["unshare", ["unshare"]],
  ["setns", ["setns"]],
  ["mount", ["mount"]],
  ["umount", ["umount2"]],
  ["umount2", ["umount2"]],
  ["pivot_root", ["pivot_root"]],
  ["chroot", ["chroot"]],
  ["mknod", ["mknod"]],
  ["__xmknod", ["mknod"]],
  ["mknodat", ["mknodat"]],
  ["__xmknodat", ["mknodat"]],
  ["open_by_handle_at", ["open_by_handle_at"]],
  ["name_to_handle_at", ["name_to_handle_at"]],
  ["personality", ["personality"]],
  ["klogctl", ["syslog"]],
  ["reboot", ["reboot"]],
  ["acct", ["acct"]],
  ["swapon", ["swapon"]],
  ["swapoff", ["swapoff"]],
  ["ioperm", ["ioperm"]],
  ["iopl", ["iopl"]],
  ["modify_ldt", ["modify_ldt"]],
  ["init_module", ["init_module"]],
  ["finit_module", ["finit_module"]],
  ["delete_module", ["delete_module"]],
  ["kexec_load", ["kexec_load"]],
  ["keyctl", ["keyctl"]],
  ["add_key", ["add_key"]],
  ["request_key", ["request_key"]],
  ["open_tree", ["open_tree"]],
  ["move_mount", ["move_mount"]],
  ["fsopen", ["fsopen"]],
  ["mount_setattr", ["mount_setattr"]],
]);

function impliedSyscallsForImport(rawSym: string): string[] {
  const base = stripSymbolVersion(rawSym);
  const direct = LIBC_WRAPPER_SYSCALLS.get(base);
  if (direct !== undefined) return direct.slice();
  return [];
}

function scanPltAndGotCalls(
  elfBytes: Uint8Array,
  elf: ParsedForeignElf,
  matchFilter: string | null,
): {
  pltCalls: ForeignPltCallSite[];
  importedSymbols: ForeignImportedSymbolSummary[];
  conditionalNames: string[];
  forbiddenNames: string[];
  truncated: boolean;
} {
  const empty = { pltCalls: [], importedSymbols: [], conditionalNames: [], forbiddenNames: [], truncated: false };
  if (elfBytes.length < 64) return empty;
  const shoff = readU64LeSafe(elfBytes, 40);
  const shentsize = readU16Le(elfBytes, 58);
  const shnum = readU16Le(elfBytes, 60);
  const shstrndx = readU16Le(elfBytes, 62);
  if (shnum > MAX_PLT_SECTIONS) {
    return { pltCalls: [], importedSymbols: [], conditionalNames: [], forbiddenNames: [], truncated: true };
  }
  if (
    shoff === null ||
    shoff === 0 ||
    shentsize !== 64 ||
    shnum === 0 ||
    shoff > elfBytes.length ||
    shnum * 64 > elfBytes.length - shoff
  ) {
    return empty;
  }

  type Sec = {
    nameOff: number;
    name: string;
    type: number;
    flags: number;
    addr: number;
    offset: number;
    size: number;
    link: number;
    entsize: number;
  };
  const secs: Sec[] = [];
  for (let i = 0; i < shnum; i++) {
    const at = shoff + i * 64;
    const nameOff = readU32Le(elfBytes, at);
    const type = readU32Le(elfBytes, at + 4);
    const flags = readU64LeSafe(elfBytes, at + 8) ?? 0;
    const addr = readU64LeSafe(elfBytes, at + 16) ?? 0;
    const offset = readU64LeSafe(elfBytes, at + 24) ?? 0;
    const size = readU64LeSafe(elfBytes, at + 32) ?? 0;
    const link = readU32Le(elfBytes, at + 40);
    const entsize = readU64LeSafe(elfBytes, at + 56) ?? 0;
    secs.push({ nameOff, name: "", type, flags, addr, offset, size, link, entsize });
  }
  if (shstrndx < secs.length) {
    const shstr = secs[shstrndx]!;
    if (shstr.offset <= elfBytes.length && shstr.size <= elfBytes.length - shstr.offset) {
      for (let i = 0; i < secs.length; i++) {
        if (secs[i]!.nameOff < shstr.size) {
          secs[i]!.name = readCStringBounded(elfBytes, shstr.offset + secs[i]!.nameOff, shstr.offset + shstr.size, 64);
        }
      }
    }
  }

  // 1. Build GOT slot VA -> imported symbol name map from SHT_RELA (.rela.plt / .rela.dyn).
  const gotVaToSym = new Map<number, string>();
  let totalRelocs = 0;
  let pltTruncated = false;
  for (let i = 0; i < secs.length && totalRelocs < MAX_PLT_RELOCS; i++) {
    const s = secs[i]!;
    if (s.type !== SHT_RELA || s.entsize < 24 || s.offset > elfBytes.length || s.size > elfBytes.length - s.offset) continue;
    if (s.link >= secs.length) continue;
    const symSec = secs[s.link]!;
    if (symSec.type !== SHT_DYNSYM || symSec.entsize < 24 || symSec.offset > elfBytes.length || symSec.size > elfBytes.length - symSec.offset) continue;
    if (symSec.link >= secs.length) continue;
    const strSec = secs[symSec.link]!;
    if (strSec.type !== SHT_STRTAB || strSec.offset > elfBytes.length || strSec.size > elfBytes.length - strSec.offset) continue;
    const symCount = Math.floor(symSec.size / symSec.entsize);
    const count = Math.floor(s.size / s.entsize);
    for (let r = 0; r < count; r++) {
      if (totalRelocs >= MAX_PLT_RELOCS) {
        pltTruncated = true;
        break;
      }
      totalRelocs += 1;
      const at = s.offset + r * s.entsize;
      if (at + 24 > elfBytes.length) break;
      const rOffset = readU64LeSafe(elfBytes, at);
      const rInfoLo = readU32Le(elfBytes, at + 8);
      const rInfoHi = readU32Le(elfBytes, at + 12);
      if (rOffset === null) continue;
      const rType = rInfoLo;
      const symIdx = rInfoHi;
      const isPltOrGot =
        elf.target === "linux-x86_64"
          ? rType === R_X86_64_JUMP_SLOT || rType === R_X86_64_GLOB_DAT
          : rType === R_AARCH64_JUMP_SLOT || rType === R_AARCH64_GLOB_DAT;
      if (!isPltOrGot || symIdx === 0 || symIdx >= symCount) continue;
      const symAt = symSec.offset + symIdx * symSec.entsize;
      if (symAt + 24 > elfBytes.length) continue;
      const stName = readU32Le(elfBytes, symAt);
      if (stName >= strSec.size) continue;
      const symName = readCStringBounded(elfBytes, strSec.offset + stName, strSec.offset + strSec.size, 256);
      if (symName.length > 0) {
        gotVaToSym.set(rOffset, symName);
      }
    }
  }
  if (gotVaToSym.size === 0) {
    return { pltCalls: [], importedSymbols: [], conditionalNames: [], forbiddenNames: [], truncated: pltTruncated };
  }

  // 2. Build PLT stub VA -> imported symbol name map from .plt / .plt.sec / .plt.got.
  // Deduplicate overlapping/aliased PLT sections by file-offset range and enforce MAX_PLT_SCAN_BYTES.
  const pltVaToSym = new Map<number, string>();
  const pltRanges: { start: number; end: number }[] = [];
  const rawPltSpans: { addr: number; offset: number; size: number }[] = [];
  for (let i = 0; i < secs.length; i++) {
    const s = secs[i]!;
    if ((s.flags & SHF_EXECINSTR) === 0 || s.size === 0 || s.offset > elfBytes.length || s.size > elfBytes.length - s.offset) continue;
    if (s.name !== ".plt" && s.name !== ".plt.sec" && s.name !== ".plt.got") continue;
    if (s.addr <= Number.MAX_SAFE_INTEGER - s.size) {
      pltRanges.push({ start: s.addr, end: s.addr + s.size });
    }
    rawPltSpans.push({ addr: s.addr, offset: s.offset, size: s.size });
  }
  rawPltSpans.sort((a, b) => (a.offset !== b.offset ? a.offset - b.offset : b.size - a.size));
  let totalPltScannedBytes = 0;
  let maxPltFileEnd = 0;
  for (let i = 0; i < rawPltSpans.length; i++) {
    const sp = rawPltSpans[i]!;
    const fileStart = sp.offset;
    const fileEnd = sp.offset + sp.size;
    if (fileEnd <= maxPltFileEnd) {
      // Completely covered by an earlier aliased/overlapping PLT section — skip to prevent scan multiplication.
      continue;
    }
    const skip = fileStart < maxPltFileEnd ? maxPltFileEnd - fileStart : 0;
    const scanOffset = fileStart + skip;
    const scanAddr = sp.addr + skip;
    let scanSize = fileEnd - scanOffset;
    if (totalPltScannedBytes + scanSize > MAX_PLT_SCAN_BYTES) {
      scanSize = MAX_PLT_SCAN_BYTES - totalPltScannedBytes;
      pltTruncated = true;
    }
    if (scanSize <= 0) {
      pltTruncated = true;
      break;
    }
    totalPltScannedBytes += scanSize;
    maxPltFileEnd = scanOffset + scanSize;
    const s = { addr: scanAddr, offset: scanOffset, size: scanSize };
    if (elf.target === "linux-x86_64") {
      for (let off = 0; off + 6 <= s.size; off++) {
        if ((elfBytes[s.offset + off] as number) === 0xff && (elfBytes[s.offset + off + 1] as number) === 0x25) {
          const disp = readI32Le(elfBytes, s.offset + off + 2);
          const gotVa = s.addr + off + 6 + disp;
          const target = gotVaToSym.get(gotVa);
          if (target !== undefined) {
            const jmpVa = s.addr + off;
            pltVaToSym.set(jmpVa, target);
            // BND prefix `f2 ff 25`
            if (off >= 1 && (elfBytes[s.offset + off - 1] as number) === 0xf2) {
              pltVaToSym.set(jmpVa - 1, target);
            }
            // Preceding `endbr64` (`f3 0f 1e fa`) at stub entry (possibly followed by 1-byte `f2` BND prefix)
            if (
              off >= 4 &&
              (elfBytes[s.offset + off - 4] as number) === 0xf3 &&
              (elfBytes[s.offset + off - 3] as number) === 0x0f &&
              (elfBytes[s.offset + off - 2] as number) === 0x1e &&
              (elfBytes[s.offset + off - 1] as number) === 0xfa
            ) {
              pltVaToSym.set(jmpVa - 4, target);
            } else if (
              off >= 5 &&
              (elfBytes[s.offset + off - 5] as number) === 0xf3 &&
              (elfBytes[s.offset + off - 4] as number) === 0x0f &&
              (elfBytes[s.offset + off - 3] as number) === 0x1e &&
              (elfBytes[s.offset + off - 2] as number) === 0xfa &&
              (elfBytes[s.offset + off - 1] as number) === 0xf2
            ) {
              pltVaToSym.set(jmpVa - 5, target);
            }
          }
        }
      }
    } else if (elf.target === "linux-aarch64") {
      for (let off = 0; off + 8 <= s.size; off += 4) {
        const w0 = readU32Le(elfBytes, s.offset + off);
        const w1 = readU32Le(elfBytes, s.offset + off + 4);
        // adrp x16, page: (w0 & 0x9f00001f) === 0x90000010
        if (((w0 & 0x9f00001f) >>> 0) === 0x90000010 && ((w1 & 0xffc003ff) >>> 0) === 0xf9400211) {
          const immlo = (w0 >>> 29) & 3;
          const immhi = (w0 >>> 5) & 0x7ffff;
          let imm21 = ((immhi << 2) | immlo) >>> 0;
          if ((imm21 & 0x100000) !== 0) imm21 -= 0x200000;
          const pc = s.addr + off;
          const page = Math.floor(pc / 4096) * 4096 + imm21 * 4096;
          const ldrOff = (((w1 >>> 10) & 0xfff) >>> 0) * 8;
          const gotVa = page + ldrOff;
          const target = gotVaToSym.get(gotVa);
          if (target !== undefined) {
            pltVaToSym.set(pc, target);
            if (off >= 4 && readU32Le(elfBytes, s.offset + off - 4) === 0xd503245f) {
              pltVaToSym.set(pc - 4, target);
            }
          }
        }
      }
    }
  }

  // Merge PLT VA ranges into sorted disjoint intervals for O(log N) lookup (prevents O(sections * bytes) DoS).
  pltRanges.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  const mergedPltRanges: { start: number; end: number }[] = [];
  for (let i = 0; i < pltRanges.length; i++) {
    const r = pltRanges[i]!;
    const prev = mergedPltRanges.length > 0 ? mergedPltRanges[mergedPltRanges.length - 1]! : null;
    if (prev !== null && r.start <= prev.end) {
      if (r.end > prev.end) prev.end = r.end;
    } else {
      mergedPltRanges.push({ start: r.start, end: r.end });
    }
  }
  const inPltSection = (va: number): boolean => {
    let lo = 0;
    let hi = mergedPltRanges.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const r = mergedPltRanges[mid]!;
      if (va < r.start) {
        hi = mid - 1;
      } else if (va >= r.end) {
        lo = mid + 1;
      } else {
        return true;
      }
    }
    return false;
  };

  // 3. Scan executable PT_LOAD segments (outside .plt*) for calls/jumps to pltVaToSym or gotVaToSym.
  const pltCalls: ForeignPltCallSite[] = [];
  const symStats = new Map<string, { viaPlt: boolean; viaGot: boolean; count: number; implied: string[]; forbidden: boolean }>();
  const condSet = new Set<string>();
  const forbSet = new Set<string>();
  let hitCallCap = false;
  let evaluatedCalls = 0;
  const MAX_PLT_EVALUATED_CALLS = 16384;
  const lookupBudget = { remaining: 250000 };
  const callerIndex = buildSymbolIntervalIndex(elf.symbols);

  const recordCall = (va: number, fileOff: number, targetSym: string, via: "plt" | "got"): void => {
    if (evaluatedCalls >= MAX_PLT_EVALUATED_CALLS || lookupBudget.remaining <= 0) {
      hitCallCap = true;
      pltTruncated = true;
      return;
    }
    evaluatedCalls += 1;
    const caller = findEnclosingSymbolIndexed(callerIndex, va, lookupBudget);
    if (lookupBudget.remaining <= 0) {
      hitCallCap = true;
      pltTruncated = true;
    }
    if (matchFilter !== null && matchFilter.length > 0) {
      const callerMatch = caller !== null && caller.name.indexOf(matchFilter) >= 0;
      const targetMatch = targetSym.indexOf(matchFilter) >= 0;
      if (!callerMatch && !targetMatch) return;
    }
    if (pltCalls.length >= MAX_PLT_CALL_SITES) {
      hitCallCap = true;
      pltTruncated = true;
      return;
    }
    const implied = impliedSyscallsForImport(targetSym);
    let forbidden = false;
    for (let k = 0; k < implied.length; k++) {
      const sc = implied[k]!;
      condSet.add(sc);
      if (isPermanentlyForbiddenSyscall(sc)) {
        forbidden = true;
        forbSet.add(sc);
      }
    }
    pltCalls.push({
      vaddr: "0x" + va.toString(16),
      file_offset: fileOff,
      caller_symbol: caller !== null ? caller.name : null,
      target_symbol: targetSym,
      via,
      implied_syscalls: implied,
      permanently_forbidden: forbidden,
    });
    const prev = symStats.get(targetSym);
    if (prev === undefined) {
      symStats.set(targetSym, {
        viaPlt: via === "plt",
        viaGot: via === "got",
        count: 1,
        implied,
        forbidden,
      });
    } else {
      prev.count += 1;
      if (via === "plt") prev.viaPlt = true;
      if (via === "got") prev.viaGot = true;
    }
  };

  // 3. Scan executable PT_LOAD segments (outside .plt*), deduplicated by file range and capped by MAX_PLT_SCAN_BYTES.
  const execSegSpans: { vaddr: number; fileOffset: number; fileSize: number }[] = [];
  for (let s = 0; s < elf.loadSegments.length; s++) {
    const seg = elf.loadSegments[s]!;
    if ((seg.flags & PF_X) === 0) continue;
    if (seg.fileOffset < 0 || seg.fileSize <= 0 || seg.fileOffset > elfBytes.length || seg.fileSize > elfBytes.length - seg.fileOffset) continue;
    execSegSpans.push({ vaddr: seg.vaddr, fileOffset: seg.fileOffset, fileSize: seg.fileSize });
  }
  execSegSpans.sort((a, b) => (a.fileOffset !== b.fileOffset ? a.fileOffset - b.fileOffset : b.fileSize - a.fileSize));
  let maxSegFileEnd = 0;
  for (let s = 0; s < execSegSpans.length && !hitCallCap; s++) {
    const seg = execSegSpans[s]!;
    const segEnd = seg.fileOffset + seg.fileSize;
    if (segEnd <= maxSegFileEnd) continue;
    const skip = seg.fileOffset < maxSegFileEnd ? maxSegFileEnd - seg.fileOffset : 0;
    const start = seg.fileOffset + skip;
    const baseVa = seg.vaddr + skip;
    let len = segEnd - start;
    if (totalPltScannedBytes + len > MAX_PLT_SCAN_BYTES) {
      len = MAX_PLT_SCAN_BYTES - totalPltScannedBytes;
      pltTruncated = true;
    }
    if (len <= 0) {
      pltTruncated = true;
      break;
    }
    totalPltScannedBytes += len;
    maxSegFileEnd = start + len;

    if (elf.target === "linux-x86_64") {
      for (let i = 0; i < len && !hitCallCap; i++) {
        const va = baseVa + i;
        if (inPltSection(va)) continue;
        const b0 = elfBytes[start + i] as number;
        if ((b0 === 0xe8 || b0 === 0xe9) && i + 5 <= len) {
          const rel = readI32Le(elfBytes, start + i + 1);
          const targetVa = va + 5 + rel;
          const targetSym = pltVaToSym.get(targetVa);
          if (targetSym !== undefined) {
            recordCall(va, start + i, targetSym, "plt");
          }
        } else if (b0 === 0xff && i + 6 <= len) {
          const b1 = elfBytes[start + i + 1] as number;
          if (b1 === 0x15 || b1 === 0x25) {
            const disp = readI32Le(elfBytes, start + i + 2);
            const gotVa = va + 6 + disp;
            const targetSym = gotVaToSym.get(gotVa);
            if (targetSym !== undefined) {
              recordCall(va, start + i, targetSym, "got");
            }
          }
        }
      }
    } else if (elf.target === "linux-aarch64") {
      for (let i = 0; i + 4 <= len && !hitCallCap; i += 4) {
        const va = baseVa + i;
        if (inPltSection(va)) continue;
        const w = readU32Le(elfBytes, start + i);
        const top6 = (w >>> 26) & 0x3f;
        if (top6 === 0x25 || top6 === 0x05) {
          let imm26 = (w & 0x03ffffff) >>> 0;
          if ((imm26 & 0x02000000) !== 0) imm26 -= 0x04000000;
          const targetVa = va + imm26 * 4;
          const targetSym = pltVaToSym.get(targetVa);
          if (targetSym !== undefined) {
            recordCall(va, start + i, targetSym, "plt");
          }
        }
      }
    }
  }

  const importedSymbols: ForeignImportedSymbolSummary[] = [];
  symStats.forEach((st, symbol) => {
    importedSymbols.push({
      symbol,
      via: st.viaPlt && st.viaGot ? "plt+got" : st.viaPlt ? "plt" : "got",
      call_count: st.count,
      implied_syscalls: st.implied,
      permanently_forbidden: st.forbidden,
    });
  });
  importedSymbols.sort((a, b) => (a.symbol < b.symbol ? -1 : a.symbol > b.symbol ? 1 : 0));

  return {
    pltCalls,
    importedSymbols,
    conditionalNames: Array.from(condSet),
    forbiddenNames: Array.from(forbSet),
    truncated: pltTruncated,
  };
}

function readU32Le(bytes: Uint8Array, off: number): number {
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

type RawFileHit = {
  fileOffset: number;
  encoding: ForeignSyscallEncoding;
  bytesHex: string;
  svcImm: number | null;
};

const MAX_ALIAS_EVALS = 131072;

function scanExecutableSegments(
  elfBytes: Uint8Array,
  elf: ParsedForeignElf,
  execIndex: SymbolIntervalIndex,
  matchSubstr: string | null = null,
): { hits: RawSiteHit[]; truncated: boolean } {
  const hits: RawSiteHit[] = [];
  let truncated = false;

  const execSegs: LoadSegment[] = [];
  for (let i = 0; i < elf.loadSegments.length; i++) {
    const seg = elf.loadSegments[i]!;
    if ((seg.flags & PF_X) !== 0 && seg.fileOffset >= 0 && seg.fileSize > 0 && seg.fileOffset < elfBytes.length) {
      execSegs.push(seg);
    }
  }
  // Sort by file range so the raw byte scan visits every file byte at most once (O(file_size),
  // never repeating 1,024x across aliased PT_LOAD segments).
  execSegs.sort((a, b) =>
    a.fileOffset !== b.fileOffset
      ? a.fileOffset - b.fileOffset
      : b.fileSize !== a.fileSize
        ? b.fileSize - a.fileSize
        : a.vaddr - b.vaddr,
  );

  // Prefix max file end for O(log S + K) lookup of executable segments covering a raw file offset.
  const segPrefixMaxEnd: number[] = new Array<number>(execSegs.length);
  let runMaxEnd = 0;
  for (let i = 0; i < execSegs.length; i++) {
    const seg = execSegs[i]!;
    const end = Math.min(seg.fileOffset + seg.fileSize, elfBytes.length);
    if (end > runMaxEnd) runMaxEnd = end;
    segPrefixMaxEnd[i] = runMaxEnd;
  }

  // Pass 1: O(file_size) raw byte scan over deduplicated file ranges.
  const rawHits: RawFileHit[] = [];
  let maxScannedX64Off = -1;
  const maxWordEndByPhase: number[] = [0, 0, 0, 0];
  for (let s = 0; s < execSegs.length; s++) {
    const seg = execSegs[s]!;
    const segStart = seg.fileOffset;
    const segEnd = Math.min(seg.fileOffset + seg.fileSize, elfBytes.length);

    if (elf.target === "linux-x86_64") {
      const scanStart = segStart <= maxScannedX64Off ? maxScannedX64Off + 1 : segStart;
      if (scanStart + 1 >= segEnd) continue;
      let lastScanned = maxScannedX64Off;
      for (let off = scanStart; off + 1 < segEnd; off++) {
        lastScanned = off;
        const b0 = elfBytes[off] as number;
        const b1 = elfBytes[off + 1] as number;
        let encoding: ForeignSyscallEncoding | null = null;
        if (b0 === 0x0f && b1 === 0x05) {
          encoding = "syscall";
        } else if (b0 === 0x0f && b1 === 0x34) {
          encoding = "sysenter";
        } else if (b0 === 0xcd && b1 === 0x80) {
          encoding = "int80";
        }
        if (encoding === null) continue;
        if (rawHits.length >= MAX_INVENTORY_SITES) {
          truncated = true;
          break;
        }
        rawHits.push({
          fileOffset: off,
          encoding,
          bytesHex: toHex([b0, b1]),
          svcImm: null,
        });
      }
      if (lastScanned > maxScannedX64Off) {
        maxScannedX64Off = lastScanned;
      }
      if (truncated) break;
    } else {
      const alignRem = (seg.vaddr % 4 + 4) % 4;
      const firstAligned = alignRem === 0 ? segStart : segStart + (4 - alignRem);
      const phase = firstAligned & 3;
      const prevEnd = maxWordEndByPhase[phase] as number;
      const startOff = firstAligned < prevEnd ? prevEnd : firstAligned;
      if (startOff + 3 >= segEnd) continue;
      let lastEnd = prevEnd;
      for (let off = startOff; off + 3 < segEnd; off += 4) {
        lastEnd = off + 4;
        const word = readU32Le(elfBytes, off);
        const masked = (word & 0xffe0001f) >>> 0;
        let encoding: ForeignSyscallEncoding | null = null;
        if (masked === 0xd4000001) {
          encoding = "svc";
        } else if (masked === 0xd4000002) {
          encoding = "hvc";
        } else if (masked === 0xd4000003) {
          encoding = "smc";
        }
        if (encoding === null) continue;
        if (rawHits.length >= MAX_INVENTORY_SITES) {
          truncated = true;
          break;
        }
        const imm16 = (word >>> 5) & 0xffff;
        rawHits.push({
          fileOffset: off,
          encoding,
          bytesHex: toHex([
            elfBytes[off] as number,
            elfBytes[off + 1] as number,
            elfBytes[off + 2] as number,
            elfBytes[off + 3] as number,
          ]),
          svcImm: imm16,
        });
      }
      if (lastEnd > prevEnd) {
        maxWordEndByPhase[phase] = lastEnd;
      }
      if (truncated) break;
    }
  }

  // Pass 2: Map each raw file-offset hit across all covering executable PT_LOAD aliases,
  // deduplicating ONLY aliases that share the exact same symbol decode view `(symFileOff, symSize, localOff)`
  // (or all unattributed aliases). Distinct virtual aliases with different decode starts are preserved so
  // one alias's false-positive filter can never hide another alias's real syscall instruction.
  const hitLen = elf.target === "linux-x86_64" ? 2 : 4;
  let aliasEvals = 0;
  for (let h = 0; h < rawHits.length; h++) {
    const raw = rawHits[h]!;
    const hitEnd = raw.fileOffset + hitLen;

    // Binary search rightmost segment with seg.fileOffset <= raw.fileOffset.
    let lo = 0;
    let hi = execSegs.length - 1;
    let rightIdx = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      if (execSegs[mid]!.fileOffset <= raw.fileOffset) {
        rightIdx = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }

    const seenViews = new Set<string>();
    for (let s = rightIdx; s >= 0; s--) {
      if ((segPrefixMaxEnd[s] as number) < hitEnd) break;
      const seg = execSegs[s]!;
      const segEnd = Math.min(seg.fileOffset + seg.fileSize, elfBytes.length);
      if (segEnd < hitEnd) continue;
      const aliasVa = seg.vaddr + (raw.fileOffset - seg.fileOffset);
      if (elf.target !== "linux-x86_64" && ((aliasVa % 4) + 4) % 4 !== 0) continue;

      if (aliasEvals >= MAX_ALIAS_EVALS) {
        truncated = true;
        break;
      }
      aliasEvals += 1;

      const enclosing = findEnclosingSymbolIndexed(execIndex, aliasVa);
      const nameTag =
        matchSubstr !== null && matchSubstr.length > 0 && enclosing !== null ? ":" + enclosing.name : "";
      const viewKey =
        enclosing === null || enclosing.fileOffset === null
          ? "nosym"
          : String(enclosing.fileOffset) + ":" + String(enclosing.size) + ":" + String(aliasVa - enclosing.vaddr) + nameTag;
      if (seenViews.has(viewKey)) continue;
      seenViews.add(viewKey);

      if (hits.length >= MAX_INVENTORY_SITES) {
        truncated = true;
        break;
      }
      hits.push({
        vaddr: aliasVa,
        fileOffset: raw.fileOffset,
        encoding: raw.encoding,
        bytesHex: raw.bytesHex,
        svcImm: raw.svcImm,
      });
    }
    if (truncated && (hits.length >= MAX_INVENTORY_SITES || aliasEvals >= MAX_ALIAS_EVALS)) {
      break;
    }
  }

  hits.sort((a, b) => (a.vaddr !== b.vaddr ? a.vaddr - b.vaddr : a.fileOffset - b.fileOffset));
  return { hits, truncated };
}

type SymbolIntervalIndex = {
  syms: ElfSymbolEntry[];
  prefixMaxEnd: number[];
};

function buildSymbolIntervalIndex(syms: readonly ElfSymbolEntry[]): SymbolIntervalIndex {
  const sorted: ElfSymbolEntry[] = [];
  for (let i = 0; i < syms.length; i++) {
    const s = syms[i]!;
    if (s.size > 0) sorted.push(s);
  }
  sorted.sort((a, b) => (a.vaddr !== b.vaddr ? a.vaddr - b.vaddr : a.size - b.size));
  const prefixMaxEnd: number[] = [];
  let maxEnd = 0;
  for (let i = 0; i < sorted.length; i++) {
    const s = sorted[i]!;
    const end = s.vaddr + s.size;
    if (end > maxEnd) maxEnd = end;
    prefixMaxEnd.push(maxEnd);
  }
  return { syms: sorted, prefixMaxEnd };
}

function findEnclosingSymbolIndexed(
  index: SymbolIntervalIndex,
  vaddr: number,
  budget?: { remaining: number },
): ElfSymbolEntry | null {
  const syms = index.syms;
  const maxEnds = index.prefixMaxEnd;
  if (syms.length === 0) return null;
  let lo = 0;
  let hi = syms.length - 1;
  let right = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (syms[mid]!.vaddr <= vaddr) {
      right = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (right < 0) return null;
  let best: ElfSymbolEntry | null = null;
  for (let i = right; i >= 0; i--) {
    if (maxEnds[i]! <= vaddr) break;
    if (budget !== undefined) {
      if (budget.remaining <= 0) break;
      budget.remaining -= 1;
    }
    const sym = syms[i]!;
    if (vaddr >= sym.vaddr && vaddr < sym.vaddr + sym.size) {
      if (best === null || sym.size <= best.size) {
        best = sym;
      }
    }
  }
  return best;
}

function findEnclosingSymbol(
  execSymbols: readonly ElfSymbolEntry[],
  vaddr: number,
): ElfSymbolEntry | null {
  return findEnclosingSymbolIndexed(buildSymbolIntervalIndex(execSymbols), vaddr);
}

function isBranchOrBarrier(insn: DecodedInsn): boolean {
  return (
    insn.branchKind !== null ||
    insn.opClass === "syscall" ||
    insn.opClass === "indirect" ||
    insn.terminates
  );
}

function collectBranchTargets(insns: readonly DecodedInsn[]): Set<number> {
  const targets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.branchTarget !== null) {
      targets.add(insn.branchTarget);
    }
  }
  return targets;
}

const MAX_TRACKED_SYSCALL_CONST = 0xffffffff;

function isTrackedU32Const(v: number | null): v is number {
  return v !== null && Number.isSafeInteger(v) && v >= 0 && v <= MAX_TRACKED_SYSCALL_CONST;
}

const X64_FULL_GPR_CANON: ReadonlyMap<string, string> = new Map<string, string>([
  ["rax", "rax"], ["eax", "rax"],
  ["rcx", "rcx"], ["ecx", "rcx"],
  ["rdx", "rdx"], ["edx", "rdx"],
  ["rbx", "rbx"], ["ebx", "rbx"],
  ["rsi", "rsi"], ["esi", "rsi"],
  ["rdi", "rdi"], ["edi", "rdi"],
  ["rbp", "rbp"], ["ebp", "rbp"],
  ["r8", "r8"], ["r8d", "r8"],
  ["r9", "r9"], ["r9d", "r9"],
  ["r10", "r10"], ["r10d", "r10"],
  ["r11", "r11"], ["r11d", "r11"],
  ["r12", "r12"], ["r12d", "r12"],
  ["r13", "r13"], ["r13d", "r13"],
  ["r14", "r14"], ["r14d", "r14"],
  ["r15", "r15"], ["r15d", "r15"],
]);

const X64_ANY_GPR_CANON: ReadonlyMap<string, string> = new Map<string, string>([
  ["rax", "rax"], ["eax", "rax"], ["ax", "rax"], ["al", "rax"], ["ah", "rax"],
  ["rcx", "rcx"], ["ecx", "rcx"], ["cx", "rcx"], ["cl", "rcx"], ["ch", "rcx"],
  ["rdx", "rdx"], ["edx", "rdx"], ["dx", "rdx"], ["dl", "rdx"], ["dh", "rdx"],
  ["rbx", "rbx"], ["ebx", "rbx"], ["bx", "rbx"], ["bl", "rbx"], ["bh", "rbx"],
  ["rsi", "rsi"], ["esi", "rsi"], ["si", "rsi"], ["sil", "rsi"],
  ["rdi", "rdi"], ["edi", "rdi"], ["di", "rdi"], ["dil", "rdi"],
  ["rbp", "rbp"], ["ebp", "rbp"], ["bp", "rbp"], ["bpl", "rbp"],
  ["r8", "r8"], ["r8d", "r8"], ["r8w", "r8"], ["r8b", "r8"],
  ["r9", "r9"], ["r9d", "r9"], ["r9w", "r9"], ["r9b", "r9"],
  ["r10", "r10"], ["r10d", "r10"], ["r10w", "r10"], ["r10b", "r10"],
  ["r11", "r11"], ["r11d", "r11"], ["r11w", "r11"], ["r11b", "r11"],
  ["r12", "r12"], ["r12d", "r12"], ["r12w", "r12"], ["r12b", "r12"],
  ["r13", "r13"], ["r13d", "r13"], ["r13w", "r13"], ["r13b", "r13"],
  ["r14", "r14"], ["r14d", "r14"], ["r14w", "r14"], ["r14b", "r14"],
  ["r15", "r15"], ["r15d", "r15"], ["r15w", "r15"], ["r15b", "r15"],
]);

function arm64GprCanonical(reg: string): string | null {
  if (reg.length < 2 || reg.length > 3) return null;
  const prefix = reg[0];
  if (prefix !== "x" && prefix !== "w") return null;
  const numStr = reg.slice(1);
  if (numStr === "zr" || numStr === "sp") return null;
  const n = Number(numStr);
  if (!Number.isInteger(n) || n < 0 || n > 28) return null;
  return "x" + String(n);
}

/**
 * Recovers a straight-line constant `rax`/`eax` syscall number immediately preceding `siteIndex` on x86-64.
 * Uses intra-block constant propagation over full-width 32/64-bit GPRs (precedent: Kildall 1973 / LLVM
 * intra-block constant propagation), halting at any branch/barrier or branch target and failing closed
 * (`null`) on any non-constant write, memory load, or partial-register (`al`/`ah`/`ax`) mutation.
 */
function recoverX64StraightLineSyscallNr(
  insns: readonly DecodedInsn[],
  siteIndex: number,
  branchTargets: ReadonlySet<number>,
): number | null {
  let blockStart = siteIndex;
  while (blockStart > 0) {
    const cur = insns[blockStart]!;
    if (branchTargets.has(cur.offset)) break;
    const prev = insns[blockStart - 1]!;
    if (isBranchOrBarrier(prev)) break;
    blockStart -= 1;
  }

  const consts = new Map<string, number>();
  for (let i = blockStart; i < siteIndex; i++) {
    const insn = insns[i]!;
    if (insn.writesRegs.length === 0) continue;

    // Evaluate RHS against pre-state before invalidating all written registers.
    let nextDst: string | null = null;
    let nextVal: number | null = null;
    if (insn.memAccess.length === 0 && insn.writesRegs.length === 1 && insn.dstReg !== null) {
      const dstCanon = X64_FULL_GPR_CANON.get(insn.dstReg) ?? null;
      if (dstCanon !== null) {
        if (insn.opClass === "mov" && insn.srcReg === null && isTrackedU32Const(insn.immediate)) {
          nextDst = dstCanon;
          nextVal = insn.immediate;
        } else if (insn.opClass === "mov" && insn.srcReg !== null && insn.immediate === null) {
          const srcCanon = X64_FULL_GPR_CANON.get(insn.srcReg) ?? null;
          if (srcCanon !== null && consts.has(srcCanon)) {
            nextDst = dstCanon;
            nextVal = consts.get(srcCanon)!;
          }
        } else if ((insn.opName === "xor" || insn.opName === "sub") && insn.srcReg === insn.dstReg) {
          nextDst = dstCanon;
          nextVal = 0;
        } else if (
          (insn.opName === "add" || insn.opName === "sub") &&
          insn.srcReg === null &&
          isTrackedU32Const(insn.immediate) &&
          consts.has(dstCanon)
        ) {
          const prevVal = consts.get(dstCanon)!;
          const computed = insn.opName === "add" ? prevVal + insn.immediate : prevVal - insn.immediate;
          if (isTrackedU32Const(computed)) {
            nextDst = dstCanon;
            nextVal = computed;
          }
        }
      }
    }

    for (let w = 0; w < insn.writesRegs.length; w++) {
      const canon = X64_ANY_GPR_CANON.get(insn.writesRegs[w]!) ?? null;
      if (canon !== null) consts.delete(canon);
    }
    if (nextDst !== null && nextVal !== null) {
      consts.set(nextDst, nextVal);
    }
  }
  return consts.get("rax") ?? null;
}

/**
 * Recovers a straight-line constant `x8`/`w8` syscall number immediately preceding `siteIndex` on AArch64.
 * Mirrors `recoverX64StraightLineSyscallNr` with intra-block constant propagation over `x0`..`x28`
 * (`w0`..`w28` zero-extending into `x0`..`x28` per ARMv8-A), failing closed on any branch/barrier,
 * memory load, shifted/extended operand modifier, or non-constant write.
 */
function recoverArm64StraightLineSyscallNr(
  insns: readonly DecodedInsn[],
  siteIndex: number,
  branchTargets: ReadonlySet<number>,
): number | null {
  let blockStart = siteIndex;
  while (blockStart > 0) {
    const cur = insns[blockStart]!;
    if (branchTargets.has(cur.offset)) break;
    const prev = insns[blockStart - 1]!;
    if (isBranchOrBarrier(prev)) break;
    blockStart -= 1;
  }

  const consts = new Map<string, number>();
  for (let i = blockStart; i < siteIndex; i++) {
    const insn = insns[i]!;
    if (insn.writesRegs.length === 0) continue;

    let nextDst: string | null = null;
    let nextVal: number | null = null;
    if (
      insn.memAccess.length === 0 &&
      insn.writesRegs.length === 1 &&
      insn.dstReg !== null &&
      !insn.operandModifier
    ) {
      const dstCanon = arm64GprCanonical(insn.dstReg);
      if (dstCanon !== null) {
        if (
          (insn.opName === "movz" || insn.opName === "mov") &&
          (insn.srcReg === null || insn.srcReg === "xzr" || insn.srcReg === "wzr") &&
          isTrackedU32Const(insn.immediate)
        ) {
          nextDst = dstCanon;
          nextVal = insn.immediate;
        } else if (
          insn.opName === "mov" &&
          (insn.srcReg === "xzr" || insn.srcReg === "wzr") &&
          insn.immediate === null
        ) {
          nextDst = dstCanon;
          nextVal = 0;
        } else if (insn.opName === "mov" && insn.srcReg !== null && insn.immediate === null) {
          const srcCanon = arm64GprCanonical(insn.srcReg);
          if (srcCanon !== null && consts.has(srcCanon)) {
            nextDst = dstCanon;
            nextVal = consts.get(srcCanon)!;
          }
        } else if (
          insn.opName === "add" &&
          (insn.srcReg === "xzr" || insn.srcReg === "wzr") &&
          insn.srcReg2 === null &&
          isTrackedU32Const(insn.immediate)
        ) {
          nextDst = dstCanon;
          nextVal = insn.immediate;
        } else if (
          (insn.opName === "add" || insn.opName === "sub") &&
          insn.srcReg !== null &&
          insn.srcReg2 === null &&
          isTrackedU32Const(insn.immediate)
        ) {
          const srcCanon = arm64GprCanonical(insn.srcReg);
          if (srcCanon !== null && consts.has(srcCanon)) {
            const prevVal = consts.get(srcCanon)!;
            const computed = insn.opName === "add" ? prevVal + insn.immediate : prevVal - insn.immediate;
            if (isTrackedU32Const(computed)) {
              nextDst = dstCanon;
              nextVal = computed;
            }
          }
        } else if (
          (insn.opName === "eor" || insn.opName === "sub") &&
          insn.srcReg !== null &&
          insn.srcReg === insn.srcReg2 &&
          insn.immediate === null
        ) {
          nextDst = dstCanon;
          nextVal = 0;
        }
      }
    }

    for (let w = 0; w < insn.writesRegs.length; w++) {
      const canon = arm64GprCanonical(insn.writesRegs[w]!);
      if (canon !== null) consts.delete(canon);
    }
    if (nextDst !== null && nextVal !== null) {
      consts.set(nextDst, nextVal);
    }
  }
  return consts.get("x8") ?? null;
}

type DecodedSymbolInfo = {
  insns: readonly DecodedInsn[];
  byOffset: Map<number, number>;
  branchTargets: Set<number>;
};

/**
 * Builds a conditional whole-image syscall inventory for a foreign ELF64 binary.
 * Never reports a whole foreign binary as verified (`verified: false`, `whole_image_status: "unknown"`).
 */
export function buildForeignSyscallInventory(
  elfBytes: Uint8Array,
  matchSubstr: string | null = null,
): ForeignSyscallInventoryResult {
  const parsed = parseForeignElf(elfBytes);
  if (parsed.ok === false) {
    return { ok: false, code: parsed.code, message: parsed.message };
  }
  const elf = parsed.elf;
  const arch = archById(elf.target) ?? DEFAULT_ARCH;

  const execSymbols: ElfSymbolEntry[] = [];
  for (let i = 0; i < elf.symbols.length; i++) {
    const sym = elf.symbols[i]!;
    if (sym.executable && sym.size > 0 && sym.fileOffset !== null) {
      execSymbols.push(sym);
    }
  }

  const execIndex = buildSymbolIntervalIndex(execSymbols);
  const scanned = scanExecutableSegments(elfBytes, elf, execIndex, matchSubstr);

  // Pair each filtered hit with its smallest enclosing symbol and group by unique byte span
  // `(fileOffset, size)` so each unique range is decoded at most once and never retained across spans.
  type IndexedHit = {
    order: number;
    hit: RawSiteHit;
    enclosing: ElfSymbolEntry | null;
  };
  const filteredHits: IndexedHit[] = [];
  const groups = new Map<number, { fileOffset: number; vaddr: number; maxSize: number; items: IndexedHit[] }>();
  const ungrouped: IndexedHit[] = [];

  for (let i = 0; i < scanned.hits.length; i++) {
    const hit = scanned.hits[i]!;
    const enclosing = findEnclosingSymbolIndexed(execIndex, hit.vaddr);
    const symName = enclosing !== null ? enclosing.name : null;
    if (matchSubstr !== null && matchSubstr.length > 0) {
      if (symName === null || symName.indexOf(matchSubstr) < 0) {
        continue;
      }
    }
    const item: IndexedHit = { order: filteredHits.length, hit, enclosing };
    filteredHits.push(item);
    if (enclosing === null || enclosing.fileOffset === null) {
      ungrouped.push(item);
    } else {
      const foff = enclosing.fileOffset;
      const cappedSize = enclosing.size <= MAX_SYMBOL_DECODE_BYTES ? enclosing.size : 0;
      const existing = groups.get(foff);
      if (existing === undefined) {
        groups.set(foff, { fileOffset: foff, vaddr: enclosing.vaddr, maxSize: cappedSize, items: [item] });
      } else {
        if (cappedSize > existing.maxSize) existing.maxSize = cappedSize;
        existing.items.push(item);
      }
    }
  }

  const sites: (ForeignSyscallSite | null)[] = new Array<ForeignSyscallSite | null>(filteredHits.length);
  for (let i = 0; i < filteredHits.length; i++) sites[i] = null;

  const conditionalNameSet = new Set<string>();
  const forbiddenNameSet = new Set<string>();
  let falsePositiveFiltered = 0;
  let conditionalCount = 0;
  let unknownCount = 0;

  for (let i = 0; i < ungrouped.length; i++) {
    const item = ungrouped[i]!;
    unknownCount += 1;
    sites[item.order] = {
      vaddr: "0x" + item.hit.vaddr.toString(16),
      file_offset: item.hit.fileOffset,
      encoding: item.hit.encoding,
      bytes_hex: item.hit.bytesHex,
      symbol: null,
      in_decoded_insn: false,
      status: "unknown",
      syscall_number: null,
      syscall_name: null,
      tier: null,
      permanently_forbidden: false,
      reason: "no enclosing symbol",
    };
  }

  let totalDecodedBytes = 0;
  let totalDecodedInsns = 0;

  groups.forEach((group) => {
    let dec: DecodedSymbolInfo | null = null;
    let decodeFailReason = "enclosing symbol did not decode cleanly";

    if (group.maxSize <= 0 || group.maxSize > MAX_SYMBOL_DECODE_BYTES) {
      decodeFailReason = "enclosing symbol exceeds per-symbol decode size cap";
    } else if (group.fileOffset + group.maxSize > elfBytes.length) {
      decodeFailReason = "enclosing symbol extends past file bounds";
    } else if (totalDecodedBytes + group.maxSize > MAX_TOTAL_DECODED_BYTES || totalDecodedInsns >= MAX_TOTAL_DECODED_INSNS) {
      decodeFailReason = "global symbol decode budget exceeded";
    } else {
      totalDecodedBytes += group.maxSize;
      const slice: number[] = new Array<number>(group.maxSize);
      for (let b = 0; b < group.maxSize; b++) {
        slice[b] = elfBytes[group.fileOffset + b] as number;
      }
      const remainingInsns = MAX_TOTAL_DECODED_INSNS - totalDecodedInsns;
      const maxInsns = remainingInsns < MAX_SYMBOL_DECODE_INSNS ? remainingInsns : MAX_SYMBOL_DECODE_INSNS;
      const decoded = decodeForArch(arch, slice, maxInsns);
      if (decoded.ok) {
        totalDecodedInsns += decoded.insns.length;
        const byOffset = new Map<number, number>();
        for (let j = 0; j < decoded.insns.length; j++) {
          byOffset.set(decoded.insns[j]!.offset, j);
        }
        dec = {
          insns: decoded.insns,
          byOffset,
          branchTargets: collectBranchTargets(decoded.insns),
        };
      } else if (decoded.code === "instruction-budget-exceeded") {
        totalDecodedInsns += maxInsns;
        decodeFailReason =
          remainingInsns <= MAX_SYMBOL_DECODE_INSNS
            ? "global symbol decode budget exceeded"
            : "enclosing symbol exceeds per-symbol decode size cap";
      }
    }

    for (let i = 0; i < group.items.length; i++) {
      const item = group.items[i]!;
      const hit = item.hit;
      const enclosing = item.enclosing!;
      let inDecodedInsn = false;
      let status: ForeignSyscallSiteStatus = "unknown";
      let syscallNumber: number | null = null;
      let syscallName: string | null = null;
      let tier: SyscallTier | null = null;
      let forbidden = false;
      let reason = enclosing.size > MAX_SYMBOL_DECODE_BYTES ? "enclosing symbol exceeds per-symbol decode size cap" : decodeFailReason;

      if (dec !== null && enclosing.size <= MAX_SYMBOL_DECODE_BYTES) {
        const localOff = hit.vaddr - enclosing.vaddr;
        const idx = dec.byOffset.get(localOff);
        if (idx === undefined) {
          // Enclosing symbol decoded cleanly and these raw bytes lie inside a displacement/immediate
          // or straddle an instruction boundary, NOT a real syscall instruction — filter as false positive.
          falsePositiveFiltered += 1;
          continue;
        } else {
          const insn = dec.insns[idx]!;
          inDecodedInsn = insn.opClass === "syscall";
          if (!inDecodedInsn) {
            falsePositiveFiltered += 1;
            continue;
          } else if (hit.encoding === "sysenter" || hit.encoding === "int80") {
            reason = "legacy " + hit.encoding + " encoding is not statically mapped";
          } else if (hit.encoding === "hvc" || hit.encoding === "smc") {
            reason = "privileged " + hit.encoding + " trap is not a Linux user syscall";
          } else if (hit.encoding === "svc" && hit.svcImm !== 0) {
            reason = "non-zero svc immediate (#" + String(hit.svcImm) + ")";
          } else {
            const recovered =
              elf.target === "linux-x86_64"
                ? recoverX64StraightLineSyscallNr(dec.insns, idx, dec.branchTargets)
                : recoverArm64StraightLineSyscallNr(dec.insns, idx, dec.branchTargets);
            if (recovered === null) {
              reason = "syscall register is not a straight-line constant at this site";
            } else {
              const name = linuxSyscallNameForNumber(arch, recovered);
              if (name === null) {
                syscallNumber = recovered;
                reason = "unrecognized Linux syscall number " + String(recovered);
              } else {
                status = "conditional";
                syscallNumber = recovered;
                syscallName = name;
                const cat = lookupSyscallCatalog(name);
                tier = cat !== null ? cat.tier : null;
                forbidden = isPermanentlyForbiddenSyscall(name);
                reason = "straight-line constant register setup within symbol (conditional; whole-image CFG unverified)";
                conditionalNameSet.add(name);
                if (forbidden) forbiddenNameSet.add(name);
              }
            }
          }
        }
      }

      if (status === "conditional") {
        conditionalCount += 1;
      } else {
        unknownCount += 1;
      }

      sites[item.order] = {
        vaddr: "0x" + hit.vaddr.toString(16),
        file_offset: hit.fileOffset,
        encoding: hit.encoding,
        bytes_hex: hit.bytesHex,
        symbol: enclosing.name,
        in_decoded_insn: inDecodedInsn,
        status,
        syscall_number: syscallNumber,
        syscall_name: syscallName,
        tier,
        permanently_forbidden: forbidden,
        reason,
      };
    }
    // `dec` goes out of scope immediately — zero retained decoded instruction tables.
  });

  const finalSites: ForeignSyscallSite[] = [];
  for (let i = 0; i < sites.length; i++) {
    const s = sites[i];
    if (s !== null && s !== undefined) finalSites.push(s);
  }

  const pltScan = scanPltAndGotCalls(elfBytes, elf, matchSubstr);
  for (let i = 0; i < pltScan.conditionalNames.length; i++) {
    conditionalNameSet.add(pltScan.conditionalNames[i]!);
  }
  for (let i = 0; i < pltScan.forbiddenNames.length; i++) {
    forbiddenNameSet.add(pltScan.forbiddenNames[i]!);
  }

  const conditionalSyscalls = Array.from(conditionalNameSet).sort();
  const forbiddenCandidates = Array.from(forbiddenNameSet).sort();

  return {
    schema: FOREIGN_SYSCALL_INVENTORY_SCHEMA,
    ok: true,
    code: "inventory",
    verified: false,
    whole_image_status: "unknown",
    inventory_status: "conditional",
    elf_sha256: elf.elfSha256,
    target: elf.target,
    elf_type: elf.elfType,
    symtab_present: elf.symtabPresent,
    source_table: elf.sourceTable,
    exec_bytes: elf.execBytes,
    reloc_count: elf.relocCount,
    reloc_audit_digest: elf.relocAuditDigest,
    site_count: finalSites.length,
    false_positive_bytes_filtered: falsePositiveFiltered,
    truncated: scanned.truncated || pltScan.truncated,
    conditional_count: conditionalCount,
    unknown_count: unknownCount,
    conditional_syscalls: conditionalSyscalls,
    forbidden_candidates: forbiddenCandidates,
    sites: finalSites,
    plt_call_count: pltScan.pltCalls.length,
    imported_symbols: pltScan.importedSymbols,
    plt_calls: pltScan.pltCalls,
  };
}
