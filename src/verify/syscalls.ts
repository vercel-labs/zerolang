/**
 * The whole-image syscall policy for the ELF64 verifier.
 *
 * By default, a zerolang image may issue the raw `syscall` encoding (`0f 05` on x86-64,
 * `svc #0` on AArch64) in exactly two places: the pinned startup envelope, whose bytes are
 * fixed by digest, and a catalog range whose contract declares
 * `verification_mode: audited_syscall_primitive` and a `syscall:*` side-effect class.
 *
 * A project manifest (`project.json`) may additionally declare an explicit per-project
 * `allowed_syscalls` allowlist of canonical Linux syscall names for its target architecture.
 * When present, an authored range may issue `syscall` / `svc #0` only when every site is a
 * decoded syscall instruction (never bytes inside an immediate or straddling spans), the
 * image contains no uncertified indirect jump or indirect call that could bypass constant
 * setup (certified read-only jump tables contribute their closed intra-span targets to CFG
 * leaders and edges), every returning span has statically proved stack balance and return-slot
 * disjointness, every direct branch target lands on an instruction boundary, the syscall-number
 * register (`rax` on x86-64, `x8` on AArch64) is statically proved to hold a single constant
 * non-negative integer across every intra-span CFG path via 3-level Kildall constant
 * propagation, and that constant maps to a name in `allowed_syscalls`. Anything else fails
 * closed with `elf-syscall`.
 *
 * `sysenter` (`0f 34`), `hvc`, `smc`, and non-zero `svc` immediates are refused everywhere.
 *
 * The raw byte scan is byte-literal and fails closed, so an immediate that happens to hold
 * `0f 05` or a decoder bug can never hide a syscall.
 */

import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import { decodeSpanMemoized, type SpanDecodeMemo } from "./span-decode-memo.ts";
import type { DecodedInsn, MemAccess } from "../arch/insn.ts";
import { verifyReturnSlotSafety } from "./bounds.ts";
import { toHex } from "./bytes.ts";
import { FUNC_ARM64_V2_PROFILE, arm64NormalizeReg } from "./isa-arm64.ts";
import { FUNC_V2_PROFILE, normalizeReg, type LeafProfile } from "./isa-profile.ts";
import { arm64AdrpPageVa, type RoDataRegion } from "./jump-tables.ts";
import {
  grantRequiredForTier,
  isPermanentlyForbiddenSyscall,
  lookupSyscallCatalog,
  type OperatorGrantId,
} from "./syscall-catalog.ts";

function archNormalizeReg(arch: ArchDescriptor, name: string): string {
  return arch.id === "linux-aarch64" ? arm64NormalizeReg(name) : normalizeReg(name);
}

export const SYSCALL_BYTES_HEX: string = "0f 05";
export const SYSENTER_BYTES_HEX: string = "0f 34";
export const INT80_BYTES_HEX: string = "cd 80";
export const MAX_ALLOWED_SYSCALLS: number = 128;

/**
 * The exact Linux x86-64 syscalls issued by the pinned v1 startup envelopes (both `ET_EXEC`
 * and static PIE `ET_DYN`). Every site in those envelopes loads a constant syscall number
 * directly before `0f 05`: `read` (0), `write` (1), and `exit_group` (231).
 */
export const ENVELOPE_PROVED_SYSCALLS: readonly string[] = ["read", "write", "exit_group"];

const SYSCALL_FIRST: number = 0x0f;
const SYSCALL_SECOND: number = 0x05;
const SYSENTER_SECOND: number = 0x34;
const INT80_FIRST: number = 0xcd;
const INT80_SECOND: number = 0x80;

/** Where one run of executable bytes came from. */
export type ImageSpanKind = "envelope" | "authored" | "catalog" | "padding";

export type SyscallSpan = {
  span_id: string;
  kind: ImageSpanKind;
  /** File offset of the span's first byte. */
  file_offset: number;
  /** Address the span's first byte is mapped at, so adjacency in the file is not adjacency in memory. */
  vaddr: number;
  bytes: readonly number[];
  /**
   * True only for a catalog range placed from a bundle whose contract mode is
   * `audited_syscall_primitive`. The envelope is audited by its pinned digest, not here.
   */
  audited: boolean;
  /**
   * True when the caller checked a catalog placement's bytes against the shipped bundle its
   * record names. Such bytes are the bundle's, not a project's, so their stack discipline is
   * the bundle's own and is not re-proved here. Absent means "not checked".
   */
  pinned?: boolean;
  /** The declared `syscall:*` side-effect class of an audited catalog range. */
  side_effect_class: string | null;
  /** Optional declared interior entry edges for an authored range (treated as basic-block leaders). */
  allowed_edges?: readonly number[];
};

export type SyscallSite = {
  span_id: string;
  span_kind: ImageSpanKind;
  /** File offset of the syscall instruction bytes. */
  file_offset: number;
  bytes_hex: string;
  encoding: "syscall" | "sysenter" | "int80" | "svc" | "hvc" | "smc";
  allowed: boolean;
  side_effect_class: string | null;
  /** Proved constant syscall number when checked against a project `allowed_syscalls` allowlist. */
  syscall_number?: number | null;
  /** Canonical Linux syscall name for `syscall_number`, when proved. */
  syscall_name?: string | null;
};

export type SyscallPolicyOk = { ok: true; sites: SyscallSite[] };

export type SyscallPolicyRefusal = {
  ok: false;
  code: string;
  message: string;
  /** File offset of the first refused encoding. */
  offset: number;
  bytesHex: string;
  violatedInvariant: string;
  sites: SyscallSite[];
};

export type SyscallPolicyResult = SyscallPolicyOk | SyscallPolicyRefusal;

/**
 * Hook for evaluating a syscall policy across an image's verified executable spans.
 * `verifyElf` defaults to `syscallPolicy` and accepts a custom evaluator so callers and
 * later policy layers (such as derived seccomp-bpf) can inspect or tighten the same spans.
 */
export type SyscallPolicyEvaluator = (spans: readonly SyscallSpan[]) => SyscallPolicyResult;

/**
 * Optional whole-image verification facts threaded from `verifyElf` / `verifyLeaf` into
 * `syscallPolicy` so certified jump tables, read-only `.rodata` `sigaction` structs, writable
 * `.data`/`.bss` segments, and pre-proved leaf return-slot safety proofs are honored soundly.
 */
export type SyscallPolicyExtraContext = {
  /** Exact closed intra-span target offsets (span-relative) keyed by certified indirect-jump file offset. */
  readonly certifiedIndirectJumpTargets?: ReadonlyMap<number, readonly number[]>;
  /** Verified read-only `PT_LOAD` (`PF_R`, non-`PF_W`, non-`PF_X`) ELF segments. */
  readonly roRegions?: readonly RoDataRegion[];
  /** Optional ISA profile used by `verifyReturnSlotSafety` (defaults to the architecture's default profile). */
  readonly profile?: LeafProfile;
  /**
   * Optional set of authored span IDs whose stack balance and return-slot disjointness were
   * already statically proved by `verifyLeaf`/`bounds.ts` with zero waivers and stack-disjoint
   * callers. Syscall absence, plain `ret` encoding, and call-only entry rules still apply.
   */
  readonly verifiedReturnSafeSpans?: ReadonlySet<string>;
};

/** Canonical Linux x86-64 (`asm/unistd_64.h`) syscall name -> number table. */
function x64SyscallNumberForName(name: string): number | null {
  switch (name) {
    case "read": return 0;
    case "write": return 1;
    case "open": return 2;
    case "close": return 3;
    case "stat": return 4;
    case "fstat": return 5;
    case "lstat": return 6;
    case "poll": return 7;
    case "lseek": return 8;
    case "mmap": return 9;
    case "mprotect": return 10;
    case "munmap": return 11;
    case "brk": return 12;
    case "rt_sigaction": return 13;
    case "rt_sigprocmask": return 14;
    case "rt_sigreturn": return 15;
    case "ioctl": return 16;
    case "pread64": return 17;
    case "pwrite64": return 18;
    case "readv": return 19;
    case "writev": return 20;
    case "access": return 21;
    case "pipe": return 22;
    case "select": return 23;
    case "sched_yield": return 24;
    case "mremap": return 25;
    case "madvise": return 28;
    case "dup": return 32;
    case "dup2": return 33;
    case "nanosleep": return 35;
    case "getpid": return 39;
    case "sendfile": return 40;
    case "socket": return 41;
    case "connect": return 42;
    case "accept": return 43;
    case "sendto": return 44;
    case "recvfrom": return 45;
    case "sendmsg": return 46;
    case "recvmsg": return 47;
    case "shutdown": return 48;
    case "bind": return 49;
    case "listen": return 50;
    case "getsockname": return 51;
    case "getpeername": return 52;
    case "socketpair": return 53;
    case "setsockopt": return 54;
    case "getsockopt": return 55;
    case "clone": return 56;
    case "fork": return 57;
    case "vfork": return 58;
    case "execve": return 59;
    case "exit": return 60;
    case "wait4": return 61;
    case "kill": return 62;
    case "uname": return 63;
    case "fcntl": return 72;
    case "fsync": return 74;
    case "fdatasync": return 75;
    case "truncate": return 76;
    case "ftruncate": return 77;
    case "getdents": return 78;
    case "getcwd": return 79;
    case "chdir": return 80;
    case "rename": return 82;
    case "mkdir": return 83;
    case "rmdir": return 84;
    case "creat": return 85;
    case "link": return 86;
    case "unlink": return 87;
    case "symlink": return 88;
    case "readlink": return 89;
    case "chmod": return 90;
    case "fchmod": return 91;
    case "umask": return 95;
    case "gettimeofday": return 96;
    case "getrlimit": return 97;
    case "getuid": return 102;
    case "getgid": return 104;
    case "geteuid": return 107;
    case "getegid": return 108;
    case "getppid": return 110;
    case "statfs": return 137;
    case "fstatfs": return 138;
    case "prctl": return 157;
    case "arch_prctl": return 158;
    case "setrlimit": return 160;
    case "gettid": return 186;
    case "tkill": return 200;
    case "futex": return 202;
    case "epoll_create": return 213;
    case "getdents64": return 217;
    case "set_tid_address": return 218;
    case "clock_gettime": return 228;
    case "clock_getres": return 229;
    case "clock_nanosleep": return 230;
    case "exit_group": return 231;
    case "epoll_wait": return 232;
    case "epoll_ctl": return 233;
    case "tgkill": return 234;
    case "waitid": return 247;
    case "openat": return 257;
    case "mkdirat": return 258;
    case "newfstatat": return 262;
    case "unlinkat": return 263;
    case "renameat": return 264;
    case "linkat": return 265;
    case "symlinkat": return 266;
    case "readlinkat": return 267;
    case "fchmodat": return 268;
    case "faccessat": return 269;
    case "pselect6": return 270;
    case "ppoll": return 271;
    case "set_robust_list": return 273;
    case "splice": return 275;
    case "utimensat": return 280;
    case "epoll_pwait": return 281;
    case "signalfd": return 282;
    case "timerfd_create": return 283;
    case "eventfd": return 284;
    case "timerfd_settime": return 286;
    case "timerfd_gettime": return 287;
    case "accept4": return 288;
    case "signalfd4": return 289;
    case "eventfd2": return 290;
    case "epoll_create1": return 291;
    case "dup3": return 292;
    case "pipe2": return 293;
    case "recvmmsg": return 299;
    case "prlimit64": return 302;
    case "sendmmsg": return 307;
    case "renameat2": return 316;
    case "seccomp": return 317;
    case "getrandom": return 318;
    case "copy_file_range": return 326;
    case "statx": return 332;
    case "rseq": return 334;
    case "clone3": return 435;
    case "epoll_pwait2": return 441;
    default: return null;
  }
}

/** Canonical Linux x86-64 (`asm/unistd_64.h`) syscall number -> name table. */
function x64SyscallNameForNumber(num: number): string | null {
  switch (num) {
    case 0: return "read";
    case 1: return "write";
    case 2: return "open";
    case 3: return "close";
    case 4: return "stat";
    case 5: return "fstat";
    case 6: return "lstat";
    case 7: return "poll";
    case 8: return "lseek";
    case 9: return "mmap";
    case 10: return "mprotect";
    case 11: return "munmap";
    case 12: return "brk";
    case 13: return "rt_sigaction";
    case 14: return "rt_sigprocmask";
    case 15: return "rt_sigreturn";
    case 16: return "ioctl";
    case 17: return "pread64";
    case 18: return "pwrite64";
    case 19: return "readv";
    case 20: return "writev";
    case 21: return "access";
    case 22: return "pipe";
    case 23: return "select";
    case 24: return "sched_yield";
    case 25: return "mremap";
    case 28: return "madvise";
    case 32: return "dup";
    case 33: return "dup2";
    case 35: return "nanosleep";
    case 39: return "getpid";
    case 40: return "sendfile";
    case 41: return "socket";
    case 42: return "connect";
    case 43: return "accept";
    case 44: return "sendto";
    case 45: return "recvfrom";
    case 46: return "sendmsg";
    case 47: return "recvmsg";
    case 48: return "shutdown";
    case 49: return "bind";
    case 50: return "listen";
    case 51: return "getsockname";
    case 52: return "getpeername";
    case 53: return "socketpair";
    case 54: return "setsockopt";
    case 55: return "getsockopt";
    case 56: return "clone";
    case 57: return "fork";
    case 58: return "vfork";
    case 59: return "execve";
    case 60: return "exit";
    case 61: return "wait4";
    case 62: return "kill";
    case 63: return "uname";
    case 72: return "fcntl";
    case 74: return "fsync";
    case 75: return "fdatasync";
    case 76: return "truncate";
    case 77: return "ftruncate";
    case 78: return "getdents";
    case 79: return "getcwd";
    case 80: return "chdir";
    case 82: return "rename";
    case 83: return "mkdir";
    case 84: return "rmdir";
    case 85: return "creat";
    case 86: return "link";
    case 87: return "unlink";
    case 88: return "symlink";
    case 89: return "readlink";
    case 90: return "chmod";
    case 91: return "fchmod";
    case 95: return "umask";
    case 96: return "gettimeofday";
    case 97: return "getrlimit";
    case 102: return "getuid";
    case 104: return "getgid";
    case 107: return "geteuid";
    case 108: return "getegid";
    case 110: return "getppid";
    case 137: return "statfs";
    case 138: return "fstatfs";
    case 157: return "prctl";
    case 158: return "arch_prctl";
    case 160: return "setrlimit";
    case 186: return "gettid";
    case 200: return "tkill";
    case 202: return "futex";
    case 213: return "epoll_create";
    case 217: return "getdents64";
    case 218: return "set_tid_address";
    case 228: return "clock_gettime";
    case 229: return "clock_getres";
    case 230: return "clock_nanosleep";
    case 231: return "exit_group";
    case 232: return "epoll_wait";
    case 233: return "epoll_ctl";
    case 234: return "tgkill";
    case 247: return "waitid";
    case 257: return "openat";
    case 258: return "mkdirat";
    case 262: return "newfstatat";
    case 263: return "unlinkat";
    case 264: return "renameat";
    case 265: return "linkat";
    case 266: return "symlinkat";
    case 267: return "readlinkat";
    case 268: return "fchmodat";
    case 269: return "faccessat";
    case 270: return "pselect6";
    case 271: return "ppoll";
    case 273: return "set_robust_list";
    case 275: return "splice";
    case 280: return "utimensat";
    case 281: return "epoll_pwait";
    case 282: return "signalfd";
    case 283: return "timerfd_create";
    case 284: return "eventfd";
    case 286: return "timerfd_settime";
    case 287: return "timerfd_gettime";
    case 288: return "accept4";
    case 289: return "signalfd4";
    case 290: return "eventfd2";
    case 291: return "epoll_create1";
    case 292: return "dup3";
    case 293: return "pipe2";
    case 299: return "recvmmsg";
    case 302: return "prlimit64";
    case 307: return "sendmmsg";
    case 316: return "renameat2";
    case 317: return "seccomp";
    case 318: return "getrandom";
    case 326: return "copy_file_range";
    case 332: return "statx";
    case 334: return "rseq";
    case 435: return "clone3";
    case 441: return "epoll_pwait2";
    default: return null;
  }
}

/** Canonical Linux AArch64 (`asm-generic/unistd.h`) syscall name -> number table. */
function arm64SyscallNumberForName(name: string): number | null {
  switch (name) {
    case "getcwd": return 17;
    case "eventfd2": return 19;
    case "epoll_create1": return 20;
    case "epoll_ctl": return 21;
    case "epoll_pwait": return 22;
    case "dup": return 23;
    case "dup3": return 24;
    case "fcntl": return 25;
    case "ioctl": return 29;
    case "mkdirat": return 34;
    case "unlinkat": return 35;
    case "symlinkat": return 36;
    case "linkat": return 37;
    case "renameat": return 38;
    case "statfs": return 43;
    case "fstatfs": return 44;
    case "truncate": return 45;
    case "ftruncate": return 46;
    case "faccessat": return 48;
    case "chdir": return 49;
    case "fchmod": return 52;
    case "fchmodat": return 53;
    case "openat": return 56;
    case "close": return 57;
    case "pipe2": return 59;
    case "getdents64": return 61;
    case "lseek": return 62;
    case "read": return 63;
    case "write": return 64;
    case "readv": return 65;
    case "writev": return 66;
    case "pread64": return 67;
    case "pwrite64": return 68;
    case "sendfile": return 71;
    case "pselect6": return 72;
    case "ppoll": return 73;
    case "signalfd4": return 74;
    case "splice": return 76;
    case "readlinkat": return 78;
    case "newfstatat": return 79;
    case "fstat": return 80;
    case "fsync": return 82;
    case "fdatasync": return 83;
    case "timerfd_create": return 85;
    case "timerfd_settime": return 86;
    case "timerfd_gettime": return 87;
    case "utimensat": return 88;
    case "exit": return 93;
    case "exit_group": return 94;
    case "waitid": return 95;
    case "set_tid_address": return 96;
    case "futex": return 98;
    case "set_robust_list": return 99;
    case "nanosleep": return 101;
    case "clock_gettime": return 113;
    case "clock_getres": return 114;
    case "clock_nanosleep": return 115;
    case "sched_yield": return 124;
    case "kill": return 129;
    case "tkill": return 130;
    case "tgkill": return 131;
    case "rt_sigaction": return 134;
    case "rt_sigprocmask": return 135;
    case "rt_sigreturn": return 139;
    case "uname": return 160;
    case "umask": return 166;
    case "prctl": return 167;
    case "gettimeofday": return 169;
    case "getpid": return 172;
    case "getppid": return 173;
    case "getuid": return 174;
    case "geteuid": return 175;
    case "getgid": return 176;
    case "getegid": return 177;
    case "gettid": return 178;
    case "socket": return 198;
    case "socketpair": return 199;
    case "bind": return 200;
    case "listen": return 201;
    case "accept": return 202;
    case "connect": return 203;
    case "getsockname": return 204;
    case "getpeername": return 205;
    case "sendto": return 206;
    case "recvfrom": return 207;
    case "setsockopt": return 208;
    case "getsockopt": return 209;
    case "shutdown": return 210;
    case "sendmsg": return 211;
    case "recvmsg": return 212;
    case "brk": return 214;
    case "munmap": return 215;
    case "mremap": return 216;
    case "clone": return 220;
    case "execve": return 221;
    case "mmap": return 222;
    case "mprotect": return 226;
    case "madvise": return 233;
    case "accept4": return 242;
    case "recvmmsg": return 243;
    case "wait4": return 260;
    case "prlimit64": return 261;
    case "sendmmsg": return 269;
    case "renameat2": return 276;
    case "seccomp": return 277;
    case "getrandom": return 278;
    case "copy_file_range": return 285;
    case "statx": return 291;
    case "rseq": return 293;
    case "clone3": return 435;
    case "epoll_pwait2": return 441;
    default: return null;
  }
}

/** Canonical Linux AArch64 (`asm-generic/unistd.h`) syscall number -> name table. */
function arm64SyscallNameForNumber(num: number): string | null {
  switch (num) {
    case 17: return "getcwd";
    case 19: return "eventfd2";
    case 20: return "epoll_create1";
    case 21: return "epoll_ctl";
    case 22: return "epoll_pwait";
    case 23: return "dup";
    case 24: return "dup3";
    case 25: return "fcntl";
    case 29: return "ioctl";
    case 34: return "mkdirat";
    case 35: return "unlinkat";
    case 36: return "symlinkat";
    case 37: return "linkat";
    case 38: return "renameat";
    case 43: return "statfs";
    case 44: return "fstatfs";
    case 45: return "truncate";
    case 46: return "ftruncate";
    case 48: return "faccessat";
    case 49: return "chdir";
    case 52: return "fchmod";
    case 53: return "fchmodat";
    case 56: return "openat";
    case 57: return "close";
    case 59: return "pipe2";
    case 61: return "getdents64";
    case 62: return "lseek";
    case 63: return "read";
    case 64: return "write";
    case 65: return "readv";
    case 66: return "writev";
    case 67: return "pread64";
    case 68: return "pwrite64";
    case 71: return "sendfile";
    case 72: return "pselect6";
    case 73: return "ppoll";
    case 74: return "signalfd4";
    case 76: return "splice";
    case 78: return "readlinkat";
    case 79: return "newfstatat";
    case 80: return "fstat";
    case 82: return "fsync";
    case 83: return "fdatasync";
    case 85: return "timerfd_create";
    case 86: return "timerfd_settime";
    case 87: return "timerfd_gettime";
    case 88: return "utimensat";
    case 93: return "exit";
    case 94: return "exit_group";
    case 95: return "waitid";
    case 96: return "set_tid_address";
    case 98: return "futex";
    case 99: return "set_robust_list";
    case 101: return "nanosleep";
    case 113: return "clock_gettime";
    case 114: return "clock_getres";
    case 115: return "clock_nanosleep";
    case 124: return "sched_yield";
    case 129: return "kill";
    case 130: return "tkill";
    case 131: return "tgkill";
    case 134: return "rt_sigaction";
    case 135: return "rt_sigprocmask";
    case 139: return "rt_sigreturn";
    case 160: return "uname";
    case 166: return "umask";
    case 167: return "prctl";
    case 169: return "gettimeofday";
    case 172: return "getpid";
    case 173: return "getppid";
    case 174: return "getuid";
    case 175: return "geteuid";
    case 176: return "getgid";
    case 177: return "getegid";
    case 178: return "gettid";
    case 198: return "socket";
    case 199: return "socketpair";
    case 200: return "bind";
    case 201: return "listen";
    case 202: return "accept";
    case 203: return "connect";
    case 204: return "getsockname";
    case 205: return "getpeername";
    case 206: return "sendto";
    case 207: return "recvfrom";
    case 208: return "setsockopt";
    case 209: return "getsockopt";
    case 210: return "shutdown";
    case 211: return "sendmsg";
    case 212: return "recvmsg";
    case 214: return "brk";
    case 215: return "munmap";
    case 216: return "mremap";
    case 220: return "clone";
    case 221: return "execve";
    case 222: return "mmap";
    case 226: return "mprotect";
    case 233: return "madvise";
    case 242: return "accept4";
    case 243: return "recvmmsg";
    case 260: return "wait4";
    case 261: return "prlimit64";
    case 269: return "sendmmsg";
    case 276: return "renameat2";
    case 277: return "seccomp";
    case 278: return "getrandom";
    case 285: return "copy_file_range";
    case 291: return "statx";
    case 293: return "rseq";
    case 435: return "clone3";
    case 441: return "epoll_pwait2";
    default: return null;
  }
}

export function linuxSyscallNumberForName(arch: ArchDescriptor, name: string): number | null {
  if (arch.id === "linux-x86_64") {
    return x64SyscallNumberForName(name);
  }
  if (arch.id === "linux-aarch64") {
    return arm64SyscallNumberForName(name);
  }
  return null;
}

export function linuxSyscallNameForNumber(arch: ArchDescriptor, num: number): string | null {
  if (arch.id === "linux-x86_64") {
    return x64SyscallNameForNumber(num);
  }
  if (arch.id === "linux-aarch64") {
    return arm64SyscallNameForNumber(num);
  }
  return null;
}

export type AllowedSyscallsValidation =
  | { ok: true; syscalls: string[] }
  | { ok: false; message: string };

/**
 * Validates a project's declared `allowed_syscalls` list against the target architecture's
 * canonical Linux syscall table. Fails closed on permanently forbidden syscalls, unknown
 * names, duplicates, or oversized lists.
 */
export function validateAllowedSyscalls(
  names: readonly string[],
  arch: ArchDescriptor,
): AllowedSyscallsValidation {
  if (names.length > MAX_ALLOWED_SYSCALLS) {
    return {
      ok: false,
      message:
        "allowed_syscalls lists " + String(names.length) + " entries, past the " +
        String(MAX_ALLOWED_SYSCALLS) + "-entry bound",
    };
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < names.length; i++) {
    const name = names[i] as string;
    if (isPermanentlyForbiddenSyscall(name)) {
      return {
        ok: false,
        message: 'syscall "' + name + '" is permanently forbidden in allowed_syscalls',
      };
    }
    if (name.length === 0 || linuxSyscallNumberForName(arch, name) === null) {
      return {
        ok: false,
        message: 'unknown syscall "' + name + '" in allowed_syscalls for target ' + arch.id,
      };
    }
    if (seen.has(name)) {
      return {
        ok: false,
        message: 'duplicate syscall "' + name + '" in allowed_syscalls',
      };
    }
    seen.add(name);
    out.push(name);
  }
  return { ok: true, syscalls: out };
}

/**
 * The raw `syscall` encoding is allowed in the pinned envelope and in an audited catalog
 * range that declares a syscall side effect. A catalog range with the audited mode but a
 * non-syscall side-effect class is not enough.
 */
export function allowsRawSyscall(span: SyscallSpan): boolean {
  if (span.kind === "envelope") {
    return true;
  }
  if (span.kind !== "catalog" || span.audited === false) {
    return false;
  }
  const declared = span.side_effect_class;
  return declared !== null && declared.startsWith("syscall:");
}

/** Every byte offset of a fixed byte pattern inside `bytes`, stepping by `stride`. */
export function findOpcodePattern(
  bytes: readonly number[],
  pattern: readonly number[],
  stride: number = 1,
): number[] {
  const found: number[] = [];
  const patLen = pattern.length;
  if (patLen === 0 || stride <= 0) {
    return found;
  }
  for (let i = 0; i + patLen <= bytes.length; i += stride) {
    let match = true;
    for (let j = 0; j < patLen; j++) {
      if ((bytes[i + j] as number) !== (pattern[j] as number)) {
        match = false;
        break;
      }
    }
    if (match) {
      found.push(i);
    }
  }
  return found;
}

/** Every byte offset of a two-byte opcode inside `bytes`. */
export function findOpcodePair(bytes: readonly number[], first: number, second: number): number[] {
  return findOpcodePattern(bytes, [first, second], 1);
}

type AuthoredSyscallAnalysis = {
  /** Per-span map from span-local decoded `syscall` instruction offset -> proved constant nr or null. */
  provedBySpan: Map<string, Map<number, number | null>>;
  /** Non-null when control flow or decoding prevents proving constant syscall numbers soundly. */
  globalBlockReason: string | null;
};

function isReturnInsn(insn: DecodedInsn): boolean {
  return (
    insn.opClass === "ret" ||
    insn.branchKind === "ret" ||
    insn.opName === "ret" ||
    insn.opName === "retaa" ||
    insn.opName === "retab"
  );
}

function writesRegister(arch: ArchDescriptor, canonicalReg: string, insn: DecodedInsn): boolean {
  if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === canonicalReg) {
    return true;
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    if (archNormalizeReg(arch, insn.writesRegs[i] as string) === canonicalReg) {
      return true;
    }
  }
  return false;
}

/**
 * True when `insn` can change the value of `reg`. Compare, test and bit-test name their operand
 * as a destination but write only flags, so reading the register is not changing it and must not
 * count as the register being written.
 */
function writesRegisterValue(arch: ArchDescriptor, canonicalReg: string, insn: DecodedInsn): boolean {
  if (writesRegister(arch, canonicalReg, insn) === false) {
    return false;
  }
  return insn.opName !== "cmp" && insn.opName !== "test" && insn.opName !== "bt" &&
    insn.opName !== "cmn" && insn.opName !== "tst";
}

/**
 * Baseline encoding guard for spans whose stack balance and return-slot disjointness were
 * already statically proved by `verifyLeaf`/`bounds.ts` (`verifiedReturnSafeSpans`): still
 * requires zero syscalls, plain return encodings, verified direct calls, and no uncertified
 * indirect branches when acting as a callee.
 */
function isVerifiedReturnEncodingSafe(
  insns: readonly DecodedInsn[],
  arch: ArchDescriptor,
  isSafeDirectCall?: (relTarget: number) => boolean,
  forbidIndirectBranch: boolean = false,
): boolean {
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "syscall") {
      return false;
    }
    if (insn.branchKind === "call") {
      if (
        isSafeDirectCall === undefined ||
        insn.branchTarget === null ||
        isSafeDirectCall(insn.branchTarget) === false
      ) {
        return false;
      }
      continue;
    }
    if (isReturnInsn(insn)) {
      if (arch.id === "linux-x86_64") {
        if (insn.opName !== "ret" || insn.bytesHex !== "c3") {
          return false;
        }
      } else if (arch.id === "linux-aarch64") {
        const isPlainRet = insn.opName === "ret" && insn.srcReg === "x30";
        const isPacRet = insn.opName === "retaa" || insn.opName === "retab";
        if (!isPlainRet && !isPacRet) {
          return false;
        }
      } else {
        return false;
      }
      continue;
    }
    if (
      forbidIndirectBranch &&
      (insn.opClass === "jmp_indirect" ||
        insn.opClass === "call_indirect" ||
        (insn.opClass === "branch" && insn.branchTarget === null))
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Returns true only when an audited catalog syscall primitive provably preserves the hardware
 * return address established by a direct `call` / `bl` at offset 0. Unlike `isPureReturnSafeBody`,
 * audited primitives are permitted to execute their audited `syscall` / `svc #0` instructions,
 * but they must never invoke another function, emit a non-standard `ret`, overwrite `x30`
 * (AArch64), or switch to a caller-populated child stack (`syscall:clone`).
 */
function isAuditedReturnSafeBody(
  insns: readonly DecodedInsn[],
  span: SyscallSpan,
  arch: ArchDescriptor,
  verifiedCloneCallSites: boolean = false,
): boolean {
  if (span.side_effect_class === "syscall:clone") {
    if (!(verifiedCloneCallSites === true && span.audited === true)) {
      return false;
    }
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i] as DecodedInsn;
      if (insn.branchKind === "call" || insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") {
        return false;
      }
      if (isReturnInsn(insn)) {
        if (arch.id === "linux-x86_64" && (insn.opName !== "ret" || insn.bytesHex !== "c3")) {
          return false;
        }
        if (arch.id === "linux-aarch64" && (insn.opName !== "ret" || insn.srcReg !== "x30")) {
          return false;
        }
      }
    }
    return true;
  }
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.branchKind === "call") {
      return false;
    }
    if (isReturnInsn(insn)) {
      if (arch.id === "linux-x86_64") {
        if (insn.opName !== "ret" || insn.bytesHex !== "c3") {
          return false;
        }
      } else if (arch.id === "linux-aarch64") {
        if (insn.opName !== "ret" || insn.srcReg !== "x30") {
          return false;
        }
      } else {
        return false;
      }
      continue;
    }
    if (arch.id === "linux-aarch64") {
      if (writesRegister(arch, "x30", insn)) {
        return false;
      }
    }
  }
  return true;
}

function isIndirectControlFlow(insn: DecodedInsn): boolean {
  if (insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") {
    return true;
  }
  if (
    (insn.branchKind === "jmp" || insn.branchKind === "call") &&
    insn.branchTarget === null
  ) {
    return true;
  }
  // AArch64 `ret Xn` with a non-LR register (`x30`) is an arbitrary register jump.
  if (insn.opName === "ret" && insn.srcReg !== null && insn.srcReg !== "x30") {
    return true;
  }
  return false;
}

function writesSyscallRegister(arch: ArchDescriptor, syscallReg: string, insn: DecodedInsn): boolean {
  if (insn.branchKind === "call") {
    return true;
  }
  return writesRegisterValue(arch, syscallReg, insn);
}

function nextSyscallConst(
  arch: ArchDescriptor,
  syscallReg: string,
  insn: DecodedInsn,
  current: number | null,
): number | null {
  if (writesSyscallRegister(arch, syscallReg, insn) === false) {
    return current;
  }
  // Only full 32-bit (zero-extending to 64-bit) or full 64-bit register writes can establish a
  // known 64-bit syscall number. Partial 8-bit or 16-bit writes leave upper bits unknown.
  if (
    insn.memAccess.length > 0 ||
    insn.dstReg === null ||
    archNormalizeReg(arch, insn.dstReg) !== syscallReg ||
    (insn.dstSubReg !== "low32" && insn.dstSubReg !== "full64")
  ) {
    return null;
  }
  if (arch.id === "linux-x86_64") {
    if (
      insn.opName === "mov" &&
      insn.srcReg === null &&
      insn.immediate !== null &&
      Number.isSafeInteger(insn.immediate) &&
      insn.immediate >= 0 &&
      insn.immediate <= 0xffff
    ) {
      return insn.immediate;
    }
    if (
      (insn.opName === "xor" || insn.opName === "sub") &&
      insn.srcReg !== null &&
      insn.immediate === null &&
      archNormalizeReg(arch, insn.srcReg) === syscallReg &&
      insn.srcSubReg === insn.dstSubReg
    ) {
      return 0;
    }
    return null;
  }
  if (arch.id === "linux-aarch64") {
    const noSrc2Mod = insn.src2Modifier === null || insn.src2Modifier === undefined;
    if (
      (insn.opName === "movz" || insn.opName === "mov") &&
      insn.srcReg === null &&
      insn.srcReg2 === null &&
      insn.operandModifier === false &&
      noSrc2Mod &&
      insn.immediate !== null &&
      Number.isSafeInteger(insn.immediate) &&
      insn.immediate >= 0 &&
      insn.immediate <= 0xffff
    ) {
      return insn.immediate;
    }
    if (
      (insn.opName === "mov" || insn.opName === "orr") &&
      (insn.srcReg === "xzr" || insn.srcReg === "wzr") &&
      insn.srcReg2 === null &&
      insn.immediate === null &&
      insn.operandModifier === false &&
      noSrc2Mod
    ) {
      return 0;
    }
    if (
      (insn.opName === "eor" || insn.opName === "sub") &&
      insn.srcReg !== null &&
      insn.srcReg2 !== null &&
      insn.srcReg === insn.srcReg2 &&
      insn.immediate === null &&
      insn.operandModifier === false &&
      noSrc2Mod
    ) {
      return 0;
    }
    return null;
  }
  return null;
}

const SYSCALL_CONST_UNREACHABLE = -2;
const SYSCALL_CONST_TOP = -1;

function joinSyscallConst(a: number, b: number): number {
  if (a === SYSCALL_CONST_UNREACHABLE) return b;
  if (b === SYSCALL_CONST_UNREACHABLE) return a;
  return a === b ? a : SYSCALL_CONST_TOP;
}

/**
 * 3-level Kildall (1973) CFG constant propagation for the syscall-number register (`rax` on
 * x86-64, `x8` on AArch64) over an executable span's decoded instructions.
 *
 * Lattice: `UNREACHABLE (-2) ⊑ CONST(c >= 0) ⊑ TOP (-1)` (height 2 -> guaranteed O(N + E)
 * termination). Every external entry point (offset 0, `allowed_edges`, `e_entry`, and any
 * cross-span branch/call target) is seeded with `TOP` so no external entry can bypass constant
 * setup. Unreachable `syscall` / `svc #0` sites stay unproved (`null`, fail closed).
 */
function proveSpanSyscallConstantsKildall(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  byteLength: number,
  externalEntryOffsets: ReadonlySet<number>,
  jumpTargetsByJmpOffset?: ReadonlyMap<number, readonly number[]> | null,
): {
  readonly inConst: Int32Array;
  readonly provedByOffset: Map<number, number | null>;
} {
  const n = insns.length;
  const inConst = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    inConst[i] = SYSCALL_CONST_UNREACHABLE;
  }
  const provedByOffset = new Map<number, number | null>();
  if (n === 0) {
    return { inConst, provedByOffset };
  }

  const syscallReg = arch.id === "linux-aarch64" ? "x8" : "rax";
  const indexOf = new Map<number, number>();
  for (let i = 0; i < n; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  const succ: number[][] = new Array<number[]>(n);
  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    const out: number[] = [];
    if (insn.opClass === "jmp_indirect") {
      const targets = jumpTargetsByJmpOffset?.get(insn.offset);
      if (targets !== undefined) {
        for (let t = 0; t < targets.length; t++) {
          const tIdx = indexOf.get(targets[t] as number);
          if (tIdx !== undefined && out.indexOf(tIdx) < 0) {
            out.push(tIdx);
          }
        }
      }
    } else {
      if (insn.branchTarget !== null && insn.branchKind !== "call") {
        if (insn.branchTarget >= 0 && insn.branchTarget < byteLength) {
          const tIdx = indexOf.get(insn.branchTarget);
          if (tIdx !== undefined && out.indexOf(tIdx) < 0) {
            out.push(tIdx);
          }
        }
      }
      const stops =
        insn.terminates ||
        insn.branchKind === "jmp" ||
        isReturnInsn(insn);
      if (!stops && i + 1 < n && out.indexOf(i + 1) < 0) {
        out.push(i + 1);
      }
    }
    succ[i] = out;
  }

  const inQueue = new Uint8Array(n);
  const worklist: number[] = [];
  const propagate = (idx: number, val: number): void => {
    const prev = inConst[idx] as number;
    const nextVal = joinSyscallConst(prev, val);
    if (nextVal !== prev) {
      inConst[idx] = nextVal;
      if (inQueue[idx] === 0) {
        inQueue[idx] = 1;
        worklist.push(idx);
      }
    }
  };

  propagate(0, SYSCALL_CONST_TOP);
  for (const off of externalEntryOffsets) {
    const idx = indexOf.get(off);
    if (idx !== undefined) {
      propagate(idx, SYSCALL_CONST_TOP);
    }
  }

  for (let head = 0; head < worklist.length; head++) {
    const i = worklist[head] as number;
    inQueue[i] = 0;
    const cur = inConst[i] as number;
    if (cur === SYSCALL_CONST_UNREACHABLE) continue;
    const insn = insns[i] as DecodedInsn;
    let outVal: number;
    if (insn.opClass === "syscall") {
      // Every syscall clobbers the return register / requires reloading before any subsequent syscall.
      outVal = SYSCALL_CONST_TOP;
    } else {
      const next = nextSyscallConst(arch, syscallReg, insn, cur >= 0 ? cur : null);
      outVal = next !== null ? next : SYSCALL_CONST_TOP;
    }
    const edges = succ[i] as number[];
    for (let e = 0; e < edges.length; e++) {
      propagate(edges[e] as number, outVal);
    }
  }

  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "syscall") {
      const v = inConst[i] as number;
      provedByOffset.set(insn.offset, v >= 0 ? v : null);
    }
  }

  return { inConst, provedByOffset };
}

/**
 * True only when `insn` provably writes zero to the whole of `reg`. A move from the register
 * itself is a no-op, not a zero, so it is refused here along with any other form that leaves the
 * previous value in place.
 */
function zeroesRegister(arch: ArchDescriptor, reg: string, insn: DecodedInsn): boolean {
  if (insn.memAccess.length > 0) return false;
  if (insn.dstReg === null || archNormalizeReg(arch, insn.dstReg) !== reg) return false;
  const fullWidth = insn.dstSubReg === "low32" || insn.dstSubReg === "full64";
  if (!fullWidth) return false;
  if (arch.id === "linux-x86_64") {
    if (insn.opName === "mov" && insn.srcReg === null && insn.immediate === 0) {
      return true;
    }
    /* Only a 32- or 64-bit self-xor or self-sub zeroes the whole register. `xor sil,sil` leaves
     * the upper 56 bits of rsi in place, so it proves nothing about the act argument. */
    return (
      (insn.opName === "xor" || insn.opName === "sub") &&
      insn.srcReg !== null &&
      archNormalizeReg(arch, insn.srcReg) === reg &&
      insn.srcSubReg === insn.dstSubReg &&
      insn.immediate === null
    );
  }
  if (arch.id === "linux-aarch64") {
    const noSrc2Mod = insn.src2Modifier === null || insn.src2Modifier === undefined;
    if (insn.operandModifier === true || !noSrc2Mod) return false;
    if ((insn.opName === "movz" || insn.opName === "mov") && insn.srcReg === null && insn.srcReg2 === null && insn.immediate === 0) {
      return true;
    }
    if ((insn.opName === "mov" || insn.opName === "orr") && (insn.srcReg === "xzr" || insn.srcReg === "wzr") && insn.srcReg2 === null && insn.immediate === null) {
      return true;
    }
    if (
      (insn.opName === "eor" || insn.opName === "sub") &&
      insn.srcReg !== null &&
      insn.srcReg2 !== null &&
      insn.srcReg === insn.srcReg2 &&
      insn.immediate === null
    ) {
      return true;
    }
  }
  return false;
}

function evalLocalRegConst(
  arch: ArchDescriptor,
  regName: string,
  consts: ReadonlyMap<string, number>,
): number | null {
  if (arch.id === "linux-aarch64" && (regName === "xzr" || regName === "wzr")) {
    return 0;
  }
  const canonical = archNormalizeReg(arch, regName);
  const val = consts.get(canonical);
  return val === undefined ? null : val;
}

function checkRoDataSigactionHandler(
  roRegions: readonly RoDataRegion[] | null | undefined,
  targetVa: number,
): "safe" | "code_address" | "unplaced" {
  if (roRegions === undefined || roRegions === null) {
    return "unplaced";
  }
  for (let r = 0; r < roRegions.length; r++) {
    const reg = roRegions[r] as RoDataRegion;
    if (targetVa >= reg.va && targetVa + 8 <= reg.va + reg.bytes.length) {
      const off = targetVa - reg.va;
      const b0 = reg.bytes[off] as number;
      for (let k = 1; k < 8; k++) {
        if ((reg.bytes[off + k] as number) !== 0) {
          return "code_address";
        }
      }
      return b0 === 0 || b0 === 1 ? "safe" : "code_address";
    }
  }
  return "unplaced";
}

/**
 * `rt_sigaction` can name an entry point the rest of the policy never sees: a handler address is
 * data, not a branch, so the kernel can start executing at any instruction with the interrupted
 * registers. On x86-64 that is `rax = 0` at the handler, which would run an approved `read` site
 * where the verifier proved `write`. A handler is accepted only when the act argument is null,
 * points into a verified read-only `.rodata` struct whose 8-byte `sa_handler` is SIG_DFL (0) or
 * SIG_IGN (1), or points to a stack/frame slot (`rbp`/`rsp` on x86-64, `sp`/`x29` on AArch64)
 * whose 8-byte `sa_handler` is proved written with constant 0 or 1 in the same basic block.
 */
function sigactionHandlerProblem(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  syscallIndex: number,
  leaders: ReadonlySet<number>,
  spanVaddr: number,
  roRegions?: readonly RoDataRegion[],
  allowRoDataSigaction: boolean = true,
): string | null {
  let blockStart = syscallIndex;
  while (blockStart > 0 && leaders.has((insns[blockStart] as DecodedInsn).offset) === false) {
    blockStart--;
  }

  // Forward local constant & AArch64 `adrp` page-base tracking across [blockStart, syscallIndex).
  const blockLen = syscallIndex - blockStart;
  const constsBefore: Map<string, number>[] = new Array<Map<string, number>>(blockLen);
  const pageBaseBefore: Map<string, number>[] = new Array<Map<string, number>>(blockLen);
  const curConsts = new Map<string, number>();
  const curPageBase = new Map<string, number>();

  for (let i = blockStart; i < syscallIndex; i++) {
    const relIdx = i - blockStart;
    constsBefore[relIdx] = new Map<string, number>(curConsts);
    pageBaseBefore[relIdx] = new Map<string, number>(curPageBase);
    const insn = insns[i] as DecodedInsn;

    if (insn.branchKind === "call" || insn.opClass === "syscall") {
      curConsts.clear();
      curPageBase.clear();
      continue;
    }

    if (
      arch.id === "linux-aarch64" &&
      insn.opClass === "adr" &&
      insn.opName === "adrp" &&
      insn.dstReg !== null &&
      insn.immediate !== null
    ) {
      const dst = archNormalizeReg(arch, insn.dstReg);
      curConsts.delete(dst);
      curPageBase.set(dst, arm64AdrpPageVa(spanVaddr + insn.offset, insn.immediate));
      continue;
    }

    let definedReg: string | null = null;
    let definedConst: number | null = null;
    if (
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      (insn.dstSubReg === "low32" || insn.dstSubReg === "full64")
    ) {
      const dst = archNormalizeReg(arch, insn.dstReg);
      if (writesRegisterValue(arch, dst, insn)) {
        definedReg = dst;
        const direct = nextSyscallConst(arch, dst, insn, curConsts.get(dst) ?? null);
        if (direct !== null) {
          definedConst = direct;
        } else if (
          insn.opName === "mov" &&
          insn.srcReg !== null &&
          insn.srcReg2 === null &&
          insn.immediate === null &&
          insn.operandModifier !== true &&
          (insn.src2Modifier === null || insn.src2Modifier === undefined) &&
          (insn.srcSubReg === insn.dstSubReg ||
            (arch.id === "linux-aarch64" && (insn.srcReg === "xzr" || insn.srcReg === "wzr")))
        ) {
          definedConst = evalLocalRegConst(arch, insn.srcReg, curConsts);
        }
      }
    }

    // Invalidate all registers written by this instruction before recording any proved constant.
    if (insn.dstReg !== null) {
      const cDst = archNormalizeReg(arch, insn.dstReg);
      if (writesRegisterValue(arch, cDst, insn)) {
        curConsts.delete(cDst);
        curPageBase.delete(cDst);
      }
    }
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const cReg = archNormalizeReg(arch, insn.writesRegs[w] as string);
      if (writesRegisterValue(arch, cReg, insn)) {
        curConsts.delete(cReg);
        curPageBase.delete(cReg);
      }
    }
    if (definedReg !== null && definedConst !== null) {
      curConsts.set(definedReg, definedConst);
    }
  }

  const actReg = arch.id === "linux-aarch64" ? "x1" : "rsi";
  let actIdx = -1;
  for (let i = syscallIndex - 1; i >= blockStart; i--) {
    const insn = insns[i] as DecodedInsn;
    if (writesRegisterValue(arch, actReg, insn)) {
      actIdx = i;
      break;
    }
  }
  if (actIdx < 0) {
    return "rt_sigaction act argument is not set in the same basic block";
  }

  const actInsn = insns[actIdx] as DecodedInsn;
  const actRelIdx = actIdx - blockStart;

  // 1. Null `act` argument (only queries old handler, installs nothing).
  if (zeroesRegister(arch, actReg, actInsn)) {
    return null;
  }
  if (curConsts.get(actReg) === 0) {
    return null;
  }

  // 2. Read-only `.rodata` `struct sigaction` pointer (`lea rsi, [rip + disp]`, `adr`, `adrp + add`).
  let roTargetVa: number | null = null;
  if (arch.id === "linux-x86_64") {
    // Require a full 64-bit destination (`rsi`, never narrow 32-bit `esi` which truncates RIP in hardware).
    if (
      actInsn.opName === "lea" &&
      actInsn.opWidth === 64 &&
      actInsn.dstSubReg === "full64" &&
      actInsn.memAccess.length === 1
    ) {
      const mem = actInsn.memAccess[0] as MemAccess;
      if (mem.ripRelative) {
        roTargetVa = spanVaddr + actInsn.offset + actInsn.length + mem.disp;
      }
    }
  } else if (arch.id === "linux-aarch64") {
    if (actInsn.opClass === "adr" && actInsn.opName === "adr" && actInsn.immediate !== null) {
      roTargetVa = spanVaddr + actInsn.offset + actInsn.immediate;
    } else if (
      actInsn.opName === "add" &&
      actInsn.opWidth === 64 &&
      actInsn.dstSubReg === "full64" &&
      actInsn.srcReg !== null &&
      actInsn.srcReg2 === null &&
      actInsn.immediate !== null &&
      actInsn.operandModifier !== true
    ) {
      const srcBase = archNormalizeReg(arch, actInsn.srcReg);
      const pageVa = (pageBaseBefore[actRelIdx] as Map<string, number>).get(srcBase);
      if (pageVa !== undefined) {
        roTargetVa = pageVa + actInsn.immediate;
      }
    }
  }
  if (roTargetVa !== null) {
    if (!allowRoDataSigaction) {
      return "rt_sigaction reads struct sigaction from .rodata while syscall policy permits remapping read-only pages writable";
    }
    const verdict = checkRoDataSigactionHandler(roRegions, roTargetVa);
    if (verdict === "safe") {
      return null;
    }
    if (verdict === "code_address") {
      return "rt_sigaction registers a code address as a signal handler, which would enter an approved syscall site with unverified registers";
    }
    return "rt_sigaction registers a signal handler this verifier cannot place, so the handler could enter an approved syscall site with unverified registers";
  }

  // 3. Stack/frame-relative `struct sigaction` (`rbp`/`rsp` on x86-64; `sp`/`x29` on AArch64).
  let frameBase: string | null = null;
  let frameSlot: number | null = null;
  if (arch.id === "linux-x86_64") {
    // Require a full 64-bit destination (`rsi`, never narrow 32-bit `esi` which truncates the stack address).
    if (
      actInsn.opName === "lea" &&
      actInsn.opWidth === 64 &&
      actInsn.dstSubReg === "full64" &&
      actInsn.memAccess.length === 1
    ) {
      const mem = actInsn.memAccess[0] as MemAccess;
      if ((mem.base === "rbp" || mem.base === "rsp") && mem.index === null && mem.scale === 1) {
        frameBase = mem.base;
        frameSlot = mem.disp;
      }
    } else if (
      actInsn.opName === "mov" &&
      actInsn.memAccess.length === 0 &&
      actInsn.dstSubReg === "full64" &&
      actInsn.srcSubReg === "full64" &&
      actInsn.srcReg !== null
    ) {
      const src = archNormalizeReg(arch, actInsn.srcReg);
      if (src === "rbp" || src === "rsp") {
        frameBase = src;
        frameSlot = 0;
      }
    }
  } else if (arch.id === "linux-aarch64") {
    if (
      actInsn.memAccess.length === 0 &&
      actInsn.opWidth === 64 &&
      actInsn.srcReg !== null &&
      actInsn.srcReg2 === null &&
      actInsn.operandModifier !== true
    ) {
      const src = archNormalizeReg(arch, actInsn.srcReg);
      if (src === "sp" || src === "x29") {
        if (actInsn.opName === "mov" && actInsn.immediate === null) {
          frameBase = src;
          frameSlot = 0;
        } else if ((actInsn.opName === "add" || actInsn.opName === "sub") && actInsn.immediate !== null) {
          frameBase = src;
          frameSlot = actInsn.opName === "sub" ? -actInsn.immediate : actInsn.immediate;
        }
      }
    }
  }

  if (frameBase === null || frameSlot === null) {
    return "rt_sigaction registers a signal handler this verifier cannot place, so the handler could enter an approved syscall site with unverified registers";
  }

  const modifiesFrameBase = (insn: DecodedInsn): boolean => {
    if (writesRegisterValue(arch, frameBase as string, insn)) {
      return true;
    }
    if ((frameBase === "rsp" || frameBase === "sp") && insn.stackDelta !== 0) {
      return true;
    }
    return false;
  };

  /* The handler field is addressed as a displacement from `frameBase`, so `frameBase` must not
   * move after `act` is formed (nor between the handler store and `act`). */
  for (let i = actIdx + 1; i < syscallIndex; i++) {
    if (modifiesFrameBase(insns[i] as DecodedInsn)) {
      return "rt_sigaction call changes " + frameBase + " in its basic block, so the handler displacement names another address";
    }
  }

  const slot: number = frameSlot;
  const fieldEnd: number = slot + 8;
  let handler: number | null = null;
  let found = false;
  let baseChangedBeforeStore = false;

  for (let i = syscallIndex - 1; i >= blockStart; i--) {
    const insn = insns[i] as DecodedInsn;
    // Only AArch64 `sp` pre-indexed writeback carries an exact `stackDelta === immediate`;
    // refuse writeback stores on non-SP bases (e.g. `x29`) so `stackDelta === 0` can never
    // mismodel the stored offset.
    const isPreIndexedSpWrite =
      i <= actIdx &&
      frameBase === "sp" &&
      insn.writeback === "pre" &&
      insn.stackDelta !== 0 &&
      insn.immediate === insn.stackDelta &&
      insn.memAccess.length > 0 &&
      insn.memAccess[0]!.base !== null &&
      archNormalizeReg(arch, insn.memAccess[0]!.base) === "sp";

    // A non-SP-pre-indexed write to `frameBase` before `actIdx` means any earlier store addressed a
    // different frame base; stop scanning so earlier stores cannot prove this slot.
    if (i < actIdx && !isPreIndexedSpWrite && modifiesFrameBase(insn)) {
      baseChangedBeforeStore = true;
      break;
    }

    const hasDisallowedWriteback =
      (insn.writeback === "pre" || insn.writeback === "post") && !isPreIndexedSpWrite;

    for (let m = 0; m < insn.memAccess.length; m++) {
      const mem = insn.memAccess[m] as MemAccess;
      /* A plain store replaces the field, so it can be read as the value it writes. A
       * read-modify-write reads the previous value and puts something else there, so it never
       * proves the field's value and is refused below. A read alone leaves the field alone. */
      const plainStore = mem.kind === "write";
      if (mem.kind === "read") continue;
      const memBase = mem.base !== null ? archNormalizeReg(arch, mem.base) : null;
      if (insn.segPrefix !== undefined) {
        return "rt_sigaction sa_handler slot may be rewritten through a segment-prefixed store";
      }
      if (memBase === frameBase && mem.index === null && mem.scale === 1 && !hasDisallowedWriteback) {
        const effDisp = isPreIndexedSpWrite ? mem.disp - insn.stackDelta : mem.disp;
        const start = effDisp;
        const end = effDisp + (mem.width > 0 ? mem.width : 8);
        if (start >= fieldEnd || end <= slot) continue;
        /* Any write that lands inside the eight-byte sa_handler field decides its value, so a
         * partial store, an overlapping store, or a read-modify-write is refused instead of
         * skipped. Only one plain full-width store of constant 0 or 1 at the field's start
         * proves SIG_DFL or SIG_IGN. */
        if (plainStore === false) {
          return "rt_sigaction sa_handler field is rewritten by a read-modify-write";
        }
        if (start !== slot || mem.width !== 8) {
          return "rt_sigaction sa_handler field is written by a partial or overlapping store";
        }
        const localConsts = constsBefore[i - blockStart] as Map<string, number>;
        let val: number | null = null;
        if (arch.id === "linux-x86_64") {
          if (insn.opName === "mov" && insn.srcReg === null && insn.immediate !== null) {
            val = insn.immediate;
          } else if (insn.opName === "mov" && insn.srcReg !== null && insn.srcSubReg === "full64") {
            val = evalLocalRegConst(arch, insn.srcReg, localConsts);
          }
        } else if (arch.id === "linux-aarch64") {
          if ((insn.opName === "str" || insn.opName === "stur") && insn.opClass === "mov" && insn.srcReg !== null) {
            val = evalLocalRegConst(arch, insn.srcReg, localConsts);
          } else if ((insn.opName === "stp" || insn.opName === "stnp") && insn.opClass === "mov") {
            const regForAccess = m === 0 ? insn.srcReg : insn.srcReg2;
            if (regForAccess !== null) {
              val = evalLocalRegConst(arch, regForAccess, localConsts);
            }
          }
        }
        if (val === null) {
          return "rt_sigaction registers a signal handler this verifier cannot place, so the handler could enter an approved syscall site with unverified registers";
        }
        handler = val;
        found = true;
        break;
      }
      /* A store closer to the call than the handler store could rewrite the slot after it. */
      if (memBase === frameBase && mem.index !== null) {
        return "rt_sigaction sa_handler slot may be rewritten through an indexed frame address";
      }
      if (memBase === "rsp" || memBase === "sp") {
        return "rt_sigaction sa_handler slot may be rewritten through the stack pointer";
      }
      if (memBase !== "rip") {
        return "rt_sigaction sa_handler slot may be rewritten through an unknown base register";
      }
    }
    if (found) break;
    if (isPreIndexedSpWrite) {
      // Pre-indexed store moved `sp` right before storing, so earlier stores addressed another stack base.
      baseChangedBeforeStore = true;
      break;
    }
  }
  if (found === false) {
    if (baseChangedBeforeStore) {
      return "rt_sigaction call changes " + frameBase + " in its basic block, so the handler displacement names another address";
    }
    return "rt_sigaction sa_handler is not written in the same basic block";
  }
  if (handler !== 0 && handler !== 1) {
    return "rt_sigaction registers a code address as a signal handler, which would enter an approved syscall site with unverified registers";
  }
  return null;
}

/**
 * True for the two spans whose bytes are trusted: the pinned startup envelope, audited by its
 * digest, and a catalog bundle audited as a syscall primitive. Code outside one may enter it
 * only at its first byte, where the audited path begins.
 */
function isTrustedSpan(span: SyscallSpan): boolean {
  return span.kind === "envelope" || (span.kind === "catalog" && span.audited);
}

type CertifiedJumpReachability = {
  readonly maxCertifiedRel: number;
  readonly indexOf: ReadonlyMap<number, number>;
  readonly canReach: Uint8Array;
};

/**
 * Precomputes O(1) interior-entry reachability to any certified indirect jump offset in
 * `certifiedRels` once per span via a single O(N) reverse-CFG BFS.
 */
function buildCertifiedJumpReachability(
  insns: readonly DecodedInsn[],
  certifiedRels: ReadonlySet<number>,
): CertifiedJumpReachability {
  let maxCertifiedRel = -1;
  for (const r of certifiedRels) {
    if (r > maxCertifiedRel) maxCertifiedRel = r;
  }
  const n = insns.length;
  const indexOf = new Map<number, number>();
  for (let i = 0; i < n; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }
  const preds: number[][] = new Array<number[]>(n);
  for (let i = 0; i < n; i++) {
    preds[i] = [];
  }
  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.branchTarget !== null) {
      const tIdx = indexOf.get(insn.branchTarget);
      if (tIdx !== undefined) {
        preds[tIdx]!.push(i);
      }
    }
    const stops =
      insn.terminates ||
      insn.branchKind === "jmp" ||
      insn.opClass === "jmp_indirect" ||
      isReturnInsn(insn);
    if (stops === false && i + 1 < n) {
      preds[i + 1]!.push(i);
    }
  }
  const canReach = new Uint8Array(n);
  const queue: number[] = [];
  for (const r of certifiedRels) {
    const idx = indexOf.get(r);
    if (idx !== undefined && canReach[idx] === 0) {
      canReach[idx] = 1;
      queue.push(idx);
    }
  }
  for (let q = 0; q < queue.length; q++) {
    const idx = queue[q]!;
    const pList = preds[idx]!;
    for (let p = 0; p < pList.length; p++) {
      const predIdx = pList[p]!;
      if (canReach[predIdx] === 0) {
        canReach[predIdx] = 1;
        queue.push(predIdx);
      }
    }
  }
  return { maxCertifiedRel, indexOf, canReach };
}

/**
 * Returns true if entering a span at interior instruction offset `startRel > 0` lands on or
 * before any certified indirect jump offset, or can reach one via intra-span control flow.
 */
function reachesCertifiedJump(
  info: CertifiedJumpReachability,
  startRel: number,
): boolean {
  if (startRel <= info.maxCertifiedRel) {
    return true;
  }
  const startIdx = info.indexOf.get(startRel);
  if (startIdx === undefined) {
    return true;
  }
  return info.canReach[startIdx] === 1;
}

/**
 * Decodes an AArch64 pinned startup envelope word-by-word when the full-span leaf decoder
 * rejects an SVE feature-probe instruction (such as `rdvl` in `op0 === 0b0010`).
 *
 * Every undecoded 32-bit word is accepted ONLY if it falls strictly inside the A64 SVE
 * encoding space (`((word >>> 25) & 0xf) === 0x2`), which contains zero branches, calls,
 * returns, or exception-generating instructions; any other undecoded word fails closed (`null`).
 */
function decodeArm64GatedEnvelopeWords(
  arch: ArchDescriptor,
  bytes: readonly number[],
): DecodedInsn[] | null {
  if (arch.id !== "linux-aarch64" || bytes.length === 0 || bytes.length % 4 !== 0) {
    return null;
  }
  const out: DecodedInsn[] = [];
  for (let off = 0; off < bytes.length; off += 4) {
    const b0 = bytes[off] as number;
    const b1 = bytes[off + 1] as number;
    const b2 = bytes[off + 2] as number;
    const b3 = bytes[off + 3] as number;
    const dec = decodeForArch(arch, [b0, b1, b2, b3]);
    if (dec.ok) {
      if (dec.insns.length !== 1) return null;
      const insn = dec.insns[0] as DecodedInsn;
      out.push({
        ...insn,
        offset: off,
        branchTarget: insn.branchTarget !== null ? insn.branchTarget + off : null,
      });
    } else {
      const word = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
      const op0 = (word >>> 25) & 0xf;
      if (op0 !== 0x2) {
        return null;
      }
    }
  }
  return out;
}

function policyAllowsWritableRemap(
  allowedSet: ReadonlySet<string>,
  ordered: readonly SyscallSpan[],
  arch: ArchDescriptor,
  provedTrustedBySpan: ReadonlyMap<string, ReadonlyMap<number, number | null>>,
): boolean {
  if (allowedSet.has("mmap") || allowedSet.has("mprotect") || allowedSet.has("mremap")) {
    return true;
  }
  for (let s = 0; s < ordered.length; s++) {
    const span = ordered[s]!;
    if (!isTrustedSpan(span)) continue;
    const cls = span.side_effect_class;
    if (cls !== "syscall:mprotect" && cls !== "syscall:mmap_rw") continue;
    const proved = provedTrustedBySpan.get(span.span_id);
    if (proved === undefined || proved.size === 0) return true;
    for (const num of proved.values()) {
      if (num === null) return true;
      const name = linuxSyscallNameForNumber(arch, num);
      if (name === "mmap" || name === "mprotect" || name === "mremap") {
        return true;
      }
    }
  }
  return false;
}

/**
 * Decodes every authored span and proves constant syscall numbers across the intra-span CFG via
 * 3-level Kildall (1973) constant propagation. Fails closed on decode errors, uncertified indirect
 * control flow, return-slot violations, or interior branch targets.
 */
function analyzeAuthoredSyscalls(
  ordered: readonly SyscallSpan[],
  arch: ArchDescriptor,
  entryVaddr: number | undefined,
  proveConstants: boolean,
  certifiedIndirectJumpOffsets?: ReadonlySet<number>,
  decodeMemo?: SpanDecodeMemo,
  standaloneMode: boolean = false,
  verifiedCloneCallSites: boolean = false,
  verifiedCloneWorkerEntryVas?: ReadonlySet<number>,
  extraContext?: SyscallPolicyExtraContext,
  canRemapReadOnlyWritable: boolean = false,
): AuthoredSyscallAnalysis {
  const certifiedIndirectJumpTargets = extraContext?.certifiedIndirectJumpTargets;
  const roRegions = extraContext?.roRegions;
  const verifiedReturnSafeSpans = extraContext?.verifiedReturnSafeSpans;
  const returnSlotProfile: LeafProfile =
    extraContext?.profile ??
    (arch.id === "linux-aarch64" ? FUNC_ARM64_V2_PROFILE : FUNC_V2_PROFILE);
  void standaloneMode;
  const provedBySpan = new Map<string, Map<number, number | null>>();
  const startsBySpan = new Map<string, Set<number>>();
  const opaqueSpans = new Set<string>();
  const decodedAuthored: { span: SyscallSpan; insns: readonly DecodedInsn[]; starts: Set<number> }[] = [];
  const decodedExternal: { span: SyscallSpan; insns: readonly DecodedInsn[]; starts: Set<number> }[] = [];
  const allDecoded: { span: SyscallSpan; insns: readonly DecodedInsn[]; firstRetOffset: number | null }[] = [];
  const untrustedIndirectSites: { span: SyscallSpan; insn: DecodedInsn }[] = [];
  const certifiedRelsBySpan = new Map<string, Set<number>>();
  /* A trusted span holds an audited syscall site, so an unresolved transfer is worth refusing
   * even when no authored syscall is allowed: the transfer can land on that site with the
   * registers the audit never described. An image with no trusted span has no such site. */
  let hasTrustedSpan = false;
  for (let s = 0; s < ordered.length; s++) {
    if (isTrustedSpan(ordered[s] as SyscallSpan)) {
      hasTrustedSpan = true;
      break;
    }
  }

  for (let s = 0; s < ordered.length; s++) {
    const span = ordered[s] as SyscallSpan;
    if (span.kind === "padding") {
      continue;
    }
    const decoded = decodeSpanMemoized(decodeMemo, arch, span.file_offset, span.bytes);
    let spanInsns: readonly DecodedInsn[];
    if (decoded.ok === false) {
      const envFallback =
        span.kind === "envelope" && arch.id === "linux-aarch64"
          ? decodeArm64GatedEnvelopeWords(arch, span.bytes)
          : null;
      if (envFallback !== null) {
        spanInsns = envFallback;
      } else {
        /* An audit-free image is already refused at the image layer for bytes that do not decode,
         * so the structural pass records the span as opaque and refuses only a branch into it. */
        if (proveConstants) {
          return {
            provedBySpan,
            globalBlockReason: span.kind + " span " + span.span_id + " failed to decode: " + decoded.message,
          };
        }
        opaqueSpans.add(span.span_id);
        allDecoded.push({ span, insns: [], firstRetOffset: null });
        continue;
      }
    } else {
      spanInsns = decoded.insns;
    }
    const starts = new Set<number>();
    let firstRetOffset: number | null = null;
    for (let i = 0; i < spanInsns.length; i++) {
      const insn = spanInsns[i] as DecodedInsn;
      starts.add(insn.offset);
      if (isIndirectControlFlow(insn)) {
        /* A constant jump table certified post-flow by `certifyJumpTablesSelfContained` has an
         * exact closed set of intra-span targets and is proved only for entry at offset 0 of its
         * span. Check certification BEFORE refusing under `proveConstants` (requiring explicit
         * closed targets under `proveConstants` so every table target is added to block leaders
         * and CFG edges), and validate below that no cross-span branch, entry point, or allowed
         * edge enters the span interior on, before, or reaching any certified indirect jump. */
        const absOff = span.file_offset + insn.offset;
        const hasTargets =
          certifiedIndirectJumpTargets !== undefined &&
          certifiedIndirectJumpTargets.has(absOff) &&
          (certifiedIndirectJumpTargets.get(absOff)?.length ?? 0) > 0;
        const isCertifiedCandidate =
          !canRemapReadOnlyWritable &&
          insn.opClass === "jmp_indirect" &&
          certifiedIndirectJumpOffsets !== undefined &&
          certifiedIndirectJumpOffsets.has(absOff) &&
          (!proveConstants || hasTargets);
        if (isCertifiedCandidate) {
          let rels = certifiedRelsBySpan.get(span.span_id);
          if (rels === undefined) {
            rels = new Set<number>();
            certifiedRelsBySpan.set(span.span_id, rels);
          }
          rels.add(insn.offset);
          if (proveConstants || (hasTrustedSpan && isTrustedSpan(span) === false)) {
            untrustedIndirectSites.push({ span, insn });
          }
        } else if (proveConstants) {
          const remapBlocked =
            canRemapReadOnlyWritable &&
            insn.opClass === "jmp_indirect" &&
            certifiedIndirectJumpOffsets !== undefined &&
            certifiedIndirectJumpOffsets.has(absOff);
          return {
            provedBySpan,
            globalBlockReason: remapBlocked
              ? "certified jump table at offset " + String(absOff) +
                " in " + span.kind + " " + span.span_id +
                " cannot be exempted while syscall policy permits remapping read-only pages writable"
              : "indirect control flow at offset " + String(absOff) +
                " in " + span.kind + " " + span.span_id + " prevents proving constant syscall numbers",
          };
        } else if (hasTrustedSpan && isTrustedSpan(span) === false) {
          untrustedIndirectSites.push({ span, insn });
        }
      }
      if (firstRetOffset === null && isReturnInsn(insn)) {
        firstRetOffset = insn.offset;
      }
    }
    allDecoded.push({ span, insns: spanInsns, firstRetOffset });
    startsBySpan.set(span.span_id, starts);
    if (span.kind === "authored") {
      decodedAuthored.push({ span, insns: spanInsns, starts });
    } else {
      decodedExternal.push({ span, insns: spanInsns, starts });
    }
  }

  /* Jump-table certification assumes entry at offset 0 of the span. Any interior entry (`rel > 0`)
   * from another span, the ELF entry point, or `allowed_edges` that lands on, before, or can
   * reach a certified indirect jump bypasses the proved bounds/base setup (and could preload
   * the branch register with a trusted syscall site). Revoke the syscall exemption and refuse
   * such interior entries fail-closed. */
  const effectiveCertified = canRemapReadOnlyWritable
    ? new Set<number>()
    : new Set<number>(certifiedIndirectJumpOffsets ?? []);
  if (certifiedRelsBySpan.size > 0) {
    const revokeSpanCert = (dstSpan: SyscallSpan, certRels: ReadonlySet<number>): void => {
      for (const r of certRels) {
        effectiveCertified.delete(dstSpan.file_offset + r);
      }
    };
    type CertifiedTargetSpan = {
      readonly span: SyscallSpan;
      readonly certRels: ReadonlySet<number>;
      readonly starts: ReadonlySet<number>;
      readonly reachability: CertifiedJumpReachability;
    };
    const certifiedTargets: CertifiedTargetSpan[] = [];
    for (let d = 0; d < allDecoded.length; d++) {
      const dst = allDecoded[d]!;
      const certRels = certifiedRelsBySpan.get(dst.span.span_id);
      if (certRels === undefined) continue;
      const reachability = buildCertifiedJumpReachability(dst.insns, certRels);
      certifiedTargets.push({
        span: dst.span,
        certRels,
        starts: startsBySpan.get(dst.span.span_id) as Set<number>,
        reachability,
      });
      if (
        entryVaddr !== undefined &&
        entryVaddr > dst.span.vaddr &&
        entryVaddr < dst.span.vaddr + dst.span.bytes.length
      ) {
        const rel = entryVaddr - dst.span.vaddr;
        if (reachesCertifiedJump(reachability, rel)) {
          revokeSpanCert(dst.span, certRels);
          return {
            provedBySpan,
            globalBlockReason:
              "entry point enters " + dst.span.kind + " " + dst.span.span_id +
              " at interior offset +" + String(rel) + " reaching a certified indirect jump",
          };
        }
      }
      const edges = dst.span.allowed_edges;
      if (edges !== undefined) {
        for (let e = 0; e < edges.length; e++) {
          const edge = edges[e] as number;
          if (edge > 0 && reachesCertifiedJump(reachability, edge)) {
            revokeSpanCert(dst.span, certRels);
            return {
              provedBySpan,
              globalBlockReason:
                "allowed edge +" + String(edge) + " in " + dst.span.kind + " " + dst.span.span_id +
                " enters interior offset reaching a certified indirect jump",
            };
          }
        }
      }
    }
    certifiedTargets.sort((a, b) => a.span.vaddr - b.span.vaddr);
    const findCertifiedTarget = (va: number): CertifiedTargetSpan | null => {
      let lo = 0;
      let hi = certifiedTargets.length - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        const cand = certifiedTargets[mid]!;
        if (va < cand.span.vaddr) {
          hi = mid - 1;
        } else if (va >= cand.span.vaddr + cand.span.bytes.length) {
          lo = mid + 1;
        } else {
          return cand;
        }
      }
      return null;
    };
    for (let s = 0; s < allDecoded.length; s++) {
      const src = allDecoded[s]!;
      for (let i = 0; i < src.insns.length; i++) {
        const insn = src.insns[i] as DecodedInsn;
        if (insn.branchTarget === null) continue;
        const targetVa = src.span.vaddr + insn.branchTarget;
        const dst = findCertifiedTarget(targetVa);
        if (dst === null || src.span.span_id === dst.span.span_id) continue;
        const rel = targetVa - dst.span.vaddr;
        if (rel === 0) continue;
        if (dst.starts.has(rel) === false) {
          revokeSpanCert(dst.span, dst.certRels);
          return {
            provedBySpan,
            globalBlockReason:
              "branch at offset " + String(src.span.file_offset + insn.offset) +
              " targets interior offset +" + String(rel) + " of " + dst.span.kind + " " + dst.span.span_id,
          };
        }
        if (reachesCertifiedJump(dst.reachability, rel)) {
          revokeSpanCert(dst.span, dst.certRels);
          return {
            provedBySpan,
            globalBlockReason:
              "branch at offset " + String(src.span.file_offset + insn.offset) +
              " enters " + dst.span.kind + " " + dst.span.span_id +
              " at interior offset +" + String(rel) + " reaching a certified indirect jump",
          };
        }
      }
    }
  }
  for (let i = 0; i < untrustedIndirectSites.length; i++) {
    const site = untrustedIndirectSites[i]!;
    const isCertifiedIntraSpanJump =
      site.insn.opClass === "jmp_indirect" &&
      effectiveCertified.has(site.span.file_offset + site.insn.offset);
    if (!isCertifiedIntraSpanJump) {
      return {
        provedBySpan,
        globalBlockReason:
          "indirect control flow at offset " + String(site.span.file_offset + site.insn.offset) +
          " in " + site.span.kind + " " + site.span.span_id +
          (proveConstants
            ? " prevents proving constant syscall numbers"
            : " could enter a catalog or envelope syscall site at an interior offset"),
      };
    }
  }

  /* A return instruction transfers control to an address this scan does not see. Enforce
   * return-target soundness unconditionally on every architecture (both x86-64 and AArch64):
   * - On x86-64, a forged return can land on mid-instruction operand bytes (e.g. hidden `int 0x80`)
   *   or a stack-writing span can `jmp`/fall-through into a pure `ret` span.
   * - On AArch64, overwriting `x30` and executing `ret` can jump directly to any aligned
   *   instruction, including a certified switch's indirect-dispatch `br xN` (bypassing bounds checks).
   * Therefore, every span containing a return must preserve the hardware return address (`[rsp]`
   * on x86-64, `x30` on AArch64), AND every transitive non-call predecessor reaching it via
   * cross-span jumps or fallthrough must also leave the return address untouched. */
  {
    const hasCallToStart = new Set<string>();
    const hasUnsafeReturnEntry = new Set<string>();
    const nonCallPreds = new Map<string, Set<string>>();
    const crossSpanInteriorTargets = new Map<string, Set<number>>();
    const decodedById = new Map<string, { span: SyscallSpan; insns: readonly DecodedInsn[]; firstRetOffset: number | null }>();
    const addNonCallPred = (dstId: string, srcId: string): void => {
      let set = nonCallPreds.get(dstId);
      if (set === undefined) {
        set = new Set<string>();
        nonCallPreds.set(dstId, set);
      }
      set.add(srcId);
    };
    const addCrossSpanInteriorTarget = (dstId: string, relOff: number): void => {
      if (relOff <= 0) return;
      let set = crossSpanInteriorTargets.get(dstId);
      if (set === undefined) {
        set = new Set<number>();
        crossSpanInteriorTargets.set(dstId, set);
      }
      set.add(relOff);
    };
    /* The program entry is recorded apart from an entry some transfer creates: the loader
     * starts it with the initial stack (`argc` on x86-64, `x30` on AArch64), so a pure body
     * keeps whatever that stack holds, which is never an address in this image. */
    const hasEntryPoint = new Set<string>();
    for (let s = 0; s < allDecoded.length; s++) {
      const item = allDecoded[s]!;
      decodedById.set(item.span.span_id, item);
      if (item.span.allowed_edges !== undefined && item.span.allowed_edges.length > 0) {
        const onlyEntryStart =
          !proveConstants &&
          !hasTrustedSpan &&
          entryVaddr !== undefined &&
          entryVaddr === item.span.vaddr &&
          item.span.allowed_edges.length === 1 &&
          item.span.allowed_edges[0] === 0;
        if (!onlyEntryStart) {
          hasUnsafeReturnEntry.add(item.span.span_id);
        }
      }
      if (
        entryVaddr !== undefined &&
        entryVaddr >= item.span.vaddr &&
        entryVaddr < item.span.vaddr + item.span.bytes.length
      ) {
        hasEntryPoint.add(item.span.span_id);
      }
    }
    const decodedByStartVaddr = new Map<
      number,
      { span: SyscallSpan; insns: readonly DecodedInsn[]; firstRetOffset: number | null } | null
    >();
    const fallthroughNextBySpan = new Map<string, string>();
    for (let s = 0; s < allDecoded.length; s++) {
      const item = allDecoded[s]!;
      const startVa = item.span.vaddr;
      if (decodedByStartVaddr.has(startVa)) {
        // Ambiguous overlapping start VA fails closed.
        decodedByStartVaddr.set(startVa, null);
      } else {
        decodedByStartVaddr.set(startVa, item);
      }
    }
    const byVaddr = allDecoded.slice();
    byVaddr.sort((a, b) => a.span.vaddr - b.span.vaddr);
    for (let s = 1; s < byVaddr.length; s++) {
      const prev = byVaddr[s - 1]!;
      const curr = byVaddr[s]!;
      if (prev.span.vaddr + prev.span.bytes.length === curr.span.vaddr) {
        const last = prev.insns.length > 0 ? (prev.insns[prev.insns.length - 1] as DecodedInsn) : null;
        const stopsFallthrough =
          last !== null && (last.terminates || last.branchKind === "jmp" || isReturnInsn(last));
        if (stopsFallthrough === false) {
          hasUnsafeReturnEntry.add(curr.span.span_id);
          addNonCallPred(curr.span.span_id, prev.span.span_id);
          fallthroughNextBySpan.set(prev.span.span_id, curr.span.span_id);
        }
      }
    }
    for (let s = 0; s < allDecoded.length; s++) {
      const src = allDecoded[s]!;
      for (let i = 0; i < src.insns.length; i++) {
        const insn = src.insns[i] as DecodedInsn;
        if (insn.branchTarget === null) {
          continue;
        }
        const targetVa = src.span.vaddr + insn.branchTarget;
        for (let d = 0; d < allDecoded.length; d++) {
          const dst = allDecoded[d]!;
          if (targetVa < dst.span.vaddr || targetVa >= dst.span.vaddr + dst.span.bytes.length) {
            continue;
          }
          if (src.span.span_id === dst.span.span_id) {
            continue;
          }
          if (insn.branchKind === "call" && targetVa === dst.span.vaddr) {
            hasCallToStart.add(dst.span.span_id);
          } else {
            hasUnsafeReturnEntry.add(dst.span.span_id);
            addNonCallPred(dst.span.span_id, src.span.span_id);
            if (targetVa > dst.span.vaddr) {
              addCrossSpanInteriorTarget(dst.span.span_id, targetVa - dst.span.vaddr);
            }
          }
        }
      }
    }
    // Every worker entry VA spawned via verified `spawn_worker` call sites is a live runtime
    // entry point on a fresh stack; mark it reachable so return-slot safety (`isSpanPureReturnSafe`)
    // is ALWAYS enforced on spawned worker spans rather than skipping them as uncalled dead code.
    if (verifiedCloneWorkerEntryVas !== undefined && verifiedCloneWorkerEntryVas.size > 0) {
      for (let d = 0; d < allDecoded.length; d++) {
        const dst = allDecoded[d]!;
        if (verifiedCloneWorkerEntryVas.has(dst.span.vaddr)) {
          hasCallToStart.add(dst.span.span_id);
        }
        for (const wVa of verifiedCloneWorkerEntryVas) {
          if (wVa > dst.span.vaddr && wVa < dst.span.vaddr + dst.span.bytes.length) {
            hasUnsafeReturnEntry.add(dst.span.span_id);
            addCrossSpanInteriorTarget(dst.span.span_id, wVa - dst.span.vaddr);
          }
        }
      }
    }
    const pureRootCache = new Map<string, boolean>();
    const purePredCache = new Map<string, boolean>();
    const pureCalleeCache = new Map<string, boolean>();
    const pureVisiting = new Set<string>();
    const isSpanPureReturnSafe = (
      spanId: string,
      mode: "root" | "pred" | "callee" = "root",
    ): boolean => {
      const asCallee = mode === "callee";
      const cache = mode === "callee" ? pureCalleeCache : mode === "pred" ? purePredCache : pureRootCache;
      const cached = cache.get(spanId);
      if (cached !== undefined) return cached;
      if (pureVisiting.has(spanId)) return false;
      const rec = decodedById.get(spanId);
      if (rec === undefined) {
        cache.set(spanId, false);
        return false;
      }
      pureVisiting.add(spanId);
      const isSafeDirectCall = (relTarget: number): boolean => {
        const targetVa = rec.span.vaddr + relTarget;
        const dst = decodedByStartVaddr.get(targetVa);
        if (dst === undefined || dst === null) return false;
        if (dst.span.span_id === rec.span.span_id) return false;
        if (isTrustedSpan(dst.span)) return false;
        const verifiedTarget =
          (dst.span.kind === "catalog" && dst.span.pinned === true) ||
          dst.span.kind === "authored";
        if (!verifiedTarget) return false;
        return isSpanPureReturnSafe(dst.span.span_id, "callee");
      };
      let extraEntryOffsets: number[] | null = null;
      const pushExtra = (off: number): void => {
        if (off <= 0 || off >= rec.span.bytes.length) return;
        if (extraEntryOffsets === null) extraEntryOffsets = [];
        if (extraEntryOffsets.indexOf(off) < 0) extraEntryOffsets.push(off);
      };
      if (rec.span.allowed_edges !== undefined) {
        for (let e = 0; e < rec.span.allowed_edges.length; e++) {
          pushExtra(rec.span.allowed_edges[e] as number);
        }
      }
      if (
        entryVaddr !== undefined &&
        entryVaddr > rec.span.vaddr &&
        entryVaddr < rec.span.vaddr + rec.span.bytes.length
      ) {
        pushExtra(entryVaddr - rec.span.vaddr);
      }
      const interiorTargets = crossSpanInteriorTargets.get(spanId);
      if (interiorTargets !== undefined) {
        for (const relOff of interiorTargets) {
          pushExtra(relOff);
        }
      }
      let ok: boolean;
      if (
        extraEntryOffsets === null &&
        verifiedReturnSafeSpans !== undefined &&
        verifiedReturnSafeSpans.has(spanId)
      ) {
        ok = isVerifiedReturnEncodingSafe(rec.insns, arch, isSafeDirectCall, asCallee);
      } else {
        let spanJtTargets: Map<number, readonly number[]> | null = null;
        const certRels = certifiedRelsBySpan.get(spanId);
        if (certRels !== undefined && certifiedIndirectJumpTargets !== undefined) {
          for (const rel of certRels) {
            const absOff = rec.span.file_offset + rel;
            if (!effectiveCertified.has(absOff)) continue;
            const tOffs = certifiedIndirectJumpTargets.get(absOff);
            if (tOffs !== undefined && tOffs.length > 0) {
              if (spanJtTargets === null) {
                spanJtTargets = new Map<number, readonly number[]>();
              }
              spanJtTargets.set(rel, tOffs);
            }
          }
        }
        ok = verifyReturnSlotSafety(rec.insns, rec.span.bytes.length, returnSlotProfile, {
          jumpTargetsByJmpOffset: spanJtTargets,
          extraEntryOffsets,
          isSafeDirectCall,
          forbidIndirectBranch: asCallee,
          forbidUncertifiedIndirect: asCallee || proveConstants || hasTrustedSpan,
          requireBalancedCrossSpanExits: mode !== "root",
        }).ok;
      }
      if (ok && asCallee) {
        // A callee executed before the caller's `ret` must not escape via an interior,
        // unmapped, or unsafe cross-span jump, nor fall through into an unsafe/unmapped region.
        const spanEndVa = rec.span.vaddr + rec.span.bytes.length;
        for (let i = 0; i < rec.insns.length; i++) {
          const insn = rec.insns[i] as DecodedInsn;
          if (insn.branchKind === "call" || insn.branchTarget === null) continue;
          const targetVa = rec.span.vaddr + insn.branchTarget;
          if (targetVa >= rec.span.vaddr && targetVa < spanEndVa) continue;
          const dst = decodedByStartVaddr.get(targetVa);
          if (
            dst === undefined ||
            dst === null ||
            isTrustedSpan(dst.span) ||
            !isSpanPureReturnSafe(dst.span.span_id, "callee")
          ) {
            ok = false;
            break;
          }
        }
        if (ok) {
          const last = rec.insns.length > 0 ? (rec.insns[rec.insns.length - 1] as DecodedInsn) : null;
          const stopsFallthrough =
            last !== null && (last.terminates || last.branchKind === "jmp" || isReturnInsn(last));
          if (!stopsFallthrough) {
            const nextId = fallthroughNextBySpan.get(rec.span.span_id);
            const nextRec = nextId !== undefined ? decodedById.get(nextId) : undefined;
            if (
              nextId === undefined ||
              nextRec === undefined ||
              isTrustedSpan(nextRec.span) ||
              !isSpanPureReturnSafe(nextId, "callee")
            ) {
              ok = false;
            }
          }
        }
      }
      pureVisiting.delete(spanId);
      cache.set(spanId, ok);
      return ok;
    };
    const allNonCallPredsPure = (startSpanId: string): string | null => {
      // Do not pre-seed `visited` with `startSpanId`: if a cross-span cycle returns to the root
      // span, `startSpanId` is itself a transitive predecessor and must be checked in `"pred"`
      // mode so unbalanced cross-span exits (e.g. `push; jmp -> ... -> jmp root; ret`) are rejected.
      const visited = new Set<string>();
      const queue: string[] = [startSpanId];
      while (queue.length > 0) {
        const cur = queue.pop() as string;
        const preds = nonCallPreds.get(cur);
        if (preds === undefined) continue;
        for (const predId of preds) {
          if (visited.has(predId)) continue;
          visited.add(predId);
          if (!isSpanPureReturnSafe(predId, "pred")) {
            return predId;
          }
          if (predId !== startSpanId) {
            queue.push(predId);
          }
        }
      }
      return null;
    };
    for (let s = 0; s < allDecoded.length; s++) {
      const item = allDecoded[s]!;
      if (item.firstRetOffset === null) {
        continue;
      }
      /* Without an allowlist there is no authored syscall site to reach, so the check protects
       * only a trusted span's audited syscall site. Two spans need no such protection: a
       * trusted span, which is entered only at its first byte (a direct branch there is checked
       * below, an unresolved one is refused above) so its own return goes back to the call site
       * that entered it; and a span whose body issues a syscall, which the raw-byte scan refuses
       * with its own code and offset. A span nothing enters needs none either: no static
       * transfer reaches its return, and the transfer that would is itself refused. The body
       * rule below is the strict one either way: an alias of the return slot can be built
       * through any register or through memory, so nothing short of "cannot write at all"
       * proves the slot. */
      let callOnlyEntry: boolean;
      if (proveConstants) {
        callOnlyEntry =
          hasCallToStart.has(item.span.span_id) &&
          hasUnsafeReturnEntry.has(item.span.span_id) === false &&
          hasEntryPoint.has(item.span.span_id) === false;
      } else {
        if (isTrustedSpan(item.span)) {
          const cloneEnteredSafely =
            item.span.side_effect_class !== "syscall:clone" ||
            (hasUnsafeReturnEntry.has(item.span.span_id) === false &&
              hasEntryPoint.has(item.span.span_id) === false);
          if (
            cloneEnteredSafely === false ||
            isAuditedReturnSafeBody(item.insns, item.span, arch, verifiedCloneCallSites) === false
          ) {
            return {
              provedBySpan,
              globalBlockReason:
                "uncontrolled return at offset " + String(item.span.file_offset + item.firstRetOffset) +
                " in " + item.span.kind + " " + item.span.span_id +
                " could enter a catalog or envelope syscall site at an interior offset",
            };
          }
          continue;
        }
        /* A digest-verified catalog placement keeps its bundle's own returns: the bytes are
         * the shipped, statically verified bundle's, which the project chose but did not
         * write. A catalog span whose bytes no bundle matched is project bytes and is
         * checked like any authored span. */
        if (item.span.pinned === true) {
          continue;
        }
        let bodyIssuesSyscall = false;
        for (let i = 0; i < item.insns.length; i++) {
          if ((item.insns[i] as DecodedInsn).opClass === "syscall") {
            bodyIssuesSyscall = true;
            break;
          }
        }
        if (bodyIssuesSyscall) {
          continue;
        }
        const called: boolean = hasCallToStart.has(item.span.span_id);
        const reachedByTransfer: boolean = hasUnsafeReturnEntry.has(item.span.span_id);
        if (called === false && reachedByTransfer === false) {
          /* Nothing transfers here unless an opaque span could target it. The program entry is
           * the one exception: it runs once from the loader's stack, and the return below only
           * reads it. Never skip return-target safety checks when any opaque span exists. */
          if (hasEntryPoint.has(item.span.span_id) === false && opaqueSpans.size === 0) {
            continue;
          }
          callOnlyEntry = hasEntryPoint.has(item.span.span_id);
        } else {
          callOnlyEntry = called && reachedByTransfer === false;
        }
      }
      /* The body rule is the same with and without an allowlist: a return is only sound when
       * the span cannot touch the return address AND (for syscall-free images) every non-call
       * cross-span jump/fallthrough predecessor reaching it also leaves the return slot untouched. */
      const pureBody: boolean = isSpanPureReturnSafe(item.span.span_id);
      const requireCallOnly = proveConstants || hasTrustedSpan;
      const unsafePredId = !requireCallOnly ? allNonCallPredsPure(item.span.span_id) : null;
      const nonCallEntryUnsafe = !requireCallOnly && unsafePredId !== null;
      if ((requireCallOnly && callOnlyEntry === false) || pureBody === false || nonCallEntryUnsafe) {
        return {
          provedBySpan,
          globalBlockReason:
            "uncontrolled return at offset " + String(item.span.file_offset + item.firstRetOffset) +
            " in " + item.span.kind + " " + item.span.span_id +
            (proveConstants
              ? " prevents proving constant syscall numbers"
              : hasTrustedSpan
                ? " could enter a catalog or envelope syscall site at an interior offset"
                : unsafePredId !== null
                  ? " is reachable via non-call jump/fallthrough from " + unsafePredId + " which may modify the return address"
                  : " could transfer control to an unverified return target"),
        };
      }
    }

  }

  // Collect all basic-block leaders, external entry points, and certified jump-table target maps per authored span.
  const leadersBySpan = new Map<string, Set<number>>();
  const externalEntriesBySpan = new Map<string, Set<number>>();
  const jumpTargetsBySpan = new Map<string, Map<number, readonly number[]>>();
  for (let s = 0; s < decodedAuthored.length; s++) {
    const item = decodedAuthored[s]!;
    const leaders = new Set<number>();
    const extEntries = new Set<number>();
    leaders.add(0);
    extEntries.add(0);
    const edges = item.span.allowed_edges;
    if (edges !== undefined) {
      for (let e = 0; e < edges.length; e++) {
        const edge = edges[e] as number;
        if (Number.isInteger(edge) === false || edge < 0 || edge >= item.span.bytes.length) {
          return {
            provedBySpan,
            globalBlockReason:
              "allowed edge +" + String(edge) + " in authored " + item.span.span_id +
              " is out of range",
          };
        }
        if (item.starts.has(edge) === false) {
          return {
            provedBySpan,
            globalBlockReason:
              "allowed edge +" + String(edge) + " in authored " + item.span.span_id +
              " does not land on a decoded instruction boundary",
          };
        }
        leaders.add(edge);
        extEntries.add(edge);
      }
    }
    if (entryVaddr !== undefined && entryVaddr > item.span.vaddr && entryVaddr < item.span.vaddr + item.span.bytes.length) {
      const entryRel = entryVaddr - item.span.vaddr;
      if (item.starts.has(entryRel) === false) {
        return {
          provedBySpan,
          globalBlockReason:
            "e_entry targets interior offset +" + String(entryRel) + " of authored " + item.span.span_id,
        };
      }
      leaders.add(entryRel);
      extEntries.add(entryRel);
    }
    const certRels = certifiedRelsBySpan.get(item.span.span_id);
    if (certRels !== undefined && certifiedIndirectJumpTargets !== undefined) {
      const jtMap = new Map<number, readonly number[]>();
      for (const rel of certRels) {
        const absOff = item.span.file_offset + rel;
        if (!effectiveCertified.has(absOff)) continue;
        const targets = certifiedIndirectJumpTargets.get(absOff);
        if (targets === undefined || targets.length === 0) continue;
        for (let t = 0; t < targets.length; t++) {
          const tRel = targets[t] as number;
          if (item.starts.has(tRel) === false) {
            return {
              provedBySpan,
              globalBlockReason:
                "certified jump-table target +" + String(tRel) + " in authored " + item.span.span_id +
                " does not land on a decoded instruction boundary",
            };
          }
          leaders.add(tRel);
        }
        jtMap.set(rel, targets);
      }
      if (jtMap.size > 0) {
        jumpTargetsBySpan.set(item.span.span_id, jtMap);
      }
    }
    leadersBySpan.set(item.span.span_id, leaders);
    externalEntriesBySpan.set(item.span.span_id, extEntries);
  }

  /* A direct branch or call may enter another span, so its target must be an instruction
   * boundary of that span's verified decode. Checking authored spans only let a branch land on
   * bytes inside a catalog instruction that decode as a register jump, which the linear scan
   * never sees, and skip the constant setup of an authored syscall. Catalog spans are decoded
   * here as well, so their boundaries are checked the same way. */
  const recordBranchTargets = (srcSpan: SyscallSpan, insns: readonly DecodedInsn[]): string | null => {
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i] as DecodedInsn;
      if (insn.branchTarget === null) {
        continue;
      }
      const targetVa = srcSpan.vaddr + insn.branchTarget;
      for (let d = 0; d < allDecoded.length; d++) {
        const dst = allDecoded[d]!;
        if (targetVa < dst.span.vaddr || targetVa >= dst.span.vaddr + dst.span.bytes.length) {
          continue;
        }
        const rel = targetVa - dst.span.vaddr;
        if (opaqueSpans.has(dst.span.span_id)) {
          return (
            "branch at offset " + String(srcSpan.file_offset + insn.offset) +
            " targets " + dst.span.kind + " " + dst.span.span_id + ", which does not decode"
          );
        }
        const starts = startsBySpan.get(dst.span.span_id) as Set<number>;
        if (starts.has(rel) === false) {
          return (
            "branch at offset " + String(srcSpan.file_offset + insn.offset) +
            " targets interior offset +" + String(rel) + " of " + dst.span.kind + " " + dst.span.span_id
          );
        }
        /* Code outside a trusted span may enter it only at its first byte, where its audited
         * path begins. Any other entry, even an instruction boundary, runs an audited syscall
         * site with registers the audit did not describe. */
        const trusted = isTrustedSpan(dst.span);
        if (trusted && srcSpan.span_id !== dst.span.span_id && rel !== 0) {
          return (
            "branch at offset " + String(srcSpan.file_offset + insn.offset) +
            " enters " + dst.span.kind + " " + dst.span.span_id + " at +" + String(rel) +
            " instead of its entry"
          );
        }
        if (dst.span.kind === "authored") {
          (leadersBySpan.get(dst.span.span_id) as Set<number>).add(rel);
          if (srcSpan.span_id !== dst.span.span_id || insn.branchKind === "call") {
            (externalEntriesBySpan.get(dst.span.span_id) as Set<number>).add(rel);
          }
        }
      }
    }
    return null;
  };

  for (let s = 0; s < decodedExternal.length; s++) {
    const ext = decodedExternal[s]!;
    if (
      isTrustedSpan(ext.span) &&
      entryVaddr !== undefined &&
      entryVaddr > ext.span.vaddr &&
      entryVaddr < ext.span.vaddr + ext.span.bytes.length
    ) {
      return {
        provedBySpan,
        globalBlockReason:
          "e_entry enters " + ext.span.kind + " " + ext.span.span_id +
          " at +" + String(entryVaddr - ext.span.vaddr) + " instead of its entry",
      };
    }
    const err = recordBranchTargets(ext.span, ext.insns);
    if (err !== null) {
      return { provedBySpan, globalBlockReason: err };
    }
  }

  for (let s = 0; s < decodedAuthored.length; s++) {
    const src = decodedAuthored[s]!;
    const err = recordBranchTargets(src.span, src.insns);
    if (err !== null) {
      return { provedBySpan, globalBlockReason: err };
    }
    const srcLeaders = leadersBySpan.get(src.span.span_id) as Set<number>;
    for (let i = 0; i < src.insns.length; i++) {
      const insn = src.insns[i] as DecodedInsn;
      if (
        (insn.branchKind === "jmp" ||
          insn.opClass === "jmp_indirect" ||
          isReturnInsn(insn) ||
          insn.branchKind === "call" ||
          insn.opClass === "syscall" ||
          insn.terminates) &&
        i + 1 < src.insns.length
      ) {
        srcLeaders.add((src.insns[i + 1] as DecodedInsn).offset);
      }
    }
  }

  if (proveConstants) {
    const sigactionNumber = linuxSyscallNumberForName(arch, "rt_sigaction");
    const sigreturnNumber = linuxSyscallNumberForName(arch, "rt_sigreturn");
    for (let s = 0; s < decodedAuthored.length; s++) {
      const item = decodedAuthored[s]!;
      const leaders = leadersBySpan.get(item.span.span_id) as Set<number>;
      const extEntries = externalEntriesBySpan.get(item.span.span_id) as Set<number>;
      const spanJtMap = jumpTargetsBySpan.get(item.span.span_id) ?? null;
      const kildall = proveSpanSyscallConstantsKildall(
        arch,
        item.insns,
        item.span.bytes.length,
        extEntries,
        spanJtMap,
      );

      for (let i = 0; i < item.insns.length; i++) {
        const insn = item.insns[i] as DecodedInsn;
        if (insn.opClass !== "syscall") continue;
        const trackedConst = kildall.provedByOffset.get(insn.offset) ?? null;
        /* rt_sigreturn restores a whole register context from a signal frame, so the kernel can
         * resume at any accepted syscall site with any rax, which no local proof models. */
        if (sigreturnNumber !== null && trackedConst === sigreturnNumber) {
          return {
            provedBySpan,
            globalBlockReason:
              "at offset " + String(item.span.file_offset + insn.offset) + " in authored " +
              item.span.span_id + ": rt_sigreturn restores a signal context the verifier cannot model",
          };
        }
        if (sigactionNumber !== null && trackedConst === sigactionNumber) {
          const problem = sigactionHandlerProblem(
            arch,
            item.insns,
            i,
            leaders,
            item.span.vaddr,
            roRegions,
            !canRemapReadOnlyWritable,
          );
          if (problem !== null) {
            return {
              provedBySpan,
              globalBlockReason:
                "at offset " + String(item.span.file_offset + insn.offset) + " in authored " +
                item.span.span_id + ": " + problem,
            };
          }
        }
      }
      provedBySpan.set(item.span.span_id, kildall.provedByOffset);
    }
  }

  return { provedBySpan, globalBlockReason: null };
}

/**
 * Proves exact constant syscall numbers for every decoded `syscall` / `svc #0` site inside
 * trusted spans (the pinned startup envelope and audited `catalog/sys/*` primitives) along
 * intra-span basic blocks. Because external code may enter a trusted span only at offset 0
 * (enforced by `analyzeAuthoredSyscalls`), every site's reaching `rax` / `x8` value is
 * determined strictly by intra-span basic-block leaders.
 */
function proveTrustedSpanSyscalls(
  ordered: readonly SyscallSpan[],
  arch: ArchDescriptor,
  decodeMemo?: SpanDecodeMemo,
): Map<string, Map<number, number | null>> {
  const provedTrusted = new Map<string, Map<number, number | null>>();
  const entryZeroOnly = new Set<number>([0]);
  for (let s = 0; s < ordered.length; s++) {
    const span = ordered[s]!;
    if (allowsRawSyscall(span) === false) continue;
    const dec = decodeSpanMemoized(decodeMemo, arch, span.file_offset, span.bytes);
    if (dec.ok === false) continue;
    const kildall = proveSpanSyscallConstantsKildall(arch, dec.insns, span.bytes.length, entryZeroOnly, null);
    provedTrusted.set(span.span_id, kildall.provedByOffset);
  }
  return provedTrusted;
}

export type CatalogProvedSite = {
  readonly offset: number;
  readonly syscall_number: number;
  readonly syscall_name: string;
};

export type CatalogBundleSyscallProof =
  | { readonly ok: true; readonly sites: CatalogProvedSite[]; readonly summary: ProvedSyscallSummary }
  | { readonly ok: false; readonly message: string };

/**
 * Proves exact constant syscall numbers for a single catalog bundle's machine-code bytes
 * (reusing the same intra-span basic-block constant tracker as `syscallPolicy`).
 */
export function proveCatalogBundleSyscalls(
  bytes: readonly number[],
  arch: ArchDescriptor = DEFAULT_ARCH,
): CatalogBundleSyscallProof {
  const span: SyscallSpan = {
    span_id: "catalog-bundle",
    kind: "catalog",
    file_offset: 0,
    vaddr: 0,
    bytes,
    audited: true,
    pinned: true,
    side_effect_class: "syscall:audit",
  };
  const map = proveTrustedSpanSyscalls([span], arch).get("catalog-bundle");
  if (map === undefined) {
    return { ok: false, message: "failed to decode catalog bundle for " + arch.id };
  }
  const sites: CatalogProvedSite[] = [];
  const syntheticSites: SyscallSite[] = [];
  for (const [offset, num] of map.entries()) {
    if (num === null) {
      return { ok: false, message: "unproved syscall number at offset " + String(offset) };
    }
    const name = linuxSyscallNameForNumber(arch, num);
    if (name === null) {
      return { ok: false, message: "unknown syscall number " + String(num) + " at offset " + String(offset) };
    }
    if (isPermanentlyForbiddenSyscall(name)) {
      return { ok: false, message: 'permanently forbidden syscall "' + name + '" at offset ' + String(offset) };
    }
    sites.push({ offset, syscall_number: num, syscall_name: name });
    syntheticSites.push({
      span_id: "catalog-bundle",
      span_kind: "catalog",
      file_offset: offset,
      bytes_hex: "",
      encoding: arch.id === "linux-aarch64" ? "svc" : "syscall",
      allowed: true,
      side_effect_class: "syscall:" + name,
      syscall_number: num,
      syscall_name: name,
    });
  }
  return { ok: true, sites, summary: deriveProvedSyscallSummary(syntheticSites) };
}

/**
 * Applies the syscall policy across the executable spans of one image, in file order.
 * Adjacent spans are scanned as concatenated runs so a two-byte `0f 05` or `0f 34`
 * split across a range boundary cannot escape detection.
 * The first refused encoding is the refusal; every site found is reported either way.
 */
export function syscallPolicy(
  spans: readonly SyscallSpan[],
  arch: ArchDescriptor = DEFAULT_ARCH,
  allowedSyscalls?: readonly string[],
  entryVaddr?: number,
  certifiedIndirectJumpOffsets?: ReadonlySet<number>,
  decodeMemo?: SpanDecodeMemo,
  standaloneMode: boolean = false,
  verifiedCloneCallSites: boolean = false,
  verifiedCloneWorkerEntryVas?: ReadonlySet<number>,
  extraContext?: SyscallPolicyExtraContext,
): SyscallPolicyResult {
  const sites: SyscallSite[] = [];
  let refusal: SyscallPolicyRefusal | null = null;

  const allowedSet = new Set<string>();
  if (allowedSyscalls !== undefined && allowedSyscalls.length > 0) {
    const checked = validateAllowedSyscalls(allowedSyscalls, arch);
    if (checked.ok === false) {
      return {
        ok: false,
        code: "elf-syscall",
        message: checked.message,
        offset: 0,
        bytesHex: "",
        violatedInvariant: "syscall policy",
        sites,
      };
    }
    for (let i = 0; i < checked.syscalls.length; i++) {
      allowedSet.add(checked.syscalls[i] as string);
    }
  }

  const ordered: SyscallSpan[] = [];
  for (const span of spans) {
    if (span.bytes.length > 0) {
      ordered.push(span);
    }
  }
  ordered.sort((a, b) => a.file_offset - b.file_offset);

  const provedTrustedBySpan = proveTrustedSpanSyscalls(ordered, arch, decodeMemo);
  const canRemapReadOnlyWritable = policyAllowsWritableRemap(allowedSet, ordered, arch, provedTrustedBySpan);

  /* The structural checks (decoding, branch destinations, audited entry points, unresolved
   * transfers) matter for every image, because code can reach a trusted syscall site without
   * any authored syscall. The constant-number proof only matters when authored syscalls are
   * allowed. */
  const analysis: AuthoredSyscallAnalysis =
    analyzeAuthoredSyscalls(
      ordered,
      arch,
      entryVaddr,
      allowedSet.size > 0,
      certifiedIndirectJumpOffsets,
      decodeMemo,
      standaloneMode,
      verifiedCloneCallSites,
      verifiedCloneWorkerEntryVas,
      extraContext,
      canRemapReadOnlyWritable,
    );
  if (analysis.globalBlockReason !== null) {
    return {
      ok: false,
      code: "elf-syscall",
      message: analysis.globalBlockReason,
      offset: 0,
      bytesHex: "",
      violatedInvariant: "syscall policy",
      sites,
    };
  }
  const syscallRegName = arch.id === "linux-aarch64" ? "x8" : "rax";

  // Partition spans sorted by virtual address into maximal runs that are contiguous in
  // virtual memory, and scan each run's concatenated bytes while tracking which span and
  // file offset own each byte. Two executable segments that sit at non-adjacent file offsets
  // still execute back-to-back when mapped adjacently in virtual memory, so scanning in
  // virtual-address order catches any `syscall`, `sysenter`, `int 0x80`, or `svc` split
  // across segment boundaries.
  const vaddrOrdered = ordered.slice().sort((a, b) => a.vaddr - b.vaddr || a.file_offset - b.file_offset);
  let idx = 0;
  while (idx < vaddrOrdered.length) {
    const firstSpan = vaddrOrdered[idx] as SyscallSpan;
    const runBytes: number[] = [];
    const runOwners: SyscallSpan[] = [];
    const runFileOffsets: number[] = [];
    let runEndVaddr = firstSpan.vaddr;

    while (idx < vaddrOrdered.length) {
      const span = vaddrOrdered[idx] as SyscallSpan;
      if (runBytes.length > 0 && span.vaddr !== runEndVaddr) {
        break;
      }
      for (let b = 0; b < span.bytes.length; b++) {
        runBytes.push(span.bytes[b] as number);
        runOwners.push(span);
        runFileOffsets.push(span.file_offset + b);
      }
      runEndVaddr = span.vaddr + span.bytes.length;
      idx++;
    }

    if (arch.id === "linux-aarch64") {
      const step = firstSpan.vaddr % 4 === 0 ? 4 : 1;
      for (let i = 0; i + 3 < runBytes.length; i += step) {
        const b0 = runBytes[i] as number;
        const b1 = runBytes[i + 1] as number;
        const b2 = runBytes[i + 2] as number;
        const b3 = runBytes[i + 3] as number;
        const word = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
        const masked = (word & 0xffe0001f) >>> 0;
        if (masked !== 0xd4000001 && masked !== 0xd4000002 && masked !== 0xd4000003) {
          continue;
        }
        const firstOwner = runOwners[i] as SyscallSpan;
        const lastOwner = runOwners[i + 3] as SyscallSpan;
        const straddles =
          firstOwner !== (runOwners[i + 1] as SyscallSpan) ||
          firstOwner !== (runOwners[i + 2] as SyscallSpan) ||
          firstOwner !== lastOwner;
        const fileOffset = runFileOffsets[i] as number;
        const hex = toHex([b0, b1, b2, b3]);
        const encoding: "svc" | "hvc" | "smc" =
          masked === 0xd4000001 ? "svc" : masked === 0xd4000002 ? "hvc" : "smc";
        const isSvcZero = word === 0xd4000001;

        let allowed = isSvcZero && straddles === false && allowsRawSyscall(firstOwner);
        let siteSideEffect: string | null = straddles ? null : firstOwner.side_effect_class;
        let provedNum: number | null | undefined = undefined;
        let provedName: string | null | undefined = undefined;
        let denyReason: string | null = null;

        if (allowed === true) {
          const localOff = fileOffset - firstOwner.file_offset;
          const trustedMap = provedTrustedBySpan.get(firstOwner.span_id);
          if (trustedMap !== undefined && trustedMap.has(localOff)) {
            const num = trustedMap.get(localOff) ?? null;
            provedNum = num;
            provedName = num !== null ? linuxSyscallNameForNumber(arch, num) : null;
            if (provedName !== null && isPermanentlyForbiddenSyscall(provedName)) {
              allowed = false;
              denyReason =
                'audited span ' + describeSpan(firstOwner) + ' at image offset ' + String(fileOffset) +
                ' issues permanently forbidden syscall "' + provedName + '"';
            } else if (
              firstOwner.kind === "catalog" &&
              firstOwner.pinned === true &&
              (num === null || provedName === null)
            ) {
              allowed = false;
              denyReason =
                "pinned catalog span " + describeSpan(firstOwner) + " at image offset " + String(fileOffset) +
                " has unproved syscall number (must be a statically proved constant in " + syscallRegName + ")";
            }
          } else if (firstOwner.kind === "catalog" && firstOwner.pinned === true) {
            provedNum = null;
            provedName = null;
            allowed = false;
            denyReason =
              "pinned catalog span " + describeSpan(firstOwner) + " at image offset " + String(fileOffset) +
              " has svc bytes that do not start a decoded svc instruction";
          }
        }

        if (
          allowed === false &&
          isSvcZero &&
          straddles === false &&
          firstOwner.kind === "authored" &&
          allowedSyscalls !== undefined &&
          allowedSyscalls.length > 0
        ) {
          if (analysis !== null && analysis.globalBlockReason !== null) {
            denyReason = analysis.globalBlockReason;
          } else if (analysis !== null) {
            const localOff = fileOffset - firstOwner.file_offset;
            const spanMap = analysis.provedBySpan.get(firstOwner.span_id);
            if (spanMap === undefined || spanMap.has(localOff) === false) {
              provedNum = null;
              provedName = null;
              denyReason =
                "raw svc bytes at image offset " + String(fileOffset) + " in " +
                describeSpan(firstOwner) + " do not start a decoded svc instruction";
            } else {
              const num = spanMap.get(localOff) ?? null;
              provedNum = num;
              if (num === null) {
                provedName = null;
                denyReason =
                  "raw svc at image offset " + String(fileOffset) + " in " +
                  describeSpan(firstOwner) + " has unproved syscall number (must be a statically proved constant in " +
                  syscallRegName + ")";
              } else {
                const resolvedName = linuxSyscallNameForNumber(arch, num);
                provedName = resolvedName;
                if (resolvedName === null || allowedSet.has(resolvedName) === false) {
                  const label = resolvedName !== null ? resolvedName + " (nr " + String(num) + ")" : "nr " + String(num);
                  denyReason =
                    "raw svc " + label + " at image offset " + String(fileOffset) + " in " +
                    describeSpan(firstOwner) + " is not in allowed_syscalls";
                } else {
                  allowed = true;
                  siteSideEffect = "syscall:" + resolvedName;
                }
              }
            }
          }
        }

        const site: SyscallSite = {
          span_id: firstOwner.span_id,
          span_kind: firstOwner.kind,
          file_offset: fileOffset,
          bytes_hex: hex,
          encoding,
          allowed,
          side_effect_class: siteSideEffect,
        };
        if (provedNum !== undefined) site.syscall_number = provedNum;
        if (provedName !== undefined) site.syscall_name = provedName;
        sites.push(site);

        if (allowed === false && refusal === null) {
          const where = straddles
            ? "straddling " + describeSpan(firstOwner) + " and " + describeSpan(lastOwner)
            : "in " + describeSpan(firstOwner);
          refusal = {
            ok: false,
            code: "elf-syscall",
            message:
              denyReason !== null
                ? denyReason
                : encoding === "svc"
                  ? "raw svc at image offset " + String(fileOffset) + " " + where +
                    "; only the pinned envelope and an audited catalog syscall primitive may issue one"
                  : encoding + " at image offset " + String(fileOffset) + " " + where +
                    "; no zerolang image may contain it",
            offset: fileOffset,
            bytesHex: hex,
            violatedInvariant: "syscall policy",
            sites,
          };
        }
      }
      continue;
    }

    for (let i = 0; i + 1 < runBytes.length; i++) {
      const first = runBytes[i] as number;
      const second = runBytes[i + 1] as number;
      const isInt80 = first === INT80_FIRST && second === INT80_SECOND;
      const isSyscallOrSysenter = first === SYSCALL_FIRST && (second === SYSCALL_SECOND || second === SYSENTER_SECOND);
      if (!isInt80 && !isSyscallOrSysenter) {
        continue;
      }
      const firstOwner = runOwners[i] as SyscallSpan;
      const secondOwner = runOwners[i + 1] as SyscallSpan;
      const straddles = firstOwner !== secondOwner;
      const fileOffset = runFileOffsets[i] as number;

      if (isInt80) {
        sites.push({
          span_id: firstOwner.span_id,
          span_kind: firstOwner.kind,
          file_offset: fileOffset,
          bytes_hex: INT80_BYTES_HEX,
          encoding: "int80",
          allowed: false,
          side_effect_class: null,
        });
        if (refusal === null) {
          const where = straddles
            ? "straddling " + describeSpan(firstOwner) + " and " + describeSpan(secondOwner)
            : "in " + describeSpan(firstOwner);
          refusal = {
            ok: false,
            code: "elf-syscall",
            message:
              "compat syscall interrupt int 0x80 (" + INT80_BYTES_HEX + ") at image offset " +
              String(fileOffset) + " " + where + "; no zerolang image may contain it",
            offset: fileOffset,
            bytesHex: INT80_BYTES_HEX,
            violatedInvariant: "syscall policy",
            sites,
          };
        }
        continue;
      }

      if (second === SYSCALL_SECOND) {
        let allowed = straddles === false && allowsRawSyscall(firstOwner);
        let siteSideEffect: string | null = straddles ? null : firstOwner.side_effect_class;
        let provedNum: number | null | undefined = undefined;
        let provedName: string | null | undefined = undefined;
        let denyReason: string | null = null;

        if (allowed === true) {
          const localOff = fileOffset - firstOwner.file_offset;
          const trustedMap = provedTrustedBySpan.get(firstOwner.span_id);
          if (trustedMap !== undefined && trustedMap.has(localOff)) {
            const num = trustedMap.get(localOff) ?? null;
            provedNum = num;
            provedName = num !== null ? linuxSyscallNameForNumber(arch, num) : null;
            if (provedName !== null && isPermanentlyForbiddenSyscall(provedName)) {
              allowed = false;
              denyReason =
                'audited span ' + describeSpan(firstOwner) + ' at image offset ' + String(fileOffset) +
                ' issues permanently forbidden syscall "' + provedName + '"';
            } else if (
              firstOwner.kind === "catalog" &&
              firstOwner.pinned === true &&
              (num === null || provedName === null)
            ) {
              allowed = false;
              denyReason =
                "pinned catalog span " + describeSpan(firstOwner) + " at image offset " + String(fileOffset) +
                " has unproved syscall number (must be a statically proved constant in " + syscallRegName + ")";
            }
          } else if (firstOwner.kind === "catalog" && firstOwner.pinned === true) {
            provedNum = null;
            provedName = null;
            allowed = false;
            denyReason =
              "pinned catalog span " + describeSpan(firstOwner) + " at image offset " + String(fileOffset) +
              " has raw syscall bytes that do not start a decoded syscall instruction";
          }
        }

        if (
          allowed === false &&
          straddles === false &&
          firstOwner.kind === "authored" &&
          allowedSyscalls !== undefined &&
          allowedSyscalls.length > 0
        ) {
          if (analysis !== null && analysis.globalBlockReason !== null) {
            denyReason = analysis.globalBlockReason;
          } else if (analysis !== null) {
            const localOff = fileOffset - firstOwner.file_offset;
            const spanMap = analysis.provedBySpan.get(firstOwner.span_id);
            if (spanMap === undefined || spanMap.has(localOff) === false) {
              provedNum = null;
              provedName = null;
              denyReason =
                "raw syscall bytes at image offset " + String(fileOffset) + " in " +
                describeSpan(firstOwner) + " do not start a decoded syscall instruction";
            } else {
              const num = spanMap.get(localOff) ?? null;
              provedNum = num;
              if (num === null) {
                provedName = null;
                denyReason =
                  "raw syscall at image offset " + String(fileOffset) + " in " +
                  describeSpan(firstOwner) + " has unproved syscall number (must be a statically proved constant in " +
                  syscallRegName + ")";
              } else {
                const resolvedName = linuxSyscallNameForNumber(arch, num);
                provedName = resolvedName;
                if (resolvedName === null || allowedSet.has(resolvedName) === false) {
                  const label = resolvedName !== null ? resolvedName + " (nr " + String(num) + ")" : "nr " + String(num);
                  denyReason =
                    "raw syscall " + label + " at image offset " + String(fileOffset) + " in " +
                    describeSpan(firstOwner) + " is not in allowed_syscalls";
                } else {
                  allowed = true;
                  siteSideEffect = "syscall:" + resolvedName;
                }
              }
            }
          }
        }

        const site: SyscallSite = {
          span_id: firstOwner.span_id,
          span_kind: firstOwner.kind,
          file_offset: fileOffset,
          bytes_hex: SYSCALL_BYTES_HEX,
          encoding: "syscall",
          allowed,
          side_effect_class: siteSideEffect,
        };
        if (provedNum !== undefined) site.syscall_number = provedNum;
        if (provedName !== undefined) site.syscall_name = provedName;
        sites.push(site);

        if (allowed === false && refusal === null) {
          const where = straddles
            ? "straddling " + describeSpan(firstOwner) + " and " + describeSpan(secondOwner)
            : "in " + describeSpan(firstOwner);
          refusal = {
            ok: false,
            code: "elf-syscall",
            message:
              denyReason !== null
                ? denyReason
                : "raw syscall at image offset " + String(fileOffset) + " " + where +
                  "; only the pinned envelope and an audited catalog syscall primitive may issue one",
            offset: fileOffset,
            bytesHex: SYSCALL_BYTES_HEX,
            violatedInvariant: "syscall policy",
            sites,
          };
        }
      } else {
        sites.push({
          span_id: firstOwner.span_id,
          span_kind: firstOwner.kind,
          file_offset: fileOffset,
          bytes_hex: SYSENTER_BYTES_HEX,
          encoding: "sysenter",
          allowed: false,
          side_effect_class: straddles ? null : firstOwner.side_effect_class,
        });
        if (refusal === null) {
          const where = straddles
            ? "straddling " + describeSpan(firstOwner) + " and " + describeSpan(secondOwner)
            : "in " + describeSpan(firstOwner);
          refusal = {
            ok: false,
            code: "elf-syscall",
            message:
              "sysenter at image offset " + String(fileOffset) + " " + where +
              "; no zerolang image may contain it",
            offset: fileOffset,
            bytesHex: SYSENTER_BYTES_HEX,
            violatedInvariant: "syscall policy",
            sites,
          };
        }
      }
    }
  }

  if (refusal !== null) {
    return { ...refusal, sites };
  }
  return { ok: true, sites };
}

function describeSpan(span: SyscallSpan): string {
  return span.kind + " " + span.span_id;
}

/**
 * Closed allowlist of single Linux syscall names that `deriveAllowedSyscalls` may emit from
 * an audited catalog bundle's `syscall:<name>` side-effect class. Process-creation, tracing,
 * and arbitrary comma-separated names are intentionally excluded.
 */
const SAFE_DERIVED_SYSCALLS: readonly string[] = [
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

function isSafeDerivedSyscall(name: string): boolean {
  for (let i = 0; i < SAFE_DERIVED_SYSCALLS.length; i++) {
    if (SAFE_DERIVED_SYSCALLS[i] === name) return true;
  }
  return false;
}

/**
 * Derives the exact Linux syscall allowlist required by an ELF64 image's verified
 * executable spans: the pinned startup envelope's syscalls, each audited catalog syscall
 * primitive's declared `syscall:*` side-effect class, and each statically proved authored
 * syscall, all filtered through the closed `SAFE_DERIVED_SYSCALLS` allowlist so an
 * untrusted project manifest cannot widen `guest-exec` seccomp policy.
 */
export function deriveAllowedSyscalls(sites: readonly SyscallSite[]): string[] {
  const out: string[] = [];
  const pushSafe = (name: string): void => {
    if (isSafeDerivedSyscall(name) && out.indexOf(name) < 0) out.push(name);
  };
  for (let i = 0; i < sites.length; i++) {
    const site = sites[i]!;
    if (!site.allowed) continue;
    if (site.span_kind === "envelope") {
      for (let j = 0; j < ENVELOPE_PROVED_SYSCALLS.length; j++) {
        pushSafe(ENVELOPE_PROVED_SYSCALLS[j] as string);
      }
      pushSafe("rt_sigreturn");
      continue;
    }
    if (site.span_kind === "authored" && site.syscall_name !== undefined && site.syscall_name !== null) {
      pushSafe(site.syscall_name);
      continue;
    }
    const cls = site.side_effect_class;
    if (cls === "syscall:read") pushSafe("read");
    else if (cls === "syscall:write") pushSafe("write");
    else if (cls === "syscall:exit") {
      pushSafe("exit");
      pushSafe("exit_group");
    } else if (cls === "syscall:mmap_rw") {
      pushSafe("mmap");
      pushSafe("munmap");
      pushSafe("mprotect");
    } else if (cls === "syscall:mprotect") {
      pushSafe("mprotect");
    } else if (cls === "syscall:seccomp") {
      pushSafe("prctl");
      pushSafe("seccomp");
    } else if (cls === "syscall:futex") pushSafe("futex");
    else if (cls !== null && cls.startsWith("syscall:")) {
      const bare = cls.slice("syscall:".length);
      if (isSafeDerivedSyscall(bare)) pushSafe(bare);
    }
  }
  return out;
}

export type SyscallMemoryProofKind = SyscallMemoryEffect["kind"];

/**
 * Additive exact-proved syscall summary emitted alongside the frozen legacy `derived_syscalls`
 * array. Derived strictly from statically proved constant syscall numbers across all allowed
 * sites (authored, pinned `catalog/sys/*`, and pinned startup envelope), never from coarse
 * `side_effect_class` expansion.
 */
export type ProvedSyscallSummary = {
  /** Sorted, deduplicated canonical Linux syscall names statically proved in the image. */
  readonly proved_syscalls: string[];
  /** Sorted, deduplicated operator grants required to run `proved_syscalls` on Linux (`core-ext`, `fs-ro`, `fs-rw`, `ipc`, `threads`, `net`). */
  readonly required_grants: OperatorGrantId[];
  /** Per-syscall static memory-effect classification for every name in `proved_syscalls`. */
  readonly memory_proof: Record<string, SyscallMemoryProofKind>;
  /** Sorted proved syscalls whose tier is unavailable on the Linux runner (`guest-exec`). */
  readonly unavailable_syscalls: string[];
  /** True when `clone` is present, indicating native concurrency unmodeled by the single-threaded verifier. */
  readonly native_threads_unmodeled?: boolean;
};

/**
 * Computes exact `proved_syscalls`, `required_grants`, `memory_proof`, and `unavailable_syscalls`
 * from verified `SyscallSite` records without widening coarse `side_effect_class` aliases.
 */
export function deriveProvedSyscallSummary(sites: readonly SyscallSite[]): ProvedSyscallSummary {
  const proved: string[] = [];
  const pushProved = (name: string): void => {
    if (name.length > 0 && proved.indexOf(name) < 0) proved.push(name);
  };
  let hasEnvelopeSite = false;
  let hasProvedEnvelopeSite = false;
  for (let i = 0; i < sites.length; i++) {
    const site = sites[i]!;
    if (!site.allowed) continue;
    if (site.span_kind === "envelope") {
      hasEnvelopeSite = true;
      if (typeof site.syscall_name === "string" && site.syscall_name.length > 0) {
        hasProvedEnvelopeSite = true;
        pushProved(site.syscall_name);
      }
      continue;
    }
    if (typeof site.syscall_name === "string" && site.syscall_name.length > 0) {
      pushProved(site.syscall_name);
    }
  }
  if (hasEnvelopeSite && !hasProvedEnvelopeSite) {
    for (let j = 0; j < ENVELOPE_PROVED_SYSCALLS.length; j++) {
      pushProved(ENVELOPE_PROVED_SYSCALLS[j] as string);
    }
  }
  proved.sort();

  const requiredGrants: OperatorGrantId[] = [];
  const unavailable: string[] = [];
  const memoryProof: Record<string, SyscallMemoryProofKind> = {};
  for (let i = 0; i < proved.length; i++) {
    const name = proved[i] as string;
    const rec = lookupSyscallCatalog(name);
    if (rec !== null) {
      const grant = grantRequiredForTier(rec.tier);
      if (grant !== null && requiredGrants.indexOf(grant) < 0) {
        requiredGrants.push(grant);
      }
      if (rec.guestExec !== "supported" && unavailable.indexOf(name) < 0) {
        unavailable.push(name);
      }
    } else if (unavailable.indexOf(name) < 0) {
      unavailable.push(name);
    }
    memoryProof[name] = classifySyscallMemoryEffect(name).kind;
  }
  requiredGrants.sort();
  unavailable.sort();

  const hasClone = proved.indexOf("clone") >= 0;
  return hasClone
    ? {
        proved_syscalls: proved,
        required_grants: requiredGrants,
        memory_proof: memoryProof,
        unavailable_syscalls: unavailable,
        native_threads_unmodeled: true,
      }
    : {
        proved_syscalls: proved,
        required_grants: requiredGrants,
        memory_proof: memoryProof,
        unavailable_syscalls: unavailable,
      };
}

export type SyscallOffsetRange = {
  readonly range_id: string;
  readonly file_offset: number;
  readonly used_length: number;
};

/**
 * Memory-effect classification for a canonical Linux syscall during standalone leaf
 * verification. Any syscall outside the explicit table classifies as `"unknown"` and
 * is refused fail-closed.
 */
export type SyscallMemoryEffect =
  | { readonly kind: "no_mem" }
  | { readonly kind: "read_buf_len"; readonly bufArg: number; readonly lenArg: number }
  | { readonly kind: "write_buf_len"; readonly bufArg: number; readonly lenArg: number }
  | { readonly kind: "unproven_mem" }
  | { readonly kind: "unknown" };

/**
 * Classifies the guest-memory access effects of a proved canonical Linux syscall name.
 *
 * - `"no_mem"`: pure scalar syscall that never reads or writes guest userspace memory
 *   (e.g. `exit_group`, `close`, `getpid`, `lseek`).
 * - `"read_buf_len"`: reads only `[arg[bufArg], arg[bufArg] + arg[lenArg])`; standalone
 *   verification requires proving that span in bounds inside a readable declared region.
 * - `"write_buf_len"`: writes only `[arg[bufArg], arg[bufArg] + arg[lenArg])`; standalone
 *   verification requires proving that span in bounds inside a writable declared region.
 * - `"unproven_mem"`: touches guest memory via structs, paths, iovecs, or out-params whose
 *   bounds cannot be proved in a declared region by standalone verification; refused fail-closed.
 * - `"unknown"`: address-space, signal, polymorphic, or unmodeled syscalls (`mmap`, `mprotect`,
 *   `ioctl`, `prctl`, `clone`, `execve`, etc.); refused fail-closed.
 */
export function classifySyscallMemoryEffect(name: string): SyscallMemoryEffect {
  switch (name) {
    case "exit":
    case "exit_group":
    case "close":
    case "lseek":
    case "fsync":
    case "fdatasync":
    case "dup":
    case "dup2":
    case "dup3":
    case "shutdown":
    case "fchmod":
    case "ftruncate":
    case "getpid":
    case "getppid":
    case "getuid":
    case "geteuid":
    case "getgid":
    case "getegid":
    case "gettid":
    case "umask":
    case "sched_yield":
    case "socket":
    case "listen":
    case "epoll_create":
    case "epoll_create1":
    case "eventfd":
    case "eventfd2":
    case "timerfd_create":
    case "tgkill":
      return { kind: "no_mem" };

    case "write":
    case "pwrite64":
      return { kind: "read_buf_len", bufArg: 1, lenArg: 2 };

    case "read":
    case "pread64":
    case "getdents":
    case "getdents64":
      return { kind: "write_buf_len", bufArg: 1, lenArg: 2 };

    case "getrandom":
    case "getcwd":
      return { kind: "write_buf_len", bufArg: 0, lenArg: 1 };

    case "writev":
    case "sendto":
    case "sendmsg":
    case "open":
    case "openat":
    case "creat":
    case "access":
    case "faccessat":
    case "chdir":
    case "mkdir":
    case "mkdirat":
    case "rmdir":
    case "unlink":
    case "unlinkat":
    case "rename":
    case "renameat":
    case "renameat2":
    case "link":
    case "linkat":
    case "symlink":
    case "symlinkat":
    case "chmod":
    case "fchmodat":
    case "truncate":
    case "utimensat":
    case "bind":
    case "connect":
    case "setsockopt":
    case "epoll_ctl":
    case "signalfd":
    case "signalfd4":
    case "readlink":
    case "readlinkat":
    case "gettimeofday":
    case "clock_gettime":
    case "clock_getres":
    case "nanosleep":
    case "clock_nanosleep":
    case "sendmmsg":
    case "recvfrom":
    case "recvmsg":
    case "recvmmsg":
    case "readv":
    case "stat":
    case "fstat":
    case "lstat":
    case "newfstatat":
    case "statx":
    case "statfs":
    case "fstatfs":
    case "uname":
    case "pipe":
    case "pipe2":
    case "socketpair":
    case "accept":
    case "accept4":
    case "getsockname":
    case "getpeername":
    case "getsockopt":
    case "poll":
    case "ppoll":
    case "select":
    case "pselect6":
    case "epoll_wait":
    case "epoll_pwait":
    case "epoll_pwait2":
    case "getrlimit":
    case "setrlimit":
    case "prlimit64":
    case "timerfd_settime":
    case "timerfd_gettime":
    case "sendfile":
    case "splice":
    case "copy_file_range":
    case "futex":
      return { kind: "unproven_mem" };

    default:
      return { kind: "unknown" };
  }
}

/**
 * Per-range syscall offsets already proved allowed by `verifyElf` (`syscallPolicy`)
 * against `project.json` `allowed_syscalls` in standalone layout.
 */
export type AllowedRangeSyscalls = {
  /** Range-relative offsets of `syscall` / `svc #0` instructions proved in `allowed_syscalls`. */
  readonly offsets: ReadonlySet<number>;
  /** Subset of `offsets` proved to be process-terminating (`exit` or `exit_group`). */
  readonly terminatingOffsets: ReadonlySet<number>;
  /** Proved canonical Linux syscall name at each admitted range-relative offset. */
  readonly namesByOffset: ReadonlyMap<number, string>;
};

/**
 * Maps each authored range ID to the range-relative byte offsets whose `syscall` /
 * `svc #0` instructions were proved allowed by `syscallPolicy`. Used by whole-project
 * verification and `zero test` in standalone layout so per-range leaf checks honor the
 * ELF-proved `allowed_syscalls` allowlist while still refusing every undeclared site.
 */
export function allowedSyscallOffsetsByRange(
  ranges: readonly SyscallOffsetRange[],
  sites: readonly SyscallSite[],
): Map<string, AllowedRangeSyscalls> {
  const byRange = new Map<
    string,
    { offsets: Set<number>; terminatingOffsets: Set<number>; namesByOffset: Map<number, string> }
  >();
  const rangeById = new Map<string, SyscallOffsetRange>();
  for (let i = 0; i < ranges.length; i++) {
    const r = ranges[i] as SyscallOffsetRange;
    rangeById.set(r.range_id, r);
  }
  for (let i = 0; i < sites.length; i++) {
    const site = sites[i] as SyscallSite;
    if (
      site.span_kind !== "authored" ||
      site.allowed !== true ||
      site.syscall_name === undefined ||
      site.syscall_name === null
    ) {
      continue;
    }
    const range = rangeById.get(site.span_id);
    if (range === undefined) {
      continue;
    }
    const localOff = site.file_offset - range.file_offset;
    if (localOff < 0 || localOff >= range.used_length) {
      continue;
    }
    let entry = byRange.get(site.span_id);
    if (entry === undefined) {
      entry = {
        offsets: new Set<number>(),
        terminatingOffsets: new Set<number>(),
        namesByOffset: new Map<number, string>(),
      };
      byRange.set(site.span_id, entry);
    }
    entry.offsets.add(localOff);
    entry.namesByOffset.set(localOff, site.syscall_name);
    if (site.syscall_name === "exit" || site.syscall_name === "exit_group") {
      entry.terminatingOffsets.add(localOff);
    }
  }
  const out = new Map<string, AllowedRangeSyscalls>();
  for (const [id, entry] of byRange) {
    out.set(id, entry);
  }
  return out;
}
