/*
 * guest-exec runs one zerolang leaf under isolation and reports what it did.
 *
 * The helper maps bytes that someone else wrote, calls them, and describes the result.
 * It never assembles, synthesizes, patches, relocates, or rewrites an instruction. The
 * only instructions it executes are the ones it was given.
 *
 * Before the first guest instruction runs, the guest gets:
 *   - a fresh user, mount, net, ipc, uts, and pid namespace, so it is PID 1 of its own
 *     pid namespace; a host that cannot provide namespaces is a setup error unless the
 *     caller passes --allow-no-namespaces;
 *   - a directory the helper created empty for this run, entered with chroot when the
 *     host allows it (a userns under Ubuntu's AppArmor profile does not: it denies every
 *     capability inside the namespace), and a Landlock ruleset that denies every file
 *     system access either way, so no host path is reachable. A host where neither can be
 *     put in place runs no guest: the reply is a setup error, `isolation-unavailable`;
 *   - the leaf mapped PROT_READ|PROT_EXEC between PROT_NONE guard pages, so it is never
 *     writable and executable at the same time;
 *   - a read-only input buffer right-aligned against a guard page, so buf[len] faults at
 *     every length, 0 included;
 *   - a fixed 64 KiB stack with a guard page below it;
 *   - PR_SET_NO_NEW_PRIVS and a seccomp-bpf allowlist of read, write, exit_group, and
 *     rt_sigreturn. Every other syscall stops the guest with SIGSYS and the parent kills it;
 *   - RLIMIT_AS, RLIMIT_CPU, RLIMIT_CORE, RLIMIT_FSIZE, RLIMIT_NOFILE, and RLIMIT_STACK;
 *   - no descriptors beyond stdio, which leaves it no network, credentials, or file.
 *
 * The verdict belongs to the helper, not to the guest. The guest runs under ptrace from
 * before its first instruction, and every fact in the reply comes from a stop or from the
 * exit status: the entry trap says the guest started, the return trap says it returned,
 * rax at that stop is the result, and a signal-delivery stop is a fault. The one page the
 * guest shares with the helper holds addresses only, and it is mapped read-only before the
 * first guest instruction, so nothing the guest can write is part of a verdict. A single
 * step is told apart from a trap the guest raised by the instruction the last stop named,
 * never by the signal's si_code, which reports both as TRAP_BRKPT or both as TRAP_TRACE.
 *
 * The parent enforces a wall-clock watchdog, caps and drains stdout and stderr, and reaps
 * the child on every path.
 *
 * Code, input, and stack live at fixed addresses, so the same bytes on the same input
 * leave the same registers on every run. A prediction made from one run can be checked
 * against another. If a fixed address is taken, the helper maps elsewhere and reports
 * the address it used.
 *
 * Usage: guest-exec --code FILE [--stdin FILE] [--timeout-ms N] [--cpu-ms N]
 *        [--rss-bytes N] [--stdout-cap N] [--stderr-cap N] [--trace [--max-steps N]]
 *        [--root DIR] [--require-namespaces | --allow-no-namespaces]
 *
 * Whole programs: guest-exec --elf FILE [--argv VALUE]... [--fixture-dir DIR]
 *        [--allow-syscalls LIST|elf-static] [--max-code N] [--max-input N]
 *        [--stack-bytes N] [--stdin FILE] [--timeout-ms N] [--cpu-ms N]
 *
 * With --elf the file is a static ELF64 executable, and each PT_LOAD segment is mapped so
 * that its first byte lands at exactly the address the image names for it. Nothing is
 * translated, relocated, or copied to another address: a segment whose file offset and
 * address do not reach the page boundary the same way, an ET_DYN image, or a PT_INTERP
 * request is a setup error and nothing runs. A segment that holds code is
 * PROT_READ|PROT_EXEC and never writable, a writable segment is never executable, and the
 * stack has a guard page below it.
 *
 * Each `--argv VALUE` adds one argument, in order, and argv[0] is always `image`, so the
 * count a caller passes is one less than the argc the guest sees.
 *
 * Catalog cases: [--regs NAME=VALUE,...] [--rw-input] [--dump-input FILE]
 *        `--regs` sets the leaf's entry registers (rdi, rsi, rdx, rcx, r8, r9, rax, r10,
 *        r11) from a comma-separated list, so a routine whose contract is not the
 *        one-buffer leaf ABI can be entered. A register the list omits keeps the default:
 *        rdi is the input buffer, rsi its length, and the rest are zero. `rsp` and `rip`
 *        are refused because the helper owns the stack and the entry point, an unknown name
 *        is refused, and so is a repeated one. `--rw-input` maps the input region writable,
 *        which a routine with a write parameter needs; without it the input stays read-only.
 *        `--dump-input` writes the input region back after the run, read through the tracer
 *        at the return trap, so a case can compare its post images. All three are refused
 *        for whole-program runs, and `--regs` is refused on an AArch64 build.
 *
 * The reply carries a region table for every mapping the guest can touch, and, when the
 * guest faults, a 64-byte window from `rsp` read through PTRACE_PEEKDATA. The helper does
 * not decide what a fault means: it reports where the access landed, and the host names it.
 *
 * The helper prints one JSON object on stdout. It exits 0 whenever the run completed,
 * whatever the guest did, and 2 for a usage or setup error.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/auxv.h>
#include <time.h>
#include <unistd.h>

#include "guest-arch.h"

#define PAGE GUEST_PAGE_BYTES
#define CODE_BASE ((uint64_t)0x10000000)
#define INPUT_BASE ((uint64_t)0x20000000)
#define STACK_BASE ((uint64_t)0x30000000)
#define SHARE_BASE ((uint64_t)0x50000000)
#define PIE_LOAD_BASE ((uint64_t)0x60000000)
#define STACK_SIZE ((uint64_t)64 * 1024)
#undef MAX_INPUT
#define MAX_INPUT ((uint64_t)4096)
#define MAX_CODE ((uint64_t)65536)
#define MAX_STEPS ((uint64_t)65536)
#define MAX_TIMEOUT_MS ((uint64_t)300000)
#define MAX_RSS_BYTES ((uint64_t)1024 * 1024 * 1024)
#define MAX_VIRTUAL_BYTES ((uint64_t)16ULL * 1024 * 1024 * 1024)
#define CGROUP2_SUPER_MAGIC_VAL 0x63677270UL
#define MAX_CAPTURE ((uint64_t)4 * 1024 * 1024)
#define MAX_STDOUT_CAPTURE ((uint64_t)64 * 1024 * 1024)
#define OUTPUT_FSIZE_LIMIT ((uint64_t)64 * 1024 * 1024)
#define OUTPUT_QUOTA_BYTES ((uint64_t)64 * 1024 * 1024)
#define OUTPUT_QUOTA_INODES ((uint64_t)256)
#define OUTPUT_COPY_MAX_DEPTH 16
#define OUTPUT_EXPORT_DEADLINE_US ((uint64_t)10 * 1000000u)
#define ROOT_QUOTA_BYTES ((uint64_t)1024 * 1024)
#define ROOT_QUOTA_INODES ((uint64_t)64)
#define ROOT_CLEANUP_MAX_DEPTH 64
#define MAX_ELF_BYTES ((uint64_t)64 * 1024 * 1024)
#define MAX_SEGMENTS_STRICT 16
#define MAX_SEGMENTS 32
#define MAX_DYNAMIC_ENTRIES 4096
#define MAX_ARGV 256
#define WATCH_BYTES 64
#define NGREGS GUEST_NGREGS

/* The child could not give the guest the writable output directory its caller asked for. */
#define CHILD_NO_OUTPUT 119
/* What the child leaves with when it has no file system boundary at all: no chroot and no
 * ruleset. The parent turns that into a setup error, so the guest never runs that way. */
#define CHILD_NO_ISOLATION 124
/* The caller pinned the input address and it was taken. No guest instruction ran. */
#define CHILD_INPUT_ADDR 125
/* The child could not map the image as its segments describe. */
#define CHILD_ELF_LAYOUT 126
/* The child could not give the guest the read-only fixture directory its caller asked for. */
#define CHILD_NO_FIXTURE 127
/* The child found the helper already gone, and left rather than run on its own. */
#define CHILD_PARENT_GONE 128

/* PT_LOAD: the one program header type this helper maps. */
#ifndef PT_LOAD
#define PT_LOAD 1
#endif
#ifndef PF_X
#define PF_X 1
#endif
#ifndef PF_W
#define PF_W 2
#endif
#ifndef PF_R
#define PF_R 4
#endif
#ifndef ET_EXEC
#define ET_EXEC 2
#endif
#ifndef ET_DYN
#define ET_DYN 3
#endif

/* Signal names live here, so the evaluator prints what the helper reported. */
static const char *const SIGNAL_NAMES[][2] = {
    {"1", "SIGHUP"},  {"4", "SIGILL"},  {"5", "SIGTRAP"}, {"6", "SIGABRT"}, {"7", "SIGBUS"},
    {"8", "SIGFPE"},  {"9", "SIGKILL"}, {"11", "SIGSEGV"}, {"13", "SIGPIPE"}, {"24", "SIGXCPU"},
    {"31", "SIGSYS"},
};

static const char *signal_name(int sig) {
  char key[16];
  snprintf(key, sizeof key, "%d", sig);
  static char unknown[16];
  for (size_t i = 0; i < sizeof SIGNAL_NAMES / sizeof SIGNAL_NAMES[0]; i++)
    if (strcmp(SIGNAL_NAMES[i][0], key) == 0) return SIGNAL_NAMES[i][1];
  snprintf(unknown, sizeof unknown, "SIGNAL%d", sig);
  return unknown;
}

static const char *const OUTCOMES[] = {"returned", "exited", "trap",      "fault", "seccomp",
                                       "timeout",  "cpu-limit", "step-limit", "rss-limit", "thread-limit",
                                       "setup",    "none"};

enum {
  MEM_ENFORCE_RLIMIT_AS = 0,
  MEM_ENFORCE_CGROUP_V2,
  MEM_ENFORCE_ADVISORY,
};

static const char *mem_enforcement_name(int mode) {
  if (mode == MEM_ENFORCE_CGROUP_V2) return "cgroup-v2";
  if (mode == MEM_ENFORCE_ADVISORY) return "advisory-poll";
  return "rlimit-as";
}

typedef struct {
  uint32_t signo, code;
  uint64_t rip, addr, regs[NGREGS];
  /* A 64-byte window from rsp, read through PTRACE_PEEKDATA while the guest is stopped. */
  uint8_t dump[WATCH_BYTES];
  int dump_len;
} fault_rec;

static uint64_t now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

/* ---- output ---------------------------------------------------------- */

typedef struct { char *p; size_t n, cap; } outbuf;

static void out_addf(outbuf *b, const char *fmt, ...) {
  va_list ap, copy;
  va_start(ap, fmt);
  va_copy(copy, ap);
  int n = vsnprintf(NULL, 0, fmt, copy);
  va_end(copy);
  if (n < 0) _exit(2);
  if (b->n + (size_t)n + 1 > b->cap) {
    size_t cap = b->cap == 0 ? 4096 : b->cap;
    while (cap < b->n + (size_t)n + 1) cap *= 2;
    char *p = realloc(b->p, cap);
    if (p == NULL) _exit(2);
    b->p = p;
    b->cap = cap;
  }
  vsnprintf(b->p + b->n, (size_t)n + 1, fmt, ap);
  va_end(ap);
  b->n += (size_t)n;
}

static void out_reg(outbuf *b, const char *name, uint64_t v) {
  out_addf(b, "\"%s\":\"0x%llx\",", name, (unsigned long long)v);
}

static void out_hex(outbuf *b, const char *name, const uint8_t *p, uint64_t n) {
  out_addf(b, ",\"%s\":\"", name);
  for (uint64_t i = 0; i < n; i++) out_addf(b, "%02x", p[i]);
  out_addf(b, "\"");
}

static int fail(int status, const char *error, const char *detail) {
  outbuf b = {0};
  out_addf(&b, "{\"ok\":false,\"error\":\"%s\"", error);
  out_addf(&b, ",\"detail\":\"%s\"", detail == NULL ? "" : detail);
  out_addf(&b, "}\n");
  fwrite(b.p, 1, b.n, stdout);
  return status;
}

/* ---- isolation ------------------------------------------------------- */

/* The syscalls a caller may declare by name, and the numbers they mean on the target
 * Linux architecture. A name this table does not list cannot be declared: the filter is
 * built from the table, so an unknown name is a setup error and never dropped. */
typedef struct { const char *name; int nr; } syscall_name;
static const syscall_name SYSCALL_NAMES[] = {
    {"read", SYS_read},
    {"write", SYS_write},
    {"pread64", SYS_pread64},
    {"pwrite64", SYS_pwrite64},
    {"readv", SYS_readv},
    {"writev", SYS_writev},
#ifdef SYS_open
    {"open", SYS_open},
#endif
    {"openat", SYS_openat},
    {"close", SYS_close},
#ifdef SYS_stat
    {"stat", SYS_stat},
#endif
#ifdef SYS_lstat
    {"lstat", SYS_lstat},
#endif
    {"lseek", SYS_lseek},
    {"fstat", SYS_fstat},
    {"dup", SYS_dup},
#ifdef SYS_dup2
    {"dup2", SYS_dup2},
#endif
    {"dup3", SYS_dup3},
    {"fcntl", SYS_fcntl},
    {"newfstatat", SYS_newfstatat},
#ifdef SYS_statx
    {"statx", SYS_statx},
#endif
    {"getdents64", SYS_getdents64},
#ifdef SYS_getdents
    {"getdents", SYS_getdents},
#endif
#ifdef SYS_readlink
    {"readlink", SYS_readlink},
#endif
    {"readlinkat", SYS_readlinkat},
#ifdef SYS_access
    {"access", SYS_access},
#endif
    {"faccessat", SYS_faccessat},
#ifdef SYS_faccessat2
    {"faccessat2", SYS_faccessat2},
#endif
#ifdef SYS_statfs
    {"statfs", SYS_statfs},
#endif
#ifdef SYS_fstatfs
    {"fstatfs", SYS_fstatfs},
#endif
    {"getcwd", SYS_getcwd},
    {"mmap", SYS_mmap},
    {"munmap", SYS_munmap},
    {"mprotect", SYS_mprotect},
    {"mremap", SYS_mremap},
    {"madvise", SYS_madvise},
#ifdef SYS_fadvise64
    {"fadvise64", SYS_fadvise64},
#endif
#ifdef SYS_pipe
    {"pipe", SYS_pipe},
#endif
    {"pipe2", SYS_pipe2},
    {"brk", SYS_brk},
#ifdef SYS_arch_prctl
    {"arch_prctl", SYS_arch_prctl},
#endif
    {"set_tid_address", SYS_set_tid_address},
    {"set_robust_list", SYS_set_robust_list},
#ifdef SYS_rseq
    {"rseq", SYS_rseq},
#endif
    {"prlimit64", SYS_prlimit64},
    {"getrandom", SYS_getrandom},
    {"futex", SYS_futex},
#ifdef SYS_prctl
    {"prctl", SYS_prctl},
#endif
#ifdef SYS_seccomp
    {"seccomp", SYS_seccomp},
#endif
    {"rt_sigreturn", SYS_rt_sigreturn},
    {"rt_sigaction", SYS_rt_sigaction},
    {"rt_sigprocmask", SYS_rt_sigprocmask},
    {"sigaltstack", SYS_sigaltstack},
    {"clock_gettime", SYS_clock_gettime},
#ifdef SYS_clock_getres
    {"clock_getres", SYS_clock_getres},
#endif
#ifdef SYS_clock_nanosleep
    {"clock_nanosleep", SYS_clock_nanosleep},
#endif
    {"nanosleep", SYS_nanosleep},
#ifdef SYS_sched_getaffinity
    {"sched_getaffinity", SYS_sched_getaffinity},
#endif
#ifdef SYS_poll
    {"poll", SYS_poll},
#endif
#ifdef SYS_ppoll
    {"ppoll", SYS_ppoll},
#endif
#ifdef SYS_select
    {"select", SYS_select},
#endif
#ifdef SYS_pselect6
    {"pselect6", SYS_pselect6},
#endif
    {"clone", SYS_clone},
#ifdef SYS_clone3
    {"clone3", SYS_clone3},
#endif
#ifdef SYS_epoll_create
    {"epoll_create", SYS_epoll_create},
#endif
#ifdef SYS_epoll_create1
    {"epoll_create1", SYS_epoll_create1},
#endif
#ifdef SYS_epoll_ctl
    {"epoll_ctl", SYS_epoll_ctl},
#endif
#ifdef SYS_epoll_wait
    {"epoll_wait", SYS_epoll_wait},
#endif
#ifdef SYS_epoll_pwait
    {"epoll_pwait", SYS_epoll_pwait},
#endif
#ifdef SYS_epoll_pwait2
    {"epoll_pwait2", SYS_epoll_pwait2},
#endif
#ifdef SYS_eventfd
    {"eventfd", SYS_eventfd},
#endif
#ifdef SYS_eventfd2
    {"eventfd2", SYS_eventfd2},
#endif
#ifdef SYS_timerfd_create
    {"timerfd_create", SYS_timerfd_create},
#endif
#ifdef SYS_timerfd_settime
    {"timerfd_settime", SYS_timerfd_settime},
#endif
#ifdef SYS_timerfd_gettime
    {"timerfd_gettime", SYS_timerfd_gettime},
#endif
#ifdef SYS_signalfd
    {"signalfd", SYS_signalfd},
#endif
#ifdef SYS_signalfd4
    {"signalfd4", SYS_signalfd4},
#endif
#ifdef SYS_socketpair
    {"socketpair", SYS_socketpair},
#endif
#ifdef SYS_splice
    {"splice", SYS_splice},
#endif
#ifdef SYS_sendfile
    {"sendfile", SYS_sendfile},
#endif
#ifdef SYS_copy_file_range
    {"copy_file_range", SYS_copy_file_range},
#endif
#ifdef SYS_getrlimit
    {"getrlimit", SYS_getrlimit},
#endif
#ifdef SYS_mlock
    {"mlock", SYS_mlock},
#endif
#ifdef SYS_mincore
    {"mincore", SYS_mincore},
#endif
#ifdef SYS_gettimeofday
    {"gettimeofday", SYS_gettimeofday},
#endif
#ifdef SYS_restart_syscall
    {"restart_syscall", SYS_restart_syscall},
#endif
#ifdef SYS_umask
    {"umask", SYS_umask},
#endif
    {"getpid", SYS_getpid},
    {"getppid", SYS_getppid},
    {"gettid", SYS_gettid},
    {"getuid", SYS_getuid},
    {"geteuid", SYS_geteuid},
    {"getgid", SYS_getgid},
    {"getegid", SYS_getegid},
    {"uname", SYS_uname},
    {"sysinfo", SYS_sysinfo},
    {"ioctl", SYS_ioctl},
    {"exit", SYS_exit},
    {"exit_group", SYS_exit_group},
    {"tgkill", SYS_tgkill},
    {"sched_yield", SYS_sched_yield},
    /* T2: FS mutation (admitted strictly inside mounted quota-enforced /output tmpfs + Landlock). */
    {"fsync", SYS_fsync},
    {"fdatasync", SYS_fdatasync},
    {"truncate", SYS_truncate},
    {"ftruncate", SYS_ftruncate},
    {"chdir", SYS_chdir},
#ifdef SYS_rename
    {"rename", SYS_rename},
#endif
#ifdef SYS_mkdir
    {"mkdir", SYS_mkdir},
#endif
#ifdef SYS_rmdir
    {"rmdir", SYS_rmdir},
#endif
#ifdef SYS_creat
    {"creat", SYS_creat},
#endif
#ifdef SYS_link
    {"link", SYS_link},
#endif
#ifdef SYS_unlink
    {"unlink", SYS_unlink},
#endif
#ifdef SYS_symlink
    {"symlink", SYS_symlink},
#endif
#ifdef SYS_chmod
    {"chmod", SYS_chmod},
#endif
    {"fchmod", SYS_fchmod},
    {"mkdirat", SYS_mkdirat},
    {"unlinkat", SYS_unlinkat},
    {"renameat", SYS_renameat},
    {"linkat", SYS_linkat},
    {"symlinkat", SYS_symlinkat},
    {"fchmodat", SYS_fchmodat},
    {"utimensat", SYS_utimensat},
#ifdef SYS_renameat2
    {"renameat2", SYS_renameat2},
#endif
    /* T5: Networking (admitted strictly with --net loopback / loopback-port and mandatory CLONE_NEWNET). */
    {"socket", SYS_socket},
    {"connect", SYS_connect},
    {"accept", SYS_accept},
    {"sendto", SYS_sendto},
    {"recvfrom", SYS_recvfrom},
    {"sendmsg", SYS_sendmsg},
    {"recvmsg", SYS_recvmsg},
    {"shutdown", SYS_shutdown},
    {"bind", SYS_bind},
    {"listen", SYS_listen},
    {"getsockname", SYS_getsockname},
    {"getpeername", SYS_getpeername},
    {"setsockopt", SYS_setsockopt},
    {"getsockopt", SYS_getsockopt},
    {"accept4", SYS_accept4},
#ifdef SYS_recvmmsg
    {"recvmmsg", SYS_recvmmsg},
#endif
#ifdef SYS_sendmmsg
    {"sendmmsg", SYS_sendmmsg},
#endif
};

/* The leaf ABI's set: what a single verified leaf may use, and nothing else. */
static const char *const LEAF_SYSCALLS[] = {"read", "write", "exit_group", "rt_sigreturn"};

/* The syscalls a catalog case may add to a leaf's set. Every one of them acts on memory or on
 * a descriptor the case itself opened, so a leaf that declares them still reaches no path the
 * fixture directory does not serve. Anything else, exec or fork above all, is refused by name:
 * a case cannot widen its own reach, only name what this list already holds. */
static const char *const LEAF_CASE_SYSCALLS[] = {
    "read",     "write",   "exit_group", "rt_sigreturn", "mmap",   "munmap", "mprotect",
    "close",    "fstat",   "newfstatat", "getdents64",   "getcwd", "lseek",  "open",
    "openat",   "pread64", "readv",      "writev",       "dup",    "fcntl", "futex",
    /* A leaf may create a thread of its own: the supervisor already tracks a cloned task as a
     * thread rather than a process to kill, so a routine whose contract says it spawns a worker
     * can be run the way it is meant to run. */
    "clone",    "exit",
#ifdef SYS_dup2
    "dup2",
#endif
    "dup3",
};

/* True when a name may be added to a leaf's set for a catalog case. */
static int leaf_case_syscall_allowed(const char *name) {
  for (size_t i = 0; i < sizeof LEAF_CASE_SYSCALLS / sizeof LEAF_CASE_SYSCALLS[0]; i++)
    if (strcmp(LEAF_CASE_SYSCALLS[i], name) == 0) return 1;
  return 0;
}

/* Refuses the first name in a list that a leaf case may not declare. */
static int check_leaf_case_syscalls(const char *spec, char *bad, size_t bad_size) {
  char copy[1024];
  if (strlen(spec) >= sizeof copy) {
    snprintf(bad, bad_size, "list is longer than %zu bytes", sizeof copy - 1);
    return -1;
  }
  snprintf(copy, sizeof copy, "%s", spec);
  char *save = NULL;
  int seen = 0;
  for (char *token = strtok_r(copy, ", \t", &save); token != NULL; token = strtok_r(NULL, ", \t", &save)) {
    seen = 1;
    if (!leaf_case_syscall_allowed(token)) {
      snprintf(bad, bad_size, "%s is not a syscall a leaf case may declare", token);
      return -1;
    }
  }
  if (!seen) {
    snprintf(bad, bad_size, "the declared list is empty");
    return -1;
  }
  return 0;
}
/* The whole-program default: what a static C program needs to start, read a directory,
 * write, and exit. The startup part was measured on a statically linked glibc program,
 * which reaches readlinkat, brk, arch_prctl, set_tid_address, set_robust_list, rseq,
 * prlimit64, getrandom, and mprotect before it calls anything the program wrote. It is a
 * declared list and not a proof: nothing here says the image calls only these, and
 * deriving the set from the image belongs to a later phase. */
static const char *const ELF_SYSCALLS[] = {
    "read",   "write",   "writev",
#ifdef SYS_open
    "open",
#endif
    "openat", "close",  "lseek",       "fstat",
    "dup",
#ifdef SYS_dup2
    "dup2",
#endif
    "dup3",    "fcntl",  "newfstatat", "getdents64", "readlinkat",
    "mmap", "munmap", "mprotect", "brk",
#ifdef SYS_arch_prctl
    "arch_prctl",
#endif
    "set_tid_address", "set_robust_list", "rseq", "prlimit64", "getrandom",
    "futex",  "rt_sigreturn", "ioctl", "exit", "exit_group",
};
/* Single-threaded runtime profile for static-PIE Rust std, scriptc, and static C/C++ binaries.
 * Extends elf-static with signal setup, timers, affinity/process metadata, polling, and filtered prctl. */
static const char *const RUNTIME_LIBC_SYSCALLS[] = {
    "read", "write", "readv", "writev", "pread64", "pwrite64", "openat", "close", "lseek", "fstat",
    "dup",
#ifdef SYS_dup2
    "dup2",
#endif
    "dup3", "fcntl", "newfstatat",
#ifdef SYS_statx
    "statx",
#endif
    "getdents64", "readlinkat", "faccessat",
#ifdef SYS_faccessat2
    "faccessat2",
#endif
    "getcwd", "mmap", "munmap", "mprotect", "mremap", "madvise",
#ifdef SYS_fadvise64
    "fadvise64",
#endif
    "brk",
#ifdef SYS_arch_prctl
    "arch_prctl",
#endif
    "set_tid_address", "set_robust_list",
#ifdef SYS_rseq
    "rseq",
#endif
    "prlimit64", "getrandom", "futex", "rt_sigreturn", "rt_sigaction", "rt_sigprocmask",
    "sigaltstack", "clock_gettime",
#ifdef SYS_clock_nanosleep
    "clock_nanosleep",
#endif
    "nanosleep",
#ifdef SYS_sched_getaffinity
    "sched_getaffinity",
#endif
    "sched_yield", "getpid", "gettid", "getuid", "geteuid", "getgid", "getegid", "tgkill",
#ifdef SYS_poll
    "poll",
#endif
#ifdef SYS_ppoll
    "ppoll",
#endif
    "uname", "sysinfo", "ioctl",
#ifdef SYS_prctl
    "prctl",
#endif
    "exit", "exit_group",
};
/* Multi-threaded runtime profile for static Go binaries (extensible superset of runtime-libc
 * with closed 64-bit thread-only `clone`, epoll, pipe2/eventfd2, and `SIGURG` delivery). */
static const char *const RUNTIME_GO_SYSCALLS[] = {
    "read", "write", "readv", "writev", "pread64", "pwrite64", "openat", "close", "lseek", "fstat",
    "dup",
#ifdef SYS_dup2
    "dup2",
#endif
    "dup3", "fcntl", "newfstatat",
#ifdef SYS_statx
    "statx",
#endif
    "getdents64", "readlinkat", "faccessat",
#ifdef SYS_faccessat2
    "faccessat2",
#endif
    "getcwd", "mmap", "munmap", "mprotect", "mremap", "madvise",
#ifdef SYS_fadvise64
    "fadvise64",
#endif
    "brk",
#ifdef SYS_arch_prctl
    "arch_prctl",
#endif
    "set_tid_address", "set_robust_list",
#ifdef SYS_rseq
    "rseq",
#endif
    "prlimit64",
#ifdef SYS_getrlimit
    "getrlimit",
#endif
    "getrandom", "futex", "rt_sigreturn", "rt_sigaction", "rt_sigprocmask",
    "sigaltstack", "clock_gettime",
#ifdef SYS_clock_nanosleep
    "clock_nanosleep",
#endif
    "nanosleep",
#ifdef SYS_gettimeofday
    "gettimeofday",
#endif
#ifdef SYS_restart_syscall
    "restart_syscall",
#endif
#ifdef SYS_sched_getaffinity
    "sched_getaffinity",
#endif
    "sched_yield", "getpid", "gettid", "getuid", "geteuid", "getgid", "getegid", "tgkill",
    "clone",
#ifdef SYS_epoll_create1
    "epoll_create1",
#endif
#ifdef SYS_epoll_ctl
    "epoll_ctl",
#endif
#ifdef SYS_epoll_pwait
    "epoll_pwait",
#endif
#ifdef SYS_pipe2
    "pipe2",
#endif
#ifdef SYS_eventfd2
    "eventfd2",
#endif
#ifdef SYS_mlock
    "mlock",
#endif
#ifdef SYS_mincore
    "mincore",
#endif
#ifdef SYS_umask
    "umask",
#endif
#ifdef SYS_poll
    "poll",
#endif
#ifdef SYS_ppoll
    "ppoll",
#endif
    "uname", "sysinfo", "ioctl",
#ifdef SYS_prctl
    "prctl",
#endif
    "exit", "exit_group",
};
#define LEAF_SYSCALL_COUNT ((sizeof LEAF_SYSCALLS) / sizeof LEAF_SYSCALLS[0])
#define ELF_SYSCALL_COUNT ((sizeof ELF_SYSCALLS) / sizeof ELF_SYSCALLS[0])
#define RUNTIME_LIBC_SYSCALL_COUNT ((sizeof RUNTIME_LIBC_SYSCALLS) / sizeof RUNTIME_LIBC_SYSCALLS[0])
#define RUNTIME_GO_SYSCALL_COUNT ((sizeof RUNTIME_GO_SYSCALLS) / sizeof RUNTIME_GO_SYSCALLS[0])
#define MAX_DECLARED 128

/* Numbers the filter admits, in the order they were declared. */
static int g_declared[MAX_DECLARED];
static int g_declared_count;
/* 0 = strict/leaf, 1 = runtime-libc (SIGALRM/SIGPIPE), 2 = runtime-go (+SIGURG). */
static int g_is_runtime_profile = 0;
/* Non-zero when guarded thread-only `clone` is declared (`runtime-go` or custom list with `clone`). */
static int g_allow_multithread = 0;
#define MAX_GUEST_THREADS 16
/* Built from the declared set; the child installs it unchanged (or tightens it when
 * Landlock is the only filesystem boundary). */
#define MAX_FILTER_INSNS 1024
static struct sock_filter g_filter[MAX_FILTER_INSNS];
static unsigned short g_filter_len;

/* Path-based metadata syscalls that Landlock does not restrict. When Landlock is the only
 * filesystem boundary (no empty chroot), seccomp blocks these so a guest cannot stat,
 * readlink, or probe host paths. */
static int is_path_metadata_syscall(int nr) {
  switch (nr) {
#ifdef SYS_stat
    case SYS_stat:
#endif
#ifdef SYS_lstat
    case SYS_lstat:
#endif
#ifdef SYS_access
    case SYS_access:
#endif
#ifdef SYS_statfs
    case SYS_statfs:
#endif
    case SYS_newfstatat:
#ifdef SYS_statx
    case SYS_statx:
#endif
#ifdef SYS_readlink
    case SYS_readlink:
#endif
    case SYS_readlinkat:
    case SYS_faccessat:
#ifdef SYS_faccessat2
    case SYS_faccessat2:
#endif
    case SYS_getcwd:
      return 1;
    default:
      return 0;
  }
}

static int syscall_number(const char *name) {
  for (size_t i = 0; i < sizeof SYSCALL_NAMES / sizeof SYSCALL_NAMES[0]; i++)
    if (strcmp(SYSCALL_NAMES[i].name, name) == 0) return SYSCALL_NAMES[i].nr;
  return -1;
}

static int add_declared(const char *name, char *bad, size_t bad_size) {
  int nr = syscall_number(name);
  if (nr < 0) {
    snprintf(bad, bad_size, "%s", name);
    return -1;
  }
  for (int i = 0; i < g_declared_count; i++)
    if (g_declared[i] == nr) return 0;
  if (g_declared_count >= MAX_DECLARED) {
    snprintf(bad, bad_size, "list is longer than %d names", MAX_DECLARED);
    return -1;
  }
  g_declared[g_declared_count++] = nr;
  return 0;
}

/* T2 filesystem mutation syscalls. Omitted from seccomp whenever no quota-enforced writable
 * `/output` directory is mounted so guests can never mutate host or root filesystems. */
static int is_fs_create_syscall(int nr) {
  switch (nr) {
    case SYS_fsync:
    case SYS_fdatasync:
    case SYS_truncate:
    case SYS_ftruncate:
    case SYS_chdir:
    case SYS_fchmod:
    case SYS_fchmodat:
    case SYS_utimensat:
#ifdef SYS_creat
    case SYS_creat:
#endif
#ifdef SYS_mkdir
    case SYS_mkdir:
#endif
    case SYS_mkdirat:
#ifdef SYS_rmdir
    case SYS_rmdir:
#endif
#ifdef SYS_unlink
    case SYS_unlink:
#endif
    case SYS_unlinkat:
#ifdef SYS_rename
    case SYS_rename:
#endif
    case SYS_renameat:
#ifdef SYS_renameat2
    case SYS_renameat2:
#endif
#ifdef SYS_mknod
    case SYS_mknod:
#endif
    case SYS_mknodat:
#ifdef SYS_symlink
    case SYS_symlink:
#endif
    case SYS_symlinkat:
#ifdef SYS_link
    case SYS_link:
#endif
    case SYS_linkat:
#ifdef SYS_chmod
    case SYS_chmod:
#endif
      return 1;
    default:
      return 0;
  }
}

/* T5 networking syscalls. Always require --net != none and mandatory CLONE_NEWNET. */
static int is_net_syscall(int nr) {
  switch (nr) {
    case SYS_socket:
    case SYS_connect:
    case SYS_accept:
    case SYS_sendto:
    case SYS_recvfrom:
    case SYS_sendmsg:
    case SYS_recvmsg:
    case SYS_shutdown:
    case SYS_bind:
    case SYS_listen:
    case SYS_getsockname:
    case SYS_getpeername:
    case SYS_setsockopt:
    case SYS_getsockopt:
    case SYS_accept4:
#ifdef SYS_recvmmsg
    case SYS_recvmmsg:
#endif
#ifdef SYS_sendmmsg
    case SYS_sendmmsg:
#endif
      return 1;
    default:
      return 0;
  }
}

static int declared_has_fs_mutation_syscall(void) {
  for (int i = 0; i < g_declared_count; i++) {
    if (is_fs_create_syscall(g_declared[i])) return 1;
  }
  return 0;
}

static int declared_has_net_syscall(void) {
  for (int i = 0; i < g_declared_count; i++) {
    if (is_net_syscall(g_declared[i])) return 1;
  }
  return 0;
}

static int is_cov_remap_syscall_nr(long nr) {
#ifdef SYS_madvise
  if (nr == SYS_madvise) return 1;
#endif
#ifdef SYS_process_madvise
  if (nr == SYS_process_madvise) return 1;
#endif
#ifdef SYS_mremap
  if (nr == SYS_mremap) return 1;
#endif
#ifdef SYS_munmap
  if (nr == SYS_munmap) return 1;
#endif
#ifdef SYS_remap_file_pages
  if (nr == SYS_remap_file_pages) return 1;
#endif
#ifdef SYS_pkey_mprotect
  if (nr == SYS_pkey_mprotect) return 1;
#endif
#ifdef SYS_mmap2
  if (nr == SYS_mmap2) return 1;
#endif
#ifdef SYS_shmat
  if (nr == SYS_shmat) return 1;
#endif
#ifdef SYS_shmdt
  if (nr == SYS_shmdt) return 1;
#endif
#ifdef SYS_memfd_create
  if (nr == SYS_memfd_create) return 1;
#endif
#ifdef SYS_io_uring_setup
  if (nr == SYS_io_uring_setup) return 1;
#endif
#ifdef SYS_io_uring_enter
  if (nr == SYS_io_uring_enter) return 1;
#endif
#ifdef SYS_io_uring_register
  if (nr == SYS_io_uring_register) return 1;
#endif
#ifdef SYS_process_vm_writev
  if (nr == SYS_process_vm_writev) return 1;
#endif
#ifdef SYS_userfaultfd
  if (nr == SYS_userfaultfd) return 1;
#endif
  (void)nr;
  return 0;
}

static int declared_has_cov_remap_syscall(void) {
  for (int i = 0; i < g_declared_count; i++) {
    if (is_cov_remap_syscall_nr(g_declared[i])) return 1;
  }
  return 0;
}

static void strip_cov_remap_syscalls(void) {
  int dst = 0;
  for (int i = 0; i < g_declared_count; i++) {
    if (!is_cov_remap_syscall_nr(g_declared[i])) {
      g_declared[dst++] = g_declared[i];
    }
  }
  g_declared_count = dst;
}

/* Allowed `prctl(option, ...)` option constants (applied to both named profiles and custom lists). */
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41U
#endif
static const uint32_t ALLOWED_PRCTL_OPTIONS[] = {
    PR_GET_NAME,
    PR_SET_NAME,
    PR_GET_DUMPABLE,
    PR_GET_NO_NEW_PRIVS,
    PR_GET_TIMERSLACK,
    PR_CAPBSET_READ,
    PR_GET_SECCOMP,
    PR_SET_VMA,
};
#define ALLOWED_PRCTL_COUNT ((sizeof ALLOWED_PRCTL_OPTIONS) / sizeof ALLOWED_PRCTL_OPTIONS[0])

#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000U
#endif
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080U
#endif
#define CLONE_REQUIRED_FLAGS ((uint32_t)(CLONE_THREAD | CLONE_VM | CLONE_SIGHAND | CLONE_FILES))
#define CLONE_FORBIDDEN_FLAGS                                                         \
  ((uint32_t)(CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |           \
              CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWTIME |           \
              CLONE_VFORK | CLONE_PTRACE | CLONE_UNTRACED))

#include "guest-seccomp-guards.h"
#include "guest-landlock.h"
#include "guest-net.h"
#include "guest-sha256.h"

static pid_t g_relay_pid = -1;

/* Parse `--allow-syscalls`: a profile name, or a comma- or space-separated list. */
/* A leaf case keeps the leaf's own set and adds what it declared: a case that names mmap still
 * needs exit_group, and the base set is what every leaf run has always had. */
static int declare_leaf_case_syscalls(const char *spec, char *bad, size_t bad_size) {
  g_declared_count = 0;
  for (size_t i = 0; i < LEAF_SYSCALL_COUNT; i++)
    if (add_declared(LEAF_SYSCALLS[i], bad, bad_size) != 0) return -1;
  char copy[1024];
  if (strlen(spec) >= sizeof copy) {
    snprintf(bad, bad_size, "list is longer than %zu bytes", sizeof copy - 1);
    return -1;
  }
  snprintf(copy, sizeof copy, "%s", spec);
  char *save = NULL;
  for (char *token = strtok_r(copy, ", \t", &save); token != NULL; token = strtok_r(NULL, ", \t", &save)) {
    if (add_declared(token, bad, bad_size) != 0) return -1;
    /* A leaf that declares clone means to create a thread, and the supervisor has to know that
     * before the guest runs. Without this the filter lets the clone through and the supervisor
     * kills the new task as a process it never expected, which reads as a seccomp ending with no
     * syscall named: the trap it reports is the clone event, not a refused call. */
    if (strcmp(token, "clone") == 0) g_allow_multithread = 1;
  }
  build_filter(1, 1, 0);
  return 0;
}

static int declare_syscalls(const char *spec, char *bad, size_t bad_size) {
  g_declared_count = 0;
  g_is_runtime_profile = 0;
  g_allow_multithread = 0;
  if (spec == NULL) spec = "elf-static";
  if (strcmp(spec, "leaf") == 0 || strcmp(spec, "leaf-v1") == 0) {
    for (size_t i = 0; i < LEAF_SYSCALL_COUNT; i++)
      if (add_declared(LEAF_SYSCALLS[i], bad, bad_size) != 0) return -1;
    build_filter(1, 1, 0);
    return 0;
  }
  if (strcmp(spec, "elf-static") == 0) {
    for (size_t i = 0; i < ELF_SYSCALL_COUNT; i++)
      if (add_declared(ELF_SYSCALLS[i], bad, bad_size) != 0) return -1;
    build_filter(1, 1, 0);
    return 0;
  }
  if (strcmp(spec, "runtime-libc") == 0) {
    g_is_runtime_profile = 1;
    for (size_t i = 0; i < RUNTIME_LIBC_SYSCALL_COUNT; i++)
      if (add_declared(RUNTIME_LIBC_SYSCALLS[i], bad, bad_size) != 0) return -1;
    build_filter(1, 1, 0);
    return 0;
  }
  if (strcmp(spec, "runtime-libc-threads") == 0) {
    static const char *const THREAD_EXTRAS[] = {
        "clone",
        "sched_yield",
        "sched_getaffinity",
        "nanosleep",
        "clock_nanosleep",
#ifdef SYS_rseq
        "rseq",
#endif
#ifdef SYS_madvise
        "madvise",
#endif
    };
    g_is_runtime_profile = 1;
    g_allow_multithread = 1;
    for (size_t i = 0; i < RUNTIME_LIBC_SYSCALL_COUNT; i++)
      if (add_declared(RUNTIME_LIBC_SYSCALLS[i], bad, bad_size) != 0) return -1;
    for (size_t i = 0; i < sizeof THREAD_EXTRAS / sizeof THREAD_EXTRAS[0]; i++)
      if (add_declared(THREAD_EXTRAS[i], bad, bad_size) != 0) return -1;
    build_filter(1, 1, 0);
    return 0;
  }
  if (strcmp(spec, "runtime-go") == 0) {
    g_is_runtime_profile = 2;
    g_allow_multithread = 1;
    for (size_t i = 0; i < RUNTIME_GO_SYSCALL_COUNT; i++)
      if (add_declared(RUNTIME_GO_SYSCALLS[i], bad, bad_size) != 0) return -1;
    build_filter(1, 1, 0);
    return 0;
  }
  char copy[1024];
  if (strlen(spec) >= sizeof copy) {
    snprintf(bad, bad_size, "list is longer than %zu bytes", sizeof copy - 1);
    return -1;
  }
  snprintf(copy, sizeof copy, "%s", spec);
  char *save = NULL;
  for (char *token = strtok_r(copy, ", \t", &save); token != NULL; token = strtok_r(NULL, ", \t", &save)) {
    if (add_declared(token, bad, bad_size) != 0) return -1;
    if (strcmp(token, "clone") == 0 || strcmp(token, "clone3") == 0) g_allow_multithread = 1;
  }
  if (g_declared_count == 0) {
    snprintf(bad, bad_size, "the declared list is empty");
    return -1;
  }
  build_filter(1, 1, 0);
  return 0;
}

static int install_seccomp(void) {
  struct sock_fprog prog;
  prog.len = g_filter_len;
  prog.filter = g_filter;
  return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

/* A rule is about an inode, not a name, so the descriptor the caller opened before the
 * guest's root changed still names the directory the guest sees at /fixture. */
static int open_path_beneath(int ruleset_fd, int target_fd, uint64_t access) {
  struct landlock_path_beneath_attr beneath;
  memset(&beneath, 0, sizeof beneath);
  beneath.allowed_access = access;
  beneath.parent_fd = target_fd;
  return (int)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &beneath, 0);
}

/* Deny every file system access the running kernel can express, with no rule that allows
 * anything, except reading beneath the one directory the caller named. Landlock needs no
 * capability, so this holds where chroot cannot be entered, and it is what makes "no host
 * file" true rather than merely unopenable. With --elf the exception is the fixture
 * directory, and there is no other. */
static int install_landlock(int read_fd, int write_fd, long *abi_out) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
#ifdef GUEST_TEST_LANDLOCK_ABI
  if (abi >= 1) {
    if (abi > (long)(GUEST_TEST_LANDLOCK_ABI)) abi = (long)(GUEST_TEST_LANDLOCK_ABI);
  } else {
    if (abi_out != NULL) *abi_out = (long)(GUEST_TEST_LANDLOCK_ABI);
    return 0;
  }
#endif
  if (abi_out != NULL) *abi_out = abi;
  if (abi < 1) return -1;
  struct landlock_ruleset_attr attr;
  memset(&attr, 0, sizeof attr);
  uint64_t fs = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                LANDLOCK_ACCESS_FS_MAKE_SYM;
  if (abi >= 2) fs |= LANDLOCK_ACCESS_FS_REFER;
  if (abi >= 3) fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
  if (abi >= 5) fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
#endif
  attr.handled_access_fs = fs;
  int fd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
  if (fd < 0) return -1;
  /* The read-only fixture allowance, when the caller named one. */
  if (read_fd >= 0) {
    uint64_t allowed = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    if (open_path_beneath(fd, read_fd, allowed) != 0) {
      close(fd);
      return -2;
    }
  }
  /* The writable output directory allowance, when the caller named one. */
  if (write_fd >= 0) {
    uint64_t allowed = guest_landlock_output_rights(abi);
    if (open_path_beneath(fd, write_fd, allowed) != 0) {
      close(fd);
      return -2;
    }
  }
  int rc = (int)syscall(SYS_landlock_restrict_self, fd, 0);
  close(fd);
  return rc;
}

static void set_limit(int resource, uint64_t soft, uint64_t hard) {
  struct rlimit rl = {(rlim_t)soft, (rlim_t)hard};
  setrlimit(resource, &rl);
}

/* ---- the image ------------------------------------------------------- */

/* One PT_LOAD segment, read straight from the image. `page_off` is how far the segment
 * starts into its first page: a linker aligns a segment's file offset and its address the
 * same way, not both to a page boundary, so the page a segment starts in is mapped whole
 * and the segment's first byte still lands at exactly the address its header names. */
typedef struct {
  uint64_t base, len, file_off, file_size, mem_size, page_off;
  uint32_t flags;
} elf_segment;

typedef struct {
  uint64_t entry, phoff, phentsize, phnum, phdr_va;
  int count;
  elf_segment segment[MAX_SEGMENTS];
} elf_image;

#define MAX_FOREIGN_RODATA 32
#define MAX_FOREIGN_RODATA_TOTAL ((uint64_t)16 * 1024 * 1024)
#define MAX_FOREIGN_VA_SPAN ((uint64_t)256 * 1024 * 1024)
#define MAX_FOREIGN_CALLER_STACK ((uint64_t)4096)

enum {
  FOREIGN_ABI_NONE = 0,
  FOREIGN_ABI_SYSV,
  FOREIGN_ABI_AAPCS64,
  FOREIGN_ABI_GO_INTERNAL,
  FOREIGN_ABI_GO_ABI0,
};

enum {
  FOREIGN_SIG_NONE = 0,
  FOREIGN_SIG_BUF_LEN_TO_U64,
  FOREIGN_SIG_BYTES_SLICE_TO_U64,
  FOREIGN_SIG_STRING_TO_U64,
  FOREIGN_SIG_U64_TO_U64,
};

typedef struct {
  uint64_t va;
  const uint8_t *data;
  uint64_t len;
} foreign_rodata_rec;

/* Everything one run is made of: the bytes, the input, and, in whole-program mode, the
 * parsed image, its arguments, and the directory the guest may read. */
typedef struct {
  const uint8_t *code;
  uint64_t code_len;
  const uint8_t *input;
  uint64_t input_len;
  /* Non-zero when the caller pinned where the input must land. */
  uint64_t input_addr;
  const elf_image *elf;
  int argc;
  const char *argv[MAX_ARGV];
  uint64_t stack_bytes;
  const char *root;
  int root_tmpfs;
  const char *fixture_dir;
  const char *output_dir;
  uint64_t max_fds;
  uint64_t cpu_ms, rss_bytes, max_virtual_bytes;
  /* Opt-in foreign leaf ABI + relative-VA RODATA layout (zero/NONE for default .hex leaves). */
  int foreign_abi;
  int foreign_sig;
  uint64_t caller_stack_bytes;
  uint64_t u64_arg;
  int code_va_given;
  uint64_t code_va;
  const uint8_t *code_prefix;
  uint64_t code_prefix_len;
  int foreign_ro_count;
  foreign_rodata_rec foreign_ro[MAX_FOREIGN_RODATA];
#if GUEST_SUPPORTS_ENTRY_REGS
  /* Bits mark the entries `--regs` named; unnamed entries keep the leaf defaults. */
  uint32_t entry_regs_given;
  /* Vector registers a case names; zero means the stub leaves xmm alone. */
  uint32_t entry_vecs_given;
  uint8_t entry_vecs[16][16];
  /* Bits mark entries given as `input+N`, resolved against the input base in the child. */
  uint32_t entry_regs_relative;
  uint64_t entry_regs[GUEST_ENTRY_REG_COUNT];
#endif
} guest_plan;
#define MAX_REGIONS 64
#define MAX_CANARY_BYTES 64
#define MIN_CANARY_BYTES 8
#define MAX_CANARY_SLOTS 32
typedef struct {
  uint64_t addr;
  uint32_t len;
  uint32_t side;    /* 1 = head/underflow, 2 = tail/overflow */
  uint32_t exp_off; /* offset into g_canary_head or g_canary_tail */
  uint32_t _pad;
} canary_slot;
typedef struct {
  uint64_t base, len, file_off, file_size;
  uint32_t name, perms;
} region_rec;
/* Addresses only: the guest can read this page, and it is read-only before the guest
 * runs, so nothing here can change a verdict. */
typedef struct {
  volatile uint64_t code_base, code_len, input_base, input_len, stack_top, stack_base, stack_len, entry, top;
  volatile int64_t root, fs, fixture, output;
  volatile int region_count;
  volatile region_rec region[MAX_REGIONS];
  volatile int canary_slot_count;
  volatile canary_slot canary_slots[MAX_CANARY_SLOTS];
} shared_page;
_Static_assert(sizeof(shared_page) <= PAGE, "shared_page must fit in one PAGE");
enum { OUT_RETURNED, OUT_EXITED, OUT_TRAP, OUT_FAULT, OUT_SECCOMP, OUT_TIMEOUT, OUT_CPU_LIMIT,
       OUT_STEP_LIMIT, OUT_RSS_LIMIT, OUT_THREAD_LIMIT, OUT_SETUP, OUT_NONE };
/* offset, rax, rdi, rsi, rcx, rdx, r8, r9, r10, r11, rflags */
typedef struct { uint64_t v[GUEST_NSTEP_FIELDS]; } trace_step;

static shared_page *g_share;


#if GUEST_SUPPORTS_ENTRY_REGS
/* `--vecs xmm0=0x<32 hex>,xmm1=...` names initial vector registers. A value is exactly the
 * 16 bytes of one xmm register, low lane first, and a name outside xmm0 to xmm15 is
 * refused: the stub has no other vector register to load. */
static int parse_entry_vecs(const char *spec, uint8_t table[16][16], uint32_t *given, const char **code) {
  if (spec == NULL || *spec == '\0') {
    *code = "usage";
    return -1;
  }
  const char *p = spec;
  while (*p != '\0') {
    const char *comma = strchr(p, ',');
    size_t len = comma == NULL ? strlen(p) : (size_t)(comma - p);
    if (len < 5 || strncmp(p, "xmm", 3) != 0) {
      *code = "vec-unknown";
      return -1;
    }
    uint32_t index = 0;
    size_t at = 3;
    while (at < len && p[at] >= '0' && p[at] <= '9') {
      index = index * 10 + (uint32_t)(p[at] - '0');
      at++;
    }
    if (at == 3 || at >= len || p[at] != '=' || index >= 16) {
      *code = "vec-unknown";
      return -1;
    }
    const char *hex = p + at + 1;
    size_t digits = len - at - 1;
    if (digits >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
      hex += 2;
      digits -= 2;
    }
    if (digits != 32) {
      *code = "vec-value";
      return -1;
    }
    for (size_t i = 0; i < 32; i++) {
      char c = hex[i];
      int v;
      if (c >= '0' && c <= '9') v = c - '0';
      else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
      else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
      else {
        *code = "vec-value";
        return -1;
      }
      if (i % 2 == 0) table[index][i / 2] = (uint8_t)(v << 4);
      else table[index][i / 2] |= (uint8_t)v;
    }
    *given |= 1u << index;
    if (comma == NULL) break;
    p = comma + 1;
  }
  return 0;
}

/* Read the vector registers the stub stored after the call. The child writes them into its
 * own copy of g_ret_vecs, which is private after the fork, so the parent reads them the same
 * way it reads the input region: through the tracer, not through memory of its own. */
static int read_vecs(int pid, uint8_t out[16][16]) {
  for (size_t i = 0; i < sizeof(g_ret_vecs); i += 8) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, (void *)((uintptr_t)&g_ret_vecs + i), NULL);
    if (word == -1 && errno != 0) return -1;
    memcpy(((uint8_t *)out) + i, &word, 8);
  }
  return 0;
}
#endif

/* Where the parent writes the input region back, or NULL when the caller asked for none. */
static const char *g_dump_input_path = NULL;
static uint32_t g_canary_len = 0;
static uint8_t g_canary_head[MAX_CANARY_BYTES];
static uint8_t g_canary_tail[MAX_CANARY_BYTES];

static int parse_canary_hex(const char *hex, uint8_t out[MAX_CANARY_BYTES], uint32_t *len_out) {
  if (hex == NULL) return -1;
  size_t n = strlen(hex);
  if ((n % 2) != 0) return -1;
  size_t bytes = n / 2;
  if (bytes < MIN_CANARY_BYTES || bytes > MAX_CANARY_BYTES) return -1;
  for (size_t i = 0; i < bytes; i++) {
    char hi_c = hex[i * 2];
    char lo_c = hex[i * 2 + 1];
    int hi = (hi_c >= '0' && hi_c <= '9') ? (hi_c - '0')
           : (hi_c >= 'a' && hi_c <= 'f') ? (hi_c - 'a' + 10)
           : (hi_c >= 'A' && hi_c <= 'F') ? (hi_c - 'A' + 10) : -1;
    int lo = (lo_c >= '0' && lo_c <= '9') ? (lo_c - '0')
           : (lo_c >= 'a' && lo_c <= 'f') ? (lo_c - 'a' + 10)
           : (lo_c >= 'A' && lo_c <= 'F') ? (lo_c - 'A' + 10) : -1;
    if (hi < 0 || lo < 0) return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  *len_out = (uint32_t)bytes;
  return 0;
}
/* A catalog case writes its writable spans, so the caller can ask for a writable input
 * region. The default stays a read-only buffer, which is the leaf ABI every verifier
 * receipt was written against. */
static int g_rw_input = 0;
/* A caller that needs to know where its input lands before the run names the address, and
 * the mapping then fails rather than moving: a case that holds pointers into its own image
 * cannot have them silently point somewhere else. */
static uint64_t g_input_addr = 0;
/* A re-entrant run makes several calls into the same process, so descriptor and futex state
 * carries between them. Each call names its own entry registers; a call with none reuses the
 * previous set, which is what a case that only changes one value wants. */
#define MAX_CALLS 64
/* What a case can capture from the pipe its routine writes: the same bound a buffer has. A
 * routine that writes past it is reported as truncating, never silently cut short. */
#define MAX_PIPE_OUT 65536u
static int g_calls = 1;
#if GUEST_SUPPORTS_ENTRY_REGS
static uint64_t g_call_regs[MAX_CALLS][GUEST_ENTRY_REG_COUNT];
static uint32_t g_call_mask[MAX_CALLS];
static uint32_t g_call_relative[MAX_CALLS];
static int g_call_rows = 0;
#endif
/* A case's own pipes: its routine reads fd 3 and writes fd 4. The parent primes the first with
 * these bytes and keeps the read end of the second, so what was written is reported back. */
static const char *g_pipe_in_hex = NULL;
static int g_pipe_in_none = 0;
static int g_pipe_out_wanted = 0;
static uint64_t g_pipe_out_cap = 0;
/* Set when the caller asked for the vector registers the stub stored after the call. */
#if GUEST_SUPPORTS_ENTRY_REGS
static int g_read_vecs = 0;
#endif
static shared_page g_share_snap;

enum { REG_CODE = 1, REG_INPUT, REG_INPUT_GUARD, REG_STACK, REG_STACK_GUARD, REG_TEXT, REG_DATA, REG_RODATA, REG_SEG_GUARD };
enum { PERM_NONE = 0, PERM_R, PERM_RW, PERM_RX };

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int add_u64(uint64_t a, uint64_t b, uint64_t *out) {
  if (b > UINT64_MAX - a) return -1;
  *out = a + b;
  return 0;
}

static int mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
  if (a != 0 && b > UINT64_MAX / a) return -1;
  *out = a * b;
  return 0;
}

static int round_up_page(uint64_t n, uint64_t *out) {
  uint64_t padded = 0;
  if (add_u64(n, PAGE - 1, &padded) != 0) return -1;
  *out = (padded / PAGE) * PAGE;
  return 0;
}

/* Read the program headers. Every refusal here is a setup error with a name, because an
 * image the helper cannot map as written is not a weaker run: nothing starts.
 * When `static_pie` is 0 (default strict mode), zero-relocation zerolang ELF rules hold.
 * When `static_pie` is 1 (`--elf-mode static-pie`), `PT_INTERP` is still refused, `PT_DYNAMIC`
 * is audited through its `PT_LOAD`-mapped range to confirm zero `DT_NEEDED` entries and a
 * `DT_NULL` terminator, non-zero `ET_DYN` base addresses are rebased cleanly to `PIE_LOAD_BASE`,
 * and up to 32 `PT_LOAD` segments are admitted. */
static int elf_parse(const uint8_t *p, uint64_t len, elf_image *img, int static_pie, const char **error) {
  memset(img, 0, sizeof *img);
  if (len < 64) {
    *error = "elf-header-short";
    return -1;
  }
  if (p[0] != 0x7f || p[1] != 'E' || p[2] != 'L' || p[3] != 'F') {
    *error = "elf-magic";
    return -1;
  }
  if (p[4] != 2 || p[5] != 1) {
    *error = "elf-class";
    return -1;
  }
  uint16_t type = rd16(p + 16);
  if (type != ET_EXEC && type != ET_DYN) {
    *error = "elf-type";
    return -1;
  }
  if (rd16(p + 18) != GUEST_ELF_MACHINE) {
    *error = "elf-machine";
    return -1;
  }
  uint64_t raw_entry = rd64(p + 24);
  img->phoff = rd64(p + 32);
  uint64_t shoff = rd64(p + 40);
  img->phentsize = rd16(p + 54);
  img->phnum = rd16(p + 56);
  uint16_t shentsize = rd16(p + 58);
  uint16_t shnum = rd16(p + 60);
  if (img->phentsize != 56 || img->phnum == 0) {
    *error = "elf-header-short";
    return -1;
  }
  uint64_t ph_bytes = 0, ph_end = 0;
  if (mul_u64(img->phnum, img->phentsize, &ph_bytes) != 0 ||
      add_u64(img->phoff, ph_bytes, &ph_end) != 0 || ph_end > len) {
    *error = "elf-header-short";
    return -1;
  }
  if (!static_pie && shnum > 0) {
    uint64_t sh_bytes = 0, sh_end = 0;
    if (shentsize != 64 || shnum > 256 || mul_u64(shnum, shentsize, &sh_bytes) != 0 ||
        add_u64(shoff, sh_bytes, &sh_end) != 0 || sh_end > len) {
      *error = "elf-header-short";
      return -1;
    }
    for (uint64_t i = 0; i < shnum; i++) {
      uint32_t shtype = rd32(p + shoff + i * 64 + 4);
      if (shtype == 4 || shtype == 9) {
        *error = "elf-relocation";
        return -1;
      }
      if (shtype == 6) {
        *error = "elf-dynamic";
        return -1;
      }
    }
  }
  /* First pass: reject PT_INTERP unconditionally, record PT_DYNAMIC, and find min raw vaddr. */
  int have_load = 0;
  uint64_t min_raw_vaddr = UINT64_MAX;
  int have_dynamic = 0;
  uint64_t dyn_file_off = 0, dyn_raw_vaddr = 0, dyn_file_size = 0;
  for (uint64_t i = 0; i < img->phnum; i++) {
    uint64_t ph_step = 0, ph_at = 0;
    if (mul_u64(i, img->phentsize, &ph_step) != 0 || add_u64(img->phoff, ph_step, &ph_at) != 0) {
      *error = "elf-header-short";
      return -1;
    }
    const uint8_t *ph = p + ph_at;
    uint32_t ptype = rd32(ph);
    if (ptype == 3) {
      /* A PT_INTERP asks the kernel for a dynamic loader, which this guest cannot have. */
      *error = "elf-interpreter";
      return -1;
    }
    if (ptype == 2) {
      if (!static_pie || have_dynamic) {
        *error = "elf-dynamic";
        return -1;
      }
      have_dynamic = 1;
      dyn_file_off = rd64(ph + 8);
      dyn_raw_vaddr = rd64(ph + 16);
      dyn_file_size = rd64(ph + 32);
      continue;
    }
    if (ptype != PT_LOAD) continue;
    uint64_t mem_size = rd64(ph + 40);
    if (mem_size == 0) continue;
    uint64_t raw_vaddr = rd64(ph + 16);
    have_load = 1;
    if (raw_vaddr < min_raw_vaddr) min_raw_vaddr = raw_vaddr;
  }
  if (!have_load) {
    *error = "elf-segment";
    return -1;
  }
  uint64_t min_page = 0;
  if (type == ET_DYN) {
    if (!static_pie && min_raw_vaddr != 0) {
      *error = "elf-dynamic-base";
      return -1;
    }
    min_page = (min_raw_vaddr / PAGE) * PAGE;
    if (raw_entry < min_page || add_u64(PIE_LOAD_BASE, raw_entry - min_page, &img->entry) != 0) {
      *error = "elf-entry";
      return -1;
    }
  } else {
    img->entry = raw_entry;
  }
  int max_segs = static_pie ? MAX_SEGMENTS : MAX_SEGMENTS_STRICT;
  uint64_t total_mapped = 0;
  for (uint64_t i = 0; i < img->phnum; i++) {
    uint64_t ph_step = 0, ph_at = 0;
    if (mul_u64(i, img->phentsize, &ph_step) != 0 || add_u64(img->phoff, ph_step, &ph_at) != 0) {
      *error = "elf-header-short";
      return -1;
    }
    const uint8_t *ph = p + ph_at;
    if (rd32(ph) != PT_LOAD) continue;
    uint64_t file_off = rd64(ph + 8);
    uint64_t raw_vaddr = rd64(ph + 16);
    uint64_t file_size = rd64(ph + 32);
    uint64_t mem_size = rd64(ph + 40);
    uint64_t file_end = 0;
    if (file_size > mem_size || add_u64(file_off, file_size, &file_end) != 0 || file_end > len) {
      *error = "elf-segment";
      return -1;
    }
    if (mem_size == 0) continue; /* nothing to map, so nothing to check */
    if (img->count == max_segs) {
      *error = "elf-segments";
      return -1;
    }
    elf_segment seg;
    seg.flags = rd32(ph + 4);
    uint64_t vaddr = 0;
    if (type == ET_DYN) {
      if (raw_vaddr < min_page || add_u64(PIE_LOAD_BASE, raw_vaddr - min_page, &vaddr) != 0) {
        *error = "elf-segment";
        return -1;
      }
    } else {
      vaddr = raw_vaddr;
    }
    /* The only alignment the image has to keep is the one that lets a segment's bytes
     * land where its header puts them: its file offset reaches the page boundary the same
     * way its address does. A segment that breaks that would need its bytes moved inside
     * a page, which this helper never does. */
    seg.page_off = vaddr % PAGE;
    if ((file_off % PAGE) != seg.page_off || file_off < seg.page_off) {
      *error = "elf-segment-unaligned";
      return -1;
    }
    seg.base = vaddr - seg.page_off;
    seg.file_off = file_off - seg.page_off;
    uint64_t seg_file_size = 0, seg_file_end = 0, mem_span = 0, seg_end = 0;
    if (seg.base == 0 || add_u64(file_size, seg.page_off, &seg_file_size) != 0 ||
        add_u64(seg.file_off, seg_file_size, &seg_file_end) != 0 || seg_file_end > len ||
        add_u64(seg.page_off, mem_size, &mem_span) != 0 || round_up_page(mem_span, &seg.len) != 0 ||
        seg.len == 0 || seg_file_size > seg.len || add_u64(seg.base, seg.len, &seg_end) != 0 ||
        add_u64(total_mapped, seg.len, &total_mapped) != 0) {
      *error = "elf-segment";
      return -1;
    }
    seg.file_size = seg_file_size;
    seg.mem_size = mem_span;
    img->segment[img->count++] = seg;
  }
  if (img->count == 0) {
    *error = "elf-segment";
    return -1;
  }
  for (int i = 0; i < img->count; i++) {
    const elf_segment *seg = &img->segment[i];
    uint64_t seg_end = 0;
    if (add_u64(seg->base, seg->len, &seg_end) != 0) {
      *error = "elf-segment";
      return -1;
    }
    for (int j = i + 1; j < img->count; j++) {
      const elf_segment *other = &img->segment[j];
      uint64_t other_end = 0;
      if (add_u64(other->base, other->len, &other_end) != 0) {
        *error = "elf-segment";
        return -1;
      }
      if (seg->base < other_end && other->base < seg_end) {
        *error = "elf-segment-overlap";
        return -1;
      }
    }
  }
  if (have_dynamic) {
    /* Static-PIE PT_DYNAMIC audit: verify PT_DYNAMIC maps through a readable PT_LOAD at the
     * declared file offset, terminates with DT_NULL within p_filesz, and declares zero
     * DT_NEEDED / DT_AUXILIARY / DT_FILTER shared-library dependencies. */
    uint64_t dyn_end = 0;
    if (dyn_file_size < 16 || (dyn_file_size % 16) != 0 ||
        add_u64(dyn_file_off, dyn_file_size, &dyn_end) != 0 || dyn_end > len) {
      *error = "elf-dynamic";
      return -1;
    }
    uint64_t dyn_va = 0;
    if (type == ET_DYN) {
      if (dyn_raw_vaddr < min_page || add_u64(PIE_LOAD_BASE, dyn_raw_vaddr - min_page, &dyn_va) != 0) {
        *error = "elf-dynamic";
        return -1;
      }
    } else {
      dyn_va = dyn_raw_vaddr;
    }
    uint64_t dyn_va_end = 0;
    if (add_u64(dyn_va, dyn_file_size, &dyn_va_end) != 0) {
      *error = "elf-dynamic";
      return -1;
    }
    int dyn_mapped = 0;
    for (int i = 0; i < img->count; i++) {
      const elf_segment *seg = &img->segment[i];
      if ((seg->flags & PF_R) == 0) continue;
      uint64_t seg_file_va_end = 0;
      if (add_u64(seg->base, seg->file_size, &seg_file_va_end) != 0) continue;
      if (dyn_va >= seg->base && dyn_va_end <= seg_file_va_end) {
        uint64_t mapped_foff = seg->file_off + (dyn_va - seg->base);
        if (mapped_foff != dyn_file_off) {
          *error = "elf-dynamic";
          return -1;
        }
        dyn_mapped = 1;
        break;
      }
    }
    if (!dyn_mapped) {
      *error = "elf-dynamic";
      return -1;
    }
    uint64_t n_entries = dyn_file_size / 16;
    if (n_entries > MAX_DYNAMIC_ENTRIES) {
      *error = "elf-dynamic";
      return -1;
    }
    int saw_null = 0;
    for (uint64_t d = 0; d < n_entries; d++) {
      uint64_t tag = rd64(p + dyn_file_off + d * 16);
      if (tag == 0) { /* DT_NULL */
        saw_null = 1;
        break;
      }
      if (tag == 1 || tag == 0x7ffffffdULL || tag == 0x7fffffffULL) {
        /* DT_NEEDED, DT_AUXILIARY, DT_FILTER */
        *error = "elf-shared-lib";
        return -1;
      }
    }
    if (!saw_null) {
      *error = "elf-dynamic";
      return -1;
    }
  }
  int phdr_mapped = 0;
  for (int i = 0; i < img->count; i++) {
    const elf_segment *seg = &img->segment[i];
    if ((seg->flags & PF_R) == 0) continue;
    uint64_t raw_file_off = 0, seg_file_end = 0;
    if (add_u64(seg->file_off, seg->page_off, &raw_file_off) != 0 ||
        add_u64(seg->file_off, seg->file_size, &seg_file_end) != 0) {
      *error = "elf-segment";
      return -1;
    }
    if (img->phoff >= raw_file_off && ph_end <= seg_file_end) {
      uint64_t delta = img->phoff - seg->file_off;
      if (add_u64(seg->base, delta, &img->phdr_va) != 0) {
        *error = "elf-phdr-unmapped";
        return -1;
      }
      phdr_mapped = 1;
      break;
    }
  }
  if (!phdr_mapped) {
    *error = "elf-phdr-unmapped";
    return -1;
  }
  for (int i = 0; i < img->count; i++) {
    const elf_segment *seg = &img->segment[i];
    uint64_t seg_end = 0;
    if (add_u64(seg->base, seg->len, &seg_end) != 0) {
      *error = "elf-segment";
      return -1;
    }
    if (img->entry >= seg->base && img->entry < seg_end && (seg->flags & PF_X) != 0) return 0;
  }
  *error = "elf-entry";
  return -1;
}

/* Map `size` bytes with a PROT_NONE page on each side, preferring `base`. */
static void *map_guarded(uint64_t base, uint64_t size, uint64_t *total_out) {
  uint64_t aligned = 0, total = 0;
  if (round_up_page(size, &aligned) != 0 || add_u64(aligned, 2 * PAGE, &total) != 0) return NULL;
  void *got = mmap((void *)(uintptr_t)base, total, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (got == MAP_FAILED) got = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (got == MAP_FAILED) return NULL;
  *total_out = total;
  return (void *)((uint8_t *)got + PAGE);
}

/* Record one mapping in the page the parent reads, so a fault can be named by the region
 * it landed in instead of by a bound the host recomputes. */
static void add_region(uint32_t name, uint32_t perms, uint64_t base, uint64_t len, uint64_t file_off) {
  int i = g_share->region_count;
  if (i >= MAX_REGIONS) return;
  g_share->region[i].name = name;
  g_share->region[i].perms = perms;
  g_share->region[i].base = base;
  g_share->region[i].len = len;
  g_share->region[i].file_off = file_off;
  g_share->region_count = i + 1;
}

/* What the image asks for, as an mprotect flag set. Nothing here widens a request: a
 * segment the image marks read-only is never mapped writable once its bytes are in. */
static int segment_protection(uint32_t flags) {
  if ((flags & PF_X) != 0) return PROT_READ | PROT_EXEC;
  if ((flags & PF_W) != 0) return PROT_READ | PROT_WRITE;
  return PROT_READ;
}

static int page_in_any_segment(const elf_image *img, uint64_t page_addr) {
  for (int i = 0; i < img->count; i++) {
    const elf_segment *s = &img->segment[i];
    if (page_addr >= s->base && page_addr < s->base + s->len) return 1;
  }
  return 0;
}

static int guard_already_recorded(uint64_t page_addr) {
  for (int i = 0; i < g_share->region_count; i++) {
    if (g_share->region[i].name == REG_SEG_GUARD && g_share->region[i].base == page_addr) return 1;
  }
  return 0;
}

/* Map the page each PT_LOAD segment starts in, and copy its bytes so that its first one
 * lands at the address the header names. A page already taken is a setup error, never a
 * relocation. Any immediately adjacent unmapped page around a segment is reserved as a
 * PROT_NONE guard page. */
static int map_segments(const elf_image *img, const uint8_t *file, uint64_t file_len, uint64_t *guards_bytes_out) {
  uint64_t guards_bytes = 0;
  for (int i = 0; i < img->count; i++) {
    const elf_segment *seg = &img->segment[i];
    uint64_t seg_end = 0, file_end = 0;
    if (seg->base == 0 || seg->len == 0 || (seg->base % PAGE) != 0 || (seg->len % PAGE) != 0) return -1;
    if (add_u64(seg->base, seg->len, &seg_end) != 0) return -1;
    if (seg->file_size > seg->len) return -1;
    if (add_u64(seg->file_off, seg->file_size, &file_end) != 0 || file_end > file_len) return -1;
    void *got = mmap((void *)(uintptr_t)seg->base, seg->len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (got == MAP_FAILED || got != (void *)(uintptr_t)seg->base) return -1;
    if (seg->file_size > 0) memcpy(got, file + seg->file_off, seg->file_size);
    if (g_canary_len > 0 && (seg->flags & PF_W) != 0 && (seg->flags & PF_X) == 0) {
      if (seg->page_off > 0 && g_share->canary_slot_count < MAX_CANARY_SLOTS) {
        uint32_t head_len = g_canary_len < seg->page_off ? g_canary_len : (uint32_t)seg->page_off;
        uint32_t exp_off = g_canary_len - head_len;
        uint64_t off_in_page = seg->page_off - head_len;
        memcpy((uint8_t *)got + off_in_page, g_canary_head + exp_off, head_len);
        int idx = g_share->canary_slot_count++;
        g_share->canary_slots[idx].addr = seg->base + off_in_page;
        g_share->canary_slots[idx].len = head_len;
        g_share->canary_slots[idx].side = 1;
        g_share->canary_slots[idx].exp_off = exp_off;
      }
      if (seg->mem_size < seg->len && g_share->canary_slot_count < MAX_CANARY_SLOTS) {
        uint64_t slack = seg->len - seg->mem_size;
        uint32_t tail_len = g_canary_len < slack ? g_canary_len : (uint32_t)slack;
        memcpy((uint8_t *)got + seg->mem_size, g_canary_tail, tail_len);
        int idx = g_share->canary_slot_count++;
        g_share->canary_slots[idx].addr = seg->base + seg->mem_size;
        g_share->canary_slots[idx].len = tail_len;
        g_share->canary_slots[idx].side = 2;
        g_share->canary_slots[idx].exp_off = 0;
      }
    }
    if ((seg->flags & PF_X) != 0) __builtin___clear_cache((char *)got, (char *)got + seg->len);
    int prot = segment_protection(seg->flags);
    if (prot != (PROT_READ | PROT_WRITE) && mprotect(got, seg->len, prot) != 0) return -1;
    /* Memory past the file bytes is zero, from the anonymous mapping, as the image asks. */
    uint32_t name = (seg->flags & PF_X) != 0 ? REG_TEXT : ((seg->flags & PF_W) != 0 ? REG_DATA : REG_RODATA);
    uint32_t perms = (seg->flags & PF_X) != 0 ? PERM_RX : ((seg->flags & PF_W) != 0 ? PERM_RW : PERM_R);
    add_region(name, perms, seg->base, seg->len, seg->file_off);
    if (g_share->region_count > 0) g_share->region[g_share->region_count - 1].file_size = seg->file_size;
  }
  for (int i = 0; i < img->count; i++) {
    const elf_segment *seg = &img->segment[i];
    if (seg->base >= 2 * PAGE) {
      uint64_t before = seg->base - PAGE;
      if (!page_in_any_segment(img, before) && !guard_already_recorded(before)) {
        void *g = mmap((void *)(uintptr_t)before, PAGE, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (g != MAP_FAILED && g == (void *)(uintptr_t)before) {
          add_region(REG_SEG_GUARD, PERM_NONE, before, PAGE, 0);
          if (add_u64(guards_bytes, PAGE, &guards_bytes) != 0) return -1;
        }
      }
    }
    uint64_t after = 0;
    if (add_u64(seg->base, seg->len, &after) == 0 && !page_in_any_segment(img, after) &&
        !guard_already_recorded(after)) {
      void *g = mmap((void *)(uintptr_t)after, PAGE, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (g != MAP_FAILED && g == (void *)(uintptr_t)after) {
        add_region(REG_SEG_GUARD, PERM_NONE, after, PAGE, 0);
        if (add_u64(guards_bytes, PAGE, &guards_bytes) != 0) return -1;
      }
    }
  }
  *guards_bytes_out = guards_bytes;
  return 0;
}

/* The stack the kernel would have built: the argument strings at the top, then the
 * 16-byte AT_RANDOM block, then the vector of argc, argv, a null, an empty environment,
 * and the auxiliary vector. Byte offsets are counted from the top of the stack down. */
static int build_program_stack(uint8_t *stack, uint64_t stack_bytes, const elf_image *img, const guest_plan *plan,
                              uint64_t *sp_out) {
  if (plan->argc < 0 || plan->argc > MAX_ARGV || img->count <= 0) return -1;
  uint64_t base = (uint64_t)(uintptr_t)stack;
  uint64_t end = 0;
  if (add_u64(base, stack_bytes, &end) != 0) return -1;
  uint64_t top = end & ~(uint64_t)15;
  if (top < base) return -1;
  uint64_t argp[MAX_ARGV];
  for (int i = plan->argc - 1; i >= 0; i--) {
    uint64_t n = 0, need = 0;
    if (add_u64((uint64_t)strlen(plan->argv[i]), 1, &n) != 0 || add_u64(n, 64, &need) != 0) return -1;
    if (top - base < need) return -1;
    top -= n;
    memcpy((void *)(uintptr_t)top, plan->argv[i], (size_t)n);
    argp[i] = top;
  }
  uint64_t random_bytes = 0;
  if (top - base < 16 + 64) return -1;
  top -= 16;
  random_bytes = top;
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd >= 0) {
    ssize_t got = read(fd, (void *)(uintptr_t)top, 16);
    (void)got;
    close(fd);
  }

  /* argc, argv, the null that ends it, the null that ends an empty environment, and 17
   * auxiliary pairs plus AT_NULL. AT_SYSINFO_EHDR is intentionally omitted so runtimes
   * fall back to real supervised syscalls rather than an unmapped vDSO page. The count
   * is fixed, so the vector's address is known before any of it is written. */
  const uint64_t aux_pairs = 18;
  const uint64_t words = 1 + (uint64_t)plan->argc + 1 + 1 + 2 * aux_pairs;
  top &= ~(uint64_t)15;
  uint64_t vec_bytes = 0, min_bytes = 0;
  if (top < base || mul_u64(words, 8, &vec_bytes) != 0 ||
      mul_u64(words + 2, 8, &min_bytes) != 0 || top - base < min_bytes)
    return -1;
  uint64_t sp = top - vec_bytes;
  if ((sp & 15) != 0) {
    if (sp - base < 8) return -1;
    sp -= 8; /* the ABI enters with a 16-byte aligned stack */
  }
  if (sp - base < 64) return -1;
  long clktck = sysconf(_SC_CLK_TCK);
  uint64_t hz = clktck > 0 ? (uint64_t)clktck : (uint64_t)100;
  uint64_t hwcap = (uint64_t)getauxval(AT_HWCAP);
  uint64_t hwcap2 = (uint64_t)getauxval(AT_HWCAP2);
  uint64_t execfn = plan->argc > 0 ? argp[0] : 0;
  uint64_t *w = (uint64_t *)(uintptr_t)sp;
  uint64_t k = 0;
  w[k++] = (uint64_t)plan->argc;
  for (int i = 0; i < plan->argc; i++) w[k++] = argp[i];
  w[k++] = 0;
  w[k++] = 0; /* envp is empty: the guest is given no environment */
  w[k++] = 4; w[k++] = img->phentsize;                    /* AT_PHENT */
  w[k++] = 5; w[k++] = img->phnum;                        /* AT_PHNUM */
  w[k++] = 3; w[k++] = img->phdr_va;                      /* AT_PHDR */
  w[k++] = 6; w[k++] = PAGE;                              /* AT_PAGESZ */
  w[k++] = 9; w[k++] = img->entry;                        /* AT_ENTRY */
  w[k++] = 7; w[k++] = 0;                                 /* AT_BASE: no loader */
  w[k++] = 8; w[k++] = 0;                                 /* AT_FLAGS */
  w[k++] = 11; w[k++] = (uint64_t)getuid();               /* AT_UID */
  w[k++] = 12; w[k++] = (uint64_t)geteuid();              /* AT_EUID */
  w[k++] = 13; w[k++] = (uint64_t)getgid();               /* AT_GID */
  w[k++] = 14; w[k++] = (uint64_t)getegid();              /* AT_EGID */
  w[k++] = 16; w[k++] = hwcap;                            /* AT_HWCAP */
  w[k++] = 17; w[k++] = hz;                               /* AT_CLKTCK */
  w[k++] = 23; w[k++] = 0;                                /* AT_SECURE */
  w[k++] = 25; w[k++] = random_bytes;                     /* AT_RANDOM */
  w[k++] = 26; w[k++] = hwcap2;                           /* AT_HWCAP2 */
  w[k++] = 31; w[k++] = execfn;                           /* AT_EXECFN */
  w[k++] = 0; w[k++] = 0;                                 /* AT_NULL */
  if (k != words) return -1; /* the count above and the vector written here disagree */
  *sp_out = sp;
  return 0;
}

static uint8_t *read_file(const char *path, uint64_t max, uint64_t *len, int *too_large) {
  *too_large = 0;
  *len = 0;
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return NULL;
  }
  if (st.st_size < 0) {
    close(fd);
    return NULL;
  }
  if ((uint64_t)st.st_size > max) {
    close(fd);
    *too_large = 1;
    uint8_t *empty = malloc(1);
    return empty;
  }
  uint64_t limit = max < UINT64_MAX ? max + 1 : UINT64_MAX;
  size_t cap = (size_t)(st.st_size > 0 ? (uint64_t)st.st_size + 1 : 4096);
  if (cap > limit) cap = (size_t)limit;
  if (cap < 1) cap = 1;
  uint8_t *data = malloc(cap);
  uint64_t n = 0;
  if (data == NULL) {
    close(fd);
    return NULL;
  }
  for (;;) {
    if (n > max) {
      *too_large = 1;
      break;
    }
    if (n == cap) {
      uint64_t next_cap = cap <= UINT64_MAX / 2 ? (uint64_t)cap * 2 : limit;
      if (next_cap > limit) next_cap = limit;
      if (next_cap <= cap) {
        *too_large = 1;
        break;
      }
      uint8_t *grow = realloc(data, (size_t)next_cap);
      if (grow == NULL) {
        free(data);
        close(fd);
        return NULL;
      }
      data = grow;
      cap = (size_t)next_cap;
    }
    size_t want = cap - (size_t)n;
    ssize_t got = read(fd, data + n, want);
    if (got < 0) {
      if (errno == EINTR) continue;
      free(data);
      close(fd);
      return NULL;
    }
    if (got == 0) break;
    n += (uint64_t)got;
  }
  close(fd);
  if (n > max) *too_large = 1;
  *len = n;
  return data;
}

static int write_proc_text(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t len = strlen(text);
  ssize_t got = write(fd, text, len);
  int saved = errno;
  close(fd);
  errno = saved;
  return got == (ssize_t)len ? 0 : -1;
}

/* Map the caller's UID and GID inside the fresh user namespace so tmpfs mounts can allocate
 * inodes owned by the caller without requiring privileges outside the namespace. */
static int write_id_map(uid_t uid, gid_t gid) {
  char line[64];
  (void)write_proc_text("/proc/self/setgroups", "deny");
  snprintf(line, sizeof line, "%u %u 1\n", (unsigned)uid, (unsigned)uid);
  if (write_proc_text("/proc/self/uid_map", line) != 0) return -1;
  snprintf(line, sizeof line, "%u %u 1\n", (unsigned)gid, (unsigned)gid);
  if (write_proc_text("/proc/self/gid_map", line) != 0) return -1;
  return 0;
}

/* Probe whether unprivileged CLONE_NEWUSER + uid/gid map works without mutating the caller's
 * namespace (prevents entering an AppArmor-restricted unmapped userns where unshare succeeds but
 * uid_map fails and execveat(memfd) subsequently returns EACCES). */
static int probe_userns_idmap_usable(uid_t uid, gid_t gid) {
  pid_t p = fork();
  if (p < 0) return 0;
  if (p == 0) {
    if (syscall(SYS_unshare, (unsigned long)(CLONE_NEWUSER | CLONE_NEWNS)) != 0) _exit(1);
    if (write_id_map(uid, gid) != 0) _exit(1);
    _exit(0);
  }
  int st = 0;
  while (waitpid(p, &st, 0) < 0) {
    if (errno != EINTR) return 0;
  }
  return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int copy_output_dir_fd(int src_fd, int dst_fd, uint64_t *bytes_left, uint64_t *inodes_left, int depth,
                              uint64_t export_deadline, char *err_detail, size_t err_size) {
  int dup_fd = dup(src_fd);
  if (dup_fd < 0) {
    snprintf(err_detail, err_size, "failed to duplicate staged output directory descriptor");
    return -1;
  }
  DIR *dir = fdopendir(dup_fd);
  if (dir == NULL) {
    close(dup_fd);
    snprintf(err_detail, err_size, "failed to open staged output directory stream");
    return -1;
  }
  int rc = 0;
  for (;;) {
    if (now_us() > export_deadline) {
      snprintf(err_detail, err_size, "exporting staged output exceeded deadline");
      rc = -1;
      break;
    }
    errno = 0;
    struct dirent *ent = readdir(dir);
    if (ent == NULL) {
      if (errno != 0) {
        snprintf(err_detail, err_size, "failed to read staged output directory");
        rc = -1;
      }
      break;
    }
    const char *name = ent->d_name;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
    if (*inodes_left == 0) {
      snprintf(err_detail, err_size, "staged output exceeded aggregate inode quota");
      rc = -1;
      break;
    }
    struct stat st;
    if (fstatat(src_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      snprintf(err_detail, err_size, "failed to stat staged output entry");
      rc = -1;
      break;
    }
    if (S_ISDIR(st.st_mode)) {
      if (depth >= OUTPUT_COPY_MAX_DEPTH) {
        snprintf(err_detail, err_size, "staged output directory nesting exceeded limit");
        rc = -1;
        break;
      }
      (*inodes_left)--;
      mode_t dir_mode = (mode_t)(st.st_mode & 0777);
      if (mkdirat(dst_fd, name, dir_mode) != 0 && errno != EEXIST) {
        snprintf(err_detail, err_size, "failed to create destination directory in --output-dir");
        rc = -1;
        break;
      }
      int sub_src = openat(src_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
      if (sub_src < 0) {
        snprintf(err_detail, err_size, "failed to open staged output subdirectory");
        rc = -1;
        break;
      }
      int sub_dst = openat(dst_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
      if (sub_dst < 0) {
        close(sub_src);
        snprintf(err_detail, err_size, "failed to open destination subdirectory in --output-dir");
        rc = -1;
        break;
      }
      int sub_rc = copy_output_dir_fd(sub_src, sub_dst, bytes_left, inodes_left, depth + 1, export_deadline,
                                      err_detail, err_size);
      close(sub_dst);
      close(sub_src);
      if (sub_rc != 0) {
        rc = -1;
        break;
      }
      continue;
    }
    if (!S_ISREG(st.st_mode)) {
      snprintf(err_detail, err_size, "cannot export non-regular entry from --output-dir");
      rc = -1;
      break;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > *bytes_left) {
      snprintf(err_detail, err_size, "staged output exceeded aggregate byte quota");
      rc = -1;
      break;
    }
    (*inodes_left)--;
    int sfd = openat(src_fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (sfd < 0) {
      snprintf(err_detail, err_size, "failed to open staged output file");
      rc = -1;
      break;
    }
    struct stat fst;
    if (fstat(sfd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size < 0 || (uint64_t)fst.st_size > *bytes_left) {
      close(sfd);
      snprintf(err_detail, err_size, "staged output file failed quota or type check");
      rc = -1;
      break;
    }
    /* Reject pre-existing non-regular destination entries (FIFOs, devices, symlinks, dirs)
     * before opening, and open non-blocking without O_TRUNC until fstat confirms S_ISREG. */
    struct stat pre_st;
    if (fstatat(dst_fd, name, &pre_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(pre_st.st_mode)) {
      close(sfd);
      snprintf(err_detail, err_size, "destination output entry is not a regular file");
      rc = -1;
      break;
    }
    /* Preserve the more restrictive rw permission bits between the staged file and any
     * existing destination file, never widening an existing 0600 file or setting exec/special bits. */
    mode_t file_mode = (mode_t)(fst.st_mode & 0666);
    int dfd = openat(dst_fd, name, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, file_mode);
    if (dfd < 0) {
      close(sfd);
      snprintf(err_detail, err_size, "failed to create destination file in --output-dir");
      rc = -1;
      break;
    }
    struct stat dst_st;
    if (fstat(dfd, &dst_st) != 0 || !S_ISREG(dst_st.st_mode)) {
      close(dfd);
      close(sfd);
      snprintf(err_detail, err_size, "destination output entry is not a regular file");
      rc = -1;
      break;
    }
    mode_t final_mode = (mode_t)((dst_st.st_mode & 0666) & file_mode);
    if ((dst_st.st_mode & 07777) != final_mode && fchmod(dfd, final_mode) != 0) {
      close(dfd);
      close(sfd);
      unlinkat(dst_fd, name, 0);
      snprintf(err_detail, err_size, "failed to apply mode to destination file in --output-dir");
      rc = -1;
      break;
    }
    if (ftruncate(dfd, 0) != 0) {
      close(dfd);
      close(sfd);
      snprintf(err_detail, err_size, "failed to truncate destination file in --output-dir");
      rc = -1;
      break;
    }
    uint8_t buf[65536];
    int failed = 0;
    int timed_out = 0;
    for (;;) {
      if (now_us() > export_deadline) {
        timed_out = 1;
        failed = 1;
        break;
      }
      ssize_t n = read(sfd, buf, sizeof buf);
      if (n < 0) {
        if (errno == EINTR) continue;
        failed = 1;
        break;
      }
      if (n == 0) break;
      if ((uint64_t)n > *bytes_left) {
        failed = 1;
        break;
      }
      size_t off = 0;
      while (off < (size_t)n) {
        if (now_us() > export_deadline) {
          timed_out = 1;
          failed = 1;
          break;
        }
        ssize_t w = write(dfd, buf + off, (size_t)n - off);
        if (w < 0) {
          if (errno == EINTR) continue;
          failed = 1;
          break;
        }
        off += (size_t)w;
      }
      if (failed) break;
      *bytes_left -= (uint64_t)n;
    }
    int close_rc = close(dfd);
    close(sfd);
    if (failed || close_rc != 0) {
      unlinkat(dst_fd, name, 0);
      snprintf(err_detail, err_size,
               timed_out ? "exporting staged output exceeded deadline"
                         : "failed to write destination file in --output-dir");
      rc = -1;
      break;
    }
  }
  closedir(dir);
  return rc;
}

static int copy_output_stage(const char *stage_dir, const char *dest_dir, char *err_detail, size_t err_size) {
  int src_fd = open(stage_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (src_fd < 0) {
    snprintf(err_detail, err_size, "failed to open staged output directory");
    return -1;
  }
  int dst_fd = open(dest_dir, O_RDONLY | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC);
  if (dst_fd < 0) {
    close(src_fd);
    snprintf(err_detail, err_size, "failed to open destination --output-dir");
    return -1;
  }
  uint64_t bytes_left = OUTPUT_QUOTA_BYTES;
  uint64_t inodes_left = OUTPUT_QUOTA_INODES;
  uint64_t export_deadline = now_us() + OUTPUT_EXPORT_DEADLINE_US;
  int rc = copy_output_dir_fd(src_fd, dst_fd, &bytes_left, &inodes_left, 0, export_deadline, err_detail, err_size);
  close(dst_fd);
  close(src_fd);
  return rc;
}

static void remove_dir_contents_fd(int dir_fd, dev_t root_dev, int depth) {
  if (depth > ROOT_CLEANUP_MAX_DEPTH) {
    close(dir_fd);
    return;
  }
  DIR *d = fdopendir(dir_fd);
  if (d == NULL) {
    close(dir_fd);
    return;
  }
  int fd = dirfd(d);
  int removed;
  do {
    removed = 0;
    rewinddir(d);
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
      if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
      struct stat est;
      if (fstatat(fd, ent->d_name, &est, AT_SYMLINK_NOFOLLOW) != 0) continue;
      if (S_ISDIR(est.st_mode)) {
        if (est.st_dev != root_dev) {
          if (unlinkat(fd, ent->d_name, AT_REMOVEDIR) == 0) removed = 1;
          continue;
        }
        int sub_fd = openat(fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sub_fd < 0 && errno == EACCES) {
          (void)fchmodat(fd, ent->d_name, 0700, 0);
          sub_fd = openat(fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (sub_fd >= 0) remove_dir_contents_fd(sub_fd, root_dev, depth + 1);
        if (unlinkat(fd, ent->d_name, AT_REMOVEDIR) == 0) removed = 1;
      } else {
        if (unlinkat(fd, ent->d_name, 0) == 0) removed = 1;
      }
    }
  } while (removed);
  closedir(d);
}

static void cleanup_root_dir(const char *root_dir, int made_root, int root_tmpfs,
                             int output_staged, const char *output_stage) {
  if (output_staged && output_stage != NULL && output_stage[0] != 0) {
    umount2(output_stage, MNT_DETACH);
    rmdir(output_stage);
  }
  if (root_dir != NULL) {
    char fix_dir[4096];
    if (snprintf(fix_dir, sizeof fix_dir, "%s/fixture", root_dir) > 0) {
      umount2(fix_dir, MNT_DETACH);
      rmdir(fix_dir);
    }
  }
  if (root_tmpfs && root_dir != NULL) {
    umount2(root_dir, MNT_DETACH);
  }
  if (made_root && root_dir != NULL) {
    int rfd = open(root_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rfd >= 0) {
      struct stat rst;
      if (fstat(rfd, &rst) == 0) remove_dir_contents_fd(rfd, rst.st_dev, 0);
      else close(rfd);
    }
    rmdir(root_dir);
  }
}

/* ---- the child ------------------------------------------------------- */

#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef GUEST_AT_RECURSIVE
#define GUEST_AT_RECURSIVE 0x8000
#endif
#ifndef GUEST_MOUNT_ATTR_RDONLY
#define GUEST_MOUNT_ATTR_RDONLY 0x00000001ULL
#endif

struct guest_mount_attr {
  uint64_t attr_set;
  uint64_t attr_clr;
  uint64_t propagation;
  uint64_t userns_fd;
};

static size_t unescape_mountinfo_path(const char *src, size_t src_len, char *dst, size_t dst_cap) {
  size_t out = 0;
  for (size_t i = 0; i < src_len && out + 1 < dst_cap; i++) {
    if (src[i] == '\\' && i + 3 < src_len &&
        src[i + 1] >= '0' && src[i + 1] <= '7' &&
        src[i + 2] >= '0' && src[i + 2] <= '7' &&
        src[i + 3] >= '0' && src[i + 3] <= '7') {
      unsigned v = (unsigned)(src[i + 1] - '0') * 64u +
                   (unsigned)(src[i + 2] - '0') * 8u +
                   (unsigned)(src[i + 3] - '0');
      dst[out++] = (char)v;
      i += 3;
    } else {
      dst[out++] = src[i];
    }
  }
  dst[out] = '\0';
  return out;
}

static unsigned long mountinfo_vfs_flags(const char *opts, size_t len, int *is_ro_out) {
  unsigned long flags = 0;
  int is_ro = 0;
  size_t i = 0;
  while (i < len) {
    size_t start = i;
    while (i < len && opts[i] != ',') i++;
    size_t tok_len = i - start;
    const char *tok = opts + start;
    if (tok_len == 2 && memcmp(tok, "ro", 2) == 0) is_ro = 1;
    else if (tok_len == 6 && memcmp(tok, "nosuid", 6) == 0) flags |= MS_NOSUID;
    else if (tok_len == 5 && memcmp(tok, "nodev", 5) == 0) flags |= MS_NODEV;
    else if (tok_len == 6 && memcmp(tok, "noexec", 6) == 0) flags |= MS_NOEXEC;
    else if (tok_len == 7 && memcmp(tok, "noatime", 7) == 0) flags |= MS_NOATIME;
    else if (tok_len == 10 && memcmp(tok, "nodiratime", 10) == 0) flags |= MS_NODIRATIME;
    else if (tok_len == 8 && memcmp(tok, "relatime", 8) == 0) flags |= MS_RELATIME;
    if (i < len && opts[i] == ',') i++;
  }
  if (is_ro_out != NULL) *is_ro_out = is_ro;
  return flags;
}

static int mount_path_in_tree(const char *mp, const char *target, size_t target_len) {
  if (strncmp(mp, target, target_len) != 0) return 0;
  return mp[target_len] == '\0' || mp[target_len] == '/';
}

/* Walk `/proc/self/mountinfo` for every mount at or under `target`.
 * When `do_remount` is non-zero, remounts every non-ro matching mount with MS_BIND|MS_REMOUNT|MS_RDONLY
 * preserving locked VFS flags. When `do_remount` is zero, verifies every matching mount is already `ro`.
 * Returns 0 on success (with at least `target` itself matched), -1 on any failure (fail closed). */
static int scan_fixture_mountinfo(const char *target, int do_remount) {
  size_t target_len = strlen(target);
  while (target_len > 1 && target[target_len - 1] == '/') target_len--;
  int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t cap = 65536;
  char *buf = (char *)malloc(cap);
  if (buf == NULL) {
    close(fd);
    return -1;
  }
  size_t total = 0;
  for (;;) {
    if (total + 4096 >= cap) {
      if (cap >= 4 * 1024 * 1024) {
        free(buf);
        close(fd);
        return -1;
      }
      cap *= 2;
      char *nb = (char *)realloc(buf, cap);
      if (nb == NULL) {
        free(buf);
        close(fd);
        return -1;
      }
      buf = nb;
    }
    ssize_t n = read(fd, buf + total, cap - 1 - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      free(buf);
      close(fd);
      return -1;
    }
    if (n == 0) break;
    total += (size_t)n;
  }
  close(fd);
  buf[total] = '\0';

  int saw_root = 0;
  int ok = 1;
  const char *p = buf;
  while (*p != '\0') {
    const char *nl = strchr(p, '\n');
    size_t line_len = nl != NULL ? (size_t)(nl - p) : strlen(p);
    /* mountinfo fields: 0=id 1=parent 2=maj:min 3=root 4=mountpoint 5=vfs_opts ... */
    const char *fields[6] = {NULL};
    size_t flens[6] = {0};
    size_t pos = 0;
    int nf = 0;
    while (pos < line_len && nf < 6) {
      while (pos < line_len && p[pos] == ' ') pos++;
      size_t start = pos;
      while (pos < line_len && p[pos] != ' ') pos++;
      if (pos > start) {
        fields[nf] = p + start;
        flens[nf] = pos - start;
        nf++;
      }
    }
    if (nf >= 6) {
      char mp[4096];
      unescape_mountinfo_path(fields[4], flens[4], mp, sizeof mp);
      if (mount_path_in_tree(mp, target, target_len)) {
        if (strlen(mp) == target_len && memcmp(mp, target, target_len) == 0) saw_root = 1;
        int is_ro = 0;
        unsigned long vfs_flags = mountinfo_vfs_flags(fields[5], flens[5], &is_ro);
        if (!is_ro) {
          if (!do_remount) {
            ok = 0;
            break;
          }
          if (mount(NULL, mp, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | vfs_flags, NULL) != 0) {
            ok = 0;
            break;
          }
        }
      }
    }
    if (nl == NULL) break;
    p = nl + 1;
  }
  free(buf);
  return (ok && saw_root) ? 0 : -1;
}

/* Recursively make `target` and every submount imported by `MS_BIND | MS_REC` read-only.
 * Uses atomic `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` on Linux 5.12+, falls back
 * to remounting every mount in `/proc/self/mountinfo` under `target` on older kernels, and
 * verifies fail-closed that no mount in the fixture subtree remains writable. */
static int remount_fixture_tree_ro(const char *target) {
  struct guest_mount_attr attr;
  memset(&attr, 0, sizeof attr);
  attr.attr_set = GUEST_MOUNT_ATTR_RDONLY;
  if (syscall(SYS_mount_setattr, AT_FDCWD, target, GUEST_AT_RECURSIVE, &attr, sizeof attr) == 0) {
    /* Confirm every mount under `target` is read-only when `/proc/self/mountinfo` is accessible;
     * if mountinfo itself is unavailable, `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` already
     * atomically applied `MOUNT_ATTR_RDONLY` across the entire mount subtree in-kernel. */
    if (access("/proc/self/mountinfo", R_OK) == 0) {
      return scan_fixture_mountinfo(target, 0);
    }
    return 0;
  }
  if (scan_fixture_mountinfo(target, 1) != 0) return -1;
  return scan_fixture_mountinfo(target, 0);
}

/* Everything the guest is allowed to see is built here, under ptrace, before the first
 * guest instruction. A failure is a setup error: the child leaves with 120 plus a step. */
static void child_run(const guest_plan *plan) {
  /* The empty root is the belt to Landlock's braces: where the host allows it, it takes
   * away the paths themselves. Where it does not, the run still has every file access
   * denied, and the reply says which of the two happened. */
  int root_ok = 0;
  /* The child opens the fixture itself: the descriptors it inherited were closed before
   * this ran, and a rule names an inode through a descriptor, so the open has to happen
   * here, before the root changes. */
  int read_fd = plan->fixture_dir == NULL ? -1 : open(plan->fixture_dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (plan->fixture_dir != NULL && read_fd < 0) _exit(CHILD_NO_FIXTURE);
  int write_fd = plan->output_dir == NULL ? -1 : open(plan->output_dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (plan->output_dir != NULL && write_fd < 0) _exit(CHILD_NO_OUTPUT);
  /* The read-only fixture directory and optional writable output directory are bind-mounted
   * inside the empty root before chroot. */
  int fixture_mounted = 0;
  if (read_fd >= 0 && plan->root != NULL) {
    char target[4096];
    if (snprintf(target, sizeof target, "%s/fixture", plan->root) > 0 && mkdir(target, 0555) == 0) {
      /* A recursive bind mount takes its source's flags AND imports every submount under it,
       * while a plain `MS_BIND | MS_REMOUNT | MS_RDONLY` only covers `target` itself. Make
       * `target` AND every imported submount read-only (fail-closed) or tear the mount down. */
      if (mount(plan->fixture_dir, target, NULL, MS_BIND | MS_REC, NULL) == 0) {
        if (remount_fixture_tree_ro(target) == 0) fixture_mounted = 1;
        else umount2(target, MNT_DETACH);
      }
    }
  }
  int output_mounted = 0;
  if (plan->root != NULL && chroot(plan->root) == 0 && chdir("/") == 0) root_ok = 1;
  /* When --output-dir is requested, the parent already mounted a quota-enforced tmpfs at
   * `<root>/output`. Without entering that root, no aggregate byte/inode quota holds. */
  if (write_fd >= 0 && root_ok) output_mounted = 1;

  uint64_t mapped = 0;
  if (plan->elf != NULL) {
    uint64_t guards_bytes = 0;
    if (map_segments(plan->elf, plan->code, plan->code_len, &guards_bytes) != 0) _exit(CHILD_ELF_LAYOUT);
    /* The leaf's single code range does not exist here: the segments are the ranges, and
     * they are in the region table. */
    g_share->code_base = 0;
    g_share->code_len = 0;
    g_share->entry = plan->elf->entry;
    if (add_u64(mapped, guards_bytes, &mapped) != 0) _exit(CHILD_ELF_LAYOUT);
    for (int i = 0; i < plan->elf->count; i++) {
      if (add_u64(mapped, plan->elf->segment[i].len, &mapped) != 0) _exit(CHILD_ELF_LAYOUT);
    }
  } else if (plan->foreign_ro_count > 0 || plan->code_va_given != 0) {
    /* Map the leaf code and every verified read-only RODATA region inside one contiguous
     * PROT_NONE virtual reservation so every relative VA (RIP-relative / ADRP) is preserved
     * verbatim while all gap pages and outer guards stay PROT_NONE. */
    uint64_t pmask = ~(PAGE - 1);
    uint64_t code_va = plan->code_va_given != 0 ? plan->code_va : 0;
    uint64_t code_end = 0;
    if (add_u64(code_va, plan->code_len, &code_end) != 0) _exit(CHILD_ELF_LAYOUT);
    uint64_t code_page_lo = code_va & pmask;
    uint64_t code_page_hi = 0;
    if (round_up_page(code_end, &code_page_hi) != 0 || code_page_hi <= code_page_lo) _exit(CHILD_ELF_LAYOUT);
    uint64_t span_lo = code_page_lo;
    uint64_t span_hi = code_page_hi;
    uint64_t ro_lo[MAX_FOREIGN_RODATA];
    uint64_t ro_hi[MAX_FOREIGN_RODATA];
    for (int r = 0; r < plan->foreign_ro_count; r++) {
      uint64_t rva = plan->foreign_ro[r].va;
      uint64_t rlen = plan->foreign_ro[r].len;
      uint64_t rend = 0;
      if (rlen == 0 || add_u64(rva, rlen, &rend) != 0) _exit(CHILD_ELF_LAYOUT);
      ro_lo[r] = rva & pmask;
      if (round_up_page(rend, &ro_hi[r]) != 0 || ro_hi[r] <= ro_lo[r]) _exit(CHILD_ELF_LAYOUT);
      if (ro_lo[r] < code_page_hi && code_page_lo < ro_hi[r]) _exit(CHILD_ELF_LAYOUT);
      for (int q = 0; q < r; q++) {
        if (ro_lo[r] < ro_hi[q] && ro_lo[q] < ro_hi[r]) _exit(CHILD_ELF_LAYOUT);
      }
      if (ro_lo[r] < span_lo) span_lo = ro_lo[r];
      if (ro_hi[r] > span_hi) span_hi = ro_hi[r];
    }
    uint64_t span_bytes = span_hi - span_lo;
    uint64_t total_res = 0;
    if (span_bytes == 0 || span_bytes > MAX_FOREIGN_VA_SPAN ||
        add_u64(span_bytes, 2 * PAGE, &total_res) != 0)
      _exit(CHILD_ELF_LAYOUT);
    void *res = mmap(NULL, total_res, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (res == MAP_FAILED) _exit(CHILD_ELF_LAYOUT);
    uint64_t res_inner = (uint64_t)(uintptr_t)((uint8_t *)res + PAGE);
    /* Unsigned wrap-safe translation: `va_mapped = res_inner + (va - span_lo)`. */
    uint64_t code_map_addr = res_inner + (code_page_lo - span_lo);
    uint64_t code_map_len = code_page_hi - code_page_lo;
    uint64_t code_entry_addr = res_inner + (code_va - span_lo);
    if (mprotect((void *)(uintptr_t)code_map_addr, code_map_len, PROT_READ | PROT_WRITE) != 0) _exit(121);
#if GUEST_ELF_MACHINE == 62
    memset((void *)(uintptr_t)code_map_addr, 0xcc, code_map_len);
#endif
    if (plan->code_prefix != NULL && plan->code_prefix_len > 0) {
      if (plan->code_prefix_len > code_entry_addr - code_map_addr) _exit(CHILD_ELF_LAYOUT);
      memcpy((void *)(uintptr_t)(code_entry_addr - plan->code_prefix_len),
             plan->code_prefix, (size_t)plan->code_prefix_len);
    }
    memcpy((void *)(uintptr_t)code_entry_addr, plan->code, plan->code_len);
    __builtin___clear_cache((char *)(uintptr_t)code_map_addr,
                            (char *)(uintptr_t)code_map_addr + code_map_len);
    if (mprotect((void *)(uintptr_t)code_map_addr, code_map_len, PROT_READ | PROT_EXEC) != 0) _exit(121);
    g_share->code_base = code_entry_addr;
    g_share->code_len = plan->code_len;
    add_region(REG_CODE, PERM_RX, code_map_addr, code_map_len, 0);
    for (int r = 0; r < plan->foreign_ro_count; r++) {
      uint64_t rmap_addr = res_inner + (ro_lo[r] - span_lo);
      uint64_t rmap_len = ro_hi[r] - ro_lo[r];
      uint64_t rdata_addr = res_inner + (plan->foreign_ro[r].va - span_lo);
      if (mprotect((void *)(uintptr_t)rmap_addr, rmap_len, PROT_READ | PROT_WRITE) != 0) _exit(CHILD_ELF_LAYOUT);
      memcpy((void *)(uintptr_t)rdata_addr, plan->foreign_ro[r].data, plan->foreign_ro[r].len);
      if (mprotect((void *)(uintptr_t)rmap_addr, rmap_len, PROT_READ) != 0) _exit(CHILD_ELF_LAYOUT);
      add_region(REG_RODATA, PERM_R, rmap_addr, rmap_len, 0);
    }
    if (add_u64(mapped, total_res, &mapped) != 0) _exit(CHILD_ELF_LAYOUT);
  } else {
    uint64_t code_total = 0, code_pages = 0;
    if (round_up_page(plan->code_len, &code_pages) != 0) _exit(121);
    uint8_t *code_map = map_guarded(CODE_BASE, plan->code_len, &code_total);
    if (code_map == NULL || mprotect(code_map, code_pages, PROT_READ | PROT_WRITE) != 0) _exit(121);
    g_share->code_base = (uint64_t)(uintptr_t)code_map;
    memcpy(code_map, plan->code, plan->code_len);
    __builtin___clear_cache((char *)code_map, (char *)code_map + plan->code_len);
    if (mprotect(code_map, code_pages, PROT_READ | PROT_EXEC) != 0) _exit(121);
    add_region(REG_CODE, PERM_RX, (uint64_t)(uintptr_t)code_map, code_pages, 0);
    if (add_u64(mapped, code_total, &mapped) != 0) _exit(121);
  }

  /* The input is right-aligned in its run, so buf[len] is the guard page even at len 0. */
  uint64_t input_pages_bytes = 0, input_total = 0;
  if (round_up_page(plan->input_len, &input_pages_bytes) != 0 ||
      add_u64(input_pages_bytes, 2 * PAGE, &input_total) != 0)
    _exit(122);
  void *input_run;
  if (plan->input_addr != 0) {
    /* Pinned: the run fails if the address is taken, because the caller's case holds
     * pointers computed against it. */
    input_run = mmap((void *)(uintptr_t)plan->input_addr, input_total, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (input_run == MAP_FAILED) _exit(CHILD_INPUT_ADDR);
  } else {
    input_run = mmap((void *)(uintptr_t)INPUT_BASE, input_total, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (input_run == MAP_FAILED)
      input_run = mmap(NULL, input_total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (input_run == MAP_FAILED) _exit(122);
  }
  uint8_t *body = (uint8_t *)input_run + PAGE;
  if (input_pages_bytes > 0) {
    if (mprotect(body, input_pages_bytes, PROT_READ | PROT_WRITE) != 0) _exit(122);
    memcpy(body + input_pages_bytes - plan->input_len, plan->input, plan->input_len);
    if (mprotect(body, input_pages_bytes, g_rw_input ? (PROT_READ | PROT_WRITE) : PROT_READ) != 0) _exit(122);
    add_region(REG_INPUT, PERM_R, (uint64_t)(uintptr_t)body, input_pages_bytes, 0);
  }
  uint8_t *buf = body + input_pages_bytes - plan->input_len;
  g_share->input_base = (uint64_t)(uintptr_t)buf;
  g_share->input_len = plan->input_len;
  add_region(REG_INPUT_GUARD, PERM_NONE, (uint64_t)(uintptr_t)body + input_pages_bytes, PAGE, 0);

  uint64_t stack_total = 0;
  uint64_t stack_bytes = plan->stack_bytes;
  uint8_t *stack = map_guarded(STACK_BASE, stack_bytes, &stack_total);
  if (stack == NULL || mprotect(stack, stack_bytes, PROT_READ | PROT_WRITE) != 0) _exit(123);
  void *stack_top = (void *)(uintptr_t)(((uint64_t)(uintptr_t)(stack + stack_bytes)) & ~(uint64_t)15);
  g_share->stack_top = (uint64_t)(uintptr_t)stack_top;
  g_share->stack_base = (uint64_t)(uintptr_t)stack;
  g_share->stack_len = stack_bytes;
  add_region(REG_STACK, PERM_RW, (uint64_t)(uintptr_t)stack, stack_bytes, 0);
  add_region(REG_STACK_GUARD, PERM_NONE, (uint64_t)(uintptr_t)stack - PAGE, PAGE, 0);
  if (add_u64(mapped, input_total, &mapped) != 0 || add_u64(mapped, stack_total, &mapped) != 0)
    _exit(123);

  if (plan->elf != NULL) {
    uint64_t sp = 0;
    if (build_program_stack(stack, stack_bytes, plan->elf, plan, &sp) != 0) _exit(CHILD_ELF_LAYOUT);
    g_share->stack_top = sp;
    g_share->top = sp;
  }

  uint64_t cpu_s = (plan->cpu_ms + 999) / 1000;
  if (cpu_s < 1) cpu_s = 1;
  uint64_t as_limit = 0;
  uint64_t virt_headroom = plan->max_virtual_bytes > plan->rss_bytes ? plan->max_virtual_bytes : plan->rss_bytes;
  if (add_u64(mapped, virt_headroom, &as_limit) != 0) _exit(CHILD_ELF_LAYOUT);
  uint64_t fsize_limit = plan->output_dir != NULL ? OUTPUT_FSIZE_LIMIT : 0;
  set_limit(RLIMIT_CORE, 0, 0);
  set_limit(RLIMIT_CPU, cpu_s, cpu_s + 1);
  set_limit(RLIMIT_AS, as_limit, as_limit);
  set_limit(RLIMIT_FSIZE, fsize_limit, fsize_limit);
  uint64_t nofile_limit = plan->max_fds >= 8 && plan->max_fds <= 1024 ? plan->max_fds : 8;
  set_limit(RLIMIT_NOFILE, nofile_limit, nofile_limit);
  set_limit(RLIMIT_STACK, stack_bytes, stack_bytes);
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(120);

  g_entry_code = (void *)(uintptr_t)g_share->code_base;
#if GUEST_SUPPORTS_ENTRY_REGS
  g_foreign_rbx = 0;
  g_foreign_load_rbx = 0;
  g_foreign_zero_xmm15 = 0;
  g_foreign_ret_stack_off = -1;
  for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) g_entry_regs[i] = 0;
  g_entry_regs[0] = (uint64_t)(uintptr_t)buf;
  g_entry_regs[1] = plan->input_len;
  for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) {
    if ((plan->entry_regs_given & (1u << (unsigned)i)) == 0) continue;
    uint64_t value = plan->entry_regs[i];
    if (plan->entry_regs_relative & (1u << (unsigned)i)) value += (uint64_t)(uintptr_t)buf;
    g_entry_regs[i] = value;
  }
  g_entry_vecs_given = plan->entry_vecs_given != 0;
  g_store_vecs = g_read_vecs;
  if (plan->entry_vecs_given != 0) memcpy(g_entry_vecs, plan->entry_vecs, sizeof g_entry_vecs);
  if (plan->foreign_abi != FOREIGN_ABI_NONE) {
    uint64_t reserve = (plan->caller_stack_bytes + 15ULL) & ~(uint64_t)15;
    if (reserve >= stack_bytes / 2) _exit(123);
    uint8_t *entry_sp = (uint8_t *)stack_top - reserve;
    if (reserve > 0) memset(entry_sp, 0, reserve);
    stack_top = (void *)entry_sp;
    g_share->stack_top = (uint64_t)(uintptr_t)stack_top;
    for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) g_entry_regs[i] = 0;
    if (plan->foreign_abi == FOREIGN_ABI_SYSV) {
      if (plan->foreign_sig == FOREIGN_SIG_U64_TO_U64) {
        g_entry_regs[0] = plan->u64_arg; /* rdi */
      } else if (plan->foreign_sig == FOREIGN_SIG_BYTES_SLICE_TO_U64) {
        g_entry_regs[0] = (uint64_t)(uintptr_t)buf; /* rdi */
        g_entry_regs[1] = plan->input_len;          /* rsi */
        g_entry_regs[2] = plan->input_len;          /* rdx = cap */
      } else {
        g_entry_regs[0] = (uint64_t)(uintptr_t)buf; /* rdi */
        g_entry_regs[1] = plan->input_len;          /* rsi */
      }
    } else if (plan->foreign_abi == FOREIGN_ABI_GO_INTERNAL) {
      g_foreign_load_rbx = 1;
      g_foreign_zero_xmm15 = 1;
      if (plan->foreign_sig == FOREIGN_SIG_U64_TO_U64) {
        g_entry_regs[6] = plan->u64_arg; /* rax */
        g_foreign_rbx = 0;
      } else if (plan->foreign_sig == FOREIGN_SIG_BYTES_SLICE_TO_U64) {
        g_entry_regs[6] = (uint64_t)(uintptr_t)buf; /* rax */
        g_foreign_rbx = plan->input_len;            /* rbx */
        g_entry_regs[3] = plan->input_len;          /* rcx = cap */
      } else {
        g_entry_regs[6] = (uint64_t)(uintptr_t)buf; /* rax */
        g_foreign_rbx = plan->input_len;            /* rbx */
      }
    } else if (plan->foreign_abi == FOREIGN_ABI_GO_ABI0) {
      g_foreign_load_rbx = 1;
      g_foreign_rbx = 0;
      /* `callq` pushes 8-byte return PC at `entry_sp - 8`, so inside the callee
       * `[callee_rsp + 8]` maps to `entry_sp + 0`. After `ret`, `rsp == entry_sp`. */
      uint64_t *slots = (uint64_t *)entry_sp;
      if (plan->foreign_sig == FOREIGN_SIG_U64_TO_U64) {
        slots[0] = plan->u64_arg;
        g_foreign_ret_stack_off = 8;
      } else if (plan->foreign_sig == FOREIGN_SIG_BYTES_SLICE_TO_U64) {
        slots[0] = (uint64_t)(uintptr_t)buf;
        slots[1] = plan->input_len;
        slots[2] = plan->input_len;
        g_foreign_ret_stack_off = 24;
      } else {
        slots[0] = (uint64_t)(uintptr_t)buf;
        slots[1] = plan->input_len;
        g_foreign_ret_stack_off = 16;
      }
    }
  }
#else
  /* The AArch64 stub loads x0, x1, and x2 from these symbols. */
  g_entry_buf = buf;
  g_entry_len = plan->input_len;
  g_entry_x2 = 0;
  g_foreign_ret_stack_off = -1;
  if (plan->foreign_abi != FOREIGN_ABI_NONE) {
    uint64_t prefix = (plan->foreign_abi == FOREIGN_ABI_GO_INTERNAL || plan->foreign_abi == FOREIGN_ABI_GO_ABI0) ? 8ULL : 0ULL;
    uint64_t reserve = (prefix + plan->caller_stack_bytes + 15ULL) & ~(uint64_t)15;
    if (reserve >= stack_bytes / 2) _exit(123);
    uint8_t *entry_sp = (uint8_t *)stack_top - reserve;
    if (reserve > 0) memset(entry_sp, 0, reserve);
    stack_top = (void *)entry_sp;
    g_share->stack_top = (uint64_t)(uintptr_t)stack_top;
    if (plan->foreign_abi == FOREIGN_ABI_AAPCS64 || plan->foreign_abi == FOREIGN_ABI_GO_INTERNAL) {
      if (plan->foreign_sig == FOREIGN_SIG_U64_TO_U64) {
        g_entry_buf = (void *)(uintptr_t)plan->u64_arg;
        g_entry_len = 0;
        g_entry_x2 = 0;
      } else if (plan->foreign_sig == FOREIGN_SIG_BYTES_SLICE_TO_U64) {
        g_entry_buf = buf;
        g_entry_len = plan->input_len;
        g_entry_x2 = plan->input_len;
      } else {
        g_entry_buf = buf;
        g_entry_len = plan->input_len;
        g_entry_x2 = 0;
      }
    } else if (plan->foreign_abi == FOREIGN_ABI_GO_ABI0) {
      g_entry_buf = NULL;
      g_entry_len = 0;
      g_entry_x2 = 0;
      /* On AArch64 `blr` does not push LR, so `[callee_sp + 0..7]` is the reserved caller LR slot
       * and args start at `entry_sp + 8`. */
      uint64_t *slots = (uint64_t *)(entry_sp + 8);
      if (plan->foreign_sig == FOREIGN_SIG_U64_TO_U64) {
        slots[0] = plan->u64_arg;
        g_foreign_ret_stack_off = 16;
      } else if (plan->foreign_sig == FOREIGN_SIG_BYTES_SLICE_TO_U64) {
        slots[0] = (uint64_t)(uintptr_t)buf;
        slots[1] = plan->input_len;
        slots[2] = plan->input_len;
        g_foreign_ret_stack_off = 32;
      } else {
        slots[0] = (uint64_t)(uintptr_t)buf;
        slots[1] = plan->input_len;
        g_foreign_ret_stack_off = 24;
      }
    }
  }
#endif
  g_entry_stack = stack_top;

  long landlock_abi = 0;
  int fs_ok = install_landlock(read_fd, write_fd, &landlock_abi) == 0;
  /* The fixture directory is bind-mounted MS_RDONLY when the root can be entered. Where that
   * mount is refused, Landlock protects the fixture instead, and Landlock ABI 1/2 lacks the
   * TRUNCATE right (allowing O_RDONLY|O_TRUNC to truncate host fixture files), so a fixture
   * without the mount is refused unless Landlock ABI >= 3 enforces TRUNCATE, and only where no
   * root was entered: under a root the guest can reach /fixture and nothing else, so a ruleset
   * naming the host path would guard a directory the guest cannot see while /fixture stays empty.
   * A root without its mount is a run with no fixture, and it refuses rather than pretending. */
  int fixture_ok = fixture_mounted || (read_fd >= 0 && fs_ok && !root_ok && landlock_abi >= 3);
  if (read_fd >= 0 && !fixture_ok) _exit(CHILD_NO_FIXTURE);
  if (read_fd >= 0) close(read_fd);
  int output_ok = output_mounted;
  if (write_fd >= 0 && !output_ok) _exit(CHILD_NO_OUTPUT);
  if (write_fd >= 0) close(write_fd);
  g_share->root = root_ok;
  g_share->fs = fs_ok;
  g_share->fixture = fixture_mounted;
  g_share->output = output_mounted;
  /* Two independent ways to keep host paths away, and at least one has to hold: the empty
   * root takes the paths away where the host allows chroot, and the ruleset denies every
   * file access where it does not. With neither, the guest would run with the host's file
   * system in reach, which is a setup error and not a weaker run: the guest never starts. */
  if (!root_ok && !fs_ok) _exit(CHILD_NO_ISOLATION);
  /* Rebuild seccomp in the child with the child's own PID so `tgkill` is pinned strictly
   * to the child's single-thread `(tgid, tid)`, and Landlock-only / non-tmpfs guards apply. */
  int allow_path_meta = root_ok ? 1 : 0;
  int allow_create = (output_mounted && !(root_ok && !fs_ok && !plan->root_tmpfs)) ? 1 : 0;
  build_filter(allow_path_meta, allow_create, (uint32_t)getpid());

  /* The shared page carries addresses and the isolation result. Unmap it from the child
   * before stopping for the tracer so the guest has no mapping to remap or modify. */
  uint64_t entry_top = g_share->top;
  if (munmap(g_share, PAGE) != 0) _exit(121);
  g_share = NULL;

  /* Stop here, under the tracer, before the seccomp filter goes on: installing it is a
   * syscall, and so are the remaining steps a setup failure needs. The guest never runs
   * unfiltered. */
  if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(120);
  raise(SIGSTOP);

  if (install_seccomp() != 0) _exit(120);
  if (plan->elf != NULL) enter_program(plan->elf->entry, entry_top);
  enter_guest();
}

/* ---- the parent ------------------------------------------------------ */

typedef struct { uint8_t *data; uint64_t len, cap, limit; int truncated; } capture;

/* Read what is there now. Bytes past the cap are counted and dropped, so a guest that
 * writes a lot cannot make the parent allocate more than `limit`. Every read is preceded by a
 * poll with no wait: a read only happens when a byte is known to be there, so the loop that
 * enforces the guest's deadline can never block on a descriptor, whatever flag anyone has set. */
static void drain(int fd, capture *c) {
  for (;;) {
    struct pollfd ready = {fd, POLLIN, 0};
    int r = poll(&ready, 1, 0);
    if (r <= 0 || (ready.revents & POLLIN) == 0) return;
    uint8_t chunk[8192];
    ssize_t n = read(fd, chunk, sizeof chunk);
    if (n <= 0) return;
    uint64_t room = c->limit > c->len ? c->limit - c->len : 0;
    uint64_t take = (uint64_t)n < room ? (uint64_t)n : room;
    if (take > 0) {
      if (c->len + take > c->cap) {
        uint64_t cap = c->cap == 0 ? 8192 : c->cap;
        while (cap < c->len + take) cap *= 2;
        uint8_t *grow = realloc(c->data, cap);
        if (grow == NULL) _exit(2);
        c->data = grow;
        c->cap = cap;
      }
      memcpy(c->data + c->len, chunk, take);
      c->len += take;
    }
    if ((uint64_t)n > take) c->truncated = 1;
  }
}

/* One hardware breakpoint or watchpoint stop, as the parent recorded it. `image_off` is
 * where `rip` falls in the bytes the caller named when it falls there at all, which is the
 * offset the host turns into a source line. */
#define MAX_HW_HITS 64
#define COV_MAX_SAFE 9007199254740991ULL
#define COV_DEFAULT_MAX_STEPS 1000000ULL
#define COV_CEILING_MAX_STEPS 100000000ULL
#define COV_EDGE_BUCKETS 8192u
#define COV_MAX_EDGES 4096u

#define MAX_PEEK_BYTES 256
#define MAX_PEEKS 16
#define MAX_STACK_WORDS 64

typedef struct {
  uint64_t addr;
  size_t len;
  uint8_t data[MAX_PEEK_BYTES];
  size_t read_len;
} peek_req;

static peek_req g_peeks[MAX_PEEKS];
static int g_peek_count = 0;
static size_t g_stack_words_req = 0;

typedef struct {
  int slot, kind, hit, has_offset;
  uint64_t rip, addr, image_off;
  uint64_t dr6;
} hw_hit;

typedef struct {
  uint32_t from, to;
  uint64_t hits;
  int used;
} cov_edge;

typedef struct {
  uint64_t seccomp_nr;
  int outcome, status, sig, timed_out, rss_exceeded, have_fault, started, returned, reaped, exit_code, out_fd, err_fd, pipe_fd;
  int offset_known, hw_armed;
  uint64_t advisory_rss_limit;
  int hw_hit_count, hw_hits_truncated, hw_slot_hits[GUEST_HW_SLOTS];
  hw_hit hit[MAX_HW_HITS];
  int peeks_captured, stack_words_captured;
  uint64_t stack_words[MAX_STACK_WORDS];
  size_t stack_words_read;
  uint64_t steps, wall_us, result;
  /* Each call a re-entrant run made, in order, and how many there were. */
  int calls_done;
  uint64_t call_results[MAX_CALLS];
  /* Final architectural GPR snapshot captured at `guest_trap_on_return` (single-call and per-call). */
  int have_final_regs;
  uint64_t final_regs[NGREGS];
  uint64_t call_final_regs[MAX_CALLS][NGREGS];
  int have_pipe_out;
  int have_vectors;
  uint8_t vectors[16][16];
  fault_rec fault;
  trace_step *trace;
  uint64_t *cov_insns;
  uint64_t cov_code_len;
  cov_edge *cov_edges;
  uint32_t cov_edge_count;
  uint64_t cov_steps, cov_max_steps;
  uint32_t cov_prev_off;
  int cov_have_prev, cov_truncated, cov_saturated, cov_code_modified, cov_text_verified;
  int canary_violated, canary_checked;
  uint32_t canary_byte_offset, canary_expected_byte, canary_actual_byte;
  capture out, err, pipe_out;
} run_state;

/* Reads back every armed guest-memory canary slot from the live exiting thread via PTRACE_PEEKDATA
 * and compares each byte against g_canary_head / g_canary_tail. Records any 1-byte underflow/overflow
 * corruption (even non-faulting writes inside the same writable page). */
static void verify_guest_canaries_intact(pid_t tid, run_state *st) {
  if (g_share == NULL || g_canary_len == 0) return;
  st->canary_checked = 1;
  int count = g_share->canary_slot_count;
  if (count < 0) count = 0;
  if (count > MAX_CANARY_SLOTS) count = MAX_CANARY_SLOTS;
  int has_underflow = (st->canary_violated & 1) != 0;
  int has_overflow = (st->canary_violated & 2) != 0;
  int recorded_first = st->canary_violated != 0;
  for (int s = 0; s < count; s++) {
    uint64_t addr = g_share->canary_slots[s].addr;
    uint32_t len = g_share->canary_slots[s].len;
    uint32_t side = g_share->canary_slots[s].side;
    uint32_t exp_off = g_share->canary_slots[s].exp_off;
    if (len == 0 || len > g_canary_len || exp_off + len > g_canary_len) continue;
    const uint8_t *expected = (side == 1) ? (g_canary_head + exp_off) : (g_canary_tail + exp_off);
    uint32_t off = 0;
    while (off < len) {
      uint64_t cur_addr = addr + off;
      uint64_t aligned = cur_addr & ~(uint64_t)7;
      uint32_t lead = (uint32_t)(cur_addr - aligned);
      uint32_t take = 8 - lead;
      if (take > len - off) take = len - off;
      errno = 0;
      long word = ptrace(PTRACE_PEEKDATA, tid, (void *)(uintptr_t)aligned, NULL);
      if (word == -1 && errno != 0) {
        if (side == 1) has_underflow = 1;
        else has_overflow = 1;
        if (!recorded_first) {
          recorded_first = 1;
          st->canary_byte_offset = off;
          st->canary_expected_byte = expected[off];
          st->canary_actual_byte = 0;
        }
        break;
      }
      uint8_t buf[8];
      memcpy(buf, &word, sizeof buf);
      for (uint32_t b = 0; b < take; b++) {
        uint8_t got_b = buf[lead + b];
        uint8_t exp_b = expected[off + b];
        if (got_b != exp_b) {
          if (side == 1) has_underflow = 1;
          else has_overflow = 1;
          if (!recorded_first) {
            recorded_first = 1;
            st->canary_byte_offset = off + b;
            st->canary_expected_byte = exp_b;
            st->canary_actual_byte = got_b;
          }
        }
      }
      off += take;
    }
  }
  st->canary_violated = (has_underflow ? 1 : 0) | (has_overflow ? 2 : 0);
}

/* Hard byte ceiling on exit-time executable text verification (bounds memory/CPU work). */
#define MAX_COV_VERIFY_BYTES ((uint64_t)16 * 1024 * 1024)

/* Verifies that every executable REG_TEXT/REG_CODE mapping in the guest still matches the original
 * ELF/leaf bytes before tearing down the process at PTRACE_EVENT_EXIT, strictly bounded by both
 * MAX_COV_VERIFY_BYTES and the native watchdog deadline. Returns 1 if intact, 0 if modified,
 * unmapped, zero executable regions verified, past the byte cap, or past the watchdog deadline. */
static int verify_guest_text_intact(pid_t tid, const uint8_t *code, uint64_t code_file_len,
                                    uint64_t deadline, int *timed_out) {
  if (code == NULL || g_share == NULL || code_file_len == 0) return 0;
  if (deadline != 0 && now_us() >= deadline) {
    if (timed_out != NULL) *timed_out = 1;
    return 0;
  }
  uint64_t total_checked = 0;
  int checked_regions = 0;
  for (int r = 0; r < g_share->region_count; r++) {
    const volatile region_rec *reg = &g_share->region[r];
    if (reg->name != REG_TEXT && reg->name != REG_CODE) continue;
    if (reg->file_off >= code_file_len) return 0;
    if (reg->len > UINT64_MAX - reg->base) return 0;
    uint64_t avail = code_file_len - reg->file_off;
    uint64_t want = avail;
    if (reg->name == REG_TEXT) {
      if (reg->file_size == 0 || reg->file_size > avail) return 0;
      want = reg->file_size;
    }
    uint64_t check_base = reg->name == REG_CODE ? g_share->code_base : reg->base;
    if (check_base < reg->base || check_base > reg->base + reg->len) return 0;
    uint64_t max_len = (reg->base + reg->len) - check_base;
    if (want > max_len) want = max_len;
    if (want == 0) return 0;
    if (want > MAX_COV_VERIFY_BYTES - total_checked) return 0;
    uint64_t off = 0;
    while (off < want) {
      if ((off & 4095u) == 0 && deadline != 0 && now_us() >= deadline) {
        if (timed_out != NULL) *timed_out = 1;
        return 0;
      }
      uint64_t addr = check_base + off;
      uint64_t aligned = addr & ~(uint64_t)(sizeof(unsigned long) - 1u);
      size_t skip = (size_t)(addr - aligned);
      errno = 0;
      long word = ptrace(PTRACE_PEEKDATA, tid, (void *)(uintptr_t)aligned, NULL);
      if (word == -1L && errno != 0) return 0;
      uint64_t rem = want - off;
      size_t avail_in_word = sizeof(unsigned long) - skip;
      size_t cmp_n = rem < avail_in_word ? (size_t)rem : avail_in_word;
      if (memcmp(((const uint8_t *)&word) + skip, code + reg->file_off + off, cmp_n) != 0) return 0;
      off += cmp_n;
    }
    total_checked += want;
    checked_regions += 1;
  }
  return checked_regions > 0 ? 1 : 0;
}

static inline void cov_inc(uint64_t *slot, int *saturated) {
  if (*slot >= COV_MAX_SAFE) {
    *slot = COV_MAX_SAFE;
    *saturated = 1;
  } else {
    (*slot)++;
  }
}

static void cov_record_edge(run_state *st, uint32_t from, uint32_t to) {
  if (st->cov_edges == NULL) return;
  uint32_t h = ((from * 2654435761u) ^ (to * 2246822519u)) & (COV_EDGE_BUCKETS - 1u);
  for (uint32_t probe = 0; probe < COV_EDGE_BUCKETS; probe++) {
    uint32_t idx = (h + probe) & (COV_EDGE_BUCKETS - 1u);
    cov_edge *e = &st->cov_edges[idx];
    if (!e->used) {
      if (st->cov_edge_count >= COV_MAX_EDGES) {
        st->cov_truncated = 1;
        st->cov_saturated = 1;
        return;
      }
      e->from = from;
      e->to = to;
      e->hits = 1;
      e->used = 1;
      st->cov_edge_count++;
      return;
    }
    if (e->from == from && e->to == to) {
      cov_inc(&e->hits, &st->cov_saturated);
      return;
    }
  }
  st->cov_truncated = 1;
  st->cov_saturated = 1;
}

static int cov_edge_cmp(const void *a, const void *b) {
  const cov_edge *ea = (const cov_edge *)a;
  const cov_edge *eb = (const cov_edge *)b;
  if (ea->from != eb->from) return ea->from < eb->from ? -1 : 1;
  if (ea->to != eb->to) return ea->to < eb->to ? -1 : 1;
  return 0;
}

/* Kill the guest and reap it. A traced task that is stopped reports its stop again, so
 * resume it until its death is reported. `reaped` records that this path saw the child
 * die: before the first stop `status` still holds its initial zero, and a zero status
 * reads as a clean exit, so no check of `status` alone can say whether a child is left.
 * The child leads its own process group (see the fork below), so the group kill also ends
 * anything the guest forked for itself. */
static void kill_and_reap(int pid, run_state *st) {
  if (g_relay_pid > 0) kill(g_relay_pid, SIGKILL);
  kill(pid, SIGKILL);
  kill(-pid, SIGKILL);
  for (;;) {
    int ws = 0;
    pid_t got = waitpid(-1, &ws, __WALL);
    if (got > 0) {
      if (g_relay_pid > 0 && got == g_relay_pid) {
        if (WIFEXITED(ws) || WIFSIGNALED(ws)) g_relay_pid = -1;
        continue;
      }
      if (WIFEXITED(ws) || WIFSIGNALED(ws)) {
        if (got == pid) st->status = ws;
        continue;
      }
      kill(got, SIGKILL);
      ptrace(PTRACE_CONT, got, NULL, NULL);
      continue;
    }
    if (got < 0 && errno == EINTR) continue;
    break;
  }
  st->reaped = 1;
}

typedef struct { capture *out, *err, *pipe; int out_fd, err_fd, pipe_fd; } pipes;


/* Wait for one stop or exit, draining the pipes meanwhile.
 * 1 = stopped or exited, 0 = deadline passed, -1 = the child is gone.
 *
 * A traced child stops every few microseconds while it is single-stepped, so `spin`
 * yields instead of sleeping on a poll timeout, which keeps a round trip in the
 * microsecond range. A child running under a plain continue needs no polling either, but
 * the deadline still has to be checked, so there the parent sleeps briefly. */
/* ---- kernel-enforced cgroup v2 memory boundary ----------------------- */

typedef struct {
  int active;
  int parent_fd;
  int leaf_fd;
  char leaf_name[128];
} cgroup_ctx;

static void cgroup_init(cgroup_ctx *cg) {
  cg->active = 0;
  cg->parent_fd = -1;
  cg->leaf_fd = -1;
  cg->leaf_name[0] = '\0';
}

static int cgroup_read_at(int dirfd, const char *name, char *buf, size_t cap) {
  int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, cap - 1);
  close(fd);
  if (n < 0) return -1;
  buf[n] = '\0';
  return 0;
}

static int cgroup_write_at(int dirfd, const char *name, const char *text) {
  int fd = openat(dirfd, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t len = strlen(text);
  ssize_t n = write(fd, text, len);
  int saved = errno;
  close(fd);
  errno = saved;
  return (n >= 0 && (size_t)n == len) ? 0 : -1;
}

/* Open a validated cgroup v2 directory under `/sys/fs/cgroup` without following symlinks. */
static int cgroup_open_verified_dir(const char *path) {
  if (path == NULL || strncmp(path, "/sys/fs/cgroup", 14) != 0) return -1;
  if (path[14] != '\0' && path[14] != '/') return -1;
  int root = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (root < 0) return -1;
  struct statfs sfs;
  if (fstatfs(root, &sfs) != 0 || (unsigned long)sfs.f_type != CGROUP2_SUPER_MAGIC_VAL) {
    close(root);
    return -1;
  }
  const char *rel = path + 14;
  while (*rel == '/') rel++;
  if (*rel == '\0') return root;
  int cur = root;
  while (*rel != '\0') {
    const char *slash = strchr(rel, '/');
    size_t clen = slash != NULL ? (size_t)(slash - rel) : strlen(rel);
    if (clen == 0 || clen >= 255) {
      close(cur);
      return -1;
    }
    char comp[256];
    memcpy(comp, rel, clen);
    comp[clen] = '\0';
    if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
      close(cur);
      return -1;
    }
    int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(cur);
    if (next < 0) return -1;
    if (fstatfs(next, &sfs) != 0 || (unsigned long)sfs.f_type != CGROUP2_SUPER_MAGIC_VAL) {
      close(next);
      return -1;
    }
    cur = next;
    rel += clen;
    while (*rel == '/') rel++;
  }
  return cur;
}

static int read_proc_cgroup_v2_path(const char *proc_path, char *out, size_t cap) {
  int fd = open(proc_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  char buf[4096];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = '\0';
  char *line = buf;
  while (line != NULL && *line != '\0') {
    char *nl = strchr(line, '\n');
    if (nl != NULL) *nl = '\0';
    if (strncmp(line, "0::", 3) == 0) {
      const char *rel = line + 3;
      if (strlen(rel) + 1 > cap) return -1;
      snprintf(out, cap, "%s", rel);
      return 0;
    }
    line = nl != NULL ? nl + 1 : NULL;
  }
  return -1;
}

static int cgroup_has_word(const char *list, const char *word) {
  size_t wlen = strlen(word);
  const char *p = list;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == '\n') p++;
    const char *start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') p++;
    if ((size_t)(p - start) == wlen && memcmp(start, word, wlen) == 0) return 1;
  }
  return 0;
}

static int cgroup_discover_parent_fd(const char *override_root) {
  char path[4096];
  if (override_root != NULL && override_root[0] != '\0') {
    return cgroup_open_verified_dir(override_root);
  }
  char rel[2048];
  if (read_proc_cgroup_v2_path("/proc/self/cgroup", rel, sizeof rel) != 0) return -1;
  if (rel[0] == '/' && rel[1] == '\0') {
    snprintf(path, sizeof path, "/sys/fs/cgroup");
  } else {
    snprintf(path, sizeof path, "/sys/fs/cgroup%s", rel);
  }
  return cgroup_open_verified_dir(path);
}

static void cgroup_cleanup(cgroup_ctx *cg) {
  if (!cg->active) return;
  if (cg->leaf_fd >= 0) {
    (void)cgroup_write_at(cg->leaf_fd, "cgroup.kill", "1\n");
    char procs[4096];
    if (cgroup_read_at(cg->leaf_fd, "cgroup.procs", procs, sizeof procs) == 0) {
      char *p = procs;
      while (*p != '\0') {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        if (end == p) break;
        if (v > 1) kill((pid_t)v, SIGKILL);
        p = end;
        while (*p == '\n' || *p == ' ' || *p == '\t') p++;
      }
    }
    close(cg->leaf_fd);
    cg->leaf_fd = -1;
  }
  if (cg->parent_fd >= 0) {
    if (cg->leaf_name[0] != '\0') {
      for (int attempt = 0; attempt < 40; attempt++) {
        if (unlinkat(cg->parent_fd, cg->leaf_name, AT_REMOVEDIR) == 0) break;
        if (errno == ENOENT) break;
        struct timespec ts = {0, 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
      }
    }
    close(cg->parent_fd);
    cg->parent_fd = -1;
  }
  cg->leaf_name[0] = '\0';
  cg->active = 0;
}

static cgroup_ctx *g_active_cg = NULL;
static void cgroup_atexit_cleanup(void) {
  if (g_active_cg != NULL) cgroup_cleanup(g_active_cg);
}

static int host_has_active_swap(void) {
  int fd = open("/proc/swaps", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 1; /* Fail closed when host swap state cannot be read. */
  char buf[4096];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n < 0) return 1;
  buf[n] = '\0';
  char *nl = strchr(buf, '\n');
  if (nl == NULL) return 0;
  const char *p = nl + 1;
  while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
  return *p != '\0' ? 1 : 0;
}

/* Close every open descriptor >= `min_fd` in the child before entering guest code.
 * Checks `close_range`'s return value and falls back to `/proc/self/fd` or bounded
 * `RLIMIT_NOFILE`, failing closed (`_exit(126)`) if any descriptor cannot be closed. */
static void close_fds_from(int min_fd) {
  if (syscall(SYS_close_range, (unsigned int)min_fd, ~0u, 0) == 0) return;
  int dirfd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dirfd >= 0) {
    DIR *d = fdopendir(dirfd);
    if (d == NULL) _exit(126);
    int fds[1024];
    int n = 0;
    for (;;) {
      struct dirent *ent = readdir(d);
      if (ent == NULL) break;
      if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
      char *end = NULL;
      long fd = strtol(ent->d_name, &end, 10);
      if (end == NULL || *end != '\0' || fd < (long)min_fd || fd == dirfd) continue;
      if (n < (int)(sizeof fds / sizeof fds[0])) fds[n++] = (int)fd;
      else if (close((int)fd) != 0 && errno != EBADF) _exit(126);
    }
    closedir(d);
    for (int i = 0; i < n; i++) {
      if (close(fds[i]) != 0 && errno != EBADF) _exit(126);
    }
    return;
  }
  struct rlimit rl;
  if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > 1048576ULL) {
    _exit(126);
  }
  for (int fd = min_fd; (rlim_t)fd < rl.rlim_cur; fd++) {
    if (close(fd) != 0 && errno != EBADF) _exit(126);
  }
}

static int cgroup_create_and_configure(const char *override_root, uint64_t rss_bytes, cgroup_ctx *cg,
                                       char *reason, size_t reason_cap) {
  cgroup_init(cg);
  int parent_fd = cgroup_discover_parent_fd(override_root);
  if (parent_fd < 0) {
    snprintf(reason, reason_cap, "no writable cgroup v2 parent directory");
    return -1;
  }
  char sub[512];
  if (cgroup_read_at(parent_fd, "cgroup.subtree_control", sub, sizeof sub) != 0) {
    close(parent_fd);
    snprintf(reason, reason_cap, "cannot read cgroup.subtree_control");
    return -1;
  }
  if (!cgroup_has_word(sub, "memory")) {
    if (cgroup_write_at(parent_fd, "cgroup.subtree_control", "+memory\n") != 0 ||
        cgroup_read_at(parent_fd, "cgroup.subtree_control", sub, sizeof sub) != 0 ||
        !cgroup_has_word(sub, "memory")) {
      close(parent_fd);
      snprintf(reason, reason_cap, "memory controller is not enabled in cgroup.subtree_control");
      return -1;
    }
  }
  static uint64_t cg_seq = 0;
  cg_seq++;
  snprintf(cg->leaf_name, sizeof cg->leaf_name, "zero-guest-%d-%llu", (int)getpid(), (unsigned long long)cg_seq);
  if (mkdirat(parent_fd, cg->leaf_name, 0700) != 0) {
    close(parent_fd);
    cg->leaf_name[0] = '\0';
    snprintf(reason, reason_cap, "cannot create transient cgroup directory (errno=%d)", errno);
    return -1;
  }
  int leaf_fd = openat(parent_fd, cg->leaf_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (leaf_fd < 0) {
    unlinkat(parent_fd, cg->leaf_name, AT_REMOVEDIR);
    close(parent_fd);
    cg->leaf_name[0] = '\0';
    snprintf(reason, reason_cap, "cannot open transient cgroup directory");
    return -1;
  }
  cg->parent_fd = parent_fd;
  cg->leaf_fd = leaf_fd;
  cg->active = 1;

  char numbuf[64], readback[128];
  snprintf(numbuf, sizeof numbuf, "%llu\n", (unsigned long long)rss_bytes);
  if (cgroup_write_at(leaf_fd, "memory.max", numbuf) != 0 ||
      cgroup_read_at(leaf_fd, "memory.max", readback, sizeof readback) != 0) {
    cgroup_cleanup(cg);
    snprintf(reason, reason_cap, "cannot write/verify memory.max");
    return -1;
  }
  char *end = NULL;
  unsigned long long verified_max = strtoull(readback, &end, 10);
  if (end == readback || verified_max == 0 || verified_max > (unsigned long long)(rss_bytes + PAGE)) {
    cgroup_cleanup(cg);
    snprintf(reason, reason_cap, "memory.max readback mismatch");
    return -1;
  }
  int swap_probe = openat(leaf_fd, "memory.swap.max", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
  if (swap_probe >= 0) {
    close(swap_probe);
    if (cgroup_write_at(leaf_fd, "memory.swap.max", "0\n") != 0 ||
        cgroup_read_at(leaf_fd, "memory.swap.max", readback, sizeof readback) != 0 ||
        readback[0] != '0') {
      cgroup_cleanup(cg);
      snprintf(reason, reason_cap, "cannot pin memory.swap.max to 0");
      return -1;
    }
  } else if (host_has_active_swap()) {
    cgroup_cleanup(cg);
    snprintf(reason, reason_cap, "host swap is active and memory.swap.max is unavailable");
    return -1;
  }
  if (cgroup_write_at(leaf_fd, "memory.oom.group", "1\n") != 0 ||
      cgroup_read_at(leaf_fd, "memory.oom.group", readback, sizeof readback) != 0 ||
      readback[0] != '1') {
    cgroup_cleanup(cg);
    snprintf(reason, reason_cap, "cannot pin memory.oom.group to 1");
    return -1;
  }
  return 0;
}

static int cgroup_attach_and_verify(const cgroup_ctx *cg, pid_t child_pid) {
  if (!cg->active || cg->leaf_fd < 0) return -1;
  char pid_str[32];
  snprintf(pid_str, sizeof pid_str, "%d\n", (int)child_pid);
  if (cgroup_write_at(cg->leaf_fd, "cgroup.procs", pid_str) != 0) return -1;
  char proc_path[64], cpath[2048];
  snprintf(proc_path, sizeof proc_path, "/proc/%d/cgroup", (int)child_pid);
  if (read_proc_cgroup_v2_path(proc_path, cpath, sizeof cpath) != 0) return -1;
  size_t clen = strlen(cpath);
  size_t nlen = strlen(cg->leaf_name);
  if (clen < nlen + 1 || cpath[clen - nlen - 1] != '/' || strcmp(cpath + clen - nlen, cg->leaf_name) != 0) {
    return -1;
  }
  return 0;
}

static int cgroup_read_oom_events(const cgroup_ctx *cg, uint64_t *oom_kill, uint64_t *oom_group_kill) {
  *oom_kill = 0;
  *oom_group_kill = 0;
  if (!cg->active || cg->leaf_fd < 0) return -1;
  char buf[2048];
  if (cgroup_read_at(cg->leaf_fd, "memory.events", buf, sizeof buf) != 0) return -1;
  char *line = buf;
  while (line != NULL && *line != '\0') {
    char *nl = strchr(line, '\n');
    if (nl != NULL) *nl = '\0';
    if (strncmp(line, "oom_kill ", 9) == 0) {
      *oom_kill = strtoull(line + 9, NULL, 10);
    } else if (strncmp(line, "oom_group_kill ", 15) == 0) {
      *oom_group_kill = strtoull(line + 15, NULL, 10);
    }
    line = nl != NULL ? nl + 1 : NULL;
  }
  return 0;
}

static int read_proc_rss_bytes(pid_t pid, uint64_t *rss_out) {
  char path[64], buf[256];
  snprintf(path, sizeof path, "/proc/%d/statm", (int)pid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = '\0';
  char *p = buf;
  while (*p != '\0' && *p != ' ') p++;
  while (*p == ' ') p++;
  if (*p == '\0') return -1;
  unsigned long long rss_pages = strtoull(p, NULL, 10);
  uint64_t bytes = 0;
  if (mul_u64((uint64_t)rss_pages, PAGE, &bytes) != 0) return -1;
  *rss_out = bytes;
  return 0;
}

static int probe_landlock_abi(void) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  return abi >= 1 ? 1 : 0;
}

typedef struct {
  pid_t tids[MAX_GUEST_THREADS];
  int started[MAX_GUEST_THREADS];
  uint64_t prev_rip[MAX_GUEST_THREADS];
  uint32_t cov_prev_off[MAX_GUEST_THREADS];
  int cov_have_prev[MAX_GUEST_THREADS];
  int count;
  pid_t leader;
  int leader_exited;
  int leader_status;
  int any_nonzero_exit;
  int last_nonzero_status;
} thread_table;

static void thread_table_init(thread_table *tt, pid_t leader) {
  memset(tt, 0, sizeof *tt);
  tt->leader = leader;
  tt->tids[0] = leader;
  tt->started[0] = 1;
  tt->count = 1;
}

static int thread_table_find(const thread_table *tt, pid_t tid) {
  for (int i = 0; i < tt->count; i++) {
    if (tt->tids[i] == tid) return i;
  }
  return -1;
}

static int thread_table_add(thread_table *tt, pid_t tid, int mark_started) {
  int idx = thread_table_find(tt, tid);
  if (idx >= 0) {
    if (mark_started) tt->started[idx] = 1;
    return 0;
  }
  if (tt->count >= MAX_GUEST_THREADS) return -1;
  tt->tids[tt->count] = tid;
  tt->started[tt->count] = mark_started ? 1 : 0;
  tt->prev_rip[tt->count] = 0;
  tt->cov_prev_off[tt->count] = 0;
  tt->cov_have_prev[tt->count] = 0;
  tt->count++;
  return 0;
}

static void thread_table_remove(thread_table *tt, pid_t tid) {
  int idx = thread_table_find(tt, tid);
  if (idx < 0) return;
  for (int i = idx; i + 1 < tt->count; i++) {
    tt->tids[i] = tt->tids[i + 1];
    tt->started[i] = tt->started[i + 1];
    tt->prev_rip[i] = tt->prev_rip[i + 1];
    tt->cov_prev_off[i] = tt->cov_prev_off[i + 1];
    tt->cov_have_prev[i] = tt->cov_have_prev[i + 1];
  }
  tt->count--;
}

/* True only when the current SIGTRAP stop was genuinely produced by `PTRACE_SINGLESTEP`:
 * - On x86-64: `TRAP_TRACE (2)` for ordinary instructions, `TRAP_BRKPT (1)` when Linux
 *   steps across `syscall`, or `TRAP_UNK (5)` on signal-handler entry when stepping with a
 *   delivered signal (whereas `int3` delivers `SI_KERNEL = 0x80` and is also caught by
 *   `guest_is_brkpt_stop` and `guest_image_trap_at`).
 * - On AArch64: `TRAP_TRACE (2)` only (`brk #imm` delivers `TRAP_BRKPT = 1`).
 * Fails closed (returns 0) on `SI_KERNEL`, guest-sent `SI_TKILL`/`SI_USER`, or `PTRACE_GETSIGINFO` failure. */
static int is_single_step_trap(pid_t tid) {
  siginfo_t si;
  memset(&si, 0, sizeof si);
  if (ptrace(PTRACE_GETSIGINFO, tid, NULL, &si) != 0) return 0;
#if defined(__x86_64__)
  return si.si_code == 2 /* TRAP_TRACE */ ||
         si.si_code == 1 /* TRAP_BRKPT (syscall step) */ ||
         si.si_code == 5 /* TRAP_UNK (signal-handler entry step) */;
#else
  return si.si_code == 2 /* TRAP_TRACE */;
#endif
}

static void kill_and_reap_threads(thread_table *tt, run_state *st) {
  kill(tt->leader, SIGKILL);
  kill(-tt->leader, SIGKILL);
  if (g_relay_pid > 0) kill(g_relay_pid, SIGKILL);
  for (int i = 0; i < tt->count; i++) {
    if (tt->tids[i] > 1) kill(tt->tids[i], SIGKILL);
  }
  for (;;) {
    int ws = 0;
    pid_t got = waitpid(-1, &ws, __WALL);
    if (got > 0) {
      if (g_relay_pid > 0 && got == g_relay_pid) {
        if (WIFEXITED(ws) || WIFSIGNALED(ws)) g_relay_pid = -1;
        continue;
      }
      if (WIFEXITED(ws) || WIFSIGNALED(ws)) {
        if (got == tt->leader && !tt->leader_exited) {
          tt->leader_exited = 1;
          tt->leader_status = ws;
          st->status = ws;
        }
        thread_table_remove(tt, got);
        continue;
      }
      kill(got, SIGKILL);
      ptrace(PTRACE_CONT, got, NULL, NULL);
      continue;
    }
    if (got < 0 && errno == EINTR) continue;
    break;
  }
  st->reaped = 1;
}

/* Poll any live tracked TID so advisory RSS enforcement stays active even if the
 * thread-group leader calls SYS_exit while worker threads continue allocating. */
static int check_advisory_rss(int leader, const thread_table *tt, uint64_t advisory_rss_limit) {
  if (advisory_rss_limit == 0) return 0;
  uint64_t cur_rss = 0;
  int got_rss = 0;
  if (tt != NULL && tt->count > 0) {
    for (int i = 0; i < tt->count; i++) {
      if (read_proc_rss_bytes(tt->tids[i], &cur_rss) == 0 && cur_rss > 0) {
        got_rss = 1;
        break;
      }
    }
  } else if (read_proc_rss_bytes((pid_t)leader, &cur_rss) == 0) {
    got_rss = 1;
  }
  return got_rss && cur_rss > advisory_rss_limit;
}

static int wait_stop(int leader, const thread_table *tt, int any_tid, pid_t *out_tid, int *status,
                     uint64_t deadline, pipes *pl, int *timed_out, int spin,
                     uint64_t advisory_rss_limit, int *rss_exceeded) {
  struct pollfd fds[3] = {{pl->out_fd, POLLIN, 0}, {pl->err_fd, POLLIN, 0}, {pl->pipe_fd, POLLIN, 0}};
  uint64_t yields = spin ? 1u << 30 : 500;
  uint64_t poll_count = 0;
  for (;;) {
    /* Enforce the wall-clock deadline before reaping a pending stop so concurrent worker
     * signal floods that keep waitpid continuously ready cannot starve timeout checks. */
    if (now_us() > deadline) {
      *timed_out = 1;
      return 0;
    }
    pid_t r = waitpid(any_tid ? -1 : leader, status, WNOHANG | __WALL);
    if (r > 0) {
      if (g_relay_pid > 0 && r == g_relay_pid) {
        if (WIFEXITED(*status) || WIFSIGNALED(*status)) g_relay_pid = -1;
        continue;
      }
      if (out_tid != NULL) *out_tid = r;
      return 1;
    }
    if (r < 0 && errno != EINTR) return -1;
    drain(pl->out_fd, pl->out);
    drain(pl->err_fd, pl->err);
    if (pl->pipe_fd >= 0) drain(pl->pipe_fd, pl->pipe);
    if (advisory_rss_limit > 0 && rss_exceeded != NULL && ((poll_count++ & 7u) == 0)) {
      if (check_advisory_rss(leader, tt, advisory_rss_limit)) {
        *rss_exceeded = 1;
        return 0;
      }
    }
    if (now_us() > deadline) {
      *timed_out = 1;
      return 0;
    }
    if (yields > 0) {
      yields--;
      sched_yield();
    } else {
      poll(fds, 3, 1);
    }
  }
}

/* Build a fault record from the stop the guest is in: the signal, its siginfo, and the
 * registers, all read by the tracer. */
static void fault_from_stop(int pid, int sig, fault_rec *rec) {
  guest_regs_t regs;
  siginfo_t si;
  memset(&si, 0, sizeof si);
  memset(rec, 0, sizeof *rec);
  rec->signo = (uint32_t)sig;
  if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &si) == 0) {
    rec->code = (uint32_t)si.si_code;
    rec->addr = (uint64_t)(uintptr_t)si.si_addr;
  }
  if (guest_get_regs(pid, &regs) == 0) {
    rec->rip = guest_reg_pc(&regs);
    guest_regs_from_ptrace(&regs, rec->regs);
    /* The guest is stopped, so the words under its stack pointer can be read without
     * changing them. A word the guest cannot reach ends the window. */
    uint64_t sp = guest_reg_sp(&regs);
    for (int i = 0; i < WATCH_BYTES / 8; i++) {
      errno = 0;
      long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(sp + (uint64_t)i * 8), NULL);
      if (word == -1 && errno != 0) break;
      memcpy(rec->dump + (size_t)i * 8, &word, 8);
      rec->dump_len = (i + 1) * 8;
    }
  }
}

/* ---- debug registers ------------------------------------------------ */

/* What the caller asked for, in the order it named the slots. The child decides where its
 * bytes land, so a leaf's execute slot keeps its offset here until the first stop. */
static hw_config g_hw;



/* The offset in the bytes the caller named that an address falls at, or 0 when it falls
 * outside every region that came from a file. The child recorded the regions, so the parent
 * reads the answer instead of recomputing where the image put its segments. */
static int image_offset_of(uint64_t address, uint64_t *off) {
  for (int i = 0; i < g_share->region_count; i++) {
    const region_rec region = g_share->region[i];
    if (region.name != REG_CODE && region.name != REG_TEXT && region.name != REG_DATA &&
        region.name != REG_RODATA)
      continue;
    uint64_t region_end = 0;
    if (add_u64(region.base, region.len, &region_end) != 0) continue;
    if (address < region.base || address >= region_end) continue;
    if (add_u64(region.file_off, address - region.base, off) != 0) return 0;
    return 1;
  }
  return 0;
}

/* Map a virtual address inside the FILE-BACKED part of an executable text/code region back to its
 * file offset. Never translates zero-fill BSS or intra-page padding past p_filesz (vaddr >= base + file_size). */
static int text_file_offset_of(uint64_t address, uint64_t *off) {
  for (int i = 0; i < g_share->region_count; i++) {
    const region_rec region = g_share->region[i];
    if (region.name != REG_CODE && region.name != REG_TEXT) continue;
    uint64_t backed_len = region.name == REG_TEXT ? region.file_size : region.len;
    if (backed_len == 0 || backed_len > region.len) continue;
    uint64_t backed_end = 0;
    if (add_u64(region.base, backed_len, &backed_end) != 0) continue;
    if (address < region.base || address >= backed_end) continue;
    if (add_u64(region.file_off, address - region.base, off) != 0) return 0;
    return 1;
  }
  return 0;
}

/* Record one stop in the report. A slot that keeps firing on a hot instruction past the
 * cap is counted but not named again, so a loop cannot fill the reply. */
static void record_hit(run_state *st, int slot, int kind, uint64_t dr6, uint64_t rip, uint64_t addr) {
  st->hw_slot_hits[slot]++;
  if (st->hw_hit_count >= MAX_HW_HITS) {
    st->hw_hits_truncated = 1;
    return;
  }
  hw_hit *hit = &st->hit[st->hw_hit_count++];
  memset(hit, 0, sizeof *hit);
  hit->slot = slot;
  hit->kind = kind;
  hit->hit = st->hw_slot_hits[slot];
  hit->rip = rip;
  hit->addr = addr;
  hit->dr6 = dr6;
  uint64_t off = 0;
  if (image_offset_of(rip, &off)) {
    hit->image_off = off;
    hit->has_offset = 1;
  }
}

/* Returns how many contiguous guest-readable bytes begin at `addr` inside a mapped region
 * with `perms != PERM_NONE`, or 0 when `addr` lies outside all readable guest regions (such as
 * lower/upper PROT_NONE guard pages or unmapped addresses). PTRACE_PEEKDATA uses FOLL_FORCE on
 * Linux and would otherwise read zero bytes from unrecorded PROT_NONE guard pages (like the
 * upper stack guard mapped by `map_guarded`). */
static size_t readable_bytes_at(uint64_t addr) {
  if (g_share == NULL) return 0;
  for (int i = 0; i < g_share->region_count; i++) {
    const region_rec r = g_share->region[i];
    if (r.perms == PERM_NONE) continue;
    uint64_t end = 0;
    if (add_u64(r.base, r.len, &end) != 0) continue;
    if (addr >= r.base && addr < end) {
      uint64_t rem = end - addr;
      return rem > (uint64_t)MAX_PEEK_BYTES * 8ULL ? (size_t)MAX_PEEK_BYTES * 8ULL : (size_t)rem;
    }
  }
  return 0;
}

/* Read-only PTRACE_PEEKDATA helper matching native/guest-debug.c (never writes guest memory). */
static size_t peek_guest_bytes(pid_t pid, uint64_t addr, uint8_t *dst, size_t len) {
  if (len == 0) return 0;
  size_t done = 0;
  while (done < len) {
    if ((uint64_t)done > UINT64_MAX - addr) break;
    uint64_t cur = addr + (uint64_t)done;
    size_t avail = readable_bytes_at(cur);
    if (avail == 0) break;
    uint64_t aligned = cur & ~7ULL;
    size_t off = (size_t)(cur - aligned);
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, NULL);
    if (word == -1 && errno != 0) break;
    uint8_t tmp[8];
    memcpy(tmp, &word, 8);
    size_t take = 8 - off;
    if (take > avail) take = avail;
    if (take > len - done) take = len - done;
    memcpy(dst + done, tmp + off, take);
    done += take;
  }
  return done;
}

static void capture_peeks_and_stack(pid_t pid, uint64_t sp, int at_return, run_state *st) {
  if (!st->peeks_captured && g_peek_count > 0) {
    for (int p = 0; p < g_peek_count; p++) {
      g_peeks[p].read_len = peek_guest_bytes(pid, g_peeks[p].addr, g_peeks[p].data, g_peeks[p].len);
    }
    st->peeks_captured = 1;
  }
  if (!st->stack_words_captured && g_stack_words_req > 0 && sp != 0) {
    uint64_t read_sp = sp;
    size_t count = g_stack_words_req;
    if (at_return && g_share != NULL && g_share->stack_len >= 8) {
      uint64_t stack_end = 0;
      if (add_u64(g_share->stack_base, g_share->stack_len, &stack_end) == 0 && sp == stack_end) {
        size_t max_words = (size_t)(g_share->stack_len / 8);
        if (count > max_words) count = max_words;
        read_sp = stack_end - (uint64_t)count * 8ULL;
      }
    }
    size_t got = peek_guest_bytes(pid, read_sp, (uint8_t *)st->stack_words, count * 8);
    st->stack_words_read = got / 8;
    st->stack_words_captured = 1;
  }
}

/* Check whether `rip` holds a guest trap instruction in either leaf mode (single code range)
 * or ELF mode (mapped segments backed by the ELF file buffer `code[0..file_len)`). */
static int guest_image_trap_at(const uint8_t *code, uint64_t file_len, uint64_t base, uint64_t code_len,
                               uint64_t prev_rip, uint64_t rip, int program) {
  if (!program) return guest_trap_at(code, code_len, base, prev_rip, rip);
  uint64_t off = 0;
  if (!image_offset_of(rip, &off) || off >= file_len) return 0;
  if (rip < off) return 0;
  return guest_trap_at(code, file_len, rip - off, prev_rip, rip);
}

/* Write the guest's input region back while the guest is stopped at its return trap. The
 * bytes are read out of the child's address space by the tracer, so the guest never sees a
 * file and cannot influence the copy. A failed read or write is a setup error, never a
 * short image the caller might mistake for the guest's work. */
static int dump_input_region(int pid, const char *path, uint64_t len) {
  if (g_share == NULL) return -1;
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return -1;
  uint64_t off = 0;
  while (off < len) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(g_share->input_base + off), NULL);
    if (word == -1 && errno != 0) {
      close(fd);
      return -1;
    }
    uint64_t take = len - off < 8 ? len - off : 8;
    if (write(fd, &word, (size_t)take) != (ssize_t)take) {
      close(fd);
      return -1;
    }
    off += take;
  }
  if (close(fd) != 0) return -1;
  return 0;
}

/* Drive the guest from its first instruction to its exit, and record what it did. Every
 * outcome here is read from a stop or from the exit status, so a guest that forges what
 * it can write still cannot forge its verdict. */
static void run_guest(int pid, uint64_t deadline, uint64_t max_steps, const uint8_t *code, uint64_t code_file_len,
                      int single_step, int program, run_state *st) {
  pipes pl = {&st->out, &st->err, &st->pipe_out, st->out_fd, st->err_fd, st->pipe_fd};
  /* Where the last stop left the guest, which is where the next instruction starts. A
   * SIGTRAP is traced back to the instruction that raised it from here. */
  uint64_t prev_rip = program ? guest_stub_after_trap(guest_elf_trap)
                             : guest_stub_after_trap(guest_trap_after_setup);
  /* Set when the stop was an execute breakpoint, so the resume clears the fault for the
   * instruction the guest is about to run. */
  int resume_rf = 0;
  /* Set on architectures (AArch64) where stepping past a hardware breakpoint/watchpoint
   * temporarily disarms the debug registers for one single-step and re-arms on the next stop. */
  int rearm_hw = 0;
  /* The first stop is the one the child raises for its tracer. If it never comes, the run
   * is over either way: kill whatever the child is doing and reap it here. Its status is
   * still the initial zero on this path, and a zero status reads as a clean exit, so the
   * check has to be on whether this code saw the child die, not on the status. */
  thread_table threads;
  thread_table_init(&threads, pid);
  pid_t stopped_tid = pid;
  int first = wait_stop(pid, &threads, 0, &stopped_tid, &st->status, deadline, &pl, &st->timed_out, single_step,
                        st->advisory_rss_limit, &st->rss_exceeded);
  if (first != 1 || !WIFSTOPPED(st->status)) {
    if (first == 1) {
      st->reaped = 1;
    } else {
      kill_and_reap_threads(&threads, st);
    }
    return;
  }
  unsigned long ptrace_opts = PTRACE_O_EXITKILL | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK;
  if (st->cov_insns != NULL || g_canary_len > 0) ptrace_opts |= PTRACE_O_TRACEEXIT;
  ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)(uintptr_t)ptrace_opts);
  /* Snapshot the setup metadata into supervisor-private memory and release the shared page
   * before resuming the child for its first instruction. */
  memcpy(&g_share_snap, (const void *)g_share, sizeof g_share_snap);
  if (g_share_snap.region_count < 0) g_share_snap.region_count = 0;
  if (g_share_snap.region_count > MAX_REGIONS) g_share_snap.region_count = MAX_REGIONS;
  if (g_share_snap.canary_slot_count < 0) g_share_snap.canary_slot_count = 0;
  if (g_share_snap.canary_slot_count > MAX_CANARY_SLOTS) g_share_snap.canary_slot_count = MAX_CANARY_SLOTS;
  munmap(g_share, PAGE);
  g_share = &g_share_snap;
  /* The debug registers are the supervisor's, and they start clean: every slot the caller
   * did not name is cleared here, before the first guest instruction. A leaf's execute slot
   * still holds an offset, and the child has mapped its bytes by now. */
  hw_config hw;
  memset(&hw, 0, sizeof hw);
  hw.count = g_hw.count;
  for (int i = 0; i < GUEST_HW_SLOTS; i++) {
    hw.slot[i] = g_hw.slot[i];
    if (hw.slot[i].kind != 0 && hw.slot[i].relative) hw.slot[i].addr += g_share->code_base;
  }
  int armed = 0;
  /* A kernel that refuses the registers refuses the run: it must not quietly go on with a
   * breakpoint the caller asked for. No guest instruction has run at this point. */
  if (guest_arm_debug_regs(pid, &hw, &armed) != 0) return;
  st->hw_armed = armed;
  ptrace(PTRACE_CONT, pid, NULL, NULL);

  uint64_t supervisor_events = 0;
  for (;;) {
    /* Check wall-clock deadline on every iteration and bound events processed between pipe
     * drains and advisory-RSS polls so high-rate worker signal/clone events cannot starve them. */
    if (now_us() > deadline) {
      st->timed_out = 1;
      kill_and_reap_threads(&threads, st);
      return;
    }
    if (supervisor_events >= 64) {
      supervisor_events = 0;
      drain(pl.out_fd, pl.out);
      drain(pl.err_fd, pl.err);
      if (pl.pipe_fd >= 0) drain(pl.pipe_fd, pl.pipe);
      if (st->advisory_rss_limit > 0 &&
          check_advisory_rss(pid, &threads, st->advisory_rss_limit)) {
        st->rss_exceeded = 1;
        kill_and_reap_threads(&threads, st);
        return;
      }
      if (now_us() > deadline) {
        st->timed_out = 1;
        kill_and_reap_threads(&threads, st);
        return;
      }
    }
    int wstatus = 0;
    pid_t tid = pid;
    if (wait_stop(pid, &threads, 1, &tid, &wstatus, deadline, &pl, &st->timed_out, single_step,
                  st->advisory_rss_limit, &st->rss_exceeded) != 1) {
      kill_and_reap_threads(&threads, st);
      return;
    }
    supervisor_events++;
    if (WIFEXITED(wstatus) || WIFSIGNALED(wstatus)) {
      thread_table_remove(&threads, tid);
      if (tid == pid) {
        threads.leader_exited = 1;
        threads.leader_status = wstatus;
      }
      if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) != 0) {
        threads.any_nonzero_exit = 1;
        threads.last_nonzero_status = wstatus;
      }
      /* A worker thread killed by a fatal signal (other than SIGKILL from exit_group/OOM)
       * terminates the entire thread group immediately with a fault/seccomp/cpu verdict. */
      if (WIFSIGNALED(wstatus)) {
        int died = WTERMSIG(wstatus);
        if (died == SIGSYS) {
          st->outcome = OUT_SECCOMP;
          kill_and_reap_threads(&threads, st);
          return;
        }
        if (died == SIGXCPU) {
          st->outcome = OUT_CPU_LIMIT;
          kill_and_reap_threads(&threads, st);
          return;
        }
        if (died != SIGKILL) {
          st->outcome = OUT_FAULT;
          memset(&st->fault, 0, sizeof st->fault);
          st->fault.signo = (uint32_t)died;
          st->have_fault = 1;
          kill_and_reap_threads(&threads, st);
          return;
        }
      }
      if (threads.count > 0) continue;
      st->reaped = 1;
      kill(-pid, SIGKILL);
      st->status = threads.any_nonzero_exit ? threads.last_nonzero_status : threads.leader_status;
      /* A guest that reported the return of its last call has returned: the value the trap
       * carried is the run's answer. A signal that lands while the guest is being let out is
       * teardown, not a fault, and it must not overwrite an answer already given. A run whose exit
       * is delayed can be reached this way, which is why it stayed invisible until a guest shared
       * its run with other processes. The count matters: a `--calls` run that died between calls
       * has a returned flag from an earlier call and no answer for the last one, so it stays a
       * fault. */
      if (st->returned && st->calls_done >= (g_calls > 1 ? g_calls : 1)) {
        st->outcome = OUT_RETURNED;
        return;
      }
      if (WIFSIGNALED(st->status)) {
        int died = WTERMSIG(st->status);
        if (died == SIGSYS) {
          st->outcome = OUT_SECCOMP;
        } else if (died == SIGXCPU) {
          st->outcome = OUT_CPU_LIMIT;
        } else {
          st->outcome = OUT_FAULT;
          memset(&st->fault, 0, sizeof st->fault);
          st->fault.signo = (uint32_t)died;
          st->have_fault = 1;
        }
      }
      return;
    }
    int sig = WSTOPSIG(wstatus);
    int ptrace_ev = (wstatus >> 16) & 0xffff;
    /* Verify executable text bytes remain intact before the exiting thread tears down its mm. */
    if (sig == SIGTRAP && ptrace_ev == PTRACE_EVENT_EXIT) {
      if (st->cov_insns != NULL && !st->cov_code_modified) {
        int verify_timed_out = 0;
        if (!verify_guest_text_intact(tid, code, code_file_len, deadline, &verify_timed_out)) {
          if (verify_timed_out) {
            st->timed_out = 1;
            st->outcome = OUT_TIMEOUT;
            kill_and_reap_threads(&threads, st);
            return;
          }
          st->cov_code_modified = 1;
          st->cov_text_verified = 0;
        } else {
          st->cov_text_verified = 1;
        }
      }
      if (g_canary_len > 0) {
        /* Re-verify canaries on every exiting thread (including the thread group leader / last
         * surviving thread) so a worker exiting cleanly never masks a later overwrite by a
         * surviving thread. */
        verify_guest_canaries_intact(tid, st);
      }
      ptrace(PTRACE_CONT, tid, NULL, NULL);
      continue;
    }
    /* Handle ptrace fork/vfork/clone events before normal signal/trap inspection. */
    if (sig == SIGTRAP && (ptrace_ev == PTRACE_EVENT_FORK || ptrace_ev == PTRACE_EVENT_VFORK)) {
      unsigned long new_pid = 0;
      if (ptrace(PTRACE_GETEVENTMSG, tid, NULL, &new_pid) == 0 && new_pid > 1) {
        kill((pid_t)new_pid, SIGKILL);
        kill(-(pid_t)new_pid, SIGKILL);
      }
      st->outcome = OUT_SECCOMP;
      kill_and_reap_threads(&threads, st);
      return;
    }
    if (sig == SIGTRAP && ptrace_ev == PTRACE_EVENT_CLONE) {
      unsigned long new_tid = 0;
      if (ptrace(PTRACE_GETEVENTMSG, tid, NULL, &new_tid) != 0 || new_tid <= 1) {
        st->outcome = OUT_SECCOMP;
        kill_and_reap_threads(&threads, st);
        return;
      }
      if (!g_allow_multithread) {
        kill((pid_t)new_tid, SIGKILL);
        st->outcome = OUT_SECCOMP;
        kill_and_reap_threads(&threads, st);
        return;
      }
      if (thread_table_add(&threads, (pid_t)new_tid, 0) != 0) {
        kill((pid_t)new_tid, SIGKILL);
        st->outcome = OUT_THREAD_LIMIT;
        kill_and_reap_threads(&threads, st);
        return;
      }
      ptrace(single_step ? PTRACE_SINGLESTEP : PTRACE_CONT, tid, NULL, NULL);
      continue;
    }
    if (tid != pid && sig == SIGSTOP) {
      int idx = thread_table_find(&threads, tid);
      if (idx < 0 || !threads.started[idx]) {
        if (!g_allow_multithread) {
          kill(tid, SIGKILL);
          st->outcome = OUT_SECCOMP;
          kill_and_reap_threads(&threads, st);
          return;
        }
        if (thread_table_add(&threads, tid, 1) != 0) {
          kill(tid, SIGKILL);
          st->outcome = OUT_THREAD_LIMIT;
          kill_and_reap_threads(&threads, st);
          return;
        }
        ptrace(single_step ? PTRACE_SINGLESTEP : PTRACE_CONT, tid, NULL, NULL);
        continue;
      }
    }
    /* Non-leader worker thread stops (only active under multi-thread ELF profiles). */
    if (tid != pid) {
      if (sig == SIGTRAP && single_step) {
        int widx = thread_table_find(&threads, tid);
        guest_regs_t wregs;
        if (guest_get_regs(tid, &wregs) != 0) {
          kill_and_reap_threads(&threads, st);
          return;
        }
        uint64_t wrip = guest_reg_pc(&wregs);
        uint64_t wprev = widx >= 0 ? threads.prev_rip[widx] : 0;
        /* Fail closed: only a genuine kernel `TRAP_TRACE` stop that is neither a software
         * breakpoint (`int3`/`brk`) nor a guest image trap instruction may continue stepping. */
        if (!is_single_step_trap(tid) || guest_is_brkpt_stop(tid) ||
            guest_image_trap_at(code, code_file_len, g_share->code_base, g_share->code_len, wprev, wrip, program)) {
          fault_from_stop(tid, SIGTRAP, &st->fault);
          guest_adjust_trap_pc(code, g_share->code_len, g_share->code_base, wrip, &st->fault.rip, &st->offset_known);
          st->have_fault = 1;
          st->outcome = OUT_TRAP;
          kill_and_reap_threads(&threads, st);
          return;
        }
        /* A worker executes the same code the leader does, so its instruction is counted and
         * traced the same way: a run that hid its work in a thread would otherwise report fewer
         * steps than it took, and could spend more than the budget it was given. */
        if (st->trace != NULL) {
          if (st->steps >= max_steps) {
            st->outcome = OUT_STEP_LIMIT;
            kill_and_reap_threads(&threads, st);
            return;
          }
          guest_trace_step_from_regs(&wregs, wrip - g_share->code_base, st->trace[st->steps++].v);
        }
        if (st->cov_insns != NULL) {
          uint64_t cov_off = 0;
          /* A worker in a leaf run executes the bundle's own bytes at the same base as the leader,
           * so its offset is the distance from that base. The ELF form asks the image instead.
           * Without this every thread instruction mapped to nothing and the worker neither showed
           * up in coverage nor spent the coverage budget. */
          int cov_inside = 0;
          if (program) {
            cov_inside = text_file_offset_of(wrip, &cov_off);
          } else if (wrip >= g_share->code_base && wrip - g_share->code_base < g_share->code_len) {
            cov_inside = 1;
            cov_off = wrip - g_share->code_base;
          }
          if (cov_inside) {
            if (st->cov_steps >= st->cov_max_steps) {
              st->cov_truncated = 1;
              st->outcome = OUT_STEP_LIMIT;
              kill_and_reap_threads(&threads, st);
              return;
            }
            if (cov_off < st->cov_code_len) {
              uint32_t off = (uint32_t)cov_off;
              st->cov_steps++;
              st->cov_text_verified = 0;
              cov_inc(&st->cov_insns[off], &st->cov_saturated);
              if (widx >= 0) {
                if (threads.cov_have_prev[widx]) {
                  cov_record_edge(st, threads.cov_prev_off[widx], off);
                }
                threads.cov_prev_off[widx] = off;
                threads.cov_have_prev[widx] = 1;
              }
            }
          } else if (widx >= 0) {
            threads.cov_have_prev[widx] = 0;
          }
        }
        if (widx >= 0) threads.prev_rip[widx] = wrip;
        if (now_us() > deadline) {
          st->timed_out = 1;
          kill_and_reap_threads(&threads, st);
          return;
        }
        ptrace(PTRACE_SINGLESTEP, tid, NULL, NULL);
        continue;
      }
      if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGABRT) {
        fault_from_stop(tid, sig, &st->fault);
        st->have_fault = 1;
        st->offset_known = 1;
        st->outcome = OUT_FAULT;
        kill_and_reap_threads(&threads, st);
        return;
      }
      if (sig == SIGSYS) {
        /* A worker's refused call is named the same way the leader's is: the stop is the
         * worker's, and its registers still hold the number the calling convention passes. */
        guest_regs_t worker_seccomp;
        if (guest_get_regs(tid, &worker_seccomp) == 0) st->seccomp_nr = guest_reg_syscall_nr(&worker_seccomp);
        st->outcome = OUT_SECCOMP;
        kill_and_reap_threads(&threads, st);
        return;
      }
      if (sig == SIGXCPU) {
        st->outcome = OUT_CPU_LIMIT;
        kill_and_reap_threads(&threads, st);
        return;
      }
      if ((g_is_runtime_profile >= 1 && (sig == SIGALRM || sig == SIGPIPE)) ||
          (g_is_runtime_profile >= 2 && sig == SIGURG)) {
        ptrace(single_step ? PTRACE_SINGLESTEP : PTRACE_CONT, tid, NULL, (void *)(uintptr_t)sig);
        continue;
      }
      fault_from_stop(tid, sig, &st->fault);
      st->have_fault = 1;
      st->offset_known = 1;
      st->outcome = OUT_FAULT;
      kill_and_reap_threads(&threads, st);
      return;
    }
    st->status = wstatus;
    guest_regs_t regs;
    if (guest_get_regs(pid, &regs) != 0) {
      kill_and_reap_threads(&threads, st);
      return;
    }
    uint64_t base = g_share->code_base, code_len = g_share->code_len;
    uint64_t rip = guest_reg_pc(&regs);
    int inside = rip >= base && rip - base < code_len;
    /* Whether this stop completed an instruction, which is what a trace records. An execute
     * breakpoint stops before its instruction runs, so that stop is not one. */
    int counts_as_a_step = 1;

    if (sig == SIGTRAP) {
      /* A hardware breakpoint or watchpoint stops the guest with a debug exception, which
       * arrives as SIGTRAP and names the slot in the arch debug status register. */
      uint64_t dr6 = 0;
      int have_dr6 = guest_read_and_clear_hw_status(pid, &hw, rip, &dr6);
      if (have_dr6 && guest_hw_status_has_hit(dr6)) {
        /* One stop can name more than one slot, so each set bit is one hit. */
        int any_execute = 0;
        int any_watch = 0;
        for (int i = 0; i < GUEST_HW_SLOTS; i++) {
          if (!guest_hw_slot_hit(dr6, i) || hw.slot[i].kind == 0) continue;
          if (hw.slot[i].kind == 1) any_execute = 1;
          else any_watch = 1;
          record_hit(st, i, hw.slot[i].kind, dr6, rip, hw.slot[i].addr);
        }
        capture_peeks_and_stack(pid, guest_reg_sp(&regs), 0, st);
        int before_execute = guest_hw_is_before_execute(dr6, any_execute);
        if (before_execute) {
          resume_rf = (any_execute ? 1 : 0) | (any_watch ? 2 : 0);
          if (resume_rf == 0) resume_rf = 1;
          counts_as_a_step = 0;
        }
      } else {
        if (rearm_hw != 0) {
          int rearmed = 0;
          rearm_hw = 0;
          if (guest_arm_debug_regs(pid, &hw, &rearmed) != 0) return;
          if (!single_step &&
              !(!program && guest_is_stub_trap(rip, guest_trap_on_return)) &&
              !guest_is_stub_trap(rip, program ? (const void *)guest_elf_trap : (const void *)guest_trap_after_setup) &&
              !guest_image_trap_at(code, code_file_len, base, code_len, prev_rip, rip, program) &&
              !guest_is_brkpt_stop(pid)) {
            prev_rip = rip;
            ptrace(PTRACE_CONT, pid, NULL, NULL);
            continue;
          }
        }
        if (!program && guest_is_stub_trap(rip, guest_trap_on_return)) {
          int expected_calls = g_calls > 1 ? g_calls : 1;
          if (expected_calls > MAX_CALLS) expected_calls = MAX_CALLS;
          if (st->calls_done >= expected_calls || st->calls_done >= MAX_CALLS) {
            fault_from_stop(pid, SIGTRAP, &st->fault);
            st->have_fault = 1;
            st->offset_known = 1;
            st->outcome = OUT_FAULT;
            kill_and_reap_threads(&threads, st);
            return;
          }
          st->returned = 1;
          st->result = guest_reg_ret(&regs);
          /* Capture the full architectural GPR state at the single return breakpoint so
           * callers can read secondary return registers in O(1) without single-step tracing.
           * Precedent: System V AMD64 ABI / ARM AAPCS64 multi-register returns and GDB/LLDB
           * finish-breakpoint register snapshots via ptrace(PTRACE_GETREGS/PTRACE_GETREGSET). */
          guest_regs_from_ptrace(&regs, st->final_regs);
          st->have_final_regs = 1;
          st->call_results[st->calls_done] = st->result;
          memcpy(st->call_final_regs[st->calls_done], st->final_regs, sizeof st->final_regs);
          st->calls_done += 1;
          /* A run that makes several calls re-enters the leaf here, in the same process and
           * with the same page table, so descriptor and futex state carries between calls. The
           * registers are the next call's, the stack starts over, and control resumes at the
           * call instruction the stub's trap precedes. */
#if GUEST_SUPPORTS_ENTRY_REGS
          if (!program && g_calls > 1 && st->calls_done < g_calls) {
            int row = st->calls_done < g_call_rows ? st->calls_done : g_call_rows - 1;
            if (row < 0) row = 0;
            int placed = 1;
            /* Every call starts from the same default entry state a first call gets, with the
             * input in rdi and its length in rsi, rather than from whatever the previous call
             * left in the registers: a case states what a call receives, and nothing else. */
            for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) {
              uint64_t value = i == 0 ? g_share_snap.input_base : i == 1 ? g_share_snap.input_len : 0;
              if (guest_set_entry_reg(&regs, i, value) != 0) placed = 0;
            }
            for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) {
              if ((g_call_mask[row] & (1u << (unsigned)i)) == 0) continue;
              uint64_t value = g_call_regs[row][i];
              if ((g_call_relative[row] & (1u << (unsigned)i)) != 0) value += g_share_snap.input_base;
              if (guest_set_entry_reg(&regs, i, value) != 0) placed = 0;
            }
            if (!placed) {
              st->outcome = OUT_SETUP;
              kill_and_reap_threads(&threads, st);
              return;
            }
            guest_set_sp(&regs, g_share_snap.stack_top);
            guest_set_pc(&regs, guest_stub_after_trap(guest_trap_after_setup));
            if (guest_set_regs(pid, &regs) != 0) {
              st->outcome = OUT_SETUP;
              kill_and_reap_threads(&threads, st);
              return;
            }
            prev_rip = guest_reg_pc(&regs);
            /* The next call resumes in the mode the first one ran in: a traced or covered run
             * single-steps every call, and the instruction budget counts across all of them,
             * rather than the later calls running free of both. */
            if (!single_step) ptrace(PTRACE_CONT, pid, NULL, NULL);
            else ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
            continue;
          }
#endif
#if GUEST_SUPPORTS_ENTRY_REGS
          if (g_read_vecs) {
            if (read_vecs(pid, st->vectors) != 0) {
              st->outcome = OUT_SETUP;
              kill_and_reap_threads(&threads, st);
              return;
            }
            st->have_vectors = 1;
          }
#endif
          if (g_dump_input_path != NULL && dump_input_region(pid, g_dump_input_path, g_share->input_len) != 0) {
            st->outcome = OUT_SETUP;
            kill_and_reap_threads(&threads, st);
            return;
          }
          capture_peeks_and_stack(pid, guest_reg_sp(&regs), 1, st);
          if (guest_advance_past_stub_trap(pid, &regs) != 0) return;
          ptrace(PTRACE_CONT, pid, NULL, NULL);
          continue;
        }
        if (guest_is_stub_trap(rip, program ? (const void *)guest_elf_trap : (const void *)guest_trap_after_setup)) {
          st->started = 1;
          if (guest_advance_past_stub_trap(pid, &regs) != 0) return;
          prev_rip = guest_reg_pc(&regs);
          if (!single_step) ptrace(PTRACE_CONT, pid, NULL, NULL);
          else ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
          continue;
        }
        if (!single_step || guest_image_trap_at(code, code_file_len, base, code_len, prev_rip, rip, program)) {
          capture_peeks_and_stack(pid, guest_reg_sp(&regs), 0, st);
          fault_from_stop(pid, SIGTRAP, &st->fault);
          guest_adjust_trap_pc(code, code_len, base, rip, &st->fault.rip, &st->offset_known);
          st->have_fault = 1;
          st->outcome = OUT_TRAP;
          kill_and_reap_threads(&threads, st);
          return;
        }
      }
    } else if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE) {
      capture_peeks_and_stack(pid, guest_reg_sp(&regs), 0, st);
      fault_from_stop(pid, sig, &st->fault);
      st->have_fault = 1;
      st->offset_known = 1;
      st->outcome = OUT_FAULT;
      kill_and_reap_threads(&threads, st);
      return;
    } else if (sig == SIGSYS) {
      /* Name the call the filter refused: "the run ended in seccomp" does not say what to
       * declare, and a reader should not have to rebuild the helper to find out. The stop
       * arrives with the number still in the register the calling convention passes it in. */
      guest_regs_t seccomp_regs;
      if (guest_get_regs(pid, &seccomp_regs) == 0) {
        st->seccomp_nr = guest_reg_syscall_nr(&seccomp_regs);
        capture_peeks_and_stack(pid, guest_reg_sp(&seccomp_regs), 0, st);
      }
      st->outcome = OUT_SECCOMP;
      kill_and_reap_threads(&threads, st);
      return;
    } else if (sig == SIGXCPU) {
      st->outcome = OUT_CPU_LIMIT;
      kill_and_reap_threads(&threads, st);
      return;
    } else if ((g_is_runtime_profile >= 1 && (sig == SIGALRM || sig == SIGPIPE)) ||
               (g_is_runtime_profile >= 2 && sig == SIGURG)) {
      /* Under runtime profiles (`runtime-libc` / `runtime-go`), deliver non-fatal runtime signals
       * to the guest's own signal disposition while keeping fatal signals (`SIGSEGV`, `SIGBUS`,
       * `SIGILL`, `SIGFPE`, `SIGABRT`, `SIGSYS`, `SIGXCPU`) as immediate fault verdicts. */
      if (!single_step) ptrace(PTRACE_CONT, pid, NULL, (void *)(uintptr_t)sig);
      else ptrace(PTRACE_SINGLESTEP, pid, NULL, (void *)(uintptr_t)sig);
      continue;
    } else {
      /* A signal the guest did not ask for and cannot handle: report it as a fault. */
      capture_peeks_and_stack(pid, guest_reg_sp(&regs), 0, st);
      fault_from_stop(pid, sig, &st->fault);
      st->have_fault = 1;
      st->offset_known = 1;
      st->outcome = OUT_FAULT;
      kill_and_reap_threads(&threads, st);
      return;
    }

    if (inside && counts_as_a_step && st->trace != NULL) {
      if (st->steps >= max_steps) {
        capture_peeks_and_stack(pid, guest_reg_sp(&regs), 0, st);
        st->outcome = OUT_STEP_LIMIT;
        kill_and_reap_threads(&threads, st);
        return;
      }
      /* One entry per instruction: the state the machine is in as it executes it. */
      guest_trace_step_from_regs(&regs, rip - base, st->trace[st->steps++].v);
    }
    if (st->cov_insns != NULL) {
      uint64_t cov_off = 0;
      int cov_inside = 0;
      if (program) {
        cov_inside = text_file_offset_of(rip, &cov_off);
      } else if (inside) {
        cov_inside = 1;
        cov_off = rip - base;
      }
      if (cov_inside && counts_as_a_step) {
        if (st->cov_steps >= st->cov_max_steps) {
          st->cov_truncated = 1;
          st->outcome = OUT_STEP_LIMIT;
          kill_and_reap_threads(&threads, st);
          return;
        }
        if (cov_off < st->cov_code_len) {
          uint32_t off = (uint32_t)cov_off;
          st->cov_steps++;
          st->cov_text_verified = 0;
          cov_inc(&st->cov_insns[off], &st->cov_saturated);
          if (st->cov_have_prev) {
            cov_record_edge(st, st->cov_prev_off, off);
          }
          st->cov_prev_off = off;
          st->cov_have_prev = 1;
        }
      } else if (!cov_inside) {
        st->cov_have_prev = 0;
      }
    }
    if (now_us() > deadline) {
      st->timed_out = 1;
      kill_and_reap_threads(&threads, st);
      return;
    }
    /* The instruction at `rip` is the one the next stop will have run. */
    prev_rip = rip;
    /* An execute breakpoint stopped the guest before this instruction ran, so the arch
     * helper prepares the resume state to let it run once without the same fault. */
    if (resume_rf) {
      int mask = resume_rf;
      resume_rf = 0;
      if (GUEST_HW_NEEDS_STEP_REARM) {
        rearm_hw |= mask;
        if (guest_disarm_debug_regs(pid, &hw, rearm_hw) != 0) return;
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
        continue;
      }
      guest_resume_after_hw_bp(pid, &regs);
    }
    if (single_step) ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
    else ptrace(PTRACE_CONT, pid, NULL, NULL);
  }
}

/* A number the caller wrote: decimal, or hexadecimal with a `0x` prefix. */
static int parse_u64(const char *text, uint64_t *value) {
  const char *p = text;
  int base = 10;
  if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
    p += 2;
    base = 16;
  }
  if (*p == 0) return -1;
  /* Every digit has to belong to the base. A `0x` prefix does not settle the first one:
   * `0xa` is ten, and a check that reads only the first character calls it a usage error. */
  for (const char *d = p; *d != 0; d++) {
    int decimal = *d >= '0' && *d <= '9';
    int hexadecimal = decimal || (*d >= 'a' && *d <= 'f') || (*d >= 'A' && *d <= 'F');
    if (base == 16 ? !hexadecimal : !decimal) return -1;
  }
  char *end = NULL;
  errno = 0;
  unsigned long long got = strtoull(p, &end, base);
  if (errno != 0 || end == NULL || *end != 0) return -1;
  *value = (uint64_t)got;
  return 0;
}

#if GUEST_SUPPORTS_ENTRY_REGS
/* The entry-register table holds one slot per name in GUEST_ENTRY_REG_NAMES, so a name the
 * stub does not load cannot be claimed. `rsp` is refused because the helper owns the stack
 * and `rip` because the entry point is the image's first byte. Each refusal carries its own
 * code, so a caller can tell a typo from a register that may never be set. */
static int parse_entry_regs(const char *spec, uint32_t *mask, uint32_t *relative, uint64_t *values, const char **code) {
  const char *p = spec;
  if (*p == 0) {
    *code = "usage";
    return -1;
  }
  while (*p != 0) {
    const char *eq = strchr(p, '=');
    if (eq == NULL || eq == p) {
      *code = "usage";
      return -1;
    }
    size_t name_len = (size_t)(eq - p);
    char name[8];
    if (name_len >= sizeof name) {
      *code = "reg-unknown";
      return -1;
    }
    for (size_t i = 0; i < name_len; i++) {
      char ch = p[i];
      name[i] = (ch >= 'A' && ch <= 'Z') ? (char)(ch - 'A' + 'a') : ch;
    }
    name[name_len] = 0;
    int index = -1;
    for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) {
      if (strcmp(name, GUEST_ENTRY_REG_NAMES[i]) == 0) index = i;
    }
    if (index < 0) {
      *code = (strcmp(name, "rsp") == 0 || strcmp(name, "rip") == 0) ? "reg-not-overridable" : "reg-unknown";
      return -1;
    }
    if ((*mask & (1u << (unsigned)index)) != 0) {
      *code = "reg-duplicate";
      return -1;
    }
    const char *end = strchr(eq + 1, ',');
    size_t value_len = end == NULL ? strlen(eq + 1) : (size_t)(end - (eq + 1));
    char value_text[32];
    if (value_len == 0 || value_len >= sizeof value_text) {
      *code = "usage";
      return -1;
    }
    memcpy(value_text, eq + 1, value_len);
    value_text[value_len] = 0;
    int is_relative = 0;
    const char *number = value_text;
    if (value_len > 6 && strncmp(value_text, "input+", 6) == 0) {
      is_relative = 1;
      number = value_text + 6;
    }
    uint64_t value = 0;
    if (parse_u64(number, &value) != 0) {
      *code = "usage";
      return -1;
    }
    values[index] = value;
    *mask |= 1u << (unsigned)index;
    if (is_relative) *relative |= 1u << (unsigned)index;
    p = end == NULL ? eq + 1 + value_len : end + 1;
  }
  return 0;
}
#endif

/* `addr:len:rw`: the address, how many bytes the processor watches, and the access that
 * trips it. The hardware has a write watchpoint and a read-or-write watchpoint and no
 * watchpoint that trips on a read alone, so `r` arms the read-or-write one. */
static int parse_watch(const char *text, hw_slot *slot) {
  char buf[128];
  if (strlen(text) >= sizeof buf) return -1;
  memcpy(buf, text, strlen(text) + 1);
  char *addr = buf;
  char *bytes = strchr(buf, ':');
  if (bytes == NULL) return -1;
  *bytes++ = 0;
  char *access = strchr(bytes, ':');
  if (access == NULL) return -1;
  *access++ = 0;
  if (strchr(access, ':') != NULL) return -1;
  uint64_t address = 0, len = 0;
  if (parse_u64(addr, &address) != 0) return -1;
  if (parse_u64(bytes, &len) != 0) return -1;
  if (len != 1 && len != 2 && len != 4 && len != 8) return -1;
  int kind = 0;
  if (strcmp(access, "w") == 0 || strcmp(access, "write") == 0) kind = 2;
  else if (strcmp(access, "r") == 0 || strcmp(access, "read") == 0 || strcmp(access, "rw") == 0) kind = 3;
  else return -1;
  slot->addr = address;
  slot->image_off = 0;
  slot->kind = kind;
  slot->len = (int)len;
  slot->relative = 0;
  return 0;
}

static int parse_peek_spec(const char *v, peek_req *req) {
  const char *c = strchr(v, ':');
  if (c == NULL || strchr(c + 1, ':') != NULL) return -1;
  char a_buf[64];
  size_t al = (size_t)(c - v);
  if (al == 0 || al >= sizeof a_buf) return -1;
  memcpy(a_buf, v, al);
  a_buf[al] = '\0';
  uint64_t addr = 0, len = 0;
  if (parse_u64(a_buf, &addr) != 0 || parse_u64(c + 1, &len) != 0 || len < 1) return -1;
  if (len > MAX_PEEK_BYTES) return -2;
  req->addr = addr;
  req->len = (size_t)len;
  req->read_len = 0;
  return 0;
}

/* Resolve a caller's execute offset to the address the processor compares against. A leaf's
 * offset is relative to the bytes it was given, and the child that maps them adds its base;
 * a whole program's offset is a file offset, and an executable segment names the address. An
 * offset no executable segment holds is a refusal: nothing can stop there. */
static int resolve_slots(const elf_image *image, int program, uint64_t code_len, uint64_t *refused) {
  for (int i = 0; i < g_hw.count; i++) {
    hw_slot *slot = &g_hw.slot[i];
    if (slot->kind != 1) continue;
    *refused = slot->image_off;
    if (!program) {
      if (slot->image_off >= code_len) return -1;
      slot->addr = slot->image_off;
      continue;
    }
    int found = 0;
    for (int s = 0; s < image->count && !found; s++) {
      const elf_segment *seg = &image->segment[s];
      if ((seg->flags & PF_X) == 0) continue;
      uint64_t file_end = 0, addr = 0;
      if (add_u64(seg->file_off, seg->file_size, &file_end) != 0) continue;
      if (slot->image_off < seg->file_off || slot->image_off >= file_end) continue;
      if (add_u64(seg->base, slot->image_off - seg->file_off, &addr) != 0) return -1;
      slot->addr = addr;
      slot->relative = 0;
      found = 1;
    }
    if (!found) return -1;
  }
  return 0;
}

/* -------------------------------------------------------------------------
 * Host CPU feature probing (CPUID + OSXSAVE-guarded XGETBV on x86-64,
 * AT_HWCAP on AArch64) and instruction-boundary ISA level scanner.
 * ------------------------------------------------------------------------- */

enum {
  ISA_LEVEL_V1 = 1,
  ISA_LEVEL_V2 = 2,
  ISA_LEVEL_V3 = 3,
  ISA_LEVEL_V4 = 4
};

static const char *isa_level_name(int level) {
#if defined(__aarch64__)
  (void)level;
  return "armv8-a";
#else
  if (level >= ISA_LEVEL_V4) return "x86-64-v4";
  if (level == ISA_LEVEL_V3) return "x86-64-v3";
  if (level == ISA_LEVEL_V2) return "x86-64-v2";
  return "x86-64-v1";
#endif
}

static int parse_isa_level(const char *s, int *out) {
  if (strcmp(s, "x86-64-v1") == 0) { *out = ISA_LEVEL_V1; return 0; }
  if (strcmp(s, "x86-64-v2") == 0) { *out = ISA_LEVEL_V2; return 0; }
  if (strcmp(s, "x86-64-v3") == 0) { *out = ISA_LEVEL_V3; return 0; }
  if (strcmp(s, "x86-64-v4") == 0) { *out = ISA_LEVEL_V4; return 0; }
  if (strcmp(s, "armv8-a") == 0 || strcmp(s, "armv8-a-neon") == 0) { *out = ISA_LEVEL_V1; return 0; }
  return -1;
}

#if defined(__x86_64__)
static void host_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
  __asm__ volatile("cpuid"
                   : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                   : "a"(leaf), "c"(subleaf));
}

static uint64_t host_xgetbv0(void) {
  uint32_t lo = 0, hi = 0;
  /* xgetbv (0f 01 d0), guarded by CPUID(1).ECX[27] (OSXSAVE). */
  __asm__ volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(lo), "=d"(hi) : "c"(0u));
  return ((uint64_t)hi << 32) | (uint64_t)lo;
}

/* Canonical cross-arch CPU feature gate bit positions (lockstep with src/verify/isa-policy.ts). */
#define X64_FEAT_V2         (1ULL << 0)
#define X64_FEAT_V3         (1ULL << 1)
#define X64_FEAT_V4         (1ULL << 2)
#define X64_FEAT_ADX        (1ULL << 3)
#define X64_FEAT_AES        (1ULL << 4)
#define X64_FEAT_PCLMUL     (1ULL << 5)
#define X64_FEAT_SHA        (1ULL << 6)
#define X64_FEAT_VNNI       (1ULL << 7)
#define X64_FEAT_VBMI       (1ULL << 8)
#define X64_FEAT_VPOPCNTDQ  (1ULL << 9)
#define X64_FEAT_BITALG     (1ULL << 10)
#define X64_FEAT_CX16       (1ULL << 11)
#define X64_FEAT_FSGSBASE   (1ULL << 12)

#define ARM64_FEAT_ASIMD    (1ULL << 0)
#define ARM64_FEAT_AES      (1ULL << 1)
#define ARM64_FEAT_PMULL    (1ULL << 2)
#define ARM64_FEAT_SHA1     (1ULL << 3)
#define ARM64_FEAT_SHA256   (1ULL << 4)
#define ARM64_FEAT_CRC32    (1ULL << 5)
#define ARM64_FEAT_LSE      (1ULL << 6)
#define ARM64_FEAT_FP16     (1ULL << 7)
#define ARM64_FEAT_DOTPROD  (1ULL << 8)
#define ARM64_FEAT_SVE      (1ULL << 9)
#define ARM64_FEAT_BF16     (1ULL << 10)
#define ARM64_FEAT_I8MM     (1ULL << 11)
#define ARM64_FEAT_SVE2     (1ULL << 12)

typedef struct {
  int cmov, cx16, lahf_lm, popcnt, sse3, ssse3, sse4_1, sse4_2;
  int avx, avx2, bmi1, bmi2, f16c, fma, lzcnt, movbe, osxsave, xcr0_ymm;
  int avx512f, avx512bw, avx512cd, avx512dq, avx512vl, xcr0_zmm;
  int adx, aes, pclmul, sha, vnni, vbmi, vpopcntdq, bitalg, fsgsbase;
} x64_cpu_caps;

static void probe_x64_caps(x64_cpu_caps *c) {
  memset(c, 0, sizeof *c);
  uint32_t max_basic = 0, max_ext = 0, eax = 0, ebx = 0, ecx = 0, edx = 0;
  host_cpuid(0, 0, &max_basic, &ebx, &ecx, &edx);
  if (max_basic >= 1) {
    host_cpuid(1, 0, &eax, &ebx, &ecx, &edx);
    c->cmov = (edx & (1u << 15)) != 0;
    c->sse3 = (ecx & (1u << 0)) != 0;
    c->pclmul = (ecx & (1u << 1)) != 0;
    c->ssse3 = (ecx & (1u << 9)) != 0;
    c->fma = (ecx & (1u << 12)) != 0;
    c->cx16 = (ecx & (1u << 13)) != 0;
    c->sse4_1 = (ecx & (1u << 19)) != 0;
    c->sse4_2 = (ecx & (1u << 20)) != 0;
    c->movbe = (ecx & (1u << 22)) != 0;
    c->popcnt = (ecx & (1u << 23)) != 0;
    c->aes = (ecx & (1u << 25)) != 0;
    c->osxsave = (ecx & (1u << 27)) != 0;
    c->avx = (ecx & (1u << 28)) != 0;
    c->f16c = (ecx & (1u << 29)) != 0;
  }
  /* Guard XGETBV strictly by OSXSAVE (CPUID(1).ECX[27]). */
  if (c->osxsave) {
    uint64_t xcr0 = host_xgetbv0();
    c->xcr0_ymm = (xcr0 & 0x6ULL) == 0x6ULL;
    c->xcr0_zmm = (xcr0 & 0xe6ULL) == 0xe6ULL;
  }
  if (max_basic >= 7) {
    host_cpuid(7, 0, &eax, &ebx, &ecx, &edx);
    c->fsgsbase = (ebx & (1u << 0)) != 0;
    c->bmi1 = (ebx & (1u << 3)) != 0;
    c->avx2 = (ebx & (1u << 5)) != 0;
    c->bmi2 = (ebx & (1u << 8)) != 0;
    c->avx512f = (ebx & (1u << 16)) != 0;
    c->avx512dq = (ebx & (1u << 17)) != 0;
    c->adx = (ebx & (1u << 19)) != 0;
    c->avx512cd = (ebx & (1u << 28)) != 0;
    c->sha = (ebx & (1u << 29)) != 0;
    c->avx512bw = (ebx & (1u << 30)) != 0;
    c->avx512vl = (ebx & (1u << 31)) != 0;
    c->vbmi = (ecx & (1u << 1)) != 0;
    c->vnni = (ecx & (1u << 11)) != 0;
    c->bitalg = (ecx & (1u << 12)) != 0;
    c->vpopcntdq = (ecx & (1u << 14)) != 0;
  }
  host_cpuid(0x80000000u, 0, &max_ext, &ebx, &ecx, &edx);
  if (max_ext >= 0x80000001u) {
    host_cpuid(0x80000001u, 0, &eax, &ebx, &ecx, &edx);
    c->lahf_lm = (ecx & (1u << 0)) != 0;
    c->lzcnt = (ecx & (1u << 5)) != 0;
  }
}

static uint64_t x64_caps_to_feature_mask(const x64_cpu_caps *c) {
  uint64_t m = 0;
  int v2 = c->cmov && c->cx16 && c->lahf_lm && c->popcnt && c->sse3 && c->ssse3 && c->sse4_1 && c->sse4_2;
  int v3 = v2 && c->avx && c->avx2 && c->bmi1 && c->bmi2 && c->f16c && c->fma && c->lzcnt && c->movbe && c->osxsave && c->xcr0_ymm;
  int v4 = v3 && c->avx512f && c->avx512bw && c->avx512cd && c->avx512dq && c->avx512vl && c->xcr0_zmm;
  if (v2) m |= X64_FEAT_V2;
  if (v3) m |= X64_FEAT_V3;
  if (v4) m |= X64_FEAT_V4;
  if (c->adx) m |= X64_FEAT_ADX;
  if (c->aes) m |= X64_FEAT_AES;
  if (c->pclmul) m |= X64_FEAT_PCLMUL;
  if (c->sha) m |= X64_FEAT_SHA;
  if (c->vnni && c->osxsave && c->xcr0_zmm) m |= X64_FEAT_VNNI;
  if (c->vbmi && c->osxsave && c->xcr0_zmm) m |= X64_FEAT_VBMI;
  if (c->vpopcntdq && c->osxsave && c->xcr0_zmm) m |= X64_FEAT_VPOPCNTDQ;
  if (c->bitalg && c->osxsave && c->xcr0_zmm) m |= X64_FEAT_BITALG;
  if (c->cx16) m |= X64_FEAT_CX16;
  if (c->fsgsbase) m |= X64_FEAT_FSGSBASE;
  return m;
}

static void append_missing(char *buf, size_t cap, int *count, const char *name) {
  size_t len = strlen(buf);
  if (*count > 0 && len + 2 < cap) {
    buf[len++] = ',';
    buf[len++] = ' ';
    buf[len] = 0;
  }
  size_t nlen = strlen(name);
  if (len + nlen < cap) {
    memcpy(buf + len, name, nlen + 1);
  }
  (*count)++;
}

static int check_host_isa(int required_level, char *detail, size_t detail_cap) {
  if (required_level <= ISA_LEVEL_V1) return 0;
  x64_cpu_caps c;
  probe_x64_caps(&c);
  char missing[256];
  missing[0] = 0;
  int n = 0;
  if (required_level >= ISA_LEVEL_V2) {
    if (!c.cmov) append_missing(missing, sizeof missing, &n, "cmov");
    if (!c.cx16) append_missing(missing, sizeof missing, &n, "cx16");
    if (!c.lahf_lm) append_missing(missing, sizeof missing, &n, "lahf_lm");
    if (!c.popcnt) append_missing(missing, sizeof missing, &n, "popcnt");
    if (!c.sse3) append_missing(missing, sizeof missing, &n, "sse3");
    if (!c.ssse3) append_missing(missing, sizeof missing, &n, "ssse3");
    if (!c.sse4_1) append_missing(missing, sizeof missing, &n, "sse4_1");
    if (!c.sse4_2) append_missing(missing, sizeof missing, &n, "sse4_2");
  }
  if (required_level >= ISA_LEVEL_V3) {
    if (!c.avx) append_missing(missing, sizeof missing, &n, "avx");
    if (!c.avx2) append_missing(missing, sizeof missing, &n, "avx2");
    if (!c.bmi1) append_missing(missing, sizeof missing, &n, "bmi1");
    if (!c.bmi2) append_missing(missing, sizeof missing, &n, "bmi2");
    if (!c.f16c) append_missing(missing, sizeof missing, &n, "f16c");
    if (!c.fma) append_missing(missing, sizeof missing, &n, "fma");
    if (!c.lzcnt) append_missing(missing, sizeof missing, &n, "lzcnt");
    if (!c.movbe) append_missing(missing, sizeof missing, &n, "movbe");
    if (!c.osxsave) append_missing(missing, sizeof missing, &n, "osxsave");
    else if (!c.xcr0_ymm) append_missing(missing, sizeof missing, &n, "xcr0_ymm");
  }
  if (required_level >= ISA_LEVEL_V4) {
    if (!c.avx512f) append_missing(missing, sizeof missing, &n, "avx512f");
    if (!c.avx512bw) append_missing(missing, sizeof missing, &n, "avx512bw");
    if (!c.avx512cd) append_missing(missing, sizeof missing, &n, "avx512cd");
    if (!c.avx512dq) append_missing(missing, sizeof missing, &n, "avx512dq");
    if (!c.avx512vl) append_missing(missing, sizeof missing, &n, "avx512vl");
    if (c.osxsave && !c.xcr0_zmm) append_missing(missing, sizeof missing, &n, "xcr0_zmm");
  }
  if (n == 0) return 0;
  snprintf(detail, detail_cap, "required %s, missing: %s", isa_level_name(required_level), missing);
  return -1;
}

static int check_host_features(uint64_t required_mask, char *detail, size_t detail_cap) {
  if (required_mask == 0) return 0;
  x64_cpu_caps c;
  probe_x64_caps(&c);
  uint64_t have = x64_caps_to_feature_mask(&c);
  uint64_t miss = required_mask & ~have;
  if (miss == 0) return 0;
  char missing[256];
  missing[0] = 0;
  int n = 0;
  const struct { uint64_t bit; const char *name; } defs[] = {
    {X64_FEAT_V2, "v2"}, {X64_FEAT_V3, "v3"}, {X64_FEAT_V4, "v4"},
    {X64_FEAT_ADX, "adx"}, {X64_FEAT_AES, "aes"}, {X64_FEAT_PCLMUL, "pclmul"},
    {X64_FEAT_SHA, "sha"}, {X64_FEAT_VNNI, "vnni"}, {X64_FEAT_VBMI, "vbmi"},
    {X64_FEAT_VPOPCNTDQ, "vpopcntdq"}, {X64_FEAT_BITALG, "bitalg"},
    {X64_FEAT_CX16, "cx16"}, {X64_FEAT_FSGSBASE, "fsgsbase"},
  };
  for (size_t i = 0; i < sizeof(defs) / sizeof(defs[0]); i++) {
    if ((miss & defs[i].bit) != 0) append_missing(missing, sizeof missing, &n, defs[i].name);
  }
  if (n == 0) {
    snprintf(missing, sizeof missing, "0x%llx", (unsigned long long)miss);
  }
  snprintf(detail, detail_cap, "missing required CPU features: %s", missing);
  return -1;
}

static int parse_required_features(const char *arg, uint64_t *out_mask) {
  if (arg == NULL || *arg == '\0') { *out_mask = 0; return 0; }
  if (arg[0] == '0' && (arg[1] == 'x' || arg[1] == 'X')) {
    char *end = NULL;
    unsigned long long val = strtoull(arg, &end, 16);
    if (end == NULL || *end != '\0') return -1;
    *out_mask = (uint64_t)val;
    return 0;
  }
  uint64_t mask = 0;
  const char *p = arg;
  while (*p != '\0') {
    while (*p == ',' || *p == ' ') p++;
    if (*p == '\0') break;
    const char *s = p;
    while (*p != '\0' && *p != ',' && *p != ' ') p++;
    size_t len = (size_t)(p - s);
    if (len == 2 && strncmp(s, "v2", 2) == 0) mask |= X64_FEAT_V2;
    else if (len == 2 && strncmp(s, "v3", 2) == 0) mask |= X64_FEAT_V3;
    else if (len == 2 && strncmp(s, "v4", 2) == 0) mask |= X64_FEAT_V4;
    else if (len == 3 && strncmp(s, "adx", 3) == 0) mask |= X64_FEAT_ADX;
    else if (len == 3 && strncmp(s, "aes", 3) == 0) mask |= X64_FEAT_AES;
    else if (len == 6 && strncmp(s, "pclmul", 6) == 0) mask |= X64_FEAT_PCLMUL;
    else if (len == 3 && strncmp(s, "sha", 3) == 0) mask |= X64_FEAT_SHA;
    else if (len == 4 && strncmp(s, "vnni", 4) == 0) mask |= X64_FEAT_VNNI;
    else if (len == 4 && strncmp(s, "vbmi", 4) == 0) mask |= X64_FEAT_VBMI;
    else if (len == 9 && strncmp(s, "vpopcntdq", 9) == 0) mask |= X64_FEAT_VPOPCNTDQ;
    else if (len == 6 && strncmp(s, "bitalg", 6) == 0) mask |= X64_FEAT_BITALG;
    else if (len == 4 && strncmp(s, "cx16", 4) == 0) mask |= X64_FEAT_CX16;
    else if (len == 8 && strncmp(s, "fsgsbase", 8) == 0) mask |= X64_FEAT_FSGSBASE;
    else return -1;
  }
  *out_mask = mask;
  return 0;
}

static int x64_modrm_extra_bytes(const uint8_t *bytes, uint64_t len, uint64_t pos) {
  if (pos >= len) return -1;
  uint8_t modrm = bytes[pos];
  uint8_t mod = (uint8_t)((modrm >> 6) & 3u);
  uint8_t rm = (uint8_t)(modrm & 7u);
  uint64_t extra = 1;
  if (mod == 3) return (int)extra;
  uint8_t sib_base = rm;
  if (rm == 4) {
    if (pos + extra >= len) return -1;
    sib_base = (uint8_t)(bytes[pos + extra] & 7u);
    extra += 1;
  }
  if (mod == 0) {
    if (rm == 5 || (rm == 4 && sib_base == 5)) extra += 4;
  } else if (mod == 1) {
    extra += 1;
  } else if (mod == 2) {
    extra += 4;
  }
  return pos + extra <= len ? (int)extra : -1;
}

static int is_vex_kmask_opcode(uint8_t map, uint8_t op) {
  if (map != 1) return 0;
  return (op >= 0x90 && op <= 0x99) || (op >= 0x41 && op <= 0x4b) || (op >= 0x30 && op <= 0x33);
}

static int scan_x64_required_isa(
    const uint8_t *bytes,
    uint64_t len,
    int strict,
    int *out_level,
    uint64_t *out_feat_mask,
    char *err,
    size_t err_cap) {
  uint64_t pos = 0;
  int level = ISA_LEVEL_V1;
  uint64_t feat_mask = 0;
  while (pos < len) {
    uint64_t start = pos;
    int has66 = 0, hasF3 = 0, hasF2 = 0, rexW = 0, pfx_count = 0;
    while (pos < len && pfx_count < 15) {
      uint8_t b = bytes[pos];
      if (b == 0x66) { has66 = 1; pos++; pfx_count++; continue; }
      if (b == 0xf3) { hasF3 = 1; pos++; pfx_count++; continue; }
      if (b == 0xf2) { hasF2 = 1; pos++; pfx_count++; continue; }
      if (b == 0x2e || b == 0x3e || b == 0x26 || b == 0x64 || b == 0x65 || b == 0xf0 || b == 0x67) {
        pos++; pfx_count++; continue;
      }
      break;
    }
    if (pos >= len) {
      if (strict) { snprintf(err, err_cap, "truncated prefix at 0x%llx", (unsigned long long)start); return -1; }
      break;
    }
    uint8_t lead = bytes[pos];
    if (lead == 0x62) {
      if (pos + 5 > len) {
        if (strict) { snprintf(err, err_cap, "truncated EVEX at 0x%llx", (unsigned long long)start); return -1; }
        level = ISA_LEVEL_V4;
        break;
      }
      uint8_t p1 = bytes[pos + 1];
      uint8_t p2 = bytes[pos + 2];
      uint8_t map = (uint8_t)(p1 & 7u);
      uint8_t pp = (uint8_t)(p2 & 3u);
      int evexW = (p2 & 0x80u) != 0;
      uint8_t op = bytes[pos + 4];
      level = ISA_LEVEL_V4;
      if (map == 2 && pp == 1) {
        if (op >= 0x50 && op <= 0x53) feat_mask |= X64_FEAT_VNNI;
        if (!evexW && (op == 0x8d || op == 0x75 || op == 0x7d)) feat_mask |= X64_FEAT_VBMI;
        if (op == 0x55) feat_mask |= X64_FEAT_VPOPCNTDQ;
        if (op == 0x54 || op == 0x8f) feat_mask |= X64_FEAT_BITALG;
      }
      pos += 5;
      int extra = x64_modrm_extra_bytes(bytes, len, pos);
      if (extra < 0) {
        if (strict) { snprintf(err, err_cap, "truncated EVEX ModRM at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      pos += (uint64_t)extra;
      if (map == 3 || (map == 1 && (op == 0x70 || op == 0x71 || op == 0x72 || op == 0x73 || op == 0xc2 || op == 0xc6))) pos += 1;
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated EVEX imm at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    if (lead == 0xc5 || lead == 0xc4) {
      uint8_t map = 1, pp = 0, op = 0;
      if (lead == 0xc5) {
        if (pos + 3 > len) {
          if (strict) { snprintf(err, err_cap, "truncated VEX2 at 0x%llx", (unsigned long long)start); return -1; }
          if (level < ISA_LEVEL_V3) level = ISA_LEVEL_V3;
          break;
        }
        pp = (uint8_t)(bytes[pos + 1] & 3u);
        op = bytes[pos + 2];
        pos += 3;
      } else {
        if (pos + 4 > len) {
          if (strict) { snprintf(err, err_cap, "truncated VEX3 at 0x%llx", (unsigned long long)start); return -1; }
          if (level < ISA_LEVEL_V3) level = ISA_LEVEL_V3;
          break;
        }
        map = (uint8_t)(bytes[pos + 1] & 0x1fu);
        pp = (uint8_t)(bytes[pos + 2] & 3u);
        op = bytes[pos + 3];
        pos += 4;
      }
      int req = is_vex_kmask_opcode(map, op) ? ISA_LEVEL_V4 : ISA_LEVEL_V3;
      if (req > level) level = req;
      if (map == 2 && pp == 1 && op >= 0xdb && op <= 0xdf) feat_mask |= X64_FEAT_AES;
      else if (map == 3 && pp == 1 && op == 0xdf) feat_mask |= X64_FEAT_AES;
      else if (map == 3 && pp == 1 && op == 0x44) feat_mask |= X64_FEAT_PCLMUL;
      if (map == 1 && op == 0x77) continue;
      int extra = x64_modrm_extra_bytes(bytes, len, pos);
      if (extra < 0) {
        if (strict) { snprintf(err, err_cap, "truncated VEX ModRM at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      pos += (uint64_t)extra;
      if (map == 3 || (map == 1 && (op == 0x70 || op == 0x71 || op == 0x72 || op == 0x73 || op == 0xc2 || op == 0xc6))) pos += 1;
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated VEX imm at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    if (lead >= 0x40 && lead <= 0x4f) {
      rexW = (lead & 0x08u) != 0;
      pos++;
      if (pos >= len) {
        if (strict) { snprintf(err, err_cap, "truncated REX at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
    }
    uint8_t op = bytes[pos++];
    if (op == 0x0f) {
      if (pos >= len) {
        if (strict) { snprintf(err, err_cap, "truncated 0F at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      uint8_t op2 = bytes[pos++];
      if (op2 == 0x38 || op2 == 0x3a) {
        if (pos >= len) {
          if (strict) { snprintf(err, err_cap, "truncated 0F 38/3A at 0x%llx", (unsigned long long)start); return -1; }
          break;
        }
        uint8_t op3 = bytes[pos++];
        if (op2 == 0x38 && op3 == 0xf6 && (has66 || hasF3)) {
          feat_mask |= X64_FEAT_ADX;
        } else if (op2 == 0x38 && has66 && op3 >= 0xdb && op3 <= 0xdf) {
          feat_mask |= X64_FEAT_AES;
        } else if (op2 == 0x3a && has66 && op3 == 0xdf) {
          feat_mask |= X64_FEAT_AES;
        } else if (op2 == 0x3a && has66 && op3 == 0x44) {
          feat_mask |= X64_FEAT_PCLMUL;
        } else if ((op2 == 0x38 && !has66 && !hasF2 && !hasF3 && op3 >= 0xc8 && op3 <= 0xcd) ||
                   (op2 == 0x3a && !has66 && !hasF2 && !hasF3 && op3 == 0xcc)) {
          feat_mask |= X64_FEAT_SHA;
        } else {
          if (level < ISA_LEVEL_V2) level = ISA_LEVEL_V2;
        }
        int extra = x64_modrm_extra_bytes(bytes, len, pos);
        if (extra < 0) {
          if (strict) { snprintf(err, err_cap, "truncated 0F 38/3A ModRM at 0x%llx", (unsigned long long)start); return -1; }
          break;
        }
        pos += (uint64_t)extra + (op2 == 0x3a ? 1u : 0u);
        if (pos > len) {
          if (strict) { snprintf(err, err_cap, "truncated 0F 3A imm at 0x%llx", (unsigned long long)start); return -1; }
          break;
        }
        continue;
      }
      if (hasF3 && (op2 == 0xbc || op2 == 0xbd)) {
        if (level < ISA_LEVEL_V3) level = ISA_LEVEL_V3;
      } else if (hasF3 && op2 == 0xb8) {
        if (level < ISA_LEVEL_V2) level = ISA_LEVEL_V2;
      } else if (op2 == 0xc7 && rexW && pos < len && (((bytes[pos] >> 3) & 7u) == 1u)) {
        feat_mask |= X64_FEAT_CX16;
      } else if (hasF3 && op2 == 0xae && pos < len && (((bytes[pos] >> 3) & 7u) <= 3u)) {
        feat_mask |= X64_FEAT_FSGSBASE;
      }
      if (op2 >= 0x80 && op2 <= 0x8f) {
        pos += 4;
        if (pos > len) {
          if (strict) { snprintf(err, err_cap, "truncated jcc at 0x%llx", (unsigned long long)start); return -1; }
          break;
        }
        continue;
      }
      if (op2 == 0x05 || op2 == 0xa2 || op2 == 0x0b || op2 == 0x31 || (op2 >= 0xc8 && op2 <= 0xcf)) continue;
      int extra = x64_modrm_extra_bytes(bytes, len, pos);
      if (extra < 0) {
        if (strict) { snprintf(err, err_cap, "truncated 0F ModRM at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      pos += (uint64_t)extra;
      if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 || op2 == 0xa4 || op2 == 0xac ||
          op2 == 0xba || op2 == 0xc2 || op2 == 0xc4 || op2 == 0xc5 || op2 == 0xc6) {
        pos += 1;
      }
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated 0F imm at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    uint64_t imm_w = (has66 && !rexW) ? 2u : 4u;
    if ((op >= 0x50 && op <= 0x5f) || (op >= 0x90 && op <= 0x97) || op == 0x98 || op == 0x99 || op == 0x9c || op == 0x9d ||
        op == 0xc3 || op == 0xcc || op == 0xf4 || op == 0xf5 || op == 0xf8 || op == 0xf9 ||
        op == 0xfc || op == 0xfd || op == 0xa4 || op == 0xa5 || op == 0xa6 || op == 0xaa ||
        op == 0xab || op == 0xac || op == 0xae) {
      continue;
    }
    if ((op >= 0x70 && op <= 0x7f) || op == 0xeb || op == 0x6a || op == 0xcd ||
        op == 0x04 || op == 0x0c || op == 0x14 || op == 0x1c || op == 0x24 || op == 0x2c ||
        op == 0x34 || op == 0x3c || op == 0xa8 || (op >= 0xb0 && op <= 0xb7)) {
      pos += 1;
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated imm8 at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    if (op == 0x05 || op == 0x0d || op == 0x15 || op == 0x1d || op == 0x25 || op == 0x2d ||
        op == 0x35 || op == 0x3d || op == 0xa9 || op == 0x68) {
      pos += imm_w;
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated imm at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    if (op == 0xe8 || op == 0xe9) {
      pos += 4;
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated rel32 at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    if (op >= 0xb8 && op <= 0xbf) {
      pos += rexW ? 8u : imm_w;
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated mov imm at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    if ((op <= 0x3b && (op & 7u) <= 3u) || op == 0x63 || op == 0x69 || op == 0x6b ||
        (op >= 0x80 && op <= 0x8f && op != 0x82) || op == 0xc0 || op == 0xc1 ||
        op == 0xc6 || op == 0xc7 || op == 0xd0 || op == 0xd1 || op == 0xd2 || op == 0xd3 ||
        op == 0xf6 || op == 0xf7 || op == 0xfe || op == 0xff) {
      if (pos >= len) {
        if (strict) { snprintf(err, err_cap, "truncated ModRM at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      uint8_t reg_f = (uint8_t)((bytes[pos] >> 3) & 7u);
      int extra = x64_modrm_extra_bytes(bytes, len, pos);
      if (extra < 0) {
        if (strict) { snprintf(err, err_cap, "truncated ModRM at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      pos += (uint64_t)extra;
      if (op == 0x80 || op == 0x83 || op == 0x6b || op == 0xc0 || op == 0xc1 || op == 0xc6) pos += 1;
      else if (op == 0x81 || op == 0x69 || op == 0xc7) pos += imm_w;
      else if (op == 0xf6 && (reg_f == 0 || reg_f == 1)) pos += 1;
      else if (op == 0xf7 && (reg_f == 0 || reg_f == 1)) pos += imm_w;
      if (pos > len) {
        if (strict) { snprintf(err, err_cap, "truncated ModRM imm at 0x%llx", (unsigned long long)start); return -1; }
        break;
      }
      continue;
    }
    if (strict) {
      snprintf(err, err_cap, "undecodable opcode 0x%02x at 0x%llx", (unsigned)op, (unsigned long long)start);
      return -1;
    }
    break;
  }
  *out_level = level;
  if (out_feat_mask != NULL) {
    if (level >= ISA_LEVEL_V2) feat_mask |= X64_FEAT_V2;
    if (level >= ISA_LEVEL_V3) feat_mask |= X64_FEAT_V3;
    if (level >= ISA_LEVEL_V4) feat_mask |= X64_FEAT_V4;
    *out_feat_mask = feat_mask;
  }
  return 0;
}

static uint64_t arm64_pinned_gated_envelope_len(const uint8_t *bytes, uint64_t len) {
  (void)bytes;
  (void)len;
  return 0;
}

static int print_probe_features(void) {
  x64_cpu_caps c;
  probe_x64_caps(&c);
  uint64_t fmask = x64_caps_to_feature_mask(&c);
  char d[128];
  int has_v2 = check_host_isa(ISA_LEVEL_V2, d, sizeof d) == 0;
  int has_v3 = check_host_isa(ISA_LEVEL_V3, d, sizeof d) == 0;
  int has_v4 = check_host_isa(ISA_LEVEL_V4, d, sizeof d) == 0;
  printf("{\"ok\":true,\"arch\":\"linux-x86_64\",\"feature_mask\":%llu,\"levels\":[\"x86-64-v1\"",
         (unsigned long long)fmask);
  if (has_v2) printf(",\"x86-64-v2\"");
  if (has_v3) printf(",\"x86-64-v3\"");
  if (has_v4) printf(",\"x86-64-v4\"");
  printf("],\"features\":[");
  const struct { const char *name; int on; } list[] = {
    {"abm", c.lzcnt}, {"adx", c.adx}, {"aes", c.aes}, {"avx", c.avx}, {"avx2", c.avx2},
    {"avx512_bitalg", c.bitalg}, {"avx512_vbmi", c.vbmi}, {"avx512_vnni", c.vnni}, {"avx512_vpopcntdq", c.vpopcntdq},
    {"avx512bw", c.avx512bw}, {"avx512cd", c.avx512cd}, {"avx512dq", c.avx512dq},
    {"avx512f", c.avx512f}, {"avx512vl", c.avx512vl},
    {"bmi1", c.bmi1}, {"bmi2", c.bmi2}, {"cmov", c.cmov}, {"cx16", c.cx16},
    {"f16c", c.f16c}, {"fma", c.fma}, {"fsgsbase", c.fsgsbase}, {"lahf_lm", c.lahf_lm}, {"lzcnt", c.lzcnt},
    {"movbe", c.movbe}, {"osxsave", c.osxsave}, {"pclmul", c.pclmul}, {"popcnt", c.popcnt},
    {"sha", c.sha}, {"sse3", c.sse3}, {"sse4_1", c.sse4_1}, {"sse4_2", c.sse4_2}, {"ssse3", c.ssse3},
    {"xcr0_ymm", c.xcr0_ymm}, {"xcr0_zmm", c.xcr0_zmm}
  };
  int first = 1;
  for (size_t i = 0; i < sizeof(list) / sizeof(list[0]); i++) {
    if (!list[i].on) continue;
    printf("%s\"%s\"", first ? "" : ",", list[i].name);
    first = 0;
  }
  printf("]}\n");
  return 0;
}
#else
#define ARM64_FEAT_ASIMD    (1ULL << 0)
#define ARM64_FEAT_AES      (1ULL << 1)
#define ARM64_FEAT_PMULL    (1ULL << 2)
#define ARM64_FEAT_SHA1     (1ULL << 3)
#define ARM64_FEAT_SHA256   (1ULL << 4)
#define ARM64_FEAT_CRC32    (1ULL << 5)
#define ARM64_FEAT_LSE      (1ULL << 6)
#define ARM64_FEAT_FP16     (1ULL << 7)
#define ARM64_FEAT_DOTPROD  (1ULL << 8)
#define ARM64_FEAT_SVE      (1ULL << 9)
#define ARM64_FEAT_BF16     (1ULL << 10)
#define ARM64_FEAT_I8MM     (1ULL << 11)
#define ARM64_FEAT_SVE2     (1ULL << 12)

static uint64_t probe_arm64_feature_mask(void) {
  uint64_t m = 0;
#if defined(__aarch64__)
  unsigned long h1 = getauxval(AT_HWCAP);
  unsigned long h2 = 0;
#ifdef AT_HWCAP2
  h2 = getauxval(AT_HWCAP2);
#endif
  if (h1 & (1UL << 1)) m |= ARM64_FEAT_ASIMD;
  if (h1 & (1UL << 3)) m |= ARM64_FEAT_AES;
  if (h1 & (1UL << 4)) m |= ARM64_FEAT_PMULL;
  if (h1 & (1UL << 5)) m |= ARM64_FEAT_SHA1;
  if (h1 & (1UL << 6)) m |= ARM64_FEAT_SHA256;
  if (h1 & (1UL << 7)) m |= ARM64_FEAT_CRC32;
  if (h1 & (1UL << 8)) m |= ARM64_FEAT_LSE;
  if (h1 & (1UL << 10)) m |= ARM64_FEAT_FP16;
  if (h1 & (1UL << 20)) m |= ARM64_FEAT_DOTPROD;
  if (h1 & (1UL << 22)) m |= ARM64_FEAT_SVE;
  if (h2 & (1UL << 1)) m |= ARM64_FEAT_SVE2;
  if (h2 & (1UL << 13)) m |= ARM64_FEAT_I8MM;
  if (h2 & (1UL << 14)) m |= ARM64_FEAT_BF16;
#endif
  return m;
}

static int check_host_isa(int required_level, char *detail, size_t detail_cap) {
  (void)required_level;
#if defined(__aarch64__)
  unsigned long hwcap = getauxval(AT_HWCAP);
  if ((hwcap & (1UL << 1)) == 0) {
    snprintf(detail, detail_cap, "required armv8-a-neon, missing: asimd");
    return -1;
  }
#else
  (void)detail;
  (void)detail_cap;
#endif
  return 0;
}

static int check_host_features(uint64_t required_mask, char *detail, size_t detail_cap) {
  if (required_mask == 0) return 0;
  uint64_t have = probe_arm64_feature_mask();
  uint64_t miss = required_mask & ~have;
  if (miss == 0) return 0;
  snprintf(detail, detail_cap, "missing required AArch64 CPU features (mask 0x%llx)", (unsigned long long)miss);
  return -1;
}

static int parse_required_features(const char *arg, uint64_t *out_mask) {
  if (arg == NULL || *arg == '\0') { *out_mask = 0; return 0; }
  if (arg[0] == '0' && (arg[1] == 'x' || arg[1] == 'X')) {
    char *end = NULL;
    unsigned long long val = strtoull(arg, &end, 16);
    if (end == NULL || *end != '\0') return -1;
    *out_mask = (uint64_t)val;
    return 0;
  }
  uint64_t mask = 0;
  const char *p = arg;
  while (*p != '\0') {
    while (*p == ',' || *p == ' ') p++;
    if (*p == '\0') break;
    const char *s = p;
    while (*p != '\0' && *p != ',' && *p != ' ') p++;
    size_t len = (size_t)(p - s);
    if (len == 5 && strncmp(s, "asimd", 5) == 0) mask |= ARM64_FEAT_ASIMD;
    else if (len == 3 && strncmp(s, "aes", 3) == 0) mask |= ARM64_FEAT_AES;
    else if (len == 5 && strncmp(s, "pmull", 5) == 0) mask |= ARM64_FEAT_PMULL;
    else if (len == 4 && strncmp(s, "sha1", 4) == 0) mask |= ARM64_FEAT_SHA1;
    else if (len == 6 && strncmp(s, "sha256", 6) == 0) mask |= ARM64_FEAT_SHA256;
    else if (len == 5 && strncmp(s, "crc32", 5) == 0) mask |= ARM64_FEAT_CRC32;
    else if (len == 3 && strncmp(s, "lse", 3) == 0) mask |= ARM64_FEAT_LSE;
    else if (len == 4 && strncmp(s, "fp16", 4) == 0) mask |= ARM64_FEAT_FP16;
    else if (len == 7 && strncmp(s, "dotprod", 7) == 0) mask |= ARM64_FEAT_DOTPROD;
    else if (len == 3 && strncmp(s, "sve", 3) == 0) mask |= ARM64_FEAT_SVE;
    else if (len == 4 && strncmp(s, "bf16", 4) == 0) mask |= ARM64_FEAT_BF16;
    else if (len == 4 && strncmp(s, "i8mm", 4) == 0) mask |= ARM64_FEAT_I8MM;
    else if (len == 4 && strncmp(s, "sve2", 4) == 0) mask |= ARM64_FEAT_SVE2;
    else return -1;
  }
  *out_mask = mask;
  return 0;
}

static int scan_x64_required_isa(
    const uint8_t *bytes,
    uint64_t len,
    int strict,
    int *out_level,
    uint64_t *out_feat_mask,
    char *err,
    size_t err_cap) {
  if (strict && (len & 3u) != 0) {
    snprintf(err, err_cap, "AArch64 code length is not a multiple of 4");
    return -1;
  }
  uint64_t mask = 0;
  uint64_t limit = len & ~3ULL;
  for (uint64_t off = 0; off < limit; off += 4) {
    uint32_t w = (uint32_t)bytes[off] | ((uint32_t)bytes[off + 1] << 8) |
                 ((uint32_t)bytes[off + 2] << 16) | ((uint32_t)bytes[off + 3] << 24);
    if (((w >> 25) & 0xfu) == 0x2u) { mask |= ARM64_FEAT_SVE; continue; }
    if ((w & 0x7fe0e000u) == 0x1ac04000u) { mask |= ARM64_FEAT_CRC32; continue; }
    if ((w & 0xffffcc00u) == 0x4e284800u) { mask |= ARM64_FEAT_AES; continue; }
    if ((w & 0xbfe0fc00u) == 0x0ee0e000u) { mask |= ARM64_FEAT_PMULL; continue; }
    if ((w & 0xffe0cc00u) == 0x5e000000u || (w & 0xffffec00u) == 0x5e280800u) { mask |= ARM64_FEAT_SHA1; continue; }
    if ((((w & 0xffe0cc00u) == 0x5e004000u) && ((w & 0x00003000u) != 0x00003000u)) || (w & 0xfffffc00u) == 0x5e282800u) { mask |= ARM64_FEAT_SHA256; continue; }
    if ((w & 0x3b200c00u) == 0x38200000u || (w & 0x3fa07c00u) == 0x08a07c00u || (w & 0xbfe07c00u) == 0x08207c00u) {
      mask |= ARM64_FEAT_LSE; continue;
    }
    if ((w & 0x9fa0fc00u) == 0x0e809400u || (w & 0x9f80f400u) == 0x0f80e000u) { mask |= ARM64_FEAT_DOTPROD; continue; }
    if ((w & 0xdfe0fc00u) == 0x4e80a400u || (w & 0xffe0fc00u) == 0x4e80ac00u ||
        (w & 0xbfe0fc00u) == 0x0e809c00u || (w & 0xbf40f400u) == 0x0f00f000u) {
      mask |= ARM64_FEAT_I8MM; continue;
    }
    if ((w & 0xbf60fc00u) == 0x2e40fc00u || (w & 0xffe0fc00u) == 0x6e40ec00u ||
        (w & 0xbf40f400u) == 0x0f40f000u || (w & 0xfffffc00u) == 0x1e634000u ||
        (w & 0xbffffc00u) == 0x0ea16800u) {
      mask |= ARM64_FEAT_BF16; continue;
    }
    uint32_t fp1_opc = (w >> 15) & 0x3fu;
    uint32_t across_opc = (w >> 12) & 0x1fu;
    uint32_t idx_opc = (w >> 12) & 0xfu;
    if ((w & 0xffc00000u) == 0x1fc00000u ||
        (w & 0x7fe0fc00u) == 0x1ee00000u ||
        (w & 0xffe00800u) == 0x1ee00800u ||
        ((w & 0xffe07c00u) == 0x1ee04000u && fp1_opc != 4u && fp1_opc != 5u) ||
        (w & 0xffe0fc07u) == 0x1ee02000u ||
        (w & 0xffe01fe0u) == 0x1ee01000u ||
        (w & 0x9f60c400u) == 0x0e400400u ||
        (w & 0x9f7e0c00u) == 0x0e780800u ||
        ((w & 0xbf7e0c00u) == 0x0e300800u && (across_opc == 12u || across_opc == 15u)) ||
        (w & 0xbff8fc00u) == 0x0f00fc00u ||
        ((w & 0x9fc00400u) == 0x0f000000u &&
          (((idx_opc == 1u || idx_opc == 5u) && ((w >> 29) & 1u) == 0u) || idx_opc == 9u)) ||
        (w & 0xff7e0c00u) == 0x5e300800u ||
        (w & 0xdf7e0c00u) == 0x5e780800u ||
        (w & 0xff60fc00u) == 0x5e403c00u) {
      mask |= ARM64_FEAT_FP16; continue;
    }
  }
  *out_level = ISA_LEVEL_V1;
  if (out_feat_mask != NULL) *out_feat_mask = mask;
  return 0;
}

static const uint8_t ARM64_PIE_GATED_ENVELOPE_PIN[400] = {
  0xe9, 0x03, 0x40, 0xf9, 0xea, 0x63, 0x29, 0x8b, 0x4a, 0x41, 0x00, 0x91, 0x4b, 0x85, 0x40, 0xf8,
  0xeb, 0xff, 0xff, 0xb5, 0x0c, 0x00, 0x80, 0xd2, 0x0d, 0x00, 0x80, 0xd2, 0x4e, 0x3d, 0xc1, 0xa8,
  0xce, 0x00, 0x00, 0xb4, 0xdf, 0x41, 0x00, 0xf1, 0xec, 0x01, 0x8c, 0x9a, 0xdf, 0x69, 0x00, 0xf1,
  0xed, 0x01, 0x8d, 0x9a, 0xfa, 0xff, 0xff, 0x17, 0x0e, 0x00, 0x80, 0xd2, 0x4c, 0x00, 0x08, 0x36,
  0xce, 0x01, 0x40, 0xb2, 0x4c, 0x00, 0x18, 0x36, 0xce, 0x01, 0x7f, 0xb2, 0x4c, 0x00, 0x20, 0x36,
  0xce, 0x01, 0x7e, 0xb2, 0x4c, 0x00, 0x28, 0x36, 0xce, 0x01, 0x7d, 0xb2, 0x4c, 0x00, 0x30, 0x36,
  0xce, 0x01, 0x7c, 0xb2, 0x4c, 0x00, 0x38, 0x36, 0xce, 0x01, 0x7b, 0xb2, 0x4c, 0x00, 0x40, 0x36,
  0xce, 0x01, 0x7a, 0xb2, 0x4c, 0x00, 0x50, 0x36, 0xce, 0x01, 0x79, 0xb2, 0x4c, 0x00, 0xa0, 0x36,
  0xce, 0x01, 0x78, 0xb2, 0x4c, 0x00, 0xb0, 0x36, 0xce, 0x01, 0x77, 0xb2, 0x4d, 0x00, 0x70, 0x36,
  0xce, 0x01, 0x76, 0xb2, 0x4d, 0x00, 0x68, 0x36, 0xce, 0x01, 0x75, 0xb2, 0x4d, 0x00, 0x08, 0x36,
  0xce, 0x01, 0x74, 0xb2, 0xe9, 0xff, 0xff, 0xf0, 0x29, 0x01, 0x3c, 0x91, 0x2f, 0x41, 0x40, 0xa9,
  0xc9, 0x01, 0x0f, 0x8a, 0x3f, 0x01, 0x0f, 0xeb, 0x61, 0x01, 0x00, 0x54, 0x09, 0x40, 0x82, 0xd2,
  0xff, 0x01, 0x09, 0xea, 0x60, 0x01, 0x00, 0x54, 0x31, 0x50, 0xbf, 0x04, 0x31, 0xfe, 0x44, 0xd3,
  0x31, 0x06, 0x00, 0xd1, 0x29, 0x00, 0x80, 0xd2, 0x29, 0x21, 0xd1, 0x9a, 0x1f, 0x02, 0x09, 0xea,
  0x81, 0x00, 0x00, 0x54, 0xc0, 0x0f, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4,
  0x00, 0x00, 0x80, 0xd2, 0x61, 0x78, 0x00, 0x10, 0x02, 0x00, 0x82, 0xd2, 0xe8, 0x07, 0x80, 0xd2,
  0x01, 0x00, 0x00, 0xd4, 0xe1, 0x03, 0x00, 0xaa, 0x1f, 0x00, 0x00, 0xf1, 0x4a, 0x00, 0x00, 0x54,
  0x01, 0x00, 0x80, 0xd2, 0x60, 0x77, 0x00, 0x10, 0x3a, 0x00, 0x00, 0x94, 0xf3, 0x03, 0x00, 0xaa,
  0x14, 0x00, 0x80, 0xd2, 0x7f, 0x02, 0x00, 0xf1, 0x6a, 0x00, 0x00, 0x54, 0xf3, 0x03, 0x13, 0xcb,
  0x34, 0x00, 0x80, 0xd2, 0x75, 0x36, 0x01, 0x10, 0x49, 0x01, 0x80, 0x52, 0xa9, 0x02, 0x00, 0x39,
  0xf6, 0x03, 0x15, 0xaa, 0x4a, 0x01, 0x80, 0xd2, 0x6b, 0x0a, 0xca, 0x9a, 0x6c, 0xcd, 0x0a, 0x9b,
  0x8c, 0xc1, 0x00, 0x11, 0xac, 0xfe, 0x1f, 0x38, 0xf3, 0x03, 0x0b, 0xaa, 0x73, 0xff, 0xff, 0xb5,
  0x74, 0x00, 0x00, 0xb4, 0xa9, 0x05, 0x80, 0x52, 0xa9, 0xfe, 0x1f, 0x38, 0x20, 0x00, 0x80, 0xd2,
  0xe1, 0x03, 0x15, 0xaa, 0xc2, 0x02, 0x15, 0xcb, 0x42, 0x04, 0x00, 0x91, 0x08, 0x08, 0x80, 0xd2,
  0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4,
};

static const uint8_t ARM64_PIE_BTI_GATED_ENVELOPE_PIN[404] = {
  0x5f, 0x24, 0x03, 0xd5, 0xe9, 0x03, 0x40, 0xf9, 0xea, 0x63, 0x29, 0x8b, 0x4a, 0x41, 0x00, 0x91,
  0x4b, 0x85, 0x40, 0xf8, 0xeb, 0xff, 0xff, 0xb5, 0x0c, 0x00, 0x80, 0xd2, 0x0d, 0x00, 0x80, 0xd2,
  0x4e, 0x3d, 0xc1, 0xa8, 0xce, 0x00, 0x00, 0xb4, 0xdf, 0x41, 0x00, 0xf1, 0xec, 0x01, 0x8c, 0x9a,
  0xdf, 0x69, 0x00, 0xf1, 0xed, 0x01, 0x8d, 0x9a, 0xfa, 0xff, 0xff, 0x17, 0x0e, 0x00, 0x80, 0xd2,
  0x4c, 0x00, 0x08, 0x36, 0xce, 0x01, 0x40, 0xb2, 0x4c, 0x00, 0x18, 0x36, 0xce, 0x01, 0x7f, 0xb2,
  0x4c, 0x00, 0x20, 0x36, 0xce, 0x01, 0x7e, 0xb2, 0x4c, 0x00, 0x28, 0x36, 0xce, 0x01, 0x7d, 0xb2,
  0x4c, 0x00, 0x30, 0x36, 0xce, 0x01, 0x7c, 0xb2, 0x4c, 0x00, 0x38, 0x36, 0xce, 0x01, 0x7b, 0xb2,
  0x4c, 0x00, 0x40, 0x36, 0xce, 0x01, 0x7a, 0xb2, 0x4c, 0x00, 0x50, 0x36, 0xce, 0x01, 0x79, 0xb2,
  0x4c, 0x00, 0xa0, 0x36, 0xce, 0x01, 0x78, 0xb2, 0x4c, 0x00, 0xb0, 0x36, 0xce, 0x01, 0x77, 0xb2,
  0x4d, 0x00, 0x70, 0x36, 0xce, 0x01, 0x76, 0xb2, 0x4d, 0x00, 0x68, 0x36, 0xce, 0x01, 0x75, 0xb2,
  0x4d, 0x00, 0x08, 0x36, 0xce, 0x01, 0x74, 0xb2, 0x09, 0xff, 0xff, 0x90, 0x29, 0x01, 0x3c, 0x91,
  0x2f, 0x41, 0x40, 0xa9, 0xc9, 0x01, 0x0f, 0x8a, 0x3f, 0x01, 0x0f, 0xeb, 0x61, 0x01, 0x00, 0x54,
  0x09, 0x40, 0x82, 0xd2, 0xff, 0x01, 0x09, 0xea, 0x60, 0x01, 0x00, 0x54, 0x31, 0x50, 0xbf, 0x04,
  0x31, 0xfe, 0x44, 0xd3, 0x31, 0x06, 0x00, 0xd1, 0x29, 0x00, 0x80, 0xd2, 0x29, 0x21, 0xd1, 0x9a,
  0x1f, 0x02, 0x09, 0xea, 0x81, 0x00, 0x00, 0x54, 0xc0, 0x0f, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2,
  0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x80, 0xd2, 0x41, 0xf8, 0x0f, 0x10, 0x02, 0x00, 0x82, 0xd2,
  0xe8, 0x07, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xe1, 0x03, 0x00, 0xaa, 0x1f, 0x00, 0x00, 0xf1,
  0x4a, 0x00, 0x00, 0x54, 0x01, 0x00, 0x80, 0xd2, 0x40, 0xf7, 0x0f, 0x10, 0x39, 0x00, 0x00, 0x94,
  0xf3, 0x03, 0x00, 0xaa, 0x14, 0x00, 0x80, 0xd2, 0x7f, 0x02, 0x00, 0xf1, 0x6a, 0x00, 0x00, 0x54,
  0xf3, 0x03, 0x13, 0xcb, 0x34, 0x00, 0x80, 0xd2, 0x55, 0xb6, 0x10, 0x10, 0x49, 0x01, 0x80, 0x52,
  0xa9, 0x02, 0x00, 0x39, 0xf6, 0x03, 0x15, 0xaa, 0x4a, 0x01, 0x80, 0xd2, 0x6b, 0x0a, 0xca, 0x9a,
  0x6c, 0xcd, 0x0a, 0x9b, 0x8c, 0xc1, 0x00, 0x11, 0xac, 0xfe, 0x1f, 0x38, 0xf3, 0x03, 0x0b, 0xaa,
  0x73, 0xff, 0xff, 0xb5, 0x74, 0x00, 0x00, 0xb4, 0xa9, 0x05, 0x80, 0x52, 0xa9, 0xfe, 0x1f, 0x38,
  0x20, 0x00, 0x80, 0xd2, 0xe1, 0x03, 0x15, 0xaa, 0xc2, 0x02, 0x15, 0xcb, 0x42, 0x04, 0x00, 0x91,
  0x08, 0x08, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x80, 0xd2, 0xc8, 0x0b, 0x80, 0xd2,
  0x01, 0x00, 0x00, 0xd4,
};

/* Skip scanning the exact pinned AArch64 gated startup envelope (whose conditional `rdvl`
 * only runs after `AT_HWCAP` confirms SVE), while still scanning all code after it. */
static uint64_t arm64_pinned_gated_envelope_len(const uint8_t *bytes, uint64_t len) {
  if (len >= sizeof(ARM64_PIE_GATED_ENVELOPE_PIN) &&
      memcmp(bytes, ARM64_PIE_GATED_ENVELOPE_PIN, sizeof(ARM64_PIE_GATED_ENVELOPE_PIN)) == 0) {
    return (uint64_t)sizeof(ARM64_PIE_GATED_ENVELOPE_PIN);
  }
  if (len >= sizeof(ARM64_PIE_BTI_GATED_ENVELOPE_PIN) &&
      memcmp(bytes, ARM64_PIE_BTI_GATED_ENVELOPE_PIN, sizeof(ARM64_PIE_BTI_GATED_ENVELOPE_PIN)) == 0) {
    return (uint64_t)sizeof(ARM64_PIE_BTI_GATED_ENVELOPE_PIN);
  }
  return 0;
}

static int print_probe_features(void) {
  uint64_t fmask = probe_arm64_feature_mask();
  printf("{\"ok\":true,\"arch\":\"%s\",\"feature_mask\":%llu,\"levels\":[\"armv8-a\"],\"features\":[",
         GUEST_ARCH_NAME, (unsigned long long)fmask);
  const struct { const char *name; uint64_t bit; } list[] = {
    {"aes", ARM64_FEAT_AES}, {"asimd", ARM64_FEAT_ASIMD}, {"bf16", ARM64_FEAT_BF16},
    {"crc32", ARM64_FEAT_CRC32}, {"dotprod", ARM64_FEAT_DOTPROD}, {"fp16", ARM64_FEAT_FP16},
    {"i8mm", ARM64_FEAT_I8MM}, {"lse", ARM64_FEAT_LSE}, {"pmull", ARM64_FEAT_PMULL},
    {"sha1", ARM64_FEAT_SHA1}, {"sha256", ARM64_FEAT_SHA256}, {"sve", ARM64_FEAT_SVE},
    {"sve2", ARM64_FEAT_SVE2},
  };
  int first = 1;
  for (size_t i = 0; i < sizeof(list) / sizeof(list[0]); i++) {
    if ((fmask & list[i].bit) == 0) continue;
    printf("%s\"%s\"", first ? "" : ",", list[i].name);
    first = 0;
  }
  printf("]}\n");
  return 0;
}
#endif

static int safe_write_all(int fd, const uint8_t *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    off += (size_t)n;
  }
  return 0;
}

/* Open an absolute directory path one component at a time with O_DIRECTORY|O_NOFOLLOW
 * relative to `start_fd` (which must be an open directory fd). When `create_missing` is
 * non-zero, creates missing directories with mkdirat(0700) and immediately opens them
 * with O_DIRECTORY|O_NOFOLLOW so no mutable path string is ever reused across calls. */
static int walk_dir_nofollow(int start_fd, const char *rel_path, int create_missing, int *out_fd) {
  int cur = dup(start_fd);
  if (cur < 0) return -1;
  const char *p = rel_path;
  while (*p == '/') p++;
  while (*p != '\0') {
    const char *slash = strchr(p, '/');
    size_t seg_len = slash != NULL ? (size_t)(slash - p) : strlen(p);
    if (seg_len == 0) {
      if (slash == NULL) break;
      p = slash + 1;
      continue;
    }
    if (seg_len >= 256 ||
        (seg_len == 1 && p[0] == '.') ||
        (seg_len == 2 && p[0] == '.' && p[1] == '.')) {
      close(cur);
      errno = EINVAL;
      return -1;
    }
    char seg[256];
    memcpy(seg, p, seg_len);
    seg[seg_len] = '\0';

    int next = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (next < 0 && errno == ENOENT && create_missing) {
      if (mkdirat(cur, seg, 0700) != 0 && errno != EEXIST) {
        int saved = errno;
        close(cur);
        errno = saved;
        return -1;
      }
      next = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (next < 0) {
      int saved = errno;
      close(cur);
      errno = saved;
      return -1;
    }
    close(cur);
    cur = next;
    if (slash == NULL) break;
    p = slash + 1;
  }
  *out_fd = cur;
  return 0;
}

static int run_safe_mkdir(const char *dir_path, const char *root_path) {
  if (dir_path == NULL || dir_path[0] != '/') {
    return fail(2, "cov-write-failed", "--safe-mkdir requires an absolute directory path");
  }
  int slash_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (slash_fd < 0) {
    return fail(1, "cov-write-failed", "cannot open root directory");
  }
  int dir_fd = -1;
  if (root_path != NULL && root_path[0] != '\0') {
    if (root_path[0] != '/') {
      close(slash_fd);
      return fail(2, "cov-write-failed", "--safe-write-root must be absolute");
    }
    size_t root_len = strlen(root_path);
    while (root_len > 1 && root_path[root_len - 1] == '/') root_len--;
    char norm_root[4096];
    if (root_len >= sizeof(norm_root)) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "root path too long");
    }
    memcpy(norm_root, root_path, root_len);
    norm_root[root_len] = '\0';
    if (strncmp(dir_path, norm_root, root_len) != 0 ||
        (dir_path[root_len] != '\0' && dir_path[root_len] != '/' && !(root_len == 1 && norm_root[0] == '/'))) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "directory escapes --safe-write-root");
    }
    int root_fd = -1;
    if (walk_dir_nofollow(slash_fd, norm_root, 0, &root_fd) != 0) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "cannot open --safe-write-root without following symlinks");
    }
    close(slash_fd);
    if (walk_dir_nofollow(root_fd, dir_path + root_len, 1, &dir_fd) != 0) {
      close(root_fd);
      return fail(1, "cov-write-failed", "refusing symlink or inaccessible directory inside root");
    }
    close(root_fd);
  } else {
    if (walk_dir_nofollow(slash_fd, dir_path, 1, &dir_fd) != 0) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "refusing symlink or inaccessible directory");
    }
    close(slash_fd);
  }
  close(dir_fd);
  printf("{\"ok\":true}\n");
  return 0;
}

/* Descriptor-anchored atomic file writer: walks every parent component via
 * openat(O_DIRECTORY|O_NOFOLLOW), optionally pins a --safe-write-root boundary fd,
 * rejects symlink/directory leaves via fstatat(AT_SYMLINK_NOFOLLOW), stages stdin into
 * openat(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW), and commits via renameat(). */
static int run_safe_write(const char *target_path, const char *root_path) {
  if (target_path == NULL || target_path[0] != '/') {
    return fail(2, "cov-write-failed", "--safe-write requires an absolute target path");
  }
  const char *last_slash = strrchr(target_path, '/');
  if (last_slash == NULL || last_slash[1] == '\0') {
    return fail(2, "cov-write-failed", "--safe-write target must include a filename");
  }
  const char *leaf = last_slash + 1;
  if (strlen(leaf) >= 256 || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
    return fail(2, "cov-write-failed", "invalid target filename");
  }
  size_t parent_len = (size_t)(last_slash - target_path);
  char parent_buf[4096];
  if (parent_len >= sizeof(parent_buf)) {
    return fail(1, "cov-write-failed", "target parent path too long");
  }
  if (parent_len == 0) {
    parent_buf[0] = '/';
    parent_buf[1] = '\0';
  } else {
    memcpy(parent_buf, target_path, parent_len);
    parent_buf[parent_len] = '\0';
  }

  int slash_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (slash_fd < 0) {
    return fail(1, "cov-write-failed", "cannot open root directory");
  }

  int dir_fd = -1;
  if (root_path != NULL && root_path[0] != '\0') {
    if (root_path[0] != '/') {
      close(slash_fd);
      return fail(2, "cov-write-failed", "--safe-write-root must be absolute");
    }
    size_t root_len = strlen(root_path);
    while (root_len > 1 && root_path[root_len - 1] == '/') root_len--;
    char norm_root[4096];
    if (root_len >= sizeof(norm_root)) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "root path too long");
    }
    memcpy(norm_root, root_path, root_len);
    norm_root[root_len] = '\0';

    if (strncmp(parent_buf, norm_root, root_len) != 0 ||
        (parent_buf[root_len] != '\0' && parent_buf[root_len] != '/' && !(root_len == 1 && norm_root[0] == '/'))) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "target path escapes --safe-write-root");
    }

    int root_fd = -1;
    if (walk_dir_nofollow(slash_fd, norm_root, 0, &root_fd) != 0) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "cannot open --safe-write-root without following symlinks");
    }
    close(slash_fd);
    const char *rel_tail = parent_buf + root_len;
    if (walk_dir_nofollow(root_fd, rel_tail, 1, &dir_fd) != 0) {
      close(root_fd);
      return fail(1, "cov-write-failed", "refusing symlink or inaccessible ancestor inside root");
    }
    close(root_fd);
  } else {
    if (walk_dir_nofollow(slash_fd, parent_buf, 1, &dir_fd) != 0) {
      close(slash_fd);
      return fail(1, "cov-write-failed", "refusing symlink or inaccessible ancestor directory");
    }
    close(slash_fd);
  }

  struct stat leaf_st;
  if (fstatat(dir_fd, leaf, &leaf_st, AT_SYMLINK_NOFOLLOW) == 0) {
    if (!S_ISREG(leaf_st.st_mode)) {
      close(dir_fd);
      return fail(1, "cov-write-failed", "refusing symlink or non-regular target file");
    }
  } else if (errno != ENOENT) {
    close(dir_fd);
    return fail(1, "cov-write-failed", "cannot stat target file");
  }

  /* Create exclusive O_NOFOLLOW temp file relative to dir_fd. */
  char tmp_name[128];
  int tmp_fd = -1;
  uint64_t seed = (uint64_t)getpid() ^ now_us();
  for (unsigned attempt = 0; attempt < 32; attempt++) {
    snprintf(tmp_name, sizeof(tmp_name), ".zero-sw-%ld-%llx-%u.tmp",
             (long)getpid(), (unsigned long long)(seed + attempt), attempt);
    tmp_fd = openat(dir_fd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tmp_fd >= 0) break;
    if (errno != EEXIST) {
      close(dir_fd);
      return fail(1, "cov-write-failed", "cannot create temp file via openat");
    }
  }
  if (tmp_fd < 0) {
    close(dir_fd);
    return fail(1, "cov-write-failed", "cannot allocate unique temp file");
  }

  /* Stream stdin into tmp_fd with a 64 MiB cap. */
  const size_t max_bytes = 64u * 1024u * 1024u;
  size_t total = 0;
  uint8_t io_buf[65536];
  for (;;) {
    ssize_t nr = read(0, io_buf, sizeof(io_buf));
    if (nr < 0) {
      if (errno == EINTR) continue;
      close(tmp_fd);
      unlinkat(dir_fd, tmp_name, 0);
      close(dir_fd);
      return fail(1, "cov-write-failed", "failed reading stdin payload");
    }
    if (nr == 0) break;
    if (total + (size_t)nr > max_bytes) {
      close(tmp_fd);
      unlinkat(dir_fd, tmp_name, 0);
      close(dir_fd);
      return fail(1, "cov-write-failed", "payload exceeds 64 MiB limit");
    }
    if (safe_write_all(tmp_fd, io_buf, (size_t)nr) != 0) {
      close(tmp_fd);
      unlinkat(dir_fd, tmp_name, 0);
      close(dir_fd);
      return fail(1, "cov-write-failed", "failed writing temp file");
    }
    total += (size_t)nr;
  }
  if (close(tmp_fd) != 0) {
    unlinkat(dir_fd, tmp_name, 0);
    close(dir_fd);
    return fail(1, "cov-write-failed", "failed closing temp file");
  }

  if (fstatat(dir_fd, leaf, &leaf_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(leaf_st.st_mode)) {
    unlinkat(dir_fd, tmp_name, 0);
    close(dir_fd);
    return fail(1, "cov-write-failed", "refusing symlink or non-regular target file before renameat");
  }

  if (renameat(dir_fd, tmp_name, dir_fd, leaf) != 0) {
    unlinkat(dir_fd, tmp_name, 0);
    close(dir_fd);
    return fail(1, "cov-write-failed", "renameat failed");
  }
  close(dir_fd);
  printf("{\"ok\":true}\n");
  return 0;
}

static int parse_dev_ino_pair(const char *s, uint64_t *out_dev, uint64_t *out_ino) {
  if (s == NULL || s[0] == '\0') return -1;
  char *colon = NULL;
  unsigned long long d = strtoull(s, &colon, 10);
  if (colon == s || *colon != ':' || colon[1] == '\0') return -1;
  char *end = NULL;
  unsigned long long ino = strtoull(colon + 1, &end, 10);
  if (end == colon + 1 || *end != '\0') return -1;
  *out_dev = (uint64_t)d;
  *out_ino = (uint64_t)ino;
  return 0;
}

static int run_safe_flush_cov(
    const char *stage_path,
    const char *dest_path,
    const char *stage_id,
    const char *dest_id,
    const char *dest_root) {
  uint64_t want_stage_dev = 0, want_stage_ino = 0;
  uint64_t want_dest_dev = 0, want_dest_ino = 0;
  if (stage_path == NULL || stage_path[0] != '/' ||
      dest_path == NULL || dest_path[0] != '/' ||
      parse_dev_ino_pair(stage_id, &want_stage_dev, &want_stage_ino) != 0 ||
      parse_dev_ino_pair(dest_id, &want_dest_dev, &want_dest_ino) != 0) {
    return fail(2, "cov-write-failed", "invalid --safe-flush-cov arguments");
  }

  int slash_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (slash_fd < 0) return fail(1, "cov-write-failed", "cannot open root directory");

  int stage_fd = -1;
  if (walk_dir_nofollow(slash_fd, stage_path, 0, &stage_fd) != 0) {
    close(slash_fd);
    return fail(1, "cov-write-failed", "staging directory symlink or missing ancestor");
  }
  struct stat stage_st;
  if (fstat(stage_fd, &stage_st) != 0 || !S_ISDIR(stage_st.st_mode) ||
      stage_st.st_uid != getuid() || (stage_st.st_mode & 0077) != 0 ||
      (uint64_t)stage_st.st_dev != want_stage_dev || (uint64_t)stage_st.st_ino != want_stage_ino) {
    close(stage_fd);
    close(slash_fd);
    return fail(1, "cov-write-failed", "staging directory ownership, mode, or identity changed");
  }

  int dest_fd = -1;
  if (dest_root != NULL && dest_root[0] != '\0') {
    if (dest_root[0] != '/') {
      close(stage_fd);
      close(slash_fd);
      return fail(2, "cov-write-failed", "--safe-write-root must be absolute");
    }
    size_t root_len = strlen(dest_root);
    while (root_len > 1 && dest_root[root_len - 1] == '/') root_len--;
    char norm_root[4096];
    if (root_len >= sizeof(norm_root)) {
      close(stage_fd);
      close(slash_fd);
      return fail(1, "cov-write-failed", "root path too long");
    }
    memcpy(norm_root, dest_root, root_len);
    norm_root[root_len] = '\0';
    if (strncmp(dest_path, norm_root, root_len) != 0 ||
        (dest_path[root_len] != '\0' && dest_path[root_len] != '/' && !(root_len == 1 && norm_root[0] == '/'))) {
      close(stage_fd);
      close(slash_fd);
      return fail(1, "cov-write-failed", "destination directory escapes --safe-write-root");
    }
    int root_fd = -1;
    if (walk_dir_nofollow(slash_fd, norm_root, 0, &root_fd) != 0) {
      close(stage_fd);
      close(slash_fd);
      return fail(1, "cov-write-failed", "cannot open --safe-write-root without following symlinks");
    }
    close(slash_fd);
    if (walk_dir_nofollow(root_fd, dest_path + root_len, 0, &dest_fd) != 0) {
      close(root_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "destination directory symlink or missing ancestor inside root");
    }
    close(root_fd);
  } else {
    if (walk_dir_nofollow(slash_fd, dest_path, 0, &dest_fd) != 0) {
      close(slash_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "destination directory symlink or missing ancestor");
    }
    close(slash_fd);
  }

  struct stat dest_st;
  if (fstat(dest_fd, &dest_st) != 0 || !S_ISDIR(dest_st.st_mode) ||
      (uint64_t)dest_st.st_dev != want_dest_dev || (uint64_t)dest_st.st_ino != want_dest_ino) {
    close(dest_fd);
    close(stage_fd);
    return fail(1, "cov-write-failed", "destination directory identity changed");
  }

  int dir_dup = dup(stage_fd);
  if (dir_dup < 0) {
    close(dest_fd);
    close(stage_fd);
    return fail(1, "cov-write-failed", "cannot dup staging directory fd");
  }
  DIR *dp = fdopendir(dir_dup);
  if (dp == NULL) {
    close(dir_dup);
    close(dest_fd);
    close(stage_fd);
    return fail(1, "cov-write-failed", "fdopendir failed on staging directory");
  }

  const size_t max_bytes = 16u * 1024u * 1024u;
  uint8_t io_buf[65536];
  unsigned copied = 0;
  struct dirent *ent;
  while ((ent = readdir(dp)) != NULL) {
    const char *name = ent->d_name;
    size_t nlen = strlen(name);
    if (nlen <= 12 || strcmp(name + nlen - 12, ".covraw.json") != 0) continue;
    if (nlen >= 256 || strchr(name, '/') != NULL) continue;

    struct stat pre_st;
    if (fstatat(stage_fd, name, &pre_st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(pre_st.st_mode)) {
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "refusing symlink, FIFO, or non-regular staged coverage entry");
    }

    int src_fd = openat(stage_fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (src_fd < 0) {
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "refusing symlink or unreadable staged coverage file");
    }
    struct stat src_st;
    if (fstat(src_fd, &src_st) != 0 || !S_ISREG(src_st.st_mode) ||
        src_st.st_nlink != 1 || (uint64_t)src_st.st_size > max_bytes) {
      close(src_fd);
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "refusing non-regular, hardlinked, or oversized staged coverage file");
    }

    struct stat leaf_st;
    if (fstatat(dest_fd, name, &leaf_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(leaf_st.st_mode)) {
      close(src_fd);
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "refusing symlink or non-regular destination coverage file");
    }

    char tmp_name[128];
    int tmp_fd = -1;
    uint64_t seed = (uint64_t)getpid() ^ now_us() ^ copied;
    for (unsigned attempt = 0; attempt < 32; attempt++) {
      snprintf(tmp_name, sizeof(tmp_name), ".zero-fl-%ld-%llx-%u.tmp",
               (long)getpid(), (unsigned long long)(seed + attempt), attempt);
      tmp_fd = openat(dest_fd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (tmp_fd >= 0) break;
      if (errno != EEXIST) break;
    }
    if (tmp_fd < 0) {
      close(src_fd);
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "cannot create temp destination file via openat");
    }

    size_t total = 0;
    int copy_err = 0;
    for (;;) {
      ssize_t nr = read(src_fd, io_buf, sizeof(io_buf));
      if (nr < 0) {
        if (errno == EINTR) continue;
        copy_err = 1;
        break;
      }
      if (nr == 0) break;
      if (total + (size_t)nr > max_bytes || safe_write_all(tmp_fd, io_buf, (size_t)nr) != 0) {
        copy_err = 1;
        break;
      }
      total += (size_t)nr;
    }
    close(src_fd);
    if (close(tmp_fd) != 0) copy_err = 1;
    if (copy_err != 0) {
      unlinkat(dest_fd, tmp_name, 0);
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "failed copying staged coverage file");
    }

    if (fstatat(dest_fd, name, &leaf_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(leaf_st.st_mode)) {
      unlinkat(dest_fd, tmp_name, 0);
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "refusing symlink target before renameat");
    }
    if (renameat(dest_fd, tmp_name, dest_fd, name) != 0) {
      unlinkat(dest_fd, tmp_name, 0);
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "renameat failed during coverage flush");
    }
    if (unlinkat(stage_fd, name, 0) != 0) {
      closedir(dp);
      close(dest_fd);
      close(stage_fd);
      return fail(1, "cov-write-failed", "unlinkat failed on staged coverage file");
    }
    copied += 1;
  }

  closedir(dp);
  close(dest_fd);
  close(stage_fd);
  printf("{\"ok\":true,\"copied\":%u}\n", copied);
  return 0;
}

/* Create an isolated read-only stdin descriptor (anonymous pipe for <= 4096 B, or a sealed
 * anonymous memfd for larger inputs) so the guest never inherits a host file descriptor or
 * host inode as fd 0 (preventing fchmod/ftruncate/utimensat on host files). */
static int open_isolated_stdin_fd(const uint8_t *input, uint64_t input_len) {
  if (input_len <= 4096) {
    int p[2] = {-1, -1};
    if (pipe2(p, O_CLOEXEC) != 0) return -1;
    uint64_t off = 0;
    while (off < input_len) {
      ssize_t n = write(p[1], input + off, (size_t)(input_len - off));
      if (n <= 0) {
        if (n < 0 && errno == EINTR) continue;
        close(p[0]);
        close(p[1]);
        return -1;
      }
      off += (uint64_t)n;
    }
    close(p[1]);
    return p[0];
  }
#ifdef SYS_memfd_create
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif
  int mfd = (int)syscall(SYS_memfd_create, "zerolang-stdin", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (mfd >= 0) {
    uint64_t off = 0;
    while (off < input_len) {
      size_t chunk = (input_len - off) > (1u << 20) ? (1u << 20) : (size_t)(input_len - off);
      ssize_t n = write(mfd, input + off, chunk);
      if (n <= 0) {
        if (n < 0 && errno == EINTR) continue;
        close(mfd);
        return -1;
      }
      off += (uint64_t)n;
    }
    if (lseek(mfd, 0, SEEK_SET) != 0) {
      close(mfd);
      return -1;
    }
    (void)fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
    return mfd;
  }
#endif
  return -1;
}

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef PTRACE_O_TRACESECCOMP
#define PTRACE_O_TRACESECCOMP 0x00000080
#endif
#ifndef PTRACE_EVENT_SECCOMP
#define PTRACE_EVENT_SECCOMP 7
#endif
#ifndef SECCOMP_RET_TRACE
#define SECCOMP_RET_TRACE 0x7ff00000U
#endif
#include <limits.h>

static int is_allowed_dynamic_interp(const char *interp) {
#if GUEST_ELF_MACHINE == 62
  return strcmp(interp, "/lib64/ld-linux-x86-64.so.2") == 0 ||
         strcmp(interp, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2") == 0 ||
         strcmp(interp, "/lib/ld-musl-x86_64.so.1") == 0;
#elif GUEST_ELF_MACHINE == 183
  return strcmp(interp, "/lib/ld-linux-aarch64.so.1") == 0 ||
         strcmp(interp, "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1") == 0 ||
         strcmp(interp, "/lib/ld-musl-aarch64.so.1") == 0;
#else
  (void)interp;
  return 0;
#endif
}

static int install_dyn_pie_arch_seccomp(void) {
  /* Kernel-enforced architecture lock + SECCOMP_RET_TRACE installed AFTER parent attaches
   * PTRACE_O_TRACESECCOMP and BEFORE execveat: traps any 32-bit compat (int 0x80) or x32 ABI
   * syscall with SECCOMP_RET_TRAP (SIGSYS to ptrace without do_coredump), returns -ENOSYS
   * directly in kernel for clone3 under opt-in runtime-libc-threads (so glibc falls back to
   * register-only clone(2) with zero user-memory TOCTOU), and traps EVERY native syscall entry
   * in the parent via PTRACE_EVENT_SECCOMP regardless of PTRACE_CONT / PTRACE_SYSCALL / PTRACE_SINGLESTEP. */
  struct sock_filter filter[16];
  unsigned short n = 0;
  filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
  filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, GUEST_AUDIT_ARCH, 1, 0);
  filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
#ifdef __x86_64__
  filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1);
  filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
#endif
#ifdef SYS_clone3
  if (g_allow_multithread) {
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_clone3, 0, 1);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
  }
#endif
  filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE);
  struct sock_fprog prog = {
      .len = n,
      .filter = filter,
  };
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static int64_t read_child_ns_pid(pid_t pid) {
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
  FILE *f = fopen(path, "r");
  if (f == NULL) return (int64_t)pid;
  char line[256];
  int64_t ns_pid = (int64_t)pid;
  while (fgets(line, sizeof line, f) != NULL) {
    if (strncmp(line, "NSpid:", 6) == 0) {
      char *p = line + 6;
      int64_t last = -1;
      while (*p != '\0') {
        while (*p == ' ' || *p == '\t') p++;
        if (*p < '0' || *p > '9') break;
        char *end = NULL;
        long long v = strtoll(p, &end, 10);
        if (end == p) break;
        last = (int64_t)v;
        p = end;
      }
      if (last > 0) ns_pid = last;
      break;
    }
  }
  fclose(f);
  return ns_pid;
}

static int read_tracee_cstr(pid_t pid, uint64_t addr, char *out, size_t max_len) {
  if (addr == 0 || max_len < 2) return -1;
  size_t pos = 0;
  while (pos + 1 < max_len) {
    if (pos > UINT64_MAX - addr) return -1;
    uint64_t aligned = (addr + pos) & ~(uint64_t)(sizeof(unsigned long) - 1u);
    size_t skip = (size_t)((addr + pos) - aligned);
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, NULL);
    if (word == -1L && errno != 0) return -1;
    const uint8_t *bytes = (const uint8_t *)&word;
    for (size_t k = skip; k < sizeof(unsigned long) && pos + 1 < max_len; k++) {
      uint8_t c = bytes[k];
      out[pos++] = (char)c;
      if (c == '\0') return 0;
    }
  }
  out[max_len - 1] = '\0';
  return -1;
}

static int is_allowed_canonical_ro_path(const char *path) {
  if (path == NULL || path[0] != '/') return 0;
  if (strstr(path, "/..") != NULL || strstr(path, "../") != NULL) return 0;
  return strncmp(path, "/lib/", 5) == 0 ||
         strncmp(path, "/lib64/", 7) == 0 ||
         strncmp(path, "/usr/lib/", 9) == 0 ||
         strncmp(path, "/usr/lib64/", 11) == 0 ||
         strcmp(path, "/etc/ld.so.cache") == 0 ||
         strcmp(path, "/etc/ld.so.preload") == 0 ||
         strcmp(path, "/dev/null") == 0 ||
         strcmp(path, "/dev/urandom") == 0;
}

static char g_guard_heap_path[PATH_MAX];

static int resolve_sibling_guard_heap(char *out, size_t out_size) {
  char exe_path[PATH_MAX];
  ssize_t n = readlink("/proc/self/exe", exe_path, sizeof exe_path - 1);
  if (n <= 0 || (size_t)n >= sizeof exe_path) return -1;
  exe_path[n] = '\0';
  char *slash = strrchr(exe_path, '/');
  if (slash == NULL) return -1;
  *slash = '\0';
  char cand[PATH_MAX];
  int wn = snprintf(cand, sizeof cand, "%s/libguest-guard-alloc.so", exe_path);
  if (wn <= 0 || (size_t)wn >= sizeof cand) return -1;
  int fd = open(cand, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return -1;
  struct stat st;
  int ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
  close(fd);
  if (!ok) return -1;
  char resolved[PATH_MAX];
  if (realpath(cand, resolved) == NULL) return -1;
  if (strlen(resolved) >= out_size) return -1;
  snprintf(out, out_size, "%s", resolved);
  return 0;
}

static int is_allowed_dyn_pie_ro_path(const char *path) {
  if (path == NULL || path[0] != '/') return 0;
  if (strstr(path, "/..") != NULL || strstr(path, "../") != NULL) return 0;
  if (strcmp(path, "/proc/self/maps") == 0 || strcmp(path, "/proc/self/auxv") == 0) {
    return 1;
  }
  if (g_guard_heap_path[0] != '\0') {
    if (strcmp(path, "/libguest-guard-alloc.so") == 0) return 1;
    if (strcmp(path, g_guard_heap_path) == 0) {
      char resolved_gh[PATH_MAX];
      return realpath(path, resolved_gh) != NULL && strcmp(resolved_gh, g_guard_heap_path) == 0;
    }
  }
  if (!is_allowed_canonical_ro_path(path)) return 0;
  /* Resolve all symlinks via realpath() so a symlink inside /lib* pointing outside the allowlist
   * (e.g. to /etc/passwd) is rejected fail-closed. If the leaf does not exist (ENOENT, e.g. glibc
   * probing /etc/ld.so.preload or hwcap subdirs), resolve the deepest existing ancestor directory. */
  char resolved[PATH_MAX];
  if (realpath(path, resolved) != NULL) {
    return is_allowed_canonical_ro_path(resolved);
  }
  if (errno != ENOENT && errno != ENOTDIR) return 0;
  char parent[PATH_MAX];
  if (strlen(path) >= sizeof parent) return 0;
  snprintf(parent, sizeof parent, "%s", path);
  for (;;) {
    char *slash = strrchr(parent, '/');
    if (slash == NULL || slash == parent) return 0;
    *slash = '\0';
    if (realpath(parent, resolved) != NULL) {
      /* Ancestor directory must itself stay within /lib, /lib64, /usr/lib, /usr/lib64, or /etc (for ld.so.*). */
      if (strcmp(resolved, "/lib") == 0 || strncmp(resolved, "/lib/", 5) == 0 ||
          strcmp(resolved, "/lib64") == 0 || strncmp(resolved, "/lib64/", 7) == 0 ||
          strcmp(resolved, "/usr/lib") == 0 || strncmp(resolved, "/usr/lib/", 9) == 0 ||
          strcmp(resolved, "/usr/lib64") == 0 || strncmp(resolved, "/usr/lib64/", 11) == 0 ||
          (strcmp(resolved, "/etc") == 0 &&
           (strcmp(path, "/etc/ld.so.cache") == 0 || strcmp(path, "/etc/ld.so.preload") == 0))) {
        return 1;
      }
      return 0;
    }
    if (errno != ENOENT && errno != ENOTDIR) return 0;
  }
}

static int validate_dynamic_pie_elf(const uint8_t *p, uint64_t len, const char **error) {
  if (len < 64) {
    *error = "elf-header-short";
    return -1;
  }
  if (p[0] != 0x7f || p[1] != 'E' || p[2] != 'L' || p[3] != 'F' || p[4] != 2 || p[5] != 1 || p[6] != 1) {
    *error = "elf-magic";
    return -1;
  }
  uint16_t type = rd16(p + 16);
  uint16_t machine = rd16(p + 18);
  if (machine != GUEST_ELF_MACHINE) {
    *error = "elf-machine";
    return -1;
  }
  if (type != ET_DYN && type != ET_EXEC) {
    *error = "elf-type";
    return -1;
  }
  uint64_t phoff = rd64(p + 32);
  uint16_t phentsize = rd16(p + 54);
  uint16_t phnum = rd16(p + 56);
  uint64_t ph_bytes = 0, ph_end = 0;
  if (phentsize != 56 || phnum == 0 || phnum > 64 || mul_u64(phnum, phentsize, &ph_bytes) != 0 ||
      add_u64(phoff, ph_bytes, &ph_end) != 0 || ph_end > len) {
    *error = "elf-header-short";
    return -1;
  }
  int have_load = 0, have_interp = 0;
  for (uint16_t i = 0; i < phnum; i++) {
    const uint8_t *ph = p + phoff + (uint64_t)i * 56u;
    uint32_t ptype = rd32(ph);
    uint32_t pflags = rd32(ph + 4);
    uint64_t poff = rd64(ph + 8);
    uint64_t pfilesz = rd64(ph + 32);
    uint64_t pmemsz = rd64(ph + 40);
    if (ptype == 3) {
      /* PT_INTERP must be a NUL-terminated absolute path inside the ELF. */
      uint64_t iend = 0;
      if (pfilesz < 2 || pfilesz > 256 || add_u64(poff, pfilesz, &iend) != 0 || iend > len) {
        *error = "elf-interpreter";
        return -1;
      }
      if (p[poff] != '/' || p[poff + pfilesz - 1] != '\0') {
        *error = "elf-interpreter";
        return -1;
      }
      if (!is_allowed_dynamic_interp((const char *)(p + poff))) {
        *error = "elf-interpreter";
        return -1;
      }
      have_interp = 1;
    } else if (ptype == PT_LOAD && pmemsz > 0) {
      if ((pflags & (PF_W | PF_X)) == (PF_W | PF_X)) {
        *error = "elf-wx-segment";
        return -1;
      }
      uint64_t fend = 0;
      if (pfilesz > pmemsz || add_u64(poff, pfilesz, &fend) != 0 || fend > len) {
        *error = "elf-segment";
        return -1;
      }
      have_load = 1;
    }
  }
  if (!have_load) {
    *error = "elf-segment";
    return -1;
  }
  if (!have_interp) {
    *error = "elf-no-interpreter";
    return -1;
  }
  return 0;
}

#define MAX_DYN_THREADS 16
#define MAX_DYN_TOTAL_CLONES 64

static int is_dyn_thread_clone_flags_allowed(uint64_t flags) {
  if (!g_allow_multithread) return 0;
  const uint64_t required = (uint64_t)(CLONE_VM | CLONE_THREAD | CLONE_SIGHAND);
  if ((flags & required) != required) return 0;
  /* Strict positive allowlist: only standard POSIX/glibc pthread flags (no exit signal,
   * no CLONE_NEW*, no CLONE_VFORK/PTRACE/UNTRACED/PIDFD/INTO_CGROUP/etc.). */
  uint64_t allowed = (uint64_t)(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                                CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
                                CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID |
                                CLONE_CHILD_SETTID);
#ifdef CLONE_DETACHED
  allowed |= (uint64_t)CLONE_DETACHED;
#endif
  if ((flags & ~allowed) != 0) return 0;
  return 1;
}

static int is_dyn_madvise_allowed(uint64_t advice) {
  /* Allow standard allocator hints plus Linux 6.13+ lightweight pthread stack guard pages
   * (MADV_GUARD_INSTALL = 102, MADV_GUARD_REMOVE = 103). */
  switch ((int)advice) {
    case MADV_NORMAL:
    case MADV_RANDOM:
    case MADV_SEQUENTIAL:
    case MADV_WILLNEED:
    case MADV_DONTNEED:
#ifdef MADV_FREE
    case MADV_FREE:
#endif
    case 102: /* MADV_GUARD_INSTALL */
    case 103: /* MADV_GUARD_REMOVE */
      return 1;
    default:
      return 0;
  }
}

static int read_tracee_bytes(pid_t pid, uint64_t addr, void *out, size_t len) {
  if (addr == 0 || len == 0) return -1;
  uint8_t *dst = (uint8_t *)out;
  size_t pos = 0;
  while (pos < len) {
    if (pos > UINT64_MAX - addr) return -1;
    uint64_t aligned = (addr + pos) & ~(uint64_t)(sizeof(unsigned long) - 1u);
    size_t skip = (size_t)((addr + pos) - aligned);
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, NULL);
    if (word == -1L && errno != 0) return -1;
    const uint8_t *bytes = (const uint8_t *)&word;
    for (size_t k = skip; k < sizeof(unsigned long) && pos < len; k++) {
      dst[pos++] = bytes[k];
    }
  }
  return 0;
}

static int dynamic_pie_syscall_allowed(pid_t pid, int64_t child_ns_pid,
                                       const int64_t *ns_tids, int ns_tid_count,
                                       int total_clones,
                                       const guest_regs_t *regs, int nr) {
  /* Unconditionally forbid process creation, network, kernel-escape, and fs-mutation syscalls. */
  if (nr == SYS_execve
#ifdef SYS_execveat
      || nr == SYS_execveat
#endif
#ifdef SYS_fork
      || nr == SYS_fork
#endif
#ifdef SYS_vfork
      || nr == SYS_vfork
#endif
      || nr == SYS_ptrace
#ifdef SYS_io_uring_setup
      || nr == SYS_io_uring_setup
#endif
#ifdef SYS_userfaultfd
      || nr == SYS_userfaultfd
#endif
#ifdef SYS_memfd_create
      || nr == SYS_memfd_create
#endif
#ifdef SYS_process_vm_readv
      || nr == SYS_process_vm_readv || nr == SYS_process_vm_writev
#endif
      || nr == SYS_kill
#ifdef SYS_tkill
      || nr == SYS_tkill
#endif
#ifdef SYS_openat2
      || nr == SYS_openat2
#endif
#ifdef SYS_creat
      || nr == SYS_creat
#endif
#ifdef SYS_unlink
      || nr == SYS_unlink
#endif
      || nr == SYS_unlinkat
#ifdef SYS_rename
      || nr == SYS_rename
#endif
#ifdef SYS_renameat
      || nr == SYS_renameat
#endif
#ifdef SYS_renameat2
      || nr == SYS_renameat2
#endif
#ifdef SYS_mkdir
      || nr == SYS_mkdir
#endif
      || nr == SYS_mkdirat
#ifdef SYS_rmdir
      || nr == SYS_rmdir
#endif
#ifdef SYS_chmod
      || nr == SYS_chmod
#endif
      || nr == SYS_fchmod || nr == SYS_fchmodat
#ifdef SYS_chown
      || nr == SYS_chown
#endif
      || nr == SYS_fchown || nr == SYS_fchownat
#ifdef SYS_symlink
      || nr == SYS_symlink
#endif
      || nr == SYS_symlinkat
#ifdef SYS_link
      || nr == SYS_link
#endif
      || nr == SYS_linkat || nr == SYS_truncate || nr == SYS_ftruncate
#ifdef SYS_socket
      || nr == SYS_socket || nr == SYS_connect || nr == SYS_bind || nr == SYS_listen ||
      nr == SYS_accept || nr == SYS_accept4 || nr == SYS_sendto || nr == SYS_recvfrom
#endif
#ifdef SYS_setsockopt
      || nr == SYS_setsockopt || nr == SYS_getsockopt || nr == SYS_getsockname ||
      nr == SYS_getpeername || nr == SYS_shutdown
#endif
#ifdef SYS_sendmmsg
      || nr == SYS_sendmmsg
#endif
#ifdef SYS_recvmmsg
      || nr == SYS_recvmmsg
#endif
      || nr == SYS_mount || nr == SYS_umount2 || nr == SYS_pivot_root || nr == SYS_chroot
#ifdef SYS_bpf
      || nr == SYS_bpf
#endif
#ifdef SYS_ioctl
      || nr == SYS_ioctl
#endif
#ifdef SYS_prctl
      || nr == SYS_prctl
#endif
#ifdef SYS_getdents64
      || nr == SYS_getdents64
#endif
#ifdef SYS_getdents
      || nr == SYS_getdents
#endif
#ifdef SYS_chdir
      || nr == SYS_chdir
#endif
#ifdef SYS_fchdir
      || nr == SYS_fchdir
#endif
#ifdef SYS_utimensat
      || nr == SYS_utimensat
#endif
#ifdef SYS_utimensat_time64
      || nr == SYS_utimensat_time64
#endif
#ifdef SYS_futimesat
      || nr == SYS_futimesat
#endif
#ifdef SYS_utime
      || nr == SYS_utime
#endif
#ifdef SYS_utimes
      || nr == SYS_utimes
#endif
#ifdef SYS_truncate
      || nr == SYS_truncate
#endif
#ifdef SYS_getxattr
      || nr == SYS_getxattr || nr == SYS_lgetxattr || nr == SYS_listxattr || nr == SYS_llistxattr
      || nr == SYS_setxattr || nr == SYS_lsetxattr || nr == SYS_removexattr || nr == SYS_lremovexattr
#endif
#ifdef SYS_inotify_add_watch
      || nr == SYS_inotify_add_watch
#endif
#ifdef SYS_fanotify_mark
      || nr == SYS_fanotify_mark
#endif
#ifdef SYS_name_to_handle_at
      || nr == SYS_name_to_handle_at || nr == SYS_open_by_handle_at
#endif
      || nr == SYS_kexec_load || nr == SYS_init_module || nr == SYS_reboot) {
    return 0;
  }
  /* Closed per-command fcntl allowlist (denies F_SETOWN*, F_SETSIG, and setting O_ASYNC/FASYNC). */
  if (nr == SYS_fcntl) {
    uint64_t cmd = 0, arg = 0;
#if defined(__x86_64__)
    cmd = regs->rsi;
    arg = regs->rdx;
#elif defined(__aarch64__)
    cmd = regs->regs[1];
    arg = regs->regs[2];
#endif
    int cmd_ok = (cmd == (uint64_t)F_DUPFD || cmd == (uint64_t)F_DUPFD_CLOEXEC ||
                  cmd == (uint64_t)F_GETFD || cmd == (uint64_t)F_SETFD ||
                  cmd == (uint64_t)F_GETFL || cmd == (uint64_t)F_SETFL);
    if (!cmd_ok) return 0;
    if (cmd == (uint64_t)F_SETFL) {
      uint64_t async_mask = (uint64_t)O_ASYNC;
#ifdef FASYNC
      async_mask |= (uint64_t)FASYNC;
#endif
      if ((arg & async_mask) != 0) return 0;
    }
  }
  /* Enforce W^X on mmap, mprotect, and pkey_mprotect (never allow simultaneous PROT_WRITE | PROT_EXEC). */
  if (nr == SYS_mmap || nr == SYS_mprotect
#ifdef SYS_pkey_mprotect
      || nr == SYS_pkey_mprotect
#endif
  ) {
    uint64_t prot = 0;
#if defined(__x86_64__)
    prot = regs->rdx;
#elif defined(__aarch64__)
    prot = regs->regs[2];
#endif
    if ((prot & (uint64_t)(PROT_WRITE | PROT_EXEC)) == (uint64_t)(PROT_WRITE | PROT_EXEC)) {
      return 0;
    }
  }
#ifdef SYS_socketpair
  /* Match static seccomp guard: socketpair strictly AF_UNIX + SOCK_STREAM[|NONBLOCK|CLOEXEC] + proto 0 (64-bit). */
  if (nr == SYS_socketpair) {
    uint64_t domain = 0, stype = 0, proto = 0;
#if defined(__x86_64__)
    domain = regs->rdi;
    stype = regs->rsi;
    proto = regs->rdx;
#elif defined(__aarch64__)
    domain = regs->regs[0];
    stype = regs->regs[1];
    proto = regs->regs[2];
#endif
    if (domain != (uint64_t)AF_UNIX) return 0;
    if ((stype >> 32) != 0) return 0;
    if (((uint32_t)stype & ~(uint32_t)(SOCK_NONBLOCK | SOCK_CLOEXEC)) != (uint32_t)SOCK_STREAM) return 0;
    if (proto != 0) return 0;
  }
#endif
#ifdef SYS_sendmsg
  /* Never allow sendmsg to target a pathname/address (msg_name) or pass ancillary fds (msg_control);
   * forbid under >1 thread to eliminate PTRACE_PEEKDATA TOCTOU. */
  if (nr == SYS_sendmsg) {
    if (ns_tid_count > 1) return 0;
    uint64_t msg_ptr = 0;
#if defined(__x86_64__)
    msg_ptr = regs->rsi;
#elif defined(__aarch64__)
    msg_ptr = regs->regs[1];
#endif
    struct msghdr mh;
    if (read_tracee_bytes(pid, msg_ptr, &mh, sizeof mh) != 0) return 0;
    if (mh.msg_name != NULL || mh.msg_namelen != 0 || mh.msg_control != NULL || mh.msg_controllen != 0) {
      return 0;
    }
  }
#endif
#ifdef SYS_arch_prctl
  if (nr == SYS_arch_prctl) {
    uint64_t code = 0;
#if defined(__x86_64__)
    code = regs->rdi;
#endif
    if (!is_dyn_pie_arch_prctl_allowed(code)) return 0;
  }
#endif
  /* Strict read-only system-library confinement on openat/open/access/stat/lstat/readlink/newfstatat/statx.
   * Once >1 thread exists in the address space, forbid all path-pointer syscalls fail-closed
   * to prevent multi-thread path-buffer TOCTOU between PTRACE_PEEKDATA and kernel getname(). */
  if (nr == SYS_openat
#ifdef SYS_open
      || nr == SYS_open
#endif
  ) {
    if (ns_tid_count > 1) return 0;
    uint64_t path_ptr = 0, flags = 0;
#if defined(__x86_64__)
    if (nr == SYS_openat) {
      path_ptr = regs->rsi;
      flags = regs->rdx;
    } else {
      path_ptr = regs->rdi;
      flags = regs->rsi;
    }
#elif defined(__aarch64__)
    path_ptr = regs->regs[1];
    flags = regs->regs[2];
#endif
    if ((flags & (uint64_t)(O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND)) != (uint64_t)O_RDONLY) {
      return 0;
    }
    char path_buf[PATH_MAX];
    if (read_tracee_cstr(pid, path_ptr, path_buf, sizeof path_buf) != 0) return 2;
    if (!is_allowed_dyn_pie_ro_path(path_buf)) return 2;
  }
  if (nr == SYS_newfstatat
#ifdef SYS_statx
      || nr == SYS_statx
#endif
#ifdef SYS_faccessat
      || nr == SYS_faccessat
#endif
#ifdef SYS_faccessat2
      || nr == SYS_faccessat2
#endif
#ifdef SYS_readlinkat
      || nr == SYS_readlinkat
#endif
  ) {
    if (ns_tid_count > 1) return 0;
    uint64_t path_ptr = 0, at_flags = 0;
#if defined(__x86_64__)
    path_ptr = regs->rsi;
    at_flags = nr == SYS_newfstatat ? regs->r10 : (nr == SYS_statx ? regs->rdx : regs->r10);
#elif defined(__aarch64__)
    path_ptr = regs->regs[1];
    at_flags = nr == SYS_newfstatat ? regs->regs[3] : (nr == SYS_statx ? regs->regs[2] : regs->regs[3]);
#endif
    char path_buf[PATH_MAX];
    if (read_tracee_cstr(pid, path_ptr, path_buf, sizeof path_buf) != 0) return 2;
    if (path_buf[0] == '\0') {
      /* Empty path is only valid with AT_EMPTY_PATH (acts on an already-open fd like fstat). */
      if ((nr != SYS_newfstatat
#ifdef SYS_statx
           && nr != SYS_statx
#endif
           ) || (at_flags & (uint64_t)AT_EMPTY_PATH) == 0) {
        return 2;
      }
    } else if (!is_allowed_dyn_pie_ro_path(path_buf)) {
      return 2;
    }
  }
#if defined(SYS_stat) || defined(SYS_lstat) || defined(SYS_readlink) || defined(SYS_access) || defined(SYS_statfs) || defined(SYS_statfs64)
  if (0
#ifdef SYS_stat
      || nr == SYS_stat
#endif
#ifdef SYS_lstat
      || nr == SYS_lstat
#endif
#ifdef SYS_readlink
      || nr == SYS_readlink
#endif
#ifdef SYS_access
      || nr == SYS_access
#endif
#ifdef SYS_statfs
      || nr == SYS_statfs
#endif
#ifdef SYS_statfs64
      || nr == SYS_statfs64
#endif
  ) {
    if (ns_tid_count > 1) return 0;
    uint64_t path_ptr = 0;
#if defined(__x86_64__)
    path_ptr = regs->rdi;
#elif defined(__aarch64__)
    path_ptr = regs->regs[0];
#endif
    char path_buf[PATH_MAX];
    if (read_tracee_cstr(pid, path_ptr, path_buf, sizeof path_buf) != 0) return 2;
    if (!is_allowed_dyn_pie_ro_path(path_buf)) return 2;
  }
#endif
#ifdef SYS_madvise
  if (nr == SYS_madvise) {
    uint64_t advice = 0;
#if defined(__x86_64__)
    advice = regs->rdx;
#elif defined(__aarch64__)
    advice = regs->regs[2];
#endif
    if (!is_dyn_madvise_allowed(advice)) return 0;
  }
#endif
  /* Opt-in in-process thread creation only (register-only clone(2); clone3 is turned into
   * -ENOSYS in kernel BPF and denied here as defense in depth). */
  if (nr == SYS_clone) {
    if (!g_allow_multithread || ns_tid_count >= MAX_DYN_THREADS || total_clones >= MAX_DYN_TOTAL_CLONES) {
      return 0;
    }
    uint64_t flags = 0;
#if defined(__x86_64__)
    flags = regs->rdi;
#elif defined(__aarch64__)
    flags = regs->regs[0];
#endif
    if (!is_dyn_thread_clone_flags_allowed(flags)) return 0;
  }
#ifdef SYS_clone3
  if (nr == SYS_clone3) {
    return 0;
  }
#endif
  /* Restrict tgkill strictly to the guest's own namespace PID and tracked TIDs (never another process). */
  if (nr == SYS_tgkill) {
    int64_t tgid = 0, tid = 0;
#if defined(__x86_64__)
    tgid = (int64_t)regs->rdi;
    tid = (int64_t)regs->rsi;
#elif defined(__aarch64__)
    tgid = (int64_t)regs->regs[0];
    tid = (int64_t)regs->regs[1];
#endif
    if (tgid != child_ns_pid) return 0;
    int tid_ok = (tid == child_ns_pid);
    for (int ti = 0; ti < ns_tid_count && !tid_ok; ti++) {
      if (ns_tids[ti] == tid) tid_ok = 1;
    }
    if (!tid_ok) return 0;
  }
  /* Restrict prlimit64 strictly to read-only queries (new_limit == NULL) on self (pid 0 or child_ns_pid). */
  if (nr == SYS_prlimit64) {
    int64_t target_pid = 0;
    uint64_t new_limit_ptr = 0;
#if defined(__x86_64__)
    target_pid = (int64_t)regs->rdi;
    new_limit_ptr = regs->rdx;
#elif defined(__aarch64__)
    target_pid = (int64_t)regs->regs[0];
    new_limit_ptr = regs->regs[2];
#endif
    if ((target_pid != 0 && target_pid != child_ns_pid) || new_limit_ptr != 0) return 0;
  }
  for (int i = 0; i < g_declared_count; i++) {
    if (g_declared[i] == nr) return 1;
  }
  if (g_is_runtime_profile >= 1) {
    /* Allow glibc dynamic-linker startup stat/access/readlink checks (path already verified above). */
#ifdef SYS_access
    if (nr == SYS_access) return 1;
#endif
#ifdef SYS_stat
    if (nr == SYS_stat) return 1;
#endif
#ifdef SYS_lstat
    if (nr == SYS_lstat) return 1;
#endif
#ifdef SYS_readlink
    if (nr == SYS_readlink) return 1;
#endif
#ifdef SYS_newfstatat
    if (nr == SYS_newfstatat) return 1;
#endif
  }
  return 0;
}

static int write_all_fd(int fd, const uint8_t *buf, uint64_t len) {
  uint64_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, (size_t)(len - off));
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    off += (uint64_t)n;
  }
  return 0;
}

static int guest_cancel_syscall_entry(pid_t pid, guest_regs_t *regs) {
#if defined(__x86_64__)
  regs->orig_rax = (unsigned long long)-1LL;
  return guest_set_regs(pid, regs);
#elif defined(__aarch64__)
  (void)regs;
  int scno = -1;
  struct iovec iov = { &scno, sizeof scno };
  return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_ARM_SYSTEM_CALL, &iov);
#else
  (void)pid; (void)regs; return -1;
#endif
}

static int guest_set_syscall_ret(pid_t pid, int64_t ret_val) {
  guest_regs_t regs;
  if (guest_get_regs(pid, &regs) != 0) return -1;
#if defined(__x86_64__)
  regs.rax = (unsigned long long)ret_val;
#elif defined(__aarch64__)
  regs.regs[0] = (uint64_t)ret_val;
#endif
  return guest_set_regs(pid, &regs);
}

static void kill_all_dyn_tids(pid_t leader, const pid_t *tids, int count) {
  for (int i = 0; i < count; i++) {
    if (tids[i] > 0) (void)kill(tids[i], SIGKILL);
  }
  (void)kill(leader, SIGKILL);
  (void)kill(-leader, SIGKILL);
}

static int dyn_tid_index(const pid_t *tids, int count, pid_t t) {
  for (int i = 0; i < count; i++) {
    if (tids[i] == t) return i;
  }
  return -1;
}

static int check_dyn_advisory_rss(const pid_t *tids, int tid_count, uint64_t advisory_rss_limit) {
  if (advisory_rss_limit == 0) return 0;
  for (int i = 0; i < tid_count; i++) {
    uint64_t cur_rss = 0;
    if (tids[i] > 0 && read_proc_rss_bytes(tids[i], &cur_rss) == 0 && cur_rss > 0) {
      return cur_rss > advisory_rss_limit;
    }
  }
  return 0;
}

static void run_dynamic_pie_guest(pid_t pid, uint64_t deadline, run_state *st) {
  int status = 0;
  if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
    st->outcome = OUT_SETUP;
    return;
  }
  unsigned long opts = PTRACE_O_EXITKILL | PTRACE_O_TRACESECCOMP | PTRACE_O_TRACESYSGOOD |
                       PTRACE_O_TRACEEXEC | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK;
  if (ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)(uintptr_t)opts) != 0) {
    st->outcome = OUT_SETUP;
    return;
  }
  if (ptrace(PTRACE_CONT, pid, NULL, NULL) != 0) {
    st->outcome = OUT_SETUP;
    return;
  }

  int seen_exec = 0;
  int pending_deny_errno = 0;
  int64_t child_ns_pid = (int64_t)pid;
  pid_t dyn_tids[MAX_DYN_THREADS];
  int64_t dyn_ns_tids[MAX_DYN_THREADS];
  dyn_tids[0] = pid;
  dyn_ns_tids[0] = child_ns_pid;
  int dyn_tid_count = 1;
  int dyn_total_clones = 0;
  uint64_t rss_poll_count = 0;
  for (;;) {
    drain(st->out_fd, &st->out);
    drain(st->err_fd, &st->err);
    if (now_us() >= deadline) {
      st->timed_out = 1;
      st->outcome = OUT_TIMEOUT;
      kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
      return;
    }
    struct rusage ru;
    memset(&ru, 0, sizeof ru);
    pid_t w = wait4(-1, &status, WNOHANG | __WALL, &ru);
    if (w == 0) {
      if (st->advisory_rss_limit > 0 && ((rss_poll_count++ & 3u) == 0)) {
        if (check_dyn_advisory_rss(dyn_tids, dyn_tid_count, st->advisory_rss_limit)) {
          st->rss_exceeded = 1;
          st->outcome = OUT_RSS_LIMIT;
          st->sig = SIGKILL;
          kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
          return;
        }
      }
      struct timespec nap = {.tv_sec = 0, .tv_nsec = 500000L};
      nanosleep(&nap, NULL);
      continue;
    }
    if (w < 0) {
      if (errno == EINTR) continue;
      st->reaped = 1;
      return;
    }
    drain(st->out_fd, &st->out);
    drain(st->err_fd, &st->err);

    if (WIFEXITED(status)) {
      if (w == pid) {
        st->reaped = 1;
        st->status = status;
        if (st->advisory_rss_limit > 0 && ru.ru_maxrss > 0 &&
            (uint64_t)ru.ru_maxrss * 1024ULL > st->advisory_rss_limit) {
          st->rss_exceeded = 1;
          st->outcome = OUT_RSS_LIMIT;
          st->sig = SIGKILL;
          st->exit_code = 128 + SIGKILL;
        } else {
          st->exit_code = WEXITSTATUS(status);
          st->outcome = OUT_EXITED;
        }
        kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
        return;
      }
      int idx = dyn_tid_index(dyn_tids, dyn_tid_count, w);
      if (idx > 0) {
        dyn_tids[idx] = dyn_tids[dyn_tid_count - 1];
        dyn_ns_tids[idx] = dyn_ns_tids[dyn_tid_count - 1];
        dyn_tid_count--;
      }
      continue;
    }
    if (WIFSIGNALED(status)) {
      if (w == pid) {
        st->reaped = 1;
        st->status = status;
        int s = WTERMSIG(status);
        if (st->advisory_rss_limit > 0 && ru.ru_maxrss > 0 &&
            (uint64_t)ru.ru_maxrss * 1024ULL > st->advisory_rss_limit) {
          st->rss_exceeded = 1;
          st->sig = SIGKILL;
          st->outcome = OUT_RSS_LIMIT;
        } else {
          st->sig = s;
          st->outcome = (s == SIGSYS) ? OUT_SECCOMP : (s == SIGXCPU ? OUT_CPU_LIMIT : OUT_FAULT);
        }
        kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
        return;
      }
      int idx = dyn_tid_index(dyn_tids, dyn_tid_count, w);
      if (idx > 0) {
        dyn_tids[idx] = dyn_tids[dyn_tid_count - 1];
        dyn_ns_tids[idx] = dyn_ns_tids[dyn_tid_count - 1];
        dyn_tid_count--;
      }
      continue;
    }
    if (!WIFSTOPPED(status)) continue;

    /* Track newly cloned worker threads if their initial SIGSTOP arrives before PTRACE_EVENT_CLONE. */
    if (w != pid && dyn_tid_index(dyn_tids, dyn_tid_count, w) < 0) {
      if (!g_allow_multithread || dyn_tid_count >= MAX_DYN_THREADS || dyn_total_clones >= MAX_DYN_TOTAL_CLONES) {
        st->outcome = OUT_SECCOMP;
        st->sig = SIGSYS;
        (void)kill(w, SIGKILL);
        kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
        return;
      }
      dyn_tids[dyn_tid_count] = w;
      dyn_ns_tids[dyn_tid_count] = read_child_ns_pid(w);
      dyn_tid_count++;
      dyn_total_clones++;
    }

    int sig = WSTOPSIG(status);
    unsigned int ev = (unsigned int)(status >> 16);
    if (sig == SIGTRAP && ev == PTRACE_EVENT_EXEC && w == pid) {
      seen_exec = 1;
      st->started = 1;
      child_ns_pid = read_child_ns_pid(pid);
      dyn_ns_tids[0] = child_ns_pid;
      ptrace(PTRACE_CONT, w, NULL, NULL);
      continue;
    }
    if (sig == SIGTRAP && (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK)) {
      st->outcome = OUT_SECCOMP;
      st->sig = SIGSYS;
      kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
      return;
    }
    if (sig == SIGTRAP && ev == PTRACE_EVENT_CLONE) {
      unsigned long new_tid_ul = 0;
      if (!g_allow_multithread || ptrace(PTRACE_GETEVENTMSG, w, NULL, &new_tid_ul) != 0 || new_tid_ul == 0) {
        st->outcome = OUT_SECCOMP;
        st->sig = SIGSYS;
        kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
        return;
      }
      pid_t new_tid = (pid_t)new_tid_ul;
      if (dyn_tid_index(dyn_tids, dyn_tid_count, new_tid) < 0) {
        if (dyn_tid_count >= MAX_DYN_THREADS || dyn_total_clones >= MAX_DYN_TOTAL_CLONES) {
          st->outcome = OUT_SECCOMP;
          st->sig = SIGSYS;
          (void)kill(new_tid, SIGKILL);
          kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
          return;
        }
        dyn_tids[dyn_tid_count] = new_tid;
        dyn_ns_tids[dyn_tid_count] = read_child_ns_pid(new_tid);
        dyn_tid_count++;
        dyn_total_clones++;
      }
      ptrace(PTRACE_CONT, w, NULL, NULL);
      continue;
    }
    if (sig == SIGTRAP && ev == PTRACE_EVENT_SECCOMP) {
      if (seen_exec && st->advisory_rss_limit > 0 &&
          check_dyn_advisory_rss(dyn_tids, dyn_tid_count, st->advisory_rss_limit)) {
        st->rss_exceeded = 1;
        st->outcome = OUT_RSS_LIMIT;
        st->sig = SIGKILL;
        kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
        return;
      }
      guest_regs_t regs;
      if (guest_get_regs(w, &regs) != 0) {
        st->outcome = OUT_SECCOMP;
        st->sig = SIGSYS;
        kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
        return;
      }
      int nr = (int)guest_reg_syscall_nr(&regs);
      if (!seen_exec) {
        /* Before exec completes, permit ONLY the single bootstrap execveat() call. */
        if (
#ifdef SYS_execveat
            nr != SYS_execveat
#else
            1
#endif
        ) {
          st->seccomp_nr = (uint64_t)(nr >= 0 ? nr : 0);
          st->sig = SIGSYS;
          st->outcome = OUT_SECCOMP;
          kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
          return;
        }
      } else {
        int decision = dynamic_pie_syscall_allowed(w, child_ns_pid, dyn_ns_tids, dyn_tid_count, dyn_total_clones, &regs, nr);
        if (decision == 2) {
          /* Denied read-only path probe (single-threaded only): neutralize syscall at entry and return -EACCES at exit. */
          if (guest_cancel_syscall_entry(w, &regs) != 0) {
            st->seccomp_nr = (uint64_t)(nr >= 0 ? nr : 0);
            st->sig = SIGSYS;
            st->outcome = OUT_SECCOMP;
            kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
            return;
          }
          pending_deny_errno = -EACCES;
          ptrace(PTRACE_SYSCALL, w, NULL, NULL);
          continue;
        }
        if (decision == 0) {
          st->seccomp_nr = (uint64_t)(nr >= 0 ? nr : 0);
          st->sig = SIGSYS;
          st->outcome = OUT_SECCOMP;
          kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
          return;
        }
      }
      ptrace(PTRACE_CONT, w, NULL, NULL);
      continue;
    }
    if (sig == (SIGTRAP | 0x80) && pending_deny_errno != 0) {
      int err = pending_deny_errno;
      pending_deny_errno = 0;
      if (guest_set_syscall_ret(w, (int64_t)err) != 0) {
        st->sig = SIGSYS;
        st->outcome = OUT_SECCOMP;
        kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
        return;
      }
      ptrace(PTRACE_CONT, w, NULL, NULL);
      continue;
    }
    if (sig == SIGSTOP && (!seen_exec || w != pid)) {
      ptrace(PTRACE_CONT, w, NULL, NULL);
      continue;
    }
    if (sig == SIGTRAP && ev != 0) {
      ptrace(PTRACE_CONT, w, NULL, NULL);
      continue;
    }
    if (sig == SIGXCPU) {
      st->sig = SIGXCPU;
      st->outcome = OUT_CPU_LIMIT;
      kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
      return;
    }
    if (sig == SIGSYS) {
      st->sig = SIGSYS;
      st->outcome = OUT_SECCOMP;
      kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
      return;
    }
    if ((g_is_runtime_profile >= 1 && (sig == SIGALRM || sig == SIGPIPE)) ||
        (g_is_runtime_profile >= 2 && sig == SIGURG)) {
      ptrace(PTRACE_CONT, w, NULL, (void *)(uintptr_t)sig);
      continue;
    }
    /* Fatal signal (SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL, etc.) — record exact fault info. */
    fault_from_stop(w, sig, &st->fault);
    st->have_fault = 1;
    st->offset_known = 0;
    st->sig = sig;
    st->outcome = OUT_FAULT;
    kill_all_dyn_tids(pid, dyn_tids, dyn_tid_count);
    return;
  }
}

int main(int argc, char **argv) {
  const char *code_path = NULL, *stdin_path = NULL, *root_path = NULL;
  const char *elf_path = NULL, *fixture_path = NULL, *output_path = NULL, *syscall_spec = NULL;
  const char *expected_arch = NULL;
  uint32_t canary_head_len = 0, canary_tail_len = 0;
  const char *require_isa_arg = NULL;
  const char *require_features_arg = NULL;
  const char *safe_write_target = NULL, *safe_write_root = NULL, *safe_mkdir_target = NULL;
  const char *safe_flush_stage = NULL, *safe_flush_dest = NULL;
  const char *safe_flush_stage_id = NULL, *safe_flush_dest_id = NULL;
  const char *dump_input_path = NULL;
  const char *expected_code_sha256 = NULL;
  int rw_input = 0;
  guest_net_cfg net_cfg;
  memset(&net_cfg, 0, sizeof net_cfg);
  int ready_fd = -1;
  const char *ready_file_path = NULL;
  uint64_t ready_timeout_ms = 5000;
  uint64_t max_fds = 8;
  int max_fds_explicit = 0;
#if GUEST_SUPPORTS_ENTRY_REGS
  uint32_t entry_regs_mask = 0;
  uint32_t entry_regs_relative = 0;
  uint64_t entry_reg_values[GUEST_ENTRY_REG_COUNT];
  memset(entry_reg_values, 0, sizeof entry_reg_values);
  uint32_t entry_vecs_given = 0;
  uint8_t entry_vec_values[16][16];
  memset(entry_vec_values, 0, sizeof entry_vec_values);
#endif
  const char *extra_argv[MAX_ARGV];
  int extra_argc = 0;
  uint64_t timeout_ms = 2000, cpu_ms = 1000, rss_bytes = 16 * 1024 * 1024;
  uint64_t max_virtual_bytes = 0;
  int max_virtual_bytes_given = 0;
  int allow_advisory_rss = 0;
  const char *cgroup_root = NULL;
  uint64_t stdout_cap = 65536, stderr_cap = 65536, max_steps = 4096;
  uint64_t max_cov_steps = COV_DEFAULT_MAX_STEPS;
  uint64_t max_code = MAX_CODE, max_input = MAX_INPUT, stack_bytes = STACK_SIZE;
  int max_code_given = 0, max_input_given = 0;
  int trace = 0, coverage = 0, require_namespaces = 1, unverified = 0, probe_features = 0, scan_isa_only = 0;
  int elf_mode_static_pie = 0, elf_mode_dynamic_pie = 0, elf_mode_given = 0;
  int guard_heap = 0;
  int foreign_abi = FOREIGN_ABI_NONE, foreign_sig = FOREIGN_SIG_NONE;
  uint64_t caller_stack_bytes = 0, u64_arg = 0, code_va = 0;
  int code_va_given = 0;
  const char *code_prefix_path = NULL;
  uint8_t *code_prefix_buf = NULL;
  uint64_t code_prefix_len = 0;
  int foreign_ro_count = 0;
  uint64_t foreign_ro_vas[MAX_FOREIGN_RODATA];
  const char *foreign_ro_paths[MAX_FOREIGN_RODATA];
  uint8_t *foreign_ro_bufs[MAX_FOREIGN_RODATA];
  uint64_t foreign_ro_lens[MAX_FOREIGN_RODATA];
  memset(foreign_ro_bufs, 0, sizeof foreign_ro_bufs);
  memset(foreign_ro_lens, 0, sizeof foreign_ro_lens);

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : "";
    if (strcmp(a, "--probe-features") == 0) {
      probe_features = 1;
      continue;
    }
    if (strcmp(a, "--scan-isa-only") == 0) {
      scan_isa_only = 1;
      continue;
    }
    if (strcmp(a, "--unverified") == 0) {
      unverified = 1;
      continue;
    }
    if (strcmp(a, "--trace") == 0) {
      trace = 1;
      continue;
    }
    if (strcmp(a, "--coverage") == 0) {
      coverage = 1;
      continue;
    }
    if (strcmp(a, "--guard-heap") == 0) {
      guard_heap = 1;
      continue;
    }
    if (strcmp(a, "--rw-input") == 0) {
      rw_input = 1;
      continue;
    }
    if (strcmp(a, "--pipe-in-none") == 0) {
      g_pipe_in_none = 1;
      continue;
    }
    if (strcmp(a, "--pipe-out") == 0) {
      g_pipe_out_wanted = 1;
      continue;
    }
    if (strcmp(a, "--read-vecs") == 0) {
#if GUEST_SUPPORTS_ENTRY_REGS
      g_read_vecs = 1;
      continue;
#else
      return fail(2, "vecs-unsupported", GUEST_ARCH_NAME);
#endif
    }
    if (strcmp(a, "--require-namespaces") == 0) {
      require_namespaces = 1;
      continue;
    }
    if (strcmp(a, "--allow-no-namespaces") == 0) {
      require_namespaces = 0;
      continue;
    }
    if (strcmp(a, "--allow-advisory-rss") == 0) {
      allow_advisory_rss = 1;
      continue;
    }
    if (*v == 0 && strcmp(a, "--argv") != 0) return fail(2, "usage", a);
    if (strcmp(a, "--elf") == 0) elf_path = v;
    else if (strcmp(a, "--expected-code-sha256") == 0) {
      if (expected_code_sha256 != NULL || !guest_is_valid_sha256_hex(v)) {
        return fail(2, "usage", "--expected-code-sha256 must be a single 64-char lowercase hex SHA-256");
      }
      expected_code_sha256 = v;
    }
    else if (strcmp(a, "--elf-mode") == 0) {
      elf_mode_given = 1;
      if (strcmp(v, "strict") == 0) { elf_mode_static_pie = 0; elf_mode_dynamic_pie = 0; }
      else if (strcmp(v, "static-pie") == 0) { elf_mode_static_pie = 1; elf_mode_dynamic_pie = 0; }
      else if (strcmp(v, "dynamic-pie") == 0) { elf_mode_static_pie = 0; elf_mode_dynamic_pie = 1; }
      else return fail(2, "usage", v);
    }
    else if (strcmp(a, "--safe-write") == 0) safe_write_target = v;
    else if (strcmp(a, "--safe-mkdir") == 0) safe_mkdir_target = v;
    else if (strcmp(a, "--safe-flush-cov") == 0) safe_flush_stage = v;
    else if (strcmp(a, "--safe-flush-dest") == 0) safe_flush_dest = v;
    else if (strcmp(a, "--safe-flush-stage-id") == 0) safe_flush_stage_id = v;
    else if (strcmp(a, "--safe-flush-dest-id") == 0) safe_flush_dest_id = v;
    else if (strcmp(a, "--safe-write-root") == 0) safe_write_root = v;
    else if (strcmp(a, "--require-isa") == 0) require_isa_arg = v;
    else if (strcmp(a, "--require-features") == 0) require_features_arg = v;
    else if (strcmp(a, "--fixture-dir") == 0) fixture_path = v;
    else if (strcmp(a, "--output-dir") == 0) output_path = v;
    else if (strcmp(a, "--net") == 0) {
      if (guest_net_parse_arg(v, &net_cfg) != 0) return fail(2, "usage", v);
    }
    else if (strcmp(a, "--ready-fd") == 0) {
      uint64_t rfd = 0;
      if (parse_u64(v, &rfd) != 0 || rfd < 3 || rfd > 1023) return fail(2, "usage", v);
      ready_fd = (int)rfd;
    }
    else if (strcmp(a, "--ready-file") == 0) {
      ready_file_path = v;
    }
    else if (strcmp(a, "--ready-timeout-ms") == 0) {
      if (parse_u64(v, &ready_timeout_ms) != 0 || ready_timeout_ms < 50 || ready_timeout_ms > 120000)
        return fail(2, "bad-limit", a);
    }
    else if (strcmp(a, "--max-fds") == 0) {
      if (parse_u64(v, &max_fds) != 0 || max_fds < 8 || max_fds > 1024) return fail(2, "bad-limit", a);
      max_fds_explicit = 1;
    }
    else if (strcmp(a, "--allow-syscalls") == 0) syscall_spec = v;
    else if (strcmp(a, "--argv") == 0) {
      if (extra_argc >= MAX_ARGV - 1) return fail(2, "too-many-arguments", "--argv");
      extra_argv[extra_argc++] = v;
    }
    else if (strcmp(a, "--max-code") == 0) { max_code = strtoull(v, NULL, 10); max_code_given = 1; }
    else if (strcmp(a, "--max-input") == 0) { max_input = strtoull(v, NULL, 10); max_input_given = 1; }
    else if (strcmp(a, "--stack-bytes") == 0) stack_bytes = strtoull(v, NULL, 10);
    else if (strcmp(a, "--code") == 0) code_path = v;
    else if (strcmp(a, "--arch") == 0) expected_arch = v;
    else if (strcmp(a, "--stdin") == 0) stdin_path = v;
    else if (strcmp(a, "--pipe-in") == 0) g_pipe_in_hex = v;
    else if (strcmp(a, "--pipe-out-cap") == 0) g_pipe_out_cap = strtoull(v, NULL, 10);
    else if (strcmp(a, "--dump-input") == 0) dump_input_path = v;
    else if (strcmp(a, "--canary-head-hex") == 0) {
      if (parse_canary_hex(v, g_canary_head, &canary_head_len) != 0) return fail(2, "usage", "--canary-head-hex");
    }
    else if (strcmp(a, "--canary-tail-hex") == 0) {
      if (parse_canary_hex(v, g_canary_tail, &canary_tail_len) != 0) return fail(2, "usage", "--canary-tail-hex");
    }
    else if (strcmp(a, "--calls") == 0) {
      char *end = NULL;
      unsigned long parsed = strtoul(v, &end, 10);
      if (end == NULL || *end != '\0' || parsed == 0 || parsed > MAX_CALLS) return fail(2, "calls", v);
      g_calls = (int)parsed;
    }
    else if (strcmp(a, "--input-addr") == 0) {
      char *end = NULL;
      unsigned long long parsed = strtoull(v, &end, 0);
      if (end == NULL || *end != '\0' || parsed == 0 || (parsed & (PAGE - 1)) != 0) {
        return fail(2, "input-addr", v);
      }
      g_input_addr = (uint64_t)parsed;
    }

    else if (strcmp(a, "--vecs") == 0) {
#if GUEST_SUPPORTS_ENTRY_REGS
      const char *vec_code = "usage";
      if (parse_entry_vecs(v, entry_vec_values, &entry_vecs_given, &vec_code) != 0) return fail(2, vec_code, v);
#else
      return fail(2, "vecs-unsupported", GUEST_ARCH_NAME);
#endif
    }
    else if (strcmp(a, "--regs") == 0) {
#if GUEST_SUPPORTS_ENTRY_REGS
      const char *reg_code = "usage";
      /* One row per --regs: the calls of a re-entrant run each name their own registers, and
       * the same register named again in a later call is a different call, not a duplicate. */
      uint32_t row_mask = 0, row_relative = 0;
      uint64_t row_values[GUEST_ENTRY_REG_COUNT] = {0};
      /* A call of a routine that takes no parameters still needs a row, and `-` names an empty
       * one: the defaults a first call gets, and nothing named. */
      if (strcmp(v, "-") != 0) {
        if (parse_entry_regs(v, &row_mask, &row_relative, row_values, &reg_code) != 0) return fail(2, reg_code, v);
      }
#if GUEST_SUPPORTS_ENTRY_REGS
      if (g_call_rows < MAX_CALLS) {
        for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) g_call_regs[g_call_rows][i] = row_values[i];
        g_call_mask[g_call_rows] = row_mask;
        g_call_relative[g_call_rows] = row_relative;
        g_call_rows += 1;
      }
      /* The first row is the first call's registers, which is also what a single-call run uses.
       * Later rows belong to later calls and must not overwrite it. */
      if (g_call_rows == 1) {
        entry_regs_mask |= row_mask;
        entry_regs_relative |= row_relative;
        for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) {
          if ((row_mask & (1u << (unsigned)i)) != 0) entry_reg_values[i] = row_values[i];
        }
      }
#endif
#else
      return fail(2, "regs-unsupported", GUEST_ARCH_NAME);
#endif
    }
    else if (strcmp(a, "--root") == 0) root_path = v;
    else if (strcmp(a, "--timeout-ms") == 0) timeout_ms = strtoull(v, NULL, 10);
    else if (strcmp(a, "--cpu-ms") == 0) cpu_ms = strtoull(v, NULL, 10);
    else if (strcmp(a, "--rss-bytes") == 0) rss_bytes = strtoull(v, NULL, 10);
    else if (strcmp(a, "--stdout-cap") == 0) stdout_cap = strtoull(v, NULL, 10);
    else if (strcmp(a, "--stderr-cap") == 0) stderr_cap = strtoull(v, NULL, 10);
    else if (strcmp(a, "--max-steps") == 0) max_steps = strtoull(v, NULL, 10);
    else if (strcmp(a, "--max-coverage-steps") == 0) {
      if (parse_u64(v, &max_cov_steps) != 0 || max_cov_steps < 1) return fail(2, "usage", v);
      if (max_cov_steps > COV_CEILING_MAX_STEPS) max_cov_steps = COV_CEILING_MAX_STEPS;
    }
    else if (strcmp(a, "--break-offset") == 0) {
      if (g_hw.count >= 4) return fail(2, "too-many-debug-slots", a);
      uint64_t off = 0;
      if (parse_u64(v, &off) != 0) return fail(2, "usage", v);
      hw_slot *slot = &g_hw.slot[g_hw.count++];
      memset(slot, 0, sizeof *slot);
      slot->addr = off;
      slot->image_off = off;
      slot->kind = 1;
      slot->len = 1;
      slot->relative = 1;
    } else if (strcmp(a, "--watch-addr") == 0) {
      if (g_hw.count >= 4) return fail(2, "too-many-debug-slots", a);
      hw_slot *slot = &g_hw.slot[g_hw.count];
      memset(slot, 0, sizeof *slot);
      if (parse_watch(v, slot) != 0) return fail(2, "usage", v);
      /* The processor compares an aligned window, so an address a window would straddle is
       * refused rather than moved. */
      if (slot->addr % (uint64_t)slot->len != 0) return fail(2, "watch-address-unaligned", v);
      g_hw.count++;
    } else if (strcmp(a, "--peek") == 0) {
      if (g_peek_count >= MAX_PEEKS) return fail(2, "usage", "too many --peek specs");
      int rc = parse_peek_spec(v, &g_peeks[g_peek_count]);
      if (rc == -2) return fail(2, "peek-too-large", v);
      if (rc != 0) return fail(2, "usage", v);
      g_peek_count++;
    } else if (strcmp(a, "--stack-words") == 0) {
      uint64_t w = 0;
      if (parse_u64(v, &w) != 0 || w > MAX_STACK_WORDS) return fail(2, "usage", v);
      g_stack_words_req = (size_t)w;
    } else if (strcmp(a, "--foreign-abi") == 0) {
      if (strcmp(v, "sysv") == 0) {
        if (GUEST_ELF_MACHINE != 62) return fail(2, "unsupported-foreign-abi", v);
        foreign_abi = FOREIGN_ABI_SYSV;
      } else if (strcmp(v, "aapcs64") == 0) {
        if (GUEST_ELF_MACHINE != 183) return fail(2, "unsupported-foreign-abi", v);
        foreign_abi = FOREIGN_ABI_AAPCS64;
      } else if (strcmp(v, "go-internal") == 0) {
        foreign_abi = FOREIGN_ABI_GO_INTERNAL;
      } else if (strcmp(v, "go-abi0") == 0) {
        foreign_abi = FOREIGN_ABI_GO_ABI0;
      } else {
        return fail(2, "unsupported-foreign-abi", v);
      }
    } else if (strcmp(a, "--foreign-sig") == 0) {
      if (strcmp(v, "buf-len-to-u64") == 0) foreign_sig = FOREIGN_SIG_BUF_LEN_TO_U64;
      else if (strcmp(v, "bytes-slice-to-u64") == 0) foreign_sig = FOREIGN_SIG_BYTES_SLICE_TO_U64;
      else if (strcmp(v, "string-to-u64") == 0) foreign_sig = FOREIGN_SIG_STRING_TO_U64;
      else if (strcmp(v, "u64-to-u64") == 0) foreign_sig = FOREIGN_SIG_U64_TO_U64;
      else return fail(2, "unsupported-foreign-signature", v);
    } else if (strcmp(a, "--caller-stack-bytes") == 0) {
      if (parse_u64(v, &caller_stack_bytes) != 0 || caller_stack_bytes > MAX_FOREIGN_CALLER_STACK ||
          (caller_stack_bytes % 8) != 0)
        return fail(2, "invalid-caller-stack-bytes", v);
    } else if (strcmp(a, "--u64-arg") == 0) {
      if (parse_u64(v, &u64_arg) != 0) return fail(2, "usage", v);
    } else if (strcmp(a, "--code-va") == 0) {
      if (parse_u64(v, &code_va) != 0) return fail(2, "usage", v);
      code_va_given = 1;
    } else if (strcmp(a, "--code-prefix") == 0) {
      code_prefix_path = v;
    } else if (strcmp(a, "--max-virtual-bytes") == 0) {
      if (parse_u64(v, &max_virtual_bytes) != 0) return fail(2, "bad-limit", a);
      max_virtual_bytes_given = 1;
    } else if (strcmp(a, "--cgroup-root") == 0) {
      cgroup_root = v;
    } else if (strcmp(a, "--rodata") == 0) {
      if (foreign_ro_count >= MAX_FOREIGN_RODATA) return fail(2, "elf-rodata-limit", a);
      const char *colon = strchr(v, ':');
      if (colon == NULL || colon == v || colon[1] == '\0') return fail(2, "usage", v);
      char va_buf[64];
      size_t va_len = (size_t)(colon - v);
      if (va_len >= sizeof va_buf) return fail(2, "usage", v);
      memcpy(va_buf, v, va_len);
      va_buf[va_len] = '\0';
      uint64_t rva = 0;
      if (parse_u64(va_buf, &rva) != 0) return fail(2, "usage", v);
      foreign_ro_vas[foreign_ro_count] = rva;
      foreign_ro_paths[foreign_ro_count] = colon + 1;
      foreign_ro_count++;
    } else return fail(2, "usage", a);

    i++;
  }
  if (probe_features) {
    return print_probe_features();
  }
  if (safe_flush_stage != NULL) {
    return run_safe_flush_cov(
      safe_flush_stage, safe_flush_dest, safe_flush_stage_id, safe_flush_dest_id, safe_write_root);
  }
  if (safe_mkdir_target != NULL) {
    return run_safe_mkdir(safe_mkdir_target, safe_write_root);
  }
  if (safe_write_target != NULL) {
    return run_safe_write(safe_write_target, safe_write_root);
  }
  if (elf_path == NULL && elf_mode_given) return fail(2, "usage", "--elf-mode requires --elf");
  if (canary_head_len > 0 || canary_tail_len > 0) {
    if (elf_path == NULL) return fail(2, "usage", "--canary-head-hex/--canary-tail-hex require --elf");
    if (canary_head_len != canary_tail_len) return fail(2, "usage", "--canary-head-hex and --canary-tail-hex must have equal length");
    g_canary_len = canary_head_len;
  }
  if (elf_path != NULL && dump_input_path != NULL) return fail(2, "leaf-only", "--dump-input");
  if (elf_path != NULL && rw_input) return fail(2, "leaf-only", "--rw-input");
  if (elf_path != NULL &&
      (foreign_abi != FOREIGN_ABI_NONE || foreign_sig != FOREIGN_SIG_NONE || caller_stack_bytes != 0 ||
       code_va_given != 0 || code_prefix_path != NULL || foreign_ro_count > 0)) {
    return fail(2, "leaf-only", "--foreign-abi/--rodata");
  }
  if (code_prefix_path != NULL) {
    if (code_va_given == 0) return fail(2, "usage", "--code-prefix requires --code-va");
    int pfx_too_large = 0;
    code_prefix_buf = read_file(code_prefix_path, PAGE, &code_prefix_len, &pfx_too_large);
    if (code_prefix_buf == NULL) return fail(2, "code-prefix-unreadable", code_prefix_path);
    if (pfx_too_large || code_prefix_len == 0 || code_prefix_len > (code_va & (PAGE - 1)))
      return fail(2, "elf-layout", "--code-prefix exceeds pre-entry page offset");
  }
  if (foreign_sig != FOREIGN_SIG_NONE && foreign_abi == FOREIGN_ABI_NONE) {
    foreign_abi = GUEST_ELF_MACHINE == 183 ? FOREIGN_ABI_AAPCS64 : FOREIGN_ABI_SYSV;
  }
  if (foreign_abi != FOREIGN_ABI_NONE && foreign_sig == FOREIGN_SIG_NONE) {
    foreign_sig = FOREIGN_SIG_BUF_LEN_TO_U64;
  }
  if (foreign_abi == FOREIGN_ABI_GO_ABI0) {
    uint64_t min_abi0 = foreign_sig == FOREIGN_SIG_U64_TO_U64
                            ? 16
                            : (foreign_sig == FOREIGN_SIG_BYTES_SLICE_TO_U64 ? 32 : 24);
    if (caller_stack_bytes < min_abi0) return fail(2, "caller-stack-oob", "--caller-stack-bytes too small for go-abi0");
  }
  uint64_t total_ro_bytes = 0;
  for (int r = 0; r < foreign_ro_count; r++) {
    int ro_too_large = 0;
    uint64_t rlen = 0;
    uint8_t *rbuf = read_file(foreign_ro_paths[r], MAX_FOREIGN_RODATA_TOTAL, &rlen, &ro_too_large);
    if (rbuf == NULL) return fail(2, "rodata-unreadable", foreign_ro_paths[r]);
    if (ro_too_large || rlen == 0 || add_u64(total_ro_bytes, rlen, &total_ro_bytes) != 0 ||
        total_ro_bytes > MAX_FOREIGN_RODATA_TOTAL)
      return fail(2, "elf-rodata-limit", foreign_ro_paths[r]);
    foreign_ro_bufs[r] = rbuf;
    foreign_ro_lens[r] = rlen;
  }
  /* A target without the entry-register helpers cannot re-enter a leaf, so it refuses the flag
   * outright. This check must sit outside the positive guard, or it would be compiled away on
   * exactly the architecture it exists for. */
#if !GUEST_SUPPORTS_ENTRY_REGS
  if (g_calls > 1) return fail(2, "calls-unsupported", GUEST_ARCH_NAME);
#endif
#if GUEST_SUPPORTS_ENTRY_REGS
  if (elf_path != NULL && entry_regs_mask != 0) return fail(2, "leaf-only", "--regs");
  if (foreign_abi != FOREIGN_ABI_NONE && entry_regs_mask != 0) return fail(2, "usage", "--foreign-abi cannot be combined with --regs");
  if (g_calls > 1 && elf_path != NULL) return fail(2, "leaf-only", "--calls");
  if (g_calls > 1 && g_call_rows < g_calls) return fail(2, "calls", "each call needs its own --regs");
  if (elf_path != NULL && (entry_vecs_given != 0 || g_read_vecs)) return fail(2, "leaf-only", "--vecs");
#endif
  g_dump_input_path = dump_input_path;
  g_rw_input = rw_input;
  if (elf_path != NULL && g_input_addr != 0) return fail(2, "leaf-only", "--input-addr");
  int flag_isa_level = ISA_LEVEL_V1;
  if (require_isa_arg != NULL && parse_isa_level(require_isa_arg, &flag_isa_level) != 0) {
    return fail(2, "usage", require_isa_arg);
  }
  uint64_t flag_feat_mask = 0;
  if (require_features_arg != NULL && parse_required_features(require_features_arg, &flag_feat_mask) != 0) {
    return fail(2, "usage", require_features_arg);
  }
  if (elf_path != NULL && code_path != NULL) return fail(2, "usage", "pass either --elf or --code, not both");
  if (elf_path == NULL && code_path == NULL) return fail(2, "usage", "--code FILE or --elf FILE is required");
  if (expected_arch != NULL && strcmp(expected_arch, GUEST_ARCH_NAME) != 0) {
    char detail[160];
    snprintf(detail, sizeof detail, "target arch %s does not match host helper arch %s",
             expected_arch, GUEST_ARCH_NAME);
    return fail(2, "arch-mismatch", detail);
  }
  /* A leaf case may read a fixture directory: the child mounts it read-only at /fixture inside
   * the empty root, and Landlock is the second boundary where the root cannot be entered. A
   * leaf has no argv, and its output goes through the reply rather than a staged directory. */
  if (elf_path == NULL && (output_path != NULL || extra_argc > 0))
    return fail(2, "usage", "--argv and --output-dir need --elf");
  /* A trace is one entry per instruction, and a whole program has far more of them than a
   * trace of a leaf is meant to hold. */
  if (elf_path != NULL && trace) return fail(2, "usage", "--trace needs --code");
  if (trace && coverage) return fail(2, "usage", "pass either --trace or --coverage, not both");
#if !defined(__x86_64__) && !defined(__aarch64__)
  if (coverage) return fail(2, "cov-backend-unavailable", "--coverage is supported on linux-x86_64 and linux-aarch64 only");
#endif
  if (max_code > MAX_ELF_BYTES) max_code = MAX_ELF_BYTES;
  if (max_input > MAX_ELF_BYTES) max_input = MAX_ELF_BYTES;
  if (stack_bytes < 16 * 1024) stack_bytes = 16 * 1024;
  if (stack_bytes > 64 * 1024 * 1024) stack_bytes = 64 * 1024 * 1024;
  if (round_up_page(stack_bytes, &stack_bytes) != 0) return fail(2, "usage", "--stack-bytes");
  char bad_syscall[128] = {0};
  if (elf_mode_dynamic_pie && syscall_spec == NULL) {
    syscall_spec = "runtime-libc";
  }
  if (syscall_spec != NULL && elf_path == NULL) {
    if (check_leaf_case_syscalls(syscall_spec, bad_syscall, sizeof bad_syscall) != 0)
      return fail(2, "leaf-syscall", bad_syscall);
  }
  if (syscall_spec != NULL && elf_path == NULL) {
    if (declare_leaf_case_syscalls(syscall_spec, bad_syscall, sizeof bad_syscall) != 0)
      return fail(2, "unknown-syscall", bad_syscall);
  } else if (declare_syscalls(elf_path != NULL ? syscall_spec : "leaf", bad_syscall, sizeof bad_syscall) != 0) {
    return fail(2, "unknown-syscall", bad_syscall);
  }
  g_coverage_mode = coverage ? 1 : 0;
  if (coverage && declared_has_cov_remap_syscall()) {
    int is_named_profile = (g_is_runtime_profile > 0) ||
                           (elf_path != NULL && (syscall_spec == NULL || strcmp(syscall_spec, "elf-static") == 0));
    if (is_named_profile) {
      /* Named profiles (elf-static and runtime-*) omit madvise/mremap/munmap under --coverage so
       * seccomp blocks them while preserving default and runtime whole-ELF coverage behavior. */
      strip_cov_remap_syscalls();
    } else {
      return fail(1, "cov-code-remap-disallowed",
                  "madvise, mremap, and munmap are refused during --coverage collection because they can discard or remap executable text pages");
    }
  }
  if (declared_has_net_syscall() && net_cfg.mode == GUEST_NET_NONE) {
    return fail(2, "net-grant-required", "networking syscalls require --net loopback or --net loopback-port=<g>[:<h>]");
  }
  if (declared_has_fs_mutation_syscall() && output_path == NULL && !g_is_runtime_profile) {
    return fail(2, "output-dir-required", "filesystem mutation syscalls require --output-dir");
  }
  if (net_cfg.mode != GUEST_NET_NONE) {
    if (!max_fds_explicit) {
      max_fds = GUEST_NET_DEFAULT_FDS;
    } else if (max_fds > GUEST_NET_MAX_FDS) {
      return fail(2, "bad-limit", "--max-fds must be <= 32 when --net is active");
    }
  }
  if (net_cfg.mode != GUEST_NET_NONE && !require_namespaces) {
    return fail(2, "net-requires-namespaces", "--net requires unprivileged namespaces (refused with --allow-no-namespaces)");
  }
  if (ready_file_path != NULL && ready_fd < 0) {
    ready_fd = open(ready_file_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (ready_fd < 0) return fail(2, "setup", "cannot open --ready-file");
  }
  if (elf_path == NULL) {
    /* A leaf keeps the ceilings it has always had, except in case mode: a catalog case
     * image holds every named buffer, so two 4 KiB spans already exceed the leaf's 4 KiB
     * input. Case mode (`--regs`) may raise the input ceiling up to the whole-program one,
     * and the reply reports the value it used. */
#if GUEST_SUPPORTS_ENTRY_REGS
    int case_mode = 0;
    for (int i = 1; i < argc; i++) {
      if (strcmp(argv[i], "--regs") == 0) case_mode = 1;
    }
    if (!(case_mode && max_input_given)) max_input = MAX_INPUT;
#else
    max_input = MAX_INPUT;
#endif
    max_code = MAX_CODE;
  } else {
    /* A whole program is larger than a leaf, so an unset ceiling is the whole-program
     * default and not the leaf's 64 KiB. */
    if (!max_code_given) max_code = MAX_ELF_BYTES;
    if (!max_input_given) max_input = 1024 * 1024;
  }
  /* The helper enforces its own ceiling as well, so a caller that skips the evaluator
   * cannot turn the watchdog off. The reply reports the values it actually used. */
  if (max_steps > MAX_STEPS) max_steps = MAX_STEPS;
  if (timeout_ms < 1) timeout_ms = 1;
  if (timeout_ms > MAX_TIMEOUT_MS) timeout_ms = MAX_TIMEOUT_MS;
  if (cpu_ms < 1) cpu_ms = 1;
  if (cpu_ms > MAX_TIMEOUT_MS) cpu_ms = MAX_TIMEOUT_MS;
  if (rss_bytes > MAX_RSS_BYTES) rss_bytes = MAX_RSS_BYTES;
  if (stdout_cap > MAX_STDOUT_CAPTURE) stdout_cap = MAX_STDOUT_CAPTURE;
  if (stderr_cap > MAX_CAPTURE) stderr_cap = MAX_CAPTURE;

  int too_large = 0;
  uint64_t code_len = 0, input_len = 0;
  const char *code_label = elf_path != NULL ? elf_path : (code_path != NULL ? code_path : "");
  const char *read_path = elf_path != NULL ? elf_path : code_path;
  uint8_t *code = read_file(read_path, max_code, &code_len, &too_large);
  if (code == NULL) return fail(2, elf_path != NULL ? "elf-unreadable" : "code-unreadable", code_label);
  if (too_large) return fail(2, elf_path != NULL ? "elf-too-large" : "code-too-large", NULL);
  if (code_len == 0) return fail(2, elf_path != NULL ? "elf-empty" : "code-empty", NULL);
  if (expected_code_sha256 != NULL &&
      !guest_sha256_matches_hex(code, (size_t)code_len, expected_code_sha256)) {
    free(code);
    return fail(1, "code-sha256-mismatch",
                "helper private buffer SHA-256 does not match --expected-code-sha256");
  }
  elf_image image;
  if (max_virtual_bytes_given) {
    if (max_virtual_bytes == 0 || max_virtual_bytes > MAX_VIRTUAL_BYTES) {
      return fail(2, "bad-limit", "--max-virtual-bytes");
    }
  }
  uint64_t eff_mem_span = max_virtual_bytes > rss_bytes ? max_virtual_bytes : rss_bytes;
  if (elf_mode_dynamic_pie && coverage) {
    return fail(2, "usage", "--coverage is not supported with --elf-mode dynamic-pie");
  }
  if (elf_mode_dynamic_pie && syscall_spec == NULL) {
    syscall_spec = "runtime-libc";
  }
  if (elf_path != NULL) {
    const char *error = NULL;
    if (elf_mode_dynamic_pie) {
      if (coverage) {
        return fail(2, "usage", "--coverage is not supported with --elf-mode dynamic-pie");
      }
      if (guard_heap && resolve_sibling_guard_heap(g_guard_heap_path, sizeof g_guard_heap_path) != 0) {
        return fail(2, "guard-heap-unavailable", "libguest-guard-alloc.so not found beside guest-exec");
      }
      memset(&image, 0, sizeof image);
      if (validate_dynamic_pie_elf(code, code_len, &error) != 0) return fail(2, error, NULL);
    } else {
      if (guard_heap) {
        return fail(2, "usage", "--guard-heap requires --elf-mode dynamic-pie");
      }
      if (elf_parse(code, code_len, &image, elf_mode_static_pie, &error) != 0) return fail(2, error, NULL);
      if (coverage) {
        /* Under --coverage, refuse executable PT_LOAD segments with p_memsz > p_filesz (zero-fill
         * executable tail) or overlapping executable file ranges so unrelated VAs can never alias
         * a verified symbol's file offset. */
        for (int i = 0; i < image.count; i++) {
          const elf_segment *seg = &image.segment[i];
          if ((seg->flags & PF_X) == 0) continue;
          if (seg->mem_size > seg->file_size) {
            return fail(1, "cov-exec-bss-disallowed",
                        "executable PT_LOAD segment has p_memsz > p_filesz (zero-fill executable tail), which is refused during --coverage");
          }
          uint64_t i_end = 0;
          if (add_u64(seg->file_off, seg->file_size, &i_end) != 0) {
            return fail(1, "cov-exec-bss-disallowed", "executable PT_LOAD file range overflow");
          }
          for (int j = i + 1; j < image.count; j++) {
            const elf_segment *other = &image.segment[j];
            if ((other->flags & PF_X) == 0) continue;
            uint64_t j_end = 0;
            if (add_u64(other->file_off, other->file_size, &j_end) != 0) {
              return fail(1, "cov-exec-bss-disallowed", "executable PT_LOAD file range overflow");
            }
            if (seg->file_off < j_end && other->file_off < i_end) {
              return fail(1, "cov-exec-bss-disallowed",
                          "overlapping executable PT_LOAD file ranges are refused during --coverage");
            }
          }
        }
      }
      uint64_t needed = stack_bytes;
      for (int i = 0; i < image.count; i++) {
        if (add_u64(needed, image.segment[i].len, &needed) != 0) {
          return fail(2, "rss-limit-exceeded", "ELF segments exceed the address-space bound");
        }
      }
      if (needed > eff_mem_span) {
        char detail[192];
        snprintf(detail, sizeof detail,
                 "ELF segments and stack require %llu bytes, which exceeds --rss-bytes %llu; raise --rss-bytes to at least %llu",
                 (unsigned long long)needed, (unsigned long long)eff_mem_span, (unsigned long long)needed);
        return fail(2, "rss-limit-exceeded", detail);
      }
    }
  } else if (stack_bytes > eff_mem_span) {
    char detail[192];
    snprintf(detail, sizeof detail,
             "leaf stack requires %llu bytes, which exceeds --rss-bytes %llu; raise --rss-bytes to at least %llu",
             (unsigned long long)stack_bytes, (unsigned long long)eff_mem_span, (unsigned long long)stack_bytes);
    return fail(2, "rss-limit-exceeded", detail);
  }
  /* Enforce host CPU ISA + optional feature capability gate. */
  int scanned_level = ISA_LEVEL_V1;
  uint64_t scanned_feat_mask = 0;
  char scan_err[160] = {0};
  if (elf_path == NULL) {
    if (scan_x64_required_isa(code, code_len, !unverified, &scanned_level, &scanned_feat_mask, scan_err, sizeof scan_err) != 0) {
      return fail(2, "cpu-scan-undecodable", scan_err);
    }
  } else {
    for (int i = 0; i < image.count; i++) {
      const elf_segment *seg = &image.segment[i];
      if ((seg->flags & PF_X) == 0 || seg->file_size == 0) continue;
      uint64_t start_off = seg->file_off;
      if (image.entry >= seg->base && image.entry < seg->base + seg->file_size) {
        start_off = seg->file_off + (image.entry - seg->base);
      } else if (seg->file_off == 0) {
        continue;
      }
      uint64_t seg_end = seg->file_off + seg->file_size;
      if (start_off < seg_end && seg_end <= code_len) {
        if (image.entry >= seg->base && image.entry < seg->base + seg->file_size) {
          start_off += arm64_pinned_gated_envelope_len(code + start_off, seg_end - start_off);
        }
        if (start_off < seg_end) {
          int seg_level = ISA_LEVEL_V1;
          uint64_t seg_mask = 0;
          scan_x64_required_isa(code + start_off, seg_end - start_off, 0, &seg_level, &seg_mask, scan_err, sizeof scan_err);
          if (seg_level > scanned_level) scanned_level = seg_level;
          scanned_feat_mask |= seg_mask;
        }
      }
    }
  }
  int required_level = flag_isa_level > scanned_level ? flag_isa_level : scanned_level;
  uint64_t required_feat_mask = flag_feat_mask | scanned_feat_mask;
  if (scan_isa_only) {
    printf("{\"ok\":true,\"isa\":\"%s\",\"features_mask\":%llu}\n",
           isa_level_name(required_level), (unsigned long long)required_feat_mask);
    return 0;
  }
  char cpu_detail[320] = {0};
  if (check_host_isa(required_level, cpu_detail, sizeof cpu_detail) != 0) {
    return fail(2, "cpu-feature-missing", cpu_detail);
  }
  if (check_host_features(required_feat_mask, cpu_detail, sizeof cpu_detail) != 0) {
    return fail(2, "cpu-feature-missing", cpu_detail);
  }
  /* A breakpoint the caller named has to land on a byte the guest can execute, and that is
   * decided here, before anything runs. */
  if (g_hw.count > 0) {
    uint64_t refused = 0;
    if (resolve_slots(&image, elf_path != NULL, code_len, &refused) != 0) {
      char detail[64];
      snprintf(detail, sizeof detail, "offset 0x%llx", (unsigned long long)refused);
      return fail(2, "break-offset-outside-code", detail);
    }
  }
  uint8_t *input = NULL;
  if (stdin_path != NULL) {
    input = read_file(stdin_path, max_input, &input_len, &too_large);
    if (input == NULL) return fail(2, "stdin-unreadable", stdin_path);
    if (too_large) return fail(2, "input-too-large", NULL);
  }
  /* A directory the caller cannot name is a usage error, and it is reported here rather
   * than from inside the guest, where the run has already started. */
  if (fixture_path != NULL) {
    int probe = open(fixture_path, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (probe < 0) return fail(2, "fixture-unreadable", fixture_path);
    close(probe);
  }
  if (output_path != NULL) {
    int probe = open(output_path, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (probe < 0) return fail(2, "output-unreadable", output_path);
    close(probe);
  }
  int in_fd = open_isolated_stdin_fd(input, input_len);
  if (in_fd < 0) return fail(2, "setup", "stdin");

  void *shared = mmap((void *)(uintptr_t)SHARE_BASE, PAGE, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (shared == MAP_FAILED)
    shared = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED) return fail(2, "setup", "shared page");
  g_share = (shared_page *)shared;
  g_share->code_len = code_len;

  /* When `--max-virtual-bytes` exceeds `--rss-bytes`, decouple RLIMIT_AS from resident memory
   * using a kernel-enforced transient cgroup v2 leaf (`memory.max`, `memory.swap.max = 0`,
   * `memory.oom.group = 1`). Refuse closed with `memory-boundary-unavailable` if delegated
   * cgroup v2 memory control is unavailable unless `--allow-advisory-rss` is explicitly set. */
  int mem_enforcement = MEM_ENFORCE_RLIMIT_AS;
  cgroup_ctx cg;
  cgroup_init(&cg);
  if (max_virtual_bytes_given && max_virtual_bytes > rss_bytes) {
    char cg_reason[192] = {0};
    if (cgroup_create_and_configure(cgroup_root, rss_bytes, &cg, cg_reason, sizeof cg_reason) == 0) {
      g_active_cg = &cg;
      atexit(cgroup_atexit_cleanup);
      mem_enforcement = MEM_ENFORCE_CGROUP_V2;
    } else if (allow_advisory_rss) {
      mem_enforcement = MEM_ENFORCE_ADVISORY;
    } else {
      char cap_detail[384];
      snprintf(cap_detail, sizeof cap_detail,
               "%s (hostCapabilities: landlock=%s seccomp=true cgroupV2Memory=false)",
               cg_reason, probe_landlock_abi() ? "true" : "false");
      return fail(2, "memory-boundary-unavailable", cap_detail);
    }
  } else if (net_cfg.mode != GUEST_NET_NONE) {
    /* When delegated cgroup v2 memory control is available, attach networked guests best-effort so
     * kernel socket/slab memory (kmem) is accounted alongside user RSS under `memory.max`.
     * Setting `mem_enforcement = MEM_ENFORCE_CGROUP_V2` ensures the child PID is actually attached
     * via `cgroup_attach_and_verify` and OOM events / leaf cleanup run cleanly. When unavailable,
     * per-netns somaxconn=4, tcp_rmem/wmem=16KiB, RLIMIT_NOFILE<=32 (default 16), and setsockopt
     * SO_RCVBUF/SO_SNDBUF traps still bound worst-case kernel socket memory under ~2-4 MiB. */
    char cg_reason[192] = {0};
    if (cgroup_create_and_configure(cgroup_root, rss_bytes, &cg, cg_reason, sizeof cg_reason) == 0) {
      g_active_cg = &cg;
      atexit(cgroup_atexit_cleanup);
      mem_enforcement = MEM_ENFORCE_CGROUP_V2;
    }
  }

  /* When no memory cgroup v2 leaf is attached for a `--net` guest, deduct the worst-case kernel
   * TCP socket-buffer memory (live sockets, queued unaccepted sockets, paired closed-client
   * closing/orphan buffers, relay sockets, and TIME_WAIT buckets) directly from the guest's
   * `RLIMIT_AS` budget and reject the run closed if the remaining user budget is below
   * `GUEST_NET_MIN_USER_RSS_BYTES` (4 MiB). This guarantees `RLIMIT_AS + kernel_socket_kmem <=
   * rss_bytes` even with zero cgroup delegation. */
  uint64_t effective_rss_bytes = rss_bytes;
  if (net_cfg.mode != GUEST_NET_NONE && mem_enforcement != MEM_ENFORCE_CGROUP_V2) {
    int has_relay = (net_cfg.mode == GUEST_NET_LOOPBACK_PORT);
    uint64_t net_kmem_reserve = guest_net_worst_case_socket_bytes_ex(max_fds, has_relay);
    if (rss_bytes <= net_kmem_reserve || rss_bytes - net_kmem_reserve < GUEST_NET_MIN_USER_RSS_BYTES) {
      return fail(2, "memory-budget-too-small",
                  "guest memory budget too small to reserve worst-case kernel socket buffers without a memory cgroup");
    }
    effective_rss_bytes = rss_bytes - net_kmem_reserve;
  }

  /* Before entering the isolated network namespace, bind the optional loopback-port host
   * listener socket on 127.0.0.1:<host_port> in the host network namespace. */
  int host_listen_fd = -1;
  uint16_t bound_host_port = 0;
  if (net_cfg.mode == GUEST_NET_LOOPBACK_PORT) {
    if (guest_net_bind_host_listener(net_cfg.host_port, &host_listen_fd, &bound_host_port) != 0) {
      cgroup_cleanup(&cg);
      return fail(2, "net-loopback-unavailable", "cannot bind loopback host listener port");
    }
  }

  /* Create namespaces before fork so the guest is PID 1 of its own PID namespace.
   * When a loopback-port relay is active, split CLONE_NEWPID after spawning the isolated
   * relay child so guest exit does not trigger kernel SIGKILL on the draining relay child. */
  uid_t orig_uid = getuid();
  gid_t orig_gid = getgid();
  int split_pid_ns = net_cfg.mode == GUEST_NET_LOOPBACK_PORT;
  unsigned long ns_flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS |
                           (split_pid_ns ? 0UL : (unsigned long)CLONE_NEWPID);
  /* Keep userns + RO chroot whenever unprivileged userns + uid_map actually works (even when
   * Landlock is also available). Under --allow-no-namespaces on hosts where AppArmor allows
   * unshare(CLONE_NEWUSER) but denies uid_map/execveat(memfd), skip unshare and rely on Landlock
   * + ptrace path confinement instead of entering an unmapped userns. */
  int is_dyn_pie = elf_mode_dynamic_pie;
  int want_ns = require_namespaces || net_cfg.mode != GUEST_NET_NONE || !is_dyn_pie ||
                probe_userns_idmap_usable(orig_uid, orig_gid);
  long ns = want_ns ? syscall(SYS_unshare, ns_flags) : -1;
  int namespaces = ns == 0;
  if (!namespaces && require_namespaces) {
    if (host_listen_fd >= 0) close(host_listen_fd);
    cgroup_cleanup(&cg);
    return fail(2, "namespaces-unavailable", "the guest needs unprivileged namespaces");
  }
  int id_map_ok = namespaces && write_id_map(orig_uid, orig_gid) == 0;
  if (net_cfg.mode != GUEST_NET_NONE) {
    if (!namespaces || !id_map_ok || guest_net_bring_up_lo() != 0) {
      if (host_listen_fd >= 0) close(host_listen_fd);
      cgroup_cleanup(&cg);
      return fail(2, "net-loopback-unavailable", "failed to initialize loopback interface inside guest netns");
    }
    if (guest_net_apply_netns_limits() != 0) {
      if (host_listen_fd >= 0) close(host_listen_fd);
      cgroup_cleanup(&cg);
      return fail(2, "net-limits-unavailable", "failed to enforce per-netns TCP socket buffer and backlog limits");
    }
  }
  int relay_ctl_fd = -1;
  int relay_ack_fd = -1;
  uint64_t eff_timeout_ms_pre = coverage && timeout_ms < 30000 ? 30000 : timeout_ms;
  if (split_pid_ns) {
    uint64_t eff_ready_ms = ready_timeout_ms < eff_timeout_ms_pre ? ready_timeout_ms : eff_timeout_ms_pre;
    if (guest_net_spawn_relay(host_listen_fd, bound_host_port, net_cfg.guest_port, ready_fd, eff_ready_ms,
                              &relay_ctl_fd, &relay_ack_fd, &g_relay_pid) != 0) {
      close(host_listen_fd);
      host_listen_fd = -1;
      cgroup_cleanup(&cg);
      return fail(2, "net-loopback-unavailable", "failed to spawn isolated loopback relay child");
    }
    close(host_listen_fd);
    host_listen_fd = -1;
    if (syscall(SYS_unshare, CLONE_NEWPID) != 0) {
      guest_net_stop_relay(&g_relay_pid, &relay_ctl_fd, &relay_ack_fd, ready_fd, "setup", "CLONE_NEWPID failed");
      cgroup_cleanup(&cg);
      return fail(2, "namespaces-unavailable", "the guest needs unprivileged PID namespaces");
    }
  }

  /* An empty root for this run, created after the namespaces so it belongs to them. Back it
   * with a private size- and inode-limited tmpfs when the namespace allows mounting so a
   * guest cannot consume host inodes even on hosts without Landlock. A caller may name a root
   * instead, which is how a host that cannot chroot is exercised. */
  char root[2048];
  int made_root = 0;
  int root_tmpfs = 0;
  const char *root_dir = root_path;
  if (root_dir == NULL && namespaces) {
    const char *tmp = getenv("TMPDIR");
    int made = 0;
    if (tmp != NULL && tmp[0] == '/') {
      size_t len = strlen(tmp);
      while (len > 1 && tmp[len - 1] == '/') len--;
      if (len > 1 && len < sizeof root - 32) {
        int n = snprintf(root, sizeof root, "%.*s/zerolang-root-XXXXXX", (int)len, tmp);
        if (n > 0 && (size_t)n < sizeof root && mkdtemp(root) != NULL) made = 1;
      }
    }
    if (!made) {
      snprintf(root, sizeof root, "/tmp/zerolang-root-XXXXXX");
      if (mkdtemp(root) != NULL) made = 1;
    }
    if (made) {
      chmod(root, 0755);
      root_dir = root;
      made_root = 1;
      if (id_map_ok) {
        char root_opts[128];
        snprintf(root_opts, sizeof root_opts, "size=%llu,nr_inodes=%llu,mode=0755",
                 (unsigned long long)ROOT_QUOTA_BYTES,
                 (unsigned long long)ROOT_QUOTA_INODES);
        if (mount("tmpfs", root_dir, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, root_opts) == 0) {
          root_tmpfs = 1;
        }
      }
    }
  }

  /* A writable --output-dir is backed by a per-run quota-enforced tmpfs (aggregate byte
   * and inode caps) mounted at `<root>/output`. Refuse writable runs whenever that quota
   * mount cannot be put in place, rather than falling back to per-file RLIMIT_FSIZE alone. */
  char output_stage[4096];
  output_stage[0] = 0;
  int output_staged = 0;
  if (output_path != NULL) {
    if (!namespaces || !id_map_ok || root_dir == NULL) {
      cleanup_root_dir(root_dir, made_root, root_tmpfs, 0, NULL);
      return fail(2, "output-unavailable", "writable --output-dir requires an aggregate quota-enforced mount");
    }
    int n = snprintf(output_stage, sizeof output_stage, "%s/output", root_dir);
    if (n <= 0 || (size_t)n >= sizeof output_stage || mkdir(output_stage, 0755) != 0) {
      cleanup_root_dir(root_dir, made_root, root_tmpfs, 0, NULL);
      return fail(2, "output-unavailable", "cannot prepare quota-enforced mount point for --output-dir");
    }
    char opts[128];
    snprintf(opts, sizeof opts, "size=%llu,nr_inodes=%llu,mode=0755",
             (unsigned long long)OUTPUT_QUOTA_BYTES,
             (unsigned long long)(OUTPUT_QUOTA_INODES + 1));
    if (mount("tmpfs", output_stage, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, opts) != 0) {
      rmdir(output_stage);
      cleanup_root_dir(root_dir, made_root, root_tmpfs, 0, NULL);
      return fail(2, "output-unavailable", "cannot mount quota-enforced tmpfs for --output-dir");
    }
    output_staged = 1;
  }

  /* The pipes a case's routine uses: it reads fd 3 and writes fd 4. */
  int case_in[2] = {-1, -1};
  int case_out[2] = {-1, -1};
  int pipe_in_read = -1, pipe_out_write = -1;
  if ((g_pipe_in_hex != NULL || g_pipe_in_none != 0) && pipe(case_in) != 0) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "setup", "pipe for the case input");
  }
  if (g_pipe_in_hex != NULL) {
    size_t hex_len = strlen(g_pipe_in_hex);
    if (hex_len % 2 != 0 || hex_len / 2 > 4096) {
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "pipe-in", "the pipe content must be whole hex bytes, at most 4096");
    }
    size_t count = hex_len / 2;
    uint8_t bytes[4096];
    for (size_t i = 0; i < count; i++) {
      char pair[3] = {g_pipe_in_hex[i * 2], g_pipe_in_hex[i * 2 + 1], 0};
      bytes[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    if (fcntl(case_in[1], F_SETFL, O_NONBLOCK) != 0) {
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "setup", "pipe for the case input cannot be made non-blocking");
    }
    size_t written = 0;
    while (written < count) {
      ssize_t step = write(case_in[1], bytes + written, count - written);
      if (step <= 0) break;
      written += (size_t)step;
    }
    if (written != count) {
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "pipe-in", "the pipe would not take the bytes the case supplied");
    }
    pipe_in_read = case_in[0];
    /* The write end closes at once: the pipe holds exactly the bytes the case supplied and then
     * reports end of file, so a case cannot leave the guest waiting on a pipe that never closes. */
    close(case_in[1]);
    case_in[1] = -1;
  } else if (g_pipe_in_none != 0) {
    pipe_in_read = case_in[0];
    close(case_in[1]);
    case_in[1] = -1;
  }
  if (g_pipe_out_wanted != 0) {
    if (pipe(case_out) != 0) {
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "setup", "pipe for the case output");
    }
    pipe_out_write = case_out[1];
  }

  int out_pipe[2], err_pipe[2];
  /* The child holds the write end of `live`; the helper keeps the read end for as long as it
   * lives. A write that nobody can read means the helper is gone. */
  int live[2];
  int cg_sync[2] = {-1, -1};
  if (mem_enforcement == MEM_ENFORCE_CGROUP_V2 && pipe(cg_sync) != 0) {
    cgroup_cleanup(&cg);
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "setup", "cgroup sync pipe");
  }
  if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0 || pipe(live) != 0) {
    if (cg_sync[0] >= 0) close(cg_sync[0]);
    if (cg_sync[1] >= 0) close(cg_sync[1]);
    cgroup_cleanup(&cg);
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "setup", "pipes");
  }
  for (int i = 0; i < 3; i++) {
    int fd = i == 0 ? out_pipe[0] : i == 1 ? err_pipe[0] : case_out[0];
    if (fd < 0) continue;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
      if (cg_sync[0] >= 0) close(cg_sync[0]);
      if (cg_sync[1] >= 0) close(cg_sync[1]);
      cgroup_cleanup(&cg);
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "setup", "nonblock");
    }
  }

  int dyn_mfd = -1, dyn_stdin_mfd = -1;
  if (elf_mode_dynamic_pie) {
    dyn_mfd = (int)syscall(SYS_memfd_create, "zero-dyn-pie", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (dyn_mfd < 0 || write_all_fd(dyn_mfd, code, code_len) != 0 || lseek(dyn_mfd, 0, SEEK_SET) < 0 ||
        fcntl(dyn_mfd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE) != 0) {
      if (dyn_mfd >= 0) close(dyn_mfd);
      return fail(2, "setup", "memfd_create elf failed");
    }
    int rw_stdin_mfd = (int)syscall(SYS_memfd_create, "zero-dyn-stdin", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (rw_stdin_mfd < 0 || (input_len > 0 && write_all_fd(rw_stdin_mfd, input, input_len) != 0) ||
        lseek(rw_stdin_mfd, 0, SEEK_SET) < 0 ||
        fcntl(rw_stdin_mfd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE) != 0) {
      close(dyn_mfd);
      if (rw_stdin_mfd >= 0) close(rw_stdin_mfd);
      return fail(2, "setup", "memfd_create stdin failed");
    }
    char ro_proc_path[64];
    snprintf(ro_proc_path, sizeof ro_proc_path, "/proc/self/fd/%d", rw_stdin_mfd);
    dyn_stdin_mfd = open(ro_proc_path, O_RDONLY | O_CLOEXEC);
    close(rw_stdin_mfd);
    if (dyn_stdin_mfd < 0) {
      close(dyn_mfd);
      return fail(2, "setup", "reopen read-only stdin memfd failed");
    }
  }
  pid_t pid = fork();
  if (pid < 0) {
    if (cg_sync[0] >= 0) close(cg_sync[0]);
    if (cg_sync[1] >= 0) close(cg_sync[1]);
    cgroup_cleanup(&cg);
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "setup", "fork");
  }
  if (pid == 0) {
    signal(SIGPIPE, SIG_DFL);
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    close(live[0]);
    if (write(live[1], "1", 1) != 1) _exit(CHILD_PARENT_GONE);
    close(live[1]);
    setpgid(0, 0);
    /* Pre-mapping cgroup v2 handshake: block before mapping a single guest page until the
     * parent has written our PID into `cgroup.procs` and verified `/proc/<pid>/cgroup`.
     * Explicitly close the inherited cgroup directory fds in the child immediately so they
     * can never survive into guest code even if `close_range` is unavailable. */
    if (cg.leaf_fd >= 0) {
      close(cg.leaf_fd);
      cg.leaf_fd = -1;
    }
    if (cg.parent_fd >= 0) {
      close(cg.parent_fd);
      cg.parent_fd = -1;
    }
    if (cg_sync[0] >= 0) {
      close(cg_sync[1]);
      char go = 0;
      if (read(cg_sync[0], &go, 1) != 1 || go != 'G') _exit(125);
      close(cg_sync[0]);
    }
    if (host_listen_fd >= 0) {
      close(host_listen_fd);
      host_listen_fd = -1;
    }
    if (ready_fd >= 0) {
      close(ready_fd);
      ready_fd = -1;
    }
    if (elf_mode_dynamic_pie) {
      dup2(dyn_stdin_mfd, 0);
      dup2(out_pipe[1], 1);
      dup2(err_pipe[1], 2);
      if (dyn_mfd != 3) {
        if (dup2(dyn_mfd, 3) < 0) _exit(125);
        close(dyn_mfd);
        dyn_mfd = 3;
      }
      (void)fcntl(dyn_mfd, F_SETFD, FD_CLOEXEC);
      close_fds_from(4);
      (void)personality(ADDR_NO_RANDOMIZE);
      struct rlimit rl;
      uint64_t cpu_s = (cpu_ms + 999u) / 1000u;
      if (cpu_s < 1u) cpu_s = 1u;
      rl.rlim_cur = rl.rlim_max = cpu_s;
      (void)setrlimit(RLIMIT_CPU, &rl);
      /* Strictly honor the caller's requested memory budget (--max-virtual-bytes or --rss-bytes);
       * never inflate RLIMIT_AS past what the caller asked for, and clamp under non-cgroup --net
       * identically to static mode. */
      uint64_t dyn_as = max_virtual_bytes_given
          ? (mem_enforcement != MEM_ENFORCE_CGROUP_V2 && net_cfg.mode != GUEST_NET_NONE &&
                     max_virtual_bytes > effective_rss_bytes
                 ? effective_rss_bytes
                 : max_virtual_bytes)
          : effective_rss_bytes;
      rl.rlim_cur = rl.rlim_max = dyn_as;
      if (setrlimit(RLIMIT_AS, &rl) != 0) _exit(125);
      rl.rlim_cur = rl.rlim_max = 0;
      (void)setrlimit(RLIMIT_CORE, &rl);
      uint64_t dyn_stack = stack_bytes < dyn_as ? stack_bytes : dyn_as;
      rl.rlim_cur = rl.rlim_max = dyn_stack;
      (void)setrlimit(RLIMIT_STACK, &rl);
      rl.rlim_cur = rl.rlim_max = max_fds < 64u ? 64u : max_fds;
      (void)setrlimit(RLIMIT_NOFILE, &rl);
      char effective_guard_path[PATH_MAX];
      effective_guard_path[0] = '\0';
      if (g_guard_heap_path[0] != '\0') {
        snprintf(effective_guard_path, sizeof effective_guard_path, "%s", g_guard_heap_path);
      }
      int dyn_root_ok = 0;
      if (namespaces && root_dir != NULL) {
        if (guest_dyn_pie_enter_ro_chroot(
                root_dir, g_guard_heap_path, effective_guard_path, sizeof effective_guard_path) == 0) {
          dyn_root_ok = 1;
        }
      }
      if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(125);
      raise(SIGSTOP);
      /* Parent has now attached PTRACE_O_TRACESECCOMP; lock NO_NEW_PRIVS + Landlock + seccomp-trace before execveat.
       * Require at least one kernel filesystem isolation boundary (chroot or Landlock), matching static mode. */
      if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(125);
      int dyn_fs_ok = (guest_landlock_dyn_pie_ro_libs(effective_guard_path) == 0);
      g_share->root = dyn_root_ok;
      g_share->fs = dyn_fs_ok;
      if (!dyn_root_ok && !dyn_fs_ok) _exit(CHILD_NO_ISOLATION);
      if (install_dyn_pie_arch_seccomp() != 0) _exit(125);
      char *dyn_argv[MAX_ARGV + 2];
      dyn_argv[0] = (char *)"guest";
      int max_a = extra_argc < MAX_ARGV ? extra_argc : MAX_ARGV;
      for (int ai = 0; ai < max_a; ai++) {
        dyn_argv[ai + 1] = (char *)extra_argv[ai];
      }
      dyn_argv[1 + max_a] = NULL;
      char preload_env[PATH_MAX + 16];
      char *dyn_envp[2] = {NULL, NULL};
      if (effective_guard_path[0] != '\0') {
        int pn = snprintf(preload_env, sizeof preload_env, "LD_PRELOAD=%s", effective_guard_path);
        if (pn <= 0 || (size_t)pn >= sizeof preload_env) _exit(125);
        dyn_envp[0] = preload_env;
      }
#ifdef SYS_execveat
      syscall(SYS_execveat, dyn_mfd, "", dyn_argv, dyn_envp, AT_EMPTY_PATH);
#endif
      _exit(125);
    }
    dup2(in_fd, 0);
    dup2(out_pipe[1], 1);
    dup2(err_pipe[1], 2);
    if (pipe_in_read >= 0 && pipe_in_read != 3 && dup2(pipe_in_read, 3) < 0) _exit(126);
    if (pipe_out_write >= 0 && pipe_out_write != 4 && dup2(pipe_out_write, 4) < 0) _exit(126);
    if (case_in[1] >= 0 && case_in[1] != 3 && case_in[1] != 4) close(case_in[1]);
    if (case_out[0] >= 0 && case_out[0] != 3 && case_out[0] != 4) close(case_out[0]);
    if (pipe_in_read >= 0 && pipe_out_write >= 0) {
      close_fds_from(5);
    } else if (pipe_in_read >= 0) {
      close_fds_from(4);
    } else if (pipe_out_write >= 0) {
      close(3);
      close_fds_from(5);
    } else {
      close_fds_from(3);
    }
    guest_plan plan;
    memset(&plan, 0, sizeof plan);
    plan.code = code;
    plan.code_len = code_len;
    plan.input = input;
    plan.input_len = input_len;
    plan.input_addr = g_input_addr;
    plan.elf = elf_path != NULL ? &image : NULL;
    plan.argc = 1 + extra_argc;
    plan.argv[0] = "image";
    for (int i = 0; i < extra_argc; i++) plan.argv[i + 1] = extra_argv[i];
    plan.stack_bytes = stack_bytes;
    plan.root = namespaces ? root_dir : NULL;
    plan.root_tmpfs = root_tmpfs;
    plan.fixture_dir = fixture_path;
    plan.output_dir = output_staged ? output_stage : NULL;
    plan.max_fds = max_fds;
    plan.cpu_ms = coverage && cpu_ms < 30000 ? 30000 : cpu_ms;
    plan.rss_bytes = effective_rss_bytes;
    plan.max_virtual_bytes = max_virtual_bytes_given
        ? (mem_enforcement != MEM_ENFORCE_CGROUP_V2 && net_cfg.mode != GUEST_NET_NONE &&
                   max_virtual_bytes > effective_rss_bytes
               ? effective_rss_bytes
               : max_virtual_bytes)
        : 0;
    plan.foreign_abi = foreign_abi;
    plan.foreign_sig = foreign_sig;
    plan.caller_stack_bytes = caller_stack_bytes;
    plan.u64_arg = u64_arg;
    plan.code_va_given = code_va_given;
    plan.code_va = code_va;
    plan.code_prefix = code_prefix_buf;
    plan.code_prefix_len = code_prefix_len;
    plan.foreign_ro_count = foreign_ro_count;
    for (int r = 0; r < foreign_ro_count; r++) {
      plan.foreign_ro[r].va = foreign_ro_vas[r];
      plan.foreign_ro[r].data = foreign_ro_bufs[r];
      plan.foreign_ro[r].len = foreign_ro_lens[r];
    }
#if GUEST_SUPPORTS_ENTRY_REGS
    plan.entry_vecs_given = entry_vecs_given;
    memcpy(plan.entry_vecs, entry_vec_values, sizeof plan.entry_vecs);
    plan.entry_regs_given = entry_regs_mask;
    plan.entry_regs_relative = entry_regs_relative;
    for (int i = 0; i < GUEST_ENTRY_REG_COUNT; i++) plan.entry_regs[i] = entry_reg_values[i];
#endif
    child_run(&plan);
    _exit(125);
  }
  close(in_fd);
  close(out_pipe[1]);
  close(err_pipe[1]);
  /* Closed by the helper's exit, which is what tells the child it is on its own. */
  close(live[1]);

  if (mem_enforcement == MEM_ENFORCE_CGROUP_V2) {
    close(cg_sync[0]);
    if (cgroup_attach_and_verify(&cg, pid) != 0) {
      close(cg_sync[1]);
      kill(pid, SIGKILL);
      kill(-pid, SIGKILL);
      int dummy = 0;
      while (waitpid(pid, &dummy, 0) < 0 && errno == EINTR) {}
      cgroup_cleanup(&cg);
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "memory-boundary-unavailable", "failed to attach child process to cgroup v2 leaf");
    }
    char go = 'G';
    ssize_t wn = write(cg_sync[1], &go, 1);
    close(cg_sync[1]);
    if (wn != 1) {
      kill(pid, SIGKILL);
      kill(-pid, SIGKILL);
      int dummy = 0;
      while (waitpid(pid, &dummy, 0) < 0 && errno == EINTR) {}
      cgroup_cleanup(&cg);
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "setup", "cgroup sync handshake failed");
    }
  }

  run_state st;
  memset(&st, 0, sizeof st);
  st.outcome = OUT_NONE;
  st.advisory_rss_limit = mem_enforcement == MEM_ENFORCE_ADVISORY ? effective_rss_bytes : 0;
  st.out.limit = stdout_cap;
  st.err.limit = stderr_cap;
  /* The capture stops one byte past what the case expects, which is enough to tell a longer write
   * from a matching one. The absolute ceiling still applies. */
  st.pipe_out.limit = g_pipe_out_cap == 0 || g_pipe_out_cap > MAX_PIPE_OUT ? MAX_PIPE_OUT : g_pipe_out_cap;
  st.out_fd = out_pipe[0];
  st.err_fd = err_pipe[0];
  /* The pipe the routine writes is drained by the same loop that drains its output, so a routine
   * that writes more than the capture holds never blocks on a full pipe. */
  st.pipe_fd = case_out[0];
  st.trace = trace ? calloc((size_t)max_steps, sizeof(trace_step)) : NULL;
  if (coverage) {
    st.cov_insns = calloc(code_len > 0 ? (size_t)code_len : 1u, sizeof(uint64_t));
    st.cov_edges = calloc(COV_EDGE_BUCKETS, sizeof(cov_edge));
    if (st.cov_insns == NULL || st.cov_edges == NULL) {
      free(st.cov_insns);
      free(st.cov_edges);
      kill_and_reap(pid, &st);
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "setup-failed", "cannot allocate coverage counter tables");
    }
    st.cov_code_len = code_len;
    st.cov_max_steps = max_cov_steps;
  }
  uint64_t start = now_us();
  uint64_t eff_timeout_ms = coverage && timeout_ms < 30000 ? 30000 : timeout_ms;
  uint64_t deadline = start + eff_timeout_ms * 1000;

  if (dyn_mfd >= 0) close(dyn_mfd);
  if (dyn_stdin_mfd >= 0) close(dyn_stdin_mfd);
  if (elf_mode_dynamic_pie) {
    run_dynamic_pie_guest(pid, deadline, &st);
  } else {
    run_guest(pid, deadline, max_steps, code, code_len, trace || coverage, elf_path != NULL, &st);
  }
  st.wall_us = now_us() - start;
  if (!st.reaped) kill_and_reap(pid, &st);
  kill(-pid, SIGKILL);
  guest_net_stop_relay(
      &g_relay_pid,
      &relay_ctl_fd,
      &relay_ack_fd,
      ready_fd,
      st.timed_out ? "timeout" : OUTCOMES[st.outcome],
      "guest stopped before listening");
  if (ready_fd >= 0) {
    close(ready_fd);
    ready_fd = -1;
  }
  /* Read cgroup v2 `memory.events` BEFORE tearing down the transient leaf so OOM attribution
   * is strictly event-based (`oom_kill > 0 || oom_group_kill > 0`) rather than guessed from
   * `SIGKILL` alone. Always remove the transient cgroup before returning on any path. */
  uint64_t cg_oom_kill = 0, cg_oom_group_kill = 0;
  if (mem_enforcement == MEM_ENFORCE_CGROUP_V2) {
    (void)cgroup_read_oom_events(&cg, &cg_oom_kill, &cg_oom_group_kill);
    cgroup_cleanup(&cg);
  }
  drain(out_pipe[0], &st.out);
  drain(err_pipe[0], &st.err);
  if (case_out[0] >= 0) {
    drain(case_out[0], &st.pipe_out);
    st.have_pipe_out = 1;
    close(case_out[0]);
    case_out[0] = -1;
    st.pipe_fd = -1;
  }
  if (case_in[0] >= 0) {
    close(case_in[0]);
    case_in[0] = -1;
  }
  if (case_in[1] >= 0) {
    close(case_in[1]);
    case_in[1] = -1;
  }
  if (case_out[1] >= 0) {
    close(case_out[1]);
    case_out[1] = -1;
  }

  /* The child left before the first guest instruction because it had no file system
   * boundary. The run did not happen, and the reply says why, the same way a host without
   * namespaces is reported. */
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_NO_ISOLATION) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "isolation-unavailable", "chroot and the Landlock ruleset both failed");
  }
  /* The caller pinned where the input must land and that address was taken. The case's
   * pointers are computed against it, so the run fails rather than moving. */
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_INPUT_ADDR) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "input-addr", "the pinned input address is already in use");
  }
  /* The child could not lay the image out as its own headers describe, or could not give
   * the guest the fixture directory. Either way no guest instruction ran. */
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_ELF_LAYOUT) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "elf-layout", "a segment address is already taken, or the stack is too small");
  }
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_NO_FIXTURE) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "fixture-unavailable", "the run cannot mount the fixture directory read-only");
  }
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_NO_OUTPUT) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "output-unavailable", "the run cannot mount the output directory read-write");
  }
  /* The kernel refused the debug registers, so no guest instruction ran and the slots the
   * caller asked for were never there: the run is refused instead of going on without them. */
  if (g_hw.count > 0 && st.hw_armed < g_hw.count) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(2, "debug-arming", "the kernel refused the debug registers");
  }
  if (st.cov_code_modified) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(1, "cov-code-modified", "executable text bytes changed or were discarded during coverage collection");
  }

  st.sig = WIFSIGNALED(st.status) ? WTERMSIG(st.status) : 0;
  st.exit_code = WIFEXITED(st.status) ? WEXITSTATUS(st.status) : 128 + st.sig;
  /* A recorded fault names how the guest failed, whichever way the parent stopped it:
   * a traced run and a plain run of the same bytes report the same status. */
  if (st.have_fault && !st.timed_out) {
    st.sig = (int)st.fault.signo;
    st.exit_code = 128 + st.sig;
  }
  if (cg_oom_kill > 0 || cg_oom_group_kill > 0 || st.rss_exceeded) {
    st.outcome = OUT_RSS_LIMIT;
    st.have_fault = 0;
    st.sig = SIGKILL;
    st.exit_code = 128 + SIGKILL;
  } else if (st.timed_out) {
    st.outcome = OUT_TIMEOUT;
    st.exit_code = 128 + SIGKILL;
  } else if (st.outcome == OUT_NONE) {
    /* A run is a return only when the call it was asked for is the one that answered: with
     * several calls, a returned flag from an earlier call says nothing about the last one. */
    if (st.returned && st.calls_done >= (g_calls > 1 ? g_calls : 1)) {
      st.outcome = OUT_RETURNED;
    } else if (WIFEXITED(st.status) && !st.started) {
      st.outcome = OUT_SETUP;
    } else if (st.started) {
      st.outcome = OUT_EXITED;
    } else {
      st.outcome = OUT_SETUP;
    }
  } else if (st.outcome == OUT_SECCOMP) {
    /* The guest was stopped on the forbidden syscall and the parent killed it. The
     * signal that stopped it is the one that names how the run ended. */
    st.sig = SIGSYS;
    st.exit_code = 128 + SIGSYS;
  } else if (st.outcome == OUT_CPU_LIMIT) {
    st.sig = SIGXCPU;
    st.exit_code = 128 + SIGXCPU;
  }
  if (coverage && (st.outcome == OUT_EXITED || st.outcome == OUT_RETURNED) && !st.cov_text_verified) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(1, "cov-code-modified", "executable text bytes could not be verified at exit during coverage collection");
  }
  if (g_canary_len > 0 && (st.outcome == OUT_EXITED || st.outcome == OUT_RETURNED) && !st.canary_checked) {
    cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
    return fail(1, "canary-check-missing", "armed guest-memory canaries were not verified at process exit");
  }
  if (output_staged && output_path != NULL) {
    char export_err[256] = {0};
    if (copy_output_stage(output_stage, output_path, export_err, sizeof export_err) != 0) {
      cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
      return fail(2, "output-unavailable",
                  export_err[0] != 0 ? export_err : "failed to export staged output directory");
    }
  }
  /* A run that was asked for several calls and answered fewer has not finished, whatever the
   * ending looked like: the reply must not present it as a run that did what it was asked. */
  int ok = (st.outcome == OUT_RETURNED || st.outcome == OUT_EXITED) &&
           (g_calls > 1 ? st.calls_done >= g_calls : 1);

  outbuf b = {0};
  out_addf(&b, "{\"ok\":%s,\"outcome\":\"%s\"", ok ? "true" : "false", OUTCOMES[st.outcome]);
  if (st.outcome == OUT_SECCOMP && st.seccomp_nr != 0) {
    out_addf(&b, ",\"seccomp\":{\"syscallNr\":%llu}", (unsigned long long)st.seccomp_nr);
  }
  out_addf(&b, ",\"result\":\"0x%llx\",\"resultDec\":\"%lld\"", (unsigned long long)st.result,
           (long long)(int64_t)st.result);
  if (st.outcome == OUT_RETURNED && st.have_final_regs) {
    out_addf(&b, ",\"registers\":{");
    for (int i = 0; i < NGREGS; i++) out_reg(&b, REG_NAMES[i], st.final_regs[i]);
    b.n -= 1;
    out_addf(&b, "}");
  }
  if (st.have_pipe_out) {
    out_addf(&b, ",\"pipeOut\":\"");
    for (uint64_t i = 0; i < st.pipe_out.len; i++) out_addf(&b, "%02x", st.pipe_out.data[i]);
    out_addf(&b, "\"");
    /* A routine that wrote past the capture is reported, so a shorter expectation cannot pass. */
    if (st.pipe_out.truncated) out_addf(&b, ",\"pipeOutTruncated\":true");
  }
  if (g_calls > 1) {
    /* One entry per call, in order, so a case can check what each call of a re-entrant run
     * returned rather than only the last one. */
    int ncalls = st.calls_done;
    if (ncalls < 0) ncalls = 0;
    if (ncalls > MAX_CALLS) ncalls = MAX_CALLS;
    out_addf(&b, ",\"calls\":[");
    for (int i = 0; i < ncalls; i++) {
      if (i != 0) out_addf(&b, ",");
      out_addf(&b, "\"0x%llx\"", (unsigned long long)st.call_results[i]);
    }
    out_addf(&b, "],\"callRegisters\":[");
    for (int i = 0; i < ncalls; i++) {
      if (i != 0) out_addf(&b, ",");
      out_addf(&b, "{");
      for (int r = 0; r < NGREGS; r++) out_reg(&b, REG_NAMES[r], st.call_final_regs[i][r]);
      b.n -= 1;
      out_addf(&b, "}");
    }
    out_addf(&b, "]");
  }
  out_addf(&b, ",\"exit\":%d", st.exit_code);
  if (st.have_vectors) {
    out_addf(&b, ",\"vectors\":[");
    for (int i = 0; i < 16; i++) {
      if (i != 0) out_addf(&b, ",");
      out_addf(&b, "\"");
      for (int j = 0; j < 16; j++) out_addf(&b, "%02x", st.vectors[i][j]);
      out_addf(&b, "\"");
    }
    out_addf(&b, "]");
  } else {
    out_addf(&b, ",\"vectors\":null");
  }
  out_hex(&b, "stdout", st.out.data, st.out.len);
  out_hex(&b, "stderr", st.err.data, st.err.len);
  out_addf(&b, ",\"stdoutTruncated\":%s,\"stderrTruncated\":%s", st.out.truncated ? "true" : "false",
           st.err.truncated ? "true" : "false");
  if (st.sig != 0) out_addf(&b, ",\"signal\":%d,\"signalName\":\"%s\"", st.sig, signal_name(st.sig));
  else out_addf(&b, ",\"signal\":null,\"signalName\":null");
  if (!st.have_fault) {
    out_addf(&b, ",\"fault\":null");
  } else {
    uint64_t base = g_share->code_base;
    int inside = st.offset_known && st.fault.rip >= base && st.fault.rip - base < g_share->code_len;
    out_addf(&b, ",\"fault\":{\"signal\":%u,\"code\":%u,\"offset\":", st.fault.signo, st.fault.code);
    if (inside) out_addf(&b, "%llu", (unsigned long long)(st.fault.rip - base));
    else out_addf(&b, "null");
    out_addf(&b, ",\"rip\":\"0x%llx\",\"addr\":\"0x%llx\",\"registers\":{",
             (unsigned long long)st.fault.rip, (unsigned long long)st.fault.addr);
    for (int i = 0; i < NGREGS; i++) out_reg(&b, REG_NAMES[i], st.fault.regs[i]);
    b.n -= 1;
    out_addf(&b, "}");
    out_addf(&b, ",\"stackDumpBase\":\"0x%llx\"", (unsigned long long)st.fault.regs[GUEST_REG_SP_INDEX]);
    out_hex(&b, "stackDump", st.fault.dump, (uint64_t)st.fault.dump_len);
    out_addf(&b, "}");
  }
  out_addf(&b, ",\"isolation\":{\"seccomp\":true,\"namespaces\":%s,\"required\":%s,"
               "\"root\":%s,\"fs\":%s}",
           namespaces ? "true" : "false", require_namespaces ? "true" : "false",
           g_share->root ? "true" : "false", g_share->fs ? "true" : "false");
  out_addf(&b, ",\"addresses\":{\"code\":\"0x%llx\",\"input\":\"0x%llx\",\"stackTop\":\"0x%llx\"}",
           (unsigned long long)g_share->code_base, (unsigned long long)g_share->input_base,
           (unsigned long long)g_share->stack_top);
  out_addf(&b, ",\"mode\":\"%s\",\"entry\":\"0x%llx\",\"hwBreakpoints\":%d",
           elf_path != NULL ? "elf" : "leaf", (unsigned long long)g_share->entry, st.hw_armed);
  if (max_virtual_bytes_given) {
    out_addf(&b, ",\"memoryEnforcement\":\"%s\"", mem_enforcement_name(mem_enforcement));
  }
  if (st.canary_violated != 0) {
    const char *side = st.canary_violated == 3 ? "both" : (st.canary_violated == 1 ? "underflow" : "overflow");
    out_addf(&b, ",\"canaryViolation\":{\"side\":\"%s\",\"byteOffset\":%u,\"expectedByte\":%u,\"actualByte\":%u}",
             side, st.canary_byte_offset, st.canary_expected_byte, st.canary_actual_byte);
  }
  /* The debug slots the run armed, in the order the caller named them, and every stop they
   * took. Both are always present, as [] when the run named none, so a reply has one shape. */
  out_addf(&b, ",\"hwSlots\":[");
  for (int i = 0; i < g_hw.count; i++) {
    const hw_slot *slot = &g_hw.slot[i];
    uint64_t addr = slot->addr + (slot->relative ? g_share->code_base : 0);
    out_addf(&b, "%s{\"slot\":%d,\"kind\":\"%s\",\"addr\":\"0x%llx\",\"len\":%d,\"offset\":",
             i == 0 ? "" : ",", i,
             slot->kind == 2 ? "write" : (slot->kind == 3 ? "read-write" : "execute"),
             (unsigned long long)addr, slot->len);
    if (slot->kind == 1) out_addf(&b, "%llu", (unsigned long long)slot->image_off);
    else out_addf(&b, "null");
    out_addf(&b, ",\"hits\":%d}", st.hw_slot_hits[i]);
  }
  out_addf(&b, "],\"hwHits\":[");
  for (int i = 0; i < st.hw_hit_count; i++) {
    const hw_hit *hit = &st.hit[i];
    out_addf(&b, "%s{\"slot\":%d,\"kind\":\"%s\",\"hit\":%d,\"rip\":\"0x%llx\",\"addr\":\"0x%llx\",\"offset\":",
             i == 0 ? "" : ",", hit->slot,
             hit->kind == 2 ? "write" : (hit->kind == 3 ? "read-write" : "execute"), hit->hit,
             (unsigned long long)hit->rip, (unsigned long long)hit->addr);
    if (hit->has_offset) out_addf(&b, "%llu", (unsigned long long)hit->image_off);
    else out_addf(&b, "null");
    out_addf(&b, ",\"dr6\":\"0x%llx\"}", (unsigned long long)hit->dr6);
  }
  out_addf(&b, "],\"hwHitsTruncated\":%s", st.hw_hits_truncated ? "true" : "false");
  out_addf(&b, ",\"peeks\":[");
  for (int i = 0; i < g_peek_count; i++) {
    out_addf(&b, "%s{\"addr\":\"0x%llx\",\"requested\":%zu,\"bytesHex\":\"",
             i == 0 ? "" : ",", (unsigned long long)g_peeks[i].addr, g_peeks[i].len);
    for (size_t j = 0; j < g_peeks[i].read_len; j++) {
      out_addf(&b, "%02x", g_peeks[i].data[j]);
    }
    out_addf(&b, "\"}");
  }
  out_addf(&b, "],\"stackWords\":[");
  for (size_t i = 0; i < st.stack_words_read; i++) {
    out_addf(&b, "%s\"0x%llx\"", i == 0 ? "" : ",", (unsigned long long)st.stack_words[i]);
  }
  out_addf(&b, "]");
  /* The argument vector the guest was given, so a reader can see what it saw. */
  out_addf(&b, ",\"argv\":[");
  if (elf_path != NULL) {
    for (int i = 0; i < 1 + extra_argc; i++) {
      out_addf(&b, "%s\"", i == 0 ? "" : ",");
      for (const char *c = i == 0 ? "image" : extra_argv[i - 1]; *c != 0; c++) {
        if (*c == '"' || *c == '\\') out_addf(&b, "\\");
        if ((unsigned char)*c < 0x20) out_addf(&b, "\\u%04x", (unsigned)(unsigned char)*c);
        else out_addf(&b, "%c", *c);
      }
      out_addf(&b, "\"");
    }
  }
  out_addf(&b, "]");
  /* The declared syscalls, by the names the caller wrote. */
  out_addf(&b, ",\"syscalls\":{\"declared\":[");
  for (int i = 0; i < g_declared_count; i++) {
    const char *name = "?";
    for (size_t j = 0; j < sizeof SYSCALL_NAMES / sizeof SYSCALL_NAMES[0]; j++)
      if (SYSCALL_NAMES[j].nr == g_declared[i]) name = SYSCALL_NAMES[j].name;
    out_addf(&b, "%s\"%s\"", i == 0 ? "" : ",", name);
  }
  out_addf(&b, "]}");
  /* The fixture directory, when the run had one, at the path the guest must use: the
   * fixed name inside a root it entered, and the caller's own path when it entered no
   * root, where the ruleset is the boundary. A mount inside a root the run did not enter
   * is not a path the guest was given, and that root does not outlive the run. */
  if (elf_path != NULL && fixture_path != NULL) {
    const char *where = (g_share->fixture && g_share->root) ? "/fixture" : fixture_path;
    out_addf(&b, ",\"fixture\":{\"path\":\"%s\",\"readOnly\":true,\"mounted\":%s}",
             where, g_share->fixture ? "true" : "false");
  } else {
    out_addf(&b, ",\"fixture\":null");
  }
  if (elf_path != NULL && output_path != NULL) {
    const char *where = (g_share->output && g_share->root) ? "/output" : output_path;
    out_addf(&b, ",\"output\":{\"path\":\"%s\",\"readOnly\":false,\"mounted\":%s}",
             where, g_share->output ? "true" : "false");
  } else {
    out_addf(&b, ",\"output\":null");
  }
  /* Every mapping the guest can touch, in the order it was made. */
  out_addf(&b, ",\"regions\":[");
  for (int i = 0; i < g_share->region_count; i++) {
    const region_rec region = g_share->region[i];
    const char *name = "region";
    switch (region.name) {
      case REG_CODE: name = "code"; break;
      case REG_INPUT: name = "input"; break;
      case REG_INPUT_GUARD: name = "input-guard"; break;
      case REG_STACK: name = "stack"; break;
      case REG_STACK_GUARD: name = "stack-guard"; break;
      case REG_TEXT: name = "text"; break;
      case REG_DATA: name = "data"; break;
      case REG_RODATA: name = "rodata"; break;
      case REG_SEG_GUARD: name = "segment-guard"; break;
      default: break;
    }
    const char *perms = "none";
    switch (region.perms) {
      case PERM_R: perms = "r"; break;
      case PERM_RW: perms = "rw"; break;
      case PERM_RX: perms = "rx"; break;
      default: break;
    }
    out_addf(&b, "%s{\"name\":\"%s\",\"base\":\"0x%llx\",\"size\":%llu,"
                 "\"perms\":\"%s\",\"fileOffset\":",
             i == 0 ? "" : ",", name, (unsigned long long)region.base, (unsigned long long)region.len, perms);
    if (region.name == REG_TEXT || region.name == REG_DATA || region.name == REG_RODATA || region.name == REG_CODE)
      out_addf(&b, "%llu}", (unsigned long long)region.file_off);
    else out_addf(&b, "null}");
  }
  out_addf(&b, "]");
  {
    /* Always present, as 0 and [] when the run was not traced: a reply has one shape. */
    out_addf(&b, ",\"steps\":%llu,\"trace\":[", (unsigned long long)st.steps);
    for (uint64_t i = 0; i < st.steps; i++) {
      out_addf(&b, "%s{", i == 0 ? "" : ",");
      out_addf(&b, "\"offset\":%llu,", (unsigned long long)st.trace[i].v[0]);
      for (int j = 1; j < GUEST_NSTEP_FIELDS; j++) out_reg(&b, STEP_NAMES[j], st.trace[i].v[j]);
      b.n -= 1;
      out_addf(&b, "}");
    }
    out_addf(&b, "]");
  }
  out_addf(&b, ",\"limits\":{\"timeoutMs\":%llu,\"cpuMs\":%llu,\"rssBytes\":%llu,"
               "\"stdoutCap\":%llu,\"stderrCap\":%llu,\"maxCodeBytes\":%llu,"
               "\"maxInputBytes\":%llu,\"stackBytes\":%llu}",
           (unsigned long long)timeout_ms, (unsigned long long)cpu_ms, (unsigned long long)rss_bytes,
           (unsigned long long)stdout_cap, (unsigned long long)stderr_cap,
           (unsigned long long)max_code, (unsigned long long)max_input,
           (unsigned long long)stack_bytes);
  if (st.cov_insns != NULL) {
    out_addf(&b, ",\"coverage\":{\"steps\":%llu,\"truncated\":%s,\"saturated\":%s,\"insns\":[",
             (unsigned long long)st.cov_steps,
             st.cov_truncated ? "true" : "false",
             st.cov_saturated ? "true" : "false");
    int first_i = 1;
    for (uint64_t off = 0; off < st.cov_code_len; off++) {
      if (st.cov_insns[off] == 0) continue;
      out_addf(&b, "%s[%llu,%llu]", first_i ? "" : ",",
               (unsigned long long)off, (unsigned long long)st.cov_insns[off]);
      first_i = 0;
    }
    out_addf(&b, "],\"edges\":[");
    cov_edge *sorted = st.cov_edge_count > 0 ? malloc((size_t)st.cov_edge_count * sizeof(cov_edge)) : NULL;
    uint32_t n_edges = 0;
    if (sorted != NULL) {
      for (uint32_t k = 0; k < COV_EDGE_BUCKETS && n_edges < st.cov_edge_count; k++) {
        if (st.cov_edges[k].used) {
          sorted[n_edges++] = st.cov_edges[k];
        }
      }
      qsort(sorted, n_edges, sizeof(cov_edge), cov_edge_cmp);
      for (uint32_t k = 0; k < n_edges; k++) {
        out_addf(&b, "%s[%u,%u,%llu]", k == 0 ? "" : ",",
                 sorted[k].from, sorted[k].to, (unsigned long long)sorted[k].hits);
      }
      free(sorted);
    }
    out_addf(&b, "]}");
  }
  out_addf(&b, ",\"wallUs\":%llu}\n", (unsigned long long)st.wall_us);
  fwrite(b.p, 1, b.n, stdout);
  free(st.cov_insns);
  free(st.cov_edges);
  cleanup_root_dir(root_dir, made_root, root_tmpfs, output_staged, output_stage);
  return 0;
}
