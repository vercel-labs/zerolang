/*
 * Linux companion debug helper for zerolang (`P3.2`, `dist/guest-debug`).
 *
 * Built strictly on the audited OS headers extracted from `native/guest-exec.c`:
 * - `guest-arch.h` (`guest-arch-x64.h` / `guest-arch-arm64.h`) for register access,
 *   ELF entry stub (`enter_program`), and hardware debug registers (`DR0`-`DR3` /
 *   `NT_ARM_HW_BREAK` / `NT_ARM_HW_WATCH`).
 * - `guest-seccomp-guards.h` for the exact 64-bit seccomp-BPF filter (`build_filter`).
 * - `guest-landlock.h` for Landlock filesystem restriction (`guest_landlock_deny_all`
 *   and `guest_landlock_output_rights`).
 *
 * Hard security invariants:
 * - Zero software breakpoint patching (ZERO `PTRACE_POKETEXT` / `PTRACE_POKEDATA` calls).
 * - Hardware debug registers only (strictly refuses >4 total slots with `too-many-debug-slots`
 *   and unaligned watch windows with `watch-address-unaligned`).
 * - Bounded read-only memory peeks (`<= 256` bytes per peek, max 16 peeks) and bounded
 *   read-only stack snapshots (`<= 64` 64-bit words) via `PTRACE_PEEKDATA`.
 * - Enforces W^X (`PF_W | PF_X` refused), `PR_SET_NO_NEW_PRIVS`, identical seccomp-BPF
 *   argument guards, Landlock, `RLIMIT_*`, wall-clock timeout, and process-group `SIGKILL`.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "guest-arch.h"

#define MAX_ELF_BYTES ((size_t)16 * 1024 * 1024)
#define MAX_STDIN_BYTES ((size_t)16 * 1024 * 1024)
#define MAX_ARGV 128
#define MAX_REGIONS 64
#define MAX_DECLARED 128
#define MAX_FILTER_INSNS 1024
#define MAX_SYSCALL_BREAKS 16
#define MAX_PEEKS 16
#define MAX_PEEK_BYTES 256
#define MAX_STACK_WORDS 64
#define MAX_DEBUG_EVENTS 256
#define MAX_DEBUG_STEPS 65536
#define DEFAULT_STACK_SIZE ((size_t)1024 * 1024)
#define PIE_LOAD_BASE ((uint64_t)0x555555554000ULL)

/* ---- Seccomp filter state expected by guest-seccomp-guards.h ---------- */

static struct sock_filter g_filter[MAX_FILTER_INSNS];
static unsigned short g_filter_len = 0;
static int g_declared[MAX_DECLARED];
static int g_declared_count = 0;
static int g_is_runtime_profile = 0;
static int g_allow_multithread = 0;

typedef struct {
  const char *name;
  int nr;
} syscall_entry;

static const syscall_entry SYSCALL_NAMES[] = {
    {"read", SYS_read},
    {"write", SYS_write},
    {"close", SYS_close},
    {"fstat", SYS_fstat},
    {"lseek", SYS_lseek},
    {"mmap", SYS_mmap},
    {"mprotect", SYS_mprotect},
    {"munmap", SYS_munmap},
    {"brk", SYS_brk},
    {"rt_sigaction", SYS_rt_sigaction},
    {"rt_sigprocmask", SYS_rt_sigprocmask},
    {"rt_sigreturn", SYS_rt_sigreturn},
    {"ioctl", SYS_ioctl},
    {"pread64", SYS_pread64},
    {"pwrite64", SYS_pwrite64},
    {"readv", SYS_readv},
    {"writev", SYS_writev},
    {"sched_yield", SYS_sched_yield},
    {"mremap", SYS_mremap},
    {"madvise", SYS_madvise},
    {"dup", SYS_dup},
    {"nanosleep", SYS_nanosleep},
    {"clock_nanosleep", SYS_clock_nanosleep},
    {"getpid", SYS_getpid},
    {"gettid", SYS_gettid},
    {"getuid", SYS_getuid},
    {"getgid", SYS_getgid},
    {"geteuid", SYS_geteuid},
    {"getegid", SYS_getegid},
    {"exit", SYS_exit},
    {"exit_group", SYS_exit_group},
    {"fcntl", SYS_fcntl},
    {"fsync", SYS_fsync},
    {"fdatasync", SYS_fdatasync},
    {"truncate", SYS_truncate},
    {"ftruncate", SYS_ftruncate},
    {"getdents64", SYS_getdents64},
    {"getcwd", SYS_getcwd},
    {"chdir", SYS_chdir},
    {"fchmod", SYS_fchmod},
    {"fchmodat", SYS_fchmodat},
    {"umask", SYS_umask},
#ifdef SYS_gettimeofday
    {"gettimeofday", SYS_gettimeofday},
#endif
#ifdef SYS_getrlimit
    {"getrlimit", SYS_getrlimit},
#endif
    {"prlimit64", SYS_prlimit64},
    {"uname", SYS_uname},
    {"clock_gettime", SYS_clock_gettime},
    {"clock_getres", SYS_clock_getres},
    {"futex", SYS_futex},
    {"set_tid_address", SYS_set_tid_address},
    {"set_robust_list", SYS_set_robust_list},
    {"tgkill", SYS_tgkill},
    {"clone", SYS_clone},
#ifdef SYS_clone3
    {"clone3", SYS_clone3},
#endif
    {"sched_yield", SYS_sched_yield},
    {"sched_getaffinity", SYS_sched_getaffinity},
    {"nanosleep", SYS_nanosleep},
    {"clock_nanosleep", SYS_clock_nanosleep},
#ifdef SYS_rseq
    {"rseq", SYS_rseq},
#endif
#ifdef SYS_madvise
    {"madvise", SYS_madvise},
#endif
    {"openat", SYS_openat},
    {"newfstatat", SYS_newfstatat},
    {"readlinkat", SYS_readlinkat},
    {"faccessat", SYS_faccessat},
    {"utimensat", SYS_utimensat},
    {"mkdirat", SYS_mkdirat},
    {"unlinkat", SYS_unlinkat},
    {"renameat", SYS_renameat},
    {"symlinkat", SYS_symlinkat},
    {"linkat", SYS_linkat},
    {"mknodat", SYS_mknodat},
    {"pipe2", SYS_pipe2},
    {"dup3", SYS_dup3},
    {"epoll_create1", SYS_epoll_create1},
    {"epoll_ctl", SYS_epoll_ctl},
    {"epoll_pwait", SYS_epoll_pwait},
#ifdef SYS_poll
    {"poll", SYS_poll},
#endif
    {"ppoll", SYS_ppoll},
#ifdef SYS_fadvise64
    {"fadvise64", SYS_fadvise64},
#endif
    {"getrandom", SYS_getrandom},
    {"socket", SYS_socket},
    {"socketpair", SYS_socketpair},
    {"connect", SYS_connect},
    {"accept", SYS_accept},
    {"accept4", SYS_accept4},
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
    {"prctl", SYS_prctl},
#ifdef SYS_open
    {"open", SYS_open},
#endif
#ifdef SYS_stat
    {"stat", SYS_stat},
#endif
#ifdef SYS_lstat
    {"lstat", SYS_lstat},
#endif
#ifdef SYS_access
    {"access", SYS_access},
#endif
#ifdef SYS_poll
    {"poll", SYS_poll},
#endif
#ifdef SYS_dup2
    {"dup2", SYS_dup2},
#endif
#ifdef SYS_pipe
    {"pipe", SYS_pipe},
#endif
#ifdef SYS_rseq
    {"rseq", SYS_rseq},
#endif
#ifdef SYS_sigaltstack
    {"sigaltstack", SYS_sigaltstack},
#endif
#ifdef SYS_sysinfo
    {"sysinfo", SYS_sysinfo},
#endif
#ifdef SYS_arch_prctl
    {"arch_prctl", SYS_arch_prctl},
#endif
#ifdef SYS_statx
    {"statx", SYS_statx},
#endif
#ifdef SYS_faccessat2
    {"faccessat2", SYS_faccessat2},
#endif
#ifdef SYS_renameat2
    {"renameat2", SYS_renameat2},
#endif
#ifdef SYS_mkdir
    {"mkdir", SYS_mkdir},
#endif
#ifdef SYS_rmdir
    {"rmdir", SYS_rmdir},
#endif
#ifdef SYS_unlink
    {"unlink", SYS_unlink},
#endif
#ifdef SYS_rename
    {"rename", SYS_rename},
#endif
#ifdef SYS_creat
    {"creat", SYS_creat},
#endif
#ifdef SYS_chmod
    {"chmod", SYS_chmod},
#endif
#ifdef SYS_symlink
    {"symlink", SYS_symlink},
#endif
#ifdef SYS_link
    {"link", SYS_link},
#endif
#ifdef SYS_mknod
    {"mknod", SYS_mknod},
#endif
#ifdef SYS_readlink
    {"readlink", SYS_readlink},
#endif
};

static const char *const ELF_STATIC_SYSCALLS[] = {
    "read", "write", "readv", "writev", "close", "fstat", "lseek", "brk", "mmap", "munmap",
    "mprotect", "exit", "exit_group", "clock_gettime", "getrandom", "futex", "set_tid_address",
#ifdef SYS_arch_prctl
    "arch_prctl",
#endif
};

static const char *const LEAF_SYSCALLS[] = {
    "read", "write", "exit", "exit_group",
};

static int syscall_number(const char *name) {
  for (size_t i = 0; i < sizeof SYSCALL_NAMES / sizeof SYSCALL_NAMES[0]; i++) {
    if (strcmp(SYSCALL_NAMES[i].name, name) == 0) return SYSCALL_NAMES[i].nr;
  }
  return -1;
}

static const char *syscall_name_by_nr(int nr) {
  for (size_t i = 0; i < sizeof SYSCALL_NAMES / sizeof SYSCALL_NAMES[0]; i++) {
    if (SYSCALL_NAMES[i].nr == nr) return SYSCALL_NAMES[i].name;
  }
  return "unknown";
}

static int add_declared(const char *name, char *bad, size_t bad_size) {
  int nr = syscall_number(name);
  if (nr < 0) {
    snprintf(bad, bad_size, "%s", name);
    return -1;
  }
  for (int i = 0; i < g_declared_count; i++) {
    if (g_declared[i] == nr) return 0;
  }
  if (g_declared_count >= MAX_DECLARED) {
    snprintf(bad, bad_size, "list exceeds %d syscalls", MAX_DECLARED);
    return -1;
  }
  g_declared[g_declared_count++] = nr;
  return 0;
}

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

/* T5 networking syscalls (exact match to guest-exec.c). */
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
      return 1;
    default:
      return 0;
  }
}

static int declared_has_net_syscall(void) {
  for (int i = 0; i < g_declared_count; i++) {
    if (is_net_syscall(g_declared[i])) return 1;
  }
  return 0;
}

static int declared_has_socketpair_syscall(void) {
#ifdef SYS_socketpair
  for (int i = 0; i < g_declared_count; i++) {
    if (g_declared[i] == SYS_socketpair) return 1;
  }
#endif
  return 0;
}

static int is_fs_open_syscall(int nr) {
  switch (nr) {
#ifdef SYS_open
    case SYS_open:
#endif
    case SYS_openat:
      return 1;
    default:
      return 0;
  }
}

static int write_proc_text(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  size_t len = strlen(text);
  ssize_t n = write(fd, text, len);
  int saved = errno;
  close(fd);
  errno = saved;
  return (n == (ssize_t)len) ? 0 : -1;
}

static int write_id_map(uid_t uid, gid_t gid) {
  char line[64];
  (void)write_proc_text("/proc/self/setgroups", "deny");
  snprintf(line, sizeof line, "%u %u 1\n", (unsigned)uid, (unsigned)uid);
  if (write_proc_text("/proc/self/uid_map", line) != 0) return -1;
  snprintf(line, sizeof line, "%u %u 1\n", (unsigned)gid, (unsigned)gid);
  if (write_proc_text("/proc/self/gid_map", line) != 0) return -1;
  return 0;
}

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

/* Fail-closed Landlock deny-all: refuses execution if the kernel lacks Landlock (abi < 1)
 * OR if ruleset creation/restriction fails, matching guest-exec.c's strict isolation rule. */
static int install_strict_landlock_deny_all(void) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 1) return -1;
  return guest_landlock_deny_all();
}

/* ---- Shared helpers --------------------------------------------------- */

static int parse_u64(const char *s, uint64_t *out) {
  if (s == NULL || *s == '\0') return -1;
  char *end = NULL;
  errno = 0;
  int base = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : 10;
  unsigned long long v = strtoull(s, &end, base);
  if (errno != 0 || end == s || *end != '\0') return -1;
  *out = (uint64_t)v;
  return 0;
}

static void json_str(const char *s) {
  putchar('"');
  for (const unsigned char *p = (const unsigned char *)s; p != NULL && *p != '\0'; p++) {
    unsigned char c = *p;
    if (c == '"') fputs("\\\"", stdout);
    else if (c == '\\') fputs("\\\\", stdout);
    else if (c == '\n') fputs("\\n", stdout);
    else if (c == '\r') fputs("\\r", stdout);
    else if (c == '\t') fputs("\\t", stdout);
    else if (c < 0x20) printf("\\u%04x", (unsigned)c);
    else putchar((int)c);
  }
  putchar('"');
}

static void json_hex(const uint8_t *buf, size_t len) {
  putchar('"');
  for (size_t i = 0; i < len; i++) printf("%02x", (unsigned)buf[i]);
  putchar('"');
}

static int fail(int exit_code, const char *err, const char *detail) {
  fputs("{\"ok\":false,\"error\":", stdout);
  json_str(err);
  fputs(",\"detail\":", stdout);
  json_str(detail != NULL ? detail : "");
  fputs("}\n", stdout);
  return exit_code;
}

static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int read_regular_file_bounded(const char *path, size_t max_bytes, uint8_t **buf_out, size_t *len_out) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > max_bytes) {
    close(fd);
    return -1;
  }
  size_t cap = (size_t)st.st_size;
  uint8_t *buf = (uint8_t *)malloc(cap > 0 ? cap : 1);
  if (buf == NULL) {
    close(fd);
    return -1;
  }
  size_t got = 0;
  while (got < cap) {
    ssize_t n = read(fd, buf + got, cap - got);
    if (n < 0) {
      if (errno == EINTR) continue;
      free(buf);
      close(fd);
      return -1;
    }
    if (n == 0) break;
    got += (size_t)n;
  }
  close(fd);
  *buf_out = buf;
  *len_out = got;
  return 0;
}

static const char *const RUNTIME_LIBC_DEBUG_SYSCALLS[] = {
    "read", "write", "readv", "writev", "pread64", "pwrite64", "openat", "close", "lseek", "fstat",
    "dup", "dup2", "dup3", "fcntl", "newfstatat",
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
    "sched_yield", "getpid", "gettid",
    "getuid", "geteuid", "getgid", "getegid", "tgkill",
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

static int declare_syscalls(const char *spec, int allow_path_meta, int allow_create, int allow_runtime_libc, char *bad, size_t bad_size) {
  g_declared_count = 0;
  g_is_runtime_profile = 0;
  g_allow_multithread = 0;
  if (allow_runtime_libc && spec != NULL && strcmp(spec, "runtime-libc") == 0) {
    g_is_runtime_profile = 1;
    for (size_t i = 0; i < sizeof RUNTIME_LIBC_DEBUG_SYSCALLS / sizeof RUNTIME_LIBC_DEBUG_SYSCALLS[0]; i++) {
      if (add_declared(RUNTIME_LIBC_DEBUG_SYSCALLS[i], bad, bad_size) != 0) return -1;
    }
    return 0;
  }
  if (allow_runtime_libc && spec != NULL && strcmp(spec, "runtime-libc-threads") == 0) {
    static const char *const THREAD_DEBUG_EXTRAS[] = {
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
    for (size_t i = 0; i < sizeof RUNTIME_LIBC_DEBUG_SYSCALLS / sizeof RUNTIME_LIBC_DEBUG_SYSCALLS[0]; i++) {
      if (add_declared(RUNTIME_LIBC_DEBUG_SYSCALLS[i], bad, bad_size) != 0) return -1;
    }
    for (size_t i = 0; i < sizeof THREAD_DEBUG_EXTRAS / sizeof THREAD_DEBUG_EXTRAS[0]; i++) {
      if (add_declared(THREAD_DEBUG_EXTRAS[i], bad, bad_size) != 0) return -1;
    }
    return 0;
  }
  if (spec == NULL || strcmp(spec, "elf-static") == 0) {
    for (size_t i = 0; i < sizeof ELF_STATIC_SYSCALLS / sizeof ELF_STATIC_SYSCALLS[0]; i++) {
      if (add_declared(ELF_STATIC_SYSCALLS[i], bad, bad_size) != 0) return -1;
    }
    build_filter(allow_path_meta, allow_create, 0);
    return 0;
  }
  if (strcmp(spec, "leaf") == 0 || strcmp(spec, "leaf-v1") == 0) {
    for (size_t i = 0; i < sizeof LEAF_SYSCALLS / sizeof LEAF_SYSCALLS[0]; i++) {
      if (add_declared(LEAF_SYSCALLS[i], bad, bad_size) != 0) return -1;
    }
    build_filter(allow_path_meta, allow_create, 0);
    return 0;
  }
  char copy[2048];
  if (strlen(spec) >= sizeof copy) {
    snprintf(bad, bad_size, "syscall list too long");
    return -1;
  }
  snprintf(copy, sizeof copy, "%s", spec);
  char *save = NULL;
  for (char *tok = strtok_r(copy, ", \t", &save); tok != NULL; tok = strtok_r(NULL, ", \t", &save)) {
    if (strcmp(tok, "clone") == 0 || strcmp(tok, "clone3") == 0) {
      snprintf(bad, bad_size, "multithread-unsupported:%s", tok);
      return -3;
    }
    if (add_declared(tok, bad, bad_size) != 0) return -1;
  }
  /* guest-debug mounts no fixture/output directory; refuse open/openat/fs-mutation syscalls fail-closed
   * so no guest can ever open host paths even on kernels with degraded filesystem isolation. */
  for (int i = 0; i < g_declared_count; i++) {
    int nr = g_declared[i];
    if (is_fs_open_syscall(nr) || is_fs_create_syscall(nr) || is_path_metadata_syscall(nr)) {
      snprintf(bad, bad_size, "fs-isolation-unavailable:%s", syscall_name_by_nr(nr));
      return -2;
    }
  }
  build_filter(allow_path_meta, allow_create, 0);
  return 0;
}

/* ---- ELF64 static/PIE loader ------------------------------------------ */

typedef struct {
  uint64_t base;
  uint64_t size;
  uint64_t file_offset;
  int prot;
  char name[32];
} debug_region;

/* Read the current process's exact virtual memory size (bytes) from /proc/self/statm. */
static int read_self_vm_bytes(uint64_t *vm_bytes_out) {
  int fd = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  char buf[128];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = '\0';
  char *end = NULL;
  errno = 0;
  unsigned long long pages = strtoull(buf, &end, 10);
  if (errno != 0 || end == buf || pages == 0) return -1;
  uint64_t pg = GUEST_PAGE_BYTES;
  if (pages > UINT64_MAX / pg) return -1;
  *vm_bytes_out = (uint64_t)pages * pg;
  return 0;
}

typedef struct {
  uint64_t entry;
  uint64_t load_bias;
  uint64_t sp_init;
  uint64_t total_mapped_bytes;
  debug_region regions[MAX_REGIONS];
  int region_count;
  char setup_error[64];
} loaded_elf;

static int map_elf_in_child(const uint8_t *elf, size_t elf_len, size_t stack_size, uint64_t rss_bytes,
                            int guest_argc, const char *const *guest_argv, loaded_elf *out,
                            const char **err_code) {
  memset(out, 0, sizeof *out);
  if (elf_len < sizeof(Elf64_Ehdr)) {
    *err_code = "elf-truncated";
    return -1;
  }
  const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
      eh->e_ident[EI_DATA] != ELFDATA2LSB) {
    *err_code = "elf-bad-header";
    return -1;
  }
  if (eh->e_machine != GUEST_ELF_MACHINE) {
    *err_code = "elf-wrong-arch";
    return -1;
  }
  if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN) {
    *err_code = "elf-unsupported-type";
    return -1;
  }
  if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0 || eh->e_phnum > 32) {
    *err_code = "elf-bad-phdr";
    return -1;
  }
  uint64_t ph_end = eh->e_phoff + (uint64_t)eh->e_phnum * (uint64_t)eh->e_phentsize;
  if (ph_end > elf_len) {
    *err_code = "elf-truncated";
    return -1;
  }

  uint64_t load_bias = (eh->e_type == ET_DYN) ? PIE_LOAD_BASE : 0;
  out->load_bias = load_bias;
  out->entry = eh->e_entry + load_bias;

  const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(elf + eh->e_phoff);

  /* Pass 1: Validate every PT_LOAD segment and enforce total PT_LOAD/BSS + stack memory budget
   * BEFORE mapping a single page, preventing pre-RLIMIT_AS memory exhaustion. */
  uint64_t total_mapped_bytes = (uint64_t)stack_size + GUEST_PAGE_BYTES;
  uint64_t max_budget = (rss_bytes > 0) ? rss_bytes : (256ULL * 1024 * 1024);
  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    const Elf64_Phdr *ph = &phdrs[i];
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    if ((ph->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
      *err_code = "elf-wx-segment";
      return -1;
    }
    if (ph->p_filesz > ph->p_memsz || ph->p_offset > elf_len || ph->p_filesz > elf_len - ph->p_offset) {
      *err_code = "elf-bad-segment";
      return -1;
    }
    if (ph->p_vaddr > UINT64_MAX - load_bias) {
      *err_code = "elf-bad-segment";
      return -1;
    }
    uint64_t vaddr = ph->p_vaddr + load_bias;
    uint64_t page_start = vaddr & ~(GUEST_PAGE_BYTES - 1ULL);
    uint64_t page_off = vaddr - page_start;
    if (ph->p_memsz > UINT64_MAX - page_off - GUEST_PAGE_BYTES) {
      *err_code = "memory-limit-exceeded";
      return -1;
    }
    uint64_t map_len = ((page_off + ph->p_memsz + GUEST_PAGE_BYTES - 1ULL) & ~(GUEST_PAGE_BYTES - 1ULL));
    if (map_len == 0 || map_len > max_budget || total_mapped_bytes > max_budget - map_len) {
      *err_code = "memory-limit-exceeded";
      return -1;
    }
    total_mapped_bytes += map_len;
  }
  if (total_mapped_bytes > max_budget) {
    *err_code = "memory-limit-exceeded";
    return -1;
  }
  out->total_mapped_bytes = total_mapped_bytes;

  /* Pass 2: Map verified segments (RLIMIT_AS is already active before map_elf_in_child is entered). */
  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    const Elf64_Phdr *ph = &phdrs[i];
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    uint64_t vaddr = ph->p_vaddr + load_bias;
    uint64_t page_start = vaddr & ~(GUEST_PAGE_BYTES - 1ULL);
    uint64_t page_off = vaddr - page_start;
    uint64_t map_len = ((page_off + ph->p_memsz + GUEST_PAGE_BYTES - 1ULL) & ~(GUEST_PAGE_BYTES - 1ULL));
    void *mapped = mmap((void *)(uintptr_t)page_start, (size_t)map_len, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapped == MAP_FAILED) {
      *err_code = "elf-mmap-failed";
      return -1;
    }
    if (ph->p_filesz > 0) {
      memcpy((uint8_t *)mapped + page_off, elf + ph->p_offset, (size_t)ph->p_filesz);
    }
    int prot = 0;
    if (ph->p_flags & PF_R) prot |= PROT_READ;
    if (ph->p_flags & PF_W) prot |= PROT_WRITE;
    if (ph->p_flags & PF_X) prot |= PROT_EXEC;
    if (mprotect(mapped, (size_t)map_len, prot) != 0) {
      *err_code = "elf-mprotect-failed";
      return -1;
    }
    if (out->region_count < MAX_REGIONS) {
      debug_region *r = &out->regions[out->region_count++];
      r->base = page_start;
      r->size = map_len;
      r->file_offset = ph->p_offset >= page_off ? ph->p_offset - page_off : 0;
      r->prot = prot;
      snprintf(r->name, sizeof r->name, "load%u", (unsigned)i);
    }
  }

  /* Map guarded stack with bottom guard page. */
  size_t total_stack = stack_size + (size_t)GUEST_PAGE_BYTES;
  void *stack_map = mmap(NULL, total_stack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (stack_map == MAP_FAILED) {
    *err_code = "stack-mmap-failed";
    return -1;
  }
  (void)mprotect(stack_map, (size_t)GUEST_PAGE_BYTES, PROT_NONE);
  uint8_t *stack_top = (uint8_t *)stack_map + total_stack;
  if (out->region_count < MAX_REGIONS) {
    debug_region *r = &out->regions[out->region_count++];
    r->base = (uint64_t)(uintptr_t)stack_map + GUEST_PAGE_BYTES;
    r->size = (uint64_t)stack_size;
    r->file_offset = 0;
    r->prot = PROT_READ | PROT_WRITE;
    snprintf(r->name, sizeof r->name, "stack");
  }

  /* Populate SysV/AAPCS64 initial stack: argc, argv[], NULL, envp(NULL), auxv(AT_NULL). */
  uint64_t arg_addrs[MAX_ARGV];
  int argc = guest_argc > 0 ? guest_argc : 1;
  if (argc > MAX_ARGV) argc = MAX_ARGV;
  uint8_t *sp = stack_top;
  for (int i = argc - 1; i >= 0; i--) {
    const char *s = (guest_argc > 0) ? guest_argv[i] : "guest";
    size_t slen = strlen(s) + 1;
    sp -= slen;
    memcpy(sp, s, slen);
    arg_addrs[i] = (uint64_t)(uintptr_t)sp;
  }
  sp = (uint8_t *)((uintptr_t)sp & ~(uintptr_t)15);
  size_t words = 1 + (size_t)argc + 1 + 1 + 2; /* argc + argv + NULL + envp NULL + AT_NULL(0,0) */
  if ((words & 1) != 0) {
    sp -= 8;
    *(uint64_t *)sp = 0;
  }
  sp -= 8; *(uint64_t *)sp = 0; /* AT_NULL val */
  sp -= 8; *(uint64_t *)sp = AT_NULL;
  sp -= 8; *(uint64_t *)sp = 0; /* envp terminator */
  sp -= 8; *(uint64_t *)sp = 0; /* argv terminator */
  for (int i = argc - 1; i >= 0; i--) {
    sp -= 8;
    *(uint64_t *)sp = arg_addrs[i];
  }
  sp -= 8;
  *(uint64_t *)sp = (uint64_t)argc;
  out->sp_init = (uint64_t)(uintptr_t)sp;
  return 0;
}

/* ---- Read-only PTRACE_PEEKDATA helper (NEVER writes guest memory!) ---- */

static size_t peek_guest_bytes(pid_t pid, uint64_t addr, uint8_t *dst, size_t len) {
  if (len == 0) return 0;
  size_t done = 0;
  while (done < len) {
    uint64_t cur = addr + done;
    uint64_t aligned = cur & ~7ULL;
    size_t off = (size_t)(cur - aligned);
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, NULL);
    if (word == -1 && errno != 0) break;
    uint8_t tmp[8];
    memcpy(tmp, &word, 8);
    size_t take = 8 - off;
    if (take > len - done) take = len - done;
    memcpy(dst + done, tmp + off, take);
    done += take;
  }
  return done;
}

/* ---- Debug configuration & recording ---------------------------------- */

typedef struct {
  uint64_t addr;
  size_t len;
  uint8_t data[MAX_PEEK_BYTES];
  size_t read_len;
} peek_req;

typedef struct {
  char kind[24];
  uint64_t pc;
  uint64_t sp;
  int slot;
  uint64_t hit_count;
  int syscall_nr;
  uint64_t args[6];
  int64_t ret_val;
} debug_event;

typedef struct {
  uint64_t pc;
  uint64_t regs[GUEST_NGREGS];
} debug_step;

static int parse_break_spec(const char *v, uint64_t *addr_out, uint64_t *hit_out) {
  const char *at = strchr(v, '@');
  char addr_buf[64];
  *hit_out = 1;
  if (at != NULL) {
    size_t alen = (size_t)(at - v);
    if (alen == 0 || alen >= sizeof addr_buf) return -1;
    memcpy(addr_buf, v, alen);
    addr_buf[alen] = '\0';
    const char *h = at + 1;
    if (strncmp(h, "hit", 3) == 0) h += 3;
    if (parse_u64(h, hit_out) != 0 || *hit_out < 1) return -1;
    return parse_u64(addr_buf, addr_out);
  }
  return parse_u64(v, addr_out);
}

static int parse_watch_spec(const char *v, hw_slot *slot) {
  const char *c1 = strchr(v, ':');
  if (c1 == NULL) return -1;
  const char *c2 = strchr(c1 + 1, ':');
  if (c2 == NULL) return -1;
  char a_buf[64], l_buf[32];
  size_t al = (size_t)(c1 - v);
  size_t ll = (size_t)(c2 - (c1 + 1));
  if (al == 0 || al >= sizeof a_buf || ll == 0 || ll >= sizeof l_buf) return -1;
  memcpy(a_buf, v, al); a_buf[al] = '\0';
  memcpy(l_buf, c1 + 1, ll); l_buf[ll] = '\0';
  uint64_t addr = 0, len = 0;
  if (parse_u64(a_buf, &addr) != 0 || parse_u64(l_buf, &len) != 0) return -1;
  if (len != 1 && len != 2 && len != 4 && len != 8) return -1;
  const char *acc = c2 + 1;
  int kind = 0;
  if (strcmp(acc, "w") == 0) kind = 2;
  else if (strcmp(acc, "rw") == 0 || strcmp(acc, "r") == 0) kind = 3;
  else return -1;
  slot->addr = addr;
  slot->image_off = 0;
  slot->kind = kind;
  slot->len = (int)len;
  slot->relative = 0;
  return 0;
}

static int parse_peek_spec(const char *v, peek_req *req) {
  const char *c = strchr(v, ':');
  if (c == NULL) return -1;
  char a_buf[64];
  size_t al = (size_t)(c - v);
  if (al == 0 || al >= sizeof a_buf) return -1;
  memcpy(a_buf, v, al); a_buf[al] = '\0';
  uint64_t addr = 0, len = 0;
  if (parse_u64(a_buf, &addr) != 0 || parse_u64(c + 1, &len) != 0 || len < 1) return -1;
  if (len > MAX_PEEK_BYTES) return -2;
  req->addr = addr;
  req->len = (size_t)len;
  req->read_len = 0;
  return 0;
}

static void drain_fd(int fd, uint8_t **buf, size_t *len, size_t cap, int *trunc) {
  if (fd < 0) return;
  uint8_t tmp[4096];
  for (;;) {
    ssize_t n = read(fd, tmp, sizeof tmp);
    if (n <= 0) break;
    size_t want = (size_t)n;
    if (*len < cap) {
      size_t take = cap - *len;
      if (take > want) take = want;
      uint8_t *nb = (uint8_t *)realloc(*buf, *len + take);
      if (nb != NULL) {
        *buf = nb;
        memcpy(*buf + *len, tmp, take);
        *len += take;
      }
      if (take < want) *trunc = 1;
    } else {
      *trunc = 1;
    }
  }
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

static int is_allowed_dbg_dynamic_interp(const char *interp) {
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

static int dbg_set_regs(pid_t pid, const guest_regs_t *regs) {
#if defined(__x86_64__)
  return ptrace(PTRACE_SETREGS, pid, NULL, (void *)regs);
#elif defined(__aarch64__)
  struct iovec iov = { (void *)regs, sizeof *regs };
  return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_PRSTATUS, &iov);
#else
  (void)pid; (void)regs; return -1;
#endif
}

static int dbg_cancel_syscall_entry(pid_t pid, guest_regs_t *regs) {
#if defined(__x86_64__)
  regs->orig_rax = (unsigned long long)-1LL;
  return dbg_set_regs(pid, regs);
#elif defined(__aarch64__)
  (void)regs;
  int scno = -1;
  struct iovec iov = { &scno, sizeof scno };
  return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)NT_ARM_SYSTEM_CALL, &iov);
#else
  (void)pid; (void)regs; return -1;
#endif
}

static int dbg_set_syscall_ret(pid_t pid, int64_t ret_val) {
  guest_regs_t regs;
  if (guest_get_regs(pid, &regs) != 0) return -1;
#if defined(__x86_64__)
  regs.rax = (unsigned long long)ret_val;
#elif defined(__aarch64__)
  regs.regs[0] = (uint64_t)ret_val;
#endif
  return dbg_set_regs(pid, &regs);
}

static int install_dbg_dyn_pie_arch_seccomp(void) {
  /* Kernel-enforced arch lock + SECCOMP_RET_TRACE so EVERY syscall entry triggers
   * PTRACE_EVENT_SECCOMP even during PTRACE_SINGLESTEP (impossible to bypass by stepping).
   * Under opt-in runtime-libc-threads, return -ENOSYS directly in kernel for clone3 so
   * glibc transparently falls back to register-only clone(2) with zero user-memory TOCTOU. */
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

static int64_t read_dbg_child_ns_pid(pid_t pid) {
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

static int read_dbg_tracee_cstr(pid_t pid, uint64_t addr, char *out, size_t max_len) {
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

static int is_allowed_dbg_canonical_ro_path(const char *path) {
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

static char g_dbg_guard_heap_path[PATH_MAX];

static int resolve_dbg_sibling_guard_heap(char *out, size_t out_size) {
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

static int is_allowed_dbg_dyn_ro_path(const char *path) {
  if (path == NULL || path[0] != '/') return 0;
  if (strstr(path, "/..") != NULL || strstr(path, "../") != NULL) return 0;
  if (strcmp(path, "/proc/self/maps") == 0 || strcmp(path, "/proc/self/auxv") == 0) {
    return 1;
  }
  if (g_dbg_guard_heap_path[0] != '\0') {
    if (strcmp(path, "/libguest-guard-alloc.so") == 0) return 1;
    if (strcmp(path, g_dbg_guard_heap_path) == 0) {
      char resolved_gh[PATH_MAX];
      return realpath(path, resolved_gh) != NULL && strcmp(resolved_gh, g_dbg_guard_heap_path) == 0;
    }
  }
  if (!is_allowed_dbg_canonical_ro_path(path)) return 0;
  char resolved[PATH_MAX];
  if (realpath(path, resolved) != NULL) {
    return is_allowed_dbg_canonical_ro_path(resolved);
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

static int parse_dynamic_pie_meta(const uint8_t *elf, size_t elf_len, loaded_elf *out, const char **err_code) {
  memset(out, 0, sizeof *out);
  if (elf_len < sizeof(Elf64_Ehdr)) {
    *err_code = "elf-truncated";
    return -1;
  }
  const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
      eh->e_ident[EI_DATA] != ELFDATA2LSB) {
    *err_code = "elf-bad-header";
    return -1;
  }
  if (eh->e_machine != GUEST_ELF_MACHINE) {
    *err_code = "elf-wrong-arch";
    return -1;
  }
  if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN) {
    *err_code = "elf-unsupported-type";
    return -1;
  }
  if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0 || eh->e_phnum > 64) {
    *err_code = "elf-bad-phdr";
    return -1;
  }
  uint64_t ph_end = eh->e_phoff + (uint64_t)eh->e_phnum * (uint64_t)eh->e_phentsize;
  if (ph_end > elf_len) {
    *err_code = "elf-truncated";
    return -1;
  }
  const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(elf + eh->e_phoff);
  int have_load = 0, have_interp = 0;
  out->entry = eh->e_entry;
  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    const Elf64_Phdr *ph = &phdrs[i];
    if (ph->p_type == PT_INTERP) {
      if (ph->p_filesz < 2 || ph->p_filesz > 256 || ph->p_offset > elf_len ||
          ph->p_filesz > elf_len - ph->p_offset || elf[ph->p_offset] != '/' ||
          elf[ph->p_offset + ph->p_filesz - 1] != '\0' ||
          !is_allowed_dbg_dynamic_interp((const char *)(elf + ph->p_offset))) {
        *err_code = "elf-interpreter";
        return -1;
      }
      have_interp = 1;
    } else if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
      if ((ph->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
        *err_code = "elf-wx-segment";
        return -1;
      }
      if (ph->p_filesz > ph->p_memsz || ph->p_offset > elf_len || ph->p_filesz > elf_len - ph->p_offset) {
        *err_code = "elf-segment";
        return -1;
      }
      have_load = 1;
      if (out->region_count < MAX_REGIONS) {
        debug_region *rg = &out->regions[out->region_count++];
        rg->base = ph->p_vaddr & ~(GUEST_PAGE_BYTES - 1ULL);
        uint64_t page_off = ph->p_vaddr - rg->base;
        rg->size = (page_off + ph->p_memsz + GUEST_PAGE_BYTES - 1ULL) & ~(GUEST_PAGE_BYTES - 1ULL);
        rg->file_offset = ph->p_offset >= page_off ? ph->p_offset - page_off : 0;
        rg->prot = ((ph->p_flags & PF_R) ? PROT_READ : 0) | ((ph->p_flags & PF_W) ? PROT_WRITE : 0) |
                   ((ph->p_flags & PF_X) ? PROT_EXEC : 0);
        snprintf(rg->name, sizeof rg->name, "%s",
                 (ph->p_flags & PF_X) ? "text" : ((ph->p_flags & PF_W) ? "data" : "rodata"));
      }
    }
  }
  if (!have_load) {
    *err_code = "elf-segment";
    return -1;
  }
  if (!have_interp) {
    *err_code = "elf-no-interpreter";
    return -1;
  }
  return 0;
}

static uint64_t read_child_dyn_pie_base(pid_t pid) {
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/maps", (int)pid);
  FILE *f = fopen(path, "r");
  if (f == NULL) return 0;
  char line[512];
  uint64_t base = 0;
  while (fgets(line, sizeof line, f) != NULL) {
    if (strstr(line, "memfd:zero-dyn-pie") != NULL) {
      char *end = NULL;
      unsigned long long v = strtoull(line, &end, 16);
      if (end != line) {
        base = (uint64_t)v;
        break;
      }
    }
  }
  fclose(f);
  return base;
}

#define MAX_DBG_DYN_THREADS 16
#define MAX_DBG_DYN_TOTAL_CLONES 64

static int is_dbg_dyn_thread_clone_flags_allowed(uint64_t flags) {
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

static int is_dbg_dyn_madvise_allowed(uint64_t advice) {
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

static int read_dbg_tracee_bytes(pid_t pid, uint64_t addr, void *out, size_t len) {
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

static int debug_dyn_pie_syscall_allowed(pid_t pid, int64_t child_ns_pid,
                                         const int64_t *ns_tids, int ns_tid_count,
                                         int total_clones,
                                         const guest_regs_t *regs, int nr) {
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
  if (nr == SYS_sendmsg) {
    if (ns_tid_count > 1) return 0;
    uint64_t msg_ptr = 0;
#if defined(__x86_64__)
    msg_ptr = regs->rsi;
#elif defined(__aarch64__)
    msg_ptr = regs->regs[1];
#endif
    struct msghdr mh;
    if (read_dbg_tracee_bytes(pid, msg_ptr, &mh, sizeof mh) != 0) return 0;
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
  /* Once >1 thread exists in the address space, forbid all path-pointer syscalls fail-closed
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
    if ((flags & (uint64_t)(O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND)) != (uint64_t)O_RDONLY) return 0;
    char path_buf[PATH_MAX];
    if (read_dbg_tracee_cstr(pid, path_ptr, path_buf, sizeof path_buf) != 0) return 2;
    if (!is_allowed_dbg_dyn_ro_path(path_buf)) return 2;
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
    if (read_dbg_tracee_cstr(pid, path_ptr, path_buf, sizeof path_buf) != 0) return 2;
    if (path_buf[0] == '\0') {
      if ((nr != SYS_newfstatat
#ifdef SYS_statx
           && nr != SYS_statx
#endif
           ) || (at_flags & (uint64_t)AT_EMPTY_PATH) == 0) {
        return 2;
      }
    } else if (!is_allowed_dbg_dyn_ro_path(path_buf)) {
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
    if (read_dbg_tracee_cstr(pid, path_ptr, path_buf, sizeof path_buf) != 0) return 2;
    if (!is_allowed_dbg_dyn_ro_path(path_buf)) return 2;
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
    if (!is_dbg_dyn_madvise_allowed(advice)) return 0;
  }
#endif
  /* Opt-in in-process thread creation only (register-only clone(2); clone3 is turned into
   * -ENOSYS in kernel BPF and denied here as defense in depth). */
  if (nr == SYS_clone) {
    if (!g_allow_multithread || ns_tid_count >= MAX_DBG_DYN_THREADS || total_clones >= MAX_DBG_DYN_TOTAL_CLONES) {
      return 0;
    }
    uint64_t flags = 0;
#if defined(__x86_64__)
    flags = regs->rdi;
#elif defined(__aarch64__)
    flags = regs->regs[0];
#endif
    if (!is_dbg_dyn_thread_clone_flags_allowed(flags)) return 0;
  }
#ifdef SYS_clone3
  if (nr == SYS_clone3) {
    return 0;
  }
#endif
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
#ifdef SYS_access
    if (nr == SYS_access) {
      if (ns_tid_count > 1) return 0;
      char path_buf[PATH_MAX];
#if defined(__x86_64__)
      if (read_dbg_tracee_cstr(pid, regs->rdi, path_buf, sizeof path_buf) != 0) return 0;
      if (!is_allowed_dbg_dyn_ro_path(path_buf)) return 0;
#endif
      return 1;
    }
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

static int write_all_dbg(int fd, const uint8_t *buf, size_t len) {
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

int main(int argc, char **argv) {
  (void)STEP_NAMES;
#if GUEST_SUPPORTS_ENTRY_REGS
  (void)GUEST_ENTRY_REG_NAMES;
#endif
  (void)enter_guest;
  (void)guest_landlock_output_rights;
  (void)guest_net_parse_arg;
  (void)guest_net_bind_host_listener;
  (void)guest_net_spawn_relay;
  (void)guest_net_stop_relay;
  signal(SIGPIPE, SIG_IGN);

  const char *elf_path = NULL;
  const char *expected_code_sha256 = NULL;
  const char *stdin_path = NULL;
  const char *syscalls_spec = "elf-static";
  const char *guest_argv[MAX_ARGV];
  int guest_argc = 0;

  uint64_t timeout_ms = 5000;
  uint64_t cpu_ms = 5000;
  uint64_t rss_bytes = 256ULL * 1024 * 1024;
  size_t stdout_cap = 1024 * 1024;
  size_t stderr_cap = 262144;
  size_t stack_size = DEFAULT_STACK_SIZE;
  uint64_t max_steps = 0;
  uint64_t step_from_addr = 0;
  int step_from_set = 0;
  int step_from_relative = 0;
  int step_from_slot = -1;
  size_t stack_words_req = 16;
  int dynamic_pie_mode = 0;

  hw_config hw;
  memset(&hw, 0, sizeof hw);
  uint64_t hw_target_hits[GUEST_HW_SLOTS] = {1, 1, 1, 1};
  uint64_t hw_seen_hits[GUEST_HW_SLOTS] = {0, 0, 0, 0};

  int syscall_breaks[MAX_SYSCALL_BREAKS];
  int syscall_break_count = 0;

  peek_req peeks[MAX_PEEKS];
  int peek_count = 0;
  int allow_no_namespaces = 0;
  int guard_heap = 0;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "--allow-no-namespaces") == 0) {
      allow_no_namespaces = 1;
      continue;
    }
    if (strcmp(a, "--guard-heap") == 0) {
      guard_heap = 1;
      continue;
    }
    if (i + 1 >= argc) return fail(2, "usage", a);
    const char *v = argv[++i];
    if (strcmp(a, "--elf") == 0) elf_path = v;
    else if (strcmp(a, "--expected-code-sha256") == 0) {
      if (expected_code_sha256 != NULL || !guest_is_valid_sha256_hex(v)) {
        return fail(2, "usage", "--expected-code-sha256 must be a single 64-char lowercase hex SHA-256");
      }
      expected_code_sha256 = v;
    }
    else if (strcmp(a, "--elf-mode") == 0) {
      if (strcmp(v, "strict") == 0 || strcmp(v, "static-pie") == 0) dynamic_pie_mode = 0;
      else if (strcmp(v, "dynamic-pie") == 0) dynamic_pie_mode = 1;
      else return fail(2, "usage", v);
    }
    else if (strcmp(a, "--stdin") == 0) stdin_path = v;
    else if (strcmp(a, "--allow-syscalls") == 0) syscalls_spec = v;
    else if (strcmp(a, "--arg") == 0) {
      if (guest_argc >= MAX_ARGV) return fail(2, "usage", "too many --arg values");
      guest_argv[guest_argc++] = v;
    } else if (strcmp(a, "--timeout-ms") == 0) {
      if (parse_u64(v, &timeout_ms) != 0 || timeout_ms < 1) return fail(2, "usage", v);
    } else if (strcmp(a, "--cpu-ms") == 0) {
      if (parse_u64(v, &cpu_ms) != 0 || cpu_ms < 1) return fail(2, "usage", v);
    } else if (strcmp(a, "--rss-bytes") == 0) {
      if (parse_u64(v, &rss_bytes) != 0) return fail(2, "usage", v);
    } else if (strcmp(a, "--stdout-cap") == 0) {
      uint64_t c = 0;
      if (parse_u64(v, &c) != 0) return fail(2, "usage", v);
      stdout_cap = (size_t)c;
    } else if (strcmp(a, "--stderr-cap") == 0) {
      uint64_t c = 0;
      if (parse_u64(v, &c) != 0) return fail(2, "usage", v);
      stderr_cap = (size_t)c;
    } else if (strcmp(a, "--stack-bytes") == 0) {
      uint64_t s = 0;
      if (parse_u64(v, &s) != 0 || s < 4096 || s > 64ULL * 1024 * 1024) return fail(2, "usage", v);
      stack_size = (size_t)s;
    } else if (strcmp(a, "--break-va") == 0 || strcmp(a, "--break-offset") == 0) {
      if (hw.count >= GUEST_HW_SLOTS) return fail(2, "too-many-debug-slots", a);
      uint64_t addr = 0, hit = 1;
      if (parse_break_spec(v, &addr, &hit) != 0) return fail(2, "usage", v);
      int idx = hw.count++;
      hw.slot[idx].addr = addr;
      hw.slot[idx].image_off = addr;
      hw.slot[idx].kind = 1;
      hw.slot[idx].len = 1;
      hw.slot[idx].relative = (strcmp(a, "--break-offset") == 0) ? 1 : 0;
      hw_target_hits[idx] = hit;
    } else if (strcmp(a, "--watch-addr") == 0) {
      if (hw.count >= GUEST_HW_SLOTS) return fail(2, "too-many-debug-slots", a);
      hw_slot slot;
      memset(&slot, 0, sizeof slot);
      if (parse_watch_spec(v, &slot) != 0) return fail(2, "usage", v);
      if (slot.addr % (uint64_t)slot.len != 0) return fail(2, "watch-address-unaligned", v);
      hw.slot[hw.count++] = slot;
    } else if (strcmp(a, "--break-syscall") == 0) {
      if (syscall_break_count >= MAX_SYSCALL_BREAKS) return fail(2, "usage", "too many --break-syscall");
      int nr = syscall_number(v);
      if (nr < 0) {
        uint64_t raw = 0;
        if (parse_u64(v, &raw) != 0 || raw > 1024) return fail(2, "unknown-syscall", v);
        nr = (int)raw;
      }
      syscall_breaks[syscall_break_count++] = nr;
    } else if (strcmp(a, "--step-from") == 0 || strcmp(a, "--step-from-offset") == 0) {
      if (step_from_set) return fail(2, "usage", "duplicate --step-from");
      uint64_t addr = 0, hit = 1;
      if (parse_break_spec(v, &addr, &hit) != 0) return fail(2, "usage", v);
      if (hw.count >= GUEST_HW_SLOTS) return fail(2, "too-many-debug-slots", a);
      int is_rel = (strcmp(a, "--step-from-offset") == 0) ? 1 : 0;
      step_from_slot = hw.count++;
      step_from_addr = addr;
      step_from_set = 1;
      step_from_relative = is_rel;
      hw.slot[step_from_slot].addr = addr;
      hw.slot[step_from_slot].image_off = addr;
      hw.slot[step_from_slot].kind = 1;
      hw.slot[step_from_slot].len = 1;
      hw.slot[step_from_slot].relative = is_rel;
      hw_target_hits[step_from_slot] = hit;
    } else if (strcmp(a, "--max-steps") == 0) {
      if (parse_u64(v, &max_steps) != 0 || max_steps > MAX_DEBUG_STEPS) return fail(2, "usage", v);
    } else if (strcmp(a, "--peek") == 0) {
      if (peek_count >= MAX_PEEKS) return fail(2, "usage", "too many --peek specs");
      int rc = parse_peek_spec(v, &peeks[peek_count]);
      if (rc == -2) return fail(2, "peek-too-large", v);
      if (rc != 0) return fail(2, "usage", v);
      peek_count++;
    } else if (strcmp(a, "--stack-words") == 0) {
      uint64_t w = 0;
      if (parse_u64(v, &w) != 0 || w > MAX_STACK_WORDS) return fail(2, "usage", v);
      stack_words_req = (size_t)w;
    } else {
      return fail(2, "usage", a);
    }
  }

  if (elf_path == NULL) return fail(2, "usage", "--elf is required");
  if (guard_heap) {
    if (!dynamic_pie_mode) return fail(2, "usage", "--guard-heap requires --elf-mode dynamic-pie");
    if (resolve_dbg_sibling_guard_heap(g_dbg_guard_heap_path, sizeof g_dbg_guard_heap_path) != 0) {
      return fail(2, "guard-heap-unavailable", "libguest-guard-alloc.so not found beside guest-debug");
    }
  }
  (void)step_from_addr;
  (void)step_from_relative;

  char bad_sc[128];
  if (dynamic_pie_mode && syscalls_spec == NULL) {
    syscalls_spec = "runtime-libc";
  }
  int sc_rc = declare_syscalls(syscalls_spec, 0, 0, dynamic_pie_mode, bad_sc, sizeof bad_sc);
  if (sc_rc == -2) {
    return fail(2, "fs-isolation-unavailable", bad_sc);
  }
  if (sc_rc == -3) {
    return fail(2, "multithread-unsupported", bad_sc);
  }
  if (sc_rc != 0) {
    return fail(2, "unknown-syscall", bad_sc);
  }

  /* Enforce namespaces + isolated loopback netns (matching guest-exec.c).
   * Whenever any network syscall is admitted, CLONE_NEWNET + loopback + netns limits are MANDATORY
   * and fail closed if unavailable so the guest can never access the host network. */
  int needs_net = declared_has_net_syscall();
  int needs_socket_kmem = needs_net || declared_has_socketpair_syscall();
  uint64_t nofile_limit = needs_socket_kmem ? (uint64_t)GUEST_NET_DEFAULT_FDS : 64ULL;
  uint64_t effective_rss_bytes = (rss_bytes > 0) ? rss_bytes : (256ULL * 1024 * 1024);
  if (needs_socket_kmem) {
    uint64_t net_kmem_reserve = guest_net_worst_case_socket_bytes(nofile_limit);
    if (effective_rss_bytes <= net_kmem_reserve ||
        effective_rss_bytes - net_kmem_reserve < GUEST_NET_MIN_USER_RSS_BYTES) {
      return fail(2, "memory-budget-too-small",
                  "guest memory budget too small to reserve worst-case kernel socket buffers without a memory cgroup");
    }
    effective_rss_bytes -= net_kmem_reserve;
  }
  uid_t orig_uid = getuid();
  gid_t orig_gid = getgid();
  unsigned long ns_flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWPID;
  /* Keep userns + RO chroot whenever unprivileged userns + uid_map actually works (even when
   * Landlock is also available). Under --allow-no-namespaces on hosts where AppArmor allows
   * unshare(CLONE_NEWUSER) but denies uid_map/execveat(memfd), skip unshare and rely on Landlock
   * + ptrace path confinement instead of entering an unmapped userns. */
  int want_ns = (!allow_no_namespaces || needs_net ||
                 (dynamic_pie_mode && probe_userns_idmap_usable(orig_uid, orig_gid)));
  int namespaces = want_ns ? (syscall(SYS_unshare, ns_flags) == 0) : 0;
  int id_map_ok = namespaces && (write_id_map(orig_uid, orig_gid) == 0);
  if (!namespaces && !allow_no_namespaces) {
    return fail(2, "namespaces-unavailable", "the guest needs unprivileged namespaces");
  }
  char dbg_root_buf[2048];
  dbg_root_buf[0] = '\0';
  const char *dbg_root_dir = NULL;
  if (dynamic_pie_mode && namespaces && id_map_ok) {
    snprintf(dbg_root_buf, sizeof dbg_root_buf, "/tmp/zerolang-dbg-root-XXXXXX");
    if (mkdtemp(dbg_root_buf) != NULL) {
      chmod(dbg_root_buf, 0755);
      dbg_root_dir = dbg_root_buf;
    }
  }
  if (needs_net) {
    if (!namespaces || !id_map_ok || guest_net_bring_up_lo() != 0) {
      return fail(2, "net-loopback-unavailable", "net syscalls require isolated CLONE_NEWNET loopback namespace");
    }
    if (guest_net_apply_netns_limits() != 0) {
      return fail(2, "net-limits-unavailable", "failed to enforce per-netns TCP socket buffer and backlog limits");
    }
  }

  uint8_t *elf_buf = NULL;
  size_t elf_len = 0;
  if (read_regular_file_bounded(elf_path, MAX_ELF_BYTES, &elf_buf, &elf_len) != 0) {
    return fail(2, "elf-unreadable", elf_path);
  }
  if (expected_code_sha256 != NULL &&
      !guest_sha256_matches_hex(elf_buf, elf_len, expected_code_sha256)) {
    free(elf_buf);
    return fail(1, "code-sha256-mismatch",
                "helper private buffer SHA-256 does not match --expected-code-sha256");
  }

  uint8_t *stdin_buf = NULL;
  size_t stdin_len = 0;
  if (stdin_path != NULL && stdin_path[0] != '\0') {
    if (read_regular_file_bounded(stdin_path, MAX_STDIN_BYTES, &stdin_buf, &stdin_len) != 0) {
      free(elf_buf);
      return fail(2, "stdin-unreadable", stdin_path);
    }
  }

  /* Shared metadata page so child reports ELF load bias & region table before going read-only. */
  loaded_elf *shared = (loaded_elf *)mmap(NULL, sizeof(loaded_elf), PROT_READ | PROT_WRITE,
                                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED) {
    free(elf_buf);
    free(stdin_buf);
    return fail(2, "setup", "mmap shared failed");
  }
  memset(shared, 0, sizeof *shared);

  loaded_elf dyn_meta;
  memset(&dyn_meta, 0, sizeof dyn_meta);
  int dyn_mfd = -1;
  if (dynamic_pie_mode) {
    const char *dyn_err = "elf-load";
    if (parse_dynamic_pie_meta(elf_buf, elf_len, &dyn_meta, &dyn_err) != 0) {
      free(elf_buf);
      free(stdin_buf);
      return fail(2, dyn_err, elf_path);
    }
    dyn_mfd = (int)syscall(SYS_memfd_create, "zero-dyn-pie", MFD_CLOEXEC);
    if (dyn_mfd < 0 || write_all_dbg(dyn_mfd, elf_buf, elf_len) != 0 || lseek(dyn_mfd, 0, SEEK_SET) < 0) {
      if (dyn_mfd >= 0) close(dyn_mfd);
      free(elf_buf);
      free(stdin_buf);
      return fail(2, "setup", "memfd_create elf failed");
    }
  }

  int in_pipe[2] = {-1, -1}, out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
  if (pipe2(in_pipe, O_CLOEXEC) != 0 || pipe2(out_pipe, O_CLOEXEC) != 0 || pipe2(err_pipe, O_CLOEXEC) != 0) {
    return fail(2, "setup", "pipe2 failed");
  }

  pid_t child = fork();
  if (child < 0) return fail(2, "setup", "fork failed");

  if (child == 0) {
    (void)setpgid(0, 0);
    dup2(in_pipe[0], STDIN_FILENO);
    dup2(out_pipe[1], STDOUT_FILENO);
    dup2(err_pipe[1], STDERR_FILENO);
    close(in_pipe[0]); close(in_pipe[1]);
    close(out_pipe[0]); close(out_pipe[1]);
    close(err_pipe[0]); close(err_pipe[1]);

    free(stdin_buf);
    stdin_buf = NULL;

    if (dynamic_pie_mode) {
      if (dyn_mfd != 3) {
        if (dup2(dyn_mfd, 3) < 0) _exit(121);
        close(dyn_mfd);
        dyn_mfd = 3;
      }
      (void)fcntl(dyn_mfd, F_SETFD, FD_CLOEXEC);
      (void)personality(ADDR_NO_RANDOMIZE);
      struct rlimit rl;
      rl.rlim_cur = rl.rlim_max = 0;
      (void)setrlimit(RLIMIT_CORE, &rl);
      uint64_t cpu_secs = (cpu_ms + 999ULL) / 1000ULL;
      if (cpu_secs < 1) cpu_secs = 1;
      rl.rlim_cur = cpu_secs;
      rl.rlim_max = cpu_secs + 1;
      (void)setrlimit(RLIMIT_CPU, &rl);
      uint64_t dyn_as = effective_rss_bytes;
      rl.rlim_cur = rl.rlim_max = dyn_as;
      if (setrlimit(RLIMIT_AS, &rl) != 0) _exit(125);
      if (stack_size > 0) {
        rl.rlim_cur = rl.rlim_max = (rlim_t)stack_size;
        (void)setrlimit(RLIMIT_STACK, &rl);
      }
      rl.rlim_cur = rl.rlim_max = nofile_limit < 64u ? 64u : nofile_limit;
      (void)setrlimit(RLIMIT_NOFILE, &rl);
      char effective_dbg_guard_path[PATH_MAX];
      effective_dbg_guard_path[0] = '\0';
      if (g_dbg_guard_heap_path[0] != '\0') {
        snprintf(effective_dbg_guard_path, sizeof effective_dbg_guard_path, "%s", g_dbg_guard_heap_path);
      }
      int dbg_root_ok = 0;
      if (dbg_root_dir != NULL) {
        if (guest_dyn_pie_enter_ro_chroot(
                dbg_root_dir, g_dbg_guard_heap_path, effective_dbg_guard_path, sizeof effective_dbg_guard_path) == 0) {
          dbg_root_ok = 1;
        }
      }
      if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(124);
      raise(SIGSTOP);
      /* Parent has now attached PTRACE_O_TRACESECCOMP; lock NO_NEW_PRIVS + Landlock + seccomp-trace before execveat. */
      if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(122);
      int dbg_fs_ok = (guest_landlock_dyn_pie_ro_libs(effective_dbg_guard_path) == 0);
      if (!dbg_root_ok && !dbg_fs_ok) _exit(123);
      if (install_dbg_dyn_pie_arch_seccomp() != 0) _exit(125);
      char *dyn_argv[MAX_ARGV + 2];
      dyn_argv[0] = (char *)"guest";
      for (int ai = 0; ai < guest_argc && ai < MAX_ARGV; ai++) {
        dyn_argv[ai + 1] = (char *)guest_argv[ai];
      }
      dyn_argv[1 + (guest_argc < MAX_ARGV ? guest_argc : MAX_ARGV)] = NULL;
      char preload_env[PATH_MAX + 16];
      char *dyn_envp[2] = {NULL, NULL};
      if (effective_dbg_guard_path[0] != '\0') {
        int pn = snprintf(preload_env, sizeof preload_env, "LD_PRELOAD=%s", effective_dbg_guard_path);
        if (pn <= 0 || (size_t)pn >= sizeof preload_env) _exit(125);
        dyn_envp[0] = preload_env;
      }
#ifdef SYS_execveat
      syscall(SYS_execveat, dyn_mfd, "", dyn_argv, dyn_envp, AT_EMPTY_PATH);
#endif
      _exit(125);
    }

    /* Apply RLIMIT_CORE, RLIMIT_CPU, RLIMIT_NOFILE, and exact RLIMIT_AS = measured_baseline + budget
     * BEFORE mapping any ELF segments (no fixed floor), and tighten again after freeing elf_buf. */
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);
    uint64_t cpu_secs = (cpu_ms + 999ULL) / 1000ULL;
    if (cpu_secs < 1) cpu_secs = 1;
    rl.rlim_cur = cpu_secs;
    rl.rlim_max = cpu_secs + 1;
    (void)setrlimit(RLIMIT_CPU, &rl);
    rl.rlim_cur = rl.rlim_max = nofile_limit;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
      snprintf(shared->setup_error, sizeof shared->setup_error, "nofile-limit-unavailable");
      _exit(121);
    }

    uint64_t guest_budget = effective_rss_bytes;
    uint64_t min_budget = (uint64_t)stack_size + 2ULL * GUEST_PAGE_BYTES;
    if (guest_budget < min_budget) {
      snprintf(shared->setup_error, sizeof shared->setup_error, "memory-limit-exceeded");
      _exit(121);
    }
    uint64_t baseline_vm = 0;
    if (read_self_vm_bytes(&baseline_vm) != 0 || baseline_vm > UINT64_MAX - guest_budget) {
      snprintf(shared->setup_error, sizeof shared->setup_error, "memory-limit-unavailable");
      _exit(121);
    }
    uint64_t pre_as_lim = baseline_vm + guest_budget;
    rl.rlim_cur = rl.rlim_max = pre_as_lim;
    if (setrlimit(RLIMIT_AS, &rl) != 0) {
      snprintf(shared->setup_error, sizeof shared->setup_error, "memory-limit-unavailable");
      _exit(121);
    }

    const char *load_err = "elf-load";
    loaded_elf le;
    if (map_elf_in_child(elf_buf, elf_len, stack_size, guest_budget, guest_argc, guest_argv, &le, &load_err) != 0) {
      snprintf(shared->setup_error, sizeof shared->setup_error, "%s", load_err);
      _exit(121);
    }
    free(elf_buf);
    elf_buf = NULL;
    memcpy(shared, &le, sizeof le);
    (void)mprotect(shared, sizeof *shared, PROT_READ);

    /* Tighten RLIMIT_AS to current VmSize + remaining guest budget (never exceeding pre_as_lim). */
    uint64_t post_vm = 0;
    if (read_self_vm_bytes(&post_vm) == 0) {
      uint64_t remaining = guest_budget > le.total_mapped_bytes ? (guest_budget - le.total_mapped_bytes) : 0;
      uint64_t tight_lim = (post_vm <= UINT64_MAX - remaining) ? (post_vm + remaining) : pre_as_lim;
      if (tight_lim < pre_as_lim) {
        rl.rlim_cur = rl.rlim_max = tight_lim;
        (void)setrlimit(RLIMIT_AS, &rl);
      }
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(122);
    if (install_strict_landlock_deny_all() != 0) _exit(123);

    if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(124);
    struct sock_fprog prog = {.len = g_filter_len, .filter = g_filter};
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) _exit(125);

    enter_program(le.entry, le.sp_init);
  }

  /* Parent supervisor: start deadline BEFORE feeding stdin non-blockingly so oversized stdin
   * (> pipe buffer) can never deadlock before the child is resumed and timed. */
  close(in_pipe[0]);
  close(out_pipe[1]);
  close(err_pipe[1]);
  (void)fcntl(in_pipe[1], F_SETFL, O_NONBLOCK);
  (void)fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
  (void)fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

  int stdin_fd = in_pipe[1];
  size_t stdin_sent = 0;
  if (stdin_len == 0) {
    close(stdin_fd);
    stdin_fd = -1;
  }

  uint8_t *out_buf = NULL, *err_buf = NULL;
  size_t out_len = 0, err_len = 0;
  int out_trunc = 0, err_trunc = 0;

  debug_event *events = (debug_event *)calloc(MAX_DEBUG_EVENTS, sizeof(debug_event));
  int event_count = 0;
  debug_step *steps = (max_steps > 0) ? (debug_step *)calloc((size_t)max_steps, sizeof(debug_step)) : NULL;
  uint64_t step_count = 0;

  uint64_t stack_words[MAX_STACK_WORDS];
  size_t stack_words_read = 0;
  uint64_t final_regs[GUEST_NGREGS];
  memset(final_regs, 0, sizeof final_regs);
  uint64_t final_pc = 0;
  uint64_t final_sp = 0;
  int have_regs = 0;

  const char *outcome = "setup";
  int exit_code = 0;
  int term_sig = 0;
  int seccomp_nr = -1;
  int stepping = (max_steps > 0 && !step_from_set) ? 1 : 0;
  pid_t step_tid = stepping ? child : 0;
  int entered = 0;
  loaded_elf priv_meta;
  memset(&priv_meta, 0, sizeof priv_meta);
  int in_syscall = 0;
  int pending_sc_nr = -1;
  int pending_dbg_deny_errno = 0;
  uint64_t pending_sc_args[6] = {0};
  int peeks_captured = 0;
  uint64_t deadline = now_ms() + timeout_ms;

  if (dyn_mfd >= 0) close(dyn_mfd);
  int use_syscall_trace = (syscall_break_count > 0);
  int dyn_exec_opts_set = 0;
  int64_t dyn_child_ns_pid = (int64_t)child;
  pid_t dbg_tids[MAX_DBG_DYN_THREADS];
  int64_t dbg_ns_tids[MAX_DBG_DYN_THREADS];
  dbg_tids[0] = child;
  dbg_ns_tids[0] = dyn_child_ns_pid;
  int dbg_tid_count = 1;
  int dbg_total_clones = 0;
  int running = 1;

  while (running) {
    if (entered && stdin_fd >= 0 && stdin_sent < stdin_len) {
      ssize_t wn = write(stdin_fd, stdin_buf + stdin_sent, stdin_len - stdin_sent);
      if (wn > 0) {
        stdin_sent += (size_t)wn;
        if (stdin_sent >= stdin_len) {
          close(stdin_fd);
          stdin_fd = -1;
        }
      } else if (wn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        close(stdin_fd);
        stdin_fd = -1;
      }
    }
    int status = 0;
    pid_t wp = waitpid(dynamic_pie_mode && g_allow_multithread ? -1 : child, &status,
                       WNOHANG | (dynamic_pie_mode && g_allow_multithread ? __WALL : 0));
    if (wp == 0) {
      drain_fd(out_pipe[0], &out_buf, &out_len, stdout_cap, &out_trunc);
      drain_fd(err_pipe[0], &err_buf, &err_len, stderr_cap, &err_trunc);
      if (now_ms() >= deadline) {
        for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
        (void)kill(-child, SIGKILL);
        (void)kill(child, SIGKILL);
        (void)waitpid(child, &status, 0);
        outcome = "timeout";
        running = 0;
        break;
      }
      struct timespec nap = {.tv_sec = 0, .tv_nsec = 1000000L};
      nanosleep(&nap, NULL);
      continue;
    }
    if (wp < 0) {
      if (errno == EINTR) continue;
      outcome = "setup";
      break;
    }
    pid_t cur = wp;

    drain_fd(out_pipe[0], &out_buf, &out_len, stdout_cap, &out_trunc);
    drain_fd(err_pipe[0], &err_buf, &err_len, stderr_cap, &err_trunc);

    if (WIFEXITED(status)) {
      if (cur != child) {
        if (cur == step_tid) {
          stepping = 0;
          step_tid = 0;
        }
        for (int ti = 1; ti < dbg_tid_count; ti++) {
          if (dbg_tids[ti] == cur) {
            dbg_tids[ti] = dbg_tids[dbg_tid_count - 1];
            dbg_ns_tids[ti] = dbg_ns_tids[dbg_tid_count - 1];
            dbg_tid_count--;
            break;
          }
        }
        continue;
      }
      for (int ti = 1; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
      exit_code = WEXITSTATUS(status);
      if (!entered && exit_code >= 121 && exit_code <= 125) {
        outcome = "setup";
      } else {
        outcome = "returned";
      }
      running = 0;
      break;
    }
    if (WIFSIGNALED(status)) {
      if (cur != child) {
        for (int ti = 1; ti < dbg_tid_count; ti++) {
          if (dbg_tids[ti] == cur) {
            dbg_tids[ti] = dbg_tids[dbg_tid_count - 1];
            dbg_ns_tids[ti] = dbg_ns_tids[dbg_tid_count - 1];
            dbg_tid_count--;
            break;
          }
        }
        continue;
      }
      for (int ti = 1; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
      term_sig = WTERMSIG(status);
      outcome = (term_sig == SIGSYS) ? "seccomp" : (term_sig == SIGXCPU ? "timeout" : "fault");
      running = 0;
      break;
    }
    if (!WIFSTOPPED(status)) continue;

    /* Track newly cloned worker threads if their initial SIGSTOP arrives before PTRACE_EVENT_CLONE. */
    if (dynamic_pie_mode && cur != child) {
      int known = 0;
      for (int ti = 0; ti < dbg_tid_count; ti++) {
        if (dbg_tids[ti] == cur) { known = 1; break; }
      }
      if (!known) {
        if (!g_allow_multithread || dbg_tid_count >= MAX_DBG_DYN_THREADS || dbg_total_clones >= MAX_DBG_DYN_TOTAL_CLONES) {
          outcome = "seccomp";
          term_sig = SIGSYS;
          (void)kill(cur, SIGKILL);
          for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
          (void)kill(-child, SIGKILL);
          running = 0;
          break;
        }
        dbg_tids[dbg_tid_count] = cur;
        dbg_ns_tids[dbg_tid_count] = read_dbg_child_ns_pid(cur);
        dbg_tid_count++;
        dbg_total_clones++;
        if (hw.count > 0) {
          int armed = 0;
          (void)guest_arm_debug_regs(cur, &hw, &armed);
        }
      }
    }

    int sig = WSTOPSIG(status);
    guest_regs_t regs;
    if (guest_get_regs(cur, &regs) == 0) {
      guest_regs_from_ptrace(&regs, final_regs);
      final_pc = guest_reg_pc(&regs);
      final_sp = guest_reg_sp(&regs);
      have_regs = 1;
    }

    if (dynamic_pie_mode && !entered) {
      unsigned int ev = (unsigned int)(status >> 16);
      if (!dyn_exec_opts_set && sig == SIGSTOP) {
        dyn_exec_opts_set = 1;
        (void)ptrace(PTRACE_SETOPTIONS, cur, NULL,
                     (void *)(uintptr_t)(PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC |
                                         PTRACE_O_TRACESECCOMP | PTRACE_O_TRACECLONE |
                                         PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK));
        (void)ptrace(PTRACE_CONT, cur, NULL, NULL);
        continue;
      }
      if (sig == SIGTRAP && ev == PTRACE_EVENT_SECCOMP) {
        int nr = (int)guest_reg_syscall_nr(&regs);
        if (
#ifdef SYS_execveat
            nr != SYS_execveat
#else
            1
#endif
        ) {
          seccomp_nr = nr;
          term_sig = SIGSYS;
          outcome = "seccomp";
          (void)kill(-child, SIGKILL);
          (void)kill(child, SIGKILL);
          (void)waitpid(child, &status, 0);
          running = 0;
          break;
        }
        (void)ptrace(PTRACE_CONT, child, NULL, NULL);
        continue;
      }
      if (sig == SIGTRAP && ev == PTRACE_EVENT_EXEC) {
        entered = 1;
        dyn_child_ns_pid = read_dbg_child_ns_pid(child);
        dbg_ns_tids[0] = dyn_child_ns_pid;
        if (shared != NULL) {
          munmap(shared, sizeof *shared);
          shared = NULL;
        }
        uint64_t load_bias = read_child_dyn_pie_base(child);
        priv_meta = dyn_meta;
        priv_meta.load_bias = load_bias;
        if (load_bias != 0 && priv_meta.entry < load_bias) {
          priv_meta.entry += load_bias;
        }
        for (int ri = 0; ri < priv_meta.region_count; ri++) {
          if (load_bias != 0 && priv_meta.regions[ri].base < load_bias) {
            priv_meta.regions[ri].base += load_bias;
          }
        }
        int offset_bad = 0;
        for (int s = 0; s < hw.count; s++) {
          if (hw.slot[s].relative) {
            uint64_t foff = hw.slot[s].image_off;
            int found = 0;
            for (int ri = 0; ri < priv_meta.region_count; ri++) {
              const debug_region *rg = &priv_meta.regions[ri];
              if ((rg->prot & PROT_EXEC) == 0) continue;
              if (foff >= rg->file_offset && foff < rg->file_offset + rg->size) {
                hw.slot[s].addr = rg->base + (foff - rg->file_offset);
                hw.slot[s].relative = 0;
                found = 1;
                break;
              }
            }
            if (!found) { offset_bad = 1; break; }
          } else if (load_bias != 0 && hw.slot[s].addr < load_bias) {
            hw.slot[s].addr += load_bias;
          }
        }
        if (offset_bad) {
          (void)kill(-child, SIGKILL);
          (void)waitpid(child, &status, 0);
          outcome = "setup";
          running = 0;
          break;
        }
        if (hw.count > 0) {
          int armed = 0;
          if (guest_arm_debug_regs(child, &hw, &armed) != 0) {
            (void)kill(-child, SIGKILL);
            (void)waitpid(child, &status, 0);
            outcome = "setup";
            running = 0;
            break;
          }
        }
        in_syscall = 0;
        (void)ptrace(stepping ? PTRACE_SINGLESTEP : (use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT), child, NULL, NULL);
        continue;
      }
      (void)ptrace(PTRACE_CONT, child, NULL, NULL);
      continue;
    }

    if (dynamic_pie_mode && entered && sig == SIGTRAP) {
      unsigned int ev = (unsigned int)(status >> 16);
      if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK) {
        term_sig = SIGSYS;
        outcome = "seccomp";
        for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
        (void)kill(-child, SIGKILL);
        running = 0;
        break;
      }
      if (ev == PTRACE_EVENT_CLONE) {
        unsigned long new_tid_ul = 0;
        if (!g_allow_multithread || ptrace(PTRACE_GETEVENTMSG, cur, NULL, &new_tid_ul) != 0 || new_tid_ul == 0) {
          term_sig = SIGSYS;
          outcome = "seccomp";
          for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
          (void)kill(-child, SIGKILL);
          running = 0;
          break;
        }
        pid_t new_tid = (pid_t)new_tid_ul;
        int known = 0;
        for (int ti = 0; ti < dbg_tid_count; ti++) {
          if (dbg_tids[ti] == new_tid) { known = 1; break; }
        }
        if (!known) {
          if (dbg_tid_count >= MAX_DBG_DYN_THREADS || dbg_total_clones >= MAX_DBG_DYN_TOTAL_CLONES) {
            term_sig = SIGSYS;
            outcome = "seccomp";
            (void)kill(new_tid, SIGKILL);
            for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
            (void)kill(-child, SIGKILL);
            running = 0;
            break;
          }
          dbg_tids[dbg_tid_count] = new_tid;
          dbg_ns_tids[dbg_tid_count] = read_dbg_child_ns_pid(new_tid);
          dbg_tid_count++;
          dbg_total_clones++;
          if (hw.count > 0) {
            int armed = 0;
            (void)guest_arm_debug_regs(new_tid, &hw, &armed);
          }
        }
        (void)ptrace(stepping && cur == step_tid ? PTRACE_SINGLESTEP : (use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT),
                     cur, NULL, NULL);
        continue;
      }
      if (ev == PTRACE_EVENT_SECCOMP) {
        int nr = (int)guest_reg_syscall_nr(&regs);
        int decision = debug_dyn_pie_syscall_allowed(cur, dyn_child_ns_pid, dbg_ns_tids, dbg_tid_count, dbg_total_clones, &regs, nr);
        if (decision == 2) {
          if (dbg_cancel_syscall_entry(cur, &regs) != 0) {
            seccomp_nr = nr;
            term_sig = SIGSYS;
            outcome = "seccomp";
            for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
            (void)kill(-child, SIGKILL);
            (void)kill(child, SIGKILL);
            (void)waitpid(child, &status, 0);
            running = 0;
            break;
          }
          pending_dbg_deny_errno = -EACCES;
          (void)ptrace(PTRACE_SYSCALL, cur, NULL, NULL);
          continue;
        }
        if (decision == 0) {
          seccomp_nr = nr;
          term_sig = SIGSYS;
          outcome = "seccomp";
          for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
          (void)kill(-child, SIGKILL);
          (void)kill(child, SIGKILL);
          (void)waitpid(child, &status, 0);
          running = 0;
          break;
        }
        (void)ptrace(stepping && cur == step_tid ? PTRACE_SINGLESTEP : (use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT),
                     cur, NULL, NULL);
        continue;
      }
    }
    if (dynamic_pie_mode && cur != child && sig == SIGSTOP) {
      if (hw.count > 0) {
        int armed = 0;
        (void)guest_arm_debug_regs(cur, &hw, &armed);
      }
      (void)ptrace(use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT, cur, NULL, NULL);
      continue;
    }

    if (!entered && sig == SIGTRAP) {
      entered = 1;
      /* Snapshot and validate setup metadata into supervisor-private memory BEFORE resuming the guest,
       * then unmap the shared page in the supervisor so post-entry mprotect/writes by the guest can
       * never corrupt supervisor reads. */
      if (shared != NULL) {
        memcpy(&priv_meta, shared, sizeof priv_meta);
        munmap(shared, sizeof *shared);
        shared = NULL;
      }
      if (priv_meta.region_count < 0) priv_meta.region_count = 0;
      if (priv_meta.region_count > MAX_REGIONS) priv_meta.region_count = MAX_REGIONS;
      priv_meta.setup_error[sizeof priv_meta.setup_error - 1] = '\0';
      for (int ri = 0; ri < priv_meta.region_count; ri++) {
        priv_meta.regions[ri].name[sizeof priv_meta.regions[ri].name - 1] = '\0';
      }

      (void)ptrace(PTRACE_SETOPTIONS, child, NULL,
                   (void *)(uintptr_t)(PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL));
      if (guest_advance_past_stub_trap(child, &regs) != 0) {
        (void)kill(-child, SIGKILL);
        (void)waitpid(child, &status, 0);
        outcome = "setup";
        running = 0;
        break;
      }
      /* Resolve relative ELF file-offset breakpoints against the containing executable PT_LOAD region. */
      int offset_bad = 0;
      for (int s = 0; s < hw.count; s++) {
        if (hw.slot[s].relative) {
          uint64_t foff = hw.slot[s].image_off;
          int found = 0;
          for (int ri = 0; ri < priv_meta.region_count; ri++) {
            const debug_region *rg = &priv_meta.regions[ri];
            if ((rg->prot & PROT_EXEC) == 0) continue;
            if (foff >= rg->file_offset && foff < rg->file_offset + rg->size) {
              hw.slot[s].addr = rg->base + (foff - rg->file_offset);
              hw.slot[s].relative = 0;
              found = 1;
              break;
            }
          }
          if (!found) {
            offset_bad = 1;
            break;
          }
        }
      }
      if (offset_bad) {
        (void)kill(-child, SIGKILL);
        (void)waitpid(child, &status, 0);
        outcome = "setup";
        running = 0;
        break;
      }
      if (hw.count > 0) {
        int armed = 0;
        if (guest_arm_debug_regs(child, &hw, &armed) != 0) {
          (void)kill(-child, SIGKILL);
          (void)waitpid(child, &status, 0);
          outcome = "setup";
          running = 0;
          break;
        }
      }
      /* Step past stub jump into actual guest entry. */
      (void)ptrace(stepping ? PTRACE_SINGLESTEP : (use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT),
                   child, NULL, NULL);
      continue;
    }

    if (sig == (SIGTRAP | 0x80)) {
      if (pending_dbg_deny_errno != 0) {
        int err = pending_dbg_deny_errno;
        pending_dbg_deny_errno = 0;
        in_syscall = 0;
        if (dbg_set_syscall_ret(child, (int64_t)err) != 0) {
          term_sig = SIGSYS;
          outcome = "seccomp";
          (void)kill(-child, SIGKILL);
          (void)kill(child, SIGKILL);
          (void)waitpid(child, &status, 0);
          running = 0;
          break;
        }
        (void)ptrace(stepping ? PTRACE_SINGLESTEP : (use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT),
                     child, NULL, NULL);
        continue;
      }
      /* Syscall entry / exit stop */
      if (!in_syscall) {
        in_syscall = 1;
        pending_sc_nr = (int)guest_reg_syscall_nr(&regs);
        int sc_dec = dynamic_pie_mode ? debug_dyn_pie_syscall_allowed(cur, dyn_child_ns_pid, dbg_ns_tids, dbg_tid_count, dbg_total_clones, &regs, pending_sc_nr) : 1;
        if (sc_dec == 2) {
          if (dbg_cancel_syscall_entry(cur, &regs) != 0) {
            seccomp_nr = pending_sc_nr;
            term_sig = SIGSYS;
            outcome = "seccomp";
            for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
            (void)kill(-child, SIGKILL);
            (void)kill(child, SIGKILL);
            (void)waitpid(child, &status, 0);
            running = 0;
            break;
          }
          pending_dbg_deny_errno = -EACCES;
          (void)ptrace(PTRACE_SYSCALL, cur, NULL, NULL);
          continue;
        }
        if (sc_dec == 0) {
          seccomp_nr = pending_sc_nr;
          term_sig = SIGSYS;
          outcome = "seccomp";
          for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
          (void)kill(-child, SIGKILL);
          (void)kill(child, SIGKILL);
          (void)waitpid(child, &status, 0);
          running = 0;
          break;
        }
#ifdef __x86_64__
        pending_sc_args[0] = (uint64_t)regs.rdi;
        pending_sc_args[1] = (uint64_t)regs.rsi;
        pending_sc_args[2] = (uint64_t)regs.rdx;
        pending_sc_args[3] = (uint64_t)regs.r10;
        pending_sc_args[4] = (uint64_t)regs.r8;
        pending_sc_args[5] = (uint64_t)regs.r9;
#elif defined(__aarch64__)
        for (int k = 0; k < 6; k++) pending_sc_args[k] = (uint64_t)regs.regs[k];
#endif
      } else {
        in_syscall = 0;
        int matched = 0;
        for (int k = 0; k < syscall_break_count; k++) {
          if (syscall_breaks[k] == pending_sc_nr) { matched = 1; break; }
        }
        if (matched && event_count < MAX_DEBUG_EVENTS) {
          debug_event *ev = &events[event_count++];
          snprintf(ev->kind, sizeof ev->kind, "syscall");
          ev->pc = final_pc;
          ev->sp = final_sp;
          ev->slot = -1;
          ev->hit_count = 1;
          ev->syscall_nr = pending_sc_nr;
          memcpy(ev->args, pending_sc_args, sizeof pending_sc_args);
          ev->ret_val = (int64_t)guest_reg_ret(&regs);
          if (!peeks_captured && peek_count > 0) {
            for (int p = 0; p < peek_count; p++) {
              peeks[p].read_len = peek_guest_bytes(cur, peeks[p].addr, peeks[p].data, peeks[p].len);
            }
            peeks_captured = 1;
          }
        }
      }
      (void)ptrace(stepping && cur == step_tid ? PTRACE_SINGLESTEP : PTRACE_SYSCALL, cur, NULL, NULL);
      continue;
    }

    if (sig == SIGSYS) {
      seccomp_nr = (int)guest_reg_syscall_nr(&regs);
      term_sig = SIGSYS;
      outcome = "seccomp";
      if (stack_words_req > 0 && final_sp != 0) {
        size_t got = peek_guest_bytes(cur, final_sp, (uint8_t *)stack_words, stack_words_req * 8);
        stack_words_read = got / 8;
      }
      for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
      (void)kill(-child, SIGKILL);
      (void)waitpid(child, &status, 0);
      running = 0;
      break;
    }

    if (sig == SIGTRAP) {
      uint64_t hw_status = 0;
      int any_hw = 0;
      if (hw.count > 0 && guest_read_and_clear_hw_status(cur, &hw, final_pc, &hw_status) &&
          guest_hw_status_has_hit(hw_status)) {
        int any_exec_hit = 0;
        for (int s = 0; s < hw.count; s++) {
          if (!guest_hw_slot_hit(hw_status, s)) continue;
          any_hw = 1;
          hw_seen_hits[s]++;
          if (hw.slot[s].kind == 1) any_exec_hit = 1;
          if (hw_seen_hits[s] >= hw_target_hits[s]) {
            if (event_count < MAX_DEBUG_EVENTS) {
              debug_event *ev = &events[event_count++];
              snprintf(ev->kind, sizeof ev->kind, hw.slot[s].kind == 1 ? "breakpoint" : "watchpoint");
              ev->pc = final_pc;
              ev->sp = final_sp;
              ev->slot = s;
              ev->hit_count = hw_seen_hits[s];
              ev->syscall_nr = -1;
            }
            if (!peeks_captured && peek_count > 0) {
              for (int p = 0; p < peek_count; p++) {
                peeks[p].read_len = peek_guest_bytes(cur, peeks[p].addr, peeks[p].data, peeks[p].len);
              }
              peeks_captured = 1;
            }
            if (stack_words_req > 0 && final_sp != 0 && stack_words_read == 0) {
              size_t got = peek_guest_bytes(cur, final_sp, (uint8_t *)stack_words, stack_words_req * 8);
              stack_words_read = got / 8;
            }
            if (s == step_from_slot && max_steps > 0 && !stepping && step_count < max_steps) {
              stepping = 1;
              step_tid = cur;
            }
          }
        }
        if (any_exec_hit) {
#if GUEST_HW_NEEDS_STEP_REARM
          (void)guest_disarm_debug_regs(cur, &hw, 0);
          if (ptrace(PTRACE_SINGLESTEP, cur, NULL, NULL) == 0) {
            int st2 = 0;
            if (waitpid(cur, &st2, __WALL) > 0 && WIFSTOPPED(st2)) {
              int rearmed = 0;
              (void)guest_arm_debug_regs(cur, &hw, &rearmed);
            }
          }
#else
          guest_resume_after_hw_bp(cur, &regs);
#endif
        }
      }

      if (stepping && cur == step_tid && (!any_hw || step_from_slot >= 0)) {
        if (steps != NULL && step_count < max_steps) {
          steps[step_count].pc = final_pc;
          memcpy(steps[step_count].regs, final_regs, sizeof final_regs);
          step_count++;
        }
        if (step_count >= max_steps) {
          stepping = 0;
          step_tid = 0;
        }
      }

      (void)ptrace(stepping && cur == step_tid ? PTRACE_SINGLESTEP : (use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT),
                   cur, NULL, NULL);
      continue;
    }

    if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGABRT) {
      term_sig = sig;
      outcome = "fault";
      if (!peeks_captured && peek_count > 0) {
        for (int p = 0; p < peek_count; p++) {
          peeks[p].read_len = peek_guest_bytes(cur, peeks[p].addr, peeks[p].data, peeks[p].len);
        }
        peeks_captured = 1;
      }
      if (stack_words_req > 0 && final_sp != 0) {
        size_t got = peek_guest_bytes(cur, final_sp, (uint8_t *)stack_words, stack_words_req * 8);
        stack_words_read = got / 8;
      }
      for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
      (void)kill(-child, SIGKILL);
      (void)waitpid(child, &status, 0);
      running = 0;
      break;
    }

    if (sig == SIGXCPU) {
      term_sig = sig;
      outcome = "timeout";
      for (int ti = 0; ti < dbg_tid_count; ti++) (void)kill(dbg_tids[ti], SIGKILL);
      (void)kill(-child, SIGKILL);
      (void)waitpid(child, &status, 0);
      running = 0;
      break;
    }

    (void)ptrace(stepping && cur == step_tid ? PTRACE_SINGLESTEP : (use_syscall_trace ? PTRACE_SYSCALL : PTRACE_CONT),
                 cur, NULL, (void *)(uintptr_t)sig);
  }

  if (stdin_fd >= 0) close(stdin_fd);
  drain_fd(out_pipe[0], &out_buf, &out_len, stdout_cap, &out_trunc);
  drain_fd(err_pipe[0], &err_buf, &err_len, stderr_cap, &err_trunc);
  close(out_pipe[0]);
  close(err_pipe[0]);

  if (shared != NULL) {
    /* Child exited before reaching entry trap; snapshot setup_error safely and unmap. */
    memcpy(&priv_meta, shared, sizeof priv_meta);
    munmap(shared, sizeof *shared);
    shared = NULL;
    if (priv_meta.region_count < 0) priv_meta.region_count = 0;
    if (priv_meta.region_count > MAX_REGIONS) priv_meta.region_count = MAX_REGIONS;
    priv_meta.setup_error[sizeof priv_meta.setup_error - 1] = '\0';
    for (int ri = 0; ri < priv_meta.region_count; ri++) {
      priv_meta.regions[ri].name[sizeof priv_meta.regions[ri].name - 1] = '\0';
    }
  }

  if (strcmp(outcome, "setup") == 0 && priv_meta.setup_error[0] != '\0') {
    int rc = fail(2, priv_meta.setup_error, "guest setup failed");
    if (dbg_root_dir != NULL) rmdir(dbg_root_dir);
    free(events); free(steps); free(out_buf); free(err_buf); free(elf_buf); free(stdin_buf);
    return rc;
  }

  /* Emit structured JSON result */
  int ok = (strcmp(outcome, "returned") == 0);
  printf("{\"ok\":%s,\"arch\":\"%s\",\"outcome\":\"%s\",\"exitCode\":%d,\"signal\":%d",
         ok ? "true" : "false", GUEST_ARCH_NAME, outcome, exit_code, term_sig);
  if (seccomp_nr >= 0) {
    printf(",\"seccompSyscall\":%d,\"seccompSyscallName\":", seccomp_nr);
    json_str(syscall_name_by_nr(seccomp_nr));
  } else {
    fputs(",\"seccompSyscall\":null,\"seccompSyscallName\":null", stdout);
  }
  printf(",\"loadBias\":\"0x%" PRIx64 "\",\"entry\":\"0x%" PRIx64 "\"", priv_meta.load_bias, priv_meta.entry);
  fputs(",\"stdoutHex\":", stdout); json_hex(out_buf, out_len);
  fputs(",\"stderrHex\":", stdout); json_hex(err_buf, err_len);
  printf(",\"stdoutTruncated\":%s,\"stderrTruncated\":%s", out_trunc ? "true" : "false", err_trunc ? "true" : "false");

  fputs(",\"regions\":[", stdout);
  for (int i = 0; i < priv_meta.region_count; i++) {
    const debug_region *r = &priv_meta.regions[i];
    if (i > 0) putchar(',');
    printf("{\"name\":");
    json_str(r->name);
    printf(",\"base\":\"0x%" PRIx64 "\",\"size\":%" PRIu64 ",\"fileOffset\":%" PRIu64 ",\"read\":%s,\"write\":%s,\"exec\":%s}",
           r->base, r->size, r->file_offset,
           (r->prot & PROT_READ) ? "true" : "false",
           (r->prot & PROT_WRITE) ? "true" : "false",
           (r->prot & PROT_EXEC) ? "true" : "false");
  }
  fputs("]", stdout);

  if (have_regs) {
    printf(",\"pc\":\"0x%" PRIx64 "\",\"sp\":\"0x%" PRIx64 "\",\"regs\":{", final_pc, final_sp);
    for (int i = 0; i < GUEST_NGREGS; i++) {
      if (i > 0) putchar(',');
      printf("\"%s\":\"0x%" PRIx64 "\"", REG_NAMES[i], final_regs[i]);
    }
    putchar('}');
  } else {
    fputs(",\"pc\":null,\"sp\":null,\"regs\":null", stdout);
  }

  fputs(",\"events\":[", stdout);
  for (int i = 0; i < event_count; i++) {
    const debug_event *ev = &events[i];
    if (i > 0) putchar(',');
    printf("{\"kind\":");
    json_str(ev->kind);
    printf(",\"pc\":\"0x%" PRIx64 "\",\"sp\":\"0x%" PRIx64 "\",\"slot\":%d,\"hitCount\":%" PRIu64,
           ev->pc, ev->sp, ev->slot, ev->hit_count);
    if (ev->syscall_nr >= 0) {
      printf(",\"syscall\":%d,\"syscallName\":", ev->syscall_nr);
      json_str(syscall_name_by_nr(ev->syscall_nr));
      printf(",\"args\":[\"0x%" PRIx64 "\",\"0x%" PRIx64 "\",\"0x%" PRIx64 "\",\"0x%" PRIx64 "\",\"0x%" PRIx64 "\",\"0x%" PRIx64 "\"],\"ret\":%" PRId64,
             ev->args[0], ev->args[1], ev->args[2], ev->args[3], ev->args[4], ev->args[5], ev->ret_val);
    }
    putchar('}');
  }
  fputs("]", stdout);

  fputs(",\"peeks\":[", stdout);
  for (int i = 0; i < peek_count; i++) {
    if (i > 0) putchar(',');
    printf("{\"addr\":\"0x%" PRIx64 "\",\"requested\":%zu,\"bytesHex\":", peeks[i].addr, peeks[i].len);
    json_hex(peeks[i].data, peeks[i].read_len);
    putchar('}');
  }
  fputs("]", stdout);

  fputs(",\"stackWords\":[", stdout);
  for (size_t i = 0; i < stack_words_read; i++) {
    if (i > 0) putchar(',');
    printf("\"0x%" PRIx64 "\"", stack_words[i]);
  }
  fputs("]", stdout);

  fputs(",\"steps\":[", stdout);
  for (uint64_t i = 0; i < step_count; i++) {
    if (i > 0) putchar(',');
    printf("{\"pc\":\"0x%" PRIx64 "\"", steps[i].pc);
    for (int r = 0; r < GUEST_NGREGS; r++) {
      printf(",\"%s\":\"0x%" PRIx64 "\"", REG_NAMES[r], steps[i].regs[r]);
    }
    putchar('}');
  }
  fputs("]}\n", stdout);

  if (dbg_root_dir != NULL) {
    rmdir(dbg_root_dir);
  }
  free(events);
  free(steps);
  free(out_buf);
  free(err_buf);
  free(elf_buf);
  free(stdin_buf);
  return ok ? 0 : 1;
}
