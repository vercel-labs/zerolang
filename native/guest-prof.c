/*
 * Linux companion profiling helper for zerolang (`P3.4`, `dist/guest-prof`).
 *
 * Built strictly on the audited OS headers from `native/guest-exec.c`:
 * - `guest-arch.h`, `guest-seccomp-guards.h` (including 64-bit `prlimit64` guard),
 *   `guest-landlock.h`, and `guest-net.h`.
 *
 * Security invariants (matching `guest-exec` and `guest-debug`):
 * - Zero guest code patching (ZERO `PTRACE_POKETEXT` / `PTRACE_POKEDATA`).
 * - Exact `RLIMIT_AS = measured_baseline(/proc/self/statm) + budget` set BEFORE mapping
 *   ELF segments (zero fixed 64 MiB floor), Pass-1 total PT_LOAD/BSS + stack budget check
 *   before any `mmap`, and post-load `RLIMIT_AS` tightening after freeing `elf_buf`.
 * - Fail-closed Landlock deny-all (`abi < 1` refuses) AND refuses `open`/`openat`/fs-create.
 * - Mandatory isolated `CLONE_NEWNET` + loopback + netns limits whenever any net syscall is admitted.
 * - Single-threaded supervisor: refuses `clone`/`clone3` fail-closed (`multithread-unsupported`).
 * - Non-blocking `O_NONBLOCK` stdin pipe fed inside the timed supervisor loop (`SIGPIPE` ignored).
 * - Supervisor snapshots, clamps, NUL-terminates, and unmaps shared metadata BEFORE resuming guest.
 * - User-space-only `perf_event_open` (`exclude_kernel = 1, exclude_hv = 1`) with graceful
 *   `ptrace-timer` PC sampling fallback when hardware PMU is unavailable in containers.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/perf_event.h>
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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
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
#define MAX_SAMPLES 65536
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
    {"ppoll", SYS_ppoll},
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

static int install_strict_landlock_deny_all(void) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 1) return -1;
  return guest_landlock_deny_all();
}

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

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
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

static int declare_syscalls(const char *spec, char *bad, size_t bad_size) {
  g_declared_count = 0;
  g_is_runtime_profile = 0;
  g_allow_multithread = 0;
  if (spec == NULL || strcmp(spec, "elf-static") == 0) {
    for (size_t i = 0; i < sizeof ELF_STATIC_SYSCALLS / sizeof ELF_STATIC_SYSCALLS[0]; i++) {
      if (add_declared(ELF_STATIC_SYSCALLS[i], bad, bad_size) != 0) return -1;
    }
    build_filter(0, 0, 0);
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
  for (int i = 0; i < g_declared_count; i++) {
    int nr = g_declared[i];
    if (is_fs_open_syscall(nr) || is_fs_create_syscall(nr) || is_path_metadata_syscall(nr)) {
      snprintf(bad, bad_size, "fs-isolation-unavailable:%s", syscall_name_by_nr(nr));
      return -2;
    }
  }
  build_filter(0, 0, 0);
  return 0;
}

/* ---- ELF64 static/PIE loader ------------------------------------------ */

typedef struct {
  uint64_t base;
  uint64_t size;
  uint64_t file_offset;
  int prot;
  char name[32];
} prof_region;

typedef struct {
  uint64_t entry;
  uint64_t load_bias;
  uint64_t sp_init;
  uint64_t total_mapped_bytes;
  prof_region regions[MAX_REGIONS];
  int region_count;
  char setup_error[64];
} loaded_elf;

static int map_elf_in_child(const uint8_t *elf, size_t elf_len, size_t stack_size, uint64_t guest_budget,
                            int guest_argc, const char *const *guest_argv, loaded_elf *out,
                            const char **err_code) {
  memset(out, 0, sizeof *out);
  if (elf_len < sizeof(Elf64_Ehdr)) { *err_code = "elf-truncated"; return -1; }
  const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
      eh->e_ident[EI_DATA] != ELFDATA2LSB) { *err_code = "elf-bad-header"; return -1; }
  if (eh->e_machine != GUEST_ELF_MACHINE) { *err_code = "elf-wrong-arch"; return -1; }
  if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN) { *err_code = "elf-unsupported-type"; return -1; }
  if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0 || eh->e_phnum > 32) { *err_code = "elf-bad-phdr"; return -1; }
  if (eh->e_phoff + (uint64_t)eh->e_phnum * (uint64_t)eh->e_phentsize > elf_len) { *err_code = "elf-truncated"; return -1; }

  uint64_t load_bias = (eh->e_type == ET_DYN) ? PIE_LOAD_BASE : 0;
  out->load_bias = load_bias;
  out->entry = eh->e_entry + load_bias;

  const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(elf + eh->e_phoff);
  uint64_t total_mapped = (uint64_t)stack_size + GUEST_PAGE_BYTES;
  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    const Elf64_Phdr *ph = &phdrs[i];
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    if ((ph->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) { *err_code = "elf-wx-segment"; return -1; }
    if (ph->p_filesz > ph->p_memsz || ph->p_offset > elf_len || ph->p_filesz > elf_len - ph->p_offset) {
      *err_code = "elf-bad-segment"; return -1;
    }
    if (ph->p_vaddr > UINT64_MAX - load_bias) { *err_code = "elf-bad-segment"; return -1; }
    uint64_t vaddr = ph->p_vaddr + load_bias;
    uint64_t page_start = vaddr & ~(GUEST_PAGE_BYTES - 1ULL);
    uint64_t page_off = vaddr - page_start;
    if (ph->p_memsz > UINT64_MAX - page_off - GUEST_PAGE_BYTES) { *err_code = "memory-limit-exceeded"; return -1; }
    uint64_t map_len = ((page_off + ph->p_memsz + GUEST_PAGE_BYTES - 1ULL) & ~(GUEST_PAGE_BYTES - 1ULL));
    if (map_len == 0 || map_len > guest_budget || total_mapped > guest_budget - map_len) {
      *err_code = "memory-limit-exceeded"; return -1;
    }
    total_mapped += map_len;
  }
  if (total_mapped > guest_budget) { *err_code = "memory-limit-exceeded"; return -1; }
  out->total_mapped_bytes = total_mapped;

  for (uint16_t i = 0; i < eh->e_phnum; i++) {
    const Elf64_Phdr *ph = &phdrs[i];
    if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
    uint64_t vaddr = ph->p_vaddr + load_bias;
    uint64_t page_start = vaddr & ~(GUEST_PAGE_BYTES - 1ULL);
    uint64_t page_off = vaddr - page_start;
    uint64_t map_len = ((page_off + ph->p_memsz + GUEST_PAGE_BYTES - 1ULL) & ~(GUEST_PAGE_BYTES - 1ULL));
    void *mapped = mmap((void *)(uintptr_t)page_start, (size_t)map_len, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapped == MAP_FAILED) { *err_code = "elf-mmap-failed"; return -1; }
    if (ph->p_filesz > 0) memcpy((uint8_t *)mapped + page_off, elf + ph->p_offset, (size_t)ph->p_filesz);
    int prot = 0;
    if (ph->p_flags & PF_R) prot |= PROT_READ;
    if (ph->p_flags & PF_W) prot |= PROT_WRITE;
    if (ph->p_flags & PF_X) prot |= PROT_EXEC;
    if (mprotect(mapped, (size_t)map_len, prot) != 0) { *err_code = "elf-mprotect-failed"; return -1; }
    if (out->region_count < MAX_REGIONS) {
      prof_region *r = &out->regions[out->region_count++];
      r->base = page_start;
      r->size = map_len;
      r->file_offset = ph->p_offset >= page_off ? ph->p_offset - page_off : 0;
      r->prot = prot;
      snprintf(r->name, sizeof r->name, "load%u", (unsigned)i);
    }
  }

  size_t total_stack = stack_size + (size_t)GUEST_PAGE_BYTES;
  void *stack_map = mmap(NULL, total_stack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (stack_map == MAP_FAILED) { *err_code = "stack-mmap-failed"; return -1; }
  (void)mprotect(stack_map, (size_t)GUEST_PAGE_BYTES, PROT_NONE);
  uint8_t *stack_top = (uint8_t *)stack_map + total_stack;
  if (out->region_count < MAX_REGIONS) {
    prof_region *r = &out->regions[out->region_count++];
    r->base = (uint64_t)(uintptr_t)stack_map + GUEST_PAGE_BYTES;
    r->size = (uint64_t)stack_size;
    r->file_offset = 0;
    r->prot = PROT_READ | PROT_WRITE;
    snprintf(r->name, sizeof r->name, "stack");
  }

  uint64_t arg_addrs[MAX_ARGV + 1];
  int extra = guest_argc > MAX_ARGV ? MAX_ARGV : guest_argc;
  int argc = 1 + extra;
  uint8_t *sp = stack_top;
  for (int i = argc - 1; i >= 0; i--) {
    const char *s = (i == 0) ? "image" : guest_argv[i - 1];
    size_t slen = strlen(s) + 1;
    sp -= slen;
    memcpy(sp, s, slen);
    arg_addrs[i] = (uint64_t)(uintptr_t)sp;
  }
  sp = (uint8_t *)((uintptr_t)sp & ~(uintptr_t)15);
  size_t words = 1 + (size_t)argc + 1 + 1 + 2;
  if ((words & 1) != 0) { sp -= 8; *(uint64_t *)sp = 0; }
  sp -= 8; *(uint64_t *)sp = 0;
  sp -= 8; *(uint64_t *)sp = AT_NULL;
  sp -= 8; *(uint64_t *)sp = 0;
  sp -= 8; *(uint64_t *)sp = 0;
  for (int i = argc - 1; i >= 0; i--) { sp -= 8; *(uint64_t *)sp = arg_addrs[i]; }
  sp -= 8; *(uint64_t *)sp = (uint64_t)argc;
  out->sp_init = (uint64_t)(uintptr_t)sp;
  return 0;
}

static int open_user_perf_counter(pid_t pid, uint32_t type, uint64_t config) {
  struct perf_event_attr attr;
  memset(&attr, 0, sizeof attr);
  attr.type = type;
  attr.size = sizeof attr;
  attr.config = config;
  attr.disabled = 1;
  attr.exclude_kernel = 1;
  attr.exclude_hv = 1;
  long fd = syscall(SYS_perf_event_open, &attr, pid, -1, -1, PERF_FLAG_FD_CLOEXEC);
  return fd >= 0 ? (int)fd : -1;
}

static uint64_t read_perf_counter(int fd) {
  if (fd < 0) return 0;
  uint64_t val = 0;
  ssize_t n = read(fd, &val, sizeof val);
  return (n == (ssize_t)sizeof val) ? val : 0;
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

int main(int argc, char **argv) {
  (void)STEP_NAMES;
#if GUEST_SUPPORTS_ENTRY_REGS
  (void)GUEST_ENTRY_REG_NAMES;
#endif
  (void)REG_NAMES;
  (void)enter_guest;
  (void)guest_landlock_output_rights;
  (void)guest_net_parse_arg;
  (void)guest_net_bind_host_listener;
  (void)guest_net_spawn_relay;
  (void)guest_net_stop_relay;
  signal(SIGPIPE, SIG_IGN);

  const char *elf_path = NULL;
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
  uint64_t sample_hz = 1000;
  uint64_t max_samples = 16384;
  const char *expected_code_sha256 = NULL;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (i + 1 >= argc) return fail(2, "usage", a);
    const char *v = argv[++i];
    if (strcmp(a, "--elf") == 0) elf_path = v;
    else if (strcmp(a, "--expected-code-sha256") == 0) {
      if (expected_code_sha256 != NULL || !guest_is_valid_sha256_hex(v)) {
        return fail(2, "usage", "--expected-code-sha256 must be a single 64-char lowercase hex SHA-256");
      }
      expected_code_sha256 = v;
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
    } else if (strcmp(a, "--sample-hz") == 0) {
      if (parse_u64(v, &sample_hz) != 0 || sample_hz < 10 || sample_hz > 10000) return fail(2, "usage", v);
    } else if (strcmp(a, "--max-samples") == 0) {
      if (parse_u64(v, &max_samples) != 0 || max_samples < 1 || max_samples > MAX_SAMPLES) return fail(2, "usage", v);
    } else {
      return fail(2, "usage", a);
    }
  }

  if (elf_path == NULL) return fail(2, "usage", "--elf is required");

  char bad_sc[128];
  int sc_rc = declare_syscalls(syscalls_spec, bad_sc, sizeof bad_sc);
  if (sc_rc == -2) return fail(2, "fs-isolation-unavailable", bad_sc);
  if (sc_rc == -3) return fail(2, "multithread-unsupported", bad_sc);
  if (sc_rc != 0) return fail(2, "unknown-syscall", bad_sc);

  int needs_net = declared_has_net_syscall();
  int needs_socket_kmem = needs_net || declared_has_socketpair_syscall();
  uint64_t nofile_limit = needs_socket_kmem ? (uint64_t)GUEST_NET_DEFAULT_FDS : 64ULL;
  uint64_t effective_rss_bytes = (rss_bytes > 0) ? rss_bytes : (256ULL * 1024 * 1024);
  if (needs_socket_kmem) {
    uint64_t kmem_reserve = guest_net_worst_case_socket_bytes(GUEST_NET_DEFAULT_FDS);
    if (effective_rss_bytes <= kmem_reserve ||
        (effective_rss_bytes - kmem_reserve) < GUEST_NET_MIN_USER_RSS_BYTES) {
      return fail(2, "memory-limit-exceeded",
                  "guest memory budget too small to reserve worst-case kernel socket buffers without a memory cgroup");
    }
    effective_rss_bytes -= kmem_reserve;
  }
  uid_t orig_uid = getuid();
  gid_t orig_gid = getgid();
  unsigned long ns_flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWPID;
  int namespaces = (syscall(SYS_unshare, ns_flags) == 0);
  int id_map_ok = namespaces && (write_id_map(orig_uid, orig_gid) == 0);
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

  loaded_elf *shared = (loaded_elf *)mmap(NULL, sizeof(loaded_elf), PROT_READ | PROT_WRITE,
                                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED) {
    free(elf_buf);
    free(stdin_buf);
    return fail(2, "setup", "mmap shared failed");
  }
  memset(shared, 0, sizeof *shared);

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

  uint64_t *sample_ips = (uint64_t *)calloc((size_t)max_samples, sizeof(uint64_t));
  size_t sample_count = 0;

  int fd_cycles = -1, fd_insns = -1, fd_brmiss = -1;
  const char *pmu_mode = "ptrace-timer";

  const char *outcome = "setup";
  int exit_code = 0;
  int term_sig = 0;
  int seccomp_nr = -1;
  int entered = 0;
  loaded_elf priv_meta;
  memset(&priv_meta, 0, sizeof priv_meta);

  uint64_t start_ns = now_ns();
  uint64_t deadline_ns = start_ns + timeout_ms * 1000000ULL;
  uint64_t period_ns = 1000000000ULL / sample_hz;
  if (period_ns < 100000ULL) period_ns = 100000ULL;
  uint64_t next_sample_ns = start_ns + period_ns;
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
    pid_t wp = waitpid(child, &status, WNOHANG);
    if (wp == 0) {
      drain_fd(out_pipe[0], &out_buf, &out_len, stdout_cap, &out_trunc);
      drain_fd(err_pipe[0], &err_buf, &err_len, stderr_cap, &err_trunc);
      uint64_t cur_ns = now_ns();
      if (cur_ns >= deadline_ns) {
        (void)kill(-child, SIGKILL);
        (void)kill(child, SIGKILL);
        (void)waitpid(child, &status, 0);
        outcome = "timeout";
        running = 0;
        break;
      }
      if (entered && sample_count < (size_t)max_samples && cur_ns >= next_sample_ns) {
        next_sample_ns = cur_ns + period_ns;
        (void)kill(child, SIGSTOP);
      }
      struct timespec nap = {.tv_sec = 0, .tv_nsec = 250000L};
      nanosleep(&nap, NULL);
      continue;
    }
    if (wp < 0) {
      if (errno == EINTR) continue;
      outcome = "setup";
      break;
    }

    drain_fd(out_pipe[0], &out_buf, &out_len, stdout_cap, &out_trunc);
    drain_fd(err_pipe[0], &err_buf, &err_len, stderr_cap, &err_trunc);

    if (WIFEXITED(status)) {
      exit_code = WEXITSTATUS(status);
      outcome = (!entered && exit_code >= 121 && exit_code <= 125) ? "setup" : "returned";
      running = 0;
      break;
    }
    if (WIFSIGNALED(status)) {
      term_sig = WTERMSIG(status);
      outcome = (term_sig == SIGSYS) ? "seccomp" : (term_sig == SIGXCPU ? "timeout" : "fault");
      running = 0;
      break;
    }
    if (!WIFSTOPPED(status)) continue;

    int sig = WSTOPSIG(status);
    guest_regs_t regs;
    int got_regs = (guest_get_regs(child, &regs) == 0);

    if (!entered && sig == SIGTRAP) {
      entered = 1;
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

      (void)ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL);
      if (guest_advance_past_stub_trap(child, &regs) != 0) {
        (void)kill(-child, SIGKILL);
        (void)waitpid(child, &status, 0);
        outcome = "setup";
        running = 0;
        break;
      }
      fd_cycles = open_user_perf_counter(child, PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES);
      fd_insns = open_user_perf_counter(child, PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS);
      fd_brmiss = open_user_perf_counter(child, PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES);
      if (fd_cycles >= 0 || fd_insns >= 0) {
        pmu_mode = "hw-perf";
      } else {
        fd_cycles = open_user_perf_counter(child, PERF_TYPE_SOFTWARE, PERF_COUNT_SW_TASK_CLOCK);
        if (fd_cycles >= 0) pmu_mode = "sw-perf";
      }
      if (fd_cycles >= 0) { (void)ioctl(fd_cycles, PERF_EVENT_IOC_RESET, 0); (void)ioctl(fd_cycles, PERF_EVENT_IOC_ENABLE, 0); }
      if (fd_insns >= 0) { (void)ioctl(fd_insns, PERF_EVENT_IOC_RESET, 0); (void)ioctl(fd_insns, PERF_EVENT_IOC_ENABLE, 0); }
      if (fd_brmiss >= 0) { (void)ioctl(fd_brmiss, PERF_EVENT_IOC_RESET, 0); (void)ioctl(fd_brmiss, PERF_EVENT_IOC_ENABLE, 0); }
      start_ns = now_ns();
      next_sample_ns = start_ns + period_ns;
      (void)ptrace(PTRACE_CONT, child, NULL, NULL);
      continue;
    }

    if (sig == SIGSTOP) {
      if (got_regs && sample_count < (size_t)max_samples) {
        sample_ips[sample_count++] = guest_reg_pc(&regs);
      }
      (void)ptrace(PTRACE_CONT, child, NULL, NULL);
      continue;
    }

    if (sig == SIGSYS) {
      if (got_regs) seccomp_nr = (int)guest_reg_syscall_nr(&regs);
      term_sig = SIGSYS;
      outcome = "seccomp";
      (void)kill(-child, SIGKILL);
      (void)waitpid(child, &status, 0);
      running = 0;
      break;
    }

    if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGABRT) {
      if (got_regs && sample_count < (size_t)max_samples) {
        sample_ips[sample_count++] = guest_reg_pc(&regs);
      }
      term_sig = sig;
      outcome = "fault";
      (void)kill(-child, SIGKILL);
      (void)waitpid(child, &status, 0);
      running = 0;
      break;
    }

    if (sig == SIGXCPU) {
      term_sig = sig;
      outcome = "timeout";
      (void)kill(-child, SIGKILL);
      (void)waitpid(child, &status, 0);
      running = 0;
      break;
    }

    (void)ptrace(PTRACE_CONT, child, NULL, (void *)(uintptr_t)sig);
  }

  uint64_t elapsed_ns = now_ns() - start_ns;
  if (fd_cycles >= 0) (void)ioctl(fd_cycles, PERF_EVENT_IOC_DISABLE, 0);
  if (fd_insns >= 0) (void)ioctl(fd_insns, PERF_EVENT_IOC_DISABLE, 0);
  if (fd_brmiss >= 0) (void)ioctl(fd_brmiss, PERF_EVENT_IOC_DISABLE, 0);
  uint64_t cnt_cycles = read_perf_counter(fd_cycles);
  uint64_t cnt_insns = read_perf_counter(fd_insns);
  uint64_t cnt_brmiss = read_perf_counter(fd_brmiss);
  if (fd_cycles >= 0) close(fd_cycles);
  if (fd_insns >= 0) close(fd_insns);
  if (fd_brmiss >= 0) close(fd_brmiss);

  if (stdin_fd >= 0) close(stdin_fd);
  drain_fd(out_pipe[0], &out_buf, &out_len, stdout_cap, &out_trunc);
  drain_fd(err_pipe[0], &err_buf, &err_len, stderr_cap, &err_trunc);
  close(out_pipe[0]);
  close(err_pipe[0]);

  if (shared != NULL) {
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
    free(sample_ips); free(out_buf); free(err_buf); free(elf_buf); free(stdin_buf);
    return rc;
  }

  int ok = (strcmp(outcome, "returned") == 0);
  printf("{\"ok\":%s,\"arch\":\"%s\",\"outcome\":\"%s\",\"exitCode\":%d,\"signal\":%d,\"pmuMode\":\"%s\",\"elapsedNs\":%" PRIu64,
         ok ? "true" : "false", GUEST_ARCH_NAME, outcome, exit_code, term_sig, pmu_mode, elapsed_ns);
  if (seccomp_nr >= 0) {
    printf(",\"seccompSyscall\":%d,\"seccompSyscallName\":", seccomp_nr);
    json_str(syscall_name_by_nr(seccomp_nr));
  } else {
    fputs(",\"seccompSyscall\":null,\"seccompSyscallName\":null", stdout);
  }
  printf(",\"counters\":{\"cycles\":%" PRIu64 ",\"instructions\":%" PRIu64 ",\"branchMisses\":%" PRIu64 "}",
         cnt_cycles, cnt_insns, cnt_brmiss);
  printf(",\"loadBias\":\"0x%" PRIx64 "\",\"entry\":\"0x%" PRIx64 "\"", priv_meta.load_bias, priv_meta.entry);
  fputs(",\"stdoutHex\":", stdout); json_hex(out_buf, out_len);
  fputs(",\"stderrHex\":", stdout); json_hex(err_buf, err_len);

  fputs(",\"regions\":[", stdout);
  for (int i = 0; i < priv_meta.region_count; i++) {
    const prof_region *r = &priv_meta.regions[i];
    if (i > 0) putchar(',');
    printf("{\"name\":");
    json_str(r->name);
    printf(",\"base\":\"0x%" PRIx64 "\",\"size\":%" PRIu64 ",\"fileOffset\":%" PRIu64 ",\"read\":%s,\"write\":%s,\"exec\":%s}",
           r->base, r->size, r->file_offset,
           (r->prot & PROT_READ) ? "true" : "false",
           (r->prot & PROT_WRITE) ? "true" : "false",
           (r->prot & PROT_EXEC) ? "true" : "false");
  }
  fputs("],\"samples\":[", stdout);
  for (size_t i = 0; i < sample_count; i++) {
    if (i > 0) putchar(',');
    printf("{\"ip\":\"0x%" PRIx64 "\",\"period\":%" PRIu64 "}", sample_ips[i], period_ns);
  }
  fputs("]}\n", stdout);

  free(sample_ips);
  free(out_buf);
  free(err_buf);
  free(elf_buf);
  free(stdin_buf);
  return ok ? 0 : 1;
}
