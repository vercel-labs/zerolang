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
 * The reply carries a region table for every mapping the guest can touch, and, when the
 * guest faults, a 64-byte window from `rsp` read through PTRACE_PEEKDATA. The helper does
 * not decide what a fault means: it reports where the access landed, and the host names it.
 *
 * The helper prints one JSON object on stdout. It exits 0 whenever the run completed,
 * whatever the guest did, and 2 for a usage or setup error.
 */
#define _GNU_SOURCE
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
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE ((uint64_t)4096)
#define CODE_BASE ((uint64_t)0x10000000)
#define INPUT_BASE ((uint64_t)0x20000000)
#define STACK_BASE ((uint64_t)0x30000000)
#define SHARE_BASE ((uint64_t)0x50000000)
#define STACK_SIZE ((uint64_t)64 * 1024)
#define MAX_INPUT ((uint64_t)4096)
#define MAX_CODE ((uint64_t)65536)
#define MAX_STEPS ((uint64_t)65536)
#define MAX_TIMEOUT_MS ((uint64_t)300000)
#define MAX_RSS_BYTES ((uint64_t)1024 * 1024 * 1024)
#define MAX_CAPTURE ((uint64_t)4 * 1024 * 1024)
#define MAX_STDOUT_CAPTURE ((uint64_t)64 * 1024 * 1024)
#define OUTPUT_FSIZE_LIMIT ((uint64_t)64 * 1024 * 1024)
#define MAX_ELF_BYTES ((uint64_t)64 * 1024 * 1024)
#define MAX_SEGMENTS 16
#define MAX_ARGV 256
#define WATCH_BYTES 64
#define NGREGS 16

/* The child could not give the guest the writable output directory its caller asked for. */
#define CHILD_NO_OUTPUT 119
/* What the child leaves with when it has no file system boundary at all: no chroot and no
 * ruleset. The parent turns that into a setup error, so the guest never runs that way. */
#define CHILD_NO_ISOLATION 124
/* The child could not map the image as its segments describe. */
#define CHILD_ELF_LAYOUT 126
/* The child could not give the guest the read-only fixture directory its caller asked for. */
#define CHILD_NO_FIXTURE 127

/* PT_LOAD: the one program header type this helper maps. */
#define PT_LOAD 1
#define PF_X 1
#define PF_W 2
#define PF_R 4
#define ET_EXEC 2

/* ucontext register order on x86-64: r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp. */
static const char *const REG_NAMES[NGREGS] = {"r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
                                              "rdi", "rsi", "rbp", "rbx", "rdx", "rax", "rcx", "rsp"};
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

static const char *const STEP_NAMES[11] = {"offset", "rax",  "rdi", "rsi", "rcx", "rdx",
                                           "r8",     "r9",   "r10", "r11", "rflags"};
static const char *const OUTCOMES[] = {"returned", "exited", "trap",      "fault", "seccomp",
                                       "timeout",  "cpu-limit", "step-limit", "setup", "none"};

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

/* ---- guest entry ----------------------------------------------------- */

/*
 * Set the leaf ABI registers, then call the guest. Two traps bracket the guest: the one
 * before the call tells the helper the guest is about to start, and the one after the
 * call tells it the guest returned. They are named labels, so the parent knows both
 * addresses without the child writing anything after the shared page goes read-only.
 *
 * Every address here is RIP-relative, so nothing depends on a register the guest might
 * clobber; the volatile registers are zeroed first, so a trace of the same bytes on the
 * same input is identical every run.
 */
/* Referenced by name from the entry stub, so the compiler must not drop them. */
static void *g_entry_code __attribute__((used));
static void *g_entry_buf __attribute__((used));
static void *g_entry_stack __attribute__((used));
static uint64_t g_entry_len __attribute__((used));

extern char guest_stub_entry[];
extern char guest_trap_after_setup[];
extern char guest_trap_on_return[];
extern char guest_elf_entry[];
extern char guest_elf_trap[];

__asm__(".text\n"
        ".globl guest_stub_entry\n"
        "guest_stub_entry:\n"
        "  movq g_entry_buf(%rip), %rdi\n"
        "  movq g_entry_len(%rip), %rsi\n"
        "  movq g_entry_stack(%rip), %rsp\n"
        "  xorl %eax, %eax\n"
        "  xorl %ecx, %ecx\n"
        "  xorl %edx, %edx\n"
        "  xorl %r8d, %r8d\n"
        "  xorl %r9d, %r9d\n"
        "  xorl %r10d, %r10d\n"
        "  xorl %r11d, %r11d\n"
        ".globl guest_trap_after_setup\n"
        "guest_trap_after_setup:\n"
        "  int3\n"
        "  callq *g_entry_code(%rip)\n"
        ".globl guest_trap_on_return\n"
        "guest_trap_on_return:\n"
        "  int3\n"
        "  movl $231, %eax\n"
        "  xorl %edi, %edi\n"
        "  syscall\n"
        "  ud2\n");

static void __attribute__((noreturn)) enter_guest(void) {
  void (*stub)(void) = (void (*)(void))(uintptr_t)guest_stub_entry;
  stub();
  __builtin_unreachable();
}

/* A whole program is entered, not called: the stack it was given is the one the kernel
 * would have built, and the jump goes to the address the image names. The trap before the
 * jump is the same marker the leaf stub raises, so the parent learns the guest started
 * without the child writing anything after the shared page goes read-only. RDX is zeroed
 * because the ABI gives it to the dynamic loader as the address of a finalizer, and this
 * program has no loader. */
static uint64_t g_elf_rip __attribute__((used));
static uint64_t g_elf_rsp __attribute__((used));

__asm__(".text\n"
        ".globl guest_elf_entry\n"
        "guest_elf_entry:\n"
        "  movq g_elf_rsp(%rip), %rsp\n"
        "  movq g_elf_rip(%rip), %rax\n"
        "  xorl %edx, %edx\n"
        ".globl guest_elf_trap\n"
        "guest_elf_trap:\n"
        "  int3\n"
        "  jmpq *%rax\n");

static void __attribute__((noreturn)) enter_program(uint64_t entry, uint64_t rsp) {
  g_elf_rip = entry;
  g_elf_rsp = rsp;
  void (*stub)(void) = (void (*)(void))(uintptr_t)guest_elf_entry;
  stub();
  __builtin_unreachable();
}

/* ---- isolation ------------------------------------------------------- */

/* The syscalls a caller may declare by name, and the numbers they mean on x86-64. A name
 * this table does not list cannot be declared: the filter is built from the table, so an
 * unknown name is a setup error and never a silently dropped entry. */
typedef struct { const char *name; int nr; } syscall_name;
static const syscall_name SYSCALL_NAMES[] = {
    {"read", SYS_read},         {"write", SYS_write},         {"readv", SYS_readv},
    {"writev", SYS_writev},     {"open", SYS_open},           {"openat", SYS_openat},
    {"close", SYS_close},       {"lseek", SYS_lseek},         {"fstat", SYS_fstat},
    {"dup", SYS_dup},           {"dup2", SYS_dup2},           {"dup3", SYS_dup3},
    {"fcntl", SYS_fcntl},
    {"newfstatat", SYS_newfstatat}, {"statx", SYS_statx},     {"getdents64", SYS_getdents64},
    {"readlink", SYS_readlink}, {"readlinkat", SYS_readlinkat}, {"faccessat", SYS_faccessat},
    {"faccessat2", SYS_faccessat2}, {"getcwd", SYS_getcwd},   {"mmap", SYS_mmap},
    {"munmap", SYS_munmap},     {"mprotect", SYS_mprotect},   {"madvise", SYS_madvise},
    {"brk", SYS_brk},           {"arch_prctl", SYS_arch_prctl}, {"set_tid_address", SYS_set_tid_address},
    {"set_robust_list", SYS_set_robust_list}, {"rseq", SYS_rseq}, {"prlimit64", SYS_prlimit64},
    {"getrandom", SYS_getrandom}, {"futex", SYS_futex},        {"rt_sigreturn", SYS_rt_sigreturn},
    {"rt_sigaction", SYS_rt_sigaction}, {"rt_sigprocmask", SYS_rt_sigprocmask},
    {"sigaltstack", SYS_sigaltstack}, {"clock_gettime", SYS_clock_gettime},
    {"nanosleep", SYS_nanosleep}, {"getpid", SYS_getpid},      {"gettid", SYS_gettid},
    {"getuid", SYS_getuid},     {"geteuid", SYS_geteuid},      {"getgid", SYS_getgid},
    {"getegid", SYS_getegid},   {"uname", SYS_uname},          {"sysinfo", SYS_sysinfo},
    {"ioctl", SYS_ioctl},       {"exit", SYS_exit},            {"exit_group", SYS_exit_group},
    {"tgkill", SYS_tgkill},     {"sched_yield", SYS_sched_yield},
};

/* The leaf ABI's set: what a single verified leaf may use, and nothing else. */
static const char *const LEAF_SYSCALLS[] = {"read", "write", "exit_group", "rt_sigreturn"};
/* The whole-program default: what a static C program needs to start, read a directory,
 * write, and exit. The startup part was measured on a statically linked glibc program,
 * which reaches readlinkat, brk, arch_prctl, set_tid_address, set_robust_list, rseq,
 * prlimit64, getrandom, and mprotect before it calls anything the program wrote. It is a
 * declared list and not a proof: nothing here says the image calls only these, and
 * deriving the set from the image belongs to a later phase. */
static const char *const ELF_SYSCALLS[] = {
    "read",   "write",   "writev",  "openat", "close",  "lseek",       "fstat",
    "dup",    "dup2",    "dup3",    "fcntl",  "newfstatat", "getdents64", "readlinkat",
    "mmap", "munmap", "mprotect", "brk",
    "arch_prctl", "set_tid_address", "set_robust_list", "rseq", "prlimit64", "getrandom",
    "futex",  "rt_sigreturn", "ioctl", "exit", "exit_group",
};
#define LEAF_SYSCALL_COUNT ((sizeof LEAF_SYSCALLS) / sizeof LEAF_SYSCALLS[0])
#define ELF_SYSCALL_COUNT ((sizeof ELF_SYSCALLS) / sizeof ELF_SYSCALLS[0])
#define MAX_DECLARED 128

/* Numbers the filter admits, in the order they were declared. */
static int g_declared[MAX_DECLARED];
static int g_declared_count;
/* Built from the declared set; the child installs it unchanged. The program is the arch
 * check, one equality test per declared number, the kill they jump over, and the allow. */
#define FILTER_LENGTH(n) (4 + (n) + 2)
static struct sock_filter g_filter[FILTER_LENGTH(MAX_DECLARED)];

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

/* Turn a declared set into one filter: the arch check, then one equality test per number
 * that jumps past the trap, then the trap. SECCOMP_RET_TRAP aborts an undeclared syscall
 * and raises SIGSYS so the tracer catches the stop and kills the child with SIGKILL.
 * Killing the process directly from seccomp would instead enter Linux do_coredump(), which
 * ignores RLIMIT_CORE = 0 when core_pattern pipes to a handler like apport or
 * systemd-coredump and can stall exit past the wall-clock deadline. */
static void build_filter(void) {
  int n = g_declared_count;
  size_t k = 0;
  g_filter[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
  g_filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
  g_filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  g_filter[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
  for (int i = 0; i < n; i++)
    g_filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)g_declared[i], (uint8_t)(n - i), 0);
  g_filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  g_filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
}

/* Parse `--allow-syscalls`: a profile name, or a comma- or space-separated list. */
static int declare_syscalls(const char *spec, char *bad, size_t bad_size) {
  g_declared_count = 0;
  if (spec == NULL) spec = "elf-static";
  if (strcmp(spec, "leaf") == 0 || strcmp(spec, "leaf-v1") == 0) {
    for (size_t i = 0; i < LEAF_SYSCALL_COUNT; i++)
      if (add_declared(LEAF_SYSCALLS[i], bad, bad_size) != 0) return -1;
    build_filter();
    return 0;
  }
  if (strcmp(spec, "elf-static") == 0) {
    for (size_t i = 0; i < ELF_SYSCALL_COUNT; i++)
      if (add_declared(ELF_SYSCALLS[i], bad, bad_size) != 0) return -1;
    build_filter();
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
  }
  if (g_declared_count == 0) {
    snprintf(bad, bad_size, "the declared list is empty");
    return -1;
  }
  build_filter();
  return 0;
}

static int install_seccomp(void) {
  struct sock_fprog prog;
  prog.len = (unsigned short)FILTER_LENGTH(g_declared_count);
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
static int install_landlock(int read_fd, int write_fd) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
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
    uint64_t allowed = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                       LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |
                       LANDLOCK_ACCESS_FS_REMOVE_FILE;
    if (abi >= 3) allowed |= LANDLOCK_ACCESS_FS_TRUNCATE;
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
  uint64_t base, len, file_off, file_size, page_off;
  uint32_t flags;
} elf_segment;

typedef struct {
  uint64_t entry, phoff, phentsize, phnum;
  int count;
  elf_segment segment[MAX_SEGMENTS];
} elf_image;

/* Everything one run is made of: the bytes, the input, and, in whole-program mode, the
 * parsed image, its arguments, and the directory the guest may read. */
typedef struct {
  const uint8_t *code;
  uint64_t code_len;
  const uint8_t *input;
  uint64_t input_len;
  const elf_image *elf;
  int argc;
  const char *argv[MAX_ARGV];
  uint64_t stack_bytes;
  const char *root;
  const char *fixture_dir;
  const char *output_dir;
  uint64_t cpu_ms, rss_bytes;
} guest_plan;
#define MAX_REGIONS 20
typedef struct {
  uint64_t base, len, file_off;
  uint32_t name, perms;
} region_rec;
/* Addresses only: the guest can read this page, and it is read-only before the guest
 * runs, so nothing here can change a verdict. */
typedef struct {
  volatile uint64_t code_base, code_len, input_base, stack_top, stack_base, stack_len, entry, top;
  volatile int64_t root, fs, fixture, output;
  volatile int region_count;
  volatile region_rec region[MAX_REGIONS];
} shared_page;
enum { OUT_RETURNED, OUT_EXITED, OUT_TRAP, OUT_FAULT, OUT_SECCOMP, OUT_TIMEOUT, OUT_CPU_LIMIT,
       OUT_STEP_LIMIT, OUT_SETUP, OUT_NONE };
/* offset, rax, rdi, rsi, rcx, rdx, r8, r9, r10, r11, rflags */
typedef struct { uint64_t v[11]; } trace_step;

static shared_page *g_share;

enum { REG_CODE = 1, REG_INPUT, REG_INPUT_GUARD, REG_STACK, REG_STACK_GUARD, REG_TEXT, REG_DATA, REG_RODATA };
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
 * image the helper cannot map as written is not a weaker run: nothing starts. */
static int elf_parse(const uint8_t *p, uint64_t len, elf_image *img, const char **error) {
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
  if (type == 3) {
    /* ET_DYN: the image asks to be placed at an address of the loader's choosing, and
     * choosing one would be the helper deciding where the program's bytes go. */
    *error = "elf-dynamic-base";
    return -1;
  }
  if (type != ET_EXEC) {
    *error = "elf-type";
    return -1;
  }
  if (rd16(p + 18) != 62) {
    *error = "elf-machine";
    return -1;
  }
  img->entry = rd64(p + 24);
  img->phoff = rd64(p + 32);
  img->phentsize = rd16(p + 54);
  img->phnum = rd16(p + 56);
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
  uint64_t total_mapped = 0;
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
      *error = "elf-dynamic";
      return -1;
    }
    if (ptype != PT_LOAD) continue;
    if (img->count == MAX_SEGMENTS) {
      *error = "elf-segments";
      return -1;
    }
    elf_segment seg;
    seg.flags = rd32(ph + 4);
    uint64_t file_off = rd64(ph + 8);
    uint64_t vaddr = rd64(ph + 16);
    uint64_t file_size = rd64(ph + 32);
    uint64_t mem_size = rd64(ph + 40);
    uint64_t file_end = 0;
    if (file_size > mem_size || add_u64(file_off, file_size, &file_end) != 0 || file_end > len) {
      *error = "elf-segment";
      return -1;
    }
    if (mem_size == 0) continue; /* nothing to map, so nothing to check */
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

/* Map the page each PT_LOAD segment starts in, and copy its bytes so that its first one
 * lands at the address the header names. A page already taken is a setup error, never a
 * relocation. */
static int map_segments(const elf_image *img, const uint8_t *file, uint64_t file_len) {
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
    int prot = segment_protection(seg->flags);
    if (prot != (PROT_READ | PROT_WRITE) && mprotect(got, seg->len, prot) != 0) return -1;
    /* Memory past the file bytes is zero, from the anonymous mapping, as the image asks. */
    uint32_t name = (seg->flags & PF_X) != 0 ? REG_TEXT : ((seg->flags & PF_W) != 0 ? REG_DATA : REG_RODATA);
    uint32_t perms = (seg->flags & PF_X) != 0 ? PERM_RX : ((seg->flags & PF_W) != 0 ? PERM_RW : PERM_R);
    add_region(name, perms, seg->base, seg->len, seg->file_off);
  }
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

  /* argc, argv, the null that ends it, the null that ends an empty environment, and 13
   * auxiliary pairs plus AT_NULL. The count is fixed, so the vector's address is known
   * before any of it is written. */
  const uint64_t aux_pairs = 14;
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
  uint64_t phdr = 0;
  if (add_u64(img->segment[0].base, img->phoff, &phdr) != 0) return -1;
  uint64_t *w = (uint64_t *)(uintptr_t)sp;
  uint64_t k = 0;
  w[k++] = (uint64_t)plan->argc;
  for (int i = 0; i < plan->argc; i++) w[k++] = argp[i];
  w[k++] = 0;
  w[k++] = 0; /* envp is empty: the guest is given no environment */
  w[k++] = 4; w[k++] = PAGE;                              /* AT_PHENT */
  w[k++] = 5; w[k++] = img->phnum;                        /* AT_PHNUM */
  w[k++] = 3; w[k++] = phdr;                              /* AT_PHDR */
  w[k++] = 6; w[k++] = PAGE;                              /* AT_PAGESZ */
  w[k++] = 9; w[k++] = img->entry;                        /* AT_ENTRY */
  w[k++] = 7; w[k++] = 0;                                 /* AT_BASE: no loader */
  w[k++] = 8; w[k++] = 0;                                 /* AT_FLAGS */
  w[k++] = 11; w[k++] = (uint64_t)getuid();               /* AT_UID */
  w[k++] = 12; w[k++] = (uint64_t)geteuid();              /* AT_EUID */
  w[k++] = 13; w[k++] = (uint64_t)getgid();               /* AT_GID */
  w[k++] = 14; w[k++] = (uint64_t)getegid();              /* AT_EGID */
  w[k++] = 23; w[k++] = 0;                                /* AT_SECURE */
  w[k++] = 25; w[k++] = random_bytes;                      /* AT_RANDOM */
  w[k++] = 0; w[k++] = 0;                                  /* AT_NULL */
  if (k != words) return -1; /* the count above and the vector written here disagree */
  *sp_out = sp;
  return 0;
}

static uint8_t *read_file(const char *path, uint64_t max, uint64_t *len, int *too_large) {
  *too_large = 0;
  int fd = open(path, O_RDONLY);
  if (fd < 0) return NULL;
  size_t cap = 4096;
  uint8_t *data = malloc(cap);
  uint64_t n = 0;
  if (data == NULL) return NULL;
  for (;;) {
    if (n == cap) {
      if (cap > max) {
        *too_large = 1;
        break;
      }
      cap *= 2;
      uint8_t *grow = realloc(data, cap);
      if (grow == NULL) return NULL;
      data = grow;
    }
    ssize_t got = read(fd, data + n, cap - n);
    if (got < 0) {
      if (errno == EINTR) continue;
      return NULL;
    }
    if (got == 0) break;
    n += (uint64_t)got;
  }
  close(fd);
  *len = n;
  return data;
}

/* ---- the child ------------------------------------------------------- */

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
    if (snprintf(target, sizeof target, "%s/fixture", plan->root) > 0 && mkdir(target, 0555) == 0 &&
        mount(plan->fixture_dir, target, NULL, MS_BIND | MS_REC, NULL) == 0 &&
        mount(NULL, target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) == 0)
      fixture_mounted = 1;
  }
  int output_mounted = 0;
  if (write_fd >= 0 && plan->root != NULL) {
    char target[4096];
    if (snprintf(target, sizeof target, "%s/output", plan->root) > 0 && mkdir(target, 0755) == 0 &&
        mount(plan->output_dir, target, NULL, MS_BIND | MS_REC, NULL) == 0)
      output_mounted = 1;
  }
  if (plan->root != NULL && chroot(plan->root) == 0 && chdir("/") == 0) root_ok = 1;

  uint64_t mapped = 0;
  if (plan->elf != NULL) {
    if (map_segments(plan->elf, plan->code, plan->code_len) != 0) _exit(CHILD_ELF_LAYOUT);
    /* The leaf's single code range does not exist here: the segments are the ranges, and
     * they are in the region table. */
    g_share->code_base = 0;
    g_share->code_len = 0;
    g_share->entry = plan->elf->entry;
    for (int i = 0; i < plan->elf->count; i++) {
      if (add_u64(mapped, plan->elf->segment[i].len, &mapped) != 0) _exit(CHILD_ELF_LAYOUT);
    }
  } else {
    uint64_t code_total = 0, code_pages = 0;
    if (round_up_page(plan->code_len, &code_pages) != 0) _exit(121);
    uint8_t *code_map = map_guarded(CODE_BASE, plan->code_len, &code_total);
    if (code_map == NULL || mprotect(code_map, code_pages, PROT_READ | PROT_WRITE) != 0) _exit(121);
    g_share->code_base = (uint64_t)(uintptr_t)code_map;
    memcpy(code_map, plan->code, plan->code_len);
    if (mprotect(code_map, code_pages, PROT_READ | PROT_EXEC) != 0) _exit(121);
    add_region(REG_CODE, PERM_RX, (uint64_t)(uintptr_t)code_map, code_pages, 0);
    if (add_u64(mapped, code_total, &mapped) != 0) _exit(121);
  }

  /* The input is right-aligned in its run, so buf[len] is the guard page even at len 0. */
  uint64_t input_pages_bytes = 0, input_total = 0;
  if (round_up_page(plan->input_len, &input_pages_bytes) != 0 ||
      add_u64(input_pages_bytes, 2 * PAGE, &input_total) != 0)
    _exit(122);
  void *input_run = mmap((void *)(uintptr_t)INPUT_BASE, input_total, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (input_run == MAP_FAILED)
    input_run = mmap(NULL, input_total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (input_run == MAP_FAILED) _exit(122);
  uint8_t *body = (uint8_t *)input_run + PAGE;
  if (input_pages_bytes > 0) {
    if (mprotect(body, input_pages_bytes, PROT_READ | PROT_WRITE) != 0) _exit(122);
    memcpy(body + input_pages_bytes - plan->input_len, plan->input, plan->input_len);
    if (mprotect(body, input_pages_bytes, PROT_READ) != 0) _exit(122);
    add_region(REG_INPUT, PERM_R, (uint64_t)(uintptr_t)body, input_pages_bytes, 0);
  }
  uint8_t *buf = body + input_pages_bytes - plan->input_len;
  g_share->input_base = (uint64_t)(uintptr_t)buf;
  add_region(REG_INPUT_GUARD, PERM_NONE, (uint64_t)(uintptr_t)body + input_pages_bytes, PAGE, 0);

  uint64_t stack_total = 0;
  uint64_t stack_bytes = plan->elf != NULL ? plan->stack_bytes : STACK_SIZE;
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
  if (add_u64(mapped, plan->rss_bytes, &as_limit) != 0) _exit(CHILD_ELF_LAYOUT);
  uint64_t fsize_limit = plan->output_dir != NULL ? OUTPUT_FSIZE_LIMIT : 0;
  set_limit(RLIMIT_CORE, 0, 0);
  set_limit(RLIMIT_CPU, cpu_s, cpu_s + 1);
  set_limit(RLIMIT_AS, as_limit, as_limit);
  set_limit(RLIMIT_FSIZE, fsize_limit, fsize_limit);
  set_limit(RLIMIT_NOFILE, 8, 8);
  set_limit(RLIMIT_STACK, stack_bytes, stack_bytes);
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(120);

  g_entry_code = (void *)(uintptr_t)g_share->code_base;
  g_entry_buf = buf;
  g_entry_len = plan->input_len;
  g_entry_stack = stack_top;

  int fs_ok = install_landlock(read_fd, write_fd) == 0;
  /* With a root to enter, the fixture and output dirs are reachable only through their mounts.
   * Without a root, the Landlock ruleset is the boundary and each keeps the path the caller gave. */
  int fixture_ok = fixture_mounted || (read_fd >= 0 && fs_ok && !root_ok);
  if (read_fd >= 0 && !fixture_ok) _exit(CHILD_NO_FIXTURE);
  if (read_fd >= 0) close(read_fd);
  int output_ok = output_mounted || (write_fd >= 0 && fs_ok && !root_ok);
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

  /* The shared page carries addresses and the isolation result, and the guest must not be
   * able to change them. This is the last write to it, and it happens before the first
   * guest instruction. */
  if (mprotect(g_share, PAGE, PROT_READ) != 0) _exit(121);

  /* Stop here, under the tracer, before the seccomp filter goes on: installing it is a
   * syscall, and so are the remaining steps a setup failure needs. The guest never runs
   * unfiltered. */
  if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(120);
  raise(SIGSTOP);

  if (install_seccomp() != 0) _exit(120);
  if (plan->elf != NULL) enter_program(plan->elf->entry, g_share->top);
  enter_guest();
}

/* ---- the parent ------------------------------------------------------ */

typedef struct { uint8_t *data; uint64_t len, cap, limit; int truncated; } capture;

/* Read what is there now. Bytes past the cap are counted and dropped, so a guest that
 * writes a lot cannot make the parent allocate more than `limit`. */
static void drain(int fd, capture *c) {
  for (;;) {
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

static void regs_from_ptrace(const struct user_regs_struct *r, uint64_t out[NGREGS]) {
  uint64_t v[NGREGS] = {(uint64_t)r->r8, (uint64_t)r->r9, (uint64_t)r->r10, (uint64_t)r->r11,
                        (uint64_t)r->r12, (uint64_t)r->r13, (uint64_t)r->r14, (uint64_t)r->r15,
                        (uint64_t)r->rdi, (uint64_t)r->rsi, (uint64_t)r->rbp, (uint64_t)r->rbx,
                        (uint64_t)r->rdx, (uint64_t)r->rax, (uint64_t)r->rcx, (uint64_t)r->rsp};
  memcpy(out, v, sizeof v);
}

/* One hardware breakpoint or watchpoint stop, as the parent recorded it. `image_off` is
 * where `rip` falls in the bytes the caller named when it falls there at all, which is the
 * offset the host turns into a source line. */
#define MAX_HW_HITS 64
typedef struct {
  int slot, kind, hit, has_offset;
  uint64_t rip, addr, image_off;
  uint64_t dr6;
} hw_hit;

typedef struct {
  int outcome, status, sig, timed_out, have_fault, started, returned, reaped, exit_code, out_fd, err_fd;
  int offset_known, hw_armed;
  int hw_hit_count, hw_hits_truncated, hw_slot_hits[4];
  hw_hit hit[MAX_HW_HITS];
  uint64_t steps, wall_us, result;
  fault_rec fault;
  trace_step *trace;
  capture out, err;
} run_state;

/* Kill the guest and reap it. A traced task that is stopped reports its stop again, so
 * resume it until its death is reported. `reaped` records that this path saw the child
 * die: before the first stop `status` still holds its initial zero, and a zero status
 * reads as a clean exit, so no check of `status` alone can say whether a child is left. */
static void kill_and_reap(int pid, run_state *st) {
  kill(pid, SIGKILL);
  for (;;) {
    pid_t got = waitpid(pid, &st->status, 0);
    if (got == pid) {
      if (WIFEXITED(st->status) || WIFSIGNALED(st->status)) break;
      ptrace(PTRACE_CONT, pid, NULL, NULL);
      continue;
    }
    if (got < 0 && errno == EINTR) continue;
    break;
  }
  st->reaped = 1;
}

typedef struct { capture *out, *err; int out_fd, err_fd; } pipes;

/* Wait for one stop or exit, draining the pipes meanwhile.
 * 1 = stopped or exited, 0 = deadline passed, -1 = the child is gone.
 *
 * A traced child stops every few microseconds while it is single-stepped, so `spin`
 * yields instead of sleeping on a poll timeout, which keeps a round trip in the
 * microsecond range. A child running under a plain continue needs no polling either, but
 * the deadline still has to be checked, so there the parent sleeps briefly. */
static int wait_stop(int pid, int *status, uint64_t deadline, pipes *pl, int *timed_out, int spin) {
  struct pollfd fds[2] = {{pl->out_fd, POLLIN, 0}, {pl->err_fd, POLLIN, 0}};
  /* A stop that arrives within a few hundred yields is the common case: the guest went
   * straight from a resumed stop into the next trap. Yielding first keeps that round trip
   * in the microsecond range instead of paying a poll timeout for it. A guest that runs
   * for longer sleeps on the pipes and costs nothing. */
  uint64_t yields = spin ? 1u << 30 : 500;
  for (;;) {
    int r = waitpid(pid, status, WNOHANG);
    if (r == pid) return 1;
    if (r < 0 && errno != EINTR) return -1;
    drain(pl->out_fd, pl->out);
    drain(pl->err_fd, pl->err);
    if (now_us() > deadline) {
      *timed_out = 1;
      return 0;
    }
    if (yields > 0) {
      yields--;
      sched_yield();
    } else {
      poll(fds, 2, 1);
    }
  }
}

/* Build a fault record from the stop the guest is in: the signal, its siginfo, and the
 * registers, all read by the tracer. */
static void fault_from_stop(int pid, int sig, fault_rec *rec) {
  struct user_regs_struct regs;
  siginfo_t si;
  memset(&si, 0, sizeof si);
  memset(rec, 0, sizeof *rec);
  rec->signo = (uint32_t)sig;
  if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &si) == 0) {
    rec->code = (uint32_t)si.si_code;
    rec->addr = (uint64_t)(uintptr_t)si.si_addr;
  }
  if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == 0) {
    rec->rip = (uint64_t)regs.rip;
    regs_from_ptrace(&regs, rec->regs);
    /* The guest is stopped, so the words under its stack pointer can be read without
     * changing them. A word the guest cannot reach ends the window. */
    uint64_t sp = (uint64_t)regs.rsp;
    for (int i = 0; i < WATCH_BYTES / 8; i++) {
      errno = 0;
      long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)(sp + (uint64_t)i * 8), NULL);
      if (word == -1 && errno != 0) break;
      memcpy(rec->dump + (size_t)i * 8, &word, 8);
      rec->dump_len = (i + 1) * 8;
    }
  }
}

/* A legacy or REX prefix. The CPU ignores all of them in front of a breakpoint opcode: the
 * trap happens, and RIP still lands past the whole instruction. */
static int is_prefix(uint8_t b) {
  switch (b) {
    case 0x26: /* es */
    case 0x2E: /* cs */
    case 0x36: /* ss */
    case 0x3E: /* ds */
    case 0x64: /* fs */
    case 0x65: /* gs */
    case 0x66: /* operand size */
    case 0x67: /* address size */
    case 0xF0: /* lock */
    case 0xF2: /* repne */
    case 0xF3: /* rep */
      return 1;
    default:
      return b >= 0x40 && b <= 0x4F; /* REX */
  }
}

/* Whether a SIGTRAP stop at `rip` came from a trap the guest executed at `prev_rip`, the
 * address the previous stop resumed from. Only three encodings raise a trap, and each
 * leaves RIP just past itself: int3 (0xCC, one byte), int $3 (0xCD 0x03, two bytes), and
 * icebp (0xF1, one byte). Any of them may carry prefixes, which the CPU ignores, so the
 * bytes at `prev_rip` are read as a prefix run followed by the opcode; a classifier that
 * reads the first byte as the opcode takes a prefixed trap for a completed step and lets
 * the guest run on. Nothing else in the guest's code can raise SIGTRAP, so a stop that is
 * not one of these is the completion of a single step. */
static int guest_trap_at(const uint8_t *code, uint64_t code_len, uint64_t base, uint64_t prev_rip,
                         uint64_t rip) {
  if (prev_rip < base || prev_rip - base >= code_len) return 0;
  uint64_t off = prev_rip - base;
  /* An instruction is at most 15 bytes, so a longer run of prefixes has no opcode. */
  uint64_t end = off + 15 < code_len ? off + 15 : code_len;
  while (off < end && is_prefix(code[off])) off++;
  if (off >= code_len) return 0;
  if (code[off] == 0xCC || code[off] == 0xF1) return rip == base + off + 1;
  if (code[off] == 0xCD && off + 1 < code_len && code[off + 1] == 0x03) return rip == base + off + 2;
  return 0;
}

/* ---- debug registers ------------------------------------------------ */

/* Hardware breakpoints and watchpoints use DR0-DR3 and DR7, through PTRACE_POKEUSER. The
 * helper never writes a breakpoint opcode into a guest byte: the bytes it was given are
 * the bytes that run. `--break-offset` and `--watch-addr` arm the slots from the command
 * line; a run that names none clears all four before the first guest instruction, so a
 * stale breakpoint from another tracer cannot stop this run. */
typedef struct {
  uint64_t addr;
  /* The offset the caller named for an execute slot, in the bytes it gave the run. */
  uint64_t image_off;
  /* 1 = execute, 2 = write, 3 = read or write; 0 leaves the slot empty. */
  int kind;
  /* 1, 2, 4, or 8 bytes. */
  int len;
  /* True while `addr` is still an offset from the code base the child maps. */
  int relative;
} hw_slot;
typedef struct { hw_slot slot[4]; int count; } hw_config;

/* What the caller asked for, in the order it named the slots. The child decides where its
 * bytes land, so a leaf's execute slot keeps its offset here until the first stop. */
static hw_config g_hw;

static int poke_user(int pid, size_t offset, uint64_t value) {
  return ptrace(PTRACE_POKEUSER, pid, (void *)(uintptr_t)offset, (void *)(uintptr_t)value);
}

static int peek_user(int pid, size_t offset, uint64_t *value) {
  errno = 0;
  long got = ptrace(PTRACE_PEEKUSER, pid, (void *)(uintptr_t)offset, NULL);
  if (got == -1 && errno != 0) return -1;
  *value = (uint64_t)got;
  return 0;
}

/* DR7: the local enable bit and the length/read-write encoding for each armed slot. */
static uint64_t dr7_for(const hw_config *cfg) {
  uint64_t dr7 = 0;
  for (int i = 0; i < 4; i++) {
    const hw_slot *slot = &cfg->slot[i];
    if (slot->kind == 0) continue;
    uint64_t rw = slot->kind == 1 ? 0 : (slot->kind == 2 ? 1 : 3);
    uint64_t len = slot->len == 1 ? 0 : (slot->len == 2 ? 1 : (slot->len == 8 ? 2 : 3));
    dr7 |= (uint64_t)1 << (2 * i);
    dr7 |= rw << (16 + 4 * i);
    dr7 |= len << (18 + 4 * i);
  }
  return dr7;
}

static int arm_debug_regs(int pid, const hw_config *cfg, int *armed) {
  *armed = 0;
  for (int i = 0; i < 4; i++) {
    size_t offset = offsetof(struct user, u_debugreg[0]) + (size_t)i * 8;
    if (poke_user(pid, offset, cfg->slot[i].addr) != 0) return -1;
    if (cfg->slot[i].kind != 0) (*armed)++;
  }
  if (poke_user(pid, offsetof(struct user, u_debugreg[7]), dr7_for(cfg)) != 0) return -1;
  return 0;
}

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

/* Drive the guest from its first instruction to its exit, and record what it did. Every
 * outcome here is read from a stop or from the exit status, so a guest that forges what
 * it can write still cannot forge its verdict. */
static void run_guest(int pid, uint64_t deadline, uint64_t max_steps, const uint8_t *code, int single_step,
                      int program, run_state *st) {
  pipes pl = {&st->out, &st->err, st->out_fd, st->err_fd};
  /* Where the last stop left the guest, which is where the next instruction starts. A
   * SIGTRAP is traced back to the instruction that raised it from here. */
  uint64_t prev_rip = program ? (uint64_t)(uintptr_t)guest_elf_trap + 1
                             : (uint64_t)(uintptr_t)guest_trap_after_setup + 1;
  /* Set when the stop was an execute breakpoint, so the resume clears the fault for the
   * instruction the guest is about to run. */
  int resume_rf = 0;
  /* The first stop is the one the child raises for its tracer. If it never comes, the run
   * is over either way: kill whatever the child is doing and reap it here. Its status is
   * still the initial zero on this path, and a zero status reads as a clean exit, so the
   * check has to be on whether this code saw the child die, not on the status. */
  int first = wait_stop(pid, &st->status, deadline, &pl, &st->timed_out, single_step);
  if (first != 1 || !WIFSTOPPED(st->status)) {
    if (first == 1) {
      st->reaped = 1;
    } else {
      kill_and_reap(pid, st);
    }
    return;
  }
  ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL);
  /* The debug registers are the supervisor's, and they start clean: every slot the caller
   * did not name is cleared here, before the first guest instruction. A leaf's execute slot
   * still holds an offset, and the child has mapped its bytes by now. */
  hw_config hw;
  memset(&hw, 0, sizeof hw);
  hw.count = g_hw.count;
  for (int i = 0; i < 4; i++) {
    hw.slot[i] = g_hw.slot[i];
    if (hw.slot[i].kind != 0 && hw.slot[i].relative) hw.slot[i].addr += g_share->code_base;
  }
  int armed = 0;
  /* A kernel that refuses the registers refuses the run: it must not quietly go on with a
   * breakpoint the caller asked for. No guest instruction has run at this point. */
  if (arm_debug_regs(pid, &hw, &armed) != 0) return;
  st->hw_armed = armed;
  ptrace(PTRACE_CONT, pid, NULL, NULL);

  for (;;) {
    if (wait_stop(pid, &st->status, deadline, &pl, &st->timed_out, single_step) != 1) return;
    if (WIFEXITED(st->status) || WIFSIGNALED(st->status)) {
      st->reaped = 1;
      /* A death that never became a stop: the kernel killed the guest outright. Which
       * signal did it names the outcome, and it is the kernel's word, not the guest's. */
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
    int sig = WSTOPSIG(st->status);
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) != 0) return;
    uint64_t base = g_share->code_base, code_len = g_share->code_len;
    uint64_t rip = (uint64_t)regs.rip;
    int inside = rip >= base && rip - base < code_len;
    /* Whether this stop completed an instruction, which is what a trace records. An execute
     * breakpoint stops before its instruction runs, so that stop is not one. */
    int counts_as_a_step = 1;

    if (sig == SIGTRAP) {
      /* A hardware breakpoint or watchpoint stops the guest with a debug exception, which
       * arrives as SIGTRAP and names the slot in DR6. DR6 is read and cleared at every
       * SIGTRAP, because its bits are sticky: an earlier hit must not make a later guest
       * trap look like a breakpoint, and the guest's own trap is never swallowed. */
      uint64_t dr6 = 0;
      int have_dr6 = peek_user(pid, offsetof(struct user, u_debugreg[6]), &dr6) == 0;
      if (have_dr6) (void)poke_user(pid, offsetof(struct user, u_debugreg[6]), 0);
      if (have_dr6 && (dr6 & 0xF) != 0) {
        /* One stop can name more than one slot, so each set bit is one hit. */
        int any_execute = 0;
        for (int i = 0; i < 4; i++) {
          if ((dr6 & ((uint64_t)1 << i)) == 0 || hw.slot[i].kind == 0) continue;
          if (hw.slot[i].kind == 1) any_execute = 1;
          record_hit(st, i, hw.slot[i].kind, dr6, rip, hw.slot[i].addr);
        }
        /* BS says the stop is the end of a single-step, and that stop can carry a data hit
         * too. Without BS an execute slot stops the guest before its instruction. */
        int before_execute = any_execute && (dr6 & 0x4000) == 0;
        /* An execute breakpoint stops before the instruction runs, so resuming on the same
         * address would stop on it again. RF in EFLAGS suppresses that one fault, and the
         * processor clears RF again after the instruction. The instruction itself has not
         * run yet, so this stop is not a step of the trace either. */
        if (before_execute) {
          resume_rf = 1;
          counts_as_a_step = 0;
        }
      } else {
        /* Four things stop a traced guest with SIGTRAP: the trap before its first
         * instruction, the trap after it returned, the completion of a single step, and a
         * trap the guest raised itself (int3, int $3, icebp, ...). Only the last one is the
         * guest's, and it is never swallowed: a trap the guest raised is reported as a trap.
         * An int3 leaves RIP one past the byte it trapped on. */
        if (!program && rip - 1 == (uint64_t)(uintptr_t)guest_trap_on_return) {
          st->returned = 1;
          st->result = (uint64_t)regs.rax;
          ptrace(PTRACE_CONT, pid, NULL, NULL);
          continue;
        }
        if (rip - 1 == (uint64_t)(uintptr_t)(program ? guest_elf_trap : guest_trap_after_setup)) {
          st->started = 1;
          prev_rip = rip;
          if (!single_step) ptrace(PTRACE_CONT, pid, NULL, NULL);
          else ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
          continue;
        }
        /* A single step is the one SIGTRAP here that is not the guest's, and only a traced
         * run produces it. The signal info cannot separate them: a step over a syscall
         * reports TRAP_BRKPT, the same code an int3 raises, and an icebp reports TRAP_TRACE,
         * the same code a step does. The instruction that ran is what tells them apart, and
         * the previous stop named where it started. A plain run is never single-stepped, so
         * there every SIGTRAP left is the guest's. */
        if (!single_step || guest_trap_at(code, code_len, base, prev_rip, rip)) {
          fault_from_stop(pid, SIGTRAP, &st->fault);
          if (rip - 1 >= base && rip - 1 < base + code_len && code[rip - 1 - base] == 0xCC) {
            st->fault.rip = rip - 1; /* int3 is one byte long */
            st->offset_known = 1;
          }
          st->have_fault = 1;
          st->outcome = OUT_TRAP;
          kill_and_reap(pid, st);
          return;
        }
      }
    } else if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE) {
      fault_from_stop(pid, sig, &st->fault);
      st->have_fault = 1;
      st->offset_known = 1;
      st->outcome = OUT_FAULT;
      kill_and_reap(pid, st);
      return;
    } else if (sig == SIGSYS) {
      st->outcome = OUT_SECCOMP;
      kill_and_reap(pid, st);
      return;
    } else if (sig == SIGXCPU) {
      st->outcome = OUT_CPU_LIMIT;
      kill_and_reap(pid, st);
      return;
    } else {
      /* A signal the guest did not ask for and cannot handle: report it as a fault. */
      fault_from_stop(pid, sig, &st->fault);
      st->have_fault = 1;
      st->offset_known = 1;
      st->outcome = OUT_FAULT;
      kill_and_reap(pid, st);
      return;
    }

    if (inside && counts_as_a_step) {
      if (st->trace != NULL) {
        if (st->steps >= max_steps) {
          st->outcome = OUT_STEP_LIMIT;
          kill_and_reap(pid, st);
          return;
        }
        /* One entry per instruction: the state the machine is in as it executes it. */
        uint64_t step[11] = {rip - base, (uint64_t)regs.rax, (uint64_t)regs.rdi, (uint64_t)regs.rsi,
                             (uint64_t)regs.rcx, (uint64_t)regs.rdx, (uint64_t)regs.r8,
                             (uint64_t)regs.r9, (uint64_t)regs.r10, (uint64_t)regs.r11,
                             (uint64_t)regs.eflags};
        memcpy(&st->trace[st->steps++], step, sizeof step);
      }
    }
    if (now_us() > deadline) {
      st->timed_out = 1;
      kill_and_reap(pid, st);
      return;
    }
    /* The instruction at `rip` is the one the next stop will have run. */
    prev_rip = rip;
    /* An execute breakpoint stopped the guest before this instruction ran, so RF goes into
     * the resume state to let it run once without the same fault. */
    if (resume_rf) {
      regs.eflags |= 0x10000u;
      ptrace(PTRACE_SETREGS, pid, NULL, &regs);
      resume_rf = 0;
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

int main(int argc, char **argv) {
  const char *code_path = NULL, *stdin_path = NULL, *root_path = NULL;
  const char *elf_path = NULL, *fixture_path = NULL, *output_path = NULL, *syscall_spec = NULL;
  const char *extra_argv[MAX_ARGV];
  int extra_argc = 0;
  uint64_t timeout_ms = 2000, cpu_ms = 1000, rss_bytes = 16 * 1024 * 1024;
  uint64_t stdout_cap = 65536, stderr_cap = 65536, max_steps = 4096;
  uint64_t max_code = MAX_CODE, max_input = MAX_INPUT, stack_bytes = STACK_SIZE;
  int max_code_given = 0, max_input_given = 0;
  int trace = 0, require_namespaces = 1;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : "";
    if (strcmp(a, "--trace") == 0) {
      trace = 1;
      continue;
    }
    if (strcmp(a, "--require-namespaces") == 0) {
      require_namespaces = 1;
      continue;
    }
    if (strcmp(a, "--allow-no-namespaces") == 0) {
      require_namespaces = 0;
      continue;
    }
    if (*v == 0) return fail(2, "usage", a);
    if (strcmp(a, "--elf") == 0) elf_path = v;
    else if (strcmp(a, "--fixture-dir") == 0) fixture_path = v;
    else if (strcmp(a, "--output-dir") == 0) output_path = v;
    else if (strcmp(a, "--allow-syscalls") == 0) syscall_spec = v;
    else if (strcmp(a, "--argv") == 0) {
      if (extra_argc >= MAX_ARGV - 1) return fail(2, "too-many-arguments", "--argv");
      extra_argv[extra_argc++] = v;
    }
    else if (strcmp(a, "--max-code") == 0) { max_code = strtoull(v, NULL, 10); max_code_given = 1; }
    else if (strcmp(a, "--max-input") == 0) { max_input = strtoull(v, NULL, 10); max_input_given = 1; }
    else if (strcmp(a, "--stack-bytes") == 0) stack_bytes = strtoull(v, NULL, 10);
    else if (strcmp(a, "--code") == 0) code_path = v;
    else if (strcmp(a, "--stdin") == 0) stdin_path = v;
    else if (strcmp(a, "--root") == 0) root_path = v;
    else if (strcmp(a, "--timeout-ms") == 0) timeout_ms = strtoull(v, NULL, 10);
    else if (strcmp(a, "--cpu-ms") == 0) cpu_ms = strtoull(v, NULL, 10);
    else if (strcmp(a, "--rss-bytes") == 0) rss_bytes = strtoull(v, NULL, 10);
    else if (strcmp(a, "--stdout-cap") == 0) stdout_cap = strtoull(v, NULL, 10);
    else if (strcmp(a, "--stderr-cap") == 0) stderr_cap = strtoull(v, NULL, 10);
    else if (strcmp(a, "--max-steps") == 0) max_steps = strtoull(v, NULL, 10);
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
    } else return fail(2, "usage", a);

    i++;
  }
  if (elf_path != NULL && code_path != NULL) return fail(2, "usage", "pass either --elf or --code, not both");
  if (elf_path == NULL && code_path == NULL) return fail(2, "usage", "--code FILE or --elf FILE is required");
  if (elf_path == NULL && (fixture_path != NULL || output_path != NULL || extra_argc > 0))
    return fail(2, "usage", "--argv, --fixture-dir, and --output-dir need --elf");
  /* A trace is one entry per instruction, and a whole program has far more of them than a
   * trace of a leaf is meant to hold. */
  if (elf_path != NULL && trace) return fail(2, "usage", "--trace needs --code");
  if (max_code > MAX_ELF_BYTES) max_code = MAX_ELF_BYTES;
  if (max_input > MAX_ELF_BYTES) max_input = MAX_ELF_BYTES;
  if (stack_bytes < 16 * 1024) stack_bytes = 16 * 1024;
  if (stack_bytes > 64 * 1024 * 1024) stack_bytes = 64 * 1024 * 1024;
  if (round_up_page(stack_bytes, &stack_bytes) != 0) return fail(2, "usage", "--stack-bytes");
  char bad_syscall[128] = {0};
  if (declare_syscalls(elf_path != NULL ? syscall_spec : "leaf", bad_syscall, sizeof bad_syscall) != 0)
    return fail(2, "unknown-syscall", bad_syscall);
  if (elf_path == NULL) {
    /* A leaf keeps the ceilings it has always had. */
    max_code = MAX_CODE;
    max_input = MAX_INPUT;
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
  elf_image image;
  if (elf_path != NULL) {
    const char *error = NULL;
    if (elf_parse(code, code_len, &image, &error) != 0) return fail(2, error, NULL);
    uint64_t needed = stack_bytes;
    for (int i = 0; i < image.count; i++) {
      if (add_u64(needed, image.segment[i].len, &needed) != 0) {
        return fail(2, "rss-limit-exceeded", "ELF segments exceed the address-space bound");
      }
    }
    if (needed > rss_bytes) {
      char detail[192];
      snprintf(detail, sizeof detail,
               "ELF segments and stack require %llu bytes, which exceeds --rss-bytes %llu; raise --rss-bytes to at least %llu",
               (unsigned long long)needed, (unsigned long long)rss_bytes, (unsigned long long)needed);
      return fail(2, "rss-limit-exceeded", detail);
    }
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
  int in_fd = open(stdin_path != NULL ? stdin_path : "/dev/null", O_RDONLY);
  if (in_fd < 0) return fail(2, "setup", "stdin");

  void *shared = mmap((void *)(uintptr_t)SHARE_BASE, PAGE, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (shared == MAP_FAILED)
    shared = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED) return fail(2, "setup", "shared page");
  g_share = (shared_page *)shared;
  g_share->code_len = code_len;

  /* The namespaces are created before the fork, so the guest is PID 1 of its own pid
   * namespace. A host that cannot provide them is a setup error unless the caller said
   * the run may go ahead without them. */
  long ns = syscall(SYS_unshare, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC |
                                    CLONE_NEWUTS | CLONE_NEWPID);
  int namespaces = ns == 0;
  if (!namespaces && require_namespaces)
    return fail(2, "namespaces-unavailable", "the guest needs unprivileged namespaces");

  /* An empty root for this run, created after the namespaces so it belongs to them. A
   * caller may name one instead, which is how a host that cannot chroot is exercised. */
  char root[] = "/tmp/zerolang-root-XXXXXX";
  int made_root = 0;
  const char *root_dir = root_path;
  if (root_dir == NULL && namespaces && mkdtemp(root) != NULL) {
    chmod(root, 0755);
    root_dir = root;
    made_root = 1;
  }

  int out_pipe[2], err_pipe[2];
  if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
    if (made_root) rmdir(root);
    return fail(2, "setup", "pipes");
  }
  for (int i = 0; i < 2; i++) {
    int fd = i == 0 ? out_pipe[0] : err_pipe[0];
    if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
      if (made_root) rmdir(root);
      return fail(2, "setup", "nonblock");
    }
  }

  pid_t pid = fork();
  if (pid < 0) {
    if (made_root) rmdir(root);
    return fail(2, "setup", "fork");
  }
  if (pid == 0) {
    dup2(in_fd, 0);
    dup2(out_pipe[1], 1);
    dup2(err_pipe[1], 2);
    syscall(SYS_close_range, 3u, ~0u, 0);
    guest_plan plan;
    memset(&plan, 0, sizeof plan);
    plan.code = code;
    plan.code_len = code_len;
    plan.input = input;
    plan.input_len = input_len;
    plan.elf = elf_path != NULL ? &image : NULL;
    plan.argc = 1 + extra_argc;
    plan.argv[0] = "image";
    for (int i = 0; i < extra_argc; i++) plan.argv[i + 1] = extra_argv[i];
    plan.stack_bytes = stack_bytes;
    plan.root = namespaces ? root_dir : NULL;
    plan.fixture_dir = fixture_path;
    plan.output_dir = output_path;
    plan.cpu_ms = cpu_ms;
    plan.rss_bytes = rss_bytes;
    child_run(&plan);
    _exit(125);
  }
  close(in_fd);
  close(out_pipe[1]);
  close(err_pipe[1]);

  run_state st;
  memset(&st, 0, sizeof st);
  st.outcome = OUT_NONE;
  st.out.limit = stdout_cap;
  st.err.limit = stderr_cap;
  st.out_fd = out_pipe[0];
  st.err_fd = err_pipe[0];
  st.trace = trace ? calloc((size_t)max_steps, sizeof(trace_step)) : NULL;
  uint64_t start = now_us();
  uint64_t deadline = start + timeout_ms * 1000;

  run_guest(pid, deadline, max_steps, code, trace, elf_path != NULL, &st);
  st.wall_us = now_us() - start;
  if (!st.reaped) kill_and_reap(pid, &st);
  drain(out_pipe[0], &st.out);
  drain(err_pipe[0], &st.err);

  /* The child left before the first guest instruction because it had no file system
   * boundary. The run did not happen, and the reply says why, the same way a host without
   * namespaces is reported. */
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_NO_ISOLATION) {
    if (made_root) rmdir(root);
    return fail(2, "isolation-unavailable", "chroot and the Landlock ruleset both failed");
  }
  /* The child could not lay the image out as its own headers describe, or could not give
   * the guest the fixture directory. Either way no guest instruction ran. */
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_ELF_LAYOUT) {
    if (made_root) rmdir(root);
    return fail(2, "elf-layout", "a segment address is already taken, or the stack is too small");
  }
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_NO_FIXTURE) {
    if (made_root) rmdir(root);
    return fail(2, "fixture-unavailable", "the run cannot mount the fixture directory read-only");
  }
  if (!st.started && WIFEXITED(st.status) && WEXITSTATUS(st.status) == CHILD_NO_OUTPUT) {
    if (made_root) rmdir(root);
    return fail(2, "output-unavailable", "the run cannot mount the output directory read-write");
  }
  /* The kernel refused the debug registers, so no guest instruction ran and the slots the
   * caller asked for were never there: the run is refused instead of going on without them. */
  if (g_hw.count > 0 && st.hw_armed < g_hw.count) {
    if (made_root) rmdir(root);
    return fail(2, "debug-arming", "the kernel refused the debug registers");
  }

  st.sig = WIFSIGNALED(st.status) ? WTERMSIG(st.status) : 0;
  st.exit_code = WIFEXITED(st.status) ? WEXITSTATUS(st.status) : 128 + st.sig;
  /* A recorded fault names how the guest failed, whichever way the parent stopped it:
   * a traced run and a plain run of the same bytes report the same status. */
  if (st.have_fault && !st.timed_out) {
    st.sig = (int)st.fault.signo;
    st.exit_code = 128 + st.sig;
  }
  if (st.timed_out) {
    st.outcome = OUT_TIMEOUT;
    st.exit_code = 128 + SIGKILL;
  } else if (st.outcome == OUT_NONE) {
    if (st.returned) {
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
  int ok = st.outcome == OUT_RETURNED || st.outcome == OUT_EXITED;

  outbuf b = {0};
  out_addf(&b, "{\"ok\":%s,\"outcome\":\"%s\"", ok ? "true" : "false", OUTCOMES[st.outcome]);
  out_addf(&b, ",\"result\":\"0x%llx\",\"resultDec\":\"%lld\"", (unsigned long long)st.result,
           (long long)(int64_t)st.result);
  out_addf(&b, ",\"exit\":%d", st.exit_code);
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
    out_addf(&b, ",\"stackDumpBase\":\"0x%llx\"", (unsigned long long)st.fault.regs[15]);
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
   * fixed name inside a root it entered, the mount point on the host when the mount holds
   * but the root did not, and the caller's own path when the ruleset is the boundary. */
  if (elf_path != NULL && fixture_path != NULL) {
    char wherever[4096];
    const char *where = fixture_path;
    if (g_share->fixture && g_share->root) {
      where = "/fixture";
    } else if (g_share->fixture && root_dir != NULL &&
               snprintf(wherever, sizeof wherever, "%s/fixture", root_dir) > 0) {
      where = wherever;
    }
    out_addf(&b, ",\"fixture\":{\"path\":\"%s\",\"readOnly\":true,\"mounted\":%s}",
             where, g_share->fixture ? "true" : "false");
  } else {
    out_addf(&b, ",\"fixture\":null");
  }
  if (elf_path != NULL && output_path != NULL) {
    char wherever[4096];
    const char *where = output_path;
    if (g_share->output && g_share->root) {
      where = "/output";
    } else if (g_share->output && root_dir != NULL &&
               snprintf(wherever, sizeof wherever, "%s/output", root_dir) > 0) {
      where = wherever;
    }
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
      for (int j = 1; j < 11; j++) out_reg(&b, STEP_NAMES[j], st.trace[i].v[j]);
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
           (unsigned long long)(elf_path != NULL ? stack_bytes : STACK_SIZE));
  out_addf(&b, ",\"wallUs\":%llu}\n", (unsigned long long)st.wall_us);
  fwrite(b.p, 1, b.n, stdout);
  if (made_root) rmdir(root);
  return 0;
}
