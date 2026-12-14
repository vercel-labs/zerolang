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
 *     rt_sigreturn. Every other syscall kills the process;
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
#define NGREGS 16

/* What the child leaves with when it has no file system boundary at all: no chroot and no
 * ruleset. The parent turns that into a setup error, so the guest never runs that way. */
#define CHILD_NO_ISOLATION 124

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

typedef struct { uint32_t signo, code; uint64_t rip, addr, regs[NGREGS]; } fault_rec;
/* Addresses only: the guest can read this page, and it is read-only before the guest
 * runs, so nothing here can change a verdict. */
typedef struct {
  volatile uint64_t code_base, code_len, input_base, stack_top;
  volatile int64_t root, fs;
} shared_page;
enum { OUT_RETURNED, OUT_EXITED, OUT_TRAP, OUT_FAULT, OUT_SECCOMP, OUT_TIMEOUT, OUT_CPU_LIMIT,
       OUT_STEP_LIMIT, OUT_SETUP, OUT_NONE };
/* offset, rax, rdi, rsi, rcx, rdx, r8, r9, r10, r11, rflags */
typedef struct { uint64_t v[11]; } trace_step;

static shared_page *g_share;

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

/* ---- isolation ------------------------------------------------------- */

static int install_seccomp(void) {
  static struct sock_filter filter[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_read, 4, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_write, 3, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit_group, 2, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigreturn, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {.len = (unsigned short)(sizeof filter / sizeof filter[0]), .filter = filter};
  return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

/* Deny every file system access the running kernel can express, with no rule that allows
 * anything. Landlock needs no capability, so this holds where chroot cannot be entered,
 * and it is what makes "no host file" true rather than merely unopenable. */
static int install_landlock(void) {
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
  int rc = (int)syscall(SYS_landlock_restrict_self, fd, 0);
  close(fd);
  return rc;
}

static void set_limit(int resource, uint64_t soft, uint64_t hard) {
  struct rlimit rl = {(rlim_t)soft, (rlim_t)hard};
  setrlimit(resource, &rl);
}

/* Map `size` bytes with a PROT_NONE page on each side, preferring `base`. */
static void *map_guarded(uint64_t base, uint64_t size, uint64_t *total_out) {
  uint64_t total = (size + PAGE - 1) / PAGE * PAGE + 2 * PAGE;
  void *got = mmap((void *)(uintptr_t)base, total, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (got == MAP_FAILED) got = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (got == MAP_FAILED) return NULL;
  *total_out = total;
  return (void *)((uint8_t *)got + PAGE);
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
static void child_run(const uint8_t *code, uint64_t code_len, const uint8_t *input, uint64_t input_len,
                      const char *root, uint64_t cpu_ms, uint64_t rss_bytes) {
  /* The empty root is the belt to Landlock's braces: where the host allows it, it takes
   * away the paths themselves. Where it does not, the run still has every file access
   * denied, and the reply says which of the two happened. */
  int root_ok = 0;
  if (root != NULL && chroot(root) == 0 && chdir("/") == 0) root_ok = 1;

  uint64_t code_total = 0, code_pages = (code_len + PAGE - 1) / PAGE * PAGE;
  uint8_t *code_map = map_guarded(CODE_BASE, code_len, &code_total);
  if (code_map == NULL || mprotect(code_map, code_pages, PROT_READ | PROT_WRITE) != 0) _exit(121);
  g_share->code_base = (uint64_t)(uintptr_t)code_map;
  memcpy(code_map, code, code_len);
  if (mprotect(code_map, code_pages, PROT_READ | PROT_EXEC) != 0) _exit(121);

  /* The input is right-aligned in its run, so buf[len] is the guard page even at len 0. */
  uint64_t pages = (input_len + PAGE - 1) / PAGE;
  uint64_t input_total = (pages + 2) * PAGE;
  void *input_run = mmap((void *)(uintptr_t)INPUT_BASE, input_total, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (input_run == MAP_FAILED)
    input_run = mmap(NULL, input_total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (input_run == MAP_FAILED) _exit(122);
  uint8_t *body = (uint8_t *)input_run + PAGE;
  if (pages > 0) {
    if (mprotect(body, pages * PAGE, PROT_READ | PROT_WRITE) != 0) _exit(122);
    memcpy(body + pages * PAGE - input_len, input, input_len);
    if (mprotect(body, pages * PAGE, PROT_READ) != 0) _exit(122);
  }
  uint8_t *buf = body + pages * PAGE - input_len;
  g_share->input_base = (uint64_t)(uintptr_t)buf;

  uint64_t stack_total = 0;
  uint8_t *stack = map_guarded(STACK_BASE, STACK_SIZE, &stack_total);
  if (stack == NULL || mprotect(stack, STACK_SIZE, PROT_READ | PROT_WRITE) != 0) _exit(123);
  void *stack_top = (void *)(uintptr_t)(((uint64_t)(uintptr_t)(stack + STACK_SIZE)) & ~(uint64_t)15);
  g_share->stack_top = (uint64_t)(uintptr_t)stack_top;

  uint64_t mapped = code_pages + 2 * PAGE + input_total + stack_total;
  uint64_t cpu_s = (cpu_ms + 999) / 1000;
  if (cpu_s < 1) cpu_s = 1;
  set_limit(RLIMIT_CORE, 0, 0);
  set_limit(RLIMIT_CPU, cpu_s, cpu_s + 1);
  set_limit(RLIMIT_AS, mapped + rss_bytes, mapped + rss_bytes);
  set_limit(RLIMIT_FSIZE, 0, 0);
  set_limit(RLIMIT_NOFILE, 8, 8);
  set_limit(RLIMIT_STACK, STACK_SIZE, STACK_SIZE);
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(120);

  g_entry_code = code_map;
  g_entry_buf = buf;
  g_entry_len = input_len;
  g_entry_stack = stack_top;

  int fs_ok = install_landlock() == 0;
  g_share->root = root_ok;
  g_share->fs = fs_ok;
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

typedef struct {
  int outcome, status, sig, timed_out, have_fault, started, returned, reaped, exit_code, out_fd, err_fd;
  int offset_known;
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
  if (prev_rip < base || prev_rip >= base + code_len) return 0;
  uint64_t off = prev_rip - base;
  /* An instruction is at most 15 bytes, so a longer run of prefixes has no opcode. */
  uint64_t end = off + 15 < code_len ? off + 15 : code_len;
  while (off < end && is_prefix(code[off])) off++;
  if (off >= code_len) return 0;
  if (code[off] == 0xCC || code[off] == 0xF1) return rip == base + off + 1;
  if (code[off] == 0xCD && off + 1 < code_len && code[off + 1] == 0x03) return rip == base + off + 2;
  return 0;
}

/* Drive the guest from its first instruction to its exit, and record what it did. Every
 * outcome here is read from a stop or from the exit status, so a guest that forges what
 * it can write still cannot forge its verdict. */
static void run_guest(int pid, uint64_t deadline, uint64_t max_steps, const uint8_t *code, int single_step,
                      run_state *st) {
  pipes pl = {&st->out, &st->err, st->out_fd, st->err_fd};
  /* Where the last stop left the guest, which is where the next instruction starts. A
   * SIGTRAP is traced back to the instruction that raised it from here. */
  uint64_t prev_rip = (uint64_t)(uintptr_t)guest_trap_after_setup + 1;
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
    int inside = rip >= base && rip < base + code_len;

    if (sig == SIGTRAP) {
      /* Four things stop a traced guest with SIGTRAP: the trap before its first
       * instruction, the trap after it returned, the completion of a single step, and a
       * trap the guest raised itself (int3, int $3, icebp, ...). Only the last one is the
       * guest's, and it is never swallowed: a trap the guest raised is reported as a trap.
       * An int3 leaves RIP one past the byte it trapped on. */
      if (rip - 1 == (uint64_t)(uintptr_t)guest_trap_on_return) {
        st->returned = 1;
        st->result = (uint64_t)regs.rax;
        ptrace(PTRACE_CONT, pid, NULL, NULL);
        continue;
      }
      if (rip - 1 == (uint64_t)(uintptr_t)guest_trap_after_setup) {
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

    if (inside) {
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
    if (single_step) ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
    else ptrace(PTRACE_CONT, pid, NULL, NULL);
  }
}

int main(int argc, char **argv) {
  const char *code_path = NULL, *stdin_path = NULL, *root_path = NULL;
  uint64_t timeout_ms = 2000, cpu_ms = 1000, rss_bytes = 16 * 1024 * 1024;
  uint64_t stdout_cap = 65536, stderr_cap = 65536, max_steps = 4096;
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
    if (strcmp(a, "--code") == 0) code_path = v;
    else if (strcmp(a, "--stdin") == 0) stdin_path = v;
    else if (strcmp(a, "--root") == 0) root_path = v;
    else if (strcmp(a, "--timeout-ms") == 0) timeout_ms = strtoull(v, NULL, 10);
    else if (strcmp(a, "--cpu-ms") == 0) cpu_ms = strtoull(v, NULL, 10);
    else if (strcmp(a, "--rss-bytes") == 0) rss_bytes = strtoull(v, NULL, 10);
    else if (strcmp(a, "--stdout-cap") == 0) stdout_cap = strtoull(v, NULL, 10);
    else if (strcmp(a, "--stderr-cap") == 0) stderr_cap = strtoull(v, NULL, 10);
    else if (strcmp(a, "--max-steps") == 0) max_steps = strtoull(v, NULL, 10);
    else return fail(2, "usage", a);
    i++;
  }
  if (code_path == NULL) return fail(2, "usage", "--code FILE is required");
  /* The helper enforces its own ceiling as well, so a caller that skips the evaluator
   * cannot turn the watchdog off. The reply reports the values it actually used. */
  if (max_steps > MAX_STEPS) max_steps = MAX_STEPS;
  if (timeout_ms < 1) timeout_ms = 1;
  if (timeout_ms > MAX_TIMEOUT_MS) timeout_ms = MAX_TIMEOUT_MS;
  if (cpu_ms < 1) cpu_ms = 1;
  if (cpu_ms > MAX_TIMEOUT_MS) cpu_ms = MAX_TIMEOUT_MS;
  if (rss_bytes > MAX_RSS_BYTES) rss_bytes = MAX_RSS_BYTES;
  if (stdout_cap > MAX_CAPTURE) stdout_cap = MAX_CAPTURE;
  if (stderr_cap > MAX_CAPTURE) stderr_cap = MAX_CAPTURE;

  int too_large = 0;
  uint64_t code_len = 0, input_len = 0;
  uint8_t *code = read_file(code_path, MAX_CODE, &code_len, &too_large);
  if (code == NULL) return fail(2, "code-unreadable", code_path);
  if (too_large) return fail(2, "code-too-large", NULL);
  if (code_len == 0) return fail(2, "code-empty", NULL);
  uint8_t *input = NULL;
  if (stdin_path != NULL) {
    input = read_file(stdin_path, MAX_INPUT, &input_len, &too_large);
    if (input == NULL) return fail(2, "stdin-unreadable", stdin_path);
    if (too_large) return fail(2, "input-too-large", NULL);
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
    child_run(code, code_len, input, input_len, namespaces ? root_dir : NULL, cpu_ms, rss_bytes);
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

  run_guest(pid, deadline, max_steps, code, trace, &st);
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
    int inside = st.offset_known && st.fault.rip >= base && st.fault.rip < base + g_share->code_len;
    out_addf(&b, ",\"fault\":{\"signal\":%u,\"code\":%u,\"offset\":", st.fault.signo, st.fault.code);
    if (inside) out_addf(&b, "%llu", (unsigned long long)(st.fault.rip - base));
    else out_addf(&b, "null");
    out_addf(&b, ",\"rip\":\"0x%llx\",\"addr\":\"0x%llx\",\"registers\":{",
             (unsigned long long)st.fault.rip, (unsigned long long)st.fault.addr);
    for (int i = 0; i < NGREGS; i++) out_reg(&b, REG_NAMES[i], st.fault.regs[i]);
    b.n -= 1;
    out_addf(&b, "}}");
  }
  out_addf(&b, ",\"isolation\":{\"seccomp\":true,\"namespaces\":%s,\"required\":%s,"
               "\"root\":%s,\"fs\":%s}",
           namespaces ? "true" : "false", require_namespaces ? "true" : "false",
           g_share->root ? "true" : "false", g_share->fs ? "true" : "false");
  out_addf(&b, ",\"addresses\":{\"code\":\"0x%llx\",\"input\":\"0x%llx\",\"stackTop\":\"0x%llx\"}",
           (unsigned long long)g_share->code_base, (unsigned long long)g_share->input_base,
           (unsigned long long)g_share->stack_top);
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
               "\"stdoutCap\":%llu,\"stderrCap\":%llu}",
           (unsigned long long)timeout_ms, (unsigned long long)cpu_ms, (unsigned long long)rss_bytes,
           (unsigned long long)stdout_cap, (unsigned long long)stderr_cap);
  out_addf(&b, ",\"wallUs\":%llu}\n", (unsigned long long)st.wall_us);
  fwrite(b.p, 1, b.n, stdout);
  if (made_root) rmdir(root);
  return 0;
}
