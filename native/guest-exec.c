/*
 * guest-exec runs one zerolang leaf under isolation and reports what it did.
 *
 * The helper maps bytes that someone else wrote, calls them, and describes the result.
 * It never assembles, synthesizes, patches, relocates, or rewrites an instruction. The
 * only instructions it executes are the ones it was given.
 *
 * Before the first guest instruction runs, a disposable child gets:
 *   - the leaf mapped PROT_READ|PROT_EXEC between PROT_NONE guard pages, so it is never
 *     writable and executable at the same time;
 *   - a read-only input buffer right-aligned against a guard page, so buf[len] faults at
 *     every length, 0 included;
 *   - a fixed 64 KiB stack with a guard page below it;
 *   - unprivileged user, mount, net, ipc, and uts namespaces, and no descriptors beyond
 *     stdio and the fault pipe, which leaves it no network, credentials, or host
 *     filesystem;
 *   - PR_SET_NO_NEW_PRIVS and a seccomp-bpf allowlist of read, write, exit_group, and
 *     rt_sigreturn. Every other syscall kills the process;
 *   - RLIMIT_AS, RLIMIT_CPU, RLIMIT_CORE, RLIMIT_FSIZE, RLIMIT_NOFILE, and RLIMIT_STACK.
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
 *        [--require-namespaces]
 *
 * The helper prints one JSON object on stdout. It exits 0 whenever the run completed,
 * whatever the guest did, and 2 for a usage or setup error.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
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
#include <sys/syscall.h>
#include <sys/ucontext.h>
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
typedef struct {
  volatile uint64_t started, returned, result;
  volatile uint64_t code_base, code_len, input_base, stack_top;
  volatile int64_t namespaces;
} shared_page;
enum { OUT_RETURNED, OUT_EXITED, OUT_TRAP, OUT_FAULT, OUT_SECCOMP, OUT_TIMEOUT, OUT_CPU_LIMIT,
       OUT_STEP_LIMIT, OUT_SETUP, OUT_NONE };
/* offset, rax, rdi, rsi, rcx, rdx, r8, r9, r10, r11, rflags */
typedef struct { uint64_t v[11]; } trace_step;

static int g_fault_fd = -1;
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

/* ---- faults the child catches itself --------------------------------- */

static void on_guest_fault(int sig, siginfo_t *si, void *ucv) {
  ucontext_t *uc = (ucontext_t *)ucv;
  fault_rec rec;
  memset(&rec, 0, sizeof rec);
  rec.signo = (uint32_t)sig;
  rec.code = (uint32_t)si->si_code;
  rec.addr = (uint64_t)(uintptr_t)si->si_addr;
  if (uc != NULL) {
    rec.rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];
    if (sig == SIGTRAP && rec.rip > 0) rec.rip -= 1; /* int3 is one byte long */
    for (int i = 0; i < NGREGS; i++) rec.regs[i] = (uint64_t)uc->uc_mcontext.gregs[i];
  }
  ssize_t ignored = write(g_fault_fd, &rec, sizeof rec);
  (void)ignored;
  syscall(SYS_exit_group, 128 + sig);
  for (;;) {
  }
}

static void install_handlers(void) {
  static char altstack[32 * 1024];
  stack_t ss = {.ss_sp = altstack, .ss_size = sizeof altstack, .ss_flags = 0};
  if (sigaltstack(&ss, NULL) != 0) _exit(120);
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_guest_fault;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
  sigemptyset(&sa.sa_mask);
  static const int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGXCPU};
  for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
    if (sigaction(sigs[i], &sa, NULL) != 0) _exit(120);
}

/* ---- guest entry ----------------------------------------------------- */

/*
 * Set the leaf ABI registers, then call the guest. The guest returns into this block,
 * which records rax and leaves with exit_group(0). Every address here is RIP-relative,
 * so nothing depends on a register the guest might clobber; the volatile registers are
 * zeroed first, so a trace of the same bytes on the same input is identical every run.
 * When tracing, the int3 stops the child at the call, so single-stepping begins at
 * guest instruction zero and never inside libc.
 */
/* Referenced by name from the entry stub, so the compiler must not drop them. */
static void *g_entry_code __attribute__((used));
static void *g_entry_buf __attribute__((used));
static void *g_entry_stack __attribute__((used));
static uint64_t g_entry_len __attribute__((used));
static shared_page *g_share_ptr __attribute__((used));
static char g_trace_flag __attribute__((used));

static void __attribute__((noreturn)) enter_guest(void) {
  __asm__ __volatile__(
      "movq g_share_ptr(%%rip), %%rcx\n\t"
      "movq $1, (%%rcx)\n\t"
      "movq g_entry_buf(%%rip), %%rdi\n\t"
      "movq g_entry_len(%%rip), %%rsi\n\t"
      "movq g_entry_stack(%%rip), %%rsp\n\t"
      "xorl %%eax, %%eax\n\t"
      "xorl %%ecx, %%ecx\n\t"
      "xorl %%edx, %%edx\n\t"
      "xorl %%r8d, %%r8d\n\t"
      "xorl %%r9d, %%r9d\n\t"
      "xorl %%r10d, %%r10d\n\t"
      "xorl %%r11d, %%r11d\n\t"
      "cmpb $0, g_trace_flag(%%rip)\n\t"
      "jz 1f\n\t"
      "int3\n"
      "1:\n\t"
      "callq *g_entry_code(%%rip)\n\t"
      "movq g_share_ptr(%%rip), %%rcx\n\t"
      "movq %%rax, 16(%%rcx)\n\t"
      "movq $1, 8(%%rcx)\n\t"
      "movl $231, %%eax\n\t"
      "xorl %%edi, %%edi\n\t"
      "syscall\n\t"
      "ud2\n\t"
      :
      :
      : "memory");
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

static void child_run(const uint8_t *code, uint64_t code_len, const uint8_t *input, uint64_t input_len,
                      int trace, int require_namespaces, uint64_t cpu_ms, uint64_t rss_bytes) {
  long ns = syscall(SYS_unshare, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS);
  g_share->namespaces = ns == 0 ? 1 : 0;
  if (ns != 0 && require_namespaces) _exit(124);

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

  install_handlers();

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
  if (install_seccomp() != 0) _exit(120);

  g_entry_code = code_map;
  g_entry_buf = buf;
  g_entry_len = input_len;
  g_entry_stack = stack_top;
  g_share_ptr = g_share;
  g_trace_flag = (char)trace;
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

static int kill_and_reap(int pid, int *status) {
  kill(pid, SIGKILL);
  while (waitpid(pid, status, 0) < 0 && errno == EINTR) {
  }
  return *status;
}

typedef struct { capture *out, *err; int out_fd, err_fd; } pipes;

/* Wait for one stop or exit, draining the pipes meanwhile.
 * 1 = stopped or exited, 0 = deadline passed, -1 = the child is gone.
 *
 * A traced child stops every few microseconds, so `spin` yields instead of sleeping on
 * a poll timeout, which keeps a single-step round trip in the microsecond range. An
 * untraced child runs for as long as it likes, so there the parent sleeps. */
static int wait_stop(int pid, int *status, uint64_t deadline, pipes *pl, int *timed_out, int spin) {
  struct pollfd fds[2] = {{pl->out_fd, POLLIN, 0}, {pl->err_fd, POLLIN, 0}};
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
    if (spin) sched_yield();
    else poll(fds, 2, 2);
  }
}

typedef struct {
  int outcome, status, sig, timed_out, have_fault, exit_code, out_fd, err_fd;
  uint64_t steps, wall_us;
  fault_rec fault;
  trace_step *trace;
  capture out, err;
} run_state;

/* Single-step the guest from its entry trap. Each stop inside the code region records
 * one guest instruction. A trap outside it is this helper's own entry int3. */
static void run_traced(int pid, uint64_t deadline, uint64_t max_steps, const uint8_t *code,
                       run_state *st) {
  pipes pl = {&st->out, &st->err, st->out_fd, st->err_fd};
  if (wait_stop(pid, &st->status, deadline, &pl, &st->timed_out, 1) != 1 || !WIFSTOPPED(st->status)) return;
  ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL);
  ptrace(PTRACE_CONT, pid, NULL, NULL);
  for (;;) {
    if (wait_stop(pid, &st->status, deadline, &pl, &st->timed_out, 1) != 1) return;
    if (WIFEXITED(st->status) || WIFSIGNALED(st->status)) return;
    int sig = WSTOPSIG(st->status);
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) != 0) return;
    uint64_t base = g_share->code_base, rip = (uint64_t)regs.rip;
    int inside = rip >= base && rip < base + g_share->code_len;
    siginfo_t si;
    memset(&si, 0, sizeof si);
    ptrace(PTRACE_GETSIGINFO, pid, NULL, &si);

    if (sig == SIGTRAP) {
      /* A completed single step, and the stop the kernel reports after some syscalls,
       * are not guest traps. A guest trap is an int3 byte in the code the guest ran. */
      if (rip - 1 >= base && rip - 1 < base + g_share->code_len &&
          code[rip - 1 - base] == 0xCC) {
        st->fault.signo = SIGTRAP;
        st->fault.code = (uint32_t)si.si_code;
        st->fault.rip = rip - 1;
        regs_from_ptrace(&regs, st->fault.regs);
        st->have_fault = 1;
        st->outcome = OUT_TRAP;
        kill_and_reap(pid, &st->status);
        return;
      }
    } else if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE) {
      st->fault.signo = (uint32_t)sig;
      st->fault.rip = rip;
      st->fault.addr = (uint64_t)(uintptr_t)si.si_addr;
      regs_from_ptrace(&regs, st->fault.regs);
      st->have_fault = 1;
      st->outcome = OUT_FAULT;
      kill_and_reap(pid, &st->status);
      return;
    } else if (sig == SIGSYS || sig == SIGXCPU) {
      st->outcome = sig == SIGSYS ? OUT_SECCOMP : OUT_CPU_LIMIT;
      kill_and_reap(pid, &st->status);
      return;
    }
    if (inside) {
      if (st->steps >= max_steps) {
        st->outcome = OUT_STEP_LIMIT;
        kill_and_reap(pid, &st->status);
        return;
      }
      /* One entry per instruction: the state the machine is in as it executes it. */
      uint64_t step[11] = {rip - base, (uint64_t)regs.rax, (uint64_t)regs.rdi, (uint64_t)regs.rsi,
                           (uint64_t)regs.rcx, (uint64_t)regs.rdx, (uint64_t)regs.r8,
                           (uint64_t)regs.r9, (uint64_t)regs.r10, (uint64_t)regs.r11,
                           (uint64_t)regs.eflags};
      memcpy(&st->trace[st->steps++], step, sizeof step);
    }
    if (now_us() > deadline) {
      st->timed_out = 1;
      kill_and_reap(pid, &st->status);
      return;
    }
    ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
  }
}

int main(int argc, char **argv) {
  const char *code_path = NULL, *stdin_path = NULL;
  uint64_t timeout_ms = 2000, cpu_ms = 1000, rss_bytes = 16 * 1024 * 1024;
  uint64_t stdout_cap = 65536, stderr_cap = 65536, max_steps = 4096;
  int trace = 0, require_namespaces = 0;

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
    if (*v == 0) return fail(2, "usage", a);
    if (strcmp(a, "--code") == 0) code_path = v;
    else if (strcmp(a, "--stdin") == 0) stdin_path = v;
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

  void *shared = mmap((void *)(uintptr_t)SHARE_BASE, PAGE, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (shared == MAP_FAILED)
    shared = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED) return fail(2, "setup", "shared page");
  g_share = (shared_page *)shared;
  g_share->code_len = code_len;

  int in_fd = open(stdin_path != NULL ? stdin_path : "/dev/null", O_RDONLY);
  int out_pipe[2], err_pipe[2], fault_pipe[2];
  if (in_fd < 0 || pipe(out_pipe) != 0 || pipe(err_pipe) != 0 || pipe(fault_pipe) != 0)
    return fail(2, "setup", "pipes");
  for (int i = 0; i < 3; i++) {
    int fd = i == 0 ? out_pipe[0] : i == 1 ? err_pipe[0] : fault_pipe[0];
    if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) return fail(2, "setup", "nonblock");
  }
  g_fault_fd = fault_pipe[1];

  pid_t pid = fork();
  if (pid < 0) return fail(2, "setup", "fork");
  if (pid == 0) {
    dup2(in_fd, 0);
    dup2(out_pipe[1], 1);
    dup2(err_pipe[1], 2);
    dup2(fault_pipe[1], 3);
    g_fault_fd = 3;
    syscall(SYS_close_range, 4u, ~0u, 0);
    if (trace) {
      if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(120);
      raise(SIGSTOP);
    }
    child_run(code, code_len, input, input_len, trace, require_namespaces, cpu_ms, rss_bytes);
    _exit(125);
  }
  close(in_fd);
  close(out_pipe[1]);
  close(err_pipe[1]);
  close(fault_pipe[1]);
  g_fault_fd = -1;

  run_state st;
  memset(&st, 0, sizeof st);
  st.out.limit = stdout_cap;
  st.err.limit = stderr_cap;
  st.out_fd = out_pipe[0];
  st.err_fd = err_pipe[0];
  st.trace = trace ? calloc((size_t)max_steps, sizeof(trace_step)) : NULL;
  uint64_t start = now_us();
  uint64_t deadline = start + timeout_ms * 1000;

  if (trace) {
    run_traced(pid, deadline, max_steps, code, &st);
    if (st.timed_out) kill_and_reap(pid, &st.status);
  } else {
    pipes pl = {&st.out, &st.err, out_pipe[0], err_pipe[0]};
    if (wait_stop(pid, &st.status, deadline, &pl, &st.timed_out, 0) != 1 && st.timed_out)
      kill_and_reap(pid, &st.status);
  }
  st.wall_us = now_us() - start;
  if (!WIFEXITED(st.status) && !WIFSIGNALED(st.status)) kill_and_reap(pid, &st.status);
  drain(out_pipe[0], &st.out);
  drain(err_pipe[0], &st.err);

  for (;;) {
    fault_rec rec;
    if (read(fault_pipe[0], &rec, sizeof rec) != (ssize_t)sizeof rec) break;
    st.fault = rec;
    st.have_fault = 1;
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
  } else if (st.outcome == OUT_RETURNED) {
    if (WIFEXITED(st.status)) {
      if (st.have_fault) {
        st.outcome = st.fault.signo == SIGTRAP ? OUT_TRAP : OUT_FAULT;
      } else if (g_share->returned) {
        st.outcome = OUT_RETURNED;
      } else {
        st.outcome = g_share->started ? OUT_EXITED : OUT_SETUP;
      }
    } else if (st.sig == SIGSYS) {
      st.outcome = OUT_SECCOMP;
    } else if (st.sig == SIGXCPU) {
      st.outcome = OUT_CPU_LIMIT;
    } else if (st.sig == SIGKILL) {
      st.outcome = OUT_TIMEOUT;
    } else {
      st.outcome = OUT_FAULT;
      if (!st.have_fault) {
        memset(&st.fault, 0, sizeof st.fault);
        st.fault.signo = (uint32_t)st.sig;
        st.have_fault = 1;
      }
    }
  }
  int ok = st.outcome == OUT_RETURNED || st.outcome == OUT_EXITED;

  outbuf b = {0};
  out_addf(&b, "{\"ok\":%s,\"outcome\":\"%s\"", ok ? "true" : "false", OUTCOMES[st.outcome]);
  out_addf(&b, ",\"result\":\"0x%llx\",\"resultDec\":\"%lld\"", (unsigned long long)g_share->result,
           (long long)(int64_t)g_share->result);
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
    int inside = st.fault.rip >= base && st.fault.rip < base + g_share->code_len;
    out_addf(&b, ",\"fault\":{\"signal\":%u,\"code\":%u,\"offset\":", st.fault.signo, st.fault.code);
    if (inside) out_addf(&b, "%llu", (unsigned long long)(st.fault.rip - base));
    else out_addf(&b, "null");
    out_addf(&b, ",\"rip\":\"0x%llx\",\"addr\":\"0x%llx\",\"registers\":{",
             (unsigned long long)st.fault.rip, (unsigned long long)st.fault.addr);
    for (int i = 0; i < NGREGS; i++) out_reg(&b, REG_NAMES[i], st.fault.regs[i]);
    b.n -= 1;
    out_addf(&b, "}}");
  }
  out_addf(&b, ",\"isolation\":{\"seccomp\":true,\"namespaces\":%s}", g_share->namespaces ? "true" : "false");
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
  return 0;
}
