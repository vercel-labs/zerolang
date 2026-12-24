/**
 * Toolchain-free and native-C tests for PR 10:
 * - Closed 64-bit thread-only `clone` BPF filter (applied to BOTH `runtime-go` and custom
 *   `--allow-syscalls` lists): traps fork, vfork, namespace creation, CLONE_UNTRACED, and
 *   high-32-bit flag smuggling while admitting thread-only `clone`.
 * - Multi-thread ptrace supervision (`MAX_GUEST_THREADS = 16`): worker lifecycle,
 *   cross-thread `tgkill(self_tgid, worker_tid, SIGURG)` delivery under `runtime-go`,
 *   aggregate termination, worker fault teardown, and `thread-limit` enforcement.
 * - Cross-process `tgkill(otherPid)` refusal preserved in multi-thread mode.
 * - Documented fail-closed `SIGSEGV` divergence (even with a guest SIGSEGV handler).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = join(process.cwd(), "src", "cli.ts");
const IS_X64_LINUX = process.platform === "linux" && process.arch === "x64";

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function hasClang(): boolean {
  const res = spawnSync("clang", ["--version"], { encoding: "utf8" });
  return res.status === 0;
}

test(
  "PR 10: multi-thread supervision, SIGURG delivery, aggregate exit, thread-limit, and closed 64-bit clone/tgkill guards",
  { skip: !IS_X64_LINUX || !hasClang() },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-pr10-"));
    try {
      const srcPath = join(dir, "mt.c");
      const binPath = join(dir, "mt.elf");
      writeFileSync(
        srcPath,
        [
          "#define _GNU_SOURCE",
          "#include <errno.h>",
          "#include <sched.h>",
          "#include <signal.h>",
          "#include <stdatomic.h>",
          "#include <stdint.h>",
          "#include <stdio.h>",
          "#include <stdlib.h>",
          "#include <string.h>",
          "#include <sys/mman.h>",
          "#include <sys/syscall.h>",
          "#include <unistd.h>",
          "",
          "#ifndef CLONE_NEWCGROUP",
          "#define CLONE_NEWCGROUP 0x02000000",
          "#endif",
          "",
          "static atomic_int g_urg_hits = 0;",
          "static atomic_int g_workers_ready = 0;",
          "static atomic_int g_worker_tids[32];",
          "static atomic_int g_release = 0;",
          "static atomic_int g_workers_done = 0;",
          "",
          "static void on_sigurg(int sig) {",
          "  (void)sig;",
          "  atomic_fetch_add(&g_urg_hits, 1);",
          "}",
          "",
          "static void on_sigsegv(int sig) {",
          "  (void)sig;",
          "  _exit(0);",
          "}",
          "",
          "static long raw_clone_thread(void (*fn)(void *), void *arg, uint64_t flags, void *stack_top) {",
          "  long ret;",
          "  /* Push fn and arg onto the top of the child stack (16-byte aligned). */",
          "  uint64_t *sp = (uint64_t *)((uintptr_t)stack_top & ~(uintptr_t)15);",
          "  sp[-1] = (uint64_t)(uintptr_t)arg;",
          "  sp[-2] = (uint64_t)(uintptr_t)fn;",
          "  void *child_sp = &sp[-2];",
          "  __asm__ volatile(",
          '    "movq %1, %%rdi\\n\\t"',
          '    "movq %2, %%rsi\\n\\t"',
          '    "xorq %%rdx, %%rdx\\n\\t"',
          '    "xorq %%r10, %%r10\\n\\t"',
          '    "xorq %%r8, %%r8\\n\\t"',
          '    "movq $56, %%rax\\n\\t"',
          '    "syscall\\n\\t"',
          '    "testq %%rax, %%rax\\n\\t"',
          '    "jnz 1f\\n\\t"',
          '    "popq %%rax\\n\\t"',
          '    "popq %%rdi\\n\\t"',
          '    "call *%%rax\\n\\t"',
          '    "movq $60, %%rax\\n\\t"',
          '    "xorq %%rdi, %%rdi\\n\\t"',
          '    "syscall\\n\\t"',
          '    "1:\\n\\t"',
          '    : "=a"(ret)',
          '    : "r"(flags), "r"(child_sp)',
          '    : "rdi", "rsi", "rdx", "r10", "r8", "rcx", "r11", "memory"',
          "  );",
          "  return ret;",
          "}",
          "",
          "static void worker_urg(void *arg) {",
          "  int idx = (int)(uintptr_t)arg;",
          "  int tid = (int)syscall(SYS_gettid);",
          "  atomic_store(&g_worker_tids[idx], tid);",
          "  atomic_fetch_add(&g_workers_ready, 1);",
          "  while (atomic_load(&g_release) == 0) usleep(1000);",
          "  atomic_fetch_add(&g_workers_done, 1);",
          "  syscall(SYS_exit, 0);",
          "}",
          "",
          "static void worker_nonzero(void *arg) {",
          "  (void)arg;",
          "  usleep(5000);",
          "  syscall(SYS_exit, 7);",
          "}",
          "",
          "static void worker_fault(void *arg) {",
          "  (void)arg;",
          "  usleep(5000);",
          "  volatile int *p = (volatile int *)0;",
          "  *p = 42;",
          "  syscall(SYS_exit, 0);",
          "}",
          "",
          "static void worker_hold(void *arg) {",
          "  (void)arg;",
          "  atomic_fetch_add(&g_workers_ready, 1);",
          "  for (int i = 0; i < 200; i++) usleep(5000);",
          "  syscall(SYS_exit, 0);",
          "}",
          "",
          "static void worker_alloc_rss(void *arg) {",
          "  (void)arg;",
          "  usleep(25000);",
          "  size_t len = 48ULL * 1024 * 1024;",
          "  uint8_t *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
          "  if (p == MAP_FAILED) syscall(SYS_exit, 13);",
          "  for (size_t off = 0; off < len; off += 4096) {",
          "    p[off] = (uint8_t)(off >> 12);",
          "    if ((off & ((1ULL << 20) - 1)) == 0) usleep(2000);",
          "  }",
          "  usleep(50000);",
          "  syscall(SYS_exit, 0);",
          "}",
          "",
          "static void *alloc_stack(void) {",
          "  void *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
          "  if (p == MAP_FAILED) _exit(90);",
          "  return (uint8_t *)p + 65536;",
          "}",
          "",
          "int main(int argc, char **argv) {",
          '  const char *mode = argc > 1 ? argv[1] : "ok";',
          "  uint64_t thread_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;",
          '  if (strcmp(mode, "ok") == 0) {',
          "    struct sigaction sa;",
          "    memset(&sa, 0, sizeof sa);",
          "    sa.sa_handler = on_sigurg;",
          "    sigaction(SIGURG, &sa, NULL);",
          "    for (int i = 0; i < 3; i++) {",
          "      long tid = raw_clone_thread(worker_urg, (void *)(uintptr_t)i, thread_flags, alloc_stack());",
          "      if (tid <= 0) return 20 + i;",
          "    }",
          "    while (atomic_load(&g_workers_ready) < 3) usleep(1000);",
          "    pid_t self = getpid();",
          "    for (int i = 0; i < 3; i++) {",
          "      int wtid = atomic_load(&g_worker_tids[i]);",
          "      if (syscall(SYS_tgkill, self, wtid, SIGURG) != 0) return 30 + i;",
          "    }",
          "    for (int tries = 0; tries < 200 && atomic_load(&g_urg_hits) < 3; tries++) usleep(1000);",
          "    atomic_store(&g_release, 1);",
          "    while (atomic_load(&g_workers_done) < 3) usleep(1000);",
          '    printf("urg=%d\\n", atomic_load(&g_urg_hits));',
          "    return atomic_load(&g_urg_hits) == 3 ? 0 : 40;",
          "  }",
          '  if (strcmp(mode, "worker-nonzero") == 0) {',
          "    long tid = raw_clone_thread(worker_nonzero, NULL, thread_flags, alloc_stack());",
          "    if (tid <= 0) return 21;",
          "    /* Leader exits 0 via SYS_exit (single thread), leaving worker to exit 7. */",
          "    syscall(SYS_exit, 0);",
          "  }",
          '  if (strcmp(mode, "worker-fault") == 0) {',
          "    long tid = raw_clone_thread(worker_fault, NULL, thread_flags, alloc_stack());",
          "    if (tid <= 0) return 22;",
          "    usleep(500000);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "thread-limit") == 0) {',
          "    for (int i = 0; i < 20; i++) {",
          "      long tid = raw_clone_thread(worker_hold, NULL, thread_flags, alloc_stack());",
          "      if (tid <= 0) return 23;",
          "    }",
          "    usleep(100000);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "clone-fork") == 0) {',
          "    syscall(SYS_clone, (uint64_t)SIGCHLD, 0, 0, 0, 0);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "clone-vfork") == 0) {',
          "    syscall(SYS_clone, (uint64_t)(CLONE_VM | CLONE_VFORK | SIGCHLD), 0, 0, 0, 0);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "clone-newuser") == 0) {',
          "    syscall(SYS_clone, thread_flags | (uint64_t)CLONE_NEWUSER, 0, 0, 0, 0);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "clone-untraced") == 0) {',
          "    syscall(SYS_clone, thread_flags | (uint64_t)CLONE_UNTRACED, 0, 0, 0, 0);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "clone-hi32") == 0) {',
          "    uint64_t bad = (1ULL << 32) | thread_flags;",
          "    syscall(SYS_clone, bad, 0, 0, 0, 0);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "tgkill-other") == 0) {',
          "    int other = argc > 2 ? atoi(argv[2]) : 1;",
          "    syscall(SYS_tgkill, other, other, 0);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "sigsegv-handler") == 0) {',
          "    struct sigaction sa;",
          "    memset(&sa, 0, sizeof sa);",
          "    sa.sa_handler = on_sigsegv;",
          "    sigaction(SIGSEGV, &sa, NULL);",
          "    volatile int *p = (volatile int *)0;",
          "    *p = 1;",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "self-sigurg") == 0) {',
          "    struct sigaction sa;",
          "    memset(&sa, 0, sizeof sa);",
          "    sa.sa_handler = on_sigurg;",
          "    sigaction(SIGURG, &sa, NULL);",
          "    raise(SIGURG);",
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "leader-exit-worker-rss") == 0) {',
          "    long tid = raw_clone_thread(worker_alloc_rss, NULL, thread_flags, alloc_stack());",
          "    if (tid <= 0) return 24;",
          "    /* Leader exits immediately via SYS_exit so only the worker remains alive. */",
          "    syscall(SYS_exit, 0);",
          "  }",
          '  if (strcmp(mode, "leader-trap-with-workers") == 0) {',
          "    for (int i = 0; i < 3; i++) {",
          "      long tid = raw_clone_thread(worker_hold, NULL, thread_flags, alloc_stack());",
          "      if (tid <= 0) return 25;",
          "    }",
          "    while (atomic_load(&g_workers_ready) < 3) usleep(1000);",
          '    __asm__ volatile("int3");',
          "    return 0;",
          "  }",
          "  return 1;",
          "}",
          "",
        ].join("\n"),
      );
      const cc = spawnSync("clang", ["-O2", "-fPIE", "-static-pie", "-o", binPath, srcPath], {
        encoding: "utf8",
      });
      assert.equal(cc.status, 0, cc.stderr);

      const base = [
        "run-elf",
        "--allow-no-namespaces",
        "--unverified",
        "--elf",
        binPath,
        "--elf-mode",
        "static-pie",
        "--allow-syscalls",
        "runtime-go",
      ];

      // 1. Multi-thread lifecycle + cross-thread `tgkill(..., SIGURG)` delivery -> exited 0 with `urg=3`!
      const rOk = runCli([...base, "--argv", "ok"]);
      assert.equal(rOk.status, 0, rOk.stderr || rOk.stdout);
      const jOk = JSON.parse(rOk.stdout);
      assert.equal(jOk.outcome, "exited");
      assert.equal(jOk.exit, 0);
      assert.equal(Buffer.from(jOk.stdout, "hex").toString("utf8").trim(), "urg=3");

      // 2. Aggregate termination: worker exits 7 while leader exits 0 -> run reports exit 7!
      const rNonZero = runCli([...base, "--argv", "worker-nonzero"]);
      assert.equal(rNonZero.status, 0, rNonZero.stderr || rNonZero.stdout);
      const jNonZero = JSON.parse(rNonZero.stdout);
      assert.equal(jNonZero.outcome, "exited");
      assert.equal(jNonZero.exit, 7);

      // 3. Worker thread SIGSEGV kills entire thread group and reports `fault` (`SIGSEGV`)!
      const rFault = runCli([...base, "--argv", "worker-fault"]);
      assert.equal(rFault.status, 1);
      const jFault = JSON.parse(rFault.stdout);
      assert.equal(jFault.outcome, "fault");
      assert.equal(jFault.signalName, "SIGSEGV");

      // 4. Exceeding MAX_GUEST_THREADS (16) terminates thread group with `outcome: "thread-limit"`!
      const rLimit = runCli([...base, "--argv", "thread-limit"]);
      assert.equal(rLimit.status, 1);
      const jLimit = JSON.parse(rLimit.stdout);
      assert.equal(jLimit.outcome, "thread-limit");

      // 5. Closed 64-bit `clone` BPF guard rejects fork, vfork, CLONE_NEWUSER, CLONE_UNTRACED,
      //    and high-32-bit smuggling under BOTH `runtime-go` and custom `--allow-syscalls`!
      for (const badMode of ["clone-fork", "clone-vfork", "clone-newuser", "clone-untraced", "clone-hi32"]) {
        const rGo = runCli([...base, "--argv", badMode]);
        assert.equal(rGo.status, 1, `${badMode} under runtime-go must fail`);
        assert.equal(JSON.parse(rGo.stdout).outcome, "seccomp", `${badMode} under runtime-go must trap with seccomp`);
      }
      const customCloneSyscalls =
        "read,write,openat,close,fstat,mmap,munmap,mprotect,brk,arch_prctl,set_tid_address,set_robust_list,rseq,prlimit64,getrandom,futex,rt_sigreturn,rt_sigaction,rt_sigprocmask,readlinkat,newfstatat,clone,exit,exit_group";
      for (const badMode of ["clone-fork", "clone-newuser", "clone-hi32"]) {
        const rCustom = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          customCloneSyscalls,
          "--argv",
          badMode,
        ]);
        assert.equal(rCustom.status, 1, `${badMode} under custom clone list must fail`);
        assert.equal(JSON.parse(rCustom.stdout).outcome, "seccomp", `${badMode} under custom clone list must trap`);
      }

      // 6. Cross-process `tgkill(otherPid, otherPid, 0)` under `runtime-go` still traps with `seccomp`!
      const rOther = runCli([...base, "--argv", "tgkill-other", "--argv", String(process.pid)]);
      assert.equal(rOther.status, 1);
      assert.equal(JSON.parse(rOther.stdout).outcome, "seccomp");

      // 7. Documented nil-pointer `SIGSEGV` divergence: even with a guest SIGSEGV handler installed,
      //    `SIGSEGV` ALWAYS terminates with `outcome: "fault"` under `runtime-go`!
      const rNil = runCli([...base, "--argv", "sigsegv-handler"]);
      assert.equal(rNil.status, 1);
      const jNil = JSON.parse(rNil.stdout);
      assert.equal(jNil.outcome, "fault");
      assert.equal(jNil.signalName, "SIGSEGV");

      // 8. `SIGURG` is NOT delivered under `runtime-libc` (single-thread profile treats it as fault)!
      const rUrgLibc = runCli([
        "run-elf",
        "--allow-no-namespaces",
        "--unverified",
        "--elf",
        binPath,
        "--elf-mode",
        "static-pie",
        "--allow-syscalls",
        "runtime-libc",
        "--argv",
        "self-sigurg",
      ]);
      assert.equal(rUrgLibc.status, 1);
      assert.equal(JSON.parse(rUrgLibc.stdout).outcome, "fault");

      // 9. Regression (Security Review #2): when leader exits via SYS_exit(0) while a worker thread
      //    keeps running and dirties 48 MiB against a 16 MiB advisory RSS cap, live-TID polling still
      //    enforces the cap and reports `outcome: "rss-limit"`.
      const rWorkerRss = runCli([
        ...base,
        "--rss-bytes",
        String(16 * 1024 * 1024),
        "--max-virtual-bytes",
        String(512 * 1024 * 1024),
        "--allow-advisory-rss",
        "--argv",
        "leader-exit-worker-rss",
      ]);
      assert.equal(rWorkerRss.status, 1);
      const jWorkerRss = JSON.parse(rWorkerRss.stdout);
      assert.equal(jWorkerRss.outcome, "rss-limit");

      // 10. Regression (Security Review #3): leader hitting `int3` (`SIGTRAP`) while 3 worker threads
      //     are alive reaps every tracked TID cleanly via `waitpid(-1, __WALL)` without deadlocking!
      const rTrapWorkers = runCli([...base, "--argv", "leader-trap-with-workers"]);
      assert.equal(rTrapWorkers.status, 1);
      const jTrapWorkers = JSON.parse(rTrapWorkers.stdout);
      assert.equal(jTrapWorkers.outcome, "trap");

      // 11. Regression (Security Review #1): under `--coverage --max-coverage-steps 80`, cloning a
      //     thread MUST keep both leader and worker in `PTRACE_SINGLESTEP`, stopping cleanly at the
      //     coverage step ceiling with `outcome: "step-limit"` and `coverage.truncated: true`!
      const covSrc = join(dir, "mt-cov.c");
      const covBin = join(dir, "mt-cov.elf");
      writeFileSync(
        covSrc,
        [
          "#include <stdint.h>",
          "static uint8_t child_stack[4096] __attribute__((aligned(16)));",
          "void _start(void) {",
          "  /* Clone one worker thread immediately (< 15 insns), then run a 500-iteration loop. */",
          "  uint64_t flags = 0x00050f00ULL;",
          "  void *sp = child_stack + sizeof(child_stack) - 16;",
          "  long ret;",
          "  __asm__ volatile(",
          '    "movq %1, %%rdi\\n\\t"',
          '    "movq %2, %%rsi\\n\\t"',
          '    "xorq %%rdx, %%rdx\\n\\t"',
          '    "xorq %%r10, %%r10\\n\\t"',
          '    "xorq %%r8, %%r8\\n\\t"',
          '    "movq $56, %%rax\\n\\t"',
          '    "syscall\\n\\t"',
          '    "testq %%rax, %%rax\\n\\t"',
          '    "jnz 1f\\n\\t"',
          '    "movq $60, %%rax\\n\\t"',
          '    "xorq %%rdi, %%rdi\\n\\t"',
          '    "syscall\\n\\t"',
          '    "1:\\n\\t"',
          '    : "=a"(ret)',
          '    : "r"(flags), "r"(sp)',
          '    : "rdi", "rsi", "rdx", "r10", "r8", "rcx", "r11", "memory"',
          "  );",
          "  volatile uint64_t sink = 0;",
          "  for (uint64_t i = 0; i < 500; i++) sink += i;",
          '  __asm__ volatile("movq $231, %%rax; xorq %%rdi, %%rdi; syscall" ::: "rax", "rdi");',
          "  __builtin_unreachable();",
          "}",
          "",
        ].join("\n"),
      );
      const ccCov = spawnSync(
        "clang",
        ["-O1", "-nostdlib", "-static", "-no-pie", "-fno-stack-protector", "-o", covBin, covSrc],
        { encoding: "utf8" },
      );
      assert.equal(ccCov.status, 0, ccCov.stderr);
      const guestBin = join(process.cwd(), "dist", "guest-exec");
      const rCov = spawnSync(
        guestBin,
        [
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          covBin,
          "--allow-syscalls",
          "clone,exit,exit_group",
          "--coverage",
          "--max-coverage-steps",
          "80",
        ],
        { encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(rCov.status, 0, rCov.stderr || rCov.stdout);
      const jCov = JSON.parse(rCov.stdout);
      assert.equal(jCov.outcome, "step-limit", "clone must not drop leader out of single-step coverage");
      assert.equal(jCov.coverage.truncated, true, "coverage truncation must be reported when step cap hits");

      // 12. Regression (Security Review on 108a6e6): worker hitting `int3` under `--coverage` MUST
      //     terminate immediately with `outcome: "trap"` (`ok: false`), never swallowing the trap!
      const workerTrapSrc = join(dir, "mt-worker-trap.c");
      const workerTrapBin = join(dir, "mt-worker-trap.elf");
      writeFileSync(
        workerTrapSrc,
        [
          "#include <stdint.h>",
          "static uint8_t child_stack[4096] __attribute__((aligned(16)));",
          "static volatile uint64_t worker_done = 0;",
          "void _start(void) {",
          "  uint64_t flags = 0x00050f00ULL;",
          "  void *sp = child_stack + sizeof(child_stack) - 16;",
          "  long ret;",
          "  __asm__ volatile(",
          '    "movq %1, %%rdi\\n\\t"',
          '    "movq %2, %%rsi\\n\\t"',
          '    "xorq %%rdx, %%rdx\\n\\t"',
          '    "xorq %%r10, %%r10\\n\\t"',
          '    "xorq %%r8, %%r8\\n\\t"',
          '    "movq $56, %%rax\\n\\t"',
          '    "syscall\\n\\t"',
          '    "testq %%rax, %%rax\\n\\t"',
          '    "jnz 1f\\n\\t"',
          '    "int3\\n\\t"',
          '    "movq $1, %3\\n\\t"',
          '    "movq $60, %%rax\\n\\t"',
          '    "xorq %%rdi, %%rdi\\n\\t"',
          '    "syscall\\n\\t"',
          '    "1:\\n\\t"',
          '    : "=a"(ret)',
          '    : "r"(flags), "r"(sp), "m"(worker_done)',
          '    : "rdi", "rsi", "rdx", "r10", "r8", "rcx", "r11", "memory"',
          "  );",
          "  while (!worker_done) {}",
          '  __asm__ volatile("movq $231, %%rax; xorq %%rdi, %%rdi; syscall" ::: "rax", "rdi");',
          "  __builtin_unreachable();",
          "}",
          "",
        ].join("\n"),
      );
      const ccWTrap = spawnSync(
        "clang",
        ["-O1", "-nostdlib", "-static", "-no-pie", "-fno-stack-protector", "-o", workerTrapBin, workerTrapSrc],
        { encoding: "utf8" },
      );
      assert.equal(ccWTrap.status, 0, ccWTrap.stderr);
      const rWTrap = spawnSync(
        guestBin,
        [
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          workerTrapBin,
          "--allow-syscalls",
          "clone,exit,exit_group",
          "--coverage",
          "--max-coverage-steps",
          "10000",
        ],
        { encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(rWTrap.status, 0, rWTrap.stderr || rWTrap.stdout);
      const jWTrap = JSON.parse(rWTrap.stdout);
      assert.equal(jWTrap.ok, false, "worker int3 under coverage must fail closed");
      assert.equal(jWTrap.outcome, "trap", "worker int3 under coverage must report outcome trap");

      // 13. Regression (Agent Review PRRT_kwDOSejWrM7IeFb_): branches executed ONLY by a worker
      //     thread under `--coverage` MUST record per-TID control-flow edges in `coverage.edges`!
      const workerEdgeSrc = join(dir, "mt-worker-edges.c");
      const workerEdgeBin = join(dir, "mt-worker-edges.elf");
      writeFileSync(
        workerEdgeSrc,
        [
          "#include <stdint.h>",
          "static uint8_t child_stack[4096] __attribute__((aligned(16)));",
          "static volatile uint64_t worker_sum = 0;",
          "static volatile uint64_t worker_done = 0;",
          "__attribute__((noinline)) static void worker_loop(void) {",
          "  /* Invoke SYS_getpid (39) mid-worker to ensure x86-64 syscall stepping (TRAP_BRKPT) continues cleanly. */",
          "  long pid;",
          '  __asm__ volatile("movq $39, %%rax; syscall" : "=a"(pid) :: "rcx", "r11");',
          "  uint64_t s = (uint64_t)(pid > 0 ? 0 : 1);",
          "  for (uint64_t i = 1; i <= 8; i++) s += i;",
          "  worker_sum = s;",
          "  worker_done = 1;",
          '  __asm__ volatile("movq $60, %%rax; xorq %%rdi, %%rdi; syscall" ::: "rax", "rdi");',
          "}",
          "void _start(void) {",
          "  uint64_t flags = 0x00050f00ULL;",
          "  uint64_t *sp = (uint64_t *)(child_stack + sizeof(child_stack) - 16);",
          "  sp[0] = (uint64_t)(uintptr_t)worker_loop;",
          "  long ret;",
          "  __asm__ volatile(",
          '    "movq %1, %%rdi\\n\\t"',
          '    "movq %2, %%rsi\\n\\t"',
          '    "xorq %%rdx, %%rdx\\n\\t"',
          '    "xorq %%r10, %%r10\\n\\t"',
          '    "xorq %%r8, %%r8\\n\\t"',
          '    "movq $56, %%rax\\n\\t"',
          '    "syscall\\n\\t"',
          '    "testq %%rax, %%rax\\n\\t"',
          '    "jnz 1f\\n\\t"',
          '    "ret\\n\\t"',
          '    "1:\\n\\t"',
          '    : "=a"(ret)',
          '    : "r"(flags), "r"(sp)',
          '    : "rdi", "rsi", "rdx", "r10", "r8", "rcx", "r11", "memory"',
          "  );",
          "  /* Leader exits via SYS_exit(0) so ONLY the worker executes worker_loop's back-edge! */",
          '  __asm__ volatile("movq $60, %%rax; xorq %%rdi, %%rdi; syscall" ::: "rax", "rdi");',
          "  __builtin_unreachable();",
          "}",
          "",
        ].join("\n"),
      );
      const ccWEdge = spawnSync(
        "clang",
        ["-O0", "-nostdlib", "-static", "-no-pie", "-fno-stack-protector", "-o", workerEdgeBin, workerEdgeSrc],
        { encoding: "utf8" },
      );
      assert.equal(ccWEdge.status, 0, ccWEdge.stderr);
      const rWEdge = spawnSync(
        guestBin,
        [
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          workerEdgeBin,
          "--allow-syscalls",
          "clone,getpid,exit,exit_group",
          "--coverage",
          "--max-coverage-steps",
          "10000",
        ],
        { encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(rWEdge.status, 0, rWEdge.stderr || rWEdge.stdout);
      const jWEdge = JSON.parse(rWEdge.stdout);
      assert.equal(jWEdge.outcome, "exited");
      assert.equal(jWEdge.exit, 0);
      const backEdges = (jWEdge.coverage.edges as [number, number, number][]).filter(
        ([from, to, hits]) => from > to && hits >= 7,
      );
      assert.ok(backEdges.length >= 1, "worker-only loop back-edge must be recorded in coverage.edges");

      // 14. Regression (Agent Review PRRT_kwDOSejWrM7IfG84): delivering SIGURG to a single-stepping
      //     worker under `--coverage` enters the signal handler with x86-64 `TRAP_UNK (5)` and MUST
      //     complete cleanly with `outcome: "exited", exit: 0`, never falsely terminating as `trap`!
      const workerSigSrc = join(dir, "mt-worker-sigurg-cov.c");
      const workerSigBin = join(dir, "mt-worker-sigurg-cov.elf");
      writeFileSync(
        workerSigSrc,
        [
          "#define _GNU_SOURCE",
          "#include <signal.h>",
          "#include <stdatomic.h>",
          "#include <stdint.h>",
          "#include <string.h>",
          "#include <sys/mman.h>",
          "#include <sys/syscall.h>",
          "#include <unistd.h>",
          "static atomic_int g_ready = 0;",
          "static atomic_int g_wtid = 0;",
          "static atomic_int g_got = 0;",
          "static void on_urg(int sig) { (void)sig; atomic_store(&g_got, 1); }",
          "static void worker_fn(void) {",
          "  atomic_store(&g_wtid, (int)syscall(SYS_gettid));",
          "  atomic_store(&g_ready, 1);",
          "  while (atomic_load(&g_got) == 0) {}",
          "  syscall(SYS_exit, 0);",
          "}",
          "int main(void) {",
          "  struct sigaction sa;",
          "  memset(&sa, 0, sizeof sa);",
          "  sa.sa_handler = on_urg;",
          "  sigaction(SIGURG, &sa, NULL);",
          "  uint8_t *stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
          "  uint64_t *sp = (uint64_t *)(stk + 65536 - 16);",
          "  sp[0] = (uint64_t)(uintptr_t)worker_fn;",
          "  uint64_t flags = 0x00050f00ULL;",
          "  long ret;",
          "  __asm__ volatile(",
          '    "movq %1, %%rdi\\n\\t"',
          '    "movq %2, %%rsi\\n\\t"',
          '    "xorq %%rdx, %%rdx\\n\\t"',
          '    "xorq %%r10, %%r10\\n\\t"',
          '    "xorq %%r8, %%r8\\n\\t"',
          '    "movq $56, %%rax\\n\\t"',
          '    "syscall\\n\\t"',
          '    "testq %%rax, %%rax\\n\\t"',
          '    "jnz 1f\\n\\t"',
          '    "ret\\n\\t"',
          '    "1:\\n\\t"',
          '    : "=a"(ret) : "r"(flags), "r"(sp) : "rdi","rsi","rdx","r10","r8","rcx","r11","memory"',
          "  );",
          "  while (atomic_load(&g_ready) == 0) {}",
          "  syscall(SYS_tgkill, getpid(), atomic_load(&g_wtid), SIGURG);",
          "  while (atomic_load(&g_got) == 0) {}",
          "  return atomic_load(&g_got) == 1 ? 0 : 9;",
          "}",
          "",
        ].join("\n"),
      );
      const ccWSig = spawnSync("clang", ["-O1", "-fPIE", "-static-pie", "-o", workerSigBin, workerSigSrc], {
        encoding: "utf8",
      });
      assert.equal(ccWSig.status, 0, ccWSig.stderr);
      const rWSig = spawnSync(
        guestBin,
        [
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          workerSigBin,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-go",
          "--coverage",
          "--max-coverage-steps",
          "500000",
        ],
        { encoding: "utf8", timeout: 20_000 },
      );
      assert.equal(rWSig.status, 0, rWSig.stderr || rWSig.stdout);
      const jWSig = JSON.parse(rWSig.stdout);
      assert.equal(jWSig.outcome, "exited", "worker SIGURG signal-handler entry under coverage must not trap");
      assert.equal(jWSig.exit, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test(
  "guest-exec multi-thread security regression: concurrent worker SIGURG flood still enforces wall-clock deadline",
  { skip: !IS_X64_LINUX || !hasClang() },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-sigflood-"));
    try {
      const srcPath = join(dir, "sigflood.c");
      const binPath = join(dir, "sigflood.elf");
      writeFileSync(
        srcPath,
        [
          "#define _GNU_SOURCE",
          "#include <sched.h>",
          "#include <signal.h>",
          "#include <stdatomic.h>",
          "#include <stdint.h>",
          "#include <string.h>",
          "#include <sys/mman.h>",
          "#include <sys/syscall.h>",
          "#include <unistd.h>",
          "",
          "static atomic_int g_ready = 0;",
          "static void on_sig(int sig) { (void)sig; }",
          "",
          "static inline void fast_tgkill(int tgid, int tid, int sig) {",
          "  long ret;",
          "  __asm__ volatile(",
          '    "syscall"',
          '    : "=a"(ret)',
          '    : "a"(234L), "D"((long)tgid), "S"((long)tid), "d"((long)sig)',
          '    : "rcx", "r11", "memory"',
          "  );",
          "  (void)ret;",
          "}",
          "",
          "static inline int fast_gettid(void) {",
          "  long ret;",
          '  __asm__ volatile("syscall" : "=a"(ret) : "a"(186L) : "rcx", "r11", "memory");',
          "  return (int)ret;",
          "}",
          "",
          "static inline int fast_getpid(void) {",
          "  long ret;",
          '  __asm__ volatile("syscall" : "=a"(ret) : "a"(39L) : "rcx", "r11", "memory");',
          "  return (int)ret;",
          "}",
          "",
          "static void worker_flood(void *arg) {",
          "  (void)arg;",
          "  int self = fast_getpid();",
          "  int tid = fast_gettid();",
          "  atomic_fetch_add(&g_ready, 1);",
          "  while (atomic_load(&g_ready) < 15) {}",
          "  for (;;) {",
          "    fast_tgkill(self, tid, SIGURG);",
          "    fast_tgkill(self, tid, SIGALRM);",
          "    fast_tgkill(self, tid, SIGPIPE);",
          "  }",
          "}",
          "",
          "static long raw_clone_thread(void (*fn)(void *), void *arg, uint64_t flags, void *stack_top) {",
          "  long ret;",
          "  uint64_t *sp = (uint64_t *)((uintptr_t)stack_top & ~(uintptr_t)15);",
          "  sp[-1] = (uint64_t)(uintptr_t)arg;",
          "  sp[-2] = (uint64_t)(uintptr_t)fn;",
          "  void *child_sp = &sp[-2];",
          "  __asm__ volatile(",
          '    "movq %1, %%rdi\\n\\t"',
          '    "movq %2, %%rsi\\n\\t"',
          '    "xorq %%rdx, %%rdx\\n\\t"',
          '    "xorq %%r10, %%r10\\n\\t"',
          '    "xorq %%r8, %%r8\\n\\t"',
          '    "movq $56, %%rax\\n\\t"',
          '    "syscall\\n\\t"',
          '    "testq %%rax, %%rax\\n\\t"',
          '    "jnz 1f\\n\\t"',
          '    "popq %%rax\\n\\t"',
          '    "popq %%rdi\\n\\t"',
          '    "call *%%rax\\n\\t"',
          '    "movq $60, %%rax\\n\\t"',
          '    "xorq %%rdi, %%rdi\\n\\t"',
          '    "syscall\\n\\t"',
          '    "1:\\n\\t"',
          '    : "=a"(ret) : "r"(flags), "r"(child_sp) : "rdi","rsi","rdx","r10","r8","rcx","r11","memory"',
          "  );",
          "  return ret;",
          "}",
          "",
          "int main(void) {",
          "  struct sigaction sa;",
          "  memset(&sa, 0, sizeof sa);",
          "  sa.sa_handler = on_sig;",
          "  sigaction(SIGURG, &sa, NULL);",
          "  sigaction(SIGALRM, &sa, NULL);",
          "  sigaction(SIGPIPE, &sa, NULL);",
          "  uint64_t flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;",
          "  for (int i = 1; i < 15; i++) {",
          "    uint8_t *stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
          "    if (stk == MAP_FAILED) return 90;",
          "    if (raw_clone_thread(worker_flood, (void *)(uintptr_t)i, flags, stk + 65536) <= 0) return 91;",
          "  }",
          "  worker_flood((void *)0);",
          "  return 0;",
          "}",
          "",
        ].join("\n"),
      );
      const cc = spawnSync("clang", ["-O2", "-fPIE", "-static-pie", "-o", binPath, srcPath], {
        encoding: "utf8",
      });
      assert.equal(cc.status, 0, cc.stderr);

      const guestBin = join(process.cwd(), "dist", "guest-exec");
      const started = Date.now();
      const res = spawnSync(
        guestBin,
        [
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-go",
          "--timeout-ms",
          "150",
          "--cpu-ms",
          "5000",
        ],
        { encoding: "utf8", timeout: 1500 },
      );
      const elapsedMs = Date.now() - started;
      assert.equal(res.signal, null, `guest-exec hung past wall-clock deadline (${String(elapsedMs)} ms)`);
      assert.equal(res.status, 0, res.stderr || res.stdout);
      const j = JSON.parse(res.stdout);
      assert.equal(j.outcome, "timeout", `expected timeout under SIGURG flood, got ${String(j.outcome)}`);
      assert.ok(elapsedMs < 1000, `wall-clock deadline took too long (${String(elapsedMs)} ms)`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
