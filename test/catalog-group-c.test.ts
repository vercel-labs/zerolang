import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { buildCfg } from "../src/verify/cfg.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { readHexFile, runCli, withTempDecodedCatalog, copyCatalogBundle } from "./harness.ts";

type CatalogReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  bundleDigest: string | null;
  codeSha256: string | null;
  codeBytes: number | null;
  checkedFiles: number;
  errors: { path: string; message: string }[];
};

type VerifyReport = {
  ok: boolean;
  code: string;
  message: string;
};

type RoutineSpec = {
  id: string;
  dir: string;
  mode: "audited_syscall_primitive" | "self_verified";
  expectedBytes: number;
  expectedCases: number;
};

const GROUP_C_ROUTINES: readonly RoutineSpec[] = [
  { id: "sys/read", dir: "catalog/sys/x86_64/read@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 5, expectedCases: 5 },
  { id: "sys/write", dir: "catalog/sys/x86_64/write@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 8, expectedCases: 4 },
  { id: "sys/write_all", dir: "catalog/sys/x86_64/write_all@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 52, expectedCases: 5 },
  /* Two cases: a missing path and a directory opened as a file. A case that creates a file needs
   * a writable directory, which a leaf does not have. */
  { id: "sys/open", dir: "catalog/sys/x86_64/open@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 8, expectedCases: 2 },
  /* Two cases: the same refusals through openat, from the current directory and from a descriptor
   * that does not exist. Creating a file needs a writable directory, as above. */
  { id: "sys/openat", dir: "catalog/sys/x86_64/openat@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 11, expectedCases: 2 },
  { id: "sys/close", dir: "catalog/sys/x86_64/close@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 8, expectedCases: 3 },
  { id: "sys/exit", dir: "catalog/sys/x86_64/exit@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 9, expectedCases: 3 },
  { id: "sys/getcwd", dir: "catalog/sys/x86_64/getcwd@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 8, expectedCases: 3 },
  /* One case: a descriptor that does not exist answers EBADF. Listing a directory needs a
   * descriptor this case form cannot hand from one call to the next. */
  { id: "sys/getdents64", dir: "catalog/sys/x86_64/getdents64@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 8, expectedCases: 1 },
  /* One case: a descriptor that does not exist answers EBADF. A stat of a live descriptor is not
   * portable, because a host with a file-system boundary answers EACCES for the guest's own
   * standard input, as the CI runner does. */
  { id: "sys/fstat", dir: "catalog/sys/x86_64/fstat@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 8, expectedCases: 1 },
  { id: "sys/newfstatat", dir: "catalog/sys/x86_64/newfstatat@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 11, expectedCases: 3 },
  { id: "sys/mmap", dir: "catalog/sys/x86_64/mmap@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 11, expectedCases: 3 },
  { id: "sys/munmap", dir: "catalog/sys/x86_64/munmap@0.0.0", mode: "audited_syscall_primitive", expectedBytes: 8, expectedCases: 3 },
  { id: "arena/init", dir: "catalog/arena/x86_64/init@0.0.0", mode: "self_verified", expectedBytes: 57, expectedCases: 5 },
  { id: "arena/alloc", dir: "catalog/arena/x86_64/alloc@0.0.0", mode: "self_verified", expectedBytes: 56, expectedCases: 6 },
  { id: "arena/reset", dir: "catalog/arena/x86_64/reset@0.0.0", mode: "self_verified", expectedBytes: 10, expectedCases: 2 },
];

test("all 16 Group C bundles pass catalog validate with exact digests, hex parity, and unforkable syscall mode", () => {
  for (const spec of GROUP_C_ROUTINES) {
    const res = runCli(["catalog", "validate", "--dir", spec.dir, "--json"]);
    assert.equal(res.status, 0, `${spec.id}: ${res.stdout}${res.stderr}`);
    const report = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(report.ok, true, `${spec.id}: ${report.message}`);
    assert.equal(report.code, "valid");
    assert.equal(report.id, spec.id);
    assert.equal(report.version, "0.0.0");
    assert.equal(report.codeBytes, spec.expectedBytes);
    const expectedFiles =
      6 +
      (resolveBundleFileOnDisk(spec.dir, "spec.json") !== null ? 1 : 0) +
      (existsSync(join(spec.dir, "proof", "x86_64", "proof.json")) ? 1 : 0);
    assert.equal(report.checkedFiles, expectedFiles);

    const contract = JSON.parse(readFileSync(join(spec.dir, "contract.json"), "utf8")) as {
      verification_mode: string;
    };
    assert.equal(contract.verification_mode, spec.mode, `${spec.id} verification_mode`);

    const hexText = readFileSync(join(spec.dir, "x86_64", "code.hex"), "utf8");
    const parsed = parseHexInput(hexText);
    assert.equal(parsed.ok, true, `${spec.id} x86_64/code.hex parse`);

    const pubRes = resolveBundleFileOnDisk(spec.dir, "tests/public.json");
    assert.ok(pubRes !== null, `${spec.id} missing tests/public.json`);
    const pub = JSON.parse(readFileSync(pubRes.path, "utf8")) as {
      cases: unknown[];
    };
    assert.equal(pub.cases.length, spec.expectedCases, `${spec.id} public test case count`);
  }
});

test("Group C bundle validation fails closed when x86_64/code.hex is tampered", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-group-c-tamper-"));
  try {
    const copy = join(dir, "write_all@0.0.0");
    copyCatalogBundle("catalog/sys/x86_64/write_all@0.0.0", copy);
    const hexPath = join(copy, "x86_64", "code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");
    const res = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(report.ok, false);
    assert.equal(report.code, "catalog-digest-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("arena routines pass decodeLeaf, buildCfg, and dual-decoder crossCheck; sys routines disassemble cleanly", () => {
  for (const spec of GROUP_C_ROUTINES) {
    const raw = readHexFile(join(spec.dir, "x86_64", "code.hex"));
    const bytes = Array.from(raw);
    if (spec.mode === "self_verified") {
      const dec = decodeLeaf(bytes);
      assert.equal(dec.ok, true, `${spec.id} decodeLeaf failed`);
      if (dec.ok) {
        const indexOf = new Map<number, number>();
        for (let i = 0; i < dec.insns.length; i++) {
          indexOf.set((dec.insns[i] as (typeof dec.insns)[number]).offset, i);
        }
        const cfg = buildCfg(dec.insns, indexOf, bytes.length);
        assert.equal(cfg.ok, true, `${spec.id} buildCfg failed`);
        const xchk = crossCheck(bytes, dec.insns);
        assert.equal(xchk.ok, true, `${spec.id} crossCheck failed`);
      }
    } else {
      const dis = decodeWithOracle(bytes);
      assert.equal(dis.ok, true, `${spec.id} second decoder failed`);
      if (dis.ok) {
        const mnemonics = dis.insns.map((i) => i.mnemonic.toLowerCase());
        assert.ok(mnemonics.includes("syscall"), `${spec.id} must issue syscall`);
        assert.ok(!mnemonics.includes("call"), `${spec.id} must have no external calls`);
        for (const insn of dis.insns) {
          assert.ok(!insn.operands.includes("rip"), `${spec.id} must have no RIP-relative addressing`);
        }
      }
    }
  }
});

test("verify-leaf --calls parses Group C contracts and enforces capability gating", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-group-c-calls-"));
  try {
    // Caller (VA 0x1000) sets rdi=1, rdx=rsi, rsi=rdi? No, check pure profile denies syscall:write and stateful_arena.
    for (const bundleDir of ["catalog/sys/x86_64/write_all@0.0.0", "catalog/arena/x86_64/reset@0.0.0"]) {
      const contract = JSON.parse(readFileSync(join(bundleDir, "contract.json"), "utf8")) as Record<string, unknown>;
      const tableFile = join(dir, "calls.json");
      writeFileSync(
        tableFile,
        JSON.stringify({
          caller_range_id: "leaf_caller",
          caller_va: 0x1000,
          targets: [{ range_id: "target_c", entry_va: 0x1100, contract }],
        }),
        "utf8",
      );
      // Hand-authored caller bytes: 0000: call +0xfb (-> 0x1100); 0005: ret
      const res = runCli(["verify-leaf", "--hex", "e8 fb 00 00 00 c3", "--calls", tableFile]);
      assert.equal(res.status, 1);
      const report = JSON.parse(res.stdout) as VerifyReport;
      assert.equal(report.ok, false);
      assert.equal(report.code, "capability-denied", `${bundleDir}: got ${report.code} (${report.message})`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const GUEST_HARNESS_C = String.raw`
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096UL

typedef struct {
  uint64_t base;
  uint64_t cursor;
  uint64_t end;
} arena_v1;

typedef struct {
  uint64_t d_ino;
  int64_t  d_off;
  uint16_t d_reclen;
  uint8_t  d_type;
  char     d_name[];
} linux_dirent64_t;

static volatile sig_atomic_t g_sig_count = 0;
static void on_sigusr1(int sig) {
  (void)sig;
  g_sig_count++;
}

/* Map raw x86_64/code.bin bytes as PROT_READ|PROT_EXEC between PROT_NONE guard pages. */
static void *map_routine(const char *path, size_t *out_len) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) { perror("open bin"); _exit(2); }
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 4096) {
    fprintf(stderr, "bad bin size for %s\n", path);
    _exit(2);
  }
  uint8_t *run = mmap(NULL, 3 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (run == MAP_FAILED) { perror("mmap"); _exit(2); }
  uint8_t *code = run + PAGE;
  if (mprotect(code, PAGE, PROT_READ | PROT_WRITE) != 0) { perror("mprotect rw"); _exit(2); }
  memset(code, 0xcc, PAGE);
  ssize_t got = read(fd, code, (size_t)st.st_size);
  close(fd);
  if (got != st.st_size) { fprintf(stderr, "short bin read\n"); _exit(2); }
  if (mprotect(code, PAGE, PROT_READ | PROT_EXEC) != 0) { perror("mprotect rx"); _exit(2); }
  *out_len = (size_t)st.st_size;
  return code;
}

/* Call routine with 6 System V args and verify rbx, r12..r15, rsp are preserved. */
static int64_t invoke6(void *fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
  uint64_t saved_before[6];
  uint64_t saved_after[6];
  int64_t ret;
  register uint64_t rdi __asm__("rdi") = a0;
  register uint64_t rsi __asm__("rsi") = a1;
  register uint64_t rdx __asm__("rdx") = a2;
  register uint64_t rcx __asm__("rcx") = a3;
  register uint64_t r8  __asm__("r8")  = a4;
  register uint64_t r9  __asm__("r9")  = a5;
  __asm__ __volatile__(
    "movq %%rbx, 0(%[b])\n\t"
    "movq %%r12, 8(%[b])\n\t"
    "movq %%r13, 16(%[b])\n\t"
    "movq %%r14, 24(%[b])\n\t"
    "movq %%r15, 32(%[b])\n\t"
    "movq %%rsp, 40(%[b])\n\t"
    "callq *%[fn]\n\t"
    "movq %%rbx, 0(%[a])\n\t"
    "movq %%r12, 8(%[a])\n\t"
    "movq %%r13, 16(%[a])\n\t"
    "movq %%r14, 24(%[a])\n\t"
    "movq %%r15, 32(%[a])\n\t"
    "movq %%rsp, 40(%[a])\n\t"
    : "=a"(ret), "+r"(rdi), "+r"(rsi), "+r"(rdx), "+r"(rcx), "+r"(r8), "+r"(r9)
    : [fn]"r"(fn), [b]"r"(saved_before), [a]"r"(saved_after)
    : "r10", "r11", "cc", "memory"
  );
  for (int i = 0; i < 6; i++) {
    if (saved_before[i] != saved_after[i]) {
      fprintf(stderr, "callee-saved/rsp corruption at slot %d\n", i);
      _exit(99);
    }
  }
  return ret;
}

static void apply_sandbox(void) {
  struct rlimit rl_core = {0, 0};
  setrlimit(RLIMIT_CORE, &rl_core);
  struct rlimit rl_cpu = {5, 6};
  setrlimit(RLIMIT_CPU, &rl_cpu);
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    perror("PR_SET_NO_NEW_PRIVS");
    _exit(2);
  }
  /* Allowlist only Group C syscalls + process/signal helpers needed by the test child. */
  static struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_read, 28, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_write, 27, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_open, 26, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 25, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_close, 24, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fstat, 23, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_newfstatat, 22, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 21, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_munmap, 20, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mprotect, 19, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getcwd, 18, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getdents64, 17, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit_group, 16, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigreturn, 15, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigaction, 14, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigprocmask, 13, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_pipe2, 12, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fcntl, 11, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 10, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 9, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_set_robust_list, 8, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_gettid, 7, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_wait4, 6, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kill, 5, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clock_nanosleep, 4, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_nanosleep, 3, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_brk, 2, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpid, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {
    .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
    .filter = filter,
  };
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
    perror("seccomp");
    _exit(2);
  }
}

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); _exit(1); } } while (0)

static int run_in_child(void (*fn)(const char *, const char *), const char *repo, const char *work) {
  pid_t pid = fork();
  CHECK(pid >= 0, "fork");
  if (pid == 0) {
    apply_sandbox();
    fn(repo, work);
    _exit(0);
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
  if (!WIFEXITED(status)) {
    fprintf(stderr, "child killed by signal %d\n", WTERMSIG(status));
    return -1;
  }
  return WEXITSTATUS(status);
}

static void test_sys_read(const char *repo, const char *work) {
  (void)work;
  char p[512]; snprintf(p, sizeof p, "%s/catalog/sys/x86_64/read@0.0.0/x86_64/code.bin", repo);
  size_t len = 0; void *fn = map_routine(p, &len);

  /* 1. read_full_pipe */
  int fds[2]; CHECK(pipe2(fds, 0) == 0, "pipe");
  CHECK(write(fds[1], "hello", 5) == 5, "setup write");
  char buf[32] = {0};
  int64_t r = invoke6(fn, (uint64_t)fds[0], (uint64_t)buf, 5, 0, 0, 0);
  CHECK(r == 5 && memcmp(buf, "hello", 5) == 0, "read_full_pipe");

  /* 2. read_short_pipe */
  CHECK(write(fds[1], "abc", 3) == 3, "setup write short");
  memset(buf, 0, sizeof buf);
  r = invoke6(fn, (uint64_t)fds[0], (uint64_t)buf, 16, 0, 0, 0);
  CHECK(r == 3 && memcmp(buf, "abc", 3) == 0, "read_short_pipe");

  /* 3. read_zero_bytes */
  CHECK(write(fds[1], "xy", 2) == 2, "setup write zero");
  r = invoke6(fn, (uint64_t)fds[0], (uint64_t)buf, 0, 0, 0, 0);
  CHECK(r == 0, "read_zero_bytes");
  CHECK(read(fds[0], buf, 2) == 2, "drain");

  /* 4. read_eof_closed_pipe */
  close(fds[1]);
  r = invoke6(fn, (uint64_t)fds[0], (uint64_t)buf, 8, 0, 0, 0);
  CHECK(r == 0, "read_eof_closed_pipe");
  close(fds[0]);

  /* 5. read_bad_fd_ebadf */
  r = invoke6(fn, 9999, (uint64_t)buf, 8, 0, 0, 0);
  CHECK(r == -EBADF, "read_bad_fd_ebadf");
}

static void test_sys_write(const char *repo, const char *work) {
  (void)work;
  char p[512]; snprintf(p, sizeof p, "%s/catalog/sys/x86_64/write@0.0.0/x86_64/code.bin", repo);
  size_t len = 0; void *fn = map_routine(p, &len);

  int fds[2]; CHECK(pipe2(fds, 0) == 0, "pipe");
  /* 1. write_pipe_full */
  int64_t r = invoke6(fn, (uint64_t)fds[1], (uint64_t)"zero", 4, 0, 0, 0);
  char buf[16] = {0};
  CHECK(r == 4 && read(fds[0], buf, 4) == 4 && memcmp(buf, "zero", 4) == 0, "write_pipe_full");

  /* 2. write_zero_bytes */
  r = invoke6(fn, (uint64_t)fds[1], (uint64_t)"zero", 0, 0, 0, 0);
  CHECK(r == 0, "write_zero_bytes");

  /* 3. write_short_nonblock_pipe */
  CHECK(fcntl(fds[1], F_SETFL, O_NONBLOCK) == 0, "O_NONBLOCK");
  uint8_t *big = malloc(131072);
  CHECK(big != NULL, "malloc");
  memset(big, 0x5a, 131072);
  r = invoke6(fn, (uint64_t)fds[1], (uint64_t)big, 131072, 0, 0, 0);
  CHECK(r > 0 && r < 131072, "write_short_nonblock_pipe");
  /* Also check -EAGAIN when full */
  int64_t r2 = invoke6(fn, (uint64_t)fds[1], (uint64_t)big, 4096, 0, 0, 0);
  CHECK(r2 == -EAGAIN, "write_nonblock_eagain");
  free(big);
  close(fds[0]); close(fds[1]);

  /* 4. write_bad_fd_ebadf */
  r = invoke6(fn, 9999, (uint64_t)"a", 1, 0, 0, 0);
  CHECK(r == -EBADF, "write_bad_fd_ebadf");
}

static void test_sys_write_all(const char *repo, const char *work) {
  (void)work;
  char p[512]; snprintf(p, sizeof p, "%s/catalog/sys/x86_64/write_all@0.0.0/x86_64/code.bin", repo);
  size_t len = 0; void *fn = map_routine(p, &len);

  /* 1. write_all_zero_bytes */
  int64_t r = invoke6(fn, 9999, (uint64_t)"x", 0, 0, 0, 0);
  CHECK(r == 0, "write_all_zero_bytes");

  /* 2. write_all_small */
  int fds[2]; CHECK(pipe2(fds, 0) == 0, "pipe small");
  r = invoke6(fn, (uint64_t)fds[1], (uint64_t)"hello, world!", 13, 0, 0, 0);
  char small[16] = {0};
  CHECK(r == 13 && read(fds[0], small, 13) == 13 && memcmp(small, "hello, world!", 13) == 0, "write_all_small");
  close(fds[0]); close(fds[1]);

  /* 3. write_all_short_writes_pipe (200 KiB across 64 KiB pipe, read in 4 KiB chunks) */
  const size_t N = 200000;
  uint8_t *src = malloc(N);
  CHECK(src != NULL, "malloc src");
  for (size_t i = 0; i < N; i++) src[i] = (uint8_t)((i * 37 + 11) & 0xff);

  CHECK(pipe2(fds, 0) == 0, "pipe short");
  pid_t reader = fork();
  CHECK(reader >= 0, "fork reader");
  if (reader == 0) {
    close(fds[1]);
    uint8_t chunk[4096];
    size_t pos = 0;
    while (pos < N) {
      ssize_t n = read(fds[0], chunk, sizeof chunk);
      if (n <= 0) _exit(1);
      for (ssize_t i = 0; i < n; i++) {
        if (chunk[i] != (uint8_t)(((pos + (size_t)i) * 37 + 11) & 0xff)) _exit(2);
      }
      pos += (size_t)n;
    }
    close(fds[0]);
    _exit(0);
  }
  close(fds[0]);
  r = invoke6(fn, (uint64_t)fds[1], (uint64_t)src, N, 0, 0, 0);
  close(fds[1]);
  int st = 0; CHECK(waitpid(reader, &st, 0) == reader && WIFEXITED(st) && WEXITSTATUS(st) == 0, "reader verified");
  CHECK(r == (int64_t)N, "write_all_short_writes_pipe");

  /* 4. write_all_eintr_retry: block on full pipe, interrupt with SIGUSR1 (no SA_RESTART) */
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_sigusr1;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0; /* NO SA_RESTART so kernel returns -EINTR */
  CHECK(sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction");
  g_sig_count = 0;

  const size_t M = 131072;
  CHECK(pipe2(fds, 0) == 0, "pipe eintr");
  pid_t writer_pid = getpid();
  pid_t killer = fork();
  CHECK(killer >= 0, "fork killer");
  if (killer == 0) {
    close(fds[1]);
    struct timespec ts = {0, 15000000}; /* 15 ms */
    nanosleep(&ts, NULL);
    /* Writer has filled the pipe and is now blocked in write(); interrupt twice to force -EINTR. */
    kill(writer_pid, SIGUSR1);
    nanosleep(&ts, NULL);
    kill(writer_pid, SIGUSR1);
    nanosleep(&ts, NULL);
    uint8_t chunk[4096];
    size_t pos = 0;
    while (pos < M) {
      ssize_t n = read(fds[0], chunk, sizeof chunk);
      if (n <= 0) _exit(1);
      for (ssize_t i = 0; i < n; i++) {
        if (chunk[i] != (uint8_t)(((pos + (size_t)i) * 37 + 11) & 0xff)) _exit(2);
      }
      pos += (size_t)n;
    }
    close(fds[0]);
    _exit(0);
  }
  close(fds[0]);
  r = invoke6(fn, (uint64_t)fds[1], (uint64_t)src, M, 0, 0, 0);
  close(fds[1]);
  CHECK(waitpid(killer, &st, 0) == killer && WIFEXITED(st) && WEXITSTATUS(st) == 0, "eintr reader verified");
  CHECK(r == (int64_t)M && g_sig_count >= 2, "write_all_eintr_retry");
  free(src);

  /* 5. write_all_bad_fd_ebadf */
  r = invoke6(fn, 9999, (uint64_t)"abcd", 4, 0, 0, 0);
  CHECK(r == -EBADF, "write_all_bad_fd_ebadf");
}

static void test_sys_open_openat_close(const char *repo, const char *work) {
  char p_open[512], p_openat[512], p_close[512];
  snprintf(p_open, sizeof p_open, "%s/catalog/sys/x86_64/open@0.0.0/x86_64/code.bin", repo);
  snprintf(p_openat, sizeof p_openat, "%s/catalog/sys/x86_64/openat@0.0.0/x86_64/code.bin", repo);
  snprintf(p_close, sizeof p_close, "%s/catalog/sys/x86_64/close@0.0.0/x86_64/code.bin", repo);
  size_t l1, l2, l3;
  void *fn_open = map_routine(p_open, &l1);
  void *fn_openat = map_routine(p_openat, &l2);
  void *fn_close = map_routine(p_close, &l3);

  /* sys/open: create + write + read back */
  char fp[512]; snprintf(fp, sizeof fp, "%s/open_test.txt", work);
  int64_t fd = invoke6(fn_open, (uint64_t)fp, O_CREAT | O_RDWR | O_TRUNC, 0600, 0, 0, 0);
  CHECK(fd >= 0, "open create");
  CHECK(write((int)fd, "abcd", 4) == 4, "write open file");
  CHECK(invoke6(fn_close, (uint64_t)fd, 0, 0, 0, 0, 0) == 0, "close created fd");
  fd = invoke6(fn_open, (uint64_t)fp, O_RDONLY, 0, 0, 0, 0);
  CHECK(fd >= 0, "open read");
  char buf[8] = {0};
  CHECK(read((int)fd, buf, 4) == 4 && memcmp(buf, "abcd", 4) == 0, "read open file");
  CHECK(invoke6(fn_close, (uint64_t)fd, 0, 0, 0, 0, 0) == 0, "close read fd");
  /* double close -> -EBADF */
  CHECK(invoke6(fn_close, (uint64_t)fd, 0, 0, 0, 0, 0) == -EBADF, "close double ebadf");
  CHECK(invoke6(fn_close, 9999, 0, 0, 0, 0, 0) == -EBADF, "close bad fd ebadf");

  /* sys/open: missing -> -ENOENT */
  char mp[512]; snprintf(mp, sizeof mp, "%s/does_not_exist.txt", work);
  CHECK(invoke6(fn_open, (uint64_t)mp, O_RDONLY, 0, 0, 0, 0) == -ENOENT, "open missing enoent");

  /* sys/open: regular file with O_DIRECTORY -> -ENOTDIR */
  CHECK(invoke6(fn_open, (uint64_t)fp, O_RDONLY | O_DIRECTORY, 0, 0, 0, 0) == -ENOTDIR, "open enotdir");

  /* sys/openat: open work dir, then openat relative file */
  int64_t dirfd = invoke6(fn_open, (uint64_t)work, O_RDONLY | O_DIRECTORY, 0, 0, 0, 0);
  CHECK(dirfd >= 0, "open work dir");
  int64_t afd = invoke6(fn_openat, (uint64_t)dirfd, (uint64_t)"at_file.txt", O_CREAT | O_RDWR | O_TRUNC, 0600, 0, 0);
  CHECK(afd >= 0, "openat create");
  CHECK(write((int)afd, "ok!", 3) == 3, "write openat file");
  CHECK(invoke6(fn_close, (uint64_t)afd, 0, 0, 0, 0, 0) == 0, "close openat fd");
  afd = invoke6(fn_openat, (uint64_t)dirfd, (uint64_t)"at_file.txt", O_RDONLY, 0, 0, 0);
  memset(buf, 0, sizeof buf);
  CHECK(afd >= 0 && read((int)afd, buf, 3) == 3 && memcmp(buf, "ok!", 3) == 0, "openat read back");
  CHECK(invoke6(fn_close, (uint64_t)afd, 0, 0, 0, 0, 0) == 0, "close openat read fd");
  CHECK(invoke6(fn_close, (uint64_t)dirfd, 0, 0, 0, 0, 0) == 0, "close dirfd");

  /* sys/openat: AT_FDCWD missing -> -ENOENT, bad dirfd -> -EBADF */
  CHECK(invoke6(fn_openat, (uint64_t)(int64_t)AT_FDCWD, (uint64_t)mp, O_RDONLY, 0, 0, 0) == -ENOENT, "openat missing enoent");
  CHECK(invoke6(fn_openat, 9999, (uint64_t)"rel.txt", O_RDONLY, 0, 0, 0) == -EBADF, "openat bad dirfd ebadf");
}

static void test_sys_exit_code(const char *repo, int code) {
  char p[512]; snprintf(p, sizeof p, "%s/catalog/sys/x86_64/exit@0.0.0/x86_64/code.bin", repo);
  size_t len = 0; void *fn = map_routine(p, &len);
  pid_t pid = fork();
  CHECK(pid >= 0, "fork exit");
  if (pid == 0) {
    apply_sandbox();
    invoke6(fn, (uint64_t)code, 0, 0, 0, 0, 0);
    _exit(99);
  }
  int st = 0;
  CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == code, "sys/exit status");
}

static void test_sys_getcwd_getdents_stat(const char *repo, const char *work) {
  char p_cwd[512], p_gd[512], p_fs[512], p_nfs[512];
  snprintf(p_cwd, sizeof p_cwd, "%s/catalog/sys/x86_64/getcwd@0.0.0/x86_64/code.bin", repo);
  snprintf(p_gd, sizeof p_gd, "%s/catalog/sys/x86_64/getdents64@0.0.0/x86_64/code.bin", repo);
  snprintf(p_fs, sizeof p_fs, "%s/catalog/sys/x86_64/fstat@0.0.0/x86_64/code.bin", repo);
  snprintf(p_nfs, sizeof p_nfs, "%s/catalog/sys/x86_64/newfstatat@0.0.0/x86_64/code.bin", repo);
  size_t l1, l2, l3, l4;
  void *fn_cwd = map_routine(p_cwd, &l1);
  void *fn_gd  = map_routine(p_gd,  &l2);
  void *fn_fs  = map_routine(p_fs,  &l3);
  void *fn_nfs = map_routine(p_nfs, &l4);

  /* sys/getcwd */
  char cwdbuf[4096] = {0};
  int64_t r = invoke6(fn_cwd, (uint64_t)cwdbuf, sizeof cwdbuf, 0, 0, 0, 0);
  CHECK(r >= 2 && cwdbuf[0] == '/' && cwdbuf[r - 1] == '\0' && (int64_t)strlen(cwdbuf) + 1 == r, "getcwd ok");
  r = invoke6(fn_cwd, (uint64_t)cwdbuf, 1, 0, 0, 0, 0);
  CHECK(r == -ERANGE, "getcwd small erange");
  r = invoke6(fn_cwd, (uint64_t)cwdbuf, 0, 0, 0, 0, 0);
  CHECK(r == -EINVAL || r == -ERANGE, "getcwd zero error");

  /* Setup files in work dir for getdents64 / fstat / newfstatat */
  char fa[512], fb[512], fsf[512];
  snprintf(fa, sizeof fa, "%s/alpha.txt", work);
  snprintf(fb, sizeof fb, "%s/beta.txt", work);
  snprintf(fsf, sizeof fsf, "%s/stat_target.bin", work);
  int fd = open(fa, O_CREAT | O_WRONLY | O_TRUNC, 0600); CHECK(fd >= 0, "mk alpha");
  CHECK(write(fd, "0123456789", 10) == 10, "wr alpha"); close(fd);
  fd = open(fb, O_CREAT | O_WRONLY | O_TRUNC, 0600); CHECK(fd >= 0, "mk beta"); close(fd);
  fd = open(fsf, O_CREAT | O_WRONLY | O_TRUNC, 0600); CHECK(fd >= 0, "mk stat_target");
  CHECK(write(fd, "\x01\x02\x03\x04\x05\x06\x07", 7) == 7, "wr stat_target"); close(fd);

  /* sys/getdents64: list directory + EOF */
  int dfd = open(work, O_RDONLY | O_DIRECTORY); CHECK(dfd >= 0, "open work");
  uint8_t dbuf[4096] __attribute__((aligned(8)));
  int seen_alpha = 0, seen_beta = 0;
  for (;;) {
    int64_t n = invoke6(fn_gd, (uint64_t)dfd, (uint64_t)dbuf, sizeof dbuf, 0, 0, 0);
    CHECK(n >= 0, "getdents64 read");
    if (n == 0) break;
    int64_t off = 0;
    while (off < n) {
      linux_dirent64_t *d = (linux_dirent64_t *)(dbuf + off);
      if (strcmp(d->d_name, "alpha.txt") == 0) seen_alpha = 1;
      if (strcmp(d->d_name, "beta.txt") == 0) seen_beta = 1;
      off += d->d_reclen;
    }
  }
  CHECK(seen_alpha && seen_beta, "getdents64 found entries");
  close(dfd);

  /* getdents64 errors: small buffer -EINVAL, regular file -ENOTDIR, bad fd -EBADF */
  dfd = open(work, O_RDONLY | O_DIRECTORY); CHECK(dfd >= 0, "reopen work");
  CHECK(invoke6(fn_gd, (uint64_t)dfd, (uint64_t)dbuf, 8, 0, 0, 0) == -EINVAL, "getdents64 small einval");
  close(dfd);
  int rfd = open(fa, O_RDONLY); CHECK(rfd >= 0, "open alpha");
  CHECK(invoke6(fn_gd, (uint64_t)rfd, (uint64_t)dbuf, sizeof dbuf, 0, 0, 0) == -ENOTDIR, "getdents64 enotdir");
  CHECK(invoke6(fn_gd, 9999, (uint64_t)dbuf, sizeof dbuf, 0, 0, 0) == -EBADF, "getdents64 ebadf");

  /* sys/fstat: regular file size 10 + bad fd -EBADF */
  struct stat st;
  memset(&st, 0, sizeof st);
  CHECK(sizeof(struct stat) == 144, "sizeof(struct stat) == 144");
  CHECK(invoke6(fn_fs, (uint64_t)rfd, (uint64_t)&st, 0, 0, 0, 0) == 0, "fstat ok");
  CHECK(st.st_size == 10 && S_ISREG(st.st_mode), "fstat size 10");
  close(rfd);
  CHECK(invoke6(fn_fs, 9999, (uint64_t)&st, 0, 0, 0, 0) == -EBADF, "fstat ebadf");

  /* sys/newfstatat: dirfd + missing -ENOENT + bad dirfd -EBADF */
  dfd = open(work, O_RDONLY | O_DIRECTORY); CHECK(dfd >= 0, "open work for statat");
  memset(&st, 0, sizeof st);
  CHECK(invoke6(fn_nfs, (uint64_t)dfd, (uint64_t)"stat_target.bin", (uint64_t)&st, 0, 0, 0) == 0, "newfstatat ok");
  CHECK(st.st_size == 7 && S_ISREG(st.st_mode), "newfstatat size 7");
  CHECK(invoke6(fn_nfs, (uint64_t)dfd, (uint64_t)"missing_stat.bin", (uint64_t)&st, 0, 0, 0) == -ENOENT, "newfstatat enoent");
  CHECK(invoke6(fn_nfs, 9999, (uint64_t)"rel.bin", (uint64_t)&st, 0, 0, 0) == -EBADF, "newfstatat ebadf");
  close(dfd);
}

static void test_sys_mmap_munmap_and_arena(const char *repo, const char *work) {
  (void)work;
  char p_mm[512], p_mu[512], p_ai[512], p_aa[512], p_ar[512];
  snprintf(p_mm, sizeof p_mm, "%s/catalog/sys/x86_64/mmap@0.0.0/x86_64/code.bin", repo);
  snprintf(p_mu, sizeof p_mu, "%s/catalog/sys/x86_64/munmap@0.0.0/x86_64/code.bin", repo);
  snprintf(p_ai, sizeof p_ai, "%s/catalog/arena/x86_64/init@0.0.0/x86_64/code.bin", repo);
  snprintf(p_aa, sizeof p_aa, "%s/catalog/arena/x86_64/alloc@0.0.0/x86_64/code.bin", repo);
  snprintf(p_ar, sizeof p_ar, "%s/catalog/arena/x86_64/reset@0.0.0/x86_64/code.bin", repo);
  size_t l1, l2, l3, l4, l5;
  void *fn_mmap   = map_routine(p_mm, &l1);
  void *fn_munmap = map_routine(p_mu, &l2);
  void *fn_init   = map_routine(p_ai, &l3);
  void *fn_alloc  = map_routine(p_aa, &l4);
  void *fn_reset  = map_routine(p_ar, &l5);

  /* sys/mmap: valid 4096 anon RW + errors */
  int64_t addr = invoke6(fn_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)(int64_t)-1, 0);
  CHECK(addr > 0 && ((uint64_t)addr % 4096) == 0, "mmap valid");
  ((uint8_t *)(uintptr_t)addr)[0] = 0xde;
  ((uint8_t *)(uintptr_t)addr)[4095] = 0xad;
  CHECK(((uint8_t *)(uintptr_t)addr)[0] == 0xde && ((uint8_t *)(uintptr_t)addr)[4095] == 0xad, "mmap rw");
  CHECK(invoke6(fn_munmap, (uint64_t)addr, 4096, 0, 0, 0, 0) == 0, "munmap valid 4096");

  CHECK(invoke6(fn_mmap, 0, 0, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)(int64_t)-1, 0) == -EINVAL, "mmap zero len einval");
  CHECK(invoke6(fn_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)(int64_t)-1, 13) == -EINVAL, "mmap bad offset einval");

  /* sys/munmap errors + 8192 valid */
  int64_t addr2 = invoke6(fn_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)(int64_t)-1, 0);
  CHECK(addr2 > 0, "mmap 8192");
  CHECK(invoke6(fn_munmap, (uint64_t)addr2, 0, 0, 0, 0, 0) == -EINVAL, "munmap zero len einval");
  CHECK(invoke6(fn_munmap, (uint64_t)addr2 + 13, 4096, 0, 0, 0, 0) == -EINVAL, "munmap unaligned einval");
  CHECK(invoke6(fn_munmap, (uint64_t)addr2, 8192, 0, 0, 0, 0) == 0, "munmap valid 8192");

  /* arena/init: negative cases */
  arena_v1 a = {1, 2, 3};
  CHECK(invoke6(fn_init, (uint64_t)&a, 0, 4096, 0, 0, 0) == -EINVAL, "init null base");
  CHECK(a.base == 0 && a.cursor == 0 && a.end == 0, "init null zeroed");
  CHECK(invoke6(fn_alloc, (uint64_t)&a, 16, 8, 0, 0, 0) == 0, "alloc uninitialized returns NULL");

  a.base = 1; a.cursor = 2; a.end = 3;
  CHECK(invoke6(fn_init, (uint64_t)&a, (uint64_t)(int64_t)-EINVAL, 4096, 0, 0, 0) == -EINVAL, "init mmap errno rejected");
  CHECK(a.base == 0 && a.cursor == 0 && a.end == 0, "init errno zeroed");

  CHECK(invoke6(fn_init, (uint64_t)&a, 0x10000ULL, 0xffffffffffff8000ULL, 0, 0, 0) == -EINVAL, "init overflow rejected");

  /* arena/init + arena/alloc + arena/reset backed by real sys/mmap region (16 KiB) */
  const uint64_t CAP = 16384;
  int64_t backing = invoke6(fn_mmap, 0, CAP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)(int64_t)-1, 0);
  CHECK(backing > 0, "mmap backing");

  /* zero capacity init is valid, any nonzero alloc returns NULL */
  CHECK(invoke6(fn_init, (uint64_t)&a, (uint64_t)backing, 0, 0, 0, 0) == 0, "init zero cap");
  CHECK(invoke6(fn_alloc, (uint64_t)&a, 1, 1, 0, 0, 0) == 0, "alloc on zero cap returns NULL");

  /* full capacity init */
  CHECK(invoke6(fn_init, (uint64_t)&a, (uint64_t)backing, CAP, 0, 0, 0) == 0, "init 16k");
  CHECK(a.base == (uint64_t)backing && a.cursor == (uint64_t)backing && a.end == (uint64_t)backing + CAP, "init fields");

  /* idempotent reset on fresh arena */
  CHECK(invoke6(fn_reset, (uint64_t)&a, 0, 0, 0, 0, 0) == 0 && a.cursor == a.base, "reset idempotent");

  /* alignment sequence: 1, 2, 4, 8, 16, 32, 64, 4096 */
  const uint64_t aligns[] = {1, 2, 4, 8, 16, 32, 64, 4096};
  for (size_t i = 0; i < sizeof(aligns)/sizeof(aligns[0]); i++) {
    uint64_t al = aligns[i];
    int64_t ptr = invoke6(fn_alloc, (uint64_t)&a, 3, al, 0, 0, 0);
    CHECK(ptr != 0, "alloc aligned non-null");
    CHECK(((uint64_t)ptr % al) == 0, "alloc satisfies alignment");
    CHECK((uint64_t)ptr >= a.base && (uint64_t)ptr + 3 <= a.end, "alloc in bounds");
    memset((void *)(uintptr_t)ptr, (int)(0x10 + i), 3);
  }

  /* invalid alignments must fail without moving cursor */
  uint64_t cur_before = a.cursor;
  CHECK(invoke6(fn_alloc, (uint64_t)&a, 8, 0, 0, 0, 0) == 0 && a.cursor == cur_before, "align 0 rejected");
  CHECK(invoke6(fn_alloc, (uint64_t)&a, 8, 12, 0, 0, 0) == 0 && a.cursor == cur_before, "align 12 rejected");
  CHECK(invoke6(fn_alloc, (uint64_t)&a, 8, 3, 0, 0, 0) == 0 && a.cursor == cur_before, "align 3 rejected");

  /* size overflow must fail without moving cursor */
  CHECK(invoke6(fn_alloc, (uint64_t)&a, 0xffffffffffffffffULL, 8, 0, 0, 0) == 0 && a.cursor == cur_before, "size overflow rejected");

  /* reset reclaims full capacity, exact-capacity allocation succeeds, then next byte OOMs */
  CHECK(invoke6(fn_reset, (uint64_t)&a, 0, 0, 0, 0, 0) == 0, "reset");
  CHECK(a.cursor == a.base, "reset cursor == base");
  int64_t full = invoke6(fn_alloc, (uint64_t)&a, CAP, 16, 0, 0, 0);
  CHECK((uint64_t)full == a.base && a.cursor == a.end, "exact capacity alloc");
  CHECK(invoke6(fn_alloc, (uint64_t)&a, 1, 1, 0, 0, 0) == 0 && a.cursor == a.end, "oom preserves cursor");

  CHECK(invoke6(fn_munmap, (uint64_t)backing, CAP, 0, 0, 0, 0) == 0, "munmap backing");
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: %s <repo> <workdir>\n", argv[0]);
    return 2;
  }
  const char *repo = argv[1];
  const char *work = argv[2];

  CHECK(run_in_child(test_sys_read, repo, work) == 0, "sys/read suite");
  CHECK(run_in_child(test_sys_write, repo, work) == 0, "sys/write suite");
  CHECK(run_in_child(test_sys_write_all, repo, work) == 0, "sys/write_all suite");
  CHECK(run_in_child(test_sys_open_openat_close, repo, work) == 0, "sys/open+openat+close suite");
  test_sys_exit_code(repo, 0);
  test_sys_exit_code(repo, 42);
  test_sys_exit_code(repo, 255);
  CHECK(run_in_child(test_sys_getcwd_getdents_stat, repo, work) == 0, "sys/getcwd+getdents64+fstat+newfstatat suite");
  CHECK(run_in_child(test_sys_mmap_munmap_and_arena, repo, work) == 0, "sys/mmap+munmap+arena suite");

  printf("{\"ok\":true,\"routines\":16,\"cases\":57}\n");
  return 0;
}
`;

test(
  "all 16 Group C routines execute correctly under an isolated Linux x86-64 guest sandbox",
  { skip: process.platform !== "linux" || process.arch !== "x64" },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-group-c-guest-"));
    try {
      const srcPath = join(dir, "guest-group-c.c");
      const binPath = join(dir, "guest-group-c");
      const workDir = join(dir, "work");
      writeFileSync(srcPath, GUEST_HARNESS_C, "utf8");
      mkdirSync(workDir, { recursive: true });

      const cc = spawnSync("clang", ["-O2", "-Wall", "-Wextra", "-Werror", srcPath, "-o", binPath], {
        encoding: "utf8",
        timeout: 30_000,
      });
      assert.equal(cc.status, 0, `clang failed:\n${cc.stdout}\n${cc.stderr}`);

      const run = withTempDecodedCatalog((tempRoot) =>
        spawnSync(binPath, [tempRoot, workDir], {
          encoding: "utf8",
          timeout: 30_000,
        }),
      );
      assert.equal(run.status, 0, `sandboxed guest failed (exit ${String(run.status)}):\n${run.stdout}\n${run.stderr}`);
      const summary = JSON.parse(run.stdout.trim()) as { ok: boolean; routines: number; cases: number };
      assert.equal(summary.ok, true);
      assert.equal(summary.routines, 16);
      assert.equal(summary.cases, 57);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
