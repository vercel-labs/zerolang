/**
 * Real-compiler tests for `--elf-mode dynamic-pie` across `zero run-elf`, `zero fuzz --elf`,
 * and `zero trace-elf` on dynamically linked clang PIE binaries.
 *
 * Covers:
 * 1. Clean execution + stdin/stdout round-trip via `run-elf --elf-mode dynamic-pie`, while
 *    default `--elf-mode strict` still fails closed with `elf-interpreter`.
 * 2. Security boundary: dynamically linked PIE calling `execve` or `socket` is killed fail-closed
 *    with `seccomp` (`SIGSYS`).
 * 3. `fuzz --elf --elf-mode dynamic-pie` catching & shrinking real memory-safety bugs:
 *    - heap double-free / use-after-free (`SIGABRT` caught by glibc allocator),
 *    - stack overflow via unbounded recursion (`SIGSEGV`),
 *    - out-of-bounds / null pointer dereference (`SIGSEGV`).
 * 4. `trace-elf --elf --unverified --elf-mode dynamic-pie` hitting `--break <symbol>` at the
 *    deterministic PIE load base and reporting registers + stack words.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

function compilePie(dir: string, name: string, code: string): string {
  const src = join(dir, name + ".c");
  const bin = join(dir, name);
  writeFileSync(src, code);
  const cc = spawnSync("clang", ["-O1", "-g", "-fPIE", "-pie", "-o", bin, src], { encoding: "utf8" });
  assert.equal(cc.status, 0, cc.stderr || cc.stdout);
  return bin;
}

test("foreign clang: run-elf --elf-mode dynamic-pie executes dynamically linked PIE and enforces seccomp syscall boundary", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-dyn-pie-run-"));
  try {
    const echoBin = compilePie(
      dir,
      "echo_pie",
      [
        "#include <stdio.h>",
        "#include <unistd.h>",
        "int main(void) {",
        "  char buf[64];",
        "  ssize_t n = read(0, buf, sizeof(buf) - 1);",
        "  if (n < 0) n = 0;",
        "  buf[n] = 0;",
        '  printf("ECHO:%s\\n", buf);',
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );

    // 1. Default strict mode still refuses dynamic PIE fail-closed.
    const strictRes = runCli(["run-elf", "--elf", echoBin, "--unverified", "--allow-no-namespaces"]);
    assert.notEqual(strictRes.status, 0);
    assert.ok(
      (strictRes.stdout + strictRes.stderr).includes("elf-interpreter") ||
        (strictRes.stdout + strictRes.stderr).includes("elf-relocation"),
      strictRes.stdout + strictRes.stderr,
    );

    // 2. --elf-mode dynamic-pie executes cleanly and round-trips stdin/stdout.
    const stdinFile = join(dir, "in.txt");
    writeFileSync(stdinFile, "hello-dyn");
    const okRes = runCli(["run-elf", "--elf", echoBin, "--unverified", "--elf-mode", "dynamic-pie", "--stdin", stdinFile, "--allow-no-namespaces"]);
    assert.equal(okRes.status, 0, okRes.stderr + okRes.stdout);
    const okJson = JSON.parse(okRes.stdout) as { ok: boolean; outcome: string; exit: number; stdout: string };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.outcome, "exited");
    assert.equal(okJson.exit, 0);
    assert.equal(Buffer.from(okJson.stdout, "hex").toString("utf8"), "ECHO:hello-dyn\n");

    // 3. Negative security check: execve() inside dynamic-pie is killed fail-closed with seccomp.
    const badExecBin = compilePie(
      dir,
      "bad_exec",
      [
        "#include <unistd.h>",
        "int main(void) {",
        '  char *av[] = { "/bin/true", NULL };',
        '  execve("/bin/true", av, NULL);',
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const badRes = runCli(["run-elf", "--elf", badExecBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.notEqual(badRes.status, 0);
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; outcome: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.outcome, "seccomp");

    // 4. Negative security check: reading /etc/passwd returns -EACCES without opening the file,
    //    while writing /tmp is still killed fail-closed with seccomp.
    const badReadBin = compilePie(
      dir,
      "bad_read",
      [
        "#include <errno.h>",
        "#include <fcntl.h>",
        "#include <unistd.h>",
        "int main(void) {",
        '  int fd = open("/etc/passwd", O_RDONLY);',
        "  if (fd >= 0) { close(fd); return 99; }",
        "  return errno == EACCES ? 42 : 98;",
        "}",
        "",
      ].join("\n"),
    );
    const badReadRes = runCli(["run-elf", "--elf", badReadBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.equal(badReadRes.status, 0, badReadRes.stderr + badReadRes.stdout);
    const badReadJson = JSON.parse(badReadRes.stdout) as { ok: boolean; outcome: string; exit: number };
    assert.equal(badReadJson.ok, true);
    assert.equal(badReadJson.outcome, "exited");
    assert.equal(badReadJson.exit, 42, "denied read-only openat must return -EACCES without opening host file");

    // 4b. Fuzzing a dynamic-PIE binary that probes /proc/self/maps during panic and exits 101
    //     survives the denied openat (-EACCES) and records + shrinks the panic exit as a crash.
    const panicBin = compilePie(
      dir,
      "panic_exit",
      [
        "#include <errno.h>",
        "#include <fcntl.h>",
        "#include <stdlib.h>",
        "#include <unistd.h>",
        "int main(void) {",
        "  unsigned char buf[64];",
        "  ssize_t n = read(0, buf, sizeof buf);",
        "  for (ssize_t i = 0; i < n; i++) {",
        "    if (buf[i] == 'P') {",
        '      int fd = open("/proc/self/maps", O_RDONLY);',
        "      if (fd >= 0) close(fd);",
        "      _exit(101);",
        "    }",
        "  }",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const panicSeed = join(dir, "panic_seed.bin");
    writeFileSync(panicSeed, "xxPyy");
    const panicFuzz = runCli([
      "fuzz",
      "--elf", panicBin,
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc",
      "--allow-no-namespaces",
      "--stdin-seed", panicSeed,
      "--iterations", "3",
      "--max-input", "8",
    ]);
    assert.equal(panicFuzz.status, 1, panicFuzz.stderr + panicFuzz.stdout);
    const panicJson = JSON.parse(panicFuzz.stdout) as {
      ok: boolean;
      crashes: number;
      faults: { faultClass: string; input: string }[];
    };
    assert.equal(panicJson.ok, false);
    assert.equal(panicJson.crashes, 1);
    assert.equal(panicJson.faults[0]!.faultClass, "panic-exit-101");
    assert.equal(panicJson.faults[0]!.input, "50");

    const badWriteBin = compilePie(
      dir,
      "bad_write",
      [
        "#include <fcntl.h>",
        "#include <unistd.h>",
        "int main(void) {",
        '  int fd = open("/tmp/zerolang-should-never-exist", O_WRONLY | O_CREAT | O_TRUNC, 0600);',
        "  if (fd >= 0) close(fd);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const badWriteRes = runCli(["run-elf", "--elf", badWriteBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.notEqual(badWriteRes.status, 0);
    assert.equal((JSON.parse(badWriteRes.stdout) as { outcome: string }).outcome, "seccomp");

    // 5. Negative security check: 32-bit int 0x80 compat syscall is killed by seccomp arch lock.
    const badInt80Bin = compilePie(
      dir,
      "bad_int80",
      [
        "int main(void) {",
        '  __asm__ volatile("mov $1, %%eax; xor %%ebx, %%ebx; int $0x80" ::: "eax", "ebx");',
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const badInt80Res = runCli(["run-elf", "--elf", badInt80Bin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.notEqual(badInt80Res.status, 0);
    assert.equal((JSON.parse(badInt80Res.stdout) as { ok: boolean }).ok, false);

    // 6. Finding 3 regression: tgkill(1, 1, SIGABRT) and prlimit64(1, ...) / prlimit64(0, ..., &new) are killed fail-closed.
    const badTgkillBin = compilePie(
      dir,
      "bad_tgkill",
      [
        "#define _GNU_SOURCE",
        "#include <signal.h>",
        "#include <sys/syscall.h>",
        "#include <unistd.h>",
        "int main(void) {",
        "  pid_t other = getpid() + 1;",
        "  syscall(SYS_tgkill, other, other, SIGABRT);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const badTgkillRes = runCli(["run-elf", "--elf", badTgkillBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.notEqual(badTgkillRes.status, 0);
    assert.equal((JSON.parse(badTgkillRes.stdout) as { outcome: string }).outcome, "seccomp");

    const badPrlimitBin = compilePie(
      dir,
      "bad_prlimit",
      [
        "#define _GNU_SOURCE",
        "#include <sys/resource.h>",
        "#include <sys/syscall.h>",
        "#include <unistd.h>",
        "int main(void) {",
        "  struct rlimit old_rl;",
        "  pid_t other = getpid() + 1;",
        "  syscall(SYS_prlimit64, other, RLIMIT_NOFILE, (void *)0, &old_rl);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const badPrlimitRes = runCli(["run-elf", "--elf", badPrlimitBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.notEqual(badPrlimitRes.status, 0);
    assert.equal((JSON.parse(badPrlimitRes.stdout) as { outcome: string }).outcome, "seccomp");

    // 7. Finding 4 regression: requested --rss-bytes (16 MiB) is enforced strictly (32 MiB mmap fails instead of inflating to 512 MiB).
    const bigMmapBin = compilePie(
      dir,
      "big_mmap",
      [
        "#include <stdio.h>",
        "#include <sys/mman.h>",
        "int main(void) {",
        "  void *p = mmap(0, 32 * 1024 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
        '  puts(p == MAP_FAILED ? "DENIED" : "ALLOWED");',
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const bigMmapRes = runCli([
      "run-elf",
      "--elf", bigMmapBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--rss-bytes", "16777216",
      "--allow-no-namespaces",
    ]);
    assert.equal(bigMmapRes.status, 0, bigMmapRes.stderr + bigMmapRes.stdout);
    const bigMmapJson = JSON.parse(bigMmapRes.stdout) as { ok: boolean; stdout: string };
    assert.equal(bigMmapJson.ok, true);
    assert.equal(Buffer.from(bigMmapJson.stdout, "hex").toString("utf8").trim(), "DENIED");

    // 8. Finding 1 regression: trace-elf --max-steps (PTRACE_SINGLESTEP) STILL enforces seccomp policy on disallowed syscalls.
    const stepBadBin = compilePie(
      dir,
      "step_bad_exec",
      [
        "#include <unistd.h>",
        "__attribute__((noinline)) void do_bad(void) {",
        '  char *av[] = { "/bin/true", NULL };',
        '  execve("/bin/true", av, NULL);',
        "}",
        "int main(void) { do_bad(); return 0; }",
        "",
      ].join("\n"),
    );
    const stepBadRes = runCli([
      "trace-elf",
      "--elf", stepBadBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--step-from", "sym:do_bad",
      "--max-steps", "500",
    ]);
    assert.equal(stepBadRes.status, 1, stepBadRes.stderr + stepBadRes.stdout);
    const stepBadJson = JSON.parse(stepBadRes.stdout) as { ok: boolean; code: string; outcome: string; seccompSyscall: number };
    assert.equal(stepBadJson.ok, false);
    assert.equal(stepBadJson.outcome, "seccomp");
    assert.equal(stepBadJson.seccompSyscall, 59);

    // 9. Security Review (HIGH): fcntl(F_SETOWN) and fcntl(F_SETFL, O_ASYNC) are blocked in both run-elf and trace-elf.
    const fcntlSetownBin = compilePie(
      dir,
      "bad_fcntl_setown",
      [
        "#define _GNU_SOURCE",
        "#include <fcntl.h>",
        "#include <unistd.h>",
        "int main(void) { fcntl(1, F_SETOWN, getppid()); return 0; }",
        "",
      ].join("\n"),
    );
    const fcntlSetownRes = runCli(["run-elf", "--elf", fcntlSetownBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.equal((JSON.parse(fcntlSetownRes.stdout) as { outcome: string }).outcome, "seccomp");

    const fcntlAsyncBin = compilePie(
      dir,
      "bad_fcntl_async",
      [
        "#define _GNU_SOURCE",
        "#include <fcntl.h>",
        "int main(void) { fcntl(1, F_SETFL, O_ASYNC); return 0; }",
        "",
      ].join("\n"),
    );
    const fcntlAsyncRes = runCli(["run-elf", "--elf", fcntlAsyncBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.equal((JSON.parse(fcntlAsyncRes.stdout) as { outcome: string }).outcome, "seccomp");

    // 10. Security Review (a): utimensat timestamp syscall is blocked in dynamic-PIE mode.
    const utimensBin = compilePie(
      dir,
      "bad_utimensat",
      [
        "#define _GNU_SOURCE",
        "#include <fcntl.h>",
        "#include <stddef.h>",
        "#include <sys/stat.h>",
        "int main(void) { utimensat(AT_FDCWD, \"/tmp\", NULL, 0); return 0; }",
        "",
      ].join("\n"),
    );
    const utimensRes = runCli(["run-elf", "--elf", utimensBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces"]);
    assert.equal((JSON.parse(utimensRes.stdout) as { outcome: string }).outcome, "seccomp");

    // 11. Security Review (b): stdin fd 0 is sealed read-only (write and PROT_WRITE MAP_SHARED mmap both fail).
    const roStdinBin = compilePie(
      dir,
      "check_ro_stdin",
      [
        "#include <stdio.h>",
        "#include <sys/mman.h>",
        "#include <unistd.h>",
        "int main(void) {",
        "  char b[64] = {0};",
        "  ssize_t w = write(0, b, sizeof b);",
        "  void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, 0, 0);",
        "  puts((w < 0 && p == MAP_FAILED) ? \"RO_OK\" : \"WRITABLE\");",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const roStdinRes = runCli(["run-elf", "--elf", roStdinBin, "--unverified", "--elf-mode", "dynamic-pie", "--stdin-hex", "616263", "--allow-no-namespaces"]);
    assert.equal(roStdinRes.status, 0, roStdinRes.stderr + roStdinRes.stdout);
    const roStdinJson = JSON.parse(roStdinRes.stdout) as { ok: boolean; stdout: string };
    assert.equal(roStdinJson.ok, true);
    assert.equal(Buffer.from(roStdinJson.stdout, "hex").toString("utf8").trim(), "RO_OK");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign clang: fuzz --elf --elf-mode dynamic-pie catches double-free UAF and stack overflow in dynamically linked PIE", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-dyn-pie-fuzz-"));
  try {
    // 1. Heap double-free / UAF triggered when stdin starts with 'U' -> glibc SIGABRT.
    const uafBin = compilePie(
      dir,
      "uaf_bug",
      [
        "#include <stdlib.h>",
        "#include <unistd.h>",
        "__attribute__((noinline)) void do_free(void *p) { free(p); }",
        "int main(void) {",
        "  unsigned char b[8] = {0};",
        "  ssize_t n = read(0, b, sizeof(b));",
        "  if (n > 0 && b[0] == 'U') {",
        "    volatile char *p = (char *)malloc(64);",
        "    p[0] = (char)b[0];",
        "    do_free((void *)p);",
        "    do_free((void *)p);",
        "  }",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const uafSeed = join(dir, "uaf.seed");
    writeFileSync(uafSeed, "U12345");
    const uafRes = runCli([
      "fuzz",
      "--elf", uafBin,
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc",
      "--allow-no-namespaces",
      "--stdin-seed", uafSeed,
      "--iterations", "20",
      "--seed", "1",
    ]);
    assert.equal(uafRes.status, 1, uafRes.stderr + uafRes.stdout);
    const uafJson = JSON.parse(uafRes.stdout) as { ok: boolean; crashes: number; faults: { signalName?: string; input: string }[] };
    assert.equal(uafJson.ok, false);
    assert.ok(uafJson.crashes >= 1);
    assert.equal(uafJson.faults[0]!.input, "55");

    // 2. Stack overflow via unbounded recursion triggered when stdin starts with 'S' -> SIGSEGV.
    const soBin = compilePie(
      dir,
      "stack_overflow_bug",
      [
        "#include <unistd.h>",
        "__attribute__((noinline)) int blow_stack(volatile int n) {",
        "  volatile char frame[4096];",
        "  frame[0] = (char)n;",
        "  int r = blow_stack(n + 1);",
        "  return frame[0] + r;",
        "}",
        "int main(void) {",
        "  unsigned char b[8] = {0};",
        "  ssize_t n = read(0, b, sizeof(b));",
        "  if (n > 0 && b[0] == 'S') return blow_stack(1);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const soSeed = join(dir, "so.seed");
    writeFileSync(soSeed, "Sabcdef");
    const soRes = runCli([
      "fuzz",
      "--elf", soBin,
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc",
      "--allow-no-namespaces",
      "--stdin-seed", soSeed,
      "--iterations", "20",
      "--seed", "1",
    ]);
    assert.equal(soRes.status, 1, soRes.stderr + soRes.stdout);
    const soJson = JSON.parse(soRes.stdout) as { ok: boolean; crashes: number; faults: { input: string }[] };
    assert.equal(soJson.ok, false);
    assert.ok(soJson.crashes >= 1);
    assert.equal(soJson.faults[0]!.input, "53");

    // 3. Positive: --elf-mode dynamic-pie defaults --allow-syscalls to runtime-libc (matching run-elf),
    // catching crashes without requiring an explicit --allow-syscalls flag.
    const defRes = runCli([
      "fuzz",
      "--elf", soBin,
      "--elf-mode", "dynamic-pie",
      "--allow-no-namespaces",
      "--stdin-seed", soSeed,
      "--iterations", "20",
      "--seed", "1",
    ]);
    assert.equal(defRes.status, 1, defRes.stderr + defRes.stdout);
    const defJson = JSON.parse(defRes.stdout) as { ok: boolean; crashes: number; outcomes: { outcome: string; cases: number }[] };
    assert.equal(defJson.ok, false);
    assert.ok(defJson.crashes >= 1);
    assert.equal(defJson.outcomes.some((o) => o.outcome === "seccomp"), false);

    // 4. Negative: an explicit --allow-syscalls leaf still overrides the dynamic-pie default and triggers seccomp.
    const narrowRes = runCli([
      "fuzz",
      "--elf", soBin,
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "leaf",
      "--allow-no-namespaces",
      "--stdin-seed", soSeed,
      "--iterations", "5",
      "--seed", "1",
    ]);
    const narrowJson = JSON.parse(narrowRes.stdout) as { code: string; outcomes: { outcome: string; cases: number }[] };
    assert.equal(narrowJson.code, "fuzz-no-execution");
    assert.equal(narrowJson.outcomes.some((o) => o.outcome === "seccomp"), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign clang: trace-elf --unverified --elf-mode dynamic-pie hits symbol breakpoint on dynamically linked PIE", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-dyn-pie-trace-"));
  try {
    const bin = compilePie(
      dir,
      "trace_pie",
      [
        "#include <stdio.h>",
        "__attribute__((noinline)) int target_fn(int x) { return x * 3 + 1; }",
        "int main(void) { printf(\"%d\\n\", target_fn(13)); return 0; }",
        "",
      ].join("\n"),
    );
    const traceRes = runCli([
      "trace-elf",
      "--elf", bin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--break", "sym:target_fn",
      "--stack-words", "4",
    ]);
    assert.equal(traceRes.status, 0, traceRes.stderr + traceRes.stdout);
    const rep = JSON.parse(traceRes.stdout) as {
      ok: boolean;
      code: string;
      events: { kind: string }[];
      stdoutHex: string;
    };
    assert.equal(rep.ok, true);
    assert.equal(rep.code, "traced");
    assert.ok(rep.events.some((e) => e.kind === "breakpoint"), `expected breakpoint event in ${JSON.stringify(rep.events)}`);
    assert.equal(Buffer.from(rep.stdoutHex, "hex").toString("utf8"), "40\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign clang: fuzz --elf --assert-stdout-not-contains / --assert-stdout-contains / --assert-exit catches silent corruption and shrinks input", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-oracle-"));
  try {
    const bin = compilePie(
      dir,
      "silent_corrupt",
      [
        "#include <stdio.h>",
        "#include <unistd.h>",
        "int main(void) {",
        "  unsigned char buf[64];",
        "  ssize_t n = read(0, buf, sizeof buf);",
        "  for (ssize_t i = 0; i < n; i++) {",
        '    if (buf[i] == \'X\') { puts("CORRUPTED"); return 0; }',
        "  }",
        '  puts("INTACT");',
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const seedPath = join(dir, "seed.bin");
    writeFileSync(seedPath, "abXcd");

    // 1. Without oracle, exit 0 is not a crash.
    const noOracle = runCli([
      "fuzz", "--elf", bin, "--elf-mode", "dynamic-pie", "--allow-no-namespaces",
      "--stdin-seed", seedPath, "--iterations", "3", "--max-input", "8",
    ]);
    assert.equal(noOracle.status, 0, noOracle.stderr + noOracle.stdout);
    assert.equal((JSON.parse(noOracle.stdout) as { crashes: number }).crashes, 0);

    // 2. With --assert-stdout-not-contains CORRUPTED, silent corruption is flagged & shrunk to "58" ('X').
    const forbidden = runCli([
      "fuzz", "--elf", bin, "--elf-mode", "dynamic-pie", "--allow-no-namespaces",
      "--stdin-seed", seedPath, "--iterations", "3", "--max-input", "8",
      "--assert-stdout-not-contains", "CORRUPTED",
    ]);
    assert.equal(forbidden.status, 1, forbidden.stderr + forbidden.stdout);
    const fJson = JSON.parse(forbidden.stdout) as { ok: boolean; crashes: number; faults: { faultClass: string; input: string }[] };
    assert.equal(fJson.ok, false);
    assert.equal(fJson.crashes, 1);
    assert.equal(fJson.faults[0]!.faultClass, "oracle-stdout-forbidden:0");
    assert.equal(fJson.faults[0]!.input, "58");

    // 3. With --assert-stdout-contains INTACT, missing expected output is also flagged & shrunk to "58".
    const required = runCli([
      "fuzz", "--elf", bin, "--elf-mode", "dynamic-pie", "--allow-no-namespaces",
      "--stdin-seed", seedPath, "--iterations", "3", "--max-input", "8",
      "--assert-stdout-contains", "INTACT",
    ]);
    assert.equal(required.status, 1, required.stderr + required.stdout);
    assert.equal((JSON.parse(required.stdout) as { faults: { input: string }[] }).faults[0]!.input, "58");

    // 4. Truncated stdout under --assert-stdout-not-contains fails closed (oracle-stdout-truncated).
    const truncRes = runCli([
      "fuzz", "--elf", bin, "--elf-mode", "dynamic-pie", "--allow-no-namespaces",
      "--stdin-seed", seedPath, "--iterations", "2", "--max-input", "8",
      "--stdout-cap", "4",
      "--assert-stdout-not-contains", "NEVER_PRINTED",
    ]);
    assert.equal(truncRes.status, 1, truncRes.stderr + truncRes.stdout);
    const truncJson = JSON.parse(truncRes.stdout) as { ok: boolean; crashes: number; faults: { faultClass: string }[] };
    assert.equal(truncJson.ok, false);
    assert.equal(truncJson.crashes, 1);
    assert.equal(truncJson.faults[0]!.faultClass, "oracle-stdout-truncated");

    // 5. Negative bounds fail closed with exit 2.
    assert.equal(runCli(["fuzz", "--elf", bin, "--assert-exit", "999"]).status, 2);
    assert.equal(runCli(["fuzz", "--elf", bin, "--assert-stdout-contains", ""]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign clang: opt-in --guard-heap catches silent 512 B UAF and 1-byte heap overread across run-elf, fuzz, and trace-elf", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-guard-heap-"));
  try {
    // 1. Silent 512 B UAF: without --guard-heap, reads reclaimed/freed heap memory and exits 0;
    //    with --guard-heap (PROT_NONE quarantine on free), triggers deterministic SIGSEGV (signal 11).
    const uafBin = compilePie(
      dir,
      "uaf_512",
      [
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <unistd.h>",
        "static volatile uint8_t * volatile g_ptr = NULL;",
        "__attribute__((noinline)) static void save_and_free(void) {",
        "  uint8_t *p = (uint8_t *)malloc(512);",
        "  if (!p) _exit(2);",
        "  memset(p, 0x41, 512);",
        "  g_ptr = p;",
        "  free(p);",
        "}",
        "__attribute__((noinline)) static uint8_t read_dangling(void) {",
        "  return g_ptr[0] + g_ptr[511];",
        "}",
        "int main(void) {",
        "  unsigned char buf[32];",
        "  ssize_t n = read(0, buf, sizeof buf);",
        "  if (n > 0 && buf[0] == 'X') {",
        "    save_and_free();",
        "    uint8_t v = read_dangling();",
        '    printf("%u\\n", (unsigned)v);',
        "  }",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );

    // Without --guard-heap: silent UAF exits 0.
    const noGuard = runCli([
      "run-elf", "--elf", uafBin, "--unverified", "--elf-mode", "dynamic-pie", "--allow-no-namespaces",
      "--stdin-hex", "58",
    ]);
    assert.equal(noGuard.status, 0, noGuard.stderr + noGuard.stdout);
    assert.equal((JSON.parse(noGuard.stdout) as { outcome: string }).outcome, "exited");

    // With --guard-heap: run-elf catches deterministic SIGSEGV (signal 11)!
    const withGuard = runCli([
      "run-elf", "--elf", uafBin, "--unverified", "--elf-mode", "dynamic-pie", "--guard-heap", "--allow-no-namespaces",
      "--stdin-hex", "58",
    ]);
    assert.equal(withGuard.status, 1, withGuard.stderr + withGuard.stdout);
    const guardJson = JSON.parse(withGuard.stdout) as { ok: boolean; outcome: string; signal: number };
    assert.equal(guardJson.ok, false);
    assert.equal(guardJson.outcome, "fault");
    assert.equal(guardJson.signal, 11);

    // With --guard-heap: fuzz --elf catches & shrinks the 512 B UAF reproducer to "58" ('X')!
    const seedPath = join(dir, "uaf.seed");
    writeFileSync(seedPath, "Xabc");
    const fuzzGuard = runCli([
      "fuzz", "--elf", uafBin, "--elf-mode", "dynamic-pie", "--guard-heap", "--allow-no-namespaces",
      "--stdin-seed", seedPath, "--iterations", "3", "--max-input", "8",
    ]);
    assert.equal(fuzzGuard.status, 1, fuzzGuard.stderr + fuzzGuard.stdout);
    const fzJson = JSON.parse(fuzzGuard.stdout) as { ok: boolean; crashes: number; faults: { signal: number; input: string }[] };
    assert.equal(fzJson.ok, false);
    assert.equal(fzJson.crashes, 1);
    assert.equal(fzJson.faults[0]!.signal, 11);
    assert.equal(fzJson.faults[0]!.input, "58");

    // With --guard-heap: trace-elf also catches SIGSEGV (signal 11)!
    const traceGuard = runCli([
      "trace-elf", "--elf", uafBin, "--unverified", "--elf-mode", "dynamic-pie", "--guard-heap", "--allow-no-namespaces",
      "--stdin-hex", "58",
    ]);
    assert.equal(traceGuard.status, 1, traceGuard.stderr + traceGuard.stdout);
    const trJson = JSON.parse(traceGuard.stdout) as { ok: boolean; outcome: string; signal: number };
    assert.equal(trJson.ok, false);
    assert.equal(trJson.outcome, "fault");
    assert.equal(trJson.signal, 11);

    // 2. 1-byte heap overread past right-aligned allocation hits trailing PROT_NONE guard page immediately.
    const oobBin = compilePie(
      dir,
      "oob_read",
      [
        "#include <stdint.h>",
        "#include <stdlib.h>",
        "int main(void) {",
        "  volatile uint8_t *p = (volatile uint8_t *)malloc(32);",
        "  if (!p) return 2;",
        "  uint8_t bad = p[32];",
        "  return bad == 99 ? 1 : 0;",
        "}",
        "",
      ].join("\n"),
    );
    const oobRes = runCli([
      "run-elf", "--elf", oobBin, "--unverified", "--elf-mode", "dynamic-pie", "--guard-heap", "--allow-no-namespaces",
    ]);
    assert.equal(oobRes.status, 1, oobRes.stderr + oobRes.stdout);
    assert.equal((JSON.parse(oobRes.stdout) as { signal: number }).signal, 11);

    // 3. Negative: --guard-heap without --elf-mode dynamic-pie fails closed with exit 2 across all 3 commands.
    assert.equal(runCli(["run-elf", "--elf", uafBin, "--unverified", "--guard-heap"]).status, 2);
    assert.equal(runCli(["fuzz", "--elf", uafBin, "--guard-heap"]).status, 2);
    assert.equal(runCli(["trace-elf", "--elf", uafBin, "--unverified", "--guard-heap"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign clang: opt-in runtime-libc-threads enables pthread workers across run-elf, fuzz, and trace-elf while blocking default clone, fork, and namespaces", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-dyn-threads-"));
  try {
    const compileThreadedPie = (name: string, src: string): string => {
      const cPath = join(dir, `${name}.c`);
      const outPath = join(dir, name);
      writeFileSync(cPath, src);
      const cc = spawnSync("clang", ["-O1", "-fPIE", "-pie", "-pthread", "-o", outPath, cPath], { encoding: "utf8" });
      assert.equal(cc.status, 0, cc.stderr);
      return outPath;
    };

    // 1. Positive: pthread worker program succeeds under --allow-syscalls runtime-libc-threads.
    const mtBin = compileThreadedPie(
      "mt_sum",
      [
        "#include <pthread.h>",
        "#include <stdio.h>",
        "#include <stdint.h>",
        "__attribute__((noinline)) static void *worker_fn(void *arg) {",
        "  intptr_t v = (intptr_t)arg;",
        "  return (void *)(v * 3);",
        "}",
        "int main(void) {",
        "  pthread_t t1, t2;",
        "  void *r1 = NULL, *r2 = NULL;",
        "  if (pthread_create(&t1, NULL, worker_fn, (void *)10) != 0) return 2;",
        "  if (pthread_create(&t2, NULL, worker_fn, (void *)11) != 0) return 3;",
        "  pthread_join(t1, &r1);",
        "  pthread_join(t2, &r2);",
        '  printf("%ld\\n", (long)((intptr_t)r1 + (intptr_t)r2));',
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );

    const runOk = runCli([
      "run-elf",
      "--elf", mtBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc-threads",
      "--allow-no-namespaces",
    ]);
    assert.equal(runOk.status, 0, runOk.stderr + runOk.stdout);
    const runOkJson = JSON.parse(runOk.stdout) as { ok: boolean; outcome: string; stdout: string };
    assert.equal(runOkJson.ok, true);
    assert.equal(runOkJson.outcome, "exited");
    assert.equal(Buffer.from(runOkJson.stdout, "hex").toString("utf8"), "63\n");

    // 2. Negative: same pthread binary fails closed with seccomp under default runtime-libc (opt-in required).
    const runDef = runCli([
      "run-elf",
      "--elf", mtBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--allow-no-namespaces",
    ]);
    assert.notEqual(runDef.status, 0);
    assert.equal((JSON.parse(runDef.stdout) as { outcome: string }).outcome, "seccomp");

    // 3. Positive: trace-elf --allow-syscalls runtime-libc-threads hits hardware breakpoint inside worker thread!
    const traceOk = runCli([
      "trace-elf",
      "--elf", mtBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc-threads",
      "--rss-bytes", "268435456",
      "--break", "sym:worker_fn",
      "--step-from", "sym:worker_fn",
      "--max-steps", "4",
    ]);
    assert.equal(traceOk.status, 0, traceOk.stderr + traceOk.stdout);
    const traceJson = JSON.parse(traceOk.stdout) as {
      ok: boolean;
      code: string;
      events: { kind: string }[];
      stepCount: number;
      stdoutHex: string;
    };
    assert.equal(traceJson.ok, true);
    assert.equal(traceJson.code, "traced");
    assert.ok(traceJson.events.some((e) => e.kind === "breakpoint"), "expected breakpoint hit inside worker_fn");
    assert.ok(traceJson.stepCount > 0 && traceJson.stepCount <= 4, `expected --step-from steps inside worker_fn, got ${String(traceJson.stepCount)}`);
    assert.equal(Buffer.from(traceJson.stdoutHex, "hex").toString("utf8"), "63\n");

    // 4. Positive: fuzz --elf catches & shrinks a worker-thread crash under runtime-libc-threads.
    const mtCrashBin = compileThreadedPie(
      "mt_crash",
      [
        "#include <pthread.h>",
        "#include <unistd.h>",
        "static unsigned char g_byte = 0;",
        "static void *crash_worker(void *arg) {",
        "  (void)arg;",
        "  if (g_byte == 'Z') { volatile int *p = (volatile int *)0; *p = 1; }",
        "  return NULL;",
        "}",
        "int main(void) {",
        "  unsigned char buf[16];",
        "  ssize_t n = read(0, buf, sizeof buf);",
        "  if (n > 0) g_byte = buf[0];",
        "  pthread_t t;",
        "  if (pthread_create(&t, NULL, crash_worker, NULL) != 0) return 2;",
        "  pthread_join(t, NULL);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const seedPath = join(dir, "z.seed");
    writeFileSync(seedPath, "Zabc");
    const fuzzRes = runCli([
      "fuzz",
      "--elf", mtCrashBin,
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc-threads",
      "--allow-no-namespaces",
      "--stdin-seed", seedPath,
      "--iterations", "3",
      "--max-input", "8",
    ]);
    assert.equal(fuzzRes.status, 1, fuzzRes.stderr + fuzzRes.stdout);
    const fuzzJson = JSON.parse(fuzzRes.stdout) as { ok: boolean; crashes: number; faults: { input: string }[] };
    assert.equal(fuzzJson.ok, false);
    assert.ok(fuzzJson.crashes >= 1);
    assert.equal(fuzzJson.faults[0]!.input, "5a");

    // 5. Negative: fork() is STILL refused with seccomp even under runtime-libc-threads.
    const forkBin = compileThreadedPie(
      "bad_fork",
      [
        "#include <unistd.h>",
        "int main(void) {",
        "  pid_t p = fork();",
        "  if (p == 0) _exit(0);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const forkRes = runCli([
      "run-elf",
      "--elf", forkBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc-threads",
      "--allow-no-namespaces",
    ]);
    assert.notEqual(forkRes.status, 0);
    assert.equal((JSON.parse(forkRes.stdout) as { outcome: string }).outcome, "seccomp");

    // 6. Negative: clone with CLONE_NEWUSER is STILL refused with seccomp even under runtime-libc-threads.
    const nsCloneBin = compileThreadedPie(
      "bad_ns_clone",
      [
        "#define _GNU_SOURCE",
        "#include <sched.h>",
        "#include <sys/syscall.h>",
        "#include <unistd.h>",
        "int main(void) {",
        "  syscall(SYS_clone, CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_NEWUSER, 0, 0, 0, 0);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const nsCloneRes = runCli([
      "run-elf",
      "--elf", nsCloneBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc-threads",
      "--allow-no-namespaces",
    ]);
    assert.notEqual(nsCloneRes.status, 0);
    assert.equal((JSON.parse(nsCloneRes.stdout) as { outcome: string }).outcome, "seccomp");

    // 7. Negative: disallowed madvise advice (MADV_DONTFORK) is refused with seccomp.
    const badMadvBin = compileThreadedPie(
      "bad_madvise",
      [
        "#include <stddef.h>",
        "#include <sys/mman.h>",
        "int main(void) {",
        "  void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
        "  if (p == MAP_FAILED) return 2;",
        "  madvise(p, 4096, MADV_DONTFORK);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const badMadvRes = runCli([
      "run-elf",
      "--elf", badMadvBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc-threads",
      "--allow-no-namespaces",
    ]);
    assert.notEqual(badMadvRes.status, 0);
    assert.equal((JSON.parse(badMadvRes.stdout) as { outcome: string }).outcome, "seccomp");

    // 8. Negative: openat while >1 thread is live is refused fail-closed (closes path-pointer TOCTOU).
    const mtOpenBin = compileThreadedPie(
      "mt_openat_toctou",
      [
        "#include <fcntl.h>",
        "#include <pthread.h>",
        "#include <sched.h>",
        "#include <stdatomic.h>",
        "#include <unistd.h>",
        "static atomic_int g_ready = 0;",
        "static void *sleeper(void *arg) {",
        "  (void)arg;",
        "  atomic_store(&g_ready, 1);",
        "  usleep(200000);",
        "  return NULL;",
        "}",
        "int main(void) {",
        "  pthread_t t;",
        "  if (pthread_create(&t, NULL, sleeper, NULL) != 0) return 2;",
        "  while (!atomic_load(&g_ready)) sched_yield();",
        "  int fd = openat(AT_FDCWD, \"/lib/x86_64-linux-gnu/libc.so.6\", O_RDONLY);",
        "  if (fd >= 0) close(fd);",
        "  pthread_join(t, NULL);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const mtOpenRes = runCli([
      "run-elf",
      "--elf", mtOpenBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--allow-syscalls", "runtime-libc-threads",
      "--allow-no-namespaces",
    ]);
    assert.notEqual(mtOpenRes.status, 0);
    assert.equal((JSON.parse(mtOpenRes.stdout) as { outcome: string }).outcome, "seccomp");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign clang: dynamic-pie enforces stream-only socketpair, blocks sendmsg pathname targeting, and isolates host filesystem via chroot/Landlock", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-dyn-pie-ipc-"));
  try {
    const customAllow =
      "read,write,openat,close,lseek,fstat,newfstatat,statx,statfs,access,faccessat,readlink,readlinkat,mmap,munmap,mprotect,brk,arch_prctl,set_tid_address,set_robust_list,rseq,prlimit64,getrandom,pread64,futex,sched_getaffinity,socketpair,sendmsg,exit,exit_group";
    const hostSecretPath = join(dir, "host_secret.txt");
    const hostSockPath = join(dir, "host.sock");
    writeFileSync(hostSecretPath, "HOST_SECRET_DO_NOT_READ\n", "utf8");

    // 1. Negative: socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) + sendmsg to host Unix socket path MUST trap with seccomp!
    const dgramBin = compilePie(
      dir,
      "dyn_dgram_escape",
      [
        "#include <string.h>",
        "#include <sys/socket.h>",
        "#include <sys/un.h>",
        "#include <unistd.h>",
        "int main(int argc, char **argv) {",
        "  (void)argc;",
        "  int sv[2] = {-1, -1};",
        "  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) return 10;",
        "  struct sockaddr_un sa;",
        "  memset(&sa, 0, sizeof(sa));",
        "  sa.sun_family = AF_UNIX;",
        "  strncpy(sa.sun_path, argv[1], sizeof(sa.sun_path) - 1);",
        "  char payload[4] = {'P','W','N','!'};",
        "  struct iovec iov = { payload, sizeof(payload) };",
        "  struct msghdr mh;",
        "  memset(&mh, 0, sizeof(mh));",
        "  mh.msg_name = &sa;",
        "  mh.msg_namelen = sizeof(sa);",
        "  mh.msg_iov = &iov;",
        "  mh.msg_iovlen = 1;",
        "  (void)sendmsg(sv[0], &mh, 0);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const dgramRes = runCli([
      "run-elf",
      "--elf", dgramBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--grant", "ipc",
      "--grant", "net",
      "--allow-syscalls", customAllow,
      "--net", "loopback",
      "--argv", hostSockPath,
    ]);
    assert.notEqual(dgramRes.status, 0, dgramRes.stdout + dgramRes.stderr);
    const dgramJson = JSON.parse(dgramRes.stdout || dgramRes.stderr) as { outcome: string; signal?: number };
    assert.equal(dgramJson.outcome, "seccomp", `SOCK_DGRAM socketpair must trap with seccomp: ${dgramRes.stdout}${dgramRes.stderr}`);

    // 2. Negative: even with a valid SOCK_STREAM socketpair, sendmsg with non-null msg_name MUST trap with seccomp!
    const sendmsgNamedBin = compilePie(
      dir,
      "dyn_sendmsg_named",
      [
        "#include <string.h>",
        "#include <sys/socket.h>",
        "#include <sys/un.h>",
        "#include <unistd.h>",
        "int main(int argc, char **argv) {",
        "  (void)argc;",
        "  int sv[2] = {-1, -1};",
        "  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 10;",
        "  struct sockaddr_un sa;",
        "  memset(&sa, 0, sizeof(sa));",
        "  sa.sun_family = AF_UNIX;",
        "  strncpy(sa.sun_path, argv[1], sizeof(sa.sun_path) - 1);",
        "  char payload[4] = {'H','I','!','!'};",
        "  struct iovec iov = { payload, sizeof(payload) };",
        "  struct msghdr mh;",
        "  memset(&mh, 0, sizeof(mh));",
        "  mh.msg_name = &sa;",
        "  mh.msg_namelen = sizeof(sa);",
        "  mh.msg_iov = &iov;",
        "  mh.msg_iovlen = 1;",
        "  (void)sendmsg(sv[0], &mh, 0);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const namedRes = runCli([
      "run-elf",
      "--elf", sendmsgNamedBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--grant", "ipc",
      "--grant", "net",
      "--allow-syscalls", customAllow,
      "--net", "loopback",
      "--argv", hostSockPath,
    ]);
    assert.notEqual(namedRes.status, 0, namedRes.stdout + namedRes.stderr);
    assert.equal((JSON.parse(namedRes.stdout || namedRes.stderr) as { outcome: string }).outcome, "seccomp");

    // 3. Positive control + host-FS isolation check: SOCK_STREAM socketpair + connected sendmsg (msg_name=NULL),
    //    /dev/null, /dev/urandom, and /proc/self/maps (pthread_getattr_np) succeed inside the chroot,
    //    while opening the host /tmp file and /proc/self/environ return errors.
    const streamOkSrc = join(dir, "dyn_stream_ok.c");
    const streamOkBin = join(dir, "dyn_stream_ok");
    writeFileSync(
      streamOkSrc,
      [
        "#define _GNU_SOURCE",
        "#include <errno.h>",
        "#include <fcntl.h>",
        "#include <pthread.h>",
        "#include <stdio.h>",
        "#include <string.h>",
        "#include <sys/socket.h>",
        "#include <sys/vfs.h>",
        "#include <unistd.h>",
        "int main(int argc, char **argv) {",
        "  (void)argc;",
        "  int fd = open(argv[1], O_RDONLY);",
        "  if (fd >= 0) { close(fd); return 99; }",
        "  struct statfs sfs;",
        "  errno = 0;",
        "  if (statfs(argv[1], &sfs) == 0 || errno != EACCES) return 97;",
        "  errno = 0;",
        "  if (statfs(\"/tmp\", &sfs) == 0 || errno != EACCES) return 96;",
        "  int envfd = open(\"/proc/self/environ\", O_RDONLY);",
        "  if (envfd >= 0) { close(envfd); return 98; }",
        "  int ufd = open(\"/dev/urandom\", O_RDONLY);",
        "  if (ufd < 0) return 91;",
        "  unsigned char rbuf[8];",
        "  if (read(ufd, rbuf, sizeof(rbuf)) != sizeof(rbuf)) return 92;",
        "  close(ufd);",
        "  int nfd = open(\"/dev/null\", O_RDONLY);",
        "  if (nfd < 0) return 93;",
        "  if (read(nfd, rbuf, 1) != 0) return 94;",
        "  close(nfd);",
        "  pthread_attr_t attr;",
        "  if (pthread_getattr_np(pthread_self(), &attr) != 0) return 95;",
        "  pthread_attr_destroy(&attr);",
        "#ifdef __x86_64__",
        "  unsigned long shstk_status = 0;",
        "  (void)syscall(158 /* SYS_arch_prctl */, 0x5005 /* ARCH_SHSTK_STATUS */, &shstk_status);",
        "#endif",
        "  int sv[2] = {-1, -1};",
        "  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return 10;",
        "  char payload[4] = {'O','K','!','\\n'};",
        "  struct iovec iov = { payload, sizeof(payload) };",
        "  struct msghdr mh;",
        "  memset(&mh, 0, sizeof(mh));",
        "  mh.msg_iov = &iov;",
        "  mh.msg_iovlen = 1;",
        "  if (sendmsg(sv[0], &mh, 0) != 4) return 11;",
        "  char out[5] = {0};",
        "  if (read(sv[1], out, 4) != 4) return 12;",
        "  fputs(out, stdout);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const ccStream = spawnSync("clang", ["-O1", "-g", "-fPIE", "-pie", "-pthread", "-o", streamOkBin, streamOkSrc], { encoding: "utf8" });
    assert.equal(ccStream.status, 0, ccStream.stderr || ccStream.stdout);
    const streamOkRes = runCli([
      "run-elf",
      "--elf", streamOkBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--grant", "ipc",
      "--grant", "net",
      "--allow-syscalls", customAllow,
      "--net", "loopback",
      "--argv", hostSecretPath,
    ]);
    assert.equal(streamOkRes.status, 0, streamOkRes.stdout + streamOkRes.stderr);
    const streamOkJson = JSON.parse(streamOkRes.stdout) as { ok: boolean; outcome: string; exit: number; stdout: string };
    assert.equal(streamOkJson.ok, true);
    assert.equal(streamOkJson.outcome, "exited");
    assert.equal(streamOkJson.exit, 0);
    assert.equal(Buffer.from(streamOkJson.stdout, "hex").toString("utf8"), "OK!\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign clang: dynamic-pie enforces --rss-bytes limit even when --max-virtual-bytes > --rss-bytes", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-dyn-pie-rss-"));
  try {
    const touchBin = compilePie(
      dir,
      "dyn_touch_rss",
      [
        "#include <stdint.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <stdio.h>",
        "int main(int argc, char **argv) {",
        "  size_t mb = argc > 1 ? (size_t)atoi(argv[1]) : 1;",
        "  size_t bytes = mb * 1024u * 1024u;",
        "  volatile uint8_t *p = (volatile uint8_t *)malloc(bytes);",
        "  if (!p) return 2;",
        "  for (size_t i = 0; i < bytes; i += 4096) p[i] = (uint8_t)(i & 0xff);",
        "  printf(\"TOUCHED:%zu\\n\", mb);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );

    // 1. Negative: touching 48 MiB of RSS under a 16 MiB --rss-bytes limit (with 256 MiB virtual ceiling)
    //    MUST fail closed with outcome === "rss-limit" instead of silently succeeding!
    const overRes = runCli([
      "run-elf",
      "--elf", touchBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--rss-bytes", String(16 * 1024 * 1024),
      "--max-virtual-bytes", String(256 * 1024 * 1024),
      "--allow-advisory-rss",
      "--argv", "48",
      "--allow-no-namespaces",
    ]);
    assert.notEqual(overRes.status, 0, `48 MiB dynamic-pie guest must not succeed under 16 MiB RSS limit: ${overRes.stdout}`);
    const overJson = JSON.parse(overRes.stdout) as { outcome: string };
    assert.equal(overJson.outcome, "rss-limit", `expected rss-limit, got: ${overRes.stdout}`);

    // 2. Positive control: touching 1 MiB under a 32 MiB RSS limit (256 MiB virtual ceiling) exits cleanly.
    const underRes = runCli([
      "run-elf",
      "--elf", touchBin,
      "--unverified",
      "--elf-mode", "dynamic-pie",
      "--rss-bytes", String(32 * 1024 * 1024),
      "--max-virtual-bytes", String(256 * 1024 * 1024),
      "--allow-advisory-rss",
      "--argv", "1",
      "--allow-no-namespaces",
    ]);
    assert.equal(underRes.status, 0, underRes.stdout + underRes.stderr);
    const underJson = JSON.parse(underRes.stdout) as { ok: boolean; outcome: string; exit: number; stdout: string };
    assert.equal(underJson.ok, true);
    assert.equal(underJson.outcome, "exited");
    assert.equal(underJson.exit, 0);
    assert.equal(Buffer.from(underJson.stdout, "hex").toString("utf8"), "TOUCHED:1\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
