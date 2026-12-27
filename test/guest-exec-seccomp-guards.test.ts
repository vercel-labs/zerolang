/**
 * Toolchain-free and native-C tests for PR 8:
 * - Opt-in `--elf-mode static-pie` admission (zero `DT_NEEDED`, refusing `PT_INTERP`,
 *   non-zero `ET_DYN` rebasing, truncated/decoy `PT_DYNAMIC` refusal)
 * - `runtime-libc` syscall profile
 * - Single-thread signal delivery policy (`SIGALRM`/`SIGPIPE` delivered, fatal `SIGSEGV` faults)
 * - Mandatory BPF `PROT_EXEC` ban, 64-bit `prctl` allowlist, and `clone3 -> ENOSYS` across
 *   both named profiles and custom `--allow-syscalls` lists
 * - `zero fuzz --elf --elf-mode static-pie --allow-syscalls runtime-libc`
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const CLI_PATH = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const IS_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

function hasClangStaticPie(): boolean {
  if (!IS_LINUX_X64) return false;
  const dir = mkdtempSync(join(tmpdir(), "zero-spie-probe-"));
  try {
    const src = join(dir, "t.c");
    const bin = join(dir, "t");
    writeFileSync(src, "int main(void){return 0;}\n");
    const r = spawnSync("clang", ["-O2", "-fPIE", "-static-pie", src, "-o", bin], { encoding: "utf8" });
    return r.status === 0;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const HAS_CLANG_STATIC_PIE = hasClangStaticPie();

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: "utf8" });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function withTempDir<T>(fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "zero-pr8-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Builds a minimal x86-64 ELF64 binary executing `codeBytes` at `baseVa + 0x200` (inside a
 * single RX PT_LOAD covering `[baseVa, baseVa + 0x1000)`) with optional PT_DYNAMIC entries.
 */
function buildCraftedX64Elf(opts: {
  eType: 2 | 3;
  baseVa: number;
  codeBytes: readonly number[];
  dynEntries?: readonly [bigint, bigint][];
  truncateDyn?: boolean;
  decoyDynOff?: boolean;
  includeInterp?: boolean;
}): Uint8Array {
  const buf = new Uint8Array(0x3000);
  const dv = new DataView(buf.buffer);
  const hasDyn = opts.dynEntries !== undefined;
  const hasInterp = opts.includeInterp === true;
  const phnum = 1 + (hasDyn ? 1 : 0) + (hasInterp ? 1 : 0);

  // ELF header
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  dv.setUint16(16, opts.eType, true);
  dv.setUint16(18, 62, true); // EM_X86_64
  dv.setUint32(20, 1, true);
  dv.setBigUint64(24, BigInt(opts.baseVa + 0x200), true); // e_entry
  dv.setBigUint64(32, 64n, true); // e_phoff
  dv.setUint16(52, 64, true);
  dv.setUint16(54, 56, true);
  dv.setUint16(56, phnum, true);

  // PHDR 0: PT_LOAD RX covering [0, 0x1000) -> [baseVa, baseVa + 0x1000)
  let phIdx = 0;
  const writePh = (type: number, flags: number, foff: bigint, va: bigint, fsz: bigint, msz: bigint, align: bigint) => {
    const p = 64 + phIdx * 56;
    phIdx += 1;
    dv.setUint32(p + 0, type, true);
    dv.setUint32(p + 4, flags, true);
    dv.setBigUint64(p + 8, foff, true);
    dv.setBigUint64(p + 16, va, true);
    dv.setBigUint64(p + 24, va, true);
    dv.setBigUint64(p + 32, fsz, true);
    dv.setBigUint64(p + 40, msz, true);
    dv.setBigUint64(p + 48, align, true);
  };
  writePh(1, 5, 0n, BigInt(opts.baseVa), 0x1000n, 0x1000n, 0x1000n);
  buf.set(opts.codeBytes, 0x200);

  if (hasDyn && opts.dynEntries !== undefined) {
    const dynOff = 0x800;
    for (let i = 0; i < opts.dynEntries.length; i++) {
      const [tag, val] = opts.dynEntries[i]!;
      dv.setBigUint64(dynOff + i * 16, tag, true);
      dv.setBigUint64(dynOff + i * 16 + 8, val, true);
    }
    const dynSz = opts.truncateDyn ? 16n : BigInt(opts.dynEntries.length * 16);
    const pOff = opts.decoyDynOff ? BigInt(dynOff + 0x100) : BigInt(dynOff);
    writePh(2, 4, pOff, BigInt(opts.baseVa + dynOff), dynSz, dynSz, 8n);
  }
  if (hasInterp) {
    const interpOff = 0x900;
    const s = Buffer.from("/lib64/ld-linux-x86-64.so.2\0");
    buf.set(s, interpOff);
    writePh(3, 4, BigInt(interpOff), BigInt(opts.baseVa + interpOff), BigInt(s.length), BigInt(s.length), 1n);
  }
  return buf;
}

// `mov eax, 231 (exit_group); xor edi, edi; syscall`
const EXIT0_X64 = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05];

test("static-pie ELF admission: accepts zero-DT_NEEDED ET_DYN (including non-zero base) and refuses PT_INTERP, DT_NEEDED, decoy/truncated PT_DYNAMIC, and default strict PT_DYNAMIC", { skip: !IS_LINUX_X64 }, () => {
  withTempDir((dir) => {
    // 1. Clean static-PIE ET_DYN with non-zero baseVa = 0x20000 and PT_DYNAMIC containing only DT_NULL
    const cleanPie = join(dir, "clean-spie.elf");
    writeFileSync(
      cleanPie,
      buildCraftedX64Elf({
        eType: 3,
        baseVa: 0x20000,
        codeBytes: EXIT0_X64,
        dynEntries: [[0n, 0n]],
      }),
    );

    // Default strict mode MUST refuse PT_DYNAMIC (`elf-dynamic`)
    const strictRefuse = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", cleanPie]);
    assert.equal(strictRefuse.status, 1);
    assert.equal(JSON.parse(strictRefuse.stderr).error, "elf-dynamic");

    // `--elf-mode static-pie` MUST accept and exit 0 cleanly
    const spieOk = runCli([
      "run-elf",
      "--allow-no-namespaces",
      "--unverified",
      "--elf", cleanPie,
      "--elf-mode", "static-pie",
      "--allow-syscalls", "runtime-libc",
    ]);
    assert.equal(spieOk.status, 0, spieOk.stderr || spieOk.stdout);
    const jOk = JSON.parse(spieOk.stdout);
    assert.equal(jOk.ok, true);
    assert.equal(jOk.outcome, "exited");
    assert.equal(jOk.exit, 0);

    // 2. PT_INTERP MUST refuse with `elf-interpreter` even under `--elf-mode static-pie`
    const withInterp = join(dir, "interp.elf");
    writeFileSync(
      withInterp,
      buildCraftedX64Elf({
        eType: 3,
        baseVa: 0,
        codeBytes: EXIT0_X64,
        dynEntries: [[0n, 0n]],
        includeInterp: true,
      }),
    );
    const rInterp = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", withInterp, "--elf-mode", "static-pie"]);
    assert.equal(rInterp.status, 1);
    assert.equal(JSON.parse(rInterp.stderr).error, "elf-interpreter");

    // 3. Synthetic DT_NEEDED in PT_DYNAMIC (without PT_INTERP) MUST refuse with `elf-shared-lib`
    const withNeeded = join(dir, "needed.elf");
    writeFileSync(
      withNeeded,
      buildCraftedX64Elf({
        eType: 3,
        baseVa: 0,
        codeBytes: EXIT0_X64,
        dynEntries: [
          [1n, 0x10n], // DT_NEEDED
          [0n, 0n],    // DT_NULL
        ],
      }),
    );
    const rNeeded = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", withNeeded, "--elf-mode", "static-pie"]);
    assert.equal(rNeeded.status, 1);
    assert.equal(JSON.parse(rNeeded.stderr).error, "elf-shared-lib");

    // 4. Truncated PT_DYNAMIC (DT_NEEDED hidden past p_filesz, no DT_NULL in p_filesz) MUST refuse with `elf-dynamic`
    const truncDyn = join(dir, "trunc-dyn.elf");
    writeFileSync(
      truncDyn,
      buildCraftedX64Elf({
        eType: 3,
        baseVa: 0,
        codeBytes: EXIT0_X64,
        dynEntries: [
          [0x1en, 0n], // DT_FLAGS
          [1n, 0x10n], // hidden DT_NEEDED
          [0n, 0n],
        ],
        truncateDyn: true,
      }),
    );
    const rTrunc = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", truncDyn, "--elf-mode", "static-pie"]);
    assert.equal(rTrunc.status, 1);
    assert.equal(JSON.parse(rTrunc.stderr).error, "elf-dynamic");

    // 5. Decoy PT_DYNAMIC p_offset != PT_LOAD mapped p_vaddr MUST refuse with `elf-dynamic`
    const decoyDyn = join(dir, "decoy-dyn.elf");
    writeFileSync(
      decoyDyn,
      buildCraftedX64Elf({
        eType: 3,
        baseVa: 0,
        codeBytes: EXIT0_X64,
        dynEntries: [[0n, 0n]],
        decoyDynOff: true,
      }),
    );
    const rDecoy = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", decoyDyn, "--elf-mode", "static-pie"]);
    assert.equal(rDecoy.status, 1);
    assert.equal(JSON.parse(rDecoy.stderr).error, "elf-dynamic");
  });
});

test("mandatory seccomp BPF guards: mprotect/mmap PROT_EXEC and prctl(PR_SET_MM) trap under BOTH runtime-libc and custom --allow-syscalls, and clone3 returns ENOSYS", { skip: !IS_LINUX_X64 }, () => {
  withTempDir((dir) => {
    // A. `mprotect(0x60000000, 4096, PROT_READ | PROT_EXEC = 5); exit_group(0)`
    // mov edi, 0x60000000; mov esi, 4096; mov edx, 5; mov eax, 10; syscall; exit_group(0)
    const mprotExec = [
      0xbf, 0x00, 0x00, 0x00, 0x60,
      0xbe, 0x00, 0x10, 0x00, 0x00,
      0xba, 0x05, 0x00, 0x00, 0x00,
      0xb8, 0x0a, 0x00, 0x00, 0x00,
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const mprotPath = join(dir, "mprot-exec.elf");
    writeFileSync(mprotPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: mprotExec }));

    for (const syscalls of ["runtime-libc", "mprotect,exit_group"]) {
      const r = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", mprotPath, "--allow-syscalls", syscalls]);
      assert.equal(r.status, 1, `mprotect(PROT_EXEC) under ${syscalls} must fail`);
      assert.equal(JSON.parse(r.stdout).outcome, "seccomp", `mprotect(PROT_EXEC) under ${syscalls} must trap with seccomp`);
    }

    // B. `mmap(NULL, 4096, PROT_READ | PROT_EXEC = 5, MAP_PRIVATE|MAP_ANONYMOUS = 0x22, -1, 0); exit_group(0)`
    const mmapExec = [
      0x31, 0xff,                               // xor edi, edi
      0xbe, 0x00, 0x10, 0x00, 0x00,             // mov esi, 4096
      0xba, 0x05, 0x00, 0x00, 0x00,             // mov edx, 5 (PROT_READ|PROT_EXEC)
      0x41, 0xba, 0x22, 0x00, 0x00, 0x00,       // mov r10d, 0x22
      0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov r8, -1
      0x45, 0x31, 0xc9,                         // xor r9d, r9d
      0xb8, 0x09, 0x00, 0x00, 0x00,             // mov eax, 9 (SYS_mmap)
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const mmapPath = join(dir, "mmap-exec.elf");
    writeFileSync(mmapPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: mmapExec }));

    for (const syscalls of ["runtime-libc", "mmap,exit_group"]) {
      const r = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", mmapPath, "--allow-syscalls", syscalls]);
      assert.equal(r.status, 1);
      assert.equal(JSON.parse(r.stdout).outcome, "seccomp");
    }

    // C. `prctl(PR_SET_MM = 35, 0, 0, 0, 0); exit_group(0)` MUST trap under BOTH runtime-libc and custom prctl list!
    const prctlBad = [
      0xbf, 35, 0x00, 0x00, 0x00, // mov edi, 35 (PR_SET_MM)
      0x31, 0xf6, 0x31, 0xd2, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0,
      0xb8, 157, 0x00, 0x00, 0x00, // mov eax, 157 (SYS_prctl)
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const prctlBadPath = join(dir, "prctl-set-mm.elf");
    writeFileSync(prctlBadPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: prctlBad }));

    for (const syscalls of ["runtime-libc", "prctl,exit_group"]) {
      const r = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", prctlBadPath, "--allow-syscalls", syscalls]);
      assert.equal(r.status, 1);
      assert.equal(JSON.parse(r.stdout).outcome, "seccomp");
    }

    // D. `prctl((1ULL << 32) | PR_GET_NAME, ...)`: non-zero high 32-bit word MUST also trap!
    const prctlHi = [
      0x48, 0xbf, 16, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // movabs rdi, 0x0000000100000010
      0x48, 0x89, 0xe6, // mov rsi, rsp
      0xb8, 157, 0x00, 0x00, 0x00,
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const prctlHiPath = join(dir, "prctl-hi.elf");
    writeFileSync(prctlHiPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: prctlHi }));
    const rHi = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", prctlHiPath, "--allow-syscalls", "prctl,exit_group"]);
    assert.equal(rHi.status, 1);
    assert.equal(JSON.parse(rHi.stdout).outcome, "seccomp");

    // E. `prctl(PR_GET_NO_NEW_PRIVS = 39)` MUST succeed!
    const prctlGood = [
      0xbf, 39, 0x00, 0x00, 0x00,
      0x31, 0xf6, 0x31, 0xd2, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0,
      0xb8, 157, 0x00, 0x00, 0x00,
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const prctlGoodPath = join(dir, "prctl-good.elf");
    writeFileSync(prctlGoodPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: prctlGood }));
    const rGood = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", prctlGoodPath, "--allow-syscalls", "prctl,exit_group"]);
    assert.equal(rGood.status, 0, rGood.stderr || rGood.stdout);
    assert.equal(JSON.parse(rGood.stdout).outcome, "exited");

    // F. `clone3(0, 0)` returns `-ENOSYS` (-38) cleanly and exits with status `-rax` (= 38)!
    const clone3Code = [
      0x31, 0xff, 0x31, 0xf6,
      0xb8, 0xb3, 0x01, 0x00, 0x00, // mov eax, 435 (SYS_clone3)
      0x0f, 0x05,
      0x48, 0xf7, 0xd8,             // neg rax (38)
      0x89, 0xc7,                   // mov edi, eax
      0xb8, 0xe7, 0x00, 0x00, 0x00, // exit_group(edi)
      0x0f, 0x05,
    ];
    const clone3Path = join(dir, "clone3.elf");
    writeFileSync(clone3Path, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: clone3Code }));
    const rClone3 = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", clone3Path, "--allow-syscalls", "runtime-libc"]);
    assert.equal(rClone3.status, 0, rClone3.stderr || rClone3.stdout);
    const jClone3 = JSON.parse(rClone3.stdout);
    assert.equal(jClone3.outcome, "exited");
    assert.equal(jClone3.exit, 38); // ENOSYS!

    // G. Security regression 1: custom `--allow-syscalls clone3,exit_group` MUST be refused so
    //    untraced child processes cannot be spawned and outlive the supervisor.
    const rClone3Allow = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", clone3Path, "--allow-syscalls", "clone3,exit_group"]);
    assert.equal(rClone3Allow.status, 1);
    assert.equal(JSON.parse(rClone3Allow.stderr).error, "syscall-permanently-forbidden");

    // H. Security regression 2: `tgkill` targeting any other PID (such as the host test runner's
    //    own `process.pid` under `--allow-no-namespaces`) MUST trap with `seccomp` under BOTH
    //    `runtime-libc` and custom `--allow-syscalls tgkill,exit_group`, while self-signaling
    //    `tgkill(getpid(), getpid(), 0)` succeeds!
    const otherPid = process.pid;
    const tgkillOther = [
      0xbf, otherPid & 0xff, (otherPid >>> 8) & 0xff, (otherPid >>> 16) & 0xff, (otherPid >>> 24) & 0xff, // mov edi, otherPid
      0x89, 0xfe,                   // mov esi, edi
      0x31, 0xd2,                   // xor edx, edx (sig = 0)
      0xb8, 234, 0x00, 0x00, 0x00,  // mov eax, 234 (SYS_tgkill)
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const tgkillOtherPath = join(dir, "tgkill-other.elf");
    writeFileSync(tgkillOtherPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: tgkillOther }));
    for (const syscalls of ["runtime-libc", "tgkill,exit_group"]) {
      const rOther = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", tgkillOtherPath, "--allow-syscalls", syscalls]);
      assert.equal(rOther.status, 1, `tgkill(otherPid) under ${syscalls} must fail`);
      assert.equal(JSON.parse(rOther.stdout).outcome, "seccomp", `tgkill(otherPid) under ${syscalls} must trap with seccomp`);
    }

    // High 32-bit bypass on tgkill (`tgkill((1ULL << 32) | getpid(), getpid(), 0)`) MUST trap too!
    const tgkillHi = [
      0xb8, 39, 0x00, 0x00, 0x00,                     // mov eax, 39 (SYS_getpid)
      0x0f, 0x05,                                     // syscall -> rax = self_pid
      0x48, 0x89, 0xc6,                               // mov rsi, rax (tid = self_pid)
      0x48, 0xb9, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // movabs rcx, 1<<32
      0x48, 0x09, 0xc8,                               // or rax, rcx
      0x48, 0x89, 0xc7,                               // mov rdi, rax (tgid = (1<<32) | self_pid)
      0x31, 0xd2,                                     // xor edx, edx
      0xb8, 234, 0x00, 0x00, 0x00,                    // mov eax, 234 (SYS_tgkill)
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const tgkillHiPath = join(dir, "tgkill-hi.elf");
    writeFileSync(tgkillHiPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: tgkillHi }));
    const rTgHi = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", tgkillHiPath, "--allow-syscalls", "getpid,tgkill,exit_group"]);
    assert.equal(rTgHi.status, 1);
    assert.equal(JSON.parse(rTgHi.stdout).outcome, "seccomp");

    // Self-signaling `tgkill(getpid(), getpid(), 0)` MUST succeed under both runtime-libc and custom lists!
    const tgkillSelf = [
      0xb8, 39, 0x00, 0x00, 0x00,  // mov eax, 39 (SYS_getpid)
      0x0f, 0x05,                  // syscall -> rax = self_pid
      0x48, 0x89, 0xc7,            // mov rdi, rax
      0x48, 0x89, 0xc6,            // mov rsi, rax
      0x31, 0xd2,                  // xor edx, edx
      0xb8, 234, 0x00, 0x00, 0x00, // mov eax, 234 (SYS_tgkill)
      0x0f, 0x05,
      ...EXIT0_X64,
    ];
    const tgkillSelfPath = join(dir, "tgkill-self.elf");
    writeFileSync(tgkillSelfPath, buildCraftedX64Elf({ eType: 3, baseVa: 0, codeBytes: tgkillSelf }));
    for (const syscalls of ["runtime-libc", "getpid,tgkill,exit_group"]) {
      const rSelf = runCli(["run-elf", "--allow-no-namespaces", "--unverified", "--elf", tgkillSelfPath, "--allow-syscalls", syscalls]);
      assert.equal(rSelf.status, 0, rSelf.stderr || rSelf.stdout);
      assert.equal(JSON.parse(rSelf.stdout).outcome, "exited");
    }
  });
});

test("runtime-libc signal policy and fuzz --elf --elf-mode static-pie on real clang -static-pie binaries", { skip: !HAS_CLANG_STATIC_PIE }, () => {
  withTempDir((dir) => {
    // 1. Signal delivery: SIGALRM + SIGPIPE delivered cleanly under runtime-libc; SIGSEGV always faults!
    const sigSrc = join(dir, "sig.c");
    const sigBin = join(dir, "sig");
    writeFileSync(
      sigSrc,
      [
        "#include <stdio.h>",
        "#include <signal.h>",
        "#include <string.h>",
        "#include <unistd.h>",
        "static volatile sig_atomic_t got_alrm = 0, got_pipe = 0;",
        "static void on_alrm(int s) { (void)s; got_alrm = 1; }",
        "static void on_pipe(int s) { (void)s; got_pipe = 1; }",
        "static void on_segv(int s) { (void)s; _exit(99); }",
        "int main(int argc, char **argv) {",
        "  signal(SIGALRM, on_alrm);",
        "  signal(SIGPIPE, on_pipe);",
        "  signal(SIGSEGV, on_segv);",
        "  if (argc > 1 && strcmp(argv[1], \"crash\") == 0) {",
        "    volatile int *p = (volatile int *)0;",
        "    return *p;",
        "  }",
        "  raise(SIGALRM);",
        "  raise(SIGPIPE);",
        "  printf(\"alrm=%d pipe=%d\\n\", (int)got_alrm, (int)got_pipe);",
        "  return 0;",
        "}",
      ].join("\n"),
    );
    const buildSig = spawnSync("clang", ["-O2", "-fPIE", "-static-pie", sigSrc, "-o", sigBin], { encoding: "utf8" });
    assert.equal(buildSig.status, 0, buildSig.stderr);

    const rSigOk = runCli([
      "run-elf",
      "--allow-no-namespaces",
      "--unverified",
      "--elf", sigBin,
      "--elf-mode", "static-pie",
      "--allow-syscalls", "runtime-libc",
      "--rss-bytes", "134217728",
    ]);
    assert.equal(rSigOk.status, 0, rSigOk.stderr || rSigOk.stdout);
    const jSigOk = JSON.parse(rSigOk.stdout);
    assert.equal(jSigOk.outcome, "exited");
    assert.equal(jSigOk.exit, 0);
    assert.equal(Buffer.from(jSigOk.stdout, "hex").toString("utf8"), "alrm=1 pipe=1\n");

    const rSigCrash = runCli([
      "run-elf",
      "--allow-no-namespaces",
      "--unverified",
      "--elf", sigBin,
      "--elf-mode", "static-pie",
      "--allow-syscalls", "runtime-libc",
      "--rss-bytes", "134217728",
      "--argv", "crash",
    ]);
    assert.equal(rSigCrash.status, 1);
    const jSigCrash = JSON.parse(rSigCrash.stdout);
    assert.equal(jSigCrash.outcome, "fault");
    assert.equal(jSigCrash.signalName, "SIGSEGV");

    // 2. `zero fuzz --elf <static-pie> --elf-mode static-pie --allow-syscalls runtime-libc --iterations 50`
    const fuzzSrc = join(dir, "fuzz_target.c");
    const fuzzBin = join(dir, "fuzz_target");
    writeFileSync(
      fuzzSrc,
      [
        "#include <unistd.h>",
        "int main(void) {",
        "  unsigned char buf[256];",
        "  ssize_t n = read(0, buf, sizeof buf);",
        "  unsigned long s = 0;",
        "  for (ssize_t i = 0; i < n; i++) s += buf[i];",
        "  return (int)(s & 0);",
        "}",
      ].join("\n"),
    );
    const buildFuzz = spawnSync("clang", ["-O2", "-fPIE", "-static-pie", fuzzSrc, "-o", fuzzBin], { encoding: "utf8" });
    assert.equal(buildFuzz.status, 0, buildFuzz.stderr);

    const rFuzz = runCli([
      "fuzz",
      "--allow-no-namespaces",
      "--elf", fuzzBin,
      "--elf-mode", "static-pie",
      "--allow-syscalls", "runtime-libc",
      "--rss-bytes", "134217728",
      "--iterations", "50",
    ]);
    assert.equal(rFuzz.status, 0, rFuzz.stderr || rFuzz.stdout);
    const jFuzz = JSON.parse(rFuzz.stdout);
    assert.equal(jFuzz.ok, true);
    assert.equal(jFuzz.crashes, 0);
    const exited = jFuzz.outcomes.find((o: { outcome: string; cases: number }) => o.outcome === "exited");
    assert.equal(exited?.cases, 50);
  });
});
