/**
 * Live 64-bit seccomp-BPF argument guard and `zero run-elf` policy wiring tests:
 * - Positive & negative `SIGSYS` traps inside `dist/guest-exec` for:
 *   - `fcntl` allowlist (F_GETFD allowed; F_SETOWN and upper-32-bit spoofed F_GETFD trapped)
 *   - `ioctl` allowlist (FIONREAD allowed; TIOCSTI 0x5412 and upper-32-bit spoofed FIONREAD trapped)
 *   - `madvise` allowlist (MADV_NORMAL allowed; MADV_HWPOISON 100 trapped)
 *   - `socketpair` AF_UNIX + protocol=0 guard (AF_UNIX allowed; AF_INET trapped)
 *   - `arch_prctl` allowlist on x86-64 (ARCH_GET_FS allowed; unknown code trapped)
 *   - `openat` RO-only flag guard when no `--output-dir` is active (O_WRONLY trapped)
 *   - `SYSCALL_NAMES` rejects T5 networking (`socket`, `connect`) and T2 FS mutation (`unlink`) until PR 3
 * - CLI `zero run-elf` `--grant core-ext|ipc|threads` and permanently-forbidden refusal
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  buildGuest,
  DEFAULT_LIMITS,
  ELF_DEFAULT_MAX_CODE,
  ELF_DEFAULT_MAX_INPUT,
  ELF_DEFAULT_STACK,
  guestBinaryPath,
  runElf,
} from "../src/host/guest-exec.ts";

function ensureGuestBuilt(): void {
  if (guestBinaryPath() === "") {
    const built = buildGuest();
    assert.equal(built.error, "", `buildGuest failed: ${built.detail}`);
  }
}

const IS_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

/**
 * Builds a minimal static x86-64 ET_EXEC ELF64 image mapped at `0x400000` with entry at
 * `0x401000` containing `code` (<= 256 bytes).
 */
function buildTinyX64Elf(code: readonly number[]): Uint8Array {
  const img = new Uint8Array(0x2000);
  const dv = new DataView(img.buffer);
  // ELF64 header
  img[0] = 0x7f; img[1] = 0x45; img[2] = 0x4c; img[3] = 0x46;
  img[4] = 2; img[5] = 1; img[6] = 1;
  dv.setUint16(16, 2, true);        // ET_EXEC
  dv.setUint16(18, 62, true);       // EM_X86_64
  dv.setUint32(20, 1, true);        // EV_CURRENT
  dv.setBigUint64(24, 0x401000n, true); // e_entry
  dv.setBigUint64(32, 64n, true);   // e_phoff
  dv.setUint16(52, 64, true);       // e_ehsize
  dv.setUint16(54, 56, true);       // e_phentsize
  dv.setUint16(56, 2, true);        // e_phnum (PT_LOAD + PT_GNU_STACK)

  // PHDR 0: PT_LOAD RX at 0x400000 (file_offset 0x0000, size 0x2000; covers ELF hdr/phdrs + code at 0x401000)
  let p = 64;
  dv.setUint32(p + 0, 1, true);     // PT_LOAD
  dv.setUint32(p + 4, 5, true);     // PF_R | PF_X
  dv.setBigUint64(p + 8, 0n, true);
  dv.setBigUint64(p + 16, 0x400000n, true);
  dv.setBigUint64(p + 24, 0x400000n, true);
  dv.setBigUint64(p + 32, 0x2000n, true);
  dv.setBigUint64(p + 40, 0x2000n, true);
  dv.setBigUint64(p + 48, 0x1000n, true);

  // PHDR 1: PT_GNU_STACK RW (non-executable)
  p += 56;
  dv.setUint32(p + 0, 0x6474e551, true);
  dv.setUint32(p + 4, 6, true);     // PF_R | PF_W
  dv.setBigUint64(p + 48, 16n, true);

  img.set(code, 0x1000);
  return img;
}

function movImm64(regCode: number, val: bigint): number[] {
  // REX.W + (0xb8 + reg) + imm64 (supports rax=0, rdi=7, rsi=6, rdx=2, r10=2+REX.B)
  const rex = 0x48 | (regCode >= 8 ? 1 : 0);
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, val), true);
  return [rex, 0xb8 + (regCode & 7), ...b];
}

/** Emits `syscall(nr, a0, a1, a2); exit_group(0)`. */
function emitSyscallThenExit0(nr: bigint, a0: bigint, a1: bigint, a2: bigint): number[] {
  return [
    ...movImm64(0, nr),   // rax = nr
    ...movImm64(7, a0),   // rdi = a0
    ...movImm64(6, a1),   // rsi = a1
    ...movImm64(2, a2),   // rdx = a2
    0x0f, 0x05,           // syscall
    ...movImm64(0, 231n), // rax = SYS_exit_group
    ...movImm64(7, 0n),   // rdi = 0
    0x0f, 0x05,           // syscall
  ];
}

function runGuarded(code: readonly number[], allowSyscalls: string) {
  return runElf({
    elf: buildTinyX64Elf(code),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls,
    limits: { ...DEFAULT_LIMITS, timeoutMs: 3000, cpuMs: 2000 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: false,
    unverified: true,
  });
}

test("64-bit seccomp-BPF argument guards allow safe args and trap forbidden args + upper-32-bit spoofs with SIGSYS", () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  // 1. fcntl (nr 72): F_GETFD (1) allowed; F_SETOWN (8) trapped; upper-32-bit spoofed (1n<<32n)|1n trapped!
  {
    const ok = runGuarded(emitSyscallThenExit0(72n, 0n, 1n, 0n), "fcntl,exit_group");
    assert.equal(ok.error, "");
    assert.equal(ok.run.outcome, "exited");
    assert.equal(ok.run.exit, 0);

    const badCmd = runGuarded(emitSyscallThenExit0(72n, 0n, 8n, 0n), "fcntl,exit_group");
    assert.equal(badCmd.run.outcome, "seccomp");
    assert.equal(badCmd.run.signal, 31, "F_SETOWN must trap with SIGSYS (31)");

    const badHi = runGuarded(emitSyscallThenExit0(72n, 0n, (1n << 32n) | 1n, 0n), "fcntl,exit_group");
    assert.equal(badHi.run.outcome, "seccomp");
    assert.equal(badHi.run.signal, 31, "upper-32-bit spoofed fcntl cmd must trap with SIGSYS (31)");
  }

  // 2. ioctl (nr 16): FIONREAD (0x541b) allowed; TIOCSTI (0x5412) trapped; upper-32-bit spoofed FIONREAD trapped!
  {
    const ok = runGuarded(emitSyscallThenExit0(16n, 0n, 0x541bn, 0n), "ioctl,exit_group");
    assert.equal(ok.error, "");
    assert.equal(ok.run.outcome, "exited");

    const badTiocsti = runGuarded(emitSyscallThenExit0(16n, 0n, 0x5412n, 0n), "ioctl,exit_group");
    assert.equal(badTiocsti.run.outcome, "seccomp");
    assert.equal(badTiocsti.run.signal, 31, "TIOCSTI (0x5412) must trap with SIGSYS (31)");

    const badHi = runGuarded(emitSyscallThenExit0(16n, 0n, (1n << 32n) | 0x541bn, 0n), "ioctl,exit_group");
    assert.equal(badHi.run.outcome, "seccomp");
    assert.equal(badHi.run.signal, 31, "upper-32-bit spoofed ioctl req must trap with SIGSYS (31)");
  }

  // 3. madvise (nr 28): MADV_NORMAL (0) allowed; MADV_HWPOISON (100) trapped!
  {
    const ok = runGuarded(emitSyscallThenExit0(28n, 0n, 0n, 0n), "madvise,exit_group");
    assert.equal(ok.error, "");
    assert.equal(ok.run.outcome, "exited");

    const badAdv = runGuarded(emitSyscallThenExit0(28n, 0n, 0n, 100n), "madvise,exit_group");
    assert.equal(badAdv.run.outcome, "seccomp");
    assert.equal(badAdv.run.signal, 31, "MADV_HWPOISON must trap with SIGSYS (31)");
  }

  // 4. socketpair (nr 53): AF_UNIX (1) + proto 0 allowed; AF_INET (2) trapped!
  {
    const ok = runGuarded(emitSyscallThenExit0(53n, 1n, 1n, 0n), "socketpair,exit_group");
    assert.equal(ok.error, "");
    assert.equal(ok.run.outcome, "exited");

    const badDomain = runGuarded(emitSyscallThenExit0(53n, 2n, 1n, 0n), "socketpair,exit_group");
    assert.equal(badDomain.run.outcome, "seccomp");
    assert.equal(badDomain.run.signal, 31, "socketpair(AF_INET) must trap with SIGSYS (31)");
  }

  // 5. arch_prctl (nr 158): ARCH_GET_FS (0x1003) allowed; unknown code (0x1001 ARCH_SET_GS) trapped!
  {
    const ok = runGuarded(emitSyscallThenExit0(158n, 0x1003n, 0n, 0n), "arch_prctl,exit_group");
    assert.equal(ok.error, "");
    assert.equal(ok.run.outcome, "exited");

    const badCode = runGuarded(emitSyscallThenExit0(158n, 0x1001n, 0n, 0n), "arch_prctl,exit_group");
    assert.equal(badCode.run.outcome, "seccomp");
    assert.equal(badCode.run.signal, 31, "ARCH_SET_GS must trap with SIGSYS (31)");
  }

  // 6. openat (nr 257) without --output-dir: O_RDONLY (0) allowed; O_WRONLY (1) rejected in BPF with -EROFS (-30)!
  {
    const emitOpenatExitNegRet = (flags: bigint): number[] => [
      ...movImm64(0, 257n),                // rax = SYS_openat
      ...movImm64(7, 0xffffffffffffff9cn), // rdi = AT_FDCWD
      ...movImm64(6, 0n),                  // rsi = NULL (returns -EFAULT if allowed by BPF!)
      ...movImm64(2, flags),               // rdx = flags
      0x0f, 0x05,                          // syscall -> rax = -errno
      0x48, 0xf7, 0xd8,                    // neg rax -> rax = +errno
      0x48, 0x89, 0xc7,                    // mov rdi, rax
      ...movImm64(0, 231n),                // rax = SYS_exit_group
      0x0f, 0x05,
    ];
    // O_RDONLY passes BPF and reaches kernel VFS -> returns EFAULT (14) on NULL path
    const ok = runGuarded(emitOpenatExitNegRet(0n), "openat,exit_group");
    assert.equal(ok.error, "");
    assert.equal(ok.run.outcome, "exited");
    assert.equal(ok.run.exit, 14, "O_RDONLY must pass BPF and hit VFS EFAULT (14)");

    // O_RDONLY | O_DIRECTORY (0x10000) also passes BPF (not conflated with __O_TMPFILE)!
    const okDir = runGuarded(emitOpenatExitNegRet(0x10000n), "openat,exit_group");
    assert.equal(okDir.error, "");
    assert.equal(okDir.run.outcome, "exited");
    assert.equal(okDir.run.exit, 14, "O_RDONLY|O_DIRECTORY must pass BPF and hit VFS EFAULT (14)");

    // O_WRONLY is rejected directly by BPF before VFS with EROFS (30)!
    const badWr = runGuarded(emitOpenatExitNegRet(1n), "openat,exit_group");
    assert.equal(badWr.error, "");
    assert.equal(badWr.run.outcome, "exited");
    assert.equal(badWr.run.exit, 30, "openat(O_WRONLY) without --output-dir must be rejected by BPF with EROFS (30)");
  }

  // 7. T5 networking (`socket`) requires --net (net-grant-required), and T2 FS-mutation (`unlink`)
  //    without --output-dir is refused fail-closed with `output-dir-required`!
  {
    const noSocket = runGuarded(emitSyscallThenExit0(231n, 0n, 0n, 0n), "socket,exit_group");
    assert.equal(noSocket.error, "net-grant-required");
    const badUnlink = runGuarded(emitSyscallThenExit0(87n, 0n, 0n, 0n), "unlink,exit_group");
    assert.equal(badUnlink.error, "output-dir-required");
  }
});

test("CLI zero run-elf enforces --grant validation and refuses permanently forbidden syscalls", () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  const scratch = mkdtempSync(join(tmpdir(), "zero-pr2-cli-"));
  const elfPath = join(scratch, "tiny.elf");
  writeFileSync(elfPath, buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)));

  const runCli = (args: string[]) =>
    spawnSync(process.execPath, ["src/cli.ts", ...args], {
      cwd: process.cwd(),
      encoding: "utf8",
    });

  try {
    // 1. Permanently forbidden syscall (`execve`) refused fail-closed even with --unverified!
    const badForbid = runCli(["run-elf", "--elf", elfPath, "--unverified", "--allow-syscalls", "execve,exit_group"]);
    assert.equal(badForbid.status, 1);
    const parsedForbid = JSON.parse(badForbid.stderr) as { ok: boolean; error: string };
    assert.equal(parsedForbid.ok, false);
    assert.equal(parsedForbid.error, "syscall-permanently-forbidden");

    // 2. Unknown / unavailable PR 3 grant (`net-loopback`) refused with usage error (exit 2)
    const badGrant = runCli(["run-elf", "--elf", elfPath, "--unverified", "--grant", "net-loopback"]);
    assert.equal(badGrant.status, 2);
    assert.match(badGrant.stderr, /unsupported --grant/);

    // 3. Valid `--grant core-ext,ipc` accepted on CLI
    const okGrant = runCli(["run-elf", "--elf", elfPath, "--unverified", "--allow-no-namespaces", "--grant", "core-ext,ipc"]);
    assert.equal(okGrant.status, 0, okGrant.stdout + okGrant.stderr);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
