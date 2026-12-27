/**
 * Built-in AArch64 emulator Stage-1 syscall parity and fail-closed tests:
 *   - Unavailable syscalls fail closed at `--allow-syscalls` parse time (`syscall-unavailable`)
 *     instead of silently returning `-ENOSYS`.
 *   - Single-threaded T0/T0-Ext/T1/T2/T3 syscalls: `getppid`, `clock_getres`, `nanosleep`,
 *     `clock_nanosleep`, monotonic `clock_gettime`, `dup`, `dup3`, `fcntl`, `pipe2`,
 *     `faccessat`/`faccessat2`, `statx`, `pwrite64`, `ftruncate`, `fsync`/`fdatasync`,
 *     and self-only `tgkill` (cross-PID traps with `SIGSYS`).
 */
import assert from "node:assert/strict";
import { closeSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { EmuMemory, PERM_R, PERM_W } from "../src/arm64/emu/memory.ts";
import { runArm64ElfEmu } from "../src/arm64/emu/runner.ts";
import { Arm64Cpu } from "../src/arm64/emu/state.ts";
import {
  Arm64SyscallEnv,
  SYS_RESULT_CONTINUE,
  SYS_RESULT_SECCOMP,
  SYS_RESULT_SIGNAL,
  SYS_RESULT_TIMEOUT,
  parseDeclaredArm64Syscalls,
} from "../src/arm64/emu/syscall.ts";
import { arm64Elf } from "./emu/arm64-fixture.ts";

function setU64(cpu: Arm64Cpu, reg: number, val: bigint): void {
  const lo = Number(val & 0xffffffffn) >>> 0;
  const hi = Number((val >> 32n) & 0xffffffffn) >>> 0;
  cpu.setReg(reg, lo, hi, true, false);
}

function getI64(cpu: Arm64Cpu, reg: number): bigint {
  const lo = BigInt(cpu.getRegLo(reg, false) >>> 0);
  const hi = BigInt(cpu.getRegHi(reg, false) >>> 0);
  const u = (hi << 32n) | lo;
  return u >= (1n << 63n) ? u - (1n << 64n) : u;
}

function invoke(
  env: Arm64SyscallEnv,
  cpu: Arm64Cpu,
  mem: EmuMemory,
  nr: number,
  args: readonly bigint[],
): { status: number; ret: bigint } {
  setU64(cpu, 8, BigInt(nr));
  for (let i = 0; i < 6; i++) {
    setU64(cpu, i, i < args.length ? args[i]! : 0n);
  }
  const status = env.handleSyscall(cpu, mem);
  return { status, ret: getI64(cpu, 0) };
}

function writeCStr(mem: EmuMemory, addr: number, text: string): void {
  const b = Buffer.from(text + "\0", "utf8");
  assert.equal(mem.writeGuestBytes(addr, Uint8Array.from(b), b.length), true);
}

test("parseDeclaredArm64Syscalls fails closed with syscall-unavailable on unimplemented syscalls", () => {
  for (const unavail of ["clone", "mremap", "seccomp", "sigaltstack", "sysinfo"]) {
    const res = parseDeclaredArm64Syscalls(`${unavail},exit_group`);
    assert.equal(res.ok, false, `${unavail} must not silently admit into arm64-emu`);
    if (!res.ok) {
      assert.equal(res.error, "syscall-unavailable");
    }
  }
  // Newly implemented Stage-1 syscalls parse cleanly
  const ok = parseDeclaredArm64Syscalls(
    "getppid,clock_gettime,clock_getres,nanosleep,clock_nanosleep,dup,dup3,fcntl,pipe2,faccessat,faccessat2,statx,openat,read,write,pwrite64,ftruncate,fsync,fdatasync,close,tgkill,exit_group",
  );
  assert.equal(ok.ok, true);
});

test("arm64-emu Stage-1 syscalls: pipe2, dup/dup3 refcounting, fcntl allowlist, and tgkill self-only guard", () => {
  const parsed = parseDeclaredArm64Syscalls(
    "pipe2,read,readv,write,writev,close,dup,dup3,fcntl,tgkill,getppid,clock_gettime,clock_getres,nanosleep,clock_nanosleep,exit_group",
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, null, null);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x10000;
  assert.equal(mem.mapPages(base, 0x4000, PERM_R | PERM_W, true), true);

  try {
    // 1. getppid (173) -> 1
    const ppid = invoke(env, cpu, mem, 173, []);
    assert.equal(ppid.status, SYS_RESULT_CONTINUE);
    assert.equal(ppid.ret, 1n);

    // 2. pipe2 (59) + write + read + dup3 + close refcounting + EOF
    const pRes = invoke(env, cpu, mem, 59, [BigInt(base), 0n]);
    assert.equal(pRes.status, SYS_RESULT_CONTINUE);
    assert.equal(pRes.ret, 0n);
    const fdBytes = mem.readGuestBytes(base, 8, 8)!;
    const rfd = fdBytes[0]! | (fdBytes[1]! << 8) | (fdBytes[2]! << 16) | (fdBytes[3]! << 24);
    const wfd = fdBytes[4]! | (fdBytes[5]! << 8) | (fdBytes[6]! << 16) | (fdBytes[7]! << 24);
    assert.equal(rfd, 3);
    assert.equal(wfd, 4);

    // Empty pipe with open writer returns -EAGAIN (-11)
    const emptyRead = invoke(env, cpu, mem, 63, [BigInt(rfd), BigInt(base + 0x100), 16n]);
    assert.equal(emptyRead.ret, -11n);

    // Write "hi!" through pipe write end, dup write end to fd 10 via dup3(wfd, 10, O_CLOEXEC)
    const msg = Uint8Array.from(Buffer.from("hi!", "utf8"));
    assert.equal(mem.writeGuestBytes(base + 0x80, msg, msg.length), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(wfd), BigInt(base + 0x80), 3n]).ret, 3n);
    const dup3Res = invoke(env, cpu, mem, 24, [BigInt(wfd), 10n, 0x80000n]);
    assert.equal(dup3Res.ret, 10n);

    // fcntl F_GETFD (1) on fd 10 -> 1 (FD_CLOEXEC); F_SETFD (2) to 0 -> 0; disallowed cmd 99 -> -EINVAL (-22)
    assert.equal(invoke(env, cpu, mem, 25, [10n, 1n, 0n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 25, [10n, 2n, 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 25, [10n, 1n, 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 25, [10n, 99n, 0n]).ret, -22n);

    // Close original wfd; fd 10 keeps write end alive so writing "!" succeeds
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(wfd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 64, [10n, BigInt(base + 0x80), 1n]).ret, 1n);
    // Close last write end (fd 10), then read gets 4 bytes ("hi!h"), next read gets 0 (EOF)
    assert.equal(invoke(env, cpu, mem, 57, [10n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(rfd), BigInt(base + 0x100), 16n]).ret, 4n);
    const got = Buffer.from(mem.readGuestBytes(base + 0x100, 4, 4)!).toString("utf8");
    assert.equal(got, "hi!h");
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(rfd), BigInt(base + 0x100), 16n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(rfd)]).ret, 0n);

    // 2b. Partial readv/writev on pipe returns accumulated total (>0) instead of -EAGAIN
    assert.equal(invoke(env, cpu, mem, 59, [BigInt(base), 0n]).ret, 0n);
    const p2Bytes = mem.readGuestBytes(base, 8, 8)!;
    const p2r = p2Bytes[0]! | (p2Bytes[1]! << 8) | (p2Bytes[2]! << 16) | (p2Bytes[3]! << 24);
    const p2w = p2Bytes[4]! | (p2Bytes[5]! << 8) | (p2Bytes[6]! << 16) | (p2Bytes[7]! << 24);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(p2w), BigInt(base + 0x80), 3n]).ret, 3n);
    // Two readv iovecs: vec0 asks 3 bytes (consumes all 3), vec1 asks 3 bytes (hits empty pipe EAGAIN)
    const iov = new Uint8Array(32);
    const iovView = new DataView(iov.buffer);
    iovView.setUint32(0, base + 0x300, true);
    iovView.setUint32(8, 3, true);
    iovView.setUint32(16, base + 0x310, true);
    iovView.setUint32(24, 3, true);
    assert.equal(mem.writeGuestBytes(base + 0x280, iov, 32), true);
    const rvRes = invoke(env, cpu, mem, 65, [BigInt(p2r), BigInt(base + 0x280), 2n]);
    assert.equal(rvRes.ret, 3n, "readv must return partial byte count instead of -EAGAIN");

    // Partial writev: fill 64 KiB pipe in vec0 + 4 bytes in vec1 (hits full pipe EAGAIN)
    const bigBase = 0x30000;
    assert.equal(mem.mapPages(bigBase, 0x11000, PERM_R | PERM_W, true), true);
    const wIov = new Uint8Array(32);
    const wIovView = new DataView(wIov.buffer);
    wIovView.setUint32(0, bigBase, true);
    wIovView.setUint32(8, 65536, true);
    wIovView.setUint32(16, bigBase, true);
    wIovView.setUint32(24, 4, true);
    assert.equal(mem.writeGuestBytes(base + 0x2a0, wIov, 32), true);
    const wvRes = invoke(env, cpu, mem, 66, [BigInt(p2w), BigInt(base + 0x2a0), 2n]);
    assert.equal(wvRes.ret, 65536n, "writev must return partial byte count instead of -EAGAIN");
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(p2r)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(p2w)]).ret, 0n);

    // 3. clock_getres (114), monotonic clock_gettime (113), nanosleep (101) + clock_nanosleep (115)
    assert.equal(invoke(env, cpu, mem, 114, [1n, BigInt(base + 0x200)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 113, [1n, BigInt(base + 0x210)]).ret, 0n);
    // Sleep 5 ms via nanosleep (tv_sec=0, tv_nsec=5_000_000)
    const ts = new Uint8Array(16);
    new DataView(ts.buffer).setUint32(8, 5_000_000, true);
    assert.equal(mem.writeGuestBytes(base + 0x220, ts, 16), true);
    assert.equal(invoke(env, cpu, mem, 101, [BigInt(base + 0x220), BigInt(base + 0x230)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 115, [1n, 0n, BigInt(base + 0x220), 0n]).ret, 0n);
    assert.ok(env.blockedMs >= 10);

    // Huge sleep exceeding wall deadline triggers SYS_RESULT_TIMEOUT
    env.wallDeadlineMs = Date.now() + 20;
    const longTs = new Uint8Array(16);
    new DataView(longTs.buffer).setUint32(0, 60, true);
    assert.equal(mem.writeGuestBytes(base + 0x240, longTs, 16), true);
    assert.equal(invoke(env, cpu, mem, 101, [BigInt(base + 0x240), 0n]).status, SYS_RESULT_TIMEOUT);

    // 4. tgkill (131): self sig=0 succeeds; cross-PID traps with SIGSYS; self fatal reports SYS_RESULT_SIGNAL
    assert.equal(invoke(env, cpu, mem, 131, [1000n, 1000n, 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 131, [1n, 1n, 9n]).status, SYS_RESULT_SECCOMP);
    assert.equal(invoke(env, cpu, mem, 131, [1000n, 1001n, 0n]).status, SYS_RESULT_SECCOMP);
    const selfKill = invoke(env, cpu, mem, 131, [1000n, 1000n, 6n]);
    assert.equal(selfKill.status, SYS_RESULT_SIGNAL);
    assert.equal(env.killedSignal, 6);
    assert.equal(env.exitCode, 134);
  } finally {
    env.closeAll();
  }

  // 4b. End-to-end runArm64ElfEmu: self-directed fatal tgkill(1000, 1000, SIGABRT=6) reports fault/signal, not ok=true
  // movz x0, #1000 (00 7d 80 d2); movz x1, #1000 (01 7d 80 d2); movz x2, #6 (c2 00 80 d2);
  // movz x8, #131  (68 10 80 d2); svc #0 (01 00 00 d4)
  const tgkillElf = arm64Elf({ codeHex: "00 7d 80 d2  01 7d 80 d2  c2 00 80 d2  68 10 80 d2  01 00 00 d4" });
  const elfRes = runArm64ElfEmu({
    elf: tgkillElf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "tgkill,exit_group",
    limits: { timeoutMs: 2000, cpuMs: 1000, rssBytes: 16 * 1024 * 1024, stdoutCap: 4096, stderrCap: 4096 },
    maxCode: 65536,
    maxInput: 65536,
    stackBytes: 65536,
    requireNamespaces: false,
  });
  assert.equal(elfRes.error, "");
  assert.equal(elfRes.run.ok, false);
  assert.equal(elfRes.run.outcome, "fault");
  assert.equal(elfRes.run.signal, 6);
  assert.equal(elfRes.run.signalName, "SIGABRT");
  assert.equal(elfRes.run.exit, 134);
  assert.notEqual(elfRes.run.fault, null);
});

test("arm64-emu Stage-1 filesystem syscalls: faccessat/faccessat2, statx, pwrite64, ftruncate, fsync/fdatasync", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-arm64-emu-fs-"));
  const fixtureDir = join(scratch, "fixture");
  const outputDir = join(scratch, "output");
  mkdirSync(fixtureDir, { recursive: true });
  mkdirSync(outputDir, { recursive: true });
  writeFileSync(join(fixtureDir, "ro.txt"), "hello-ro");

  const parsed = parseDeclaredArm64Syscalls(
    "openat,getdents64,read,write,pwrite64,ftruncate,fsync,fdatasync,faccessat,faccessat2,statx,dup,close,exit_group",
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, fixtureDir, outputDir);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x20000;
  assert.equal(mem.mapPages(base, 0x4000, PERM_R | PERM_W, true), true);

  try {
    // 1. faccessat / faccessat2 on /fixture/ro.txt: R_OK (4) succeeds, W_OK (2) fails with -EROFS (-30)
    writeCStr(mem, base, "/fixture/ro.txt");
    assert.equal(invoke(env, cpu, mem, 48, [BigInt.asUintN(64, -100n), BigInt(base), 4n, 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 439, [BigInt.asUintN(64, -100n), BigInt(base), 2n, 0n]).ret, -30n);

    // 2. statx (291) on /fixture/ro.txt writes exact file size (8) at offset 40
    assert.equal(invoke(env, cpu, mem, 291, [BigInt.asUintN(64, -100n), BigInt(base), 0n, 0x7ffn, BigInt(base + 0x200)]).ret, 0n);
    const stx = mem.readGuestBytes(base + 0x200, 256, 256)!;
    const stxSize = new DataView(stx.buffer, stx.byteOffset, 256).getUint32(40, true);
    assert.equal(stxSize, 8);

    // 3. Create /output/out.bin via openat, pwrite64 at offset 4, ftruncate to 6, fsync, fdatasync, dup & refcounted close
    writeCStr(mem, base + 0x40, "/output/out.bin");
    const ofd = Number(invoke(env, cpu, mem, 56, [BigInt.asUintN(64, -100n), BigInt(base + 0x40), BigInt(0x40 | 0x200 | 2), 0o644n]).ret);
    assert.ok(ofd >= 3);
    const payload = Uint8Array.from(Buffer.from("ABCD", "utf8"));
    assert.equal(mem.writeGuestBytes(base + 0x80, payload, 4), true);
    assert.equal(invoke(env, cpu, mem, 68, [BigInt(ofd), BigInt(base + 0x80), 4n, 4n]).ret, 4n);
    assert.equal(invoke(env, cpu, mem, 46, [BigInt(ofd), 6n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 82, [BigInt(ofd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 83, [BigInt(ofd)]).ret, 0n);
    // Oversized ftruncate > 64 MiB fails with -EFBIG (-27)
    assert.equal(invoke(env, cpu, mem, 46, [BigInt(ofd), BigInt(65 * 1024 * 1024)]).ret, -27n);

    // dup(ofd) shares underlying host fd cleanly: closing ofd leaves dupFd working for statx(AT_EMPTY_PATH)
    const dupFd = Number(invoke(env, cpu, mem, 23, [BigInt(ofd)]).ret);
    assert.ok(dupFd >= 3 && dupFd !== ofd);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(ofd)]).ret, 0n);
    writeCStr(mem, base + 0x90, "");
    assert.equal(invoke(env, cpu, mem, 291, [BigInt(dupFd), BigInt(base + 0x90), 0x1000n, 0x7ffn, BigInt(base + 0x400)]).ret, 0n);
    const stxOut = mem.readGuestBytes(base + 0x400, 256, 256)!;
    assert.equal(new DataView(stxOut.buffer, stxOut.byteOffset, 256).getUint32(40, true), 6);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(dupFd)]).ret, 0n);

    const written = readFileSync(join(outputDir, "out.bin"));
    assert.equal(written.length, 6);
    assert.equal(written.subarray(4, 6).toString("utf8"), "AB");

    // 4. Security regression: pwrite64 at offset 0 on an O_APPEND fd at the 64 MiB per-file cap
    //    must compute effective write position from EOF and fail closed with -EFBIG (-27).
    const fullPath = join(outputDir, "at-cap.bin");
    const preFd = openSync(fullPath, "w");
    ftruncateSync(preFd, 64 * 1024 * 1024);
    closeSync(preFd);
    writeCStr(mem, base + 0xc0, "/output/at-cap.bin");
    const afd = Number(
      invoke(env, cpu, mem, 56, [BigInt.asUintN(64, -100n), BigInt(base + 0xc0), BigInt(0x400 | 1), 0o644n]).ret,
    );
    assert.ok(afd >= 3);
    assert.equal(invoke(env, cpu, mem, 68, [BigInt(afd), BigInt(base + 0x80), 1n, 0n]).ret, -27n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(afd)]).ret, 0n);
    assert.equal(statSync(fullPath).size, 64 * 1024 * 1024);

    // 5. Duplicating a directory fd shares its getdents64 cursor (no repeated entries on dup)
    writeCStr(mem, base + 0xe0, "/fixture");
    const dfd = Number(
      invoke(env, cpu, mem, 56, [BigInt.asUintN(64, -100n), BigInt(base + 0xe0), 0x4000n, 0n]).ret,
    );
    assert.ok(dfd >= 3);
    const ddup = Number(invoke(env, cpu, mem, 23, [BigInt(dfd)]).ret);
    assert.ok(ddup >= 3 && ddup !== dfd);
    const firstRead = invoke(env, cpu, mem, 61, [BigInt(dfd), BigInt(base + 0x1000), 4096n]);
    assert.ok(firstRead.ret > 0n, "initial getdents64 must consume directory entries");
    const secondRead = invoke(env, cpu, mem, 61, [BigInt(ddup), BigInt(base + 0x1000), 4096n]);
    assert.equal(secondRead.ret, 0n, "duplicated directory fd must share cursor and return 0 after EOF");
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(dfd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(ddup)]).ret, 0n);
  } finally {
    env.closeAll();
    rmSync(scratch, { recursive: true, force: true });
  }
});
