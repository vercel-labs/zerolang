/**
 * Positive and negative tests for Linux AArch64 syscall handlers in `arm64-emu`:
 *   - T0-Ext: `umask` (166), `gettimeofday` (169)
 *   - T2-fs-rw: `mkdirat` (34), `unlinkat` (35), `renameat` (38), `renameat2` (276),
 *               `truncate` (45), `chdir` (49) + `getcwd` (17)
 *   - T3-ipc: `eventfd2` (19), `timerfd_create` (85), `timerfd_settime` (86), `timerfd_gettime` (87),
 *             `ppoll` (73), `epoll_create1` (20), `epoll_ctl` (21), `epoll_pwait` (22), `epoll_pwait2` (441)
 *   - Negative security gates: permanent deny-list (52 syscalls), unavailable syscalls (`mremap`,
 *     `clone`, `seccomp`, `symlinkat`, `linkat`, `socket`), default profile ceiling non-widening,
 *     `/fixture` read-only confinement, symlink rejection, host escape rejection, and DoS caps.
 */
import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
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
  SYS_RESULT_TIMEOUT,
  parseDeclaredArm64Syscalls,
} from "../src/arm64/emu/syscall.ts";
import {
  PERMANENTLY_FORBIDDEN_SYSCALLS,
  lookupSyscallCatalog,
  resolveExecutionPolicy,
} from "../src/verify/syscall-catalog.ts";
import { arm64Elf } from "./emu/arm64-fixture.ts";

const AT_FDCWD = BigInt.asUintN(64, -100n);
const AT_REMOVEDIR = 0x200n;
const RENAME_NOREPLACE = 1n;
const RENAME_EXCHANGE = 2n;
const EFD_SEMAPHORE = 1n;
const O_NONBLOCK = 0x800n;
const O_CLOEXEC = 0x80000n;
const EPOLL_CTL_ADD = 1n;
const EPOLL_CTL_DEL = 2n;
const EPOLL_CTL_MOD = 3n;
const EPOLLIN = 0x001;
const EPOLLOUT = 0x004;
const EPOLLHUP = 0x010;
const EPOLLNVAL = 0x020;
const EPOLLONESHOT = 0x40000000;

function setU64(cpu: Arm64Cpu, reg: number, val: bigint): void {
  const u = BigInt.asUintN(64, val);
  cpu.setReg(reg, Number(u & 0xffffffffn) >>> 0, Number((u >> 32n) & 0xffffffffn) >>> 0, true, false);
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

function readCStr(mem: EmuMemory, addr: number, maxLen: number): string {
  const s = mem.readCString(addr, maxLen);
  assert.notEqual(s, null);
  return s!;
}

test("arm64-emu T0-ext: umask and gettimeofday positive and fault cases", () => {
  const parsed = parseDeclaredArm64Syscalls("umask,gettimeofday,nanosleep,exit_group");
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, null, null);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x10000;
  const roBase = 0x20000;
  assert.equal(mem.mapPages(base, 0x2000, PERM_R | PERM_W, true), true);
  assert.equal(mem.mapPages(roBase, 0x1000, PERM_R, true), true);

  try {
    // umask (166): default 0o022, masks to 0o777
    assert.equal(invoke(env, cpu, mem, 166, [0o077n]).ret, 0o022n);
    assert.equal(invoke(env, cpu, mem, 166, [0o1727n]).ret, 0o077n);
    assert.equal(invoke(env, cpu, mem, 166, [0o022n]).ret, 0o727n);

    // gettimeofday (169): writes 16-byte timeval + 8-byte UTC timezone
    const beforeSec = BigInt(Math.floor(Date.now() / 1000)) - 2n;
    const tvAddr = base + 0x100;
    const tzAddr = base + 0x120;
    assert.equal(mem.writeGuestBytes(tzAddr, new Uint8Array(8).fill(0xff), 8), true);
    assert.equal(invoke(env, cpu, mem, 169, [BigInt(tvAddr), BigInt(tzAddr)]).ret, 0n);
    const tvRaw = mem.readGuestBytes(tvAddr, 16, 16)!;
    const tvView = new DataView(tvRaw.buffer, tvRaw.byteOffset, 16);
    const sec = tvView.getBigInt64(0, true);
    const usec = tvView.getBigInt64(8, true);
    assert.ok(sec >= beforeSec, `unexpected tv_sec ${String(sec)} < ${String(beforeSec)}`);
    assert.ok(usec >= 0n && usec < 1_000_000n, `invalid tv_usec ${String(usec)}`);
    const tzRaw = mem.readGuestBytes(tzAddr, 8, 8)!;
    assert.deepEqual([...tzRaw], [0, 0, 0, 0, 0, 0, 0, 0]);

    // Both NULL pointers succeed
    assert.equal(invoke(env, cpu, mem, 169, [0n, 0n]).ret, 0n);

    // Advancing virtual clock via nanosleep advances gettimeofday
    const reqTs = new Uint8Array(16);
    new DataView(reqTs.buffer).setBigInt64(0, 2n, true);
    assert.equal(mem.writeGuestBytes(base + 0x200, reqTs, 16), true);
    assert.equal(invoke(env, cpu, mem, 101, [BigInt(base + 0x200), 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 169, [BigInt(tvAddr), 0n]).ret, 0n);
    const tvRaw2 = mem.readGuestBytes(tvAddr, 16, 16)!;
    const sec2 = new DataView(tvRaw2.buffer, tvRaw2.byteOffset, 16).getBigInt64(0, true);
    assert.ok(sec2 >= sec + 1n);

    // Negative: read-only or unmapped tv/tz returns -EFAULT (-14)
    assert.equal(invoke(env, cpu, mem, 169, [BigInt(roBase), 0n]).ret, -14n);
    assert.equal(invoke(env, cpu, mem, 169, [0n, BigInt(roBase)]).ret, -14n);
    assert.equal(invoke(env, cpu, mem, 169, [0x9999000n, 0n]).ret, -14n);
  } finally {
    env.closeAll();
  }
});

test("arm64-emu T2-fs-rw: mkdirat, unlinkat, renameat, renameat2, truncate, chdir/getcwd positive and confinement negatives", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-arm64-t2-"));
  const fixtureDir = join(scratch, "fixture");
  const outputDir = join(scratch, "output");
  const outsideFile = join(scratch, "outside.txt");
  mkdirSync(join(fixtureDir, "sub"), { recursive: true });
  mkdirSync(outputDir, { recursive: true });
  writeFileSync(join(fixtureDir, "ro.txt"), "readonly-data");
  writeFileSync(outsideFile, "secret-outside");
  symlinkSync(outsideFile, join(outputDir, "sym-file"));
  symlinkSync(scratch, join(outputDir, "sym-dir"));

  const parsed = parseDeclaredArm64Syscalls(
    "mkdirat,unlinkat,renameat,renameat2,truncate,chdir,getcwd,openat,read,write,close,exit_group",
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, fixtureDir, outputDir);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x10000;
  assert.equal(mem.mapPages(base, 0x4000, PERM_R | PERM_W, true), true);

  try {
    // 1. mkdirat positive + dirfd-relative
    writeCStr(mem, base, "/output/d1");
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base), 0o755n]).ret, 0n);
    assert.equal(statSync(join(outputDir, "d1")).isDirectory(), true);
    // Duplicate mkdirat -> -EEXIST (-17)
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base), 0o755n]).ret, -17n);

    // Open /output/d1 as dirfd, create child dir "d2" relative to dirfd
    const d1fd = Number(invoke(env, cpu, mem, 56, [AT_FDCWD, BigInt(base), 0x4000n, 0n]).ret);
    assert.ok(d1fd >= 3);
    writeCStr(mem, base + 0x40, "d2");
    assert.equal(invoke(env, cpu, mem, 34, [BigInt(d1fd), BigInt(base + 0x40), 0o755n]).ret, 0n);
    assert.equal(statSync(join(outputDir, "d1", "d2")).isDirectory(), true);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(d1fd)]).ret, 0n);

    // 2. chdir + getcwd + relative openat
    assert.equal(invoke(env, cpu, mem, 17, [BigInt(base + 0x80), 64n]).ret, 2n);
    assert.equal(readCStr(mem, base + 0x80, 64), "/");
    writeCStr(mem, base + 0xc0, "/output/d1");
    assert.equal(invoke(env, cpu, mem, 49, [BigInt(base + 0xc0)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 17, [BigInt(base + 0x80), 64n]).ret, 11n);
    assert.equal(readCStr(mem, base + 0x80, 64), "/output/d1");
    // Buffer too small -> -ERANGE (-34)
    assert.equal(invoke(env, cpu, mem, 17, [BigInt(base + 0x80), 4n]).ret, -34n);

    // Create "a.txt" relative to cwd (/output/d1)
    writeCStr(mem, base + 0x100, "a.txt");
    const afd = Number(invoke(env, cpu, mem, 56, [AT_FDCWD, BigInt(base + 0x100), BigInt(0x40 | 0x200 | 2), 0o644n]).ret);
    assert.ok(afd >= 3);
    const bytesA = Uint8Array.from(Buffer.from("HELLO-WORLD", "utf8"));
    assert.equal(mem.writeGuestBytes(base + 0x140, bytesA, bytesA.length), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(afd), BigInt(base + 0x140), BigInt(bytesA.length)]).ret, 11n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(afd)]).ret, 0n);
    assert.equal(readFileSync(join(outputDir, "d1", "a.txt"), "utf8"), "HELLO-WORLD");

    // 3. truncate (45) positive + negatives
    assert.equal(invoke(env, cpu, mem, 45, [BigInt(base + 0x100), 5n]).ret, 0n);
    assert.equal(readFileSync(join(outputDir, "d1", "a.txt"), "utf8"), "HELLO");
    // Negative length -> -EINVAL (-22); >64 MiB -> -EFBIG (-27)
    assert.equal(invoke(env, cpu, mem, 45, [BigInt(base + 0x100), -1n]).ret, -22n);
    assert.equal(invoke(env, cpu, mem, 45, [BigInt(base + 0x100), BigInt(65 * 1024 * 1024)]).ret, -27n);
    // Directory truncate -> -EISDIR (-21)
    writeCStr(mem, base + 0x180, "/output/d1/d2");
    assert.equal(invoke(env, cpu, mem, 45, [BigInt(base + 0x180), 0n]).ret, -21n);

    // 4. renameat (38) and renameat2 (276) with RENAME_NOREPLACE and RENAME_EXCHANGE
    writeCStr(mem, base + 0x1c0, "/output/d1/b.txt");
    assert.equal(invoke(env, cpu, mem, 38, [AT_FDCWD, BigInt(base + 0x100), AT_FDCWD, BigInt(base + 0x1c0)]).ret, 0n);
    assert.equal(existsSync(join(outputDir, "d1", "a.txt")), false);
    assert.equal(readFileSync(join(outputDir, "d1", "b.txt"), "utf8"), "HELLO");

    // Create c.txt for RENAME_NOREPLACE & RENAME_EXCHANGE
    writeFileSync(join(outputDir, "d1", "c.txt"), "CHARLIE");
    writeCStr(mem, base + 0x200, "/output/d1/c.txt");
    // RENAME_NOREPLACE fails with -EEXIST (-17) when destination exists
    assert.equal(
      invoke(env, cpu, mem, 276, [AT_FDCWD, BigInt(base + 0x1c0), AT_FDCWD, BigInt(base + 0x200), RENAME_NOREPLACE]).ret,
      -17n,
    );
    // RENAME_EXCHANGE swaps b.txt and c.txt
    assert.equal(
      invoke(env, cpu, mem, 276, [AT_FDCWD, BigInt(base + 0x1c0), AT_FDCWD, BigInt(base + 0x200), RENAME_EXCHANGE]).ret,
      0n,
    );
    assert.equal(readFileSync(join(outputDir, "d1", "b.txt"), "utf8"), "CHARLIE");
    assert.equal(readFileSync(join(outputDir, "d1", "c.txt"), "utf8"), "HELLO");
    // RENAME_NOREPLACE | RENAME_EXCHANGE or RENAME_WHITEOUT (4) -> -EINVAL (-22)
    assert.equal(
      invoke(env, cpu, mem, 276, [AT_FDCWD, BigInt(base + 0x1c0), AT_FDCWD, BigInt(base + 0x200), RENAME_NOREPLACE | RENAME_EXCHANGE]).ret,
      -22n,
    );
    assert.equal(
      invoke(env, cpu, mem, 276, [AT_FDCWD, BigInt(base + 0x1c0), AT_FDCWD, BigInt(base + 0x200), 4n]).ret,
      -22n,
    );
    // Moving directory into its own descendant -> -EINVAL (-22)
    writeCStr(mem, base + 0x240, "/output/d1/d2/self");
    assert.equal(
      invoke(env, cpu, mem, 276, [AT_FDCWD, BigInt(base + 0xc0), AT_FDCWD, BigInt(base + 0x240), 0n]).ret,
      -22n,
    );

    // 5. unlinkat (35) positive + negatives
    // Removing non-empty dir d1 fails with -ENOTEMPTY (-39)
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0xc0), AT_REMOVEDIR]).ret, -39n);
    // Removing dir without AT_REMOVEDIR -> -EISDIR (-21); file with AT_REMOVEDIR -> -ENOTDIR (-20)
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x180), 0n]).ret, -21n);
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x1c0), AT_REMOVEDIR]).ret, -20n);
    // Unknown flag -> -EINVAL (-22)
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x1c0), 0x100n]).ret, -22n);
    // Unlink files and empty subdir cleanly
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x1c0), 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x200), 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x180), AT_REMOVEDIR]).ret, 0n);
    assert.equal(existsSync(join(outputDir, "d1", "d2")), false);

    // 6. Strict sandbox confinement negatives across all T2 syscalls:
    // (a) /fixture mutations all fail with -EROFS (-30)
    writeCStr(mem, base + 0x300, "/fixture/newdir");
    writeCStr(mem, base + 0x340, "/fixture/ro.txt");
    writeCStr(mem, base + 0x380, "/output/stolen.txt");
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base + 0x300), 0o755n]).ret, -30n);
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x340), 0n]).ret, -30n);
    assert.equal(invoke(env, cpu, mem, 45, [BigInt(base + 0x340), 0n]).ret, -30n);
    assert.equal(invoke(env, cpu, mem, 276, [AT_FDCWD, BigInt(base + 0x340), AT_FDCWD, BigInt(base + 0x380), 0n]).ret, -30n);
    assert.equal(readFileSync(join(fixtureDir, "ro.txt"), "utf8"), "readonly-data");

    // (b) /output mount root cannot be unlinked or renamed (-EBUSY = -16)
    writeCStr(mem, base + 0x3c0, "/output");
    writeCStr(mem, base + 0x400, "/output/moved-root");
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x3c0), AT_REMOVEDIR]).ret, -16n);
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x3c0), 0n]).ret, -16n);
    assert.equal(invoke(env, cpu, mem, 38, [AT_FDCWD, BigInt(base + 0x3c0), AT_FDCWD, BigInt(base + 0x400)]).ret, -16n);

    // (c) Symlink targets and intermediate symlink dirs all fail with -EACCES (-13)
    writeCStr(mem, base + 0x440, "/output/sym-file");
    writeCStr(mem, base + 0x480, "/output/sym-dir/escape-dir");
    writeCStr(mem, base + 0x4c0, "/output/sym-dir/outside.txt");
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x440), 0n]).ret, -13n);
    assert.equal(invoke(env, cpu, mem, 45, [BigInt(base + 0x440), 0n]).ret, -13n);
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base + 0x480), 0o755n]).ret, -13n);
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x4c0), 0n]).ret, -13n);
    assert.equal(invoke(env, cpu, mem, 49, [BigInt(base + 0x480)]).ret, -13n);
    assert.equal(readFileSync(outsideFile, "utf8"), "secret-outside");

    // (d) Host path escapes & dot-dot traversal fail with -ENOENT (-2)
    writeCStr(mem, base + 0x500, "/output/../outside.txt");
    writeCStr(mem, base + 0x540, "/etc/hosts");
    assert.equal(invoke(env, cpu, mem, 35, [AT_FDCWD, BigInt(base + 0x500), 0n]).ret, -2n);
    assert.equal(invoke(env, cpu, mem, 45, [BigInt(base + 0x500), 0n]).ret, -2n);
    assert.equal(invoke(env, cpu, mem, 49, [BigInt(base + 0x540)]).ret, -2n);
    // chdir to regular file -> -ENOTDIR (-20)
    assert.equal(invoke(env, cpu, mem, 49, [BigInt(base + 0x340)]).ret, -20n);
    // chdir back to "/" succeeds
    writeCStr(mem, base + 0x580, "/");
    assert.equal(invoke(env, cpu, mem, 49, [BigInt(base + 0x580)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 17, [BigInt(base + 0x80), 64n]).ret, 2n);
    assert.equal(readCStr(mem, base + 0x80, 64), "/");

    // (e) mkdirat enforces OUTPUT_INODE_LIMIT (256)
    let hitEnospc = false;
    for (let i = 0; i < 270; i++) {
      writeCStr(mem, base + 0x600, `/output/cap_${i}`);
      const r = invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base + 0x600), 0o755n]).ret;
      if (r === -28n) {
        hitEnospc = true;
        break;
      }
      assert.equal(r, 0n);
    }
    assert.equal(hitEnospc, true, "mkdirat must enforce the 256-inode output ceiling");
  } finally {
    env.closeAll();
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("arm64-emu T3-ipc: eventfd2, timerfd_*, ppoll, and epoll_* (16-byte AArch64 layout)", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-arm64-t3-"));
  const fixtureDir = join(scratch, "fixture");
  mkdirSync(fixtureDir, { recursive: true });
  writeFileSync(join(fixtureDir, "f.txt"), "abc");

  const parsed = parseDeclaredArm64Syscalls(
    "eventfd2,timerfd_create,timerfd_settime,timerfd_gettime,ppoll,epoll_create1,epoll_ctl,epoll_pwait,epoll_pwait2,pipe2,openat,read,write,pread64,fcntl,nanosleep,close,exit_group",
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, fixtureDir, null);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x10000;
  assert.equal(mem.mapPages(base, 0x4000, PERM_R | PERM_W, true), true);

  try {
    // 1. eventfd2 (19): normal counter + EFD_SEMAPHORE + error cases
    assert.equal(invoke(env, cpu, mem, 19, [0n, 0x10n]).ret, -22n); // invalid flags
    const efd = Number(invoke(env, cpu, mem, 19, [5n, O_NONBLOCK | O_CLOEXEC]).ret);
    assert.ok(efd >= 3);
    // fcntl F_GETFD -> 1 (cloexec)
    assert.equal(invoke(env, cpu, mem, 25, [BigInt(efd), 1n, 0n]).ret, 1n);
    // read with count < 8 -> -EINVAL (-22); pread64 -> -ESPIPE (-29)
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(efd), BigInt(base), 4n]).ret, -22n);
    assert.equal(invoke(env, cpu, mem, 67, [BigInt(efd), BigInt(base), 8n, 0n]).ret, -29n);
    // read returns 5 and resets to 0
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(efd), BigInt(base), 8n]).ret, 8n);
    assert.equal(new DataView(mem.readGuestBytes(base, 8, 8)!.buffer).getBigUint64(0, true), 5n);
    // second read -> -EAGAIN (-11)
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(efd), BigInt(base), 8n]).ret, -11n);
    // write UINT64_MAX -> -EINVAL (-22)
    const u64Buf = new Uint8Array(8);
    new DataView(u64Buf.buffer).setBigUint64(0, 0xffffffffffffffffn, true);
    assert.equal(mem.writeGuestBytes(base + 0x10, u64Buf, 8), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(efd), BigInt(base + 0x10), 8n]).ret, -22n);
    // write 3 + 4 -> read returns 7
    new DataView(u64Buf.buffer).setBigUint64(0, 3n, true);
    assert.equal(mem.writeGuestBytes(base + 0x10, u64Buf, 8), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(efd), BigInt(base + 0x10), 8n]).ret, 8n);
    new DataView(u64Buf.buffer).setBigUint64(0, 4n, true);
    assert.equal(mem.writeGuestBytes(base + 0x10, u64Buf, 8), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(efd), BigInt(base + 0x10), 8n]).ret, 8n);
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(efd), BigInt(base), 8n]).ret, 8n);
    assert.equal(new DataView(mem.readGuestBytes(base, 8, 8)!.buffer).getBigUint64(0, true), 7n);

    // EFD_SEMAPHORE decrements by 1 per read
    const sfd = Number(invoke(env, cpu, mem, 19, [2n, EFD_SEMAPHORE | O_NONBLOCK]).ret);
    assert.ok(sfd >= 3);
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(sfd), BigInt(base), 8n]).ret, 8n);
    assert.equal(new DataView(mem.readGuestBytes(base, 8, 8)!.buffer).getBigUint64(0, true), 1n);
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(sfd), BigInt(base), 8n]).ret, 8n);
    assert.equal(new DataView(mem.readGuestBytes(base, 8, 8)!.buffer).getBigUint64(0, true), 1n);
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(sfd), BigInt(base), 8n]).ret, -11n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(sfd)]).ret, 0n);

    // 2. timerfd_create (85), timerfd_settime (86), timerfd_gettime (87)
    assert.equal(invoke(env, cpu, mem, 85, [99n, 0n]).ret, -22n); // invalid clockid
    assert.equal(invoke(env, cpu, mem, 85, [1n, 0x10n]).ret, -22n); // invalid flags
    const tfd = Number(invoke(env, cpu, mem, 85, [1n, O_CLOEXEC]).ret);
    assert.ok(tfd >= 3);
    // Non-timerfd -> -EINVAL (-22)
    assert.equal(invoke(env, cpu, mem, 87, [1n, BigInt(base + 0x100)]).ret, -22n);
    // Arm periodic timer: interval=10ms, value=10ms
    const itSpec = new Uint8Array(32);
    const itView = new DataView(itSpec.buffer);
    itView.setBigInt64(0, 0n, true);
    itView.setBigInt64(8, 10_000_000n, true); // interval 10 ms
    itView.setBigInt64(16, 0n, true);
    itView.setBigInt64(24, 10_000_000n, true); // initial 10 ms
    assert.equal(mem.writeGuestBytes(base + 0x100, itSpec, 32), true);
    assert.equal(invoke(env, cpu, mem, 86, [BigInt(tfd), 0n, BigInt(base + 0x100), BigInt(base + 0x140)]).ret, 0n);
    // timerfd_gettime reports armed remaining time
    assert.equal(invoke(env, cpu, mem, 87, [BigInt(tfd), BigInt(base + 0x180)]).ret, 0n);
    const curRaw = mem.readGuestBytes(base + 0x180, 32, 32)!;
    const curView = new DataView(curRaw.buffer, curRaw.byteOffset, 32);
    assert.equal(curView.getBigInt64(8, true), 10_000_000n);
    assert.ok(curView.getBigInt64(24, true) > 0n);
    // Advance virtual time by 35ms via nanosleep -> 3 expirations
    const sleep35 = new Uint8Array(16);
    new DataView(sleep35.buffer).setBigInt64(8, 35_000_000n, true);
    assert.equal(mem.writeGuestBytes(base + 0x1c0, sleep35, 16), true);
    assert.equal(invoke(env, cpu, mem, 101, [BigInt(base + 0x1c0), 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(tfd), BigInt(base), 8n]).ret, 8n);
    const ticks = new DataView(mem.readGuestBytes(base, 8, 8)!.buffer).getBigUint64(0, true);
    assert.ok(ticks >= 3n, `expected >= 3 periodic expirations, got ${String(ticks)}`);

    // Re-arm one-shot 15ms timer for ppoll and epoll tests
    itView.setBigInt64(8, 0n, true);
    itView.setBigInt64(24, 15_000_000n, true);
    assert.equal(mem.writeGuestBytes(base + 0x100, itSpec, 32), true);
    assert.equal(invoke(env, cpu, mem, 86, [BigInt(tfd), 0n, BigInt(base + 0x100), 0n]).ret, 0n);

    // 3. ppoll (73): pipe + timerfd + negative fd + invalid fd + timeout
    assert.equal(invoke(env, cpu, mem, 59, [BigInt(base + 0x200), 0n]).ret, 0n);
    const pRaw = mem.readGuestBytes(base + 0x200, 8, 8)!;
    const prfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(0, true);
    const pwfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(4, true);

    const pollBuf = new Uint8Array(32);
    const pv = new DataView(pollBuf.buffer);
    // [0]: pipe read end (not ready yet), [1]: negative fd (ignored), [2]: closed fd 55 (POLLNVAL), [3]: timerfd (15ms)
    pv.setInt32(0, prfd, true); pv.setUint16(4, EPOLLIN, true); pv.setUint16(6, 0, true);
    pv.setInt32(8, -1, true); pv.setUint16(12, EPOLLIN, true); pv.setUint16(14, 0, true);
    pv.setInt32(16, 55, true); pv.setUint16(20, EPOLLIN, true); pv.setUint16(22, 0, true);
    pv.setInt32(24, tfd, true); pv.setUint16(28, EPOLLIN, true); pv.setUint16(30, 0, true);
    assert.equal(mem.writeGuestBytes(base + 0x240, pollBuf, 32), true);
    const zeroTs = new Uint8Array(16);
    assert.equal(mem.writeGuestBytes(base + 0x280, zeroTs, 16), true);
    // Immediate poll sees POLLNVAL on slot 2 -> readyCount == 1
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(base + 0x240), 4n, BigInt(base + 0x280), 0n, 0n]).ret, 1n);
    const pollAfter1 = mem.readGuestBytes(base + 0x240, 32, 32)!;
    const pvAfter1 = new DataView(pollAfter1.buffer, pollAfter1.byteOffset, 32);
    assert.equal(pvAfter1.getUint16(6, true), 0);
    assert.equal(pvAfter1.getUint16(14, true), 0);
    assert.equal(pvAfter1.getUint16(22, true), EPOLLNVAL);

    // Poll just pipe read end + timerfd with 50ms timeout -> timerfd wakes ppoll after ~15ms!
    pv.setInt32(0, prfd, true); pv.setUint16(4, EPOLLIN, true);
    pv.setInt32(8, tfd, true); pv.setUint16(12, EPOLLIN, true);
    assert.equal(mem.writeGuestBytes(base + 0x240, pollBuf, 16), true);
    const tmo50 = new Uint8Array(16);
    new DataView(tmo50.buffer).setBigInt64(8, 50_000_000n, true);
    assert.equal(mem.writeGuestBytes(base + 0x280, tmo50, 16), true);
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(base + 0x240), 2n, BigInt(base + 0x280), 0n, 0n]).ret, 1n);
    const pollAfter2 = mem.readGuestBytes(base + 0x240, 16, 16)!;
    assert.equal(new DataView(pollAfter2.buffer, pollAfter2.byteOffset, 16).getUint16(14, true) & EPOLLIN, EPOLLIN);
    // Drain timerfd
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(tfd), BigInt(base), 8n]).ret, 8n);

    // ppoll negative checks: nfds > 1024 -> -EINVAL; bad sigsetsize -> -EINVAL; infinite wait on empty pipe -> TIMEOUT
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(base + 0x240), 2000n, BigInt(base + 0x280), 0n, 0n]).ret, -22n);
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(base + 0x240), 1n, BigInt(base + 0x280), BigInt(base), 4n]).ret, -22n);
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(base + 0x240), 1n, 0n, 0n, 0n]).status, SYS_RESULT_TIMEOUT);

    // 4. epoll_create1 (20), epoll_ctl (21), epoll_pwait (22), epoll_pwait2 (441)
    assert.equal(invoke(env, cpu, mem, 20, [1n]).ret, -22n); // invalid flags
    const ep1 = Number(invoke(env, cpu, mem, 20, [O_CLOEXEC]).ret);
    const ep2 = Number(invoke(env, cpu, mem, 20, [0n]).ret);
    assert.ok(ep1 >= 3 && ep2 >= 3);

    // Regular file cannot be added to epoll -> -EPERM (-1)
    writeCStr(mem, base + 0x300, "/fixture/f.txt");
    const regFd = Number(invoke(env, cpu, mem, 56, [AT_FDCWD, BigInt(base + 0x300), 0n, 0n]).ret);
    assert.ok(regFd >= 3);
    const evIn = new Uint8Array(16);
    const evView = new DataView(evIn.buffer);
    evView.setUint32(0, EPOLLIN | EPOLLONESHOT, true);
    evView.setUint32(4, 0, true);
    evView.setBigUint64(8, 0x1122334455667788n, true);
    assert.equal(mem.writeGuestBytes(base + 0x340, evIn, 16), true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep1), EPOLL_CTL_ADD, BigInt(regFd), BigInt(base + 0x340)]).ret, -1n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(regFd)]).ret, 0n);

    // Self-add -> -EINVAL (-22); circular nested epoll -> -ELOOP (-40)
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep1), EPOLL_CTL_ADD, BigInt(ep1), BigInt(base + 0x340)]).ret, -22n);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep1), EPOLL_CTL_ADD, BigInt(ep2), BigInt(base + 0x340)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep2), EPOLL_CTL_ADD, BigInt(ep1), BigInt(base + 0x340)]).ret, -40n);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep1), EPOLL_CTL_DEL, BigInt(ep2), 0n]).ret, 0n);

    // Add pipe read end with EPOLLIN | EPOLLONESHOT and 64-bit data tag
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep1), EPOLL_CTL_ADD, BigInt(prfd), BigInt(base + 0x340)]).ret, 0n);
    // Duplicate ADD -> -EEXIST (-17)
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep1), EPOLL_CTL_ADD, BigInt(prfd), BigInt(base + 0x340)]).ret, -17n);

    // Empty pipe: epoll_pwait timeout=0 returns 0; timeout=-1 triggers SYS_RESULT_TIMEOUT
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(ep1), BigInt(base + 0x400), 8n, 0n, 0n, 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(ep1), BigInt(base + 0x400), 8n, -1n, 0n, 0n]).status, SYS_RESULT_TIMEOUT);

    // Write 1 byte to pipe -> epoll_pwait returns 1 with exact 16-byte AArch64 struct epoll_event!
    assert.equal(mem.writeGuestBytes(base + 0x380, new Uint8Array([0x42]), 1), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(pwfd), BigInt(base + 0x380), 1n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(ep1), BigInt(base + 0x400), 8n, 0n, 0n, 0n]).ret, 1n);
    const evOut = mem.readGuestBytes(base + 0x400, 16, 16)!;
    const evOutView = new DataView(evOut.buffer, evOut.byteOffset, 16);
    assert.equal(evOutView.getUint32(0, true) & EPOLLIN, EPOLLIN);
    assert.equal(evOutView.getUint32(4, true), 0);
    assert.equal(evOutView.getBigUint64(8, true), 0x1122334455667788n);

    // EPOLLONESHOT fired -> second wait returns 0 until re-armed via EPOLL_CTL_MOD
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(ep1), BigInt(base + 0x400), 8n, 0n, 0n, 0n]).ret, 0n);
    evView.setUint32(0, EPOLLIN, true);
    evView.setBigUint64(8, 0xdeadbeefcafebaben, true);
    assert.equal(mem.writeGuestBytes(base + 0x340, evIn, 16), true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(ep1), EPOLL_CTL_MOD, BigInt(prfd), BigInt(base + 0x340)]).ret, 0n);
    // Verify epoll_pwait2 (441) with timespec timeout
    assert.equal(invoke(env, cpu, mem, 441, [BigInt(ep1), BigInt(base + 0x400), 8n, BigInt(base + 0x280), 0n, 0n]).ret, 1n);
    const evOut2 = mem.readGuestBytes(base + 0x400, 16, 16)!;
    assert.equal(new DataView(evOut2.buffer, evOut2.byteOffset, 16).getBigUint64(8, true), 0xdeadbeefcafebaben);

    // Closing write end reports EPOLLHUP; closing read end removes watch from epoll
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(pwfd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(ep1), BigInt(base + 0x400), 8n, 0n, 0n, 0n]).ret, 1n);
    const evHup = mem.readGuestBytes(base + 0x400, 16, 16)!;
    assert.equal(new DataView(evHup.buffer, evHup.byteOffset, 16).getUint32(0, true) & EPOLLHUP, EPOLLHUP);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(prfd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(ep1), BigInt(base + 0x400), 8n, 0n, 0n, 0n]).ret, 0n);

    // epoll_pwait2 negative checks: maxevents <= 0 -> -EINVAL; invalid timespec -> -EINVAL; wallDeadlineMs -> TIMEOUT
    assert.equal(invoke(env, cpu, mem, 441, [BigInt(ep1), BigInt(base + 0x400), 0n, 0n, 0n, 0n]).ret, -22n);
    const badTs = new Uint8Array(16);
    new DataView(badTs.buffer).setUint32(8, 1_500_000_000, true);
    assert.equal(mem.writeGuestBytes(base + 0x480, badTs, 16), true);
    assert.equal(invoke(env, cpu, mem, 441, [BigInt(ep1), BigInt(base + 0x400), 4n, BigInt(base + 0x480), 0n, 0n]).ret, -22n);
    env.wallDeadlineMs = Date.now() + env.blockedMs + 20;
    const hugeTs = new Uint8Array(16);
    new DataView(hugeTs.buffer).setBigInt64(0, 10n, true);
    assert.equal(mem.writeGuestBytes(base + 0x490, hugeTs, 16), true);
    assert.equal(invoke(env, cpu, mem, 441, [BigInt(ep1), BigInt(base + 0x400), 4n, BigInt(base + 0x490), 0n, 0n]).status, SYS_RESULT_TIMEOUT);

    // Cleanup remaining fds
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(ep1)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(ep2)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(tfd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(efd)]).ret, 0n);
    assert.equal(EPOLLOUT, 0x004);
  } finally {
    env.closeAll();
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("arm64-emu negative safety gate: forbidden, unavailable, and undeclared syscalls fail closed", () => {
  // 1. All 52 permanently forbidden syscalls fail closed in parseDeclaredArm64Syscalls,
  //    resolveExecutionPolicy, and direct handleSyscall dispatch (SIGSYS / seccomp).
  const allSafeParsed = parseDeclaredArm64Syscalls(
    "umask,gettimeofday,mkdirat,unlinkat,renameat,renameat2,truncate,chdir,eventfd2,timerfd_create,timerfd_settime,timerfd_gettime,ppoll,epoll_create1,epoll_ctl,epoll_pwait,epoll_pwait2,exit_group",
  );
  assert.equal(allSafeParsed.ok, true);
  if (!allSafeParsed.ok) return;

  const env = new Arm64SyscallEnv(allSafeParsed.numbers, new Uint8Array(0), 4096, 4096, null, null);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(1024 * 1024);

  try {
    for (const name of PERMANENTLY_FORBIDDEN_SYSCALLS) {
      const parseRes = parseDeclaredArm64Syscalls(`${name},exit_group`);
      assert.equal(parseRes.ok, false, `forbidden ${name} must be rejected by parseDeclaredArm64Syscalls`);

      const polRes = resolveExecutionPolicy({
        command: "run-elf",
        runner: "arm64-emu",
        arch: "linux-aarch64",
        provedSyscalls: [name, "exit_group"],
        operatorGrants: ["core-ext", "fs-ro", "fs-rw", "ipc", "threads", "net"],
      });
      assert.equal(polRes.ok, false, `forbidden ${name} must be rejected by resolveExecutionPolicy`);
      if (!polRes.ok) {
        assert.equal(polRes.code, "syscall-permanently-forbidden");
      }

      const rec = lookupSyscallCatalog(name);
      if (rec !== null && rec.arm64Nr !== null) {
        const direct = invoke(env, cpu, mem, rec.arm64Nr, []);
        assert.equal(direct.status, SYS_RESULT_SECCOMP, `forbidden ${name} (nr ${rec.arm64Nr}) must trap with seccomp`);
      }
    }

    // 2. Unavailable / excluded syscalls stay fail-closed (mremap, clone, seccomp, symlinkat, linkat, socket)
    for (const unavail of ["mremap", "clone", "seccomp", "sigaltstack", "sysinfo", "symlinkat", "linkat", "socket"]) {
      const parseRes = parseDeclaredArm64Syscalls(`${unavail},exit_group`);
      assert.equal(parseRes.ok, false, `unavailable ${unavail} must fail closed in parseDeclaredArm64Syscalls`);
      const polRes = resolveExecutionPolicy({
        command: "run-elf",
        runner: "arm64-emu",
        arch: "linux-aarch64",
        provedSyscalls: [unavail, "exit_group"],
        operatorGrants: ["core-ext", "fs-ro", "fs-rw", "ipc", "threads", "net"],
      });
      assert.equal(polRes.ok, false, `unavailable ${unavail} must fail closed in resolveExecutionPolicy`);
      if (!polRes.ok) {
        assert.equal(polRes.code, "runner-capability-unavailable");
      }
      const rec = lookupSyscallCatalog(unavail);
      assert.ok(rec !== null && rec.arm64Nr !== null);
      assert.equal(invoke(env, cpu, mem, rec.arm64Nr, []).status, SYS_RESULT_SECCOMP);
    }
  } finally {
    env.closeAll();
  }

  // 3. Default elf-static and leaf profiles do NOT silently admit any of the new T0-ext/T2/T3 syscalls
  for (const profile of ["elf-static", "leaf"]) {
    const parsed = parseDeclaredArm64Syscalls(profile);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const pEnv = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, null, null);
    try {
      for (const nr of [19, 20, 21, 22, 34, 35, 38, 45, 49, 73, 85, 86, 87, 166, 169, 276, 441]) {
        assert.equal(
          invoke(pEnv, cpu, mem, nr, []).status,
          SYS_RESULT_SECCOMP,
          `profile ${profile} must not silently admit syscall nr ${nr}`,
        );
      }
    } finally {
      pEnv.closeAll();
    }
  }

  // 4. resolveExecutionPolicy on arm64-emu requires explicit grants and unlocks new syscalls when granted
  const needsIpc = resolveExecutionPolicy({
    command: "run-elf",
    runner: "arm64-emu",
    arch: "linux-aarch64",
    provedSyscalls: ["epoll_create1", "epoll_ctl", "epoll_pwait", "exit_group"],
    operatorGrants: [],
  });
  assert.equal(needsIpc.ok, false);
  if (!needsIpc.ok) {
    assert.equal(needsIpc.code, "capability-grant-required");
    assert.deepEqual(needsIpc.missingGrants, ["ipc"]);
  }

  const okWithGrants = resolveExecutionPolicy({
    command: "run-elf",
    runner: "arm64-emu",
    arch: "linux-aarch64",
    provedSyscalls: ["gettimeofday", "umask", "mkdirat", "unlinkat", "renameat2", "ppoll", "epoll_create1", "exit_group"],
    operatorGrants: ["core-ext", "fs-rw", "ipc"],
  });
  assert.equal(okWithGrants.ok, true);

  // 5. End-to-end runArm64ElfEmu: hand-authored AArch64 ELF calling umask(0o077) then exit_group(prev)
  // movz x0, #0x3f (0o077) -> e0 07 80 d2
  // movz x8, #166 (umask)  -> c8 14 80 d2
  // svc  #0                -> 01 00 00 d4
  // movz x8, #94 (exit_group) -> c8 0b 80 d2
  // svc  #0                -> 01 00 00 d4
  const umaskElf = arm64Elf({
    codeHex: "e0 07 80 d2  c8 14 80 d2  01 00 00 d4  c8 0b 80 d2  01 00 00 d4",
  });
  const okRun = runArm64ElfEmu({
    elf: umaskElf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "umask,exit_group",
    limits: { timeoutMs: 2000, cpuMs: 1000, rssBytes: 16 * 1024 * 1024, stdoutCap: 4096, stderrCap: 4096 },
    maxCode: 65536,
    maxInput: 65536,
    stackBytes: 65536,
    requireNamespaces: false,
  });
  assert.equal(okRun.error, "");
  assert.equal(okRun.run.ok, true);
  assert.equal(okRun.run.outcome, "exited");
  assert.equal(okRun.run.exit, 0o022);

  // Negative end-to-end: same ELF under elf-static (without umask declared) traps with SIGSYS / seccomp
  const deniedRun = runArm64ElfEmu({
    elf: umaskElf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits: { timeoutMs: 2000, cpuMs: 1000, rssBytes: 16 * 1024 * 1024, stdoutCap: 4096, stderrCap: 4096 },
    maxCode: 65536,
    maxInput: 65536,
    stackBytes: 65536,
    requireNamespaces: false,
  });
  assert.equal(deniedRun.error, "");
  assert.equal(deniedRun.run.ok, false);
  assert.equal(deniedRun.run.outcome, "seccomp");
  assert.equal(deniedRun.run.signal, 31);
  assert.equal(deniedRun.run.signalName, "SIGSYS");
});

test("arm64-emu review regressions: EPOLLET edge-triggering, nested epoll depth, round-robin fairness, and directory rename remapping", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-arm64-reg-"));
  const outputDir = join(scratch, "output");
  mkdirSync(outputDir, { recursive: true });

  const parsed = parseDeclaredArm64Syscalls(
    "mkdirat,renameat,renameat2,chdir,getcwd,openat,read,write,pipe2,dup,ppoll,epoll_create1,epoll_ctl,epoll_pwait,close,exit_group",
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, null, outputDir);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x10000;
  assert.equal(mem.mapPages(base, 0x4000, PERM_R | PERM_W, true), true);

  const EPOLLET = 0x80000000;

  try {
    // 1. EPOLLET delivers once on unchanged/partially-drained pipe, and re-arms on new write / drain / MOD
    assert.equal(invoke(env, cpu, mem, 59, [BigInt(base), 0n]).ret, 0n);
    const pRaw = mem.readGuestBytes(base, 8, 8)!;
    const prfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(0, true);
    const pwfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(4, true);
    const epEt = Number(invoke(env, cpu, mem, 20, [0n]).ret);
    assert.ok(epEt >= 3);

    const evIn = new Uint8Array(16);
    const evInV = new DataView(evIn.buffer);
    evInV.setUint32(0, (EPOLLIN | EPOLLET) >>> 0, true);
    evInV.setBigUint64(8, 0x1001n, true);
    assert.equal(mem.writeGuestBytes(base + 0x20, evIn, 16), true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(epEt), EPOLL_CTL_ADD, BigInt(prfd), BigInt(base + 0x20)]).ret, 0n);

    // Write 4 bytes -> first wait delivers 1, second wait (unchanged) delivers 0
    assert.equal(mem.writeGuestBytes(base + 0x40, Uint8Array.from([1, 2, 3, 4]), 4), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(pwfd), BigInt(base + 0x40), 4n]).ret, 4n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epEt), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epEt), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 0n);

    // Partial read of 2 bytes (2 bytes remain) -> still 0 (no spurious wakeup)
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(prfd), BigInt(base + 0x80), 2n]).ret, 2n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epEt), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 0n);

    // Incoming write of 1 byte -> re-triggers EPOLLET once
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(pwfd), BigInt(base + 0x40), 1n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epEt), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epEt), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 0n);

    // EPOLL_CTL_MOD re-arms ready fd once
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(epEt), EPOLL_CTL_MOD, BigInt(prfd), BigInt(base + 0x20)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epEt), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epEt), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 0n);

    assert.equal(invoke(env, cpu, mem, 57, [BigInt(epEt)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(prfd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(pwfd)]).ret, 0n);

    // 2. Outermost-inward nested epoll depth enforcement and non-discarded readiness at max depth
    const eps: number[] = [];
    for (let i = 0; i < 6; i++) {
      const fd = Number(invoke(env, cpu, mem, 20, [0n]).ret);
      assert.ok(fd >= 3);
      eps.push(fd);
    }
    evInV.setUint32(0, EPOLLIN, true);
    evInV.setBigUint64(8, 0x2000n, true);
    assert.equal(mem.writeGuestBytes(base + 0x20, evIn, 16), true);
    // Add outermost inward: ep0 -> ep1 -> ep2 -> ep3 -> ep4 (4 edges = MAX_EPOLL_NEST_DEPTH)
    for (let i = 0; i < 4; i++) {
      assert.equal(invoke(env, cpu, mem, 21, [BigInt(eps[i]!), EPOLL_CTL_ADD, BigInt(eps[i + 1]!), BigInt(base + 0x20)]).ret, 0n);
    }
    // 5th edge ep4 -> ep5 must be rejected with -ELOOP (-40)
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(eps[4]!), EPOLL_CTL_ADD, BigInt(eps[5]!), BigInt(base + 0x20)]).ret, -40n);
    // dup(ep0) cannot bypass self-add (-EINVAL) or cycle check (-ELOOP)
    const ep0Dup = Number(invoke(env, cpu, mem, 23, [BigInt(eps[0]!)]).ret);
    assert.ok(ep0Dup >= 3);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(eps[0]!), EPOLL_CTL_ADD, BigInt(ep0Dup), BigInt(base + 0x20)]).ret, -22n);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(eps[1]!), EPOLL_CTL_ADD, BigInt(ep0Dup), BigInt(base + 0x20)]).ret, -40n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(ep0Dup)]).ret, 0n);

    // Pipe attached to innermost valid ep4 propagates readiness all the way to ep0 in both epoll_pwait and ppoll
    assert.equal(invoke(env, cpu, mem, 59, [BigInt(base), 0n]).ret, 0n);
    const npRaw = mem.readGuestBytes(base, 8, 8)!;
    const npr = new DataView(npRaw.buffer, npRaw.byteOffset, 8).getInt32(0, true);
    const npw = new DataView(npRaw.buffer, npRaw.byteOffset, 8).getInt32(4, true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(eps[4]!), EPOLL_CTL_ADD, BigInt(npr), BigInt(base + 0x20)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(npw), BigInt(base + 0x40), 1n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(eps[0]!), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 1n);
    const pollEp0 = new Uint8Array(8);
    new DataView(pollEp0.buffer).setInt32(0, eps[0]!, true);
    new DataView(pollEp0.buffer).setUint16(4, EPOLLIN, true);
    assert.equal(mem.writeGuestBytes(base + 0xa0, pollEp0, 8), true);
    assert.equal(mem.writeGuestBytes(base + 0xb0, new Uint8Array(16), 16), true);
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(base + 0xa0), 1n, BigInt(base + 0xb0), 0n, 0n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(npr)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(npw)]).ret, 0n);
    for (const fd of eps) assert.equal(invoke(env, cpu, mem, 57, [BigInt(fd)]).ret, 0n);

    // 3. Round-robin fairness when ready descriptors exceed maxevents
    const epRr = Number(invoke(env, cpu, mem, 20, [0n]).ret);
    const rrPipes: [number, number][] = [];
    for (let i = 0; i < 3; i++) {
      assert.equal(invoke(env, cpu, mem, 59, [BigInt(base), 0n]).ret, 0n);
      const raw = mem.readGuestBytes(base, 8, 8)!;
      const r = new DataView(raw.buffer, raw.byteOffset, 8).getInt32(0, true);
      const w = new DataView(raw.buffer, raw.byteOffset, 8).getInt32(4, true);
      rrPipes.push([r, w]);
      assert.equal(invoke(env, cpu, mem, 64, [BigInt(w), BigInt(base + 0x40), 1n]).ret, 1n);
      evInV.setUint32(0, EPOLLIN, true);
      evInV.setBigUint64(8, BigInt(101 + i), true);
      assert.equal(mem.writeGuestBytes(base + 0x20, evIn, 16), true);
      assert.equal(invoke(env, cpu, mem, 21, [BigInt(epRr), EPOLL_CTL_ADD, BigInt(r), BigInt(base + 0x20)]).ret, 0n);
    }
    const seenTags: bigint[] = [];
    for (let i = 0; i < 3; i++) {
      assert.equal(invoke(env, cpu, mem, 22, [BigInt(epRr), BigInt(base + 0x60), 1n, 0n, 0n, 0n]).ret, 1n);
      const out = mem.readGuestBytes(base + 0x60, 16, 16)!;
      seenTags.push(new DataView(out.buffer, out.byteOffset, 16).getBigUint64(8, true));
    }
    assert.deepEqual(seenTags, [101n, 102n, 103n]);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(epRr)]).ret, 0n);
    for (const [r, w] of rrPipes) {
      assert.equal(invoke(env, cpu, mem, 57, [BigInt(r)]).ret, 0n);
      assert.equal(invoke(env, cpu, mem, 57, [BigInt(w)]).ret, 0n);
    }

    // 4. Directory rename remaps cwdVirtual and open directory descriptors (both rename and RENAME_EXCHANGE)
    writeCStr(mem, base + 0x100, "/output/ren_src");
    writeCStr(mem, base + 0x140, "/output/ren_src/child");
    writeCStr(mem, base + 0x180, "/output/ren_dst");
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base + 0x100), 0o755n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base + 0x140), 0o755n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 49, [BigInt(base + 0x140)]).ret, 0n);
    const dirFd = Number(invoke(env, cpu, mem, 56, [AT_FDCWD, BigInt(base + 0x100), 0x4000n, 0n]).ret);
    assert.ok(dirFd >= 3);

    // Rename /output/ren_src -> /output/ren_dst
    assert.equal(invoke(env, cpu, mem, 38, [AT_FDCWD, BigInt(base + 0x100), AT_FDCWD, BigInt(base + 0x180)]).ret, 0n);
    assert.ok(invoke(env, cpu, mem, 17, [BigInt(base + 0x200), 128n]).ret > 0n);
    assert.equal(readCStr(mem, base + 0x200, 128), "/output/ren_dst/child");

    // Create a replacement directory at /output/ren_src/child; relative ops must still hit /output/ren_dst!
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base + 0x100), 0o755n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 34, [AT_FDCWD, BigInt(base + 0x140), 0o755n]).ret, 0n);
    writeCStr(mem, base + 0x280, "cwd_file.txt");
    const cf = Number(invoke(env, cpu, mem, 56, [AT_FDCWD, BigInt(base + 0x280), BigInt(0x40 | 1), 0o644n]).ret);
    assert.ok(cf >= 3);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(cf)]).ret, 0n);
    assert.equal(existsSync(join(outputDir, "ren_dst", "child", "cwd_file.txt")), true);
    assert.equal(existsSync(join(outputDir, "ren_src", "child", "cwd_file.txt")), false);

    writeCStr(mem, base + 0x2a0, "dfd_file.txt");
    const df = Number(invoke(env, cpu, mem, 56, [BigInt(dirFd), BigInt(base + 0x2a0), BigInt(0x40 | 1), 0o644n]).ret);
    assert.ok(df >= 3);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(df)]).ret, 0n);
    assert.equal(existsSync(join(outputDir, "ren_dst", "dfd_file.txt")), true);
    assert.equal(existsSync(join(outputDir, "ren_src", "dfd_file.txt")), false);

    // RENAME_EXCHANGE swaps /output/ren_dst and /output/ren_src -> cwd and dirFd follow to /output/ren_src
    assert.equal(
      invoke(env, cpu, mem, 276, [AT_FDCWD, BigInt(base + 0x180), AT_FDCWD, BigInt(base + 0x100), RENAME_EXCHANGE]).ret,
      0n,
    );
    assert.ok(invoke(env, cpu, mem, 17, [BigInt(base + 0x200), 128n]).ret > 0n);
    assert.equal(readCStr(mem, base + 0x200, 128), "/output/ren_src/child");
    writeCStr(mem, base + 0x2c0, "after_xchg.txt");
    const xf = Number(invoke(env, cpu, mem, 56, [BigInt(dirFd), BigInt(base + 0x2c0), BigInt(0x40 | 1), 0o644n]).ret);
    assert.ok(xf >= 3);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(xf)]).ret, 0n);
    assert.equal(existsSync(join(outputDir, "ren_src", "after_xchg.txt")), true);
    assert.equal(existsSync(join(outputDir, "ren_dst", "after_xchg.txt")), false);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(dirFd)]).ret, 0n);
  } finally {
    env.closeAll();
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("arm64-emu security regression: dense acyclic epoll DAG repeated 1024x in ppoll finishes quickly via memoization", () => {
  const parsed = parseDeclaredArm64Syscalls("pipe2,write,ppoll,epoll_create1,epoll_ctl,epoll_pwait,close,exit_group");
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, null, null);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x10000;
  assert.equal(mem.mapPages(base, 0x6000, PERM_R | PERM_W, true), true);

  try {
    // Build a 5-level dense DAG (depth 4 = MAX_EPOLL_NEST_DEPTH):
    // root -> 14 L1 -> 14 L2 -> 14 L3 -> 14 L4 -> empty pipe (14^4 = 38,416 paths x 1024 ppoll slots = 39M+ unmemoized)
    assert.equal(invoke(env, cpu, mem, 59, [BigInt(base), 0n]).ret, 0n);
    const pRaw = mem.readGuestBytes(base, 8, 8)!;
    const prfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(0, true);
    const pwfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(4, true);

    const rootEp = Number(invoke(env, cpu, mem, 20, [0n]).ret);
    assert.ok(rootEp >= 3);
    const layers: number[][] = [];
    for (let l = 0; l < 4; l++) {
      const layer: number[] = [];
      for (let i = 0; i < 14; i++) {
        const fd = Number(invoke(env, cpu, mem, 20, [0n]).ret);
        assert.ok(fd >= 3);
        layer.push(fd);
      }
      layers.push(layer);
    }

    const ev = new Uint8Array(16);
    new DataView(ev.buffer).setUint32(0, EPOLLIN, true);
    assert.equal(mem.writeGuestBytes(base + 0x20, ev, 16), true);

    // Connect root -> L0 -> L1 -> L2 -> L3 -> pipe
    for (const fd of layers[0]!) {
      assert.equal(invoke(env, cpu, mem, 21, [BigInt(rootEp), EPOLL_CTL_ADD, BigInt(fd), BigInt(base + 0x20)]).ret, 0n);
    }
    for (let l = 0; l < 3; l++) {
      for (const parent of layers[l]!) {
        for (const child of layers[l + 1]!) {
          assert.equal(invoke(env, cpu, mem, 21, [BigInt(parent), EPOLL_CTL_ADD, BigInt(child), BigInt(base + 0x20)]).ret, 0n);
        }
      }
    }
    for (const leaf of layers[3]!) {
      assert.equal(invoke(env, cpu, mem, 21, [BigInt(leaf), EPOLL_CTL_ADD, BigInt(prfd), BigInt(base + 0x20)]).ret, 0n);
    }

    // List rootEp 1,024 times in ppoll with 0ms timeout
    const pollArrAddr = base + 0x1000;
    const pollBuf = new Uint8Array(1024 * 8);
    const pollView = new DataView(pollBuf.buffer);
    for (let i = 0; i < 1024; i++) {
      pollView.setInt32(i * 8, rootEp, true);
      pollView.setUint16(i * 8 + 4, EPOLLIN, true);
      pollView.setUint16(i * 8 + 6, 0, true);
    }
    assert.equal(mem.writeGuestBytes(pollArrAddr, pollBuf, pollBuf.length), true);
    assert.equal(mem.writeGuestBytes(base + 0x40, new Uint8Array(16), 16), true);

    const t0 = performance.now();
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(pollArrAddr), 1024n, BigInt(base + 0x40), 0n, 0n]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(rootEp), BigInt(base + 0x100), 16n, 0n, 0n, 0n]).ret, 0n);
    // Now make the leaf pipe ready -> all 1024 ppoll entries report POLLIN quickly
    assert.equal(mem.writeGuestBytes(base + 0x80, new Uint8Array([0x5a]), 1), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(pwfd), BigInt(base + 0x80), 1n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 73, [BigInt(pollArrAddr), 1024n, BigInt(base + 0x40), 0n, 0n]).ret, 1024n);
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 250, `memoized dense epoll DAG ppoll took too long: ${elapsedMs.toFixed(1)}ms`);
  } finally {
    env.closeAll();
  }
});

test("arm64-emu EPOLLET regressions: unread timerfd honors timeout without extra periodic edges, and outer EPOLLET sees inner epoll_ctl", () => {
  const parsed = parseDeclaredArm64Syscalls(
    "timerfd_create,timerfd_settime,pipe2,read,write,epoll_create1,epoll_ctl,epoll_pwait,close,exit_group",
  );
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const env = new Arm64SyscallEnv(parsed.numbers, new Uint8Array(0), 4096, 4096, null, null);
  const cpu = new Arm64Cpu();
  const mem = new EmuMemory(4 * 1024 * 1024);
  const base = 0x10000;
  assert.equal(mem.mapPages(base, 0x2000, PERM_R | PERM_W, true), true);

  const EPOLLET = 0x80000000;

  try {
    // 1. Periodic timerfd watched with EPOLLET without read()
    const tfd = Number(invoke(env, cpu, mem, 85, [1n, 0n]).ret);
    const epT = Number(invoke(env, cpu, mem, 20, [0n]).ret);
    assert.ok(tfd >= 3 && epT >= 3);

    const ev = new Uint8Array(16);
    const evV = new DataView(ev.buffer);
    evV.setUint32(0, (EPOLLIN | EPOLLET) >>> 0, true);
    evV.setBigUint64(8, 0x3001n, true);
    assert.equal(mem.writeGuestBytes(base, ev, 16), true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(epT), EPOLL_CTL_ADD, BigInt(tfd), BigInt(base)]).ret, 0n);

    // Arm periodic 10ms timer (interval=10ms, initial=10ms)
    const it = new Uint8Array(32);
    const itV = new DataView(it.buffer);
    itV.setBigInt64(8, 10_000_000n, true);
    itV.setBigInt64(24, 10_000_000n, true);
    assert.equal(mem.writeGuestBytes(base + 0x20, it, 32), true);
    assert.equal(invoke(env, cpu, mem, 86, [BigInt(tfd), 0n, BigInt(base + 0x20), 0n]).ret, 0n);

    // First wait wakes on initial 10ms expiration
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epT), BigInt(base + 0x60), 4n, 50n, 0n, 0n]).ret, 1n);

    // Without read(tfd): subsequent wait with timeout=35 must honor the full 35ms timeout and return 0
    // (no immediate return and no extra periodic edges at 20ms/30ms/40ms while unread)
    const blockedBefore = env.blockedMs;
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epT), BigInt(base + 0x60), 4n, 35n, 0n, 0n]).ret, 0n);
    assert.equal(env.blockedMs - blockedBefore, 35);

    // Infinite wait on unread EPOLLET timerfd times out rather than spinning
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epT), BigInt(base + 0x60), 4n, -1n, 0n, 0n]).status, SYS_RESULT_TIMEOUT);

    // Now read(tfd) drains accumulated periodic ticks (>= 4) and re-enables next 0 -> >0 edge
    assert.equal(invoke(env, cpu, mem, 63, [BigInt(tfd), BigInt(base + 0x100), 8n]).ret, 8n);
    const ticks = new DataView(mem.readGuestBytes(base + 0x100, 8, 8)!.buffer).getBigUint64(0, true);
    assert.ok(ticks >= 4n, `expected >= 4 accumulated ticks, got ${String(ticks)}`);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epT), BigInt(base + 0x60), 4n, 20n, 0n, 0n]).ret, 1n);

    assert.equal(invoke(env, cpu, mem, 57, [BigInt(epT)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(tfd)]).ret, 0n);

    // 2. Outer EPOLLET watch notices newly ready descriptor added to inner epoll via epoll_ctl
    const epOuter = Number(invoke(env, cpu, mem, 20, [0n]).ret);
    const epInner = Number(invoke(env, cpu, mem, 20, [0n]).ret);
    assert.equal(invoke(env, cpu, mem, 59, [BigInt(base + 0x120), 0n]).ret, 0n);
    const pRaw = mem.readGuestBytes(base + 0x120, 8, 8)!;
    const prfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(0, true);
    const pwfd = new DataView(pRaw.buffer, pRaw.byteOffset, 8).getInt32(4, true);

    assert.equal(mem.writeGuestBytes(base + 0x140, new Uint8Array([0x7f]), 1), true);
    assert.equal(invoke(env, cpu, mem, 64, [BigInt(pwfd), BigInt(base + 0x140), 1n]).ret, 1n);

    evV.setUint32(0, EPOLLIN, true);
    evV.setBigUint64(8, 0x4001n, true);
    assert.equal(mem.writeGuestBytes(base, ev, 16), true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(epInner), EPOLL_CTL_ADD, BigInt(prfd), BigInt(base)]).ret, 0n);

    evV.setUint32(0, (EPOLLIN | EPOLLET) >>> 0, true);
    evV.setBigUint64(8, 0x4002n, true);
    assert.equal(mem.writeGuestBytes(base, ev, 16), true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(epOuter), EPOLL_CTL_ADD, BigInt(epInner), BigInt(base)]).ret, 0n);

    // First wait delivers epInner once; second wait returns 0
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epOuter), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epOuter), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 0n);

    // Adding already-ready stdout (fd 1, EPOLLOUT) to epInner bumps ctlVersion -> wakes outer EPOLLET watch
    evV.setUint32(0, EPOLLOUT, true);
    evV.setBigUint64(8, 0x4003n, true);
    assert.equal(mem.writeGuestBytes(base, ev, 16), true);
    assert.equal(invoke(env, cpu, mem, 21, [BigInt(epInner), EPOLL_CTL_ADD, 1n, BigInt(base)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epOuter), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 1n);
    assert.equal(invoke(env, cpu, mem, 22, [BigInt(epOuter), BigInt(base + 0x60), 4n, 0n, 0n, 0n]).ret, 0n);

    assert.equal(invoke(env, cpu, mem, 57, [BigInt(epOuter)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(epInner)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(prfd)]).ret, 0n);
    assert.equal(invoke(env, cpu, mem, 57, [BigInt(pwfd)]).ret, 0n);
  } finally {
    env.closeAll();
  }
});
