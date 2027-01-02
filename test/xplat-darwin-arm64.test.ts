import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import {
  DARWIN_ARM64_LAYOUT,
  DARWIN_ARM64_SHIM_CHUNKS,
  DARWIN_MAX_THUNK_BYTES,
  DARWIN_MAX_TOTAL_SHIM_BYTES,
  HOST_ACTIVE_SLOT_COUNT,
  HOST_ERRNO,
  HOST_OPEN_FLAGS,
  HOST_POLL_EVENTS,
  HOST_POLL_OP,
  HOST_SEEK_WHENCE,
  HOST_UNLINK_FLAGS,
  PORTABLE_CAT_ARM64,
  PORTABLE_ECHO_ARM64,
  auditDarwinShimBudget,
  packDarwinArm64PortableMachO,
  parseArm64PilotBytes,
  parseDarwinShimChunkBytes,
  slotOffset,
  validatePortableReceipt,
  verifyDarwinArm64MachORederivation,
} from "../src/xplat/index.ts";

const CAN_RUN_DARWIN_ARM64 = process.platform === "darwin" && process.arch === "arm64";

function le32(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

function armBl(pc: number, target: number): number[] {
  const imm26 = ((target - pc) >> 2) & 0x03ffffff;
  return le32((0x94000000 | imm26) >>> 0);
}

function armMovZ(rd: number, imm16: number, shift: 0 | 16 | 32 | 48 = 0): number[] {
  return le32((0xd2800000 | ((shift / 16) << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0);
}

function armMovReg(rd: number, rm: number): number[] {
  return le32((0xaa0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0);
}

function armAddImm(rd: number, rn: number, imm12: number): number[] {
  return le32((0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
}

function armCmpImm(rn: number, imm12: number): number[] {
  return le32((0xf100001f | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5)) >>> 0);
}

function armSubReg(rd: number, rn: number, rm: number): number[] {
  return le32((0xcb000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
}

function armBcond(cond: number, byteDelta: number): number[] {
  const imm19 = (byteDelta >> 2) & 0x7ffff;
  return le32((0x54000000 | (imm19 << 5) | (cond & 0xf)) >>> 0);
}

function armLdrU64(rt: number, rn: number, byteOff: number): number[] {
  return le32((0xf9400000 | (((byteOff >> 3) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

function armStrU64(rt: number, rn: number, byteOff: number): number[] {
  return le32((0xf9000000 | (((byteOff >> 3) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

function armStrB(rt: number, rn: number, byteOff: number): number[] {
  return le32((0x39000000 | ((byteOff & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

function armLdrU32(rt: number, rn: number, byteOff: number): number[] {
  return le32((0xb9400000 | (((byteOff >> 2) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

function armStrU32(rt: number, rn: number, byteOff: number): number[] {
  return le32((0xb9000000 | (((byteOff >> 2) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

const COND_NE = 0x1;
const COND_LT = 0xb;

function emitAsciiStore(code: number[], baseReg: number, offset: number, text: string): void {
  for (let i = 0; i < text.length; i++) {
    code.push(...armMovZ(9, text.charCodeAt(i)));
    code.push(...armStrB(9, baseReg, offset + i));
  }
}

export function buildDarwinCoreConformanceCore(): { readonly bytes: number[]; readonly slots: string[] } {
  const code: number[] = [];
  const fails: number[] = [];
  code.push(...armLdrU64(19, 0, 40)); // x19 = scratch_ptr

  // host_sys_info(x19, 64) == 14 ("darwin aarch64")
  code.push(...armMovReg(0, 19), ...armMovZ(1, 64));
  code.push(...armBl(code.length, slotOffset(10)));
  code.push(...armCmpImm(0, 14));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  // write sys_info to stdout
  code.push(...armMovZ(0, 1), ...armMovReg(1, 19), ...armMovZ(2, 14));
  code.push(...armBl(code.length, slotOffset(2)));

  // host_user_name(x19 + 64, 32) == 4 ("user")
  code.push(...armAddImm(0, 19, 64), ...armMovZ(1, 32));
  code.push(...armBl(code.length, slotOffset(11)));
  code.push(...armCmpImm(0, 4));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  // host_clock_mono_ns -> x20; host_sleep_ns(1_000_000 = 1 ms); host_clock_mono_ns -> x0; assert x0 > x20
  code.push(...armBl(code.length, slotOffset(6)));
  code.push(...armMovReg(20, 0));
  code.push(...armMovZ(0, 0x0010, 16)); // 0x100000 (~1.05 ms)
  code.push(...armBl(code.length, slotOffset(8)));
  code.push(...armBl(code.length, slotOffset(6)));
  code.push(...armSubReg(0, 0, 20));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));

  // host_get_random(x19 + 128, 16) == 16
  code.push(...armAddImm(0, 19, 128), ...armMovZ(1, 16));
  code.push(...armBl(code.length, slotOffset(9)));
  code.push(...armCmpImm(0, 16));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  // host_mem_alloc(16384) -> x21; store/reload; host_mem_free(x21, 16384) == 0
  code.push(...armMovZ(0, 16384));
  code.push(...armBl(code.length, slotOffset(4)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));
  code.push(...armMovReg(21, 0));
  code.push(...armMovZ(1, 0x55));
  code.push(...armStrU64(1, 21, 0));
  code.push(...armLdrU64(2, 21, 0));
  code.push(...armCmpImm(2, 0x55));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armMovReg(0, 21), ...armMovZ(1, 16384));
  code.push(...armBl(code.length, slotOffset(5)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  code.push(...armMovZ(0, 0));
  code.push(...armBl(code.length, slotOffset(0)));
  const failOff = code.length;
  code.push(...armMovZ(0, 77));
  code.push(...armBl(code.length, slotOffset(0)));
  for (const p of fails) {
    const cond = code[p]! & 0xf;
    const patched = armBcond(cond, failOff - p);
    for (let k = 0; k < 4; k++) code[p + k] = patched[k]!;
  }
  return {
    bytes: code,
    slots: [
      "host_exit",
      "host_write",
      "host_mem_alloc",
      "host_mem_free",
      "host_clock_mono_ns",
      "host_sleep_ns",
      "host_get_random",
      "host_sys_info",
      "host_user_name",
    ],
  };
}

export function buildDarwinFsConformanceCore(): { readonly bytes: number[]; readonly slots: string[] } {
  const code: number[] = [];
  const fails: number[] = [];
  code.push(...armLdrU64(19, 0, 40)); // scratch
  emitAsciiStore(code, 19, 0, "sub");
  emitAsciiStore(code, 19, 16, "sub/a.txt");
  emitAsciiStore(code, 19, 32, "sub/b.txt");
  emitAsciiStore(code, 19, 48, "HELLO");

  // mkdir("sub", 0755)
  code.push(...armMovReg(0, 19), ...armMovZ(1, 3), ...armMovZ(2, 0o755));
  code.push(...armBl(code.length, slotOffset(18)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  // open("sub/a.txt", RDWR|CREAT|TRUNC, 0644) -> x20
  code.push(
    ...armAddImm(0, 19, 16),
    ...armMovZ(1, 9),
    ...armMovZ(2, HOST_OPEN_FLAGS.RDWR | HOST_OPEN_FLAGS.CREAT | HOST_OPEN_FLAGS.TRUNC),
    ...armMovZ(3, 0o644),
  );
  code.push(...armBl(code.length, slotOffset(12)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));
  code.push(...armMovReg(20, 0));

  // write("HELLO", 5) -> fstat size == 5 -> seek(-1, END) == 4 -> read 1 byte ('O') -> stdout
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 48), ...armMovZ(2, 5));
  code.push(...armBl(code.length, slotOffset(2)));
  code.push(...armCmpImm(0, 5));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 128));
  code.push(...armBl(code.length, slotOffset(14)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armLdrU64(1, 19, 128));
  code.push(...armCmpImm(1, 5));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  code.push(...armMovReg(0, 20), ...armMovZ(1, 0), ...armMovZ(2, HOST_SEEK_WHENCE.SET));
  code.push(...armBl(code.length, slotOffset(25)));
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 64), ...armMovZ(2, 5));
  code.push(...armBl(code.length, slotOffset(1)));
  code.push(...armCmpImm(0, 5));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armMovZ(0, 1), ...armAddImm(1, 19, 64), ...armMovZ(2, 5));
  code.push(...armBl(code.length, slotOffset(2)));

  // close(x20) -> stale read(x20) == -EBADF (-9)
  code.push(...armMovReg(0, 20));
  code.push(...armBl(code.length, slotOffset(3)));
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 64), ...armMovZ(2, 5));
  code.push(...armBl(code.length, slotOffset(1)));
  code.push(...armAddImm(0, 0, -HOST_ERRNO.EBADF));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  // getcwd(scratch+256, 256) > 0
  code.push(...armAddImm(0, 19, 256), ...armMovZ(1, 256));
  code.push(...armBl(code.length, slotOffset(23)));
  code.push(...armCmpImm(0, 1));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));

  // host_dir_read zero-length / undersized buffer safety:
  // open dir "sub", plant 8-byte canary 0x0000cafe0000babe at scratch+320, call host_dir_read(dh, scratch+320, 0)
  // AND host_dir_read(dh, scratch+320, 1) -> BOTH must return -ERANGE (-34) and leave canary 100% untouched!
  code.push(...armMovReg(0, 19), ...armMovZ(1, 3));
  code.push(...armBl(code.length, slotOffset(15))); // host_dir_open("sub") -> x21
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));
  code.push(...armMovReg(21, 0));
  code.push(...armMovZ(9, 0xbabe, 0));
  code.push(...le32((0xf2a00000 | (0xcafe << 5) | 9) >>> 0)); // movk x9, #0xcafe, lsl #16
  code.push(...armStrU64(9, 19, 320));
  // Call host_dir_read(x21, scratch+320, 0) -> must return -ERANGE (-34) and write 0 bytes!
  code.push(...armMovReg(0, 21), ...armAddImm(1, 19, 320), ...armMovZ(2, 0));
  code.push(...armBl(code.length, slotOffset(16)));
  code.push(...armAddImm(0, 0, -HOST_ERRNO.ERANGE));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  // Verify canary untouched after len=0
  code.push(...armLdrU64(10, 19, 320));
  code.push(...armMovZ(9, 0xbabe, 0));
  code.push(...le32((0xf2a00000 | (0xcafe << 5) | 9) >>> 0));
  code.push(...le32((0xeb09015f) >>> 0)); // cmp x10, x9
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  // Call host_dir_read(x21, scratch+320, 1) -> must also return -ERANGE (-34) and leave canary untouched!
  code.push(...armMovReg(0, 21), ...armAddImm(1, 19, 320), ...armMovZ(2, 1));
  code.push(...armBl(code.length, slotOffset(16)));
  code.push(...armAddImm(0, 0, -HOST_ERRNO.ERANGE));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armLdrU64(10, 19, 320));
  code.push(...armMovZ(9, 0xbabe, 0));
  code.push(...le32((0xf2a00000 | (0xcafe << 5) | 9) >>> 0));
  code.push(...le32((0xeb09015f) >>> 0)); // cmp x10, x9
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  // Close directory handle cleanly
  code.push(...armMovReg(0, 21));
  code.push(...armBl(code.length, slotOffset(17)));

  // rename("sub/a.txt", "sub/b.txt") -> verify rmdir("sub") while nonempty returns canonical HOST_ERRNO.ENOTEMPTY (-39)!
  code.push(...armAddImm(0, 19, 16), ...armMovZ(1, 9), ...armAddImm(2, 19, 32), ...armMovZ(3, 9));
  code.push(...armBl(code.length, slotOffset(20)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armMovReg(0, 19), ...armMovZ(1, 3), ...armMovZ(2, HOST_UNLINK_FLAGS.RMDIR));
  code.push(...armBl(code.length, slotOffset(19)));
  code.push(...armAddImm(0, 0, -HOST_ERRNO.ENOTEMPTY)); // x0 + 39 == 0 iff canonical -ENOTEMPTY (-39), not Darwin -66!
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  // Now unlink("sub/b.txt") -> rmdir("sub") succeeds (0)
  code.push(...armAddImm(0, 19, 32), ...armMovZ(1, 9), ...armMovZ(2, 0));
  code.push(...armBl(code.length, slotOffset(19)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armMovReg(0, 19), ...armMovZ(1, 3), ...armMovZ(2, HOST_UNLINK_FLAGS.RMDIR));
  code.push(...armBl(code.length, slotOffset(19)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  code.push(...armMovZ(0, 0));
  code.push(...armBl(code.length, slotOffset(0)));
  const failOff = code.length;
  code.push(...armMovZ(0, 88));
  code.push(...armBl(code.length, slotOffset(0)));
  for (const p of fails) {
    const cond = code[p]! & 0xf;
    const patched = armBcond(cond, failOff - p);
    for (let k = 0; k < 4; k++) code[p + k] = patched[k]!;
  }
  return {
    bytes: code,
    slots: [
      "host_exit",
      "host_read",
      "host_write",
      "host_close",
      "host_open",
      "host_fstat",
      "host_dir_open",
      "host_dir_read",
      "host_dir_close",
      "host_mkdir",
      "host_unlink",
      "host_rename",
      "host_getcwd",
      "host_seek",
    ],
  };
}

export function buildDarwinNetConformanceCore(port: number): { readonly bytes: number[]; readonly slots: string[] } {
  const code: number[] = [];
  const fails: number[] = [];
  code.push(...armLdrU64(19, 0, 40)); // scratch
  emitAsciiStore(code, 19, 0, "PING");
  // Store 127.0.0.1 (0x0100007f LE) at scratch + 64
  code.push(...armMovZ(9, 0x007f, 0));
  code.push(...le32((0xf2a00000 | (0x0100 << 5) | 9) >>> 0)); // movk x9, #0x0100, lsl #16
  code.push(...armStrU32(9, 19, 64));

  // listen_h = host_tcp_listen(scratch+64, port, 8) -> x20
  code.push(...armAddImm(0, 19, 64), ...armMovZ(1, port), ...armMovZ(2, 8));
  code.push(...armBl(code.length, slotOffset(26)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));
  code.push(...armMovReg(20, 0));

  // cli_h = host_tcp_connect(scratch+64, port) -> x21
  code.push(...armAddImm(0, 19, 64), ...armMovZ(1, port));
  code.push(...armBl(code.length, slotOffset(28)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));
  code.push(...armMovReg(21, 0));

  // kqueue poll: create -> ctl ADD listen_h IN tag=777 -> poll_wait == 1 && tag == 777
  code.push(...armBl(code.length, slotOffset(30)));
  code.push(...armMovReg(22, 0));
  code.push(
    ...armMovReg(0, 22),
    ...armMovZ(1, HOST_POLL_OP.ADD),
    ...armMovReg(2, 20),
    ...armMovZ(3, HOST_POLL_EVENTS.IN),
    ...armMovZ(4, 777),
  );
  code.push(...armBl(code.length, slotOffset(31)));
  code.push(...armMovReg(0, 22), ...armAddImm(1, 19, 128), ...armMovZ(2, 4), ...armMovZ(3, 1000));
  code.push(...armBl(code.length, slotOffset(32)));
  code.push(...armCmpImm(0, 1));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armLdrU32(1, 19, 128));
  code.push(...armCmpImm(1, 777));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  // srv_h = host_tcp_accept(listen_h) -> x23
  code.push(...armMovReg(0, 20));
  code.push(...armBl(code.length, slotOffset(27)));
  code.push(...armCmpImm(0, 0));
  fails.push(code.length);
  code.push(...armBcond(COND_LT, 0));
  code.push(...armMovReg(23, 0));

  // Verify HOST_POLL_EVENTS.OUT (4) registration & write-readiness notification on connected cli_h (tag=888):
  // Delete listen_h first so only cli_h OUT event fires!
  code.push(
    ...armMovReg(0, 22),
    ...armMovZ(1, HOST_POLL_OP.DEL),
    ...armMovReg(2, 20),
    ...armMovZ(3, HOST_POLL_EVENTS.IN),
    ...armMovZ(4, 777),
  );
  code.push(...armBl(code.length, slotOffset(31)));
  code.push(
    ...armMovReg(0, 22),
    ...armMovZ(1, HOST_POLL_OP.ADD),
    ...armMovReg(2, 21),
    ...armMovZ(3, HOST_POLL_EVENTS.OUT),
    ...armMovZ(4, 888),
  );
  code.push(...armBl(code.length, slotOffset(31)));
  code.push(...armMovReg(0, 22), ...armAddImm(1, 19, 128), ...armMovZ(2, 4), ...armMovZ(3, 1000));
  code.push(...armBl(code.length, slotOffset(32)));
  code.push(...armCmpImm(0, 1));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armLdrU32(1, 19, 128)); // tag == 888
  code.push(...armCmpImm(1, 888));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armLdrU32(1, 19, 132)); // events == HOST_POLL_EVENTS.OUT (4), NOT 2!
  code.push(...armCmpImm(1, HOST_POLL_EVENTS.OUT));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));

  // write(cli_h, "PING", 4), poll srv_h for IN (srv_h is non-blocking per host-abi-v1),
  // then read(srv_h, scratch+32, 4) -> stdout
  code.push(
    ...armMovReg(0, 22),
    ...armMovZ(1, HOST_POLL_OP.DEL),
    ...armMovReg(2, 21),
    ...armMovZ(3, HOST_POLL_EVENTS.OUT),
    ...armMovZ(4, 888),
  );
  code.push(...armBl(code.length, slotOffset(31)));
  code.push(
    ...armMovReg(0, 22),
    ...armMovZ(1, HOST_POLL_OP.ADD),
    ...armMovReg(2, 23),
    ...armMovZ(3, HOST_POLL_EVENTS.IN),
    ...armMovZ(4, 999),
  );
  code.push(...armBl(code.length, slotOffset(31)));
  code.push(...armMovReg(0, 21), ...armMovReg(1, 19), ...armMovZ(2, 4));
  code.push(...armBl(code.length, slotOffset(2)));
  code.push(...armMovReg(0, 22), ...armAddImm(1, 19, 128), ...armMovZ(2, 4), ...armMovZ(3, 1000));
  code.push(...armBl(code.length, slotOffset(32)));
  code.push(...armCmpImm(0, 1));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armLdrU32(1, 19, 128)); // tag == 999
  code.push(...armCmpImm(1, 999));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armMovReg(0, 23), ...armAddImm(1, 19, 32), ...armMovZ(2, 4));
  code.push(...armBl(code.length, slotOffset(1)));
  code.push(...armCmpImm(0, 4));
  fails.push(code.length);
  code.push(...armBcond(COND_NE, 0));
  code.push(...armMovZ(0, 1), ...armAddImm(1, 19, 32), ...armMovZ(2, 4));
  code.push(...armBl(code.length, slotOffset(2)));

  code.push(...armMovZ(0, 0));
  code.push(...armBl(code.length, slotOffset(0)));
  const failOff = code.length;
  code.push(...armMovZ(0, 99));
  code.push(...armBl(code.length, slotOffset(0)));
  for (const p of fails) {
    const cond = code[p]! & 0xf;
    const patched = armBcond(cond, failOff - p);
    for (let k = 0; k < 4; k++) code[p + k] = patched[k]!;
  }
  return {
    bytes: code,
    slots: [
      "host_exit",
      "host_read",
      "host_write",
      "host_tcp_listen",
      "host_tcp_accept",
      "host_tcp_connect",
      "host_poll_create",
      "host_poll_ctl",
      "host_poll_wait",
    ],
  };
}

test("Darwin AArch64 audited host shim obeys hard byte ceilings (<=128 B/thunk, <=3584 B total), covers all 33 slots, and decodes cleanly", () => {
  const budget = auditDarwinShimBudget();
  assert.equal(budget.withinBudget, true, JSON.stringify(budget));
  assert.ok(budget.maxThunkBytes <= DARWIN_MAX_THUNK_BYTES);
  assert.ok(budget.totalAuditedBytes <= DARWIN_MAX_TOTAL_SHIM_BYTES);

  const coveredSlots = new Set<number>();
  for (let i = 0; i < DARWIN_ARM64_SHIM_CHUNKS.length; i++) {
    const c = DARWIN_ARM64_SHIM_CHUNKS[i]!;
    if (c.slotIndex >= 0) coveredSlots.add(c.slotIndex);
    const bytes = parseDarwinShimChunkBytes(c);
    assert.ok(bytes.length > 0 && bytes.length <= DARWIN_MAX_THUNK_BYTES, `${c.name}: ${String(bytes.length)} B`);
    assert.ok(c.va >= DARWIN_ARM64_LAYOUT.shimBaseVa && c.va + bytes.length <= 0x2000, `${c.name} out of single 4 KiB page`);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${c.name} decodeArm64Leaf failed: ${dec.ok ? "" : dec.message}`);
    if (!dec.ok) continue;
    for (const cur of dec.insns) {
      assert.ok(
        !(cur.branchKind === "jmp" && cur.branchTarget === null),
        `${c.name} contains indirect branch`,
      );
      for (const r of [...cur.readsRegs, ...cur.writesRegs]) {
        assert.notEqual(r, "x18", `${c.name} touches platform register x18`);
      }
    }
  }
  assert.equal(coveredSlots.size, HOST_ACTIVE_SLOT_COUNT);

  // Static check: host_dir_read guards len==0 (`cbz x2`) before any subtraction/underflow.
  const dirReadChunk = DARWIN_ARM64_SHIM_CHUNKS.find((c) => c.name === "host_dir_read")!;
  const copyCstrChunk = DARWIN_ARM64_SHIM_CHUNKS.find((c) => c.name === "copy_cstr_out")!;
  const erangeVa = copyCstrChunk.va + parseDarwinShimChunkBytes(copyCstrChunk).length - 8;
  const dirReadDec = decodeArm64Leaf(parseDarwinShimChunkBytes(dirReadChunk));
  assert.equal(dirReadDec.ok, true);
  if (dirReadDec.ok) {
    assert.equal(dirReadDec.insns[0]!.opName, "cbz");
    assert.ok(dirReadDec.insns[0]!.readsRegs.includes("x2"));
    assert.equal(dirReadChunk.va + (dirReadDec.insns[0]!.branchTarget as number), erangeVa);
  }

  // Static check (PRRT_kwDOSejWrM7I0m11): check_bsd_err + check_bsd_err2 map all 8 differing Darwin errnos
  // (35->-11, 48->-98, 54->-104, 60->-110, 61->-111, 63->-36, 66->-39, 78->-38).
  const errChunks = DARWIN_ARM64_SHIM_CHUNKS.filter((c) => c.name === "check_bsd_err" || c.name === "check_bsd_err2");
  const checkedErrnos = new Set<number>();
  for (const ec of errChunks) {
    const dec = decodeArm64Leaf(parseDarwinShimChunkBytes(ec));
    assert.equal(dec.ok, true);
    if (dec.ok) {
      for (const cur of dec.insns) {
        if (cur.opName === "cmp" && cur.immediate !== null) checkedErrnos.add(cur.immediate);
      }
    }
  }
  for (const darwinErrno of [35, 48, 54, 60, 61, 63, 66, 78]) {
    assert.ok(checkedErrnos.has(darwinErrno), `missing Darwin errno translation for ${String(darwinErrno)}`);
  }

  // Static check (PRRT_kwDOSejWrM7I0m16): fill_kevent tests HOST_POLL_EVENTS.OUT (4) and unpack_kevents emits 4.
  const fillKev = DARWIN_ARM64_SHIM_CHUNKS.find((c) => c.name === "fill_kevent")!;
  const unpackKev = DARWIN_ARM64_SHIM_CHUNKS.find((c) => c.name === "unpack_kevents")!;
  const fillDec = decodeArm64Leaf(parseDarwinShimChunkBytes(fillKev));
  const unpackDec = decodeArm64Leaf(parseDarwinShimChunkBytes(unpackKev));
  assert.equal(fillDec.ok, true);
  assert.equal(unpackDec.ok, true);
  if (fillDec.ok) {
    assert.ok(fillDec.insns.some((cur) => cur.opName === "tst" && cur.immediate === HOST_POLL_EVENTS.OUT));
  }
  if (unpackDec.ok) {
    assert.ok(unpackDec.insns.some((cur) => cur.opName === "movz" && cur.immediate === HOST_POLL_EVENTS.OUT));
  }
});

test("packDarwinArm64PortableMachO refuses unsafe stores, emits valid receipt + ad-hoc LC_CODE_SIGNATURE, and re-derivation catches any 1-byte tamper", () => {
  // Negative: unproved store (`str xzr, [x0]` into read-only HostContext) is refused BEFORE packing.
  const unsafeRes = packDarwinArm64PortableMachO({
    coreBytes: [...armStrU64(31, 0, 0), 0xc0, 0x03, 0x5f, 0xd6],
    allowedHostSlots: [],
  });
  assert.equal(unsafeRes.ok, false);
  if (!unsafeRes.ok) assert.equal(unsafeRes.code, "core-unproved-store");

  // Positive: reverse-DNS codeSigIdentifier > 15 B succeeds with dynamically derived codeSigBytes.
  const rdnsIdent = packDarwinArm64PortableMachO({
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    codeSigIdentifier: "com.example.zerolang.portable-cat",
  });
  assert.equal(rdnsIdent.ok, true, rdnsIdent.ok ? "" : rdnsIdent.message);

  // Negative: oversized codeSigIdentifier (> 255 UTF-8 bytes) fails closed.
  const badIdent = packDarwinArm64PortableMachO({
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    codeSigIdentifier: "a".repeat(256),
  });
  assert.equal(badIdent.ok, false);
  if (!badIdent.ok) assert.equal(badIdent.code, "darwin-bad-ident");

  // Positive: pack PORTABLE_CAT_ARM64 + PORTABLE_ECHO_ARM64 + Core/FS/Net conformance cores.
  const catOpts = {
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
  };
  const catPacked = packDarwinArm64PortableMachO(catOpts);
  assert.equal(catPacked.ok, true, catPacked.ok ? "" : catPacked.message);
  if (!catPacked.ok) return;
  assert.equal(catPacked.image.length, DARWIN_ARM64_LAYOUT.totalFileBytes);
  assert.equal(validatePortableReceipt(catPacked.receipt).ok, true);
  assert.equal(catPacked.receipt.signing_profile, "macos-adhoc-hardened");
  assert.equal(catPacked.receipt.write_safety, "proved-in-bounds");
  assert.equal(catPacked.receipt.launcher_policy, "macos-non-admin");

  // Byte-for-byte re-derivation passes on untouched image and catches 1-byte tamper in every region.
  const okRederiv = verifyDarwinArm64MachORederivation(catPacked.image, catOpts);
  assert.equal(okRederiv.ok, true);

  for (const tamperOff of [0x10, 0x1004, 0x3c00, 0x4000, 0x18000, 0x1c020]) {
    const tampered = new Uint8Array(catPacked.image);
    tampered[tamperOff] = (tampered[tamperOff]! ^ 0x01) & 0xff;
    const badRederiv = verifyDarwinArm64MachORederivation(tampered, catOpts);
    assert.equal(badRederiv.ok, false, `expected tamper at 0x${tamperOff.toString(16)} to fail`);
    if (!badRederiv.ok) {
      assert.equal(badRederiv.code, "rederivation-byte-mismatch");
      assert.equal(badRederiv.mismatchOffset, tamperOff);
    }
  }

  // Pack conformance cores (verified statically on every host OS).
  const coreSpec = buildDarwinCoreConformanceCore();
  const fsSpec = buildDarwinFsConformanceCore();
  const netSpec = buildDarwinNetConformanceCore(39123);
  const corePack = packDarwinArm64PortableMachO({ coreBytes: coreSpec.bytes, allowedHostSlots: coreSpec.slots });
  const fsPack = packDarwinArm64PortableMachO({ coreBytes: fsSpec.bytes, allowedHostSlots: fsSpec.slots });
  const netPack = packDarwinArm64PortableMachO({ coreBytes: netSpec.bytes, allowedHostSlots: netSpec.slots });
  assert.equal(corePack.ok, true, corePack.ok ? "" : corePack.message);
  assert.equal(fsPack.ok, true, fsPack.ok ? "" : fsPack.message);
  assert.equal(netPack.ok, true, netPack.ok ? "" : netPack.message);

  // Live native execution on Apple Silicon macOS when running on darwin-arm64.
  if (CAN_RUN_DARWIN_ARM64 && corePack.ok && fsPack.ok && netPack.ok) {
    const workDir = mkdtempSync(join(tmpdir(), "zl-darwin-arm64-"));
    try {
      const catBin = join(workDir, "cat");
      const echoBin = join(workDir, "echo");
      const coreBin = join(workDir, "core");
      const fsBin = join(workDir, "fs");
      const netBin = join(workDir, "net");
      const echoPack = packDarwinArm64PortableMachO({
        coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
        allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
      });
      assert.equal(echoPack.ok, true);
      if (!echoPack.ok) return;
      writeFileSync(catBin, catPacked.image, { mode: 0o755 });
      writeFileSync(echoBin, echoPack.image, { mode: 0o755 });
      writeFileSync(coreBin, corePack.image, { mode: 0o755 });
      writeFileSync(fsBin, fsPack.image, { mode: 0o755 });
      writeFileSync(netBin, netPack.image, { mode: 0o755 });

      const cs = spawnSync("codesign", ["--verify", "--strict", "-vv", catBin, echoBin, coreBin, fsBin, netBin], { encoding: "utf8" });
      assert.equal(cs.status, 0, cs.stderr);

      const catRun = spawnSync(catBin, [], { input: "darwin-cat-ok\n", encoding: "utf8" });
      assert.equal(catRun.status, 0, `cat status=${String(catRun.status)} signal=${String(catRun.signal)} stderr=${catRun.stderr}`);
      assert.equal(catRun.stdout, "darwin-cat-ok\n");

      const echoRun = spawnSync(echoBin, ["apple", "silicon", "hex"], { encoding: "utf8" });
      assert.equal(echoRun.status, 0, `echo status=${String(echoRun.status)} signal=${String(echoRun.signal)} stderr=${echoRun.stderr}`);
      assert.equal(echoRun.stdout, "apple silicon hex\n");

      const coreRun = spawnSync(coreBin, [], { encoding: "utf8" });
      assert.equal(coreRun.status, 0, `core exit=${String(coreRun.status)} signal=${String(coreRun.signal)} stderr=${coreRun.stderr}`);
      assert.equal(coreRun.stdout, "darwin aarch64");

      const fsRun = spawnSync(fsBin, [], { cwd: workDir, encoding: "utf8" });
      assert.equal(fsRun.status, 0, `fs exit=${String(fsRun.status)} signal=${String(fsRun.signal)} stderr=${fsRun.stderr}`);
      assert.equal(fsRun.stdout, "HELLO");

      const netRun = spawnSync(netBin, [], { encoding: "utf8" });
      assert.equal(netRun.status, 0, `net exit=${String(netRun.status)} signal=${String(netRun.signal)} stderr=${netRun.stderr}`);
      assert.equal(netRun.stdout, "PING");
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
});

test("packDarwinArm64PortableMachO rejects non-byte coreBytes and rodataBytes so truncated values cannot smuggle stores", () => {
  // Smuggled store: `str x0, [x0]` is 0xf9000000 ([0x00, 0x00, 0x00, 0xf9]),
  // while `ldr x0, [x0]` is 0xf9400000. Setting byte 0 to 0x00400000 makes
  // readArm64Word decode `ldr x0, [x0]` during verification while Uint8Array.set
  // truncates 0x00400000 to 0x00 and emits `str x0, [x0]`.
  const smuggledStore = [0x00400000, 0x00, 0x00, 0xf9, 0xc0, 0x03, 0x5f, 0xd6];
  const smuggledRes = packDarwinArm64PortableMachO({
    coreBytes: smuggledStore,
    allowedHostSlots: [],
  });
  assert.equal(smuggledRes.ok, false);
  if (!smuggledRes.ok) {
    assert.equal(smuggledRes.code, "core-invalid-byte");
    assert.equal(smuggledRes.offset, 0);
  }

  // Other invalid core byte values: negative, > 255, float, NaN, Infinity.
  const validRet = [0xc0, 0x03, 0x5f, 0xd6];
  for (const badVal of [-1, 256, 0x100 + 0xc0, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    const res = packDarwinArm64PortableMachO({
      coreBytes: [badVal, validRet[1]!, validRet[2]!, validRet[3]!],
      allowedHostSlots: [],
    });
    assert.equal(res.ok, false, `expected bad coreByte ${String(badVal)} to be refused`);
    if (!res.ok) {
      assert.equal(res.code, "core-invalid-byte");
      assert.equal(res.offset, 0);
    }
  }

  // Invalid rodata byte values must also be refused before packing.
  for (const badVal of [-1, 256, 2.5, Number.NaN]) {
    const res = packDarwinArm64PortableMachO({
      coreBytes: validRet,
      rodataBytes: [0x41, badVal],
      allowedHostSlots: [],
    });
    assert.equal(res.ok, false, `expected bad rodataByte ${String(badVal)} to be refused`);
    if (!res.ok) {
      assert.equal(res.code, "rodata-invalid-byte");
      assert.equal(res.offset, 1);
    }
  }

  // Positive control: exact in-range 0..255 coreBytes + rodataBytes still pack cleanly.
  const okRes = packDarwinArm64PortableMachO({
    coreBytes: [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6], // movz x0, #0; ret
    rodataBytes: [0x00, 0x41, 0xff],
    allowedHostSlots: [],
  });
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
});

