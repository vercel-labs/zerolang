import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { buildAppTemplate } from "../scripts/build-app-templates.ts";
import {
  HOST_ERRNO,
  XPLAT_GUI_V1_LAYOUT,
  packAppPayloadV1,
  patchPinnedElfAppImage,
  patchPinnedMachOAppImage,
  patchPinnedPeAppImage,
  replayHeadlessAppV2,
  runHeadlessAppV2,
  slotOffset,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

const ONE_MIB = 1024 * 1024;
const CAP_BYTES = XPLAT_GUI_V1_LAYOUT.maxIoBytes; // 16 MiB
const ALLOC_BYTES = CAP_BYTES + 16 * 1024; // 16 MiB + 16 KiB (page-aligned for 4 KiB & 16 KiB pages)
const OVER_ONE_MIB = ONE_MIB + 1;
const OVER_CAP = CAP_BYTES + 1;
const TAIL_BYTES = 3;
const MARKER_BYTE = 0xa5;

// Shared result vector emitted as 9 little-endian i64 values on stderr by every platform's probe:
//   [0] host_read(0, buf, 1 MiB + 1)         -> 1_048_577 (proves no 1 MiB cap / clamp)
//   [1] host_read(0, buf, 16 MiB)            -> 3         (exact 16 MiB cap accepted)
//   [2] host_read(0, buf, 16 MiB + 1)        -> -22       (-EINVAL above cap)
//   [3] host_read(99, buf, 16 MiB + 1)       -> -9        (-EBADF before cap check)
//   [4] host_write(1, buf, 1 MiB + 1)        -> 1_048_577 (proves no 1 MiB cap / clamp)
//   [5] host_write(1, buf, 16 MiB)           -> 16_777_216 (exact 16 MiB cap accepted)
//   [6] host_write(1, buf, 16 MiB + 1)       -> -22       (-EINVAL above cap)
//   [7] host_write(99, buf, 16 MiB + 1)      -> -9        (-EBADF before cap check)
//   [8] buf[1 MiB] after Read 1              -> 0xa5      (proves byte past 1 MiB was read)
const EXPECTED_RESULTS: readonly bigint[] = [
  BigInt(OVER_ONE_MIB),
  BigInt(TAIL_BYTES),
  BigInt(HOST_ERRNO.EINVAL),
  BigInt(HOST_ERRNO.EBADF),
  BigInt(OVER_ONE_MIB),
  BigInt(CAP_BYTES),
  BigInt(HOST_ERRNO.EINVAL),
  BigInt(HOST_ERRNO.EBADF),
  BigInt(MARKER_BYTE),
];
const EXPECTED_STDOUT_BYTES = OVER_ONE_MIB + CAP_BYTES;

function makeStdinFixture(): Uint8Array {
  const data = new Uint8Array(OVER_ONE_MIB + TAIL_BYTES);
  data[0] = 0x5a;
  data[ONE_MIB] = MARKER_BYTE;
  data[OVER_ONE_MIB] = 0x11;
  data[OVER_ONE_MIB + 1] = 0x22;
  data[OVER_ONE_MIB + 2] = 0x33;
  return data;
}

function parseI64Results(bytes: Uint8Array): bigint[] {
  assert.equal(bytes.length, EXPECTED_RESULTS.length * 8, `expected ${String(EXPECTED_RESULTS.length * 8)} stderr bytes, got ${String(bytes.length)}`);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out: bigint[] = [];
  for (let i = 0; i < EXPECTED_RESULTS.length; i++) {
    out.push(dv.getBigInt64(i * 8, true));
  }
  return out;
}

function parseCSizeExpr(expr: string): number {
  const cleaned = expr.replace(/[uUlL]+/g, "").replace(/[()]/g, "").trim();
  const parts = cleaned.split("*").map((p) => p.trim());
  let prod = 1;
  for (const part of parts) {
    assert.match(part, /^(0x[0-9a-fA-F]+|\d+)$/, `unexpected numeric literal '${part}' in '${expr}'`);
    prod *= Number(part);
  }
  return prod;
}

// ---- AArch64 instruction encoders ----
function armWord(w: number): number[] {
  const u = w >>> 0;
  return [u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
}

function armBl(fromOff: number, targetOff: number): number[] {
  return armWord(0x94000000 | (((targetOff - fromOff) >> 2) & 0x03ffffff));
}

function armLdr64(rt: number, rn: number, byteOff: number): number[] {
  return armWord(0xf9400000 | ((byteOff >> 3) << 10) | (rn << 5) | rt);
}

function armStr64(rt: number, rn: number, byteOff: number): number[] {
  return armWord(0xf9000000 | ((byteOff >> 3) << 10) | (rn << 5) | rt);
}

function armMovZ(rd: number, imm16: number, hw: number = 0): number[] {
  return armWord(0xd2800000 | (hw << 21) | ((imm16 & 0xffff) << 5) | rd);
}

function armAddImm(rd: number, rn: number, imm12: number, shift12: boolean = false): number[] {
  return armWord(0x91000000 | (shift12 ? 1 << 22 : 0) | ((imm12 & 0xfff) << 10) | (rn << 5) | rd);
}

function armMovU32(rd: number, val: number): number[] {
  const lo = val & 0xffff;
  const hi = (val >>> 16) & 0xffff;
  if (hi === 0) return armMovZ(rd, lo, 0);
  if (lo === 0) return armMovZ(rd, hi, 1);
  if (lo <= 0xfff) return [...armMovZ(rd, hi, 1), ...armAddImm(rd, rd, lo, false)];
  if ((lo & 0xfff) === 0) return [...armMovZ(rd, hi, 1), ...armAddImm(rd, rd, lo >>> 12, true)];
  return [...armMovZ(rd, hi, 1), ...armAddImm(rd, rd, lo >>> 12, true), ...armAddImm(rd, rd, lo & 0xfff, false)];
}

function armMovReg(rd: number, rm: number): number[] {
  return armWord(0xaa0003e0 | (rm << 16) | rd);
}

function armBcond(cond: number, byteOff: number): number[] {
  return armWord(0x54000000 | (((byteOff >> 2) & 0x7ffff) << 5) | (cond & 0xf));
}

function buildArm64IoCapProbe(): number[] {
  const code: number[] = [];
  const push = (bs: readonly number[]): void => {
    for (let i = 0; i < bs.length; i++) code.push(bs[i]!);
  };

  // x19 = HostContext.scratch_ptr ([x0, #40])
  push(armLdr64(19, 0, 40));
  // x20 = host_mem_alloc(ALLOC_BYTES)
  push(armMovU32(0, ALLOC_BYTES));
  push(armBl(code.length, slotOffset(4)));
  push(armMovReg(20, 0));
  // cmp x20, #0; b.le fail
  push(armWord(0xf100001f | (20 << 5)));
  const bleOff = code.length;
  push(armWord(0)); // placeholder for b.le fail

  // [0] host_read(0, x20, 1 MiB + 1)
  push(armMovZ(0, 0));
  push(armMovReg(1, 20));
  push(armMovU32(2, OVER_ONE_MIB));
  push(armBl(code.length, slotOffset(1)));
  push(armStr64(0, 19, 0));

  // [8] load byte at x20 + 1 MiB -> store u64 at [x19, #64]
  push(armMovU32(9, ONE_MIB));
  push(armWord(0x38606800 | (9 << 16) | (20 << 5) | 9)); // ldrb w9, [x20, x9]
  push(armStr64(9, 19, 64));

  // [1] host_read(0, x20, 16 MiB)
  push(armMovZ(0, 0));
  push(armMovReg(1, 20));
  push(armMovU32(2, CAP_BYTES));
  push(armBl(code.length, slotOffset(1)));
  push(armStr64(0, 19, 8));

  // [2] host_read(0, x20, 16 MiB + 1) -> -EINVAL (-22)
  push(armMovZ(0, 0));
  push(armMovReg(1, 20));
  push(armMovU32(2, OVER_CAP));
  push(armBl(code.length, slotOffset(1)));
  push(armStr64(0, 19, 16));

  // [3] host_read(99, x20, 16 MiB + 1) -> -EBADF (-9)
  push(armMovZ(0, 99));
  push(armMovReg(1, 20));
  push(armMovU32(2, OVER_CAP));
  push(armBl(code.length, slotOffset(1)));
  push(armStr64(0, 19, 24));

  // [4] host_write(1, x20, 1 MiB + 1)
  push(armMovZ(0, 1));
  push(armMovReg(1, 20));
  push(armMovU32(2, OVER_ONE_MIB));
  push(armBl(code.length, slotOffset(2)));
  push(armStr64(0, 19, 32));

  // [5] host_write(1, x20, 16 MiB)
  push(armMovZ(0, 1));
  push(armMovReg(1, 20));
  push(armMovU32(2, CAP_BYTES));
  push(armBl(code.length, slotOffset(2)));
  push(armStr64(0, 19, 40));

  // [6] host_write(1, x20, 16 MiB + 1) -> -EINVAL (-22)
  push(armMovZ(0, 1));
  push(armMovReg(1, 20));
  push(armMovU32(2, OVER_CAP));
  push(armBl(code.length, slotOffset(2)));
  push(armStr64(0, 19, 48));

  // [7] host_write(99, x20, 16 MiB + 1) -> -EBADF (-9)
  push(armMovZ(0, 99));
  push(armMovReg(1, 20));
  push(armMovU32(2, OVER_CAP));
  push(armBl(code.length, slotOffset(2)));
  push(armStr64(0, 19, 56));

  // host_mem_free(x20, ALLOC_BYTES)
  push(armMovReg(0, 20));
  push(armMovU32(1, ALLOC_BYTES));
  push(armBl(code.length, slotOffset(5)));

  // host_write(2, x19, 72)
  push(armMovZ(0, 2));
  push(armMovReg(1, 19));
  push(armMovZ(2, EXPECTED_RESULTS.length * 8));
  push(armBl(code.length, slotOffset(2)));

  // host_exit(0)
  push(armMovZ(0, 0));
  push(armBl(code.length, slotOffset(0)));

  // fail: host_exit(99)
  const failOff = code.length;
  const bleBytes = armBcond(0xd, failOff - bleOff);
  for (let i = 0; i < 4; i++) code[bleOff + i] = bleBytes[i]!;
  push(armMovZ(0, 99));
  push(armBl(code.length, slotOffset(0)));

  return code;
}

// ---- x86-64 SysV instruction encoders ----
function u32le(v: number): number[] {
  const u = v >>> 0;
  return [u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
}

function x64Call(fromOff: number, targetOff: number): number[] {
  const rel = (targetOff - (fromOff + 5)) | 0;
  return [0xe8, ...u32le(rel)];
}

function buildX64IoCapProbe(): number[] {
  const code: number[] = [];
  const push = (bs: readonly number[]): void => {
    for (let i = 0; i < bs.length; i++) code.push(bs[i]!);
  };
  const storeRaxAtScratch = (disp8: number): void => {
    if (disp8 === 0) push([0x49, 0x89, 0x04, 0x24]); // mov [r12], rax
    else push([0x49, 0x89, 0x44, 0x24, disp8 & 0xff]); // mov [r12 + disp8], rax
  };
  const callIo = (slot: number, fd: number, len: number, storeDisp8: number): void => {
    push([0xbf, ...u32le(fd)]); // mov edi, fd
    push([0x4c, 0x89, 0xee]); // mov rsi, r13
    push([0xba, ...u32le(len)]); // mov edx, len
    push(x64Call(code.length, slotOffset(slot)));
    storeRaxAtScratch(storeDisp8);
  };

  // r12 = HostContext.scratch_ptr ([rdi + 40])
  push([0x4c, 0x8b, 0x67, 0x28]);
  // r13 = host_mem_alloc(ALLOC_BYTES)
  push([0xbf, ...u32le(ALLOC_BYTES)]);
  push(x64Call(code.length, slotOffset(4)));
  push([0x49, 0x89, 0xc5]); // mov r13, rax
  // cmp r13, 0; jle fail
  push([0x49, 0x83, 0xfd, 0x00]);
  push([0x0f, 0x8e]);
  const jleDispOff = code.length;
  push([0, 0, 0, 0]);

  // [0] host_read(0, r13, 1 MiB + 1)
  callIo(1, 0, OVER_ONE_MIB, 0);
  // [8] movzx eax, byte ptr [r13 + 1 MiB]; mov [r12 + 64], rax
  push([0x41, 0x0f, 0xb6, 0x85, ...u32le(ONE_MIB)]);
  storeRaxAtScratch(64);
  // [1] host_read(0, r13, 16 MiB)
  callIo(1, 0, CAP_BYTES, 8);
  // [2] host_read(0, r13, 16 MiB + 1) -> -EINVAL
  callIo(1, 0, OVER_CAP, 16);
  // [3] host_read(99, r13, 16 MiB + 1) -> -EBADF
  callIo(1, 99, OVER_CAP, 24);
  // [4] host_write(1, r13, 1 MiB + 1)
  callIo(2, 1, OVER_ONE_MIB, 32);
  // [5] host_write(1, r13, 16 MiB)
  callIo(2, 1, CAP_BYTES, 40);
  // [6] host_write(1, r13, 16 MiB + 1) -> -EINVAL
  callIo(2, 1, OVER_CAP, 48);
  // [7] host_write(99, r13, 16 MiB + 1) -> -EBADF
  callIo(2, 99, OVER_CAP, 56);

  // host_mem_free(r13, ALLOC_BYTES)
  push([0x4c, 0x89, 0xef]); // mov rdi, r13
  push([0xbe, ...u32le(ALLOC_BYTES)]); // mov esi, ALLOC_BYTES
  push(x64Call(code.length, slotOffset(5)));

  // host_write(2, r12, 72)
  push([0xbf, ...u32le(2)]);
  push([0x4c, 0x89, 0xe6]); // mov rsi, r12
  push([0xba, ...u32le(EXPECTED_RESULTS.length * 8)]);
  push(x64Call(code.length, slotOffset(2)));

  // host_exit(0)
  push([0x31, 0xff]);
  push(x64Call(code.length, slotOffset(0)));

  // fail: host_exit(99)
  const failOff = code.length;
  const rel = u32le((failOff - (jleDispOff + 4)) | 0);
  for (let i = 0; i < 4; i++) code[jleDispOff + i] = rel[i]!;
  push([0xbf, ...u32le(99)]);
  push(x64Call(code.length, slotOffset(0)));

  return code;
}

function runNativeProbeBinary(binPath: string, tmp: string): void {
  const stdinPath = join(tmp, "stdin.bin");
  const stdoutPath = join(tmp, "stdout.bin");
  writeFileSync(stdinPath, makeStdinFixture());
  const inFd = openSync(stdinPath, "r");
  const outFd = openSync(stdoutPath, "w");
  try {
    const run = spawnSync(binPath, [], { stdio: [inFd, outFd, "pipe"] });
    assert.equal(run.signal, null, `probe killed by signal ${String(run.signal)}`);
    assert.equal(run.status, 0, `probe exited ${String(run.status)} (stderrLen=${String(run.stderr.length)})`);
    assert.deepEqual(parseI64Results(new Uint8Array(run.stderr)), EXPECTED_RESULTS);
    assert.equal(statSync(stdoutPath).size, EXPECTED_STDOUT_BYTES);
  } finally {
    closeSync(inFd);
    closeSync(outFd);
  }
}

test("all three native app templates and XPLAT_GUI_V1_LAYOUT enforce one 16 MiB per-call I/O cap with -EINVAL above it", () => {
  assert.equal(XPLAT_GUI_V1_LAYOUT.maxIoBytes, 16 * 1024 * 1024);

  const templates = [
    { path: "native/app-template-linux.c", einval: "-EINVAL", ebadf: "-EBADF" },
    { path: "native/app-template-macos.m", einval: "ZL_ERR_EINVAL", ebadf: "ZL_ERR_EBADF" },
    { path: "native/app-template-win32.c", einval: "ZL_ERR_EINVAL", ebadf: "ZL_ERR_EBADF" },
  ] as const;

  for (const tpl of templates) {
    const src = readFileSync(resolve(ROOT, tpl.path), "utf8");
    const defMatch = /#define\s+ZL_IO_MAX_BYTES\s+([^\n]+)/.exec(src);
    assert.ok(defMatch !== null, `${tpl.path} must define ZL_IO_MAX_BYTES`);
    if (defMatch === null) continue;
    const exprNoComment = defMatch[1]!.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/, "").trim();
    assert.equal(
      parseCSizeExpr(exprNoComment),
      XPLAT_GUI_V1_LAYOUT.maxIoBytes,
      `${tpl.path} ZL_IO_MAX_BYTES must equal XPLAT_GUI_V1_LAYOUT.maxIoBytes (16 MiB)`,
    );

    const case1 = /case 1:\s*\{([\s\S]*?)\n\s*\}\s*\n\s*case 2:/.exec(src);
    assert.ok(case1 !== null, `${tpl.path} must define case 1 (host_read)`);
    if (case1 !== null) {
      const body = case1[1]!;
      const idxBadf = body.indexOf(tpl.ebadf);
      const idxCap = body.indexOf(`if (a2 > ZL_IO_MAX_BYTES) return ${tpl.einval};`);
      const idxRange = body.indexOf("guest_range_writable(a1, a2)");
      assert.ok(idxBadf >= 0 && idxCap > idxBadf && idxRange > idxCap, `${tpl.path} case 1 must check handle (-EBADF), then ZL_IO_MAX_BYTES (-EINVAL), then writable range (-EFAULT)`);
    }

    const case2 = /case 2:\s*\{([\s\S]*?)\n\s*\}\s*\n\s*case 3:/.exec(src);
    assert.ok(case2 !== null, `${tpl.path} must define case 2 (host_write)`);
    if (case2 !== null) {
      const body = case2[1]!;
      const idxBadf = body.indexOf(tpl.ebadf);
      const idxCap = body.indexOf(`if (a2 > ZL_IO_MAX_BYTES) return ${tpl.einval};`);
      const idxRange = body.indexOf("guest_range_readable(a1, a2)");
      assert.ok(idxBadf >= 0 && idxCap > idxBadf && idxRange > idxCap, `${tpl.path} case 2 must check handle (-EBADF), then ZL_IO_MAX_BYTES (-EINVAL), then readable range (-EFAULT)`);
    }

    const case41 = /case 41:\s*\{([\s\S]*?)\n\s*\}\s*\n\s*case 42:/.exec(src);
    assert.ok(case41 !== null, `${tpl.path} must define case 41 (host_audio_write)`);
    if (case41 !== null) {
      assert.ok(
        case41[1]!.includes(`if (a2 > ZL_IO_MAX_BYTES) return ${tpl.einval};`),
        `${tpl.path} case 41 must reject > ZL_IO_MAX_BYTES with ${tpl.einval}`,
      );
    }
  }
});

test("Headless Replay v2 enforces the 16 MiB per-call read/write/audio cap with -EINVAL above it (no 1 MiB clamp) and replays cleanly", () => {
  const probeCore = buildArm64IoCapProbe();
  const stdinFixture = makeStdinFixture();
  const runOpts = {
    coreBytes: probeCore,
    allowedHostSlots: ["host_exit", "host_read", "host_write", "host_mem_alloc", "host_mem_free"],
    stdin: stdinFixture,
    maxOutputBytes: 20 * 1024 * 1024,
    maxTranscriptBytes: 4 * 1024 * 1024,
    maxPayloadBytes: 32 * 1024 * 1024,
  } as const;

  const live = runHeadlessAppV2(runOpts);
  assert.equal(live.ok, true, live.ok ? "" : live.message);
  if (!live.ok) return;
  assert.equal(live.outcome, "exited", live.detail);
  assert.equal(live.exitCode, 0, live.detail);
  assert.deepEqual(parseI64Results(live.stderr), EXPECTED_RESULTS);
  assert.equal(live.stdout.length, EXPECTED_STDOUT_BYTES);

  // Over-cap host_write must not hash/record a clamped payload_in digest.
  const overWriteEntry = live.transcript.entries.find(
    (e) => e.slot_name === "host_write" && e.args[0] === 1 && e.args[2] === OVER_CAP,
  );
  assert.ok(overWriteEntry !== undefined);
  assert.equal(overWriteEntry.result, HOST_ERRNO.EINVAL);
  assert.equal(overWriteEntry.payload_in, null);

  // Replay must match bit-for-bit across >1 MiB reads/writes and -EINVAL over-cap calls.
  const rep = replayHeadlessAppV2(runOpts, live.transcript);
  assert.equal(rep.ok, true, rep.ok ? "" : rep.message);
  if (!rep.ok) return;
  assert.equal(rep.outcome, "exited", rep.detail);
  assert.equal(rep.exitCode, 0, rep.detail);

  // Over-cap calls against small 64 KiB scratch must fail with -EINVAL before -EFAULT
  // across host_read, host_write, and host_audio_write.
  const overScratchCore: number[] = [];
  const push = (bs: readonly number[]): void => {
    for (let i = 0; i < bs.length; i++) overScratchCore.push(bs[i]!);
  };
  push(armLdr64(19, 0, 40)); // scratch
  // ZLAudioDesc at [x19+0]: 48000 Hz, 2ch, S16_LE(1), 1024 frames, flags=0, reserved=0
  push(armMovU32(9, 48000));
  push(armWord(0xb9000000 | (19 << 5) | 9)); // str w9, [x19, #0]
  push(armMovZ(9, 2));
  push(armWord(0xb9000400 | (19 << 5) | 9)); // str w9, [x19, #4]
  push(armMovZ(9, 1));
  push(armWord(0xb9000800 | (19 << 5) | 9)); // str w9, [x19, #8]
  push(armMovZ(9, 1024));
  push(armWord(0xb9000c00 | (19 << 5) | 9)); // str w9, [x19, #12]
  push(armMovReg(0, 19));
  push(armBl(overScratchCore.length, slotOffset(40))); // host_audio_open -> x21
  push(armMovReg(21, 0));

  // host_read(0, scratch, 16 MiB + 1) -> -EINVAL
  push(armMovZ(0, 0));
  push(armMovReg(1, 19));
  push(armMovU32(2, OVER_CAP));
  push(armBl(overScratchCore.length, slotOffset(1)));

  // host_write(1, scratch, 16 MiB + 1) -> -EINVAL
  push(armMovZ(0, 1));
  push(armMovReg(1, 19));
  push(armMovU32(2, OVER_CAP));
  push(armBl(overScratchCore.length, slotOffset(2)));

  // host_audio_write(aud_h, scratch, 16 MiB + 1) -> -EINVAL
  push(armMovReg(0, 21));
  push(armMovReg(1, 19));
  push(armMovU32(2, OVER_CAP));
  push(armBl(overScratchCore.length, slotOffset(41)));

  push(armMovZ(0, 0));
  push(armBl(overScratchCore.length, slotOffset(0)));

  const overScratch = runHeadlessAppV2({
    coreBytes: overScratchCore,
    allowedHostSlots: ["host_exit", "host_read", "host_write", "host_audio_open", "host_audio_write"],
    allowUnverified: true,
    nullAudioSink: true,
  });
  assert.equal(overScratch.ok, true, overScratch.ok ? "" : overScratch.message);
  if (!overScratch.ok) return;
  assert.equal(overScratch.outcome, "exited", overScratch.detail);
  const rdE = overScratch.transcript.entries.find((e) => e.slot_name === "host_read");
  const wrE = overScratch.transcript.entries.find((e) => e.slot_name === "host_write");
  const auE = overScratch.transcript.entries.find((e) => e.slot_name === "host_audio_write");
  assert.equal(rdE?.result, HOST_ERRNO.EINVAL, "host_read > 16 MiB on small scratch must return -EINVAL before -EFAULT");
  assert.equal(wrE?.result, HOST_ERRNO.EINVAL, "host_write > 16 MiB on small scratch must return -EINVAL before -EFAULT");
  assert.equal(auE?.result, HOST_ERRNO.EINVAL, "host_audio_write > 16 MiB on small scratch must return -EINVAL before -EFAULT");
});

test("Linux app template executes the 16 MiB per-call read/write probe live with identical results", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip(`Linux live probe runs on linux/x64 (host=${process.platform}/${process.arch})`);
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-io-cap-linux-"));
  try {
    const built = buildAppTemplate("linux-x86_64", { root: ROOT, outDir: join(tmp, "tpl") });
    assert.equal(built.ok, true, built.ok ? "" : built.message);
    if (!built.ok) return;

    const packed = packAppPayloadV1({
      isa: "x86_64",
      coreBytes: buildX64IoCapProbe(),
      allowedSlotIndices: [0, 1, 2, 4, 5],
      ftzDaz: false,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    const patched = patchPinnedElfAppImage(new Uint8Array(readFileSync(built.outPath)), packed.payload);
    assert.equal(patched.ok, true, patched.ok ? "" : patched.message);
    if (!patched.ok) return;

    const binPath = join(tmp, "probe-linux");
    writeFileSync(binPath, patched.image, { mode: 0o755 });
    runNativeProbeBinary(binPath, tmp);

    // Direct dispatch check: over-cap against small 64 KiB scratch returns -EINVAL before -EFAULT.
    const tplSrc = readFileSync(resolve(ROOT, "native/app-template-linux.c"), "utf8");
    const harnessSrc = join(tmp, "cap-harness.c");
    const harnessBin = join(tmp, "cap-harness");
    writeFileSync(
      harnessSrc,
      `#define main zl_template_main
${tplSrc.replace('#include "zl-gpu-v1.h"', `#include "${resolve(ROOT, "native/zl-gpu-v1.h")}"`)}
#undef main
int main(void) {
    static uint8_t scratch[ZL_SCRATCH_BYTES];
    g_scratch_base = (uint64_t)(uintptr_t)scratch;
    g_slot_mask = (1ULL << 1) | (1ULL << 2) | (1ULL << 41);
    if (zl_host_dispatch(1, 0, g_scratch_base, ZL_IO_MAX_BYTES + 1ULL, 0) != -EINVAL) return 10;
    if (zl_host_dispatch(2, 1, g_scratch_base, ZL_IO_MAX_BYTES + 1ULL, 0) != -EINVAL) return 11;
    if (zl_host_dispatch(41, 0, g_scratch_base, ZL_IO_MAX_BYTES + 1ULL, 0) != -EINVAL) return 12;
    if (zl_host_dispatch(1, 99, g_scratch_base, ZL_IO_MAX_BYTES + 1ULL, 0) != -EBADF) return 13;
    if (zl_host_dispatch(2, 99, g_scratch_base, ZL_IO_MAX_BYTES + 1ULL, 0) != -EBADF) return 14;
    return 0;
}
`,
      "utf8",
    );
    const cc = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-o", harnessBin, harnessSrc], {
      encoding: "utf8",
    });
    assert.equal(cc.status, 0, `harness clang failed:\n${cc.stderr}`);
    const hRun = spawnSync(harnessBin, [], { encoding: "utf8" });
    assert.equal(hRun.status, 0, `Linux cap harness exited ${String(hRun.status)}: ${hRun.stderr}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("macOS app template executes the 16 MiB per-call read/write probe live with identical results", (t) => {
  if (process.platform !== "darwin" || process.arch !== "arm64") {
    t.skip(`macOS live probe runs on darwin/arm64 (host=${process.platform}/${process.arch})`);
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-io-cap-macos-"));
  try {
    const built = buildAppTemplate("darwin-aarch64", { root: ROOT, outDir: join(tmp, "tpl") });
    assert.equal(built.ok, true, built.ok ? "" : built.message);
    if (!built.ok) return;

    const packed = packAppPayloadV1({
      isa: "aarch64",
      coreBytes: buildArm64IoCapProbe(),
      allowedSlotIndices: [0, 1, 2, 4, 5],
      ftzDaz: true,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    const patched = patchPinnedMachOAppImage(new Uint8Array(readFileSync(built.outPath)), packed.payload);
    assert.equal(patched.ok, true, patched.ok ? "" : patched.message);
    if (!patched.ok) return;

    const binPath = join(tmp, "probe-macos");
    writeFileSync(binPath, patched.image, { mode: 0o755 });
    runNativeProbeBinary(binPath, tmp);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Windows app template executes the 16 MiB per-call read/write probe live with identical results", (t) => {
  if (process.platform !== "win32" || process.arch !== "x64") {
    t.skip(`Windows live probe runs on win32/x64 (host=${process.platform}/${process.arch})`);
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-io-cap-win32-"));
  try {
    const built = buildAppTemplate("win32-x86_64", { root: ROOT, outDir: join(tmp, "tpl") });
    assert.equal(built.ok, true, built.ok ? "" : built.message);
    if (!built.ok) return;

    const packed = packAppPayloadV1({
      isa: "x86_64",
      coreBytes: buildX64IoCapProbe(),
      allowedSlotIndices: [0, 1, 2, 4, 5],
      ftzDaz: false,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    const patched = patchPinnedPeAppImage(new Uint8Array(readFileSync(built.outPath)), packed.payload);
    assert.equal(patched.ok, true, patched.ok ? "" : patched.message);
    if (!patched.ok) return;

    const binPath = join(tmp, "probe-win32.exe");
    writeFileSync(binPath, patched.image);
    runNativeProbeBinary(binPath, tmp);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
