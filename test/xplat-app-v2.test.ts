import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  APP_PAYLOAD_FLAGS,
  APP_PAYLOAD_HEADER_BYTES,
  APP_V1_PROFILE_ID,
  APP_V1_SEMANTICS_REV,
  APP_V2_CAP_LIMITS,
  APP_V2_PROFILE_ID,
  APP_V2_SEMANTICS_REV,
  GPU_V1_PROFILE_ID,
  GPU_V1_SEMANTICS_REV,
  HOST_APP_INFO_LAYOUT,
  HOST_APP_V1_SLOTS,
  HOST_AUDIO_FMT,
  HOST_ERRNO,
  HOST_INPUT_KIND,
  XPLAT_GUI_V1_LAYOUT,
  activeSlotCountForProfiles,
  computeAppV1ExtensionDigest,
  computeAppV2ExtensionDigest,
  computeGpuV1ExtensionDigest,
  computeHostAbiSummaryDigest,
  computeVerifiedSubjectV2Digest,
  hasAnyAppProfile,
  hasAppV1Profile,
  hasAppV2Profile,
  packAppPayloadV1,
  replayHeadlessAppV2,
  resolveAppV2Caps,
  resolveHostSlotsWithProfiles,
  runHeadlessAppV2,
  slotOffset,
  verifyAppPayloadV1,
  verifyAppPayloadV1ForIsa,
  verifyCore,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

function runCli(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const zeroBin = process.env["ZERO_BIN"];
  const r =
    zeroBin !== undefined && zeroBin.length > 0
      ? spawnSync(zeroBin, args, { cwd: ROOT, encoding: "utf8", timeout: 30_000 })
      : spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), ...args], {
          cwd: ROOT,
          encoding: "utf8",
          timeout: 30_000,
        });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function bytesToHexFile(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
}

// ---- Small AArch64 encoding helpers (matching test/xplat-app-v1.test.ts) ----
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

function armLdr32(rt: number, rn: number, byteOff: number): number[] {
  return armWord(0xb9400000 | ((byteOff >> 2) << 10) | (rn << 5) | rt);
}

function armStr32(rt: number, rn: number, byteOff: number): number[] {
  return armWord(0xb9000000 | ((byteOff >> 2) << 10) | (rn << 5) | rt);
}

function armMovZ(rd: number, imm16: number, hw: number = 0): number[] {
  return armWord(0xd2800000 | (hw << 21) | (imm16 << 5) | rd);
}

function armMovReg(rd: number, rm: number): number[] {
  return armWord(0xaa0003e0 | (rm << 16) | rd);
}

function armAddImm(rd: number, rn: number, imm12: number): number[] {
  return armWord(0x91000000 | (imm12 << 10) | (rn << 5) | rd);
}

/**
 * Hand-authored AArch64 core that exercises multi-window + multi-audio and writes 12 u32
 * telemetry fields (`48 B`) to stdout (`scratch + 0x400`):
 *  [0] HostAppInfo.app_abi_version (`[ctx + 64]`)
 *  [1] HostAppInfo.max_windows (`[ctx + 68]`)
 *  [2] HostAppInfo.max_audio_streams (`[ctx + 72]`)
 *  [3] win1_info.fb_w_px (`320`)
 *  [4] win2_info.fb_w_px (`640`)
 *  [5] win3_overflow_rc (`-24` = -EMFILE when max_windows = 2)
 *  [6] win3_reopen_info.fb_w_px (`160` after destroying win1)
 *  [7] win1_poll_count (scripted input routed to windowIndex 0)
 *  [8] win2_poll_count (scripted input routed to windowIndex 1)
 *  [9] aud1_status.sample_rate (`44100`)
 *  [10] aud2_status.sample_rate (`48000`)
 *  [11] aud3_overflow_rc (`-24` = -EMFILE when max_audio_streams = 2)
 */
function buildArm64MultiAppCore(): number[] {
  const out: number[] = [];
  const push = (w: number[]): void => {
    for (let i = 0; i < w.length; i++) out.push(w[i]!);
  };
  // Callee-saved regs: x19 = scratch, x20 = win1_h, x21 = win2_h, x22 = win3_h,
  // x23 = aud1_h, x24 = aud2_h, x25 = aud3_h, x26 = ctx
  push(armMovReg(26, 0)); // x26 = ctx
  push(armLdr64(19, 26, 40)); // x19 = scratch_ptr

  // Read HostAppInfo (+64, +68, +72) into telemetry buffer at scratch + 0x400 (x27)
  push(armAddImm(27, 19, 0x400));
  push(armLdr32(1, 26, HOST_APP_INFO_LAYOUT.appAbiVersionOffset));
  push(armStr32(1, 27, 0));
  push(armLdr32(1, 26, HOST_APP_INFO_LAYOUT.maxWindowsOffset));
  push(armStr32(1, 27, 4));
  push(armLdr32(1, 26, HOST_APP_INFO_LAYOUT.maxAudioStreamsOffset));
  push(armStr32(1, 27, 8));

  // Window 1 descriptor at scratch + 0x00: 320x240
  push(armMovZ(1, 320));
  push(armStr32(1, 19, 0));
  push(armMovZ(1, 240));
  push(armStr32(1, 19, 4));
  push(armMovReg(0, 19));
  push(armMovReg(1, 19));
  push(armMovZ(2, 0));
  push(armBl(out.length, slotOffset(33))); // host_win_create -> x0
  push(armMovReg(20, 0)); // x20 = win1_h

  // Window 2 descriptor at scratch + 0x40: 640x480
  push(armAddImm(0, 19, 0x40));
  push(armMovZ(1, 640));
  push(armStr32(1, 0, 0));
  push(armMovZ(1, 480));
  push(armStr32(1, 0, 4));
  push(armMovReg(1, 0));
  push(armMovZ(2, 0));
  push(armBl(out.length, slotOffset(33))); // host_win_create -> x0
  push(armMovReg(21, 0)); // x21 = win2_h

  // Window 3 attempt (overflow when max_windows == 2): expects -EMFILE (-24)
  push(armMovReg(0, 19));
  push(armMovReg(1, 19));
  push(armMovZ(2, 0));
  push(armBl(out.length, slotOffset(33))); // host_win_create -> x0
  push(armStr32(0, 27, 20)); // telemetry[5] = overflow rc

  // host_win_info(win1_h, scratch + 0x100) -> telemetry[3] = fb_w_px
  push(armMovReg(0, 20));
  push(armAddImm(1, 19, 0x100));
  push(armBl(out.length, slotOffset(35)));
  push(armLdr32(1, 19, 0x100));
  push(armStr32(1, 27, 12));

  // host_win_info(win2_h, scratch + 0x180) -> telemetry[4] = fb_w_px
  push(armMovReg(0, 21));
  push(armAddImm(1, 19, 0x180));
  push(armBl(out.length, slotOffset(35)));
  push(armLdr32(1, 19, 0x180));
  push(armStr32(1, 27, 16));

  // Advance virtual clock via host_sleep_ns(10_000_000) so scripted inputs at 5 ms are pumped!
  // 10_000_000 = 0x0098_9680 -> movz x0, #0x9680; movk x0, #0x0098, lsl #16
  push(armMovZ(0, 0x9680, 0));
  push(armWord(0xf2a00000 | (0x0098 << 5) | 0)); // movk x0, #0x98, lsl #16
  push(armBl(out.length, slotOffset(8))); // host_sleep_ns

  // host_input_poll(win1_h, scratch + 0x500, 4) -> telemetry[7]
  push(armMovReg(0, 20));
  push(armAddImm(1, 19, 0x500));
  push(armMovZ(2, 4));
  push(armBl(out.length, slotOffset(39)));
  push(armStr32(0, 27, 28));

  // host_input_poll(win2_h, scratch + 0x600, 4) -> telemetry[8]
  push(armMovReg(0, 21));
  push(armAddImm(1, 19, 0x600));
  push(armMovZ(2, 4));
  push(armBl(out.length, slotOffset(39)));
  push(armStr32(0, 27, 32));

  // Present 16x16 BGRX frame to win1 and win2 (scratch + 0x80 = present_desc, scratch + 0x800 = 1024 B pixels)
  push(armAddImm(1, 19, 0x80));
  push(armMovZ(2, 16));
  push(armStr32(2, 1, 0)); // w = 16
  push(armStr32(2, 1, 4)); // h = 16
  push(armMovZ(2, 64));
  push(armStr32(2, 1, 8)); // stride = 64
  push(armMovZ(2, 0));
  push(armStr32(2, 1, 12)); // flags = 0
  push(armMovReg(0, 20));
  push(armAddImm(2, 19, 0x800));
  push(armMovZ(3, 1024));
  push(armBl(out.length, slotOffset(36))); // host_win_present(win1)

  push(armMovReg(0, 21));
  push(armAddImm(1, 19, 0x80));
  push(armAddImm(2, 19, 0x800));
  push(armMovZ(3, 1024));
  push(armBl(out.length, slotOffset(36))); // host_win_present(win2)

  // Destroy win1, then create replacement win3 (160x120) and inspect via host_win_info!
  push(armMovReg(0, 20));
  push(armBl(out.length, slotOffset(34))); // host_win_destroy(win1)

  push(armMovZ(1, 160));
  push(armStr32(1, 19, 0));
  push(armMovZ(1, 120));
  push(armStr32(1, 19, 4));
  push(armMovReg(0, 19));
  push(armMovReg(1, 19));
  push(armMovZ(2, 0));
  push(armBl(out.length, slotOffset(33))); // host_win_create -> win3_h
  push(armMovReg(22, 0));

  push(armMovReg(0, 22));
  push(armAddImm(1, 19, 0x100));
  push(armBl(out.length, slotOffset(35))); // host_win_info(win3)
  push(armLdr32(1, 19, 0x100));
  push(armStr32(1, 27, 24)); // telemetry[6] = 160

  // Audio stream 1 descriptor at scratch + 0x200: 44100 Hz, 2 ch, S16_LE (1), 1024 frames
  push(armAddImm(0, 19, 0x200));
  push(armMovZ(1, 44100));
  push(armStr32(1, 0, 0));
  push(armMovZ(1, 2));
  push(armStr32(1, 0, 4));
  push(armMovZ(1, HOST_AUDIO_FMT.S16_LE));
  push(armStr32(1, 0, 8));
  push(armMovZ(1, 1024));
  push(armStr32(1, 0, 12));
  push(armBl(out.length, slotOffset(40))); // host_audio_open -> aud1_h
  push(armMovReg(23, 0));

  // Audio stream 2 descriptor at scratch + 0x240: 48000 Hz, 2 ch, F32_LE (2), 2048 frames
  push(armAddImm(0, 19, 0x240));
  push(armMovZ(1, 48000));
  push(armStr32(1, 0, 0));
  push(armMovZ(1, 2));
  push(armStr32(1, 0, 4));
  push(armMovZ(1, HOST_AUDIO_FMT.F32_LE));
  push(armStr32(1, 0, 8));
  push(armMovZ(1, 2048));
  push(armStr32(1, 0, 12));
  push(armBl(out.length, slotOffset(40))); // host_audio_open -> aud2_h
  push(armMovReg(24, 0));

  // Audio stream 3 attempt (overflow when max_audio_streams == 2): expects -EMFILE (-24)
  push(armAddImm(0, 19, 0x200));
  push(armBl(out.length, slotOffset(40)));
  push(armStr32(0, 27, 44)); // telemetry[11] = overflow rc

  // Write PCM to aud1 and aud2
  push(armMovReg(0, 23));
  push(armAddImm(1, 19, 0x800));
  push(armMovZ(2, 256));
  push(armBl(out.length, slotOffset(41))); // host_audio_write(aud1)

  push(armMovReg(0, 24));
  push(armAddImm(1, 19, 0x800));
  push(armMovZ(2, 512));
  push(armBl(out.length, slotOffset(41))); // host_audio_write(aud2)

  // host_audio_status(aud1, scratch + 0x280) -> telemetry[9] = sample_rate (+12)
  push(armMovReg(0, 23));
  push(armAddImm(1, 19, 0x280));
  push(armBl(out.length, slotOffset(42)));
  push(armLdr32(1, 19, 0x280 + 12));
  push(armStr32(1, 27, 36));

  // host_audio_status(aud2, scratch + 0x2c0) -> telemetry[10] = sample_rate (+12)
  push(armMovReg(0, 24));
  push(armAddImm(1, 19, 0x2c0));
  push(armBl(out.length, slotOffset(42)));
  push(armLdr32(1, 19, 0x2c0 + 12));
  push(armStr32(1, 27, 40));

  // Close aud1, reopen aud3, close aud2 and aud3, destroy win2 and win3
  push(armMovReg(0, 23));
  push(armBl(out.length, slotOffset(43))); // host_audio_close(aud1)

  push(armAddImm(0, 19, 0x200));
  push(armBl(out.length, slotOffset(40))); // host_audio_open -> aud3
  push(armMovReg(25, 0));

  push(armMovReg(0, 24));
  push(armBl(out.length, slotOffset(43)));
  push(armMovReg(0, 25));
  push(armBl(out.length, slotOffset(43)));
  push(armMovReg(0, 21));
  push(armBl(out.length, slotOffset(34)));
  push(armMovReg(0, 22));
  push(armBl(out.length, slotOffset(34)));

  // host_write(1, scratch + 0x400, 48)
  push(armMovZ(0, 1));
  push(armMovReg(1, 27));
  push(armMovZ(2, 48));
  push(armBl(out.length, slotOffset(2)));

  // host_exit(0)
  push(armMovZ(0, 0));
  push(armBl(out.length, slotOffset(0)));
  return out;
}

// ---- Small x86-64 encoding helpers for native Linux ELF64 test ----
function x64Call(fromOff: number, targetOff: number): number[] {
  const rel = (targetOff - (fromOff + 5)) | 0;
  return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function u32Bytes(v: number): number[] {
  const u = v >>> 0;
  return [u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
}

/**
 * Hand-authored x86-64 core that reads `HostAppInfo`, creates 2 concurrent windows + tests
 * 3rd window `-EMFILE` + destroys/reopens, opens 3 concurrent audio streams + tests 4th `-EMFILE`
 * + closes/reopens, and writes 12 u32 telemetry words (`48 B`) to stdout.
 */
function buildX64MultiAppCore(): number[] {
  const b: number[] = [];
  const emit = (xs: readonly number[]): void => {
    for (let i = 0; i < xs.length; i++) b.push(xs[i]!);
  };
  // Use callee-saved regs (SysV): rbx = scratch, r12 = ctx, r13 = win1/aud1, r14 = win2/aud2, r15 = aud3
  // Save callee-saved + align stack (5 pushes = 40 B + 8 B = 48 B; sub rsp, 8)
  // Actually core-program entry enters with rsp 16-aligned: pushing 5 regs makes rsp 8-aligned, sub rsp, 8 restores 16-align.
  emit([0x53]); // push rbx
  emit([0x41, 0x54]); // push r12
  emit([0x41, 0x55]); // push r13
  emit([0x41, 0x56]); // push r14
  emit([0x41, 0x57]); // push r15
  emit([0x48, 0x83, 0xec, 0x08]); // sub rsp, 8

  emit([0x49, 0x89, 0xfc]); // mov r12, rdi (ctx)
  emit([0x49, 0x8b, 0x5c, 0x24, 0x28]); // mov rbx, [r12 + 40] (scratch_ptr)

  // Telemetry buffer sits at [rbx + 0x400].
  // [0..2]: HostAppInfo (+64, +68, +72)
  emit([0x41, 0x8b, 0x44, 0x24, 0x40]); // mov eax, [r12 + 64]
  emit([0x89, 0x83, ...u32Bytes(0x400)]); // mov [rbx + 0x400], eax
  emit([0x41, 0x8b, 0x44, 0x24, 0x44]); // mov eax, [r12 + 68]
  emit([0x89, 0x83, ...u32Bytes(0x404)]); // mov [rbx + 0x404], eax
  emit([0x41, 0x8b, 0x44, 0x24, 0x48]); // mov eax, [r12 + 72]
  emit([0x89, 0x83, ...u32Bytes(0x408)]); // mov [rbx + 0x408], eax

  // Win1 desc at [rbx + 0x00]: 320x240
  emit([0xc7, 0x03, ...u32Bytes(320)]); // mov dword [rbx], 320
  emit([0xc7, 0x43, 0x04, ...u32Bytes(240)]); // mov dword [rbx + 4], 240
  emit([0x48, 0x89, 0xdf]); // mov rdi, rbx
  emit([0x48, 0x89, 0xde]); // mov rsi, rbx
  emit([0x31, 0xd2]); // xor edx, edx
  emit(x64Call(b.length, slotOffset(33))); // host_win_create -> win1
  emit([0x49, 0x89, 0xc5]); // mov r13, rax

  // Win2 desc at [rbx + 0x40]: 640x480
  emit([0xc7, 0x43, 0x40, ...u32Bytes(640)]);
  emit([0xc7, 0x43, 0x44, ...u32Bytes(480)]);
  emit([0x48, 0x8d, 0x7b, 0x40]); // lea rdi, [rbx + 0x40]
  emit([0x48, 0x89, 0xfe]); // mov rsi, rdi
  emit([0x31, 0xd2]); // xor edx, edx
  emit(x64Call(b.length, slotOffset(33))); // host_win_create -> win2
  emit([0x49, 0x89, 0xc6]); // mov r14, rax

  // Win3 overflow attempt -> telemetry[5]
  emit([0x48, 0x89, 0xdf]);
  emit([0x48, 0x89, 0xde]);
  emit([0x31, 0xd2]);
  emit(x64Call(b.length, slotOffset(33)));
  emit([0x89, 0x83, ...u32Bytes(0x414)]); // telemetry[5] = eax (-24)

  // host_win_info(win1, rbx + 0x100) -> telemetry[3] = fb_w_px
  emit([0x4c, 0x89, 0xef]); // mov rdi, r13
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x100)]); // lea rsi, [rbx + 0x100]
  emit(x64Call(b.length, slotOffset(35)));
  emit([0x8b, 0x83, ...u32Bytes(0x100)]);
  emit([0x89, 0x83, ...u32Bytes(0x40c)]); // telemetry[3]

  // host_win_info(win2, rbx + 0x180) -> telemetry[4] = fb_w_px
  emit([0x4c, 0x89, 0xf7]); // mov rdi, r14
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x180)]);
  emit(x64Call(b.length, slotOffset(35)));
  emit([0x8b, 0x83, ...u32Bytes(0x180)]);
  emit([0x89, 0x83, ...u32Bytes(0x410)]); // telemetry[4]

  // Destroy win1, create win3 (160x120), inspect via host_win_info -> telemetry[6]
  emit([0x4c, 0x89, 0xef]); // mov rdi, r13
  emit(x64Call(b.length, slotOffset(34)));

  emit([0xc7, 0x03, ...u32Bytes(160)]);
  emit([0xc7, 0x43, 0x04, ...u32Bytes(120)]);
  emit([0x48, 0x89, 0xdf]);
  emit([0x48, 0x89, 0xde]);
  emit([0x31, 0xd2]);
  emit(x64Call(b.length, slotOffset(33)));
  emit([0x49, 0x89, 0xc5]); // r13 = win3

  emit([0x4c, 0x89, 0xef]);
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x100)]);
  emit(x64Call(b.length, slotOffset(35)));
  emit([0x8b, 0x83, ...u32Bytes(0x100)]);
  emit([0x89, 0x83, ...u32Bytes(0x418)]); // telemetry[6] = 160

  // Destroy win2 and win3
  emit([0x4c, 0x89, 0xf7]);
  emit(x64Call(b.length, slotOffset(34)));
  emit([0x4c, 0x89, 0xef]);
  emit(x64Call(b.length, slotOffset(34)));

  // Audio stream 1 at [rbx + 0x200]: 44100 Hz, 2 ch, S16_LE, 1024 frames
  emit([0xc7, 0x83, ...u32Bytes(0x200), ...u32Bytes(44100)]);
  emit([0xc7, 0x83, ...u32Bytes(0x204), ...u32Bytes(2)]);
  emit([0xc7, 0x83, ...u32Bytes(0x208), ...u32Bytes(HOST_AUDIO_FMT.S16_LE)]);
  emit([0xc7, 0x83, ...u32Bytes(0x20c), ...u32Bytes(1024)]);
  emit([0x48, 0x8d, 0xbb, ...u32Bytes(0x200)]);
  emit(x64Call(b.length, slotOffset(40)));
  emit([0x49, 0x89, 0xc5]); // r13 = aud1

  // Audio stream 2 at [rbx + 0x220]: 48000 Hz, 2 ch, F32_LE, 2048 frames
  emit([0xc7, 0x83, ...u32Bytes(0x220), ...u32Bytes(48000)]);
  emit([0xc7, 0x83, ...u32Bytes(0x224), ...u32Bytes(2)]);
  emit([0xc7, 0x83, ...u32Bytes(0x228), ...u32Bytes(HOST_AUDIO_FMT.F32_LE)]);
  emit([0xc7, 0x83, ...u32Bytes(0x22c), ...u32Bytes(2048)]);
  emit([0x48, 0x8d, 0xbb, ...u32Bytes(0x220)]);
  emit(x64Call(b.length, slotOffset(40)));
  emit([0x49, 0x89, 0xc6]); // r14 = aud2

  // Audio stream 3 at [rbx + 0x240]: 22050 Hz, 2 ch, S16_LE, 512 frames
  emit([0xc7, 0x83, ...u32Bytes(0x240), ...u32Bytes(22050)]);
  emit([0xc7, 0x83, ...u32Bytes(0x244), ...u32Bytes(2)]);
  emit([0xc7, 0x83, ...u32Bytes(0x248), ...u32Bytes(HOST_AUDIO_FMT.S16_LE)]);
  emit([0xc7, 0x83, ...u32Bytes(0x24c), ...u32Bytes(512)]);
  emit([0x48, 0x8d, 0xbb, ...u32Bytes(0x240)]);
  emit(x64Call(b.length, slotOffset(40)));
  emit([0x49, 0x89, 0xc7]); // r15 = aud3

  // Audio stream 4 overflow attempt (max_audio_streams == 3) -> telemetry[11] = -24
  emit([0x48, 0x8d, 0xbb, ...u32Bytes(0x200)]);
  emit(x64Call(b.length, slotOffset(40)));
  emit([0x89, 0x83, ...u32Bytes(0x42c)]); // telemetry[11]

  // host_audio_status(aud1) -> telemetry[7], host_audio_status(aud2) -> telemetry[8], host_audio_status(aud3) -> telemetry[9]
  emit([0x4c, 0x89, 0xef]);
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x280)]);
  emit(x64Call(b.length, slotOffset(42)));
  emit([0x8b, 0x83, ...u32Bytes(0x280 + 12)]);
  emit([0x89, 0x83, ...u32Bytes(0x41c)]); // telemetry[7] = 44100

  emit([0x4c, 0x89, 0xf7]);
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x2a0)]);
  emit(x64Call(b.length, slotOffset(42)));
  emit([0x8b, 0x83, ...u32Bytes(0x2a0 + 12)]);
  emit([0x89, 0x83, ...u32Bytes(0x420)]); // telemetry[8] = 48000

  emit([0x4c, 0x89, 0xff]);
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x2c0)]);
  emit(x64Call(b.length, slotOffset(42)));
  emit([0x8b, 0x83, ...u32Bytes(0x2c0 + 12)]);
  emit([0x89, 0x83, ...u32Bytes(0x424)]); // telemetry[9] = 22050

  // Close aud1, reopen aud4 (32000 Hz) -> telemetry[10] = 32000, then close all
  emit([0x4c, 0x89, 0xef]);
  emit(x64Call(b.length, slotOffset(43)));

  emit([0xc7, 0x83, ...u32Bytes(0x200), ...u32Bytes(32000)]);
  emit([0x48, 0x8d, 0xbb, ...u32Bytes(0x200)]);
  emit(x64Call(b.length, slotOffset(40)));
  emit([0x49, 0x89, 0xc5]); // r13 = aud4

  emit([0x4c, 0x89, 0xef]);
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x280)]);
  emit(x64Call(b.length, slotOffset(42)));
  emit([0x8b, 0x83, ...u32Bytes(0x280 + 12)]);
  emit([0x89, 0x83, ...u32Bytes(0x428)]); // telemetry[10] = 32000

  emit([0x4c, 0x89, 0xef]);
  emit(x64Call(b.length, slotOffset(43)));
  emit([0x4c, 0x89, 0xf7]);
  emit(x64Call(b.length, slotOffset(43)));
  emit([0x4c, 0x89, 0xff]);
  emit(x64Call(b.length, slotOffset(43)));

  // host_write(1, rbx + 0x400, 48)
  emit([0xbf, ...u32Bytes(1)]);
  emit([0x48, 0x8d, 0xb3, ...u32Bytes(0x400)]);
  emit([0xba, ...u32Bytes(48)]);
  emit(x64Call(b.length, slotOffset(2)));

  // host_exit(0)
  emit([0x31, 0xff]);
  emit(x64Call(b.length, slotOffset(0)));
  return b;
}

test("host-abi-app-v2 preserves base v1 and app-v1 digests/wire offsets and validates parameterized caps fail-closed", () => {
  // Base host-abi-v1 digest remains 100% bit-identical.
  assert.equal(
    computeHostAbiSummaryDigest(),
    "sha256:08e4e67f51de910459e7f9ca1994e372d2b1b3db14212ee01d2a255c35627c28",
  );
  assert.equal(HOST_APP_V1_SLOTS.length, 14);
  assert.equal(HOST_APP_INFO_LAYOUT.appAbiVersionOffset, 64);
  assert.equal(HOST_APP_INFO_LAYOUT.maxWindowsOffset, 68);
  assert.equal(HOST_APP_INFO_LAYOUT.maxAudioStreamsOffset, 72);

  // Profile predicates
  assert.equal(hasAppV2Profile([APP_V2_PROFILE_ID]), true);
  assert.equal(hasAppV2Profile(["app-v2"]), true);
  assert.equal(hasAppV2Profile([APP_V1_PROFILE_ID]), false);
  assert.equal(hasAppV1Profile([APP_V2_PROFILE_ID]), false);
  assert.equal(hasAnyAppProfile([APP_V1_PROFILE_ID]), true);
  assert.equal(hasAnyAppProfile([APP_V2_PROFILE_ID]), true);
  assert.equal(hasAnyAppProfile([]), false);
  assert.equal(activeSlotCountForProfiles([APP_V2_PROFILE_ID]), 47);
  assert.equal(activeSlotCountForProfiles([APP_V2_PROFILE_ID, GPU_V1_PROFILE_ID]), 51);

  // Caps resolution (positive + boundary + negative)
  const defCaps = resolveAppV2Caps();
  assert.equal(defCaps.ok, true);
  if (defCaps.ok) {
    assert.equal(defCaps.caps.maxWindows, APP_V2_CAP_LIMITS.DEFAULT_MAX_WINDOWS);
    assert.equal(defCaps.caps.maxAudioStreams, APP_V2_CAP_LIMITS.DEFAULT_MAX_AUDIO_STREAMS);
  }
  assert.equal(resolveAppV2Caps({ maxWindows: 1, maxAudioStreams: 1 }).ok, true);
  assert.equal(resolveAppV2Caps({ maxWindows: 16, maxAudioStreams: 16 }).ok, true);
  for (const bad of [
    { maxWindows: 0 },
    { maxWindows: -1 },
    { maxWindows: 17 },
    { maxWindows: 1.5 },
    { maxWindows: Number.NaN },
    { maxAudioStreams: 0 },
    { maxAudioStreams: -2 },
    { maxAudioStreams: 17 },
    { maxAudioStreams: Number.POSITIVE_INFINITY },
  ]) {
    const r = resolveAppV2Caps(bad);
    assert.equal(r.ok, false, `expected invalid caps to fail: ${JSON.stringify(bad)}`);
    if (!r.ok) assert.equal(r.code, "app-v2-invalid-caps");
  }

  // Digests are distinct across app-v1 vs app-v2 and parameterized caps.
  const dV1 = computeAppV1ExtensionDigest();
  const dV2Def = computeAppV2ExtensionDigest();
  const dV2_2_3 = computeAppV2ExtensionDigest({ maxWindows: 2, maxAudioStreams: 3 });
  const dV2_3_2 = computeAppV2ExtensionDigest({ maxWindows: 3, maxAudioStreams: 2 });
  assert.notEqual(dV1, dV2Def);
  assert.notEqual(dV2Def, dV2_2_3);
  assert.notEqual(dV2_2_3, dV2_3_2);
  assert.notEqual(APP_V1_SEMANTICS_REV, APP_V2_SEMANTICS_REV);
  assert.throws(() => computeAppV2ExtensionDigest({ maxWindows: 17, maxAudioStreams: 4 }));

  // Slot resolution: app-v2 admits 33..46, app-v2+gpu-v1 admits 47..50, app-v1+app-v2 conflicts!
  const rAppV2 = resolveHostSlotsWithProfiles(["host_exit", "host_win_create", "host_audio_open"], [APP_V2_PROFILE_ID]);
  assert.equal(rAppV2.ok, true);
  const rAppV2Gpu = resolveHostSlotsWithProfiles(["host_exit", "host_win_create", "host_gpu_init"], [APP_V2_PROFILE_ID, GPU_V1_PROFILE_ID]);
  assert.equal(rAppV2Gpu.ok, true);
  const rConflict = resolveHostSlotsWithProfiles(["host_exit", "host_win_create"], [APP_V1_PROFILE_ID, APP_V2_PROFILE_ID]);
  assert.equal(rConflict.ok, false);
  if (!rConflict.ok) assert.equal(rConflict.code, "host-slot-profile-conflict");
  const rGpuOnly = resolveHostSlotsWithProfiles(["host_exit", "host_gpu_init"], [GPU_V1_PROFILE_ID]);
  assert.equal(rGpuOnly.ok, false);
  if (!rGpuOnly.ok) assert.equal(rGpuOnly.code, "host-slot-profile-required");

  // verifyCore + verifyWriteSafety accept app-v2 cores reading HostAppInfo (+64..+127) and refuse slot 47 without gpu-v1.
  const coreArm = buildArm64MultiAppCore();
  const vc = verifyCore({
    isa: "aarch64",
    bytes: coreArm,
    allowedHostSlots: [
      "host_exit",
      "host_write",
      "host_sleep_ns",
      "host_win_create",
      "host_win_destroy",
      "host_win_info",
      "host_win_present",
      "host_input_poll",
      "host_audio_open",
      "host_audio_write",
      "host_audio_status",
      "host_audio_close",
    ],
    activeProfiles: [APP_V2_PROFILE_ID],
  });
  assert.equal(vc.ok, true, vc.ok ? "" : vc.message);

  const ws = verifyWriteSafety({
    isa: "aarch64",
    bytes: coreArm,
    allowedHostSlots: [
      "host_exit",
      "host_write",
      "host_sleep_ns",
      "host_win_create",
      "host_win_destroy",
      "host_win_info",
      "host_win_present",
      "host_input_poll",
      "host_audio_open",
      "host_audio_write",
      "host_audio_status",
      "host_audio_close",
    ],
    activeProfiles: [APP_V2_PROFILE_ID],
    strictReadSafety: true,
  });
  assert.equal(ws.ok, true, ws.ok ? "" : ws.message);

  // Negative: reading HostContext + 128 under strictReadSafety still fails closed under app-v2!
  const overCtxRead = [
    ...armLdr32(1, 0, 128),
    ...armMovZ(0, 0),
    ...armBl(8, slotOffset(0)),
  ];
  const badCtx = verifyWriteSafety({
    isa: "aarch64",
    bytes: overCtxRead,
    allowedHostSlots: ["host_exit"],
    activeProfiles: [APP_V2_PROFILE_ID],
    strictReadSafety: true,
  });
  assert.equal(badCtx.ok, false);
});

test("zerolang-subject-v2 binds app-v2 caps distinctly, supports app-v2+gpu-v1, and rejects app-v1+app-v2 conflict", () => {
  const mkInput = (profiles: readonly { readonly id: string; readonly digest: string; readonly semantics_rev: string }[]) => ({
    isa: "aarch64" as const,
    cpu_level: "armv8.0-a",
    entry_mode: "core-program" as const,
    core_sha256: "sha256:" + "1".repeat(64),
    rodata_sha256: "sha256:" + "2".repeat(64),
    relative_layout_id: XPLAT_GUI_V1_LAYOUT.id,
    max_stack_bytes: 196_608,
    verifier_version: "xplat-verifier-v2",
    base_host_abi_digest: computeHostAbiSummaryDigest(),
    base_semantics_rev: "sha256:" + "0".repeat(64),
    profiles,
    actual_rodata_bytes: 0,
    proof_policy: {
      read_safety: "strict-all-reads" as const,
      fp_mode: "ftz-daz" as const,
      composed_contracts: false,
    },
    placements: [],
    effective_capability_ceiling: {
      allowed_host_slots: ["host_exit", "host_win_create"],
      allowed_sub_ops: [],
      fs_scope: "dialog-brokered" as const,
    },
  });

  const sV1 = computeVerifiedSubjectV2Digest(mkInput([
    { id: APP_V1_PROFILE_ID, digest: computeAppV1ExtensionDigest(), semantics_rev: APP_V1_SEMANTICS_REV },
  ]));
  const sV2_2 = computeVerifiedSubjectV2Digest(mkInput([
    { id: APP_V2_PROFILE_ID, digest: computeAppV2ExtensionDigest({ maxWindows: 2, maxAudioStreams: 2 }), semantics_rev: APP_V2_SEMANTICS_REV },
  ]));
  const sV2_4 = computeVerifiedSubjectV2Digest(mkInput([
    { id: APP_V2_PROFILE_ID, digest: computeAppV2ExtensionDigest({ maxWindows: 4, maxAudioStreams: 2 }), semantics_rev: APP_V2_SEMANTICS_REV },
  ]));
  const sV2Gpu = computeVerifiedSubjectV2Digest(mkInput([
    { id: APP_V2_PROFILE_ID, digest: computeAppV2ExtensionDigest({ maxWindows: 4, maxAudioStreams: 4 }), semantics_rev: APP_V2_SEMANTICS_REV },
    { id: GPU_V1_PROFILE_ID, digest: computeGpuV1ExtensionDigest(), semantics_rev: GPU_V1_SEMANTICS_REV },
  ]));
  assert.equal(sV1.ok, true);
  assert.equal(sV2_2.ok, true);
  assert.equal(sV2_4.ok, true);
  assert.equal(sV2Gpu.ok, true);
  if (sV1.ok && sV2_2.ok && sV2_4.ok && sV2Gpu.ok) {
    assert.notEqual(sV1.digest, sV2_2.digest);
    assert.notEqual(sV2_2.digest, sV2_4.digest);
    assert.notEqual(sV2_4.digest, sV2Gpu.digest);
  }

  // Negative: combining app-v1 and app-v2 fails closed with subject-v2-duplicate-profile!
  const sConflict = computeVerifiedSubjectV2Digest(mkInput([
    { id: APP_V1_PROFILE_ID, digest: computeAppV1ExtensionDigest(), semantics_rev: APP_V1_SEMANTICS_REV },
    { id: APP_V2_PROFILE_ID, digest: computeAppV2ExtensionDigest(), semantics_rev: APP_V2_SEMANTICS_REV },
  ]));
  assert.equal(sConflict.ok, false);
  if (!sConflict.ok) assert.equal(sConflict.code, "subject-v2-duplicate-profile");
});

test("ZLAPPV1 app-v2 payload header packs/verifies parameterized caps and fails closed on invalid or forged headers", () => {
  const exitArm = [...armMovZ(0, 0), ...armBl(4, slotOffset(0))];
  const exitX64 = [0x31, 0xff, ...x64Call(2, slotOffset(0))];

  // Default app-v1 payload keeps APP_V2 flag clear and header+36 == 0.
  const pV1 = packAppPayloadV1({ isa: "aarch64", coreBytes: exitArm, allowedSlotIndices: [0] });
  assert.equal(pV1.ok, true);
  if (!pV1.ok) return;
  assert.equal(pV1.appV2, false);
  assert.equal(pV1.maxWindows, 1);
  assert.equal(pV1.maxAudioStreams, 1);
  const vV1 = verifyAppPayloadV1ForIsa(pV1.payload, "aarch64");
  assert.equal(vV1.ok, true);
  if (vV1.ok) {
    assert.equal(vV1.appV2, false);
    assert.equal(vV1.maxWindows, 1);
    assert.equal(vV1.maxAudioStreams, 1);
    assert.equal(vV1.flags & APP_PAYLOAD_FLAGS.APP_V2, 0);
  }

  // Positive: app-v2 default (4/4), custom (2/3), boundaries (1/1, 16/16), and app-v2+gpu-v1 on both ISAs.
  const pDef = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: exitArm,
    allowedSlotIndices: [0, 33, 40],
    enableAppV2: true,
  });
  assert.equal(pDef.ok, true, pDef.ok ? "" : pDef.message);
  if (!pDef.ok) return;
  assert.equal(pDef.appV2, true);
  assert.equal(pDef.maxWindows, 4);
  assert.equal(pDef.maxAudioStreams, 4);

  const vDef = verifyAppPayloadV1ForIsa(pDef.payload, "aarch64");
  assert.equal(vDef.ok, true, vDef.ok ? "" : vDef.message);
  if (vDef.ok) {
    assert.equal(vDef.appV2, true);
    assert.equal(vDef.maxWindows, 4);
    assert.equal(vDef.maxAudioStreams, 4);
    assert.notEqual(vDef.flags & APP_PAYLOAD_FLAGS.APP_V2, 0);
  }

  const pCustom = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: exitX64,
    allowedSlotIndices: [0, 33, 40, 47],
    enableAppV2: true,
    maxWindows: 2,
    maxAudioStreams: 16,
    enableGpuV1: true,
  });
  assert.equal(pCustom.ok, true, pCustom.ok ? "" : pCustom.message);
  if (!pCustom.ok) return;
  const vCustom = verifyAppPayloadV1ForIsa(pCustom.payload, "x86_64");
  assert.equal(vCustom.ok, true, vCustom.ok ? "" : vCustom.message);
  if (vCustom.ok) {
    assert.equal(vCustom.appV2, true);
    assert.equal(vCustom.maxWindows, 2);
    assert.equal(vCustom.maxAudioStreams, 16);
    assert.notEqual(vCustom.flags & APP_PAYLOAD_FLAGS.GPU_V1, 0);
  }

  // Negative 1: caps without enableAppV2 refused fail-closed.
  const badNoV2 = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: exitArm,
    allowedSlotIndices: [0],
    maxWindows: 2,
  });
  assert.equal(badNoV2.ok, false);
  if (!badNoV2.ok) assert.equal(badNoV2.code, "app-v2-profile-required");

  // Negative 2: out-of-range caps refused fail-closed.
  for (const caps of [
    { maxWindows: 0, maxAudioStreams: 2 },
    { maxWindows: 17, maxAudioStreams: 2 },
    { maxWindows: 2, maxAudioStreams: 0 },
    { maxWindows: 2, maxAudioStreams: 17 },
  ]) {
    const r = packAppPayloadV1({
      isa: "aarch64",
      coreBytes: exitArm,
      allowedSlotIndices: [0],
      enableAppV2: true,
      ...caps,
    });
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "app-v2-invalid-caps");
  }

  // Negative 3: forged non-zero header+36 on app-v1 payload refused fail-closed.
  const forgedV1Res = pV1.payload.slice();
  forgedV1Res[36] = 2;
  const badV1Res = verifyAppPayloadV1(forgedV1Res);
  assert.equal(badV1Res.ok, false);
  if (!badV1Res.ok) assert.equal(badV1Res.code, "app-payload-reserved-bits");

  // Negative 4: forged non-zero upper 16 bits in header+36 on app-v2 payload refused fail-closed.
  const forgedV2Upper = pDef.payload.slice();
  forgedV2Upper[38] = 1;
  const badV2Upper = verifyAppPayloadV1(forgedV2Upper);
  assert.equal(badV2Upper.ok, false);
  if (!badV2Upper.ok) assert.equal(badV2Upper.code, "app-payload-reserved-bits");

  // Negative 5: forged cap=0 or cap=17 in app-v2 header refused fail-closed.
  const forgedWin0 = pDef.payload.slice();
  forgedWin0[36] = 0;
  const badWin0 = verifyAppPayloadV1(forgedWin0);
  assert.equal(badWin0.ok, false);
  if (!badWin0.ok) assert.equal(badWin0.code, "app-v2-invalid-caps");

  const forgedAud17 = pDef.payload.slice();
  forgedAud17[37] = 17;
  const badAud17 = verifyAppPayloadV1(forgedAud17);
  assert.equal(badAud17.ok, false);
  if (!badAud17.ok) assert.equal(badAud17.code, "app-v2-invalid-caps");

  // Negative 6: body tamper on app-v2 payload still caught by SHA-256.
  const tamperedBody = pDef.payload.slice();
  tamperedBody[APP_PAYLOAD_HEADER_BYTES]! ^= 0x01;
  const badTamper = verifyAppPayloadV1(tamperedBody);
  assert.equal(badTamper.ok, false);
  if (!badTamper.ok) assert.equal(badTamper.code, "app-payload-sha256-mismatch");
});

test("Headless Replay v2 executes multi-window and multi-audio app-v2 core, enforces caps, routes per-window input, and fails closed on cross-cap replay", () => {
  const coreBytes = buildArm64MultiAppCore();
  const allowedHostSlots = [
    "host_exit",
    "host_write",
    "host_sleep_ns",
    "host_win_create",
    "host_win_destroy",
    "host_win_info",
    "host_win_present",
    "host_input_poll",
    "host_audio_open",
    "host_audio_write",
    "host_audio_status",
    "host_audio_close",
  ];
  const scriptedInput = [
    { timestamp_ns: 2_000_000, kind: HOST_INPUT_KIND.KEY_DOWN, code: 0x04, windowIndex: 0 },
    { timestamp_ns: 3_000_000, kind: HOST_INPUT_KIND.KEY_UP, code: 0x04, windowIndex: 0 },
    { timestamp_ns: 4_000_000, kind: HOST_INPUT_KIND.KEY_DOWN, code: 0x05, windowIndex: 1 },
  ];

  // 1. Positive: app-v2 with maxWindows=2, maxAudioStreams=2
  const runV2 = runHeadlessAppV2({
    coreBytes,
    allowedHostSlots,
    enableAppV2: true,
    maxWindows: 2,
    maxAudioStreams: 2,
    scriptedInput,
  });
  assert.equal(runV2.ok, true, runV2.ok ? "" : runV2.message);
  if (!runV2.ok) return;
  assert.equal(runV2.outcome, "exited", runV2.detail);
  assert.equal(runV2.exitCode, 0);
  assert.equal(runV2.transcript.profile_id, APP_V2_PROFILE_ID);
  assert.equal(runV2.framesPresented, 2);
  assert.equal(runV2.audioWrites, 2);
  assert.equal(runV2.stdout.length, 48);

  const dv = new DataView(runV2.stdout.buffer, runV2.stdout.byteOffset, runV2.stdout.byteLength);
  assert.equal(dv.getUint32(0, true), 2, "HostAppInfo.app_abi_version must be 2");
  assert.equal(dv.getUint32(4, true), 2, "HostAppInfo.max_windows must be 2");
  assert.equal(dv.getUint32(8, true), 2, "HostAppInfo.max_audio_streams must be 2");
  assert.equal(dv.getUint32(12, true), 320, "win1 fb_w_px");
  assert.equal(dv.getUint32(16, true), 640, "win2 fb_w_px");
  assert.equal(dv.getInt32(20, true), HOST_ERRNO.EMFILE, "3rd concurrent window must fail with -EMFILE");
  assert.equal(dv.getUint32(24, true), 160, "replacement win3 after destroy must succeed with 160px width");
  assert.equal(dv.getUint32(28, true), 2, "win1 must receive exactly 2 events routed to windowIndex 0");
  assert.equal(dv.getUint32(32, true), 1, "win2 must receive exactly 1 event routed to windowIndex 1");
  assert.equal(dv.getUint32(36, true), 44100, "aud1 sample rate");
  assert.equal(dv.getUint32(40, true), 48000, "aud2 sample rate");
  assert.equal(dv.getInt32(44, true), HOST_ERRNO.EMFILE, "3rd concurrent audio stream must fail with -EMFILE");

  // 2. Deterministic replay with identical options passes bit-for-bit.
  const repOk = replayHeadlessAppV2(
    {
      coreBytes,
      allowedHostSlots,
      enableAppV2: true,
      maxWindows: 2,
      maxAudioStreams: 2,
      scriptedInput,
    },
    runV2.transcript,
  );
  assert.equal(repOk.ok, true);
  if (repOk.ok) {
    assert.equal(repOk.outcome, "exited", repOk.detail);
    assert.equal(repOk.transcript.transcript_sha256, runV2.transcript.transcript_sha256);
  }

  // 3. Negative replay: replaying app-v2 transcript under app-v1 or different caps fails closed!
  const repAsV1 = replayHeadlessAppV2({ coreBytes, allowedHostSlots, scriptedInput }, runV2.transcript);
  assert.equal(repAsV1.ok, true);
  if (repAsV1.ok) assert.equal(repAsV1.outcome, "replay-mismatch");

  const repWrongCaps = replayHeadlessAppV2(
    {
      coreBytes,
      allowedHostSlots,
      enableAppV2: true,
      maxWindows: 4,
      maxAudioStreams: 2,
      scriptedInput,
    },
    runV2.transcript,
  );
  assert.equal(repWrongCaps.ok, true);
  if (repWrongCaps.ok) assert.equal(repWrongCaps.outcome, "replay-mismatch");

  // 4. Negative runtime: running the same core under app-v1 enforces single-window / single-audio caps (1/1).
  const runV1 = runHeadlessAppV2({ coreBytes, allowedHostSlots, scriptedInput });
  assert.equal(runV1.ok, true, runV1.ok ? "" : runV1.message);
  if (runV1.ok) {
    assert.equal(runV1.outcome, "exited");
    assert.equal(runV1.transcript.profile_id, APP_V1_PROFILE_ID);
    const dv1 = new DataView(runV1.stdout.buffer, runV1.stdout.byteOffset, runV1.stdout.byteLength);
    assert.equal(dv1.getUint32(0, true), 1, "app-v1 app_abi_version == 1");
    assert.equal(dv1.getUint32(4, true), 1, "app-v1 max_windows == 1");
    assert.equal(dv1.getUint32(8, true), 1, "app-v1 max_audio_streams == 1");
    assert.equal(dv1.getUint32(12, true), 320, "app-v1 win1 succeeded");
    assert.equal(dv1.getUint32(16, true), 0, "app-v1 win2 failed (-EMFILE) so win2 info stayed 0");
    assert.equal(dv1.getInt32(20, true), HOST_ERRNO.EMFILE, "app-v1 win3 failed with -EMFILE");
    assert.equal(dv1.getUint32(36, true), 44100, "app-v1 aud1 succeeded");
    assert.equal(dv1.getUint32(40, true), 0, "app-v1 aud2 failed (-EMFILE) so aud2 status stayed 0");
  }

  // 5. Negative options fail closed.
  const badOpt1 = runHeadlessAppV2({ coreBytes, allowedHostSlots, maxWindows: 2 });
  assert.equal(badOpt1.ok, false);
  if (!badOpt1.ok) assert.equal(badOpt1.code, "app-v2-profile-required");

  const badOpt2 = runHeadlessAppV2({ coreBytes, allowedHostSlots, enableAppV2: true, maxWindows: 17 });
  assert.equal(badOpt2.ok, false);
  if (!badOpt2.ok) assert.equal(badOpt2.code, "app-v2-invalid-caps");
});

test("Headless Replay v2 matches native runtimes by refusing a second simultaneous GPU context across multiple app-v2 windows (-EMFILE)", () => {
  // Hand-authored AArch64 core: creates win1 + win2, initializes gpu1 on win1, attempts gpu2 on win2
  // (expects -EMFILE = -24), destroys win2 (leaving gpu1 alive), destroys win1 (retiring gpu1),
  // creates win3, initializes gpu3 (succeeds >= 0), writes [gpu1_h, gpu2_rc, gpu3_h] to stdout.
  const out: number[] = [];
  const push = (w: number[]): void => {
    for (let i = 0; i < w.length; i++) out.push(w[i]!);
  };
  push(armMovReg(26, 0)); // x26 = ctx
  push(armLdr64(19, 26, 40)); // x19 = scratch
  push(armAddImm(27, 19, 0x400)); // x27 = telemetry out

  // win1 (64x64)
  push(armMovZ(1, 64));
  push(armStr32(1, 19, 0));
  push(armStr32(1, 19, 4));
  push(armMovReg(0, 19));
  push(armMovReg(1, 19));
  push(armMovZ(2, 0));
  push(armBl(out.length, slotOffset(33)));
  push(armMovReg(20, 0)); // x20 = win1

  // win2 (64x64)
  push(armMovReg(0, 19));
  push(armMovReg(1, 19));
  push(armMovZ(2, 0));
  push(armBl(out.length, slotOffset(33)));
  push(armMovReg(21, 0)); // x21 = win2

  // gpu_desc at scratch + 0x100 (all zeros -> default budget)
  // host_gpu_init(win1, scratch + 0x100) -> gpu1
  push(armMovReg(0, 20));
  push(armAddImm(1, 19, 0x100));
  push(armBl(out.length, slotOffset(47)));
  push(armMovReg(22, 0));
  push(armStr32(0, 27, 0)); // telemetry[0] = gpu1_h (> 0)

  // host_gpu_init(win2, scratch + 0x100) -> MUST return -EMFILE (-24)!
  push(armMovReg(0, 21));
  push(armAddImm(1, 19, 0x100));
  push(armBl(out.length, slotOffset(47)));
  push(armStr32(0, 27, 4)); // telemetry[1] = -24

  // Destroy win2 (gpu1 owned by win1 stays alive, so another gpu_init on win1 still returns -EMFILE)
  push(armMovReg(0, 21));
  push(armBl(out.length, slotOffset(34)));
  push(armMovReg(0, 20));
  push(armAddImm(1, 19, 0x100));
  push(armBl(out.length, slotOffset(47)));
  push(armStr32(0, 27, 8)); // telemetry[2] = -24

  // Destroy win1 (retires gpu1), create win3, host_gpu_init(win3) MUST succeed (> 0)!
  push(armMovReg(0, 20));
  push(armBl(out.length, slotOffset(34)));
  push(armMovReg(0, 19));
  push(armMovReg(1, 19));
  push(armMovZ(2, 0));
  push(armBl(out.length, slotOffset(33)));
  push(armMovReg(23, 0)); // win3
  push(armMovReg(0, 23));
  push(armAddImm(1, 19, 0x100));
  push(armBl(out.length, slotOffset(47)));
  push(armStr32(0, 27, 12)); // telemetry[3] = gpu3_h (> 0)

  // host_write(1, scratch + 0x400, 16) + host_exit(0)
  push(armMovZ(0, 1));
  push(armMovReg(1, 27));
  push(armMovZ(2, 16));
  push(armBl(out.length, slotOffset(2)));
  push(armMovZ(0, 0));
  push(armBl(out.length, slotOffset(0)));

  const res = runHeadlessAppV2({
    coreBytes: out,
    allowedHostSlots: ["host_exit", "host_write", "host_win_create", "host_win_destroy", "host_gpu_init"],
    enableAppV2: true,
    maxWindows: 2,
    maxAudioStreams: 2,
    enableGpuV1: true,
  });
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (!res.ok) return;
  assert.equal(res.outcome, "exited", res.detail);
  assert.equal(res.exitCode, 0);
  assert.equal(res.stdout.length, 16);
  const dv = new DataView(res.stdout.buffer, res.stdout.byteOffset, res.stdout.byteLength);
  assert.ok(dv.getInt32(0, true) > 0, "first GPU context must succeed");
  assert.equal(dv.getInt32(4, true), HOST_ERRNO.EMFILE, "second simultaneous GPU context on win2 must return -EMFILE");
  assert.equal(dv.getInt32(8, true), HOST_ERRNO.EMFILE, "destroying unrelated win2 must keep win1 GPU context active");
  assert.ok(dv.getInt32(12, true) > 0, "destroying GPU-owning win1 must release the single GPU slot for win3");
});

test("CLI xplat-app-pack, xplat-app-verify-image, and xplat-app-run support --app-v2 caps end-to-end (headless + native Linux) and fail closed on invalid flags", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-app-v2-cli-"));
  try {
    const armCorePath = join(dir, "multi-arm64.hex");
    writeFileSync(armCorePath, bytesToHexFile(buildArm64MultiAppCore()), "utf8");
    const slotsCsv =
      "host_exit,host_write,host_sleep_ns,host_win_create,host_win_destroy,host_win_info,host_win_present,host_input_poll,host_audio_open,host_audio_write,host_audio_status,host_audio_close";

    // Negative CLI flags fail closed with exit 2.
    assert.equal(
      runCli(["xplat-app-pack", "--target", "darwin-aarch64", "--file", armCorePath, "--max-windows", "2", "--out", join(dir, "bad.pay")]).status,
      2,
    );
    assert.equal(
      runCli(["xplat-app-pack", "--target", "darwin-aarch64", "--file", armCorePath, "--max-audio-streams", "2", "--out", join(dir, "bad.pay")]).status,
      2,
    );
    assert.equal(
      runCli(["xplat-app-pack", "--target", "darwin-aarch64", "--file", armCorePath, "--app-v2", "--max-windows", "0", "--out", join(dir, "bad.pay")]).status,
      2,
    );
    assert.equal(
      runCli(["xplat-app-pack", "--target", "darwin-aarch64", "--file", armCorePath, "--app-v2", "--max-windows", "17", "--out", join(dir, "bad.pay")]).status,
      2,
    );
    assert.equal(
      runCli(["xplat-app-pack", "--target", "darwin-aarch64", "--file", armCorePath, "--app-v2", "--max-audio-streams", "17", "--out", join(dir, "bad.pay")]).status,
      2,
    );
    assert.equal(
      runCli(["xplat-app-run", "--target", "darwin-aarch64", "--file", armCorePath, "--max-windows", "2"]).status,
      2,
    );

    // Positive CLI pack + receipt for app-v2.
    const payPath = join(dir, "multi-arm64.zlapp");
    const recPath = join(dir, "multi-arm64.receipt.json");
    const pk = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      armCorePath,
      "--slots",
      slotsCsv,
      "--strict-reads",
      "--app-v2",
      "--max-windows",
      "2",
      "--max-audio-streams",
      "2",
      "--receipt",
      recPath,
      "--out",
      payPath,
    ]);
    assert.equal(pk.status, 0, `pack failed: ${pk.stdout} ${pk.stderr}`);
    const pkJson = JSON.parse(pk.stdout) as {
      ok: boolean;
      app_v2: boolean;
      max_windows: number;
      max_audio_streams: number;
    };
    assert.equal(pkJson.ok, true);
    assert.equal(pkJson.app_v2, true);
    assert.equal(pkJson.max_windows, 2);
    assert.equal(pkJson.max_audio_streams, 2);

    const rec = JSON.parse(readFileSync(recPath, "utf8")) as {
      profile: string;
      app_v2: boolean;
      max_windows: number;
      max_audio_streams: number;
    };
    assert.equal(rec.profile, "app-v2");
    assert.equal(rec.app_v2, true);
    assert.equal(rec.max_windows, 2);
    assert.equal(rec.max_audio_streams, 2);

    // Positive CLI headless run with --app-v2 --max-windows 2 --max-audio-streams 2.
    const hr = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--file",
      armCorePath,
      "--slots",
      slotsCsv,
      "--strict-reads",
      "--app-v2",
      "--max-windows",
      "2",
      "--max-audio-streams",
      "2",
    ]);
    assert.equal(hr.status, 0, `headless run failed: ${hr.stdout} ${hr.stderr}`);
    const hrJson = JSON.parse(hr.stdout) as {
      ok: boolean;
      app_v2: boolean;
      max_windows: number;
      max_audio_streams: number;
      stdout_hex: string;
    };
    assert.equal(hrJson.ok, true);
    assert.equal(hrJson.app_v2, true);
    assert.equal(hrJson.max_windows, 2);
    assert.equal(hrJson.max_audio_streams, 2);
    const outBuf = Buffer.from(hrJson.stdout_hex, "hex");
    assert.equal(outBuf.length, 48);
    assert.equal(outBuf.readUInt32LE(0), 2);
    assert.equal(outBuf.readUInt32LE(4), 2);
    assert.equal(outBuf.readUInt32LE(8), 2);
    assert.equal(outBuf.readUInt32LE(12), 320);
    assert.equal(outBuf.readUInt32LE(16), 640);
    assert.equal(outBuf.readInt32LE(20), HOST_ERRNO.EMFILE);

    // Live Linux x86-64 ELF64 template execution with --app-v2 --max-windows 2 --max-audio-streams 3!
    if (process.platform === "linux" && process.arch === "x64") {
      const ccCheck = spawnSync("clang", ["--version"], { encoding: "utf8" });
      if (ccCheck.status === 0) {
        const tplBin = join(dir, "app-template-linux");
        const compile = spawnSync(
          "clang",
          [
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,--build-id=none",
            "-o",
            tplBin,
            join(ROOT, "native", "app-template-linux.c"),
          ],
          { encoding: "utf8", timeout: 30_000 },
        );
        assert.equal(compile.status, 0, `linux template compile failed: ${compile.stderr}`);

        const x64CorePath = join(dir, "multi-x64.hex");
        writeFileSync(x64CorePath, bytesToHexFile(buildX64MultiAppCore()), "utf8");
        const x64Slots =
          "host_exit,host_write,host_win_create,host_win_destroy,host_win_info,host_audio_open,host_audio_status,host_audio_close";
        const imgPath = join(dir, "multi-x64-app");

        const pkLin = runCli([
          "xplat-app-pack",
          "--target",
          "linux-x86_64",
          "--file",
          x64CorePath,
          "--slots",
          x64Slots,
          "--strict-reads",
          "--app-v2",
          "--max-windows",
          "2",
          "--max-audio-streams",
          "3",
          "--template",
          tplBin,
          "--verify-image",
          "--out",
          imgPath,
        ]);
        assert.equal(pkLin.status, 0, `linux pack failed: ${pkLin.stdout} ${pkLin.stderr}`);

        // Positive verify-image with matching app-v2 caps.
        const verOk = runCli([
          "xplat-app-verify-image",
          "--target",
          "linux-x86_64",
          "--file",
          x64CorePath,
          "--slots",
          x64Slots,
          "--strict-reads",
          "--app-v2",
          "--max-windows",
          "2",
          "--max-audio-streams",
          "3",
          "--template",
          tplBin,
          "--image",
          imgPath,
        ]);
        assert.equal(verOk.status, 0, `verify-image failed: ${verOk.stdout} ${verOk.stderr}`);

        // Negative verify-image with mismatched caps or app-v1 fails closed!
        const verMismatchCaps = runCli([
          "xplat-app-verify-image",
          "--target",
          "linux-x86_64",
          "--file",
          x64CorePath,
          "--slots",
          x64Slots,
          "--strict-reads",
          "--app-v2",
          "--max-windows",
          "4",
          "--max-audio-streams",
          "3",
          "--template",
          tplBin,
          "--image",
          imgPath,
        ]);
        assert.equal(verMismatchCaps.status, 1, "mismatched --max-windows must fail verify-image");

        const verAsV1 = runCli([
          "xplat-app-verify-image",
          "--target",
          "linux-x86_64",
          "--file",
          x64CorePath,
          "--slots",
          x64Slots,
          "--strict-reads",
          "--template",
          tplBin,
          "--image",
          imgPath,
        ]);
        assert.equal(verAsV1.status, 1, "verifying app-v2 image as app-v1 must fail closed");

        // Live native execution of the patched app-v2 Linux binary!
        const natRun = runCli([
          "xplat-app-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--file",
          x64CorePath,
          "--slots",
          x64Slots,
          "--strict-reads",
          "--app-v2",
          "--max-windows",
          "2",
          "--max-audio-streams",
          "3",
          "--template",
          tplBin,
          "--image",
          imgPath,
        ]);
        assert.equal(natRun.status, 0, `native linux run failed: ${natRun.stdout} ${natRun.stderr}`);
        const natJson = JSON.parse(natRun.stdout) as {
          ok: boolean;
          app_v2: boolean;
          max_windows: number;
          max_audio_streams: number;
          stdout_hex: string;
        };
        assert.equal(natJson.ok, true);
        assert.equal(natJson.app_v2, true);
        assert.equal(natJson.max_windows, 2);
        assert.equal(natJson.max_audio_streams, 3);
        const linOut = Buffer.from(natJson.stdout_hex, "hex");
        assert.equal(linOut.length, 48);
        assert.equal(linOut.readUInt32LE(0), 2, "native linux HostAppInfo.app_abi_version == 2");
        assert.equal(linOut.readUInt32LE(4), 2, "native linux HostAppInfo.max_windows == 2");
        assert.equal(linOut.readUInt32LE(8), 3, "native linux HostAppInfo.max_audio_streams == 3");
        assert.equal(linOut.readUInt32LE(12), 320, "native linux win1 fb_w_px");
        assert.equal(linOut.readUInt32LE(16), 640, "native linux win2 fb_w_px");
        assert.equal(linOut.readInt32LE(20), HOST_ERRNO.EMFILE, "native linux 3rd window == -EMFILE");
        assert.equal(linOut.readUInt32LE(24), 160, "native linux replacement win3 fb_w_px");
        assert.equal(linOut.readUInt32LE(28), 44100, "native linux aud1 rate");
        assert.equal(linOut.readUInt32LE(32), 48000, "native linux aud2 rate");
        assert.equal(linOut.readUInt32LE(36), 22050, "native linux aud3 rate");
        assert.equal(linOut.readUInt32LE(40), 32000, "native linux replacement aud4 rate");
        assert.equal(linOut.readInt32LE(44), HOST_ERRNO.EMFILE, "native linux 4th audio == -EMFILE");
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
