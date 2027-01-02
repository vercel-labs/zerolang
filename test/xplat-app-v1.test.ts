import { test } from "node:test";
import assert from "node:assert/strict";

import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, FPCR_FZ, STEP_OK } from "../src/arm64/emu/state.ts";
import {
  APP_V1_PROFILE_ID,
  APP_V1_SEMANTICS_REV,
  HOST_APP_INFO_LAYOUT,
  HOST_APP_V1_SLOTS,
  HOST_AUDIO_FMT,
  HOST_AUDIO_STATUS_FLAGS,
  HOST_CTX_FLAGS,
  HOST_ERRNO,
  HOST_INPUT_KIND,
  HOST_PRESENT_FLAGS,
  HOST_TIMER_WAIT_FLAGS,
  HOST_WIN_FLAGS,
  HOST_WIN_MODE_OP,
  HOST_TRANSCRIPT_V2_SCHEMA,
  XPLAT_GUI_V1_LAYOUT,
  computeAppV1ExtensionDigest,
  computeHostAbiSummaryDigest,
  computeTranscriptV2Digest,
  computeVerifiedSubjectV2Digest,
  replayHeadlessAppV2,
  resolveHostSlotsWithProfiles,
  runHeadlessAppV2,
  slotOffset,
  verifyCore,
  type HostCallTranscriptV2,
} from "../src/xplat/index.ts";

function armBl(fromOff: number, targetOff: number): number[] {
  const w = (0x94000000 | (((targetOff - fromOff) >> 2) & 0x03ffffff)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armLdr64(rt: number, rn: number, byteOff: number): number[] {
  const w = (0xf9400000 | ((byteOff >> 3) << 10) | (rn << 5) | rt) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armLdr32(rt: number, rn: number, byteOff: number): number[] {
  const w = (0xb9400000 | ((byteOff >> 2) << 10) | (rn << 5) | rt) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armStr32(rt: number, rn: number, byteOff: number): number[] {
  const w = (0xb9000000 | ((byteOff >> 2) << 10) | (rn << 5) | rt) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armMovZ(rd: number, imm16: number, hw: number = 0): number[] {
  const w = (0xd2800000 | (hw << 21) | (imm16 << 5) | rd) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armMovReg(rd: number, rm: number): number[] {
  const w = (0xaa0003e0 | (rm << 16) | rd) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armAddImm(rd: number, rn: number, imm12: number): number[] {
  const w = (0x91000000 | (imm12 << 10) | (rn << 5) | rd) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armBcond(cond: number, byteOff: number): number[] {
  const imm19 = ((byteOff >> 2) & 0x7ffff) >>> 0;
  const w = (0x54000000 | (imm19 << 5) | (cond & 0xf)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

test("host-abi-app-v1 keeps sealed base v1 digest bit-identical, bounds all 14 slots to <=4 args, and gates slots 33..46 behind opt-in profile", () => {
  // Sealed base v1 digest must remain 100% untouched!
  assert.equal(
    computeHostAbiSummaryDigest(),
    "sha256:08e4e67f51de910459e7f9ca1994e372d2b1b3db14212ee01d2a255c35627c28",
  );
  assert.equal(HOST_APP_V1_SLOTS.length, 15);
  for (let i = 0; i < HOST_APP_V1_SLOTS.length; i++) {
    const s = HOST_APP_V1_SLOTS[i]!;
    const expectedIdx = i < 14 ? 33 + i : 51;
    assert.equal(s.index, expectedIdx);
    assert.equal(s.offset, slotOffset(expectedIdx));
    assert.ok(s.args.length <= 4, `${s.name} exceeds 4 register args (${String(s.args.length)})`);
  }
  assert.equal(HOST_APP_INFO_LAYOUT.baseOffset, 64);
  assert.equal(HOST_APP_INFO_LAYOUT.sizeBytes, 64);
  assert.equal(XPLAT_GUI_V1_LAYOUT.coreCodeMaxBytes, 0x1000000);
  assert.equal(XPLAT_GUI_V1_LAYOUT.rodataOffsetFromCore, 0x1000000);
  assert.equal(XPLAT_GUI_V1_LAYOUT.rodataMaxBytes, 0x4000000);
  assert.equal(XPLAT_GUI_V1_LAYOUT.contextHeaderBytes, 128);

  // Without app-v1 profile, slot 33 is refused!
  const noProf = resolveHostSlotsWithProfiles(["host_exit", "host_win_create"]);
  assert.equal(noProf.ok, false);
  if (!noProf.ok) assert.equal(noProf.code, "host-slot-profile-required");

  // With app-v1 profile, slot 33 resolves cleanly!
  const withProf = resolveHostSlotsWithProfiles(["host_exit", "host_win_create"], [APP_V1_PROFILE_ID]);
  assert.equal(withProf.ok, true);

  // verifyCore without activeProfiles refuses slot 33 (`core-reserved-host-slot`), accepts with app-v1, and STILL refuses slot 47!
  const call33: number[] = [
    ...armMovReg(1, 0),
    ...armMovZ(2, 0),
    ...armBl(8, slotOffset(33)),
    ...armMovZ(0, 0),
    ...armBl(16, slotOffset(0)),
  ];
  const rBase = verifyCore({ isa: "aarch64", bytes: call33, allowedHostSlots: ["host_exit"] });
  assert.equal(rBase.ok, false);
  if (!rBase.ok) assert.equal(rBase.code, "core-reserved-host-slot");

  const rApp = verifyCore({
    isa: "aarch64",
    bytes: call33,
    allowedHostSlots: ["host_exit", "host_win_create"],
    activeProfiles: [APP_V1_PROFILE_ID],
  });
  assert.equal(rApp.ok, true, rApp.ok ? "" : rApp.message);

  const call47: number[] = [
    ...armMovReg(1, 0),
    ...armMovZ(2, 0),
    ...armBl(8, slotOffset(47)),
    ...armMovZ(0, 0),
    ...armBl(16, slotOffset(0)),
  ];
  const r47 = verifyCore({
    isa: "aarch64",
    bytes: call47,
    allowedHostSlots: ["host_exit", "host_win_create"],
    activeProfiles: [APP_V1_PROFILE_ID],
  });
  assert.equal(r47.ok, false);
  if (!r47.ok) assert.equal(r47.code, "core-reserved-host-slot");
});

test("zerolang-subject-v2 binds all v1+profile+placement+ceiling inputs and rejects missing gpu-v1->app-v1 dependency", () => {
  const zeroSha = "sha256:" + "a".repeat(64);
  const baseInput = {
    isa: "aarch64" as const,
    cpu_level: "armv8.0-a",
    entry_mode: "core-program" as const,
    core_sha256: zeroSha,
    rodata_sha256: "sha256:" + "b".repeat(64),
    relative_layout_id: XPLAT_GUI_V1_LAYOUT.id,
    max_stack_bytes: 196_608,
    verifier_version: "xplat-verifier-v2",
    base_host_abi_digest: computeHostAbiSummaryDigest(),
    base_semantics_rev: "sha256:" + "c".repeat(64),
    profiles: [
      { id: APP_V1_PROFILE_ID, digest: computeAppV1ExtensionDigest(), semantics_rev: APP_V1_SEMANTICS_REV },
    ],
    actual_rodata_bytes: 4096,
    proof_policy: {
      read_safety: "strict-all-reads" as const,
      fp_mode: "ftz-daz" as const,
      composed_contracts: true,
    },
    placements: [
      {
        range_start: 64,
        range_end: 128,
        entry_offset: 64,
        id: "core-arm64/memcpy",
        version: "0.0.0",
        isa: "aarch64" as const,
        code_sha256: "sha256:" + "d".repeat(64),
        rodata_sha256: "sha256:" + "e".repeat(64),
        contract_sha256: "sha256:" + "f".repeat(64),
      },
    ],
    effective_capability_ceiling: {
      allowed_host_slots: ["host_exit", "host_win_create"],
      allowed_sub_ops: ["gui-cursor-shape"],
      fs_scope: "dialog-brokered" as const,
    },
  };
  const d1 = computeVerifiedSubjectV2Digest(baseInput);
  assert.equal(d1.ok, true);

  // Changing actual_rodata_bytes or allowed_sub_ops MUST change digest!
  const d2 = computeVerifiedSubjectV2Digest({ ...baseInput, actual_rodata_bytes: 8192 });
  assert.equal(d2.ok, true);
  if (d1.ok && d2.ok) assert.notEqual(d1.digest, d2.digest);

  const d3 = computeVerifiedSubjectV2Digest({
    ...baseInput,
    effective_capability_ceiling: { ...baseInput.effective_capability_ceiling, allowed_sub_ops: ["gui-fullscreen"] },
  });
  assert.equal(d3.ok, true);
  if (d1.ok && d3.ok) assert.notEqual(d1.digest, d3.digest);

  // gpu-v1 without app-v1 MUST fail closed!
  const badDep = computeVerifiedSubjectV2Digest({
    ...baseInput,
    profiles: [{ id: "gpu-v1", digest: zeroSha, semantics_rev: zeroSha }],
  });
  assert.equal(badDep.ok, false);
  if (!badDep.ok) assert.equal(badDep.code, "subject-v2-missing-profile-dep");

  // Overlapping placements MUST fail closed!
  const badOverlap = computeVerifiedSubjectV2Digest({
    ...baseInput,
    placements: [
      baseInput.placements[0]!,
      { ...baseInput.placements[0]!, range_start: 100, range_end: 160, entry_offset: 100 },
    ],
  });
  assert.equal(badOverlap.ok, false);
  if (!badOverlap.ok) assert.equal(badOverlap.code, "subject-v2-overlapping-placement");
});

test("src/arm64/emu FPCR.FZ flushes subnormal f32/f64 inputs and underflowing outputs to signed zero while preserving IEEE mode when clear", () => {
  const runOp = (word: number, v0: number, v1: number, fpcr: number): number => {
    const mem = new EmuMemory(65536);
    mem.mapPages(0x1000, 0x1000, PERM_R | PERM_X, true);
    mem.loadBytes(0x1000, Uint8Array.from([word & 0xff, (word >> 8) & 0xff, (word >> 16) & 0xff, (word >> 24) & 0xff]));
    const cpu = new Arm64Cpu();
    cpu.fpcr = fpcr;
    cpu.setPc(0x1000);
    cpu.v[0] = v0 >>> 0;
    cpu.v[4] = v1 >>> 0;
    const rc = stepCpu(cpu, mem);
    assert.equal(rc, STEP_OK);
    return cpu.v[0]! >>> 0;
  };

  // `fadd s0, s0, s1` = 0x1e212800; `fmul s0, s0, s1` = 0x1e210800; `fneg s0, s0` = 0x1e214000
  const FADD_S0_S0_S1 = 0x1e212800;
  const FMUL_S0_S0_S1 = 0x1e210800;
  const FNEG_S0_S0 = 0x1e214000;
  const POS_SUB = 0x0000_0001; // +1.4e-45
  const NEG_SUB = 0x8000_0001; // -1.4e-45

  // IEEE default (fpcr = 0): subnormal input preserved.
  assert.equal(runOp(FADD_S0_S0_S1, POS_SUB, 0x0000_0000, 0), POS_SUB);
  // FPCR.FZ: +subnormal + +0.0 -> +0.0; -subnormal + -0.0 -> -0.0!
  assert.equal(runOp(FADD_S0_S0_S1, POS_SUB, 0x0000_0000, FPCR_FZ), 0x0000_0000);
  assert.equal(runOp(FADD_S0_S0_S1, NEG_SUB, 0x8000_0000, FPCR_FZ), 0x8000_0000);
  // Underflowing normal product: 2^-65 * 2^-65 = 2^-130 (f32 subnormal!) -> flushed to +0.0 under FPCR.FZ, non-zero under IEEE!
  const TWO_M65 = 0x1f00_0000; // exp = 127 - 65 = 62 = 0x3e -> 0x1f000000
  assert.notEqual(runOp(FMUL_S0_S0_S1, TWO_M65, TWO_M65, 0), 0);
  assert.equal(runOp(FMUL_S0_S0_S1, TWO_M65, TWO_M65, FPCR_FZ), 0x0000_0000);
  // Non-arithmetic bitwise FNEG does NOT flush subnormal even with FPCR.FZ!
  assert.equal(runOp(FNEG_S0_S0, POS_SUB, 0, FPCR_FZ), NEG_SUB);
});

test("Headless Replay v2 executes a 16-frame app-v1 core with audio null-sink, scripted input, brokered dialogs, handle separation, and fail-closed replay", () => {
  // Build a verified AArch64 `app-v1` core:
  //   x19 = scratch_ptr ([x0+40])
  //   Check HostContext.flags ([x0+4] & FTZ_ACTIVE) == 1 and HostAppInfo.app_abi_version ([x0+64]) == 1
  //   Write HostWinDesc (320x180, RESIZABLE) at scratch+0; host_win_create -> x20
  //   Check host_close(x20) == -EBADF; host_win_set_mode(x20, FULLSCREEN, 1) == -EPERM
  //   Write HostAudioDesc (48000, 2, S16_LE, 1024) at scratch+64; host_audio_open -> x21
  //   host_audio_write(x21, scratch+1024, 512); host_audio_status(x21, scratch+96)
  //   Loop 16 frames: host_win_present(x20, desc@scratch+128, pixels@scratch+2048, 64*4*4) w/ WAIT_VSYNC
  //                   host_timer_wait_until(x20, 0, WAKE_ON_INPUT)
  //                   host_input_poll(x20, scratch+256, 8)
  //   host_win_info(x20, scratch+512)
  //   host_dialog_save(x20, scratch+640) -> x22; host_write(x22, scratch+704, 4); host_close(x22)
  //   host_dialog_open(x20, scratch+640) -> x23; host_read(x23, scratch+720, 4); host_close(x23)
  //   host_audio_close(x21); host_win_destroy(x20); host_exit(0)
  const code: number[] = [];
  code.push(...armLdr64(19, 0, 40)); // x19 = scratch
  // Check ctx.flags & 1 != 0 and HostAppInfo.app_abi_version == 1
  code.push(...armLdr32(1, 0, 4));
  code.push(...armLdr32(2, 0, 64));
  code.push(...armStr32(1, 19, 760));
  code.push(...armStr32(2, 19, 764));

  // HostWinDesc @ scratch+0: w=320, h=180, flags=RESIZABLE(1)
  code.push(...armMovZ(1, 320), ...armStr32(1, 19, 0));
  code.push(...armMovZ(1, 180), ...armStr32(1, 19, 4));
  code.push(...armMovZ(1, HOST_WIN_FLAGS.RESIZABLE), ...armStr32(1, 19, 8));
  code.push(...armMovReg(0, 19), ...armMovReg(1, 19), ...armMovZ(2, 0));
  code.push(...armBl(code.length, slotOffset(33))); // host_win_create -> x0
  code.push(...armMovReg(20, 0)); // x20 = win_h

  // Negative checks inside core: host_close(win_h) == -EBADF; host_win_set_mode(win_h, FULLSCREEN, 1) == -EPERM
  code.push(...armMovReg(0, 20));
  code.push(...armBl(code.length, slotOffset(3)));
  code.push(...armMovReg(0, 20), ...armMovZ(1, HOST_WIN_MODE_OP.FULLSCREEN), ...armMovZ(2, 1));
  code.push(...armBl(code.length, slotOffset(38)));

  // HostAudioDesc @ scratch+64: rate=48000, ch=2, fmt=S16_LE(1), buf_frames=1024
  code.push(...armMovZ(1, 48000), ...armStr32(1, 19, 64));
  code.push(...armMovZ(1, 2), ...armStr32(1, 19, 68));
  code.push(...armMovZ(1, HOST_AUDIO_FMT.S16_LE), ...armStr32(1, 19, 72));
  code.push(...armMovZ(1, 1024), ...armStr32(1, 19, 76));
  code.push(...armAddImm(0, 19, 64));
  code.push(...armBl(code.length, slotOffset(40))); // host_audio_open -> x0
  code.push(...armMovReg(21, 0)); // x21 = audio_h

  // host_audio_write(x21, scratch+1024, 512) & host_audio_status(x21, scratch+96)
  code.push(...armMovReg(0, 21), ...armAddImm(1, 19, 1024), ...armMovZ(2, 512));
  code.push(...armBl(code.length, slotOffset(41)));
  code.push(...armMovReg(0, 21), ...armAddImm(1, 19, 96));
  code.push(...armBl(code.length, slotOffset(42)));

  // HostPresentDesc @ scratch+128: w=16, h=4, stride=64, flags=WAIT_VSYNC(1)
  code.push(...armMovZ(1, 16), ...armStr32(1, 19, 128));
  code.push(...armMovZ(1, 4), ...armStr32(1, 19, 132));
  code.push(...armMovZ(1, 64), ...armStr32(1, 19, 136));
  code.push(...armMovZ(1, HOST_PRESENT_FLAGS.WAIT_VSYNC), ...armStr32(1, 19, 140));

  // 16-frame render + timer + input loop (x24 = 16 down to 0)
  code.push(...armMovZ(24, 16));
  const loopOff = code.length;
  code.push(...armStr32(24, 19, 2048)); // vary pixel 0 each frame so SHA-256 differs per frame!
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 128), ...armAddImm(2, 19, 2048), ...armMovZ(3, 256));
  code.push(...armBl(code.length, slotOffset(36))); // host_win_present
  code.push(...armMovReg(0, 20), ...armMovZ(1, 0), ...armMovZ(2, HOST_TIMER_WAIT_FLAGS.WAKE_ON_INPUT));
  code.push(...armBl(code.length, slotOffset(44))); // host_timer_wait_until
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 256), ...armMovZ(2, 8));
  code.push(...armBl(code.length, slotOffset(39))); // host_input_poll
  // subs x24, x24, #1 -> 0xf1000718
  code.push(0x18, 0x07, 0x00, 0xf1);
  code.push(...armBcond(1, loopOff - code.length)); // b.ne loop

  // host_win_info(x20, scratch+512)
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 512));
  code.push(...armBl(code.length, slotOffset(35)));

  // Brokered save + atomic close: write "PNG!" (0x21474e50) at scratch+704
  code.push(...armMovZ(1, 0x4e50, 0), 0xe1, 0x28, 0xa4, 0xf2); // movk x1, #0x2147, lsl #16
  code.push(...armStr32(1, 19, 704));
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 640));
  code.push(...armBl(code.length, slotOffset(46))); // host_dialog_save -> x22
  code.push(...armMovReg(22, 0));
  code.push(...armMovReg(0, 22), ...armAddImm(1, 19, 704), ...armMovZ(2, 4));
  code.push(...armBl(code.length, slotOffset(2))); // host_write
  code.push(...armMovReg(0, 22));
  code.push(...armBl(code.length, slotOffset(3))); // host_close (commits atomic save!)

  // Brokered open + read + close, with a second open of the same fixture that reuses the one
  // charged copy.
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 640));
  code.push(...armBl(code.length, slotOffset(45))); // host_dialog_open -> x23
  code.push(...armMovReg(23, 0));
  code.push(...armMovReg(0, 20), ...armAddImm(1, 19, 640));
  code.push(...armBl(code.length, slotOffset(45))); // host_dialog_open again -> x24
  code.push(...armMovReg(24, 0));
  code.push(...armMovReg(0, 24));
  code.push(...armBl(code.length, slotOffset(3))); // host_close the second handle
  code.push(...armMovReg(0, 23), ...armAddImm(1, 19, 720), ...armMovZ(2, 4));
  code.push(...armBl(code.length, slotOffset(1))); // host_read
  code.push(...armMovReg(0, 23));
  code.push(...armBl(code.length, slotOffset(3))); // host_close

  // Clean shutdown: host_audio_close(x21), host_win_destroy(x20), host_exit(0)
  code.push(...armMovReg(0, 21));
  code.push(...armBl(code.length, slotOffset(43)));
  code.push(...armMovReg(0, 20));
  code.push(...armBl(code.length, slotOffset(34)));
  code.push(...armMovZ(0, 0));
  code.push(...armBl(code.length, slotOffset(0)));

  const allowedSlots = [
    "host_exit",
    "host_read",
    "host_write",
    "host_close",
    "host_win_create",
    "host_win_destroy",
    "host_win_info",
    "host_win_present",
    "host_win_set_mode",
    "host_input_poll",
    "host_audio_open",
    "host_audio_write",
    "host_audio_status",
    "host_audio_close",
    "host_timer_wait_until",
    "host_dialog_open",
    "host_dialog_save",
  ];

  const runOpts = {
    coreBytes: code,
    allowedHostSlots: allowedSlots,
    allowedSubOps: ["gui-cursor-shape"], // intentionally omit gui-fullscreen!
    nullAudioSink: true,
    scriptedInput: [
      { timestamp_ns: 20_000_000, kind: HOST_INPUT_KIND.KEY_DOWN, code: 4 }, // HID 'A'
      { timestamp_ns: 100_000_000, kind: HOST_INPUT_KIND.WIN_CLOSE },
    ],
    dialogFixture: {
      openData: Buffer.from("DATA", "utf8"),
      saveAllowed: true,
    },
  };

  const live = runHeadlessAppV2(runOpts);
  assert.equal(live.ok, true, live.ok ? "" : live.message);
  if (!live.ok) return;
  assert.equal(live.outcome, "exited");
  assert.equal(live.exitCode, 0);
  assert.equal(live.framesPresented, 16);
  assert.equal(live.presentedDigests.length, 16);
  assert.equal(new Set(live.presentedDigests.map((d) => d.sha256)).size, 16, "each presented frame has distinct SHA-256");
  assert.equal(live.audioWrites, 1);
  assert.equal(live.savedDocuments.length, 1);
  assert.equal(Buffer.from(live.savedDocuments[0]!).toString("utf8"), "PNG!");
  assert.equal(live.transcript.schema, HOST_TRANSCRIPT_V2_SCHEMA);

  // A transcript payload budget bounds what repeated dialog reads keep in host memory: the entry
  // count alone let a guest grow the transcript without limit.
  const capped = runHeadlessAppV2({ ...runOpts, maxTranscriptBytes: 64 });
  assert.equal(capped.ok, true, capped.ok ? "" : capped.message);
  if (capped.ok) {
    assert.equal(capped.outcome, "transcript-cap-exceeded", "dialog reads must stop at the transcript budget");
    assert.ok(capped.transcript.entries.length < live.transcript.entries.length);
  }

  // The fixture is copied once and charged to the output budget, not copied per open: a copy that
  // does not fit is refused with -ENOSPC instead of living outside every budget.
  const tooTight = runHeadlessAppV2({ ...runOpts, maxOutputBytes: 4 });
  assert.equal(tooTight.ok, true, tooTight.ok ? "" : tooTight.message);
  if (tooTight.ok) {
    const openEntry = tooTight.transcript.entries.find((e) => e.slot_name === "host_dialog_open");
    assert.ok(openEntry !== undefined, "the core opens a dialog");
    assert.equal(openEntry!.result, HOST_ERRNO.ENOSPC, "a fixture copy outside the budget is refused");
  }

  // A second open of the same fixture reuses the one charged copy: with a budget that fits exactly
  // one copy, both opens succeed instead of the second one being refused for bytes already charged.
  const reopen = runHeadlessAppV2({ ...runOpts, maxOutputBytes: 8 });
  assert.equal(reopen.ok, true, reopen.ok ? "" : reopen.message);
  if (reopen.ok) {
    const opens = reopen.transcript.entries.filter((e) => e.slot_name === "host_dialog_open");
    assert.equal(opens.length, 2, "the core opens the fixture twice");
    for (const o of opens) assert.ok(o.result >= 0, `cached fixture reopen must succeed, got ${String(o.result)}`);
  }

  // The transcript keeps payloads as digest references, so a normal render must not be cut short
  // by pixel bytes the transcript never holds (16 frames of 32x32 BGRA is 64 KiB of pixels,
  // where the retained form is a digest reference per frame).
  const rendered = runHeadlessAppV2({ ...runOpts, maxTranscriptBytes: 5_000 });
  assert.equal(rendered.ok, true, rendered.ok ? "" : rendered.message);
  if (rendered.ok) assert.equal(rendered.outcome, "exited", "a normal render must fit the transcript budget");

  // Verify in-core negative checks from transcript:
  // entry 1: host_close(win_h) == -EBADF; entry 2: host_win_set_mode(FULLSCREEN) == -EPERM (-1)
  assert.equal(live.transcript.entries[1]!.slot_name, "host_close");
  assert.equal(live.transcript.entries[1]!.result, HOST_ERRNO.EBADF);
  assert.equal(live.transcript.entries[2]!.slot_name, "host_win_set_mode");
  assert.equal(live.transcript.entries[2]!.result, -1);

  // Verify audio_status reported NO_DEVICE bit (bit 24 of cap_frames field at byte offset 7)
  const audioStatusEntry = live.transcript.entries.find((e) => e.slot_name === "host_audio_status")!;
  const audioStatusBytes = Buffer.from(audioStatusEntry.out_hex, "hex");
  const capWord = audioStatusBytes.readUInt32LE(4);
  assert.equal((capWord >>> 24) & HOST_AUDIO_STATUS_FLAGS.NO_DEVICE, HOST_AUDIO_STATUS_FLAGS.NO_DEVICE);

  // Verify authoritative 256-bit HID key-pressed bitmap in host_win_info has bit 4 ('A') set!
  const winInfoEntry = live.transcript.entries.find((e) => e.slot_name === "host_win_info")!;
  const winInfoBytes = Buffer.from(winInfoEntry.out_hex, "hex");
  assert.equal((winInfoBytes[64]! & (1 << 4)) !== 0, true);

  // 1. Positive strict replay: 16 frames replay identically with zero truncation, AND double-replay is idempotent!
  const repOk = replayHeadlessAppV2(runOpts, live.transcript);
  assert.equal(repOk.ok, true, repOk.ok ? "" : repOk.message);
  if (repOk.ok) {
    assert.equal(repOk.outcome, "exited");
    assert.equal(repOk.exitCode, 0);
    assert.equal(repOk.framesPresented, 16);
    assert.equal(repOk.transcript.entries.length, live.transcript.entries.length);
    assert.equal(repOk.transcript.transcript_sha256, live.transcript.transcript_sha256);
    const repTwice = replayHeadlessAppV2(runOpts, repOk.transcript);
    assert.equal(repTwice.ok, true);
    if (repTwice.ok) {
      assert.equal(repTwice.outcome, "exited");
      assert.equal(repTwice.transcript.transcript_sha256, live.transcript.transcript_sha256);
    }
  }

  // 2. Negative cross-profile replay mismatch!
  const badProfBase = { ...live.transcript, profile_id: "host-abi-v1" };
  const badProfTranscript: HostCallTranscriptV2 = {
    ...badProfBase,
    transcript_sha256: computeTranscriptV2Digest(badProfBase),
  };
  const repBadProf = replayHeadlessAppV2(runOpts, badProfTranscript);
  assert.equal(repBadProf.ok, true);
  if (repBadProf.ok) assert.equal(repBadProf.outcome, "replay-mismatch");

  // 3. Negative slot-mask / sub-ops replay mismatch!
  const repBadSubOps = replayHeadlessAppV2({ ...runOpts, allowedSubOps: ["gui-fullscreen"] }, live.transcript);
  assert.equal(repBadSubOps.ok, true);
  if (repBadSubOps.ok) assert.equal(repBadSubOps.outcome, "replay-mismatch");

  // 4. Negative mutated pixel payload SHA-256 digest replay mismatch!
  const mutatedEntries = live.transcript.entries.map((e) =>
    e.slot_name === "host_win_present" && e.payload_in !== null
      ? { ...e, payload_in: { sha256: "sha256:" + "0".repeat(64), bytes: e.payload_in.bytes } }
      : e,
  );
  const mutatedBase = { ...live.transcript, entries: mutatedEntries };
  const mutatedTranscript: HostCallTranscriptV2 = {
    ...mutatedBase,
    transcript_sha256: computeTranscriptV2Digest(mutatedBase),
  };
  const repMutPix = replayHeadlessAppV2(runOpts, mutatedTranscript);
  assert.equal(repMutPix.ok, true);
  if (repMutPix.ok) assert.equal(repMutPix.outcome, "replay-mismatch");

  // 5. Transcript cap fails closed (`transcript-cap-exceeded`) — NEVER silently truncates!
  const capRes = runHeadlessAppV2({ ...runOpts, maxTranscriptEntries: 5 });
  assert.equal(capRes.ok, true);
  if (capRes.ok) assert.equal(capRes.outcome, "transcript-cap-exceeded");

  // 6. Terminal-outcome replay mismatch fails closed even if all entries match!
  const badTermBase = { ...live.transcript, outcome: "fault" as const, exit_code: null, signal: 11 };
  const badTermTranscript: HostCallTranscriptV2 = {
    ...badTermBase,
    transcript_sha256: computeTranscriptV2Digest(badTermBase),
  };
  const repBadTerm = replayHeadlessAppV2(runOpts, badTermTranscript);
  assert.equal(repBadTerm.ok, true);
  if (repBadTerm.ok) assert.equal(repBadTerm.outcome, "replay-mismatch");

  // 7. Replay security: oversized out_hex past declared ptr_w ceiling (host_win_info = 96 B),
  // malformed hex, and out_hex on a slot without ptr_w all fail closed!
  const oversizedEntries = live.transcript.entries.map((e) =>
    e.slot_name === "host_win_info" ? { ...e, out_hex: "aa".repeat(128) } : e,
  );
  const oversizedBase = { ...live.transcript, entries: oversizedEntries };
  const repOversized = replayHeadlessAppV2(runOpts, {
    ...oversizedBase,
    transcript_sha256: computeTranscriptV2Digest(oversizedBase),
  });
  assert.equal(repOversized.ok, true);
  if (repOversized.ok) assert.equal(repOversized.outcome, "replay-mismatch");

  const badHexEntries = live.transcript.entries.map((e) =>
    e.slot_name === "host_win_info" ? { ...e, out_hex: "zz" } : e,
  );
  const badHexBase = { ...live.transcript, entries: badHexEntries };
  const repBadHex = replayHeadlessAppV2(runOpts, {
    ...badHexBase,
    transcript_sha256: computeTranscriptV2Digest(badHexBase),
  });
  assert.equal(repBadHex.ok, true);
  if (repBadHex.ok) assert.equal(repBadHex.outcome, "replay-mismatch");

  const strayOutEntries = live.transcript.entries.map((e) =>
    e.slot_name === "host_win_destroy" ? { ...e, out_hex: "00" } : e,
  );
  const strayOutBase = { ...live.transcript, entries: strayOutEntries };
  const repStrayOut = replayHeadlessAppV2(runOpts, {
    ...strayOutBase,
    transcript_sha256: computeTranscriptV2Digest(strayOutBase),
  });
  assert.equal(repStrayOut.ok, true);
  if (repStrayOut.ok) assert.equal(repStrayOut.outcome, "replay-mismatch");
});

test("Headless Replay v2 supports host_mem_alloc/free + replay mapping, WAKE_ON_AUDIO watermark pacing, and immediate WAKE_ON_INPUT on queued input", () => {
  // Core 1: allocate 4096 B, write to [ptr], free 4096 B, exit(0).
  // Checks: host_mem_free returns 0 (not -ENOSYS), replay maps fresh pages & unmaps on free, and overlapping replay alloc fails closed!
  const allocCore: number[] = [];
  allocCore.push(...armMovZ(0, 4096));
  allocCore.push(...armBl(allocCore.length, slotOffset(4))); // host_mem_alloc -> x0
  allocCore.push(...armMovReg(19, 0));
  allocCore.push(...armMovZ(1, 0x1234));
  allocCore.push(...armStr32(1, 19, 0)); // touch allocated page (faults if replay fails to map!)
  allocCore.push(...armMovReg(0, 19), ...armMovZ(1, 4096));
  allocCore.push(...armBl(allocCore.length, slotOffset(5))); // host_mem_free -> 0
  allocCore.push(...armMovZ(0, 0));
  allocCore.push(...armBl(allocCore.length, slotOffset(0))); // host_exit(0)

  const allocOpts = {
    coreBytes: allocCore,
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
    allowUnverified: true,
  };
  const allocLive = runHeadlessAppV2(allocOpts);
  assert.equal(allocLive.ok, true, allocLive.ok ? "" : allocLive.message);
  if (!allocLive.ok) return;
  assert.equal(allocLive.outcome, "exited");
  assert.equal(allocLive.transcript.entries[1]!.slot_name, "host_mem_free");
  assert.equal(allocLive.transcript.entries[1]!.result, 0);

  // Positive replay of alloc + write + free succeeds!
  const allocRep = replayHeadlessAppV2(allocOpts, allocLive.transcript);
  assert.equal(allocRep.ok, true);
  if (allocRep.ok) assert.equal(allocRep.outcome, "exited");

  // Negative replay: forged alloc pointer inside core code VA (0x4000) fails closed!
  const forgedEntries = allocLive.transcript.entries.map((e) =>
    e.slot_index === 4 ? { ...e, result: 0x4000 } : e,
  );
  const forgedBase = { ...allocLive.transcript, entries: forgedEntries };
  const forgedRes = replayHeadlessAppV2(allocOpts, {
    ...forgedBase,
    transcript_sha256: computeTranscriptV2Digest(forgedBase),
  });
  assert.equal(forgedRes.ok, true);
  if (forgedRes.ok) assert.equal(forgedRes.outcome, "replay-mismatch");

  // Core 2: WAKE_ON_AUDIO wakes at 50% watermark BEFORE 500ms deadline with 0 underruns,
  // and WAKE_ON_INPUT wakes IMMEDIATELY (without advancing time) when input is already queued!
  const schedCore: number[] = [];
  schedCore.push(...armLdr64(19, 0, 40)); // x19 = scratch
  // Create window
  schedCore.push(...armMovZ(1, 320), ...armStr32(1, 19, 0));
  schedCore.push(...armMovZ(1, 180), ...armStr32(1, 19, 4));
  schedCore.push(...armMovZ(1, HOST_WIN_FLAGS.RESIZABLE), ...armStr32(1, 19, 8));
  schedCore.push(...armMovReg(0, 19), ...armMovReg(1, 19), ...armMovZ(2, 0));
  schedCore.push(...armBl(schedCore.length, slotOffset(33)));
  schedCore.push(...armMovReg(20, 0)); // x20 = win_h
  // Open 48000 Hz stereo S16 audio (1024 frames = 4096 B) and fill 1024 frames
  schedCore.push(...armMovZ(1, 48000), ...armStr32(1, 19, 64));
  schedCore.push(...armMovZ(1, 2), ...armStr32(1, 19, 68));
  schedCore.push(...armMovZ(1, HOST_AUDIO_FMT.S16_LE), ...armStr32(1, 19, 72));
  schedCore.push(...armMovZ(1, 1024), ...armStr32(1, 19, 76));
  schedCore.push(...armAddImm(0, 19, 64));
  schedCore.push(...armBl(schedCore.length, slotOffset(40)));
  schedCore.push(...armMovReg(21, 0)); // x21 = audio_h
  schedCore.push(...armMovReg(0, 21), ...armAddImm(1, 19, 1024), ...armMovZ(2, 4096));
  schedCore.push(...armBl(schedCore.length, slotOffset(41))); // fill 1024/1024 frames!
  // Wait until deadline = 500_000_000 ns (0x1dcd_6500) with WAKE_ON_AUDIO -> must wake around ~11.67 ms (512 frames left, 0 underruns)!
  schedCore.push(...armMovReg(0, 20));
  schedCore.push(...armMovZ(1, 0x6500, 0), 0xa1, 0xb9, 0xa3, 0xf2); // movk x1, #0x1dcd, lsl #16 -> 500_000_000
  schedCore.push(...armMovZ(2, HOST_TIMER_WAIT_FLAGS.WAKE_ON_AUDIO));
  schedCore.push(...armBl(schedCore.length, slotOffset(44)));
  // Query audio status -> must show 0 underruns!
  schedCore.push(...armMovReg(0, 21), ...armAddImm(1, 19, 128));
  schedCore.push(...armBl(schedCore.length, slotOffset(42)));
  // Now call host_timer_wait_until(win_h, 500_000_000, WAKE_ON_INPUT) while input at 5_000_000 ns is ALREADY queued!
  // Must wake IMMEDIATELY at current virtualNowNs without advancing toward 500 ms!
  schedCore.push(...armMovReg(0, 20));
  schedCore.push(...armMovZ(1, 0x6500, 0), 0xa1, 0xb9, 0xa3, 0xf2);
  schedCore.push(...armMovZ(2, HOST_TIMER_WAIT_FLAGS.WAKE_ON_INPUT));
  schedCore.push(...armBl(schedCore.length, slotOffset(44)));
  schedCore.push(...armMovZ(0, 0));
  schedCore.push(...armBl(schedCore.length, slotOffset(0)));

  const schedRes = runHeadlessAppV2({
    coreBytes: schedCore,
    allowedHostSlots: [
      "host_exit",
      "host_win_create",
      "host_audio_open",
      "host_audio_write",
      "host_audio_status",
      "host_timer_wait_until",
    ],
    scriptedInput: [
      { timestamp_ns: 5_000_000, kind: HOST_INPUT_KIND.KEY_DOWN, code: 4 },
    ],
  });
  assert.equal(schedRes.ok, true, schedRes.ok ? "" : schedRes.message);
  if (!schedRes.ok) return;
  assert.equal(schedRes.outcome, "exited");
  const timerCalls = schedRes.transcript.entries.filter((e) => e.slot_name === "host_timer_wait_until");
  assert.equal(timerCalls.length, 2);
  // First timer call (WAKE_ON_AUDIO): woke at ~11.67 ms (< 20 ms, NOT 500 ms!) with AUDIO bit set and 0 underruns!
  assert.ok(timerCalls[0]!.virtual_ns < 20_000_000, `expected audio watermark wakeup < 20ms, got ${String(timerCalls[0]!.virtual_ns)}`);
  assert.equal((timerCalls[0]!.result & 2) !== 0, true, "expected AUDIO wake reason");
  const stEntry = schedRes.transcript.entries.find((e) => e.slot_name === "host_audio_status")!;
  const stBuf = Buffer.from(stEntry.out_hex, "hex");
  assert.equal(stBuf.readUInt32LE(8), 0, "expected 0 audio underruns at watermark wakeup");
  // Second timer call (WAKE_ON_INPUT with already-queued input): did NOT advance virtual_ns at all!
  assert.equal(timerCalls[1]!.virtual_ns, timerCalls[0]!.virtual_ns, "already-queued input must wake immediately without advancing virtual_ns");
  assert.equal((timerCalls[1]!.result & 4) !== 0, true, "expected INPUT wake reason");
});

test("Headless Replay v2 enforces a single shared total output byte budget across stdout, stderr, and dialog writes", () => {
  // Verified core writes 64 B to stdout (3x) and 64 B to stderr (2x) = 320 B attempted, under maxOutputBytes = 128!
  const spamCore: number[] = [];
  spamCore.push(...armLdr64(19, 0, 40)); // x19 = scratch
  // 5 iterations: first 3 to fd=1 (stdout), last 2 to fd=2 (stderr)
  for (let i = 0; i < 5; i++) {
    spamCore.push(...armMovZ(0, i < 3 ? 1 : 2));
    spamCore.push(...armMovReg(1, 19));
    spamCore.push(...armMovZ(2, 64));
    spamCore.push(...armBl(spamCore.length, slotOffset(2))); // host_write
  }
  spamCore.push(...armMovZ(0, 0));
  spamCore.push(...armBl(spamCore.length, slotOffset(0))); // host_exit(0)

  const res = runHeadlessAppV2({
    coreBytes: spamCore,
    allowedHostSlots: ["host_exit", "host_write"],
    maxOutputBytes: 128,
  });
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (!res.ok) return;
  assert.equal(res.outcome, "exited");
  assert.equal(res.stdout.length + res.stderr.length, 128, "total captured output must stay within shared budget");
  const writes = res.transcript.entries.filter((e) => e.slot_name === "host_write");
  assert.equal(writes.length, 5);
  assert.equal(writes[0]!.result, 64);
  assert.equal(writes[1]!.result, 64);
  assert.equal(writes[2]!.result, HOST_ERRNO.ENOSPC);
  assert.equal(writes[3]!.result, HOST_ERRNO.ENOSPC);
  assert.equal(writes[4]!.result, HOST_ERRNO.ENOSPC);
});

test("Headless Replay v2 and SubjectV2 enforce replay byte/seq/time bounds, safe virtual clock, input queue cap, strict 32-bit handles, and digest/ISA validation", () => {
  // 1. SubjectV2 rejects malformed digests, out-of-range max_stack_bytes, alias duplicates, and mismatched placement ISA.
  const validSha = "sha256:" + "a".repeat(64);
  const baseSubj = {
    isa: "aarch64" as const,
    cpu_level: "armv8.0-a",
    entry_mode: "core-program" as const,
    core_sha256: validSha,
    rodata_sha256: validSha,
    relative_layout_id: "xplat-gui-v1",
    max_stack_bytes: 16384,
    verifier_version: "xplat-verifier-v2",
    base_host_abi_digest: validSha,
    base_semantics_rev: validSha,
    profiles: [
      { id: APP_V1_PROFILE_ID, digest: computeAppV1ExtensionDigest(), semantics_rev: APP_V1_SEMANTICS_REV },
    ],
    actual_rodata_bytes: 0,
    proof_policy: { read_safety: "strict-all-reads" as const, fp_mode: "ftz-daz" as const, composed_contracts: false },
    placements: [],
    effective_capability_ceiling: { allowed_host_slots: ["host_exit"], allowed_sub_ops: [], fs_scope: "none" as const },
  };
  assert.equal(computeVerifiedSubjectV2Digest({ ...baseSubj, core_sha256: "not-a-sha" }).ok, false);
  assert.equal(computeVerifiedSubjectV2Digest({ ...baseSubj, max_stack_bytes: -1 }).ok, false);
  assert.equal(
    computeVerifiedSubjectV2Digest({
      ...baseSubj,
      profiles: [
        { id: APP_V1_PROFILE_ID, digest: computeAppV1ExtensionDigest(), semantics_rev: APP_V1_SEMANTICS_REV },
        { id: "app-v1", digest: computeAppV1ExtensionDigest(), semantics_rev: APP_V1_SEMANTICS_REV },
      ],
    }).ok,
    false,
  );
  assert.equal(
    computeVerifiedSubjectV2Digest({
      ...baseSubj,
      placements: [
        {
          range_start: 16,
          range_end: 32,
          entry_offset: 16,
          id: "demo/fn",
          version: "0.0.0",
          isa: "x86_64",
          code_sha256: validSha,
          rodata_sha256: validSha,
          contract_sha256: validSha,
        },
      ],
    }).ok,
    false,
  );

  // 2. Replay enforces maxTranscriptBytes and rejects non-monotonic virtual_ns / bad seq.
  const infoCore: number[] = [];
  infoCore.push(...armLdr64(19, 0, 40)); // x19 = scratch
  infoCore.push(...armMovZ(1, 64));
  infoCore.push(...armStr32(1, 19, 0));
  infoCore.push(...armStr32(1, 19, 4));
  infoCore.push(...armMovZ(1, 0));
  infoCore.push(...armStr32(1, 19, 8));
  infoCore.push(...armMovReg(0, 19));
  infoCore.push(...armMovZ(1, 0));
  infoCore.push(...armMovZ(2, 0));
  infoCore.push(...armBl(infoCore.length, slotOffset(33))); // host_win_create
  infoCore.push(...armMovReg(20, 0));
  infoCore.push(...armMovReg(1, 19));
  infoCore.push(...armBl(infoCore.length, slotOffset(35))); // host_win_info (writes 96 B -> 192 hex chars)
  infoCore.push(...armMovZ(0, 0));
  infoCore.push(...armBl(infoCore.length, slotOffset(0))); // host_exit

  const liveInfo = runHeadlessAppV2({
    coreBytes: infoCore,
    allowedHostSlots: ["host_exit", "host_win_create", "host_win_info"],
    allowUnverified: true,
  });
  assert.equal(liveInfo.ok, true);
  if (!liveInfo.ok) return;
  assert.equal(liveInfo.outcome, "exited");

  const repBudget = replayHeadlessAppV2(
    {
      coreBytes: infoCore,
      allowedHostSlots: ["host_exit", "host_win_create", "host_win_info"],
      allowUnverified: true,
      maxTranscriptBytes: 10,
    },
    liveInfo.transcript,
  );
  assert.equal(repBudget.ok, true);
  if (repBudget.ok) {
    assert.equal(repBudget.outcome, "replay-mismatch");
    assert.match(repBudget.detail, /maxTranscriptBytes/);
  }

  const badEntries = liveInfo.transcript.entries.map((e, idx) => ({
    ...e,
    seq: idx,
    virtual_ns: idx === 0 ? 5_000_000 : 1_000, // goes backwards!
  }));
  const { transcript_sha256: _ignored, ...baseInfoT } = liveInfo.transcript;
  const badTimeBase = { ...baseInfoT, entries: badEntries };
  const badTimeT = { ...badTimeBase, transcript_sha256: computeTranscriptV2Digest(badTimeBase) };
  const repBadTime = replayHeadlessAppV2(
    {
      coreBytes: infoCore,
      allowedHostSlots: ["host_exit", "host_win_create", "host_win_info"],
      allowUnverified: true,
    },
    badTimeT,
  );
  assert.equal(repBadTime.ok, true);
  if (repBadTime.ok) {
    assert.equal(repBadTime.outcome, "replay-mismatch");
  }

  // 3. host_timer_wait_until clamps u64::MAX deadline to safe integer virtual clock,
  //    and winInputQueue never exceeds 256 events even with >300 non-MOUSE_MOVE events.
  const clkCore: number[] = [];
  clkCore.push(...armLdr64(19, 0, 40));
  clkCore.push(...armMovZ(1, 64));
  clkCore.push(...armStr32(1, 19, 0));
  clkCore.push(...armStr32(1, 19, 4));
  clkCore.push(...armMovZ(1, 0));
  clkCore.push(...armStr32(1, 19, 8));
  clkCore.push(...armMovReg(0, 19));
  clkCore.push(...armMovZ(1, 0));
  clkCore.push(...armMovZ(2, 0));
  clkCore.push(...armBl(clkCore.length, slotOffset(33))); // host_win_create
  clkCore.push(...armMovReg(20, 0));
  // movn x1, #0 => 0xffffffffffffffff
  clkCore.push(0x01, 0x00, 0x80, 0x92);
  clkCore.push(...armMovZ(2, 0));
  clkCore.push(...armBl(clkCore.length, slotOffset(44))); // host_timer_wait_until
  // Poll twice with max=256: second poll must return 0 because queue was strictly capped at 256!
  clkCore.push(...armMovReg(0, 20));
  clkCore.push(...armMovReg(1, 19));
  clkCore.push(...armMovZ(2, 256));
  clkCore.push(...armBl(clkCore.length, slotOffset(39))); // host_input_poll #1
  clkCore.push(...armMovReg(0, 20));
  clkCore.push(...armMovReg(1, 19));
  clkCore.push(...armMovZ(2, 256));
  clkCore.push(...armBl(clkCore.length, slotOffset(39))); // host_input_poll #2
  clkCore.push(...armMovZ(0, 0));
  clkCore.push(...armBl(clkCore.length, slotOffset(0))); // host_exit

  const manyKeys = Array.from({ length: 320 }, (_, i) => ({
    timestamp_ns: 2_000_000 + i * 1000,
    kind: HOST_INPUT_KIND.KEY_DOWN,
    code: i & 0x7f,
  }));
  const clkRes = runHeadlessAppV2({
    coreBytes: clkCore,
    allowedHostSlots: ["host_exit", "host_win_create", "host_timer_wait_until", "host_input_poll"],
    scriptedInput: manyKeys,
    allowUnverified: true,
  });
  assert.equal(clkRes.ok, true);
  if (!clkRes.ok) return;
  assert.equal(clkRes.outcome, "exited");
  assert.equal(Number.isSafeInteger(clkRes.virtualNowNs), true, "virtualNowNs must remain a safe integer");
  const polls = clkRes.transcript.entries.filter((e) => e.slot_name === "host_input_poll");
  assert.equal(polls.length, 2);
  assert.equal(polls[0]!.result, 256);
  assert.equal(polls[1]!.result, 0, "winInputQueue must never grow past INPUT_QUEUE_CAPACITY (256)");

  // 4. Invalid refreshMhz and out-of-range coreBytes fail closed.
  const badRefresh = runHeadlessAppV2({
    coreBytes: infoCore,
    allowedHostSlots: ["host_exit", "host_win_create", "host_win_info"],
    refreshMhz: 0,
    allowUnverified: true,
  });
  assert.equal(badRefresh.ok, false);
  const badBytes = runHeadlessAppV2({
    coreBytes: [256, 0, 0, 0],
    allowedHostSlots: ["host_exit"],
    allowUnverified: true,
  });
  assert.equal(badBytes.ok, false);
});

test("Headless Replay v2 charges full pixel/PCM payload bytes against aggregate maxPayloadBytes and clamps vsync after max-deadline timer wait", () => {
  const u32le = (words: readonly number[]): number[] => {
    const out: number[] = [];
    for (let i = 0; i < words.length; i++) {
      const w = words[i]!;
      out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
    }
    return out;
  };
  const blWord = (pcOff: number, slotIdx: number): number => {
    const diff = (slotOffset(slotIdx) - pcOff) >> 2;
    return (0x94000000 | (diff & 0x03ffffff)) >>> 0;
  };

  // 1. Repeated 32 MiB host_win_present (4 iterations = 128 MiB) MUST stop at the default 64 MiB
  //    aggregate payload budget after 2 frames, rather than hashing hundreds of GiB for 80 B/call.
  const presentSpamCore = u32le([
    0xf9401413, // 0x00: ldr x19, [x0, #40] (scratch)
    0x52800801, // 0x04: mov w1, #64
    0xb9000261, // 0x08: str w1, [x19, #0]
    0xb9000661, // 0x0c: str w1, [x19, #4]
    0xb9000a7f, // 0x10: str wzr, [x19, #8]
    0xaa1303e0, // 0x14: mov x0, x19
    0xd2800001, // 0x18: mov x1, #0
    0xd2800002, // 0x1c: mov x2, #0
    blWord(0x20, 33), // 0x20: bl host_win_create
    0xaa0003f4, // 0x24: mov x20, x0 (win_h)
    0xd2a04000, // 0x28: movz x0, #0x200, lsl #16 (32 MiB)
    blWord(0x2c, 4), // 0x2c: bl host_mem_alloc
    0xaa0003f5, // 0x30: mov x21, x0 (32 MiB pixels)
    0x52810001, // 0x34: mov w1, #2048
    0xb9004261, // 0x38: str w1, [x19, #64]
    0x52820001, // 0x3c: mov w1, #4096
    0xb9004661, // 0x40: str w1, [x19, #68]
    0x52840001, // 0x44: mov w1, #8192
    0xb9004a61, // 0x48: str w1, [x19, #72]
    0xb9004e7f, // 0x4c: str wzr, [x19, #76]
    0xd2800096, // 0x50: mov x22, #4
    // loop @ 0x54:
    0xaa1403e0, // 0x54: mov x0, x20
    0x91010261, // 0x58: add x1, x19, #64
    0xaa1503e2, // 0x5c: mov x2, x21
    0xd2a04003, // 0x60: movz x3, #0x200, lsl #16 (32 MiB)
    blWord(0x64, 36), // 0x64: bl host_win_present
    0xf10006d6, // 0x68: subs x22, x22, #1
    0x54ffff41, // 0x6c: b.ne -6 insns (to 0x54)
    0xd2800000, // 0x70: mov x0, #0
    blWord(0x74, 0), // 0x74: bl host_exit
  ]);
  const spamOpts = {
    coreBytes: presentSpamCore,
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_win_create", "host_win_present"],
    allowUnverified: true,
  };
  const spamRes = runHeadlessAppV2(spamOpts);
  assert.equal(spamRes.ok, true, spamRes.ok ? "" : spamRes.message);
  if (!spamRes.ok) return;
  assert.equal(spamRes.outcome, "transcript-cap-exceeded");
  assert.equal(spamRes.framesPresented, 2, "default 64 MiB payload budget must admit 2x 32 MiB frames and stop before the 3rd");
  assert.match(spamRes.detail, /payload processing exceeded budget/);

  // Replaying the cap-exceeded transcript under the same budget succeeds with exact parity,
  // while replaying under a tighter maxPayloadBytes fails closed with replay-mismatch.
  const spamReplayOk = replayHeadlessAppV2(spamOpts, spamRes.transcript);
  assert.equal(spamReplayOk.ok, true);
  if (spamReplayOk.ok) {
    assert.equal(spamReplayOk.outcome, "transcript-cap-exceeded");
    assert.equal(spamReplayOk.framesPresented, 2);
  }
  const spamReplayTight = replayHeadlessAppV2({ ...spamOpts, maxPayloadBytes: 32 * 1024 * 1024 }, spamRes.transcript);
  assert.equal(spamReplayTight.ok, true);
  if (spamReplayTight.ok) {
    assert.equal(spamReplayTight.outcome, "replay-mismatch");
    assert.match(spamReplayTight.detail, /maxPayloadBytes/);
  }

  // 2. Audio writes also charge full PCM payload bytes against maxPayloadBytes.
  const audioSpamCore: number[] = [];
  audioSpamCore.push(...armLdr64(19, 0, 40)); // x19 = scratch
  // AudioDesc at [x19]: rate=48000, ch=2, fmt=1 (S16_LE), bufFrames=4096
  audioSpamCore.push(...armMovZ(1, 48000));
  audioSpamCore.push(...armStr32(1, 19, 0));
  audioSpamCore.push(...armMovZ(1, 2));
  audioSpamCore.push(...armStr32(1, 19, 4));
  audioSpamCore.push(...armMovZ(1, 1));
  audioSpamCore.push(...armStr32(1, 19, 8));
  audioSpamCore.push(...armMovZ(1, 4096));
  audioSpamCore.push(...armStr32(1, 19, 12));
  audioSpamCore.push(...armMovReg(0, 19));
  audioSpamCore.push(...armBl(audioSpamCore.length, slotOffset(40))); // host_audio_open
  audioSpamCore.push(...armMovReg(20, 0));
  for (let i = 0; i < 4; i++) {
    audioSpamCore.push(...armMovReg(0, 20));
    audioSpamCore.push(...armAddImm(1, 19, 64));
    audioSpamCore.push(...armMovZ(2, 4096));
    audioSpamCore.push(...armBl(audioSpamCore.length, slotOffset(41))); // host_audio_write (4 KiB)
  }
  audioSpamCore.push(...armMovZ(0, 0));
  audioSpamCore.push(...armBl(audioSpamCore.length, slotOffset(0))); // host_exit
  const audioCap = runHeadlessAppV2({
    coreBytes: audioSpamCore,
    allowedHostSlots: ["host_exit", "host_audio_open", "host_audio_write"],
    maxPayloadBytes: 8192,
    allowUnverified: true,
  });
  assert.equal(audioCap.ok, true);
  if (audioCap.ok) {
    assert.equal(audioCap.outcome, "transcript-cap-exceeded");
    assert.equal(audioCap.audioWrites, 2, "8 KiB payload budget must admit 2x 4 KiB PCM writes and stop before the 3rd");
  }

  // 3. Max-deadline timer wait followed by 2x WAIT_VSYNC present keeps virtualNowNs <= MAX_VIRTUAL_NS
  //    so replay accepts the recorded transcript cleanly.
  const vsyncCapCore = u32le([
    0xf9401413, // 0x00: ldr x19, [x0, #40]
    0x52800081, // 0x04: mov w1, #4
    0xb9000261, // 0x08: str w1, [x19, #0]
    0xb9000661, // 0x0c: str w1, [x19, #4]
    0xb9000a7f, // 0x10: str wzr, [x19, #8]
    0xaa1303e0, // 0x14: mov x0, x19
    0xd2800001, // 0x18: mov x1, #0
    0xd2800002, // 0x1c: mov x2, #0
    blWord(0x20, 33), // 0x20: bl host_win_create
    0xaa0003f4, // 0x24: mov x20, x0
    0x92800001, // 0x28: movn x1, #0 (u64::MAX)
    0xd2800002, // 0x2c: mov x2, #0
    blWord(0x30, 44), // 0x30: bl host_timer_wait_until
    0x52800081, // 0x34: mov w1, #4
    0xb9004261, // 0x38: str w1, [x19, #64]
    0xb9004661, // 0x3c: str w1, [x19, #68]
    0x52800201, // 0x40: mov w1, #16
    0xb9004a61, // 0x44: str w1, [x19, #72]
    0x52800021, // 0x48: mov w1, #1 (WAIT_VSYNC)
    0xb9004e61, // 0x4c: str w1, [x19, #76]
    // Present #1 (WAIT_VSYNC)
    0xaa1403e0, 0x91010261, 0x91040262, 0xd2800803,
    blWord(0x60, 36),
    // Present #2 (WAIT_VSYNC)
    0xaa1403e0, 0x91010261, 0x91040262, 0xd2800803,
    blWord(0x74, 36),
    0xd2800000,
    blWord(0x7c, 0),
  ]);
  const vsyncOpts = {
    coreBytes: vsyncCapCore,
    allowedHostSlots: ["host_exit", "host_win_create", "host_timer_wait_until", "host_win_present"],
    allowUnverified: true,
  };
  const liveVsync = runHeadlessAppV2(vsyncOpts);
  assert.equal(liveVsync.ok, true);
  if (!liveVsync.ok) return;
  assert.equal(liveVsync.outcome, "exited");
  assert.ok(liveVsync.virtualNowNs <= 9_000_000_000_000_000);
  const replayVsync = replayHeadlessAppV2(vsyncOpts, liveVsync.transcript);
  assert.equal(replayVsync.ok, true);
  if (replayVsync.ok) {
    assert.equal(replayVsync.outcome, "exited", replayVsync.detail);
    assert.equal(replayVsync.framesPresented, 2);
  }
});

test("headless replay binds effective argv/env into transcript and strictly compares host_write buffer contents", () => {
  const blWord = (pcOff: number, slotIdx: number): number => {
    const target = -0x10 * (slotIdx + 1);
    const imm26 = ((target - pcOff) >> 2) & 0x03ffffff;
    return (0x94000000 | imm26) >>> 0;
  };
  const u32le = (words: readonly number[]): number[] => {
    const out: number[] = [];
    for (let i = 0; i < words.length; i++) {
      const w = words[i]! >>> 0;
      out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
    }
    return out;
  };
  // Guest reads scratch_ptr from HostContext ([x0, #40]), writes 4 bytes ('A','B','C','D') into scratch,
  // calls host_write(1, scratch_ptr, 4), then calls host_exit(0).
  const writeCore = u32le([
    0xf9401401, // 0x00: ldr x1, [x0, #40]  (scratch_ptr)
    0xd2884829, // 0x04: movz w9, #0x4241   ('A','B')
    0xf2a88869, // 0x08: movk w9, #0x4443, lsl #16 ('C','D')
    0xb9000029, // 0x0c: str w9, [x1]
    0xd2800020, // 0x10: movz x0, #1        (stdout handle)
    0xd2800082, // 0x14: movz x2, #4        (len = 4)
    blWord(0x18, 2), // 0x18: bl host_write (slot 2)
    0xd2800000, // 0x1c: movz x0, #0
    blWord(0x20, 0), // 0x20: bl host_exit  (slot 0)
  ]);

  const baseOpts = {
    coreBytes: writeCore,
    allowedHostSlots: ["host_exit", "host_write"],
    argv: ["demo", "--mode=a"],
    env: ["LANG=C"],
    allowUnverified: true,
  };
  const live = runHeadlessAppV2(baseOpts);
  assert.equal(live.ok, true);
  if (!live.ok) return;
  assert.equal(live.outcome, "exited");
  assert.deepEqual(live.transcript.argv, ["demo", "--mode=a"]);
  assert.deepEqual(live.transcript.env, ["LANG=C"]);

  // host_write entry MUST record payload_in digest of the written bytes!
  const writeEntry = live.transcript.entries.find((e) => e.slot_name === "host_write");
  assert.ok(writeEntry !== undefined);
  assert.ok(writeEntry.payload_in !== null, "host_write transcript entry must bind payload_in digest");
  assert.equal(writeEntry.payload_in.bytes, 4);

  // Positive control: identical argv/env and identical bytes replay cleanly with identical digest.
  const repOk = replayHeadlessAppV2(baseOpts, live.transcript);
  assert.equal(repOk.ok, true);
  if (repOk.ok) {
    assert.equal(repOk.outcome, "exited", repOk.detail);
    assert.equal(repOk.transcript.transcript_sha256, live.transcript.transcript_sha256);
  }

  // Negative 1: changed argv MUST fail closed with replay-mismatch even when guest does not read argv!
  const repBadArgv = replayHeadlessAppV2({ ...baseOpts, argv: ["demo", "--mode=b"] }, live.transcript);
  assert.equal(repBadArgv.ok, true);
  if (repBadArgv.ok) {
    assert.equal(repBadArgv.outcome, "replay-mismatch");
    assert.match(repBadArgv.detail, /argv\/env/);
  }

  // Negative 2: changed env MUST fail closed with replay-mismatch!
  const repBadEnv = replayHeadlessAppV2({ ...baseOpts, env: ["LANG=en_US"] }, live.transcript);
  assert.equal(repBadEnv.ok, true);
  if (repBadEnv.ok) {
    assert.equal(repBadEnv.outcome, "replay-mismatch");
    assert.match(repBadEnv.detail, /argv\/env/);
  }

  // Negative 3: different live runs with different argv MUST produce distinct transcript_sha256 digests!
  const liveOtherArgv = runHeadlessAppV2({ ...baseOpts, argv: ["demo", "--mode=b"] });
  assert.equal(liveOtherArgv.ok, true);
  if (liveOtherArgv.ok) {
    assert.notEqual(liveOtherArgv.transcript.transcript_sha256, live.transcript.transcript_sha256);
  }

  // Negative 4: mutating the host_write payload_in digest in a re-hashed transcript MUST fail closed on replay
  // (proving replay actually compares host_write buffer contents, not just pointer/length args)!
  const mutatedEntries = live.transcript.entries.map((e) =>
    e.slot_name === "host_write"
      ? { ...e, payload_in: { sha256: "sha256:" + "0".repeat(64), bytes: 4 } }
      : e,
  );
  const { transcript_sha256: _origHash, ...mutBase } = live.transcript;
  const mutPayload = { ...mutBase, entries: mutatedEntries };
  const mutatedTranscript = { ...mutPayload, transcript_sha256: computeTranscriptV2Digest(mutPayload) };
  const repBadWrite = replayHeadlessAppV2(baseOpts, mutatedTranscript);
  assert.equal(repBadWrite.ok, true);
  if (repBadWrite.ok) {
    assert.equal(repBadWrite.outcome, "replay-mismatch", "mismatched host_write buffer contents must fail replay closed");
    assert.match(repBadWrite.detail, /payload_in/);
  }
});
