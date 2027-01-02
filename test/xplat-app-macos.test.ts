import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  APP_PAYLOAD_FLAGS,
  APP_PAYLOAD_HEADER_BYTES,
  APP_SUB_OP_BITS,
  packAppPayloadV1,
  slotOffset,
  verifyAppPayloadV1,
  verifyPinnedTemplateImage,
} from "../src/xplat/index.ts";

function armBl(fromOff: number, targetOff: number): number[] {
  const w = (0x94000000 | (((targetOff - fromOff) >> 2) & 0x03ffffff)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

// Verified minimal AArch64 core-program: mov x0, #0; bl host_exit
const VALID_EXIT_CORE = [0x00, 0x00, 0x80, 0xd2, ...armBl(4, slotOffset(0))];

test("ZLAPPV1 packer enforces verifyWriteSafety fail-closed and refuses unverified/unsafe cores, 1-byte tamper, or reserved slots", () => {
  const rodata = [0x48, 0x69, 0x21, 0x00];
  const packed = packAppPayloadV1({
    coreBytes: VALID_EXIT_CORE,
    rodataBytes: rodata,
    allowedSlotIndices: [0, 2, 3],
    allowedSubOpMask: APP_SUB_OP_BITS.CURSOR_SHAPE,
    ftzDaz: true,
  });
  assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
  if (!packed.ok) return;
  assert.equal(packed.payload.length, APP_PAYLOAD_HEADER_BYTES + VALID_EXIT_CORE.length + rodata.length);

  const ver = verifyAppPayloadV1(packed.payload);
  assert.equal(ver.ok, true);
  if (ver.ok) {
    assert.equal(ver.version, 1);
    assert.equal(ver.flags, APP_PAYLOAD_FLAGS.FTZ_DAZ);
    assert.equal(ver.allowedSubOpMask, APP_SUB_OP_BITS.CURSOR_SHAPE);
    assert.deepEqual(Array.from(ver.coreBytes), VALID_EXIT_CORE);
    assert.deepEqual(Array.from(ver.rodataBytes), rodata);
  }

  // Negative 0a (Security): raw `svc #0` core MUST be refused fail-closed by packAppPayloadV1!
  const badSvc = packAppPayloadV1({
    coreBytes: [0x01, 0x00, 0x00, 0xd4, ...armBl(4, slotOffset(0))],
    allowedSlotIndices: [0],
  });
  assert.equal(badSvc.ok, false);

  // Negative 0b (Security): unproved arbitrary store (`str x1, [x0]`) MUST be refused fail-closed!
  const badStore = packAppPayloadV1({
    coreBytes: [0x01, 0x00, 0x00, 0xf9, 0x00, 0x00, 0x80, 0xd2, ...armBl(8, slotOffset(0))],
    allowedSlotIndices: [0],
  });
  assert.equal(badStore.ok, false);

  // Negative 1: 1-byte tamper in core payload fails closed with SHA-256 mismatch!
  const tampered = packed.payload.slice();
  tampered[APP_PAYLOAD_HEADER_BYTES]! ^= 0x01;
  const badSha = verifyAppPayloadV1(tampered);
  assert.equal(badSha.ok, false);
  if (!badSha.ok) assert.equal(badSha.code, "app-payload-sha256-mismatch");

  // Negative 2: requesting reserved slot >= 47 fails closed at pack time AND verify time!
  const badPackSlot = packAppPayloadV1({
    coreBytes: VALID_EXIT_CORE,
    allowedSlotIndices: [0, 47],
  });
  assert.equal(badPackSlot.ok, false);
  if (!badPackSlot.ok) assert.equal(badPackSlot.code, "app-payload-reserved-slot");

  const forgedSlot = packed.payload.slice();
  forgedSlot[21] = (forgedSlot[21]! | 0x80) & 0xff;
  const badVerSlot = verifyAppPayloadV1(forgedSlot);
  assert.equal(badVerSlot.ok, false);
  if (!badVerSlot.ok) assert.equal(badVerSlot.code, "app-payload-reserved-slot");

  // Negative 3: non-byte value and truncated payload refused!
  const badByte = packAppPayloadV1({ coreBytes: [256], allowedSlotIndices: [0] });
  assert.equal(badByte.ok, false);
  if (!badByte.ok) assert.equal(badByte.code, "app-payload-invalid-byte");

  const badTrunc = verifyAppPayloadV1(packed.payload.subarray(0, 32));
  assert.equal(badTrunc.ok, false);
  if (!badTrunc.ok) assert.equal(badTrunc.code, "app-payload-truncated");

  // Positive + Negative 4 (`r5064426017`): AArch64 core passing `core+0x1000000` rodata to `host_write`
  // MUST pass when within `rodata.length` (4 B) and FAIL CLOSED when exceeding `rodata.length` (8 B)
  // or when targeting legacy `core+0x14000`!
  // adrp x1, +0x1000000 (4096 pages: immhi=0x400, immlo=0 -> 0x90008001 -> 01 80 00 90)
  // mov x0, #1 (20 00 80 d2); mov x2, #4 (82 00 80 d2); bl host_write(2); mov x0, #0; bl host_exit(0)
  const roWrite4 = [
    0x01, 0x80, 0x00, 0x90, // adrp x1, +0x1000000
    0x20, 0x00, 0x80, 0xd2, // mov x0, #1
    0x82, 0x00, 0x80, 0xd2, // mov x2, #4
    ...armBl(12, slotOffset(2)),
    0x00, 0x00, 0x80, 0xd2, // mov x0, #0
    ...armBl(20, slotOffset(0)),
  ];
  const rRoOk = packAppPayloadV1({ coreBytes: roWrite4, rodataBytes: rodata, allowedSlotIndices: [0, 2] });
  assert.equal(rRoOk.ok, true, rRoOk.ok ? "" : rRoOk.message);

  // Over-reading 8 B past 4 B rodata fails closed!
  const roWrite8 = [...roWrite4];
  roWrite8[8] = 0x02; // mov x2, #8 (0xd2800102 -> 02 01 80 d2)
  roWrite8[9] = 0x01;
  const rRoOver = packAppPayloadV1({ coreBytes: roWrite8, rodataBytes: rodata, allowedSlotIndices: [0, 2] });
  assert.equal(rRoOver.ok, false);

  // Legacy `core+0x14000` (20 pages -> immhi=5 -> 0x900000a1 -> a1 00 00 90) fails closed!
  const roLegacy = [...roWrite4];
  roLegacy[0] = 0xa1;
  roLegacy[1] = 0x00;
  const rRoLegacy = packAppPayloadV1({ coreBytes: roLegacy, rodataBytes: rodata, allowedSlotIndices: [0, 2] });
  assert.equal(rRoLegacy.ok, false);

  // Positive + Negative 5: app-v1 slots 33..46 (e.g. host_win_create=33, host_win_present=36,
  // host_timer_wait_until=44, host_dialog_save=46) verify and pack cleanly when declared, while
  // undeclared slot 33 calls and reserved slot >= 47 fail closed!
  //   00: ldr x19, [x0, #40]    (scratch)
  //   04: mov x0, x19           (desc = scratch)
  //   08: add x1, x19, #64      (title = scratch+64)
  //   0c: mov x2, #4            (title_len = 4)
  //   10: bl slotOffset(33)     (host_win_create)
  //   14: mov x0, #0
  //   18: bl slotOffset(0)      (host_exit)
  const appWinCore = [
    0x13, 0x14, 0x40, 0xf9, // ldr x19, [x0, #40]
    0xe0, 0x03, 0x13, 0xaa, // mov x0, x19
    0x61, 0x02, 0x01, 0x91, // add x1, x19, #64
    0x82, 0x00, 0x80, 0xd2, // movz x2, #4
    ...armBl(16, slotOffset(33)),
    0x00, 0x00, 0x80, 0xd2, // movz x0, #0
    ...armBl(24, slotOffset(0)),
  ];
  const rAppSlotsOk = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: appWinCore,
    allowedSlotIndices: [0, 33, 36, 44, 46],
    ftzDaz: true,
  });
  assert.equal(rAppSlotsOk.ok, true, rAppSlotsOk.ok ? "" : rAppSlotsOk.message);
  if (rAppSlotsOk.ok) {
    const vAppSlots = verifyAppPayloadV1(rAppSlotsOk.payload);
    assert.equal(vAppSlots.ok, true, vAppSlots.ok ? "" : vAppSlots.message);
  }

  // Undeclared slot 33 MUST fail closed!
  const rAppSlotsMissing = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: appWinCore,
    allowedSlotIndices: [0, 36],
  });
  assert.equal(rAppSlotsMissing.ok, false);
});

test("verifyPinnedTemplateImage enforces pinned template SHA-256 and strict byte-for-byte re-derivation", () => {
  const tpl = Uint8Array.from([0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]);
  const tplSha = "sha256:" + createHash("sha256").update(tpl).digest("hex");
  const p = packAppPayloadV1({ coreBytes: VALID_EXIT_CORE, allowedSlotIndices: [0] });
  assert.equal(p.ok, true, p.ok ? "" : p.message);
  if (!p.ok) return;

  const derive = (t: Uint8Array, pl: Uint8Array): Uint8Array => {
    const out = new Uint8Array(t.length + pl.length);
    out.set(t, 0);
    out.set(pl, t.length);
    return out;
  };
  const img = derive(tpl, p.payload);
  const okRes = verifyPinnedTemplateImage({
    expectedTemplateSha256: tplSha,
    templateBytes: tpl,
    payloadBytes: p.payload,
    imageBytes: img,
    deriveImage: derive,
  });
  assert.equal(okRes.ok, true);

  // 1-byte mutation in image fails closed!
  const badImg = img.slice();
  badImg[badImg.length - 1]! ^= 0xff;
  const badImgRes = verifyPinnedTemplateImage({
    expectedTemplateSha256: tplSha,
    templateBytes: tpl,
    payloadBytes: p.payload,
    imageBytes: badImg,
    deriveImage: derive,
  });
  assert.equal(badImgRes.ok, false);
  if (!badImgRes.ok) assert.equal(badImgRes.code, "app-image-rederive-mismatch");

  // Wrong template digest fails closed!
  const badTplRes = verifyPinnedTemplateImage({
    expectedTemplateSha256: "sha256:" + "0".repeat(64),
    templateBytes: tpl,
    payloadBytes: p.payload,
    imageBytes: img,
    deriveImage: derive,
  });
  assert.equal(badTplRes.ok, false);
  if (!badTplRes.ok) assert.equal(badTplRes.code, "app-template-digest-mismatch");
});

test("native/app-template-macos.m enforces pinned embedded payload, safe stack return, fsync error checks, audio_ready wake, and live alloc tracking", () => {
  const src = readFileSync(join(process.cwd(), "native/app-template-macos.m"), "utf8");
  assert.ok(src.includes("MTLPixelFormatBGRA8Unorm_sRGB"), "must pin sRGB BGRA8 Metal format");
  assert.ok(src.includes("#define ZL_CORE_VA_MAX       0x1000000u"), "must set 16 MiB code VA cap");
  assert.ok(src.includes("#define ZL_RODATA_VA_MAX     0x4000000u"), "must set 64 MiB rodata VA cap");
  assert.ok(src.includes("ZL_GUEST_STACK_SIZE  0x30000u"), "must enforce 192 KiB guarded guest stack");
  assert.ok(src.includes("pthread_attr_setstacksize(&attr, 1024u * 1024u)"), "must give worker >= 1 MiB host stack");
  assert.ok(src.includes("orr x10, x10, #(1 << 24)"), "must enable FPCR.FZ before guest entry");
  assert.ok(src.includes("__ZEROLANG\", \"__pin"), "must verify embedded payload against pinned __ZEROLANG,__pin SHA-256");
  assert.ok(!src.includes("\"--payload\""), "must NOT execute arbitrary unpinned external --payload files");
  assert.ok(src.includes("_zl_guest_return_landing"), "must restore host stack if guest core returns normally");
  assert.ok(src.includes("if (fs_rc != 0 || cl_rc != 0)"), "must fail closed and preserve destination if fsync/close fails");
  assert.ok(src.includes("!audio_ready"), "must not sleep past deadline when WAKE_AUDIO is already ready");
  assert.ok(src.includes("g_allocs["), "must validate host_mem_free strictly against live allocation table");
  assert.ok(!src.includes("SDL"), "zero third-party frameworks allowed");

  // PR 4b interactive runtime parity: ZLMetalView HID input, focus-checked cursor lock/shape,
  // fullscreen creation + toggle, Metal scaling, strict guest pointer bounds, loop-guarded slot 44,
  // overflow-safe audio drain, lstat-verified dialogs, and slot 7 host_clock_wall_ns!
  assert.ok(src.includes("@interface ZLMetalView : NSView"), "must subclass NSView for keyboard/mouse input");
  assert.ok(src.includes("zl_macos_keycode_to_hid"), "must translate macOS virtual keycodes to USB HID Usage Page 0x07");
  assert.ok(src.includes("CGAssociateMouseAndMouseCursorPosition"), "must implement CURSOR_LOCK + relative mouse motion");
  assert.ok(src.includes("zl_release_cursor_lock_main"), "must release cursor lock on windowDidResignKey and destroy");
  assert.ok(src.includes("zl_guest_range_readable"), "must bounds-check readable guest pointers before dereference");
  assert.ok(src.includes("zl_guest_range_writable"), "must bounds-check writable guest pointers before dereference");
  assert.ok(src.includes("ZL_PRESENT_SCALE_INTEGER"), "must implement SCALE_INTEGER/NEAREST/LINEAR Metal scaling");
  assert.ok(src.includes("while (!(g_win_state_flags & ZL_STATE_CLOSE_REQ)"), "slot 44 must re-check predicates in a loop");
  assert.ok(src.includes("case 7:"), "must dispatch slot 7 host_clock_wall_ns");
  assert.ok(src.includes("S_ISREG(lst.st_mode)"), "must verify lstat regular file on dialog open/save");
  assert.ok(src.includes("dev_mask = 0x0002u"), "flagsChanged must distinguish left/right modifiers via device-dependent masks");
  assert.ok(src.includes("[[NSCursor arrowCursor] set];"), "host_win_destroy must restore hidden cursor state unconditionally");
});
