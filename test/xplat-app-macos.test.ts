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
  verifyAppPayloadV1,
  verifyPinnedTemplateImage,
} from "../src/xplat/index.ts";

test("ZLAPPV1 payload packs deterministically, verifies SHA-256, and fails closed on 1-byte tamper or reserved slots", () => {
  const core = [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
  const rodata = [0x48, 0x69, 0x21, 0x00];
  const packed = packAppPayloadV1({
    coreBytes: core,
    rodataBytes: rodata,
    allowedSlotIndices: [0, 2, 3, 33, 34, 35, 36, 38, 40, 41, 43],
    allowedSubOpMask: APP_SUB_OP_BITS.CURSOR_SHAPE,
    ftzDaz: true,
  });
  assert.equal(packed.ok, true);
  if (!packed.ok) return;
  assert.equal(packed.payload.length, APP_PAYLOAD_HEADER_BYTES + core.length + rodata.length);

  const ver = verifyAppPayloadV1(packed.payload);
  assert.equal(ver.ok, true);
  if (ver.ok) {
    assert.equal(ver.version, 1);
    assert.equal(ver.flags, APP_PAYLOAD_FLAGS.FTZ_DAZ);
    assert.equal(ver.allowedSubOpMask, APP_SUB_OP_BITS.CURSOR_SHAPE);
    assert.deepEqual(Array.from(ver.coreBytes), core);
    assert.deepEqual(Array.from(ver.rodataBytes), rodata);
  }

  // Negative 1: 1-byte tamper in core payload fails closed with SHA-256 mismatch!
  const tampered = packed.payload.slice();
  tampered[APP_PAYLOAD_HEADER_BYTES]! ^= 0x01;
  const badSha = verifyAppPayloadV1(tampered);
  assert.equal(badSha.ok, false);
  if (!badSha.ok) assert.equal(badSha.code, "app-payload-sha256-mismatch");

  // Negative 2: requesting reserved slot >= 47 fails closed at pack time AND verify time!
  const badPackSlot = packAppPayloadV1({
    coreBytes: core,
    allowedSlotIndices: [0, 47],
  });
  assert.equal(badPackSlot.ok, false);
  if (!badPackSlot.ok) assert.equal(badPackSlot.code, "app-payload-reserved-slot");

  const forgedSlot = packed.payload.slice();
  // Set bit 15 of maskHi (= slot 47)
  forgedSlot[21] = (forgedSlot[21]! | 0x80) & 0xff;
  const badVerSlot = verifyAppPayloadV1(forgedSlot);
  assert.equal(badVerSlot.ok, false);
  if (!badVerSlot.ok) assert.equal(badVerSlot.code, "app-payload-reserved-slot");

  // Negative 3: non-byte value refused!
  const badByte = packAppPayloadV1({ coreBytes: [256], allowedSlotIndices: [0] });
  assert.equal(badByte.ok, false);
  if (!badByte.ok) assert.equal(badByte.code, "app-payload-invalid-byte");

  // Negative 4: truncated payload refused!
  const badTrunc = verifyAppPayloadV1(packed.payload.subarray(0, 32));
  assert.equal(badTrunc.ok, false);
  if (!badTrunc.ok) assert.equal(badTrunc.code, "app-payload-truncated");
});

test("verifyPinnedTemplateImage enforces pinned template SHA-256 and strict byte-for-byte re-derivation", () => {
  const tpl = Uint8Array.from([0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]);
  const tplSha = "sha256:" + createHash("sha256").update(tpl).digest("hex");
  const p = packAppPayloadV1({ coreBytes: [0xc0, 0x03, 0x5f, 0xd6], allowedSlotIndices: [0] });
  assert.equal(p.ok, true);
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

test("native/app-template-macos.m enforces Metal BGRA8Unorm_sRGB, 192 KiB guest stack <-> 1 MiB host stack switch, FPCR.FZ, and SHA-256 verification", () => {
  const src = readFileSync(join(process.cwd(), "native/app-template-macos.m"), "utf8");
  assert.ok(src.includes("MTLPixelFormatBGRA8Unorm_sRGB"), "must pin sRGB BGRA8 Metal format");
  assert.ok(src.includes("ZL_GUEST_STACK_SIZE  0x30000u"), "must enforce 192 KiB guarded guest stack");
  assert.ok(src.includes("pthread_attr_setstacksize(&attr, 1024u * 1024u)"), "must give worker >= 1 MiB host stack");
  assert.ok(src.includes("orr x10, x10, #(1 << 24)"), "must enable FPCR.FZ before guest entry");
  assert.ok(src.includes("CC_SHA256("), "must verify payload SHA-256 before mapping RX");
  assert.ok(src.includes("mprotect(ctx_va, ZL_CTX_SIZE, PROT_READ)"), "must flip HostContext + HostAppInfo strictly RO");
  assert.ok(src.includes("_zl_host_stack_switch"), "must switch guest SP to host stack on every host slot");
  assert.ok(src.includes("addPresentedHandler:"), "must observe real CAMetalDrawable.presentedTime");
  assert.ok(!src.includes("SDL"), "zero third-party frameworks allowed");
});
