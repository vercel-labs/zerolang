import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  MAX_HEX_SOURCE_LINES,
  MAX_HEX_STREAM_LINES,
  parseHexBytesBounded,
  parseHexInput,
} from "../src/verify/parse-hex.ts";
import { APP_IMAGE_MAX_TEMPLATE_BYTES } from "../src/xplat/app-image.ts";
import {
  APP_PAYLOAD_HEADER_BYTES,
  APP_PAYLOAD_MAX_CORE_BYTES,
  APP_PAYLOAD_MAX_RODATA_BYTES,
  MAX_PORTABLE_CORE_INSNS,
  packAppPayloadV1,
  patchPinnedAppImage,
  patchPinnedElfAppImage,
  patchPinnedMachOAppImage,
  patchPinnedPeAppImage,
  runArm64PortableEmulated,
  runHeadlessAppV2,
  slotOffset,
  verifyAppPayloadV1,
  verifyAppPayloadV1ForIsa,
  verifyCore,
  verifyPinnedAppImage,
  verifyWriteSafety,
  type AppImageFormat,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function buildSyntheticPe32Plus(payCapacity: number, overlap = false, machine = 0x8664): Uint8Array {
  // Minimal valid PE32+ with 3 sections: .zlpin (32 B @ 0x200), .zlmeta (8 B @ 0x240), .zlpay (payCapacity @ 0x280)
  const pinOff = 0x200;
  const metaOff = overlap ? 0x210 : 0x240;
  const payOff = 0x280;
  const buf = new Uint8Array(payOff + payCapacity);
  const dv = new DataView(buf.buffer);
  buf[0] = 0x4d; buf[1] = 0x5a; // MZ
  dv.setUint32(0x3c, 0x40, true); // e_lfanew = 0x40
  buf[0x40] = 0x50; buf[0x41] = 0x45; // PE\0\0
  dv.setUint16(0x40 + 4, machine, true); // COFF Machine (0x8664 AMD64 or 0xAA64 ARM64)
  dv.setUint16(0x40 + 6, 3, true); // NumberOfSections = 3
  dv.setUint16(0x40 + 20, 0x70, true); // SizeOfOptionalHeader = 112
  dv.setUint16(0x40 + 24, 0x20b, true); // PE32+ magic
  dv.setUint32(0x40 + 24 + 64, 0xdeadbeef, true); // non-zero CheckSum (must be zeroed on patch!)

  const secBase = 0x40 + 24 + 0x70;
  const writeSec = (idx: number, name: string, rawSize: number, rawPtr: number): void => {
    const o = secBase + idx * 40;
    for (let i = 0; i < name.length; i++) buf[o + i] = name.charCodeAt(i);
    dv.setUint32(o + 16, rawSize, true);
    dv.setUint32(o + 20, rawPtr, true);
  };
  writeSec(0, ".zlpin", 32, pinOff);
  writeSec(1, ".zlmeta", 8, metaOff);
  writeSec(2, ".zlpay", payCapacity, payOff);
  buf.fill(0xff, pinOff, pinOff + 32);
  buf.fill(0x5a, payOff, payOff + payCapacity);
  return buf;
}

const ELF64_HDR_BYTES = 64;
const ELF64_SHDR_BYTES = 64;
const ELF64_PHDR_BYTES = 56;

function align8(n: number): number {
  return (n + 7) & ~7;
}

/**
 * Builds a minimal little-endian ELF64 with one PT_LOAD program header and the five sections
 * `patchPinnedElfAppImage` needs: null, `.zlapp_pin` (32 B), `.zlapp_payload_meta` (8 B),
 * `.zlapp_payload`, `.shstrtab`.
 */
function buildSyntheticElf64(
  payCapacity: number,
  opts: {
    readonly pinOff?: number;
    readonly metaOff?: number;
    readonly payOff?: number;
    readonly phNum?: number;
    readonly extraSections?: number;
    readonly nameOff?: number;
    readonly shstrtab?: Uint8Array;
  } = {},
): { readonly bytes: Uint8Array; readonly shOff: number; readonly pinOff: number; readonly payOff: number } {
  const pinOff = opts.pinOff ?? 0x100;
  const metaOff = opts.metaOff ?? 0x120;
  const payOff = opts.payOff ?? 0x140;
  const strBytes =
    opts.shstrtab ?? new TextEncoder().encode("\0.zlapp_pin\0.zlapp_payload_meta\0.zlapp_payload\0.shstrtab\0");
  const strOff = align8(payOff + payCapacity);
  const shCount = 5 + (opts.extraSections ?? 0);
  const shOff = align8(strOff + strBytes.length);
  const buf = new Uint8Array(shOff + shCount * ELF64_SHDR_BYTES);
  const dv = new DataView(buf.buffer);
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  dv.setUint16(16, 2, true); // ET_EXEC
  dv.setUint16(18, 62, true); // EM_X86_64
  dv.setUint32(20, 1, true); // e_version
  dv.setBigUint64(32, BigInt(ELF64_HDR_BYTES), true); // e_phoff
  dv.setBigUint64(40, BigInt(shOff), true); // e_shoff
  dv.setUint16(52, ELF64_HDR_BYTES, true); // e_ehsize
  dv.setUint16(54, ELF64_PHDR_BYTES, true); // e_phentsize
  dv.setUint16(56, opts.phNum ?? 1, true); // e_phnum
  dv.setUint16(58, ELF64_SHDR_BYTES, true); // e_shentsize
  dv.setUint16(60, shCount, true); // e_shnum
  dv.setUint16(62, 4, true); // e_shstrndx -> .shstrtab

  // One PT_LOAD covering the whole file.
  const ph = ELF64_HDR_BYTES;
  dv.setUint32(ph, 1, true); // PT_LOAD
  dv.setUint32(ph + 4, 5, true); // PF_R|PF_X
  dv.setBigUint64(ph + 8, 0n, true); // p_offset
  dv.setBigUint64(ph + 32, BigInt(buf.length), true); // p_filesz
  dv.setBigUint64(ph + 40, BigInt(buf.length), true); // p_memsz
  dv.setBigUint64(ph + 48, 0x1000n, true); // p_align

  const writeSh = (idx: number, name: number, type: number, off: number, size: number): void => {
    const o = shOff + idx * ELF64_SHDR_BYTES;
    dv.setUint32(o, name, true);
    dv.setUint32(o + 4, type, true);
    dv.setBigUint64(o + 24, BigInt(off), true);
    dv.setBigUint64(o + 32, BigInt(size), true);
  };
  writeSh(0, 0, 0, 0, 0);
  writeSh(1, opts.nameOff ?? 1, 1, pinOff, 32); // .zlapp_pin
  writeSh(2, opts.nameOff ?? 12, 1, metaOff, 8); // .zlapp_payload_meta
  writeSh(3, opts.nameOff ?? 32, 1, payOff, payCapacity); // .zlapp_payload
  writeSh(4, opts.nameOff ?? 47, 3, strOff, strBytes.length); // .shstrtab
  for (let i = 5; i < shCount; i++) writeSh(i, opts.nameOff ?? 0, 1, 0, 0);

  buf.set(strBytes, strOff);
  buf.fill(0xff, pinOff, pinOff + 32);
  buf.fill(0x5a, payOff, payOff + payCapacity);
  return { bytes: buf, shOff, pinOff, payOff };
}

type SyntheticMachOSigningLayout = "replace" | "append-linkedit" | "create-linkedit" | "no-text";

function buildSyntheticMachO64(
  payCapacity: number,
  opts?: {
    zerofill?: boolean;
    overlap?: boolean;
    cputype?: number;
    signingLayout?: SyntheticMachOSigningLayout;
    pinOff?: number;
    trailingBytes?: number;
    corruptHeaderSlack?: boolean;
  },
): Uint8Array {
  const layout: SyntheticMachOSigningLayout = opts?.signingLayout ?? "replace";
  const hasText = layout !== "no-text";
  const hasLinkedit = layout === "replace" || layout === "append-linkedit";
  const hasCodeSig = layout === "replace";
  const zlCmdSize = 72 + 2 * 80;
  const ncmds = (hasText ? 1 : 0) + 1 + (hasLinkedit ? 1 : 0) + (hasCodeSig ? 1 : 0);
  const sizeofcmds = (hasText ? 72 : 0) + zlCmdSize + (hasLinkedit ? 72 : 0) + (hasCodeSig ? 16 : 0);
  const pinOff = opts?.pinOff ?? 0x400;
  const payOff = opts?.overlap ? pinOff + 0x10 : pinOff + 0x40;
  const zlEnd = payOff + payCapacity;
  const linkOff = (zlEnd + 15) & ~15;
  const dummySigSize = hasCodeSig ? 64 : 0;
  const linkSize = hasLinkedit ? (hasCodeSig ? dummySigSize : 16) : 0;
  const totalLen = (hasLinkedit ? linkOff + linkSize : zlEnd) + (opts?.trailingBytes ?? 0);

  const buf = new Uint8Array(totalLen);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xfeedfacf, true); // MH_MAGIC_64
  dv.setUint32(4, opts?.cputype ?? 0x0100000c, true); // CPU_TYPE_ARM64 default
  dv.setUint32(12, 2, true); // MH_EXECUTE
  dv.setUint32(16, ncmds, true);
  dv.setUint32(20, sizeofcmds, true);

  let off = 32;
  if (hasText) {
    dv.setUint32(off, 0x19, true); // LC_SEGMENT_64(__TEXT)
    dv.setUint32(off + 4, 72, true);
    const tName = "__TEXT";
    for (let i = 0; i < tName.length; i++) buf[off + 8 + i] = tName.charCodeAt(i);
    dv.setBigUint64(off + 24, 0x100000000n, true); // vmaddr
    dv.setBigUint64(off + 32, 0x4000n, true); // vmsize
    dv.setBigUint64(off + 40, 0n, true); // fileoff
    dv.setBigUint64(off + 48, BigInt(pinOff), true); // filesize
    dv.setUint32(off + 56, 5, true); // maxprot
    dv.setUint32(off + 60, 5, true); // initprot
    off += 72;
  }

  const segOff = off;
  dv.setUint32(segOff, 0x19, true); // LC_SEGMENT_64(__ZEROLANG)
  dv.setUint32(segOff + 4, zlCmdSize, true);
  const segName = "__ZEROLANG";
  for (let i = 0; i < segName.length; i++) buf[segOff + 8 + i] = segName.charCodeAt(i);
  dv.setBigUint64(segOff + 24, 0x100004000n, true); // vmaddr
  dv.setBigUint64(segOff + 32, 0x4000n, true); // vmsize
  dv.setBigUint64(segOff + 40, BigInt(pinOff), true); // fileoff
  dv.setBigUint64(segOff + 48, BigInt(zlEnd - pinOff), true); // filesize
  dv.setUint32(segOff + 64, 2, true); // nsects = 2

  const writeSect = (idx: number, sName: string, size: number, fileOff: number, flags: number): void => {
    const o = segOff + 72 + idx * 80;
    for (let i = 0; i < sName.length; i++) buf[o + i] = sName.charCodeAt(i);
    for (let i = 0; i < segName.length; i++) buf[o + 16 + i] = segName.charCodeAt(i);
    dv.setBigUint64(o + 40, BigInt(size), true);
    dv.setUint32(o + 48, fileOff, true);
    dv.setUint32(o + 64, flags, true);
  };
  writeSect(0, "__pin", 32, pinOff, 0);
  writeSect(1, "__payload", payCapacity, payOff, opts?.zerofill ? 1 : 0);
  off += zlCmdSize;

  if (hasLinkedit) {
    dv.setUint32(off, 0x19, true); // LC_SEGMENT_64(__LINKEDIT)
    dv.setUint32(off + 4, 72, true);
    const lName = "__LINKEDIT";
    for (let i = 0; i < lName.length; i++) buf[off + 8 + i] = lName.charCodeAt(i);
    dv.setBigUint64(off + 24, 0x100008000n, true);
    dv.setBigUint64(off + 32, 0x4000n, true);
    dv.setBigUint64(off + 40, BigInt(linkOff), true);
    dv.setBigUint64(off + 48, BigInt(linkSize), true);
    dv.setUint32(off + 56, 1, true);
    dv.setUint32(off + 60, 1, true);
    off += 72;
  }

  if (hasCodeSig) {
    dv.setUint32(off, 0x1d, true); // LC_CODE_SIGNATURE
    dv.setUint32(off + 4, 16, true);
    dv.setUint32(off + 8, linkOff, true);
    dv.setUint32(off + 12, dummySigSize, true);
    buf.fill(0xee, linkOff, linkOff + dummySigSize);
    off += 16;
  }

  if (opts?.corruptHeaderSlack === true && off < pinOff) {
    buf[off] = 0xff;
  }

  buf.fill(0xff, pinOff, pinOff + 32);
  buf.fill(0x5a, payOff, payOff + payCapacity);
  return buf;
}

test("patchPinnedPeAppImage & patchPinnedMachOAppImage patch deterministically, pass strict byte-for-byte re-derivation, and fail closed on malformed/tampered inputs", () => {
  const x64Hex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/x86_64/core.hex"), "utf8"));
  const armHex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/aarch64/core.hex"), "utf8"));
  assert.equal(x64Hex.ok, true);
  assert.equal(armHex.ok, true);
  if (!x64Hex.ok || !armHex.ok) return;

  const x64Pay = packAppPayloadV1({ isa: "x86_64", coreBytes: x64Hex.bytes, allowedSlotIndices: [0, 1, 2] });
  const armPay = packAppPayloadV1({ isa: "aarch64", coreBytes: armHex.bytes, allowedSlotIndices: [0, 1, 2] });
  assert.equal(x64Pay.ok, true, x64Pay.ok ? "" : x64Pay.message);
  assert.equal(armPay.ok, true, armPay.ok ? "" : armPay.message);
  if (!x64Pay.ok || !armPay.ok) return;

  // 1. PE32+ positive + determinism + re-derivation + CheckSum cleared + slack zeroed!
  const peTpl = buildSyntheticPe32Plus(4096);
  const pe1 = patchPinnedPeAppImage(peTpl, x64Pay.payload);
  const pe2 = patchPinnedAppImage("pe32plus", peTpl, x64Pay.payload);
  assert.equal(pe1.ok, true, pe1.ok ? "" : pe1.message);
  assert.equal(pe2.ok, true);
  if (!pe1.ok || !pe2.ok) return;
  assert.equal(pe1.imageSha256, pe2.imageSha256, "PE32+ patching must be deterministic");
  assert.equal(new DataView(pe1.image.buffer).getUint32(0x40 + 24 + 64, true), 0, "PE CheckSum must be zeroed");
  assert.equal(pe1.image[0x280 + x64Pay.payload.length], 0, "PE trailing slack must be zero-filled");

  const peVerify = verifyPinnedAppImage({
    format: "pe32plus",
    expectedTemplateSha256: sha256Prefixed(peTpl),
    templateBytes: peTpl,
    payloadBytes: x64Pay.payload,
    imageBytes: pe1.image,
  });
  assert.equal(peVerify.ok, true, peVerify.ok ? "" : peVerify.message);

  // PE32+ negatives: 1-byte tamper, undersized capacity, overlapping sections, bad magic, unverified payload!
  const peTamper = pe1.image.slice();
  peTamper[0x280 + 72] = (peTamper[0x280 + 72]! ^ 0xff) & 0xff;
  assert.equal(
    verifyPinnedAppImage({
      format: "pe32plus",
      expectedTemplateSha256: sha256Prefixed(peTpl),
      templateBytes: peTpl,
      payloadBytes: x64Pay.payload,
      imageBytes: peTamper,
    }).ok,
    false,
    "1-byte PE tamper must fail byte-for-byte re-derivation",
  );
  assert.equal(patchPinnedPeAppImage(buildSyntheticPe32Plus(16), x64Pay.payload).ok, false, "undersized .zlpay must fail");
  assert.equal(patchPinnedPeAppImage(buildSyntheticPe32Plus(4096, true), x64Pay.payload).ok, false, "overlapping PE sections must fail");
  assert.equal(patchPinnedPeAppImage(new Uint8Array(128), x64Pay.payload).ok, false, "bad PE magic must fail");

  // 2. Mach-O 64-bit positive + exact section_64.size update + ad-hoc signing + determinism + re-derivation!
  const machTpl = buildSyntheticMachO64(4096);
  const m1 = patchPinnedMachOAppImage(machTpl, armPay.payload);
  const m2 = patchPinnedAppImage("macho64", machTpl, armPay.payload);
  assert.equal(m1.ok, true, m1.ok ? "" : m1.message);
  assert.equal(m2.ok, true);
  if (!m1.ok || !m2.ok) return;
  assert.equal(m1.imageSha256, m2.imageSha256, "Mach-O patching must be deterministic");
  // Check __payload section_64.size at __TEXT(72) + header(32) = 104, + 72 + 1*80 + 40 = 296!
  assert.equal(new DataView(m1.image.buffer).getBigUint64(32 + 72 + 72 + 80 + 40, true), BigInt(armPay.payload.length));
  assert.equal(m1.image[0x440 + armPay.payload.length], 0, "Mach-O trailing slack must be zero-filled");

  const machVerify = verifyPinnedAppImage({
    format: "macho64",
    expectedTemplateSha256: sha256Prefixed(machTpl),
    templateBytes: machTpl,
    payloadBytes: armPay.payload,
    imageBytes: m1.image,
  });
  assert.equal(machVerify.ok, true, machVerify.ok ? "" : machVerify.message);

  // Mach-O negatives: S_ZEROFILL, overlapping sections, undersized __payload, truncated header, tampered payload!
  assert.equal(patchPinnedMachOAppImage(buildSyntheticMachO64(4096, { zerofill: true }), armPay.payload).ok, false);
  assert.equal(patchPinnedMachOAppImage(buildSyntheticMachO64(4096, { overlap: true }), armPay.payload).ok, false);
  assert.equal(patchPinnedMachOAppImage(buildSyntheticMachO64(16), armPay.payload).ok, false);
  assert.equal(patchPinnedMachOAppImage(new Uint8Array(16), armPay.payload).ok, false);
  const badPayload = armPay.payload.slice();
  badPayload[72] = (badPayload[72]! ^ 1) & 0xff;
  assert.equal(patchPinnedMachOAppImage(machTpl, badPayload).ok, false, "tampered ZLAPPV1 payload must fail before patching");

  // 3. Security hardening negatives (reproduced failing-first on 00a84957):
  //    (a) Duplicate PE `.zlpay` section smuggling:
  const dupPe = new Uint8Array(0x280 + 4096 + 4096);
  dupPe.set(buildSyntheticPe32Plus(4096), 0);
  {
    const ddv = new DataView(dupPe.buffer);
    ddv.setUint16(0x40 + 6, 4, true); // 4 sections
    const s3 = 0x40 + 24 + 0x70 + 3 * 40;
    for (let i = 0; i < ".zlpay".length; i++) dupPe[s3 + i] = ".zlpay".charCodeAt(i);
    ddv.setUint32(s3 + 8, 4096, true); // VirtualSize
    ddv.setUint32(s3 + 16, 4096, true); // SizeOfRawData
    ddv.setUint32(s3 + 20, 0x280 + 4096, true); // second .zlpay
  }
  assert.equal(patchPinnedPeAppImage(dupPe, x64Pay.payload).ok, false, "duplicate PE .zlpay must fail closed");

  //    (b) PE `.zlpin` overlapping PE header (`rawPtr = 0x40`):
  const hdrOverlapPe = buildSyntheticPe32Plus(4096);
  new DataView(hdrOverlapPe.buffer).setUint32(0x40 + 24 + 0x70 + 20, 0x40, true);
  assert.equal(patchPinnedPeAppImage(hdrOverlapPe, x64Pay.payload).ok, false, "PE section overlapping header must fail closed");

  //    (c) PE `.zlpay` with `VirtualSize` smaller than payload length (OS maps fewer bytes than on disk!):
  const smallVSizePe = buildSyntheticPe32Plus(4096);
  new DataView(smallVSizePe.buffer).setUint32(0x40 + 24 + 0x70 + 2 * 40 + 8, 16, true);
  assert.equal(patchPinnedPeAppImage(smallVSizePe, x64Pay.payload).ok, false, "PE VirtualSize < payload length must fail closed");

  //    (d) Mach-O non-regular `S_GB_ZEROFILL` (type 12) section must fail closed:
  const gbZfMach = buildSyntheticMachO64(4096);
  new DataView(gbZfMach.buffer).setUint32(32 + 72 + 72 + 80 + 64, 12, true);
  assert.equal(patchPinnedMachOAppImage(gbZfMach, armPay.payload).ok, false, "Mach-O S_GB_ZEROFILL must fail closed");

  //    (e) Mach-O `__pin` overlapping load commands (`secFileOff = 32`):
  const cmdOverlapMach = buildSyntheticMachO64(4096);
  new DataView(cmdOverlapMach.buffer).setUint32(32 + 72 + 72 + 48, 32, true);
  assert.equal(patchPinnedMachOAppImage(cmdOverlapMach, armPay.payload).ok, false, "Mach-O section overlapping load commands must fail closed");

  //    (f) `verifyPinnedAppImage` MUST reject wrong `expectedTemplateSha256` BEFORE parsing untrusted template bytes!
  const badTplVerify = verifyPinnedAppImage({
    format: "pe32plus",
    expectedTemplateSha256: "sha256:" + "0".repeat(64),
    templateBytes: new Uint8Array(8),
    payloadBytes: x64Pay.payload,
    imageBytes: new Uint8Array(8),
  });
  assert.equal(badTplVerify.ok, false);
  if (!badTplVerify.ok) {
    assert.equal(badTplVerify.code, "app-template-digest-mismatch", "must check template digest before parsing headers");
  }
});

test("patchPinnedMachOAppImage ad-hoc signs patched images across supported layouts and fails closed when no signing path exists", () => {
  const armHex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/aarch64/core.hex"), "utf8"));
  const x64Hex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/x86_64/core.hex"), "utf8"));
  assert.equal(armHex.ok, true);
  assert.equal(x64Hex.ok, true);
  if (!armHex.ok || !x64Hex.ok) return;

  const armPay = packAppPayloadV1({ isa: "aarch64", coreBytes: armHex.bytes, allowedSlotIndices: [0, 1, 2] });
  const x64Pay = packAppPayloadV1({ isa: "x86_64", coreBytes: x64Hex.bytes, allowedSlotIndices: [0, 1, 2] });
  assert.equal(armPay.ok, true);
  assert.equal(x64Pay.ok, true);
  if (!armPay.ok || !x64Pay.ok) return;

  const assertValidAdHocSig = (img: Uint8Array, expectedPageShift: number): void => {
    const dv = new DataView(img.buffer, img.byteOffset, img.byteLength);
    const ncmds = dv.getUint32(16, true);
    let off = 32;
    let sigOff = -1;
    let sigSize = 0;
    for (let i = 0; i < ncmds; i++) {
      const cmd = dv.getUint32(off, true);
      const sz = dv.getUint32(off + 4, true);
      if (cmd === 0x1d) {
        sigOff = dv.getUint32(off + 8, true);
        sigSize = dv.getUint32(off + 12, true);
      }
      off += sz;
    }
    assert.ok(sigOff > 0 && sigOff + sigSize === img.length, "LC_CODE_SIGNATURE must sit at EOF");
    assert.equal(dv.getUint32(sigOff, false), 0xfade0cc0, "SuperBlob magic must be CSMAGIC_EMBEDDED_SIGNATURE");
    const cdBase = sigOff + dv.getUint32(sigOff + 16, false);
    assert.equal(dv.getUint32(cdBase, false), 0xfade0c02, "CodeDirectory magic must be CSMAGIC_CODEDIRECTORY");
    assert.equal(dv.getUint32(cdBase + 12, false), 0x2, "CodeDirectory flags must be CS_ADHOC");
    assert.equal(dv.getUint32(cdBase + 32, false), sigOff, "codeLimit must equal LC_CODE_SIGNATURE dataoff");
    assert.equal(img[cdBase + 39], expectedPageShift, "CodeDirectory pageShift must match target ISA");
    const hashOffset = dv.getUint32(cdBase + 16, false);
    const nCodeSlots = dv.getUint32(cdBase + 28, false);
    const pageSize = 1 << expectedPageShift;
    assert.equal(nCodeSlots, Math.ceil(sigOff / pageSize));
    for (let p = 0; p < nCodeSlots; p++) {
      const start = p * pageSize;
      const end = Math.min(start + pageSize, sigOff);
      const expected = createHash("sha256").update(img.subarray(start, end)).digest();
      assert.deepEqual(Buffer.from(img.subarray(cdBase + hashOffset + p * 32, cdBase + hashOffset + (p + 1) * 32)), expected);
    }
  };

  // Positive 1: replace existing EOF LC_CODE_SIGNATURE (arm64 16 KiB pages & x86_64 4 KiB pages)
  for (const tc of [
    { cputype: 0x0100000c, payload: armPay.payload, pageShift: 14 },
    { cputype: 0x01000007, payload: x64Pay.payload, pageShift: 12 },
  ]) {
    const tpl = buildSyntheticMachO64(4096, { cputype: tc.cputype, signingLayout: "replace" });
    const res = patchPinnedMachOAppImage(tpl, tc.payload);
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    if (!res.ok) continue;
    assertValidAdHocSig(res.image, tc.pageShift);
    const ver = verifyPinnedAppImage({
      format: "macho64",
      expectedTemplateSha256: sha256Prefixed(tpl),
      templateBytes: tpl,
      payloadBytes: tc.payload,
      imageBytes: res.image,
    });
    assert.equal(ver.ok, true, ver.ok ? "" : ver.message);
    // 1-byte mutation inside the code signature must fail byte-for-byte re-derivation
    const sigTamper = res.image.slice();
    sigTamper[sigTamper.length - 1] = (sigTamper[sigTamper.length - 1]! ^ 0x01) & 0xff;
    assert.equal(
      verifyPinnedAppImage({
        format: "macho64",
        expectedTemplateSha256: sha256Prefixed(tpl),
        templateBytes: tpl,
        payloadBytes: tc.payload,
        imageBytes: sigTamper,
      }).ok,
      false,
    );
  }

  // Positive 2 & 3: append-to-linkedit and create-linkedit when zero header slack exists
  for (const signingLayout of ["append-linkedit", "create-linkedit"] as const) {
    const tpl = buildSyntheticMachO64(4096, { signingLayout });
    const res = patchPinnedMachOAppImage(tpl, armPay.payload);
    assert.equal(res.ok, true, `${signingLayout}: ${res.ok ? "" : res.message}`);
    if (!res.ok) continue;
    assertValidAdHocSig(res.image, 14);
    assert.equal(
      verifyPinnedAppImage({
        format: "macho64",
        expectedTemplateSha256: sha256Prefixed(tpl),
        templateBytes: tpl,
        payloadBytes: armPay.payload,
        imageBytes: res.image,
      }).ok,
      true,
    );
  }

  // Negatives: fail closed with `app-image-macho-resign-unsupported` when no signing path exists
  // 1. Missing __TEXT segment
  const noText = patchPinnedMachOAppImage(buildSyntheticMachO64(4096, { signingLayout: "no-text" }), armPay.payload);
  assert.equal(noText.ok, false);
  if (!noText.ok) assert.equal(noText.code, "app-image-macho-resign-unsupported");

  // 2. Non-EOF LC_CODE_SIGNATURE (trailing bytes past signature)
  const nonEof = patchPinnedMachOAppImage(buildSyntheticMachO64(4096, { signingLayout: "replace", trailingBytes: 16 }), armPay.payload);
  assert.equal(nonEof.ok, false);
  if (!nonEof.ok) assert.equal(nonEof.code, "app-image-macho-resign-unsupported");

  // 3. Non-zero header slack when inserting LC_CODE_SIGNATURE
  const dirtySlack = patchPinnedMachOAppImage(
    buildSyntheticMachO64(4096, { signingLayout: "append-linkedit", corruptHeaderSlack: true }),
    armPay.payload,
  );
  assert.equal(dirtySlack.ok, false);
  if (!dirtySlack.ok) assert.equal(dirtySlack.code, "app-image-macho-resign-unsupported");

  // 4. Insufficient header slack when creating __LINKEDIT + LC_CODE_SIGNATURE (cmdsEnd=336, pinOff=360 -> only 24 B < 88 B)
  const tightSlack = patchPinnedMachOAppImage(
    buildSyntheticMachO64(4096, { signingLayout: "create-linkedit", pinOff: 360 }),
    armPay.payload,
  );
  assert.equal(tightSlack.ok, false);
  if (!tightSlack.ok) assert.equal(tightSlack.code, "app-image-macho-resign-unsupported");
});

test("patchPinnedElfAppImage patches a synthetic ELF64 and fails closed on hostile headers, oversized templates, and unknown formats", () => {
  const x64Hex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/x86_64/core.hex"), "utf8"));
  assert.equal(x64Hex.ok, true);
  if (!x64Hex.ok) return;
  const pay = packAppPayloadV1({ isa: "x86_64", coreBytes: x64Hex.bytes, allowedSlotIndices: [0, 1, 2] });
  assert.equal(pay.ok, true, pay.ok ? "" : pay.message);
  if (!pay.ok) return;

  // Positive: deterministic patch, pin/meta writes, and byte-for-byte re-derivation without a compiler.
  const synth = buildSyntheticElf64(4096);
  const elf = patchPinnedElfAppImage(synth.bytes, pay.payload);
  assert.equal(elf.ok, true, elf.ok ? "" : elf.message);
  if (!elf.ok) return;
  const elfDv = new DataView(elf.image.buffer, elf.image.byteOffset, elf.image.byteLength);
  assert.deepEqual(
    elf.image.slice(synth.pinOff, synth.pinOff + 32),
    new Uint8Array(createHash("sha256").update(pay.payload).digest()),
    "ELF .zlapp_pin must hold the payload SHA-256",
  );
  assert.equal(elfDv.getBigUint64(0x120, true), BigInt(pay.payload.length), "ELF .zlapp_payload_meta must hold the payload length");
  const elfVerify = verifyPinnedAppImage({
    format: "elf64",
    expectedTemplateSha256: sha256Prefixed(synth.bytes),
    templateBytes: synth.bytes,
    payloadBytes: pay.payload,
    imageBytes: elf.image,
  });
  assert.equal(elfVerify.ok, true, elfVerify.ok ? "" : elfVerify.message);

  // Negative: `.zlapp_payload` parked on top of the program header table.
  const hdrOverlap = buildSyntheticElf64(4096);
  new DataView(hdrOverlap.bytes.buffer).setBigUint64(hdrOverlap.shOff + 3 * ELF64_SHDR_BYTES + 24, 0x40n, true);
  const hdrOverlapRes = patchPinnedElfAppImage(hdrOverlap.bytes, pay.payload);
  assert.equal(hdrOverlapRes.ok, false, "ELF section overlapping the program headers must fail closed");
  assert.equal(hdrOverlapRes.ok ? "" : hdrOverlapRes.code, "app-image-section-overlap");

  // Negative: program header table past EOF.
  const badPhdr = buildSyntheticElf64(4096, { phNum: 0xffff });
  const badPhdrRes = patchPinnedElfAppImage(badPhdr.bytes, pay.payload);
  assert.equal(badPhdrRes.ok, false, "program header table past EOF must fail closed");
  assert.equal(badPhdrRes.ok ? "" : badPhdrRes.code, "app-image-elf-bad-phdr");

  // Negative: `.shstrtab` inside the section header table.
  const strOverlap = buildSyntheticElf64(4096);
  new DataView(strOverlap.bytes.buffer).setBigUint64(strOverlap.shOff + 4 * ELF64_SHDR_BYTES + 24, BigInt(strOverlap.shOff), true);
  const strOverlapRes = patchPinnedElfAppImage(strOverlap.bytes, pay.payload);
  assert.equal(strOverlapRes.ok, false, ".shstrtab overlapping the section table must fail closed");
  assert.equal(strOverlapRes.ok ? "" : strOverlapRes.code, "app-image-elf-bad-shstrtab");

  // Hostile: 65530 section headers over a 1 MiB unterminated .shstrtab must stay linear, because a
  // per-section scan of the string table would be 65530 x 1 MiB of work on untrusted input.
  const many = buildSyntheticElf64(16, {
    extraSections: 65530,
    nameOff: 1,
    shstrtab: new Uint8Array(1024 * 1024).fill(0x41),
  });
  const started = performance.now();
  const manyRes = patchPinnedElfAppImage(many.bytes, pay.payload);
  const elapsedMs = performance.now() - started;
  assert.equal(manyRes.ok, false, "unterminated .shstrtab cannot name a pinned section");
  assert.equal(manyRes.ok ? "" : manyRes.code, "app-image-elf-missing-sections");
  assert.ok(elapsedMs < 10_000, `section-name lookup must stay linear (took ${elapsedMs.toFixed(0)} ms)`);

  // Negative: oversized templates are refused before any parsing or full-image copy, in every format.
  const oversized = new Uint8Array(APP_IMAGE_MAX_TEMPLATE_BYTES + 1);
  for (const format of ["elf64", "pe32plus", "macho64"] as const) {
    const res = patchPinnedAppImage(format, oversized, pay.payload);
    assert.equal(res.ok, false, `${format}: oversized template must fail closed`);
    assert.equal(res.ok ? "" : res.code, "app-image-template-too-large");
  }

  // Negative: an unknown format must not fall through to the Mach-O parser.
  const unknownPatch = patchPinnedAppImage("coff" as AppImageFormat, synth.bytes, pay.payload);
  assert.equal(unknownPatch.ok, false, "unknown format must fail closed");
  assert.equal(unknownPatch.ok ? "" : unknownPatch.code, "app-image-bad-format");
  const unknownVerify = verifyPinnedAppImage({
    format: "coff" as AppImageFormat,
    expectedTemplateSha256: sha256Prefixed(synth.bytes),
    templateBytes: synth.bytes,
    payloadBytes: pay.payload,
    imageBytes: elf.image,
  });
  assert.equal(unknownVerify.ok, false, "unknown format must fail closed in the verifier");
  assert.equal(unknownVerify.ok ? "" : unknownVerify.code, "app-image-bad-format");
});

test("patchPinnedElfAppImage packs, re-derives, and live-executes app-arcade-v1, app-ocean-3d-v1, and app-carve-3d-v1 on Linux x86-64 with bit-for-bit AArch64 parity", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (cc.status !== 0) return;

  const tmp = mkdtempSync(join(tmpdir(), "zl-app-image-elf-"));
  try {
    const tplPath = join(tmp, "app-template-linux");
    const comp = spawnSync(
      "clang",
      ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", join(ROOT, "native/app-template-linux.c"), "-o", tplPath],
      { encoding: "utf8" },
    );
    assert.equal(comp.status, 0, `clang failed:\n${comp.stderr}`);
    const tplBytes = new Uint8Array(readFileSync(tplPath));
    const tplSha = sha256Prefixed(tplBytes);

    // Negative ELF checks: truncated & bad magic fail closed!
    assert.equal(patchPinnedElfAppImage(new Uint8Array(32), new Uint8Array(80)).ok, false);

    const demos: readonly { readonly dir: string; readonly stdin: Uint8Array }[] = [
      { dir: "examples/app-synth-v1", stdin: new Uint8Array(0) },
      { dir: "examples/app-pixel-editor-v1", stdin: Uint8Array.from([4, 4, 0x11, 0x22, 0x33, 0xff]) },
      { dir: "examples/app-arcade-v1", stdin: Uint8Array.from([1, 2, 0, 2, 1, 0, 2, 2]) },
      { dir: "examples/app-ocean-3d-v1", stdin: Uint8Array.from([0, 1, 2, 3]) },
      { dir: "examples/app-carve-3d-v1", stdin: Uint8Array.from([1, 8, 8, 8]) },
    ];

    for (const demo of demos) {
      const x64Hex = parseHexInput(readFileSync(join(ROOT, demo.dir, "x86_64/core.hex"), "utf8"));
      const armHex = parseHexInput(readFileSync(join(ROOT, demo.dir, "aarch64/core.hex"), "utf8"));
      assert.equal(x64Hex.ok, true, `${demo.dir} x64`);
      assert.equal(armHex.ok, true, `${demo.dir} arm64`);
      if (!x64Hex.ok || !armHex.ok) continue;

      const pay = packAppPayloadV1({ isa: "x86_64", coreBytes: x64Hex.bytes, allowedSlotIndices: [0, 1, 2] });
      assert.equal(pay.ok, true, `${demo.dir}: ${pay.ok ? "" : pay.message}`);
      if (!pay.ok) continue;

      const patched = patchPinnedElfAppImage(tplBytes, pay.payload);
      assert.equal(patched.ok, true, `${demo.dir}: ${patched.ok ? "" : patched.message}`);
      if (!patched.ok) continue;

      const v = verifyPinnedAppImage({
        format: "elf64",
        expectedTemplateSha256: tplSha,
        templateBytes: tplBytes,
        payloadBytes: pay.payload,
        imageBytes: patched.image,
      });
      assert.equal(v.ok, true, `${demo.dir} re-derivation: ${v.ok ? "" : v.message}`);

      const binPath = join(tmp, demo.dir.replace(/\//g, "-"));
      writeFileSync(binPath, patched.image, { mode: 0o755 });
      const live = spawnSync(binPath, [], { input: Buffer.from(demo.stdin) });
      assert.equal(live.status, 0, `${demo.dir} live Linux run failed: ${live.stderr.toString("utf8")}`);
      assert.ok(live.stdout.length > 0, `${demo.dir} stdout must be non-empty`);

      const armRun = runArm64PortableEmulated({
        coreBytes: armHex.bytes,
        allowedHostSlots: ["host_exit", "host_read", "host_write"],
        stdin: demo.stdin,
      });
      assert.equal(armRun.ok, true, `${demo.dir} arm64 emu failed`);
      if (armRun.ok) {
        assert.deepEqual(
          new Uint8Array(live.stdout),
          armRun.stdout,
          `${demo.dir}: Linux ELF64 pinned app host MUST match AArch64 core bit-for-bit!`,
        );
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

/**
 * Forges a structurally valid `ZLAPPV1` payload (correct magic, version, bounds, and body
 * SHA-256) WITHOUT running `packAppPayloadV1`, simulating an untrusted caller trying to get
 * unverified native code or an undeclared host-slot call pinned into a trusted executable.
 */
function forgeUnverifiedPayload(opts: {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly slotMaskLo: number;
  readonly slotMaskHi?: number;
}): Uint8Array {
  const core = Uint8Array.from(opts.coreBytes);
  const rodata = Uint8Array.from(opts.rodataBytes ?? []);
  const body = new Uint8Array(core.length + rodata.length);
  body.set(core, 0);
  body.set(rodata, core.length);
  const digest = createHash("sha256").update(body).digest();

  const out = new Uint8Array(72 + body.length);
  const magic = "ZLAPPV1\0";
  for (let i = 0; i < magic.length; i++) out[i] = magic.charCodeAt(i);
  const dv = new DataView(out.buffer);
  dv.setUint32(8, 1, true); // version
  dv.setUint32(12, 1, true); // FTZ_DAZ
  dv.setUint32(16, opts.slotMaskLo >>> 0, true);
  dv.setUint32(20, (opts.slotMaskHi ?? 0) >>> 0, true);
  dv.setUint32(24, 0, true); // subOps
  dv.setUint32(28, core.length, true);
  dv.setUint32(32, rodata.length, true);
  dv.setUint32(36, 0, true);
  out.set(digest, 40);
  out.set(body, 72);
  return out;
}

test("security regression: ELF64, PE32+, and Mach-O 64-bit patchers and verifiers refuse unsafe code and undeclared host-slot calls before minting any pin", () => {
  const x64Hex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/x86_64/core.hex"), "utf8"));
  const armHex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/aarch64/core.hex"), "utf8"));
  assert.equal(x64Hex.ok, true);
  assert.equal(armHex.ok, true);
  if (!x64Hex.ok || !armHex.ok) return;

  // 1. Unsafe native code (raw syscall on x86-64; raw svc #0 on AArch64) with valid ZLAPPV1 SHA-256.
  const unsafeX64Payload = forgeUnverifiedPayload({
    // xor edi, edi; mov eax, 60; syscall; ret
    coreBytes: [0x31, 0xff, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3],
    slotMaskLo: 0x1,
  });
  const unsafeArm64Payload = forgeUnverifiedPayload({
    // mov x0, #0; svc #0; ret
    coreBytes: [0x00, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6],
    slotMaskLo: 0x1,
  });

  // 2. Valid core program that invokes host_write (slot 2) & host_read (slot 1), but forged payload
  //    header only declares slot 0 (`host_exit`, mask = 0x1) -> violates host-slot restriction!
  const badSlotX64Payload = forgeUnverifiedPayload({
    coreBytes: x64Hex.bytes,
    slotMaskLo: 0x1, // omits slots 1 & 2 used by app-arcade-v1
  });
  const badSlotArm64Payload = forgeUnverifiedPayload({
    coreBytes: armHex.bytes,
    slotMaskLo: 0x1, // omits slots 1 & 2 used by app-arcade-v1
  });

  // 3. Forged payload enabling unverifiable reserved slot 47 (maskHi bit 15 = 0x8000).
  const reservedSlotX64Payload = forgeUnverifiedPayload({
    coreBytes: x64Hex.bytes,
    slotMaskLo: 0x7,
    slotMaskHi: 0x8000,
  });
  const reservedSlotArm64Payload = forgeUnverifiedPayload({
    coreBytes: armHex.bytes,
    slotMaskLo: 0x7,
    slotMaskHi: 0x8000,
  });

  // 4. Valid verified payloads for cross-ISA mismatch check.
  const goodX64Pay = packAppPayloadV1({ isa: "x86_64", coreBytes: x64Hex.bytes, allowedSlotIndices: [0, 1, 2] });
  const goodArmPay = packAppPayloadV1({ isa: "aarch64", coreBytes: armHex.bytes, allowedSlotIndices: [0, 1, 2] });
  assert.equal(goodX64Pay.ok, true);
  assert.equal(goodArmPay.ok, true);
  if (!goodX64Pay.ok || !goodArmPay.ok) return;

  const formats: readonly {
    readonly format: AppImageFormat;
    readonly template: Uint8Array;
    readonly unsafePayload: Uint8Array;
    readonly badSlotPayload: Uint8Array;
    readonly reservedSlotPayload: Uint8Array;
    readonly wrongIsaPayload: Uint8Array;
  }[] = [
    {
      format: "elf64",
      template: buildSyntheticElf64(4096).bytes,
      unsafePayload: unsafeX64Payload,
      badSlotPayload: badSlotX64Payload,
      reservedSlotPayload: reservedSlotX64Payload,
      wrongIsaPayload: goodArmPay.payload,
    },
    {
      format: "pe32plus",
      template: buildSyntheticPe32Plus(4096),
      unsafePayload: unsafeX64Payload,
      badSlotPayload: badSlotX64Payload,
      reservedSlotPayload: reservedSlotX64Payload,
      wrongIsaPayload: goodArmPay.payload,
    },
    {
      format: "macho64",
      template: buildSyntheticMachO64(4096),
      unsafePayload: unsafeArm64Payload,
      badSlotPayload: badSlotArm64Payload,
      reservedSlotPayload: reservedSlotArm64Payload,
      wrongIsaPayload: goodX64Pay.payload,
    },
  ];

  for (const entry of formats) {
    const tplSha = sha256Prefixed(entry.template);
    const cases: readonly { readonly label: string; readonly payload: Uint8Array }[] = [
      { label: "unsafe native code", payload: entry.unsafePayload },
      { label: "undeclared host-slot call", payload: entry.badSlotPayload },
      { label: "reserved slot >= 47", payload: entry.reservedSlotPayload },
      { label: "cross-ISA payload", payload: entry.wrongIsaPayload },
    ];
    for (const tc of cases) {
      const patched = patchPinnedAppImage(entry.format, entry.template, tc.payload);
      assert.equal(patched.ok, false, `${entry.format}: ${tc.label} must be refused with no pin`);

      const verified = verifyPinnedAppImage({
        format: entry.format,
        expectedTemplateSha256: tplSha,
        templateBytes: entry.template,
        payloadBytes: tc.payload,
        imageBytes: entry.template,
      });
      assert.equal(verified.ok, false, `${entry.format}: verifyPinnedAppImage must refuse ${tc.label}`);
    }
  }

  // Oversized template must be rejected by verifyPinnedAppImage before hashing.
  const oversized = new Uint8Array(APP_IMAGE_MAX_TEMPLATE_BYTES + 1);
  const oversizeVerify = verifyPinnedAppImage({
    format: "elf64",
    expectedTemplateSha256: "sha256:" + "0".repeat(64),
    templateBytes: oversized,
    payloadBytes: goodX64Pay.payload,
    imageBytes: new Uint8Array(0),
  });
  assert.equal(oversizeVerify.ok, false);
  if (!oversizeVerify.ok) {
    assert.equal(oversizeVerify.code, "app-image-template-too-large");
  }
});

test("packs, patches, and verifies a >1 MiB embedded rodata asset across linux (elf64), mac (macho64), and win (pe32plus) templates, and refuses oversize rodata/code", () => {
  const x64Call = (fromOff: number, targetOff: number): number[] => {
    const rel = (targetOff - (fromOff + 5)) | 0;
    return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
  };
  const arm64Bl = (fromOff: number, targetOff: number): number[] => {
    const w = (0x94000000 | (((targetOff - fromOff) >> 2) & 0x03ffffff)) >>> 0;
    return [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
  };
  const arm64Adrp = (rd: number, pageDelta: number): number[] => {
    const immlo = pageDelta & 3;
    const immhi = (pageDelta >>> 2) & 0x7ffff;
    const w = (0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 31)) >>> 0;
    return [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
  };

  // Build a 2 MiB embedded game asset (> old 1 MiB cap) with a 16-byte sentinel at offset 0x180000 (1.5 MiB).
  const assetSize = 2 * 1024 * 1024;
  const sentinelOff = 0x180000;
  const sentinelText = "ZL-BIG-ASSET-2M\n";
  const sentinelBytes = new TextEncoder().encode(sentinelText);
  assert.equal(sentinelBytes.length, 16);
  const bigAsset = new Uint8Array(assetSize);
  bigAsset.set(sentinelBytes, sentinelOff);

  // 1. x86-64 core reading 16 B from rodata + 0x180000 (`core + 16 MiB + 1.5 MiB`), writing to stdout, exiting 0.
  const buildX64AssetReader = (roOff: number, len: number): number[] => {
    const disp = (APP_PAYLOAD_MAX_CORE_BYTES + roOff - 7) | 0;
    const out: number[] = [
      0x48, 0x8d, 0x35, disp & 0xff, (disp >>> 8) & 0xff, (disp >>> 16) & 0xff, (disp >>> 24) & 0xff,
      0xbf, 0x01, 0x00, 0x00, 0x00,
      0xba, len & 0xff, (len >>> 8) & 0xff, (len >>> 16) & 0xff, (len >>> 24) & 0xff,
    ];
    out.push(...x64Call(out.length, slotOffset(2)));
    out.push(0x31, 0xff);
    out.push(...x64Call(out.length, slotOffset(0)));
    return out;
  };
  const x64Core = buildX64AssetReader(sentinelOff, sentinelBytes.length);
  const x64Packed = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: x64Core,
    rodataBytes: bigAsset,
    allowedSlotIndices: [0, 2],
    strictReadSafety: true,
    ftzDaz: false,
  });
  assert.equal(x64Packed.ok, true, x64Packed.ok ? "" : x64Packed.message);
  if (!x64Packed.ok) return;
  const x64Ver = verifyAppPayloadV1ForIsa(x64Packed.payload, "x86_64", { strictReadSafety: true });
  assert.equal(x64Ver.ok, true, x64Ver.ok ? "" : x64Ver.message);

  // 2. AArch64 core reading 16 B from rodata + 0x180000 (`core + 16 MiB + 1.5 MiB`), writing to stdout, exiting 0.
  const buildArm64AssetReader = (roPageOff: number, len: number): number[] => {
    const pagesFromCore = (APP_PAYLOAD_MAX_CORE_BYTES + roPageOff) / 4096;
    const movX2 = (0xd2800002 | ((len & 0xffff) << 5)) >>> 0;
    return [
      ...arm64Adrp(1, pagesFromCore),
      0x20, 0x00, 0x80, 0xd2, // movz x0, #1
      movX2 & 0xff, (movX2 >>> 8) & 0xff, (movX2 >>> 16) & 0xff, (movX2 >>> 24) & 0xff,
      ...arm64Bl(12, slotOffset(2)),
      0x00, 0x00, 0x80, 0xd2, // movz x0, #0
      ...arm64Bl(20, slotOffset(0)),
    ];
  };
  const armCore = buildArm64AssetReader(sentinelOff, sentinelBytes.length);
  const armPacked = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: armCore,
    rodataBytes: bigAsset,
    allowedSlotIndices: [0, 2],
    strictReadSafety: true,
    ftzDaz: true,
  });
  assert.equal(armPacked.ok, true, armPacked.ok ? "" : armPacked.message);
  if (!armPacked.ok) return;
  const armVer = verifyAppPayloadV1ForIsa(armPacked.payload, "aarch64", { strictReadSafety: true });
  assert.equal(armVer.ok, true, armVer.ok ? "" : armVer.message);

  // 3. Patch & byte-for-byte re-derive on Linux ELF64, Windows PE32+, and macOS Mach-O 64-bit templates!
  const elfTpl = buildSyntheticElf64(x64Packed.payload.length + 1024).bytes;
  const peTpl = buildSyntheticPe32Plus(x64Packed.payload.length + 1024);
  const macTpl = buildSyntheticMachO64(armPacked.payload.length + 1024);

  const templateCases: readonly {
    readonly label: string;
    readonly format: AppImageFormat;
    readonly tpl: Uint8Array;
    readonly payload: Uint8Array;
  }[] = [
    { label: "linux elf64", format: "elf64", tpl: elfTpl, payload: x64Packed.payload },
    { label: "win32 pe32plus", format: "pe32plus", tpl: peTpl, payload: x64Packed.payload },
    { label: "macos macho64", format: "macho64", tpl: macTpl, payload: armPacked.payload },
  ];

  for (const tc of templateCases) {
    const patched = patchPinnedAppImage(tc.format, tc.tpl, tc.payload, { strictReadSafety: true });
    assert.equal(patched.ok, true, `${tc.label}: ${patched.ok ? "" : patched.message}`);
    if (!patched.ok) continue;
    const verified = verifyPinnedAppImage({
      format: tc.format,
      expectedTemplateSha256: sha256Prefixed(tc.tpl),
      templateBytes: tc.tpl,
      payloadBytes: tc.payload,
      imageBytes: patched.image,
      strictReadSafety: true,
    });
    assert.equal(verified.ok, true, `${tc.label} verify: ${verified.ok ? "" : verified.message}`);
  }

  // 4. Headless Replay v2 executes the AArch64 core reading the 1.5 MiB offset inside the 2 MiB asset!
  const headless = runHeadlessAppV2({
    coreBytes: armCore,
    rodataBytes: bigAsset,
    allowedHostSlots: ["host_exit", "host_write"],
  });
  assert.equal(headless.ok, true, headless.ok ? "" : headless.message);
  if (headless.ok) {
    assert.equal(headless.outcome, "exited");
    assert.equal(headless.exitCode, 0);
    assert.equal(new TextDecoder().decode(headless.stdout), sentinelText);
  }

  // 5. On Linux x86-64 with clang, compile real `native/app-template-linux.c`, patch the 2 MiB asset,
  //    re-derive byte-for-byte, and execute live to prove hardware execution past the old 1 MiB cap!
  if (process.platform === "linux" && process.arch === "x64") {
    const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
    if (cc.status === 0) {
      const tmp = mkdtempSync(join(tmpdir(), "zl-big-asset-linux-"));
      try {
        const tplPath = join(tmp, "app-template-linux");
        const comp = spawnSync(
          "clang",
          ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", join(ROOT, "native/app-template-linux.c"), "-o", tplPath],
          { encoding: "utf8" },
        );
        assert.equal(comp.status, 0, `clang failed:\n${comp.stderr}`);
        const realTpl = new Uint8Array(readFileSync(tplPath));
        const realPatched = patchPinnedElfAppImage(realTpl, x64Packed.payload, { strictReadSafety: true });
        assert.equal(realPatched.ok, true, realPatched.ok ? "" : realPatched.message);
        if (realPatched.ok) {
          const realVer = verifyPinnedAppImage({
            format: "elf64",
            expectedTemplateSha256: sha256Prefixed(realTpl),
            templateBytes: realTpl,
            payloadBytes: x64Packed.payload,
            imageBytes: realPatched.image,
            strictReadSafety: true,
          });
          assert.equal(realVer.ok, true, realVer.ok ? "" : realVer.message);
          const outBin = join(tmp, "big-asset-app");
          writeFileSync(outBin, realPatched.image, { mode: 0o755 });
          const run = spawnSync(outBin, [], { encoding: "utf8", timeout: 10_000 });
          assert.equal(run.status, 0, `live 2 MiB asset run failed: ${run.stderr}`);
          assert.equal(run.stdout, sentinelText);
        }
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    }
  }

  // 6. Positive: code > 256 KiB (past the old code cap, e.g., 300 KiB of AArch64 `nop`s + exit) packs and verifies!
  const bigCodeWords = 76_800; // 300 KiB > 256 KiB
  const bigArmCore = new Uint8Array(bigCodeWords * 4);
  const bigArmDv = new DataView(bigArmCore.buffer);
  for (let i = 0; i < bigCodeWords - 2; i++) {
    bigArmDv.setUint32(i * 4, 0xd503201f, true); // nop
  }
  bigArmDv.setUint32((bigCodeWords - 2) * 4, 0xd2800000, true); // movz x0, #0
  const blOff = (bigCodeWords - 1) * 4;
  bigArmDv.setUint32(blOff, (0x94000000 | (((slotOffset(0) - blOff) >> 2) & 0x03ffffff)) >>> 0, true);
  const bigCodePacked = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: bigArmCore,
    allowedSlotIndices: [0],
    strictReadSafety: true,
  });
  assert.equal(bigCodePacked.ok, true, bigCodePacked.ok ? "" : bigCodePacked.message);

  // 7. Negative: reading 1 byte past the actual 2 MiB asset MUST still fail closed (verifier safety intact!).
  const x64OverRead = buildX64AssetReader(assetSize - 16, 17);
  const x64OverRes = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: x64OverRead,
    rodataBytes: bigAsset,
    allowedSlotIndices: [0, 2],
    strictReadSafety: true,
  });
  assert.equal(x64OverRes.ok, false, "x86-64 over-read past 2 MiB actual rodata must fail closed");

  const armOverRead = buildArm64AssetReader(assetSize - 4096, 4097);
  const armOverRes = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: armOverRead,
    rodataBytes: bigAsset,
    allowedSlotIndices: [0, 2],
    strictReadSafety: true,
  });
  assert.equal(armOverRes.ok, false, "aarch64 over-read past 2 MiB actual rodata must fail closed");

  // 8. Negative: oversize rodata (> 64 MiB) and oversize code (> 16 MiB) MUST fail closed across packer, verifier, and headless!
  const oversizeRodata = new Uint8Array(APP_PAYLOAD_MAX_RODATA_BYTES + 1);
  const badRoPack = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: x64Core,
    rodataBytes: oversizeRodata,
    allowedSlotIndices: [0, 2],
  });
  assert.equal(badRoPack.ok, false);
  if (!badRoPack.ok) assert.equal(badRoPack.code, "app-payload-rodata-size");

  const badRoHeadless = runHeadlessAppV2({
    coreBytes: armCore,
    rodataBytes: oversizeRodata,
    allowedHostSlots: ["host_exit", "host_write"],
  });
  assert.equal(badRoHeadless.ok, false);
  if (!badRoHeadless.ok) assert.equal(badRoHeadless.code, "app-rodata-size-invalid");

  const badRoWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: x64Core,
    allowedHostSlots: ["host_exit", "host_write"],
    actualRodataBytes: APP_PAYLOAD_MAX_RODATA_BYTES + 1,
  });
  assert.equal(badRoWs.ok, false);
  if (!badRoWs.ok) assert.equal(badRoWs.code, "core-invalid-memory-bounds");

  const oversizeCore = new Uint8Array(APP_PAYLOAD_MAX_CORE_BYTES + 1);
  const badCorePack = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: oversizeCore,
    allowedSlotIndices: [0],
  });
  assert.equal(badCorePack.ok, false);
  if (!badCorePack.ok) assert.equal(badCorePack.code, "app-payload-core-size");

  // Crafted ZLAPPV1 headers claiming oversize rodataLen or coreLen fail closed before body hashing!
  const forgedRoHdr = x64Packed.payload.slice(0, APP_PAYLOAD_HEADER_BYTES);
  new DataView(forgedRoHdr.buffer).setUint32(32, APP_PAYLOAD_MAX_RODATA_BYTES + 1, true);
  const forgedRoVer = verifyAppPayloadV1(forgedRoHdr);
  assert.equal(forgedRoVer.ok, false);
  if (!forgedRoVer.ok) assert.equal(forgedRoVer.code, "app-payload-size-invalid");

  const forgedCoreHdr = x64Packed.payload.slice(0, APP_PAYLOAD_HEADER_BYTES);
  new DataView(forgedCoreHdr.buffer).setUint32(28, APP_PAYLOAD_MAX_CORE_BYTES + 1, true);
  const forgedCoreVer = verifyAppPayloadV1(forgedCoreHdr);
  assert.equal(forgedCoreVer.ok, false);
  if (!forgedCoreVer.ok) assert.equal(forgedCoreVer.code, "app-payload-size-invalid");

  // 9. Negative: templates whose payload section is too small for the 2 MiB asset fail closed across all 3 formats!
  const smallCases: readonly { readonly format: AppImageFormat; readonly tpl: Uint8Array; readonly pay: Uint8Array }[] = [
    { format: "elf64", tpl: buildSyntheticElf64(1024 * 1024).bytes, pay: x64Packed.payload },
    { format: "pe32plus", tpl: buildSyntheticPe32Plus(1024 * 1024), pay: x64Packed.payload },
    { format: "macho64", tpl: buildSyntheticMachO64(1024 * 1024), pay: armPacked.payload },
  ];
  for (const sc of smallCases) {
    const res = patchPinnedAppImage(sc.format, sc.tpl, sc.pay);
    assert.equal(res.ok, false, `${sc.format}: under-sized template section must fail closed`);
    if (!res.ok) assert.equal(res.code, "app-image-section-capacity");
  }
});

test("DoS budgets: hostile multi-million-line hex sources and near-cap NOP-sled cores fail closed quickly with bounded memory", () => {
  // 1. Metadata-retaining `parseHexInput` rejects > MAX_HEX_SOURCE_LINES BEFORE `split("\n")`!
  const hostileLines = "\n".repeat(MAX_HEX_SOURCE_LINES) + "90\n";
  const t0 = performance.now();
  const lineRes = parseHexInput(hostileLines);
  const dtLines = performance.now() - t0;
  assert.equal(lineRes.ok, false);
  if (!lineRes.ok) assert.equal(lineRes.error.code, "line-budget-exceeded");
  assert.ok(dtLines < 5_000, `parseHexInput line-budget refusal must be fast (took ${dtLines.toFixed(0)} ms)`);

  // 2. Streaming `parseHexBytesBounded` rejects > MAX_HEX_STREAM_LINES and > maxBytes early without per-line arrays!
  const hostileStreamLines = "\n".repeat(MAX_HEX_STREAM_LINES) + "90\n";
  const t1 = performance.now();
  const streamLineRes = parseHexBytesBounded(hostileStreamLines, { maxBytes: APP_PAYLOAD_MAX_CORE_BYTES });
  const dtStreamLines = performance.now() - t1;
  assert.equal(streamLineRes.ok, false);
  if (!streamLineRes.ok) assert.equal(streamLineRes.error.code, "line-budget-exceeded");
  assert.ok(dtStreamLines < 5_000, `parseHexBytesBounded line-budget refusal must be fast (took ${dtStreamLines.toFixed(0)} ms)`);

  const overBytesHex = "90 ".repeat(1025);
  const streamByteRes = parseHexBytesBounded(overBytesHex, { maxBytes: 1024 });
  assert.equal(streamByteRes.ok, false);
  if (!streamByteRes.ok) assert.equal(streamByteRes.error.code, "byte-budget-exceeded");

  // 3. Hostile 16 MiB x86-64 NOP-sled core (16.7M 1-byte instructions) fails closed in O(1) BEFORE decoding!
  const nop16MiB = new Uint8Array(APP_PAYLOAD_MAX_CORE_BYTES).fill(0x90);
  const t2 = performance.now();
  const nop16Pack = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: nop16MiB,
    allowedSlotIndices: [0],
  });
  const dtNop16 = performance.now() - t2;
  assert.equal(nop16Pack.ok, false);
  if (!nop16Pack.ok) assert.equal(nop16Pack.code, "instruction-budget-exceeded");
  assert.ok(dtNop16 < 5_000, `16 MiB x86-64 NOP-sled must fail closed quickly (took ${dtNop16.toFixed(0)} ms)`);

  // 4. Hostile 16 MiB AArch64 NOP-sled core (4.19M instructions) fails closed in O(1) across pack + headless!
  const arm16MiB = new Uint8Array(APP_PAYLOAD_MAX_CORE_BYTES);
  const arm16Dv = new DataView(arm16MiB.buffer);
  for (let i = 0; i < arm16MiB.length; i += 4) arm16Dv.setUint32(i, 0xd503201f, true);
  const t3 = performance.now();
  const arm16Pack = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: arm16MiB,
    allowedSlotIndices: [0],
  });
  const dtArm16 = performance.now() - t3;
  assert.equal(arm16Pack.ok, false);
  if (!arm16Pack.ok) assert.equal(arm16Pack.code, "instruction-budget-exceeded");
  assert.ok(dtArm16 < 5_000, `16 MiB AArch64 NOP-sled must fail closed quickly (took ${dtArm16.toFixed(0)} ms)`);

  const arm16Headless = runHeadlessAppV2({
    coreBytes: arm16MiB,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(arm16Headless.ok, false);
  if (!arm16Headless.ok) assert.equal(arm16Headless.code, "instruction-budget-exceeded");

  // 5. Sub-threshold-byte / over-instruction x86-64 core (1 MiB of 0x90 = 1,048,576 insns > MAX_PORTABLE_CORE_INSNS,
  //    passes O(1) 15-byte lower-bound check so exercises live decodeLeaf instruction cap!) fails closed cleanly!
  const nop1MiB = new Uint8Array(1024 * 1024).fill(0x90);
  const t4 = performance.now();
  const nop1Pack = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: nop1MiB,
    allowedSlotIndices: [0],
  });
  const dtNop1 = performance.now() - t4;
  assert.equal(nop1Pack.ok, false);
  if (!nop1Pack.ok) assert.equal(nop1Pack.code, "instruction-budget-exceeded");
  assert.ok(dtNop1 < 5_000, `1 MiB x86-64 NOP-sled decoder cap must be fast (took ${dtNop1.toFixed(0)} ms)`);

  // 6. Direct verifyCore / verifyWriteSafety calls also enforce MAX_PORTABLE_CORE_INSNS fail-closed!
  const overInsnArr = new Array<number>(MAX_PORTABLE_CORE_INSNS + 1).fill(0x90);
  const coreRej = verifyCore({ isa: "x86_64", bytes: overInsnArr, allowedHostSlots: ["host_exit"] });
  assert.equal(coreRej.ok, false);
  if (!coreRej.ok) assert.equal(coreRej.code, "instruction-budget-exceeded");

  const wsRej = verifyWriteSafety({ isa: "x86_64", bytes: overInsnArr, allowedHostSlots: ["host_exit"] });
  assert.equal(wsRej.ok, false);
  if (!wsRej.ok) assert.equal(wsRej.code, "instruction-budget-exceeded");

  // 7. Crafted ZLAPPV1 payload with a valid SHA-256 over a hostile 16 MiB NOP-sled core is refused
  //    quickly by `verifyAppPayloadV1ForIsa` and `patchPinnedElfAppImage`!
  const hostilePay = new Uint8Array(APP_PAYLOAD_HEADER_BYTES + nop16MiB.length);
  for (let i = 0; i < 8; i++) hostilePay[i] = "ZLAPPV1\0".charCodeAt(i);
  const hdv = new DataView(hostilePay.buffer);
  hdv.setUint32(8, 1, true);
  hdv.setUint32(16, 1, true); // host_exit
  hdv.setUint32(28, nop16MiB.length, true);
  hostilePay.set(createHash("sha256").update(nop16MiB).digest(), 40);
  hostilePay.set(nop16MiB, APP_PAYLOAD_HEADER_BYTES);
  const t5 = performance.now();
  const verHostile = verifyAppPayloadV1ForIsa(hostilePay, "x86_64");
  const dtHostile = performance.now() - t5;
  assert.equal(verHostile.ok, false);
  if (!verHostile.ok) assert.equal(verHostile.code, "instruction-budget-exceeded");
  assert.ok(dtHostile < 5_000, `verifyAppPayloadV1ForIsa on 16 MiB NOP-sled must be fast (took ${dtHostile.toFixed(0)} ms)`);

  // 8. End-to-end CLI: `zero xplat-app-pack --file` on a >4M-line hostile .hex file refuses quickly!
  const tmp = mkdtempSync(join(tmpdir(), "zl-dos-hex-"));
  try {
    const badHexPath = join(tmp, "hostile.hex");
    const outPath = join(tmp, "out.zlapp");
    writeFileSync(badHexPath, hostileStreamLines);
    const zeroBin = process.env["ZERO_BIN"];
    const cliArgs = ["xplat-app-pack", "--target", "linux-x86_64", "--file", badHexPath, "--slots", "host_exit", "--out", outPath];
    const t6 = performance.now();
    const res =
      zeroBin !== undefined && zeroBin.length > 0
        ? spawnSync(resolve(ROOT, zeroBin), cliArgs, { cwd: ROOT, encoding: "utf8", timeout: 15_000 })
        : spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), ...cliArgs], { cwd: ROOT, encoding: "utf8", timeout: 15_000 });
    const dtCli = performance.now() - t6;
    assert.notEqual(res.status, 0, "hostile multi-million-line .hex file must be refused by CLI");
    assert.ok(res.stdout.includes("line-budget-exceeded"), `expected line-budget-exceeded, got: ${res.stdout} ${res.stderr}`);
    assert.ok(dtCli < 15_000, `CLI refusal must complete quickly (took ${dtCli.toFixed(0)} ms)`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
