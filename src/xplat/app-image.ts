/**
 * Deterministic, fail-closed pinned app image patchers & byte-for-byte re-derivation
 * verifiers for all three shipped `host-abi-app-v1` OS host templates:
 *
 * - Linux x86-64 ELF64 (`native/app-template-linux.c`):
 *     `.zlapp_pin` (32 B), `.zlapp_payload_meta` (8 B), `.zlapp_payload`
 * - Windows x86-64 PE32+ (`native/app-template-win32.c`):
 *     `.zlpin` (32 B), `.zlmeta` (8 B), `.zlpay`
 * - macOS AArch64 Mach-O 64-bit (`native/app-template-macos.m`):
 *     `__ZEROLANG,__pin` (32 B), `__ZEROLANG,__payload` (section_64.size updated to exact payload length)
 *
 * Strictly zero third-party dependencies and zero excluded bytes: re-deriving from the pinned
 * template + verified `ZLAPPV1` payload produces an identical byte-for-byte executable image.
 */
import { createHash } from "node:crypto";
import { verifyAppPayloadV1, verifyPinnedTemplateImage } from "./app-payload.ts";

export type AppImageFormat = "elf64" | "pe32plus" | "macho64";

export type PatchPinnedAppImageResult =
  | {
      readonly ok: true;
      readonly format: AppImageFormat;
      readonly image: Uint8Array;
      readonly imageSha256: string;
      readonly payloadSha256: string;
      readonly templateSha256: string;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

type SectionSpan = {
  readonly fileOff: number;
  readonly fileSize: number;
  readonly sizeFieldOff?: number;
};

function sha256Bytes(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function readCString(bytes: Uint8Array, start: number, maxEnd: number): string {
  let end = start;
  while (end < maxEnd && bytes[end] !== 0) end += 1;
  let out = "";
  for (let i = start; i < end; i++) out += String.fromCharCode(bytes[i]!);
  return out;
}

function rangesOverlap(a: SectionSpan, b: SectionSpan): boolean {
  return a.fileOff < b.fileOff + b.fileSize && b.fileOff < a.fileOff + a.fileSize;
}

function validateSpanInFile(span: SectionSpan, fileLen: number): boolean {
  return (
    Number.isSafeInteger(span.fileOff) &&
    Number.isSafeInteger(span.fileSize) &&
    span.fileOff >= 0 &&
    span.fileSize >= 0 &&
    span.fileOff + span.fileSize <= fileLen
  );
}

/**
 * Patches a compiled Linux x86-64 ELF64 `app-template-linux` binary with a verified `ZLAPPV1`
 * payload and its 32-byte SHA-256 pin. Refuses unverified payloads, missing/SHT_NOBITS/overlapping
 * sections, or undersized `.zlapp_payload` capacity.
 */
export function patchPinnedElfAppImage(
  templateBytes: Uint8Array,
  payloadBytes: Uint8Array,
): PatchPinnedAppImageResult {
  const pv = verifyAppPayloadV1(payloadBytes);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };

  if (templateBytes.length < 64) {
    return { ok: false, code: "app-image-elf-truncated", message: "ELF64 template shorter than 64-byte header" };
  }
  if (
    templateBytes[0] !== 0x7f ||
    templateBytes[1] !== 0x45 ||
    templateBytes[2] !== 0x4c ||
    templateBytes[3] !== 0x46 ||
    templateBytes[4] !== 2 ||
    templateBytes[5] !== 1
  ) {
    return { ok: false, code: "app-image-elf-bad-magic", message: "template is not a little-endian ELF64 binary" };
  }

  const dv = new DataView(templateBytes.buffer, templateBytes.byteOffset, templateBytes.byteLength);
  const shOffBig = dv.getBigUint64(40, true);
  const shEntSize = dv.getUint16(58, true);
  const shNum = dv.getUint16(60, true);
  const shStrNdx = dv.getUint16(62, true);
  if (
    shOffBig > BigInt(templateBytes.length) ||
    shEntSize < 64 ||
    shNum === 0 ||
    shStrNdx >= shNum
  ) {
    return { ok: false, code: "app-image-elf-bad-shdr", message: "invalid ELF64 section header table metadata" };
  }
  const shOff = Number(shOffBig);
  if (shOff + shNum * shEntSize > templateBytes.length) {
    return { ok: false, code: "app-image-elf-bad-shdr", message: "ELF64 section header table extends past EOF" };
  }

  const strShOff = shOff + shStrNdx * shEntSize;
  const strOffBig = dv.getBigUint64(strShOff + 24, true);
  const strSizeBig = dv.getBigUint64(strShOff + 32, true);
  if (strOffBig + strSizeBig > BigInt(templateBytes.length)) {
    return { ok: false, code: "app-image-elf-bad-shstrtab", message: "ELF64 .shstrtab extends past EOF" };
  }
  const strOff = Number(strOffBig);
  const strEnd = strOff + Number(strSizeBig);

  let pinSec: SectionSpan | null = null;
  let metaSec: SectionSpan | null = null;
  let paySec: SectionSpan | null = null;

  for (let i = 0; i < shNum; i++) {
    const off = shOff + i * shEntSize;
    const nameOff = dv.getUint32(off, true);
    const shType = dv.getUint32(off + 4, true);
    if (strOff + nameOff >= strEnd) continue;
    const name = readCString(templateBytes, strOff + nameOff, strEnd);
    if (name !== ".zlapp_pin" && name !== ".zlapp_payload_meta" && name !== ".zlapp_payload") continue;
    // SHT_PROGBITS === 1; refuse SHT_NOBITS (8) because it has no on-disk bytes to patch!
    if (shType !== 1) {
      return { ok: false, code: "app-image-elf-nobits", message: `ELF section ${name} is not SHT_PROGBITS (type=${String(shType)})` };
    }
    const secOffBig = dv.getBigUint64(off + 24, true);
    const secSizeBig = dv.getBigUint64(off + 32, true);
    if (secOffBig > BigInt(templateBytes.length) || secSizeBig > BigInt(templateBytes.length)) {
      return { ok: false, code: "app-image-elf-section-oob", message: `ELF section ${name} offset/size out of bounds` };
    }
    const span: SectionSpan = { fileOff: Number(secOffBig), fileSize: Number(secSizeBig) };
    if (!validateSpanInFile(span, templateBytes.length)) {
      return { ok: false, code: "app-image-elf-section-oob", message: `ELF section ${name} extends past EOF` };
    }
    if (name === ".zlapp_pin") pinSec = span;
    else if (name === ".zlapp_payload_meta") metaSec = span;
    else paySec = span;
  }

  if (pinSec === null || metaSec === null || paySec === null) {
    return {
      ok: false,
      code: "app-image-elf-missing-sections",
      message: "ELF64 template missing one or more required .zlapp_pin/.zlapp_payload_meta/.zlapp_payload sections",
    };
  }
  if (pinSec.fileSize < 32 || metaSec.fileSize < 8 || paySec.fileSize < payloadBytes.length) {
    return {
      ok: false,
      code: "app-image-section-capacity",
      message: `ELF64 section capacity insufficient (pin=${String(pinSec.fileSize)}, meta=${String(metaSec.fileSize)}, pay=${String(paySec.fileSize)}, need=${String(payloadBytes.length)})`,
    };
  }
  if (rangesOverlap(pinSec, metaSec) || rangesOverlap(pinSec, paySec) || rangesOverlap(metaSec, paySec)) {
    return { ok: false, code: "app-image-section-overlap", message: "ELF64 pinned sections overlap on disk" };
  }

  const out = new Uint8Array(templateBytes);
  const outDv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const pinDigest = sha256Bytes(payloadBytes);
  out.fill(0, pinSec.fileOff, pinSec.fileOff + pinSec.fileSize);
  out.set(pinDigest, pinSec.fileOff);
  out.fill(0, metaSec.fileOff, metaSec.fileOff + metaSec.fileSize);
  outDv.setBigUint64(metaSec.fileOff, BigInt(payloadBytes.length), true);
  out.fill(0, paySec.fileOff, paySec.fileOff + paySec.fileSize);
  out.set(payloadBytes, paySec.fileOff);

  return {
    ok: true,
    format: "elf64",
    image: out,
    imageSha256: "sha256:" + sha256Hex(out),
    payloadSha256: pv.payloadSha256,
    templateSha256: "sha256:" + sha256Hex(templateBytes),
  };
}

/**
 * Patches a compiled Windows x86-64 PE32+ `app-template-win32.exe` binary with a verified
 * `ZLAPPV1` payload and its 32-byte SHA-256 pin into `.zlpin`, `.zlmeta`, and `.zlpay`.
 */
export function patchPinnedPeAppImage(
  templateBytes: Uint8Array,
  payloadBytes: Uint8Array,
): PatchPinnedAppImageResult {
  const pv = verifyAppPayloadV1(payloadBytes);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };

  if (templateBytes.length < 0x40 || templateBytes[0] !== 0x4d || templateBytes[1] !== 0x5a) {
    return { ok: false, code: "app-image-pe-bad-magic", message: "template is not a valid PE32+ executable (missing MZ)" };
  }
  const dv = new DataView(templateBytes.buffer, templateBytes.byteOffset, templateBytes.byteLength);
  const peOff = dv.getUint32(0x3c, true);
  if (
    peOff + 24 > templateBytes.length ||
    templateBytes[peOff] !== 0x50 ||
    templateBytes[peOff + 1] !== 0x45 ||
    templateBytes[peOff + 2] !== 0 ||
    templateBytes[peOff + 3] !== 0
  ) {
    return { ok: false, code: "app-image-pe-bad-magic", message: "template missing valid PE signature" };
  }

  const numSections = dv.getUint16(peOff + 6, true);
  const optSize = dv.getUint16(peOff + 20, true);
  const optOff = peOff + 24;
  if (optSize < 68 || optOff + optSize > templateBytes.length) {
    return { ok: false, code: "app-image-pe-bad-opt", message: "PE32+ optional header truncated" };
  }
  const optMagic = dv.getUint16(optOff, true);
  if (optMagic !== 0x20b) {
    return { ok: false, code: "app-image-pe-not-pe32plus", message: `expected PE32+ optional magic 0x20b, got 0x${optMagic.toString(16)}` };
  }
  const secTableOff = optOff + optSize;
  if (numSections === 0 || secTableOff + numSections * 40 > templateBytes.length) {
    return { ok: false, code: "app-image-pe-bad-sections", message: "PE32+ section table extends past EOF" };
  }

  let pinSec: SectionSpan | null = null;
  let metaSec: SectionSpan | null = null;
  let paySec: SectionSpan | null = null;

  for (let i = 0; i < numSections; i++) {
    const off = secTableOff + i * 40;
    const name = readCString(templateBytes, off, off + 8);
    if (name !== ".zlpin" && name !== ".zlmeta" && name !== ".zlpay") continue;
    const rawSize = dv.getUint32(off + 16, true);
    const rawPtr = dv.getUint32(off + 20, true);
    const span: SectionSpan = { fileOff: rawPtr, fileSize: rawSize };
    if (rawPtr === 0 || !validateSpanInFile(span, templateBytes.length)) {
      return { ok: false, code: "app-image-pe-section-oob", message: `PE section ${name} raw range invalid or past EOF` };
    }
    if (name === ".zlpin") pinSec = span;
    else if (name === ".zlmeta") metaSec = span;
    else paySec = span;
  }

  if (pinSec === null || metaSec === null || paySec === null) {
    return {
      ok: false,
      code: "app-image-pe-missing-sections",
      message: "PE32+ template missing one or more required .zlpin/.zlmeta/.zlpay sections",
    };
  }
  if (pinSec.fileSize < 32 || metaSec.fileSize < 8 || paySec.fileSize < payloadBytes.length) {
    return {
      ok: false,
      code: "app-image-section-capacity",
      message: `PE32+ section capacity insufficient (pin=${String(pinSec.fileSize)}, meta=${String(metaSec.fileSize)}, pay=${String(paySec.fileSize)}, need=${String(payloadBytes.length)})`,
    };
  }
  if (rangesOverlap(pinSec, metaSec) || rangesOverlap(pinSec, paySec) || rangesOverlap(metaSec, paySec)) {
    return { ok: false, code: "app-image-section-overlap", message: "PE32+ pinned sections overlap on disk" };
  }

  const out = new Uint8Array(templateBytes);
  const outDv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const pinDigest = sha256Bytes(payloadBytes);
  out.fill(0, pinSec.fileOff, pinSec.fileOff + pinSec.fileSize);
  out.set(pinDigest, pinSec.fileOff);
  out.fill(0, metaSec.fileOff, metaSec.fileOff + metaSec.fileSize);
  outDv.setBigUint64(metaSec.fileOff, BigInt(payloadBytes.length), true);
  out.fill(0, paySec.fileOff, paySec.fileOff + paySec.fileSize);
  out.set(payloadBytes, paySec.fileOff);
  // Zero OptionalHeader CheckSum (`optOff + 64`) for deterministic PE output.
  outDv.setUint32(optOff + 64, 0, true);

  return {
    ok: true,
    format: "pe32plus",
    image: out,
    imageSha256: "sha256:" + sha256Hex(out),
    payloadSha256: pv.payloadSha256,
    templateSha256: "sha256:" + sha256Hex(templateBytes),
  };
}

/**
 * Patches a compiled macOS AArch64 Mach-O 64-bit `app-template-macos` binary with a verified
 * `ZLAPPV1` payload and its 32-byte SHA-256 pin into `__ZEROLANG,__pin` and `__ZEROLANG,__payload`
 * (updating `__payload`'s `section_64.size` field to the exact payload length).
 */
export function patchPinnedMachOAppImage(
  templateBytes: Uint8Array,
  payloadBytes: Uint8Array,
): PatchPinnedAppImageResult {
  const pv = verifyAppPayloadV1(payloadBytes);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };

  if (templateBytes.length < 32) {
    return { ok: false, code: "app-image-macho-truncated", message: "Mach-O template shorter than 32-byte header" };
  }
  const dv = new DataView(templateBytes.buffer, templateBytes.byteOffset, templateBytes.byteLength);
  const magic = dv.getUint32(0, true);
  if (magic !== 0xfeedfacf) {
    return { ok: false, code: "app-image-macho-bad-magic", message: `expected Mach-O 64-bit LE magic 0xfeedfacf, got 0x${magic.toString(16)}` };
  }
  const ncmds = dv.getUint32(16, true);
  const sizeofcmds = dv.getUint32(20, true);
  if (32 + sizeofcmds > templateBytes.length) {
    return { ok: false, code: "app-image-macho-bad-cmds", message: "Mach-O load commands extend past EOF" };
  }

  let pinSec: SectionSpan | null = null;
  let paySec: SectionSpan | null = null;
  let cmdOff = 32;
  const cmdsEnd = 32 + sizeofcmds;

  for (let c = 0; c < ncmds; c++) {
    if (cmdOff + 8 > cmdsEnd) {
      return { ok: false, code: "app-image-macho-bad-cmds", message: "truncated Mach-O load command" };
    }
    const cmd = dv.getUint32(cmdOff, true);
    const cmdsize = dv.getUint32(cmdOff + 4, true);
    if (cmdsize < 8 || cmdOff + cmdsize > cmdsEnd) {
      return { ok: false, code: "app-image-macho-bad-cmds", message: "invalid Mach-O load command size" };
    }
    // LC_SEGMENT_64 === 0x19 (72-byte header followed by nsects * 80-byte section_64 structs)
    if (cmd === 0x19) {
      if (cmdsize < 72) {
        return { ok: false, code: "app-image-macho-bad-seg", message: "truncated LC_SEGMENT_64" };
      }
      const nsects = dv.getUint32(cmdOff + 64, true);
      if (72 + nsects * 80 > cmdsize) {
        return { ok: false, code: "app-image-macho-bad-seg", message: "LC_SEGMENT_64 sections exceed cmdsize" };
      }
      for (let s = 0; s < nsects; s++) {
        const sOff = cmdOff + 72 + s * 80;
        const sectName = readCString(templateBytes, sOff, sOff + 16);
        const segName = readCString(templateBytes, sOff + 16, sOff + 32);
        if (segName !== "__ZEROLANG") continue;
        if (sectName !== "__pin" && sectName !== "__payload") continue;
        const secSizeBig = dv.getBigUint64(sOff + 40, true);
        const secFileOff = dv.getUint32(sOff + 48, true);
        const secFlags = dv.getUint32(sOff + 64, true);
        const secType = secFlags & 0xff;
        // S_ZEROFILL === 1; refuse zero-fill sections with no file backing!
        if (secType === 1 || secFileOff === 0 || secSizeBig > BigInt(templateBytes.length)) {
          return { ok: false, code: "app-image-macho-section-invalid", message: `Mach-O section ${segName},${sectName} has no valid file backing` };
        }
        const span: SectionSpan = {
          fileOff: secFileOff,
          fileSize: Number(secSizeBig),
          sizeFieldOff: sOff + 40,
        };
        if (!validateSpanInFile(span, templateBytes.length)) {
          return { ok: false, code: "app-image-macho-section-oob", message: `Mach-O section ${segName},${sectName} extends past EOF` };
        }
        if (sectName === "__pin") pinSec = span;
        else paySec = span;
      }
    }
    cmdOff += cmdsize;
  }

  if (pinSec === null || paySec === null || paySec.sizeFieldOff === undefined) {
    return {
      ok: false,
      code: "app-image-macho-missing-sections",
      message: "Mach-O template missing __ZEROLANG,__pin or __ZEROLANG,__payload section",
    };
  }
  if (pinSec.fileSize !== 32 || paySec.fileSize < payloadBytes.length) {
    return {
      ok: false,
      code: "app-image-section-capacity",
      message: `Mach-O section capacity invalid (pin=${String(pinSec.fileSize)}, pay=${String(paySec.fileSize)}, need=${String(payloadBytes.length)})`,
    };
  }
  if (rangesOverlap(pinSec, paySec)) {
    return { ok: false, code: "app-image-section-overlap", message: "Mach-O __ZEROLANG pinned sections overlap on disk" };
  }

  const out = new Uint8Array(templateBytes);
  const outDv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const pinDigest = sha256Bytes(payloadBytes);
  out.set(pinDigest, pinSec.fileOff);
  out.fill(0, paySec.fileOff, paySec.fileOff + paySec.fileSize);
  out.set(payloadBytes, paySec.fileOff);
  // Set exact `__payload` section_64.size so `getsectiondata()` returns exact payload length!
  outDv.setBigUint64(paySec.sizeFieldOff, BigInt(payloadBytes.length), true);

  return {
    ok: true,
    format: "macho64",
    image: out,
    imageSha256: "sha256:" + sha256Hex(out),
    payloadSha256: pv.payloadSha256,
    templateSha256: "sha256:" + sha256Hex(templateBytes),
  };
}

/** Patches a pinned app image for any of the three supported OS executable formats. */
export function patchPinnedAppImage(
  format: AppImageFormat,
  templateBytes: Uint8Array,
  payloadBytes: Uint8Array,
): PatchPinnedAppImageResult {
  if (format === "elf64") return patchPinnedElfAppImage(templateBytes, payloadBytes);
  if (format === "pe32plus") return patchPinnedPeAppImage(templateBytes, payloadBytes);
  return patchPinnedMachOAppImage(templateBytes, payloadBytes);
}

/**
 * Strict byte-for-byte re-derivation verifier for any ELF64, PE32+, or Mach-O 64-bit
 * pinned app executable produced by `patchPinnedAppImage`.
 */
export function verifyPinnedAppImage(opts: {
  readonly format: AppImageFormat;
  readonly expectedTemplateSha256: string;
  readonly templateBytes: Uint8Array;
  readonly payloadBytes: Uint8Array;
  readonly imageBytes: Uint8Array;
}): { readonly ok: true; readonly imageSha256: string } | { readonly ok: false; readonly code: string; readonly message: string } {
  const probe = patchPinnedAppImage(opts.format, opts.templateBytes, opts.payloadBytes);
  if (!probe.ok) return probe;
  return verifyPinnedTemplateImage({
    expectedTemplateSha256: opts.expectedTemplateSha256,
    templateBytes: opts.templateBytes,
    payloadBytes: opts.payloadBytes,
    imageBytes: opts.imageBytes,
    deriveImage: () => probe.image,
  });
}
