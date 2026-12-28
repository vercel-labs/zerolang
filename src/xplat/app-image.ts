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
import {
  APP_PAYLOAD_FLAGS,
  verifyAppPayloadV1ForIsa,
  verifyPinnedTemplateImage,
  type AppPayloadVerifyOptions,
} from "./app-payload.ts";

export type AppImageFormat = "elf64" | "pe32plus" | "macho64";

/**
 * Hard ceiling on template bytes accepted by the patchers and the re-derivation verifier.
 * Audited `host-abi-app-v1` templates are a few hundred KiB; the ceiling bounds the one
 * full-image copy (`new Uint8Array(templateBytes)`) a caller can make us allocate.
 */
export const APP_IMAGE_MAX_TEMPLATE_BYTES = 64 * 1024 * 1024; // 64 MiB

/** Section names the ELF patcher looks up; the longest is 19 bytes. */
const ELF_APP_SECTION_NAMES: readonly string[] = [".zlapp_pin", ".zlapp_payload_meta", ".zlapp_payload"];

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
  readonly virtualSize?: number;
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

/**
 * Matches one of `ELF_APP_SECTION_NAMES` exactly at `start` inside `[start, strEnd)`, including
 * its trailing NUL, in constant time. Section names we do not patch are skipped without ever
 * scanning the string table, so a crafted `sh_num` x `.shstrtab` pair cannot force quadratic
 * work on an untrusted template.
 */
function matchElfSectionName(bytes: Uint8Array, start: number, strEnd: number): string | null {
  for (let n = 0; n < ELF_APP_SECTION_NAMES.length; n++) {
    const candidate = ELF_APP_SECTION_NAMES[n]!;
    const nulOff = start + candidate.length;
    if (nulOff >= strEnd || bytes[nulOff] !== 0) continue;
    let matched = true;
    for (let i = 0; i < candidate.length; i++) {
      if (bytes[start + i] !== candidate.charCodeAt(i)) {
        matched = false;
        break;
      }
    }
    if (matched) return candidate;
  }
  return null;
}

/** Refuses a template larger than `APP_IMAGE_MAX_TEMPLATE_BYTES` before any parsing or copy. */
function templateTooLarge(fileLen: number): { readonly ok: false; readonly code: string; readonly message: string } | null {
  if (fileLen <= APP_IMAGE_MAX_TEMPLATE_BYTES) return null;
  return {
    ok: false,
    code: "app-image-template-too-large",
    message: `template is ${String(fileLen)} bytes (max ${String(APP_IMAGE_MAX_TEMPLATE_BYTES)})`,
  };
}

function isAppImageFormat(format: string): format is AppImageFormat {
  return format === "elf64" || format === "pe32plus" || format === "macho64";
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
    BigInt(span.fileOff) + BigInt(span.fileSize) <= BigInt(fileLen)
  );
}

/**
 * Patches a compiled Linux x86-64 ELF64 `app-template-linux` binary with a verified `ZLAPPV1`
 * payload and its 32-byte SHA-256 pin. Refuses unverified payloads, duplicate/missing/SHT_NOBITS/
 * header-overlapping sections, or invalid capacity.
 */
export function patchPinnedElfAppImage(
  templateBytes: Uint8Array,
  payloadBytes: Uint8Array,
  verifyOpts?: AppPayloadVerifyOptions,
): PatchPinnedAppImageResult {
  const oversizedTemplate = templateTooLarge(templateBytes.length);
  if (oversizedTemplate !== null) return oversizedTemplate;
  const pv = verifyAppPayloadV1ForIsa(payloadBytes, "x86_64", verifyOpts);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };
  if ((pv.flags & APP_PAYLOAD_FLAGS.GPU_V1) !== 0) {
    return {
      ok: false,
      code: "app-image-gpu-v1-unsupported",
      message: "native Linux app template does not yet support host-abi-gpu-v1 payloads; use headless mode or payload-only packing",
    };
  }

  const fileLen = templateBytes.length;
  const fileLenBig = BigInt(fileLen);
  if (fileLen < 64) {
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
    shOffBig < 64n ||
    shEntSize < 64 ||
    shNum === 0 ||
    shStrNdx >= shNum
  ) {
    return { ok: false, code: "app-image-elf-bad-shdr", message: "invalid ELF64 section header table metadata" };
  }
  const shTableSizeBig = BigInt(shNum) * BigInt(shEntSize);
  if (shOffBig + shTableSizeBig > fileLenBig) {
    return { ok: false, code: "app-image-elf-bad-shdr", message: "ELF64 section header table extends past EOF" };
  }
  const shOff = Number(shOffBig);
  const shTableSpan: SectionSpan = { fileOff: shOff, fileSize: Number(shTableSizeBig) };

  const phOffBig = dv.getBigUint64(32, true);
  const phEntSize = dv.getUint16(54, true);
  const phNum = dv.getUint16(56, true);
  let phdrSpan: SectionSpan | null = null;
  if (phNum > 0) {
    if (phEntSize < 56 || phOffBig < 64n || phOffBig + BigInt(phNum) * BigInt(phEntSize) > fileLenBig) {
      return {
        ok: false,
        code: "app-image-elf-bad-phdr",
        message: "ELF64 program header table extends past EOF or overlaps the ELF header",
      };
    }
    phdrSpan = { fileOff: Number(phOffBig), fileSize: Number(phNum) * phEntSize };
  }

  const strShOff = shOff + shStrNdx * shEntSize;
  const strShType = dv.getUint32(strShOff + 4, true);
  if (strShType !== 3) {
    return { ok: false, code: "app-image-elf-bad-shstrtab", message: `ELF64 .shstrtab is not SHT_STRTAB (type=${String(strShType)})` };
  }
  const strOffBig = dv.getBigUint64(strShOff + 24, true);
  const strSizeBig = dv.getBigUint64(strShOff + 32, true);
  if (strOffBig < 64n || strSizeBig === 0n || strOffBig + strSizeBig > fileLenBig) {
    return { ok: false, code: "app-image-elf-bad-shstrtab", message: "ELF64 .shstrtab extends past EOF or overlaps ELF header" };
  }
  const strOff = Number(strOffBig);
  const strEnd = strOff + Number(strSizeBig);
  const strSpan: SectionSpan = { fileOff: strOff, fileSize: Number(strSizeBig) };
  const elfHdrSpan: SectionSpan = { fileOff: 0, fileSize: 64 };
  if (rangesOverlap(strSpan, shTableSpan) || (phdrSpan !== null && rangesOverlap(strSpan, phdrSpan))) {
    return {
      ok: false,
      code: "app-image-elf-bad-shstrtab",
      message: "ELF64 .shstrtab overlaps the section header table or program headers",
    };
  }

  let pinSec: SectionSpan | null = null;
  let metaSec: SectionSpan | null = null;
  let paySec: SectionSpan | null = null;

  for (let i = 0; i < shNum; i++) {
    const off = shOff + i * shEntSize;
    const nameOff = dv.getUint32(off, true);
    const shType = dv.getUint32(off + 4, true);
    if (BigInt(strOff) + BigInt(nameOff) >= BigInt(strEnd)) continue;
    const name = matchElfSectionName(templateBytes, strOff + nameOff, strEnd);
    if (name === null) continue;
    // SHT_PROGBITS === 1; refuse SHT_NOBITS (8) and all non-PROGBITS types!
    if (shType !== 1) {
      return { ok: false, code: "app-image-elf-nobits", message: `ELF section ${name} is not SHT_PROGBITS (type=${String(shType)})` };
    }
    const secOffBig = dv.getBigUint64(off + 24, true);
    const secSizeBig = dv.getBigUint64(off + 32, true);
    if (secOffBig < 64n || secOffBig + secSizeBig > fileLenBig) {
      return { ok: false, code: "app-image-elf-section-oob", message: `ELF section ${name} offset/size out of bounds` };
    }
    const span: SectionSpan = { fileOff: Number(secOffBig), fileSize: Number(secSizeBig) };
    if (!validateSpanInFile(span, fileLen)) {
      return { ok: false, code: "app-image-elf-section-oob", message: `ELF section ${name} extends past EOF` };
    }
    if (
      rangesOverlap(span, elfHdrSpan) ||
      rangesOverlap(span, shTableSpan) ||
      rangesOverlap(span, strSpan) ||
      (phdrSpan !== null && rangesOverlap(span, phdrSpan))
    ) {
      return {
        ok: false,
        code: "app-image-section-overlap",
        message: `ELF section ${name} overlaps ELF header, program headers, section table, or .shstrtab`,
      };
    }
    if (name === ".zlapp_pin") {
      if (pinSec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate ELF section .zlapp_pin" };
      pinSec = span;
    } else if (name === ".zlapp_payload_meta") {
      if (metaSec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate ELF section .zlapp_payload_meta" };
      metaSec = span;
    } else {
      if (paySec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate ELF section .zlapp_payload" };
      paySec = span;
    }
  }

  if (pinSec === null || metaSec === null || paySec === null) {
    return {
      ok: false,
      code: "app-image-elf-missing-sections",
      message: "ELF64 template missing one or more required .zlapp_pin/.zlapp_payload_meta/.zlapp_payload sections",
    };
  }
  if (pinSec.fileSize !== 32 || metaSec.fileSize !== 8 || paySec.fileSize < payloadBytes.length) {
    return {
      ok: false,
      code: "app-image-section-capacity",
      message: `ELF64 section capacity invalid (pin=${String(pinSec.fileSize)}, meta=${String(metaSec.fileSize)}, pay=${String(paySec.fileSize)}, need=${String(payloadBytes.length)})`,
    };
  }
  if (rangesOverlap(pinSec, metaSec) || rangesOverlap(pinSec, paySec) || rangesOverlap(metaSec, paySec)) {
    return { ok: false, code: "app-image-section-overlap", message: "ELF64 pinned sections overlap on disk" };
  }

  const out = new Uint8Array(templateBytes);
  const outDv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const pinDigest = sha256Bytes(payloadBytes);
  out.set(pinDigest, pinSec.fileOff);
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
  verifyOpts?: AppPayloadVerifyOptions,
): PatchPinnedAppImageResult {
  const oversizedTemplate = templateTooLarge(templateBytes.length);
  if (oversizedTemplate !== null) return oversizedTemplate;
  const pv = verifyAppPayloadV1ForIsa(payloadBytes, "x86_64", verifyOpts);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };
  if ((pv.flags & APP_PAYLOAD_FLAGS.GPU_V1) !== 0) {
    return {
      ok: false,
      code: "app-image-gpu-v1-unsupported",
      message: "native Windows app template does not yet support host-abi-gpu-v1 payloads; use headless mode or payload-only packing",
    };
  }

  const fileLen = templateBytes.length;
  const fileLenBig = BigInt(fileLen);
  if (fileLen < 0x40 || templateBytes[0] !== 0x4d || templateBytes[1] !== 0x5a) {
    return { ok: false, code: "app-image-pe-bad-magic", message: "template is not a valid PE32+ executable (missing MZ)" };
  }
  const dv = new DataView(templateBytes.buffer, templateBytes.byteOffset, templateBytes.byteLength);
  const peOff = dv.getUint32(0x3c, true);
  if (
    peOff < 0x40 ||
    BigInt(peOff) + 24n > fileLenBig ||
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
  if (optSize < 68 || BigInt(optOff) + BigInt(optSize) > fileLenBig) {
    return { ok: false, code: "app-image-pe-bad-opt", message: "PE32+ optional header truncated" };
  }
  const optMagic = dv.getUint16(optOff, true);
  if (optMagic !== 0x20b) {
    return { ok: false, code: "app-image-pe-not-pe32plus", message: `expected PE32+ optional magic 0x20b, got 0x${optMagic.toString(16)}` };
  }
  const secTableOff = optOff + optSize;
  const secTableEndBig = BigInt(secTableOff) + BigInt(numSections) * 40n;
  if (numSections === 0 || secTableEndBig > fileLenBig) {
    return { ok: false, code: "app-image-pe-bad-sections", message: "PE32+ section table extends past EOF" };
  }
  const headersSpan: SectionSpan = { fileOff: 0, fileSize: Number(secTableEndBig) };

  let pinSec: SectionSpan | null = null;
  let metaSec: SectionSpan | null = null;
  let paySec: SectionSpan | null = null;

  for (let i = 0; i < numSections; i++) {
    const off = secTableOff + i * 40;
    const name = readCString(templateBytes, off, off + 8);
    if (name !== ".zlpin" && name !== ".zlmeta" && name !== ".zlpay") continue;
    const virtualSize = dv.getUint32(off + 8, true);
    const rawSize = dv.getUint32(off + 16, true);
    const rawPtr = dv.getUint32(off + 20, true);
    const span: SectionSpan = { fileOff: rawPtr, fileSize: rawSize, virtualSize };
    if (rawPtr === 0 || !validateSpanInFile(span, fileLen)) {
      return { ok: false, code: "app-image-pe-section-oob", message: `PE section ${name} raw range invalid or past EOF` };
    }
    if (rangesOverlap(span, headersSpan)) {
      return { ok: false, code: "app-image-section-overlap", message: `PE section ${name} overlaps PE headers or section table` };
    }
    if (name === ".zlpin") {
      if (pinSec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate PE section .zlpin" };
      pinSec = span;
    } else if (name === ".zlmeta") {
      if (metaSec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate PE section .zlmeta" };
      metaSec = span;
    } else {
      if (paySec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate PE section .zlpay" };
      paySec = span;
    }
  }

  if (pinSec === null || metaSec === null || paySec === null) {
    return {
      ok: false,
      code: "app-image-pe-missing-sections",
      message: "PE32+ template missing one or more required .zlpin/.zlmeta/.zlpay sections",
    };
  }
  const effectivePinCap = pinSec.virtualSize !== undefined && pinSec.virtualSize > 0 ? Math.min(pinSec.fileSize, pinSec.virtualSize) : pinSec.fileSize;
  const effectiveMetaCap = metaSec.virtualSize !== undefined && metaSec.virtualSize > 0 ? Math.min(metaSec.fileSize, metaSec.virtualSize) : metaSec.fileSize;
  const effectivePayCap = paySec.virtualSize !== undefined && paySec.virtualSize > 0 ? Math.min(paySec.fileSize, paySec.virtualSize) : paySec.fileSize;
  if (effectivePinCap < 32 || effectiveMetaCap < 8 || effectivePayCap < payloadBytes.length) {
    return {
      ok: false,
      code: "app-image-section-capacity",
      message: `PE32+ section capacity insufficient (pin=${String(effectivePinCap)}, meta=${String(effectiveMetaCap)}, pay=${String(effectivePayCap)}, need=${String(payloadBytes.length)})`,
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
  verifyOpts?: AppPayloadVerifyOptions,
): PatchPinnedAppImageResult {
  const oversizedTemplate = templateTooLarge(templateBytes.length);
  if (oversizedTemplate !== null) return oversizedTemplate;
  const pv = verifyAppPayloadV1ForIsa(payloadBytes, "aarch64", verifyOpts);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };
  if ((pv.flags & APP_PAYLOAD_FLAGS.GPU_V1) !== 0) {
    return {
      ok: false,
      code: "app-image-gpu-v1-unsupported",
      message: "native macOS app template does not yet support host-abi-gpu-v1 payloads; use headless mode or payload-only packing",
    };
  }

  const fileLen = templateBytes.length;
  const fileLenBig = BigInt(fileLen);
  if (fileLen < 32) {
    return { ok: false, code: "app-image-macho-truncated", message: "Mach-O template shorter than 32-byte header" };
  }
  const dv = new DataView(templateBytes.buffer, templateBytes.byteOffset, templateBytes.byteLength);
  const magic = dv.getUint32(0, true);
  if (magic !== 0xfeedfacf) {
    return { ok: false, code: "app-image-macho-bad-magic", message: `expected Mach-O 64-bit LE magic 0xfeedfacf, got 0x${magic.toString(16)}` };
  }
  const ncmds = dv.getUint32(16, true);
  const sizeofcmds = dv.getUint32(20, true);
  if (BigInt(32) + BigInt(sizeofcmds) > fileLenBig) {
    return { ok: false, code: "app-image-macho-bad-cmds", message: "Mach-O load commands extend past EOF" };
  }

  let pinSec: SectionSpan | null = null;
  let paySec: SectionSpan | null = null;
  let cmdOff = 32;
  const cmdsEnd = 32 + sizeofcmds;
  const headerAndCmdsSpan: SectionSpan = { fileOff: 0, fileSize: cmdsEnd };

  for (let c = 0; c < ncmds; c++) {
    if (cmdOff + 8 > cmdsEnd) {
      return { ok: false, code: "app-image-macho-bad-cmds", message: "truncated Mach-O load command" };
    }
    const cmd = dv.getUint32(cmdOff, true);
    const cmdsize = dv.getUint32(cmdOff + 4, true);
    if (cmdsize < 8 || (cmdsize & 3) !== 0 || BigInt(cmdOff) + BigInt(cmdsize) > BigInt(cmdsEnd)) {
      return { ok: false, code: "app-image-macho-bad-cmds", message: "invalid Mach-O load command size" };
    }
    // LC_SEGMENT_64 === 0x19 (72-byte header followed by nsects * 80-byte section_64 structs)
    if (cmd === 0x19) {
      if (cmdsize < 72) {
        return { ok: false, code: "app-image-macho-bad-seg", message: "truncated LC_SEGMENT_64" };
      }
      const segFileOff = dv.getBigUint64(cmdOff + 40, true);
      const segFileSize = dv.getBigUint64(cmdOff + 48, true);
      const nsects = dv.getUint32(cmdOff + 64, true);
      if (BigInt(72) + BigInt(nsects) * 80n > BigInt(cmdsize)) {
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
        // Strictly require S_REGULAR (0): refuse S_ZEROFILL (1), S_GB_ZEROFILL (12), etc.!
        if (secType !== 0 || secFileOff === 0 || BigInt(secFileOff) + secSizeBig > fileLenBig) {
          return { ok: false, code: "app-image-macho-section-invalid", message: `Mach-O section ${segName},${sectName} is not a valid file-backed S_REGULAR section` };
        }
        if (segFileSize === 0n || segFileOff + segFileSize > fileLenBig || BigInt(secFileOff) < segFileOff || BigInt(secFileOff) + secSizeBig > segFileOff + segFileSize) {
          return { ok: false, code: "app-image-macho-section-oob", message: `Mach-O section ${segName},${sectName} lies outside its parent LC_SEGMENT_64 file range` };
        }
        const span: SectionSpan = {
          fileOff: secFileOff,
          fileSize: Number(secSizeBig),
          sizeFieldOff: sOff + 40,
        };
        if (!validateSpanInFile(span, fileLen)) {
          return { ok: false, code: "app-image-macho-section-oob", message: `Mach-O section ${segName},${sectName} extends past EOF` };
        }
        if (rangesOverlap(span, headerAndCmdsSpan)) {
          return { ok: false, code: "app-image-section-overlap", message: `Mach-O section ${segName},${sectName} overlaps Mach-O header or load commands` };
        }
        if (sectName === "__pin") {
          if (pinSec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate Mach-O section __ZEROLANG,__pin" };
          pinSec = span;
        } else {
          if (paySec !== null) return { ok: false, code: "app-image-duplicate-section", message: "duplicate Mach-O section __ZEROLANG,__payload" };
          paySec = span;
        }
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
  verifyOpts?: AppPayloadVerifyOptions,
): PatchPinnedAppImageResult {
  if (format === "elf64") return patchPinnedElfAppImage(templateBytes, payloadBytes, verifyOpts);
  if (format === "pe32plus") return patchPinnedPeAppImage(templateBytes, payloadBytes, verifyOpts);
  if (format === "macho64") return patchPinnedMachOAppImage(templateBytes, payloadBytes, verifyOpts);
  return {
    ok: false,
    code: "app-image-bad-format",
    message: `unsupported app image format '${String(format)}'`,
  };
}

/**
 * Strict byte-for-byte re-derivation verifier for any ELF64, PE32+, or Mach-O 64-bit
 * pinned app executable produced by `patchPinnedAppImage`. Checks the pinned template
 * SHA-256 digest and payload integrity BEFORE parsing executable headers.
 */
export function verifyPinnedAppImage(opts: {
  readonly format: AppImageFormat;
  readonly expectedTemplateSha256: string;
  readonly templateBytes: Uint8Array;
  readonly payloadBytes: Uint8Array;
  readonly imageBytes: Uint8Array;
  readonly strictReadSafety?: boolean;
  readonly placements?: AppPayloadVerifyOptions["placements"];
}): { readonly ok: true; readonly imageSha256: string } | { readonly ok: false; readonly code: string; readonly message: string } {
  if (!isAppImageFormat(opts.format)) {
    return { ok: false, code: "app-image-bad-format", message: `unsupported app image format '${String(opts.format)}'` };
  }
  const oversizedTemplate = templateTooLarge(opts.templateBytes.length);
  if (oversizedTemplate !== null) return oversizedTemplate;
  if (opts.imageBytes.length > APP_IMAGE_MAX_TEMPLATE_BYTES) {
    return {
      ok: false,
      code: "app-image-too-large",
      message: `image length ${String(opts.imageBytes.length)} exceeds ${String(APP_IMAGE_MAX_TEMPLATE_BYTES)} byte limit`,
    };
  }
  const actualTplSha = "sha256:" + sha256Hex(opts.templateBytes);
  if (actualTplSha !== opts.expectedTemplateSha256) {
    return {
      ok: false,
      code: "app-template-digest-mismatch",
      message: `template digest ${actualTplSha} disagrees with pinned ${opts.expectedTemplateSha256}`,
    };
  }
  const probe = patchPinnedAppImage(opts.format, opts.templateBytes, opts.payloadBytes, {
    strictReadSafety: opts.strictReadSafety === true,
    placements: opts.placements,
  });
  if (!probe.ok) return probe;
  return verifyPinnedTemplateImage({
    expectedTemplateSha256: opts.expectedTemplateSha256,
    templateBytes: opts.templateBytes,
    payloadBytes: opts.payloadBytes,
    imageBytes: opts.imageBytes,
    deriveImage: () => probe.image,
  });
}
