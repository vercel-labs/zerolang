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
  verifyAppPayloadV1ForIsa,
  verifyPinnedTemplateImage,
  type AppPayloadVerifyOptions,
} from "./app-payload.ts";

export type AppImageFormat = "elf64" | "pe32plus" | "macho64";

/**
 * Hard ceiling on template bytes accepted by the patchers and the re-derivation verifier.
 * Audited `host-abi-app-v1` templates reserve the full `ZLAPPV1` payload capacity (16 MiB code +
 * 64 MiB rodata + 72 B header) plus template runtime and Mach-O ad-hoc CodeDirectory (~81 MiB);
 * this ceiling bounds the one full-image copy (`new Uint8Array(templateBytes)`) a caller can make us allocate.
 */
export const APP_IMAGE_MAX_TEMPLATE_BYTES = 128 * 1024 * 1024; // 128 MiB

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

  const machine = dv.getUint16(peOff + 4, true);
  const peIsa = machine === 0x8664 ? "x86_64" : machine === 0xaa64 ? "aarch64" : null;
  if (peIsa === null) {
    return {
      ok: false,
      code: "app-image-pe-unsupported-arch",
      message: `unsupported PE32+ template Machine 0x${machine.toString(16)} (expected AMD64 0x8664 or ARM64 0xaa64)`,
    };
  }
  const pv = verifyAppPayloadV1ForIsa(payloadBytes, peIsa, verifyOpts);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };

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

const LC_SYMTAB = 0x2;
const LC_DYSYMTAB = 0xb;
const LC_SEGMENT_64 = 0x19;
const LC_CODE_SIGNATURE = 0x1d;
const LC_SEGMENT_SPLIT_INFO = 0x1e;
const LC_DYLD_INFO = 0x22;
const LC_FUNCTION_STARTS = 0x26;
const LC_DATA_IN_CODE = 0x29;
const LC_DYLIB_CODE_SIGN_DRS = 0x2b;
const LC_LINKER_OPTIMIZATION_HINT = 0x2e;
const LC_ATOM_INFO = 0x36;
const LC_DYLD_INFO_ONLY = 0x80000022;
const LC_DYLD_EXPORTS_TRIE = 0x80000033;
const LC_DYLD_CHAINED_FIXUPS = 0x80000034;

const MH_EXECUTE = 2;
const VM_PROT_READ = 1;
const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
const CSMAGIC_CODEDIRECTORY = 0xfade0c02;
const CS_CODEDIRECTORY_VERSION_EXECSEG = 0x20400;
const CS_FLAG_ADHOC = 0x2;
const CS_HASHTYPE_SHA256 = 2;
const CS_EXECSEG_MAIN_BINARY = 1n;
const MACHO_APP_CODESIG_IDENT = "zerolang-app";

type MachOSegmentInfo = {
  readonly segname: string;
  readonly cmdOff: number;
  readonly vmaddr: bigint;
  readonly vmsize: bigint;
  readonly fileoff: bigint;
  readonly filesize: bigint;
};

function alignUpNum(value: number, alignment: number): number {
  const rem = value % alignment;
  return rem === 0 ? value : value + (alignment - rem);
}

function alignUpBig(value: bigint, alignment: bigint): bigint {
  const rem = value % alignment;
  return rem === 0n ? value : value + (alignment - rem);
}

function buildMachOAdHocSuperBlob(
  imageBeforeSig: Uint8Array,
  identifier: string,
  pageShift: number,
  execSegBase: bigint,
  execSegLimit: bigint,
  isMainBinary: boolean,
): Uint8Array {
  const identBytes = new Uint8Array(identifier.length + 1);
  for (let i = 0; i < identifier.length; i++) {
    identBytes[i] = identifier.charCodeAt(i) & 0x7f;
  }
  identBytes[identifier.length] = 0;

  const pageSize = 1 << pageShift;
  const codeLimit = imageBeforeSig.length;
  const nCodeSlots = Math.ceil(codeLimit / pageSize);
  const cdHeaderSize = 88;
  const identOffset = cdHeaderSize;
  const hashOffset = identOffset + identBytes.length;
  const cdLength = hashOffset + nCodeSlots * 32;
  const sbLength = 12 + 8 + cdLength;
  const allocSize = alignUpNum(sbLength, 16);

  const out = new Uint8Array(allocSize);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);

  // SuperBlob header (12 B) + 1 BlobIndex entry (8 B)
  dv.setUint32(0, CSMAGIC_EMBEDDED_SIGNATURE, false);
  dv.setUint32(4, sbLength, false);
  dv.setUint32(8, 1, false);
  dv.setUint32(12, 0, false); // CSSLOT_CODEDIRECTORY
  dv.setUint32(16, 20, false);

  // CodeDirectory v0x20400 (88 B big-endian header) at byte 20
  const cd = 20;
  dv.setUint32(cd + 0, CSMAGIC_CODEDIRECTORY, false);
  dv.setUint32(cd + 4, cdLength, false);
  dv.setUint32(cd + 8, CS_CODEDIRECTORY_VERSION_EXECSEG, false);
  dv.setUint32(cd + 12, CS_FLAG_ADHOC, false);
  dv.setUint32(cd + 16, hashOffset, false);
  dv.setUint32(cd + 20, identOffset, false);
  dv.setUint32(cd + 24, 0, false); // nSpecialSlots
  dv.setUint32(cd + 28, nCodeSlots, false);
  dv.setUint32(cd + 32, codeLimit, false);
  out[cd + 36] = 32; // hashSize
  out[cd + 37] = CS_HASHTYPE_SHA256;
  out[cd + 38] = 0; // platform
  out[cd + 39] = pageShift;
  dv.setUint32(cd + 40, 0, false); // spare2
  dv.setUint32(cd + 44, 0, false); // scatterOffset
  dv.setUint32(cd + 48, 0, false); // teamOffset
  dv.setUint32(cd + 52, 0, false); // spare3
  dv.setBigUint64(cd + 56, 0n, false); // codeLimit64
  dv.setBigUint64(cd + 64, execSegBase, false);
  dv.setBigUint64(cd + 72, execSegLimit, false);
  dv.setBigUint64(cd + 80, isMainBinary ? CS_EXECSEG_MAIN_BINARY : 0n, false);

  out.set(identBytes, cd + identOffset);
  let hashPos = cd + hashOffset;
  for (let p = 0; p < nCodeSlots; p++) {
    const start = p * pageSize;
    const end = Math.min(start + pageSize, codeLimit);
    const digest = sha256Bytes(imageBeforeSig.subarray(start, end));
    out.set(digest, hashPos);
    hashPos += 32;
  }
  return out;
}

function verifyMachOAdHocSuperBlob(
  image: Uint8Array,
  sigOff: number,
  sigSize: number,
  expectedPageShift: number,
): boolean {
  if (sigOff < 0 || sigSize < 20 || sigOff + sigSize > image.length) return false;
  const dv = new DataView(image.buffer, image.byteOffset, image.byteLength);
  if (dv.getUint32(sigOff + 0, false) !== CSMAGIC_EMBEDDED_SIGNATURE) return false;
  const sbLen = dv.getUint32(sigOff + 4, false);
  if (sbLen < 20 || sbLen > sigSize) return false;
  if (dv.getUint32(sigOff + 8, false) !== 1) return false;
  if (dv.getUint32(sigOff + 12, false) !== 0) return false;
  const cdOff = dv.getUint32(sigOff + 16, false);
  if (cdOff + 88 > sbLen) return false;

  const cdBase = sigOff + cdOff;
  if (dv.getUint32(cdBase + 0, false) !== CSMAGIC_CODEDIRECTORY) return false;
  const cdLen = dv.getUint32(cdBase + 4, false);
  if (cdLen < 88 || cdOff + cdLen > sbLen) return false;
  if (dv.getUint32(cdBase + 12, false) !== CS_FLAG_ADHOC) return false;
  const hashOffset = dv.getUint32(cdBase + 16, false);
  const nCodeSlots = dv.getUint32(cdBase + 28, false);
  const codeLimit = dv.getUint32(cdBase + 32, false);
  const hashSize = image[cdBase + 36]!;
  const hashType = image[cdBase + 37]!;
  const pageShift = image[cdBase + 39]!;
  if (
    codeLimit !== sigOff ||
    hashSize !== 32 ||
    hashType !== CS_HASHTYPE_SHA256 ||
    pageShift !== expectedPageShift
  ) {
    return false;
  }
  const pageSize = 1 << pageShift;
  if (nCodeSlots !== Math.ceil(codeLimit / pageSize)) return false;
  if (hashOffset + nCodeSlots * 32 > cdLen) return false;

  for (let p = 0; p < nCodeSlots; p++) {
    const start = p * pageSize;
    const end = Math.min(start + pageSize, codeLimit);
    const expected = sha256Bytes(image.subarray(start, end));
    const slotBase = cdBase + hashOffset + p * 32;
    for (let b = 0; b < 32; b++) {
      if (image[slotBase + b] !== expected[b]) return false;
    }
  }
  return true;
}

/**
 * Deterministically ad-hoc signs a patched 64-bit Mach-O app image in pure TypeScript
 * (`CS_ADHOC`, CodeDirectory v0x20400, SHA-256 page hashes). Fails closed whenever no safe
 * signing layout exists (missing `__TEXT` at offset 0, duplicate or non-EOF `LC_CODE_SIGNATURE`,
 * overlapping segments/metadata, or insufficient zero header slack).
 */
function adHocSignMachO64AppImage(
  patched: Uint8Array,
  machoIsa: "aarch64" | "x86_64",
): { readonly ok: true; readonly image: Uint8Array } | { readonly ok: false; readonly code: string; readonly message: string } {
  const fileLen = patched.length;
  const fileLenBig = BigInt(fileLen);
  const dv = new DataView(patched.buffer, patched.byteOffset, patched.byteLength);
  const filetype = dv.getUint32(12, true);
  const ncmds = dv.getUint32(16, true);
  const sizeofcmds = dv.getUint32(20, true);
  const cmdsEnd = 32 + sizeofcmds;
  if (cmdsEnd > fileLen) {
    return { ok: false, code: "app-image-macho-bad-cmds", message: "Mach-O load commands extend past EOF" };
  }

  const vmPageSize = machoIsa === "aarch64" ? 0x4000 : 0x1000;
  const vmPageSizeBig = BigInt(vmPageSize);
  const csPageShift = machoIsa === "aarch64" ? 14 : 12;

  const segments: MachOSegmentInfo[] = [];
  let textSeg: MachOSegmentInfo | null = null;
  let linkeditSeg: MachOSegmentInfo | null = null;
  let codeSigCmdOff = -1;
  let existingSigOff = 0;
  let existingSigSize = 0;
  let maxSegVmEnd = 0n;
  let minFileDataOffset = fileLen;
  let maxLinkeditDataEnd = 0n;

  const trackLinkeditSpan = (off: number, sz: number): void => {
    if (sz <= 0 || off <= 0) return;
    if (off < minFileDataOffset) minFileDataOffset = off;
    const end = BigInt(off) + BigInt(sz);
    if (end > maxLinkeditDataEnd) maxLinkeditDataEnd = end;
  };

  let cmdOff = 32;
  for (let c = 0; c < ncmds; c++) {
    if (cmdOff + 8 > cmdsEnd) {
      return { ok: false, code: "app-image-macho-bad-cmds", message: "truncated Mach-O load command" };
    }
    const cmd = dv.getUint32(cmdOff, true);
    const cmdsize = dv.getUint32(cmdOff + 4, true);
    if (cmdsize < 8 || (cmdsize & 3) !== 0 || BigInt(cmdOff) + BigInt(cmdsize) > BigInt(cmdsEnd)) {
      return { ok: false, code: "app-image-macho-bad-cmds", message: "invalid Mach-O load command size" };
    }

    if (cmd === LC_SEGMENT_64) {
      if (cmdsize < 72) {
        return { ok: false, code: "app-image-macho-bad-seg", message: "truncated LC_SEGMENT_64" };
      }
      const segname = readCString(patched, cmdOff + 8, cmdOff + 24);
      const vmaddr = dv.getBigUint64(cmdOff + 24, true);
      const vmsize = dv.getBigUint64(cmdOff + 32, true);
      const fileoff = dv.getBigUint64(cmdOff + 40, true);
      const filesize = dv.getBigUint64(cmdOff + 48, true);
      const nsects = dv.getUint32(cmdOff + 64, true);
      if (BigInt(72) + BigInt(nsects) * 80n > BigInt(cmdsize)) {
        return { ok: false, code: "app-image-macho-bad-seg", message: "LC_SEGMENT_64 sections exceed cmdsize" };
      }
      const info: MachOSegmentInfo = { segname, cmdOff, vmaddr, vmsize, fileoff, filesize };
      segments.push(info);
      const vmEnd = vmaddr + vmsize;
      if (vmEnd > maxSegVmEnd) maxSegVmEnd = vmEnd;
      if (segname !== "__TEXT" && filesize > 0n && fileoff > 0n && fileoff < BigInt(minFileDataOffset)) {
        minFileDataOffset = Number(fileoff);
      }
      if (segname === "__TEXT") {
        if (textSeg !== null) {
          return {
            ok: false,
            code: "app-image-macho-resign-unsupported",
            message: "Mach-O ad-hoc signing refuses duplicate __TEXT segments",
          };
        }
        textSeg = info;
      } else if (segname === "__LINKEDIT") {
        if (linkeditSeg !== null) {
          return {
            ok: false,
            code: "app-image-macho-resign-unsupported",
            message: "Mach-O ad-hoc signing refuses duplicate __LINKEDIT segments",
          };
        }
        linkeditSeg = info;
      }
      for (let s = 0; s < nsects; s++) {
        const sOff = cmdOff + 72 + s * 80;
        const secSize = dv.getBigUint64(sOff + 40, true);
        const secOff = dv.getUint32(sOff + 48, true);
        const secType = dv.getUint32(sOff + 64, true) & 0xff;
        if (secType !== 1 && secType !== 12 && secSize > 0n && secOff > 0 && secOff < minFileDataOffset) {
          minFileDataOffset = secOff;
        }
      }
    } else if (cmd === LC_CODE_SIGNATURE) {
      if (cmdsize < 16) {
        return {
          ok: false,
          code: "app-image-macho-resign-unsupported",
          message: "truncated LC_CODE_SIGNATURE load command",
        };
      }
      if (codeSigCmdOff !== -1) {
        return {
          ok: false,
          code: "app-image-macho-resign-unsupported",
          message: "Mach-O ad-hoc signing refuses duplicate LC_CODE_SIGNATURE commands",
        };
      }
      codeSigCmdOff = cmdOff;
      existingSigOff = dv.getUint32(cmdOff + 8, true);
      existingSigSize = dv.getUint32(cmdOff + 12, true);
    } else if (cmd === LC_SYMTAB && cmdsize >= 24) {
      trackLinkeditSpan(dv.getUint32(cmdOff + 8, true), dv.getUint32(cmdOff + 12, true) * 16);
      trackLinkeditSpan(dv.getUint32(cmdOff + 16, true), dv.getUint32(cmdOff + 20, true));
    } else if (cmd === LC_DYSYMTAB && cmdsize >= 80) {
      trackLinkeditSpan(dv.getUint32(cmdOff + 32, true), dv.getUint32(cmdOff + 36, true) * 8);
      trackLinkeditSpan(dv.getUint32(cmdOff + 40, true), dv.getUint32(cmdOff + 44, true) * 56);
      trackLinkeditSpan(dv.getUint32(cmdOff + 48, true), dv.getUint32(cmdOff + 52, true) * 4);
      trackLinkeditSpan(dv.getUint32(cmdOff + 56, true), dv.getUint32(cmdOff + 60, true) * 4);
      trackLinkeditSpan(dv.getUint32(cmdOff + 64, true), dv.getUint32(cmdOff + 68, true) * 8);
      trackLinkeditSpan(dv.getUint32(cmdOff + 72, true), dv.getUint32(cmdOff + 76, true) * 8);
    } else if (
      (cmd === LC_SEGMENT_SPLIT_INFO ||
        cmd === LC_FUNCTION_STARTS ||
        cmd === LC_DATA_IN_CODE ||
        cmd === LC_DYLIB_CODE_SIGN_DRS ||
        cmd === LC_LINKER_OPTIMIZATION_HINT ||
        cmd === LC_ATOM_INFO ||
        cmd === LC_DYLD_EXPORTS_TRIE ||
        cmd === LC_DYLD_CHAINED_FIXUPS) &&
      cmdsize >= 16
    ) {
      trackLinkeditSpan(dv.getUint32(cmdOff + 8, true), dv.getUint32(cmdOff + 12, true));
    } else if ((cmd === LC_DYLD_INFO || cmd === LC_DYLD_INFO_ONLY) && cmdsize >= 48) {
      trackLinkeditSpan(dv.getUint32(cmdOff + 8, true), dv.getUint32(cmdOff + 12, true));
      trackLinkeditSpan(dv.getUint32(cmdOff + 16, true), dv.getUint32(cmdOff + 20, true));
      trackLinkeditSpan(dv.getUint32(cmdOff + 24, true), dv.getUint32(cmdOff + 28, true));
      trackLinkeditSpan(dv.getUint32(cmdOff + 32, true), dv.getUint32(cmdOff + 36, true));
      trackLinkeditSpan(dv.getUint32(cmdOff + 40, true), dv.getUint32(cmdOff + 44, true));
    }

    cmdOff += cmdsize;
  }

  if (textSeg === null || textSeg.fileoff !== 0n || textSeg.filesize <= 0n || textSeg.filesize > fileLenBig) {
    return {
      ok: false,
      code: "app-image-macho-resign-unsupported",
      message: "Mach-O ad-hoc signing requires a __TEXT segment starting at file offset 0",
    };
  }

  let mode: "replace-existing" | "append-to-linkedit" | "create-linkedit";
  let codeLimit: number;
  if (codeSigCmdOff !== -1) {
    const sigOffBig = BigInt(existingSigOff);
    if (
      existingSigOff < cmdsEnd ||
      (existingSigOff & 15) !== 0 ||
      sigOffBig + BigInt(existingSigSize) !== fileLenBig ||
      linkeditSeg === null ||
      linkeditSeg.fileoff > sigOffBig ||
      linkeditSeg.fileoff + linkeditSeg.filesize !== fileLenBig
    ) {
      return {
        ok: false,
        code: "app-image-macho-resign-unsupported",
        message: "Mach-O ad-hoc signing requires existing LC_CODE_SIGNATURE to be 16-byte aligned at EOF inside __LINKEDIT",
      };
    }
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i]!;
      if (seg.segname === "__LINKEDIT") continue;
      if (seg.filesize > 0n && seg.fileoff + seg.filesize > sigOffBig) {
        return {
          ok: false,
          code: "app-image-macho-resign-unsupported",
          message: `segment ${seg.segname} overlaps existing LC_CODE_SIGNATURE at 0x${existingSigOff.toString(16)}`,
        };
      }
    }
    if (maxLinkeditDataEnd > sigOffBig) {
      return {
        ok: false,
        code: "app-image-macho-resign-unsupported",
        message: "linkedit metadata overlaps existing LC_CODE_SIGNATURE",
      };
    }
    mode = "replace-existing";
    codeLimit = existingSigOff;
  } else if (linkeditSeg !== null) {
    if (linkeditSeg.fileoff + linkeditSeg.filesize !== fileLenBig) {
      return {
        ok: false,
        code: "app-image-macho-resign-unsupported",
        message: "Mach-O ad-hoc signing requires __LINKEDIT to end at EOF when appending LC_CODE_SIGNATURE",
      };
    }
    if (cmdsEnd + 16 > minFileDataOffset) {
      return {
        ok: false,
        code: "app-image-macho-resign-unsupported",
        message: "insufficient header padding to insert 16-byte LC_CODE_SIGNATURE load command",
      };
    }
    for (let i = cmdsEnd; i < cmdsEnd + 16; i++) {
      if (patched[i] !== 0) {
        return {
          ok: false,
          code: "app-image-macho-resign-unsupported",
          message: "header padding after load commands is non-zero; refusing to overwrite bytes for LC_CODE_SIGNATURE",
        };
      }
    }
    mode = "append-to-linkedit";
    codeLimit = alignUpNum(fileLen, 16);
  } else {
    if (cmdsEnd + 88 > minFileDataOffset) {
      return {
        ok: false,
        code: "app-image-macho-resign-unsupported",
        message: "insufficient header padding to insert __LINKEDIT (72 B) + LC_CODE_SIGNATURE (16 B)",
      };
    }
    for (let i = cmdsEnd; i < cmdsEnd + 88; i++) {
      if (patched[i] !== 0) {
        return {
          ok: false,
          code: "app-image-macho-resign-unsupported",
          message: "header padding after load commands is non-zero; refusing to overwrite bytes for __LINKEDIT/LC_CODE_SIGNATURE",
        };
      }
    }
    mode = "create-linkedit";
    codeLimit = alignUpNum(fileLen, vmPageSize);
  }

  const pageSize = 1 << csPageShift;
  const nCodeSlots = Math.ceil(codeLimit / pageSize);
  const sbLength = 12 + 8 + 88 + (MACHO_APP_CODESIG_IDENT.length + 1) + nCodeSlots * 32;
  const newSigSize = alignUpNum(sbLength, 16);
  const totalSize = codeLimit + newSigSize;
  if (totalSize > APP_IMAGE_MAX_TEMPLATE_BYTES) {
    return {
      ok: false,
      code: "app-image-too-large",
      message: `ad-hoc signed Mach-O (${String(totalSize)} bytes) exceeds ${String(APP_IMAGE_MAX_TEMPLATE_BYTES)} byte limit`,
    };
  }

  const resigned = new Uint8Array(totalSize);
  resigned.set(patched.subarray(0, Math.min(fileLen, codeLimit)), 0);
  const rdv = new DataView(resigned.buffer, resigned.byteOffset, resigned.byteLength);

  // Update header, __LINKEDIT, and LC_CODE_SIGNATURE BEFORE hashing 0 .. codeLimit.
  if (mode === "replace-existing") {
    rdv.setUint32(codeSigCmdOff + 8, codeLimit, true);
    rdv.setUint32(codeSigCmdOff + 12, newSigSize, true);
    const newLinkFilesize = BigInt(totalSize) - linkeditSeg!.fileoff;
    const newLinkVmsize = alignUpBig(newLinkFilesize, vmPageSizeBig);
    rdv.setBigUint64(linkeditSeg!.cmdOff + 32, newLinkVmsize, true);
    rdv.setBigUint64(linkeditSeg!.cmdOff + 48, newLinkFilesize, true);
  } else if (mode === "append-to-linkedit") {
    rdv.setUint32(cmdsEnd + 0, LC_CODE_SIGNATURE, true);
    rdv.setUint32(cmdsEnd + 4, 16, true);
    rdv.setUint32(cmdsEnd + 8, codeLimit, true);
    rdv.setUint32(cmdsEnd + 12, newSigSize, true);
    rdv.setUint32(16, ncmds + 1, true);
    rdv.setUint32(20, sizeofcmds + 16, true);
    const newLinkFilesize = BigInt(totalSize) - linkeditSeg!.fileoff;
    const newLinkVmsize = alignUpBig(newLinkFilesize, vmPageSizeBig);
    rdv.setBigUint64(linkeditSeg!.cmdOff + 32, newLinkVmsize, true);
    rdv.setBigUint64(linkeditSeg!.cmdOff + 48, newLinkFilesize, true);
  } else {
    const linkVmAddr = alignUpBig(maxSegVmEnd, vmPageSizeBig);
    const linkVmSize = alignUpBig(BigInt(newSigSize), vmPageSizeBig);
    rdv.setUint32(cmdsEnd + 0, LC_SEGMENT_64, true);
    rdv.setUint32(cmdsEnd + 4, 72, true);
    const linkName = "__LINKEDIT";
    for (let i = 0; i < linkName.length; i++) {
      resigned[cmdsEnd + 8 + i] = linkName.charCodeAt(i);
    }
    rdv.setBigUint64(cmdsEnd + 24, linkVmAddr, true);
    rdv.setBigUint64(cmdsEnd + 32, linkVmSize, true);
    rdv.setBigUint64(cmdsEnd + 40, BigInt(codeLimit), true);
    rdv.setBigUint64(cmdsEnd + 48, BigInt(newSigSize), true);
    rdv.setUint32(cmdsEnd + 56, VM_PROT_READ, true);
    rdv.setUint32(cmdsEnd + 60, VM_PROT_READ, true);
    rdv.setUint32(cmdsEnd + 64, 0, true);
    rdv.setUint32(cmdsEnd + 68, 0, true);

    rdv.setUint32(cmdsEnd + 72, LC_CODE_SIGNATURE, true);
    rdv.setUint32(cmdsEnd + 76, 16, true);
    rdv.setUint32(cmdsEnd + 80, codeLimit, true);
    rdv.setUint32(cmdsEnd + 84, newSigSize, true);
    rdv.setUint32(16, ncmds + 2, true);
    rdv.setUint32(20, sizeofcmds + 88, true);
  }

  const superBlob = buildMachOAdHocSuperBlob(
    resigned.subarray(0, codeLimit),
    MACHO_APP_CODESIG_IDENT,
    csPageShift,
    textSeg.fileoff,
    textSeg.filesize,
    filetype === MH_EXECUTE,
  );
  resigned.set(superBlob, codeLimit);

  if (!verifyMachOAdHocSuperBlob(resigned, codeLimit, newSigSize, csPageShift)) {
    return {
      ok: false,
      code: "app-image-macho-codesig-invalid",
      message: "ad-hoc code signature self-check failed after Mach-O patching",
    };
  }
  return { ok: true, image: resigned };
}

/**
 * Patches a compiled macOS Mach-O 64-bit `app-template-macos` binary with a verified `ZLAPPV1`
 * payload and its 32-byte SHA-256 pin into `__ZEROLANG,__pin` and `__ZEROLANG,__payload`
 * (updating `__payload`'s `section_64.size` field to the exact payload length), then emits a fresh
 * deterministic ad-hoc `LC_CODE_SIGNATURE` SuperBlob (failing closed when no signing path exists).
 */
export function patchPinnedMachOAppImage(
  templateBytes: Uint8Array,
  payloadBytes: Uint8Array,
  verifyOpts?: AppPayloadVerifyOptions,
): PatchPinnedAppImageResult {
  const oversizedTemplate = templateTooLarge(templateBytes.length);
  if (oversizedTemplate !== null) return oversizedTemplate;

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
  const cputype = dv.getUint32(4, true);
  const machoIsa =
    cputype === 0x0100000c ? "aarch64" : cputype === 0x01000007 ? "x86_64" : null;
  if (machoIsa === null) {
    return {
      ok: false,
      code: "app-image-macho-unsupported-arch",
      message: `unsupported Mach-O template cputype 0x${cputype.toString(16)} (expected arm64 0x100000c or x86_64 0x1000007)`,
    };
  }
  const pv = verifyAppPayloadV1ForIsa(payloadBytes, machoIsa, verifyOpts);
  if (!pv.ok) return { ok: false, code: pv.code, message: pv.message };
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

  const signed = adHocSignMachO64AppImage(out, machoIsa);
  if (!signed.ok) return signed;

  return {
    ok: true,
    format: "macho64",
    image: signed.image,
    imageSha256: "sha256:" + sha256Hex(signed.image),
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
