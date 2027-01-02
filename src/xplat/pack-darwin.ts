/**
 * Pure-TypeScript `darwin-aarch64` 112 KiB Mach-O portable packer, ad-hoc `LC_CODE_SIGNATURE`
 * generator (`CS_ADHOC | CS_RUNTIME`, zero `codesign` binary), and fail-closed byte-for-byte
 * re-derivation verifier.
 *
 * Strictly zero code generation: stamps pre-verified OS-free `arch-aarch64` core bytes,
 * immutable `core_rodata`, verbatim audited Darwin AArch64 shim chunks, and the 64-slot
 * trampoline table into a deterministic 115,712-byte Mach-O 64-bit PIE executable whose
 * 4 KiB code pages are SHA-256 hashed into `__LINKEDIT`.
 *
 * Mandatory write-safety default: refuses packing whenever `verifyWriteSafety` fails
 * (`write_safety: "proved-in-bounds"` required for native macOS execution).
 */
import { createHash } from "node:crypto";

import {
  DARWIN_ARM64_LARGE_LAYOUT,
  DARWIN_ARM64_LAYOUT,
  buildDarwinArm64Trampolines,
  darwinArm64ShimChunksForLayout,
  parseDarwinShimChunkBytes,
} from "./darwin-arm64-shim.ts";
import { computeHostAbiSummaryDigest, resolveAllowedHostSlots, resolvePortableLayout } from "./host-abi.ts";
import {
  PORTABLE_RECEIPT_SCHEMA,
  computeVerifiedSubjectDigest,
  validatePortableReceipt,
  type PortableReceipt,
} from "./receipt.ts";
import {
  MAX_PORTABLE_STACK_BYTES,
  MAX_PROBED_PORTABLE_STACK_BYTES,
  PORTABLE_LAYOUT_112K_V1,
  PORTABLE_LAYOUT_LARGE_V1,
  type PortableLayoutId,
} from "./targets.ts";
import { resolvePortableCpuLevel, verifyCore } from "./verify-core.ts";
import { verifyWriteSafety } from "./write-safety.ts";

const MH_MAGIC_64 = 0xfeedfacf;
const CPU_TYPE_ARM64 = 0x0100000c;
const MH_EXECUTE = 2;
/** MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE | MH_NO_HEAP_EXECUTION */
const MH_FLAGS_PORTABLE = 0x01200085;

const LC_SYMTAB = 0x02;
const LC_DYSYMTAB = 0x0b;
const LC_LOAD_DYLIB = 0x0c;
const LC_LOAD_DYLINKER = 0x0e;
const LC_SEGMENT_64 = 0x19;
const LC_UUID = 0x1b;
const LC_CODE_SIGNATURE = 0x1d;
const LC_BUILD_VERSION = 0x32;
const LC_MAIN = 0x80000028;

const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
const CSMAGIC_CODEDIRECTORY = 0xfade0c02;
/** CS_SUPPORTSRUNTIME (0x20500): required by macOS 15+ AMFI whenever CS_RUNTIME is set. */
const CS_CODEDIRECTORY_VERSION = 0x20500;
/** CS_ADHOC (0x2) | CS_RUNTIME (0x10000) */
const CS_FLAGS_ADHOC_RUNTIME = 0x00010002;
const CS_HASHTYPE_SHA256 = 2;
/** Apple silicon native 16 KiB code-signature pages (`1 << 14 = 16384`). */
const CS_PAGE_SIZE_SHIFT = 14;
const CS_PAGE_SIZE_BYTES = 1 << CS_PAGE_SIZE_SHIFT;
const CS_EXECSEG_MAIN_BINARY = 1;
/** Hardened runtime version `14.0.0` (matches LC_BUILD_VERSION minos/sdk). */
const CS_RUNTIME_VERSION_14_0 = 0x000e0000;
/** SuperBlob (12 B) + 1 BlobIndex (8 B) + CodeDirectory v0x20500 header (96 B). */
const CS_HEADER_BYTES = 12 + 8 + 96;
/** Maximum UTF-8 byte length of a Mach-O CodeDirectory identifier (supports reverse-DNS bundle IDs). */
export const DARWIN_MAX_CODESIG_IDENT_BYTES = 255;

/**
 * Dynamically derives the deterministic `__LINKEDIT` `LC_CODE_SIGNATURE` slot size from
 * `ceil(signedImageBytes / 16384) * 32 + headerBytes + maxIdentBytes`, rounded up to a
 * 1,024-byte boundary (floor `1,024 B` so `xplat-112k-v1` remains 115,712 B bit-identical).
 */
export function deriveDarwinCodeSigBytes(
  signedImageBytes: number,
  identUtf8Bytes: number = DARWIN_MAX_CODESIG_IDENT_BYTES,
): number {
  const nCodeSlots = Math.ceil(signedImageBytes / CS_PAGE_SIZE_BYTES);
  const maxIdentBytes = Math.min(Math.max(identUtf8Bytes, 1), DARWIN_MAX_CODESIG_IDENT_BYTES) + 1;
  const needed = nCodeSlots * 32 + CS_HEADER_BYTES + maxIdentBytes;
  const rounded = Math.ceil(needed / 1024) * 1024;
  return Math.max(DARWIN_ARM64_LAYOUT.codeSigBytes, rounded);
}

export type PackDarwinArm64Options = {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1`). */
  readonly layout?: string;
  /** Opt-in AArch64 CPU level (`armv8.0-a` default, or `armv8.2-a`, guaranteed on Apple Silicon macOS 14+). */
  readonly cpuLevel?: string;
  /** Opt-in stack ceiling (default 192 KiB; up to 2 MiB with probed stack + `LC_MAIN.stacksize`). */
  readonly maxStackBytes?: number;
  /** CodeDirectory identifier string (default `"zero"`, 1..255 UTF-8 bytes, no NUL/control bytes). */
  readonly codeSigIdentifier?: string;
};

export type PackDarwinArm64Success = {
  readonly ok: true;
  readonly image: Uint8Array;
  readonly imageSha256: string;
  readonly verifiedSubjectSha256: string;
  readonly coreSha256: string;
  readonly rodataSha256: string;
  readonly receipt: PortableReceipt;
  readonly storesChecked: number;
  readonly hostBuffersChecked: number;
};

export type PackDarwinArm64Failure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type PackDarwinArm64Result = PackDarwinArm64Success | PackDarwinArm64Failure;

export type RederivationCheckResult =
  | { readonly ok: true; readonly imageSha256: string }
  | { readonly ok: false; readonly code: string; readonly mismatchOffset: number; readonly message: string };

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function writeFixedAscii(dst: Uint8Array, off: number, len: number, text: string): void {
  const b = Buffer.from(text, "ascii");
  const n = Math.min(b.length, len);
  dst.set(b.subarray(0, n), off);
}

function writeU64LE(view: DataView, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 0x1_0000_0000) >>> 0;
  view.setUint32(off, lo, true);
  view.setUint32(off + 4, hi, true);
}

function writeU64BE(view: DataView, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 0x1_0000_0000) >>> 0;
  view.setUint32(off, hi, false);
  view.setUint32(off + 4, lo, false);
}

function encodeSegment64(
  name: string,
  vmaddr: number,
  vmsize: number,
  fileoff: number,
  filesize: number,
  maxprot: number,
  initprot: number,
  sections: readonly Uint8Array[] = [],
): Uint8Array {
  const cmdsize = 72 + sections.length * 80;
  const buf = new Uint8Array(cmdsize);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_SEGMENT_64, true);
  view.setUint32(4, cmdsize, true);
  writeFixedAscii(buf, 8, 16, name);
  writeU64LE(view, 24, vmaddr);
  writeU64LE(view, 32, vmsize);
  writeU64LE(view, 40, fileoff);
  writeU64LE(view, 48, filesize);
  view.setUint32(56, maxprot, true);
  view.setUint32(60, initprot, true);
  view.setUint32(64, sections.length, true);
  view.setUint32(68, 0, true);
  let pos = 72;
  for (let i = 0; i < sections.length; i++) {
    buf.set(sections[i]!, pos);
    pos += 80;
  }
  return buf;
}

function encodeSection64(
  sectname: string,
  segname: string,
  addr: number,
  size: number,
  offset: number,
  align: number,
  flags: number,
): Uint8Array {
  const buf = new Uint8Array(80);
  const view = new DataView(buf.buffer);
  writeFixedAscii(buf, 0, 16, sectname);
  writeFixedAscii(buf, 16, 16, segname);
  writeU64LE(view, 32, addr);
  writeU64LE(view, 40, size);
  view.setUint32(48, offset, true);
  view.setUint32(52, align, true);
  view.setUint32(56, 0, true);
  view.setUint32(60, 0, true);
  view.setUint32(64, flags, true);
  return buf;
}

function encodeDylinker(path: string): Uint8Array {
  const str = Buffer.from(path + "\0", "utf8");
  const cmdsize = ((12 + str.length + 7) & ~7) >>> 0;
  const buf = new Uint8Array(cmdsize);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_LOAD_DYLINKER, true);
  view.setUint32(4, cmdsize, true);
  view.setUint32(8, 12, true);
  buf.set(str, 12);
  return buf;
}

function encodeDylib(path: string): Uint8Array {
  const str = Buffer.from(path + "\0", "utf8");
  const cmdsize = ((24 + str.length + 7) & ~7) >>> 0;
  const buf = new Uint8Array(cmdsize);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_LOAD_DYLIB, true);
  view.setUint32(4, cmdsize, true);
  view.setUint32(8, 24, true);
  view.setUint32(12, 2, true); // timestamp
  view.setUint32(16, 0x05470000, true); // current_version
  view.setUint32(20, 0x00010000, true); // compatibility_version
  buf.set(str, 24);
  return buf;
}

function encodeBuildVersion(): Uint8Array {
  const buf = new Uint8Array(24);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_BUILD_VERSION, true);
  view.setUint32(4, 24, true);
  view.setUint32(8, 1, true); // PLATFORM_MACOS
  view.setUint32(12, 0x000e0000, true); // minos 14.0.0
  view.setUint32(16, 0x000e0000, true); // sdk 14.0.0
  view.setUint32(20, 0, true); // ntools
  return buf;
}

function encodeLcMain(entryoff: number, stacksize: number = 0): Uint8Array {
  const buf = new Uint8Array(24);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_MAIN, true);
  view.setUint32(4, 24, true);
  writeU64LE(view, 8, entryoff);
  writeU64LE(view, 16, stacksize);
  return buf;
}

function encodeLcSymtab(): Uint8Array {
  const buf = new Uint8Array(24);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_SYMTAB, true);
  view.setUint32(4, 24, true);
  // symoff = 0, nsyms = 0, stroff = 0, strsize = 0 (required by macOS 15 dyld)
  return buf;
}

function encodeLcDysymtab(): Uint8Array {
  const buf = new Uint8Array(80);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_DYSYMTAB, true);
  view.setUint32(4, 80, true);
  // All 18 uint32 fields remain 0 (empty dynamic symbol table; required by macOS 15 dyld)
  return buf;
}

function encodeLcUuid(layoutId: PortableLayoutId = PORTABLE_LAYOUT_112K_V1): Uint8Array {
  const buf = new Uint8Array(24);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_UUID, true);
  view.setUint32(4, 24, true);
  const digest = createHash("sha256").update("zerolang/darwin-aarch64/" + layoutId).digest();
  for (let i = 0; i < 16; i++) buf[8 + i] = digest[i]!;
  // RFC 4122 version 5 + variant 1
  buf[8 + 6] = (buf[8 + 6]! & 0x0f) | 0x50;
  buf[8 + 8] = (buf[8 + 8]! & 0x3f) | 0x80;
  return buf;
}

function encodeLcCodeSignature(dataoff: number, datasize: number): Uint8Array {
  const buf = new Uint8Array(16);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_CODE_SIGNATURE, true);
  view.setUint32(4, 16, true);
  view.setUint32(8, dataoff, true);
  view.setUint32(12, datasize, true);
  return buf;
}

function validateDarwinCodeSignIdentifier(
  identifier: string,
  imageLength: number,
  codeSigSlotBytes?: number,
): { readonly ok: true; readonly identBytes: Uint8Array; readonly slotBytes: number } | { readonly ok: false; readonly code: string; readonly message: string } {
  if (identifier.length === 0) {
    return {
      ok: false,
      code: "darwin-bad-ident",
      message: "Mach-O code-signature identifier must be non-empty",
    };
  }
  const utf8Len = Buffer.byteLength(identifier, "utf8");
  if (utf8Len > DARWIN_MAX_CODESIG_IDENT_BYTES) {
    return {
      ok: false,
      code: "darwin-bad-ident",
      message: `Mach-O code-signature identifier (${String(utf8Len)} B) exceeds ${String(DARWIN_MAX_CODESIG_IDENT_BYTES)}-byte limit`,
    };
  }
  for (let i = 0; i < identifier.length; i++) {
    const ch = identifier.charCodeAt(i);
    if (ch < 0x20 || ch === 0x7f) {
      return {
        ok: false,
        code: "darwin-bad-ident",
        message: `Mach-O code-signature identifier contains disallowed control/NUL byte 0x${ch.toString(16)}`,
      };
    }
  }
  const identBytes = Buffer.from(identifier + "\0", "utf8");
  const nCodeSlots = Math.ceil(imageLength / CS_PAGE_SIZE_BYTES);
  const sbLength = CS_HEADER_BYTES + identBytes.length + nCodeSlots * 32;
  const slotBytes = codeSigSlotBytes ?? deriveDarwinCodeSigBytes(imageLength, utf8Len);
  if (sbLength > slotBytes) {
    return {
      ok: false,
      code: "darwin-codesig-overflow",
      message: `code signature (${String(sbLength)} B) exceeds ${String(slotBytes)} B __LINKEDIT slot`,
    };
  }
  return { ok: true, identBytes, slotBytes };
}

/**
 * Pure-TypeScript Mach-O `LC_CODE_SIGNATURE` SuperBlob builder (`CS_ADHOC | CS_RUNTIME`,
 * SHA-256 16 KiB Apple Silicon page hashes, `version = 0x20500` with `runtime = 14.0.0`,
 * zero external `codesign` tool).
 *
 * Output is padded to dynamically derived `codeSigBytes` (`1,024 B` for `xplat-112k-v1`,
 * `3,072 B` for `xplat-large-v1`).
 */
export function buildDarwinCodeSignature(
  imageBeforeSig: Uint8Array,
  identifier: string = "zero",
  execSegLimit: number = DARWIN_ARM64_LAYOUT.textSize,
  codeSigSlotBytes?: number,
): Uint8Array {
  const checked = validateDarwinCodeSignIdentifier(identifier, imageBeforeSig.length, codeSigSlotBytes);
  if (!checked.ok) {
    throw new Error(`${checked.code}: ${checked.message}`);
  }
  const identBytes = checked.identBytes;
  const nCodeSlots = Math.ceil(imageBeforeSig.length / CS_PAGE_SIZE_BYTES);
  // CodeDirectory v0x20500 (`CS_SUPPORTSRUNTIME`) header is 96 B (includes `runtime` + `preEncryptOffset`).
  const cdHeaderSize = 96;
  const identOffset = cdHeaderSize;
  const hashOffset = identOffset + identBytes.length;
  const cdLength = hashOffset + nCodeSlots * 32;
  const sbLength = 12 + 8 + cdLength;

  const out = new Uint8Array(checked.slotBytes);
  const view = new DataView(out.buffer);

  // SuperBlob header (12 B) + 1 BlobIndex entry (8 B)
  view.setUint32(0, CSMAGIC_EMBEDDED_SIGNATURE, false);
  view.setUint32(4, sbLength, false);
  view.setUint32(8, 1, false); // count
  view.setUint32(12, 0, false); // CSSLOT_CODEDIRECTORY
  view.setUint32(16, 20, false); // offset of CodeDirectory

  // CodeDirectory v0x20500 (96 B big-endian header) at byte 20
  const cdBase = 20;
  view.setUint32(cdBase + 0, CSMAGIC_CODEDIRECTORY, false);
  view.setUint32(cdBase + 4, cdLength, false);
  view.setUint32(cdBase + 8, CS_CODEDIRECTORY_VERSION, false);
  view.setUint32(cdBase + 12, CS_FLAGS_ADHOC_RUNTIME, false);
  view.setUint32(cdBase + 16, hashOffset, false);
  view.setUint32(cdBase + 20, identOffset, false);
  view.setUint32(cdBase + 24, 0, false); // nSpecialSlots
  view.setUint32(cdBase + 28, nCodeSlots, false);
  view.setUint32(cdBase + 32, imageBeforeSig.length, false); // codeLimit
  out[cdBase + 36] = 32; // hashSize
  out[cdBase + 37] = CS_HASHTYPE_SHA256;
  out[cdBase + 38] = 0; // platform
  out[cdBase + 39] = CS_PAGE_SIZE_SHIFT;
  view.setUint32(cdBase + 40, 0, false); // spare2
  view.setUint32(cdBase + 44, 0, false); // scatterOffset
  view.setUint32(cdBase + 48, 0, false); // teamOffset
  view.setUint32(cdBase + 52, 0, false); // spare3
  writeU64BE(view, cdBase + 56, 0); // codeLimit64
  writeU64BE(view, cdBase + 64, 0); // execSegBase
  writeU64BE(view, cdBase + 72, execSegLimit); // execSegLimit
  writeU64BE(view, cdBase + 80, CS_EXECSEG_MAIN_BINARY); // execSegFlags
  view.setUint32(cdBase + 88, CS_RUNTIME_VERSION_14_0, false); // runtime (14.0.0)
  view.setUint32(cdBase + 92, 0, false); // preEncryptOffset

  out.set(identBytes, cdBase + identOffset);

  let hashPos = cdBase + hashOffset;
  for (let p = 0; p < nCodeSlots; p++) {
    const start = p * CS_PAGE_SIZE_BYTES;
    const end = Math.min(start + CS_PAGE_SIZE_BYTES, imageBeforeSig.length);
    const digest = createHash("sha256").update(imageBeforeSig.subarray(start, end)).digest();
    out.set(digest, hashPos);
    hashPos += 32;
  }

  return out;
}

type DarwinArm64ContainerLayout = typeof DARWIN_ARM64_LAYOUT | typeof DARWIN_ARM64_LARGE_LAYOUT;

function buildMachOHeaderAndLoadCommands(
  layout: DarwinArm64ContainerLayout,
  layoutId: PortableLayoutId,
  codeSigBytes: number,
  stackSizeBytes: number,
): Uint8Array {
  const base = layout.baseVa;
  const linkeditVmSize = Math.ceil(codeSigBytes / 0x4000) * 0x4000;
  const cmds: Uint8Array[] = [
    encodeSegment64("__PAGEZERO", 0, base, 0, 0, 0, 0),
    encodeSegment64("__TEXT", base, layout.textSize, 0, layout.textSize, 5, 5, [
      encodeSection64(
        "__text",
        "__TEXT",
        base + layout.shimBaseVa,
        layout.textSize - layout.shimBaseVa,
        layout.shimBaseVa,
        4,
        0x80000400,
      ),
    ]),
    encodeSegment64(
      "__RODATA",
      base + layout.rodataVa,
      layout.rodataBytes,
      layout.rodataVa,
      layout.rodataBytes,
      1,
      1,
      [
        encodeSection64(
          "__const",
          "__RODATA",
          base + layout.rodataVa,
          layout.rodataBytes,
          layout.rodataVa,
          4,
          0,
        ),
      ],
    ),
    encodeSegment64(
      "__DATA_CTX",
      base + layout.contextVa,
      layout.contextBytes,
      0,
      0,
      3,
      3,
      [
        encodeSection64(
          "__bss",
          "__DATA_CTX",
          base + layout.contextVa,
          layout.contextBytes,
          0,
          14,
          1, // S_ZEROFILL
        ),
      ],
    ),
    encodeSegment64(
      "__DATA_SHIM",
      base + layout.shimDataVa,
      layout.shimDataBytes,
      0,
      0,
      3,
      3,
      [
        encodeSection64(
          "__bss",
          "__DATA_SHIM",
          base + layout.shimDataVa,
          layout.shimDataBytes,
          0,
          14,
          1, // S_ZEROFILL
        ),
      ],
    ),
    encodeSegment64(
      "__DATA_SCRATCH",
      base + layout.scratchVa,
      layout.scratchBytes,
      0,
      0,
      3,
      3,
      [
        encodeSection64(
          "__bss",
          "__DATA_SCRATCH",
          base + layout.scratchVa,
          layout.scratchBytes,
          0,
          14,
          1, // S_ZEROFILL
        ),
      ],
    ),
    encodeSegment64(
      "__LINKEDIT",
      base + layout.linkeditVa,
      linkeditVmSize,
      layout.codeLimit,
      codeSigBytes,
      1,
      1,
    ),
    encodeLcSymtab(),
    encodeLcDysymtab(),
    encodeDylinker("/usr/lib/dyld"),
    encodeLcUuid(layoutId),
    encodeBuildVersion(),
    encodeLcMain(layout.shimBaseVa, stackSizeBytes),
    encodeDylib("/usr/lib/libSystem.B.dylib"),
    encodeLcCodeSignature(layout.codeLimit, codeSigBytes),
  ];

  let sizeofcmds = 0;
  for (let i = 0; i < cmds.length; i++) sizeofcmds += cmds[i]!.length;

  const out = new Uint8Array(32 + sizeofcmds);
  const view = new DataView(out.buffer);
  view.setUint32(0, MH_MAGIC_64, true);
  view.setUint32(4, CPU_TYPE_ARM64, true);
  view.setUint32(8, 0, true); // CPU_SUBTYPE_ARM64_ALL
  view.setUint32(12, MH_EXECUTE, true);
  view.setUint32(16, cmds.length, true);
  view.setUint32(20, sizeofcmds, true);
  view.setUint32(24, MH_FLAGS_PORTABLE, true);
  view.setUint32(28, 0, true);

  let pos = 32;
  for (let i = 0; i < cmds.length; i++) {
    out.set(cmds[i]!, pos);
    pos += cmds[i]!.length;
  }
  return out;
}

function validateByteArray(
  input: readonly number[],
  code: string,
  label: string,
): { readonly ok: true; readonly bytes: Uint8Array; readonly numbers: number[] } | PackDarwinArm64Failure {
  const bytes = new Uint8Array(input.length);
  const numbers: number[] = new Array(input.length);
  for (let i = 0; i < input.length; i++) {
    const b = input[i]!;
    if (!Number.isInteger(b) || b < 0 || b > 255) {
      return {
        ok: false,
        code,
        offset: i,
        message: `${label} element at offset 0x${i.toString(16)} is not an integer in 0..255`,
      };
    }
    bytes[i] = b;
    numbers[i] = b;
  }
  return { ok: true, bytes, numbers };
}

/**
 * Stamps a verified OS-free `arch-aarch64` core into the fixed 115,712-byte `darwin-aarch64`
 * Mach-O PIE container with pure-TS `LC_CODE_SIGNATURE` (`CS_ADHOC | CS_RUNTIME`).
 */
export function packDarwinArm64PortableMachO(opts: PackDarwinArm64Options): PackDarwinArm64Result {
  const layoutRes = resolvePortableLayout(opts.layout);
  if (!layoutRes.ok) {
    return { ok: false, code: layoutRes.code, offset: 0, message: layoutRes.message };
  }
  const isLarge = layoutRes.id === PORTABLE_LAYOUT_LARGE_V1;
  const layout: DarwinArm64ContainerLayout = isLarge ? DARWIN_ARM64_LARGE_LAYOUT : DARWIN_ARM64_LAYOUT;

  const cpuRes = resolvePortableCpuLevel("aarch64", opts.cpuLevel);
  if (!cpuRes.ok) {
    return { ok: false, code: cpuRes.code, offset: 0, message: cpuRes.message };
  }

  const maxStackBytes = opts.maxStackBytes ?? MAX_PORTABLE_STACK_BYTES;
  if (
    !Number.isInteger(maxStackBytes) ||
    maxStackBytes < 0 ||
    maxStackBytes > MAX_PROBED_PORTABLE_STACK_BYTES
  ) {
    return {
      ok: false,
      code: "core-stack-ceiling-invalid",
      offset: 0,
      message: `maxStackBytes must be an integer in [0, ${String(MAX_PROBED_PORTABLE_STACK_BYTES)}]`,
    };
  }

  const rodataInput = opts.rodataBytes ?? [];
  const ident = opts.codeSigIdentifier ?? "zero";
  const identCheck = validateDarwinCodeSignIdentifier(ident, layout.codeLimit);
  if (!identCheck.ok) {
    return { ok: false, code: identCheck.code, offset: 0, message: identCheck.message };
  }
  const codeSigBytes = identCheck.slotBytes;

  if (opts.coreBytes.length === 0) {
    return { ok: false, code: "core-empty", offset: 0, message: "coreBytes must not be empty" };
  }
  if (opts.coreBytes.length > layout.coreMaxBytes) {
    return {
      ok: false,
      code: "core-too-large",
      offset: 0,
      message: `coreBytes (${String(opts.coreBytes.length)} B) exceeds ${String(layout.coreMaxBytes)} B region`,
    };
  }
  if (rodataInput.length > layout.rodataBytes) {
    return {
      ok: false,
      code: "rodata-too-large",
      offset: 0,
      message: `rodataBytes (${String(rodataInput.length)} B) exceeds ${String(layout.rodataBytes)} B region`,
    };
  }

  const coreValidated = validateByteArray(opts.coreBytes, "core-invalid-byte", "coreBytes");
  if (!coreValidated.ok) {
    return coreValidated;
  }
  const rodataValidated = validateByteArray(rodataInput, "rodata-invalid-byte", "rodataBytes");
  if (!rodataValidated.ok) {
    return rodataValidated;
  }
  const coreBuf = coreValidated.bytes;
  const rodataBuf = rodataValidated.bytes;

  const slotRes = resolveAllowedHostSlots(opts.allowedHostSlots);
  if (!slotRes.ok) {
    return { ok: false, code: slotRes.code, offset: 0, message: slotRes.message };
  }

  // Mandatory Phase 2 core + Phase 3 write-safety proof on the exact bytes to be emitted!
  const verifyOpts = {
    isa: "aarch64" as const,
    bytes: coreValidated.numbers,
    allowedHostSlots: opts.allowedHostSlots,
    entryMode: "core-program" as const,
    maxStackBytes,
    cpuLevel: cpuRes.portableLevel,
    layout: layoutRes.id,
    ...(opts.rodataBytes !== undefined && opts.rodataBytes.length > 0 ? { rodataBytes: opts.rodataBytes } : {}),
    deferCalleeSpillCheck: true,
  };
  const coreRes = verifyCore(verifyOpts);
  if (!coreRes.ok) {
    return { ok: false, code: coreRes.code, offset: coreRes.offset, message: coreRes.message };
  }
  const ws = verifyWriteSafety(verifyOpts);
  if (!ws.ok) {
    return { ok: false, code: ws.code, offset: ws.offset, message: ws.message };
  }

  const enabledIndices = new Set<number>();
  for (let i = 0; i < slotRes.slots.length; i++) enabledIndices.add(slotRes.slots[i]!.index);
  // Include tail-branch targets when alias slots are enabled (`host_dir_close -> host_close`, `host_clock_wall_ns -> host_clock_mono_ns`).
  const needThunkBody = new Set<number>(enabledIndices);
  if (needThunkBody.has(17)) needThunkBody.add(3);
  if (needThunkBody.has(7)) needThunkBody.add(6);

  // Reserve explicit main-thread stack via LC_MAIN.stacksize when opting into > 192 KiB probed stack.
  const stackSizeHeader =
    maxStackBytes > MAX_PORTABLE_STACK_BYTES
      ? Math.ceil((coreRes.maxStackBytes + 0x10000) / 0x10000) * 0x10000
      : 0;

  const totalFileBytes = layout.codeLimit + codeSigBytes;
  const image = new Uint8Array(totalFileBytes);

  // Fill executable __TEXT[0x1000..textSize) with AArch64 `brk #0` (0xd4200000) trap padding.
  const view = new DataView(image.buffer);
  for (let off: number = layout.shimBaseVa; off < layout.textSize; off += 4) {
    view.setUint32(off, 0xd4200000, true);
  }

  // 1. Mach-O header + load commands at 0x0000..0x0FFF.
  const hdr = buildMachOHeaderAndLoadCommands(layout, layoutRes.id, codeSigBytes, stackSizeHeader);
  if (hdr.length > layout.shimBaseVa) {
    return { ok: false, code: "darwin-header-overflow", offset: 0, message: "Mach-O load commands exceed 4 KiB header" };
  }
  image.set(hdr, 0);

  // 2. Audited Darwin AArch64 pass-through host shim chunks at 0x1000..0x1FFF (disabled slot thunks stay brk #0!).
  const shimChunks = darwinArm64ShimChunksForLayout(isLarge);
  const shimHasher = createHash("sha256");
  for (let i = 0; i < shimChunks.length; i++) {
    const chunk = shimChunks[i]!;
    const bytes = parseDarwinShimChunkBytes(chunk);
    shimHasher.update(chunk.name + "\0");
    shimHasher.update(Uint8Array.from(bytes));
    if (chunk.slotIndex >= 0 && !needThunkBody.has(chunk.slotIndex)) {
      continue;
    }
    image.set(bytes, chunk.va);
  }
  const shimBundleDigest = "sha256:" + shimHasher.digest("hex");

  // 3. 64-slot trampoline table at 0x3C00..0x3FFF (enabled slots branch to thunk; disabled = brk #0).
  const tramps = buildDarwinArm64Trampolines(enabledIndices);
  image.set(tramps, layout.trampolineBaseVa);

  // 4. Verified OS-free `arch-aarch64` core at 0x4000.
  image.set(coreBuf, layout.coreVa);

  // 5. Immutable `core_rodata` at layout.rodataVa.
  if (rodataBuf.length > 0) {
    image.set(rodataBuf, layout.rodataVa);
  }

  // 6. Pure-TS ad-hoc `LC_CODE_SIGNATURE` (`CS_ADHOC | CS_RUNTIME`) at layout.codeLimit.
  const sig = buildDarwinCodeSignature(
    image.subarray(0, layout.codeLimit),
    ident,
    layout.textSize,
    codeSigBytes,
  );
  image.set(sig, layout.codeLimit);

  const coreSha256 = sha256Prefixed(coreBuf);
  const rodataSha256 = sha256Prefixed(rodataBuf);
  const imageSha256 = sha256Prefixed(image);
  const templateDigest = sha256Prefixed(hdr);

  const verifiedSubjectSha256 = computeVerifiedSubjectDigest({
    isa: "aarch64",
    cpu_level: cpuRes.portableLevel,
    entry_mode: "core-program",
    core_sha256: coreSha256,
    rodata_sha256: rodataSha256,
    relative_layout_id: layoutRes.id,
    allowed_host_slots: slotRes.canonicalNames,
    max_stack_bytes: coreRes.maxStackBytes,
    host_abi_summary_digest: computeHostAbiSummaryDigest(),
    verifier_version: "xplat-v1",
  });

  const receipt: PortableReceipt = {
    schema: PORTABLE_RECEIPT_SCHEMA,
    target: "darwin-aarch64",
    isa: "aarch64",
    verified_subject_digest: verifiedSubjectSha256,
    core_sha256: coreSha256,
    rodata_sha256: rodataSha256,
    write_safety: "proved-in-bounds",
    load_safety: "proved-in-bounds",
    memory_spatial: "reads-and-stores",
    os_boundary: "host-table-only",
    launcher_policy: "macos-non-admin",
    template_digest: templateDigest,
    shim_bundle_digest: shimBundleDigest,
    signing_profile: "macos-adhoc-hardened",
    image_sha256: imageSha256,
    allowed_host_slots: slotRes.canonicalNames,
  };

  const receiptCheck = validatePortableReceipt(receipt);
  if (!receiptCheck.ok) {
    return { ok: false, code: receiptCheck.code, offset: 0, message: receiptCheck.message };
  }

  return {
    ok: true,
    image,
    imageSha256,
    verifiedSubjectSha256,
    coreSha256,
    rodataSha256,
    receipt,
    storesChecked: ws.storesChecked,
    hostBuffersChecked: ws.hostBuffersChecked,
  };
}

/**
 * Re-derives the entire 115,712-byte `darwin-aarch64` Mach-O (including every SHA-256 code-signature
 * page hash) byte-for-byte from `(coreBytes, rodataBytes, allowedHostSlots)` and fails closed on
 * any 1-byte tamper anywhere in the image.
 */
export function verifyDarwinArm64MachORederivation(
  candidateImage: Uint8Array,
  opts: PackDarwinArm64Options,
): RederivationCheckResult {
  const packed = packDarwinArm64PortableMachO(opts);
  if (!packed.ok) {
    return { ok: false, code: packed.code, mismatchOffset: packed.offset, message: packed.message };
  }
  if (candidateImage.length !== packed.image.length) {
    return {
      ok: false,
      code: "rederivation-size-mismatch",
      mismatchOffset: Math.min(candidateImage.length, packed.image.length),
      message: `image length ${String(candidateImage.length)} B != expected ${String(packed.image.length)} B`,
    };
  }
  for (let i = 0; i < packed.image.length; i++) {
    if (candidateImage[i] !== packed.image[i]) {
      return {
        ok: false,
        code: "rederivation-byte-mismatch",
        mismatchOffset: i,
        message: `tampered byte at offset 0x${i.toString(16)} (got 0x${candidateImage[i]!.toString(16)}, expected 0x${packed.image[i]!.toString(16)})`,
      };
    }
  }
  return { ok: true, imageSha256: packed.imageSha256 };
}
