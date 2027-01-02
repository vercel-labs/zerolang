/**
 * Pure-TypeScript `darwin-x86_64` 112 KiB Mach-O portable packer, ad-hoc `LC_CODE_SIGNATURE`
 * generator (`CS_ADHOC | CS_RUNTIME`, 4 KiB x86-64 code pages, zero `codesign` binary), and
 * fail-closed byte-for-byte re-derivation verifier.
 *
 * Strictly zero code generation: stamps pre-verified OS-free `arch-x86_64` core bytes,
 * immutable `core_rodata`, verbatim audited Darwin x86-64 shim chunks, and the 64-slot
 * trampoline table (`0xCC` traps on disabled/reserved slots) into a deterministic
 * 116,736-byte Mach-O 64-bit PIE executable (`CPU_TYPE_X86_64`, `CPU_SUBTYPE_X86_64_ALL`).
 */
import { createHash } from "node:crypto";

import {
  DARWIN_X64_CPU_GATE_VA,
  DARWIN_X64_LARGE_LAYOUT,
  DARWIN_X64_LAYOUT,
  DARWIN_X64_MAX_THUNK_BYTES,
  DARWIN_X64_MAX_TOTAL_SHIM_BYTES,
  buildDarwinX64Trampolines,
  darwinX64ShimChunksForLayout,
  measureDarwinX64ShimStats,
  parseDarwinX64CpuGateBytes,
  parseDarwinX64ShimChunkBytes,
} from "./darwin-x64-shim.ts";
import { computeHostAbiSummaryDigest, resolveAllowedHostSlots, resolvePortableLayout } from "./host-abi.ts";
import { DARWIN_MAX_CODESIG_IDENT_BYTES } from "./pack-darwin.ts";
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
const CPU_TYPE_X86_64 = 0x01000007;
const CPU_SUBTYPE_X86_64_ALL = 3;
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
const CS_CODEDIRECTORY_VERSION = 0x20500;
const CS_FLAGS_ADHOC_RUNTIME = 0x00010002;
const CS_HASHTYPE_SHA256 = 2;
/** Intel macOS native 4 KiB code-signature pages (`1 << 12 = 4096`). */
const CS_PAGE_SIZE_SHIFT_X64 = 12;
const CS_PAGE_SIZE_BYTES_X64 = 1 << CS_PAGE_SIZE_SHIFT_X64;
const CS_EXECSEG_MAIN_BINARY = 1;
const CS_RUNTIME_VERSION_14_0 = 0x000e0000;
const CS_HEADER_BYTES = 12 + 8 + 96;

/**
 * Dynamically derives the deterministic `__LINKEDIT` `LC_CODE_SIGNATURE` slot size for
 * `darwin-x86_64` (4 KiB code pages), rounded up to 1,024 B (floor `2,048 B` so `xplat-112k-v1`
 * stays 116,736 B bit-identical).
 */
export function deriveDarwinX64CodeSigBytes(
  signedImageBytes: number,
  identUtf8Bytes: number = DARWIN_MAX_CODESIG_IDENT_BYTES,
): number {
  const nCodeSlots = Math.ceil(signedImageBytes / CS_PAGE_SIZE_BYTES_X64);
  const maxIdentBytes = Math.min(Math.max(identUtf8Bytes, 1), DARWIN_MAX_CODESIG_IDENT_BYTES) + 1;
  const needed = nCodeSlots * 32 + CS_HEADER_BYTES + maxIdentBytes;
  const rounded = Math.ceil(needed / 1024) * 1024;
  return Math.max(DARWIN_X64_LAYOUT.codeSigBytes, rounded);
}

export type PackDarwinX64Options = {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1`). */
  readonly layout?: string;
  readonly cpuLevel?: string;
  /** Opt-in stack ceiling (default 192 KiB; up to 2 MiB with probed stack + `LC_MAIN.stacksize`). */
  readonly maxStackBytes?: number;
  /** CodeDirectory identifier string (default `"zero"`, 1..255 UTF-8 bytes, no NUL/control bytes). */
  readonly codeSigIdentifier?: string;
};

export type PackDarwinX64Success = {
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

export type PackDarwinX64Failure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type PackDarwinX64Result = PackDarwinX64Success | PackDarwinX64Failure;

export type DarwinX64RederivationResult =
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
  view.setUint32(12, 2, true);
  view.setUint32(16, 0x05470000, true);
  view.setUint32(20, 0x00010000, true);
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
  view.setUint32(20, 0, true);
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
  return buf;
}

function encodeLcDysymtab(): Uint8Array {
  const buf = new Uint8Array(80);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_DYSYMTAB, true);
  view.setUint32(4, 80, true);
  return buf;
}

function encodeLcUuid(layoutId: PortableLayoutId = PORTABLE_LAYOUT_112K_V1): Uint8Array {
  const buf = new Uint8Array(24);
  const view = new DataView(buf.buffer);
  view.setUint32(0, LC_UUID, true);
  view.setUint32(4, 24, true);
  const digest = createHash("sha256").update("zerolang/darwin-x86_64/" + layoutId).digest();
  for (let i = 0; i < 16; i++) buf[8 + i] = digest[i]!;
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

function validateDarwinX64CodeSignIdentifier(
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
  const nCodeSlots = Math.ceil(imageLength / CS_PAGE_SIZE_BYTES_X64);
  const sbLength = CS_HEADER_BYTES + identBytes.length + nCodeSlots * 32;
  const slotBytes = codeSigSlotBytes ?? deriveDarwinX64CodeSigBytes(imageLength, utf8Len);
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
 * Pure-TypeScript Mach-O `LC_CODE_SIGNATURE` SuperBlob builder for `darwin-x86_64`
 * (`CS_ADHOC | CS_RUNTIME`, SHA-256 4 KiB x86-64 page hashes, `version = 0x20500`, padded to
 * dynamically derived `codeSigBytes`).
 */
export function buildDarwinX64CodeSignature(
  imageBeforeSig: Uint8Array,
  identifier: string = "zero",
  execSegLimit: number = DARWIN_X64_LAYOUT.textSize,
  codeSigSlotBytes?: number,
): Uint8Array {
  const checked = validateDarwinX64CodeSignIdentifier(identifier, imageBeforeSig.length, codeSigSlotBytes);
  if (!checked.ok) {
    throw new Error(`${checked.code}: ${checked.message}`);
  }
  const identBytes = checked.identBytes;
  const nCodeSlots = Math.ceil(imageBeforeSig.length / CS_PAGE_SIZE_BYTES_X64);
  const cdHeaderSize = 96;
  const identOffset = cdHeaderSize;
  const hashOffset = identOffset + identBytes.length;
  const cdLength = hashOffset + nCodeSlots * 32;
  const sbLength = 12 + 8 + cdLength;

  const out = new Uint8Array(checked.slotBytes);
  const view = new DataView(out.buffer);

  view.setUint32(0, CSMAGIC_EMBEDDED_SIGNATURE, false);
  view.setUint32(4, sbLength, false);
  view.setUint32(8, 1, false);
  view.setUint32(12, 0, false);
  view.setUint32(16, 20, false);

  const cdBase = 20;
  view.setUint32(cdBase + 0, CSMAGIC_CODEDIRECTORY, false);
  view.setUint32(cdBase + 4, cdLength, false);
  view.setUint32(cdBase + 8, CS_CODEDIRECTORY_VERSION, false);
  view.setUint32(cdBase + 12, CS_FLAGS_ADHOC_RUNTIME, false);
  view.setUint32(cdBase + 16, hashOffset, false);
  view.setUint32(cdBase + 20, identOffset, false);
  view.setUint32(cdBase + 24, 0, false);
  view.setUint32(cdBase + 28, nCodeSlots, false);
  view.setUint32(cdBase + 32, imageBeforeSig.length, false);
  out[cdBase + 36] = 32;
  out[cdBase + 37] = CS_HASHTYPE_SHA256;
  out[cdBase + 38] = 0;
  out[cdBase + 39] = CS_PAGE_SIZE_SHIFT_X64;
  view.setUint32(cdBase + 40, 0, false);
  view.setUint32(cdBase + 44, 0, false);
  view.setUint32(cdBase + 48, 0, false);
  view.setUint32(cdBase + 52, 0, false);
  writeU64BE(view, cdBase + 56, 0);
  writeU64BE(view, cdBase + 64, 0);
  writeU64BE(view, cdBase + 72, execSegLimit);
  writeU64BE(view, cdBase + 80, CS_EXECSEG_MAIN_BINARY);
  view.setUint32(cdBase + 88, CS_RUNTIME_VERSION_14_0, false);
  view.setUint32(cdBase + 92, 0, false);

  out.set(identBytes, cdBase + identOffset);

  let hashPos = cdBase + hashOffset;
  for (let p = 0; p < nCodeSlots; p++) {
    const start = p * CS_PAGE_SIZE_BYTES_X64;
    const end = Math.min(start + CS_PAGE_SIZE_BYTES_X64, imageBeforeSig.length);
    const digest = createHash("sha256").update(imageBeforeSig.subarray(start, end)).digest();
    out.set(digest, hashPos);
    hashPos += 32;
  }

  return out;
}

type DarwinX64ContainerLayout = typeof DARWIN_X64_LAYOUT | typeof DARWIN_X64_LARGE_LAYOUT;

function buildDarwinX64MachOHeader(
  layout: DarwinX64ContainerLayout,
  layoutId: PortableLayoutId,
  entryOffset: number,
  codeSigBytes: number,
  stackSizeBytes: number,
): Uint8Array {
  const base = layout.baseVa;
  const linkeditVmSize = Math.ceil(codeSigBytes / 0x1000) * 0x1000;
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
          12,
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
          12,
          1,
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
          12,
          1,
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
    encodeLcMain(entryOffset, stackSizeBytes),
    encodeDylib("/usr/lib/libSystem.B.dylib"),
    encodeLcCodeSignature(layout.codeLimit, codeSigBytes),
  ];

  let sizeofcmds = 0;
  for (let i = 0; i < cmds.length; i++) sizeofcmds += cmds[i]!.length;

  const out = new Uint8Array(DARWIN_X64_LAYOUT.shimBaseVa);
  const view = new DataView(out.buffer);
  view.setUint32(0, MH_MAGIC_64, true);
  view.setUint32(4, CPU_TYPE_X86_64, true);
  view.setUint32(8, CPU_SUBTYPE_X86_64_ALL, true);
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
): { readonly ok: true; readonly bytes: Uint8Array; readonly numbers: number[] } | PackDarwinX64Failure {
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
 * Stamps a verified OS-free `arch-x86_64` core into the fixed 116,736-byte `darwin-x86_64`
 * Mach-O PIE container with pure-TS `LC_CODE_SIGNATURE` (`CS_ADHOC | CS_RUNTIME`).
 */
export function packDarwinX64PortableMachO(opts: PackDarwinX64Options): PackDarwinX64Result {
  const layoutRes = resolvePortableLayout(opts.layout);
  if (!layoutRes.ok) {
    return { ok: false, code: layoutRes.code, offset: 0, message: layoutRes.message };
  }
  const isLarge = layoutRes.id === PORTABLE_LAYOUT_LARGE_V1;
  const layout: DarwinX64ContainerLayout = isLarge ? DARWIN_X64_LARGE_LAYOUT : DARWIN_X64_LAYOUT;

  const cpuRes = resolvePortableCpuLevel("x86_64", opts.cpuLevel);
  if (!cpuRes.ok) {
    return { ok: false, code: cpuRes.code, offset: 0, message: cpuRes.message };
  }
  const requestedCpuLevel = cpuRes.portableLevel;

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

  const ident = opts.codeSigIdentifier ?? "zero";
  const identCheck = validateDarwinX64CodeSignIdentifier(ident, layout.codeLimit);
  if (!identCheck.ok) {
    return { ok: false, code: identCheck.code, offset: 0, message: identCheck.message };
  }
  const codeSigBytes = identCheck.slotBytes;

  const rodataInput = opts.rodataBytes ?? [];
  if (opts.coreBytes.length === 0) {
    return { ok: false, code: "darwin-core-empty", offset: 0, message: "coreBytes must not be empty" };
  }
  if (opts.coreBytes.length > layout.coreMaxBytes) {
    return {
      ok: false,
      code: "darwin-core-too-large",
      offset: 0,
      message: `coreBytes (${String(opts.coreBytes.length)} B) exceeds ${String(layout.coreMaxBytes)} B`,
    };
  }
  if (rodataInput.length > layout.rodataBytes) {
    return {
      ok: false,
      code: "darwin-rodata-too-large",
      offset: 0,
      message: `rodataBytes (${String(rodataInput.length)} B) exceeds ${String(layout.rodataBytes)} B`,
    };
  }

  const coreValidated = validateByteArray(opts.coreBytes, "darwin-core-invalid-byte", "coreBytes");
  if (!coreValidated.ok) return coreValidated;
  const rodataValidated = validateByteArray(rodataInput, "darwin-rodata-invalid-byte", "rodataBytes");
  if (!rodataValidated.ok) return rodataValidated;
  const coreBuf = coreValidated.bytes;
  const rodataBuf = rodataValidated.bytes;

  const shimChunks = darwinX64ShimChunksForLayout(isLarge);
  const shimStats = measureDarwinX64ShimStats(shimChunks);
  if (
    shimStats.maxThunkBytes > DARWIN_X64_MAX_THUNK_BYTES ||
    shimStats.totalAuditedBytes > DARWIN_X64_MAX_TOTAL_SHIM_BYTES
  ) {
    return {
      ok: false,
      code: "shim-budget-exceeded",
      offset: 0,
      message: `Darwin x86-64 shim exceeds audited byte ceiling (total=${String(shimStats.totalAuditedBytes)}, maxThunk=${String(shimStats.maxThunkBytes)})`,
    };
  }

  const slotRes = resolveAllowedHostSlots(opts.allowedHostSlots);
  if (!slotRes.ok) {
    return { ok: false, code: slotRes.code, offset: 0, message: slotRes.message };
  }
  const enabledSlots = new Set<number>();
  for (let i = 0; i < slotRes.slots.length; i++) enabledSlots.add(slotRes.slots[i]!.index);
  const needThunkBody = new Set<number>(enabledSlots);
  if (enabledSlots.has(17)) needThunkBody.add(3);

  const verifyOpts = {
    isa: "x86_64" as const,
    bytes: coreValidated.numbers,
    allowedHostSlots: opts.allowedHostSlots,
    entryMode: "core-program" as const,
    maxStackBytes,
    cpuLevel: requestedCpuLevel,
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

  const cpuGateBytes = parseDarwinX64CpuGateBytes(requestedCpuLevel);
  const entryOffset = cpuGateBytes !== null ? DARWIN_X64_CPU_GATE_VA : layout.shimBaseVa;
  const stackSizeHeader =
    maxStackBytes > MAX_PORTABLE_STACK_BYTES
      ? Math.ceil((coreRes.maxStackBytes + 0x10000) / 0x10000) * 0x10000
      : 0;

  const totalFileBytes = layout.codeLimit + codeSigBytes;
  const image = new Uint8Array(totalFileBytes);
  // Fill RX text region (0x1000..rodataVa) with `int3` (0xCC) trap padding.
  image.fill(0xcc, layout.shimBaseVa, layout.rodataVa);

  // 1. Mach-O 64-bit header + load commands at 0x0000..0x0FFF.
  const hdr = buildDarwinX64MachOHeader(layout, layoutRes.id, entryOffset, codeSigBytes, stackSizeHeader);
  image.set(hdr, 0);

  // 2. Audited verbatim Darwin x86-64 shim chunks inside 0x1000..0x1FFF.
  const shimHash = createHash("sha256");
  for (let i = 0; i < shimChunks.length; i++) {
    const chunk = shimChunks[i]!;
    if (chunk.slotIndex >= 0 && !needThunkBody.has(chunk.slotIndex)) continue;
    const chunkBytes = parseDarwinX64ShimChunkBytes(chunk);
    for (let j = 0; j < chunkBytes.length; j++) {
      image[chunk.va + j] = chunkBytes[j]!;
    }
    shimHash.update(Uint8Array.from(chunkBytes));
  }
  if (cpuGateBytes !== null) {
    for (let j = 0; j < cpuGateBytes.length; j++) {
      image[DARWIN_X64_CPU_GATE_VA + j] = cpuGateBytes[j]!;
    }
    shimHash.update(Uint8Array.from(cpuGateBytes));
  }

  // 3. 64-slot trampoline table at 0x3C00..0x3FFF.
  const tramps = buildDarwinX64Trampolines(enabledSlots);
  image.set(tramps, layout.trampolineBaseVa);

  // 4. Verified OS-free `arch-x86_64` core at 0x4000.
  image.set(coreBuf, layout.coreVa);

  // 5. Immutable `core_rodata` at layout.rodataVa.
  if (rodataBuf.length > 0) {
    image.set(rodataBuf, layout.rodataVa);
  }

  // 6. Pure-TS ad-hoc `LC_CODE_SIGNATURE` (`CS_ADHOC | CS_RUNTIME`) at layout.codeLimit.
  const sig = buildDarwinX64CodeSignature(
    image.subarray(0, layout.codeLimit),
    ident,
    layout.textSize,
    codeSigBytes,
  );
  image.set(sig, layout.codeLimit);

  const coreSha256 = sha256Prefixed(coreBuf);
  const rodataSha256 = sha256Prefixed(rodataBuf);
  const imageSha256 = sha256Prefixed(image);
  const shimBundleDigest = "sha256:" + shimHash.digest("hex");
  const templateDigest = sha256Prefixed(hdr);

  const verifiedSubjectSha256 = computeVerifiedSubjectDigest({
    isa: "x86_64",
    cpu_level: requestedCpuLevel,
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
    target: "darwin-x86_64",
    isa: "x86_64",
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
 * Re-derives the entire 116,736-byte `darwin-x86_64` Mach-O (including every 4 KiB SHA-256
 * code-signature page hash) byte-for-byte from `(coreBytes, rodataBytes, allowedHostSlots)`.
 */
export function verifyDarwinX64MachORederivation(
  candidateImage: Uint8Array,
  opts: PackDarwinX64Options,
): DarwinX64RederivationResult {
  const packed = packDarwinX64PortableMachO(opts);
  if (!packed.ok) {
    return { ok: false, code: packed.code, mismatchOffset: packed.offset, message: packed.message };
  }
  if (candidateImage.length !== packed.image.length) {
    return {
      ok: false,
      code: "darwin-rederivation-length",
      mismatchOffset: Math.min(candidateImage.length, packed.image.length),
      message: `candidate Mach-O length ${String(candidateImage.length)} !== expected ${String(packed.image.length)}`,
    };
  }
  for (let i = 0; i < packed.image.length; i++) {
    if (candidateImage[i] !== packed.image[i]) {
      return {
        ok: false,
        code: "darwin-rederivation-mismatch",
        mismatchOffset: i,
        message: `candidate Mach-O differs from re-derived image at byte offset 0x${i.toString(16)}`,
      };
    }
  }
  return { ok: true, imageSha256: packed.imageSha256 };
}
