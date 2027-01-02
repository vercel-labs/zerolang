/**
 * Fail-closed Mach-O 64-bit (`darwin-x86_64` and `darwin-aarch64`) parser, symbol & stub
 * extractor, structural W^X / code-signature verifier, and verified symbol-span patch checker.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/` so
 * Node 24 and `scriptc --strict` agree.
 */
import { createHash } from "node:crypto";
import { lstatSync } from "node:fs";
import { archById, DEFAULT_ARCH, type ArchId } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import { readForeignElfFileBounded } from "./elf-symbols.ts";
import { sha256BytesHex } from "./subject.ts";

export const MAX_FOREIGN_MACHO_BYTES = 16 * 1024 * 1024;
/** Local engineering choice: 2x thin Mach-O cap so 2-slice Universal binaries fit while each thin slice remains <= 16 MiB. */
export const MAX_FOREIGN_FAT_MACHO_BYTES = 32 * 1024 * 1024;
export const MAX_RESOLVE_MACHO_SYMBOL_BYTES = 1 * 1024 * 1024;
/** Local engineering choice: bounds Fat slice tables and rejects Java `.class` files (major version >= 45 at bytes 4..7). */
const MAX_FAT_ARCHES = 32;
const MAX_MACHO_LOAD_CMDS = 4096;
const MAX_MACHO_SEGMENTS = 256;
const MAX_MACHO_SECTIONS = 4096;
const MAX_MACHO_SYMBOLS = 262_144;
const MAX_MACHO_DYLIBS = 1024;
const MAX_MACHO_FUNCTION_STARTS = 262_144;

const MH_MAGIC_64 = 0xfeedfacf;
const FAT_MAGIC = 0xcafebabe;
const FAT_CIGAM = 0xbebafeca;
const FAT_MAGIC_64 = 0xcafebabf;
const FAT_CIGAM_64 = 0xbfbafeca;

export const CPU_TYPE_X86_64 = 0x01000007;
export const CPU_TYPE_ARM64 = 0x0100000c;

const MH_OBJECT = 1;
const MH_EXECUTE = 2;
const MH_DYLIB = 6;
const MH_BUNDLE = 8;

const LC_SYMTAB = 0x02;
const LC_THREAD = 0x04;
const LC_UNIXTHREAD = 0x05;
const LC_DYSYMTAB = 0x0b;
const LC_LOAD_DYLIB = 0x0c;
const LC_LAZY_LOAD_DYLIB = 0x20;
const LC_LOAD_WEAK_DYLIB = 0x80000018;
const LC_REEXPORT_DYLIB = 0x8000001f;
const LC_LOAD_UPWARD_DYLIB = 0x80000023;
const LC_SEGMENT_64 = 0x19;
const LC_ROUTINES_64 = 0x1b;
const LC_CODE_SIGNATURE = 0x1d;
const LC_DYLD_INFO = 0x22;
const LC_DYLD_INFO_ONLY = 0x80000022;
const LC_FUNCTION_STARTS = 0x26;
const LC_MAIN = 0x80000028;
const LC_DYLD_CHAINED_FIXUPS = 0x80000034;

// struct dysymtab_command (<mach-o/loader.h>, 80 bytes):
// cmd(0), cmdsize(4), ilocalsym(8), nlocalsym(12), iextdefsym(16), nextdefsym(20),
// iundefsym(24), nundefsym(28), tocoff(32), ntoc(36), modtaboff(40), nmodtab(44),
// extrefsymoff(48), nextrefsyms(52), indirectsymoff(56), nindirectsyms(60),
// extreloff(64), nextrel(68), locreloff(72), nlocrel(76)
const DYSYMTAB_CMD_SIZE = 80;
const DYSYMTAB_INDIRECTSYMOFF_OFFSET = 56;
const DYSYMTAB_NINDIRECTSYMS_OFFSET = 60;
const DYSYMTAB_EXTRELOFF_OFFSET = 64;
const DYSYMTAB_NEXTREL_OFFSET = 68;
const DYSYMTAB_LOCRELOFF_OFFSET = 72;
const DYSYMTAB_NLOCREL_OFFSET = 76;

const VM_PROT_READ = 1;
const VM_PROT_WRITE = 2;
const VM_PROT_EXECUTE = 4;
const SG_READ_ONLY = 0x10;

const SECTION_TYPE_MASK = 0xff;
const S_ZEROFILL = 0x01;
const S_NON_LAZY_SYMBOL_POINTERS = 0x06;
const S_LAZY_SYMBOL_POINTERS = 0x07;
const S_SYMBOL_STUBS = 0x08;
const S_MOD_INIT_FUNC_POINTERS = 0x09;
const S_MOD_TERM_FUNC_POINTERS = 0x0a;
const S_GB_ZEROFILL = 0x0c;
const S_THREAD_LOCAL_INIT_FUNCTION_POINTERS = 0x15;
const S_INIT_FUNC_OFFSETS = 0x16;
const S_ATTR_PURE_INSTRUCTIONS = 0x80000000;
const S_ATTR_SOME_INSTRUCTIONS = 0x00000400;

const N_STAB = 0xe0;
const N_TYPE = 0x0e;
const N_UNDF = 0x00;
const N_SECT = 0x0e;
const N_EXT = 0x01;

const INDIRECT_SYMBOL_LOCAL = 0x80000000;
const INDIRECT_SYMBOL_ABS = 0x40000000;

export type ForeignMachOTargetId = "darwin-x86_64" | "darwin-aarch64";
export type ForeignMachOArchSelector = "x86_64" | "arm64";
export type ForeignMachOFileType = "MH_EXECUTE" | "MH_DYLIB" | "MH_OBJECT" | "MH_BUNDLE";

export type MachOFatSliceInfo = {
  readonly cputype: number;
  readonly cpusubtype: number;
  readonly target: ForeignMachOTargetId | null;
  readonly arch: string;
  readonly offset: number;
  readonly size: number;
  readonly align: number;
};

export type MachOFatSliceSummary = {
  readonly container_sha256: string;
  readonly slice_offset: number;
  readonly slice_size: number;
  readonly available_arches: readonly string[];
};

export type ExtractMachOSliceResult =
  | {
      readonly ok: true;
      readonly bytes: Uint8Array;
      readonly is_fat: boolean;
      readonly fat_sha256: string | null;
      readonly slice_offset: number;
      readonly slice_size: number;
      readonly available_slices: readonly MachOFatSliceInfo[];
    }
  | { readonly ok: false; readonly code: string; readonly message: string };

export type ParseForeignMachOOptions = {
  readonly arch?: ForeignMachOArchSelector | null;
};

export type MachOCodeSignatureDetails = {
  readonly present: boolean;
  readonly was_ad_hoc: boolean | null;
  readonly had_cms_signature: boolean;
  readonly had_entitlements: boolean;
  readonly had_team_id: boolean;
};

export type MachOPatchOptions = {
  readonly adHocResign?: boolean;
  readonly codeSignIdentifier?: string;
};

export type MachOSegment64 = {
  readonly segname: string;
  readonly vmaddr: number;
  readonly vmsize: number;
  readonly fileoff: number;
  readonly filesize: number;
  readonly maxprot: number;
  readonly initprot: number;
  readonly nsects: number;
  readonly flags: number;
};

export type MachOSection64 = {
  /** 1-based Mach-O section ordinal (matching `nlist_64.n_sect`). */
  readonly index: number;
  readonly sectname: string;
  readonly segname: string;
  readonly addr: number;
  readonly size: number;
  readonly offset: number;
  readonly align: number;
  readonly nreloc: number;
  readonly flags: number;
  readonly reserved1: number;
  readonly reserved2: number;
  readonly isExecutable: boolean;
  readonly isZeroFill: boolean;
  readonly isStubs: boolean;
};

export type MachOSymbolEntry = {
  readonly name: string;
  readonly unprefixed_name: string;
  readonly section_index: number;
  readonly section_name: string;
  readonly vaddr: number;
  readonly file_offset: number;
  readonly size: number;
  readonly external: boolean;
  readonly is_text: boolean;
};

export type MachOStubEntry = {
  readonly vaddr: number;
  readonly file_offset: number;
  readonly size: number;
  readonly target_symbol: string;
};

export type MachOCodeSignatureInfo = {
  readonly present: boolean;
  readonly dataoff: number;
  readonly datasize: number;
  readonly superblob_valid: boolean;
  readonly cs_flags: number | null;
};

export type MachOImportBinding = {
  readonly symbol: string;
  readonly dylib_ordinal: number;
  readonly dylib_path: string | null;
};

export type ParsedForeignMachO = {
  readonly macho_sha256: string;
  readonly target: ForeignMachOTargetId;
  readonly arch_id: ArchId;
  readonly cputype: number;
  readonly cpusubtype: number;
  readonly filetype: ForeignMachOFileType;
  readonly flags: number;
  readonly pie: boolean;
  readonly cmds_end: number;
  readonly entryoff: number | null;
  readonly has_legacy_thread_entry: boolean;
  /** Resolved VAs from module initializers/terminators (S_MOD_INIT_FUNC_POINTERS, S_MOD_TERM_FUNC_POINTERS, S_INIT_FUNC_OFFSETS, S_THREAD_LOCAL_INIT_FUNCTION_POINTERS, LC_ROUTINES_64). */
  readonly init_term_entries: readonly number[];
  readonly has_unparseable_init_term: boolean;
  readonly segments: readonly MachOSegment64[];
  readonly sections: readonly MachOSection64[];
  readonly symbols: readonly MachOSymbolEntry[];
  readonly undefined_symbols: readonly string[];
  /** Two-level namespace bindings for every imported symbol (from LC_SYMTAB, chained fixups, and dyld bind streams). */
  readonly import_bindings: readonly MachOImportBinding[];
  readonly stubs: readonly MachOStubEntry[];
  /** Verified 8-byte read-only GOT slot VAs (`S_NON_LAZY_SYMBOL_POINTERS` in `SG_READ_ONLY`/RO segment) bound strictly to external undefined symbols. */
  readonly external_pointer_slots: readonly number[];
  readonly dylibs: readonly string[];
  readonly code_signature: MachOCodeSignatureInfo;
  readonly wx_violations: readonly string[];
  /** Load-time fixups (chained fixups, dyld rebase/bind opcodes, LC_DYSYMTAB extrel/locrel) targeting executable bytes. */
  readonly exec_fixup_violations: readonly string[];
  readonly function_starts_present: boolean;
  /** Present when parsed from a slice extracted out of a Universal/Fat Mach-O container. */
  readonly fat_slice?: MachOFatSliceSummary;
};

export type MachOParseResult =
  | { readonly ok: true; readonly macho: ParsedForeignMachO }
  | { readonly ok: false; readonly code: string; readonly message: string };

export type ReadMachOResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly kind: "too-large"; readonly size: number }
  | { readonly ok: false; readonly kind: "unreadable"; readonly detail: string };

function readU16LE(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8)) >>> 0;
}

function readU32LE(b: Uint8Array, off: number): number {
  return (
    (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0
  );
}

/** Reads a 64-bit unsigned little-endian integer, returning `null` if > `Number.MAX_SAFE_INTEGER`. */
function readU64LESafe(b: Uint8Array, off: number): number | null {
  const lo = readU32LE(b, off);
  const hi = readU32LE(b, off + 4);
  if (hi > 0x1fffff) return null;
  return hi * 4294967296 + lo;
}

function readU32BE(b: Uint8Array, off: number): number {
  return (
    ((b[off]! << 24) | (b[off + 1]! << 16) | (b[off + 2]! << 8) | b[off + 3]!) >>> 0
  );
}

/** Reads a 64-bit unsigned big-endian integer, returning `null` if > `Number.MAX_SAFE_INTEGER`. */
function readU64BESafe(b: Uint8Array, off: number): number | null {
  const hi = readU32BE(b, off);
  const lo = readU32BE(b, off + 4);
  if (hi > 0x1fffff) return null;
  return hi * 4294967296 + lo;
}

function writeU32LE(b: Uint8Array, off: number, val: number): void {
  const u = val >>> 0;
  b[off] = u & 0xff;
  b[off + 1] = (u >>> 8) & 0xff;
  b[off + 2] = (u >>> 16) & 0xff;
  b[off + 3] = (u >>> 24) & 0xff;
}

function writeU64LE(b: Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  writeU32LE(b, off, lo);
  writeU32LE(b, off + 4, hi);
}

function writeU32BE(b: Uint8Array, off: number, val: number): void {
  const u = val >>> 0;
  b[off] = (u >>> 24) & 0xff;
  b[off + 1] = (u >>> 16) & 0xff;
  b[off + 2] = (u >>> 8) & 0xff;
  b[off + 3] = u & 0xff;
}

function writeU64BE(b: Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  writeU32BE(b, off, hi);
  writeU32BE(b, off + 4, lo);
}

function alignUp(val: number, align: number): number {
  const rem = val % align;
  return rem === 0 ? val : val + (align - rem);
}

function readFixedName(b: Uint8Array, start: number, maxLen: number): string {
  let end = start;
  const limit = Math.min(start + maxLen, b.length);
  while (end < limit && b[end] !== 0) end++;
  let out = "";
  for (let i = start; i < end; i++) {
    out += String.fromCharCode(b[i]!);
  }
  return out;
}

function readCStringBounded(b: Uint8Array, start: number, limit: number, maxChars: number): string | null {
  if (start < 0 || start >= limit || limit > b.length) return null;
  const hardEnd = Math.min(limit, start + maxChars);
  let end = start;
  while (end < hardEnd && b[end] !== 0) end++;
  if (end >= limit) return null;
  let out = "";
  for (let i = start; i < end; i++) {
    const ch = b[i]!;
    if (ch < 0x20 || ch > 0x7e) out += "?";
    else out += String.fromCharCode(ch);
  }
  return out;
}

function readUleb128(
  b: Uint8Array,
  pos: number,
  end: number,
): { readonly value: number; readonly nextPos: number } | null {
  let result = 0;
  let shift = 0;
  let cur = pos;
  while (cur < end && shift < 53) {
    const byte = b[cur++]!;
    result += (byte & 0x7f) * Math.pow(2, shift);
    if ((byte & 0x80) === 0) return { value: result, nextPos: cur };
    shift += 7;
  }
  return null;
}

function readSleb128(
  b: Uint8Array,
  pos: number,
  end: number,
): { readonly value: number; readonly nextPos: number } | null {
  let result = 0;
  let shift = 0;
  let cur = pos;
  let byte = 0;
  while (cur < end && shift < 53) {
    byte = b[cur++]!;
    result += (byte & 0x7f) * Math.pow(2, shift);
    shift += 7;
    if ((byte & 0x80) === 0) {
      if ((byte & 0x40) !== 0) result -= Math.pow(2, shift);
      return { value: result, nextPos: cur };
    }
  }
  return null;
}

/**
 * Reads the signed `lib_ordinal` and symbol name of chained import `#ordinal` from `LC_DYLD_CHAINED_FIXUPS`.
 * Returns `null` if out of bounds or unsupported format.
 * Only positive ordinals (`1..dylibCount`) refer to a real external loaded dylib (0 = SELF, <0 = special).
 */
function readChainedImportEntry(
  bytes: Uint8Array,
  dataoff: number,
  datasize: number,
  importsOff: number,
  symbolsOff: number,
  importsFmt: number,
  importsCount: number,
  ordinal: number,
): { readonly libOrdinal: number; readonly name: string; readonly addendNonZero: boolean } | null {
  if (ordinal < 0 || ordinal >= importsCount) return null;
  let libOrdinal: number;
  let nameOff: number;
  let addendNonZero = false;
  if (importsFmt === 1) {
    // DYLD_CHAINED_IMPORT (4 bytes): bits [7:0] = signed int8 lib_ordinal, [31:9] = name_offset
    const off = dataoff + importsOff + ordinal * 4;
    if (off + 4 > dataoff + datasize || off + 4 > bytes.length) return null;
    const w = readU32LE(bytes, off);
    const raw = w & 0xff;
    libOrdinal = raw >= 128 ? raw - 256 : raw;
    nameOff = (w >>> 9) & 0x7fffff;
  } else if (importsFmt === 2) {
    // DYLD_CHAINED_IMPORT_ADDEND (8 bytes): word 0 identical layout to DYLD_CHAINED_IMPORT, word 1 = int32 addend
    const off = dataoff + importsOff + ordinal * 8;
    if (off + 8 > dataoff + datasize || off + 8 > bytes.length) return null;
    const w = readU32LE(bytes, off);
    const raw = w & 0xff;
    libOrdinal = raw >= 128 ? raw - 256 : raw;
    nameOff = (w >>> 9) & 0x7fffff;
    addendNonZero = readU32LE(bytes, off + 4) !== 0;
  } else if (importsFmt === 3) {
    // DYLD_CHAINED_IMPORT_ADDEND64 (16 bytes): [15:0]=signed int16 lib_ordinal, [63:32]=name_offset, [127:64]=int64 addend
    const off = dataoff + importsOff + ordinal * 16;
    if (off + 16 > dataoff + datasize || off + 16 > bytes.length) return null;
    const raw = readU16LE(bytes, off);
    libOrdinal = raw >= 32768 ? raw - 65536 : raw;
    nameOff = readU32LE(bytes, off + 4);
    addendNonZero = readU32LE(bytes, off + 8) !== 0 || readU32LE(bytes, off + 12) !== 0;
  } else {
    return null;
  }
  const strStart = dataoff + symbolsOff + nameOff;
  const strEnd = Math.min(bytes.length, dataoff + datasize);
  const name = strStart < strEnd ? (readCStringBounded(bytes, strStart, strEnd, 512) ?? "") : "";
  return { libOrdinal, name, addendNonZero };
}

/**
 * Walks `LC_DYLD_CHAINED_FIXUPS` imports table AND fixup chains:
 *   1. Extracts every imported symbol name into `dyldImportNames` so denylist/policy checks NEVER rely
 *      solely on `LC_SYMTAB`/`LC_DYSYMTAB`.
 *   2. Collects ONLY slot VAs (`out: Map<slotVa, symbolName>`) whose actual chained pointer entry has
 *      `bind === 1`, a real external dylib ordinal (`1 <= lib_ordinal <= dylibCount`), and a non-empty name.
 * Every loop step is charged against a strict work cap; hitting ANY limit fails closed (never silently truncates).
 */
function isFixupTargetingExecutable(
  seg: MachOSegment64,
  slotVa: number,
  sections: readonly MachOSection64[],
): boolean {
  if ((seg.initprot & VM_PROT_EXECUTE) !== 0 || (seg.maxprot & VM_PROT_EXECUTE) !== 0) {
    return true;
  }
  const slotEnd = slotVa + 8;
  for (let i = 0; i < sections.length; i++) {
    const sec = sections[i]!;
    if (!sec.isExecutable || sec.size <= 0) continue;
    if (slotVa < sec.addr + sec.size && slotEnd > sec.addr) return true;
  }
  return false;
}

function collectVerifiedChainedBindSlots(
  bytes: Uint8Array,
  dataoff: number,
  datasize: number,
  segments: readonly MachOSegment64[],
  sections: readonly MachOSection64[],
  dylibs: readonly string[],
  textSegmentVmaddr: number | null,
  out: Map<number, string>,
  chainedRebaseTargets: Map<number, number>,
  dyldImportNames: Set<string>,
  dyldImportBindings: MachOImportBinding[],
  execFixupViolations: string[],
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  const dylibCount = dylibs.length;
  if (datasize < 28 || dataoff + datasize > bytes.length) {
    return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS header truncated or past EOF" };
  }
  const startsOff = readU32LE(bytes, dataoff + 4);
  const importsOff = readU32LE(bytes, dataoff + 8);
  const symbolsOff = readU32LE(bytes, dataoff + 12);
  const importsCount = readU32LE(bytes, dataoff + 16);
  const importsFmt = readU32LE(bytes, dataoff + 20);
  const MAX_CHAINED_WORK = 65536;
  const maxSlots = Math.min(65536, Math.floor(bytes.length / 8));
  let work = 0;

  if (importsCount > 0) {
    if (importsOff >= datasize || symbolsOff >= datasize) {
      return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS imports/symbols offset out of bounds" };
    }
    if (importsFmt !== 1 && importsFmt !== 2 && importsFmt !== 3) {
      return { ok: false, code: "macho-bind-truncated", message: `unsupported LC_DYLD_CHAINED_FIXUPS imports_format ${String(importsFmt)}` };
    }
    if (importsCount > MAX_CHAINED_WORK) {
      return { ok: false, code: "macho-bind-truncated", message: `LC_DYLD_CHAINED_FIXUPS imports_count (${String(importsCount)}) exceeds fail-closed limit` };
    }

    // Always harvest EVERY chained-import symbol name into `dyldImportNames` (never silently truncated!).
    for (let idx = 0; idx < importsCount; idx++) {
      work++;
      if (work > MAX_CHAINED_WORK) {
        return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS import harvest exceeded work cap" };
      }
      const entry = readChainedImportEntry(
        bytes,
        dataoff,
        datasize,
        importsOff,
        symbolsOff,
        importsFmt,
        importsCount,
        idx,
      );
      if (entry === null) {
        return { ok: false, code: "macho-bind-truncated", message: `LC_DYLD_CHAINED_FIXUPS import #${String(idx)} truncated` };
      }
      if (entry.addendNonZero) {
        return {
          ok: false,
          code: "macho-nonzero-bind-addend",
          message: `LC_DYLD_CHAINED_FIXUPS import #${String(idx)} ("${entry.name}") carries a non-zero bind addend; refusing fail-closed`,
        };
      }
      if (entry.name.length > 0) {
        dyldImportNames.add(entry.name);
        const dPath =
          entry.libOrdinal >= 1 && entry.libOrdinal <= dylibCount ? (dylibs[entry.libOrdinal - 1] ?? null) : null;
        dyldImportBindings.push({ symbol: entry.name, dylib_ordinal: entry.libOrdinal, dylib_path: dPath });
      }
    }
  }

  // Always walk `startsOff` fixup chains EVEN when `importsCount === 0` or `dylibCount === 0` so
  // rebase-only chained fixups targeting executable `__TEXT` can NEVER bypass verification!
  if (startsOff === 0) return { ok: true };
  if (startsOff + 4 > datasize) {
    return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS starts_offset out of bounds" };
  }
  const segCount = readU32LE(bytes, dataoff + startsOff);
  if (segCount === 0) return { ok: true };
  if (startsOff + 4 + segCount * 4 > datasize) {
    return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS starts table out of bounds" };
  }

  // Pre-index segments by fileoff in O(segments) so inner loops never rescan segments.
  const segByFileOff = new Map<number, MachOSegment64>();
  for (let k = 0; k < segments.length; k++) {
    const seg = segments[k]!;
    if (seg.filesize > 0 && !segByFileOff.has(seg.fileoff)) {
      segByFileOff.set(seg.fileoff, seg);
    }
  }

  for (let s = 0; s < segCount; s++) {
    work++;
    if (work > MAX_CHAINED_WORK) {
      return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS segment scan exceeded fail-closed work cap" };
    }
    const segInfoRel = readU32LE(bytes, dataoff + startsOff + 4 + s * 4);
    if (segInfoRel === 0) continue;
    const base = dataoff + startsOff + segInfoRel;
    if (base + 22 > dataoff + datasize) {
      return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS segment info truncated" };
    }
    const segInfoSize = readU32LE(bytes, base);
    const pageSize = readU16LE(bytes, base + 4);
    const ptrFmt = readU16LE(bytes, base + 6);
    const segOffset = readU64LESafe(bytes, base + 8);
    const pageCount = readU16LE(bytes, base + 20);
    if (segOffset === null || pageSize === 0 || (pageSize & (pageSize - 1)) !== 0) {
      return { ok: false, code: "macho-bad-chained-fixups", message: `invalid LC_DYLD_CHAINED_FIXUPS segment descriptor #${String(s)}` };
    }
    if (base + 22 + pageCount * 2 > dataoff + datasize) {
      return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS page_start table out of bounds" };
    }
    const isPtr64 = ptrFmt === 2 || ptrFmt === 6;
    const isArm64e = ptrFmt === 1 || ptrFmt === 7 || ptrFmt === 9 || ptrFmt === 12;
    if (!isPtr64 && !isArm64e) {
      return {
        ok: false,
        code: "macho-bad-chained-fixups",
        message: `unsupported LC_DYLD_CHAINED_FIXUPS pointer_format ${String(ptrFmt)} in segment #${String(s)}; failing closed`,
      };
    }
    const stride = isPtr64 ? 4 : 8;
    const seg = segByFileOff.get(segOffset) ?? (s < segments.length ? segments[s]! : null);
    if (seg === null) {
      return { ok: false, code: "macho-bad-chained-fixups", message: `LC_DYLD_CHAINED_FIXUPS segment #${String(s)} does not map to any LC_SEGMENT_64` };
    }
    const segIsExec = (seg.initprot & VM_PROT_EXECUTE) !== 0 || (seg.maxprot & VM_PROT_EXECUTE) !== 0;

    // Shared fail-closed chain walker for both single-start and DYLD_CHAINED_PTR_START_MULTI starts.
    const walkPageChain = (
      pg: number,
      startOffsetInPage: number,
    ): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } => {
      let curOff = segOffset + pg * pageSize + startOffsetInPage;
      while (curOff + 8 <= seg.fileoff + seg.filesize && curOff + 8 <= bytes.length) {
        work++;
        if (work > MAX_CHAINED_WORK || out.size >= maxSlots) {
          return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS chain walk exceeded fail-closed cap" };
        }
        const slotVa = seg.vmaddr + (curOff - seg.fileoff);
        const targetsExec = isFixupTargetingExecutable(seg, slotVa, sections);
        if (targetsExec) {
          execFixupViolations.push(
            `LC_DYLD_CHAINED_FIXUPS fixup at 0x${slotVa.toString(16)} targets executable segment/section ${seg.segname}`,
          );
        }
        const lo = readU32LE(bytes, curOff);
        const hi = readU32LE(bytes, curOff + 4);
        // For DYLD_CHAINED_PTR_64/64_OFFSET, bit 63 is `bind` and bits [31:24] are `addend`.
        // For ARM64E pointer formats (1, 7, 9, 12), bit 63 is `auth`, bit 62 is `bind`, and
        // when `auth === 0` bits [50:32] (`hi & 0x7ffff`) are the 19-bit inline `addend`.
        const isBind = isPtr64 ? (hi & 0x80000000) !== 0 : (hi & 0x40000000) !== 0;
        const next = isPtr64 ? (hi >>> 19) & 0xfff : (hi >>> 19) & 0x7ff;
        const ordinal = isPtr64 || ptrFmt === 12 ? lo & 0x00ffffff : lo & 0x0000ffff;
        if (isBind && !targetsExec) {
          const inlineAddend = isPtr64
            ? (lo >>> 24) & 0xff
            : (hi & 0x80000000) === 0
              ? hi & 0x0007ffff
              : 0;
          if (inlineAddend !== 0) {
            return {
              ok: false,
              code: "macho-nonzero-bind-addend",
              message: `LC_DYLD_CHAINED_FIXUPS inline bind at 0x${slotVa.toString(16)} carries non-zero addend 0x${inlineAddend.toString(16)}; refusing fail-closed`,
            };
          }
          if (ordinal < importsCount) {
            const entry = readChainedImportEntry(
              bytes,
              dataoff,
              datasize,
              importsOff,
              symbolsOff,
              importsFmt,
              importsCount,
              ordinal,
            );
            if (entry !== null && entry.addendNonZero) {
              return {
                ok: false,
                code: "macho-nonzero-bind-addend",
                message: `LC_DYLD_CHAINED_FIXUPS bind at 0x${slotVa.toString(16)} ("${entry.name}") carries a non-zero addend; refusing fail-closed`,
              };
            }
            if (entry !== null && entry.name.length > 0 && entry.libOrdinal >= 1 && entry.libOrdinal <= dylibCount) {
              out.set(slotVa, entry.name);
            }
          }
        } else {
          // Chained rebase: record resolved target VA so module initializer/terminator slots resolve accurately.
          let rebaseTarget: number | null = null;
          if (ptrFmt === 2) {
            rebaseTarget = lo + (hi & 0xf) * 4294967296;
          } else if (ptrFmt === 6) {
            if (textSegmentVmaddr !== null) {
              rebaseTarget = textSegmentVmaddr + lo + (hi & 0xf) * 4294967296;
            }
          } else if (isArm64e) {
            const isAuth = (hi & 0x80000000) !== 0;
            if (isAuth) {
              if (textSegmentVmaddr !== null) rebaseTarget = textSegmentVmaddr + lo;
            } else {
              const raw43 = lo + (hi & 0x7ff) * 4294967296;
              if (ptrFmt === 7 || ptrFmt === 12) {
                if (textSegmentVmaddr !== null) rebaseTarget = textSegmentVmaddr + raw43;
              } else {
                rebaseTarget = raw43;
              }
            }
          }
          if (rebaseTarget !== null && Number.isSafeInteger(rebaseTarget)) {
            chainedRebaseTargets.set(slotVa, rebaseTarget);
          }
        }
        if (next === 0) break;
        curOff += next * stride;
      }
      return { ok: true };
    };

    for (let pg = 0; pg < pageCount; pg++) {
      work++;
      if (work > MAX_CHAINED_WORK) {
        return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS page walk exceeded fail-closed work cap" };
      }
      const pageStart = readU16LE(bytes, base + 22 + pg * 2);
      // DYLD_CHAINED_PTR_START_NONE = 0xFFFF
      if (pageStart === 0xffff) continue;
      // DYLD_CHAINED_PTR_START_MULTI = 0x8000 (Apple <mach-o/fixup-chains.h> & dyld/Loader.cpp):
      // low 15 bits index into page_start[] overflow pool (>= pageCount), terminated by DYLD_CHAINED_PTR_START_LAST (0x8000).
      if ((pageStart & 0x8000) !== 0) {
        if (segIsExec) {
          execFixupViolations.push(
            `LC_DYLD_CHAINED_FIXUPS multi-start page #${String(pg)} targets executable segment ${seg.segname}`,
          );
        }
        const minSegSize = 22 + pageCount * 2;
        if (segInfoSize < minSegSize || base + segInfoSize > dataoff + datasize) {
          return {
            ok: false,
            code: "macho-bind-truncated",
            message: `LC_DYLD_CHAINED_FIXUPS DYLD_CHAINED_PTR_START_MULTI segment size (${String(segInfoSize)}) invalid or truncated in segment ${seg.segname}`,
          };
        }
        const segInfoEnd = base + segInfoSize;
        let overflowIndex = pageStart & 0x7fff;
        if (overflowIndex < pageCount) {
          return {
            ok: false,
            code: "macho-bad-chained-fixups",
            message: `LC_DYLD_CHAINED_FIXUPS DYLD_CHAINED_PTR_START_MULTI overflow index ${String(overflowIndex)} points inside page_start[0..${String(pageCount - 1)}]`,
          };
        }
        let chainEnd = false;
        while (!chainEnd) {
          work++;
          if (work > MAX_CHAINED_WORK) {
            return {
              ok: false,
              code: "macho-bind-truncated",
              message: "LC_DYLD_CHAINED_FIXUPS DYLD_CHAINED_PTR_START_MULTI walk exceeded fail-closed work cap",
            };
          }
          const entryOff = base + 22 + overflowIndex * 2;
          if (entryOff + 2 > segInfoEnd) {
            return {
              ok: false,
              code: "macho-bind-truncated",
              message: `LC_DYLD_CHAINED_FIXUPS DYLD_CHAINED_PTR_START_MULTI list truncated before DYLD_CHAINED_PTR_START_LAST in segment ${seg.segname}`,
            };
          }
          const entry = readU16LE(bytes, entryOff);
          chainEnd = (entry & 0x8000) !== 0;
          const startInPage = entry & 0x7fff;
          if (startInPage >= pageSize) {
            return {
              ok: false,
              code: "macho-bad-chained-fixups",
              message: `LC_DYLD_CHAINED_FIXUPS multi-start offset 0x${startInPage.toString(16)} exceeds page_size 0x${pageSize.toString(16)}`,
            };
          }
          const walkRes = walkPageChain(pg, startInPage);
          if (walkRes.ok === false) return walkRes;
          overflowIndex++;
        }
        continue;
      }
      if (pageStart >= pageSize) {
        return {
          ok: false,
          code: "macho-bad-chained-fixups",
          message: `LC_DYLD_CHAINED_FIXUPS page_start offset 0x${pageStart.toString(16)} exceeds page_size 0x${pageSize.toString(16)}`,
        };
      }
      const walkRes = walkPageChain(pg, pageStart);
      if (walkRes.ok === false) return walkRes;
    }
  }
  return { ok: true };
}

/**
 * Walks classic `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` bind, weak-bind, or lazy-bind opcode stream:
 *   1. Records every bound symbol name in `dyldImportNames` for denylist/policy enforcement.
 *   2. Collects ONLY slot VAs (`out: Map<slotVa, symbolName>`) explicitly bound to an external dylib
 *      (`1 <= dylibOrdinal <= dylibCount`) with a non-empty symbol name.
 * Charges every opcode AND every emitted bound slot against strict work and file-size caps;
 * hitting ANY limit or malformed opcode fails closed (never silently truncates).
 */
/**
 * Walks classic `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` rebase opcode stream (`rebase_off` / `rebase_size`)
 * and flags any load-time rebase targeting an executable segment or executable section.
 * Fails closed on any unrecognized opcode, truncated LEB128, or work-budget overflow.
 */
function collectDyldInfoRebaseFixups(
  bytes: Uint8Array,
  off: number,
  size: number,
  segments: readonly MachOSegment64[],
  sections: readonly MachOSection64[],
  execFixupViolations: string[],
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  if (size === 0) return { ok: true };
  if (off + size > bytes.length) {
    return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO rebase stream past EOF" };
  }
  const end = off + size;
  const MAX_DYLD_WORK = 65536;
  let pos = off;
  let segIndex = -1;
  let segOffset = 0;
  let work = 0;
  const checkRebaseSlot = (): boolean => {
    work++;
    if (work > MAX_DYLD_WORK) return false;
    if (segIndex >= 0 && segIndex < segments.length) {
      const seg = segments[segIndex]!;
      if (segOffset >= 0 && segOffset + 8 <= Math.max(seg.vmsize, seg.filesize)) {
        const slotVa = seg.vmaddr + segOffset;
        if (isFixupTargetingExecutable(seg, slotVa, sections)) {
          execFixupViolations.push(
            `LC_DYLD_INFO rebase fixup at 0x${slotVa.toString(16)} targets executable segment/section ${seg.segname}`,
          );
        }
      }
    }
    return true;
  };
  while (pos < end) {
    work++;
    if (work > MAX_DYLD_WORK) {
      return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO rebase stream exceeded fail-closed work cap" };
    }
    const b = bytes[pos++]!;
    const opcode = b & 0xf0;
    const imm = b & 0x0f;
    if (opcode === 0x00) {
      break; // REBASE_OPCODE_DONE
    } else if (opcode === 0x10) {
      continue; // REBASE_OPCODE_SET_TYPE_IMM
    } else if (opcode === 0x20) {
      segIndex = imm;
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld rebase stream" };
      segOffset = u.value;
      pos = u.nextPos;
    } else if (opcode === 0x30) {
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld rebase stream" };
      segOffset += u.value;
      pos = u.nextPos;
    } else if (opcode === 0x40) {
      segOffset += imm * 8;
    } else if (opcode === 0x50) {
      for (let i = 0; i < imm; i++) {
        if (!checkRebaseSlot()) {
          return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO rebase repeat exceeded fail-closed cap" };
        }
        segOffset += 8;
      }
    } else if (opcode === 0x60) {
      const cnt = readUleb128(bytes, pos, end);
      if (cnt === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld rebase stream" };
      pos = cnt.nextPos;
      for (let i = 0; i < cnt.value; i++) {
        if (!checkRebaseSlot()) {
          return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO rebase repeat exceeded fail-closed cap" };
        }
        segOffset += 8;
      }
    } else if (opcode === 0x70) {
      if (!checkRebaseSlot()) {
        return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO rebase exceeded fail-closed cap" };
      }
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld rebase stream" };
      segOffset += 8 + u.value;
      pos = u.nextPos;
    } else if (opcode === 0x80) {
      const cnt = readUleb128(bytes, pos, end);
      if (cnt === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld rebase stream" };
      pos = cnt.nextPos;
      const skip = readUleb128(bytes, pos, end);
      if (skip === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld rebase stream" };
      pos = skip.nextPos;
      for (let i = 0; i < cnt.value; i++) {
        if (!checkRebaseSlot()) {
          return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO rebase repeat exceeded fail-closed cap" };
        }
        segOffset += 8 + skip.value;
      }
    } else {
      return { ok: false, code: "macho-bind-truncated", message: `unrecognized dyld rebase opcode 0x${b.toString(16)}` };
    }
  }
  return { ok: true };
}

function collectVerifiedDyldInfoBindSlots(
  bytes: Uint8Array,
  off: number,
  size: number,
  segments: readonly MachOSegment64[],
  sections: readonly MachOSection64[],
  dylibs: readonly string[],
  out: Map<number, string>,
  dyldImportNames: Set<string>,
  dyldImportBindings: MachOImportBinding[],
  execFixupViolations: string[],
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  const dylibCount = dylibs.length;
  if (size === 0) return { ok: true };
  if (off + size > bytes.length) {
    return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO bind stream past EOF" };
  }
  const end = off + size;
  const MAX_DYLD_WORK = 65536;
  const maxSlots = Math.min(65536, Math.floor(bytes.length / 8));
  let pos = off;
  let dylibOrdinal = 0;
  let segIndex = -1;
  let segOffset = 0;
  let currentSymName = "";
  let addend = 0;
  let work = 0;
  const recordSlot = (): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } => {
    work++;
    if (work > MAX_DYLD_WORK || out.size >= maxSlots) {
      return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO bind slots exceeded fail-closed cap" };
    }
    if (addend !== 0) {
      return {
        ok: false,
        code: "macho-nonzero-bind-addend",
        message: `LC_DYLD_INFO bind for "${currentSymName}" carries non-zero addend ${String(addend)}; refusing fail-closed`,
      };
    }
    if (currentSymName.length > 0) {
      dyldImportNames.add(currentSymName);
      const dPath =
        dylibOrdinal >= 1 && dylibOrdinal <= dylibCount ? (dylibs[dylibOrdinal - 1] ?? null) : null;
      dyldImportBindings.push({ symbol: currentSymName, dylib_ordinal: dylibOrdinal, dylib_path: dPath });
    }
    if (segIndex >= 0 && segIndex < segments.length) {
      const seg = segments[segIndex]!;
      if (segOffset >= 0 && segOffset + 8 <= Math.max(seg.vmsize, seg.filesize)) {
        const slotVa = seg.vmaddr + segOffset;
        if (isFixupTargetingExecutable(seg, slotVa, sections)) {
          execFixupViolations.push(
            `LC_DYLD_INFO bind fixup at 0x${slotVa.toString(16)} targets executable segment/section ${seg.segname}`,
          );
        }
        if (currentSymName.length > 0 && dylibOrdinal >= 1 && dylibOrdinal <= dylibCount) {
          out.set(slotVa, currentSymName);
        }
      }
    }
    return { ok: true };
  };
  while (pos < end) {
    work++;
    if (work > MAX_DYLD_WORK) {
      return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_INFO bind stream exceeded fail-closed work cap" };
    }
    const b = bytes[pos++]!;
    const opcode = b & 0xf0;
    const imm = b & 0x0f;
    if (opcode === 0x00) {
      continue;
    } else if (opcode === 0x10) {
      dylibOrdinal = imm;
    } else if (opcode === 0x20) {
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld bind stream" };
      dylibOrdinal = u.value;
      pos = u.nextPos;
    } else if (opcode === 0x30) {
      dylibOrdinal = imm === 0 ? 0 : imm - 16;
    } else if (opcode === 0x40) {
      const nameStart = pos;
      while (pos < end && bytes[pos] !== 0) {
        pos++;
        work++;
        if (work > MAX_DYLD_WORK) {
          return { ok: false, code: "macho-bind-truncated", message: "dyld bind symbol name scan exceeded work cap" };
        }
      }
      const nameLen = Math.min(pos - nameStart, 512);
      let sym = "";
      for (let i = 0; i < nameLen; i++) {
        const ch = bytes[nameStart + i]!;
        sym += ch >= 0x20 && ch <= 0x7e ? String.fromCharCode(ch) : "?";
      }
      currentSymName = sym;
      if (currentSymName.length > 0) {
        dyldImportNames.add(currentSymName);
      }
      if (pos < end && bytes[pos] === 0) pos++;
    } else if (opcode === 0x50) {
      continue;
    } else if (opcode === 0x60) {
      const s = readSleb128(bytes, pos, end);
      if (s === null) return { ok: false, code: "macho-bind-truncated", message: "truncated SLEB128 in dyld bind stream" };
      addend = s.value;
      pos = s.nextPos;
    } else if (opcode === 0x70) {
      segIndex = imm;
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld bind stream" };
      segOffset = u.value;
      pos = u.nextPos;
    } else if (opcode === 0x80) {
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld bind stream" };
      segOffset += u.value;
      pos = u.nextPos;
    } else if (opcode === 0x90) {
      const rec = recordSlot();
      if (rec.ok === false) return rec;
      segOffset += 8;
    } else if (opcode === 0xa0) {
      const rec = recordSlot();
      if (rec.ok === false) return rec;
      const u = readUleb128(bytes, pos, end);
      if (u === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld bind stream" };
      segOffset += 8 + u.value;
      pos = u.nextPos;
    } else if (opcode === 0xb0) {
      const rec = recordSlot();
      if (rec.ok === false) return rec;
      segOffset += 8 + imm * 8;
    } else if (opcode === 0xc0) {
      const cnt = readUleb128(bytes, pos, end);
      if (cnt === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld bind stream" };
      pos = cnt.nextPos;
      const skip = readUleb128(bytes, pos, end);
      if (skip === null) return { ok: false, code: "macho-bind-truncated", message: "truncated ULEB128 in dyld bind stream" };
      pos = skip.nextPos;
      for (let i = 0; i < cnt.value; i++) {
        const rec = recordSlot();
        if (rec.ok === false) return rec;
        segOffset += 8 + skip.value;
      }
    } else {
      return { ok: false, code: "macho-bind-truncated", message: `unrecognized dyld bind opcode 0x${b.toString(16)}` };
    }
  }
  return { ok: true };
}

function upperBound(sorted: readonly number[], target: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid]! <= target) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function findSectionForAddrSorted(
  sectionsByAddr: readonly MachOSection64[],
  addr: number,
): MachOSection64 | null {
  let lo = 0;
  let hi = sectionsByAddr.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sectionsByAddr[mid]!.addr <= addr) lo = mid + 1;
    else hi = mid;
  }
  if (lo === 0) return null;
  const cand = sectionsByAddr[lo - 1]!;
  return addr >= cand.addr && addr < cand.addr + cand.size ? cand : null;
}

/** Reads a regular Mach-O binary without following symlinks (on every platform) and enforcing `maxBytes`. */
export function readForeignMachOFileBounded(path: string, maxBytes: number = MAX_FOREIGN_MACHO_BYTES): ReadMachOResult {
  if (path.length === 0 || path.length > 4096 || path.indexOf("\0") >= 0) {
    return { ok: false, kind: "unreadable", detail: "invalid Mach-O path" };
  }
  try {
    const lst = lstatSync(path);
    if (lst.isSymbolicLink()) {
      return { ok: false, kind: "unreadable", detail: `${path} must not be a symbolic link` };
    }
    if (!lst.isFile()) {
      return { ok: false, kind: "unreadable", detail: `${path} is not a regular file` };
    }
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot open ${path}` };
  }
  return readForeignElfFileBounded(path, maxBytes);
}

function filetypeName(ft: number): ForeignMachOFileType | null {
  if (ft === MH_EXECUTE) return "MH_EXECUTE";
  if (ft === MH_DYLIB) return "MH_DYLIB";
  if (ft === MH_OBJECT) return "MH_OBJECT";
  if (ft === MH_BUNDLE) return "MH_BUNDLE";
  return null;
}

function parseCodeSignatureSummary(bytes: Uint8Array, dataoff: number, datasize: number): MachOCodeSignatureInfo {
  if (dataoff <= 0 || datasize < 12 || dataoff + datasize > bytes.length) {
    return { present: true, dataoff, datasize, superblob_valid: false, cs_flags: null };
  }
  const magic = readU32BE(bytes, dataoff);
  const length = readU32BE(bytes, dataoff + 4);
  const count = readU32BE(bytes, dataoff + 8);
  // CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0
  if (magic !== 0xfade0cc0 || length < 12 || length > datasize || count > 64 || 12 + count * 8 > length) {
    return { present: true, dataoff, datasize, superblob_valid: false, cs_flags: null };
  }
  let csFlags: number | null = null;
  for (let i = 0; i < count; i++) {
    const slotType = readU32BE(bytes, dataoff + 12 + i * 8);
    const blobOff = readU32BE(bytes, dataoff + 12 + i * 8 + 4);
    if (slotType === 0 && blobOff >= 12 && blobOff + 16 <= length) {
      const cdMagic = readU32BE(bytes, dataoff + blobOff);
      // CSMAGIC_CODEDIRECTORY = 0xfade0c02
      if (cdMagic === 0xfade0c02) {
        csFlags = readU32BE(bytes, dataoff + blobOff + 12);
      }
    }
  }
  return { present: true, dataoff, datasize, superblob_valid: true, cs_flags: csFlags };
}

function decodeFunctionStarts(
  bytes: Uint8Array,
  dataoff: number,
  datasize: number,
  textBase: number,
): { readonly ok: true; readonly addrs: number[] } | { readonly ok: false; readonly code: string; readonly message: string } {
  const out: number[] = [];
  if (dataoff <= 0 || datasize <= 0) return { ok: true, addrs: out };
  if (dataoff + datasize > bytes.length) {
    return { ok: false, code: "macho-bad-func-starts", message: "LC_FUNCTION_STARTS table past EOF" };
  }
  let pos = dataoff;
  const end = dataoff + datasize;
  let addr = textBase;
  while (pos < end) {
    let val = 0;
    let shift = 0;
    let done = false;
    while (pos < end && shift <= 49) {
      const byte = bytes[pos++]!;
      val += (byte & 0x7f) * Math.pow(2, shift);
      if ((byte & 0x80) === 0) {
        done = true;
        break;
      }
      shift += 7;
    }
    if (!done) {
      return { ok: false, code: "macho-bad-func-starts", message: "truncated ULEB128 in LC_FUNCTION_STARTS" };
    }
    if (val === 0) break;
    if (out.length >= MAX_MACHO_FUNCTION_STARTS) {
      return {
        ok: false,
        code: "macho-bad-func-starts",
        message: `LC_FUNCTION_STARTS entries exceed fail-closed cap of ${String(MAX_MACHO_FUNCTION_STARTS)}`,
      };
    }
    addr += val;
    if (!Number.isSafeInteger(addr)) {
      return { ok: false, code: "macho-bad-func-starts", message: "LC_FUNCTION_STARTS address overflow" };
    }
    out.push(addr);
  }
  return { ok: true, addrs: out };
}

/** Normalizes a `--arch` selector for Mach-O Fat slice extraction or thin-slice verification. */
export function normalizeMachOArchSelector(raw: string): ForeignMachOArchSelector | null {
  const s = raw.trim().toLowerCase();
  if (s === "x86_64" || s === "x64" || s === "amd64" || s === "darwin-x86_64" || s === "linux-x86_64") {
    return "x86_64";
  }
  if (s === "arm64" || s === "aarch64" || s === "darwin-aarch64" || s === "linux-aarch64") {
    return "arm64";
  }
  return null;
}

function fatCpuTypeLabel(cputype: number): string {
  if (cputype === CPU_TYPE_X86_64) return "x86_64";
  if (cputype === CPU_TYPE_ARM64) return "arm64";
  return `0x${cputype.toString(16)}`;
}

/**
 * Extracts a single thin 64-bit Mach-O slice from either a Universal/Fat Mach-O container
 * (Apple `<mach-o/fat.h>`: `FAT_MAGIC` 32-bit or `FAT_MAGIC_64` 64-bit, big-endian on disk)
 * or a thin Mach-O image.
 *
 * Fail-closed invariants (precedent: Apple XNU `fatfile_validate_fatarches` + `<mach-o/fat.h>`):
 * - Rejects Fat binaries without an explicit `arch` selector (`macho-universal-unsupported`).
 * - Rejects little-endian/swapped Fat headers, `nfat_arch === 0`, `nfat_arch > 32` (also rejects Java `.class`),
 *   OOB/truncated/unaligned/overlapping slices, nested Fat headers, duplicate slices for the requested arch,
 *   and inner `mach_header_64.cputype` mismatches against `fat_arch.cputype`.
 * - Enforces `MAX_FOREIGN_MACHO_BYTES` (16 MiB) on every thin slice and `MAX_FOREIGN_FAT_MACHO_BYTES` (32 MiB)
 *   on Universal/Fat containers.
 */
export function extractMachOSlice(
  bytes: Uint8Array,
  arch: ForeignMachOArchSelector | null = null,
): ExtractMachOSliceResult {
  if (bytes.length > MAX_FOREIGN_FAT_MACHO_BYTES) {
    return {
      ok: false,
      code: "macho-too-large",
      message: `Mach-O image (${String(bytes.length)} bytes) exceeds ${String(MAX_FOREIGN_FAT_MACHO_BYTES)}-byte Fat container cap`,
    };
  }
  if (bytes.length < 4) {
    return { ok: false, code: "macho-truncated", message: "image is shorter than the 32-byte mach_header_64" };
  }
  const magicBE = readU32BE(bytes, 0);
  const magicLE = readU32LE(bytes, 0);

  if (magicBE === FAT_MAGIC || magicBE === FAT_MAGIC_64) {
    if (bytes.length < 8) {
      return { ok: false, code: "macho-bad-fat-header", message: "universal/fat Mach-O header truncated (< 8 bytes)" };
    }
    const isFat64 = magicBE === FAT_MAGIC_64;
    const nfatArch = readU32BE(bytes, 4);
    if (nfatArch === 0 || nfatArch > MAX_FAT_ARCHES) {
      return {
        ok: false,
        code: "macho-bad-fat-header",
        message: `invalid universal/fat Mach-O nfat_arch (${String(nfatArch)}; expected 1..${String(MAX_FAT_ARCHES)})`,
      };
    }
    const entrySize = isFat64 ? 32 : 20;
    const headerEnd = 8 + nfatArch * entrySize;
    if (headerEnd > bytes.length) {
      return {
        ok: false,
        code: "macho-bad-fat-header",
        message: `universal/fat Mach-O arch table (${String(headerEnd)} bytes) extends past EOF (${String(bytes.length)})`,
      };
    }

    const slices: MachOFatSliceInfo[] = [];
    for (let i = 0; i < nfatArch; i++) {
      const off = 8 + i * entrySize;
      const cputype = readU32BE(bytes, off);
      const cpusubtype = readU32BE(bytes, off + 4);
      const sliceOffset = isFat64 ? readU64BESafe(bytes, off + 8) : readU32BE(bytes, off + 8);
      const sliceSize = isFat64 ? readU64BESafe(bytes, off + 16) : readU32BE(bytes, off + 12);
      const align = readU32BE(bytes, isFat64 ? off + 24 : off + 16);
      if (sliceOffset === null || sliceSize === null) {
        return {
          ok: false,
          code: "macho-bad-fat-header",
          message: `universal/fat Mach-O slice #${String(i)} has out-of-range 64-bit offset/size`,
        };
      }
      if (align > 30) {
        return {
          ok: false,
          code: "macho-bad-fat-header",
          message: `universal/fat Mach-O slice #${String(i)} has invalid alignment shift ${String(align)}`,
        };
      }
      if (align > 0) {
        const alignBytes = Math.pow(2, align);
        if (sliceOffset % alignBytes !== 0) {
          return {
            ok: false,
            code: "macho-bad-fat-header",
            message: `universal/fat Mach-O slice #${String(i)} offset 0x${sliceOffset.toString(16)} is not aligned to 2^${String(align)}`,
          };
        }
      }
      if (sliceOffset < headerEnd || sliceSize < 32 || sliceOffset + sliceSize > bytes.length) {
        return {
          ok: false,
          code: "macho-fat-slice-oob",
          message: `universal/fat Mach-O slice #${String(i)} (${String(sliceOffset)}..${String(sliceOffset + sliceSize)}) overlaps header or extends past EOF (${String(bytes.length)})`,
        };
      }
      const target: ForeignMachOTargetId | null =
        cputype === CPU_TYPE_X86_64
          ? "darwin-x86_64"
          : cputype === CPU_TYPE_ARM64
            ? "darwin-aarch64"
            : null;
      slices.push({
        cputype,
        cpusubtype,
        target,
        arch: fatCpuTypeLabel(cputype),
        offset: sliceOffset,
        size: sliceSize,
        align,
      });
    }

    // Reject overlapping slices fail-closed (Apple XNU fatfile_validate_fatarches invariant).
    const sortedByOff = slices.slice().sort((a, b) => a.offset - b.offset);
    for (let i = 1; i < sortedByOff.length; i++) {
      const prev = sortedByOff[i - 1]!;
      const cur = sortedByOff[i]!;
      if (prev.offset + prev.size > cur.offset) {
        return {
          ok: false,
          code: "macho-fat-overlapping-slices",
          message: `universal/fat Mach-O slices overlap (${prev.arch} 0x${prev.offset.toString(16)}..0x${(prev.offset + prev.size).toString(16)} vs ${cur.arch} 0x${cur.offset.toString(16)})`,
        };
      }
    }

    // Validate EVERY slice in the Fat container (both selected and unselected) for thin size cap,
    // non-nested Fat headers, valid Mach-O magic, and matching inner cputype.
    const MH_MAGIC_32 = 0xfeedface;
    for (let i = 0; i < slices.length; i++) {
      const s = slices[i]!;
      if (s.size > MAX_FOREIGN_MACHO_BYTES) {
        return {
          ok: false,
          code: "macho-too-large",
          message: `universal/fat Mach-O slice #${String(i)} (${String(s.size)} bytes) exceeds ${String(MAX_FOREIGN_MACHO_BYTES)}-byte cap`,
        };
      }
      const sliceMagicBE = readU32BE(bytes, s.offset);
      const sliceMagicLE = readU32LE(bytes, s.offset);
      if (
        sliceMagicBE === FAT_MAGIC ||
        sliceMagicBE === FAT_MAGIC_64 ||
        sliceMagicLE === FAT_MAGIC ||
        sliceMagicLE === FAT_MAGIC_64
      ) {
        return {
          ok: false,
          code: "macho-bad-fat-header",
          message: `universal/fat Mach-O slice #${String(i)} contains a nested fat header; refusing fail-closed`,
        };
      }
      let sliceInnerCpu: number;
      if (sliceMagicLE === MH_MAGIC_64 || sliceMagicLE === MH_MAGIC_32) {
        sliceInnerCpu = readU32LE(bytes, s.offset + 4);
      } else if (sliceMagicBE === MH_MAGIC_64 || sliceMagicBE === MH_MAGIC_32) {
        sliceInnerCpu = readU32BE(bytes, s.offset + 4);
      } else {
        return {
          ok: false,
          code: "macho-bad-magic",
          message: `universal/fat Mach-O slice #${String(i)} does not start with a valid Mach-O magic`,
        };
      }
      if (sliceInnerCpu !== s.cputype) {
        return {
          ok: false,
          code: "macho-fat-cputype-mismatch",
          message: `universal/fat Mach-O slice #${String(i)} fat_arch cputype 0x${s.cputype.toString(16)} disagrees with inner mach_header cputype 0x${sliceInnerCpu.toString(16)}`,
        };
      }
    }

    const availLabels = slices.map((s) => s.arch);
    if (arch === null) {
      return {
        ok: false,
        code: "macho-universal-unsupported",
        message: `universal/fat Mach-O container detected (slices: ${availLabels.join(", ")}); pass --arch <x86_64|arm64> to select a slice`,
      };
    }

    const wantCpu = arch === "arm64" ? CPU_TYPE_ARM64 : CPU_TYPE_X86_64;
    const matches = slices.filter((s) => s.cputype === wantCpu);
    if (matches.length === 0) {
      return {
        ok: false,
        code: "macho-fat-arch-not-found",
        message: `universal/fat Mach-O does not contain an ${arch} slice (available: ${availLabels.join(", ")})`,
      };
    }
    if (matches.length > 1) {
      return {
        ok: false,
        code: "macho-fat-ambiguous-arch",
        message: `universal/fat Mach-O contains ${String(matches.length)} ${arch} slices; refusing ambiguous slice selection fail-closed`,
      };
    }
    const chosen = matches[0]!;
    if (chosen.size > MAX_FOREIGN_MACHO_BYTES) {
      return {
        ok: false,
        code: "macho-too-large",
        message: `selected ${arch} Mach-O slice (${String(chosen.size)} bytes) exceeds ${String(MAX_FOREIGN_MACHO_BYTES)}-byte cap`,
      };
    }
    const sliceBytes = bytes.subarray(chosen.offset, chosen.offset + chosen.size);
    const innerMagicBE = readU32BE(sliceBytes, 0);
    const innerMagicLE = readU32LE(sliceBytes, 0);
    if (
      innerMagicBE === FAT_MAGIC ||
      innerMagicBE === FAT_MAGIC_64 ||
      innerMagicLE === FAT_MAGIC ||
      innerMagicLE === FAT_MAGIC_64
    ) {
      return {
        ok: false,
        code: "macho-bad-fat-header",
        message: `universal/fat Mach-O ${arch} slice contains a nested fat header; refusing fail-closed`,
      };
    }
    if (innerMagicLE !== MH_MAGIC_64) {
      return {
        ok: false,
        code: "macho-bad-magic",
        message: `selected ${arch} slice does not start with 64-bit little-endian Mach-O magic 0xfeedfacf`,
      };
    }
    const innerCpu = readU32LE(sliceBytes, 4);
    if (innerCpu !== chosen.cputype) {
      return {
        ok: false,
        code: "macho-fat-cputype-mismatch",
        message: `fat_arch cputype 0x${chosen.cputype.toString(16)} disagrees with inner mach_header_64 cputype 0x${innerCpu.toString(16)}`,
      };
    }
    return {
      ok: true,
      bytes: sliceBytes,
      is_fat: true,
      fat_sha256: sha256BytesHex(bytes),
      slice_offset: chosen.offset,
      slice_size: chosen.size,
      available_slices: slices,
    };
  }

  if (magicLE === FAT_MAGIC || magicLE === FAT_MAGIC_64) {
    return {
      ok: false,
      code: "macho-bad-fat-header",
      message: "little-endian fat Mach-O header is invalid (Apple <mach-o/fat.h> requires big-endian FAT_MAGIC/FAT_MAGIC_64)",
    };
  }

  if (bytes.length > MAX_FOREIGN_MACHO_BYTES) {
    return {
      ok: false,
      code: "macho-too-large",
      message: `Mach-O image (${String(bytes.length)} bytes) exceeds ${String(MAX_FOREIGN_MACHO_BYTES)}-byte cap`,
    };
  }
  if (bytes.length < 32) {
    return { ok: false, code: "macho-truncated", message: "image is shorter than the 32-byte mach_header_64" };
  }
  if (arch !== null && magicLE === MH_MAGIC_64) {
    const wantCpu = arch === "arm64" ? CPU_TYPE_ARM64 : CPU_TYPE_X86_64;
    const thinCpu = readU32LE(bytes, 4);
    if (thinCpu !== wantCpu) {
      return {
        ok: false,
        code: "macho-arch-mismatch",
        message: `thin Mach-O cputype 0x${thinCpu.toString(16)} (${fatCpuTypeLabel(thinCpu)}) does not match requested --arch ${arch}`,
      };
    }
  }
  return {
    ok: true,
    bytes,
    is_fat: false,
    fat_sha256: null,
    slice_offset: 0,
    slice_size: bytes.length,
    available_slices: [],
  };
}

/** Resolves either a thin slice or the outer Fat container to the exact thin slice bytes matching `macho`. */
function sliceImageForParsedMachO(
  image: Uint8Array,
  macho: ParsedForeignMachO,
): { readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly code: string; readonly message: string } {
  const fat = macho.fat_slice;
  if (fat === undefined) {
    return { ok: true, bytes: image };
  }
  if (image.length === fat.slice_size && image.length >= 4 && readU32LE(image, 0) === MH_MAGIC_64) {
    return { ok: true, bytes: image };
  }
  if (
    image.length >= fat.slice_offset + fat.slice_size &&
    image.length >= 4 &&
    (readU32BE(image, 0) === FAT_MAGIC || readU32BE(image, 0) === FAT_MAGIC_64)
  ) {
    return { ok: true, bytes: image.subarray(fat.slice_offset, fat.slice_offset + fat.slice_size) };
  }
  return {
    ok: false,
    code: "macho-fat-slice-oob",
    message: "input image does not match parsed Fat Mach-O slice bounds",
  };
}

/**
 * Parses a 64-bit little-endian Mach-O binary (`darwin-x86_64` or `darwin-aarch64`), or extracts
 * the requested slice from a Universal/Fat Mach-O container when `opts.arch` is specified.
 * Fails closed on truncated headers, invalid load commands, OOB segments/sections,
 * Fat/Universal binaries without slice selection, or unsupported CPU types.
 */
export function parseForeignMachO(
  inputBytes: Uint8Array,
  opts: ParseForeignMachOOptions = {},
): MachOParseResult {
  const sliceRes = extractMachOSlice(inputBytes, opts.arch ?? null);
  if (sliceRes.ok === false) return sliceRes;
  const bytes = sliceRes.bytes;
  const fatSliceSummary: MachOFatSliceSummary | undefined = sliceRes.is_fat && sliceRes.fat_sha256 !== null
    ? {
        container_sha256: sliceRes.fat_sha256,
        slice_offset: sliceRes.slice_offset,
        slice_size: sliceRes.slice_size,
        available_arches: sliceRes.available_slices.map((s) => s.arch),
      }
    : undefined;

  const magic = readU32LE(bytes, 0);
  if (magic !== MH_MAGIC_64) {
    return {
      ok: false,
      code: "macho-bad-magic",
      message: "expected 64-bit little-endian Mach-O magic 0xfeedfacf",
    };
  }

  const cputype = readU32LE(bytes, 4);
  const cpusubtype = readU32LE(bytes, 8);
  const filetypeRaw = readU32LE(bytes, 12);
  const ncmds = readU32LE(bytes, 16);
  const sizeofcmds = readU32LE(bytes, 20);
  const flags = readU32LE(bytes, 24);

  let target: ForeignMachOTargetId;
  let archId: ArchId;
  if (cputype === CPU_TYPE_X86_64) {
    target = "darwin-x86_64";
    archId = "linux-x86_64";
  } else if (cputype === CPU_TYPE_ARM64) {
    target = "darwin-aarch64";
    archId = "linux-aarch64";
  } else {
    return {
      ok: false,
      code: "macho-unsupported-arch",
      message: `unsupported Mach-O cputype 0x${cputype.toString(16)} (expected x86_64 0x1000007 or arm64 0x100000c)`,
    };
  }

  const filetype = filetypeName(filetypeRaw);
  if (filetype === null) {
    return {
      ok: false,
      code: "macho-unsupported-filetype",
      message: `unsupported Mach-O filetype ${String(filetypeRaw)}`,
    };
  }

  if (ncmds > MAX_MACHO_LOAD_CMDS) {
    return {
      ok: false,
      code: "macho-too-many-load-cmds",
      message: `Mach-O ncmds (${String(ncmds)}) exceeds limit of ${String(MAX_MACHO_LOAD_CMDS)}`,
    };
  }
  const cmdsEnd = 32 + sizeofcmds;
  if (cmdsEnd > bytes.length) {
    return {
      ok: false,
      code: "macho-bad-load-cmds",
      message: `Mach-O load commands (32 + ${String(sizeofcmds)}) extend past EOF (${String(bytes.length)})`,
    };
  }

  const segments: MachOSegment64[] = [];
  const sections: MachOSection64[] = [];
  const dylibs: string[] = [];
  const wxViolations: string[] = [];

  let symoff = 0;
  let nsyms = 0;
  let stroff = 0;
  let strsize = 0;
  let hasSymtab = false;

  let indirectsymoff = 0;
  let nindirectsyms = 0;
  let nextrel = 0;
  let nlocrel = 0;
  let hasDysymtab = false;

  let funcStartsOff = 0;
  let funcStartsSize = 0;
  let hasFuncStarts = false;

  let chainedFixupsOff = 0;
  let chainedFixupsSize = 0;
  let hasChainedFixups = false;
  let dyldRebaseOff = 0;
  let dyldRebaseSize = 0;

  let dyldBindOff = 0;
  let dyldBindSize = 0;
  let dyldWeakBindOff = 0;
  let dyldWeakBindSize = 0;
  let dyldLazyBindOff = 0;
  let dyldLazyBindSize = 0;
  let hasDyldInfo = false;

  let entryoff: number | null = null;
  let hasLegacyThreadEntry = false;
  const routineInitAddrs: number[] = [];
  let hasUnparseableInitTerm = false;
  let codeSignature: MachOCodeSignatureInfo = {
    present: false,
    dataoff: 0,
    datasize: 0,
    superblob_valid: false,
    cs_flags: null,
  };

  let cmdOff = 32;
  let sectionOrdinal = 0;
  let textSegmentVmaddr: number | null = null;

  for (let c = 0; c < ncmds; c++) {
    if (cmdOff + 8 > cmdsEnd) {
      return { ok: false, code: "macho-bad-load-cmds", message: `truncated load command #${String(c)}` };
    }
    const cmd = readU32LE(bytes, cmdOff);
    const cmdsize = readU32LE(bytes, cmdOff + 4);
    if (cmdsize < 8 || (cmdsize & 3) !== 0 || cmdOff + cmdsize > cmdsEnd) {
      return { ok: false, code: "macho-bad-load-cmds", message: `invalid load command #${String(c)} size ${String(cmdsize)}` };
    }

    if (cmd === LC_SEGMENT_64) {
      if (segments.length >= MAX_MACHO_SEGMENTS) {
        return {
          ok: false,
          code: "macho-too-many-segments",
          message: `Mach-O LC_SEGMENT_64 count exceeds fail-closed limit of ${String(MAX_MACHO_SEGMENTS)}`,
        };
      }
      if (cmdsize < 72) {
        return { ok: false, code: "macho-bad-segment", message: "truncated LC_SEGMENT_64" };
      }
      const segname = readFixedName(bytes, cmdOff + 8, 16);
      const vmaddr = readU64LESafe(bytes, cmdOff + 24);
      const vmsize = readU64LESafe(bytes, cmdOff + 32);
      const fileoff = readU64LESafe(bytes, cmdOff + 40);
      const filesize = readU64LESafe(bytes, cmdOff + 48);
      const maxprot = readU32LE(bytes, cmdOff + 56);
      const initprot = readU32LE(bytes, cmdOff + 60);
      const nsects = readU32LE(bytes, cmdOff + 64);
      const segFlags = readU32LE(bytes, cmdOff + 68);
      if (vmaddr === null || vmsize === null || fileoff === null || filesize === null) {
        return { ok: false, code: "macho-bad-segment", message: `segment ${segname} has out-of-range 64-bit address/size` };
      }
      if (fileoff + filesize > bytes.length) {
        return {
          ok: false,
          code: "macho-segment-oob",
          message: `segment ${segname} file range (${String(fileoff)}..${String(fileoff + filesize)}) exceeds EOF (${String(bytes.length)})`,
        };
      }
      if (72 + nsects * 80 > cmdsize) {
        return { ok: false, code: "macho-bad-segment", message: `segment ${segname} sections exceed cmdsize` };
      }
      if (sectionOrdinal + nsects > MAX_MACHO_SECTIONS) {
        return { ok: false, code: "macho-too-many-sections", message: "Mach-O section count exceeds limit" };
      }
      if ((initprot & VM_PROT_WRITE) !== 0 && (initprot & VM_PROT_EXECUTE) !== 0) {
        wxViolations.push(`segment ${segname} has simultaneous VM_PROT_WRITE and VM_PROT_EXECUTE (initprot=0x${initprot.toString(16)})`);
      }
      if (segname === "__TEXT" && textSegmentVmaddr === null) {
        textSegmentVmaddr = vmaddr;
      }
      segments.push({
        segname,
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        nsects,
        flags: segFlags,
      });

      for (let s = 0; s < nsects; s++) {
        sectionOrdinal += 1;
        const sOff = cmdOff + 72 + s * 80;
        const sectname = readFixedName(bytes, sOff, 16);
        const sSegname = readFixedName(bytes, sOff + 16, 16);
        const addr = readU64LESafe(bytes, sOff + 32);
        const size = readU64LESafe(bytes, sOff + 40);
        const offset = readU32LE(bytes, sOff + 48);
        const align = readU32LE(bytes, sOff + 52);
        const nreloc = readU32LE(bytes, sOff + 60);
        const sFlags = readU32LE(bytes, sOff + 64);
        const reserved1 = readU32LE(bytes, sOff + 68);
        const reserved2 = readU32LE(bytes, sOff + 72);
        if (addr === null || size === null) {
          return { ok: false, code: "macho-bad-section", message: `section ${sSegname},${sectname} has out-of-range addr/size` };
        }
        const secType = sFlags & SECTION_TYPE_MASK;
        const isZeroFill = secType === S_ZEROFILL || secType === S_GB_ZEROFILL;
        if (!isZeroFill && size > 0) {
          if (offset < cmdsEnd) {
            return {
              ok: false,
              code: "macho-section-header-overlap",
              message: `section ${sSegname},${sectname} file offset 0x${offset.toString(16)} overlaps mach_header_64/load commands (0..0x${cmdsEnd.toString(16)})`,
            };
          }
          if (offset + size > bytes.length) {
            return {
              ok: false,
              code: "macho-section-oob",
              message: `section ${sSegname},${sectname} extends past EOF`,
            };
          }
          if (filesize > 0 && (offset < fileoff || offset + size > fileoff + filesize)) {
            return {
              ok: false,
              code: "macho-section-oob",
              message: `section ${sSegname},${sectname} lies outside parent segment ${segname}`,
            };
          }
        }
        const isStubs = secType === S_SYMBOL_STUBS;
        const hasInsnAttr =
          isStubs ||
          (sFlags & S_ATTR_PURE_INSTRUCTIONS) !== 0 ||
          (sFlags & S_ATTR_SOME_INSTRUCTIONS) !== 0;
        const isExecutable =
          !isZeroFill &&
          size > 0 &&
          ((initprot & VM_PROT_EXECUTE) !== 0 || hasInsnAttr);
        if (hasInsnAttr && !isZeroFill && size > 0 && target === "darwin-aarch64") {
          if ((addr & 3) !== 0 || (offset & 3) !== 0 || (size & 3) !== 0) {
            return {
              ok: false,
              code: "macho-unaligned-section",
              message: `AArch64 instruction section ${sSegname},${sectname} is not 4-byte aligned`,
            };
          }
        }
        sections.push({
          index: sectionOrdinal,
          sectname,
          segname: sSegname,
          addr,
          size,
          offset,
          align,
          nreloc,
          flags: sFlags,
          reserved1,
          reserved2,
          isExecutable,
          isZeroFill,
          isStubs,
        });
      }
    } else if (cmd === LC_SYMTAB) {
      if (cmdsize < 24) {
        return { ok: false, code: "macho-bad-symtab", message: "truncated LC_SYMTAB" };
      }
      symoff = readU32LE(bytes, cmdOff + 8);
      nsyms = readU32LE(bytes, cmdOff + 12);
      stroff = readU32LE(bytes, cmdOff + 16);
      strsize = readU32LE(bytes, cmdOff + 20);
      if (nsyms > MAX_MACHO_SYMBOLS) {
        return { ok: false, code: "macho-too-many-symbols", message: `LC_SYMTAB nsyms (${String(nsyms)}) exceeds limit` };
      }
      if (nsyms > 0 && symoff + nsyms * 16 > bytes.length) {
        return { ok: false, code: "macho-bad-symtab", message: "LC_SYMTAB symbol array extends past EOF" };
      }
      if (strsize > 0 && stroff + strsize > bytes.length) {
        return { ok: false, code: "macho-bad-symtab", message: "LC_SYMTAB string table extends past EOF" };
      }
      hasSymtab = true;
    } else if (cmd === LC_DYSYMTAB) {
      if (cmdsize < DYSYMTAB_CMD_SIZE) {
        return { ok: false, code: "macho-bad-dysymtab", message: "truncated LC_DYSYMTAB" };
      }
      indirectsymoff = readU32LE(bytes, cmdOff + DYSYMTAB_INDIRECTSYMOFF_OFFSET);
      nindirectsyms = readU32LE(bytes, cmdOff + DYSYMTAB_NINDIRECTSYMS_OFFSET);
      const extreloff = readU32LE(bytes, cmdOff + DYSYMTAB_EXTRELOFF_OFFSET);
      nextrel = readU32LE(bytes, cmdOff + DYSYMTAB_NEXTREL_OFFSET);
      const locreloff = readU32LE(bytes, cmdOff + DYSYMTAB_LOCRELOFF_OFFSET);
      nlocrel = readU32LE(bytes, cmdOff + DYSYMTAB_NLOCREL_OFFSET);
      if (nindirectsyms > MAX_MACHO_SYMBOLS || (nindirectsyms > 0 && indirectsymoff + nindirectsyms * 4 > bytes.length)) {
        return { ok: false, code: "macho-bad-dysymtab", message: "LC_DYSYMTAB indirect symbol table invalid or past EOF" };
      }
      if ((nextrel > 0 && extreloff === 0) || (nlocrel > 0 && locreloff === 0)) {
        // Still flagged as executable-fixup violation below (fail closed even if offset is 0).
      }
      hasDysymtab = true;
    } else if (
      cmd === LC_LOAD_DYLIB ||
      cmd === LC_LAZY_LOAD_DYLIB ||
      cmd === LC_LOAD_WEAK_DYLIB ||
      cmd === LC_REEXPORT_DYLIB ||
      cmd === LC_LOAD_UPWARD_DYLIB
    ) {
      if (dylibs.length >= MAX_MACHO_DYLIBS) {
        return {
          ok: false,
          code: "macho-too-many-dylibs",
          message: `Mach-O dylib load command count exceeds fail-closed limit of ${String(MAX_MACHO_DYLIBS)}`,
        };
      }
      if (cmdsize >= 24) {
        const nameOff = readU32LE(bytes, cmdOff + 8);
        if (nameOff >= 24 && nameOff < cmdsize) {
          const dylibName = readCStringBounded(bytes, cmdOff + nameOff, cmdOff + cmdsize, 512);
          if (dylibName !== null && dylibName.length > 0) {
            dylibs.push(dylibName);
          }
        }
      }
    } else if (cmd === LC_CODE_SIGNATURE) {
      if (cmdsize < 16) {
        return { ok: false, code: "macho-bad-codesig", message: "truncated LC_CODE_SIGNATURE" };
      }
      const dataoff = readU32LE(bytes, cmdOff + 8);
      const datasize = readU32LE(bytes, cmdOff + 12);
      codeSignature = parseCodeSignatureSummary(bytes, dataoff, datasize);
    } else if (cmd === LC_FUNCTION_STARTS) {
      if (cmdsize < 16) {
        return { ok: false, code: "macho-bad-func-starts", message: "truncated LC_FUNCTION_STARTS" };
      }
      funcStartsOff = readU32LE(bytes, cmdOff + 8);
      funcStartsSize = readU32LE(bytes, cmdOff + 12);
      if (funcStartsSize > 0 && funcStartsOff + funcStartsSize > bytes.length) {
        return { ok: false, code: "macho-bad-func-starts", message: "LC_FUNCTION_STARTS table past EOF" };
      }
      if (funcStartsSize > 0) hasFuncStarts = true;
    } else if (cmd === LC_MAIN) {
      if (cmdsize >= 24) {
        entryoff = readU64LESafe(bytes, cmdOff + 8);
      }
    } else if (cmd === LC_ROUTINES_64) {
      if (cmdsize < 72) {
        hasUnparseableInitTerm = true;
      } else {
        const initAddr = readU64LESafe(bytes, cmdOff + 8);
        if (initAddr === null) {
          hasUnparseableInitTerm = true;
        } else if (initAddr > 0) {
          routineInitAddrs.push(initAddr);
        }
      }
    } else if (cmd === LC_THREAD || cmd === LC_UNIXTHREAD) {
      hasLegacyThreadEntry = true;
    } else if (cmd === LC_DYLD_CHAINED_FIXUPS) {
      if (cmdsize < 16) {
        return { ok: false, code: "macho-bind-truncated", message: "truncated LC_DYLD_CHAINED_FIXUPS" };
      }
      const off = readU32LE(bytes, cmdOff + 8);
      const sz = readU32LE(bytes, cmdOff + 12);
      if (sz > 0 && off + sz > bytes.length) {
        return { ok: false, code: "macho-bind-truncated", message: "LC_DYLD_CHAINED_FIXUPS data past EOF" };
      }
      if (sz > 0) {
        chainedFixupsOff = off;
        chainedFixupsSize = sz;
        hasChainedFixups = true;
      }
    } else if (cmd === LC_DYLD_INFO || cmd === LC_DYLD_INFO_ONLY) {
      if (cmdsize < 48) {
        return { ok: false, code: "macho-bind-truncated", message: "truncated LC_DYLD_INFO" };
      }
      dyldRebaseOff = readU32LE(bytes, cmdOff + 8);
      dyldRebaseSize = readU32LE(bytes, cmdOff + 12);
      dyldBindOff = readU32LE(bytes, cmdOff + 16);
      dyldBindSize = readU32LE(bytes, cmdOff + 20);
      dyldWeakBindOff = readU32LE(bytes, cmdOff + 24);
      dyldWeakBindSize = readU32LE(bytes, cmdOff + 28);
      dyldLazyBindOff = readU32LE(bytes, cmdOff + 32);
      dyldLazyBindSize = readU32LE(bytes, cmdOff + 36);
      hasDyldInfo = true;
    }

    cmdOff += cmdsize;
  }

  // Parse symbols (nlist_64: 16 bytes each)
  const rawNamesByIndex: string[] = [];
  const isExternalUndefByIndex: boolean[] = [];
  const undefinedSymbols: string[] = [];
  const importBindings: MachOImportBinding[] = [];
  const definedRaw: {
    readonly name: string;
    readonly sectionIndex: number;
    readonly vaddr: number;
    readonly external: boolean;
  }[] = [];

  if (hasSymtab && nsyms > 0) {
    const strEnd = stroff + strsize;
    for (let i = 0; i < nsyms; i++) {
      const off = symoff + i * 16;
      const nStrx = readU32LE(bytes, off);
      const nType = bytes[off + 4]!;
      const nSect = bytes[off + 5]!;
      const nDesc = readU16LE(bytes, off + 6);
      const nValue = readU64LESafe(bytes, off + 8);
      const name =
        nStrx > 0 && nStrx < strsize
          ? (readCStringBounded(bytes, stroff + nStrx, strEnd, 512) ?? "")
          : "";
      rawNamesByIndex.push(name);
      const isExtUndef =
        (nType & N_STAB) === 0 && (nType & N_TYPE) === N_UNDF && (nType & N_EXT) !== 0 && name.length > 0;
      isExternalUndefByIndex.push(isExtUndef);
      if ((nType & N_STAB) !== 0) continue;
      const kind = nType & N_TYPE;
      if (kind === N_UNDF) {
        if (name.length > 0) {
          undefinedSymbols.push(name);
          const libOrd = (nDesc >>> 8) & 0xff;
          const dPath = libOrd >= 1 && libOrd <= dylibs.length ? (dylibs[libOrd - 1] ?? null) : null;
          importBindings.push({ symbol: name, dylib_ordinal: libOrd, dylib_path: dPath });
        }
      } else if (kind === N_SECT && nSect >= 1 && nSect <= sections.length && nValue !== null && name.length > 0) {
        definedRaw.push({
          name,
          sectionIndex: nSect,
          vaddr: nValue,
          external: (nType & N_EXT) !== 0,
        });
      }
    }
  }

  // Reject overlapping executable LC_SEGMENT_64 mappings (in VA or file offset) fail-closed so an
  // executable file alias cannot hide relative branch targets or bypass section coverage.
  const execSegments = segments.filter(
    (s) => ((s.initprot & VM_PROT_EXECUTE) !== 0 || (s.maxprot & VM_PROT_EXECUTE) !== 0) && s.filesize > 0,
  );
  const execSegsByVa = execSegments
    .slice()
    .sort((a, b) => (a.vmaddr !== b.vmaddr ? a.vmaddr - b.vmaddr : a.vmsize - b.vmsize));
  for (let i = 1; i < execSegsByVa.length; i++) {
    const prev = execSegsByVa[i - 1]!;
    const cur = execSegsByVa[i]!;
    const prevEnd = prev.vmaddr + Math.max(prev.vmsize, prev.filesize);
    if (cur.vmaddr < prevEnd) {
      return {
        ok: false,
        code: "macho-overlapping-exec-segments",
        message: `executable Mach-O segments ${prev.segname} and ${cur.segname} overlap in VA`,
      };
    }
  }
  const execSegsByOff = execSegments
    .slice()
    .sort((a, b) => (a.fileoff !== b.fileoff ? a.fileoff - b.fileoff : a.filesize - b.filesize));
  for (let i = 1; i < execSegsByOff.length; i++) {
    const prev = execSegsByOff[i - 1]!;
    const cur = execSegsByOff[i]!;
    if (cur.fileoff < prev.fileoff + prev.filesize) {
      return {
        ok: false,
        code: "macho-overlapping-exec-segments",
        message: `executable Mach-O segments ${prev.segname} and ${cur.segname} overlap in file offset`,
      };
    }
  }

  // Reject overlapping non-empty sections in VA (and overlapping executable sections in file offset)
  // fail-closed so binary search over `sectionsByAddr` is strictly over non-empty, non-overlapping sections.
  const nonEmptySections = sections.filter((s) => s.size > 0);
  const sectionsByAddr = nonEmptySections
    .slice()
    .sort((a, b) => (a.addr !== b.addr ? a.addr - b.addr : a.size - b.size));
  for (let i = 1; i < sectionsByAddr.length; i++) {
    const prev = sectionsByAddr[i - 1]!;
    const cur = sectionsByAddr[i]!;
    if (cur.addr < prev.addr + prev.size) {
      return {
        ok: false,
        code: "macho-overlapping-sections",
        message: `Mach-O sections ${prev.segname},${prev.sectname} and ${cur.segname},${cur.sectname} overlap in VA`,
      };
    }
  }
  const execSectionsByOff = nonEmptySections
    .filter((s) => s.isExecutable)
    .sort((a, b) => (a.offset !== b.offset ? a.offset - b.offset : a.size - b.size));
  for (let i = 1; i < execSectionsByOff.length; i++) {
    const prev = execSectionsByOff[i - 1]!;
    const cur = execSectionsByOff[i]!;
    if (cur.offset < prev.offset + prev.size) {
      return {
        ok: false,
        code: "macho-overlapping-sections",
        message: `executable Mach-O sections ${prev.segname},${prev.sectname} and ${cur.segname},${cur.sectname} overlap in file offset`,
      };
    }
  }

  // Collect function start boundaries per section so every symbol gets an exact non-overlapping size.
  // Filter defined symbols to strictly in-section addresses BEFORE adding them to `boundsBySection`
  // so out-of-section nlist_64 values can never enlarge a preceding symbol past its section end.
  let funcStartAddrs: number[] = [];
  if (hasFuncStarts && textSegmentVmaddr !== null) {
    const fsDec = decodeFunctionStarts(bytes, funcStartsOff, funcStartsSize, textSegmentVmaddr);
    if (fsDec.ok === false) return fsDec;
    funcStartAddrs = fsDec.addrs;
  }

  const boundsBySection = new Map<number, number[]>();
  const validDefined: {
    readonly name: string;
    readonly sectionIndex: number;
    readonly vaddr: number;
    readonly external: boolean;
  }[] = [];
  for (let i = 0; i < definedRaw.length; i++) {
    const d = definedRaw[i]!;
    const sec = sections[d.sectionIndex - 1]!;
    if (d.vaddr < sec.addr || d.vaddr >= sec.addr + sec.size) continue;
    validDefined.push(d);
    let list = boundsBySection.get(d.sectionIndex);
    if (list === undefined) {
      list = [];
      boundsBySection.set(d.sectionIndex, list);
    }
    list.push(d.vaddr);
  }
  for (let i = 0; i < funcStartAddrs.length; i++) {
    const a = funcStartAddrs[i]!;
    const sec = findSectionForAddrSorted(sectionsByAddr, a);
    if (sec === null) {
      return {
        ok: false,
        code: "macho-bad-func-starts",
        message: `LC_FUNCTION_STARTS entry 0x${a.toString(16)} does not map to any Mach-O section`,
      };
    }
    let list = boundsBySection.get(sec.index);
    if (list === undefined) {
      list = [];
      boundsBySection.set(sec.index, list);
    }
    list.push(a);
  }
  for (const [, list] of boundsBySection) {
    list.sort((a, b) => a - b);
  }

  const symbols: MachOSymbolEntry[] = [];
  for (let i = 0; i < validDefined.length; i++) {
    const d = validDefined[i]!;
    const sec = sections[d.sectionIndex - 1]!;
    const rel = d.vaddr - sec.addr;
    const fileOffset = sec.isZeroFill ? 0 : sec.offset + rel;
    const sortedStarts = boundsBySection.get(d.sectionIndex) ?? [];
    const nextIdx = upperBound(sortedStarts, d.vaddr);
    const secEndVa = sec.addr + sec.size;
    const rawNext = nextIdx < sortedStarts.length ? sortedStarts[nextIdx]! : secEndVa;
    const nextAddr = Math.min(rawNext, secEndVa);
    const size = Math.max(0, nextAddr - d.vaddr);
    const unprefixed = d.name.startsWith("_") ? d.name.slice(1) : d.name;
    symbols.push({
      name: d.name,
      unprefixed_name: unprefixed,
      section_index: d.sectionIndex,
      section_name: `${sec.segname},${sec.sectname}`,
      vaddr: d.vaddr,
      file_offset: fileOffset,
      size,
      external: d.external,
      is_text: sec.isExecutable && !sec.isStubs,
    });
  }
  symbols.sort((a, b) => (a.vaddr !== b.vaddr ? a.vaddr - b.vaddr : a.name.localeCompare(b.name)));

  // Resolve __TEXT,__stubs entries via LC_DYSYMTAB indirect symbol table!
  const stubs: MachOStubEntry[] = [];
  if (hasDysymtab && nindirectsyms > 0 && rawNamesByIndex.length > 0) {
    for (let s = 0; s < sections.length; s++) {
      const sec = sections[s]!;
      if (!sec.isStubs || sec.reserved2 === 0 || sec.size === 0) continue;
      const stride = sec.reserved2;
      const count = Math.floor(sec.size / stride);
      for (let i = 0; i < count; i++) {
        const indIdx = sec.reserved1 + i;
        if (indIdx >= nindirectsyms) break;
        const symIdx = readU32LE(bytes, indirectsymoff + indIdx * 4);
        if ((symIdx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) !== 0) continue;
        if (symIdx >= rawNamesByIndex.length) continue;
        const targetSym = rawNamesByIndex[symIdx]!;
        if (targetSym.length === 0) continue;
        stubs.push({
          vaddr: sec.addr + i * stride,
          file_offset: sec.offset + i * stride,
          size: stride,
          target_symbol: targetSym,
        });
      }
    }
  }

  // Collect verified external binding slot VAs directly from `LC_DYLD_CHAINED_FIXUPS` (bind=1) or
  // `LC_DYLD_INFO`/`LC_DYLD_INFO_ONLY` bind/lazy-bind opcode streams. Slots without an actual dyld
  // external binding entry (e.g., rebases or unverified GOT metadata) are NEVER trusted.
  const verifiedDyldBindSlots = new Map<number, string>();
  const chainedRebaseTargets = new Map<number, number>();
  const dyldImportNames = new Set<string>();
  const execFixupViolations: string[] = [];
  if (hasDysymtab && (nextrel > 0 || nlocrel > 0)) {
    execFixupViolations.push(
      `LC_DYSYMTAB declares ${String(nextrel)} external and ${String(nlocrel)} local dynamic relocation(s) that can rewrite executable bytes at load time`,
    );
  }
  if (hasChainedFixups) {
    const cfRes = collectVerifiedChainedBindSlots(
      bytes,
      chainedFixupsOff,
      chainedFixupsSize,
      segments,
      sections,
      dylibs,
      textSegmentVmaddr,
      verifiedDyldBindSlots,
      chainedRebaseTargets,
      dyldImportNames,
      importBindings,
      execFixupViolations,
    );
    if (cfRes.ok === false) return cfRes;
  }
  if (hasDyldInfo) {
    const r0 = collectDyldInfoRebaseFixups(
      bytes,
      dyldRebaseOff,
      dyldRebaseSize,
      segments,
      sections,
      execFixupViolations,
    );
    if (r0.ok === false) return r0;
    const b1 = collectVerifiedDyldInfoBindSlots(
      bytes,
      dyldBindOff,
      dyldBindSize,
      segments,
      sections,
      dylibs,
      verifiedDyldBindSlots,
      dyldImportNames,
      importBindings,
      execFixupViolations,
    );
    if (b1.ok === false) return b1;
    const b2 = collectVerifiedDyldInfoBindSlots(
      bytes,
      dyldWeakBindOff,
      dyldWeakBindSize,
      segments,
      sections,
      dylibs,
      verifiedDyldBindSlots,
      dyldImportNames,
      importBindings,
      execFixupViolations,
    );
    if (b2.ok === false) return b2;
    const b3 = collectVerifiedDyldInfoBindSlots(
      bytes,
      dyldLazyBindOff,
      dyldLazyBindSize,
      segments,
      sections,
      dylibs,
      verifiedDyldBindSlots,
      dyldImportNames,
      importBindings,
      execFixupViolations,
    );
    if (b3.ok === false) return b3;
  }

  // Merge every dyld-bound import symbol name into `undefinedSymbols` so denylist/policy checks
  // catch forbidden imports even when `LC_SYMTAB` is stripped or omits them.
  for (const name of dyldImportNames) {
    undefinedSymbols.push(name);
  }

  // Resolve verified READ-ONLY external GOT slots (`S_NON_LAZY_SYMBOL_POINTERS` inside a segment
  // that is either `SG_READ_ONLY` (e.g. `__DATA_CONST`, mprotected RO by dyld after binding) or
  // strictly non-writable (`initprot & WRITE == 0 && maxprot & WRITE == 0`)).
  // Writable `__DATA,__la_symbol_ptr` / non-const `__got` slots are NEVER trusted as canonical
  // stub targets because executable stores could rewrite them at runtime to hijack control flow!
  const isSlotSectionReadOnlyAfterBind = (sec: MachOSection64): boolean => {
    for (let k = 0; k < segments.length; k++) {
      const seg = segments[k]!;
      if (seg.segname !== sec.segname) continue;
      const inVa = sec.addr >= seg.vmaddr && sec.addr + sec.size <= seg.vmaddr + Math.max(seg.vmsize, seg.filesize);
      if (!inVa) continue;
      if ((seg.flags & SG_READ_ONLY) !== 0) return true;
      if ((seg.initprot & VM_PROT_WRITE) === 0 && (seg.maxprot & VM_PROT_WRITE) === 0) return true;
      return false;
    }
    return false;
  };
  const externalPointerSlots: number[] = [];
  const MAX_POINTER_SLOTS_TOTAL = 65536;
  let totalPointerSlotsChecked = 0;
  if (hasDysymtab && nindirectsyms > 0 && isExternalUndefByIndex.length > 0 && verifiedDyldBindSlots.size > 0) {
    for (let s = 0; s < sections.length; s++) {
      const sec = sections[s]!;
      const secType = sec.flags & SECTION_TYPE_MASK;
      if (secType !== S_NON_LAZY_SYMBOL_POINTERS) continue;
      if (sec.isZeroFill || sec.size < 8) continue;
      if (!isSlotSectionReadOnlyAfterBind(sec)) continue;
      const remainingIndirect = Math.max(0, nindirectsyms - sec.reserved1);
      const maxFileSlots = Math.floor(Math.max(0, bytes.length - sec.offset) / 8);
      const count = Math.min(Math.floor(sec.size / 8), remainingIndirect, maxFileSlots);
      for (let i = 0; i < count; i++) {
        totalPointerSlotsChecked++;
        if (totalPointerSlotsChecked > MAX_POINTER_SLOTS_TOTAL) {
          return {
            ok: false,
            code: "macho-pointer-slots-truncated",
            message: `Mach-O pointer section slots exceed fail-closed cap of ${String(MAX_POINTER_SLOTS_TOTAL)}`,
          };
        }
        const indIdx = sec.reserved1 + i;
        if (indIdx >= nindirectsyms) break;
        const slotVa = sec.addr + i * 8;
        const boundName = verifiedDyldBindSlots.get(slotVa);
        if (boundName === undefined) continue;
        const symIdx = readU32LE(bytes, indirectsymoff + indIdx * 4);
        if ((symIdx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) !== 0) continue;
        if (symIdx >= isExternalUndefByIndex.length || !isExternalUndefByIndex[symIdx]) continue;
        const symtabName = rawNamesByIndex[symIdx] ?? "";
        if (symtabName !== boundName) {
          return {
            ok: false,
            code: "macho-bind-name-mismatch",
            message: `GOT/pointer slot 0x${slotVa.toString(16)} symtab name "${symtabName}" disagrees with dyld bind name "${boundName}"`,
          };
        }
        const slotFileOff = sec.offset + i * 8;
        if (slotFileOff + 8 > bytes.length) break;
        const lo = readU32LE(bytes, slotFileOff);
        const hi = readU32LE(bytes, slotFileOff + 4);
        // Accept only unbound (0) or dyld chained-fixup external bind (bit 63 = 1 for ptr64,
        // bit 62 = 1 for arm64e) slots; refuse any slot whose on-disk bytes hold an internal image pointer.
        if ((lo === 0 && hi === 0) || (hi & 0x80000000) !== 0 || (hi & 0x40000000) !== 0) {
          externalPointerSlots.push(slotVa);
        }
      }
    }
  }

  // Extract module initializer & terminator entry VAs (`S_MOD_INIT_FUNC_POINTERS`, `S_MOD_TERM_FUNC_POINTERS`,
  // `S_THREAD_LOCAL_INIT_FUNCTION_POINTERS`, `S_INIT_FUNC_OFFSETS`, and `LC_ROUTINES_64`) so whole-image
  // verification and patch isolation treat every dyld-invoked initializer/terminator target as an entry point.
  // Resolve every initializer/terminator section strictly through the LC_SEGMENT_64 VM mapping dyld uses,
  // and reject sections whose file offset disagrees with their segment mapping.
  const initTermSet = new Set<number>(routineInitAddrs);
  const MAX_INIT_TERM_ENTRIES = 65536;
  let initTermWork = 0;
  for (let s = 0; s < sections.length; s++) {
    const sec = sections[s]!;
    const secType = sec.flags & SECTION_TYPE_MASK;
    if (
      secType !== S_MOD_INIT_FUNC_POINTERS &&
      secType !== S_MOD_TERM_FUNC_POINTERS &&
      secType !== S_THREAD_LOCAL_INIT_FUNCTION_POINTERS &&
      secType !== S_INIT_FUNC_OFFSETS
    ) {
      continue;
    }
    if (sec.size === 0) continue;
    if (sec.isZeroFill || sec.offset + sec.size > bytes.length) {
      hasUnparseableInitTerm = true;
      continue;
    }
    const mapped = resolveMachOVaRangeToFileOffset(segments, sec.addr, sec.size, bytes.length);
    if (mapped.ok === false) {
      return {
        ok: false,
        code:
          mapped.code === "macho-ambiguous-segment-mapping"
            ? mapped.code
            : "macho-section-segment-mismatch",
        message: `initializer/terminator section ${sec.segname},${sec.sectname} at VA 0x${sec.addr.toString(16)} cannot be resolved through LC_SEGMENT_64 mapping: ${mapped.message}`,
      };
    }
    if (mapped.fileOffset !== sec.offset) {
      return {
        ok: false,
        code: "macho-section-segment-mismatch",
        message: `initializer/terminator section ${sec.segname},${sec.sectname} file offset 0x${sec.offset.toString(16)} disagrees with segment ${mapped.segment.segname} mapping 0x${mapped.fileOffset.toString(16)} for VA 0x${sec.addr.toString(16)}`,
      };
    }
    const secMappedFileOff = mapped.fileOffset;
    if (secType === S_INIT_FUNC_OFFSETS) {
      if ((sec.size & 3) !== 0 || textSegmentVmaddr === null) {
        hasUnparseableInitTerm = true;
        continue;
      }
      const cnt = sec.size / 4;
      for (let i = 0; i < cnt; i++) {
        initTermWork++;
        if (initTermWork > MAX_INIT_TERM_ENTRIES) {
          hasUnparseableInitTerm = true;
          break;
        }
        const relOff = readU32LE(bytes, secMappedFileOff + i * 4);
        initTermSet.add(textSegmentVmaddr + relOff);
      }
    } else {
      if ((sec.size & 7) !== 0) {
        hasUnparseableInitTerm = true;
        continue;
      }
      const cnt = sec.size / 8;
      for (let i = 0; i < cnt; i++) {
        initTermWork++;
        if (initTermWork > MAX_INIT_TERM_ENTRIES) {
          hasUnparseableInitTerm = true;
          break;
        }
        const slotVa = sec.addr + i * 8;
        const chainedTgt = chainedRebaseTargets.get(slotVa);
        if (chainedTgt !== undefined) {
          initTermSet.add(chainedTgt);
        } else if (verifiedDyldBindSlots.has(slotVa)) {
          hasUnparseableInitTerm = true;
        } else {
          const ptrVa = readU64LESafe(bytes, secMappedFileOff + i * 8);
          if (ptrVa === null || ptrVa === 0) {
            hasUnparseableInitTerm = true;
          } else {
            initTermSet.add(ptrVa);
          }
        }
      }
    }
  }
  const initTermEntries = Array.from(initTermSet).sort((a, b) => a - b);

  // Deduplicate undefined symbols deterministically
  const undefSet = new Set<string>(undefinedSymbols);
  const sortedUndef = Array.from(undefSet).sort();

  const machoSha = sha256BytesHex(bytes);
  return {
    ok: true,
    macho: {
      macho_sha256: machoSha,
      target,
      arch_id: archId,
      cputype,
      cpusubtype,
      filetype,
      flags,
      pie: (flags & 0x200000) !== 0,
      cmds_end: cmdsEnd,
      entryoff,
      has_legacy_thread_entry: hasLegacyThreadEntry,
      init_term_entries: initTermEntries,
      has_unparseable_init_term: hasUnparseableInitTerm,
      segments,
      sections,
      symbols,
      undefined_symbols: sortedUndef,
      import_bindings: importBindings,
      stubs,
      external_pointer_slots: externalPointerSlots,
      dylibs,
      code_signature: codeSignature,
      wx_violations: wxViolations,
      exec_fixup_violations: execFixupViolations,
      function_starts_present: hasFuncStarts,
      ...(fatSliceSummary !== undefined ? { fat_slice: fatSliceSummary } : {}),
    },
  };
}

export type ResolvedMachOSymbol = {
  readonly ok: true;
  readonly symbol: MachOSymbolEntry;
  readonly bytes: readonly number[];
  readonly code_sha256: string;
  readonly target: ForeignMachOTargetId;
  readonly arch_id: ArchId;
};

export type ResolveMachOSymbolResult =
  | ResolvedMachOSymbol
  | { readonly ok: false; readonly code: string; readonly message: string };

function resolveMachOVaRangeToFileOffset(
  segments: readonly MachOSegment64[],
  vaddr: number,
  size: number,
  imageLength: number,
):
  | { readonly ok: true; readonly fileOffset: number; readonly segment: MachOSegment64 }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  const endVa = vaddr + size;
  let owner: MachOSegment64 | null = null;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    const segSpan = Math.max(seg.vmsize, seg.filesize);
    if (segSpan <= 0) continue;
    const segEnd = seg.vmaddr + segSpan;
    if (seg.vmaddr < endVa && segEnd > vaddr) {
      if (owner !== null) {
        return {
          ok: false,
          code: "macho-ambiguous-segment-mapping",
          message: `VA range 0x${vaddr.toString(16)}..0x${endVa.toString(16)} overlaps multiple LC_SEGMENT_64 mappings (${owner.segname}, ${seg.segname})`,
        };
      }
      owner = seg;
    }
  }
  if (owner === null) {
    return {
      ok: false,
      code: "macho-unmapped-symbol",
      message: `VA range 0x${vaddr.toString(16)}..0x${endVa.toString(16)} is not mapped by any LC_SEGMENT_64 segment`,
    };
  }
  const fileBackedSpan = Math.min(owner.vmsize, owner.filesize);
  if (vaddr < owner.vmaddr || endVa > owner.vmaddr + fileBackedSpan) {
    return {
      ok: false,
      code: "macho-unmapped-symbol",
      message: `VA range 0x${vaddr.toString(16)}..0x${endVa.toString(16)} exceeds file-backed span of segment ${owner.segname}`,
    };
  }
  const fileOffset = owner.fileoff + (vaddr - owner.vmaddr);
  if (fileOffset < 0 || fileOffset + size > imageLength) {
    return {
      ok: false,
      code: "macho-unmapped-symbol",
      message: `segment-mapped file range (${String(fileOffset)}..${String(fileOffset + size)}) extends past EOF`,
    };
  }
  return { ok: true, fileOffset, segment: owner };
}

/**
 * Resolves one text function symbol from a parsed Mach-O 64-bit image by exact Mach-O name
 * (`_add_u32`) or C/TS unprefixed name (`add_u32`), disambiguating duplicates with `symbolVa`.
 */
export function resolveMachOSymbol(
  imageInput: Uint8Array,
  macho: ParsedForeignMachO,
  name: string,
  symbolVa: number | null = null,
): ResolveMachOSymbolResult {
  const sliced = sliceImageForParsedMachO(imageInput, macho);
  if (sliced.ok === false) return sliced;
  const image = sliced.bytes;
  const matches: MachOSymbolEntry[] = [];
  for (let i = 0; i < macho.symbols.length; i++) {
    const s = macho.symbols[i]!;
    if (!s.is_text) continue;
    if (s.name === name || s.unprefixed_name === name) {
      if (symbolVa === null || s.vaddr === symbolVa) {
        matches.push(s);
      }
    }
  }
  if (matches.length === 0) {
    return {
      ok: false,
      code: "macho-symbol-not-found",
      message: `text symbol "${name}" not found in Mach-O ${macho.target} image`,
    };
  }
  if (matches.length > 1) {
    const vas = matches.map((m) => `0x${m.vaddr.toString(16)}`).join(", ");
    return {
      ok: false,
      code: "macho-symbol-ambiguous",
      message: `symbol "${name}" matches multiple VAs (${vas}); pass --symbol-va`,
    };
  }
  const sym = matches[0]!;
  if (sym.size <= 0 || sym.file_offset + sym.size > image.length) {
    return {
      ok: false,
      code: "macho-symbol-empty",
      message: `symbol "${sym.name}" has invalid byte range (${String(sym.file_offset)}..${String(sym.file_offset + sym.size)})`,
    };
  }
  if (sym.size > MAX_RESOLVE_MACHO_SYMBOL_BYTES) {
    return {
      ok: false,
      code: "macho-symbol-too-large",
      message: `symbol "${sym.name}" is ${String(sym.size)} bytes, past the ${String(MAX_RESOLVE_MACHO_SYMBOL_BYTES)}-byte resolve cap`,
    };
  }
  // Always resolve bytes through the owning LC_SEGMENT_64 VA->file mapping (never trust a
  // drifted `section_64.offset` that points at decoy bytes instead of what dyld/XNU maps at VA!).
  const mapped = resolveMachOVaRangeToFileOffset(macho.segments, sym.vaddr, sym.size, image.length);
  if (mapped.ok === false) return mapped;
  if (mapped.fileOffset !== sym.file_offset) {
    return {
      ok: false,
      code: "macho-section-segment-mismatch",
      message: `symbol "${sym.name}" section file offset 0x${sym.file_offset.toString(16)} disagrees with segment ${mapped.segment.segname} mapping 0x${mapped.fileOffset.toString(16)} for VA 0x${sym.vaddr.toString(16)}`,
    };
  }
  if (sym.file_offset < macho.cmds_end || mapped.fileOffset < macho.cmds_end) {
    return {
      ok: false,
      code: "macho-symbol-header-overlap",
      message: `symbol "${sym.name}" file offset 0x${mapped.fileOffset.toString(16)} overlaps mach_header_64/load commands (0..0x${macho.cmds_end.toString(16)})`,
    };
  }
  if (macho.filetype !== "MH_OBJECT" && (mapped.segment.initprot & VM_PROT_EXECUTE) === 0) {
    return {
      ok: false,
      code: "macho-nonexec-segment-mapping",
      message: `symbol "${sym.name}" at VA 0x${sym.vaddr.toString(16)} is mapped by non-executable segment ${mapped.segment.segname}`,
    };
  }
  const out: number[] = [];
  for (let i = 0; i < sym.size; i++) {
    out.push(image[mapped.fileOffset + i]!);
  }
  // Mach-O `nlist_64` carries no `st_size`, so `nextSym - sym` often includes trailing
  // inter-function alignment padding (`nop` / `66 90` / `int3`) after the final `ret`/`jmp`.
  // Trim ONLY unreachable trailing nop/int3 padding after a terminating instruction so
  // `verify-leaf` / `disassemble` inspect the exact function body while `symbol.size`
  // keeps the full slot capacity for `macho-patch-check`.
  let trimmed = out;
  if (out.length <= 65536) {
    const dec = decodeForArch(archById(macho.arch_id) ?? DEFAULT_ARCH, out);
    if (dec.ok && dec.insns.length > 0) {
      let lastReal = dec.insns.length - 1;
      while (lastReal > 0) {
        const ins = dec.insns[lastReal]!;
        const isPad = ins.opClass === "nop" || ins.opName === "nop" || ins.opName === "int3";
        if (!isPad) break;
        lastReal--;
      }
      if (lastReal < dec.insns.length - 1 && dec.insns[lastReal]!.terminates) {
        const endOff = dec.insns[lastReal]!.offset + dec.insns[lastReal]!.length;
        trimmed = out.slice(0, endOff);
      }
    }
  }
  return {
    ok: true,
    symbol: sym,
    bytes: trimmed,
    code_sha256: sha256BytesHex(trimmed),
    target: macho.target,
    arch_id: macho.arch_id,
  };
}

/**
 * Verifies fail-closed that no Mach-O load-time fixup (`LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_INFO`
 * rebase/bind/weak-bind/lazy-bind, `LC_DYSYMTAB` `extrel`/`locrel`) or link-time section relocation
 * (`MH_OBJECT`, `section_64.nreloc > 0`) can rewrite `[sym.vaddr, sym.vaddr + sym.size)` before
 * execution.
 */
export function checkMachOSymbolFixupFree(
  macho: ParsedForeignMachO,
  sym: MachOSymbolEntry,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  if (macho.filetype === "MH_OBJECT") {
    return {
      ok: false,
      code: "macho-symbol-fixup-overlap",
      message: `refusing "${sym.name}": MH_OBJECT relocatable objects can have link-time fixups rewrite verified bytes; link first`,
    };
  }
  if (macho.wx_violations.length > 0) {
    return {
      ok: false,
      code: "macho-symbol-fixup-overlap",
      message: `refusing "${sym.name}": ${macho.wx_violations[0]!}`,
    };
  }
  if (macho.exec_fixup_violations.length > 0) {
    return {
      ok: false,
      code: "macho-symbol-fixup-overlap",
      message: `refusing "${sym.name}": ${macho.exec_fixup_violations[0]!}`,
    };
  }
  const symEndVa = sym.vaddr + sym.size;
  const symEndFile = sym.file_offset + sym.size;
  for (let i = 0; i < macho.segments.length; i++) {
    const seg = macho.segments[i]!;
    if ((seg.initprot & VM_PROT_WRITE) === 0) continue;
    const segVaEnd = seg.vmaddr + Math.max(seg.vmsize, seg.filesize);
    const vaOverlap = segVaEnd > seg.vmaddr && seg.vmaddr < symEndVa && segVaEnd > sym.vaddr;
    const fileOverlap = seg.filesize > 0 && seg.fileoff < symEndFile && seg.fileoff + seg.filesize > sym.file_offset;
    if (vaOverlap || fileOverlap) {
      return {
        ok: false,
        code: "macho-symbol-fixup-overlap",
        message: `writable segment ${seg.segname} overlaps "${sym.name}"; refusing fail-closed`,
      };
    }
  }
  const S_THREAD_LOCAL_VARIABLES = 0x13;
  const S_THREAD_LOCAL_INIT_FUNCTION_POINTERS = 0x15;
  for (let i = 0; i < macho.sections.length; i++) {
    const sec = macho.sections[i]!;
    const secType = sec.flags & SECTION_TYPE_MASK;
    const vaOverlap = sec.index === sym.section_index || (sec.size > 0 && sec.addr < symEndVa && sec.addr + sec.size > sym.vaddr);
    const fileOverlap = !sec.isZeroFill && sec.size > 0 && sec.offset < symEndFile && sec.offset + sec.size > sym.file_offset;
    if (!vaOverlap && !fileOverlap) continue;
    if (sec.nreloc > 0) {
      return {
        ok: false,
        code: "macho-symbol-fixup-overlap",
        message: `section ${sec.segname},${sec.sectname} declares ${String(sec.nreloc)} relocation(s) overlapping "${sym.name}"; refusing fail-closed`,
      };
    }
    if (secType === S_THREAD_LOCAL_VARIABLES || secType === S_THREAD_LOCAL_INIT_FUNCTION_POINTERS) {
      return {
        ok: false,
        code: "macho-symbol-fixup-overlap",
        message: `thread-local section ${sec.segname},${sec.sectname} (type 0x${secType.toString(16)}) overlaps "${sym.name}" and is rewritten by dyld at load time`,
      };
    }
  }
  return { ok: true };
}

export type MachOPatchCheckResult =
  | {
      readonly ok: true;
      readonly code: "macho-patch-ok";
      readonly target: ForeignMachOTargetId;
      readonly symbol: string;
      readonly vaddr: string;
      readonly file_offset: number;
      readonly original_size: number;
      readonly replacement_size: number;
      readonly slack_bytes: number;
      readonly original_sha256: string;
      readonly patched_sha256: string;
      readonly patched_bytes: Uint8Array;
      readonly outside_span_mutations: number;
      readonly ad_hoc_resigned?: boolean;
      readonly ad_hoc_resigned_identity_stripped?: boolean;
      readonly previous_code_signature?: MachOCodeSignatureDetails;
      readonly code_signature?: MachOCodeSignatureInfo;
      readonly extracted_from_fat?: boolean;
      readonly fat_container_sha256?: string;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

const MAX_MACHO_PATCH_SCAN_BYTES = 16 * 1024 * 1024;

function signExtendBitsMachO(val: number, bits: number): number {
  const signBit = 1 << (bits - 1);
  return (val & signBit) !== 0 ? val - (signBit * 2) : val;
}

function arm64MachOInteriorBranchTarget(
  word: number,
  pc: number,
  targetVa: number,
  targetEnd: number,
): number | null {
  let dest: number | null = null;
  if (((word & 0x7c000000) >>> 0) === 0x14000000) {
    dest = pc + signExtendBitsMachO(word & 0x03ffffff, 26) * 4;
  } else if (
    ((word & 0xff000010) >>> 0) === 0x54000000 ||
    ((word & 0x7e000000) >>> 0) === 0x34000000
  ) {
    dest = pc + signExtendBitsMachO((word >>> 5) & 0x7ffff, 19) * 4;
  } else if (((word & 0x7e000000) >>> 0) === 0x36000000) {
    dest = pc + signExtendBitsMachO((word >>> 5) & 0x3fff, 14) * 4;
  }
  if (dest !== null && dest > targetVa && dest < targetEnd) return dest;
  return null;
}

function isX64PrefixByte(b: number): boolean {
  return (
    b === 0x66 ||
    b === 0x67 ||
    b === 0x26 ||
    b === 0x2e ||
    b === 0x36 ||
    b === 0x3e ||
    b === 0x64 ||
    b === 0x65 ||
    b === 0xf0 ||
    b === 0xf2 ||
    b === 0xf3 ||
    (b >= 0x40 && b <= 0x4f)
  );
}

function hasOperandSizePrefixBefore(
  buf: Uint8Array | readonly number[],
  minOff: number,
  p: number,
): boolean {
  const stop = Math.max(minOff, p - 14);
  for (let k = p - 1; k >= stop; k--) {
    const b = buf[k]!;
    if (b === 0x66) return true;
    if (!isX64PrefixByte(b)) break;
  }
  return false;
}

function x64MachORawBranchInteriorTarget(
  buf: Uint8Array | readonly number[],
  segFileStart: number,
  baseOff: number,
  bufEnd: number,
  relOff: number,
  baseVa: number,
  targetVa: number,
  targetEnd: number,
): number | null {
  const p = baseOff + relOff;
  if (p >= bufEnd) return null;
  const b0 = buf[p]!;
  const pcVa = baseVa + relOff;
  if ((b0 === 0xeb || (b0 >= 0x70 && b0 <= 0x7f) || (b0 >= 0xe0 && b0 <= 0xe3)) && p + 2 <= bufEnd) {
    const raw = buf[p + 1]!;
    const rel8 = raw >= 128 ? raw - 256 : raw;
    const dest = pcVa + 2 + rel8;
    if (dest > targetVa && dest < targetEnd) return dest;
  } else if (b0 === 0xe8 || b0 === 0xe9) {
    if (p + 5 <= bufEnd) {
      const rel32 =
        (buf[p + 1]! | (buf[p + 2]! << 8) | (buf[p + 3]! << 16) | (buf[p + 4]! << 24)) | 0;
      const dest = pcVa + 5 + rel32;
      if (dest > targetVa && dest < targetEnd) return dest;
    }
    if (p + 3 <= bufEnd && hasOperandSizePrefixBefore(buf, segFileStart, p)) {
      const raw16 = (buf[p + 1]! | (buf[p + 2]! << 8)) & 0xffff;
      const rel16 = raw16 >= 32768 ? raw16 - 65536 : raw16;
      const dest = pcVa + 3 + rel16;
      if (dest > targetVa && dest < targetEnd) return dest;
    }
  } else if (b0 === 0x0f && p + 2 <= bufEnd && buf[p + 1]! >= 0x80 && buf[p + 1]! <= 0x8f) {
    if (p + 6 <= bufEnd) {
      const rel32 =
        (buf[p + 2]! | (buf[p + 3]! << 8) | (buf[p + 4]! << 16) | (buf[p + 5]! << 24)) | 0;
      const dest = pcVa + 6 + rel32;
      if (dest > targetVa && dest < targetEnd) return dest;
    }
    if (p + 4 <= bufEnd && hasOperandSizePrefixBefore(buf, segFileStart, p)) {
      const raw16 = (buf[p + 2]! | (buf[p + 3]! << 8)) & 0xffff;
      const rel16 = raw16 >= 32768 ? raw16 - 65536 : raw16;
      const dest = pcVa + 4 + rel16;
      if (dest > targetVa && dest < targetEnd) return dest;
    }
  }
  return null;
}

function scanMachOSiblingForInteriorBranch(
  target: ForeignMachOTargetId,
  image: Uint8Array,
  fileOffset: number,
  baseVa: number,
  size: number,
  segFileStart: number,
  segFileEnd: number,
  targetVa: number,
  targetEnd: number,
): number | null {
  if (size <= 0 || fileOffset < 0 || fileOffset + size > image.length) return null;
  const bufEnd = Math.min(image.length, Math.max(fileOffset + size, segFileEnd));
  if (target === "darwin-aarch64") {
    const rem = baseVa & 3;
    const startOff = rem === 0 ? 0 : 4 - rem;
    for (let off = startOff; off < size && fileOffset + off + 4 <= bufEnd; off += 4) {
      const word = readU32LE(image, fileOffset + off);
      const hit = arm64MachOInteriorBranchTarget(word, baseVa + off, targetVa, targetEnd);
      if (hit !== null) return hit;
    }
    return null;
  }
  // On variable-length x86-64, scan every byte offset unconditionally (never skip operand bytes
  // of linearly decoded instructions) so a branch into `(targetVa, targetEnd)` hidden inside
  // another instruction's immediate/displacement and reached via a mid-instruction jump cannot
  // bypass isolation.
  for (let off = 0; off < size; off++) {
    const hit = x64MachORawBranchInteriorTarget(
      image,
      segFileStart,
      fileOffset,
      bufEnd,
      off,
      baseVa,
      targetVa,
      targetEnd,
    );
    if (hit !== null) return hit;
  }
  return null;
}

function checkMachOPatchTargetIsolation(
  image: Uint8Array,
  macho: ParsedForeignMachO,
  sym: MachOSymbolEntry,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  const targetVa = sym.vaddr;
  const targetEnd = sym.vaddr + sym.size;
  const targetOff = sym.file_offset;
  const targetOffEnd = sym.file_offset + sym.size;

  // 1. Reject overlapping symbols, ICF aliases, LC_MAIN entry, or initializer/terminator entries inside `(targetVa, targetEnd)`.
  for (let i = 0; i < macho.symbols.length; i++) {
    const other = macho.symbols[i]!;
    if (!other.is_text) continue;
    if (other.name === sym.name && other.vaddr === sym.vaddr) continue;
    if (other.vaddr === targetVa) {
      return {
        ok: false,
        code: "macho-patch-overlapping-symbol",
        message: `symbol "${sym.name}" shares VA 0x${targetVa.toString(16)} with distinct symbol "${other.name}"`,
      };
    }
    const otherEndVa = other.vaddr + other.size;
    const otherEndOff = other.file_offset + other.size;
    if (
      (other.vaddr > targetVa && other.vaddr < targetEnd) ||
      (other.vaddr < targetEnd && otherEndVa > targetVa) ||
      (other.file_offset < targetOffEnd && otherEndOff > targetOff)
    ) {
      return {
        ok: false,
        code: "macho-patch-overlapping-symbol",
        message: `symbol "${sym.name}" span overlaps symbol "${other.name}" at 0x${other.vaddr.toString(16)}`,
      };
    }
  }
  if (macho.entryoff !== null) {
    for (let i = 0; i < macho.segments.length; i++) {
      const seg = macho.segments[i]!;
      if (seg.segname === "__TEXT" || (seg.fileoff === 0 && seg.filesize > 0)) {
        const entryVa = seg.vmaddr + macho.entryoff;
        if (entryVa > targetVa && entryVa < targetEnd) {
          return {
            ok: false,
            code: "macho-patch-interior-target",
            message: `LC_MAIN entry 0x${entryVa.toString(16)} lands inside "${sym.name}" span 0x${targetVa.toString(16)}..0x${targetEnd.toString(16)}`,
          };
        }
        break;
      }
    }
  }
  if (macho.has_unparseable_init_term) {
    return {
      ok: false,
      code: "macho-patch-interior-target",
      message: `Mach-O image contains unparseable module initializer/terminator metadata; cannot prove "${sym.name}" has no interior entry`,
    };
  }
  for (let i = 0; i < macho.init_term_entries.length; i++) {
    const itVa = macho.init_term_entries[i]!;
    if (itVa > targetVa && itVa < targetEnd) {
      return {
        ok: false,
        code: "macho-patch-interior-target",
        message: `module initializer/terminator entry 0x${itVa.toString(16)} lands inside "${sym.name}" span 0x${targetVa.toString(16)}..0x${targetEnd.toString(16)}`,
      };
    }
  }

  // 2. Scan every retained executable sibling symbol and every uncovered executable gap across
  //    executable segments/sections for any direct branch or call landing strictly inside `(targetVa, targetEnd)`.
  const coveredVaIntervals: { readonly start: number; readonly end: number }[] = [
    { start: targetVa, end: targetEnd },
  ];
  let scannedBytes = 0;

  const findExecSegFileBounds = (vaddr: number): { readonly start: number; readonly end: number } => {
    for (let i = 0; i < macho.segments.length; i++) {
      const seg = macho.segments[i]!;
      const segExec = (seg.initprot & VM_PROT_EXECUTE) !== 0 || (seg.maxprot & VM_PROT_EXECUTE) !== 0;
      if (!segExec || seg.filesize <= 0) continue;
      if (vaddr >= seg.vmaddr && vaddr < seg.vmaddr + seg.filesize) {
        return {
          start: seg.fileoff,
          end: Math.min(image.length, seg.fileoff + seg.filesize),
        };
      }
    }
    return { start: 0, end: image.length };
  };

  for (let i = 0; i < macho.symbols.length; i++) {
    const other = macho.symbols[i]!;
    if (!other.is_text || other.size <= 0) continue;
    if (other.vaddr === targetVa) continue;
    const mapped = resolveMachOVaRangeToFileOffset(macho.segments, other.vaddr, other.size, image.length);
    if (mapped.ok === false) continue;
    coveredVaIntervals.push({ start: other.vaddr, end: other.vaddr + other.size });
    scannedBytes += other.size;
    if (scannedBytes > MAX_MACHO_PATCH_SCAN_BYTES) {
      return {
        ok: false,
        code: "macho-patch-scan-limit",
        message: `retained executable code exceeds ${String(MAX_MACHO_PATCH_SCAN_BYTES)}-byte isolation scan cap`,
      };
    }
    const segBounds = findExecSegFileBounds(other.vaddr);
    const hit = scanMachOSiblingForInteriorBranch(
      macho.target,
      image,
      mapped.fileOffset,
      other.vaddr,
      other.size,
      segBounds.start,
      segBounds.end,
      targetVa,
      targetEnd,
    );
    if (hit !== null) {
      return {
        ok: false,
        code: "macho-patch-interior-target",
        message: `retained symbol "${other.name}" branches/calls into interior 0x${hit.toString(16)} of "${sym.name}" (0x${targetVa.toString(16)}..0x${targetEnd.toString(16)})`,
      };
    }
  }

  // Scan uncovered gaps in executable sections (including __TEXT,__stubs) and unsectioned executable segment bytes.
  for (let si = 0; si < macho.segments.length; si++) {
    const seg = macho.segments[si]!;
    const segExec = (seg.initprot & VM_PROT_EXECUTE) !== 0 || (seg.maxprot & VM_PROT_EXECUTE) !== 0;
    if (!segExec || seg.filesize <= 0) continue;
    const segFileEnd = Math.min(image.length, seg.fileoff + seg.filesize);
    const segStart = seg.vmaddr;
    const segEnd = seg.vmaddr + (segFileEnd - seg.fileoff);
    const segCovered: { readonly start: number; readonly end: number }[] = [];
    // Skip Mach-O header/load commands prefix [seg.fileoff, cmds_end) so header bytes don't cause false positives.
    if (seg.fileoff < macho.cmds_end && macho.cmds_end > 0) {
      const hdrLen = Math.min(segFileEnd - seg.fileoff, macho.cmds_end - seg.fileoff);
      if (hdrLen > 0) segCovered.push({ start: segStart, end: segStart + hdrLen });
    }
    for (let ci = 0; ci < coveredVaIntervals.length; ci++) {
      const iv = coveredVaIntervals[ci]!;
      if (iv.end <= segStart || iv.start >= segEnd) continue;
      segCovered.push({ start: Math.max(segStart, iv.start), end: Math.min(segEnd, iv.end) });
    }
    segCovered.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));

    const scanGap = (gapStart: number, gapEnd: number): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } => {
      const gapSize = gapEnd - gapStart;
      if (gapSize <= 0) return { ok: true };
      const gapOff = seg.fileoff + (gapStart - seg.vmaddr);
      let hasNonZero = false;
      for (let p = gapOff; p < gapOff + gapSize; p++) {
        const b = image[p]!;
        if (b !== 0x00 && b !== 0x90 && b !== 0xcc) {
          hasNonZero = true;
          break;
        }
      }
      if (!hasNonZero) return { ok: true };
      scannedBytes += gapSize;
      if (scannedBytes > MAX_MACHO_PATCH_SCAN_BYTES) {
        return {
          ok: false,
          code: "macho-patch-scan-limit",
          message: `retained executable code exceeds ${String(MAX_MACHO_PATCH_SCAN_BYTES)}-byte isolation scan cap`,
        };
      }
      const hit = scanMachOSiblingForInteriorBranch(
        macho.target,
        image,
        gapOff,
        gapStart,
        gapSize,
        seg.fileoff,
        segFileEnd,
        targetVa,
        targetEnd,
      );
      if (hit !== null) {
        return {
          ok: false,
          code: "macho-patch-interior-target",
          message: `retained executable code in ${seg.segname} (0x${gapStart.toString(16)}..0x${gapEnd.toString(16)}) branches/calls into interior 0x${hit.toString(16)} of "${sym.name}"`,
        };
      }
      return { ok: true };
    };

    let cursor = segStart;
    for (let ci = 0; ci < segCovered.length; ci++) {
      const iv = segCovered[ci]!;
      if (iv.start > cursor) {
        const res = scanGap(cursor, iv.start);
        if (res.ok === false) return res;
      }
      if (iv.end > cursor) cursor = iv.end;
    }
    if (cursor < segEnd) {
      const res = scanGap(cursor, segEnd);
      if (res.ok === false) return res;
    }
  }
  return { ok: true };
}

const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
const CSMAGIC_CODEDIRECTORY = 0xfade0c02;
const CSMAGIC_BLOBWRAPPER = 0xfade0b01;
const CSSLOT_CODEDIRECTORY = 0;
const CSSLOT_ENTITLEMENTS = 5;
const CSSLOT_ENTITLEMENTS_DER = 7;
const CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000;
const CSSLOT_ALTERNATE_CODEDIRECTORIES_MAX = 0x1005;
const CSSLOT_SIGNATURES = 0x10000;
/** Apple XNU `bsd/sys/codesign.h`: `CS_SUPPORTSEXECSEG` (0x20400, 88-byte header) + `CS_ADHOC` (0x2). */
const CS_CODEDIRECTORY_VERSION_EXECSEG = 0x20400;
const CS_FLAG_ADHOC = 0x00000002;
const CS_HASHTYPE_SHA1 = 1;
const CS_HASHTYPE_SHA256 = 2;
const CS_PAGE_SIZE_SHIFT_4K = 12;
const CS_PAGE_SIZE_4K = 1 << CS_PAGE_SIZE_SHIFT_4K;
const CS_EXECSEG_MAIN_BINARY = 1;

function inspectCodeSignatureDetails(
  bytes: Uint8Array,
  info: MachOCodeSignatureInfo,
): MachOCodeSignatureDetails {
  if (!info.present || !info.superblob_valid || info.dataoff <= 0 || info.dataoff + info.datasize > bytes.length) {
    return {
      present: info.present,
      was_ad_hoc: info.cs_flags !== null ? (info.cs_flags & CS_FLAG_ADHOC) !== 0 : null,
      had_cms_signature: false,
      had_entitlements: false,
      had_team_id: false,
    };
  }
  const sbLen = readU32BE(bytes, info.dataoff + 4);
  const count = readU32BE(bytes, info.dataoff + 8);
  let wasAdHoc: boolean | null = info.cs_flags !== null ? (info.cs_flags & CS_FLAG_ADHOC) !== 0 : null;
  let hadCms = false;
  let hadEntitlements = false;
  let hadTeamId = false;
  for (let i = 0; i < count; i++) {
    const slotType = readU32BE(bytes, info.dataoff + 12 + i * 8);
    const blobOff = readU32BE(bytes, info.dataoff + 12 + i * 8 + 4);
    if (blobOff < 12 || blobOff + 8 > sbLen) continue;
    const blobAbs = info.dataoff + blobOff;
    const blobMagic = readU32BE(bytes, blobAbs);
    const blobLen = readU32BE(bytes, blobAbs + 4);
    if (blobLen < 8 || blobOff + blobLen > sbLen) continue;
    if (slotType === CSSLOT_CODEDIRECTORY && blobMagic === CSMAGIC_CODEDIRECTORY && blobLen >= 44) {
      const version = readU32BE(bytes, blobAbs + 8);
      const flags = readU32BE(bytes, blobAbs + 12);
      wasAdHoc = (flags & CS_FLAG_ADHOC) !== 0;
      if (version >= 0x20200 && blobLen >= 52) {
        const teamOff = readU32BE(bytes, blobAbs + 48);
        if (teamOff > 0 && teamOff < blobLen) {
          hadTeamId = true;
        }
      }
    } else if (slotType === CSSLOT_ENTITLEMENTS || slotType === CSSLOT_ENTITLEMENTS_DER) {
      hadEntitlements = true;
    } else if (slotType === CSSLOT_SIGNATURES) {
      // Apple `codesign -s -` either omits CSSLOT_SIGNATURES or emits an empty 8-byte CSMAGIC_BLOBWRAPPER.
      if (blobMagic !== CSMAGIC_BLOBWRAPPER || blobLen > 8) {
        hadCms = true;
      }
    }
  }
  return {
    present: true,
    was_ad_hoc: wasAdHoc,
    had_cms_signature: hadCms,
    had_entitlements: hadEntitlements,
    had_team_id: hadTeamId,
  };
}

export type VerifyMachOCodeDirectoryResult =
  | {
      readonly ok: true;
      readonly codeLimit: number;
      readonly nCodeSlots: number;
      readonly pageSize: number;
      readonly csFlags: number;
      readonly nSpecialSlots: number;
    }
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Verifies the `LC_CODE_SIGNATURE` SuperBlob and every CodeDirectory page hash in a 64-bit Mach-O
 * image against the actual file bytes `0 .. codeLimit` (precedent: Apple XNU `bsd/sys/codesign.h`).
 * Fails closed on missing/truncated signature, unsupported hash algorithm, out-of-bounds codeLimit,
 * or any single-byte page-hash mismatch (e.g. a binary patched without `--ad-hoc-resign`).
 */
export function verifyMachOCodeDirectoryHashes(bytes: Uint8Array): VerifyMachOCodeDirectoryResult {
  if (bytes.length < 32 || readU32LE(bytes, 0) !== MH_MAGIC_64) {
    return { ok: false, code: "macho-invalid-code-signature", message: "expected thin 64-bit Mach-O for code-signature hash verification" };
  }
  const ncmds = readU32LE(bytes, 16);
  const sizeofcmds = readU32LE(bytes, 20);
  const cmdsEnd = 32 + sizeofcmds;
  if (ncmds > MAX_MACHO_LOAD_CMDS || cmdsEnd > bytes.length) {
    return { ok: false, code: "macho-invalid-code-signature", message: "Mach-O load commands truncated" };
  }
  let dataoff = 0;
  let datasize = 0;
  let found = false;
  let cmdOff = 32;
  for (let c = 0; c < ncmds; c++) {
    if (cmdOff + 8 > cmdsEnd) {
      return { ok: false, code: "macho-invalid-code-signature", message: "truncated load command while locating LC_CODE_SIGNATURE" };
    }
    const cmd = readU32LE(bytes, cmdOff);
    const cmdsize = readU32LE(bytes, cmdOff + 4);
    if (cmdsize < 8 || (cmdsize & 3) !== 0 || cmdOff + cmdsize > cmdsEnd) {
      return { ok: false, code: "macho-invalid-code-signature", message: "invalid load command size while locating LC_CODE_SIGNATURE" };
    }
    if (cmd === LC_CODE_SIGNATURE) {
      if (cmdsize < 16) {
        return { ok: false, code: "macho-invalid-code-signature", message: "truncated LC_CODE_SIGNATURE" };
      }
      dataoff = readU32LE(bytes, cmdOff + 8);
      datasize = readU32LE(bytes, cmdOff + 12);
      found = true;
      break;
    }
    cmdOff += cmdsize;
  }
  if (!found || dataoff <= 0 || datasize < 12 || dataoff + datasize > bytes.length) {
    return { ok: false, code: "macho-missing-code-signature", message: "Mach-O image lacks an in-bounds LC_CODE_SIGNATURE" };
  }
  const sbMagic = readU32BE(bytes, dataoff);
  const sbLen = readU32BE(bytes, dataoff + 4);
  const sbCount = readU32BE(bytes, dataoff + 8);
  if (sbMagic !== CSMAGIC_EMBEDDED_SIGNATURE || sbLen < 12 || sbLen > datasize || sbCount > 64 || 12 + sbCount * 8 > sbLen) {
    return { ok: false, code: "macho-invalid-code-signature", message: "invalid LC_CODE_SIGNATURE SuperBlob header" };
  }

  let primarySummary: {
    readonly codeLimit: number;
    readonly nCodeSlots: number;
    readonly pageSize: number;
    readonly csFlags: number;
    readonly nSpecialSlots: number;
  } | null = null;

  for (let i = 0; i < sbCount; i++) {
    const slotType = readU32BE(bytes, dataoff + 12 + i * 8);
    const blobOff = readU32BE(bytes, dataoff + 12 + i * 8 + 4);
    const isCodeDirSlot =
      slotType === CSSLOT_CODEDIRECTORY ||
      (slotType >= CSSLOT_ALTERNATE_CODEDIRECTORIES && slotType < CSSLOT_ALTERNATE_CODEDIRECTORIES_MAX);
    if (!isCodeDirSlot) continue;
    if (blobOff < 12 || blobOff + 44 > sbLen) {
      return { ok: false, code: "macho-invalid-code-signature", message: "CodeDirectory blob out of SuperBlob bounds" };
    }
    const cdAbs = dataoff + blobOff;
    const cdMagic = readU32BE(bytes, cdAbs);
    const cdLen = readU32BE(bytes, cdAbs + 4);
    if (cdMagic !== CSMAGIC_CODEDIRECTORY || cdLen < 44 || blobOff + cdLen > sbLen) {
      return { ok: false, code: "macho-invalid-code-signature", message: "invalid CodeDirectory header" };
    }
    const version = readU32BE(bytes, cdAbs + 8);
    const csFlags = readU32BE(bytes, cdAbs + 12);
    const hashOffset = readU32BE(bytes, cdAbs + 16);
    const identOffset = readU32BE(bytes, cdAbs + 20);
    const nSpecialSlots = readU32BE(bytes, cdAbs + 24);
    const nCodeSlots = readU32BE(bytes, cdAbs + 28);
    const codeLimit32 = readU32BE(bytes, cdAbs + 32);
    const hashSize = bytes[cdAbs + 36]!;
    const hashType = bytes[cdAbs + 37]!;
    const pageShift = bytes[cdAbs + 39]!;

    let codeLimit = codeLimit32;
    if (version >= 0x20300 && cdLen >= 64) {
      const codeLimit64 = readU64BESafe(bytes, cdAbs + 56);
      if (codeLimit64 === null) {
        return { ok: false, code: "macho-invalid-code-signature", message: "CodeDirectory codeLimit64 out of safe integer range" };
      }
      if (codeLimit64 > 0) codeLimit = codeLimit64;
    }
    if (codeLimit <= 0 || codeLimit > dataoff) {
      return {
        ok: false,
        code: "macho-invalid-code-signature",
        message: `CodeDirectory codeLimit (${String(codeLimit)}) invalid or exceeds LC_CODE_SIGNATURE dataoff (${String(dataoff)})`,
      };
    }
    if (pageShift < 12 || pageShift > 16) {
      return { ok: false, code: "macho-invalid-code-signature", message: `unsupported CodeDirectory pageSize shift ${String(pageShift)}` };
    }
    const pageSize = 1 << pageShift;
    const expectedSlots = Math.ceil(codeLimit / pageSize);
    if (nCodeSlots !== expectedSlots) {
      return {
        ok: false,
        code: "macho-invalid-code-signature",
        message: `CodeDirectory nCodeSlots (${String(nCodeSlots)}) disagrees with ceil(codeLimit / pageSize) (${String(expectedSlots)})`,
      };
    }
    let hashAlg: "sha256" | "sha1";
    if (hashType === CS_HASHTYPE_SHA256 && hashSize === 32) {
      hashAlg = "sha256";
    } else if (hashType === CS_HASHTYPE_SHA1 && hashSize === 20) {
      hashAlg = "sha1";
    } else {
      return {
        ok: false,
        code: "macho-invalid-code-signature",
        message: `unsupported CodeDirectory hashType=${String(hashType)} hashSize=${String(hashSize)}`,
      };
    }
    if (identOffset < 44 || identOffset >= cdLen) {
      return { ok: false, code: "macho-invalid-code-signature", message: "CodeDirectory identOffset out of bounds" };
    }
    let identEnd = identOffset;
    while (identEnd < cdLen && bytes[cdAbs + identEnd] !== 0) identEnd++;
    if (identEnd >= cdLen) {
      return { ok: false, code: "macho-invalid-code-signature", message: "CodeDirectory identifier is not NUL-terminated" };
    }
    if (nSpecialSlots * hashSize > hashOffset || hashOffset + nCodeSlots * hashSize > cdLen) {
      return { ok: false, code: "macho-invalid-code-signature", message: "CodeDirectory hash table extends out of bounds" };
    }
    for (let p = 0; p < nCodeSlots; p++) {
      const start = p * pageSize;
      const end = Math.min(start + pageSize, codeLimit);
      const digest = createHash(hashAlg).update(bytes.subarray(start, end)).digest();
      const slotAbs = cdAbs + hashOffset + p * hashSize;
      for (let b = 0; b < hashSize; b++) {
        if (bytes[slotAbs + b] !== digest[b]) {
          return {
            ok: false,
            code: "macho-invalid-code-signature",
            message: `CodeDirectory ${hashAlg} page hash mismatch at page #${String(p)} (file offset 0x${start.toString(16)})`,
          };
        }
      }
    }
    if (slotType === CSSLOT_CODEDIRECTORY) {
      primarySummary = { codeLimit, nCodeSlots, pageSize, csFlags, nSpecialSlots };
    }
  }
  if (primarySummary === null) {
    return { ok: false, code: "macho-invalid-code-signature", message: "LC_CODE_SIGNATURE SuperBlob lacks a primary CodeDirectory (slot 0)" };
  }
  return {
    ok: true,
    codeLimit: primarySummary.codeLimit,
    nCodeSlots: primarySummary.nCodeSlots,
    pageSize: primarySummary.pageSize,
    csFlags: primarySummary.csFlags,
    nSpecialSlots: primarySummary.nSpecialSlots,
  };
}

function buildAdHocCodeSignatureSuperBlob(
  imageBeforeSig: Uint8Array,
  identifier: string,
  execSegBase: number,
  execSegLimit: number,
  isMainBinary: boolean,
): Uint8Array {
  const identBytes = new Uint8Array(identifier.length + 1);
  for (let i = 0; i < identifier.length; i++) {
    identBytes[i] = identifier.charCodeAt(i) & 0x7f;
  }
  identBytes[identifier.length] = 0;

  const codeLimit = imageBeforeSig.length;
  const nCodeSlots = Math.ceil(codeLimit / CS_PAGE_SIZE_4K);
  // CodeDirectory v0x20400 (`CS_SUPPORTSEXECSEG`, Apple XNU `bsd/sys/codesign.h`): 88-byte header, zero special slots.
  const cdHeaderSize = 88;
  const identOffset = cdHeaderSize;
  const hashOffset = identOffset + identBytes.length;
  const cdLength = hashOffset + nCodeSlots * 32;
  const sbLength = 12 + 8 + cdLength;
  const allocSize = alignUp(sbLength, 16);

  const out = new Uint8Array(allocSize);
  // SuperBlob header (12 B) + 1 BlobIndex entry (8 B)
  writeU32BE(out, 0, CSMAGIC_EMBEDDED_SIGNATURE);
  writeU32BE(out, 4, sbLength);
  writeU32BE(out, 8, 1);
  writeU32BE(out, 12, CSSLOT_CODEDIRECTORY);
  writeU32BE(out, 16, 20);

  const cdBase = 20;
  writeU32BE(out, cdBase + 0, CSMAGIC_CODEDIRECTORY);
  writeU32BE(out, cdBase + 4, cdLength);
  writeU32BE(out, cdBase + 8, CS_CODEDIRECTORY_VERSION_EXECSEG);
  writeU32BE(out, cdBase + 12, CS_FLAG_ADHOC);
  writeU32BE(out, cdBase + 16, hashOffset);
  writeU32BE(out, cdBase + 20, identOffset);
  writeU32BE(out, cdBase + 24, 0); // nSpecialSlots = 0 (no entitlements/CMS/requirements)
  writeU32BE(out, cdBase + 28, nCodeSlots);
  writeU32BE(out, cdBase + 32, codeLimit);
  out[cdBase + 36] = 32; // hashSize
  out[cdBase + 37] = CS_HASHTYPE_SHA256;
  out[cdBase + 38] = 0; // platform
  out[cdBase + 39] = CS_PAGE_SIZE_SHIFT_4K;
  writeU32BE(out, cdBase + 40, 0); // spare2
  writeU32BE(out, cdBase + 44, 0); // scatterOffset
  writeU32BE(out, cdBase + 48, 0); // teamOffset
  writeU32BE(out, cdBase + 52, 0); // spare3
  writeU64BE(out, cdBase + 56, 0); // codeLimit64
  writeU64BE(out, cdBase + 64, execSegBase);
  writeU64BE(out, cdBase + 72, execSegLimit);
  writeU64BE(out, cdBase + 80, isMainBinary ? CS_EXECSEG_MAIN_BINARY : 0);

  out.set(identBytes, cdBase + identOffset);
  let hashPos = cdBase + hashOffset;
  for (let p = 0; p < nCodeSlots; p++) {
    const start = p * CS_PAGE_SIZE_4K;
    const end = Math.min(start + CS_PAGE_SIZE_4K, codeLimit);
    const digest = createHash("sha256").update(imageBeforeSig.subarray(start, end)).digest();
    out.set(digest, hashPos);
    hashPos += 32;
  }
  return out;
}

/**
 * Pure-TypeScript opt-in ad-hoc Mach-O 64-bit resigner (precedent: Apple XNU `bsd/sys/codesign.h`
 * & `codesign -s - --force`).
 *
 * Strips any existing `LC_CODE_SIGNATURE` (including Developer ID CMS signatures, Team IDs, and
 * entitlements) and writes a fresh `CS_ADHOC` (`nSpecialSlots = 0`, SHA-256 4 KiB page hashes)
 * SuperBlob at EOF, updating `__LINKEDIT` and `LC_CODE_SIGNATURE` BEFORE hashing `0 .. codeLimit`.
 * Fails closed on unsupported layouts (non-EOF signature, unaligned `dataoff`, insufficient zero
 * header slack, or size exceeding `MAX_FOREIGN_MACHO_BYTES`).
 */
export function adHocResignMachO64(
  patched: Uint8Array,
  macho: ParsedForeignMachO,
  sym: MachOSymbolEntry,
  identifier: string,
):
  | {
      readonly ok: true;
      readonly resigned: Uint8Array;
      readonly code_signature: MachOCodeSignatureInfo;
      readonly previous_code_signature: MachOCodeSignatureDetails;
      readonly mutatedOutsideSpanBytes: number;
    }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  if (identifier.length === 0 || identifier.length > 255) {
    return {
      ok: false,
      code: "macho-resign-bad-ident",
      message: "ad-hoc code-signature identifier must be 1..255 ASCII characters",
    };
  }
  for (let i = 0; i < identifier.length; i++) {
    const ch = identifier.charCodeAt(i);
    if (ch < 0x20 || ch > 0x7e) {
      return {
        ok: false,
        code: "macho-resign-bad-ident",
        message: `ad-hoc code-signature identifier contains disallowed byte 0x${ch.toString(16)}`,
      };
    }
  }

  // Re-validate mach_header_64 and load command table bounds directly against `patched`
  // so corrupted/mutated headers can never cause an unbounded or OOB load-command walk.
  if (patched.length < 32 || readU32LE(patched, 0) !== MH_MAGIC_64) {
    return {
      ok: false,
      code: "macho-bad-magic",
      message: "ad-hoc resign requires a valid 64-bit little-endian mach_header_64",
    };
  }
  const ncmds = readU32LE(patched, 16);
  const sizeofcmds = readU32LE(patched, 20);
  if (ncmds > MAX_MACHO_LOAD_CMDS) {
    return {
      ok: false,
      code: "macho-too-many-load-cmds",
      message: `Mach-O ncmds (${String(ncmds)}) exceeds limit of ${String(MAX_MACHO_LOAD_CMDS)}`,
    };
  }
  const cmdsEnd = 32 + sizeofcmds;
  if (cmdsEnd > patched.length || cmdsEnd !== macho.cmds_end) {
    return {
      ok: false,
      code: "macho-bad-load-cmds",
      message: `Mach-O load commands (32 + ${String(sizeofcmds)}) are out of bounds or disagree with parsed header`,
    };
  }
  if (sym.file_offset < cmdsEnd) {
    return {
      ok: false,
      code: "macho-patch-header-overlap",
      message: `patched symbol "${sym.name}" at 0x${sym.file_offset.toString(16)} overlaps mach_header_64/load commands (0..0x${cmdsEnd.toString(16)})`,
    };
  }

  const prevDetails = inspectCodeSignatureDetails(patched, macho.code_signature);
  const vmPageSize = macho.target === "darwin-aarch64" ? 0x4000 : 0x1000;

  let textSeg: MachOSegment64 | null = null;
  let maxSegVmEnd = 0;
  for (let i = 0; i < macho.segments.length; i++) {
    const seg = macho.segments[i]!;
    if (seg.segname === "__TEXT" && textSeg === null) textSeg = seg;
    const vmEnd = seg.vmaddr + seg.vmsize;
    if (vmEnd > maxSegVmEnd) maxSegVmEnd = vmEnd;
  }
  if (textSeg === null || textSeg.fileoff !== 0 || textSeg.filesize <= 0) {
    return {
      ok: false,
      code: "macho-resign-unsupported-layout",
      message: "ad-hoc resign requires a __TEXT segment starting at file offset 0",
    };
  }

  // Locate load command offsets inside `patched` and collect data bounds for fail-closed checks.
  let cmdOff = 32;
  let linkeditCmdOff = -1;
  let linkeditSeg: MachOSegment64 | null = null;
  let codeSigCmdOff = -1;
  let existingSigOff = 0;
  let existingSigSize = 0;
  let minFileDataOffset = patched.length;
  let maxLinkeditDataEnd = 0;

  const trackDataSpan = (off: number, sz: number): void => {
    if (sz <= 0 || off <= 0) return;
    if (off < minFileDataOffset) minFileDataOffset = off;
    if (off + sz > maxLinkeditDataEnd) maxLinkeditDataEnd = off + sz;
  };

  for (let s = 0; s < macho.sections.length; s++) {
    const sec = macho.sections[s]!;
    if (!sec.isZeroFill && sec.size > 0 && sec.offset > 0 && sec.offset < minFileDataOffset) {
      minFileDataOffset = sec.offset;
    }
  }

  for (let c = 0; c < ncmds; c++) {
    if (cmdOff + 8 > cmdsEnd) {
      return {
        ok: false,
        code: "macho-bad-load-cmds",
        message: `truncated load command #${String(c)} during ad-hoc resign`,
      };
    }
    const cmd = readU32LE(patched, cmdOff);
    const cmdsize = readU32LE(patched, cmdOff + 4);
    if (cmdsize < 8 || (cmdsize & 3) !== 0 || cmdOff + cmdsize > cmdsEnd) {
      return {
        ok: false,
        code: "macho-bad-load-cmds",
        message: `invalid load command #${String(c)} size ${String(cmdsize)} during ad-hoc resign`,
      };
    }
    if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
      const segname = readFixedName(patched, cmdOff + 8, 16);
      if (segname === "__LINKEDIT") {
        if (linkeditCmdOff !== -1) {
          return {
            ok: false,
            code: "macho-resign-unsupported-layout",
            message: "ad-hoc resign refuses Mach-O with duplicate __LINKEDIT segments",
          };
        }
        linkeditCmdOff = cmdOff;
        for (let si = 0; si < macho.segments.length; si++) {
          if (macho.segments[si]!.segname === "__LINKEDIT") {
            linkeditSeg = macho.segments[si]!;
            break;
          }
        }
      }
    } else if (cmd === LC_CODE_SIGNATURE && cmdsize >= 16) {
      if (codeSigCmdOff !== -1) {
        return {
          ok: false,
          code: "macho-resign-unsupported-layout",
          message: "ad-hoc resign refuses Mach-O with duplicate LC_CODE_SIGNATURE commands",
        };
      }
      codeSigCmdOff = cmdOff;
      existingSigOff = readU32LE(patched, cmdOff + 8);
      existingSigSize = readU32LE(patched, cmdOff + 12);
    } else if (cmd === LC_SYMTAB && cmdsize >= 24) {
      trackDataSpan(readU32LE(patched, cmdOff + 8), readU32LE(patched, cmdOff + 12) * 16);
      trackDataSpan(readU32LE(patched, cmdOff + 16), readU32LE(patched, cmdOff + 20));
    } else if (cmd === LC_DYSYMTAB && cmdsize >= DYSYMTAB_CMD_SIZE) {
      trackDataSpan(
        readU32LE(patched, cmdOff + DYSYMTAB_INDIRECTSYMOFF_OFFSET),
        readU32LE(patched, cmdOff + DYSYMTAB_NINDIRECTSYMS_OFFSET) * 4,
      );
      trackDataSpan(
        readU32LE(patched, cmdOff + DYSYMTAB_EXTRELOFF_OFFSET),
        readU32LE(patched, cmdOff + DYSYMTAB_NEXTREL_OFFSET) * 8,
      );
      trackDataSpan(
        readU32LE(patched, cmdOff + DYSYMTAB_LOCRELOFF_OFFSET),
        readU32LE(patched, cmdOff + DYSYMTAB_NLOCREL_OFFSET) * 8,
      );
    } else if (cmd === LC_FUNCTION_STARTS && cmdsize >= 16) {
      trackDataSpan(readU32LE(patched, cmdOff + 8), readU32LE(patched, cmdOff + 12));
    } else if (cmd === LC_DYLD_CHAINED_FIXUPS && cmdsize >= 16) {
      trackDataSpan(readU32LE(patched, cmdOff + 8), readU32LE(patched, cmdOff + 12));
    } else if ((cmd === LC_DYLD_INFO || cmd === LC_DYLD_INFO_ONLY) && cmdsize >= 48) {
      trackDataSpan(readU32LE(patched, cmdOff + 8), readU32LE(patched, cmdOff + 12));
      trackDataSpan(readU32LE(patched, cmdOff + 16), readU32LE(patched, cmdOff + 20));
      trackDataSpan(readU32LE(patched, cmdOff + 24), readU32LE(patched, cmdOff + 28));
      trackDataSpan(readU32LE(patched, cmdOff + 32), readU32LE(patched, cmdOff + 36));
      trackDataSpan(readU32LE(patched, cmdOff + 40), readU32LE(patched, cmdOff + 44));
    }
    cmdOff += cmdsize;
  }

  let mode: "replace-existing" | "append-to-linkedit" | "create-linkedit";
  let codeLimit: number;
  if (codeSigCmdOff !== -1) {
    if (
      existingSigOff <= 0 ||
      (existingSigOff & 15) !== 0 ||
      existingSigOff + existingSigSize !== patched.length ||
      linkeditCmdOff === -1 ||
      linkeditSeg === null ||
      linkeditSeg.fileoff > existingSigOff ||
      linkeditSeg.fileoff + linkeditSeg.filesize !== patched.length
    ) {
      return {
        ok: false,
        code: "macho-resign-unsupported-layout",
        message: "ad-hoc resign requires existing LC_CODE_SIGNATURE to be 16-byte aligned at EOF inside __LINKEDIT",
      };
    }
    for (let i = 0; i < macho.segments.length; i++) {
      const seg = macho.segments[i]!;
      if (seg.segname === "__LINKEDIT") continue;
      if (seg.filesize > 0 && seg.fileoff + seg.filesize > existingSigOff) {
        return {
          ok: false,
          code: "macho-resign-unsupported-layout",
          message: `segment ${seg.segname} overlaps existing LC_CODE_SIGNATURE at 0x${existingSigOff.toString(16)}`,
        };
      }
    }
    if (maxLinkeditDataEnd > existingSigOff) {
      return {
        ok: false,
        code: "macho-resign-unsupported-layout",
        message: "linkedit metadata overlaps existing LC_CODE_SIGNATURE; refusing to truncate metadata",
      };
    }
    mode = "replace-existing";
    codeLimit = existingSigOff;
  } else if (linkeditCmdOff !== -1 && linkeditSeg !== null) {
    if (linkeditSeg.fileoff + linkeditSeg.filesize !== patched.length) {
      return {
        ok: false,
        code: "macho-resign-unsupported-layout",
        message: "ad-hoc resign requires __LINKEDIT to end at EOF when appending LC_CODE_SIGNATURE",
      };
    }
    if (cmdsEnd + 16 > minFileDataOffset) {
      return {
        ok: false,
        code: "macho-resign-unsupported-layout",
        message: "insufficient header padding to insert 16-byte LC_CODE_SIGNATURE load command",
      };
    }
    for (let i = cmdsEnd; i < cmdsEnd + 16; i++) {
      if (patched[i] !== 0) {
        return {
          ok: false,
          code: "macho-resign-unsupported-layout",
          message: "header padding after load commands is non-zero; refusing to overwrite bytes for LC_CODE_SIGNATURE",
        };
      }
    }
    mode = "append-to-linkedit";
    codeLimit = alignUp(patched.length, 16);
  } else {
    if (cmdsEnd + 88 > minFileDataOffset) {
      return {
        ok: false,
        code: "macho-resign-unsupported-layout",
        message: "insufficient header padding to insert __LINKEDIT (72 B) + LC_CODE_SIGNATURE (16 B)",
      };
    }
    for (let i = cmdsEnd; i < cmdsEnd + 88; i++) {
      if (patched[i] !== 0) {
        return {
          ok: false,
          code: "macho-resign-unsupported-layout",
          message: "header padding after load commands is non-zero; refusing to overwrite bytes for __LINKEDIT/LC_CODE_SIGNATURE",
        };
      }
    }
    mode = "create-linkedit";
    codeLimit = alignUp(patched.length, vmPageSize);
  }

  // Compute exact SuperBlob allocation size before sizing the output buffer.
  const nCodeSlots = Math.ceil(codeLimit / CS_PAGE_SIZE_4K);
  const sbLength = 12 + 8 + 88 + (identifier.length + 1) + nCodeSlots * 32;
  const newSigSize = alignUp(sbLength, 16);
  const totalSize = codeLimit + newSigSize;
  if (totalSize > MAX_FOREIGN_MACHO_BYTES) {
    return {
      ok: false,
      code: "macho-too-large",
      message: `ad-hoc resigned Mach-O (${String(totalSize)} bytes) would exceed ${String(MAX_FOREIGN_MACHO_BYTES)}-byte cap`,
    };
  }

  const resigned = new Uint8Array(totalSize);
  resigned.set(patched.subarray(0, Math.min(patched.length, codeLimit)), 0);

  // Update header & load commands BEFORE hashing pages 0..codeLimit so page 0's hash matches the final image!
  if (mode === "replace-existing") {
    writeU32LE(resigned, codeSigCmdOff + 8, codeLimit);
    writeU32LE(resigned, codeSigCmdOff + 12, newSigSize);
    const newLinkFilesize = totalSize - linkeditSeg!.fileoff;
    const newLinkVmsize = alignUp(newLinkFilesize, vmPageSize);
    writeU64LE(resigned, linkeditCmdOff + 32, newLinkVmsize);
    writeU64LE(resigned, linkeditCmdOff + 48, newLinkFilesize);
  } else if (mode === "append-to-linkedit") {
    writeU32LE(resigned, cmdsEnd + 0, LC_CODE_SIGNATURE);
    writeU32LE(resigned, cmdsEnd + 4, 16);
    writeU32LE(resigned, cmdsEnd + 8, codeLimit);
    writeU32LE(resigned, cmdsEnd + 12, newSigSize);
    writeU32LE(resigned, 16, ncmds + 1);
    writeU32LE(resigned, 20, sizeofcmds + 16);
    const newLinkFilesize = totalSize - linkeditSeg!.fileoff;
    const newLinkVmsize = alignUp(newLinkFilesize, vmPageSize);
    writeU64LE(resigned, linkeditCmdOff + 32, newLinkVmsize);
    writeU64LE(resigned, linkeditCmdOff + 48, newLinkFilesize);
  } else {
    const linkVmAddr = alignUp(maxSegVmEnd, vmPageSize);
    const linkVmSize = alignUp(newSigSize, vmPageSize);
    // LC_SEGMENT_64(__LINKEDIT) (72 bytes)
    writeU32LE(resigned, cmdsEnd + 0, LC_SEGMENT_64);
    writeU32LE(resigned, cmdsEnd + 4, 72);
    const linkName = "__LINKEDIT";
    for (let i = 0; i < linkName.length; i++) {
      resigned[cmdsEnd + 8 + i] = linkName.charCodeAt(i);
    }
    writeU64LE(resigned, cmdsEnd + 24, linkVmAddr);
    writeU64LE(resigned, cmdsEnd + 32, linkVmSize);
    writeU64LE(resigned, cmdsEnd + 40, codeLimit);
    writeU64LE(resigned, cmdsEnd + 48, newSigSize);
    writeU32LE(resigned, cmdsEnd + 56, VM_PROT_READ);
    writeU32LE(resigned, cmdsEnd + 60, VM_PROT_READ);
    writeU32LE(resigned, cmdsEnd + 64, 0);
    writeU32LE(resigned, cmdsEnd + 68, 0);
    // LC_CODE_SIGNATURE (16 bytes)
    writeU32LE(resigned, cmdsEnd + 72, LC_CODE_SIGNATURE);
    writeU32LE(resigned, cmdsEnd + 76, 16);
    writeU32LE(resigned, cmdsEnd + 80, codeLimit);
    writeU32LE(resigned, cmdsEnd + 84, newSigSize);
    writeU32LE(resigned, 16, ncmds + 2);
    writeU32LE(resigned, 20, sizeofcmds + 88);
  }

  const superBlob = buildAdHocCodeSignatureSuperBlob(
    resigned.subarray(0, codeLimit),
    identifier,
    textSeg.fileoff,
    textSeg.filesize,
    macho.filetype === "MH_EXECUTE",
  );
  resigned.set(superBlob, codeLimit);

  // Defense-in-depth self-check: every SHA-256 page hash must verify against the final resigned image.
  const selfCheck = verifyMachOCodeDirectoryHashes(resigned);
  if (selfCheck.ok === false) {
    return selfCheck;
  }

  // Count exact mutated/resized bytes outside `[sym.file_offset, sym.file_offset + sym.size)` honestly.
  const minLen = Math.min(patched.length, resigned.length);
  const symStart = sym.file_offset;
  const symEnd = sym.file_offset + sym.size;
  let mutatedOutside = Math.abs(resigned.length - patched.length);
  for (let i = 0; i < minLen; i++) {
    if (i >= symStart && i < symEnd) continue;
    if (patched[i] !== resigned[i]) mutatedOutside++;
  }

  return {
    ok: true,
    resigned,
    code_signature: parseCodeSignatureSummary(resigned, codeLimit, newSigSize),
    previous_code_signature: prevDetails,
    mutatedOutsideSpanBytes: mutatedOutside,
  };
}

/**
 * Fail-closed symbol-span patch checker for Mach-O 64-bit (`darwin-x86_64` & `darwin-aarch64`).
 *
 * Strictly lab equipment: never synthesizes or relocates instructions. Takes author-supplied
 * replacement bytes, confirms they fit inside the exact symbol span in `__TEXT,__text`
 * (and meet ISA alignment: 4-byte aligned on AArch64), pads trailing slack ONLY with the
 * ISA's trap encoding (`0xcc` on x86-64, `0xd43e0000` `brk #0xf000` on arm64), checks that
 * the replacement decodes cleanly with zero outside-span mutations, and returns the patched
 * image + cryptographic digests.
 *
 * Never silently replaces or strips code signatures. Only when `opts.adHocResign === true` is
 * explicitly passed does it generate a fresh pure-TS `CS_ADHOC` SuperBlob and record
 * `ad_hoc_resigned_identity_stripped: true` in the result.
 */
export function checkAndApplyMachOSymbolPatch(
  imageInput: Uint8Array,
  macho: ParsedForeignMachO,
  symbolName: string,
  replacementBytes: readonly number[],
  symbolVa: number | null = null,
  opts: MachOPatchOptions = {},
): MachOPatchCheckResult {
  const sliced = sliceImageForParsedMachO(imageInput, macho);
  if (sliced.ok === false) return sliced;
  const image = sliced.bytes;

  if (macho.wx_violations.length > 0) {
    return {
      ok: false,
      code: "macho-wx-violation",
      message: macho.wx_violations[0]!,
    };
  }
  if (macho.exec_fixup_violations.length > 0) {
    return {
      ok: false,
      code: "macho-exec-fixup-refused",
      message: macho.exec_fixup_violations[0]!,
    };
  }
  // Refuse MH_OBJECT relocatable objects fail-closed: linker relocations can rewrite verified
  // replacement bytes at link time. Link to MH_EXECUTE or MH_DYLIB before patching.
  if (macho.filetype === "MH_OBJECT") {
    return {
      ok: false,
      code: "macho-patch-object-unsupported",
      message: "macho-patch-check refuses MH_OBJECT relocatable object files (linker relocations can rewrite verified bytes); link first",
    };
  }
  const resolved = resolveMachOSymbol(image, macho, symbolName, symbolVa);
  if (resolved.ok === false) return resolved;
  const sym = resolved.symbol;
  if (sym.file_offset < macho.cmds_end) {
    return {
      ok: false,
      code: "macho-patch-header-overlap",
      message: `symbol "${sym.name}" at 0x${sym.file_offset.toString(16)} overlaps mach_header_64/load commands (0..0x${macho.cmds_end.toString(16)}); refusing in-place patch fail-closed`,
    };
  }
  // Also fail closed if the section containing `sym` declares any section relocations (`nreloc > 0`).
  for (let i = 0; i < macho.sections.length; i++) {
    const sec = macho.sections[i]!;
    if (sec.index === sym.section_index && sec.nreloc > 0) {
      return {
        ok: false,
        code: "macho-patch-reloc-overlap",
        message: `section ${sec.segname},${sec.sectname} declares ${String(sec.nreloc)} relocation(s); refusing in-place patch fail-closed`,
      };
    }
  }
  const fixupFree = checkMachOSymbolFixupFree(macho, sym);
  if (fixupFree.ok === false) return fixupFree;
  const isoRes = checkMachOPatchTargetIsolation(image, macho, sym);
  if (isoRes.ok === false) return isoRes;
  if (replacementBytes.length === 0) {
    return { ok: false, code: "macho-patch-empty", message: "replacement byte sequence must not be empty" };
  }
  if (replacementBytes.length > sym.size) {
    return {
      ok: false,
      code: "macho-patch-overflow",
      message: `replacement (${String(replacementBytes.length)} bytes) exceeds symbol "${sym.name}" capacity (${String(sym.size)} bytes)`,
    };
  }
  const slack = sym.size - replacementBytes.length;
  if (macho.target === "darwin-aarch64") {
    if ((replacementBytes.length & 3) !== 0 || (slack & 3) !== 0) {
      return {
        ok: false,
        code: "macho-patch-unaligned",
        message: "AArch64 Mach-O replacement and slack must be 4-byte aligned",
      };
    }
  }
  // Verify every instruction in the replacement decodes cleanly under the target ISA.
  const dec = decodeForArch(archById(macho.arch_id) ?? DEFAULT_ARCH, replacementBytes);
  if (dec.ok === false) {
    return {
      ok: false,
      code: "macho-patch-decode-failed",
      message: `replacement failed ${macho.target} decode: ${dec.message}`,
    };
  }

  const patched = new Uint8Array(image.length);
  patched.set(image, 0);
  for (let i = 0; i < replacementBytes.length; i++) {
    patched[sym.file_offset + i] = replacementBytes[i]! & 0xff;
  }
  // Fill trailing slack deterministically with ISA trap bytes.
  if (macho.target === "darwin-x86_64") {
    for (let i = replacementBytes.length; i < sym.size; i++) {
      patched[sym.file_offset + i] = 0xcc; // int3
    }
  } else {
    // AArch64 `brk #0xf000` = 0xd43e0000 little-endian: 00 00 3e d4
    for (let i = replacementBytes.length; i < sym.size; i += 4) {
      patched[sym.file_offset + i] = 0x00;
      patched[sym.file_offset + i + 1] = 0x00;
      patched[sym.file_offset + i + 2] = 0x3e;
      patched[sym.file_offset + i + 3] = 0xd4;
    }
  }

  let finalBytes: Uint8Array = patched;
  let outsideSpanMutations = 0;
  let resignFields: {
    readonly ad_hoc_resigned: true;
    readonly ad_hoc_resigned_identity_stripped: true;
    readonly previous_code_signature: MachOCodeSignatureDetails;
    readonly code_signature: MachOCodeSignatureInfo;
  } | null = null;

  if (opts.adHocResign === true) {
    const resignRes = adHocResignMachO64(
      patched,
      macho,
      sym,
      opts.codeSignIdentifier ?? "zerolang-ad-hoc",
    );
    if (resignRes.ok === false) return resignRes;
    finalBytes = resignRes.resigned;
    outsideSpanMutations = resignRes.mutatedOutsideSpanBytes;
    resignFields = {
      ad_hoc_resigned: true,
      ad_hoc_resigned_identity_stripped: true,
      previous_code_signature: resignRes.previous_code_signature,
      code_signature: resignRes.code_signature,
    };
  }

  const patchedSha = "sha256:" + createHash("sha256").update(finalBytes).digest("hex");
  const fatFields =
    macho.fat_slice !== undefined
      ? {
          extracted_from_fat: true as const,
          fat_container_sha256: macho.fat_slice.container_sha256,
        }
      : null;

  return {
    ok: true,
    code: "macho-patch-ok",
    target: macho.target,
    symbol: sym.name,
    vaddr: "0x" + sym.vaddr.toString(16),
    file_offset: sym.file_offset,
    original_size: sym.size,
    replacement_size: replacementBytes.length,
    slack_bytes: slack,
    original_sha256: macho.macho_sha256,
    patched_sha256: patchedSha,
    patched_bytes: finalBytes,
    outside_span_mutations: outsideSpanMutations,
    ...(resignFields !== null ? resignFields : {}),
    ...(fatFields !== null ? fatFields : {}),
  };
}
