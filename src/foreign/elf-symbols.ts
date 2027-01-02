/**
 * Bounded, fail-closed ELF64 symbol, relocation, and effective-mapping reader for
 * compiler-emitted binaries.
 *
 * Reads bytes directly without shelling out to `readelf`, `objdump`, or `nm`. Enforces
 * hard size and work caps, unambiguous page-level `PT_LOAD` mapping with `W^X`, an
 * authoritative `PT_DYNAMIC` relocation audit (including sectionless metadata and a
 * closed relocation write-width table), `STT_GNU_IFUNC` refusal, and interval-union
 * executable byte accounting.
 *
 * Uses zero `BigInt` and erasable TypeScript so Node 24 and `scriptc --strict` agree.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";

import type { DecodedInsn } from "../arch/insn.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";
import type { RoDataRegion } from "../verify/jump-tables.ts";
import {
  buildForeignSymbolSubject,
  sha256BytesHex,
  type ElfSymbolProvenance,
  type ForeignCalleeRef,
  type ForeignElfType,
  type ForeignRoRegionDigest,
  type ForeignSymbolSubject,
  type ForeignTargetId,
} from "./subject.ts";

export const MAX_FOREIGN_ELF_BYTES: number = 64 * 1024 * 1024;
export const MAX_ELF_PHNUM: number = 1024;
export const MAX_ELF_SHNUM: number = 65536;
export const MAX_ELF_SYMS: number = 262144;
export const MAX_STRTAB_BYTES: number = 32 * 1024 * 1024;
export const MAX_SYMBOL_NAME_BYTES: number = 4096;
export const MAX_ELF_RELOCS: number = 524288;
export const MAX_DYNAMIC_ENTRIES: number = 4096;
export const MAX_RO_REGIONS: number = 64;
export const ELF_PAGE_BYTES: number = 4096;
const MAX_AMBIGUOUS_CANDIDATES = 16;

const ELF_HEADER_BYTES = 64;
const ET_EXEC = 2;
const ET_DYN = 3;
const EM_X86_64 = 62;
const EM_AARCH64 = 183;

const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PF_X = 1;
const PF_W = 2;
const PF_R = 4;

const SHT_PROGBITS = 1;
const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;
const SHT_RELA = 4;
const SHT_REL = 9;
const SHT_DYNSYM = 11;
const SHT_SYMTAB_SHNDX = 18;
const SHT_RELR = 19;
const SHF_WRITE = 1;
const SHF_ALLOC = 2;
const SHF_EXECINSTR = 4;
const SHN_UNDEF = 0;
const SHN_XINDEX = 0xffff;

const STT_FUNC = 2;
const STT_GNU_IFUNC = 10;
const STB_LOCAL = 0;
const STB_GLOBAL = 1;
const STB_WEAK = 2;

const DT_NULL = 0;
const DT_PLTRELSZ = 2;
const DT_RELA = 7;
const DT_RELASZ = 8;
const DT_RELAENT = 9;
const DT_REL = 17;
const DT_RELSZ = 18;
const DT_RELENT = 19;
const DT_PLTREL = 20;
const DT_JMPREL = 23;
const DT_RELRSZ = 35;
const DT_RELR = 36;
const DT_RELRENT = 37;

const DT_ANDROID_REL = 0x6000000f;
const DT_ANDROID_RELSZ = 0x60000010;
const DT_ANDROID_RELA = 0x60000011;
const DT_ANDROID_RELASZ = 0x60000012;
const DT_ANDROID_RELR = 0x6fffe000;
const DT_ANDROID_RELRSZ = 0x6fffe001;
const DT_ANDROID_RELRENT = 0x6fffe003;

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const ELF_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

export type ByteInterval = { lo: number; hi: number };

export type LoadSegment = {
  flags: number;
  fileOffset: number;
  vaddr: number;
  fileSize: number;
  memSize: number;
  pageStart: number;
  pageEnd: number;
};

export type ElfSymbolEntry = {
  name: string;
  vaddr: number;
  fileOffset: number | null;
  size: number;
  shndx: number;
  binding: "local" | "global" | "weak" | "other";
  kind: "func" | "ifunc";
  executable: boolean;
};

export type RoDataSectionSpan = {
  vaddr: number;
  fileOffset: number;
  size: number;
};

export type ExtractElfRoRegionsResult =
  | { ok: true; roRegions: RoDataRegion[]; roRegionDigests: ForeignRoRegionDigest[] }
  | ForeignElfError;

export type ParsedForeignElf = {
  elfSha256: string;
  target: ForeignTargetId;
  elfType: ForeignElfType;
  entry: number;
  loadSegments: LoadSegment[];
  roDataSections: RoDataSectionSpan[];
  execBytes: number;
  hasDynamic: boolean;
  relocIntervals: ByteInterval[];
  relocPrefixMaxHi: number[];
  relocCount: number;
  relocAuditDigest: string;
  symtabPresent: boolean;
  sourceTable: "symtab" | "dynsym" | "gopclntab" | "none";
  symbols: ElfSymbolEntry[];
  symbolsByName: Map<string, ElfSymbolEntry[]>;
  cachedRoRegions?: { bytes: Uint8Array; result: ExtractElfRoRegionsResult };
};

export type ForeignElfError = {
  ok: false;
  code: string;
  message: string;
  symtab_present?: boolean;
  candidates?: string[];
};

export type ParseForeignElfResult =
  | { ok: true; elf: ParsedForeignElf }
  | ForeignElfError;

export type ResolvedElfSymbol = {
  elfSha256: string;
  target: ForeignTargetId;
  elfType: ForeignElfType;
  symbol: string;
  vaddr: number;
  fileOffset: number;
  size: number;
  codeBytes: number[];
  codeSha256: string;
  roRegions: RoDataRegion[];
  roRegionDigests: ForeignRoRegionDigest[];
  checkedRelocCount: number;
  relocAuditDigest: string;
};

export type ResolveElfSymbolResult =
  | { ok: true; resolved: ResolvedElfSymbol }
  | ForeignElfError;

export type ForeignElfFileRead =
  | { ok: true; bytes: Uint8Array }
  | { ok: false; kind: "unreadable"; detail: string }
  | { ok: false; kind: "too-large"; size: number };

/** Reads a regular ELF file up to `maxBytes` without following symlinks or blocking. */
export function readForeignElfFileBounded(
  path: string,
  maxBytes: number = MAX_FOREIGN_ELF_BYTES,
): ForeignElfFileRead {
  let fd = -1;
  try {
    fd = openSync(path, ELF_READ_FLAGS);
  } catch (err) {
    return { ok: false, kind: "unreadable", detail: `cannot open ${path}: ${(err as Error).message}` };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, kind: "unreadable", detail: `${path} is not a regular file` };
    }
    if (st.size > maxBytes) {
      return { ok: false, kind: "too-large", size: st.size };
    }
    const buf = Buffer.allocUnsafe(Math.min(st.size + 1, maxBytes + 1));
    let total = 0;
    while (total <= maxBytes) {
      const cap = buf.length - total;
      if (cap <= 0) break;
      const n = readSync(fd, buf, total, cap, null);
      if (n <= 0) break;
      total += n;
    }
    if (total > maxBytes) {
      return { ok: false, kind: "too-large", size: total };
    }
    return { ok: true, bytes: new Uint8Array(buf.buffer, buf.byteOffset, total) };
  } catch (err) {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}: ${(err as Error).message}` };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
  }
}

function readU16(b: Uint8Array, off: number): number {
  return (b[off] as number) | ((b[off + 1] as number) << 8);
}

function readU32(b: Uint8Array, off: number): number {
  return (
    ((b[off] as number) |
      ((b[off + 1] as number) << 8) |
      ((b[off + 2] as number) << 16) |
      ((b[off + 3] as number) << 24)) >>>
    0
  );
}

function readU64Safe(b: Uint8Array, off: number): number | null {
  const lo = readU32(b, off);
  const hi = readU32(b, off + 4);
  if (hi > 0x1fffff) return null;
  const val = hi * 4294967296 + lo;
  return Number.isSafeInteger(val) ? val : null;
}

function addSafe(a: number, b: number): number | null {
  if (a < 0 || b < 0) return null;
  if (b > Number.MAX_SAFE_INTEGER - a) return null;
  return a + b;
}

function mulSafe(a: number, b: number): number | null {
  if (a < 0 || b < 0) return null;
  if (a !== 0 && b > Math.floor(Number.MAX_SAFE_INTEGER / a)) return null;
  return a * b;
}

function alignDownPage(va: number): number {
  return Math.floor(va / ELF_PAGE_BYTES) * ELF_PAGE_BYTES;
}

function alignUpPage(va: number): number | null {
  const padded = addSafe(va, ELF_PAGE_BYTES - 1);
  if (padded === null) return null;
  return Math.floor(padded / ELF_PAGE_BYTES) * ELF_PAGE_BYTES;
}

function fail(code: string, message: string): ForeignElfError {
  return { ok: false, code, message };
}

/** Computes the exact non-overlapping byte length of a union of `[lo, hi)` intervals. */
export function intervalUnionBytes(intervals: readonly ByteInterval[]): number {
  if (intervals.length === 0) return 0;
  const sorted: ByteInterval[] = [];
  for (let i = 0; i < intervals.length; i++) {
    const iv = intervals[i] as ByteInterval;
    if (iv.hi > iv.lo) {
      sorted.push({ lo: iv.lo, hi: iv.hi });
    }
  }
  if (sorted.length === 0) return 0;
  sorted.sort((a, b) => (a.lo !== b.lo ? a.lo - b.lo : a.hi - b.hi));
  let total = 0;
  let curLo = (sorted[0] as ByteInterval).lo;
  let curHi = (sorted[0] as ByteInterval).hi;
  for (let i = 1; i < sorted.length; i++) {
    const iv = sorted[i] as ByteInterval;
    if (iv.lo <= curHi) {
      if (iv.hi > curHi) curHi = iv.hi;
    } else {
      total += curHi - curLo;
      curLo = iv.lo;
      curHi = iv.hi;
    }
  }
  total += curHi - curLo;
  return total;
}

function intervalsOverlap(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  return aLo < bHi && bLo < aHi;
}

function vaRangeToFileOffset(
  loads: readonly LoadSegment[],
  vaddr: number,
  size: number,
): number | null {
  const end = addSafe(vaddr, size);
  if (end === null) return null;
  for (let i = 0; i < loads.length; i++) {
    const seg = loads[i] as LoadSegment;
    const segFileVaEnd = addSafe(seg.vaddr, seg.fileSize);
    if (segFileVaEnd === null) continue;
    if (vaddr >= seg.vaddr && end <= segFileVaEnd) {
      return seg.fileOffset + (vaddr - seg.vaddr);
    }
  }
  return null;
}

function execSymbolFileOffset(
  loads: readonly LoadSegment[],
  vaddr: number,
  size: number,
): number | null {
  if (size <= 0) return null;
  const end = addSafe(vaddr, size);
  if (end === null) return null;
  for (let i = 0; i < loads.length; i++) {
    const seg = loads[i] as LoadSegment;
    if ((seg.flags & PF_X) === 0 || (seg.flags & PF_R) === 0) continue;
    const segFileVaEnd = addSafe(seg.vaddr, seg.fileSize);
    if (segFileVaEnd === null) continue;
    if (vaddr >= seg.vaddr && end <= segFileVaEnd) {
      return seg.fileOffset + (vaddr - seg.vaddr);
    }
  }
  return null;
}

/** Closed relocation target write-width table in bytes, or `null` for unsupported types. */
function relocWriteWidth(target: ForeignTargetId, rType: number): number | null {
  if (target === "linux-x86_64") {
    switch (rType) {
      case 0: // R_X86_64_NONE
        return 0;
      case 1: // R_X86_64_64
      case 6: // R_X86_64_GLOB_DAT
      case 7: // R_X86_64_JUMP_SLOT
      case 8: // R_X86_64_RELATIVE
      case 16: // R_X86_64_DTPMOD64
      case 17: // R_X86_64_DTPOFF64
      case 18: // R_X86_64_TPOFF64
      case 24: // R_X86_64_PC64
      case 25: // R_X86_64_GOTOFF64
      case 37: // R_X86_64_IRELATIVE
      case 38: // R_X86_64_RELATIVE64
        return 8;
      case 2: // R_X86_64_PC32
      case 3: // R_X86_64_GOT32
      case 4: // R_X86_64_PLT32
      case 10: // R_X86_64_32
      case 11: // R_X86_64_32S
      case 23: // R_X86_64_TPOFF32
        return 4;
      default:
        return null;
    }
  }
  // linux-aarch64
  switch (rType) {
    case 0: // R_AARCH64_NONE
      return 0;
    case 257: // R_AARCH64_ABS64
    case 260: // R_AARCH64_PREL64
    case 1025: // R_AARCH64_GLOB_DAT
    case 1026: // R_AARCH64_JUMP_SLOT
    case 1027: // R_AARCH64_RELATIVE
    case 1028: // R_AARCH64_TLS_DTPMOD
    case 1029: // R_AARCH64_TLS_DTPREL
    case 1030: // R_AARCH64_TLS_TPREL
    case 1032: // R_AARCH64_IRELATIVE
      return 8;
    case 258: // R_AARCH64_ABS32
    case 261: // R_AARCH64_PREL32
      return 4;
    default:
      return null;
  }
}

type SectionHeader = {
  nameOff: number;
  type: number;
  flags: number;
  addr: number;
  offset: number;
  size: number;
  link: number;
  entsize: number;
};

type DynamicRelocTable = {
  kind: "rela" | "rel" | "relr";
  va: number;
  size: number;
  entsize: number;
};

type RelocWork = {
  entries: number;
};

function hasOverlappingIntervals(intervals: readonly ByteInterval[]): boolean {
  if (intervals.length < 2) return false;
  const sorted: ByteInterval[] = intervals.slice();
  sorted.sort((a, b) => (a.lo !== b.lo ? a.lo - b.lo : a.hi - b.hi));
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1] as ByteInterval;
    const cur = sorted[i] as ByteInterval;
    if (cur.lo < prev.hi) return true;
  }
  return false;
}

function parseRelOrRelaTable(
  bytes: Uint8Array,
  fileOff: number,
  tableSize: number,
  entSize: number,
  target: ForeignTargetId,
  out: ByteInterval[],
  work: RelocWork,
): ForeignElfError | null {
  if (tableSize === 0) return null;
  if (tableSize % entSize !== 0) {
    return fail("elf-reloc-unsupported", `relocation table size ${String(tableSize)} is not a multiple of entry size ${String(entSize)}`);
  }
  const end = addSafe(fileOff, tableSize);
  if (end === null || end > bytes.length) {
    return fail("elf-malformed", "relocation table extends past end of file");
  }
  const count = tableSize / entSize;
  if (work.entries + count > MAX_ELF_RELOCS || out.length + count > MAX_ELF_RELOCS) {
    return fail("elf-reloc-unsupported", `relocation count exceeds ${String(MAX_ELF_RELOCS)} cap`);
  }
  work.entries += count;
  for (let i = 0; i < count; i++) {
    const pos = fileOff + i * entSize;
    const rOffset = readU64Safe(bytes, pos);
    if (rOffset === null) {
      return fail("elf-malformed", "relocation r_offset exceeds safe integer range");
    }
    const rType = readU32(bytes, pos + 8);
    const width = relocWriteWidth(target, rType);
    if (width === null) {
      return fail("elf-reloc-unsupported", `unsupported ${target} relocation type ${String(rType)}`);
    }
    if (width === 0) continue;
    const hi = addSafe(rOffset, width);
    if (hi === null) {
      return fail("elf-malformed", "relocation target interval overflows safe integer range");
    }
    out.push({ lo: rOffset, hi });
  }
  return null;
}

function parseRelrTable(
  bytes: Uint8Array,
  fileOff: number,
  tableSize: number,
  out: ByteInterval[],
  work: RelocWork,
): ForeignElfError | null {
  if (tableSize === 0) return null;
  if (tableSize % 8 !== 0) {
    return fail("elf-reloc-unsupported", `RELR table size ${String(tableSize)} is not a multiple of 8`);
  }
  const end = addSafe(fileOff, tableSize);
  if (end === null || end > bytes.length) {
    return fail("elf-malformed", "RELR table extends past end of file");
  }
  const count = tableSize / 8;
  if (work.entries + count > MAX_ELF_RELOCS) {
    return fail("elf-reloc-unsupported", `relocation count exceeds ${String(MAX_ELF_RELOCS)} cap`);
  }
  let where: number | null = null;
  for (let i = 0; i < count; i++) {
    const pos = fileOff + i * 8;
    const lo = readU32(bytes, pos);
    const hiWord = readU32(bytes, pos + 4);
    if ((lo & 1) === 0) {
      const addr = readU64Safe(bytes, pos);
      if (addr === null) {
        return fail("elf-malformed", "RELR base address exceeds safe integer range");
      }
      const addrHi = addSafe(addr, 8);
      if (addrHi === null) {
        return fail("elf-malformed", "RELR target interval overflows safe integer range");
      }
      if (work.entries >= MAX_ELF_RELOCS || out.length >= MAX_ELF_RELOCS) {
        return fail("elf-reloc-unsupported", `relocation count exceeds ${String(MAX_ELF_RELOCS)} cap`);
      }
      work.entries += 1;
      out.push({ lo: addr, hi: addrHi });
      where = addrHi;
    } else {
      if (where === null) {
        return fail("elf-malformed", "RELR bitmap entry appeared before any base address");
      }
      let emitted = 0;
      for (let bit = 1; bit < 64; bit++) {
        const isSet = bit < 32 ? ((lo >>> bit) & 1) !== 0 : ((hiWord >>> (bit - 32)) & 1) !== 0;
        if (isSet) {
          const slot = addSafe(where, (bit - 1) * 8);
          const slotHi = slot === null ? null : addSafe(slot, 8);
          if (slot === null || slotHi === null) {
            return fail("elf-malformed", "RELR bitmap target overflows safe integer range");
          }
          if (work.entries >= MAX_ELF_RELOCS || out.length >= MAX_ELF_RELOCS) {
            return fail("elf-reloc-unsupported", `relocation count exceeds ${String(MAX_ELF_RELOCS)} cap`);
          }
          work.entries += 1;
          emitted += 1;
          out.push({ lo: slot, hi: slotHi });
        }
      }
      if (emitted === 0) {
        if (work.entries >= MAX_ELF_RELOCS) {
          return fail("elf-reloc-unsupported", `relocation count exceeds ${String(MAX_ELF_RELOCS)} cap`);
        }
        work.entries += 1;
      }
      const nextWhere = addSafe(where, 63 * 8);
      if (nextWhere === null) {
        return fail("elf-malformed", "RELR cursor overflows safe integer range");
      }
      where = nextWhere;
    }
  }
  return null;
}

function parseDynamicRelocTables(
  bytes: Uint8Array,
  dynFileOff: number,
  dynFileSize: number,
): { ok: true; tables: DynamicRelocTable[] } | ForeignElfError {
  if (dynFileSize % 16 !== 0) {
    return fail("elf-malformed", "PT_DYNAMIC size is not a multiple of 16");
  }
  const end = addSafe(dynFileOff, dynFileSize);
  if (end === null || end > bytes.length) {
    return fail("elf-malformed", "PT_DYNAMIC extends past end of file");
  }
  const entryCount = dynFileSize / 16;
  if (entryCount > MAX_DYNAMIC_ENTRIES) {
    return fail("elf-reloc-unsupported", `PT_DYNAMIC entry count exceeds ${String(MAX_DYNAMIC_ENTRIES)} cap`);
  }

  let relaVa: number | null = null;
  let relaSz: number | null = null;
  let relaEnt: number | null = null;
  let relVa: number | null = null;
  let relSz: number | null = null;
  let relEnt: number | null = null;
  let jmpRelVa: number | null = null;
  let pltRelSz: number | null = null;
  let pltRelKind: number | null = null;
  let relrVa: number | null = null;
  let relrSz: number | null = null;
  let relrEnt: number | null = null;

  let sawDtNull = false;
  for (let i = 0; i < entryCount; i++) {
    const pos = dynFileOff + i * 16;
    const tagLo = readU32(bytes, pos);
    const tagHi = readU32(bytes, pos + 4);
    if (tagHi !== 0) {
      // Unknown 64-bit vendor dynamic tag: safe unless it encodes an unsupported relocation tag.
      continue;
    }
    if (tagLo === DT_NULL) {
      sawDtNull = true;
      break;
    }
    if (
      tagLo === DT_ANDROID_REL ||
      tagLo === DT_ANDROID_RELSZ ||
      tagLo === DT_ANDROID_RELA ||
      tagLo === DT_ANDROID_RELASZ ||
      tagLo === DT_ANDROID_RELR ||
      tagLo === DT_ANDROID_RELRSZ ||
      tagLo === DT_ANDROID_RELRENT
    ) {
      return fail("elf-reloc-unsupported", `unsupported dynamic relocation tag 0x${tagLo.toString(16)}`);
    }
    const val = readU64Safe(bytes, pos + 8);
    if (tagLo === DT_RELA) {
      if (val === null) return fail("elf-malformed", "DT_RELA exceeds safe integer range");
      if (relaVa !== null) return fail("elf-reloc-conflict", "duplicate DT_RELA entry in PT_DYNAMIC");
      relaVa = val;
    } else if (tagLo === DT_RELASZ) {
      if (val === null) return fail("elf-malformed", "DT_RELASZ exceeds safe integer range");
      if (relaSz !== null) return fail("elf-reloc-conflict", "duplicate DT_RELASZ entry in PT_DYNAMIC");
      relaSz = val;
    } else if (tagLo === DT_RELAENT) {
      if (val === null) return fail("elf-malformed", "DT_RELAENT exceeds safe integer range");
      if (relaEnt !== null) return fail("elf-reloc-conflict", "duplicate DT_RELAENT entry in PT_DYNAMIC");
      relaEnt = val;
    } else if (tagLo === DT_REL) {
      if (val === null) return fail("elf-malformed", "DT_REL exceeds safe integer range");
      if (relVa !== null) return fail("elf-reloc-conflict", "duplicate DT_REL entry in PT_DYNAMIC");
      relVa = val;
    } else if (tagLo === DT_RELSZ) {
      if (val === null) return fail("elf-malformed", "DT_RELSZ exceeds safe integer range");
      if (relSz !== null) return fail("elf-reloc-conflict", "duplicate DT_RELSZ entry in PT_DYNAMIC");
      relSz = val;
    } else if (tagLo === DT_RELENT) {
      if (val === null) return fail("elf-malformed", "DT_RELENT exceeds safe integer range");
      if (relEnt !== null) return fail("elf-reloc-conflict", "duplicate DT_RELENT entry in PT_DYNAMIC");
      relEnt = val;
    } else if (tagLo === DT_JMPREL) {
      if (val === null) return fail("elf-malformed", "DT_JMPREL exceeds safe integer range");
      if (jmpRelVa !== null) return fail("elf-reloc-conflict", "duplicate DT_JMPREL entry in PT_DYNAMIC");
      jmpRelVa = val;
    } else if (tagLo === DT_PLTRELSZ) {
      if (val === null) return fail("elf-malformed", "DT_PLTRELSZ exceeds safe integer range");
      if (pltRelSz !== null) return fail("elf-reloc-conflict", "duplicate DT_PLTRELSZ entry in PT_DYNAMIC");
      pltRelSz = val;
    } else if (tagLo === DT_PLTREL) {
      if (val === null) return fail("elf-malformed", "DT_PLTREL exceeds safe integer range");
      if (pltRelKind !== null) return fail("elf-reloc-conflict", "duplicate DT_PLTREL entry in PT_DYNAMIC");
      pltRelKind = val;
    } else if (tagLo === DT_RELR) {
      if (val === null) return fail("elf-malformed", "DT_RELR exceeds safe integer range");
      if (relrVa !== null) return fail("elf-reloc-conflict", "duplicate DT_RELR entry in PT_DYNAMIC");
      relrVa = val;
    } else if (tagLo === DT_RELRSZ) {
      if (val === null) return fail("elf-malformed", "DT_RELRSZ exceeds safe integer range");
      if (relrSz !== null) return fail("elf-reloc-conflict", "duplicate DT_RELRSZ entry in PT_DYNAMIC");
      relrSz = val;
    } else if (tagLo === DT_RELRENT) {
      if (val === null) return fail("elf-malformed", "DT_RELRENT exceeds safe integer range");
      if (relrEnt !== null) return fail("elf-reloc-conflict", "duplicate DT_RELRENT entry in PT_DYNAMIC");
      relrEnt = val;
    }
  }

  if (!sawDtNull) {
    return fail(
      "elf-reloc-conflict",
      "PT_DYNAMIC lacks a DT_NULL terminator within its declared p_filesz",
    );
  }

  const tables: DynamicRelocTable[] = [];
  if (relaVa !== null || (relaSz !== null && relaSz > 0)) {
    if (relaVa === null || relaSz === null) {
      return fail("elf-reloc-conflict", "incomplete DT_RELA / DT_RELASZ dynamic entries");
    }
    const ent = relaEnt ?? 24;
    if (ent !== 24) {
      return fail("elf-reloc-unsupported", `unsupported DT_RELAENT ${String(ent)}, expected 24`);
    }
    if (relaSz > 0) tables.push({ kind: "rela", va: relaVa, size: relaSz, entsize: 24 });
  }
  if (relVa !== null || (relSz !== null && relSz > 0)) {
    if (relVa === null || relSz === null) {
      return fail("elf-reloc-conflict", "incomplete DT_REL / DT_RELSZ dynamic entries");
    }
    const ent = relEnt ?? 16;
    if (ent !== 16) {
      return fail("elf-reloc-unsupported", `unsupported DT_RELENT ${String(ent)}, expected 16`);
    }
    if (relSz > 0) tables.push({ kind: "rel", va: relVa, size: relSz, entsize: 16 });
  }
  if (jmpRelVa !== null || (pltRelSz !== null && pltRelSz > 0)) {
    if (jmpRelVa === null || pltRelSz === null) {
      return fail("elf-reloc-conflict", "incomplete DT_JMPREL / DT_PLTRELSZ dynamic entries");
    }
    if (pltRelSz > 0) {
      if (pltRelKind === DT_RELA || pltRelKind === null) {
        tables.push({ kind: "rela", va: jmpRelVa, size: pltRelSz, entsize: 24 });
      } else if (pltRelKind === DT_REL) {
        tables.push({ kind: "rel", va: jmpRelVa, size: pltRelSz, entsize: 16 });
      } else {
        return fail("elf-reloc-unsupported", `unsupported DT_PLTREL kind ${String(pltRelKind)}`);
      }
    }
  }
  if (relrVa !== null || (relrSz !== null && relrSz > 0)) {
    if (relrVa === null || relrSz === null) {
      return fail("elf-reloc-conflict", "incomplete DT_RELR / DT_RELRSZ dynamic entries");
    }
    const ent = relrEnt ?? 8;
    if (ent !== 8) {
      return fail("elf-reloc-unsupported", `unsupported DT_RELRENT ${String(ent)}, expected 8`);
    }
    if (relrSz > 0) tables.push({ kind: "relr", va: relrVa, size: relrSz, entsize: 8 });
  }
  return { ok: true, tables };
}

function readCStringBounded(bytes: Uint8Array, strtabOff: number, strtabSize: number, nameOff: number): string | null {
  if (nameOff >= strtabSize) return null;
  const start = addSafe(strtabOff, nameOff);
  if (start === null || start >= bytes.length) return null;
  const maxEnd = Math.min(bytes.length, strtabOff + strtabSize, start + MAX_SYMBOL_NAME_BYTES + 1);
  let end = start;
  while (end < maxEnd && (bytes[end] as number) !== 0) {
    end += 1;
  }
  if (end === maxEnd || end - start > MAX_SYMBOL_NAME_BYTES) {
    return null;
  }
  return Buffer.from(bytes.buffer, bytes.byteOffset + start, end - start).toString("utf8");
}

function parseSymbolSection(
  bytes: Uint8Array,
  symSec: SectionHeader,
  strSec: SectionHeader,
  shndxSec: SectionHeader | null,
  loads: readonly LoadSegment[],
): { ok: true; symbols: ElfSymbolEntry[] } | ForeignElfError {
  if (symSec.entsize !== 24) {
    return fail("elf-malformed", `symbol table entry size is ${String(symSec.entsize)}, expected 24`);
  }
  if (symSec.size % 24 !== 0) {
    return fail("elf-malformed", "symbol table size is not a multiple of 24");
  }
  const symEnd = addSafe(symSec.offset, symSec.size);
  if (symEnd === null || symEnd > bytes.length) {
    return fail("elf-malformed", "symbol table extends past end of file");
  }
  if (strSec.type !== SHT_STRTAB) {
    return fail("elf-malformed", "symbol table sh_link does not point to an SHT_STRTAB section");
  }
  if (strSec.size > MAX_STRTAB_BYTES) {
    return fail("elf-malformed", `string table exceeds ${String(MAX_STRTAB_BYTES)}-byte cap`);
  }
  const strEnd = addSafe(strSec.offset, strSec.size);
  if (strEnd === null || strEnd > bytes.length) {
    return fail("elf-malformed", "string table extends past end of file");
  }
  const count = symSec.size / 24;
  if (count > MAX_ELF_SYMS) {
    return fail("elf-malformed", `symbol count ${String(count)} exceeds ${String(MAX_ELF_SYMS)} cap`);
  }
  if (shndxSec !== null) {
    const needBytes = mulSafe(count, 4);
    const shndxEnd = needBytes === null ? null : addSafe(shndxSec.offset, needBytes);
    if (needBytes === null || shndxEnd === null || shndxEnd > bytes.length || shndxSec.size < needBytes) {
      return fail("elf-malformed", "SHT_SYMTAB_SHNDX table is truncated");
    }
  }

  const out: ElfSymbolEntry[] = [];
  for (let i = 0; i < count; i++) {
    const pos = symSec.offset + i * 24;
    const stName = readU32(bytes, pos);
    const stInfo = bytes[pos + 4] as number;
    const stType = stInfo & 0x0f;
    const stBind = (stInfo >>> 4) & 0x0f;
    if (stType !== STT_FUNC && stType !== STT_GNU_IFUNC) {
      continue;
    }
    let shndx = readU16(bytes, pos + 6);
    if (shndx === SHN_XINDEX) {
      if (shndxSec === null) {
        return fail("elf-malformed", "symbol uses SHN_XINDEX without an SHT_SYMTAB_SHNDX section");
      }
      shndx = readU32(bytes, shndxSec.offset + i * 4);
    }
    const vaddr = readU64Safe(bytes, pos + 8);
    const size = readU64Safe(bytes, pos + 16);
    if (vaddr === null || size === null) {
      return fail("elf-malformed", "symbol address or size exceeds safe integer range");
    }
    const name = readCStringBounded(bytes, strSec.offset, strSec.size, stName);
    if (name === null) {
      return fail("elf-malformed", `symbol ${String(i)} has an invalid or oversized string-table name`);
    }
    if (name.length === 0) continue;
    const binding: ElfSymbolEntry["binding"] =
      stBind === STB_LOCAL ? "local" : stBind === STB_GLOBAL ? "global" : stBind === STB_WEAK ? "weak" : "other";
    const fileOff = shndx === SHN_UNDEF || size === 0 ? null : execSymbolFileOffset(loads, vaddr, size);
    out.push({
      name,
      vaddr,
      fileOffset: fileOff,
      size,
      shndx,
      binding,
      kind: stType === STT_GNU_IFUNC ? "ifunc" : "func",
      executable: fileOff !== null,
    });
  }
  return { ok: true, symbols: out };
}

/** Parses an ELF64 binary, validates effective `PT_LOAD` mapping and relocations, and lists function symbols. */
const GOPCLNTAB_MAGIC_118 = 0xfffffff0;
const GOPCLNTAB_MAGIC_120 = 0xfffffff1;
const GOPCLNTAB_HEADER_BYTES = 72;

/**
 * Bounded, fail-closed parser for Go 1.18–1.26+ `.gopclntab` function tables in stripped ELF64
 * binaries (`go build -ldflags="-s -w"`). Returns `null` if the section is malformed, unmapped,
 * or does not match a recognized 64-bit Go pclntab header.
 */
function buildRelocPrefixMaxHi(relocIntervals: readonly ByteInterval[]): number[] {
  const prefixMaxHi: number[] = new Array(relocIntervals.length);
  let maxHi = -1;
  for (let i = 0; i < relocIntervals.length; i++) {
    const hi = (relocIntervals[i] as ByteInterval).hi;
    if (hi > maxHi) maxHi = hi;
    prefixMaxHi[i] = maxHi;
  }
  return prefixMaxHi;
}

/**
 * Returns the first relocation interval in `relocIntervals` (sorted by `(lo, hi)`) overlapping
 * `[lo, hi)`, or `null` if none overlaps, in O(log R) time using `prefixMaxHi`.
 */
function findFirstOverlappingReloc(
  relocIntervals: readonly ByteInterval[],
  prefixMaxHi: readonly number[],
  lo: number,
  hi: number,
): ByteInterval | null {
  if (relocIntervals.length === 0 || lo >= hi) return null;
  let l = 0;
  let r = relocIntervals.length - 1;
  let right = -1;
  while (l <= r) {
    const mid = (l + r) >>> 1;
    if ((relocIntervals[mid] as ByteInterval).lo < hi) {
      right = mid;
      l = mid + 1;
    } else {
      r = mid - 1;
    }
  }
  if (right < 0 || (prefixMaxHi[right] as number) <= lo) {
    return null;
  }
  l = 0;
  r = right;
  let firstIdx = right;
  while (l <= r) {
    const mid = (l + r) >>> 1;
    if ((prefixMaxHi[mid] as number) > lo) {
      firstIdx = mid;
      r = mid - 1;
    } else {
      l = mid + 1;
    }
  }
  return relocIntervals[firstIdx] as ByteInterval;
}

function parseGoPclntabSection(
  bytes: Uint8Array,
  pclnSec: SectionHeader,
  textSec: SectionHeader | null,
  textSecIdx: number,
  target: ForeignTargetId,
  loadSegments: readonly LoadSegment[],
  relocIntervals: readonly ByteInterval[],
  relocPrefixMaxHi: readonly number[],
): ElfSymbolEntry[] | null {
  if (pclnSec.size < GOPCLNTAB_HEADER_BYTES || pclnSec.size > MAX_STRTAB_BYTES) {
    return null;
  }
  if (pclnSec.offset > bytes.length || pclnSec.size > bytes.length - pclnSec.offset) {
    return null;
  }
  // Real Go `.gopclntab` is always an SHF_ALLOC section inside a readable, non-writable PT_LOAD.
  if ((pclnSec.flags & SHF_ALLOC) === 0) {
    return null;
  }
  const mappedOff = vaRangeToFileOffset(loadSegments, pclnSec.addr, pclnSec.size);
  if (mappedOff === null || mappedOff !== pclnSec.offset) {
    return null;
  }
  const pclnVaEnd = addSafe(pclnSec.addr, pclnSec.size);
  if (pclnVaEnd === null) return null;
  let inRoLoad = false;
  for (let i = 0; i < loadSegments.length; i++) {
    const seg = loadSegments[i] as LoadSegment;
    if ((seg.flags & PF_R) === 0 || (seg.flags & PF_W) !== 0) continue;
    const segFileVaEnd = addSafe(seg.vaddr, seg.fileSize);
    if (segFileVaEnd !== null && pclnSec.addr >= seg.vaddr && pclnVaEnd <= segFileVaEnd) {
      inRoLoad = true;
      break;
    }
  }
  if (!inRoLoad) return null;
  if (findFirstOverlappingReloc(relocIntervals, relocPrefixMaxHi, pclnSec.addr, pclnVaEnd) !== null) {
    return null;
  }

  const base = pclnSec.offset;
  const magic = readU32(bytes, base);
  if (magic !== GOPCLNTAB_MAGIC_120 && magic !== GOPCLNTAB_MAGIC_118) {
    return null;
  }
  const pad1 = bytes[base + 4] as number;
  const pad2 = bytes[base + 5] as number;
  const minLC = bytes[base + 6] as number;
  const ptrSize = bytes[base + 7] as number;
  const expectedMinLC = target === "linux-x86_64" ? 1 : 4;
  if (pad1 !== 0 || pad2 !== 0 || ptrSize !== 8 || minLC !== expectedMinLC) {
    return null;
  }

  const nfunc = readU64Safe(bytes, base + 8);
  const textStart = readU64Safe(bytes, base + 24);
  const funcnameOffset = readU64Safe(bytes, base + 32);
  const pclnOffset = readU64Safe(bytes, base + 64);
  if (
    nfunc === null ||
    textStart === null ||
    funcnameOffset === null ||
    pclnOffset === null ||
    nfunc <= 0 ||
    nfunc > MAX_ELF_SYMS ||
    funcnameOffset < GOPCLNTAB_HEADER_BYTES ||
    funcnameOffset >= pclnSec.size ||
    pclnOffset < GOPCLNTAB_HEADER_BYTES ||
    pclnOffset >= pclnSec.size
  ) {
    return null;
  }

  const ftabEntriesPlusSentinel = addSafe(nfunc, 1);
  const ftabBytes = ftabEntriesPlusSentinel === null ? null : mulSafe(ftabEntriesPlusSentinel, 8);
  if (ftabBytes === null || ftabBytes > pclnSec.size - pclnOffset) {
    return null;
  }

  let baseTextVa = -1;
  if (textStart !== 0) {
    if (execSymbolFileOffset(loadSegments, textStart, 1) === null) {
      return null;
    }
    if (
      textSec !== null &&
      (textSec.flags & (SHF_ALLOC | 4)) === (SHF_ALLOC | 4) &&
      textSec.size > 0
    ) {
      const textEnd = addSafe(textSec.addr, textSec.size);
      if (textEnd === null || textStart < textSec.addr || textStart >= textEnd) {
        return null;
      }
    }
    baseTextVa = textStart;
  } else if (
    textSec !== null &&
    (textSec.flags & (SHF_ALLOC | 4)) === (SHF_ALLOC | 4) &&
    textSec.size > 0 &&
    vaRangeToFileOffset(loadSegments, textSec.addr, textSec.size) === textSec.offset
  ) {
    baseTextVa = textSec.addr;
  }
  if (baseTextVa < 0) {
    return null;
  }

  const ftabBase = base + pclnOffset;
  const pclnTailSize = pclnSec.size - pclnOffset;
  const funcnameBase = base + funcnameOffset;
  const funcnameSize = pclnSec.size - funcnameOffset;
  const out: ElfSymbolEntry[] = [];
  let prevEndOff = 0;

  for (let i = 0; i < nfunc; i++) {
    const rec = ftabBase + i * 8;
    const entryOff = readU32(bytes, rec);
    const funcOff = readU32(bytes, rec + 4);
    const nextEntryOff = readU32(bytes, rec + 8);
    if (entryOff % expectedMinLC !== 0) {
      return null;
    }
    if (i > 0 && entryOff < prevEndOff) {
      return null;
    }
    if (nextEntryOff < entryOff) {
      return null;
    }
    prevEndOff = nextEntryOff;
    if (nextEntryOff === entryOff) continue;
    if (funcOff < ftabBytes || funcOff > pclnTailSize - 8) {
      return null;
    }
    const fEntryOff = readU32(bytes, ftabBase + funcOff);
    const nameOff = readU32(bytes, ftabBase + funcOff + 4);
    if (fEntryOff !== entryOff || nameOff >= 0x80000000 || nameOff >= funcnameSize) {
      return null;
    }
    const name = readCStringBounded(bytes, funcnameBase, funcnameSize, nameOff);
    if (name === null) return null;
    if (name.length === 0) continue;

    const vaddr = addSafe(baseTextVa, entryOff);
    const rawSize = nextEntryOff - entryOff;
    const vaddrEnd = vaddr === null ? null : addSafe(vaddr, rawSize);
    if (vaddr === null || vaddrEnd === null || rawSize <= 0) return null;
    const fileOff = execSymbolFileOffset(loadSegments, vaddr, rawSize);
    if (fileOff === null) return null;

    out.push({
      name,
      vaddr,
      fileOffset: fileOff,
      size: rawSize,
      shndx: textSecIdx >= 0 ? textSecIdx : 0,
      binding: "global",
      kind: "func",
      executable: true,
    });
  }

  return out.length > 0 ? out : null;
}

export function parseForeignElf(bytes: Uint8Array): ParseForeignElfResult {
  if (bytes.length > MAX_FOREIGN_ELF_BYTES) {
    return fail("elf-too-large", `ELF image is ${String(bytes.length)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte cap`);
  }
  if (bytes.length < ELF_HEADER_BYTES) {
    return fail("elf-malformed", "ELF image is shorter than a 64-byte ELF64 header");
  }
  if (
    (bytes[0] as number) !== 0x7f ||
    (bytes[1] as number) !== 0x45 ||
    (bytes[2] as number) !== 0x4c ||
    (bytes[3] as number) !== 0x46
  ) {
    return fail("elf-malformed", "file does not begin with ELF magic");
  }
  if ((bytes[4] as number) !== 2 || (bytes[5] as number) !== 1 || (bytes[6] as number) !== 1) {
    return fail("elf-malformed", "only little-endian ELF64 (EV_CURRENT) binaries are supported");
  }

  const eType = readU16(bytes, 16);
  if (eType !== ET_EXEC && eType !== ET_DYN) {
    return fail("elf-type", `e_type ${String(eType)} is neither ET_EXEC nor ET_DYN`);
  }
  const elfType: ForeignElfType = eType === ET_EXEC ? "ET_EXEC" : "ET_DYN";

  const eMachine = readU16(bytes, 18);
  let target: ForeignTargetId;
  if (eMachine === EM_X86_64) {
    target = "linux-x86_64";
  } else if (eMachine === EM_AARCH64) {
    target = "linux-aarch64";
  } else {
    return fail("elf-machine", `unsupported e_machine ${String(eMachine)}`);
  }

  const entry = readU64Safe(bytes, 24);
  const phoff = readU64Safe(bytes, 32);
  const shoff = readU64Safe(bytes, 40);
  if (entry === null || phoff === null || shoff === null) {
    return fail("elf-malformed", "ELF header offset exceeds safe integer range");
  }
  const ehsize = readU16(bytes, 52);
  const phentsize = readU16(bytes, 54);
  const phnum = readU16(bytes, 56);
  const shentsize = readU16(bytes, 58);
  const rawShnum = readU16(bytes, 60);
  const rawShstrndx = readU16(bytes, 62);

  if (ehsize !== ELF_HEADER_BYTES || phentsize !== 56 || phnum === 0 || phnum > MAX_ELF_PHNUM) {
    return fail("elf-malformed", "invalid ELF64 program header table geometry");
  }
  const phBytes = mulSafe(phnum, phentsize);
  const phEnd = phBytes === null ? null : addSafe(phoff, phBytes);
  if (phBytes === null || phEnd === null || phEnd > bytes.length) {
    return fail("elf-malformed", "program header table extends past end of file");
  }

  const loadSegments: LoadSegment[] = [];
  let dynFileOff: number | null = null;
  let dynVaddr = 0;
  let dynFileSize = 0;
  let dynMemSize = 0;

  for (let i = 0; i < phnum; i++) {
    const pos = phoff + i * 56;
    const pType = readU32(bytes, pos);
    const pFlags = readU32(bytes, pos + 4);
    const pOff = readU64Safe(bytes, pos + 8);
    const pVaddr = readU64Safe(bytes, pos + 16);
    const pFilesz = readU64Safe(bytes, pos + 32);
    const pMemsz = readU64Safe(bytes, pos + 40);
    if (pOff === null || pVaddr === null || pFilesz === null || pMemsz === null) {
      return fail("elf-malformed", `program header ${String(i)} field exceeds safe integer range`);
    }
    if (pType === PT_DYNAMIC) {
      if (dynFileOff !== null) {
        return fail("elf-reloc-conflict", "multiple PT_DYNAMIC program headers are not supported");
      }
      dynFileOff = pOff;
      dynVaddr = pVaddr;
      dynFileSize = pFilesz;
      dynMemSize = pMemsz;
      continue;
    }
    if (pType !== PT_LOAD) continue;
    if (pFilesz > pMemsz) {
      return fail("elf-malformed", `PT_LOAD segment ${String(i)} has p_filesz > p_memsz`);
    }
    const segFileEnd = addSafe(pOff, pFilesz);
    if (segFileEnd === null || segFileEnd > bytes.length) {
      return fail("elf-malformed", `PT_LOAD segment ${String(i)} extends past end of file`);
    }
    if (pMemsz === 0) continue;
    if ((pFlags & PF_W) !== 0 && (pFlags & PF_X) !== 0) {
      return fail("elf-wx-violation", `PT_LOAD segment ${String(i)} is both writable and executable`);
    }
    if (pVaddr % ELF_PAGE_BYTES !== pOff % ELF_PAGE_BYTES) {
      return fail("elf-segment-unaligned", `PT_LOAD segment ${String(i)} vaddr and file offset are not congruent modulo page size`);
    }
    const pageStart = alignDownPage(pVaddr);
    const vaEnd = addSafe(pVaddr, pMemsz);
    const pageEnd = vaEnd === null ? null : alignUpPage(vaEnd);
    if (vaEnd === null || pageEnd === null || pageEnd <= pageStart) {
      return fail("elf-malformed", `PT_LOAD segment ${String(i)} virtual span overflows safe integer range`);
    }
    loadSegments.push({
      flags: pFlags,
      fileOffset: pOff,
      vaddr: pVaddr,
      fileSize: pFilesz,
      memSize: pMemsz,
      pageStart,
      pageEnd,
    });
  }

  if (loadSegments.length === 0) {
    return fail("elf-malformed", "ELF image has no PT_LOAD segments");
  }

  // Enforce unambiguous page-level memory mapping across all PT_LOAD segments.
  for (let i = 0; i < loadSegments.length; i++) {
    const a = loadSegments[i] as LoadSegment;
    for (let j = i + 1; j < loadSegments.length; j++) {
      const b = loadSegments[j] as LoadSegment;
      if (intervalsOverlap(a.pageStart, a.pageEnd, b.pageStart, b.pageEnd)) {
        return fail("elf-segment-overlap", "two PT_LOAD segments map overlapping virtual pages");
      }
    }
  }

  // Parse section headers if present (supporting SHN_XINDEX via section 0 sh_size / sh_link).
  const sections: SectionHeader[] = [];
  let shstrndx = rawShstrndx;
  if (shoff !== 0) {
    if (shentsize !== 64) {
      return fail("elf-malformed", `e_shentsize is ${String(shentsize)}, expected 64`);
    }
    let shnum = rawShnum;
    if (shnum === 0 || shstrndx === SHN_XINDEX) {
      const firstEnd = addSafe(shoff, 64);
      if (firstEnd === null || firstEnd > bytes.length) {
        return fail("elf-malformed", "section header 0 extends past end of file");
      }
      if (shnum === 0) {
        const extShnum = readU64Safe(bytes, shoff + 32);
        if (extShnum === null || extShnum > MAX_ELF_SHNUM) {
          return fail("elf-malformed", `extended section count exceeds ${String(MAX_ELF_SHNUM)} cap`);
        }
        shnum = extShnum;
      }
      if (shstrndx === SHN_XINDEX) {
        shstrndx = readU32(bytes, shoff + 40);
      }
    }
    if (shnum > MAX_ELF_SHNUM) {
      return fail("elf-malformed", `section count ${String(shnum)} exceeds ${String(MAX_ELF_SHNUM)} cap`);
    }
    const shBytes = mulSafe(shnum, 64);
    const shEnd = shBytes === null ? null : addSafe(shoff, shBytes);
    if (shBytes === null || shEnd === null || shEnd > bytes.length) {
      return fail("elf-malformed", "section header table extends past end of file");
    }
    for (let i = 0; i < shnum; i++) {
      const pos = shoff + i * 64;
      const flags = readU64Safe(bytes, pos + 8);
      const addr = readU64Safe(bytes, pos + 16);
      const offset = readU64Safe(bytes, pos + 24);
      const size = readU64Safe(bytes, pos + 32);
      const entsize = readU64Safe(bytes, pos + 56);
      if (flags === null || addr === null || offset === null || size === null || entsize === null) {
        return fail("elf-malformed", `section header ${String(i)} field exceeds safe integer range`);
      }
      sections.push({
        nameOff: readU32(bytes, pos),
        type: readU32(bytes, pos + 4),
        flags,
        addr,
        offset,
        size,
        link: readU32(bytes, pos + 40),
        entsize,
      });
    }
  }

  // Closed dynamic relocation audit: PT_DYNAMIC is authoritative when present, resolved
  // through the PT_LOAD virtual-address map (refusing any p_offset disagreement so a decoy
  // dynamic table cannot hide real relocations), and cross-checked against allocated sections.
  const relocIntervals: ByteInterval[] = [];
  const relocWork: RelocWork = { entries: 0 };
  if (dynFileOff !== null) {
    if (dynFileSize === 0 || dynMemSize !== dynFileSize) {
      return fail(
        "elf-reloc-conflict",
        "PT_DYNAMIC must have non-zero file-backed size matching p_memsz",
      );
    }
    const mappedDynOff = vaRangeToFileOffset(loadSegments, dynVaddr, dynFileSize);
    if (mappedDynOff === null) {
      return fail(
        "elf-reloc-conflict",
        `PT_DYNAMIC virtual range [0x${dynVaddr.toString(16)}, +${String(dynFileSize)}) is not mapped by a PT_LOAD segment`,
      );
    }
    if (mappedDynOff !== dynFileOff) {
      return fail(
        "elf-reloc-conflict",
        `PT_DYNAMIC p_offset (0x${dynFileOff.toString(16)}) disagrees with PT_LOAD-mapped p_vaddr (0x${mappedDynOff.toString(16)})`,
      );
    }
    const dynRes = parseDynamicRelocTables(bytes, mappedDynOff, dynFileSize);
    if (dynRes.ok === false) return dynRes;
    const dynTableVaIntervals: ByteInterval[] = [];
    const dynTableFileIntervals: ByteInterval[] = [];
    const dynTableFileOffs: number[] = [];
    for (let i = 0; i < dynRes.tables.length; i++) {
      const tbl = dynRes.tables[i] as DynamicRelocTable;
      const tblOff = vaRangeToFileOffset(loadSegments, tbl.va, tbl.size);
      if (tblOff === null) {
        return fail("elf-malformed", `dynamic relocation table at 0x${tbl.va.toString(16)} is not mapped by a PT_LOAD segment`);
      }
      const vaHi = addSafe(tbl.va, tbl.size);
      const fileHi = addSafe(tblOff, tbl.size);
      if (vaHi === null || fileHi === null) {
        return fail("elf-malformed", "dynamic relocation table range overflows safe integer range");
      }
      dynTableVaIntervals.push({ lo: tbl.va, hi: vaHi });
      dynTableFileIntervals.push({ lo: tblOff, hi: fileHi });
      dynTableFileOffs.push(tblOff);
    }
    if (hasOverlappingIntervals(dynTableVaIntervals) || hasOverlappingIntervals(dynTableFileIntervals)) {
      return fail("elf-reloc-conflict", "PT_DYNAMIC relocation tables overlap");
    }
    for (let i = 0; i < dynRes.tables.length; i++) {
      const tbl = dynRes.tables[i] as DynamicRelocTable;
      const tblOff = dynTableFileOffs[i] as number;
      const err =
        tbl.kind === "relr"
          ? parseRelrTable(bytes, tblOff, tbl.size, relocIntervals, relocWork)
          : parseRelOrRelaTable(bytes, tblOff, tbl.size, tbl.entsize, target, relocIntervals, relocWork);
      if (err !== null) return err;
    }

    // Cross-check SHF_ALLOC relocation sections against PT_DYNAMIC tables and reject overlaps.
    const allocRelocVaIntervals: ByteInterval[] = [];
    const allocRelocFileIntervals: ByteInterval[] = [];
    for (let i = 0; i < sections.length; i++) {
      const sec = sections[i] as SectionHeader;
      if ((sec.flags & SHF_ALLOC) === 0 || sec.size === 0) continue;
      if (sec.type !== SHT_RELA && sec.type !== SHT_REL && sec.type !== SHT_RELR) continue;
      const secVaHi = addSafe(sec.addr, sec.size);
      const secFileHi = addSafe(sec.offset, sec.size);
      if (secVaHi === null || secFileHi === null) {
        return fail("elf-malformed", "allocated relocation section range overflows safe integer range");
      }
      allocRelocVaIntervals.push({ lo: sec.addr, hi: secVaHi });
      allocRelocFileIntervals.push({ lo: sec.offset, hi: secFileHi });
      const expectedKind = sec.type === SHT_RELA ? "rela" : sec.type === SHT_REL ? "rel" : "relr";
      const covered = dynRes.tables.some(
        (t) => t.kind === expectedKind && sec.addr >= t.va && secVaHi <= t.va + t.size,
      );
      if (!covered) {
        return fail(
          "elf-reloc-conflict",
          `allocated relocation section at 0x${sec.addr.toString(16)} (size ${String(sec.size)}) disagrees with PT_DYNAMIC`,
        );
      }
    }
    if (hasOverlappingIntervals(allocRelocVaIntervals) || hasOverlappingIntervals(allocRelocFileIntervals)) {
      return fail("elf-reloc-conflict", "allocated relocation sections overlap");
    }
  } else {
    // No PT_DYNAMIC: still audit any SHF_ALLOC relocation sections (such as static-glibc .rela.iplt),
    // verifying each section's sh_offset matches its PT_LOAD-mapped sh_addr and rejecting overlaps.
    const allocRelocSecs: { sec: SectionHeader; fileOff: number }[] = [];
    const allocRelocVaIntervals: ByteInterval[] = [];
    const allocRelocFileIntervals: ByteInterval[] = [];
    for (let i = 0; i < sections.length; i++) {
      const sec = sections[i] as SectionHeader;
      if ((sec.flags & SHF_ALLOC) === 0 || sec.size === 0) continue;
      if (sec.type !== SHT_RELA && sec.type !== SHT_REL && sec.type !== SHT_RELR) continue;
      const mappedSecOff = vaRangeToFileOffset(loadSegments, sec.addr, sec.size);
      if (mappedSecOff === null || mappedSecOff !== sec.offset) {
        return fail(
          "elf-reloc-conflict",
          `allocated relocation section at 0x${sec.addr.toString(16)} disagrees with PT_LOAD mapping`,
        );
      }
      const secVaHi = addSafe(sec.addr, sec.size);
      const secFileHi = addSafe(mappedSecOff, sec.size);
      if (secVaHi === null || secFileHi === null) {
        return fail("elf-malformed", "allocated relocation section range overflows safe integer range");
      }
      allocRelocVaIntervals.push({ lo: sec.addr, hi: secVaHi });
      allocRelocFileIntervals.push({ lo: mappedSecOff, hi: secFileHi });
      allocRelocSecs.push({ sec, fileOff: mappedSecOff });
    }
    if (hasOverlappingIntervals(allocRelocVaIntervals) || hasOverlappingIntervals(allocRelocFileIntervals)) {
      return fail("elf-reloc-conflict", "allocated relocation sections overlap");
    }
    for (let i = 0; i < allocRelocSecs.length; i++) {
      const item = allocRelocSecs[i] as { sec: SectionHeader; fileOff: number };
      const sec = item.sec;
      const mappedSecOff = item.fileOff;
      if (sec.type === SHT_RELA) {
        const entSize = sec.entsize === 0 ? 24 : sec.entsize;
        if (entSize !== 24) {
          return fail("elf-reloc-unsupported", `unsupported SHT_RELA sh_entsize ${String(entSize)}, expected 24`);
        }
        const err = parseRelOrRelaTable(bytes, mappedSecOff, sec.size, 24, target, relocIntervals, relocWork);
        if (err !== null) return err;
      } else if (sec.type === SHT_REL) {
        const entSize = sec.entsize === 0 ? 16 : sec.entsize;
        if (entSize !== 16) {
          return fail("elf-reloc-unsupported", `unsupported SHT_REL sh_entsize ${String(entSize)}, expected 16`);
        }
        const err = parseRelOrRelaTable(bytes, mappedSecOff, sec.size, 16, target, relocIntervals, relocWork);
        if (err !== null) return err;
      } else if (sec.type === SHT_RELR) {
        const entSize = sec.entsize === 0 ? 8 : sec.entsize;
        if (entSize !== 8) {
          return fail("elf-reloc-unsupported", `unsupported SHT_RELR sh_entsize ${String(entSize)}, expected 8`);
        }
        const err = parseRelrTable(bytes, mappedSecOff, sec.size, relocIntervals, relocWork);
        if (err !== null) return err;
      }
    }
  }

  relocIntervals.sort((a, b) => (a.lo !== b.lo ? a.lo - b.lo : a.hi - b.hi));
  const relocPrefixMaxHi = buildRelocPrefixMaxHi(relocIntervals);
  const relocHash = createHash("sha256");
  relocHash.update("zerolang-reloc-audit-v1\n" + String(relocIntervals.length) + "\n");
  for (let i = 0; i < relocIntervals.length; i++) {
    const iv = relocIntervals[i] as ByteInterval;
    relocHash.update(String(iv.lo) + ":" + String(iv.hi) + "\n");
  }
  const relocAuditDigest = "sha256:" + relocHash.digest("hex");

  // Locate .symtab (preferred), .dynsym, or Go .gopclntab fallback for stripped binaries.
  let symtabIdx = -1;
  let dynsymIdx = -1;
  let symtabShndxIdx = -1;
  for (let i = 0; i < sections.length; i++) {
    const sec = sections[i] as SectionHeader;
    if (sec.type === SHT_SYMTAB && symtabIdx < 0) symtabIdx = i;
    else if (sec.type === SHT_DYNSYM && dynsymIdx < 0) dynsymIdx = i;
    else if (sec.type === SHT_SYMTAB_SHNDX && symtabShndxIdx < 0) symtabShndxIdx = i;
  }

  let symbols: ElfSymbolEntry[] = [];
  let sourceTable: "symtab" | "dynsym" | "gopclntab" | "none" = "none";
  const chosenIdx = symtabIdx >= 0 ? symtabIdx : dynsymIdx;
  if (chosenIdx >= 0) {
    sourceTable = symtabIdx >= 0 ? "symtab" : "dynsym";
    const symSec = sections[chosenIdx] as SectionHeader;
    if (symSec.link >= sections.length) {
      return fail("elf-malformed", "symbol table sh_link is out of range");
    }
    const strSec = sections[symSec.link] as SectionHeader;
    const shndxSec =
      symtabShndxIdx >= 0 && (sections[symtabShndxIdx] as SectionHeader).link === chosenIdx
        ? (sections[symtabShndxIdx] as SectionHeader)
        : null;
    const parsedSyms = parseSymbolSection(bytes, symSec, strSec, shndxSec, loadSegments);
    if (parsedSyms.ok === false) return parsedSyms;
    symbols = parsedSyms.symbols;
  }

  // When `.symtab` is stripped (e.g. `go build -ldflags="-s -w"`), recover function symbols from
  // `.gopclntab` (Go 1.18–1.26+) if present and structurally valid.
  if (symtabIdx < 0 && shstrndx > 0 && shstrndx < sections.length) {
    const shstrSec = sections[shstrndx] as SectionHeader;
    if (
      shstrSec.type === SHT_STRTAB &&
      shstrSec.size <= MAX_STRTAB_BYTES &&
      shstrSec.offset <= bytes.length &&
      shstrSec.size <= bytes.length - shstrSec.offset
    ) {
      let pclnIdx = -1;
      let duplicatePcln = false;
      let textSecIdx = -1;
      let duplicateText = false;
      for (let i = 0; i < sections.length; i++) {
        const sec = sections[i] as SectionHeader;
        const sname = readCStringBounded(bytes, shstrSec.offset, shstrSec.size, sec.nameOff);
        if (sname === ".gopclntab") {
          if (pclnIdx >= 0) duplicatePcln = true;
          else pclnIdx = i;
        } else if (sname === ".text") {
          if (textSecIdx >= 0) duplicateText = true;
          else textSecIdx = i;
        }
      }
      if (pclnIdx >= 0 && !duplicatePcln) {
        const pclnSec = sections[pclnIdx] as SectionHeader;
        const textSec = textSecIdx >= 0 && !duplicateText ? (sections[textSecIdx] as SectionHeader) : null;
        const goSyms = parseGoPclntabSection(bytes, pclnSec, textSec, textSecIdx, target, loadSegments, relocIntervals, relocPrefixMaxHi);
        if (goSyms !== null) {
          if (symbols.length === 0) {
            symbols = goSyms;
          } else {
            // Preserve STT_GNU_IFUNC markers stickily (by both VA and symbol name, and before
            // filling MAX_ELF_SYMS) so merging `.gopclntab` can never drop or evict an IFUNC refusal.
            const ifuncVaddrs = new Set<number>();
            const ifuncNames = new Set<string>();
            const seen = new Set<string>();
            const merged: ElfSymbolEntry[] = [];
            for (let i = 0; i < symbols.length; i++) {
              const s = symbols[i] as ElfSymbolEntry;
              if (s.kind === "ifunc") {
                ifuncVaddrs.add(s.vaddr);
                ifuncNames.add(s.name);
                const key = s.name + "@" + String(s.vaddr);
                if (!seen.has(key) && merged.length < MAX_ELF_SYMS) {
                  seen.add(key);
                  merged.push(s);
                }
              }
            }
            for (let i = 0; i < goSyms.length && merged.length < MAX_ELF_SYMS; i++) {
              const g = goSyms[i] as ElfSymbolEntry;
              const isIfunc = ifuncVaddrs.has(g.vaddr) || ifuncNames.has(g.name);
              const entry: ElfSymbolEntry = isIfunc ? { ...g, kind: "ifunc" } : g;
              const key = entry.name + "@" + String(entry.vaddr);
              if (!seen.has(key)) {
                seen.add(key);
                merged.push(entry);
              }
            }
            for (let i = 0; i < symbols.length && merged.length < MAX_ELF_SYMS; i++) {
              const s = symbols[i] as ElfSymbolEntry;
              const key = s.name + "@" + String(s.vaddr);
              if (!seen.has(key)) {
                seen.add(key);
                merged.push(s);
              }
            }
            symbols = merged;
          }
          sourceTable = "gopclntab";
        }
      }
    }
  }

  const symbolsByName = new Map<string, ElfSymbolEntry[]>();
  for (let i = 0; i < symbols.length; i++) {
    const sym = symbols[i] as ElfSymbolEntry;
    const bucket = symbolsByName.get(sym.name);
    if (bucket !== undefined) {
      bucket.push(sym);
    } else {
      symbolsByName.set(sym.name, [sym]);
    }
  }

  let execBytes = 0;
  for (let i = 0; i < loadSegments.length; i++) {
    const seg = loadSegments[i] as LoadSegment;
    if ((seg.flags & PF_X) !== 0) {
      execBytes += seg.fileSize;
    }
  }

  // Collect read-only `.rodata` PROGBITS sections residing inside non-writable PT_LOAD segments
  // (e.g. GNU ld binaries without `--rosegment`, where `.rodata` shares the R E segment).
  const roDataSections: RoDataSectionSpan[] = [];
  const shstrSecForRo =
    shstrndx > 0 && shstrndx < sections.length
      ? (sections[shstrndx] as SectionHeader)
      : null;
  const shstrValidForRo =
    shstrSecForRo !== null &&
    shstrSecForRo.type === SHT_STRTAB &&
    shstrSecForRo.size <= MAX_STRTAB_BYTES &&
    shstrSecForRo.offset <= bytes.length &&
    shstrSecForRo.size <= bytes.length - shstrSecForRo.offset;
  for (let i = 0; i < sections.length; i++) {
    const sec = sections[i] as SectionHeader;
    if (sec.type !== SHT_PROGBITS || sec.size <= 0) continue;
    if ((sec.flags & (SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR)) !== SHF_ALLOC) continue;
    if (shstrValidForRo && shstrSecForRo !== null) {
      const sname = readCStringBounded(bytes, shstrSecForRo.offset, shstrSecForRo.size, sec.nameOff);
      if (sname === null || (sname !== ".rodata" && !sname.startsWith(".rodata."))) continue;
    }
    const secVaHi = addSafe(sec.addr, sec.size);
    const secFileHi = addSafe(sec.offset, sec.size);
    if (secVaHi === null || secFileHi === null || secFileHi > bytes.length) continue;
    let coveredByRoLoad = false;
    for (let sIdx = 0; sIdx < loadSegments.length; sIdx++) {
      const seg = loadSegments[sIdx] as LoadSegment;
      if ((seg.flags & PF_R) === 0 || (seg.flags & PF_W) !== 0 || seg.fileSize <= 0) continue;
      const segVaHi = addSafe(seg.vaddr, seg.fileSize);
      const segFileHi = addSafe(seg.fileOffset, seg.fileSize);
      if (segVaHi === null || segFileHi === null) continue;
      if (
        sec.addr >= seg.vaddr &&
        secVaHi <= segVaHi &&
        sec.offset >= seg.fileOffset &&
        secFileHi <= segFileHi &&
        sec.addr - seg.vaddr === sec.offset - seg.fileOffset
      ) {
        coveredByRoLoad = true;
        break;
      }
    }
    if (coveredByRoLoad) {
      roDataSections.push({ vaddr: sec.addr, fileOffset: sec.offset, size: sec.size });
    }
  }

  return {
    ok: true,
    elf: {
      elfSha256: sha256BytesHex(bytes),
      target,
      elfType,
      entry,
      loadSegments,
      roDataSections,
      execBytes,
      hasDynamic: dynFileOff !== null,
      relocIntervals,
      relocPrefixMaxHi,
      relocCount: relocIntervals.length,
      relocAuditDigest,
      symtabPresent: symtabIdx >= 0,
      sourceTable,
      symbols,
      symbolsByName,
    },
  };
}

export type ResolveElfExecutableRangeResult =
  | { ok: true; fileOffset: number; bytes: Uint8Array }
  | ForeignElfError;

/**
 * Translates a virtual address range `[vaddr, vaddr + size)` through the ELF `PT_LOAD`
 * map, refusing ranges outside file-backed executable (`PF_R | PF_X`) segments or
 * intersecting any dynamic relocation, and returns a zero-copy `Uint8Array` view.
 */
export function resolveElfExecutableRange(
  bytes: Uint8Array,
  elf: ParsedForeignElf,
  vaddr: number,
  size: number,
): ResolveElfExecutableRangeResult {
  if (!Number.isSafeInteger(vaddr) || vaddr < 0 || !Number.isSafeInteger(size) || size <= 0) {
    return fail("elf-symbol-not-executable", `target virtual range [0x${Math.max(0, vaddr).toString(16)}, +${String(size)}) is invalid`);
  }
  const hi = addSafe(vaddr, size);
  if (hi === null) {
    return fail("elf-malformed", "target virtual address span overflows safe integer range");
  }
  const fileOffset = execSymbolFileOffset(elf.loadSegments, vaddr, size);
  if (fileOffset === null) {
    return fail(
      "elf-symbol-not-executable",
      `target virtual range [0x${vaddr.toString(16)}, 0x${hi.toString(16)}) is outside file-backed executable PT_LOAD segments`,
    );
  }
  const hitReloc = findFirstOverlappingReloc(elf.relocIntervals, elf.relocPrefixMaxHi, vaddr, hi);
  if (hitReloc !== null) {
    return fail(
      "elf-reloc-in-slice",
      `target virtual range [0x${vaddr.toString(16)}, 0x${hi.toString(16)}) intersects a dynamic relocation at 0x${hitReloc.lo.toString(16)}`,
    );
  }
  return {
    ok: true,
    fileOffset,
    bytes: bytes.subarray(fileOffset, fileOffset + size),
  };
}

/**
 * Derives the unique executable virtual address mapping `[fileOffset, fileOffset + size)`
 * across all executable (`PF_X`, non-`PF_W`) `PT_LOAD` segments in `elf`.
 *
 * Returns `null` when zero executable segments cover the file slice, when two or more
 * executable `PT_LOAD` segments map the same file slice (ambiguous multi-mapped slice),
 * or when the range is invalid.
 */
export function deriveUniqueElfExecutableVaForSlice(
  elf: ParsedForeignElf,
  fileOffset: number,
  size: number,
): number | null {
  if (!Number.isSafeInteger(fileOffset) || fileOffset < 0 || !Number.isSafeInteger(size) || size <= 0) {
    return null;
  }
  const sliceEnd = addSafe(fileOffset, size);
  if (sliceEnd === null) return null;
  let foundVa: number | null = null;
  for (let i = 0; i < elf.loadSegments.length; i++) {
    const seg = elf.loadSegments[i] as LoadSegment;
    if ((seg.flags & PF_X) === 0 || (seg.flags & PF_W) !== 0 || seg.fileSize <= 0) continue;
    const segFileEnd = addSafe(seg.fileOffset, seg.fileSize);
    if (segFileEnd === null) continue;
    if (fileOffset >= seg.fileOffset && sliceEnd <= segFileEnd) {
      const va = addSafe(seg.vaddr, fileOffset - seg.fileOffset);
      if (va === null) return null;
      if (foundVa !== null) {
        return null;
      }
      foundVa = va;
    }
  }
  return foundVa;
}

/**
 * Trims unreachable trailing AArch64 `0x00000000` alignment padding words appended inside `st_size`
 * by linkers such as Go's arm64 linker.
 *
 * Fail-closed rules:
 * - Only runs on `linux-aarch64` when `codeBytes.length >= 8` and is 4-byte aligned.
 * - Requires at least one trailing `0x00000000` word after a non-zero prefix.
 * - Requires the word immediately preceding the trailing zero run to be an unconditional
 *   control-flow terminator (`ret`, unconditional `b`, `br`, or `brk`).
 * - Refuses to trim if any direct branch (`b`, `bl`, `b.cond`, `cbz`, `cbnz`, `tbz`, `tbnz`)
 *   in the remaining prefix targets an offset at or past the trim point.
 */
/**
 * Trims unreachable trailing x86-64 `0xcc` (`INT3`) linker alignment padding appended inside
 * Go `.gopclntab` function spans (`go build -ldflags="-s -w"`).
 *
 * Fail-closed rules (matching `trimUnreachableArm64ZeroPadding`):
 * - Only runs when `codeBytes.length >= 2`, the span ends on a 16-byte VA boundary, and the
 *   entire raw span decodes cleanly via `decodeLeaf` (so multi-byte immediates ending in
 *   `0xc3 0xcc` are never split).
 * - Requires trailing trimmed instructions to be 1-byte `0xcc` traps (`1..63` bytes).
 * - Requires the decoded instruction immediately preceding the trailing `0xcc` run to be an
 *   unconditional control-flow terminator (`ret`, `jmp`, or `jmp_indirect`).
 * - Refuses to trim if any branch/jump in the remaining prefix targets an offset at or past
 *   the trim point.
 */
const MAX_GO_TRIM_DECODE_BYTES = 1024 * 1024;

function trimUnreachableX64Int3Padding(codeBytes: number[], vaddr: number): number[] {
  if (codeBytes.length < 2 || codeBytes.length > MAX_GO_TRIM_DECODE_BYTES) return codeBytes;
  const vaddrEnd = addSafe(vaddr, codeBytes.length);
  if (vaddrEnd === null || vaddrEnd % 16 !== 0) return codeBytes;
  let pad = 0;
  const maxPad = codeBytes.length - 1 < 63 ? codeBytes.length - 1 : 63;
  while (pad < maxPad && (codeBytes[codeBytes.length - 1 - pad] as number) === 0xcc) {
    pad += 1;
  }
  if (pad === 0) return codeBytes;
  const trimEnd = codeBytes.length - pad;
  const prefix = codeBytes.slice(0, trimEnd);
  const dec = decodeLeaf(prefix);
  if (dec.ok === false || dec.insns.length === 0) return codeBytes;
  const insns = dec.insns;
  const term = insns[insns.length - 1] as DecodedInsn;
  if (term.offset + term.length !== trimEnd) return codeBytes;
  if (term.opClass !== "ret" && term.opClass !== "jmp") {
    return codeBytes;
  }
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i] as DecodedInsn;
    if (ins.opClass === "jmp_indirect") {
      return codeBytes;
    }
    if (ins.branchTarget !== null && ins.branchTarget >= trimEnd && ins.branchTarget < codeBytes.length) {
      return codeBytes;
    }
  }
  return prefix;
}

function trimUnreachableArm64ZeroPadding(codeBytes: number[]): number[] {
  if (codeBytes.length < 8 || codeBytes.length % 4 !== 0) {
    return codeBytes;
  }
  let trimEnd = codeBytes.length;
  while (trimEnd >= 8) {
    const off = trimEnd - 4;
    const w =
      ((codeBytes[off] as number) |
        ((codeBytes[off + 1] as number) << 8) |
        ((codeBytes[off + 2] as number) << 16) |
        ((codeBytes[off + 3] as number) << 24)) >>>
      0;
    if (w !== 0) break;
    trimEnd -= 4;
  }
  if (trimEnd === codeBytes.length) {
    return codeBytes;
  }

  const pOff = trimEnd - 4;
  const prev =
    ((codeBytes[pOff] as number) |
      ((codeBytes[pOff + 1] as number) << 8) |
      ((codeBytes[pOff + 2] as number) << 16) |
      ((codeBytes[pOff + 3] as number) << 24)) >>>
    0;
  const isRet = (prev & 0xfffffc1f) >>> 0 === 0xd65f0000;
  const isUncondB = (prev & 0xfc000000) >>> 0 === 0x14000000;
  const isBr = (prev & 0xfffffc1f) >>> 0 === 0xd61f0000;
  const isBrk = (prev & 0xffe0001f) >>> 0 === 0xd4200000;
  if (!isRet && !isUncondB && !isBr && !isBrk) {
    return codeBytes;
  }

  for (let off = 0; off < trimEnd; off += 4) {
    const w =
      ((codeBytes[off] as number) |
        ((codeBytes[off + 1] as number) << 8) |
        ((codeBytes[off + 2] as number) << 16) |
        ((codeBytes[off + 3] as number) << 24)) >>>
      0;
    let target: number | null = null;
    if ((w & 0x7c000000) >>> 0 === 0x14000000) {
      const raw = w & 0x03ffffff;
      const signed = (raw & 0x02000000) !== 0 ? raw - 0x04000000 : raw;
      target = off + signed * 4;
    } else if ((w & 0xff000010) >>> 0 === 0x54000000) {
      const raw = (w >>> 5) & 0x7ffff;
      const signed = (raw & 0x40000) !== 0 ? raw - 0x80000 : raw;
      target = off + signed * 4;
    } else if ((w & 0x7e000000) >>> 0 === 0x34000000) {
      const raw = (w >>> 5) & 0x7ffff;
      const signed = (raw & 0x40000) !== 0 ? raw - 0x80000 : raw;
      target = off + signed * 4;
    } else if ((w & 0x7e000000) >>> 0 === 0x36000000) {
      const raw = (w >>> 5) & 0x3fff;
      const signed = (raw & 0x2000) !== 0 ? raw - 0x4000 : raw;
      target = off + signed * 4;
    }
    if (target !== null && target >= trimEnd && target < codeBytes.length) {
      return codeBytes;
    }
  }

  return codeBytes.slice(0, trimEnd);
}

/**
 * Extracts and validates all relocation-free read-only `PT_LOAD` segments (or `.rodata` fallback
 * sections) once per `(bytes, elf)` pair and caches the result on `elf` for reuse across symbols.
 */
export function extractElfRoRegions(
  bytes: Uint8Array,
  elf: ParsedForeignElf,
): ExtractElfRoRegionsResult {
  if (elf.cachedRoRegions !== undefined && elf.cachedRoRegions.bytes === bytes) {
    return elf.cachedRoRegions.result;
  }

  const roRegions: RoDataRegion[] = [];
  const roRegionDigests: ForeignRoRegionDigest[] = [];
  const roFileIntervals: ByteInterval[] = [];
  let totalRoBytes = 0;
  for (let i = 0; i < elf.loadSegments.length; i++) {
    const seg = elf.loadSegments[i] as LoadSegment;
    if ((seg.flags & PF_R) === 0 || (seg.flags & PF_W) !== 0 || (seg.flags & PF_X) !== 0) continue;
    if (seg.fileSize <= 0) continue;
    if (roRegions.length >= MAX_RO_REGIONS) {
      const err = fail("elf-rodata-limit", `ELF exceeds the ${String(MAX_RO_REGIONS)} read-only PT_LOAD region limit`);
      elf.cachedRoRegions = { bytes, result: err };
      return err;
    }
    const fileLo = seg.fileOffset;
    const fileHi = addSafe(seg.fileOffset, seg.fileSize);
    if (fileHi === null || fileHi > bytes.length) {
      const err = fail("elf-malformed", "read-only PT_LOAD segment extends past end of file");
      elf.cachedRoRegions = { bytes, result: err };
      return err;
    }
    for (let fIdx = 0; fIdx < roFileIntervals.length; fIdx++) {
      const prev = roFileIntervals[fIdx] as ByteInterval;
      if (intervalsOverlap(fileLo, fileHi, prev.lo, prev.hi)) {
        const err = fail(
          "elf-rodata-limit",
          `read-only PT_LOAD segment file range [0x${fileLo.toString(16)}, 0x${fileHi.toString(16)}) overlaps an earlier read-only segment`,
        );
        elf.cachedRoRegions = { bytes, result: err };
        return err;
      }
    }
    totalRoBytes += seg.fileSize;
    if (totalRoBytes > bytes.length || totalRoBytes > MAX_FOREIGN_ELF_BYTES) {
      const err = fail(
        "elf-rodata-limit",
        `total extracted read-only bytes (${String(totalRoBytes)}) exceed the bounded file size (${String(bytes.length)})`,
      );
      elf.cachedRoRegions = { bytes, result: err };
      return err;
    }
    roFileIntervals.push({ lo: fileLo, hi: fileHi });

    const roLo = seg.vaddr;
    const roHi = addSafe(seg.vaddr, seg.fileSize);
    if (roHi === null) continue;
    const hitReloc = findFirstOverlappingReloc(elf.relocIntervals, elf.relocPrefixMaxHi, roLo, roHi);
    if (hitReloc !== null) {
      const err = fail(
        "elf-reloc-in-slice",
        `read-only segment [0x${roLo.toString(16)}, 0x${roHi.toString(16)}) intersects a dynamic relocation at 0x${hitReloc.lo.toString(16)}`,
      );
      elf.cachedRoRegions = { bytes, result: err };
      return err;
    }
    const segView = bytes.subarray(seg.fileOffset, seg.fileOffset + seg.fileSize);
    roRegions.push({ va: seg.vaddr, bytes: segView });
    roRegionDigests.push({
      va: seg.vaddr,
      size: seg.fileSize,
      sha256: sha256BytesHex(segView),
    });
  }

  // Fallback for GNU ld binaries merged without `--rosegment`, where `.rodata` sits inside a
  // non-writable R E PT_LOAD segment and no separate pure-R PT_LOAD segment exists.
  if (roRegions.length === 0 && elf.roDataSections.length > 0) {
    for (let i = 0; i < elf.roDataSections.length; i++) {
      const sec = elf.roDataSections[i] as RoDataSectionSpan;
      if (roRegions.length >= MAX_RO_REGIONS) {
        const err = fail("elf-rodata-limit", `ELF exceeds the ${String(MAX_RO_REGIONS)} read-only section region limit`);
        elf.cachedRoRegions = { bytes, result: err };
        return err;
      }
      const fileLo = sec.fileOffset;
      const fileHi = addSafe(sec.fileOffset, sec.size);
      if (fileHi === null || fileHi > bytes.length) {
        const err = fail("elf-malformed", "read-only .rodata section extends past end of file");
        elf.cachedRoRegions = { bytes, result: err };
        return err;
      }
      for (let fIdx = 0; fIdx < roFileIntervals.length; fIdx++) {
        const prev = roFileIntervals[fIdx] as ByteInterval;
        if (intervalsOverlap(fileLo, fileHi, prev.lo, prev.hi)) {
          const err = fail(
            "elf-rodata-limit",
            `read-only .rodata section file range [0x${fileLo.toString(16)}, 0x${fileHi.toString(16)}) overlaps an earlier read-only region`,
          );
          elf.cachedRoRegions = { bytes, result: err };
          return err;
        }
      }
      totalRoBytes += sec.size;
      if (totalRoBytes > bytes.length || totalRoBytes > MAX_FOREIGN_ELF_BYTES) {
        const err = fail(
          "elf-rodata-limit",
          `total extracted read-only bytes (${String(totalRoBytes)}) exceed the bounded file size (${String(bytes.length)})`,
        );
        elf.cachedRoRegions = { bytes, result: err };
        return err;
      }
      roFileIntervals.push({ lo: fileLo, hi: fileHi });

      const roLo = sec.vaddr;
      const roHi = addSafe(sec.vaddr, sec.size);
      if (roHi === null) continue;
      const hitReloc = findFirstOverlappingReloc(elf.relocIntervals, elf.relocPrefixMaxHi, roLo, roHi);
      if (hitReloc !== null) {
        const err = fail(
          "elf-reloc-in-slice",
          `read-only .rodata section [0x${roLo.toString(16)}, 0x${roHi.toString(16)}) intersects a dynamic relocation at 0x${hitReloc.lo.toString(16)}`,
        );
        elf.cachedRoRegions = { bytes, result: err };
        return err;
      }
      const secView = bytes.subarray(sec.fileOffset, sec.fileOffset + sec.size);
      roRegions.push({ va: sec.vaddr, bytes: secView });
      roRegionDigests.push({
        va: sec.vaddr,
        size: sec.size,
        sha256: sha256BytesHex(secView),
      });
    }
  }

  const okRes: ExtractElfRoRegionsResult = { ok: true, roRegions, roRegionDigests };
  elf.cachedRoRegions = { bytes, result: okRes };
  return okRes;
}

/**
 * Resolves one named function symbol from a parsed foreign ELF, checking relocation freedom
 * over both the symbol's code extent and every extracted read-only `PT_LOAD` region.
 */
export function resolveElfSymbol(
  bytes: Uint8Array,
  elf: ParsedForeignElf,
  symbolName: string,
  symbolVa: number | null = null,
): ResolveElfSymbolResult {
  const matches = elf.symbolsByName.get(symbolName) ?? [];

  if (matches.length === 0) {
    return {
      ok: false,
      code: "elf-symbol-not-found",
      message: elf.symtabPresent
        ? `symbol "${symbolName}" not found in ELF symbol table`
        : `symbol "${symbolName}" not found (ELF binary is stripped of .symtab)`,
      symtab_present: elf.symtabPresent,
    };
  }

  for (let i = 0; i < matches.length; i++) {
    const m = matches[i] as ElfSymbolEntry;
    if (m.kind === "ifunc" && (symbolVa === null || m.vaddr === symbolVa)) {
      return fail("elf-symbol-ifunc", `symbol "${symbolName}" is an STT_GNU_IFUNC resolver and cannot be verified as a static slice`);
    }
  }

  // Deduplicate identical-range aliases `(vaddr, size)` in O(k) using a Set key.
  const seenRanges = new Set<string>();
  const distinct: ElfSymbolEntry[] = [];
  for (let i = 0; i < matches.length; i++) {
    const m = matches[i] as ElfSymbolEntry;
    if (symbolVa !== null && m.vaddr !== symbolVa) continue;
    const key = String(m.vaddr) + ":" + String(m.size);
    if (!seenRanges.has(key)) {
      seenRanges.add(key);
      distinct.push(m);
    }
  }

  if (distinct.length === 0) {
    const candidateVas: string[] = [];
    const limit = Math.min(matches.length, MAX_AMBIGUOUS_CANDIDATES);
    for (let i = 0; i < limit; i++) {
      candidateVas.push("0x" + (matches[i] as ElfSymbolEntry).vaddr.toString(16));
    }
    return {
      ok: false,
      code: "elf-symbol-not-found",
      message: `symbol "${symbolName}" has no match at --symbol-va 0x${(symbolVa ?? 0).toString(16)}`,
      candidates: candidateVas,
    };
  }

  if (distinct.length > 1) {
    const candidateVas: string[] = [];
    const limit = Math.min(distinct.length, MAX_AMBIGUOUS_CANDIDATES);
    for (let i = 0; i < limit; i++) {
      candidateVas.push("0x" + (distinct[i] as ElfSymbolEntry).vaddr.toString(16));
    }
    return {
      ok: false,
      code: "elf-symbol-ambiguous",
      message: `symbol "${symbolName}" matches ${String(distinct.length)} distinct addresses, pass --symbol-va to disambiguate`,
      candidates: candidateVas,
    };
  }

  const chosen = distinct[0] as ElfSymbolEntry;
  if ((chosen.shndx === SHN_UNDEF && !chosen.executable) || chosen.size === 0) {
    return fail("elf-symbol-empty", `symbol "${symbolName}" is undefined or has size 0`);
  }
  if (chosen.fileOffset === null || !chosen.executable) {
    return fail("elf-symbol-not-executable", `symbol "${symbolName}" does not lie completely inside a file-backed executable PT_LOAD segment`);
  }

  const codeLo = chosen.vaddr;
  const codeHi = addSafe(chosen.vaddr, chosen.size);
  if (codeHi === null) {
    return fail("elf-malformed", "symbol virtual address span overflows safe integer range");
  }
  const codeReloc = findFirstOverlappingReloc(elf.relocIntervals, elf.relocPrefixMaxHi, codeLo, codeHi);
  if (codeReloc !== null) {
    return fail(
      "elf-reloc-in-slice",
      `symbol "${symbolName}" [0x${codeLo.toString(16)}, 0x${codeHi.toString(16)}) intersects a dynamic relocation at 0x${codeReloc.lo.toString(16)}`,
    );
  }

  // Validate and extract relocation-free read-only PT_LOAD / .rodata regions once per file
  // and reuse the cached result across symbol resolutions.
  const roRes = extractElfRoRegions(bytes, elf);
  if (roRes.ok === false) {
    return roRes;
  }
  const roRegions = roRes.roRegions.slice();
  const roRegionDigests = roRes.roRegionDigests.slice();

  const rawCodeBytes: number[] = [];
  for (let k = 0; k < chosen.size; k++) {
    rawCodeBytes.push(bytes[chosen.fileOffset + k] as number);
  }
  const codeBytes =
    elf.target === "linux-aarch64"
      ? trimUnreachableArm64ZeroPadding(rawCodeBytes)
      : elf.target === "linux-x86_64" && elf.sourceTable === "gopclntab"
        ? trimUnreachableX64Int3Padding(rawCodeBytes, chosen.vaddr)
        : rawCodeBytes;
  const codeSha256 = sha256BytesHex(codeBytes);

  return {
    ok: true,
    resolved: {
      elfSha256: elf.elfSha256,
      target: elf.target,
      elfType: elf.elfType,
      symbol: chosen.name,
      vaddr: chosen.vaddr,
      fileOffset: chosen.fileOffset,
      size: codeBytes.length,
      codeBytes,
      codeSha256,
      roRegions,
      roRegionDigests,
      checkedRelocCount: elf.relocCount,
      relocAuditDigest: elf.relocAuditDigest,
    },
  };
}

/** Builds a canonical `ForeignSymbolSubject` and concise `ElfSymbolProvenance` for a resolved symbol. */
export function buildSymbolSubjectAndProvenance(
  resolved: ResolvedElfSymbol,
  options: {
    profileId: string;
    abiId: string;
    signatureId?: string | null;
    callerStackBytes?: number;
    contractSha256?: string | null;
    verifiedCallees?: readonly ForeignCalleeRef[];
    proofReceiptSha256?: string | null;
    specSha256?: string | null;
  },
): { subject: ForeignSymbolSubject; provenance: ElfSymbolProvenance } {
  const subject = buildForeignSymbolSubject({
    elf_sha256: resolved.elfSha256,
    target: resolved.target,
    elf_type: resolved.elfType,
    selected_ranges: [
      {
        symbol: resolved.symbol,
        vaddr: resolved.vaddr,
        file_offset: resolved.fileOffset,
        size: resolved.size,
      },
    ],
    profile_id: options.profileId,
    abi_id: options.abiId,
    signature_id: options.signatureId ?? null,
    caller_stack_bytes: options.callerStackBytes ?? 0,
    contract_sha256: options.contractSha256 ?? null,
    ro_regions: resolved.roRegionDigests,
    reloc_audit_digest: resolved.relocAuditDigest,
    verified_callees: options.verifiedCallees ?? [],
    proof_receipt_sha256: options.proofReceiptSha256 ?? null,
    spec_sha256: options.specSha256 ?? null,
  });

  const provenance: ElfSymbolProvenance = {
    elf_sha256: resolved.elfSha256,
    target: resolved.target,
    elf_type: resolved.elfType,
    symbol: resolved.symbol,
    vaddr: resolved.vaddr,
    file_offset: resolved.fileOffset,
    size: resolved.size,
    code_sha256: resolved.codeSha256,
    checked_reloc_count: resolved.checkedRelocCount,
    reloc_audit_digest: resolved.relocAuditDigest,
    ro_region_count: resolved.roRegions.length,
    abi_id: subject.abi_id,
    signature_id: subject.signature_id,
    caller_stack_bytes: subject.caller_stack_bytes,
    verification_subject_digest: subject.verification_subject_digest,
  };

  return { subject, provenance };
}

