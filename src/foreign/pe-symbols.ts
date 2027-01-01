/**
 * Fail-closed PE32+ and COFF (`win32-x86_64` `0x8664` and `win32-aarch64` `0xAA64`) parser,
 * symbol/export/`.pdata`/IAT extractor, W^X & DllCharacteristics auditor, and symbol-span
 * patch checker.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/` so
 * Node 24 and `scriptc --strict` agree.
 */
import { createHash } from "node:crypto";
import { archById, DEFAULT_ARCH, type ArchId } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import { readForeignElfFileBounded } from "./elf-symbols.ts";
import { sha256BytesHex } from "./subject.ts";

export const MAX_FOREIGN_PE_BYTES = 16 * 1024 * 1024;
export const MAX_RESOLVE_PE_SYMBOL_BYTES = 1024 * 1024;
const MAX_PE_SECTIONS = 256;
const MAX_PE_SYMBOLS = 262_144;
const MAX_PE_EXPORTS = 65_536;
const MAX_PE_IMPORTS = 65_536;
const MAX_PE_IMPORT_DLLS = 512;
const MAX_PE_PDATA_ENTRIES = 131_072;
const MAX_PE_RELOC_ENTRIES = 262_144;
const MAX_PE_STRING_BYTES_TOTAL = 4 * 1024 * 1024;

export const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
export const IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20b;

const IMAGE_SCN_CNT_CODE = 0x00000020;
const IMAGE_SCN_MEM_EXECUTE = 0x20000000;
const IMAGE_SCN_MEM_WRITE = 0x80000000;

export const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020;
export const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;
export const IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100;
export const IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400;
export const IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000;

export type ForeignPeTargetId = "win32-x86_64" | "win32-aarch64";
export type ForeignPeKind = "PE32+_EXE" | "PE32+_DLL" | "COFF_OBJ";

export type PeSectionInfo = {
  readonly index: number;
  readonly name: string;
  readonly virtual_size: number;
  readonly virtual_address: number;
  readonly raw_size: number;
  readonly raw_ptr: number;
  readonly characteristics: number;
  readonly num_relocs: number;
  readonly has_reloc_overflow: boolean;
  readonly is_executable: boolean;
  readonly is_writable: boolean;
};

export type PeSymbolEntry = {
  readonly name: string;
  readonly source: "export" | "coff" | "export+coff";
  readonly section_index: number;
  readonly section_name: string;
  readonly rva: number;
  readonly vaddr: number;
  readonly file_offset: number;
  readonly size: number;
  readonly is_text: boolean;
};

export type PeImportEntry = {
  readonly dll: string;
  readonly name: string;
  readonly ordinal: number | null;
  readonly iat_rva: number;
  readonly iat_vaddr: number;
  readonly delay_load: boolean;
};

export type PeHardeningInfo = {
  readonly dll_characteristics: number;
  readonly dynamic_base: boolean;
  readonly high_entropy_va: boolean;
  readonly nx_compat: boolean;
  readonly guard_cf: boolean;
};

export type ParsedForeignPe = {
  readonly pe_sha256: string;
  readonly target: ForeignPeTargetId;
  readonly arch_id: ArchId;
  readonly kind: ForeignPeKind;
  readonly machine: number;
  readonly image_base: number;
  readonly entry_rva: number | null;
  readonly hardening: PeHardeningInfo;
  readonly sections: readonly PeSectionInfo[];
  readonly symbols: readonly PeSymbolEntry[];
  readonly imports: readonly PeImportEntry[];
  readonly imported_dlls: readonly string[];
  readonly pdata_count: number;
  readonly wx_violations: readonly string[];
  /** Every independently callable entry RVA across EAT (incl. ordinals), entry point, TLS callbacks, .pdata/handlers, and COFF symbols. */
  readonly callable_entry_rvas: readonly number[];
  /** True when a non-empty DataDirectory (e.g. TLS callbacks) could not be fully parsed; patchers fail closed. */
  readonly has_unparseable_callable_table: boolean;
  /** Affected `[startRva, endRva)` byte ranges touched by non-padding base-relocation entries (`DataDirectory[5]`). */
  readonly base_reloc_ranges: readonly { readonly start: number; readonly end: number }[];
  /** True when `DataDirectory[5]` base relocations are malformed/truncated/oversized; patchers/provers fail closed. */
  readonly has_unparseable_relocs: boolean;
  /** Optional Import Address Table directory range (`DataDirectory[12]`) overwritten by loader at load time. */
  readonly iat_dir_range: { readonly start: number; readonly end: number } | null;
  /** Loader-written ranges (e.g. `IMAGE_TLS_DIRECTORY64.AddressOfIndex`, TLS callbacks, `SecurityCookie`). */
  readonly loader_written_ranges: readonly { readonly start: number; readonly end: number; readonly label: string }[];
  /** True when a TLS or Load Config directory could not be parsed cleanly; provers/contract-inferrer fail closed. */
  readonly has_unparseable_loader_writes: boolean;
};

export type PeParseResult =
  | { readonly ok: true; readonly pe: ParsedForeignPe }
  | { readonly ok: false; readonly code: string; readonly message: string };

export type ReadPeResult =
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

function readU64LESafe(b: Uint8Array, off: number): number | null {
  const lo = readU32LE(b, off);
  const hi = readU32LE(b, off + 4);
  if (hi > 0x1fffff) return null;
  return hi * 4294967296 + lo;
}

function readFixedAscii(b: Uint8Array, start: number, maxLen: number): string {
  let end = start;
  const limit = Math.min(start + maxLen, b.length);
  while (end < limit && b[end] !== 0) end++;
  let out = "";
  for (let i = start; i < end; i++) {
    const ch = b[i]!;
    out += ch < 0x20 || ch > 0x7e ? "?" : String.fromCharCode(ch);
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
    out += ch < 0x20 || ch > 0x7e ? "?" : String.fromCharCode(ch);
  }
  return out;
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

/** Reads a regular PE/COFF file without following symlinks and enforcing `maxBytes`. */
export function readForeignPeFileBounded(path: string, maxBytes: number = MAX_FOREIGN_PE_BYTES): ReadPeResult {
  if (path.length === 0 || path.length > 4096 || path.indexOf("\0") >= 0) {
    return { ok: false, kind: "unreadable", detail: `invalid PE path: ${path}` };
  }
  return readForeignElfFileBounded(path, maxBytes);
}

/**
 * Maps `[rva, rva + len)` through `sections` into a freshly-read byte slice, supporting entries
 * that cross between RVA-contiguous sections with non-adjacent file offsets. Returns `null` if
 * any byte in `[rva, rva + len)` is unmapped or past EOF.
 */
function readMappedRvaBytes(
  bytes: Uint8Array,
  sections: readonly PeSectionInfo[],
  rva: number,
  len: number,
): Uint8Array | null {
  if (len <= 0 || rva < 0) return null;
  // Fast path: entire range lies inside one section's file-backed raw bytes.
  for (let i = 0; i < sections.length; i++) {
    const s = sections[i]!;
    if (s.raw_size <= 0) continue;
    if (rva >= s.virtual_address && rva + len <= s.virtual_address + s.raw_size) {
      const fOff = s.raw_ptr + (rva - s.virtual_address);
      if (fOff + len > bytes.length) return null;
      return bytes.subarray(fOff, fOff + len);
    }
  }
  // Cross-section path: resolve each byte by its exact RVA (zero-filled virtual tail returns 0,
  // unmapped RVA fails closed with null).
  const out = new Uint8Array(len);
  for (let k = 0; k < len; k++) {
    const curRva = rva + k;
    let found = false;
    for (let i = 0; i < sections.length; i++) {
      const s = sections[i]!;
      const span = Math.max(s.virtual_size, s.raw_size);
      if (curRva >= s.virtual_address && curRva < s.virtual_address + span) {
        const rel = curRva - s.virtual_address;
        if (rel < s.raw_size) {
          const fOff = s.raw_ptr + rel;
          if (fOff >= bytes.length) return null;
          out[k] = bytes[fOff]!;
        } else {
          out[k] = 0;
        }
        found = true;
        break;
      }
    }
    if (!found) return null;
  }
  return out;
}

type PeStringReadBudget = {
  bytesRead: number;
  readonly maxBytes: number;
  readonly cache: Map<number, string | null>;
  exceeded: boolean;
};

/**
 * Reads a NUL-terminated ASCII string starting at `startRva`, resolving each containing section
 * ONCE and scanning linearly inside it (crossing to the next section only at its end).
 * Uses a per-image RVA cache so aliased export/import names decode once in O(1), and charges
 * every scanned byte against a global `budget` (failing closed if exceeded).
 */
function readMappedCStringBounded(
  bytes: Uint8Array,
  sections: readonly PeSectionInfo[],
  startRva: number,
  maxChars: number,
  budget: PeStringReadBudget,
): string | null {
  if (startRva < 0 || maxChars <= 0 || budget.exceeded) return null;
  const cached = budget.cache.get(startRva);
  if (cached !== undefined) {
    return cached !== null && cached.length <= maxChars ? cached : null;
  }
  let out = "";
  let curRva = startRva;
  let charsRead = 0;
  while (charsRead <= maxChars) {
    let sec: PeSectionInfo | null = null;
    for (let i = 0; i < sections.length; i++) {
      const s = sections[i]!;
      const span = Math.max(s.virtual_size, s.raw_size);
      if (curRva >= s.virtual_address && curRva < s.virtual_address + span) {
        sec = s;
        break;
      }
    }
    if (sec === null) {
      budget.cache.set(startRva, null);
      return null;
    }
    const rel = curRva - sec.virtual_address;
    if (rel >= sec.raw_size) {
      // Virtual zero-filled tail immediately terminates the C-string with NUL.
      budget.cache.set(startRva, out);
      return out;
    }
    const fStart = sec.raw_ptr + rel;
    if (fStart >= bytes.length) {
      budget.cache.set(startRva, null);
      return null;
    }
    const secBytesAvail = Math.min(sec.raw_size - rel, bytes.length - fStart);
    const maxStep = Math.min(secBytesAvail, maxChars - charsRead + 1);
    for (let k = 0; k < maxStep; k++) {
      budget.bytesRead++;
      if (budget.bytesRead > budget.maxBytes) {
        budget.exceeded = true;
        return null;
      }
      const ch = bytes[fStart + k]!;
      if (ch === 0) {
        budget.cache.set(startRva, out);
        return out;
      }
      if (charsRead >= maxChars) {
        budget.cache.set(startRva, null);
        return null;
      }
      out += ch < 0x20 || ch > 0x7e ? "?" : String.fromCharCode(ch);
      charsRead++;
      curRva++;
    }
    if (charsRead > maxChars) {
      budget.cache.set(startRva, null);
      return null;
    }
    // If we hit EOF before the end of the section's raw bytes without NUL, fail closed.
    if (fStart + maxStep >= bytes.length && rel + maxStep < sec.raw_size) {
      budget.cache.set(startRva, null);
      return null;
    }
  }
  budget.cache.set(startRva, null);
  return null;
}

function rvaToFileOffset(sections: readonly PeSectionInfo[], rva: number): number | null {
  for (let i = 0; i < sections.length; i++) {
    const sec = sections[i]!;
    const span = Math.max(sec.virtual_size, sec.raw_size);
    if (rva >= sec.virtual_address && rva < sec.virtual_address + span) {
      const delta = rva - sec.virtual_address;
      if (delta < sec.raw_size && sec.raw_ptr > 0) {
        return sec.raw_ptr + delta;
      }
      return null;
    }
  }
  return null;
}

function findSectionForRva(sections: readonly PeSectionInfo[], rva: number): PeSectionInfo | null {
  for (let i = 0; i < sections.length; i++) {
    const sec = sections[i]!;
    const span = Math.max(sec.virtual_size, sec.raw_size);
    if (rva >= sec.virtual_address && rva < sec.virtual_address + span) {
      return sec;
    }
  }
  return null;
}

function parseCoffSymbols(
  bytes: Uint8Array,
  ptrToSymTab: number,
  numSyms: number,
  sections: readonly PeSectionInfo[],
  imageBase: number,
  isCoffObj: boolean,
): {
  readonly name: string;
  readonly sectionIndex: number;
  readonly rva: number;
  readonly vaddr: number;
  readonly fileOffset: number;
}[] {
  const out: {
    readonly name: string;
    readonly sectionIndex: number;
    readonly rva: number;
    readonly vaddr: number;
    readonly fileOffset: number;
  }[] = [];
  if (ptrToSymTab === 0 || numSyms === 0 || numSyms > MAX_PE_SYMBOLS) return out;
  const symTableEnd = ptrToSymTab + numSyms * 18;
  if (symTableEnd > bytes.length) return out;
  const strTabOff = symTableEnd;
  const strTabSize = strTabOff + 4 <= bytes.length ? readU32LE(bytes, strTabOff) : 0;
  const strTabEnd = Math.min(bytes.length, strTabOff + strTabSize);

  let i = 0;
  while (i < numSyms) {
    const off = ptrToSymTab + i * 18;
    const auxCount = bytes[off + 17]!;
    const secNumRaw = readU16LE(bytes, off + 12);
    const storageClass = bytes[off + 16]!;
    const value = readU32LE(bytes, off + 8);
    if ((storageClass === 2 || storageClass === 3) && secNumRaw >= 1 && secNumRaw <= sections.length) {
      const sec = sections[secNumRaw - 1]!;
      let name = "";
      if (readU32LE(bytes, off) === 0) {
        const strOff = readU32LE(bytes, off + 4);
        if (strOff >= 4 && strTabOff + strOff < strTabEnd) {
          name = readCStringBounded(bytes, strTabOff + strOff, strTabEnd, 512) ?? "";
        }
      } else {
        name = readFixedAscii(bytes, off, 8);
      }
      if (name.length > 0 && !name.startsWith(".")) {
        const rva = isCoffObj ? sec.raw_ptr + value : sec.virtual_address + value;
        const fileOffset = sec.raw_ptr + value;
        if (value < sec.raw_size && fileOffset < bytes.length) {
          out.push({
            name,
            sectionIndex: secNumRaw,
            rva,
            vaddr: imageBase + rva,
            fileOffset,
          });
        }
      }
    }
    i += 1 + auxCount;
  }
  return out;
}

/**
 * Parses a PE32+ executable/DLL OR a COFF `.obj` file for `win32-x86_64` (`0x8664`) or
 * `win32-aarch64` (`0xAA64`). Fails closed on malformed headers, OOB sections, or unsupported arch.
 */
export function parseForeignPe(bytes: Uint8Array): PeParseResult {
  if (bytes.length > MAX_FOREIGN_PE_BYTES) {
    return {
      ok: false,
      code: "pe-too-large",
      message: `PE/COFF image (${String(bytes.length)} bytes) exceeds ${String(MAX_FOREIGN_PE_BYTES)}-byte cap`,
    };
  }
  if (bytes.length < 20) {
    return { ok: false, code: "pe-truncated", message: "image is shorter than a 20-byte COFF header" };
  }

  const isMz = bytes[0] === 0x4d && bytes[1] === 0x5a;
  let coffOff = 0;
  let isCoffObj = false;

  if (isMz) {
    if (bytes.length < 0x40) {
      return { ok: false, code: "pe-truncated", message: "DOS header shorter than 64 bytes" };
    }
    const peOff = readU32LE(bytes, 0x3c);
    if (
      peOff < 0x40 ||
      peOff + 24 > bytes.length ||
      bytes[peOff] !== 0x50 ||
      bytes[peOff + 1] !== 0x45 ||
      bytes[peOff + 2] !== 0 ||
      bytes[peOff + 3] !== 0
    ) {
      return { ok: false, code: "pe-bad-signature", message: "missing valid PE\\0\\0 signature" };
    }
    coffOff = peOff + 4;
  } else {
    const maybeMachine = readU16LE(bytes, 0);
    if (maybeMachine !== IMAGE_FILE_MACHINE_AMD64 && maybeMachine !== IMAGE_FILE_MACHINE_ARM64) {
      return {
        ok: false,
        code: "pe-bad-magic",
        message: `expected PE MZ header or AMD64/ARM64 COFF object, got 0x${maybeMachine.toString(16)}`,
      };
    }
    isCoffObj = true;
    coffOff = 0;
  }

  const machine = readU16LE(bytes, coffOff);
  let target: ForeignPeTargetId;
  let archId: ArchId;
  if (machine === IMAGE_FILE_MACHINE_AMD64) {
    target = "win32-x86_64";
    archId = "linux-x86_64";
  } else if (machine === IMAGE_FILE_MACHINE_ARM64) {
    target = "win32-aarch64";
    archId = "linux-aarch64";
  } else {
    return {
      ok: false,
      code: "pe-unsupported-arch",
      message: `unsupported PE/COFF Machine 0x${machine.toString(16)} (expected AMD64 0x8664 or ARM64 0xaa64)`,
    };
  }

  const numSections = readU16LE(bytes, coffOff + 2);
  const ptrToSymTab = readU32LE(bytes, coffOff + 8);
  const numSyms = readU32LE(bytes, coffOff + 12);
  const optSize = readU16LE(bytes, coffOff + 16);
  const characteristics = readU16LE(bytes, coffOff + 18);

  if (numSections === 0 || numSections > MAX_PE_SECTIONS) {
    return {
      ok: false,
      code: "pe-bad-sections",
      message: `invalid PE/COFF section count ${String(numSections)}`,
    };
  }

  const optOff = coffOff + 20;
  let imageBase = 0;
  let entryRva: number | null = null;
  let dllChars = 0;
  let numDataDirs = 0;
  let dataDirOff = 0;
  const kind: ForeignPeKind = isCoffObj
    ? "COFF_OBJ"
    : (characteristics & 0x2000) !== 0
      ? "PE32+_DLL"
      : "PE32+_EXE";

  if (!isCoffObj) {
    if (optSize < 112 || optOff + optSize > bytes.length) {
      return { ok: false, code: "pe-bad-opt-header", message: "PE32+ optional header truncated" };
    }
    const optMagic = readU16LE(bytes, optOff);
    if (optMagic !== IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
      return {
        ok: false,
        code: "pe-not-pe32plus",
        message: `expected PE32+ optional header magic 0x20b, got 0x${optMagic.toString(16)}`,
      };
    }
    entryRva = readU32LE(bytes, optOff + 16);
    const ib = readU64LESafe(bytes, optOff + 24);
    if (ib === null) {
      return { ok: false, code: "pe-bad-image-base", message: "PE32+ ImageBase exceeds safe integer range" };
    }
    imageBase = ib;
    dllChars = readU16LE(bytes, optOff + 70);
    numDataDirs = Math.min(16, readU32LE(bytes, optOff + 108));
    dataDirOff = optOff + 112;
    if (dataDirOff + numDataDirs * 8 > optOff + optSize) {
      numDataDirs = Math.floor((optSize - 112) / 8);
    }
  } else if (optOff + optSize > bytes.length) {
    return { ok: false, code: "pe-bad-opt-header", message: "COFF optional header exceeds EOF" };
  }

  const secTableOff = optOff + optSize;
  if (secTableOff + numSections * 40 > bytes.length) {
    return { ok: false, code: "pe-bad-sections", message: "PE/COFF section table extends past EOF" };
  }

  const sections: PeSectionInfo[] = [];
  const wxViolations: string[] = [];
  for (let i = 0; i < numSections; i++) {
    const off = secTableOff + i * 40;
    const name = readFixedAscii(bytes, off, 8);
    const virtualSize = readU32LE(bytes, off + 8);
    const virtualAddress = readU32LE(bytes, off + 12);
    const rawSize = readU32LE(bytes, off + 16);
    const rawPtr = readU32LE(bytes, off + 20);
    const numRelocs = readU16LE(bytes, off + 32);
    const secChars = readU32LE(bytes, off + 36);
    const hasRelocOverflow = (secChars & 0x01000000) !== 0; // IMAGE_SCN_LNK_NRELOC_OVFL
    if (rawSize > 0 && rawPtr + rawSize > bytes.length) {
      return {
        ok: false,
        code: "pe-section-oob",
        message: `section ${name} raw range (${String(rawPtr)}..${String(rawPtr + rawSize)}) extends past EOF`,
      };
    }
    const isExec = (secChars & IMAGE_SCN_MEM_EXECUTE) !== 0 || (secChars & IMAGE_SCN_CNT_CODE) !== 0;
    const isWrite = (secChars & IMAGE_SCN_MEM_WRITE) !== 0;
    if (isExec && isWrite) {
      wxViolations.push(`section ${name} is simultaneously writable and executable (0x${secChars.toString(16)})`);
    }
    sections.push({
      index: i + 1,
      name,
      virtual_size: virtualSize,
      virtual_address: virtualAddress,
      raw_size: rawSize,
      raw_ptr: rawPtr,
      characteristics: secChars,
      num_relocs: numRelocs,
      has_reloc_overflow: hasRelocOverflow,
      is_executable: isExec,
      is_writable: isWrite,
    });
  }

  const callableEntrySet = new Set<number>();
  let hasUnparseableCallableTable = false;
  const stringBudget: PeStringReadBudget = {
    bytesRead: 0,
    maxBytes: MAX_PE_STRING_BYTES_TOTAL,
    cache: new Map<number, string | null>(),
    exceeded: false,
  };
  if (entryRva !== null && entryRva > 0) {
    callableEntrySet.add(entryRva);
  }

  // Parse .pdata (DataDirectory[3]: Exception Directory) for exact function sizes on x64 and ARM64!
  const pdataSizeByBeginRva = new Map<number, number>();
  const pdataIntervals: { readonly begin: number; readonly end: number }[] = [];
  let pdataCount = 0;
  if (!isCoffObj && numDataDirs > 3) {
    const excRva = readU32LE(bytes, dataDirOff + 3 * 8);
    const excSize = readU32LE(bytes, dataDirOff + 3 * 8 + 4);
    if (excRva > 0 && excSize > 0) {
      const excOff = rvaToFileOffset(sections, excRva);
      if (excOff === null || excOff + excSize > bytes.length) {
        hasUnparseableCallableTable = true;
      } else {
        if (target === "win32-x86_64") {
          const totalEntries = Math.floor(excSize / 12);
          if (totalEntries > MAX_PE_PDATA_ENTRIES) {
            return { ok: false, code: "pe-too-many-pdata", message: "PE32+ .pdata entry count exceeds fail-closed limit" };
          }
          pdataCount = totalEntries;
          for (let i = 0; i < totalEntries; i++) {
            const o = excOff + i * 12;
            const begin = readU32LE(bytes, o);
            const end = readU32LE(bytes, o + 4);
            const unwindInfoRva = readU32LE(bytes, o + 8);
            if (begin > 0 && end > begin) {
              pdataSizeByBeginRva.set(begin, end - begin);
              pdataIntervals.push({ begin, end });
              callableEntrySet.add(begin);
            }
            if (unwindInfoRva > 0) {
              const xOff = rvaToFileOffset(sections, unwindInfoRva);
              if (xOff !== null && xOff + 4 <= bytes.length) {
                const verFlags = bytes[xOff]!;
                const flags = (verFlags >>> 3) & 0x1f;
                const countOfCodes = bytes[xOff + 2]!;
                if ((flags & 0x03) !== 0) {
                  const alignedCodes = (countOfCodes + 1) & ~1;
                  const handlerRvaOff = xOff + 4 + alignedCodes * 2;
                  if (handlerRvaOff + 4 <= bytes.length) {
                    const handlerRva = readU32LE(bytes, handlerRvaOff);
                    if (handlerRva > 0) callableEntrySet.add(handlerRva);
                  }
                }
              }
            }
          }
        } else {
          const totalEntries = Math.floor(excSize / 8);
          if (totalEntries > MAX_PE_PDATA_ENTRIES) {
            return { ok: false, code: "pe-too-many-pdata", message: "PE32+ ARM64 .pdata entry count exceeds fail-closed limit" };
          }
          pdataCount = totalEntries;
          for (let i = 0; i < totalEntries; i++) {
            const o = excOff + i * 8;
            const begin = readU32LE(bytes, o);
            const unwindData = readU32LE(bytes, o + 4);
            if (begin === 0) continue;
            callableEntrySet.add(begin);
            const flag = unwindData & 3;
            let fnLen = 0;
            if (flag === 1 || flag === 2) {
              fnLen = ((unwindData >>> 2) & 0x7ff) * 4;
            } else if (flag === 0 && unwindData > 0) {
              const xdataOff = rvaToFileOffset(sections, unwindData);
              if (xdataOff !== null && xdataOff + 4 <= bytes.length) {
                const hdr = readU32LE(bytes, xdataOff);
                fnLen = (hdr & 0x3ffff) * 4;
                if ((hdr & (1 << 20)) !== 0) {
                  const epilogCount = (hdr >>> 22) & 0x1f;
                  const codeWords = (hdr >>> 27) & 0x1f;
                  const eBit = (hdr & (1 << 21)) !== 0;
                  let words = 1 + (epilogCount === 0 && codeWords === 0 ? 1 : 0);
                  let effEpilogs = epilogCount;
                  let effCodeWords = codeWords;
                  if (epilogCount === 0 && codeWords === 0 && xdataOff + 8 <= bytes.length) {
                    const ext = readU32LE(bytes, xdataOff + 4);
                    effEpilogs = ext & 0xffff;
                    effCodeWords = (ext >>> 16) & 0xff;
                  }
                  if (!eBit) words += effEpilogs;
                  words += effCodeWords;
                  const handlerOff = xdataOff + words * 4;
                  if (handlerOff + 4 <= bytes.length) {
                    const handlerRva = readU32LE(bytes, handlerOff);
                    if (handlerRva > 0) callableEntrySet.add(handlerRva);
                  }
                }
              }
            }
            if (fnLen > 0) {
              pdataSizeByBeginRva.set(begin, fnLen);
              pdataIntervals.push({ begin, end: begin + fnLen });
            }
          }
        }
        // Fail closed on overlapping .pdata unwind spans so a decoy unwind entry cannot shadow real code.
        pdataIntervals.sort((a, b) => (a.begin !== b.begin ? a.begin - b.begin : a.end - b.end));
        for (let i = 1; i < pdataIntervals.length; i++) {
          const prev = pdataIntervals[i - 1]!;
          const cur = pdataIntervals[i]!;
          if (cur.begin < prev.end) {
            return {
              ok: false,
              code: "pe-overlapping-pdata",
              message: `PE32+ .pdata unwind ranges overlap (0x${prev.begin.toString(16)}..0x${prev.end.toString(16)} and 0x${cur.begin.toString(16)}..0x${cur.end.toString(16)})`,
            };
          }
        }
      }
    }
  }

  // Parse Export Directory (DataDirectory[0]) — collect BOTH named exports AND ALL ordinal-only EAT entries!
  const exportSyms: { readonly name: string; readonly rva: number }[] = [];
  if (!isCoffObj && numDataDirs > 0) {
    const expRva = readU32LE(bytes, dataDirOff);
    const expSize = readU32LE(bytes, dataDirOff + 4);
    if (expRva > 0 && expSize >= 40) {
      const expOff = rvaToFileOffset(sections, expRva);
      if (expOff === null || expOff + 40 > bytes.length) {
        hasUnparseableCallableTable = true;
      } else {
        const rawNumFunctions = readU32LE(bytes, expOff + 20);
        const rawNumNames = readU32LE(bytes, expOff + 24);
        if (rawNumFunctions > MAX_PE_EXPORTS || rawNumNames > MAX_PE_EXPORTS) {
          return {
            ok: false,
            code: "pe-too-many-exports",
            message: `PE32+ export table counts (${String(rawNumFunctions)}/${String(rawNumNames)}) exceed fail-closed limit of ${String(MAX_PE_EXPORTS)}`,
          };
        }
        const numFunctions = rawNumFunctions;
        const numNames = rawNumNames;
        const addrTableRva = readU32LE(bytes, expOff + 28);
        const namePtrRva = readU32LE(bytes, expOff + 32);
        const ordTableRva = readU32LE(bytes, expOff + 36);
        const addrOff = rvaToFileOffset(sections, addrTableRva);
        const nameOff = rvaToFileOffset(sections, namePtrRva);
        const ordOff = rvaToFileOffset(sections, ordTableRva);
        if (addrOff !== null) {
          for (let i = 0; i < numFunctions; i++) {
            if (addrOff + (i + 1) * 4 > bytes.length) {
              hasUnparseableCallableTable = true;
              break;
            }
            const fnRva = readU32LE(bytes, addrOff + i * 4);
            if (fnRva === 0) continue;
            if (fnRva >= expRva && fnRva < expRva + expSize) continue;
            callableEntrySet.add(fnRva);
          }
        } else if (numFunctions > 0) {
          hasUnparseableCallableTable = true;
        }
        if (addrOff !== null && nameOff !== null && ordOff !== null) {
          for (let i = 0; i < numNames; i++) {
            if (nameOff + (i + 1) * 4 > bytes.length || ordOff + (i + 1) * 2 > bytes.length) break;
            const strRva = readU32LE(bytes, nameOff + i * 4);
            const ord = readU16LE(bytes, ordOff + i * 2);
            if (addrOff + (ord + 1) * 4 > bytes.length) continue;
            const fnRva = readU32LE(bytes, addrOff + ord * 4);
            if (fnRva >= expRva && fnRva < expRva + expSize) continue;
            const name = readMappedCStringBounded(bytes, sections, strRva, 512, stringBudget);
            if (stringBudget.exceeded) {
              return { ok: false, code: "pe-string-budget-exceeded", message: "PE32+ export string scan exceeded fail-closed byte cap" };
            }
            if (name !== null && name.length > 0) {
              exportSyms.push({ name, rva: fnRva });
            }
          }
        }
      }
    }
  }

  // Parse TLS Directory (DataDirectory[9]: IMAGE_TLS_DIRECTORY64) to collect all TLS callback RVAs
  // AND loader-written ranges (`AddressOfIndex` 4-byte slot written by Windows loader at load time,
  // plus the TLS directory & callback array itself). Trigger whenever `tlsRva > 0` even if `tlsSize === 0`.
  const loaderWrittenRanges: { readonly start: number; readonly end: number; readonly label: string }[] = [];
  let hasUnparseableLoaderWrites = false;
  if (!isCoffObj && numDataDirs > 9) {
    const tlsRva = readU32LE(bytes, dataDirOff + 9 * 8);
    const tlsSize = readU32LE(bytes, dataDirOff + 9 * 8 + 4);
    if (tlsRva > 0) {
      const tlsOff = rvaToFileOffset(sections, tlsRva);
      if (tlsOff === null || tlsOff + 40 > bytes.length) {
        hasUnparseableCallableTable = true;
        hasUnparseableLoaderWrites = true;
      } else {
        loaderWrittenRanges.push({
          start: tlsRva,
          end: tlsRva + Math.max(tlsSize, 40),
          label: "IMAGE_TLS_DIRECTORY64",
        });
        const idxVa = readU64LESafe(bytes, tlsOff + 16);
        if (idxVa === null) {
          hasUnparseableLoaderWrites = true;
        } else if (idxVa > 0) {
          const idxRva = idxVa - imageBase;
          if (idxRva < 0) {
            hasUnparseableLoaderWrites = true;
          } else {
            loaderWrittenRanges.push({
              start: idxRva,
              end: idxRva + 4,
              label: "IMAGE_TLS_DIRECTORY64.AddressOfIndex",
            });
          }
        }
        const cbArrayVa = readU64LESafe(bytes, tlsOff + 24);
        if (cbArrayVa === null) {
          hasUnparseableCallableTable = true;
          hasUnparseableLoaderWrites = true;
        } else if (cbArrayVa > 0) {
          const cbArrayRva = cbArrayVa - imageBase;
          const cbOff = cbArrayRva >= 0 ? rvaToFileOffset(sections, cbArrayRva) : null;
          if (cbOff === null) {
            hasUnparseableCallableTable = true;
            hasUnparseableLoaderWrites = true;
          } else {
            const MAX_TLS_CALLBACKS = 256;
            let cbIdx = 0;
            while (cbIdx < MAX_TLS_CALLBACKS && cbOff + (cbIdx + 1) * 8 <= bytes.length) {
              const fnVa = readU64LESafe(bytes, cbOff + cbIdx * 8);
              if (fnVa === null) {
                hasUnparseableCallableTable = true;
                hasUnparseableLoaderWrites = true;
                break;
              }
              if (fnVa === 0) break;
              const fnRva = fnVa - imageBase;
              if (fnRva > 0) callableEntrySet.add(fnRva);
              cbIdx++;
            }
            if (cbIdx >= MAX_TLS_CALLBACKS) {
              hasUnparseableCallableTable = true;
              hasUnparseableLoaderWrites = true;
            }
            loaderWrittenRanges.push({
              start: cbArrayRva,
              end: cbArrayRva + (cbIdx + 1) * 8,
              label: "IMAGE_TLS_DIRECTORY64.AddressOfCallBacks",
            });
          }
        }
      }
    }
  }

  // Parse Load Config Directory (DataDirectory[10]: IMAGE_LOAD_CONFIG_DIRECTORY64) for ALL
  // Windows loader-written pointers (`SecurityCookie`, CFG/RFG/XFG/CastGuard/Memcpy function
  // pointers), DVRT/HotPatch/CHPE load-time code-patching tables, and Guard CF/IAT/LongJump/EH tables.
  if (!isCoffObj && numDataDirs > 10) {
    const lcRva = readU32LE(bytes, dataDirOff + 10 * 8);
    if (lcRva > 0) {
      const lcOff = rvaToFileOffset(sections, lcRva);
      if (lcOff === null || lcOff + 4 > bytes.length) {
        hasUnparseableLoaderWrites = true;
        hasUnparseableCallableTable = true;
      } else {
        const lcStructSize = readU32LE(bytes, lcOff);
        const addLoaderPtrVa = (fieldOff: number, minSize: number, label: string): void => {
          if (lcStructSize < minSize) return;
          if (lcOff + minSize > bytes.length) {
            hasUnparseableLoaderWrites = true;
            return;
          }
          const va = readU64LESafe(bytes, lcOff + fieldOff);
          if (va === null) {
            hasUnparseableLoaderWrites = true;
          } else if (va > 0) {
            const rva = va - imageBase;
            if (rva < 0) {
              hasUnparseableLoaderWrites = true;
            } else {
              loaderWrittenRanges.push({ start: rva, end: rva + 8, label });
            }
          }
        };
        addLoaderPtrVa(88, 96, "IMAGE_LOAD_CONFIG_DIRECTORY64.SecurityCookie");
        addLoaderPtrVa(112, 120, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardCFCheckFunctionPointer");
        addLoaderPtrVa(120, 128, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardCFDispatchFunctionPointer");
        addLoaderPtrVa(216, 224, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardRFFailureRoutineFunctionPointer");
        addLoaderPtrVa(232, 240, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardRFVerifyStackPointerFunctionPointer");
        addLoaderPtrVa(280, 288, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardXFGCheckFunctionPointer");
        addLoaderPtrVa(288, 296, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardXFGDispatchFunctionPointer");
        addLoaderPtrVa(296, 304, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardXFGTableDispatchFunctionPointer");
        addLoaderPtrVa(304, 312, "IMAGE_LOAD_CONFIG_DIRECTORY64.CastGuardOsDeterminedFailureMode");
        addLoaderPtrVa(312, 320, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardMemcpyFunctionPointer");

        // Dynamic Value Relocation Table (DVRT), CHPE metadata, and HotPatch tables rewrite code at load time.
        if (lcStructSize >= 200) {
          if (lcOff + 200 > bytes.length) {
            hasUnparseableLoaderWrites = true;
          } else {
            const dvrtVa = readU64LESafe(bytes, lcOff + 192);
            if (dvrtVa === null || dvrtVa > 0) hasUnparseableLoaderWrites = true;
          }
        }
        if (lcStructSize >= 208) {
          if (lcOff + 208 > bytes.length) {
            hasUnparseableLoaderWrites = true;
          } else {
            const chpeVa = readU64LESafe(bytes, lcOff + 200);
            if (chpeVa === null || chpeVa > 0) hasUnparseableLoaderWrites = true;
          }
        }
        if (lcStructSize >= 232) {
          if (lcOff + 232 > bytes.length) {
            hasUnparseableLoaderWrites = true;
          } else {
            const dvrtOff = readU32LE(bytes, lcOff + 224);
            const dvrtSec = readU16LE(bytes, lcOff + 228);
            if (dvrtOff !== 0 || dvrtSec !== 0) hasUnparseableLoaderWrites = true;
          }
        }
        if (lcStructSize >= 244) {
          if (lcOff + 244 > bytes.length) {
            hasUnparseableLoaderWrites = true;
          } else if (readU32LE(bytes, lcOff + 240) !== 0) {
            hasUnparseableLoaderWrites = true;
          }
        }

        // Guard CF / IAT / LongJump / EH continuation tables: record table span and harvest target RVAs.
        const guardFlags =
          lcStructSize >= 148 && lcOff + 148 <= bytes.length ? readU32LE(bytes, lcOff + 144) : 0;
        const cfExtraStride = (guardFlags >>> 28) & 0x0f;
        const MAX_GUARD_TABLE_ENTRIES = 65536;
        let guardEntriesScanned = 0;
        const parseGuardTable = (
          tableOff: number,
          countOff: number,
          minSize: number,
          stride: number,
          label: string,
        ): void => {
          if (lcStructSize < minSize) return;
          if (lcOff + minSize > bytes.length) {
            hasUnparseableLoaderWrites = true;
            hasUnparseableCallableTable = true;
            return;
          }
          const tblVa = readU64LESafe(bytes, lcOff + tableOff);
          const tblCnt = readU64LESafe(bytes, lcOff + countOff);
          if (tblVa === null || tblCnt === null) {
            hasUnparseableLoaderWrites = true;
            hasUnparseableCallableTable = true;
            return;
          }
          if (tblVa === 0 || tblCnt === 0) return;
          const tblRva = tblVa - imageBase;
          if (tblRva < 0 || tblCnt > MAX_GUARD_TABLE_ENTRIES || guardEntriesScanned + tblCnt > MAX_GUARD_TABLE_ENTRIES) {
            hasUnparseableLoaderWrites = true;
            hasUnparseableCallableTable = true;
            return;
          }
          const tblByteSize = tblCnt * stride;
          loaderWrittenRanges.push({ start: tblRva, end: tblRva + tblByteSize, label });
          const tblFileOff = rvaToFileOffset(sections, tblRva);
          if (tblFileOff === null || tblFileOff + tblByteSize > bytes.length) {
            hasUnparseableLoaderWrites = true;
            hasUnparseableCallableTable = true;
            return;
          }
          for (let g = 0; g < tblCnt; g++) {
            guardEntriesScanned++;
            const entryRva = readU32LE(bytes, tblFileOff + g * stride);
            if (entryRva > 0) callableEntrySet.add(entryRva);
          }
        };
        parseGuardTable(128, 136, 144, 4 + cfExtraStride, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardCFFunctionTable");
        parseGuardTable(160, 168, 176, 4 + cfExtraStride, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardAddressTakenIatEntryTable");
        parseGuardTable(176, 184, 192, 4 + cfExtraStride, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardLongJumpTargetTable");
        parseGuardTable(264, 272, 280, 4 + cfExtraStride, "IMAGE_LOAD_CONFIG_DIRECTORY64.GuardEHContinuationTable");
      }
    }
  }

  if (ptrToSymTab > 0 && numSyms > 0) {
    if (numSyms > MAX_PE_SYMBOLS) {
      return {
        ok: false,
        code: "pe-too-many-symbols",
        message: `COFF symbol count (${String(numSyms)}) exceeds fail-closed limit of ${String(MAX_PE_SYMBOLS)}`,
      };
    }
    if (ptrToSymTab + numSyms * 18 > bytes.length) {
      return {
        ok: false,
        code: "pe-bad-symtab",
        message: "COFF symbol table extends past EOF",
      };
    }
  }
  const coffSyms = parseCoffSymbols(bytes, ptrToSymTab, numSyms, sections, imageBase, isCoffObj);

  const merged = new Map<
    string,
    {
      name: string;
      hasExport: boolean;
      hasCoff: boolean;
      sectionIndex: number;
      sectionName: string;
      rva: number;
      vaddr: number;
      fileOffset: number;
      isText: boolean;
    }
  >();

  for (let i = 0; i < exportSyms.length; i++) {
    const e = exportSyms[i]!;
    const sec = findSectionForRva(sections, e.rva);
    const foff = rvaToFileOffset(sections, e.rva);
    if (sec === null || foff === null) continue;
    const key = `${e.name}@${String(e.rva)}`;
    merged.set(key, {
      name: e.name,
      hasExport: true,
      hasCoff: false,
      sectionIndex: sec.index,
      sectionName: sec.name,
      rva: e.rva,
      vaddr: imageBase + e.rva,
      fileOffset: foff,
      isText: sec.is_executable,
    });
  }
  for (let i = 0; i < coffSyms.length; i++) {
    const c = coffSyms[i]!;
    const sec = sections[c.sectionIndex - 1]!;
    const key = `${c.name}@${String(c.rva)}`;
    const prev = merged.get(key);
    if (prev !== undefined) {
      prev.hasCoff = true;
    } else {
      merged.set(key, {
        name: c.name,
        hasExport: false,
        hasCoff: true,
        sectionIndex: sec.index,
        sectionName: sec.name,
        rva: c.rva,
        vaddr: c.vaddr,
        fileOffset: c.fileOffset,
        isText: sec.is_executable,
      });
    }
  }

  const startsBySection = new Map<number, number[]>();
  for (const [, m] of merged) {
    let list = startsBySection.get(m.sectionIndex);
    if (list === undefined) {
      list = [];
      startsBySection.set(m.sectionIndex, list);
    }
    list.push(m.rva);
  }
  for (const [beginRva] of pdataSizeByBeginRva) {
    const sec = findSectionForRva(sections, beginRva);
    if (sec !== null) {
      let list = startsBySection.get(sec.index);
      if (list === undefined) {
        list = [];
        startsBySection.set(sec.index, list);
      }
      list.push(beginRva);
    }
  }
  for (const [, list] of startsBySection) {
    list.sort((a, b) => a - b);
  }

  const symbols: PeSymbolEntry[] = [];
  for (const [, m] of merged) {
    const sec = sections[m.sectionIndex - 1]!;
    const secEndRva = isCoffObj ? sec.raw_ptr + sec.raw_size : sec.virtual_address + Math.min(sec.raw_size, sec.virtual_size || sec.raw_size);
    let size = pdataSizeByBeginRva.get(m.rva) ?? 0;
    if (size <= 0) {
      const sorted = startsBySection.get(m.sectionIndex) ?? [];
      const nextIdx = upperBound(sorted, m.rva);
      const nextRva = nextIdx < sorted.length ? sorted[nextIdx]! : secEndRva;
      size = Math.max(0, nextRva - m.rva);
    }
    if (m.fileOffset + size > bytes.length) {
      size = Math.max(0, bytes.length - m.fileOffset);
    }
    const source: "export" | "coff" | "export+coff" =
      m.hasExport && m.hasCoff ? "export+coff" : m.hasExport ? "export" : "coff";
    symbols.push({
      name: m.name,
      source,
      section_index: m.sectionIndex,
      section_name: m.sectionName,
      rva: m.rva,
      vaddr: m.vaddr,
      file_offset: m.fileOffset,
      size,
      is_text: m.isText,
    });
  }
  symbols.sort((a, b) => (a.rva !== b.rva ? a.rva - b.rva : a.name.localeCompare(b.name)));

  // Parse Import Directory (DataDirectory[1]) and Delay-Load Import Directory (DataDirectory[13]).
  // Fail closed when a non-empty import/delay-import directory points outside mapped sections so
  // malformed descriptors can never silently bypass API policy enforcement.
  const imports: PeImportEntry[] = [];
  const importedDllSet = new Set<string>();
  const parseThunkList = (
    dllName: string,
    lookupRva: number,
    iatRva: number,
    delayLoad: boolean,
    rvaMode: boolean,
  ): { ok: true } | { ok: false; code: string; message: string } => {
    let thunkIdx = 0;
    while (true) {
      const entryRva = lookupRva + thunkIdx * 8;
      const thunkBytes = readMappedRvaBytes(bytes, sections, entryRva, 8);
      if (thunkBytes === null) {
        return {
          ok: false,
          code: delayLoad ? "pe-bad-delay-imports" : "pe-bad-imports",
          message: `${delayLoad ? "delay-load " : ""}import lookup table RVA 0x${entryRva.toString(16)} for ${dllName} is unmapped or truncated`,
        };
      }
      const lo = readU32LE(thunkBytes, 0);
      const hi = readU32LE(thunkBytes, 4);
      if (lo === 0 && hi === 0) break;
      if (imports.length >= MAX_PE_IMPORTS) {
        return {
          ok: false,
          code: "pe-too-many-imports",
          message: `PE32+ import count exceeds fail-closed limit of ${String(MAX_PE_IMPORTS)}`,
        };
      }
      const entryIatRva = iatRva + thunkIdx * 8;
      thunkIdx++;
      if ((hi & 0x80000000) !== 0) {
        const ord = lo & 0xffff;
        imports.push({
          dll: dllName,
          name: `#${String(ord)}`,
          ordinal: ord,
          iat_rva: entryIatRva,
          iat_vaddr: imageBase + entryIatRva,
          delay_load: delayLoad,
        });
      } else {
        let hnRva = lo;
        if (!rvaMode) {
          const fullVa = readU64LESafe(thunkBytes, 0);
          if (fullVa === null || fullVa < imageBase) {
            return {
              ok: false,
              code: "pe-bad-delay-imports",
              message: `delay-load hint/name VA for ${dllName} lies below ImageBase`,
            };
          }
          hnRva = fullVa - imageBase;
        }
        if (readMappedRvaBytes(bytes, sections, hnRva, 2) === null) {
          return {
            ok: false,
            code: delayLoad ? "pe-bad-delay-imports" : "pe-bad-imports",
            message: `${delayLoad ? "delay-load " : ""}import hint/name RVA 0x${hnRva.toString(16)} for ${dllName} is out of bounds`,
          };
        }
        const fnName = readMappedCStringBounded(bytes, sections, hnRva + 2, 512, stringBudget);
        if (stringBudget.exceeded) {
          return {
            ok: false,
            code: "pe-string-budget-exceeded",
            message: "PE32+ import string scan exceeded fail-closed byte cap",
          };
        }
        if (fnName === null || fnName.length === 0) {
          return {
            ok: false,
            code: delayLoad ? "pe-bad-delay-imports" : "pe-bad-imports",
            message: `${delayLoad ? "delay-load " : ""}import function name in ${dllName} is malformed`,
          };
        }
        imports.push({
          dll: dllName,
          name: fnName,
          ordinal: null,
          iat_rva: entryIatRva,
          iat_vaddr: imageBase + entryIatRva,
          delay_load: delayLoad,
        });
      }
    }
    return { ok: true };
  };

  // Parse Base Relocation Directory (DataDirectory[5]) so `checkAndApplyPeSymbolPatch` refuses to patch
  // any symbol span whose bytes would be rewritten by the Windows loader during ASLR rebase!
  // Strictly requires file-backed blocks, `blockSize >= 8`, 4-byte alignment, and `relocSize <= MAX_FOREIGN_PE_BYTES`;
  // never treats `blockSize === 0` as a clean end or allocates huge virtual-section remainders.
  const baseRelocRanges: { readonly start: number; readonly end: number }[] = [];
  let hasUnparseableRelocs = false;
  if (!isCoffObj && numDataDirs > 5) {
    const relocRva = readU32LE(bytes, dataDirOff + 5 * 8);
    const relocSize = readU32LE(bytes, dataDirOff + 5 * 8 + 4);
    if (relocRva > 0 && (relocSize === 0 || relocSize > MAX_FOREIGN_PE_BYTES)) {
      hasUnparseableRelocs = true;
    } else if (relocRva > 0 && relocSize > 0) {
      let curRva = relocRva;
      const relocEndRva = relocRva + relocSize;
      let totalRelocWork = 0;
      while (curRva < relocEndRva) {
        totalRelocWork++;
        if (totalRelocWork > MAX_PE_RELOC_ENTRIES || curRva + 8 > relocEndRva) {
          hasUnparseableRelocs = true;
          break;
        }
        const hdrFileOff = rvaToFileOffset(sections, curRva);
        if (hdrFileOff === null || hdrFileOff + 8 > bytes.length) {
          hasUnparseableRelocs = true;
          break;
        }
        const pageRva = readU32LE(bytes, hdrFileOff);
        const blockSize = readU32LE(bytes, hdrFileOff + 4);
        if (blockSize < 8 || (blockSize & 3) !== 0 || curRva + blockSize > relocEndRva) {
          hasUnparseableRelocs = true;
          break;
        }
        // Verify the entire block lies within file-backed section bytes (never synthesize virtual zero pages).
        let blockFileOff: number | null = null;
        for (let s = 0; s < sections.length; s++) {
          const sec = sections[s]!;
          if (
            sec.raw_size > 0 &&
            curRva >= sec.virtual_address &&
            curRva + blockSize <= sec.virtual_address + sec.raw_size
          ) {
            const off = sec.raw_ptr + (curRva - sec.virtual_address);
            if (off + blockSize <= bytes.length) blockFileOff = off;
            break;
          }
        }
        if (blockFileOff === null) {
          hasUnparseableRelocs = true;
          break;
        }
        const entryCount = (blockSize - 8) >>> 1;
        if (totalRelocWork + entryCount > MAX_PE_RELOC_ENTRIES) {
          hasUnparseableRelocs = true;
          break;
        }
        for (let i = 0; i < entryCount; i++) {
          totalRelocWork++;
          const entry = readU16LE(bytes, blockFileOff + 8 + i * 2);
          const relType = entry >>> 12;
          const relOff = entry & 0x0fff;
          if (relType === 0) continue; // IMAGE_REL_BASED_ABSOLUTE (padding)
          const width = relType === 10 ? 8 : relType === 3 ? 4 : relType === 1 || relType === 2 ? 2 : 8;
          const start = pageRva + relOff;
          baseRelocRanges.push({ start, end: start + width });
        }
        curRva += blockSize;
      }
      if (curRva !== relocEndRva) {
        hasUnparseableRelocs = true;
      }
    }
  }

  // Parse Import Directory (DataDirectory[1]) — walk by RVA even when Size === 0 because the Windows
  // loader resolves imports by RVA until the null descriptor!
  if (!isCoffObj && numDataDirs > 1) {
    const impRva = readU32LE(bytes, dataDirOff + 8);
    const impSize = readU32LE(bytes, dataDirOff + 12);
    if (impRva > 0) {
      if (impSize > 0 && impSize < 20) {
        return { ok: false, code: "pe-bad-imports", message: "PE32+ import directory shorter than 20 bytes" };
      }
      let descIdx = 0;
      while (true) {
        const descBytes = readMappedRvaBytes(bytes, sections, impRva + descIdx * 20, 20);
        if (descBytes === null) {
          return { ok: false, code: "pe-bad-imports", message: `PE32+ import descriptor #${String(descIdx)} is unmapped or truncated` };
        }
        const iltRva = readU32LE(descBytes, 0);
        const nameRva = readU32LE(descBytes, 12);
        const iatRva = readU32LE(descBytes, 16);
        if (iltRva === 0 && nameRva === 0 && iatRva === 0) break;
        if (descIdx >= MAX_PE_IMPORT_DLLS) {
          return {
            ok: false,
            code: "pe-too-many-imports",
            message: `PE32+ import descriptor count exceeds fail-closed limit of ${String(MAX_PE_IMPORT_DLLS)}`,
          };
        }
        descIdx++;
        const dllName = readMappedCStringBounded(bytes, sections, nameRva, 256, stringBudget) ?? "";
        if (stringBudget.exceeded) {
          return { ok: false, code: "pe-string-budget-exceeded", message: "PE32+ import DLL name scan exceeded fail-closed byte cap" };
        }
        if (dllName.length === 0) {
          return { ok: false, code: "pe-bad-imports", message: `import descriptor #${String(descIdx)} has invalid DLL name RVA` };
        }
        importedDllSet.add(dllName);
        const lookupRva = iltRva !== 0 ? iltRva : iatRva;
        const tRes = parseThunkList(dllName, lookupRva, iatRva, false, true);
        if (tRes.ok === false) return tRes;
      }
    }
  }

  // Delay-Load Import Directory (DataDirectory[13], 32-byte ImgDelayDescr entries) — walk by RVA even when Size === 0!
  if (!isCoffObj && numDataDirs > 13) {
    const delayRva = readU32LE(bytes, dataDirOff + 13 * 8);
    const delaySize = readU32LE(bytes, dataDirOff + 13 * 8 + 4);
    if (delayRva > 0) {
      if (delaySize > 0 && delaySize < 32) {
        return { ok: false, code: "pe-bad-delay-imports", message: "PE32+ delay-load import directory shorter than 32 bytes" };
      }
      let descIdx = 0;
      while (true) {
        const descBytes = readMappedRvaBytes(bytes, sections, delayRva + descIdx * 32, 32);
        if (descBytes === null) {
          return { ok: false, code: "pe-bad-delay-imports", message: `PE32+ delay-load descriptor #${String(descIdx)} is unmapped or truncated` };
        }
        const grAttrs = readU32LE(descBytes, 0);
        const rawDllName = readU32LE(descBytes, 4);
        const rawIat = readU32LE(descBytes, 12);
        const rawInt = readU32LE(descBytes, 16);
        if (grAttrs === 0 && rawDllName === 0 && rawIat === 0 && rawInt === 0) break;
        if (descIdx >= MAX_PE_IMPORT_DLLS) {
          return {
            ok: false,
            code: "pe-too-many-imports",
            message: `PE32+ delay-load descriptor count exceeds fail-closed limit of ${String(MAX_PE_IMPORT_DLLS)}`,
          };
        }
        descIdx++;
        const rvaMode = (grAttrs & 1) !== 0;
        const resolveField = (raw: number): number | null => {
          if (raw === 0) return 0;
          if (rvaMode) return raw;
          if (raw < imageBase) return null;
          return raw - imageBase;
        };
        const dllNameRva = resolveField(rawDllName);
        const iatRva = resolveField(rawIat);
        const intRva = resolveField(rawInt);
        if (dllNameRva === null || dllNameRva === 0 || iatRva === null || intRva === null) {
          return {
            ok: false,
            code: "pe-bad-delay-imports",
            message: `delay-load descriptor #${String(descIdx)} has invalid DLL/INT/IAT address`,
          };
        }
        const dllName = readMappedCStringBounded(bytes, sections, dllNameRva, 256, stringBudget) ?? "";
        if (stringBudget.exceeded) {
          return { ok: false, code: "pe-string-budget-exceeded", message: "PE32+ delay-load DLL name scan exceeded fail-closed byte cap" };
        }
        if (dllName.length === 0) {
          return {
            ok: false,
            code: "pe-bad-delay-imports",
            message: `delay-load descriptor #${String(descIdx)} has unreadable DLL name`,
          };
        }
        importedDllSet.add(dllName);
        const lookupRva = intRva !== 0 ? intRva : iatRva;
        if (lookupRva === 0) {
          return {
            ok: false,
            code: "pe-bad-delay-imports",
            message: `delay-load descriptor for ${dllName} has neither INT nor IAT`,
          };
        }
        const tRes = parseThunkList(dllName, lookupRva, iatRva, true, rvaMode);
        if (tRes.ok === false) return tRes;
      }
    }
  }

  for (let i = 0; i < symbols.length; i++) {
    if (symbols[i]!.is_text && symbols[i]!.rva > 0) {
      callableEntrySet.add(symbols[i]!.rva);
    }
  }
  const callableEntryRvas = Array.from(callableEntrySet).sort((a, b) => a - b);

  let iatDirRange: { readonly start: number; readonly end: number } | null = null;
  if (!isCoffObj && numDataDirs > 12) {
    const iatRva = readU32LE(bytes, dataDirOff + 12 * 8);
    const iatSize = readU32LE(bytes, dataDirOff + 12 * 8 + 4);
    if (iatRva > 0 && iatSize > 0) {
      iatDirRange = { start: iatRva, end: iatRva + iatSize };
    }
  }

  return {
    ok: true,
    pe: {
      pe_sha256: sha256BytesHex(bytes),
      target,
      arch_id: archId,
      kind,
      machine,
      image_base: imageBase,
      entry_rva: entryRva,
      hardening: {
        dll_characteristics: dllChars,
        dynamic_base: (dllChars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) !== 0,
        high_entropy_va: (dllChars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) !== 0,
        nx_compat: (dllChars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) !== 0,
        guard_cf: (dllChars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) !== 0,
      },
      sections,
      symbols,
      imports,
      imported_dlls: Array.from(importedDllSet).sort(),
      pdata_count: pdataCount,
      wx_violations: wxViolations,
      callable_entry_rvas: callableEntryRvas,
      has_unparseable_callable_table: hasUnparseableCallableTable,
      base_reloc_ranges: baseRelocRanges,
      has_unparseable_relocs: hasUnparseableRelocs,
      iat_dir_range: iatDirRange,
      loader_written_ranges: loaderWrittenRanges,
      has_unparseable_loader_writes: hasUnparseableLoaderWrites,
    },
  };
}

/**
 * Verifies fail-closed that no PE base relocation (`DataDirectory[5]`), COFF section relocation,
 * writable/W+X section, loader-overwritten IAT range, or TLS/LoadConfig loader write
 * (`IMAGE_TLS_DIRECTORY64.AddressOfIndex`, TLS callbacks, `SecurityCookie`) overlaps
 * `[sym.rva, sym.rva + sym.size)` (or its aliased file byte span `[sym.file_offset, sym.file_offset + sym.size)`),
 * so proved or contract-inferred instruction bytes cannot be rewritten before execution.
 */
export function checkPeSymbolRelocationFree(
  pe: ParsedForeignPe,
  sym: PeSymbolEntry,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  const symEndRva = sym.rva + sym.size;
  const symEndFile = sym.file_offset + sym.size;
  if (pe.wx_violations.length > 0) {
    return {
      ok: false,
      code: "pe-symbol-reloc-overlap",
      message: `refusing "${sym.name}": ${pe.wx_violations[0]!}`,
    };
  }
  if (pe.has_unparseable_relocs) {
    return {
      ok: false,
      code: "pe-symbol-reloc-overlap",
      message: `refusing "${sym.name}": PE image has unparseable/truncated base relocations`,
    };
  }
  if (pe.has_unparseable_loader_writes) {
    return {
      ok: false,
      code: "pe-symbol-reloc-overlap",
      message: `refusing "${sym.name}": PE image has unparseable/truncated TLS or Load Config directory`,
    };
  }
  for (let i = 0; i < pe.sections.length; i++) {
    const sec = pe.sections[i]!;
    const secSpan = Math.max(sec.virtual_size, sec.raw_size);
    const rvaOverlap =
      sec.index === sym.section_index ||
      (secSpan > 0 && sec.virtual_address < symEndRva && sec.virtual_address + secSpan > sym.rva);
    const fileOverlap =
      sec.raw_size > 0 && sec.raw_ptr < symEndFile && sec.raw_ptr + sec.raw_size > sym.file_offset;
    if (!rvaOverlap && !fileOverlap) continue;
    if (sec.is_writable) {
      return {
        ok: false,
        code: "pe-symbol-reloc-overlap",
        message: `section ${sec.name} overlapping "${sym.name}" is writable; refusing fail-closed`,
      };
    }
    if (sec.num_relocs > 0 || sec.has_reloc_overflow) {
      return {
        ok: false,
        code: "pe-symbol-reloc-overlap",
        message: `section ${sec.name} carries ${String(sec.num_relocs)} COFF relocation(s) overlapping "${sym.name}"; refusing fail-closed`,
      };
    }
  }
  const rvaRangeOverlapsSymFile = (startRva: number, endRva: number): boolean => {
    for (let s = 0; s < pe.sections.length; s++) {
      const sec = pe.sections[s]!;
      if (sec.raw_size <= 0) continue;
      const secEndRva = sec.virtual_address + sec.raw_size;
      const lo = Math.max(startRva, sec.virtual_address);
      const hi = Math.min(endRva, secEndRva);
      if (lo < hi) {
        const fStart = sec.raw_ptr + (lo - sec.virtual_address);
        const fEnd = sec.raw_ptr + (hi - sec.virtual_address);
        if (fStart < symEndFile && fEnd > sym.file_offset) return true;
      }
    }
    return false;
  };
  for (let i = 0; i < pe.base_reloc_ranges.length; i++) {
    const rel = pe.base_reloc_ranges[i]!;
    if ((rel.start < symEndRva && rel.end > sym.rva) || rvaRangeOverlapsSymFile(rel.start, rel.end)) {
      return {
        ok: false,
        code: "pe-symbol-reloc-overlap",
        message: `base relocation at RVA 0x${rel.start.toString(16)}..0x${rel.end.toString(16)} overlaps "${sym.name}" and would rewrite verified bytes on load`,
      };
    }
  }
  if (pe.iat_dir_range !== null) {
    const iat = pe.iat_dir_range;
    if ((iat.start < symEndRva && iat.end > sym.rva) || rvaRangeOverlapsSymFile(iat.start, iat.end)) {
      return {
        ok: false,
        code: "pe-symbol-reloc-overlap",
        message: `IAT directory 0x${iat.start.toString(16)}..0x${iat.end.toString(16)} overlaps "${sym.name}" and is overwritten by the loader`,
      };
    }
  }
  for (let i = 0; i < pe.imports.length; i++) {
    const imp = pe.imports[i]!;
    if (imp.iat_rva <= 0) continue;
    const iatEnd = imp.iat_rva + 8;
    if ((imp.iat_rva < symEndRva && iatEnd > sym.rva) || rvaRangeOverlapsSymFile(imp.iat_rva, iatEnd)) {
      return {
        ok: false,
        code: "pe-symbol-reloc-overlap",
        message: `import thunk IAT slot at RVA 0x${imp.iat_rva.toString(16)} overlaps "${sym.name}" and is overwritten by the loader`,
      };
    }
  }
  for (let i = 0; i < pe.loader_written_ranges.length; i++) {
    const lw = pe.loader_written_ranges[i]!;
    if ((lw.start < symEndRva && lw.end > sym.rva) || rvaRangeOverlapsSymFile(lw.start, lw.end)) {
      return {
        ok: false,
        code: "pe-symbol-reloc-overlap",
        message: `loader-written ${lw.label} at RVA 0x${lw.start.toString(16)}..0x${lw.end.toString(16)} overlaps "${sym.name}" and rewrites verified bytes at load time`,
      };
    }
  }
  return { ok: true };
}

export type ResolvedPeSymbol = {
  readonly ok: true;
  readonly symbol: PeSymbolEntry;
  readonly bytes: readonly number[];
  readonly code_sha256: string;
  readonly target: ForeignPeTargetId;
  readonly arch_id: ArchId;
};

export type ResolvePeSymbolResult =
  | ResolvedPeSymbol
  | { readonly ok: false; readonly code: string; readonly message: string };

/** Resolves one text function symbol from a parsed PE32+/COFF image. */
export function resolvePeSymbol(
  image: Uint8Array,
  pe: ParsedForeignPe,
  name: string,
  symbolVa: number | null = null,
): ResolvePeSymbolResult {
  const matches: PeSymbolEntry[] = [];
  for (let i = 0; i < pe.symbols.length; i++) {
    const s = pe.symbols[i]!;
    if (!s.is_text) continue;
    if (s.name === name) {
      if (symbolVa === null || s.vaddr === symbolVa || s.rva === symbolVa) {
        matches.push(s);
      }
    }
  }
  if (matches.length === 0) {
    return {
      ok: false,
      code: "pe-symbol-not-found",
      message: `text symbol "${name}" not found in PE/COFF ${pe.target} image`,
    };
  }
  if (matches.length > 1) {
    const vas = matches.map((m) => `0x${m.vaddr.toString(16)}`).join(", ");
    return {
      ok: false,
      code: "pe-symbol-ambiguous",
      message: `symbol "${name}" matches multiple VAs (${vas}); pass --symbol-va`,
    };
  }
  const sym = matches[0]!;
  if (sym.size <= 0 || sym.file_offset + sym.size > image.length) {
    return {
      ok: false,
      code: "pe-symbol-empty",
      message: `symbol "${sym.name}" has invalid byte range`,
    };
  }
  if (sym.size > MAX_RESOLVE_PE_SYMBOL_BYTES) {
    return {
      ok: false,
      code: "pe-symbol-too-large",
      message: `symbol "${sym.name}" is ${String(sym.size)} bytes, past the ${String(MAX_RESOLVE_PE_SYMBOL_BYTES)}-byte limit`,
    };
  }
  // On fixed-width ARM64 (4-byte instructions), trailing zero/NOP words can be trimmed in O(padding)
  // without running a full decode. On variable-length x86-64, NEVER raw-strip trailing 0x00/0x90/0xcc
  // bytes before decoding (an operand such as `jmp rel32` = `e9 00 00 00 00` legitimately ends in 0x00);
  // only trim decoded trailing nop/int3 instructions after a terminating instruction when compact (<= 64 KiB).
  let copyLen = sym.size;
  if (pe.target === "win32-aarch64") {
    while (copyLen >= 8 && (copyLen & 3) === 0) {
      const off = sym.file_offset + copyLen - 4;
      const w = readU32LE(image, off);
      if (w !== 0x00000000 && w !== 0xd503201f) break; // zero or ARM64 NOP
      copyLen -= 4;
    }
  }
  const out: number[] = new Array<number>(copyLen);
  for (let i = 0; i < copyLen; i++) {
    out[i] = image[sym.file_offset + i]!;
  }
  let trimmed = out;
  // For compact functions (<= 64 KiB), trim decoded trailing nop/int3 padding after a terminating instruction.
  if (copyLen <= 65536) {
    const dec = decodeForArch(archById(pe.arch_id) ?? DEFAULT_ARCH, out);
    if (dec.ok && dec.insns.length > 0) {
      let lastReal = dec.insns.length - 1;
      while (lastReal > 0) {
        const ins = dec.insns[lastReal]!;
        const isPad = ins.opClass === "nop" || ins.opName === "nop" || ins.opName === "int3";
        if (!isPad) break;
        lastReal--;
      }
      if (lastReal < dec.insns.length - 1 && dec.insns[lastReal]!.terminates) {
        trimmed = out.slice(0, dec.insns[lastReal]!.offset + dec.insns[lastReal]!.length);
      }
    }
  }
  return {
    ok: true,
    symbol: sym,
    bytes: trimmed,
    code_sha256: sha256BytesHex(trimmed),
    target: pe.target,
    arch_id: pe.arch_id,
  };
}

export type PePatchCheckResult =
  | {
      readonly ok: true;
      readonly code: "pe-patch-ok";
      readonly target: ForeignPeTargetId;
      readonly symbol: string;
      readonly vaddr: string;
      readonly rva: string;
      readonly file_offset: number;
      readonly original_size: number;
      readonly replacement_size: number;
      readonly slack_bytes: number;
      readonly original_sha256: string;
      readonly patched_sha256: string;
      readonly patched_bytes: Uint8Array;
      readonly outside_span_mutations: 0;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

/**
 * Fail-closed symbol-span patch checker for PE32+/COFF (`win32-x86_64` & `win32-aarch64`).
 * Never synthesizes or relocates instructions; pads trailing slack with ISA trap bytes.
 */
export function checkAndApplyPeSymbolPatch(
  image: Uint8Array,
  pe: ParsedForeignPe,
  symbolName: string,
  replacementBytes: readonly number[],
  symbolVa: number | null = null,
): PePatchCheckResult {
  if (pe.wx_violations.length > 0) {
    return { ok: false, code: "pe-wx-violation", message: pe.wx_violations[0]! };
  }
  const resolved = resolvePeSymbol(image, pe, symbolName, symbolVa);
  if (resolved.ok === false) return resolved;
  const sym = resolved.symbol;
  // Refuse patching a symbol when any callable directory could not be parsed, OR when the patched
  // file bytes are mapped executable more than once (an alias mapping could enter the patched bytes
  // at another RVA!), OR when ANY callable entry (EAT incl. ordinal-only exports, AddressOfEntryPoint,
  // TLS callbacks, .pdata/exception handlers, COFF symbols) falls inside the target's RVA OR file span!
  const symEndOff = sym.file_offset + sym.size;
  const symEndVa = sym.vaddr + sym.size;
  const symEndRva = sym.rva + sym.size;
  if (pe.has_unparseable_callable_table) {
    return {
      ok: false,
      code: "pe-patch-overlapping-symbol",
      message: `refusing to patch "${sym.name}": PE image has an unparseable export/TLS/exception callable table`,
    };
  }
  if (pe.has_unparseable_relocs) {
    return {
      ok: false,
      code: "pe-patch-reloc-overlap",
      message: `refusing to patch "${sym.name}": PE image has unparseable/truncated base relocations`,
    };
  }
  if (pe.has_unparseable_loader_writes) {
    return {
      ok: false,
      code: "pe-patch-reloc-overlap",
      message: `refusing to patch "${sym.name}": PE image has unparseable/truncated TLS or Load Config directory`,
    };
  }
  for (let i = 0; i < pe.sections.length; i++) {
    const sec = pe.sections[i]!;
    const secSpan = Math.max(sec.virtual_size, sec.raw_size);
    const rvaOverlap =
      sec.index === sym.section_index ||
      (secSpan > 0 && sec.virtual_address < symEndRva && sec.virtual_address + secSpan > sym.rva);
    const fileOverlap =
      sec.raw_size > 0 && sec.raw_ptr < symEndOff && sec.raw_ptr + sec.raw_size > sym.file_offset;
    if (!rvaOverlap && !fileOverlap) continue;
    if (sec.is_writable) {
      return {
        ok: false,
        code: "pe-patch-reloc-overlap",
        message: `section ${sec.name} overlapping "${sym.name}" is writable; refusing in-place patch fail-closed`,
      };
    }
    if (sec.num_relocs > 0 || sec.has_reloc_overflow) {
      return {
        ok: false,
        code: "pe-patch-reloc-overlap",
        message: `section ${sec.name} carries ${String(sec.num_relocs)} COFF relocation(s) overlapping "${sym.name}" that can rewrite verified bytes at link time; refusing fail-closed`,
      };
    }
  }
  const rvaRangeOverlapsPatchFile = (startRva: number, endRva: number): boolean => {
    for (let s = 0; s < pe.sections.length; s++) {
      const sec = pe.sections[s]!;
      if (sec.raw_size <= 0) continue;
      const secEndRva = sec.virtual_address + sec.raw_size;
      const lo = Math.max(startRva, sec.virtual_address);
      const hi = Math.min(endRva, secEndRva);
      if (lo < hi) {
        const fStart = sec.raw_ptr + (lo - sec.virtual_address);
        const fEnd = sec.raw_ptr + (hi - sec.virtual_address);
        if (fStart < symEndOff && fEnd > sym.file_offset) return true;
      }
    }
    return false;
  };
  for (let i = 0; i < pe.base_reloc_ranges.length; i++) {
    const rel = pe.base_reloc_ranges[i]!;
    if ((rel.start < symEndRva && rel.end > sym.rva) || rvaRangeOverlapsPatchFile(rel.start, rel.end)) {
      return {
        ok: false,
        code: "pe-patch-reloc-overlap",
        message: `base relocation at RVA 0x${rel.start.toString(16)}..0x${rel.end.toString(16)} overlaps "${sym.name}" patch span and would rewrite verified replacement bytes on rebase`,
      };
    }
  }
  if (pe.iat_dir_range !== null) {
    const iat = pe.iat_dir_range;
    if ((iat.start < symEndRva && iat.end > sym.rva) || rvaRangeOverlapsPatchFile(iat.start, iat.end)) {
      return {
        ok: false,
        code: "pe-patch-reloc-overlap",
        message: `IAT directory 0x${iat.start.toString(16)}..0x${iat.end.toString(16)} overlaps "${sym.name}" patch span and is overwritten by the loader`,
      };
    }
  }
  for (let i = 0; i < pe.imports.length; i++) {
    const imp = pe.imports[i]!;
    if (imp.iat_rva <= 0) continue;
    const iatEnd = imp.iat_rva + 8;
    if ((imp.iat_rva < symEndRva && iatEnd > sym.rva) || rvaRangeOverlapsPatchFile(imp.iat_rva, iatEnd)) {
      return {
        ok: false,
        code: "pe-patch-reloc-overlap",
        message: `import thunk IAT slot at RVA 0x${imp.iat_rva.toString(16)} overlaps "${sym.name}" patch span and is overwritten by the loader`,
      };
    }
  }
  for (let i = 0; i < pe.loader_written_ranges.length; i++) {
    const lw = pe.loader_written_ranges[i]!;
    if ((lw.start < symEndRva && lw.end > sym.rva) || rvaRangeOverlapsPatchFile(lw.start, lw.end)) {
      return {
        ok: false,
        code: "pe-patch-reloc-overlap",
        message: `loader-written ${lw.label} at RVA 0x${lw.start.toString(16)}..0x${lw.end.toString(16)} overlaps "${sym.name}" patch span and rewrites verified bytes at load time`,
      };
    }
  }
  let execSectionsOverlappingPatch = 0;
  for (let s = 0; s < pe.sections.length; s++) {
    const sec = pe.sections[s]!;
    if (!sec.is_executable || sec.raw_size <= 0) continue;
    const secEnd = sec.raw_ptr + sec.raw_size;
    if (sec.raw_ptr < symEndOff && secEnd > sym.file_offset) {
      execSectionsOverlappingPatch++;
    }
  }
  if (execSectionsOverlappingPatch > 1) {
    return {
      ok: false,
      code: "pe-patch-overlapping-symbol",
      message: `symbol "${sym.name}" file range (0x${sym.file_offset.toString(16)}..0x${symEndOff.toString(16)}) is mapped executable by multiple PE sections`,
    };
  }
  for (let i = 0; i < pe.callable_entry_rvas.length; i++) {
    const entryRva = pe.callable_entry_rvas[i]!;
    if (entryRva === sym.rva) continue;
    if (entryRva > sym.rva && entryRva < symEndRva) {
      return {
        ok: false,
        code: "pe-patch-overlapping-symbol",
        message: `symbol "${sym.name}" RVA span contains independently callable entry at RVA 0x${entryRva.toString(16)}`,
      };
    }
    if (pe.kind === "COFF_OBJ") {
      // Raw COFF objects have virtual_address == 0 and store raw file offsets directly as `rva`;
      // compare directly against [sym.file_offset, symEndOff) without double-adding `sec.raw_ptr`!
      if (entryRva >= sym.file_offset && entryRva < symEndOff) {
        return {
          ok: false,
          code: "pe-patch-overlapping-symbol",
          message: `COFF callable entry at file offset 0x${entryRva.toString(16)} falls inside "${sym.name}" patch span`,
        };
      }
      continue;
    }
    // PE32+: map `entryRva` to EVERY section file offset covering it and reject if ANY lands inside [sym.file_offset, symEndOff)!
    for (let s = 0; s < pe.sections.length; s++) {
      const sec = pe.sections[s]!;
      if (sec.raw_size <= 0) continue;
      const span = Math.max(sec.virtual_size, sec.raw_size);
      if (entryRva >= sec.virtual_address && entryRva < sec.virtual_address + span) {
        const rel = entryRva - sec.virtual_address;
        if (rel < sec.raw_size) {
          const fOff = sec.raw_ptr + rel;
          if (fOff >= sym.file_offset && fOff < symEndOff) {
            return {
              ok: false,
              code: "pe-patch-overlapping-symbol",
              message: `callable entry at RVA 0x${entryRva.toString(16)} maps to file offset 0x${fOff.toString(16)} inside "${sym.name}" patch span`,
            };
          }
        }
      }
    }
  }
  for (let i = 0; i < pe.symbols.length; i++) {
    const other = pe.symbols[i]!;
    if (!other.is_text) continue;
    if (other.name === sym.name && other.vaddr === sym.vaddr) continue;
    const otherEndOff = other.file_offset + other.size;
    const otherEndVa = other.vaddr + other.size;
    const vaOverlaps = other.vaddr < symEndVa && otherEndVa > sym.vaddr;
    const offOverlaps = other.file_offset < symEndOff && otherEndOff > sym.file_offset;
    const interiorEntry = other.vaddr > sym.vaddr && other.vaddr < symEndVa;
    if (vaOverlaps || offOverlaps || interiorEntry) {
      return {
        ok: false,
        code: "pe-patch-overlapping-symbol",
        message: `symbol "${sym.name}" span overlaps independently callable symbol "${other.name}" at 0x${other.vaddr.toString(16)}`,
      };
    }
  }
  if (replacementBytes.length === 0) {
    return { ok: false, code: "pe-patch-empty", message: "replacement byte sequence must not be empty" };
  }
  if (replacementBytes.length > sym.size) {
    return {
      ok: false,
      code: "pe-patch-overflow",
      message: `replacement (${String(replacementBytes.length)} bytes) exceeds symbol "${sym.name}" capacity (${String(sym.size)} bytes)`,
    };
  }
  const slack = sym.size - replacementBytes.length;
  if (pe.target === "win32-aarch64" && ((replacementBytes.length & 3) !== 0 || (slack & 3) !== 0)) {
    return {
      ok: false,
      code: "pe-patch-unaligned",
      message: "ARM64 PE/COFF replacement and slack must be 4-byte aligned",
    };
  }
  const dec = decodeForArch(archById(pe.arch_id) ?? DEFAULT_ARCH, replacementBytes);
  if (dec.ok === false) {
    return {
      ok: false,
      code: "pe-patch-decode-failed",
      message: `replacement failed ${pe.target} decode: ${dec.message}`,
    };
  }

  const patched = new Uint8Array(image.length);
  patched.set(image, 0);
  for (let i = 0; i < replacementBytes.length; i++) {
    patched[sym.file_offset + i] = replacementBytes[i]! & 0xff;
  }
  if (pe.target === "win32-x86_64") {
    for (let i = replacementBytes.length; i < sym.size; i++) {
      patched[sym.file_offset + i] = 0xcc;
    }
  } else {
    for (let i = replacementBytes.length; i < sym.size; i += 4) {
      patched[sym.file_offset + i] = 0x00;
      patched[sym.file_offset + i + 1] = 0x00;
      patched[sym.file_offset + i + 2] = 0x3e;
      patched[sym.file_offset + i + 3] = 0xd4;
    }
  }

  const patchedSha = "sha256:" + createHash("sha256").update(patched).digest("hex");
  return {
    ok: true,
    code: "pe-patch-ok",
    target: pe.target,
    symbol: sym.name,
    vaddr: "0x" + sym.vaddr.toString(16),
    rva: "0x" + sym.rva.toString(16),
    file_offset: sym.file_offset,
    original_size: sym.size,
    replacement_size: replacementBytes.length,
    slack_bytes: slack,
    original_sha256: pe.pe_sha256,
    patched_sha256: patchedSha,
    patched_bytes: patched,
    outside_span_mutations: 0,
  };
}
