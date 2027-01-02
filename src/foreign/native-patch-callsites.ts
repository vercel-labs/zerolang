/**
 * Phase 3 (PR 3.1) ELF64 new-segment layout planner, relocated PHT builder, address-taken
 * auditor, direct call-site enumerator, and read-only fallback guard verifier.
 *
 * Strictly zero code generation in `apply`:
 *   - `native-patch-check --placement new-segment` computes and prints all proposed byte splices
 *     (`elf_header`, `call_site`) and `append_pages` (`pht_ro`, `code_rx`) for author review.
 *   - `native-patch-apply` validates every author-committed byte against these invariants
 *     (never synthesizing or silently repairing bytes), stamps ONLY committed bytes, and
 *     re-derives the exact `expected_output_sha256`.
 *   - The original function at `orig_va` is NEVER modified; fallback exits in `fast_va` tail-jump
 *     directly to untouched `orig_va` (`jmp rel32` / `b imm26`) after strictly read-only guards.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import type { ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import { decodeOne as decodeOneX64 } from "../verify/decode-x64.ts";
import { verifyLeaf } from "../verify/index.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { resolveForeignAbiContext } from "./abi.ts";
import type { ElfSymbolEntry, LoadSegment, ParsedForeignElf } from "./elf-symbols.ts";
import {
  MAX_SIBLING_SCAN_BYTES,
  checkSpliceFileMappingExclusivity,
} from "./native-patch-check.ts";
import {
  bytesToHexLower,
  formatHexVa,
  hexToBytesStrict,
  parseHexVa,
  type NativePatchAppendPage,
  type NativePatchArgContract,
  type NativePatchClobberAssumption,
  type NativePatchSplice,
  type NativePatchStructBounds,
} from "./native-patch-manifest.ts";
import {
  ALL_ARM64_FLAGS,
  ALL_X64_FLAGS,
  applyStructBoundsToVerifyContext,
  extractInsnModifiedFlags,
} from "./patch-contract.ts";
import type { ForeignTargetId } from "./subject.ts";

const PT_LOAD = 1;
const PT_PHDR = 6;
const PT_GNU_RELRO = 0x6474e552;

const SHT_RELA = 4;
const SHT_REL = 9;
const SHT_DYNSYM = 11;
const SHT_INIT_ARRAY = 14;
const SHT_FINI_ARRAY = 15;
const SHT_PREINIT_ARRAY = 16;
const SHT_RELR = 19;

const SHN_LORESERVE = 0xff00;
const SHN_XINDEX = 0xffff;

const MAX_CALL_SITES = 240;
const MAX_ADDRESS_TAKEN_REFS = 32;
const MAX_RELOC_ENTRIES = 262_144;
const MAX_ARM64_MAPPING_SYMS_SCAN = 262_144;
const MAX_ARM64_MAPPING_SYMS_TOTAL = 65_536;
const MAX_CALLSITE_AUDIT_WORK = 2_000_000;

export type Elf64NewSegmentLayout = {
  pageSize: number;
  ePhoff: number;
  ePhnum: number;
  newPhnum: number;
  maxLoadVaddrEnd: number;
  roFileOffset: number;
  roVaddr: number;
  roFileSize: number;
  rxFileOffset: number;
  rxVaddr: number;
  relroFileRanges: { start: number; end: number }[];
  relroVaRanges: { start: number; end: number }[];
};

export type AddressTakenRef = {
  kind:
    | "dynsym-export"
    | "reloc-rela"
    | "reloc-relr"
    | "init-fini-array"
    | "pcrel-lea"
    | "pcrel-adr"
    | "abs-data-ptr"
    | "abs-imm-addr";
  vaddr: string;
  detail: string;
};

export type DirectCallSite = {
  label: string;
  kind: "call" | "jmp" | "bl" | "b";
  fileOffset: number;
  vaddr: number;
  length: number;
  expectedBytes: number[];
  newBytes: number[];
};

function readU16LE(b: Uint8Array, off: number): number {
  return (b[off] as number) | ((b[off + 1] as number) << 8);
}

function readU32LE(b: Uint8Array, off: number): number {
  return (
    ((b[off] as number) |
      ((b[off + 1] as number) << 8) |
      ((b[off + 2] as number) << 16) |
      ((b[off + 3] as number) << 24)) >>>
    0
  );
}

function readI32LE(b: Uint8Array, off: number): number {
  return (
    (b[off] as number) |
    ((b[off + 1] as number) << 8) |
    ((b[off + 2] as number) << 16) |
    ((b[off + 3] as number) << 24)
  );
}

function readU64SafeLE(b: Uint8Array, off: number): number | null {
  const lo = readU32LE(b, off);
  const hi = readU32LE(b, off + 4);
  if (hi > 0x1fffff) return null;
  return hi * 4294967296 + lo;
}

function writeU16LE(out: Uint8Array, off: number, val: number): void {
  out[off] = val & 0xff;
  out[off + 1] = (val >>> 8) & 0xff;
}

function writeU32LE(out: Uint8Array, off: number, val: number): void {
  out[off] = val & 0xff;
  out[off + 1] = (val >>> 8) & 0xff;
  out[off + 2] = (val >>> 16) & 0xff;
  out[off + 3] = (val >>> 24) & 0xff;
}

function writeU64LE(out: Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  writeU32LE(out, off, lo);
  writeU32LE(out, off + 4, hi);
}

function alignUp(val: number, align: number): number {
  const rem = val % align;
  return rem === 0 ? val : val + (align - rem);
}

function signExtendBits(val: number, bits: number): number {
  const signBit = 1 << (bits - 1);
  return (val & signBit) !== 0 ? val - (1 << bits) : val;
}

function bytesEqual(a: Uint8Array | readonly number[], b: Uint8Array | readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if ((a[i] as number) !== (b[i] as number)) return false;
  }
  return true;
}

export function newSegmentPageSizeForTarget(target: ForeignTargetId): number {
  return target === "linux-aarch64" ? 0x10000 : 0x1000;
}

/**
 * Reads ELF64 PHT / PT_LOAD / PT_GNU_RELRO metadata and computes the page-aligned
 * placement for relocated PHT (`PF_R`) and `fast_va` (`PF_R|PF_X`) strictly past `.bss`.
 */
export function readElf64LayoutForNewSegment(
  elfBytes: Uint8Array,
  target: ForeignTargetId,
): { ok: true; layout: Elf64NewSegmentLayout } | { ok: false; code: string; message: string } {
  if (elfBytes.length < 64) {
    return { ok: false, code: "elf-invalid", message: "ELF64 image shorter than 64-byte header" };
  }
  const ePhoff = readU64SafeLE(elfBytes, 32);
  const ePhentsize = readU16LE(elfBytes, 54);
  const ePhnum = readU16LE(elfBytes, 56);
  if (ePhoff === null || ePhentsize !== 56 || ePhnum === 0 || ePhnum >= 65533) {
    return {
      ok: false,
      code: "elf-phdr-unsupported",
      message: `unsupported ELF64 program header table (e_phoff=${String(ePhoff)}, e_phentsize=${String(ePhentsize)}, e_phnum=${String(ePhnum)})`,
    };
  }
  if (ePhoff + ePhnum * 56 > elfBytes.length) {
    return {
      ok: false,
      code: "elf-phdr-truncated",
      message: "ELF64 program header table exceeds file length",
    };
  }

  let maxLoadVaddrEnd = 0;
  let loadCount = 0;
  const relroFileRanges: { start: number; end: number }[] = [];
  const relroVaRanges: { start: number; end: number }[] = [];

  for (let i = 0; i < ePhnum; i++) {
    const off = ePhoff + i * 56;
    const pType = readU32LE(elfBytes, off);
    const pOffset = readU64SafeLE(elfBytes, off + 8);
    const pVaddr = readU64SafeLE(elfBytes, off + 16);
    const pFilesz = readU64SafeLE(elfBytes, off + 32);
    const pMemsz = readU64SafeLE(elfBytes, off + 40);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null) {
      return { ok: false, code: "elf-phdr-overflow", message: `program header #${String(i)} field exceeds safe integer range` };
    }
    if (pType === PT_LOAD) {
      loadCount += 1;
      const span = Math.max(pFilesz, pMemsz);
      const end = pVaddr + span;
      if (end > Number.MAX_SAFE_INTEGER) {
        return { ok: false, code: "elf-phdr-overflow", message: `PT_LOAD #${String(i)} vaddr+memsz overflow` };
      }
      if (end > maxLoadVaddrEnd) maxLoadVaddrEnd = end;
    } else if (pType === PT_GNU_RELRO) {
      if (pFilesz > 0) relroFileRanges.push({ start: pOffset, end: pOffset + pFilesz });
      if (pMemsz > 0) relroVaRanges.push({ start: pVaddr, end: pVaddr + pMemsz });
    }
  }

  if (loadCount === 0 || maxLoadVaddrEnd <= 0) {
    return { ok: false, code: "elf-no-load-segments", message: "ELF64 image has no PT_LOAD segments" };
  }

  const pageSize = newSegmentPageSizeForTarget(target);
  const newPhnum = ePhnum + 2;
  const roFileSize = newPhnum * 56;
  const roFileOffset = alignUp(elfBytes.length, pageSize);
  const roVaddr = alignUp(maxLoadVaddrEnd, pageSize);
  const rxFileOffset = alignUp(roFileOffset + roFileSize, pageSize);
  const rxVaddr = alignUp(roVaddr + roFileSize, pageSize);

  if (rxVaddr > Number.MAX_SAFE_INTEGER - 0x100000 || rxFileOffset > Number.MAX_SAFE_INTEGER - 0x100000) {
    return { ok: false, code: "elf-address-overflow", message: "computed new-segment addresses exceed safe integer range" };
  }

  return {
    ok: true,
    layout: {
      pageSize,
      ePhoff,
      ePhnum,
      newPhnum,
      maxLoadVaddrEnd,
      roFileOffset,
      roVaddr,
      roFileSize,
      rxFileOffset,
      rxVaddr,
      relroFileRanges,
      relroVaRanges,
    },
  };
}

/**
 * Builds the exact relocated ELF64 Program Header Table bytes for the new `PF_R` segment:
 * copies all original program headers (updating `PT_PHDR` to point to `roVaddr`/`roFileOffset`),
 * then appends the `PF_R` PHT `PT_LOAD` and `PF_R|PF_X` fast-path `PT_LOAD`.
 */
export function buildRelocatedPhtBytes(
  elfBytes: Uint8Array,
  layout: Elf64NewSegmentLayout,
  rxCodeSize: number,
): Uint8Array {
  const out = new Uint8Array(layout.roFileSize);
  const origBytes = layout.ePhnum * 56;
  out.set(elfBytes.subarray(layout.ePhoff, layout.ePhoff + origBytes), 0);

  // Update any existing PT_PHDR to point to the relocated PHT inside the new PF_R PT_LOAD.
  for (let i = 0; i < layout.ePhnum; i++) {
    const off = i * 56;
    const pType = readU32LE(out, off);
    if (pType === PT_PHDR) {
      writeU32LE(out, off + 4, 4); // PF_R
      writeU64LE(out, off + 8, layout.roFileOffset);
      writeU64LE(out, off + 16, layout.roVaddr);
      writeU64LE(out, off + 24, layout.roVaddr);
      writeU64LE(out, off + 32, layout.roFileSize);
      writeU64LE(out, off + 40, layout.roFileSize);
      writeU64LE(out, off + 48, 8);
    }
  }

  // Append PT_LOAD #new-1: PF_R mapping the relocated PHT.
  const roPh = layout.ePhnum * 56;
  writeU32LE(out, roPh + 0, PT_LOAD);
  writeU32LE(out, roPh + 4, 4); // PF_R
  writeU64LE(out, roPh + 8, layout.roFileOffset);
  writeU64LE(out, roPh + 16, layout.roVaddr);
  writeU64LE(out, roPh + 24, layout.roVaddr);
  writeU64LE(out, roPh + 32, layout.roFileSize);
  writeU64LE(out, roPh + 40, layout.roFileSize);
  writeU64LE(out, roPh + 48, layout.pageSize);

  // Append PT_LOAD #new-2: PF_R | PF_X mapping `fast_va` replacement code (strictly W^X).
  const rxPh = (layout.ePhnum + 1) * 56;
  writeU32LE(out, rxPh + 0, PT_LOAD);
  writeU32LE(out, rxPh + 4, 5); // PF_R | PF_X
  writeU64LE(out, rxPh + 8, layout.rxFileOffset);
  writeU64LE(out, rxPh + 16, layout.rxVaddr);
  writeU64LE(out, rxPh + 24, layout.rxVaddr);
  writeU64LE(out, rxPh + 32, rxCodeSize);
  writeU64LE(out, rxPh + 40, rxCodeSize);
  writeU64LE(out, rxPh + 48, layout.pageSize);

  return out;
}

/** Builds the exact two ELF64 header splices (`e_phoff` and `e_phnum`) pointing to the relocated PHT. */
export function buildElfHeaderPhdrSplices(
  elfBytes: Uint8Array,
  layout: Elf64NewSegmentLayout,
): NativePatchSplice[] {
  const newPhoffBytes = new Uint8Array(8);
  writeU64LE(newPhoffBytes, 0, layout.roFileOffset);
  const newPhnumBytes = new Uint8Array(2);
  writeU16LE(newPhnumBytes, 0, layout.newPhnum);

  return [
    {
      label: "elf_header_e_phoff",
      kind: "elf_header",
      file_offset: 32,
      vaddr: "0x0",
      length: 8,
      expected_hex: bytesToHexLower(elfBytes.subarray(32, 40)),
      new_hex: bytesToHexLower(newPhoffBytes),
    },
    {
      label: "elf_header_e_phnum",
      kind: "elf_header",
      file_offset: 56,
      vaddr: "0x0",
      length: 2,
      expected_hex: bytesToHexLower(elfBytes.subarray(56, 58)),
      new_hex: bytesToHexLower(newPhnumBytes),
    },
  ];
}

function readSectionTableMeta(
  elfBytes: Uint8Array,
): { shoff: number; shnum: number; shentsize: number } | null {
  if (elfBytes.length < 64) return null;
  const shoff = readU64SafeLE(elfBytes, 40);
  const shentsize = readU16LE(elfBytes, 58);
  const rawShnum = readU16LE(elfBytes, 60);
  if (shoff === null || shoff === 0 || shentsize !== 64) return null;
  let shnum = rawShnum;
  if (shnum === 0) {
    if (shoff + 64 > elfBytes.length) return null;
    const ext = readU64SafeLE(elfBytes, shoff + 32);
    if (ext === null || ext === 0) return null;
    shnum = ext;
  }
  if (shnum > 65536 || shoff + shnum * 64 > elfBytes.length) return null;
  return { shoff, shnum, shentsize };
}

function vaToFileOffsetInLoads(segments: readonly LoadSegment[], va: number, size: number): number | null {
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] as LoadSegment;
    if (seg.fileSize <= 0) continue;
    if (va >= seg.vaddr && va + size <= seg.vaddr + seg.fileSize) {
      return seg.fileOffset + (va - seg.vaddr);
    }
  }
  return null;
}

/** Collects all dynamic relocation target VAs (`r_offset`) so no call-site splice overlaps a relocation. */
export function collectRelocTargetVaRanges(
  elfBytes: Uint8Array,
): { ok: true; ranges: { start: number; end: number }[] } | { ok: false; code: string; message: string } {
  const ranges: { start: number; end: number }[] = [];
  const meta = readSectionTableMeta(elfBytes);
  if (meta === null) return { ok: true, ranges };
  const seenTables = new Set<string>();
  let totalEntries = 0;
  for (let i = 0; i < meta.shnum; i++) {
    const p = meta.shoff + i * 64;
    const shType = readU32LE(elfBytes, p + 4);
    if (shType !== SHT_RELA && shType !== SHT_REL) continue;
    const shOff = readU64SafeLE(elfBytes, p + 24);
    const shSize = readU64SafeLE(elfBytes, p + 32);
    const shEntsize = readU64SafeLE(elfBytes, p + 56);
    if (shOff === null || shSize === null || shOff + shSize > elfBytes.length) continue;
    const expectedEnt = shType === SHT_RELA ? 24 : 16;
    if (shSize > 0 && shEntsize !== expectedEnt) {
      return {
        ok: false,
        code: "elf-malformed",
        message: `relocation section #${String(i)} has sh_entsize ${String(shEntsize ?? -1)}, expected ${String(expectedEnt)}`,
      };
    }
    const ent = expectedEnt;
    const tableKey = `${String(shType)}:${String(shOff)}:${String(shSize)}:${String(ent)}`;
    if (seenTables.has(tableKey)) continue;
    seenTables.add(tableKey);
    const count = Math.floor(shSize / ent);
    totalEntries += count;
    if (totalEntries > MAX_RELOC_ENTRIES) {
      return { ok: false, code: "reloc-scan-limit", message: `relocation count exceeds ${String(MAX_RELOC_ENTRIES)}` };
    }
    for (let k = 0; k < count; k++) {
      const rOff = readU64SafeLE(elfBytes, shOff + k * ent);
      if (rOff !== null) ranges.push({ start: rOff, end: rOff + 8 });
    }
  }
  return { ok: true, ranges };
}

function overlapsAnyRange(start: number, end: number, ranges: readonly { start: number; end: number }[]): boolean {
  for (let i = 0; i < ranges.length; i++) {
    const r = ranges[i]!;
    if (start < r.end && r.start < end) return true;
  }
  return false;
}

/**
 * Audits whether `targetVa` is address-taken or externally exported:
 *   1. Exported in `.dynsym` (`SHT_DYNSYM`, non-UND, global/weak)
 *   2. Referenced in `.rela.*` / `.rel.*` or `.relr.dyn` (relative or symbol relocations)
 *   3. Listed in `.init_array` / `.fini_array` / `.preinit_array`
 *   4. Referenced via PC-relative address-taking instructions in any executable `PT_LOAD`
 *      (`lea reg, [rip+disp32]` on x86-64; `adr` or `adrp+add` on AArch64)
 */
export function auditTargetAddressTaken(
  elfBytes: Uint8Array,
  parsed: ParsedForeignElf,
  arch: ArchDescriptor,
  targetVa: number,
  targetEnd: number,
): { ok: true; refs: AddressTakenRef[] } | { ok: false; code: string; message: string } {
  const refs: AddressTakenRef[] = [];
  const pushRef = (ref: AddressTakenRef): void => {
    if (refs.length < MAX_ADDRESS_TAKEN_REFS) refs.push(ref);
  };

  const isExportedSymBind = (bind: number): boolean => bind === 1 || bind === 2 || bind === 10;

  // Helper to scan a validated `[symFoff, symFoff + symCount * 24)` Elf64_Sym table for exports.
  const scanElf64SymExports = (
    symFoff: number,
    symCount: number,
    sourceLabel: string,
  ): void => {
    for (let k = 0; k < symCount; k++) {
      const sOff = symFoff + k * 24;
      const stInfo = elfBytes[sOff + 4] as number;
      const bind = stInfo >>> 4;
      const stShndx = readU16LE(elfBytes, sOff + 6);
      const stVal = readU64SafeLE(elfBytes, sOff + 8);
      if (stShndx !== 0 && stVal === targetVa && isExportedSymBind(bind)) {
        pushRef({
          kind: "dynsym-export",
          vaddr: formatHexVa(targetVa),
          detail: `exported in ${sourceLabel} entry #${String(k)}`,
        });
        break;
      }
    }
  };

  // Helper to derive Elf64 dynamic symbol count from a DT_GNU_HASH table.
  // When all buckets are empty (`maxBucketSym === 0`), `symoffset` is only a lower bound because
  // valid PIEs can carry trailing undefined dynamic symbols (`SHN_UNDEF`) past `symoffset`.
  const deriveGnuHashSymCount = (
    gnuHashVa: number,
  ): { ok: true; count: number; isLowerBound: boolean } | { ok: false; code: string; message: string } => {
    const hdrFoff = vaToFileOffsetInLoads(parsed.loadSegments, gnuHashVa, 16);
    if (hdrFoff === null || hdrFoff + 16 > elfBytes.length) {
      return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC DT_GNU_HASH ${formatHexVa(gnuHashVa)} header is outside mapped PT_LOAD` };
    }
    const nbuckets = readU32LE(elfBytes, hdrFoff + 0);
    const symoffset = readU32LE(elfBytes, hdrFoff + 4);
    const bloomSize = readU32LE(elfBytes, hdrFoff + 8);
    if (bloomSize === 0) {
      return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC DT_GNU_HASH bloom_size must be >= 1" };
    }
    if (nbuckets > MAX_RELOC_ENTRIES || bloomSize > MAX_RELOC_ENTRIES || symoffset > MAX_RELOC_ENTRIES) {
      return { ok: false, code: "call-site-scan-limit", message: "PT_DYNAMIC DT_GNU_HASH header dimensions exceed scan limit" };
    }
    const fixedBytes = 16 + bloomSize * 8 + nbuckets * 4;
    if (vaToFileOffsetInLoads(parsed.loadSegments, gnuHashVa, fixedBytes) === null || hdrFoff + fixedBytes > elfBytes.length) {
      return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC DT_GNU_HASH bloom/buckets extend outside mapped PT_LOAD" };
    }
    const bucketsOff = hdrFoff + 16 + bloomSize * 8;
    const chainsOff = bucketsOff + nbuckets * 4;
    let maxBucketSym = 0;
    for (let b = 0; b < nbuckets; b++) {
      const idx = readU32LE(elfBytes, bucketsOff + b * 4);
      if (idx === 0) continue;
      if (idx < symoffset) {
        return {
          ok: false,
          code: "elf-malformed",
          message: `PT_DYNAMIC DT_GNU_HASH bucket[${String(b)}] index ${String(idx)} < symoffset ${String(symoffset)}`,
        };
      }
      if (idx > MAX_RELOC_ENTRIES) {
        return { ok: false, code: "call-site-scan-limit", message: `PT_DYNAMIC DT_GNU_HASH bucket index ${String(idx)} exceeds limit` };
      }
      if (idx > maxBucketSym) maxBucketSym = idx;
    }
    if (maxBucketSym === 0) {
      return { ok: true, count: symoffset, isLowerBound: true };
    }
    let curIdx = maxBucketSym;
    while (curIdx < MAX_RELOC_ENTRIES) {
      const chainOffsetFromTable = 16 + bloomSize * 8 + nbuckets * 4 + (curIdx - symoffset) * 4;
      const chainPos = chainsOff + (curIdx - symoffset) * 4;
      if (
        vaToFileOffsetInLoads(parsed.loadSegments, gnuHashVa + chainOffsetFromTable, 4) === null ||
        chainPos + 4 > elfBytes.length
      ) {
        return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC DT_GNU_HASH chain extends outside mapped PT_LOAD without terminator" };
      }
      const chainVal = readU32LE(elfBytes, chainPos);
      if ((chainVal & 1) !== 0) {
        return { ok: true, count: curIdx + 1, isLowerBound: false };
      }
      curIdx += 1;
    }
    return { ok: false, code: "call-site-scan-limit", message: `PT_DYNAMIC DT_GNU_HASH symbol count exceeds ${String(MAX_RELOC_ENTRIES)}` };
  };

  // Step 1: Always derive the loader's dynamic view FIRST from PT_DYNAMIC, completely independent
  // of section headers, so truncated/missing/aliased SHT_DYNSYM headers can never shrink the audit.
  let hasPtDynamic = false;
  let loaderDynsym: { readonly fileOffset: number; readonly count: number; readonly bytes: number; readonly isLowerBound: boolean } | null = null;
  const ePhoffDyn = readU64SafeLE(elfBytes, 32);
  const ePhnumDyn = readU16LE(elfBytes, 56);
  if (ePhoffDyn !== null && ePhnumDyn > 0 && ePhoffDyn + ePhnumDyn * 56 <= elfBytes.length) {
    let ptDynCount = 0;
    for (let pi = 0; pi < ePhnumDyn; pi++) {
      const phOff = ePhoffDyn + pi * 56;
      if (readU32LE(elfBytes, phOff) !== 2) continue; // PT_DYNAMIC = 2
      ptDynCount += 1;
      if (ptDynCount > 1) {
        return {
          ok: false,
          code: "elf-malformed",
          message: "multiple PT_DYNAMIC program headers are not permitted",
        };
      }
      hasPtDynamic = true;
      const dOff = readU64SafeLE(elfBytes, phOff + 8);
      const dVaddr = readU64SafeLE(elfBytes, phOff + 16);
      const dSize = readU64SafeLE(elfBytes, phOff + 32);
      if (dOff === null || dVaddr === null || dSize === null || dSize === 0 || dOff + dSize > elfBytes.length) {
        return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC program header is truncated or out of file bounds" };
      }
      const mappedDynOff = vaToFileOffsetInLoads(parsed.loadSegments, dVaddr, dSize);
      if (mappedDynOff === null || mappedDynOff !== dOff) {
        return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC program header does not match mapped PT_LOAD bytes" };
      }
      const seenDynTags = new Map<number, number>();
      const recordUniqueTag = (tag: number, val: number): { ok: true } | { ok: false; code: string; message: string } => {
        const prev = seenDynTags.get(tag);
        if (prev !== undefined && prev !== val) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `PT_DYNAMIC contains conflicting duplicate tag ${String(tag)}`,
          };
        }
        seenDynTags.set(tag, val);
        return { ok: true };
      };

      let dtHash: number | null = null;
      let dtGnuHash: number | null = null;
      let dtSymtab: number | null = null;
      let dtSyment: number | null = null;
      let dtRela: number | null = null;
      let dtRelaSz: number | null = null;
      let dtRelaEnt: number | null = null;
      let dtJmpRel: number | null = null;
      let dtPltRelSz: number | null = null;
      let dtPltRel: number | null = null;
      let dtRelr: number | null = null;
      let dtRelrSz: number | null = null;
      let dtRelrEnt: number | null = null;
      let dtInitArr: number | null = null;
      let dtInitArrSz: number | null = null;
      let dtFiniArr: number | null = null;
      let dtFiniArrSz: number | null = null;
      let dtPreInitArr: number | null = null;
      let dtPreInitArrSz: number | null = null;
      const uniqueTags = new Set([2, 4, 6, 7, 8, 9, 11, 20, 23, 25, 26, 27, 28, 32, 33, 35, 36, 37, 0x6ffffef5]);

      for (let off = dOff; off + 16 <= dOff + dSize; off += 16) {
        const tag = readU64SafeLE(elfBytes, off);
        const val = readU64SafeLE(elfBytes, off + 8);
        if (tag === null || tag === 0) break;
        if (val === null) {
          if (uniqueTags.has(tag)) {
            return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC tag ${String(tag)} value exceeds safe integer range` };
          }
          continue;
        }
        if (uniqueTags.has(tag)) {
          const uniq = recordUniqueTag(tag, val);
          if (uniq.ok === false) return uniq;
        }
        if (tag === 4) dtHash = val;
        else if (tag === 0x6ffffef5) dtGnuHash = val;
        else if (tag === 6) dtSymtab = val;
        else if (tag === 11) dtSyment = val;
        else if (tag === 7) dtRela = val;
        else if (tag === 8) dtRelaSz = val;
        else if (tag === 9) dtRelaEnt = val;
        else if (tag === 23) dtJmpRel = val;
        else if (tag === 2) dtPltRelSz = val;
        else if (tag === 20) dtPltRel = val;
        else if (tag === 36) dtRelr = val;
        else if (tag === 35) dtRelrSz = val;
        else if (tag === 37) dtRelrEnt = val;
        else if (tag === 25) dtInitArr = val;
        else if (tag === 27) dtInitArrSz = val;
        else if (tag === 26) dtFiniArr = val;
        else if (tag === 28) dtFiniArrSz = val;
        else if (tag === 32) dtPreInitArr = val;
        else if (tag === 33) dtPreInitArrSz = val;
      }

      if (dtSyment !== null && dtSyment !== 24) {
        return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC DT_SYMENT is ${String(dtSyment)}, expected 24` };
      }
      if (dtRelaEnt !== null && dtRelaEnt !== 24) {
        return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC DT_RELAENT is ${String(dtRelaEnt)}, expected 24` };
      }
      if (dtRelrEnt !== null && dtRelrEnt !== 8) {
        return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC DT_RELRENT is ${String(dtRelrEnt)}, expected 8` };
      }
      if (dtPltRel !== null && dtPltRel !== 7) {
        return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC DT_PLTREL is ${String(dtPltRel)}, expected 7 (DT_RELA)` };
      }
      if (
        (dtRela !== null && dtRelaSz === null) ||
        (dtJmpRel !== null && dtPltRelSz === null) ||
        (dtRelr !== null && dtRelrSz === null) ||
        (dtInitArr !== null && dtInitArrSz === null) ||
        (dtFiniArr !== null && dtFiniArrSz === null) ||
        (dtPreInitArr !== null && dtPreInitArrSz === null)
      ) {
        return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC declares a relocation or init/fini table without its matching size tag" };
      }

      if (dtSymtab !== null) {
        let sysvCount: number | null = null;
        if (dtHash !== null) {
          const hashFoff = vaToFileOffsetInLoads(parsed.loadSegments, dtHash, 8);
          if (hashFoff === null || hashFoff + 8 > elfBytes.length) {
            return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC DT_HASH ${formatHexVa(dtHash)} is outside mapped PT_LOAD` };
          }
          const nbucket = readU32LE(elfBytes, hashFoff + 0);
          const nchain = readU32LE(elfBytes, hashFoff + 4);
          if (nbucket === 0 || nchain === 0) {
            return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC DT_HASH nbucket and nchain must be non-zero" };
          }
          if (nbucket > MAX_RELOC_ENTRIES || nchain > MAX_RELOC_ENTRIES) {
            return { ok: false, code: "call-site-scan-limit", message: `PT_DYNAMIC DT_HASH dimensions exceed ${String(MAX_RELOC_ENTRIES)}` };
          }
          const hashBytes = 8 + (nbucket + nchain) * 4;
          if (vaToFileOffsetInLoads(parsed.loadSegments, dtHash, hashBytes) === null || hashFoff + hashBytes > elfBytes.length) {
            return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC DT_HASH table extends outside mapped PT_LOAD" };
          }
          // Validate every SysV DT_HASH bucket and chain entry stays strictly < nchain so a forged
          // lowered nchain (with a shrunk SHT_DYNSYM) cannot hide reachable exports past nchain.
          const sysvBucketsOff = hashFoff + 8;
          const sysvChainsOff = sysvBucketsOff + nbucket * 4;
          for (let b = 0; b < nbucket; b++) {
            const symIdx = readU32LE(elfBytes, sysvBucketsOff + b * 4);
            if (symIdx >= nchain) {
              return {
                ok: false,
                code: "elf-malformed",
                message: `PT_DYNAMIC DT_HASH bucket[${String(b)}] index ${String(symIdx)} >= nchain (${String(nchain)})`,
              };
            }
          }
          for (let c = 0; c < nchain; c++) {
            const nextIdx = readU32LE(elfBytes, sysvChainsOff + c * 4);
            if (nextIdx >= nchain) {
              return {
                ok: false,
                code: "elf-malformed",
                message: `PT_DYNAMIC DT_HASH chain[${String(c)}] index ${String(nextIdx)} >= nchain (${String(nchain)})`,
              };
            }
          }
          sysvCount = nchain;
        }
        let gnuCount: number | null = null;
        let gnuIsLowerBound = false;
        if (dtGnuHash !== null) {
          const gRes = deriveGnuHashSymCount(dtGnuHash);
          if (gRes.ok === false) return gRes;
          gnuCount = gRes.count;
          gnuIsLowerBound = gRes.isLowerBound;
        }
        if (sysvCount === null && gnuCount === null) {
          return {
            ok: false,
            code: "elf-malformed",
            message: "PT_DYNAMIC declares DT_SYMTAB without a valid DT_HASH or DT_GNU_HASH table to bound exported symbols",
          };
        }
        if (sysvCount !== null && gnuCount !== null) {
          if (gnuIsLowerBound ? sysvCount < gnuCount : sysvCount !== gnuCount) {
            return {
              ok: false,
              code: "elf-malformed",
              message: `PT_DYNAMIC DT_HASH symbol count (${String(sysvCount)}) disagrees with DT_GNU_HASH (${String(gnuCount)})`,
            };
          }
        }
        const loaderCount = sysvCount !== null ? sysvCount : (gnuCount as number);
        const loaderIsLowerBound = sysvCount === null && gnuIsLowerBound;
        if (loaderCount === 0) {
          return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC DT_SYMTAB derived symbol count must be >= 1" };
        }
        const loaderBytes = loaderCount * 24;
        const dtSymFoff = vaToFileOffsetInLoads(parsed.loadSegments, dtSymtab, loaderBytes);
        if (dtSymFoff === null || dtSymFoff + loaderBytes > elfBytes.length) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `PT_DYNAMIC DT_SYMTAB (${String(loaderCount)} entries at ${formatHexVa(dtSymtab)}) extends outside mapped PT_LOAD`,
          };
        }
        loaderDynsym = { fileOffset: dtSymFoff, count: loaderCount, bytes: loaderBytes, isLowerBound: loaderIsLowerBound };
        // ALWAYS audit the full loader symbol table regardless of section headers.
        scanElf64SymExports(dtSymFoff, loaderCount, "PT_DYNAMIC DT_SYMTAB");
      }

      const scanDynRelaTable = (va: number | null, sz: number | null, label: string): { ok: true } | { ok: false; code: string; message: string } => {
        if (va === null || sz === null || sz === 0) return { ok: true };
        if (sz % 24 !== 0) {
          return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC ${label} size (${String(sz)}) is not a multiple of 24` };
        }
        const count = Math.floor(sz / 24);
        if (count > MAX_RELOC_ENTRIES) {
          return { ok: false, code: "reloc-scan-limit", message: `PT_DYNAMIC ${label} exceeds ${String(MAX_RELOC_ENTRIES)} entries` };
        }
        const foff = vaToFileOffsetInLoads(parsed.loadSegments, va, sz);
        if (foff === null || foff + sz > elfBytes.length) {
          return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC ${label} extends outside mapped PT_LOAD` };
        }
        for (let k = 0; k < count; k++) {
          const rPos = foff + k * 24;
          const rOffset = readU64SafeLE(elfBytes, rPos);
          const rSym = readU32LE(elfBytes, rPos + 12);
          const rAddend = readU64SafeLE(elfBytes, rPos + 16);
          if (rSym === 0 && rAddend === targetVa) {
            pushRef({
              kind: "reloc-rela",
              vaddr: rOffset !== null ? formatHexVa(rOffset) : "0x0",
              detail: `PT_DYNAMIC ${label} addend equals target ${formatHexVa(targetVa)}`,
            });
          } else if (rSym > 0 && loaderDynsym !== null && rSym < loaderDynsym.count) {
            const sp = loaderDynsym.fileOffset + rSym * 24;
            const stShndx = readU16LE(elfBytes, sp + 6);
            const stVal = readU64SafeLE(elfBytes, sp + 8);
            if (stShndx !== 0 && stVal === targetVa) {
              pushRef({
                kind: "reloc-rela",
                vaddr: rOffset !== null ? formatHexVa(rOffset) : "0x0",
                detail: `PT_DYNAMIC ${label} references DT_SYMTAB #${String(rSym)} at ${formatHexVa(targetVa)}`,
              });
            }
          }
        }
        return { ok: true };
      };
      const relaDynRes = scanDynRelaTable(dtRela, dtRelaSz, "DT_RELA");
      if (relaDynRes.ok === false) return relaDynRes;
      if (dtJmpRel !== null && dtPltRelSz !== null && dtPltRelSz > 0 && (dtPltRel === null || dtPltRel === 7)) {
        const jmpRes = scanDynRelaTable(dtJmpRel, dtPltRelSz, "DT_JMPREL");
        if (jmpRes.ok === false) return jmpRes;
      }

      if (dtRelr !== null && dtRelrSz !== null && dtRelrSz > 0) {
        if (dtRelrSz % 8 !== 0) {
          return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC DT_RELR size (${String(dtRelrSz)}) is not a multiple of 8` };
        }
        const count = Math.floor(dtRelrSz / 8);
        if (count > MAX_RELOC_ENTRIES) {
          return { ok: false, code: "reloc-scan-limit", message: `PT_DYNAMIC DT_RELR exceeds ${String(MAX_RELOC_ENTRIES)} entries` };
        }
        const foff = vaToFileOffsetInLoads(parsed.loadSegments, dtRelr, dtRelrSz);
        if (foff === null || foff + dtRelrSz > elfBytes.length) {
          return { ok: false, code: "elf-malformed", message: "PT_DYNAMIC DT_RELR extends outside mapped PT_LOAD" };
        }
        let where = 0;
        const checkSlot = (slotVa: number): void => {
          const sfo = vaToFileOffsetInLoads(parsed.loadSegments, slotVa, 8);
          if (sfo !== null && sfo + 8 <= elfBytes.length && readU64SafeLE(elfBytes, sfo) === targetVa) {
            pushRef({ kind: "reloc-relr", vaddr: formatHexVa(slotVa), detail: `PT_DYNAMIC DT_RELR pointer equals ${formatHexVa(targetVa)}` });
          }
        };
        for (let k = 0; k < count; k++) {
          const lo = readU32LE(elfBytes, foff + k * 8);
          const hi = readU32LE(elfBytes, foff + k * 8 + 4);
          if ((lo & 1) === 0) {
            const addr = readU64SafeLE(elfBytes, foff + k * 8);
            if (addr !== null) { checkSlot(addr); where = addr + 8; }
          } else {
            for (let bit = 1; bit < 32; bit++) if (((lo >>> bit) & 1) !== 0) checkSlot(where + (bit - 1) * 8);
            for (let bit = 0; bit < 32; bit++) if (((hi >>> bit) & 1) !== 0) checkSlot(where + (31 + bit) * 8);
            where += 63 * 8;
          }
        }
      }

      const scanDynPtrArray = (va: number | null, sz: number | null, label: string): { ok: true } | { ok: false; code: string; message: string } => {
        if (va === null || sz === null || sz === 0) return { ok: true };
        if (sz % 8 !== 0) {
          return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC ${label} size (${String(sz)}) is not a multiple of 8` };
        }
        const count = Math.floor(sz / 8);
        if (count > MAX_RELOC_ENTRIES) {
          return { ok: false, code: "call-site-scan-limit", message: `PT_DYNAMIC ${label} exceeds ${String(MAX_RELOC_ENTRIES)} entries` };
        }
        const foff = vaToFileOffsetInLoads(parsed.loadSegments, va, sz);
        if (foff === null || foff + sz > elfBytes.length) {
          return { ok: false, code: "elf-malformed", message: `PT_DYNAMIC ${label} extends outside mapped PT_LOAD` };
        }
        for (let k = 0; k < count; k++) {
          if (readU64SafeLE(elfBytes, foff + k * 8) === targetVa) {
            pushRef({ kind: "init-fini-array", vaddr: formatHexVa(va + k * 8), detail: `PT_DYNAMIC ${label} entry points to ${formatHexVa(targetVa)}` });
          }
        }
        return { ok: true };
      };
      const initArrRes = scanDynPtrArray(dtInitArr, dtInitArrSz, "DT_INIT_ARRAY");
      if (initArrRes.ok === false) return initArrRes;
      const finiArrRes = scanDynPtrArray(dtFiniArr, dtFiniArrSz, "DT_FINI_ARRAY");
      if (finiArrRes.ok === false) return finiArrRes;
      const preInitArrRes = scanDynPtrArray(dtPreInitArr, dtPreInitArrSz, "DT_PREINIT_ARRAY");
      if (preInitArrRes.ok === false) return preInitArrRes;
    }
  }

  // Step 2: Also audit EVERY section header (SHT_DYNSYM, SHT_RELA, SHT_RELR, init/fini arrays),
  // taking the union with the loader view and failing closed whenever section headers disagree
  // with the loader view or with each other in offset, extent, or entry size.
  const eShoffAudit = readU64SafeLE(elfBytes, 40);
  const meta = readSectionTableMeta(elfBytes);
  if (eShoffAudit !== null && eShoffAudit !== 0 && meta === null) {
    return {
      ok: false,
      code: "elf-malformed",
      message: "ELF declares e_shoff != 0 with an unreadable or truncated section header table",
    };
  }
  if (meta !== null) {
    const seenAuditSecs = new Set<string>();
    let firstDynsymSpan: { readonly off: number; readonly size: number } | null = null;
    let totalRelocs = 0;
    let totalDynsym = 0;
    let totalInitArr = 0;
    for (let i = 0; i < meta.shnum; i++) {
      const p = meta.shoff + i * 64;
      const shType = readU32LE(elfBytes, p + 4);
      const shOff = readU64SafeLE(elfBytes, p + 24);
      const shSize = readU64SafeLE(elfBytes, p + 32);
      const shLink = readU32LE(elfBytes, p + 40);
      const shEntsize = readU64SafeLE(elfBytes, p + 56);
      const isAuditSec =
        shType === SHT_DYNSYM ||
        shType === SHT_RELA ||
        shType === SHT_RELR ||
        shType === SHT_INIT_ARRAY ||
        shType === SHT_FINI_ARRAY ||
        shType === SHT_PREINIT_ARRAY;
      if (!isAuditSec) continue;
      if (shOff === null || shSize === null || shOff + shSize > elfBytes.length) {
        return {
          ok: false,
          code: "elf-malformed",
          message: `audit section #${String(i)} (type ${String(shType)}) extends outside file bounds`,
        };
      }

      // 1. `.dynsym` exports: validate sh_entsize === 24 and exact multiple of 24 (even if sh_size === 0),
      //    cross-check offset & extent against PT_DYNAMIC DT_SYMTAB and all other SHT_DYNSYM headers.
      if (shType === SHT_DYNSYM) {
        if (shEntsize !== 24) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `.dynsym section #${String(i)} has sh_entsize ${String(shEntsize ?? -1)}, expected 24`,
          };
        }
        if (shSize % 24 !== 0) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `.dynsym section #${String(i)} sh_size (${String(shSize)}) is not a multiple of 24`,
          };
        }
        if (loaderDynsym !== null) {
          const sizeDisagrees = loaderDynsym.isLowerBound
            ? shSize < loaderDynsym.bytes
            : shSize !== loaderDynsym.bytes;
          if (shOff !== loaderDynsym.fileOffset || sizeDisagrees) {
            return {
              ok: false,
              code: "elf-malformed",
              message: `SHT_DYNSYM #${String(i)} [0x${shOff.toString(16)}, +${String(shSize)}) disagrees with PT_DYNAMIC DT_SYMTAB [0x${loaderDynsym.fileOffset.toString(16)}, +${String(loaderDynsym.bytes)})`,
            };
          }
          // When GNU-hash buckets are empty (`isLowerBound`), any trailing entries past `symoffset`
          // must be undefined (`SHN_UNDEF`); Step 2 still scans the full SHT_DYNSYM.
          if (loaderDynsym.isLowerBound && shSize > loaderDynsym.bytes) {
            const extraCount = Math.floor(shSize / 24);
            if (extraCount > MAX_RELOC_ENTRIES) {
              return { ok: false, code: "call-site-scan-limit", message: `dynsym audit exceeded ${String(MAX_RELOC_ENTRIES)} entries` };
            }
            for (let k = loaderDynsym.count; k < extraCount; k++) {
              const sOff = shOff + k * 24;
              const stShndx = readU16LE(elfBytes, sOff + 6);
              if (stShndx !== 0) {
                return {
                  ok: false,
                  code: "elf-malformed",
                  message: `SHT_DYNSYM #${String(i)} entry #${String(k)} past empty-bucket DT_GNU_HASH symoffset is defined (shndx=${String(stShndx)})`,
                };
              }
            }
          }
        } else if (hasPtDynamic) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `SHT_DYNSYM #${String(i)} is present but PT_DYNAMIC declares no DT_SYMTAB`,
          };
        }
        if (firstDynsymSpan !== null) {
          if (shOff !== firstDynsymSpan.off || shSize !== firstDynsymSpan.size) {
            return {
              ok: false,
              code: "elf-malformed",
              message: `conflicting SHT_DYNSYM #${String(i)} [0x${shOff.toString(16)}, +${String(shSize)}) disagrees with earlier SHT_DYNSYM [0x${firstDynsymSpan.off.toString(16)}, +${String(firstDynsymSpan.size)})`,
            };
          }
        } else {
          firstDynsymSpan = { off: shOff, size: shSize };
        }
        const ent = 24;
        const secKey = `dynsym:${String(shOff)}:${String(shSize)}:${String(ent)}`;
        if (seenAuditSecs.has(secKey)) continue;
        seenAuditSecs.add(secKey);
        const count = Math.floor(shSize / ent);
        totalDynsym += count;
        if (totalDynsym > MAX_RELOC_ENTRIES) {
          return { ok: false, code: "call-site-scan-limit", message: `dynsym audit exceeded ${String(MAX_RELOC_ENTRIES)} entries` };
        }
        scanElf64SymExports(shOff, count, `.dynsym #${String(i)}`);
      }

      // 2. `.rela.*` relocations referencing `targetVa` via addend or linked symbol
      if (shType === SHT_RELA) {
        if (shSize > 0 && shEntsize !== 24) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `SHT_RELA section #${String(i)} has sh_entsize ${String(shEntsize ?? -1)}, expected 24`,
          };
        }
        if (shSize % 24 !== 0) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `SHT_RELA section #${String(i)} sh_size (${String(shSize)}) is not a multiple of 24`,
          };
        }
        const ent = 24;
        const secKey = `rela:${String(shOff)}:${String(shSize)}:${String(shLink)}:${String(ent)}`;
        if (seenAuditSecs.has(secKey)) continue;
        seenAuditSecs.add(secKey);
        const count = Math.floor(shSize / ent);
        totalRelocs += count;
        if (totalRelocs > MAX_RELOC_ENTRIES) {
          return { ok: false, code: "reloc-scan-limit", message: `relocation audit exceeded ${String(MAX_RELOC_ENTRIES)} entries` };
        }
        let symOff: number | null = null;
        let symSize = 0;
        const symEnt = 24;
        if (shLink > 0 && shLink < meta.shnum) {
          const lp = meta.shoff + shLink * 64;
          const lOff = readU64SafeLE(elfBytes, lp + 24);
          const lSize = readU64SafeLE(elfBytes, lp + 32);
          const lEnt = readU64SafeLE(elfBytes, lp + 56);
          if (lOff !== null && lSize !== null && lOff + lSize <= elfBytes.length) {
            if (lSize > 0 && lEnt !== 24) {
              return {
                ok: false,
                code: "elf-malformed",
                message: `symbol table #${String(shLink)} linked by SHT_RELA #${String(i)} has sh_entsize ${String(lEnt ?? -1)}, expected 24`,
              };
            }
            symOff = lOff;
            symSize = lSize;
          }
        }
        for (let k = 0; k < count; k++) {
          const rPos = shOff + k * ent;
          const rOffset = readU64SafeLE(elfBytes, rPos);
          const rInfoHi = readU32LE(elfBytes, rPos + 12); // ELF64_R_SYM
          const rAddend = readU64SafeLE(elfBytes, rPos + 16);
          if (rInfoHi === 0 && rAddend === targetVa) {
            pushRef({
              kind: "reloc-rela",
              vaddr: rOffset !== null ? formatHexVa(rOffset) : "0x0",
              detail: `R_*_RELATIVE addend equals target ${formatHexVa(targetVa)}`,
            });
          } else if (rInfoHi > 0 && symOff !== null && (rInfoHi + 1) * symEnt <= symSize) {
            const sp = symOff + rInfoHi * symEnt;
            const stShndx = readU16LE(elfBytes, sp + 6);
            const stVal = readU64SafeLE(elfBytes, sp + 8);
            if (stShndx !== 0 && stVal === targetVa) {
              pushRef({
                kind: "reloc-rela",
                vaddr: rOffset !== null ? formatHexVa(rOffset) : "0x0",
                detail: `relocation references symbol #${String(rInfoHi)} at ${formatHexVa(targetVa)}`,
              });
            }
          }
        }
      }

      // 2b. `.relr.dyn` compact relative relocations
      if (shType === SHT_RELR) {
        if (shSize > 0 && shEntsize !== 0 && shEntsize !== 8) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `SHT_RELR section #${String(i)} has sh_entsize ${String(shEntsize ?? -1)}, expected 8`,
          };
        }
        if (shSize % 8 !== 0) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `SHT_RELR section #${String(i)} sh_size (${String(shSize)}) is not a multiple of 8`,
          };
        }
        const secKey = `relr:${String(shOff)}:${String(shSize)}:8`;
        if (seenAuditSecs.has(secKey)) continue;
        seenAuditSecs.add(secKey);
        const count = Math.floor(shSize / 8);
        totalRelocs += count;
        if (totalRelocs > MAX_RELOC_ENTRIES) {
          return { ok: false, code: "reloc-scan-limit", message: `RELR audit exceeded ${String(MAX_RELOC_ENTRIES)} entries` };
        }
        let where = 0;
        const checkRelrSlot = (slotVa: number): void => {
          const foff = vaToFileOffsetInLoads(parsed.loadSegments, slotVa, 8);
          if (foff !== null && foff + 8 <= elfBytes.length) {
            const val = readU64SafeLE(elfBytes, foff);
            if (val === targetVa) {
              pushRef({
                kind: "reloc-relr",
                vaddr: formatHexVa(slotVa),
                detail: `RELR relocated pointer equals target ${formatHexVa(targetVa)}`,
              });
            }
          }
        };
        for (let k = 0; k < count; k++) {
          const lo = readU32LE(elfBytes, shOff + k * 8);
          const hi = readU32LE(elfBytes, shOff + k * 8 + 4);
          if ((lo & 1) === 0) {
            const addr = readU64SafeLE(elfBytes, shOff + k * 8);
            if (addr === null) continue;
            checkRelrSlot(addr);
            where = addr + 8;
          } else {
            // 63-bit bitmap in bits 1..63 of (hi << 32 | lo)
            for (let bit = 1; bit < 32; bit++) {
              if (((lo >>> bit) & 1) !== 0) checkRelrSlot(where + (bit - 1) * 8);
            }
            for (let bit = 0; bit < 32; bit++) {
              if (((hi >>> bit) & 1) !== 0) checkRelrSlot(where + (31 + bit) * 8);
            }
            where += 63 * 8;
          }
        }
      }

      // 3. `.init_array` / `.fini_array` / `.preinit_array`
      if (shType === SHT_INIT_ARRAY || shType === SHT_FINI_ARRAY || shType === SHT_PREINIT_ARRAY) {
        if (shSize > 0 && shEntsize !== 0 && shEntsize !== 8) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `init/fini array section #${String(i)} has sh_entsize ${String(shEntsize ?? -1)}, expected 8`,
          };
        }
        if (shSize % 8 !== 0) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `init/fini array section #${String(i)} sh_size (${String(shSize)}) is not a multiple of 8`,
          };
        }
        const secKey = `arr:${String(shType)}:${String(shOff)}:${String(shSize)}:8`;
        if (seenAuditSecs.has(secKey)) continue;
        seenAuditSecs.add(secKey);
        const count = Math.floor(shSize / 8);
        totalInitArr += count;
        if (totalInitArr > MAX_RELOC_ENTRIES) {
          return { ok: false, code: "call-site-scan-limit", message: `init/fini array audit exceeded ${String(MAX_RELOC_ENTRIES)} entries` };
        }
        for (let k = 0; k < count; k++) {
          const ptr = readU64SafeLE(elfBytes, shOff + k * 8);
          if (ptr === targetVa) {
            pushRef({
              kind: "init-fini-array",
              vaddr: formatHexVa(shOff + k * 8),
              detail: `init/fini array entry #${String(k)} points to ${formatHexVa(targetVa)}`,
            });
          }
        }
      }
    }
  }

  // 4. Executable PC-relative address-taking instructions (`lea [rip+disp32]` / `adr` / `adrp+add`)
  let scannedBytes = 0;
  for (let si = 0; si < parsed.loadSegments.length; si++) {
    const seg = parsed.loadSegments[si] as LoadSegment;
    if ((seg.flags & 1) === 0 || seg.fileSize <= 0) continue;
    if (seg.fileOffset < 0 || seg.fileOffset + seg.fileSize > elfBytes.length) {
      return { ok: false, code: "call-site-scan-truncated", message: `executable PT_LOAD #${String(si)} exceeds file size` };
    }
    scannedBytes += seg.fileSize;
    if (scannedBytes > MAX_SIBLING_SCAN_BYTES) {
      return { ok: false, code: "call-site-scan-limit", message: `address-taken scan exceeded ${String(MAX_SIBLING_SCAN_BYTES)} bytes` };
    }

    if (arch.id === "linux-aarch64") {
      const targetPage = targetVa - (targetVa % 4096);
      const targetPageOff = targetVa % 4096;
      const adrpReg = new Int32Array(32); // -1 = none, else offset of ADRP targeting targetPage
      for (let r = 0; r < 32; r++) adrpReg[r] = -1;

      for (let off = 0; off + 4 <= seg.fileSize; off += 4) {
        const pc = seg.vaddr + off;
        if (pc >= targetVa && pc < targetEnd) continue;
        const w = readU32LE(elfBytes, seg.fileOffset + off);
        const rd = w & 31;
        // ADR Xd, label: op=0, bits[28:24]=10000 -> ((w & 0x9f000000) >>> 0) === 0x10000000
        if (((w & 0x9f000000) >>> 0) === 0x10000000) {
          const immlo = (w >>> 29) & 3;
          const immhi = (w >>> 5) & 0x7ffff;
          const imm21 = signExtendBits((immhi << 2) | immlo, 21);
          if (pc + imm21 === targetVa) {
            pushRef({ kind: "pcrel-adr", vaddr: formatHexVa(pc), detail: `adr x${String(rd)}, ${formatHexVa(targetVa)}` });
          }
          adrpReg[rd] = -1;
          continue;
        }
        // ADRP Xd, page: ((w & 0x9f000000) >>> 0) === 0x90000000
        if (((w & 0x9f000000) >>> 0) === 0x90000000) {
          const immlo = (w >>> 29) & 3;
          const immhi = (w >>> 5) & 0x7ffff;
          const imm21 = signExtendBits((immhi << 2) | immlo, 21);
          const page = (pc - (pc % 4096)) + imm21 * 4096;
          adrpReg[rd] = page === targetPage ? off : -1;
          continue;
        }
        // ADD Xd, Xn, #imm12 (unshifted): ((w & 0xffc00000) >>> 0) === 0x91000000
        if (((w & 0xffc00000) >>> 0) === 0x91000000) {
          const rn = (w >>> 5) & 31;
          const imm12 = (w >>> 10) & 0xfff;
          const adrpOff = adrpReg[rn] as number;
          if (adrpOff >= 0 && off - adrpOff <= 32 && imm12 === targetPageOff) {
            pushRef({
              kind: "pcrel-adr",
              vaddr: formatHexVa(seg.vaddr + adrpOff),
              detail: `adrp+add computes target address ${formatHexVa(targetVa)}`,
            });
          }
          adrpReg[rd] = -1;
          continue;
        }
        // Any branch resets adrp tracking conservatively
        if (((w & 0x7c000000) >>> 0) === 0x14000000 || ((w & 0xfe000000) >>> 0) === 0xd6000000) {
          for (let r = 0; r < 32; r++) adrpReg[r] = -1;
        }
      }
    } else {
      // x86-64: scan for RIP-relative LEA (`48..4f 8d modrm disp32`, mod=00, rm=101 -> (modrm & 0xc7) === 0x05)
      // and (for ET_EXEC) absolute immediate moves materializing `targetVa`.
      for (let off = 0; off < seg.fileSize; off++) {
        const va = seg.vaddr + off;
        if (va >= targetVa && va < targetEnd) continue;
        const b0 = elfBytes[seg.fileOffset + off] as number;
        if (off + 7 <= seg.fileSize && (b0 & 0xf8) === 0x48 && elfBytes[seg.fileOffset + off + 1] === 0x8d) {
          const modrm = elfBytes[seg.fileOffset + off + 2] as number;
          if ((modrm & 0xc7) === 0x05) {
            const disp = readI32LE(elfBytes, seg.fileOffset + off + 3);
            if (va + 7 + disp === targetVa) {
              pushRef({
                kind: "pcrel-lea",
                vaddr: formatHexVa(va),
                detail: `lea reg, [rip + ${String(disp)}] computes target address ${formatHexVa(targetVa)}`,
              });
            }
          }
        }
        // In ET_EXEC fixed-address x86-64 binaries, code may also materialize `targetVa` via
        // absolute immediate moves (`mov r32, imm32` = b8..bf, `mov r64, imm64` = 48/49 b8..bf).
        if (parsed.elfType === "ET_EXEC") {
          if (b0 >= 0xb8 && b0 <= 0xbf && off + 5 <= seg.fileSize) {
            const imm32 = readU32LE(elfBytes, seg.fileOffset + off + 1);
            if (imm32 === targetVa) {
              pushRef({
                kind: "abs-imm-addr",
                vaddr: formatHexVa(va),
                detail: `mov r32, ${formatHexVa(targetVa)} materializes absolute ET_EXEC address`,
              });
            }
          } else if (
            (b0 === 0x48 || b0 === 0x49) &&
            off + 10 <= seg.fileSize &&
            (elfBytes[seg.fileOffset + off + 1] as number) >= 0xb8 &&
            (elfBytes[seg.fileOffset + off + 1] as number) <= 0xbf
          ) {
            const imm64 = readU64SafeLE(elfBytes, seg.fileOffset + off + 2);
            if (imm64 === targetVa) {
              pushRef({
                kind: "abs-imm-addr",
                vaddr: formatHexVa(va),
                detail: `mov r64, ${formatHexVa(targetVa)} materializes absolute ET_EXEC address`,
              });
            }
          }
        }
      }
    }
  }

  // 5. In ET_EXEC fixed-address binaries, static function-pointer tables (including unaligned
  //    packed struct fields) in non-executable PT_LOAD segments (.rodata/.data) hold raw 64-bit
  //    VAs with no dynamic relocations. Scan every byte offset bounded by MAX_SIBLING_SCAN_BYTES.
  if (parsed.elfType === "ET_EXEC") {
    const ePhoffHdr = readU64SafeLE(elfBytes, 32) ?? 0;
    const ePhnumHdr = readU16LE(elfBytes, 56);
    const phtEnd = ePhoffHdr + ePhnumHdr * 56;
    const targetLo = targetVa >>> 0;
    const targetHi = Math.floor(targetVa / 4294967296) >>> 0;
    const tb0 = targetLo & 0xff;
    const tb1 = (targetLo >>> 8) & 0xff;
    let dataScanned = 0;
    for (let si = 0; si < parsed.loadSegments.length; si++) {
      const seg = parsed.loadSegments[si] as LoadSegment;
      if ((seg.flags & 1) !== 0 || seg.fileSize < 8) continue;
      if (seg.fileOffset < 0 || seg.fileOffset + seg.fileSize > elfBytes.length) continue;
      dataScanned += seg.fileSize;
      if (dataScanned > MAX_SIBLING_SCAN_BYTES) {
        return {
          ok: false,
          code: "call-site-scan-limit",
          message: `ET_EXEC data-pointer audit exceeded ${String(MAX_SIBLING_SCAN_BYTES)} bytes`,
        };
      }
      for (let off = 0; off + 8 <= seg.fileSize; off++) {
        const foff = seg.fileOffset + off;
        // Skip ELF header and program header table bytes when mapped by a PF_R segment at offset 0.
        if (foff < 64 || (foff >= ePhoffHdr && foff < phtEnd)) continue;
        if (elfBytes[foff] !== tb0 || elfBytes[foff + 1] !== tb1) continue;
        if (readU32LE(elfBytes, foff) === targetLo && readU32LE(elfBytes, foff + 4) === targetHi) {
          const aligned = ((seg.vaddr + off) & 7) === 0;
          pushRef({
            kind: "abs-data-ptr",
            vaddr: formatHexVa(seg.vaddr + off),
            detail: aligned
              ? `ET_EXEC static 64-bit data slot holds target address ${formatHexVa(targetVa)}`
              : `ET_EXEC unaligned static 64-bit data slot holds target address ${formatHexVa(targetVa)}`,
          });
          if (refs.length >= MAX_ADDRESS_TAKEN_REFS) break;
        }
      }
      if (refs.length >= MAX_ADDRESS_TAKEN_REFS) break;
    }
  }

  return { ok: true, refs };
}

function encodeX64Rel32Branch(opcode: 0xe8 | 0xe9, rel32: number): number[] {
  return [
    opcode,
    rel32 & 0xff,
    (rel32 >>> 8) & 0xff,
    (rel32 >>> 16) & 0xff,
    (rel32 >>> 24) & 0xff,
  ];
}

function encodeArm64Imm26Branch(isCall: boolean, deltaBytes: number): number[] {
  const imm26 = ((deltaBytes / 4) | 0) & 0x03ffffff;
  const word = ((isCall ? 0x94000000 : 0x14000000) | imm26) >>> 0;
  return [
    word & 0xff,
    (word >>> 8) & 0xff,
    (word >>> 16) & 0xff,
    (word >>> 24) & 0xff,
  ];
}

/**
 * Enumerates every direct incoming call/tail-jump targeting `targetVa` across all executable
 * `PT_LOAD` segments (strictly outside `[targetVa, targetEnd)`), verifying displacement range,
 * relocation non-overlap, `PT_GNU_RELRO` non-overlap, and `PT_LOAD` file-mapping exclusivity.
 */
export function enumerateDirectCallSites(
  elfBytes: Uint8Array,
  parsed: ParsedForeignElf,
  arch: ArchDescriptor,
  layout: Elf64NewSegmentLayout,
  targetVa: number,
  targetEnd: number,
  fastVa: number,
): { ok: true; sites: DirectCallSite[] } | { ok: false; code: string; message: string } {
  const relocRes = collectRelocTargetVaRanges(elfBytes);
  if (relocRes.ok === false) return relocRes;
  const relocRanges = relocRes.ranges;

  const sites: DirectCallSite[] = [];
  const seenSiteOffsets = new Set<number>();

  const registerSite = (
    kind: "call" | "jmp" | "bl" | "b",
    siteVa: number,
    siteFileOffset: number,
    length: number,
    expectedBytes: number[],
  ): { ok: true } | { ok: false; code: string; message: string } => {
    if (seenSiteOffsets.has(siteFileOffset)) return { ok: true };
    if (sites.length >= MAX_CALL_SITES) {
      return { ok: false, code: "call-site-limit", message: `direct call-site count exceeds ${String(MAX_CALL_SITES)}` };
    }
    if (overlapsAnyRange(siteVa, siteVa + length, relocRanges)) {
      return { ok: false, code: "reloc-overlap", message: `call site at ${formatHexVa(siteVa)} overlaps a dynamic relocation` };
    }
    if (
      overlapsAnyRange(siteFileOffset, siteFileOffset + length, layout.relroFileRanges) ||
      overlapsAnyRange(siteVa, siteVa + length, layout.relroVaRanges)
    ) {
      return { ok: false, code: "elf-relro-or-nx-violated", message: `call site at ${formatHexVa(siteVa)} overlaps PT_GNU_RELRO` };
    }
    const excl = checkSpliceFileMappingExclusivity(
      parsed.loadSegments,
      siteFileOffset,
      length,
      siteVa,
      `call_site_${formatHexVa(siteVa)}`,
    );
    if (excl.ok === false) {
      return { ok: false, code: excl.code, message: excl.message };
    }

    let newBytes: number[];
    if (arch.id === "linux-aarch64") {
      const delta = fastVa - siteVa;
      if (delta % 4 !== 0 || delta < -0x08000000 || delta > 0x07fffffc) {
        return {
          ok: false,
          code: "elf-arm64-branch-out-of-range",
          message: `AArch64 call site at ${formatHexVa(siteVa)} cannot reach fast_va ${formatHexVa(fastVa)} (delta ${String(delta)} exceeds +-128 MiB)`,
        };
      }
      newBytes = encodeArm64Imm26Branch(kind === "bl", delta);
    } else {
      const newDisp = fastVa - (siteVa + 5);
      if (newDisp < -0x80000000 || newDisp > 0x7fffffff) {
        return {
          ok: false,
          code: "call-site-out-of-range",
          message: `x86-64 call site at ${formatHexVa(siteVa)} cannot reach fast_va ${formatHexVa(fastVa)} (rel32 ${String(newDisp)} out of range)`,
        };
      }
      newBytes = encodeX64Rel32Branch(kind === "call" ? 0xe8 : 0xe9, newDisp);
    }

    seenSiteOffsets.add(siteFileOffset);
    sites.push({
      label: `call_site_${formatHexVa(siteVa)}`,
      kind,
      fileOffset: siteFileOffset,
      vaddr: siteVa,
      length,
      expectedBytes,
      newBytes,
    });
    return { ok: true };
  };

  let auditWork = 0;
  const chargeAuditWork = (steps: number = 1): boolean => {
    auditWork += steps;
    return auditWork <= MAX_CALLSITE_AUDIT_WORK;
  };
  const auditBudgetErr = (): { ok: false; code: string; message: string } => ({
    ok: false,
    code: "call-site-scan-limit",
    message: `call-site audit exceeded ${String(MAX_CALLSITE_AUDIT_WORK)} work steps`,
  });

  const execLoads: LoadSegment[] = [];
  for (let si = 0; si < parsed.loadSegments.length; si++) {
    const seg = parsed.loadSegments[si] as LoadSegment;
    if ((seg.flags & 1) !== 0 && seg.fileSize > 0) {
      execLoads.push(seg);
    }
  }
  execLoads.sort((a, b) => a.vaddr - b.vaddr);

  const findExecLoadContaining = (va: number, size: number): LoadSegment | null => {
    let lo = 0;
    let hi = execLoads.length - 1;
    while (lo <= hi) {
      if (!chargeAuditWork(1)) return null;
      const mid = (lo + hi) >>> 1;
      const seg = execLoads[mid]!;
      if (va < seg.vaddr) {
        hi = mid - 1;
      } else if (va >= seg.vaddr + seg.fileSize) {
        lo = mid + 1;
      } else {
        return va + size <= seg.vaddr + seg.fileSize ? seg : null;
      }
    }
    return null;
  };

  const mergeSortedIntervals = (
    raw: { start: number; end: number }[],
  ): { start: number; end: number }[] => {
    if (raw.length === 0) return [];
    raw.sort((a, b) => a.start - b.start || a.end - b.end);
    const merged: { start: number; end: number }[] = [{ start: raw[0]!.start, end: raw[0]!.end }];
    for (let i = 1; i < raw.length; i++) {
      const cur = raw[i]!;
      const last = merged[merged.length - 1]!;
      if (cur.start <= last.end) {
        if (cur.end > last.end) last.end = cur.end;
      } else {
        merged.push({ start: cur.start, end: cur.end });
      }
    }
    return merged;
  };

  const firstMergedIntervalEndingAfter = (
    merged: readonly { start: number; end: number }[],
    va: number,
  ): number => {
    let lo = 0;
    let hi = merged.length;
    while (lo < hi) {
      if (!chargeAuditWork(1)) return -2;
      const mid = (lo + hi) >>> 1;
      if (merged[mid]!.end <= va) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return lo;
  };

  if (arch.id === "linux-aarch64") {
    type Arm64MappingSym = { readonly va: number; readonly kind: "x" | "d" };
    type Arm64MappingReadResult =
      | { readonly ok: true; readonly bySection: Map<number, Arm64MappingSym[]> }
      | { readonly ok: false; readonly code: string; readonly message: string };
    const readArm64MappingSymbols = (
      meta: { shoff: number; shnum: number; shentsize: number } | null,
    ): Arm64MappingReadResult => {
      const bySection = new Map<number, Arm64MappingSym[]>();
      if (meta === null) return { ok: true, bySection };
      const SHT_SYMTAB = 2;
      const SHT_STRTAB = 3;
      const SHT_SYMTAB_SHNDX = 18;
      // Pre-index SHT_SYMTAB_SHNDX sections in one O(shnum) pass so many SHT_SYMTAB
      // headers never trigger quadratic section-header scans.
      const shndxBySymtab = new Map<number, { readonly off: number; readonly size: number }>();
      for (let j = 0; j < meta.shnum; j++) {
        const xp = meta.shoff + j * 64;
        if (readU32LE(elfBytes, xp + 4) !== SHT_SYMTAB_SHNDX) continue;
        const link = readU32LE(elfBytes, xp + 40);
        if (shndxBySymtab.has(link)) continue;
        const xo = readU64SafeLE(elfBytes, xp + 24);
        const xs = readU64SafeLE(elfBytes, xp + 32);
        if (xo !== null && xs !== null && xo >= 0 && xs >= 0 && xo + xs <= elfBytes.length) {
          shndxBySymtab.set(link, { off: xo, size: xs });
        }
      }
      const seenSymtabs = new Set<string>();
      const bySectionVa = new Map<number, Map<number, "x" | "d">>();
      let totalScannedEntries = 0;
      let totalMappingSyms = 0;
      for (let i = 0; i < meta.shnum; i++) {
        const p = meta.shoff + i * 64;
        if (readU32LE(elfBytes, p + 4) !== SHT_SYMTAB) continue;
        const symOff = readU64SafeLE(elfBytes, p + 24);
        const symSize = readU64SafeLE(elfBytes, p + 32);
        const strLink = readU32LE(elfBytes, p + 40);
        const symEnt = readU64SafeLE(elfBytes, p + 56);
        if (symOff === null || symSize === null || symOff < 0 || symSize < 0 || symOff + symSize > elfBytes.length) continue;
        if (strLink === 0 || strLink >= meta.shnum) continue;
        const sp = meta.shoff + strLink * 64;
        if (readU32LE(elfBytes, sp + 4) !== SHT_STRTAB) continue;
        const strOff = readU64SafeLE(elfBytes, sp + 24);
        const strSize = readU64SafeLE(elfBytes, sp + 32);
        if (strOff === null || strSize === null || strOff < 0 || strSize < 0 || strOff + strSize > elfBytes.length) continue;
        // Validate sh_entsize and dedupe SHT_SYMTAB tables by every semantic field
        // (offset, size, entsize, linked strtab, extended shndx) so decoy headers cannot shadow real tables.
        if (symSize > 0 && symEnt !== 24) {
          return {
            ok: false,
            code: "elf-malformed",
            message: `SHT_SYMTAB section #${String(i)} has sh_entsize ${String(symEnt ?? -1)}, expected 24`,
          };
        }
        const xndx = shndxBySymtab.get(i) ?? null;
        const xndxOff = xndx !== null ? xndx.off : null;
        const xndxSize = xndx !== null ? xndx.size : 0;
        const ent = 24;
        const tableKey = `${String(symOff)}:${String(symSize)}:${String(ent)}:${String(strOff)}:${String(strSize)}:${String(xndxOff ?? -1)}:${String(xndxSize)}`;
        if (seenSymtabs.has(tableKey)) continue;
        seenSymtabs.add(tableKey);
        const count = Math.floor(symSize / ent);
        totalScannedEntries += count;
        if (totalScannedEntries > MAX_ARM64_MAPPING_SYMS_SCAN) {
          return {
            ok: false,
            code: "call-site-scan-limit",
            message: `AArch64 mapping-symbol scan exceeded ${String(MAX_ARM64_MAPPING_SYMS_SCAN)} symbol entries across SHT_SYMTAB sections`,
          };
        }
        for (let k = 0; k < count; k++) {
          const pos = symOff + k * ent;
          const stInfo = elfBytes[pos + 4] as number;
          // AAELF64 mapping symbols are STB_LOCAL (0) and STT_NOTYPE (0).
          if (stInfo !== 0) continue;
          const stName = readU32LE(elfBytes, pos);
          if (stName + 2 >= strSize) continue;
          const b0 = elfBytes[strOff + stName] as number;
          if (b0 !== 0x24) continue; // '$'
          const b1 = elfBytes[strOff + stName + 1] as number;
          if (b1 !== 0x78 && b1 !== 0x64) continue; // 'x' or 'd'
          const b2 = elfBytes[strOff + stName + 2] as number;
          if (b2 !== 0 && b2 !== 0x2e) continue; // NUL or '.'
          let shndx = readU16LE(elfBytes, pos + 6);
          if (shndx === SHN_XINDEX) {
            if (xndxOff === null || (k + 1) * 4 > xndxSize) continue;
            shndx = readU32LE(elfBytes, xndxOff + k * 4);
          } else if (shndx === 0 || shndx >= SHN_LORESERVE) {
            continue;
          }
          const stVal = readU64SafeLE(elfBytes, pos + 8);
          if (stVal === null) continue;
          totalMappingSyms += 1;
          if (totalMappingSyms > MAX_ARM64_MAPPING_SYMS_TOTAL) {
            return {
              ok: false,
              code: "call-site-scan-limit",
              message: `AArch64 mapping-symbol count exceeded ${String(MAX_ARM64_MAPPING_SYMS_TOTAL)} across SHT_SYMTAB sections`,
            };
          }
          let secMap = bySectionVa.get(shndx);
          if (secMap === undefined) {
            secMap = new Map<number, "x" | "d">();
            bySectionVa.set(shndx, secMap);
          }
          // If multiple mapping symbols share the exact same VA, keep the last.
          secMap.set(stVal, b1 === 0x78 ? "x" : "d");
        }
      }
      for (const [shndx, secMap] of bySectionVa) {
        const sorted: Arm64MappingSym[] = [];
        for (const [va, kind] of secMap) {
          sorted.push({ va, kind });
        }
        sorted.sort((a, b) => a.va - b.va);
        bySection.set(shndx, sorted);
      }
      return { ok: true, bySection };
    };

    const arm64MappingKindAt = (maps: readonly Arm64MappingSym[] | null, va: number): "x" | "d" | null => {
      if (maps === null || maps.length === 0) return null;
      let lo = 0;
      let hi = maps.length - 1;
      let ans = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        if (maps[mid]!.va <= va) {
          ans = mid;
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
      return ans >= 0 ? maps[ans]!.kind : null;
    };

    const classifyArm64Word = (
      w: number,
      pc: number,
    ): {
      readonly kind: "b" | "bl" | "cond" | "indirect-br" | "terminate" | "other";
      readonly target: number | null;
      readonly fallsThrough: boolean;
    } => {
      if (((w & 0xfc000000) >>> 0) === 0x14000000) {
        return { kind: "b", target: pc + signExtendBits(w & 0x03ffffff, 26) * 4, fallsThrough: false };
      }
      if (((w & 0xfc000000) >>> 0) === 0x94000000) {
        return { kind: "bl", target: pc + signExtendBits(w & 0x03ffffff, 26) * 4, fallsThrough: true };
      }
      if (((w & 0xff000000) >>> 0) === 0x54000000 || ((w & 0x7e000000) >>> 0) === 0x34000000) {
        return { kind: "cond", target: pc + signExtendBits((w >>> 5) & 0x7ffff, 19) * 4, fallsThrough: true };
      }
      if (((w & 0x7e000000) >>> 0) === 0x36000000) {
        return { kind: "cond", target: pc + signExtendBits((w >>> 5) & 0x3fff, 14) * 4, fallsThrough: true };
      }
      if (((w & 0xfe000000) >>> 0) === 0xd6000000) {
        const opc = (w >>> 21) & 0xf;
        if (opc === 0 || opc === 8) {
          return { kind: "indirect-br", target: null, fallsThrough: false };
        }
        if (opc === 2 || opc === 4 || opc === 5) {
          return { kind: "terminate", target: null, fallsThrough: false };
        }
      }
      if (
        ((w & 0xffe0001f) >>> 0) === 0xd4200000 || // BRK
        ((w & 0xffe0001f) >>> 0) === 0xd4400000 || // HLT
        ((w & 0xffff0000) >>> 0) === 0x00000000    // UDF
      ) {
        return { kind: "terminate", target: null, fallsThrough: false };
      }
      return { kind: "other", target: null, fallsThrough: true };
    };

    type Arm64PtrBinding = {
      readonly reg: number;
      readonly va: number;
      readonly isPageOnly: boolean;
    };

    const arm64SingleLoadBytes = (size: number, v: number, opc: number): number => {
      if (v === 0) {
        if (opc === 1) return 1 << size;
        if (opc === 2) return size === 3 ? 0 : (1 << size); // size=3, opc=2 is PRFM
        if (opc === 3) return size === 3 ? 0 : (1 << size);
        return 0;
      }
      if (opc === 1) return 1 << size;
      if (opc === 3 && size === 0) return 16;
      return 0;
    };

    const arm64PtrGet = (state: readonly Arm64PtrBinding[], reg: number): Arm64PtrBinding | null => {
      for (let i = 0; i < state.length; i++) {
        if (state[i]!.reg === reg) return state[i]!;
      }
      return null;
    };

    const arm64PtrSet = (
      state: readonly Arm64PtrBinding[],
      reg: number,
      va: number,
      isPageOnly: boolean,
    ): readonly Arm64PtrBinding[] => {
      if (reg < 0 || reg >= 31) return state;
      const out: Arm64PtrBinding[] = [];
      for (let i = 0; i < state.length; i++) {
        if (state[i]!.reg !== reg) out.push(state[i]!);
      }
      out.push({ reg, va, isPageOnly });
      return out;
    };

    const arm64PtrKill = (state: readonly Arm64PtrBinding[], reg: number): readonly Arm64PtrBinding[] => {
      if (state.length === 0 || reg < 0 || reg >= 31) return state;
      let found = false;
      for (let i = 0; i < state.length; i++) {
        if (state[i]!.reg === reg) {
          found = true;
          break;
        }
      }
      if (!found) return state;
      const out: Arm64PtrBinding[] = [];
      for (let i = 0; i < state.length; i++) {
        if (state[i]!.reg !== reg) out.push(state[i]!);
      }
      return out;
    };

    const arm64PtrKillCallerSaved = (state: readonly Arm64PtrBinding[]): readonly Arm64PtrBinding[] => {
      if (state.length === 0) return state;
      const out: Arm64PtrBinding[] = [];
      for (let i = 0; i < state.length; i++) {
        const e = state[i]!;
        if (e.reg >= 19 && e.reg <= 28) out.push(e);
      }
      return out;
    };

    const stepArm64PtrAndRecordData = (
      w: number,
      pc: number,
      state: readonly Arm64PtrBinding[],
      markDataRange: (addr: number, byteLen: number, readerPc: number) => void,
    ): readonly Arm64PtrBinding[] => {
      // 1. LDR (literal): record PC-relative literal pool word(s) and kill scalar Rt.
      if (((w & 0x3b000000) >>> 0) === 0x18000000) {
        const v = (w >>> 26) & 1;
        const opc = (w >>> 30) & 3;
        const words = v === 1 && opc === 2 ? 4 : opc === 1 ? 2 : v === 0 && opc === 3 ? 0 : 1;
        if (words > 0) {
          const base = pc + signExtendBits((w >>> 5) & 0x7ffff, 19) * 4;
          markDataRange(base, words * 4, pc);
        }
        return v === 0 ? arm64PtrKill(state, w & 31) : state;
      }

      // 2. ADR Xd, #imm21
      if (((w & 0x9f000000) >>> 0) === 0x10000000) {
        const rd = w & 31;
        const immlo = (w >>> 29) & 3;
        const immhi = (w >>> 5) & 0x7ffff;
        const imm21 = signExtendBits((immhi << 2) | immlo, 21);
        return arm64PtrSet(state, rd, pc + imm21, false);
      }

      // 3. ADRP Xd, #page
      if (((w & 0x9f000000) >>> 0) === 0x90000000) {
        const rd = w & 31;
        const immlo = (w >>> 29) & 3;
        const immhi = (w >>> 5) & 0x7ffff;
        const imm21 = signExtendBits((immhi << 2) | immlo, 21);
        const pageBase = Math.floor(pc / 4096) * 4096 + imm21 * 4096;
        return arm64PtrSet(state, rd, pageBase, true);
      }

      if (state.length === 0) return state;

      // 4. ADD/SUB (64-bit immediate)
      if (((w & 0xdf800000) >>> 0) === 0x91000000 || ((w & 0xdf800000) >>> 0) === 0xd1000000) {
        const isSub = ((w >>> 30) & 1) === 1;
        const sh = (w >>> 22) & 1;
        const imm12 = (w >>> 10) & 0xfff;
        const delta = (sh === 1 ? imm12 * 4096 : imm12) * (isSub ? -1 : 1);
        const rn = (w >>> 5) & 31;
        const rd = w & 31;
        const src = arm64PtrGet(state, rn);
        if (src !== null) {
          return arm64PtrSet(state, rd, src.va + delta, false);
        }
        return arm64PtrKill(state, rd);
      }

      // 5. MOV Xd, Xm (`ORR Xd, XZR, Xm`)
      if (((w & 0xffe0ffe0) >>> 0) === 0xaa0003e0) {
        const rm = (w >>> 16) & 31;
        const rd = w & 31;
        const src = arm64PtrGet(state, rm);
        if (src !== null) {
          return arm64PtrSet(state, rd, src.va, src.isPageOnly);
        }
        return arm64PtrKill(state, rd);
      }

      // 6. ADD (64-bit shifted/extended register): preserve non-page-only pool base pointer
      if (((w & 0xdf000000) >>> 0) === 0x8b000000) {
        const rn = (w >>> 5) & 31;
        const rm = (w >>> 16) & 31;
        const rd = w & 31;
        const srcN = arm64PtrGet(state, rn);
        const srcM = arm64PtrGet(state, rm);
        if (srcN !== null && !srcN.isPageOnly) {
          return arm64PtrSet(state, rd, srcN.va, false);
        }
        if (srcM !== null && !srcM.isPageOnly) {
          return arm64PtrSet(state, rd, srcM.va, false);
        }
        return arm64PtrKill(state, rd);
      }

      // 7. Unsigned-offset load/store: LDR/STR [Xn, #uimm]
      if (((w & 0x3b000000) >>> 0) === 0x39000000) {
        const size = (w >>> 30) & 3;
        const v = (w >>> 26) & 1;
        const opc = (w >>> 22) & 3;
        const width = arm64SingleLoadBytes(size, v, opc);
        const rn = (w >>> 5) & 31;
        const rt = w & 31;
        if (width > 0) {
          const base = arm64PtrGet(state, rn);
          if (base !== null) {
            const imm12 = (w >>> 10) & 0xfff;
            markDataRange(base.va + imm12 * width, width, pc);
          }
          return v === 0 ? arm64PtrKill(state, rt) : state;
        }
        return state;
      }

      // 8. Unscaled / pre-index / post-index load/store: LDUR / LDR [Xn, #simm9]! / LDR [Xn], #simm9
      if (((w & 0x3b200000) >>> 0) === 0x38000000) {
        const size = (w >>> 30) & 3;
        const v = (w >>> 26) & 1;
        const opc = (w >>> 22) & 3;
        const mode = (w >>> 10) & 3;
        const simm9 = signExtendBits((w >>> 12) & 0x1ff, 9);
        const rn = (w >>> 5) & 31;
        const rt = w & 31;
        const width = arm64SingleLoadBytes(size, v, opc);
        const base = arm64PtrGet(state, rn);
        let next = state;
        if (width > 0 && base !== null) {
          const addr = mode === 1 ? base.va : base.va + simm9;
          markDataRange(addr, width, pc);
        }
        if ((mode === 1 || mode === 3) && base !== null) {
          next = arm64PtrSet(next, rn, base.va + simm9, false);
        }
        if (width > 0 && v === 0) {
          next = arm64PtrKill(next, rt);
        }
        return next;
      }

      // 9. Register-offset load/store: LDR/STR Rt, [Xn, Xm/Wm, ...]
      if (((w & 0x3b200c00) >>> 0) === 0x38200800) {
        const size = (w >>> 30) & 3;
        const v = (w >>> 26) & 1;
        const opc = (w >>> 22) & 3;
        const width = arm64SingleLoadBytes(size, v, opc);
        const rn = (w >>> 5) & 31;
        const rm = (w >>> 16) & 31;
        const rt = w & 31;
        if (width > 0) {
          const baseN = arm64PtrGet(state, rn);
          const baseM = arm64PtrGet(state, rm);
          if (baseN !== null && !baseN.isPageOnly) {
            markDataRange(baseN.va, width, pc);
          } else if (baseM !== null && !baseM.isPageOnly) {
            markDataRange(baseM.va, width, pc);
          }
          return v === 0 ? arm64PtrKill(state, rt) : state;
        }
        return state;
      }

      // 10. Load/store pair: LDP / LDPSW / LDNP / STP / STNP
      if (((w & 0x3a000000) >>> 0) === 0x28000000) {
        const isLoad = ((w >>> 22) & 1) === 1;
        const opc = (w >>> 30) & 3;
        const v = (w >>> 26) & 1;
        const mode = (w >>> 23) & 3;
        const simm7 = signExtendBits((w >>> 15) & 0x7f, 7);
        const rn = (w >>> 5) & 31;
        const rt = w & 31;
        const rt2 = (w >>> 10) & 31;
        const elemBytes = v === 0 ? (opc === 2 ? 8 : opc <= 1 ? 4 : 0) : (opc <= 2 ? (4 << opc) : 0);
        const base = arm64PtrGet(state, rn);
        let next = state;
        if (elemBytes > 0) {
          const delta = simm7 * elemBytes;
          if (isLoad && base !== null) {
            const addr = mode === 1 ? base.va : base.va + delta;
            markDataRange(addr, elemBytes * 2, pc);
          }
          if ((mode === 1 || mode === 3) && base !== null) {
            next = arm64PtrSet(next, rn, base.va + delta, false);
          }
        }
        if (isLoad && v === 0) {
          next = arm64PtrKill(arm64PtrKill(next, rt), rt2);
        }
        return next;
      }

      // 11. Load-acquire / load-exclusive: LDAR / LDXR / LDAXR / LDAXP
      if (((w & 0x3f400000) >>> 0) === 0x08400000) {
        const size = (w >>> 30) & 3;
        const isPair = ((w >>> 21) & 1) === 1 && ((w >>> 23) & 1) === 0;
        const width = (1 << size) * (isPair ? 2 : 1);
        const rn = (w >>> 5) & 31;
        const rt = w & 31;
        const rt2 = (w >>> 10) & 31;
        const base = arm64PtrGet(state, rn);
        if (base !== null && !base.isPageOnly) {
          markDataRange(base.va, width, pc);
        }
        let next = arm64PtrKill(state, rt);
        if (isPair) next = arm64PtrKill(next, rt2);
        return next;
      }

      // 12. Advanced SIMD structure loads (`LD1`/`LD1R`/`LD2`/`LD3`/`LD4`)
      if (((w & 0xbf400000) >>> 0) === 0x0c400000 || ((w & 0xbf400000) >>> 0) === 0x0d400000) {
        const rn = (w >>> 5) & 31;
        const base = arm64PtrGet(state, rn);
        if (base !== null && !base.isPageOnly) {
          const width = ((w >>> 30) & 1) === 1 ? 16 : 8;
          markDataRange(base.va, width, pc);
        }
        return state;
      }

      // 13. BL clobbers caller-saved registers x0..x18; other branches & hints preserve pointers.
      if (((w & 0xfc000000) >>> 0) === 0x94000000) {
        return arm64PtrKillCallerSaved(state);
      }
      if (
        ((w & 0x1c000000) >>> 0) === 0x14000000 || // B / B.cond / CBZ / CBNZ / TBZ / TBNZ / RET / BR
        ((w & 0xffc00000) >>> 0) === 0xd5000000    // NOP / BTI / hints / barriers
      ) {
        return state;
      }

      // Conservative fallback: clobber Rd (bits 4:0) if it is a tracked GPR.
      return arm64PtrKill(state, w & 31);
    };

    // Only scan verified executable code ranges (SHF_ALLOC | SHF_EXECINSTR sections inside
    // executable PT_LOAD segments when section headers exist), NEVER read-only data sections
    // (`.rodata`, `.eh_frame`, ELF headers) merged into an RX PT_LOAD segment!
    const execCodeRanges: {
      readonly vaddr: number;
      readonly fileOffset: number;
      readonly size: number;
      readonly shndx: number | null;
    }[] = [];
    const secMeta = readSectionTableMeta(elfBytes);
    const mappingRes = readArm64MappingSymbols(secMeta);
    if (mappingRes.ok === false) {
      return { ok: false, code: mappingRes.code, message: mappingRes.message };
    }
    const mappingBySection = mappingRes.bySection;
    if (secMeta !== null) {
      for (let i = 0; i < secMeta.shnum; i++) {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        const p = secMeta.shoff + i * 64;
        const shType = readU32LE(elfBytes, p + 4);
        const shFlags = readU64SafeLE(elfBytes, p + 8);
        const shAddr = readU64SafeLE(elfBytes, p + 16);
        const shOff = readU64SafeLE(elfBytes, p + 24);
        const shSize = readU64SafeLE(elfBytes, p + 32);
        if (shType !== 1 || shFlags === null || shAddr === null || shOff === null || shSize === null) continue;
        if ((shFlags & 0x6) !== 0x6 || shSize <= 0) continue; // SHF_ALLOC | SHF_EXECINSTR
        if (shOff < 0 || shOff + shSize > elfBytes.length) {
          return { ok: false, code: "call-site-scan-truncated", message: `executable section #${String(i)} exceeds file size` };
        }
        // Confirm section lies inside an executable PT_LOAD segment at matching fileOffset.
        const seg = findExecLoadContaining(shAddr, shSize);
        if (auditWork > MAX_CALLSITE_AUDIT_WORK) return auditBudgetErr();
        if (seg !== null) {
          const mappedOff = seg.fileOffset + (shAddr - seg.vaddr);
          if (mappedOff === shOff) {
            execCodeRanges.push({ vaddr: shAddr, fileOffset: shOff, size: shSize, shndx: i });
          }
        }
      }
    } else {
      for (let si = 0; si < execLoads.length; si++) {
        const seg = execLoads[si]!;
        if (seg.fileOffset < 0 || seg.fileOffset + seg.fileSize > elfBytes.length) {
          return { ok: false, code: "call-site-scan-truncated", message: `executable PT_LOAD #${String(si)} exceeds file size` };
        }
        execCodeRanges.push({ vaddr: seg.vaddr, fileOffset: seg.fileOffset, size: seg.fileSize, shndx: null });
      }
    }

    execCodeRanges.sort((a, b) => a.vaddr - b.vaddr);
    const execRangePrefixMaxEnd = new Array<number>(execCodeRanges.length);
    let runningExecMaxEnd = 0;
    for (let r = 0; r < execCodeRanges.length; r++) {
      const er = execCodeRanges[r]!;
      const end = er.vaddr + er.size;
      if (end > runningExecMaxEnd) runningExecMaxEnd = end;
      execRangePrefixMaxEnd[r] = runningExecMaxEnd;
    }

    const firstExecRangeEndingAfter = (va: number): number => {
      let lo = 0;
      let hi = execRangePrefixMaxEnd.length;
      while (lo < hi) {
        if (!chargeAuditWork(1)) return -2;
        const mid = (lo + hi) >>> 1;
        if ((execRangePrefixMaxEnd[mid] as number) <= va) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      return lo;
    };

    const inExecCodeRange = (
      va: number,
      size: number,
      hintRangeIdx: number = -1,
    ):
      | { readonly ok: true; readonly match: { readonly rangeIdx: number; readonly fileOffset: number; readonly shndx: number | null } | null }
      | { readonly ok: false; readonly code: string; readonly message: string } => {
      if (hintRangeIdx >= 0 && hintRangeIdx < execCodeRanges.length) {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        const er = execCodeRanges[hintRangeIdx]!;
        if (va >= er.vaddr && va + size <= er.vaddr + er.size) {
          return {
            ok: true,
            match: { rangeIdx: hintRangeIdx, fileOffset: er.fileOffset + (va - er.vaddr), shndx: er.shndx },
          };
        }
      }
      const startIdx = firstExecRangeEndingAfter(va);
      if (startIdx === -2) return auditBudgetErr();
      for (let r = startIdx; r < execCodeRanges.length; r++) {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        const er = execCodeRanges[r]!;
        if (va < er.vaddr) break; // execCodeRanges is sorted ascending by vaddr
        if (va + size <= er.vaddr + er.size) {
          return {
            ok: true,
            match: { rangeIdx: r, fileOffset: er.fileOffset + (va - er.vaddr), shndx: er.shndx },
          };
        }
      }
      return { ok: true, match: null };
    };

    const rawArmExecSyms: {
      readonly sym: ElfSymbolEntry;
      readonly fileOffset: number;
      readonly shndx: number | null;
    }[] = [];
    for (let i = 0; i < parsed.symbols.length; i++) {
      const s = parsed.symbols[i] as ElfSymbolEntry;
      if (s.vaddr === targetVa || s.size <= 0) continue;
      const mappedRes = inExecCodeRange(s.vaddr, s.size);
      if (mappedRes.ok === false) return mappedRes;
      if (mappedRes.match !== null) {
        rawArmExecSyms.push({ sym: s, fileOffset: mappedRes.match.fileOffset, shndx: mappedRes.match.shndx });
      }
    }
    rawArmExecSyms.sort((a, b) => a.sym.vaddr - b.sym.vaddr);

    const armCovered: { start: number; end: number }[] = [{ start: targetVa, end: targetEnd }];
    const seenArmSpan = new Set<string>();
    const armExecSyms: {
      readonly sym: ElfSymbolEntry;
      readonly fileOffset: number;
      readonly shndx: number | null;
    }[] = [];
    let scannedBytes = 0;

    for (let i = 0; i < rawArmExecSyms.length; i++) {
      const e = rawArmExecSyms[i]!;
      const s = e.sym;
      const key = String(s.vaddr) + ":" + String(e.fileOffset) + ":" + String(s.size) + ":" + String(e.shndx ?? -1);
      if (seenArmSpan.has(key)) continue;
      seenArmSpan.add(key);
      if ((s.vaddr & 3) !== 0) {
        return {
          ok: false,
          code: "call-site-unaligned-arm64",
          message: `AArch64 function symbol "${s.name}" at ${formatHexVa(s.vaddr)} is not 4-byte aligned`,
        };
      }
      scannedBytes += s.size;
      if (scannedBytes > MAX_SIBLING_SCAN_BYTES) {
        return { ok: false, code: "call-site-scan-limit", message: `call-site scan exceeded ${String(MAX_SIBLING_SCAN_BYTES)} bytes` };
      }
      armCovered.push({ start: s.vaddr, end: s.vaddr + s.size });
      armExecSyms.push(e);
    }

    // Decode ONLY reachable AArch64 instructions starting from each function entry (and honor
    // ELF `$x`/`$d` mapping symbols when present) so inline literal pools inside `STT_FUNC`
    // spans are skipped as data and never rewritten as branch/call sites!
    const visitedPerSym: Uint8Array[] = [];
    const ptrVisitCountPerSym: Uint8Array[] = [];
    const sawIndirectBr = new Uint8Array(armExecSyms.length);
    const literalDataVas = new Set<number>();

    const markDataRange = (addr: number, byteLen: number, _readerPc: number): void => {
      if (byteLen <= 0 || !Number.isSafeInteger(addr) || addr < 0) return;
      const startWord = Math.floor(addr / 4) * 4;
      const endWord = Math.floor((addr + byteLen - 1) / 4) * 4;
      for (let wVa = startWord; wVa <= endWord; wVa += 4) {
        if (!chargeAuditWork(1)) return;
        literalDataVas.add(wVa);
      }
    };

    const symPrefixMaxEnd = new Array<number>(armExecSyms.length);
    let runningMaxEnd = 0;
    for (let i = 0; i < armExecSyms.length; i++) {
      const s = armExecSyms[i]!.sym;
      const nWords = Math.floor(s.size / 4);
      visitedPerSym.push(new Uint8Array(nWords));
      ptrVisitCountPerSym.push(new Uint8Array(nWords));
      const end = s.vaddr + s.size;
      if (end > runningMaxEnd) runningMaxEnd = end;
      symPrefixMaxEnd[i] = runningMaxEnd;
    }

    const firstSymEndingAfter = (va: number): number => {
      let lo = 0;
      let hi = symPrefixMaxEnd.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if ((symPrefixMaxEnd[mid] as number) <= va) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      return lo;
    };

    const lowerBoundNum = (arr: readonly number[], target: number): number => {
      let lo = 0;
      let hi = arr.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if ((arr[mid] as number) < target) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      return lo;
    };

    const findSymContaining = (va: number): number => {
      for (let i = firstSymEndingAfter(va); i < armExecSyms.length; i++) {
        if (!chargeAuditWork(1)) return -2;
        const s = armExecSyms[i]!.sym;
        if (va < s.vaddr) break; // armExecSyms is sorted ascending by vaddr
        if (va < s.vaddr + s.size) return i;
      }
      return -1;
    };

    type PendingArmDirectSite = {
      readonly kind: "b" | "bl";
      readonly pc: number;
      readonly foff: number;
      readonly exp: number[];
    };
    const pendingDirectSites: PendingArmDirectSite[] = [];
    const pendingCondSiteVas: number[] = [];

    // Seed and traverse EVERY executable STT_FUNC symbol without ever silently excluding a symbol
    // due to literal/data reads. Any code/data overlap discovered at entry or on a reachable path
    // fails closed below with `call-site-ambiguous-data-exec` so real direct calls can never be
    // silently dropped into an incomplete patch and literal-pool constants can never be rewritten.
    const seenDirectPc = new Set<number>();
    const seenCondPc = new Set<number>();
    const visitedGapVas = new Set<number>();
    const gapPtrVisitCount = new Map<number, number>();
    const workSym: number[] = [];
    const workOff: number[] = [];
    const workGapRangeIdx: number[] = [];
    const workPtrs: (readonly Arm64PtrBinding[])[] = [];
    const emptyPtrs: readonly Arm64PtrBinding[] = [];

    const enqueueGapWord = (
      va: number,
      ptrs: readonly Arm64PtrBinding[],
      hintRangeIdx: number = -1,
    ): { ok: true } | { ok: false; code: string; message: string } => {
      if ((va & 3) !== 0) return { ok: true };
      if (va >= targetVa && va < targetEnd) return { ok: true };
      const alreadyVisited = visitedGapVas.has(va);
      if (alreadyVisited && (ptrs.length === 0 || (gapPtrVisitCount.get(va) ?? 0) >= 4)) {
        return { ok: true };
      }
      const mappedRes = inExecCodeRange(va, 4, hintRangeIdx);
      if (mappedRes.ok === false) return mappedRes;
      const mapped = mappedRes.match;
      if (mapped === null) return { ok: true };
      const secMaps = mapped.shndx !== null ? (mappingBySection.get(mapped.shndx) ?? null) : null;
      if (arm64MappingKindAt(secMaps, va) === "d") {
        return {
          ok: false,
          code: "call-site-ambiguous-data-exec",
          message: `reachable AArch64 control flow enters $d data region in unsymbolized gap at ${formatHexVa(va)}`,
        };
      }
      if (!alreadyVisited) {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        visitedGapVas.add(va);
        if (ptrs.length > 0) gapPtrVisitCount.set(va, 1);
        workSym.push(-1);
        workOff.push(va);
        workGapRangeIdx.push(mapped.rangeIdx);
        workPtrs.push(ptrs);
      } else {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        gapPtrVisitCount.set(va, (gapPtrVisitCount.get(va) ?? 0) + 1);
        workSym.push(-1);
        workOff.push(va);
        workGapRangeIdx.push(mapped.rangeIdx);
        workPtrs.push(ptrs);
      }
      return { ok: true };
    };

    const enqueueWord = (
      symIdx: number,
      off: number,
      ptrs: readonly Arm64PtrBinding[],
    ): { ok: true } | { ok: false; code: string; message: string } => {
      const e = armExecSyms[symIdx]!;
      const s = e.sym;
      if (off < 0 || off + 4 > s.size || (off & 3) !== 0) return { ok: true };
      const pc = s.vaddr + off;
      if (pc >= targetVa && pc < targetEnd) return { ok: true };
      const secMaps = e.shndx !== null ? (mappingBySection.get(e.shndx) ?? null) : null;
      const mapKind = arm64MappingKindAt(secMaps, pc);
      if (mapKind === "d") {
        return {
          ok: false,
          code: "call-site-ambiguous-data-exec",
          message: `reachable AArch64 control flow inside "${s.name}" enters $d data region at ${formatHexVa(pc)}`,
        };
      }
      const vis = visitedPerSym[symIdx]!;
      const ptrVis = ptrVisitCountPerSym[symIdx]!;
      const wordIdx = off >>> 2;
      if (vis[wordIdx] === 0) {
        vis[wordIdx] = 1;
        if (ptrs.length > 0) ptrVis[wordIdx] = 1;
        workSym.push(symIdx);
        workOff.push(off);
        workGapRangeIdx.push(-1);
        workPtrs.push(ptrs);
      } else if (ptrs.length > 0 && ptrVis[wordIdx]! < 4) {
        ptrVis[wordIdx] = (ptrVis[wordIdx] as number) + 1;
        workSym.push(symIdx);
        workOff.push(off);
        workGapRangeIdx.push(-1);
        workPtrs.push(ptrs);
      }
      return { ok: true };
    };

    for (let i = 0; i < armExecSyms.length; i++) {
      const enq = enqueueWord(i, 0, emptyPtrs);
      if (enq.ok === false) return enq;
    }

    let head = 0;
    while (head < workSym.length) {
      if (!chargeAuditWork(1)) return auditBudgetErr();
      const symIdx = workSym[head]!;
      const off = workOff[head]!;
      const gapRangeIdx = workGapRangeIdx[head]!;
      const ptrs = workPtrs[head]!;
      head++;
      if (symIdx < 0) {
        // Reachable instruction inside an unsymbolized executable gap (cached section range).
        const pc = off;
        if (pc >= targetVa && pc < targetEnd) continue;
        const er = execCodeRanges[gapRangeIdx];
        if (er === undefined) continue;
        const w = readU32LE(elfBytes, er.fileOffset + (pc - er.vaddr));
        const nextPtrs = stepArm64PtrAndRecordData(w, pc, ptrs, markDataRange);
        if (auditWork > MAX_CALLSITE_AUDIT_WORK) return auditBudgetErr();
        const cls = classifyArm64Word(w, pc);
        if (cls.kind === "b" || cls.kind === "bl" || cls.kind === "cond") {
          if (cls.target === targetVa) {
            return {
              ok: false,
              code: "call-site-unsymbolized-caller",
              message: `reachable unsymbolized executable gap at ${formatHexVa(pc)} contains an AArch64 branch/call to ${formatHexVa(targetVa)}; refusing ambiguous retarget`,
            };
          }
          if (cls.target !== null && !(cls.target >= targetVa && cls.target < targetEnd)) {
            const dstIdx = findSymContaining(cls.target);
            if (dstIdx === -2) return auditBudgetErr();
            if (dstIdx >= 0) {
              const enq = enqueueWord(
                dstIdx,
                cls.target - armExecSyms[dstIdx]!.sym.vaddr,
                cls.kind === "cond" ? emptyPtrs : ptrs,
              );
              if (enq.ok === false) return enq;
            } else {
              const enq = enqueueGapWord(
                cls.target,
                cls.kind === "b" ? nextPtrs : cls.kind === "cond" ? nextPtrs : ptrs,
                gapRangeIdx,
              );
              if (enq.ok === false) return enq;
            }
          }
        }
        if (cls.fallsThrough) {
          const nextVa = pc + 4;
          const nextSymIdx = findSymContaining(nextVa);
          if (nextSymIdx === -2) return auditBudgetErr();
          if (nextSymIdx >= 0) {
            const enq = enqueueWord(nextSymIdx, nextVa - armExecSyms[nextSymIdx]!.sym.vaddr, nextPtrs);
            if (enq.ok === false) return enq;
          } else {
            const enq = enqueueGapWord(nextVa, nextPtrs, gapRangeIdx);
            if (enq.ok === false) return enq;
          }
        }
        continue;
      }
      const e = armExecSyms[symIdx]!;
      const s = e.sym;
      const pc = s.vaddr + off;
      if (pc >= targetVa && pc < targetEnd) continue;
      const foff = e.fileOffset + off;
      const w = readU32LE(elfBytes, foff);
      const nextPtrs = stepArm64PtrAndRecordData(w, pc, ptrs, markDataRange);
      if (auditWork > MAX_CALLSITE_AUDIT_WORK) return auditBudgetErr();
      const cls = classifyArm64Word(w, pc);
      if (cls.kind === "b" || cls.kind === "bl") {
        if (cls.target === targetVa) {
          if (!seenDirectPc.has(pc)) {
            seenDirectPc.add(pc);
            const exp = [
              elfBytes[foff] as number,
              elfBytes[foff + 1] as number,
              elfBytes[foff + 2] as number,
              elfBytes[foff + 3] as number,
            ];
            pendingDirectSites.push({ kind: cls.kind, pc, foff, exp });
          }
        } else if (cls.target !== null && !(cls.target >= targetVa && cls.target < targetEnd)) {
          if (cls.target >= s.vaddr && cls.target < s.vaddr + s.size) {
            const enq = enqueueWord(symIdx, cls.target - s.vaddr, cls.kind === "b" ? nextPtrs : ptrs);
            if (enq.ok === false) return enq;
          } else {
            const dstIdx = findSymContaining(cls.target);
            if (dstIdx === -2) return auditBudgetErr();
            if (dstIdx >= 0) {
              const enq = enqueueWord(dstIdx, cls.target - armExecSyms[dstIdx]!.sym.vaddr, ptrs);
              if (enq.ok === false) return enq;
            } else {
              const enq = enqueueGapWord(cls.target, cls.kind === "b" ? nextPtrs : ptrs);
              if (enq.ok === false) return enq;
            }
          }
        }
      } else if (cls.kind === "cond") {
        if (cls.target === targetVa) {
          if (!seenCondPc.has(pc)) {
            seenCondPc.add(pc);
            pendingCondSiteVas.push(pc);
          }
        } else if (cls.target !== null && !(cls.target >= targetVa && cls.target < targetEnd)) {
          if (cls.target >= s.vaddr && cls.target < s.vaddr + s.size) {
            const enq = enqueueWord(symIdx, cls.target - s.vaddr, nextPtrs);
            if (enq.ok === false) return enq;
          } else {
            const dstIdx = findSymContaining(cls.target);
            if (dstIdx === -2) return auditBudgetErr();
            if (dstIdx >= 0) {
              const enq = enqueueWord(dstIdx, cls.target - armExecSyms[dstIdx]!.sym.vaddr, emptyPtrs);
              if (enq.ok === false) return enq;
            } else {
              const enq = enqueueGapWord(cls.target, nextPtrs);
              if (enq.ok === false) return enq;
            }
          }
        }
      } else if (cls.kind === "indirect-br") {
        sawIndirectBr[symIdx] = 1;
      }
      if (cls.fallsThrough && off + 8 <= s.size) {
        const enq = enqueueWord(symIdx, off + 4, nextPtrs);
        if (enq.ok === false) return enq;
      }
    }

    // Fail closed if ANY executable STT_FUNC symbol's reachable control flow (at entry or any
    // non-entry offset) or any reachable unsymbolized executable gap instruction visits a word
    // targeted by a literal/computed-pointer data read, OR if an overlapping sub-symbol sits on
    // unvisited literal-pool bytes inside another symbol. Data reads never silently exclude a
    // symbol or gap or drop direct calls.
    for (const gapVa of visitedGapVas) {
      if (!chargeAuditWork(1)) return auditBudgetErr();
      if (literalDataVas.has(gapVa)) {
        return {
          ok: false,
          code: "call-site-ambiguous-data-exec",
          message: `reachable AArch64 control flow in unsymbolized gap executes literal-read word at ${formatHexVa(gapVa)}`,
        };
      }
    }
    const sortedLiteralVas = Array.from(literalDataVas).sort((a, b) => a - b);
    for (let i = 0; i < armExecSyms.length; i++) {
      if (!chargeAuditWork(1)) return auditBudgetErr();
      if (sortedLiteralVas.length === 0) break;
      const s = armExecSyms[i]!.sym;
      const symLo = s.vaddr;
      const symHi = s.vaddr + s.size;
      const vis = visitedPerSym[i]!;
      let litIdx = lowerBoundNum(sortedLiteralVas, symLo);
      let overlapStart = -1;
      while (litIdx < sortedLiteralVas.length) {
        const dataVa = sortedLiteralVas[litIdx] as number;
        if (dataVa >= symHi) break;
        litIdx++;
        if (!chargeAuditWork(1)) return auditBudgetErr();
        const dataWordIdx = (dataVa - symLo) >>> 2;
        if (dataWordIdx < vis.length && vis[dataWordIdx] !== 0) {
          return {
            ok: false,
            code: "call-site-ambiguous-data-exec",
            message: `reachable AArch64 control flow inside "${s.name}" executes literal-read word at ${formatHexVa(dataVa)}`,
          };
        }
        if (overlapStart < 0) overlapStart = firstSymEndingAfter(symLo);
        for (let j = overlapStart; j < armExecSyms.length; j++) {
          const os = armExecSyms[j]!.sym;
          if (os.vaddr >= symLo) break;
          if (!chargeAuditWork(1)) return auditBudgetErr();
          if (j === i) continue;
          if (symLo < os.vaddr + os.size) {
            const oVis = visitedPerSym[j]!;
            const relWordIdx = (symLo - os.vaddr) >>> 2;
            if (relWordIdx < oVis.length && oVis[relWordIdx] === 0) {
              return {
                ok: false,
                code: "call-site-ambiguous-data-exec",
                message: `overlapping AArch64 symbol "${s.name}" at ${formatHexVa(symLo)} sits on unvisited literal-pool bytes inside "${os.name}"`,
              };
            }
          }
        }
      }
    }

    // Register every reachable call site (never silently skipping any discovered call site).
    for (let i = 0; i < pendingDirectSites.length; i++) {
      const ps = pendingDirectSites[i]!;
      if (literalDataVas.has(ps.pc)) {
        return {
          ok: false,
          code: "call-site-ambiguous-data-exec",
          message: `AArch64 call site at ${formatHexVa(ps.pc)} overlaps literal-read data`,
        };
      }
      const reg = registerSite(ps.kind, ps.pc, ps.foff, 4, ps.exp);
      if (reg.ok === false) return reg;
    }
    for (let i = 0; i < pendingCondSiteVas.length; i++) {
      const pc = pendingCondSiteVas[i] as number;
      if (literalDataVas.has(pc)) {
        return {
          ok: false,
          code: "call-site-ambiguous-data-exec",
          message: `AArch64 conditional branch at ${formatHexVa(pc)} overlaps literal-read data`,
        };
      }
      return {
        ok: false,
        code: "call-site-short-branch-unsupported",
        message: `AArch64 conditional branch at ${formatHexVa(pc)} targets ${formatHexVa(targetVa)} and cannot be retargeted to new segment`,
      };
    }

    // Never trust `$x` mapping symbols to approve unvisited words as call sites: only instructions
    // proved reachable by the CFG traversal above may be registered. If a function executed an
    // indirect `br`, fail closed whenever any unvisited word not explicitly marked `$d` encodes a
    // branch to `targetVa` (never letting heuristic literal reads skip potential branch targets).
    for (let i = 0; i < armExecSyms.length; i++) {
      if (!chargeAuditWork(1)) return auditBudgetErr();
      if (sawIndirectBr[i] === 0) continue;
      const e = armExecSyms[i]!;
      const s = e.sym;
      const vis = visitedPerSym[i]!;
      const secMaps = e.shndx !== null ? (mappingBySection.get(e.shndx) ?? null) : null;
      for (let off = 0; off + 4 <= s.size; off += 4) {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        if (vis[off >>> 2] !== 0) continue;
        const pc = s.vaddr + off;
        if (pc >= targetVa && pc < targetEnd) continue;
        if (arm64MappingKindAt(secMaps, pc) === "d") continue;
        const foff = e.fileOffset + off;
        const w = readU32LE(elfBytes, foff);
        const cls = classifyArm64Word(w, pc);
        if ((cls.kind === "b" || cls.kind === "bl" || cls.kind === "cond") && cls.target === targetVa) {
          return {
            ok: false,
            code: "call-site-ambiguous-indirect-cfg",
            message: `AArch64 function "${s.name}" contains an indirect branch leaving unvisited potential call site at ${formatHexVa(pc)} ambiguous`,
          };
        }
      }
    }

    // Fail closed if any unsymbolized gap inside executable code sections contains a branch/call
    // targeting `targetVa` (skipping ONLY words explicitly marked `$d` by AAELF64 mapping symbols;
    // never letting a literal/data read classify an unsymbolized executable gap as data-only).
    // Merge covered symbol intervals once and sweep `execCodeRanges` (sorted by vaddr) together
    // with a moving cursor (binary-searching only on overlapping sections), metering every step.
    const mergedArmCovered = mergeSortedIntervals(armCovered);
    let covIdx = 0;
    let prevErEnd = -1;
    for (let r = 0; r < execCodeRanges.length; r++) {
      if (!chargeAuditWork(1)) return auditBudgetErr();
      const er = execCodeRanges[r]!;
      const erEnd = er.vaddr + er.size;
      const erMaps = er.shndx !== null ? (mappingBySection.get(er.shndx) ?? null) : null;
      let cursor = er.vaddr;
      if (er.vaddr < prevErEnd) {
        covIdx = firstMergedIntervalEndingAfter(mergedArmCovered, cursor);
        if (covIdx === -2) return auditBudgetErr();
      }
      prevErEnd = Math.max(prevErEnd, erEnd);

      const scanArmGap = (gStart: number, gEnd: number): { ok: true } | { ok: false; code: string; message: string } => {
        const gSize = gEnd - gStart;
        if (gSize < 4) return { ok: true };
        scannedBytes += gSize;
        if (scannedBytes > MAX_SIBLING_SCAN_BYTES) {
          return { ok: false, code: "call-site-scan-limit", message: `call-site scan exceeded ${String(MAX_SIBLING_SCAN_BYTES)} bytes` };
        }
        const mis = gStart & 3;
        const firstOff = mis === 0 ? 0 : 4 - mis;
        const baseFoff = er.fileOffset + (gStart - er.vaddr);
        for (let k = firstOff; k + 4 <= gSize; k += 4) {
          if (!chargeAuditWork(1)) return auditBudgetErr();
          const pc = gStart + k;
          if (arm64MappingKindAt(erMaps, pc) === "d") continue;
          const w = readU32LE(elfBytes, baseFoff + k);
          const cls = classifyArm64Word(w, pc);
          if ((cls.kind === "b" || cls.kind === "bl" || cls.kind === "cond") && cls.target === targetVa) {
            return {
              ok: false,
              code: "call-site-unsymbolized-caller",
              message: `unsymbolized executable gap at ${formatHexVa(pc)} contains an AArch64 branch/call to ${formatHexVa(targetVa)}; refusing ambiguous retarget`,
            };
          }
        }
        return { ok: true };
      };

      while (covIdx < mergedArmCovered.length) {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        const iv = mergedArmCovered[covIdx]!;
        if (iv.end <= cursor) {
          covIdx++;
          continue;
        }
        if (iv.start >= erEnd) break;
        if (iv.start > cursor) {
          const gRes = scanArmGap(cursor, Math.min(iv.start, erEnd));
          if (gRes.ok === false) return gRes;
        }
        if (iv.end > cursor) cursor = Math.min(iv.end, erEnd);
        if (iv.end <= erEnd) {
          covIdx++;
        } else {
          break;
        }
      }
      if (cursor < erEnd) {
        const gRes = scanArmGap(cursor, erEnd);
        if (gRes.ok === false) return gRes;
      }
    }
  } else {
    // x86-64: decode every executable sibling symbol instruction-by-instruction so we never
    // mistake an immediate/displacement byte `0xe8`/`0xe9` for a real instruction.
    const execSyms: { sym: ElfSymbolEntry; fileOffset: number; seg: LoadSegment }[] = [];
    for (let i = 0; i < parsed.symbols.length; i++) {
      if (!chargeAuditWork(1)) return auditBudgetErr();
      const s = parsed.symbols[i] as ElfSymbolEntry;
      if (s.vaddr === targetVa || s.size <= 0) continue;
      const seg = findExecLoadContaining(s.vaddr, s.size);
      if (auditWork > MAX_CALLSITE_AUDIT_WORK) return auditBudgetErr();
      if (seg !== null) {
        execSyms.push({ sym: s, fileOffset: seg.fileOffset + (s.vaddr - seg.vaddr), seg });
      }
    }
    execSyms.sort((a, b) => a.sym.vaddr - b.sym.vaddr);

    const covered: { start: number; end: number }[] = [{ start: targetVa, end: targetEnd }];
    const seenSymSpan = new Set<string>();
    let scannedBytes = 0;

    for (let i = 0; i < execSyms.length; i++) {
      const e = execSyms[i]!;
      const s = e.sym;
      const key = String(s.vaddr) + ":" + String(e.fileOffset) + ":" + String(s.size);
      if (seenSymSpan.has(key)) continue;
      seenSymSpan.add(key);
      covered.push({ start: s.vaddr, end: s.vaddr + s.size });

      scannedBytes += s.size;
      if (scannedBytes > MAX_SIBLING_SCAN_BYTES) {
        return { ok: false, code: "call-site-scan-limit", message: `call-site scan exceeded ${String(MAX_SIBLING_SCAN_BYTES)} bytes` };
      }

      const slice: number[] = [];
      for (let k = 0; k < s.size; k++) slice.push(elfBytes[e.fileOffset + k] as number);
      let off = 0;
      while (off < slice.length) {
        const b0 = slice[off] as number;
        if ((b0 === 0xe8 || b0 === 0xe9) && off + 5 <= slice.length) {
          const disp = readI32LE(elfBytes, e.fileOffset + off + 1);
          const siteVa = s.vaddr + off;
          if (siteVa + 5 + disp === targetVa) {
            const exp = [
              slice[off] as number,
              slice[off + 1] as number,
              slice[off + 2] as number,
              slice[off + 3] as number,
              slice[off + 4] as number,
            ];
            const reg = registerSite(b0 === 0xe8 ? "call" : "jmp", siteVa, e.fileOffset + off, 5, exp);
            if (reg.ok === false) return reg;
          }
          off += 5;
          continue;
        }
        // Fail closed on short tail jumps (`eb rel8`), short conditional branches (`70..7f rel8`,
        // `e0..e3 rel8`), or near conditional branches (`0f 80..8f rel32`) targeting `targetVa`
        // (cannot be widened/retargeted safely without leaving direct callers on `orig_va`).
        if ((b0 === 0xeb || (b0 >= 0x70 && b0 <= 0x7f) || (b0 >= 0xe0 && b0 <= 0xe3)) && off + 2 <= slice.length) {
          const raw = slice[off + 1] as number;
          const rel8 = raw >= 128 ? raw - 256 : raw;
          if (s.vaddr + off + 2 + rel8 === targetVa) {
            return {
              ok: false,
              code: "call-site-short-branch-unsupported",
              message: `caller "${s.name}" has a short branch/tail-jump at ${formatHexVa(s.vaddr + off)} targeting ${formatHexVa(targetVa)} that cannot be widened for new-segment retargeting`,
            };
          }
          off += 2;
          continue;
        }
        if (b0 === 0x0f && off + 6 <= slice.length) {
          const b1 = slice[off + 1] as number;
          if (b1 >= 0x80 && b1 <= 0x8f) {
            const disp = readI32LE(elfBytes, e.fileOffset + off + 2);
            if (s.vaddr + off + 6 + disp === targetVa) {
              return {
                ok: false,
                code: "call-site-short-branch-unsupported",
                message: `caller "${s.name}" has a conditional branch at ${formatHexVa(s.vaddr + off)} targeting ${formatHexVa(targetVa)} that is not retargeted in Phase 3.1`,
              };
            }
            off += 6;
            continue;
          }
        }
        const dec = decodeOneX64(slice, off);
        if ("ok" in dec || dec.length <= 0 || off + dec.length > slice.length) {
          // Decoding lost sync inside a sibling function; check if ANY remaining raw branch/call
          // in this symbol targets `targetVa`. If so, fail closed rather than patching blindly.
          for (let k = off; k < slice.length; k++) {
            const rb = slice[k] as number;
            if ((rb === 0xe8 || rb === 0xe9) && k + 5 <= slice.length) {
              const disp = readI32LE(elfBytes, e.fileOffset + k + 1);
              if (s.vaddr + k + 5 + disp === targetVa) {
                return {
                  ok: false,
                  code: "call-site-undecodable-caller",
                  message: `caller "${s.name}" has an undecodable instruction before a call/jmp to target at ${formatHexVa(s.vaddr + k)}; refusing unsafe call-site retarget`,
                };
              }
            } else if ((rb === 0xeb || (rb >= 0x70 && rb <= 0x7f) || (rb >= 0xe0 && rb <= 0xe3)) && k + 2 <= slice.length) {
              const raw = slice[k + 1] as number;
              const rel8 = raw >= 128 ? raw - 256 : raw;
              if (s.vaddr + k + 2 + rel8 === targetVa) {
                return {
                  ok: false,
                  code: "call-site-undecodable-caller",
                  message: `caller "${s.name}" has an undecodable instruction before a short branch to target at ${formatHexVa(s.vaddr + k)}; refusing unsafe call-site retarget`,
                };
              }
            }
          }
          break;
        }
        if (dec.branchTarget !== null && s.vaddr + dec.branchTarget === targetVa) {
          return {
            ok: false,
            code: "call-site-short-branch-unsupported",
            message: `caller "${s.name}" has an unsupported direct branch "${dec.opName}" at ${formatHexVa(s.vaddr + off)} targeting ${formatHexVa(targetVa)}`,
          };
        }
        off += dec.length;
      }
    }

    // Also audit unsymbolized executable gaps: if a raw `e8`/`e9` targets `targetVa`, fail closed
    // (`call-site-unsymbolized-caller`) so stripped callers are never silently missed.
    // Merge covered symbol intervals once and sweep sorted executable `PT_LOAD` segments linearly.
    const mergedCovered = mergeSortedIntervals(covered);
    let covIdx = 0;
    for (let si = 0; si < execLoads.length; si++) {
      if (!chargeAuditWork(1)) return auditBudgetErr();
      const seg = execLoads[si]!;
      let cursor = seg.vaddr;
      const segEnd = seg.vaddr + seg.fileSize;
      const segFileEnd = Math.min(elfBytes.length, seg.fileOffset + seg.fileSize);
      const checkGap = (gStart: number, gEnd: number): { ok: true } | { ok: false; code: string; message: string } => {
        const gSize = gEnd - gStart;
        if (gSize <= 0) return { ok: true };
        scannedBytes += gSize;
        if (scannedBytes > MAX_SIBLING_SCAN_BYTES) {
          return { ok: false, code: "call-site-scan-limit", message: `call-site scan exceeded ${String(MAX_SIBLING_SCAN_BYTES)} bytes` };
        }
        const gOff = seg.fileOffset + (gStart - seg.vaddr);
        for (let k = 0; k < gSize; k++) {
          const pos = gOff + k;
          const rb = elfBytes[pos] as number;
          if ((rb === 0xe8 || rb === 0xe9) && pos + 5 <= segFileEnd) {
            const disp = readI32LE(elfBytes, pos + 1);
            if (gStart + k + 5 + disp === targetVa) {
              return {
                ok: false,
                code: "call-site-unsymbolized-caller",
                message: `unsymbolized executable gap at ${formatHexVa(gStart + k)} contains a direct call/jmp to ${formatHexVa(targetVa)}; refusing ambiguous retarget`,
              };
            }
          } else if ((rb === 0xeb || (rb >= 0x70 && rb <= 0x7f) || (rb >= 0xe0 && rb <= 0xe3)) && pos + 2 <= segFileEnd) {
            const raw = elfBytes[pos + 1] as number;
            const rel8 = raw >= 128 ? raw - 256 : raw;
            if (gStart + k + 2 + rel8 === targetVa) {
              return {
                ok: false,
                code: "call-site-unsymbolized-caller",
                message: `unsymbolized executable gap at ${formatHexVa(gStart + k)} contains a short branch/tail-jump to ${formatHexVa(targetVa)}; refusing ambiguous retarget`,
              };
            }
          } else if (rb === 0x0f && pos + 6 <= segFileEnd) {
            const b1 = elfBytes[pos + 1] as number;
            if (b1 >= 0x80 && b1 <= 0x8f) {
              const disp = readI32LE(elfBytes, pos + 2);
              if (gStart + k + 6 + disp === targetVa) {
                return {
                  ok: false,
                  code: "call-site-unsymbolized-caller",
                  message: `unsymbolized executable gap at ${formatHexVa(gStart + k)} contains a conditional branch to ${formatHexVa(targetVa)}; refusing ambiguous retarget`,
                };
              }
            }
          }
        }
        return { ok: true };
      };
      while (covIdx < mergedCovered.length) {
        if (!chargeAuditWork(1)) return auditBudgetErr();
        const iv = mergedCovered[covIdx]!;
        if (iv.end <= cursor) {
          covIdx++;
          continue;
        }
        if (iv.start >= segEnd) break;
        if (iv.start > cursor) {
          const r = checkGap(cursor, Math.min(iv.start, segEnd));
          if (r.ok === false) return r;
        }
        if (iv.end > cursor) cursor = Math.min(iv.end, segEnd);
        if (iv.end <= segEnd) {
          covIdx++;
        } else {
          break;
        }
      }
      if (cursor < segEnd) {
        const r = checkGap(cursor, segEnd);
        if (r.ok === false) return r;
      }
    }
  }

  if (sites.length === 0) {
    return {
      ok: false,
      code: "no-direct-call-sites",
      message: `no direct call/tail-jump sites targeting "${formatHexVa(targetVa)}" were found for new-segment retargeting`,
    };
  }
  sites.sort((a, b) => a.fileOffset - b.fileOffset);
  return { ok: true, sites };
}

/** Validates a single author-committed `call_site` splice inside `applyNativePatch`. */
export function validateCallSiteSplice(
  elfBytes: Uint8Array,
  arch: ArchDescriptor,
  splice: NativePatchSplice,
  origVa: number,
  fastVa: number,
): { ok: true } | { ok: false; code: string; message: string } {
  const siteVa = parseHexVa(splice.vaddr);
  if (siteVa === null) {
    return { ok: false, code: "manifest-invalid", message: `invalid call_site vaddr "${splice.vaddr}"` };
  }
  const expBytes = hexToBytesStrict(splice.expected_hex);
  const newBytes = hexToBytesStrict(splice.new_hex);
  if (expBytes === null || newBytes === null) {
    return { ok: false, code: "manifest-invalid", message: `invalid hex in call_site "${splice.label}"` };
  }
  if (arch.id === "linux-aarch64") {
    if (splice.length !== 4 || siteVa % 4 !== 0) {
      return { ok: false, code: "call-site-invalid", message: `AArch64 call_site "${splice.label}" must be 4-byte aligned` };
    }
    const expW = readU32LE(new Uint8Array(expBytes), 0);
    const newW = readU32LE(new Uint8Array(newBytes), 0);
    const expIsBl = ((expW & 0xfc000000) >>> 0) === 0x94000000;
    const expIsB = ((expW & 0xfc000000) >>> 0) === 0x14000000;
    const newIsBl = ((newW & 0xfc000000) >>> 0) === 0x94000000;
    const newIsB = ((newW & 0xfc000000) >>> 0) === 0x14000000;
    if ((!expIsBl && !expIsB) || expIsBl !== newIsBl || expIsB !== newIsB) {
      return { ok: false, code: "call-site-invalid", message: `AArch64 call_site "${splice.label}" must preserve bl/b opcode` };
    }
    const expDest = siteVa + signExtendBits(expW & 0x03ffffff, 26) * 4;
    const newDest = siteVa + signExtendBits(newW & 0x03ffffff, 26) * 4;
    if (expDest !== origVa || newDest !== fastVa) {
      return {
        ok: false,
        code: "call-site-target-mismatch",
        message: `AArch64 call_site "${splice.label}" must retarget ${formatHexVa(origVa)} -> ${formatHexVa(fastVa)} (got ${formatHexVa(expDest)} -> ${formatHexVa(newDest)})`,
      };
    }
    return { ok: true };
  }

  if (splice.length !== 5) {
    return { ok: false, code: "call-site-invalid", message: `x86-64 call_site "${splice.label}" must be 5 bytes (call/jmp rel32)` };
  }
  const expOp = expBytes[0] as number;
  const newOp = newBytes[0] as number;
  if ((expOp !== 0xe8 && expOp !== 0xe9) || expOp !== newOp) {
    return { ok: false, code: "call-site-invalid", message: `x86-64 call_site "${splice.label}" must preserve e8/e9 opcode` };
  }
  const expDisp = readI32LE(new Uint8Array(expBytes), 1);
  const newDisp = readI32LE(new Uint8Array(newBytes), 1);
  if (siteVa + 5 + expDisp !== origVa || siteVa + 5 + newDisp !== fastVa) {
    return {
      ok: false,
      code: "call-site-target-mismatch",
      message: `x86-64 call_site "${splice.label}" must retarget ${formatHexVa(origVa)} -> ${formatHexVa(fastVa)}`,
    };
  }
  // Confirm expected bytes match file bytes
  for (let k = 0; k < 5; k++) {
    if (elfBytes[splice.file_offset + k] !== expBytes[k]) {
      return { ok: false, code: "expected-bytes-mismatch", message: `call_site "${splice.label}" expected_hex mismatch` };
    }
  }
  return { ok: true };
}

/**
 * Validates `append_pages` (`pht_ro` + `code_rx`) and `elf_header` splices inside `applyNativePatch`:
 * enforces `.bss` non-overlap (`elf-bss-overlap`), page alignment (`elf-page-size-unsupported`),
 * `W^X`, and exact byte-for-byte match against the deterministic relocated PHT and ELF64 header updates.
 */
export function validateAppendedPagesAndHeaders(
  elfBytes: Uint8Array,
  layout: Elf64NewSegmentLayout,
  splices: readonly NativePatchSplice[],
  appendPages: readonly NativePatchAppendPage[],
  manifestFastVa: number,
): { ok: true; codeRxBytes: number[] } | { ok: false; code: string; message: string } {
  const phtPage = appendPages.find((p) => p.kind === "pht_ro");
  const codePage = appendPages.find((p) => p.kind === "code_rx");
  if (phtPage === undefined || codePage === undefined) {
    return { ok: false, code: "manifest-invalid", message: 'new-segment manifest requires "pht_ro" and "code_rx" append_pages' };
  }

  const phtVa = parseHexVa(phtPage.vaddr);
  const codeVa = parseHexVa(codePage.vaddr);
  if (phtVa === null || codeVa === null) {
    return { ok: false, code: "manifest-invalid", message: "invalid vaddr in append_pages" };
  }

  // Enforce strict `.bss` non-overlap (`elf-bss-overlap`)
  if (phtVa < layout.maxLoadVaddrEnd || codeVa < layout.maxLoadVaddrEnd) {
    return {
      ok: false,
      code: "elf-bss-overlap",
      message: `new-segment vaddr (${formatHexVa(Math.min(phtVa, codeVa))}) overlaps existing PT_LOAD/.bss end (${formatHexVa(layout.maxLoadVaddrEnd)})`,
    };
  }

  // Enforce target page alignment (`0x1000` x86-64, `0x10000` AArch64)
  const pg = layout.pageSize;
  if (
    phtPage.file_offset % pg !== 0 ||
    phtVa % pg !== 0 ||
    codePage.file_offset % pg !== 0 ||
    codeVa % pg !== 0
  ) {
    return {
      ok: false,
      code: "elf-page-size-unsupported",
      message: `new-segment file offsets and vaddrs must be aligned to 0x${pg.toString(16)}`,
    };
  }

  if (
    phtPage.file_offset !== layout.roFileOffset ||
    phtVa !== layout.roVaddr ||
    phtPage.length !== layout.roFileSize ||
    codePage.file_offset !== layout.rxFileOffset ||
    codeVa !== layout.rxVaddr ||
    codeVa !== manifestFastVa
  ) {
    return {
      ok: false,
      code: "new-segment-layout-mismatch",
      message: `append_pages layout does not match canonical relocated PHT (${formatHexVa(layout.roVaddr)}) and fast_va (${formatHexVa(layout.rxVaddr)})`,
    };
  }

  const codeRxBytes = hexToBytesStrict(codePage.hex);
  const phtActualBytes = hexToBytesStrict(phtPage.hex);
  if (codeRxBytes === null || phtActualBytes === null) {
    return { ok: false, code: "manifest-invalid", message: "invalid hex in append_pages" };
  }

  const expectedPht = buildRelocatedPhtBytes(elfBytes, layout, codeRxBytes.length);
  if (!bytesEqual(phtActualBytes, expectedPht)) {
    return {
      ok: false,
      code: "pht-bytes-mismatch",
      message: "committed pht_ro bytes do not match deterministic relocated ELF64 program header table",
    };
  }

  const expectedHdrSplices = buildElfHeaderPhdrSplices(elfBytes, layout);
  const actualHdrSplices = splices.filter((s) => s.kind === "elf_header");
  if (actualHdrSplices.length !== expectedHdrSplices.length) {
    return { ok: false, code: "elf-header-splice-mismatch", message: "expected exactly 2 elf_header splices (e_phoff, e_phnum)" };
  }
  for (let i = 0; i < expectedHdrSplices.length; i++) {
    const exp = expectedHdrSplices[i]!;
    const match = actualHdrSplices.find(
      (s) =>
        s.file_offset === exp.file_offset &&
        s.length === exp.length &&
        s.expected_hex === exp.expected_hex &&
        s.new_hex === exp.new_hex,
    );
    if (match === undefined) {
      return {
        ok: false,
        code: "elf-header-splice-mismatch",
        message: `elf_header splice "${exp.label}" does not match relocated PHT header update`,
      };
    }
  }

  return { ok: true, codeRxBytes };
}

function insnReadsStatusFlags(arch: ArchDescriptor, insn: DecodedInsn): boolean {
  const op = insn.opName.toLowerCase();
  if (
    insn.opClass === "call" ||
    insn.opClass === "call_indirect" ||
    insn.opClass === "jmp_indirect" ||
    insn.opClass === "syscall" ||
    insn.opClass === "unknown"
  ) {
    return true;
  }
  if (arch.id === "linux-aarch64") {
    if (insn.branchKind === "jcc") {
      // `cbz`/`cbnz`/`tbz`/`tbnz` test a GPR bit, NOT NZCV flags!
      if (op === "cbz" || op === "cbnz" || op === "tbz" || op === "tbnz") return false;
      return true;
    }
    return (
      op === "adc" || op === "adcs" || op === "sbc" || op === "sbcs" ||
      op === "ngc" || op === "ngcs" ||
      op === "csel" || op === "csinc" || op === "csinv" || op === "csneg" ||
      op === "cset" || op === "csetm" || op === "cinc" || op === "cinv" || op === "cneg" ||
      op === "ccmp" || op === "ccmn" || op === "fccmp" || op === "fccmpe" ||
      op === "mrs" || op === "rmif"
    );
  }
  // linux-x86_64
  if (insn.branchKind === "jcc") {
    // `jrcxz`/`jecxz`/`jcxz`/`loop` test RCX, NOT RFLAGS (`loope`/`loopne` read ZF!).
    if (op === "jrcxz" || op === "jecxz" || op === "jcxz" || op === "loop") return false;
    return true;
  }
  return (
    op.startsWith("cmov") ||
    op.startsWith("set") ||
    op === "adc" || op === "sbb" || op === "adcx" || op === "adox" ||
    op === "rcl" || op === "rcr" ||
    op === "pushf" || op === "pushfq" || op === "lahf" || op === "cmc" ||
    op === "daa" || op === "das" || op === "aaa" || op === "aas" || op === "into"
  );
}

/**
 * Computes the set of architectural status flags that may be LIVE on entry to `origBytes`
 * (fail-closed: any flag read on a reachable path before being unconditionally overwritten,
 * or preserved to `ret` without being authorized in `clobberAssumption`, or ALL flags if
 * `origBytes` is absent or fails decode).
 */
function computeOrigLiveInFlags(
  arch: ArchDescriptor,
  origBytes: readonly number[] | null,
  clobberAssumption: NativePatchClobberAssumption | null,
): ReadonlySet<string> {
  const allFlags = arch.id === "linux-aarch64" ? ALL_ARM64_FLAGS : ALL_X64_FLAGS;
  const allSet = new Set<string>(allFlags);
  if (origBytes === null || origBytes.length === 0) return allSet;
  const dec = decodeForArch(arch, origBytes);
  if (dec.ok === false || dec.insns.length === 0) return allSet;

  const insns = dec.insns;
  const allMask = (1 << allFlags.length) - 1;
  const flagBit = (f: string): number => {
    const idx = allFlags.indexOf(f);
    return idx >= 0 ? 1 << idx : 0;
  };
  let authorizedMask = 0;
  if (clobberAssumption !== null) {
    const aggToken = arch.id === "linux-aarch64" ? "nzcv" : "rflags";
    for (let i = 0; i < clobberAssumption.extra_clobbers.length; i++) {
      const tok = clobberAssumption.extra_clobbers[i]!;
      if (tok === aggToken) {
        authorizedMask = allMask;
        break;
      }
      authorizedMask |= flagBit(tok);
    }
  }

  const offToIdx = new Map<number, number>();
  const insnKillMask: number[] = new Array<number>(insns.length);
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i]!;
    offToIdx.set(ins.offset, i);
    const killed = extractInsnModifiedFlags(arch, ins, true);
    let m = 0;
    for (let k = 0; k < killed.length; k++) m |= flagBit(killed[k]!);
    insnKillMask[i] = m;
  }

  // Forward must-kill dataflow over `origBytes`: `inKill[i]` = flags unconditionally overwritten
  // along EVERY path from offset 0 before executing `insns[i]`.
  const inKill = new Int32Array(insns.length);
  const visited = new Uint8Array(insns.length);
  for (let i = 0; i < insns.length; i++) inKill[i] = allMask;
  inKill[0] = 0;
  visited[0] = 1;
  const queue: number[] = [0];
  let qHead = 0;
  let liveInMask = 0;
  let sawRet = false;

  while (qHead < queue.length) {
    const idx = queue[qHead] as number;
    qHead += 1;
    const ins = insns[idx]!;
    const curKilled = inKill[idx] as number;
    const notYetKilled = allMask & ~curKilled;

    if (insnReadsStatusFlags(arch, ins)) {
      liveInMask |= notYetKilled;
    }

    const outKill = curKilled | (insnKillMask[idx] as number);
    if (ins.branchKind === "ret" || ins.opClass === "ret") {
      sawRet = true;
      // Any flag neither unconditionally overwritten by `orig` nor explicitly authorized as
      // caller-dead in `clobber_assumption` remains live across the fallback path!
      liveInMask |= (allMask & ~outKill) & ~authorizedMask;
      continue;
    }

    const pushEdge = (nextIdx: number): void => {
      if (nextIdx < 0 || nextIdx >= insns.length) {
        liveInMask |= allMask;
        return;
      }
      if (visited[nextIdx] === 0) {
        visited[nextIdx] = 1;
        inKill[nextIdx] = outKill;
        queue.push(nextIdx);
      } else {
        const merged = (inKill[nextIdx] as number) & outKill;
        if (merged !== inKill[nextIdx]) {
          inKill[nextIdx] = merged;
          queue.push(nextIdx);
        }
      }
    };

    if (ins.branchKind === "jmp") {
      if (ins.branchTarget !== null) {
        const t = offToIdx.get(ins.branchTarget);
        if (t !== undefined) pushEdge(t);
        else liveInMask |= allMask;
      } else {
        liveInMask |= allMask;
      }
      continue;
    }
    if (ins.branchKind === "jcc") {
      if (ins.branchTarget !== null) {
        const t = offToIdx.get(ins.branchTarget);
        if (t !== undefined) pushEdge(t);
        else liveInMask |= allMask;
      } else {
        liveInMask |= allMask;
      }
      pushEdge(idx + 1);
      continue;
    }
    if (ins.terminates) {
      liveInMask |= allMask;
      continue;
    }
    pushEdge(idx + 1);
  }

  if (!sawRet) return allSet;
  const out = new Set<string>();
  for (let i = 0; i < allFlags.length; i++) {
    if ((liveInMask & (1 << i)) !== 0) out.add(allFlags[i]!);
  }
  return out;
}

/**
 * Validates `new-segment` replacement bytes placed at `fastVa`:
 *   - Supports both pure frameless leaf replacements (even larger than `orig_size`!) AND
 *     guarded fast-path replacements containing unconditional fallback tail-jumps directly
 *     to untouched `origVa` (`jmp rel32` on x86-64 / `b imm26` on AArch64).
 *   - Enforces strict read-only guard discipline on every CFG path reaching any fallback
 *     tail-jump: ZERO memory stores, ZERO atomics, ZERO calls, ZERO SP changes, ZERO
 *     GPR/vector register writes, and ZERO clobbers of live incoming status flags before
 *     `jmp orig_va` / `b orig_va`.
 *   - Runs full `verifyLeaf` on the fast-path body (using an in-memory-only analysis copy
 *     with fallback jumps mapped to `ret` + NOPs; zero artifact bytes are ever synthesized).
 */
export function validateNewSegmentReplacementAndFallback(
  arch: ArchDescriptor,
  replacementBytes: readonly number[],
  fastVa: number,
  origVa: number,
  profile: LeafProfile,
  abiArg: string,
  argContract: NativePatchArgContract,
  structBounds: NativePatchStructBounds | null = null,
  origBytes: readonly number[] | null = null,
  clobberAssumption: NativePatchClobberAssumption | null = null,
):
  | { ok: true; fallbackCount: number; decodedInsns: DecodedInsn[] }
  | { ok: false; code: string; message: string } {
  if (replacementBytes.length === 0) {
    return { ok: false, code: "replacement-empty", message: "replacement code bytes must be non-empty" };
  }
  if (arch.id === "linux-aarch64" && replacementBytes.length % 4 !== 0) {
    return { ok: false, code: "arm64-alignment-invalid", message: "AArch64 replacement length must be a multiple of 4" };
  }
  if (replacementBytes.length > profile.maxLeafBytes) {
    return {
      ok: false,
      code: "replacement-too-large",
      message: `replacement length ${String(replacementBytes.length)} exceeds profile maxLeafBytes ${String(profile.maxLeafBytes)}`,
    };
  }

  // Decode all instructions and locate any unconditional tail jumps targeting exact `origVa`.
  // Track `trueInsnStarts` from the real `replacementBytes` so operand bytes of a 5-byte
  // fallback `jmp rel32` (or 4-byte AArch64 `b imm26`) can NEVER act as branch targets.
  const fallbackOffsets = new Set<number>();
  const trueInsnStarts = new Set<number>();
  const analysisBytes = replacementBytes.slice();

  if (arch.id === "linux-aarch64") {
    for (let off = 0; off + 4 <= replacementBytes.length; off += 4) {
      trueInsnStarts.add(off);
      const w = readU32LE(new Uint8Array(replacementBytes), off);
      if (((w & 0xfc000000) >>> 0) === 0x14000000) {
        const dest = fastVa + off + signExtendBits(w & 0x03ffffff, 26) * 4;
        if (dest === origVa) {
          fallbackOffsets.add(off);
          // In-memory verification copy only: replace fallback `b orig_va` with `ret` (0xd65f03c0).
          analysisBytes[off] = 0xc0;
          analysisBytes[off + 1] = 0x03;
          analysisBytes[off + 2] = 0x5f;
          analysisBytes[off + 3] = 0xd6;
        }
      }
    }
  } else {
    let off = 0;
    while (off < replacementBytes.length) {
      trueInsnStarts.add(off);
      const b0 = replacementBytes[off] as number;
      if (b0 === 0xe9 && off + 5 <= replacementBytes.length) {
        const disp = readI32LE(new Uint8Array(replacementBytes), off + 1);
        const dest = fastVa + off + 5 + disp;
        if (dest === origVa) {
          fallbackOffsets.add(off);
          // In-memory verification copy only: replace fallback `jmp orig_va` with `nop*4; ret`
          // so all 5 bytes remain reachable for `verifyLeaf` without shifting any subsequent offset;
          // `trueInsnStarts` strictly excludes `off+1..off+4` from valid branch targets.
          analysisBytes[off] = 0x90;
          analysisBytes[off + 1] = 0x90;
          analysisBytes[off + 2] = 0x90;
          analysisBytes[off + 3] = 0x90;
          analysisBytes[off + 4] = 0xc3;
          off += 5;
          continue;
        }
      }
      const dec = decodeOneX64(replacementBytes, off);
      if ("ok" in dec || dec.length <= 0 || off + dec.length > replacementBytes.length) {
        return {
          ok: false,
          code: "replacement-decode-failed",
          message: `replacement byte sequence failed to decode at offset ${String(off)}`,
        };
      }
      off += dec.length;
    }
  }

  // Run full frameless leaf verification (`verifyLeaf`) on `analysisBytes`.
  const effectiveProfile: LeafProfile = {
    ...profile,
    maxStackBytes: 0,
    maxFrameBytes: 0,
    maxLocalBytes: 0,
  };
  const signature = argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind;
  const abiCtxRes = resolveForeignAbiContext({
    abi: abiArg,
    target: arch.id,
    signature,
    callerStackBytes: 0,
    profile: effectiveProfile,
    hasExplicitContract: false,
  });
  if (abiCtxRes.ok === false) {
    return { ok: false, code: abiCtxRes.code, message: abiCtxRes.message };
  }
  const verifyCtx = applyStructBoundsToVerifyContext(abiCtxRes.verifyCtx, structBounds);

  const decoded = decodeForArch(arch, analysisBytes, effectiveProfile.maxLeafBytes);
  if (decoded.ok === false) {
    return { ok: false, code: decoded.code, message: decoded.message };
  }

  // Reject any branch whose target is NOT a real instruction start in `replacementBytes`
  // (e.g. a jump landing inside the 4 displacement bytes of a 5-byte `jmp rel32` fallback).
  for (let i = 0; i < decoded.insns.length; i++) {
    const ins = decoded.insns[i]!;
    if (ins.branchTarget !== null && !trueInsnStarts.has(ins.branchTarget)) {
      return {
        ok: false,
        code: "patch-mid-instruction-branch",
        message: `branch "${ins.opName}" at +${String(ins.offset)} targets +${String(ins.branchTarget)}, which is not a real instruction start in replacement bytes`,
      };
    }
  }

  const verified = verifyLeaf(
    analysisBytes,
    effectiveProfile,
    null,
    null,
    null,
    "bytes",
    null,
    null,
    verifyCtx,
  );
  if (verified.ok === false) {
    return {
      ok: false,
      code: "patch-not-frameless-leaf",
      message: `replacement bytes failed frameless leaf verification (${verified.code}): ${verified.message}`,
    };
  }
  if (verified.facts === null || verified.facts.stackBytes !== 0 || verified.facts.calls !== 0) {
    return {
      ok: false,
      code: "patch-not-frameless-leaf",
      message: "new-segment leaf replacement requires verified stackBytes === 0 and calls === 0",
    };
  }

  // Enforce strict read-only guard discipline on every CFG path reaching any fallback tail-jump:
  // backward reachability from every fallback offset to offset 0; every instruction strictly
  // before a fallback jump must NOT write memory, perform atomics/calls, alter SP, or write GPRs/vectors.
  if (fallbackOffsets.size > 0) {
    const insns = decoded.insns;
    const offToIdx = new Map<number, number>();
    for (let i = 0; i < insns.length; i++) offToIdx.set(insns[i]!.offset, i);

    const preds: number[][] = [];
    for (let i = 0; i < insns.length; i++) preds.push([]);
    for (let i = 0; i < insns.length; i++) {
      const ins = insns[i]!;
      if (fallbackOffsets.has(ins.offset) || !trueInsnStarts.has(ins.offset)) continue;
      if (ins.branchKind === "ret") continue;
      // Follow direct unconditional internal jumps (`jmp`/`b`) BEFORE checking `ins.terminates`
      // (decoders mark unconditional `jmp`/`b` as `terminates: true`!).
      if (ins.branchKind === "jmp") {
        if (ins.branchTarget !== null) {
          const t = offToIdx.get(ins.branchTarget);
          if (t !== undefined) preds[t]!.push(i);
        }
        continue;
      }
      if (ins.terminates) continue;
      if (ins.branchKind === "jcc") {
        if (ins.branchTarget !== null) {
          const t = offToIdx.get(ins.branchTarget);
          if (t !== undefined) preds[t]!.push(i);
        }
        if (i + 1 < insns.length) preds[i + 1]!.push(i);
        continue;
      }
      if (i + 1 < insns.length) preds[i + 1]!.push(i);
    }

    const canReachFallback = new Uint8Array(insns.length);
    const queue: number[] = [];
    for (const fbOff of fallbackOffsets) {
      const fbIdx = offToIdx.get(fbOff);
      if (fbIdx !== undefined) {
        const ps = preds[fbIdx]!;
        for (let k = 0; k < ps.length; k++) {
          const p = ps[k] as number;
          if (canReachFallback[p] === 0) {
            canReachFallback[p] = 1;
            queue.push(p);
          }
        }
      }
    }
    let qh = 0;
    while (qh < queue.length) {
      const cur = queue[qh] as number;
      qh += 1;
      const ps = preds[cur]!;
      for (let k = 0; k < ps.length; k++) {
        const p = ps[k] as number;
        if (canReachFallback[p] === 0) {
          canReachFallback[p] = 1;
          queue.push(p);
        }
      }
    }

    const liveInFlags = computeOrigLiveInFlags(arch, origBytes, clobberAssumption);
    for (let i = 0; i < insns.length; i++) {
      if (canReachFallback[i] === 0) continue;
      const ins = insns[i]!;
      if (
        ins.opClass === "atomic" ||
        ins.opClass === "simd" ||
        ins.opClass === "fp" ||
        ins.lockPrefix === true ||
        ins.branchKind === "call" ||
        ins.stackDelta !== 0
      ) {
        return {
          ok: false,
          code: "patch-fallback-guard-impure",
          message: `instruction "${ins.opName}" at +${String(ins.offset)} on fallback path is not read-only`,
        };
      }
      for (let m = 0; m < ins.memAccess.length; m++) {
        const ma = ins.memAccess[m]!;
        if (ma.kind === "write" || ma.kind === "readwrite") {
          return {
            ok: false,
            code: "patch-fallback-guard-impure",
            message: `memory store "${ins.opName}" at +${String(ins.offset)} executes before fallback tail-jump`,
          };
        }
      }
      if (ins.writesRegs.length > 0) {
        return {
          ok: false,
          code: "patch-fallback-guard-impure",
          message: `register write "${ins.opName}" (${ins.writesRegs.join(",")}) at +${String(ins.offset)} executes before fallback tail-jump; guards must be strictly read-only`,
        };
      }
      if (liveInFlags.size > 0) {
        const modFlags = extractInsnModifiedFlags(arch, ins, false);
        const clobberedLive: string[] = [];
        for (let f = 0; f < modFlags.length; f++) {
          const fl = modFlags[f]!;
          if (liveInFlags.has(fl)) clobberedLive.push(fl);
        }
        if (clobberedLive.length > 0) {
          return {
            ok: false,
            code: "patch-fallback-guard-impure",
            message: `guard instruction "${ins.opName}" at +${String(ins.offset)} clobbers live incoming status flag(s) [${clobberedLive.join(",")}] before fallback tail-jump; flags must be dead or preserved across the guard`,
          };
        }
      }
    }
  }

  return {
    ok: true,
    fallbackCount: fallbackOffsets.size,
    decodedInsns: decoded.insns,
  };
}
