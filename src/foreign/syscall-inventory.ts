/**
 * Conditional whole-image syscall inventory for foreign ELF64 binaries.
 *
 * Scans executable `PT_LOAD` (`PF_X`) segments byte-literally for raw syscall encodings
 * (`syscall`, `sysenter`, `int 0x80` on x86-64; `svc`, `hvc`, `smc` on AArch64), attributes
 * sites to enclosing ELF symbols when available, and recovers candidate constant syscall
 * numbers only along straight-line decoded basic blocks within an enclosing symbol.
 *
 * Whole foreign binaries are never verified here: every report sets `verified: false`,
 * `whole_image_status: "unknown"`, and `inventory_status: "conditional"`.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, DEFAULT_ARCH } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { toHex } from "../verify/bytes.ts";
import {
  isPermanentlyForbiddenSyscall,
  lookupSyscallCatalog,
  type SyscallTier,
} from "../verify/syscall-catalog.ts";
import { linuxSyscallNameForNumber } from "../verify/syscalls.ts";
import {
  parseForeignElf,
  type ElfSymbolEntry,
  type LoadSegment,
  type ParsedForeignElf,
} from "./elf-symbols.ts";
import type { ForeignElfType, ForeignTargetId } from "./subject.ts";

export const FOREIGN_SYSCALL_INVENTORY_SCHEMA = "zerolang-foreign-syscall-inventory-v1";
export const MAX_INVENTORY_SITES = 4096;
const MAX_SYMBOL_DECODE_BYTES = 131072;
const MAX_SYMBOL_DECODE_INSNS = 32768;
export const MAX_TOTAL_DECODED_BYTES = 2 * 1024 * 1024;
export const MAX_TOTAL_DECODED_INSNS = 262144;
const PF_X = 1;

export type ForeignSyscallEncoding = "syscall" | "sysenter" | "int80" | "svc" | "hvc" | "smc";

export type ForeignSyscallSiteStatus = "conditional" | "unknown";

export type ForeignSyscallSite = {
  vaddr: string;
  file_offset: number;
  encoding: ForeignSyscallEncoding;
  bytes_hex: string;
  symbol: string | null;
  in_decoded_insn: boolean;
  status: ForeignSyscallSiteStatus;
  syscall_number: number | null;
  syscall_name: string | null;
  tier: SyscallTier | null;
  permanently_forbidden: boolean;
  reason: string;
};

export type ForeignSyscallInventoryReport = {
  schema: "zerolang-foreign-syscall-inventory-v1";
  ok: true;
  code: "inventory";
  verified: false;
  whole_image_status: "unknown";
  inventory_status: "conditional";
  elf_sha256: string;
  target: ForeignTargetId;
  elf_type: ForeignElfType;
  symtab_present: boolean;
  source_table: "symtab" | "dynsym" | "none";
  exec_bytes: number;
  reloc_count: number;
  reloc_audit_digest: string;
  site_count: number;
  truncated: boolean;
  conditional_count: number;
  unknown_count: number;
  conditional_syscalls: string[];
  forbidden_candidates: string[];
  sites: ForeignSyscallSite[];
};

export type ForeignSyscallInventoryError = {
  ok: false;
  code: string;
  message: string;
};

export type ForeignSyscallInventoryResult =
  | ForeignSyscallInventoryReport
  | ForeignSyscallInventoryError;

type RawSiteHit = {
  vaddr: number;
  fileOffset: number;
  encoding: ForeignSyscallEncoding;
  bytesHex: string;
  svcImm: number | null;
};

function readU32Le(bytes: Uint8Array, off: number): number {
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

function scanExecutableSegments(
  elfBytes: Uint8Array,
  elf: ParsedForeignElf,
): { hits: RawSiteHit[]; truncated: boolean } {
  const hits: RawSiteHit[] = [];
  let truncated = false;

  const execSegs: LoadSegment[] = [];
  for (let i = 0; i < elf.loadSegments.length; i++) {
    const seg = elf.loadSegments[i]!;
    if ((seg.flags & PF_X) !== 0 && seg.fileSize > 0) {
      execSegs.push(seg);
    }
  }
  execSegs.sort((a, b) => a.vaddr - b.vaddr);

  for (let s = 0; s < execSegs.length; s++) {
    const seg = execSegs[s]!;
    const segStart = seg.fileOffset;
    const segEnd = Math.min(seg.fileOffset + seg.fileSize, elfBytes.length);
    if (elf.target === "linux-x86_64") {
      for (let off = segStart; off + 1 < segEnd; off++) {
        const b0 = elfBytes[off] as number;
        const b1 = elfBytes[off + 1] as number;
        let encoding: ForeignSyscallEncoding | null = null;
        if (b0 === 0x0f && b1 === 0x05) {
          encoding = "syscall";
        } else if (b0 === 0x0f && b1 === 0x34) {
          encoding = "sysenter";
        } else if (b0 === 0xcd && b1 === 0x80) {
          encoding = "int80";
        }
        if (encoding === null) continue;
        if (hits.length >= MAX_INVENTORY_SITES) {
          truncated = true;
          return { hits, truncated };
        }
        hits.push({
          vaddr: seg.vaddr + (off - segStart),
          fileOffset: off,
          encoding,
          bytesHex: toHex([b0, b1]),
          svcImm: null,
        });
      }
    } else {
      // linux-aarch64: fixed 4-byte aligned instruction words
      const alignRem = (seg.vaddr % 4 + 4) % 4;
      const startOff = alignRem === 0 ? segStart : segStart + (4 - alignRem);
      for (let off = startOff; off + 3 < segEnd; off += 4) {
        const word = readU32Le(elfBytes, off);
        const masked = (word & 0xffe0001f) >>> 0;
        let encoding: ForeignSyscallEncoding | null = null;
        if (masked === 0xd4000001) {
          encoding = "svc";
        } else if (masked === 0xd4000002) {
          encoding = "hvc";
        } else if (masked === 0xd4000003) {
          encoding = "smc";
        }
        if (encoding === null) continue;
        if (hits.length >= MAX_INVENTORY_SITES) {
          truncated = true;
          return { hits, truncated };
        }
        const imm16 = (word >>> 5) & 0xffff;
        hits.push({
          vaddr: seg.vaddr + (off - segStart),
          fileOffset: off,
          encoding,
          bytesHex: toHex([
            elfBytes[off] as number,
            elfBytes[off + 1] as number,
            elfBytes[off + 2] as number,
            elfBytes[off + 3] as number,
          ]),
          svcImm: imm16,
        });
      }
    }
  }
  return { hits, truncated };
}

function findEnclosingSymbol(
  execSymbols: readonly ElfSymbolEntry[],
  vaddr: number,
): ElfSymbolEntry | null {
  let best: ElfSymbolEntry | null = null;
  for (let i = 0; i < execSymbols.length; i++) {
    const sym = execSymbols[i]!;
    if (vaddr >= sym.vaddr && vaddr < sym.vaddr + sym.size) {
      if (best === null || sym.size < best.size) {
        best = sym;
      }
    }
  }
  return best;
}

function isBranchOrBarrier(insn: DecodedInsn): boolean {
  return (
    insn.branchKind !== null ||
    insn.opClass === "syscall" ||
    insn.opClass === "indirect" ||
    insn.terminates
  );
}

function collectBranchTargets(insns: readonly DecodedInsn[]): Set<number> {
  const targets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.branchTarget !== null) {
      targets.add(insn.branchTarget);
    }
  }
  return targets;
}

/**
 * Recovers a straight-line constant syscall number immediately preceding `siteIndex` on x86-64.
 * Fails closed (`null`) on any non-constant write, branch merge, or partial-register mutation.
 */
function recoverX64StraightLineSyscallNr(
  insns: readonly DecodedInsn[],
  siteIndex: number,
  branchTargets: ReadonlySet<number>,
): number | null {
  let blockStart = siteIndex;
  while (blockStart > 0) {
    const cur = insns[blockStart]!;
    if (branchTargets.has(cur.offset)) break;
    const prev = insns[blockStart - 1]!;
    if (isBranchOrBarrier(prev)) break;
    blockStart -= 1;
  }

  let raxConst: number | null = null;
  for (let i = blockStart; i < siteIndex; i++) {
    const insn = insns[i]!;
    const writesRax =
      insn.writesRegs.indexOf("rax") >= 0 ||
      insn.writesRegs.indexOf("eax") >= 0 ||
      insn.writesRegs.indexOf("ax") >= 0 ||
      insn.writesRegs.indexOf("al") >= 0 ||
      insn.writesRegs.indexOf("ah") >= 0;
    if (!writesRax) continue;

    if (
      insn.opClass === "mov" &&
      (insn.dstReg === "eax" || insn.dstReg === "rax") &&
      insn.srcReg === null &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      Number.isSafeInteger(insn.immediate) &&
      insn.immediate >= 0
    ) {
      raxConst = insn.immediate;
      continue;
    }
    if (
      insn.opName === "xor" &&
      (insn.dstReg === "eax" || insn.dstReg === "rax") &&
      insn.srcReg === insn.dstReg &&
      insn.memAccess.length === 0
    ) {
      raxConst = 0;
      continue;
    }
    raxConst = null;
  }
  return raxConst;
}

/**
 * Recovers a straight-line constant `x8`/`w8` syscall number immediately preceding `siteIndex` on AArch64.
 */
function recoverArm64StraightLineSyscallNr(
  insns: readonly DecodedInsn[],
  siteIndex: number,
  branchTargets: ReadonlySet<number>,
): number | null {
  let blockStart = siteIndex;
  while (blockStart > 0) {
    const cur = insns[blockStart]!;
    if (branchTargets.has(cur.offset)) break;
    const prev = insns[blockStart - 1]!;
    if (isBranchOrBarrier(prev)) break;
    blockStart -= 1;
  }

  let x8Const: number | null = null;
  for (let i = blockStart; i < siteIndex; i++) {
    const insn = insns[i]!;
    const writesX8 = insn.writesRegs.indexOf("x8") >= 0 || insn.writesRegs.indexOf("w8") >= 0;
    if (!writesX8) continue;

    if (
      (insn.opName === "movz" || insn.opName === "mov") &&
      (insn.dstReg === "x8" || insn.dstReg === "w8") &&
      (insn.srcReg === null || insn.srcReg === "xzr" || insn.srcReg === "wzr") &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      Number.isSafeInteger(insn.immediate) &&
      insn.immediate >= 0
    ) {
      x8Const = insn.immediate;
      continue;
    }
    if (
      insn.opName === "add" &&
      (insn.dstReg === "x8" || insn.dstReg === "w8") &&
      (insn.srcReg === "xzr" || insn.srcReg === "wzr") &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      Number.isSafeInteger(insn.immediate) &&
      insn.immediate >= 0
    ) {
      x8Const = insn.immediate;
      continue;
    }
    x8Const = null;
  }
  return x8Const;
}

type DecodedSymbolInfo = {
  insns: readonly DecodedInsn[];
  byOffset: Map<number, number>;
  branchTargets: Set<number>;
};

/**
 * Builds a conditional whole-image syscall inventory for a foreign ELF64 binary.
 * Never reports a whole foreign binary as verified (`verified: false`, `whole_image_status: "unknown"`).
 */
export function buildForeignSyscallInventory(
  elfBytes: Uint8Array,
  matchSubstr: string | null = null,
): ForeignSyscallInventoryResult {
  const parsed = parseForeignElf(elfBytes);
  if (parsed.ok === false) {
    return { ok: false, code: parsed.code, message: parsed.message };
  }
  const elf = parsed.elf;
  const arch = archById(elf.target) ?? DEFAULT_ARCH;

  const execSymbols: ElfSymbolEntry[] = [];
  for (let i = 0; i < elf.symbols.length; i++) {
    const sym = elf.symbols[i]!;
    if (sym.executable && sym.size > 0 && sym.fileOffset !== null) {
      execSymbols.push(sym);
    }
  }

  const scanned = scanExecutableSegments(elfBytes, elf);

  // Pair each filtered hit with its smallest enclosing symbol and group by unique byte span
  // `(fileOffset, size)` so each unique range is decoded at most once and never retained across spans.
  type IndexedHit = {
    order: number;
    hit: RawSiteHit;
    enclosing: ElfSymbolEntry | null;
  };
  const filteredHits: IndexedHit[] = [];
  const groups = new Map<number, { fileOffset: number; vaddr: number; maxSize: number; items: IndexedHit[] }>();
  const ungrouped: IndexedHit[] = [];

  for (let i = 0; i < scanned.hits.length; i++) {
    const hit = scanned.hits[i]!;
    const enclosing = findEnclosingSymbol(execSymbols, hit.vaddr);
    const symName = enclosing !== null ? enclosing.name : null;
    if (matchSubstr !== null && matchSubstr.length > 0) {
      if (symName === null || symName.indexOf(matchSubstr) < 0) {
        continue;
      }
    }
    const item: IndexedHit = { order: filteredHits.length, hit, enclosing };
    filteredHits.push(item);
    if (enclosing === null || enclosing.fileOffset === null) {
      ungrouped.push(item);
    } else {
      const foff = enclosing.fileOffset;
      const cappedSize = enclosing.size <= MAX_SYMBOL_DECODE_BYTES ? enclosing.size : 0;
      const existing = groups.get(foff);
      if (existing === undefined) {
        groups.set(foff, { fileOffset: foff, vaddr: enclosing.vaddr, maxSize: cappedSize, items: [item] });
      } else {
        if (cappedSize > existing.maxSize) existing.maxSize = cappedSize;
        existing.items.push(item);
      }
    }
  }

  const sites: (ForeignSyscallSite | null)[] = new Array<ForeignSyscallSite | null>(filteredHits.length);
  for (let i = 0; i < filteredHits.length; i++) sites[i] = null;

  const conditionalNameSet = new Set<string>();
  const forbiddenNameSet = new Set<string>();
  let conditionalCount = 0;
  let unknownCount = 0;

  for (let i = 0; i < ungrouped.length; i++) {
    const item = ungrouped[i]!;
    unknownCount += 1;
    sites[item.order] = {
      vaddr: "0x" + item.hit.vaddr.toString(16),
      file_offset: item.hit.fileOffset,
      encoding: item.hit.encoding,
      bytes_hex: item.hit.bytesHex,
      symbol: null,
      in_decoded_insn: false,
      status: "unknown",
      syscall_number: null,
      syscall_name: null,
      tier: null,
      permanently_forbidden: false,
      reason: "no enclosing symbol",
    };
  }

  let totalDecodedBytes = 0;
  let totalDecodedInsns = 0;

  groups.forEach((group) => {
    let dec: DecodedSymbolInfo | null = null;
    let decodeFailReason = "enclosing symbol did not decode cleanly";

    if (group.maxSize <= 0 || group.maxSize > MAX_SYMBOL_DECODE_BYTES) {
      decodeFailReason = "enclosing symbol exceeds per-symbol decode size cap";
    } else if (group.fileOffset + group.maxSize > elfBytes.length) {
      decodeFailReason = "enclosing symbol extends past file bounds";
    } else if (totalDecodedBytes + group.maxSize > MAX_TOTAL_DECODED_BYTES || totalDecodedInsns >= MAX_TOTAL_DECODED_INSNS) {
      decodeFailReason = "global symbol decode budget exceeded";
    } else {
      totalDecodedBytes += group.maxSize;
      const slice: number[] = new Array<number>(group.maxSize);
      for (let b = 0; b < group.maxSize; b++) {
        slice[b] = elfBytes[group.fileOffset + b] as number;
      }
      const remainingInsns = MAX_TOTAL_DECODED_INSNS - totalDecodedInsns;
      const maxInsns = remainingInsns < MAX_SYMBOL_DECODE_INSNS ? remainingInsns : MAX_SYMBOL_DECODE_INSNS;
      const decoded = decodeForArch(arch, slice, maxInsns);
      if (decoded.ok) {
        totalDecodedInsns += decoded.insns.length;
        const byOffset = new Map<number, number>();
        for (let j = 0; j < decoded.insns.length; j++) {
          byOffset.set(decoded.insns[j]!.offset, j);
        }
        dec = {
          insns: decoded.insns,
          byOffset,
          branchTargets: collectBranchTargets(decoded.insns),
        };
      }
    }

    for (let i = 0; i < group.items.length; i++) {
      const item = group.items[i]!;
      const hit = item.hit;
      const enclosing = item.enclosing!;
      let inDecodedInsn = false;
      let status: ForeignSyscallSiteStatus = "unknown";
      let syscallNumber: number | null = null;
      let syscallName: string | null = null;
      let tier: SyscallTier | null = null;
      let forbidden = false;
      let reason = enclosing.size > MAX_SYMBOL_DECODE_BYTES ? "enclosing symbol exceeds per-symbol decode size cap" : decodeFailReason;

      if (dec !== null && enclosing.size <= MAX_SYMBOL_DECODE_BYTES) {
        const localOff = hit.vaddr - enclosing.vaddr;
        const idx = dec.byOffset.get(localOff);
        if (idx === undefined) {
          reason = "raw syscall bytes are not at a decoded instruction boundary";
        } else {
          const insn = dec.insns[idx]!;
          inDecodedInsn = insn.opClass === "syscall";
          if (!inDecodedInsn) {
            reason = "decoded instruction at offset is not a syscall opcode";
          } else if (hit.encoding === "sysenter" || hit.encoding === "int80") {
            reason = "legacy " + hit.encoding + " encoding is not statically mapped";
          } else if (hit.encoding === "hvc" || hit.encoding === "smc") {
            reason = "privileged " + hit.encoding + " trap is not a Linux user syscall";
          } else if (hit.encoding === "svc" && hit.svcImm !== 0) {
            reason = "non-zero svc immediate (#" + String(hit.svcImm) + ")";
          } else {
            const recovered =
              elf.target === "linux-x86_64"
                ? recoverX64StraightLineSyscallNr(dec.insns, idx, dec.branchTargets)
                : recoverArm64StraightLineSyscallNr(dec.insns, idx, dec.branchTargets);
            if (recovered === null) {
              reason = "syscall register is not a straight-line constant at this site";
            } else {
              const name = linuxSyscallNameForNumber(arch, recovered);
              if (name === null) {
                syscallNumber = recovered;
                reason = "unrecognized Linux syscall number " + String(recovered);
              } else {
                status = "conditional";
                syscallNumber = recovered;
                syscallName = name;
                const cat = lookupSyscallCatalog(name);
                tier = cat !== null ? cat.tier : null;
                forbidden = isPermanentlyForbiddenSyscall(name);
                reason = "straight-line constant register setup within symbol (conditional; whole-image CFG unverified)";
                conditionalNameSet.add(name);
                if (forbidden) forbiddenNameSet.add(name);
              }
            }
          }
        }
      }

      if (status === "conditional") {
        conditionalCount += 1;
      } else {
        unknownCount += 1;
      }

      sites[item.order] = {
        vaddr: "0x" + hit.vaddr.toString(16),
        file_offset: hit.fileOffset,
        encoding: hit.encoding,
        bytes_hex: hit.bytesHex,
        symbol: enclosing.name,
        in_decoded_insn: inDecodedInsn,
        status,
        syscall_number: syscallNumber,
        syscall_name: syscallName,
        tier,
        permanently_forbidden: forbidden,
        reason,
      };
    }
    // `dec` goes out of scope immediately — zero retained decoded instruction tables.
  });

  const finalSites: ForeignSyscallSite[] = [];
  for (let i = 0; i < sites.length; i++) {
    const s = sites[i];
    if (s !== null && s !== undefined) finalSites.push(s);
  }

  const conditionalSyscalls = Array.from(conditionalNameSet).sort();
  const forbiddenCandidates = Array.from(forbiddenNameSet).sort();

  return {
    schema: FOREIGN_SYSCALL_INVENTORY_SCHEMA,
    ok: true,
    code: "inventory",
    verified: false,
    whole_image_status: "unknown",
    inventory_status: "conditional",
    elf_sha256: elf.elfSha256,
    target: elf.target,
    elf_type: elf.elfType,
    symtab_present: elf.symtabPresent,
    source_table: elf.sourceTable,
    exec_bytes: elf.execBytes,
    reloc_count: elf.relocCount,
    reloc_audit_digest: elf.relocAuditDigest,
    site_count: finalSites.length,
    truncated: scanned.truncated,
    conditional_count: conditionalCount,
    unknown_count: unknownCount,
    conditional_syscalls: conditionalSyscalls,
    forbidden_candidates: forbiddenCandidates,
    sites: finalSites,
  };
}
