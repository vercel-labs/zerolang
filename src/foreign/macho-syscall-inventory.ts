/**
 * Conditional whole-image syscall and dylib-import inventory + structural/policy verifier
 * for foreign Mach-O 64-bit binaries (`darwin-x86_64` and `darwin-aarch64`).
 *
 * Mirrors `src/foreign/syscall-inventory.ts`:
 *   - Decodes instructions within executable sections so `0f 05` / `cd 80` bytes embedded
 *     inside immediates or displacements are filtered out rather than reported as syscalls.
 *   - Recovers constant macOS syscall numbers (`rax = 0x2000000+N` / `0x1000000+N` on x86-64,
 *     `x16 = +N / -N` on AArch64) along straight-line basic blocks.
 *   - Resolves direct `call` / `bl` targets into `__TEXT,__stubs` via `LC_DYSYMTAB` and maps
 *     libSystem wrappers to canonical macOS BSD/Mach syscalls.
 *   - Never claims whole-binary verification in inventory mode (`verified: false`,
 *     `whole_image_status: "unknown"`, `inventory_status: "conditional"`).
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, DEFAULT_ARCH } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { toHex } from "../verify/bytes.ts";
import {
  classifyDarwinImport,
  decodeDarwinArm64SyscallReg,
  decodeDarwinX64SyscallReg,
  impliedDarwinSyscallsForSymbol,
  isAllowedDarwinDylibPath,
  isCallbackTakingDarwinImport,
  isControlTransferDarwinSyscall,
  isMemoryWritingDarwinImport,
  isMemoryWritingDarwinSyscall,
  isPermanentlyForbiddenDarwinSyscall,
  lookupDarwinSyscallByName,
  resolveAllowedDarwinFrameworks,
  type DarwinSyscallClass,
} from "../verify/darwin-syscalls.ts";
import type { SyscallTier } from "../verify/syscall-catalog.ts";
import {
  extractMachOSlice,
  parseForeignMachO,
  verifyMachOCodeDirectoryHashes,
  type ForeignMachOArchSelector,
  type ForeignMachOFileType,
  type ForeignMachOTargetId,
  type MachOCodeSignatureInfo,
  type MachOFatSliceSummary,
  type MachOSegment64,
  type MachOSymbolEntry,
  type ParsedForeignMachO,
} from "./macho-symbols.ts";

export const FOREIGN_MACHO_SYSCALL_INVENTORY_SCHEMA = "zerolang-foreign-macho-syscall-inventory-v1";
const MAX_MACHO_INVENTORY_SITES = 4096;
const MAX_MACHO_SCAN_RANGES = 32768;
const MAX_SYMBOL_DECODE_BYTES = 131072;
const MAX_TOTAL_DECODED_BYTES = 2 * 1024 * 1024;
const MAX_CONTIG_SCAN_BYTES = 16 * 1024 * 1024;

export type MachOSyscallEncoding = "syscall" | "sysenter" | "int80" | "svc" | "hvc" | "smc";

export type MachOSyscallSite = {
  readonly vaddr: string;
  readonly file_offset: number;
  readonly encoding: MachOSyscallEncoding;
  readonly bytes_hex: string;
  readonly symbol: string | null;
  readonly in_decoded_insn: boolean;
  readonly status: "conditional" | "unknown";
  readonly syscall_class: DarwinSyscallClass;
  readonly raw_syscall_number: number | null;
  readonly syscall_number: number | null;
  readonly syscall_name: string | null;
  readonly tier: SyscallTier | null;
  readonly permanently_forbidden: boolean;
  readonly reason: string;
};

export type MachOStubCallSite = {
  readonly vaddr: string;
  readonly file_offset: number;
  readonly caller_symbol: string | null;
  readonly target_symbol: string;
  readonly via: "stub";
  readonly implied_syscalls: readonly string[];
  readonly permanently_forbidden: boolean;
};

export type MachOImportedSymbolSummary = {
  readonly symbol: string;
  readonly via: "stub" | "undef" | "stub+undef";
  readonly call_count: number;
  readonly implied_syscalls: readonly string[];
  readonly modeled: boolean;
  readonly permanently_forbidden: boolean;
};

export type ForeignMachOSyscallInventoryReport = {
  readonly schema: "zerolang-foreign-macho-syscall-inventory-v1";
  readonly ok: true;
  readonly code: "inventory";
  readonly verified: false;
  readonly whole_image_status: "unknown";
  readonly inventory_status: "conditional";
  readonly macho_sha256: string;
  readonly target: ForeignMachOTargetId;
  readonly filetype: ForeignMachOFileType;
  readonly dylibs: readonly string[];
  readonly exec_bytes: number;
  readonly site_count: number;
  readonly resolved_count: number;
  readonly unknown_count: number;
  readonly forbidden_count: number;
  readonly false_positive_bytes_filtered: number;
  readonly stub_call_count: number;
  readonly conditional_syscalls: readonly string[];
  readonly forbidden_syscalls: readonly string[];
  readonly sites: readonly MachOSyscallSite[];
  readonly stub_calls: readonly MachOStubCallSite[];
  readonly imported_symbols: readonly MachOImportedSymbolSummary[];
  readonly truncated: boolean;
};

export type ForeignMachOSyscallInventoryResult =
  | ForeignMachOSyscallInventoryReport
  | { readonly ok: false; readonly code: string; readonly message: string };

function isBranchLeader(insn: DecodedInsn): boolean {
  return (
    insn.opClass === "jmp" ||
    insn.opClass === "jcc" ||
    insn.opClass === "call" ||
    insn.opClass === "ret" ||
    insn.opClass === "jmp_indirect" ||
    insn.opClass === "call_indirect"
  );
}

function hasSortedTargetInHalfOpen(sortedTargets: readonly number[], loExclusive: number, hiInclusive: number): boolean {
  if (hiInclusive <= loExclusive || sortedTargets.length === 0) return false;
  let lo = 0;
  let hi = sortedTargets.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sortedTargets[mid]! <= loExclusive) lo = mid + 1;
    else hi = mid;
  }
  return lo < sortedTargets.length && sortedTargets[lo]! <= hiInclusive;
}

/**
 * Recovers a straight-line constant value in `rax`/`eax` (x86-64) immediately before
 * `insns[siteIdx]`, stopping at any control-flow barrier or whole-image target VA (including
 * targets landing mid-instruction inside operands!), and failing closed on incomplete CFG.
 */
function recoverX64ConstantRax(
  insns: readonly DecodedInsn[],
  siteIdx: number,
  startVa: number,
  sortedTargets: readonly number[],
  cfgIncomplete: boolean,
): number | null {
  if (cfgIncomplete) return null;
  const trapVa = startVa + insns[siteIdx]!.offset;
  let blockStart = siteIdx;
  while (blockStart > 0) {
    const curVa = startVa + insns[blockStart]!.offset;
    const prev = insns[blockStart - 1]!;
    const prevVa = startVa + prev.offset;
    if (hasSortedTargetInHalfOpen(sortedTargets, prevVa, curVa)) break;
    if (isBranchLeader(prev) || prev.opClass === "syscall") break;
    blockStart--;
  }
  let val: number | null = null;
  let setupVa: number | null = null;
  for (let i = blockStart; i < siteIdx; i++) {
    const ins = insns[i]!;
    const writesRax = ins.writesRegs.some((r) => r === "rax" || r === "eax" || r === "ax" || r === "al" || r === "ah");
    if (!writesRax) continue;
    // Fail closed on narrow 8-bit / 16-bit writes to al/ah/ax because partial-register writes merge
    // with upper bits and wrap at 8/16-bit boundaries rather than zero-extending 32-bit RAX.
    const isNarrowWrite =
      ins.opWidth === 8 ||
      ins.opWidth === 16 ||
      ins.dstReg === "al" ||
      ins.dstReg === "ah" ||
      ins.dstReg === "ax";
    if (isNarrowWrite) {
      val = null;
      setupVa = null;
      continue;
    }
    const op = ins.opName;
    if (
      (op === "mov" || op === "movabs") &&
      (ins.opWidth === 32 || ins.opWidth === 64) &&
      ins.immediate !== null &&
      ins.memAccess.length === 0
    ) {
      val = ins.opWidth === 32 ? (ins.immediate >>> 0) : (ins.immediate >= 0 && Number.isSafeInteger(ins.immediate) ? ins.immediate : (ins.immediate >>> 0));
      setupVa = startVa + ins.offset;
      continue;
    }
    if (
      op === "xor" &&
      (ins.opWidth === 32 || ins.opWidth === 64) &&
      ins.readsRegs.length >= 2 &&
      ins.readsRegs[0] === ins.readsRegs[1]
    ) {
      val = 0;
      setupVa = startVa + ins.offset;
      continue;
    }
    if (op === "or" && ins.opWidth === 32 && val !== null && ins.immediate !== null && ins.memAccess.length === 0) {
      val = (val | (ins.immediate >>> 0)) >>> 0;
      continue;
    }
    if (op === "add" && ins.opWidth === 32 && val !== null && ins.immediate !== null && ins.memAccess.length === 0) {
      val = (val + ins.immediate) >>> 0;
      continue;
    }
    if (op === "sub" && ins.opWidth === 32 && val !== null && ins.immediate !== null && ins.memAccess.length === 0) {
      val = (val - ins.immediate) >>> 0;
      continue;
    }
    val = null;
    setupVa = null;
  }
  if (val !== null && setupVa !== null && hasSortedTargetInHalfOpen(sortedTargets, setupVa, trapVa)) {
    return null;
  }
  return val;
}

/**
 * Recovers a straight-line constant value in `x16`/`w16` (AArch64) immediately before
 * `insns[siteIdx]` across `movz` / `movn` / `movk` sequences, stopping at whole-image
 * branch target VAs (including mid-instruction targets) and failing closed on incomplete CFG.
 */
function recoverArm64ConstantX16(
  insns: readonly DecodedInsn[],
  siteIdx: number,
  startVa: number,
  sortedTargets: readonly number[],
  cfgIncomplete: boolean,
): number | null {
  if (cfgIncomplete) return null;
  const trapVa = startVa + insns[siteIdx]!.offset;
  let blockStart = siteIdx;
  while (blockStart > 0) {
    const curVa = startVa + insns[blockStart]!.offset;
    const prev = insns[blockStart - 1]!;
    const prevVa = startVa + prev.offset;
    if (hasSortedTargetInHalfOpen(sortedTargets, prevVa, curVa)) break;
    if (isBranchLeader(prev) || prev.opClass === "syscall") break;
    blockStart--;
  }
  let val: number | null = null;
  let setupVa: number | null = null;
  for (let i = blockStart; i < siteIdx; i++) {
    const ins = insns[i]!;
    const writesX16 = ins.writesRegs.some((r) => r === "x16" || r === "w16");
    if (!writesX16) continue;
    if ((ins.opName === "movz" || ins.opName === "mov") && ins.immediate !== null) {
      val = ins.immediate;
      setupVa = startVa + ins.offset;
      continue;
    }
    if (ins.opName === "movn" && ins.immediate !== null) {
      // `decode-arm64` already stores the bitwise-inverted value in `ins.immediate`
      // (e.g. `movn x16, #43` -> `-44` = Mach trap `task_name_for_pid`); do NOT complement again!
      val = ins.immediate;
      setupVa = startVa + ins.offset;
      continue;
    }
    if (
      ins.opName === "orr" &&
      ins.immediate !== null &&
      ins.readsRegs.length === 0 &&
      (ins.srcReg === null || ins.srcReg === "xzr" || ins.srcReg === "wzr")
    ) {
      val = ins.immediate;
      setupVa = startVa + ins.offset;
      continue;
    }
    val = null;
    setupVa = null;
  }
  if (val !== null && setupVa !== null && hasSortedTargetInHalfOpen(sortedTargets, setupVa, trapVa)) {
    return null;
  }
  return val;
}

function isCanonicalMachOStubRange(
  target: ForeignMachOTargetId,
  startVa: number,
  insns: readonly DecodedInsn[],
  externalPointerSlots: ReadonlySet<number>,
): boolean {
  if (insns.length === 0) return false;
  if (target === "darwin-x86_64") {
    // Every instruction in a canonical x86-64 __TEXT,__stubs section must be either `nop` or
    // `jmp qword ptr [rip + disp32]` targeting a verified external symbol-pointer slot!
    for (let i = 0; i < insns.length; i++) {
      const ins = insns[i]!;
      if (ins.opClass === "nop" || ins.opName === "nop") continue;
      if (
        ins.opClass === "jmp_indirect" &&
        ins.memAccess.length === 1 &&
        ins.memAccess[0]!.ripRelative === true
      ) {
        const slotVa = startVa + ins.offset + ins.length + ins.memAccess[0]!.disp;
        if (externalPointerSlots.has(slotVa)) continue;
      }
      return false;
    }
    return true;
  }
  // Canonical ARM64 dyld stub shape: repeating `adrp x16, ...; ldr x16, [x16, #off]; br x16` (or `nop`)
  // where the resolved slot VA lies in `externalPointerSlots`!
  let i = 0;
  while (i < insns.length) {
    const ins = insns[i]!;
    if (ins.opClass === "nop" || ins.opName === "nop") {
      i += 1;
      continue;
    }
    if (i + 2 >= insns.length) return false;
    const i1 = insns[i + 1]!;
    const i2 = insns[i + 2]!;
    const okAdrp = ins.opName === "adrp" && ins.writesRegs.includes("x16") && ins.immediate !== null;
    const okLdr =
      i1.opName === "ldr" &&
      i1.writesRegs.includes("x16") &&
      i1.readsRegs.includes("x16") &&
      i1.memAccess.length === 1;
    const okBr = i2.opClass === "jmp_indirect" && i2.opName === "br" && i2.readsRegs.includes("x16");
    if (!okAdrp || !okLdr || !okBr) return false;
    const pcPage = Math.floor((startVa + ins.offset) / 4096) * 4096;
    const slotVa = pcPage + ins.immediate! + i1.memAccess[0]!.disp;
    if (!externalPointerSlots.has(slotVa)) return false;
    i += 3;
  }
  return true;
}

function classifyEncoding(target: ForeignMachOTargetId, insn: DecodedInsn): MachOSyscallEncoding | null {
  if (target === "darwin-x86_64") {
    if (insn.opName === "syscall") return "syscall";
    if (insn.opName === "sysenter") return "sysenter";
    if (insn.opName === "int" && insn.immediate === 0x80) return "int80";
    return null;
  }
  if (insn.opName === "svc") return "svc";
  if (insn.opName === "hvc") return "hvc";
  if (insn.opName === "smc") return "smc";
  return null;
}

function countRawSyscallPatternsX64(bytes: readonly number[]): number {
  let n = 0;
  for (let i = 0; i + 1 < bytes.length; i++) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    if ((b0 === 0x0f && (b1 === 0x05 || b1 === 0x34)) || (b0 === 0xcd && b1 === 0x80)) {
      n++;
    }
  }
  return n;
}

function countRawSyscallPatternsArm64(bytes: readonly number[]): number {
  let n = 0;
  for (let i = 0; i + 3 < bytes.length; i += 4) {
    const word = (bytes[i]! | (bytes[i + 1]! << 8) | (bytes[i + 2]! << 16) | (bytes[i + 3]! << 24)) >>> 0;
    // svc/hvc/smc: (word & 0xffe0001c) === 0xd4000000 and (word & 3) in {1,2,3}
    if (((word & 0xffe0001c) >>> 0) === 0xd4000000) {
      const ll = word & 3;
      if (ll === 1 || ll === 2 || ll === 3) n++;
    }
  }
  return n;
}

function buildInventoryFromParsed(
  bytes: Uint8Array,
  macho: ParsedForeignMachO,
  matchFilter: string | null,
  allowedFrameworkNames?: ReadonlySet<string>,
): ForeignMachOSyscallInventoryReport {
  const stubByVa = new Map<number, string>();
  for (let i = 0; i < macho.stubs.length; i++) {
    const st = macho.stubs[i]!;
    stubByVa.set(st.vaddr, st.target_symbol);
  }
  const externalPointerSlots = new Set<number>(macho.external_pointer_slots);

  let execBytes = 0;
  for (let i = 0; i < macho.sections.length; i++) {
    const sec = macho.sections[i]!;
    if (sec.isExecutable) execBytes += sec.size;
  }

  const sites: MachOSyscallSite[] = [];
  const stubCalls: MachOStubCallSite[] = [];
  const stubCallCounts = new Map<string, number>();
  let falsePositivesFiltered = 0;
  let totalDecodedBytes = 0;
  let scanRangeCount = 0;
  let truncated = false;
  const seenGapRanges = new Set<string>();
  const reportedOffsets = new Set<number>();
  const embeddedFalsePositiveOffsets = new Set<number>();

  const textSymbols: MachOSymbolEntry[] = [];
  for (let i = 0; i < macho.symbols.length; i++) {
    const sym = macho.symbols[i]!;
    if (!sym.is_text || sym.size <= 0) continue;
    if (matchFilter !== null && matchFilter.length > 0) {
      if (sym.name.indexOf(matchFilter) < 0 && sym.unprefixed_name.indexOf(matchFilter) < 0) {
        continue;
      }
    }
    textSymbols.push(sym);
  }

  // Identify overlapping symbol spans so a decoy symbol cannot exempt a split-symbol trap.
  const sortedTextSyms = textSymbols
    .map((s, idx) => ({ s, idx, start: s.file_offset, end: s.file_offset + s.size }))
    .sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  const overlappingSymIdx = new Set<number>();
  let maxSymEnd = -1;
  let maxSymEndIdx = -1;
  for (let i = 0; i < sortedTextSyms.length; i++) {
    const cur = sortedTextSyms[i]!;
    if (cur.start < maxSymEnd) {
      overlappingSymIdx.add(cur.idx);
      if (maxSymEndIdx >= 0) overlappingSymIdx.add(maxSymEndIdx);
    }
    if (cur.end > maxSymEnd) {
      maxSymEnd = cur.end;
      maxSymEndIdx = cur.idx;
    }
  }

  // Pass 1 decoded ranges + whole-image branch target VAs so cross-range jumps past constant setup
  // break syscall number recovery fail-closed!
  type DecodedMachORange = {
    readonly symName: string | null;
    readonly startVa: number;
    readonly fileOff: number;
    readonly slice: readonly number[];
    readonly rawCount: number;
    readonly insns: readonly DecodedInsn[];
    readonly allowInteriorExemption: boolean;
  };
  const decodedRanges: DecodedMachORange[] = [];
  // `codeAndEntryTargets` tracks EVERY target from actual decoded executable code (symbols,
  // section gaps, unsectioned RX code), defined symbols, and LC_MAIN entryoff — updated LIVE
  // across ALL of Pass 1 (never snapshotted early!).
  // `wholeImageBranchTargetVas` is the union of `codeAndEntryTargets` plus header-derived targets.
  const codeAndEntryTargets = new Set<number>();
  const wholeImageBranchTargetVas = new Set<number>();
  for (let i = 0; i < macho.symbols.length; i++) {
    codeAndEntryTargets.add(macho.symbols[i]!.vaddr);
    wholeImageBranchTargetVas.add(macho.symbols[i]!.vaddr);
  }
  for (let i = 0; i < macho.init_term_entries.length; i++) {
    const itVa = macho.init_term_entries[i]!;
    codeAndEntryTargets.add(itVa);
    wholeImageBranchTargetVas.add(itVa);
  }
  if (macho.entryoff !== null) {
    let textSegVmaddr: number | null = null;
    for (let i = 0; i < macho.segments.length; i++) {
      const seg = macho.segments[i]!;
      if (seg.segname === "__TEXT" || (seg.fileoff === 0 && seg.filesize > 0)) {
        textSegVmaddr = seg.vmaddr;
        break;
      }
    }
    if (textSegVmaddr !== null) {
      codeAndEntryTargets.add(textSegVmaddr + macho.entryoff);
      wholeImageBranchTargetVas.add(textSegVmaddr + macho.entryoff);
    }
  }
  let wholeImageHasIndirectJump = false;
  let wholeImageHasRet = false;
  let wholeImageMutatesReturnControl = false;
  let wholeImageHasUndecodableRange = macho.has_legacy_thread_entry || macho.has_unparseable_init_term;
  let wholeImageHasUndecodableCodeRange = macho.has_legacy_thread_entry || macho.has_unparseable_init_term;

  const decodeAndRecordRange = (
    symName: string | null,
    startVa: number,
    fileOff: number,
    size: number,
    allowInteriorExemption: boolean,
    isStubSection: boolean,
    isInsnSection = true,
  ): void => {
    if (size <= 0 || fileOff + size > bytes.length) return;
    if (symName === null) {
      const gapKey = `${String(startVa)}:${String(fileOff)}:${String(size)}`;
      if (seenGapRanges.has(gapKey)) return;
      seenGapRanges.add(gapKey);
    }
    scanRangeCount += 1;
    if (scanRangeCount > MAX_MACHO_SCAN_RANGES || sites.length >= MAX_MACHO_INVENTORY_SITES) {
      truncated = true;
      return;
    }
    if (size > MAX_SYMBOL_DECODE_BYTES) {
      truncated = true;
    }
    const sliceLen = Math.min(size, MAX_SYMBOL_DECODE_BYTES);
    const slice: number[] = [];
    for (let i = 0; i < sliceLen; i++) {
      slice.push(bytes[fileOff + i]!);
    }

    const rawCount =
      macho.target === "darwin-x86_64"
        ? countRawSyscallPatternsX64(slice)
        : countRawSyscallPatternsArm64(slice);

    if (totalDecodedBytes + sliceLen > MAX_TOTAL_DECODED_BYTES) {
      truncated = true;
      if (rawCount > 0) {
        sites.push({
          vaddr: "0x" + startVa.toString(16),
          file_offset: fileOff,
          encoding: macho.target === "darwin-x86_64" ? "syscall" : "svc",
          bytes_hex: "",
          symbol: symName,
          in_decoded_insn: false,
          status: "unknown",
          syscall_class: "unknown",
          raw_syscall_number: null,
          syscall_number: null,
          syscall_name: null,
          tier: null,
          permanently_forbidden: false,
          reason: "global symbol decode budget exceeded",
        });
      }
      return;
    }
    totalDecodedBytes += sliceLen;

    const dec = decodeForArch(archById(macho.arch_id) ?? DEFAULT_ARCH, slice);
    if (dec.ok === false) {
      // Pure alignment/trap padding (`0x00`, `0x90`, `0xcc`) in an uncovered gap contains no branches;
      // ANY other undecodable executable range (code OR executable data section) marks whole-image
      // CFG incomplete, breaking constant syscall recovery AND disabling embedded-opcode exemptions!
      let isPurePaddingGap = symName === null;
      if (isPurePaddingGap) {
        for (let i = 0; i < slice.length; i++) {
          const b = slice[i]!;
          if (b !== 0x00 && b !== 0x90 && b !== 0xcc) {
            isPurePaddingGap = false;
            break;
          }
        }
      }
      if (!isPurePaddingGap) {
        wholeImageHasUndecodableRange = true;
        wholeImageHasUndecodableCodeRange = true;
      }
      // Fall back to byte-literal fail-closed scan if a range contains an unsupported opcode.
      if (macho.target === "darwin-x86_64") {
        for (let i = 0; i + 1 < slice.length && sites.length < MAX_MACHO_INVENTORY_SITES; i++) {
          const b0 = slice[i]!;
          const b1 = slice[i + 1]!;
          let enc: MachOSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          reportedOffsets.add(fileOff + i);
          sites.push({
            vaddr: "0x" + (startVa + i).toString(16),
            file_offset: fileOff + i,
            encoding: enc,
            bytes_hex: toHex([b0, b1]),
            symbol: symName,
            in_decoded_insn: false,
            status: "unknown",
            syscall_class: "unknown",
            raw_syscall_number: null,
            syscall_number: null,
            syscall_name: null,
            tier: null,
            permanently_forbidden: enc === "sysenter" || enc === "int80",
            reason: `symbol decode failed (${dec.code}); raw ${enc} bytes reported fail-closed`,
          });
        }
      } else {
        for (let i = 0; i + 3 < slice.length && sites.length < MAX_MACHO_INVENTORY_SITES; i += 4) {
          const word = (slice[i]! | (slice[i + 1]! << 8) | (slice[i + 2]! << 16) | (slice[i + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: MachOSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          reportedOffsets.add(fileOff + i);
          sites.push({
            vaddr: "0x" + (startVa + i).toString(16),
            file_offset: fileOff + i,
            encoding: enc,
            bytes_hex: toHex(slice.slice(i, i + 4)),
            symbol: symName,
            in_decoded_insn: false,
            status: "unknown",
            syscall_class: "unknown",
            raw_syscall_number: null,
            syscall_number: null,
            syscall_name: null,
            tier: null,
            permanently_forbidden: enc === "hvc" || enc === "smc",
            reason: `symbol decode failed (${dec.code}); raw ${enc} word reported fail-closed`,
          });
        }
      }
      return;
    }

    // Collect whole-image branch target VAs and indirect jumps from every decoded range.
    // Only exempt `jmp_indirect` inside S_SYMBOL_STUBS when the range decodes strictly to the
    // canonical dyld stub shape (`jmp [rip+disp]` on x64; `adrp x16; ldr x16; br x16` on arm64).
    const canonicalStub =
      isStubSection && isCanonicalMachOStubRange(macho.target, startVa, dec.insns, externalPointerSlots);
    for (let i = 0; i < dec.insns.length; i++) {
      const ins = dec.insns[i]!;
      const isArm64NonX30Ret =
        macho.target === "darwin-aarch64" &&
        (ins.opClass === "ret" || ins.opName.startsWith("ret")) &&
        (ins.srcReg !== "x30" || ins.opName === "retaa" || ins.opName === "retab");
      const isArm64RegBranch =
        macho.target === "darwin-aarch64" &&
        (ins.opName === "br" ||
          ins.opName === "blr" ||
          ins.opName.startsWith("braa") ||
          ins.opName.startsWith("brab") ||
          ins.opName.startsWith("blraa") ||
          ins.opName.startsWith("blrab"));
      if (
        (!canonicalStub && (ins.opClass === "jmp_indirect" || isArm64RegBranch)) ||
        ins.opClass === "call_indirect" ||
        (ins.opClass === "call" && ins.branchTarget === null) ||
        isArm64NonX30Ret
      ) {
        wholeImageHasIndirectJump = true;
      }
      if (ins.branchTarget !== null && (ins.opClass === "jmp" || ins.opClass === "jcc" || ins.opClass === "call")) {
        const tVa = startVa + ins.branchTarget;
        codeAndEntryTargets.add(tVa);
        wholeImageBranchTargetVas.add(tVa);
      }
      if (
        ins.opName === "iret" ||
        ins.opName === "iretq" ||
        ins.opName === "eret" ||
        ins.opName === "sysret" ||
        ins.opName === "retf" ||
        ins.opName === "lret"
      ) {
        wholeImageHasIndirectJump = true;
      }
      if (ins.opClass === "ret" || ins.opName === "ret" || ins.opName === "retq" || ins.opName.startsWith("ret")) {
        wholeImageHasRet = true;
      }
      // Track stack / return-address manipulation across the ENTIRE executable image (not per symbol
      // range!) so splitting `push` and `ret` across adjacent symbols STILL fails closed!
      if (
        ins.opName === "push" ||
        ins.opName === "pop" ||
        ins.writesRegs.some((r) => r === "rsp" || r === "esp" || r === "sp" || r === "x30" || r === "lr") ||
        ins.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite")
      ) {
        wholeImageMutatesReturnControl = true;
      }
    }
    decodedRanges.push({
      symName,
      startVa,
      fileOff,
      slice,
      rawCount,
      insns: dec.insns,
      allowInteriorExemption,
    });
  };

  // Pass 1: Decode all text symbols and uncovered executable gaps (over disjoint merged intervals).
  const allCoveredSpans: { readonly start: number; readonly end: number }[] = [];
  for (let i = 0; i < textSymbols.length; i++) {
    const sym = textSymbols[i]!;
    decodeAndRecordRange(sym.name, sym.vaddr, sym.file_offset, sym.size, !overlappingSymIdx.has(i), false);
    allCoveredSpans.push({ start: sym.file_offset, end: sym.file_offset + sym.size });
  }

  const rawExecSpans: { readonly start: number; readonly end: number; readonly vaBase: number; readonly isStub: boolean; readonly isInsn: boolean }[] = [];
  if (matchFilter === null || matchFilter.length === 0) {
    for (let i = 0; i < macho.sections.length; i++) {
      const sec = macho.sections[i]!;
      if (!sec.isExecutable || sec.size <= 0) continue;
      const secStart = sec.offset;
      const secEnd = Math.min(bytes.length, secStart + sec.size);
      if (secEnd <= secStart) continue;
      const secType = sec.flags & 0xff;
      const isInsn = sec.isStubs || (sec.flags & 0x80000400) !== 0 || (sec.sectname === "__text" && secType === 0);
      rawExecSpans.push({ start: secStart, end: secEnd, vaBase: sec.addr, isStub: sec.isStubs, isInsn });
    }
    rawExecSpans.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
    // Only merge adjacent/overlapping spans when they share the exact same linear file->VA mapping
    // (`vaBase - start`) and stub classification; otherwise keep them separate so VAs never drift
    // and non-existent runtime fallthroughs are never created.
    const disjointExec: { start: number; end: number; vaBase: number; isStub: boolean; isInsn: boolean }[] = [];
    for (let i = 0; i < rawExecSpans.length; i++) {
      const sp = rawExecSpans[i]!;
      if (disjointExec.length === 0) {
        disjointExec.push({ start: sp.start, end: sp.end, vaBase: sp.vaBase, isStub: sp.isStub, isInsn: sp.isInsn });
      } else {
        const prev = disjointExec[disjointExec.length - 1]!;
        const sameMapping = sp.vaBase - sp.start === prev.vaBase - prev.start;
        if (sp.start <= prev.end && sameMapping && sp.isStub === prev.isStub && sp.isInsn === prev.isInsn) {
          if (sp.end > prev.end) prev.end = sp.end;
        } else {
          disjointExec.push({ start: sp.start, end: sp.end, vaBase: sp.vaBase, isStub: sp.isStub, isInsn: sp.isInsn });
        }
      }
    }

    allCoveredSpans.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
    let covIdx = 0;
    for (let i = 0; i < disjointExec.length; i++) {
      if (truncated) break;
      const iv = disjointExec[i]!;
      let cursor = iv.start;
      while (covIdx < allCoveredSpans.length && allCoveredSpans[covIdx]!.end <= iv.start) {
        covIdx++;
      }
      let k = covIdx;
      while (k < allCoveredSpans.length && allCoveredSpans[k]!.start < iv.end) {
        if (truncated) break;
        const cov = allCoveredSpans[k]!;
        if (cov.start > cursor) {
          const gapEnd = Math.min(cov.start, iv.end);
          const rel = cursor - iv.start;
          decodeAndRecordRange(null, iv.vaBase + rel, cursor, gapEnd - cursor, false, iv.isStub, iv.isInsn);
        }
        if (cov.end > cursor) cursor = Math.min(cov.end, iv.end);
        k++;
      }
      if (!truncated && cursor < iv.end) {
        const rel = cursor - iv.start;
        decodeAndRecordRange(null, iv.vaBase + rel, cursor, iv.end - cursor, false, iv.isStub, iv.isInsn);
      }
    }

    // Also discover control flow across EVERY unsectioned executable byte range inside executable
    // LC_SEGMENT_64 segments (outside declared sections, keyed by (VA - fileoff) mapping delta!)
    // AND scan executable-mapped Mach-O header/load-command bytes [0, cmds_end) for any branch or
    // indirect jump/call targeting executable code so header metadata can never hide a jump-over gadget!
    const declaredSecSpansByMapping = new Map<number, { start: number; end: number }[]>();
    for (let i = 0; i < macho.sections.length; i++) {
      const s = macho.sections[i]!;
      if (s.isZeroFill || s.size <= 0 || s.offset + s.size > bytes.length) continue;
      const delta = s.addr - s.offset;
      let arr = declaredSecSpansByMapping.get(delta);
      if (arr === undefined) {
        arr = [];
        declaredSecSpansByMapping.set(delta, arr);
      }
      arr.push({ start: s.offset, end: s.offset + s.size });
    }
    for (const arr of declaredSecSpansByMapping.values()) {
      arr.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
    }
    const execVaRanges = macho.segments
      .filter((s) => ((s.initprot & 4) !== 0 || (s.maxprot & 4) !== 0) && s.filesize > 0)
      .map((s) => ({ lo: s.vmaddr, hi: s.vmaddr + Math.max(s.vmsize, s.filesize) }))
      .sort((a, b) => a.lo - b.lo);
    // O(log N) binary search over disjoint sorted executable segment VA ranges.
    const vaInExecSegment = (va: number): boolean => {
      let lo = 0;
      let hi = execVaRanges.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (execVaRanges[mid]!.lo <= va) lo = mid + 1;
        else hi = mid;
      }
      const idx = lo - 1;
      return idx >= 0 && va < execVaRanges[idx]!.hi;
    };
    // Record EVERY header-derived branch target landing inside ANY executable segment (regardless
    // of whether that segment is at a LOWER or HIGHER VA than the header!), ignoring only
    // accidental header-byte-to-same-header self-references.
    const addHeaderBranchTarget = (tVa: number, hdrStartVa: number, hdrEndVa: number): void => {
      if (vaInExecSegment(tVa) && !(tVa >= hdrStartVa && tVa < hdrEndVa)) {
        wholeImageBranchTargetVas.add(tVa);
      }
    };
    let unsecPreScanBytes = 0;
    // Scans executable-mapped Mach-O header/load-command bytes [seg.fileoff, prefixEnd) for EVERY
    // x86-64 / ARM64 control-transfer opcode, reading operands continuously up to `segEnd` (NEVER
    // clamping operand reads at `prefixEnd`) so instructions straddling `cmds_end` into code/slack
    // are ALWAYS discovered with zero blind boundary!
    const scanHeaderPrefixBranches = (seg: MachOSegment64, prefixEnd: number, segEnd: number): void => {
      const scanEnd = Math.min(bytes.length, prefixEnd);
      const operandEnd = Math.min(bytes.length, segEnd);
      const hdrStartVa = seg.vmaddr;
      const hdrEndVa = seg.vmaddr + (scanEnd - seg.fileoff);
      const scanLen = scanEnd - seg.fileoff;
      if (scanLen <= 0 || truncated) return;
      if (unsecPreScanBytes + scanLen > MAX_CONTIG_SCAN_BYTES) {
        truncated = true;
        return;
      }
      unsecPreScanBytes += scanLen;
      if (macho.target === "darwin-x86_64") {
        for (let p = seg.fileoff; p < scanEnd; p++) {
          const b0 = bytes[p]!;
          const pcVa = seg.vmaddr + (p - seg.fileoff);
          if ((b0 === 0xeb || (b0 >= 0x70 && b0 <= 0x7f) || (b0 >= 0xe0 && b0 <= 0xe3)) && p + 2 <= operandEnd) {
            // JMP rel8 (EB), Jcc rel8 (70..7F), LOOPNE/LOOPE/LOOP/JRCXZ rel8 (E0..E3)
            const rel8 = bytes[p + 1]! >= 128 ? bytes[p + 1]! - 256 : bytes[p + 1]!;
            addHeaderBranchTarget(pcVa + 2 + rel8, hdrStartVa, hdrEndVa);
          } else if (b0 === 0xe9 || b0 === 0xe8) {
            if (p + 5 <= operandEnd) {
              const u32 =
                (bytes[p + 1]! | (bytes[p + 2]! << 8) | (bytes[p + 3]! << 16) | (bytes[p + 4]! << 24)) | 0;
              addHeaderBranchTarget(pcVa + 5 + u32, hdrStartVa, hdrEndVa);
            }
            if (p + 3 <= operandEnd) {
              const raw16 = (bytes[p + 1]! | (bytes[p + 2]! << 8)) & 0xffff;
              const rel16 = raw16 >= 32768 ? raw16 - 65536 : raw16;
              addHeaderBranchTarget(pcVa + 3 + rel16, hdrStartVa, hdrEndVa);
            }
          } else if (b0 === 0x0f && p + 2 <= operandEnd && bytes[p + 1]! >= 0x80 && bytes[p + 1]! <= 0x8f) {
            if (p + 6 <= operandEnd) {
              const u32 =
                (bytes[p + 2]! | (bytes[p + 3]! << 8) | (bytes[p + 4]! << 16) | (bytes[p + 5]! << 24)) | 0;
              addHeaderBranchTarget(pcVa + 6 + u32, hdrStartVa, hdrEndVa);
            }
            if (p + 4 <= operandEnd) {
              const raw16 = (bytes[p + 2]! | (bytes[p + 3]! << 8)) & 0xffff;
              const rel16 = raw16 >= 32768 ? raw16 - 65536 : raw16;
              addHeaderBranchTarget(pcVa + 4 + rel16, hdrStartVa, hdrEndVa);
            }
          } else if (b0 === 0xff && p + 2 <= operandEnd) {
            const reg = (bytes[p + 1]! >>> 3) & 7;
            if (reg === 2 || reg === 3 || reg === 4 || reg === 5) {
              wholeImageHasIndirectJump = true;
            }
          } else if (b0 === 0xc2 || b0 === 0xc3 || b0 === 0xca || b0 === 0xcb || b0 === 0xcf) {
            wholeImageHasRet = true;
          }
        }
      } else {
        const inspectArm64Word = (p: number): void => {
          if (p < seg.fileoff || p + 4 > operandEnd) return;
          const w =
            (bytes[p]! | (bytes[p + 1]! << 8) | (bytes[p + 2]! << 16) | (bytes[p + 3]! << 24)) >>> 0;
          const pcVa = seg.vmaddr + (p - seg.fileoff);
          if (((w & 0x7c000000) >>> 0) === 0x14000000) {
            const raw26 = w & 0x03ffffff;
            const imm26 = (raw26 & 0x02000000) !== 0 ? raw26 - 0x04000000 : raw26;
            addHeaderBranchTarget(pcVa + imm26 * 4, hdrStartVa, hdrEndVa);
          } else if (
            ((w & 0xff000010) >>> 0) === 0x54000000 ||
            ((w & 0x7e000000) >>> 0) === 0x34000000
          ) {
            const raw19 = (w >>> 5) & 0x7ffff;
            const imm19 = (raw19 & 0x40000) !== 0 ? raw19 - 0x80000 : raw19;
            addHeaderBranchTarget(pcVa + imm19 * 4, hdrStartVa, hdrEndVa);
          } else if (((w & 0x7e000000) >>> 0) === 0x36000000) {
            const raw14 = (w >>> 5) & 0x3fff;
            const imm14 = (raw14 & 0x2000) !== 0 ? raw14 - 0x4000 : raw14;
            addHeaderBranchTarget(pcVa + imm14 * 4, hdrStartVa, hdrEndVa);
          } else if (((w & 0xfe1f0000) >>> 0) === 0xd61f0000 || ((w & 0xfe1f0000) >>> 0) === 0xd71f0000) {
            wholeImageHasIndirectJump = true;
          }
        };
        const vaMis = seg.vmaddr & 3;
        const alignDelta = vaMis === 0 ? 0 : 4 - vaMis;
        for (let p = seg.fileoff + alignDelta; p < scanEnd && p + 4 <= operandEnd; p += 4) {
          inspectArm64Word(p);
        }
        // Also inspect all 3 byte-straddling 4-byte windows crossing `scanEnd` (`cmds_end`).
        for (let p = Math.max(seg.fileoff, scanEnd - 3); p < scanEnd; p++) {
          inspectArm64Word(p);
        }
      }
    };
    const seenUnsecTrimCache = new Map<string, { readonly a: number; readonly b: number } | null>();
    const scanUnsectionedSubrange = (seg: MachOSegment64, uStart: number, uEnd: number): void => {
      if (truncated || uEnd <= uStart) return;
      const cacheKey = `${String(uStart)}:${String(uEnd)}`;
      let trimmed = seenUnsecTrimCache.get(cacheKey);
      if (trimmed === undefined) {
        const spanLen = uEnd - uStart;
        if (unsecPreScanBytes + spanLen > MAX_CONTIG_SCAN_BYTES) {
          truncated = true;
          return;
        }
        unsecPreScanBytes += spanLen;
        let hasNonPad = false;
        let firstNonZero = -1;
        let lastNonZero = -1;
        for (let p = uStart; p < uEnd; p++) {
          const b = bytes[p]!;
          if (b !== 0x00) {
            if (firstNonZero < 0) firstNonZero = p;
            lastNonZero = p + 1;
            if (b !== 0x90 && b !== 0xcc) hasNonPad = true;
          }
        }
        trimmed = hasNonPad && firstNonZero >= 0 ? { a: firstNonZero, b: lastNonZero } : null;
        seenUnsecTrimCache.set(cacheKey, trimmed);
      }
      if (trimmed === null) return;
      let a = trimmed.a;
      let b = trimmed.b;
      if (macho.target === "darwin-aarch64") {
        // Align to 4-byte VM boundary on ARM64
        const vaA = seg.vmaddr + (a - seg.fileoff);
        const mis = vaA & 3;
        if (mis !== 0 && a >= mis) a -= mis;
        const lenRem = (b - a) & 3;
        if (lenRem !== 0 && b + (4 - lenRem) <= uEnd) b += 4 - lenRem;
      }
      if (b > a) {
        decodeAndRecordRange(null, seg.vmaddr + (a - seg.fileoff), a, b - a, false, false, true);
      }
    };
    for (let i = 0; i < macho.segments.length && !truncated; i++) {
      const seg = macho.segments[i]!;
      const segExec = (seg.initprot & 4) !== 0 || (seg.maxprot & 4) !== 0;
      if (!segExec || seg.filesize <= 0) continue;
      const segEnd = Math.min(bytes.length, seg.fileoff + seg.filesize);
      if (seg.fileoff < macho.cmds_end && macho.cmds_end > 0) {
        scanHeaderPrefixBranches(seg, Math.min(segEnd, macho.cmds_end), segEnd);
      }
      let cursor = seg.fileoff < macho.cmds_end ? Math.min(segEnd, macho.cmds_end) : seg.fileoff;
      const declaredSecSpans = declaredSecSpansByMapping.get(seg.vmaddr - seg.fileoff) ?? [];
      for (let j = 0; j < declaredSecSpans.length && !truncated; j++) {
        const ds = declaredSecSpans[j]!;
        if (ds.end <= cursor) continue;
        if (ds.start >= segEnd) break;
        if (ds.start > cursor) {
          scanUnsectionedSubrange(seg, cursor, Math.min(ds.start, segEnd));
        }
        if (ds.end > cursor) cursor = Math.min(ds.end, segEnd);
      }
      if (!truncated && cursor < segEnd) {
        scanUnsectionedSubrange(seg, cursor, segEnd);
      }
    }

    // Sorted whole-image entry/symbol/branch targets for O(log N) mid-instruction target checks.
    const sortedTargets = Array.from(wholeImageBranchTargetVas).sort((a, b) => a - b);
    const hasInteriorTargetVa = (insStartVa: number, insEndVa: number): boolean => {
      let lo = 0;
      let hi = sortedTargets.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (sortedTargets[mid]! <= insStartVa) lo = mid + 1;
        else hi = mid;
      }
      return lo < sortedTargets.length && sortedTargets[lo]! < insEndVa;
    };
    // Any direct target landing strictly inside ANY decoded executable instruction anywhere in the
    // image invalidates straight-line constant recovery fail-closed!
    let wholeImageHasMidInsnTarget = false;
    for (let r = 0; r < decodedRanges.length && !wholeImageHasMidInsnTarget; r++) {
      const dr = decodedRanges[r]!;
      for (let i = 0; i < dr.insns.length; i++) {
        const ins = dr.insns[i]!;
        if (ins.length >= 2 && hasInteriorTargetVa(dr.startVa + ins.offset, dr.startVa + ins.offset + ins.length)) {
          wholeImageHasMidInsnTarget = true;
          break;
        }
      }
    }

    // Post-Pass-1 fixed-point guard (runs ONLY AFTER every declared section, unsectioned RX range,
    // and header-prefix scan has populated `codeAndEntryTargets` and `wholeImageBranchTargetVas`!):
    //   1. Any code/entry/symbol target landing inside ANY executable-mapped Mach-O header prefix
    //      `[seg.vmaddr, seg.vmaddr + (cmds_end - seg.fileoff) + 15)` fails closed.
    //   2. Any code/entry/symbol target landing OUTSIDE all mapped executable segments fails closed.
    const headerGuardRanges: { readonly lo: number; readonly hi: number }[] = [];
    for (let i = 0; i < macho.segments.length; i++) {
      const seg = macho.segments[i]!;
      const segExec = (seg.initprot & 4) !== 0 || (seg.maxprot & 4) !== 0;
      if (segExec && seg.filesize > 0 && seg.fileoff < macho.cmds_end && macho.cmds_end > 0) {
        const hdrMappedLen = Math.min(seg.filesize, macho.cmds_end - seg.fileoff);
        headerGuardRanges.push({ lo: seg.vmaddr, hi: seg.vmaddr + hdrMappedLen + 15 });
      }
    }
    for (const tVa of codeAndEntryTargets) {
      if (!vaInExecSegment(tVa)) {
        wholeImageHasUndecodableRange = true;
        break;
      }
      for (let i = 0; i < headerGuardRanges.length; i++) {
        const hr = headerGuardRanges[i]!;
        if (tVa >= hr.lo && tVa < hr.hi) {
          wholeImageHasUndecodableRange = true;
          break;
        }
      }
      if (wholeImageHasUndecodableRange) break;
    }

    // Account for callback-taking imports (e.g. `qsort`, `bsearch`, `pthread_create`), memory-writing
    // imports (which can overwrite `[rsp]` before `ret`), and kernel control-transfer / memory-writing
    // syscalls (e.g. `sigaction`/`sigreturn` signal trampolines or `read(fd, rsp, 8); ret` kernel-written
    // return addresses) before deciding whole-image CFG certainty!
    const allImportedNames = new Set<string>();
    for (let i = 0; i < macho.undefined_symbols.length; i++) allImportedNames.add(macho.undefined_symbols[i]!);
    for (let i = 0; i < macho.stubs.length; i++) allImportedNames.add(macho.stubs[i]!.target_symbol);
    for (let i = 0; i < macho.import_bindings.length; i++) allImportedNames.add(macho.import_bindings[i]!.symbol);
    for (const impName of allImportedNames) {
      if (isCallbackTakingDarwinImport(impName)) {
        wholeImageHasIndirectJump = true;
      }
      if (isMemoryWritingDarwinImport(impName)) {
        wholeImageMutatesReturnControl = true;
      }
    }
    const baseCfgUncertain =
      wholeImageHasIndirectJump ||
      (wholeImageHasRet && wholeImageMutatesReturnControl) ||
      wholeImageHasUndecodableRange ||
      wholeImageHasUndecodableCodeRange ||
      wholeImageHasMidInsnTarget;
    for (let r = 0; r < decodedRanges.length && !wholeImageHasIndirectJump; r++) {
      const dr = decodedRanges[r]!;
      for (let i = 0; i < dr.insns.length; i++) {
        const ins = dr.insns[i]!;
        const enc = classifyEncoding(macho.target, ins);
        if (enc === null) continue;
        if (enc !== "syscall" && enc !== "svc") {
          wholeImageHasIndirectJump = true;
          break;
        }
        if (enc === "svc" && ins.immediate !== 0x80) {
          wholeImageHasIndirectJump = true;
          break;
        }
        const rawNr =
          macho.target === "darwin-x86_64"
            ? recoverX64ConstantRax(dr.insns, i, dr.startVa, sortedTargets, baseCfgUncertain)
            : recoverArm64ConstantX16(dr.insns, i, dr.startVa, sortedTargets, baseCfgUncertain);
        if (rawNr === null) {
          wholeImageHasIndirectJump = true;
          break;
        }
        const decSc =
          macho.target === "darwin-x86_64"
            ? decodeDarwinX64SyscallReg(rawNr)
            : decodeDarwinArm64SyscallReg(rawNr);
        if (
          decSc.name === null ||
          decSc.syscallClass === "mdep" ||
          isControlTransferDarwinSyscall(decSc.name)
        ) {
          wholeImageHasIndirectJump = true;
          break;
        }
        if (isMemoryWritingDarwinSyscall(decSc.name)) {
          wholeImageMutatesReturnControl = true;
        }
      }
    }

    // Whole-image fail-closed uncertainty flag: ANY indirect control flow, unverified return
    // (stack/LR mutation or kernel/import memory write + ret ANYWHERE across the image), undecodable
    // executable range, or mid-instruction target disables BOTH constant syscall recovery AND ALL
    // embedded-opcode exemptions!
    const wholeImageHasUnverifiedRet = wholeImageHasRet && wholeImageMutatesReturnControl;
    const wholeImageCfgUncertain =
      wholeImageHasIndirectJump ||
      wholeImageHasUnverifiedRet ||
      wholeImageHasUndecodableRange ||
      wholeImageHasUndecodableCodeRange ||
      wholeImageHasMidInsnTarget;

    // Pass 2: Analyze every decoded range using the complete whole-image branch-target set!
    for (let r = 0; r < decodedRanges.length; r++) {
      const dr = decodedRanges[r]!;
      const { symName, startVa, fileOff, slice, rawCount, insns, allowInteriorExemption } = dr;
      let decodedSyscallInsns = 0;
      for (let i = 0; i < insns.length; i++) {
        const ins = insns[i]!;
        if (ins.opClass === "call" && ins.branchTarget !== null) {
          const targetVa = startVa + ins.branchTarget;
          const stubTarget = stubByVa.get(targetVa);
          if (stubTarget !== undefined) {
            const implied = impliedDarwinSyscallsForSymbol(stubTarget, allowedFrameworkNames);
            const forbidden = implied.some((s) => isPermanentlyForbiddenDarwinSyscall(s));
            stubCalls.push({
              vaddr: "0x" + (startVa + ins.offset).toString(16),
              file_offset: fileOff + ins.offset,
              caller_symbol: symName,
              target_symbol: stubTarget,
              via: "stub",
              implied_syscalls: implied,
              permanently_forbidden: forbidden,
            });
            stubCallCounts.set(stubTarget, (stubCallCounts.get(stubTarget) ?? 0) + 1);
          }
        }

        const enc = classifyEncoding(macho.target, ins);
        if (enc === null) {
          if (allowInteriorExemption && macho.target === "darwin-x86_64" && ins.length >= 2) {
            const insStartVa = startVa + ins.offset;
            const insEnd = ins.offset + ins.length;
            const insEndVa = startVa + insEnd;
            const midReachable =
              wholeImageCfgUncertain || hasInteriorTargetVa(insStartVa, insEndVa);
            for (let p = ins.offset; p + 2 <= insEnd; p++) {
              const b0 = slice[p]!;
              const b1 = slice[p + 1]!;
              let embEnc: MachOSyscallEncoding | null = null;
              if (b0 === 0x0f && b1 === 0x05) embEnc = "syscall";
              else if (b0 === 0x0f && b1 === 0x34) embEnc = "sysenter";
              else if (b0 === 0xcd && b1 === 0x80) embEnc = "int80";
              if (embEnc === null) continue;
              if (midReachable) {
                if (!reportedOffsets.has(fileOff + p)) {
                  if (sites.length >= MAX_MACHO_INVENTORY_SITES) {
                    truncated = true;
                  } else {
                    reportedOffsets.add(fileOff + p);
                    sites.push({
                      vaddr: "0x" + (startVa + p).toString(16),
                      file_offset: fileOff + p,
                      encoding: embEnc,
                      bytes_hex: toHex([b0, b1]),
                      symbol: symName,
                      in_decoded_insn: false,
                      status: "unknown",
                      syscall_class: "unknown",
                      raw_syscall_number: null,
                      syscall_number: null,
                      syscall_name: null,
                      tier: "forbidden",
                      permanently_forbidden: true,
                      reason: `embedded ${embEnc} bytes reachable via mid-instruction target or unverified indirect jump`,
                    });
                  }
                }
              } else {
                embeddedFalsePositiveOffsets.add(fileOff + p);
                falsePositivesFiltered += 1;
              }
            }
          }
          continue;
        }
        decodedSyscallInsns += 1;
        if (sites.length >= MAX_MACHO_INVENTORY_SITES) {
          truncated = true;
          continue;
        }
        reportedOffsets.add(fileOff + ins.offset);
        const insBytes = slice.slice(ins.offset, ins.offset + ins.length);
        if (enc === "sysenter" || enc === "int80" || enc === "hvc" || enc === "smc") {
          sites.push({
            vaddr: "0x" + (startVa + ins.offset).toString(16),
            file_offset: fileOff + ins.offset,
            encoding: enc,
            bytes_hex: toHex(insBytes),
            symbol: symName,
            in_decoded_insn: true,
            status: "unknown",
            syscall_class: "unknown",
            raw_syscall_number: null,
            syscall_number: null,
            syscall_name: null,
            tier: "forbidden",
            permanently_forbidden: true,
            reason: `${enc} encoding is permanently refused on ${macho.target}`,
          });
          continue;
        }
        if (enc === "svc" && ins.immediate !== 0x80) {
          sites.push({
            vaddr: "0x" + (startVa + ins.offset).toString(16),
            file_offset: fileOff + ins.offset,
            encoding: enc,
            bytes_hex: toHex(insBytes),
            symbol: symName,
            in_decoded_insn: true,
            status: "unknown",
            syscall_class: "unknown",
            raw_syscall_number: null,
            syscall_number: null,
            syscall_name: null,
            tier: "forbidden",
            permanently_forbidden: true,
            reason: `macOS AArch64 requires svc #0x80 (got svc #0x${String((ins.immediate ?? 0).toString(16))})`,
          });
          continue;
        }

        const cfgIncomplete = wholeImageCfgUncertain;
        const rawNr =
          macho.target === "darwin-x86_64"
            ? recoverX64ConstantRax(insns, i, startVa, sortedTargets, cfgIncomplete)
            : recoverArm64ConstantX16(insns, i, startVa, sortedTargets, cfgIncomplete);

        if (rawNr === null) {
          sites.push({
            vaddr: "0x" + (startVa + ins.offset).toString(16),
            file_offset: fileOff + ins.offset,
            encoding: enc,
            bytes_hex: toHex(insBytes),
            symbol: symName,
            in_decoded_insn: true,
            status: "unknown",
            syscall_class: "unknown",
            raw_syscall_number: null,
            syscall_number: null,
            syscall_name: null,
            tier: null,
            permanently_forbidden: false,
            reason: `syscall register (${macho.target === "darwin-x86_64" ? "rax" : "x16"}) is not a straight-line constant`,
          });
          continue;
        }

        const decoded =
          macho.target === "darwin-x86_64"
            ? decodeDarwinX64SyscallReg(rawNr)
            : decodeDarwinArm64SyscallReg(rawNr);

        sites.push({
          vaddr: "0x" + (startVa + ins.offset).toString(16),
          file_offset: fileOff + ins.offset,
          encoding: enc,
          bytes_hex: toHex(insBytes),
          symbol: symName,
          in_decoded_insn: true,
          status: decoded.name !== null ? "conditional" : "unknown",
          syscall_class: decoded.syscallClass,
          raw_syscall_number: rawNr,
          syscall_number: decoded.number,
          syscall_name: decoded.name,
          tier: decoded.tier,
          permanently_forbidden: decoded.permanentlyForbidden,
          reason:
            decoded.name !== null
              ? `constant ${decoded.syscallClass} syscall ${decoded.name} (${String(decoded.number)})`
              : `unrecognized ${macho.target} syscall register value 0x${(rawNr >>> 0).toString(16)}`,
        });
      }
      if (macho.target !== "darwin-x86_64" && rawCount > decodedSyscallInsns) {
        falsePositivesFiltered += rawCount - decodedSyscallInsns;
      }
    }

    // Pass 3: Contiguous byte-literal raw trap sweep over DISJOINT executable intervals with global budget!
    let contigBytesScanned = 0;
    for (let i = 0; i < disjointExec.length; i++) {
      if (truncated) break;
      const iv = disjointExec[i]!;
      const ivLen = iv.end - iv.start;
      if (contigBytesScanned + ivLen > MAX_CONTIG_SCAN_BYTES) {
        truncated = true;
        break;
      }
      contigBytesScanned += ivLen;
      if (macho.target === "darwin-x86_64") {
        for (let pos = iv.start; pos + 1 < iv.end; pos++) {
          const b0 = bytes[pos]!;
          const b1 = bytes[pos + 1]!;
          let enc: MachOSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          if (reportedOffsets.has(pos) || embeddedFalsePositiveOffsets.has(pos)) continue;
          if (sites.length >= MAX_MACHO_INVENTORY_SITES) {
            truncated = true;
            break;
          }
          reportedOffsets.add(pos);
          const rel = pos - iv.start;
          sites.push({
            vaddr: "0x" + (iv.vaBase + rel).toString(16),
            file_offset: pos,
            encoding: enc,
            bytes_hex: toHex([b0, b1]),
            symbol: null,
            in_decoded_insn: false,
            status: "unknown",
            syscall_class: "unknown",
            raw_syscall_number: null,
            syscall_number: null,
            syscall_name: null,
            tier: "forbidden",
            permanently_forbidden: true,
            reason: `raw ${enc} spans symbol boundary or unattributed executable bytes`,
          });
        }
      } else {
        // Sweep strictly at absolute 4-byte aligned VM addresses (hardware AArch64 instruction grid)
        // so even non-instruction data inside VM_PROT_EXECUTE segments (e.g. __cstring) cannot hide
        // a 4-byte-aligned svc/hvc/smc trap.
        const vaMisalign = iv.vaBase & 3;
        const alignedDelta = vaMisalign === 0 ? 0 : 4 - vaMisalign;
        for (let pos = iv.start + alignedDelta; pos + 3 < iv.end; pos += 4) {
          const word = (bytes[pos]! | (bytes[pos + 1]! << 8) | (bytes[pos + 2]! << 16) | (bytes[pos + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: MachOSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          if (reportedOffsets.has(pos)) continue;
          if (sites.length >= MAX_MACHO_INVENTORY_SITES) {
            truncated = true;
            break;
          }
          reportedOffsets.add(pos);
          const rel = pos - iv.start;
          sites.push({
            vaddr: "0x" + (iv.vaBase + rel).toString(16),
            file_offset: pos,
            encoding: enc,
            bytes_hex: toHex([bytes[pos]!, bytes[pos + 1]!, bytes[pos + 2]!, bytes[pos + 3]!]),
            symbol: null,
            in_decoded_insn: false,
            status: "unknown",
            syscall_class: "unknown",
            raw_syscall_number: null,
            syscall_number: null,
            syscall_name: null,
            tier: "forbidden",
            permanently_forbidden: true,
            reason: `raw ${enc} spans symbol boundary or unattributed executable bytes`,
          });
        }
      }
    }

    // Pass 4: Boundary-straddle & full merged-file union raw trap sweep across EVERY executable
    // LC_SEGMENT_64 (including unsectioned executable segment slack!) AND all executable sections
    // (ignoring stub-class and file->VA mapping splits) + VA-contiguous section boundaries.
    const mergedMachoInput: { start: number; end: number; vaBase: number }[] = rawExecSpans.map((sp) => ({
      start: sp.start,
      end: sp.end,
      vaBase: sp.vaBase,
    }));
    for (let i = 0; i < macho.segments.length; i++) {
      const seg = macho.segments[i]!;
      const segExec = (seg.initprot & 4) !== 0 || (seg.maxprot & 4) !== 0;
      if (!segExec || seg.filesize <= 0) continue;
      const segEnd = Math.min(bytes.length, seg.fileoff + seg.filesize);
      if (segEnd <= seg.fileoff) continue;
      mergedMachoInput.push({ start: seg.fileoff, end: segEnd, vaBase: seg.vmaddr });
    }
    mergedMachoInput.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
    const mergedMachoFile: { start: number; end: number; vaBase: number }[] = [];
    for (let i = 0; i < mergedMachoInput.length; i++) {
      const sp = mergedMachoInput[i]!;
      if (mergedMachoFile.length === 0) {
        mergedMachoFile.push({ start: sp.start, end: sp.end, vaBase: sp.vaBase });
      } else {
        const prev = mergedMachoFile[mergedMachoFile.length - 1]!;
        if (sp.start <= prev.end) {
          if (sp.end > prev.end) prev.end = sp.end;
        } else {
          mergedMachoFile.push({ start: sp.start, end: sp.end, vaBase: sp.vaBase });
        }
      }
    }

    const recordMachOStraddle = (pos: number, vaddr: number, enc: MachOSyscallEncoding, rawBytes: number[]): void => {
      if (reportedOffsets.has(pos)) return;
      if (sites.length >= MAX_MACHO_INVENTORY_SITES) {
        truncated = true;
        return;
      }
      reportedOffsets.add(pos);
      sites.push({
        vaddr: "0x" + vaddr.toString(16),
        file_offset: pos,
        encoding: enc,
        bytes_hex: toHex(rawBytes),
        symbol: null,
        in_decoded_insn: false,
        status: "unknown",
        syscall_class: "unknown",
        raw_syscall_number: null,
        syscall_number: null,
        syscall_name: null,
        tier: "forbidden",
        permanently_forbidden: true,
        reason: `raw ${enc} straddles executable section boundary`,
      });
    };

    for (let i = 0; i < mergedMachoFile.length; i++) {
      if (truncated) break;
      const m = mergedMachoFile[i]!;
      const mLen = m.end - m.start;
      if (contigBytesScanned + mLen > MAX_CONTIG_SCAN_BYTES * 2) {
        truncated = true;
        break;
      }
      contigBytesScanned += mLen;
      if (macho.target === "darwin-x86_64") {
        for (let pos = m.start; pos + 1 < m.end; pos++) {
          const b0 = bytes[pos]!;
          const b1 = bytes[pos + 1]!;
          let enc: MachOSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          if (reportedOffsets.has(pos) || embeddedFalsePositiveOffsets.has(pos)) continue;
          recordMachOStraddle(pos, m.vaBase + (pos - m.start), enc, [b0, b1]);
          if (truncated) break;
        }
      } else {
        const vaMis = m.vaBase & 3;
        const delta = vaMis === 0 ? 0 : 4 - vaMis;
        for (let pos = m.start + delta; pos + 3 < m.end; pos += 4) {
          const word = (bytes[pos]! | (bytes[pos + 1]! << 8) | (bytes[pos + 2]! << 16) | (bytes[pos + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: MachOSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          recordMachOStraddle(pos, m.vaBase + (pos - m.start), enc, [bytes[pos]!, bytes[pos + 1]!, bytes[pos + 2]!, bytes[pos + 3]!]);
          if (truncated) break;
        }
      }
    }

    // Also check VA-contiguous executable sections whose file bytes are non-adjacent.
    const execByVa = macho.sections
      .filter((s) => s.isExecutable && s.size > 0 && s.offset + s.size <= bytes.length)
      .sort((a, b) => a.addr - b.addr);
    for (let i = 1; i < execByVa.length && !truncated; i++) {
      const a = execByVa[i - 1]!;
      const b = execByVa[i]!;
      if (a.addr + a.size !== b.addr) continue;
      const tailLen = Math.min(3, a.size);
      const headLen = Math.min(3, b.size);
      const win: number[] = [];
      for (let t = a.size - tailLen; t < a.size; t++) win.push(bytes[a.offset + t]!);
      for (let h = 0; h < headLen; h++) win.push(bytes[b.offset + h]!);
      if (macho.target === "darwin-x86_64") {
        for (let w = 0; w + 1 < win.length; w++) {
          if (w + 1 < tailLen || w >= tailLen) continue;
          const b0 = win[w]!;
          const b1 = win[w + 1]!;
          let enc: MachOSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          recordMachOStraddle(a.offset + a.size - tailLen + w, b.addr - (tailLen - w), enc, [b0, b1]);
        }
      } else {
        for (let w = 0; w + 3 < win.length; w++) {
          if (w + 3 < tailLen || w >= tailLen) continue;
          const va = b.addr - (tailLen - w);
          if ((va & 3) !== 0) continue;
          const word = (win[w]! | (win[w + 1]! << 8) | (win[w + 2]! << 16) | (win[w + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: MachOSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          recordMachOStraddle(a.offset + a.size - tailLen + w, va, enc, [win[w]!, win[w + 1]!, win[w + 2]!, win[w + 3]!]);
        }
      }
    }
  } else {
    // Filtered (`--match`) inventory mode: analyze matched decoded ranges with local branch targets.
    for (let r = 0; r < decodedRanges.length; r++) {
      const dr = decodedRanges[r]!;
      const { symName, startVa, fileOff, slice, rawCount, insns } = dr;
      let decodedSyscallInsns = 0;
      for (let i = 0; i < insns.length; i++) {
        const ins = insns[i]!;
        if (ins.opClass === "call" && ins.branchTarget !== null) {
          const targetVa = startVa + ins.branchTarget;
          const stubTarget = stubByVa.get(targetVa);
          if (stubTarget !== undefined) {
            const implied = impliedDarwinSyscallsForSymbol(stubTarget, allowedFrameworkNames);
            const forbidden = implied.some((s) => isPermanentlyForbiddenDarwinSyscall(s));
            stubCalls.push({
              vaddr: "0x" + (startVa + ins.offset).toString(16),
              file_offset: fileOff + ins.offset,
              caller_symbol: symName,
              target_symbol: stubTarget,
              via: "stub",
              implied_syscalls: implied,
              permanently_forbidden: forbidden,
            });
            stubCallCounts.set(stubTarget, (stubCallCounts.get(stubTarget) ?? 0) + 1);
          }
        }
        const enc = classifyEncoding(macho.target, ins);
        if (enc === null) continue;
        decodedSyscallInsns += 1;
        if (sites.length >= MAX_MACHO_INVENTORY_SITES) {
          truncated = true;
          continue;
        }
        const insBytes = slice.slice(ins.offset, ins.offset + ins.length);
        const filteredTargets = Array.from(wholeImageBranchTargetVas).sort((a, b) => a - b);
        const cfgIncomplete =
          wholeImageHasIndirectJump ||
          (wholeImageHasRet && wholeImageMutatesReturnControl) ||
          wholeImageHasUndecodableRange;
        const rawNr =
          macho.target === "darwin-x86_64"
            ? recoverX64ConstantRax(insns, i, startVa, filteredTargets, cfgIncomplete)
            : recoverArm64ConstantX16(insns, i, startVa, filteredTargets, cfgIncomplete);
        const decoded =
          rawNr === null
            ? null
            : macho.target === "darwin-x86_64"
              ? decodeDarwinX64SyscallReg(rawNr)
              : decodeDarwinArm64SyscallReg(rawNr);
        sites.push({
          vaddr: "0x" + (startVa + ins.offset).toString(16),
          file_offset: fileOff + ins.offset,
          encoding: enc,
          bytes_hex: toHex(insBytes),
          symbol: symName,
          in_decoded_insn: true,
          status: decoded !== null && decoded.name !== null ? "conditional" : "unknown",
          syscall_class: decoded !== null ? decoded.syscallClass : "unknown",
          raw_syscall_number: rawNr,
          syscall_number: decoded !== null ? decoded.number : null,
          syscall_name: decoded !== null ? decoded.name : null,
          tier: decoded !== null ? decoded.tier : null,
          permanently_forbidden: decoded !== null ? decoded.permanentlyForbidden : false,
          reason:
            decoded !== null && decoded.name !== null
              ? `constant ${decoded.syscallClass} syscall ${decoded.name} (${String(decoded.number)})`
              : "syscall register is not a straight-line constant",
        });
      }
      if (rawCount > decodedSyscallInsns) {
        falsePositivesFiltered += rawCount - decodedSyscallInsns;
      }
    }
  }

  // Build imported symbol summary (combining resolved stub calls + undefined symbols).
  const importedMap = new Map<
    string,
    { hasStub: boolean; hasUndef: boolean; callCount: number }
  >();
  for (const [sym, count] of stubCallCounts) {
    importedMap.set(sym, { hasStub: true, hasUndef: false, callCount: count });
  }
  if (matchFilter === null || matchFilter.length === 0) {
    for (let i = 0; i < macho.undefined_symbols.length; i++) {
      const sym = macho.undefined_symbols[i]!;
      const prev = importedMap.get(sym);
      if (prev === undefined) {
        importedMap.set(sym, { hasStub: false, hasUndef: true, callCount: 0 });
      } else {
        prev.hasUndef = true;
      }
    }
  }

  const importedSymbols: MachOImportedSymbolSummary[] = [];
  const conditionalSet = new Set<string>();
  const forbiddenSet = new Set<string>();

  for (const [sym, info] of importedMap) {
    const cls = classifyDarwinImport(sym, allowedFrameworkNames);
    const implied = cls.syscalls;
    const forbidden = cls.kind === "forbidden";
    const via: "stub" | "undef" | "stub+undef" =
      info.hasStub && info.hasUndef ? "stub+undef" : info.hasStub ? "stub" : "undef";
    importedSymbols.push({
      symbol: sym,
      via,
      call_count: info.callCount,
      implied_syscalls: implied,
      modeled: cls.kind === "modeled",
      permanently_forbidden: forbidden,
    });
    if (cls.kind === "forbidden") {
      forbiddenSet.add(sym);
    }
    for (let k = 0; k < implied.length; k++) {
      const s = implied[k]!;
      conditionalSet.add(s);
      if (isPermanentlyForbiddenDarwinSyscall(s)) forbiddenSet.add(s);
    }
  }
  importedSymbols.sort((a, b) => a.symbol.localeCompare(b.symbol));

  let resolvedCount = 0;
  let unknownCount = 0;
  let forbiddenCount = 0;
  for (let i = 0; i < sites.length; i++) {
    const st = sites[i]!;
    if (st.status === "conditional" && st.syscall_name !== null) {
      resolvedCount++;
      conditionalSet.add(st.syscall_name);
    } else {
      unknownCount++;
    }
    if (st.permanently_forbidden) {
      forbiddenCount++;
      if (st.syscall_name !== null) forbiddenSet.add(st.syscall_name);
    }
  }

  return {
    schema: FOREIGN_MACHO_SYSCALL_INVENTORY_SCHEMA,
    ok: true,
    code: "inventory",
    verified: false,
    whole_image_status: "unknown",
    inventory_status: "conditional",
    macho_sha256: macho.macho_sha256,
    target: macho.target,
    filetype: macho.filetype,
    dylibs: macho.dylibs,
    exec_bytes: execBytes,
    site_count: sites.length,
    resolved_count: resolvedCount,
    unknown_count: unknownCount,
    forbidden_count: forbiddenCount,
    false_positive_bytes_filtered: falsePositivesFiltered,
    stub_call_count: stubCalls.length,
    conditional_syscalls: Array.from(conditionalSet).sort(),
    forbidden_syscalls: Array.from(forbiddenSet).sort(),
    sites,
    stub_calls: stubCalls,
    imported_symbols: importedSymbols,
    truncated,
  };
}

/** Builds a conditional syscall + dylib import inventory for a Mach-O 64-bit binary (or Fat slice via `arch`). */
export function buildForeignMachOSyscallInventory(
  bytes: Uint8Array,
  matchFilter: string | null = null,
  arch: ForeignMachOArchSelector | null = null,
): ForeignMachOSyscallInventoryResult {
  const sliceRes = extractMachOSlice(bytes, arch);
  if (sliceRes.ok === false) return sliceRes;
  const parsed = parseForeignMachO(sliceRes.bytes);
  if (parsed.ok === false) return parsed;
  return buildInventoryFromParsed(sliceRes.bytes, parsed.macho, matchFilter);
}

export type VerifyForeignMachOOptions = {
  readonly allowedSyscalls?: readonly string[];
  readonly requireCodeSignature?: boolean;
  /**
   * Opt-in audited macOS `/System/Library/Frameworks/...` allowlist (`false`/omitted = none,
   * `true` = all audited public system frameworks, or a list of framework names / canonical
   * install paths). Unknown, private, or non-system frameworks fail closed.
   */
  readonly allowFrameworks?: boolean | readonly string[];
  readonly arch?: ForeignMachOArchSelector | null;
};

export type VerifyForeignMachOResult =
  | {
      readonly ok: true;
      readonly code: "macho-verified";
      readonly target: ForeignMachOTargetId;
      readonly filetype: ForeignMachOFileType;
      readonly macho_sha256: string;
      readonly pie: boolean;
      readonly segment_count: number;
      readonly section_count: number;
      readonly symbol_count: number;
      readonly dylibs: readonly string[];
      readonly code_signature: MachOCodeSignatureInfo;
      readonly syscalls: readonly string[];
      readonly site_count: number;
      readonly false_positive_bytes_filtered: number;
      readonly fat_slice?: MachOFatSliceSummary;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly target?: ForeignMachOTargetId;
      readonly violations?: readonly string[];
    };

/**
 * Fail-closed structural, W^X, code-signature, and macOS syscall-policy verifier for a
 * Mach-O 64-bit (`darwin-x86_64` or `darwin-aarch64`) executable/dylib/object (or Fat slice via `opts.arch`).
 */
export function verifyForeignMachOContainer(
  bytes: Uint8Array,
  opts: VerifyForeignMachOOptions = {},
): VerifyForeignMachOResult {
  const sliceRes = extractMachOSlice(bytes, opts.arch ?? null);
  if (sliceRes.ok === false) return sliceRes;
  const sliceBytes = sliceRes.bytes;
  const parsed = parseForeignMachO(sliceBytes);
  if (parsed.ok === false) return parsed;
  const macho = parsed.macho;
  const fatSliceSummary: MachOFatSliceSummary | undefined = sliceRes.is_fat && sliceRes.fat_sha256 !== null
    ? {
        container_sha256: sliceRes.fat_sha256,
        slice_offset: sliceRes.slice_offset,
        slice_size: sliceRes.slice_size,
        available_arches: sliceRes.available_slices.map((s) => s.arch),
      }
    : undefined;

  if (macho.wx_violations.length > 0) {
    return {
      ok: false,
      code: "macho-wx-violation",
      message: macho.wx_violations[0]!,
      target: macho.target,
      violations: macho.wx_violations,
    };
  }
  if (macho.exec_fixup_violations.length > 0) {
    return {
      ok: false,
      code: "macho-exec-fixup-refused",
      message: macho.exec_fixup_violations[0]!,
      target: macho.target,
      violations: macho.exec_fixup_violations,
    };
  }
  if (opts.requireCodeSignature === true) {
    if (!macho.code_signature.present || !macho.code_signature.superblob_valid) {
      return {
        ok: false,
        code: "macho-missing-code-signature",
        message: "Mach-O image lacks a valid LC_CODE_SIGNATURE SuperBlob",
        target: macho.target,
      };
    }
    const cdCheck = verifyMachOCodeDirectoryHashes(sliceBytes);
    if (cdCheck.ok === false) {
      return {
        ok: false,
        code: cdCheck.code,
        message: cdCheck.message,
        target: macho.target,
      };
    }
  }

  const fwPolicy = resolveAllowedDarwinFrameworks(opts.allowFrameworks);
  if (fwPolicy.ok === false) {
    return {
      ok: false,
      code: "macho-framework-policy-invalid",
      message: `disallowed or unknown macOS framework in --allow-frameworks: "${fwPolicy.invalidName}"`,
      target: macho.target,
    };
  }

  // Enforce system-dylib (and opt-in audited system-framework) allowlist and two-level namespace
  // (`MH_TWOLEVEL`, !`MH_FORCE_FLAT`) so non-system dylibs or flat-namespace bindings can NEVER
  // spoof libSystem or framework semantics!
  const untrustedDylibs: string[] = [];
  for (let i = 0; i < macho.dylibs.length; i++) {
    const dylibPath = macho.dylibs[i]!;
    if (!isAllowedDarwinDylibPath(dylibPath, fwPolicy.allowedPaths)) {
      untrustedDylibs.push(`non-system Mach-O dylib dependency "${dylibPath}" is not in allowed system dylibs`);
    }
  }
  if (untrustedDylibs.length > 0) {
    return {
      ok: false,
      code: "macho-untrusted-dylib",
      message: untrustedDylibs[0]!,
      target: macho.target,
      violations: untrustedDylibs,
    };
  }

  const inv = buildInventoryFromParsed(sliceBytes, macho, null, fwPolicy.allowedNames);
  if (inv.truncated) {
    return {
      ok: false,
      code: "macho-verification-truncated",
      message: "Mach-O executable scan exceeded decode/site budget; refusing fail-closed",
      target: macho.target,
    };
  }
  if (inv.imported_symbols.length > 0 || macho.import_bindings.length > 0) {
    const hasTwoLevel = (macho.flags & 0x80) !== 0;
    const forceFlat = (macho.flags & 0x100) !== 0;
    if (!hasTwoLevel || forceFlat) {
      return {
        ok: false,
        code: "macho-flat-namespace-refused",
        message: "Mach-O image with external imports must use two-level namespace (MH_TWOLEVEL, not MH_FORCE_FLAT)",
        target: macho.target,
      };
    }
    const badBindings: string[] = [];
    for (let i = 0; i < macho.import_bindings.length; i++) {
      const b = macho.import_bindings[i]!;
      if (
        b.dylib_ordinal < 1 ||
        b.dylib_path === null ||
        !isAllowedDarwinDylibPath(b.dylib_path, fwPolicy.allowedPaths)
      ) {
        badBindings.push(
          `import "${b.symbol}" has flat/self/untrusted dylib binding (ordinal ${String(b.dylib_ordinal)}, path ${b.dylib_path ?? "none"})`,
        );
      }
    }
    if (badBindings.length > 0) {
      return {
        ok: false,
        code: "macho-untrusted-import",
        message: badBindings[0]!,
        target: macho.target,
        violations: badBindings,
      };
    }
  }
  const violations: string[] = [];

  // Always refuse permanently forbidden syscalls/imports (fork, execve, posix_spawn, ptrace, task_for_pid, etc.).
  for (let i = 0; i < inv.sites.length; i++) {
    const s = inv.sites[i]!;
    if (s.permanently_forbidden) {
      violations.push(`forbidden raw syscall at ${s.vaddr}: ${s.syscall_name ?? s.encoding} (${s.reason})`);
    } else if (s.status !== "conditional" || s.syscall_name === null) {
      violations.push(`unproved raw syscall at ${s.vaddr}: ${s.reason}`);
    }
  }
  for (let i = 0; i < inv.forbidden_syscalls.length; i++) {
    const fs = inv.forbidden_syscalls[i]!;
    violations.push(`permanently forbidden macOS syscall/import: ${fs}`);
  }
  for (let i = 0; i < inv.imported_symbols.length; i++) {
    const im = inv.imported_symbols[i]!;
    if (im.permanently_forbidden) {
      violations.push(`permanently forbidden macOS import: ${im.symbol}`);
    } else if (isCallbackTakingDarwinImport(im.symbol)) {
      violations.push(`callback-taking macOS import "${im.symbol}" invokes an arbitrary function-pointer callback; refusing fail-closed`);
    } else if (!im.modeled) {
      violations.push(`unmodeled macOS external import "${im.symbol}" cannot be proved syscall-free`);
    }
  }

  if (opts.allowedSyscalls !== undefined) {
    const allowSet = new Set<string>();
    for (let i = 0; i < opts.allowedSyscalls.length; i++) {
      const name = opts.allowedSyscalls[i]!;
      const entry = lookupDarwinSyscallByName(name);
      if (entry === null || entry.tier === "forbidden") {
        return {
          ok: false,
          code: "macho-syscall-policy-invalid",
          message: `disallowed or unknown macOS syscall in allowlist: "${name}"`,
          target: macho.target,
        };
      }
      allowSet.add(name);
    }
    for (let i = 0; i < inv.conditional_syscalls.length; i++) {
      const sc = inv.conditional_syscalls[i]!;
      if (!allowSet.has(sc)) {
        violations.push(`macOS syscall "${sc}" is not in allowed_syscalls`);
      }
    }
  }

  if (violations.length > 0) {
    return {
      ok: false,
      code: "macho-syscall-refused",
      message: violations[0]!,
      target: macho.target,
      violations,
    };
  }

  return {
    ok: true,
    code: "macho-verified",
    target: macho.target,
    filetype: macho.filetype,
    macho_sha256: macho.macho_sha256,
    pie: macho.pie,
    segment_count: macho.segments.length,
    section_count: macho.sections.length,
    symbol_count: macho.symbols.length,
    dylibs: macho.dylibs,
    code_signature: macho.code_signature,
    syscalls: inv.conditional_syscalls,
    site_count: inv.site_count,
    false_positive_bytes_filtered: inv.false_positive_bytes_filtered,
    ...(fatSliceSummary !== undefined ? { fat_slice: fatSliceSummary } : {}),
  };
}
