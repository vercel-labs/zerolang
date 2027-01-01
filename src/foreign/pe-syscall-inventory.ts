/**
 * Conditional whole-image Win32/NT IAT import and direct-syscall inventory + structural/policy
 * verifier for foreign PE32+/COFF binaries (`win32-x86_64` and `win32-aarch64`).
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, DEFAULT_ARCH } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { toHex } from "../verify/bytes.ts";
import type { SyscallTier } from "../verify/syscall-catalog.ts";
import { isPermanentlyForbiddenWin32Api, lookupWin32Api } from "../verify/win32-apis.ts";
import {
  parseForeignPe,
  type ForeignPeKind,
  type ForeignPeTargetId,
  type ParsedForeignPe,
  type PeHardeningInfo,
  type PeSymbolEntry,
} from "./pe-symbols.ts";

export const FOREIGN_PE_SYSCALL_INVENTORY_SCHEMA = "zerolang-foreign-pe-syscall-inventory-v1";
const MAX_PE_RAW_SITES = 4096;
const MAX_PE_SCAN_RANGES = 32768;
const MAX_SYMBOL_DECODE_BYTES = 131072;
const MAX_TOTAL_DECODED_BYTES = 2 * 1024 * 1024;
const MAX_CONTIG_SCAN_BYTES = 16 * 1024 * 1024;

export type PeRawSyscallEncoding = "syscall" | "sysenter" | "int2e" | "int80" | "svc" | "hvc" | "smc";

export type PeRawSyscallSite = {
  readonly vaddr: string;
  readonly rva: string;
  readonly file_offset: number;
  readonly encoding: PeRawSyscallEncoding;
  readonly bytes_hex: string;
  readonly symbol: string | null;
  readonly in_decoded_insn: boolean;
  readonly permanently_forbidden: true;
  readonly reason: string;
};

export type PeImportedApiSummary = {
  readonly dll: string;
  readonly name: string;
  readonly iat_rva: string;
  readonly delay_load: boolean;
  readonly tier: SyscallTier | "unknown";
  readonly permanently_forbidden: boolean;
};

export type ForeignPeSyscallInventoryReport = {
  readonly schema: "zerolang-foreign-pe-syscall-inventory-v1";
  readonly ok: true;
  readonly code: "inventory";
  readonly verified: false;
  readonly whole_image_status: "unknown";
  readonly inventory_status: "conditional";
  readonly pe_sha256: string;
  readonly target: ForeignPeTargetId;
  readonly kind: ForeignPeKind;
  readonly imported_dlls: readonly string[];
  readonly exec_bytes: number;
  readonly raw_syscall_count: number;
  readonly false_positive_bytes_filtered: number;
  readonly import_count: number;
  readonly forbidden_import_count: number;
  readonly conditional_apis: readonly string[];
  readonly forbidden_apis: readonly string[];
  readonly raw_syscalls: readonly PeRawSyscallSite[];
  readonly imports: readonly PeImportedApiSummary[];
  readonly truncated: boolean;
};

export type ForeignPeSyscallInventoryResult =
  | ForeignPeSyscallInventoryReport
  | { readonly ok: false; readonly code: string; readonly message: string };

function classifyRawEncoding(target: ForeignPeTargetId, insn: DecodedInsn): PeRawSyscallEncoding | null {
  if (target === "win32-x86_64") {
    if (insn.opName === "syscall") return "syscall";
    if (insn.opName === "sysenter") return "sysenter";
    if (insn.opName === "int" && insn.immediate === 0x2e) return "int2e";
    if (insn.opName === "int" && insn.immediate === 0x80) return "int80";
    return null;
  }
  if (insn.opName === "svc") return "svc";
  if (insn.opName === "hvc") return "hvc";
  if (insn.opName === "smc") return "smc";
  return null;
}

function countRawPatternsX64(bytes: readonly number[]): number {
  let n = 0;
  for (let i = 0; i + 1 < bytes.length; i++) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    if ((b0 === 0x0f && (b1 === 0x05 || b1 === 0x34)) || (b0 === 0xcd && (b1 === 0x2e || b1 === 0x80))) {
      n++;
    }
  }
  return n;
}

function countRawPatternsArm64(bytes: readonly number[]): number {
  let n = 0;
  for (let i = 0; i + 3 < bytes.length; i += 4) {
    const word = (bytes[i]! | (bytes[i + 1]! << 8) | (bytes[i + 2]! << 16) | (bytes[i + 3]! << 24)) >>> 0;
    if (((word & 0xffe0001c) >>> 0) === 0xd4000000) {
      const ll = word & 3;
      if (ll === 1 || ll === 2 || ll === 3) n++;
    }
  }
  return n;
}

function buildPeInventoryFromParsed(
  bytes: Uint8Array,
  pe: ParsedForeignPe,
  matchFilter: string | null,
): ForeignPeSyscallInventoryReport {
  let execBytes = 0;
  for (let i = 0; i < pe.sections.length; i++) {
    const sec = pe.sections[i]!;
    if (sec.is_executable) execBytes += sec.raw_size;
  }

  const rawSyscalls: PeRawSyscallSite[] = [];
  let falsePositivesFiltered = 0;
  let totalDecodedBytes = 0;
  let scanRangeCount = 0;
  let truncated = false;
  const seenScanRanges = new Set<string>();
  const reportedOffsets = new Set<number>();
  const embeddedFalsePositiveOffsets = new Set<number>();
  // Only trust non-delay-load IAT slots residing exclusively inside a strictly read-only,
  // non-executable section (with zero writable RVA or file-offset aliases). Writable or
  // delay-load IAT slots can be rewritten at runtime to jump into mid-instruction traps!
  const isReadOnlyIatSlot = (slotRva: number): boolean => {
    if (slotRva <= 0) return false;
    const slotEnd = slotRva + 8;
    let foundRo = false;
    const slotFileRanges: { readonly start: number; readonly end: number }[] = [];
    for (let s = 0; s < pe.sections.length; s++) {
      const sec = pe.sections[s]!;
      const span = Math.max(sec.virtual_size, sec.raw_size);
      if (span <= 0) continue;
      if (sec.virtual_address < slotEnd && sec.virtual_address + span > slotRva) {
        if (sec.is_writable || sec.is_executable) return false;
        if (slotRva >= sec.virtual_address && slotEnd <= sec.virtual_address + span) {
          foundRo = true;
          if (sec.raw_size > 0) {
            const rel = slotRva - sec.virtual_address;
            if (rel + 8 <= sec.raw_size) {
              slotFileRanges.push({ start: sec.raw_ptr + rel, end: sec.raw_ptr + rel + 8 });
            }
          }
        }
      }
    }
    if (!foundRo) return false;
    for (let s = 0; s < pe.sections.length; s++) {
      const sec = pe.sections[s]!;
      if (!sec.is_writable || sec.raw_size <= 0) continue;
      const secFileEnd = sec.raw_ptr + sec.raw_size;
      for (let f = 0; f < slotFileRanges.length; f++) {
        const fr = slotFileRanges[f]!;
        if (sec.raw_ptr < fr.end && secFileEnd > fr.start) return false;
      }
    }
    return true;
  };
  const iatSlotRvas = new Set<number>();
  for (let i = 0; i < pe.imports.length; i++) {
    const imp = pe.imports[i]!;
    if (!imp.delay_load && isReadOnlyIatSlot(imp.iat_rva)) {
      iatSlotRvas.add(imp.iat_rva);
    }
  }
  const wholeImageTargetRvas = new Set<number>();
  for (let i = 0; i < pe.callable_entry_rvas.length; i++) {
    wholeImageTargetRvas.add(pe.callable_entry_rvas[i]!);
  }
  let wholeImageHasUnverifiedJump = pe.has_unparseable_callable_table;
  let wholeImageHasRet = false;
  let wholeImageMutatesReturnControl = false;
  const candidateEmbedded: {
    readonly fileOff: number;
    readonly trapRva: number;
    readonly insStartRva: number;
    readonly insEndRva: number;
    readonly enc: PeRawSyscallEncoding;
    readonly rawBytes: number[];
    readonly symName: string | null;
  }[] = [];

  const textSymbols: PeSymbolEntry[] = [];
  for (let i = 0; i < pe.symbols.length; i++) {
    const sym = pe.symbols[i]!;
    if (!sym.is_text || sym.size <= 0) continue;
    if (matchFilter !== null && matchFilter.length > 0 && sym.name.indexOf(matchFilter) < 0) {
      continue;
    }
    textSymbols.push(sym);
  }

  // Identify any overlapping symbol spans so a decoy symbol cannot exempt a trap split across other symbols.
  const sortedTextSyms = textSymbols
    .map((s, idx) => ({ s, idx, start: s.file_offset, end: s.file_offset + s.size }))
    .sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  const overlappingSymIdx = new Set<number>();
  let maxEnd = -1;
  let maxEndIdx = -1;
  for (let i = 0; i < sortedTextSyms.length; i++) {
    const cur = sortedTextSyms[i]!;
    if (cur.start < maxEnd) {
      overlappingSymIdx.add(cur.idx);
      if (maxEndIdx >= 0) overlappingSymIdx.add(maxEndIdx);
    }
    if (cur.end > maxEnd) {
      maxEnd = cur.end;
      maxEndIdx = cur.idx;
    }
  }

  const scanRange = (
    symName: string | null,
    startRva: number,
    startVa: number,
    fileOff: number,
    size: number,
    allowInteriorExemption: boolean,
  ): void => {
    if (size <= 0 || fileOff + size > bytes.length) return;
    if (truncated) return;
    // Deduplicate identical (startRva, fileOff, size) spans across symbol aliases and gap sweeps so
    // COFF symbol aliases at the same RVA are decoded once, while the same file bytes mapped at two
    // distinct RVAs are decoded at EACH RVA so every relative branch target is discovered!
    const rangeKey = `${String(startRva)}:${String(fileOff)}:${String(size)}`;
    if (seenScanRanges.has(rangeKey)) return;
    seenScanRanges.add(rangeKey);
    scanRangeCount += 1;
    if (scanRangeCount > MAX_PE_SCAN_RANGES || rawSyscalls.length >= MAX_PE_RAW_SITES) {
      truncated = true;
      return;
    }
    if (size > MAX_SYMBOL_DECODE_BYTES) {
      truncated = true;
    }
    const sliceLen = Math.min(size, MAX_SYMBOL_DECODE_BYTES);
    // Check global decode budget BEFORE allocating/copying `slice` or scanning raw bytes so exhausted
    // budgets fail closed in O(1) without O(aliases * span) CPU/memory amplification.
    if (totalDecodedBytes + sliceLen > MAX_TOTAL_DECODED_BYTES) {
      truncated = true;
      return;
    }
    totalDecodedBytes += sliceLen;
    const slice: number[] = new Array<number>(sliceLen);
    for (let i = 0; i < sliceLen; i++) slice[i] = bytes[fileOff + i]!;

    const rawCount =
      pe.target === "win32-x86_64" ? countRawPatternsX64(slice) : countRawPatternsArm64(slice);

    const dec = decodeForArch(archById(pe.arch_id) ?? DEFAULT_ARCH, slice);
    if (dec.ok === false) {
      // Pure alignment/trap padding (`0x00`, `0x90`, `0xcc`) in an uncovered gap contains no branches;
      // any other undecodable range may hide branches/jumps targeting embedded trap bytes -> fail closed.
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
      if (!isPurePaddingGap) wholeImageHasUnverifiedJump = true;
      if (pe.target === "win32-x86_64") {
        for (let i = 0; i + 1 < slice.length && rawSyscalls.length < MAX_PE_RAW_SITES; i++) {
          const b0 = slice[i]!;
          const b1 = slice[i + 1]!;
          let enc: PeRawSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x2e) enc = "int2e";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          reportedOffsets.add(fileOff + i);
          rawSyscalls.push({
            vaddr: "0x" + (startVa + i).toString(16),
            rva: "0x" + (startRva + i).toString(16),
            file_offset: fileOff + i,
            encoding: enc,
            bytes_hex: toHex([b0, b1]),
            symbol: symName,
            in_decoded_insn: false,
            permanently_forbidden: true,
            reason: `direct user-mode NT kernel ${enc} bypass is permanently forbidden (decode failed: ${dec.code})`,
          });
        }
      } else {
        for (let i = 0; i + 3 < slice.length && rawSyscalls.length < MAX_PE_RAW_SITES; i += 4) {
          const word = (slice[i]! | (slice[i + 1]! << 8) | (slice[i + 2]! << 16) | (slice[i + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: PeRawSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          reportedOffsets.add(fileOff + i);
          rawSyscalls.push({
            vaddr: "0x" + (startVa + i).toString(16),
            rva: "0x" + (startRva + i).toString(16),
            file_offset: fileOff + i,
            encoding: enc,
            bytes_hex: toHex(slice.slice(i, i + 4)),
            symbol: symName,
            in_decoded_insn: false,
            permanently_forbidden: true,
            reason: `direct user-mode Windows ARM64 ${enc} bypass is permanently forbidden (decode failed: ${dec.code})`,
          });
        }
      }
      return;
    }

    let decodedTraps = 0;
    for (let i = 0; i < dec.insns.length; i++) {
      const ins = dec.insns[i]!;
      if (
        ins.branchTarget !== null &&
        (ins.opClass === "jmp" || ins.opClass === "jcc" || ins.opClass === "call")
      ) {
        wholeImageTargetRvas.add(startRva + ins.branchTarget);
      }
      if (
        ins.opClass === "jmp_indirect" ||
        ins.opClass === "call_indirect" ||
        (ins.opClass === "call" && ins.branchTarget === null)
      ) {
        let verifiedIatTarget = false;
        if (
          pe.target === "win32-x86_64" &&
          ins.memAccess.length === 1 &&
          ins.memAccess[0]!.ripRelative === true
        ) {
          const slotRva = startRva + ins.offset + ins.length + ins.memAccess[0]!.disp;
          if (iatSlotRvas.has(slotRva)) verifiedIatTarget = true;
        }
        if (!verifiedIatTarget) wholeImageHasUnverifiedJump = true;
      }
      if (ins.opClass === "ret" || ins.opName === "ret" || ins.opName === "retq" || ins.opName.startsWith("ret")) {
        wholeImageHasRet = true;
        if (pe.target === "win32-aarch64" && (ins.srcReg !== "x30" || ins.opName === "retaa" || ins.opName === "retab")) {
          wholeImageHasUnverifiedJump = true;
        }
      }
      if (
        ins.opName === "push" ||
        ins.opName === "pop" ||
        ins.writesRegs.some((r) => r === "rsp" || r === "esp" || r === "sp" || r === "x30" || r === "lr") ||
        ins.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite")
      ) {
        wholeImageMutatesReturnControl = true;
      }
      const enc = classifyRawEncoding(pe.target, ins);
      if (enc === null) {
        // Defer x86-64 interior-byte exemption until whole-image branch targets, entry point,
        // and indirect jumps are checked (never exempt bytes reachable by a mid-insn target!).
        if (allowInteriorExemption && pe.target === "win32-x86_64" && ins.length >= 2) {
          const insStartRva = startRva + ins.offset;
          const insEnd = ins.offset + ins.length;
          const insEndRva = startRva + insEnd;
          for (let p = ins.offset; p + 2 <= insEnd; p++) {
            const b0 = slice[p]!;
            const b1 = slice[p + 1]!;
            let embEnc: PeRawSyscallEncoding | null = null;
            if (b0 === 0x0f && b1 === 0x05) embEnc = "syscall";
            else if (b0 === 0x0f && b1 === 0x34) embEnc = "sysenter";
            else if (b0 === 0xcd && b1 === 0x2e) embEnc = "int2e";
            else if (b0 === 0xcd && b1 === 0x80) embEnc = "int80";
            if (embEnc !== null) {
              candidateEmbedded.push({
                fileOff: fileOff + p,
                trapRva: startRva + p,
                insStartRva,
                insEndRva,
                enc: embEnc,
                rawBytes: [b0, b1],
                symName,
              });
            }
          }
        }
        continue;
      }
      decodedTraps++;
      if (reportedOffsets.has(fileOff + ins.offset)) continue;
      if (rawSyscalls.length >= MAX_PE_RAW_SITES) {
        truncated = true;
        continue;
      }
      reportedOffsets.add(fileOff + ins.offset);
      rawSyscalls.push({
        vaddr: "0x" + (startVa + ins.offset).toString(16),
        rva: "0x" + (startRva + ins.offset).toString(16),
        file_offset: fileOff + ins.offset,
        encoding: enc,
        bytes_hex: toHex(slice.slice(ins.offset, ins.offset + ins.length)),
        symbol: symName,
        in_decoded_insn: true,
        permanently_forbidden: true,
        reason: `direct user-mode kernel ${enc} bypass is permanently forbidden on ${pe.target}`,
      });
    }
    if (pe.target !== "win32-x86_64" && rawCount > decodedTraps) {
      falsePositivesFiltered += rawCount - decodedTraps;
    }
  };

  // Key covered symbol spans by `(rva - file_offset)` mapping delta so a symbol covering bytes in
  // one executable mapping NEVER suppresses gap scanning of an unsymbolized alias mapping at another RVA!
  const coveredSpansByMapping = new Map<number, { readonly start: number; readonly end: number }[]>();
  for (let i = 0; i < textSymbols.length; i++) {
    const s = textSymbols[i]!;
    scanRange(s.name, s.rva, s.vaddr, s.file_offset, s.size, !overlappingSymIdx.has(i));
    const delta = s.rva - s.file_offset;
    let spans = coveredSpansByMapping.get(delta);
    if (spans === undefined) {
      spans = [];
      coveredSpansByMapping.set(delta, spans);
    }
    spans.push({ start: s.file_offset, end: s.file_offset + s.size });
  }
  // When scanning the whole image (no --match filter):
  //   1. Merge all executable section file ranges into DISJOINT sorted intervals (covering full
  //      file-backed `raw_size` so slack past VirtualSize is never missed and overlapping sections
  //      are never scanned repeatedly).
  //   2. Sweep uncovered gaps over the disjoint executable intervals with the global decode budget.
  //   3. Run ONE global-budgeted contiguous byte-literal trap sweep over the disjoint executable
  //      intervals, stopping immediately once truncated!
  if (matchFilter === null || matchFilter.length === 0) {
    const rawExecSpans: { readonly start: number; readonly end: number; readonly rvaBase: number }[] = [];
    for (let i = 0; i < pe.sections.length; i++) {
      const sec = pe.sections[i]!;
      const scanBytes = sec.raw_size;
      if (!sec.is_executable || scanBytes <= 0) continue;
      const secStart = sec.raw_ptr;
      const secEnd = Math.min(bytes.length, secStart + scanBytes);
      if (secEnd <= secStart) continue;
      rawExecSpans.push({ start: secStart, end: secEnd, rvaBase: sec.virtual_address });
    }

    // Merge executable file ranges into disjoint intervals so overlapping sections are scanned ONCE
    // while preserving each section's exact `fileOff -> RVA` mapping (never merging adjacent sections
    // that have different `rvaBase - start` deltas!). On ARM64, partition by file-offset phase mod 4.
    const disjointExec: { start: number; end: number; rvaBase: number }[] = [];
    const appendDisjointBucket = (
      bucket: readonly { readonly start: number; readonly end: number; readonly rvaBase: number }[],
      phase: number | null,
    ): void => {
      let lastIdx = -1;
      for (let i = 0; i < bucket.length; i++) {
        const sp = bucket[i]!;
        if (lastIdx < 0) {
          disjointExec.push({ start: sp.start, end: sp.end, rvaBase: sp.rvaBase });
          lastIdx = disjointExec.length - 1;
          continue;
        }
        const prev = disjointExec[lastIdx]!;
        const sameMapping = sp.rvaBase - sp.start === prev.rvaBase - prev.start;
        if (sp.start <= prev.end && sameMapping) {
          if (sp.end > prev.end) prev.end = sp.end;
          continue;
        }
        if (sp.start >= prev.end) {
          disjointExec.push({ start: sp.start, end: sp.end, rvaBase: sp.rvaBase });
          lastIdx = disjointExec.length - 1;
          continue;
        }
        // Overlapping file range with a different RVA mapping: trim the already-covered prefix so
        // every file byte is scanned at most once per phase while keeping the tail's true RVA!
        let nextStart = prev.end;
        if (phase !== null) {
          const rem = (phase - (nextStart & 3)) & 3;
          nextStart += rem;
        }
        if (nextStart < sp.end) {
          disjointExec.push({
            start: nextStart,
            end: sp.end,
            rvaBase: sp.rvaBase + (nextStart - sp.start),
          });
          lastIdx = disjointExec.length - 1;
        }
      }
    };

    if (pe.target === "win32-aarch64") {
      for (let phase = 0; phase < 4; phase++) {
        const bucket = rawExecSpans
          .filter((sp) => (sp.start & 3) === phase)
          .sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
        appendDisjointBucket(bucket, phase);
      }
    } else {
      rawExecSpans.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
      appendDisjointBucket(rawExecSpans, null);
    }

    for (const spans of coveredSpansByMapping.values()) {
      spans.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
    }
    // Decode uncovered executable gaps per distinct (fileOff -> RVA) mapping so aliased PE sections
    // mapping the same file bytes at multiple RVAs still contribute their relative branch targets
    // (strictly bounded by `MAX_TOTAL_DECODED_BYTES` and `MAX_PE_SCAN_RANGES` fail-closed).
    const mappingGroups = new Map<number, { start: number; end: number; rvaBase: number }[]>();
    for (let i = 0; i < rawExecSpans.length; i++) {
      const sp = rawExecSpans[i]!;
      const delta = sp.rvaBase - sp.start;
      let grp = mappingGroups.get(delta);
      if (grp === undefined) {
        grp = [];
        mappingGroups.set(delta, grp);
      }
      grp.push({ start: sp.start, end: sp.end, rvaBase: sp.rvaBase });
    }
    const perMappingExec: { start: number; end: number; rvaBase: number }[] = [];
    for (const grp of mappingGroups.values()) {
      grp.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
      for (let i = 0; i < grp.length; i++) {
        const sp = grp[i]!;
        if (
          perMappingExec.length === 0 ||
          perMappingExec[perMappingExec.length - 1]!.rvaBase - perMappingExec[perMappingExec.length - 1]!.start !==
            sp.rvaBase - sp.start ||
          sp.start > perMappingExec[perMappingExec.length - 1]!.end
        ) {
          perMappingExec.push({ start: sp.start, end: sp.end, rvaBase: sp.rvaBase });
        } else if (sp.end > perMappingExec[perMappingExec.length - 1]!.end) {
          perMappingExec[perMappingExec.length - 1]!.end = sp.end;
        }
      }
    }
    for (let i = 0; i < perMappingExec.length; i++) {
      if (truncated) break;
      const iv = perMappingExec[i]!;
      const mappingCovered = coveredSpansByMapping.get(iv.rvaBase - iv.start) ?? [];
      let cursor = iv.start;
      for (let k = 0; k < mappingCovered.length; k++) {
        if (truncated) break;
        const cov = mappingCovered[k]!;
        if (cov.end <= iv.start) continue;
        if (cov.start >= iv.end) break;
        if (cov.start > cursor) {
          const gapEnd = Math.min(cov.start, iv.end);
          const rel = cursor - iv.start;
          scanRange(null, iv.rvaBase + rel, pe.image_base + iv.rvaBase + rel, cursor, gapEnd - cursor, false);
        }
        if (cov.end > cursor) cursor = Math.min(cov.end, iv.end);
      }
      if (!truncated && cursor < iv.end) {
        const rel = cursor - iv.start;
        scanRange(null, iv.rvaBase + rel, pe.image_base + iv.rvaBase + rel, cursor, iv.end - cursor, false);
      }
    }

    // Resolve deferred x86-64 embedded-operand trap candidates ONLY after collecting all direct
    // branch targets, symbols, entry point (`AddressOfEntryPoint`), and indirect jumps.
    const sortedTargets = Array.from(wholeImageTargetRvas).sort((a, b) => a - b);
    const hasInteriorTarget = (startRva: number, endRva: number): boolean => {
      let lo = 0;
      let hi = sortedTargets.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (sortedTargets[mid]! <= startRva) lo = mid + 1;
        else hi = mid;
      }
      return lo < sortedTargets.length && sortedTargets[lo]! < endRva;
    };
    const countExecSectionsCoveringFileOff = (fileOff: number): number => {
      let count = 0;
      for (let s = 0; s < pe.sections.length; s++) {
        const sec = pe.sections[s]!;
        if (!sec.is_executable || sec.raw_size <= 0) continue;
        if (fileOff >= sec.raw_ptr && fileOff < sec.raw_ptr + sec.raw_size) {
          count++;
        }
      }
      return count;
    };
    // Fail closed on x86-64 embedded kernel-trap bytes inside immediates/operands: without a
    // full whole-program return-target proof, ANY `ret` (or unproven indirect jump/call) can jump
    // straight into an immediate holding `0f 05` / `0f 34` / `cd 2e` / `cd 80`. Drop the exemption
    // whenever ANY `ret` or unproven indirect control flow exists (fail closed!).
    const hasUnprovenControlFlow = wholeImageHasUnverifiedJump || wholeImageHasRet;
    for (let i = 0; i < candidateEmbedded.length; i++) {
      const c = candidateEmbedded[i]!;
      const mappedMultipleExec =
        countExecSectionsCoveringFileOff(c.fileOff) > 1 ||
        countExecSectionsCoveringFileOff(c.fileOff + 1) > 1;
      if (
        hasUnprovenControlFlow ||
        mappedMultipleExec ||
        hasInteriorTarget(c.insStartRva, c.insEndRva)
      ) {
        if (!reportedOffsets.has(c.fileOff)) {
          if (rawSyscalls.length >= MAX_PE_RAW_SITES) {
            truncated = true;
            break;
          }
          reportedOffsets.add(c.fileOff);
          rawSyscalls.push({
            vaddr: "0x" + (pe.image_base + c.trapRva).toString(16),
            rva: "0x" + c.trapRva.toString(16),
            file_offset: c.fileOff,
            encoding: c.enc,
            bytes_hex: toHex(c.rawBytes),
            symbol: c.symName,
            in_decoded_insn: false,
            permanently_forbidden: true,
            reason: `embedded ${c.enc} bytes reachable via mid-instruction target or unverified indirect jump`,
          });
        }
      } else {
        embeddedFalsePositiveOffsets.add(c.fileOff);
        falsePositivesFiltered += 1;
      }
    }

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
      if (pe.target === "win32-x86_64") {
        for (let pos = iv.start; pos + 1 < iv.end; pos++) {
          const b0 = bytes[pos]!;
          const b1 = bytes[pos + 1]!;
          let enc: PeRawSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x2e) enc = "int2e";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          if (reportedOffsets.has(pos) || embeddedFalsePositiveOffsets.has(pos)) continue;
          if (rawSyscalls.length >= MAX_PE_RAW_SITES) {
            truncated = true;
            break;
          }
          reportedOffsets.add(pos);
          const rel = pos - iv.start;
          rawSyscalls.push({
            vaddr: "0x" + (pe.image_base + iv.rvaBase + rel).toString(16),
            rva: "0x" + (iv.rvaBase + rel).toString(16),
            file_offset: pos,
            encoding: enc,
            bytes_hex: toHex([b0, b1]),
            symbol: null,
            in_decoded_insn: false,
            permanently_forbidden: true,
            reason: `raw ${enc} spans symbol boundary or unattributed executable bytes`,
          });
        }
      } else {
        for (let pos = iv.start; pos + 3 < iv.end; pos += 4) {
          const word = (bytes[pos]! | (bytes[pos + 1]! << 8) | (bytes[pos + 2]! << 16) | (bytes[pos + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: PeRawSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          if (reportedOffsets.has(pos)) continue;
          if (rawSyscalls.length >= MAX_PE_RAW_SITES) {
            truncated = true;
            break;
          }
          reportedOffsets.add(pos);
          const rel = pos - iv.start;
          rawSyscalls.push({
            vaddr: "0x" + (pe.image_base + iv.rvaBase + rel).toString(16),
            rva: "0x" + (iv.rvaBase + rel).toString(16),
            file_offset: pos,
            encoding: enc,
            bytes_hex: toHex([bytes[pos]!, bytes[pos + 1]!, bytes[pos + 2]!, bytes[pos + 3]!]),
            symbol: null,
            in_decoded_insn: false,
            permanently_forbidden: true,
            reason: `raw ${enc} spans symbol boundary or unattributed executable bytes`,
          });
        }
      }
    }

    // Boundary-straddle & full merged-file union raw trap sweep (ignoring RVA-mapping splits and
    // ARM64 phase partitions) so traps straddling any trimmed/nested/adjacent section boundary
    // in either file space OR VA space can NEVER slip past verification.
    const fileUnionInput = rawExecSpans.slice().sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
    const mergedFileExec: { start: number; end: number; rvaBase: number }[] = [];
    for (let i = 0; i < fileUnionInput.length; i++) {
      const sp = fileUnionInput[i]!;
      if (mergedFileExec.length === 0) {
        mergedFileExec.push({ start: sp.start, end: sp.end, rvaBase: sp.rvaBase });
      } else {
        const prev = mergedFileExec[mergedFileExec.length - 1]!;
        if (sp.start <= prev.end) {
          if (sp.end > prev.end) prev.end = sp.end;
        } else {
          mergedFileExec.push({ start: sp.start, end: sp.end, rvaBase: sp.rvaBase });
        }
      }
    }

    const recordStraddleSite = (pos: number, rva: number, enc: PeRawSyscallEncoding, rawBytes: number[]): void => {
      if (reportedOffsets.has(pos)) return;
      if (rawSyscalls.length >= MAX_PE_RAW_SITES) {
        truncated = true;
        return;
      }
      reportedOffsets.add(pos);
      rawSyscalls.push({
        vaddr: "0x" + (pe.image_base + rva).toString(16),
        rva: "0x" + rva.toString(16),
        file_offset: pos,
        encoding: enc,
        bytes_hex: toHex(rawBytes),
        symbol: null,
        in_decoded_insn: false,
        permanently_forbidden: true,
        reason: `raw ${enc} straddles executable section boundary`,
      });
    };

    const splitBoundaries = new Set<number>();
    for (let i = 0; i < rawExecSpans.length; i++) {
      splitBoundaries.add(rawExecSpans[i]!.start);
      splitBoundaries.add(rawExecSpans[i]!.end);
    }

    for (let i = 0; i < mergedFileExec.length; i++) {
      if (truncated) break;
      const m = mergedFileExec[i]!;
      const mLen = m.end - m.start;
      if (contigBytesScanned + mLen > MAX_CONTIG_SCAN_BYTES * 2) {
        truncated = true;
        break;
      }
      contigBytesScanned += mLen;
      if (pe.target === "win32-x86_64") {
        for (let pos = m.start; pos + 1 < m.end; pos++) {
          const b0 = bytes[pos]!;
          const b1 = bytes[pos + 1]!;
          let enc: PeRawSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x2e) enc = "int2e";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          if (reportedOffsets.has(pos) || embeddedFalsePositiveOffsets.has(pos)) continue;
          recordStraddleSite(pos, m.rvaBase + (pos - m.start), enc, [b0, b1]);
          if (truncated) break;
        }
      } else {
        // Check merged interval at base phase + all 3 straddling 4-byte windows across every section cut!
        for (let pos = m.start; pos + 3 < m.end; pos += 4) {
          const word = (bytes[pos]! | (bytes[pos + 1]! << 8) | (bytes[pos + 2]! << 16) | (bytes[pos + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: PeRawSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          recordStraddleSite(pos, m.rvaBase + (pos - m.start), enc, [bytes[pos]!, bytes[pos + 1]!, bytes[pos + 2]!, bytes[pos + 3]!]);
          if (truncated) break;
        }
        for (const b of splitBoundaries) {
          if (truncated) break;
          if (b <= m.start || b >= m.end) continue;
          for (let pos = Math.max(m.start, b - 3); pos < b && pos + 3 < m.end; pos++) {
            const word = (bytes[pos]! | (bytes[pos + 1]! << 8) | (bytes[pos + 2]! << 16) | (bytes[pos + 3]! << 24)) >>> 0;
            if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
            const ll = word & 3;
            const enc: PeRawSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
            if (enc === null) continue;
            recordStraddleSite(pos, m.rvaBase + (pos - m.start), enc, [bytes[pos]!, bytes[pos + 1]!, bytes[pos + 2]!, bytes[pos + 3]!]);
            if (truncated) break;
          }
        }
      }
    }

    // Also check VA-contiguous executable sections whose file bytes are non-adjacent.
    const execByVa = pe.sections
      .filter((s) => s.is_executable && s.raw_size > 0 && s.raw_ptr + s.raw_size <= bytes.length)
      .sort((a, b) => a.virtual_address - b.virtual_address);
    for (let i = 1; i < execByVa.length && !truncated; i++) {
      const a = execByVa[i - 1]!;
      const b = execByVa[i]!;
      const aEndVaRaw = a.virtual_address + a.raw_size;
      const aEndVaVirt = a.virtual_address + (a.virtual_size > 0 ? Math.min(a.raw_size, a.virtual_size) : a.raw_size);
      if (aEndVaRaw !== b.virtual_address && aEndVaVirt !== b.virtual_address) continue;
      const aLen = aEndVaVirt === b.virtual_address ? (a.virtual_size > 0 ? Math.min(a.raw_size, a.virtual_size) : a.raw_size) : a.raw_size;
      const tailLen = Math.min(3, aLen);
      const headLen = Math.min(3, b.raw_size);
      const win: number[] = [];
      for (let t = aLen - tailLen; t < aLen; t++) win.push(bytes[a.raw_ptr + t]!);
      for (let h = 0; h < headLen; h++) win.push(bytes[b.raw_ptr + h]!);
      if (pe.target === "win32-x86_64") {
        for (let w = 0; w + 1 < win.length; w++) {
          if (w + 1 < tailLen || w >= tailLen) continue; // strictly straddling boundary
          const b0 = win[w]!;
          const b1 = win[w + 1]!;
          let enc: PeRawSyscallEncoding | null = null;
          if (b0 === 0x0f && b1 === 0x05) enc = "syscall";
          else if (b0 === 0x0f && b1 === 0x34) enc = "sysenter";
          else if (b0 === 0xcd && b1 === 0x2e) enc = "int2e";
          else if (b0 === 0xcd && b1 === 0x80) enc = "int80";
          if (enc === null) continue;
          const pos = a.raw_ptr + aLen - tailLen + w;
          recordStraddleSite(pos, b.virtual_address - (tailLen - w), enc, [b0, b1]);
        }
      } else {
        for (let w = 0; w + 3 < win.length; w++) {
          if (w + 3 < tailLen || w >= tailLen) continue;
          const word = (win[w]! | (win[w + 1]! << 8) | (win[w + 2]! << 16) | (win[w + 3]! << 24)) >>> 0;
          if (((word & 0xffe0001c) >>> 0) !== 0xd4000000) continue;
          const ll = word & 3;
          const enc: PeRawSyscallEncoding | null = ll === 1 ? "svc" : ll === 2 ? "hvc" : ll === 3 ? "smc" : null;
          if (enc === null) continue;
          const pos = a.raw_ptr + aLen - tailLen + w;
          recordStraddleSite(pos, b.virtual_address - (tailLen - w), enc, [win[w]!, win[w + 1]!, win[w + 2]!, win[w + 3]!]);
        }
      }
    }
  }

  const importsOut: PeImportedApiSummary[] = [];
  const conditionalSet = new Set<string>();
  const forbiddenSet = new Set<string>();
  let forbiddenImportCount = 0;

  for (let i = 0; i < pe.imports.length; i++) {
    const imp = pe.imports[i]!;
    if (matchFilter !== null && matchFilter.length > 0) {
      if (imp.name.indexOf(matchFilter) < 0 && imp.dll.indexOf(matchFilter) < 0) continue;
    }
    const cat = lookupWin32Api(imp.name);
    const tier: SyscallTier | "unknown" = cat !== null ? cat.tier : "unknown";
    const forbidden = isPermanentlyForbiddenWin32Api(imp.name);
    if (forbidden) {
      forbiddenImportCount++;
      forbiddenSet.add(imp.name);
    }
    conditionalSet.add(imp.name);
    importsOut.push({
      dll: imp.dll,
      name: imp.name,
      iat_rva: "0x" + imp.iat_rva.toString(16),
      delay_load: imp.delay_load,
      tier,
      permanently_forbidden: forbidden,
    });
  }

  return {
    schema: FOREIGN_PE_SYSCALL_INVENTORY_SCHEMA,
    ok: true,
    code: "inventory",
    verified: false,
    whole_image_status: "unknown",
    inventory_status: "conditional",
    pe_sha256: pe.pe_sha256,
    target: pe.target,
    kind: pe.kind,
    imported_dlls: pe.imported_dlls,
    exec_bytes: execBytes,
    raw_syscall_count: rawSyscalls.length,
    false_positive_bytes_filtered: falsePositivesFiltered,
    import_count: importsOut.length,
    forbidden_import_count: forbiddenImportCount,
    conditional_apis: Array.from(conditionalSet).sort(),
    forbidden_apis: Array.from(forbiddenSet).sort(),
    raw_syscalls: rawSyscalls,
    imports: importsOut,
    truncated,
  };
}

/** Builds a conditional Win32/NT IAT import + direct-syscall inventory for a PE32+/COFF binary. */
export function buildForeignPeSyscallInventory(
  bytes: Uint8Array,
  matchFilter: string | null = null,
): ForeignPeSyscallInventoryResult {
  const parsed = parseForeignPe(bytes);
  if (parsed.ok === false) return parsed;
  return buildPeInventoryFromParsed(bytes, parsed.pe, matchFilter);
}

export type VerifyForeignPeOptions = {
  readonly allowedApis?: readonly string[];
  readonly requireHardening?: boolean;
};

export type VerifyForeignPeResult =
  | {
      readonly ok: true;
      readonly code: "pe-verified";
      readonly target: ForeignPeTargetId;
      readonly kind: ForeignPeKind;
      readonly pe_sha256: string;
      readonly hardening: PeHardeningInfo;
      readonly section_count: number;
      readonly symbol_count: number;
      readonly pdata_count: number;
      readonly imported_dlls: readonly string[];
      readonly apis: readonly string[];
      readonly raw_syscall_count: 0;
      readonly false_positive_bytes_filtered: number;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly target?: ForeignPeTargetId;
      readonly violations?: readonly string[];
    };

/**
 * Fail-closed structural, W^X, DllCharacteristics hardening, direct-syscall, and IAT API policy
 * verifier for PE32+/COFF (`win32-x86_64` and `win32-aarch64`) images.
 */
export function verifyForeignPeContainer(
  bytes: Uint8Array,
  opts: VerifyForeignPeOptions = {},
): VerifyForeignPeResult {
  const parsed = parseForeignPe(bytes);
  if (parsed.ok === false) return parsed;
  const pe = parsed.pe;

  if (pe.wx_violations.length > 0) {
    return {
      ok: false,
      code: "pe-wx-violation",
      message: pe.wx_violations[0]!,
      target: pe.target,
      violations: pe.wx_violations,
    };
  }
  if (opts.requireHardening === true && pe.kind !== "COFF_OBJ") {
    const missing: string[] = [];
    if (!pe.hardening.dynamic_base) missing.push("DYNAMIC_BASE (ASLR)");
    if (!pe.hardening.nx_compat) missing.push("NX_COMPAT (DEP)");
    if (missing.length > 0) {
      return {
        ok: false,
        code: "pe-missing-hardening",
        message: `PE32+ image missing required DllCharacteristics: ${missing.join(", ")}`,
        target: pe.target,
        violations: missing,
      };
    }
  }

  const inv = buildPeInventoryFromParsed(bytes, pe, null);
  if (inv.truncated) {
    return {
      ok: false,
      code: "pe-verification-truncated",
      message: "PE32+ executable scan exceeded decode/site budget; refusing fail-closed",
      target: pe.target,
    };
  }
  const violations: string[] = [];
  for (let i = 0; i < inv.raw_syscalls.length; i++) {
    const rs = inv.raw_syscalls[i]!;
    violations.push(`forbidden direct kernel ${rs.encoding} at ${rs.vaddr}: ${rs.reason}`);
  }
  for (let i = 0; i < inv.forbidden_apis.length; i++) {
    violations.push(`permanently forbidden Win32/NT API import: ${inv.forbidden_apis[i]!}`);
  }
  // Ordinal-only imports (#N) hide the target API name and can evade name-based deny-lists;
  // fail closed unless explicitly permitted in --allow-apis.
  const allowOverrideSet = opts.allowedApis !== undefined ? new Set<string>(opts.allowedApis) : null;
  for (let i = 0; i < pe.imports.length; i++) {
    const imp = pe.imports[i]!;
    if (imp.ordinal !== null && (allowOverrideSet === null || !allowOverrideSet.has(imp.name))) {
      violations.push(
        `opaque ordinal import ${imp.dll}!${imp.name} refused fail-closed (cannot verify against API deny-list)`,
      );
    }
  }

  if (opts.allowedApis !== undefined) {
    const allowSet = new Set<string>();
    for (let i = 0; i < opts.allowedApis.length; i++) {
      const api = opts.allowedApis[i]!;
      if (isPermanentlyForbiddenWin32Api(api)) {
        return {
          ok: false,
          code: "pe-api-policy-invalid",
          message: `cannot allow permanently forbidden Win32/NT API "${api}"`,
          target: pe.target,
        };
      }
      allowSet.add(api);
    }
    for (let i = 0; i < inv.conditional_apis.length; i++) {
      const api = inv.conditional_apis[i]!;
      if (!allowSet.has(api)) {
        violations.push(`imported Win32 API "${api}" is not in --allow-apis`);
      }
    }
  }

  if (violations.length > 0) {
    return {
      ok: false,
      code: "pe-policy-refused",
      message: violations[0]!,
      target: pe.target,
      violations,
    };
  }

  return {
    ok: true,
    code: "pe-verified",
    target: pe.target,
    kind: pe.kind,
    pe_sha256: pe.pe_sha256,
    hardening: pe.hardening,
    section_count: pe.sections.length,
    symbol_count: pe.symbols.length,
    pdata_count: pe.pdata_count,
    imported_dlls: pe.imported_dlls,
    apis: inv.conditional_apis,
    raw_syscall_count: 0,
    false_positive_bytes_filtered: inv.false_positive_bytes_filtered,
  };
}
