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
  const seenGapRanges = new Set<string>();
  const reportedOffsets = new Set<number>();
  const embeddedFalsePositiveOffsets = new Set<number>();

  const textSymbols: PeSymbolEntry[] = [];
  for (let i = 0; i < pe.symbols.length; i++) {
    const sym = pe.symbols[i]!;
    if (!sym.is_text || sym.size <= 0) continue;
    if (matchFilter !== null && matchFilter.length > 0 && sym.name.indexOf(matchFilter) < 0) {
      continue;
    }
    textSymbols.push(sym);
  }

  const scanRange = (symName: string | null, startRva: number, startVa: number, fileOff: number, size: number): void => {
    if (size <= 0 || fileOff + size > bytes.length) return;
    if (symName === null) {
      const gapKey = `${String(fileOff)}:${String(size)}`;
      if (seenGapRanges.has(gapKey)) return;
      seenGapRanges.add(gapKey);
    }
    scanRangeCount += 1;
    if (scanRangeCount > MAX_PE_SCAN_RANGES || rawSyscalls.length >= MAX_PE_RAW_SITES) {
      truncated = true;
      return;
    }
    if (size > MAX_SYMBOL_DECODE_BYTES) {
      truncated = true;
    }
    const sliceLen = Math.min(size, MAX_SYMBOL_DECODE_BYTES);
    const slice: number[] = [];
    for (let i = 0; i < sliceLen; i++) slice.push(bytes[fileOff + i]!);

    const rawCount =
      pe.target === "win32-x86_64" ? countRawPatternsX64(slice) : countRawPatternsArm64(slice);

    if (totalDecodedBytes + sliceLen > MAX_TOTAL_DECODED_BYTES) {
      truncated = true;
      if (rawCount > 0) {
        rawSyscalls.push({
          vaddr: "0x" + startVa.toString(16),
          rva: "0x" + startRva.toString(16),
          file_offset: fileOff,
          encoding: pe.target === "win32-x86_64" ? "syscall" : "svc",
          bytes_hex: "",
          symbol: symName,
          in_decoded_insn: false,
          permanently_forbidden: true,
          reason: "global symbol decode budget exceeded with raw kernel trap bytes present",
        });
      }
      return;
    }
    totalDecodedBytes += sliceLen;

    const dec = decodeForArch(archById(pe.arch_id) ?? DEFAULT_ARCH, slice);
    if (dec.ok === false) {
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
      const enc = classifyRawEncoding(pe.target, ins);
      if (enc === null) {
        // Record any x86-64 raw trap byte pair strictly interior to ONE cleanly decoded non-trap
        // instruction (e.g. `0f 05` inside a `movabs` immediate) so the contiguous section scan
        // filters proven false positives while STILL catching any trap split across symbol spans.
        if (pe.target === "win32-x86_64" && ins.length >= 2) {
          const insEnd = ins.offset + ins.length;
          for (let p = ins.offset; p + 2 <= insEnd; p++) {
            const b0 = slice[p]!;
            const b1 = slice[p + 1]!;
            if (
              (b0 === 0x0f && (b1 === 0x05 || b1 === 0x34)) ||
              (b0 === 0xcd && (b1 === 0x2e || b1 === 0x80))
            ) {
              embeddedFalsePositiveOffsets.add(fileOff + p);
            }
          }
        }
        continue;
      }
      decodedTraps++;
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
    if (rawCount > decodedTraps) {
      falsePositivesFiltered += rawCount - decodedTraps;
    }
  };

  const coveredBySec = new Map<number, { start: number; end: number }[]>();
  for (let i = 0; i < textSymbols.length; i++) {
    const s = textSymbols[i]!;
    scanRange(s.name, s.rva, s.vaddr, s.file_offset, s.size);
    let list = coveredBySec.get(s.section_index);
    if (list === undefined) {
      list = [];
      coveredBySec.set(s.section_index, list);
    }
    list.push({ start: s.file_offset, end: s.file_offset + s.size });
  }
  // When scanning the whole image (no --match filter):
  //   1. Scan every uncovered executable byte gap across the FULL file-backed `raw_size` of every
  //      executable section (Windows maps page-aligned raw bytes even when VirtualSize < SizeOfRawData).
  //   2. Run a contiguous byte-literal trap sweep across each executable section ignoring all symbol
  //      boundaries so a trap split across two symbols (e.g. `0f | 05` or `01 00 | 00 d4`) is always caught!
  if (matchFilter === null || matchFilter.length === 0) {
    const seenContigRanges = new Set<string>();
    for (let i = 0; i < pe.sections.length; i++) {
      const sec = pe.sections[i]!;
      // Scan full file-backed extent (up to max(VirtualSize, SizeOfRawData), bounded by SizeOfRawData on disk).
      const scanBytes = sec.raw_size;
      if (!sec.is_executable || scanBytes <= 0) continue;
      const secStart = sec.raw_ptr;
      const secEnd = Math.min(bytes.length, secStart + scanBytes);
      const intervals = coveredBySec.get(sec.index) ?? [];
      intervals.sort((a, b) => a.start - b.start);
      let cursor = secStart;
      for (let k = 0; k < intervals.length; k++) {
        const iv = intervals[k]!;
        if (iv.start > cursor) {
          const gapLen = Math.min(iv.start, secEnd) - cursor;
          const rel = cursor - secStart;
          scanRange(null, sec.virtual_address + rel, pe.image_base + sec.virtual_address + rel, cursor, gapLen);
        }
        if (iv.end > cursor) cursor = Math.min(iv.end, secEnd);
      }
      if (cursor < secEnd) {
        const rel = cursor - secStart;
        scanRange(null, sec.virtual_address + rel, pe.image_base + sec.virtual_address + rel, cursor, secEnd - cursor);
      }

      // Contiguous raw trap sweep ignoring symbol splits (O(section bytes), deduplicated).
      const contigKey = `${String(secStart)}:${String(secEnd)}`;
      if (seenContigRanges.has(contigKey)) continue;
      seenContigRanges.add(contigKey);
      if (pe.target === "win32-x86_64") {
        for (let pos = secStart; pos + 1 < secEnd; pos++) {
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
          const rel = pos - secStart;
          rawSyscalls.push({
            vaddr: "0x" + (pe.image_base + sec.virtual_address + rel).toString(16),
            rva: "0x" + (sec.virtual_address + rel).toString(16),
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
        for (let pos = secStart; pos + 3 < secEnd; pos += 4) {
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
          const rel = pos - secStart;
          rawSyscalls.push({
            vaddr: "0x" + (pe.image_base + sec.virtual_address + rel).toString(16),
            rva: "0x" + (sec.virtual_address + rel).toString(16),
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
