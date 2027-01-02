/**
 * Honest tiered inspection for foreign (compiler-emitted) ELF64 binaries (`zero inspect-elf`).
 *
 * Combines four explicitly separated tiers without overclaiming whole-image formal verification:
 *   1. Container & hardening facts (`verifyElfHardening`: W^X, NX stack, PIE, RELRO, PT_INTERP,
 *      PT_DYNAMIC, PT_TLS, guard gaps, CET / BTI+PAC, binary class, and run-mode recommendations).
 *   2. Symbol & relocation surface (`parseForeignElf`: `.symtab` / `.dynsym` / `.gopclntab`,
 *      executable interval-union byte coverage, `PT_DYNAMIC` relocation audit digest).
 *   3. Conditional syscall & PLT/import inventory (`buildForeignSyscallInventory`).
 *   4. Bounded per-symbol decode & leaf-verification audit (`decodeForArch` + `verifyLeaf`),
 *      honestly classifying each inspected function as `verified-leaf`, `decoded-only`,
 *      `undecodable`, or `skipped`.
 *
 * Whole foreign images are never claimed to be verified (`whole_image_verified: false`).
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch, defaultProfileForArch } from "../arch/dispatch.ts";
import {
  parseGnuPropertyNoteBytes,
  verifyElfHardening,
  type ElfHardeningFacts,
  type ElfVerifyResult,
  type SegmentFacts,
} from "../verify/elf.ts";
import { verifyLeaf } from "../verify/index.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { resolveForeignAbiContext } from "./abi.ts";
import {
  buildSymbolSubjectAndProvenance,
  intervalUnionBytes,
  parseForeignElf,
  resolveElfSymbol,
  type ByteInterval,
  type ElfSymbolEntry,
  type ParsedForeignElf,
} from "./elf-symbols.ts";
import type { ForeignElfType, ForeignTargetId } from "./subject.ts";
import {
  buildForeignSyscallInventory,
  type ForeignImportedSymbolSummary,
} from "./syscall-inventory.ts";

export const INSPECT_ELF_SCHEMA = "zerolang-inspect-elf-v1";
export const DEFAULT_INSPECT_MAX_SYMBOLS = 64;
export const MAX_INSPECT_SYMBOLS = 4096;
export const DEFAULT_INSPECT_MAX_LEAF_BYTES = 4096;
export const MAX_INSPECT_LEAF_BYTES = 131072;
const MAX_IMPORTED_SYMBOLS_REPORTED = 1024;

export type InspectBinaryClass = "dynamic-pie" | "dynamic-exec" | "static-pie" | "static-exec";
export type InspectRecommendedElfMode = "dynamic-pie" | "static-pie" | "strict";
export type InspectRecommendedSyscalls = "runtime-go" | "runtime-libc" | null;
export type InspectSymbolTier = "verified-leaf" | "decoded-only" | "undecodable" | "skipped";

export type InspectContainerTierStatus = "hardening-verified" | "hardening-failed";
export type InspectSymbolsTierStatus = "present" | "stripped";
export type InspectSyscallsTierStatus = "conditional" | "unavailable";
export type InspectLeafAuditTierStatus = "all-verified" | "partial" | "none-verified" | "not-run";

export type InspectElfOptions = {
  expectedTarget?: ForeignTargetId | null;
  match?: string | null;
  symbol?: string | null;
  symbolVa?: number | null;
  abi?: string | null;
  profile?: LeafProfile | null;
  callerStackBytes?: number;
  maxLeafBytes?: number;
  maxSymbols?: number;
  requireHardening?: boolean;
};

export type InspectElfHardeningFailure = {
  check: string;
  code: string;
  invariant: string;
  message: string;
};

export type InspectedSymbol = {
  name: string;
  vaddr: string;
  file_offset: number | null;
  size: number;
  binding: "local" | "global" | "weak" | "other";
  kind: "func" | "ifunc";
  tier: InspectSymbolTier;
  instruction_count: number | null;
  code: string;
  message: string;
  offset: number | null;
  bytes_hex: string | null;
  verification_subject_digest: string | null;
};

export type InspectElfHardeningSummary = {
  wx: boolean;
  nx_stack: boolean;
  guard_gaps: boolean;
  pie: boolean;
  relro: "none" | "partial" | "full";
  relro_4k: "none" | "partial" | "full";
  relro_64k: "none" | "partial" | "full";
  has_interp: boolean;
  interp: string | null;
  has_dynamic: boolean;
  has_tls: boolean;
  cet_ibt: boolean;
  cet_shstk: boolean;
  cet_marker_present: boolean;
  entry_endbr64: boolean;
  arm64_bti: boolean | null;
  arm64_pac: boolean | null;
  entry_bti: boolean | null;
};

const PT_LOAD = 1;
const PT_GNU_STACK = 0x6474e551;
const PT_GNU_PROPERTY = 0x6474e553;
const PF_X = 1;
const PF_W = 2;
const PF_R = 4;
const ARM64_GUARD_GAP_BYTES = 0x10000;

type InspectElfReportBody = {
  schema: "zerolang-inspect-elf-v1";
  whole_image_verified: false;
  elf_sha256: string;
  target: ForeignTargetId;
  elf_type: ForeignElfType;
  bytes: number;
  entry: string;
  binary_class: InspectBinaryClass;
  recommended_elf_mode: InspectRecommendedElfMode;
  recommended_allow_syscalls: InspectRecommendedSyscalls;
  tiers: {
    container: InspectContainerTierStatus;
    symbols: InspectSymbolsTierStatus;
    syscalls: InspectSyscallsTierStatus;
    leaf_audit: InspectLeafAuditTierStatus;
  };
  container: {
    hardening_ok: boolean;
    hardening_code: string;
    hardening_message: string;
    hardening_violated_invariant: string | null;
    hardening_failed_checks: InspectElfHardeningFailure[];
    segment_count: number;
    exec_bytes: number;
    hardening: InspectElfHardeningSummary;
  };
  symbols: {
    symtab_present: boolean;
    source_table: "symtab" | "dynsym" | "gopclntab" | "none";
    total_count: number;
    func_count: number;
    ifunc_count: number;
    exec_bytes: number;
    symbol_union_bytes: number;
    symbol_coverage_bp: number;
    reloc_count: number;
    reloc_audit_digest: string;
  };
  syscalls: {
    ok: boolean;
    inventory_status: "conditional" | "unavailable";
    site_count: number;
    conditional_count: number;
    unknown_count: number;
    false_positive_bytes_filtered: number;
    truncated: boolean;
    conditional_syscalls: string[];
    forbidden_candidates: string[];
    plt_call_count: number;
    imported_symbol_count: number;
    imported_symbols_truncated: boolean;
    imported_symbols: ForeignImportedSymbolSummary[];
  };
  leaf_audit: {
    abi: string;
    profile: string;
    caller_stack_bytes: number;
    max_leaf_bytes: number;
    max_symbols: number;
    matched_count: number;
    inspected_count: number;
    verified_leaf_count: number;
    decoded_only_count: number;
    undecodable_count: number;
    skipped_count: number;
    truncated: boolean;
    symbols: InspectedSymbol[];
  };
};

export type InspectElfReportOk = InspectElfReportBody & {
  ok: true;
  code: "inspected";
};

export type InspectElfReportHardeningFailed = InspectElfReportBody & {
  ok: false;
  code: "hardening-failed";
  message: string;
  failed_checks: InspectElfHardeningFailure[];
};

export type InspectElfReport = InspectElfReportOk | InspectElfReportHardeningFailed;

export type InspectElfError = {
  ok: false;
  code: string;
  message: string;
  candidates?: string[];
};

export type InspectElfResult = InspectElfReport | InspectElfError;

function checkNameForHardeningCode(code: string, invariant: string | null): string {
  if (code === "elf-stack") return "nx_stack";
  if (code === "elf-wx") return "wx";
  if (code === "elf-guard-gap") return "guard_gaps";
  if (code === "elf-cet") return "cet_property";
  if (code === "elf-program-header") return "program_headers";
  if (code === "elf-layout" && invariant === "entry point") return "entry_point";
  if (code === "elf-segment-unaligned" || code === "elf-segment-overlap" || code === "elf-layout") {
    return "segments";
  }
  return code;
}

function collectHardeningFailures(
  bytes: Uint8Array,
  elf: ParsedForeignElf,
  arch: ArchDescriptor,
  hardeningResult: ElfVerifyResult,
): InspectElfHardeningFailure[] {
  if (hardeningResult.ok) {
    return [];
  }

  const failures: InspectElfHardeningFailure[] = [];
  const seen = new Set<string>();
  const addFailure = (check: string, code: string, invariant: string, message: string): void => {
    const key = check + ":" + code + ":" + message;
    if (seen.has(key)) return;
    seen.add(key);
    failures.push({ check, code, invariant, message });
  };

  const segments = hardeningResult.elf.segments;
  if (segments.length > 0) {
    const stackHeaders: SegmentFacts[] = [];
    const loads: SegmentFacts[] = [];
    const propertyHeaders: SegmentFacts[] = [];
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i] as SegmentFacts;
      if (seg.type === PT_GNU_STACK) {
        stackHeaders.push(seg);
      } else if (seg.type === PT_LOAD) {
        loads.push(seg);
      } else if (seg.type === PT_GNU_PROPERTY) {
        propertyHeaders.push(seg);
      }
    }

    if (stackHeaders.length === 0) {
      addFailure(
        "nx_stack",
        "elf-stack",
        "stack permissions",
        "the image has no PT_GNU_STACK header, so its stack would be executable",
      );
    } else {
      for (let i = 0; i < stackHeaders.length; i++) {
        if (((stackHeaders[i] as SegmentFacts).flags & PF_X) !== 0) {
          addFailure(
            "nx_stack",
            "elf-stack",
            "stack permissions",
            "the image requests an executable stack",
          );
          break;
        }
      }
    }

    if (loads.length === 0) {
      addFailure("segments", "elf-layout", "segments", "the image has no PT_LOAD segment");
    } else {
      for (let i = 0; i < loads.length; i++) {
        const load = loads[i] as SegmentFacts;
        if ((load.file_offset % arch.pageBytes) !== (load.vaddr % arch.pageBytes)) {
          addFailure(
            "segments",
            "elf-segment-unaligned",
            "segments",
            "segment " +
              String(load.index) +
              " is not page-congruent (offset " +
              String(load.file_offset) +
              ", address " +
              String(load.vaddr) +
              ")",
          );
        }
        if (elf.elfType === "ET_EXEC" && load.vaddr < arch.pageBytes) {
          addFailure(
            "segments",
            "elf-layout",
            "segments",
            "segment " + String(load.index) + " maps the null page",
          );
        }
        if (load.file_offset > bytes.length || load.file_size > bytes.length - load.file_offset) {
          addFailure(
            "segments",
            "elf-layout",
            "segments",
            "segment " +
              String(load.index) +
              " runs past the " +
              String(bytes.length) +
              "-byte image",
          );
        }
        if (load.vaddr > Number.MAX_SAFE_INTEGER - load.memory_size) {
          addFailure(
            "segments",
            "elf-layout",
            "segments",
            "segment " + String(load.index) + " virtual address range overflows 2^53",
          );
        }
        if (load.file_size > load.memory_size) {
          addFailure(
            "segments",
            "elf-layout",
            "segments",
            "segment " + String(load.index) + " has p_filesz larger than p_memsz",
          );
        }
        if ((load.flags & PF_R) === 0) {
          addFailure(
            "wx",
            "elf-wx",
            "segment permissions",
            "segment " + String(load.index) + " is not readable",
          );
        }
        if ((load.flags & PF_W) !== 0 && (load.flags & PF_X) !== 0) {
          addFailure(
            "wx",
            "elf-wx",
            "segment permissions",
            "segment " + String(load.index) + " is both writable and executable",
          );
        }
        if ((load.flags & PF_X) !== 0 && load.memory_size > load.file_size) {
          addFailure(
            "wx",
            "elf-wx",
            "segment permissions",
            "executable segment " +
              String(load.index) +
              " has p_memsz larger than p_filesz (zero-filled tail in an executable segment)",
          );
        }
      }

      const byAddress = loads.slice();
      byAddress.sort((a, b) => a.vaddr - b.vaddr);
      const guardGapBytes = arch.id === "linux-aarch64" ? ARM64_GUARD_GAP_BYTES : arch.pageBytes;
      for (let i = 1; i < byAddress.length; i++) {
        const previous = byAddress[i - 1] as SegmentFacts;
        const current = byAddress[i] as SegmentFacts;
        if (previous.vaddr > Number.MAX_SAFE_INTEGER - previous.memory_size) continue;
        if (previous.vaddr + previous.memory_size > current.vaddr) {
          addFailure(
            "segments",
            "elf-segment-overlap",
            "segments",
            "segments " +
              String(previous.index) +
              " and " +
              String(current.index) +
              " overlap in memory",
          );
          continue;
        }
        const prevMapPageEnd = Math.ceil((previous.vaddr + previous.memory_size) / guardGapBytes) * guardGapBytes;
        const curMapPageStart = Math.floor(current.vaddr / guardGapBytes) * guardGapBytes;
        if (curMapPageStart < prevMapPageEnd) {
          const wxConflict =
            ((previous.flags & PF_X) !== 0 && (current.flags & PF_W) !== 0) ||
            ((previous.flags & PF_W) !== 0 && (current.flags & PF_X) !== 0);
          addFailure(
            wxConflict ? "wx" : "segments",
            wxConflict ? "elf-wx" : "elf-segment-overlap",
            wxConflict ? "segment permissions" : "segments",
            "segments " +
              String(previous.index) +
              " and " +
              String(current.index) +
              (wxConflict
                ? " share a mapped page with both writable and executable permissions"
                : " overlap once rounded to " + String(guardGapBytes) + "-byte pages"),
          );
        }
      }

      let hasExecEntry = false;
      for (let i = 0; i < loads.length; i++) {
        const load = loads[i] as SegmentFacts;
        if ((load.flags & PF_X) !== 0 && elf.entry >= load.vaddr && elf.entry < load.vaddr + load.file_size) {
          hasExecEntry = true;
          break;
        }
      }
      if (!hasExecEntry) {
        addFailure(
          "entry_point",
          "elf-layout",
          "entry point",
          "entry point 0x" + elf.entry.toString(16) + " does not fall inside an executable PT_LOAD segment",
        );
      }
    }

    if (propertyHeaders.length > 1) {
      addFailure(
        "cet_property",
        "elf-cet",
        "CET properties",
        "the image has more than one PT_GNU_PROPERTY header",
      );
    }
    if (propertyHeaders.length > 0) {
      const propertyHeader = propertyHeaders[0] as SegmentFacts;
      let propInLoad = false;
      for (let i = 0; i < loads.length; i++) {
        const load = loads[i] as SegmentFacts;
        if ((load.flags & PF_R) === 0 || (load.flags & PF_W) !== 0) continue;
        if (
          propertyHeader.file_offset >= load.file_offset &&
          propertyHeader.file_size <= (load.file_offset + load.file_size) - propertyHeader.file_offset &&
          propertyHeader.vaddr >= load.vaddr &&
          propertyHeader.memory_size <= (load.vaddr + load.memory_size) - propertyHeader.vaddr &&
          propertyHeader.vaddr - load.vaddr === propertyHeader.file_offset - load.file_offset
        ) {
          propInLoad = true;
          break;
        }
      }
      if (
        (propertyHeader.flags & PF_R) === 0 ||
        (propertyHeader.flags & (PF_W | PF_X)) !== 0 ||
        propertyHeader.file_size < 16 ||
        propertyHeader.file_size !== propertyHeader.memory_size ||
        propertyHeader.align !== 8 ||
        (propertyHeader.file_offset % 8) !== 0 ||
        (propertyHeader.vaddr % 8) !== 0 ||
        propertyHeader.file_offset > bytes.length ||
        propertyHeader.file_size > bytes.length - propertyHeader.file_offset ||
        !propInLoad
      ) {
        addFailure(
          "cet_property",
          "elf-cet",
          "CET properties",
          "PT_GNU_PROPERTY must be read-only, 8-byte aligned, file-backed, and contained inside a read-only PT_LOAD segment",
        );
      } else {
        const parsedProp = parseGnuPropertyNoteBytes(bytes, propertyHeader.file_offset, propertyHeader.file_size);
        if (parsedProp.ok === false) {
          addFailure("cet_property", "elf-cet", "CET properties", parsedProp.message);
        }
      }
    }
  }

  const primaryCheck = checkNameForHardeningCode(hardeningResult.code, hardeningResult.violatedInvariant);
  let hasPrimary = false;
  for (let i = 0; i < failures.length; i++) {
    const f = failures[i] as InspectElfHardeningFailure;
    if (f.check === primaryCheck && f.code === hardeningResult.code) {
      hasPrimary = true;
      break;
    }
  }
  if (!hasPrimary) {
    addFailure(
      primaryCheck,
      hardeningResult.code,
      hardeningResult.violatedInvariant ?? primaryCheck,
      hardeningResult.message,
    );
  }

  return failures;
}

function formatHardeningFailureMessage(failures: readonly InspectElfHardeningFailure[]): string {
  const parts: string[] = [];
  for (let i = 0; i < failures.length; i++) {
    const f = failures[i] as InspectElfHardeningFailure;
    parts.push(`${f.check} (${f.code}: ${f.message})`);
  }
  const prefix = failures.length === 1 ? "ELF64 hardening check failed: " : "ELF64 hardening checks failed: ";
  return prefix + parts.join(", ");
}

function isGoBinary(elf: ParsedForeignElf): boolean {
  if (elf.sourceTable === "gopclntab") return true;
  for (let i = 0; i < elf.symbols.length; i++) {
    const name = (elf.symbols[i] as ElfSymbolEntry).name;
    if (name === "runtime.rt0_go" || name === "runtime.main" || name === "runtime.goexit") {
      return true;
    }
  }
  return false;
}

function classifyBinary(
  elfType: ForeignElfType,
  hardening: ElfHardeningFacts,
  goDetected: boolean,
): {
  binaryClass: InspectBinaryClass;
  elfMode: InspectRecommendedElfMode;
  allowSyscalls: InspectRecommendedSyscalls;
} {
  let binaryClass: InspectBinaryClass;
  let elfMode: InspectRecommendedElfMode;
  if (hardening.has_interp) {
    binaryClass = elfType === "ET_DYN" ? "dynamic-pie" : "dynamic-exec";
    elfMode = "dynamic-pie";
  } else if (elfType === "ET_DYN") {
    binaryClass = "static-pie";
    elfMode = "static-pie";
  } else {
    binaryClass = "static-exec";
    elfMode = "strict";
  }

  let allowSyscalls: InspectRecommendedSyscalls = null;
  if (goDetected) {
    allowSyscalls = "runtime-go";
  } else if (hardening.has_interp || hardening.has_tls) {
    allowSyscalls = "runtime-libc";
  }

  return { binaryClass, elfMode, allowSyscalls };
}

function toHardeningSummary(h: ElfHardeningFacts): InspectElfHardeningSummary {
  return {
    wx: h.wx,
    nx_stack: h.nx_stack,
    guard_gaps: h.guard_gaps,
    pie: h.pie ?? false,
    relro: h.relro ?? "none",
    relro_4k: h.relro_4k ?? h.relro ?? "none",
    relro_64k: h.relro_64k ?? "none",
    has_interp: h.has_interp ?? false,
    interp: h.interp ?? null,
    has_dynamic: h.has_dynamic ?? false,
    has_tls: h.has_tls ?? false,
    cet_ibt: h.cet_ibt,
    cet_shstk: h.cet_shstk,
    cet_marker_present: h.cet_marker_present,
    entry_endbr64: h.entry_endbr64,
    arm64_bti: h.arm64_bti === undefined ? null : h.arm64_bti,
    arm64_pac: h.arm64_pac === undefined ? null : h.arm64_pac,
    entry_bti: h.entry_bti === undefined ? null : h.entry_bti,
  };
}

function auditSingleSymbol(
  bytes: Uint8Array,
  parsedElf: ParsedForeignElf,
  entry: ElfSymbolEntry,
  arch: ArchDescriptor,
  profile: LeafProfile,
  abiId: string,
  callerStackBytes: number,
  maxLeafBytes: number,
  abiVerifyCtx: ReturnType<typeof resolveForeignAbiContext>,
): InspectedSymbol {
  const vaddrHex = "0x" + entry.vaddr.toString(16);
  if (entry.kind === "ifunc") {
    return {
      name: entry.name,
      vaddr: vaddrHex,
      file_offset: entry.fileOffset,
      size: entry.size,
      binding: entry.binding,
      kind: entry.kind,
      tier: "skipped",
      instruction_count: null,
      code: "elf-symbol-ifunc",
      message: "STT_GNU_IFUNC resolver cannot be verified as a static slice",
      offset: null,
      bytes_hex: null,
      verification_subject_digest: null,
    };
  }
  if (entry.size === 0 || entry.fileOffset === null || !entry.executable) {
    return {
      name: entry.name,
      vaddr: vaddrHex,
      file_offset: entry.fileOffset,
      size: entry.size,
      binding: entry.binding,
      kind: entry.kind,
      tier: "skipped",
      instruction_count: null,
      code: entry.size === 0 ? "elf-symbol-empty" : "elf-symbol-not-executable",
      message:
        entry.size === 0
          ? "symbol has size 0"
          : "symbol does not lie completely inside a file-backed executable PT_LOAD segment",
      offset: null,
      bytes_hex: null,
      verification_subject_digest: null,
    };
  }
  if (entry.size > maxLeafBytes) {
    return {
      name: entry.name,
      vaddr: vaddrHex,
      file_offset: entry.fileOffset,
      size: entry.size,
      binding: entry.binding,
      kind: entry.kind,
      tier: "skipped",
      instruction_count: null,
      code: "exceeds-max-leaf-bytes",
      message: `symbol is ${String(entry.size)} bytes, past --max-leaf-bytes ${String(maxLeafBytes)}`,
      offset: null,
      bytes_hex: null,
      verification_subject_digest: null,
    };
  }

  const resolvedRes = resolveElfSymbol(bytes, parsedElf, entry.name, entry.vaddr);
  if (resolvedRes.ok === false) {
    return {
      name: entry.name,
      vaddr: vaddrHex,
      file_offset: entry.fileOffset,
      size: entry.size,
      binding: entry.binding,
      kind: entry.kind,
      tier: "skipped",
      instruction_count: null,
      code: resolvedRes.code,
      message: resolvedRes.message,
      offset: null,
      bytes_hex: null,
      verification_subject_digest: null,
    };
  }
  const resolved = resolvedRes.resolved;

  const decoded = decodeForArch(arch, resolved.codeBytes);
  if (decoded.ok === false) {
    return {
      name: entry.name,
      vaddr: vaddrHex,
      file_offset: resolved.fileOffset,
      size: resolved.size,
      binding: entry.binding,
      kind: entry.kind,
      tier: "undecodable",
      instruction_count: null,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytes_hex: decoded.bytesHex,
      verification_subject_digest: null,
    };
  }

  const jumpTableCtx = {
    codeVa: resolved.vaddr,
    roRegions: resolved.roRegions,
    isPie: resolved.elfType === "ET_DYN",
  };
  const effectiveProfile: LeafProfile = { ...profile, maxLeafBytes };
  const verified = verifyLeaf(
    resolved.codeBytes,
    effectiveProfile,
    null,
    null,
    null,
    "bytes",
    null,
    jumpTableCtx,
    abiVerifyCtx.ok ? abiVerifyCtx.verifyCtx : null,
  );
  if (verified.ok) {
    const provenance = buildSymbolSubjectAndProvenance(resolved, {
      profileId: effectiveProfile.id,
      abiId,
      signatureId: abiVerifyCtx.ok ? abiVerifyCtx.signatureId : null,
      callerStackBytes,
      contractSha256: null,
      verifiedCallees: [],
    });
    return {
      name: entry.name,
      vaddr: vaddrHex,
      file_offset: resolved.fileOffset,
      size: resolved.size,
      binding: entry.binding,
      kind: entry.kind,
      tier: "verified-leaf",
      instruction_count: decoded.insns.length,
      code: verified.code,
      message: verified.message,
      offset: null,
      bytes_hex: null,
      verification_subject_digest: provenance.subject.verification_subject_digest,
    };
  }

  return {
    name: entry.name,
    vaddr: vaddrHex,
    file_offset: resolved.fileOffset,
    size: resolved.size,
    binding: entry.binding,
    kind: entry.kind,
    tier: "decoded-only",
    instruction_count: decoded.insns.length,
    code: verified.code,
    message: verified.message,
    offset: verified.offset,
    bytes_hex: verified.bytesHex,
    verification_subject_digest: null,
  };
}

/**
 * Performs a bounded, read-only, four-tier inspection of an ELF64 binary.
 */
export function inspectForeignElf(
  bytes: Uint8Array,
  options: InspectElfOptions = {},
): InspectElfResult {
  const parsed = parseForeignElf(bytes);
  if (parsed.ok === false) {
    return {
      ok: false,
      code: parsed.code,
      message: parsed.message,
    };
  }
  const elf = parsed.elf;

  if (
    options.expectedTarget !== undefined &&
    options.expectedTarget !== null &&
    elf.target !== options.expectedTarget
  ) {
    return {
      ok: false,
      code: "elf-machine",
      message: `ELF machine target ${elf.target} does not match requested --target ${options.expectedTarget}`,
    };
  }

  const arch: ArchDescriptor = archById(elf.target) ?? DEFAULT_ARCH;
  const goDetected = isGoBinary(elf);

  // Tier 1: Container & hardening facts.
  const hardeningResult = verifyElfHardening(bytes, {
    expectedTarget: elf.target,
  });
  const classification = classifyBinary(elf.elfType, hardeningResult.elf.hardening, goDetected);

  // Tier 2: Symbols & executable byte coverage.
  const symIntervals: ByteInterval[] = [];
  let funcCount = 0;
  let ifuncCount = 0;
  for (let i = 0; i < elf.symbols.length; i++) {
    const s = elf.symbols[i] as ElfSymbolEntry;
    if (s.kind === "ifunc") {
      ifuncCount += 1;
    } else {
      funcCount += 1;
    }
    if (s.executable && s.size > 0) {
      symIntervals.push({ lo: s.vaddr, hi: s.vaddr + s.size });
    }
  }
  const symbolUnionBytes = intervalUnionBytes(symIntervals);
  const symbolCoverageBp =
    elf.execBytes > 0
      ? Math.min(10000, Math.round((symbolUnionBytes * 10000) / elf.execBytes))
      : 0;

  // Tier 3: Conditional syscall & PLT/import inventory.
  const inv = buildForeignSyscallInventory(bytes, null);
  const importedList: ForeignImportedSymbolSummary[] = [];
  let importedTruncated = false;
  if (inv.ok) {
    const limit = Math.min(inv.imported_symbols.length, MAX_IMPORTED_SYMBOLS_REPORTED);
    for (let i = 0; i < limit; i++) {
      importedList.push(inv.imported_symbols[i] as ForeignImportedSymbolSummary);
    }
    importedTruncated = inv.imported_symbols.length > MAX_IMPORTED_SYMBOLS_REPORTED;
  }

  // Tier 4: Bounded per-symbol decode & leaf-verification audit.
  const baseProfile: LeafProfile = options.profile ?? defaultProfileForArch(arch);
  const maxLeafBytes =
    options.maxLeafBytes !== undefined &&
    Number.isInteger(options.maxLeafBytes) &&
    options.maxLeafBytes >= 1 &&
    options.maxLeafBytes <= MAX_INSPECT_LEAF_BYTES
      ? options.maxLeafBytes
      : DEFAULT_INSPECT_MAX_LEAF_BYTES;
  const maxSymbols =
    options.maxSymbols !== undefined &&
    Number.isInteger(options.maxSymbols) &&
    options.maxSymbols >= 0 &&
    options.maxSymbols <= MAX_INSPECT_SYMBOLS
      ? options.maxSymbols
      : DEFAULT_INSPECT_MAX_SYMBOLS;

  const defaultAbi =
    goDetected
      ? "go-internal"
      : elf.target === "linux-aarch64"
        ? "aapcs64"
        : "sysv";
  const effectiveAbiArg = options.abi ?? defaultAbi;
  const callerStackBytes = options.callerStackBytes ?? 0;

  const abiVerifyCtx = resolveForeignAbiContext({
    abi: effectiveAbiArg,
    target: elf.target,
    signature: null,
    callerStackBytes,
    profile: baseProfile,
    hasExplicitContract: false,
  });
  if (abiVerifyCtx.ok === false) {
    return {
      ok: false,
      code: "invalid-abi",
      message: abiVerifyCtx.message,
    };
  }

  const candidates: ElfSymbolEntry[] = [];
  if (options.symbol !== undefined && options.symbol !== null) {
    const symName = options.symbol;
    const symVa = options.symbolVa ?? null;
    const matches = elf.symbolsByName.get(symName) ?? [];
    if (matches.length === 0) {
      return {
        ok: false,
        code: "elf-symbol-not-found",
        message: elf.symtabPresent
          ? `symbol "${symName}" not found in ELF symbol table`
          : `symbol "${symName}" not found (ELF binary is stripped of .symtab)`,
      };
    }
    for (let i = 0; i < matches.length; i++) {
      const m = matches[i] as ElfSymbolEntry;
      if (m.kind === "ifunc" && (symVa === null || m.vaddr === symVa)) {
        return {
          ok: false,
          code: "elf-symbol-ifunc",
          message: `symbol "${symName}" is an STT_GNU_IFUNC resolver and cannot be verified as a static slice`,
        };
      }
    }
    const seenRanges = new Set<string>();
    const distinct: ElfSymbolEntry[] = [];
    for (let i = 0; i < matches.length; i++) {
      const m = matches[i] as ElfSymbolEntry;
      if (symVa !== null && m.vaddr !== symVa) continue;
      const key = String(m.vaddr) + ":" + String(m.size);
      if (!seenRanges.has(key)) {
        seenRanges.add(key);
        distinct.push(m);
      }
    }
    if (distinct.length === 0) {
      const candidateVas: string[] = [];
      const limit = Math.min(matches.length, 16);
      for (let i = 0; i < limit; i++) {
        candidateVas.push("0x" + (matches[i] as ElfSymbolEntry).vaddr.toString(16));
      }
      return {
        ok: false,
        code: "elf-symbol-not-found",
        message: `symbol "${symName}" has no match at --symbol-va 0x${(symVa ?? 0).toString(16)}`,
        candidates: candidateVas,
      };
    }
    if (distinct.length > 1) {
      const candidateVas: string[] = [];
      const limit = Math.min(distinct.length, 16);
      for (let i = 0; i < limit; i++) {
        candidateVas.push("0x" + (distinct[i] as ElfSymbolEntry).vaddr.toString(16));
      }
      return {
        ok: false,
        code: "elf-symbol-ambiguous",
        message: `symbol "${symName}" matches ${String(distinct.length)} distinct addresses, pass --symbol-va to disambiguate`,
        candidates: candidateVas,
      };
    }
    const chosen = distinct[0] as ElfSymbolEntry;
    if (chosen.shndx === 0 || chosen.size === 0) {
      return {
        ok: false,
        code: "elf-symbol-empty",
        message: `symbol "${symName}" is undefined or has size 0`,
      };
    }
    if (chosen.fileOffset === null || !chosen.executable) {
      return {
        ok: false,
        code: "elf-symbol-not-executable",
        message: `symbol "${symName}" does not lie completely inside a file-backed executable PT_LOAD segment`,
      };
    }
    candidates.push(chosen);
  } else if (maxSymbols > 0) {
    const matchNeedle = options.match ?? null;
    const seenRanges = new Set<string>();
    for (let i = 0; i < elf.symbols.length; i++) {
      const s = elf.symbols[i] as ElfSymbolEntry;
      if (!s.executable || s.size === 0) continue;
      if (matchNeedle !== null && matchNeedle.length > 0 && s.name.indexOf(matchNeedle) < 0) {
        continue;
      }
      const key = String(s.vaddr) + ":" + String(s.size);
      if (seenRanges.has(key)) continue;
      seenRanges.add(key);
      candidates.push(s);
    }
  }

  const audited: InspectedSymbol[] = [];
  let verifiedLeafCount = 0;
  let decodedOnlyCount = 0;
  let undecodableCount = 0;
  let skippedCount = 0;
  const auditLimit = options.symbol !== undefined && options.symbol !== null
    ? candidates.length
    : Math.min(candidates.length, maxSymbols);
  for (let i = 0; i < auditLimit; i++) {
    const entry = candidates[i] as ElfSymbolEntry;
    const result = auditSingleSymbol(
      bytes,
      elf,
      entry,
      arch,
      baseProfile,
      abiVerifyCtx.spec.id,
      abiVerifyCtx.callerStackBytes,
      maxLeafBytes,
      abiVerifyCtx,
    );
    audited.push(result);
    if (result.tier === "verified-leaf") verifiedLeafCount += 1;
    else if (result.tier === "decoded-only") decodedOnlyCount += 1;
    else if (result.tier === "undecodable") undecodableCount += 1;
    else skippedCount += 1;
  }

  let leafAuditStatus: InspectLeafAuditTierStatus;
  if (audited.length === 0) {
    leafAuditStatus = "not-run";
  } else if (verifiedLeafCount === audited.length) {
    leafAuditStatus = "all-verified";
  } else if (verifiedLeafCount > 0) {
    leafAuditStatus = "partial";
  } else {
    leafAuditStatus = "none-verified";
  }

  const hardeningFailedChecks = collectHardeningFailures(bytes, elf, arch, hardeningResult);

  const reportBody: InspectElfReportBody = {
    schema: INSPECT_ELF_SCHEMA,
    whole_image_verified: false,
    elf_sha256: elf.elfSha256,
    target: elf.target,
    elf_type: elf.elfType,
    bytes: bytes.length,
    entry: "0x" + elf.entry.toString(16),
    binary_class: classification.binaryClass,
    recommended_elf_mode: classification.elfMode,
    recommended_allow_syscalls: classification.allowSyscalls,
    tiers: {
      container: hardeningResult.ok ? "hardening-verified" : "hardening-failed",
      symbols: elf.symbols.length > 0 ? "present" : "stripped",
      syscalls: inv.ok ? "conditional" : "unavailable",
      leaf_audit: leafAuditStatus,
    },
    container: {
      hardening_ok: hardeningResult.ok,
      hardening_code: hardeningResult.code,
      hardening_message: hardeningResult.message,
      hardening_violated_invariant: hardeningResult.violatedInvariant,
      hardening_failed_checks: hardeningFailedChecks,
      segment_count: elf.loadSegments.length,
      exec_bytes: elf.execBytes,
      hardening: toHardeningSummary(hardeningResult.elf.hardening),
    },
    symbols: {
      symtab_present: elf.symtabPresent,
      source_table: elf.sourceTable,
      total_count: elf.symbols.length,
      func_count: funcCount,
      ifunc_count: ifuncCount,
      exec_bytes: elf.execBytes,
      symbol_union_bytes: symbolUnionBytes,
      symbol_coverage_bp: symbolCoverageBp,
      reloc_count: elf.relocCount,
      reloc_audit_digest: elf.relocAuditDigest,
    },
    syscalls: {
      ok: inv.ok,
      inventory_status: inv.ok ? "conditional" : "unavailable",
      site_count: inv.ok ? inv.site_count : 0,
      conditional_count: inv.ok ? inv.conditional_count : 0,
      unknown_count: inv.ok ? inv.unknown_count : 0,
      false_positive_bytes_filtered: inv.ok ? inv.false_positive_bytes_filtered : 0,
      truncated: inv.ok ? inv.truncated : false,
      conditional_syscalls: inv.ok ? inv.conditional_syscalls : [],
      forbidden_candidates: inv.ok ? inv.forbidden_candidates : [],
      plt_call_count: inv.ok ? inv.plt_call_count : 0,
      imported_symbol_count: inv.ok ? inv.imported_symbols.length : 0,
      imported_symbols_truncated: importedTruncated,
      imported_symbols: importedList,
    },
    leaf_audit: {
      abi: abiVerifyCtx.spec.id,
      profile: baseProfile.id,
      caller_stack_bytes: abiVerifyCtx.callerStackBytes,
      max_leaf_bytes: maxLeafBytes,
      max_symbols: maxSymbols,
      matched_count: candidates.length,
      inspected_count: audited.length,
      verified_leaf_count: verifiedLeafCount,
      decoded_only_count: decodedOnlyCount,
      undecodable_count: undecodableCount,
      skipped_count: skippedCount,
      truncated: options.symbol === undefined || options.symbol === null ? candidates.length > maxSymbols : false,
      symbols: audited,
    },
  };

  if (options.requireHardening === true && !hardeningResult.ok) {
    return {
      schema: reportBody.schema,
      ok: false,
      code: "hardening-failed",
      message: formatHardeningFailureMessage(hardeningFailedChecks),
      failed_checks: hardeningFailedChecks,
      whole_image_verified: reportBody.whole_image_verified,
      elf_sha256: reportBody.elf_sha256,
      target: reportBody.target,
      elf_type: reportBody.elf_type,
      bytes: reportBody.bytes,
      entry: reportBody.entry,
      binary_class: reportBody.binary_class,
      recommended_elf_mode: reportBody.recommended_elf_mode,
      recommended_allow_syscalls: reportBody.recommended_allow_syscalls,
      tiers: reportBody.tiers,
      container: reportBody.container,
      symbols: reportBody.symbols,
      syscalls: reportBody.syscalls,
      leaf_audit: reportBody.leaf_audit,
    };
  }

  return {
    schema: reportBody.schema,
    ok: true,
    code: "inspected",
    whole_image_verified: reportBody.whole_image_verified,
    elf_sha256: reportBody.elf_sha256,
    target: reportBody.target,
    elf_type: reportBody.elf_type,
    bytes: reportBody.bytes,
    entry: reportBody.entry,
    binary_class: reportBody.binary_class,
    recommended_elf_mode: reportBody.recommended_elf_mode,
    recommended_allow_syscalls: reportBody.recommended_allow_syscalls,
    tiers: reportBody.tiers,
    container: reportBody.container,
    symbols: reportBody.symbols,
    syscalls: reportBody.syscalls,
    leaf_audit: reportBody.leaf_audit,
  };
}
