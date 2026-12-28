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
import { verifyElfHardening, type ElfHardeningFacts } from "../verify/elf.ts";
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
export const MAX_INSPECT_SYMBOLS = 512;
export const DEFAULT_INSPECT_MAX_LEAF_BYTES = 4096;
export const MAX_INSPECT_LEAF_BYTES = 65536;
const MAX_IMPORTED_SYMBOLS_REPORTED = 256;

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

export type InspectElfReport = {
  schema: "zerolang-inspect-elf-v1";
  ok: true;
  code: "inspected";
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

export type InspectElfError = {
  ok: false;
  code: string;
  message: string;
  candidates?: string[];
};

export type InspectElfResult = InspectElfReport | InspectElfError;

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

  return {
    schema: INSPECT_ELF_SCHEMA,
    ok: true,
    code: "inspected",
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
}
