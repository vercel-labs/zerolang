/**
 * Deterministic Phase 1 native ELF64 patch applier and reverter (`zero native-patch-apply`
 * and `zero native-patch-revert`).
 *
 * Strictly zero code generation under `AGENTS.md`: `applyNativePatch` never assembles,
 * synthesizes, relocates, or repairs instructions. It verifies `input_binary_sha256`,
 * runs `inspectForeignElf(..., { requireHardening: true })` as a pre-check, validates and
 * re-verifies every author-committed splice (`code` + optional `eh_frame_cfa`), places
 * only the manifest's `new_hex` bytes, re-derives `expected_output_sha256` byte-for-byte,
 * runs `inspectForeignElf(..., { requireHardening: true })` as a post-check, and emits a
 * reversible receipt. `revertNativePatch` restores the exact original input binary and
 * verifies `sha256(reverted) === input_binary_sha256`.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { randomBytes } from "node:crypto";
import { closeSync, constants, fchmodSync, lstatSync, openSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";

import { archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { defaultProfileForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { profileById } from "../verify/index.ts";
import { arm64ProfileById } from "../verify/isa-arm64.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { isGuestExecForeignSignature } from "./abi.ts";
import {
  verifyEhFrameCfaEquivalence,
  type EhFrameCieMeta,
  type FixedFrameUnwindTable,
} from "./eh-frame-cfa.ts";
import {
  buildSymbolSubjectAndProvenance,
  parseForeignElf,
  resolveElfSymbol,
  type ElfSymbolEntry,
} from "./elf-symbols.ts";
import { inspectForeignElf, type InspectElfHardeningFailure } from "./inspect-elf.ts";
import {
  checkEntryLandingPad,
  checkSpliceFileMappingExclusivity,
  checkTargetSymbolIsolation,
  verifyFramelessLeafReplacement,
} from "./native-patch-check.ts";
import { readEvaluatorKey } from "../receipt/key.ts";
import {
  computeCodeSpliceSha256,
  validateFuzzEvidenceForApply,
  validateProofEvidenceForApply,
  type NativePatchFuzzEvidence,
  type NativePatchProofEvidence,
  type ReceiptFuzzSummary,
  type ReceiptProofSummary,
} from "./native-patch-evidence.ts";
import {
  NATIVE_PATCH_RECEIPT_SCHEMA,
  computeArgContractSha256,
  computeExtraContractsSha256,
  computeManifestSha256,
  formatHexVa,
  hashBinaryBytes,
  hexToBytesStrict,
  inspectEhFrameFdeForTarget,
  parseHexVa,
  validateArgContract,
  type NativePatchAppendPage,
  type NativePatchArgContract,
  type NativePatchAssuranceTier,
  type NativePatchClobberAssumption,
  type NativePatchManifest,
  type NativePatchPlacement,
  type NativePatchSplice,
  type NativePatchStructBounds,
} from "./native-patch-manifest.ts";
import {
  auditTargetAddressTaken,
  collectRelocTargetVaRanges,
  enumerateDirectCallSites,
  readElf64LayoutForNewSegment,
  validateAppendedPagesAndHeaders,
  validateCallSiteSplice,
  validateNewSegmentReplacementAndFallback,
} from "./native-patch-callsites.ts";
import {
  MAX_ORIG_CONTRACT_DECODE_BYTES,
  validateClobberAssumption,
  validateStructBounds,
  verifyEmpiricalPatchContract,
  type EmpiricalContractSummary,
} from "./patch-contract.ts";
import { sha256TextHex, type ForeignTargetId } from "./subject.ts";

export type ApplyNativePatchOptions = {
  fuzzEvidence?: NativePatchFuzzEvidence | null;
  proofEvidence?: NativePatchProofEvidence | null;
  evaluatorKey?: string | null;
};

export type NativePatchReceipt = {
  schema: "zerolang-native-patch-receipt-v1";
  whole_image_verified: false;
  assurance_tier: NativePatchAssuranceTier;
  manifest_assurance_tier: NativePatchAssuranceTier;
  target: ForeignTargetId;
  container: "elf64";
  placement: NativePatchPlacement;
  target_symbol: string;
  target_vaddr: string;
  fast_vaddr?: string;
  direct_callers_only?: boolean;
  profile: string;
  abi: string;
  arg_contract: NativePatchArgContract;
  empirical_contract: EmpiricalContractSummary;
  assumptions: string[];
  pre_hardening_ok: true;
  post_hardening_ok: true;
  input_binary_sha256: string;
  input_binary_bytes: number;
  output_binary_sha256: string;
  output_binary_bytes: number;
  manifest_sha256: string;
  verification_subject_digest: string;
  fuzz_evidence_sha256: string | null;
  fuzz_summary: ReceiptFuzzSummary | null;
  proof_evidence_sha256: string | null;
  proof_summary: ReceiptProofSummary | null;
  splices: NativePatchSplice[];
};

export type ApplyNativePatchSuccess = {
  ok: true;
  code: "applied";
  message: string;
  outputBytes: Uint8Array;
  receipt: NativePatchReceipt;
};

export type ApplyNativePatchFailure = {
  ok: false;
  code: string;
  message: string;
  offset?: number;
  bytes_hex?: string;
  failed_checks?: InspectElfHardeningFailure[];
};

export type ApplyNativePatchResult = ApplyNativePatchSuccess | ApplyNativePatchFailure;

export type RevertNativePatchSuccess = {
  ok: true;
  code: "reverted";
  message: string;
  revertedBytes: Uint8Array;
  input_binary_sha256: string;
  patched_binary_sha256: string;
  manifest_sha256: string;
  bytes: number;
};

export type RevertNativePatchFailure = {
  ok: false;
  code: string;
  message: string;
  offset?: number;
};

export type RevertNativePatchResult = RevertNativePatchSuccess | RevertNativePatchFailure;

function resolveProfileForArch(arch: ArchDescriptor, profileId: string): LeafProfile | null {
  if (arch.id === "linux-aarch64") {
    return arm64ProfileById(profileId);
  }
  return profileById(profileId);
}

/**
 * Strips trailing architecture trap padding (`0xCC` on x86-64, `0xD4200000` on aarch64)
 * from an author-committed code splice so `verifyFramelessLeafReplacement` verifies the
 * exact executable instruction bytes.
 */
function stripTrailingTrapPadding(arch: ArchDescriptor, codeBytes: readonly number[]): number[] {
  const pat = arch.trapPattern;
  const step = pat.length;
  let end = codeBytes.length;
  while (end >= step) {
    let matches = true;
    for (let k = 0; k < step; k++) {
      if ((codeBytes[end - step + k] as number) !== (pat[k] as number)) {
        matches = false;
        break;
      }
    }
    if (!matches) break;
    end -= step;
  }
  const out: number[] = [];
  for (let i = 0; i < end; i++) out.push(codeBytes[i] as number);
  return out;
}

function bytesEqualSlice(buf: Uint8Array, offset: number, expected: readonly number[]): boolean {
  if (offset < 0 || offset + expected.length > buf.length) return false;
  for (let i = 0; i < expected.length; i++) {
    if ((buf[offset + i] as number) !== (expected[i] as number)) return false;
  }
  return true;
}

/**
 * Applies an author-committed `NativePatchManifest` in memory, enforcing:
 *   1. Exact `input_binary_sha256` and `input_binary_bytes` match;
 *   2. Pre-splice `inspectForeignElf(..., { requireHardening: true })` and `ET_DYN` PIE check;
 *   3. Exact target symbol resolution, `expected_hex` match on every splice, fail-closed
 *      re-verification of the `"code"` splice as a frameless leaf, and strict `.eh_frame`
 *      CFA-only validation for any `"eh_frame_cfa"` splice;
 *   4. Byte-for-byte re-derivation (`sha256(output) === manifest.expected_output_sha256`);
 *   5. Post-splice `inspectForeignElf(..., { requireHardening: true })` check.
 */
export function applyNativePatch(
  elfBytes: Uint8Array,
  manifest: NativePatchManifest,
  options: ApplyNativePatchOptions = {},
): ApplyNativePatchResult {
  // 1. Input digest & size pin.
  if (elfBytes.length !== manifest.input_binary_bytes) {
    return {
      ok: false,
      code: "input-size-mismatch",
      message: `input binary is ${String(elfBytes.length)} bytes, manifest expects ${String(manifest.input_binary_bytes)} bytes`,
    };
  }
  const actualInputSha = hashBinaryBytes(elfBytes);
  if (actualInputSha !== manifest.input_binary_sha256) {
    return {
      ok: false,
      code: "input-digest-mismatch",
      message: `input binary digest ${actualInputSha} does not match manifest input_binary_sha256 ${manifest.input_binary_sha256}`,
    };
  }

  // 2. Pre-splice container hardening check (container check, not a whole-image certificate).
  const preInspect = inspectForeignElf(elfBytes, {
    expectedTarget: manifest.target,
    requireHardening: true,
    maxSymbols: 0,
  });
  if (preInspect.ok === false) {
    return {
      ok: false,
      code: preInspect.code,
      message: preInspect.message,
      failed_checks: "failed_checks" in preInspect ? preInspect.failed_checks : undefined,
    };
  }
  if (preInspect.elf_type !== "ET_DYN" && preInspect.elf_type !== "ET_EXEC") {
    return {
      ok: false,
      code: "elf-type",
      message: `native-patch-apply requires ET_DYN or ET_EXEC ELF64 (got ${preInspect.elf_type})`,
    };
  }

  const parsedRes = parseForeignElf(elfBytes);
  if (parsedRes.ok === false) {
    return { ok: false, code: parsedRes.code, message: parsedRes.message };
  }
  const parsed = parsedRes.elf;
  const arch = archById(parsed.target);
  if (arch === null) {
    return { ok: false, code: "unsupported-target", message: `unsupported ELF target ${parsed.target}` };
  }

  const manifestTargetVa = parseHexVa(manifest.target_vaddr);
  if (manifestTargetVa === null) {
    return { ok: false, code: "manifest-invalid", message: "invalid manifest target_vaddr" };
  }

  const resolvedRes = resolveElfSymbol(elfBytes, parsed, manifest.target_symbol, manifestTargetVa);
  if (resolvedRes.ok === false) {
    return { ok: false, code: resolvedRes.code, message: resolvedRes.message };
  }
  const resolved = resolvedRes.resolved;
  if (resolved.size > MAX_ORIG_CONTRACT_DECODE_BYTES) {
    return {
      ok: false,
      code: "patch-orig-too-large",
      message: `target symbol "${resolved.symbol}" is ${String(resolved.size)} bytes, exceeding the ${String(MAX_ORIG_CONTRACT_DECODE_BYTES)}-byte empirical decode cap`,
    };
  }

  // 2b. Re-run target isolation checks inside apply (ICF aliases, tail sharing, sibling interior
  //     branches) so a hand-written manifest can never bypass check's isolation invariants.
  const iso = checkTargetSymbolIsolation(
    elfBytes,
    parsed,
    arch,
    resolved.symbol,
    resolved.vaddr,
    resolved.size,
  );
  if (iso.ok === false) {
    return { ok: false, code: iso.code, message: iso.message };
  }

  // 2c. Re-validate argument contract (defaults to opaque-ints; buffer contracts require justification).
  const acRaw = manifest.arg_contract;
  const acValidated = validateArgContract(
    acRaw.kind,
    acRaw.kind === "opaque-ints" ? null : acRaw.justification,
  );
  if (acValidated.ok === false) {
    return { ok: false, code: acValidated.code, message: acValidated.message };
  }
  const argContract = acValidated.contract;

  let symbolBinding: "local" | "global" | "weak" | "other" = "other";
  for (let i = 0; i < parsed.symbols.length; i++) {
    const s = parsed.symbols[i] as ElfSymbolEntry;
    if (s.vaddr === resolved.vaddr && s.name === resolved.symbol) {
      symbolBinding = s.binding;
      break;
    }
  }

  let normalizedClobberAssumption: NativePatchClobberAssumption | null = null;
  if (manifest.clobber_assumption !== undefined) {
    const caRes = validateClobberAssumption(manifest.clobber_assumption, manifest.target, symbolBinding);
    if (caRes.ok === false) {
      return { ok: false, code: caRes.code, message: caRes.message };
    }
    normalizedClobberAssumption = caRes.normalized;
  }

  let normalizedStructBounds: NativePatchStructBounds | null = null;
  if (manifest.struct_bounds !== undefined) {
    const sbRes = validateStructBounds(manifest.struct_bounds, manifest.target, manifest.abi, argContract);
    if (sbRes.ok === false) {
      return { ok: false, code: sbRes.code, message: sbRes.message };
    }
    normalizedStructBounds = sbRes.normalized;
  }

  const profile = resolveProfileForArch(arch, manifest.profile) ?? defaultProfileForArch(arch);
  if (profile.id !== manifest.profile) {
    return {
      ok: false,
      code: "unknown-profile",
      message: `unknown profile "${manifest.profile}" for target ${arch.id}`,
    };
  }

  if (manifest.placement === "new-segment") {
    const layoutRes = readElf64LayoutForNewSegment(elfBytes, manifest.target);
    if (layoutRes.ok === false) {
      return { ok: false, code: layoutRes.code, message: layoutRes.message };
    }
    const layout = layoutRes.layout;
    const fastVa = manifest.fast_vaddr !== undefined ? parseHexVa(manifest.fast_vaddr) : null;
    if (fastVa === null || manifest.append_pages === undefined) {
      return { ok: false, code: "manifest-invalid", message: "new-segment manifest requires fast_vaddr and append_pages" };
    }

    const apRes = validateAppendedPagesAndHeaders(
      elfBytes,
      layout,
      manifest.splices,
      manifest.append_pages,
      fastVa,
    );
    if (apRes.ok === false) {
      return { ok: false, code: apRes.code, message: apRes.message };
    }
    const codeRxBytes = apRes.codeRxBytes;

    // Re-run address-taken audit inside apply (fail-closed unless manifest declares direct_callers_only: true).
    const addrRes = auditTargetAddressTaken(
      elfBytes,
      parsed,
      arch,
      resolved.vaddr,
      resolved.vaddr + resolved.size,
    );
    if (addrRes.ok === false) {
      return { ok: false, code: addrRes.code, message: addrRes.message };
    }
    if (addrRes.refs.length > 0 && manifest.direct_callers_only !== true) {
      const firstRef = addrRes.refs[0]!;
      return {
        ok: false,
        code: "target-address-taken",
        message: `target "${resolved.symbol}" is address-taken or exported (${firstRef.kind} at ${firstRef.vaddr}); manifest must opt into direct_callers_only: true`,
      };
    }

    const relocRes = collectRelocTargetVaRanges(elfBytes);
    if (relocRes.ok === false) {
      return { ok: false, code: relocRes.code, message: relocRes.message };
    }

    // Re-enumerate verified direct call sites inside apply so a hand-crafted manifest cannot
    // splice a non-executable section (.rodata/.data) or an `0xe8` byte inside an immediate.
    const verifiedSitesRes = enumerateDirectCallSites(
      elfBytes,
      parsed,
      arch,
      layout,
      resolved.vaddr,
      resolved.vaddr + resolved.size,
      fastVa,
    );
    if (verifiedSitesRes.ok === false) {
      return { ok: false, code: verifiedSitesRes.code, message: verifiedSitesRes.message };
    }
    const verifiedSiteByOff = new Map<number, { vaddr: number; length: number }>();
    for (let i = 0; i < verifiedSitesRes.sites.length; i++) {
      const vs = verifiedSitesRes.sites[i]!;
      verifiedSiteByOff.set(vs.fileOffset, { vaddr: vs.vaddr, length: vs.length });
    }

    const decodedSplicesNs: { splice: NativePatchSplice; newBytes: number[] }[] = [];
    const seenCallSiteOffsets = new Set<number>();
    const origSlotStart = resolved.fileOffset;
    const origSlotEnd = resolved.fileOffset + resolved.size;

    for (let i = 0; i < manifest.splices.length; i++) {
      const sp = manifest.splices[i] as NativePatchSplice;
      const expBytes = hexToBytesStrict(sp.expected_hex);
      const newBytes = hexToBytesStrict(sp.new_hex);
      if (expBytes === null || newBytes === null) {
        return { ok: false, code: "manifest-invalid", message: `bad hex in splice "${sp.label}"` };
      }
      if (!bytesEqualSlice(elfBytes, sp.file_offset, expBytes)) {
        return {
          ok: false,
          code: "expected-bytes-mismatch",
          message: `splice "${sp.label}" expected_hex does not match input binary at offset ${String(sp.file_offset)}`,
          offset: sp.file_offset,
        };
      }
      // Untouched original invariant: no splice in new-segment mode may modify `[orig_va, orig_va + orig_size)`.
      if (sp.file_offset < origSlotEnd && origSlotStart < sp.file_offset + sp.length) {
        return {
          ok: false,
          code: "orig-slot-must-stay-untouched",
          message: `splice "${sp.label}" overlaps untouched original target "${resolved.symbol}" at file offset ${String(sp.file_offset)}`,
          offset: sp.file_offset,
        };
      }
      // RELRO protection: no splice may modify PT_GNU_RELRO bytes.
      for (let r = 0; r < layout.relroFileRanges.length; r++) {
        const rr = layout.relroFileRanges[r]!;
        if (sp.file_offset < rr.end && rr.start < sp.file_offset + sp.length) {
          return {
            ok: false,
            code: "elf-relro-or-nx-violated",
            message: `splice "${sp.label}" overlaps PT_GNU_RELRO`,
            offset: sp.file_offset,
          };
        }
      }
      if (sp.kind === "call_site") {
        const verifiedEntry = verifiedSiteByOff.get(sp.file_offset);
        const siteVaCheck = parseHexVa(sp.vaddr);
        if (
          verifiedEntry === undefined ||
          siteVaCheck === null ||
          verifiedEntry.vaddr !== siteVaCheck ||
          verifiedEntry.length !== sp.length
        ) {
          return {
            ok: false,
            code: "call-site-unverified",
            message: `call_site "${sp.label}" at offset ${String(sp.file_offset)} (vaddr ${sp.vaddr}) is not a verified direct call/tail-jump instruction targeting "${resolved.symbol}"`,
            offset: sp.file_offset,
          };
        }
        const csCheck = validateCallSiteSplice(elfBytes, arch, sp, resolved.vaddr, fastVa);
        if (csCheck.ok === false) {
          return { ok: false, code: csCheck.code, message: csCheck.message, offset: sp.file_offset };
        }
        const siteVa = parseHexVa(sp.vaddr) as number;
        for (let r = 0; r < relocRes.ranges.length; r++) {
          const rr = relocRes.ranges[r]!;
          if (siteVa < rr.end && rr.start < siteVa + sp.length) {
            return {
              ok: false,
              code: "reloc-overlap",
              message: `call_site "${sp.label}" overlaps a dynamic relocation`,
              offset: sp.file_offset,
            };
          }
        }
        const excl = checkSpliceFileMappingExclusivity(
          parsed.loadSegments,
          sp.file_offset,
          sp.length,
          siteVa,
          sp.label,
        );
        if (excl.ok === false) {
          return { ok: false, code: excl.code, message: excl.message, offset: excl.offset };
        }
        seenCallSiteOffsets.add(sp.file_offset);
      }
      decodedSplicesNs.push({ splice: sp, newBytes });
    }

    // Fail closed if the manifest omitted any discovered direct call site targeting `orig_va`.
    for (const [siteOff, siteInfo] of verifiedSiteByOff) {
      if (!seenCallSiteOffsets.has(siteOff)) {
        return {
          ok: false,
          code: "call-site-missing",
          message: `manifest omits verified direct call site at ${formatHexVa(siteInfo.vaddr)} (file offset ${String(siteOff)}) targeting "${resolved.symbol}"`,
          offset: siteOff,
        };
      }
    }

    const padCheckNs = checkEntryLandingPad(arch, resolved.codeBytes, codeRxBytes);
    if (padCheckNs.ok === false) {
      return { ok: false, code: padCheckNs.code, message: padCheckNs.message, offset: padCheckNs.offset };
    }

    const replRes = validateNewSegmentReplacementAndFallback(
      arch,
      codeRxBytes,
      fastVa,
      resolved.vaddr,
      profile,
      manifest.abi,
      argContract,
      normalizedStructBounds,
      resolved.codeBytes,
      normalizedClobberAssumption,
    );
    if (replRes.ok === false) {
      return { ok: false, code: replRes.code, message: replRes.message };
    }

    const empResNs = verifyEmpiricalPatchContract({
      arch,
      origBytes: resolved.codeBytes,
      replacementInsns: replRes.decodedInsns,
      replacementByteLength: codeRxBytes.length,
      replacementStackBytes: 0,
      abiId: manifest.abi,
      argContract,
      clobberAssumption: normalizedClobberAssumption,
      structBounds: normalizedStructBounds,
    });
    if (empResNs.ok === false) {
      return { ok: false, code: empResNs.code, message: empResNs.message };
    }

    // Stamp ONLY author-committed splices and append_pages (zero synthesis).
    const outputNs = new Uint8Array(manifest.expected_output_bytes);
    outputNs.set(elfBytes, 0);
    for (let i = 0; i < decodedSplicesNs.length; i++) {
      const entry = decodedSplicesNs[i]!;
      const off = entry.splice.file_offset;
      for (let k = 0; k < entry.newBytes.length; k++) {
        outputNs[off + k] = entry.newBytes[k] as number;
      }
    }
    for (let i = 0; i < manifest.append_pages.length; i++) {
      const ap = manifest.append_pages[i] as NativePatchAppendPage;
      const pb = hexToBytesStrict(ap.hex);
      if (pb === null) {
        return { ok: false, code: "manifest-invalid", message: `bad hex in append_pages "${ap.label}"` };
      }
      for (let k = 0; k < pb.length; k++) {
        outputNs[ap.file_offset + k] = pb[k] as number;
      }
    }

    const actualOutShaNs = hashBinaryBytes(outputNs);
    if (actualOutShaNs !== manifest.expected_output_sha256) {
      return {
        ok: false,
        code: "rederivation-mismatch",
        message: `patched output digest ${actualOutShaNs} does not match manifest expected_output_sha256 ${manifest.expected_output_sha256}`,
      };
    }

    const postInspectNs = inspectForeignElf(outputNs, {
      expectedTarget: manifest.target,
      requireHardening: true,
      maxSymbols: 0,
    });
    if (postInspectNs.ok === false) {
      return {
        ok: false,
        code: postInspectNs.code,
        message: `post-splice hardening check failed: ${postInspectNs.message}`,
        failed_checks: "failed_checks" in postInspectNs ? postInspectNs.failed_checks : undefined,
      };
    }

    const combinedContractShaNs =
      normalizedClobberAssumption === null && normalizedStructBounds === null
        ? computeArgContractSha256(argContract)
        : sha256TextHex(
            computeArgContractSha256(argContract) +
              "\n" +
              computeExtraContractsSha256(normalizedClobberAssumption, normalizedStructBounds),
          );
    const provenanceNs = buildSymbolSubjectAndProvenance(resolved, {
      profileId: profile.id,
      abiId: manifest.abi,
      signatureId: argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind,
      callerStackBytes: 0,
      contractSha256: combinedContractShaNs,
      verifiedCallees: [],
    });

    const codePage = manifest.append_pages.find((p) => p.kind === "code_rx")!;
    const codeSpliceShaNs = computeCodeSpliceSha256(
      codePage.file_offset,
      codePage.vaddr,
      "",
      codePage.hex,
    );

    const fuzzEvNs = options.fuzzEvidence ?? null;
    const proofEvNs = options.proofEvidence ?? null;
    const evalKeyNs = options.evaluatorKey !== undefined ? options.evaluatorKey : readEvaluatorKey();
    const expectedBindingNs = {
      target: manifest.target,
      abi: manifest.abi,
      arg_contract_kind: argContract.kind,
      target_symbol: resolved.symbol,
      target_vaddr: formatHexVa(resolved.vaddr),
      input_binary_sha256: manifest.input_binary_sha256,
      expected_output_sha256: manifest.expected_output_sha256,
      code_splice_sha256: codeSpliceShaNs,
      verification_subject_digest: provenanceNs.subject.verification_subject_digest,
    };

    let verifiedTierNs: NativePatchAssuranceTier = "safety-only";
    let fuzzEvidenceShaNs: string | null = null;
    let proofEvidenceShaNs: string | null = null;
    let fuzzSummaryNs: ReceiptFuzzSummary | null = null;
    let proofSummaryNs: ReceiptProofSummary | null = null;

    if (manifest.assurance_tier === "safety-only") {
      if (fuzzEvNs !== null || proofEvNs !== null) {
        return {
          ok: false,
          code: "unexpected-assurance-evidence",
          message: 'manifest declares assurance_tier "safety-only", which does not accept --fuzz-evidence or --proof-evidence',
        };
      }
      verifiedTierNs = "safety-only";
    } else if (manifest.assurance_tier === "differential-tested") {
      if (normalizedStructBounds !== null) {
        return {
          ok: false,
          code: "fuzz-unsupported-convention",
          message: 'manifest declares struct_bounds, which native-patch-fuzz does not synthesize; "differential-tested" assurance is refused',
        };
      }
      if (argContract.kind !== "opaque-ints" && !isGuestExecForeignSignature(argContract.kind)) {
        return {
          ok: false,
          code: "fuzz-unsupported-convention",
          message: `arg_contract "${argContract.kind}" is a multi-buffer/writable preset not yet synthesized by native-patch-fuzz; "differential-tested" assurance is refused`,
        };
      }
      if (proofEvNs !== null) {
        return {
          ok: false,
          code: "unexpected-assurance-evidence",
          message: 'manifest declares assurance_tier "differential-tested", which does not accept --proof-evidence',
        };
      }
      if (fuzzEvNs === null) {
        return {
          ok: false,
          code: "assurance-evidence-required",
          message: 'manifest declares assurance_tier "differential-tested"; pass bound evaluator-sealed --fuzz-evidence <path>',
        };
      }
      const fuzzResNs = validateFuzzEvidenceForApply(fuzzEvNs, expectedBindingNs, evalKeyNs);
      if (fuzzResNs.ok === false) {
        return { ok: false, code: fuzzResNs.code, message: fuzzResNs.message };
      }
      verifiedTierNs = "differential-tested";
      fuzzEvidenceShaNs = fuzzEvNs.evidence_sha256;
      fuzzSummaryNs = fuzzResNs.summary;
    } else {
      if (fuzzEvNs !== null) {
        return {
          ok: false,
          code: "unexpected-assurance-evidence",
          message: 'manifest declares assurance_tier "proved-equivalent", which does not accept --fuzz-evidence',
        };
      }
      if (proofEvNs === null) {
        return {
          ok: false,
          code: "assurance-evidence-required",
          message: 'manifest declares assurance_tier "proved-equivalent"; pass bound evaluator-sealed --proof-evidence <path>',
        };
      }
      const proofResNs = validateProofEvidenceForApply(proofEvNs, expectedBindingNs, evalKeyNs);
      if (proofResNs.ok === false) {
        return { ok: false, code: proofResNs.code, message: proofResNs.message };
      }
      verifiedTierNs = "proved-equivalent";
      proofEvidenceShaNs = proofEvNs.evidence_sha256;
      proofSummaryNs = proofResNs.summary;
    }

    const callSiteCount = manifest.splices.filter((s) => s.kind === "call_site").length;
    const assumptionsNs = empResNs.assumptions.slice();
    assumptionsNs.push(
      `placement:new-segment fast_va=${formatHexVa(fastVa)} call_sites=${String(callSiteCount)} fallback_jumps=${String(replRes.fallbackCount)}`,
    );
    if (manifest.direct_callers_only === true && addrRes.refs.length > 0) {
      assumptionsNs.push(
        `direct_callers_only:true address_taken_refs=${String(addrRes.refs.length)} (untouched orig_va serves indirect callers)`,
      );
    }

    const receiptNs: NativePatchReceipt = {
      schema: NATIVE_PATCH_RECEIPT_SCHEMA,
      whole_image_verified: false,
      assurance_tier: verifiedTierNs,
      manifest_assurance_tier: manifest.assurance_tier,
      target: manifest.target,
      container: "elf64",
      placement: "new-segment",
      target_symbol: resolved.symbol,
      target_vaddr: formatHexVa(resolved.vaddr),
      fast_vaddr: formatHexVa(fastVa),
      profile: profile.id,
      abi: manifest.abi,
      arg_contract: argContract,
      empirical_contract: empResNs.summary,
      assumptions: assumptionsNs,
      pre_hardening_ok: true,
      post_hardening_ok: true,
      input_binary_sha256: actualInputSha,
      input_binary_bytes: elfBytes.length,
      output_binary_sha256: actualOutShaNs,
      output_binary_bytes: outputNs.length,
      manifest_sha256: computeManifestSha256(manifest),
      verification_subject_digest: provenanceNs.subject.verification_subject_digest,
      fuzz_evidence_sha256: fuzzEvidenceShaNs,
      fuzz_summary: fuzzSummaryNs,
      proof_evidence_sha256: proofEvidenceShaNs,
      proof_summary: proofSummaryNs,
      splices: manifest.splices,
    };
    if (manifest.direct_callers_only === true) receiptNs.direct_callers_only = true;

    return {
      ok: true,
      code: "applied",
      message: `applied ${String(manifest.splices.length)} splice(s) and ${String(manifest.append_pages.length)} appended segment page(s) to "${resolved.symbol}" (fast_va=${formatHexVa(fastVa)}, orig_va untouched) and re-derived exact output digest`,
      outputBytes: outputNs,
      receipt: receiptNs,
    };
  }

  // 3. Validate every splice against the input binary and Phase 1 invariants.
  const fde = inspectEhFrameFdeForTarget(elfBytes, resolved.vaddr, resolved.size);
  if (fde.ok === false) {
    return { ok: false, code: fde.code, message: fde.message };
  }
  if (fde.found && fde.hasLsda) {
    return {
      ok: false,
      code: "target-eh-landing-pad",
      message: `target "${resolved.symbol}" FDE carries an LSDA; refused fail-closed`,
    };
  }

  const decodedSplices: { splice: NativePatchSplice; newBytes: number[] }[] = [];
  let hasEhFrameCfaSplice = false;
  let ehFrameSpliceNewBytes: number[] | null = null;
  let ehFrameSpliceOffset = 0;
  let ehFrameSpliceLabel = "";
  let codeStackBytes = 0;
  let codeUnwindTable: FixedFrameUnwindTable | null = null;
  let codeDecodedInsns: readonly DecodedInsn[] | null = null;
  let empiricalSummary: EmpiricalContractSummary | null = null;
  let assumptionsLedger: string[] = [];
  for (let i = 0; i < manifest.splices.length; i++) {
    const sp = manifest.splices[i] as NativePatchSplice;
    const expBytes = hexToBytesStrict(sp.expected_hex);
    const newBytes = hexToBytesStrict(sp.new_hex);
    if (expBytes === null || newBytes === null) {
      return { ok: false, code: "manifest-invalid", message: `bad hex in splice "${sp.label}"` };
    }
    if (!bytesEqualSlice(elfBytes, sp.file_offset, expBytes)) {
      return {
        ok: false,
        code: "expected-bytes-mismatch",
        message: `splice "${sp.label}" expected_hex does not match input binary at offset ${String(sp.file_offset)}`,
        offset: sp.file_offset,
      };
    }

    const spVaddr = parseHexVa(sp.vaddr);
    if (spVaddr === null) {
      return {
        ok: false,
        code: "manifest-invalid",
        message: `invalid vaddr "${sp.vaddr}" in splice "${sp.label}"`,
        offset: sp.file_offset,
      };
    }
    const mapCheck = checkSpliceFileMappingExclusivity(
      parsed.loadSegments,
      sp.file_offset,
      sp.length,
      spVaddr,
      sp.label,
    );
    if (mapCheck.ok === false) {
      return {
        ok: false,
        code: mapCheck.code,
        message: mapCheck.message,
        offset: mapCheck.offset,
      };
    }

    if (sp.kind === "code") {
      if (
        sp.file_offset !== resolved.fileOffset ||
        sp.length !== resolved.size ||
        sp.vaddr !== formatHexVa(resolved.vaddr)
      ) {
        return {
          ok: false,
          code: "code-splice-target-mismatch",
          message: `code splice "${sp.label}" does not exactly match resolved symbol "${resolved.symbol}" at ${formatHexVa(resolved.vaddr)} (offset ${String(resolved.fileOffset)}, size ${String(resolved.size)})`,
          offset: sp.file_offset,
        };
      }
      const stripped = stripTrailingTrapPadding(arch, newBytes);
      // Enforce entry landing-pad preservation (endbr64 / bti* / pac*sp) inside apply too.
      const padCheck = checkEntryLandingPad(arch, resolved.codeBytes, stripped);
      if (padCheck.ok === false) {
        return {
          ok: false,
          code: padCheck.code,
          message: padCheck.message,
          offset: padCheck.offset,
          bytes_hex: padCheck.bytes_hex,
        };
      }
      const leafCheck = verifyFramelessLeafReplacement(
        arch,
        stripped,
        resolved.size,
        profile,
        manifest.abi,
        argContract,
        normalizedStructBounds,
        fde.found,
      );
      if (leafCheck.ok === false) {
        return {
          ok: false,
          code: leafCheck.code,
          message: leafCheck.message,
          offset: leafCheck.offset,
          bytes_hex: leafCheck.bytes_hex,
        };
      }
      const empiricalRes = verifyEmpiricalPatchContract({
        arch,
        origBytes: resolved.codeBytes,
        replacementInsns: leafCheck.decodedInsns,
        replacementByteLength: stripped.length,
        replacementStackBytes: leafCheck.stackBytes,
        replacementProvenRestoredRegs: leafCheck.restoredCalleeSaved,
        abiId: leafCheck.abiId,
        argContract,
        clobberAssumption: normalizedClobberAssumption,
        structBounds: normalizedStructBounds,
      });
      if (empiricalRes.ok === false) {
        return {
          ok: false,
          code: empiricalRes.code,
          message: empiricalRes.message,
          offset: empiricalRes.offset,
          bytes_hex: empiricalRes.bytes_hex,
        };
      }
      codeStackBytes = leafCheck.stackBytes;
      codeUnwindTable = leafCheck.unwindTable ?? null;
      codeDecodedInsns = leafCheck.decodedInsns;
      empiricalSummary = empiricalRes.summary;
      assumptionsLedger = empiricalRes.assumptions.slice();
    } else {
      hasEhFrameCfaSplice = true;
      ehFrameSpliceNewBytes = newBytes;
      ehFrameSpliceOffset = sp.file_offset;
      ehFrameSpliceLabel = sp.label;
      if (!fde.found) {
        return {
          ok: false,
          code: "eh-frame-splice-unmatched",
          message: `eh_frame_cfa splice "${sp.label}" has no matching FDE in .eh_frame`,
          offset: sp.file_offset,
        };
      }
      if (
        sp.file_offset !== fde.cfaFileOffset ||
        sp.length !== fde.cfaLength ||
        sp.vaddr !== formatHexVa(fde.cfaVaddr)
      ) {
        return {
          ok: false,
          code: "eh-frame-splice-mismatch",
          message: `eh_frame_cfa splice "${sp.label}" does not match target FDE CFA span`,
          offset: sp.file_offset,
        };
      }
    }

    decodedSplices.push({ splice: sp, newBytes });
  }

  // Enforce `.eh_frame` CFA invariants for both frameless (`stackBytes === 0`) and fixed-frame
  // (`stackBytes > 0`) replacements.
  if (codeStackBytes > 0) {
    if (!fde.found || codeUnwindTable === null || codeDecodedInsns === null) {
      return {
        ok: false,
        code: "eh-frame-fde-required",
        message: `fixed-frame replacement (${String(codeStackBytes)} B stack) requires a matching .eh_frame FDE for "${resolved.symbol}"`,
      };
    }
    const cieMeta: EhFrameCieMeta = {
      codeAlignFactor: fde.cieCodeAlignFactor,
      dataAlignFactor: fde.cieDataAlignFactor,
      returnAddressReg: fde.cieReturnAddressReg,
      initialInstructions: fde.cieInitialInstructions,
    };
    const effectiveCfaBytes = ehFrameSpliceNewBytes !== null ? ehFrameSpliceNewBytes : fde.cfaBytes;
    const cfaVer = verifyEhFrameCfaEquivalence(
      arch,
      codeUnwindTable,
      codeDecodedInsns,
      resolved.size,
      cieMeta,
      effectiveCfaBytes,
    );
    if (cfaVer.ok === false) {
      if (!hasEhFrameCfaSplice) {
        return {
          ok: false,
          code: "eh-frame-cfa-splice-required",
          message: `fixed-frame replacement (${String(codeStackBytes)} B) does not match existing .eh_frame FDE (${cfaVer.message}); manifest must include a verified eh_frame_cfa splice`,
          offset: fde.cfaFileOffset,
        };
      }
      return {
        ok: false,
        code: cfaVer.code,
        message: `eh_frame_cfa splice "${ehFrameSpliceLabel}" failed per-PC DWARF CFA verification: ${cfaVer.message}`,
        offset: ehFrameSpliceOffset + (cfaVer.offset ?? 0),
      };
    }
    assumptionsLedger.push(`fixed_frame_cfa:verified stack_bytes=${String(codeStackBytes)}`);
  } else {
    if (ehFrameSpliceNewBytes !== null) {
      for (let k = 0; k < ehFrameSpliceNewBytes.length; k++) {
        if ((ehFrameSpliceNewBytes[k] as number) !== 0) {
          return {
            ok: false,
            code: "eh-frame-cfa-not-nop",
            message: `frameless eh_frame_cfa splice "${ehFrameSpliceLabel}" may only write DW_CFA_nop (0x00) bytes`,
            offset: ehFrameSpliceOffset + k,
          };
        }
      }
    }
    // Require an eh_frame_cfa splice whenever the target's FDE contains non-NOP DW_CFA instructions.
    if (fde.found && !fde.allNop && fde.cfaLength > 0 && !hasEhFrameCfaSplice) {
      return {
        ok: false,
        code: "eh-frame-cfa-splice-required",
        message: `target "${resolved.symbol}" FDE has non-NOP DW_CFA instructions at offset ${String(fde.cfaFileOffset)}; manifest must include an eh_frame_cfa splice`,
        offset: fde.cfaFileOffset,
      };
    }
  }

  // 4. Stamp ONLY the author-committed `new_hex` bytes (zero synthesis).
  const output = new Uint8Array(elfBytes);
  for (let i = 0; i < decodedSplices.length; i++) {
    const entry = decodedSplices[i]!;
    const off = entry.splice.file_offset;
    for (let k = 0; k < entry.newBytes.length; k++) {
      output[off + k] = entry.newBytes[k] as number;
    }
  }

  // 5. Byte-for-byte re-derivation check.
  const actualOutSha = hashBinaryBytes(output);
  if (actualOutSha !== manifest.expected_output_sha256) {
    return {
      ok: false,
      code: "rederivation-mismatch",
      message: `patched output digest ${actualOutSha} does not match manifest expected_output_sha256 ${manifest.expected_output_sha256}`,
    };
  }

  // 6. Post-splice container hardening check.
  const postInspect = inspectForeignElf(output, {
    expectedTarget: manifest.target,
    requireHardening: true,
    maxSymbols: 0,
  });
  if (postInspect.ok === false) {
    return {
      ok: false,
      code: postInspect.code,
      message: `post-splice hardening check failed: ${postInspect.message}`,
      failed_checks: "failed_checks" in postInspect ? postInspect.failed_checks : undefined,
    };
  }

  if (empiricalSummary === null) {
    return {
      ok: false,
      code: "manifest-invalid",
      message: 'manifest must include a validated "code" splice',
    };
  }

  const combinedContractSha =
    normalizedClobberAssumption === null && normalizedStructBounds === null
      ? computeArgContractSha256(argContract)
      : sha256TextHex(
          computeArgContractSha256(argContract) +
            "\n" +
            computeExtraContractsSha256(normalizedClobberAssumption, normalizedStructBounds),
        );

  const provenance = buildSymbolSubjectAndProvenance(resolved, {
    profileId: profile.id,
    abiId: manifest.abi,
    signatureId: argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind,
    callerStackBytes: 0,
    contractSha256: combinedContractSha,
    verifiedCallees: [],
  });

  // 7. Strict 3-tier assurance enforcement (`safety-only` / `differential-tested` / `proved-equivalent`).
  //    Never trust `manifest.assurance_tier` without bound, evaluator-sealed evidence.
  let codeSpliceForEvidence: NativePatchSplice | null = null;
  for (let i = 0; i < manifest.splices.length; i++) {
    const sp = manifest.splices[i] as NativePatchSplice;
    if (sp.kind === "code") {
      codeSpliceForEvidence = sp;
      break;
    }
  }
  const codeSpliceSha =
    codeSpliceForEvidence !== null
      ? computeCodeSpliceSha256(
          codeSpliceForEvidence.file_offset,
          codeSpliceForEvidence.vaddr,
          codeSpliceForEvidence.expected_hex,
          codeSpliceForEvidence.new_hex,
        )
      : "sha256:" + "0".repeat(64);
  const expectedBinding = {
    target: manifest.target,
    abi: manifest.abi,
    arg_contract_kind: argContract.kind,
    target_symbol: manifest.target_symbol,
    target_vaddr: manifest.target_vaddr,
    input_binary_sha256: actualInputSha,
    expected_output_sha256: actualOutSha,
    code_splice_sha256: codeSpliceSha,
    verification_subject_digest: provenance.subject.verification_subject_digest,
  };
  const fuzzEv = options.fuzzEvidence ?? null;
  const proofEv = options.proofEvidence ?? null;
  const evalKey = options.evaluatorKey !== undefined ? options.evaluatorKey : readEvaluatorKey();

  let verifiedTier: NativePatchAssuranceTier = "safety-only";
  let fuzzEvidenceSha: string | null = null;
  let fuzzSummary: ReceiptFuzzSummary | null = null;
  let proofEvidenceSha: string | null = null;
  let proofSummary: ReceiptProofSummary | null = null;

  if (manifest.assurance_tier === "safety-only") {
    if (fuzzEv !== null || proofEv !== null) {
      return {
        ok: false,
        code: "unexpected-assurance-evidence",
        message: 'manifest declares assurance_tier "safety-only", which does not accept --fuzz-evidence or --proof-evidence',
      };
    }
    verifiedTier = "safety-only";
  } else if (manifest.assurance_tier === "differential-tested") {
    if (normalizedStructBounds !== null) {
      return {
        ok: false,
        code: "fuzz-unsupported-convention",
        message: 'manifest declares struct_bounds, which native-patch-fuzz does not synthesize; "differential-tested" assurance is refused for struct-bound patches',
      };
    }
    if (argContract.kind !== "opaque-ints" && !isGuestExecForeignSignature(argContract.kind)) {
      return {
        ok: false,
        code: "fuzz-unsupported-convention",
        message: `arg_contract "${argContract.kind}" is a multi-buffer/writable preset not yet synthesized by native-patch-fuzz; "differential-tested" assurance is refused`,
      };
    }
    if (proofEv !== null) {
      return {
        ok: false,
        code: "unexpected-assurance-evidence",
        message: 'manifest declares assurance_tier "differential-tested", which does not accept --proof-evidence',
      };
    }
    if (fuzzEv === null) {
      return {
        ok: false,
        code: "assurance-evidence-required",
        message: 'manifest declares assurance_tier "differential-tested"; pass bound evaluator-sealed --fuzz-evidence <path>',
      };
    }
    const fuzzRes = validateFuzzEvidenceForApply(fuzzEv, expectedBinding, evalKey);
    if (fuzzRes.ok === false) {
      return { ok: false, code: fuzzRes.code, message: fuzzRes.message };
    }
    verifiedTier = "differential-tested";
    fuzzEvidenceSha = fuzzEv.evidence_sha256;
    fuzzSummary = fuzzRes.summary;
  } else {
    // manifest.assurance_tier === "proved-equivalent"
    if (fuzzEv !== null) {
      return {
        ok: false,
        code: "unexpected-assurance-evidence",
        message: 'manifest declares assurance_tier "proved-equivalent", which does not accept --fuzz-evidence',
      };
    }
    if (proofEv === null) {
      return {
        ok: false,
        code: "assurance-evidence-required",
        message: 'manifest declares assurance_tier "proved-equivalent"; pass bound evaluator-sealed --proof-evidence <path>',
      };
    }
    const proofRes = validateProofEvidenceForApply(proofEv, expectedBinding, evalKey);
    if (proofRes.ok === false) {
      return { ok: false, code: proofRes.code, message: proofRes.message };
    }
    verifiedTier = "proved-equivalent";
    proofEvidenceSha = proofEv.evidence_sha256;
    proofSummary = proofRes.summary;
  }

  const receipt: NativePatchReceipt = {
    schema: NATIVE_PATCH_RECEIPT_SCHEMA,
    whole_image_verified: false,
    assurance_tier: verifiedTier,
    manifest_assurance_tier: manifest.assurance_tier,
    target: manifest.target,
    container: "elf64",
    placement: "in-place",
    target_symbol: manifest.target_symbol,
    target_vaddr: manifest.target_vaddr,
    profile: manifest.profile,
    abi: manifest.abi,
    arg_contract: argContract,
    empirical_contract: empiricalSummary,
    assumptions: assumptionsLedger,
    pre_hardening_ok: true,
    post_hardening_ok: true,
    input_binary_sha256: actualInputSha,
    input_binary_bytes: elfBytes.length,
    output_binary_sha256: actualOutSha,
    output_binary_bytes: output.length,
    manifest_sha256: computeManifestSha256(manifest),
    verification_subject_digest: provenance.subject.verification_subject_digest,
    fuzz_evidence_sha256: fuzzEvidenceSha,
    fuzz_summary: fuzzSummary,
    proof_evidence_sha256: proofEvidenceSha,
    proof_summary: proofSummary,
    splices: manifest.splices,
  };

  return {
    ok: true,
    code: "applied",
    message: `applied ${String(manifest.splices.length)} splice(s) for "${manifest.target_symbol}" with byte-for-byte re-derivation match`,
    outputBytes: output,
    receipt,
  };
}

/**
 * Reverts a patched ELF64 binary back to the exact original input binary using the
 * author-committed manifest, verifying both `expected_output_sha256` before revert and
 * `input_binary_sha256` after revert.
 */
export function revertNativePatch(
  patchedBytes: Uint8Array,
  manifest: NativePatchManifest,
): RevertNativePatchResult {
  if (patchedBytes.length !== manifest.expected_output_bytes) {
    return {
      ok: false,
      code: "patched-size-mismatch",
      message: `patched binary is ${String(patchedBytes.length)} bytes, manifest expects ${String(manifest.expected_output_bytes)} bytes`,
    };
  }
  const actualPatchedSha = hashBinaryBytes(patchedBytes);
  if (actualPatchedSha !== manifest.expected_output_sha256) {
    return {
      ok: false,
      code: "patched-digest-mismatch",
      message: `patched binary digest ${actualPatchedSha} does not match manifest expected_output_sha256 ${manifest.expected_output_sha256}`,
    };
  }

  if (manifest.placement === "new-segment") {
    if (manifest.append_pages === undefined || manifest.append_pages.length === 0) {
      return { ok: false, code: "manifest-invalid", message: "new-segment manifest missing append_pages" };
    }
    const coveredTail = new Uint8Array(patchedBytes.length - manifest.input_binary_bytes);
    for (let i = 0; i < manifest.append_pages.length; i++) {
      const ap = manifest.append_pages[i] as NativePatchAppendPage;
      const pb = hexToBytesStrict(ap.hex);
      if (pb === null) {
        return { ok: false, code: "manifest-invalid", message: `bad hex in append_pages "${ap.label}"` };
      }
      if (!bytesEqualSlice(patchedBytes, ap.file_offset, pb)) {
        return {
          ok: false,
          code: "patched-bytes-mismatch",
          message: `append_pages "${ap.label}" bytes do not match patched binary at offset ${String(ap.file_offset)}`,
          offset: ap.file_offset,
        };
      }
      const relStart = ap.file_offset - manifest.input_binary_bytes;
      for (let k = 0; k < pb.length; k++) coveredTail[relStart + k] = 1;
    }
    for (let k = 0; k < coveredTail.length; k++) {
      if (coveredTail[k] === 0 && patchedBytes[manifest.input_binary_bytes + k] !== 0) {
        return {
          ok: false,
          code: "patched-padding-mismatch",
          message: `non-zero byte in appended alignment gap at offset ${String(manifest.input_binary_bytes + k)}`,
          offset: manifest.input_binary_bytes + k,
        };
      }
    }
  }

  const reverted = new Uint8Array(patchedBytes.subarray(0, manifest.input_binary_bytes));
  for (let i = 0; i < manifest.splices.length; i++) {
    const sp = manifest.splices[i] as NativePatchSplice;
    const newBytes = hexToBytesStrict(sp.new_hex);
    const expBytes = hexToBytesStrict(sp.expected_hex);
    if (newBytes === null || expBytes === null) {
      return { ok: false, code: "manifest-invalid", message: `bad hex in splice "${sp.label}"` };
    }
    if (!bytesEqualSlice(patchedBytes, sp.file_offset, newBytes)) {
      return {
        ok: false,
        code: "patched-bytes-mismatch",
        message: `splice "${sp.label}" new_hex does not match patched binary at offset ${String(sp.file_offset)}`,
        offset: sp.file_offset,
      };
    }
    for (let k = 0; k < expBytes.length; k++) {
      reverted[sp.file_offset + k] = expBytes[k] as number;
    }
  }

  const revertedSha = hashBinaryBytes(reverted);
  if (revertedSha !== manifest.input_binary_sha256) {
    return {
      ok: false,
      code: "revert-digest-mismatch",
      message: `reverted binary digest ${revertedSha} does not match manifest input_binary_sha256 ${manifest.input_binary_sha256}`,
    };
  }

  return {
    ok: true,
    code: "reverted",
    message: `reverted ${String(manifest.splices.length)} splice(s) back to exact input_binary_sha256`,
    revertedBytes: reverted,
    input_binary_sha256: revertedSha,
    patched_binary_sha256: actualPatchedSha,
    manifest_sha256: computeManifestSha256(manifest),
    bytes: reverted.length,
  };
}

const ATOMIC_WRITE_FLAGS: number =
  constants.O_WRONLY |
  constants.O_CREAT |
  constants.O_EXCL |
  (process.platform === "win32" ? 0 : constants.O_NOFOLLOW);

function inspectAtomicDest(destPath: string): { ok: true } | { ok: false; detail: string } {
  try {
    const st = lstatSync(destPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return { ok: false, detail: `refusing to overwrite symlink or non-regular file at ${destPath}` };
    }
    return { ok: true };
  } catch {
    return { ok: true };
  }
}

/**
 * Writes `bytes` atomically to `destPath` via an exclusive temporary sibling file (`O_EXCL | O_NOFOLLOW`),
 * applying permissions via `fchmodSync(fd, mode)` before closing to eliminate path-based TOCTOU,
 * and refusing to overwrite an existing symlink or non-regular file at `destPath` (checked both
 * before creating the temp file and immediately before `renameSync`).
 */
export function writeBytesAtomic(
  destPath: string,
  bytes: Uint8Array,
  mode: number,
): { ok: true } | { ok: false; detail: string } {
  const pre = inspectAtomicDest(destPath);
  if (pre.ok === false) return pre;

  const dir = dirname(destPath);
  const tag = randomBytes(6).toString("hex");
  const tmpPath = join(dir, `.zero-native-patch-${String(process.pid)}-${tag}.tmp`);
  let fd = -1;
  let created = false;
  try {
    fd = openSync(tmpPath, ATOMIC_WRITE_FLAGS, 0o600);
    created = true;
    const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let written = 0;
    while (written < buf.length) {
      const n = writeSync(fd, buf, written, buf.length - written);
      if (n <= 0) {
        return { ok: false, detail: `short write to ${tmpPath}` };
      }
      written += n;
    }
    if (process.platform !== "win32") {
      fchmodSync(fd, mode);
    }
    closeSync(fd);
    fd = -1;

    const recheck = inspectAtomicDest(destPath);
    if (recheck.ok === false) return recheck;
    renameSync(tmpPath, destPath);
    created = false;
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, detail: `cannot write ${destPath}: ${msg}` };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    if (created) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error
      }
    }
  }
}
