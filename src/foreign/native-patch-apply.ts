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
import { chmodSync, closeSync, constants, openSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";

import { archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { defaultProfileForArch } from "../arch/dispatch.ts";
import { profileById } from "../verify/index.ts";
import { arm64ProfileById } from "../verify/isa-arm64.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import {
  buildSymbolSubjectAndProvenance,
  parseForeignElf,
  resolveElfSymbol,
} from "./elf-symbols.ts";
import { inspectForeignElf, type InspectElfHardeningFailure } from "./inspect-elf.ts";
import { verifyFramelessLeafReplacement } from "./native-patch-check.ts";
import {
  NATIVE_PATCH_RECEIPT_SCHEMA,
  computeManifestSha256,
  formatHexVa,
  hashBinaryBytes,
  hexToBytesStrict,
  inspectEhFrameFdeForTarget,
  parseHexVa,
  type NativePatchAssuranceTier,
  type NativePatchManifest,
  type NativePatchSplice,
} from "./native-patch-manifest.ts";
import type { ForeignTargetId } from "./subject.ts";

export type NativePatchReceipt = {
  schema: "zerolang-native-patch-receipt-v1";
  whole_image_verified: false;
  assurance_tier: "safety-only";
  manifest_assurance_tier: NativePatchAssuranceTier;
  target: ForeignTargetId;
  container: "elf64";
  placement: "in-place";
  target_symbol: string;
  target_vaddr: string;
  profile: string;
  abi: string;
  pre_hardening_ok: true;
  post_hardening_ok: true;
  input_binary_sha256: string;
  input_binary_bytes: number;
  output_binary_sha256: string;
  output_binary_bytes: number;
  manifest_sha256: string;
  verification_subject_digest: string;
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
  if (preInspect.elf_type !== "ET_DYN") {
    return {
      ok: false,
      code: "elf-non-pie-unsupported",
      message: `Phase 1 apply requires ET_DYN PIE ELF64 (got ${preInspect.elf_type})`,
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

  const profile = resolveProfileForArch(arch, manifest.profile) ?? defaultProfileForArch(arch);
  if (profile.id !== manifest.profile) {
    return {
      ok: false,
      code: "unknown-profile",
      message: `unknown profile "${manifest.profile}" for target ${arch.id}`,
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
      const leafCheck = verifyFramelessLeafReplacement(
        arch,
        stripped,
        resolved.size,
        profile,
        manifest.abi,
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
    } else {
      // `eh_frame_cfa` splice: must match the exact FDE CFA range and write strictly DW_CFA_nop (0x00).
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
      for (let k = 0; k < newBytes.length; k++) {
        if ((newBytes[k] as number) !== 0) {
          return {
            ok: false,
            code: "eh-frame-cfa-not-nop",
            message: `Phase 1 eh_frame_cfa splice "${sp.label}" may only write DW_CFA_nop (0x00) bytes`,
            offset: sp.file_offset + k,
          };
        }
      }
    }

    decodedSplices.push({ splice: sp, newBytes });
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

  const provenance = buildSymbolSubjectAndProvenance(resolved, {
    profileId: profile.id,
    abiId: manifest.abi,
    signatureId: null,
    callerStackBytes: 0,
    contractSha256: null,
    verifiedCallees: [],
  });

  const receipt: NativePatchReceipt = {
    schema: NATIVE_PATCH_RECEIPT_SCHEMA,
    whole_image_verified: false,
    assurance_tier: "safety-only",
    manifest_assurance_tier: manifest.assurance_tier,
    target: manifest.target,
    container: "elf64",
    placement: "in-place",
    target_symbol: manifest.target_symbol,
    target_vaddr: manifest.target_vaddr,
    profile: manifest.profile,
    abi: manifest.abi,
    pre_hardening_ok: true,
    post_hardening_ok: true,
    input_binary_sha256: actualInputSha,
    input_binary_bytes: elfBytes.length,
    output_binary_sha256: actualOutSha,
    output_binary_bytes: output.length,
    manifest_sha256: computeManifestSha256(manifest),
    verification_subject_digest: provenance.subject.verification_subject_digest,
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

  const reverted = new Uint8Array(patchedBytes);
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

/**
 * Writes `bytes` atomically to `destPath` via an exclusive temporary sibling file (`O_EXCL`)
 * followed by `renameSync`, ensuring zero partial writes on failure.
 */
export function writeBytesAtomic(
  destPath: string,
  bytes: Uint8Array,
  mode: number,
): { ok: true } | { ok: false; detail: string } {
  const dir = dirname(destPath);
  const tag = randomBytes(6).toString("hex");
  const tmpPath = join(dir, `.zero-native-patch-${String(process.pid)}-${tag}.tmp`);
  let fd = -1;
  try {
    fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, mode);
    let written = 0;
    while (written < bytes.length) {
      const n = writeSync(fd, bytes, written, bytes.length - written);
      if (n <= 0) {
        throw new Error("short write");
      }
      written += n;
    }
    closeSync(fd);
    fd = -1;
    chmodSync(tmpPath, mode);
    renameSync(tmpPath, destPath);
    return { ok: true };
  } catch (err) {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, detail: `cannot write ${destPath}: ${msg}` };
  }
}
