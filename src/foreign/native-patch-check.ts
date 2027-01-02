/**
 * Read-only Phase 1 native binary patch checker and manifest proposer (`zero native-patch-check`).
 *
 * Strictly lab equipment under `AGENTS.md`: decodes the input ELF64 binary and the
 * author-supplied replacement bytes, checks container hardening (`inspectForeignElf`),
 * enforces the Phase 1 ELF refusal matrix and single-entry / frameless-leaf invariants,
 * inspects `.eh_frame` FDEs for EH landing pads (LSDA) or non-NOP CFA instructions, and
 * prints a ready-to-commit `zerolang-native-patch-manifest-v1` with exact `expected_hex`,
 * `new_hex`, and `expected_output_sha256`. It writes zero files and modifies zero bytes.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { archById, archNormalizeReg, trapByteAt, type ArchDescriptor } from "../arch/descriptor.ts";
import { crossCheckForArch, decodeForArch, defaultProfileForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { decodeOne as decodeOneX64 } from "../verify/decode-x64.ts";
import { verifyLeaf } from "../verify/index.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { resolveForeignAbiContext } from "./abi.ts";
import {
  buildSymbolSubjectAndProvenance,
  parseForeignElf,
  resolveElfSymbol,
  type ElfSymbolEntry,
  type LoadSegment,
  type ParsedForeignElf,
} from "./elf-symbols.ts";
import { inspectForeignElf, type InspectElfHardeningFailure } from "./inspect-elf.ts";
import {
  NATIVE_PATCH_CHECK_SCHEMA,
  NATIVE_PATCH_MANIFEST_SCHEMA,
  bytesToHexLower,
  computeArgContractSha256,
  computeExpectedOutputDigest,
  computeExtraContractsSha256,
  formatHexVa,
  hashBinaryBytes,
  inspectEhFrameFdeForTarget,
  type NativePatchAppendPage,
  type NativePatchArgContract,
  type NativePatchClobberAssumption,
  type NativePatchManifest,
  type NativePatchPlacement,
  type NativePatchSplice,
  type NativePatchStructBounds,
} from "./native-patch-manifest.ts";
import {
  auditTargetAddressTaken,
  buildElfHeaderPhdrSplices,
  buildRelocatedPhtBytes,
  enumerateDirectCallSites,
  readElf64LayoutForNewSegment,
  validateNewSegmentReplacementAndFallback,
  type AddressTakenRef,
} from "./native-patch-callsites.ts";
import {
  MAX_ORIG_CONTRACT_DECODE_BYTES,
  applyStructBoundsToVerifyContext,
  validateClobberAssumption,
  validateStructBounds,
  verifyEmpiricalPatchContract,
  type EmpiricalContractSummary,
} from "./patch-contract.ts";
import {
  deriveFixedFrameUnwindTable,
  encodeEhFrameCfaProgram,
  verifyEhFrameCfaEquivalence,
  type EhFrameCieMeta,
  type FixedFrameUnwindTable,
} from "./eh-frame-cfa.ts";
import { sha256TextHex, type ForeignElfType, type ForeignTargetId } from "./subject.ts";

export const MAX_SIBLING_SCAN_BYTES = 16 * 1024 * 1024;

export type NativePatchCheckOptions = {
  symbol: string;
  symbolVa?: number | null;
  replacementBytes: readonly number[];
  expectedTarget?: ForeignTargetId | null;
  placement?: NativePatchPlacement;
  allowDirectCallersOnly?: boolean;
  abi?: string | null;
  profile?: LeafProfile | null;
  argContract?: NativePatchArgContract;
  clobberAssumption?: NativePatchClobberAssumption | null;
  structBounds?: NativePatchStructBounds | null;
};

export type NativePatchCheckSuccess = {
  schema: "zerolang-native-patch-check-v1";
  ok: true;
  code: "checked";
  message: string;
  whole_image_verified: false;
  pre_hardening_ok: true;
  assurance_tier: "safety-only";
  target: ForeignTargetId;
  elf_type: ForeignElfType;
  input_binary_sha256: string;
  input_binary_bytes: number;
  expected_output_sha256: string;
  target_symbol: {
    name: string;
    vaddr: string;
    file_offset: number;
    size: number;
    binding: "local" | "global" | "weak" | "other";
  };
  replacement: {
    bytes: number;
    pad_bytes: number;
    instruction_count: number;
    profile: string;
    abi: string;
    arg_contract: NativePatchArgContract;
    stack_bytes: number;
    calls: 0;
  };
  empirical_contract: EmpiricalContractSummary;
  assumptions: string[];
  eh_frame: {
    fde_found: boolean;
    cfa_updated: boolean;
  };
  verification_subject_digest: string;
  fast_vaddr?: string;
  direct_call_sites?: number;
  fallback_jumps?: number;
  address_taken_refs?: AddressTakenRef[];
  proposed_manifest: NativePatchManifest;
};

export type NativePatchCheckFailure = {
  schema: "zerolang-native-patch-check-v1";
  ok: false;
  code: string;
  message: string;
  whole_image_verified: false;
  offset?: number;
  bytes_hex?: string;
  failed_checks?: InspectElfHardeningFailure[];
  candidates?: string[];
};

export type NativePatchCheckResult = NativePatchCheckSuccess | NativePatchCheckFailure;

export type FramelessLeafCheckResult =
  | {
      ok: true;
      instructionCount: number;
      profileId: string;
      abiId: string;
      decodedInsns: readonly DecodedInsn[];
      stackBytes: number;
      unwindTable?: FixedFrameUnwindTable;
      restoredCalleeSaved?: readonly string[];
    }
  | {
      ok: false;
      code: string;
      message: string;
      offset?: number;
      bytes_hex?: string;
    };

function failCheck(
  code: string,
  message: string,
  extra?: {
    offset?: number;
    bytes_hex?: string;
    failed_checks?: InspectElfHardeningFailure[];
    candidates?: string[];
  },
): NativePatchCheckFailure {
  return {
    schema: NATIVE_PATCH_CHECK_SCHEMA,
    ok: false,
    code,
    message,
    whole_image_verified: false,
    offset: extra !== undefined ? extra.offset : undefined,
    bytes_hex: extra !== undefined ? extra.bytes_hex : undefined,
    failed_checks: extra !== undefined ? extra.failed_checks : undefined,
    candidates: extra !== undefined ? extra.candidates : undefined,
  };
}

function isSyscallInsn(insn: DecodedInsn): boolean {
  if (insn.opClass === "syscall") return true;
  const n = insn.opName;
  return n === "syscall" || n === "sysenter" || n === "svc" || n === "hvc" || n === "smc";
}

function isCpuidInsn(insn: DecodedInsn): boolean {
  return insn.opName === "cpuid" || insn.bytesHex === "0f a2";
}

function modifiesStackPointer(arch: ArchDescriptor, insn: DecodedInsn): boolean {
  if (insn.stackDelta !== 0) return true;
  const n = insn.opName;
  if (n === "push" || n === "pop" || n === "enter" || n === "leave") return true;
  const spName = arch.stackReg;
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const reg = archNormalizeReg(arch, insn.writesRegs[i] as string);
    if (reg === spName) return true;
  }
  return false;
}

function readU32LE(bytes: readonly number[] | Uint8Array, off: number): number {
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

function describeArm64LandingPad(word: number): string | null {
  if (word === 0xd503241f) return "bti";
  if (word === 0xd503245f) return "bti c";
  if (word === 0xd503249f) return "bti j";
  if (word === 0xd50324df) return "bti jc";
  if (word === 0xd503233f) return "paciasp";
  if (word === 0xd503237f) return "pacibsp";
  return null;
}

function sliceFirstBytes(bytes: readonly number[] | Uint8Array, maxLen: number): number[] {
  const n = Math.min(maxLen, bytes.length);
  const out: number[] = [];
  for (let i = 0; i < n; i++) out.push(bytes[i] as number);
  return out;
}

/**
 * Enforces entry landing-pad preservation: if the original function begins with an x86-64
 * Intel CET `endbr64` (`f3 0f 1e fa`) or an AArch64 BTI/PAC landing pad (`bti`, `bti c`,
 * `bti j`, `bti jc`, `paciasp`, `pacibsp`), the replacement MUST begin with the exact same
 * landing-pad instruction bytes.
 *
 * Called by both `checkNativePatch` and `applyNativePatch` so a hand-written manifest can
 * never strip an indirect-branch landing pad.
 */
export function checkEntryLandingPad(
  arch: ArchDescriptor,
  originalCodeBytes: readonly number[] | Uint8Array,
  replacementBytes: readonly number[],
): { ok: true } | { ok: false; code: string; message: string; offset: number; bytes_hex: string } {
  if (originalCodeBytes.length < 4) {
    return { ok: true };
  }
  if (arch.id === "linux-x86_64") {
    const origIsEndbr64 =
      (originalCodeBytes[0] as number) === 0xf3 &&
      (originalCodeBytes[1] as number) === 0x0f &&
      (originalCodeBytes[2] as number) === 0x1e &&
      (originalCodeBytes[3] as number) === 0xfa;
    if (!origIsEndbr64) {
      return { ok: true };
    }
    const repMatches =
      replacementBytes.length >= 4 &&
      (replacementBytes[0] as number) === 0xf3 &&
      (replacementBytes[1] as number) === 0x0f &&
      (replacementBytes[2] as number) === 0x1e &&
      (replacementBytes[3] as number) === 0xfa;
    if (!repMatches) {
      return {
        ok: false,
        code: "missing-entry-landing-pad",
        message: "original function begins with endbr64 (f3 0f 1e fa); replacement must preserve endbr64 at offset 0",
        offset: 0,
        bytes_hex: bytesToHexLower(sliceFirstBytes(replacementBytes, 4)),
      };
    }
    return { ok: true };
  }

  // linux-aarch64
  const origWord = readU32LE(originalCodeBytes, 0);
  const padName = describeArm64LandingPad(origWord);
  if (padName === null) {
    return { ok: true };
  }
  const repMatches = replacementBytes.length >= 4 && readU32LE(replacementBytes, 0) === origWord;
  if (!repMatches) {
    return {
      ok: false,
      code: "missing-entry-landing-pad",
      message: `original function begins with AArch64 landing pad "${padName}" (${bytesToHexLower(sliceFirstBytes(originalCodeBytes, 4))}); replacement must begin with the exact same instruction`,
      offset: 0,
      bytes_hex: bytesToHexLower(sliceFirstBytes(replacementBytes, 4)),
    };
  }
  return { ok: true };
}

/**
 * Verifies that `replacementBytes` is a valid, dual-decoder-clean, strictly frameless leaf
 * function (zero `SP` modification, zero calls, zero syscalls, zero `cpuid`, zero indirect
 * jumps) under `profile`, `abi`, and explicit `argContract`.
 *
 * Defaults to `argContract = { kind: "opaque-ints" }` (zero pointer facts: all argument
 * registers are opaque integers and any dereference is rejected fail-closed). Buffer pointer
 * assumptions require an explicit justified buffer contract.
 *
 * Shared by `checkNativePatch` and `applyNativePatch` so `apply` always re-verifies
 * author-committed code bytes fail-closed.
 */
export function verifyFramelessLeafReplacement(
  arch: ArchDescriptor,
  replacementBytes: readonly number[],
  slotSize: number,
  profile: LeafProfile,
  abiArg: string | null,
  argContract: NativePatchArgContract = { kind: "opaque-ints" },
  structBounds: NativePatchStructBounds | null = null,
  allowFixedFrame: boolean = false,
): FramelessLeafCheckResult {
  if (replacementBytes.length === 0) {
    return { ok: false, code: "empty-replacement", message: "replacement bytes must be non-empty" };
  }
  if (replacementBytes.length > slotSize) {
    return {
      ok: false,
      code: "capacity-overflow",
      message: `replacement is ${String(replacementBytes.length)} bytes, exceeding same-slot capacity ${String(slotSize)} bytes`,
    };
  }
  if (arch.insnAlign > 1) {
    if (replacementBytes.length % arch.insnAlign !== 0 || slotSize % arch.insnAlign !== 0) {
      return {
        ok: false,
        code: "arm64-alignment-invalid",
        message: `${arch.id} replacement (${String(replacementBytes.length)} B) and slot (${String(slotSize)} B) must be multiples of ${String(arch.insnAlign)} bytes`,
      };
    }
  }

  const decoded = decodeForArch(arch, replacementBytes, slotSize);
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytes_hex: decoded.bytesHex,
    };
  }

  const xcheck = crossCheckForArch(arch, replacementBytes, decoded.insns);
  if (xcheck.ok === false) {
    const first = xcheck.disagreements.length > 0 ? xcheck.disagreements[0] : undefined;
    if (first !== undefined) {
      return {
        ok: false,
        code: "decoder-disagreement",
        message: `dual-decoder disagreement at offset ${String(first.offset)} on ${first.field} (ours=${String(first.ours)}, oracle=${String(first.oracle)})`,
        offset: first.offset,
      };
    }
    return {
      ok: false,
      code: xcheck.code,
      message: xcheck.message,
    };
  }

  // Enforce strict Phase 1 frameless leaf-only invariants before full leaf verification.
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i] as DecodedInsn;
    if (isSyscallInsn(insn)) {
      return {
        ok: false,
        code: "patch-syscall-forbidden",
        message: `syscall instruction (${insn.opName}) is forbidden in native patches`,
        offset: insn.offset,
        bytes_hex: insn.bytesHex,
      };
    }
    if (isCpuidInsn(insn)) {
      return {
        ok: false,
        code: "patch-cpuid-forbidden",
        message: "per-call cpuid is forbidden in native patches",
        offset: insn.offset,
        bytes_hex: insn.bytesHex,
      };
    }
    if (insn.branchKind === "call" || insn.opClass === "call") {
      return {
        ok: false,
        code: "patch-call-forbidden",
        message: `Phase 1 leaf-only patch forbids call instruction (${insn.opName}) at offset ${String(insn.offset)}`,
        offset: insn.offset,
        bytes_hex: insn.bytesHex,
      };
    }
    if (insn.branchKind === "jmp" && insn.branchTarget === null) {
      return {
        ok: false,
        code: "patch-indirect-jump-forbidden",
        message: `Phase 1 leaf-only patch forbids indirect jump (${insn.opName}) at offset ${String(insn.offset)}`,
        offset: insn.offset,
        bytes_hex: insn.bytesHex,
      };
    }
    if (!allowFixedFrame && modifiesStackPointer(arch, insn)) {
      return {
        ok: false,
        code: "patch-not-frameless-leaf",
        message: `frameless leaf patch forbids stack-pointer modification (${insn.opName}) at offset ${String(insn.offset)} (fixed-frame leaves require ELF64 Linux in-place patching with a matching .eh_frame FDE)`,
        offset: insn.offset,
        bytes_hex: insn.bytesHex,
      };
    }
  }

  const effectiveProfile: LeafProfile = {
    ...profile,
    maxLeafBytes: Math.max(profile.maxLeafBytes, slotSize),
  };
  // Default `opaque-ints` passes `"u64-to-u64"` so `resolveForeignAbiContext` emits zero
  // pointer regions (every argument register is opaque `topVal()`). Buffer pointer facts are
  // granted only when `argContract` explicitly names a justified buffer signature.
  const signatureForAbi = argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind;
  const abiCtx = resolveForeignAbiContext({
    abi: abiArg ?? (arch.id === "linux-aarch64" ? "aapcs64" : "sysv"),
    target: arch.id,
    signature: signatureForAbi,
    callerStackBytes: 0,
    profile: effectiveProfile,
    hasExplicitContract: false,
  });
  if (abiCtx.ok === false) {
    return { ok: false, code: abiCtx.code, message: abiCtx.message };
  }

  const verifyCtxWithBounds = applyStructBoundsToVerifyContext(abiCtx.verifyCtx, structBounds);

  const verified = verifyLeaf(
    replacementBytes,
    effectiveProfile,
    null,
    null,
    null,
    "bytes",
    null,
    null,
    verifyCtxWithBounds,
  );
  if (verified.ok === false) {
    return {
      ok: false,
      code: verified.code,
      message: verified.message,
      offset: verified.offset !== null ? verified.offset : undefined,
      bytes_hex: verified.bytesHex !== null ? verified.bytesHex : undefined,
    };
  }
  if (verified.facts === null || verified.facts.calls !== 0) {
    return {
      ok: false,
      code: "patch-not-frameless-leaf",
      message: "native leaf patch requires verified calls === 0",
    };
  }
  if (!allowFixedFrame && verified.facts.stackBytes !== 0) {
    return {
      ok: false,
      code: "patch-not-frameless-leaf",
      message: "frameless leaf patch requires verified stackBytes === 0 and calls === 0",
    };
  }

  if (verified.facts.stackBytes > 0) {
    const unwindRes = deriveFixedFrameUnwindTable(
      arch,
      decoded.insns,
      replacementBytes.length,
      abiCtx.spec.preservedRegs,
    );
    if (unwindRes.ok === false) {
      return {
        ok: false,
        code: unwindRes.code,
        message: unwindRes.message,
        offset: unwindRes.offset,
        bytes_hex: unwindRes.bytes_hex,
      };
    }
    const maxStackBytes = Math.max(verified.facts.stackBytes, unwindRes.table.maxStackBytes);
    return {
      ok: true,
      instructionCount: decoded.insns.length,
      profileId: effectiveProfile.id,
      abiId: abiCtx.spec.id,
      decodedInsns: decoded.insns,
      stackBytes: maxStackBytes,
      unwindTable: unwindRes.table,
      restoredCalleeSaved: unwindRes.table.restoredCalleeSaved,
    };
  }

  return {
    ok: true,
    instructionCount: decoded.insns.length,
    profileId: effectiveProfile.id,
    abiId: abiCtx.spec.id,
    decodedInsns: decoded.insns,
    stackBytes: 0,
  };
}

function readI32LE(bytes: readonly number[] | Uint8Array, off: number): number {
  return (
    (bytes[off] as number) |
    ((bytes[off + 1] as number) << 8) |
    ((bytes[off + 2] as number) << 16) |
    ((bytes[off + 3] as number) << 24)
  );
}

function signExtendBits(val: number, bits: number): number {
  const signBit = 1 << (bits - 1);
  return (val & signBit) !== 0 ? val - (1 << bits) : val;
}

/**
 * Checks a single AArch64 4-byte instruction word at `pc` for any PC-relative branch/call
 * (`b`, `bl`, `b.cond`, `cbz`, `cbnz`, `tbz`, `tbnz`) targeting `(targetVa, targetEnd)`.
 * Never fails or aborts on unsupported instructions.
 */
function arm64InteriorBranchTarget(
  word: number,
  pc: number,
  targetVa: number,
  targetEnd: number,
): number | null {
  let dest: number | null = null;
  if ((word & 0x7c000000) === 0x14000000) {
    // B / BL (imm26 * 4)
    dest = pc + signExtendBits(word & 0x03ffffff, 26) * 4;
  } else if ((word & 0xff000010) === 0x54000000) {
    // B.cond (imm19 * 4)
    dest = pc + signExtendBits((word >>> 5) & 0x7ffff, 19) * 4;
  } else if ((word & 0x7e000000) === 0x34000000) {
    // CBZ / CBNZ (imm19 * 4)
    dest = pc + signExtendBits((word >>> 5) & 0x7ffff, 19) * 4;
  } else if ((word & 0x7e000000) === 0x36000000) {
    // TBZ / TBNZ (imm14 * 4)
    dest = pc + signExtendBits((word >>> 5) & 0x3fff, 14) * 4;
  }
  if (dest !== null && dest > targetVa && dest < targetEnd) {
    return dest;
  }
  return null;
}

/**
 * Checks a raw x86-64 byte position `off` (used only when `decodeOneX64` cannot decode an
 * unsupported instruction) for any direct relative branch/call opcode (`jmp`/`jcc`/`call`/
 * `loop*`) targeting `(targetVa, targetEnd)`.
 */
function x64RawBranchInteriorTarget(
  buf: readonly number[] | Uint8Array,
  bufStart: number,
  bufEnd: number,
  off: number,
  baseVa: number,
  targetVa: number,
  targetEnd: number,
): number | null {
  const idx = bufStart + off;
  const b0 = buf[idx] as number;
  if (b0 === 0xeb || (b0 >= 0x70 && b0 <= 0x7f) || (b0 >= 0xe0 && b0 <= 0xe3)) {
    if (idx + 2 <= bufEnd) {
      const raw = buf[idx + 1] as number;
      const rel8 = raw >= 128 ? raw - 256 : raw;
      const dest = baseVa + off + 2 + rel8;
      if (dest > targetVa && dest < targetEnd) return dest;
    }
    return null;
  }
  if (b0 === 0xe8 || b0 === 0xe9) {
    if (idx + 5 <= bufEnd) {
      const dest = baseVa + off + 5 + readI32LE(buf, idx + 1);
      if (dest > targetVa && dest < targetEnd) return dest;
    }
    return null;
  }
  if (b0 === 0x0f && idx + 6 <= bufEnd) {
    const b1 = buf[idx + 1] as number;
    if (b1 >= 0x80 && b1 <= 0x8f) {
      const dest = baseVa + off + 6 + readI32LE(buf, idx + 2);
      if (dest > targetVa && dest < targetEnd) return dest;
    }
  }
  return null;
}

/**
 * Scans an unsymbolized executable byte range `[fileOffset, fileOffset + size)` at `baseVa`
 * for any direct branch or call targeting `(targetVa, targetEnd)`.
 *
 * Because unsymbolized regions have no guaranteed instruction boundary at offset 0 on
 * variable-length ISAs, x86-64 checks every byte offset starting in `[0, size)` while allowing
 * instruction bytes/displacements to read up to `segFileEnd` (the end of the containing
 * executable `PT_LOAD` segment) so an instruction starting in a gap whose displacement bytes
 * straddle into the following symbol is still decoded in full. AArch64 checks every 4-byte
 * aligned instruction word starting in `[0, size)` up to `segFileEnd`.
 */
function scanUnsymbolizedRegionForInteriorBranch(
  arch: ArchDescriptor,
  elfBytes: Uint8Array,
  fileOffset: number,
  baseVa: number,
  size: number,
  segFileEnd: number,
  targetVa: number,
  targetEnd: number,
): number | null {
  if (size <= 0 || fileOffset < 0 || fileOffset + size > elfBytes.length) {
    return null;
  }
  const bufEnd = Math.min(elfBytes.length, Math.max(fileOffset + size, segFileEnd));
  if (arch.id === "linux-aarch64") {
    const rem = baseVa % 4;
    const startOff = rem === 0 ? 0 : 4 - rem;
    for (let off = startOff; off < size && fileOffset + off + 4 <= bufEnd; off += 4) {
      const word = readU32LE(elfBytes, fileOffset + off);
      const hit = arm64InteriorBranchTarget(word, baseVa + off, targetVa, targetEnd);
      if (hit !== null) return hit;
    }
    return null;
  }
  for (let off = 0; off < size; off++) {
    const hit = x64RawBranchInteriorTarget(elfBytes, fileOffset, bufEnd, off, baseVa, targetVa, targetEnd);
    if (hit !== null) return hit;
  }
  return null;
}

/**
 * Scans a sibling byte range `[fileOffset, fileOffset + size)` at `baseVa` for any direct
 * branch or call landing inside `(targetVa, targetEnd)`.
 *
 * Allows decoding instructions that start inside `[0, size)` to read trailing displacement
 * bytes past `size` up to `segFileEnd` (max 15 bytes on x86-64, 4 bytes on AArch64) so
 * symbol metadata splitting an instruction across a symbol boundary cannot hide a branch.
 *
 * Never aborts or skips a sibling when an unsupported instruction is encountered:
 * - On AArch64, walks every 4-byte word starting in `[0, size)` checking all architectural PC-relative branches.
 * - On x86-64, decodes instruction-by-instruction via `decodeOneX64`; if an unsupported
 *   instruction fails to decode at `off`, checks raw relative branch/call opcodes for every
 *   remaining byte offset starting in `[off, size)` up to `bufEnd`.
 */
function scanSiblingForInteriorBranch(
  arch: ArchDescriptor,
  elfBytes: Uint8Array,
  fileOffset: number,
  baseVa: number,
  size: number,
  segFileEnd: number,
  targetVa: number,
  targetEnd: number,
): number | null {
  if (size <= 0 || fileOffset < 0 || fileOffset + size > elfBytes.length) {
    return null;
  }
  const bufEnd = Math.min(elfBytes.length, Math.max(fileOffset + size, segFileEnd));
  if (arch.id === "linux-aarch64") {
    for (let off = 0; off < size && fileOffset + off + 4 <= bufEnd; off += 4) {
      const word = readU32LE(elfBytes, fileOffset + off);
      const hit = arm64InteriorBranchTarget(word, baseVa + off, targetVa, targetEnd);
      if (hit !== null) return hit;
    }
    return null;
  }

  // Read up to 15 trailing bytes past `size` (clamped by `bufEnd`) so an x86-64 instruction
  // starting near the end of `[0, size)` can still finish decoding across a symbol boundary.
  const readLen = Math.min(bufEnd - fileOffset, size + 15);
  const slice: number[] = [];
  for (let k = 0; k < readLen; k++) slice.push(elfBytes[fileOffset + k] as number);
  let off = 0;
  while (off < size) {
    const dec = decodeOneX64(slice, off);
    if ("ok" in dec || dec.length <= 0 || off + dec.length > slice.length) {
      // Instruction-boundary sync is lost after an unsupported instruction; scan every
      // remaining byte offset starting in `[off, size)` (allowing displacement reads up to
      // `slice.length`) so trailing bytes or symbol boundaries cannot hide a branch opcode.
      for (let k = off; k < size; k++) {
        const rawHit = x64RawBranchInteriorTarget(slice, 0, slice.length, k, baseVa, targetVa, targetEnd);
        if (rawHit !== null) return rawHit;
      }
      return null;
    }
    if (dec.branchTarget !== null) {
      const dest = baseVa + dec.branchTarget;
      if (dest > targetVa && dest < targetEnd) return dest;
    }
    if (off + dec.length > size) {
      // Instruction straddles the symbol's declared end boundary: always run the raw bytewise
      // interior-branch scan across its bytes in `[off, size)` so an embedded branch (e.g.
      // `eb rel8` inside a straddling immediate) cannot hide behind read-ahead decoding.
      for (let k = off; k < size; k++) {
        const rawHit = x64RawBranchInteriorTarget(slice, 0, slice.length, k, baseVa, targetVa, targetEnd);
        if (rawHit !== null) return rawHit;
      }
      return null;
    }
    off += dec.length;
  }
  return null;
}

function findContainingExecSegment(
  segments: readonly LoadSegment[],
  vaddr: number,
): LoadSegment | null {
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] as LoadSegment;
    if ((seg.flags & 1) === 0) continue;
    if (vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.fileSize) {
      return seg;
    }
  }
  return null;
}

/**
 * Checks whether any other defined executable symbol (including zero-sized `STT_FUNC` symbols)
 * aliases `targetVa` (ICF), lies inside or overlaps `(targetVa, targetEnd)` (tail-sharing /
 * interior entry), or branches into `(targetVa, targetEnd)` from outside.
 *
 * Exported so both `checkNativePatch` and `applyNativePatch` run identical isolation checks.
 */
export function checkTargetSymbolIsolation(
  elfBytes: Uint8Array,
  parsed: ParsedForeignElf,
  arch: ArchDescriptor,
  targetName: string,
  targetVa: number,
  targetSize: number,
): { ok: true } | { ok: false; code: string; message: string } {
  const targetEnd = targetVa + targetSize;

  // 1. Check all validated executable symbols (including `.gopclntab` Go entries whose `shndx`
  //    may be 0 when no `.text` section header exists) AND defined zero-sized `STT_FUNC` symbols
  //    (`shndx !== 0`, `size === 0`) mapped inside an executable `PT_LOAD` segment.
  const execSyms: { sym: ElfSymbolEntry; fileOffset: number }[] = [];
  for (let i = 0; i < parsed.symbols.length; i++) {
    const s = parsed.symbols[i] as ElfSymbolEntry;
    let resolvedFileOff: number | null = null;
    if (s.executable && s.fileOffset !== null) {
      resolvedFileOff = s.fileOffset;
    } else if (s.shndx !== 0 && s.size === 0) {
      const seg = findContainingExecSegment(parsed.loadSegments, s.vaddr);
      if (seg === null) continue;
      resolvedFileOff = seg.fileOffset + (s.vaddr - seg.vaddr);
    } else {
      continue;
    }
    execSyms.push({ sym: s, fileOffset: resolvedFileOff });

    if (s.vaddr === targetVa) {
      if (s.name !== targetName) {
        return {
          ok: false,
          code: "target-icf-aliased",
          message: `symbol "${targetName}" shares vaddr ${formatHexVa(targetVa)} with distinct symbol "${s.name}" (ICF alias)`,
        };
      }
      continue;
    }
    if (s.size === 0) {
      if (s.vaddr > targetVa && s.vaddr < targetEnd) {
        return {
          ok: false,
          code: "target-tail-shared",
          message: `zero-sized symbol "${s.name}" at ${formatHexVa(s.vaddr)} lies inside target "${targetName}" [${formatHexVa(targetVa)}, ${formatHexVa(targetEnd)})`,
        };
      }
      continue;
    }
    const sEnd = s.vaddr + s.size;
    if (s.vaddr < targetEnd && targetVa < sEnd) {
      return {
        ok: false,
        code: "target-tail-shared",
        message: `symbol "${s.name}" [${formatHexVa(s.vaddr)}, ${formatHexVa(sEnd)}) overlaps target "${targetName}" [${formatHexVa(targetVa)}, ${formatHexVa(targetEnd)})`,
      };
    }
  }

  // 2. Scan every sibling executable symbol (including zero-sized siblings bounded by the next
  //    higher symbol or segment end) without ever skipping siblings that contain unsupported
  //    instructions. Precompute `nextHigherVa` in one linear pass and deduplicate identical
  //    `(fileOffset, spanSize)` spans so many aliases at one address remain O(N log N).
  execSyms.sort((a, b) => a.sym.vaddr - b.sym.vaddr);
  const nextHigherVa: number[] = new Array<number>(execSyms.length);
  let nextVa = -1;
  for (let i = execSyms.length - 1; i >= 0; i--) {
    const curVa = execSyms[i]!.sym.vaddr;
    if (i + 1 < execSyms.length && execSyms[i + 1]!.sym.vaddr > curVa) {
      nextVa = execSyms[i + 1]!.sym.vaddr;
    }
    nextHigherVa[i] = nextVa;
  }

  const seenSpans = new Set<string>();
  const coveredIntervals: Array<{ readonly start: number; readonly end: number }> = [
    { start: targetVa, end: targetEnd },
  ];
  let scannedBytes = 0;
  for (let i = 0; i < execSyms.length; i++) {
    const entry = execSyms[i]!;
    const s = entry.sym;
    if (s.vaddr === targetVa) continue;
    const seg = findContainingExecSegment(parsed.loadSegments, s.vaddr);
    if (seg === null) continue;
    let spanSize = s.size;
    if (spanSize <= 0) {
      let endVa = seg.vaddr + seg.fileSize;
      const nh = nextHigherVa[i] as number;
      if (nh > s.vaddr && nh < endVa) {
        endVa = nh;
      }
      if (s.vaddr < targetVa && targetVa < endVa) {
        endVa = targetVa;
      }
      spanSize = endVa - s.vaddr;
      if (spanSize <= 0) continue;
    }
    const segFileEnd = Math.min(elfBytes.length, seg.fileOffset + seg.fileSize);
    coveredIntervals.push({ start: s.vaddr, end: s.vaddr + spanSize });
    // Key dedupe by `(vaddr, fileOffset, spanSize, segFileEnd)`: relative branch targets depend on
    // the instruction's virtual address, and straddling instructions read up to `segFileEnd`.
    const spanKey =
      String(s.vaddr) + ":" + String(entry.fileOffset) + ":" + String(spanSize) + ":" + String(segFileEnd);
    if (seenSpans.has(spanKey)) continue;
    seenSpans.add(spanKey);

    if (entry.fileOffset + spanSize > elfBytes.length) {
      return {
        ok: false,
        code: "sibling-scan-truncated",
        message: `sibling "${s.name}" at offset ${String(entry.fileOffset)} (${String(spanSize)} B) exceeds file size`,
      };
    }
    scannedBytes += spanSize;
    if (scannedBytes > MAX_SIBLING_SCAN_BYTES) {
      return {
        ok: false,
        code: "sibling-scan-limit",
        message: `executable sibling code exceeds ${String(MAX_SIBLING_SCAN_BYTES)}-byte isolation scan cap`,
      };
    }
    const hit = scanSiblingForInteriorBranch(
      arch,
      elfBytes,
      entry.fileOffset,
      s.vaddr,
      spanSize,
      segFileEnd,
      targetVa,
      targetEnd,
    );
    if (hit !== null) {
      return {
        ok: false,
        code: "target-tail-shared",
        message: `sibling "${s.name}" branches to interior address ${formatHexVa(hit)} inside "${targetName}" [${formatHexVa(targetVa)}, ${formatHexVa(targetEnd)})`,
      };
    }
  }

  // 3. Scan every unsymbolized executable gap across all executable PT_LOAD segments so
  //    stripped code, PLT/init stubs, or unindexed executable bytes cannot branch into
  //    `(targetVa, targetEnd)` undetected. Sort & merge `coveredIntervals` once and sweep
  //    sorted executable segments with a single two-pointer pass (`O(spans + segments)`)
  //    bounded by an explicit step cap so crafted ELFs with many aliases and many tiny
  //    segments cannot trigger quadratic work.
  const MAX_EXEC_GAP_WORK_STEPS = 250_000;
  const sortedCovered = coveredIntervals
    .map((iv) => ({ start: iv.start, end: iv.end }))
    .sort((a, b) => a.start - b.start || a.end - b.end);

  const merged: { start: number; end: number }[] = [];
  for (let i = 0; i < sortedCovered.length; i++) {
    const iv = sortedCovered[i]!;
    if (merged.length === 0) {
      merged.push({ start: iv.start, end: iv.end });
    } else {
      const prev = merged[merged.length - 1]!;
      if (iv.start <= prev.end) {
        if (iv.end > prev.end) prev.end = iv.end;
      } else {
        merged.push({ start: iv.start, end: iv.end });
      }
    }
  }

  const execSegs: LoadSegment[] = [];
  for (let i = 0; i < parsed.loadSegments.length; i++) {
    const seg = parsed.loadSegments[i] as LoadSegment;
    if ((seg.flags & 1) !== 0 && seg.fileSize > 0) {
      execSegs.push(seg);
    }
  }
  execSegs.sort((a, b) => a.vaddr - b.vaddr);

  let gapWorkSteps = 0;
  let mIdx = 0;
  for (let i = 0; i < execSegs.length; i++) {
    const seg = execSegs[i]!;
    if (seg.fileOffset < 0 || seg.fileOffset + seg.fileSize > elfBytes.length) {
      return {
        ok: false,
        code: "sibling-scan-truncated",
        message: `executable PT_LOAD segment at ${formatHexVa(seg.vaddr)} (${String(seg.fileSize)} B) exceeds file size`,
      };
    }
    if (arch.id === "linux-aarch64" && (seg.vaddr % 4 !== 0 || seg.fileSize % 4 !== 0)) {
      return {
        ok: false,
        code: "exec-segment-unaligned",
        message: `AArch64 executable PT_LOAD segment at ${formatHexVa(seg.vaddr)} (${String(seg.fileSize)} B) is not 4-byte aligned`,
      };
    }
    const segStart = seg.vaddr;
    const segEnd = seg.vaddr + seg.fileSize;
    const segFileEnd = Math.min(elfBytes.length, seg.fileOffset + seg.fileSize);
    const gaps: { va: number; fileOff: number; size: number }[] = [];
    let cursor = segStart;

    while (mIdx < merged.length && merged[mIdx]!.end <= segStart) {
      mIdx += 1;
      gapWorkSteps += 1;
      if (gapWorkSteps > MAX_EXEC_GAP_WORK_STEPS) {
        return {
          ok: false,
          code: "sibling-scan-limit",
          message: `executable segment gap analysis exceeded ${String(MAX_EXEC_GAP_WORK_STEPS)}-step isolation work cap`,
        };
      }
    }

    let k = mIdx;
    while (k < merged.length && merged[k]!.start < segEnd) {
      gapWorkSteps += 1;
      if (gapWorkSteps > MAX_EXEC_GAP_WORK_STEPS) {
        return {
          ok: false,
          code: "sibling-scan-limit",
          message: `executable segment gap analysis exceeded ${String(MAX_EXEC_GAP_WORK_STEPS)}-step isolation work cap`,
        };
      }
      const iv = merged[k]!;
      if (iv.start > cursor) {
        gaps.push({
          va: cursor,
          fileOff: seg.fileOffset + (cursor - segStart),
          size: iv.start - cursor,
        });
      }
      if (iv.end > cursor) cursor = Math.min(iv.end, segEnd);
      if (iv.end <= segEnd) {
        // Interval ends at or before this segment's end: advance `mIdx` past it permanently.
        k += 1;
        mIdx = k;
      } else {
        // Interval continues past `segEnd`: keep `mIdx = k` for the next segment.
        break;
      }
    }
    if (cursor < segEnd) {
      gaps.push({
        va: cursor,
        fileOff: seg.fileOffset + (cursor - segStart),
        size: segEnd - cursor,
      });
    }

    for (let r = 0; r < gaps.length; r++) {
      gapWorkSteps += 1;
      if (gapWorkSteps > MAX_EXEC_GAP_WORK_STEPS) {
        return {
          ok: false,
          code: "sibling-scan-limit",
          message: `executable segment gap analysis exceeded ${String(MAX_EXEC_GAP_WORK_STEPS)}-step isolation work cap`,
        };
      }
      const sr = gaps[r]!;
      if (sr.fileOff < 0 || sr.fileOff + sr.size > elfBytes.length) {
        return {
          ok: false,
          code: "sibling-scan-truncated",
          message: `unsymbolized executable region [${formatHexVa(sr.va)}, ${formatHexVa(sr.va + sr.size)}) exceeds file size`,
        };
      }
      scannedBytes += sr.size;
      if (scannedBytes > MAX_SIBLING_SCAN_BYTES) {
        return {
          ok: false,
          code: "sibling-scan-limit",
          message: `executable code exceeds ${String(MAX_SIBLING_SCAN_BYTES)}-byte isolation scan cap`,
        };
      }
      const hit = scanUnsymbolizedRegionForInteriorBranch(
        arch,
        elfBytes,
        sr.fileOff,
        sr.va,
        sr.size,
        segFileEnd,
        targetVa,
        targetEnd,
      );
      if (hit !== null) {
        return {
          ok: false,
          code: "target-tail-shared",
          message: `unsymbolized executable region [${formatHexVa(sr.va)}, ${formatHexVa(sr.va + sr.size)}) branches to interior address ${formatHexVa(hit)} inside "${targetName}" [${formatHexVa(targetVa)}, ${formatHexVa(targetEnd)})`,
        };
      }
    }
  }

  return { ok: true };
}

const ELF_PAGE_SIZE = 4096;

/**
 * Ensures that rewriting `[spliceFileOffset, spliceFileOffset + spliceLength)` in the ELF file
 * cannot mutate any OTHER `PT_LOAD` mapping of those file bytes (via either direct file-range
 * overlap with any other `PT_LOAD` segment or 4 KiB page-aligned mmap aliasing with any other
 * executable `PT_LOAD` segment).
 */
export function checkSpliceFileMappingExclusivity(
  loadSegments: readonly LoadSegment[],
  spliceFileOffset: number,
  spliceLength: number,
  expectedVaddr: number,
  label: string,
): { ok: true } | { ok: false; code: string; message: string; offset: number } {
  if (spliceLength <= 0) return { ok: true };
  const spliceStart = spliceFileOffset;
  const spliceEnd = spliceFileOffset + spliceLength;

  let ownerIdx = -1;
  for (let i = 0; i < loadSegments.length; i++) {
    const seg = loadSegments[i] as LoadSegment;
    if (seg.fileSize <= 0) continue;
    if (
      expectedVaddr >= seg.vaddr &&
      expectedVaddr + spliceLength <= seg.vaddr + seg.fileSize &&
      seg.fileOffset + (expectedVaddr - seg.vaddr) === spliceFileOffset
    ) {
      ownerIdx = i;
      break;
    }
  }

  for (let i = 0; i < loadSegments.length; i++) {
    if (i === ownerIdx) continue;
    const seg = loadSegments[i] as LoadSegment;
    if (seg.fileSize <= 0) continue;
    const segFileStart = seg.fileOffset;
    const segFileEnd = seg.fileOffset + seg.fileSize;
    const directOverlap = segFileStart < spliceEnd && spliceStart < segFileEnd;
    let execPageOverlap = false;
    if ((seg.flags & 1) !== 0) {
      const segPageFileStart = Math.floor(segFileStart / ELF_PAGE_SIZE) * ELF_PAGE_SIZE;
      const segPageFileEnd = Math.ceil(segFileEnd / ELF_PAGE_SIZE) * ELF_PAGE_SIZE;
      execPageOverlap = segPageFileStart < spliceEnd && spliceStart < segPageFileEnd;
    }
    if (directOverlap || execPageOverlap) {
      return {
        ok: false,
        code: "splice-file-mapping-aliased",
        message: `splice "${label}" file range [0x${spliceStart.toString(16)}, 0x${spliceEnd.toString(16)}) is also mapped by PT_LOAD #${String(i)} at vaddr ${formatHexVa(seg.vaddr)} (file [0x${segFileStart.toString(16)}, 0x${segFileEnd.toString(16)})); refusing in-place byte rewrite`,
        offset: spliceFileOffset,
      };
    }
  }
  return { ok: true };
}

/**
 * Runs all Phase 1 read-only checks on `elfBytes` + `options.replacementBytes` and returns
 * a structured report containing an author-committable `proposed_manifest`.
 */
export function checkNativePatch(
  elfBytes: Uint8Array,
  options: NativePatchCheckOptions,
): NativePatchCheckResult {
  // 1. Pre-check container hardening (`inspect-elf --require-hardening` is a pre/post check,
  //    never a whole-image verification certificate).
  const preInspect = inspectForeignElf(elfBytes, {
    expectedTarget: options.expectedTarget ?? null,
    requireHardening: true,
    maxSymbols: 0,
  });
  if (preInspect.ok === false) {
    return failCheck(preInspect.code, preInspect.message, {
      failed_checks: "failed_checks" in preInspect ? preInspect.failed_checks : undefined,
      candidates: "candidates" in preInspect ? preInspect.candidates : undefined,
    });
  }

  // 2. Accept both ET_DYN PIE and fixed-base ET_EXEC ELF64 (System V gABI Ch. 4-5; hardening
  //    already enforces W^X, NX PT_GNU_STACK, page congruence, and non-null-page ET_EXEC).
  if (preInspect.elf_type !== "ET_DYN" && preInspect.elf_type !== "ET_EXEC") {
    return failCheck(
      "elf-type",
      `native patching requires ET_DYN or ET_EXEC ELF64 (got ${preInspect.elf_type})`,
    );
  }

  const parsedRes = parseForeignElf(elfBytes);
  if (parsedRes.ok === false) {
    return failCheck(parsedRes.code, parsedRes.message, {
      candidates: parsedRes.candidates,
    });
  }
  const parsed = parsedRes.elf;
  const arch = archById(parsed.target);
  if (arch === null) {
    return failCheck("unsupported-target", `unsupported ELF target ${parsed.target}`);
  }

  // 3. Resolve target symbol (enforces IFUNC refusal, relocation overlap refusal, uniqueness).
  const resolvedRes = resolveElfSymbol(
    elfBytes,
    parsed,
    options.symbol,
    options.symbolVa ?? null,
  );
  if (resolvedRes.ok === false) {
    return failCheck(resolvedRes.code, resolvedRes.message, {
      candidates: resolvedRes.candidates,
    });
  }
  const resolved = resolvedRes.resolved;
  if (resolved.size > MAX_ORIG_CONTRACT_DECODE_BYTES) {
    return failCheck(
      "patch-orig-too-large",
      `target symbol "${resolved.symbol}" is ${String(resolved.size)} bytes, exceeding the ${String(MAX_ORIG_CONTRACT_DECODE_BYTES)}-byte empirical decode cap`,
    );
  }

  const placement: NativePatchPlacement = options.placement ?? "in-place";

  if (placement === "new-segment") {
    // Phase 3 PR 3.1: keep `orig_va` 100% untouched, place replacement at `fast_va` in a new
    // `PF_R|PF_X` `PT_LOAD` past `.bss` (with relocated PHT in a new `PF_R` `PT_LOAD`), audit
    // address-taken references fail-closed unless `--allow-direct-callers-only` is set, and
    // retarget every verified direct call/tail-jump site from `orig_va` to `fast_va`.
    const layoutRes = readElf64LayoutForNewSegment(elfBytes, parsed.target);
    if (layoutRes.ok === false) {
      return failCheck(layoutRes.code, layoutRes.message);
    }
    const layout = layoutRes.layout;

    // Entry landing-pad preservation (if `orig_va` starts with endbr64/bti, require it on `fast_va`).
    const padCheckNs = checkEntryLandingPad(arch, resolved.codeBytes, options.replacementBytes);
    if (padCheckNs.ok === false) {
      return failCheck(padCheckNs.code, padCheckNs.message, {
        offset: padCheckNs.offset,
        bytes_hex: padCheckNs.bytes_hex,
      });
    }

    let symbolBindingNs: "local" | "global" | "weak" | "other" = "other";
    for (let i = 0; i < parsed.symbols.length; i++) {
      const s = parsed.symbols[i] as ElfSymbolEntry;
      if (s.vaddr === resolved.vaddr && s.name === resolved.symbol) {
        symbolBindingNs = s.binding;
        break;
      }
    }

    const argContractNs: NativePatchArgContract = options.argContract ?? { kind: "opaque-ints" };
    let normalizedClobberNs: NativePatchClobberAssumption | null = null;
    if (options.clobberAssumption !== undefined && options.clobberAssumption !== null) {
      const caRes = validateClobberAssumption(options.clobberAssumption, parsed.target, symbolBindingNs);
      if (caRes.ok === false) return failCheck(caRes.code, caRes.message);
      normalizedClobberNs = caRes.normalized;
    }

    const abiIdNs = options.abi ?? (arch.id === "linux-aarch64" ? "aapcs64" : "sysv");
    const profileNs = options.profile ?? defaultProfileForArch(arch);

    let normalizedStructNs: NativePatchStructBounds | null = null;
    if (options.structBounds !== undefined && options.structBounds !== null) {
      const sbRes = validateStructBounds(options.structBounds, parsed.target, abiIdNs, argContractNs);
      if (sbRes.ok === false) return failCheck(sbRes.code, sbRes.message);
      normalizedStructNs = sbRes.normalized;
    }

    const addrRes = auditTargetAddressTaken(
      elfBytes,
      parsed,
      arch,
      resolved.vaddr,
      resolved.vaddr + resolved.size,
    );
    if (addrRes.ok === false) {
      return failCheck(addrRes.code, addrRes.message);
    }
    const allowDirectOnly = options.allowDirectCallersOnly === true;
    if (addrRes.refs.length > 0 && !allowDirectOnly) {
      const firstRef = addrRes.refs[0]!;
      return failCheck(
        "target-address-taken",
        `target "${resolved.symbol}" at ${formatHexVa(resolved.vaddr)} is address-taken or exported (${firstRef.kind} at ${firstRef.vaddr}: ${firstRef.detail}); pass --allow-direct-callers-only to retarget only verified direct callers`,
      );
    }

    const replRes = validateNewSegmentReplacementAndFallback(
      arch,
      options.replacementBytes,
      layout.rxVaddr,
      resolved.vaddr,
      profileNs,
      abiIdNs,
      argContractNs,
      normalizedStructNs,
      resolved.codeBytes,
      normalizedClobberNs,
    );
    if (replRes.ok === false) {
      return failCheck(replRes.code, replRes.message);
    }

    const empiricalResNs = verifyEmpiricalPatchContract({
      arch,
      origBytes: resolved.codeBytes,
      replacementInsns: replRes.decodedInsns,
      replacementByteLength: options.replacementBytes.length,
      replacementStackBytes: 0,
      abiId: abiIdNs,
      argContract: argContractNs,
      clobberAssumption: normalizedClobberNs,
      structBounds: normalizedStructNs,
    });
    if (empiricalResNs.ok === false) {
      return failCheck(empiricalResNs.code, empiricalResNs.message);
    }

    const sitesRes = enumerateDirectCallSites(
      elfBytes,
      parsed,
      arch,
      layout,
      resolved.vaddr,
      resolved.vaddr + resolved.size,
      layout.rxVaddr,
    );
    if (sitesRes.ok === false) {
      return failCheck(sitesRes.code, sitesRes.message);
    }

    const hdrSplices = buildElfHeaderPhdrSplices(elfBytes, layout);
    const allSplices: NativePatchSplice[] = [];
    for (let i = 0; i < hdrSplices.length; i++) allSplices.push(hdrSplices[i]!);
    for (let i = 0; i < sitesRes.sites.length; i++) {
      const st = sitesRes.sites[i]!;
      allSplices.push({
        label: st.label,
        kind: "call_site",
        file_offset: st.fileOffset,
        vaddr: formatHexVa(st.vaddr),
        length: st.length,
        expected_hex: bytesToHexLower(st.expectedBytes),
        new_hex: bytesToHexLower(st.newBytes),
      });
    }

    const phtBytes = buildRelocatedPhtBytes(elfBytes, layout, options.replacementBytes.length);
    const appendPages: NativePatchAppendPage[] = [
      {
        label: "relocated_pht_ro",
        kind: "pht_ro",
        file_offset: layout.roFileOffset,
        vaddr: formatHexVa(layout.roVaddr),
        flags: 4,
        length: phtBytes.length,
        hex: bytesToHexLower(phtBytes),
      },
      {
        label: "fast_path_rx",
        kind: "code_rx",
        file_offset: layout.rxFileOffset,
        vaddr: formatHexVa(layout.rxVaddr),
        flags: 5,
        length: options.replacementBytes.length,
        hex: bytesToHexLower(options.replacementBytes),
      },
    ];

    const inputShaNs = hashBinaryBytes(elfBytes);
    const outDigestNs = computeExpectedOutputDigest(elfBytes, allSplices, appendPages);
    if (outDigestNs.ok === false) {
      return failCheck("manifest-proposal-failed", outDigestNs.message);
    }

    const proposedManifestNs: NativePatchManifest = {
      schema: NATIVE_PATCH_MANIFEST_SCHEMA,
      target: parsed.target,
      container: "elf64",
      placement: "new-segment",
      target_symbol: resolved.symbol,
      target_vaddr: formatHexVa(resolved.vaddr),
      fast_vaddr: formatHexVa(layout.rxVaddr),
      profile: profileNs.id,
      abi: abiIdNs,
      arg_contract: argContractNs,
      assurance_tier: "safety-only",
      input_binary_sha256: inputShaNs,
      input_binary_bytes: elfBytes.length,
      expected_output_sha256: outDigestNs.sha256,
      expected_output_bytes: outDigestNs.outputBytes,
      splices: allSplices,
      append_pages: appendPages,
    };
    if (allowDirectOnly) proposedManifestNs.direct_callers_only = true;
    if (normalizedClobberNs !== null) proposedManifestNs.clobber_assumption = normalizedClobberNs;
    if (normalizedStructNs !== null) proposedManifestNs.struct_bounds = normalizedStructNs;

    const combinedContractShaNs =
      normalizedClobberNs === null && normalizedStructNs === null
        ? computeArgContractSha256(argContractNs)
        : sha256TextHex(
            computeArgContractSha256(argContractNs) +
              "\n" +
              computeExtraContractsSha256(normalizedClobberNs, normalizedStructNs),
          );
    const provenanceNs = buildSymbolSubjectAndProvenance(resolved, {
      profileId: profileNs.id,
      abiId: abiIdNs,
      signatureId: argContractNs.kind === "opaque-ints" ? "u64-to-u64" : argContractNs.kind,
      callerStackBytes: 0,
      contractSha256: combinedContractShaNs,
      verifiedCallees: [],
    });

    const assumptionsNs = empiricalResNs.assumptions.slice();
    assumptionsNs.push(
      `placement:new-segment fast_va=${formatHexVa(layout.rxVaddr)} call_sites=${String(sitesRes.sites.length)} fallback_jumps=${String(replRes.fallbackCount)}`,
    );
    if (allowDirectOnly && addrRes.refs.length > 0) {
      assumptionsNs.push(
        `direct_callers_only:true address_taken_refs=${String(addrRes.refs.length)} (untouched orig_va serves indirect callers)`,
      );
    }

    return {
      schema: NATIVE_PATCH_CHECK_SCHEMA,
      ok: true,
      code: "checked",
      message: `verified Phase 3 new-segment replacement for "${resolved.symbol}" at ${formatHexVa(layout.rxVaddr)} (${String(sitesRes.sites.length)} direct call site(s), ${String(replRes.fallbackCount)} fallback jump(s); orig_va untouched)`,
      whole_image_verified: false,
      pre_hardening_ok: true,
      assurance_tier: "safety-only",
      target: parsed.target,
      elf_type: preInspect.elf_type,
      input_binary_sha256: inputShaNs,
      input_binary_bytes: elfBytes.length,
      expected_output_sha256: outDigestNs.sha256,
      target_symbol: {
        name: resolved.symbol,
        vaddr: formatHexVa(resolved.vaddr),
        file_offset: resolved.fileOffset,
        size: resolved.size,
        binding: symbolBindingNs,
      },
      replacement: {
        bytes: options.replacementBytes.length,
        pad_bytes: 0,
        instruction_count: replRes.decodedInsns.length,
        profile: profileNs.id,
        abi: abiIdNs,
        arg_contract: argContractNs,
        stack_bytes: 0,
        calls: 0,
      },
      eh_frame: {
        fde_found: false,
        cfa_updated: false,
      },
      empirical_contract: empiricalResNs.summary,
      assumptions: assumptionsNs,
      verification_subject_digest: provenanceNs.subject.verification_subject_digest,
      fast_vaddr: formatHexVa(layout.rxVaddr),
      direct_call_sites: sitesRes.sites.length,
      fallback_jumps: replRes.fallbackCount,
      address_taken_refs: addrRes.refs,
      proposed_manifest: proposedManifestNs,
    };
  }

  // 4. Single-entry target isolation checks (ICF, tail sharing, sibling interior branches).
  const iso = checkTargetSymbolIsolation(
    elfBytes,
    parsed,
    arch,
    resolved.symbol,
    resolved.vaddr,
    resolved.size,
  );
  if (iso.ok === false) {
    return failCheck(iso.code, iso.message);
  }

  // 4b. Refuse if another PT_LOAD segment maps the same target file bytes (direct or exec page alias).
  const codeMapCheck = checkSpliceFileMappingExclusivity(
    parsed.loadSegments,
    resolved.fileOffset,
    resolved.size,
    resolved.vaddr,
    "code",
  );
  if (codeMapCheck.ok === false) {
    return failCheck(codeMapCheck.code, codeMapCheck.message, { offset: codeMapCheck.offset });
  }

  // 5. Inspect `.eh_frame` FDE for EH landing pads (LSDA) and non-NOP CFA instructions.
  const fde = inspectEhFrameFdeForTarget(elfBytes, resolved.vaddr, resolved.size);
  if (fde.ok === false) {
    return failCheck(fde.code, fde.message);
  }
  if (fde.found && fde.hasLsda) {
    return failCheck(
      "target-eh-landing-pad",
      `target "${resolved.symbol}" FDE carries an exception-handling LSDA; refused fail-closed`,
    );
  }

  // 5b. Entry landing-pad preservation (`endbr64` on x86-64; `bti*`/`pac*sp` on AArch64).
  const padCheck = checkEntryLandingPad(arch, resolved.codeBytes, options.replacementBytes);
  if (padCheck.ok === false) {
    return failCheck(padCheck.code, padCheck.message, {
      offset: padCheck.offset,
      bytes_hex: padCheck.bytes_hex,
    });
  }

  // 6. Validate explicit assumptions (`clobber_assumption`, `struct_bounds`), verify
  //    replacement bytes as a strictly frameless leaf, and check empirical `orig` contract.
  let symbolBinding: "local" | "global" | "weak" | "other" = "other";
  for (let i = 0; i < parsed.symbols.length; i++) {
    const s = parsed.symbols[i] as ElfSymbolEntry;
    if (s.vaddr === resolved.vaddr && s.name === resolved.symbol) {
      symbolBinding = s.binding;
      break;
    }
  }

  const argContract: NativePatchArgContract = options.argContract ?? { kind: "opaque-ints" };
  let normalizedClobberAssumption: NativePatchClobberAssumption | null = null;
  if (options.clobberAssumption !== undefined && options.clobberAssumption !== null) {
    const caRes = validateClobberAssumption(options.clobberAssumption, parsed.target, symbolBinding);
    if (caRes.ok === false) {
      return failCheck(caRes.code, caRes.message);
    }
    normalizedClobberAssumption = caRes.normalized;
  }

  let normalizedStructBounds: NativePatchStructBounds | null = null;
  if (options.structBounds !== undefined && options.structBounds !== null) {
    const sbRes = validateStructBounds(options.structBounds, parsed.target, options.abi ?? null, argContract);
    if (sbRes.ok === false) {
      return failCheck(sbRes.code, sbRes.message);
    }
    normalizedStructBounds = sbRes.normalized;
  }

  const profile = options.profile ?? defaultProfileForArch(arch);
  const leafCheck = verifyFramelessLeafReplacement(
    arch,
    options.replacementBytes,
    resolved.size,
    profile,
    options.abi ?? null,
    argContract,
    normalizedStructBounds,
    fde.found,
  );
  if (leafCheck.ok === false) {
    return failCheck(leafCheck.code, leafCheck.message, {
      offset: leafCheck.offset,
      bytes_hex: leafCheck.bytes_hex,
    });
  }

  const empiricalRes = verifyEmpiricalPatchContract({
    arch,
    origBytes: resolved.codeBytes,
    replacementInsns: leafCheck.decodedInsns,
    replacementByteLength: options.replacementBytes.length,
    replacementStackBytes: leafCheck.stackBytes,
    replacementProvenRestoredRegs: leafCheck.restoredCalleeSaved,
    abiId: leafCheck.abiId,
    argContract,
    clobberAssumption: normalizedClobberAssumption,
    structBounds: normalizedStructBounds,
  });
  if (empiricalRes.ok === false) {
    return failCheck(empiricalRes.code, empiricalRes.message, {
      offset: empiricalRes.offset,
      bytes_hex: empiricalRes.bytes_hex,
    });
  }

  // 7. Build proposed splices (replacement + trap padding, plus .eh_frame CFA splice).
  const paddedNewCode: number[] = [];
  for (let i = 0; i < options.replacementBytes.length; i++) {
    paddedNewCode.push((options.replacementBytes[i] as number) & 0xff);
  }
  for (let i = options.replacementBytes.length; i < resolved.size; i++) {
    paddedNewCode.push(trapByteAt(arch, i));
  }
  const padBytes = resolved.size - options.replacementBytes.length;

  const splices: NativePatchSplice[] = [
    {
      label: "code",
      kind: "code",
      file_offset: resolved.fileOffset,
      vaddr: formatHexVa(resolved.vaddr),
      length: resolved.size,
      expected_hex: bytesToHexLower(resolved.codeBytes),
      new_hex: bytesToHexLower(paddedNewCode),
    },
  ];

  let cfaUpdated = false;
  if (leafCheck.stackBytes > 0) {
    if (!fde.found || leafCheck.unwindTable === undefined) {
      return failCheck(
        "eh-frame-fde-required",
        `fixed-frame replacement (${String(leafCheck.stackBytes)} B stack) requires a matching .eh_frame FDE for "${resolved.symbol}"`,
      );
    }
    const cieMeta: EhFrameCieMeta = {
      codeAlignFactor: fde.cieCodeAlignFactor,
      dataAlignFactor: fde.cieDataAlignFactor,
      returnAddressReg: fde.cieReturnAddressReg,
      initialInstructions: fde.cieInitialInstructions,
    };
    const encCfa = encodeEhFrameCfaProgram(
      arch,
      leafCheck.unwindTable,
      leafCheck.decodedInsns,
      cieMeta,
      fde.cfaLength,
    );
    if (encCfa.ok === false) {
      return failCheck(encCfa.code, encCfa.message);
    }
    const verCfa = verifyEhFrameCfaEquivalence(
      arch,
      leafCheck.unwindTable,
      leafCheck.decodedInsns,
      resolved.size,
      cieMeta,
      encCfa.bytes,
    );
    if (verCfa.ok === false) {
      return failCheck(verCfa.code, verCfa.message, { offset: verCfa.offset });
    }
    let differs = encCfa.bytes.length !== fde.cfaBytes.length;
    if (!differs) {
      for (let i = 0; i < encCfa.bytes.length; i++) {
        if ((encCfa.bytes[i] as number) !== (fde.cfaBytes[i] as number)) {
          differs = true;
          break;
        }
      }
    }
    if (differs) {
      const cfaMapCheck = checkSpliceFileMappingExclusivity(
        parsed.loadSegments,
        fde.cfaFileOffset,
        fde.cfaLength,
        fde.cfaVaddr,
        "eh_frame_cfa",
      );
      if (cfaMapCheck.ok === false) {
        return failCheck(cfaMapCheck.code, cfaMapCheck.message, { offset: cfaMapCheck.offset });
      }
      splices.push({
        label: "eh_frame_cfa",
        kind: "eh_frame_cfa",
        file_offset: fde.cfaFileOffset,
        vaddr: formatHexVa(fde.cfaVaddr),
        length: fde.cfaLength,
        expected_hex: bytesToHexLower(fde.cfaBytes),
        new_hex: bytesToHexLower(encCfa.bytes),
      });
      cfaUpdated = true;
    }
  } else if (fde.found && !fde.allNop && fde.cfaLength > 0) {
    const cfaMapCheck = checkSpliceFileMappingExclusivity(
      parsed.loadSegments,
      fde.cfaFileOffset,
      fde.cfaLength,
      fde.cfaVaddr,
      "eh_frame_cfa",
    );
    if (cfaMapCheck.ok === false) {
      return failCheck(cfaMapCheck.code, cfaMapCheck.message, { offset: cfaMapCheck.offset });
    }
    const nopBytes: number[] = [];
    for (let i = 0; i < fde.cfaLength; i++) nopBytes.push(0);
    splices.push({
      label: "eh_frame_cfa",
      kind: "eh_frame_cfa",
      file_offset: fde.cfaFileOffset,
      vaddr: formatHexVa(fde.cfaVaddr),
      length: fde.cfaLength,
      expected_hex: bytesToHexLower(fde.cfaBytes),
      new_hex: bytesToHexLower(nopBytes),
    });
    cfaUpdated = true;
  }

  const inputSha = hashBinaryBytes(elfBytes);
  const outDigestRes = computeExpectedOutputDigest(elfBytes, splices);
  if (outDigestRes.ok === false) {
    return failCheck("manifest-proposal-failed", outDigestRes.message);
  }

  const proposedManifest: NativePatchManifest = {
    schema: NATIVE_PATCH_MANIFEST_SCHEMA,
    target: parsed.target,
    container: "elf64",
    placement: "in-place",
    target_symbol: resolved.symbol,
    target_vaddr: formatHexVa(resolved.vaddr),
    profile: leafCheck.profileId,
    abi: leafCheck.abiId,
    arg_contract: argContract,
    assurance_tier: "safety-only",
    input_binary_sha256: inputSha,
    input_binary_bytes: elfBytes.length,
    expected_output_sha256: outDigestRes.sha256,
    expected_output_bytes: elfBytes.length,
    splices,
  };
  if (normalizedClobberAssumption !== null) {
    proposedManifest.clobber_assumption = normalizedClobberAssumption;
  }
  if (normalizedStructBounds !== null) {
    proposedManifest.struct_bounds = normalizedStructBounds;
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
    profileId: leafCheck.profileId,
    abiId: leafCheck.abiId,
    signatureId: argContract.kind === "opaque-ints" ? "u64-to-u64" : argContract.kind,
    callerStackBytes: 0,
    contractSha256: combinedContractSha,
    verifiedCallees: [],
  });

  const assumptionsOut = empiricalRes.assumptions.slice();
  if (leafCheck.stackBytes > 0) {
    assumptionsOut.push(`fixed_frame_cfa:verified stack_bytes=${String(leafCheck.stackBytes)}`);
  }

  return {
    schema: NATIVE_PATCH_CHECK_SCHEMA,
    ok: true,
    code: "checked",
    message: `verified in-place leaf replacement for "${resolved.symbol}" (${String(options.replacementBytes.length)}/${String(resolved.size)} B, stack=${String(leafCheck.stackBytes)} B)`,
    whole_image_verified: false,
    pre_hardening_ok: true,
    assurance_tier: "safety-only",
    target: parsed.target,
    elf_type: preInspect.elf_type,
    input_binary_sha256: inputSha,
    input_binary_bytes: elfBytes.length,
    expected_output_sha256: outDigestRes.sha256,
    target_symbol: {
      name: resolved.symbol,
      vaddr: formatHexVa(resolved.vaddr),
      file_offset: resolved.fileOffset,
      size: resolved.size,
      binding: symbolBinding,
    },
    replacement: {
      bytes: options.replacementBytes.length,
      pad_bytes: padBytes,
      instruction_count: leafCheck.instructionCount,
      profile: leafCheck.profileId,
      abi: leafCheck.abiId,
      arg_contract: argContract,
      stack_bytes: leafCheck.stackBytes,
      calls: 0,
    },
    empirical_contract: empiricalRes.summary,
    assumptions: assumptionsOut,
    eh_frame: {
      fde_found: fde.found,
      cfa_updated: cfaUpdated,
    },
    verification_subject_digest: provenance.subject.verification_subject_digest,
    proposed_manifest: proposedManifest,
  };
}
