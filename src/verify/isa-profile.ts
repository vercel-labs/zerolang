/**
 * The v1 leaf profile: the target, the ABI, and the instruction subset the verifier
 * accepts. The allowlist is deliberately narrow. Anything not named here is refused,
 * including encodings that are legal x86_64 but outside the v1 leaf contract.
 *
 * This module owns the allowlist policy. The decoder in `decode-x64.ts` reads bytes and
 * reports facts; `leafProfileVerdict` below decides whether the frozen profile accepts
 * each decoded instruction. The two are separate so the decoder and the second decoder
 * can be checked against an outside decoder on forms no profile accepts yet.
 */

import {
  X86_64_ARCH,
  archGprIndex,
  archNormalizeReg,
  archRegName64,
  archWidthOfReg,
  type ArchId,
} from "../arch/descriptor.ts";
import type { DecodedInsn, OperandWidth, RegisterWidth, VectorWidth } from "../arch/insn.ts";
import {
  deriveX64FormKeyFromDecoded,
  formAdmittedByProfile,
  isFormDeniedByProfile,
  lookupX64FormPolicy,
  parseProfileSpec,
  requiredProfileSpecForForm,
  sideEffectsForProfileFeatures,
} from "./isa-policy.ts";

export type { OperandWidth, RegisterWidth, VectorWidth };

export const REG8: readonly string[] = X86_64_ARCH.gpr8;
export const REG8_NO_REX: readonly string[] = X86_64_ARCH.gpr8NoRex;
export const REG16: readonly string[] = X86_64_ARCH.gpr16;
export const REG32: readonly string[] = X86_64_ARCH.gpr32;
export const REG64: readonly string[] = X86_64_ARCH.gpr64;
export const REG_XMM: readonly string[] = X86_64_ARCH.vectorRegs;
export const REG_XMM_EXT: readonly string[] = X86_64_ARCH.vectorRegsExt;
export const REG_YMM: readonly string[] = X86_64_ARCH.vectorRegs256;
export const REG_ZMM: readonly string[] = X86_64_ARCH.vectorRegs512;
/** The AVX-512 mask registers k0 through k7. */
export const REG_K: readonly string[] = X86_64_ARCH.maskRegs;

export function vectorName(index: number, width: VectorWidth): string {
  if (width === 512) return REG_ZMM[index] as string;
  if (width === 256) return REG_YMM[index] as string;
  return index < 16 ? (REG_XMM[index] as string) : (REG_XMM_EXT[index - 16] as string);
}

export function maskName(index: number): string {
  return REG_K[index] as string;
}

export function xmmName(index: number): string {
  return index < 16 ? (REG_XMM[index] as string) : (REG_XMM_EXT[index - 16] as string);
}

export function regName(index: number, width: RegisterWidth, rexPresent: boolean): string {
  if (width === 8) {
    const table = rexPresent || index >= 8 ? REG8 : REG8_NO_REX;
    return table[index] as string;
  }
  if (width === 16) {
    return REG16[index] as string;
  }
  if (width === 32) {
    return REG32[index] as string;
  }
  return REG64[index] as string;
}

/** The integer index 0..15 of a general-purpose register at any width, or -1 for non-GPRs. */
export function gprIndex(name: string): number {
  return archGprIndex(X86_64_ARCH, name);
}

/** The canonical 64-bit name of a general-purpose register index 0..15. */
export function regName64(index: number): string {
  return archRegName64(X86_64_ARCH, index);
}

/** Maps any width-specific register name to its 64-bit name, which identifies it. */
export function normalizeReg(name: string): string {
  return archNormalizeReg(X86_64_ARCH, name);
}

export function widthOfReg(name: string): OperandWidth {
  return archWidthOfReg(X86_64_ARCH, name);
}

export const CALLEE_SAVED: readonly string[] = X86_64_ARCH.calleeSaved;
export const CALLER_SAVED: readonly string[] = X86_64_ARCH.callerSaved;

export type LeafProfile = {
  id: string;
  target: ArchId;
  abi: string;
  maxLeafBytes: number;
  maxInputBytes: number;
  maxStackBytes: number;
  /**
   * The deepest frame, in bytes below the entry `rsp`, that the routine may allocate:
   * the pushed slots and the local frame together. A profile with zero here allows no
   * stack use at all.
   */
  maxFrameBytes: number;
  /**
   * The largest local frame `sub rsp, imm` may allocate. Zero means the profile has no
   * explicit frame: `rsp` changes only through `push` and `pop`.
   */
  maxLocalBytes: number;
  /** The red zone below the current `rsp` the ABI leaves to the routine, in bytes. */
  redZoneBytes: number;
  /**
   * The ceiling a loop's induction value widens to. A profile that verifies longer
   * routines raises it; a leaf keeps it at the input limit, so an unguarded counter
   * reaches it and the loop loses its proof.
   */
  widenCap: number;
  allowedSideEffects: readonly string[];
  trapByte: number;
  stackReg: string;
  inputPointerReg: string;
  inputLengthReg: string;
  resultReg: string;
  calleeSaved: readonly string[];
  /** Callee-saved SIMD registers (e.g. AAPCS64 `v8..v15`, Win64 `xmm6..xmm15`, empty on SysV x86-64). */
  calleeSavedSimd: readonly string[];
  callerSaved: readonly string[];
};

export const LEAF_PROFILE: LeafProfile = {
  id: "zerolang-leaf-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-leaf-v1",
  maxLeafBytes: 128,
  maxInputBytes: 4096,
  maxStackBytes: 64,
  maxFrameBytes: 64,
  maxLocalBytes: 0,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const FUNC_V2_PROFILE: LeafProfile = {
  id: "zerolang-func-v2",
  target: X86_64_ARCH.id,
  abi: "zerolang-func-v2",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const FUNC_V3_PROFILE: LeafProfile = {
  id: "zerolang-func-v3",
  target: X86_64_ARCH.id,
  abi: "zerolang-func-v3",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const STREAM_PROFILE: LeafProfile = {
  id: "zerolang-stream-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-stream-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 65536,
  maxStackBytes: 1024,
  maxFrameBytes: 1024,
  maxLocalBytes: 1024,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 131072,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const SIMD_PROFILE: LeafProfile = {
  id: "zerolang-simd-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-simd-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const MODULE_PROFILE: LeafProfile = {
  id: "zerolang-module-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-module-v1",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const SSE4_PROFILE: LeafProfile = {
  id: "zerolang-sse4-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-sse4-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const AVX2_PROFILE: LeafProfile = {
  id: "zerolang-avx2-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-avx2-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const AVX512_PROFILE: LeafProfile = {
  id: "zerolang-avx512-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-avx512-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const KERNEL_AVX512_PROFILE: LeafProfile = {
  id: "zerolang-kernel-avx512-v1",
  target: X86_64_ARCH.id,
  abi: "zerolang-kernel-avx512-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

/**
 * Opt-in v2 large-code x86-64 SIMD/AVX/AVX-512 profiles (`maxLeafBytes: 65536`,
 * `maxFrameBytes: 4096`, `maxStackBytes: 4096`; local engineering choice capped at
 * one 4 KiB OS stack guard page). Every v2 profile dominates `zerolang-func-v3` and
 * its frozen v1 counterpart without altering frozen v1 digests.
 */
export const SIMD_V2_PROFILE: LeafProfile = {
  id: "zerolang-simd-v2",
  target: X86_64_ARCH.id,
  abi: "zerolang-simd-v2",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const SSE4_V2_PROFILE: LeafProfile = {
  id: "zerolang-sse4-v2",
  target: X86_64_ARCH.id,
  abi: "zerolang-sse4-v2",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const AVX2_V2_PROFILE: LeafProfile = {
  id: "zerolang-avx2-v2",
  target: X86_64_ARCH.id,
  abi: "zerolang-avx2-v2",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const AVX512_V2_PROFILE: LeafProfile = {
  id: "zerolang-avx512-v2",
  target: X86_64_ARCH.id,
  abi: "zerolang-avx512-v2",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

export const KERNEL_AVX512_V2_PROFILE: LeafProfile = {
  id: "zerolang-kernel-avx512-v2",
  target: X86_64_ARCH.id,
  abi: "zerolang-kernel-avx512-v2",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: X86_64_ARCH.redZoneBytes,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: X86_64_ARCH.trapPattern[0] as number,
  stackReg: X86_64_ARCH.stackReg,
  inputPointerReg: X86_64_ARCH.inputPointerReg,
  inputLengthReg: X86_64_ARCH.inputLengthReg,
  resultReg: X86_64_ARCH.resultReg,
  calleeSaved: X86_64_ARCH.calleeSaved,
  calleeSavedSimd: X86_64_ARCH.calleeSavedSimd,
  callerSaved: X86_64_ARCH.callerSaved,
};

/**
 * Opcodes that are refused by name, so the diagnostic says why rather than
 * "unknown opcode". Every one of these is outside the v1 leaf contract.
 */
export const REFUSED_OPCODES: readonly { bytesHex: string; name: string; reason: string }[] = [
  { bytesHex: "0f 34", name: "sysenter", reason: "raw system calls are not part of the leaf ABI" },
  { bytesHex: "cd", name: "int", reason: "software interrupts are not allowed" },
  { bytesHex: "f4", name: "hlt", reason: "halting the CPU is not allowed" },
  { bytesHex: "0f 0b", name: "ud2", reason: "deliberate traps are not allowed" },
  { bytesHex: "0f 31", name: "rdtsc", reason: "timing reads are not part of the leaf ABI" },
  { bytesHex: "cc", name: "int3", reason: "trap padding is not an instruction inside a leaf" },
  {
    bytesHex: "82",
    name: "group1-byte",
    reason: "0x82 is the byte form of group 1, which 64-bit mode does not encode; use 0x80",
  },
  { bytesHex: "67", name: "address-size", reason: "address-size overrides are not allowed" },
];

/** Instruction classes the profile can name in a verdict. */
export const ALLOWED_OPS: readonly string[] = [
  "mov",
  "movzx",
  "movsx",
  "lea",
  "alu",
  "imul",
  "incdec",
  "unary",
  "shift",
  "cmp",
  "test",
  "setcc",
  "cmovcc",
  "jmp",
  "jmp_indirect",
  "jcc",
  "call",
  "push",
  "pop",
  "ret",
  "nop",
  "cet_endbr",
];

/** The decoded instruction judged by a profile's allowlist policy. */
export type PolicyInsn = DecodedInsn;

export type PolicyVerdict =
  | { ok: true }
  | { ok: false; code: string; message: string; requiredProfile?: string | null };

const REFUSAL_CODE = "opcode-not-allowed";

/** Returns a refusal verdict when an instruction uses an encoding no profile permits. */
export function commonProfileRefusal(insn: PolicyInsn, profileName: string): PolicyVerdict | null {
  if (insn.addr32 === true) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} with a 32-bit address-size override is not allowed in ${profileName}`,
    };
  }
  if (insn.segPrefix !== undefined) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} with ${insn.segPrefix}: segment prefix is not allowed in ${profileName}`,
    };
  }
  if (insn.opClass === "nop_66") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `66-prefixed nop is not allowed in ${profileName}`,
    };
  }
  if (insn.opClass === "push" || insn.opClass === "pop") {
    const isMem = insn.memAccess !== undefined && insn.memAccess.length > 1;
    if (isMem) {
      return {
        ok: false,
        code: REFUSAL_CODE,
        message: `${insn.opName} of a memory operand is not allowed in ${profileName}`,
      };
    }
  }
  return null;
}

function baseX64ProfileById(baseId: string): LeafProfile | null {
  if (baseId === LEAF_PROFILE.id || baseId === "zerolang-catalog-v1") {
    return LEAF_PROFILE;
  }
  if (baseId === FUNC_V2_PROFILE.id) {
    return FUNC_V2_PROFILE;
  }
  if (baseId === FUNC_V3_PROFILE.id) {
    return FUNC_V3_PROFILE;
  }
  if (baseId === STREAM_PROFILE.id) {
    return STREAM_PROFILE;
  }
  if (baseId === SIMD_PROFILE.id) {
    return SIMD_PROFILE;
  }
  if (baseId === MODULE_PROFILE.id) {
    return MODULE_PROFILE;
  }
  if (baseId === SSE4_PROFILE.id) {
    return SSE4_PROFILE;
  }
  if (baseId === AVX2_PROFILE.id) {
    return AVX2_PROFILE;
  }
  if (baseId === AVX512_PROFILE.id) {
    return AVX512_PROFILE;
  }
  if (baseId === KERNEL_AVX512_PROFILE.id) {
    return KERNEL_AVX512_PROFILE;
  }
  if (baseId === SIMD_V2_PROFILE.id) {
    return SIMD_V2_PROFILE;
  }
  if (baseId === SSE4_V2_PROFILE.id) {
    return SSE4_V2_PROFILE;
  }
  if (baseId === AVX2_V2_PROFILE.id) {
    return AVX2_V2_PROFILE;
  }
  if (baseId === AVX512_V2_PROFILE.id) {
    return AVX512_V2_PROFILE;
  }
  if (baseId === KERNEL_AVX512_V2_PROFILE.id) {
    return KERNEL_AVX512_V2_PROFILE;
  }
  return null;
}

function x64FormTableVerdict(profileId: string, insn: PolicyInsn): PolicyVerdict {
  const parsed = parseProfileSpec(profileId);
  if (parsed === null || parsed.arch !== "linux-x86_64" || baseX64ProfileById(parsed.base) === null) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `unknown ISA profile "${profileId}"`,
    };
  }
  const common = commonProfileRefusal(insn, profileId);
  if (common !== null) return common;
  const isLeafV1 = parsed.base === "zerolang-leaf-v1" || parsed.base === "zerolang-catalog-v1";
  if (isLeafV1 && insn.opClass === "nop" && insn.bytesHex === "66 90") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: "66 90 (two-byte nop) is not part of the v1 leaf allowlist",
      requiredProfile: "zerolang-func-v2",
    };
  }
  if (insn.opClass === "syscall") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message:
        isLeafV1 && parsed.features.length === 0
          ? "syscall: raw system calls are not part of the leaf ABI"
          : `syscall: raw system calls are not part of the ${profileId} profile`,
    };
  }
  if (insn.opClass === "push" || insn.opClass === "pop") {
    const pushed = insn.opClass === "push";
    const isImm = pushed && insn.immediate !== null && insn.immediate !== undefined;
    if (!isImm) {
      const reg = pushed ? (insn.readsRegs[0] ?? "") : (insn.writesRegs[0] ?? "");
      if (isLeafV1) {
        if (CALLEE_SAVED.indexOf(reg) < 0) {
          return {
            ok: false,
            code: REFUSAL_CODE,
            message:
              `${insn.opName} ${reg}: only callee-saved registers may be ` +
              `${pushed ? "pushed" : "popped"} in v1 leaves`,
            requiredProfile: reg === "rsp" ? null : "zerolang-func-v2",
          };
        }
      } else if (reg === "rsp") {
        return {
          ok: false,
          code: REFUSAL_CODE,
          message: `${insn.opName} rsp is not allowed in ${profileId}`,
        };
      }
    }
  }
  const allowlistLabel = isLeafV1 && parsed.features.length === 0 ? "v1 leaf" : profileId;
  const formKey = insn.formKey ?? deriveX64FormKeyFromDecoded(insn);
  if (isFormDeniedByProfile(profileId, formKey)) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} is denied by ${profileId}`,
      requiredProfile: null,
    };
  }
  const entry = lookupX64FormPolicy(insn);
  if (entry === null || entry.verifyProfileMin === null) {
    const message =
      insn.lockPrefix === true
        ? isLeafV1 && parsed.features.length === 0
          ? `${insn.opName} under a lock prefix is not part of the v1 leaf allowlist`
          : `${insn.opName} under a lock prefix is not allowed in ${profileId}`
        : `${insn.opName} is not part of the ${allowlistLabel} allowlist`;
    return {
      ok: false,
      code: REFUSAL_CODE,
      message,
      requiredProfile: null,
    };
  }
  if (!formAdmittedByProfile(profileId, entry, formKey)) {
    const reqSpec = requiredProfileSpecForForm(entry);
    const message =
      insn.lockPrefix === true
        ? isLeafV1 && parsed.features.length === 0
          ? `${insn.opName} under a lock prefix is not part of the v1 leaf allowlist`
          : `${insn.opName} under a lock prefix is not allowed in ${profileId}`
        : `${insn.opName} is not part of the ${allowlistLabel} allowlist`;
    return {
      ok: false,
      code: REFUSAL_CODE,
      message,
      requiredProfile: reqSpec,
    };
  }
  return { ok: true };
}

/**
 * The zerolang-leaf-v1 allowlist policy, applied after decoding.
 */
export function leafProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-leaf-v1", insn);
}

/**
 * The zerolang-simd-v1 allowlist policy: baseline x86-64 scalar integer plus SSE and SSE2
 * instructions decoded by `decode-x64.ts`.
 */
export function simdProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-simd-v1", insn);
}

/**
 * The zerolang-func-v2 allowlist policy: baseline x86-64 scalar integer functions up to
 * 4 KiB with explicit stack frames.
 */
export function funcV2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-func-v2", insn);
}

/**
 * The zerolang-func-v3 allowlist policy: `zerolang-func-v2` scalar integer functions
 * plus 32-bit and 64-bit `bswap`.
 */
export function funcV3ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-func-v3", insn);
}

/**
 * The zerolang-stream-v1 allowlist policy: `zerolang-func-v3` scalar integer functions
 * with 64 KiB verified streaming spans and 1 KiB local stack frames.
 */
export function streamProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-stream-v1", insn);
}

/**
 * The zerolang-module-v1 allowlist policy: baseline x86-64 scalar integer plus SSE and
 * SSE2 instructions for module-sized ranges up to 64 KiB.
 */
export function moduleProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-module-v1", insn);
}

export function sse4ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-sse4-v1", insn);
}

export function avx2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-avx2-v1", insn);
}

export function avx512ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-avx512-v1", insn);
}

export function simdV2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-simd-v2", insn);
}

export function sse4V2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-sse4-v2", insn);
}

export function avx2V2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-avx2-v2", insn);
}

export function avx512V2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-avx512-v2", insn);
}

export function kernelAvx512V2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return x64FormTableVerdict("zerolang-kernel-avx512-v2", insn);
}

/** Dispatches the allowlist verdict for a declared catalog or project ISA profile. */
export function profileVerdictFor(profileId: string, insn: PolicyInsn): PolicyVerdict {
  const parsed = parseProfileSpec(profileId);
  if (parsed === null || parsed.arch !== "linux-x86_64" || baseX64ProfileById(parsed.base) === null) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `unknown ISA profile "${profileId}"`,
    };
  }
  return x64FormTableVerdict(parsed.features.length === 0 ? profileId : parsed.canonicalId, insn);
}

/** Resolves a profile object by its identifier (including `+feature` specs), or null when unknown. */
export function profileById(profileId: string): LeafProfile | null {
  const parsed = parseProfileSpec(profileId);
  if (parsed === null || parsed.arch !== "linux-x86_64") {
    return null;
  }
  const base = baseX64ProfileById(parsed.base);
  if (base === null) return null;
  if (parsed.features.length === 0) return base;
  return {
    ...base,
    id: parsed.canonicalId,
    abi: parsed.canonicalId,
    allowedSideEffects: sideEffectsForProfileFeatures(base.allowedSideEffects, parsed.features),
  };
}
