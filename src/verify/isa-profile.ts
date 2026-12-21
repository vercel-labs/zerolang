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
import type { MemAccess, OperandWidth, RegisterWidth, VectorWidth } from "../arch/insn.ts";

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

/**
 * The instruction facts the allowlist policy reads. `DecodedInsn` satisfies this shape,
 * so the policy is independent of the decoder it judges.
 */
export type PolicyInsn = {
  opName: string;
  opClass: string;
  dstReg: string | null;
  srcReg: string | null;
  readsRegs: readonly string[];
  writesRegs: readonly string[];
  /** Whether a lock prefix modifies this instruction. */
  lockPrefix?: boolean;
  /** Immediate operand, when present. */
  immediate?: number | null;
  /** Memory accesses, when present. */
  memAccess?: readonly MemAccess[];
  /** Whether the instruction carries a 0x67 32-bit address-size override. */
  addr32?: boolean;
};

export type PolicyVerdict = { ok: true } | { ok: false; code: string; message: string };

const REFUSAL_CODE = "opcode-not-allowed";

/**
 * The instruction classes the zerolang-simd-v1 profile admits. It is the v1 leaf set plus
 * the classes the decoder already read before the SIMD profile existed, so a decoded
 * class it never named stays refused.
 */
const SIMD_V1_CLASSES: readonly string[] = ALLOWED_OPS.concat(["xchg", "cdq", "mul", "div", "idiv"]);

/** Returns a refusal verdict when an instruction uses an encoding no profile permits. */
function commonProfileRefusal(insn: PolicyInsn, profileName: string): PolicyVerdict | null {
  if (insn.addr32 === true) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} with a 32-bit address-size override is not allowed in ${profileName}`,
    };
  }
  if (insn.opClass === "push" || insn.opClass === "pop") {
    const isImm = insn.immediate !== null && insn.immediate !== undefined;
    const isMem = insn.memAccess !== undefined && insn.memAccess.length > 1;
    if (isImm || isMem) {
      return {
        ok: false,
        code: REFUSAL_CODE,
        message: `${insn.opName} of ${isImm ? "an immediate" : "a memory operand"} is not allowed in ${profileName}`,
      };
    }
  }
  return null;
}

/**
 * The zerolang-leaf-v1 allowlist policy, applied after decoding.
 *
 * The decoder reads the bytes; this function decides whether the frozen v1 leaf profile
 * accepts what was read. The profile is frozen: an instruction refused here stays
 * refused, whatever else the decoder learns to read. A later profile replaces this
 * function instead of loosening it.
 */
export function leafProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  const common = commonProfileRefusal(insn, "zerolang-leaf-v1");
  if (common !== null) return common;
  // The one-operand multiply and divide forms write rax and rdx implicitly and name no
  // destination. The two- and three-operand imul forms are part of the profile.
  const implicitResult =
    insn.opClass === "mul" ||
    insn.opClass === "div" ||
    insn.opClass === "idiv" ||
    (insn.opClass === "imul" && insn.dstReg === null);
  if (implicitResult) {
    return { ok: false, code: REFUSAL_CODE, message: `${insn.opName} is not part of the v1 leaf allowlist` };
  }
  if (insn.opClass === "syscall") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: "syscall: raw system calls are not part of the leaf ABI",
    };
  }
  if (insn.opClass === "xchg") {
    return { ok: false, code: REFUSAL_CODE, message: "xchg is not part of the v1 leaf allowlist" };
  }
  if (insn.opClass === "cdq") {
    return { ok: false, code: REFUSAL_CODE, message: `${insn.opName} is not part of the v1 leaf allowlist` };
  }
  if (insn.opClass.startsWith("sse_")) {
    return { ok: false, code: REFUSAL_CODE, message: `${insn.opName} is not part of the v1 leaf allowlist` };
  }
  if (insn.opClass === "push" || insn.opClass === "pop") {
    const pushed = insn.opClass === "push";
    const reg = pushed ? (insn.readsRegs[0] ?? "") : (insn.writesRegs[0] ?? "");
    if (CALLEE_SAVED.indexOf(reg) < 0) {
      return {
        ok: false,
        code: REFUSAL_CODE,
        message:
          `${insn.opName} ${reg}: only callee-saved registers may be ` +
          `${pushed ? "pushed" : "popped"} in v1 leaves`,
      };
    }
  }
  if (insn.lockPrefix === true) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} under a lock prefix is not part of the v1 leaf allowlist`,
    };
  }
  // The decoder reads forms the frozen profile never names. Class membership is the
  // check that keeps those refused: a class added to the decoder is refused here until
  // a later profile names it.
  if (ALLOWED_OPS.indexOf(insn.opClass) < 0) {
    return { ok: false, code: REFUSAL_CODE, message: `${insn.opName} is not part of the v1 leaf allowlist` };
  }
  return { ok: true };
}

/** Carry flag instructions (`clc`/`stc`) admitted by `zerolang-func-v2` and above; `cld`/`std` stay refused. */
function isCarryFlagOp(insn: PolicyInsn): boolean {
  return insn.opClass === "flags" && (insn.opName === "clc" || insn.opName === "stc");
}

/**
 * The zerolang-simd-v1 allowlist policy: baseline x86-64 scalar integer plus SSE and SSE2
 * instructions decoded by `decode-x64.ts`. Raw syscalls and stack-pointer push/pop remain
 * refused.
 */
export function simdProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  const common = commonProfileRefusal(insn, "zerolang-simd-v1");
  if (common !== null) return common;
  if (insn.opClass === "syscall") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: "syscall: raw system calls are not part of the zerolang-simd-v1 profile",
    };
  }
  if (insn.opClass === "push" || insn.opClass === "pop") {
    const pushed = insn.opClass === "push";
    const reg = pushed ? (insn.readsRegs[0] ?? "") : (insn.writesRegs[0] ?? "");
    if (reg === "rsp") {
      return {
        ok: false,
        code: REFUSAL_CODE,
        message: `${insn.opName} rsp is not allowed in zerolang-simd-v1`,
      };
    }
  }
  if (insn.lockPrefix === true) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} under a lock prefix is not allowed in zerolang-simd-v1`,
    };
  }
  if (insn.opClass.startsWith("sse_") || isCarryFlagOp(insn)) {
    return { ok: true };
  }
  if (SIMD_V1_CLASSES.indexOf(insn.opClass) < 0) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} is not part of the zerolang-simd-v1 allowlist`,
    };
  }
  return { ok: true };
}

/**
 * The zerolang-func-v2 allowlist policy: baseline x86-64 scalar integer functions up to
 * 4 KiB with explicit stack frames. Vector instructions belong to zerolang-simd-v1, and
 * raw syscalls, lock prefixes, and stack-pointer push/pop remain refused.
 */
export function funcV2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  const common = commonProfileRefusal(insn, "zerolang-func-v2");
  if (common !== null) return common;
  if (insn.opClass === "syscall") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: "syscall: raw system calls are not part of the zerolang-func-v2 profile",
    };
  }
  if (insn.opClass === "push" || insn.opClass === "pop") {
    const pushed = insn.opClass === "push";
    const reg = pushed ? (insn.readsRegs[0] ?? "") : (insn.writesRegs[0] ?? "");
    if (reg === "rsp") {
      return {
        ok: false,
        code: REFUSAL_CODE,
        message: `${insn.opName} rsp is not allowed in zerolang-func-v2`,
      };
    }
  }
  if (insn.lockPrefix === true) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} under a lock prefix is not allowed in zerolang-func-v2`,
    };
  }
  if (insn.opClass.startsWith("sse_")) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} is not part of the zerolang-func-v2 allowlist`,
    };
  }
  if (isCarryFlagOp(insn)) {
    return { ok: true };
  }
  if (SIMD_V1_CLASSES.indexOf(insn.opClass) < 0) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} is not part of the zerolang-func-v2 allowlist`,
    };
  }
  return { ok: true };
}

/**
 * The zerolang-module-v1 allowlist policy: baseline x86-64 scalar integer plus SSE and
 * SSE2 instructions for module-sized ranges up to 64 KiB. Raw syscalls, lock prefixes,
 * and stack-pointer push/pop remain refused.
 */
export function moduleProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  const common = commonProfileRefusal(insn, "zerolang-module-v1");
  if (common !== null) return common;
  if (insn.opClass === "syscall") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: "syscall: raw system calls are not part of the zerolang-module-v1 profile",
    };
  }
  if (insn.opClass === "push" || insn.opClass === "pop") {
    const pushed = insn.opClass === "push";
    const reg = pushed ? (insn.readsRegs[0] ?? "") : (insn.writesRegs[0] ?? "");
    if (reg === "rsp") {
      return {
        ok: false,
        code: REFUSAL_CODE,
        message: `${insn.opName} rsp is not allowed in zerolang-module-v1`,
      };
    }
  }
  if (insn.lockPrefix === true) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} under a lock prefix is not allowed in zerolang-module-v1`,
    };
  }
  if (insn.opClass.startsWith("sse_") || isCarryFlagOp(insn)) {
    return { ok: true };
  }
  if (SIMD_V1_CLASSES.indexOf(insn.opClass) < 0) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} is not part of the zerolang-module-v1 allowlist`,
    };
  }
  return { ok: true };
}

const AVX2_EXTRA_CLASSES: readonly string[] = [
  "avx_bitwise",
  "avx_cmp",
  "avx_shuffle",
  "avx_arith",
  "avx_shift",
  "avx_bitmask",
  "avx_mov",
  "avx_broadcast",
  "avx_extract",
  "avx_vzero",
  "bmi",
  "bitscan",
  "popcnt",
];

const AVX512_EXTRA_CLASSES: readonly string[] = [
  "kmask",
  "evex_bitwise",
  "evex_arith",
  "evex_shift",
  "evex_shuffle",
  "evex_broadcast",
  "evex_mov",
  "evex_cmp",
  "evex_movmask",
];

export function avx2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  const base = simdProfileVerdict(insn);
  if (base.ok) return base;
  if (insn.lockPrefix === true) {
    return { ok: false, code: REFUSAL_CODE, message: `${insn.opName} under a lock prefix is not allowed in zerolang-avx2-v1` };
  }
  if (AVX2_EXTRA_CLASSES.indexOf(insn.opClass) >= 0) {
    return { ok: true };
  }
  return {
    ok: false,
    code: REFUSAL_CODE,
    message: `${insn.opName} is not part of the zerolang-avx2-v1 allowlist`,
  };
}

export function avx512ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  const base = avx2ProfileVerdict(insn);
  if (base.ok) return base;
  if (insn.lockPrefix === true) {
    return { ok: false, code: REFUSAL_CODE, message: `${insn.opName} under a lock prefix is not allowed in zerolang-avx512-v1` };
  }
  if (AVX512_EXTRA_CLASSES.indexOf(insn.opClass) >= 0) {
    return { ok: true };
  }
  return {
    ok: false,
    code: REFUSAL_CODE,
    message: `${insn.opName} is not part of the zerolang-avx512-v1 allowlist`,
  };
}

/** Dispatches the allowlist verdict for a declared catalog or project ISA profile. */
export function profileVerdictFor(profileId: string, insn: PolicyInsn): PolicyVerdict {
  if (profileId === "zerolang-leaf-v1" || profileId === "zerolang-catalog-v1") {
    return leafProfileVerdict(insn);
  }
  if (profileId === "zerolang-func-v2") {
    return funcV2ProfileVerdict(insn);
  }
  if (profileId === "zerolang-simd-v1") {
    return simdProfileVerdict(insn);
  }
  if (profileId === "zerolang-module-v1") {
    return moduleProfileVerdict(insn);
  }
  if (profileId === "zerolang-avx2-v1") {
    return avx2ProfileVerdict(insn);
  }
  if (profileId === "zerolang-avx512-v1") {
    return avx512ProfileVerdict(insn);
  }
  return {
    ok: false,
    code: REFUSAL_CODE,
    message: `unknown ISA profile "${profileId}"`,
  };
}

/** Resolves a profile object by its identifier, or null when unknown. */
export function profileById(profileId: string): LeafProfile | null {
  if (profileId === LEAF_PROFILE.id) {
    return LEAF_PROFILE;
  }
  if (profileId === FUNC_V2_PROFILE.id) {
    return FUNC_V2_PROFILE;
  }
  if (profileId === SIMD_PROFILE.id) {
    return SIMD_PROFILE;
  }
  if (profileId === MODULE_PROFILE.id) {
    return MODULE_PROFILE;
  }
  if (profileId === AVX2_PROFILE.id) {
    return AVX2_PROFILE;
  }
  if (profileId === AVX512_PROFILE.id) {
    return AVX512_PROFILE;
  }
  return null;
}
