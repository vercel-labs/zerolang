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

export type RegisterWidth = 8 | 16 | 32 | 64;
export type VectorWidth = 128 | 256 | 512;
export type OperandWidth = RegisterWidth | VectorWidth;

export const REG8: readonly string[] = [
  "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];
export const REG8_NO_REX: readonly string[] = [
  "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];
export const REG16: readonly string[] = [
  "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
  "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];
export const REG32: readonly string[] = [
  "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
  "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
];
export const REG64: readonly string[] = [
  "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
export const REG_XMM: readonly string[] = [
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
  "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];
export const REG_YMM: readonly string[] = [
  "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
  "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
];
export const REG_ZMM: readonly string[] = [
  "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
  "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
];
/** The AVX-512 mask registers k0 through k7. */
export const REG_K: readonly string[] = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"];

export function vectorName(index: number, width: VectorWidth): string {
  if (width === 512) return REG_ZMM[index] as string;
  if (width === 256) return REG_YMM[index] as string;
  return REG_XMM[index] as string;
}

export function maskName(index: number): string {
  return REG_K[index] as string;
}

export function xmmName(index: number): string {
  return REG_XMM[index] as string;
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

/** O(1) lookup from any GPR name (64/32/16/8-bit, including high-byte) to its index 0..15. */
const GPR_INDEX_MAP: Map<string, number> = new Map<string, number>();
for (let i = 0; i < 16; i++) {
  GPR_INDEX_MAP.set(REG64[i] as string, i);
  GPR_INDEX_MAP.set(REG32[i] as string, i);
  GPR_INDEX_MAP.set(REG16[i] as string, i);
  GPR_INDEX_MAP.set(REG8[i] as string, i);
}
GPR_INDEX_MAP.set("ah", 0);
GPR_INDEX_MAP.set("ch", 1);
GPR_INDEX_MAP.set("dh", 2);
GPR_INDEX_MAP.set("bh", 3);

/** The integer index 0..15 of a general-purpose register at any width, or -1 for non-GPRs. */
export function gprIndex(name: string): number {
  const idx = GPR_INDEX_MAP.get(name);
  return idx === undefined ? -1 : idx;
}

/** The canonical 64-bit name of a general-purpose register index 0..15. */
export function regName64(index: number): string {
  return REG64[index] as string;
}

/** Maps any width-specific register name to its 64-bit name, which identifies it. */
export function normalizeReg(name: string): string {
  const idx = GPR_INDEX_MAP.get(name);
  return idx === undefined ? name : (REG64[idx] as string);
}

export function widthOfReg(name: string): OperandWidth {
  if (name === "ah" || name === "ch" || name === "dh" || name === "bh") {
    return 8;
  }
  for (let i = 0; i < 16; i++) {
    if (name === REG64[i]) return 64;
    if (name === REG32[i]) return 32;
    if (name === REG16[i]) return 16;
    if (name === REG8[i]) return 8;
    if (name === REG_XMM[i]) return 128;
    if (name === REG_YMM[i]) return 256;
    if (name === REG_ZMM[i]) return 512;
  }
  for (let i = 0; i < REG_K.length; i++) {
    if (name === REG_K[i]) return 64;
  }
  return 64;
}

export const CALLEE_SAVED: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
export const CALLER_SAVED: readonly string[] = [
  "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
];

export type LeafProfile = {
  id: string;
  target: string;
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
  target: "linux-x86_64",
  abi: "zerolang-leaf-v1",
  maxLeafBytes: 128,
  maxInputBytes: 4096,
  maxStackBytes: 64,
  maxFrameBytes: 64,
  maxLocalBytes: 0,
  redZoneBytes: 128,
  widenCap: 8192,
  allowedSideEffects: ["pure"],
  trapByte: 0xcc,
  stackReg: "rsp",
  inputPointerReg: "rdi",
  inputLengthReg: "rsi",
  resultReg: "rax",
  calleeSaved: CALLEE_SAVED,
  callerSaved: CALLER_SAVED,
};

export const FUNC_V2_PROFILE: LeafProfile = {
  id: "zerolang-func-v2",
  target: "linux-x86_64",
  abi: "zerolang-func-v2",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: 128,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: 0xcc,
  stackReg: "rsp",
  inputPointerReg: "rdi",
  inputLengthReg: "rsi",
  resultReg: "rax",
  calleeSaved: CALLEE_SAVED,
  callerSaved: CALLER_SAVED,
};

export const SIMD_PROFILE: LeafProfile = {
  id: "zerolang-simd-v1",
  target: "linux-x86_64",
  abi: "zerolang-simd-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: 128,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: 0xcc,
  stackReg: "rsp",
  inputPointerReg: "rdi",
  inputLengthReg: "rsi",
  resultReg: "rax",
  calleeSaved: CALLEE_SAVED,
  callerSaved: CALLER_SAVED,
};

export const MODULE_PROFILE: LeafProfile = {
  id: "zerolang-module-v1",
  target: "linux-x86_64",
  abi: "zerolang-module-v1",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: 128,
  widenCap: 8192,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: 0xcc,
  stackReg: "rsp",
  inputPointerReg: "rdi",
  inputLengthReg: "rsi",
  resultReg: "rax",
  calleeSaved: CALLEE_SAVED,
  callerSaved: CALLER_SAVED,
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
  "jcc",
  "call",
  "push",
  "pop",
  "ret",
  "nop",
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
};

export type PolicyVerdict = { ok: true } | { ok: false; code: string; message: string };

const REFUSAL_CODE = "opcode-not-allowed";

/**
 * The instruction classes the zerolang-simd-v1 profile admits. It is the v1 leaf set plus
 * the classes the decoder already read before the SIMD profile existed, so a decoded
 * class it never named stays refused.
 */
const SIMD_V1_CLASSES: readonly string[] = ALLOWED_OPS.concat(["xchg", "cdq", "mul", "div", "idiv"]);

/**
 * The zerolang-leaf-v1 allowlist policy, applied after decoding.
 *
 * The decoder reads the bytes; this function decides whether the frozen v1 leaf profile
 * accepts what was read. The profile is frozen: an instruction refused here stays
 * refused, whatever else the decoder learns to read. A later profile replaces this
 * function instead of loosening it.
 */
export function leafProfileVerdict(insn: PolicyInsn): PolicyVerdict {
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

/**
 * The zerolang-simd-v1 allowlist policy: baseline x86-64 scalar integer plus SSE and SSE2
 * instructions decoded by `decode-x64.ts`. Raw syscalls and stack-pointer push/pop remain
 * refused.
 */
export function simdProfileVerdict(insn: PolicyInsn): PolicyVerdict {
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
  if (insn.opClass.startsWith("sse_")) {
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
  if (insn.opClass.startsWith("sse_")) {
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
  return null;
}
