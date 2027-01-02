/**
 * The AArch64 (Linux) leaf and NEON profiles: target, ABI, register naming, and
 * allowlist policy.
 *
 * Decoding and policy are separate. `decode-arm64.ts` reads fixed 4-byte A64 words and
 * reports structured facts; this module decides whether a profile accepts each decoded
 * instruction, including enforcing that the platform register `x18` is never used.
 */
import { ARM64_DESC_CALLEE_SAVED_SIMD, type ArchId } from "../arch/descriptor.ts";
import {
  formAdmittedByProfile,
  lookupArm64FormPolicy,
  parseProfileSpec,
  requiredProfileSpecForForm,
  sideEffectsForProfileFeatures,
} from "./isa-policy.ts";
import type { LeafProfile, OperandWidth, PolicyInsn, PolicyVerdict } from "./isa-profile.ts";

export const ARM64_REG64: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

export const ARM64_REG32: readonly string[] = [
  "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7",
  "w8", "w9", "w10", "w11", "w12", "w13", "w14", "w15",
  "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23",
  "w24", "w25", "w26", "w27", "w28", "w29", "w30", "wsp",
];

export const ARM64_REG_V: readonly string[] = [
  "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
  "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
  "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
];

export const ARM64_REG_Q: readonly string[] = [
  "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7",
  "q8", "q9", "q10", "q11", "q12", "q13", "q14", "q15",
  "q16", "q17", "q18", "q19", "q20", "q21", "q22", "q23",
  "q24", "q25", "q26", "q27", "q28", "q29", "q30", "q31",
];

export const ARM64_REG_D: readonly string[] = [
  "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7",
  "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
  "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23",
  "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31",
];

export const ARM64_REG_S: readonly string[] = [
  "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
  "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15",
  "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23",
  "s24", "s25", "s26", "s27", "s28", "s29", "s30", "s31",
];

export const ARM64_REG_H: readonly string[] = [
  "h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7",
  "h8", "h9", "h10", "h11", "h12", "h13", "h14", "h15",
  "h16", "h17", "h18", "h19", "h20", "h21", "h22", "h23",
  "h24", "h25", "h26", "h27", "h28", "h29", "h30", "h31",
];

export const ARM64_REG_B: readonly string[] = [
  "b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7",
  "b8", "b9", "b10", "b11", "b12", "b13", "b14", "b15",
  "b16", "b17", "b18", "b19", "b20", "b21", "b22", "b23",
  "b24", "b25", "b26", "b27", "b28", "b29", "b30", "b31",
];

export const ARM64_CONDITIONS: readonly string[] = [
  "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
  "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

export type Arm64VecPrefix = "b" | "h" | "s" | "d" | "q" | "v";

/** Formats a general-purpose register index 0..31 at 32- or 64-bit width. */
export function arm64GprName(index: number, is64: boolean, useSp: boolean): string {
  const reg = index & 31;
  if (reg === 31) {
    if (useSp) {
      return is64 ? "sp" : "wsp";
    }
    return is64 ? "xzr" : "wzr";
  }
  return (is64 ? ARM64_REG64[reg] : ARM64_REG32[reg]) as string;
}

/** Formats a SIMD/FP register index 0..31 with its lane/width prefix. */
export function arm64VecName(index: number, prefix: Arm64VecPrefix): string {
  const reg = index & 31;
  if (prefix === "b") return ARM64_REG_B[reg] as string;
  if (prefix === "h") return ARM64_REG_H[reg] as string;
  if (prefix === "s") return ARM64_REG_S[reg] as string;
  if (prefix === "d") return ARM64_REG_D[reg] as string;
  if (prefix === "q") return ARM64_REG_Q[reg] as string;
  return ARM64_REG_V[reg] as string;
}

const GPR_INDEX_MAP: Map<string, number> = new Map<string, number>();
const VEC_INDEX_MAP: Map<string, number> = new Map<string, number>();
const REG_WIDTH_MAP: Map<string, OperandWidth> = new Map<string, OperandWidth>();

for (let i = 0; i < 32; i++) {
  const xName = ARM64_REG64[i] as string;
  const wName = ARM64_REG32[i] as string;
  GPR_INDEX_MAP.set(xName, i);
  GPR_INDEX_MAP.set(wName, i);
  REG_WIDTH_MAP.set(xName, 64);
  REG_WIDTH_MAP.set(wName, 32);

  const bName = ARM64_REG_B[i] as string;
  const hName = ARM64_REG_H[i] as string;
  const sName = ARM64_REG_S[i] as string;
  const dName = ARM64_REG_D[i] as string;
  const qName = ARM64_REG_Q[i] as string;
  const vName = ARM64_REG_V[i] as string;
  VEC_INDEX_MAP.set(bName, i);
  VEC_INDEX_MAP.set(hName, i);
  VEC_INDEX_MAP.set(sName, i);
  VEC_INDEX_MAP.set(dName, i);
  VEC_INDEX_MAP.set(qName, i);
  VEC_INDEX_MAP.set(vName, i);
  REG_WIDTH_MAP.set(bName, 8);
  REG_WIDTH_MAP.set(hName, 16);
  REG_WIDTH_MAP.set(sName, 32);
  REG_WIDTH_MAP.set(dName, 64);
  REG_WIDTH_MAP.set(qName, 128);
  REG_WIDTH_MAP.set(vName, 128);
}
REG_WIDTH_MAP.set("xzr", 64);
REG_WIDTH_MAP.set("wzr", 32);

/** Integer index 0..31 of an AArch64 GPR (`x0`..`x30`, `sp`, `w0`..`w30`, `wsp`), or -1. */
export function arm64GprIndex(name: string): number {
  const idx = GPR_INDEX_MAP.get(name);
  return idx === undefined ? -1 : idx;
}

/** Integer index 0..31 of an AArch64 SIMD/FP register, or -1. */
export function arm64VecIndex(name: string): number {
  const idx = VEC_INDEX_MAP.get(name);
  return idx === undefined ? -1 : idx;
}

/** Canonicalizes width-specific AArch64 register names (`wN` -> `xN`, `wsp` -> `sp`, `b/h/s/d/qN` -> `vN`). */
export function arm64NormalizeReg(name: string): string {
  if (name === "wzr" || name === "xzr") {
    return "xzr";
  }
  const gpr = GPR_INDEX_MAP.get(name);
  if (gpr !== undefined) {
    return ARM64_REG64[gpr] as string;
  }
  const vec = VEC_INDEX_MAP.get(name);
  if (vec !== undefined) {
    return ARM64_REG_V[vec] as string;
  }
  return name;
}

/** Bit width of an AArch64 register name. */
export function arm64WidthOfReg(name: string): OperandWidth {
  const width = REG_WIDTH_MAP.get(name);
  return width === undefined ? 64 : width;
}

/** `brk #0` (0xd4200000), the AArch64 trap-padding instruction word. */
export const ARM64_TRAP_WORD = 0xd4200000;
export const ARM64_TRAP_BYTES: readonly number[] = [0x00, 0x00, 0x20, 0xd4];

/** Platform register reserved by AAPCS64 and forbidden in zerolang AArch64 profiles. */
export const ARM64_FORBIDDEN_REGS: readonly string[] = ["x18"];

export const ARM64_CALLEE_SAVED: readonly string[] = [
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
];

/** Lower 64 bits (`d8`..`d15`) of `v8`..`v15` are callee-saved under AAPCS64. */
export const ARM64_CALLEE_SAVED_SIMD: readonly string[] = ARM64_DESC_CALLEE_SAVED_SIMD;

export const ARM64_CALLER_SAVED: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17",
];

export type Arm64LeafProfile = LeafProfile & {
  target: ArchId;
  /** 32-bit little-endian trap-padding word (`brk #0`, 0xd4200000). */
  trapWord: number;
  trapBytes: readonly number[];
  linkReg: string;
  frameReg: string;
  forbiddenRegs: readonly string[];
  calleeSavedSimd: readonly string[];
};

export const LEAF_ARM64_PROFILE: Arm64LeafProfile = {
  id: "zerolang-leaf-arm64-v1",
  target: "linux-aarch64",
  abi: "zerolang-leaf-arm64-v1",
  maxLeafBytes: 256,
  maxInputBytes: 4096,
  maxStackBytes: 64,
  maxFrameBytes: 64,
  maxLocalBytes: 64,
  redZoneBytes: 0,
  widenCap: 8192,
  allowedSideEffects: ["pure"],
  trapByte: ARM64_TRAP_BYTES[0] as number,
  trapWord: ARM64_TRAP_WORD,
  trapBytes: ARM64_TRAP_BYTES,
  stackReg: "sp",
  linkReg: "x30",
  frameReg: "x29",
  inputPointerReg: "x0",
  inputLengthReg: "x1",
  resultReg: "x0",
  forbiddenRegs: ARM64_FORBIDDEN_REGS,
  calleeSaved: ARM64_CALLEE_SAVED,
  calleeSavedSimd: ARM64_CALLEE_SAVED_SIMD,
  callerSaved: ARM64_CALLER_SAVED,
};

export const FUNC_ARM64_V2_PROFILE: Arm64LeafProfile = {
  id: "zerolang-func-arm64-v2",
  target: "linux-aarch64",
  abi: "zerolang-func-arm64-v2",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: 0,
  widenCap: 131072,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: ARM64_TRAP_BYTES[0] as number,
  trapWord: ARM64_TRAP_WORD,
  trapBytes: ARM64_TRAP_BYTES,
  stackReg: "sp",
  linkReg: "x30",
  frameReg: "x29",
  inputPointerReg: "x0",
  inputLengthReg: "x1",
  resultReg: "x0",
  forbiddenRegs: ARM64_FORBIDDEN_REGS,
  calleeSaved: ARM64_CALLEE_SAVED,
  calleeSavedSimd: ARM64_CALLEE_SAVED_SIMD,
  callerSaved: ARM64_CALLER_SAVED,
};

export const STREAM_ARM64_PROFILE: Arm64LeafProfile = {
  id: "zerolang-stream-arm64-v1",
  target: "linux-aarch64",
  abi: "zerolang-stream-arm64-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 65536,
  maxStackBytes: 1024,
  maxFrameBytes: 1024,
  maxLocalBytes: 1024,
  redZoneBytes: 0,
  widenCap: 131072,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: ARM64_TRAP_BYTES[0] as number,
  trapWord: ARM64_TRAP_WORD,
  trapBytes: ARM64_TRAP_BYTES,
  stackReg: "sp",
  linkReg: "x30",
  frameReg: "x29",
  inputPointerReg: "x0",
  inputLengthReg: "x1",
  resultReg: "x0",
  forbiddenRegs: ARM64_FORBIDDEN_REGS,
  calleeSaved: ARM64_CALLEE_SAVED,
  calleeSavedSimd: ARM64_CALLEE_SAVED_SIMD,
  callerSaved: ARM64_CALLER_SAVED,
};

export const NEON_ARM64_PROFILE: Arm64LeafProfile = {
  id: "zerolang-neon-arm64-v1",
  target: "linux-aarch64",
  abi: "zerolang-neon-arm64-v1",
  maxLeafBytes: 4096,
  maxInputBytes: 4096,
  maxStackBytes: 512,
  maxFrameBytes: 512,
  maxLocalBytes: 512,
  redZoneBytes: 0,
  widenCap: 131072,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: ARM64_TRAP_BYTES[0] as number,
  trapWord: ARM64_TRAP_WORD,
  trapBytes: ARM64_TRAP_BYTES,
  stackReg: "sp",
  linkReg: "x30",
  frameReg: "x29",
  inputPointerReg: "x0",
  inputLengthReg: "x1",
  resultReg: "x0",
  forbiddenRegs: ARM64_FORBIDDEN_REGS,
  calleeSaved: ARM64_CALLEE_SAVED,
  calleeSavedSimd: ARM64_CALLEE_SAVED_SIMD,
  callerSaved: ARM64_CALLER_SAVED,
};

/**
 * Opt-in large-code AArch64 NEON v2 profile (`maxLeafBytes: 65536`, `maxFrameBytes: 4096`,
 * `maxStackBytes: 4096`; local engineering choice capped at one 4 KiB OS stack guard page).
 * Dominates both `zerolang-func-arm64-v2` (carry ops + scalar `ldr:lit`) and `zerolang-neon-arm64-v1`.
 */
export const NEON_ARM64_V2_PROFILE: Arm64LeafProfile = {
  id: "zerolang-neon-arm64-v2",
  target: "linux-aarch64",
  abi: "zerolang-neon-arm64-v2",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: 0,
  widenCap: 131072,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: ARM64_TRAP_BYTES[0] as number,
  trapWord: ARM64_TRAP_WORD,
  trapBytes: ARM64_TRAP_BYTES,
  stackReg: "sp",
  linkReg: "x30",
  frameReg: "x29",
  inputPointerReg: "x0",
  inputLengthReg: "x1",
  resultReg: "x0",
  forbiddenRegs: ARM64_FORBIDDEN_REGS,
  calleeSaved: ARM64_CALLEE_SAVED,
  calleeSavedSimd: ARM64_CALLEE_SAVED_SIMD,
  callerSaved: ARM64_CALLER_SAVED,
};

/**
 * AArch64 module-sized profile (`maxLeafBytes: 65536`, `maxFrameBytes: 4096`,
 * `maxStackBytes: 4096`): AArch64 counterpart to `zerolang-module-v1`, dominating
 * `zerolang-func-arm64-v2`, `zerolang-neon-arm64-v1`, and `zerolang-neon-arm64-v2`.
 */
export const MODULE_ARM64_PROFILE: Arm64LeafProfile = {
  id: "zerolang-module-arm64-v1",
  target: "linux-aarch64",
  abi: "zerolang-module-arm64-v1",
  maxLeafBytes: 65536,
  maxInputBytes: 4096,
  maxStackBytes: 4096,
  maxFrameBytes: 4096,
  maxLocalBytes: 4096,
  redZoneBytes: 0,
  widenCap: 131072,
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  trapByte: ARM64_TRAP_BYTES[0] as number,
  trapWord: ARM64_TRAP_WORD,
  trapBytes: ARM64_TRAP_BYTES,
  stackReg: "sp",
  linkReg: "x30",
  frameReg: "x29",
  inputPointerReg: "x0",
  inputLengthReg: "x1",
  resultReg: "x0",
  forbiddenRegs: ARM64_FORBIDDEN_REGS,
  calleeSaved: ARM64_CALLEE_SAVED,
  calleeSavedSimd: ARM64_CALLEE_SAVED_SIMD,
  callerSaved: ARM64_CALLER_SAVED,
};

/** Scalar A64 instruction classes accepted by `zerolang-leaf-arm64-v1`. */
export const ARM64_ALLOWED_OPS: readonly string[] = [
  "mov",
  "movzx",
  "movsx",
  "alu",
  "imul",
  "mul",
  "div",
  "idiv",
  "unary",
  "shift",
  "rotate",
  "bitfield",
  "bitscan",
  "bitops",
  "bswap",
  "cmp",
  "test",
  "cmovcc",
  "jmp",
  "jcc",
  "call",
  "ret",
  "nop",
  "bti",
  "pac",
];

/** NEON and scalar floating-point classes additionally accepted by `zerolang-neon-arm64-v1`. */
export const ARM64_NEON_OPS: readonly string[] = [
  "neon_mov",
  "neon_arith",
  "neon_fp_arith",
  "neon_bitwise",
  "neon_cmp",
  "neon_cmovcc",
  "neon_cvt",
  "neon_shuffle",
  "neon_shift",
  "neon_pairwise",
  "neon_narrow",
];

const REFUSAL_CODE = "opcode-not-allowed";

/** Checks whether an instruction touches any forbidden register such as `x18`. */
function touchesForbiddenReg(insn: PolicyInsn, forbidden: readonly string[]): string | null {
  if (insn.dstReg !== null) {
    const canon = arm64NormalizeReg(insn.dstReg);
    if (forbidden.indexOf(canon) >= 0) return canon;
  }
  if (insn.srcReg !== null) {
    const canon = arm64NormalizeReg(insn.srcReg);
    if (forbidden.indexOf(canon) >= 0) return canon;
  }
  for (let i = 0; i < insn.readsRegs.length; i++) {
    const canon = arm64NormalizeReg(insn.readsRegs[i] as string);
    if (forbidden.indexOf(canon) >= 0) return canon;
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const canon = arm64NormalizeReg(insn.writesRegs[i] as string);
    if (forbidden.indexOf(canon) >= 0) return canon;
  }
  return null;
}

function baseArm64ProfileById(baseId: string): Arm64LeafProfile | null {
  if (baseId === LEAF_ARM64_PROFILE.id) return LEAF_ARM64_PROFILE;
  if (baseId === FUNC_ARM64_V2_PROFILE.id) return FUNC_ARM64_V2_PROFILE;
  if (baseId === STREAM_ARM64_PROFILE.id) return STREAM_ARM64_PROFILE;
  if (baseId === NEON_ARM64_PROFILE.id) return NEON_ARM64_PROFILE;
  if (baseId === NEON_ARM64_V2_PROFILE.id) return NEON_ARM64_V2_PROFILE;
  if (baseId === MODULE_ARM64_PROFILE.id) return MODULE_ARM64_PROFILE;
  return null;
}

function arm64FormTableVerdict(profileId: string, insn: PolicyInsn): PolicyVerdict {
  const parsed = parseProfileSpec(profileId);
  if (parsed === null || parsed.arch !== "linux-aarch64" || baseArm64ProfileById(parsed.base) === null) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `unknown AArch64 ISA profile "${profileId}"`,
    };
  }
  const forbidden = touchesForbiddenReg(insn, ARM64_FORBIDDEN_REGS);
  if (forbidden !== null) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} references forbidden platform register ${forbidden}`,
    };
  }
  if (insn.opClass === "syscall") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `svc: raw system calls are not part of the ${profileId} profile`,
    };
  }
  if (insn.opClass === "adr") {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName}: PC-relative address formation is not allowed in ${profileId}`,
    };
  }
  if (insn.opClass === "ret") {
    const named = insn.srcReg !== null && insn.srcReg !== "" ? insn.srcReg : (insn.readsRegs[0] ?? "x30");
    if (arm64NormalizeReg(named) !== "x30") {
      return {
        ok: false,
        code: REFUSAL_CODE,
        message: `ret ${named}: only ret via x30 is allowed in ${profileId}`,
      };
    }
  }
  const entry = lookupArm64FormPolicy(insn);
  if (entry === null || entry.verifyProfileMin === null) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} is not part of the ${profileId} allowlist`,
      requiredProfile: null,
    };
  }
  if (!formAdmittedByProfile(profileId, entry)) {
    const reqSpec = requiredProfileSpecForForm(entry);
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `${insn.opName} is not part of the ${profileId} allowlist (requires ${reqSpec ?? entry.verifyProfileMin})`,
      requiredProfile: reqSpec,
    };
  }
  return { ok: true };
}

/**
 * The `zerolang-leaf-arm64-v1` allowlist policy: baseline A64 scalar leaves up to 256 B.
 */
export function arm64LeafProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return arm64FormTableVerdict("zerolang-leaf-arm64-v1", insn);
}

/**
 * The `zerolang-func-arm64-v2` allowlist policy: baseline A64 scalar plus carry arithmetic
 * (`adc`, `adcs`, `sbc`, `sbcs`, `ngc`, `ngcs`) for functions up to 4096 B.
 */
export function arm64FuncV2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return arm64FormTableVerdict("zerolang-func-arm64-v2", insn);
}

/**
 * The `zerolang-stream-arm64-v1` allowlist policy: `zerolang-func-arm64-v2` scalar A64
 * functions with 64 KiB verified streaming spans and 1 KiB local stack frames.
 */
export function arm64StreamProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return arm64FormTableVerdict("zerolang-stream-arm64-v1", insn);
}

/**
 * The `zerolang-neon-arm64-v1` allowlist policy: baseline A64 scalar plus Advanced SIMD
 * (NEON) and scalar floating-point instructions for bundles up to 4096 B.
 */
export function arm64NeonProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return arm64FormTableVerdict("zerolang-neon-arm64-v1", insn);
}

export function arm64NeonV2ProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return arm64FormTableVerdict("zerolang-neon-arm64-v2", insn);
}

export function arm64ModuleProfileVerdict(insn: PolicyInsn): PolicyVerdict {
  return arm64FormTableVerdict("zerolang-module-arm64-v1", insn);
}

export function arm64ProfileById(profileId: string): Arm64LeafProfile | null {
  const parsed = parseProfileSpec(profileId);
  if (parsed === null || parsed.arch !== "linux-aarch64") return null;
  const base = baseArm64ProfileById(parsed.base);
  if (base === null) return null;
  if (parsed.features.length === 0) return base;
  return {
    ...base,
    id: parsed.canonicalId,
    abi: parsed.canonicalId,
    allowedSideEffects: sideEffectsForProfileFeatures(base.allowedSideEffects, parsed.features),
  };
}

export function arm64ProfileVerdictFor(profileId: string, insn: PolicyInsn): PolicyVerdict {
  const parsed = parseProfileSpec(profileId);
  if (parsed === null || parsed.arch !== "linux-aarch64" || baseArm64ProfileById(parsed.base) === null) {
    return {
      ok: false,
      code: REFUSAL_CODE,
      message: `unknown AArch64 ISA profile "${profileId}"`,
    };
  }
  return arm64FormTableVerdict(parsed.features.length === 0 ? profileId : parsed.canonicalId, insn);
}
