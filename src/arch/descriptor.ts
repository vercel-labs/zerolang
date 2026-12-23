/**
 * Closed Linux target architecture descriptor.
 *
 * Every target-dependent fact lives in `ArchDescriptor` as plain data with no function
 * fields. Target behavior is selected by static dispatch on `arch.id` so `scriptc --strict`
 * compiles every call directly with zero dynamic-tier fallback.
 *
 * This module imports no decoder, oracle, or verifier so non-decoding tools (`lint/offsets`,
 * `host/*`, `templates`, `project`) can read target metadata without pulling in a decoder.
 */
import type { OperandWidth } from "./insn.ts";

/** Closed set of supported Linux targets. */
export type ArchId = "linux-x86_64" | "linux-aarch64";
export type LeafTarget = ArchId | "darwin-aarch64";

/** One raw syscall byte sequence scanned by the whole-image ELF policy. */
export type SyscallPattern = {
  encoding: "syscall" | "sysenter" | "svc" | "hvc" | "smc";
  bytes: readonly number[];
  bytesHex: string;
  /** Byte stride between candidate offsets: 1 for variable-length x86-64, 4 for AArch64. */
  stride: number;
  /** True when permitted in the pinned envelope and audited catalog syscall primitives. */
  auditable: boolean;
};

/** Closed plain-data description of one Linux target architecture. */
export type ArchDescriptor = {
  id: ArchId;
  archName: string;
  os: "linux";
  codeBinFile: string;
  codeHexFile: string;
  /** The bundle-relative convention card, inside this architecture's folder. */
  conventionMd: string;
  /** The bundle-relative proof card, inside this architecture's folder. */
  proofCardMd: string;
  /** The bundle-relative read-only data, inside this architecture's folder, when a routine has any. */
  rodataBin: string;
  rodataHex: string;
  elfMachine: number;
  elfClass: number;
  elfData: number;
  pageBytes: number;
  imageBase: number;
  envelopeVa: number;
  leafVa: number;
  envelopeHex: string;
  envelopeSha256: string;
  trapPattern: readonly number[];
  trapPatternHex: string;
  insnAlign: number;
  minInsnBytes: number;
  maxInsnBytes: number;
  loopAlignBytes: number;
  gprCount: number;
  gpr64: readonly string[];
  gpr32: readonly string[];
  gpr16: readonly string[];
  gpr8: readonly string[];
  gpr8NoRex: readonly string[];
  vectorRegs: readonly string[];
  vectorRegsExt: readonly string[];
  vectorRegs256: readonly string[];
  vectorRegs512: readonly string[];
  maskRegs: readonly string[];
  calleeSaved: readonly string[];
  /** Lower 64 bits of each callee-saved vector register (`d8`-`d15` for AAPCS64), or none. */
  calleeSavedSimd: readonly string[];
  callerSaved: readonly string[];
  loopRankRegs: readonly string[];
  stackReg: string;
  inputPointerReg: string;
  inputLengthReg: string;
  resultReg: string;
  syscallClobbers: readonly string[];
  redZoneBytes: number;
  stackAlignBytes: number;
  slotBytes: number;
  /** Bytes pushed onto the stack by a direct call instruction (8 on x86-64, 0 on link-register ISAs). */
  callReturnPushBytes: number;
  hasHighByteRegs: boolean;
  oracleName: string;
  syscallPatterns: readonly SyscallPattern[];
  hwDebugSlots: number;
  traceRegisters: readonly string[];
  guestHelperName: string;
};

const X64_REG8: readonly string[] = [
  "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];

const X64_REG8_NO_REX: readonly string[] = [
  "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];

const X64_REG16: readonly string[] = [
  "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
  "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];

const X64_REG32: readonly string[] = [
  "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
  "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
];

const X64_REG64: readonly string[] = [
  "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

const X64_REG_XMM: readonly string[] = [
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
  "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];

const X64_REG_XMM_EXT: readonly string[] = [
  "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23",
  "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31",
];

const X64_REG_YMM: readonly string[] = [
  "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
  "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
  "ymm16", "ymm17", "ymm18", "ymm19", "ymm20", "ymm21", "ymm22", "ymm23",
  "ymm24", "ymm25", "ymm26", "ymm27", "ymm28", "ymm29", "ymm30", "ymm31",
];

const X64_REG_ZMM: readonly string[] = [
  "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
  "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
  "zmm16", "zmm17", "zmm18", "zmm19", "zmm20", "zmm21", "zmm22", "zmm23",
  "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30", "zmm31",
];

const X64_REG_K: readonly string[] = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"];

const X64_CALLEE_SAVED: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
/** The System V ABI keeps no vector register across a call, so x86-64 has no callee-saved SIMD. */
const X64_CALLEE_SAVED_SIMD: readonly string[] = [];

const X64_CALLER_SAVED: readonly string[] = [
  "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
];

const X64_LOOP_RANK_REGS: readonly string[] = [
  "rax", "rcx", "rdx", "rbx", "rbp", "rsi",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

const X64_ENVELOPE_HEX: string =
  "31c0" +
  "31ff" +
  "be00204000" +
  "ba00100000" +
  "0f05" +
  "4889c6" +
  "4885c0" +
  "7902" +
  "31f6" +
  "bf00204000" +
  "e8dc000000" +
  "4889c3" +
  "4531c0" +
  "4885db" +
  "7909" +
  "48f7db" +
  "41b801000000" +
  "bf00384000" +
  "c6070a" +
  "4989fa" +
  "41b90a000000" +
  "4889d8" +
  "31d2" +
  "49f7f1" +
  "80c230" +
  "48ffcf" +
  "8817" +
  "4889c3" +
  "4885db" +
  "75e8" +
  "4585c0" +
  "7406" +
  "48ffcf" +
  "c6072d" +
  "4889fe" +
  "4c89d2" +
  "4829fa" +
  "48ffc2" +
  "bf01000000" +
  "b801000000" +
  "0f05" +
  "31ff" +
  "b8e7000000" +
  "0f05";

const X64_ENVELOPE_SHA256: string =
  "sha256:8079c1c657fa297ce90e63450788216043a2fa1dbe750676be94118099599355";

const X64_SYSCALL_PATTERNS: readonly SyscallPattern[] = [
  { encoding: "syscall", bytes: [0x0f, 0x05], bytesHex: "0f 05", stride: 1, auditable: true },
  { encoding: "sysenter", bytes: [0x0f, 0x34], bytesHex: "0f 34", stride: 1, auditable: false },
];

const X64_TRACE_REGISTERS: readonly string[] = [
  "rax", "rdi", "rsi", "rcx", "rdx", "r8", "r9", "r10", "r11", "rflags",
];

export const X86_64_ARCH: ArchDescriptor = {
  id: "linux-x86_64",
  archName: "x86_64",
  os: "linux",
  codeBinFile: "x86_64/code.bin",
  codeHexFile: "x86_64/code.hex",
  conventionMd: "x86_64/convention.md",
  proofCardMd: "x86_64/proof-card.md",
  rodataBin: "x86_64/rodata.bin",
  rodataHex: "x86_64/rodata.hex",
  elfMachine: 62,
  elfClass: 2,
  elfData: 1,
  pageBytes: 0x1000,
  imageBase: 0x400000,
  envelopeVa: 0x401000,
  leafVa: 0x401100,
  envelopeHex: X64_ENVELOPE_HEX,
  envelopeSha256: X64_ENVELOPE_SHA256,
  trapPattern: [0xcc],
  trapPatternHex: "cc",
  insnAlign: 1,
  minInsnBytes: 1,
  maxInsnBytes: 15,
  loopAlignBytes: 16,
  gprCount: 16,
  gpr64: X64_REG64,
  gpr32: X64_REG32,
  gpr16: X64_REG16,
  gpr8: X64_REG8,
  gpr8NoRex: X64_REG8_NO_REX,
  vectorRegs: X64_REG_XMM,
  vectorRegsExt: X64_REG_XMM_EXT,
  vectorRegs256: X64_REG_YMM,
  vectorRegs512: X64_REG_ZMM,
  maskRegs: X64_REG_K,
  calleeSaved: X64_CALLEE_SAVED,
  calleeSavedSimd: X64_CALLEE_SAVED_SIMD,
  callerSaved: X64_CALLER_SAVED,
  loopRankRegs: X64_LOOP_RANK_REGS,
  stackReg: "rsp",
  inputPointerReg: "rdi",
  inputLengthReg: "rsi",
  resultReg: "rax",
  syscallClobbers: ["rcx", "r11"],
  redZoneBytes: 128,
  stackAlignBytes: 16,
  slotBytes: 8,
  callReturnPushBytes: 8,
  hasHighByteRegs: true,
  oracleName: "builtin-x64",
  syscallPatterns: X64_SYSCALL_PATTERNS,
  hwDebugSlots: 4,
  traceRegisters: X64_TRACE_REGISTERS,
  guestHelperName: "guest-exec",
};

const ARM64_DESC_REG64: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

const ARM64_DESC_REG32: readonly string[] = [
  "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7",
  "w8", "w9", "w10", "w11", "w12", "w13", "w14", "w15",
  "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23",
  "w24", "w25", "w26", "w27", "w28", "w29", "w30", "wsp",
];

const ARM64_DESC_VEC: readonly string[] = [
  "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
  "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
  "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
];

const ARM64_DESC_CALLEE_SAVED: readonly string[] = [
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
];

/** AAPCS64 keeps the low 64 bits (`d8`-`d15`) of `v8`-`v15` across a call. */
export const ARM64_DESC_CALLEE_SAVED_SIMD: readonly string[] = [
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
];

const ARM64_DESC_CALLER_SAVED: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17",
];

const ARM64_DESC_LOOP_RANK_REGS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x19", "x20", "x21", "x22", "x23", "x24",
  "x25", "x26", "x27", "x28", "x29",
];

const ARM64_SYSCALL_PATTERNS: readonly SyscallPattern[] = [
  { encoding: "svc", bytes: [0x01, 0x00, 0x00, 0xd4], bytesHex: "01 00 00 d4", stride: 4, auditable: true },
];

const ARM64_TRACE_REGISTERS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x29", "x30", "sp", "pstate",
];

const ARM64_PIE_ENVELOPE_HEX: string =
  "000080d2" +
  "e17f0010" +
  "020082d2" +
  "e80780d2" +
  "010000d4" +
  "e10300aa" +
  "1f0000f1" +
  "4a000054" +
  "010080d2" +
  "e07e0010" +
  "36000094" +
  "f30300aa" +
  "140080d2" +
  "7f0200f1" +
  "6a000054" +
  "f30313cb" +
  "340080d2" +
  "f53d0110" +
  "49018052" +
  "a9020039" +
  "f60315aa" +
  "4a0180d2" +
  "6b0aca9a" +
  "6ccd0a9b" +
  "8cc10011" +
  "acfe1f38" +
  "f3030baa" +
  "73ffffb5" +
  "740000b4" +
  "a9058052" +
  "a9fe1f38" +
  "200080d2" +
  "e10315aa" +
  "c20215cb" +
  "42040091" +
  "080880d2" +
  "010000d4" +
  "000080d2" +
  "c80b80d2" +
  "010000d4";

const ARM64_PIE_ENVELOPE_SHA256: string =
  "sha256:e76527c1bb72db9448642ab89df7b3f516b2cbaad786cc0549ee54de0e4a4e1b";

export const AARCH64_ARCH: ArchDescriptor = {
  id: "linux-aarch64",
  archName: "aarch64",
  os: "linux",
  codeBinFile: "aarch64/code.bin",
  codeHexFile: "aarch64/code.hex",
  conventionMd: "aarch64/convention.md",
  proofCardMd: "aarch64/proof-card.md",
  rodataBin: "aarch64/rodata.bin",
  rodataHex: "aarch64/rodata.hex",
  elfMachine: 183,
  elfClass: 2,
  elfData: 1,
  pageBytes: 0x1000,
  imageBase: 0x400000,
  envelopeVa: 0x401000,
  leafVa: 0x401100,
  envelopeHex: ARM64_PIE_ENVELOPE_HEX,
  envelopeSha256: ARM64_PIE_ENVELOPE_SHA256,
  trapPattern: [0x00, 0x00, 0x20, 0xd4],
  trapPatternHex: "00 00 20 d4",
  insnAlign: 4,
  minInsnBytes: 4,
  maxInsnBytes: 4,
  loopAlignBytes: 16,
  gprCount: 32,
  gpr64: ARM64_DESC_REG64,
  gpr32: ARM64_DESC_REG32,
  gpr16: [],
  gpr8: [],
  gpr8NoRex: [],
  vectorRegs: ARM64_DESC_VEC,
  vectorRegsExt: [],
  vectorRegs256: [],
  vectorRegs512: [],
  maskRegs: [],
  calleeSaved: ARM64_DESC_CALLEE_SAVED,
  calleeSavedSimd: ARM64_DESC_CALLEE_SAVED_SIMD,
  callerSaved: ARM64_DESC_CALLER_SAVED,
  loopRankRegs: ARM64_DESC_LOOP_RANK_REGS,
  stackReg: "sp",
  inputPointerReg: "x0",
  inputLengthReg: "x1",
  resultReg: "x0",
  syscallClobbers: [],
  redZoneBytes: 0,
  stackAlignBytes: 16,
  slotBytes: 8,
  callReturnPushBytes: 0,
  hasHighByteRegs: false,
  oracleName: "builtin-arm64",
  syscallPatterns: ARM64_SYSCALL_PATTERNS,
  hwDebugSlots: 4,
  traceRegisters: ARM64_TRACE_REGISTERS,
  guestHelperName: "guest-exec",
};

export const DEFAULT_ARCH_ID: ArchId = "linux-x86_64";
export const DEFAULT_ARCH: ArchDescriptor = X86_64_ARCH;
export const SUPPORTED_ARCHS: readonly ArchId[] = ["linux-x86_64", "linux-aarch64"];

export function isArm64Target(target: string | null): target is "linux-aarch64" | "darwin-aarch64" {
  return target === "linux-aarch64" || target === "darwin-aarch64";
}

export function isLeafTarget(target: string): target is LeafTarget {
  return target === "linux-x86_64" || isArm64Target(target);
}

/** Share A64 instruction semantics without enabling Linux image or guest handling on Darwin. */
export function archForLeaf(target: LeafTarget): ArchDescriptor {
  const arch = target === "darwin-aarch64" ? AARCH64_ARCH : archById(target);
  if (arch === null) throw new Error("unsupported leaf target: " + target);
  return arch;
}

/** Projects share instruction decoding and trap padding, never OS loaders. */
export function projectArch(target: string): ArchDescriptor | null {
  return isLeafTarget(target) ? archForLeaf(target) : null;
}

export function isSupportedArch(target: string): target is ArchId {
  return target === "linux-x86_64" || target === "linux-aarch64";
}

export function archById(target: string): ArchDescriptor | null {
  if (target === "linux-x86_64") {
    return X86_64_ARCH;
  }
  if (target === "linux-aarch64") {
    return AARCH64_ARCH;
  }
  return null;
}

export function resolveArch(target: string | null | undefined): ArchDescriptor | null {
  if (target === null || target === undefined || target === "") {
    return DEFAULT_ARCH;
  }
  return archById(target);
}

/** The trap-padding byte expected at relative byte offset `offset`. */
export function trapByteAt(arch: ArchDescriptor, offset: number): number {
  const len = arch.trapPattern.length;
  return arch.trapPattern[offset % len] as number;
}

/** Writes `count` bytes of trap padding starting at `start` in `target`. */
export function fillTrapPadding(arch: ArchDescriptor, target: number[], start: number, count: number): void {
  for (let i = 0; i < count; i++) {
    target[start + i] = trapByteAt(arch, i);
  }
}

/**
 * Returns the first offset in `[start, end)` whose byte does not match the architecture's
 * trap pattern (measured from `start`), or `-1` when every byte matches.
 */
export function firstNonTrapOffset(
  arch: ArchDescriptor,
  bytes: readonly number[],
  start: number,
  end: number,
): number {
  for (let i = start; i < end; i++) {
    if ((bytes[i] as number) !== trapByteAt(arch, i - start)) {
      return i;
    }
  }
  return -1;
}

/** O(1) lookup from any x86-64 GPR spelling to its index 0..15. */
const X64_GPR_INDEX_MAP: Map<string, number> = new Map<string, number>();
for (let i = 0; i < 16; i++) {
  X64_GPR_INDEX_MAP.set(X64_REG64[i] as string, i);
  X64_GPR_INDEX_MAP.set(X64_REG32[i] as string, i);
  X64_GPR_INDEX_MAP.set(X64_REG16[i] as string, i);
  X64_GPR_INDEX_MAP.set(X64_REG8[i] as string, i);
}
X64_GPR_INDEX_MAP.set("ah", 0);
X64_GPR_INDEX_MAP.set("ch", 1);
X64_GPR_INDEX_MAP.set("dh", 2);
X64_GPR_INDEX_MAP.set("bh", 3);

/** O(1) lookup from any AArch64 GPR spelling to its index 0..31 (`x0..x30`, `sp`). */
const ARM64_GPR_INDEX_MAP: Map<string, number> = new Map<string, number>();
const ARM64_VEC_INDEX_MAP: Map<string, number> = new Map<string, number>();
const ARM64_REG_WIDTH_MAP: Map<string, OperandWidth> = new Map<string, OperandWidth>();
for (let i = 0; i < 32; i++) {
  const xName = ARM64_DESC_REG64[i] as string;
  const wName = ARM64_DESC_REG32[i] as string;
  ARM64_GPR_INDEX_MAP.set(xName, i);
  ARM64_GPR_INDEX_MAP.set(wName, i);
  ARM64_REG_WIDTH_MAP.set(xName, 64);
  ARM64_REG_WIDTH_MAP.set(wName, 32);

  const vName = ARM64_DESC_VEC[i] as string;
  const qName = "q" + String(i);
  const dName = "d" + String(i);
  const sName = "s" + String(i);
  const hName = "h" + String(i);
  const bName = "b" + String(i);
  ARM64_VEC_INDEX_MAP.set(vName, i);
  ARM64_VEC_INDEX_MAP.set(qName, i);
  ARM64_VEC_INDEX_MAP.set(dName, i);
  ARM64_VEC_INDEX_MAP.set(sName, i);
  ARM64_VEC_INDEX_MAP.set(hName, i);
  ARM64_VEC_INDEX_MAP.set(bName, i);
  ARM64_REG_WIDTH_MAP.set(vName, 128);
  ARM64_REG_WIDTH_MAP.set(qName, 128);
  ARM64_REG_WIDTH_MAP.set(dName, 64);
  ARM64_REG_WIDTH_MAP.set(sName, 32);
  ARM64_REG_WIDTH_MAP.set(hName, 16);
  ARM64_REG_WIDTH_MAP.set(bName, 8);
}
ARM64_REG_WIDTH_MAP.set("xzr", 64);
ARM64_REG_WIDTH_MAP.set("wzr", 32);

/** The integer index of a general-purpose register at any width, or -1 for non-GPRs. */
export function archGprIndex(arch: ArchDescriptor, name: string): number {
  if (arch.id === "linux-x86_64") {
    const idx = X64_GPR_INDEX_MAP.get(name);
    return idx === undefined ? -1 : idx;
  }
  if (arch.id === "linux-aarch64") {
    const idx = ARM64_GPR_INDEX_MAP.get(name);
    return idx === undefined ? -1 : idx;
  }
  return -1;
}

/** The canonical 64-bit name of a general-purpose register index. */
export function archRegName64(arch: ArchDescriptor, index: number): string {
  return arch.gpr64[index] as string;
}

/** Maps any width-specific register name to its canonical name (`wN` -> `xN`, `dN` -> `vN`). */
export function archNormalizeReg(arch: ArchDescriptor, name: string): string {
  if (arch.id === "linux-aarch64") {
    if (name === "wzr" || name === "xzr") {
      return "xzr";
    }
    const gpr = ARM64_GPR_INDEX_MAP.get(name);
    if (gpr !== undefined) {
      return ARM64_DESC_REG64[gpr] as string;
    }
    const vec = ARM64_VEC_INDEX_MAP.get(name);
    if (vec !== undefined) {
      return ARM64_DESC_VEC[vec] as string;
    }
    return name;
  }
  const idx = archGprIndex(arch, name);
  return idx < 0 ? name : (arch.gpr64[idx] as string);
}

/** Bit width of any register spelling belonging to `arch`. */
export function archWidthOfReg(arch: ArchDescriptor, name: string): OperandWidth {
  if (arch.id === "linux-x86_64") {
    if (name === "ah" || name === "ch" || name === "dh" || name === "bh") {
      return 8;
    }
    for (let i = 0; i < 16; i++) {
      if (name === X64_REG64[i]) return 64;
      if (name === X64_REG32[i]) return 32;
      if (name === X64_REG16[i]) return 16;
      if (name === X64_REG8[i]) return 8;
      if (name === X64_REG_XMM[i] || name === X64_REG_XMM_EXT[i]) return 128;
    }
    for (let i = 0; i < 32; i++) {
      if (name === X64_REG_YMM[i]) return 256;
      if (name === X64_REG_ZMM[i]) return 512;
    }
    for (let i = 0; i < X64_REG_K.length; i++) {
      if (name === X64_REG_K[i]) return 64;
    }
    return 64;
  }
  if (arch.id === "linux-aarch64") {
    const width = ARM64_REG_WIDTH_MAP.get(name);
    return width === undefined ? 64 : width;
  }
  return 64;
}
