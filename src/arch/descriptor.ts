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
export type ArchId = "linux-x86_64";

/** One raw syscall byte sequence scanned by the whole-image ELF policy. */
export type SyscallPattern = {
  encoding: "syscall" | "sysenter";
  bytes: readonly number[];
  bytesHex: string;
  /** Byte stride between candidate offsets: 1 for variable-length x86-64. */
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
  vectorRegs256: readonly string[];
  vectorRegs512: readonly string[];
  maskRegs: readonly string[];
  calleeSaved: readonly string[];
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

const X64_REG_YMM: readonly string[] = [
  "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
  "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
];

const X64_REG_ZMM: readonly string[] = [
  "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
  "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
];

const X64_REG_K: readonly string[] = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"];

const X64_CALLEE_SAVED: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];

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
  vectorRegs256: X64_REG_YMM,
  vectorRegs512: X64_REG_ZMM,
  maskRegs: X64_REG_K,
  calleeSaved: X64_CALLEE_SAVED,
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

export const DEFAULT_ARCH_ID: ArchId = "linux-x86_64";
export const DEFAULT_ARCH: ArchDescriptor = X86_64_ARCH;
export const SUPPORTED_ARCHS: readonly ArchId[] = ["linux-x86_64"];

export function isSupportedArch(target: string): target is ArchId {
  return target === "linux-x86_64";
}

export function archById(target: string): ArchDescriptor | null {
  if (target === "linux-x86_64") {
    return X86_64_ARCH;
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

/** The integer index of a general-purpose register at any width, or -1 for non-GPRs. */
export function archGprIndex(arch: ArchDescriptor, name: string): number {
  if (arch.id === "linux-x86_64") {
    const idx = X64_GPR_INDEX_MAP.get(name);
    return idx === undefined ? -1 : idx;
  }
  return -1;
}

/** The canonical 64-bit name of a general-purpose register index. */
export function archRegName64(arch: ArchDescriptor, index: number): string {
  return arch.gpr64[index] as string;
}

/** Maps any width-specific GPR name to its canonical 64-bit name. */
export function archNormalizeReg(arch: ArchDescriptor, name: string): string {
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
      if (name === X64_REG_XMM[i]) return 128;
      if (name === X64_REG_YMM[i]) return 256;
      if (name === X64_REG_ZMM[i]) return 512;
    }
    for (let i = 0; i < X64_REG_K.length; i++) {
      if (name === X64_REG_K[i]) return 64;
    }
    return 64;
  }
  return 64;
}
