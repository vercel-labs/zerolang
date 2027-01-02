/**
 * Closed AArch64 (`linux-aarch64`) side-channel lookup tables for `aarch64-dit-v1`
 * (ARMv8.4-A FEAT_DIT data-independent timing model):
 *   1. Instruction latency table (`ARM64_LATENCY_TABLE`)
 *   2. Exact NZCV condition-code flag read masks (`arm64ConditionFlagsMask`)
 *
 * Every unknown or unclassified instruction fails closed. Canonical SHA-256 digests are
 * bound into proof receipts.
 */
import { createHash } from "node:crypto";
import type { LatencyVerdict } from "./types.ts";

export type Arm64CtModelId = "aarch64-dit-v1" | "aarch64-dit-v2";

export const ARM64_DIT_V2_LIST_REVISION: string = "2026-09";
export const ARM64_DIT_V2_SOURCE: string =
  "Arm A-profile Architecture Registers DDI 0601 FEAT_DIT (rev 2026-09)";

/** Bit indices for AArch64 PSTATE condition flags: N=0, Z=1, C=2, V=3. */
export const ARM64_FLAG_N = 0;
export const ARM64_FLAG_Z = 1;
export const ARM64_FLAG_C = 2;
export const ARM64_FLAG_V = 3;
export const ARM64_FLAG_COUNT = 4;

export const ARM64_FLAG_MASK_N = 1 << ARM64_FLAG_N;
export const ARM64_FLAG_MASK_Z = 1 << ARM64_FLAG_Z;
export const ARM64_FLAG_MASK_C = 1 << ARM64_FLAG_C;
export const ARM64_FLAG_MASK_V = 1 << ARM64_FLAG_V;
export const ARM64_FLAG_MASK_ALL = ARM64_FLAG_MASK_N | ARM64_FLAG_MASK_Z | ARM64_FLAG_MASK_C | ARM64_FLAG_MASK_V;

export const ARM64_FLAG_NAMES: readonly string[] = ["n", "z", "c", "v"];

export function arm64ConditionFlagsMask(cond: string | null): number {
  if (cond === null) return ARM64_FLAG_MASK_ALL;
  switch (cond.toLowerCase()) {
    case "eq":
    case "ne":
      return ARM64_FLAG_MASK_Z;
    case "cs":
    case "hs":
    case "cc":
    case "lo":
      return ARM64_FLAG_MASK_C;
    case "mi":
    case "pl":
      return ARM64_FLAG_MASK_N;
    case "vs":
    case "vc":
      return ARM64_FLAG_MASK_V;
    case "hi":
    case "ls":
      return ARM64_FLAG_MASK_C | ARM64_FLAG_MASK_Z;
    case "ge":
    case "lt":
      return ARM64_FLAG_MASK_N | ARM64_FLAG_MASK_V;
    case "gt":
    case "le":
      return ARM64_FLAG_MASK_Z | ARM64_FLAG_MASK_N | ARM64_FLAG_MASK_V;
    case "al":
    case "nv":
      return 0;
    default:
      return ARM64_FLAG_MASK_ALL;
  }
}

export type Arm64LatencyRow = {
  opName: string;
  dit: LatencyVerdict;
};

/**
 * Closed AArch64 instruction latency table under ARMv8.4-A FEAT_DIT (`aarch64-dit-v1`).
 * `udiv`, `sdiv`, `clz`, `cls`, and all floating-point instructions are `variable`
 * (refused whenever any input operand is `Secret`).
 * Variable-register shifts/rotates (`lsl`, `lsr`, `asr`, `ror` without an immediate count)
 * are `fixed_public_ctrl` (shift-count register must be `Public`).
 */
export const ARM64_LATENCY_TABLE: readonly Arm64LatencyRow[] = [
  // Scalar moves, immediates, extensions, loads, stores
  { opName: "mov", dit: "fixed_all" },
  { opName: "movz", dit: "fixed_all" },
  { opName: "movn", dit: "fixed_all" },
  { opName: "movk", dit: "fixed_all" },
  { opName: "uxtb", dit: "fixed_all" },
  { opName: "uxth", dit: "fixed_all" },
  { opName: "sxtb", dit: "fixed_all" },
  { opName: "sxth", dit: "fixed_all" },
  { opName: "sxtw", dit: "fixed_all" },
  { opName: "ldr", dit: "fixed_all" },
  { opName: "ldrb", dit: "fixed_all" },
  { opName: "ldrh", dit: "fixed_all" },
  { opName: "ldrsb", dit: "fixed_all" },
  { opName: "ldrsh", dit: "fixed_all" },
  { opName: "ldrsw", dit: "fixed_all" },
  { opName: "ldur", dit: "fixed_all" },
  { opName: "ldurb", dit: "fixed_all" },
  { opName: "ldurh", dit: "fixed_all" },
  { opName: "ldursb", dit: "fixed_all" },
  { opName: "ldursh", dit: "fixed_all" },
  { opName: "ldursw", dit: "fixed_all" },
  { opName: "ldp", dit: "fixed_all" },
  { opName: "ldpsw", dit: "fixed_all" },
  { opName: "str", dit: "fixed_all" },
  { opName: "strb", dit: "fixed_all" },
  { opName: "strh", dit: "fixed_all" },
  { opName: "stur", dit: "fixed_all" },
  { opName: "sturb", dit: "fixed_all" },
  { opName: "sturh", dit: "fixed_all" },
  { opName: "stp", dit: "fixed_all" },

  // Scalar integer ALU, multiplies, bitfields, bit/byte reverse, compares, conditional select
  { opName: "add", dit: "fixed_all" },
  { opName: "adds", dit: "fixed_all" },
  { opName: "sub", dit: "fixed_all" },
  { opName: "subs", dit: "fixed_all" },
  { opName: "and", dit: "fixed_all" },
  { opName: "ands", dit: "fixed_all" },
  { opName: "bic", dit: "fixed_all" },
  { opName: "bics", dit: "fixed_all" },
  { opName: "orr", dit: "fixed_all" },
  { opName: "orn", dit: "fixed_all" },
  { opName: "eor", dit: "fixed_all" },
  { opName: "eon", dit: "fixed_all" },
  { opName: "neg", dit: "fixed_all" },
  { opName: "negs", dit: "fixed_all" },
  { opName: "mvn", dit: "fixed_all" },
  { opName: "mul", dit: "fixed_all" },
  { opName: "madd", dit: "fixed_all" },
  { opName: "msub", dit: "fixed_all" },
  { opName: "mneg", dit: "fixed_all" },
  { opName: "smaddl", dit: "fixed_all" },
  { opName: "smsubl", dit: "fixed_all" },
  { opName: "smull", dit: "fixed_all" },
  { opName: "smnegl", dit: "fixed_all" },
  { opName: "smulh", dit: "fixed_all" },
  { opName: "umaddl", dit: "fixed_all" },
  { opName: "umsubl", dit: "fixed_all" },
  { opName: "umull", dit: "fixed_all" },
  { opName: "umnegl", dit: "fixed_all" },
  { opName: "umulh", dit: "fixed_all" },
  { opName: "bfi", dit: "fixed_all" },
  { opName: "bfxil", dit: "fixed_all" },
  { opName: "bfc", dit: "fixed_all" },
  { opName: "ubfx", dit: "fixed_all" },
  { opName: "sbfx", dit: "fixed_all" },
  { opName: "ubfiz", dit: "fixed_all" },
  { opName: "sbfiz", dit: "fixed_all" },
  { opName: "extr", dit: "fixed_all" },
  { opName: "rbit", dit: "fixed_all" },
  { opName: "rev", dit: "fixed_all" },
  { opName: "rev16", dit: "fixed_all" },
  { opName: "rev32", dit: "fixed_all" },
  { opName: "cmp", dit: "fixed_all" },
  { opName: "cmn", dit: "fixed_all" },
  { opName: "ccmp", dit: "fixed_all" },
  { opName: "ccmn", dit: "fixed_all" },
  { opName: "tst", dit: "fixed_all" },
  { opName: "csel", dit: "fixed_all" },
  { opName: "csinc", dit: "fixed_all" },
  { opName: "csinv", dit: "fixed_all" },
  { opName: "csneg", dit: "fixed_all" },
  { opName: "cset", dit: "fixed_all" },
  { opName: "csetm", dit: "fixed_all" },
  { opName: "cinc", dit: "fixed_all" },
  { opName: "cinv", dit: "fixed_all" },
  { opName: "cneg", dit: "fixed_all" },

  // Control flow, NOP, BTI/PAC
  { opName: "b", dit: "fixed_all" },
  { opName: "b.cc", dit: "fixed_all" },
  { opName: "b.eq", dit: "fixed_all" },
  { opName: "b.ne", dit: "fixed_all" },
  { opName: "b.cs", dit: "fixed_all" },
  { opName: "b.hs", dit: "fixed_all" },
  { opName: "b.lo", dit: "fixed_all" },
  { opName: "b.mi", dit: "fixed_all" },
  { opName: "b.pl", dit: "fixed_all" },
  { opName: "b.vs", dit: "fixed_all" },
  { opName: "b.vc", dit: "fixed_all" },
  { opName: "b.hi", dit: "fixed_all" },
  { opName: "b.ls", dit: "fixed_all" },
  { opName: "b.ge", dit: "fixed_all" },
  { opName: "b.lt", dit: "fixed_all" },
  { opName: "b.gt", dit: "fixed_all" },
  { opName: "b.le", dit: "fixed_all" },
  { opName: "b.al", dit: "fixed_all" },
  { opName: "b.nv", dit: "fixed_all" },
  { opName: "cbz", dit: "fixed_all" },
  { opName: "cbnz", dit: "fixed_all" },
  { opName: "tbz", dit: "fixed_all" },
  { opName: "tbnz", dit: "fixed_all" },
  { opName: "ret", dit: "fixed_all" },
  { opName: "nop", dit: "fixed_all" },
  { opName: "bti", dit: "fixed_all" },
  { opName: "paciasp", dit: "fixed_all" },
  { opName: "autiasp", dit: "fixed_all" },
  { opName: "pacibsp", dit: "fixed_all" },
  { opName: "autibsp", dit: "fixed_all" },
  { opName: "xpaclri", dit: "fixed_all" },
  { opName: "retaa", dit: "fixed_all" },
  { opName: "retab", dit: "fixed_all" },

  // Shifts and rotates (immediate count is fixed_all; register count checks count Public)
  { opName: "lsl", dit: "fixed_public_ctrl" },
  { opName: "lsr", dit: "fixed_public_ctrl" },
  { opName: "asr", dit: "fixed_public_ctrl" },
  { opName: "ror", dit: "fixed_public_ctrl" },

  // Variable-latency integer ops
  { opName: "udiv", dit: "variable" },
  { opName: "sdiv", dit: "variable" },
  { opName: "clz", dit: "variable" },
  { opName: "cls", dit: "variable" },

  // Integer NEON ops
  { opName: "fmov", dit: "fixed_all" },
  { opName: "movi", dit: "fixed_all" },
  { opName: "mvni", dit: "fixed_all" },
  { opName: "umov", dit: "fixed_all" },
  { opName: "smov", dit: "fixed_all" },
  { opName: "mla", dit: "fixed_all" },
  { opName: "mls", dit: "fixed_all" },
  { opName: "abs", dit: "fixed_all" },
  { opName: "cnt", dit: "fixed_all" },
  { opName: "sqadd", dit: "fixed_all" },
  { opName: "uqadd", dit: "fixed_all" },
  { opName: "sqsub", dit: "fixed_all" },
  { opName: "uqsub", dit: "fixed_all" },
  { opName: "smax", dit: "fixed_all" },
  { opName: "umax", dit: "fixed_all" },
  { opName: "smin", dit: "fixed_all" },
  { opName: "umin", dit: "fixed_all" },
  { opName: "sabd", dit: "fixed_all" },
  { opName: "uabd", dit: "fixed_all" },
  { opName: "addv", dit: "fixed_all" },
  { opName: "saddlv", dit: "fixed_all" },
  { opName: "uaddlv", dit: "fixed_all" },
  { opName: "saddlp", dit: "fixed_all" },
  { opName: "uaddlp", dit: "fixed_all" },
  { opName: "sadalp", dit: "fixed_all" },
  { opName: "uadalp", dit: "fixed_all" },
  { opName: "saddl", dit: "fixed_all" },
  { opName: "saddl2", dit: "fixed_all" },
  { opName: "uaddl", dit: "fixed_all" },
  { opName: "uaddl2", dit: "fixed_all" },
  { opName: "saddw", dit: "fixed_all" },
  { opName: "saddw2", dit: "fixed_all" },
  { opName: "uaddw", dit: "fixed_all" },
  { opName: "uaddw2", dit: "fixed_all" },
  { opName: "smaxv", dit: "fixed_all" },
  { opName: "umaxv", dit: "fixed_all" },
  { opName: "sminv", dit: "fixed_all" },
  { opName: "uminv", dit: "fixed_all" },
  { opName: "bsl", dit: "fixed_all" },
  { opName: "bit", dit: "fixed_all" },
  { opName: "bif", dit: "fixed_all" },
  { opName: "cmeq", dit: "fixed_all" },
  { opName: "cmgt", dit: "fixed_all" },
  { opName: "cmge", dit: "fixed_all" },
  { opName: "cmhi", dit: "fixed_all" },
  { opName: "cmhs", dit: "fixed_all" },
  { opName: "cmlt", dit: "fixed_all" },
  { opName: "cmle", dit: "fixed_all" },
  { opName: "cmtst", dit: "fixed_all" },
  { opName: "dup", dit: "fixed_all" },
  { opName: "ext", dit: "fixed_all" },
  { opName: "tbl", dit: "fixed_all" },
  { opName: "tbx", dit: "fixed_all" },
  { opName: "zip1", dit: "fixed_all" },
  { opName: "zip2", dit: "fixed_all" },
  { opName: "uzp1", dit: "fixed_all" },
  { opName: "uzp2", dit: "fixed_all" },
  { opName: "trn1", dit: "fixed_all" },
  { opName: "trn2", dit: "fixed_all" },
  { opName: "rev64", dit: "fixed_all" },
  { opName: "shl", dit: "fixed_all" },
  { opName: "sshr", dit: "fixed_all" },
  { opName: "ushr", dit: "fixed_all" },
  { opName: "sshll", dit: "fixed_all" },
  { opName: "sshll2", dit: "fixed_all" },
  { opName: "ushll", dit: "fixed_all" },
  { opName: "ushll2", dit: "fixed_all" },
  { opName: "sxtl", dit: "fixed_all" },
  { opName: "sxtl2", dit: "fixed_all" },
  { opName: "uxtl", dit: "fixed_all" },
  { opName: "uxtl2", dit: "fixed_all" },
  { opName: "shll", dit: "fixed_all" },
  { opName: "shll2", dit: "fixed_all" },

  // Floating-point ops (variable latency on subnormals, NaNs, div, sqrt)
  { opName: "fadd", dit: "variable" },
  { opName: "fsub", dit: "variable" },
  { opName: "fmul", dit: "variable" },
  { opName: "fmulx", dit: "variable" },
  { opName: "fnmul", dit: "variable" },
  { opName: "fdiv", dit: "variable" },
  { opName: "fmadd", dit: "variable" },
  { opName: "fmsub", dit: "variable" },
  { opName: "fnmadd", dit: "variable" },
  { opName: "fnmsub", dit: "variable" },
  { opName: "fmla", dit: "variable" },
  { opName: "fmls", dit: "variable" },
  { opName: "fabs", dit: "variable" },
  { opName: "fneg", dit: "variable" },
  { opName: "fsqrt", dit: "variable" },
  { opName: "fmax", dit: "variable" },
  { opName: "fmin", dit: "variable" },
  { opName: "fmaxnm", dit: "variable" },
  { opName: "fminnm", dit: "variable" },
  { opName: "fabd", dit: "variable" },
  { opName: "frecpe", dit: "variable" },
  { opName: "frecps", dit: "variable" },
  { opName: "frsqrte", dit: "variable" },
  { opName: "frsqrts", dit: "variable" },
  { opName: "fmaxv", dit: "variable" },
  { opName: "fminv", dit: "variable" },
  { opName: "fmaxnmv", dit: "variable" },
  { opName: "fminnmv", dit: "variable" },
  { opName: "frintn", dit: "variable" },
  { opName: "frintp", dit: "variable" },
  { opName: "frintm", dit: "variable" },
  { opName: "frintz", dit: "variable" },
  { opName: "frinta", dit: "variable" },
  { opName: "frintx", dit: "variable" },
  { opName: "frinti", dit: "variable" },
  { opName: "fcmp", dit: "variable" },
  { opName: "fcmpe", dit: "variable" },
  { opName: "fcmeq", dit: "variable" },
  { opName: "fcmge", dit: "variable" },
  { opName: "fcmgt", dit: "variable" },
  { opName: "fcmlt", dit: "variable" },
  { opName: "fcmle", dit: "variable" },
  { opName: "facge", dit: "variable" },
  { opName: "facgt", dit: "variable" },
  { opName: "fcsel", dit: "variable" },
  { opName: "fcvt", dit: "variable" },
  { opName: "scvtf", dit: "variable" },
  { opName: "ucvtf", dit: "variable" },
  { opName: "fcvtzs", dit: "variable" },
  { opName: "fcvtzu", dit: "variable" },
  { opName: "fcvtns", dit: "variable" },
  { opName: "fcvtnu", dit: "variable" },
  { opName: "fcvtps", dit: "variable" },
  { opName: "fcvtpu", dit: "variable" },
  { opName: "fcvtms", dit: "variable" },
  { opName: "fcvtmu", dit: "variable" },
];

/**
 * Additional and overridden AArch64 latency entries active only under `aarch64-dit-v2`
 * (Arm A-profile Architecture Registers DDI 0601 FEAT_DIT, rev 2026-09). `aarch64-dit-v1`
 * remains frozen on `ARM64_LATENCY_TABLE` alone so existing v1 digests and verdicts stay
 * byte-identical.
 */
export const ARM64_DIT_V2_EXTENSIONS: readonly Arm64LatencyRow[] = [
  // Add/subtract with carry (DDI 0601 FEAT_DIT: ADC, ADCS, SBC, SBCS; NGC/NGCS are SBC/SBCS aliases with Rn=xzr/wzr)
  { opName: "adc", dit: "fixed_all" },
  { opName: "adcs", dit: "fixed_all" },
  { opName: "sbc", dit: "fixed_all" },
  { opName: "sbcs", dit: "fixed_all" },
  { opName: "ngc", dit: "fixed_all" },
  { opName: "ngcs", dit: "fixed_all" },

  // Data-processing (1 source) bitscan (DDI 0601 FEAT_DIT rev 2026-09: CLZ, CLS).
  // Overrides frozen `aarch64-dit-v1`'s conservative `variable` entry under `aarch64-dit-v2` only.
  { opName: "clz", dit: "fixed_all" },
  { opName: "cls", dit: "fixed_all" },

  // Cryptographic AES & polynomial multiply (DDI 0601 FEAT_DIT)
  { opName: "aese", dit: "fixed_all" },
  { opName: "aesd", dit: "fixed_all" },
  { opName: "aesmc", dit: "fixed_all" },
  { opName: "aesimc", dit: "fixed_all" },
  { opName: "pmul", dit: "fixed_all" },
  { opName: "pmull", dit: "fixed_all" },
  { opName: "pmull2", dit: "fixed_all" },

  // Cryptographic SHA-1, SHA-256, SHA-512, SHA-3 (DDI 0601 FEAT_DIT)
  { opName: "sha1c", dit: "fixed_all" },
  { opName: "sha1h", dit: "fixed_all" },
  { opName: "sha1m", dit: "fixed_all" },
  { opName: "sha1p", dit: "fixed_all" },
  { opName: "sha1su0", dit: "fixed_all" },
  { opName: "sha1su1", dit: "fixed_all" },
  { opName: "sha256h", dit: "fixed_all" },
  { opName: "sha256h2", dit: "fixed_all" },
  { opName: "sha256su0", dit: "fixed_all" },
  { opName: "sha256su1", dit: "fixed_all" },
  { opName: "sha512h", dit: "fixed_all" },
  { opName: "sha512h2", dit: "fixed_all" },
  { opName: "sha512su0", dit: "fixed_all" },
  { opName: "sha512su1", dit: "fixed_all" },
  { opName: "eor3", dit: "fixed_all" },
  { opName: "bcax", dit: "fixed_all" },
  { opName: "rax1", dit: "fixed_all" },
  { opName: "xar", dit: "fixed_all" },

  // CRC32 / CRC32C (DDI 0601 FEAT_DIT: Data-processing 2-source)
  { opName: "crc32b", dit: "fixed_all" },
  { opName: "crc32h", dit: "fixed_all" },
  { opName: "crc32w", dit: "fixed_all" },
  { opName: "crc32x", dit: "fixed_all" },
  { opName: "crc32cb", dit: "fixed_all" },
  { opName: "crc32ch", dit: "fixed_all" },
  { opName: "crc32cw", dit: "fixed_all" },
  { opName: "crc32cx", dit: "fixed_all" },

  // NEON widening multiply/accumulate and ARMv8.2-A DotProd (DDI 0601 FEAT_DIT)
  { opName: "smull2", dit: "fixed_all" },
  { opName: "umull2", dit: "fixed_all" },
  { opName: "smlal", dit: "fixed_all" },
  { opName: "smlal2", dit: "fixed_all" },
  { opName: "umlal", dit: "fixed_all" },
  { opName: "umlal2", dit: "fixed_all" },
  { opName: "smlsl", dit: "fixed_all" },
  { opName: "smlsl2", dit: "fixed_all" },
  { opName: "umlsl", dit: "fixed_all" },
  { opName: "umlsl2", dit: "fixed_all" },
  { opName: "sdot", dit: "fixed_all" },
  { opName: "udot", dit: "fixed_all" },
];

function assertArm64CtModel(model: Arm64CtModelId): Arm64CtModelId {
  switch (model) {
    case "aarch64-dit-v1":
    case "aarch64-dit-v2":
      return model;
    default:
      throw new Error("unsupported AArch64 CT model: " + String(model));
  }
}

export function lookupArm64Latency(opName: string, model: Arm64CtModelId): LatencyVerdict | null {
  const armModel = assertArm64CtModel(model);
  if (armModel === "aarch64-dit-v2") {
    for (let i = 0; i < ARM64_DIT_V2_EXTENSIONS.length; i++) {
      const r = ARM64_DIT_V2_EXTENSIONS[i] as Arm64LatencyRow;
      if (r.opName === opName) return r.dit;
    }
  }
  for (let i = 0; i < ARM64_LATENCY_TABLE.length; i++) {
    const r = ARM64_LATENCY_TABLE[i] as Arm64LatencyRow;
    if (r.opName === opName) return r.dit;
  }
  return null;
}

export function assumedCpuFeatureForArm64Model(model: Arm64CtModelId): string {
  switch (assertArm64CtModel(model)) {
    case "aarch64-dit-v1":
    case "aarch64-dit-v2":
      return "aarch64_dit";
  }
}

export function ditListRevisionForArm64Model(model: Arm64CtModelId): string | null {
  switch (assertArm64CtModel(model)) {
    case "aarch64-dit-v1":
      return null;
    case "aarch64-dit-v2":
      return ARM64_DIT_V2_LIST_REVISION;
  }
}

function sha256Text(s: string): string {
  return "sha256:" + createHash("sha256").update(s, "utf8").digest("hex");
}

export function latencyTableArm64Sha256(model: Arm64CtModelId): string {
  const armModel = assertArm64CtModel(model);
  const lines: string[] = ["model:" + armModel];
  const rev = ditListRevisionForArm64Model(armModel);
  if (rev !== null) lines.push("dit_list_revision:" + rev);
  const v2Overrides = new Set<string>();
  if (armModel === "aarch64-dit-v2") {
    for (let i = 0; i < ARM64_DIT_V2_EXTENSIONS.length; i++) {
      v2Overrides.add((ARM64_DIT_V2_EXTENSIONS[i] as Arm64LatencyRow).opName);
    }
  }
  for (let i = 0; i < ARM64_LATENCY_TABLE.length; i++) {
    const r = ARM64_LATENCY_TABLE[i] as Arm64LatencyRow;
    if (v2Overrides.has(r.opName)) continue;
    lines.push(r.opName + ":" + r.dit);
  }
  if (armModel === "aarch64-dit-v2") {
    for (let i = 0; i < ARM64_DIT_V2_EXTENSIONS.length; i++) {
      const r = ARM64_DIT_V2_EXTENSIONS[i] as Arm64LatencyRow;
      lines.push(r.opName + ":" + r.dit);
    }
  }
  return sha256Text(lines.join("\n"));
}

export function transferTablesArm64Sha256(): string {
  return sha256Text(
    [
      "transfer-tables-arm64-v1",
      "lattice:public<secret",
      "gprs:x0..x30(1-lane,partial-preserve:movk/bfi/bfxil/bfc)",
      "vecs:v0..v31(2-lane:lo64+hi64,aapcs64-v8..v15-hi64-erased)",
      "flags:nzcv(exact-cond-masks,ccmp/ccmn-read-cond)",
      "self-clear:requires-no-operandModifier",
      "stack:shared-frameAccessRange",
    ].join("\n"),
  );
}
