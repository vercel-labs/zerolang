/**
 * The second AArch64 decoder: the verifier's independent in-process cross-check.
 *
 * `decode-arm64.ts` walks the ARMv8-A `op0` hierarchy and emits structured facts.
 * This module reads the same 4-byte little-endian words a different way: it scans a
 * flat declarative `(word & mask) === match` encoding table, decodes bitfields and
 * bitmask immediates with independent logic, and renders each word as an AArch64
 * mnemonic and textual operand string (`OracleInsn`).
 *
 * It shares no decode logic, no register tables, and no bitmask helpers with
 * `decode-arm64.ts`. Anything it does not recognize is a fail-closed failure.
 */
import { sliceHex } from "./bytes.ts";
import type { OracleDecodeFailure, OracleDecodeResult, OracleInsn } from "./oracle-x64.ts";

export type { OracleDecodeFailure, OracleDecodeResult, OracleInsn };

export const ORACLE_ARM64_NAME = "builtin-arm64";

type WordResult = { ok: true; insn: OracleInsn } | OracleDecodeFailure;

const X_SP: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

const X_ZR: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "xzr",
];

const W_SP: readonly string[] = [
  "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7",
  "w8", "w9", "w10", "w11", "w12", "w13", "w14", "w15",
  "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23",
  "w24", "w25", "w26", "w27", "w28", "w29", "w30", "wsp",
];

const W_ZR: readonly string[] = [
  "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7",
  "w8", "w9", "w10", "w11", "w12", "w13", "w14", "w15",
  "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23",
  "w24", "w25", "w26", "w27", "w28", "w29", "w30", "wzr",
];

const COND_CODE: readonly string[] = [
  "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
  "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

const SHIFT_NAMES: readonly string[] = ["lsl", "lsr", "asr", "ror"];
const EXTEND_NAMES: readonly string[] = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"];

function gpr(idx: number, wide: boolean, sp: boolean): string {
  const n = idx & 31;
  if (wide) return (sp ? X_SP[n] : X_ZR[n]) as string;
  return (sp ? W_SP[n] : W_ZR[n]) as string;
}

function fpReg(idx: number, tag: string): string {
  return tag + String(idx & 31);
}

function vecArr(idx: number, arr: string): string {
  return "v" + String(idx & 31) + "." + arr;
}

function arrName(size: number, q: number): string {
  if (size === 0) return q === 1 ? "16b" : "8b";
  if (size === 1) return q === 1 ? "8h" : "4h";
  if (size === 2) return q === 1 ? "4s" : "2s";
  return "2d";
}

function hexSigned(val: number): string {
  return val < 0 ? "-0x" + (-val).toString(16) : "0x" + val.toString(16);
}

function sext(raw: number, width: number): number {
  const signBit = 1 << (width - 1);
  return (raw & signBit) !== 0 ? raw - (1 << width) : raw;
}

function failAt(bytes: readonly number[], offset: number, message: string): OracleDecodeFailure {
  return { ok: false, offset, bytesHex: sliceHex(bytes, offset, offset + 4), message };
}

function okInsn(bytes: readonly number[], offset: number, mnemonic: string, operands: string): WordResult {
  return {
    ok: true,
    insn: {
      offset,
      length: 4,
      bytesHex: sliceHex(bytes, offset, offset + 4),
      mnemonic,
      operands,
    },
  };
}

/**
 * Independent logical bitmask immediate decoder using `Math.clz32` and explicit
 * per-element rotation/replication. Returns formatted hex string or null when invalid.
 */
function formatBitmaskImm(nBit: number, imms: number, immr: number, wide: boolean): string | null {
  if (!wide && nBit === 1) return null;
  const pattern = ((nBit << 6) | ((imms ^ 0x3f) & 0x3f)) & 0x7f;
  if (pattern === 0) return null;
  const highest = 31 - Math.clz32(pattern);
  if (highest < 1) return null;
  const size = 1 << highest;
  const maskLevels = size - 1;
  const s = imms & maskLevels;
  const r = immr & maskLevels;
  if (s === maskLevels) return null;

  // Build 32-bit element or 64-bit element using two 32-bit halves.
  const onesCount = s + 1;
  let lo = 0;
  let hi = 0;
  if (size <= 32) {
    let elem = onesCount === 32 ? 0xffffffff : (((1 << onesCount) - 1) >>> 0);
    // Rotate right within `size` bits by `r`.
    if (r !== 0) {
      elem = ((elem >>> r) | ((elem << (size - r)) >>> 0)) & (size === 32 ? 0xffffffff : ((1 << size) - 1));
      elem = elem >>> 0;
    }
    // Replicate across 32 bits.
    let rep = 0;
    for (let pos = 0; pos < 32; pos += size) {
      rep = (rep | ((elem << pos) >>> 0)) >>> 0;
    }
    lo = rep;
    hi = wide ? rep : 0;
  } else {
    // size === 64 (wide must be true)
    let baseLo = onesCount >= 32 ? 0xffffffff : (((1 << onesCount) - 1) >>> 0);
    let baseHi = onesCount <= 32 ? 0 : (((1 << (onesCount - 32)) - 1) >>> 0);
    // Rotate right 64-bit (baseHi:baseLo) by r (0..63).
    if (r === 0) {
      lo = baseLo;
      hi = baseHi;
    } else if (r < 32) {
      lo = ((baseLo >>> r) | (baseHi << (32 - r))) >>> 0;
      hi = ((baseHi >>> r) | (baseLo << (32 - r))) >>> 0;
    } else if (r === 32) {
      lo = baseHi;
      hi = baseLo;
    } else {
      const k = r - 32;
      lo = ((baseHi >>> k) | (baseLo << (32 - k))) >>> 0;
      hi = ((baseLo >>> k) | (baseHi << (32 - k))) >>> 0;
    }
  }
  if (!wide || hi === 0) {
    return "#0x" + (lo >>> 0).toString(16);
  }
  return "#0x" + (hi >>> 0).toString(16) + (lo >>> 0).toString(16).padStart(8, "0");
}

type PatternKind =
  | "adr"
  | "bti"
  | "bti_c"
  | "bti_j"
  | "bti_jc"
  | "paciasp"
  | "autiasp"
  | "pacibsp"
  | "autibsp"
  | "xpaclri"
  | "retaa"
  | "retab"
  | "addsub_imm"
  | "log_imm"
  | "mov_wide"
  | "bitfield"
  | "extract"
  | "branch_imm"
  | "cond_branch"
  | "cbz"
  | "tbz"
  | "ret"
  | "svc"
  | "nop"
  | "yield"
  | "barrier"
  | "mrs"
  | "ldr_lit"
  | "ldst_pair"
  | "ldst_uimm"
  | "ldst_imm9"
  | "ldst_regoff"
  | "ldst_excl"
  | "ldst_atomic"
  | "log_reg"
  | "addsub_shift"
  | "addsub_ext"
  | "addsub_carry"
  | "ccmp"
  | "csel"
  | "dp2src"
  | "dp1src"
  | "dp3src"
  | "fp3src"
  | "fp_int_cvt"
  | "fp2src"
  | "fcsel"
  | "fp1src"
  | "fcmp"
  | "fp_imm"
  | "neon_3same"
  | "neon_3same_fp16"
  | "neon_3diff"
  | "neon_dotprod"
  | "neon_aes"
  | "neon_sha2reg"
  | "neon_sha3reg"
  | "neon_i8mm_vec"
  | "neon_bf16_vec"
  | "neon_copy"
  | "neon_perm"
  | "neon_ext"
  | "neon_tbl"
  | "neon_2misc"
  | "neon_2misc_fp16"
  | "neon_across"
  | "neon_modimm"
  | "neon_modimm_fp16"
  | "neon_shimm"
  | "neon_indexed"
  | "neon_scalar_addp"
  | "neon_scalar_fp_pairwise"
  | "neon_scalar_2misc_fp16"
  | "neon_scalar_frecps_fp16"
  | "neon_scalar_cvtf"
  | "neon_scalar_fcvtz"
  | "neon_scalar_frecpe"
  | "neon_scalar_frecps"
  | "neon_ldst_multi"
  | "neon_ld1r"
  | "sve_rdvl"
  | "br"
  | "blr";

type PatternEntry = {
  mask: number;
  match: number;
  kind: PatternKind;
};

/**
 * Flat mask/match table derived from the ARMv8-A A64 fixed-bit encoding diagrams.
 * Order is unambiguous because every pair of entries has disjoint fixed bits.
 */
const PATTERNS: readonly PatternEntry[] = [
  // Advanced SIMD LD1..4/ST1..4 multiple structures & LD1R..LD4R replicate
  { mask: 0xbf200000, match: 0x0c000000, kind: "neon_ldst_multi" },
  { mask: 0xbf40d000, match: 0x0d40c000, kind: "neon_ld1r" },
  // Exact single-word / tightly masked system/branch forms first
  { mask: 0xffffffff, match: 0xd503201f, kind: "nop" },
  { mask: 0xffffffff, match: 0xd503203f, kind: "yield" },
  { mask: 0xffffffff, match: 0xd503241f, kind: "bti" },
  { mask: 0xffffffff, match: 0xd503245f, kind: "bti_c" },
  { mask: 0xffffffff, match: 0xd503249f, kind: "bti_j" },
  { mask: 0xffffffff, match: 0xd50324df, kind: "bti_jc" },
  { mask: 0xffffffff, match: 0xd503233f, kind: "paciasp" },
  { mask: 0xffffffff, match: 0xd50323bf, kind: "autiasp" },
  { mask: 0xffffffff, match: 0xd503237f, kind: "pacibsp" },
  { mask: 0xffffffff, match: 0xd50323ff, kind: "autibsp" },
  { mask: 0xffffffff, match: 0xd50320ff, kind: "xpaclri" },
  { mask: 0xffffffff, match: 0xd65f0bff, kind: "retaa" },
  { mask: 0xffffffff, match: 0xd65f0fff, kind: "retab" },
  { mask: 0xfffff01f, match: 0xd503301f, kind: "barrier" },
  { mask: 0xfff00000, match: 0xd5300000, kind: "mrs" },
  { mask: 0xfffff800, match: 0x04bf5000, kind: "sve_rdvl" },
  { mask: 0xfffffc1f, match: 0xd61f0000, kind: "br" },
  { mask: 0xfffffc1f, match: 0xd63f0000, kind: "blr" },
  { mask: 0xfffffc1f, match: 0xd65f0000, kind: "ret" },
  { mask: 0xffe0001f, match: 0xd4000001, kind: "svc" },

  // Branches
  { mask: 0x7c000000, match: 0x14000000, kind: "branch_imm" },
  { mask: 0xff000010, match: 0x54000000, kind: "cond_branch" },
  { mask: 0x7e000000, match: 0x34000000, kind: "cbz" },
  { mask: 0x7e000000, match: 0x36000000, kind: "tbz" },

  // Data Processing — Immediate
  { mask: 0x1f000000, match: 0x10000000, kind: "adr" },
  { mask: 0x1f800000, match: 0x11000000, kind: "addsub_imm" },
  { mask: 0x1f800000, match: 0x12000000, kind: "log_imm" },
  { mask: 0x1f800000, match: 0x12800000, kind: "mov_wide" },
  { mask: 0x1f800000, match: 0x13000000, kind: "bitfield" },
  { mask: 0x1f800000, match: 0x13800000, kind: "extract" },

  // Loads and Stores
  { mask: 0x3f000000, match: 0x08000000, kind: "ldst_excl" },
  { mask: 0x3b000000, match: 0x18000000, kind: "ldr_lit" },
  { mask: 0x3a000000, match: 0x28000000, kind: "ldst_pair" },
  { mask: 0x3b000000, match: 0x39000000, kind: "ldst_uimm" },
  { mask: 0x3b200000, match: 0x38000000, kind: "ldst_imm9" },
  { mask: 0x3b200c00, match: 0x38200800, kind: "ldst_regoff" },
  { mask: 0x3f200c00, match: 0x38200000, kind: "ldst_atomic" },

  // Data Processing — Register
  { mask: 0x1f000000, match: 0x0a000000, kind: "log_reg" },
  { mask: 0x1f200000, match: 0x0b000000, kind: "addsub_shift" },
  { mask: 0x1fe00000, match: 0x0b200000, kind: "addsub_ext" },
  { mask: 0x1fe0fc00, match: 0x1a000000, kind: "addsub_carry" },
  { mask: 0x3fe00410, match: 0x3a400000, kind: "ccmp" },
  { mask: 0x3fe00800, match: 0x1a800000, kind: "csel" },
  { mask: 0x7fe00000, match: 0x1ac00000, kind: "dp2src" },
  { mask: 0x7fff0000, match: 0x5ac00000, kind: "dp1src" },
  { mask: 0x7f000000, match: 0x1b000000, kind: "dp3src" },

  // Scalar Floating-Point
  { mask: 0xff000000, match: 0x1f000000, kind: "fp3src" },
  { mask: 0x7f20fc00, match: 0x1e200000, kind: "fp_int_cvt" },
  { mask: 0xff200c00, match: 0x1e200800, kind: "fp2src" },
  { mask: 0xff200c00, match: 0x1e200c00, kind: "fcsel" },
  { mask: 0xff207c00, match: 0x1e204000, kind: "fp1src" },
  { mask: 0xff20fc07, match: 0x1e202000, kind: "fcmp" },
  { mask: 0xff201fe0, match: 0x1e201000, kind: "fp_imm" },

  // Advanced SIMD (NEON) and Cryptographic Extensions
  { mask: 0x9f200400, match: 0x0e200400, kind: "neon_3same" },
  { mask: 0x9f60c400, match: 0x0e400400, kind: "neon_3same_fp16" },
  { mask: 0x9f200c00, match: 0x0e200000, kind: "neon_3diff" },
  { mask: 0x9fe0fc00, match: 0x0e809400, kind: "neon_dotprod" },
  { mask: 0xffffcc00, match: 0x4e284800, kind: "neon_aes" },
  { mask: 0xfffe0c00, match: 0x5e280800, kind: "neon_sha2reg" },
  { mask: 0xffe08c00, match: 0x5e000000, kind: "neon_sha3reg" },
  { mask: 0xdfe0fc00, match: 0x4e80a400, kind: "neon_i8mm_vec" },
  { mask: 0xffe0fc00, match: 0x4e80ac00, kind: "neon_i8mm_vec" },
  { mask: 0xbfe0fc00, match: 0x0e809c00, kind: "neon_i8mm_vec" },
  { mask: 0xbfe0fc00, match: 0x2e40fc00, kind: "neon_bf16_vec" },
  { mask: 0xffe0fc00, match: 0x6e40ec00, kind: "neon_bf16_vec" },
  { mask: 0xbfe0fc00, match: 0x2ec0fc00, kind: "neon_bf16_vec" },
  { mask: 0x9fe08400, match: 0x0e000400, kind: "neon_copy" },
  { mask: 0xbf208c00, match: 0x0e000800, kind: "neon_perm" },
  { mask: 0xbfe08400, match: 0x2e000000, kind: "neon_ext" },
  { mask: 0xbfe08c00, match: 0x0e000000, kind: "neon_tbl" },
  { mask: 0x9f3e0c00, match: 0x0e200800, kind: "neon_2misc" },
  { mask: 0x9f7e0c00, match: 0x0e780800, kind: "neon_2misc_fp16" },
  { mask: 0x9f3e0c00, match: 0x0e300800, kind: "neon_across" },
  { mask: 0x9ff80c00, match: 0x0f000400, kind: "neon_modimm" },
  { mask: 0xbff8fc00, match: 0x0f00fc00, kind: "neon_modimm_fp16" },
  { mask: 0x9f800400, match: 0x0f000400, kind: "neon_shimm" },
  { mask: 0x9f000400, match: 0x0f000000, kind: "neon_indexed" },
  { mask: 0xfffffc00, match: 0x5ef1b800, kind: "neon_scalar_addp" },
  { mask: 0xff3e0c00, match: 0x7e300800, kind: "neon_scalar_fp_pairwise" },
  { mask: 0xff7e0c00, match: 0x5e300800, kind: "neon_scalar_fp_pairwise" },
  { mask: 0xdf7e0c00, match: 0x5e780800, kind: "neon_scalar_2misc_fp16" },
  { mask: 0xff60fc00, match: 0x5e403c00, kind: "neon_scalar_frecps_fp16" },
  { mask: 0xdfbffc00, match: 0x5e21d800, kind: "neon_scalar_cvtf" },
  { mask: 0xdfbffc00, match: 0x5ea1b800, kind: "neon_scalar_fcvtz" },
  { mask: 0xdfbffc00, match: 0x5ea1d800, kind: "neon_scalar_frecpe" },
  { mask: 0xff20fc00, match: 0x5e20fc00, kind: "neon_scalar_frecps" },
];

type SingleMemInfo = { mnem: string; rt: string; scale: number; isLoad: boolean };

function singleMemInfo(size: number, v: number, opc: number, rtIdx: number, unscaled: boolean): SingleMemInfo | null {
  const u = unscaled ? "u" : "";
  if (v === 0) {
    if (size === 0) {
      if (opc === 0) return { mnem: "st" + u + "rb", rt: gpr(rtIdx, false, false), scale: 1, isLoad: false };
      if (opc === 1) return { mnem: "ld" + u + "rb", rt: gpr(rtIdx, false, false), scale: 1, isLoad: true };
      if (opc === 2) return { mnem: "ld" + u + "rsb", rt: gpr(rtIdx, true, false), scale: 1, isLoad: true };
      return { mnem: "ld" + u + "rsb", rt: gpr(rtIdx, false, false), scale: 1, isLoad: true };
    }
    if (size === 1) {
      if (opc === 0) return { mnem: "st" + u + "rh", rt: gpr(rtIdx, false, false), scale: 2, isLoad: false };
      if (opc === 1) return { mnem: "ld" + u + "rh", rt: gpr(rtIdx, false, false), scale: 2, isLoad: true };
      if (opc === 2) return { mnem: "ld" + u + "rsh", rt: gpr(rtIdx, true, false), scale: 2, isLoad: true };
      return { mnem: "ld" + u + "rsh", rt: gpr(rtIdx, false, false), scale: 2, isLoad: true };
    }
    if (size === 2) {
      if (opc === 0) return { mnem: "st" + u + "r", rt: gpr(rtIdx, false, false), scale: 4, isLoad: false };
      if (opc === 1) return { mnem: "ld" + u + "r", rt: gpr(rtIdx, false, false), scale: 4, isLoad: true };
      if (opc === 2) return { mnem: "ld" + u + "rsw", rt: gpr(rtIdx, true, false), scale: 4, isLoad: true };
      return null;
    }
    if (opc === 0) return { mnem: "st" + u + "r", rt: gpr(rtIdx, true, false), scale: 8, isLoad: false };
    if (opc === 1) return { mnem: "ld" + u + "r", rt: gpr(rtIdx, true, false), scale: 8, isLoad: true };
    return null;
  }
  if (size === 0 && (opc === 2 || opc === 3)) {
    const isLoad = opc === 3;
    return { mnem: (isLoad ? "ld" : "st") + u + "r", rt: fpReg(rtIdx, "q"), scale: 16, isLoad };
  }
  if (opc === 0 || opc === 1) {
    const tags = ["b", "h", "s", "d"];
    const isLoad = opc === 1;
    return { mnem: (isLoad ? "ld" : "st") + u + "r", rt: fpReg(rtIdx, tags[size] as string), scale: 1 << size, isLoad };
  }
  return null;
}

const BARRIER_OPTS: readonly string[] = [
  "#0x0", "oshld", "oshst", "osh",
  "#0x4", "nshld", "nshst", "nsh",
  "#0x8", "ishld", "ishst", "ish",
  "#0xc", "ld", "st", "sy",
];

const PRFOP_NAMES: readonly string[] = [
  "pldl1keep", "pldl1strm", "pldl2keep", "pldl2strm", "pldl3keep", "pldl3strm", "pldslckeep", "pldslcstrm",
  "plil1keep", "plil1strm", "plil2keep", "plil2strm", "plil3keep", "plil3strm", "plislckeep", "plislcstrm",
  "pstl1keep", "pstl1strm", "pstl2keep", "pstl2strm", "pstl3keep", "pstl3strm", "pstslckeep", "pstslcstrm",
];

function formatPrfop(rt: number): string {
  return rt < PRFOP_NAMES.length ? (PRFOP_NAMES[rt] as string) : "#" + String(rt);
}

function formatSysreg(op0: number, op1: number, crn: number, crm: number, op2: number): string {
  const key = ((op0 & 3) << 14) | ((op1 & 7) << 11) | ((crn & 15) << 7) | ((crm & 15) << 3) | (op2 & 7);
  if (key === 0xd820) return "ctr_el0";
  if (key === 0xd838) return "dczid_el0";
  if (key === 0xda10) return "nzcv";
  if (key === 0xda20) return "fpcr";
  if (key === 0xda21) return "fpsr";
  if (key === 0xde82) return "tpidr_el0";
  if (key === 0xde83) return "tpidrro_el0";
  if (key === 0xdf00) return "cntfrq_el0";
  if (key === 0xdf02) return "cntvct_el0";
  return "s" + String(op0) + "_" + String(op1) + "_c" + String(crn) + "_c" + String(crm) + "_" + String(op2);
}

function renderBaseKind(kind: PatternKind, word: number, offset: number, bytes: readonly number[]): WordResult | null {
  const rd = word & 31;
  const rn = (word >>> 5) & 31;
  const rm = (word >>> 16) & 31;
  const wide = (word >>> 31) === 1;

  if (kind === "nop") return okInsn(bytes, offset, "nop", "");
  if (kind === "yield") return okInsn(bytes, offset, "yield", "");
  if (kind === "bti") return okInsn(bytes, offset, "bti", "");
  if (kind === "bti_c") return okInsn(bytes, offset, "bti", "c");
  if (kind === "bti_j") return okInsn(bytes, offset, "bti", "j");
  if (kind === "bti_jc") return okInsn(bytes, offset, "bti", "jc");
  if (kind === "paciasp") return okInsn(bytes, offset, "paciasp", "");
  if (kind === "autiasp") return okInsn(bytes, offset, "autiasp", "");
  if (kind === "pacibsp") return okInsn(bytes, offset, "pacibsp", "");
  if (kind === "autibsp") return okInsn(bytes, offset, "autibsp", "");
  if (kind === "xpaclri") return okInsn(bytes, offset, "xpaclri", "");
  if (kind === "retaa") return okInsn(bytes, offset, "retaa", "");
  if (kind === "retab") return okInsn(bytes, offset, "retab", "");
  if (kind === "barrier") {
    const op2 = (word >>> 5) & 7;
    const crm = (word >>> 8) & 15;
    if (op2 === 2) return okInsn(bytes, offset, "clrex", crm === 15 ? "" : "#0x" + crm.toString(16));
    if (op2 === 4) {
      if (crm === 0) return okInsn(bytes, offset, "ssbb", "");
      if (crm === 4) return okInsn(bytes, offset, "pssbb", "");
      if (crm === 12) return okInsn(bytes, offset, "dfb", "");
      return okInsn(bytes, offset, "dsb", BARRIER_OPTS[crm] as string);
    }
    if (op2 === 5) return okInsn(bytes, offset, "dmb", BARRIER_OPTS[crm] as string);
    if (op2 === 6) return okInsn(bytes, offset, "isb", crm === 15 ? "" : "#0x" + crm.toString(16));
    return failAt(bytes, offset, "unallocated barrier op2");
  }
  if (kind === "mrs") {
    const op0 = 2 + ((word >>> 19) & 1);
    const op1 = (word >>> 16) & 7;
    const crn = (word >>> 12) & 15;
    const crm = (word >>> 8) & 15;
    const op2 = (word >>> 5) & 7;
    return okInsn(bytes, offset, "mrs", gpr(rd, true, false) + ", " + formatSysreg(op0, op1, crn, crm, op2));
  }
  if (kind === "sve_rdvl") {
    const imm6 = sext((word >>> 5) & 0x3f, 6);
    return okInsn(bytes, offset, "rdvl", gpr(rd, true, false) + ", #" + hexSigned(imm6));
  }
  if (kind === "br") return okInsn(bytes, offset, "br", gpr(rn, true, false));
  if (kind === "blr") return okInsn(bytes, offset, "blr", gpr(rn, true, false));
  if (kind === "ret") return okInsn(bytes, offset, "ret", rn === 30 ? "" : gpr(rn, true, false));
  if (kind === "svc") return okInsn(bytes, offset, "svc", "#" + hexSigned((word >>> 5) & 0xffff));

  if (kind === "branch_imm") {
    const delta = sext(word & 0x03ffffff, 26) * 4;
    return okInsn(bytes, offset, wide ? "bl" : "b", hexSigned(offset + delta));
  }
  if (kind === "cond_branch") {
    const delta = sext((word >>> 5) & 0x7ffff, 19) * 4;
    return okInsn(bytes, offset, "b." + (COND_CODE[word & 15] as string), hexSigned(offset + delta));
  }
  if (kind === "cbz") {
    const nz = ((word >>> 24) & 1) === 1;
    const delta = sext((word >>> 5) & 0x7ffff, 19) * 4;
    return okInsn(bytes, offset, nz ? "cbnz" : "cbz", gpr(rd, wide, false) + ", " + hexSigned(offset + delta));
  }
  if (kind === "tbz") {
    const b5 = word >>> 31;
    const nz = ((word >>> 24) & 1) === 1;
    const bitNum = (b5 << 5) | ((word >>> 19) & 31);
    const delta = sext((word >>> 5) & 0x3fff, 14) * 4;
    return okInsn(bytes, offset, nz ? "tbnz" : "tbz", gpr(rd, b5 === 1, false) + ", #" + String(bitNum) + ", " + hexSigned(offset + delta));
  }

  if (kind === "adr") {
    const raw = (((word >>> 5) & 0x7ffff) << 2) | ((word >>> 29) & 3);
    const delta = sext(raw, 21) * (wide ? 4096 : 1);
    return okInsn(bytes, offset, wide ? "adrp" : "adr", gpr(rd, true, false) + ", " + hexSigned(delta));
  }
  if (kind === "addsub_imm") {
    const sub = ((word >>> 30) & 1) === 1;
    const setFlags = ((word >>> 29) & 1) === 1;
    const sh = (word >>> 22) & 1;
    const imm12 = (word >>> 10) & 0xfff;
    const imm = sh === 1 ? imm12 << 12 : imm12;
    const rnText = gpr(rn, wide, true);
    const rdText = gpr(rd, wide, !setFlags);
    if (setFlags && rd === 31) {
      return okInsn(bytes, offset, sub ? "cmp" : "cmn", rnText + ", #" + hexSigned(imm));
    }
    if (!sub && !setFlags && sh === 0 && imm12 === 0 && (rd === 31 || rn === 31)) {
      return okInsn(bytes, offset, "mov", rdText + ", " + rnText);
    }
    const mnem = sub ? (setFlags ? "subs" : "sub") : (setFlags ? "adds" : "add");
    return okInsn(bytes, offset, mnem, rdText + ", " + rnText + ", #" + hexSigned(imm));
  }
  if (kind === "log_imm") {
    const opc = (word >>> 29) & 3;
    const nBit = (word >>> 22) & 1;
    const immr = (word >>> 16) & 0x3f;
    const imms = (word >>> 10) & 0x3f;
    const immText = formatBitmaskImm(nBit, imms, immr, wide);
    if (immText === null) return failAt(bytes, offset, "invalid logical bitmask immediate");
    const rnText = gpr(rn, wide, false);
    const rdText = gpr(rd, wide, opc !== 3);
    if (opc === 3 && rd === 31) return okInsn(bytes, offset, "tst", rnText + ", " + immText);
    if (opc === 1 && rn === 31) return okInsn(bytes, offset, "mov", rdText + ", " + immText);
    const mnems = ["and", "orr", "eor", "ands"];
    return okInsn(bytes, offset, mnems[opc] as string, rdText + ", " + rnText + ", " + immText);
  }
  if (kind === "mov_wide") {
    const opc = (word >>> 29) & 3;
    const hw = (word >>> 21) & 3;
    const imm16 = (word >>> 5) & 0xffff;
    if (opc === 1) return failAt(bytes, offset, "unallocated move-wide opc");
    if (!wide && hw >= 2) return failAt(bytes, offset, "invalid 32-bit move-wide hw");
    const mnem = opc === 0 ? "movn" : opc === 2 ? "movz" : "movk";
    const shiftText = hw === 0 ? "" : ", lsl #" + String(hw * 16);
    return okInsn(bytes, offset, mnem, gpr(rd, wide, false) + ", #" + hexSigned(imm16) + shiftText);
  }
  if (kind === "bitfield") {
    const opc = (word >>> 29) & 3;
    const nBit = (word >>> 22) & 1;
    const immr = (word >>> 16) & 0x3f;
    const imms = (word >>> 10) & 0x3f;
    if (opc === 3 || nBit !== (wide ? 1 : 0)) return failAt(bytes, offset, "invalid bitfield encoding");
    if (!wide && (immr >= 32 || imms >= 32)) return failAt(bytes, offset, "invalid 32-bit bitfield imm");
    const maxBit = wide ? 63 : 31;
    // The alias operands are (lsb, width), not the encoded (immr, imms). An alias that
    // shifts the field left (sbfiz, ubfiz, bfi, bfc) places it at `(-immr) mod size` and
    // takes its width from `imms + 1`. An alias that extracts from the right (sbfx, ubfx,
    // bfxil) keeps `immr` as the least significant bit and spans `immr..imms`, so its width
    // is `imms - immr + 1`. `ubfx x0, x1, #4, #8` encodes immr 4, imms 11.
    const size = wide ? 64 : 32;
    const width = imms + 1;
    const extractWidth = imms - immr + 1;
    const leftLsb = (size - immr) % size;
    const rdText = gpr(rd, wide, false);
    const rnText = gpr(rn, wide, false);
    if (opc === 0) {
      if (imms === maxBit) return okInsn(bytes, offset, "asr", rdText + ", " + rnText + ", #" + String(immr));
      if (immr === 0 && (imms === 7 || imms === 15 || (wide && imms === 31))) {
        const ext = imms === 7 ? "sxtb" : imms === 15 ? "sxth" : "sxtw";
        return okInsn(bytes, offset, ext, rdText + ", " + gpr(rn, false, false));
      }
      if (imms < immr) {
        return okInsn(bytes, offset, "sbfiz", rdText + ", " + rnText + ", #" + String(leftLsb) + ", #" + String(width));
      }
      return okInsn(bytes, offset, "sbfx", rdText + ", " + rnText + ", #" + String(immr) + ", #" + String(extractWidth));
    }
    if (opc === 2) {
      if (imms === maxBit) return okInsn(bytes, offset, "lsr", rdText + ", " + rnText + ", #" + String(immr));
      if (imms + 1 === immr) return okInsn(bytes, offset, "lsl", rdText + ", " + rnText + ", #" + String(maxBit + 1 - immr));
      if (!wide && immr === 0 && (imms === 7 || imms === 15)) {
        return okInsn(bytes, offset, imms === 7 ? "uxtb" : "uxth", rdText + ", " + rnText);
      }
      if (imms < immr) {
        return okInsn(bytes, offset, "ubfiz", rdText + ", " + rnText + ", #" + String(leftLsb) + ", #" + String(width));
      }
      return okInsn(bytes, offset, "ubfx", rdText + ", " + rnText + ", #" + String(immr) + ", #" + String(extractWidth));
    }
    if (rn === 31 && imms < immr) return okInsn(bytes, offset, "bfc", rdText + ", #" + String(leftLsb) + ", #" + String(width));
    if (imms < immr) {
      return okInsn(bytes, offset, "bfi", rdText + ", " + rnText + ", #" + String(leftLsb) + ", #" + String(width));
    }
    return okInsn(bytes, offset, "bfxil", rdText + ", " + rnText + ", #" + String(immr) + ", #" + String(extractWidth));
  }
  if (kind === "extract") {
    const op21 = (word >>> 29) & 3;
    const nBit = (word >>> 22) & 1;
    const o0 = (word >>> 21) & 1;
    const imms = (word >>> 10) & 0x3f;
    if (op21 !== 0 || o0 !== 0 || nBit !== (wide ? 1 : 0)) return failAt(bytes, offset, "invalid extract encoding");
    if (!wide && imms >= 32) return failAt(bytes, offset, "invalid 32-bit extract imms");
    const rdText = gpr(rd, wide, false);
    const rnText = gpr(rn, wide, false);
    if (rn === rm) return okInsn(bytes, offset, "ror", rdText + ", " + rnText + ", #" + String(imms));
    return okInsn(bytes, offset, "extr", rdText + ", " + rnText + ", " + gpr(rm, wide, false) + ", #" + String(imms));
  }

  if (kind === "ldst_excl") {
    const size = (word >>> 30) & 3;
    const o2 = (word >>> 23) & 1;
    const lBit = (word >>> 22) & 1;
    const o1 = (word >>> 21) & 1;
    const rs = rm;
    const o0 = (word >>> 15) & 1;
    const rt2 = (word >>> 10) & 31;
    const base = "[" + gpr(rn, true, true) + "]";
    const is64 = size === 3;
    const sfx = size === 0 ? "b" : size === 1 ? "h" : "";

    if (o2 === 0 && o1 === 0) {
      if (rt2 !== 31) return failAt(bytes, offset, "exclusive with Rt2 != 31");
      if (lBit === 1) {
        if (rs !== 31) return failAt(bytes, offset, "exclusive load with Rs != 31");
        return okInsn(bytes, offset, (o0 === 1 ? "ldaxr" : "ldxr") + sfx, gpr(rd, is64, false) + ", " + base);
      }
      if (rs !== 31 && (rs === rd || rs === rn)) {
        return failAt(bytes, offset, "constrained unpredictable exclusive store (Rs overlaps Rt or Rn)");
      }
      return okInsn(bytes, offset, (o0 === 1 ? "stlxr" : "stxr") + sfx, gpr(rs, false, false) + ", " + gpr(rd, is64, false) + ", " + base);
    }
    if (o2 === 0 && o1 === 1) {
      if (size === 0 || size === 1) {
        if (rt2 !== 31 || (rs & 1) !== 0 || (rd & 1) !== 0) return failAt(bytes, offset, "invalid casp");
        const p64 = size === 1;
        const ord = lBit === 1 ? (o0 === 1 ? "al" : "a") : (o0 === 1 ? "l" : "");
        return okInsn(
          bytes,
          offset,
          "casp" + ord,
          gpr(rs, p64, false) + ", " + gpr(rs + 1, p64, false) + ", " + gpr(rd, p64, false) + ", " + gpr(rd + 1, p64, false) + ", " + base,
        );
      }
      if (lBit === 1) {
        if (rs !== 31 || rd === rt2) return failAt(bytes, offset, "invalid ldxp");
        return okInsn(bytes, offset, o0 === 1 ? "ldaxp" : "ldxp", gpr(rd, is64, false) + ", " + gpr(rt2, is64, false) + ", " + base);
      }
      if (rs !== 31 && (rs === rd || rs === rt2 || rs === rn)) {
        return failAt(bytes, offset, "constrained unpredictable pair exclusive store (Rs overlaps Rt, Rt2, or Rn)");
      }
      return okInsn(
        bytes,
        offset,
        o0 === 1 ? "stlxp" : "stxp",
        gpr(rs, false, false) + ", " + gpr(rd, is64, false) + ", " + gpr(rt2, is64, false) + ", " + base,
      );
    }
    if (o2 === 1 && o1 === 0 && o0 === 1) {
      if (rs !== 31 || rt2 !== 31) return failAt(bytes, offset, "ldar/stlr invalid fixed regs");
      return okInsn(bytes, offset, (lBit === 1 ? "ldar" : "stlr") + sfx, gpr(rd, is64, false) + ", " + base);
    }
    if (o2 === 1 && o1 === 1) {
      if (rt2 !== 31) return failAt(bytes, offset, "cas with Rt2 != 31");
      const ord = lBit === 1 ? (o0 === 1 ? "al" : "a") : (o0 === 1 ? "l" : "");
      return okInsn(bytes, offset, "cas" + ord + sfx, gpr(rs, is64, false) + ", " + gpr(rd, is64, false) + ", " + base);
    }
    return failAt(bytes, offset, "unallocated ldst_excl");
  }

  if (kind === "ldst_atomic") {
    const size = (word >>> 30) & 3;
    const aBit = (word >>> 23) & 1;
    const rBit = (word >>> 22) & 1;
    const o3 = (word >>> 15) & 1;
    const opc = (word >>> 12) & 7;
    const is64 = size === 3;
    const sfx = size === 0 ? "b" : size === 1 ? "h" : "";
    const ord = aBit === 1 ? (rBit === 1 ? "al" : "a") : (rBit === 1 ? "l" : "");
    const base = "[" + gpr(rn, true, true) + "]";
    if (o3 === 0) {
      const stAlias = rd === 31 && aBit === 0;
      const roots = stAlias
        ? ["stadd", "stclr", "steor", "stset", "stsmax", "stsmin", "stumax", "stumin"]
        : ["ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin"];
      const mnem = (roots[opc] as string) + ord + sfx;
      const ops = stAlias
        ? gpr(rm, is64, false) + ", " + base
        : gpr(rm, is64, false) + ", " + gpr(rd, is64, false) + ", " + base;
      return okInsn(bytes, offset, mnem, ops);
    }
    if (o3 === 1 && opc === 0) {
      return okInsn(bytes, offset, "swp" + ord + sfx, gpr(rm, is64, false) + ", " + gpr(rd, is64, false) + ", " + base);
    }
    return failAt(bytes, offset, "unallocated ldst_atomic");
  }

  if (kind === "ldr_lit") {
    const opc = (word >>> 30) & 3;
    const v = (word >>> 26) & 1;
    const target = offset + sext((word >>> 5) & 0x7ffff, 19) * 4;
    if (v === 0) {
      if (opc === 3) return okInsn(bytes, offset, "prfm", formatPrfop(rd) + ", " + hexSigned(target));
      const mnem = opc === 2 ? "ldrsw" : "ldr";
      return okInsn(bytes, offset, mnem, gpr(rd, opc !== 0, false) + ", " + hexSigned(target));
    }
    if (opc === 3) return failAt(bytes, offset, "invalid SIMD literal load");
    const tags = ["s", "d", "q"];
    return okInsn(bytes, offset, "ldr", fpReg(rd, tags[opc] as string) + ", " + hexSigned(target));
  }

  if (kind === "ldst_pair") {
    const opc = (word >>> 30) & 3;
    const v = (word >>> 26) & 1;
    const mode = (word >>> 23) & 7;
    const isLoad = ((word >>> 22) & 1) === 1;
    const imm7 = (word >>> 15) & 0x7f;
    const rt2 = (word >>> 10) & 31;
    if (mode !== 0 && mode !== 1 && mode !== 2 && mode !== 3) return failAt(bytes, offset, "unsupported pair mode");
    const nonTemporal = mode === 0;
    if (opc === 3 || (v === 0 && opc === 1 && (nonTemporal || !isLoad))) return failAt(bytes, offset, "invalid pair opc");
    if (isLoad && rd === rt2) return failAt(bytes, offset, "ldp identical target registers");
    const wback = mode === 1 || mode === 3;
    if (v === 0 && wback && rn !== 31 && (rd === rn || rt2 === rn)) {
      return failAt(bytes, offset, "writeback pair base collision");
    }
    let scale: number;
    let t1: string;
    let t2: string;
    let mnem: string;
    if (v === 0) {
      scale = opc === 2 ? 8 : 4;
      const is64 = opc !== 0;
      t1 = gpr(rd, is64, false);
      t2 = gpr(rt2, is64, false);
      mnem = nonTemporal ? (isLoad ? "ldnp" : "stnp") : opc === 1 ? "ldpsw" : isLoad ? "ldp" : "stp";
    } else {
      scale = opc === 0 ? 4 : opc === 1 ? 8 : 16;
      const tag = opc === 0 ? "s" : opc === 1 ? "d" : "q";
      t1 = fpReg(rd, tag);
      t2 = fpReg(rt2, tag);
      mnem = nonTemporal ? (isLoad ? "ldnp" : "stnp") : isLoad ? "ldp" : "stp";
    }
    const base = gpr(rn, true, true);
    const disp = sext(imm7, 7) * scale;
    const addr =
      mode === 1 ? "[" + base + "], #" + hexSigned(disp) :
      mode === 3 ? "[" + base + ", #" + hexSigned(disp) + "]!" :
      disp === 0 ? "[" + base + "]" : "[" + base + ", #" + hexSigned(disp) + "]";
    return okInsn(bytes, offset, mnem, t1 + ", " + t2 + ", " + addr);
  }

  if (kind === "ldst_uimm") {
    const size = (word >>> 30) & 3;
    const v = (word >>> 26) & 1;
    const opc = (word >>> 22) & 3;
    if (size === 3 && v === 0 && opc === 2) {
      const disp = ((word >>> 10) & 0xfff) * 8;
      const base = gpr(rn, true, true);
      const addr = disp === 0 ? "[" + base + "]" : "[" + base + ", #" + hexSigned(disp) + "]";
      return okInsn(bytes, offset, "prfm", formatPrfop(rd) + ", " + addr);
    }
    const info = singleMemInfo(size, v, opc, rd, false);
    if (info === null) return failAt(bytes, offset, "invalid unsigned-immediate load/store");
    const disp = ((word >>> 10) & 0xfff) * info.scale;
    const base = gpr(rn, true, true);
    const addr = disp === 0 ? "[" + base + "]" : "[" + base + ", #" + hexSigned(disp) + "]";
    return okInsn(bytes, offset, info.mnem, info.rt + ", " + addr);
  }

  if (kind === "ldst_imm9") {
    const mode = (word >>> 10) & 3;
    if (mode === 2) return failAt(bytes, offset, "unprivileged load/store refused");
    const size = (word >>> 30) & 3;
    const v = (word >>> 26) & 1;
    const opc = (word >>> 22) & 3;
    if (mode === 0 && size === 3 && v === 0 && opc === 2) {
      const simm9 = sext((word >>> 12) & 0x1ff, 9);
      const base = gpr(rn, true, true);
      const addr = simm9 === 0 ? "[" + base + "]" : "[" + base + ", #" + hexSigned(simm9) + "]";
      return okInsn(bytes, offset, "prfum", formatPrfop(rd) + ", " + addr);
    }
    const info = singleMemInfo(size, v, opc, rd, mode === 0);
    if (info === null) return failAt(bytes, offset, "invalid imm9 load/store");
    if (v === 0 && (mode === 1 || mode === 3) && rn !== 31 && rd === rn) {
      return failAt(bytes, offset, "writeback load/store base collision");
    }
    const simm9 = sext((word >>> 12) & 0x1ff, 9);
    const base = gpr(rn, true, true);
    const addr =
      mode === 1 ? "[" + base + "], #" + hexSigned(simm9) :
      mode === 3 ? "[" + base + ", #" + hexSigned(simm9) + "]!" :
      simm9 === 0 ? "[" + base + "]" : "[" + base + ", #" + hexSigned(simm9) + "]";
    return okInsn(bytes, offset, info.mnem, info.rt + ", " + addr);
  }

  if (kind === "ldst_regoff") {
    const size = (word >>> 30) & 3;
    const v = (word >>> 26) & 1;
    const opc = (word >>> 22) & 3;
    const option = (word >>> 13) & 7;
    if (size === 3 && v === 0 && opc === 2) {
      if (rd >= 24) {
        return failAt(bytes, offset, "rprfm (prfm register with prfop >= 24) is not supported");
      }
      if (option !== 2 && option !== 3 && option !== 6 && option !== 7) {
        return failAt(bytes, offset, "invalid prfm reg-offset option");
      }
      const sBit = (word >>> 12) & 1;
      const base = gpr(rn, true, true);
      const idx = gpr(rm, (option & 1) === 1, false);
      const ext = option === 3 ? "lsl" : (EXTEND_NAMES[option] as string);
      const shiftStr = sBit === 1 ? " " + ext + " #3" : (option === 3 ? "" : " " + ext);
      return okInsn(bytes, offset, "prfm", formatPrfop(rd) + ", [" + base + ", " + idx + (shiftStr === "" ? "" : "," + shiftStr) + "]");
    }
    const info = singleMemInfo(size, v, opc, rd, false);
    if (info === null) return failAt(bytes, offset, "invalid reg-offset load/store");
    if (option !== 2 && option !== 3 && option !== 6 && option !== 7) {
      return failAt(bytes, offset, "invalid reg-offset option");
    }
    const sBit = (word >>> 12) & 1;
    const base = gpr(rn, true, true);
    const idx = gpr(rm, (option & 1) === 1, false);
    const ext = option === 3 ? "lsl" : (EXTEND_NAMES[option] as string);
    const shiftStr = sBit === 1 ? " " + ext + " #" + String(Math.log2(info.scale)) : (option === 3 ? "" : " " + ext);
    return okInsn(bytes, offset, info.mnem, info.rt + ", [" + base + ", " + idx + (shiftStr === "" ? "" : "," + shiftStr) + "]");
  }

  if (kind === "log_reg") {
    const opc = (word >>> 29) & 3;
    const shift = (word >>> 22) & 3;
    const nBit = (word >>> 21) & 1;
    const imm6 = (word >>> 10) & 0x3f;
    if (!wide && imm6 >= 32) return failAt(bytes, offset, "invalid 32-bit logical shift imm6");
    const rdText = gpr(rd, wide, false);
    const rnText = gpr(rn, wide, false);
    const rmText = gpr(rm, wide, false);
    const sh = imm6 === 0 && shift === 0 ? "" : ", " + (SHIFT_NAMES[shift] as string) + " #" + String(imm6);
    if (opc === 1 && nBit === 0 && rn === 31 && shift === 0 && imm6 === 0) {
      return okInsn(bytes, offset, "mov", rdText + ", " + rmText);
    }
    if (opc === 1 && nBit === 1 && rn === 31) {
      return okInsn(bytes, offset, "mvn", rdText + ", " + rmText + sh);
    }
    if (opc === 3 && nBit === 0 && rd === 31) {
      return okInsn(bytes, offset, "tst", rnText + ", " + rmText + sh);
    }
    const mnems = ["and", "bic", "orr", "orn", "eor", "eon", "ands", "bics"];
    return okInsn(bytes, offset, mnems[(opc << 1) | nBit] as string, rdText + ", " + rnText + ", " + rmText + sh);
  }

  if (kind === "addsub_shift") {
    const sub = ((word >>> 30) & 1) === 1;
    const setFlags = ((word >>> 29) & 1) === 1;
    const shift = (word >>> 22) & 3;
    const imm6 = (word >>> 10) & 0x3f;
    if (shift === 3 || (!wide && imm6 >= 32)) return failAt(bytes, offset, "invalid add/sub shifted reg");
    const rdText = gpr(rd, wide, false);
    const rnText = gpr(rn, wide, false);
    const rmText = gpr(rm, wide, false);
    const sh = imm6 === 0 && shift === 0 ? "" : ", " + (SHIFT_NAMES[shift] as string) + " #" + String(imm6);
    if (setFlags && rd === 31) return okInsn(bytes, offset, sub ? "cmp" : "cmn", rnText + ", " + rmText + sh);
    if (sub && rn === 31) return okInsn(bytes, offset, setFlags ? "negs" : "neg", rdText + ", " + rmText + sh);
    const mnem = sub ? (setFlags ? "subs" : "sub") : (setFlags ? "adds" : "add");
    return okInsn(bytes, offset, mnem, rdText + ", " + rnText + ", " + rmText + sh);
  }

  if (kind === "addsub_ext") {
    const sub = ((word >>> 30) & 1) === 1;
    const setFlags = ((word >>> 29) & 1) === 1;
    const option = (word >>> 13) & 7;
    const imm3 = (word >>> 10) & 7;
    if (imm3 > 4) return failAt(bytes, offset, "invalid add/sub extended imm3");
    const rmWide = wide && (option === 3 || option === 7);
    const rdText = gpr(rd, wide, !setFlags);
    const rnText = gpr(rn, wide, true);
    const rmText = gpr(rm, rmWide, false);
    const ext = ", " + (EXTEND_NAMES[option] as string) + (imm3 === 0 ? "" : " #" + String(imm3));
    if (setFlags && rd === 31) return okInsn(bytes, offset, sub ? "cmp" : "cmn", rnText + ", " + rmText + ext);
    const mnem = sub ? (setFlags ? "subs" : "sub") : (setFlags ? "adds" : "add");
    return okInsn(bytes, offset, mnem, rdText + ", " + rnText + ", " + rmText + ext);
  }

  if (kind === "addsub_carry") {
    const sub = ((word >>> 30) & 1) === 1;
    const setFlags = ((word >>> 29) & 1) === 1;
    const rdText = gpr(rd, wide, false);
    const rnText = gpr(rn, wide, false);
    const rmText = gpr(rm, wide, false);
    if (sub && rn === 31) return okInsn(bytes, offset, setFlags ? "ngcs" : "ngc", rdText + ", " + rmText);
    const mnem = sub ? (setFlags ? "sbcs" : "sbc") : (setFlags ? "adcs" : "adc");
    return okInsn(bytes, offset, mnem, rdText + ", " + rnText + ", " + rmText);
  }

  if (kind === "ccmp") {
    const sub = ((word >>> 30) & 1) === 1;
    const isImm = ((word >>> 11) & 1) === 1;
    const cond = COND_CODE[(word >>> 12) & 15] as string;
    const nzcv = word & 15;
    const rnText = gpr(rn, wide, false);
    const op2 = isImm ? "#" + String(rm) : gpr(rm, wide, false);
    return okInsn(bytes, offset, sub ? "ccmp" : "ccmn", rnText + ", " + op2 + ", #" + String(nzcv) + ", " + cond);
  }

  if (kind === "csel") {
    const op = (word >>> 30) & 1;
    const op2 = (word >>> 10) & 1;
    const condIdx = (word >>> 12) & 15;
    const invertible = (condIdx & 0xe) !== 0xe;
    const rdText = gpr(rd, wide, false);
    const rnText = gpr(rn, wide, false);
    const rmText = gpr(rm, wide, false);
    if (op === 0 && op2 === 1 && rn === 31 && rm === 31 && invertible) {
      return okInsn(bytes, offset, "cset", rdText + ", " + (COND_CODE[condIdx ^ 1] as string));
    }
    if (op === 1 && op2 === 0 && rn === 31 && rm === 31 && invertible) {
      return okInsn(bytes, offset, "csetm", rdText + ", " + (COND_CODE[condIdx ^ 1] as string));
    }
    if (rn === rm && rn !== 31 && invertible && !(op === 0 && op2 === 0)) {
      const mnem = op === 0 ? "cinc" : op2 === 0 ? "cinv" : "cneg";
      return okInsn(bytes, offset, mnem, rdText + ", " + rnText + ", " + (COND_CODE[condIdx ^ 1] as string));
    }
    const mnem = op === 0 ? (op2 === 0 ? "csel" : "csinc") : (op2 === 0 ? "csinv" : "csneg");
    return okInsn(bytes, offset, mnem, rdText + ", " + rnText + ", " + rmText + ", " + (COND_CODE[condIdx] as string));
  }

  if (kind === "dp2src") {
    const opc = (word >>> 10) & 0x3f;
    if (opc >= 16 && opc <= 23) {
      const sz = opc & 3;
      if (sz === 3 ? !wide : wide) {
        return failAt(bytes, offset, "invalid crc32 sf/sz combination");
      }
      const base = (opc & 4) !== 0 ? "crc32c" : "crc32";
      const sfx = sz === 0 ? "b" : sz === 1 ? "h" : sz === 2 ? "w" : "x";
      return okInsn(
        bytes,
        offset,
        base + sfx,
        gpr(rd, false, false) + ", " + gpr(rn, false, false) + ", " + gpr(rm, sz === 3, false),
      );
    }
    let mnem = "";
    if (opc === 2) mnem = "udiv";
    else if (opc === 3) mnem = "sdiv";
    else if (opc === 8) mnem = "lsl";
    else if (opc === 9) mnem = "lsr";
    else if (opc === 10) mnem = "asr";
    else if (opc === 11) mnem = "ror";
    else return failAt(bytes, offset, "unallocated dp2src opcode");
    return okInsn(bytes, offset, mnem, gpr(rd, wide, false) + ", " + gpr(rn, wide, false) + ", " + gpr(rm, wide, false));
  }

  if (kind === "dp1src") {
    const opc = (word >>> 10) & 0x3f;
    let mnem = "";
    if (opc === 0) mnem = "rbit";
    else if (opc === 1) mnem = "rev16";
    else if (opc === 2) mnem = wide ? "rev32" : "rev";
    else if (opc === 3 && wide) mnem = "rev";
    else if (opc === 4) mnem = "clz";
    else if (opc === 5) mnem = "cls";
    else return failAt(bytes, offset, "unallocated dp1src opcode");
    return okInsn(bytes, offset, mnem, gpr(rd, wide, false) + ", " + gpr(rn, wide, false));
  }

  if (kind === "dp3src") {
    const op31 = (word >>> 21) & 7;
    const o0 = (word >>> 15) & 1;
    const ra = (word >>> 10) & 31;
    if (op31 === 0) {
      const d = gpr(rd, wide, false);
      const n = gpr(rn, wide, false);
      const m = gpr(rm, wide, false);
      if (ra === 31) return okInsn(bytes, offset, o0 === 0 ? "mul" : "mneg", d + ", " + n + ", " + m);
      return okInsn(bytes, offset, o0 === 0 ? "madd" : "msub", d + ", " + n + ", " + m + ", " + gpr(ra, wide, false));
    }
    if (wide && (op31 === 1 || op31 === 5)) {
      const p = op31 === 5 ? "u" : "s";
      const d = gpr(rd, true, false);
      const n = gpr(rn, false, false);
      const m = gpr(rm, false, false);
      if (ra === 31) return okInsn(bytes, offset, o0 === 0 ? p + "mull" : p + "mnegl", d + ", " + n + ", " + m);
      return okInsn(bytes, offset, o0 === 0 ? p + "maddl" : p + "msubl", d + ", " + n + ", " + m + ", " + gpr(ra, true, false));
    }
    if (wide && (op31 === 2 || op31 === 6) && o0 === 0 && ra === 31) {
      return okInsn(bytes, offset, op31 === 6 ? "umulh" : "smulh", gpr(rd, true, false) + ", " + gpr(rn, true, false) + ", " + gpr(rm, true, false));
    }
    return failAt(bytes, offset, "unallocated dp3src encoding");
  }

  return null;
}

function renderSimdKind(kind: PatternKind, word: number, offset: number, bytes: readonly number[]): WordResult {
  const rd = word & 31;
  const rn = (word >>> 5) & 31;
  const rm = (word >>> 16) & 31;
  const wide = (word >>> 31) === 1;

  if (kind === "fp3src") {
    const ftype = (word >>> 22) & 3;
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) return failAt(bytes, offset, "unsupported fp3src ftype");
    const tag = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    const o1 = (word >>> 21) & 1;
    const o0 = (word >>> 15) & 1;
    const ra = (word >>> 10) & 31;
    const mnem = o1 === 0 ? (o0 === 0 ? "fmadd" : "fmsub") : (o0 === 0 ? "fnmadd" : "fnmsub");
    return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + fpReg(rn, tag) + ", " + fpReg(rm, tag) + ", " + fpReg(ra, tag));
  }

  if (kind === "fp_int_cvt") {
    const ftype = (word >>> 22) & 3;
    const rmode = (word >>> 19) & 3;
    const opcode = (word >>> 16) & 7;
    if (wide && ftype === 2 && rmode === 1 && (opcode === 6 || opcode === 7)) {
      if (opcode === 6) return okInsn(bytes, offset, "fmov", gpr(rd, true, false) + ", v" + String(rn) + ".d[1]");
      return okInsn(bytes, offset, "fmov", "v" + String(rd) + ".d[1], " + gpr(rn, true, false));
    }
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) return failAt(bytes, offset, "unsupported fp_int_cvt ftype");
    const tag = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    if (rmode === 0 && (opcode === 6 || opcode === 7)) {
      if (ftype !== 3 && ((wide && ftype !== 1) || (!wide && ftype !== 0))) return failAt(bytes, offset, "fmov width mismatch");
      if (opcode === 6) return okInsn(bytes, offset, "fmov", gpr(rd, wide, false) + ", " + fpReg(rn, tag));
      return okInsn(bytes, offset, "fmov", fpReg(rd, tag) + ", " + gpr(rn, wide, false));
    }
    if (rmode === 0 && (opcode === 2 || opcode === 3)) {
      return okInsn(bytes, offset, opcode === 2 ? "scvtf" : "ucvtf", fpReg(rd, tag) + ", " + gpr(rn, wide, false));
    }
    if (opcode === 0 || opcode === 1 || (rmode === 0 && (opcode === 4 || opcode === 5))) {
      const mnem =
        opcode === 4 ? "fcvtas" :
        opcode === 5 ? "fcvtau" :
        "fcvt" + (["n", "p", "m", "z"][rmode] as string) + (opcode === 0 ? "s" : "u");
      return okInsn(bytes, offset, mnem, gpr(rd, wide, false) + ", " + fpReg(rn, tag));
    }
    return failAt(bytes, offset, "unallocated fp_int_cvt opcode");
  }

  if (kind === "fp2src") {
    const ftype = (word >>> 22) & 3;
    const opcode = (word >>> 12) & 15;
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) return failAt(bytes, offset, "unsupported fp2src ftype");
    const mnems = ["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"];
    if (opcode >= mnems.length) return failAt(bytes, offset, "unallocated fp2src opcode");
    const tag = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    return okInsn(bytes, offset, mnems[opcode] as string, fpReg(rd, tag) + ", " + fpReg(rn, tag) + ", " + fpReg(rm, tag));
  }

  if (kind === "fcsel") {
    const ftype = (word >>> 22) & 3;
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) return failAt(bytes, offset, "unsupported fcsel ftype");
    const tag = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    const cond = COND_CODE[(word >>> 12) & 15] as string;
    return okInsn(bytes, offset, "fcsel", fpReg(rd, tag) + ", " + fpReg(rn, tag) + ", " + fpReg(rm, tag) + ", " + cond);
  }

  if (kind === "fp1src") {
    const ftype = (word >>> 22) & 3;
    const opcode = (word >>> 15) & 0x3f;
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) return failAt(bytes, offset, "unsupported fp1src ftype");
    const tag = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    if (opcode === 0) return okInsn(bytes, offset, "fmov", fpReg(rd, tag) + ", " + fpReg(rn, tag));
    if (opcode === 4 && (ftype === 1 || ftype === 3)) return okInsn(bytes, offset, "fcvt", fpReg(rd, "s") + ", " + fpReg(rn, tag));
    if (opcode === 5 && (ftype === 0 || ftype === 3)) return okInsn(bytes, offset, "fcvt", fpReg(rd, "d") + ", " + fpReg(rn, tag));
    if (opcode === 7 && (ftype === 0 || ftype === 1)) return okInsn(bytes, offset, "fcvt", fpReg(rd, "h") + ", " + fpReg(rn, tag));
    if (opcode === 6 && ftype === 1) return okInsn(bytes, offset, "bfcvt", fpReg(rd, "h") + ", " + fpReg(rn, "s"));
    const map: Record<number, string> = {
      1: "fabs", 2: "fneg", 3: "fsqrt",
      8: "frintn", 9: "frintp", 10: "frintm", 11: "frintz", 12: "frinta", 14: "frintx", 15: "frinti",
    };
    const mnem = map[opcode];
    if (mnem === undefined) return failAt(bytes, offset, "unallocated fp1src opcode");
    return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + fpReg(rn, tag));
  }

  if (kind === "fcmp") {
    const ftype = (word >>> 22) & 3;
    const opc = (word >>> 3) & 3;
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) return failAt(bytes, offset, "unsupported fcmp ftype");
    const isZero = (opc & 1) === 1;
    if (isZero && rm !== 0) return failAt(bytes, offset, "fcmp #0.0 with nonzero Rm");
    const tag = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    const mnem = (opc & 2) === 0 ? "fcmp" : "fcmpe";
    return okInsn(bytes, offset, mnem, fpReg(rn, tag) + ", " + (isZero ? "#0.0" : fpReg(rm, tag)));
  }

  if (kind === "fp_imm") {
    const ftype = (word >>> 22) & 3;
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) return failAt(bytes, offset, "unsupported fp_imm ftype");
    const imm8 = (word >>> 13) & 0xff;
    const tag = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    return okInsn(bytes, offset, "fmov", fpReg(rd, tag) + ", #" + hexSigned(imm8));
  }

  const q = (word >>> 30) & 1;
  const u = (word >>> 29) & 1;
  const size = (word >>> 22) & 3;

  if (kind === "neon_3same") {
    const opcode = (word >>> 11) & 31;
    if (opcode === 3) {
      const arr = q === 1 ? "16b" : "8b";
      if (u === 0 && size === 2 && rn === rm) {
        return okInsn(bytes, offset, "mov", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      }
      const mnems = u === 0 ? ["and", "bic", "orr", "orn"] : ["eor", "bsl", "bit", "bif"];
      return okInsn(bytes, offset, mnems[size] as string, vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", " + vecArr(rm, arr));
    }
    const d3Ok = !(size === 3 && q === 0);
    if (d3Ok) {
      const arr = arrName(size, q);
      let mnem = "";
      if (opcode === 16) mnem = u === 0 ? "add" : "sub";
      else if (opcode === 23 && u === 0) mnem = "addp";
      else if (opcode === 1) mnem = u === 0 ? "sqadd" : "uqadd";
      else if (opcode === 5) mnem = u === 0 ? "sqsub" : "uqsub";
      else if (opcode === 6) mnem = u === 0 ? "cmgt" : "cmhi";
      else if (opcode === 7) mnem = u === 0 ? "cmge" : "cmhs";
      else if (opcode === 8) mnem = u === 0 ? "sshl" : "ushl";
      else if (opcode === 9) mnem = u === 0 ? "sqshl" : "uqshl";
      else if (opcode === 10) mnem = u === 0 ? "srshl" : "urshl";
      else if (opcode === 11) mnem = u === 0 ? "sqrshl" : "uqrshl";
      else if (opcode === 17) mnem = u === 0 ? "cmtst" : "cmeq";
      if (mnem !== "") {
        return okInsn(bytes, offset, mnem, vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", " + vecArr(rm, arr));
      }
    }
    if (size !== 3) {
      const arr = arrName(size, q);
      let mnem = "";
      if (opcode === 0) mnem = u === 0 ? "shadd" : "uhadd";
      else if (opcode === 2) mnem = u === 0 ? "srhadd" : "urhadd";
      else if (opcode === 4) mnem = u === 0 ? "shsub" : "uhsub";
      else if (opcode === 19 && u === 0) mnem = "mul";
      else if (opcode === 19 && u === 1 && size === 0) mnem = "pmul";
      else if (opcode === 18) mnem = u === 0 ? "mla" : "mls";
      else if (opcode === 15) mnem = u === 0 ? "saba" : "uaba";
      else if (opcode === 12) mnem = u === 0 ? "smax" : "umax";
      else if (opcode === 13) mnem = u === 0 ? "smin" : "umin";
      else if (opcode === 14) mnem = u === 0 ? "sabd" : "uabd";
      else if (opcode === 20) mnem = u === 0 ? "smaxp" : "umaxp";
      else if (opcode === 21) mnem = u === 0 ? "sminp" : "uminp";
      else if (opcode === 22 && (size === 1 || size === 2)) mnem = u === 0 ? "sqdmulh" : "sqrdmulh";
      if (mnem !== "") {
        return okInsn(bytes, offset, mnem, vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", " + vecArr(rm, arr));
      }
    }
    const sz = size & 1;
    const hi = (size >>> 1) & 1;
    if (!(sz === 1 && q === 0)) {
      const arr = sz === 0 ? (q === 1 ? "4s" : "2s") : "2d";
      let mnem = "";
      if (u === 0 && hi === 0) {
        if (opcode === 24) mnem = "fmaxnm";
        else if (opcode === 25) mnem = "fmla";
        else if (opcode === 26) mnem = "fadd";
        else if (opcode === 27) mnem = "fmulx";
        else if (opcode === 28) mnem = "fcmeq";
        else if (opcode === 30) mnem = "fmax";
        else if (opcode === 31) mnem = "frecps";
      } else if (u === 0 && hi === 1) {
        if (opcode === 24) mnem = "fminnm";
        else if (opcode === 25) mnem = "fmls";
        else if (opcode === 26) mnem = "fsub";
        else if (opcode === 30) mnem = "fmin";
        else if (opcode === 31) mnem = "frsqrts";
      } else if (u === 1 && hi === 0) {
        if (opcode === 24) mnem = "fmaxnmp";
        else if (opcode === 26) mnem = "faddp";
        else if (opcode === 27) mnem = "fmul";
        else if (opcode === 28) mnem = "fcmge";
        else if (opcode === 29) mnem = "facge";
        else if (opcode === 30) mnem = "fmaxp";
        else if (opcode === 31) mnem = "fdiv";
      } else {
        if (opcode === 24) mnem = "fminnmp";
        else if (opcode === 26) mnem = "fabd";
        else if (opcode === 28) mnem = "fcmgt";
        else if (opcode === 29) mnem = "facgt";
        else if (opcode === 30) mnem = "fminp";
      }
      if (mnem !== "") {
        return okInsn(bytes, offset, mnem, vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", " + vecArr(rm, arr));
      }
    }
    return failAt(bytes, offset, "unallocated neon_3same");
  }

  if (kind === "neon_3same_fp16") {
    const a = (word >>> 23) & 1;
    const opcode = (word >>> 11) & 7;
    const arr = q === 1 ? "8h" : "4h";
    let mnem = "";
    if (u === 0 && a === 0) {
      if (opcode === 0) mnem = "fmaxnm";
      else if (opcode === 1) mnem = "fmla";
      else if (opcode === 2) mnem = "fadd";
      else if (opcode === 3) mnem = "fmulx";
      else if (opcode === 4) mnem = "fcmeq";
      else if (opcode === 6) mnem = "fmax";
      else if (opcode === 7) mnem = "frecps";
    } else if (u === 0 && a === 1) {
      if (opcode === 0) mnem = "fminnm";
      else if (opcode === 1) mnem = "fmls";
      else if (opcode === 2) mnem = "fsub";
      else if (opcode === 6) mnem = "fmin";
      else if (opcode === 7) mnem = "frsqrts";
    } else if (u === 1 && a === 0) {
      if (opcode === 0) mnem = "fmaxnmp";
      else if (opcode === 2) mnem = "faddp";
      else if (opcode === 3) mnem = "fmul";
      else if (opcode === 4) mnem = "fcmge";
      else if (opcode === 5) mnem = "facge";
      else if (opcode === 6) mnem = "fmaxp";
      else if (opcode === 7) mnem = "fdiv";
    } else {
      if (opcode === 0) mnem = "fminnmp";
      else if (opcode === 2) mnem = "fabd";
      else if (opcode === 4) mnem = "fcmgt";
      else if (opcode === 5) mnem = "facgt";
      else if (opcode === 6) mnem = "fminp";
    }
    if (mnem !== "") {
      return okInsn(bytes, offset, mnem, vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", " + vecArr(rm, arr));
    }
    return failAt(bytes, offset, "unallocated neon_3same_fp16");
  }

  if (kind === "neon_3diff") {
    const opcode = (word >>> 12) & 15;
    if (size <= 2) {
      const dstArr = arrName(size + 1, 1);
      const narrowArr = arrName(size, q);
      if (opcode === 4 || opcode === 6) {
        const mnem =
          opcode === 4
            ? (u === 0 ? (q === 1 ? "addhn2" : "addhn") : (q === 1 ? "raddhn2" : "raddhn"))
            : (u === 0 ? (q === 1 ? "subhn2" : "subhn") : (q === 1 ? "rsubhn2" : "rsubhn"));
        return okInsn(bytes, offset, mnem, vecArr(rd, narrowArr) + ", " + vecArr(rn, dstArr) + ", " + vecArr(rm, dstArr));
      }
      if (opcode === 1 || opcode === 3) {
        const mnem =
          opcode === 1
            ? (u === 0 ? (q === 1 ? "saddw2" : "saddw") : (q === 1 ? "uaddw2" : "uaddw"))
            : (u === 0 ? (q === 1 ? "ssubw2" : "ssubw") : (q === 1 ? "usubw2" : "usubw"));
        return okInsn(bytes, offset, mnem, vecArr(rd, dstArr) + ", " + vecArr(rn, dstArr) + ", " + vecArr(rm, narrowArr));
      }
      let mnem = "";
      if (opcode === 0) mnem = u === 0 ? (q === 1 ? "saddl2" : "saddl") : (q === 1 ? "uaddl2" : "uaddl");
      else if (opcode === 2) mnem = u === 0 ? (q === 1 ? "ssubl2" : "ssubl") : (q === 1 ? "usubl2" : "usubl");
      else if (opcode === 5) mnem = u === 0 ? (q === 1 ? "sabal2" : "sabal") : (q === 1 ? "uabal2" : "uabal");
      else if (opcode === 7) mnem = u === 0 ? (q === 1 ? "sabdl2" : "sabdl") : (q === 1 ? "uabdl2" : "uabdl");
      else if (opcode === 8) mnem = u === 0 ? (q === 1 ? "smlal2" : "smlal") : (q === 1 ? "umlal2" : "umlal");
      else if (opcode === 9 && u === 0 && size >= 1) mnem = q === 1 ? "sqdmlal2" : "sqdmlal";
      else if (opcode === 10) mnem = u === 0 ? (q === 1 ? "smlsl2" : "smlsl") : (q === 1 ? "umlsl2" : "umlsl");
      else if (opcode === 11 && u === 0 && size >= 1) mnem = q === 1 ? "sqdmlsl2" : "sqdmlsl";
      else if (opcode === 12) mnem = u === 0 ? (q === 1 ? "smull2" : "smull") : (q === 1 ? "umull2" : "umull");
      else if (opcode === 13 && u === 0 && size >= 1) mnem = q === 1 ? "sqdmull2" : "sqdmull";
      else if (opcode === 14 && u === 0 && size === 0) mnem = q === 1 ? "pmull2" : "pmull";
      if (mnem !== "") {
        return okInsn(bytes, offset, mnem, vecArr(rd, dstArr) + ", " + vecArr(rn, narrowArr) + ", " + vecArr(rm, narrowArr));
      }
    }
    if (u === 0 && size === 3 && opcode === 14) {
      const mnem = q === 1 ? "pmull2" : "pmull";
      const srcArr = q === 1 ? "2d" : "1d";
      return okInsn(bytes, offset, mnem, vecArr(rd, "1q") + ", " + vecArr(rn, srcArr) + ", " + vecArr(rm, srcArr));
    }
    return failAt(bytes, offset, "unallocated neon_3diff");
  }

  if (kind === "neon_dotprod") {
    const dstArr = q === 1 ? "4s" : "2s";
    const srcArr = q === 1 ? "16b" : "8b";
    const mnem = u === 0 ? "sdot" : "udot";
    return okInsn(bytes, offset, mnem, vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", " + vecArr(rm, srcArr));
  }

  if (kind === "neon_aes") {
    const op = (word >>> 12) & 3;
    const mnems = ["aese", "aesd", "aesmc", "aesimc"];
    return okInsn(bytes, offset, mnems[op] as string, vecArr(rd, "16b") + ", " + vecArr(rn, "16b"));
  }

  if (kind === "neon_sha2reg") {
    const op = (word >>> 12) & 31;
    if (op === 0) return okInsn(bytes, offset, "sha1h", fpReg(rd, "s") + ", " + fpReg(rn, "s"));
    if (op === 1) return okInsn(bytes, offset, "sha1su1", vecArr(rd, "4s") + ", " + vecArr(rn, "4s"));
    if (op === 2) return okInsn(bytes, offset, "sha256su0", vecArr(rd, "4s") + ", " + vecArr(rn, "4s"));
    return failAt(bytes, offset, "unallocated neon_sha2reg");
  }

  if (kind === "neon_sha3reg") {
    const op = (word >>> 12) & 7;
    if (op <= 2) {
      const mnems = ["sha1c", "sha1p", "sha1m"];
      return okInsn(bytes, offset, mnems[op] as string, fpReg(rd, "q") + ", " + fpReg(rn, "s") + ", " + vecArr(rm, "4s"));
    }
    if (op === 3) return okInsn(bytes, offset, "sha1su0", vecArr(rd, "4s") + ", " + vecArr(rn, "4s") + ", " + vecArr(rm, "4s"));
    if (op === 4 || op === 5) {
      return okInsn(bytes, offset, op === 4 ? "sha256h" : "sha256h2", fpReg(rd, "q") + ", " + fpReg(rn, "q") + ", " + vecArr(rm, "4s"));
    }
    if (op === 6) return okInsn(bytes, offset, "sha256su1", vecArr(rd, "4s") + ", " + vecArr(rn, "4s") + ", " + vecArr(rm, "4s"));
    return failAt(bytes, offset, "unallocated neon_sha3reg");
  }

  if (kind === "neon_i8mm_vec") {
    const op6 = (word >>> 10) & 0x3f;
    if (op6 === 0x27) {
      const dstArr = q === 1 ? "4s" : "2s";
      const srcArr = q === 1 ? "16b" : "8b";
      return okInsn(bytes, offset, "usdot", vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", " + vecArr(rm, srcArr));
    }
    const mnem = op6 === 0x2b ? "usmmla" : (u === 0 ? "smmla" : "ummla");
    return okInsn(bytes, offset, mnem, vecArr(rd, "4s") + ", " + vecArr(rn, "16b") + ", " + vecArr(rm, "16b"));
  }

  if (kind === "neon_bf16_vec") {
    const op6 = (word >>> 10) & 0x3f;
    const a = (word >>> 23) & 1;
    if (a === 0 && op6 === 0x3f) {
      const dstArr = q === 1 ? "4s" : "2s";
      const srcArr = q === 1 ? "8h" : "4h";
      return okInsn(bytes, offset, "bfdot", vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", " + vecArr(rm, srcArr));
    }
    if (a === 0 && op6 === 0x3b) {
      return okInsn(bytes, offset, "bfmmla", vecArr(rd, "4s") + ", " + vecArr(rn, "8h") + ", " + vecArr(rm, "8h"));
    }
    return okInsn(bytes, offset, q === 1 ? "bfmlalt" : "bfmlalb", vecArr(rd, "4s") + ", " + vecArr(rn, "8h") + ", " + vecArr(rm, "8h"));
  }

  if (kind === "neon_copy") {
    const imm5 = (word >>> 16) & 31;
    const imm4 = (word >>> 11) & 15;
    if (imm5 === 0) return failAt(bytes, offset, "neon_copy imm5=0");
    // Trailing zeros of imm5 gives lane size 0..3; imm5=16 gives 4 (invalid).
    const tz = 31 - Math.clz32(imm5 & -imm5);
    if (tz > 3) return failAt(bytes, offset, "neon_copy imm5=16");
    const laneTags = ["b", "h", "s", "d"];
    const tag = laneTags[tz] as string;
    const dstIdx = imm5 >>> (tz + 1);
    if (u === 1) {
      if (q !== 1) return failAt(bytes, offset, "neon INS element requires Q=1");
      const srcIdx = imm4 >>> tz;
      return okInsn(bytes, offset, "mov", "v" + String(rd) + "." + tag + "[" + String(dstIdx) + "], v" + String(rn) + "." + tag + "[" + String(srcIdx) + "]");
    }
    if (imm4 === 0) {
      if (q === 0 && tz === 3) return failAt(bytes, offset, "64-bit DUP elem with D");
      return okInsn(bytes, offset, "dup", vecArr(rd, arrName(tz, q)) + ", v" + String(rn) + "." + tag + "[" + String(dstIdx) + "]");
    }
    if (imm4 === 1) {
      if (imm5 !== (1 << tz) || (q === 0 && tz === 3)) return failAt(bytes, offset, "invalid DUP gen");
      return okInsn(bytes, offset, "dup", vecArr(rd, arrName(tz, q)) + ", " + gpr(rn, tz === 3, false));
    }
    if (imm4 === 3) {
      if (q !== 1) return failAt(bytes, offset, "INS gen requires Q=1");
      return okInsn(bytes, offset, "mov", "v" + String(rd) + "." + tag + "[" + String(dstIdx) + "], " + gpr(rn, tz === 3, false));
    }
    if (imm4 === 5) {
      if ((q === 0 && tz >= 2) || (q === 1 && tz >= 3)) return failAt(bytes, offset, "invalid SMOV");
      return okInsn(bytes, offset, "smov", gpr(rd, q === 1, false) + ", v" + String(rn) + "." + tag + "[" + String(dstIdx) + "]");
    }
    if (imm4 === 7) {
      if ((q === 0 && tz === 3) || (q === 1 && tz !== 3)) return failAt(bytes, offset, "invalid UMOV");
      const mnem = tz >= 2 ? "mov" : "umov";
      return okInsn(bytes, offset, mnem, gpr(rd, q === 1, false) + ", v" + String(rn) + "." + tag + "[" + String(dstIdx) + "]");
    }
    return failAt(bytes, offset, "unallocated neon_copy");
  }

  if (kind === "neon_perm") {
    if (size === 3 && q === 0) return failAt(bytes, offset, "64-bit permute with D");
    const opcode = (word >>> 12) & 7;
    const mnems = ["", "uzp1", "trn1", "zip1", "", "uzp2", "trn2", "zip2"];
    const mnem = mnems[opcode] as string;
    if (mnem === "") return failAt(bytes, offset, "unallocated neon_perm");
    const arr = arrName(size, q);
    return okInsn(bytes, offset, mnem, vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", " + vecArr(rm, arr));
  }

  if (kind === "neon_ext") {
    const imm4 = (word >>> 11) & 15;
    if (q === 0 && imm4 >= 8) return failAt(bytes, offset, "64-bit EXT imm4 >= 8");
    const arr = q === 1 ? "16b" : "8b";
    return okInsn(bytes, offset, "ext", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", " + vecArr(rm, arr) + ", #" + String(imm4));
  }

  if (kind === "neon_tbl") {
    const len = (word >>> 13) & 3;
    const isTbx = ((word >>> 12) & 1) === 1;
    const arr = q === 1 ? "16b" : "8b";
    const list: string[] = [];
    for (let i = 0; i <= len; i++) {
      list.push(vecArr((rn + i) & 31, "16b"));
    }
    return okInsn(bytes, offset, isTbx ? "tbx" : "tbl", vecArr(rd, arr) + ", {" + list.join(", ") + "}, " + vecArr(rm, arr));
  }

  if (kind === "neon_2misc") {
    const opcode = (word >>> 12) & 31;
    if (u === 0 && opcode === 0 && size <= 2) {
      const arr = arrName(size, q);
      return okInsn(bytes, offset, "rev64", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    }
    if (u === 1 && opcode === 0 && size <= 1) {
      const arr = arrName(size, q);
      return okInsn(bytes, offset, "rev32", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    }
    if (u === 0 && opcode === 1 && size === 0) {
      const arr = arrName(0, q);
      return okInsn(bytes, offset, "rev16", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    }
    if (opcode === 5 && size === 0) {
      const arr = arrName(0, q);
      return okInsn(bytes, offset, u === 0 ? "cnt" : "mvn", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    }
    if (u === 1 && opcode === 5 && size === 1) {
      const arr = arrName(0, q);
      return okInsn(bytes, offset, "rbit", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    }
    if (opcode === 4 && size <= 2) {
      const arr = arrName(size, q);
      return okInsn(bytes, offset, u === 0 ? "cls" : "clz", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    }
    if ((opcode === 2 || opcode === 6) && size <= 2) {
      const srcArr = arrName(size, q);
      const dstArr = size === 2 && q === 0 ? "1d" : arrName(size + 1, q);
      const mnem = opcode === 6 ? (u === 0 ? "sadalp" : "uadalp") : (u === 0 ? "saddlp" : "uaddlp");
      return okInsn(bytes, offset, mnem, vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr));
    }
    if ((opcode === 18 || opcode === 20) && size <= 2) {
      const dstArr = arrName(size, q);
      const srcArr = arrName(size + 1, 1);
      const mnem =
        opcode === 18
          ? (u === 0 ? (q === 1 ? "xtn2" : "xtn") : (q === 1 ? "sqxtun2" : "sqxtun"))
          : (u === 0 ? (q === 1 ? "sqxtn2" : "sqxtn") : (q === 1 ? "uqxtn2" : "uqxtn"));
      return okInsn(bytes, offset, mnem, vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr));
    }
    if (u === 1 && opcode === 19 && size <= 2) {
      const dstArr = arrName(size + 1, 1);
      const srcArr = arrName(size, q);
      return okInsn(
        bytes,
        offset,
        q === 1 ? "shll2" : "shll",
        vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", #" + String(8 << size),
      );
    }
    if (!(size === 3 && q === 0)) {
      const arr = arrName(size, q);
      if (opcode === 3) return okInsn(bytes, offset, u === 0 ? "suqadd" : "usqadd", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 7) return okInsn(bytes, offset, u === 0 ? "sqabs" : "sqneg", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 11) return okInsn(bytes, offset, u === 0 ? "abs" : "neg", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 8) return okInsn(bytes, offset, u === 0 ? "cmgt" : "cmge", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0");
      if (opcode === 9) return okInsn(bytes, offset, u === 0 ? "cmeq" : "cmle", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0");
      if (opcode === 10 && u === 0) return okInsn(bytes, offset, "cmlt", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0");
    }
    const sz = size & 1;
    const hi = (size >>> 1) & 1;
    if (opcode === 23 && u === 0 && hi === 0) {
      const dstArr = sz === 0 ? "4s" : "2d";
      const srcArr = sz === 0 ? (q === 1 ? "8h" : "4h") : (q === 1 ? "4s" : "2s");
      return okInsn(bytes, offset, q === 1 ? "fcvtl2" : "fcvtl", vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr));
    }
    if (opcode === 22 && u === 0 && hi === 0) {
      const dstArr = sz === 0 ? (q === 1 ? "8h" : "4h") : (q === 1 ? "4s" : "2s");
      const srcArr = sz === 0 ? "4s" : "2d";
      return okInsn(bytes, offset, q === 1 ? "fcvtn2" : "fcvtn", vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr));
    }
    if (opcode === 22 && u === 1 && hi === 0 && sz === 1) {
      const dstArr = q === 1 ? "4s" : "2s";
      return okInsn(bytes, offset, q === 1 ? "fcvtxn2" : "fcvtxn", vecArr(rd, dstArr) + ", " + vecArr(rn, "2d"));
    }
    if (opcode === 22 && u === 0 && hi === 1 && sz === 0) {
      const dstArr = q === 1 ? "8h" : "4h";
      return okInsn(bytes, offset, q === 1 ? "bfcvtn2" : "bfcvtn", vecArr(rd, dstArr) + ", " + vecArr(rn, "4s"));
    }
    if (!(sz === 1 && q === 0)) {
      const arr = sz === 0 ? (q === 1 ? "4s" : "2s") : "2d";
      if (hi === 1) {
        if (opcode === 12) return okInsn(bytes, offset, u === 0 ? "fcmgt" : "fcmge", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0.0");
        if (opcode === 13) return okInsn(bytes, offset, u === 0 ? "fcmeq" : "fcmle", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0.0");
        if (opcode === 14 && u === 0) return okInsn(bytes, offset, "fcmlt", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0.0");
        if (opcode === 15) return okInsn(bytes, offset, u === 0 ? "fabs" : "fneg", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 24 && u === 0) return okInsn(bytes, offset, "frintp", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 25) return okInsn(bytes, offset, u === 0 ? "frintz" : "frinti", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 26) return okInsn(bytes, offset, u === 0 ? "fcvtps" : "fcvtpu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 27) return okInsn(bytes, offset, u === 0 ? "fcvtzs" : "fcvtzu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 29) return okInsn(bytes, offset, u === 0 ? "frecpe" : "frsqrte", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 31 && u === 1) return okInsn(bytes, offset, "fsqrt", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      } else {
        if (opcode === 24) return okInsn(bytes, offset, u === 0 ? "frintn" : "frinta", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 25) return okInsn(bytes, offset, u === 0 ? "frintm" : "frintx", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 26) return okInsn(bytes, offset, u === 0 ? "fcvtns" : "fcvtnu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 27) return okInsn(bytes, offset, u === 0 ? "fcvtms" : "fcvtmu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 28) return okInsn(bytes, offset, u === 0 ? "fcvtas" : "fcvtau", vecArr(rd, arr) + ", " + vecArr(rn, arr));
        if (opcode === 29) return okInsn(bytes, offset, u === 0 ? "scvtf" : "ucvtf", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      }
    }
    return failAt(bytes, offset, "unallocated neon_2misc");
  }

  if (kind === "neon_2misc_fp16") {
    const a = (word >>> 23) & 1;
    const opcode = (word >>> 12) & 31;
    const arr = q === 1 ? "8h" : "4h";
    if (a === 1) {
      if (opcode === 12) return okInsn(bytes, offset, u === 0 ? "fcmgt" : "fcmge", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0.0");
      if (opcode === 13) return okInsn(bytes, offset, u === 0 ? "fcmeq" : "fcmle", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0.0");
      if (opcode === 14 && u === 0) return okInsn(bytes, offset, "fcmlt", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #0.0");
      if (opcode === 15) return okInsn(bytes, offset, u === 0 ? "fabs" : "fneg", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 24 && u === 0) return okInsn(bytes, offset, "frintp", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 25) return okInsn(bytes, offset, u === 0 ? "frintz" : "frinti", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 26) return okInsn(bytes, offset, u === 0 ? "fcvtps" : "fcvtpu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 27) return okInsn(bytes, offset, u === 0 ? "fcvtzs" : "fcvtzu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 29) return okInsn(bytes, offset, u === 0 ? "frecpe" : "frsqrte", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 31 && u === 1) return okInsn(bytes, offset, "fsqrt", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    } else {
      if (opcode === 24) return okInsn(bytes, offset, u === 0 ? "frintn" : "frinta", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 25) return okInsn(bytes, offset, u === 0 ? "frintm" : "frintx", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 26) return okInsn(bytes, offset, u === 0 ? "fcvtns" : "fcvtnu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 27) return okInsn(bytes, offset, u === 0 ? "fcvtms" : "fcvtmu", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 28) return okInsn(bytes, offset, u === 0 ? "fcvtas" : "fcvtau", vecArr(rd, arr) + ", " + vecArr(rn, arr));
      if (opcode === 29) return okInsn(bytes, offset, u === 0 ? "scvtf" : "ucvtf", vecArr(rd, arr) + ", " + vecArr(rn, arr));
    }
    return failAt(bytes, offset, "unallocated neon_2misc_fp16");
  }

  if (kind === "neon_across") {
    const opcode = (word >>> 12) & 31;
    const intOk = size === 0 || size === 1 || (size === 2 && q === 1);
    if (intOk) {
      const arr = arrName(size, q);
      if (opcode === 3) {
        const tag = size === 0 ? "h" : size === 1 ? "s" : "d";
        return okInsn(bytes, offset, u === 0 ? "saddlv" : "uaddlv", fpReg(rd, tag) + ", " + vecArr(rn, arr));
      }
      if (opcode === 10 || opcode === 26 || (opcode === 27 && u === 0)) {
        const tag = size === 0 ? "b" : size === 1 ? "h" : "s";
        const mnem = opcode === 10 ? (u === 0 ? "smaxv" : "umaxv") : opcode === 26 ? (u === 0 ? "sminv" : "uminv") : "addv";
        return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + vecArr(rn, arr));
      }
    }
    if (q === 1 && u === 1 && (size & 1) === 0) {
      const isMin = (size & 2) !== 0;
      if (opcode === 12) return okInsn(bytes, offset, isMin ? "fminnmv" : "fmaxnmv", fpReg(rd, "s") + ", " + vecArr(rn, "4s"));
      if (opcode === 15) return okInsn(bytes, offset, isMin ? "fminv" : "fmaxv", fpReg(rd, "s") + ", " + vecArr(rn, "4s"));
    }
    if (u === 0 && (size & 1) === 0) {
      const isMin = (size & 2) !== 0;
      const arr = q === 1 ? "8h" : "4h";
      if (opcode === 12) return okInsn(bytes, offset, isMin ? "fminnmv" : "fmaxnmv", fpReg(rd, "h") + ", " + vecArr(rn, arr));
      if (opcode === 15) return okInsn(bytes, offset, isMin ? "fminv" : "fmaxv", fpReg(rd, "h") + ", " + vecArr(rn, arr));
    }
    return failAt(bytes, offset, "unallocated neon_across");
  }

  if (kind === "neon_modimm_fp16") {
    const imm8 = (((word >>> 16) & 7) << 5) | rn;
    const arr = q === 1 ? "8h" : "4h";
    return okInsn(bytes, offset, "fmov", vecArr(rd, arr) + ", #" + hexSigned(imm8));
  }

  if (kind === "neon_indexed") {
    const lBit = (word >>> 21) & 1;
    const mBit = (word >>> 20) & 1;
    const rmLow = (word >>> 16) & 15;
    const opcode = (word >>> 12) & 15;
    const hBit = (word >>> 11) & 1;
    if (size === 2 && opcode === 14) {
      const vm = (mBit << 4) | rmLow;
      const idx = (hBit << 1) | lBit;
      const dstArr = q === 1 ? "4s" : "2s";
      const srcArr = q === 1 ? "16b" : "8b";
      return okInsn(
        bytes,
        offset,
        u === 0 ? "sdot" : "udot",
        vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", v" + String(vm) + ".4b[" + String(idx) + "]",
      );
    }
    if (u === 0 && opcode === 15) {
      if (size === 2 || size === 0) {
        const vm = (mBit << 4) | rmLow;
        const idx = (hBit << 1) | lBit;
        const dstArr = q === 1 ? "4s" : "2s";
        const srcArr = q === 1 ? "16b" : "8b";
        return okInsn(
          bytes,
          offset,
          size === 2 ? "usdot" : "sudot",
          vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", v" + String(vm) + ".4b[" + String(idx) + "]",
        );
      }
      if (size === 1) {
        const vm = (mBit << 4) | rmLow;
        const idx = (hBit << 1) | lBit;
        const dstArr = q === 1 ? "4s" : "2s";
        const srcArr = q === 1 ? "8h" : "4h";
        return okInsn(
          bytes,
          offset,
          "bfdot",
          vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", v" + String(vm) + ".2h[" + String(idx) + "]",
        );
      }
      const idx = (hBit << 2) | (lBit << 1) | mBit;
      return okInsn(
        bytes,
        offset,
        q === 1 ? "bfmlalt" : "bfmlalb",
        vecArr(rd, "4s") + ", " + vecArr(rn, "8h") + ", v" + String(rmLow) + ".h[" + String(idx) + "]",
      );
    }
    if ((opcode === 1 || opcode === 5 || opcode === 9) && (size === 0 || size === 2 || size === 3)) {
      let mnem = "";
      if (u === 0 && opcode === 1) mnem = "fmla";
      else if (u === 0 && opcode === 5) mnem = "fmls";
      else if (u === 0 && opcode === 9) mnem = "fmul";
      else if (u === 1 && opcode === 9) mnem = "fmulx";
      if (mnem !== "") {
        if (size === 3 && (q === 0 || lBit !== 0)) return failAt(bytes, offset, "invalid F64 indexed FP");
        const vm = size === 0 ? rmLow : ((mBit << 4) | rmLow);
        const idx = size === 0 ? ((hBit << 2) | (lBit << 1) | mBit) : size === 2 ? ((hBit << 1) | lBit) : hBit;
        const arr = size === 0 ? (q === 1 ? "8h" : "4h") : size === 2 ? (q === 1 ? "4s" : "2s") : "2d";
        const tag = size === 0 ? "h" : size === 2 ? "s" : "d";
        return okInsn(
          bytes,
          offset,
          mnem,
          vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", v" + String(vm) + "." + tag + "[" + String(idx) + "]",
        );
      }
    }
    if (size === 1 || size === 2) {
      const vm = size === 1 ? rmLow : ((mBit << 4) | rmLow);
      const idx = size === 1 ? ((hBit << 2) | (lBit << 1) | mBit) : ((hBit << 1) | lBit);
      const tag = size === 1 ? "h" : "s";
      let same = "";
      if (u === 1 && opcode === 0) same = "mla";
      else if (u === 1 && opcode === 4) same = "mls";
      else if (u === 0 && opcode === 8) same = "mul";
      else if (u === 0 && opcode === 12) same = "sqdmulh";
      else if (u === 0 && opcode === 13) same = "sqrdmulh";
      if (same !== "") {
        const arr = size === 1 ? (q === 1 ? "8h" : "4h") : (q === 1 ? "4s" : "2s");
        return okInsn(
          bytes,
          offset,
          same,
          vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", v" + String(vm) + "." + tag + "[" + String(idx) + "]",
        );
      }
      let lng = "";
      if (opcode === 2) lng = u === 0 ? (q === 1 ? "smlal2" : "smlal") : (q === 1 ? "umlal2" : "umlal");
      else if (opcode === 3 && u === 0) lng = q === 1 ? "sqdmlal2" : "sqdmlal";
      else if (opcode === 6) lng = u === 0 ? (q === 1 ? "smlsl2" : "smlsl") : (q === 1 ? "umlsl2" : "umlsl");
      else if (opcode === 7 && u === 0) lng = q === 1 ? "sqdmlsl2" : "sqdmlsl";
      else if (opcode === 10) lng = u === 0 ? (q === 1 ? "smull2" : "smull") : (q === 1 ? "umull2" : "umull");
      else if (opcode === 11 && u === 0) lng = q === 1 ? "sqdmull2" : "sqdmull";
      if (lng !== "") {
        const dstArr = size === 1 ? "4s" : "2d";
        const srcArr = size === 1 ? (q === 1 ? "8h" : "4h") : (q === 1 ? "4s" : "2s");
        return okInsn(
          bytes,
          offset,
          lng,
          vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", v" + String(vm) + "." + tag + "[" + String(idx) + "]",
        );
      }
    }
    return failAt(bytes, offset, "unallocated neon_indexed");
  }

  if (kind === "neon_modimm") {
    const cmode = (word >>> 12) & 15;
    const imm8 = (((word >>> 16) & 7) << 5) | rn;
    const arr32 = q === 1 ? "4s" : "2s";
    const arr16 = q === 1 ? "8h" : "4h";
    const arr8 = q === 1 ? "16b" : "8b";
    if (u === 0) {
      if (cmode <= 7) {
        const mnem = (cmode & 1) === 0 ? "movi" : "orr";
        return okInsn(bytes, offset, mnem, vecArr(rd, arr32) + ", #" + hexSigned(imm8));
      }
      if (cmode <= 11) {
        const mnem = (cmode & 1) === 0 ? "movi" : "orr";
        return okInsn(bytes, offset, mnem, vecArr(rd, arr16) + ", #" + hexSigned(imm8));
      }
      if (cmode === 12 || cmode === 13) return okInsn(bytes, offset, "movi", vecArr(rd, arr32) + ", #" + hexSigned(imm8));
      if (cmode === 14) return okInsn(bytes, offset, "movi", vecArr(rd, arr8) + ", #" + hexSigned(imm8));
      return okInsn(bytes, offset, "fmov", vecArr(rd, arr32) + ", #" + hexSigned(imm8));
    }
    if (cmode <= 7) {
      const mnem = (cmode & 1) === 0 ? "mvni" : "bic";
      return okInsn(bytes, offset, mnem, vecArr(rd, arr32) + ", #" + hexSigned(imm8));
    }
    if (cmode <= 11) {
      const mnem = (cmode & 1) === 0 ? "mvni" : "bic";
      return okInsn(bytes, offset, mnem, vecArr(rd, arr16) + ", #" + hexSigned(imm8));
    }
    if (cmode === 12 || cmode === 13) return okInsn(bytes, offset, "mvni", vecArr(rd, arr32) + ", #" + hexSigned(imm8));
    if (cmode === 14) {
      const dst = q === 1 ? vecArr(rd, "2d") : fpReg(rd, "d");
      return okInsn(bytes, offset, "movi", dst + ", #" + hexSigned(imm8));
    }
    if (cmode === 15 && q === 1) return okInsn(bytes, offset, "fmov", vecArr(rd, "2d") + ", #" + hexSigned(imm8));
    return failAt(bytes, offset, "unallocated neon_modimm");
  }

  if (kind === "neon_scalar_addp") {
    return okInsn(bytes, offset, "addp", fpReg(rd, "d") + ", " + vecArr(rn, "2d"));
  }

  if (kind === "neon_scalar_fp_pairwise") {
    const isMin = ((word >>> 23) & 1) !== 0;
    const sz = (word >>> 22) & 1;
    const opcode = (word >>> 12) & 31;
    let mnem = "";
    if (opcode === 12) mnem = isMin ? "fminnmp" : "fmaxnmp";
    else if (opcode === 13 && !isMin) mnem = "faddp";
    else if (opcode === 15) mnem = isMin ? "fminp" : "fmaxp";
    if (mnem !== "") {
      const isFp16 = u === 0;
      const tag = isFp16 ? "h" : sz === 0 ? "s" : "d";
      const arr = isFp16 ? "2h" : sz === 0 ? "2s" : "2d";
      return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + vecArr(rn, arr));
    }
    return failAt(bytes, offset, "unallocated neon_scalar_fp_pairwise");
  }

  if (kind === "neon_scalar_2misc_fp16") {
    const a = (word >>> 23) & 1;
    const opcode = (word >>> 12) & 31;
    if (a === 0) {
      if (opcode === 26) return okInsn(bytes, offset, u === 0 ? "fcvtns" : "fcvtnu", fpReg(rd, "h") + ", " + fpReg(rn, "h"));
      if (opcode === 27) return okInsn(bytes, offset, u === 0 ? "fcvtms" : "fcvtmu", fpReg(rd, "h") + ", " + fpReg(rn, "h"));
      if (opcode === 28) return okInsn(bytes, offset, u === 0 ? "fcvtas" : "fcvtau", fpReg(rd, "h") + ", " + fpReg(rn, "h"));
      if (opcode === 29) return okInsn(bytes, offset, u === 0 ? "scvtf" : "ucvtf", fpReg(rd, "h") + ", " + fpReg(rn, "h"));
    } else {
      if (opcode === 12) return okInsn(bytes, offset, u === 0 ? "fcmgt" : "fcmge", fpReg(rd, "h") + ", " + fpReg(rn, "h") + ", #0.0");
      if (opcode === 13) return okInsn(bytes, offset, u === 0 ? "fcmeq" : "fcmle", fpReg(rd, "h") + ", " + fpReg(rn, "h") + ", #0.0");
      if (opcode === 14 && u === 0) return okInsn(bytes, offset, "fcmlt", fpReg(rd, "h") + ", " + fpReg(rn, "h") + ", #0.0");
      if (opcode === 26) return okInsn(bytes, offset, u === 0 ? "fcvtps" : "fcvtpu", fpReg(rd, "h") + ", " + fpReg(rn, "h"));
      if (opcode === 27) return okInsn(bytes, offset, u === 0 ? "fcvtzs" : "fcvtzu", fpReg(rd, "h") + ", " + fpReg(rn, "h"));
      if (opcode === 29) return okInsn(bytes, offset, u === 0 ? "frecpe" : "frsqrte", fpReg(rd, "h") + ", " + fpReg(rn, "h"));
    }
    return failAt(bytes, offset, "unallocated neon_scalar_2misc_fp16");
  }

  if (kind === "neon_scalar_frecps_fp16") {
    const a = (word >>> 23) & 1;
    return okInsn(bytes, offset, a === 0 ? "frecps" : "frsqrts", fpReg(rd, "h") + ", " + fpReg(rn, "h") + ", " + fpReg(rm, "h"));
  }

  if (kind === "neon_scalar_cvtf") {
    const tag = ((word >>> 22) & 1) === 0 ? "s" : "d";
    const mnem = u === 0 ? "scvtf" : "ucvtf";
    return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + fpReg(rn, tag));
  }

  if (kind === "neon_scalar_fcvtz") {
    const tag = ((word >>> 22) & 1) === 0 ? "s" : "d";
    const mnem = u === 0 ? "fcvtzs" : "fcvtzu";
    return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + fpReg(rn, tag));
  }

  if (kind === "neon_scalar_frecpe") {
    const tag = ((word >>> 22) & 1) === 0 ? "s" : "d";
    const mnem = u === 0 ? "frecpe" : "frsqrte";
    return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + fpReg(rn, tag));
  }

  if (kind === "neon_scalar_frecps") {
    const hi = (word >>> 23) & 1;
    const tag = ((word >>> 22) & 1) === 0 ? "s" : "d";
    const mnem = hi === 0 ? "frecps" : "frsqrts";
    return okInsn(bytes, offset, mnem, fpReg(rd, tag) + ", " + fpReg(rn, tag) + ", " + fpReg(rm, tag));
  }

  if (kind === "neon_shimm") {
    const immh = (word >>> 19) & 15;
    if (immh === 0) return failAt(bytes, offset, "neon_shimm immh=0");
    const immb = (word >>> 16) & 7;
    const opcode = (word >>> 11) & 31;
    const immhb = (immh << 3) | immb;
    if ((opcode === 16 || opcode === 17 || opcode === 18 || opcode === 19) && (immh & 8) === 0) {
      const szIdx = (immh & 4) !== 0 ? 2 : (immh & 2) !== 0 ? 1 : 0;
      const esize = 8 << szIdx;
      const dstArr = arrName(szIdx, q);
      const srcArr = arrName(szIdx + 1, 1);
      const baseMnem =
        opcode === 16 ? (u === 0 ? "shrn" : "sqshrun") :
        opcode === 17 ? (u === 0 ? "rshrn" : "sqrshrun") :
        opcode === 18 ? (u === 0 ? "sqshrn" : "uqshrn") :
        (u === 0 ? "sqrshrn" : "uqrshrn");
      return okInsn(
        bytes,
        offset,
        q === 1 ? baseMnem + "2" : baseMnem,
        vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", #" + String(2 * esize - immhb),
      );
    }
    if (opcode === 20 && (immh & 8) === 0) {
      const szIdx = (immh & 4) !== 0 ? 2 : (immh & 2) !== 0 ? 1 : 0;
      const esize = 8 << szIdx;
      const shift = immhb - esize;
      const dstArr = arrName(szIdx + 1, 1);
      const srcArr = arrName(szIdx, q);
      if (shift === 0) {
        const mnem = u === 0 ? (q === 1 ? "sxtl2" : "sxtl") : (q === 1 ? "uxtl2" : "uxtl");
        return okInsn(bytes, offset, mnem, vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr));
      }
      const mnem = u === 0 ? (q === 1 ? "sshll2" : "sshll") : (q === 1 ? "ushll2" : "ushll");
      return okInsn(bytes, offset, mnem, vecArr(rd, dstArr) + ", " + vecArr(rn, srcArr) + ", #" + String(shift));
    }
    if ((immh & 8) !== 0 && q === 0) return failAt(bytes, offset, "64-bit neon_shimm requires Q=1");
    const szIdx = (immh & 8) !== 0 ? 3 : (immh & 4) !== 0 ? 2 : (immh & 2) !== 0 ? 1 : 0;
    const esize = 8 << szIdx;
    const arr = arrName(szIdx, q);
    if (opcode === 10 && u === 0) {
      return okInsn(bytes, offset, "shl", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(immhb - esize));
    }
    if (opcode === 10 && u === 1) {
      return okInsn(bytes, offset, "sli", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(immhb - esize));
    }
    if (opcode === 12 && u === 1) {
      return okInsn(bytes, offset, "sqshlu", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(immhb - esize));
    }
    if (opcode === 14) {
      return okInsn(bytes, offset, u === 0 ? "sqshl" : "uqshl", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(immhb - esize));
    }
    if (opcode === 8 && u === 1) {
      return okInsn(bytes, offset, "sri", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(2 * esize - immhb));
    }
    if (opcode === 6) {
      return okInsn(bytes, offset, u === 0 ? "srsra" : "ursra", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(2 * esize - immhb));
    }
    if (opcode === 4) {
      return okInsn(bytes, offset, u === 0 ? "srshr" : "urshr", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(2 * esize - immhb));
    }
    if (opcode === 2) {
      return okInsn(bytes, offset, u === 0 ? "ssra" : "usra", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(2 * esize - immhb));
    }
    if (opcode === 0) {
      return okInsn(bytes, offset, u === 0 ? "sshr" : "ushr", vecArr(rd, arr) + ", " + vecArr(rn, arr) + ", #" + String(2 * esize - immhb));
    }
    return failAt(bytes, offset, "unallocated neon_shimm");
  }

  if (kind === "neon_ldst_multi") {
    const isPost = ((word >>> 23) & 1) !== 0;
    const isLoad = ((word >>> 22) & 1) !== 0;
    const rm = (word >>> 16) & 31;
    if (!isPost && rm !== 0) return failAt(bytes, offset, "non-post-index ld1..4/st1..4 requires Rm=0");
    const opcode = (word >>> 12) & 15;
    let nregs = 0;
    let structNum = 1;
    if (opcode === 7) { nregs = 1; structNum = 1; }
    else if (opcode === 10) { nregs = 2; structNum = 1; }
    else if (opcode === 6) { nregs = 3; structNum = 1; }
    else if (opcode === 2) { nregs = 4; structNum = 1; }
    else if (opcode === 8) { nregs = 2; structNum = 2; }
    else if (opcode === 4) { nregs = 3; structNum = 3; }
    else if (opcode === 0) { nregs = 4; structNum = 4; }
    else return failAt(bytes, offset, "unallocated neon_ldst_multi");
    const bytesPerReg = q === 1 ? 16 : 8;
    const elemSize = (word >>> 10) & 3;
    if (elemSize === 3 && q === 0 && structNum > 1) return failAt(bytes, offset, "ld2..4/st2..4 size=3 requires Q=1");
    const arr = elemSize === 3 && q === 0 ? "1d" : arrName(elemSize, q);
    const list: string[] = [];
    for (let i = 0; i < nregs; i++) list.push(vecArr((rd + i) & 31, arr));
    const base = gpr(rn, true, true);
    let ops = "{" + list.join(", ") + "}, [" + base + "]";
    if (isPost) {
      ops += rm === 31 ? ", #" + String(nregs * bytesPerReg) : ", " + gpr(rm, true, false);
    }
    return okInsn(bytes, offset, (isLoad ? "ld" : "st") + String(structNum), ops);
  }

  if (kind === "neon_ld1r") {
    const isPost = ((word >>> 23) & 1) !== 0;
    const rBit = (word >>> 21) & 1;
    const opcBit = (word >>> 13) & 1;
    const nregs = 1 + rBit + (opcBit === 1 ? 2 : 0);
    const rm = (word >>> 16) & 31;
    if (!isPost && rm !== 0) return failAt(bytes, offset, "non-post-index ld1r..4r requires Rm=0");
    const elemSize = (word >>> 10) & 3;
    const elemBytes = 1 << elemSize;
    const arr = elemSize === 3 && q === 0 ? "1d" : arrName(elemSize, q);
    const list: string[] = [];
    for (let i = 0; i < nregs; i++) list.push(vecArr((rd + i) & 31, arr));
    const base = gpr(rn, true, true);
    let ops = "{" + list.join(", ") + "}, [" + base + "]";
    if (isPost) {
      ops += rm === 31 ? ", #" + String(nregs * elemBytes) : ", " + gpr(rm, true, false);
    }
    return okInsn(bytes, offset, "ld" + String(nregs) + "r", ops);
  }

  return failAt(bytes, offset, "unknown pattern kind");
}

function decodeWordWithOracle(word: number, offset: number, bytes: readonly number[]): WordResult {
  for (let i = 0; i < PATTERNS.length; i++) {
    const entry = PATTERNS[i] as PatternEntry;
    if (((word & entry.mask) >>> 0) === entry.match) {
      const base = renderBaseKind(entry.kind, word, offset, bytes);
      if (base !== null) {
        return base;
      }
      return renderSimdKind(entry.kind, word, offset, bytes);
    }
  }
  return failAt(bytes, offset, "word matches no known AArch64 pattern");
}

/**
 * Decodes a byte sequence with the second independent AArch64 decoder.
 * Fails closed on unaligned lengths or unrecognized 32-bit words.
 */
export function decodeArm64WithOracle(bytes: readonly number[]): OracleDecodeResult {
  if ((bytes.length & 3) !== 0) {
    const alignedOffset = bytes.length - (bytes.length & 3);
    return failAt(bytes, alignedOffset, `unaligned AArch64 buffer length ${bytes.length}`);
  }
  const insns: OracleInsn[] = [];
  for (let offset = 0; offset < bytes.length; offset += 4) {
    const word =
      ((bytes[offset] as number) |
        ((bytes[offset + 1] as number) << 8) |
        ((bytes[offset + 2] as number) << 16) |
        ((bytes[offset + 3] as number) << 24)) >>>
      0;
    const res = decodeWordWithOracle(word, offset, bytes);
    if (res.ok === false) {
      return res;
    }
    insns.push(res.insn);
  }
  return { ok: true, insns };
}

