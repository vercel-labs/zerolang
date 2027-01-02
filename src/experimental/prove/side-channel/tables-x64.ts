/**
 * Closed x86-64 side-channel lookup tables:
 *   1. Instruction latency table (`x86_64-doitm-v1` and `x86_64-no-mul-v1`)
 *   2. Per-instruction status flag read/define/undefined/preserve table
 *   3. Per-instruction implicit-operand and subregister-lane table
 *
 * Every unknown or unclassified instruction fails closed. Canonical SHA-256 digests of the
 * latency table and transfer tables are bound into proof receipts.
 */
import { createHash } from "node:crypto";
import type { DecodedInsn } from "../../../arch/insn.ts";
import {
  FLAG_BIT_AF,
  FLAG_BIT_ALL,
  FLAG_BIT_CF,
  FLAG_BIT_OF,
  FLAG_BIT_PF,
  FLAG_BIT_SF,
  FLAG_BIT_ZF,
  LANE_FULL64,
  LANE_LOW16,
  LANE_LOW32,
  LANE_LOW8,
  type CtModelId,
  type FlagSpec,
  type ImplicitOpSpec,
  type LatencyVerdict,
} from "./types.ts";

export const X64_DOITM_LIST_REVISION: string = "2024-03";
export const X64_DOITM_V2_LIST_REVISION: string = "2026-02-23";
export const X64_DOITM_V2_SOURCE: string =
  "Intel Data Operand Independent Timing Instruction Set Architecture (Document ID 768547, rev 2026-02-23)";

export type X64CtModelId = "x86_64-doitm-v1" | "x86_64-doitm-v2" | "x86_64-no-mul-v1";

export type LatencyRow = {
  opClass: string;
  opName: string;
  countForm: "any" | "imm" | "reg" | "mem";
  doitm: LatencyVerdict;
  noMul: LatencyVerdict;
};

export type X64V2LatencyRow = {
  opClass: string;
  opName: string;
  countForm: "any" | "imm" | "reg" | "mem";
  doitmV2: LatencyVerdict;
};

/**
 * Closed latency table for x86-64 instructions decoded by `src/verify/decode-x64.ts`.
 * Keyed by `(opClass, opName, countForm)` so mixed classes such as `sse_arith` classify
 * integer vector ops and floating-point ops individually.
 */
export const X64_LATENCY_TABLE: readonly LatencyRow[] = [
  // Scalar data movement and stack
  { opClass: "mov", opName: "mov", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "movzx", opName: "movzx", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "movsx", opName: "movsx", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "lea", opName: "lea", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "push", opName: "push", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "pop", opName: "pop", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "nop", opName: "nop", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "pause", opName: "pause", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "cet_endbr", opName: "endbr64", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },

  // Scalar integer ALU, compare, flags, branchless select
  { opClass: "alu", opName: "add", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "alu", opName: "sub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "alu", opName: "and", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "alu", opName: "or", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "alu", opName: "xor", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "incdec", opName: "inc", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "incdec", opName: "dec", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "unary", opName: "neg", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "unary", opName: "not", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "cmp", opName: "cmp", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "test", opName: "test", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "cdq", opName: "cdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "cdq", opName: "cqo", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "cdq", opName: "cwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "flags", opName: "clc", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "flags", opName: "stc", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "setcc", opName: "setcc", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "cmovcc", opName: "cmovcc", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },

  // Integer multiply and divide
  { opClass: "imul", opName: "imul", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "mul", opName: "mul", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "div", opName: "div", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "idiv", opName: "idiv", countForm: "any", doitm: "variable", noMul: "variable" },

  // Shifts and rotates
  { opClass: "shift", opName: "shl", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "shift", opName: "shr", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "shift", opName: "sar", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "shift", opName: "shl", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "shift", opName: "shr", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "shift", opName: "sar", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "rotate", opName: "rol", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "rotate", opName: "ror", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "rotate", opName: "rol", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "rotate", opName: "ror", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },

  // Exchange, BMI, bitscan, popcnt, misc scalar
  { opClass: "xchg", opName: "xchg", countForm: "reg", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "xchg", opName: "xchg", countForm: "mem", doitm: "variable", noMul: "variable" },
  { opClass: "bmi", opName: "andn", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "bmi", opName: "bextr", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "bmi", opName: "bzhi", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "bmi", opName: "shlx", countForm: "any", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "bmi", opName: "blsr", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "bmi", opName: "blsmsk", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "bmi", opName: "blsi", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "popcnt", opName: "popcnt", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "bitscan", opName: "bsf", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "bitscan", opName: "bsr", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "bitscan", opName: "tzcnt", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "bitscan", opName: "lzcnt", countForm: "any", doitm: "variable", noMul: "variable" },

  // Control flow (checked separately by branch rules)
  { opClass: "jmp", opName: "jmp", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "jcc", opName: "jcc", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "ret", opName: "ret", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },

  // SSE / SSE2 data movement and bitwise
  { opClass: "sse_mov", opName: "movd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movdqa", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movdqu", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movaps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movups", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movapd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movupd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movss", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movlps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movhps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movlpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movhpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movhlps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movlhps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_mov", opName: "movmskps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "pand", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "pandn", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "por", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "pxor", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "andps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "andnps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "orps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "xorps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "andpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "andnpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "orpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitwise", opName: "xorpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },

  // SSE2 integer arithmetic
  { opClass: "sse_arith", opName: "paddb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "paddw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "paddd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "paddq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "paddusb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "paddusw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubusb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubusw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "paddsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "paddsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psubsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "pminub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "pmaxub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "pminsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "pmaxsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "psadbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "pavgb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "pavgw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_arith", opName: "pmullw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "sse_arith", opName: "pmulhuw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "sse_arith", opName: "pmulhw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "sse_arith", opName: "pmaddwd", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "sse_arith", opName: "pmuludq", countForm: "any", doitm: "fixed_all", noMul: "variable" },

  // SSE / SSE2 floating-point arithmetic and conversions (variable latency)
  { opClass: "sse_arith", opName: "addss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "subss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "mulss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "divss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "sqrtss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "rcpss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "rsqrtss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "rcpps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "rsqrtps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "minss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "maxss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "addps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "subps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "mulps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "divps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "sqrtps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "minps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "maxps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "addsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "subsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "mulsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "divsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "sqrtsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "minsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_arith", opName: "maxsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "addpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "subpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "mulpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "divpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "sqrtpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "minpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "maxpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "cmppd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "cvtpd2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_fp", opName: "unpcklpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_fp", opName: "unpckhpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_fp", opName: "shufpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_fp", opName: "movmskpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_cvt", opName: "cvtsi2ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtss2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvttss2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtsi2sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtsd2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvttsd2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtsd2ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtss2sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtps2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvttps2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtdq2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtps2pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtdq2pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvtpd2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cvt", opName: "cvttpd2dq", countForm: "any", doitm: "variable", noMul: "variable" },

  // SSE2 integer compares, shifts, shuffles, pack, bitmask
  { opClass: "sse_cmp", opName: "pcmpeqb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_cmp", opName: "pcmpeqw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_cmp", opName: "pcmpeqd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_cmp", opName: "pcmpgtb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_cmp", opName: "pcmpgtw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_cmp", opName: "pcmpgtd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_cmp", opName: "ucomiss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cmp", opName: "comiss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cmp", opName: "cmpss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cmp", opName: "cmpps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cmp", opName: "ucomisd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cmp", opName: "comisd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "sse_cmp", opName: "cmpsd", countForm: "any", doitm: "variable", noMul: "variable" },
  // SSE2 integer shifts split by countForm: immediate shifts are fixed_all, while register/memory
  // count forms require a public shift count (fixed_public_ctrl).
  { opClass: "sse_shift", opName: "psllw", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psllw", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psllw", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "pslld", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "pslld", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "pslld", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psllq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psllq", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psllq", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrlw", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psrlw", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrlw", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrld", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psrld", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrld", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrlq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psrlq", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrlq", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psraw", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psraw", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psraw", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrad", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psrad", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "psrad", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "sse_shift", opName: "pslldq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shift", opName: "psrldq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pshufd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pshuflw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pshufhw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pshufb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "shufps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "unpcklps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "unpckhps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpcklbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpckhbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpcklwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpckhwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpckldq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpckhdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpcklqdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "punpckhqdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pinsrw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pextrw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_pack", opName: "packsswb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_pack", opName: "packuswb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_pack", opName: "packssdw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "sse_bitmask", opName: "pmovmskb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },

  // AVX2 and AVX-512 integer vector and kmask forms
  { opClass: "avx_mov", opName: "vmovd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_mov", opName: "vmovq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_mov", opName: "vmovdqa", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_mov", opName: "vmovdqu", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_bitwise", opName: "vpand", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_bitwise", opName: "vpandn", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_bitwise", opName: "vpor", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_bitwise", opName: "vpxor", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddusb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddusw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubusb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubusw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpaddsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpsubsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpminub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpminuw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpminud", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpminsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpminsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpminsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmaxub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmaxuw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmaxud", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmaxsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmaxsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmaxsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmullw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_arith", opName: "vpmulld", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_arith", opName: "vpmuludq", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_arith", opName: "vpmaddwd", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_arith", opName: "vpmulhuw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_arith", opName: "vpmulhw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_arith", opName: "vpmulhrsw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_arith", opName: "vpsadbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpavgb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpavgw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpabsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpabsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpabsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_arith", opName: "vpmaddubsw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "avx_cmp", opName: "vpcmpeqb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vpcmpeqw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vpcmpeqd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vpcmpeqq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vpcmpgtb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vpcmpgtw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vpcmpgtd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vpcmpgtq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cmp", opName: "vptest", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  // AVX2 shifts split by countForm: immediate counts are fixed_all; reg/mem counts require public control.
  { opClass: "avx_shift", opName: "vpsllw", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsllw", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsllw", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpslld", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpslld", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpslld", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsllq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsllq", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsllq", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlw", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsrlw", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlw", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrld", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsrld", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrld", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsrlq", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlq", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsraw", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsraw", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsraw", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrad", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsrad", countForm: "reg", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrad", countForm: "mem", doitm: "fixed_public_ctrl", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpslldq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsrldq", countForm: "imm", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shift", opName: "vpsllvd", countForm: "reg", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsllvd", countForm: "mem", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsllvq", countForm: "reg", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsllvq", countForm: "mem", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlvd", countForm: "reg", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlvd", countForm: "mem", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlvq", countForm: "reg", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsrlvq", countForm: "mem", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsravd", countForm: "reg", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shift", opName: "vpsravd", countForm: "mem", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "avx_shuffle", opName: "vpshufb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpshufd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpshuflw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpshufhw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpalignr", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpcklbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpckhbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpcklwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpckhwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpckldq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpckhdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpcklqdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpunpckhqdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpacksswb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpackuswb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpackssdw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpackusdw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpermq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpermd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpermps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpblendw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpblendvb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vperm2i128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vinserti128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpinsrd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_shuffle", opName: "vpinsrq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovsxbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovsxbd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovsxbq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovsxwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovsxwq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovsxdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovzxbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovzxbd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovzxbq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovzxwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovzxwq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vpmovzxdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_cvt", opName: "vcvtph2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_cvt", opName: "vcvtps2ph", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_bitmask", opName: "vpmovmskb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_bitmask", opName: "vmovmskps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_bitmask", opName: "vmovmskpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_broadcast", opName: "vpbroadcastb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_broadcast", opName: "vpbroadcastw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_broadcast", opName: "vpbroadcastd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_broadcast", opName: "vpbroadcastq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_broadcast", opName: "vbroadcasti128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_extract", opName: "vextracti128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_extract", opName: "vpextrd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_extract", opName: "vpextrq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_vzero", opName: "vzeroupper", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  // VEX floating-point data-movement, broadcast, lane-insert/extract, permute, and blend forms
  // listed in Intel DOIT (Document ID 768547, rev 2026-02-23)
  { opClass: "avx_fp", opName: "vmovsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vmovsldup", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vmovddup", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vmovshdup", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vbroadcastss", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vbroadcastsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vbroadcastf128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vpermilps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vpermilpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vpermpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vperm2f128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vinsertf128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vextractf128", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "avx_fp", opName: "vpblendd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  // VEX floating-point forms not listed in Intel DOIT (ID 768547 rev 2026-02-23): fail closed on Secret operands
  { opClass: "avx_fp", opName: "vmovups", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmovupd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmovss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmovaps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmovapd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vunpcklps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vunpcklpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vunpckhps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vunpckhpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vucomiss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vucomisd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcomiss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcomisd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsqrtps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsqrtpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsqrtss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsqrtsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vandps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vandpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vandnps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vandnpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vorps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vorpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vxorps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vxorpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vaddps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vaddpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vaddss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vaddsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmulps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmulpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmulss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmulsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsubps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsubpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsubss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vsubsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vminps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vminpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vminss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vminsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vdivps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vdivpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vdivss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vdivsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmaxps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmaxpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmaxss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vmaxsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtsi2ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtsi2sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvttss2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvttsd2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtss2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtsd2si", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtps2pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtpd2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtss2sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtsd2ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtdq2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtps2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvttps2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvttpd2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtdq2pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcvtpd2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcmpps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcmppd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcmpss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vcmpsd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vshufps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vshufpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vblendps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vblendpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vblendvps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vblendvpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vroundps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vroundpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vroundss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fp", opName: "vroundsd", countForm: "any", doitm: "variable", noMul: "variable" },
  // VEX FMA3 fused multiply-add/sub (variable latency: FP ops are not DOIT)
  { opClass: "avx_fma", opName: "vfmadd132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd132ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd132sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd213ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd213sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd231ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmadd231sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub132ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub132sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub213ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub213sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub231ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfmsub231sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd132ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd132sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd213ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd213sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd231ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmadd231sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub132ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub132sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub213ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub213sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub231ss", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "avx_fma", opName: "vfnmsub231sd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vmovdqa32", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovdqa64", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovdqu8", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovdqu16", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovdqu32", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovdqu64", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovups", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovupd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovaps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vmovapd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_mov", opName: "vpcompressd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vpcompressq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vpexpandd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vpexpandq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vcompressps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vcompresspd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vexpandps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vexpandpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_mov", opName: "vpmovzxwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpandd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpandq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpandnd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpandnq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpord", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vporq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpxord", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpxorq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpternlogd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_bitwise", opName: "vpternlogq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddusb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpaddusw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubusb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsubusw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminuw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminud", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminuq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpminsq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxuw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxud", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxuq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmaxsq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpabsb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpabsw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpabsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpabsq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpsadbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpavgb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpavgw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_arith", opName: "vpmullw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpmulld", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpmullq", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpmuludq", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpmuldq", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpmaddwd", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpmaddubsw", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpdpbusd", countForm: "any", doitm: "fixed_all", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpopcntb", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpopcntw", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpopcntd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_arith", opName: "vpopcntq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cvt", opName: "vcvtph2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cvt", opName: "vcvtdq2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cvt", opName: "vcvtps2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cvt", opName: "vcvttps2dq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cvt", opName: "vcvtudq2ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cvt", opName: "vcvtps2udq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cvt", opName: "vcvttps2udq", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vandps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vandpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vandnps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vandnpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vorps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vorpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vxorps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vxorpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_fp_arith", opName: "vaddps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vaddpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vsubps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vsubpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vmulps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vmulpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vdivps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vdivpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vminps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vminpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vmaxps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vmaxpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vsqrtps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vsqrtpd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmadd132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmadd132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmadd213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmadd213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmadd231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmadd231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmsub132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmsub132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmsub213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmsub213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmsub231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfmsub231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmadd132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmadd132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmadd213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmadd213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmadd231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmadd231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmsub132ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmsub132pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmsub213ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmsub213pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmsub231ps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_fp_arith", opName: "vfnmsub231pd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cmp", opName: "vpcmpb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpub", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpuw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpud", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpuq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpeqb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpeqw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpeqd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpeqq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpgtb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpgtw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpgtd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vpcmpgtq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestmb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestmw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestmd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestmq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestnmb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestnmw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestnmd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vptestnmq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_cmp", opName: "vcmpps", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cmp", opName: "vcmppd", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_cmp", opName: "vpshufbitqmb", countForm: "any", doitm: "variable", noMul: "variable" },
  { opClass: "evex_shift", opName: "vpsrlw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsraw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsllw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vprord", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vprold", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsrld", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsrad", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpslld", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vprorq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vprolq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsraq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsrlq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsllq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsrldq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpslldq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shift", opName: "vpsrlvw", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsravw", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsllvw", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsrlvd", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsrlvq", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsravd", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsravq", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsllvd", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vpsllvq", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vprorvd", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vprorvq", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vprolvd", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shift", opName: "vprolvq", countForm: "any", doitm: "fixed_all", noMul: "fixed_public_ctrl" },
  { opClass: "evex_shuffle", opName: "vpshufb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpshufd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpshuflw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpshufhw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpalignr", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "valignd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "valignq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpblendmb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpblendmw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpblendmd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpblendmq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vblendmps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vblendmpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vshufps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vshufpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpcklbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpckhbw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpcklwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpckhwd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpckldq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpckhdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpcklqdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpunpckhqdq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vunpcklps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vunpckhps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vunpcklpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vunpckhpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermpd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermi2b", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermi2w", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermi2d", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermi2q", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermi2ps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermi2pd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermt2b", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermt2w", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermt2d", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermt2q", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermt2ps", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_shuffle", opName: "vpermt2pd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vpbroadcastb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vpbroadcastw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vpbroadcastd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vpbroadcastq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vbroadcastss", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vbroadcastsd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vbroadcasti32x4", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_broadcast", opName: "vbroadcastf32x4", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_movmask", opName: "vpmovb2m", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_movmask", opName: "vpmovw2m", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_movmask", opName: "vpmovd2m", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "evex_movmask", opName: "vpmovq2m", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kmovb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kmovw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kmovd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kmovq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandnb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandnw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandnd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kandnq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "korb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "korw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kord", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "korq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxorb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxorw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxord", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxorq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxnorb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxnorw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxnord", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kxnorq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "knotb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "knotw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "knotd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "knotq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftlb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftlw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftld", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftlq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftrb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftrw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftrd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kshiftrq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kortestb", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kortestw", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kortestd", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
  { opClass: "kmask", opName: "kortestq", countForm: "any", doitm: "fixed_all", noMul: "fixed_all" },
];

/**
 * Additional x86-64 latency entries active only under `x86_64-doitm-v2` (Intel DOIT
 * Document ID 768547, rev 2026-02-23). `x86_64-doitm-v1` and `x86_64-no-mul-v1` remain
 * frozen on `X64_LATENCY_TABLE` alone.
 *
 * Non-DOIT BMI2 ops (`pdep`, `pext`, `sarx`) and memory bit-test forms (`bt* [mem]`)
 * stay `variable` (fail closed when any operand is `Secret`).
 */
export const X64_DOITM_V2_EXTENSIONS: readonly X64V2LatencyRow[] = [
  // Byte swap (Intel ID 768547: BSWAP 0xc8..0xcf)
  { opClass: "bswap", opName: "bswap", countForm: "any", doitmV2: "fixed_all" },

  // Carry-chain integer arithmetic (Intel ID 768547: ADC 0x10..15/0x80..83, SBB 0x18..1d/0x80..83)
  { opClass: "adc", opName: "adc", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sbb", opName: "sbb", countForm: "any", doitmV2: "fixed_all" },

  // ADX multi-precision carry arithmetic (Intel ID 768547: ADCX 0xf6, ADOX 0xf6)
  { opClass: "adx", opName: "adcx", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "adx", opName: "adox", countForm: "any", doitmV2: "fixed_all" },

  // Memory fences (no data operands) and rotate-through-carry (`rcl`/`rcr` are non-DOIT -> variable)
  { opClass: "barrier", opName: "lfence", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "barrier", opName: "sfence", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "barrier", opName: "mfence", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "rotate", opName: "rcl", countForm: "imm", doitmV2: "variable" },
  { opClass: "rotate", opName: "rcr", countForm: "imm", doitmV2: "variable" },
  { opClass: "rotate", opName: "rcl", countForm: "reg", doitmV2: "variable" },
  { opClass: "rotate", opName: "rcr", countForm: "reg", doitmV2: "variable" },

  // BMI2: MULX/RORX/SHRX are in Intel ID 768547; SARX/PDEP/PEXT are NOT in Intel ID 768547.
  { opClass: "bmi", opName: "mulx", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "bmi", opName: "rorx", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "bmi", opName: "shrx", countForm: "any", doitmV2: "fixed_public_ctrl" },
  { opClass: "bmi", opName: "sarx", countForm: "any", doitmV2: "variable" },
  { opClass: "bmi", opName: "pdep", countForm: "any", doitmV2: "variable" },
  { opClass: "bmi", opName: "pext", countForm: "any", doitmV2: "variable" },

  // Bit test/modify (Intel ID 768547: BT/BTS/BTR/BTC register/imm forms; memory forms stay variable)
  { opClass: "bittest", opName: "bt", countForm: "imm", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "bt", countForm: "reg", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "bt", countForm: "mem", doitmV2: "variable" },
  { opClass: "bittest", opName: "bts", countForm: "imm", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "bts", countForm: "reg", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "bts", countForm: "mem", doitmV2: "variable" },
  { opClass: "bittest", opName: "btr", countForm: "imm", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "btr", countForm: "reg", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "btr", countForm: "mem", doitmV2: "variable" },
  { opClass: "bittest", opName: "btc", countForm: "imm", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "btc", countForm: "reg", doitmV2: "fixed_all" },
  { opClass: "bittest", opName: "btc", countForm: "mem", doitmV2: "variable" },

  // AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, SHA-NI (all listed in Intel ID 768547 rev 2026-02-23)
  { opClass: "crypto", opName: "aesenc", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "aesenclast", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "aesdec", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "aesdeclast", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "aesimc", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "aeskeygenassist", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "vaesenc", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "vaesenclast", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "vaesdec", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "vaesdeclast", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "vaesimc", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "vaeskeygenassist", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "pclmulqdq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "vpclmulqdq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "sha1rnds4", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "sha1nexte", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "sha1msg1", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "sha1msg2", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "sha256rnds2", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "sha256msg1", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "crypto", opName: "sha256msg2", countForm: "any", doitmV2: "fixed_all" },

  // SSE3 / SSSE3 / SSE4.1 / SSE4.2 (Intel ID 768547 rev 2026-02-23)
  { opClass: "sse_mov", opName: "lddqu", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "movddup", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "movsldup", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "movshdup", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "palignr", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pblendw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pblendvb", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pextrb", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pextrd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pextrq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pinsrb", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pinsrd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_shuffle", opName: "pinsrq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "phaddw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "phaddd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pmaddubsw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pmulhrsw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "phsubw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "phsubd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "psignb", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "psignw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "psignd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pabsb", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pabsw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pabsd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pminsb", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pminsd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pminuw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pminud", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pmaxsb", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pmaxsd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pmaxuw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pmaxud", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "pmulld", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_arith", opName: "phminposuw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cmp", opName: "ptest", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cmp", opName: "pcmpeqq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cmp", opName: "pcmpgtq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_pack", opName: "packusdw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovsxbw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovsxbd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovsxbq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovsxwd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovsxwq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovsxdq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovzxbw", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovzxbd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovzxbq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovzxwd", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovzxwq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "pmovzxdq", countForm: "any", doitmV2: "fixed_all" },
  { opClass: "sse_cvt", opName: "roundps", countForm: "any", doitmV2: "variable" },
  { opClass: "sse_cvt", opName: "roundpd", countForm: "any", doitmV2: "variable" },
  { opClass: "sse_cvt", opName: "roundss", countForm: "any", doitmV2: "variable" },
  { opClass: "sse_cvt", opName: "roundsd", countForm: "any", doitmV2: "variable" },
  // SSE4.2 CRC32 is NOT listed in Intel ID 768547 (rev 2026-02-23): fails closed on Secret operands.
  { opClass: "crc32", opName: "crc32", countForm: "any", doitmV2: "variable" },
];

function assertX64CtModel(model: CtModelId): X64CtModelId {
  switch (model) {
    case "x86_64-doitm-v1":
    case "x86_64-doitm-v2":
    case "x86_64-no-mul-v1":
      return model;
    default:
      throw new Error("unsupported x86-64 CT model: " + String(model));
  }
}

export function insnCountForm(insn: DecodedInsn): "imm" | "reg" | "mem" {
  if (insn.opClass === "shift" || insn.opClass === "rotate") {
    if (insn.shiftCountKind === "one" || insn.shiftCountKind === "imm") return "imm";
    if (insn.shiftCountKind === "reg") return "reg";
    return insn.immediate !== null ? "imm" : "reg";
  }
  if (insn.opClass === "xchg") {
    return insn.memAccess.length > 0 ? "mem" : "reg";
  }
  return insn.memAccess.length > 0 ? "mem" : insn.immediate !== null ? "imm" : "reg";
}

export function lookupX64Latency(insn: DecodedInsn, model: CtModelId): LatencyVerdict | null {
  const x64Model = assertX64CtModel(model);
  const form = insnCountForm(insn);
  for (let i = 0; i < X64_LATENCY_TABLE.length; i++) {
    const row = X64_LATENCY_TABLE[i] as LatencyRow;
    if (row.opClass === insn.opClass && row.opName === insn.opName) {
      if (row.countForm === "any" || row.countForm === form) {
        switch (x64Model) {
          case "x86_64-doitm-v1":
          case "x86_64-doitm-v2":
            return row.doitm;
          case "x86_64-no-mul-v1":
            return row.noMul;
        }
      }
    }
  }
  if (x64Model === "x86_64-doitm-v2") {
    for (let i = 0; i < X64_DOITM_V2_EXTENSIONS.length; i++) {
      const row = X64_DOITM_V2_EXTENSIONS[i] as X64V2LatencyRow;
      if (row.opClass === insn.opClass && row.opName === insn.opName) {
        if (row.countForm === "any" || row.countForm === form) {
          return row.doitmV2;
        }
      }
    }
  }
  return null;
}

export function assumedCpuFeatureForModel(model: CtModelId): string {
  switch (assertX64CtModel(model)) {
    case "x86_64-doitm-v1":
    case "x86_64-doitm-v2":
      return "IA32_UARCH_MISC_CTL.DOITM";
    case "x86_64-no-mul-v1":
      return "none_fixed_scalar_no_mul";
  }
}

export function doitmListRevisionForModel(model: CtModelId): string | null {
  switch (assertX64CtModel(model)) {
    case "x86_64-doitm-v1":
      return X64_DOITM_LIST_REVISION;
    case "x86_64-doitm-v2":
      return X64_DOITM_V2_LIST_REVISION;
    case "x86_64-no-mul-v1":
      return null;
  }
}

/** Exact x86-64 status flags read by a decoded condition mnemonic, or FLAG_BIT_ALL when condition is null. */
export function conditionFlagsMask(cond: string | null): number {
  if (cond === null) return FLAG_BIT_ALL;
  switch (cond) {
    case "o":
    case "no":
      return FLAG_BIT_OF;
    case "b":
    case "c":
    case "nae":
    case "nb":
    case "nc":
    case "ae":
      return FLAG_BIT_CF;
    case "e":
    case "z":
    case "ne":
    case "nz":
      return FLAG_BIT_ZF;
    case "be":
    case "na":
    case "nbe":
    case "a":
      return FLAG_BIT_CF | FLAG_BIT_ZF;
    case "s":
    case "ns":
      return FLAG_BIT_SF;
    case "p":
    case "pe":
    case "np":
    case "po":
      return FLAG_BIT_PF;
    case "l":
    case "nge":
    case "nl":
    case "ge":
      return FLAG_BIT_SF | FLAG_BIT_OF;
    case "le":
    case "ng":
    case "nle":
    case "g":
      return FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF;
    default:
      return FLAG_BIT_ALL;
  }
}

const FLAGS_NONE: FlagSpec = {
  readMask: 0,
  definedMask: 0,
  undefinedMask: 0,
  preservedMask: FLAG_BIT_ALL,
};

const FLAGS_ARITH_ALL: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_ALL,
  undefinedMask: 0,
  preservedMask: 0,
};

const FLAGS_LOGIC: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF | FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF | FLAG_BIT_PF,
  undefinedMask: FLAG_BIT_AF,
  preservedMask: 0,
};

const FLAGS_INCDEC: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF | FLAG_BIT_PF | FLAG_BIT_AF,
  undefinedMask: 0,
  preservedMask: FLAG_BIT_CF,
};

const FLAGS_SHIFT_1: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF | FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF | FLAG_BIT_PF,
  undefinedMask: FLAG_BIT_AF,
  preservedMask: 0,
};

const FLAGS_SHIFT_GT1: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF | FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_PF,
  undefinedMask: FLAG_BIT_OF | FLAG_BIT_AF,
  preservedMask: 0,
};

const FLAGS_ALL_JOIN: FlagSpec = {
  readMask: 0,
  definedMask: 0,
  undefinedMask: FLAG_BIT_ALL,
  preservedMask: 0,
};

const FLAGS_ROTATE_1: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF | FLAG_BIT_OF,
  undefinedMask: 0,
  preservedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_PF | FLAG_BIT_AF,
};

const FLAGS_ROTATE_GT1: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF,
  undefinedMask: FLAG_BIT_OF,
  preservedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_PF | FLAG_BIT_AF,
};

const FLAGS_MUL: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF | FLAG_BIT_OF,
  undefinedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_PF | FLAG_BIT_AF,
  preservedMask: 0,
};

const FLAGS_BITSCAN: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_ZF,
  undefinedMask: FLAG_BIT_CF | FLAG_BIT_SF | FLAG_BIT_OF | FLAG_BIT_PF | FLAG_BIT_AF,
  preservedMask: 0,
};

const FLAGS_CF_ONLY: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF,
  undefinedMask: 0,
  preservedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF | FLAG_BIT_PF | FLAG_BIT_AF,
};

const FLAGS_KORTEST: FlagSpec = {
  readMask: 0,
  definedMask: FLAG_BIT_CF | FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF | FLAG_BIT_PF | FLAG_BIT_AF,
  undefinedMask: 0,
  preservedMask: 0,
};

/** Closed flag read/define/undefined/preserve lookup for x86-64 instructions. Returns null if unmodeled. */
export function lookupX64FlagSpec(insn: DecodedInsn): FlagSpec | null {
  const op = insn.opName;
  const cls = insn.opClass;

  if (
    cls === "mov" || cls === "movzx" || cls === "movsx" || cls === "lea" ||
    cls === "push" || cls === "pop" || cls === "nop" || cls === "pause" || cls === "barrier" || cls === "cet_endbr" ||
    cls === "xchg" || cls === "cdq" || cls === "jmp" || cls === "ret" ||
    cls === "bswap" || cls === "crypto" || cls === "crc32" ||
    cls === "sse_mov" || cls === "sse_bitwise" || cls === "sse_arith" ||
    cls === "sse_cvt" || cls === "sse_shift" || cls === "sse_shuffle" ||
    cls === "sse_pack" || cls === "sse_bitmask" || cls === "sse_fp" ||
    cls === "avx_mov" || cls === "avx_bitwise" || cls === "avx_arith" ||
    cls === "avx_cvt" || cls === "avx_shift" || cls === "avx_shuffle" ||
    cls === "avx_bitmask" || cls === "avx_broadcast" || cls === "avx_extract" ||
    cls === "avx_vzero" || cls === "avx_fma" ||
    cls === "evex_mov" || cls === "evex_bitwise" || cls === "evex_arith" ||
    cls === "evex_cvt" || cls === "evex_fp_arith" ||
    cls === "evex_cmp" || cls === "evex_shift" || cls === "evex_shuffle" ||
    cls === "evex_broadcast" || cls === "evex_movmask"
  ) {
    return FLAGS_NONE;
  }

  if (cls === "avx_fp") {
    if (op === "vucomiss" || op === "vcomiss" || op === "vucomisd" || op === "vcomisd") return FLAGS_ARITH_ALL;
    return FLAGS_NONE;
  }

  if (cls === "avx_cmp") {
    if (op === "vptest") return FLAGS_ARITH_ALL;
    return FLAGS_NONE;
  }

  if (cls === "sse_cmp") {
    if (op === "ucomiss" || op === "comiss" || op === "ucomisd" || op === "comisd" || op === "ptest") return FLAGS_ARITH_ALL;
    return FLAGS_NONE;
  }

  if (cls === "kmask") {
    if (op === "kortestb" || op === "kortestw" || op === "kortestd" || op === "kortestq") {
      return FLAGS_KORTEST;
    }
    return FLAGS_NONE;
  }

  if (op === "not") return FLAGS_NONE;
  if (op === "add" || op === "sub" || op === "cmp" || op === "neg") return FLAGS_ARITH_ALL;
  if (op === "and" || op === "or" || op === "xor" || op === "test") return FLAGS_LOGIC;
  if (op === "inc" || op === "dec") return FLAGS_INCDEC;
  if (op === "clc" || op === "stc") return FLAGS_CF_ONLY;

  if (op === "shl" || op === "shr" || op === "sar") {
    if (insn.shiftCountKind === "one") return FLAGS_SHIFT_1;
    if (insn.shiftCountKind === "reg" || insn.immediate === null) return FLAGS_ALL_JOIN;
    const mask = insn.opWidth === 64 ? 63 : 31;
    const cnt = insn.immediate & mask;
    if (cnt === 0) return FLAGS_NONE;
    if (cnt === 1) return FLAGS_SHIFT_1;
    return FLAGS_SHIFT_GT1;
  }

  if (op === "rol" || op === "ror") {
    if (insn.shiftCountKind === "one") return FLAGS_ROTATE_1;
    if (insn.shiftCountKind === "reg" || insn.immediate === null) return FLAGS_ALL_JOIN;
    const mask = insn.opWidth === 64 ? 63 : 31;
    const cnt = insn.immediate & mask;
    if (cnt === 0) return FLAGS_NONE;
    if (cnt === 1) return FLAGS_ROTATE_1;
    return FLAGS_ROTATE_GT1;
  }

  if (op === "rcl" || op === "rcr") {
    if (insn.shiftCountKind === "one") {
      return {
        readMask: FLAG_BIT_CF,
        definedMask: FLAG_BIT_CF | FLAG_BIT_OF,
        undefinedMask: 0,
        preservedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_PF | FLAG_BIT_AF,
      };
    }
    if (insn.shiftCountKind === "reg" || insn.immediate === null) {
      return {
        readMask: FLAG_BIT_CF,
        definedMask: 0,
        undefinedMask: FLAG_BIT_ALL,
        preservedMask: 0,
      };
    }
    const mask = insn.opWidth === 64 ? 63 : 31;
    const masked = insn.immediate & mask;
    if (masked === 0) return FLAGS_NONE;
    if (masked === 1) {
      return {
        readMask: FLAG_BIT_CF,
        definedMask: FLAG_BIT_CF | FLAG_BIT_OF,
        undefinedMask: 0,
        preservedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_PF | FLAG_BIT_AF,
      };
    }
    return {
      readMask: FLAG_BIT_CF,
      definedMask: FLAG_BIT_CF,
      undefinedMask: FLAG_BIT_OF,
      preservedMask: FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_PF | FLAG_BIT_AF,
    };
  }

  if (op === "imul" || op === "mul") return FLAGS_MUL;
  if (op === "div" || op === "idiv") return FLAGS_ALL_JOIN;
  if (op === "bsf" || op === "bsr") return FLAGS_BITSCAN;
  if (op === "tzcnt" || op === "lzcnt") {
    return {
      readMask: 0,
      definedMask: FLAG_BIT_CF | FLAG_BIT_ZF,
      undefinedMask: FLAG_BIT_SF | FLAG_BIT_OF | FLAG_BIT_PF | FLAG_BIT_AF,
      preservedMask: 0,
    };
  }
  if (op === "popcnt") return FLAGS_ARITH_ALL;
  if (op === "bextr") {
    return {
      readMask: 0,
      definedMask: FLAG_BIT_CF | FLAG_BIT_ZF | FLAG_BIT_OF,
      undefinedMask: FLAG_BIT_SF | FLAG_BIT_PF | FLAG_BIT_AF,
      preservedMask: 0,
    };
  }
  if (op === "bzhi") {
    return {
      readMask: 0,
      definedMask: FLAG_BIT_CF | FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF,
      undefinedMask: FLAG_BIT_PF | FLAG_BIT_AF,
      preservedMask: 0,
    };
  }
  if (op === "adc" || op === "sbb") {
    return {
      readMask: FLAG_BIT_CF,
      definedMask: FLAG_BIT_ALL,
      undefinedMask: 0,
      preservedMask: 0,
    };
  }
  if (op === "adcx") {
    return {
      readMask: FLAG_BIT_CF,
      definedMask: FLAG_BIT_CF,
      undefinedMask: 0,
      preservedMask: FLAG_BIT_ALL & ~FLAG_BIT_CF,
    };
  }
  if (op === "adox") {
    return {
      readMask: FLAG_BIT_OF,
      definedMask: FLAG_BIT_OF,
      undefinedMask: 0,
      preservedMask: FLAG_BIT_ALL & ~FLAG_BIT_OF,
    };
  }
  if (op === "bt" || op === "bts" || op === "btr" || op === "btc") {
    return {
      readMask: 0,
      definedMask: FLAG_BIT_CF,
      undefinedMask: FLAG_BIT_OF | FLAG_BIT_SF | FLAG_BIT_AF | FLAG_BIT_PF,
      preservedMask: FLAG_BIT_ZF,
    };
  }
  if (op === "shlx" || op === "shrx" || op === "sarx" || op === "rorx" || op === "mulx" || op === "pdep" || op === "pext") {
    return FLAGS_NONE;
  }
  if (op === "blsr" || op === "blsmsk" || op === "blsi" || op === "andn") {
    return {
      readMask: 0,
      definedMask: FLAG_BIT_CF | FLAG_BIT_ZF | FLAG_BIT_SF | FLAG_BIT_OF,
      undefinedMask: FLAG_BIT_PF | FLAG_BIT_AF,
      preservedMask: 0,
    };
  }

  if (op === "jcc" || op === "setcc" || op === "cmovcc") {
    return {
      readMask: conditionFlagsMask(insn.condition),
      definedMask: 0,
      undefinedMask: 0,
      preservedMask: FLAG_BIT_ALL,
    };
  }

  return null;
}

/** Closed implicit-operand and lane table for x86-64 instructions without explicit dst/subreg. */
export function lookupX64ImplicitSpec(insn: DecodedInsn): ImplicitOpSpec | null {
  const op = insn.opName;
  const w = insn.opWidth;

  if (op === "mul" || (op === "imul" && insn.dstReg === null)) {
    if (w === 8) {
      return {
        implicitReads: [{ reg: "rax", lanes: LANE_LOW8, clearsUpper32: false }],
        implicitWrites: [{ reg: "rax", lanes: LANE_LOW16, clearsUpper32: false }],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
    if (w === 16) {
      return {
        implicitReads: [{ reg: "rax", lanes: LANE_LOW16, clearsUpper32: false }],
        implicitWrites: [
          { reg: "rax", lanes: LANE_LOW16, clearsUpper32: false },
          { reg: "rdx", lanes: LANE_LOW16, clearsUpper32: false },
        ],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
    if (w === 32) {
      return {
        implicitReads: [{ reg: "rax", lanes: LANE_LOW32, clearsUpper32: false }],
        implicitWrites: [
          { reg: "rax", lanes: LANE_LOW32, clearsUpper32: true },
          { reg: "rdx", lanes: LANE_LOW32, clearsUpper32: true },
        ],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
    if (w === 64) {
      return {
        implicitReads: [{ reg: "rax", lanes: LANE_FULL64, clearsUpper32: false }],
        implicitWrites: [
          { reg: "rax", lanes: LANE_FULL64, clearsUpper32: false },
          { reg: "rdx", lanes: LANE_FULL64, clearsUpper32: false },
        ],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
  }

  if (op === "div" || op === "idiv") {
    if (w === 8) {
      return {
        implicitReads: [{ reg: "rax", lanes: LANE_LOW16, clearsUpper32: false }],
        implicitWrites: [{ reg: "rax", lanes: LANE_LOW16, clearsUpper32: false }],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
    if (w === 16) {
      return {
        implicitReads: [
          { reg: "rax", lanes: LANE_LOW16, clearsUpper32: false },
          { reg: "rdx", lanes: LANE_LOW16, clearsUpper32: false },
        ],
        implicitWrites: [
          { reg: "rax", lanes: LANE_LOW16, clearsUpper32: false },
          { reg: "rdx", lanes: LANE_LOW16, clearsUpper32: false },
        ],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
    if (w === 32) {
      return {
        implicitReads: [
          { reg: "rax", lanes: LANE_LOW32, clearsUpper32: false },
          { reg: "rdx", lanes: LANE_LOW32, clearsUpper32: false },
        ],
        implicitWrites: [
          { reg: "rax", lanes: LANE_LOW32, clearsUpper32: true },
          { reg: "rdx", lanes: LANE_LOW32, clearsUpper32: true },
        ],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
    if (w === 64) {
      return {
        implicitReads: [
          { reg: "rax", lanes: LANE_FULL64, clearsUpper32: false },
          { reg: "rdx", lanes: LANE_FULL64, clearsUpper32: false },
        ],
        implicitWrites: [
          { reg: "rax", lanes: LANE_FULL64, clearsUpper32: false },
          { reg: "rdx", lanes: LANE_FULL64, clearsUpper32: false },
        ],
        readsExplicitRm: true,
        clearsUpperVec0To15: false,
      };
    }
  }

  if (op === "cwd") {
    return {
      implicitReads: [{ reg: "rax", lanes: LANE_LOW16, clearsUpper32: false }],
      implicitWrites: [{ reg: "rdx", lanes: LANE_LOW16, clearsUpper32: false }],
      readsExplicitRm: false,
      clearsUpperVec0To15: false,
    };
  }
  if (op === "cdq") {
    return {
      implicitReads: [{ reg: "rax", lanes: LANE_LOW32, clearsUpper32: false }],
      implicitWrites: [{ reg: "rdx", lanes: LANE_LOW32, clearsUpper32: true }],
      readsExplicitRm: false,
      clearsUpperVec0To15: false,
    };
  }
  if (op === "cqo") {
    return {
      implicitReads: [{ reg: "rax", lanes: LANE_FULL64, clearsUpper32: false }],
      implicitWrites: [{ reg: "rdx", lanes: LANE_FULL64, clearsUpper32: false }],
      readsExplicitRm: false,
      clearsUpperVec0To15: false,
    };
  }
  if (op === "vzeroupper") {
    return {
      implicitReads: [],
      implicitWrites: [],
      readsExplicitRm: false,
      clearsUpperVec0To15: true,
    };
  }

  return null;
}

/** True when a legacy SSE instruction preserves untouched bits inside lane 0 of its destination XMM. */
export function isPartialLane0VectorWrite(insn: DecodedInsn): boolean {
  const op = insn.opName;
  if (
    op === "movlps" ||
    op === "movhps" ||
    op === "movlpd" ||
    op === "movhpd" ||
    op === "cvtsi2ss" ||
    op === "cvtsi2sd" ||
    op === "cvtsd2ss" ||
    op === "cvtss2sd" ||
    op === "roundss" ||
    op === "roundsd" ||
    op === "pinsrb" ||
    op === "pinsrw" ||
    op === "pinsrd" ||
    op === "pinsrq"
  ) {
    return true;
  }
  if ((op === "movss" || op === "movsd") && insn.opClass === "sse_mov" && insn.memAccess.length === 0) return true;
  return false;
}

function sha256Text(s: string): string {
  return "sha256:" + createHash("sha256").update(s, "utf8").digest("hex");
}

export function latencyTableSha256(model: CtModelId): string {
  const x64Model = assertX64CtModel(model);
  const lines: string[] = ["model:" + x64Model];
  const rev = doitmListRevisionForModel(x64Model);
  if (rev !== null) lines.push("doitm_list_revision:" + rev);
  for (let i = 0; i < X64_LATENCY_TABLE.length; i++) {
    const r = X64_LATENCY_TABLE[i] as LatencyRow;
    const v = x64Model === "x86_64-no-mul-v1" ? r.noMul : r.doitm;
    lines.push(r.opClass + ":" + r.opName + ":" + r.countForm + ":" + v);
  }
  if (x64Model === "x86_64-doitm-v2") {
    for (let i = 0; i < X64_DOITM_V2_EXTENSIONS.length; i++) {
      const r = X64_DOITM_V2_EXTENSIONS[i] as X64V2LatencyRow;
      lines.push(r.opClass + ":" + r.opName + ":" + r.countForm + ":" + r.doitmV2);
    }
  }
  return sha256Text(lines.join("\n"));
}

export function transferTablesSha256(): string {
  const canonical = [
    "transfer-tables-x64-v1",
    "flags:arith=63,logic=31/u32,incdec=62/p1,shift0=p63,shift1=31/u32,shiftgt1=23/u40,shiftcl=u63,rot1=9/p54,rotgt1=1/u8/p54,mul=9/u54,div=u63,bitscan=2/u61,cf=1/p62",
    "implicit:mul8=al->ax,mul16=ax->dx:ax,mul32=eax->edx:eax(z),mul64=rax->rdx:rax,div8=ax->ax,div16=dx:ax->dx:ax,div32=edx:eax->edx:eax(z),div64=rdx:rax->rdx:rax,cdq=eax->edx(z),cqo=rax->rdx,vzeroupper=0..15",
    "selfclear:exact-dstReg-eq-srcReg,and-imm0,mov-imm,vec-exact-self,kxor-exact-self",
    "partial-vec:movss-reg,movsd-reg,movlps,movhps,movlpd,movhpd,cvtsi2ss,cvtsi2sd,cvtsd2ss,cvtss2sd,pinsrw",
  ].join("\n");
  return sha256Text(canonical);
}
