/**
 * The AArch64 decoder cross-check: two independent decoders, one verdict.
 *
 * `decode-arm64.ts` emits structured facts; `oracle-arm64.ts` independently matches
 * fixed-bit patterns and renders AArch64 assembly text. This module compares both on
 * every instruction boundary, length, canonical opcode class, and explicit register
 * operand (including width and `sp` vs `xzr` identity).
 */
import type { CrossCheckResult, Disagreement } from "./cross-check.ts";
import type { DecodedInsn } from "./decode-x64.ts";
import {
  ARM64_REG32,
  ARM64_REG64,
  ARM64_REG_B,
  ARM64_REG_D,
  ARM64_REG_H,
  ARM64_REG_Q,
  ARM64_REG_S,
  ARM64_REG_V,
  arm64NormalizeReg,
} from "./isa-arm64.ts";
import { deriveArm64FormKeyFromDecoded, deriveArm64FormKeyFromOracle } from "./isa-policy.ts";
import {
  ORACLE_ARM64_NAME,
  decodeArm64WithOracle,
  type OracleInsn,
} from "./oracle-arm64.ts";

export type { CrossCheckResult, Disagreement, OracleInsn };

type Arm64RegToken = {
  name: string;
  canonical: string;
  kind: "x" | "w" | "sp" | "wsp" | "zr" | "v" | "q" | "d" | "s" | "h" | "b";
};

function buildRegTokenMap(): Map<string, Arm64RegToken> {
  const map = new Map<string, Arm64RegToken>();
  for (let i = 0; i < 31; i++) {
    const x = ARM64_REG64[i] as string;
    const w = ARM64_REG32[i] as string;
    map.set(x, { name: x, canonical: x, kind: "x" });
    map.set(w, { name: w, canonical: x, kind: "w" });
  }
  map.set("sp", { name: "sp", canonical: "sp", kind: "sp" });
  map.set("wsp", { name: "wsp", canonical: "sp", kind: "wsp" });
  map.set("xzr", { name: "xzr", canonical: "xzr", kind: "zr" });
  map.set("wzr", { name: "wzr", canonical: "xzr", kind: "zr" });
  for (let i = 0; i < 32; i++) {
    const v = ARM64_REG_V[i] as string;
    const q = ARM64_REG_Q[i] as string;
    const d = ARM64_REG_D[i] as string;
    const s = ARM64_REG_S[i] as string;
    const h = ARM64_REG_H[i] as string;
    const b = ARM64_REG_B[i] as string;
    map.set(v, { name: v, canonical: v, kind: "v" });
    map.set(q, { name: q, canonical: v, kind: "q" });
    map.set(d, { name: d, canonical: v, kind: "d" });
    map.set(s, { name: s, canonical: v, kind: "s" });
    map.set(h, { name: h, canonical: v, kind: "h" });
    map.set(b, { name: b, canonical: v, kind: "b" });
  }
  return map;
}

const REG_TOKENS: Map<string, Arm64RegToken> = buildRegTokenMap();

function isVectorToken(tok: Arm64RegToken): boolean {
  return (
    tok.kind === "v" ||
    tok.kind === "q" ||
    tok.kind === "d" ||
    tok.kind === "s" ||
    tok.kind === "h" ||
    tok.kind === "b"
  );
}

function pushToken(list: Arm64RegToken[], tok: Arm64RegToken): void {
  for (let i = 0; i < list.length; i++) {
    if ((list[i] as Arm64RegToken).name === tok.name) {
      return;
    }
  }
  list.push(tok);
}

/** Extracts AArch64 register tokens from oracle operand text without repeats. */
function oracleArm64Registers(mnemonic: string, operands: string): Arm64RegToken[] {
  const out: Arm64RegToken[] = [];
  if (mnemonic === "ret" && operands.trim() === "") {
    const x30 = REG_TOKENS.get("x30");
    if (x30 !== undefined) out.push(x30);
    return out;
  }
  if (
    mnemonic === "paciasp" ||
    mnemonic === "autiasp" ||
    mnemonic === "pacibsp" ||
    mnemonic === "autibsp" ||
    mnemonic === "retaa" ||
    mnemonic === "retab"
  ) {
    const x30 = REG_TOKENS.get("x30");
    const sp = REG_TOKENS.get("sp");
    if (x30 !== undefined) out.push(x30);
    if (sp !== undefined) out.push(sp);
    return out;
  }
  if (mnemonic === "xpaclri") {
    const x30 = REG_TOKENS.get("x30");
    if (x30 !== undefined) out.push(x30);
    return out;
  }
  if (mnemonic === "bti") {
    return out;
  }
  // Strip `.16b`, `.4s`, `.d[1]` lane suffixes after vector register names so `v0.16b`
  // yields `v0` without misreading arrangement suffixes as register names.
  let pos = 0;
  while (pos < operands.length) {
    const ch = operands.charCodeAt(pos);
    const isAlpha = (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
    if (!isAlpha) {
      pos += 1;
      continue;
    }
    const prev = pos > 0 ? operands.charCodeAt(pos - 1) : 0;
    // Skip words preceded by '.' (arrangement like `.16b`, `.d[1]`), '_' (sysreg), or digits (`0x...`).
    const precededByDotOrDigit = prev === 46 || prev === 95 || (prev >= 48 && prev <= 57);
    let end = pos + 1;
    while (end < operands.length) {
      const c = operands.charCodeAt(end);
      const isAlnum = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
      if (!isAlnum) break;
      end += 1;
    }
    if (!precededByDotOrDigit) {
      const word = operands.slice(pos, end).toLowerCase();
      const tok = REG_TOKENS.get(word);
      if (tok !== undefined) {
        pushToken(out, tok);
      }
    }
    pos = end;
  }
  return out;
}

/**
 * Derives the canonical `opClass` solely from the oracle's mnemonic and operand text.
 * Never falls back to `mine.opClass`, so any scalar/NEON or alias mismatch is caught.
 */
export function classOfArm64Mnemonic(mnemonic: string, operands: string): string {
  const m = mnemonic.toLowerCase();
  const regs = oracleArm64Registers(m, operands);
  const firstReg = regs.length > 0 ? (regs[0] as Arm64RegToken) : null;
  const hasVec = regs.some(isVectorToken);
  const isVecTarget = firstReg !== null && isVectorToken(firstReg);

  // Branches, calls, returns, syscalls, nops, hints, BTI/PAC, barriers, sysregs, PC-relative.
  if (m === "b") return "jmp";
  if (m === "bl") return "call";
  if (m === "ret" || m === "retaa" || m === "retab") return "ret";
  if (m === "br") return "jmp_indirect";
  if (m === "blr") return "call_indirect";
  if (m === "nop") return "nop";
  if (m === "yield") return "hint";
  if (m === "bti") return "bti";
  if (m === "paciasp" || m === "autiasp" || m === "pacibsp" || m === "autibsp" || m === "xpaclri") return "pac";
  if (m === "dmb" || m === "dsb" || m === "isb" || m === "ssbb" || m === "pssbb" || m === "dfb" || m === "clrex") return "barrier";
  if (m === "prfm" || m === "prfum") return "prefetch";
  if (m === "mrs" || m === "rdvl") return "sysreg";
  if (m === "svc") return "syscall";
  if (m === "adr" || m === "adrp") return "adr";
  if (m.startsWith("b.") || m === "cbz" || m === "cbnz" || m === "tbz" || m === "tbnz") return "jcc";

  // Exclusives, load-acquire / store-release, and LSE atomics.
  if (
    m === "ldxr" || m === "ldxrb" || m === "ldxrh" ||
    m === "ldaxr" || m === "ldaxrb" || m === "ldaxrh" ||
    m === "stxr" || m === "stxrb" || m === "stxrh" ||
    m === "stlxr" || m === "stlxrb" || m === "stlxrh" ||
    m === "ldxp" || m === "ldaxp" || m === "stxp" || m === "stlxp" ||
    m === "ldar" || m === "ldarb" || m === "ldarh" ||
    m === "stlr" || m === "stlrb" || m === "stlrh" ||
    m.startsWith("cas") || m.startsWith("swp") ||
    m.startsWith("ldadd") || m.startsWith("ldclr") || m.startsWith("ldeor") || m.startsWith("ldset") ||
    m.startsWith("ldsmax") || m.startsWith("ldsmin") || m.startsWith("ldumax") || m.startsWith("ldumin") ||
    m.startsWith("stadd") || m.startsWith("stclr") || m.startsWith("steor") || m.startsWith("stset") ||
    m.startsWith("stsmax") || m.startsWith("stsmin") || m.startsWith("stumax") || m.startsWith("stumin")
  ) {
    return "atomic";
  }

  // Literal loads: `ldr` / `ldrsw` with no `[` memory bracket.
  if ((m === "ldr" || m === "ldrsw") && operands.indexOf("[") < 0) {
    return "ldr_lit";
  }

  // Loads and stores.
  if (m === "ldrb" || m === "ldrh" || m === "ldurb" || m === "ldurh") return "movzx";
  if (
    m === "ldrsb" || m === "ldrsh" || m === "ldrsw" || m === "ldpsw" ||
    m === "ldursb" || m === "ldursh" || m === "ldursw"
  ) {
    return "movsx";
  }
  if (
    m === "ldr" || m === "str" || m === "ldur" || m === "stur" ||
    m === "ldp" || m === "stp" || m === "ldnp" || m === "stnp" ||
    m === "strb" || m === "strh" || m === "sturb" || m === "sturh"
  ) {
    return isVecTarget ? "neon_mov" : "mov";
  }

  // Explicit NEON/FP mnemonics.
  if (m === "fmov" || m === "movi" || m === "mvni" || m === "umov" || m === "smov") return "neon_mov";
  if (m === "fcsel") return "neon_cmovcc";
  if (m === "fcmp" || m === "fcmpe" || m === "fcmeq" || m === "fcmge" || m === "fcmgt" || m === "fcmlt" || m === "fcmle" || m === "facge" || m === "facgt") {
    return "neon_cmp";
  }
  if (m === "cmeq" || m === "cmgt" || m === "cmge" || m === "cmhi" || m === "cmhs" || m === "cmlt" || m === "cmle" || m === "cmtst") {
    return "neon_cmp";
  }
  if (
    m === "fcvt" || m === "scvtf" || m === "ucvtf" ||
    m === "fcvtzs" || m === "fcvtzu" || m === "fcvtns" || m === "fcvtnu" ||
    m === "fcvtps" || m === "fcvtpu" || m === "fcvtms" || m === "fcvtmu" ||
    m === "fcvtas" || m === "fcvtau" ||
    m === "fcvtl" || m === "fcvtl2" || m === "fcvtn" || m === "fcvtn2" ||
    m === "fcvtxn" || m === "fcvtxn2" ||
    m === "bfcvt" || m === "bfcvtn" || m === "bfcvtn2"
  ) {
    return "neon_cvt";
  }
  if (
    m === "fadd" || m === "fsub" || m === "fmul" || m === "fmulx" || m === "fnmul" || m === "fdiv" ||
    m === "fmadd" || m === "fmsub" || m === "fnmadd" || m === "fnmsub" ||
    m === "fmla" || m === "fmls" || m === "fabs" || m === "fneg" || m === "fsqrt" ||
    m === "fmax" || m === "fmin" || m === "fmaxnm" || m === "fminnm" || m === "fabd" ||
    m === "faddp" || m === "fmaxp" || m === "fminp" || m === "fmaxnmp" || m === "fminnmp" ||
    m === "frecpe" || m === "frecps" || m === "frsqrte" || m === "frsqrts" ||
    m === "fmaxv" || m === "fminv" || m === "fmaxnmv" || m === "fminnmv" ||
    m === "bfdot" || m === "bfmmla" || m === "bfmlalb" || m === "bfmlalt" ||
    m.startsWith("frint")
  ) {
    return "neon_fp_arith";
  }
  if (
    m === "dup" || m === "ext" || m === "tbl" || m === "tbx" ||
    m === "zip1" || m === "zip2" || m === "uzp1" || m === "uzp2" ||
    m === "trn1" || m === "trn2" || m === "rev64"
  ) {
    return "neon_shuffle";
  }
  if (
    m === "ld1" || m === "st1" || m === "ld1r" ||
    m === "ld2" || m === "st2" || m === "ld2r" ||
    m === "ld3" || m === "st3" || m === "ld3r" ||
    m === "ld4" || m === "st4" || m === "ld4r"
  ) {
    return "neon_mov";
  }
  if (
    m === "shl" || m === "sshr" || m === "ushr" || m === "sli" || m === "sri" || m === "usra" || m === "ssra" ||
    m === "srshr" || m === "urshr" || m === "srsra" || m === "ursra" ||
    m === "sshl" || m === "ushl" || m === "sqshl" || m === "uqshl" || m === "sqshlu" ||
    m === "srshl" || m === "urshl" || m === "sqrshl" || m === "uqrshl" ||
    m === "sshll" || m === "sshll2" || m === "ushll" || m === "ushll2" ||
    m === "sxtl" || m === "sxtl2" || m === "uxtl" || m === "uxtl2" ||
    m === "shll" || m === "shll2"
  ) {
    return "neon_shift";
  }
  if (
    m === "shrn" || m === "shrn2" || m === "rshrn" || m === "rshrn2" ||
    m === "sqshrn" || m === "sqshrn2" || m === "uqshrn" || m === "uqshrn2" ||
    m === "sqshrun" || m === "sqshrun2" || m === "sqrshrn" || m === "sqrshrn2" ||
    m === "uqrshrn" || m === "uqrshrn2" || m === "sqrshrun" || m === "sqrshrun2" ||
    m === "xtn" || m === "xtn2" || m === "sqxtn" || m === "sqxtn2" ||
    m === "uqxtn" || m === "uqxtn2" || m === "sqxtun" || m === "sqxtun2" ||
    m === "addhn" || m === "addhn2" || m === "raddhn" || m === "raddhn2" ||
    m === "subhn" || m === "subhn2" || m === "rsubhn" || m === "rsubhn2"
  ) {
    return "neon_narrow";
  }
  if (
    m === "addp" || m === "saddlp" || m === "uaddlp" || m === "sadalp" || m === "uadalp" ||
    m === "smaxp" || m === "umaxp" || m === "sminp" || m === "uminp"
  ) {
    return "neon_pairwise";
  }
  if (m === "bsl" || m === "bit" || m === "bif") return "neon_bitwise";
  if (
    m === "cnt" || m === "abs" || m === "mla" || m === "mls" ||
    m === "sqabs" || m === "sqneg" || m === "suqadd" || m === "usqadd" ||
    m === "shadd" || m === "uhadd" || m === "srhadd" || m === "urhadd" || m === "shsub" || m === "uhsub" ||
    m === "smax" || m === "umax" || m === "smin" || m === "umin" ||
    m === "sabd" || m === "uabd" || m === "saba" || m === "uaba" ||
    m === "sqadd" || m === "uqadd" || m === "sqsub" || m === "uqsub" ||
    m === "pmul" ||
    ((m === "pmull" || m === "pmull2") && operands.toLowerCase().indexOf(".1q") < 0) ||
    m === "sqdmulh" || m === "sqrdmulh" ||
    m === "addv" || m === "saddlv" || m === "uaddlv" ||
    m === "smaxv" || m === "umaxv" || m === "sminv" || m === "uminv" ||
    m === "saddl" || m === "saddl2" || m === "uaddl" || m === "uaddl2" ||
    m === "saddw" || m === "saddw2" || m === "uaddw" || m === "uaddw2" ||
    m === "ssubl" || m === "ssubl2" || m === "usubl" || m === "usubl2" ||
    m === "ssubw" || m === "ssubw2" || m === "usubw" || m === "usubw2" ||
    m === "sabal" || m === "sabal2" || m === "uabal" || m === "uabal2" ||
    m === "sabdl" || m === "sabdl2" || m === "uabdl" || m === "uabdl2" ||
    m === "smull2" || m === "umull2" ||
    m === "smlal" || m === "smlal2" || m === "umlal" || m === "umlal2" ||
    m === "smlsl" || m === "smlsl2" || m === "umlsl" || m === "umlsl2" ||
    m === "sqdmlal" || m === "sqdmlal2" || m === "sqdmlsl" || m === "sqdmlsl2" ||
    m === "sqdmull" || m === "sqdmull2" ||
    m === "sdot" || m === "udot" || m === "usdot" || m === "sudot" ||
    m === "smmla" || m === "ummla" || m === "usmmla"
  ) {
    return "neon_arith";
  }

  // Mnemonics shared between scalar and NEON (`mov`, `mvn`, `rev16`, `rev32`, `add`, `sub`, `mul`, `smull`, `umull`, `neg`, `and`, `bic`, `orr`, `orn`, `eor`, `clz`, `cls`, `rbit`).
  if (m === "mov") return hasVec ? "neon_mov" : "mov";
  if (m === "movz" || m === "movn" || m === "movk") return "mov";
  if (m === "mvn") return hasVec ? "neon_bitwise" : "unary";
  if (m === "rbit") return hasVec ? "neon_bitwise" : "bitops";
  if (m === "clz" || m === "cls") return hasVec ? "neon_arith" : "bitscan";
  if (m === "neg" || m === "negs") return hasVec ? "neon_arith" : "unary";
  if (m === "rev16" || m === "rev32") return hasVec ? "neon_shuffle" : "bswap";
  if (m === "rev") return "bswap";
  if (m === "add" || m === "sub") return hasVec ? "neon_arith" : "alu";
  if (m === "and" || m === "bic" || m === "orr" || m === "orn" || m === "eor") {
    return hasVec ? "neon_bitwise" : "alu";
  }
  if (m === "mul" || m === "smull") return hasVec ? "neon_arith" : "imul";
  if (m === "umull") return hasVec ? "neon_arith" : "mul";

  // Hardware CRC32 / CRC32C (`FEAT_CRC32`).
  if (
    m === "crc32b" || m === "crc32h" || m === "crc32w" || m === "crc32x" ||
    m === "crc32cb" || m === "crc32ch" || m === "crc32cw" || m === "crc32cx"
  ) {
    return "crc32";
  }

  // Cryptographic AES, PMULL, SHA-1, and SHA-256 (`FEAT_AES`, `FEAT_PMULL`, `FEAT_SHA1`, `FEAT_SHA256`).
  if (
    m === "aese" || m === "aesd" || m === "aesmc" || m === "aesimc" ||
    m === "pmull" || m === "pmull2" ||
    m === "sha1c" || m === "sha1p" || m === "sha1m" || m === "sha1h" || m === "sha1su0" || m === "sha1su1" ||
    m === "sha256h" || m === "sha256h2" || m === "sha256su0" || m === "sha256su1"
  ) {
    return "neon_crypto";
  }

  // Pure scalar integer mnemonics.
  if (m === "adds" || m === "subs" || m === "ands" || m === "bics" || m === "eon") return "alu";
  if (m === "adc" || m === "adcs" || m === "sbc" || m === "sbcs" || m === "ngc" || m === "ngcs") return "alu_carry";
  if (m === "cmp" || m === "cmn" || m === "ccmp" || m === "ccmn") return "cmp";
  if (m === "tst") return "test";
  if (m === "lsl" || m === "lsr" || m === "asr") return "shift";
  if (m === "ror") return "rotate";
  if (m === "uxtb" || m === "uxth") return "movzx";
  if (m === "sxtb" || m === "sxth" || m === "sxtw") return "movsx";
  if (m === "bfi" || m === "bfxil" || m === "bfc" || m === "ubfx" || m === "sbfx" || m === "ubfiz" || m === "sbfiz" || m === "extr") {
    return "bitfield";
  }
  if (m === "clz" || m === "cls") return "bitscan";
  if (m === "rbit") return "bitops";
  if (m === "csel" || m === "csinc" || m === "csinv" || m === "csneg" || m === "cset" || m === "csetm" || m === "cinc" || m === "cinv" || m === "cneg") {
    return "cmovcc";
  }
  if (m === "madd" || m === "msub" || m === "mneg" || m === "smaddl" || m === "smsubl" || m === "smull" || m === "smnegl" || m === "smulh") {
    return "imul";
  }
  if (m === "umaddl" || m === "umsubl" || m === "umull" || m === "umnegl" || m === "umulh") {
    return "mul";
  }
  if (m === "udiv") return "div";
  if (m === "sdiv") return "idiv";

  return m;
}

/** Collects every explicit register name `decode-arm64.ts` reported for an instruction. */
function decodedArm64OperandRegisters(insn: DecodedInsn): string[] {
  const names: string[] = [];
  const add = (reg: string | null): void => {
    if (reg !== null && names.indexOf(reg) < 0) {
      names.push(reg);
    }
  };
  add(insn.dstReg);
  add(insn.srcReg);
  add(insn.srcReg2);
  for (let i = 0; i < insn.memAccess.length; i++) {
    const access = insn.memAccess[i]!;
    add(access.base);
    add(access.index);
  }
  // Include any additional operand register (such as `ra` in madd/fmadd or `tbl` table regs)
  // that was recorded in readsRegs/writesRegs.
  const canonicalSeen: string[] = [];
  for (let i = 0; i < names.length; i++) {
    canonicalSeen.push(arm64NormalizeReg(names[i] as string));
  }
  for (let i = 0; i < insn.readsRegs.length; i++) {
    const reg = insn.readsRegs[i] as string;
    if (canonicalSeen.indexOf(arm64NormalizeReg(reg)) < 0) {
      names.push(reg);
      canonicalSeen.push(arm64NormalizeReg(reg));
    }
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const reg = insn.writesRegs[i] as string;
    // `bl` / `blr` write `x30` implicitly, which the oracle does not list in operands.
    if ((insn.opClass === "call" || insn.opClass === "call_indirect") && reg === "x30") continue;
    if (canonicalSeen.indexOf(arm64NormalizeReg(reg)) < 0) {
      names.push(reg);
      canonicalSeen.push(arm64NormalizeReg(reg));
    }
  }
  return names;
}

function sortedJoin(names: readonly string[]): string {
  return names.slice().sort().join(",");
}

/**
 * Compares explicit registers named by both decoders: exact canonical set equality, plus
 * matching register spellings (`sp` vs `xzr`, `w` vs `x`, and exact SIMD prefix) on
 * every explicitly named operand.
 */
export function compareArm64OperandRegisters(mine: DecodedInsn, oracle: OracleInsn): string | null {
  const theirs = oracleArm64Registers(oracle.mnemonic, oracle.operands);
  const ours: Arm64RegToken[] = [];
  for (const name of decodedArm64OperandRegisters(mine)) {
    const tok = REG_TOKENS.get(name.toLowerCase());
    if (tok !== undefined) {
      pushToken(ours, tok);
    }
  }

  const ourCanonical: string[] = [];
  for (let i = 0; i < ours.length; i++) {
    const c = (ours[i] as Arm64RegToken).canonical;
    if (ourCanonical.indexOf(c) < 0) ourCanonical.push(c);
  }
  const theirCanonical: string[] = [];
  for (let i = 0; i < theirs.length; i++) {
    const c = (theirs[i] as Arm64RegToken).canonical;
    if (theirCanonical.indexOf(c) < 0) theirCanonical.push(c);
  }

  const ourText = sortedJoin(ourCanonical);
  const theirText = sortedJoin(theirCanonical);
  if (ourText !== theirText) {
    return `ours names [${ourText}], oracle names [${theirText}]`;
  }

  // Also check `sp` vs `wsp` and `x` vs `w` vs vector prefix spellings on matching registers
  // whenever neither side only listed a canonical fallback from readsRegs.
  const theirNames: string[] = [];
  for (let i = 0; i < theirs.length; i++) {
    theirNames.push((theirs[i] as Arm64RegToken).name);
  }
  const explicitOurs: string[] = [];
  if (mine.dstReg !== null) explicitOurs.push(mine.dstReg);
  if (mine.srcReg !== null) explicitOurs.push(mine.srcReg);
  if (mine.srcReg2 !== null) explicitOurs.push(mine.srcReg2);
  for (let i = 0; i < mine.memAccess.length; i++) {
    const access = mine.memAccess[i]!;
    if (access.base !== null) explicitOurs.push(access.base);
    if (access.index !== null) explicitOurs.push(access.index);
  }
  for (let i = 0; i < explicitOurs.length; i++) {
    const name = explicitOurs[i] as string;
    if (theirNames.indexOf(name) < 0) {
      return `ours spells ${name}, oracle operands (${oracle.operands}) spell [${sortedJoin(theirNames)}]`;
    }
  }
  return null;
}

function parseSignedHexTarget(raw: string): number | null {
  const s = raw.trim();
  if (s.length < 3) return null;
  let pos = 0;
  let neg = false;
  if (s.charCodeAt(0) === 45) {
    neg = true;
    pos = 1;
  }
  if (pos + 2 >= s.length) return null;
  if (s.charCodeAt(pos) !== 48) return null;
  const x = s.charCodeAt(pos + 1);
  if (x !== 120 && x !== 88) return null;
  pos += 2;
  let value = 0;
  for (let i = pos; i < s.length; i++) {
    const c = s.charCodeAt(i);
    let digit = -1;
    if (c >= 48 && c <= 57) digit = c - 48;
    else if (c >= 97 && c <= 102) digit = c - 87;
    else if (c >= 65 && c <= 70) digit = c - 55;
    else return null;
    value = value * 16 + digit;
  }
  return neg ? -value : value;
}

function oracleArm64BranchTarget(theirClass: string, operands: string): number | null {
  if (theirClass !== "jmp" && theirClass !== "jcc" && theirClass !== "call") {
    return null;
  }
  const lastComma = operands.lastIndexOf(",");
  const token = lastComma >= 0 ? operands.slice(lastComma + 1) : operands;
  return parseSignedHexTarget(token);
}

function isOrderedVecThreeOpMnemonic(m: string): boolean {
  return (
    m === "saddl" || m === "saddl2" || m === "uaddl" || m === "uaddl2" ||
    m === "saddw" || m === "saddw2" || m === "uaddw" || m === "uaddw2" ||
    m === "ssubl" || m === "ssubl2" || m === "usubl" || m === "usubl2" ||
    m === "ssubw" || m === "ssubw2" || m === "usubw" || m === "usubw2" ||
    m === "addhn" || m === "addhn2" || m === "raddhn" || m === "raddhn2" ||
    m === "subhn" || m === "subhn2" || m === "rsubhn" || m === "rsubhn2" ||
    m === "sabal" || m === "sabal2" || m === "uabal" || m === "uabal2" ||
    m === "sabdl" || m === "sabdl2" || m === "uabdl" || m === "uabdl2" ||
    m === "smull" || m === "smull2" || m === "umull" || m === "umull2" ||
    m === "smlal" || m === "smlal2" || m === "umlal" || m === "umlal2" ||
    m === "smlsl" || m === "smlsl2" || m === "umlsl" || m === "umlsl2" ||
    m === "sqdmlal" || m === "sqdmlal2" || m === "sqdmlsl" || m === "sqdmlsl2" ||
    m === "sqdmull" || m === "sqdmull2" || m === "pmull" || m === "pmull2" ||
    m === "sdot" || m === "udot" || m === "usdot" || m === "sudot" ||
    m === "smmla" || m === "ummla" || m === "usmmla" ||
    m === "bfdot" || m === "bfmmla" || m === "bfmlalb" || m === "bfmlalt"
  );
}

function vecArrangementBits(arr: string): number {
  if (arr === "2h") return 32;
  if (arr === "8b" || arr === "4h" || arr === "2s" || arr === "1d") return 64;
  if (arr === "16b" || arr === "8h" || arr === "4s" || arr === "2d" || arr === "1q") return 128;
  return 0;
}

function isIndexedLaneArr(arr: string): boolean {
  const open = arr.indexOf("[");
  const close = arr.indexOf("]");
  if (open <= 0 || close !== arr.length - 1 || close <= open + 1) return false;
  const tag = arr.slice(0, open);
  return tag === "h" || tag === "s" || tag === "d" || tag === "4b" || tag === "2h";
}

function parseOracleVecArrOperand(raw: string): { reg: string; arr: string } | null {
  const s = raw.trim().toLowerCase();
  const dot = s.indexOf(".");
  if (dot < 0) {
    // Allow scalar `hN` destination on FP16 across-lanes/pairwise ops (`fmaxv h0, v1.8h`).
    const tok = REG_TOKENS.get(s);
    if (tok !== undefined && tok.kind === "h") {
      return { reg: tok.name, arr: "h" };
    }
    return null;
  }
  if (dot <= 1) return null;
  const reg = s.slice(0, dot);
  const arr = s.slice(dot + 1);
  if (reg.charCodeAt(0) !== 0x76) return null;
  const tok = REG_TOKENS.get(reg);
  if (tok === undefined || tok.kind !== "v") return null;
  if (vecArrangementBits(arr) === 0 && !isIndexedLaneArr(arr)) return null;
  return { reg: tok.name, arr };
}

/**
 * Verifies ordered `Rd`/`Rn`/`Rm`, vector lane arrangements, and operand widths for
 * NEON widening/narrowing, indexed, DotProd, BF16, I8MM, and vector FP16 ops.
 */
function compareArm64VecThreeOpShape(mine: DecodedInsn, oracle: OracleInsn): string | null {
  if (!mine.opClass.startsWith("neon_")) return null;
  const ourM = mine.opName.toLowerCase();
  const theirM = oracle.mnemonic.toLowerCase();
  const arrs = mine.vecArrangements;
  if (!isOrderedVecThreeOpMnemonic(ourM) && !isOrderedVecThreeOpMnemonic(theirM) && arrs === undefined) {
    return null;
  }
  const parts = oracle.operands.split(",");
  if (arrs !== undefined && arrs.length === 1) {
    if (parts.length < 1) return `oracle expected operand, got (${oracle.operands})`;
    const p0 = parseOracleVecArrOperand(parts[0] as string);
    if (p0 === null) return `oracle vector arrangement unparseable (${oracle.operands})`;
    if (mine.dstReg !== p0.reg || arrs[0] !== p0.arr) {
      return `ours [${String(mine.dstReg)}.${arrs[0]}], oracle [${p0.reg}.${p0.arr}]`;
    }
    return null;
  }
  if (arrs !== undefined && arrs.length === 2) {
    if (parts.length < 2) return `oracle expected >= 2 operands, got (${oracle.operands})`;
    const p0 = parseOracleVecArrOperand(parts[0] as string);
    const p1 = parseOracleVecArrOperand(parts[1] as string);
    if (p0 === null || p1 === null) return `oracle vector arrangement unparseable (${oracle.operands})`;
    if (mine.dstReg !== p0.reg || mine.srcReg !== p1.reg) {
      return `ordered regs ours [${String(mine.dstReg)},${String(mine.srcReg)}], oracle [${p0.reg},${p1.reg}]`;
    }
    if (arrs[0] !== p0.arr || arrs[1] !== p1.arr) {
      return `arrangements ours [${arrs[0]},${arrs[1]}], oracle [${p0.arr},${p1.arr}]`;
    }
    return null;
  }
  if (parts.length !== 3) {
    return `oracle expected 3 vector operands, got (${oracle.operands})`;
  }
  const p0 = parseOracleVecArrOperand(parts[0] as string);
  const p1 = parseOracleVecArrOperand(parts[1] as string);
  const p2 = parseOracleVecArrOperand(parts[2] as string);
  if (p0 === null || p1 === null || p2 === null) {
    return `oracle vector arrangement unparseable (${oracle.operands})`;
  }
  if (mine.dstReg !== p0.reg || mine.srcReg !== p1.reg || mine.srcReg2 !== p2.reg) {
    return `ordered regs ours [${String(mine.dstReg)},${String(mine.srcReg)},${String(mine.srcReg2)}], oracle [${p0.reg},${p1.reg},${p2.reg}]`;
  }
  if (arrs === undefined || arrs.length !== 3) {
    return `ours missing vecArrangements, oracle has [${p0.arr},${p1.arr},${p2.arr}]`;
  }
  if (arrs[0] !== p0.arr || arrs[1] !== p1.arr || arrs[2] !== p2.arr) {
    return `arrangements ours [${arrs[0]},${arrs[1]},${arrs[2]}], oracle [${p0.arr},${p1.arr},${p2.arr}]`;
  }
  const expectedOpW = vecArrangementBits(p0.arr);
  const expectedSrcW = vecArrangementBits(p1.arr);
  if (mine.opWidth !== expectedOpW || mine.srcWidth !== expectedSrcW) {
    return `widths ours (${String(mine.opWidth)}/${String(mine.srcWidth)}), oracle (${String(expectedOpW)}/${String(expectedSrcW)})`;
  }
  return null;
}

export function compareWithArm64Oracle(
  ours: readonly DecodedInsn[],
  oracle: readonly OracleInsn[],
): Disagreement[] {
  const out: Disagreement[] = [];
  if (ours.length !== oracle.length) {
    out.push({ offset: 0, field: "count", ours: ours.length, oracle: oracle.length });
    return out;
  }
  for (let i = 0; i < ours.length; i++) {
    const mine = ours[i] as DecodedInsn;
    const theirs = oracle[i] as OracleInsn;
    if (mine.offset !== theirs.offset) {
      out.push({ offset: mine.offset, field: "offset", ours: mine.offset, oracle: theirs.offset });
      continue;
    }
    if (mine.length !== theirs.length) {
      out.push({ offset: mine.offset, field: "length", ours: mine.length, oracle: theirs.length });
      continue;
    }
    const theirClass = classOfArm64Mnemonic(theirs.mnemonic, theirs.operands);
    if (theirClass !== mine.opClass) {
      out.push({
        offset: mine.offset,
        field: "class",
        ours: mine.opClass,
        oracle: `${theirClass} (${theirs.mnemonic} ${theirs.operands})`,
      });
      continue;
    }
    const regProblem = compareArm64OperandRegisters(mine, theirs);
    if (regProblem !== null) {
      out.push({
        offset: mine.offset,
        field: "operands",
        ours: decodedArm64OperandRegisters(mine).join(","),
        oracle: `${regProblem}; oracle: ${theirs.mnemonic} ${theirs.operands}`,
      });
      continue;
    }
    const vecShapeProblem = compareArm64VecThreeOpShape(mine, theirs);
    if (vecShapeProblem !== null) {
      out.push({
        offset: mine.offset,
        field: "operands",
        ours: `${String(mine.dstReg)}.${mine.vecArrangements?.[0] ?? "?"}, ${String(mine.srcReg)}.${mine.vecArrangements?.[1] ?? "?"}, ${String(mine.srcReg2)}.${mine.vecArrangements?.[2] ?? "?"}`,
        oracle: `${vecShapeProblem}; oracle: ${theirs.mnemonic} ${theirs.operands}`,
      });
      continue;
    }
    const ourFormKey = mine.formKey ?? deriveArm64FormKeyFromDecoded(mine);
    const theirFormKey = deriveArm64FormKeyFromOracle(theirs, theirClass);
    if (ourFormKey !== theirFormKey) {
      out.push({
        offset: mine.offset,
        field: "formKey",
        ours: ourFormKey,
        oracle: theirFormKey,
      });
      continue;
    }
    const oracleTarget = oracleArm64BranchTarget(theirClass, theirs.operands);
    if (mine.branchTarget !== oracleTarget) {
      out.push({
        offset: mine.offset,
        field: "branchTarget",
        ours: mine.branchTarget === null ? "null" : mine.branchTarget,
        oracle: oracleTarget === null ? "null" : oracleTarget,
      });
    }
  }
  return out;
}

export function crossCheckArm64(bytes: readonly number[], ours: readonly DecodedInsn[]): CrossCheckResult {
  const disassembled = decodeArm64WithOracle(bytes);
  if (disassembled.ok === false) {
    return {
      ok: false,
      code: "oracle-failed",
      message:
        "the second AArch64 decoder could not decode at offset " +
        String(disassembled.offset) +
        ": " +
        disassembled.message,
      disagreements: [],
    };
  }
  const disagreements = compareWithArm64Oracle(ours, disassembled.insns);
  if (disagreements.length > 0) {
    const first = disagreements[0] as Disagreement;
    return {
      ok: false,
      code: "decoder-disagreement",
      message: `AArch64 decoders disagree at offset ${first.offset} on ${first.field}: ours ${first.ours}, oracle ${first.oracle}`,
      disagreements,
    };
  }
  return { ok: true, oracle: ORACLE_ARM64_NAME, checked: ours.length };
}
