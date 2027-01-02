/**
 * Standalone AArch64 LLVM-MC mnemonic-to-class and operand-register mapping for
 * `scripts/arm64-third-decoder/compare.ts`.
 *
 * Intentionally independent of `src/verify/cross-check-arm64.ts` so a mapping bug in the
 * in-process cross-check cannot mask a disagreement against `llvm-mc` (`FB2-15`).
 */
import type { DecodedInsn } from "../../src/verify/decode-x64.ts";
import { arm64NormalizeReg } from "../../src/verify/isa-arm64.ts";

export type Arm64OracleText = {
  readonly offset: number;
  readonly length: number;
  readonly bytesHex: string;
  readonly mnemonic: string;
  readonly operands: string;
};

type RegKind = "x" | "w" | "sp" | "wsp" | "zr" | "v" | "q" | "d" | "s" | "h" | "b";
type RegToken = { readonly name: string; readonly canonical: string; readonly kind: RegKind };

function buildArm64Tokens(): Map<string, RegToken> {
  const m = new Map<string, RegToken>();
  for (let i = 0; i < 31; i++) {
    m.set(`x${String(i)}`, { name: `x${String(i)}`, canonical: `x${String(i)}`, kind: "x" });
    m.set(`w${String(i)}`, { name: `w${String(i)}`, canonical: `x${String(i)}`, kind: "w" });
  }
  m.set("sp", { name: "sp", canonical: "sp", kind: "sp" });
  m.set("wsp", { name: "wsp", canonical: "sp", kind: "wsp" });
  m.set("xzr", { name: "xzr", canonical: "xzr", kind: "zr" });
  m.set("wzr", { name: "wzr", canonical: "xzr", kind: "zr" });
  for (let i = 0; i < 32; i++) {
    const canon = `v${String(i)}`;
    m.set(`v${String(i)}`, { name: `v${String(i)}`, canonical: canon, kind: "v" });
    m.set(`q${String(i)}`, { name: `q${String(i)}`, canonical: canon, kind: "q" });
    m.set(`d${String(i)}`, { name: `d${String(i)}`, canonical: canon, kind: "d" });
    m.set(`s${String(i)}`, { name: `s${String(i)}`, canonical: canon, kind: "s" });
    m.set(`h${String(i)}`, { name: `h${String(i)}`, canonical: canon, kind: "h" });
    m.set(`b${String(i)}`, { name: `b${String(i)}`, canonical: canon, kind: "b" });
  }
  return m;
}

const TOKENS = buildArm64Tokens();

function isVec(tok: RegToken): boolean {
  return tok.kind === "v" || tok.kind === "q" || tok.kind === "d" || tok.kind === "s" || tok.kind === "h" || tok.kind === "b";
}

function pushUnique(list: RegToken[], tok: RegToken): void {
  for (let i = 0; i < list.length; i++) {
    if (list[i]!.name === tok.name) return;
  }
  list.push(tok);
}

function extractLlvmRegisters(mnemonic: string, operands: string): RegToken[] {
  const out: RegToken[] = [];
  if (mnemonic === "ret" && operands.trim() === "") {
    const x30 = TOKENS.get("x30");
    if (x30 !== undefined) out.push(x30);
    return out;
  }
  if (
    mnemonic === "paciasp" || mnemonic === "autiasp" ||
    mnemonic === "pacibsp" || mnemonic === "autibsp" ||
    mnemonic === "retaa" || mnemonic === "retab"
  ) {
    const x30 = TOKENS.get("x30");
    const sp = TOKENS.get("sp");
    if (x30 !== undefined) out.push(x30);
    if (sp !== undefined) out.push(sp);
    return out;
  }
  if (mnemonic === "xpaclri") {
    const x30 = TOKENS.get("x30");
    if (x30 !== undefined) out.push(x30);
    return out;
  }
  if (mnemonic === "bti") return out;

  let pos = 0;
  while (pos < operands.length) {
    const ch = operands.charCodeAt(pos);
    const isAlpha = (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
    if (!isAlpha) {
      pos += 1;
      continue;
    }
    const prev = pos > 0 ? operands.charCodeAt(pos - 1) : 0;
    const skipPrev = prev === 46 || prev === 95 || (prev >= 48 && prev <= 57);
    let end = pos + 1;
    while (end < operands.length) {
      const c = operands.charCodeAt(end);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95) {
        end += 1;
      } else {
        break;
      }
    }
    if (!skipPrev) {
      const tok = TOKENS.get(operands.slice(pos, end).toLowerCase());
      if (tok !== undefined) pushUnique(out, tok);
    }
    pos = end;
  }
  return out;
}

export function classifyLlvmArm64Mnemonic(mnemonic: string, operands: string): string {
  const m = mnemonic.trim().toLowerCase();
  if (m.length === 0) return "";
  const regs = extractLlvmRegisters(m, operands);
  const firstReg = regs.length > 0 ? regs[0]! : null;
  const hasVec = regs.some(isVec);
  const isVecTarget = firstReg !== null && isVec(firstReg);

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

  if ((m === "ldr" || m === "ldrsw") && operands.indexOf("[") < 0) return "ldr_lit";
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

  if (
    m === "fmov" || m === "movi" || m === "mvni" || m === "umov" || m === "smov" ||
    m === "ld1" || m === "st1" || m === "ld1r" ||
    m === "ld2" || m === "st2" || m === "ld2r" ||
    m === "ld3" || m === "st3" || m === "ld3r" ||
    m === "ld4" || m === "st4" || m === "ld4r"
  ) {
    return "neon_mov";
  }
  if (m === "fcsel") return "neon_cmovcc";
  if (
    m === "fcmp" || m === "fcmpe" || m === "fcmeq" || m === "fcmge" || m === "fcmgt" ||
    m === "fcmlt" || m === "fcmle" || m === "facge" || m === "facgt" ||
    m === "cmeq" || m === "cmgt" || m === "cmge" || m === "cmhi" || m === "cmhs" ||
    m === "cmlt" || m === "cmle" || m === "cmtst"
  ) {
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

  if (
    m === "crc32b" || m === "crc32h" || m === "crc32w" || m === "crc32x" ||
    m === "crc32cb" || m === "crc32ch" || m === "crc32cw" || m === "crc32cx"
  ) {
    return "crc32";
  }
  if (
    m === "aese" || m === "aesd" || m === "aesmc" || m === "aesimc" ||
    m === "pmull" || m === "pmull2" ||
    m === "sha1c" || m === "sha1p" || m === "sha1m" || m === "sha1h" || m === "sha1su0" || m === "sha1su1" ||
    m === "sha256h" || m === "sha256h2" || m === "sha256su0" || m === "sha256su1"
  ) {
    return "neon_crypto";
  }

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
  if (m === "umaddl" || m === "umsubl" || m === "umull" || m === "umnegl" || m === "umulh") return "mul";
  if (m === "udiv") return "div";
  if (m === "sdiv") return "idiv";
  return m;
}

export function compareLlvmArm64OperandRegisters(mine: DecodedInsn, oracle: Arm64OracleText): string | null {
  const theirs = extractLlvmRegisters(oracle.mnemonic, oracle.operands);
  const names: string[] = [];
  const add = (r: string | null): void => {
    if (r !== null && names.indexOf(r) < 0) names.push(r);
  };
  add(mine.dstReg);
  add(mine.srcReg);
  add(mine.srcReg2);
  for (let i = 0; i < mine.memAccess.length; i++) {
    const acc = mine.memAccess[i]!;
    add(acc.base);
    add(acc.index);
  }
  const canonSeen = names.map((n) => arm64NormalizeReg(n));
  for (let i = 0; i < mine.readsRegs.length; i++) {
    const r = mine.readsRegs[i] as string;
    const c = arm64NormalizeReg(r);
    if (canonSeen.indexOf(c) < 0) {
      names.push(r);
      canonSeen.push(c);
    }
  }
  for (let i = 0; i < mine.writesRegs.length; i++) {
    const r = mine.writesRegs[i] as string;
    if (mine.opClass === "call" && r === "x30") continue;
    const c = arm64NormalizeReg(r);
    if (canonSeen.indexOf(c) < 0) {
      names.push(r);
      canonSeen.push(c);
    }
  }

  const ours: RegToken[] = [];
  for (const n of names) {
    const tok = TOKENS.get(n.toLowerCase());
    if (tok !== undefined) pushUnique(ours, tok);
  }
  const ourCanon = Array.from(new Set(ours.map((t) => t.canonical))).sort().join(",");
  const theirCanon = Array.from(new Set(theirs.map((t) => t.canonical))).sort().join(",");
  if (ourCanon !== theirCanon) {
    return `ours names [${ourCanon}], oracle names [${theirCanon}]`;
  }

  const theirNames = theirs.map((t) => t.name);
  const explicitOurs: string[] = [];
  if (mine.dstReg !== null) explicitOurs.push(mine.dstReg);
  if (mine.srcReg !== null) explicitOurs.push(mine.srcReg);
  if (mine.srcReg2 !== null) explicitOurs.push(mine.srcReg2);
  for (let i = 0; i < mine.memAccess.length; i++) {
    const acc = mine.memAccess[i]!;
    if (acc.base !== null) explicitOurs.push(acc.base);
    if (acc.index !== null) explicitOurs.push(acc.index);
  }
  for (const n of explicitOurs) {
    if (theirNames.indexOf(n) < 0) {
      return `ours spells ${n}, oracle operands (${oracle.operands}) spell [${theirNames.slice().sort().join(",")}]`;
    }
  }
  return null;
}
