/**
 * Static dispatch over the closed `ArchDescriptor` union.
 *
 * Every function here switches on `arch.id` with direct calls and no function-valued fields
 * on `ArchDescriptor`, so `scriptc --strict` compiles all dispatch sites statically.
 */
import { readIntLE, toHex } from "../verify/bytes.ts";
import { crossCheckArm64 } from "../verify/cross-check-arm64.ts";
import { crossCheck, type CrossCheckResult } from "../verify/cross-check.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";
import { parseProfileSpec } from "../verify/isa-policy.ts";
import {
  LEAF_ARM64_PROFILE,
  arm64ProfileById,
  arm64ProfileVerdictFor,
} from "../verify/isa-arm64.ts";
import {
  LEAF_PROFILE,
  profileById,
  profileVerdictFor,
  type LeafProfile,
  type PolicyInsn,
  type PolicyVerdict,
} from "../verify/isa-profile.ts";
import { decodeArm64WithOracle } from "../verify/oracle-arm64.ts";
import { decodeWithOracle } from "../verify/oracle-x64.ts";
import type { ArchDescriptor } from "./descriptor.ts";
import type { DecodeResult, DecodedInsn, OracleDecodeResult } from "./insn.ts";

// ---------------------------------------------------------------------------
// Primary decoder, second decoder, and cross-check
// ---------------------------------------------------------------------------

export function decodeForArch(arch: ArchDescriptor, bytes: readonly number[], maxInsns?: number): DecodeResult {
  if (arch.id === "linux-x86_64") {
    return decodeLeaf(bytes, maxInsns);
  }
  if (arch.id === "linux-aarch64") {
    return decodeArm64Leaf(bytes, maxInsns);
  }
  return {
    ok: false,
    code: "unsupported-arch",
    offset: 0,
    bytesHex: "",
    message: "unsupported architecture: " + String(arch.id),
  };
}

export function decodeOracleForArch(arch: ArchDescriptor, bytes: readonly number[]): OracleDecodeResult {
  if (arch.id === "linux-x86_64") {
    return decodeWithOracle(bytes);
  }
  if (arch.id === "linux-aarch64") {
    return decodeArm64WithOracle(bytes);
  }
  return {
    ok: false,
    offset: 0,
    bytesHex: "",
    message: "unsupported architecture: " + String(arch.id),
  };
}

export function crossCheckForArch(
  arch: ArchDescriptor,
  bytes: readonly number[],
  ours: readonly DecodedInsn[],
): CrossCheckResult {
  if (arch.id === "linux-x86_64") {
    return crossCheck(bytes, ours);
  }
  if (arch.id === "linux-aarch64") {
    return crossCheckArm64(bytes, ours);
  }
  return {
    ok: false,
    code: "unsupported-arch",
    message: "unsupported architecture: " + String(arch.id),
    disagreements: [],
  };
}

// ---------------------------------------------------------------------------
// Verifier profiles and allowlist verdicts
// ---------------------------------------------------------------------------

export function defaultProfileForArch(arch: ArchDescriptor): LeafProfile {
  if (arch.id === "linux-x86_64") {
    return LEAF_PROFILE;
  }
  if (arch.id === "linux-aarch64") {
    return LEAF_ARM64_PROFILE;
  }
  return LEAF_PROFILE;
}

export function profileByIdForArch(arch: ArchDescriptor, profileId: string): LeafProfile | null {
  if (arch.id === "linux-x86_64") {
    return profileById(profileId);
  }
  if (arch.id === "linux-aarch64") {
    return arm64ProfileById(profileId);
  }
  return null;
}

export function profileForAbiForArch(arch: ArchDescriptor, abi: string): LeafProfile | null {
  const parsed = parseProfileSpec(abi);
  if (parsed === null || parsed.arch !== arch.id) {
    return null;
  }
  if (parsed.base === "zerolang-catalog-v1") {
    return null;
  }
  return profileByIdForArch(arch, abi);
}

export function profileVerdictForArch(
  arch: ArchDescriptor,
  profileId: string,
  insn: PolicyInsn,
): PolicyVerdict {
  if (arch.id === "linux-x86_64") {
    return profileVerdictFor(profileId, insn);
  }
  if (arch.id === "linux-aarch64") {
    return arm64ProfileVerdictFor(profileId, insn);
  }
  return {
    ok: false,
    code: "opcode-not-allowed",
    message: "unsupported architecture: " + String(arch.id),
  };
}

// ---------------------------------------------------------------------------
// Source-target annotation matching (`src/verify/source-targets.ts`)
// ---------------------------------------------------------------------------

const X64_JCC_MNEMONICS: readonly string[] = [
  "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
  "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle",
  "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz",
];

const ARM64_COND_MNEMONICS: readonly string[] = [
  "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo", "b.mi", "b.pl",
  "b.vs", "b.vc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le",
  "b.al", "b.nv", "cbz", "cbnz", "tbz", "tbnz",
];

export function transferKindForArch(arch: ArchDescriptor, mnemonic: string): string {
  if (arch.id === "linux-x86_64") {
    if (mnemonic === "jmp" || mnemonic === "jmpq") return "jmp";
    if (mnemonic === "call" || mnemonic === "callq") return "call";
    if (X64_JCC_MNEMONICS.indexOf(mnemonic) >= 0) return "cond";
  }
  if (arch.id === "linux-aarch64") {
    if (mnemonic === "b") return "jmp";
    if (mnemonic === "bl") return "call";
    if (ARM64_COND_MNEMONICS.indexOf(mnemonic) >= 0) return "cond";
  }
  return "";
}

export function insnTransferKindForArch(arch: ArchDescriptor, insn: DecodedInsn): string {
  if (arch.id === "linux-x86_64") {
    if (insn.opName === "jmp") return "jmp";
    if (insn.opName === "call") return "call";
    if (insn.opName === "jcc") return "cond";
  }
  if (arch.id === "linux-aarch64") {
    if (insn.opClass === "jmp") return "jmp";
    if (insn.opClass === "call") return "call";
    if (insn.opClass === "jcc") return "cond";
  }
  return "";
}

export function insnTransferNameForArch(arch: ArchDescriptor, insn: DecodedInsn): string {
  if (arch.id === "linux-x86_64") {
    if (insn.opName === "jcc") {
      return "j" + (insn.condition === null ? "cc" : insn.condition);
    }
    return insn.opName;
  }
  return insn.opName;
}

// ---------------------------------------------------------------------------
// Lint vocabulary and x86-64 checks (`src/lint/lint.ts`)
// ---------------------------------------------------------------------------

const X64_LINT_MNEMONICS: readonly string[] = [
  // Scalar integer and system.
  "add", "and", "bswap", "bsf", "bsr", "bt", "bts", "btr", "call", "cbw", "cdq", "cdqe", "cqo", "cwd", "cwde",
  "clc", "cld", "cmc", "cmpxchg", "cpuid", "cmp", "dec", "div", "endbr64", "idiv", "imul", "inc", "jmp", "lea",
  "lock", "mov", "movabs", "movsx", "movsxd", "movzx", "mul", "neg", "nop", "not",
  "or", "pop", "popcnt", "push", "rep", "repe", "repne", "ret", "rol", "ror",
  "sal", "sar", "shl", "shld", "shr", "shrd", "std", "stc", "sub", "syscall", "test", "tzcnt",
  "xadd", "xchg", "xgetbv", "xor",
  // SSE and SSE2 (plus SSE4.1 phminposuw).
  "addpd", "addps", "addsd", "addss", "andnpd", "andnps", "andpd", "andps", "cmppd", "cmpps", "cmpsd", "cmpss",
  "comisd", "comiss", "cvtdq2pd", "cvtdq2ps", "cvtpd2dq", "cvtpd2ps", "cvtps2dq", "cvtps2pd", "cvtsd2si", "cvtsd2ss", "cvtsi2sd", "cvtsi2ss",
  "cvtss2sd", "cvtss2si", "cvttpd2dq", "cvttps2dq", "cvttsd2si", "cvttss2si", "divpd", "divps", "divsd", "divss",
  "maxpd", "maxps", "maxsd", "maxss", "minpd", "minps", "minsd", "minss", "movapd", "movaps", "movd", "movdqa",
  "movdqu", "movhlps", "movhpd", "movhps", "movlhps", "movlpd", "movlps", "movmskpd", "movmskps", "movq",
  "movsd", "movss", "movupd", "movups",
  "mulpd", "mulps", "mulsd", "mulss", "orpd", "orps", "packsswb", "packssdw", "packuswb",
  "paddb", "paddw", "paddd", "paddq", "paddusb", "paddusw", "paddsb", "paddsw",
  "pand", "pandn", "pavgb", "pavgw", "pblendvb", "pblendw", "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpgtb", "pcmpgtw", "pcmpgtd",
  "pextrb", "pextrd", "pextrq", "pextrw", "phminposuw", "pinsrb", "pinsrd", "pinsrq", "pinsrw",
  "pmaddwd", "pminub", "pmaxub", "pminsw", "pmaxsw", "pmulhrsw", "pmulhuw", "pmulhw", "pmullw", "pmuludq", "pmovmskb", "por", "psadbw",
  "pshufb", "pshufd", "pshuflw", "pshufhw",
  "psllw", "pslld", "psllq", "pslldq", "psrlw", "psrld", "psrlq", "psrldq", "psraw", "psrad",
  "psubb", "psubw", "psubd", "psubq", "psubusb", "psubusw", "psubsb", "psubsw",
  "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd", "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
  "pxor", "rcpps", "rcpss", "roundpd", "roundps", "roundsd", "roundss", "rsqrtps", "rsqrtss",
  "shufpd", "shufps", "sqrtpd", "sqrtps", "sqrtsd", "sqrtss", "subpd", "subps", "subsd", "subss", "ucomisd", "ucomiss",
  "unpckhpd", "unpckhps", "unpcklpd", "unpcklps", "xorpd", "xorps",
  // Hardware crypto (AES-NI, PCLMULQDQ, SHA-NI, and VEX-128 VAES/VPCLMULQDQ).
  "aesdec", "aesdeclast", "aesenc", "aesenclast", "aesimc", "aeskeygenassist",
  "pclmulqdq",
  "sha1msg1", "sha1msg2", "sha1nexte", "sha1rnds4", "sha256msg1", "sha256msg2", "sha256rnds2",
  "vaesdec", "vaesdeclast", "vaesenc", "vaesenclast", "vaesimc", "vaeskeygenassist",
  "vpclmulqdq",
  // AVX2 and AVX-512 forms.
  "vbroadcasti128", "vbroadcasti32x4", "vcvtph2ps", "vcvtps2ph", "vextracti128", "vinserti128",
  "vmovd", "vmovdqa", "vmovdqa64", "vmovdqu", "vmovdqu8", "vmovdqu32", "vmovdqu64", "vmovq",
  "vpabsb", "vpabsd", "vpabsw",
  "vpaddb", "vpaddw", "vpaddd", "vpaddq",
  "vpaddusb", "vpaddusw", "vpaddsb", "vpaddsw",
  "vpsubb", "vpsubw", "vpsubd", "vpsubq",
  "vpsubusb", "vpsubusw", "vpsubsb", "vpsubsw",
  "vpand", "vpandd", "vpandq", "vpandn", "vpandnd", "vpandnq", "vpavgb", "vpavgw", "vpblendvb", "vpblendw", "vpor", "vpord", "vporq", "vpxor", "vpxord", "vpxorq",
  "vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq", "vpbroadcasti128",
  "vpcmpeqb", "vpcmpeqw", "vpcmpeqd", "vpcmpeqq",
  "vpcmpgtb", "vpcmpgtw", "vpcmpgtd", "vpcmpgtq", "vpcmpb", "vpcmpub", "vpcmpneqb", "vptest",
  "vptestmb", "vptestnmb", "vptestmd", "vptestmq",
  "vpminub", "vpminuw", "vpminud", "vpminsb", "vpminsw", "vpminsd",
  "vpmaxub", "vpmaxuw", "vpmaxud", "vpmaxsb", "vpmaxsw", "vpmaxsd",
  "vpmaddwd", "vpmulhrsw", "vpmulhuw", "vpmulhw", "vpmullw", "vpmulld", "vpmuludq", "vpsadbw", "vpmaddubsw",
  "vpmovmskb", "vpmovb2m",
  "vpmovsxbw", "vpmovsxbd", "vpmovsxbq", "vpmovsxwd", "vpmovsxwq", "vpmovsxdq",
  "vpmovzxbw", "vpmovzxbd", "vpmovzxbq", "vpmovzxwd", "vpmovzxwq", "vpmovzxdq",
  "vpshufb", "vpshufd", "vpshuflw", "vpshufhw", "vpalignr",
  "vpunpcklbw", "vpunpckhbw", "vpunpcklwd", "vpunpckhwd",
  "vpunpckldq", "vpunpckhdq", "vpunpcklqdq", "vpunpckhqdq",
  "vpacksswb", "vpackuswb", "vpackssdw", "vpackusdw",
  "vpermq", "vpermd", "vpermps", "vperm2i128",
  "vpsllw", "vpslld", "vpsllq", "vpsrlw", "vpsrld", "vpsrlq",
  "vpsraw", "vpsrad", "vpslldq", "vpsrldq",
  "vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd",
  "vpextrd", "vpextrq", "vpinsrd", "vpinsrq", "vmovmskps", "vmovmskpd",
  "vmovups", "vmovupd", "vmovss", "vmovsd", "vmovaps", "vmovapd",
  "vmovsldup", "vmovddup", "vmovshdup",
  "vunpcklps", "vunpcklpd", "vunpckhps", "vunpckhpd",
  "vucomiss", "vucomisd", "vcomiss", "vcomisd",
  "vsqrtps", "vsqrtpd", "vsqrtss", "vsqrtsd",
  "vandps", "vandpd", "vandnps", "vandnpd", "vorps", "vorpd", "vxorps", "vxorpd",
  "vaddps", "vaddpd", "vaddss", "vaddsd", "vmulps", "vmulpd", "vmulss", "vmulsd",
  "vsubps", "vsubpd", "vsubss", "vsubsd", "vminps", "vminpd", "vminss", "vminsd",
  "vdivps", "vdivpd", "vdivss", "vdivsd", "vmaxps", "vmaxpd", "vmaxss", "vmaxsd",
  "vcvtsi2ss", "vcvtsi2sd", "vcvttss2si", "vcvttsd2si", "vcvtss2si", "vcvtsd2si",
  "vcvtps2pd", "vcvtpd2ps", "vcvtss2sd", "vcvtsd2ss",
  "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq", "vcvttpd2dq", "vcvtdq2pd", "vcvtpd2dq",
  "vcmpps", "vcmppd", "vcmpss", "vcmpsd", "vshufps", "vshufpd",
  "vbroadcastss", "vbroadcastsd", "vbroadcastf128",
  "vpermilps", "vpermilpd", "vpermpd", "vperm2f128", "vinsertf128", "vextractf128",
  "vpblendd", "vblendps", "vblendpd", "vblendvps", "vblendvpd",
  "vroundps", "vroundpd", "vroundss", "vroundsd",
  "vfmadd132ps", "vfmadd132pd", "vfmadd132ss", "vfmadd132sd",
  "vfmadd213ps", "vfmadd213pd", "vfmadd213ss", "vfmadd213sd",
  "vfmadd231ps", "vfmadd231pd", "vfmadd231ss", "vfmadd231sd",
  "vfmsub132ps", "vfmsub132pd", "vfmsub132ss", "vfmsub132sd",
  "vfmsub213ps", "vfmsub213pd", "vfmsub213ss", "vfmsub213sd",
  "vfmsub231ps", "vfmsub231pd", "vfmsub231ss", "vfmsub231sd",
  "vfnmadd132ps", "vfnmadd132pd", "vfnmadd132ss", "vfnmadd132sd",
  "vfnmadd213ps", "vfnmadd213pd", "vfnmadd213ss", "vfnmadd213sd",
  "vfnmadd231ps", "vfnmadd231pd", "vfnmadd231ss", "vfnmadd231sd",
  "vfnmsub132ps", "vfnmsub132pd", "vfnmsub132ss", "vfnmsub132sd",
  "vfnmsub213ps", "vfnmsub213pd", "vfnmsub213ss", "vfnmsub213sd",
  "vfnmsub231ps", "vfnmsub231pd", "vfnmsub231ss", "vfnmsub231sd",
  "vzeroupper",
  "andn", "bzhi", "bextr", "blsr", "blsmsk", "blsi", "shlx", "shrx", "sarx", "mulx", "rorx", "tzcnt", "lzcnt",
  "kmovb", "kmovw", "kmovd", "kmovq", "kortestb", "kortestw", "kortestd", "kortestq",
  "korb", "korw", "kord", "korq", "kandb", "kandw", "kandd", "kandq",
  "kandnb", "kandnw", "kandnd", "kandnq", "kxorb", "kxorw", "kxord", "kxorq",
  "kxnorb", "kxnorw", "kxnord", "kxnorq", "knotb", "knotw", "knotd", "knotq",
  "kshiftlb", "kshiftlw", "kshiftld", "kshiftlq", "kshiftrb", "kshiftrw", "kshiftrd", "kshiftrq",
  // Conditional forms.
  "jcc", "setcc", "cmovcc",
];

const X64_HIGH_BYTE_PAIRS: readonly (readonly [string, string])[] = [
  ["ah", "spl"],
  ["ch", "bpl"],
  ["dh", "sil"],
  ["bh", "dil"],
];

const X64_CONDITION_ALIASES: readonly (readonly string[])[] = [
  ["e", "z"],
  ["ne", "nz"],
  ["b", "c", "nae"],
  ["ae", "nb", "nc"],
  ["a", "nbe"],
  ["be", "na"],
  ["l", "nge"],
  ["ge", "nl"],
  ["g", "nle"],
  ["le", "ng"],
  ["s"],
  ["ns"],
  ["o"],
  ["no"],
  ["p", "pe"],
  ["np", "po"],
];

const X64_CONDITION_FAMILIES: readonly string[] = ["jcc", "setcc", "cmovcc"];

const X64_MNEMONIC_ALIASES: readonly (readonly string[])[] = [
  ["sal", "shl"],
];

function x64ConditionHead(word: string): string | null {
  for (const head of ["j", "set", "cmov"]) {
    if (word.startsWith(head) && word.length > head.length) {
      return head;
    }
  }
  return null;
}

function x64SameCondition(left: string, right: string): boolean {
  if (left === right) return true;
  for (const alias of X64_CONDITION_ALIASES) {
    if (alias.indexOf(left) >= 0 && alias.indexOf(right) >= 0) {
      return true;
    }
  }
  return false;
}

function x64ByteRegistersOf(words: readonly string[]): string[] {
  const out: string[] = [];
  for (const word of words) {
    if (
      word === "ah" || word === "ch" || word === "dh" || word === "bh" ||
      word === "spl" || word === "bpl" || word === "sil" || word === "dil"
    ) {
      if (out.indexOf(word) < 0) {
        out.push(word);
      }
    }
  }
  return out;
}

function x64ByteRegistersOfInsn(insn: DecodedInsn): string[] {
  const words: string[] = [];
  for (const name of [insn.dstReg, insn.srcReg]) {
    if (name !== null) {
      words.push(name.toLowerCase());
    }
  }
  for (const name of insn.readsRegs) {
    words.push(name.toLowerCase());
  }
  for (const name of insn.writesRegs) {
    words.push(name.toLowerCase());
  }
  return x64ByteRegistersOf(words);
}

function buildRegisterNames(arch: ArchDescriptor): string[] {
  const out: string[] = [];
  const lists: readonly (readonly string[])[] = [
    arch.gpr8,
    arch.gpr8NoRex,
    arch.gpr16,
    arch.gpr32,
    arch.gpr64,
    arch.vectorRegs,
  ];
  for (const list of lists) {
    for (const name of list) {
      if (out.indexOf(name) < 0) {
        out.push(name);
      }
    }
  }
  return out;
}

let x64LintRegisters: readonly string[] | null = null;

export function lintRegisterNamesForArch(arch: ArchDescriptor): readonly string[] {
  if (arch.id === "linux-x86_64") {
    if (x64LintRegisters === null) {
      x64LintRegisters = buildRegisterNames(arch);
    }
    return x64LintRegisters;
  }
  return buildRegisterNames(arch);
}

const ARM64_LINT_MNEMONICS: readonly string[] = [
  // A64 base scalar forms
  "add", "adds", "sub", "subs", "adc", "adcs", "sbc", "sbcs", "neg", "negs",
  "and", "ands", "orr", "orn", "eor", "eon", "bic", "bics", "mvn", "tst", "cmp", "cmn",
  "mov", "movz", "movn", "movk", "adr", "adrp",
  "lsl", "lsr", "asr", "ror", "ubfm", "sbfm", "bfm", "ubfx", "sbfx", "bfi", "bfxil", "extr",
  "uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw",
  "mul", "madd", "msub", "mneg", "umulh", "smulh", "umull", "smull", "udiv", "sdiv",
  "clz", "cls", "rbit", "rev", "rev16", "rev32", "rev64",
  "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "ccmp", "ccmn",
  "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw",
  "str", "strb", "strh", "stur", "sturb", "sturh", "ldp", "stp", "ldnp", "stnp",
  "b", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz",
  "nop", "yield", "wfe", "wfi", "sev", "sevl", "bti", "pacibsp", "autibsp", "xpaclri",
  // ARMv8.0-A Advanced SIMD (NEON) integer forms
  "movi", "mvni", "bsl", "bit", "bif",
  "mla", "mls", "abs", "sqabs", "sqneg", "suqadd", "usqadd",
  "uqadd", "sqadd", "uqsub", "sqsub",
  "shadd", "uhadd", "srhadd", "urhadd", "shsub", "uhsub",
  "sabd", "uabd", "saba", "uaba", "pmul", "pmull", "pmull2",
  "sqdmulh", "sqrdmulh", "sqdmull", "sqdmull2", "sqdmlal", "sqdmlal2", "sqdmlsl", "sqdmlsl2",
  "umin", "umax", "smin", "smax", "uminv", "umaxv", "sminv", "smaxv",
  "smaxp", "umaxp", "sminp", "uminp",
  "addv", "addp", "saddlv", "uaddlv", "saddlp", "uaddlp", "sadalp", "uadalp",
  "saddl", "saddl2", "uaddl", "uaddl2", "saddw", "saddw2", "uaddw", "uaddw2",
  "ssubl", "ssubl2", "usubl", "usubl2", "ssubw", "ssubw2", "usubw", "usubw2",
  "addhn", "addhn2", "raddhn", "raddhn2", "subhn", "subhn2", "rsubhn", "rsubhn2",
  "sabal", "sabal2", "uabal", "uabal2", "sabdl", "sabdl2", "uabdl", "uabdl2",
  "smull2", "umull2", "smlal", "smlal2", "umlal", "umlal2", "smlsl", "smlsl2", "umlsl", "umlsl2",
  "sdot", "udot", "usdot", "sudot", "smmla", "ummla", "usmmla",
  "bfdot", "bfmmla", "bfmlalb", "bfmlalt", "bfcvt", "bfcvtn", "bfcvtn2",
  "cmeq", "cmgt", "cmhi", "cmge", "cmhs", "cmtst", "cmle", "cmlt",
  "shl", "sshr", "ushr", "srshr", "urshr", "srsra", "ursra",
  "sshl", "ushl", "sqshl", "uqshl", "sqshlu", "srshl", "urshl", "sqrshl", "uqrshl",
  "shrn", "shrn2", "rshrn", "rshrn2", "sqshrn", "sqshrn2", "uqshrn", "uqshrn2",
  "sqshrun", "sqshrun2", "sqrshrn", "sqrshrn2", "uqrshrn", "uqrshrn2", "sqrshrun", "sqrshrun2",
  "sli", "sri", "usra", "ssra",
  "xtn", "xtn2", "sqxtn", "sqxtn2", "uqxtn", "uqxtn2", "sqxtun", "sqxtun2",
  "sshll", "sshll2", "ushll", "ushll2", "sxtl", "sxtl2", "uxtl", "uxtl2", "shll", "shll2",
  "tbl", "tbx", "cnt", "dup", "ins", "umov", "smov", "fmov", "ext",
  "uzp1", "uzp2", "zip1", "zip2", "trn1", "trn2",
  "ld1", "st1", "ld1r", "ld2", "st2", "ld2r", "ld3", "st3", "ld3r", "ld4", "st4", "ld4r",
  "fadd", "fsub", "fmul", "fmulx", "fnmul", "fdiv",
  "fmadd", "fmsub", "fnmadd", "fnmsub", "fmla", "fmls",
  "fabs", "fneg", "fsqrt", "fmax", "fmin", "fmaxnm", "fminnm", "fabd",
  "faddp", "fmaxp", "fminp", "fmaxnmp", "fminnmp",
  "frecpe", "frecps", "frsqrte", "frsqrts",
  "fmaxv", "fminv", "fmaxnmv", "fminnmv",
  "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
  "fcmp", "fcmpe", "fcmeq", "fcmge", "fcmgt", "fcmlt", "fcmle", "facge", "facgt", "fcsel",
  "fcvt", "fcvtl", "fcvtl2", "fcvtn", "fcvtn2", "fcvtxn", "fcvtxn2",
  "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvtns", "fcvtnu",
  "fcvtps", "fcvtpu", "fcvtms", "fcvtmu", "fcvtas", "fcvtau",
  // ARMv8-A hardware CRC32 and Cryptographic extensions (`+crc32`, `+aes`, `+pmull`, `+sha1`, `+sha256`)
  "crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch", "crc32cw", "crc32cx",
  "aese", "aesd", "aesmc", "aesimc",
  "sha1c", "sha1p", "sha1m", "sha1h", "sha1su0", "sha1su1",
  "sha256h", "sha256h2", "sha256su0", "sha256su1",
];

const ARM64_CONDITIONS: readonly string[] = [
  "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

export function isMnemonicForArch(arch: ArchDescriptor, word: string): boolean {
  if (arch.id === "linux-aarch64") {
    if (ARM64_LINT_MNEMONICS.indexOf(word) >= 0) {
      return true;
    }
    if (word.startsWith("b.") && ARM64_CONDITIONS.indexOf(word.slice(2)) >= 0) {
      return true;
    }
    return false;
  }
  if (arch.id === "linux-x86_64") {
    if (X64_LINT_MNEMONICS.indexOf(word) >= 0) {
      return true;
    }
    const head = x64ConditionHead(word);
    if (head === null) {
      return false;
    }
    const family = head + "cc";
    if (X64_LINT_MNEMONICS.indexOf(family) < 0) {
      return false;
    }
    const condition = word.slice(head.length);
    for (const alias of X64_CONDITION_ALIASES) {
      if (alias.indexOf(condition) >= 0) {
        return true;
      }
    }
    return false;
  }
  return false;
}

export function sameMnemonicForArch(arch: ArchDescriptor, word: string, insn: DecodedInsn): boolean {
  const decoded = insn.opName.toLowerCase();
  if (word === decoded) {
    return true;
  }
  if (arch.id === "linux-x86_64") {
    const head = x64ConditionHead(word);
    if (head !== null) {
      const family = head + "cc";
      if (X64_CONDITION_FAMILIES.indexOf(family) < 0) {
        return false;
      }
      if (decoded !== family) {
        return false;
      }
      const condition = insn.condition;
      if (condition === null) {
        return true;
      }
      return x64SameCondition(word.slice(head.length), condition);
    }
    for (const alias of X64_MNEMONIC_ALIASES) {
      if (alias.indexOf(word) >= 0 && alias.indexOf(decoded) >= 0) {
        return true;
      }
    }
    for (const suffix of ["abs", "q", "d", "b", "w", "l"]) {
      if (decoded === word + suffix || word === decoded + suffix) {
        return true;
      }
    }
    return false;
  }
  return false;
}

export function statesPrefixForArch(arch: ArchDescriptor, word: string, insn: DecodedInsn): boolean {
  if (arch.id === "linux-x86_64") {
    return word === "lock" && insn.lockPrefix === true;
  }
  return false;
}

export function highByteTrapForArch(
  arch: ArchDescriptor,
  words: readonly string[],
  insn: DecodedInsn,
): { stated: string; actual: string } | null {
  if (arch.id === "linux-x86_64") {
    const statedBytes = x64ByteRegistersOf(words);
    const actualBytes = x64ByteRegistersOfInsn(insn);
    let highByte: { stated: string; actual: string } | null = null;
    for (const pair of X64_HIGH_BYTE_PAIRS) {
      const high = pair[0];
      const low = pair[1];
      if (statedBytes.indexOf(high) >= 0 && actualBytes.indexOf(low) >= 0) {
        highByte = { stated: high, actual: low };
      } else if (statedBytes.indexOf(low) >= 0 && actualBytes.indexOf(high) >= 0) {
        highByte = { stated: low, actual: high };
      }
    }
    return highByte;
  }
  return null;
}

export function shorterEncodingForArch(arch: ArchDescriptor, insn: DecodedInsn): string | null {
  if (arch.id === "linux-x86_64") {
    const hex = insn.bytesHex;
    if (hex.startsWith("e9 ") && insn.branchTarget !== null) {
      const displacement = insn.branchTarget - (insn.offset + insn.length);
      if (displacement >= -128 && displacement <= 127) {
        const sign = displacement < 0 ? "-" : "+";
        return (
          "jmp rel32 reaches its target with a displacement of " +
          sign +
          "0x" +
          Math.abs(displacement).toString(16) +
          "; the 2-byte rel8 form reaches the same target"
        );
      }
      return null;
    }
    if (hex.startsWith("48 b") && insn.length === 10) {
      const immediate = insn.immediate;
      if (immediate !== null && immediate >= 0 && immediate <= 0xffffffff) {
        return (
          "a 10-byte " +
          insn.opName +
          " writes " +
          String(immediate) +
          " in 8 immediate bytes; the 5-byte form writes the same value in 4, zero-extended"
        );
      }
    }
    return null;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Offset proposal relocation fields (`src/offset/propose.ts`)
// ---------------------------------------------------------------------------

const X64_LEGACY_PREFIXES: readonly number[] = [
  0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
];

export type RelocFieldPlace = {
  kind: string;
  offset: number;
  length: number;
  minDisp: number;
  maxDisp: number;
  overflowCode: string;
  /** Bit-field encoding for AArch64 4-byte PC-relative words (undefined for x86-64 byte fields). */
  arm64Format?: "imm26" | "imm19" | "imm14" | "adr21";
  /** Original 32-bit little-endian instruction word for AArch64 bit-field patching. */
  origWord?: number;
};

export type RelocFieldsResult =
  | { ok: true; fields: RelocFieldPlace[] }
  | { ok: false; message: string };

function x64OpcodeOffset(bytes: readonly number[], start: number): number {
  let pos = start;
  while (pos < bytes.length) {
    const byte = bytes[pos] as number;
    const prefix = X64_LEGACY_PREFIXES.indexOf(byte) >= 0 || (byte >= 0x40 && byte <= 0x4f);
    if (prefix === false) {
      break;
    }
    pos += 1;
  }
  return pos;
}

function x64DirectBranchField(bytes: readonly number[], insn: DecodedInsn, kind: string): RelocFieldPlace | null {
  const pos = x64OpcodeOffset(bytes, insn.offset);
  const op = bytes[pos];
  if (op === undefined) {
    return null;
  }
  if (op === 0xeb) {
    return { kind, offset: pos + 1, length: 1, minDisp: -128, maxDisp: 127, overflowCode: "rel8-overflow" };
  }
  if (op === 0xe9 || op === 0xe8) {
    return {
      kind,
      offset: pos + 1,
      length: 4,
      minDisp: -2147483648,
      maxDisp: 2147483647,
      overflowCode: "disp32-overflow",
    };
  }
  if (op >= 0x70 && op <= 0x7f) {
    return { kind, offset: pos + 1, length: 1, minDisp: -128, maxDisp: 127, overflowCode: "rel8-overflow" };
  }
  if (op === 0x0f) {
    const op2 = bytes[pos + 1];
    if (op2 !== undefined && op2 >= 0x80 && op2 <= 0x8f) {
      return {
        kind,
        offset: pos + 2,
        length: 4,
        minDisp: -2147483648,
        maxDisp: 2147483647,
        overflowCode: "disp32-overflow",
      };
    }
  }
  return null;
}

function x64RipRelativeField(bytes: readonly number[], insn: DecodedInsn): RelocFieldPlace | null {
  const pos = x64OpcodeOffset(bytes, insn.offset);
  const op = bytes[pos];
  const modrmPos = op === 0x0f ? pos + 2 : pos + 1;
  const modrm = bytes[modrmPos];
  if (modrm === undefined) {
    return null;
  }
  if ((modrm >> 6) !== 0 || (modrm & 7) !== 5) {
    return null;
  }
  return {
    kind: "rip-relative",
    offset: modrmPos + 1,
    length: 4,
    minDisp: -2147483648,
    maxDisp: 2147483647,
    overflowCode: "disp32-overflow",
  };
}

function readU32LE(bytes: readonly number[], offset: number): number {
  return (
    ((bytes[offset] as number) |
      ((bytes[offset + 1] as number) << 8) |
      ((bytes[offset + 2] as number) << 16) |
      ((bytes[offset + 3] as number) << 24)) >>>
    0
  );
}

function signExt(val: number, bits: number): number {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function arm64RelocatableFields(bytes: readonly number[], insn: DecodedInsn): RelocFieldsResult {
  if (insn.offset + 4 > bytes.length) {
    return {
      ok: false,
      message: "truncated AArch64 instruction at offset " + String(insn.offset),
    };
  }
  const word = readU32LE(bytes, insn.offset);
  // B / BL: imm26 * 4
  if ((word & 0x7c000000) === 0x14000000) {
    const isCall = (word >>> 31) !== 0;
    return {
      ok: true,
      fields: [{
        kind: insn.branchKind ?? (isCall ? "call" : "jmp"),
        offset: insn.offset,
        length: 4,
        minDisp: -134217728,
        maxDisp: 134217724,
        overflowCode: "disp32-overflow",
        arm64Format: "imm26",
        origWord: word,
      }],
    };
  }
  // B.<cond>: imm19 * 4
  if (((word & 0xff000010) >>> 0) === 0x54000000) {
    return {
      ok: true,
      fields: [{
        kind: insn.branchKind ?? "jcc",
        offset: insn.offset,
        length: 4,
        minDisp: -1048576,
        maxDisp: 1048572,
        overflowCode: "disp32-overflow",
        arm64Format: "imm19",
        origWord: word,
      }],
    };
  }
  // CBZ / CBNZ: imm19 * 4
  if ((word & 0x7e000000) === 0x34000000) {
    return {
      ok: true,
      fields: [{
        kind: insn.branchKind ?? "jcc",
        offset: insn.offset,
        length: 4,
        minDisp: -1048576,
        maxDisp: 1048572,
        overflowCode: "disp32-overflow",
        arm64Format: "imm19",
        origWord: word,
      }],
    };
  }
  // TBZ / TBNZ: imm14 * 4
  if ((word & 0x7e000000) === 0x36000000) {
    return {
      ok: true,
      fields: [{
        kind: insn.branchKind ?? "jcc",
        offset: insn.offset,
        length: 4,
        minDisp: -32768,
        maxDisp: 32764,
        overflowCode: "disp32-overflow",
        arm64Format: "imm14",
        origWord: word,
      }],
    };
  }
  // PC-relative literal load (LDR / LDRSW / PRFM literal): imm19 * 4
  if ((word & 0x3b000000) === 0x18000000) {
    return {
      ok: true,
      fields: [{
        kind: "pc-relative",
        offset: insn.offset,
        length: 4,
        minDisp: -1048576,
        maxDisp: 1048572,
        overflowCode: "disp32-overflow",
        arm64Format: "imm19",
        origWord: word,
      }],
    };
  }
  // ADR: signed 21-bit byte displacement
  if (((word & 0x9f000000) >>> 0) === 0x10000000) {
    return {
      ok: true,
      fields: [{
        kind: "pc-relative",
        offset: insn.offset,
        length: 4,
        minDisp: -1048576,
        maxDisp: 1048575,
        overflowCode: "disp32-overflow",
        arm64Format: "adr21",
        origWord: word,
      }],
    };
  }
  // ADRP: page-relative, depends on absolute page alignment outside the window.
  if (((word & 0x9f000000) >>> 0) === 0x90000000) {
    return {
      ok: false,
      message: "adrp at offset " + String(insn.offset) + " is page-relative and cannot be relocated in a window",
    };
  }
  return { ok: true, fields: [] };
}

function patchArm64Word(origWord: number, value: number, format: "imm26" | "imm19" | "imm14" | "adr21"): number {
  if (format === "imm26") {
    const imm = (value >> 2) & 0x03ffffff;
    return (((origWord & 0xfc000000) >>> 0) | imm) >>> 0;
  }
  if (format === "imm19") {
    const imm = (value >> 2) & 0x7ffff;
    return (((origWord & 0xff00001f) >>> 0) | (imm << 5)) >>> 0;
  }
  if (format === "imm14") {
    const imm = (value >> 2) & 0x3fff;
    return (((origWord & 0xfff8001f) >>> 0) | (imm << 5)) >>> 0;
  }
  // adr21
  const immlo = value & 3;
  const immhi = (value >> 2) & 0x7ffff;
  return (((origWord & 0x9f00001f) >>> 0) | (immlo << 29) | (immhi << 5)) >>> 0;
}

export function relocatableFieldsForArch(
  arch: ArchDescriptor,
  bytes: readonly number[],
  insn: DecodedInsn,
): RelocFieldsResult {
  if (arch.id === "linux-x86_64") {
    const fields: RelocFieldPlace[] = [];
    if (insn.branchTarget !== null && insn.branchKind !== null) {
      const place = x64DirectBranchField(bytes, insn, insn.branchKind);
      if (place === null) {
        return {
          ok: false,
          message: "cannot locate the displacement of " + insn.opName + " at offset " + String(insn.offset),
        };
      }
      fields.push(place);
    }
    for (const mem of insn.memAccess) {
      if (mem.ripRelative) {
        const place = x64RipRelativeField(bytes, insn);
        if (place === null) {
          return {
            ok: false,
            message: "cannot locate the RIP-relative displacement of " + insn.opName + " at offset " + String(insn.offset),
          };
        }
        fields.push(place);
      }
    }
    return { ok: true, fields };
  }
  if (arch.id === "linux-aarch64") {
    return arm64RelocatableFields(bytes, insn);
  }
  return { ok: false, message: "unsupported architecture: " + String(arch.id) };
}

export function readFieldDispForArch(
  arch: ArchDescriptor,
  bytes: readonly number[],
  place: RelocFieldPlace,
): number {
  if (arch.id === "linux-x86_64") {
    return readIntLE(bytes, place.offset, place.length);
  }
  if (arch.id === "linux-aarch64" && place.arm64Format !== undefined) {
    const word = readU32LE(bytes, place.offset);
    if (place.arm64Format === "imm26") return signExt(word & 0x03ffffff, 26) * 4;
    if (place.arm64Format === "imm19") return signExt((word >>> 5) & 0x7ffff, 19) * 4;
    if (place.arm64Format === "imm14") return signExt((word >>> 5) & 0x3fff, 14) * 4;
    const immlo = (word >>> 29) & 3;
    const immhi = (word >>> 5) & 0x7ffff;
    return signExt((immhi << 2) | immlo, 21);
  }
  return 0;
}

export function encodeFieldDispForArch(
  arch: ArchDescriptor,
  value: number,
  place: RelocFieldPlace,
): string {
  if (arch.id === "linux-x86_64") {
    const out: number[] = [];
    let rest = value < 0 ? value + Math.pow(2, place.length * 8) : value;
    for (let i = 0; i < place.length; i++) {
      out.push(rest % 256);
      rest = Math.floor(rest / 256);
    }
    return toHex(out);
  }
  if (arch.id === "linux-aarch64" && place.arm64Format !== undefined && place.origWord !== undefined) {
    const patched = patchArm64Word(place.origWord, value, place.arm64Format);
    return toHex([
      patched & 0xff,
      (patched >>> 8) & 0xff,
      (patched >>> 16) & 0xff,
      (patched >>> 24) & 0xff,
    ]);
  }
  return "";
}

export function writeFieldDispForArch(
  arch: ArchDescriptor,
  target: number[],
  offset: number,
  value: number,
  place: RelocFieldPlace,
): void {
  if (arch.id === "linux-x86_64") {
    let rest = value < 0 ? value + Math.pow(2, place.length * 8) : value;
    for (let i = 0; i < place.length; i++) {
      target[offset + i] = rest % 256;
      rest = Math.floor(rest / 256);
    }
    return;
  }
  if (arch.id === "linux-aarch64" && place.arm64Format !== undefined && place.origWord !== undefined) {
    const patched = patchArm64Word(place.origWord, value, place.arm64Format);
    target[offset] = patched & 0xff;
    target[offset + 1] = (patched >>> 8) & 0xff;
    target[offset + 2] = (patched >>> 16) & 0xff;
    target[offset + 3] = (patched >>> 24) & 0xff;
  }
}

// ---------------------------------------------------------------------------
// LSP hover operand rebasing (`src/lsp/handlers.ts`)
// ---------------------------------------------------------------------------

const X64_DIRECT_TRANSFERS: readonly string[] = [
  "jmp", "call",
  "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
  "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
];

function hexNum(value: number): string {
  return value < 0 ? "-0x" + (-value).toString(16) : "0x" + value.toString(16);
}

function targetOf(operands: string): number | null {
  const negative = operands.startsWith("-");
  const text = negative ? operands.slice(1) : operands;
  if (/^0x[0-9a-f]+$/.test(text) === false) {
    return null;
  }
  const value = parseInt(text.slice(2), 16);
  return negative ? -value : value;
}

export function rebaseOperandsForArch(
  arch: ArchDescriptor,
  mnemonic: string,
  operands: string,
  base: number,
): string {
  if (base === 0) {
    return operands;
  }
  if (arch.id === "linux-x86_64") {
    if (X64_DIRECT_TRANSFERS.indexOf(mnemonic) < 0) {
      return operands;
    }
    const target = targetOf(operands);
    if (target === null) {
      return operands;
    }
    return hexNum(target + base);
  }
  if (arch.id === "linux-aarch64") {
    if (mnemonic === "b" || mnemonic === "bl" || mnemonic.startsWith("b.")) {
      const target = targetOf(operands);
      return target === null ? operands : hexNum(target + base);
    }
    if (mnemonic === "cbz" || mnemonic === "cbnz" || mnemonic === "tbz" || mnemonic === "tbnz") {
      const sep = operands.lastIndexOf(", ");
      if (sep < 0) {
        return operands;
      }
      const target = targetOf(operands.slice(sep + 2));
      if (target === null) {
        return operands;
      }
      return operands.slice(0, sep + 2) + hexNum(target + base);
    }
  }
  return operands;
}
