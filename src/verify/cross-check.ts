/**
 * The decoder cross-check: two decoders, one verdict.
 *
 * `decode-x64.ts` is one opinion. `oracle-x64.ts` is a second, separately written one.
 * The verifier accepts a leaf only when both agree on every instruction start offset,
 * instruction length, opcode class, and the registers an instruction names. A
 * disagreement, or a byte the second decoder cannot account for, is a rejection. It is
 * never downgraded to a warning.
 *
 * Both decoders run in process: checking a leaf starts no program and writes no file.
 */
import { X86_64_ARCH, archNormalizeReg } from "../arch/descriptor.ts";
import type { DecodedInsn, OracleInsn } from "../arch/insn.ts";
import { sliceHex } from "./bytes.ts";
import { deriveX64FormKeyFromDecoded, deriveX64FormKeyFromOracle } from "./isa-policy.ts";
import { ORACLE_NAME, decodeOneWithOracle, decodeWithOracle } from "./oracle-x64.ts";

export type { OracleInsn };

export type Disagreement = {
  offset: number;
  field: "count" | "offset" | "length" | "class" | "operands" | "formKey" | "branchTarget";
  ours: string | number;
  oracle: string | number;
};

export type CrossCheckResult =
  | { ok: true; oracle: string; checked: number }
  | { ok: false; code: string; message: string; disagreements: Disagreement[] };

const CLASS_MNEMONICS: { opClass: string; prefixes: string[] }[] = [
  { opClass: "mov", prefixes: ["mov", "movabs"] },
  { opClass: "movzx", prefixes: ["movzx"] },
  { opClass: "movsx", prefixes: ["movsx", "movsxd"] },
  { opClass: "lea", prefixes: ["lea"] },
  { opClass: "alu", prefixes: ["add", "sub", "and", "or", "xor"] },
  { opClass: "adc", prefixes: ["adc"] },
  { opClass: "sbb", prefixes: ["sbb"] },
  { opClass: "adx", prefixes: ["adcx", "adox"] },
  { opClass: "cmp", prefixes: ["cmp"] },
  { opClass: "test", prefixes: ["test"] },
  { opClass: "imul", prefixes: ["imul"] },
  { opClass: "mul", prefixes: ["mul"] },
  { opClass: "div", prefixes: ["div"] },
  { opClass: "idiv", prefixes: ["idiv"] },
  { opClass: "incdec", prefixes: ["inc", "dec"] },
  { opClass: "unary", prefixes: ["not", "neg"] },
  { opClass: "shift", prefixes: ["shl", "sal", "shr", "sar"] },
  { opClass: "setcc", prefixes: ["set"] },
  { opClass: "cmovcc", prefixes: ["cmov"] },
  { opClass: "jmp", prefixes: ["jmp"] },
  { opClass: "jcc", prefixes: ["j"] },
  { opClass: "call", prefixes: ["call"] },
  { opClass: "push", prefixes: ["push"] },
  { opClass: "pop", prefixes: ["pop"] },
  { opClass: "ret", prefixes: ["ret"] },
  { opClass: "nop", prefixes: ["nop"] },
  { opClass: "xchg", prefixes: ["xchg"] },
  { opClass: "cdq", prefixes: ["cdq", "cqo", "cwd"] },
  { opClass: "cbw", prefixes: ["cbw", "cwde", "cdqe"] },
  { opClass: "leave", prefixes: ["leave"] },
  { opClass: "syscall", prefixes: ["syscall"] },
  {
    opClass: "sse_mov",
    prefixes: [
      "movaps", "movups", "movapd", "movupd", "movss", "movsd",
      "movlps", "movhps", "movlpd", "movhpd", "movhlps", "movlhps",
      "movmskps", "movdqa", "movdqu", "movd", "movq", "lddqu",
    ],
  },
  {
    opClass: "sse_arith",
    prefixes: [
      "addps", "addss", "addsd", "subps", "subss", "subsd", "mulps", "mulss", "mulsd", "divps", "divss", "divsd",
      "sqrtps", "sqrtss", "sqrtsd", "rsqrtps", "rsqrtss", "rcpps", "rcpss",
      "minps", "minss", "minsd", "maxps", "maxss", "maxsd",
      "paddusb", "paddusw", "paddsb", "paddsw", "paddb", "paddw", "paddd", "paddq",
      "psubusb", "psubusw", "psubsb", "psubsw", "psubb", "psubw", "psubd", "psubq",
      "pminub", "pmaxub", "pminsw", "pmaxsw", "pmullw", "pmuludq", "psadbw",
      "pavgb", "pavgw", "pmulhuw", "pmulhw", "pmaddwd",
      "phaddw", "phaddd", "pmaddubsw", "pmulhrsw", "phsubw", "phsubd", "psignb", "psignw", "psignd",
      "pabsb", "pabsw", "pabsd",
      "pminsb", "pminsd", "pminuw", "pminud", "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud", "pmulld", "phminposuw",
    ],
  },
  {
    opClass: "sse_bitwise",
    prefixes: ["andps", "andnps", "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd", "pandn", "pand", "por", "pxor"],
  },
  {
    opClass: "sse_cmp",
    prefixes: ["comiss", "ucomiss", "comisd", "ucomisd", "cmpps", "cmpss", "cmpsd", "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq", "ptest"],
  },
  {
    opClass: "sse_shuffle",
    prefixes: [
      "shufps", "unpcklps", "unpckhps",
      "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd", "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
      "pshufd", "pshuflw", "pshufhw", "pshufb",
      "movddup", "movsldup", "movshdup", "palignr", "pblendw", "pblendvb",
      "pextrb", "pextrw", "pextrd", "pextrq", "pinsrb", "pinsrw", "pinsrd", "pinsrq",
    ],
  },
  {
    opClass: "sse_shift",
    prefixes: ["pslldq", "psrldq", "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad"],
  },
  { opClass: "sse_bitmask", prefixes: ["pmovmskb"] },
  {
    opClass: "sse_cvt",
    prefixes: [
      "cvtsi2ss", "cvttss2si", "cvtss2si", "cvtdq2ps", "cvtps2dq", "cvttps2dq",
      "cvtsi2sd", "cvttsd2si", "cvtsd2si", "cvtsd2ss", "cvtss2sd",
      "cvtps2pd", "cvtdq2pd", "cvtpd2dq", "cvttpd2dq",
      "roundps", "roundpd", "roundss", "roundsd",
      "pmovsxbw", "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq",
      "pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwd", "pmovzxwq", "pmovzxdq",
    ],
  },
  { opClass: "sse_pack", prefixes: ["packsswb", "packssdw", "packuswb", "packusdw"] },
  {
    opClass: "crypto",
    prefixes: [
      "aesenclast", "aesenc", "aesdeclast", "aesdec", "aesimc", "aeskeygenassist",
      "vaesenclast", "vaesenc", "vaesdeclast", "vaesdec", "vaesimc", "vaeskeygenassist",
      "pclmulqdq", "vpclmulqdq",
      "sha1rnds4", "sha1nexte", "sha1msg1", "sha1msg2",
      "sha256rnds2", "sha256msg1", "sha256msg2",
    ],
  },
  { opClass: "crc32", prefixes: ["crc32"] },
  { opClass: "rotate", prefixes: ["rol", "ror", "rcl", "rcr"] },
  { opClass: "bitscan", prefixes: ["bsf", "bsr", "tzcnt", "lzcnt"] },
  { opClass: "popcnt", prefixes: ["popcnt"] },
  { opClass: "bittest", prefixes: ["bt", "bts", "btr", "btc"] },
  { opClass: "bswap", prefixes: ["bswap"] },
  { opClass: "flags", prefixes: ["clc", "stc", "cld", "std", "cmc", "pushf", "popf"] },
  { opClass: "string", prefixes: ["movs", "cmps", "stos", "lods", "scas"] },
  { opClass: "pause", prefixes: ["pause"] },
  { opClass: "barrier", prefixes: ["lfence", "sfence", "mfence"] },
  { opClass: "cet_endbr", prefixes: ["endbr64"] },
  { opClass: "cpuid", prefixes: ["cpuid"] },
  { opClass: "xgetbv", prefixes: ["xgetbv"] },
  { opClass: "xadd", prefixes: ["xadd"] },
  { opClass: "cmpxchg", prefixes: ["cmpxchg"] },
  { opClass: "avx_bitwise", prefixes: ["vpandn", "vpand", "vpor", "vpxor"] },
  { opClass: "avx_cmp", prefixes: ["vpcmpeqb", "vpcmpeqw", "vpcmpeqd", "vpcmpeqq", "vpcmpgtb", "vpcmpgtw", "vpcmpgtd", "vpcmpgtq", "vptest"] },
  {
    opClass: "avx_shuffle",
    prefixes: [
      "vpshufb", "vpshufd", "vpshuflw", "vpshufhw", "vpalignr",
      "vpunpcklbw", "vpunpckhbw", "vpunpcklwd", "vpunpckhwd",
      "vpunpckldq", "vpunpckhdq", "vpunpcklqdq", "vpunpckhqdq",
      "vpacksswb", "vpackuswb", "vpackssdw", "vpackusdw",
      "vpermq", "vpermd", "vpermps", "vperm2i128", "vinserti128",
      "vpblendw", "vpblendvb",
      "vpinsrd", "vpinsrq",
    ],
  },
  {
    opClass: "avx_arith",
    prefixes: [
      "vpaddb", "vpaddw", "vpaddd", "vpaddq",
      "vpsubb", "vpsubw", "vpsubd", "vpsubq",
      "vpaddusb", "vpaddusw", "vpsubusb", "vpsubusw",
      "vpaddsb", "vpaddsw", "vpsubsb", "vpsubsw",
      "vpminub", "vpminuw", "vpminud", "vpminsb", "vpminsw", "vpminsd",
      "vpmaxub", "vpmaxuw", "vpmaxud", "vpmaxsb", "vpmaxsw", "vpmaxsd",
      "vpmullw", "vpmulld", "vpmuludq", "vpmaddwd", "vpsadbw", "vpmaddubsw", "vphminposuw",
      "vpavgb", "vpavgw", "vpmulhuw", "vpmulhw", "vpmulhrsw",
      "vpabsb", "vpabsw", "vpabsd",
    ],
  },
  {
    opClass: "avx_cvt",
    prefixes: [
      "vpmovsxbw", "vpmovsxbd", "vpmovsxbq", "vpmovsxwd", "vpmovsxwq", "vpmovsxdq",
      "vpmovzxbw", "vpmovzxbd", "vpmovzxbq", "vpmovzxwd", "vpmovzxwq", "vpmovzxdq",
      "vcvtph2ps", "vcvtps2ph",
    ],
  },
  {
    opClass: "avx_shift",
    prefixes: [
      "vpsllw", "vpslld", "vpsllq",
      "vpsrlw", "vpsrld", "vpsrlq",
      "vpsraw", "vpsrad",
      "vpslldq", "vpsrldq",
      "vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd",
    ],
  },
  { opClass: "avx_bitmask", prefixes: ["vpmovmskb", "vmovmskps", "vmovmskpd"] },
  { opClass: "avx_mov", prefixes: ["vmovdqa", "vmovdqu", "vmovd", "vmovq"] },
  {
    opClass: "avx_fp",
    prefixes: [
      "vmovups", "vmovupd", "vmovaps", "vmovapd", "vmovss", "vmovsd",
      "vmovlps", "vmovlpd", "vmovhps", "vmovhpd", "vmovhlps", "vmovlhps",
      "vmovsldup", "vmovshdup", "vmovddup",
      "vandps", "vandpd", "vandnps", "vandnpd", "vorps", "vorpd", "vxorps", "vxorpd",
      "vaddps", "vaddpd", "vaddss", "vaddsd", "vsubps", "vsubpd", "vsubss", "vsubsd",
      "vmulps", "vmulpd", "vmulss", "vmulsd", "vdivps", "vdivpd", "vdivss", "vdivsd",
      "vminps", "vminpd", "vminss", "vminsd", "vmaxps", "vmaxpd", "vmaxss", "vmaxsd",
      "vsqrtps", "vsqrtpd", "vsqrtss", "vsqrtsd",
      "vcomiss", "vcomisd", "vucomiss", "vucomisd",
      "vcmpps", "vcmppd", "vcmpss", "vcmpsd",
      "vcvtsi2ss", "vcvtsi2sd", "vcvttss2si", "vcvttsd2si", "vcvtss2si", "vcvtsd2si",
      "vcvtss2sd", "vcvtsd2ss", "vcvtps2pd", "vcvtpd2ps",
      "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq", "vcvtdq2pd", "vcvtpd2dq", "vcvttpd2dq",
      "vunpcklps", "vunpcklpd", "vunpckhps", "vunpckhpd",
      "vshufps", "vshufpd", "vblendps", "vblendpd", "vblendvps", "vblendvpd", "vpblendd",
      "vroundps", "vroundpd", "vroundss", "vroundsd",
      "vbroadcastss", "vbroadcastsd", "vbroadcastf128",
      "vpermilps", "vpermilpd", "vperm2f128", "vpermpd",
      "vinsertf128", "vextractf128",
    ],
  },
  {
    opClass: "avx_fma",
    prefixes: [
      "vfmadd132", "vfmadd213", "vfmadd231",
      "vfmsub132", "vfmsub213", "vfmsub231",
      "vfnmadd132", "vfnmadd213", "vfnmadd231",
      "vfnmsub132", "vfnmsub213", "vfnmsub231",
    ],
  },
  { opClass: "shift_double", prefixes: ["shld", "shrd"] },
  {
    opClass: "sse_fp",
    prefixes: [
      "addpd", "mulpd", "subpd", "divpd", "minpd", "maxpd", "sqrtpd",
      "cvtpd2ps", "cmppd", "shufpd", "unpcklpd", "unpckhpd", "movmskpd",
    ],
  },
  { opClass: "avx_broadcast", prefixes: ["vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq", "vbroadcasti128"] },
  { opClass: "avx_extract", prefixes: ["vextracti128", "vpextrd", "vpextrq"] },
  { opClass: "avx_vzero", prefixes: ["vzeroupper"] },
  { opClass: "bmi", prefixes: ["andn", "bzhi", "bextr", "blsr", "blsmsk", "blsi", "shlx", "shrx", "sarx", "mulx", "rorx", "pdep", "pext"] },
  { opClass: "kmask", prefixes: ["kmov", "kortest", "kor", "kandn", "kand", "kxnor", "kxor", "knot", "kshiftl", "kshiftr"] },
  {
    opClass: "evex_bitwise",
    prefixes: [
      "vpandnd", "vpandnq", "vpandd", "vpandq", "vpord", "vporq", "vpxord", "vpxorq",
      "vpternlogd", "vpternlogq",
    ],
  },
  {
    opClass: "evex_arith",
    prefixes: [
      "vpaddsb", "vpaddsw", "vpaddusb", "vpaddusw", "vpaddb", "vpaddw", "vpaddd", "vpaddq",
      "vpsubsb", "vpsubsw", "vpsubusb", "vpsubusw", "vpsubb", "vpsubw", "vpsubd", "vpsubq",
      "vpminub", "vpminuw", "vpminud", "vpminuq", "vpminsb", "vpminsw", "vpminsd", "vpminsq",
      "vpmaxub", "vpmaxuw", "vpmaxud", "vpmaxuq", "vpmaxsb", "vpmaxsw", "vpmaxsd", "vpmaxsq",
      "vpabsb", "vpabsw", "vpabsd", "vpabsq",
      "vpmullw", "vpmulld", "vpmullq", "vpmuludq", "vpmuldq",
      "vpmaddwd", "vpmaddubsw", "vpsadbw", "vpavgb", "vpavgw",
      "vpdpbusd",
      "vpopcntb", "vpopcntw", "vpopcntd", "vpopcntq",
    ],
  },
  {
    opClass: "evex_fp_arith",
    prefixes: [
      "vandnps", "vandnpd", "vandps", "vandpd", "vorps", "vorpd", "vxorps", "vxorpd",
      "vaddps", "vaddpd", "vsubps", "vsubpd", "vmulps", "vmulpd", "vdivps", "vdivpd",
      "vminps", "vminpd", "vmaxps", "vmaxpd", "vsqrtps", "vsqrtpd",
      "vfmadd132ps", "vfmadd132pd", "vfmadd213ps", "vfmadd213pd", "vfmadd231ps", "vfmadd231pd",
      "vfmsub132ps", "vfmsub132pd", "vfmsub213ps", "vfmsub213pd", "vfmsub231ps", "vfmsub231pd",
      "vfnmadd132ps", "vfnmadd132pd", "vfnmadd213ps", "vfnmadd213pd", "vfnmadd231ps", "vfnmadd231pd",
      "vfnmsub132ps", "vfnmsub132pd", "vfnmsub213ps", "vfnmsub213pd", "vfnmsub231ps", "vfnmsub231pd",
    ],
  },
  {
    opClass: "evex_cvt",
    prefixes: ["vcvtph2ps", "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq", "vcvtudq2ps", "vcvtps2udq", "vcvttps2udq"],
  },
  {
    opClass: "evex_shift",
    prefixes: [
      "vpsrlw", "vpsraw", "vpsllw",
      "vprord", "vprold", "vpsrld", "vpsrad", "vpslld",
      "vprorq", "vprolq", "vpsraq", "vpsrlq", "vpsllq",
      "vpsrldq", "vpslldq",
      "vpsrlvw", "vpsravw", "vpsllvw",
      "vpsrlvd", "vpsrlvq", "vpsravd", "vpsravq", "vpsllvd", "vpsllvq",
      "vprorvd", "vprorvq", "vprolvd", "vprolvq",
    ],
  },
  {
    opClass: "evex_shuffle",
    prefixes: [
      "vpshufb", "vpshufd", "vpshuflw", "vpshufhw",
      "vpalignr", "valignd", "valignq",
      "vpblendmb", "vpblendmw", "vpblendmd", "vpblendmq", "vblendmps", "vblendmpd",
      "vshufps", "vshufpd",
      "vpunpcklbw", "vpunpckhbw", "vpunpcklwd", "vpunpckhwd",
      "vpunpckldq", "vpunpckhdq", "vpunpcklqdq", "vpunpckhqdq",
      "vunpcklps", "vunpckhps", "vunpcklpd", "vunpckhpd",
      "vpermi2b", "vpermi2w", "vpermi2d", "vpermi2q", "vpermi2ps", "vpermi2pd",
      "vpermt2b", "vpermt2w", "vpermt2d", "vpermt2q", "vpermt2ps", "vpermt2pd",
      "vpermb", "vpermw", "vpermd", "vpermq", "vpermps", "vpermpd",
    ],
  },
  {
    opClass: "evex_broadcast",
    prefixes: [
      "vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq",
      "vbroadcastss", "vbroadcastsd", "vbroadcasti32x4", "vbroadcastf32x4",
    ],
  },
  {
    opClass: "evex_mov",
    prefixes: [
      "vmovdqu8", "vmovdqu16", "vmovdqu32", "vmovdqu64",
      "vmovdqa32", "vmovdqa64",
      "vmovups", "vmovupd", "vmovaps", "vmovapd",
      "vpcompressd", "vpcompressq", "vpexpandd", "vpexpandq",
      "vcompressps", "vcompresspd", "vexpandps", "vexpandpd",
      "vpmovzxwd",
    ],
  },
  {
    opClass: "evex_cmp",
    prefixes: [
      "vpcmpb", "vpcmpub", "vpcmpw", "vpcmpuw", "vpcmpd", "vpcmpud", "vpcmpq", "vpcmpuq",
      "vpcmpeqb", "vpcmpequb", "vpcmpeqw", "vpcmpeqd", "vpcmpeqq",
      "vpcmpgtb", "vpcmpgtub", "vpcmpgtw", "vpcmpgtd", "vpcmpgtq",
      "vpcmpltb", "vpcmpltub", "vpcmpleb", "vpcmpleub", "vpcmpneqb", "vpcmpnequb",
      "vpcmpnltb", "vpcmpnltub", "vpcmpnleb", "vpcmpnleub", "vpcmpfalseb", "vpcmptrueb",
      "vptestmb", "vptestmw", "vptestmd", "vptestmq",
      "vptestnmb", "vptestnmw", "vptestnmd", "vptestnmq",
      "vcmpps", "vcmppd",
      "vpshufbitqmb",
    ],
  },
  { opClass: "evex_movmask", prefixes: ["vpmovb2m", "vpmovw2m", "vpmovd2m", "vpmovq2m"] },
  { opClass: "evex_gather", prefixes: ["vpgatherdd"] },
];

const CLASS_OF_ORACLE_MEMO: Map<string, string> = new Map();
const MAX_MNEMONIC_MEMO_ENTRIES = 4096;

function hexStartsWithEvex(bytesHex: string): boolean {
  const parts = bytesHex.trim().toLowerCase().split(" ");
  for (let i = 0; i < parts.length; i++) {
    const tok = parts[i] as string;
    if (
      tok.length === 0 ||
      tok === "64" ||
      tok === "65" ||
      tok === "67" ||
      tok === "26" ||
      tok === "2e" ||
      tok === "36" ||
      tok === "3e"
    ) {
      continue;
    }
    return tok === "62";
  }
  return false;
}

/**
 * Classifies an x86-64 oracle instruction purely from the oracle's own output
 * `(mnemonic, operands, bytesHex)` without conditioning on our primary decoder's `opClass`.
 * Fails closed (`""`) on empty/blank mnemonics.
 */
export function classifyOracleX64Mnemonic(
  mnemonic: string,
  operands: string = "",
  bytesHex: string = "",
): string {
  const lower = mnemonic.trim().toLowerCase();
  if (lower.length === 0) {
    return "";
  }
  const opsLower = operands.toLowerCase();
  const isEvex =
    hexStartsWithEvex(bytesHex) ||
    opsLower.includes("zmm") ||
    opsLower.includes("{k") ||
    opsLower.includes("{z}");
  const hasXmm = opsLower.includes("xmm");
  const cacheKey = `${lower}|${isEvex ? "E" : "V"}|${hasXmm ? "X" : "S"}`;
  const cached = CLASS_OF_ORACLE_MEMO.get(cacheKey);
  if (cached !== undefined) {
    return cached;
  }

  let bestClass = lower;
  let bestLength = 0;
  for (const entry of CLASS_MNEMONICS) {
    if (entry.opClass.startsWith("avx_") && isEvex) {
      continue;
    }
    if (entry.opClass.startsWith("evex_") && !isEvex) {
      continue;
    }
    if (entry.opClass === "string" && hasXmm) {
      continue;
    }
    if (entry.opClass.startsWith("sse_") && !hasXmm && (lower === "movsd" || lower === "cmpsd" || lower === "movsb" || lower === "movsw" || lower === "movsq")) {
      continue;
    }
    for (const prefix of entry.prefixes) {
      if (lower.startsWith(prefix) && prefix.length > bestLength) {
        bestClass = entry.opClass;
        bestLength = prefix.length;
      }
    }
  }
  if (CLASS_OF_ORACLE_MEMO.size < MAX_MNEMONIC_MEMO_ENTRIES) {
    CLASS_OF_ORACLE_MEMO.set(cacheKey, bestClass);
  }
  return bestClass;
}

export function classOfMnemonic(mnemonic: string, opClass: string): string {
  const lower = mnemonic.trim().toLowerCase();
  if (lower.length === 0) {
    return "";
  }
  const isEvex = opClass.startsWith("evex_");
  const hasXmm = opClass.startsWith("sse_");
  return classifyOracleX64Mnemonic(lower, hasXmm ? "xmm0" : "", isEvex ? "62" : "");
}

type RegSpelling = { name: string; canonical: string; byte: boolean };

/** Every register name the profile can print, mapped to its identity and byte-ness. */
const REG_SPELLINGS: Map<string, RegSpelling> = registerSpellings();

function registerSpellings(): Map<string, RegSpelling> {
  const out = new Map<string, RegSpelling>();
  const addAll = (names: readonly string[], byte: boolean): void => {
    for (const name of names) {
      out.set(name, { name, canonical: archNormalizeReg(X86_64_ARCH, name), byte });
    }
  };
  addAll(X86_64_ARCH.gpr64, false);
  addAll(X86_64_ARCH.gpr32, false);
  addAll(X86_64_ARCH.gpr16, false);
  addAll(X86_64_ARCH.gpr8NoRex, true);
  addAll(X86_64_ARCH.gpr8, true);
  addAll(X86_64_ARCH.vectorRegs, false);
  addAll(X86_64_ARCH.vectorRegsExt, false);
  addAll(X86_64_ARCH.vectorRegs256, false);
  addAll(X86_64_ARCH.vectorRegs512, false);
  addAll(X86_64_ARCH.maskRegs, false);
  return out;
}

/** The register names an oracle's operand text mentions, by spelling, without repeats. */
function oracleRegisters(operands: string): RegSpelling[] {
  const out: RegSpelling[] = [];
  const words = operands.match(/[A-Za-z][A-Za-z0-9]*/g) ?? [];
  for (const word of words) {
    const spelling = REG_SPELLINGS.get(word.toLowerCase());
    if (spelling !== undefined) {
      pushSpelling(out, spelling);
    }
  }
  return out;
}

function pushSpelling(list: RegSpelling[], spelling: RegSpelling): void {
  for (let i = 0; i < list.length; i++) {
    if ((list[i] as RegSpelling).name === spelling.name) {
      return;
    }
  }
  list.push(spelling);
}

/**
 * The explicit registers the decoder names for an instruction, spelled as it found them.
 * A high-byte operand keeps its own name here so `al` and `ah` reach the oracle as
 * different operands.
 *
 * Implicit-operand conventions (matching Intel SDM / LLVM MC Intel syntax as printed by
 * `oracle-x64.ts`):
 * - Stack instructions (`push`/`pop`/`pushfq`/`popfq`/`leave`) omit their implicit `rsp`
 *   stack access (retaining explicit memory operands on `push [mem]` / `pop [mem]` and
 *   the pushed register in `readsRegs` on `push reg`).
 * - Fixed implicit registers on `syscall`, `cdq`/`cqo`/`cwd`/`cbw`/`cwde`/`cdqe`, `cpuid`,
 *   `xgetbv`, one-operand `mul`/`imul`/`div`/`idiv`, `cmpxchg`, `cmpxchg16b`, `sha256rnds2` (`xmm0`), and
 *   `string` ops live only in `readsRegs`/`writesRegs` and are not printed by the oracle.
 * - Variable `cl`-counted shifts/rotates (`shiftCountKind === "reg"`), BMI/VEX control
 *   registers (`ctrlReg`), and EVEX opmasks (`evexMask` 1..7) ARE printed by the oracle
 *   and are included here so both sides must agree on them.
 */
function decodedOperandRegisters(insn: DecodedInsn): string[] {
  const names: string[] = [];
  if (insn.dstReg !== null) {
    names.push(insn.dstReg);
  }
  if (insn.srcReg !== null) {
    names.push(insn.srcReg);
  }
  if (insn.srcReg2 !== null) {
    names.push(insn.srcReg2);
  }
  if (insn.ctrlReg !== undefined && insn.ctrlReg !== null) {
    names.push(insn.ctrlReg);
  }
  if (insn.shiftCountKind === "reg") {
    names.push("cl");
  }
  if (insn.evexMask !== undefined && insn.evexMask >= 1 && insn.evexMask <= 7) {
    names.push("k" + String(insn.evexMask));
  }
  if (insn.opName !== "push" && insn.opName !== "pop" && insn.opName !== "pushfq" && insn.opName !== "popfq" && insn.opName !== "leave") {
    for (const access of insn.memAccess) {
      if (access.base !== null) {
        names.push(access.base);
      }
      if (access.index !== null) {
        names.push(access.index);
      }
    }
  } else if ((insn.opName === "push" || insn.opName === "pop") && insn.memAccess.length > 1) {
    const explicit = insn.memAccess[0]!;
    if (explicit.base !== null) names.push(explicit.base);
    if (explicit.index !== null) names.push(explicit.index);
  }
  if (insn.opName === "push" && insn.memAccess.length <= 1) {
    for (const reg of insn.readsRegs) {
      names.push(reg);
    }
  }
  return names;
}

type ByteHalves = { canonical: string; names: string[] };

/** The byte-half names a set of spellings uses, grouped by the register they belong to. */
function byteHalves(spellings: readonly RegSpelling[]): ByteHalves[] {
  const out: ByteHalves[] = [];
  for (let i = 0; i < spellings.length; i++) {
    const spelling = spellings[i] as RegSpelling;
    if (!spelling.byte) {
      continue;
    }
    let entry: ByteHalves | null = null;
    for (let j = 0; j < out.length; j++) {
      const candidate = out[j] as ByteHalves;
      if (candidate.canonical === spelling.canonical) {
        entry = candidate;
      }
    }
    if (entry === null) {
      entry = { canonical: spelling.canonical, names: [] };
      out.push(entry);
    }
    if (entry.names.indexOf(spelling.name) < 0) {
      entry.names.push(spelling.name);
    }
  }
  return out;
}

function canonicalNames(spellings: readonly RegSpelling[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < spellings.length; i++) {
    const canonical = (spellings[i] as RegSpelling).canonical;
    if (out.indexOf(canonical) < 0) {
      out.push(canonical);
    }
  }
  return out;
}

function namesText(names: readonly string[]): string {
  const sorted = names.slice().sort();
  let text = "";
  for (let i = 0; i < sorted.length; i++) {
    text = i === 0 ? (sorted[i] as string) : text + "," + (sorted[i] as string);
  }
  return text;
}

/**
 * Compares the explicit registers the two decoders name: bidirectional canonical set
 * equality (matching `compareArm64OperandRegisters`), plus bidirectional byte-half
 * equality so `cmp al,0` vs `cmp ah,0` or a dropped/extra operand in either decoder is
 * always caught fail-closed.
 */
export function compareOperandRegisters(mine: DecodedInsn, operands: string): string | null {
  const theirs = oracleRegisters(operands);
  const ours: RegSpelling[] = [];
  for (const name of decodedOperandRegisters(mine)) {
    const spelling = REG_SPELLINGS.get(name.toLowerCase());
    if (spelling !== undefined) {
      pushSpelling(ours, spelling);
    }
  }
  const ourCanonical = canonicalNames(ours);
  const theirCanonical = canonicalNames(theirs);
  const missing: string[] = [];
  for (let i = 0; i < ours.length; i++) {
    const spelling = ours[i] as RegSpelling;
    if (theirCanonical.indexOf(spelling.canonical) < 0 && missing.indexOf(spelling.name) < 0) {
      missing.push(spelling.name);
    }
  }
  if (missing.length > 0) {
    return `ours names ${namesText(missing)}, the oracle's operands (${operands}) do not`;
  }
  const extra: string[] = [];
  for (let i = 0; i < theirs.length; i++) {
    const spelling = theirs[i] as RegSpelling;
    if (ourCanonical.indexOf(spelling.canonical) < 0 && extra.indexOf(spelling.name) < 0) {
      extra.push(spelling.name);
    }
  }
  if (extra.length > 0) {
    return `the oracle's operands (${operands}) name ${namesText(extra)}, ours do not`;
  }
  const ourBytes = byteHalves(ours);
  const theirBytes = byteHalves(theirs);
  for (let i = 0; i < ourBytes.length; i++) {
    const oursHere = ourBytes[i] as ByteHalves;
    let matched: ByteHalves | null = null;
    for (let j = 0; j < theirBytes.length; j++) {
      const theirsHere = theirBytes[j] as ByteHalves;
      if (theirsHere.canonical === oursHere.canonical) {
        matched = theirsHere;
        break;
      }
    }
    const oursText = namesText(oursHere.names);
    if (matched === null) {
      return `we name byte register ${oursText} of ${oursHere.canonical}, the oracle does not`;
    }
    const theirText = namesText(matched.names);
    if (oursText !== theirText) {
      return `we name ${oursText} of ${oursHere.canonical}, the oracle names ${theirText}`;
    }
  }
  for (let j = 0; j < theirBytes.length; j++) {
    const theirsHere = theirBytes[j] as ByteHalves;
    let found = false;
    for (let i = 0; i < ourBytes.length; i++) {
      if ((ourBytes[i] as ByteHalves).canonical === theirsHere.canonical) {
        found = true;
        break;
      }
    }
    if (!found) {
      return `the oracle names byte register ${namesText(theirsHere.names)} of ${theirsHere.canonical}, ours does not`;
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

export function compareWithOracle(ours: readonly DecodedInsn[], oracle: readonly OracleInsn[]): Disagreement[] {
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
    const expectedClass =
      mine.opClass === "jmp_indirect"
        ? "jmp"
        : mine.opClass === "call_indirect"
          ? "call"
          : mine.opClass === "nop_66"
            ? "nop"
            : mine.opClass;
    const theirClass = classifyOracleX64Mnemonic(theirs.mnemonic, theirs.operands, theirs.bytesHex);
    if (theirClass !== expectedClass) {
      out.push({
        offset: mine.offset,
        field: "class",
        ours: mine.opClass,
        oracle: `${theirClass} (${theirs.mnemonic})`,
      });
      continue;
    }
    const operandProblem = compareOperandRegisters(mine, theirs.operands);
    if (operandProblem !== null) {
      out.push({
        offset: mine.offset,
        field: "operands",
        ours: decodedOperandRegisters(mine).join(","),
        oracle: `${operandProblem}; oracle operands: ${theirs.operands}`,
      });
      continue;
    }
    const ourZeroing = mine.evexZeroing === true;
    const theirZeroing = theirs.operands.indexOf("{z}") >= 0;
    if (ourZeroing !== theirZeroing) {
      out.push({
        offset: mine.offset,
        field: "operands",
        ours: ourZeroing ? "{z}" : "merging",
        oracle: theirZeroing ? "{z}" : "merging",
      });
      continue;
    }
    const ourBroadcast = mine.evexBroadcast === true;
    const theirBroadcast = /\{1to(?:2|4|8|16)\}/.test(theirs.operands);
    if (ourBroadcast !== theirBroadcast) {
      out.push({
        offset: mine.offset,
        field: "operands",
        ours: ourBroadcast ? "{1toN}" : "unbroadcast",
        oracle: theirBroadcast ? "{1toN}" : "unbroadcast",
      });
      continue;
    }
    const ourFormKey = mine.formKey ?? deriveX64FormKeyFromDecoded(mine);
    const theirFormKey = deriveX64FormKeyFromOracle(theirs);
    if (ourFormKey !== theirFormKey) {
      out.push({
        offset: mine.offset,
        field: "formKey",
        ours: ourFormKey,
        oracle: theirFormKey,
      });
      continue;
    }
    const oracleTarget =
      theirClass === "jmp" || theirClass === "jcc" || theirClass === "call"
        ? parseSignedHexTarget(theirs.operands)
        : null;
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

/**
 * Cross-checks a single primary-decoded x86-64 instruction at `offset` inside `bytes`
 * against the independent oracle decoder without slicing `bytes`.
 */
export function crossCheckOneX64(
  bytes: readonly number[],
  offset: number,
  ours: DecodedInsn,
): CrossCheckResult {
  const disassembled = decodeOneWithOracle(bytes, offset);
  if (disassembled.ok === false) {
    return {
      ok: false,
      code: "oracle-failed",
      message:
        "the second decoder could not decode the leaf at offset " +
        String(disassembled.offset) +
        ": " +
        disassembled.message,
      disagreements: [],
    };
  }
  const disagreements = compareWithOracle([ours], [disassembled.insn]);
  if (disagreements.length > 0) {
    const first = disagreements[0] as Disagreement;
    return {
      ok: false,
      code: "decoder-disagreement",
      message: `decoders disagree at offset ${first.offset} on ${first.field}: ours ${first.ours}, oracle ${first.oracle}`,
      disagreements,
    };
  }
  return { ok: true, oracle: ORACLE_NAME, checked: 1 };
}

export function crossCheck(bytes: readonly number[], ours: readonly DecodedInsn[]): CrossCheckResult {
  const disassembled = decodeWithOracle(bytes);
  if (disassembled.ok === false) {
    return {
      ok: false,
      code: "oracle-failed",
      message:
        "the second decoder could not decode the leaf at offset " +
        String(disassembled.offset) +
        ": " +
        disassembled.message,
      disagreements: [],
    };
  }
  const disagreements = compareWithOracle(ours, disassembled.insns);
  if (disagreements.length > 0) {
    const first = disagreements[0] as Disagreement;
    return {
      ok: false,
      code: "decoder-disagreement",
      message: `decoders disagree at offset ${first.offset} on ${first.field}: ours ${first.ours}, oracle ${first.oracle}`,
      disagreements,
    };
  }
  return { ok: true, oracle: ORACLE_NAME, checked: ours.length };
}

/** Debugging helper: the bytes an oracle reported for one instruction. */
export function oracleBytesHex(bytes: readonly number[], insn: OracleInsn): string {
  return sliceHex(bytes, insn.offset, insn.offset + insn.length);
}
