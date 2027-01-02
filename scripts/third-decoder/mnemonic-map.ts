/**
 * Standalone x86-64 Zydis mnemonic-to-class mapping for `scripts/third-decoder/compare.ts`.
 *
 * Intentionally independent of `src/verify/cross-check.ts` so a bug in the in-process
 * cross-check table cannot mask a disagreement against the outside Zydis decoder (`FB2-15`).
 */

type MnemonicGroup = { readonly opClass: string; readonly prefixes: readonly string[] };

const X64_OUTSIDE_GROUPS: readonly MnemonicGroup[] = [
  { opClass: "movzx", prefixes: ["movzx"] },
  { opClass: "movsx", prefixes: ["movsx"] },
  { opClass: "mov", prefixes: ["mov"] },
  { opClass: "lea", prefixes: ["lea"] },
  { opClass: "alu", prefixes: ["add", "sub", "and", "or", "xor"] },
  { opClass: "adc", prefixes: ["adc"] },
  { opClass: "sbb", prefixes: ["sbb"] },
  { opClass: "adx", prefixes: ["adcx", "adox"] },
  { opClass: "cmp", prefixes: ["cmp"] },
  { opClass: "test", prefixes: ["test"] },
  { opClass: "imul", prefixes: ["imul"] },
  { opClass: "mul", prefixes: ["mul"] },
  { opClass: "idiv", prefixes: ["idiv"] },
  { opClass: "div", prefixes: ["div"] },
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
      "vpinsrd", "vpinsrq",
      "vpblendw", "vpblendvb",
      "vperm2i128", "vpermq", "vpermd", "vpermps", "vinserti128",
    ],
  },
  {
    opClass: "avx_arith",
    prefixes: [
      "vpaddb", "vpaddw", "vpaddd", "vpaddq", "vpaddusb", "vpaddusw", "vpaddsb", "vpaddsw",
      "vpsubb", "vpsubw", "vpsubd", "vpsubq", "vpsubusb", "vpsubusw", "vpsubsb", "vpsubsw",
      "vpminub", "vpmaxub", "vpminsw", "vpmaxsw", "vpminsb", "vpminsd", "vpminuw", "vpminud",
      "vpmaxsb", "vpmaxsd", "vpmaxuw", "vpmaxud", "vpmullw", "vpmulld", "vpmuludq", "vpmaddwd",
      "vpmulhuw", "vpmulhw", "vpmulhrsw",
      "vpmaddubsw", "vpsadbw", "vpabsb", "vpabsw", "vpabsd", "vpavgb", "vpavgw", "vphminposuw",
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
      "vpsllw", "vpslld", "vpsllq", "vpsrlw", "vpsrld", "vpsrlq",
      "vpsraw", "vpsrad", "vpslldq", "vpsrldq",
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
      "vpermilps", "vpermilpd", "vperm2f128", "vpermq", "vpermpd",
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
      "vpcmp", "vptestm", "vptestnm", "vcmp",
      "vpshufbitqmb",
    ],
  },
  { opClass: "evex_movmask", prefixes: ["vpmovb2m", "vpmovw2m", "vpmovd2m", "vpmovq2m"] },
  { opClass: "evex_gather", prefixes: ["vpgatherdd"] },
];

export function classifyZydisMnemonic(mnemonic: string, isEvex: boolean, hasXmmOperand: boolean): string {
  const lower = mnemonic.trim().toLowerCase();
  if (lower.length === 0) return "";
  let bestClass = lower;
  let bestLength = 0;
  for (const entry of X64_OUTSIDE_GROUPS) {
    if (entry.opClass.startsWith("avx_") && isEvex) continue;
    if (entry.opClass.startsWith("evex_") && !isEvex) continue;
    if (entry.opClass === "string" && hasXmmOperand) continue;
    if (entry.opClass.startsWith("sse_") && !hasXmmOperand && (lower === "movsd" || lower === "cmpsd")) continue;
    for (const prefix of entry.prefixes) {
      if (lower.startsWith(prefix) && prefix.length > bestLength) {
        bestClass = entry.opClass;
        bestLength = prefix.length;
      }
    }
  }
  return bestClass;
}
