/**
 * Partitioned x86-64 SIMD form policy tables: SSE/SSE2/SSSE3/SSE4, VEX AVX2/BMI, and EVEX AVX-512.
 */
import { addForms, type FormPolicyEntry } from "./isa-policy-types.ts";

/** Registers SSE, SSE2, SSE3, SSSE3, SSE4.1, and SSE4.2 vector/FP forms. */
export function registerX64SseForms(m: Map<string, FormPolicyEntry>): void {
  // SSE2 integer forms promoted to exact tier under zerolang-simd-v1 (x86-64-v1); FP stays havoc.
  const simdIntExact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-simd-v1",
    requiredCpuLevel: "x86-64-v1",
    proveExact: true,
    ctEligible: true,
  };
  const simdFpHavoc: FormPolicyEntry = {
    verifyProfileMin: "zerolang-simd-v1",
    requiredCpuLevel: "x86-64-v1",
    proveExact: false,
    ctEligible: true,
  };
  addForms(
    m,
    "sse",
    [
      "movdqa", "movdqu", "movd", "movq",
      "pand", "pandn", "por", "pxor",
      "paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq",
      "paddusb", "paddusw", "psubusb", "psubusw", "paddsb", "paddsw", "psubsb", "psubsw",
      "pminub", "pmaxub", "pminsw", "pmaxsw", "pmullw", "pmuludq", "psadbw",
      "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpgtb", "pcmpgtw", "pcmpgtd",
      "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd", "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
      "pshufd", "pshuflw", "pshufhw",
      "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad", "pslldq", "psrldq",
      "pmovmskb",
      "packsswb", "packssdw", "packuswb",
    ],
    ["reg", "mem"],
    simdIntExact,
  );
  addForms(
    m,
    "sse",
    [
      "movaps", "movups", "movapd", "movupd", "movss", "movsd",
      "movlps", "movhps", "movlpd", "movhpd", "movhlps", "movlhps", "movmskps",
      "andps", "andnps", "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd",
      "addps", "addpd", "addss", "addsd", "subps", "subpd", "subss", "subsd",
      "mulps", "mulpd", "mulss", "mulsd", "divps", "divpd", "divss", "divsd",
      "sqrtps", "sqrtpd", "sqrtss", "sqrtsd", "rsqrtps", "rsqrtss", "rcpps", "rcpss",
      "minps", "minpd", "minss", "minsd", "maxps", "maxpd", "maxss", "maxsd",
      "comiss", "ucomiss", "comisd", "ucomisd", "cmpps", "cmppd", "cmpss", "cmpsd",
      "shufps", "shufpd", "unpcklps", "unpckhps", "unpcklpd", "unpckhpd",
      "cvtsi2ss", "cvttss2si", "cvtss2si", "cvtdq2ps", "cvtps2dq", "cvttps2dq",
      "cvtsi2sd", "cvttsd2si", "cvtsd2si", "cvtsd2ss", "cvtss2sd", "cvtpd2ps",
      "cvtps2pd", "cvtdq2pd", "cvtpd2dq", "cvttpd2dq",
      "pavgb", "pavgw", "pmulhuw", "pmulhw", "pmaddwd", "pinsrw",
    ],
    ["reg", "mem"],
    simdFpHavoc,
  );
  // Register-only SSE2 packed f64x2 sign-mask extract (`66 0F 50 /r` requires mod==3).
  addForms(m, "sse", ["movmskpd"], ["reg"], simdFpHavoc);
  // SSE2 register-only `pextrw r32, xmm, imm8` (`66 0F C5`) stays baseline `x86-64-v1`;
  // SSE4.1 memory-destination `pextrw m16, xmm, imm8` (`66 0F 3A 15`) is registered below under `zerolang-sse4-v1`.
  addForms(m, "sse", ["pextrw"], ["reg"], simdFpHavoc);

  // SSSE3 pshufb: stays admitted in zerolang-simd-v1 / zerolang-module-v1 for backward
  // compatibility while tagged with its true requiredCpuLevel ("x86-64-v2") and lifted
  // to the exact 128-bit IR / QF_BV tier.
  addForms(m, "sse", ["pshufb"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-simd-v1",
    requiredCpuLevel: "x86-64-v2",
    proveExact: true,
    ctEligible: true,
  });

  // SSE3 / SSSE3 / SSE4.1 / SSE4.2 (`zerolang-sse4-v1`, requires x86-64-v2).
  const sse4Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-sse4-v1",
    requiredCpuLevel: "x86-64-v2",
    proveExact: true,
    ctEligible: true,
  };
  const sse4Havoc: FormPolicyEntry = {
    verifyProfileMin: "zerolang-sse4-v1",
    requiredCpuLevel: "x86-64-v2",
    proveExact: false,
    ctEligible: true,
  };
  addForms(m, "sse", ["lddqu"], ["mem"], sse4Exact);
  addForms(
    m,
    "sse",
    [
      "palignr", "ptest",
      "pminsb", "pminsd", "pminuw", "pminud",
      "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud",
      "pmulld", "pcmpeqq", "pcmpgtq", "packusdw",
      "pmovzxwd",
    ],
    ["reg", "mem"],
    sse4Exact,
  );
  addForms(
    m,
    "sse",
    [
      "movddup", "movsldup", "movshdup",
      "phaddw", "phaddd", "phsubw", "phsubd", "pmaddubsw", "pmulhrsw", "phminposuw",
      "psignb", "psignw", "psignd", "pabsb", "pabsw", "pabsd",
      "pmovsxbw", "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq",
      "pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwq", "pmovzxdq",
      "pblendw", "pblendvb",
      "pextrb", "pextrd", "pextrq", "pinsrb", "pinsrd", "pinsrq",
      "roundps", "roundpd", "roundss", "roundsd",
    ],
    ["reg", "mem"],
    sse4Havoc,
  );
  addForms(m, "sse", ["pextrw"], ["mem"], sse4Havoc);
}

/** Registers VEX-encoded AVX2, BMI1, and BMI2 forms (`zerolang-avx2-v1`, requires `x86-64-v3`). */
export function registerX64Avx2Forms(m: Map<string, FormPolicyEntry>): void {
  const avx2Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredCpuLevel: "x86-64-v3",
    proveExact: true,
    ctEligible: true,
  };
  addForms(
    m,
    "vex",
    [
      "vpand", "vpandn", "vpor", "vpxor",
      "vpcmpeqb", "vpcmpeqw", "vpcmpeqd", "vpcmpeqq",
      "vpcmpgtb", "vpcmpgtw", "vpcmpgtd", "vpcmpgtq",
      "vptest",
      "vpaddb", "vpaddw", "vpaddd", "vpaddq",
      "vpsubb", "vpsubw", "vpsubd", "vpsubq",
      "vpaddusb", "vpaddusw", "vpsubusb", "vpsubusw",
      "vpaddsb", "vpaddsw", "vpsubsb", "vpsubsw",
      "vpminub", "vpminuw", "vpminud", "vpminsb", "vpminsw", "vpminsd",
      "vpmaxub", "vpmaxuw", "vpmaxud", "vpmaxsb", "vpmaxsw", "vpmaxsd",
      "vpmullw", "vpmulld", "vpmuludq", "vpsadbw",
      "vpshufb", "vpshufd", "vpshuflw", "vpshufhw", "vpalignr",
      "vpunpcklbw", "vpunpckhbw", "vpunpcklwd", "vpunpckhwd",
      "vpunpckldq", "vpunpckhdq", "vpunpcklqdq", "vpunpckhqdq",
      "vpacksswb", "vpackuswb", "vpackssdw", "vpackusdw",
      "vpermq", "vpermd", "vperm2i128", "vinserti128",
      "vpsllw", "vpslld", "vpsllq",
      "vpsrlw", "vpsrld", "vpsrlq",
      "vpsraw", "vpsrad",
      "vpslldq", "vpsrldq",
      "vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd",
      "vpmovmskb",
      "vmovd", "vmovq", "vmovdqa", "vmovdqu",
      "vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq", "vbroadcasti128",
      "vextracti128",
      "andn", "blsr", "blsmsk", "blsi",
    ],
    ["reg", "mem"],
    avx2Exact,
  );
  addForms(m, "vex", ["vzeroupper"], ["none"], avx2Exact);

  const avx2Havoc: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredCpuLevel: "x86-64-v3",
    proveExact: false,
    ctEligible: true,
  };
  addForms(m, "vex", ["bzhi", "shlx"], ["reg", "mem"], avx2Exact);
  addForms(
    m,
    "vex",
    [
      "vpmaddubsw", "bextr", "shrx", "sarx", "mulx", "rorx", "pdep", "pext",
      "vpavgb", "vpavgw", "vpmulhuw", "vpmulhw", "vpmaddwd", "vpmulhrsw",
      "vpabsb", "vpabsw", "vpabsd",
      "vpblendw", "vpblendvb", "vpermps",
      "vpmovsxbw", "vpmovsxbd", "vpmovsxbq", "vpmovsxwd", "vpmovsxwq", "vpmovsxdq",
      "vpmovzxbw", "vpmovzxbd", "vpmovzxbq", "vpmovzxwd", "vpmovzxwq", "vpmovzxdq",
      "vcvtph2ps", "vcvtps2ph",
    ],
    ["reg", "mem"],
    avx2Havoc,
  );
  // VEX vector extract/insert and FP sign-mask extraction (havoc tier under zerolang-avx2-v1).
  addForms(
    m,
    "vex",
    ["vpextrd", "vpextrq", "vpinsrd", "vpinsrq", "vmovmskps", "vmovmskpd"],
    ["reg", "mem"],
    avx2Havoc,
  );
  // VEX floating-point data movement, bitwise, compares, arithmetic, conversions, shuffles,
  // broadcasts, permutes, blends, and rounding (`avx_fp`, havoc tier under zerolang-avx2-v1).
  addForms(
    m,
    "vex",
    [
      "vmovups", "vmovupd", "vmovss", "vmovsd", "vmovaps", "vmovapd",
      "vmovsldup", "vmovddup", "vmovshdup",
      "vunpcklps", "vunpcklpd", "vunpckhps", "vunpckhpd",
      "vucomiss", "vucomisd", "vcomiss", "vcomisd",
      "vsqrtps", "vsqrtpd", "vsqrtss", "vsqrtsd",
      "vandps", "vandpd", "vandnps", "vandnpd",
      "vorps", "vorpd", "vxorps", "vxorpd",
      "vaddps", "vaddpd", "vaddss", "vaddsd",
      "vmulps", "vmulpd", "vmulss", "vmulsd",
      "vsubps", "vsubpd", "vsubss", "vsubsd",
      "vminps", "vminpd", "vminss", "vminsd",
      "vdivps", "vdivpd", "vdivss", "vdivsd",
      "vmaxps", "vmaxpd", "vmaxss", "vmaxsd",
      "vcvtsi2ss", "vcvtsi2sd", "vcvttss2si", "vcvttsd2si", "vcvtss2si", "vcvtsd2si",
      "vcvtps2pd", "vcvtpd2ps", "vcvtss2sd", "vcvtsd2ss",
      "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq", "vcvttpd2dq", "vcvtdq2pd", "vcvtpd2dq",
      "vcmpps", "vcmppd", "vcmpss", "vcmpsd",
      "vshufps", "vshufpd",
      "vbroadcastss", "vbroadcastsd", "vbroadcastf128",
      "vpermilps", "vpermilpd", "vpermpd", "vperm2f128",
      "vinsertf128", "vextractf128",
      "vpblendd", "vblendps", "vblendpd", "vblendvps", "vblendvpd",
      "vroundps", "vroundpd", "vroundss", "vroundsd",
    ],
    ["reg", "mem"],
    avx2Havoc,
  );
  // VEX FMA3 fused multiply-add/sub (`avx_fma`, havoc tier under zerolang-avx2-v1).
  addForms(
    m,
    "vex",
    [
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
    ],
    ["reg", "mem"],
    avx2Havoc,
  );
}

/** Registers AVX-512 VEX kmask, EVEX vector/FP, VNNI, and permanently refused EVEX forms (`x86-64-v4`). */
export function registerX64Avx512Forms(m: Map<string, FormPolicyEntry>): void {
  const avx512Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredCpuLevel: "x86-64-v4",
    proveExact: true,
    ctEligible: true,
  };
  addForms(
    m,
    "vex",
    [
      "kmovb", "kmovw", "kmovd", "kmovq",
      "kortestb", "kortestw", "kortestd", "kortestq",
      "korb", "korw", "kord", "korq",
      "kandb", "kandw", "kandd", "kandq",
      "kandnb", "kandnw", "kandnd", "kandnq",
      "kxnorb", "kxnorw", "kxnord", "kxnorq",
      "kxorb", "kxorw", "kxord", "kxorq",
      "knotb", "knotw", "knotd", "knotq",
      "kshiftlb", "kshiftlw", "kshiftld", "kshiftlq",
      "kshiftrb", "kshiftrw", "kshiftrd", "kshiftrq",
    ],
    ["reg", "mem"],
    avx512Exact,
  );
  addForms(
    m,
    "evex",
    [
      "vpandd", "vpandnd", "vpord", "vpxord",
      "vpandq", "vpandnq", "vporq", "vpxorq",
      "vpaddb", "vpaddq", "vpsubb", "vpminub", "vpmaxub", "vpmulld",
      "vpsrlw", "vpsrld", "vpslld", "vpsrldq", "vpsllvd",
      "vpshufb", "vpmovzxwd",
      "vpbroadcastb", "vpbroadcastd", "vpbroadcastq", "vbroadcasti32x4",
      "vmovdqu8", "vmovdqu32", "vmovdqu64", "vmovdqa64",
      "vpcmpeqb", "vpcmpgtb", "vpcmpb", "vpcmpub", "vptestmb", "vptestnmb", "vptestmd", "vptestmq",
      "vpmovb2m",
    ],
    ["reg", "mem"],
    avx512Exact,
  );
  // AVX-512 VNNI exact integer dot-product accumulate (`+vnni` profile feature + `avx512_vnni` CPUID bit)
  addForms(m, "evex", ["vpdpbusd"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredProfileFeatures: ["vnni"],
    requiredCpuLevel: "x86-64-v4",
    requiredCpuFeatures: ["avx512_vnni"],
    proveExact: true,
    ctEligible: true,
  });
  // AVX-512F/BW/DQ/VL core ALU, shift/rotate, permute/shuffle, move/compress/expand, compare, broadcast, and FP forms
  // (structurally verified under `zerolang-avx512-v1`; stay havoc tier until exact functional IR promotion).
  const avx512Havoc: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredCpuLevel: "x86-64-v4",
    proveExact: false,
    ctEligible: true,
  };
  addForms(
    m,
    "evex",
    [
      // Bitwise & ternary logic
      "vpternlogd", "vpternlogq",
      // Integer ALU
      "vpaddw", "vpaddd", "vpsubw", "vpsubd", "vpsubq",
      "vpaddsb", "vpaddsw", "vpaddusb", "vpaddusw", "vpsubsb", "vpsubsw", "vpsubusb", "vpsubusw",
      "vpminuw", "vpminud", "vpminuq", "vpminsb", "vpminsw", "vpminsd", "vpminsq",
      "vpmaxuw", "vpmaxud", "vpmaxuq", "vpmaxsb", "vpmaxsw", "vpmaxsd", "vpmaxsq",
      "vpabsb", "vpabsw", "vpabsd", "vpabsq",
      "vpmullw", "vpmullq", "vpmuludq", "vpmuldq", "vpmaddwd", "vpmaddubsw", "vpsadbw", "vpavgb", "vpavgw",
      // Shifts & rotates
      "vpsraw", "vpsllw", "vprord", "vprold", "vpsrad", "vprorq", "vprolq", "vpsraq", "vpsrlq", "vpsllq", "vpslldq",
      "vpsrlvw", "vpsravw", "vpsllvw", "vpsrlvd", "vpsrlvq", "vpsravd", "vpsravq", "vpsllvq",
      "vprorvd", "vprorvq", "vprolvd", "vprolvq",
      // Shuffles, blends, unpacks, and permutes
      "vpshufd", "vpshuflw", "vpshufhw", "vpalignr", "valignd", "valignq",
      "vpblendmb", "vpblendmw", "vpblendmd", "vpblendmq", "vblendmps", "vblendmpd",
      "vshufps", "vshufpd",
      "vpunpcklbw", "vpunpckhbw", "vpunpcklwd", "vpunpckhwd",
      "vpunpckldq", "vpunpckhdq", "vpunpcklqdq", "vpunpckhqdq",
      "vunpcklps", "vunpckhps", "vunpcklpd", "vunpckhpd",
      "vpermd", "vpermps", "vpermq", "vpermpd", "vpermw",
      "vpermi2w", "vpermi2d", "vpermi2q", "vpermi2ps", "vpermi2pd",
      "vpermt2w", "vpermt2d", "vpermt2q", "vpermt2ps", "vpermt2pd",
      // Broadcasts
      "vpbroadcastw", "vbroadcastss", "vbroadcastsd", "vbroadcastf32x4",
      // Moves, compress, and expand
      "vmovdqu16", "vmovdqa32", "vmovups", "vmovupd", "vmovaps", "vmovapd",
      "vpcompressd", "vpcompressq", "vpexpandd", "vpexpandq",
      "vcompressps", "vcompresspd", "vexpandps", "vexpandpd",
      // Compare-to-mask & mov-to-mask
      "vpcmpeqw", "vpcmpeqd", "vpcmpeqq", "vpcmpgtw", "vpcmpgtd", "vpcmpgtq",
      "vptestmw", "vptestnmw", "vptestnmd", "vptestnmq",
      "vpcmpw", "vpcmpuw", "vpcmpd", "vpcmpud", "vpcmpq", "vpcmpuq",
      "vcmpps", "vcmppd",
      "vpmovw2m", "vpmovd2m", "vpmovq2m",
      // FP32/FP64/FP16 conversion & arithmetic
      "vcvtph2ps", "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq", "vcvtudq2ps", "vcvtps2udq", "vcvttps2udq",
      "vandps", "vandpd", "vandnps", "vandnpd", "vorps", "vorpd", "vxorps", "vxorpd",
      "vaddps", "vaddpd", "vsubps", "vsubpd", "vmulps", "vmulpd", "vdivps", "vdivpd",
      "vminps", "vminpd", "vmaxps", "vmaxpd", "vsqrtps", "vsqrtpd",
      "vfmadd132ps", "vfmadd132pd", "vfmadd213ps", "vfmadd213pd", "vfmadd231ps", "vfmadd231pd",
      "vfmsub132ps", "vfmsub132pd", "vfmsub213ps", "vfmsub213pd", "vfmsub231ps", "vfmsub231pd",
      "vfnmadd132ps", "vfnmadd132pd", "vfnmadd213ps", "vfnmadd213pd", "vfnmadd231ps", "vfnmadd231pd",
      "vfnmsub132ps", "vfnmsub132pd", "vfnmsub213ps", "vfnmsub213pd", "vfnmsub231ps", "vfnmsub231pd",
    ],
    ["reg", "mem"],
    avx512Havoc,
  );
  // AVX-512 VBMI byte permutes (`+vbmi` profile feature + `avx512_vbmi` CPUID bit)
  addForms(m, "evex", ["vpermb", "vpermi2b", "vpermt2b"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredProfileFeatures: ["vbmi"],
    requiredCpuLevel: "x86-64-v4",
    requiredCpuFeatures: ["avx512_vbmi"],
    proveExact: false,
    ctEligible: true,
  });
  // AVX-512 VPOPCNTDQ dword/qword popcount (`+vpopcntdq` profile feature + `avx512_vpopcntdq` CPUID bit)
  addForms(m, "evex", ["vpopcntd", "vpopcntq"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredProfileFeatures: ["vpopcntdq"],
    requiredCpuLevel: "x86-64-v4",
    requiredCpuFeatures: ["avx512_vpopcntdq"],
    proveExact: false,
    ctEligible: true,
  });
  // AVX-512 BITALG byte/word popcount & bit-matrix shuffle (`+bitalg` profile feature + `avx512_bitalg` CPUID bit)
  addForms(m, "evex", ["vpopcntb", "vpopcntw", "vpshufbitqmb"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredProfileFeatures: ["bitalg"],
    requiredCpuLevel: "x86-64-v4",
    requiredCpuFeatures: ["avx512_bitalg"],
    proveExact: false,
    ctEligible: true,
  });
  // Gather forms stay refused unless explicitly bounded.
  addForms(m, "evex", ["vpgatherdd"], ["mem"], {
    verifyProfileMin: null,
    requiredCpuLevel: "x86-64-v4",
    proveExact: false,
    ctEligible: false,
  });
}
