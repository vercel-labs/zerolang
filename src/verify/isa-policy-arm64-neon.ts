/**
 * Partitioned AArch64 Advanced SIMD (NEON), scalar/vector FP, and opt-in vector ML extension tables.
 */
import { addForms, type FormPolicyEntry } from "./isa-policy-types.ts";

/** Registers AArch64 NEON integer, scalar/vector FP, SIMD literal load, and opt-in `+dotprod` forms. */
export function registerArm64NeonForms(m: Map<string, FormPolicyEntry>): void {
  const neonArm64: FormPolicyEntry = {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredCpuLevel: "armv8-a",
    proveExact: false,
    ctEligible: false,
  };
  const neonArm64Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredCpuLevel: "armv8-a",
    proveExact: true,
    ctEligible: true,
  };

  addForms(
    m,
    "neon",
    [
      "ldr", "str", "ldur", "stur", "ldp", "stp", "ld1", "st1", "ld1r",
      "mov", "fmov", "movi", "mvni", "umov", "smov", "ins",
      "add", "sub", "addp", "saddlp", "uaddlp", "sadalp", "uadalp",
      "saddl", "saddl2", "uaddl", "uaddl2", "saddw", "saddw2", "uaddw", "uaddw2",
      "smull", "smull2", "umull", "umull2",
      "smlal", "smlal2", "umlal", "umlal2",
      "smlsl", "smlsl2", "umlsl", "umlsl2",
      "mul", "mla", "mls", "neg", "abs", "cnt",
      "sqadd", "uqadd", "sqsub", "uqsub",
      "smax", "umax", "smin", "umin", "sabd", "uabd",
      "addv", "saddlv", "uaddlv", "smaxv", "umaxv", "sminv", "uminv",
      "and", "bic", "orr", "orn", "eor", "mvn", "bsl", "bit", "bif",
      "cmeq", "cmgt", "cmge", "cmhi", "cmhs", "cmlt", "cmle", "cmtst",
      "dup", "ext", "tbl", "tbx", "zip1", "zip2", "uzp1", "uzp2", "trn1", "trn2", "rev16", "rev32", "rev64",
      "shrn", "shrn2", "xtn", "xtn2",
      "shl", "sshr", "ushr", "sli", "sri", "usra", "ssra",
      "sshll", "sshll2", "ushll", "ushll2", "sxtl", "sxtl2", "uxtl", "uxtl2", "shll", "shll2",
    ],
    ["reg", "mem", "lit"],
    neonArm64Exact,
  );
  // SIMD literal loads (`ldr s/d/q, label`) lift as havoc (scalar FP/SIMD literal pool), so keep
  // `neon:ldr:lit` in the havoc tier matching existing `lift-arm64.ts` semantics while keeping
  // `neon:ldr:reg`/`neon:ldr:mem` exact.
  addForms(m, "neon", ["ldr"], ["lit"], neonArm64);

  // Non-temporal SIMD/FP pair loads/stores (`ldnp`/`stnp` s/d/q): exact sequential lifting,
  // excluded from `+atomic` ordering claims and constant-time (`ctEligible: false`).
  addForms(m, "neon", ["ldnp", "stnp"], ["mem"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredCpuLevel: "armv8-a",
    proveExact: true,
    ctEligible: false,
  });

  // Newly admitted baseline ARMv8.0-A Advanced SIMD integer/narrowing/halving/rounding/structure forms
  // (structurally verified in `zerolang-neon-arm64-v1`, havoc lifting tier until exact prover rules exist).
  addForms(
    m,
    "neon",
    [
      "ld2", "st2", "ld3", "st3", "ld4", "st4", "ld2r", "ld3r", "ld4r",
      "sshl", "ushl", "sqshl", "uqshl", "sqshlu", "srshl", "urshl", "sqrshl", "uqrshl",
      "srshr", "urshr", "srsra", "ursra",
      "rshrn", "rshrn2", "sqshrn", "sqshrn2", "uqshrn", "uqshrn2",
      "sqshrun", "sqshrun2", "sqrshrn", "sqrshrn2", "uqrshrn", "uqrshrn2", "sqrshrun", "sqrshrun2",
      "sqxtn", "sqxtn2", "uqxtn", "uqxtn2", "sqxtun", "sqxtun2",
      "addhn", "addhn2", "raddhn", "raddhn2", "subhn", "subhn2", "rsubhn", "rsubhn2",
      "shadd", "uhadd", "srhadd", "urhadd", "shsub", "uhsub",
      "saba", "uaba", "pmul",
      "smaxp", "umaxp", "sminp", "uminp",
      "sqdmulh", "sqrdmulh", "sqdmull", "sqdmull2", "sqdmlal", "sqdmlal2", "sqdmlsl", "sqdmlsl2",
      "ssubl", "ssubl2", "usubl", "usubl2", "ssubw", "ssubw2", "usubw", "usubw2",
      "sabal", "sabal2", "uabal", "uabal2", "sabdl", "sabdl2", "uabdl", "uabdl2",
      "rbit", "clz", "cls", "sqabs", "sqneg", "suqadd", "usqadd",
    ],
    ["reg", "mem"],
    neonArm64,
  );
  // ARMv8.0-A baseline 8x8->16 polynomial multiply (`pmull`/`pmull2` on `.8b`/`.16b` -> `.8h`);
  // 64x64->128 FEAT_PMULL (`pmull`/`pmull2` on `.1d`/`.2d` -> `.1q`) stays gated in `registerArm64CryptoForms` under `neon:pmull*:reg`.
  addForms(m, "neon", ["pmull", "pmull2"], ["reg8"], neonArm64);

  // Opt-in ARMv8.2-A DotProd vector & indexed 8-bit -> 32-bit dot-product accumulate (`+dotprod` + `hwcap_asimddp`)
  addForms(m, "neon", ["sdot", "udot"], ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["dotprod"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_asimddp"],
    proveExact: true,
    ctEligible: true,
  });

  // Opt-in ARMv8.6-A BFloat16 (`+bf16` + `hwcap2_bf16`)
  addForms(
    m,
    "neon",
    ["bfdot", "bfmmla", "bfmlalb", "bfmlalt", "bfcvt", "bfcvtn", "bfcvtn2"],
    ["reg"],
    {
      verifyProfileMin: "zerolang-neon-arm64-v1",
      requiredProfileFeatures: ["bf16"],
      requiredCpuLevel: "armv8-a",
      requiredCpuFeatures: ["hwcap2_bf16"],
      proveExact: false,
      ctEligible: false,
    },
  );

  // Opt-in ARMv8.6-A Int8 Matrix Multiply (`+i8mm` + `hwcap2_i8mm`)
  addForms(
    m,
    "neon",
    ["smmla", "ummla", "usmmla", "usdot", "sudot"],
    ["reg"],
    {
      verifyProfileMin: "zerolang-neon-arm64-v1",
      requiredProfileFeatures: ["i8mm"],
      requiredCpuLevel: "armv8-a",
      requiredCpuFeatures: ["hwcap2_i8mm"],
      proveExact: false,
      ctEligible: false,
    },
  );

  const fpBaseOps: readonly string[] = [
    "fadd", "fsub", "fmul", "fmulx", "fnmul", "fdiv",
    "fmadd", "fmsub", "fnmadd", "fnmsub", "fmla", "fmls",
    "fabs", "fneg", "fsqrt", "fmax", "fmin", "fmaxnm", "fminnm", "fabd",
    "faddp", "fmaxp", "fminp", "fmaxnmp", "fminnmp",
    "frecpe", "frecps", "frsqrte", "frsqrts",
    "fmaxv", "fminv", "fmaxnmv", "fminnmv",
    "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
    "fcmp", "fcmpe", "fcmeq", "fcmge", "fcmgt", "fcmlt", "fcmle", "facge", "facgt",
    "fcsel",
    "fcvt", "fcvtl", "fcvtl2", "fcvtn", "fcvtn2", "fcvtxn", "fcvtxn2",
    "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvtns", "fcvtnu",
    "fcvtps", "fcvtpu", "fcvtms", "fcvtmu", "fcvtas", "fcvtau",
  ];
  addForms(m, "neon", fpBaseOps, ["reg", "mem", "lit"], neonArm64);

  // Opt-in ARMv8.2-A FEAT_FP16 scalar (`+fp16` + `hwcap_fphp`) and vector (`+fp16` + `hwcap_asimdhp`)
  const fp16Ops: readonly string[] = [
    "fmov",
    "fadd", "fsub", "fmul", "fmulx", "fnmul", "fdiv",
    "fmadd", "fmsub", "fnmadd", "fnmsub", "fmla", "fmls",
    "fabs", "fneg", "fsqrt", "fmax", "fmin", "fmaxnm", "fminnm", "fabd",
    "faddp", "fmaxp", "fminp", "fmaxnmp", "fminnmp",
    "frecpe", "frecps", "frsqrte", "frsqrts",
    "fmaxv", "fminv", "fmaxnmv", "fminnmv",
    "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
    "fcmp", "fcmpe", "fcmeq", "fcmge", "fcmgt", "fcmlt", "fcmle", "facge", "facgt",
    "fcsel",
    "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvtns", "fcvtnu",
    "fcvtps", "fcvtpu", "fcvtms", "fcvtmu", "fcvtas", "fcvtau",
  ];
  addForms(m, "neon_fphp", fp16Ops, ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["fp16"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_fphp"],
    proveExact: false,
    ctEligible: false,
  });
  addForms(m, "neon_asimdhp", fp16Ops, ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["fp16"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_asimdhp"],
    proveExact: false,
    ctEligible: false,
  });
}
