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

  // Opt-in ARMv8.2-A DotProd vector 8-bit -> 32-bit dot-product accumulate (`+dotprod` + `hwcap_asimddp`)
  addForms(m, "neon", ["sdot", "udot"], ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["dotprod"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_asimddp"],
    proveExact: true,
    ctEligible: true,
  });

  addForms(
    m,
    "neon",
    [
      "fadd", "fsub", "fmul", "fmulx", "fnmul", "fdiv",
      "fmadd", "fmsub", "fnmadd", "fnmsub", "fmla", "fmls",
      "fabs", "fneg", "fsqrt", "fmax", "fmin", "fmaxnm", "fminnm", "fabd",
      "frecpe", "frecps", "frsqrte", "frsqrts",
      "fmaxv", "fminv", "fmaxnmv", "fminnmv",
      "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
      "fcmp", "fcmpe", "fcmeq", "fcmge", "fcmgt", "fcmlt", "fcmle", "facge", "facgt",
      "fcsel",
      "fcvt", "scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvtns", "fcvtnu",
      "fcvtps", "fcvtpu", "fcvtms", "fcvtmu",
    ],
    ["reg", "mem", "lit"],
    neonArm64,
  );
}
