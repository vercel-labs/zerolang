/**
 * Partitioned AArch64 scalar, atomic, and hardware-crypto form policy tables.
 */
import { addForms, type FormPolicyEntry } from "./isa-policy-types.ts";

/** Registers AArch64 scalar forms (`leaf-arm64-v1`, `func-arm64-v2`, scalar `ldr`/`ldrsw` literal loads, and permanently refused scalar forms). */
export function registerArm64ScalarForms(m: Map<string, FormPolicyEntry>): void {
  const leafArm64Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-leaf-arm64-v1",
    requiredCpuLevel: "armv8-a",
    proveExact: true,
    ctEligible: false,
  };
  const leafArm64Pac: FormPolicyEntry = {
    verifyProfileMin: "zerolang-leaf-arm64-v1",
    requiredCpuLevel: "armv8-a",
    proveExact: false,
    ctEligible: false,
  };
  const refusedArm64: FormPolicyEntry = {
    verifyProfileMin: null,
    requiredCpuLevel: "armv8-a",
    proveExact: false,
    ctEligible: false,
  };

  // Scalar A64 leaf forms
  addForms(
    m,
    "base",
    [
      "mov", "movz", "movn", "movk",
      "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw", "ldp", "ldpsw",
      "str", "strb", "strh", "stur", "sturb", "sturh", "stp",
      "uxtb", "uxth", "sxtb", "sxth", "sxtw",
      "add", "adds", "sub", "subs", "and", "ands", "bic", "bics", "orr", "orn", "eor", "eon",
      "mul", "madd", "msub", "mneg", "smaddl", "smsubl", "smull", "smnegl", "smulh",
      "umaddl", "umsubl", "umull", "umnegl", "umulh",
      "udiv", "sdiv",
      "neg", "negs", "mvn",
      "lsl", "lsr", "asr", "ror",
      "bfi", "bfxil", "bfc", "ubfx", "sbfx", "ubfiz", "sbfiz", "extr",
      "clz", "cls", "rbit", "rev", "rev16", "rev32",
      "cmp", "cmn", "ccmp", "ccmn", "tst",
      "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg",
    ],
    ["reg", "mem"],
    leafArm64Exact,
  );
  addForms(m, "base", ["b", "bl", "b.cc", "cbz", "cbnz", "tbz", "tbnz"], ["rel"], leafArm64Exact);
  addForms(m, "base", ["ret", "nop"], ["none"], leafArm64Exact);
  addForms(m, "base", ["bti", "paciasp", "autiasp", "pacibsp", "autibsp", "xpaclri", "retaa", "retab"], ["none"], leafArm64Pac);

  // Scalar PC-relative literal loads (`ldr w/x, label` and `ldrsw x, label`):
  // admitted in `zerolang-func-arm64-v2`, `zerolang-stream-arm64-v1`, `zerolang-neon-arm64-v1`,
  // `zerolang-neon-arm64-v2`, and `zerolang-module-arm64-v1` (while frozen `zerolang-leaf-arm64-v1`
  // keeps refusing literal loads). Bounds-checked strictly against pinned `rodata` or verified
  // read-only PT_LOAD segments in `bounds.ts`.
  const arm64ScalarLit: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    verifyProfileMinAlts: ["zerolang-neon-arm64-v1"],
    requiredCpuLevel: "armv8-a",
    proveExact: false,
    ctEligible: false,
  };
  addForms(m, "base", ["ldr", "ldrsw"], ["lit"], arm64ScalarLit);

  // Non-temporal scalar pair loads/stores (`ldnp`, `stnp`) and no-fault cache prefetches
  // (`prfm`, `prfum`): admitted in `zerolang-func-arm64-v2`, `zerolang-stream-arm64-v1`,
  // `zerolang-neon-arm64-v1`, `zerolang-neon-arm64-v2`, and `zerolang-module-arm64-v1`
  // (keeping frozen `zerolang-leaf-arm64-v1` untouched). Explicitly excluded from `+atomic`
  // ordering claims and constant-time (`ctEligible: false`).
  const arm64NonLeafExact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    verifyProfileMinAlts: ["zerolang-neon-arm64-v1"],
    requiredCpuLevel: "armv8-a",
    proveExact: true,
    ctEligible: false,
  };
  addForms(m, "base", ["ldnp", "stnp", "prfm", "prfum"], ["mem"], arm64NonLeafExact);
  addForms(m, "base", ["prfm"], ["lit"], arm64NonLeafExact);

  // Carry arithmetic admitted in zerolang-func-arm64-v2 (and stream/neon-v2/module-arm64-v1,
  // without altering frozen v1 profiles leaf-arm64-v1 and neon-arm64-v1).
  const funcArm64V2: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    requiredCpuLevel: "armv8-a",
    proveExact: true,
    ctEligible: true,
  };
  addForms(m, "base", ["adc", "adcs", "sbc", "sbcs", "ngc", "ngcs"], ["reg"], funcArm64V2);

  // Decoded but permanently refused in all AArch64 profiles
  addForms(m, "base", ["svc", "dfb"], ["none"], refusedArm64);
  addForms(m, "base", ["adr", "adrp", "mrs"], ["reg", "mem"], refusedArm64);
  addForms(m, "base", ["adc", "adcs", "sbc", "sbcs", "ngc", "ngcs"], ["mem"], refusedArm64);
}

/** Registers AArch64 opt-in `+atomic` (LL/SC, acquire/release, barriers, `clrex`, `yield`) and `+atomic+lse` forms. */
export function registerArm64AtomicForms(m: Map<string, FormPolicyEntry>): void {
  // Opt-in AArch64 `+atomic` (`func-arm64-v2+atomic`, `stream-arm64-v1+atomic`,
  // `neon-arm64-v1+atomic`, `neon-arm64-v2+atomic`, `module-arm64-v1+atomic`; refused on pure
  // v1 leaves `leaf-arm64-v1+atomic`, matching x86-64 `lockedAtomicV1` on `simd-v1+atomic`).
  const arm64AtomicV2: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    verifyProfileMinAlts: ["zerolang-neon-arm64-v1"],
    requiredCpuLevel: "armv8-a",
    requiredProfileFeatures: ["atomic"],
    proveExact: false,
    ctEligible: false,
  };
  addForms(m, "base", ["dmb", "dsb", "isb", "ssbb", "pssbb", "clrex", "yield"], ["none"], arm64AtomicV2);
  addForms(
    m,
    "base",
    [
      "ldar", "ldarb", "ldarh", "stlr", "stlrb", "stlrh",
      "ldxr", "ldxrb", "ldxrh", "ldaxr", "ldaxrb", "ldaxrh",
      "stxr", "stxrb", "stxrh", "stlxr", "stlxrb", "stlxrh",
      "ldxp", "ldaxp", "stxp", "stlxp",
    ],
    ["mem"],
    arm64AtomicV2,
  );

  // Opt-in ARMv8.1 LSE atomics (`+atomic+lse`, gated on `hwcap_atomics` hardware feature bit):
  const arm64LseV2: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    verifyProfileMinAlts: ["zerolang-neon-arm64-v1"],
    requiredCpuLevel: "armv8-a",
    requiredProfileFeatures: ["atomic", "lse"],
    requiredCpuFeatures: ["hwcap_atomics"],
    proveExact: false,
    ctEligible: false,
  };
  const lseOps: string[] = ["casp", "caspa", "caspl", "caspal"];
  for (const stem of [
    "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin",
    "stadd", "stclr", "steor", "stset", "stsmax", "stsmin", "stumax", "stumin",
    "swp", "cas",
  ]) {
    for (const ord of ["", "a", "l", "al"]) {
      for (const sz of ["", "b", "h"]) {
        lseOps.push(stem + ord + sz);
      }
    }
  }
  addForms(m, "base", lseOps, ["mem"], arm64LseV2);
}

/** Extension registrar for AArch64 hardware CRC32 (`+crc32`) and Crypto (`+aes`, `+pmull`, `+sha1`, `+sha256`). */
export function registerArm64CryptoForms(m: Map<string, FormPolicyEntry>): void {
  // Opt-in ARMv8-A hardware CRC32 / CRC32C (`+crc32`, gated on `hwcap_crc32`):
  // pure scalar GPR arithmetic (`Wd, Wn, Wm/Xm`); admitted from `zerolang-leaf-arm64-v1+crc32` upward.
  addForms(
    m,
    "base",
    ["crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch", "crc32cw", "crc32cx"],
    ["reg"],
    {
      verifyProfileMin: "zerolang-leaf-arm64-v1",
      requiredProfileFeatures: ["crc32"],
      requiredCpuLevel: "armv8-a",
      requiredCpuFeatures: ["hwcap_crc32"],
      proveExact: false,
      ctEligible: true,
    },
  );

  // Opt-in ARMv8-A Cryptographic AES (`+aes`, gated on `hwcap_aes`):
  // operates on 128-bit SIMD registers, requiring a NEON-capable base profile (`zerolang-neon-arm64-v1+aes` upward).
  addForms(m, "neon", ["aese", "aesd", "aesmc", "aesimc"], ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["aes"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_aes"],
    proveExact: false,
    ctEligible: true,
  });

  // Opt-in ARMv8-A 64x64->128 Polynomial Multiply (`+pmull`, gated on `hwcap_pmull`):
  addForms(m, "neon", ["pmull", "pmull2"], ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["pmull"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_pmull"],
    proveExact: false,
    ctEligible: true,
  });

  // Opt-in ARMv8-A Cryptographic SHA-1 (`+sha1`, gated on `hwcap_sha1`):
  addForms(m, "neon", ["sha1c", "sha1p", "sha1m", "sha1h", "sha1su0", "sha1su1"], ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["sha1"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_sha1"],
    proveExact: false,
    ctEligible: true,
  });

  // Opt-in ARMv8-A Cryptographic SHA-256 (`+sha256`, gated on `hwcap_sha2`):
  addForms(m, "neon", ["sha256h", "sha256h2", "sha256su0", "sha256su1"], ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["sha256"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_sha2"],
    proveExact: false,
    ctEligible: true,
  });
}
