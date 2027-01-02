/**
 * Partitioned x86-64 scalar, atomic, and hardware-crypto form policy tables.
 *
 * Kept separate from SSE/AVX2/AVX-512 tables (`isa-policy-x64-simd.ts`) so
 * per-extension-family ISA updates touch only their own registrar.
 */
import { addForms, addLockedForms, type FormPolicyEntry } from "./isa-policy-types.ts";

/** Registers x86-64 scalar integer forms (`leaf-v1`, `func-v2`, `func-v3`, bitscan, and permanently refused scalar forms). */
export function registerX64ScalarForms(m: Map<string, FormPolicyEntry>): void {
  // Core scalar leaf-v1 forms (x86-64-v1, exact tier, CT eligible)
  const leafScalar: FormPolicyEntry = {
    verifyProfileMin: "zerolang-leaf-v1",
    requiredCpuLevel: "x86-64-v1",
    proveExact: true,
    ctEligible: true,
  };
  addForms(
    m,
    "base",
    [
      "mov", "movzx", "movsx", "add", "sub", "and", "or", "xor", "cmp", "test",
      "inc", "dec", "not", "neg", "shl", "shr", "sar", "setcc", "cmovcc",
    ],
    ["reg", "mem"],
    leafScalar,
  );
  addForms(m, "base", ["lea"], ["mem"], leafScalar);
  addForms(m, "base", ["imul"], ["reg", "mem"], leafScalar);
  addForms(m, "base", ["push", "pop"], ["reg"], leafScalar);
  addForms(m, "base", ["jmp", "jcc", "call"], ["rel"], leafScalar);
  addForms(m, "base", ["jmp"], ["ind-reg", "ind-mem"], leafScalar);
  addForms(m, "base", ["ret", "nop", "endbr64", "lfence"], ["none"], leafScalar);

  // func-v2 scalar integer extensions (x86-64-v1)
  const funcScalarExact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v2",
    requiredCpuLevel: "x86-64-v1",
    proveExact: true,
    ctEligible: true,
  };
  const funcScalarHavoc: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v2",
    requiredCpuLevel: "x86-64-v1",
    proveExact: false,
    ctEligible: true,
  };
  addForms(m, "base", ["clc", "stc"], ["none"], funcScalarExact);
  addForms(m, "base", ["rol", "ror"], ["reg", "mem"], funcScalarExact);
  addForms(m, "base", ["cdq", "cqo", "cwd"], ["none"], funcScalarExact);
  addForms(m, "base", ["imul"], ["implicit"], funcScalarExact);
  addForms(m, "base", ["mul", "div", "idiv"], ["reg", "mem"], funcScalarExact);
  addForms(m, "base", ["push"], ["imm"], funcScalarExact);
  addForms(m, "base", ["xchg"], ["reg", "mem"], funcScalarHavoc);

  // Scalar bitscan / popcnt / tzcnt / lzcnt / SSE4.2 GPR crc32
  addForms(m, "base", ["bsf", "bsr"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-simd-v1",
    requiredCpuLevel: "x86-64-v1",
    proveExact: true,
    ctEligible: true,
  });
  addForms(m, "base", ["popcnt"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-sse4-v1",
    requiredCpuLevel: "x86-64-v2",
    proveExact: true,
    ctEligible: true,
  });
  addForms(m, "base", ["crc32"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-sse4-v1",
    requiredCpuLevel: "x86-64-v2",
    proveExact: true,
    ctEligible: true,
  });
  addForms(m, "base", ["tzcnt", "lzcnt"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredCpuLevel: "x86-64-v3",
    proveExact: true,
    ctEligible: true,
  });

  // Explicitly decoded but refused in every profile (verifyProfileMin: null)
  const alwaysRefusedV1: FormPolicyEntry = {
    verifyProfileMin: null,
    requiredCpuLevel: "x86-64-v1",
    proveExact: false,
    ctEligible: false,
  };
  addForms(m, "base", ["syscall", "cpuid", "xgetbv", "cld", "std", "pushf", "popf"], ["none"], alwaysRefusedV1);
  addForms(m, "base", ["movsb", "movsq", "stosb", "stosq", "cmpsb", "lodsb", "scasb"], ["none"], alwaysRefusedV1);
  // Unlocked `cmpxchg16b` remains permanently refused; only `lock cmpxchg16b` under `+atomic+cx16` is admitted.
  addForms(m, "base", ["cmpxchg16b"], ["mem"], {
    verifyProfileMin: null,
    requiredCpuLevel: "x86-64-v1",
    requiredCpuFeatures: ["cx16"],
    proveExact: false,
    ctEligible: false,
  });
  // Memory bit-test forms (`bt* m, r` / `bt* m, imm8`) are permanently refused: `bt m, r`
  // indexes `base + floor(sext(r) / 8)` outside ModRM width.
  addForms(m, "base", ["bt", "bts", "btr", "btc", "bswap"], ["mem"], alwaysRefusedV1);
  addForms(m, "base", ["push", "pop"], ["mem"], alwaysRefusedV1);
  addForms(m, "base", ["pop"], ["imm"], alwaysRefusedV1);

  // func-v3 scalar extensions (`bswap`, register-only `bt*`, `adc`, `sbb`, `rcl`/`rcr`,
  // `shld`/`shrd`, `cbw`/`cwde`/`cdqe`, `cmc`, and non-locked `xadd`/`cmpxchg`): dominated by
  // `func-v3`, `stream-v1`, and opt-in v2 SIMD/AVX/AVX-512 profiles without altering frozen v1 profiles.
  const funcV3Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v3",
    requiredCpuLevel: "x86-64-v1",
    proveExact: true,
    ctEligible: true,
  };
  const funcV3Havoc: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v3",
    requiredCpuLevel: "x86-64-v1",
    proveExact: false,
    ctEligible: false,
  };
  const funcV3HavocCt: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v3",
    requiredCpuLevel: "x86-64-v1",
    proveExact: false,
    ctEligible: true,
  };
  addForms(m, "base", ["bswap", "bt", "bts", "btr", "btc"], ["reg"], funcV3Exact);
  addForms(m, "base", ["adc", "sbb"], ["reg", "mem"], funcV3Exact);
  addForms(m, "base", ["rcl", "rcr"], ["reg", "mem"], funcV3HavocCt);
  addForms(m, "base", ["shld", "shrd"], ["reg", "mem"], funcV3Havoc);
  addForms(m, "base", ["cbw", "cwde", "cdqe", "cmc"], ["none"], funcV3Havoc);
  addForms(m, "base", ["xadd", "cmpxchg"], ["reg", "mem"], funcV3Havoc);

  // Opt-in ADX dual-carry-chain arithmetic (`+adx`, gated on CPUID `adx` feature bit).
  const adxV2: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v2",
    requiredProfileFeatures: ["adx"],
    requiredCpuLevel: "x86-64-v1",
    requiredCpuFeatures: ["adx"],
    proveExact: false,
    ctEligible: true,
  };
  addForms(m, "base", ["adcx", "adox"], ["reg", "mem"], adxV2);
}

/** Registers x86-64 `+atomic` locked RMW forms, `pause`, `sfence`, `mfence`, and permanently refused locked forms. */
export function registerX64AtomicForms(m: Map<string, FormPolicyEntry>): void {
  // Opt-in `+atomic` (`func-v2+atomic` and up; refused on pure v1 leaves): admits bounded,
  // naturally aligned `lock`-prefixed RMW ops, `sfence`/`mfence` barriers, and spin-wait
  // `pause`. Never `proveExact` or `ctEligible` (concurrency is outside single-threaded
  // functional/CT proofs).
  const lockedAtomicV1: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v2",
    requiredCpuLevel: "x86-64-v1",
    requiredProfileFeatures: ["atomic"],
    proveExact: false,
    ctEligible: false,
  };
  addForms(m, "base", ["pause", "sfence", "mfence"], ["none"], lockedAtomicV1);
  addLockedForms(
    m,
    ["add", "or", "and", "sub", "xor", "inc", "dec", "not", "neg", "xadd", "cmpxchg"],
    lockedAtomicV1,
  );
  // Opt-in `+atomic+cx16` (`func-v2+atomic+cx16` and up): admits 16-byte aligned
  // `lock cmpxchg16b` gated on the `cx16` CPUID feature bit (CPUID.01H:ECX[13]).
  const lockedAtomicCx16: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v2",
    requiredCpuLevel: "x86-64-v1",
    requiredProfileFeatures: ["atomic", "cx16"],
    requiredCpuFeatures: ["cx16"],
    proveExact: false,
    ctEligible: false,
  };
  addLockedForms(m, ["cmpxchg16b"], lockedAtomicCx16);
  // Carry-flag locked ops (`adc`/`sbb`) and bit-string memory ops (`bts`/`btr`/`btc`) remain
  // permanently refused (`verifyProfileMin: null`) even under `+atomic`.
  const lockedRefusedV1: FormPolicyEntry = {
    verifyProfileMin: null,
    requiredCpuLevel: "x86-64-v1",
    requiredProfileFeatures: ["atomic"],
    proveExact: false,
    ctEligible: false,
  };
  addLockedForms(m, ["adc", "sbb", "bts", "btr", "btc"], lockedRefusedV1);
}

/** Extension registrar for x86-64 hardware crypto (`+aes`, `+pclmul`, `+sha`). */
export function registerX64CryptoForms(m: Map<string, FormPolicyEntry>): void {
  // Legacy SSE AES-NI (`+aes`, `x86-64-v1` + CPUID `aes`; havoc tier until exact IR promotion, DOITM v2 fixed-time).
  const sseAes: FormPolicyEntry = {
    verifyProfileMin: "zerolang-simd-v1",
    requiredProfileFeatures: ["aes"],
    requiredCpuLevel: "x86-64-v1",
    requiredCpuFeatures: ["aes"],
    proveExact: false,
    ctEligible: true,
  };
  addForms(
    m,
    "sse",
    ["aesenc", "aesenclast", "aesdec", "aesdeclast", "aesimc", "aeskeygenassist"],
    ["reg", "mem"],
    sseAes,
  );

  // VEX-128 AES (`+aes` on AVX2+, `x86-64-v3` + CPUID `aes`).
  const vexAes: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredProfileFeatures: ["aes"],
    requiredCpuLevel: "x86-64-v3",
    requiredCpuFeatures: ["aes"],
    proveExact: false,
    ctEligible: true,
  };
  addForms(
    m,
    "vex",
    ["vaesenc", "vaesenclast", "vaesdec", "vaesdeclast", "vaesimc", "vaeskeygenassist"],
    ["reg", "mem"],
    vexAes,
  );

  // Legacy SSE PCLMULQDQ (`+pclmul`, `x86-64-v1` + CPUID `pclmulqdq`) and VEX-128 VPCLMULQDQ (`x86-64-v3` + `pclmulqdq`).
  addForms(m, "sse", ["pclmulqdq"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-simd-v1",
    requiredProfileFeatures: ["pclmul"],
    requiredCpuLevel: "x86-64-v1",
    requiredCpuFeatures: ["pclmulqdq"],
    proveExact: false,
    ctEligible: true,
  });
  addForms(m, "vex", ["vpclmulqdq"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredProfileFeatures: ["pclmul"],
    requiredCpuLevel: "x86-64-v3",
    requiredCpuFeatures: ["pclmulqdq"],
    proveExact: false,
    ctEligible: true,
  });

  // SHA-NI (`+sha`, `x86-64-v1` + CPUID `sha`).
  addForms(
    m,
    "sse",
    ["sha1rnds4", "sha1nexte", "sha1msg1", "sha1msg2", "sha256rnds2", "sha256msg1", "sha256msg2"],
    ["reg", "mem"],
    {
      verifyProfileMin: "zerolang-simd-v1",
      requiredProfileFeatures: ["sha"],
      requiredCpuLevel: "x86-64-v1",
      requiredCpuFeatures: ["sha"],
      proveExact: false,
      ctEligible: true,
    },
  );
}
