/**
 * Shared types and registration helpers for the partitioned x86-64 and AArch64
 * per-form ISA policy tables (`src/verify/isa-policy*.ts`).
 */
import type { DecodedInsn } from "../arch/insn.ts";

export type CpuLevel = "x86-64-v1" | "x86-64-v2" | "x86-64-v3" | "x86-64-v4" | "armv8-a";

export type X64ProfileFeatureId =
  | "atomic"
  | "io"
  | "mmap"
  | "threads"
  | "cx16"
  | "tls"
  | "adx"
  | "aes"
  | "pclmul"
  | "sha"
  | "vnni"
  | "vbmi"
  | "vpopcntdq"
  | "bitalg"
  | "avx512-gather";

export type Arm64ProfileFeatureId =
  | "atomic"
  | "io"
  | "mmap"
  | "threads"
  | "lse"
  | "tls"
  | "crc32"
  | "aes"
  | "pmull"
  | "sha1"
  | "sha256"
  | "fp16"
  | "dotprod"
  | "bf16"
  | "i8mm"
  | "sve"
  | "sve2";

export type ProfileFeatureId = X64ProfileFeatureId | Arm64ProfileFeatureId;

export const X64_PROFILE_FEATURES: readonly X64ProfileFeatureId[] = [
  "atomic",
  "io",
  "mmap",
  "threads",
  "cx16",
  "tls",
  "adx",
  "aes",
  "pclmul",
  "sha",
  "vnni",
  "vbmi",
  "vpopcntdq",
  "bitalg",
  "avx512-gather",
];

export const ARM64_PROFILE_FEATURES: readonly Arm64ProfileFeatureId[] = [
  "atomic",
  "io",
  "mmap",
  "threads",
  "lse",
  "tls",
  "crc32",
  "aes",
  "pmull",
  "sha1",
  "sha256",
  "fp16",
  "dotprod",
  "bf16",
  "i8mm",
  "sve",
  "sve2",
];

export type CpuFeatureBit =
  | "cx16"
  | "adx"
  | "aes"
  | "pclmulqdq"
  | "sha"
  | "avx512_vnni"
  | "avx512_vbmi"
  | "avx512_vpopcntdq"
  | "avx512_bitalg"
  | "hwcap_atomics"
  | "hwcap_crc32"
  | "hwcap_aes"
  | "hwcap_pmull"
  | "hwcap_sha1"
  | "hwcap_sha2"
  | "hwcap_fphp"
  | "hwcap_asimdhp"
  | "hwcap_asimddp"
  | "hwcap2_bf16"
  | "hwcap2_i8mm"
  | "hwcap_sve"
  | "hwcap2_sve2";

export type ParsedProfile = {
  readonly arch: "linux-x86_64" | "linux-aarch64";
  readonly base: string;
  readonly features: readonly ProfileFeatureId[];
  readonly canonicalId: string;
};

export type ProfileScope = "full" | "verify-only";

export type FormPolicyEntry = {
  verifyProfileMin: string | null;
  /**
   * Optional sibling minimal base profile(s) in a non-linear capability lattice
   * (for example `zerolang-neon-arm64-v1` alongside `zerolang-func-arm64-v2` for
   * scalar `base:ldr:lit` and opt-in AArch64 `+atomic` / `+lse`). A profile admits
   * the form if it dominates `verifyProfileMin` OR any entry here (while still
   * satisfying every `requiredProfileFeatures` flag).
   */
  verifyProfileMinAlts?: readonly string[];
  requiredCpuLevel: CpuLevel;
  /** Optional orthogonal profile `+feature` flags required in addition to `verifyProfileMin`. */
  requiredProfileFeatures?: readonly ProfileFeatureId[];
  /** Optional fine-grained hardware CPUID / HWCAP feature bits required beyond `requiredCpuLevel`. */
  requiredCpuFeatures?: readonly CpuFeatureBit[];
  proveExact: boolean;
  ctEligible: boolean;
};

export type PolicyInsnShape = DecodedInsn;

export type PolicyCheckVerdict =
  | { ok: true }
  | { ok: false; code: string; message: string; requiredProfile?: string | null };

export function addForms(
  map: Map<string, FormPolicyEntry>,
  enc: "base" | "sse" | "vex" | "evex" | "neon" | "neon_fphp" | "neon_asimdhp",
  ops: readonly string[],
  shapes: readonly string[],
  entry: FormPolicyEntry,
): void {
  for (let i = 0; i < ops.length; i++) {
    const op = ops[i] as string;
    for (let j = 0; j < shapes.length; j++) {
      map.set(enc + ":" + op + ":" + (shapes[j] as string), entry);
    }
  }
}

export function addLockedForms(
  map: Map<string, FormPolicyEntry>,
  ops: readonly string[],
  entry: FormPolicyEntry,
): void {
  for (let i = 0; i < ops.length; i++) {
    map.set("base:" + (ops[i] as string) + ":mem:lock", entry);
  }
}
