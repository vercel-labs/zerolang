/**
 * Closed per-form ISA policy tables, profile capability partial order, and independent
 * `formKey` derivation for primary and oracle decoders across x86-64 and AArch64.
 *
 * Every decoded form maps to four explicit gates:
 *   - `verifyProfileMin`: minimum profile that admits the form (or null when refused)
 *   - `requiredCpuLevel`: host CPU ISA level required to execute the form soundly
 *   - `proveExact`: whether the form lifts to exact tier for functional proving
 *   - `ctEligible`: whether the side-channel taint checker may consult latency tables
 */
import type { DecodedInsn, OracleInsn } from "../arch/insn.ts";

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

// ---------------------------------------------------------------------------
// Profile capability lattice: (baseProfile, featureSet) and scope helpers
// ---------------------------------------------------------------------------

/** Returns the rank of an x86-64 base profile in the linear v1/v2 chain, or -1 if unknown/branched. */
function x64ProfileRank(profileId: string): number {
  if (profileId === "zerolang-leaf-v1" || profileId === "zerolang-catalog-v1") return 1;
  if (profileId === "zerolang-func-v2") return 2;
  if (profileId === "zerolang-simd-v1" || profileId === "zerolang-module-v1") return 3;
  if (profileId === "zerolang-sse4-v1") return 4;
  if (profileId === "zerolang-avx2-v1") return 5;
  if (profileId === "zerolang-avx512-v1") return 6;
  return -1;
}

function isKnownX64Base(profileId: string): boolean {
  return (
    profileId === "zerolang-func-v3" ||
    profileId === "zerolang-stream-v1" ||
    profileId === "zerolang-kernel-avx512-v1" ||
    x64ProfileRank(profileId) > 0
  );
}

/**
 * Base-profile lattice order on x86-64. `zerolang-func-v3` branches above `zerolang-func-v2`
 * (adding `bswap`), and `zerolang-stream-v1` branches above `zerolang-func-v3` (expanding
 * verified streaming spans to 64 KiB without opening vector opcodes), without altering any
 * frozen v1/v2/v3 profile. `zerolang-kernel-avx512-v1` is a strict kernel subset of
 * `zerolang-avx512-v1` that denies trapping integer division (`div`/`idiv`) and legacy SSE
 * floating-point forms via per-profile `deniedForms`.
 */
function x64BaseDominates(callerBase: string, calleeBase: string): boolean {
  if (callerBase === "zerolang-stream-v1") {
    return (
      calleeBase === "zerolang-stream-v1" ||
      calleeBase === "zerolang-func-v3" ||
      calleeBase === "zerolang-func-v2" ||
      calleeBase === "zerolang-leaf-v1" ||
      calleeBase === "zerolang-catalog-v1"
    );
  }
  if (calleeBase === "zerolang-stream-v1") {
    return false;
  }
  if (callerBase === "zerolang-func-v3") {
    return (
      calleeBase === "zerolang-func-v3" ||
      calleeBase === "zerolang-func-v2" ||
      calleeBase === "zerolang-leaf-v1" ||
      calleeBase === "zerolang-catalog-v1"
    );
  }
  if (calleeBase === "zerolang-func-v3") {
    return false;
  }
  if (callerBase === "zerolang-kernel-avx512-v1") {
    return (
      calleeBase === "zerolang-kernel-avx512-v1" ||
      calleeBase === "zerolang-leaf-v1" ||
      calleeBase === "zerolang-catalog-v1"
    );
  }
  if (calleeBase === "zerolang-kernel-avx512-v1") {
    return callerBase === "zerolang-avx512-v1";
  }
  return x64ProfileRank(callerBase) >= x64ProfileRank(calleeBase);
}

/** Returns the rank of an AArch64 base profile in the linear v1 chain, or -1 if unknown/branched. */
function arm64ProfileRank(profileId: string): number {
  if (profileId === "zerolang-leaf-arm64-v1") return 1;
  if (profileId === "zerolang-neon-arm64-v1") return 2;
  return -1;
}

function isKnownArm64Base(profileId: string): boolean {
  return (
    profileId === "zerolang-func-arm64-v2" ||
    profileId === "zerolang-stream-arm64-v1" ||
    arm64ProfileRank(profileId) > 0
  );
}

/**
 * Base-profile lattice order on AArch64. `zerolang-func-arm64-v2` branches above
 * `zerolang-leaf-arm64-v1` (adding carry arithmetic `adc`/`adcs`/`sbc`/`sbcs`/`ngc`/`ngcs`),
 * and `zerolang-stream-arm64-v1` branches above `zerolang-func-arm64-v2` (expanding verified
 * streaming spans to 64 KiB without opening NEON), without altering any frozen v1/v2 profile.
 */
function arm64BaseDominates(callerBase: string, calleeBase: string): boolean {
  if (callerBase === "zerolang-stream-arm64-v1") {
    return (
      calleeBase === "zerolang-stream-arm64-v1" ||
      calleeBase === "zerolang-func-arm64-v2" ||
      calleeBase === "zerolang-leaf-arm64-v1"
    );
  }
  if (calleeBase === "zerolang-stream-arm64-v1") {
    return false;
  }
  if (callerBase === "zerolang-func-arm64-v2") {
    return calleeBase === "zerolang-func-arm64-v2" || calleeBase === "zerolang-leaf-arm64-v1";
  }
  if (calleeBase === "zerolang-func-arm64-v2") {
    return false;
  }
  return arm64ProfileRank(callerBase) >= arm64ProfileRank(calleeBase);
}

function isKnownX64Feature(name: string): name is X64ProfileFeatureId {
  return (X64_PROFILE_FEATURES as readonly string[]).indexOf(name) >= 0;
}

function isKnownArm64Feature(name: string): name is Arm64ProfileFeatureId {
  return (ARM64_PROFILE_FEATURES as readonly string[]).indexOf(name) >= 0;
}

function isPureLeafBase(base: string): boolean {
  return base === "zerolang-leaf-v1" || base === "zerolang-catalog-v1" || base === "zerolang-leaf-arm64-v1";
}

function isSyscallCapabilityFeature(feat: ProfileFeatureId): boolean {
  return feat === "io" || feat === "mmap" || feat === "threads";
}

/**
 * Computes the closed `allowedSideEffects` list for a base profile plus validated opt-in
 * capability features (`+io`, `+mmap`, `+threads`). Frozen base profiles remain untouched
 * when no syscall capability feature is requested.
 */
export function sideEffectsForProfileFeatures(
  baseSideEffects: readonly string[],
  features: readonly ProfileFeatureId[],
): readonly string[] {
  let hasSys = false;
  for (let i = 0; i < features.length; i++) {
    if (isSyscallCapabilityFeature(features[i]!)) {
      hasSys = true;
      break;
    }
  }
  if (!hasSys) return baseSideEffects;

  const out: string[] = [];
  const push = (cls: string): void => {
    if (out.indexOf(cls) < 0) out.push(cls);
  };
  for (let i = 0; i < baseSideEffects.length; i++) push(baseSideEffects[i]!);
  for (let i = 0; i < features.length; i++) {
    const f = features[i]!;
    if (f === "io") {
      push("syscall:read");
      push("syscall:write");
      push("syscall:exit");
    } else if (f === "mmap") {
      push("syscall:mmap_rw");
      push("syscall:mprotect");
      push("syscall:seccomp");
    } else if (f === "threads") {
      push("syscall:futex");
      push("syscall:clone");
    }
  }
  return out;
}

/**
 * Parses a native profile specification `<base>[+<feature>...]` into its validated
 * architecture, base profile, sorted unique feature list, and canonical identifier.
 * Fails closed (`null`) on unknown bases, unknown features, empty segments, duplicates,
 * cross-architecture features, or syscall features (`+io`/`+mmap`/`+threads`) on pure v1 leaves.
 */
export function parseProfileSpec(profileId: string): ParsedProfile | null {
  if (profileId.length === 0) return null;
  const parts = profileId.split("+");
  const base = parts[0] as string;
  if (base.length === 0) return null;

  const isX64 = isKnownX64Base(base);
  const isArm64 = !isX64 && isKnownArm64Base(base);
  if (!isX64 && !isArm64) return null;

  const arch: "linux-x86_64" | "linux-aarch64" = isX64 ? "linux-x86_64" : "linux-aarch64";
  if (parts.length === 1) {
    return { arch, base, features: [], canonicalId: base };
  }

  const pureLeaf = isPureLeafBase(base);
  const seen: ProfileFeatureId[] = [];
  for (let i = 1; i < parts.length; i++) {
    const raw = parts[i] as string;
    if (raw.length === 0) return null;
    if (isX64) {
      if (!isKnownX64Feature(raw)) return null;
    } else if (!isKnownArm64Feature(raw)) {
      return null;
    }
    const feat = raw as ProfileFeatureId;
    if (pureLeaf && isSyscallCapabilityFeature(feat)) return null;
    if (seen.indexOf(feat) >= 0) return null;
    seen.push(feat);
  }
  seen.sort();
  return {
    arch,
    base,
    features: seen,
    canonicalId: base + "+" + seen.join("+"),
  };
}

/**
 * Capability lattice containment: true when `callerProfileId` has the same architecture as
 * `calleeProfileId`, its base profile dominates `callee`'s base, and its feature set is a
 * superset of `callee`'s feature set. Fails closed (`false`) on any unknown base or feature.
 */
export function profileAdmits(callerProfileId: string, calleeProfileId: string): boolean {
  const caller = parseProfileSpec(callerProfileId);
  const callee = parseProfileSpec(calleeProfileId);
  if (caller === null || callee === null) return false;
  if (caller.arch !== callee.arch) return false;

  const baseOk =
    caller.arch === "linux-x86_64"
      ? x64BaseDominates(caller.base, callee.base)
      : arm64BaseDominates(caller.base, callee.base);
  if (!baseOk) return false;

  for (let i = 0; i < callee.features.length; i++) {
    if (caller.features.indexOf(callee.features[i] as ProfileFeatureId) < 0) {
      return false;
    }
  }
  return true;
}

/** Canonical minimum profile specification required by a policy entry, or null when refused. */
export function requiredProfileSpecForForm(entry: FormPolicyEntry): string | null {
  if (entry.verifyProfileMin === null) return null;
  const reqFeats = entry.requiredProfileFeatures;
  if (reqFeats === undefined || reqFeats.length === 0) {
    return entry.verifyProfileMin;
  }
  const sorted = reqFeats.slice().sort();
  return entry.verifyProfileMin + "+" + sorted.join("+");
}

const KERNEL_AVX512_DENIED_FORMS: ReadonlySet<string> = new Set([
  // Integer division (`#DE` on zero divisor or INT_MIN / -1)
  "base:div:reg", "base:div:mem", "base:idiv:reg", "base:idiv:mem",
  // Legacy SSE scalar/packed FP forms (prevent unguarded FP divide and AVX/SSE transition stalls)
  "sse:addps:reg", "sse:addps:mem", "sse:addss:reg", "sse:addss:mem", "sse:addsd:reg", "sse:addsd:mem",
  "sse:subps:reg", "sse:subps:mem", "sse:subss:reg", "sse:subss:mem", "sse:subsd:reg", "sse:subsd:mem",
  "sse:mulps:reg", "sse:mulps:mem", "sse:mulss:reg", "sse:mulss:mem", "sse:mulsd:reg", "sse:mulsd:mem",
  "sse:divps:reg", "sse:divps:mem", "sse:divss:reg", "sse:divss:mem", "sse:divsd:reg", "sse:divsd:mem",
  "sse:sqrtps:reg", "sse:sqrtps:mem", "sse:sqrtss:reg", "sse:sqrtss:mem", "sse:sqrtsd:reg", "sse:sqrtsd:mem",
  "sse:rsqrtps:reg", "sse:rsqrtps:mem", "sse:rsqrtss:reg", "sse:rsqrtss:mem",
  "sse:rcpps:reg", "sse:rcpps:mem", "sse:rcpss:reg", "sse:rcpss:mem",
  "sse:minps:reg", "sse:minps:mem", "sse:minss:reg", "sse:minss:mem", "sse:minsd:reg", "sse:minsd:mem",
  "sse:maxps:reg", "sse:maxps:mem", "sse:maxss:reg", "sse:maxss:mem", "sse:maxsd:reg", "sse:maxsd:mem",
  "sse:comiss:reg", "sse:comiss:mem", "sse:ucomiss:reg", "sse:ucomiss:mem",
  "sse:comisd:reg", "sse:comisd:mem", "sse:ucomisd:reg", "sse:ucomisd:mem",
  "sse:cmpps:reg", "sse:cmpps:mem", "sse:cmpss:reg", "sse:cmpss:mem", "sse:cmpsd:reg", "sse:cmpsd:mem",
  "sse:cvtsi2ss:reg", "sse:cvtsi2ss:mem", "sse:cvttss2si:reg", "sse:cvttss2si:mem", "sse:cvtss2si:reg", "sse:cvtss2si:mem",
  "sse:cvtdq2ps:reg", "sse:cvtdq2ps:mem", "sse:cvtps2dq:reg", "sse:cvtps2dq:mem", "sse:cvttps2dq:reg", "sse:cvttps2dq:mem",
  "sse:cvtsi2sd:reg", "sse:cvtsi2sd:mem", "sse:cvttsd2si:reg", "sse:cvttsd2si:mem", "sse:cvtsd2si:reg", "sse:cvtsd2si:mem",
  "sse:cvtsd2ss:reg", "sse:cvtsd2ss:mem", "sse:cvtss2sd:reg", "sse:cvtss2sd:mem",
]);

/** True when `profileId`'s base profile explicitly denies `formKey` regardless of lattice rank. */
export function isFormDeniedByProfile(profileId: string, formKey: string): boolean {
  const parsed = parseProfileSpec(profileId);
  if (parsed === null) return false;
  if (parsed.base === "zerolang-kernel-avx512-v1") {
    return KERNEL_AVX512_DENIED_FORMS.has(formKey);
  }
  return false;
}

/** True when `profileId` satisfies both the base profile and required feature set of `entry`, and does not deny `formKey`. */
export function formAdmittedByProfile(profileId: string, entry: FormPolicyEntry, formKey?: string): boolean {
  if (formKey !== undefined && isFormDeniedByProfile(profileId, formKey)) return false;
  const req = requiredProfileSpecForForm(entry);
  if (req === null) return false;
  const parsed = parseProfileSpec(profileId);
  if (parsed !== null && parsed.base === "zerolang-kernel-avx512-v1") {
    const eff =
      parsed.features.length === 0
        ? "zerolang-avx512-v1"
        : "zerolang-avx512-v1+" + parsed.features.join("+");
    return profileAdmits(eff, req);
  }
  return profileAdmits(profileId, req);
}

/** True when the profile admits vector instructions and float/vector contract parameters. */
export function profileAllowsVector(profileId: string | null): boolean {
  if (profileId === null) return false;
  const parsed = parseProfileSpec(profileId);
  if (parsed === null) return false;
  return (
    parsed.base === "zerolang-simd-v1" ||
    parsed.base === "zerolang-module-v1" ||
    parsed.base === "zerolang-sse4-v1" ||
    parsed.base === "zerolang-avx2-v1" ||
    parsed.base === "zerolang-avx512-v1" ||
    parsed.base === "zerolang-kernel-avx512-v1" ||
    parsed.base === "zerolang-neon-arm64-v1"
  );
}

/**
 * True when a v2 contract under `profileId` partitions all vector registers (`xmm`/`v`)
 * across `abi.clobbers` and `abi.preserves`. `zerolang-avx512-v1` tracks opmasks (`k0`-`k7`)
 * separately without requiring full 32-register vector partitioning.
 */
export function profileTracksVectorPartition(profileId: string | null): boolean {
  if (profileId === null) return false;
  const parsed = parseProfileSpec(profileId);
  if (parsed === null) return false;
  return (
    parsed.base === "zerolang-simd-v1" ||
    parsed.base === "zerolang-sse4-v1" ||
    parsed.base === "zerolang-avx2-v1" ||
    parsed.base === "zerolang-neon-arm64-v1"
  );
}

/** True when the profile tracks AVX-512 opmask registers (`k0`-`k7`). */
export function profileAllowsKmask(profileId: string | null): boolean {
  if (profileId === null) return false;
  const parsed = parseProfileSpec(profileId);
  return parsed !== null && (parsed.base === "zerolang-avx512-v1" || parsed.base === "zerolang-kernel-avx512-v1");
}

/** Scope of a profile: all shipped ISA profiles (including `zerolang-avx512-v1`) support full verification, projects, ELF, and proving. */
export function profileScope(_profileId: string): ProfileScope {
  return "full";
}

/** True when `profileId` is accepted for projects (`create`, `verify --project`, `verify-elf`). */
export function isProjectSupportedProfile(profileId: string): boolean {
  return profileScope(profileId) === "full";
}

/** True when `profileId` is accepted for functional proving (`--mode functional` / `--mode full`). */
export function isProveFunctionalSupportedProfile(profileId: string): boolean {
  return profileScope(profileId) === "full";
}

// ---------------------------------------------------------------------------
// Independent `formKey` derivation for x86-64 (primary decoder vs oracle)
// ---------------------------------------------------------------------------

const X64_JCC_SET: ReadonlySet<string> = new Set([
  "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
  "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle",
  "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz",
]);

function normalizeX64MnemonicForKey(raw: string): string {
  const m = raw.toLowerCase();
  if (m === "jcc" || X64_JCC_SET.has(m)) return "jcc";
  if (m === "setcc" || (m.startsWith("set") && m.length >= 4 && m.length <= 6)) return "setcc";
  if (m === "cmovcc" || (m.startsWith("cmov") && m.length >= 5 && m.length <= 7)) return "cmovcc";
  if (m === "movabs") return "mov";
  if (m === "movsxd") return "movsx";
  if (m === "sal") return "shl";
  if (m === "pushfq") return "pushf";
  if (m === "popfq") return "popf";
  if (m === "rep movsb" || m === "rep stosb" || m === "rep movsq" || m === "rep stosq") {
    return m.slice(4);
  }
  if (m.startsWith("rep ")) return m.slice(4);
  if (m.startsWith("repe ")) return m.slice(5);
  if (m.startsWith("repne ")) return m.slice(6);
  if (m.startsWith("lock ")) return m.slice(5);
  if (m === "vpcmpb" || m === "vpcmpub" || m === "vpcmpequb" || m === "vpcmpgtub" ||
      m === "vpcmpltb" || m === "vpcmpltub" || m === "vpcmpleb" || m === "vpcmpleub" ||
      m === "vpcmpneqb" || m === "vpcmpnequb" || m === "vpcmpnltb" || m === "vpcmpnltub" ||
      m === "vpcmpnleb" || m === "vpcmpnleub" || m === "vpcmpfalseb" || m === "vpcmptrueb") {
    return "vpcmpb";
  }
  return m;
}

function x64EncodingFromClass(opClass: string): "base" | "sse" | "vex" | "evex" {
  if (opClass.startsWith("evex_")) return "evex";
  if (opClass.startsWith("avx_") || opClass === "bmi" || opClass === "kmask") return "vex";
  if (opClass.startsWith("sse_")) return "sse";
  return "base";
}

function firstOpcodeInfoFromHex(bytesHex: string): {
  firstByte: number;
  hasLock: boolean;
  hasAddr32: boolean;
} {
  const parts = bytesHex.trim().split(" ");
  let hasLock = false;
  let hasAddr32 = false;
  let firstByte = -1;
  for (let i = 0; i < parts.length; i++) {
    const b = parseInt(parts[i] as string, 16);
    if (!Number.isInteger(b)) continue;
    if (b === 0xf0) {
      hasLock = true;
      continue;
    }
    if (b === 0x67) {
      hasAddr32 = true;
      continue;
    }
    if (
      b === 0x66 || b === 0xf2 || b === 0xf3 || b === 0x2e || b === 0x3e || b === 0x26 || b === 0x64 || b === 0x65 ||
      (b >= 0x40 && b <= 0x4f)
    ) {
      continue;
    }
    firstByte = b;
    break;
  }
  return { firstByte, hasLock, hasAddr32 };
}

const SSE_MNEMONICS: ReadonlySet<string> = new Set([
  "movaps", "movups", "movapd", "movupd", "movss", "movsd",
  "movlps", "movhps", "movlpd", "movhpd", "movhlps", "movlhps",
  "movmskps", "movmskpd", "movdqa", "movdqu", "movd", "movq",
  "addps", "addpd", "addss", "addsd", "subps", "subpd", "subss", "subsd", "mulps", "mulpd", "mulss", "mulsd", "divps", "divpd", "divss", "divsd",
  "sqrtps", "sqrtpd", "sqrtss", "sqrtsd", "rsqrtps", "rsqrtss", "rcpps", "rcpss",
  "minps", "minpd", "minss", "minsd", "maxps", "maxpd", "maxss", "maxsd",
  "cmppd", "shufpd", "unpcklpd", "unpckhpd", "cvtpd2ps", "cvtps2pd", "cvtss2sd", "cvtsd2ss",
  "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si",
  "paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq",
  "paddusb", "paddusw", "psubusb", "psubusw", "paddsb", "paddsw", "psubsb", "psubsw",
  "pminub", "pmaxub", "pminsw", "pmaxsw", "pmullw", "pmuludq", "psadbw",
  "andps", "andnps", "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd",
  "pand", "pandn", "por", "pxor",
  "comiss", "ucomiss", "comisd", "ucomisd", "cmpps", "cmpss", "cmpsd",
  "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpgtb", "pcmpgtw", "pcmpgtd",
  "shufps", "unpcklps", "unpckhps",
  "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd", "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
  "pshufd", "pshuflw", "pshufhw", "pshufb",
  "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad", "pslldq", "psrldq",
  "pmovmskb",
  "cvtsi2ss", "cvttss2si", "cvtss2si", "cvtdq2ps", "cvtps2dq", "cvttps2dq",
  "cvtsi2sd", "cvttsd2si", "cvtsd2si", "cvtsd2ss", "cvtss2sd",
  "packsswb", "packssdw", "packuswb",
  // SSE3 / SSSE3 / SSE4.1 / SSE4.2
  "lddqu", "movddup", "movsldup", "movshdup",
  "phaddw", "phaddd", "phsubw", "phsubd", "pmaddubsw",
  "psignb", "psignw", "psignd", "pabsb", "pabsw", "pabsd",
  "palignr", "pblendw", "ptest",
  "pcmpeqq", "pcmpgtq", "packusdw",
  "pminsb", "pminsd", "pminuw", "pminud",
  "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud",
  "pmulld", "phminposuw", "pinsrw",
  "pmovsxbw", "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq",
  "pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwd", "pmovzxwq", "pmovzxdq",
]);

function splitTopLevelCommas(text: string): string[] {
  const trimmed = text.trim();
  if (trimmed.length === 0) return [];
  const out: string[] = [];
  let start = 0;
  let depth = 0;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed.charAt(i);
    if (ch === "[" || ch === "{") depth += 1;
    else if (ch === "]" || ch === "}") depth -= 1;
    else if (ch === "," && depth === 0) {
      out.push(trimmed.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(trimmed.slice(start).trim());
  return out;
}

function isImmText(op: string): boolean {
  if (op.length === 0) return false;
  if (op.indexOf("[") >= 0) return false;
  return /^-?(0x[0-9a-fA-F]+|[0-9]+)$/.test(op);
}

/**
 * Derives the canonical x86-64 `formKey` (`encoding:op:shape`) from `decode-x64.ts` facts.
 */
export function deriveX64FormKeyFromDecoded(insn: PolicyInsnShape): string {
  const enc = x64EncodingFromClass(insn.opClass);
  const op = normalizeX64MnemonicForKey(insn.opName);
  const mems = insn.memAccess ?? [];
  let shape = "reg";

  if (op === "push" || op === "pop") {
    const isImm = insn.immediate !== null && insn.immediate !== undefined;
    const isMem = mems.length > 1;
    if (isImm) shape = "imm";
    else if (isMem) shape = "mem";
    else shape = "reg";
  } else if (op === "imul") {
    shape = insn.dstReg === null ? "implicit" : mems.length > 0 ? "mem" : "reg";
  } else if (op === "ret" || op === "nop" || op === "pause" || op === "syscall" ||
             op === "cpuid" || op === "xgetbv" || op === "endbr64" || op === "vzeroupper" ||
             op === "clc" || op === "stc" || op === "cld" || op === "std" || op === "cmc" ||
             op === "pushf" || op === "popf" || op === "cdq" || op === "cqo" || op === "cwd" ||
             op === "cbw" || op === "cwde" || op === "cdqe" || op === "leave" ||
             op === "movsb" || op === "movsq" || op === "stosb" || op === "stosq" ||
             op === "cmpsb" || op === "lodsb" || op === "scasb") {
    shape = "none";
  } else if (op === "jmp" || op === "jcc" || op === "call") {
    if (insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") {
      shape = mems.length > 0 ? "ind-mem" : "ind-reg";
    } else {
      shape = "rel";
    }
  } else if (mems.length > 0) {
    shape = "mem";
  } else {
    shape = "reg";
  }

  let key = enc + ":" + op + ":" + shape;
  if (insn.lockPrefix === true) key += ":lock";
  if (insn.addr32 === true) key += ":a32";
  return key;
}

/**
 * Independently derives the canonical x86-64 `formKey` from `oracle-x64.ts`'s `OracleInsn`.
 */
export function deriveX64FormKeyFromOracle(oracle: OracleInsn): string {
  const info = firstOpcodeInfoFromHex(oracle.bytesHex);
  const rawLower = oracle.mnemonic.toLowerCase();
  const hasLock = info.hasLock || rawLower.startsWith("lock ");
  const op = normalizeX64MnemonicForKey(oracle.mnemonic);

  let enc: "base" | "sse" | "vex" | "evex" = "base";
  if (info.firstByte === 0x62) {
    enc = "evex";
  } else if (info.firstByte === 0xc4 || info.firstByte === 0xc5) {
    enc = "vex";
  } else if (SSE_MNEMONICS.has(op) && ((op !== "movsd" && op !== "cmpsd") || info.firstByte === 0x0f)) {
    enc = "sse";
  }

  const ops = splitTopLevelCommas(oracle.operands);
  const hasMem = oracle.operands.indexOf("[") >= 0;
  let shape = "reg";

  if (op === "push" || op === "pop") {
    if (hasMem) shape = "mem";
    else if (ops.length === 1 && isImmText(ops[0] as string)) shape = "imm";
    else shape = "reg";
  } else if (op === "imul") {
    shape = ops.length === 1 ? "implicit" : hasMem ? "mem" : "reg";
  } else if (op === "ret" || op === "nop" || op === "pause" || op === "syscall" ||
             op === "cpuid" || op === "xgetbv" || op === "endbr64" || op === "vzeroupper" ||
             op === "clc" || op === "stc" || op === "cld" || op === "std" || op === "cmc" ||
             op === "pushf" || op === "popf" || op === "cdq" || op === "cqo" || op === "cwd" ||
             op === "cbw" || op === "cwde" || op === "cdqe" || op === "leave" ||
             op === "movsb" || op === "movsq" || op === "stosb" || op === "stosq" ||
             op === "cmpsb" || op === "lodsb" || op === "scasb") {
    shape = "none";
  } else if (op === "jmp" || op === "jcc" || op === "call") {
    if ((op === "jmp" || op === "call") && ops.length === 1 && !isImmText(ops[0] as string)) {
      shape = hasMem ? "ind-mem" : "ind-reg";
    } else {
      shape = "rel";
    }
  } else if (hasMem) {
    shape = "mem";
  } else {
    shape = "reg";
  }

  let key = enc + ":" + op + ":" + shape;
  if (hasLock) key += ":lock";
  if (info.hasAddr32) key += ":a32";
  return key;
}

// ---------------------------------------------------------------------------
// Independent `formKey` derivation for AArch64 (primary decoder vs oracle)
// ---------------------------------------------------------------------------

function normalizeArm64MnemonicForKey(raw: string): string {
  const m = raw.toLowerCase();
  if (m.startsWith("b.") || m === "b.cc") return "b.cc";
  if (m === "bti" || m.startsWith("bti ")) return "bti";
  return m;
}

function hasArm64MemOperand(operands: string): boolean {
  const ops = splitTopLevelCommas(operands);
  for (let i = 0; i < ops.length; i++) {
    if ((ops[i] as string).startsWith("[")) {
      return true;
    }
  }
  return false;
}

function arm64ShapeFromDecoded(insn: PolicyInsnShape): string {
  const op = normalizeArm64MnemonicForKey(insn.opName);
  if (insn.opClass === "ldr_lit") return "lit";
  if (insn.opClass === "jmp" || insn.opClass === "call" || insn.opClass === "jcc") return "rel";
  if (op === "ret" || op === "retaa" || op === "retab" || op === "nop" || op === "yield" ||
      op === "bti" || op === "paciasp" || op === "autiasp" || op === "pacibsp" || op === "autibsp" ||
      op === "xpaclri" || op === "svc" || op === "dmb" || op === "dsb" || op === "isb" ||
      op === "ssbb" || op === "pssbb" || op === "dfb") {
    return "none";
  }
  const mems = insn.memAccess ?? [];
  return mems.length > 0 ? "mem" : "reg";
}

export function deriveArm64FormKeyFromDecoded(insn: PolicyInsnShape): string {
  const enc = insn.opClass.startsWith("neon_") ? "neon" : "base";
  const op = normalizeArm64MnemonicForKey(insn.opName);
  return enc + ":" + op + ":" + arm64ShapeFromDecoded(insn);
}

export function deriveArm64FormKeyFromOracle(oracle: OracleInsn, opClass: string): string {
  const enc = opClass.startsWith("neon_") ? "neon" : "base";
  const op = normalizeArm64MnemonicForKey(oracle.mnemonic);
  let shape = "reg";
  if (opClass === "ldr_lit") shape = "lit";
  else if (opClass === "jmp" || opClass === "call" || opClass === "jcc") shape = "rel";
  else if (op === "ret" || op === "retaa" || op === "retab" || op === "nop" || op === "yield" ||
           op === "bti" || op === "paciasp" || op === "autiasp" || op === "pacibsp" || op === "autibsp" ||
           op === "xpaclri" || op === "svc" || op === "dmb" || op === "dsb" || op === "isb" ||
           op === "ssbb" || op === "pssbb" || op === "dfb") {
    shape = "none";
  } else if (hasArm64MemOperand(oracle.operands)) {
    shape = "mem";
  }
  return enc + ":" + op + ":" + shape;
}

// ---------------------------------------------------------------------------
// Closed x86-64 per-form policy table
// ---------------------------------------------------------------------------

let x64FormPolicyCache: ReadonlyMap<string, FormPolicyEntry> | null = null;

function getX64FormPolicy(): ReadonlyMap<string, FormPolicyEntry> {
  if (x64FormPolicyCache === null) {
    x64FormPolicyCache = buildX64FormPolicy();
  }
  return x64FormPolicyCache;
}

function addForms(
  map: Map<string, FormPolicyEntry>,
  enc: "base" | "sse" | "vex" | "evex" | "neon",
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

function addLockedForms(
  map: Map<string, FormPolicyEntry>,
  ops: readonly string[],
  entry: FormPolicyEntry,
): void {
  for (let i = 0; i < ops.length; i++) {
    map.set("base:" + (ops[i] as string) + ":mem:lock", entry);
  }
}

function buildX64FormPolicy(): Map<string, FormPolicyEntry> {
  const m = new Map<string, FormPolicyEntry>();

  // Core scalar leaf-v1 forms (x86-64-v1, exact tier, CT eligible)
  const leafScalar: FormPolicyEntry = {
    verifyProfileMin: "zerolang-leaf-v1",
    requiredCpuLevel: "x86-64-v1",
    proveExact: true,
    ctEligible: true,
  };
  addForms(m, "base", ["mov", "movzx", "movsx", "add", "sub", "and", "or", "xor", "cmp", "test", "inc", "dec", "not", "neg", "shl", "shr", "sar", "setcc", "cmovcc"], ["reg", "mem"], leafScalar);
  addForms(m, "base", ["lea"], ["mem"], leafScalar);
  addForms(m, "base", ["imul"], ["reg", "mem"], leafScalar);
  addForms(m, "base", ["push", "pop"], ["reg"], leafScalar);
  addForms(m, "base", ["jmp", "jcc", "call"], ["rel"], leafScalar);
  addForms(m, "base", ["jmp"], ["ind-reg", "ind-mem"], leafScalar);
  addForms(m, "base", ["ret", "nop", "endbr64"], ["none"], leafScalar);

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
  addForms(m, "base", ["xchg"], ["reg", "mem"], funcScalarHavoc);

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
  addForms(m, "sse", [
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
  ], ["reg", "mem"], simdIntExact);
  addForms(m, "sse", [
    "movaps", "movups", "movapd", "movupd", "movss", "movsd",
    "movlps", "movhps", "movlpd", "movhpd", "movhlps", "movlhps", "movmskps",
    "andps", "andnps", "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd",
    "addps", "addss", "addsd", "subps", "subss", "subsd", "mulps", "mulss", "mulsd", "divps", "divss", "divsd",
    "sqrtps", "sqrtss", "sqrtsd", "rsqrtps", "rsqrtss", "rcpps", "rcpss",
    "minps", "minss", "minsd", "maxps", "maxss", "maxsd",
    "comiss", "ucomiss", "comisd", "ucomisd", "cmpps", "cmpss", "cmpsd",
    "shufps", "unpcklps", "unpckhps",
    "cvtsi2ss", "cvttss2si", "cvtss2si", "cvtdq2ps", "cvtps2dq", "cvttps2dq",
    "cvtsi2sd", "cvttsd2si", "cvtsd2si", "cvtsd2ss", "cvtss2sd",
  ], ["reg", "mem"], simdFpHavoc);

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
  addForms(m, "sse", [
    "palignr", "ptest",
    "pminsb", "pminsd", "pminuw", "pminud",
    "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud",
    "pmulld", "pcmpeqq", "pcmpgtq", "packusdw",
    "pmovzxwd",
  ], ["reg", "mem"], sse4Exact);
  addForms(m, "sse", [
    "movddup", "movsldup", "movshdup",
    "phaddw", "phaddd", "phsubw", "phsubd", "pmaddubsw",
    "psignb", "psignw", "psignd", "pabsb", "pabsw", "pabsd",
    "pmovsxbw", "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq",
    "pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwq", "pmovzxdq",
    "pblendw",
  ], ["reg", "mem"], sse4Havoc);
  // SSE4.2 CRC32 (GPR instruction; absent from Intel ID 768547 so variable-time in CT tables)
  addForms(m, "base", ["crc32"], ["reg", "mem"], sse4Exact);

  // Scalar bitscan bsf/bsr promoted to exact tier under zerolang-simd-v1 (baseline x86-64-v1)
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
  addForms(m, "base", ["tzcnt", "lzcnt"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredCpuLevel: "x86-64-v3",
    proveExact: true,
    ctEligible: true,
  });

  // VEX AVX2 integer forms, BMI1 bit-manipulation forms, and vzeroupper promoted to
  // the exact tier under zerolang-avx2-v1 (x86-64-v3). VEX.128 destinations zero bits 255:128.
  const avx2Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredCpuLevel: "x86-64-v3",
    proveExact: true,
    ctEligible: true,
  };
  addForms(m, "vex", [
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
  ], ["reg", "mem"], avx2Exact);
  addForms(m, "vex", ["vzeroupper"], ["none"], avx2Exact);

  // VEX forms outside the exact prover subset stay in the havoc tier.
  const avx2Havoc: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredCpuLevel: "x86-64-v3",
    proveExact: false,
    ctEligible: true,
  };
  addForms(m, "vex", ["bzhi"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx2-v1",
    requiredCpuLevel: "x86-64-v3",
    proveExact: true,
    ctEligible: true,
  });
  addForms(m, "vex", ["shlx"], ["reg", "mem"], {
    ...avx2Havoc,
    proveExact: true,
    ctEligible: true,
  });
  addForms(m, "vex", ["vpmaddubsw", "bextr"], ["reg", "mem"], avx2Havoc);

  // AVX-512 exact forms: VEX-encoded kmask AND EVEX integer forms require x86-64-v4
  const avx512Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredCpuLevel: "x86-64-v4",
    proveExact: true,
    ctEligible: true,
  };
  addForms(m, "vex", [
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
  ], ["reg", "mem"], avx512Exact);
  addForms(m, "evex", [
    "vpandd", "vpandnd", "vpord", "vpxord",
    "vpandq", "vpandnq", "vporq", "vpxorq",
    "vpaddb", "vpaddq", "vpsubb", "vpminub", "vpmaxub", "vpmulld",
    "vpsrlw", "vpsrld", "vpslld", "vpsrldq", "vpsllvd",
    "vpshufb", "vpmovzxwd",
    "vpbroadcastb", "vpbroadcastd", "vpbroadcastq", "vbroadcasti32x4",
    "vmovdqu8", "vmovdqu32", "vmovdqu64", "vmovdqa64",
    "vpcmpeqb", "vpcmpgtb", "vpcmpb", "vpcmpub", "vptestmb", "vptestnmb", "vptestmd", "vptestmq",
    "vpmovb2m",
  ], ["reg", "mem"], avx512Exact);
  // AVX-512 VNNI exact integer dot-product accumulate (`+vnni` profile feature + `avx512_vnni` CPUID bit)
  addForms(m, "evex", ["vpdpbusd"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredProfileFeatures: ["vnni"],
    requiredCpuLevel: "x86-64-v4",
    requiredCpuFeatures: ["avx512_vnni"],
    proveExact: true,
    ctEligible: true,
  });
  // AVX-512 FP32/FP16 kernel conversion & arithmetic forms (havoc tier for integer proving; structurally verified)
  addForms(m, "evex", ["vcvtph2ps", "vcvtdq2ps", "vmulps", "vfmadd231ps"], ["reg", "mem"], {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredCpuLevel: "x86-64-v4",
    proveExact: false,
    ctEligible: true,
  });

  // Explicitly decoded but refused in every profile (verifyProfileMin: null)
  const alwaysRefusedV1: FormPolicyEntry = {
    verifyProfileMin: null,
    requiredCpuLevel: "x86-64-v1",
    proveExact: false,
    ctEligible: false,
  };
  addForms(m, "base", ["syscall", "cpuid", "xgetbv", "cld", "std", "cmc", "pushf", "popf"], ["none"], alwaysRefusedV1);
  addForms(m, "base", ["movsb", "movsq", "stosb", "stosq", "cmpsb", "lodsb", "scasb"], ["none"], alwaysRefusedV1);
  addForms(m, "base", ["xadd", "cmpxchg"], ["reg", "mem"], alwaysRefusedV1);
  // Memory bit-test forms (`bt* m, r` / `bt* m, imm8`) are permanently refused: `bt m, r`
  // indexes `base + floor(sext(r) / 8)` outside ModRM width.
  addForms(m, "base", ["bt", "bts", "btr", "btc", "bswap"], ["mem"], alwaysRefusedV1);
  const funcV3Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v3",
    requiredCpuLevel: "x86-64-v1",
    proveExact: true,
    ctEligible: true,
  };
  addForms(m, "base", ["bswap", "bt", "bts", "btr", "btc"], ["reg"], funcV3Exact);
  addForms(m, "base", ["adc", "sbb"], ["reg", "mem"], funcV3Exact);
  addForms(m, "base", ["push", "pop"], ["imm", "mem"], alwaysRefusedV1);
  // Opt-in `+atomic` (`func-v2+atomic` and up; refused on pure v1 leaves): admits bounded,
  // naturally aligned `lock`-prefixed RMW ops and spin-wait `pause`. Never `proveExact` or
  // `ctEligible` (concurrency is outside single-threaded functional/CT proofs).
  const lockedAtomicV1: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-v2",
    requiredCpuLevel: "x86-64-v1",
    requiredProfileFeatures: ["atomic"],
    proveExact: false,
    ctEligible: false,
  };
  addForms(m, "base", ["pause"], ["none"], lockedAtomicV1);
  addLockedForms(
    m,
    ["add", "or", "and", "sub", "xor", "inc", "dec", "not", "neg", "xadd", "cmpxchg"],
    lockedAtomicV1,
  );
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
  addForms(m, "evex", ["vpgatherdd"], ["mem"], {
    verifyProfileMin: null,
    requiredCpuLevel: "x86-64-v4",
    proveExact: false,
    ctEligible: false,
  });

  return m;
}

/** Looks up the closed policy entry for a decoded x86-64 instruction, or null when unmapped. */
export function lookupX64FormPolicy(insn: PolicyInsnShape): FormPolicyEntry | null {
  const key = insn.formKey ?? deriveX64FormKeyFromDecoded(insn);
  return getX64FormPolicy().get(key) ?? null;
}

/**
 * Side-channel pre-lookup gate: true only when the form is explicitly marked `ctEligible`
 * in the closed policy table.
 */
export function isX64FormCtEligible(insn: PolicyInsnShape): boolean {
  const entry = lookupX64FormPolicy(insn);
  return entry !== null && entry.ctEligible === true;
}

// ---------------------------------------------------------------------------
// Closed AArch64 per-form policy table
// ---------------------------------------------------------------------------

let arm64FormPolicyCache: ReadonlyMap<string, FormPolicyEntry> | null = null;

function getArm64FormPolicy(): ReadonlyMap<string, FormPolicyEntry> {
  if (arm64FormPolicyCache === null) {
    arm64FormPolicyCache = buildArm64FormPolicy();
  }
  return arm64FormPolicyCache;
}

function buildArm64FormPolicy(): Map<string, FormPolicyEntry> {
  const m = new Map<string, FormPolicyEntry>();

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
  const neonArm64: FormPolicyEntry = {
    verifyProfileMin: "zerolang-neon-arm64-v1",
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
  addForms(m, "base", [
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
  ], ["reg", "mem"], leafArm64Exact);
  addForms(m, "base", ["b", "bl", "b.cc", "cbz", "cbnz", "tbz", "tbnz"], ["rel"], leafArm64Exact);
  addForms(m, "base", ["ret", "nop"], ["none"], leafArm64Exact);
  addForms(m, "base", ["bti", "paciasp", "autiasp", "pacibsp", "autibsp", "xpaclri", "retaa", "retab"], ["none"], leafArm64Pac);

  const neonArm64Exact: FormPolicyEntry = {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredCpuLevel: "armv8-a",
    proveExact: true,
    ctEligible: true,
  };
  // NEON and FP forms admitted under zerolang-neon-arm64-v1
  addForms(m, "base", ["ldr", "ldrsw"], ["lit"], neonArm64);
  addForms(m, "neon", [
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
  ], ["reg", "mem", "lit"], neonArm64Exact);
  // Opt-in ARMv8.2-A DotProd vector 8-bit -> 32-bit dot-product accumulate (`+dotprod` + `hwcap_asimddp`)
  addForms(m, "neon", ["sdot", "udot"], ["reg"], {
    verifyProfileMin: "zerolang-neon-arm64-v1",
    requiredProfileFeatures: ["dotprod"],
    requiredCpuLevel: "armv8-a",
    requiredCpuFeatures: ["hwcap_asimddp"],
    proveExact: true,
    ctEligible: true,
  });
  addForms(m, "neon", [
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
  ], ["reg", "mem", "lit"], neonArm64);

  const funcArm64V2: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    requiredCpuLevel: "armv8-a",
    proveExact: true,
    ctEligible: true,
  };
  // Carry arithmetic admitted in zerolang-func-arm64-v2 (branches above leaf-arm64-v1 without altering v1 profiles)
  addForms(m, "base", ["adc", "adcs", "sbc", "sbcs", "ngc", "ngcs"], ["reg"], funcArm64V2);

  // Opt-in AArch64 `+atomic` (`func-arm64-v2+atomic` and up; refused on pure v1 leaves):
  // admits naturally aligned acquire/release loads/stores, LL/SC exclusives, `dmb`, and `yield`.
  const arm64AtomicV2: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    requiredCpuLevel: "armv8-a",
    requiredProfileFeatures: ["atomic"],
    proveExact: false,
    ctEligible: false,
  };
  addForms(m, "base", ["dmb", "yield"], ["none"], arm64AtomicV2);
  addForms(
    m,
    "base",
    [
      "ldar", "ldarb", "ldarh", "stlr", "stlrb", "stlrh",
      "ldxr", "ldxrb", "ldxrh", "ldaxr", "ldaxrb", "ldaxrh",
      "stxr", "stxrb", "stxrh", "stlxr", "stlxrb", "stlxrh",
    ],
    ["mem"],
    arm64AtomicV2,
  );

  // Opt-in ARMv8.1 LSE atomics (`+atomic+lse`, gated on `hwcap_atomics` hardware feature bit):
  const arm64LseV2: FormPolicyEntry = {
    verifyProfileMin: "zerolang-func-arm64-v2",
    requiredCpuLevel: "armv8-a",
    requiredProfileFeatures: ["atomic", "lse"],
    requiredCpuFeatures: ["hwcap_atomics"],
    proveExact: false,
    ctEligible: false,
  };
  const lseOps: string[] = [];
  for (const stem of ["ldadd", "ldclr", "ldeor", "ldset", "stadd", "stclr", "steor", "stset", "swp", "cas"]) {
    for (const ord of ["", "a", "l", "al"]) {
      for (const sz of ["", "b", "h"]) {
        lseOps.push(stem + ord + sz);
      }
    }
  }
  addForms(m, "base", lseOps, ["mem"], arm64LseV2);

  // Decoded but permanently refused in all AArch64 profiles
  addForms(m, "base", ["svc", "dsb", "isb", "ssbb", "pssbb", "dfb"], ["none"], refusedArm64);
  addForms(m, "base", ["adr", "adrp", "mrs"], ["reg", "mem"], refusedArm64);
  addForms(m, "base", ["adc", "adcs", "sbc", "sbcs", "ngc", "ngcs"], ["mem"], refusedArm64);

  return m;
}

/** Looks up the closed policy entry for a decoded AArch64 instruction, or null when unmapped. */
export function lookupArm64FormPolicy(insn: PolicyInsnShape): FormPolicyEntry | null {
  const key = insn.formKey ?? deriveArm64FormKeyFromDecoded(insn);
  return getArm64FormPolicy().get(key) ?? null;
}

/** Rank of an x86-64 or AArch64 CPU level for taking maxima across instructions. */
export function cpuLevelRank(level: CpuLevel): number {
  if (level === "x86-64-v1" || level === "armv8-a") return 1;
  if (level === "x86-64-v2") return 2;
  if (level === "x86-64-v3") return 3;
  return 4;
}

/** Returns the stronger of two CPU levels on the same architecture. */
export function maxCpuLevel(a: CpuLevel, b: CpuLevel): CpuLevel {
  return cpuLevelRank(a) >= cpuLevelRank(b) ? a : b;
}

/** Minimum host CPU level implied by an ISA profile name (including `+feature` specs). */
export function minCpuLevelForProfile(profileId: string): CpuLevel {
  const parsed = parseProfileSpec(profileId);
  const base = parsed !== null ? parsed.base : profileId;
  if (
    base === "zerolang-leaf-arm64-v1" ||
    base === "zerolang-func-arm64-v2" ||
    base === "zerolang-stream-arm64-v1" ||
    base === "zerolang-neon-arm64-v1"
  ) {
    return "armv8-a";
  }
  if (base === "zerolang-sse4-v1") return "x86-64-v2";
  if (base === "zerolang-avx2-v1") return "x86-64-v3";
  if (base === "zerolang-avx512-v1" || base === "zerolang-kernel-avx512-v1") return "x86-64-v4";
  return "x86-64-v1";
}

/**
 * Collects the sorted unique fine-grained hardware feature bits required by every decoded
 * instruction in `insns` according to the closed per-form policy table.
 */
export function requiredCpuFeaturesForInsns(
  insns: readonly DecodedInsn[],
  archId: string,
): CpuFeatureBit[] {
  const found: CpuFeatureBit[] = [];
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const entry = archId === "linux-aarch64" ? lookupArm64FormPolicy(insn) : lookupX64FormPolicy(insn);
    if (entry === null || entry.requiredCpuFeatures === undefined) continue;
    for (let j = 0; j < entry.requiredCpuFeatures.length; j++) {
      const bit = entry.requiredCpuFeatures[j] as CpuFeatureBit;
      if (found.indexOf(bit) < 0) {
        found.push(bit);
      }
    }
  }
  found.sort();
  return found;
}

/**
 * Computes the maximum required CPU level across a decoded instruction stream using the
 * closed per-form policy table (including VEX `kmask` -> `x86-64-v4`, SSSE3 `pshufb` ->
 * `x86-64-v2`, `popcnt` -> `x86-64-v2`, and `tzcnt`/`lzcnt` -> `x86-64-v3`).
 */
export function maxRequiredCpuLevel(insns: readonly DecodedInsn[], archId: string): CpuLevel {
  if (archId === "linux-aarch64") {
    return "armv8-a";
  }
  let level: CpuLevel = "x86-64-v1";
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const entry = lookupX64FormPolicy(insn);
    if (entry !== null) {
      level = maxCpuLevel(level, entry.requiredCpuLevel);
    } else if (insn.opClass.startsWith("evex_") || insn.opClass === "kmask") {
      level = maxCpuLevel(level, "x86-64-v4");
    } else if (insn.opClass.startsWith("avx_") || insn.opClass === "bmi") {
      level = maxCpuLevel(level, "x86-64-v3");
    }
  }
  return level;
}

/**
 * Instruction-boundary-aware x86-64 raw-byte ISA level scanner mirroring the C scanner in
 * `native/guest-exec.c`. Skips ModRM, SIB, displacements, and immediates so non-opcode
 * bytes (such as `48 89 c5` `mov rbp, rax`) never trigger false VEX/EVEX detections.
 */
/** Canonical x86-64 CPU feature gate bit positions (shared lockstep with `native/guest-exec.c` and gated ELF `.rodata`). */
export const X64_FEAT_V2 = 1 << 0;
export const X64_FEAT_V3 = 1 << 1;
export const X64_FEAT_V4 = 1 << 2;
export const X64_FEAT_ADX = 1 << 3;
export const X64_FEAT_AES = 1 << 4;
export const X64_FEAT_PCLMUL = 1 << 5;
export const X64_FEAT_SHA = 1 << 6;
export const X64_FEAT_VNNI = 1 << 7;
export const X64_FEAT_VBMI = 1 << 8;
export const X64_FEAT_VPOPCNTDQ = 1 << 9;
export const X64_FEAT_BITALG = 1 << 10;
export const X64_FEAT_CX16 = 1 << 11;
export const X64_FEAT_FSGSBASE = 1 << 12;
export const X64_FEAT_ALL_KNOWN =
  X64_FEAT_V2 |
  X64_FEAT_V3 |
  X64_FEAT_V4 |
  X64_FEAT_ADX |
  X64_FEAT_AES |
  X64_FEAT_PCLMUL |
  X64_FEAT_SHA |
  X64_FEAT_VNNI |
  X64_FEAT_VBMI |
  X64_FEAT_VPOPCNTDQ |
  X64_FEAT_BITALG |
  X64_FEAT_CX16 |
  X64_FEAT_FSGSBASE;

/** Canonical AArch64 CPU feature gate bit positions (shared lockstep with `native/guest-exec.c` and gated ELF `.rodata`). */
export const ARM64_FEAT_ASIMD = 1 << 0;
export const ARM64_FEAT_AES = 1 << 1;
export const ARM64_FEAT_PMULL = 1 << 2;
export const ARM64_FEAT_SHA1 = 1 << 3;
export const ARM64_FEAT_SHA256 = 1 << 4;
export const ARM64_FEAT_CRC32 = 1 << 5;
export const ARM64_FEAT_LSE = 1 << 6;
export const ARM64_FEAT_FP16 = 1 << 7;
export const ARM64_FEAT_DOTPROD = 1 << 8;
export const ARM64_FEAT_SVE = 1 << 9;
export const ARM64_FEAT_BF16 = 1 << 10;
export const ARM64_FEAT_I8MM = 1 << 11;
export const ARM64_FEAT_SVE2 = 1 << 12;
export const ARM64_FEAT_ALL_KNOWN =
  ARM64_FEAT_ASIMD |
  ARM64_FEAT_AES |
  ARM64_FEAT_PMULL |
  ARM64_FEAT_SHA1 |
  ARM64_FEAT_SHA256 |
  ARM64_FEAT_CRC32 |
  ARM64_FEAT_LSE |
  ARM64_FEAT_FP16 |
  ARM64_FEAT_DOTPROD |
  ARM64_FEAT_SVE |
  ARM64_FEAT_BF16 |
  ARM64_FEAT_I8MM |
  ARM64_FEAT_SVE2;

export const X64_FEATURE_BIT_TABLE: readonly { bit: number; name: string }[] = [
  { bit: X64_FEAT_V2, name: "v2" },
  { bit: X64_FEAT_V3, name: "v3" },
  { bit: X64_FEAT_V4, name: "v4" },
  { bit: X64_FEAT_ADX, name: "adx" },
  { bit: X64_FEAT_AES, name: "aes" },
  { bit: X64_FEAT_PCLMUL, name: "pclmul" },
  { bit: X64_FEAT_SHA, name: "sha" },
  { bit: X64_FEAT_VNNI, name: "vnni" },
  { bit: X64_FEAT_VBMI, name: "vbmi" },
  { bit: X64_FEAT_VPOPCNTDQ, name: "vpopcntdq" },
  { bit: X64_FEAT_BITALG, name: "bitalg" },
  { bit: X64_FEAT_CX16, name: "cx16" },
  { bit: X64_FEAT_FSGSBASE, name: "fsgsbase" },
];

export const ARM64_FEATURE_BIT_TABLE: readonly { bit: number; name: string }[] = [
  { bit: ARM64_FEAT_ASIMD, name: "asimd" },
  { bit: ARM64_FEAT_AES, name: "aes" },
  { bit: ARM64_FEAT_PMULL, name: "pmull" },
  { bit: ARM64_FEAT_SHA1, name: "sha1" },
  { bit: ARM64_FEAT_SHA256, name: "sha256" },
  { bit: ARM64_FEAT_CRC32, name: "crc32" },
  { bit: ARM64_FEAT_LSE, name: "lse" },
  { bit: ARM64_FEAT_FP16, name: "fp16" },
  { bit: ARM64_FEAT_DOTPROD, name: "dotprod" },
  { bit: ARM64_FEAT_SVE, name: "sve" },
  { bit: ARM64_FEAT_BF16, name: "bf16" },
  { bit: ARM64_FEAT_I8MM, name: "i8mm" },
  { bit: ARM64_FEAT_SVE2, name: "sve2" },
];

export function x64LevelToFeatureMask(level: CpuLevel): number {
  if (level === "x86-64-v4") return X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4;
  if (level === "x86-64-v3") return X64_FEAT_V2 | X64_FEAT_V3;
  if (level === "x86-64-v2") return X64_FEAT_V2;
  return 0;
}

export function formatFeatureMask(arch: "linux-x86_64" | "linux-aarch64", mask: number): string[] {
  const tbl = arch === "linux-aarch64" ? ARM64_FEATURE_BIT_TABLE : X64_FEATURE_BIT_TABLE;
  const out: string[] = [];
  for (let i = 0; i < tbl.length; i++) {
    const entry = tbl[i]!;
    if ((mask & entry.bit) !== 0) out.push(entry.name);
  }
  return out;
}

export function parseFeatureMask(
  arch: "linux-x86_64" | "linux-aarch64",
  names: readonly string[],
): { ok: true; mask: number } | { ok: false; unknown: string } {
  const tbl = arch === "linux-aarch64" ? ARM64_FEATURE_BIT_TABLE : X64_FEATURE_BIT_TABLE;
  let mask = 0;
  for (let i = 0; i < names.length; i++) {
    const raw = (names[i] as string).trim().toLowerCase();
    if (raw.length === 0) continue;
    let found = 0;
    for (let j = 0; j < tbl.length; j++) {
      if (tbl[j]!.name === raw) {
        found = tbl[j]!.bit;
        break;
      }
    }
    if (found === 0) return { ok: false, unknown: raw };
    mask = (mask | found) >>> 0;
  }
  return { ok: true, mask };
}

export type X64ScanResult =
  | { ok: true; level: CpuLevel; featuresMask: number }
  | { ok: false; offset: number; message: string };

export type Arm64FeatureScanResult =
  | { ok: true; featuresMask: number }
  | { ok: false; offset: number; message: string };

function x64ModrmExtraBytes(bytes: readonly number[], pos: number): number {
  if (pos >= bytes.length) return -1;
  const modrm = bytes[pos] as number;
  const mod = (modrm >>> 6) & 3;
  const rm = modrm & 7;
  let extra = 1;
  if (mod === 3) return extra;
  let sibBase = rm;
  if (rm === 4) {
    if (pos + extra >= bytes.length) return -1;
    const sib = bytes[pos + extra] as number;
    sibBase = sib & 7;
    extra += 1;
  }
  if (mod === 0) {
    if (rm === 5 || (rm === 4 && sibBase === 5)) extra += 4;
  } else if (mod === 1) {
    extra += 1;
  } else if (mod === 2) {
    extra += 4;
  }
  return pos + extra <= bytes.length ? extra : -1;
}

function isVexKmaskOpcode(map: number, op: number): boolean {
  if (map !== 1) return false;
  return (
    (op >= 0x90 && op <= 0x99) ||
    (op >= 0x41 && op <= 0x4b) ||
    (op >= 0x30 && op <= 0x33)
  );
}

export function scanX64RequiredIsaBytes(bytes: readonly number[], strict: boolean): X64ScanResult {
  let pos = 0;
  let level: CpuLevel = "x86-64-v1";
  let featuresMask = 0;
  const finish = (): X64ScanResult => ({
    ok: true,
    level,
    featuresMask: (featuresMask | x64LevelToFeatureMask(level)) >>> 0,
  });
  while (pos < bytes.length) {
    const start = pos;
    let has66 = false;
    let hasF3 = false;
    let hasF2 = false;
    let rexW = false;
    let pfxCount = 0;

    while (pos < bytes.length && pfxCount < 15) {
      const b = bytes[pos] as number;
      if (b === 0x66) { has66 = true; pos += 1; pfxCount += 1; continue; }
      if (b === 0xf3) { hasF3 = true; pos += 1; pfxCount += 1; continue; }
      if (b === 0xf2) { hasF2 = true; pos += 1; pfxCount += 1; continue; }
      if (b === 0x2e || b === 0x3e || b === 0x26 || b === 0x64 || b === 0x65 || b === 0xf0 || b === 0x67) {
        pos += 1; pfxCount += 1; continue;
      }
      break;
    }
    if (pos >= bytes.length) {
      return strict ? { ok: false, offset: start, message: "truncated prefix" } : finish();
    }
    const lead = bytes[pos] as number;

    // EVEX (0x62): requires x86-64-v4 + optional AVX-512 sub-extension bits
    if (lead === 0x62) {
      if (pos + 5 > bytes.length) {
        level = maxCpuLevel(level, "x86-64-v4");
        return strict ? { ok: false, offset: start, message: "truncated EVEX" } : finish();
      }
      const p1 = bytes[pos + 1] as number;
      const p2 = bytes[pos + 2] as number;
      const map = p1 & 0x07;
      const pp = p2 & 0x03;
      const evexW = (p2 & 0x80) !== 0;
      const op = bytes[pos + 4] as number;
      level = maxCpuLevel(level, "x86-64-v4");
      if (map === 2 && pp === 1) {
        if (op >= 0x50 && op <= 0x53) featuresMask = (featuresMask | X64_FEAT_VNNI) >>> 0;
        if (!evexW && (op === 0x8d || op === 0x75 || op === 0x7d)) featuresMask = (featuresMask | X64_FEAT_VBMI) >>> 0;
        if (op === 0x55) featuresMask = (featuresMask | X64_FEAT_VPOPCNTDQ) >>> 0;
        if (op === 0x54 || op === 0x8f) featuresMask = (featuresMask | X64_FEAT_BITALG) >>> 0;
      }
      pos += 5;
      const modrmLen = x64ModrmExtraBytes(bytes, pos);
      if (modrmLen < 0) return strict ? { ok: false, offset: start, message: "truncated EVEX ModRM" } : finish();
      pos += modrmLen;
      if (map === 3 || (map === 1 && (op === 0x70 || op === 0x71 || op === 0x72 || op === 0x73 || op === 0xc2))) {
        pos += 1;
      }
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated EVEX imm" } : finish();
      continue;
    }

    // VEX2 (0xC5) or VEX3 (0xC4): requires x86-64-v3, or x86-64-v4 for kmask opcodes, plus VAES/VPCLMULQDQ
    if (lead === 0xc5 || lead === 0xc4) {
      let map = 1;
      let pp = 0;
      let op = 0;
      if (lead === 0xc5) {
        if (pos + 3 > bytes.length) {
          level = maxCpuLevel(level, "x86-64-v3");
          return strict ? { ok: false, offset: start, message: "truncated VEX2" } : finish();
        }
        pp = (bytes[pos + 1] as number) & 0x03;
        op = bytes[pos + 2] as number;
        pos += 3;
      } else {
        if (pos + 4 > bytes.length) {
          level = maxCpuLevel(level, "x86-64-v3");
          return strict ? { ok: false, offset: start, message: "truncated VEX3" } : finish();
        }
        map = (bytes[pos + 1] as number) & 0x1f;
        pp = (bytes[pos + 2] as number) & 0x03;
        op = bytes[pos + 3] as number;
        pos += 4;
      }
      if (isVexKmaskOpcode(map, op)) {
        level = maxCpuLevel(level, "x86-64-v4");
      } else {
        level = maxCpuLevel(level, "x86-64-v3");
      }
      if (map === 2 && pp === 1 && op >= 0xdb && op <= 0xdf) {
        featuresMask = (featuresMask | X64_FEAT_AES) >>> 0;
      } else if (map === 3 && pp === 1 && op === 0xdf) {
        featuresMask = (featuresMask | X64_FEAT_AES) >>> 0;
      } else if (map === 3 && pp === 1 && op === 0x44) {
        featuresMask = (featuresMask | X64_FEAT_PCLMUL) >>> 0;
      }
      // vzeroupper / vzeroall (map 1, op 0x77) have no ModRM byte
      if (map === 1 && op === 0x77) continue;
      const modrmLen = x64ModrmExtraBytes(bytes, pos);
      if (modrmLen < 0) return strict ? { ok: false, offset: start, message: "truncated VEX ModRM" } : finish();
      pos += modrmLen;
      if (map === 3 || (map === 1 && (op === 0x70 || op === 0x71 || op === 0x72 || op === 0x73 || op === 0xc2 || op === 0xc6))) {
        pos += 1;
      }
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated VEX imm" } : finish();
      continue;
    }

    // Optional REX (0x40..0x4F)
    if (lead >= 0x40 && lead <= 0x4f) {
      rexW = (lead & 0x08) !== 0;
      pos += 1;
      if (pos >= bytes.length) {
        return strict ? { ok: false, offset: start, message: "truncated REX" } : finish();
      }
    }

    const op = bytes[pos] as number;
    pos += 1;

    // Two-byte opcode escape 0x0F
    if (op === 0x0f) {
      if (pos >= bytes.length) return strict ? { ok: false, offset: start, message: "truncated 0F" } : finish();
      const op2 = bytes[pos] as number;
      pos += 1;

      if (op2 === 0x38 || op2 === 0x3a) {
        if (pos >= bytes.length) return strict ? { ok: false, offset: start, message: "truncated 0F 38/3A" } : finish();
        const op3 = bytes[pos] as number;
        pos += 1;
        if (op2 === 0x38 && op3 === 0xf6 && (has66 || hasF3)) {
          // ADCX (66 0F 38 F6) / ADOX (F3 0F 38 F6): ADX CPUID feature bit (independent of v2)
          featuresMask = (featuresMask | X64_FEAT_ADX) >>> 0;
        } else if (op2 === 0x38 && has66 && op3 >= 0xdb && op3 <= 0xdf) {
          featuresMask = (featuresMask | X64_FEAT_AES) >>> 0;
        } else if (op2 === 0x3a && has66 && op3 === 0xdf) {
          featuresMask = (featuresMask | X64_FEAT_AES) >>> 0;
        } else if (op2 === 0x3a && has66 && op3 === 0x44) {
          featuresMask = (featuresMask | X64_FEAT_PCLMUL) >>> 0;
        } else if (
          (op2 === 0x38 && !has66 && !hasF2 && !hasF3 && op3 >= 0xc8 && op3 <= 0xcd) ||
          (op2 === 0x3a && !has66 && !hasF2 && !hasF3 && op3 === 0xcc)
        ) {
          featuresMask = (featuresMask | X64_FEAT_SHA) >>> 0;
        } else {
          level = maxCpuLevel(level, "x86-64-v2");
        }
        const modrmLen = x64ModrmExtraBytes(bytes, pos);
        if (modrmLen < 0) return strict ? { ok: false, offset: start, message: "truncated 0F 38/3A ModRM" } : finish();
        pos += modrmLen;
        if (op2 === 0x3a) pos += 1;
        if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated 0F 3A imm" } : finish();
        continue;
      }
      if (hasF3 && (op2 === 0xbc || op2 === 0xbd)) {
        level = maxCpuLevel(level, "x86-64-v3");
      } else if (hasF3 && op2 === 0xb8) {
        level = maxCpuLevel(level, "x86-64-v2");
      } else if (op2 === 0xc7 && rexW && pos < bytes.length && (((bytes[pos] as number) >>> 3) & 7) === 1) {
        // CMPXCHG16B (REX.W + 0F C7 /1)
        featuresMask = (featuresMask | X64_FEAT_CX16) >>> 0;
      } else if (hasF3 && op2 === 0xae && pos < bytes.length) {
        const regF = ((bytes[pos] as number) >>> 3) & 7;
        if (regF <= 3) featuresMask = (featuresMask | X64_FEAT_FSGSBASE) >>> 0;
      }
      // 0F 80..8F rel32 Jcc
      if (op2 >= 0x80 && op2 <= 0x8f) {
        pos += 4;
        if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated jcc rel32" } : finish();
        continue;
      }
      // 0F 05 syscall, 0F A2 cpuid, 0F 0B ud2, 0F 31 rdtsc, 0F C8..CF bswap
      if (op2 === 0x05 || op2 === 0xa2 || op2 === 0x0b || op2 === 0x31 || (op2 >= 0xc8 && op2 <= 0xcf)) {
        continue;
      }
      // 0F 01 D0 xgetbv / 0F 1E FA endbr64 / ModRM instructions
      const modrmLen = x64ModrmExtraBytes(bytes, pos);
      if (modrmLen < 0) return strict ? { ok: false, offset: start, message: "truncated 0F ModRM" } : finish();
      pos += modrmLen;
      if (op2 === 0x70 || op2 === 0x71 || op2 === 0x72 || op2 === 0x73 || op2 === 0xa4 || op2 === 0xac ||
          op2 === 0xba || op2 === 0xc2 || op2 === 0xc4 || op2 === 0xc5 || op2 === 0xc6) {
        pos += 1;
      }
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated 0F imm" } : finish();
      continue;
    }

    // One-byte opcodes
    const immWidth = has66 && !rexW ? 2 : 4;
    if ((op >= 0x50 && op <= 0x5f) || (op >= 0x90 && op <= 0x97) || op === 0x98 || op === 0x99 || op === 0x9c || op === 0x9d ||
        op === 0xc3 || op === 0xcc || op === 0xf4 || op === 0xf5 || op === 0xf8 || op === 0xf9 ||
        op === 0xfc || op === 0xfd || op === 0xa4 || op === 0xa5 || op === 0xa6 || op === 0xaa ||
        op === 0xab || op === 0xac || op === 0xae) {
      continue;
    }
    if ((op >= 0x70 && op <= 0x7f) || op === 0xeb || op === 0x6a || op === 0xcd ||
        op === 0x04 || op === 0x0c || op === 0x14 || op === 0x1c || op === 0x24 || op === 0x2c ||
        op === 0x34 || op === 0x3c || op === 0xa8 || (op >= 0xb0 && op <= 0xb7)) {
      pos += 1;
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated imm8" } : finish();
      continue;
    }
    if (op === 0x05 || op === 0x0d || op === 0x15 || op === 0x1d || op === 0x25 || op === 0x2d ||
        op === 0x35 || op === 0x3d || op === 0xa9 || op === 0x68) {
      pos += immWidth;
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated imm" } : finish();
      continue;
    }
    if (op === 0xe8 || op === 0xe9) {
      pos += 4;
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated rel32" } : finish();
      continue;
    }
    if (op >= 0xb8 && op <= 0xbf) {
      pos += rexW ? 8 : immWidth;
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated mov imm" } : finish();
      continue;
    }
    // Standard ModRM one-byte ops
    if ((op <= 0x3b && (op & 7) <= 3) || op === 0x63 || op === 0x69 || op === 0x6b ||
        (op >= 0x80 && op <= 0x8f && op !== 0x82) || op === 0xc0 || op === 0xc1 ||
        op === 0xc6 || op === 0xc7 || op === 0xd0 || op === 0xd1 || op === 0xd2 || op === 0xd3 ||
        op === 0xf6 || op === 0xf7 || op === 0xfe || op === 0xff) {
      if (pos >= bytes.length) return strict ? { ok: false, offset: start, message: "truncated ModRM" } : finish();
      const regField = ((bytes[pos] as number) >>> 3) & 7;
      const modrmLen = x64ModrmExtraBytes(bytes, pos);
      if (modrmLen < 0) return strict ? { ok: false, offset: start, message: "truncated ModRM" } : finish();
      pos += modrmLen;
      if (op === 0x80 || op === 0x83 || op === 0x6b || op === 0xc0 || op === 0xc1 || op === 0xc6) {
        pos += 1;
      } else if (op === 0x81 || op === 0x69 || op === 0xc7) {
        pos += immWidth;
      } else if (op === 0xf6 && (regField === 0 || regField === 1)) {
        pos += 1;
      } else if (op === 0xf7 && (regField === 0 || regField === 1)) {
        pos += immWidth;
      }
      if (pos > bytes.length) return strict ? { ok: false, offset: start, message: "truncated ModRM imm" } : finish();
      continue;
    }

    void hasF2;
    if (strict) {
      return { ok: false, offset: start, message: `undecodable opcode 0x${op.toString(16)}` };
    }
    return finish();
  }
  return finish();
}

/**
 * Lockstep AArch64 raw-word feature scanner (mirrors `scan_arm64_required_features` in
 * `native/guest-exec.c`). Detects optional `AT_HWCAP`/`AT_HWCAP2` instructions from fixed-width
 * 32-bit A64 words so both the native helper and `verify-elf` require matching startup gates.
 */
export function scanArm64RequiredFeatures(bytes: readonly number[], strict: boolean): Arm64FeatureScanResult {
  if (strict && (bytes.length & 3) !== 0) {
    return { ok: false, offset: bytes.length & ~3, message: "AArch64 code length is not a multiple of 4" };
  }
  let mask = 0;
  const limit = bytes.length & ~3;
  for (let off = 0; off < limit; off += 4) {
    const w =
      ((bytes[off] as number) |
        ((bytes[off + 1] as number) << 8) |
        ((bytes[off + 2] as number) << 16) |
        ((bytes[off + 3] as number) << 24)) >>>
      0;
    // SVE encodings (`op0 = 0010`, bits [28:25] == 2)
    if (((w >>> 25) & 0xf) === 0x2) {
      mask = (mask | ARM64_FEAT_SVE) >>> 0;
      continue;
    }
    // CRC32 / CRC32C (`crc32{b,h,w,x}` / `crc32c{b,h,w,x}`: 0x1ac04000..0x1ac05fff / 0x9ac04000..0x9ac05fff)
    if (((w & 0x7fe0e000) >>> 0) === 0x1ac04000) {
      mask = (mask | ARM64_FEAT_CRC32) >>> 0;
      continue;
    }
    // AES (`aese`/`aesd`/`aesmc`/`aesimc`: 0x4e284800 / 5800 / 6800 / 7800)
    if (((w & 0xffffcc00) >>> 0) === 0x4e284800) {
      mask = (mask | ARM64_FEAT_AES) >>> 0;
      continue;
    }
    // PMULL / PMULL2 (`0x0ee0e000` / `0x4ee0e000`)
    if (((w & 0xbfe0fc00) >>> 0) === 0x0ee0e000) {
      mask = (mask | ARM64_FEAT_PMULL) >>> 0;
      continue;
    }
    // SHA1 (3-reg `0x5e000000..0x5e003fff` with bit 12..14 in 0..3, or 2-reg `sha1h`/`sha1su1` `0x5e280800`/`0x5e281800`)
    if (((w & 0xff208c00) >>> 0) === 0x5e000000 || ((w & 0xffffec00) >>> 0) === 0x5e280800) {
      mask = (mask | ARM64_FEAT_SHA1) >>> 0;
      continue;
    }
    // SHA256 (3-reg `sha256h`/`sha256h2`/`sha256su1` `0x5e004000..0x5e006c00` or 2-reg `sha256su0` `0x5e282800`)
    if (((w & 0xff208c00) >>> 0) === 0x5e004000 || ((w & 0xfffffc00) >>> 0) === 0x5e282800) {
      mask = (mask | ARM64_FEAT_SHA256) >>> 0;
      continue;
    }
    // LSE atomics (`ldadd*`/`swp*`/`ldclr*`/`ldeor*`/`ldset*`/`ldsmax*`/`ldsmin*`/`ldumax*`/`ldumin*`, `cas*`, `casp*`)
    if (
      ((w & 0x3b200c00) >>> 0) === 0x38200000 ||
      ((w & 0x3fa07c00) >>> 0) === 0x08a07c00 ||
      ((w & 0xbfe07c00) >>> 0) === 0x08207c00
    ) {
      mask = (mask | ARM64_FEAT_LSE) >>> 0;
      continue;
    }
    // DotProd (`sdot`/`udot` vector `0x0e809400` / `0x2e809400` / `0x4e809400` / `0x6e809400`, or indexed `0x0f80e000`)
    if (((w & 0x9fa0fc00) >>> 0) === 0x0e809400 || ((w & 0x9f80f400) >>> 0) === 0x0f80e000) {
      mask = (mask | ARM64_FEAT_DOTPROD) >>> 0;
      continue;
    }
    // I8MM (`smmla`/`ummla`/`usmmla` `0x4e80a400` / `0x6e80a400` / `0x4e80ac00`, `usdot` `0x0e809c00`)
    if (((w & 0xdfa0f400) >>> 0) === 0x4e80a400 || ((w & 0xbfa0fc00) >>> 0) === 0x0e809c00) {
      mask = (mask | ARM64_FEAT_I8MM) >>> 0;
      continue;
    }
    // BF16 (`bfdot` `0x2e40fc00`, `bfmmla` `0x6e40ec00`, `bfmlalb`/`bfmlalt` `0x2e40ec00`)
    if (((w & 0xbf60fc00) >>> 0) === 0x2e40fc00 || ((w & 0xbf60fc00) >>> 0) === 0x2e40ec00) {
      mask = (mask | ARM64_FEAT_BF16) >>> 0;
      continue;
    }
    // FP16 (`fadd`/`fsub`/`fmul`/`fmla` scalar/vector with type/size = 11 for half-precision)
    if (((w & 0x5fe0fc00) >>> 0) === 0x1ee02800 || ((w & 0xbf60fc00) >>> 0) === 0x0e401400) {
      mask = (mask | ARM64_FEAT_FP16) >>> 0;
      continue;
    }
  }
  return { ok: true, featuresMask: mask };
}
