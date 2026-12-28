/**
 * Per-run hardware attestation & deployed-execution helper-buffer parity evaluator (`P3.2` / `A2-08`, `A2-07`).
 *
 * Enforces two strict deployed-execution invariants:
 *   1. Immutable helper-buffer digest parity: `mapped_buffer_sha256 === verified_image_sha256`,
 *      zero W^X pages (`wx_pages_present === false`), and active guard pages (`guard_pages_mapped === true`)
 *      across explicit loader profiles (`guest_exec`, `emulator`, `native_kernel`).
 *   2. Separate per-process hardware enforcement attestations: reports `shstk_enforced`,
 *      `ibt_enforced`, `bti_enforced`, and `dit_enforced` individually and NEVER upgrades
 *      static `cet_marker_present` into live runtime SHSTK/IBT enforcement (`A2-08`).
 */

export type DeployedArch = "x86_64" | "aarch64";

export type LoaderProfile = "guest_exec" | "emulator" | "native_kernel";

export type RuntimeHwAttestation = {
  readonly arch: DeployedArch;
  readonly loader_profile: LoaderProfile;
  readonly verified_image_sha256: string;
  readonly mapped_buffer_sha256: string;
  readonly guard_pages_mapped: boolean;
  readonly wx_pages_present: boolean;
  /** Static ELF NOTE marker — informational only, NEVER treated as live enforcement. */
  readonly cet_marker_present: boolean;
  readonly shstk_enforced: boolean;
  readonly ibt_enforced: boolean;
  readonly bti_enforced: boolean;
  readonly dit_enforced: boolean;
};

export type DeployedExecutionPolicy = {
  readonly require_shstk: boolean;
  readonly require_ibt: boolean;
  readonly require_bti: boolean;
  readonly require_dit: boolean;
  readonly allowed_loader_profiles: readonly LoaderProfile[];
};

export type DeployedAttestationResult = {
  readonly ok: boolean;
  readonly violations: readonly string[];
  readonly live_enforcements: {
    readonly shstk_enforced: boolean;
    readonly ibt_enforced: boolean;
    readonly bti_enforced: boolean;
    readonly dit_enforced: boolean;
  };
};

const HEX64_RE = /^[0-9a-f]{64}$/;

export function evaluateDeployedHwAttestation(
  att: RuntimeHwAttestation,
  policy: DeployedExecutionPolicy,
): DeployedAttestationResult {
  const violations: string[] = [];

  if (!HEX64_RE.test(att.verified_image_sha256)) {
    violations.push("verified_image_sha256 is not a 64-char lowercase hex SHA-256");
  }
  if (!HEX64_RE.test(att.mapped_buffer_sha256)) {
    violations.push("mapped_buffer_sha256 is not a 64-char lowercase hex SHA-256");
  }
  if (
    HEX64_RE.test(att.verified_image_sha256) &&
    HEX64_RE.test(att.mapped_buffer_sha256) &&
    att.mapped_buffer_sha256 !== att.verified_image_sha256
  ) {
    violations.push("mapped_buffer_sha256 does not match verified_image_sha256 (post-verify tamper)");
  }

  if (!policy.allowed_loader_profiles.includes(att.loader_profile)) {
    violations.push(`loader_profile '${att.loader_profile}' is not permitted by deployed policy`);
  }
  if (!att.guard_pages_mapped) {
    violations.push("guard_pages_mapped is false");
  }
  if (att.wx_pages_present) {
    violations.push("wx_pages_present is true (W^X violated)");
  }

  const isLiveHardwareProfile = att.loader_profile !== "emulator";
  const liveShstk = isLiveHardwareProfile && att.arch === "x86_64" && att.shstk_enforced;
  const liveIbt = isLiveHardwareProfile && att.arch === "x86_64" && att.ibt_enforced;
  const liveBti = isLiveHardwareProfile && att.arch === "aarch64" && att.bti_enforced;
  const liveDit = isLiveHardwareProfile && att.arch === "aarch64" && att.dit_enforced;

  if (att.arch === "x86_64") {
    if (policy.require_shstk && !liveShstk) {
      violations.push("x86_64 shstk_enforced is false (static cet_marker_present or emulator is insufficient)");
    }
    if (policy.require_ibt && !liveIbt) {
      violations.push("x86_64 ibt_enforced is false (static cet_marker_present or emulator is insufficient)");
    }
    if (policy.require_bti) {
      violations.push("policy requires arm64 bti_enforced on x86_64 target");
    }
    if (policy.require_dit) {
      violations.push("policy requires arm64 dit_enforced on x86_64 target");
    }
  } else if (att.arch === "aarch64") {
    if (policy.require_bti && !liveBti) {
      violations.push("aarch64 bti_enforced is false");
    }
    if (policy.require_dit && !liveDit) {
      violations.push("aarch64 dit_enforced is false");
    }
    if (policy.require_shstk) {
      violations.push("policy requires x86_64 shstk_enforced on aarch64 target");
    }
    if (policy.require_ibt) {
      violations.push("policy requires x86_64 ibt_enforced on aarch64 target");
    }
  } else {
    violations.push(`unsupported arch '${String(att.arch)}'`);
  }

  return {
    ok: violations.length === 0,
    violations,
    live_enforcements: {
      shstk_enforced: liveShstk,
      ibt_enforced: liveIbt,
      bti_enforced: liveBti,
      dit_enforced: liveDit,
    },
  };
}
