/**
 * Versioned verified-subject digests and portable execution/verification receipts.
 *
 * Strictly separate from legacy `src/receipt/receipt.ts` so existing Linux receipts stay
 * 100% byte-identical. Every macOS/Windows portable receipt requires `write_safety:
 * "proved-in-bounds"` and explicitly distinguishes `os_boundary` from `launcher_policy`.
 */
import { createHash } from "node:crypto";

import {
  MAX_PORTABLE_STACK_BYTES,
  targetById,
  type IsaId,
  type NativeXplatTargetId,
  type OsBoundaryKind,
} from "./targets.ts";

export const VERIFIED_SUBJECT_SCHEMA = "zerolang-subject-v1";
export const PORTABLE_RECEIPT_SCHEMA = "zerolang-portable-receipt-v1";

export type CoreEntryMode = "leaf" | "core-program";

export type WriteSafetyStatus = "proved-in-bounds" | "not-checked";
export type LoadSafetyStatus = "unchecked";
export type MemorySpatialScope = "stores-only" | "none";

export type LauncherPolicyKind =
  | "not-run"
  | "linux-sandbox"
  | "macos-non-admin"
  | "macos-seatbelt-opt"
  | "win32-job-acg";

export type SigningProfileKind =
  | "none"
  | "macos-adhoc-hardened"
  | "macos-lab-trace"
  | "external-resigned";

/** Exact inputs bound into `verified_subject_digest`. */
export type VerifiedSubjectInput = {
  readonly isa: IsaId;
  readonly cpu_level: string;
  readonly entry_mode: CoreEntryMode;
  readonly core_sha256: string;
  readonly rodata_sha256: string;
  readonly relative_layout_id: string;
  readonly allowed_host_slots: readonly string[];
  readonly max_stack_bytes: number;
  readonly host_abi_summary_digest: string;
  readonly verifier_version: string;
};

/** Portable cross-OS verification / launch receipt (`zerolang-portable-receipt-v1`). */
export type PortableReceipt = {
  readonly schema: typeof PORTABLE_RECEIPT_SCHEMA;
  readonly target: NativeXplatTargetId;
  readonly isa: IsaId;
  readonly verified_subject_digest: string;
  readonly core_sha256: string;
  readonly rodata_sha256: string;
  readonly write_safety: WriteSafetyStatus;
  readonly load_safety?: LoadSafetyStatus;
  readonly memory_spatial?: MemorySpatialScope;
  readonly os_boundary: OsBoundaryKind;
  readonly launcher_policy: LauncherPolicyKind;
  readonly template_digest: string;
  readonly shim_bundle_digest: string;
  readonly signing_profile: SigningProfileKind;
  readonly image_sha256: string;
  readonly allowed_host_slots: readonly string[];
};

export type ReceiptValidationResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: string; readonly message: string };

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

export function isSha256Digest(value: string): boolean {
  return typeof value === "string" && SHA256_RE.test(value);
}

function isWriteSafetyStatus(value: string): boolean {
  return value === "proved-in-bounds" || value === "not-checked";
}

function isOsBoundaryKind(value: string): boolean {
  return (
    value === "static-syscall-allowlist" ||
    value === "host-table-only" ||
    value === "host-table+sandbox"
  );
}

function isLauncherPolicyKind(value: string): boolean {
  return (
    value === "not-run" ||
    value === "linux-sandbox" ||
    value === "macos-non-admin" ||
    value === "macos-seatbelt-opt" ||
    value === "win32-job-acg"
  );
}

function isSigningProfileKind(value: string): boolean {
  return (
    value === "none" ||
    value === "macos-adhoc-hardened" ||
    value === "macos-lab-trace" ||
    value === "external-resigned"
  );
}

function isLauncherValidForOs(os: "linux" | "darwin" | "win32", policy: LauncherPolicyKind): boolean {
  if (policy === "not-run") return true;
  if (os === "linux") return policy === "linux-sandbox";
  if (os === "darwin") return policy === "macos-non-admin" || policy === "macos-seatbelt-opt";
  return policy === "win32-job-acg";
}

function isSandboxedLauncherForOs(os: "linux" | "darwin" | "win32", policy: LauncherPolicyKind): boolean {
  if (os === "linux") return policy === "linux-sandbox";
  if (os === "darwin") return policy === "macos-seatbelt-opt";
  return false;
}

/** Canonicalizes a list of host slot names into sorted unique entries. */
export function canonicalizeHostSlots(slots: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < slots.length; i++) {
    const s = slots[i] as string;
    if (s.length > 0 && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  out.sort();
  return out;
}

/**
 * Computes the deterministic `zerolang-subject-v1` digest binding every fact that a
 * portable verification or proof depends on (code, constants, ISA/CPU level, entry mode,
 * relative layout, enabled host slots, stack bound, host ABI summaries, and verifier version).
 */
export function computeVerifiedSubjectDigest(input: VerifiedSubjectInput): string {
  const canonicalSlots = canonicalizeHostSlots(input.allowed_host_slots);
  const payload = JSON.stringify({
    schema: VERIFIED_SUBJECT_SCHEMA,
    isa: input.isa,
    cpu_level: input.cpu_level,
    entry_mode: input.entry_mode,
    core_sha256: input.core_sha256,
    rodata_sha256: input.rodata_sha256,
    relative_layout_id: input.relative_layout_id,
    allowed_host_slots: canonicalSlots,
    max_stack_bytes: input.max_stack_bytes,
    host_abi_summary_digest: input.host_abi_summary_digest,
    verifier_version: input.verifier_version,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

function isSortedUniqueNonEmpty(items: readonly string[]): boolean {
  if (!Array.isArray(items)) return false;
  for (let i = 0; i < items.length; i++) {
    const cur = items[i];
    if (typeof cur !== "string" || cur.length === 0) return false;
    if (i > 0 && (items[i - 1] as string) >= cur) return false;
  }
  return true;
}

/**
 * Validates a `zerolang-portable-receipt-v1` record fail-closed against per-OS trust
 * boundary, write-safety, and signing invariants.
 */
export function validatePortableReceipt(
  receipt: PortableReceipt,
  opts: { readonly normalRunMode?: boolean } = {},
): ReceiptValidationResult {
  if (receipt === null || typeof receipt !== "object") {
    return { ok: false, code: "receipt-invalid-schema", message: "receipt must be an object" };
  }
  if (receipt.schema !== PORTABLE_RECEIPT_SCHEMA) {
    return { ok: false, code: "receipt-invalid-schema", message: `unexpected schema: ${String(receipt.schema)}` };
  }
  const target = targetById(receipt.target);
  if (target === null) {
    return { ok: false, code: "receipt-unknown-target", message: `unknown native target: ${String(receipt.target)}` };
  }
  if (receipt.isa !== target.isa) {
    return {
      ok: false,
      code: "receipt-isa-mismatch",
      message: `receipt isa '${String(receipt.isa)}' disagrees with target '${target.id}' isa '${target.isa}'`,
    };
  }
  if (
    !isSha256Digest(receipt.verified_subject_digest) ||
    !isSha256Digest(receipt.core_sha256) ||
    !isSha256Digest(receipt.rodata_sha256) ||
    !isSha256Digest(receipt.template_digest) ||
    !isSha256Digest(receipt.shim_bundle_digest) ||
    !isSha256Digest(receipt.image_sha256)
  ) {
    return {
      ok: false,
      code: "receipt-invalid-digest",
      message: "all receipt digest fields must be canonical sha256:<64-hex>",
    };
  }
  if (!isSortedUniqueNonEmpty(receipt.allowed_host_slots)) {
    return {
      ok: false,
      code: "receipt-invalid-slots",
      message: "allowed_host_slots must be sorted, unique, non-empty slot names",
    };
  }
  if (!isWriteSafetyStatus(receipt.write_safety)) {
    return {
      ok: false,
      code: "receipt-invalid-write-safety",
      message: `unknown or missing write_safety: ${String(receipt.write_safety)}`,
    };
  }
  if (receipt.load_safety !== undefined && receipt.load_safety !== "unchecked") {
    return {
      ok: false,
      code: "receipt-invalid-load-safety",
      message: `unsupported load_safety claim: ${String(receipt.load_safety)}`,
    };
  }
  if (receipt.memory_spatial !== undefined) {
    const expectedSpatial: MemorySpatialScope =
      receipt.write_safety === "proved-in-bounds" ? "stores-only" : "none";
    if (receipt.memory_spatial !== expectedSpatial) {
      return {
        ok: false,
        code: "receipt-invalid-memory-spatial",
        message: `memory_spatial '${String(receipt.memory_spatial)}' does not match write_safety '${receipt.write_safety}' (expected '${expectedSpatial}')`,
      };
    }
  }
  if (!isOsBoundaryKind(receipt.os_boundary)) {
    return {
      ok: false,
      code: "receipt-invalid-boundary",
      message: `unknown or missing os_boundary: ${String(receipt.os_boundary)}`,
    };
  }
  if (!isLauncherPolicyKind(receipt.launcher_policy)) {
    return {
      ok: false,
      code: "receipt-invalid-launcher-policy",
      message: `unknown or missing launcher_policy: ${String(receipt.launcher_policy)}`,
    };
  }
  if (!isSigningProfileKind(receipt.signing_profile)) {
    return {
      ok: false,
      code: "receipt-invalid-signing-profile",
      message: `unknown or missing signing_profile: ${String(receipt.signing_profile)}`,
    };
  }
  if (!isLauncherValidForOs(target.os, receipt.launcher_policy)) {
    return {
      ok: false,
      code: "receipt-invalid-launcher-policy",
      message: `launcher_policy '${receipt.launcher_policy}' is incompatible with target '${target.id}'`,
    };
  }

  // On unsandboxed hosts (macOS & Windows), write safety is mandatory and static-syscall-allowlist is impossible.
  if (target.os === "darwin" || target.os === "win32") {
    if (receipt.write_safety !== "proved-in-bounds") {
      return {
        ok: false,
        code: "receipt-write-safety-required",
        message: `target '${target.id}' requires write_safety='proved-in-bounds'`,
      };
    }
    if (receipt.os_boundary === "static-syscall-allowlist") {
      return {
        ok: false,
        code: "receipt-invalid-boundary",
        message: `target '${target.id}' loads OS system libraries and cannot claim os_boundary='static-syscall-allowlist'`,
      };
    }
  }

  // macOS Mach-O binaries require an explicit signing profile; lab-trace images are refused in normal run mode.
  if (target.os === "darwin") {
    if (receipt.signing_profile === "none") {
      return {
        ok: false,
        code: "receipt-macos-signature-required",
        message: `target '${target.id}' requires a non-empty macOS signing_profile`,
      };
    }
    if (opts.normalRunMode === true && receipt.signing_profile === "macos-lab-trace") {
      return {
        ok: false,
        code: "receipt-lab-trace-refused",
        message: "macos-lab-trace signed images are refused in normal run mode",
      };
    }
  }

  if (
    receipt.os_boundary === "host-table+sandbox" &&
    !isSandboxedLauncherForOs(target.os, receipt.launcher_policy)
  ) {
    return {
      ok: false,
      code: "receipt-unattested-sandbox",
      message: `os_boundary='host-table+sandbox' is not attested by launcher_policy='${receipt.launcher_policy}' on '${target.id}'`,
    };
  }

  return { ok: true };
}

/** Validates a declared `max_stack_bytes` value against the fixed portable ceiling. */
export function validatePortableStackBound(maxStackBytes: number): ReceiptValidationResult {
  if (!Number.isInteger(maxStackBytes) || maxStackBytes < 0 || maxStackBytes > MAX_PORTABLE_STACK_BYTES) {
    return {
      ok: false,
      code: "stack-bound-out-of-range",
      message: `max_stack_bytes must be an integer in [0, ${String(MAX_PORTABLE_STACK_BYTES)}]`,
    };
  }
  return { ok: true };
}
