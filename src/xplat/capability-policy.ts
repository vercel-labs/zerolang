/**
 * Unified cross-platform (`xplat`) capability policy resolver across Linux, macOS, and Windows.
 *
 * Bridges the 33-slot portable Host ABI (`src/xplat/host-abi.ts`) with:
 *  - Linux `guest-exec` seccomp-BPF / Landlock / namespaces (`deriveLinuxPortableSyscallAllowlist`
 *    + `resolveExecutionPolicy` in `src/verify/syscall-catalog.ts`),
 *  - macOS Hardened Runtime + Seatbelt (`deriveDarwinSeatbeltOptions` + `buildDarwinSeatbeltProfile`),
 *  - Windows Job Object + ACG + `FORCE_RELOCATE_IMAGES` (explicitly attested as resource / W^X /
 *    ASLR controls rather than an OS filesystem/network I/O sandbox).
 *
 * All functions are fail-closed, deterministic, and statically compilable under `scriptc --strict`.
 */
import {
  isPermanentlyForbiddenSyscall,
  resolveExecutionPolicy,
  type OperatorGrantId,
} from "../verify/syscall-catalog.ts";
import {
  HOST_ABI_SLOTS,
  isReadOnlyHostOpenFlags,
  resolveAllowedHostSlots,
} from "./host-abi.ts";
import { deriveLinuxPortableSyscallAllowlist } from "./host-summaries.ts";
import { deriveLinuxArm64PortableSyscallAllowlist } from "./linux-arm64-abi-seam.ts";
import {
  buildDarwinSeatbeltProfile,
  isSafeSeatbeltPath,
  type DarwinSeatbeltOptions,
} from "./run-darwin.ts";
import { targetById, type IsaId, type NativeXplatTargetId, type XplatOs } from "./targets.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export { isReadOnlyHostOpenFlags };

export type HostSlotCapabilityKind = "core" | "core-ext" | "ipc" | "fs-ro" | "fs-rw" | "net";

export type HostSlotCapabilityOptions = {
  /**
   * True ONLY when every reachable `host_open` call in the verified core has been statically
   * proved to pass a constant read-only `HOST_OPEN_FLAGS` value (`RDONLY` or `RDONLY | NOFOLLOW`).
   * Defaults to `false` (fail closed as `fs-rw`).
   */
  readonly hostOpenReadOnly?: boolean;
};

export type XplatIsolationBoundaryId =
  | "seccomp-bpf+landlock+namespaces"
  | "hardened-runtime+seatbelt"
  | "hardened-runtime+rlimits-only"
  | "job-object+acg+force-relocate-no-io-sandbox";

export type XplatIsolationBoundaryAttestation = {
  readonly id: XplatIsolationBoundaryId;
  readonly os: XplatOs;
  readonly enforcesOsIoSandbox: boolean;
  readonly enforcesCodeIntegrity: boolean;
  readonly enforcesResourceLimits: boolean;
  readonly summary: string;
};

export const WIN32_ISOLATION_BOUNDARY: XplatIsolationBoundaryAttestation = {
  id: "job-object+acg+force-relocate-no-io-sandbox",
  os: "win32",
  enforcesOsIoSandbox: false,
  enforcesCodeIntegrity: true,
  enforcesResourceLimits: true,
  summary:
    "Windows Job Object + ACG (DynamicCodePolicy) + FORCE_RELOCATE_IMAGES enforce resource limits, W^X code integrity, and ASLR only; they are not an OS filesystem/network I/O sandbox. Windows I/O confinement relies on verified host-table ABI seams and static core write-safety.",
};

export const LINUX_ISOLATION_BOUNDARY: XplatIsolationBoundaryAttestation = {
  id: "seccomp-bpf+landlock+namespaces",
  os: "linux",
  enforcesOsIoSandbox: true,
  enforcesCodeIntegrity: true,
  enforcesResourceLimits: true,
  summary:
    "Linux guest-exec enforces minimal per-slot seccomp-BPF allowlists, Landlock filesystem rules, unprivileged user/mount/pid/net namespaces, and RLIMIT/cgroup resource ceilings.",
};

export const DARWIN_SEATBELT_ISOLATION_BOUNDARY: XplatIsolationBoundaryAttestation = {
  id: "hardened-runtime+seatbelt",
  os: "darwin",
  enforcesOsIoSandbox: true,
  enforcesCodeIntegrity: true,
  enforcesResourceLimits: true,
  summary:
    "macOS guest-exec-macos enforces Hardened Runtime (CS_ADHOC | CS_RUNTIME, lab-trace rejected), RLIMIT/RSS watchdogs, and a least-privilege deny-default Seatbelt profile derived from allowed_host_slots.",
};

export const DARWIN_NO_SEATBELT_ISOLATION_BOUNDARY: XplatIsolationBoundaryAttestation = {
  id: "hardened-runtime+rlimits-only",
  os: "darwin",
  enforcesOsIoSandbox: false,
  enforcesCodeIntegrity: true,
  enforcesResourceLimits: true,
  summary:
    "macOS guest-exec-macos without --sandbox enforces Hardened Runtime and RLIMIT/RSS watchdogs without Seatbelt OS I/O confinement.",
};

const CORE_EXT_SLOT_NAMES: ReadonlySet<string> = new Set([
  "host_sleep_ns",
  "host_sys_info",
  "host_user_name",
]);

const FS_RO_SLOT_NAMES: ReadonlySet<string> = new Set([
  "host_stat",
  "host_fstat",
  "host_dir_open",
  "host_dir_read",
  "host_dir_close",
  "host_getcwd",
  "host_seek",
]);

const FS_RW_SLOT_NAMES: ReadonlySet<string> = new Set([
  "host_open",
  "host_mkdir",
  "host_unlink",
  "host_rename",
  "host_link",
  "host_utimes",
  "host_chmod",
]);

const IPC_SLOT_NAMES: ReadonlySet<string> = new Set([
  "host_poll_create",
  "host_poll_ctl",
  "host_poll_wait",
]);

const NET_SLOT_NAMES: ReadonlySet<string> = new Set([
  "host_tcp_listen",
  "host_tcp_accept",
  "host_tcp_connect",
  "host_tcp_shutdown",
]);

/** Classifies a canonical Host ABI slot name into its capability tier (or null if unknown). */
export function classifyHostSlotCapability(
  slotName: string,
  opts?: HostSlotCapabilityOptions,
): HostSlotCapabilityKind | null {
  if (NET_SLOT_NAMES.has(slotName)) return "net";
  if (IPC_SLOT_NAMES.has(slotName)) return "ipc";
  if (slotName === "host_open" && opts?.hostOpenReadOnly === true) return "fs-ro";
  if (FS_RW_SLOT_NAMES.has(slotName)) return "fs-rw";
  if (FS_RO_SLOT_NAMES.has(slotName)) return "fs-ro";
  if (CORE_EXT_SLOT_NAMES.has(slotName)) return "core-ext";
  for (let i = 0; i < HOST_ABI_SLOTS.length; i++) {
    if (HOST_ABI_SLOTS[i]!.name === slotName) return "core";
  }
  return null;
}

function resolveEffectiveHostOpenReadOnly(
  canonicalSlots: readonly string[],
  coreBytes: readonly number[] | undefined,
  isa: IsaId | undefined,
  explicitFlag: boolean | undefined,
  rodataBytes: readonly number[] | Uint8Array | undefined,
): boolean {
  if (canonicalSlots.indexOf("host_open") < 0) return false;
  if (coreBytes !== undefined) {
    if (isa === undefined) return false;
    const ws = verifyWriteSafety({
      isa,
      bytes: coreBytes,
      allowedHostSlots: canonicalSlots,
      ...(rodataBytes !== undefined ? { rodataBytes } : {}),
    });
    return ws.ok && ws.hostOpenReadOnly === true;
  }
  return explicitFlag === true;
}

export type XplatSlotCapabilitySummary = {
  readonly hasCoreExt: boolean;
  readonly hasIpc: boolean;
  readonly hasFsRo: boolean;
  readonly hasFsRw: boolean;
  readonly hasNet: boolean;
  readonly requiredGrants: readonly OperatorGrantId[];
};

export function summarizeHostSlotCapabilities(
  canonicalSlots: readonly string[],
  opts?: HostSlotCapabilityOptions,
): XplatSlotCapabilitySummary {
  let hasCoreExt = false;
  let hasIpc = false;
  let hasFsRo = false;
  let hasFsRw = false;
  let hasNet = false;
  for (let i = 0; i < canonicalSlots.length; i++) {
    const kind = classifyHostSlotCapability(canonicalSlots[i]!, opts);
    if (kind === "core-ext") hasCoreExt = true;
    else if (kind === "ipc") hasIpc = true;
    else if (kind === "fs-ro") hasFsRo = true;
    else if (kind === "fs-rw") hasFsRw = true;
    else if (kind === "net") hasNet = true;
  }
  const requiredGrants: OperatorGrantId[] = [];
  if (hasCoreExt) requiredGrants.push("core-ext");
  if (hasIpc) requiredGrants.push("ipc");
  if (hasFsRo && !hasFsRw) requiredGrants.push("fs-ro");
  if (hasFsRw) requiredGrants.push("fs-rw");
  if (hasNet) requiredGrants.push("net");
  return { hasCoreExt, hasIpc, hasFsRo, hasFsRw, hasNet, requiredGrants };
}

export type DeriveDarwinSeatbeltInput = {
  readonly binaryPath: string;
  readonly allowedHostSlots: readonly string[];
  readonly allowDir?: string;
  readonly allowReadOnlyDir?: string;
  readonly allowLoopbackNet?: boolean;
  readonly grants?: readonly OperatorGrantId[];
  /** Optional proved constant-`RDONLY` `host_open` flag (ignored if `coreBytes` is provided). */
  readonly hostOpenReadOnly?: boolean;
  /** Optional core machine code + `isa` to statically prove constant-`RDONLY` `host_open` flags. */
  readonly coreBytes?: readonly number[];
  readonly isa?: IsaId;
  readonly rodataBytes?: readonly number[] | Uint8Array;
};

export type DeriveDarwinSeatbeltResult =
  | {
      readonly ok: true;
      readonly options: DarwinSeatbeltOptions;
      readonly profile: string;
      readonly capabilities: XplatSlotCapabilitySummary;
    }
  | {
      readonly ok: false;
      readonly code:
        | "host-slot-invalid"
        | "host-slot-duplicate"
        | "host-slot-unknown"
        | "unsafe-seatbelt-path"
        | "seatbelt-dir-grant-required"
        | "seatbelt-net-grant-required";
      readonly message: string;
    };

/**
 * Derives least-privilege `DarwinSeatbeltOptions` and renders the corresponding Seatbelt
 * profile strictly from `allowedHostSlots` and explicit operator grants:
 *  - Never over-grants: strips `allowLoopbackNet` when no `net` slot is declared, strips
 *    directory rules when no `fs` slot is declared, and downgrades `allowDir` to read-only
 *    (`allowReadOnlyDir`) when only `fs-ro` slots are declared.
 *  - Fails closed when `fs-rw`, `fs-ro`, or `net` slots are declared without matching grants.
 */
export function deriveDarwinSeatbeltOptions(
  input: DeriveDarwinSeatbeltInput,
): DeriveDarwinSeatbeltResult {
  if (!isSafeSeatbeltPath(input.binaryPath)) {
    return {
      ok: false,
      code: "unsafe-seatbelt-path",
      message: "binaryPath contains characters disallowed in Seatbelt profile",
    };
  }
  const resolved = resolveAllowedHostSlots(input.allowedHostSlots);
  if (!resolved.ok) {
    const code =
      resolved.code === "host-slot-invalid" ||
      resolved.code === "host-slot-duplicate" ||
      resolved.code === "host-slot-unknown"
        ? resolved.code
        : "host-slot-unknown";
    return { ok: false, code, message: resolved.message };
  }

  const hostOpenReadOnly = resolveEffectiveHostOpenReadOnly(
    resolved.canonicalNames,
    input.coreBytes,
    input.isa,
    input.hostOpenReadOnly,
    input.rodataBytes,
  );
  const caps = summarizeHostSlotCapabilities(resolved.canonicalNames, { hostOpenReadOnly });
  const grantSet = new Set<OperatorGrantId>(input.grants ?? []);

  let allowDir: string | undefined = undefined;
  let allowReadOnlyDir: string | undefined = undefined;
  if (caps.hasFsRw) {
    if (input.allowDir === undefined || input.allowDir.length === 0) {
      return {
        ok: false,
        code: "seatbelt-dir-grant-required",
        message: "macOS Seatbelt requires an explicit allowDir for writable filesystem host slots",
      };
    }
    if (!isSafeSeatbeltPath(input.allowDir)) {
      return {
        ok: false,
        code: "unsafe-seatbelt-path",
        message: "allowDir contains characters disallowed in Seatbelt profile",
      };
    }
    allowDir = input.allowDir;
    if (
      input.allowReadOnlyDir !== undefined &&
      input.allowReadOnlyDir.length > 0 &&
      input.allowReadOnlyDir !== allowDir
    ) {
      if (!isSafeSeatbeltPath(input.allowReadOnlyDir)) {
        return {
          ok: false,
          code: "unsafe-seatbelt-path",
          message: "allowReadOnlyDir contains characters disallowed in Seatbelt profile",
        };
      }
      allowReadOnlyDir = input.allowReadOnlyDir;
    }
  } else if (caps.hasFsRo) {
    const roCandidate = input.allowReadOnlyDir ?? input.allowDir;
    if (roCandidate === undefined || roCandidate.length === 0) {
      return {
        ok: false,
        code: "seatbelt-dir-grant-required",
        message: "macOS Seatbelt requires an explicit allowReadOnlyDir or allowDir for read-only filesystem host slots",
      };
    }
    if (!isSafeSeatbeltPath(roCandidate)) {
      return {
        ok: false,
        code: "unsafe-seatbelt-path",
        message: "allowReadOnlyDir contains characters disallowed in Seatbelt profile",
      };
    }
    allowReadOnlyDir = roCandidate;
  }

  let allowLoopbackNet = false;
  if (caps.hasNet) {
    if (input.allowLoopbackNet !== true && !grantSet.has("net")) {
      return {
        ok: false,
        code: "seatbelt-net-grant-required",
        message: "macOS Seatbelt requires explicit allowLoopbackNet or 'net' grant for networking host slots",
      };
    }
    allowLoopbackNet = true;
  }

  const options: DarwinSeatbeltOptions = {
    binaryPath: input.binaryPath,
    ...(allowDir !== undefined ? { allowDir } : {}),
    ...(allowReadOnlyDir !== undefined ? { allowReadOnlyDir } : {}),
    ...(allowLoopbackNet ? { allowLoopbackNet: true } : {}),
  };
  const built = buildDarwinSeatbeltProfile(options);
  if (!built.ok) {
    return { ok: false, code: built.code, message: built.message };
  }
  return {
    ok: true,
    options,
    profile: built.profile,
    capabilities: caps,
  };
}

export type XplatCapabilityPolicyInput = {
  readonly target: NativeXplatTargetId;
  readonly allowedHostSlots: readonly string[];
  readonly grants?: readonly OperatorGrantId[];
  /** When true, fail closed if any required operator grant is absent. */
  readonly enforceGrants?: boolean;
  /** macOS Seatbelt options (only consulted for `darwin-*` targets when `seatbelt === true`). */
  readonly seatbelt?: boolean;
  readonly seatbeltBinaryPath?: string;
  readonly allowDir?: string;
  readonly allowReadOnlyDir?: string;
  readonly allowLoopbackNet?: boolean;
  /** Optional proved constant-`RDONLY` `host_open` flag (ignored if `coreBytes` is provided). */
  readonly hostOpenReadOnly?: boolean;
  /** Optional core machine code to statically prove constant-`RDONLY` `host_open` flags. */
  readonly coreBytes?: readonly number[];
  readonly rodataBytes?: readonly number[] | Uint8Array;
};

export type XplatCapabilityPolicyOk = {
  readonly ok: true;
  readonly target: NativeXplatTargetId;
  readonly os: XplatOs;
  readonly canonicalSlots: readonly string[];
  readonly capabilities: XplatSlotCapabilitySummary;
  readonly missingGrants: readonly OperatorGrantId[];
  readonly isolationBoundary: XplatIsolationBoundaryAttestation;
  readonly linuxSyscalls?: readonly string[];
  readonly linuxRequiresOutputDir?: boolean;
  readonly linuxRequiresNetns?: boolean;
  readonly darwinSeatbelt?: {
    readonly options: DarwinSeatbeltOptions;
    readonly profile: string;
  };
};

export type XplatCapabilityPolicyFail = {
  readonly ok: false;
  readonly code: string;
  readonly message: string;
  readonly missingGrants?: readonly OperatorGrantId[];
};

export type XplatCapabilityPolicyResult = XplatCapabilityPolicyOk | XplatCapabilityPolicyFail;

/**
 * Resolves the effective OS capability policy and isolation boundary attestation for a
 * portable core targeting Linux, macOS, or Windows.
 */
export function resolveXplatCapabilityPolicy(
  input: XplatCapabilityPolicyInput,
): XplatCapabilityPolicyResult {
  const desc = targetById(input.target);
  if (desc === null) {
    return {
      ok: false,
      code: "unknown-target",
      message: `unknown native xplat target '${String(input.target)}'`,
    };
  }
  const resolved = resolveAllowedHostSlots(input.allowedHostSlots);
  if (!resolved.ok) {
    return { ok: false, code: resolved.code, message: resolved.message };
  }

  const hostOpenReadOnly = resolveEffectiveHostOpenReadOnly(
    resolved.canonicalNames,
    input.coreBytes,
    desc.isa,
    input.hostOpenReadOnly,
    input.rodataBytes,
  );
  const caps = summarizeHostSlotCapabilities(resolved.canonicalNames, { hostOpenReadOnly });
  const grantSet = new Set<OperatorGrantId>(input.grants ?? []);
  // `fs-rw` satisfies read-only FS needs as well.
  if (grantSet.has("fs-rw")) grantSet.add("fs-ro");
  if (input.allowLoopbackNet === true) grantSet.add("net");
  if (input.allowDir !== undefined && input.allowDir.length > 0) {
    grantSet.add("fs-rw");
    grantSet.add("fs-ro");
  }
  if (input.allowReadOnlyDir !== undefined && input.allowReadOnlyDir.length > 0) {
    grantSet.add("fs-ro");
  }

  const missingGrants: OperatorGrantId[] = [];
  for (let i = 0; i < caps.requiredGrants.length; i++) {
    const g = caps.requiredGrants[i]!;
    if (!grantSet.has(g)) missingGrants.push(g);
  }

  if (desc.os === "linux") {
    const allow =
      desc.isa === "aarch64"
        ? deriveLinuxArm64PortableSyscallAllowlist(resolved.canonicalNames)
        : deriveLinuxPortableSyscallAllowlist(resolved.canonicalNames);
    if (!allow.ok) {
      return { ok: false, code: allow.code, message: allow.message };
    }
    for (let i = 0; i < allow.names.length; i++) {
      const nm = allow.names[i]!;
      if (isPermanentlyForbiddenSyscall(nm)) {
        return {
          ok: false,
          code: "syscall-permanently-forbidden",
          message: `derived Linux syscall '${nm}' is permanently forbidden`,
        };
      }
    }
    if (input.enforceGrants === true) {
      if (missingGrants.length > 0) {
        return {
          ok: false,
          code: "xplat-grant-required",
          message: `Linux target '${input.target}' requires operator grant(s): ${missingGrants.join(", ")}`,
          missingGrants,
        };
      }
      // Portable Linux shims always issue `rt_sigaction` at startup to ignore SIGPIPE;
      // validate all derived syscalls through `resolveExecutionPolicy`, granting `core-ext`
      // only for that fixed startup syscall when no `core-ext` host slot was declared.
      const policyGrants: OperatorGrantId[] = Array.from(grantSet);
      if (!caps.hasCoreExt && policyGrants.indexOf("core-ext") < 0) {
        policyGrants.push("core-ext");
      }
      const execPolicy = resolveExecutionPolicy({
        command: "run-elf",
        arch: desc.isa === "aarch64" ? "linux-aarch64" : "linux-x86_64",
        runner: "guest-exec",
        provedSyscalls: allow.names,
        operatorGrants: policyGrants,
      });
      if (!execPolicy.ok) {
        return {
          ok: false,
          code: execPolicy.code,
          message: execPolicy.message,
          ...(missingGrants.length > 0 ? { missingGrants } : {}),
        };
      }
    }
    return {
      ok: true,
      target: input.target,
      os: "linux",
      canonicalSlots: resolved.canonicalNames,
      capabilities: caps,
      missingGrants,
      isolationBoundary: LINUX_ISOLATION_BOUNDARY,
      linuxSyscalls: allow.names,
      linuxRequiresOutputDir: caps.hasFsRw,
      linuxRequiresNetns: caps.hasNet,
    };
  }

  if (desc.os === "darwin") {
    if (input.enforceGrants === true && missingGrants.length > 0) {
      return {
        ok: false,
        code: "xplat-grant-required",
        message: `macOS target '${input.target}' requires operator grant(s): ${missingGrants.join(", ")}`,
        missingGrants,
      };
    }
    if (input.seatbelt === true) {
      const derivedSb = deriveDarwinSeatbeltOptions({
        binaryPath: input.seatbeltBinaryPath ?? "/tmp/portable.macho",
        allowedHostSlots: resolved.canonicalNames,
        ...(input.allowDir !== undefined ? { allowDir: input.allowDir } : {}),
        ...(input.allowReadOnlyDir !== undefined ? { allowReadOnlyDir: input.allowReadOnlyDir } : {}),
        ...(input.allowLoopbackNet !== undefined ? { allowLoopbackNet: input.allowLoopbackNet } : {}),
        ...(input.grants !== undefined ? { grants: input.grants } : {}),
        hostOpenReadOnly,
      });
      if (!derivedSb.ok) {
        return {
          ok: false,
          code: derivedSb.code,
          message: derivedSb.message,
          ...(missingGrants.length > 0 ? { missingGrants } : {}),
        };
      }
      return {
        ok: true,
        target: input.target,
        os: "darwin",
        canonicalSlots: resolved.canonicalNames,
        capabilities: caps,
        missingGrants,
        isolationBoundary: DARWIN_SEATBELT_ISOLATION_BOUNDARY,
        darwinSeatbelt: {
          options: derivedSb.options,
          profile: derivedSb.profile,
        },
      };
    }
    return {
      ok: true,
      target: input.target,
      os: "darwin",
      canonicalSlots: resolved.canonicalNames,
      capabilities: caps,
      missingGrants,
      isolationBoundary: DARWIN_NO_SEATBELT_ISOLATION_BOUNDARY,
    };
  }

  // Windows (`win32-x86_64`, `win32-aarch64`)
  if (input.enforceGrants === true && missingGrants.length > 0) {
    return {
      ok: false,
      code: "xplat-grant-required",
      message: `Windows target '${input.target}' requires operator grant(s): ${missingGrants.join(", ")}`,
      missingGrants,
    };
  }
  return {
    ok: true,
    target: input.target,
    os: "win32",
    canonicalSlots: resolved.canonicalNames,
    capabilities: caps,
    missingGrants,
    isolationBoundary: WIN32_ISOLATION_BOUNDARY,
  };
}
