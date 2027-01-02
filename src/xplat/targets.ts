/**
 * Cross-platform ISA and target descriptors for opt-in portable zerolang programs.
 *
 * Lives strictly under `src/xplat/` so legacy Linux `src/arch/descriptor.ts` stays closed
 * and untouched for existing `.hex` users. Every descriptor is plain data with no function
 * fields so `scriptc --strict` compiles all dispatch statically.
 */
import { AARCH64_ARCH, X86_64_ARCH, type ArchDescriptor, type ArchId } from "../arch/descriptor.ts";

/** Supported native instruction set architectures for portable cores. */
export type IsaId = "x86_64" | "aarch64";

export const SUPPORTED_ISAS: readonly IsaId[] = ["x86_64", "aarch64"];

/** OS-blind portable core target identifiers (one `.hex` per native ISA, zero OS bytes). */
export type PortableCoreTargetId = "arch-x86_64" | "arch-aarch64";

export const PORTABLE_CORE_TARGETS: readonly PortableCoreTargetId[] = [
  "arch-x86_64",
  "arch-aarch64",
];

/** Native operating systems supported by xplat container templates. */
export type XplatOs = "linux" | "darwin" | "win32";

/** Executable container formats supported by xplat verification and packing. */
export type ContainerFormat = "elf64" | "macho64" | "pe32plus";

/** Closed set of native OS×ISA target identifiers. */
export type NativeXplatTargetId =
  | "linux-x86_64"
  | "linux-aarch64"
  | "darwin-aarch64"
  | "darwin-x86_64"
  | "win32-x86_64"
  | "win32-aarch64";

export const NATIVE_XPLAT_TARGETS: readonly NativeXplatTargetId[] = [
  "linux-x86_64",
  "linux-aarch64",
  "darwin-aarch64",
  "darwin-x86_64",
  "win32-x86_64",
  "win32-aarch64",
];

/** Trust boundary attested by receipts for a native target execution or verification. */
export type OsBoundaryKind =
  | "static-syscall-allowlist"
  | "host-table-only"
  | "host-table+sandbox";

/** Rollout support tier for a native target. */
export type V1SupportTier = "v1-native" | "post-v1-followup";

/**
 * Fixed portable total stack-depth ceiling across all native OSes (192 KiB),
 * sized below Linux's stack guard gap so every verified stack fits identically on
 * Linux, macOS, and Windows (where PE commits the full verified stack up front).
 */
export const MAX_PORTABLE_STACK_BYTES = 196_608;

/**
 * Maximum opt-in probed portable stack ceiling across all native OSes (2 MiB,
 * `local engineering choice`). Selecting `maxStackBytes > MAX_PORTABLE_STACK_BYTES`
 * requires explicit OS stack reservation in every container header (`PT_GNU_STACK.p_memsz`,
 * `LC_MAIN.stacksize`, PE32+ `SizeOfStackReserve == SizeOfStackCommit`) AND static proof
 * of 4 KiB page-touching stack-probe prologues (Microsoft Win64 prolog / GCC
 * `-fstack-clash-protection` precedent).
 */
export const MAX_PROBED_PORTABLE_STACK_BYTES = 2 * 1024 * 1024;

/** Maximum unprobed stack-allocation stride (4 KiB OS guard page). */
export const STACK_PROBE_PAGE_BYTES = 4096;

/** Fixed relative layout identifier for the 112 KiB disjoint RW/context map. */
export const PORTABLE_LAYOUT_112K_V1 = "xplat-112k-v1";

/** Opt-in large portable layout identifier (256 KiB code / 1 MiB rodata, matching `app-v1`). */
export const PORTABLE_LAYOUT_LARGE_V1 = "xplat-large-v1";

/** Supported portable relative layout identifiers. */
export type PortableLayoutId = typeof PORTABLE_LAYOUT_112K_V1 | typeof PORTABLE_LAYOUT_LARGE_V1;

/** Pure ISA facts derived from the legacy Linux descriptors without duplicating tables. */
export type IsaDescriptor = {
  readonly id: IsaId;
  readonly archName: string;
  readonly legacyArchId: ArchId;
  readonly trapPattern: readonly number[];
  readonly trapPatternHex: string;
  readonly insnAlign: number;
  readonly minInsnBytes: number;
  readonly maxInsnBytes: number;
  readonly loopAlignBytes: number;
  readonly gprCount: number;
  readonly gpr64: readonly string[];
  readonly gpr32: readonly string[];
  readonly gpr16: readonly string[];
  readonly gpr8: readonly string[];
  readonly gpr8NoRex: readonly string[];
  readonly vectorRegs: readonly string[];
  readonly vectorRegsExt: readonly string[];
  readonly vectorRegs256: readonly string[];
  readonly vectorRegs512: readonly string[];
  readonly maskRegs: readonly string[];
  readonly calleeSaved: readonly string[];
  readonly calleeSavedSimd: readonly string[];
  readonly callerSaved: readonly string[];
  readonly stackReg: string;
  readonly inputPointerReg: string;
  readonly inputLengthReg: string;
  readonly resultReg: string;
  readonly callReturnPushBytes: number;
  readonly hasHighByteRegs: boolean;
  readonly oracleName: string;
  readonly traceRegisters: readonly string[];
};

function isaFromLegacy(id: IsaId, arch: ArchDescriptor): IsaDescriptor {
  return {
    id,
    archName: arch.archName,
    legacyArchId: arch.id,
    trapPattern: arch.trapPattern,
    trapPatternHex: arch.trapPatternHex,
    insnAlign: arch.insnAlign,
    minInsnBytes: arch.minInsnBytes,
    maxInsnBytes: arch.maxInsnBytes,
    loopAlignBytes: arch.loopAlignBytes,
    gprCount: arch.gprCount,
    gpr64: arch.gpr64,
    gpr32: arch.gpr32,
    gpr16: arch.gpr16,
    gpr8: arch.gpr8,
    gpr8NoRex: arch.gpr8NoRex,
    vectorRegs: arch.vectorRegs,
    vectorRegsExt: arch.vectorRegsExt,
    vectorRegs256: arch.vectorRegs256,
    vectorRegs512: arch.vectorRegs512,
    maskRegs: arch.maskRegs,
    calleeSaved: arch.calleeSaved,
    calleeSavedSimd: arch.calleeSavedSimd,
    callerSaved: arch.callerSaved,
    stackReg: arch.stackReg,
    inputPointerReg: arch.inputPointerReg,
    inputLengthReg: arch.inputLengthReg,
    resultReg: arch.resultReg,
    callReturnPushBytes: arch.callReturnPushBytes,
    hasHighByteRegs: arch.hasHighByteRegs,
    oracleName: arch.oracleName,
    traceRegisters: arch.traceRegisters,
  };
}

export const X86_64_ISA: IsaDescriptor = isaFromLegacy("x86_64", X86_64_ARCH);
export const AARCH64_ISA: IsaDescriptor = isaFromLegacy("aarch64", AARCH64_ARCH);

/** Target-specific OS, container, alignment, and safety policy descriptor. */
export type TargetDescriptor = {
  readonly id: NativeXplatTargetId;
  readonly isa: IsaId;
  readonly os: XplatOs;
  readonly container: ContainerFormat;
  readonly supportTier: V1SupportTier;
  readonly pageBytes: number;
  readonly portableRedZoneBytes: number;
  readonly maxPortableStackBytes: number;
  readonly defaultOsBoundary: OsBoundaryKind;
  readonly mandatorySandbox: boolean;
  /**
   * True only when the target has a mandatory kernel sandbox (Linux).
   * On macOS and Windows, unverified bytes must never run natively; they route to the
   * emulator only.
   */
  readonly allowNativeUnverified: boolean;
  readonly guestHelperName: string;
  readonly legacyArchId: ArchId | null;
};

export const LINUX_X86_64_TARGET: TargetDescriptor = {
  id: "linux-x86_64",
  isa: "x86_64",
  os: "linux",
  container: "elf64",
  supportTier: "v1-native",
  pageBytes: 0x1000,
  portableRedZoneBytes: 0,
  maxPortableStackBytes: MAX_PORTABLE_STACK_BYTES,
  defaultOsBoundary: "static-syscall-allowlist",
  mandatorySandbox: true,
  allowNativeUnverified: true,
  guestHelperName: "guest-exec",
  legacyArchId: "linux-x86_64",
};

export const LINUX_AARCH64_TARGET: TargetDescriptor = {
  id: "linux-aarch64",
  isa: "aarch64",
  os: "linux",
  container: "elf64",
  supportTier: "v1-native",
  pageBytes: 0x1000,
  portableRedZoneBytes: 0,
  maxPortableStackBytes: MAX_PORTABLE_STACK_BYTES,
  defaultOsBoundary: "static-syscall-allowlist",
  mandatorySandbox: true,
  allowNativeUnverified: true,
  guestHelperName: "guest-exec",
  legacyArchId: "linux-aarch64",
};

export const DARWIN_AARCH64_TARGET: TargetDescriptor = {
  id: "darwin-aarch64",
  isa: "aarch64",
  os: "darwin",
  container: "macho64",
  supportTier: "v1-native",
  pageBytes: 0x4000,
  portableRedZoneBytes: 0,
  maxPortableStackBytes: MAX_PORTABLE_STACK_BYTES,
  defaultOsBoundary: "host-table-only",
  mandatorySandbox: false,
  allowNativeUnverified: false,
  guestHelperName: "guest-exec-macos",
  legacyArchId: null,
};

export const DARWIN_X86_64_TARGET: TargetDescriptor = {
  id: "darwin-x86_64",
  isa: "x86_64",
  os: "darwin",
  container: "macho64",
  supportTier: "post-v1-followup",
  pageBytes: 0x1000,
  portableRedZoneBytes: 0,
  maxPortableStackBytes: MAX_PORTABLE_STACK_BYTES,
  defaultOsBoundary: "host-table-only",
  mandatorySandbox: false,
  allowNativeUnverified: false,
  guestHelperName: "guest-exec-macos",
  legacyArchId: null,
};

export const WIN32_X86_64_TARGET: TargetDescriptor = {
  id: "win32-x86_64",
  isa: "x86_64",
  os: "win32",
  container: "pe32plus",
  supportTier: "v1-native",
  pageBytes: 0x1000,
  portableRedZoneBytes: 0,
  maxPortableStackBytes: MAX_PORTABLE_STACK_BYTES,
  defaultOsBoundary: "host-table-only",
  mandatorySandbox: false,
  allowNativeUnverified: false,
  guestHelperName: "guest-exec-win32.exe",
  legacyArchId: null,
};

export const WIN32_AARCH64_TARGET: TargetDescriptor = {
  id: "win32-aarch64",
  isa: "aarch64",
  os: "win32",
  container: "pe32plus",
  supportTier: "v1-native",
  pageBytes: 0x1000,
  portableRedZoneBytes: 0,
  maxPortableStackBytes: MAX_PORTABLE_STACK_BYTES,
  defaultOsBoundary: "host-table-only",
  mandatorySandbox: false,
  allowNativeUnverified: false,
  guestHelperName: "guest-exec-win32.exe",
  legacyArchId: null,
};

export const TARGET_DESCRIPTORS: readonly TargetDescriptor[] = [
  LINUX_X86_64_TARGET,
  LINUX_AARCH64_TARGET,
  DARWIN_AARCH64_TARGET,
  DARWIN_X86_64_TARGET,
  WIN32_X86_64_TARGET,
  WIN32_AARCH64_TARGET,
];

export function isaById(id: string): IsaDescriptor | null {
  if (id === "x86_64") return X86_64_ISA;
  if (id === "aarch64") return AARCH64_ISA;
  return null;
}

export function isPortableCoreTarget(id: string): id is PortableCoreTargetId {
  return id === "arch-x86_64" || id === "arch-aarch64";
}

export function isaForPortableCoreTarget(id: PortableCoreTargetId): IsaDescriptor {
  return id === "arch-aarch64" ? AARCH64_ISA : X86_64_ISA;
}

export function targetById(id: string): TargetDescriptor | null {
  if (id === "linux-x86_64") return LINUX_X86_64_TARGET;
  if (id === "linux-aarch64") return LINUX_AARCH64_TARGET;
  if (id === "darwin-aarch64") return DARWIN_AARCH64_TARGET;
  if (id === "darwin-x86_64") return DARWIN_X86_64_TARGET;
  if (id === "win32-x86_64") return WIN32_X86_64_TARGET;
  if (id === "win32-aarch64") return WIN32_AARCH64_TARGET;
  return null;
}

export function isNativeXplatTarget(id: string): id is NativeXplatTargetId {
  return targetById(id) !== null;
}

/** Local execution capability for a `(hostPlatform, hostArch, coreIsa)` triple. */
export type HostExecutionCapability = {
  readonly mode: "native" | "emulated" | "unavailable";
  readonly unverifiedMode: "native-sandbox" | "emulated-only" | "unavailable";
  readonly nativeTarget: NativeXplatTargetId | null;
  readonly note: string;
};

/**
 * Reports whether `zero run` on `(hostPlatform, hostArch)` can execute a portable core
 * of `coreIsa` natively, via the built-in AArch64 emulator, or not at all locally.
 *
 * Unverified bytes never execute natively on macOS or Windows: they run in the AArch64
 * emulator only (or are refused as unavailable on x86-64 without a Linux sandbox).
 */
export function hostExecutionCapability(
  hostPlatform: string,
  hostArch: string,
  coreIsa: IsaId,
): HostExecutionCapability {
  const isX64Host = hostArch === "x64" || hostArch === "x86_64";
  const isArm64Host = hostArch === "arm64" || hostArch === "aarch64";

  if (hostPlatform === "linux") {
    if (coreIsa === "x86_64" && isX64Host) {
      return {
        mode: "native",
        unverifiedMode: "native-sandbox",
        nativeTarget: "linux-x86_64",
        note: "native execution inside mandatory Linux guest-exec sandbox",
      };
    }
    if (coreIsa === "aarch64" && isArm64Host) {
      return {
        mode: "native",
        unverifiedMode: "native-sandbox",
        nativeTarget: "linux-aarch64",
        note: "native execution inside mandatory Linux guest-exec sandbox (or AArch64 emulator)",
      };
    }
    if (coreIsa === "aarch64") {
      return {
        mode: "emulated",
        unverifiedMode: "emulated-only",
        nativeTarget: null,
        note: "runs via built-in AArch64 emulator with virtual host table",
      };
    }
    return {
      mode: "unavailable",
      unverifiedMode: "unavailable",
      nativeTarget: null,
      note: "x86-64 execution is unavailable locally on Linux AArch64 (verify, pack, and prove work)",
    };
  }

  if (hostPlatform === "darwin") {
    if (coreIsa === "aarch64" && isArm64Host) {
      return {
        mode: "native",
        unverifiedMode: "emulated-only",
        nativeTarget: "darwin-aarch64",
        note: "verified cores run natively on Apple silicon (non-admin); unverified bytes run in emulator only",
      };
    }
    if (coreIsa === "x86_64" && isX64Host) {
      return {
        mode: "native",
        unverifiedMode: "unavailable",
        nativeTarget: "darwin-x86_64",
        note: "verified cores run natively on Intel macOS (non-admin); unverified x86-64 bytes are refused natively",
      };
    }
    if (coreIsa === "aarch64") {
      return {
        mode: "emulated",
        unverifiedMode: "emulated-only",
        nativeTarget: null,
        note: "runs via built-in AArch64 emulator with virtual host table",
      };
    }
    return {
      mode: "unavailable",
      unverifiedMode: "unavailable",
      nativeTarget: null,
      note: "x86-64 execution is unavailable locally on Apple silicon macOS (verify, pack, and prove work)",
    };
  }

  if (hostPlatform === "win32") {
    if (coreIsa === "x86_64" && isX64Host) {
      return {
        mode: "native",
        unverifiedMode: "unavailable",
        nativeTarget: "win32-x86_64",
        note: "verified cores run natively under non-admin Win32 Job+ACG; unverified x86-64 bytes are refused natively",
      };
    }
    if (coreIsa === "aarch64" && isArm64Host) {
      return {
        mode: "native",
        unverifiedMode: "emulated-only",
        nativeTarget: "win32-aarch64",
        note: "verified cores run natively under non-admin Win32 Job+ACG; unverified bytes run in emulator only",
      };
    }
    if (coreIsa === "aarch64") {
      return {
        mode: "emulated",
        unverifiedMode: "emulated-only",
        nativeTarget: null,
        note: "runs via built-in AArch64 emulator with virtual host table",
      };
    }
    return {
      mode: "unavailable",
      unverifiedMode: "unavailable",
      nativeTarget: null,
      note: "x86-64 execution is unavailable locally on Windows ARM64 (verify, pack, and prove work)",
    };
  }

  if (coreIsa === "aarch64") {
    return {
      mode: "emulated",
      unverifiedMode: "emulated-only",
      nativeTarget: null,
      note: "runs via built-in AArch64 emulator with virtual host table",
    };
  }
  return {
    mode: "unavailable",
    unverifiedMode: "unavailable",
    nativeTarget: null,
    note: "x86-64 native execution is unavailable on this host platform",
  };
}
