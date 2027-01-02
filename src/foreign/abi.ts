/**
 * Architecture-specific foreign ABI descriptors (`sysv`, `aapcs64`, `go-internal`, `go-abi0`)
 * separated cleanly from explicit leaf signatures (`buf-len-to-u64`, `bytes-slice-to-u64`,
 * `string-to-u64`, `u64-to-u64`, or explicit `--contract <file.json>`).
 *
 * Derived from SysV AMD64, AAPCS64, and Go's internal ABI specification
 * (`go.dev/src/cmd/compile/abi-internal`, pinned to Go 1.24-1.26; note that Go `ABIInternal`
 * is unstable across major Go releases).
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/` so
 * Node 24, `scriptc --strict`, and `scripts/check-foreign-isolation.ts` stay clean.
 */
import { DEFAULT_ARCH, archById, archGprIndex } from "../arch/descriptor.ts";
import {
  intVal,
  ptrVal,
  topVal,
  type CallerStackSlot,
  type CallerStackWindow,
  type EntryStackResidue,
  type ForeignAbiVerifyContext,
  type RegVal,
  type RegionState,
} from "../verify/domain.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import type { ForeignTargetId } from "./subject.ts";

export type ForeignAbiId = "zerolang-leaf-v1" | "sysv" | "win64" | "aapcs64" | "go-internal" | "go-abi0";

export type ForeignAbiTargetId =
  | ForeignTargetId
  | "win32-x86_64"
  | "win32-aarch64"
  | "darwin-x86_64"
  | "darwin-aarch64";

export type GuestExecForeignSignatureId =
  | "buf-len-to-u64"
  | "bytes-slice-to-u64"
  | "string-to-u64"
  | "u64-to-u64";

export type ForeignSignatureId =
  | GuestExecForeignSignatureId
  | "mut-buf-len-to-u64"
  | "two-buf-len-to-u64"
  | "copy-buf-len-to-u64"
  | "three-buf-len-to-u64";

export const FOREIGN_ABI_IDS: readonly ForeignAbiId[] = [
  "zerolang-leaf-v1",
  "sysv",
  "win64",
  "aapcs64",
  "go-internal",
  "go-abi0",
];

export const FOREIGN_SIGNATURE_IDS: readonly ForeignSignatureId[] = [
  "buf-len-to-u64",
  "bytes-slice-to-u64",
  "string-to-u64",
  "u64-to-u64",
  "mut-buf-len-to-u64",
  "two-buf-len-to-u64",
  "copy-buf-len-to-u64",
  "three-buf-len-to-u64",
];

export function isGuestExecForeignSignature(sig: ForeignSignatureId): sig is GuestExecForeignSignatureId {
  return (
    sig === "buf-len-to-u64" ||
    sig === "bytes-slice-to-u64" ||
    sig === "string-to-u64" ||
    sig === "u64-to-u64"
  );
}

/** Returns the number of ABI parameter slots consumed by `sig`. */
export function foreignSignatureArgCount(sig: ForeignSignatureId): number {
  if (sig === "u64-to-u64") return 1;
  if (sig === "buf-len-to-u64" || sig === "string-to-u64" || sig === "mut-buf-len-to-u64") return 2;
  if (sig === "bytes-slice-to-u64" || sig === "two-buf-len-to-u64" || sig === "copy-buf-len-to-u64") return 3;
  return 4; // three-buf-len-to-u64
}

export const MAX_CALLER_STACK_BYTES = 4096;

export type ForeignAbiSpec = {
  id: ForeignAbiId;
  target: ForeignAbiTargetId;
  argRegs: readonly string[];
  returnRegs: readonly string[];
  preservedRegs: readonly string[];
  entryStackResidue: EntryStackResidue;
  forbiddenPrefixBytes: number;
  requireXmm15ZeroAtRet: boolean;
  defaultCallerSlotAccess: "ro_init" | "rw_uninit";
  stackOnlyArgs: boolean;
};

export type ResolveForeignAbiInput = {
  abi: string | null;
  target: ForeignAbiTargetId;
  signature: string | null;
  callerStackBytes: number;
  profile: LeafProfile;
  hasExplicitContract: boolean;
};

export type ResolveForeignAbiResult =
  | {
      ok: true;
      spec: ForeignAbiSpec;
      signatureId: ForeignSignatureId | null;
      callerStackBytes: number;
      verifyCtx: ForeignAbiVerifyContext;
    }
  | {
      ok: false;
      code: string;
      message: string;
      isUsage: boolean;
    };

export function isForeignAbiId(raw: string): raw is ForeignAbiId {
  for (let i = 0; i < FOREIGN_ABI_IDS.length; i++) {
    if (FOREIGN_ABI_IDS[i] === raw) return true;
  }
  return false;
}

export function isForeignSignatureId(raw: string): raw is ForeignSignatureId {
  for (let i = 0; i < FOREIGN_SIGNATURE_IDS.length; i++) {
    if (FOREIGN_SIGNATURE_IDS[i] === raw) return true;
  }
  return false;
}

const SYSV_X64_PRESERVED: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
const WIN64_X64_PRESERVED: readonly string[] = ["rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"];
const WIN64_X64_PRESERVED_SIMD: readonly string[] = [
  "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];
const GO_INTERNAL_X64_PRESERVED: readonly string[] = ["rbp", "r14"];
const GO_ABI0_X64_PRESERVED: readonly string[] = ["rbp"];
const AAPCS64_PRESERVED: readonly string[] = [
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
];
const GO_INTERNAL_ARM64_PRESERVED: readonly string[] = ["x18", "x28", "x29", "x30"];
const GO_ABI0_ARM64_PRESERVED: readonly string[] = ["x18", "x29", "x30"];

function isX64AbiTarget(target: ForeignAbiTargetId): boolean {
  return target === "linux-x86_64" || target === "win32-x86_64" || target === "darwin-x86_64";
}

function isArm64AbiTarget(target: ForeignAbiTargetId): boolean {
  return target === "linux-aarch64" || target === "win32-aarch64" || target === "darwin-aarch64";
}

function canonicalArchTargetFor(target: ForeignAbiTargetId): ForeignTargetId {
  return isArm64AbiTarget(target) ? "linux-aarch64" : "linux-x86_64";
}

/** Returns the target-exact `ForeignAbiSpec` for `(abi, target)`, or null if incompatible. */
export function foreignAbiSpecFor(abi: ForeignAbiId, target: ForeignAbiTargetId): ForeignAbiSpec | null {
  if (abi === "zerolang-leaf-v1") {
    if (target === "linux-x86_64") {
      return {
        id: abi,
        target,
        argRegs: ["rdi", "rsi"],
        returnRegs: ["rax"],
        preservedRegs: SYSV_X64_PRESERVED,
        entryStackResidue: "mod16_8",
        forbiddenPrefixBytes: 8,
        requireXmm15ZeroAtRet: false,
        defaultCallerSlotAccess: "ro_init",
        stackOnlyArgs: false,
      };
    }
    if (target === "linux-aarch64") {
      return {
        id: abi,
        target,
        argRegs: ["x0", "x1"],
        returnRegs: ["x0"],
        preservedRegs: AAPCS64_PRESERVED,
        entryStackResidue: "mod16_0",
        forbiddenPrefixBytes: 0,
        requireXmm15ZeroAtRet: false,
        defaultCallerSlotAccess: "ro_init",
        stackOnlyArgs: false,
      };
    }
    return null;
  }
  if (abi === "sysv") {
    if (target !== "linux-x86_64" && target !== "darwin-x86_64") return null;
    return {
      id: abi,
      target,
      argRegs: ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
      returnRegs: ["rax", "rdx"],
      preservedRegs: SYSV_X64_PRESERVED,
      entryStackResidue: "mod16_8",
      forbiddenPrefixBytes: 8,
      requireXmm15ZeroAtRet: false,
      defaultCallerSlotAccess: "ro_init",
      stackOnlyArgs: false,
    };
  }
  if (abi === "win64") {
    // Microsoft x64 calling convention (`win32-x86_64`; also accepted on `linux-x86_64` for cross-target ELF/leaf checks).
    if (target !== "win32-x86_64" && target !== "linux-x86_64") return null;
    return {
      id: abi,
      target,
      argRegs: ["rcx", "rdx", "r8", "r9"],
      returnRegs: ["rax"],
      preservedRegs: WIN64_X64_PRESERVED,
      entryStackResidue: "mod16_8",
      forbiddenPrefixBytes: 8,
      requireXmm15ZeroAtRet: false,
      defaultCallerSlotAccess: "ro_init",
      stackOnlyArgs: false,
    };
  }
  if (abi === "aapcs64") {
    if (!isArm64AbiTarget(target)) return null;
    return {
      id: abi,
      target,
      argRegs: ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
      returnRegs: ["x0", "x1"],
      preservedRegs: AAPCS64_PRESERVED,
      entryStackResidue: "mod16_0",
      forbiddenPrefixBytes: 0,
      requireXmm15ZeroAtRet: false,
      defaultCallerSlotAccess: "ro_init",
      stackOnlyArgs: false,
    };
  }
  if (abi === "go-internal") {
    if (isX64AbiTarget(target)) {
      return {
        id: abi,
        target,
        argRegs: ["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"],
        returnRegs: ["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"],
        preservedRegs: GO_INTERNAL_X64_PRESERVED,
        entryStackResidue: "mod8_any",
        forbiddenPrefixBytes: 8,
        requireXmm15ZeroAtRet: true,
        defaultCallerSlotAccess: "rw_uninit",
        stackOnlyArgs: false,
      };
    }
    if (isArm64AbiTarget(target)) {
      return {
        id: abi,
        target,
        argRegs: [
          "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        ],
        returnRegs: [
          "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        ],
        preservedRegs: GO_INTERNAL_ARM64_PRESERVED,
        entryStackResidue: "mod16_0",
        forbiddenPrefixBytes: 8,
        requireXmm15ZeroAtRet: false,
        defaultCallerSlotAccess: "rw_uninit",
        stackOnlyArgs: false,
      };
    }
    return null;
  }
  if (abi === "go-abi0") {
    if (isX64AbiTarget(target)) {
      return {
        id: abi,
        target,
        argRegs: [],
        returnRegs: [],
        preservedRegs: GO_ABI0_X64_PRESERVED,
        entryStackResidue: "mod8_any",
        forbiddenPrefixBytes: 8,
        requireXmm15ZeroAtRet: false,
        defaultCallerSlotAccess: "rw_uninit",
        stackOnlyArgs: true,
      };
    }
    if (isArm64AbiTarget(target)) {
      return {
        id: abi,
        target,
        argRegs: [],
        returnRegs: [],
        preservedRegs: GO_ABI0_ARM64_PRESERVED,
        entryStackResidue: "mod16_0",
        forbiddenPrefixBytes: 8,
        requireXmm15ZeroAtRet: false,
        defaultCallerSlotAccess: "rw_uninit",
        stackOnlyArgs: true,
      };
    }
    return null;
  }
  return null;
}

function minCallerStackForAbi0Signature(sig: ForeignSignatureId): number {
  return (foreignSignatureArgCount(sig) + 1) * 8;
}

/**
 * Resolves `--abi`, `--signature`, and `--caller-stack-bytes` for a target into a validated
 * `ForeignAbiVerifyContext` ready to pass into `verifyLeaf` / `verifyLeafWithStates`.
 */
export function resolveForeignAbiContext(input: ResolveForeignAbiInput): ResolveForeignAbiResult {
  const abiRaw = input.abi ?? "zerolang-leaf-v1";
  if (!isForeignAbiId(abiRaw)) {
    return {
      ok: false,
      code: "unsupported-foreign-abi",
      message: `unknown --abi "${abiRaw}" (expected one of: ${FOREIGN_ABI_IDS.join(", ")})`,
      isUsage: true,
    };
  }
  const spec = foreignAbiSpecFor(abiRaw, input.target);
  if (spec === null) {
    return {
      ok: false,
      code: "unsupported-foreign-abi",
      message: `--abi "${abiRaw}" is not valid for target "${input.target}"`,
      isUsage: true,
    };
  }

  let signatureId: ForeignSignatureId | null = null;
  if (input.signature !== null) {
    if (!isForeignSignatureId(input.signature)) {
      return {
        ok: false,
        code: "unsupported-foreign-signature",
        message: `unsupported --signature "${input.signature}" (expected one of: ${FOREIGN_SIGNATURE_IDS.join(", ")}, or pass --contract <file.json>)`,
        isUsage: true,
      };
    }
    signatureId = input.signature;
  } else if (abiRaw !== "zerolang-leaf-v1" && !input.hasExplicitContract) {
    signatureId = "buf-len-to-u64";
  }

  if (
    !Number.isInteger(input.callerStackBytes) ||
    input.callerStackBytes < 0 ||
    input.callerStackBytes > MAX_CALLER_STACK_BYTES ||
    input.callerStackBytes % 8 !== 0
  ) {
    return {
      ok: false,
      code: "invalid-caller-stack-bytes",
      message: `--caller-stack-bytes must be a multiple of 8 in [0, ${String(MAX_CALLER_STACK_BYTES)}]`,
      isUsage: true,
    };
  }

  const minNeeded =
    spec.stackOnlyArgs && signatureId !== null ? minCallerStackForAbi0Signature(signatureId) : 0;
  const callerStackBytes = input.callerStackBytes;
  if (minNeeded > 0 && callerStackBytes < minNeeded) {
    return {
      ok: false,
      code: "caller-stack-oob",
      message: `--abi go-abi0 with --signature ${signatureId} requires --caller-stack-bytes >= ${String(minNeeded)}`,
      isUsage: true,
    };
  }

  if (!spec.stackOnlyArgs && signatureId !== null) {
    const neededRegs = foreignSignatureArgCount(signatureId);
    if (spec.argRegs.length < neededRegs) {
      return {
        ok: false,
        code: "unsupported-foreign-signature",
        message: `--signature "${signatureId}" requires ${String(neededRegs)} argument registers, but --abi "${spec.id}" only provides ${String(spec.argRegs.length)}`,
        isUsage: true,
      };
    }
  }

  const canonicalTarget = canonicalArchTargetFor(spec.target);
  const arch = archById(canonicalTarget) ?? DEFAULT_ARCH;
  const maxLen = input.profile.maxInputBytes;
  const entryRegs = new Map<string, RegVal>();
  const entryRegions: RegionState[] = [];
  const slots: CallerStackSlot[] = [];

  let lenReg = -1;
  const bufPtrVal: RegVal = ptrVal(0, 0, 0, "input", false);
  const bufBPtrVal: RegVal = ptrVal(0, 0, 0, "input_b", false);
  const outPtrVal: RegVal = ptrVal(0, 0, 0, "output", false);
  const lenIntVal: RegVal = intVal(0, maxLen, 0, 0);
  const capIntVal: RegVal = intVal(0, maxLen, null, null);
  const u64IntVal: RegVal = topVal();

  const argRegAt = (idx: number): string | null =>
    !spec.stackOnlyArgs && spec.argRegs.length > idx ? (spec.argRegs[idx] as string) : null;

  if (
    signatureId === "buf-len-to-u64" ||
    signatureId === "bytes-slice-to-u64" ||
    signatureId === "string-to-u64"
  ) {
    const ptrRegName = argRegAt(0);
    const lenRegName = argRegAt(1);
    const capRegName = argRegAt(2);
    entryRegions.push({
      id: "input",
      lenLo: 0,
      lenHi: maxLen,
      writable: false,
      related: true,
      drivers: lenRegName !== null ? [lenRegName] : [],
      baseAlign: 1,
    });
    if (ptrRegName !== null && lenRegName !== null) {
      entryRegs.set(ptrRegName, bufPtrVal);
      entryRegs.set(lenRegName, lenIntVal);
      lenReg = archGprIndex(arch, lenRegName);
      if (signatureId === "bytes-slice-to-u64" && capRegName !== null) {
        entryRegs.set(capRegName, capIntVal);
      }
    }
  } else if (signatureId === "mut-buf-len-to-u64") {
    const outRegName = argRegAt(0);
    const lenRegName = argRegAt(1);
    entryRegions.push({
      id: "output",
      lenLo: 0,
      lenHi: maxLen,
      writable: true,
      related: true,
      drivers: lenRegName !== null ? [lenRegName] : [],
      baseAlign: 1,
    });
    if (outRegName !== null && lenRegName !== null) {
      entryRegs.set(outRegName, outPtrVal);
      entryRegs.set(lenRegName, lenIntVal);
      lenReg = archGprIndex(arch, lenRegName);
    }
  } else if (signatureId === "two-buf-len-to-u64") {
    const aRegName = argRegAt(0);
    const bRegName = argRegAt(1);
    const lenRegName = argRegAt(2);
    const drv = lenRegName !== null ? [lenRegName] : [];
    entryRegions.push({
      id: "input",
      lenLo: 0,
      lenHi: maxLen,
      writable: false,
      related: true,
      drivers: drv.slice(),
      baseAlign: 1,
    });
    entryRegions.push({
      id: "input_b",
      lenLo: 0,
      lenHi: maxLen,
      writable: false,
      related: true,
      drivers: drv.slice(),
      baseAlign: 1,
    });
    if (aRegName !== null && bRegName !== null && lenRegName !== null) {
      entryRegs.set(aRegName, bufPtrVal);
      entryRegs.set(bRegName, bufBPtrVal);
      entryRegs.set(lenRegName, lenIntVal);
      lenReg = archGprIndex(arch, lenRegName);
    }
  } else if (signatureId === "copy-buf-len-to-u64") {
    const dstRegName = argRegAt(0);
    const srcRegName = argRegAt(1);
    const lenRegName = argRegAt(2);
    const drv = lenRegName !== null ? [lenRegName] : [];
    entryRegions.push({
      id: "output",
      lenLo: 0,
      lenHi: maxLen,
      writable: true,
      related: true,
      drivers: drv.slice(),
      baseAlign: 1,
    });
    entryRegions.push({
      id: "input",
      lenLo: 0,
      lenHi: maxLen,
      writable: false,
      related: true,
      drivers: drv.slice(),
      baseAlign: 1,
    });
    if (dstRegName !== null && srcRegName !== null && lenRegName !== null) {
      entryRegs.set(dstRegName, outPtrVal);
      entryRegs.set(srcRegName, bufPtrVal);
      entryRegs.set(lenRegName, lenIntVal);
      lenReg = archGprIndex(arch, lenRegName);
    }
  } else if (signatureId === "three-buf-len-to-u64") {
    const dstRegName = argRegAt(0);
    const aRegName = argRegAt(1);
    const bRegName = argRegAt(2);
    const lenRegName = argRegAt(3);
    const drv = lenRegName !== null ? [lenRegName] : [];
    entryRegions.push({
      id: "output",
      lenLo: 0,
      lenHi: maxLen,
      writable: true,
      related: true,
      drivers: drv.slice(),
      baseAlign: 1,
    });
    entryRegions.push({
      id: "input",
      lenLo: 0,
      lenHi: maxLen,
      writable: false,
      related: true,
      drivers: drv.slice(),
      baseAlign: 1,
    });
    entryRegions.push({
      id: "input_b",
      lenLo: 0,
      lenHi: maxLen,
      writable: false,
      related: true,
      drivers: drv.slice(),
      baseAlign: 1,
    });
    if (dstRegName !== null && aRegName !== null && bRegName !== null && lenRegName !== null) {
      entryRegs.set(dstRegName, outPtrVal);
      entryRegs.set(aRegName, bufPtrVal);
      entryRegs.set(bRegName, bufBPtrVal);
      entryRegs.set(lenRegName, lenIntVal);
      lenReg = archGprIndex(arch, lenRegName);
    }
  } else if (signatureId === "u64-to-u64") {
    if (!spec.stackOnlyArgs && spec.argRegs.length >= 1) {
      entryRegs.set(spec.argRegs[0] as string, u64IntVal);
    }
  }

  // Build typed caller stack slots inside `[forbiddenPrefixBytes, forbiddenPrefixBytes + callerStackBytes)`.
  let callerStack: CallerStackWindow | null = null;
  if (callerStackBytes > 0 || abiRaw !== "zerolang-leaf-v1") {
    const baseOff = spec.forbiddenPrefixBytes;
    const numSlots = callerStackBytes / 8;
    for (let i = 0; i < numSlots; i++) {
      const off = baseOff + i * 8;
      if (spec.stackOnlyArgs && signatureId !== null) {
        if (signatureId === "u64-to-u64") {
          slots.push({
            offset: off,
            size: 8,
            access: i === 0 ? "ro_init" : "rw_uninit",
            initialValue: i === 0 ? u64IntVal : undefined,
          });
        } else if (signatureId === "buf-len-to-u64" || signatureId === "string-to-u64") {
          slots.push({
            offset: off,
            size: 8,
            access: i < 2 ? "ro_init" : "rw_uninit",
            initialValue: i === 0 ? bufPtrVal : i === 1 ? lenIntVal : undefined,
          });
        } else if (signatureId === "mut-buf-len-to-u64") {
          slots.push({
            offset: off,
            size: 8,
            access: i < 2 ? "ro_init" : "rw_uninit",
            initialValue: i === 0 ? outPtrVal : i === 1 ? lenIntVal : undefined,
          });
        } else if (signatureId === "two-buf-len-to-u64") {
          slots.push({
            offset: off,
            size: 8,
            access: i < 3 ? "ro_init" : "rw_uninit",
            initialValue: i === 0 ? bufPtrVal : i === 1 ? bufBPtrVal : i === 2 ? lenIntVal : undefined,
          });
        } else if (signatureId === "copy-buf-len-to-u64") {
          slots.push({
            offset: off,
            size: 8,
            access: i < 3 ? "ro_init" : "rw_uninit",
            initialValue: i === 0 ? outPtrVal : i === 1 ? bufPtrVal : i === 2 ? lenIntVal : undefined,
          });
        } else if (signatureId === "three-buf-len-to-u64") {
          slots.push({
            offset: off,
            size: 8,
            access: i < 4 ? "ro_init" : "rw_uninit",
            initialValue:
              i === 0 ? outPtrVal : i === 1 ? bufPtrVal : i === 2 ? bufBPtrVal : i === 3 ? lenIntVal : undefined,
          });
        } else {
          // bytes-slice-to-u64: [ptr, len, cap] RO args, then RW result/spill slots
          slots.push({
            offset: off,
            size: 8,
            access: i < 3 ? "ro_init" : "rw_uninit",
            initialValue: i === 0 ? bufPtrVal : i === 1 ? lenIntVal : i === 2 ? capIntVal : undefined,
          });
        }
      } else {
        slots.push({
          offset: off,
          size: 8,
          access: spec.defaultCallerSlotAccess,
          initialValue: spec.defaultCallerSlotAccess === "ro_init" ? topVal() : undefined,
        });
      }
    }
    callerStack = {
      forbiddenPrefixBytes: spec.forbiddenPrefixBytes,
      windowBytes: callerStackBytes,
      slots,
    };
  }

  const verifyCtx: ForeignAbiVerifyContext = {
    abiId: spec.id,
    target: canonicalTarget,
    signatureId,
    preservedRegs: spec.preservedRegs,
    entryStackResidue: spec.entryStackResidue,
    requireXmm15ZeroAtRet: spec.requireXmm15ZeroAtRet,
    callerStack,
    entryRegs,
    entryRegions,
    lenLo: 0,
    lenHi: maxLen,
    lenReg,
  };
  if (spec.id === "win64") {
    verifyCtx.preservedSimdRegs = WIN64_X64_PRESERVED_SIMD;
    verifyCtx.redZoneBytes = 0;
  }

  return {
    ok: true,
    spec,
    signatureId,
    callerStackBytes,
    verifyCtx,
  };
}

export type ForeignProveDefaults = {
  /** Positional parameter locations matching the signature's ABI argument order. */
  paramLocs: readonly string[];
  /** Canonical named view of `paramLocs`. */
  regBindings: Record<string, string>;
  /** Default return location for single-return signatures, or null if not bound. */
  retReg: string | null;
};

/**
 * Default parameter/return register or stack bindings for `--experimental=prove prove` when
 * `--abi` and `--signature` are supplied without explicit bindings in `proof.json`.
 */
export function defaultForeignProveBindings(
  abi: ForeignAbiId,
  target: ForeignAbiTargetId,
  signature: ForeignSignatureId,
): ForeignProveDefaults {
  const spec = foreignAbiSpecFor(abi, target);
  if (spec === null) return { paramLocs: [], regBindings: {}, retReg: null };
  if (spec.stackOnlyArgs) {
    const base = spec.forbiddenPrefixBytes;
    const slotAt = (i: number): string => `stack_u64:+${String(base + i * 8)}`;
    if (signature === "u64-to-u64") {
      const p0 = slotAt(0);
      return { paramLocs: [p0], regBindings: { x: p0 }, retReg: slotAt(1) };
    }
    if (signature === "bytes-slice-to-u64") {
      const p0 = slotAt(0);
      const p1 = slotAt(1);
      const p2 = slotAt(2);
      return {
        paramLocs: [p0, p1, p2],
        regBindings: { buf: p0, len: p1, cap: p2 },
        retReg: slotAt(3),
      };
    }
    if (signature === "two-buf-len-to-u64") {
      const p0 = slotAt(0);
      const p1 = slotAt(1);
      const p2 = slotAt(2);
      return {
        paramLocs: [p0, p1, p2],
        regBindings: { buf_a: p0, buf_b: p1, len: p2 },
        retReg: slotAt(3),
      };
    }
    if (signature === "copy-buf-len-to-u64") {
      const p0 = slotAt(0);
      const p1 = slotAt(1);
      const p2 = slotAt(2);
      return {
        paramLocs: [p0, p1, p2],
        regBindings: { dst: p0, src: p1, len: p2 },
        retReg: slotAt(3),
      };
    }
    if (signature === "three-buf-len-to-u64") {
      const p0 = slotAt(0);
      const p1 = slotAt(1);
      const p2 = slotAt(2);
      const p3 = slotAt(3);
      return {
        paramLocs: [p0, p1, p2, p3],
        regBindings: { dst: p0, buf_a: p1, buf_b: p2, len: p3 },
        retReg: slotAt(4),
      };
    }
    const p0 = slotAt(0);
    const p1 = slotAt(1);
    return {
      paramLocs: [p0, p1],
      regBindings: { buf: p0, len: p1 },
      retReg: slotAt(2),
    };
  }
  const retReg = spec.returnRegs[0] ?? null;
  if (signature === "u64-to-u64") {
    const p0 = spec.argRegs[0] as string;
    return { paramLocs: [p0], regBindings: { x: p0 }, retReg };
  }
  if (signature === "bytes-slice-to-u64") {
    const p0 = spec.argRegs[0] as string;
    const p1 = spec.argRegs[1] as string;
    const p2 = spec.argRegs[2] as string;
    return {
      paramLocs: [p0, p1, p2],
      regBindings: { buf: p0, len: p1, cap: p2 },
      retReg,
    };
  }
  if (signature === "two-buf-len-to-u64") {
    const p0 = spec.argRegs[0] as string;
    const p1 = spec.argRegs[1] as string;
    const p2 = spec.argRegs[2] as string;
    return {
      paramLocs: [p0, p1, p2],
      regBindings: { buf_a: p0, buf_b: p1, len: p2 },
      retReg,
    };
  }
  if (signature === "copy-buf-len-to-u64") {
    const p0 = spec.argRegs[0] as string;
    const p1 = spec.argRegs[1] as string;
    const p2 = spec.argRegs[2] as string;
    return {
      paramLocs: [p0, p1, p2],
      regBindings: { dst: p0, src: p1, len: p2 },
      retReg,
    };
  }
  if (signature === "three-buf-len-to-u64") {
    const p0 = spec.argRegs[0] as string;
    const p1 = spec.argRegs[1] as string;
    const p2 = spec.argRegs[2] as string;
    const p3 = spec.argRegs[3] as string;
    return {
      paramLocs: [p0, p1, p2, p3],
      regBindings: { dst: p0, buf_a: p1, buf_b: p2, len: p3 },
      retReg,
    };
  }
  const p0 = spec.argRegs[0] as string;
  const p1 = spec.argRegs[1] as string;
  return {
    paramLocs: [p0, p1],
    regBindings: { buf: p0, len: p1 },
    retReg,
  };
}
