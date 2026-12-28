/**
 * Composed portable core verifier (`verifyComposedCore`) — reuses `zero catalog verify`
 * (`verifyContractBytes` in `src/catalog/verify.ts`) for placed `zerolang-contract-v2`
 * catalog routines and checks O(1) call-site preconditions inside Phase 3 `verifyWriteSafety`.
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import type { RoutineContract } from "../catalog/schema.ts";
import { verifyContractBytes } from "../catalog/verify.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";
import {
  cpuLevelRank,
  minCpuLevelForProfile,
  scanArm64RequiredFeatures,
  scanX64RequiredIsaBytes,
  x64LevelToFeatureMask,
} from "../verify/isa-policy.ts";

import { HOST_CONTEXT_LAYOUT, XPLAT_112K_LAYOUT } from "./host-abi.ts";
import type { CoreEntryMode } from "./receipt.ts";
import type { IsaId } from "./targets.ts";
import {
  resolvePortableCpuLevel,
  verifyCore,
  type PlacedCoreRange,
  type PortableCpuLevel,
} from "./verify-core.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export type ComposedPlacement = {
  readonly rangeStart: number;
  readonly rangeEnd: number;
  readonly entryOffset: number;
  readonly contract: RoutineContract;
};

export type VerifyComposedCoreOptions = {
  readonly isa: IsaId;
  readonly bytes: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly placements?: readonly ComposedPlacement[];
  readonly entryMode?: CoreEntryMode;
  readonly maxStackBytes?: number;
  readonly cpuLevel?: string;
  readonly strictReadSafety?: boolean;
  readonly contextBytes?: number;
  readonly actualRodataBytes?: number;
};

export type VerifyComposedCoreSuccess = {
  readonly ok: true;
  readonly isa: IsaId;
  readonly cpuLevel: PortableCpuLevel;
  readonly placementsChecked: number;
  readonly storesChecked: number;
  readonly readsChecked: number;
  readonly hostBuffersChecked: number;
  readonly contractCallsChecked: number;
  readonly maxStackBytes: number;
  readonly readSafety: "strict-all-reads" | "unchecked";
};

export type VerifyComposedCoreFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly message: string;
};

export type VerifyComposedCoreResult = VerifyComposedCoreSuccess | VerifyComposedCoreFailure;

function fail(code: string, offset: number, message: string): VerifyComposedCoreFailure {
  return { ok: false, code, offset, message };
}

function isPortableSideEffectClass(cls: string): boolean {
  return cls === "pure" || cls === "mem_write" || cls === "stateful_arena";
}

function validatePortableContractSubset(
  contract: RoutineContract,
  isa: IsaId,
  declaredPolicyRank: number,
  declaredPortableLevel: PortableCpuLevel,
  offset: number,
): VerifyComposedCoreFailure | null {
  const expectedTarget = isa === "x86_64" ? "linux-x86_64" : "linux-aarch64";
  if (contract.target !== expectedTarget) {
    return fail(
      "composed-target-mismatch",
      offset,
      `placed routine '${contract.id}@${contract.version}' targets '${contract.target}', expected '${expectedTarget}'`,
    );
  }
  if (!isPortableSideEffectClass(contract.memory.side_effect_class)) {
    return fail(
      "composed-syscall-contract-forbidden",
      offset,
      `placed routine '${contract.id}@${contract.version}' declares disallowed side_effect_class '${contract.memory.side_effect_class}'`,
    );
  }
  if (contract.verification_mode !== "self_verified") {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${contract.id}@${contract.version}' has verification_mode '${contract.verification_mode}' (only 'self_verified' is allowed)`,
    );
  }
  if (!contract.memory.writes_only_declared_params) {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${contract.id}@${contract.version}' does not guarantee writes_only_declared_params`,
    );
  }
  if (contract.termination.kind !== "straight_line" && contract.termination.kind !== "bounded_loop") {
    return fail(
      "composed-unsupported-contract",
      offset,
      `placed routine '${contract.id}@${contract.version}' declares unsupported termination kind`,
    );
  }
  const requiredCalleeSaved =
    isa === "x86_64"
      ? ["rbx", "rbp", "r12", "r13", "r14", "r15"]
      : ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"];
  const preservedSet = new Set<string>(contract.abi.preserves.map((r) => r.toLowerCase()));
  for (let i = 0; i < requiredCalleeSaved.length; i++) {
    const req = requiredCalleeSaved[i]!;
    if (!preservedSet.has(req)) {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${contract.id}@${contract.version}' does not preserve callee-saved register '${req}'`,
      );
    }
  }
  const reqLevel = minCpuLevelForProfile(contract.isa_profile);
  if (cpuLevelRank(reqLevel) > declaredPolicyRank) {
    return fail(
      "composed-cpu-level-exceeded",
      offset,
      `placed routine '${contract.id}@${contract.version}' profile '${contract.isa_profile}' requires ${reqLevel} (exceeds ${declaredPortableLevel})`,
    );
  }
  for (let i = 0; i < contract.abi.params.length; i++) {
    const p = contract.abi.params[i]!;
    if (p.kind === "ptr" && p.exact_rodata_digest !== undefined) {
      return fail(
        "composed-unsupported-contract",
        offset,
        `placed routine '${contract.id}@${contract.version}' requires exact_rodata_digest on param '${p.name}' (unsupported in portable composed mode)`,
      );
    }
  }
  return null;
}

/**
 * Verifies an authored portable core composed with zero or more verbatim placed catalog routines.
 *
 * Every placed routine is cryptographically verified via `verifyContractBytes` (`src/catalog/verify.ts`,
 * zero duplicated contract verifier), checked against portable ISA/CPU/side-effect constraints, and
 * summarized in O(1) at every caller site inside `verifyWriteSafety`.
 */
export function verifyComposedCore(opts: VerifyComposedCoreOptions): VerifyComposedCoreResult {
  const cpuRes = resolvePortableCpuLevel(opts.isa, opts.cpuLevel);
  if (!cpuRes.ok) {
    return fail(cpuRes.code, 0, cpuRes.message);
  }
  const declaredPortableLevel = cpuRes.portableLevel;
  const declaredPolicyRank = cpuLevelRank(cpuRes.policyLevel);
  const entryMode: CoreEntryMode = opts.entryMode ?? "core-program";
  const strictReadSafety = opts.strictReadSafety === true;
  const contextBytes = opts.contextBytes ?? HOST_CONTEXT_LAYOUT.sizeBytes;
  const actualRodataBytes = opts.actualRodataBytes ?? XPLAT_112K_LAYOUT.rodataBytes;

  const rawPlacements = opts.placements ?? [];
  const placedRanges: PlacedCoreRange[] = [];
  const placedContracts = new Map<number, RoutineContract>();

  if (rawPlacements.length > 0) {
    const sorted = rawPlacements.slice().sort((a, b) => a.rangeStart - b.rangeStart);
    let prevEnd = 0;
    for (let i = 0; i < sorted.length; i++) {
      const p = sorted[i]!;
      if (
        !Number.isInteger(p.rangeStart) ||
        !Number.isInteger(p.rangeEnd) ||
        !Number.isInteger(p.entryOffset) ||
        p.rangeStart <= 0 ||
        p.rangeEnd <= p.rangeStart ||
        p.rangeEnd > opts.bytes.length ||
        p.entryOffset !== p.rangeStart ||
        p.rangeStart < prevEnd
      ) {
        return fail(
          "composed-invalid-placement",
          Math.max(0, p.rangeStart),
          `invalid or overlapping placement [0x${p.rangeStart.toString(16)}, 0x${p.rangeEnd.toString(16)}) for '${p.contract.id}@${p.contract.version}'`,
        );
      }
      prevEnd = p.rangeEnd;

      const subsetErr = validatePortableContractSubset(
        p.contract,
        opts.isa,
        declaredPolicyRank,
        declaredPortableLevel,
        p.rangeStart,
      );
      if (subsetErr !== null) return subsetErr;

      const slice = opts.bytes.slice(p.rangeStart, p.rangeEnd);
      // Lockstep hardware-feature scan on every placed catalog routine (fail-closed!) so optional
      // ISA features disallowed at `declaredPortableLevel` cannot slip past `verifyCore`.
      if (opts.isa === "x86_64") {
        const x64Scan = scanX64RequiredIsaBytes(slice, false);
        if (!x64Scan.ok) {
          return fail(
            "composed-cpu-feature-disallowed",
            p.rangeStart + x64Scan.offset,
            `placed routine '${p.contract.id}@${p.contract.version}' failed x86-64 ISA scan: ${x64Scan.message}`,
          );
        }
        if (cpuLevelRank(x64Scan.level) > declaredPolicyRank) {
          return fail(
            "composed-cpu-level-exceeded",
            p.rangeStart,
            `placed routine '${p.contract.id}@${p.contract.version}' requires ${x64Scan.level} (exceeds ${declaredPortableLevel})`,
          );
        }
        const allowedFeatMask = x64LevelToFeatureMask(cpuRes.policyLevel);
        const extraFeats = (x64Scan.featuresMask & ~allowedFeatMask) >>> 0;
        if (extraFeats !== 0) {
          return fail(
            "composed-cpu-feature-disallowed",
            p.rangeStart,
            `placed routine '${p.contract.id}@${p.contract.version}' requires optional x86-64 feature mask 0x${extraFeats.toString(16)} disallowed at ${declaredPortableLevel}`,
          );
        }
      } else {
        const armScan = scanArm64RequiredFeatures(slice, true);
        if (!armScan.ok || armScan.featuresMask !== 0) {
          return fail(
            "composed-cpu-feature-disallowed",
            p.rangeStart + (armScan.ok ? 0 : armScan.offset),
            armScan.ok
              ? `placed routine '${p.contract.id}@${p.contract.version}' requires optional AArch64 HWCAP mask 0x${armScan.featuresMask.toString(16)} disallowed at ${declaredPortableLevel}`
              : armScan.message,
          );
        }
      }

      // Enforce portable xplat runtime invariants on every placed slice (no raw syscalls, atomics,
      // segment prefixes, DF=1 `std`, x86-64 below-SP red-zone accesses, AArch64 `x18`, or nested calls).
      const decSlice = opts.isa === "x86_64" ? decodeLeaf(slice) : decodeArm64Leaf(slice);
      if (!decSlice.ok) {
        return fail(decSlice.code, p.rangeStart + decSlice.offset, decSlice.message);
      }
      for (let k = 0; k < decSlice.insns.length; k++) {
        const insn = decSlice.insns[k]!;
        const at = p.rangeStart + insn.offset;
        if (insn.opClass === "syscall" || insn.opName === "syscall" || insn.opName === "svc") {
          return fail("composed-syscall-forbidden", at, `placed routine contains raw ${insn.opName}`);
        }
        if (insn.opClass === "atomic" || insn.opClass === "barrier" || insn.lockPrefix === true) {
          return fail("composed-atomic-forbidden", at, `placed routine contains atomic/barrier '${insn.opName}' disallowed in single-threaded portable v1 cores`);
        }
        if (insn.segPrefix !== undefined) {
          return fail("composed-segment-prefix-forbidden", at, `placed routine contains segment prefix '${insn.segPrefix}:'`);
        }
        if (insn.opClass === "call" || insn.opClass === "jmp_indirect") {
          return fail("composed-nested-call-forbidden", at, `placed routine contains '${insn.opName}' disallowed in leaf composed placement`);
        }
        if (opts.isa === "x86_64") {
          if (insn.opName === "std") {
            return fail("composed-df-forbidden", at, "placed routine contains std (DF=1)");
          }
          if (insn.opClass !== "push") {
            for (let m = 0; m < insn.memAccess.length; m++) {
              const ma = insn.memAccess[m]!;
              if (!ma.ripRelative && ma.base === "rsp" && ma.disp < 0) {
                return fail("composed-red-zone-forbidden", at, `placed routine accesses x86-64 red zone [rsp${String(ma.disp)}]`);
              }
            }
          }
        } else {
          for (let r = 0; r < insn.readsRegs.length; r++) {
            const rn = insn.readsRegs[r]!;
            if (rn === "x18" || rn === "w18") {
              return fail("composed-platform-reg-forbidden", at, "placed routine reads platform register x18/w18");
            }
          }
          for (let r = 0; r < insn.writesRegs.length; r++) {
            const rn = insn.writesRegs[r]!;
            if (rn === "x18" || rn === "w18") {
              return fail("composed-platform-reg-forbidden", at, "placed routine writes platform register x18/w18");
            }
          }
        }
      }

      const catReport = verifyContractBytes(p.contract, slice);
      if (!catReport.ok) {
        return fail(
          catReport.code,
          p.rangeStart + (catReport.offset ?? 0),
          `placed catalog routine '${p.contract.id}@${p.contract.version}' failed catalog verification: ${catReport.message}`,
        );
      }

      placedRanges.push({
        rangeStart: p.rangeStart,
        rangeEnd: p.rangeEnd,
        entryOffset: p.entryOffset,
        stackBytes: p.contract.abi.stack_bytes,
        preserves: p.contract.abi.preserves,
      });
      placedContracts.set(p.entryOffset, p.contract);
    }
  }

  const coreRes = verifyCore({
    isa: opts.isa,
    bytes: opts.bytes,
    allowedHostSlots: opts.allowedHostSlots,
    entryMode,
    maxStackBytes: opts.maxStackBytes,
    cpuLevel: declaredPortableLevel,
    deferCalleeSpillCheck: entryMode !== "leaf",
    placedRanges: placedRanges.length > 0 ? placedRanges : undefined,
  });
  if (!coreRes.ok) {
    return fail(coreRes.code, coreRes.offset, coreRes.message);
  }

  const wsRes = verifyWriteSafety({
    isa: opts.isa,
    bytes: opts.bytes,
    allowedHostSlots: opts.allowedHostSlots,
    entryMode,
    maxStackBytes: opts.maxStackBytes,
    cpuLevel: declaredPortableLevel,
    placedRanges: placedRanges.length > 0 ? placedRanges : undefined,
    placedContracts: placedContracts.size > 0 ? placedContracts : undefined,
    strictReadSafety,
    contextBytes,
    actualRodataBytes,
  });
  if (!wsRes.ok) {
    return fail(wsRes.code, wsRes.offset, wsRes.message);
  }

  return {
    ok: true,
    isa: opts.isa,
    cpuLevel: declaredPortableLevel,
    placementsChecked: placedRanges.length,
    storesChecked: wsRes.storesChecked,
    readsChecked: wsRes.readsChecked,
    hostBuffersChecked: wsRes.hostBuffersChecked,
    contractCallsChecked: wsRes.contractCallsChecked,
    maxStackBytes: coreRes.maxStackBytes,
    readSafety: strictReadSafety ? "strict-all-reads" : "unchecked",
  };
}
