/**
 * Step 6 shadow-mode verifier: runs the new IR-backed verifier (`verifyLeafIr`) alongside
 * the existing verifier (`verifyLeaf`) and reports every verdict or refusal-code difference.
 *
 * Unmodeled instructions (SSE/AVX/NEON/FP, syscalls, atomics) lift into the explicit `havoc`
 * tier, which the verifier accepts soundly.
 */
import { archById, DEFAULT_ARCH } from "../arch/descriptor.ts";
import { decodeForArch, profileVerdictForArch } from "../arch/dispatch.ts";
import type { RoutineContract } from "../catalog/schema.ts";
import { verifyStructure, type StructureResult } from "./bounds.ts";
import type { CallContext } from "./calls.ts";
import { verifyLeaf, type VerifyResult } from "./index.ts";
import { LEAF_PROFILE, type LeafProfile } from "./isa-profile.ts";
import type { JumpTableContext } from "./jump-tables.ts";
import { requireArm64TierForConsumer } from "./ir-arm64.ts";
import { requireTierForConsumer } from "./ir-x64.ts";
import { liftAndCheckArm64 } from "./lift-arm64.ts";
import { liftAndCheckX64 } from "./lift-x64.ts";
import { makeIrStepInsnArm64, makeIrStepInsnX64 } from "./transfer-ir.ts";

export type IrVerifyVerdict = {
  ok: boolean;
  code: string;
  message: string;
  offset: number | null;
  havocCount: number;
  exactCount: number;
};

export type ShadowDiff = {
  id: string;
  oldOk: boolean;
  oldCode: string;
  oldMessage: string;
  irOk: boolean;
  irCode: string;
  irMessage: string;
};

export type ShadowCheckResult = {
  id: string;
  oldResult: VerifyResult;
  irResult: IrVerifyVerdict;
  diff: ShadowDiff | null;
};

/**
 * Verifies a routine using the two-tier IR (`liftAndCheckX64` / `liftAndCheckArm64` +
 * `makeIrStepInsnX64` / `makeIrStepInsnArm64`) plugged into `verifyStructure`.
 */
export function verifyLeafIr(
  bytes: readonly number[],
  profile: LeafProfile = LEAF_PROFILE,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  jumpTableCtx: JumpTableContext | null = null,
): IrVerifyVerdict {
  /* The size limit is checked before anything else, at the same precedence as
   * `verifyLeaf`: an oversized leaf is refused for its size, never for an opcode it
   * happens to hold, so the two verifiers report one code for one input. */
  if (bytes.length > profile.maxLeafBytes) {
    const label = profile.id === "zerolang-leaf-v1" ? "the v1 maximum" : "profile " + profile.id + " maximum";
    return {
      ok: false,
      code: "capacity-overflow",
      message: "leaf is " + String(bytes.length) + " bytes; " + label + " is " + String(profile.maxLeafBytes),
      offset: 0,
      havocCount: 0,
      exactCount: 0,
    };
  }
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return { ok: false, code: decoded.code, message: decoded.message, offset: decoded.offset, havocCount: 0, exactCount: 0 };
  }

  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i]!;
    const v = profileVerdictForArch(arch, profile.id, insn);
    if (v.ok === false) {
      const hasContractRodata = contract !== null && contract.rodata !== null && contract.rodata.bytes > 0;
      const deferArm64JumpTable =
        arch.id === "linux-aarch64" &&
        (((jumpTableCtx !== null || hasContractRodata) &&
          insn.opClass === "adr" &&
          (insn.opName === "adr" || insn.opName === "adrp") &&
          insn.dstReg !== "x18") ||
          (jumpTableCtx !== null && insn.opClass === "jmp_indirect" && insn.opName === "br" && insn.srcReg !== "x18"));
      if (deferArm64JumpTable) {
        continue;
      }
      return { ok: false, code: v.code, message: v.message, offset: insn.offset, havocCount: 0, exactCount: 0 };
    }
  }

  let exactCount = 0;
  let havocCount = 0;
  let structRes: StructureResult;

  if (arch.id === "linux-aarch64") {
    const lifted = liftAndCheckArm64(decoded.insns);
    if (lifted.ok === false) {
      return {
        ok: false,
        code: "ir-lifter-mismatch",
        message: `arm64 lifter disagreed with decoder at offset ${String(lifted.offset)} (${lifted.opName}): ${lifted.mismatches.join("; ")}`,
        offset: lifted.offset,
        havocCount: 0,
        exactCount: 0,
      };
    }
    for (let i = 0; i < lifted.lifted.length; i++) {
      const item = lifted.lifted[i]!;
      const tierCheck = requireArm64TierForConsumer(item, "verifier");
      if (tierCheck.ok === false) {
        return { ok: false, code: tierCheck.code, message: tierCheck.message, offset: item.offset, havocCount, exactCount };
      }
      if (item.tier === "exact") exactCount += 1;
      else havocCount += 1;
    }
    const stepFn = makeIrStepInsnArm64(lifted.lifted);
    structRes = verifyStructure(decoded.insns, bytes.length, profile, callCtx, contract, null, null, jumpTableCtx, stepFn);
  } else {
    const lifted = liftAndCheckX64(decoded.insns);
    if (lifted.ok === false) {
      return {
        ok: false,
        code: "ir-lifter-mismatch",
        message: `x64 lifter disagreed with decoder at offset ${String(lifted.offset)} (${lifted.opName}): ${lifted.mismatches.join("; ")}`,
        offset: lifted.offset,
        havocCount: 0,
        exactCount: 0,
      };
    }
    for (let i = 0; i < lifted.lifted.length; i++) {
      const item = lifted.lifted[i]!;
      const tierCheck = requireTierForConsumer(item, "verifier");
      if (tierCheck.ok === false) {
        return { ok: false, code: tierCheck.code, message: tierCheck.message, offset: item.offset, havocCount, exactCount };
      }
      if (item.tier === "exact") exactCount += 1;
      else havocCount += 1;
    }
    const stepFn = makeIrStepInsnX64(lifted.lifted);
    structRes = verifyStructure(decoded.insns, bytes.length, profile, callCtx, contract, null, null, jumpTableCtx, stepFn);
  }

  if (structRes.ok === false) {
    return {
      ok: false,
      code: structRes.code,
      message: structRes.message,
      offset: structRes.offset,
      havocCount,
      exactCount,
    };
  }
  return {
    ok: true,
    code: "verified",
    message: "verified via IR",
    offset: null,
    havocCount,
    exactCount,
  };
}

/**
 * Runs both the existing verifier (`verifyLeaf`) and the IR-backed verifier (`verifyLeafIr`)
 * in shadow mode, returning a `ShadowDiff` on any difference in `ok` verdict or `code`.
 */
export function verifyLeafShadow(
  id: string,
  bytes: readonly number[],
  profile: LeafProfile = LEAF_PROFILE,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  jumpTableCtx: JumpTableContext | null = null,
): ShadowCheckResult {
  const oldResult = verifyLeaf(bytes, profile, callCtx, contract, null, undefined, null, jumpTableCtx);
  const irResult = verifyLeafIr(bytes, profile, callCtx, contract, jumpTableCtx);
  const same = oldResult.ok === irResult.ok && oldResult.code === irResult.code;
  const diff: ShadowDiff | null = same
    ? null
    : {
        id,
        oldOk: oldResult.ok,
        oldCode: oldResult.code,
        oldMessage: oldResult.message,
        irOk: irResult.ok,
        irCode: irResult.code,
        irMessage: irResult.message,
      };
  return { id, oldResult, irResult, diff };
}

export function formatShadowDiffs(diffs: readonly ShadowDiff[]): string {
  const lines: string[] = [];
  for (let i = 0; i < diffs.length; i++) {
    const d = diffs[i]!;
    lines.push(
      `[${d.id}] old=(${String(d.oldOk)}:${d.oldCode} "${d.oldMessage}") vs ir=(${String(d.irOk)}:${d.irCode} "${d.irMessage}")`,
    );
  }
  return lines.join("\n");
}
