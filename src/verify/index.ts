/**
 * `verifyLeaf`: the single entry point that decides whether a byte sequence is an
 * acceptable v1 leaf.
 *
 * Order is deliberate and fail-closed:
 *   1. decode the whole buffer with our own decoder;
 *   2. prove the structural, register, stack, and bounded-loop obligations;
 *   3. confirm the decode against an independent external decoder;
 *   4. when the source is supplied, confirm that every branch and call reaches the
 *      label its annotation names.
 * A failure at any step is a rejection with a code, an offset, and the bytes.
 */
import { createHash } from "node:crypto";

import { DEFAULT_ARCH, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { crossCheckForArch, decodeForArch, profileVerdictForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { RoutineContract } from "../catalog/schema.ts";
import { toHex } from "./bytes.ts";
import { verifyStructure, type LeafFacts, type Violation } from "./bounds.ts";
import type { CallContext, CallTarget } from "./calls.ts";
import type { Disagreement } from "./cross-check.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE, SIMD_PROFILE, profileById, type LeafProfile } from "./isa-profile.ts";
import type { HexLine } from "./parse-hex.ts";
import { checkSourceTargets, readSourceTargets, type SourceTargets } from "./source-targets.ts";

export type InstructionSummary = {
  offset: number;
  length: number;
  bytesHex: string;
  opClass: string;
};

export type VerifyResult = {
  ok: boolean;
  code: string;
  message: string;
  leaf: {
    bytes: number;
    sha256: string;
    hex: string;
    profile: string;
  };
  facts: LeafFacts | null;
  instructions: InstructionSummary[];
  oracle: {
    used: boolean;
    name: string | null;
    checked: number;
  };
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
  disagreements: Disagreement[];
  sourceTargets: SourceTargets | null;
  sourceLine: number | null;
  intendedLabel: string | null;
  intendedOffset: number | null;
  actualTarget: number | null;
};

function summarize(insns: readonly DecodedInsn[]): InstructionSummary[] {
  const out: InstructionSummary[] = [];
  for (const insn of insns) {
    out.push({
      offset: insn.offset,
      length: insn.length,
      bytesHex: insn.bytesHex,
      opClass: insn.opClass,
    });
  }
  return out;
}

function digest(bytes: readonly number[]): string {
  const buffer = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buffer[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buffer).digest("hex");
}

export function verifyLeaf(
  bytes: readonly number[],
  profile: LeafProfile = LEAF_PROFILE,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  source: readonly HexLine[] | null = null,
): VerifyResult {
  const base: VerifyResult = {
    ok: false,
    code: "rejected",
    message: "",
    leaf: {
      bytes: bytes.length,
      sha256: digest(bytes),
      hex: toHex(bytes),
      profile: profile.id,
    },
    facts: null,
    instructions: [],
    oracle: { used: false, name: null, checked: 0 },
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    disagreements: [],
    sourceTargets: null,
    sourceLine: null,
    intendedLabel: null,
    intendedOffset: null,
    actualTarget: null,
  };

  const arch: ArchDescriptor = archById(profile.target) ?? DEFAULT_ARCH;

  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return {
      ...base,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      violatedInvariant: "decoding",
    };
  }

  // Decoding is separate from the allowlist. The decoder reads every form it knows;
  // the profile under which the bytes are verified decides which of them the routine
  // may contain.
  for (const insn of decoded.insns) {
    const verdict = profileVerdictForArch(arch, profile.id, insn);
    if (verdict.ok === false) {
      return {
        ...base,
        code: verdict.code,
        message: verdict.message,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
        violatedInvariant: "decoding",
      };
    }
  }

  const instructions = summarize(decoded.insns);
  base.instructions = instructions;

  const structure = verifyStructure(decoded.insns, bytes.length, profile, callCtx, contract);
  if (structure.ok === false) {
    const bad = structure as Violation;
    return {
      ...base,
      code: bad.code,
      message: bad.message,
      offset: bad.offset,
      bytesHex: bad.bytesHex,
      violatedInvariant: bad.violatedInvariant,
    };
  }

  const cross = crossCheckForArch(arch, bytes, decoded.insns);
  if (cross.ok === false) {
    return {
      ...base,
      code: cross.code,
      message: cross.message,
      disagreements: cross.disagreements,
      violatedInvariant: "decoder cross-check",
    };
  }

  if (source !== null) {
    const read = readSourceTargets(source, arch);
    if (read.ok === false) {
      const bad = read.problem;
      return {
        ...base,
        code: bad.code,
        message: bad.message,
        offset: bad.offset,
        violatedInvariant: "source label",
        sourceLine: bad.line,
        intendedLabel: bad.intendedLabel,
        intendedOffset: bad.intendedOffset,
        actualTarget: bad.actualTarget,
      };
    }
    base.sourceTargets = { lines: read.lines, labels: read.labels, checked: read.claims.length };
    const claim = checkSourceTargets(
      read.claims,
      decoded.insns,
      callCtx === null ? null : callCtx.callerVa,
      arch,
      structure.tailCallOffsets ?? null,
    );
    if (claim !== null) {
      return {
        ...base,
        code: claim.code,
        message: claim.message,
        offset: claim.offset,
        violatedInvariant: "source target",
        sourceLine: claim.line,
        intendedLabel: claim.intendedLabel,
        intendedOffset: claim.intendedOffset,
        actualTarget: claim.actualTarget,
      };
    }
  }

  return {
    ...base,
    ok: true,
    code: "verified",
    message: "leaf verified",
    facts: structure.facts,
    oracle: { used: true, name: cross.oracle, checked: cross.checked },
  };
}

export { LEAF_PROFILE, FUNC_V2_PROFILE, SIMD_PROFILE, profileById };
export { contractEntryState, spanInterval, limitValue, MAX_LENGTH_VARS } from "./contract-check.ts";
export type { LeafProfile, LeafFacts, DecodedInsn, Disagreement, CallContext, CallTarget, HexLine, SourceTargets };
