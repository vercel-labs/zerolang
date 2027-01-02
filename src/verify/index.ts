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
import { crossCheckForArch, profileVerdictForArch } from "../arch/dispatch.ts";
import { decodeSpanMemoized, type SpanDecodeOptions } from "./span-decode-memo.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { RoutineContract } from "../catalog/schema.ts";
import { toHex } from "./bytes.ts";
import { classifySyscallMemoryEffect, type AllowedRangeSyscalls } from "./syscalls.ts";
import { verifyStructure, type LeafFacts, type Violation, type WaivedSite, type WaiverWindow } from "./bounds.ts";
import type { CallDiagnostic } from "./cfg.ts";
import type { FlowState, ForeignAbiVerifyContext } from "./domain.ts";
import type { CallContext, CallTarget } from "./calls.ts";
import type { Disagreement } from "./cross-check.ts";
import type { JumpTableContext } from "./jump-tables.ts";
import {
  AVX2_V2_PROFILE,
  AVX512_V2_PROFILE,
  FUNC_V2_PROFILE,
  FUNC_V3_PROFILE,
  KERNEL_AVX512_V2_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
  SIMD_V2_PROFILE,
  SSE4_PROFILE,
  SSE4_V2_PROFILE,
  STREAM_PROFILE,
  profileById,
  type LeafProfile,
} from "./isa-profile.ts";
import { profileScope, type ProfileScope } from "./isa-policy.ts";
import type { HexLine, WordOrder } from "./parse-hex.ts";
import { byteReversedWord, wordOrderMessage } from "./decode-arm64.ts";
import {
  checkSourceTargets,
  readSourceTargets,
  type SourceCallTargetRange,
  type SourceTargets,
} from "./source-targets.ts";
import type { VerifyCacheCapability } from "./cache.ts";
import {
  buildLeafCachePlan,
  parseCachedLeafPayload,
  serializeCachedLeafPayload,
  validateRoSlicesLive,
} from "./leaf-cache.ts";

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
  /** Every violation an approved exception waived, in the order the instructions appear. */
  waived: WaivedSite[];
  disagreements: Disagreement[];
  sourceTargets: SourceTargets | null;
  sourceLine: number | null;
  intendedLabel: string | null;
  intendedOffset: number | null;
  actualTarget: number | null;
  /** Set to `"verify-only"` when the profile is excluded from project, ELF, and functional prove flows. */
  scope?: ProfileScope;
  /** Set to `false` for verify-only profiles (`zerolang-avx512-v1`). */
  project_and_prove_supported?: boolean;
  /** Minimum profile that admits a refused instruction, when applicable. */
  requiredProfile?: string | null;
  /** Structured decode failure reason (such as `"unimplemented-opcode"`). */
  reason?: string;
  /** Structured call-site misuse diagnostic when a direct call or tail call fails contract checks. */
  callDiagnostic?: CallDiagnostic;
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

/** The 1-based source line holding a byte offset; line 1 when no source was supplied. */
function sourceLineAt(source: readonly HexLine[] | null, offset: number): number {
  if (source === null || source.length === 0) {
    return 1;
  }
  let line = (source[0] as HexLine).line;
  for (const entry of source) {
    if (entry.offset <= offset) {
      line = entry.line;
    } else {
      break;
    }
  }
  return line;
}

export type VerifyLeafWithStatesResult =
  | {
      ok: true;
      result: VerifyResult;
      insns: DecodedInsn[];
      states: FlowState[];
      tailCallOffsets?: ReadonlySet<number>;
    }
  | { ok: false; result: VerifyResult };

export function verifyLeafWithStates(
  bytes: readonly number[],
  profile: LeafProfile = LEAF_PROFILE,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  source: readonly HexLine[] | null = null,
  wordOrder: WordOrder = "bytes",
  /** Spans, sorted by start, that approved exceptions cover. */
  waiverWindows: readonly WaiverWindow[] | null = null,
  jumpTableCtx: JumpTableContext | null = null,
  abiCtx: ForeignAbiVerifyContext | null = null,
  /**
   * Optional range-relative offsets whose `syscall` / `svc #0` instructions were already
   * proved allowed by `verifyElf` (`syscallPolicy`) against `project.json` `allowed_syscalls`
   * in standalone layout. Any syscall outside this set (or when null) is refused fail-closed.
   */
  allowedSyscalls: AllowedRangeSyscalls | null = null,
  decodeOptions: SpanDecodeOptions | null = null,
): VerifyLeafWithStatesResult {
  // The profile's size limit is checked before anything else: an oversized buffer is
  // refused without hashing it, decoding it, or walking it against the allowlist.
  if (bytes.length > profile.maxLeafBytes) {
    const label = profile.id === "zerolang-leaf-v1" ? "the v1 maximum" : "profile " + profile.id + " maximum";
    return {
      ok: false,
      result: {
        ok: false,
        code: "capacity-overflow",
        message: "leaf is " + String(bytes.length) + " bytes; " + label + " is " + String(profile.maxLeafBytes),
        leaf: {
          bytes: bytes.length,
          sha256: digest(bytes),
          hex: "",
          profile: profile.id,
        },
        facts: null,
        instructions: [],
        oracle: { used: false, name: null, checked: 0 },
        offset: 0,
        bytesHex: null,
        violatedInvariant: "leaf size",
        waived: [],
        disagreements: [],
        sourceTargets: null,
        sourceLine: null,
        intendedLabel: null,
        intendedOffset: null,
        actualTarget: null,
      },
    };
  }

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
    waived: [],
    disagreements: [],
    sourceTargets: null,
    sourceLine: null,
    intendedLabel: null,
    intendedOffset: null,
    actualTarget: null,
    scope: profileScope(profile.id) === "verify-only" ? "verify-only" : undefined,
    project_and_prove_supported: profileScope(profile.id) === "verify-only" ? false : undefined,
    requiredProfile: undefined,
    reason: undefined,
  };

  const arch: ArchDescriptor = archById(profile.target) ?? DEFAULT_ARCH;

  const decoded = decodeSpanMemoized(
    decodeOptions?.decodeMemo,
    arch,
    decodeOptions?.spanOffset ?? null,
    bytes,
    base.leaf.sha256,
  );
  if (decoded.ok === false) {
    if (arch.id === "linux-aarch64") {
      const reversed = byteReversedWord(bytes, decoded.offset);
      if (reversed !== null) {
        const line = sourceLineAt(source, reversed.offset);
        return {
          ok: false,
          result: {
            ...base,
            code: "word-order",
            message: wordOrderMessage(line, reversed, wordOrder === "le32"),
            offset: reversed.offset,
            bytesHex: reversed.bytesHex,
            violatedInvariant: "decoding",
            sourceLine: line,
          },
        };
      }
    }
    return {
      ok: false,
      result: {
        ...base,
        code: decoded.code,
        message: decoded.message,
        offset: decoded.offset,
        bytesHex: decoded.bytesHex,
        violatedInvariant: "decoding",
        reason: decoded.reason,
      },
    };
  }

  // Decoding is separate from the allowlist. The decoder reads every form it knows;
  // the profile under which the bytes are verified decides which of them the routine
  // may contain.
  for (const insn of decoded.insns) {
    const verdict = profileVerdictForArch(arch, profile.id, insn);
    if (verdict.ok === false) {
      // AArch64 `adr`/`adrp` is admitted when either a JumpTableContext or a standalone
      // `contract.rodata` span is present and `verifyStructure` certifies every site against
      // verified read-only regions; `br` still requires a real JumpTableContext with immutable
      // table bytes; `x18` references are always refused immediately.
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
      // Standalone ELF ranges whose syscalls were already proved constant and declared in
      // `project.json` `allowed_syscalls` by `verifyElf` (`syscallPolicy`) pass exact
      // verified offsets here; any undeclared, unproved, or unmodeled site stays refused.
      const provedSyscallName =
        allowedSyscalls !== null ? (allowedSyscalls.namesByOffset.get(insn.offset) ?? null) : null;
      const isAdmittedSyscallSite =
        allowedSyscalls !== null &&
        provedSyscallName !== null &&
        insn.opClass === "syscall" &&
        ((arch.id === "linux-aarch64" && insn.opName === "svc" && insn.immediate === 0) ||
          (arch.id === "linux-x86_64" && insn.opName === "syscall")) &&
        allowedSyscalls.offsets.has(insn.offset);
      if (isAdmittedSyscallSite) {
        if (classifySyscallMemoryEffect(provedSyscallName).kind !== "unknown") {
          continue;
        }
        return {
          ok: false,
          result: {
            ...base,
            code: verdict.code,
            message: `syscall ${provedSyscallName}: memory effects are not modeled for standalone leaf verification`,
            offset: insn.offset,
            bytesHex: insn.bytesHex,
            violatedInvariant: "syscall memory effect",
            requiredProfile: verdict.requiredProfile,
          },
        };
      }
      return {
        ok: false,
        result: {
          ...base,
          code: verdict.code,
          message: verdict.message,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
          violatedInvariant: "decoding",
          requiredProfile: verdict.requiredProfile,
        },
      };
    }
  }

  const instructions = summarize(decoded.insns);
  base.instructions = instructions;

  const structure = verifyStructure(
    decoded.insns,
    bytes.length,
    profile,
    callCtx,
    contract,
    waiverWindows,
    base.waived,
    jumpTableCtx,
    undefined,
    abiCtx,
    allowedSyscalls,
  );
  if (structure.ok === false) {
    const bad = structure as Violation;
    const out: VerifyResult = {
      ...base,
      code: bad.code,
      message: bad.message,
      offset: bad.offset,
      bytesHex: bad.bytesHex,
      violatedInvariant: bad.violatedInvariant,
    };
    if (bad.callDiagnostic !== undefined) {
      out.callDiagnostic = bad.callDiagnostic;
    }
    return { ok: false, result: out };
  }

  const cross = crossCheckForArch(arch, bytes, decoded.insns);
  if (cross.ok === false) {
    return {
      ok: false,
      result: {
        ...base,
        code: cross.code,
        message: cross.message,
        disagreements: cross.disagreements,
        violatedInvariant: "decoder cross-check",
      },
    };
  }

  if (source !== null) {
    const read = readSourceTargets(source, arch);
    if (read.ok === false) {
      const bad = read.problem;
      return {
        ok: false,
        result: {
          ...base,
          code: bad.code,
          message: bad.message,
          offset: bad.offset,
          violatedInvariant: "source label",
          sourceLine: bad.line,
          intendedLabel: bad.intendedLabel,
          intendedOffset: bad.intendedOffset,
          actualTarget: bad.actualTarget,
        },
      };
    }
    base.sourceTargets = { lines: read.lines, labels: read.labels, checked: read.claims.length };
    const claim = checkSourceTargets(
      read.claims,
      decoded.insns,
      callCtx === null ? null : callCtx.callerVa,
      arch,
      structure.tailCallOffsets ?? null,
      sourceCallTargetRanges(callCtx),
    );
    if (claim !== null) {
      return {
        ok: false,
        result: {
          ...base,
          code: claim.code,
          message: claim.message,
          offset: claim.offset,
          violatedInvariant: "source target",
          sourceLine: claim.line,
          intendedLabel: claim.intendedLabel,
          intendedOffset: claim.intendedOffset,
          actualTarget: claim.actualTarget,
        },
      };
    }
  }

  const okResult: VerifyResult = {
    ...base,
    ok: true,
    code: "verified",
    message: "leaf verified",
    facts: structure.facts,
    oracle: { used: true, name: cross.oracle, checked: cross.checked },
  };
  return {
    ok: true,
    result: okResult,
    insns: decoded.insns,
    states: structure.states,
    tailCallOffsets: structure.tailCallOffsets,
  };
}

function sourceCallTargetRanges(callCtx: CallContext | null): SourceCallTargetRange[] | null {
  if (callCtx === null || callCtx.targets.length === 0) {
    return null;
  }
  const out: SourceCallTargetRange[] = [];
  for (let i = 0; i < callCtx.targets.length; i++) {
    const target = callCtx.targets[i]!;
    out.push({
      entryVa: target.entryVa,
      codeBytes: target.contract.code_bytes,
      allowedOffsets: target.allowedOffsets,
    });
  }
  return out;
}

export function verifyLeaf(
  bytes: readonly number[],
  profile: LeafProfile = LEAF_PROFILE,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  source: readonly HexLine[] | null = null,
  wordOrder: WordOrder = "bytes",
  /** Spans, sorted by start, that approved exceptions cover. */
  waiverWindows: readonly WaiverWindow[] | null = null,
  jumpTableCtx: JumpTableContext | null = null,
  abiCtx: ForeignAbiVerifyContext | null = null,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
  decodeOptions: SpanDecodeOptions | null = null,
  verifyCache: VerifyCacheCapability | null = null,
): VerifyResult {
  // Size limit check always runs before any hashing, decoding, or cache lookup.
  if (bytes.length > profile.maxLeafBytes) {
    return verifyLeafWithStates(
      bytes,
      profile,
      callCtx,
      contract,
      source,
      wordOrder,
      waiverWindows,
      jumpTableCtx,
      abiCtx,
      allowedSyscalls,
      decodeOptions,
    ).result;
  }

  const hasWaivers = waiverWindows !== null && waiverWindows.length > 0;
  if (verifyCache !== null && hasWaivers) {
    // Record explicit waiver bypass on capability stats without touching disk.
    verifyCache.get("", "leaf-v1", { waived: true });
  }

  const cacheEligible =
    verifyCache !== null &&
    !hasWaivers &&
    waiverWindows === null;

  if (cacheEligible) {
    const arch: ArchDescriptor = archById(profile.target) ?? DEFAULT_ARCH;
    const leafSha256 = digest(bytes);
    const decoded = decodeSpanMemoized(
      decodeOptions?.decodeMemo,
      arch,
      decodeOptions?.spanOffset ?? null,
      bytes,
      leafSha256,
    );
    if (decoded.ok) {
      const plan = buildLeafCachePlan(
        verifyCache,
        arch,
        profile,
        leafSha256,
        bytes.length,
        decoded.insns,
        wordOrder,
        callCtx,
        jumpTableCtx,
        allowedSyscalls,
        contract,
        abiCtx,
      );
      if (plan !== null) {
        const hitRaw = verifyCache.get(plan.key, "leaf-v1");
        if (hitRaw !== null) {
          const cached = parseCachedLeafPayload(hitRaw);
          if (
            cached !== null &&
            cached.facts.bytes === bytes.length &&
            cached.facts.instructions === decoded.insns.length &&
            validateRoSlicesLive(cached.roSlices, jumpTableCtx)
          ) {
            const base: VerifyResult = {
              ok: false,
              code: "rejected",
              message: "",
              leaf: {
                bytes: bytes.length,
                sha256: leafSha256,
                hex: toHex(bytes),
                profile: profile.id,
              },
              facts: null,
              instructions: summarize(decoded.insns),
              oracle: { used: false, name: null, checked: 0 },
              offset: null,
              bytesHex: null,
              violatedInvariant: null,
              waived: [],
              disagreements: [],
              sourceTargets: null,
              sourceLine: null,
              intendedLabel: null,
              intendedOffset: null,
              actualTarget: null,
              scope: profileScope(profile.id) === "verify-only" ? "verify-only" : undefined,
              project_and_prove_supported: profileScope(profile.id) === "verify-only" ? false : undefined,
              requiredProfile: undefined,
              reason: undefined,
            };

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
              const tailSet =
                cached.tailCallOffsets.length > 0 ? new Set<number>(cached.tailCallOffsets) : null;
              const claim = checkSourceTargets(
                read.claims,
                decoded.insns,
                callCtx === null ? null : callCtx.callerVa,
                arch,
                tailSet,
                sourceCallTargetRanges(callCtx),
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
              facts: cached.facts,
              oracle: { used: true, name: cached.oracleName, checked: cached.oracleChecked },
            };
          }
        }

        // Cache miss: verify live, then store ONLY if PASS and unwaived.
        const liveRes = verifyLeafWithStates(
          bytes,
          profile,
          callCtx,
          contract,
          source,
          wordOrder,
          waiverWindows,
          jumpTableCtx,
          abiCtx,
          allowedSyscalls,
          decodeOptions,
        );
        if (
          liveRes.ok &&
          liveRes.result.ok &&
          liveRes.result.facts !== null &&
          liveRes.result.waived.length === 0
        ) {
          const tailOffsets: number[] = [];
          if (liveRes.tailCallOffsets !== undefined) {
            liveRes.tailCallOffsets.forEach((off: number) => {
              tailOffsets.push(off);
            });
            tailOffsets.sort((a, b) => a - b);
          }
          const payload = serializeCachedLeafPayload({
            facts: liveRes.result.facts,
            oracleName: liveRes.result.oracle.name,
            oracleChecked: liveRes.result.oracle.checked,
            tailCallOffsets: tailOffsets,
            roSlices: plan.roSlices,
          });
          verifyCache.set(plan.key, "leaf-v1", payload);
        }
        return liveRes.result;
      }
    }
  }

  return verifyLeafWithStates(
    bytes,
    profile,
    callCtx,
    contract,
    source,
    wordOrder,
    waiverWindows,
    jumpTableCtx,
    abiCtx,
    allowedSyscalls,
    decodeOptions,
  ).result;
}

export {
  LEAF_PROFILE,
  FUNC_V2_PROFILE,
  FUNC_V3_PROFILE,
  STREAM_PROFILE,
  SIMD_PROFILE,
  SIMD_V2_PROFILE,
  SSE4_PROFILE,
  SSE4_V2_PROFILE,
  AVX2_V2_PROFILE,
  AVX512_V2_PROFILE,
  KERNEL_AVX512_V2_PROFILE,
  profileById,
};
export { contractEntryState, spanInterval, limitValue, MAX_LENGTH_VARS } from "./contract-check.ts";
export type { LeafProfile, LeafFacts, DecodedInsn, Disagreement, CallContext, CallTarget, HexLine, SourceCallTargetRange, SourceTargets };
