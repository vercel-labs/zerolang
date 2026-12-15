/**
 * Structural verification: builds the control-flow graph, solves the abstract
 * interpretation, certifies loop termination, and checks every memory access against
 * the bounds the analysis proved.
 *
 * This module is an orchestrator. It holds no syntax heuristics of its own.
 */
import type { DecodedInsn } from "./decode-x64.ts";
import {
  checkCallGraphAcyclic,
  resolveCallTarget,
  type CallContext,
  type CallTarget,
} from "./calls.ts";
import { buildCfg, type Violation } from "./cfg.ts";
import { isInt, isPtr, MAX_TRACKED, regIndex, type FlowState, type PtrVal, type RegVal } from "./domain.ts";
import { certifyLoops } from "./loops.ts";
import { solveFlow } from "./transfer.ts";
import { normalizeReg, type LeafProfile } from "./isa-profile.ts";

export type { Violation };

export type LeafFacts = {
  bytes: number;
  instructions: number;
  loops: number;
  stackBytes: number;
  calleeSavedUsed: string[];
  branches: number;
  calls: number;
};

export type StructureOk = { ok: true; facts: LeafFacts };

export type StructureResult = StructureOk | Violation;

function violation(code: string, insn: DecodedInsn | null, invariant: string, message: string): Violation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

/**
 * The offset bounds a pointer's joint relations with counters prove. A relation says
 * `off + v(counter) == L + sum`, so the offset is `L + sum - v(counter)`: it can only
 * reach the length once the counter has run down to the width being read. Every
 * relation is a true statement about the same offset, so the tightest of them wins.
 */
function walkBounds(
  state: FlowState,
  value: PtrVal,
): { offLo: number; offHi: number; maxOffMinusLen: number | null } {
  let offLo = value.offLo;
  let offHi = value.offHi;
  let maxOffMinusLen = value.maxOffMinusLen;
  for (const walk of value.walks) {
    const index = regIndex(walk.reg);
    if (index < 0) {
      continue;
    }
    const counter = state.regs[index] as RegVal;
    if (!isInt(counter)) {
      continue;
    }
    const lo = state.lenLo + walk.sum - counter.hi;
    const hi = state.lenHi + walk.sum - counter.lo;
    if (lo > offLo) {
      offLo = lo;
    }
    if (hi < offHi) {
      offHi = hi;
    }
    const rel = walk.sum - counter.lo;
    if (maxOffMinusLen === null || rel < maxOffMinusLen) {
      maxOffMinusLen = rel;
    }
  }
  return { offLo, offHi, maxOffMinusLen };
}

function checkAccess(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
): string | null {
  for (const access of insn.memAccess) {
    if (access.ripRelative || access.base === null) {
      return "RIP-relative or absolute addressing is not part of the v1 leaf contract";
    }

    if (access.base === profile.stackReg) {
      if (access.index !== null) {
        return "indexed stack addressing is not part of the v1 leaf contract";
      }
      if (access.disp < -128) {
        return "stack access below the 128-byte red zone";
      }
      if (access.disp + access.width > 0) {
        return "stack access reaches the saved registers or the return address at [rsp]";
      }
      continue;
    }

    const baseValue = state.regs[regIndex(access.base)] as RegVal;
    if (!isPtr(baseValue)) {
      return "memory access through " + access.base + ", which is not a proven pointer to the input buffer";
    }
    if (access.kind !== "read") {
      return "the input buffer is read-only";
    }

    const walked = walkBounds(state, baseValue);
    let offLo = walked.offLo + access.disp;
    let offHi = walked.offHi + access.disp;
    let offMaxMinusLen =
      walked.maxOffMinusLen === null ? null : walked.maxOffMinusLen + access.disp;
    if (access.index !== null) {
      const indexValue = state.regs[regIndex(access.index)] as RegVal;
      if (!isInt(indexValue)) {
        return "indexed access through " + access.index + ", which has no bounded value";
      }
      if (access.scale !== 1 && access.scale !== 2 && access.scale !== 4 && access.scale !== 8) {
        return "unsupported index scale";
      }
      if (indexValue.hi * access.scale > MAX_TRACKED) {
        return "the index times its scale is too large to bound";
      }
      offLo = walked.offLo + indexValue.lo * access.scale + access.disp;
      offHi = walked.offHi + indexValue.hi * access.scale + access.disp;
      const simpleIndex =
        walked.offLo === 0 && walked.offHi === 0 && access.scale === 1 && indexValue.maxMinusLen !== null;
      offMaxMinusLen = simpleIndex ? (indexValue.maxMinusLen as number) + access.disp : null;
    }

    if (offLo > offHi) {
      return "this read has no offset the analysis can reach, so it cannot be placed inside the buffer";
    }
    if (offLo < 0) {
      return "this read starts before the input buffer";
    }
    if (offHi + access.width > profile.maxInputBytes) {
      return "this read can pass the maximum input size";
    }
    const guardedByLength = offHi + access.width <= state.lenLo;
    const guardedByRelative =
      offMaxMinusLen !== null && offMaxMinusLen + access.width <= 0;
    if (!guardedByLength && !guardedByRelative) {
      return "this read is not proven to stay inside the input length";
    }
  }
  return null;
}

export function verifyStructure(
  insns: readonly DecodedInsn[],
  byteLength: number,
  profile: LeafProfile,
  callCtx: CallContext | null = null,
): StructureResult {
  if (insns.length === 0) {
    return violation("undecodable", null, "no instructions", "the leaf contains no instructions");
  }
  if (byteLength > profile.maxLeafBytes) {
    return violation(
      "capacity-overflow",
      null,
      "leaf size",
      "leaf is " + String(byteLength) + " bytes; the v1 maximum is " + String(profile.maxLeafBytes),
    );
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  // Resolve all direct call targets and verify the inter-range call graph is acyclic.
  const callTargets = new Map<number, CallTarget>();
  const callerCallees: string[] = [];
  let firstCallInsn: DecodedInsn | null = null;
  for (const insn of insns) {
    if (insn.opClass === "call") {
      if (firstCallInsn === null) {
        firstCallInsn = insn;
      }
      const resolved = resolveCallTarget(insn, callCtx);
      if (resolved.ok === false) {
        return resolved.violation;
      }
      callTargets.set(insn.offset, resolved.target);
      if (callerCallees.indexOf(resolved.target.rangeId) < 0) {
        callerCallees.push(resolved.target.rangeId);
      }
    }
  }
  if (callCtx !== null && callerCallees.length > 0) {
    const cycle = checkCallGraphAcyclic(callCtx, callerCallees, firstCallInsn);
    if (cycle !== null) {
      return cycle;
    }
  }

  const built = buildCfg(insns, indexOf, byteLength);
  if (built.ok === false) {
    return built.violation;
  }
  const cfg = built.cfg;

  const flow = solveFlow(insns, cfg, profile, callTargets);
  if (flow.ok === false) {
    return flow.violation;
  }
  const states = flow.states;

  const certified = certifyLoops(insns, cfg, states, profile, callTargets);
  if (certified.ok === false) {
    return certified.violation;
  }

  let maxStackBytes = 0;
  let branches = 0;
  let calls = 0;
  const calleeSavedUsed = new Set<string>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const state = states[i] as FlowState;
    const frameBytes = state.stack.length * 8;
    if (frameBytes > maxStackBytes) {
      maxStackBytes = frameBytes;
    }
    if (insn.opClass === "call") {
      calls += 1;
      const target = callTargets.get(insn.offset);
      if (target !== undefined) {
        const callDepth = frameBytes + 8 + target.contract.abi.stack_bytes;
        if (callDepth > maxStackBytes) {
          maxStackBytes = callDepth;
        }
      }
    } else if (insn.branchTarget !== null) {
      branches += 1;
    }
    for (const written of insn.writesRegs) {
      const reg = normalizeReg(written);
      if (profile.calleeSaved.indexOf(reg) >= 0) {
        calleeSavedUsed.add(reg);
      }
    }
    if (insn.opName === "lea") {
      /* `lea` computes an address without touching memory, so it is not a dereference
       * and the load that follows is checked on its own. The addressing rule still
       * holds, so a RIP-relative operand or one with no base register is refused here,
       * the way every other memory operand is. */
      for (const access of insn.memAccess) {
        if (access.ripRelative || access.base === null) {
          return violation("illegal-memory-access", insn, "memory access", "RIP-relative or absolute addressing is not part of the v1 leaf contract");
        }
      }
    }
    if (insn.memAccess.length > 0 && insn.opName !== "push" && insn.opName !== "pop" && insn.opName !== "lea") {
      const problem = checkAccess(insn, state, profile);
      if (problem !== null) {
        return violation("illegal-memory-access", insn, "memory access", problem);
      }
    }
  }

  const facts: LeafFacts = {
    bytes: byteLength,
    instructions: insns.length,
    loops: certified.loops,
    stackBytes: maxStackBytes,
    calleeSavedUsed: Array.from(calleeSavedUsed).sort(),
    branches,
    calls,
  };
  return { ok: true, facts };
}
