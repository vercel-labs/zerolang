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
import { isInt, isPtr, MAX_TRACKED, regIndex, type FlowState, type RegVal } from "./domain.ts";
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

export type AccessProblem = { code: string; message: string };

export function checkAccess(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
): AccessProblem | null {
  for (const access of insn.memAccess) {
    if (access.ripRelative || access.base === null) {
      return {
        code: "illegal-memory-access",
        message: "RIP-relative or absolute addressing is not part of the v1 leaf contract",
      };
    }

    if (access.base === profile.stackReg) {
      if (access.index !== null) {
        return { code: "illegal-memory-access", message: "indexed stack addressing is not part of the v1 leaf contract" };
      }
      if (access.disp < -128) {
        return { code: "illegal-memory-access", message: "stack access below the 128-byte red zone" };
      }
      if (access.disp + access.width > 0) {
        return {
          code: "illegal-memory-access",
          message: "stack access reaches the saved registers or the return address at [rsp]",
        };
      }
      continue;
    }

    const baseValue = state.regs[regIndex(access.base)] as RegVal;
    if (!isPtr(baseValue)) {
      return {
        code: "illegal-memory-access",
        message: "memory access through " + access.base + ", which is not a proven pointer to a verified memory region",
      };
    }
    if (baseValue.nullable) {
      return {
        code: "null-pointer-deref",
        message: "memory access through nullable pointer " + access.base + " without a dominating non-null guard",
      };
    }
    if (access.kind !== "read" && !baseValue.writable) {
      return {
        code: "illegal-memory-access",
        message: `region "${baseValue.base}" through ${access.base} is read-only`,
      };
    }

    let offLo = baseValue.offLo + access.disp;
    let offHi = baseValue.offHi + access.disp;
    let offMaxMinusLen =
      baseValue.maxOffMinusLen === null ? null : baseValue.maxOffMinusLen + access.disp;

    if (access.index !== null) {
      const indexValue = state.regs[regIndex(access.index)] as RegVal;
      if (!isInt(indexValue)) {
        return {
          code: "illegal-memory-access",
          message: "indexed access through " + access.index + ", which has no bounded value",
        };
      }
      if (access.scale !== 1 && access.scale !== 2 && access.scale !== 4 && access.scale !== 8) {
        return { code: "illegal-memory-access", message: "unsupported index scale" };
      }
      if (indexValue.hi * access.scale > MAX_TRACKED) {
        return { code: "illegal-memory-access", message: "the index times its scale is too large to bound" };
      }
      offLo = baseValue.offLo + indexValue.lo * access.scale + access.disp;
      offHi = baseValue.offHi + indexValue.hi * access.scale + access.disp;
      const simpleIndex =
        baseValue.offLo === 0 && baseValue.offHi === 0 && access.scale === 1 && indexValue.maxMinusLen !== null;
      offMaxMinusLen = simpleIndex ? (indexValue.maxMinusLen as number) + access.disp : null;
    }

    if (offLo < 0) {
      return { code: "illegal-memory-access", message: "this access starts before the memory region" };
    }
    if (baseValue.fixedCap !== null) {
      if (offHi + access.width > baseValue.fixedCap) {
        return {
          code: "illegal-memory-access",
          message: `this access [${String(offLo)}, ${String(offHi + access.width)}) exceeds fixed region capacity ${String(baseValue.fixedCap)}`,
        };
      }
      continue;
    }
    if (baseValue.lenParamSlot === null) {
      return { code: "illegal-memory-access", message: "pointer region has neither a fixed capacity nor a proven length bound" };
    }
    if (offHi + access.width > profile.maxInputBytes) {
      return { code: "illegal-memory-access", message: "this access can pass the maximum region size" };
    }
    const guardedByLength = offHi + access.width <= state.lenLo;
    const guardedByRelative =
      offMaxMinusLen !== null && offMaxMinusLen + access.width <= 0;
    if (!guardedByLength && !guardedByRelative) {
      return { code: "illegal-memory-access", message: "this access is not proven to stay inside the region length" };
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
    if (insn.memAccess.length > 0 && insn.opName !== "push" && insn.opName !== "pop" && insn.opName !== "lea") {
      const problem = checkAccess(insn, state, profile);
      if (problem !== null) {
        return violation(problem.code, insn, "memory access", problem.message);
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
