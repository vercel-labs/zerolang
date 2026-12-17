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
import { checkContractRegisters, checkContractReturns, contractEntryState } from "./contract-check.ts";
import type { RoutineContract } from "../catalog/schema.ts";
import {
  findRegionState,
  isInt,
  isLength,
  isPtr,
  MAX_TRACKED,
  regionLength,
  regionWritable,
  regIndex,
  type FlowState,
  type PtrVal,
  type RegVal,
} from "./domain.ts";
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
 *
 * A relation is stated against the length variable, so it only bounds a pointer whose
 * region that variable measures. For any other region only the interval is used.
 */
function walkBounds(
  state: FlowState,
  value: PtrVal,
  related: boolean,
): { offLo: number; offHi: number; maxOffMinusLen: number | null } {
  let offLo = value.offLo;
  let offHi = value.offHi;
  let maxOffMinusLen = value.maxOffMinusLen;
  if (!related) {
    return { offLo: offLo, offHi: offHi, maxOffMinusLen: null };
  }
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
  return { offLo: offLo, offHi: offHi, maxOffMinusLen: maxOffMinusLen };
}

/** The memory region a RIP-relative operand reads, when the contract pins one. */
function rodataBounds(state: FlowState): { lenLo: number; lenHi: number } | null {
  const region = regionLength(state, "rodata");
  if (region === null) {
    return null;
  }
  return { lenLo: region.lenLo, lenHi: region.lenHi };
}

function checkAccess(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
): string | null {
  for (const access of insn.memAccess) {
    if (access.ripRelative) {
      // A RIP-relative operand reads the routine's pinned constant segment. The segment
      // is read-only and its size is the contract's, so a load is allowed exactly where
      // it stays inside those bytes.
      const pinned = rodataBounds(state);
      if (pinned === null) {
        return "RIP-relative addressing needs a pinned read-only constant segment, and this routine declares none";
      }
      if (access.kind !== "read") {
        return "the pinned constant segment is read-only";
      }
      if (access.disp < 0) {
        return "this RIP-relative read addresses bytes before the pinned constant segment";
      }
      if (access.disp + access.width > pinned.lenLo) {
        return (
          "this RIP-relative read reaches " +
          String(access.disp + access.width) +
          " bytes into a " +
          String(pinned.lenLo) +
          "-byte constant segment"
        );
      }
      continue;
    }
    if (access.base === null) {
      return "absolute addressing is not part of the leaf contract";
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
      return "memory access through " + access.base + ", which is not a proven pointer to a declared region";
    }
    if (baseValue.nullable) {
      return "memory access through " + access.base + ", which may be the null pointer";
    }
    const region = regionLength(state, baseValue.base);
    if (region === null) {
      return (
        "memory access through " +
        access.base +
        ', which points into region "' +
        baseValue.base +
        '", and no declared span bounds that region'
      );
    }
    if (access.kind !== "read" && !regionWritable(state, baseValue.base)) {
      return "region " + baseValue.base + " is read-only";
    }
    const declared = findRegionState(state, baseValue.base);
    if (declared !== null && region.related) {
      // Every span expression that measures this region beyond the length variable's own
      // must equal the length variable here, or the offset would be checked against a
      // length the pointer was never declared over.
      for (let d = 1; d < declared.drivers.length; d++) {
        const driver = declared.drivers[d] as string;
        if (driver === state.lengthRegion) {
          continue;
        }
        const index = regIndex(driver);
        const other = index < 0 ? null : (state.regs[index] as RegVal);
        if (other === null || !isLength(other)) {
          return (
            "region " +
            baseValue.base +
            " is measured by " +
            driver +
            ', which is not proven equal to the length variable at this access'
          );
        }
      }
    }

    const walked = walkBounds(state, baseValue, region.related);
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
        region.related &&
        walked.offLo === 0 &&
        walked.offHi === 0 &&
        access.scale === 1 &&
        indexValue.maxMinusLen !== null;
      offMaxMinusLen = simpleIndex ? (indexValue.maxMinusLen as number) + access.disp : null;
    }

    if (offLo > offHi) {
      return "this access has no offset the analysis can reach, so it cannot be placed inside the region";
    }
    if (offLo < 0) {
      return "this access starts before the region";
    }
    if (offHi + access.width > region.lenHi) {
      return (
        "this access can reach " +
        String(offHi + access.width) +
        " bytes into a region bounded at " +
        String(region.lenHi)
      );
    }
    const guardedByLength = offHi + access.width <= region.lenLo;
    const guardedByRelative =
      offMaxMinusLen !== null && offMaxMinusLen + access.width <= 0;
    if (!guardedByLength && !guardedByRelative) {
      return "this access is not proven to stay inside the region's declared span";
    }
  }
  return null;
}

export function verifyStructure(
  insns: readonly DecodedInsn[],
  byteLength: number,
  profile: LeafProfile,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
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

  // A contract decides what the routine enters with: which registers hold parameters,
  // which regions the pointers point into, and which region the length variable
  // measures. Without one the routine starts from the leaf ABI: the input in the input
  // pointer register, its length in the length register, and nothing else proven.
  let entry: FlowState | null = null;
  if (contract !== null) {
    const bound = contractEntryState(contract, profile);
    if (bound.ok === false) {
      return bound.violation;
    }
    entry = bound.state;
    const discipline = checkContractRegisters(contract, insns, profile);
    if (discipline !== null) {
      return discipline;
    }
  }

  const built = buildCfg(insns, indexOf, byteLength);
  if (built.ok === false) {
    return built.violation;
  }
  const cfg = built.cfg;

  const flow = solveFlow(insns, cfg, profile, callTargets, entry);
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
       * and the load that follows is checked on its own. A RIP-relative operand may only
       * name the pinned constant segment, and an absolute one is refused. */
      for (const access of insn.memAccess) {
        if (access.ripRelative) {
          const pinned = rodataBounds(state);
          if (pinned === null || access.disp < 0 || access.disp > pinned.lenLo) {
            return violation(
              "illegal-memory-access",
              insn,
              "memory access",
              "this RIP-relative address leaves the pinned read-only constant segment",
            );
          }
          continue;
        }
        if (access.base === null) {
          return violation(
            "illegal-memory-access",
            insn,
            "memory access",
            "absolute addressing is not part of the leaf contract",
          );
        }
      }
    }
    if (insn.memAccess.length > 0 && insn.opName !== "push" && insn.opName !== "pop" && insn.opName !== "lea") {
      const problem = checkAccess(insn, state, profile);
      if (problem !== null) {
        return violation("illegal-memory-access", insn, "memory access", problem);
      }
    }
    if (contract !== null && insn.opClass === "ret") {
      const returned = checkContractReturns(contract, state, insn, profile);
      if (returned !== null) {
        return returned;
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
