/**
 * Structural verification: builds the control-flow graph, solves the abstract
 * interpretation, certifies loop termination, and checks every memory access against
 * the bounds the analysis proved.
 *
 * This module is an orchestrator. It holds no syntax heuristics of its own.
 */
import type { DecodedInsn } from "./decode-x64.ts";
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

    let offLo = baseValue.offLo + access.disp;
    let offHi = baseValue.offHi + access.disp;
    let offMaxMinusLen =
      baseValue.maxOffMinusLen === null ? null : baseValue.maxOffMinusLen + access.disp;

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
      offLo = baseValue.offLo + indexValue.lo * access.scale + access.disp;
      offHi = baseValue.offHi + indexValue.hi * access.scale + access.disp;
      const simpleIndex =
        baseValue.offLo === 0 && baseValue.offHi === 0 && access.scale === 1 && indexValue.maxMinusLen !== null;
      offMaxMinusLen = simpleIndex ? (indexValue.maxMinusLen as number) + access.disp : null;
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

  const built = buildCfg(insns, indexOf, byteLength);
  if (built.ok === false) {
    return built.violation;
  }
  const cfg = built.cfg;

  const flow = solveFlow(insns, cfg, profile);
  if (flow.ok === false) {
    return flow.violation;
  }
  const states = flow.states;

  const certified = certifyLoops(insns, cfg, states, profile);
  if (certified.ok === false) {
    return certified.violation;
  }

  let maxStack = 0;
  let branches = 0;
  const calleeSavedUsed = new Set<string>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const state = states[i] as FlowState;
    if (state.stack.length > maxStack) {
      maxStack = state.stack.length;
    }
    if (insn.branchTarget !== null) {
      branches += 1;
    }
    for (const written of insn.writesRegs) {
      const reg = normalizeReg(written);
      if (profile.calleeSaved.indexOf(reg) >= 0) {
        calleeSavedUsed.add(reg);
      }
    }
    // lea computes an address without dereferencing it, so it is not an access.
    // Its addressing mode still follows the contract: RIP-relative and absolute
    // forms are refused, as they are for every other instruction.
    if (insn.memAccess.length > 0 && insn.opName !== "push" && insn.opName !== "pop") {
      if (insn.opName === "lea") {
        for (const access of insn.memAccess) {
          if (access.ripRelative || access.base === null) {
            return violation(
              "illegal-memory-access",
              insn,
              "memory access",
              "RIP-relative or absolute addressing is not part of the v1 leaf contract",
            );
          }
        }
      } else {
        const problem = checkAccess(insn, state, profile);
        if (problem !== null) {
          return violation("illegal-memory-access", insn, "memory access", problem);
        }
      }
    }
  }

  const facts: LeafFacts = {
    bytes: byteLength,
    instructions: insns.length,
    loops: certified.loops,
    stackBytes: maxStack * 8,
    calleeSavedUsed: Array.from(calleeSavedUsed).sort(),
    branches,
  };
  return { ok: true, facts };
}
