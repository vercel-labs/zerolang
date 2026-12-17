/**
 * Loop termination certification.
 *
 * A loop is accepted only when all five conditions hold for some induction register:
 * exactly one write to it in the body, an update that dominates the back edge, a
 * nonzero constant step, no wrap or underflow at the update, and a bounded ranking
 * measure on the back edge. The last condition is visible in the domain: an unguarded
 * counter grows past the profile's widening cap and becomes `top`, so the proof cannot
 * be made.
 */
import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { callWritesRegs, type CallTarget } from "./calls.ts";
import { dominates, type Cfg, type Violation } from "./cfg.ts";
import { MAX_TRACKED, isInt, regIndex, type FlowState, type RegVal } from "./domain.ts";
import { applyInsn, negateCondition, refineOnBranch } from "./transfer.ts";
import type { LeafProfile } from "./isa-profile.ts";

export type LoopVerdict = { ok: true; loops: number } | { ok: false; violation: Violation };

type Step = { delta: number; index: number };

type Refusal = { code: string; offset: number; bytesHex: string; message: string };

function refuse(insn: DecodedInsn, message: string): Refusal {
  return { code: "non-monotone-back-edge", offset: insn.offset, bytesHex: insn.bytesHex, message };
}

function stepOf(insn: DecodedInsn, state: FlowState, reg: string): Step | null {
  const value = state.regs[regIndex(reg)] as RegVal;
  const isWide = insn.opWidth === 64 || (insn.opWidth === 32 && isInt(value) && value.hi <= 0x7fffffff);
  if (!isWide) {
    return null;
  }
  const imm = insn.immediate;
  if (insn.opName === "inc") {
    return { delta: 1, index: 0 };
  }
  if (insn.opName === "dec") {
    return { delta: -1, index: 0 };
  }
  if (insn.opName === "add" && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
    return { delta: imm, index: 0 };
  }
  if (insn.opName === "sub" && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
    return { delta: -imm, index: 0 };
  }
  if (insn.opName === "lea" && insn.memAccess.length > 0) {
    const access = insn.memAccess[0] as { base: string | null; index: string | null; disp: number };
    if (access.index === null && access.base === reg && access.disp !== 0 && Math.abs(access.disp) <= 4096) {
      return { delta: access.disp, index: 0 };
    }
  }
  return null;
}

function insnWrites(insn: DecodedInsn, callTargets: ReadonlyMap<number, CallTarget> | null): readonly string[] {
  if (insn.opClass === "call" && callTargets !== null) {
    const target = callTargets.get(insn.offset);
    if (target !== undefined) {
      return callWritesRegs(target.contract);
    }
  }
  return insn.writesRegs;
}

/** Tries to certify one loop with one candidate induction register. */
function certifyWith(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  body: readonly number[],
  back: number,
  reg: string,
  callTargets: ReadonlyMap<number, CallTarget> | null,
): Refusal | null {
  let updateIndex = -1;
  for (const index of body) {
    const insn = insns[index] as DecodedInsn;
    for (const written of insnWrites(insn, callTargets)) {
      if (written === reg) {
        updateIndex = index;
      }
    }
  }
  const updateInsn = insns[updateIndex] as DecodedInsn;

  if (!dominates(cfg, updateIndex, back)) {
    return refuse(updateInsn, "a path reaches the back edge without the counter update");
  }

  const step = stepOf(updateInsn, states[updateIndex] as FlowState, reg);
  if (step === null) {
    return refuse(updateInsn, "the counter update is not inc, dec, add, sub, or lea with a nonzero constant step");
  }

  const before = states[updateIndex] as FlowState;
  const beforeValue = before.regs[regIndex(reg)] as RegVal;
  if (!isInt(beforeValue)) {
    return refuse(updateInsn, "the counter has no bounded value at its update, so a wrap cannot be ruled out");
  }
  if (step.delta > 0 && beforeValue.hi + step.delta > MAX_TRACKED) {
    return refuse(updateInsn, "the counter can wrap at its update");
  }
  if (step.delta < 0 && beforeValue.lo + step.delta < 0) {
    return refuse(updateInsn, "the counter can underflow at its update");
  }

  const backInsn = insns[back] as DecodedInsn;
  const applied = applyInsn(states[back] as FlowState, backInsn, profile, callTargets);
  if (applied.ok === false) {
    const problem = applied.violation;
    return { code: problem.code, offset: problem.offset, bytesHex: problem.bytesHex, message: problem.message };
  }
  let backState: FlowState | null = applied.state;
  if (backInsn.opClass === "jcc" && backInsn.condition !== null) {
    const taken = refineOnBranch(applied.state, backInsn.condition);
    const fall = refineOnBranch(applied.state, negateCondition(backInsn.condition));
    backState = taken !== null ? taken : fall;
  }
  const backValue = backState === null ? null : (backState.regs[regIndex(reg)] as RegVal);
  if (backValue === null || !isInt(backValue)) {
    return refuse(
      backInsn,
      "the counter has no bounded value on the back edge, so the branch cannot be shown to depend on progress",
    );
  }
  if (step.delta > 0 && backValue.hi > profile.widenCap) {
    return refuse(backInsn, "the counter is not bounded by a guard on the path to the back edge, so the loop need not terminate");
  }
  if (step.delta < 0 && (backValue.lo < 0 || backValue.hi > profile.widenCap)) {
    return refuse(backInsn, "the decreasing counter is not bounded on the back edge, so the loop need not terminate");
  }
  return null;
}

export function certifyLoops(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  callTargets: ReadonlyMap<number, CallTarget> | null = null,
): LoopVerdict {
  const headerCandidates: Map<number, string[]> = new Map<number, string[]>();
  for (const loop of cfg.loops) {
    let candidates = headerCandidates.get(loop.header);
    if (candidates === undefined) {
      if (callTargets !== null) {
        for (const index of loop.body) {
          const insn = insns[index] as DecodedInsn;
          if (insn.opClass === "call") {
            const target = callTargets.get(insn.offset);
            if (target !== undefined && target.contract.termination.kind === "os_blocking") {
              return {
                ok: false,
                violation: {
                  ok: false,
                  code: "non-monotone-back-edge",
                  offset: insn.offset,
                  bytesHex: insn.bytesHex,
                  violatedInvariant: "bounded loop",
                  message: `call to os_blocking routine ${target.contract.id}@${target.contract.version} is not allowed inside a verified leaf loop`,
                },
              };
            }
          }
        }
      }
      candidates = [];
      // Every register may rank a loop except the stack pointer, which the domain tracks
      // through push and pop, and the input pointer, whose value is an address interval
      // rather than a count. The input length register ranks a loop like any other count:
      // it enters at a value no larger than the input limit and the five conditions below
      // still have to prove its step, its guard, and its bounded value on the back edge.
      const arch = archById(profile.target) ?? DEFAULT_ARCH;
      for (const name of arch.loopRankRegs) {
        if (name === profile.stackReg || name === profile.inputPointerReg) {
          continue;
        }
        let count = 0;
        for (const index of loop.body) {
          const insn = insns[index] as DecodedInsn;
          for (const written of insnWrites(insn, callTargets)) {
            if (written === name) {
              count += 1;
            }
          }
        }
        if (count === 1) {
          candidates.push(name);
        }
      }
      headerCandidates.set(loop.header, candidates);
    }
    const backInsn = insns[loop.back] as DecodedInsn;

    if (candidates.length === 0) {
      return {
        ok: false,
        violation: {
          ok: false,
          code: "non-monotone-back-edge",
          offset: backInsn.offset,
          bytesHex: backInsn.bytesHex,
          violatedInvariant: "bounded loop",
          message: "the loop body has no register written exactly once that could rank the loop",
        },
      };
    }

    let lastRefusal: Refusal | null = null;
    for (const candidate of candidates) {
      const refusal = certifyWith(insns, cfg, states, profile, loop.body, loop.back, candidate, callTargets);
      if (refusal === null) {
        lastRefusal = null;
        break;
      }
      lastRefusal = {
        code: refusal.code,
        offset: refusal.offset,
        bytesHex: refusal.bytesHex,
        message: `counter ${candidate}: ${refusal.message}`,
      };
    }

    if (lastRefusal !== null) {
      return {
        ok: false,
        violation: {
          ok: false,
          code: lastRefusal.code,
          offset: lastRefusal.offset,
          bytesHex: lastRefusal.bytesHex,
          violatedInvariant: "bounded loop",
          message: lastRefusal.message,
        },
      };
    }
  }

  return { ok: true, loops: cfg.loops.length };
}
