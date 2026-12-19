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
import { DEFAULT_ARCH, archById, archGprIndex, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { callWritesRegs, type CallTarget } from "./calls.ts";
import { dominates, type Cfg, type NaturalLoop, type Violation } from "./cfg.ts";
import { MAX_TRACKED, isInt, type FlowState, type RegVal } from "./domain.ts";
import { applyInsn, refineOnInsnBranch } from "./transfer.ts";
import type { LeafProfile } from "./isa-profile.ts";

export type LoopVerdict = { ok: true; loops: number } | { ok: false; violation: Violation };

type Step = { delta: number; index: number };

type Refusal = { code: string; offset: number; bytesHex: string; message: string };

function refuse(insn: DecodedInsn, message: string): Refusal {
  return { code: "non-monotone-back-edge", offset: insn.offset, bytesHex: insn.bytesHex, message };
}

function stepOf(insn: DecodedInsn, state: FlowState, reg: string, arch: ArchDescriptor): Step | null {
  const regIdx = archGprIndex(arch, reg);
  if (regIdx < 0) {
    return null;
  }
  const value = state.regs[regIdx] as RegVal;
  const isWide = insn.opWidth === 64 || (insn.opWidth === 32 && isInt(value) && value.hi <= 0x7fffffff);
  if (!isWide) {
    return null;
  }
  const imm = insn.immediate;
  if (arch.id === "linux-aarch64") {
    if (insn.operandModifier || insn.srcReg2 !== null || insn.memAccess.length > 0) {
      return null;
    }
    if (
      insn.dstReg === null ||
      insn.srcReg === null ||
      archGprIndex(arch, insn.dstReg) !== regIdx ||
      archGprIndex(arch, insn.srcReg) !== regIdx
    ) {
      return null;
    }
    if ((insn.opName === "add" || insn.opName === "adds") && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
      return { delta: imm, index: 0 };
    }
    if ((insn.opName === "sub" || insn.opName === "subs") && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
      return { delta: -imm, index: 0 };
    }
    return null;
  }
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

/**
 * Tries to certify all back edges of one loop header jointly with one common induction
 * register `reg`. Every write to `reg` across the union of the header's loop bodies must
 * move `reg` by a nonzero constant step in the same direction without wrap or underflow,
 * and every back edge must have a single dominating update and a bounded value.
 */
function certifyHeaderWith(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  headerLoops: readonly NaturalLoop[],
  unionBody: readonly number[],
  reg: string,
  callTargets: ReadonlyMap<number, CallTarget> | null,
  arch: ArchDescriptor,
): Refusal | null {
  let commonSign = 0;
  const regIdx = archGprIndex(arch, reg);

  // Every write to `reg` anywhere in the union body must be a constant step in the same
  // direction with no wrap or underflow, so multiple back edges cannot oscillate or reset
  // the induction register.
  for (const index of unionBody) {
    const insn = insns[index] as DecodedInsn;
    let writesReg = false;
    for (const written of insnWrites(insn, callTargets)) {
      if (written === reg) {
        writesReg = true;
        break;
      }
    }
    if (!writesReg) {
      continue;
    }
    const step = stepOf(insn, states[index] as FlowState, reg, arch);
    if (step === null) {
      return refuse(insn, "the counter update is not inc, dec, add, sub, or lea with a nonzero constant step");
    }
    const sign = step.delta > 0 ? 1 : -1;
    if (commonSign === 0) {
      commonSign = sign;
    } else if (commonSign !== sign) {
      return refuse(insn, "the counter moves in opposite directions across loop paths, so it can oscillate");
    }
    const before = states[index] as FlowState;
    const beforeValue = before.regs[regIdx] as RegVal;
    if (!isInt(beforeValue)) {
      return refuse(insn, "the counter has no bounded value at its update, so a wrap cannot be ruled out");
    }
    if (step.delta > 0 && beforeValue.hi + step.delta > MAX_TRACKED) {
      return refuse(insn, "the counter can wrap at its update");
    }
    if (step.delta < 0 && beforeValue.lo + step.delta < 0) {
      return refuse(insn, "the counter can underflow at its update");
    }
  }

  if (commonSign === 0) {
    const firstBack = insns[(headerLoops[0] as NaturalLoop).back] as DecodedInsn;
    return refuse(firstBack, "the loop body does not update the counter");
  }

  // Every back edge of the header must be dominated by its single counter update in its
  // natural loop body and carry a bounded value on the back-edge branch.
  for (const loop of headerLoops) {
    let updateIndex = -1;
    let bodyWrites = 0;
    for (const index of loop.body) {
      const insn = insns[index] as DecodedInsn;
      for (const written of insnWrites(insn, callTargets)) {
        if (written === reg) {
          bodyWrites += 1;
          updateIndex = index;
        }
      }
    }
    const backInsn = insns[loop.back] as DecodedInsn;
    if (bodyWrites !== 1 || updateIndex < 0) {
      return refuse(backInsn, "the loop body does not write the counter exactly once on this back edge");
    }
    const updateInsn = insns[updateIndex] as DecodedInsn;
    if (!dominates(cfg, updateIndex, loop.back)) {
      return refuse(updateInsn, "a path reaches the back edge without the counter update");
    }

    const applied = applyInsn(states[loop.back] as FlowState, backInsn, profile, callTargets);
    if (applied.ok === false) {
      const problem = applied.violation;
      return { code: problem.code, offset: problem.offset, bytesHex: problem.bytesHex, message: problem.message };
    }
    let backState: FlowState | null = applied.state;
    if (backInsn.opClass === "jcc" && backInsn.condition !== null) {
      const headerOffset = (insns[loop.header] as DecodedInsn).offset;
      const isTakenBack = backInsn.branchTarget === headerOffset;
      backState = refineOnInsnBranch(applied.state, backInsn, isTakenBack, arch);
    }
    const backValue = backState === null ? null : (backState.regs[regIdx] as RegVal);
    if (backValue === null || !isInt(backValue)) {
      return refuse(
        backInsn,
        "the counter has no bounded value on the back edge, so the branch cannot be shown to depend on progress",
      );
    }
    if (commonSign > 0 && backValue.hi > profile.widenCap) {
      return refuse(backInsn, "the counter is not bounded by a guard on the path to the back edge, so the loop need not terminate");
    }
    if (commonSign < 0 && (backValue.lo < 0 || backValue.hi > profile.widenCap)) {
      return refuse(backInsn, "the decreasing counter is not bounded on the back edge, so the loop need not terminate");
    }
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
  // Group natural loops by header so multi-back-edge loops are certified jointly under one
  // common monotone ranking register instead of allowing opposing updates per back edge.
  const headers: number[] = [];
  const byHeader = new Map<number, NaturalLoop[]>();
  for (const loop of cfg.loops) {
    let list = byHeader.get(loop.header);
    if (list === undefined) {
      list = [];
      byHeader.set(loop.header, list);
      headers.push(loop.header);
    }
    list.push(loop);
  }

  for (const header of headers) {
    const headerLoops = byHeader.get(header) as NaturalLoop[];
    const unionBody: number[] = [];
    for (const loop of headerLoops) {
      for (const index of loop.body) {
        if (unionBody.indexOf(index) < 0) {
          unionBody.push(index);
        }
      }
    }

    if (callTargets !== null) {
      for (const index of unionBody) {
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

    const arch = archById(profile.target) ?? DEFAULT_ARCH;
    const firstLoop = headerLoops[0] as NaturalLoop;
    const backInsn = insns[firstLoop.back] as DecodedInsn;
    const candidates: string[] = [];
    // Every register in `arch.loopRankRegs` may rank a loop except the stack pointer, which
    // the domain tracks through frame adjustments. A candidate must be written exactly once
    // in each back edge's natural loop body so every iteration on every back edge advances
    // it monotonically.
    for (const name of arch.loopRankRegs) {
      if (name === profile.stackReg) {
        continue;
      }
      let fitsAll = true;
      for (const loop of headerLoops) {
        let count = 0;
        for (const index of loop.body) {
          const insn = insns[index] as DecodedInsn;
          for (const written of insnWrites(insn, callTargets)) {
            if (written === name) {
              count += 1;
            }
          }
        }
        if (count !== 1) {
          fitsAll = false;
          break;
        }
      }
      if (fitsAll) {
        candidates.push(name);
      }
    }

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
      const refusal = certifyHeaderWith(
        insns,
        cfg,
        states,
        profile,
        headerLoops,
        unionBody,
        candidate,
        callTargets,
        arch,
      );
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
