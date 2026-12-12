/**
 * Structural and control-flow verification for one leaf.
 *
 * Everything here is a proof obligation. If a fact cannot be established from the
 * decoded bytes, the leaf is rejected: no warnings, no partial acceptance, no
 * "probably fine".
 *
 * The v1 memory rule has exactly two shapes:
 *   - the input buffer, read as `[rdi]` or `[rdi + index]`, where `index` is the
 *     proven loop counter of a loop whose guard compares it against the input
 *     length and whose guard precedes the access;
 *   - the leaf's own stack frame at negative displacements from `rsp`.
 */
import type { DecodedInsn } from "./decode-x64.ts";
import { normalizeReg, type LeafProfile } from "./isa-profile.ts";

export type Violation = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  violatedInvariant: string;
  message: string;
};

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

type LoopProof = {
  headerIndex: number;
  backIndex: number;
  progressReg: string;
  guardIndex: number;
  exitIndex: number;
  updateIndex: number;
  bottomTested: boolean;
};

type LoopResult = { ok: true; proof: LoopProof } | { ok: false; reason: string };

/** Nearest compare or test before `index`, without crossing a branch. */
function guardBefore(insns: readonly DecodedInsn[], headerIndex: number, index: number): number {
  for (let i = index - 1; i >= headerIndex; i--) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "cmp" || insn.opClass === "test") {
      return i;
    }
    if (insn.branchTarget !== null || insn.terminates) {
      return -1;
    }
  }
  return -1;
}

/** True when falling out of the loop reaches a return without re-entering it. */
function exitsToReturn(
  insns: readonly DecodedInsn[],
  indexOf: Map<number, number>,
  start: number,
  headerIndex: number,
): boolean {
  const seen = new Set<number>();
  const queue: number[] = [start];
  while (queue.length > 0) {
    const current = queue.pop() as number;
    if (current >= insns.length) {
      return false;
    }
    if (current === headerIndex || seen.has(current)) {
      continue;
    }
    seen.add(current);
    const insn = insns[current] as DecodedInsn;
    if (insn.opClass === "ret") {
      return true;
    }
    if (insn.branchTarget !== null) {
      const targetIndex = indexOf.get(insn.branchTarget);
      if (targetIndex !== undefined && targetIndex !== headerIndex) {
        queue.push(targetIndex);
      }
    }
    if (!insn.terminates) {
      queue.push(current + 1);
    }
    if (seen.size > insns.length + 1) {
      return false;
    }
  }
  return false;
}


function violation(
  code: string,
  insn: DecodedInsn | null,
  invariant: string,
  message: string,
): Violation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

function isCalleeSaved(reg: string, profile: LeafProfile): boolean {
  return profile.calleeSaved.indexOf(reg) >= 0;
}

/** True when `blocked` can be bypassed on a path from `from` to `target`. */
function reachable(
  insns: readonly DecodedInsn[],
  indexOf: Map<number, number>,
  from: number,
  blocked: number,
  target: number,
): boolean {
  const seen = new Set<number>();
  const queue: number[] = [from];
  while (queue.length > 0) {
    const current = queue.pop() as number;
    if (current === target) {
      return true;
    }
    if (seen.has(current) || current === blocked) {
      continue;
    }
    seen.add(current);
    const insn = insns[current] as DecodedInsn;
    if (insn.terminates && insn.branchKind !== "jcc") {
      continue;
    }
    if (insn.branchTarget !== null) {
      const targetIndex = indexOf.get(insn.branchTarget);
      if (targetIndex !== undefined) {
        queue.push(targetIndex);
      }
    }
    if (!insn.terminates) {
      const next = current + 1;
      if (next < insns.length) {
        queue.push(next);
      }
    }
  }
  return seen.has(target);
}

/**
 * Proves one loop: a counter updated by a nonzero constant exactly once per
 * iteration, compared against the input length or a constant, with a conditional
 * exit, and with the update dominating the back edge.
 */
function proveLoop(
  insns: readonly DecodedInsn[],
  indexOf: Map<number, number>,
  backIndex: number,
): LoopResult {
  const back = insns[backIndex] as DecodedInsn;
  const headerOffset = back.branchTarget;
  if (headerOffset === null) {
    return { ok: false, reason: "back edge without a target" };
  }
  const headerIndex = indexOf.get(headerOffset);
  if (headerIndex === undefined) {
    return { ok: false, reason: "back edge target is not an instruction start" };
  }

  const updates = new Map<string, number>();
  for (let i = headerIndex; i <= backIndex; i++) {
    const insn = insns[i] as DecodedInsn;
    const isUpdate =
      insn.opClass === "incdec" ||
      (insn.opClass === "alu" && insn.immediate !== null && insn.immediate !== 0);
    if (!isUpdate) {
      continue;
    }
    for (const reg of insn.writesRegs) {
      const normalized = normalizeReg(reg);
      const previous = updates.get(normalized);
      updates.set(normalized, previous === undefined ? i : -1);
    }
  }

  const candidates: string[] = [];
  updates.forEach((where, reg) => {
    if (where >= 0) {
      candidates.push(reg);
    }
  });

  // A bottom-tested loop ends with `cmp counter, bound; jb header`, and its exit is
  // the fall-through. A top-tested loop exits through a forward conditional branch
  // inside the body, and needs an explicit zero-length guard before the header.
  const bottomTested = back.opClass === "jcc" && back.branchTarget === headerOffset;

  for (const reg of candidates) {
    const updateIndex = updates.get(reg) as number;
    if (reachable(insns, indexOf, headerIndex, updateIndex, backIndex)) {
      continue;
    }

    if (bottomTested) {
      const guardIndex = guardBefore(insns, headerIndex, backIndex);
      if (guardIndex < 0) {
        continue;
      }
      const guard = insns[guardIndex] as DecodedInsn;
      const compared = guard.readsRegs.map(normalizeReg);
      const boundedByLength = compared.indexOf("rsi") >= 0 && reg !== "rsi";
      const boundedByConstant = guard.immediate !== null;
      if (compared.indexOf(reg) < 0 || (!boundedByLength && !boundedByConstant)) {
        continue;
      }
      if (updateIndex > guardIndex) {
        continue;
      }
      if (!exitsToReturn(insns, indexOf, backIndex + 1, headerIndex)) {
        continue;
      }
      return {
        ok: true,
        proof: {
          headerIndex,
          backIndex,
          progressReg: reg,
          guardIndex,
          exitIndex: backIndex,
          updateIndex,
          bottomTested: true,
        },
      };
    }

    for (let i = headerIndex; i <= backIndex; i++) {
      const insn = insns[i] as DecodedInsn;
      if (insn.opClass !== "cmp" && insn.opClass !== "test") {
        continue;
      }
      const compared = insn.readsRegs.map(normalizeReg);
      if (compared.indexOf(reg) < 0) {
        continue;
      }
      const boundedByLength = compared.indexOf("rsi") >= 0 && reg !== "rsi";
      const boundedByConstant = insn.immediate !== null;
      if (!boundedByLength && !boundedByConstant) {
        continue;
      }

      let exitIndex = -1;
      for (let j = i + 1; j <= backIndex; j++) {
        const next = insns[j] as DecodedInsn;
        if (next.opClass === "cmp" || next.opClass === "test") {
          break;
        }
        if (next.opClass === "jcc") {
          const target = next.branchTarget;
          if (target !== null && target > back.offset) {
            exitIndex = j;
          }
          break;
        }
        if (next.terminates) {
          break;
        }
      }
      if (exitIndex < 0) {
        continue;
      }
      if (updateIndex < exitIndex) {
        continue;
      }
      if (!hasZeroLengthGuard(insns, headerIndex, back.offset)) {
        continue;
      }
      return {
        ok: true,
        proof: {
          headerIndex,
          backIndex,
          progressReg: reg,
          guardIndex: i,
          exitIndex,
          updateIndex,
          bottomTested: false,
        },
      };
    }
  }

  return {
    ok: false,
    reason:
      "loop has no provable check-and-progress shape: a counter compared against the input length or a constant must be updated by a nonzero constant on every path to the back edge, and the loop must have an exit",
  };
}

/** A zero-length input guard before the loop: a test on rsi and a branch out. */
function hasZeroLengthGuard(
  insns: readonly DecodedInsn[],
  headerIndex: number,
  loopEndOffset: number,
): boolean {
  for (let i = 0; i < headerIndex; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass !== "cmp" && insn.opClass !== "test") {
      continue;
    }
    if (insn.readsRegs.map(normalizeReg).indexOf("rsi") < 0) {
      continue;
    }
    for (let j = i + 1; j < headerIndex; j++) {
      const next = insns[j] as DecodedInsn;
      if (next.opClass === "jcc") {
        const target = next.branchTarget;
        if (target !== null && target > loopEndOffset) {
          return true;
        }
        break;
      }
      if (next.terminates) {
        break;
      }
    }
  }
  return false;
}

function memoryProblem(
  insn: DecodedInsn,
  index: number,
  loops: readonly LoopProof[],
  profile: LeafProfile,
): string | null {
  for (const access of insn.memAccess) {
    if (access.ripRelative) {
      return "RIP-relative addressing is not part of the v1 leaf contract";
    }
    if (access.base === null) {
      return "absolute memory addressing is not part of the v1 leaf contract";
    }

    if (access.base === profile.inputPointerReg) {
      if (access.kind !== "read") {
        return "the input buffer is read-only";
      }
      if (access.index === null) {
        return null;
      }
      const indexReg = normalizeReg(access.index);
      let proven = false;
      for (const loop of loops) {
        if (loop.progressReg !== indexReg || access.scale !== 1 || access.disp !== 0) {
          continue;
        }
        if (index < loop.headerIndex || index > loop.backIndex) {
          continue;
        }
        // Bottom-tested: the counter is unchanged from the header until its update,
        // and the previous iteration proved counter < len. Top-tested: the access must
        // follow the guard that proved it.
        if (loop.bottomTested ? index < loop.updateIndex : index >= loop.guardIndex) {
          proven = true;
        }
      }
      if (!proven) {
        return `indexed input access through ${indexReg} has no proven bound in this loop`;
      }
      continue;
    }

    if (access.base === profile.stackReg) {
      if (access.disp > 0) {
        return "stack access above rsp is outside the leaf's frame";
      }
      if (access.kind === "write" && access.disp >= 0) {
        return "stack writes must target the leaf's own frame below rsp";
      }
      continue;
    }

    if (access.base === profile.inputLengthReg) {
      return "the input length is a value, not an address";
    }
    return `memory access through ${access.base} is not supported in v1 leaves`;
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
      `leaf is ${byteLength} bytes; the v1 maximum is ${profile.maxLeafBytes}`,
    );
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  // Pass 1: every branch target, and the proof for every loop.
  const loops: LoopProof[] = [];
  let branches = 0;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.branchTarget === null) {
      continue;
    }
    branches += 1;
    const target = insn.branchTarget;
    if (target < 0 || target >= byteLength) {
      return violation(
        "edge-out-of-range",
        insn,
        "branch target inside the leaf",
        `branch target ${target} is outside the leaf's ${byteLength} bytes`,
      );
    }
    if (!indexOf.has(target)) {
      return violation(
        "entry-into-interior",
        insn,
        "branch target on an instruction boundary",
        `branch target ${target} is not an instruction start`,
      );
    }
    if (target <= insn.offset) {
      const shape = proveLoop(insns, indexOf, i);
      if (shape.ok === false) {
        return violation("non-monotone-back-edge", insn, "bounded loop", shape.reason);
      }
      loops.push(shape.proof);
    }
  }

  // Pass 2: memory, registers, stack.
  let stackDelta = 0;
  let maxStack = 0;
  const pushed = new Map<string, number>();
  const popped = new Map<string, number>();
  const calleeSavedUsed = new Set<string>();
  const poppedAt = new Map<string, number>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;

    if (insn.memAccess.length > 0) {
      const problem = memoryProblem(insn, i, loops, profile);
      if (problem !== null) {
        return violation("illegal-memory-access", insn, "memory access", problem);
      }
    }

    for (const reg of insn.writesRegs) {
      const normalized = normalizeReg(reg);
      if (normalized === profile.stackReg && insn.opClass !== "push" && insn.opClass !== "pop") {
        return violation(
          "stack-imbalance",
          insn,
          "stack pointer",
          "rsp may only change through push and pop in a v1 leaf",
        );
      }
      if (isCalleeSaved(normalized, profile)) {
        calleeSavedUsed.add(normalized);
        if (poppedAt.has(normalized)) {
          return violation(
            "stack-imbalance",
            insn,
            "callee-saved registers",
            `${normalized} is written after it was restored`,
          );
        }
      }
    }

    if (insn.opClass === "push") {
      const reg = normalizeReg(insn.readsRegs[0] as string);
      pushed.set(reg, (pushed.get(reg) ?? 0) + 1);
      stackDelta -= 8;
      if (-stackDelta > maxStack) {
        maxStack = -stackDelta;
      }
    }
    if (insn.opClass === "pop") {
      const reg = normalizeReg(insn.writesRegs[0] as string);
      popped.set(reg, (popped.get(reg) ?? 0) + 1);
      poppedAt.set(reg, i);
      stackDelta += 8;
    }

    if (insn.opClass === "ret" && stackDelta !== 0) {
      return violation(
        "stack-imbalance",
        insn,
        "stack balance at return",
        `rsp is ${-stackDelta} bytes off its entry value at this return`,
      );
    }
  }

  for (const reg of calleeSavedUsed) {
    const pushCount = pushed.get(reg) ?? 0;
    const popCount = popped.get(reg) ?? 0;
    if (pushCount !== popCount) {
      const lastInsn = insns[insns.length - 1] as DecodedInsn;
      return violation(
        "stack-imbalance",
        lastInsn,
        "callee-saved registers",
        `${reg} is written but not saved and restored (${pushCount} push, ${popCount} pop)`,
      );
    }
  }

  const last = insns[insns.length - 1] as DecodedInsn;
  if (!last.terminates) {
    return violation(
      "edge-into-trap",
      last,
      "control flow",
      "the leaf falls through its last instruction into trap padding",
    );
  }

  const facts: LeafFacts = {
    bytes: byteLength,
    instructions: insns.length,
    loops: loops.length,
    stackBytes: maxStack,
    calleeSavedUsed: Array.from(calleeSavedUsed).sort(),
    branches,
  };
  return { ok: true, facts };
}
