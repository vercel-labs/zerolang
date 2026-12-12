/**
 * Structural and control-flow verification for one leaf.
 *
 * Every rule here is a proof obligation over the control-flow graph, not a scan over
 * instruction order. If a fact cannot be established on every path that reaches a
 * point, the leaf is rejected: no warnings, no partial acceptance, no "probably fine".
 *
 * The v1 memory rule has exactly two shapes:
 *   - the input buffer, read as `[rdi + disp]` only when a dominating guard proves
 *     `len >= disp + width` and `rdi` still holds the entry pointer, or read as
 *     `[rdi + counter]` inside a loop whose guard proves `counter < len` and whose
 *     header is guarded by `len > 0`;
 *   - the leaf's own stack frame below `rsp`, never read-modify-write at the return
 *     slot.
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
  updateIndex: number;
  bottomTested: boolean;
  boundedByLength: boolean;
  increasing: boolean;
};

type LoopResult = { ok: true; proof: LoopProof } | { ok: false; reason: string };

type FlagFact = {
  kind: "lenCmp" | "lenTest" | "counterCmp" | "lenVsCounter" | "other";
  imm: number;
  reg: string | null;
};

type FlowState = {
  rdiOriginal: boolean;
  rsiOriginal: boolean;
  minLen: number;
  stack: string[];
  flags: FlagFact | null;
};

/** Instructions that write the arithmetic flags, which invalidates an earlier guard. */
function writesFlags(insn: DecodedInsn): boolean {
  if (insn.opName === "cmp" || insn.opName === "test") {
    return true;
  }
  return (
    insn.opClass === "alu" ||
    insn.opClass === "incdec" ||
    insn.opClass === "shift" ||
    insn.opClass === "imul" ||
    insn.opClass === "unary"
  );
}

function sameFlags(a: FlagFact | null, b: FlagFact | null): boolean {
  if (a === null || b === null) {
    return a === b;
  }
  return a.kind === b.kind && a.imm === b.imm && a.reg === b.reg;
}

/** The facts the flags establish at a branch, if the flags still describe a guard. */
function flagFactOf(insn: DecodedInsn): FlagFact | null {
  const dst = regOf(insn, "dst");
  const src = regOf(insn, "src");
  if (insn.opName === "cmp" && insn.memAccess.length === 0) {
    if (dst === "rsi" && insn.immediate !== null) {
      return { kind: "lenCmp", imm: insn.immediate, reg: null };
    }
    if (dst !== null && dst !== "rsi" && insn.immediate !== null) {
      return { kind: "counterCmp", imm: insn.immediate, reg: dst };
    }
    if (src === "rsi" && dst !== null && insn.immediate === null) {
      return { kind: "counterCmp", imm: 0, reg: dst };
    }
    if (dst === "rsi" && src !== null && insn.immediate === null) {
      return { kind: "lenVsCounter", imm: 0, reg: src };
    }
    return { kind: "other", imm: 0, reg: null };
  }
  if (insn.opName === "test" && insn.immediate === null && dst === "rsi" && src === "rsi") {
    return { kind: "lenTest", imm: 0, reg: null };
  }
  return { kind: "other", imm: 0, reg: null };
}

type FlowResult = { ok: true; states: (FlowState | null)[] } | { ok: false; violation: Violation };

type Transition = { ok: true; state: FlowState } | { ok: false; violation: Violation };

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

function regOf(insn: DecodedInsn, which: "dst" | "src"): string | null {
  const name = which === "dst" ? insn.dstReg : insn.srcReg;
  return name === null ? null : normalizeReg(name);
}

/** The nearest compare or test before `index`, without crossing a branch. */
function guardBefore(insns: readonly DecodedInsn[], index: number): number {
  for (let i = index - 1; i >= 0; i--) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opName === "cmp" || insn.opName === "test") {
      return i;
    }
    if (insn.branchTarget !== null || insn.terminates) {
      return -1;
    }
  }
  return -1;
}

type Update = { increasing: boolean };

/**
 * Reads one update as strictly monotone. Only `inc`, `dec`, and `add`/`sub` with a
 * nonzero immediate move a counter forward; `or`, `and`, and `xor` can saturate and
 * are not progress.
 */
function updateOf(insn: DecodedInsn): Update | null {
  if (insn.opName === "inc") {
    return { increasing: true };
  }
  if (insn.opName === "dec") {
    return { increasing: false };
  }
  if (insn.opName === "add" && insn.immediate !== null && insn.immediate !== 0) {
    return { increasing: insn.immediate > 0 };
  }
  if (insn.opName === "sub" && insn.immediate !== null && insn.immediate !== 0) {
    return { increasing: insn.immediate < 0 };
  }
  return null;
}

/** True when the nearest write to `reg` before the header sets it to zero. */
function initializedToZero(insns: readonly DecodedInsn[], headerIndex: number, reg: string): boolean {
  for (let i = headerIndex - 1; i >= 0; i--) {
    const insn = insns[i] as DecodedInsn;
    let writes = false;
    for (const written of insn.writesRegs) {
      if (normalizeReg(written) === reg) {
        writes = true;
      }
    }
    if (!writes) {
      continue;
    }
    if (insn.opName === "mov" && insn.immediate === 0 && insn.memAccess.length === 0) {
      return true;
    }
    if (
      (insn.opName === "xor" || insn.opName === "sub") &&
      insn.immediate === null &&
      regOf(insn, "dst") === reg &&
      regOf(insn, "src") === reg
    ) {
      return true;
    }
    return false;
  }
  return false;
}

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
  }
  return false;
}

function hasZeroLengthGuardBefore(
  insns: readonly DecodedInsn[],
  headerIndex: number,
  loopEndOffset: number,
): boolean {
  for (let i = 0; i < headerIndex; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opName !== "cmp" && insn.opName !== "test") {
      continue;
    }
    const touchesLength = regOf(insn, "dst") === "rsi" || regOf(insn, "src") === "rsi";
    if (!touchesLength) {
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

/** How many instructions in the loop body write `reg`. */
function writesInRegion(insns: readonly DecodedInsn[], from: number, to: number, reg: string): number {
  let count = 0;
  for (let i = from; i <= to; i++) {
    const insn = insns[i] as DecodedInsn;
    for (const written of insn.writesRegs) {
      if (normalizeReg(written) === reg) {
        count += 1;
      }
    }
  }
  return count;
}

/** True when a path from the header reaches the back edge without the update. */
function bypasses(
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
 * Proves one loop. The counter must be updated once per iteration by a strictly
 * monotone step that the back edge cannot bypass, and the guard must compare it
 * against the input length or a constant and leave the loop.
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

  const updates = new Map<string, { index: number; increasing: boolean }>();
  for (let i = headerIndex; i <= backIndex; i++) {
    const insn = insns[i] as DecodedInsn;
    const update = updateOf(insn);
    if (update === null) {
      continue;
    }
    for (const reg of insn.writesRegs) {
      const normalized = normalizeReg(reg);
      if (updates.has(normalized) === false) {
        updates.set(normalized, { index: i, increasing: update.increasing });
      } else {
        updates.set(normalized, { index: -1, increasing: false });
      }
    }
  }

  const bottomTested = back.opClass === "jcc" && back.branchTarget === headerOffset;
  const candidates: string[] = [];
  updates.forEach((update, reg) => {
    if (update.index >= 0) {
      candidates.push(reg);
    }
  });

  for (const reg of candidates) {
    const update = updates.get(reg) as { index: number; increasing: boolean };
    if (bypasses(insns, indexOf, headerIndex, update.index, backIndex)) {
      continue;
    }
    // A reset, reload, or any other write to the counter in the body voids progress.
    if (writesInRegion(insns, headerIndex, backIndex, reg) !== 1) {
      continue;
    }

    let guardIndex = -1;
    let exitIndex = -1;

    if (bottomTested) {
      guardIndex = guardBefore(insns, backIndex);
      if (guardIndex < 0) {
        continue;
      }
      const backGuard = insns[guardIndex] as DecodedInsn;
      const comparesCounter =
        regOf(backGuard, "dst") === reg || regOf(backGuard, "src") === reg;
      if (!comparesCounter) {
        continue;
      }
      if (update.index > guardIndex) {
        continue;
      }
      if (!exitsToReturn(insns, indexOf, backIndex + 1, headerIndex)) {
        continue;
      }
      exitIndex = backIndex;
    } else {
      for (let i = headerIndex; i <= backIndex; i++) {
        const insn = insns[i] as DecodedInsn;
        if (insn.opName !== "cmp" && insn.opName !== "test") {
          continue;
        }
        const touches = regOf(insn, "dst") === reg || regOf(insn, "src") === reg;
        if (!touches) {
          continue;
        }
        const bounded =
          regOf(insn, "dst") === "rsi" || regOf(insn, "src") === "rsi" || insn.immediate !== null;
        if (!bounded) {
          continue;
        }
        let candidateExit = -1;
        for (let j = i + 1; j <= backIndex; j++) {
          const next = insns[j] as DecodedInsn;
          if (next.opName === "cmp" || next.opName === "test") {
            break;
          }
          if (next.opClass === "jcc") {
            const target = next.branchTarget;
            if (target !== null && target > back.offset) {
              candidateExit = j;
            }
            break;
          }
          if (next.terminates) {
            break;
          }
        }
        if (candidateExit >= 0) {
          guardIndex = i;
          exitIndex = candidateExit;
          break;
        }
      }
      if (guardIndex < 0 || exitIndex < 0) {
        continue;
      }
      if (update.index < exitIndex) {
        continue;
      }
      if (!hasZeroLengthGuardBefore(insns, headerIndex, back.offset)) {
        continue;
      }
    }

    const guard = insns[guardIndex] as DecodedInsn;
    const boundedByLength = regOf(guard, "dst") === "rsi" || regOf(guard, "src") === "rsi";
    if (boundedByLength) {
      if (!update.increasing) {
        continue;
      }
      if (!initializedToZero(insns, headerIndex, reg)) {
        continue;
      }
    } else if (guard.immediate === null) {
      continue;
    }

    return {
      ok: true,
      proof: {
        headerIndex,
        backIndex,
        progressReg: reg,
        guardIndex,
        updateIndex: update.index,
        bottomTested,
        boundedByLength,
        increasing: update.increasing,
      },
    };
  }

  return {
    ok: false,
    reason:
      "loop has no provable check-and-progress shape: a counter must be updated once per iteration by inc, dec, add, or sub with a nonzero step that the back edge cannot bypass, compared against the input length or a constant, with an exit",
  };
}

function copyState(state: FlowState): FlowState {
  return {
    rdiOriginal: state.rdiOriginal,
    rsiOriginal: state.rsiOriginal,
    minLen: state.minLen,
    stack: state.stack.slice(),
    flags: state.flags,
  };
}

function sameStack(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/** Merges two paths: a fact holds only if it holds on both, and stacks must agree. */
function mergeState(a: FlowState, b: FlowState): FlowState | null {
  if (!sameStack(a.stack, b.stack)) {
    return null;
  }
  return {
    rdiOriginal: a.rdiOriginal && b.rdiOriginal,
    rsiOriginal: a.rsiOriginal && b.rsiOriginal,
    minLen: a.minLen < b.minLen ? a.minLen : b.minLen,
    stack: a.stack.slice(),
    flags: sameFlags(a.flags, b.flags) ? a.flags : null,
  };
}

function applyInsn(state: FlowState, insn: DecodedInsn, profile: LeafProfile): Transition {
  const next = copyState(state);

  if (insn.opClass === "push") {
    next.stack.push(normalizeReg(insn.readsRegs[0] as string));
  }

  if (insn.opClass === "pop") {
    const reg = normalizeReg(insn.writesRegs[0] as string);
    const top = next.stack.length > 0 ? (next.stack[next.stack.length - 1] as string) : "";
    if (top !== reg) {
      return {
        ok: false,
        violation: violation(
          "stack-imbalance",
          insn,
          "stack discipline",
          "pop " + reg + " does not restore the register saved by the matching push",
        ),
      };
    }
    next.stack.pop();
  }

  for (const written of insn.writesRegs) {
    const reg = normalizeReg(written);
    if (reg === profile.stackReg && insn.opClass !== "push" && insn.opClass !== "pop") {
      return {
        ok: false,
        violation: violation(
          "stack-imbalance",
          insn,
          "stack pointer",
          "rsp may only change through push and pop in a v1 leaf",
        ),
      };
    }
    if (reg === profile.inputPointerReg) {
      next.rdiOriginal = false;
    }
    if (reg === profile.inputLengthReg) {
      next.rsiOriginal = false;
      next.minLen = 0;
    }
    if (isCalleeSaved(reg, profile)) {
      const saved = insn.opClass === "pop" || next.stack.indexOf(reg) >= 0;
      if (!saved) {
        return {
          ok: false,
          violation: violation(
            "stack-imbalance",
            insn,
            "callee-saved registers",
            reg + " is written before it is saved",
          ),
        };
      }
    }
  }

  if (insn.opName === "cmp" || insn.opName === "test") {
    next.flags = flagFactOf(insn);
  } else if (writesFlags(insn)) {
    next.flags = null;
  }

  if (insn.opClass === "ret" && next.stack.length !== 0) {
    return {
      ok: false,
      violation: violation(
        "stack-imbalance",
        insn,
        "stack balance at return",
        String(next.stack.length) + " saved register(s) are still on the stack at this return",
      ),
    };
  }

  return { ok: true, state: next };
}

type Bounds = { branch: number; fallthrough: number };

/**
 * The input-length facts each edge out of a conditional branch establishes. The facts
 * come from the flags the branch actually reads, carried along the control-flow graph,
 * so a clobbered comparison or a guard the path skipped establishes nothing.
 */
function edgeBounds(
  flags: FlagFact | null,
  cc: string | null,
  nonNegative: Set<string>,
): Bounds {
  const bounds: Bounds = { branch: 0, fallthrough: 0 };
  if (flags === null || cc === null) {
    return bounds;
  }

  if (flags.kind === "lenCmp") {
    const imm = flags.imm;
    if (cc === "ae" || cc === "nb" || cc === "nc") {
      bounds.branch = imm;
    } else if (cc === "b" || cc === "c" || cc === "nae") {
      bounds.fallthrough = imm;
    } else if (cc === "a") {
      bounds.branch = imm + 1;
    } else if (cc === "be" || cc === "na") {
      bounds.fallthrough = imm + 1;
    } else if (cc === "e") {
      bounds.branch = imm;
      bounds.fallthrough = imm;
    }
    return bounds;
  }

  if (flags.kind === "lenTest") {
    // test rsi, rsi sets the zero flag; the side not taken on zero has len >= 1.
    if (cc === "e" || cc === "z") {
      bounds.fallthrough = 1;
    } else if (cc === "ne" || cc === "nz") {
      bounds.branch = 1;
    }
    return bounds;
  }

  // `cmp counter, rsi` with a non-negative counter: the below side implies len > 0.
  if (flags.kind === "counterCmp" && flags.reg !== null && nonNegative.has(flags.reg)) {
    if (cc === "b" || cc === "c" || cc === "nae" || cc === "l" || cc === "nge") {
      bounds.branch = 1;
    } else if (cc === "ae" || cc === "nb" || cc === "nc" || cc === "ge" || cc === "nl") {
      bounds.fallthrough = 1;
    }
  }
  return bounds;
}

function analyzeFlow(
  insns: readonly DecodedInsn[],
  indexOf: Map<number, number>,
  nonNegative: Set<string>,
  profile: LeafProfile,
): FlowResult {
  const states: (FlowState | null)[] = [];
  for (let i = 0; i < insns.length; i++) {
    states.push(null);
  }
  if (insns.length === 0) {
    return { ok: true, states };
  }

  const initial: FlowState = {
    rdiOriginal: true,
    rsiOriginal: true,
    minLen: 0,
    stack: [],
    flags: null,
  };
  states[0] = initial;
  const work: number[] = [0];

  const pushState = (index: number, next: FlowState): Violation | null => {
    if (index < 0 || index >= insns.length) {
      return null;
    }
    const existing: FlowState | null = states[index] ?? null;
    if (existing === null) {
      states[index] = next;
      work.push(index);
      return null;
    }
    const merged = mergeState(existing, next);
    if (merged === null) {
      return violation(
        "stack-imbalance",
        insns[index] as DecodedInsn,
        "stack discipline",
        "two paths reach this instruction with different saved-register stacks",
      );
    }
    if (
      merged.rdiOriginal !== existing.rdiOriginal ||
      merged.rsiOriginal !== existing.rsiOriginal ||
      merged.minLen !== existing.minLen ||
      sameFlags(merged.flags, existing.flags) === false
    ) {
      states[index] = merged;
      work.push(index);
    }
    return null;
  };

  let steps = 0;
  const limit = insns.length * 64 + 64;
  while (work.length > 0) {
    steps += 1;
    if (steps > limit) {
      return {
        ok: false,
        violation: violation(
          "non-monotone-back-edge",
          insns[0] as DecodedInsn,
          "control flow",
          "control-flow analysis did not converge, which means a loop changes its stack or input facts on every iteration",
        ),
      };
    }
    const index = work.pop() as number;
    const state: FlowState | null = states[index] ?? null;
    if (state === null) {
      continue;
    }
    const insn = insns[index] as DecodedInsn;
    const applied = applyInsn(state, insn, profile);
    if (applied.ok === false) {
      return { ok: false, violation: applied.violation };
    }
    const out = applied.state;

    if (insn.opClass === "ret") {
      continue;
    }

    if (insn.branchKind === "jcc") {
      const bounds = edgeBounds(out.flags, insn.condition, nonNegative);
      const fall = copyState(out);
      if (bounds.fallthrough > fall.minLen) {
        fall.minLen = bounds.fallthrough;
      }
      const target = copyState(out);
      if (bounds.branch > target.minLen) {
        target.minLen = bounds.branch;
      }
      if (!insn.terminates) {
        const problem = pushState(index + 1, fall);
        if (problem !== null) {
          return { ok: false, violation: problem };
        }
      }
      if (insn.branchTarget !== null) {
        const targetIndex = indexOf.get(insn.branchTarget);
        if (targetIndex !== undefined) {
          const problem = pushState(targetIndex, target);
          if (problem !== null) {
            return { ok: false, violation: problem };
          }
        }
      }
      continue;
    }

    if (insn.opClass === "jmp") {
      if (insn.branchTarget !== null) {
        const targetIndex = indexOf.get(insn.branchTarget);
        if (targetIndex !== undefined) {
          const problem = pushState(targetIndex, out);
          if (problem !== null) {
            return { ok: false, violation: problem };
          }
        }
      }
      continue;
    }

    if (!insn.terminates) {
      const problem = pushState(index + 1, out);
      if (problem !== null) {
        return { ok: false, violation: problem };
      }
    }
  }

  return { ok: true, states };
}

function memoryProblem(
  insn: DecodedInsn,
  index: number,
  state: FlowState | null,
  loops: readonly LoopProof[],
  headerMinLen: Map<number, number>,
  profile: LeafProfile,
): string | null {
  if (state === null) {
    return null;
  }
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
      if (!state.rdiOriginal) {
        return "this read follows a write to rdi, so it is not a read of the input buffer";
      }
      if (access.index === null) {
        if (access.disp < 0) {
          return "a negative displacement reads below the input buffer";
        }
        const needed = access.disp + access.width;
        if (state.minLen < needed) {
          return "this read needs len >= " + String(needed) + ", and no guard on this path proves it";
        }
        continue;
      }
      if (access.scale !== 1 || access.disp !== 0 || access.width !== 1) {
        return "an indexed input read must be one byte at [rdi + counter]";
      }
      const indexReg = normalizeReg(access.index);
      let proven = false;
      for (const loop of loops) {
        if (loop.progressReg !== indexReg || !loop.boundedByLength) {
          continue;
        }
        if (index < loop.headerIndex || index > loop.backIndex) {
          continue;
        }
        if (loop.bottomTested ? index >= loop.updateIndex : index < loop.guardIndex) {
          continue;
        }
        const headerLen = headerMinLen.get(loop.headerIndex) ?? 0;
        if (headerLen < 1) {
          continue;
        }
        proven = true;
      }
      if (!proven) {
        return "indexed input access through " + indexReg + " has no proven bound against the input length";
      }
      continue;
    }

    if (access.base === profile.stackReg) {
      if (access.disp > 0) {
        return "stack access above rsp is outside the leaf's frame";
      }
      if (access.kind !== "read" && access.disp >= 0) {
        return "a write or read-modify-write at [rsp] would change the return address";
      }
      continue;
    }

    if (access.base === profile.inputLengthReg) {
      return "the input length is a value, not an address";
    }
    return "memory access through " + access.base + " is not supported in v1 leaves";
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

  let branches = 0;
  const loops: LoopProof[] = [];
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
        "branch target " + String(target) + " is outside the leaf's " + String(byteLength) + " bytes",
      );
    }
    if (!indexOf.has(target)) {
      return violation(
        "entry-into-interior",
        insn,
        "branch target on an instruction boundary",
        "branch target " + String(target) + " is not an instruction start",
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

  const nonNegative = new Set<string>();
  for (const loop of loops) {
    if (loop.boundedByLength && loop.increasing) {
      nonNegative.add(loop.progressReg);
    }
  }

  const flow = analyzeFlow(insns, indexOf, nonNegative, profile);
  if (flow.ok === false) {
    return flow.violation;
  }
  const states = flow.states;

  for (let i = 0; i < insns.length; i++) {
    if (states[i] === null) {
      return violation(
        "unreachable-instruction",
        insns[i] as DecodedInsn,
        "reachability",
        "this instruction cannot be reached from the entry, so its access is neither verified nor needed",
      );
    }
  }

  for (const loop of loops) {
    if (!loop.bottomTested) {
      continue;
    }
    const backState: FlowState | null = states[loop.backIndex] ?? null;
    const flags = backState === null ? null : backState.flags;
    const describesCounter =
      flags !== null &&
      ((flags.kind === "counterCmp" || flags.kind === "lenVsCounter") && flags.reg === loop.progressReg);
    if (!describesCounter) {
      return violation(
        "non-monotone-back-edge",
        insns[loop.backIndex] as DecodedInsn,
        "bounded loop",
        "the comparison that reaches this back edge does not compare the counter that the loop advances, so the branch cannot be shown to depend on progress",
      );
    }
  }

  const headerMinLen = new Map<number, number>();
  for (const loop of loops) {
    const state: FlowState | null = states[loop.headerIndex] ?? null;
    headerMinLen.set(loop.headerIndex, state === null ? 0 : state.minLen);
  }

  let maxStack = 0;
  const calleeSavedUsed = new Set<string>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const state: FlowState | null = states[i] ?? null;
    if (state !== null && state.stack.length > maxStack) {
      maxStack = state.stack.length;
    }
    for (const written of insn.writesRegs) {
      const reg = normalizeReg(written);
      if (isCalleeSaved(reg, profile)) {
        calleeSavedUsed.add(reg);
      }
    }
    if (insn.memAccess.length > 0) {
      const problem = memoryProblem(insn, i, state, loops, headerMinLen, profile);
      if (problem !== null) {
        return violation("illegal-memory-access", insn, "memory access", problem);
      }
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
    stackBytes: maxStack * 8,
    calleeSavedUsed: Array.from(calleeSavedUsed).sort(),
    branches,
  };
  return { ok: true, facts };
}
