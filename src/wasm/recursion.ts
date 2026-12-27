/**
 * Fail-closed WebAssembly bounded linear recursion certification.
 *
 * Unifies call-graph cycle and depth verification across `verify-leaf.ts`.
 * When `recursion` is omitted, ANY cycle fails closed with `call-cycle` and
 * acyclic call depth is checked against `profile.maxCallDepth`.
 *
 * When opt-in `recursion` is declared:
 *   1. Decomposes the reachable call graph (direct `call` + resolved `call_indirect`)
 *      into Tarjan strongly connected components (SCCs) in callee-first order.
 *   2. Every cyclic SCC member must declare a valid integer (`i32` or `i64`)
 *      `measureParam` and share a common `maxDepth` (`1 <= maxDepth <= profile.maxCallDepth`).
 *   3. Composed call depth across the SCC DAG (`max_acyclic_caller_depth + sum(scc.maxDepth)`)
 *      must not exceed `profile.maxCallDepth`. (Per-frame operand stack depth stays enforced
 *      separately at `<= profile.maxStackDepth` in `verify-leaf.ts`.)
 *   4. Linear call-multiplicity bound (first slice): every function inside a cyclic SCC
 *      may execute at most ONE recursive call edge per dynamic path (no recursive calls
 *      inside loops, and no sequential multi-call branching like `fib(n-1) + fib(n-2)`),
 *      failing closed with `recursive-branching-multiplicity`.
 *   5. Strict measure decrease & non-underflow: every recursive `call` / `call_indirect`
 *      edge targeting an SCC member must pass a proven non-negative measure strictly smaller
 *      than the entry measure (`0 <= arg <= M_0 - 1`), failing closed with
 *      `recursion-measure-not-decreasing`.
 *   6. Bounded entry: every exported SCC entry must guard `0 <= M_0 <= maxDepth` before
 *      recursing, and EVERY cross-SCC caller (acyclic OR from a different cyclic SCC)
 *      entering an unguarded cyclic SCC must pass a proven constant `0 <= arg <= maxDepth`,
 *      failing closed with `recursion-entry-unbounded`.
 */
import type { WasmBlockType, WasmDecodedCodeBody, WasmDecodedModule, WasmInsn } from "./decode.ts";
import type { WasmFuncType } from "./types.ts";

export type WasmRecursionSpec = {
  /** 0-based parameter index of the non-negative integer measure (`i32` or `i64`). */
  readonly measureParam: number;
  /** Maximum recursive call nesting depth (`1 <= maxDepth <= profile.maxCallDepth`). */
  readonly maxDepth: number;
};

export type WasmRecursionFailure = {
  readonly code: string;
  readonly message: string;
  readonly funcIndex: number | null;
  readonly offset: number | null;
  readonly bytesHex: string | null;
  readonly invariant: string;
};

export type WasmCertifiedCallGraph = {
  /** Code indices (`fnIdx - importedFuncs`) in callee-first SCC topological order. */
  readonly orderedCodeIndices: number[];
  /** Function indices belonging to each cyclic SCC, keyed by `fnIdx` -> member list. */
  readonly cyclicSccByFunc: Map<number, number[]>;
  /** Maximum composed call depth across all reachable roots. */
  readonly composedMaxDepth: number;
  /** Number of certified cyclic SCCs (`0` when acyclic). */
  readonly cyclicSccCount: number;
};

export type WasmCallGraphCheckResult =
  | { readonly ok: true; readonly graph: WasmCertifiedCallGraph }
  | { readonly ok: false; readonly failure: WasmRecursionFailure };

export type WasmCallGraphCheckInput = {
  readonly roots: number[];
  readonly adjacency: Map<number, number[]>;
  readonly maxCallDepth: number;
  readonly maxLocals?: number;
  readonly maxSlotBytes?: number;
  readonly maxControlDepth?: number;
  readonly importedFuncs: number;
  readonly mod: WasmDecodedModule;
  readonly allFuncTypes: WasmFuncType[];
  readonly exportedFuncs: Set<number>;
  readonly startFunc: number | null;
  /** For `call_indirect`, resolves `(typeIndex, tableIndex)` -> candidate target function indices. */
  readonly resolveIndirectTargets: (typeIndex: number, tableIndex: number) => readonly number[];
  readonly recursion: WasmRecursionSpec | null;
  readonly recursionByFunc: Map<number, WasmRecursionSpec> | null;
  readonly workBudget: { remaining: number } | null;
};

/** Parses CLI `--recursion <paramIdx>:<maxDepth>` cleanly, returning null on invalid syntax. */
export function parseWasmRecursionFlag(raw: string): WasmRecursionSpec | null {
  const colon = raw.indexOf(":");
  if (colon <= 0 || colon !== raw.lastIndexOf(":")) return null;
  const pStr = raw.slice(0, colon);
  const dStr = raw.slice(colon + 1);
  if (!/^[0-9]+$/.test(pStr) || !/^[0-9]+$/.test(dStr)) return null;
  const measureParam = Number(pStr);
  const maxDepth = Number(dStr);
  if (!Number.isSafeInteger(measureParam) || !Number.isSafeInteger(maxDepth)) return null;
  if (measureParam < 0 || measureParam > 255 || maxDepth < 1 || maxDepth > 1024) return null;
  return { measureParam, maxDepth };
}

function specForFunc(
  defaultSpec: WasmRecursionSpec | null,
  byFunc: Map<number, WasmRecursionSpec> | null,
  fnIdx: number,
): WasmRecursionSpec | null {
  if (byFunc !== null) {
    const specific = byFunc.get(fnIdx);
    if (specific !== undefined) return specific;
  }
  return defaultSpec;
}

function failRec(
  code: string,
  message: string,
  funcIndex: number | null,
  insn: WasmInsn | null,
  invariant: string,
): WasmCallGraphCheckResult {
  return {
    ok: false,
    failure: {
      code,
      message,
      funcIndex,
      offset: insn !== null ? insn.offset : null,
      bytesHex: insn !== null ? insn.bytesHex : null,
      invariant,
    },
  };
}

function constOfInsn(insn: WasmInsn): number | null {
  if (insn.opcode === 0x41 && insn.imm.kind === "i32") {
    return insn.imm.value;
  }
  if (insn.opcode === 0x42 && insn.imm.kind === "i64") {
    const hi = insn.imm.hi;
    const lo = insn.imm.lo >>> 0;
    if (hi === 0) return lo;
    if (hi === -1 && lo >= 0x80000000) return lo - 4294967296;
  }
  return null;
}

function blockResultCount(bt: WasmBlockType, modTypes: WasmFuncType[]): number {
  if (bt.kind === "empty") return 0;
  if (bt.kind === "valtype") return 1;
  const ft = modTypes[bt.typeIndex];
  return ft !== undefined ? ft.results.length : 0;
}

function blockParamCount(bt: WasmBlockType, modTypes: WasmFuncType[]): number {
  if (bt.kind === "typeidx") {
    const ft = modTypes[bt.typeIndex];
    return ft !== undefined ? ft.params.length : 0;
  }
  return 0;
}

function isTargetInList(targets: readonly number[], sccSet: Set<number>): boolean {
  for (let i = 0; i < targets.length; i++) {
    if (sccSet.has(targets[i] as number)) return true;
  }
  return false;
}

/**
 * Statically computes the maximum number of recursive calls targeting `sccSet` along any
 * dynamic execution path through `insns`. Properly models `br`, `br_if`, and `br_table`
 * jumps to enclosing `block`/`if` labels (never dropping live branch-out call counts),
 * rejects any recursive call inside a `loop`, and fails closed on > 1 recursive call per path.
 */
function checkLinearMultiplicity(
  fnIdx: number,
  insns: WasmInsn[],
  sccSet: Set<number>,
  allFuncTypes: WasmFuncType[],
  modTypes: WasmFuncType[],
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => readonly number[],
  sccIndirectHitMemo: Map<string, boolean>,
  workBudget: { remaining: number } | null,
): WasmCallGraphCheckResult | null {
  const chargeMultBudget = (units: number, insn: WasmInsn | null): WasmCallGraphCheckResult | null => {
    if (workBudget === null) return null;
    workBudget.remaining -= units;
    if (workBudget.remaining < 0) {
      return failRec(
        "wasm-verify-budget",
        `module verification work budget exceeded during multiplicity analysis of function ${String(fnIdx)}`,
        fnIdx,
        insn,
        "capacity",
      );
    }
    return null;
  };
  type Frame = {
    kind: "func" | "block" | "loop" | "if";
    curCalls: number;
    thenCalls: number;
    thenUnreachable: boolean;
    hasElse: boolean;
    entryUnreachable: boolean;
    unreachable: boolean;
    exitCalls: number;
    hasExitJump: boolean;
    loopDepth: number;
    firstRecInsn: WasmInsn | null;
  };
  const stack: Frame[] = [
    {
      kind: "func",
      curCalls: 0,
      thenCalls: 0,
      thenUnreachable: false,
      hasElse: false,
      entryUnreachable: false,
      unreachable: false,
      exitCalls: 0,
      hasExitJump: false,
      loopDepth: 0,
      firstRecInsn: null,
    },
  ];

  const recordRecCall = (insn: WasmInsn): WasmCallGraphCheckResult | null => {
    const top = stack[stack.length - 1]!;
    if (top.unreachable) return null;
    if (top.loopDepth > 0) {
      return failRec(
        "recursive-branching-multiplicity",
        `function ${String(fnIdx)} performs a recursive call inside a loop; bounded linear recursion permits at most one recursive call per path`,
        fnIdx,
        insn,
        "linear-recursion",
      );
    }
    top.curCalls += 1;
    if (top.firstRecInsn === null) top.firstRecInsn = insn;
    if (top.curCalls > 1) {
      return failRec(
        "recursive-branching-multiplicity",
        `function ${String(fnIdx)} can execute ${String(top.curCalls)} recursive calls on one dynamic path; bounded linear recursion permits at most 1`,
        fnIdx,
        insn,
        "linear-recursion",
      );
    }
    const stackErr = chargeMultBudget(stack.length + 1, insn);
    if (stackErr !== null) return stackErr;
    let total = 0;
    for (let si = 0; si < stack.length; si++) {
      total += stack[si]!.curCalls;
    }
    if (total > 1) {
      return failRec(
        "recursive-branching-multiplicity",
        `function ${String(fnIdx)} can execute ${String(total)} recursive calls on one dynamic path; bounded linear recursion permits at most 1`,
        fnIdx,
        insn,
        "linear-recursion",
      );
    }
    return null;
  };

  const recordJumpToLabel = (depth: number, insn: WasmInsn): WasmCallGraphCheckResult | null => {
    const targetIdx = stack.length - 1 - depth;
    if (targetIdx <= 0 || targetIdx >= stack.length) return null;
    const target = stack[targetIdx]!;
    if (target.kind === "loop") return null;
    const jumpErr = chargeMultBudget(stack.length - targetIdx + 1, insn);
    if (jumpErr !== null) return jumpErr;
    let callsInside = 0;
    for (let si = targetIdx; si < stack.length; si++) {
      callsInside += stack[si]!.curCalls;
    }
    if (!target.hasExitJump || callsInside > target.exitCalls) {
      target.exitCalls = callsInside;
      target.hasExitJump = true;
    }
    if (callsInside > 0 && target.firstRecInsn === null) {
      target.firstRecInsn = insn;
    }
    return null;
  };

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const stepErr = chargeMultBudget(1, insn);
    if (stepErr !== null) return stepErr;
    const top = stack[stack.length - 1]!;
    const op = insn.opcode;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const kind = op === 0x02 ? "block" : op === 0x03 ? "loop" : "if";
      stack.push({
        kind,
        curCalls: 0,
        thenCalls: 0,
        thenUnreachable: false,
        hasElse: false,
        entryUnreachable: top.unreachable,
        unreachable: top.unreachable,
        exitCalls: 0,
        hasExitJump: false,
        loopDepth: top.loopDepth + (kind === "loop" ? 1 : 0),
        firstRecInsn: null,
      });
      continue;
    }
    if (op === 0x05) {
      if (top.kind === "if") {
        top.thenCalls = top.curCalls;
        top.thenUnreachable = top.unreachable;
        top.curCalls = 0;
        top.hasElse = true;
        top.unreachable = top.entryUnreachable;
      }
      continue;
    }
    if (op === 0x0b) {
      if (stack.length <= 1) break;
      const fin = stack.pop()!;
      const parent = stack[stack.length - 1]!;
      let anyLive = false;
      let maxOut = 0;
      if (fin.kind === "if") {
        if (fin.hasElse) {
          if (!fin.thenUnreachable) {
            anyLive = true;
            if (fin.thenCalls > maxOut) maxOut = fin.thenCalls;
          }
          if (!fin.unreachable) {
            anyLive = true;
            if (fin.curCalls > maxOut) maxOut = fin.curCalls;
          }
        } else {
          if (!fin.entryUnreachable) {
            anyLive = true;
          }
          if (!fin.unreachable) {
            anyLive = true;
            if (fin.curCalls > maxOut) maxOut = fin.curCalls;
          }
        }
      } else {
        if (!fin.unreachable) {
          anyLive = true;
          if (fin.curCalls > maxOut) maxOut = fin.curCalls;
        }
      }
      if (fin.hasExitJump) {
        anyLive = true;
        if (fin.exitCalls > maxOut) maxOut = fin.exitCalls;
      }

      if (!anyLive) {
        parent.unreachable = true;
      } else if (!parent.unreachable && maxOut > 0) {
        parent.curCalls += maxOut;
        if (parent.firstRecInsn === null) parent.firstRecInsn = fin.firstRecInsn ?? insn;
        const endStackErr = chargeMultBudget(stack.length + 1, insn);
        if (endStackErr !== null) return endStackErr;
        let total = 0;
        for (let si = 0; si < stack.length; si++) total += stack[si]!.curCalls;
        if (total > 1) {
          return failRec(
            "recursive-branching-multiplicity",
            `function ${String(fnIdx)} can execute ${String(total)} recursive calls on one dynamic path; bounded linear recursion permits at most 1`,
            fnIdx,
            fin.firstRecInsn ?? insn,
            "linear-recursion",
          );
        }
      }
      continue;
    }
    if (top.unreachable) continue;

    if (op === 0x00 || op === 0x0f) {
      top.unreachable = true;
      continue;
    }
    if (op === 0x0c && insn.imm.kind === "u32") {
      const jErr = recordJumpToLabel(insn.imm.value, insn);
      if (jErr !== null) return jErr;
      top.unreachable = true;
      continue;
    }
    if (op === 0x0d && insn.imm.kind === "u32") {
      const jErr = recordJumpToLabel(insn.imm.value, insn);
      if (jErr !== null) return jErr;
      continue;
    }
    if (op === 0x0e && insn.imm.kind === "br_table") {
      const btErr = chargeMultBudget(insn.imm.targets.length + 1, insn);
      if (btErr !== null) return btErr;
      const seenTargets = new Set<number>();
      for (let ti = 0; ti < insn.imm.targets.length; ti++) {
        const d = insn.imm.targets[ti] as number;
        if (seenTargets.has(d)) continue;
        seenTargets.add(d);
        const jErr = recordJumpToLabel(d, insn);
        if (jErr !== null) return jErr;
      }
      if (!seenTargets.has(insn.imm.defaultTarget)) {
        const jErr = recordJumpToLabel(insn.imm.defaultTarget, insn);
        if (jErr !== null) return jErr;
      }
      top.unreachable = true;
      continue;
    }
    if ((op === 0x10 || op === 0x12) && insn.imm.kind === "u32") {
      const calleeFt = allFuncTypes[insn.imm.value];
      const callArity = calleeFt !== undefined ? calleeFt.params.length + calleeFt.results.length : 0;
      const callErr = chargeMultBudget(callArity + 1, insn);
      if (callErr !== null) return callErr;
      if (sccSet.has(insn.imm.value)) {
        const err = recordRecCall(insn);
        if (err !== null) return err;
      }
      if (op === 0x12) {
        top.unreachable = true;
      }
      continue;
    }
    if ((op === 0x11 || op === 0x13) && insn.imm.kind === "call_indirect") {
      const sigFt = modTypes[insn.imm.typeIndex];
      const sigArity = sigFt !== undefined ? sigFt.params.length + sigFt.results.length : 0;
      const sigErr = chargeMultBudget(sigArity + 1, insn);
      if (sigErr !== null) return sigErr;
      const slotKey = String(insn.imm.typeIndex) + ":" + String(insn.imm.tableIndex);
      let hitsScc = sccIndirectHitMemo.get(slotKey);
      if (hitsScc === undefined) {
        const targets = resolveIndirectTargets(insn.imm.typeIndex, insn.imm.tableIndex);
        const expErr = chargeMultBudget(targets.length + 1, insn);
        if (expErr !== null) return expErr;
        hitsScc = isTargetInList(targets, sccSet);
        sccIndirectHitMemo.set(slotKey, hitsScc);
      }
      if (hitsScc) {
        const err = recordRecCall(insn);
        if (err !== null) return err;
      }
      if (op === 0x13) {
        top.unreachable = true;
      }
    }
  }
  return null;
}

/** Abstract value for measure tracking inside a WASM function body. */
type MeasVal =
  | { readonly kind: "top" }
  | { readonly kind: "const"; readonly value: number }
  | {
      /**
       * Bounds a value relative to entry measure `M_0`:
       *   - upper bound: `val <= M_0 + maxDelta` (always `maxDelta <= 0`)
       *   - lower bound: when `minDelta !== null`, `M_0 + minDelta <= val`
       *   - `nonNeg`: `val >= 0` is proven along all reaching paths
       * Exact equality `val === M_0` holds ONLY when `minDelta === 0 && maxDelta === 0`.
       */
      readonly kind: "measure";
      readonly minDelta: number | null;
      readonly maxDelta: number;
      readonly nonNeg: boolean;
    }
  | {
      /** Comparison predicate on entry measure `M_0`: models unsigned AND signed ordering distinctly. */
      readonly kind: "cmp";
      readonly onTrueMin: number | null;
      readonly onTrueMax: number | null;
      readonly onTrueSignedNonNeg: boolean;
      readonly onFalseMin: number | null;
      readonly onFalseMax: number | null;
      readonly onFalseSignedNonNeg: boolean;
    };

const TOP_MEAS: MeasVal = { kind: "top" };

function joinMeas(a: MeasVal, b: MeasVal): MeasVal {
  if (a.kind === "const" && b.kind === "const" && a.value === b.value) return a;
  if (a.kind === "measure" && b.kind === "measure") {
    const minDelta =
      a.minDelta !== null && b.minDelta !== null
        ? (a.minDelta <= b.minDelta ? a.minDelta : b.minDelta)
        : null;
    const maxDelta = a.maxDelta >= b.maxDelta ? a.maxDelta : b.maxDelta;
    return {
      kind: "measure",
      minDelta,
      maxDelta,
      nonNeg: a.nonNeg && b.nonNeg,
    };
  }
  return TOP_MEAS;
}

function joinMeasArrays(a: MeasVal[], b: MeasVal[]): MeasVal[] {
  const len = a.length < b.length ? a.length : b.length;
  const out: MeasVal[] = [];
  for (let i = 0; i < len; i++) {
    out.push(joinMeas(a[i] ?? TOP_MEAS, b[i] ?? TOP_MEAS));
  }
  return out;
}

function sliceStackResults(vstack: MeasVal[], baseHeight: number, resultCount: number): MeasVal[] {
  const out: MeasVal[] = [];
  for (let i = 0; i < resultCount; i++) {
    const idx = vstack.length - resultCount + i;
    if (idx >= baseHeight && idx >= 0 && idx < vstack.length) {
      out.push(vstack[idx]!);
    } else {
      out.push(TOP_MEAS);
    }
  }
  return out;
}

/**
 * Soundly models unsigned AND signed comparisons against entry measure `M_0`.
 *
 * Signed comparisons (`lt_s`, `le_s`, `gt_s`, `ge_s`) NEVER invent a non-negative upper bound
 * unless `curSignedNonNeg` is already proven on the current path (e.g., via an explicit
 * `M_0 >=s 0` guard or an unsigned upper bound `< 2^(w-1)`). Negative signed inputs can never
 * slip past a signed upper-bound check.
 */
function cmpPredicate(
  op: number,
  lhs: MeasVal,
  rhs: MeasVal,
  curSignedNonNeg: boolean,
): MeasVal {
  // Unary eqz: i32.eqz (0x45), i64.eqz (0x50)
  if (op === 0x45 || op === 0x50) {
    if (lhs.kind === "measure" && lhs.minDelta === 0 && lhs.maxDelta === 0) {
      return {
        kind: "cmp",
        onTrueMin: 0,
        onTrueMax: 0,
        onTrueSignedNonNeg: true,
        onFalseMin: 1,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
      };
    }
    return TOP_MEAS;
  }

  let swapped = false;
  let cVal = -1;
  let hasC = false;
  if (
    lhs.kind === "measure" &&
    lhs.minDelta === 0 &&
    lhs.maxDelta === 0 &&
    rhs.kind === "const" &&
    rhs.value >= 0
  ) {
    cVal = rhs.value;
    hasC = true;
  } else if (
    rhs.kind === "measure" &&
    rhs.minDelta === 0 &&
    rhs.maxDelta === 0 &&
    lhs.kind === "const" &&
    lhs.value >= 0
  ) {
    cVal = lhs.value;
    hasC = true;
    swapped = true;
  }
  if (!hasC) return TOP_MEAS;
  const c = cVal;

  if (op === 0x46 || op === 0x51) {
    return {
      kind: "cmp",
      onTrueMin: c,
      onTrueMax: c,
      onTrueSignedNonNeg: c < 0x80000000,
      onFalseMin: c === 0 ? 1 : null,
      onFalseMax: null,
      onFalseSignedNonNeg: curSignedNonNeg,
    };
  }
  if (op === 0x47 || op === 0x52) {
    return {
      kind: "cmp",
      onTrueMin: c === 0 ? 1 : null,
      onTrueMax: null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onFalseMin: c,
      onFalseMax: c,
      onFalseSignedNonNeg: c < 0x80000000,
    };
  }

  // Unsigned comparisons: directly constrain unsigned `M_0` in `[0, 2^w - 1]`
  let uRel: "lt" | "le" | "gt" | "ge" | null = null;
  if (op === 0x49 || op === 0x54) uRel = swapped ? "gt" : "lt";
  else if (op === 0x4b || op === 0x56) uRel = swapped ? "lt" : "gt";
  else if (op === 0x4d || op === 0x58) uRel = swapped ? "ge" : "le";
  else if (op === 0x4f || op === 0x5a) uRel = swapped ? "le" : "ge";

  if (uRel !== null) {
    if (uRel === "lt") {
      const tMax = c > 0 ? c - 1 : -1;
      return {
        kind: "cmp",
        onTrueMin: null,
        onTrueMax: tMax,
        onTrueSignedNonNeg: tMax >= 0 && tMax < 0x80000000,
        onFalseMin: c,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
      };
    }
    if (uRel === "le") {
      return {
        kind: "cmp",
        onTrueMin: null,
        onTrueMax: c,
        onTrueSignedNonNeg: c < 0x80000000,
        onFalseMin: c + 1,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
      };
    }
    if (uRel === "gt") {
      return {
        kind: "cmp",
        onTrueMin: c + 1,
        onTrueMax: null,
        onTrueSignedNonNeg: curSignedNonNeg,
        onFalseMin: null,
        onFalseMax: c,
        onFalseSignedNonNeg: c < 0x80000000,
      };
    }
    const fMax = c > 0 ? c - 1 : -1;
    return {
      kind: "cmp",
      onTrueMin: c,
      onTrueMax: null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onFalseMin: null,
      onFalseMax: fMax,
      onFalseSignedNonNeg: fMax >= 0 && fMax < 0x80000000,
    };
  }

  // Signed comparisons (`lt_s`, `gt_s`, `le_s`, `ge_s`): ONLY when `0 <= c < 2^31`!
  if (c >= 0x80000000) return TOP_MEAS;
  let sRel: "lt" | "le" | "gt" | "ge" | null = null;
  if (op === 0x48 || op === 0x53) sRel = swapped ? "gt" : "lt";
  else if (op === 0x4a || op === 0x55) sRel = swapped ? "lt" : "gt";
  else if (op === 0x4c || op === 0x57) sRel = swapped ? "ge" : "le";
  else if (op === 0x4e || op === 0x59) sRel = swapped ? "le" : "ge";
  if (sRel === null) return TOP_MEAS;

  if (sRel === "lt") {
    return {
      kind: "cmp",
      onTrueMin: null,
      onTrueMax: curSignedNonNeg ? (c > 0 ? c - 1 : -1) : null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onFalseMin: c,
      onFalseMax: null,
      onFalseSignedNonNeg: true,
    };
  }
  if (sRel === "le") {
    return {
      kind: "cmp",
      onTrueMin: null,
      onTrueMax: curSignedNonNeg ? c : null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onFalseMin: c + 1,
      onFalseMax: null,
      onFalseSignedNonNeg: true,
    };
  }
  if (sRel === "gt") {
    return {
      kind: "cmp",
      onTrueMin: c + 1,
      onTrueMax: null,
      onTrueSignedNonNeg: true,
      onFalseMin: null,
      onFalseMax: curSignedNonNeg ? c : null,
      onFalseSignedNonNeg: curSignedNonNeg,
    };
  }
  return {
    kind: "cmp",
    onTrueMin: c,
    onTrueMax: null,
    onTrueSignedNonNeg: true,
    onFalseMin: null,
    onFalseMax: curSignedNonNeg ? (c > 0 ? c - 1 : -1) : null,
    onFalseSignedNonNeg: curSignedNonNeg,
  };
}

/**
 * Pops one abstract value from the current control frame, failing closed to `TOP_MEAS`
 * without ever reading or removing values below `baseHeight`.
 */
function popFrameStack(st: MeasVal[], baseHeight: number): MeasVal {
  return st.length > baseHeight ? st.pop()! : TOP_MEAS;
}

function refineMin(a: number, b: number | null): number {
  return b !== null && b > a ? b : a;
}

function refineMax(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return b < a ? b : a;
}

/**
 * Abstractly verifies strict measure decrease (`0 <= arg <= M_0 - 1`) at every recursive
 * `call` / `call_indirect` site inside `fnIdx`, and (when `requireEntryUpperBound` is true)
 * verifies that `0 <= M_0 <= maxDepth` is guarded along every path reaching a recursive call.
 */
function verifySccMemberMeasure(
  fnIdx: number,
  body: WasmDecodedCodeBody,
  ft: WasmFuncType,
  modTypes: WasmFuncType[],
  spec: WasmRecursionSpec,
  sccSet: Set<number>,
  allFuncTypes: WasmFuncType[],
  specByFunc: Map<number, WasmRecursionSpec>,
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => readonly number[],
  sccIndirectTargetsMemo: Map<string, readonly number[]>,
  requireEntryUpperBound: boolean,
  maxLocals: number,
  maxControlDepth: number,
  workBudget: { remaining: number } | null,
): WasmCallGraphCheckResult | null {
  const numParams = ft.params.length;
  let totalLocals = numParams;
  for (let i = 0; i < body.locals.length; i++) {
    const cnt = body.locals[i]!.count;
    if (cnt < 0 || totalLocals + cnt > maxLocals) {
      return failRec(
        "capacity-overflow",
        `function ${String(fnIdx)} declares more than profile limit of ${String(maxLocals)} locals`,
        fnIdx,
        null,
        "capacity",
      );
    }
    totalLocals += cnt;
  }
  const chargeBudget = (units: number, insn: WasmInsn | null): WasmCallGraphCheckResult | null => {
    if (workBudget === null) return null;
    workBudget.remaining -= units;
    if (workBudget.remaining < 0) {
      return failRec(
        "wasm-verify-budget",
        `module verification work budget exceeded during recursion analysis of function ${String(fnIdx)}`,
        fnIdx,
        insn,
        "capacity",
      );
    }
    return null;
  };
  const initBudgetErr = chargeBudget(totalLocals + body.insns.length + 1, null);
  if (initBudgetErr !== null) return initBudgetErr;

  let measureParamMutated = false;
  for (let i = 0; i < body.insns.length; i++) {
    const ins = body.insns[i]!;
    if ((ins.opcode === 0x21 || ins.opcode === 0x22) && ins.imm.kind === "u32" && ins.imm.value === spec.measureParam) {
      measureParamMutated = true;
      break;
    }
  }

  type CtrlFrame = {
    kind: "func" | "block" | "loop" | "if";
    baseHeight: number;
    resultCount: number;
    entryParams: MeasVal[];
    entryDead: boolean;
    savedLocals: MeasVal[];
    elseMin: number;
    elseMax: number | null;
    elseSignedNonNeg: boolean;
    hasElse: boolean;
    thenLocals: MeasVal[] | null;
    thenResults: MeasVal[] | null;
    thenDead: boolean;
    thenMin: number;
    thenMax: number | null;
    thenSignedNonNeg: boolean;
    dead: boolean;
    hasPost: boolean;
    postMin: number;
    postMax: number | null;
    postSignedNonNeg: boolean;
    postLocals: MeasVal[] | null;
    postResults: MeasVal[] | null;
  };

  const locals: MeasVal[] = [];
  for (let i = 0; i < totalLocals; i++) {
    if (i === spec.measureParam) {
      locals.push({ kind: "measure", minDelta: 0, maxDelta: 0, nonNeg: true });
    } else if (i < numParams) {
      locals.push(TOP_MEAS);
    } else {
      locals.push({ kind: "const", value: 0 });
    }
  }
  const vstack: MeasVal[] = [];
  let curMin = 0;
  let hasCurMax = false;
  let curMaxVal = 0;
  let curSignedNonNeg = false;

  const getCurMax = (): number | null => (hasCurMax ? curMaxVal : null);
  const setCurMax = (m: number | null): void => {
    if (m === null) {
      hasCurMax = false;
      curMaxVal = 0;
    } else {
      hasCurMax = true;
      curMaxVal = m;
    }
  };

  const ctrl: CtrlFrame[] = [
    {
      kind: "func",
      baseHeight: 0,
      resultCount: ft.results.length,
      entryParams: [],
      entryDead: false,
      savedLocals: locals.slice(),
      elseMin: 0,
      elseMax: null,
      elseSignedNonNeg: false,
      hasElse: false,
      thenLocals: null,
      thenResults: null,
      thenDead: false,
      thenMin: 0,
      thenMax: null,
      thenSignedNonNeg: false,
      dead: false,
      hasPost: false,
      postMin: 0,
      postMax: null,
      postSignedNonNeg: false,
      postLocals: null,
      postResults: null,
    },
  ];

  const mergeJumpIntoLabel = (
    depth: number,
    jMin: number,
    jMax: number | null,
    jSignedNonNeg: boolean,
    jLocals: MeasVal[],
    jResults: MeasVal[],
  ): void => {
    const targetIdx = ctrl.length - 1 - depth;
    if (targetIdx <= 0 || targetIdx >= ctrl.length) return;
    const tf = ctrl[targetIdx]!;
    if (tf.kind === "loop") {
      curMin = 0;
      setCurMax(null);
      curSignedNonNeg = false;
      for (let li = 0; li < locals.length; li++) {
        if (li !== spec.measureParam || measureParamMutated) locals[li] = TOP_MEAS;
      }
      return;
    }
    if (!tf.hasPost) {
      tf.hasPost = true;
      tf.postMin = jMin;
      tf.postMax = jMax;
      tf.postSignedNonNeg = jSignedNonNeg;
      tf.postLocals = jLocals.slice();
      tf.postResults = jResults.slice();
    } else {
      tf.postMin = jMin < tf.postMin ? jMin : tf.postMin;
      tf.postMax =
        tf.postMax !== null && jMax !== null ? (jMax > tf.postMax ? jMax : tf.postMax) : null;
      tf.postSignedNonNeg = tf.postSignedNonNeg && jSignedNonNeg;
      tf.postLocals =
        tf.postLocals !== null ? joinMeasArrays(tf.postLocals, jLocals) : jLocals.slice();
      tf.postResults =
        tf.postResults !== null ? joinMeasArrays(tf.postResults, jResults) : jResults.slice();
    }
  };

  const checkRecursiveCallArgs = (
    targetFn: number,
    args: MeasVal[],
    insn: WasmInsn,
  ): WasmCallGraphCheckResult | null => {
    const targetSpec = specByFunc.get(targetFn);
    if (targetSpec === undefined) {
      return failRec(
        "call-cycle",
        `recursive call targets function ${String(targetFn)} without a recursion spec`,
        fnIdx,
        insn,
        "acyclic-calls",
      );
    }
    if (requireEntryUpperBound && (!hasCurMax || curMaxVal < 0 || curMaxVal > spec.maxDepth)) {
      return failRec(
        "recursion-entry-unbounded",
        `exported recursive function ${String(fnIdx)} must guard 0 <= measure parameter ${String(spec.measureParam)} <= ${String(spec.maxDepth)} before recursing`,
        fnIdx,
        insn,
        "bounded-recursion",
      );
    }
    const arg = args[targetSpec.measureParam] ?? TOP_MEAS;
    if (arg.kind !== "measure" || arg.maxDelta > -1 || !arg.nonNeg) {
      return failRec(
        "recursion-measure-not-decreasing",
        `recursive call from function ${String(fnIdx)} to ${String(targetFn)} does not prove 0 <= measure_arg <= entry_measure - 1`,
        fnIdx,
        insn,
        "bounded-recursion",
      );
    }
    return null;
  };

  const insns = body.insns;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const stepErr = chargeBudget(1, insn);
    if (stepErr !== null) return stepErr;
    const op = insn.opcode;
    const top = ctrl[ctrl.length - 1]!;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const bt: WasmBlockType = insn.imm.kind === "blocktype" ? insn.imm.blockType : { kind: "empty" };
      const resCount = blockResultCount(bt, modTypes);
      const paramCount = blockParamCount(bt, modTypes);
      if (paramCount > maxControlDepth || resCount > maxControlDepth) {
        return failRec(
          "stack-depth-exceeded",
          `block signature arity (${String(paramCount)} params, ${String(resCount)} results) exceeds profile cap of ${String(maxControlDepth)} in function ${String(fnIdx)}`,
          fnIdx,
          insn,
          "capacity",
        );
      }
      const snapErr = chargeBudget(paramCount + resCount + locals.length + 1, insn);
      if (snapErr !== null) return snapErr;
      let cond: MeasVal = TOP_MEAS;
      if (op === 0x04) {
        cond = top.dead ? TOP_MEAS : popFrameStack(vstack, top.baseHeight);
      }
      const entryParams: MeasVal[] = [];
      for (let pi = 0; pi < paramCount; pi++) entryParams.push(TOP_MEAS);
      if (!top.dead) {
        for (let pi = paramCount - 1; pi >= 0; pi--) {
          entryParams[pi] = popFrameStack(vstack, top.baseHeight);
        }
      }
      const baseHeight = vstack.length >= top.baseHeight ? vstack.length : top.baseHeight;
      const curMax = getCurMax();
      const nextMin: number =
        op === 0x04 && cond.kind === "cmp" ? refineMin(curMin, cond.onTrueMin) : curMin;
      const nextMax: number | null =
        op === 0x04 && cond.kind === "cmp" ? refineMax(curMax, cond.onTrueMax) : curMax;
      const nextSignedNonNeg: boolean =
        op === 0x04 && cond.kind === "cmp"
          ? curSignedNonNeg || cond.onTrueSignedNonNeg
          : curSignedNonNeg;
      const elseMin: number =
        op === 0x04 && cond.kind === "cmp" ? refineMin(curMin, cond.onFalseMin) : curMin;
      const elseMax: number | null =
        op === 0x04 && cond.kind === "cmp" ? refineMax(curMax, cond.onFalseMax) : curMax;
      const elseSignedNonNeg: boolean =
        op === 0x04 && cond.kind === "cmp"
          ? curSignedNonNeg || cond.onFalseSignedNonNeg
          : curSignedNonNeg;

      if (op === 0x03) {
        for (let li = 0; li < locals.length; li++) {
          if (li !== spec.measureParam || measureParamMutated) locals[li] = TOP_MEAS;
        }
        // Loop-carried parameters may be replaced on any back edge: treat as unknown.
        for (let pi = 0; pi < paramCount; pi++) vstack.push(TOP_MEAS);
      } else {
        for (let pi = 0; pi < paramCount; pi++) vstack.push(entryParams[pi]!);
      }

      if (ctrl.length >= maxControlDepth) {
        return failRec(
          "nesting-depth",
          `control nesting depth exceeds profile cap of ${String(maxControlDepth)} in function ${String(fnIdx)}`,
          fnIdx,
          insn,
          "capacity",
        );
      }
      ctrl.push({
        kind: op === 0x02 ? "block" : op === 0x03 ? "loop" : "if",
        baseHeight,
        resultCount: resCount,
        entryParams,
        entryDead: top.dead,
        savedLocals: locals.slice(),
        elseMin,
        elseMax,
        elseSignedNonNeg,
        hasElse: false,
        thenLocals: null,
        thenResults: null,
        thenDead: false,
        thenMin: nextMin,
        thenMax: nextMax,
        thenSignedNonNeg: nextSignedNonNeg,
        dead: top.dead,
        hasPost: false,
        postMin: 0,
        postMax: null,
        postSignedNonNeg: false,
        postLocals: null,
        postResults: null,
      });
      curMin = nextMin;
      setCurMax(nextMax);
      curSignedNonNeg = nextSignedNonNeg;
      continue;
    }

    if (op === 0x05) {
      if (top.kind === "if") {
        const elseSnapErr = chargeBudget(top.entryParams.length + top.resultCount + locals.length + 1, insn);
        if (elseSnapErr !== null) return elseSnapErr;
        top.thenLocals = locals.slice();
        top.thenResults = !top.dead ? sliceStackResults(vstack, top.baseHeight, top.resultCount) : null;
        top.thenDead = top.dead;
        top.thenMin = curMin;
        top.thenMax = getCurMax();
        top.thenSignedNonNeg = curSignedNonNeg;
        top.hasElse = true;
        top.dead = top.entryDead;
        vstack.length = top.baseHeight;
        for (let pi = 0; pi < top.entryParams.length; pi++) {
          vstack.push(top.entryParams[pi]!);
        }
        for (let li = 0; li < locals.length; li++) {
          locals[li] = top.savedLocals[li] ?? TOP_MEAS;
        }
        curMin = top.elseMin;
        setCurMax(top.elseMax);
        curSignedNonNeg = top.elseSignedNonNeg;
      }
      continue;
    }

    if (op === 0x0b) {
      if (ctrl.length <= 1) break;
      const fin = ctrl.pop()!;
      const endErr = chargeBudget(fin.resultCount + locals.length + 1, insn);
      if (endErr !== null) return endErr;
      const parent = ctrl[ctrl.length - 1]!;

      let haveArm = false;
      let joinedMin = 0;
      let joinedMax: number | null = null;
      let joinedSignedNonNeg = true;
      let joinedLocals: MeasVal[] = [];
      let joinedResults: MeasVal[] = [];

      const addArm = (
        aMin: number,
        aMax: number | null,
        aSignedNonNeg: boolean,
        aLocals: MeasVal[],
        aResults: MeasVal[],
      ): void => {
        if (!haveArm) {
          haveArm = true;
          joinedMin = aMin;
          joinedMax = aMax;
          joinedSignedNonNeg = aSignedNonNeg;
          joinedLocals = aLocals.slice();
          joinedResults = aResults.slice();
        } else {
          if (aMin < joinedMin) joinedMin = aMin;
          joinedMax =
            joinedMax !== null && aMax !== null ? (aMax > joinedMax ? aMax : joinedMax) : null;
          joinedSignedNonNeg = joinedSignedNonNeg && aSignedNonNeg;
          joinedLocals = joinMeasArrays(joinedLocals, aLocals);
          joinedResults = joinMeasArrays(joinedResults, aResults);
        }
      };

      const curMax = getCurMax();
      if (fin.kind === "if") {
        if (fin.hasElse) {
          if (!fin.thenDead && fin.thenLocals !== null) {
            addArm(
              fin.thenMin,
              fin.thenMax,
              fin.thenSignedNonNeg,
              fin.thenLocals,
              fin.thenResults ?? [],
            );
          }
          if (!fin.dead) {
            addArm(
              curMin,
              curMax,
              curSignedNonNeg,
              locals,
              sliceStackResults(vstack, fin.baseHeight, fin.resultCount),
            );
          }
        } else {
          if (!fin.dead) {
            addArm(
              curMin,
              curMax,
              curSignedNonNeg,
              locals,
              sliceStackResults(vstack, fin.baseHeight, fin.resultCount),
            );
          }
          if (!fin.entryDead) {
            addArm(fin.elseMin, fin.elseMax, fin.elseSignedNonNeg, fin.savedLocals, fin.entryParams);
          }
        }
      } else {
        if (!fin.dead) {
          addArm(
            curMin,
            curMax,
            curSignedNonNeg,
            locals,
            sliceStackResults(vstack, fin.baseHeight, fin.resultCount),
          );
        }
      }

      if (fin.hasPost && fin.postLocals !== null) {
        addArm(
          fin.postMin,
          fin.postMax,
          fin.postSignedNonNeg,
          fin.postLocals,
          fin.postResults ?? [],
        );
      }

      vstack.length = fin.baseHeight;
      if (!haveArm) {
        parent.dead = true;
      } else {
        curMin = joinedMin;
        setCurMax(joinedMax);
        curSignedNonNeg = joinedSignedNonNeg;
        if (joinedLocals.length > 0) {
          for (let li = 0; li < locals.length; li++) {
            locals[li] = joinedLocals[li] ?? TOP_MEAS;
          }
        }
        for (let ri = 0; ri < fin.resultCount; ri++) {
          vstack.push(ri < joinedResults.length ? joinedResults[ri]! : TOP_MEAS);
        }
      }
      continue;
    }

    if (top.dead) continue;

    if (op === 0x00 || op === 0x0f) {
      top.dead = true;
      continue;
    }
    if (op === 0x0c && insn.imm.kind === "u32") {
      const depth = insn.imm.value;
      const targetIdx = ctrl.length - 1 - depth;
      const resCount =
        targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
          ? ctrl[targetIdx]!.resultCount
          : 0;
      const brCostErr = chargeBudget(1 + resCount + locals.length, insn);
      if (brCostErr !== null) return brCostErr;
      const brVals = sliceStackResults(vstack, top.baseHeight, resCount);
      mergeJumpIntoLabel(depth, curMin, getCurMax(), curSignedNonNeg, locals, brVals);
      top.dead = true;
      continue;
    }
    if (op === 0x0e && insn.imm.kind === "br_table") {
      popFrameStack(vstack, top.baseHeight);
      const seenTargets = new Set<number>();
      for (let ti = 0; ti < insn.imm.targets.length; ti++) {
        const d = insn.imm.targets[ti] as number;
        const targetIdx = ctrl.length - 1 - d;
        const resCount =
          targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
            ? ctrl[targetIdx]!.resultCount
            : 0;
        const brTabCostErr = chargeBudget(1 + resCount + locals.length, insn);
        if (brTabCostErr !== null) return brTabCostErr;
        if (seenTargets.has(d)) continue;
        seenTargets.add(d);
        mergeJumpIntoLabel(d, curMin, getCurMax(), curSignedNonNeg, locals, sliceStackResults(vstack, top.baseHeight, resCount));
      }
      const defD = insn.imm.defaultTarget;
      const defIdx = ctrl.length - 1 - defD;
      const defRes =
        defIdx > 0 && defIdx < ctrl.length && ctrl[defIdx]!.kind !== "loop"
          ? ctrl[defIdx]!.resultCount
          : 0;
      const defCostErr = chargeBudget(1 + defRes + locals.length, insn);
      if (defCostErr !== null) return defCostErr;
      if (!seenTargets.has(defD)) {
        mergeJumpIntoLabel(defD, curMin, getCurMax(), curSignedNonNeg, locals, sliceStackResults(vstack, top.baseHeight, defRes));
      }
      top.dead = true;
      continue;
    }
    if (op === 0x0d && insn.imm.kind === "u32") {
      const cond = popFrameStack(vstack, top.baseHeight);
      const depth = insn.imm.value;
      const curMax = getCurMax();
      const tMin = cond.kind === "cmp" ? refineMin(curMin, cond.onTrueMin) : curMin;
      const tMax = cond.kind === "cmp" ? refineMax(curMax, cond.onTrueMax) : curMax;
      const tSignedNonNeg =
        cond.kind === "cmp" ? curSignedNonNeg || cond.onTrueSignedNonNeg : curSignedNonNeg;
      const targetIdx = ctrl.length - 1 - depth;
      const resCount =
        targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
          ? ctrl[targetIdx]!.resultCount
          : 0;
      const brIfCostErr = chargeBudget(1 + resCount + locals.length, insn);
      if (brIfCostErr !== null) return brIfCostErr;
      mergeJumpIntoLabel(depth, tMin, tMax, tSignedNonNeg, locals, sliceStackResults(vstack, top.baseHeight, resCount));
      if (cond.kind === "cmp") {
        curMin = refineMin(curMin, cond.onFalseMin);
        setCurMax(refineMax(curMax, cond.onFalseMax));
        curSignedNonNeg = curSignedNonNeg || cond.onFalseSignedNonNeg;
      }
      continue;
    }
    if (op === 0x01) continue;
    if (op === 0x1a) { popFrameStack(vstack, top.baseHeight); continue; }
    if (op === 0x1b || op === 0x1c) {
      popFrameStack(vstack, top.baseHeight);
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      vstack.push(joinMeas(a, b));
      continue;
    }

    if (op === 0x41 || op === 0x42) {
      const c = constOfInsn(insn);
      vstack.push(c !== null ? { kind: "const", value: c } : TOP_MEAS);
      continue;
    }
    if (op === 0x43 || op === 0x44) {
      vstack.push(TOP_MEAS);
      continue;
    }

    if (op === 0x20 && insn.imm.kind === "u32") {
      vstack.push(locals[insn.imm.value] ?? TOP_MEAS);
      continue;
    }
    if (op === 0x21 && insn.imm.kind === "u32") {
      const v = popFrameStack(vstack, top.baseHeight);
      if (insn.imm.value < locals.length) locals[insn.imm.value] = v;
      continue;
    }
    if (op === 0x22 && insn.imm.kind === "u32") {
      const v = vstack.length > top.baseHeight ? vstack[vstack.length - 1]! : TOP_MEAS;
      if (insn.imm.value < locals.length) locals[insn.imm.value] = v;
      continue;
    }

    if (op === 0x23) { vstack.push(TOP_MEAS); continue; }
    if (op === 0x24) { popFrameStack(vstack, top.baseHeight); continue; }
    if (op >= 0x28 && op <= 0x35) { popFrameStack(vstack, top.baseHeight); vstack.push(TOP_MEAS); continue; }
    if (op >= 0x36 && op <= 0x3e) { popFrameStack(vstack, top.baseHeight); popFrameStack(vstack, top.baseHeight); continue; }
    if (op === 0x3f) { vstack.push(TOP_MEAS); continue; }
    if (op === 0x40) { popFrameStack(vstack, top.baseHeight); vstack.push(TOP_MEAS); continue; }

    if (op === 0x45 || op === 0x50) {
      const a = popFrameStack(vstack, top.baseHeight);
      vstack.push(cmpPredicate(op, a, TOP_MEAS, curSignedNonNeg));
      continue;
    }
    if ((op >= 0x46 && op <= 0x4f) || (op >= 0x51 && op <= 0x5a)) {
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      vstack.push(cmpPredicate(op, a, b, curSignedNonNeg));
      continue;
    }
    if (op >= 0x5b && op <= 0x66) {
      popFrameStack(vstack, top.baseHeight);
      popFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_MEAS);
      continue;
    }

    if (op === 0x6b || op === 0x7d) {
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      if (
        a.kind === "measure" &&
        a.minDelta !== null &&
        b.kind === "const" &&
        b.value >= 1 &&
        b.value <= 0x7fffffff &&
        a.minDelta - b.value >= -0x7fffffff
      ) {
        const nextMinDelta = a.minDelta - b.value;
        const nextMaxDelta = a.maxDelta - b.value;
        const nonNeg = curMin + nextMinDelta >= 0;
        vstack.push({ kind: "measure", minDelta: nextMinDelta, maxDelta: nextMaxDelta, nonNeg });
      } else {
        // Fail closed on constant-constant arithmetic so integer wraparound can never forge a bound.
        vstack.push(TOP_MEAS);
      }
      continue;
    }
    if (op === 0x6a || op === 0x7c) {
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      if (
        a.kind === "measure" &&
        a.minDelta !== null &&
        b.kind === "const" &&
        b.value <= -1 &&
        b.value >= -0x7fffffff &&
        a.minDelta + b.value >= -0x7fffffff
      ) {
        const nextMinDelta = a.minDelta + b.value;
        const nextMaxDelta = a.maxDelta + b.value;
        const nonNeg = curMin + nextMinDelta >= 0;
        vstack.push({ kind: "measure", minDelta: nextMinDelta, maxDelta: nextMaxDelta, nonNeg });
      } else {
        // Fail closed on constant-constant arithmetic so integer wraparound can never forge a bound.
        vstack.push(TOP_MEAS);
      }
      continue;
    }
    if (op === 0x76 || op === 0x88) {
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      const eff = b.kind === "const" ? (op === 0x76 ? b.value & 31 : b.value & 63) : 0;
      if (a.kind === "measure" && a.nonNeg && a.maxDelta <= 0 && eff > 0 && curMin >= 1) {
        vstack.push({ kind: "measure", minDelta: null, maxDelta: -1, nonNeg: true });
      } else {
        vstack.push(TOP_MEAS);
      }
      continue;
    }

    if ((op === 0x10 || op === 0x12) && insn.imm.kind === "u32") {
      const targetFn = insn.imm.value;
      const calleeFt = allFuncTypes[targetFn];
      const nArgs = calleeFt !== undefined ? calleeFt.params.length : 0;
      const nRes = calleeFt !== undefined ? calleeFt.results.length : 0;
      const callErr = chargeBudget(nArgs + nRes + 1, insn);
      if (callErr !== null) return callErr;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popFrameStack(vstack, top.baseHeight);
      if (sccSet.has(targetFn)) {
        const err = checkRecursiveCallArgs(targetFn, args, insn);
        if (err !== null) return err;
      }
      if (op === 0x12) {
        top.dead = true;
      } else {
        for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      }
      continue;
    }
    if ((op === 0x11 || op === 0x13) && insn.imm.kind === "call_indirect") {
      popFrameStack(vstack, top.baseHeight);
      const slotKey = String(insn.imm.typeIndex) + ":" + String(insn.imm.tableIndex);
      const targets = resolveIndirectTargets(insn.imm.typeIndex, insn.imm.tableIndex);
      let sccTargets = sccIndirectTargetsMemo.get(slotKey);
      if (sccTargets === undefined) {
        const expErr = chargeBudget(targets.length + 1, insn);
        if (expErr !== null) return expErr;
        const filtered: number[] = [];
        for (let ti = 0; ti < targets.length; ti++) {
          const targetFn = targets[ti] as number;
          if (sccSet.has(targetFn)) filtered.push(targetFn);
        }
        sccTargets = filtered;
        sccIndirectTargetsMemo.set(slotKey, sccTargets);
      }
      const sigFt = modTypes[insn.imm.typeIndex] ?? (targets.length > 0 ? allFuncTypes[targets[0]!] : undefined);
      const nArgs = sigFt !== undefined ? sigFt.params.length : 0;
      const nRes = sigFt !== undefined ? sigFt.results.length : 0;
      const visitErr = chargeBudget(sccTargets.length + nArgs + nRes + 1, insn);
      if (visitErr !== null) return visitErr;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popFrameStack(vstack, top.baseHeight);
      for (let ti = 0; ti < sccTargets.length; ti++) {
        const err = checkRecursiveCallArgs(sccTargets[ti] as number, args, insn);
        if (err !== null) return err;
      }
      if (op === 0x13) {
        top.dead = true;
      } else {
        for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      }
      continue;
    }

    if (
      (op >= 0x67 && op <= 0x69) ||
      (op >= 0x79 && op <= 0x7b) ||
      (op >= 0x8b && op <= 0x91) ||
      (op >= 0x99 && op <= 0x9f) ||
      (op >= 0xa7 && op <= 0xc4)
    ) {
      popFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_MEAS);
      continue;
    }
    if (
      (op >= 0x6c && op <= 0x78) ||
      (op >= 0x7e && op <= 0x8a) ||
      (op >= 0x92 && op <= 0x98) ||
      (op >= 0xa0 && op <= 0xa6)
    ) {
      popFrameStack(vstack, top.baseHeight);
      popFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_MEAS);
      continue;
    }

    // Fail-closed on ANY unmodeled/prefixed opcode: wipe abstract value stack.
    vstack.length = top.baseHeight;
  }
  return null;
}

/**
 * Verifies that EVERY cross-SCC caller (acyclic OR from a different cyclic SCC) invoking an
 * unguarded cyclic SCC member passes a proven constant `0 <= arg <= targetSpec.maxDepth`.
 */
function verifyCrossSccCallerBounds(
  callerFn: number,
  callerSccId: number,
  body: WasmDecodedCodeBody,
  modTypes: WasmFuncType[],
  allFuncTypes: WasmFuncType[],
  sccIdOf: Map<number, number>,
  specByFunc: Map<number, WasmRecursionSpec>,
  cyclicFuncs: Set<number>,
  calleeHasEntryGuard: Set<number>,
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => readonly number[],
  cyclicIndirectTargetsMemo: Map<string, readonly number[]>,
  maxControlDepth: number,
  workBudget: { remaining: number } | null,
): WasmCallGraphCheckResult | null {
  const chargeExtBudget = (units: number, insn: WasmInsn | null): WasmCallGraphCheckResult | null => {
    if (workBudget === null) return null;
    workBudget.remaining -= units;
    if (workBudget.remaining < 0) {
      return failRec(
        "wasm-verify-budget",
        `module verification work budget exceeded during caller-bound analysis of function ${String(callerFn)}`,
        callerFn,
        insn,
        "capacity",
      );
    }
    return null;
  };
  type ExtCtrlFrame = {
    kind: "func" | "block" | "loop" | "if";
    baseHeight: number;
    resultCount: number;
    entryParams: MeasVal[];
    entryDead: boolean;
    hasElse: boolean;
    thenDead: boolean;
    thenResults: MeasVal[] | null;
    dead: boolean;
    hasPost: boolean;
    postResults: MeasVal[] | null;
  };

  const vstack: MeasVal[] = [];
  const callerFt = allFuncTypes[callerFn];
  const ctrl: ExtCtrlFrame[] = [
    {
      kind: "func",
      baseHeight: 0,
      resultCount: callerFt !== undefined ? callerFt.results.length : 0,
      entryParams: [],
      entryDead: false,
      hasElse: false,
      thenDead: false,
      thenResults: null,
      dead: false,
      hasPost: false,
      postResults: null,
    },
  ];

  const mergePostResults = (depth: number, srcBaseHeight: number): void => {
    const targetIdx = ctrl.length - 1 - depth;
    if (targetIdx <= 0 || targetIdx >= ctrl.length) return;
    const tf = ctrl[targetIdx]!;
    if (tf.kind === "loop") return;
    const vals = sliceStackResults(vstack, srcBaseHeight, tf.resultCount);
    if (!tf.hasPost) {
      tf.hasPost = true;
      tf.postResults = vals;
    } else {
      tf.postResults = tf.postResults !== null ? joinMeasArrays(tf.postResults, vals) : vals;
    }
  };

  const checkTarget = (
    targetFn: number,
    args: MeasVal[],
    insn: WasmInsn,
    indirect: boolean,
  ): WasmCallGraphCheckResult | null => {
    if (!cyclicFuncs.has(targetFn)) return null;
    const targetSccId = sccIdOf.get(targetFn);
    if (targetSccId === callerSccId) return null;
    if (calleeHasEntryGuard.has(targetFn)) return null;
    const spec = specByFunc.get(targetFn)!;
    const arg = args[spec.measureParam] ?? TOP_MEAS;
    if (arg.kind !== "const" || arg.value < 0 || arg.value > spec.maxDepth) {
      return failRec(
        "recursion-entry-unbounded",
        `caller function ${String(callerFn)} ${indirect ? "indirectly " : ""}invokes recursive function ${String(targetFn)} without proving 0 <= measure <= ${String(spec.maxDepth)}`,
        callerFn,
        insn,
        "bounded-recursion",
      );
    }
    return null;
  };

  const insns = body.insns;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const stepErr = chargeExtBudget(1, insn);
    if (stepErr !== null) return stepErr;
    const op = insn.opcode;
    const top = ctrl[ctrl.length - 1]!;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const bt: WasmBlockType = insn.imm.kind === "blocktype" ? insn.imm.blockType : { kind: "empty" };
      const resCount = blockResultCount(bt, modTypes);
      const paramCount = blockParamCount(bt, modTypes);
      if (paramCount > maxControlDepth || resCount > maxControlDepth) {
        return failRec(
          "stack-depth-exceeded",
          `block signature arity (${String(paramCount)} params, ${String(resCount)} results) exceeds profile cap of ${String(maxControlDepth)} in function ${String(callerFn)}`,
          callerFn,
          insn,
          "capacity",
        );
      }
      const blkErr = chargeExtBudget(paramCount + resCount + 1, insn);
      if (blkErr !== null) return blkErr;
      if (ctrl.length >= maxControlDepth) {
        return failRec(
          "nesting-depth",
          `control nesting depth exceeds profile cap of ${String(maxControlDepth)} in function ${String(callerFn)}`,
          callerFn,
          insn,
          "capacity",
        );
      }
      if (op === 0x04 && !top.dead) popFrameStack(vstack, top.baseHeight);
      const entryParams: MeasVal[] = [];
      for (let pi = 0; pi < paramCount; pi++) entryParams.push(TOP_MEAS);
      if (!top.dead) {
        for (let pi = paramCount - 1; pi >= 0; pi--) {
          entryParams[pi] = popFrameStack(vstack, top.baseHeight);
        }
      }
      const baseHeight = vstack.length >= top.baseHeight ? vstack.length : top.baseHeight;
      if (op === 0x03) {
        // Loop-carried parameters may be replaced on any back edge: treat as unknown.
        for (let pi = 0; pi < paramCount; pi++) vstack.push(TOP_MEAS);
      } else {
        for (let pi = 0; pi < paramCount; pi++) vstack.push(entryParams[pi]!);
      }
      ctrl.push({
        kind: op === 0x02 ? "block" : op === 0x03 ? "loop" : "if",
        baseHeight,
        resultCount: resCount,
        entryParams,
        entryDead: top.dead,
        hasElse: false,
        thenDead: false,
        thenResults: null,
        dead: top.dead,
        hasPost: false,
        postResults: null,
      });
      continue;
    }

    if (op === 0x05) {
      if (top.kind === "if") {
        const elseErr = chargeExtBudget(top.entryParams.length + top.resultCount + 1, insn);
        if (elseErr !== null) return elseErr;
        top.thenDead = top.dead;
        top.thenResults = !top.dead ? sliceStackResults(vstack, top.baseHeight, top.resultCount) : null;
        top.hasElse = true;
        top.dead = top.entryDead;
        vstack.length = top.baseHeight;
        for (let pi = 0; pi < top.entryParams.length; pi++) {
          vstack.push(top.entryParams[pi]!);
        }
      }
      continue;
    }

    if (op === 0x0b) {
      if (ctrl.length <= 1) break;
      const fin = ctrl.pop()!;
      const endErr = chargeExtBudget(fin.resultCount + 1, insn);
      if (endErr !== null) return endErr;
      const parent = ctrl[ctrl.length - 1]!;
      let haveArm = false;
      let joined: MeasVal[] = [];
      const addRes = (vals: MeasVal[]): void => {
        if (!haveArm) {
          haveArm = true;
          joined = vals.slice();
        } else {
          joined = joinMeasArrays(joined, vals);
        }
      };
      if (fin.kind === "if" && fin.hasElse) {
        if (!fin.thenDead) addRes(fin.thenResults ?? []);
        if (!fin.dead) addRes(sliceStackResults(vstack, fin.baseHeight, fin.resultCount));
      } else {
        if (!fin.dead) addRes(sliceStackResults(vstack, fin.baseHeight, fin.resultCount));
        if (fin.kind === "if" && !fin.entryDead) addRes(fin.entryParams);
      }
      if (fin.hasPost) addRes(fin.postResults ?? []);

      vstack.length = fin.baseHeight;
      if (!haveArm) {
        parent.dead = true;
      } else {
        for (let ri = 0; ri < fin.resultCount; ri++) {
          vstack.push(ri < joined.length ? joined[ri]! : TOP_MEAS);
        }
      }
      continue;
    }

    if (top.dead) continue;

    if (op === 0x00 || op === 0x0f) {
      top.dead = true;
      continue;
    }
    if (op === 0x0c && insn.imm.kind === "u32") {
      const targetIdx = ctrl.length - 1 - insn.imm.value;
      const resCount =
        targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
          ? ctrl[targetIdx]!.resultCount
          : 0;
      const brErr = chargeExtBudget(1 + resCount, insn);
      if (brErr !== null) return brErr;
      mergePostResults(insn.imm.value, top.baseHeight);
      top.dead = true;
      continue;
    }
    if (op === 0x0d && insn.imm.kind === "u32") {
      popFrameStack(vstack, top.baseHeight);
      const targetIdx = ctrl.length - 1 - insn.imm.value;
      const resCount =
        targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
          ? ctrl[targetIdx]!.resultCount
          : 0;
      const brIfErr = chargeExtBudget(1 + resCount, insn);
      if (brIfErr !== null) return brIfErr;
      mergePostResults(insn.imm.value, top.baseHeight);
      continue;
    }
    if (op === 0x0e && insn.imm.kind === "br_table") {
      popFrameStack(vstack, top.baseHeight);
      const seenTargets = new Set<number>();
      for (let ti = 0; ti < insn.imm.targets.length; ti++) {
        const d = insn.imm.targets[ti] as number;
        const targetIdx = ctrl.length - 1 - d;
        const resCount =
          targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
            ? ctrl[targetIdx]!.resultCount
            : 0;
        const btErr = chargeExtBudget(1 + resCount, insn);
        if (btErr !== null) return btErr;
        if (seenTargets.has(d)) continue;
        seenTargets.add(d);
        mergePostResults(d, top.baseHeight);
      }
      const defD = insn.imm.defaultTarget;
      const defIdx = ctrl.length - 1 - defD;
      const defRes =
        defIdx > 0 && defIdx < ctrl.length && ctrl[defIdx]!.kind !== "loop"
          ? ctrl[defIdx]!.resultCount
          : 0;
      const defErr = chargeExtBudget(1 + defRes, insn);
      if (defErr !== null) return defErr;
      if (!seenTargets.has(defD)) {
        mergePostResults(defD, top.baseHeight);
      }
      top.dead = true;
      continue;
    }
    if (op === 0x01) continue;
    if (op === 0x1a) { popFrameStack(vstack, top.baseHeight); continue; }
    if (op === 0x1b || op === 0x1c) {
      popFrameStack(vstack, top.baseHeight);
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      vstack.push(joinMeas(a, b));
      continue;
    }
    if (op === 0x41 || op === 0x42) {
      const c = constOfInsn(insn);
      vstack.push(c !== null ? { kind: "const", value: c } : TOP_MEAS);
      continue;
    }
    if (op === 0x43 || op === 0x44) { vstack.push(TOP_MEAS); continue; }
    if (op === 0x20 || op === 0x23 || op === 0x3f) { vstack.push(TOP_MEAS); continue; }
    if (op === 0x21 || op === 0x24) { popFrameStack(vstack, top.baseHeight); continue; }
    if (op === 0x22) {
      const v = popFrameStack(vstack, top.baseHeight);
      vstack.push(v);
      continue;
    }
    if ((op >= 0x28 && op <= 0x35) || op === 0x40) {
      popFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_MEAS);
      continue;
    }
    if (op >= 0x36 && op <= 0x3e) {
      popFrameStack(vstack, top.baseHeight);
      popFrameStack(vstack, top.baseHeight);
      continue;
    }
    if (
      op === 0x45 ||
      op === 0x50 ||
      (op >= 0x67 && op <= 0x69) ||
      (op >= 0x79 && op <= 0x7b) ||
      (op >= 0x8b && op <= 0x91) ||
      (op >= 0x99 && op <= 0x9f) ||
      (op >= 0xa7 && op <= 0xc4)
    ) {
      popFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_MEAS);
      continue;
    }
    if (
      (op >= 0x46 && op <= 0x4f) ||
      (op >= 0x51 && op <= 0x66) ||
      (op >= 0x6a && op <= 0x78) ||
      (op >= 0x7c && op <= 0x8a) ||
      (op >= 0x92 && op <= 0x98) ||
      (op >= 0xa0 && op <= 0xa6)
    ) {
      popFrameStack(vstack, top.baseHeight);
      popFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_MEAS);
      continue;
    }
    if ((op === 0x10 || op === 0x12) && insn.imm.kind === "u32") {
      const targetFn = insn.imm.value;
      const ft = allFuncTypes[targetFn];
      const nArgs = ft !== undefined ? ft.params.length : 0;
      const nRes = ft !== undefined ? ft.results.length : 0;
      const callErr = chargeExtBudget(nArgs + nRes + 1, insn);
      if (callErr !== null) return callErr;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popFrameStack(vstack, top.baseHeight);
      const err = checkTarget(targetFn, args, insn, false);
      if (err !== null) return err;
      if (op === 0x12) {
        top.dead = true;
      } else {
        for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      }
      continue;
    }
    if ((op === 0x11 || op === 0x13) && insn.imm.kind === "call_indirect") {
      popFrameStack(vstack, top.baseHeight);
      const slotKey = String(insn.imm.typeIndex) + ":" + String(insn.imm.tableIndex);
      const targets = resolveIndirectTargets(insn.imm.typeIndex, insn.imm.tableIndex);
      let cyclicTargets = cyclicIndirectTargetsMemo.get(slotKey);
      if (cyclicTargets === undefined) {
        const expErr = chargeExtBudget(targets.length + 1, insn);
        if (expErr !== null) return expErr;
        const filtered: number[] = [];
        for (let ti = 0; ti < targets.length; ti++) {
          const targetFn = targets[ti] as number;
          if (cyclicFuncs.has(targetFn)) filtered.push(targetFn);
        }
        cyclicTargets = filtered;
        cyclicIndirectTargetsMemo.set(slotKey, cyclicTargets);
      }
      const sigFt = modTypes[insn.imm.typeIndex] ?? (targets.length > 0 ? allFuncTypes[targets[0]!] : undefined);
      const nArgs = sigFt !== undefined ? sigFt.params.length : 0;
      const nRes = sigFt !== undefined ? sigFt.results.length : 0;
      const visitErr = chargeExtBudget(cyclicTargets.length + nArgs + nRes + 1, insn);
      if (visitErr !== null) return visitErr;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popFrameStack(vstack, top.baseHeight);
      for (let ti = 0; ti < cyclicTargets.length; ti++) {
        const err = checkTarget(cyclicTargets[ti] as number, args, insn, true);
        if (err !== null) return err;
      }
      if (op === 0x13) {
        top.dead = true;
      } else {
        for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      }
      continue;
    }

    // Fail closed on ANY unmodeled/prefixed opcode: wipe abstract stack!
    vstack.length = top.baseHeight;
  }
  return null;
}

/**
 * Unified call-graph cycle, depth, and bounded linear recursion certification for WebAssembly.
 */
export function certifyWasmCallGraph(input: WasmCallGraphCheckInput): WasmCallGraphCheckResult {
  const {
    roots,
    adjacency,
    maxCallDepth,
    importedFuncs,
    mod,
    allFuncTypes,
    exportedFuncs,
    startFunc,
    resolveIndirectTargets,
    recursion,
    recursionByFunc,
    workBudget,
  } = input;
  const maxLocals = input.maxLocals !== undefined ? input.maxLocals : 64;
  const maxSlotBytes = input.maxSlotBytes !== undefined ? input.maxSlotBytes : 16_384;
  const maxControlDepth = input.maxControlDepth !== undefined ? input.maxControlDepth : 128;
  const codes = mod.codes;

  const chargeGraphBudget = (units: number, fn: number, insn: WasmInsn | null): WasmCallGraphCheckResult | null => {
    if (workBudget === null) return null;
    workBudget.remaining -= units;
    if (workBudget.remaining < 0) {
      return failRec(
        "wasm-verify-budget",
        `module verification work budget exceeded during call-graph analysis of function ${String(fn)}`,
        fn,
        insn,
        "capacity",
      );
    }
    return null;
  };

  const indirectTargetsMemo = new Map<string, readonly number[]>();
  const memoizedResolveIndirectTargets = (typeIndex: number, tableIndex: number): readonly number[] => {
    const key = String(typeIndex) + ":" + String(tableIndex);
    const cached = indirectTargetsMemo.get(key);
    if (cached !== undefined) return cached;
    const resolved = resolveIndirectTargets(typeIndex, tableIndex);
    indirectTargetsMemo.set(key, resolved);
    return resolved;
  };

  // 1. Iterative Tarjan SCC decomposition over all nodes reachable from `roots`.
  let nextIndex = 0;
  const indexOf = new Map<number, number>();
  const lowlinkOf = new Map<number, number>();
  const onStack = new Set<number>();
  const tarjanStack: number[] = [];
  const sccs: number[][] = [];
  const sccIdOf = new Map<number, number>();

  for (let ri = 0; ri < roots.length; ri++) {
    const startNode = roots[ri] as number;
    if (indexOf.has(startNode)) continue;
    const callStack: { node: number; edgeIdx: number }[] = [{ node: startNode, edgeIdx: 0 }];
    indexOf.set(startNode, nextIndex);
    lowlinkOf.set(startNode, nextIndex);
    nextIndex += 1;
    tarjanStack.push(startNode);
    onStack.add(startNode);

    while (callStack.length > 0) {
      if (workBudget !== null) {
        workBudget.remaining -= 1;
        if (workBudget.remaining < 0) {
          return failRec(
            "wasm-verify-budget",
            "module verification work budget exceeded during call-graph check",
            startNode,
            null,
            "capacity",
          );
        }
      }
      const frame = callStack[callStack.length - 1]!;
      const edges = adjacency.get(frame.node);
      if (edges !== undefined && frame.edgeIdx < edges.length) {
        const w = edges[frame.edgeIdx] as number;
        frame.edgeIdx += 1;
        if (!indexOf.has(w)) {
          indexOf.set(w, nextIndex);
          lowlinkOf.set(w, nextIndex);
          nextIndex += 1;
          tarjanStack.push(w);
          onStack.add(w);
          callStack.push({ node: w, edgeIdx: 0 });
        } else if (onStack.has(w)) {
          const curLow = lowlinkOf.get(frame.node) as number;
          const wIdx = indexOf.get(w) as number;
          if (wIdx < curLow) lowlinkOf.set(frame.node, wIdx);
        }
        continue;
      }

      callStack.pop();
      if (callStack.length > 0) {
        const parent = callStack[callStack.length - 1]!;
        const childLow = lowlinkOf.get(frame.node) as number;
        const parentLow = lowlinkOf.get(parent.node) as number;
        if (childLow < parentLow) lowlinkOf.set(parent.node, childLow);
      }

      if ((lowlinkOf.get(frame.node) as number) === (indexOf.get(frame.node) as number)) {
        const scc: number[] = [];
        const sccId = sccs.length;
        while (tarjanStack.length > 0) {
          const w = tarjanStack.pop() as number;
          onStack.delete(w);
          scc.push(w);
          sccIdOf.set(w, sccId);
          if (w === frame.node) break;
        }
        sccs.push(scc);
      }
    }
  }

  // 1b. Enforce body-size, declared-local, and signature-arity/work-budget caps on every reachable
  // defined function BEFORE any per-function verification or recursion pass runs.
  // The stricter `maxControlDepth` (`stack-depth-exceeded`) signature-arity cap applies only when
  // cyclic opt-in recursion passes will run; acyclic modules still charge every function signature,
  // block signature, and `br_table` target list against `workBudget` (`wasm-verify-budget`) up front
  // so many tiny acyclic functions sharing one wide signature cannot force unbounded verifier work.
  let hasAnyCyclicScc = false;
  if (recursion !== null || recursionByFunc !== null) {
    for (let si = 0; si < sccs.length; si++) {
      const scc = sccs[si]!;
      if (scc.length > 1) {
        hasAnyCyclicScc = true;
        break;
      }
      if (scc.length === 1) {
        const fn = scc[0]!;
        const edges = adjacency.get(fn);
        if (edges !== undefined && edges.indexOf(fn) >= 0) {
          hasAnyCyclicScc = true;
          break;
        }
      }
    }
  }
  for (let si = 0; si < sccs.length; si++) {
    const scc = sccs[si]!;
    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const codeIdx = fn - importedFuncs;
      if (codeIdx < 0 || codeIdx >= codes.length) continue;
      const body = codes[codeIdx]!;
      const bodyPreflightErr = chargeGraphBudget(body.locals.length + body.insns.length + 1, fn, null);
      if (bodyPreflightErr !== null) return bodyPreflightErr;
      if (body.bodySize > maxSlotBytes) {
        return failRec(
          "capacity-overflow",
          `function ${String(fn)} body is ${String(body.bodySize)} bytes, exceeding cap of ${String(maxSlotBytes)} bytes`,
          fn,
          null,
          "capacity",
        );
      }
      const ft = allFuncTypes[fn];
      let totalLocals = ft !== undefined ? ft.params.length : 0;
      for (let li = 0; li < body.locals.length; li++) {
        const cnt = body.locals[li]!.count;
        if (cnt < 0 || totalLocals + cnt > maxLocals) {
          return failRec(
            "capacity-overflow",
            `function ${String(fn)} declares more than profile limit of ${String(maxLocals)} locals`,
            fn,
            null,
            "capacity",
          );
        }
        totalLocals += cnt;
      }
      if (ft !== undefined) {
        if (hasAnyCyclicScc && (ft.params.length > maxControlDepth || ft.results.length > maxControlDepth)) {
          return failRec(
            "stack-depth-exceeded",
            `function ${String(fn)} signature arity (${String(ft.params.length)} params, ${String(ft.results.length)} results) exceeds profile cap of ${String(maxControlDepth)}`,
            fn,
            null,
            "capacity",
          );
        }
        if (workBudget !== null) {
          workBudget.remaining -= ft.params.length + ft.results.length + 1;
          if (workBudget.remaining < 0) {
            return failRec(
              "wasm-verify-budget",
              `module verification work budget exceeded by signature arity (${String(ft.params.length)} params, ${String(ft.results.length)} results) in function ${String(fn)}`,
              fn,
              null,
              "capacity",
            );
          }
        }
      }
      for (let ii = 0; ii < body.insns.length; ii++) {
        const ins = body.insns[ii]!;
        const iop = ins.opcode;
        if ((iop === 0x02 || iop === 0x03 || iop === 0x04) && ins.imm.kind === "blocktype") {
          const pCnt = blockParamCount(ins.imm.blockType, mod.types);
          const rCnt = blockResultCount(ins.imm.blockType, mod.types);
          if (hasAnyCyclicScc && (pCnt > maxControlDepth || rCnt > maxControlDepth)) {
            return failRec(
              "stack-depth-exceeded",
              `block signature arity (${String(pCnt)} params, ${String(rCnt)} results) exceeds profile cap of ${String(maxControlDepth)} in function ${String(fn)}`,
              fn,
              ins,
              "capacity",
            );
          }
          if (workBudget !== null) {
            workBudget.remaining -= pCnt + rCnt + 1;
            if (workBudget.remaining < 0) {
              return failRec(
                "wasm-verify-budget",
                `module verification work budget exceeded by block signature arity (${String(pCnt)} params, ${String(rCnt)} results) in function ${String(fn)}`,
                fn,
                ins,
                "capacity",
              );
            }
          }
        } else if (iop === 0x0e && ins.imm.kind === "br_table" && workBudget !== null) {
          workBudget.remaining -= ins.imm.targets.length + 1;
          if (workBudget.remaining < 0) {
            return failRec(
              "wasm-verify-budget",
              `module verification work budget exceeded scanning br_table targets in function ${String(fn)}`,
              fn,
              ins,
              "capacity",
            );
          }
        }
      }
    }
  }

  // 2. Identify cyclic SCCs, validate opt-in recursion specs, and compute composed DAG depths.
  const cyclicSccByFunc = new Map<number, number[]>();
  const cyclicFuncs = new Set<number>();
  const specByFunc = new Map<number, WasmRecursionSpec>();
  const sccOwnDepth: number[] = [];
  const sccComposedDepth: number[] = [];
  for (let si = 0; si < sccs.length; si++) {
    sccOwnDepth.push(0);
    sccComposedDepth.push(0);
  }
  let cyclicSccCount = 0;

  for (let si = 0; si < sccs.length; si++) {
    const scc = sccs[si]!;
    let isCyclic = scc.length > 1;
    if (!isCyclic && scc.length === 1) {
      const fn = scc[0]!;
      const edges = adjacency.get(fn);
      if (edges !== undefined && edges.indexOf(fn) >= 0) {
        isCyclic = true;
      }
    }
    if (!isCyclic) {
      sccOwnDepth[si] = 0;
      continue;
    }

    cyclicSccCount += 1;
    if (recursion === null && recursionByFunc === null) {
      return failRec(
        "call-cycle",
        `call graph contains a cycle involving function ${String(scc[0]!)}`,
        scc[0]!,
        null,
        "acyclic-calls",
      );
    }

    let commonMaxDepth = -1;
    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const codeIdx = fn - importedFuncs;
      if (codeIdx < 0 || codeIdx >= codes.length) {
        return failRec(
          "call-cycle",
          `cycle involves imported or undefined function ${String(fn)}`,
          fn,
          null,
          "acyclic-calls",
        );
      }
      const spec = specForFunc(recursion, recursionByFunc, fn);
      if (spec === null) {
        return failRec(
          "call-cycle",
          `call graph contains a cycle involving function ${String(fn)} without a recursion declaration`,
          fn,
          null,
          "acyclic-calls",
        );
      }
      const ft = allFuncTypes[fn];
      if (ft === undefined || spec.measureParam < 0 || spec.measureParam >= ft.params.length) {
        return failRec(
          "invalid-recursion-spec",
          `function ${String(fn)} recursion measureParam ${String(spec.measureParam)} is out of range`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      const paramType = ft.params[spec.measureParam];
      if (paramType !== "i32" && paramType !== "i64") {
        return failRec(
          "invalid-recursion-spec",
          `function ${String(fn)} recursion measure parameter ${String(spec.measureParam)} has non-integer type ${String(paramType)}`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      if (!Number.isSafeInteger(spec.maxDepth) || spec.maxDepth < 1) {
        return failRec(
          "invalid-recursion-spec",
          `function ${String(fn)} recursion maxDepth must be a positive integer`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      if (spec.maxDepth > maxCallDepth) {
        return failRec(
          "call-depth-exceeded",
          `recursion maxDepth (${String(spec.maxDepth)}) exceeds profile cap of ${String(maxCallDepth)}`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      if (commonMaxDepth < 0) {
        commonMaxDepth = spec.maxDepth;
      } else if (commonMaxDepth !== spec.maxDepth) {
        return failRec(
          "invalid-recursion-spec",
          `mutually recursive SCC members disagree on maxDepth (${String(commonMaxDepth)} vs ${String(spec.maxDepth)})`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      specByFunc.set(fn, spec);
      cyclicSccByFunc.set(fn, scc);
      cyclicFuncs.add(fn);
    }
    sccOwnDepth[si] = commonMaxDepth;
  }

  // 3. Composed call-depth DP across the SCC DAG (callee-first).
  let composedMaxDepth = 0;
  for (let si = 0; si < sccs.length; si++) {
    const scc = sccs[si]!;
    let maxChildCross = 0;
    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const edges = adjacency.get(fn);
      if (edges === undefined) continue;
      const dpErr = chargeGraphBudget(edges.length + 1, fn, null);
      if (dpErr !== null) return dpErr;
      for (let ei = 0; ei < edges.length; ei++) {
        const nextFn = edges[ei] as number;
        const nextScc = sccIdOf.get(nextFn);
        if (nextScc === undefined || nextScc === si) continue;
        const cand = 1 + (sccComposedDepth[nextScc] as number);
        if (cand > maxChildCross) maxChildCross = cand;
      }
    }
    const total = (sccOwnDepth[si] as number) + maxChildCross;
    sccComposedDepth[si] = total;
    if (total > composedMaxDepth) composedMaxDepth = total;
    if (total > maxCallDepth) {
      return failRec(
        "call-depth-exceeded",
        `composed call depth (${String(total)}) exceeds profile cap of ${String(maxCallDepth)}`,
        scc[0]!,
        null,
        "acyclic-calls",
      );
    }
  }

  // 3b. Refuse `memory.grow` (0x40) anywhere inside a cyclic SCC or any transitive callee
  // reachable from a cyclic SCC, since cyclic callees do not multiply per-activation growth.
  if (cyclicFuncs.size > 0) {
    const reachableFromCyclic = new Set<number>();
    const q: number[] = [];
    for (const fn of cyclicFuncs) {
      reachableFromCyclic.add(fn);
      q.push(fn);
    }
    for (let qi = 0; qi < q.length; qi++) {
      const cur = q[qi] as number;
      const edges = adjacency.get(cur);
      if (edges !== undefined) {
        const edgeErr = chargeGraphBudget(edges.length + 1, cur, null);
        if (edgeErr !== null) return edgeErr;
        for (let ei = 0; ei < edges.length; ei++) {
          const nxt = edges[ei] as number;
          if (!reachableFromCyclic.has(nxt)) {
            reachableFromCyclic.add(nxt);
            q.push(nxt);
          }
        }
      }
      const ci = cur - importedFuncs;
      if (ci < 0 || ci >= codes.length) continue;
      const body = codes[ci]!;
      const growScanErr = chargeGraphBudget(body.insns.length + 1, cur, null);
      if (growScanErr !== null) return growScanErr;
      for (let ii = 0; ii < body.insns.length; ii++) {
        const insn = body.insns[ii]!;
        if (insn.opcode === 0x40) {
          return failRec(
            "memory-grow-disallowed",
            `memory.grow is disallowed inside recursive SCC or its callees (function ${String(cur)})`,
            cur,
            insn,
            "allowlist",
          );
        }
      }
    }
  }

  // 3c. Conservatively collect EVERY function whose funcref can escape (referenced by `ref.func`
  // anywhere in the module — globals, element init exprs, or function bodies — or declared in ANY
  // element segment). Treating all such functions as public entries ensures that a funcref escaping
  // through an exported table, an exported mutable global, or the return value of an exported
  // function cannot bypass the recursion entry bound.
  const escapedFuncRefs = new Set<number>();
  if (cyclicSccCount > 0) {
    for (let i = 0; i < mod.elements.length; i++) {
      const el = mod.elements[i]!;
      if (el.funcIndices !== null) {
        const elErr = chargeGraphBudget(el.funcIndices.length + 1, importedFuncs, null);
        if (elErr !== null) return elErr;
        for (let j = 0; j < el.funcIndices.length; j++) {
          escapedFuncRefs.add(el.funcIndices[j] as number);
        }
      }
      if (el.initExprs !== null) {
        for (let j = 0; j < el.initExprs.length; j++) {
          const expr = el.initExprs[j]!;
          const exprErr = chargeGraphBudget(expr.length + 1, importedFuncs, null);
          if (exprErr !== null) return exprErr;
          for (let k = 0; k < expr.length; k++) {
            const ins = expr[k]!;
            if (ins.opcode === 0xd2 && ins.imm.kind === "u32") {
              escapedFuncRefs.add(ins.imm.value);
            }
          }
        }
      }
    }
    for (let i = 0; i < mod.globals.length; i++) {
      const g = mod.globals[i]!;
      const gErr = chargeGraphBudget(g.init.length + 1, importedFuncs, null);
      if (gErr !== null) return gErr;
      for (let k = 0; k < g.init.length; k++) {
        const ins = g.init[k]!;
        if (ins.opcode === 0xd2 && ins.imm.kind === "u32") {
          escapedFuncRefs.add(ins.imm.value);
        }
      }
    }
    for (let i = 0; i < codes.length; i++) {
      const body = codes[i]!;
      const cErr = chargeGraphBudget(body.insns.length + 1, importedFuncs + i, null);
      if (cErr !== null) return cErr;
      for (let k = 0; k < body.insns.length; k++) {
        const ins = body.insns[k]!;
        if (ins.opcode === 0xd2 && ins.imm.kind === "u32") {
          escapedFuncRefs.add(ins.imm.value);
        }
      }
    }
  }

  // 4. Certify linear call multiplicity, strict measure decrease, and entry bounds for every cyclic SCC.
  const calleeHasEntryGuard = new Set<number>();
  for (let si = 0; si < sccs.length; si++) {
    if ((sccOwnDepth[si] as number) === 0) continue;
    const scc = sccs[si]!;
    if (workBudget !== null) {
      workBudget.remaining -= scc.length + 1;
      if (workBudget.remaining < 0) {
        return failRec(
          "wasm-verify-budget",
          "module verification work budget exceeded during cyclic SCC setup",
          scc[0]!,
          null,
          "capacity",
        );
      }
    }
    const sccSet = new Set<number>();
    for (let mi = 0; mi < scc.length; mi++) sccSet.add(scc[mi]!);
    const sccIndirectHitMemo = new Map<string, boolean>();
    const sccIndirectTargetsMemo = new Map<string, readonly number[]>();

    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const body = codes[fn - importedFuncs]!;
      const ft = allFuncTypes[fn]!;
      const spec = specByFunc.get(fn)!;

      const multErr = checkLinearMultiplicity(
        fn,
        body.insns,
        sccSet,
        allFuncTypes,
        mod.types,
        memoizedResolveIndirectTargets,
        sccIndirectHitMemo,
        workBudget,
      );
      if (multErr !== null) return multErr;

      const isPublicEntry = exportedFuncs.has(fn) || startFunc === fn || escapedFuncRefs.has(fn);
      const withGuardErr = verifySccMemberMeasure(
        fn,
        body,
        ft,
        mod.types,
        spec,
        sccSet,
        allFuncTypes,
        specByFunc,
        memoizedResolveIndirectTargets,
        sccIndirectTargetsMemo,
        true,
        maxLocals,
        maxControlDepth,
        workBudget,
      );
      if (withGuardErr === null) {
        calleeHasEntryGuard.add(fn);
      } else if (isPublicEntry) {
        return withGuardErr;
      } else {
        const withoutGuardErr = verifySccMemberMeasure(
          fn,
          body,
          ft,
          mod.types,
          spec,
          sccSet,
          allFuncTypes,
          specByFunc,
          memoizedResolveIndirectTargets,
          sccIndirectTargetsMemo,
          false,
          maxLocals,
          maxControlDepth,
          workBudget,
        );
        if (withoutGuardErr !== null) return withoutGuardErr;
      }
    }
  }

  // 5. Verify EVERY cross-SCC caller (acyclic OR from a different cyclic SCC) entering an
  // unguarded cyclic SCC member.
  if (cyclicSccCount > 0) {
    const cyclicIndirectTargetsMemo = new Map<string, readonly number[]>();
    for (let si = 0; si < sccs.length; si++) {
      const scc = sccs[si]!;
      for (let mi = 0; mi < scc.length; mi++) {
        const fn = scc[mi]!;
        const codeIdx = fn - importedFuncs;
        if (codeIdx < 0 || codeIdx >= codes.length) continue;
        const edges = adjacency.get(fn);
        if (edges === undefined) continue;
        const scanEdgeErr = chargeGraphBudget(edges.length + 1, fn, null);
        if (scanEdgeErr !== null) return scanEdgeErr;
        let callsOtherCyclicScc = false;
        for (let ei = 0; ei < edges.length; ei++) {
          const targetFn = edges[ei] as number;
          if (cyclicFuncs.has(targetFn) && sccIdOf.get(targetFn) !== si) {
            callsOtherCyclicScc = true;
            break;
          }
        }
        if (!callsOtherCyclicScc) continue;
        const callerErr = verifyCrossSccCallerBounds(
          fn,
          si,
          codes[codeIdx]!,
          mod.types,
          allFuncTypes,
          sccIdOf,
          specByFunc,
          cyclicFuncs,
          calleeHasEntryGuard,
          memoizedResolveIndirectTargets,
          cyclicIndirectTargetsMemo,
          maxControlDepth,
          workBudget,
        );
        if (callerErr !== null) return callerErr;
      }
    }
  }

  // 6. Emit defined code indices in callee-first SCC topological order.
  const orderedCodeIndices: number[] = [];
  for (let si = 0; si < sccs.length; si++) {
    const scc = sccs[si]!;
    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const codeIdx = fn - importedFuncs;
      if (codeIdx >= 0 && codeIdx < codes.length) {
        orderedCodeIndices.push(codeIdx);
      }
    }
  }

  return {
    ok: true,
    graph: {
      orderedCodeIndices,
      cyclicSccByFunc,
      composedMaxDepth,
      cyclicSccCount,
    },
  };
}
