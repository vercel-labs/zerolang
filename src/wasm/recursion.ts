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
 *   6. Bounded entry: every exported SCC entry must guard `M_0 <= maxDepth` before recursing,
 *      and every internal non-SCC caller entering a cyclic SCC must pass a constant
 *      `0 <= arg <= maxDepth`, failing closed with `recursion-entry-unbounded`.
 */
import type { WasmDecodedCodeBody, WasmDecodedModule, WasmInsn } from "./decode.ts";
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
  readonly importedFuncs: number;
  readonly mod: WasmDecodedModule;
  readonly allFuncTypes: WasmFuncType[];
  readonly exportedFuncs: Set<number>;
  readonly startFunc: number | null;
  /** For `call_indirect`, resolves `(typeIndex, tableIndex)` -> candidate target function indices. */
  readonly resolveIndirectTargets: (typeIndex: number, tableIndex: number) => number[];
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

function isTargetInList(targets: readonly number[], sccSet: ReadonlySet<number>): boolean {
  for (let i = 0; i < targets.length; i++) {
    if (sccSet.has(targets[i] as number)) return true;
  }
  return false;
}

/**
 * Statically computes the maximum number of recursive calls targeting `sccSet` along any
 * dynamic execution path through `insns`. Any recursive call inside a `loop` returns `2`
 * (unbounded/multiple per invocation), and sequential calls sum; `if ... else ... end`
 * takes `max(then, else)`. Fails closed on > 1 recursive call per path.
 */
function checkLinearMultiplicity(
  fnIdx: number,
  insns: WasmInsn[],
  sccSet: Set<number>,
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => number[],
): WasmCallGraphCheckResult | null {
  type Frame = {
    kind: "func" | "block" | "loop" | "if";
    curCalls: number;
    thenCalls: number;
    hasElse: boolean;
    unreachable: boolean;
    loopDepth: number;
    firstRecInsn: WasmInsn | null;
  };
  const stack: Frame[] = [
    { kind: "func", curCalls: 0, thenCalls: 0, hasElse: false, unreachable: false, loopDepth: 0, firstRecInsn: null },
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
    return null;
  };

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const top = stack[stack.length - 1]!;
    const op = insn.opcode;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const kind = op === 0x02 ? "block" : op === 0x03 ? "loop" : "if";
      stack.push({
        kind,
        curCalls: 0,
        thenCalls: 0,
        hasElse: false,
        unreachable: top.unreachable,
        loopDepth: top.loopDepth + (kind === "loop" ? 1 : 0),
        firstRecInsn: null,
      });
      continue;
    }
    if (op === 0x05) {
      // `else`: save `then` calls and reset `curCalls` for `else` branch.
      if (top.kind === "if") {
        top.thenCalls = top.curCalls;
        top.curCalls = 0;
        top.hasElse = true;
        top.unreachable = stack.length >= 2 ? stack[stack.length - 2]!.unreachable : false;
      }
      continue;
    }
    if (op === 0x0b) {
      if (stack.length <= 1) break;
      const finished = stack.pop()!;
      const parent = stack[stack.length - 1]!;
      const branchMax =
        finished.kind === "if"
          ? finished.hasElse
            ? Math.max(finished.thenCalls, finished.curCalls)
            : finished.curCalls
          : finished.curCalls;
      if (!parent.unreachable && branchMax > 0) {
        parent.curCalls += branchMax;
        if (parent.curCalls > 1) {
          return failRec(
            "recursive-branching-multiplicity",
            `function ${String(fnIdx)} can execute ${String(parent.curCalls)} recursive calls on one dynamic path; bounded linear recursion permits at most 1`,
            fnIdx,
            finished.firstRecInsn ?? insn,
            "linear-recursion",
          );
        }
      }
      continue;
    }
    if (top.unreachable) continue;

    if (op === 0x00 || op === 0x0c || op === 0x0e || op === 0x0f) {
      // unreachable, br, br_table, return: subsequent instructions in this block are dead.
      top.unreachable = true;
      continue;
    }
    if (op === 0x10 && insn.imm.kind === "u32") {
      if (sccSet.has(insn.imm.value)) {
        const err = recordRecCall(insn);
        if (err !== null) return err;
      }
      continue;
    }
    if (op === 0x11 && insn.imm.kind === "call_indirect") {
      const targets = resolveIndirectTargets(insn.imm.typeIndex, insn.imm.tableIndex);
      if (isTargetInList(targets, sccSet)) {
        const err = recordRecCall(insn);
        if (err !== null) return err;
      }
    }
  }
  return null;
}

/** Abstract value for measure tracking inside a WASM function body. */
type MeasVal =
  | { readonly kind: "top" }
  | { readonly kind: "const"; readonly value: number }
  | { readonly kind: "measure"; readonly delta: number; readonly nonNeg: boolean }
  | {
      /** Comparison predicate on entry measure `M_0`: `true` implies lower/upper bound on `M_0`. */
      readonly kind: "cmp";
      readonly onTrueMin: number | null;
      readonly onTrueMax: number | null;
      readonly onFalseMin: number | null;
      readonly onFalseMax: number | null;
    };

const TOP_MEAS: MeasVal = { kind: "top" };

function joinMeas(a: MeasVal, b: MeasVal): MeasVal {
  if (a.kind === "const" && b.kind === "const" && a.value === b.value) return a;
  if (a.kind === "measure" && b.kind === "measure") {
    return {
      kind: "measure",
      delta: a.delta >= b.delta ? a.delta : b.delta,
      nonNeg: a.nonNeg && b.nonNeg,
    };
  }
  return TOP_MEAS;
}

function cmpPredicate(
  op: number,
  lhs: MeasVal,
  rhs: MeasVal,
): MeasVal {
  // eqz (unary): i32.eqz (0x45), i64.eqz (0x50)
  if (op === 0x45 || op === 0x50) {
    if (lhs.kind === "measure" && lhs.delta === 0) {
      return { kind: "cmp", onTrueMin: 0, onTrueMax: 0, onFalseMin: 1, onFalseMax: null };
    }
    return TOP_MEAS;
  }
  // Binary comparisons between `M_0` (delta === 0) and a non-negative constant `c`
  let swapped = false;
  let cVal: number | null = null;
  if (lhs.kind === "measure" && lhs.delta === 0 && rhs.kind === "const" && rhs.value >= 0) {
    cVal = rhs.value;
  } else if (rhs.kind === "measure" && rhs.delta === 0 && lhs.kind === "const" && lhs.value >= 0) {
    cVal = lhs.value;
    swapped = true;
  } else {
    return TOP_MEAS;
  }
  const c = cVal;
  // Normalize opcode to canonical relation `M_0 REL c`
  let rel: "eq" | "ne" | "lt" | "le" | "gt" | "ge" | null = null;
  if (op === 0x46 || op === 0x51) rel = "eq";
  else if (op === 0x47 || op === 0x52) rel = "ne";
  else if (op === 0x48 || op === 0x49 || op === 0x53 || op === 0x54) rel = swapped ? "gt" : "lt";
  else if (op === 0x4a || op === 0x4b || op === 0x55 || op === 0x56) rel = swapped ? "lt" : "gt";
  else if (op === 0x4c || op === 0x4d || op === 0x57 || op === 0x58) rel = swapped ? "ge" : "le";
  else if (op === 0x4e || op === 0x4f || op === 0x59 || op === 0x5a) rel = swapped ? "le" : "ge";
  if (rel === null) return TOP_MEAS;

  if (rel === "eq") {
    return { kind: "cmp", onTrueMin: c, onTrueMax: c, onFalseMin: c === 0 ? 1 : null, onFalseMax: null };
  }
  if (rel === "ne") {
    return { kind: "cmp", onTrueMin: c === 0 ? 1 : null, onTrueMax: null, onFalseMin: c, onFalseMax: c };
  }
  if (rel === "lt") {
    return { kind: "cmp", onTrueMin: null, onTrueMax: c > 0 ? c - 1 : -1, onFalseMin: c, onFalseMax: null };
  }
  if (rel === "le") {
    return { kind: "cmp", onTrueMin: null, onTrueMax: c, onFalseMin: c + 1, onFalseMax: null };
  }
  if (rel === "gt") {
    return { kind: "cmp", onTrueMin: c + 1, onTrueMax: null, onFalseMin: null, onFalseMax: c };
  }
  // ge
  return { kind: "cmp", onTrueMin: c, onTrueMax: null, onFalseMin: null, onFalseMax: c > 0 ? c - 1 : -1 };
}

function popStack(st: MeasVal[]): MeasVal {
  return st.length > 0 ? st.pop()! : TOP_MEAS;
}

/**
 * Abstractly verifies strict measure decrease (`0 <= arg <= M_0 - 1`) at every recursive
 * `call` / `call_indirect` site inside `fnIdx`, and (when `requireEntryUpperBound` is true)
 * verifies that `M_0 <= maxDepth` is guarded along every path reaching a recursive call.
 */
function verifySccMemberMeasure(
  fnIdx: number,
  body: WasmDecodedCodeBody,
  ft: WasmFuncType,
  spec: WasmRecursionSpec,
  sccSet: Set<number>,
  allFuncTypes: WasmFuncType[],
  specByFunc: Map<number, WasmRecursionSpec>,
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => number[],
  requireEntryUpperBound: boolean,
): WasmCallGraphCheckResult | null {
  const numParams = ft.params.length;
  let totalLocals = numParams;
  for (let i = 0; i < body.locals.length; i++) {
    totalLocals += body.locals[i]!.count;
  }

  type CtrlFrame = {
    kind: "func" | "block" | "loop" | "if";
    baseHeight: number;
    savedLocals: MeasVal[];
    savedMin: number;
    savedMax: number | null;
    elseMin: number;
    elseMax: number | null;
    hasElse: boolean;
    thenLocals: MeasVal[] | null;
    thenDead: boolean;
    dead: boolean;
    thenMin: number;
    thenMax: number | null;
    postMin: number;
    postMax: number | null;
    hasPost: boolean;
  };

  const locals: MeasVal[] = [];
  for (let i = 0; i < totalLocals; i++) {
    if (i === spec.measureParam) {
      locals.push({ kind: "measure", delta: 0, nonNeg: true });
    } else if (i < numParams) {
      locals.push(TOP_MEAS);
    } else {
      locals.push({ kind: "const", value: 0 });
    }
  }
  const vstack: MeasVal[] = [];
  let curMin = 0; // proven lower bound on entry measure `M_0`
  let curMax: number | null = null; // proven upper bound on entry measure `M_0`
  const ctrl: CtrlFrame[] = [
    {
      kind: "func",
      baseHeight: 0,
      savedLocals: locals.slice(),
      savedMin: 0,
      savedMax: null,
      elseMin: 0,
      elseMax: null,
      hasElse: false,
      thenLocals: null,
      thenDead: false,
      dead: false,
      thenMin: 0,
      thenMax: null,
      postMin: 0,
      postMax: null,
      hasPost: false,
    },
  ];

  const refineMin = (a: number, b: number | null): number => (b !== null && b > a ? b : a);
  const refineMax = (a: number | null, b: number | null): number | null => {
    if (a === null) return b;
    if (b === null) return a;
    return b < a ? b : a;
  };

  const checkRecursiveCallArgs = (
    targetFn: number,
    args: readonly MeasVal[],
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
    if (requireEntryUpperBound && (curMax === null || curMax > spec.maxDepth)) {
      return failRec(
        "recursion-entry-unbounded",
        `exported recursive function ${String(fnIdx)} must guard measure parameter ${String(spec.measureParam)} <= ${String(spec.maxDepth)} before recursing`,
        fnIdx,
        insn,
        "bounded-recursion",
      );
    }
    const arg = args[targetSpec.measureParam] ?? TOP_MEAS;
    if (arg.kind !== "measure" || arg.delta > -1 || !arg.nonNeg) {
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
    const op = insn.opcode;
    const top = ctrl[ctrl.length - 1]!;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      let cond: MeasVal = TOP_MEAS;
      if (op === 0x04) {
        cond = top.dead ? TOP_MEAS : popStack(vstack);
      }
      const nextMin: number =
        op === 0x04 && cond.kind === "cmp" ? refineMin(curMin, cond.onTrueMin) : curMin;
      const nextMax: number | null =
        op === 0x04 && cond.kind === "cmp" ? refineMax(curMax, cond.onTrueMax) : curMax;
      const elseMin: number =
        op === 0x04 && cond.kind === "cmp" ? refineMin(curMin, cond.onFalseMin) : curMin;
      const elseMax: number | null =
        op === 0x04 && cond.kind === "cmp" ? refineMax(curMax, cond.onFalseMax) : curMax;
      if (op === 0x03) {
        // Loop header: conservatively widen locals mutated inside loop body.
        for (let li = 0; li < locals.length; li++) {
          if (li !== spec.measureParam) locals[li] = TOP_MEAS;
        }
      }
      ctrl.push({
        kind: op === 0x02 ? "block" : op === 0x03 ? "loop" : "if",
        baseHeight: vstack.length,
        savedLocals: locals.slice(),
        savedMin: curMin,
        savedMax: curMax,
        elseMin,
        elseMax,
        hasElse: false,
        thenLocals: null,
        thenDead: false,
        dead: top.dead,
        thenMin: nextMin,
        thenMax: nextMax,
        postMin: curMin,
        postMax: curMax,
        hasPost: false,
      });
      curMin = nextMin;
      curMax = nextMax;
      continue;
    }

    if (op === 0x05) {
      // `else`
      if (top.kind === "if") {
        top.thenLocals = locals.slice();
        top.thenDead = top.dead;
        top.thenMin = curMin;
        top.thenMax = curMax;
        top.hasElse = true;
        top.dead = ctrl.length >= 2 ? ctrl[ctrl.length - 2]!.dead : false;
        vstack.length = top.baseHeight;
        for (let li = 0; li < locals.length; li++) {
          locals[li] = top.savedLocals[li] ?? TOP_MEAS;
        }
        curMin = top.elseMin;
        curMax = top.elseMax;
      }
      continue;
    }

    if (op === 0x0b) {
      if (ctrl.length <= 1) break;
      const fin = ctrl.pop()!;
      const parent = ctrl[ctrl.length - 1]!;
      if (fin.kind === "if") {
        if (!fin.hasElse) {
          // Implicit `else`: if `then` terminated (returned/branched), continuation has the `else` bounds!
          if (fin.dead) {
            for (let li = 0; li < locals.length; li++) {
              locals[li] = fin.savedLocals[li] ?? TOP_MEAS;
            }
            curMin = fin.elseMin;
            curMax = fin.elseMax;
          } else {
            for (let li = 0; li < locals.length; li++) {
              locals[li] = joinMeas(locals[li] ?? TOP_MEAS, fin.savedLocals[li] ?? TOP_MEAS);
            }
            curMin = Math.min(curMin, fin.elseMin);
            curMax =
              curMax !== null && fin.elseMax !== null ? Math.max(curMax, fin.elseMax) : null;
          }
        } else {
          const thenDead = fin.thenDead;
          const elseDead = fin.dead;
          if (thenDead && elseDead) {
            parent.dead = true;
          } else if (thenDead) {
            // Keep else locals, curMin, curMax as-is.
          } else if (elseDead) {
            for (let li = 0; li < locals.length; li++) {
              locals[li] = (fin.thenLocals !== null ? fin.thenLocals[li] : TOP_MEAS) ?? TOP_MEAS;
            }
            curMin = fin.thenMin;
            curMax = fin.thenMax;
          } else {
            for (let li = 0; li < locals.length; li++) {
              locals[li] = joinMeas(
                (fin.thenLocals !== null ? fin.thenLocals[li] : TOP_MEAS) ?? TOP_MEAS,
                locals[li] ?? TOP_MEAS,
              );
            }
            curMin = Math.min(fin.thenMin, curMin);
            curMax =
              fin.thenMax !== null && curMax !== null ? Math.max(fin.thenMax, curMax) : null;
          }
        }
      } else if (fin.hasPost) {
        if (fin.dead) {
          curMin = fin.postMin;
          curMax = fin.postMax;
        } else {
          curMin = Math.min(curMin, fin.postMin);
          curMax = curMax !== null && fin.postMax !== null ? Math.max(curMax, fin.postMax) : null;
        }
      }
      // Restore stack height for block result (pushed conservatively as TOP_MEAS if block produces a value).
      let hasResult = false;
      if (fin.kind !== "func") {
        // Check if value remained on stack above baseHeight.
        hasResult = vstack.length > fin.baseHeight;
      }
      const resVal = hasResult ? vstack[vstack.length - 1]! : null;
      vstack.length = fin.baseHeight;
      if (hasResult) vstack.push(resVal ?? TOP_MEAS);
      continue;
    }

    if (top.dead) continue;

    if (op === 0x00 || op === 0x0c || op === 0x0e || op === 0x0f) {
      top.dead = true;
      continue;
    }
    if (op === 0x0d && insn.imm.kind === "u32") {
      // `br_if depth`: pop condition; on fallthrough (false), apply `onFalse` refinement!
      const cond = popStack(vstack);
      if (cond.kind === "cmp") {
        const targetIdx = ctrl.length - 1 - insn.imm.value;
        if (targetIdx >= 0 && targetIdx < ctrl.length) {
          const tf = ctrl[targetIdx]!;
          const tMin = refineMin(curMin, cond.onTrueMin);
          const tMax = refineMax(curMax, cond.onTrueMax);
          if (!tf.hasPost) {
            tf.postMin = tMin;
            tf.postMax = tMax;
            tf.hasPost = true;
          } else {
            tf.postMin = Math.min(tf.postMin, tMin);
            tf.postMax = tf.postMax !== null && tMax !== null ? Math.max(tf.postMax, tMax) : null;
          }
        }
        curMin = refineMin(curMin, cond.onFalseMin);
        curMax = refineMax(curMax, cond.onFalseMax);
      }
      continue;
    }
    if (op === 0x01) continue; // nop
    if (op === 0x1a) { popStack(vstack); continue; } // drop
    if (op === 0x1b || op === 0x1c) {
      // select
      popStack(vstack);
      const b = popStack(vstack);
      const a = popStack(vstack);
      vstack.push(joinMeas(a, b));
      continue;
    }

    // Constants
    if (op === 0x41 || op === 0x42) {
      const c = constOfInsn(insn);
      vstack.push(c !== null ? { kind: "const", value: c } : TOP_MEAS);
      continue;
    }
    if (op === 0x43 || op === 0x44) {
      vstack.push(TOP_MEAS);
      continue;
    }

    // Locals
    if (op === 0x20 && insn.imm.kind === "u32") {
      vstack.push(locals[insn.imm.value] ?? TOP_MEAS);
      continue;
    }
    if (op === 0x21 && insn.imm.kind === "u32") {
      const v = popStack(vstack);
      if (insn.imm.value < locals.length) locals[insn.imm.value] = v;
      continue;
    }
    if (op === 0x22 && insn.imm.kind === "u32") {
      const v = vstack.length > 0 ? vstack[vstack.length - 1]! : TOP_MEAS;
      if (insn.imm.value < locals.length) locals[insn.imm.value] = v;
      continue;
    }

    // Globals & memory ops (pop/push conservative TOP_MEAS)
    if (op === 0x23) { vstack.push(TOP_MEAS); continue; }
    if (op === 0x24) { popStack(vstack); continue; }
    if (op >= 0x28 && op <= 0x35) { popStack(vstack); vstack.push(TOP_MEAS); continue; }
    if (op >= 0x36 && op <= 0x3e) { popStack(vstack); popStack(vstack); continue; }
    if (op === 0x3f) { vstack.push(TOP_MEAS); continue; }
    if (op === 0x40) { popStack(vstack); vstack.push(TOP_MEAS); continue; }

    // Comparisons (unary eqz & binary)
    if (op === 0x45 || op === 0x50) {
      const a = popStack(vstack);
      vstack.push(cmpPredicate(op, a, TOP_MEAS));
      continue;
    }
    if ((op >= 0x46 && op <= 0x4f) || (op >= 0x51 && op <= 0x5a)) {
      const b = popStack(vstack);
      const a = popStack(vstack);
      vstack.push(cmpPredicate(op, a, b));
      continue;
    }
    if (op >= 0x5b && op <= 0x66) {
      popStack(vstack);
      popStack(vstack);
      vstack.push(TOP_MEAS);
      continue;
    }

    // Arithmetic on measure: sub (`0x6b` i32.sub, `0x7d` i64.sub), add (`0x6a`, `0x7c`), shr_u (`0x76`, `0x88`)
    if (op === 0x6b || op === 0x7d) {
      const b = popStack(vstack);
      const a = popStack(vstack);
      if (a.kind === "measure" && b.kind === "const" && b.value >= 1) {
        const nextDelta = a.delta - b.value;
        // Proven non-negative iff `curMin + nextDelta >= 0` (eliminating unsigned wraparound!).
        const nonNeg = curMin + nextDelta >= 0;
        vstack.push({ kind: "measure", delta: nextDelta, nonNeg });
      } else if (a.kind === "const" && b.kind === "const") {
        vstack.push({ kind: "const", value: a.value - b.value });
      } else {
        vstack.push(TOP_MEAS);
      }
      continue;
    }
    if (op === 0x6a || op === 0x7c) {
      const b = popStack(vstack);
      const a = popStack(vstack);
      if (a.kind === "measure" && b.kind === "const" && b.value < 0) {
        const nextDelta = a.delta + b.value;
        const nonNeg = curMin + nextDelta >= 0;
        vstack.push({ kind: "measure", delta: nextDelta, nonNeg });
      } else if (a.kind === "const" && b.kind === "const") {
        vstack.push({ kind: "const", value: a.value + b.value });
      } else {
        vstack.push(TOP_MEAS);
      }
      continue;
    }
    if (op === 0x76 || op === 0x88) {
      // `i32.shr_u` / `i64.shr_u`: for `M_0 >= 1` and effective shift `k >= 1`, `0 <= (M_0 >> k) <= M_0 - 1`!
      const b = popStack(vstack);
      const a = popStack(vstack);
      const eff = b.kind === "const" ? (op === 0x76 ? b.value & 31 : b.value & 63) : 0;
      if (a.kind === "measure" && a.delta === 0 && eff > 0 && curMin >= 1) {
        vstack.push({ kind: "measure", delta: -1, nonNeg: true });
      } else {
        vstack.push(TOP_MEAS);
      }
      continue;
    }

    // Calls: direct `call` (0x10) and `call_indirect` (0x11)
    if (op === 0x10 && insn.imm.kind === "u32") {
      const targetFn = insn.imm.value;
      const calleeFt = allFuncTypes[targetFn];
      const nArgs = calleeFt !== undefined ? calleeFt.params.length : 0;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popStack(vstack);
      if (sccSet.has(targetFn)) {
        const err = checkRecursiveCallArgs(targetFn, args, insn);
        if (err !== null) return err;
      }
      const nRes = calleeFt !== undefined ? calleeFt.results.length : 0;
      for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      continue;
    }
    if (op === 0x11 && insn.imm.kind === "call_indirect") {
      popStack(vstack); // table index
      const targets = resolveIndirectTargets(insn.imm.typeIndex, insn.imm.tableIndex);
      const firstFt = targets.length > 0 ? allFuncTypes[targets[0]!] : undefined;
      const nArgs = firstFt !== undefined ? firstFt.params.length : 0;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popStack(vstack);
      for (let ti = 0; ti < targets.length; ti++) {
        const targetFn = targets[ti] as number;
        if (sccSet.has(targetFn)) {
          const err = checkRecursiveCallArgs(targetFn, args, insn);
          if (err !== null) return err;
        }
      }
      const nRes = firstFt !== undefined ? firstFt.results.length : 0;
      for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      continue;
    }

    // Other unary / binary numeric ops: conservatively preserve stack depth.
    if (
      (op >= 0x67 && op <= 0x69) ||
      (op >= 0x79 && op <= 0x7b) ||
      (op >= 0x8b && op <= 0x91) ||
      (op >= 0x99 && op <= 0x9f) ||
      (op >= 0xa7 && op <= 0xc4)
    ) {
      popStack(vstack);
      vstack.push(TOP_MEAS);
      continue;
    }
    if (
      (op >= 0x6c && op <= 0x78) ||
      (op >= 0x7e && op <= 0x8a) ||
      (op >= 0x92 && op <= 0x98) ||
      (op >= 0xa0 && op <= 0xa6)
    ) {
      popStack(vstack);
      popStack(vstack);
      vstack.push(TOP_MEAS);
      continue;
    }
  }
  return null;
}

/**
 * Verifies that every non-SCC caller invoking a function in `cyclicSccByFunc` passes a
 * proven constant `0 <= arg <= targetSpec.maxDepth` (unless the callee itself guards `M_0 <= maxDepth`).
 */
function verifyExternalCallerBounds(
  callerFn: number,
  body: WasmDecodedCodeBody,
  allFuncTypes: WasmFuncType[],
  specByFunc: Map<number, WasmRecursionSpec>,
  cyclicFuncs: Set<number>,
  calleeHasEntryGuard: Set<number>,
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => number[],
): WasmCallGraphCheckResult | null {
  const vstack: MeasVal[] = [];
  const insns = body.insns;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const op = insn.opcode;
    if (op === 0x41 || op === 0x42) {
      const c = constOfInsn(insn);
      vstack.push(c !== null ? { kind: "const", value: c } : TOP_MEAS);
      continue;
    }
    if (op === 0x10 && insn.imm.kind === "u32") {
      const targetFn = insn.imm.value;
      const ft = allFuncTypes[targetFn];
      const nArgs = ft !== undefined ? ft.params.length : 0;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popStack(vstack);
      if (cyclicFuncs.has(targetFn) && !calleeHasEntryGuard.has(targetFn)) {
        const spec = specByFunc.get(targetFn)!;
        const arg = args[spec.measureParam] ?? TOP_MEAS;
        if (arg.kind !== "const" || arg.value < 0 || arg.value > spec.maxDepth) {
          return failRec(
            "recursion-entry-unbounded",
            `caller function ${String(callerFn)} invokes recursive function ${String(targetFn)} without proving 0 <= measure <= ${String(spec.maxDepth)}`,
            callerFn,
            insn,
            "bounded-recursion",
          );
        }
      }
      const nRes = ft !== undefined ? ft.results.length : 0;
      for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      continue;
    }
    if (op === 0x11 && insn.imm.kind === "call_indirect") {
      popStack(vstack);
      const targets = resolveIndirectTargets(insn.imm.typeIndex, insn.imm.tableIndex);
      const firstFt = targets.length > 0 ? allFuncTypes[targets[0]!] : undefined;
      const nArgs = firstFt !== undefined ? firstFt.params.length : 0;
      const args: MeasVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_MEAS);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popStack(vstack);
      for (let ti = 0; ti < targets.length; ti++) {
        const targetFn = targets[ti] as number;
        if (cyclicFuncs.has(targetFn) && !calleeHasEntryGuard.has(targetFn)) {
          const spec = specByFunc.get(targetFn)!;
          const arg = args[spec.measureParam] ?? TOP_MEAS;
          if (arg.kind !== "const" || arg.value < 0 || arg.value > spec.maxDepth) {
            return failRec(
              "recursion-entry-unbounded",
              `caller function ${String(callerFn)} indirectly invokes recursive function ${String(targetFn)} without proving 0 <= measure <= ${String(spec.maxDepth)}`,
              callerFn,
              insn,
              "bounded-recursion",
            );
          }
        }
      }
      const nRes = firstFt !== undefined ? firstFt.results.length : 0;
      for (let r = 0; r < nRes; r++) vstack.push(TOP_MEAS);
      continue;
    }
    if (op === 0x20 || op === 0x23 || op === 0x3f || op === 0x43 || op === 0x44) {
      vstack.push(TOP_MEAS);
    } else if (op === 0x1a || op === 0x21 || op === 0x24 || op === 0x04 || op === 0x0d) {
      popStack(vstack);
    } else if (op >= 0x36 && op <= 0x3e) {
      popStack(vstack);
      popStack(vstack);
    } else if (
      (op >= 0x46 && op <= 0x4f) ||
      (op >= 0x51 && op <= 0x66) ||
      (op >= 0x6a && op <= 0x78) ||
      (op >= 0x7c && op <= 0x8a) ||
      (op >= 0x92 && op <= 0x98) ||
      (op >= 0xa0 && op <= 0xa6)
    ) {
      popStack(vstack);
      popStack(vstack);
      vstack.push(TOP_MEAS);
    } else if (op === 0x1b || op === 0x1c) {
      popStack(vstack);
      popStack(vstack);
      popStack(vstack);
      vstack.push(TOP_MEAS);
    } else if (op === 0x05 || op === 0x0b) {
      vstack.length = 0;
    }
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
  const codes = mod.codes;

  // 1. Iterative Tarjan SCC decomposition over all nodes reachable from `roots`.
  // Produces SCCs in reverse topological order (callees before callers!).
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

  // 3. Composed call-depth DP across the SCC DAG (sccs are ALREADY in callee-first order!).
  let composedMaxDepth = 0;
  for (let si = 0; si < sccs.length; si++) {
    const scc = sccs[si]!;
    let maxChildCross = 0;
    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const edges = adjacency.get(fn);
      if (edges === undefined) continue;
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

  // 4. Certify linear call multiplicity, strict measure decrease, and entry bounds for every cyclic SCC.
  const calleeHasEntryGuard = new Set<number>();
  for (let si = 0; si < sccs.length; si++) {
    if ((sccOwnDepth[si] as number) === 0) continue;
    const scc = sccs[si]!;
    const sccSet = new Set<number>();
    for (let mi = 0; mi < scc.length; mi++) sccSet.add(scc[mi]!);

    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const body = codes[fn - importedFuncs]!;
      const ft = allFuncTypes[fn]!;
      const spec = specByFunc.get(fn)!;

      const multErr = checkLinearMultiplicity(fn, body.insns, sccSet, resolveIndirectTargets);
      if (multErr !== null) return multErr;

      const isPublicEntry = exportedFuncs.has(fn) || startFunc === fn;
      // Check first whether `fn` itself guards `M_0 <= maxDepth` before recursing.
      const withGuardErr = verifySccMemberMeasure(
        fn,
        body,
        ft,
        spec,
        sccSet,
        allFuncTypes,
        specByFunc,
        resolveIndirectTargets,
        true,
      );
      if (withGuardErr === null) {
        calleeHasEntryGuard.add(fn);
      } else if (isPublicEntry) {
        return withGuardErr;
      } else {
        // Non-exported internal helper: still must prove strict decrease & non-underflow,
        // and external callers will be checked for constant `0 <= arg <= maxDepth`.
        const withoutGuardErr = verifySccMemberMeasure(
          fn,
          body,
          ft,
          spec,
          sccSet,
          allFuncTypes,
          specByFunc,
          resolveIndirectTargets,
          false,
        );
        if (withoutGuardErr !== null) return withoutGuardErr;
      }
    }
  }

  // 5. Verify external (non-SCC) callers entering any cyclic SCC member without its own entry guard.
  if (cyclicSccCount > 0) {
    for (let si = 0; si < sccs.length; si++) {
      const scc = sccs[si]!;
      for (let mi = 0; mi < scc.length; mi++) {
        const fn = scc[mi]!;
        if (cyclicFuncs.has(fn)) continue;
        const codeIdx = fn - importedFuncs;
        if (codeIdx < 0 || codeIdx >= codes.length) continue;
        const edges = adjacency.get(fn);
        if (edges === undefined) continue;
        let callsCyclic = false;
        for (let ei = 0; ei < edges.length; ei++) {
          if (cyclicFuncs.has(edges[ei] as number)) {
            callsCyclic = true;
            break;
          }
        }
        if (!callsCyclic) continue;
        const callerErr = verifyExternalCallerBounds(
          fn,
          codes[codeIdx]!,
          allFuncTypes,
          specByFunc,
          cyclicFuncs,
          calleeHasEntryGuard,
          resolveIndirectTargets,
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
