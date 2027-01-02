/**
 * Fail-closed WebAssembly bounded recursion certification.
 *
 * Unifies call-graph cycle, depth, and total-work verification across `verify-leaf.ts`.
 * When `recursion` is omitted, ANY cycle fails closed with `call-cycle` and
 * acyclic call depth is checked against `profile.maxCallDepth`.
 *
 * When opt-in `recursion` is declared:
 *   1. Decomposes the reachable call graph (direct `call`/`return_call` + resolved
 *      `call_indirect`/`return_call_indirect`) into Tarjan strongly connected components (SCCs)
 *      in callee-first condensation order (Tarjan 1972).
 *   2. Every cyclic SCC member must declare a valid integer (`i32` or `i64`) `measureParam`
 *      (and optional same-type `measureHiParam` for `hi - lo` interval measures) and share a
 *      common `maxDepth` (plus optional `maxMeasure` and `maxWork`).
 *   3. All-tail O(1)-stack cycles (W3C WebAssembly Core 3.0 §4.4.8 Tail Calls): ONLY a cyclic
 *      SCC whose EVERY intra-SCC edge is `return_call` / `return_call_indirect` contributes 0
 *      additional call-stack frames (`maxDepth` is still enforced as a finite termination step
 *      bound `<= MAX_TAIL_RECURSION_STEPS`, local engineering choice). Any mixed or non-tail SCC
 *      remains bounded by `profile.maxCallDepth` across the composed SCC DAG.
 *   4. Call-multiplicity & work-bounded tree recursion: by default, every function inside a
 *      cyclic SCC may execute at most ONE recursive call edge per dynamic path (no non-tail
 *      recursive calls inside loops, failing closed with `recursive-branching-multiplicity`).
 *      When an explicit `maxWork` budget is declared (local engineering choice, capped at
 *      `MAX_RECURSION_WORK`), branching tree recursion is accepted ONLY when worst-case total
 *      invocations `sum_{k=0}^{maxSteps} B^k` (and composed child-SCC work) fit within `maxWork`,
 *      failing closed with `recursion-work-exceeded` otherwise.
 *   5. Strict well-founded measure decrease & non-underflow (Floyd 1967): every recursive
 *      edge targeting an SCC member must pass a proven non-negative measure strictly smaller
 *      than the entry measure (`0 <= M' <= M_0 - 1` for single-param `M_0` or `hi - lo`),
 *      supporting `-c`, `+(-c)`, `shr_u`, and `div_u >= 2`, with exact stack arity for `0xfc`,
 *      `0xfd`, and `0xfe` opcodes (W3C WebAssembly Core 2.0/3.0 §4.4) so SIMD/trunc_sat/atomic
 *      ops preserve unrelated stack entries while unknown opcodes still fail closed. When every
 *      intra-SCC edge shrinks by a proven divisor `d >= 2`, logarithmic activation bounds
 *      explicitly count the base activation (`maxLogRecursiveSteps(U, d) + 1`).
 *   6. Bounded entry (Cousot & Cousot 1977 interval abstract interpretation): every public SCC
 *      entry (exported, start, or funcref-escaped) must guard `0 <= M_0 <= allowedEntryMax`
 *      before recursing, and EVERY cross-SCC caller entering an unguarded cyclic SCC must prove
 *      `0 <= arg <= allowedEntryMax` across constants, locals, and branch guards, failing closed
 *      with `recursion-entry-unbounded`.
 */
import type { WasmBlockType, WasmDecodedCodeBody, WasmDecodedModule, WasmInsn } from "./decode.ts";
import { WASM_MODULE_SLOT_MAX_BYTES, type WasmFuncType } from "./types.ts";

/** Maximum deterministic step cap for all-tail O(1)-stack cyclic SCCs (local engineering choice). */
export const MAX_TAIL_RECURSION_STEPS = 1_048_576;

/** Maximum deterministic total-invocation work cap for branching tree recursion (local engineering choice). */
export const MAX_RECURSION_WORK = 1_000_000;

export type WasmRecursionSpec = {
  /** 0-based parameter index of the non-negative integer measure (`i32` or `i64`), or `lo` when `measureHiParam` is set. */
  readonly measureParam: number;
  /** Optional 0-based parameter index of `hi` for an interval measure `hi - lo` (`0 <= lo <= hi`). */
  readonly measureHiParam?: number;
  /**
   * Maximum recursive call nesting depth (`1 <= maxDepth <= profile.maxCallDepth` for non-tail
   * cycles, or finite step bound `1 <= maxDepth <= MAX_TAIL_RECURSION_STEPS` for all-tail cycles).
   */
  readonly maxDepth: number;
  /**
   * Optional upper bound on entry measure `M_0` when logarithmic shrinking (`div_u`/`shr_u`)
   * proves total activations `<= maxDepth` even though `M_0 > maxDepth`.
   */
  readonly maxMeasure?: number;
  /**
   * Optional explicit total-work (total recursive invocation count) cap for branching tree
   * recursion (local engineering choice; when omitted, linear multiplicity <= 1 is enforced).
   */
  readonly maxWork?: number;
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
  readonly maxStackDepth?: number;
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

/**
 * Parses CLI `--recursion <paramIdx>:<maxDepth>[,hi=<idx>][,max-measure=<N>][,max-work=<N>]`
 * cleanly, returning null on invalid syntax or duplicate/out-of-range options.
 */
export function parseWasmRecursionFlag(raw: string): WasmRecursionSpec | null {
  const parts = raw.split(",");
  const head = parts[0];
  if (head === undefined || head.length === 0) return null;
  const colon = head.indexOf(":");
  if (colon <= 0 || colon !== head.lastIndexOf(":")) return null;
  const pStr = head.slice(0, colon);
  const dStr = head.slice(colon + 1);
  if (!/^[0-9]+$/.test(pStr) || !/^[0-9]+$/.test(dStr)) return null;
  const measureParam = Number(pStr);
  const maxDepth = Number(dStr);
  if (!Number.isSafeInteger(measureParam) || !Number.isSafeInteger(maxDepth)) return null;
  if (measureParam < 0 || measureParam > 999 || maxDepth < 1 || maxDepth > MAX_TAIL_RECURSION_STEPS) return null;

  let measureHiParam: number | undefined = undefined;
  let maxMeasure: number | undefined = undefined;
  let maxWork: number | undefined = undefined;
  for (let i = 1; i < parts.length; i++) {
    const kv = parts[i]!;
    const eq = kv.indexOf("=");
    if (eq <= 0 || eq !== kv.lastIndexOf("=")) return null;
    const key = kv.slice(0, eq);
    const valStr = kv.slice(eq + 1);
    if (!/^[0-9]+$/.test(valStr)) return null;
    const val = Number(valStr);
    if (!Number.isSafeInteger(val)) return null;
    if (key === "hi") {
      if (measureHiParam !== undefined || val < 0 || val > 255 || val === measureParam) return null;
      measureHiParam = val;
    } else if (key === "max-measure") {
      if (maxMeasure !== undefined || val < 1 || val > Number.MAX_SAFE_INTEGER) return null;
      maxMeasure = val;
    } else if (key === "max-work") {
      if (maxWork !== undefined || val < 1 || val > MAX_RECURSION_WORK) return null;
      maxWork = val;
    } else {
      return null;
    }
  }

  if (measureHiParam === undefined && maxMeasure === undefined && maxWork === undefined) {
    return { measureParam, maxDepth };
  }
  const spec: {
    measureParam: number;
    maxDepth: number;
    measureHiParam?: number;
    maxMeasure?: number;
    maxWork?: number;
  } = { measureParam, maxDepth };
  if (measureHiParam !== undefined) spec.measureHiParam = measureHiParam;
  if (maxMeasure !== undefined) spec.maxMeasure = maxMeasure;
  if (maxWork !== undefined) spec.maxWork = maxWork;
  return spec;
}

export type WasmOpStackArity = {
  readonly pops: number;
  readonly pushes: number;
};

function isSimdBinarySubOpcode(sub: number): boolean {
  if (sub >= 35 && sub <= 76) return true;
  if (sub >= 78 && sub <= 81) return true;
  if (sub === 101 || sub === 102) return true;
  if (sub >= 110 && sub <= 115) return true;
  if ((sub >= 118 && sub <= 121) || sub === 123) return true;
  if (sub === 130 || sub === 133 || sub === 134) return true;
  if ((sub >= 142 && sub <= 147) || (sub >= 149 && sub <= 153) || (sub >= 155 && sub <= 159)) return true;
  if (sub === 174 || sub === 177 || (sub >= 181 && sub <= 186) || (sub >= 188 && sub <= 191)) return true;
  if (sub === 206 || sub === 209 || (sub >= 213 && sub <= 223)) return true;
  if (sub >= 228 && sub <= 235) return true;
  if (sub >= 240 && sub <= 247) return true;
  return false;
}

function isSimdUnarySubOpcode(sub: number): boolean {
  if (sub === 77 || sub === 94 || sub === 95) return true;
  if (sub === 96 || sub === 97 || sub === 98) return true;
  if (sub >= 103 && sub <= 106) return true;
  if (sub === 116 || sub === 117 || sub === 122) return true;
  if (sub >= 124 && sub <= 129) return true;
  if (sub >= 135 && sub <= 138) return true;
  if (sub === 148) return true;
  if (sub === 160 || sub === 161) return true;
  if (sub >= 167 && sub <= 170) return true;
  if (sub === 192 || sub === 193) return true;
  if (sub >= 199 && sub <= 202) return true;
  if (sub === 224 || sub === 225 || sub === 227) return true;
  if (sub === 236 || sub === 237 || sub === 239) return true;
  if (sub >= 248 && sub <= 255) return true;
  return false;
}

/**
 * Exact WebAssembly operand-stack arity `{ pops, pushes }` for table/reference opcodes
 * (`0x25`, `0x26`, `0xd0..0xd2`) and prefixed opcodes (`0xfc` saturating trunc / bulk /
 * wide-arithmetic, `0xfd` Fixed-Width & Relaxed SIMD, `0xfe` Threads/Atomics) per
 * W3C WebAssembly Core 2.0 / 3.0 §4.4. Returns `null` on any unrecognized opcode so
 * callers fail closed by wiping the abstract frame stack.
 */
export function wasmPrefixedOpStackArity(op: number, sub: number | null): WasmOpStackArity | null {
  if (op === 0x25 || op === 0xd1) return { pops: 1, pushes: 1 };
  if (op === 0x26) return { pops: 2, pushes: 0 };
  if (op === 0xd0 || op === 0xd2) return { pops: 0, pushes: 1 };

  if (op === 0xfc) {
    if (sub === null) return null;
    if (sub >= 0 && sub <= 7) return { pops: 1, pushes: 1 };
    if (sub === 8 || sub === 10 || sub === 11 || sub === 12 || sub === 14 || sub === 17) {
      return { pops: 3, pushes: 0 };
    }
    if (sub === 9 || sub === 13) return { pops: 0, pushes: 0 };
    if (sub === 15) return { pops: 2, pushes: 1 };
    if (sub === 16) return { pops: 0, pushes: 1 };
    if (sub === 19 || sub === 20) return { pops: 4, pushes: 2 };
    if (sub === 21 || sub === 22) return { pops: 2, pushes: 2 };
    return null;
  }

  if (op === 0xfd) {
    if (sub === null) return null;
    if ((sub >= 0 && sub <= 10) || sub === 92 || sub === 93) return { pops: 1, pushes: 1 };
    if (sub === 11 || (sub >= 88 && sub <= 91)) return { pops: 2, pushes: 0 };
    if (sub === 12) return { pops: 0, pushes: 1 };
    if (sub === 13 || sub === 14) return { pops: 2, pushes: 1 };
    if (sub >= 15 && sub <= 20) return { pops: 1, pushes: 1 };
    if (
      sub === 21 || sub === 22 || sub === 24 || sub === 25 ||
      sub === 27 || sub === 29 || sub === 31 || sub === 33
    ) {
      return { pops: 1, pushes: 1 };
    }
    if (sub === 23 || sub === 26 || sub === 28 || sub === 30 || sub === 32 || sub === 34) {
      return { pops: 2, pushes: 1 };
    }
    if (sub === 82) return { pops: 3, pushes: 1 };
    if (
      sub === 83 ||
      sub === 99 || sub === 100 ||
      sub === 131 || sub === 132 ||
      sub === 163 || sub === 164 ||
      sub === 195 || sub === 196
    ) {
      return { pops: 1, pushes: 1 };
    }
    if (sub >= 84 && sub <= 87) return { pops: 2, pushes: 1 };
    if (
      sub === 107 || sub === 108 || sub === 109 ||
      sub === 139 || sub === 140 || sub === 141 ||
      sub === 171 || sub === 172 || sub === 173 ||
      sub === 203 || sub === 204 || sub === 205
    ) {
      return { pops: 2, pushes: 1 };
    }
    if (isSimdUnarySubOpcode(sub)) return { pops: 1, pushes: 1 };
    if (isSimdBinarySubOpcode(sub)) return { pops: 2, pushes: 1 };
    if (sub >= 0x101 && sub <= 0x104) return { pops: 1, pushes: 1 };
    if (sub === 0x100 || (sub >= 0x10d && sub <= 0x112)) return { pops: 2, pushes: 1 };
    if ((sub >= 0x105 && sub <= 0x10c) || sub === 0x113) return { pops: 3, pushes: 1 };
    return null;
  }

  if (op === 0xfe) {
    if (sub === null) return null;
    if (sub === 0x00) return { pops: 2, pushes: 1 };
    if (sub === 0x01 || sub === 0x02) return { pops: 3, pushes: 1 };
    if (sub === 0x03) return { pops: 0, pushes: 0 };
    if (sub >= 0x10 && sub <= 0x16) return { pops: 1, pushes: 1 };
    if (sub >= 0x17 && sub <= 0x1d) return { pops: 2, pushes: 0 };
    if (sub >= 0x1e && sub <= 0x47) return { pops: 2, pushes: 1 };
    if (sub >= 0x48 && sub <= 0x4e) return { pops: 3, pushes: 1 };
    return null;
  }

  return null;
}

/**
 * Exact maximum number of recursive reduction edges from `0 <= M <= maxMeasure` when every
 * edge proves `0 <= M' <= floor(M / divisor)` (`divisor >= 2`).
 * Total simultaneous activations (explicitly counting the base activation at `M = 0`) is `steps + 1`.
 */
function maxLogRecursiveSteps(maxMeasure: number, divisor: number): number {
  if (!Number.isSafeInteger(divisor) || divisor < 2) return 65;
  let steps = 0;
  let cur = maxMeasure;
  while (cur >= 1 && steps < 65) {
    cur = Math.floor(cur / divisor);
    steps += 1;
  }
  return steps;
}

/**
 * Exact maximum number of recursive reduction edges from the full 64-bit unsigned range
 * `[0, 2^64 - 1]` with `divisor >= 2`, using exact `(hi32, lo32)` integer division (no BigInt).
 * Charges `workBudget` per iteration and is structurally bounded to <= 64 iterations so it
 * can never hang even on wide shifts (`divisor >= 2^32`, e.g., `i64.shr_u 32`).
 * Returns `null` if `workBudget` is exhausted or `divisor < 2`.
 */
function maxLogRecursiveStepsU64Max(
  divisor: number,
  workBudget: { remaining: number } | null,
): number | null {
  if (!Number.isSafeInteger(divisor) || divisor < 2) return null;
  let hi = 0xffffffff;
  let lo = 0xffffffff;
  let steps = 0;
  while ((hi > 0 || lo > 0) && steps < 65) {
    if (workBudget !== null) {
      workBudget.remaining -= 1;
      if (workBudget.remaining < 0) return null;
    }
    if (hi === 0) {
      lo = Math.floor(lo / divisor);
    } else if (divisor >= 4294967296) {
      // Exact upper bound on floor((hi * 2^32 + lo) / divisor) for divisor >= 2^32:
      // for divisor === 2^32, quotient is `hi` (<= 0xffffffff); for divisor > 2^32, strictly smaller.
      const q =
        divisor === 4294967296
          ? hi
          : Math.min(hi, Math.floor((hi + 1) / (divisor / 4294967296)));
      hi = 0;
      lo = q;
    } else if (divisor <= 0x200000) {
      const qHi = Math.floor(hi / divisor);
      const remHi = hi - qHi * divisor;
      const combined = remHi * 4294967296 + lo;
      hi = qHi;
      lo = Math.floor(combined / divisor);
    } else {
      const qHi = Math.floor(hi / divisor);
      const remHi = hi - qHi * divisor;
      const hi16 = lo >>> 16;
      const lo16 = lo & 0xffff;
      const t1 = remHi * 65536 + hi16;
      const q1 = Math.floor(t1 / divisor);
      const r1 = t1 - q1 * divisor;
      const t2 = r1 * 65536 + lo16;
      const q2 = Math.floor(t2 / divisor);
      hi = qHi;
      lo = q1 * 65536 + q2;
    }
    steps += 1;
  }
  return hi === 0 && lo === 0 ? steps : null;
}

type CrossSccWorkResult =
  | {
      readonly ok: true;
      /** Worst-case sum of cross-SCC cyclic invocations along any dynamic path in one activation. */
      readonly maxCrossWork: number;
      /** True if a non-tail cross-SCC cyclic call occurs inside a loop or the sum overflows `cap`. */
      readonly unbounded: boolean;
      readonly offenderInsn: WasmInsn | null;
    }
  | { readonly ok: false; readonly failure: WasmRecursionFailure };

/**
 * Statically computes the worst-case SUM of cross-SCC cyclic-callee work executed along any
 * single dynamic path through `insns` (one activation of `fnIdx` in SCC `ownerSccId`).
 *
 * - Sequential cross-SCC calls (including repeated calls to the same child SCC and calls to
 *   multiple distinct child SCCs) are SUMMED.
 * - Mutually exclusive `if`/`else` arms and `br`/`br_if`/`br_table` exits take `max`.
 * - Any non-tail cross-SCC call to a cyclic-reaching callee inside a `loop` (or any call to
 *   a callee already marked `sccWorkUnbounded`) marks `unbounded: true` (fail closed).
 * - Any sum exceeding `cap` marks `unbounded: true` without integer overflow.
 */
function computeMaxCrossSccChildWorkPerActivation(
  fnIdx: number,
  ownerSccId: number,
  insns: WasmInsn[],
  sccIdOf: Map<number, number>,
  sccComposedWork: readonly number[],
  sccWorkUnbounded: readonly boolean[],
  allFuncTypes: WasmFuncType[],
  modTypes: WasmFuncType[],
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => readonly number[],
  indirectCostMemo: Map<string, { cost: number; unbounded: boolean }>,
  cap: number,
  workBudget: { remaining: number } | null,
): CrossSccWorkResult {
  const chargeCrossBudget = (units: number, insn: WasmInsn | null): CrossSccWorkResult | null => {
    if (workBudget === null) return null;
    workBudget.remaining -= units;
    if (workBudget.remaining < 0) {
      return {
        ok: false,
        failure: {
          code: "wasm-verify-budget",
          message: `module verification work budget exceeded during cross-SCC work composition of function ${String(fnIdx)}`,
          funcIndex: fnIdx,
          offset: insn !== null ? insn.offset : null,
          bytesHex: insn !== null ? insn.bytesHex : null,
          invariant: "capacity",
        },
      };
    }
    return null;
  };

  type WorkFrame = {
    kind: "func" | "block" | "loop" | "if";
    curWork: number;
    thenWork: number;
    thenUnreachable: boolean;
    hasElse: boolean;
    entryUnreachable: boolean;
    unreachable: boolean;
    exitWork: number;
    hasExitJump: boolean;
    loopDepth: number;
  };

  const stack: WorkFrame[] = [
    {
      kind: "func",
      curWork: 0,
      thenWork: 0,
      thenUnreachable: false,
      hasElse: false,
      entryUnreachable: false,
      unreachable: false,
      exitWork: 0,
      hasExitJump: false,
      loopDepth: 0,
    },
  ];
  let maxPathWork = 0;
  let unbounded = false;
  let offenderInsn: WasmInsn | null = null;

  const checkTotalWork = (insn: WasmInsn): CrossSccWorkResult | null => {
    const stackErr = chargeCrossBudget(stack.length + 1, insn);
    if (stackErr !== null) return stackErr;
    let total = 0;
    for (let si = 0; si < stack.length; si++) {
      const w = stack[si]!.curWork;
      if (w > cap - total) {
        unbounded = true;
        if (offenderInsn === null) offenderInsn = insn;
        return null;
      }
      total += w;
    }
    if (total > maxPathWork) maxPathWork = total;
    return null;
  };

  const recordCrossSite = (
    siteCost: number,
    siteUnbounded: boolean,
    isTail: boolean,
    insn: WasmInsn,
  ): CrossSccWorkResult | null => {
    const top = stack[stack.length - 1]!;
    if (top.unreachable) return null;
    if (siteCost === 0 && !siteUnbounded) return null;
    if (siteUnbounded || (top.loopDepth > 0 && !isTail)) {
      unbounded = true;
      if (offenderInsn === null) offenderInsn = insn;
      return null;
    }
    if (siteCost > cap - top.curWork) {
      unbounded = true;
      if (offenderInsn === null) offenderInsn = insn;
      return null;
    }
    top.curWork += siteCost;
    return checkTotalWork(insn);
  };

  const recordJumpToLabel = (depth: number, insn: WasmInsn): CrossSccWorkResult | null => {
    const targetIdx = stack.length - 1 - depth;
    if (targetIdx <= 0 || targetIdx >= stack.length) return null;
    const target = stack[targetIdx]!;
    if (target.kind === "loop") return null;
    const jumpErr = chargeCrossBudget(stack.length - targetIdx + 1, insn);
    if (jumpErr !== null) return jumpErr;
    let workInside = 0;
    for (let si = targetIdx; si < stack.length; si++) {
      const w = stack[si]!.curWork;
      if (w > cap - workInside) {
        unbounded = true;
        if (offenderInsn === null) offenderInsn = insn;
        return null;
      }
      workInside += w;
    }
    if (!target.hasExitJump || workInside > target.exitWork) {
      target.exitWork = workInside;
      target.hasExitJump = true;
    }
    return null;
  };

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const stepErr = chargeCrossBudget(1, insn);
    if (stepErr !== null) return stepErr;
    const top = stack[stack.length - 1]!;
    const op = insn.opcode;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const kind = op === 0x02 ? "block" : op === 0x03 ? "loop" : "if";
      stack.push({
        kind,
        curWork: 0,
        thenWork: 0,
        thenUnreachable: false,
        hasElse: false,
        entryUnreachable: top.unreachable,
        unreachable: top.unreachable,
        exitWork: 0,
        hasExitJump: false,
        loopDepth: top.loopDepth + (kind === "loop" ? 1 : 0),
      });
      continue;
    }
    if (op === 0x05) {
      if (top.kind === "if") {
        top.thenWork = top.curWork;
        top.thenUnreachable = top.unreachable;
        top.curWork = 0;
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
            if (fin.thenWork > maxOut) maxOut = fin.thenWork;
          }
          if (!fin.unreachable) {
            anyLive = true;
            if (fin.curWork > maxOut) maxOut = fin.curWork;
          }
        } else {
          if (!fin.entryUnreachable) anyLive = true;
          if (!fin.unreachable) {
            anyLive = true;
            if (fin.curWork > maxOut) maxOut = fin.curWork;
          }
        }
      } else {
        if (!fin.unreachable) {
          anyLive = true;
          if (fin.curWork > maxOut) maxOut = fin.curWork;
        }
      }
      if (fin.hasExitJump) {
        anyLive = true;
        if (fin.exitWork > maxOut) maxOut = fin.exitWork;
      }
      if (!anyLive) {
        parent.unreachable = true;
      } else if (!parent.unreachable && maxOut > 0) {
        if (maxOut > cap - parent.curWork) {
          unbounded = true;
          if (offenderInsn === null) offenderInsn = insn;
        } else {
          parent.curWork += maxOut;
          const totalErr = checkTotalWork(insn);
          if (totalErr !== null) return totalErr;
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
      const btErr = chargeCrossBudget(insn.imm.targets.length + 1, insn);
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
      const callErr = chargeCrossBudget(callArity + 1, insn);
      if (callErr !== null) return callErr;
      const targetScc = sccIdOf.get(insn.imm.value);
      if (targetScc !== undefined && targetScc !== ownerSccId) {
        const recErr = recordCrossSite(
          sccComposedWork[targetScc] as number,
          sccWorkUnbounded[targetScc] === true,
          op === 0x12,
          insn,
        );
        if (recErr !== null) return recErr;
      }
      if (op === 0x12) top.unreachable = true;
      continue;
    }
    if ((op === 0x11 || op === 0x13) && insn.imm.kind === "call_indirect") {
      const sigFt = modTypes[insn.imm.typeIndex];
      const sigArity = sigFt !== undefined ? sigFt.params.length + sigFt.results.length : 0;
      const sigErr = chargeCrossBudget(sigArity + 1, insn);
      if (sigErr !== null) return sigErr;
      const slotKey = String(ownerSccId) + ":" + String(insn.imm.typeIndex) + ":" + String(insn.imm.tableIndex);
      let entry = indirectCostMemo.get(slotKey);
      if (entry === undefined) {
        const targets = resolveIndirectTargets(insn.imm.typeIndex, insn.imm.tableIndex);
        const expErr = chargeCrossBudget(targets.length + 1, insn);
        if (expErr !== null) return expErr;
        let maxCost = 0;
        let anyUnbounded = false;
        for (let ti = 0; ti < targets.length; ti++) {
          const targetScc = sccIdOf.get(targets[ti] as number);
          if (targetScc === undefined || targetScc === ownerSccId) continue;
          if (sccWorkUnbounded[targetScc]) anyUnbounded = true;
          const cw = sccComposedWork[targetScc] as number;
          if (cw > maxCost) maxCost = cw;
        }
        entry = { cost: maxCost, unbounded: anyUnbounded };
        indirectCostMemo.set(slotKey, entry);
      }
      const recErr = recordCrossSite(entry.cost, entry.unbounded, op === 0x13, insn);
      if (recErr !== null) return recErr;
      if (op === 0x13) top.unreachable = true;
    }
  }
  return { ok: true, maxCrossWork: maxPathWork, unbounded, offenderInsn };
}

/**
 * Largest integer `U` (`<= cap`) such that `maxLogRecursiveSteps(U, divisor) <= maxSteps`.
 * Exact formula: `min(cap, divisor^maxSteps - 1)` computed without float overflow.
 */
function maxEntryMeasureForLogSteps(maxSteps: number, divisor: number, cap: number): number {
  if (maxSteps <= 0) return 0;
  let pow = 1;
  for (let k = 0; k < maxSteps; k++) {
    if (pow > Math.floor((cap + 1) / divisor)) {
      return cap;
    }
    pow *= divisor;
  }
  const bound = pow - 1;
  return bound < cap ? bound : cap;
}

/**
 * Exact worst-case total invocation count `sum_{k=0}^{maxSteps} branching^k` (including root
 * and all base-case leaf activations) when `<= cap`, or `null` if it exceeds `cap`.
 */
function worstCaseTreeWork(branching: number, maxSteps: number, cap: number): number | null {
  if (branching <= 0) return 1 <= cap ? 1 : null;
  if (branching === 1) {
    const linear = maxSteps + 1;
    return linear <= cap ? linear : null;
  }
  let total = 1;
  let level = 1;
  for (let k = 1; k <= maxSteps; k++) {
    if (level > Math.floor(cap / branching)) return null;
    level *= branching;
    if (total > cap - level) return null;
    total += level;
  }
  return total;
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

type MultiplicityResult =
  | { readonly ok: true; readonly maxCallsPerPath: number }
  | { readonly ok: false; readonly failure: WasmRecursionFailure };

/**
 * Statically computes the maximum number of recursive calls targeting `sccSet` along any
 * dynamic execution path through `insns`. Properly models `br`, `br_if`, and `br_table`
 * jumps to enclosing `block`/`if` labels (never dropping live branch-out call counts),
 * rejects any non-tail recursive call inside a `loop`, and fails closed when path
 * multiplicity exceeds `maxAllowedPerPath` (`1` unless explicit `maxWork` is declared).
 */
function computeMaxRecursivePathMultiplicity(
  fnIdx: number,
  insns: WasmInsn[],
  sccSet: Set<number>,
  allFuncTypes: WasmFuncType[],
  modTypes: WasmFuncType[],
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => readonly number[],
  sccIndirectHitMemo: Map<string, boolean>,
  maxWork: number | undefined,
  workBudget: { remaining: number } | null,
): MultiplicityResult {
  const maxAllowedPerPath = maxWork !== undefined ? maxWork : 1;
  const chargeMultBudget = (units: number, insn: WasmInsn | null): MultiplicityResult | null => {
    if (workBudget === null) return null;
    workBudget.remaining -= units;
    if (workBudget.remaining < 0) {
      return {
        ok: false,
        failure: {
          code: "wasm-verify-budget",
          message: `module verification work budget exceeded during multiplicity analysis of function ${String(fnIdx)}`,
          funcIndex: fnIdx,
          offset: insn !== null ? insn.offset : null,
          bytesHex: insn !== null ? insn.bytesHex : null,
          invariant: "capacity",
        },
      };
    }
    return null;
  };
  const failMult = (code: string, message: string, insn: WasmInsn | null, invariant: string): MultiplicityResult => ({
    ok: false,
    failure: {
      code,
      message,
      funcIndex: fnIdx,
      offset: insn !== null ? insn.offset : null,
      bytesHex: insn !== null ? insn.bytesHex : null,
      invariant,
    },
  });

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
  let maxPathCalls = 0;

  const checkTotalCalls = (insn: WasmInsn | null): MultiplicityResult | null => {
    const stackErr = chargeMultBudget(stack.length + 1, insn);
    if (stackErr !== null) return stackErr;
    let total = 0;
    for (let si = 0; si < stack.length; si++) {
      total += stack[si]!.curCalls;
    }
    if (total > maxPathCalls) maxPathCalls = total;
    if (total > maxAllowedPerPath) {
      if (maxWork === undefined) {
        return failMult(
          "recursive-branching-multiplicity",
          `function ${String(fnIdx)} can execute ${String(total)} recursive calls on one dynamic path; bounded linear recursion permits at most 1 (declare maxWork for work-bounded tree recursion)`,
          insn,
          "linear-recursion",
        );
      }
      return failMult(
        "recursion-work-exceeded",
        `function ${String(fnIdx)} can execute ${String(total)} recursive calls on one dynamic path, exceeding declared maxWork of ${String(maxWork)}`,
        insn,
        "bounded-recursion",
      );
    }
    return null;
  };

  const recordRecCall = (insn: WasmInsn, isTail: boolean): MultiplicityResult | null => {
    const top = stack[stack.length - 1]!;
    if (top.unreachable) return null;
    if (top.loopDepth > 0 && !isTail) {
      return failMult(
        "recursive-branching-multiplicity",
        `function ${String(fnIdx)} performs a non-tail recursive call inside a loop; bounded recursion forbids loop-unbounded recursive multiplicity`,
        insn,
        "linear-recursion",
      );
    }
    top.curCalls += 1;
    if (top.firstRecInsn === null) top.firstRecInsn = insn;
    return checkTotalCalls(insn);
  };

  const recordJumpToLabel = (depth: number, insn: WasmInsn): MultiplicityResult | null => {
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
        const totalErr = checkTotalCalls(fin.firstRecInsn ?? insn);
        if (totalErr !== null) return totalErr;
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
        const err = recordRecCall(insn, op === 0x12);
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
        const err = recordRecCall(insn, op === 0x13);
        if (err !== null) return err;
      }
      if (op === 0x13) {
        top.unreachable = true;
      }
    }
  }
  return { ok: true, maxCallsPerPath: maxPathCalls };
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
       *   - `divFactor`: when `>= 2`, `val <= floor(M_0 / divFactor)` is proven
       *   - `exactFloorDiv`: true ONLY when `val === floor(M_0 / divFactor)` exactly (for `mid = lo + floor((hi - lo) / d)`)
       * Exact equality `val === M_0` holds ONLY when `minDelta === 0 && maxDelta === 0 && nonNeg && divFactor === 1`.
       */
      readonly kind: "measure";
      readonly minDelta: number | null;
      readonly maxDelta: number;
      readonly nonNeg: boolean;
      readonly divFactor: number;
      readonly exactFloorDiv: boolean;
    }
  | {
      /** Exact `lo_0 + off` (`off >= 0`), proven wrap-free when `curLoLeHi && off <= curMin`. */
      readonly kind: "lo_plus_const";
      readonly off: number;
    }
  | {
      /** Exact `hi_0 - off` (`off >= 0`), proven underflow-free when `curLoLeHi && off <= curMin`. */
      readonly kind: "hi_minus_const";
      readonly off: number;
    }
  | {
      /** Exact `lo_0 + floor((hi_0 - lo_0) / divFactor) + extra` (`divFactor >= 2`, `extra` in `0..1`). */
      readonly kind: "lo_plus_frac";
      readonly divFactor: number;
      readonly extra: number;
    }
  | {
      /** Comparison predicate on entry measure `M_0` (or `lo_0` vs `hi_0`): models unsigned AND signed ordering distinctly. */
      readonly kind: "cmp";
      readonly onTrueMin: number | null;
      readonly onTrueMax: number | null;
      readonly onTrueSignedNonNeg: boolean;
      readonly onTrueLoLeHi: boolean;
      readonly onFalseMin: number | null;
      readonly onFalseMax: number | null;
      readonly onFalseSignedNonNeg: boolean;
      readonly onFalseLoLeHi: boolean;
    };

const TOP_MEAS: MeasVal = { kind: "top" };

function joinMeas(a: MeasVal, b: MeasVal): MeasVal {
  if (a.kind === "const" && b.kind === "const" && a.value === b.value) return a;
  if (a.kind === "lo_plus_const" && b.kind === "lo_plus_const" && a.off === b.off) return a;
  if (a.kind === "hi_minus_const" && b.kind === "hi_minus_const" && a.off === b.off) return a;
  if (
    a.kind === "lo_plus_frac" &&
    b.kind === "lo_plus_frac" &&
    a.divFactor === b.divFactor &&
    a.extra === b.extra
  ) {
    return a;
  }
  if (a.kind === "measure" && b.kind === "measure") {
    const minDelta =
      a.minDelta !== null && b.minDelta !== null
        ? (a.minDelta <= b.minDelta ? a.minDelta : b.minDelta)
        : null;
    const maxDelta = a.maxDelta >= b.maxDelta ? a.maxDelta : b.maxDelta;
    const divFactor = a.divFactor < b.divFactor ? a.divFactor : b.divFactor;
    const exactFloorDiv = a.exactFloorDiv && b.exactFloorDiv && a.divFactor === b.divFactor;
    return {
      kind: "measure",
      minDelta,
      maxDelta,
      nonNeg: a.nonNeg && b.nonNeg,
      divFactor,
      exactFloorDiv,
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
 * Soundly models unsigned AND signed comparisons against entry measure `M_0`, plus
 * unsigned ordering comparisons between `lo_0` and `hi_0` for `hi - lo` interval measures.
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
  curLoLeHi: boolean,
): MeasVal {
  // Unsigned comparison directly between `lo_0` and `hi_0` for `hi - lo` interval measures.
  if (
    (lhs.kind === "lo_plus_const" && lhs.off === 0 && rhs.kind === "hi_minus_const" && rhs.off === 0) ||
    (rhs.kind === "lo_plus_const" && rhs.off === 0 && lhs.kind === "hi_minus_const" && lhs.off === 0)
  ) {
    const swappedLoHi = lhs.kind === "hi_minus_const";
    if (op === 0x46 || op === 0x51) {
      // lo == hi
      return {
        kind: "cmp",
        onTrueMin: 0,
        onTrueMax: 0,
        onTrueSignedNonNeg: true,
        onTrueLoLeHi: true,
        onFalseMin: curLoLeHi ? 1 : null,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: curLoLeHi,
      };
    }
    if (op === 0x47 || op === 0x52) {
      // lo != hi
      return {
        kind: "cmp",
        onTrueMin: curLoLeHi ? 1 : null,
        onTrueMax: null,
        onTrueSignedNonNeg: curSignedNonNeg,
        onTrueLoLeHi: curLoLeHi,
        onFalseMin: 0,
        onFalseMax: 0,
        onFalseSignedNonNeg: true,
        onFalseLoLeHi: true,
      };
    }
    let rel: "lt" | "le" | "gt" | "ge" | null = null;
    if (op === 0x49 || op === 0x54) rel = swappedLoHi ? "gt" : "lt";
    else if (op === 0x4b || op === 0x56) rel = swappedLoHi ? "lt" : "gt";
    else if (op === 0x4d || op === 0x58) rel = swappedLoHi ? "ge" : "le";
    else if (op === 0x4f || op === 0x5a) rel = swappedLoHi ? "le" : "ge";
    if (rel === "lt") {
      // lo <u hi
      return {
        kind: "cmp",
        onTrueMin: 1,
        onTrueMax: null,
        onTrueSignedNonNeg: curSignedNonNeg,
        onTrueLoLeHi: true,
        onFalseMin: null,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: curLoLeHi,
      };
    }
    if (rel === "le") {
      // lo <=u hi
      return {
        kind: "cmp",
        onTrueMin: 0,
        onTrueMax: null,
        onTrueSignedNonNeg: curSignedNonNeg,
        onTrueLoLeHi: true,
        onFalseMin: null,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: curLoLeHi,
      };
    }
    if (rel === "gt") {
      // lo >u hi  => false branch proves lo <=u hi
      return {
        kind: "cmp",
        onTrueMin: null,
        onTrueMax: null,
        onTrueSignedNonNeg: curSignedNonNeg,
        onTrueLoLeHi: curLoLeHi,
        onFalseMin: 0,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: true,
      };
    }
    if (rel === "ge") {
      // lo >=u hi => false branch proves lo <u hi (hi - lo >= 1)
      return {
        kind: "cmp",
        onTrueMin: null,
        onTrueMax: null,
        onTrueSignedNonNeg: curSignedNonNeg,
        onTrueLoLeHi: curLoLeHi,
        onFalseMin: 1,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: true,
      };
    }
    return TOP_MEAS;
  }

  // Unary eqz: i32.eqz (0x45), i64.eqz (0x50)
  if (op === 0x45 || op === 0x50) {
    if (lhs.kind === "measure" && lhs.minDelta === 0 && lhs.maxDelta === 0 && lhs.nonNeg && lhs.divFactor === 1) {
      return {
        kind: "cmp",
        onTrueMin: 0,
        onTrueMax: 0,
        onTrueSignedNonNeg: true,
        onTrueLoLeHi: curLoLeHi,
        onFalseMin: 1,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: curLoLeHi,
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
    lhs.nonNeg &&
    lhs.divFactor === 1 &&
    rhs.kind === "const" &&
    rhs.value >= 0
  ) {
    cVal = rhs.value;
    hasC = true;
  } else if (
    rhs.kind === "measure" &&
    rhs.minDelta === 0 &&
    rhs.maxDelta === 0 &&
    rhs.nonNeg &&
    rhs.divFactor === 1 &&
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
      onTrueLoLeHi: curLoLeHi,
      onFalseMin: c === 0 ? 1 : null,
      onFalseMax: null,
      onFalseSignedNonNeg: curSignedNonNeg,
      onFalseLoLeHi: curLoLeHi,
    };
  }
  if (op === 0x47 || op === 0x52) {
    return {
      kind: "cmp",
      onTrueMin: c === 0 ? 1 : null,
      onTrueMax: null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onTrueLoLeHi: curLoLeHi,
      onFalseMin: c,
      onFalseMax: c,
      onFalseSignedNonNeg: c < 0x80000000,
      onFalseLoLeHi: curLoLeHi,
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
        onTrueLoLeHi: curLoLeHi,
        onFalseMin: c,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: curLoLeHi,
      };
    }
    if (uRel === "le") {
      return {
        kind: "cmp",
        onTrueMin: null,
        onTrueMax: c,
        onTrueSignedNonNeg: c < 0x80000000,
        onTrueLoLeHi: curLoLeHi,
        onFalseMin: c + 1,
        onFalseMax: null,
        onFalseSignedNonNeg: curSignedNonNeg,
        onFalseLoLeHi: curLoLeHi,
      };
    }
    if (uRel === "gt") {
      return {
        kind: "cmp",
        onTrueMin: c + 1,
        onTrueMax: null,
        onTrueSignedNonNeg: curSignedNonNeg,
        onTrueLoLeHi: curLoLeHi,
        onFalseMin: null,
        onFalseMax: c,
        onFalseSignedNonNeg: c < 0x80000000,
        onFalseLoLeHi: curLoLeHi,
      };
    }
    const fMax = c > 0 ? c - 1 : -1;
    return {
      kind: "cmp",
      onTrueMin: c,
      onTrueMax: null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onTrueLoLeHi: curLoLeHi,
      onFalseMin: null,
      onFalseMax: fMax,
      onFalseSignedNonNeg: fMax >= 0 && fMax < 0x80000000,
      onFalseLoLeHi: curLoLeHi,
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
      onTrueLoLeHi: curLoLeHi,
      onFalseMin: c,
      onFalseMax: null,
      onFalseSignedNonNeg: true,
      onFalseLoLeHi: curLoLeHi,
    };
  }
  if (sRel === "le") {
    return {
      kind: "cmp",
      onTrueMin: null,
      onTrueMax: curSignedNonNeg ? c : null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onTrueLoLeHi: curLoLeHi,
      onFalseMin: c + 1,
      onFalseMax: null,
      onFalseSignedNonNeg: true,
      onFalseLoLeHi: curLoLeHi,
    };
  }
  if (sRel === "gt") {
    return {
      kind: "cmp",
      onTrueMin: c + 1,
      onTrueMax: null,
      onTrueSignedNonNeg: true,
      onTrueLoLeHi: curLoLeHi,
      onFalseMin: null,
      onFalseMax: curSignedNonNeg ? c : null,
      onFalseSignedNonNeg: curSignedNonNeg,
      onFalseLoLeHi: curLoLeHi,
    };
  }
  return {
    kind: "cmp",
    onTrueMin: c,
    onTrueMax: null,
    onTrueSignedNonNeg: true,
    onTrueLoLeHi: curLoLeHi,
    onFalseMin: null,
    onFalseMax: curSignedNonNeg ? (c > 0 ? c - 1 : -1) : null,
    onFalseSignedNonNeg: curSignedNonNeg,
    onFalseLoLeHi: curLoLeHi,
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

type MemberMeasureResult =
  | {
      readonly ok: true;
      readonly minDivFactor: number;
      readonly hasAnyRecSite: boolean;
      readonly hasUnguardedSite: boolean;
      readonly worstExplicitEntryMax: number;
      readonly worstEntryInsn: WasmInsn | null;
    }
  | { readonly ok: false; readonly failure: WasmRecursionFailure };

/**
 * Abstractly verifies strict measure decrease (`0 <= M' <= M_0 - 1`, or `hi' - lo' <= (hi - lo) - 1`
 * for interval measures) at every recursive `call`/`call_indirect`/`return_call`/`return_call_indirect`
 * site inside `fnIdx`, returning the minimum proven shrink divisor (`>= 2` for logarithmic
 * `div_u`/`shr_u` reduction, `1` for linear) and the worst-case proven entry upper bound.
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
  maxLocals: number,
  maxControlDepth: number,
  maxStackDepth: number,
  workBudget: { remaining: number } | null,
): MemberMeasureResult {
  const failMeas = (
    code: string,
    message: string,
    insn: WasmInsn | null,
    invariant: string,
  ): MemberMeasureResult => ({
    ok: false,
    failure: {
      code,
      message,
      funcIndex: fnIdx,
      offset: insn !== null ? insn.offset : null,
      bytesHex: insn !== null ? insn.bytesHex : null,
      invariant,
    },
  });

  const numParams = ft.params.length;
  let totalLocals = numParams;
  for (let i = 0; i < body.locals.length; i++) {
    const cnt = body.locals[i]!.count;
    if (cnt < 0 || totalLocals + cnt > maxLocals) {
      return failMeas(
        "capacity-overflow",
        `function ${String(fnIdx)} declares more than profile limit of ${String(maxLocals)} locals`,
        null,
        "capacity",
      );
    }
    totalLocals += cnt;
  }
  const chargeBudget = (units: number, insn: WasmInsn | null): MemberMeasureResult | null => {
    if (workBudget === null) return null;
    workBudget.remaining -= units;
    if (workBudget.remaining < 0) {
      return failMeas(
        "wasm-verify-budget",
        `module verification work budget exceeded during recursion analysis of function ${String(fnIdx)}`,
        insn,
        "capacity",
      );
    }
    return null;
  };
  const initBudgetErr = chargeBudget(totalLocals + body.insns.length + 1, null);
  if (initBudgetErr !== null) return initBudgetErr;

  const isIntervalMeasure = spec.measureHiParam !== undefined;
  const hiParam = spec.measureHiParam !== undefined ? spec.measureHiParam : -1;
  let measureParamMutated = false;
  let hiParamMutated = false;
  for (let i = 0; i < body.insns.length; i++) {
    const ins = body.insns[i]!;
    if ((ins.opcode === 0x21 || ins.opcode === 0x22) && ins.imm.kind === "u32") {
      if (ins.imm.value === spec.measureParam) measureParamMutated = true;
      if (isIntervalMeasure && ins.imm.value === hiParam) hiParamMutated = true;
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
    elseLoLeHi: boolean;
    hasElse: boolean;
    thenLocals: MeasVal[] | null;
    thenResults: MeasVal[] | null;
    thenDead: boolean;
    thenMin: number;
    thenMax: number | null;
    thenSignedNonNeg: boolean;
    thenLoLeHi: boolean;
    dead: boolean;
    hasPost: boolean;
    postMin: number;
    postMax: number | null;
    postSignedNonNeg: boolean;
    postLoLeHi: boolean;
    postLocals: MeasVal[] | null;
    postResults: MeasVal[] | null;
  };

  const locals: MeasVal[] = [];
  for (let i = 0; i < totalLocals; i++) {
    if (isIntervalMeasure && i === spec.measureParam) {
      locals.push({ kind: "lo_plus_const", off: 0 });
    } else if (isIntervalMeasure && i === hiParam) {
      locals.push({ kind: "hi_minus_const", off: 0 });
    } else if (!isIntervalMeasure && i === spec.measureParam) {
      locals.push({ kind: "measure", minDelta: 0, maxDelta: 0, nonNeg: true, divFactor: 1, exactFloorDiv: false });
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
  let curLoLeHi = !isIntervalMeasure;

  let hasAnyRecSite = false;
  let minDivFactor = 1;
  let hasUnguardedSite = false;
  let worstExplicitEntryMax = 0;
  let worstEntryInsn: WasmInsn | null = null;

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
      elseLoLeHi: curLoLeHi,
      hasElse: false,
      thenLocals: null,
      thenResults: null,
      thenDead: false,
      thenMin: 0,
      thenMax: null,
      thenSignedNonNeg: false,
      thenLoLeHi: curLoLeHi,
      dead: false,
      hasPost: false,
      postMin: 0,
      postMax: null,
      postSignedNonNeg: false,
      postLoLeHi: false,
      postLocals: null,
      postResults: null,
    },
  ];

  const mergeJumpIntoLabel = (
    depth: number,
    jMin: number,
    jMax: number | null,
    jSignedNonNeg: boolean,
    jLoLeHi: boolean,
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
      if (isIntervalMeasure) curLoLeHi = false;
      for (let li = 0; li < locals.length; li++) {
        const keepLo = li === spec.measureParam && !measureParamMutated;
        const keepHi = isIntervalMeasure && li === hiParam && !hiParamMutated;
        if (!keepLo && !keepHi) locals[li] = TOP_MEAS;
      }
      return;
    }
    if (!tf.hasPost) {
      tf.hasPost = true;
      tf.postMin = jMin;
      tf.postMax = jMax;
      tf.postSignedNonNeg = jSignedNonNeg;
      tf.postLoLeHi = jLoLeHi;
      tf.postLocals = jLocals.slice();
      tf.postResults = jResults.slice();
    } else {
      tf.postMin = jMin < tf.postMin ? jMin : tf.postMin;
      tf.postMax =
        tf.postMax !== null && jMax !== null ? (jMax > tf.postMax ? jMax : tf.postMax) : null;
      tf.postSignedNonNeg = tf.postSignedNonNeg && jSignedNonNeg;
      tf.postLoLeHi = tf.postLoLeHi && jLoLeHi;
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
  ): MemberMeasureResult | null => {
    const targetSpec = specByFunc.get(targetFn);
    if (targetSpec === undefined) {
      return failMeas(
        "call-cycle",
        `recursive call targets function ${String(targetFn)} without a recursion spec`,
        insn,
        "acyclic-calls",
      );
    }

    let siteDiv = 1;
    if (targetSpec.measureHiParam !== undefined) {
      if (!curLoLeHi) {
        return failMeas(
          "recursion-measure-not-decreasing",
          `recursive call from function ${String(fnIdx)} to ${String(targetFn)} does not prove lo <= hi before recursing on hi - lo`,
          insn,
          "bounded-recursion",
        );
      }
      const loArg = args[targetSpec.measureParam] ?? TOP_MEAS;
      const hiArg = args[targetSpec.measureHiParam] ?? TOP_MEAS;
      let okInterval = false;
      if (
        loArg.kind === "lo_plus_const" &&
        hiArg.kind === "lo_plus_frac" &&
        hiArg.extra === 0 &&
        curMin >= 1 &&
        (loArg.off === 0 || Math.floor(curMin / hiArg.divFactor) >= loArg.off)
      ) {
        // Left interval half: [lo_0 + off, lo_0 + floor(M_0 / d)] -> span <= floor(M_0 / d) <= M_0 - 1.
        okInterval = true;
        siteDiv = hiArg.divFactor;
      } else if (
        loArg.kind === "lo_plus_frac" &&
        hiArg.kind === "hi_minus_const" &&
        curMin >= 1
      ) {
        // Right interval half: [lo_0 + floor(M_0 / d) + extra, hi_0 - off]
        // Span S' = M_0 - floor(M_0 / d) - (extra + off).
        const extraOff = loArg.extra + hiArg.off;
        const minRem = curMin - Math.floor(curMin / loArg.divFactor);
        const minDrop = Math.floor(curMin / loArg.divFactor) + extraOff;
        if (extraOff <= minRem && minDrop >= 1) {
          okInterval = true;
          siteDiv = loArg.divFactor === 2 && extraOff >= 1 ? 2 : 1;
        }
      } else if (
        loArg.kind === "lo_plus_const" &&
        hiArg.kind === "hi_minus_const" &&
        loArg.off + hiArg.off >= 1 &&
        loArg.off + hiArg.off <= curMin
      ) {
        // Linear interval shrink: [lo_0 + offLo, hi_0 - offHi] -> span = M_0 - (offLo + offHi).
        okInterval = true;
        siteDiv = 1;
      }
      if (!okInterval) {
        return failMeas(
          "recursion-measure-not-decreasing",
          `recursive call from function ${String(fnIdx)} to ${String(targetFn)} does not prove 0 <= (hi' - lo') <= (hi - lo) - 1`,
          insn,
          "bounded-recursion",
        );
      }
    } else {
      const arg = args[targetSpec.measureParam] ?? TOP_MEAS;
      if (arg.kind !== "measure" || arg.maxDelta > -1 || !arg.nonNeg) {
        return failMeas(
          "recursion-measure-not-decreasing",
          `recursive call from function ${String(fnIdx)} to ${String(targetFn)} does not prove 0 <= measure_arg <= entry_measure - 1`,
          insn,
          "bounded-recursion",
        );
      }
      siteDiv = arg.divFactor >= 2 ? arg.divFactor : 1;
    }

    if (!hasAnyRecSite) {
      hasAnyRecSite = true;
      minDivFactor = siteDiv;
    } else if (siteDiv < minDivFactor) {
      minDivFactor = siteDiv;
    }

    if (!hasCurMax || curMaxVal < 0) {
      hasUnguardedSite = true;
      if (worstEntryInsn === null) worstEntryInsn = insn;
    } else if (!hasUnguardedSite && (worstEntryInsn === null || curMaxVal > worstExplicitEntryMax)) {
      worstExplicitEntryMax = curMaxVal;
      worstEntryInsn = insn;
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
      if (paramCount > maxStackDepth || resCount > maxStackDepth) {
        return failMeas(
          "stack-depth-exceeded",
          `block signature arity (${String(paramCount)} params, ${String(resCount)} results) exceeds profile cap of ${String(maxStackDepth)} in function ${String(fnIdx)}`,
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
      const nextLoLeHi: boolean =
        op === 0x04 && cond.kind === "cmp" ? curLoLeHi || cond.onTrueLoLeHi : curLoLeHi;
      const elseMin: number =
        op === 0x04 && cond.kind === "cmp" ? refineMin(curMin, cond.onFalseMin) : curMin;
      const elseMax: number | null =
        op === 0x04 && cond.kind === "cmp" ? refineMax(curMax, cond.onFalseMax) : curMax;
      const elseSignedNonNeg: boolean =
        op === 0x04 && cond.kind === "cmp"
          ? curSignedNonNeg || cond.onFalseSignedNonNeg
          : curSignedNonNeg;
      const elseLoLeHi: boolean =
        op === 0x04 && cond.kind === "cmp" ? curLoLeHi || cond.onFalseLoLeHi : curLoLeHi;

      if (op === 0x03) {
        for (let li = 0; li < locals.length; li++) {
          const keepLo = li === spec.measureParam && !measureParamMutated;
          const keepHi = isIntervalMeasure && li === hiParam && !hiParamMutated;
          if (!keepLo && !keepHi) locals[li] = TOP_MEAS;
        }
        // Loop-carried parameters may be replaced on any back edge: treat as unknown.
        for (let pi = 0; pi < paramCount; pi++) vstack.push(TOP_MEAS);
      } else {
        for (let pi = 0; pi < paramCount; pi++) vstack.push(entryParams[pi]!);
      }

      if (ctrl.length >= maxControlDepth) {
        return failMeas(
          "nesting-depth",
          `control nesting depth exceeds profile cap of ${String(maxControlDepth)} in function ${String(fnIdx)}`,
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
        elseLoLeHi,
        hasElse: false,
        thenLocals: null,
        thenResults: null,
        thenDead: false,
        thenMin: nextMin,
        thenMax: nextMax,
        thenSignedNonNeg: nextSignedNonNeg,
        thenLoLeHi: nextLoLeHi,
        dead: top.dead,
        hasPost: false,
        postMin: 0,
        postMax: null,
        postSignedNonNeg: false,
        postLoLeHi: false,
        postLocals: null,
        postResults: null,
      });
      curMin = nextMin;
      setCurMax(nextMax);
      curSignedNonNeg = nextSignedNonNeg;
      curLoLeHi = nextLoLeHi;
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
        top.thenLoLeHi = curLoLeHi;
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
        curLoLeHi = top.elseLoLeHi;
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
      let joinedLoLeHi = true;
      let joinedLocals: MeasVal[] = [];
      let joinedResults: MeasVal[] = [];

      const addArm = (
        aMin: number,
        aMax: number | null,
        aSignedNonNeg: boolean,
        aLoLeHi: boolean,
        aLocals: MeasVal[],
        aResults: MeasVal[],
      ): void => {
        if (!haveArm) {
          haveArm = true;
          joinedMin = aMin;
          joinedMax = aMax;
          joinedSignedNonNeg = aSignedNonNeg;
          joinedLoLeHi = aLoLeHi;
          joinedLocals = aLocals.slice();
          joinedResults = aResults.slice();
        } else {
          if (aMin < joinedMin) joinedMin = aMin;
          joinedMax =
            joinedMax !== null && aMax !== null ? (aMax > joinedMax ? aMax : joinedMax) : null;
          joinedSignedNonNeg = joinedSignedNonNeg && aSignedNonNeg;
          joinedLoLeHi = joinedLoLeHi && aLoLeHi;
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
              fin.thenLoLeHi,
              fin.thenLocals,
              fin.thenResults ?? [],
            );
          }
          if (!fin.dead) {
            addArm(
              curMin,
              curMax,
              curSignedNonNeg,
              curLoLeHi,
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
              curLoLeHi,
              locals,
              sliceStackResults(vstack, fin.baseHeight, fin.resultCount),
            );
          }
          if (!fin.entryDead) {
            addArm(
              fin.elseMin,
              fin.elseMax,
              fin.elseSignedNonNeg,
              fin.elseLoLeHi,
              fin.savedLocals,
              fin.entryParams,
            );
          }
        }
      } else {
        if (!fin.dead) {
          addArm(
            curMin,
            curMax,
            curSignedNonNeg,
            curLoLeHi,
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
          fin.postLoLeHi,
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
        curLoLeHi = joinedLoLeHi;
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
      mergeJumpIntoLabel(depth, curMin, getCurMax(), curSignedNonNeg, curLoLeHi, locals, brVals);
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
        mergeJumpIntoLabel(
          d,
          curMin,
          getCurMax(),
          curSignedNonNeg,
          curLoLeHi,
          locals,
          sliceStackResults(vstack, top.baseHeight, resCount),
        );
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
        mergeJumpIntoLabel(
          defD,
          curMin,
          getCurMax(),
          curSignedNonNeg,
          curLoLeHi,
          locals,
          sliceStackResults(vstack, top.baseHeight, defRes),
        );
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
      const tLoLeHi = cond.kind === "cmp" ? curLoLeHi || cond.onTrueLoLeHi : curLoLeHi;
      const targetIdx = ctrl.length - 1 - depth;
      const resCount =
        targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
          ? ctrl[targetIdx]!.resultCount
          : 0;
      const brIfCostErr = chargeBudget(1 + resCount + locals.length, insn);
      if (brIfCostErr !== null) return brIfCostErr;
      mergeJumpIntoLabel(
        depth,
        tMin,
        tMax,
        tSignedNonNeg,
        tLoLeHi,
        locals,
        sliceStackResults(vstack, top.baseHeight, resCount),
      );
      if (cond.kind === "cmp") {
        curMin = refineMin(curMin, cond.onFalseMin);
        setCurMax(refineMax(curMax, cond.onFalseMax));
        curSignedNonNeg = curSignedNonNeg || cond.onFalseSignedNonNeg;
        curLoLeHi = curLoLeHi || cond.onFalseLoLeHi;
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
      vstack.push(cmpPredicate(op, a, TOP_MEAS, curSignedNonNeg, curLoLeHi));
      continue;
    }
    if ((op >= 0x46 && op <= 0x4f) || (op >= 0x51 && op <= 0x5a)) {
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      vstack.push(cmpPredicate(op, a, b, curSignedNonNeg, curLoLeHi));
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
        isIntervalMeasure &&
        a.kind === "hi_minus_const" &&
        a.off === 0 &&
        b.kind === "lo_plus_const" &&
        b.off === 0
      ) {
        // hi_0 - lo_0: exact entry interval measure M_0 (nonNeg ONLY when lo_0 <=u hi_0 is proven!).
        vstack.push({
          kind: "measure",
          minDelta: 0,
          maxDelta: 0,
          nonNeg: curLoLeHi,
          divFactor: 1,
          exactFloorDiv: false,
        });
      } else if (
        isIntervalMeasure &&
        curLoLeHi &&
        a.kind === "hi_minus_const" &&
        b.kind === "const" &&
        b.value >= 0 &&
        b.value <= 0x7fffffff &&
        a.off + b.value <= curMin
      ) {
        vstack.push({ kind: "hi_minus_const", off: a.off + b.value });
      } else if (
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
        vstack.push({
          kind: "measure",
          minDelta: nextMinDelta,
          maxDelta: nextMaxDelta,
          nonNeg,
          divFactor: a.divFactor,
          exactFloorDiv: false,
        });
      } else if (
        a.kind === "measure" &&
        a.divFactor >= 2 &&
        a.exactFloorDiv &&
        b.kind === "const" &&
        b.value >= 1 &&
        b.value <= 0x7fffffff &&
        Math.floor(curMin / a.divFactor) >= b.value
      ) {
        // floor(M_0 / d) - c with proven non-underflow remains <= floor(M_0 / d) and >= 0.
        vstack.push({
          kind: "measure",
          minDelta: null,
          maxDelta: -1,
          nonNeg: true,
          divFactor: a.divFactor,
          exactFloorDiv: false,
        });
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
        isIntervalMeasure &&
        curLoLeHi &&
        curMin >= 1 &&
        ((a.kind === "lo_plus_const" && a.off === 0 && b.kind === "measure" && b.exactFloorDiv && b.divFactor >= 2) ||
          (b.kind === "lo_plus_const" && b.off === 0 && a.kind === "measure" && a.exactFloorDiv && a.divFactor >= 2))
      ) {
        // Overflow-safe midpoint: lo_0 + floor((hi_0 - lo_0) / d) <= hi_0 - 1 < 2^w.
        const frac = a.kind === "measure" ? a : (b as Extract<MeasVal, { kind: "measure" }>);
        vstack.push({ kind: "lo_plus_frac", divFactor: frac.divFactor, extra: 0 });
      } else if (
        isIntervalMeasure &&
        curLoLeHi &&
        curMin >= 1 &&
        ((a.kind === "lo_plus_frac" && a.extra === 0 && b.kind === "const" && b.value === 1) ||
          (b.kind === "lo_plus_frac" && b.extra === 0 && a.kind === "const" && a.value === 1))
      ) {
        // mid + 1: lo_0 + floor((hi_0 - lo_0) / d) + 1 <= hi_0 < 2^w.
        const lf = a.kind === "lo_plus_frac" ? a : (b as Extract<MeasVal, { kind: "lo_plus_frac" }>);
        vstack.push({ kind: "lo_plus_frac", divFactor: lf.divFactor, extra: 1 });
      } else if (
        isIntervalMeasure &&
        curLoLeHi &&
        ((a.kind === "lo_plus_const" && b.kind === "const" && b.value >= 0 && b.value <= 0x7fffffff && a.off + b.value <= curMin) ||
          (b.kind === "lo_plus_const" && a.kind === "const" && a.value >= 0 && a.value <= 0x7fffffff && b.off + a.value <= curMin))
      ) {
        const lc = a.kind === "lo_plus_const" ? a : (b as Extract<MeasVal, { kind: "lo_plus_const" }>);
        const k = a.kind === "const" ? a.value : (b as Extract<MeasVal, { kind: "const" }>).value;
        vstack.push({ kind: "lo_plus_const", off: lc.off + k });
      } else if (
        isIntervalMeasure &&
        curLoLeHi &&
        ((a.kind === "hi_minus_const" && b.kind === "const" && b.value <= -1 && b.value >= -0x7fffffff && a.off - b.value <= curMin) ||
          (b.kind === "hi_minus_const" && a.kind === "const" && a.value <= -1 && a.value >= -0x7fffffff && b.off - a.value <= curMin))
      ) {
        const hc = a.kind === "hi_minus_const" ? a : (b as Extract<MeasVal, { kind: "hi_minus_const" }>);
        const k = a.kind === "const" ? -a.value : -(b as Extract<MeasVal, { kind: "const" }>).value;
        vstack.push({ kind: "hi_minus_const", off: hc.off + k });
      } else if (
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
        vstack.push({
          kind: "measure",
          minDelta: nextMinDelta,
          maxDelta: nextMaxDelta,
          nonNeg,
          divFactor: a.divFactor,
          exactFloorDiv: false,
        });
      } else {
        // Fail closed on constant-constant arithmetic so integer wraparound can never forge a bound.
        vstack.push(TOP_MEAS);
      }
      continue;
    }
    if (op === 0x6e || op === 0x80) {
      // i32.div_u / i64.div_u by constant divisor >= 2 (non-trapping, strictly decreasing when curMin >= 1).
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      if (
        a.kind === "measure" &&
        a.nonNeg &&
        a.maxDelta <= 0 &&
        b.kind === "const" &&
        b.value >= 2 &&
        b.value <= 0x7fffffff &&
        curMin >= 1
      ) {
        const prod = a.divFactor * b.value;
        const nextDiv = prod <= 0x7fffffff ? prod : 0x7fffffff;
        const exactFloorDiv = a.minDelta === 0 && a.maxDelta === 0 && a.divFactor === 1;
        vstack.push({
          kind: "measure",
          minDelta: null,
          maxDelta: -1,
          nonNeg: true,
          divFactor: nextDiv,
          exactFloorDiv,
        });
      } else {
        vstack.push(TOP_MEAS);
      }
      continue;
    }
    if (op === 0x76 || op === 0x88) {
      const b = popFrameStack(vstack, top.baseHeight);
      const a = popFrameStack(vstack, top.baseHeight);
      const eff = b.kind === "const" ? (op === 0x76 ? b.value & 31 : b.value & 63) : 0;
      if (a.kind === "measure" && a.nonNeg && a.maxDelta <= 0 && eff > 0 && curMin >= 1) {
        const shiftDiv = eff <= 31 ? Math.pow(2, eff) : 4294967296;
        const prod = a.divFactor * shiftDiv;
        const nextDiv = prod <= 4294967296 ? prod : 4294967296;
        const exactFloorDiv = a.minDelta === 0 && a.maxDelta === 0 && a.divFactor === 1 && eff <= 30;
        vstack.push({
          kind: "measure",
          minDelta: null,
          maxDelta: -1,
          nonNeg: true,
          divFactor: nextDiv,
          exactFloorDiv,
        });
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

    const prefixedArity = wasmPrefixedOpStackArity(op, insn.subOpcode);
    if (prefixedArity !== null) {
      for (let p = 0; p < prefixedArity.pops; p++) popFrameStack(vstack, top.baseHeight);
      for (let p = 0; p < prefixedArity.pushes; p++) vstack.push(TOP_MEAS);
      continue;
    }

    // Fail-closed on ANY unknown/unmodeled opcode: wipe abstract value stack to frame base.
    vstack.length = top.baseHeight;
  }
  return {
    ok: true,
    minDivFactor,
    hasAnyRecSite,
    hasUnguardedSite,
    worstExplicitEntryMax,
    worstEntryInsn,
  };
}

/** Abstract value for cross-SCC caller bound analysis (Cousot & Cousot 1977 interval domain). */
type CallerRange = {
  readonly kind: "range";
  /** Proven unsigned lower bound (`0 <= lo`). */
  readonly lo: number;
  /** Proven unsigned upper bound (`lo <= hi`, or `null` when unbounded above). */
  readonly hi: number | null;
  /** True iff the signed interpretation is proven `>= 0`. */
  readonly signedNonNeg: boolean;
  /** Exact signed integer constant when known (may be negative for `add(x, -k)`), else `null`. */
  readonly constVal: number | null;
  /** Source local index & write version for sound branch refinement (invalidated on any write). */
  readonly localIdx: number | null;
  readonly localVer: number;
};

type CallerLePair = {
  readonly loIdx: number;
  readonly loVer: number;
  readonly hiIdx: number;
  readonly hiVer: number;
};

type CallerCmp =
  | {
      readonly kind: "cmp_local";
      readonly localIdx: number;
      readonly localVer: number;
      readonly onTrueMin: number | null;
      readonly onTrueMax: number | null;
      readonly onTrueSignedNonNeg: boolean;
      readonly onFalseMin: number | null;
      readonly onFalseMax: number | null;
      readonly onFalseSignedNonNeg: boolean;
    }
  | {
      readonly kind: "cmp_le_pair";
      readonly onTruePair: CallerLePair | null;
      readonly onFalsePair: CallerLePair | null;
    };

type CallerVal = CallerRange | CallerCmp;

const TOP_CALLER: CallerRange = {
  kind: "range",
  lo: 0,
  hi: null,
  signedNonNeg: false,
  constVal: null,
  localIdx: null,
  localVer: 0,
};

const MAX_CALLER_LE_PAIRS = 16;

function callerConstRange(c: number): CallerRange {
  if (c >= 0) {
    return {
      kind: "range",
      lo: c,
      hi: c,
      signedNonNeg: c < 0x80000000,
      constVal: c,
      localIdx: null,
      localVer: 0,
    };
  }
  // Negative signed constant: unsigned value is >= 2^31 (not bounded above <= maxDepth!),
  // while retaining exact signed `constVal` only for `add(x, -k)`.
  return {
    kind: "range",
    lo: 0,
    hi: null,
    signedNonNeg: false,
    constVal: c,
    localIdx: null,
    localVer: 0,
  };
}

function stripCallerLocal(v: CallerVal): CallerRange {
  if (v.kind !== "range") return TOP_CALLER;
  if (v.localIdx === null) return v;
  return {
    kind: "range",
    lo: v.lo,
    hi: v.hi,
    signedNonNeg: v.signedNonNeg,
    constVal: v.constVal,
    localIdx: null,
    localVer: 0,
  };
}

function joinCallerVal(a: CallerVal, b: CallerVal): CallerRange {
  const ra = a.kind === "range" ? a : TOP_CALLER;
  const rb = b.kind === "range" ? b : TOP_CALLER;
  const lo = ra.lo <= rb.lo ? ra.lo : rb.lo;
  const hi = ra.hi !== null && rb.hi !== null ? (ra.hi >= rb.hi ? ra.hi : rb.hi) : null;
  const signedNonNeg = ra.signedNonNeg && rb.signedNonNeg;
  const constVal = ra.constVal !== null && ra.constVal === rb.constVal ? ra.constVal : null;
  const sameLocal =
    ra.localIdx !== null && ra.localIdx === rb.localIdx && ra.localVer === rb.localVer;
  return {
    kind: "range",
    lo,
    hi,
    signedNonNeg,
    constVal,
    localIdx: sameLocal ? ra.localIdx : null,
    localVer: sameLocal ? ra.localVer : 0,
  };
}

function joinCallerArrays(a: CallerVal[], b: CallerVal[]): CallerVal[] {
  const len = a.length < b.length ? a.length : b.length;
  const out: CallerVal[] = [];
  for (let i = 0; i < len; i++) {
    out.push(joinCallerVal(a[i] ?? TOP_CALLER, b[i] ?? TOP_CALLER));
  }
  return out;
}

function joinCallerRanges(a: CallerRange[], b: CallerRange[]): CallerRange[] {
  const len = a.length < b.length ? a.length : b.length;
  const out: CallerRange[] = [];
  for (let i = 0; i < len; i++) {
    out.push(stripCallerLocal(joinCallerVal(a[i] ?? TOP_CALLER, b[i] ?? TOP_CALLER)));
  }
  return out;
}

function intersectLePairs(a: readonly CallerLePair[], b: readonly CallerLePair[]): CallerLePair[] {
  if (a.length === 0 || b.length === 0) return [];
  const out: CallerLePair[] = [];
  for (let i = 0; i < a.length; i++) {
    const pa = a[i]!;
    for (let j = 0; j < b.length; j++) {
      const pb = b[j]!;
      if (
        pa.loIdx === pb.loIdx &&
        pa.loVer === pb.loVer &&
        pa.hiIdx === pb.hiIdx &&
        pa.hiVer === pb.hiVer
      ) {
        out.push(pa);
        break;
      }
    }
  }
  return out;
}

function addLePair(list: readonly CallerLePair[], pair: CallerLePair | null): CallerLePair[] {
  const out = list.slice();
  if (pair === null) return out;
  for (let i = 0; i < out.length; i++) {
    const p = out[i]!;
    if (
      p.loIdx === pair.loIdx &&
      p.loVer === pair.loVer &&
      p.hiIdx === pair.hiIdx &&
      p.hiVer === pair.hiVer
    ) {
      return out;
    }
  }
  if (out.length < MAX_CALLER_LE_PAIRS) out.push(pair);
  return out;
}

function refineCallerRange(
  cur: CallerRange,
  minLo: number | null,
  maxHi: number | null,
  signedNonNeg: boolean,
): CallerRange {
  const lo = minLo !== null && minLo > cur.lo ? minLo : cur.lo;
  const hi = refineMax(cur.hi, maxHi);
  const sNonNeg = cur.signedNonNeg || signedNonNeg || (hi !== null && hi >= 0 && hi < 0x80000000);
  const constVal = hi !== null && lo === hi && lo >= 0 ? lo : cur.constVal;
  return {
    kind: "range",
    lo,
    hi,
    signedNonNeg: sNonNeg,
    constVal,
    localIdx: cur.localIdx,
    localVer: cur.localVer,
  };
}

function popCallerFrameStack(st: CallerVal[], baseHeight: number): CallerVal {
  return st.length > baseHeight ? st.pop()! : TOP_CALLER;
}

function sliceCallerStackResults(vstack: CallerVal[], baseHeight: number, resultCount: number): CallerVal[] {
  const out: CallerVal[] = [];
  for (let i = 0; i < resultCount; i++) {
    const idx = vstack.length - resultCount + i;
    if (idx >= baseHeight && idx >= 0 && idx < vstack.length) {
      out.push(vstack[idx]!);
    } else {
      out.push(TOP_CALLER);
    }
  }
  return out;
}

/**
 * Soundly models unsigned AND signed comparisons on tracked caller locals (and unsigned
 * local-vs-local ordering for `hi - lo` callees). Signed comparisons NEVER invent an upper
 * bound unless `signedNonNeg` is already proven for that local.
 */
function cmpCallerPredicate(
  op: number,
  lhs: CallerVal,
  rhs: CallerVal,
  locals: CallerRange[],
  localVer: number[],
): CallerVal {
  if (op === 0x45 || op === 0x50) {
    if (
      lhs.kind === "range" &&
      lhs.localIdx !== null &&
      lhs.localVer === localVer[lhs.localIdx]
    ) {
      const cur = locals[lhs.localIdx] ?? TOP_CALLER;
      return {
        kind: "cmp_local",
        localIdx: lhs.localIdx,
        localVer: lhs.localVer,
        onTrueMin: 0,
        onTrueMax: 0,
        onTrueSignedNonNeg: true,
        onFalseMin: 1,
        onFalseMax: null,
        onFalseSignedNonNeg: cur.signedNonNeg,
      };
    }
    return TOP_CALLER;
  }

  // Unsigned local-vs-local comparison: records proven `lo <=u hi` pairs for `hi - lo` callees.
  if (
    lhs.kind === "range" &&
    rhs.kind === "range" &&
    lhs.localIdx !== null &&
    rhs.localIdx !== null &&
    lhs.localIdx !== rhs.localIdx &&
    lhs.localVer === localVer[lhs.localIdx] &&
    rhs.localVer === localVer[rhs.localIdx]
  ) {
    const aLeB: CallerLePair = {
      loIdx: lhs.localIdx,
      loVer: lhs.localVer,
      hiIdx: rhs.localIdx,
      hiVer: rhs.localVer,
    };
    const bLeA: CallerLePair = {
      loIdx: rhs.localIdx,
      loVer: rhs.localVer,
      hiIdx: lhs.localIdx,
      hiVer: lhs.localVer,
    };
    if (op === 0x49 || op === 0x54 || op === 0x4d || op === 0x58) {
      // lhs <u rhs or lhs <=u rhs
      return { kind: "cmp_le_pair", onTruePair: aLeB, onFalsePair: bLeA };
    }
    if (op === 0x4b || op === 0x56 || op === 0x4f || op === 0x5a) {
      // lhs >u rhs or lhs >=u rhs
      return { kind: "cmp_le_pair", onTruePair: bLeA, onFalsePair: aLeB };
    }
  }

  let swapped = false;
  let targetIdx = -1;
  let targetVer = 0;
  let cVal = -1;
  if (
    lhs.kind === "range" &&
    lhs.localIdx !== null &&
    lhs.localVer === localVer[lhs.localIdx] &&
    rhs.kind === "range" &&
    rhs.constVal !== null &&
    rhs.constVal >= 0
  ) {
    targetIdx = lhs.localIdx;
    targetVer = lhs.localVer;
    cVal = rhs.constVal;
  } else if (
    rhs.kind === "range" &&
    rhs.localIdx !== null &&
    rhs.localVer === localVer[rhs.localIdx] &&
    lhs.kind === "range" &&
    lhs.constVal !== null &&
    lhs.constVal >= 0
  ) {
    targetIdx = rhs.localIdx;
    targetVer = rhs.localVer;
    cVal = lhs.constVal;
    swapped = true;
  }
  if (targetIdx < 0) return TOP_CALLER;

  const cur = locals[targetIdx] ?? TOP_CALLER;
  const curSignedNonNeg = cur.signedNonNeg;
  const c = cVal;

  if (op === 0x46 || op === 0x51) {
    return {
      kind: "cmp_local",
      localIdx: targetIdx,
      localVer: targetVer,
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
      kind: "cmp_local",
      localIdx: targetIdx,
      localVer: targetVer,
      onTrueMin: c === 0 ? 1 : null,
      onTrueMax: null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onFalseMin: c,
      onFalseMax: c,
      onFalseSignedNonNeg: c < 0x80000000,
    };
  }

  let uRel: "lt" | "le" | "gt" | "ge" | null = null;
  if (op === 0x49 || op === 0x54) uRel = swapped ? "gt" : "lt";
  else if (op === 0x4b || op === 0x56) uRel = swapped ? "lt" : "gt";
  else if (op === 0x4d || op === 0x58) uRel = swapped ? "ge" : "le";
  else if (op === 0x4f || op === 0x5a) uRel = swapped ? "le" : "ge";

  if (uRel !== null) {
    if (uRel === "lt") {
      const tMax = c > 0 ? c - 1 : -1;
      return {
        kind: "cmp_local",
        localIdx: targetIdx,
        localVer: targetVer,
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
        kind: "cmp_local",
        localIdx: targetIdx,
        localVer: targetVer,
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
        kind: "cmp_local",
        localIdx: targetIdx,
        localVer: targetVer,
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
      kind: "cmp_local",
      localIdx: targetIdx,
      localVer: targetVer,
      onTrueMin: c,
      onTrueMax: null,
      onTrueSignedNonNeg: curSignedNonNeg,
      onFalseMin: null,
      onFalseMax: fMax,
      onFalseSignedNonNeg: fMax >= 0 && fMax < 0x80000000,
    };
  }

  if (c >= 0x80000000) return TOP_CALLER;
  let sRel: "lt" | "le" | "gt" | "ge" | null = null;
  if (op === 0x48 || op === 0x53) sRel = swapped ? "gt" : "lt";
  else if (op === 0x4a || op === 0x55) sRel = swapped ? "lt" : "gt";
  else if (op === 0x4c || op === 0x57) sRel = swapped ? "ge" : "le";
  else if (op === 0x4e || op === 0x59) sRel = swapped ? "le" : "ge";
  if (sRel === null) return TOP_CALLER;

  if (sRel === "lt") {
    return {
      kind: "cmp_local",
      localIdx: targetIdx,
      localVer: targetVer,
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
      kind: "cmp_local",
      localIdx: targetIdx,
      localVer: targetVer,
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
      kind: "cmp_local",
      localIdx: targetIdx,
      localVer: targetVer,
      onTrueMin: c + 1,
      onTrueMax: null,
      onTrueSignedNonNeg: true,
      onFalseMin: null,
      onFalseMax: curSignedNonNeg ? c : null,
      onFalseSignedNonNeg: curSignedNonNeg,
    };
  }
  return {
    kind: "cmp_local",
    localIdx: targetIdx,
    localVer: targetVer,
    onTrueMin: c,
    onTrueMax: null,
    onTrueSignedNonNeg: true,
    onFalseMin: null,
    onFalseMax: curSignedNonNeg ? (c > 0 ? c - 1 : -1) : null,
    onFalseSignedNonNeg: curSignedNonNeg,
  };
}

/**
 * Verifies that EVERY cross-SCC caller (acyclic OR from a different cyclic SCC) invoking an
 * unguarded cyclic SCC member passes a proven measure in `[0, allowedEntryMaxByFunc.get(target)]`
 * (or `0 <= lo <= hi` with `hi - lo <= allowedEntryMax` for interval measures), tracking locals,
 * branch guards, `select` clamps, safe bitmasks/shifts/divisions, and prefixed opcode arities.
 */
function verifyCrossSccCallerBounds(
  callerFn: number,
  callerSccId: number,
  body: WasmDecodedCodeBody,
  modTypes: WasmFuncType[],
  allFuncTypes: WasmFuncType[],
  sccIdOf: Map<number, number>,
  specByFunc: Map<number, WasmRecursionSpec>,
  allowedEntryMaxByFunc: Map<number, number>,
  cyclicFuncs: Set<number>,
  calleeHasEntryGuard: Set<number>,
  resolveIndirectTargets: (typeIndex: number, tableIndex: number) => readonly number[],
  cyclicIndirectTargetsMemo: Map<string, readonly number[]>,
  maxLocals: number,
  maxControlDepth: number,
  maxStackDepth: number,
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

  const callerFt = allFuncTypes[callerFn];
  const numParams = callerFt !== undefined ? callerFt.params.length : 0;
  let totalLocals = numParams;
  for (let i = 0; i < body.locals.length; i++) {
    const cnt = body.locals[i]!.count;
    if (cnt < 0 || totalLocals + cnt > maxLocals) {
      return failRec(
        "capacity-overflow",
        `function ${String(callerFn)} declares more than profile limit of ${String(maxLocals)} locals`,
        callerFn,
        null,
        "capacity",
      );
    }
    totalLocals += cnt;
  }
  const initErr = chargeExtBudget(totalLocals + body.insns.length + 1, null);
  if (initErr !== null) return initErr;

  const mutatedLocals = new Set<number>();
  for (let i = 0; i < body.insns.length; i++) {
    const ins = body.insns[i]!;
    if ((ins.opcode === 0x21 || ins.opcode === 0x22) && ins.imm.kind === "u32") {
      mutatedLocals.add(ins.imm.value);
    }
  }

  let nextVer = 1;
  const locals: CallerRange[] = [];
  const localVer: number[] = [];
  for (let i = 0; i < totalLocals; i++) {
    localVer.push(nextVer);
    nextVer += 1;
    if (i < numParams) {
      locals.push(TOP_CALLER);
    } else {
      locals.push(callerConstRange(0));
    }
  }
  let curLePairs: CallerLePair[] = [];

  type ExtCtrlFrame = {
    kind: "func" | "block" | "loop" | "if";
    baseHeight: number;
    resultCount: number;
    entryParams: CallerVal[];
    entryDead: boolean;
    savedLocals: CallerRange[];
    savedLocalVer: number[];
    savedLePairs: CallerLePair[];
    elseLocals: CallerRange[];
    elseLePairs: CallerLePair[];
    hasElse: boolean;
    thenDead: boolean;
    thenLocals: CallerRange[] | null;
    thenLocalVer: number[] | null;
    thenLePairs: CallerLePair[] | null;
    thenResults: CallerVal[] | null;
    dead: boolean;
    hasPost: boolean;
    postLocals: CallerRange[] | null;
    postLocalVer: number[] | null;
    postLePairs: CallerLePair[] | null;
    postResults: CallerVal[] | null;
  };

  const vstack: CallerVal[] = [];
  const ctrl: ExtCtrlFrame[] = [
    {
      kind: "func",
      baseHeight: 0,
      resultCount: callerFt !== undefined ? callerFt.results.length : 0,
      entryParams: [],
      entryDead: false,
      savedLocals: locals.slice(),
      savedLocalVer: localVer.slice(),
      savedLePairs: [],
      elseLocals: locals.slice(),
      elseLePairs: [],
      hasElse: false,
      thenDead: false,
      thenLocals: null,
      thenLocalVer: null,
      thenLePairs: null,
      thenResults: null,
      dead: false,
      hasPost: false,
      postLocals: null,
      postLocalVer: null,
      postLePairs: null,
      postResults: null,
    },
  ];

  const applyCmpToState = (
    cond: CallerVal,
    branch: boolean,
    targetLocals: CallerRange[],
    targetVer: number[],
    targetLePairs: CallerLePair[],
  ): CallerLePair[] => {
    if (cond.kind === "cmp_local") {
      if (cond.localIdx < targetLocals.length && targetVer[cond.localIdx] === cond.localVer) {
        const cur = targetLocals[cond.localIdx]!;
        targetLocals[cond.localIdx] = stripCallerLocal(
          refineCallerRange(
            cur,
            branch ? cond.onTrueMin : cond.onFalseMin,
            branch ? cond.onTrueMax : cond.onFalseMax,
            branch ? cond.onTrueSignedNonNeg : cond.onFalseSignedNonNeg,
          ),
        );
      }
      return targetLePairs;
    }
    if (cond.kind === "cmp_le_pair") {
      const pair = branch ? cond.onTruePair : cond.onFalsePair;
      if (
        pair !== null &&
        pair.loIdx < targetVer.length &&
        pair.hiIdx < targetVer.length &&
        targetVer[pair.loIdx] === pair.loVer &&
        targetVer[pair.hiIdx] === pair.hiVer
      ) {
        return addLePair(targetLePairs, pair);
      }
    }
    return targetLePairs;
  };

  const mergeLocalVersions = (a: number[], b: number[]): number[] => {
    const out: number[] = [];
    for (let i = 0; i < a.length; i++) {
      if (a[i] === b[i]) {
        out.push(a[i]!);
      } else {
        out.push(nextVer);
        nextVer += 1;
      }
    }
    return out;
  };

  const wipeMutatedForLoop = (): void => {
    for (let li = 0; li < locals.length; li++) {
      if (mutatedLocals.has(li)) {
        locals[li] = TOP_CALLER;
        localVer[li] = nextVer;
        nextVer += 1;
      }
    }
    // Keep only lePairs whose both endpoints are unmutated locals.
    const kept: CallerLePair[] = [];
    for (let pi = 0; pi < curLePairs.length; pi++) {
      const p = curLePairs[pi]!;
      if (!mutatedLocals.has(p.loIdx) && !mutatedLocals.has(p.hiIdx)) {
        kept.push(p);
      }
    }
    curLePairs = kept;
  };

  const mergeJumpIntoLabel = (
    depth: number,
    srcBaseHeight: number,
    jLocals: CallerRange[],
    jVer: number[],
    jLePairs: CallerLePair[],
  ): void => {
    const targetIdx = ctrl.length - 1 - depth;
    if (targetIdx <= 0 || targetIdx >= ctrl.length) return;
    const tf = ctrl[targetIdx]!;
    if (tf.kind === "loop") {
      wipeMutatedForLoop();
      return;
    }
    const vals = sliceCallerStackResults(vstack, srcBaseHeight, tf.resultCount);
    if (!tf.hasPost) {
      tf.hasPost = true;
      tf.postLocals = jLocals.slice();
      tf.postLocalVer = jVer.slice();
      tf.postLePairs = jLePairs.slice();
      tf.postResults = vals;
    } else {
      tf.postLocals = tf.postLocals !== null ? joinCallerRanges(tf.postLocals, jLocals) : jLocals.slice();
      tf.postLocalVer = tf.postLocalVer !== null ? mergeLocalVersions(tf.postLocalVer, jVer) : jVer.slice();
      tf.postLePairs = tf.postLePairs !== null ? intersectLePairs(tf.postLePairs, jLePairs) : jLePairs.slice();
      tf.postResults = tf.postResults !== null ? joinCallerArrays(tf.postResults, vals) : vals;
    }
  };

  const hasProvenLePair = (loArg: CallerRange, hiArg: CallerRange): boolean => {
    if (loArg.localIdx === null || hiArg.localIdx === null) return false;
    for (let i = 0; i < curLePairs.length; i++) {
      const p = curLePairs[i]!;
      if (
        p.loIdx === loArg.localIdx &&
        p.loVer === loArg.localVer &&
        p.hiIdx === hiArg.localIdx &&
        p.hiVer === hiArg.localVer
      ) {
        return true;
      }
    }
    return false;
  };

  const checkTarget = (
    targetFn: number,
    args: CallerVal[],
    insn: WasmInsn,
    indirect: boolean,
  ): WasmCallGraphCheckResult | null => {
    if (!cyclicFuncs.has(targetFn)) return null;
    const targetSccId = sccIdOf.get(targetFn);
    if (targetSccId === callerSccId) return null;
    if (calleeHasEntryGuard.has(targetFn)) return null;
    const spec = specByFunc.get(targetFn)!;
    const allowedMax = allowedEntryMaxByFunc.get(targetFn) ?? spec.maxDepth;

    if (spec.measureHiParam !== undefined) {
      const rawLo = args[spec.measureParam] ?? TOP_CALLER;
      const rawHi = args[spec.measureHiParam] ?? TOP_CALLER;
      const loArg = rawLo.kind === "range" ? rawLo : TOP_CALLER;
      const hiArg = rawHi.kind === "range" ? rawHi : TOP_CALLER;
      const hiBounded = hiArg.hi !== null && hiArg.hi >= hiArg.lo && hiArg.lo >= 0;
      const loOrdered =
        (loArg.hi !== null && loArg.hi >= loArg.lo && loArg.lo >= 0 && loArg.hi <= hiArg.lo) ||
        hasProvenLePair(loArg, hiArg);
      const spanBounded = hiBounded && hiArg.hi! - loArg.lo <= allowedMax;
      if (!loOrdered || !spanBounded) {
        return failRec(
          "recursion-entry-unbounded",
          `caller function ${String(callerFn)} ${indirect ? "indirectly " : ""}invokes recursive function ${String(targetFn)} without proving 0 <= lo <= hi and hi - lo <= ${String(allowedMax)}`,
          callerFn,
          insn,
          "bounded-recursion",
        );
      }
      return null;
    }

    const rawArg = args[spec.measureParam] ?? TOP_CALLER;
    const arg = rawArg.kind === "range" ? rawArg : TOP_CALLER;
    if (arg.lo < 0 || arg.hi === null || arg.hi < arg.lo || arg.hi > allowedMax) {
      return failRec(
        "recursion-entry-unbounded",
        `caller function ${String(callerFn)} ${indirect ? "indirectly " : ""}invokes recursive function ${String(targetFn)} without proving 0 <= measure <= ${String(allowedMax)}`,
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
      if (paramCount > maxStackDepth || resCount > maxStackDepth) {
        return failRec(
          "stack-depth-exceeded",
          `block signature arity (${String(paramCount)} params, ${String(resCount)} results) exceeds profile cap of ${String(maxStackDepth)} in function ${String(callerFn)}`,
          callerFn,
          insn,
          "capacity",
        );
      }
      const blkErr = chargeExtBudget(paramCount + resCount + locals.length + 1, insn);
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
      let cond: CallerVal = TOP_CALLER;
      if (op === 0x04 && !top.dead) {
        cond = popCallerFrameStack(vstack, top.baseHeight);
      }
      const entryParams: CallerVal[] = [];
      for (let pi = 0; pi < paramCount; pi++) entryParams.push(TOP_CALLER);
      if (!top.dead) {
        for (let pi = paramCount - 1; pi >= 0; pi--) {
          entryParams[pi] = popCallerFrameStack(vstack, top.baseHeight);
        }
      }
      const baseHeight = vstack.length >= top.baseHeight ? vstack.length : top.baseHeight;

      const savedLocals = locals.slice();
      const savedLocalVer = localVer.slice();
      const savedLePairs = curLePairs.slice();
      const elseLocals = locals.slice();
      let elseLePairs = curLePairs.slice();

      if (op === 0x04 && !top.dead) {
        curLePairs = applyCmpToState(cond, true, locals, localVer, curLePairs);
        elseLePairs = applyCmpToState(cond, false, elseLocals, savedLocalVer, elseLePairs);
      }

      if (op === 0x03) {
        wipeMutatedForLoop();
        // Loop-carried parameters may be replaced on any back edge: treat as unknown.
        for (let pi = 0; pi < paramCount; pi++) vstack.push(TOP_CALLER);
      } else {
        for (let pi = 0; pi < paramCount; pi++) vstack.push(entryParams[pi]!);
      }

      ctrl.push({
        kind: op === 0x02 ? "block" : op === 0x03 ? "loop" : "if",
        baseHeight,
        resultCount: resCount,
        entryParams,
        entryDead: top.dead,
        savedLocals,
        savedLocalVer,
        savedLePairs,
        elseLocals,
        elseLePairs,
        hasElse: false,
        thenDead: false,
        thenLocals: null,
        thenLocalVer: null,
        thenLePairs: null,
        thenResults: null,
        dead: top.dead,
        hasPost: false,
        postLocals: null,
        postLocalVer: null,
        postLePairs: null,
        postResults: null,
      });
      continue;
    }

    if (op === 0x05) {
      if (top.kind === "if") {
        const elseErr = chargeExtBudget(top.entryParams.length + top.resultCount + locals.length + 1, insn);
        if (elseErr !== null) return elseErr;
        top.thenDead = top.dead;
        top.thenLocals = locals.slice();
        top.thenLocalVer = localVer.slice();
        top.thenLePairs = curLePairs.slice();
        top.thenResults = !top.dead ? sliceCallerStackResults(vstack, top.baseHeight, top.resultCount) : null;
        top.hasElse = true;
        top.dead = top.entryDead;
        vstack.length = top.baseHeight;
        for (let pi = 0; pi < top.entryParams.length; pi++) {
          vstack.push(top.entryParams[pi]!);
        }
        for (let li = 0; li < locals.length; li++) {
          locals[li] = top.elseLocals[li] ?? TOP_CALLER;
          localVer[li] = top.savedLocalVer[li] ?? nextVer++;
        }
        curLePairs = top.elseLePairs.slice();
      }
      continue;
    }

    if (op === 0x0b) {
      if (ctrl.length <= 1) break;
      const fin = ctrl.pop()!;
      const endErr = chargeExtBudget(fin.resultCount + locals.length + 1, insn);
      if (endErr !== null) return endErr;
      const parent = ctrl[ctrl.length - 1]!;
      let haveArm = false;
      let joinedLocals: CallerRange[] = [];
      let joinedVer: number[] = [];
      let joinedLePairs: CallerLePair[] = [];
      let joinedRes: CallerVal[] = [];
      const addArm = (
        aLocals: CallerRange[],
        aVer: number[],
        aLePairs: CallerLePair[],
        aRes: CallerVal[],
      ): void => {
        if (!haveArm) {
          haveArm = true;
          joinedLocals = aLocals.slice();
          joinedVer = aVer.slice();
          joinedLePairs = aLePairs.slice();
          joinedRes = aRes.slice();
        } else {
          joinedLocals = joinCallerRanges(joinedLocals, aLocals);
          joinedVer = mergeLocalVersions(joinedVer, aVer);
          joinedLePairs = intersectLePairs(joinedLePairs, aLePairs);
          joinedRes = joinCallerArrays(joinedRes, aRes);
        }
      };
      if (fin.kind === "if" && fin.hasElse) {
        if (!fin.thenDead && fin.thenLocals !== null && fin.thenLocalVer !== null) {
          addArm(fin.thenLocals, fin.thenLocalVer, fin.thenLePairs ?? [], fin.thenResults ?? []);
        }
        if (!fin.dead) {
          addArm(locals, localVer, curLePairs, sliceCallerStackResults(vstack, fin.baseHeight, fin.resultCount));
        }
      } else {
        if (!fin.dead) {
          addArm(locals, localVer, curLePairs, sliceCallerStackResults(vstack, fin.baseHeight, fin.resultCount));
        }
        if (fin.kind === "if" && !fin.entryDead) {
          addArm(fin.elseLocals, fin.savedLocalVer, fin.elseLePairs, fin.entryParams);
        }
      }
      if (fin.hasPost && fin.postLocals !== null && fin.postLocalVer !== null) {
        addArm(fin.postLocals, fin.postLocalVer, fin.postLePairs ?? [], fin.postResults ?? []);
      }

      vstack.length = fin.baseHeight;
      if (!haveArm) {
        parent.dead = true;
      } else {
        for (let li = 0; li < locals.length; li++) {
          locals[li] = joinedLocals[li] ?? TOP_CALLER;
          localVer[li] = joinedVer[li] ?? nextVer++;
        }
        curLePairs = joinedLePairs;
        for (let ri = 0; ri < fin.resultCount; ri++) {
          vstack.push(ri < joinedRes.length ? joinedRes[ri]! : TOP_CALLER);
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
      const brErr = chargeExtBudget(1 + resCount + locals.length, insn);
      if (brErr !== null) return brErr;
      mergeJumpIntoLabel(insn.imm.value, top.baseHeight, locals, localVer, curLePairs);
      top.dead = true;
      continue;
    }
    if (op === 0x0d && insn.imm.kind === "u32") {
      const cond = popCallerFrameStack(vstack, top.baseHeight);
      const targetIdx = ctrl.length - 1 - insn.imm.value;
      const resCount =
        targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
          ? ctrl[targetIdx]!.resultCount
          : 0;
      const brIfErr = chargeExtBudget(1 + resCount + locals.length, insn);
      if (brIfErr !== null) return brIfErr;
      const tLocals = locals.slice();
      const tLePairs = applyCmpToState(cond, true, tLocals, localVer, curLePairs.slice());
      mergeJumpIntoLabel(insn.imm.value, top.baseHeight, tLocals, localVer, tLePairs);
      curLePairs = applyCmpToState(cond, false, locals, localVer, curLePairs);
      continue;
    }
    if (op === 0x0e && insn.imm.kind === "br_table") {
      popCallerFrameStack(vstack, top.baseHeight);
      const seenTargets = new Set<number>();
      for (let ti = 0; ti < insn.imm.targets.length; ti++) {
        const d = insn.imm.targets[ti] as number;
        const targetIdx = ctrl.length - 1 - d;
        const resCount =
          targetIdx > 0 && targetIdx < ctrl.length && ctrl[targetIdx]!.kind !== "loop"
            ? ctrl[targetIdx]!.resultCount
            : 0;
        const btErr = chargeExtBudget(1 + resCount + locals.length, insn);
        if (btErr !== null) return btErr;
        if (seenTargets.has(d)) continue;
        seenTargets.add(d);
        mergeJumpIntoLabel(d, top.baseHeight, locals, localVer, curLePairs);
      }
      const defD = insn.imm.defaultTarget;
      const defIdx = ctrl.length - 1 - defD;
      const defRes =
        defIdx > 0 && defIdx < ctrl.length && ctrl[defIdx]!.kind !== "loop"
          ? ctrl[defIdx]!.resultCount
          : 0;
      const defErr = chargeExtBudget(1 + defRes + locals.length, insn);
      if (defErr !== null) return defErr;
      if (!seenTargets.has(defD)) {
        mergeJumpIntoLabel(defD, top.baseHeight, locals, localVer, curLePairs);
      }
      top.dead = true;
      continue;
    }
    if (op === 0x01) continue;
    if (op === 0x1a) { popCallerFrameStack(vstack, top.baseHeight); continue; }
    if (op === 0x1b || op === 0x1c) {
      // select(val1, val2, cond): picks val1 when cond != 0, val2 when cond == 0.
      const cond = popCallerFrameStack(vstack, top.baseHeight);
      let b = popCallerFrameStack(vstack, top.baseHeight);
      let a = popCallerFrameStack(vstack, top.baseHeight);
      if (cond.kind === "cmp_local" && localVer[cond.localIdx] === cond.localVer) {
        if (a.kind === "range" && a.localIdx === cond.localIdx && a.localVer === cond.localVer) {
          a = refineCallerRange(a, cond.onTrueMin, cond.onTrueMax, cond.onTrueSignedNonNeg);
        }
        if (b.kind === "range" && b.localIdx === cond.localIdx && b.localVer === cond.localVer) {
          b = refineCallerRange(b, cond.onFalseMin, cond.onFalseMax, cond.onFalseSignedNonNeg);
        }
      }
      vstack.push(stripCallerLocal(joinCallerVal(a, b)));
      continue;
    }
    if (op === 0x41 || op === 0x42) {
      const c = constOfInsn(insn);
      vstack.push(c !== null ? callerConstRange(c) : TOP_CALLER);
      continue;
    }
    if (op === 0x43 || op === 0x44) { vstack.push(TOP_CALLER); continue; }
    if (op === 0x20 && insn.imm.kind === "u32") {
      const idx = insn.imm.value;
      if (idx < locals.length) {
        const cur = locals[idx]!;
        vstack.push({
          kind: "range",
          lo: cur.lo,
          hi: cur.hi,
          signedNonNeg: cur.signedNonNeg,
          constVal: cur.constVal,
          localIdx: idx,
          localVer: localVer[idx]!,
        });
      } else {
        vstack.push(TOP_CALLER);
      }
      continue;
    }
    if (op === 0x21 && insn.imm.kind === "u32") {
      const v = popCallerFrameStack(vstack, top.baseHeight);
      const idx = insn.imm.value;
      if (idx < locals.length) {
        locals[idx] = stripCallerLocal(v);
        localVer[idx] = nextVer;
        nextVer += 1;
      }
      continue;
    }
    if (op === 0x22 && insn.imm.kind === "u32") {
      const v = popCallerFrameStack(vstack, top.baseHeight);
      const idx = insn.imm.value;
      if (idx < locals.length) {
        const stored = stripCallerLocal(v);
        locals[idx] = stored;
        const ver = nextVer;
        localVer[idx] = ver;
        nextVer += 1;
        vstack.push({
          kind: "range",
          lo: stored.lo,
          hi: stored.hi,
          signedNonNeg: stored.signedNonNeg,
          constVal: stored.constVal,
          localIdx: idx,
          localVer: ver,
        });
      } else {
        vstack.push(stripCallerLocal(v));
      }
      continue;
    }
    if (op === 0x23 || op === 0x3f) { vstack.push(TOP_CALLER); continue; }
    if (op === 0x24) { popCallerFrameStack(vstack, top.baseHeight); continue; }
    if ((op >= 0x28 && op <= 0x35) || op === 0x40) {
      popCallerFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_CALLER);
      continue;
    }
    if (op >= 0x36 && op <= 0x3e) {
      popCallerFrameStack(vstack, top.baseHeight);
      popCallerFrameStack(vstack, top.baseHeight);
      continue;
    }
    if (op === 0x45 || op === 0x50) {
      const a = popCallerFrameStack(vstack, top.baseHeight);
      vstack.push(cmpCallerPredicate(op, a, TOP_CALLER, locals, localVer));
      continue;
    }
    if ((op >= 0x46 && op <= 0x4f) || (op >= 0x51 && op <= 0x5a)) {
      const b = popCallerFrameStack(vstack, top.baseHeight);
      const a = popCallerFrameStack(vstack, top.baseHeight);
      vstack.push(cmpCallerPredicate(op, a, b, locals, localVer));
      continue;
    }
    if (op === 0x71 || op === 0x83) {
      // i32.and / i64.and with non-negative constant mask `m`: 0 <= (x & m) <= m.
      const b = popCallerFrameStack(vstack, top.baseHeight);
      const a = popCallerFrameStack(vstack, top.baseHeight);
      const ra = a.kind === "range" ? a : TOP_CALLER;
      const rb = b.kind === "range" ? b : TOP_CALLER;
      let mask: number | null = null;
      if (rb.constVal !== null && rb.constVal >= 0) mask = rb.constVal;
      else if (ra.constVal !== null && ra.constVal >= 0) mask = ra.constVal;
      if (mask !== null) {
        let hi = mask;
        if (ra.hi !== null && ra.hi >= 0 && ra.hi < hi) hi = ra.hi;
        if (rb.hi !== null && rb.hi >= 0 && rb.hi < hi) hi = rb.hi;
        vstack.push({
          kind: "range",
          lo: 0,
          hi,
          signedNonNeg: hi < 0x80000000,
          constVal: null,
          localIdx: null,
          localVer: 0,
        });
      } else {
        vstack.push(TOP_CALLER);
      }
      continue;
    }
    if (op === 0x70 || op === 0x82) {
      // i32.rem_u / i64.rem_u by constant c >= 1: 0 <= (x % c) <= c - 1.
      const b = popCallerFrameStack(vstack, top.baseHeight);
      popCallerFrameStack(vstack, top.baseHeight);
      if (b.kind === "range" && b.constVal !== null && b.constVal >= 1) {
        const hi = b.constVal - 1;
        vstack.push({
          kind: "range",
          lo: 0,
          hi,
          signedNonNeg: hi < 0x80000000,
          constVal: hi === 0 ? 0 : null,
          localIdx: null,
          localVer: 0,
        });
      } else {
        vstack.push(TOP_CALLER);
      }
      continue;
    }
    if (op === 0x6e || op === 0x80) {
      // i32.div_u / i64.div_u by constant c >= 1.
      const b = popCallerFrameStack(vstack, top.baseHeight);
      const a = popCallerFrameStack(vstack, top.baseHeight);
      if (a.kind === "range" && a.hi !== null && a.hi >= a.lo && b.kind === "range" && b.constVal !== null && b.constVal >= 1) {
        const lo = Math.floor(a.lo / b.constVal);
        const hi = Math.floor(a.hi / b.constVal);
        vstack.push({
          kind: "range",
          lo,
          hi,
          signedNonNeg: hi < 0x80000000,
          constVal: lo === hi ? lo : null,
          localIdx: null,
          localVer: 0,
        });
      } else {
        vstack.push(TOP_CALLER);
      }
      continue;
    }
    if (op === 0x76 || op === 0x88) {
      // i32.shr_u / i64.shr_u by constant shift.
      const b = popCallerFrameStack(vstack, top.baseHeight);
      const a = popCallerFrameStack(vstack, top.baseHeight);
      if (b.kind === "range" && b.constVal !== null) {
        const eff = op === 0x76 ? b.constVal & 31 : b.constVal & 63;
        if (a.kind === "range" && a.hi !== null && a.hi >= a.lo) {
          const div = eff <= 52 ? Math.pow(2, eff) : 0;
          const lo = div > 0 ? Math.floor(a.lo / div) : 0;
          const hi = div > 0 ? Math.floor(a.hi / div) : 0;
          vstack.push({
            kind: "range",
            lo,
            hi,
            signedNonNeg: hi < 0x80000000,
            constVal: lo === hi ? lo : null,
            localIdx: null,
            localVer: 0,
          });
        } else if (op === 0x76 && eff > 0) {
          const hi = 0xffffffff >>> eff;
          vstack.push({
            kind: "range",
            lo: 0,
            hi,
            signedNonNeg: hi < 0x80000000,
            constVal: null,
            localIdx: null,
            localVer: 0,
          });
        } else if (op === 0x88 && eff >= 33 && eff <= 63) {
          const hi = Math.pow(2, 64 - eff) - 1;
          vstack.push({
            kind: "range",
            lo: 0,
            hi,
            signedNonNeg: hi < 0x80000000,
            constVal: null,
            localIdx: null,
            localVer: 0,
          });
        } else {
          vstack.push(TOP_CALLER);
        }
      } else {
        vstack.push(TOP_CALLER);
      }
      continue;
    }
    if (op === 0x6b || op === 0x7d) {
      // Non-underflowing subtraction of a non-negative constant from a bounded range.
      const b = popCallerFrameStack(vstack, top.baseHeight);
      const a = popCallerFrameStack(vstack, top.baseHeight);
      if (
        a.kind === "range" &&
        b.kind === "range" &&
        b.constVal !== null &&
        b.constVal >= 0 &&
        b.constVal <= 0x7fffffff &&
        a.lo >= b.constVal &&
        (a.hi === null || a.hi >= a.lo)
      ) {
        const lo = a.lo - b.constVal;
        const hi = a.hi !== null ? a.hi - b.constVal : null;
        vstack.push({
          kind: "range",
          lo,
          hi,
          signedNonNeg: hi !== null ? hi < 0x80000000 : a.signedNonNeg,
          constVal: hi !== null && lo === hi ? lo : null,
          localIdx: null,
          localVer: 0,
        });
      } else {
        vstack.push(TOP_CALLER);
      }
      continue;
    }
    if (op === 0x6a || op === 0x7c) {
      // Non-wrapping addition of a constant to a bounded range.
      const b = popCallerFrameStack(vstack, top.baseHeight);
      const a = popCallerFrameStack(vstack, top.baseHeight);
      const ra = a.kind === "range" ? a : TOP_CALLER;
      const rb = b.kind === "range" ? b : TOP_CALLER;
      let rng: CallerRange | null = null;
      let k: number | null = null;
      if (rb.constVal !== null && ra.constVal === null) {
        rng = ra;
        k = rb.constVal;
      } else if (ra.constVal !== null && rb.constVal === null) {
        rng = rb;
        k = ra.constVal;
      }
      if (rng !== null && k !== null && k >= 0 && k <= 0x7fffffff && rng.hi !== null && rng.hi >= rng.lo && rng.hi + k <= 0x7fffffff) {
        const lo = rng.lo + k;
        const hi = rng.hi + k;
        vstack.push({
          kind: "range",
          lo,
          hi,
          signedNonNeg: hi < 0x80000000,
          constVal: lo === hi ? lo : null,
          localIdx: null,
          localVer: 0,
        });
      } else if (rng !== null && k !== null && k <= -1 && k >= -0x7fffffff && rng.lo + k >= 0 && (rng.hi === null || rng.hi >= rng.lo)) {
        const lo = rng.lo + k;
        const hi = rng.hi !== null ? rng.hi + k : null;
        vstack.push({
          kind: "range",
          lo,
          hi,
          signedNonNeg: hi !== null ? hi < 0x80000000 : rng.signedNonNeg,
          constVal: hi !== null && lo === hi ? lo : null,
          localIdx: null,
          localVer: 0,
        });
      } else {
        vstack.push(TOP_CALLER);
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
      popCallerFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_CALLER);
      continue;
    }
    if (
      (op >= 0x5b && op <= 0x66) ||
      (op >= 0x6c && op <= 0x78) ||
      (op >= 0x7e && op <= 0x8a) ||
      (op >= 0x92 && op <= 0x98) ||
      (op >= 0xa0 && op <= 0xa6)
    ) {
      popCallerFrameStack(vstack, top.baseHeight);
      popCallerFrameStack(vstack, top.baseHeight);
      vstack.push(TOP_CALLER);
      continue;
    }
    if ((op === 0x10 || op === 0x12) && insn.imm.kind === "u32") {
      const targetFn = insn.imm.value;
      const ft = allFuncTypes[targetFn];
      const nArgs = ft !== undefined ? ft.params.length : 0;
      const nRes = ft !== undefined ? ft.results.length : 0;
      const callErr = chargeExtBudget(nArgs + nRes + 1, insn);
      if (callErr !== null) return callErr;
      const args: CallerVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_CALLER);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popCallerFrameStack(vstack, top.baseHeight);
      const err = checkTarget(targetFn, args, insn, false);
      if (err !== null) return err;
      if (op === 0x12) {
        top.dead = true;
      } else {
        for (let r = 0; r < nRes; r++) vstack.push(TOP_CALLER);
      }
      continue;
    }
    if ((op === 0x11 || op === 0x13) && insn.imm.kind === "call_indirect") {
      popCallerFrameStack(vstack, top.baseHeight);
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
      const args: CallerVal[] = [];
      for (let a = 0; a < nArgs; a++) args.push(TOP_CALLER);
      for (let a = nArgs - 1; a >= 0; a--) args[a] = popCallerFrameStack(vstack, top.baseHeight);
      for (let ti = 0; ti < cyclicTargets.length; ti++) {
        const err = checkTarget(cyclicTargets[ti] as number, args, insn, true);
        if (err !== null) return err;
      }
      if (op === 0x13) {
        top.dead = true;
      } else {
        for (let r = 0; r < nRes; r++) vstack.push(TOP_CALLER);
      }
      continue;
    }

    const prefixedArity = wasmPrefixedOpStackArity(op, insn.subOpcode);
    if (prefixedArity !== null) {
      for (let p = 0; p < prefixedArity.pops; p++) popCallerFrameStack(vstack, top.baseHeight);
      for (let p = 0; p < prefixedArity.pushes; p++) vstack.push(TOP_CALLER);
      continue;
    }

    // Fail closed on ANY unknown/unmodeled opcode: wipe abstract stack to frame base!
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
  const maxLocals = input.maxLocals !== undefined ? input.maxLocals : 1024;
  const maxSlotBytes = input.maxSlotBytes !== undefined ? input.maxSlotBytes : WASM_MODULE_SLOT_MAX_BYTES;
  const maxControlDepth = input.maxControlDepth !== undefined ? input.maxControlDepth : 1024;
  const maxStackDepth = input.maxStackDepth !== undefined ? input.maxStackDepth : maxControlDepth;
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
        if (hasAnyCyclicScc && (ft.params.length > maxStackDepth || ft.results.length > maxStackDepth)) {
          return failRec(
            "stack-depth-exceeded",
            `function ${String(fn)} signature arity (${String(ft.params.length)} params, ${String(ft.results.length)} results) exceeds profile cap of ${String(maxStackDepth)}`,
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
          if (hasAnyCyclicScc && (pCnt > maxStackDepth || rCnt > maxStackDepth)) {
            return failRec(
              "stack-depth-exceeded",
              `block signature arity (${String(pCnt)} params, ${String(rCnt)} results) exceeds profile cap of ${String(maxStackDepth)} in function ${String(fn)}`,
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

  // 2. Identify cyclic SCCs, classify all-tail O(1)-stack cycles, and validate opt-in recursion specs.
  const cyclicSccByFunc = new Map<number, number[]>();
  const cyclicFuncs = new Set<number>();
  const specByFunc = new Map<number, WasmRecursionSpec>();
  const sccIsCyclic: boolean[] = [];
  const sccIsAllTail: boolean[] = [];
  const sccCommonMaxDepth: number[] = [];
  const sccCommonMaxMeasure: (number | undefined)[] = [];
  const sccCommonMaxWork: (number | undefined)[] = [];
  const sccCommonParamType: ("i32" | "i64" | null)[] = [];
  const sccSetsByIdx: (Set<number> | null)[] = [];
  const sccOwnDepth: number[] = [];
  const sccComposedDepth: number[] = [];
  const sccOwnWork: number[] = [];
  const sccComposedWork: number[] = [];
  const sccWorkUnbounded: boolean[] = [];
  const sccHasBudgetedWork: boolean[] = [];
  for (let si = 0; si < sccs.length; si++) {
    sccIsCyclic.push(false);
    sccIsAllTail.push(false);
    sccCommonMaxDepth.push(0);
    sccCommonMaxMeasure.push(undefined);
    sccCommonMaxWork.push(undefined);
    sccCommonParamType.push(null);
    sccSetsByIdx.push(null);
    sccOwnDepth.push(0);
    sccComposedDepth.push(0);
    sccOwnWork.push(0);
    sccComposedWork.push(0);
    sccWorkUnbounded.push(false);
    sccHasBudgetedWork.push(false);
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

    sccIsCyclic[si] = true;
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
    sccSetsByIdx[si] = sccSet;

    // Classify whether EVERY intra-SCC call edge is a tail call (`0x12 return_call` or
    // `0x13 return_call_indirect`). Only all-tail cycles qualify for O(1) call-stack depth
    // (W3C WebAssembly Core 3.0 §4.4.8); ANY non-tail intra-SCC edge disqualifies the SCC.
    let hasIntraTail = false;
    let hasIntraNonTail = false;
    const tailScanIndirectMemo = new Map<string, boolean>();
    for (let mi = 0; mi < scc.length && !hasIntraNonTail; mi++) {
      const fn = scc[mi]!;
      const codeIdx = fn - importedFuncs;
      if (codeIdx < 0 || codeIdx >= codes.length) {
        hasIntraNonTail = true;
        break;
      }
      const body = codes[codeIdx]!;
      const scanErr = chargeGraphBudget(body.insns.length + 1, fn, null);
      if (scanErr !== null) return scanErr;
      for (let ii = 0; ii < body.insns.length; ii++) {
        const ins = body.insns[ii]!;
        const iop = ins.opcode;
        if ((iop === 0x10 || iop === 0x12) && ins.imm.kind === "u32") {
          if (sccSet.has(ins.imm.value)) {
            if (iop === 0x10) {
              hasIntraNonTail = true;
              break;
            }
            hasIntraTail = true;
          }
        } else if ((iop === 0x11 || iop === 0x13) && ins.imm.kind === "call_indirect") {
          const slotKey = String(ins.imm.typeIndex) + ":" + String(ins.imm.tableIndex);
          let hits = tailScanIndirectMemo.get(slotKey);
          if (hits === undefined) {
            const targets = memoizedResolveIndirectTargets(ins.imm.typeIndex, ins.imm.tableIndex);
            const tErr = chargeGraphBudget(targets.length + 1, fn, ins);
            if (tErr !== null) return tErr;
            hits = isTargetInList(targets, sccSet);
            tailScanIndirectMemo.set(slotKey, hits);
          }
          if (hits) {
            if (iop === 0x11) {
              hasIntraNonTail = true;
              break;
            }
            hasIntraTail = true;
          }
        }
      }
    }
    const isAllTail = hasIntraTail && !hasIntraNonTail;
    sccIsAllTail[si] = isAllTail;

    let commonMaxDepth = -1;
    let commonHasHi: boolean | null = null;
    let commonMaxMeasure: number | undefined = undefined;
    let hasCommonMaxMeasure = false;
    let commonMaxWork: number | undefined = undefined;
    let hasCommonMaxWork = false;
    let commonParamType: "i32" | "i64" | null = null;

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
      if (spec.measureHiParam !== undefined) {
        if (
          !Number.isSafeInteger(spec.measureHiParam) ||
          spec.measureHiParam < 0 ||
          spec.measureHiParam >= ft.params.length ||
          spec.measureHiParam === spec.measureParam
        ) {
          return failRec(
            "invalid-recursion-spec",
            `function ${String(fn)} recursion measureHiParam ${String(spec.measureHiParam)} is invalid`,
            fn,
            null,
            "bounded-recursion",
          );
        }
        const hiType = ft.params[spec.measureHiParam];
        if (hiType !== paramType) {
          return failRec(
            "invalid-recursion-spec",
            `function ${String(fn)} recursion measureHiParam ${String(spec.measureHiParam)} type ${String(hiType)} must match measureParam type ${paramType}`,
            fn,
            null,
            "bounded-recursion",
          );
        }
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
      if (isAllTail) {
        if (spec.maxDepth > MAX_TAIL_RECURSION_STEPS) {
          return failRec(
            "invalid-recursion-spec",
            `all-tail recursion step cap (${String(spec.maxDepth)}) exceeds deterministic limit of ${String(MAX_TAIL_RECURSION_STEPS)}`,
            fn,
            null,
            "bounded-recursion",
          );
        }
      } else if (spec.maxDepth > maxCallDepth) {
        return failRec(
          "call-depth-exceeded",
          `recursion maxDepth (${String(spec.maxDepth)}) exceeds profile cap of ${String(maxCallDepth)}`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      if (spec.maxMeasure !== undefined) {
        const typeMax = paramType === "i32" ? 0xffffffff : Number.MAX_SAFE_INTEGER;
        if (!Number.isSafeInteger(spec.maxMeasure) || spec.maxMeasure < 1 || spec.maxMeasure > typeMax) {
          return failRec(
            "invalid-recursion-spec",
            `function ${String(fn)} recursion maxMeasure (${String(spec.maxMeasure)}) is out of range for ${paramType}`,
            fn,
            null,
            "bounded-recursion",
          );
        }
      }
      if (spec.maxWork !== undefined) {
        if (!Number.isSafeInteger(spec.maxWork) || spec.maxWork < 1 || spec.maxWork > MAX_RECURSION_WORK) {
          return failRec(
            "invalid-recursion-spec",
            `function ${String(fn)} recursion maxWork (${String(spec.maxWork)}) must be in 1..${String(MAX_RECURSION_WORK)}`,
            fn,
            null,
            "bounded-recursion",
          );
        }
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
      const thisHasHi = spec.measureHiParam !== undefined;
      if (commonHasHi === null) {
        commonHasHi = thisHasHi;
      } else if (commonHasHi !== thisHasHi) {
        return failRec(
          "invalid-recursion-spec",
          `mutually recursive SCC members must agree on interval measure (measureHiParam)`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      if (commonParamType === null) {
        commonParamType = paramType;
      } else if (commonParamType !== paramType) {
        return failRec(
          "invalid-recursion-spec",
          `mutually recursive SCC members disagree on measure integer width (${commonParamType} vs ${paramType})`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      if (!hasCommonMaxMeasure) {
        hasCommonMaxMeasure = true;
        commonMaxMeasure = spec.maxMeasure;
      } else if (commonMaxMeasure !== spec.maxMeasure) {
        return failRec(
          "invalid-recursion-spec",
          `mutually recursive SCC members disagree on maxMeasure`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      if (!hasCommonMaxWork) {
        hasCommonMaxWork = true;
        commonMaxWork = spec.maxWork;
      } else if (commonMaxWork !== spec.maxWork) {
        return failRec(
          "invalid-recursion-spec",
          `mutually recursive SCC members disagree on maxWork`,
          fn,
          null,
          "bounded-recursion",
        );
      }
      specByFunc.set(fn, spec);
      cyclicSccByFunc.set(fn, scc);
      cyclicFuncs.add(fn);
    }
    sccCommonMaxDepth[si] = commonMaxDepth;
    sccCommonMaxMeasure[si] = commonMaxMeasure;
    sccCommonMaxWork[si] = commonMaxWork;
    sccCommonParamType[si] = commonParamType;
    sccOwnDepth[si] = isAllTail ? 0 : commonMaxDepth;
  }

  // 3. Refuse `memory.grow` (0x40) anywhere inside a cyclic SCC or any transitive callee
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

  // 3b. Conservatively collect EVERY function whose funcref can escape (referenced by `ref.func`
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

  // 4. Certify path multiplicity / tree work, strict measure decrease, logarithmic activation
  // bounds (counting base activation), and entry guards for every cyclic SCC.
  const calleeHasEntryGuard = new Set<number>();
  const allowedEntryMaxByFunc = new Map<number, number>();
  for (let si = 0; si < sccs.length; si++) {
    if (!sccIsCyclic[si]) continue;
    const scc = sccs[si]!;
    const sccSet = sccSetsByIdx[si]!;
    const isAllTail = sccIsAllTail[si]!;
    const commonMaxDepth = sccCommonMaxDepth[si]!;
    const commonMaxMeasure = sccCommonMaxMeasure[si];
    const commonMaxWork = sccCommonMaxWork[si];
    const commonParamType = sccCommonParamType[si]!;
    const isI32 = commonParamType === "i32";
    const sccIndirectHitMemo = new Map<string, boolean>();
    const sccIndirectTargetsMemo = new Map<string, readonly number[]>();

    let sccMaxBranching = 0;
    let sccHasAnyRecSite = false;
    let sccMinDivFactor = 1;
    const memberResults: Extract<MemberMeasureResult, { ok: true }>[] = [];

    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const body = codes[fn - importedFuncs]!;
      const ft = allFuncTypes[fn]!;
      const spec = specByFunc.get(fn)!;

      const multRes = computeMaxRecursivePathMultiplicity(
        fn,
        body.insns,
        sccSet,
        allFuncTypes,
        mod.types,
        memoizedResolveIndirectTargets,
        sccIndirectHitMemo,
        commonMaxWork,
        workBudget,
      );
      if (multRes.ok === false) return { ok: false, failure: multRes.failure };
      if (multRes.maxCallsPerPath > sccMaxBranching) sccMaxBranching = multRes.maxCallsPerPath;

      const mRes = verifySccMemberMeasure(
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
        maxLocals,
        maxControlDepth,
        maxStackDepth,
        workBudget,
      );
      if (mRes.ok === false) return { ok: false, failure: mRes.failure };
      memberResults.push(mRes);
      if (mRes.hasAnyRecSite) {
        if (!sccHasAnyRecSite) {
          sccHasAnyRecSite = true;
          sccMinDivFactor = mRes.minDivFactor;
        } else if (mRes.minDivFactor < sccMinDivFactor) {
          sccMinDivFactor = mRes.minDivFactor;
        }
      }
    }

    // Determine allowed entry measure bound, exact worst-case step count, and stack depth.
    let allowedEntryMax: number;
    let sccMaxSteps: number;
    if (commonMaxMeasure !== undefined) {
      allowedEntryMax = commonMaxMeasure;
      if (sccMinDivFactor >= 2) {
        sccMaxSteps = maxLogRecursiveSteps(commonMaxMeasure, sccMinDivFactor);
        if (isAllTail) {
          if (sccMaxSteps > commonMaxDepth) {
            return failRec(
              "call-depth-exceeded",
              `all-tail logarithmic recursion from maxMeasure ${String(commonMaxMeasure)} with divisor ${String(sccMinDivFactor)} requires ${String(sccMaxSteps)} steps, exceeding declared maxDepth of ${String(commonMaxDepth)}`,
              scc[0]!,
              null,
              "bounded-recursion",
            );
          }
          sccOwnDepth[si] = 0;
        } else {
          // Explicitly count the base activation (`steps + 1`) whenever logarithmic reduction
          // amplifies `maxMeasure` above `maxDepth`.
          const activations = sccMaxSteps + 1;
          if (commonMaxMeasure > commonMaxDepth && activations > commonMaxDepth) {
            return failRec(
              "call-depth-exceeded",
              `logarithmic recursion from maxMeasure ${String(commonMaxMeasure)} with divisor ${String(sccMinDivFactor)} requires ${String(activations)} activations (including base activation), exceeding declared maxDepth of ${String(commonMaxDepth)}`,
              scc[0]!,
              null,
              "bounded-recursion",
            );
          }
          sccOwnDepth[si] = activations < commonMaxDepth ? activations : commonMaxDepth;
        }
      } else {
        sccMaxSteps = commonMaxMeasure;
        if (commonMaxMeasure > commonMaxDepth) {
          return failRec(
            "call-depth-exceeded",
            `linear recursion maxMeasure (${String(commonMaxMeasure)}) exceeds declared maxDepth (${String(commonMaxDepth)}) without logarithmic div_u/shr_u reduction on every edge`,
            scc[0]!,
            null,
            "bounded-recursion",
          );
        }
        sccOwnDepth[si] = isAllTail ? 0 : commonMaxDepth;
      }
    } else if (sccMinDivFactor >= 2) {
      const maxAllowedLogSteps = isAllTail ? commonMaxDepth : commonMaxDepth - 1;
      const typeCap = isI32 ? 0xffffffff : Number.MAX_SAFE_INTEGER;
      const logEntryMax = maxEntryMeasureForLogSteps(maxAllowedLogSteps, sccMinDivFactor, typeCap);
      allowedEntryMax = logEntryMax > commonMaxDepth ? logEntryMax : commonMaxDepth;
      sccMaxSteps = maxLogRecursiveSteps(allowedEntryMax, sccMinDivFactor);
      sccOwnDepth[si] = isAllTail ? 0 : commonMaxDepth;
    } else {
      allowedEntryMax = commonMaxDepth;
      sccMaxSteps = commonMaxDepth;
      sccOwnDepth[si] = isAllTail ? 0 : commonMaxDepth;
    }

    // Check entry guards for every SCC member (type-width bound suffices ONLY when every edge
    // proves logarithmic shrink `sccMinDivFactor >= 2` and full-width activations fit `maxDepth`).
    let fullTypeSteps = 0;
    if (sccMinDivFactor >= 2) {
      if (isI32) {
        fullTypeSteps = maxLogRecursiveSteps(0xffffffff, sccMinDivFactor);
      } else {
        const u64Steps = maxLogRecursiveStepsU64Max(sccMinDivFactor, workBudget);
        if (u64Steps === null) {
          return failRec(
            "wasm-verify-budget",
            `module verification work budget exceeded computing 64-bit logarithmic depth bound for SCC ${String(scc[0]!)}`,
            scc[0]!,
            null,
            "capacity",
          );
        }
        fullTypeSteps = u64Steps;
      }
    }
    const fullTypeFitsLogBound =
      sccMinDivFactor >= 2 &&
      (commonMaxMeasure === undefined || (isI32 && 0xffffffff <= commonMaxMeasure)) &&
      fullTypeSteps + (isAllTail ? 0 : 1) <= commonMaxDepth;

    // When the full-width entry shortcut admits unguarded full 64-bit (or 32-bit) inputs,
    // step and tree-work bounds MUST use the real full bit-width step count (`fullTypeSteps`),
    // never the 53-bit JS safe-integer approximation.
    if (fullTypeFitsLogBound && fullTypeSteps > sccMaxSteps) {
      sccMaxSteps = fullTypeSteps;
    }

    for (let mi = 0; mi < scc.length; mi++) {
      const fn = scc[mi]!;
      const spec = specByFunc.get(fn)!;
      const mRes = memberResults[mi]!;
      allowedEntryMaxByFunc.set(fn, allowedEntryMax);
      const explicitlyGuarded = !mRes.hasUnguardedSite && mRes.worstExplicitEntryMax <= allowedEntryMax;
      if (explicitlyGuarded || fullTypeFitsLogBound) {
        calleeHasEntryGuard.add(fn);
      } else {
        const isPublicEntry = exportedFuncs.has(fn) || startFunc === fn || escapedFuncRefs.has(fn);
        if (isPublicEntry) {
          return failRec(
            "recursion-entry-unbounded",
            spec.measureHiParam !== undefined
              ? `exported recursive function ${String(fn)} must guard 0 <= (hi - lo) <= ${String(allowedEntryMax)} before recursing`
              : `exported recursive function ${String(fn)} must guard 0 <= measure parameter ${String(spec.measureParam)} <= ${String(allowedEntryMax)} before recursing`,
            fn,
            mRes.worstEntryInsn,
            "bounded-recursion",
          );
        }
      }
    }

    // Certify total work for branching tree recursion (and any explicitly declared `maxWork`).
    const effectiveBranching = sccMaxBranching > 0 ? sccMaxBranching : 1;
    if (commonMaxWork !== undefined) sccHasBudgetedWork[si] = true;
    if (effectiveBranching > 1 || commonMaxWork !== undefined) {
      const cap = commonMaxWork !== undefined ? commonMaxWork : MAX_RECURSION_WORK;
      const work = worstCaseTreeWork(effectiveBranching, sccMaxSteps, cap);
      if (work === null) {
        return failRec(
          "recursion-work-exceeded",
          `recursive SCC (branching ${String(effectiveBranching)}, max steps ${String(sccMaxSteps)}) worst-case invocations exceed declared maxWork of ${String(cap)}`,
          scc[0]!,
          null,
          "bounded-recursion",
        );
      }
      sccOwnWork[si] = work;
    } else {
      sccOwnWork[si] = sccMaxSteps + 1;
    }
  }

  // 5. Composed call-depth and exact call-site-summed work DP across the SCC DAG (callee-first).
  let composedMaxDepth = 0;
  const crossWorkIndirectMemo = new Map<string, { cost: number; unbounded: boolean }>();
  for (let si = 0; si < sccs.length; si++) {
    const scc = sccs[si]!;
    let maxChildCross = 0;
    let hasCyclicChild = false;
    let hasBudgetedChild = false;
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
        if (sccIsCyclic[nextScc] || (sccComposedWork[nextScc] as number) > 0 || sccWorkUnbounded[nextScc]) {
          hasCyclicChild = true;
        }
        if (sccHasBudgetedWork[nextScc]) {
          hasBudgetedChild = true;
        }
      }
    }
    const totalDepth = (sccOwnDepth[si] as number) + maxChildCross;
    sccComposedDepth[si] = totalDepth;
    if (totalDepth > composedMaxDepth) composedMaxDepth = totalDepth;
    if (totalDepth > maxCallDepth) {
      return failRec(
        "call-depth-exceeded",
        `composed call depth (${String(totalDepth)}) exceeds profile cap of ${String(maxCallDepth)}`,
        scc[0]!,
        null,
        "acyclic-calls",
      );
    }

    const commonMaxWork = sccCommonMaxWork[si];
    const workCap = commonMaxWork !== undefined ? commonMaxWork : MAX_RECURSION_WORK;
    let sccCrossWork = 0;
    let sccCrossUnbounded = false;
    let sccCrossOffender: WasmInsn | null = null;
    if (hasCyclicChild) {
      for (let mi = 0; mi < scc.length; mi++) {
        const fn = scc[mi]!;
        const ci = fn - importedFuncs;
        if (ci < 0 || ci >= codes.length) continue;
        const body = codes[ci]!;
        const crossRes = computeMaxCrossSccChildWorkPerActivation(
          fn,
          si,
          body.insns,
          sccIdOf,
          sccComposedWork,
          sccWorkUnbounded,
          allFuncTypes,
          mod.types,
          memoizedResolveIndirectTargets,
          crossWorkIndirectMemo,
          workCap,
          workBudget,
        );
        if (crossRes.ok === false) return { ok: false, failure: crossRes.failure };
        if (crossRes.unbounded) {
          sccCrossUnbounded = true;
          if (sccCrossOffender === null) sccCrossOffender = crossRes.offenderInsn;
        }
        if (crossRes.maxCrossWork > sccCrossWork) sccCrossWork = crossRes.maxCrossWork;
      }
    }

    if (sccIsCyclic[si]) {
      const ownW = sccOwnWork[si] as number;
      const requiresWorkCheck = commonMaxWork !== undefined || sccHasBudgetedWork[si] || hasBudgetedChild;
      if (hasBudgetedChild) sccHasBudgetedWork[si] = true;
      if (sccCrossUnbounded) {
        if (requiresWorkCheck) {
          return failRec(
            "recursion-work-exceeded",
            `recursive SCC ${String(scc[0]!)} invokes cyclic callee in a loop or exceeds declared maxWork of ${String(workCap)}`,
            scc[0]!,
            sccCrossOffender,
            "bounded-recursion",
          );
        }
        sccWorkUnbounded[si] = true;
        sccComposedWork[si] = workCap;
      } else {
        // Total cyclic invocations across all `ownW` activations of this SCC:
        // `ownW` own activations + `ownW * sccCrossWork` child activations, overflow-checked.
        const overflows =
          ownW > workCap || (sccCrossWork > 0 && sccCrossWork > Math.floor((workCap - ownW) / ownW));
        if (overflows) {
          if (requiresWorkCheck) {
            return failRec(
              "recursion-work-exceeded",
              `composed recursive work across SCC DAG exceeds declared maxWork of ${String(workCap)}`,
              scc[0]!,
              sccCrossOffender,
              "bounded-recursion",
            );
          }
          sccWorkUnbounded[si] = true;
          sccComposedWork[si] = workCap;
        } else {
          sccComposedWork[si] = ownW + ownW * sccCrossWork;
        }
      }
    } else {
      sccComposedWork[si] = sccCrossWork;
      sccWorkUnbounded[si] = sccCrossUnbounded;
      if (hasBudgetedChild) sccHasBudgetedWork[si] = true;
    }
  }

  // 6. Verify EVERY cross-SCC caller (acyclic OR from a different cyclic SCC) entering an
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
          allowedEntryMaxByFunc,
          cyclicFuncs,
          calleeHasEntryGuard,
          memoizedResolveIndirectTargets,
          cyclicIndirectTargetsMemo,
          maxLocals,
          maxControlDepth,
          maxStackDepth,
          workBudget,
        );
        if (callerErr !== null) return callerErr;
      }
    }
  }

  // 7. Emit defined code indices in callee-first SCC topological order.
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
