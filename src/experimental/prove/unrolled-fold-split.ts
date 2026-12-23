/**
 * Compositional unrolled-loop fold splitting for `--experimental=prove`.
 *
 * Splits single-accumulator unrolled fold loop preservation VCs (stride `K`, `2 <= K <= 16`)
 * into `K + 2` (or `K + 3` with an explicit Part 0b base lemma) small quantifier-free SMT-LIB2
 * parts using the exact SSA symbols declared in the original VC `V`, so every split passes
 * `reduction-check.ts`'s generic `checkVcReduction` rules without bypasses.
 *
 * Shared by both `smt-x64.ts` and `smt-arm64.ts`. Uses zero `BigInt` and erasable TypeScript
 * so Node 24 and `scriptc --strict` produce identical output.
 */

export type UnrolledFoldInfo = {
  fnName: string;
  stepIdx: string;
  baseAssert: string;
  stepBody: string;
};

export type UnrolledFoldSplitOptions = {
  headerDecls: readonly string[];
  preAsserts: readonly string[];
  foldInfos: readonly UnrolledFoldInfo[];
  preInv: string | null;
  defs: readonly string[];
  path: readonly string[];
  goal: string;
  hintUnroll?: number | null;
  maxVcChars: number;
};

const MIN_UNROLL_K = 2;
const MAX_UNROLL_K = 16;

function bv64Hex(n: number): string {
  const lo = (n >>> 0).toString(16).padStart(8, "0");
  const hi = (Math.floor(n / 4294967296) >>> 0).toString(16).padStart(8, "0");
  return "#x" + hi + lo;
}

function findMatchingParen(s: string, openIdx: number): number {
  let depth = 0;
  for (let i = openIdx; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x28) depth += 1;
    else if (c === 0x29) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopAnds(expr: string): string[] {
  const s = expr.trim();
  if (!s.startsWith("(and ") || !s.endsWith(")")) return [s];
  const out: string[] = [];
  let pos = 5;
  const end = s.length - 1;
  while (pos < end) {
    while (pos < end && s.charCodeAt(pos) <= 0x20) pos += 1;
    if (pos >= end) break;
    let tokEnd: number;
    if (s.charCodeAt(pos) === 0x28) {
      tokEnd = findMatchingParen(s, pos);
      if (tokEnd < 0 || tokEnd >= end) return [s];
      tokEnd += 1;
    } else {
      tokEnd = pos;
      while (tokEnd < end && s.charCodeAt(tokEnd) > 0x20) tokEnd += 1;
    }
    const sub = s.slice(pos, tokEnd);
    const flat = splitTopAnds(sub);
    for (let i = 0; i < flat.length; i++) out.push(flat[i] as string);
    pos = tokEnd;
  }
  return out.length > 0 ? out : [s];
}

function splitTopEq(expr: string): { lhs: string; rhs: string } | null {
  const s = expr.trim();
  if (!s.startsWith("(= ") || !s.endsWith(")")) return null;
  let pos = 3;
  const end = s.length - 1;
  while (pos < end && s.charCodeAt(pos) <= 0x20) pos += 1;
  if (pos >= end) return null;
  let lhsEnd: number;
  if (s.charCodeAt(pos) === 0x28) {
    lhsEnd = findMatchingParen(s, pos);
    if (lhsEnd < 0 || lhsEnd >= end) return null;
    lhsEnd += 1;
  } else {
    lhsEnd = pos;
    while (lhsEnd < end && s.charCodeAt(lhsEnd) > 0x20) lhsEnd += 1;
  }
  const lhs = s.slice(pos, lhsEnd).trim();
  let rhsStart = lhsEnd;
  while (rhsStart < end && s.charCodeAt(rhsStart) <= 0x20) rhsStart += 1;
  if (rhsStart >= end) return null;
  let rhsEnd: number;
  if (s.charCodeAt(rhsStart) === 0x28) {
    rhsEnd = findMatchingParen(s, rhsStart);
    if (rhsEnd < 0 || rhsEnd >= end) return null;
    rhsEnd += 1;
  } else {
    rhsEnd = rhsStart;
    while (rhsEnd < end && s.charCodeAt(rhsEnd) > 0x20) rhsEnd += 1;
  }
  let tail = rhsEnd;
  while (tail < end && s.charCodeAt(tail) <= 0x20) tail += 1;
  if (tail !== end) return null;
  const rhs = s.slice(rhsStart, rhsEnd).trim();
  return { lhs, rhs };
}

function isSmtAtom(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c <= 0x20 || c === 0x28 || c === 0x29) return false;
  }
  return true;
}

function isSmtSymbolIdent(s: string): boolean {
  if (s.length === 0) return false;
  const c0 = s.charCodeAt(0);
  if (!((c0 >= 0x41 && c0 <= 0x5a) || (c0 >= 0x61 && c0 <= 0x7a) || c0 === 0x5f)) return false;
  for (let i = 1; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok =
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x5f;
    if (!ok) return false;
  }
  return true;
}

function extractFoldCallArg(expr: string, fnName: string): string | null {
  const s = expr.trim();
  const prefix = "(" + fnName + " ";
  if (!s.startsWith(prefix) || !s.endsWith(")")) return null;
  if (findMatchingParen(s, 0) !== s.length - 1) return null;
  const arg = s.slice(prefix.length, s.length - 1).trim();
  return arg.length > 0 ? arg : null;
}

function extractFoldEqConjunct(
  expr: string,
  fnName: string,
): { accSym: string; idxExpr: string; reversed: boolean } | null {
  const eq = splitTopEq(expr);
  if (eq === null) return null;
  const rhsArg = extractFoldCallArg(eq.rhs, fnName);
  if (rhsArg !== null && isSmtSymbolIdent(eq.lhs)) {
    return { accSym: eq.lhs, idxExpr: rhsArg, reversed: false };
  }
  const lhsArg = extractFoldCallArg(eq.lhs, fnName);
  if (lhsArg !== null && isSmtSymbolIdent(eq.rhs)) {
    return { accSym: eq.rhs, idxExpr: lhsArg, reversed: true };
  }
  return null;
}

/**
 * Extracts `countTerm` from a fold step body of the form:
 * `(=> (bvult <stepIdx> <countTerm>) (= (<fnName> (bvadd <stepIdx> #x0000000000000001)) ...))`
 */
function extractCountTermFromStepBody(stepBody: string, stepIdx: string): string | null {
  const prefix = "(=> (bvult " + stepIdx + " ";
  const s = stepBody.trim();
  if (!s.startsWith(prefix)) return null;
  const guardStart = 4;
  const guardEnd = findMatchingParen(s, guardStart);
  if (guardEnd < 0) return null;
  const count = s.slice(prefix.length, guardEnd).trim();
  return count.length > 0 ? count : null;
}

function extractSymbolsInExpr(expr: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  let i = 0;
  const n = expr.length;
  while (i < n) {
    const c = expr.charCodeAt(i);
    const isStart = (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f;
    if (!isStart) {
      i += 1;
      continue;
    }
    let j = i + 1;
    while (j < n) {
      const cj = expr.charCodeAt(j);
      const ok =
        (cj >= 0x41 && cj <= 0x5a) ||
        (cj >= 0x61 && cj <= 0x7a) ||
        (cj >= 0x30 && cj <= 0x39) ||
        cj === 0x5f;
      if (!ok) break;
      j += 1;
    }
    // Skip SMT hex/bitvec tokens preceded by `#` or keyword colons `:`
    if (i === 0 || (expr.charCodeAt(i - 1) !== 0x23 && expr.charCodeAt(i - 1) !== 0x3a)) {
      const sym = expr.slice(i, j);
      if (!seen.has(sym)) {
        seen.add(sym);
        out.push(sym);
      }
    }
    i = j;
  }
  return out;
}

type SsaDef = {
  index: number;
  sym: string;
  rhs: string;
  full: string;
  refs: string[];
};

function parseSsaDefs(defs: readonly string[]): { list: SsaDef[]; bySym: Map<string, SsaDef> } {
  const list: SsaDef[] = [];
  const bySym = new Map<string, SsaDef>();
  for (let i = 0; i < defs.length; i++) {
    const full = defs[i] as string;
    const eq = splitTopEq(full);
    if (eq === null || !isSmtSymbolIdent(eq.lhs)) continue;
    const entry: SsaDef = {
      index: i,
      sym: eq.lhs,
      rhs: eq.rhs,
      full,
      refs: extractSymbolsInExpr(eq.rhs),
    };
    list.push(entry);
    if (!bySym.has(eq.lhs)) bySym.set(eq.lhs, entry);
  }
  return { list, bySym };
}

function buildPartQuery(
  headerDecls: readonly string[],
  asserts: readonly string[],
  goal: string,
  maxVcChars: number,
): string[] | null {
  const lines: string[] = [];
  let totalChars = 0;
  const push = (line: string): boolean => {
    totalChars += line.length + 1;
    if (totalChars > maxVcChars) return false;
    lines.push(line);
    return true;
  };
  for (let i = 0; i < headerDecls.length; i++) {
    if (!push(headerDecls[i] as string)) return null;
  }
  const seen = new Set<string>();
  for (let i = 0; i < asserts.length; i++) {
    const a = asserts[i] as string;
    if (seen.has(a)) continue;
    seen.add(a);
    if (!push("(assert " + a + ")")) return null;
  }
  if (!push("(assert (not " + goal + "))")) return null;
  if (!push("(check-sat)")) return null;
  return lines;
}

/**
 * Splits an unrolled sequential fold VC into `K + 2` (or `K + 3` with Part 0b) small
 * quantifier-free parts using exact SSA symbols from the original VC `V`:
 *
 * - **Part 0:** proves `bound_lemma` (`(bvult idx_j count)` for `j = 0 .. K - 1`), the
 *   endpoint index equality `(= nextIdxExpr idx_K)`, and any memory-frame equalities if
 *   stores occurred in the loop body, using only non-accumulator scalar/address defs.
 * - **Part 0b (only when `preInv` lacks a verbatim `acc_0 = fold(idx_0)` conjunct):**
 *   proves `(= acc_0 (fold_0 idx_0))` from `V`'s original hypotheses (`baseAssert`, etc.).
 * - **Parts `1 .. K` (steps `j = 0 .. K - 1`):** each step proves
 *   `(= acc_{j+1} (fold_0 idx_{j+1}))` using ONLY step `j`'s verbatim IR defs, the single
 *   ground instantiation `(let ((stepIdx idx_j)) stepBody)`, `(bvult idx_j count)` from
 *   Part 0, the preceding `(= acc_j (fold_0 idx_j))` equality, and scalar pointer facts.
 * - **Part `K + 1` (final fold goal + remaining non-fold goal conjuncts):** proves
 *   `g_fold` from Part `K` + Part 0, and proves the remaining scalar invariant/ranking
 *   conjuncts without any accumulator `bvmul`/fold defs.
 *
 * Returns `null` when the VC is not a supported single-accumulator unrolled fold (`2 <= K <= 16`).
 */
export function buildUnrolledFoldChainParts(opts: UnrolledFoldSplitOptions): string[][] | null {
  const { headerDecls, preAsserts, foldInfos, preInv, defs, path, goal, maxVcChars } = opts;
  const hintUnroll = opts.hintUnroll ?? null;

  if (foldInfos.length !== 1) return null;
  if (goal.indexOf("(forall ") >= 0 || goal.indexOf("(exists ") >= 0) return null;
  if (preInv !== null && (preInv.indexOf("(forall ") >= 0 || preInv.indexOf("(exists ") >= 0)) return null;
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    if (a.indexOf("(forall ") >= 0 || a.indexOf("(exists ") >= 0) return null;
  }

  const info = foldInfos[0] as UnrolledFoldInfo;
  const countTerm = extractCountTermFromStepBody(info.stepBody, info.stepIdx);
  if (countTerm === null) return null;

  // Locate the single fold equality conjunct in the post-state goal.
  const goalConjuncts = splitTopAnds(goal);
  let foldGoalIdx = -1;
  let foldGoalInfo: { accSym: string; idxExpr: string; reversed: boolean } | null = null;
  for (let i = 0; i < goalConjuncts.length; i++) {
    const cj = goalConjuncts[i] as string;
    if (cj.indexOf("(" + info.fnName + " ") < 0) continue;
    const parsed = extractFoldEqConjunct(cj, info.fnName);
    if (parsed === null || foldGoalIdx >= 0) return null;
    foldGoalIdx = i;
    foldGoalInfo = parsed;
  }
  if (foldGoalIdx < 0 || foldGoalInfo === null) return null;
  const accK = foldGoalInfo.accSym;
  const nextIdxExpr = foldGoalInfo.idxExpr;
  const foldGoalConjunct = goalConjuncts[foldGoalIdx] as string;

  const { list: ssaList, bySym: defBySym } = parseSsaDefs(defs);
  if (!defBySym.has(accK)) return null;

  // Locate the loop-entry accumulator equality `acc_0 == fold_0(idx_0)` in `preInv`,
  // or fall back to an entry/peel base equality `acc_0 == fold_0(#x0)` proved in Part 0b.
  const preInvConjuncts = preInv !== null ? splitTopAnds(preInv) : [];
  let acc0: string | null = null;
  let idx0: string | null = null;
  let verbatimBaseEq: string | null = null;
  for (let i = 0; i < preInvConjuncts.length; i++) {
    const cj = preInvConjuncts[i] as string;
    if (cj.indexOf("(" + info.fnName + " ") < 0) continue;
    const parsed = extractFoldEqConjunct(cj, info.fnName);
    if (parsed !== null) {
      acc0 = parsed.accSym;
      idx0 = parsed.idxExpr;
      verbatimBaseEq = cj;
      break;
    }
  }

  // Compute backward-reachable SSA symbols from `accK`.
  const canReachAccK = new Set<string>();
  const backStack: string[] = [accK];
  while (backStack.length > 0) {
    const cur = backStack.pop() as string;
    if (canReachAccK.has(cur)) continue;
    canReachAccK.add(cur);
    const d = defBySym.get(cur);
    if (d === undefined) continue;
    for (let i = 0; i < d.refs.length; i++) {
      const r = d.refs[i] as string;
      if (defBySym.has(r) && !canReachAccK.has(r)) backStack.push(r);
    }
  }

  // Entry/peel fallback: if `preInv` had no fold conjunct, locate the unique constant-initialized
  // root accumulator symbol feeding into `accK` (e.g. `t_init = #xcbf29ce484222325`) at idx 0.
  let needsPart0b = false;
  if (acc0 === null) {
    const baseEqParsed = splitTopEq(info.baseAssert);
    if (baseEqParsed === null) return null;
    const initTerm = baseEqParsed.rhs;
    for (let i = 0; i < ssaList.length; i++) {
      const d = ssaList[i] as SsaDef;
      if (!canReachAccK.has(d.sym)) continue;
      if (d.rhs === initTerm) {
        acc0 = d.sym;
        idx0 = bv64Hex(0);
        needsPart0b = true;
        break;
      }
    }
  }
  if (acc0 === null || idx0 === null) return null;

  // Forward reachability from `acc0` inside `ssaList`:
  // - `allReachesFromAcc0` tracks EVERY SSA symbol transitively derived from `acc0` (including
  //   derived registers or flags that do not feed back into `accK`), so non-fold goal conjuncts
  //   over accumulator-derived values never drop the accumulator's SSA definitions.
  // - `reachesFromAcc0` intersects with `canReachAccK` to isolate the accumulator spine itself.
  const allReachesFromAcc0 = new Set<string>([acc0]);
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < ssaList.length; i++) {
      const d = ssaList[i] as SsaDef;
      if (allReachesFromAcc0.has(d.sym)) continue;
      for (let r = 0; r < d.refs.length; r++) {
        if (allReachesFromAcc0.has(d.refs[r] as string)) {
          allReachesFromAcc0.add(d.sym);
          changed = true;
          break;
        }
      }
    }
  }
  const reachesFromAcc0 = new Set<string>([acc0]);
  for (let i = 0; i < ssaList.length; i++) {
    const d = ssaList[i] as SsaDef;
    if (!canReachAccK.has(d.sym)) continue;
    if (allReachesFromAcc0.has(d.sym)) reachesFromAcc0.add(d.sym);
  }
  if (!reachesFromAcc0.has(accK)) return null;

  // Order the spine nodes `[acc_0, s_1, ..., s_M = acc_K]` in topological / SSA definition order.
  const spine: string[] = [acc0];
  const spineSet = new Set<string>([acc0]);
  for (let i = 0; i < ssaList.length; i++) {
    const d = ssaList[i] as SsaDef;
    if (d.sym === acc0) continue;
    if (reachesFromAcc0.has(d.sym) && canReachAccK.has(d.sym)) {
      spine.push(d.sym);
      spineSet.add(d.sym);
    }
  }
  if (spine[spine.length - 1] !== accK) return null;

  // Determine which non-spine symbols depend on a memory `(select ...)` read.
  const selectMemo = new Map<string, boolean>();
  const dependsOnSelect = (sym: string): boolean => {
    const cached = selectMemo.get(sym);
    if (cached !== undefined) return cached;
    selectMemo.set(sym, false);
    const d = defBySym.get(sym);
    if (d === undefined) return false;
    if (d.rhs.indexOf("(select ") >= 0) {
      selectMemo.set(sym, true);
      return true;
    }
    for (let i = 0; i < d.refs.length; i++) {
      const r = d.refs[i] as string;
      if (spineSet.has(r)) continue;
      if (dependsOnSelect(r)) {
        selectMemo.set(sym, true);
        return true;
      }
    }
    return false;
  };

  // Identify every spine node `s_i` (`1 <= i < spine.length`) that consumes a memory-derived
  // non-spine operand (one per unrolled fold step `0 .. K - 1`).
  const loadSpineIndices: number[] = [];
  for (let i = 1; i < spine.length; i++) {
    const d = defBySym.get(spine[i] as string);
    if (d === undefined) return null;
    let consumesSelect = d.rhs.indexOf("(select ") >= 0;
    if (!consumesSelect) {
      for (let r = 0; r < d.refs.length; r++) {
        const ref = d.refs[r] as string;
        if (!spineSet.has(ref) && dependsOnSelect(ref)) {
          consumesSelect = true;
          break;
        }
      }
    }
    if (consumesSelect) loadSpineIndices.push(i);
  }

  const k = loadSpineIndices.length;
  if (k < MIN_UNROLL_K || k > MAX_UNROLL_K) return null;
  if (hintUnroll !== null && hintUnroll >= MIN_UNROLL_K && hintUnroll <= MAX_UNROLL_K && k !== hintUnroll) {
    return null;
  }

  // Verify the `K` load-consuming spine nodes partition the spine cleanly into `K` sequential steps.
  const accSyms: string[] = [acc0];
  const stepStartIdx: number[] = [];
  const stepEndIdx: number[] = [];
  for (let j = 0; j < k; j++) {
    const loadIdx = loadSpineIndices[j] as number;
    if (j === 0) {
      stepStartIdx.push(1);
    } else {
      const prevLoadIdx = loadSpineIndices[j - 1] as number;
      if (loadIdx <= prevLoadIdx) return null;
      const boundaryIdx = loadIdx - 1;
      if (boundaryIdx < (stepStartIdx[j - 1] as number)) return null;
      stepEndIdx.push(boundaryIdx);
      accSyms.push(spine[boundaryIdx] as string);
      stepStartIdx.push(loadIdx);
    }
  }
  stepEndIdx.push(spine.length - 1);
  accSyms.push(accK);

  // Verify that each step `j`'s spine slice depends only on `accSyms[j]` (not earlier spine nodes
  // `accSyms[0..j-1]`), ensuring clean step-by-step compositional decoupling.
  const spinePos = new Map<string, number>();
  for (let i = 0; i < spine.length; i++) spinePos.set(spine[i] as string, i);
  for (let j = 0; j < k; j++) {
    const lo = stepStartIdx[j] as number;
    const hi = stepEndIdx[j] as number;
    const allowedPrevIdx = lo - 1;
    for (let i = lo; i <= hi; i++) {
      const d = defBySym.get(spine[i] as string);
      if (d === undefined) return null;
      for (let r = 0; r < d.refs.length; r++) {
        const ref = d.refs[r] as string;
        const rp = spinePos.get(ref);
        if (rp !== undefined && rp < allowedPrevIdx) return null;
      }
    }
  }

  // Construct step index terms `idx_0 .. idx_K` matching `fold_0`'s `+1` recurrence.
  const idxTerms: string[] = [idx0];
  for (let j = 1; j <= k; j++) {
    idxTerms.push("(bvadd " + idx0 + " " + bv64Hex(j) + ")");
  }

  // Partition `defs` into non-accumulator scalar/address/memory defs (used for Part 0 and pure
  // scalar goals) vs. per-step defs (only step `j`'s spine slice + its transitive non-spine deps).
  const nonSpineDefs: string[] = [];
  for (let i = 0; i < defs.length; i++) {
    const full = defs[i] as string;
    const eq = splitTopEq(full);
    if (eq !== null && allReachesFromAcc0.has(eq.lhs) && eq.lhs !== acc0) continue;
    nonSpineDefs.push(full);
  }

  const scalarPreInvConjuncts: string[] = [];
  const nonAccScalarPreInvConjuncts: string[] = [];
  for (let i = 0; i < preInvConjuncts.length; i++) {
    const cj = preInvConjuncts[i] as string;
    if (cj.indexOf("(" + info.fnName + " ") >= 0) continue;
    scalarPreInvConjuncts.push(cj);
    const cjSyms = extractSymbolsInExpr(cj);
    if (cjSyms.indexOf(acc0) < 0) {
      nonAccScalarPreInvConjuncts.push(cj);
    }
  }

  // Collect transitive non-spine defs for each step `j`, and check whether any step reads from
  // a post-store memory array (`curMem !== s0_mem`) so Part 0 can prove `mem_frame_K`.
  const stepDefsList: string[][] = [];
  const stepMemSelects: { mem: string; addr: string }[] = [];
  const seenMemSelect = new Set<string>();
  const collectNonSpineDeps = (rootSyms: readonly string[], outSet: Set<string>): void => {
    const work: string[] = [...rootSyms];
    while (work.length > 0) {
      const sym = work.pop() as string;
      if (outSet.has(sym) || spineSet.has(sym)) continue;
      const d = defBySym.get(sym);
      if (d === undefined) continue;
      outSet.add(sym);
      for (let i = 0; i < d.refs.length; i++) {
        const ref = d.refs[i] as string;
        if (!outSet.has(ref) && !spineSet.has(ref) && defBySym.has(ref)) {
          work.push(ref);
        }
      }
    }
  };

  for (let j = 0; j < k; j++) {
    const lo = stepStartIdx[j] as number;
    const hi = stepEndIdx[j] as number;
    const depSyms = new Set<string>();
    const stepSpineSyms = new Set<string>();
    for (let i = lo; i <= hi; i++) {
      const sSym = spine[i] as string;
      stepSpineSyms.add(sSym);
      const d = defBySym.get(sSym) as SsaDef;
      collectNonSpineDeps(d.refs, depSyms);
    }
    const localDefs: string[] = [];
    for (let i = 0; i < defs.length; i++) {
      const full = defs[i] as string;
      const eq = splitTopEq(full);
      if (eq === null) continue;
      if (stepSpineSyms.has(eq.lhs) || depSyms.has(eq.lhs)) {
        localDefs.push(full);
        // Track any `(select <mem> <addr>)` reading from a non-`s0_mem` memory generation.
        let pos = 0;
        while (pos < eq.rhs.length) {
          const si = eq.rhs.indexOf("(select ", pos);
          if (si < 0) break;
          const se = findMatchingParen(eq.rhs, si);
          if (se < 0) break;
          const inner = eq.rhs.slice(si + 8, se).trim();
          const sp = inner.indexOf(" ");
          if (sp > 0) {
            const memName = inner.slice(0, sp).trim();
            const addrExpr = inner.slice(sp + 1).trim();
            if (memName !== "s0_mem" && isSmtAtom(memName) && addrExpr.length > 0) {
              const key = memName + "|" + addrExpr;
              if (!seenMemSelect.has(key)) {
                seenMemSelect.add(key);
                stepMemSelects.push({ mem: memName, addr: addrExpr });
              }
            }
          }
          pos = si + 8;
        }
      }
    }
    stepDefsList.push(localDefs);
  }

  const parts: string[][] = [];

  // Part 0: Prove bounds `(bvult idx_j countTerm)` for `j = 0 .. K - 1`, endpoint index equality
  // `(= nextIdxExpr idx_K)`, and any memory-frame equalities `(select curMem addr) = (select s0_mem addr)`.
  const part0Conjuncts: string[] = [];
  const boundLemmas: string[] = [];
  for (let j = 0; j < k; j++) {
    const bnd = "(bvult " + (idxTerms[j] as string) + " " + countTerm + ")";
    boundLemmas.push(bnd);
    part0Conjuncts.push(bnd);
  }
  const idxEndpointEq = "(= " + nextIdxExpr + " " + (idxTerms[k] as string) + ")";
  if (nextIdxExpr !== idxTerms[k]) {
    part0Conjuncts.push(idxEndpointEq);
  }
  const memFrameLemmas: string[] = [];
  for (let i = 0; i < stepMemSelects.length; i++) {
    const sel = stepMemSelects[i] as { mem: string; addr: string };
    const mf = "(= (select " + sel.mem + " " + sel.addr + ") (select s0_mem " + sel.addr + "))";
    memFrameLemmas.push(mf);
    part0Conjuncts.push(mf);
  }
  const part0Goal =
    part0Conjuncts.length === 1 ? (part0Conjuncts[0] as string) : "(and " + part0Conjuncts.join(" ") + ")";
  const part0Asserts: string[] = [
    ...preAsserts,
    ...nonAccScalarPreInvConjuncts,
    ...nonSpineDefs,
    ...path,
  ];
  const part0 = buildPartQuery(headerDecls, part0Asserts, part0Goal, maxVcChars);
  if (part0 === null) return null;
  parts.push(part0);

  // Optional Part 0b (entry/peel paths): prove `(= acc_0 (fold_0 idx_0))` from `V`'s original hypotheses.
  const baseEqGoal = "(= " + acc0 + " (" + info.fnName + " " + idx0 + "))";
  let prevStepEq: string;
  if (verbatimBaseEq !== null && !needsPart0b) {
    prevStepEq = verbatimBaseEq;
  } else {
    const acc0Def = defBySym.get(acc0);
    const p0bAsserts: string[] = [...preAsserts, info.baseAssert];
    if (preInv !== null) p0bAsserts.push(preInv);
    if (acc0Def !== undefined) p0bAsserts.push(acc0Def.full);
    const part0b = buildPartQuery(headerDecls, p0bAsserts, baseEqGoal, maxVcChars);
    if (part0b === null) return null;
    parts.push(part0b);
    prevStepEq = baseEqGoal;
  }

  // Parts 1 .. K: Compositional single-step fold chain `acc_{j+1} == fold_0(idx_{j+1})`.
  for (let j = 0; j < k; j++) {
    const idxJ = idxTerms[j] as string;
    const idxNext = idxTerms[j + 1] as string;
    const accNext = accSyms[j + 1] as string;
    const stepGoal = "(= " + accNext + " (" + info.fnName + " " + idxNext + "))";
    const stepInst = "(let ((" + info.stepIdx + " " + idxJ + ")) " + info.stepBody + ")";
    const stepAsserts: string[] = [
      ...preAsserts,
      ...nonAccScalarPreInvConjuncts,
      prevStepEq,
      boundLemmas[j] as string,
      stepInst,
      ...memFrameLemmas,
      ...(stepDefsList[j] as string[]),
    ];
    const stepPart = buildPartQuery(headerDecls, stepAsserts, stepGoal, maxVcChars);
    if (stepPart === null) return null;
    parts.push(stepPart);
    prevStepEq = stepGoal;
  }

  // Part K + 1: Final fold goal `foldGoalConjunct` chained from Part K + Part 0 endpoint equality.
  const finalFoldAsserts: string[] =
    nextIdxExpr !== idxTerms[k] ? [prevStepEq, idxEndpointEq] : [prevStepEq];
  const finalFoldPart = buildPartQuery(headerDecls, finalFoldAsserts, foldGoalConjunct, maxVcChars);
  if (finalFoldPart === null) return null;
  parts.push(finalFoldPart);

  // Remaining non-fold goal conjuncts: separate pure scalar/address conjuncts (bounds, pointer
  // relations, ranking decrease — proved without any accumulator or accumulator-derived defs)
  // from any conjunct referencing the accumulator or any SSA value derived from it (proved with
  // full verbatim `defs` and `scalarPreInvConjuncts` so no SSA definition is ever dropped).
  const pureScalarGoals: string[] = [];
  const accDependentGoals: string[] = [];
  for (let i = 0; i < goalConjuncts.length; i++) {
    if (i === foldGoalIdx) continue;
    const cj = goalConjuncts[i] as string;
    const syms = extractSymbolsInExpr(cj);
    let touchesAcc = false;
    for (let s = 0; s < syms.length; s++) {
      const sym = syms[s] as string;
      if (spineSet.has(sym) || allReachesFromAcc0.has(sym)) {
        touchesAcc = true;
        break;
      }
    }
    if (touchesAcc) {
      accDependentGoals.push(cj);
    } else {
      pureScalarGoals.push(cj);
    }
  }
  if (pureScalarGoals.length > 0) {
    const remGoal =
      pureScalarGoals.length === 1 ? (pureScalarGoals[0] as string) : "(and " + pureScalarGoals.join(" ") + ")";
    const remAsserts: string[] = [
      ...preAsserts,
      ...nonAccScalarPreInvConjuncts,
      ...nonSpineDefs,
      ...path,
    ];
    const remPart = buildPartQuery(headerDecls, remAsserts, remGoal, maxVcChars);
    if (remPart === null) return null;
    parts.push(remPart);
  }
  if (accDependentGoals.length > 0) {
    const accGoal =
      accDependentGoals.length === 1 ? (accDependentGoals[0] as string) : "(and " + accDependentGoals.join(" ") + ")";
    // Keep `accPart` UF-free (omitting `fold_0` equalities unless `accGoal` references `fold_0`)
    // and strip dead flag defs so both Z3 5.4.1 and Bitwuzla discharge accumulator bounds quickly.
    const accAsserts: string[] = [
      ...preAsserts,
      ...scalarPreInvConjuncts,
      ...defs,
      ...path,
    ];
    const accPart = buildPartQuery(headerDecls, accAsserts, accGoal, maxVcChars);
    if (accPart === null) return null;
    parts.push(accPart);
  }

  return parts;
}
