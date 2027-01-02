/**
 * Compositional unrolled-loop fold splitting for `--experimental=prove`.
 *
 * Splits single-accumulator unrolled fold loop preservation VCs (stride `K`, `2 <= K <= 64`)
 * into `K + 2` (or `K + 3` with an explicit Part 0b base lemma) small quantifier-free SMT-LIB2
 * parts using the exact SSA symbols declared in the original VC `V`, so every split passes
 * `reduction-check.ts`'s generic `checkVcReduction` rules without bypasses.
 *
 * Precedent: LLVM `LoopUnrollPass`, GCC `-funroll-loops`, and the Linux eBPF verifier support
 * bounded cache-line-stride (64-byte) loop unrolling; compositional Floyd-Hoare step chaining
 * verified independently by Gate 0's `checkVcReduction` is soundness-invariant in `K` while
 * keeping split part count (`<= K + 4 = 68`) well within `MAX_SPLIT_PARTS = 128`.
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

export const MIN_UNROLL_K = 2;
export const MAX_UNROLL_K = 64;
const MAX_UNROLLED_PARTS = 256;

function hasQuantifier(expr: string): boolean {
  return expr.indexOf("(forall ") >= 0 || expr.indexOf("(exists ") >= 0;
}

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

function extractDeclaredSymbols(headerDecls: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (let i = 0; i < headerDecls.length; i++) {
    const line = (headerDecls[i] as string).trim();
    let rest = "";
    if (line.startsWith("(declare-const ")) rest = line.slice(15).trim();
    else if (line.startsWith("(declare-fun ")) rest = line.slice(13).trim();
    else continue;
    let end = 0;
    while (end < rest.length && rest.charCodeAt(end) > 0x20) end += 1;
    const name = rest.slice(0, end);
    if (isSmtSymbolIdent(name)) out.add(name);
  }
  return out;
}

function slicePart0Asserts(
  headerDecls: readonly string[],
  preAsserts: readonly string[],
  nonAccScalarPreInvConjuncts: readonly string[],
  nonSpineDefs: readonly string[],
  path: readonly string[],
  part0Goal: string,
): string[] {
  const declSyms = extractDeclaredSymbols(headerDecls);
  const relevant = new Set<string>();
  const addDeclaredFrom = (expr: string): boolean => {
    const syms = extractSymbolsInExpr(expr);
    let added = false;
    for (let i = 0; i < syms.length; i++) {
      const s = syms[i] as string;
      if (declSyms.has(s) && !relevant.has(s)) {
        relevant.add(s);
        added = true;
      }
    }
    return added;
  };
  addDeclaredFrom(part0Goal);
  for (let i = 0; i < path.length; i++) addDeclaredFrom(path[i] as string);
  for (let i = 0; i < nonAccScalarPreInvConjuncts.length; i++) {
    addDeclaredFrom(nonAccScalarPreInvConjuncts[i] as string);
  }

  const parsedDefs: Array<{ full: string; lhs: string | null; rhs: string }> = [];
  for (let i = 0; i < nonSpineDefs.length; i++) {
    const full = nonSpineDefs[i] as string;
    const eq = splitTopEq(full);
    if (eq !== null && isSmtSymbolIdent(eq.lhs)) {
      parsedDefs.push({ full, lhs: eq.lhs, rhs: eq.rhs });
    } else {
      parsedDefs.push({ full, lhs: null, rhs: full });
    }
  }
  const keepDef = new Array<boolean>(parsedDefs.length).fill(false);
  const keepPre = new Array<boolean>(preAsserts.length).fill(false);
  const preSyms: string[][] = [];
  for (let i = 0; i < preAsserts.length; i++) {
    const syms = extractSymbolsInExpr(preAsserts[i] as string);
    const declOnly: string[] = [];
    for (let j = 0; j < syms.length; j++) {
      const s = syms[j] as string;
      if (declSyms.has(s)) declOnly.push(s);
    }
    preSyms.push(declOnly);
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < parsedDefs.length; i++) {
      if (keepDef[i]) continue;
      const d = parsedDefs[i]!;
      if (d.lhs === null || relevant.has(d.lhs)) {
        keepDef[i] = true;
        if (addDeclaredFrom(d.rhs)) changed = true;
      }
    }
    for (let i = 0; i < preAsserts.length; i++) {
      if (keepPre[i]) continue;
      const syms = preSyms[i] as string[];
      if (syms.length === 0) {
        keepPre[i] = true;
        continue;
      }
      let touches = false;
      for (let j = 0; j < syms.length; j++) {
        if (relevant.has(syms[j] as string)) {
          touches = true;
          break;
        }
      }
      if (touches) {
        keepPre[i] = true;
        for (let j = 0; j < syms.length; j++) {
          const s = syms[j] as string;
          if (!relevant.has(s)) {
            relevant.add(s);
            changed = true;
          }
        }
      }
    }
  }

  const out: string[] = [];
  for (let i = 0; i < preAsserts.length; i++) {
    if (keepPre[i]) out.push(preAsserts[i] as string);
  }
  for (let i = 0; i < nonAccScalarPreInvConjuncts.length; i++) {
    out.push(nonAccScalarPreInvConjuncts[i] as string);
  }
  for (let i = 0; i < parsedDefs.length; i++) {
    if (keepDef[i]) out.push(parsedDefs[i]!.full);
  }
  for (let i = 0; i < path.length; i++) {
    out.push(path[i] as string);
  }
  return out;
}

function buildPartQuery(
  headerDecls: readonly string[],
  asserts: readonly string[],
  goal: string,
  maxVcChars: number,
  quantified: boolean = false,
): string[] | null {
  const lines: string[] = [];
  let totalChars = 0;
  const push = (line: string): boolean => {
    totalChars += line.length + 1;
    if (totalChars > maxVcChars) return false;
    lines.push(line);
    return true;
  };
  if (!push(quantified ? "(set-logic AUFBV)" : "(set-logic QF_AUFBV)")) return null;
  if (!push("(set-option :produce-models false)")) return null;
  for (let i = 0; i < headerDecls.length; i++) {
    const hd = headerDecls[i] as string;
    if (hd.startsWith("(set-logic ") || hd.startsWith("(set-option ")) continue;
    if (!push(hd)) return null;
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

type PreparedFoldChain = {
  info: UnrolledFoldInfo;
  countTerm: string;
  goalIdx: number;
  foldGoalConjunct: string;
  acc0: string;
  accK: string;
  idx0: string;
  nextIdxExpr: string;
  verbatimBaseEq: string | null;
  needsPart0b: boolean;
  allReachesFromAcc0: Set<string>;
  spine: string[];
  spineSet: Set<string>;
  k: number;
  accSyms: string[];
  stepStartIdx: number[];
  stepEndIdx: number[];
  idxTerms: string[];
  boundLemmas: string[];
  idxEndpointEq: string;
  stepDefsList: string[][];
};

/**
 * Splits an unrolled sequential fold VC (single- or multi-accumulator, stride `K` in `2..64`,
 * with optional quantified goal/premise conjuncts split separately) into small parts using exact
 * SSA symbols from the original VC `V`:
 *
 * - **Part 0 (QF):** proves `bound_lemma` (`(bvult idx_j count)` for `j = 0 .. K - 1`), the
 *   endpoint index equality `(= nextIdxExpr idx_K)` for each matched fold accumulator, and any
 *   memory-frame equalities if stores occurred in the loop body, using only non-accumulator
 *   scalar/address defs.
 * - **Per matched fold accumulator `m`:**
 *   - **Part 0b_m (only when `preInv` lacks a verbatim `acc_0 = fold_m(idx_0)` conjunct):**
 *     proves `(= acc_0 (fold_m idx_0))` from `V`'s original quantifier-free hypotheses (`baseAssert`, etc.).
 *   - **Parts `1 .. K_m` (QF, steps `j = 0 .. K_m - 1`):** each step proves
 *     `(= acc_{j+1} (fold_m idx_{j+1}))` using ONLY step `j`'s verbatim IR defs for accumulator `m`,
 *     the single ground instantiation `(let ((stepIdx idx_j)) stepBody)`, `(bvult idx_j count)` from
 *     Part 0, the preceding `(= acc_j (fold_m idx_j))` equality, and scalar pointer facts.
 *   - **Final fold part (QF):** proves `g_fold_m` from Part `K_m` + Part 0 endpoint equality.
 * - **Remaining non-fold goal conjuncts:** pure scalar conjuncts and accumulator-dependent QF
 *   conjuncts are emitted as QF parts; any quantified goal conjunct (`forall`/`exists`, e.g.,
 *   `frame_outside`) is emitted as a separate `(set-logic AUFBV)` part carrying all original
 *   premises so every part passes Gate 0's `checkVcReduction` independently.
 *
 * Returns `null` when the VC is not a supported unrolled fold (`2 <= K <= 64`) or has coupled
 * accumulator spines.
 */
export function buildUnrolledFoldChainParts(opts: UnrolledFoldSplitOptions): string[][] | null {
  const { headerDecls, preAsserts, foldInfos, preInv, defs, path, goal, maxVcChars } = opts;
  const hintUnroll = opts.hintUnroll ?? null;

  if (foldInfos.length === 0) return null;

  const qfPreAsserts: string[] = [];
  for (let i = 0; i < preAsserts.length; i++) {
    const a = preAsserts[i] as string;
    if (!hasQuantifier(a)) qfPreAsserts.push(a);
  }

  // Match each fold equality conjunct in the post-state goal to its `UnrolledFoldInfo`.
  const goalConjuncts = splitTopAnds(goal);
  const matchedGoalIndices = new Set<number>();
  const matchedByFn = new Map<
    string,
    {
      info: UnrolledFoldInfo;
      goalIdx: number;
      foldGoalConjunct: string;
      accK: string;
      nextIdxExpr: string;
    }
  >();
  const matchedOrder: string[] = [];

  for (let i = 0; i < goalConjuncts.length; i++) {
    const cj = goalConjuncts[i] as string;
    let foundInfo: UnrolledFoldInfo | null = null;
    for (let f = 0; f < foldInfos.length; f++) {
      const fi = foldInfos[f] as UnrolledFoldInfo;
      if (cj.indexOf("(" + fi.fnName + " ") >= 0) {
        if (foundInfo !== null) return null; // Coupled multi-fold conjunct: decline fail-closed
        foundInfo = fi;
      }
    }
    if (foundInfo === null) continue;
    if (hasQuantifier(cj)) return null;
    const parsed = extractFoldEqConjunct(cj, foundInfo.fnName);
    if (parsed === null || matchedByFn.has(foundInfo.fnName)) return null;
    matchedGoalIndices.add(i);
    matchedByFn.set(foundInfo.fnName, {
      info: foundInfo,
      goalIdx: i,
      foldGoalConjunct: cj,
      accK: parsed.accSym,
      nextIdxExpr: parsed.idxExpr,
    });
    matchedOrder.push(foundInfo.fnName);
  }
  if (matchedOrder.length === 0) return null;

  const { list: ssaList, bySym: defBySym } = parseSsaDefs(defs);
  const preInvConjuncts = preInv !== null ? splitTopAnds(preInv) : [];

  // Build and validate an independent unrolled accumulator spine for each matched fold.
  const chains: PreparedFoldChain[] = [];
  const usedStepSpineSyms = new Set<string>();
  const allFoldSpineSyms = new Set<string>();
  const allFoldAcc0Syms = new Set<string>();
  const allFoldReachedNonAcc0 = new Set<string>();

  for (let m = 0; m < matchedOrder.length; m++) {
    const match = matchedByFn.get(matchedOrder[m] as string)!;
    const { info, goalIdx, foldGoalConjunct, accK, nextIdxExpr } = match;
    const countTerm = extractCountTermFromStepBody(info.stepBody, info.stepIdx);
    if (countTerm === null) return null;
    if (!defBySym.has(accK)) return null;

    // Locate loop-entry accumulator equality `acc_0 == fold_m(idx_0)` in `preInv`.
    let acc0: string | null = null;
    let idx0: string | null = null;
    let verbatimBaseEq: string | null = null;
    for (let i = 0; i < preInvConjuncts.length; i++) {
      const cj = preInvConjuncts[i] as string;
      if (hasQuantifier(cj) || cj.indexOf("(" + info.fnName + " ") < 0) continue;
      const parsed = extractFoldEqConjunct(cj, info.fnName);
      if (parsed !== null) {
        acc0 = parsed.accSym;
        idx0 = parsed.idxExpr;
        verbatimBaseEq = cj;
        break;
      }
    }

    // Backward-reachable SSA symbols from `accK`.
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

    // Entry/peel fallback: constant-initialized root accumulator symbol feeding `accK` at idx 0.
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

    // Forward reachability from `acc0` inside `ssaList`.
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

    // Order the spine nodes `[acc_0, s_1, ..., s_M = acc_K]` in SSA definition order.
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

    // Enforce pairwise disjointness of step spine nodes across distinct accumulators.
    for (let i = 1; i < spine.length; i++) {
      const sym = spine[i] as string;
      if (usedStepSpineSyms.has(sym)) return null;
      usedStepSpineSyms.add(sym);
    }
    allFoldAcc0Syms.add(acc0);
    for (const sym of spineSet) allFoldSpineSyms.add(sym);
    for (const sym of allReachesFromAcc0) {
      if (sym !== acc0) allFoldReachedNonAcc0.add(sym);
    }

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

    // Identify every spine node `s_i` (`1 <= i < spine.length`) consuming a memory-derived operand.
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

    // Partition the spine cleanly into `K` sequential steps.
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

    // Verify each step `j`'s spine slice depends only on `accSyms[j]` (not earlier spine nodes).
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

    const idxTerms: string[] = [idx0];
    for (let j = 1; j <= k; j++) {
      idxTerms.push("(bvadd " + idx0 + " " + bv64Hex(j) + ")");
    }
    const boundLemmas: string[] = [];
    for (let j = 0; j < k; j++) {
      boundLemmas.push("(bvult " + (idxTerms[j] as string) + " " + countTerm + ")");
    }
    const idxEndpointEq = "(= " + nextIdxExpr + " " + (idxTerms[k] as string) + ")";

    chains.push({
      info,
      countTerm,
      goalIdx,
      foldGoalConjunct,
      acc0,
      accK,
      idx0,
      nextIdxExpr,
      verbatimBaseEq,
      needsPart0b,
      allReachesFromAcc0,
      spine,
      spineSet,
      k,
      accSyms,
      stepStartIdx,
      stepEndIdx,
      idxTerms,
      boundLemmas,
      idxEndpointEq,
      stepDefsList: [],
    });
  }

  // Verify no accumulator spine step depends on another accumulator's step spine (clean decoupling).
  for (let m = 0; m < chains.length; m++) {
    const ch = chains[m]!;
    for (let i = 1; i < ch.spine.length; i++) {
      const d = defBySym.get(ch.spine[i] as string);
      if (d === undefined) return null;
      for (let r = 0; r < d.refs.length; r++) {
        const ref = d.refs[r] as string;
        if (!ch.spineSet.has(ref) && usedStepSpineSyms.has(ref)) return null;
      }
    }
  }

  // Partition `defs` into non-accumulator scalar/address/memory defs vs. per-step defs.
  const nonSpineDefs: string[] = [];
  for (let i = 0; i < defs.length; i++) {
    const full = defs[i] as string;
    const eq = splitTopEq(full);
    if (eq !== null && allFoldReachedNonAcc0.has(eq.lhs)) continue;
    nonSpineDefs.push(full);
  }

  const scalarPreInvConjuncts: string[] = [];
  const nonAccScalarPreInvConjuncts: string[] = [];
  const quantPreInvConjuncts: string[] = [];
  for (let i = 0; i < preInvConjuncts.length; i++) {
    const cj = preInvConjuncts[i] as string;
    let mentionsFold = false;
    for (let f = 0; f < foldInfos.length; f++) {
      if (cj.indexOf("(" + (foldInfos[f] as UnrolledFoldInfo).fnName + " ") >= 0) {
        mentionsFold = true;
        break;
      }
    }
    if (mentionsFold) continue;
    if (hasQuantifier(cj)) {
      quantPreInvConjuncts.push(cj);
      continue;
    }
    scalarPreInvConjuncts.push(cj);
    const cjSyms = extractSymbolsInExpr(cj);
    let touchesAnyAcc0 = false;
    for (let s = 0; s < cjSyms.length; s++) {
      if (allFoldAcc0Syms.has(cjSyms[s] as string)) {
        touchesAnyAcc0 = true;
        break;
      }
    }
    if (!touchesAnyAcc0) {
      nonAccScalarPreInvConjuncts.push(cj);
    }
  }

  // Collect transitive non-spine defs for each fold chain and step `j`, plus non-`s0_mem` selects.
  const stepMemSelects: { mem: string; addr: string }[] = [];
  const seenMemSelect = new Set<string>();
  const collectNonSpineDeps = (
    rootSyms: readonly string[],
    ownSpine: Set<string>,
    outSet: Set<string>,
  ): boolean => {
    const work: string[] = [...rootSyms];
    while (work.length > 0) {
      const sym = work.pop() as string;
      if (outSet.has(sym) || ownSpine.has(sym)) continue;
      if (usedStepSpineSyms.has(sym)) return false; // Cross-accumulator data dependency
      const d = defBySym.get(sym);
      if (d === undefined) continue;
      outSet.add(sym);
      for (let i = 0; i < d.refs.length; i++) {
        const ref = d.refs[i] as string;
        if (!outSet.has(ref) && !ownSpine.has(ref) && defBySym.has(ref)) {
          work.push(ref);
        }
      }
    }
    return true;
  };

  for (let m = 0; m < chains.length; m++) {
    const ch = chains[m]!;
    for (let j = 0; j < ch.k; j++) {
      const lo = ch.stepStartIdx[j] as number;
      const hi = ch.stepEndIdx[j] as number;
      const depSyms = new Set<string>();
      const stepSpineSyms = new Set<string>();
      for (let i = lo; i <= hi; i++) {
        const sSym = ch.spine[i] as string;
        stepSpineSyms.add(sSym);
        const d = defBySym.get(sSym) as SsaDef;
        if (!collectNonSpineDeps(d.refs, ch.spineSet, depSyms)) return null;
      }
      const localDefs: string[] = [];
      for (let i = 0; i < defs.length; i++) {
        const full = defs[i] as string;
        const eq = splitTopEq(full);
        if (eq === null) continue;
        if (stepSpineSyms.has(eq.lhs) || depSyms.has(eq.lhs)) {
          localDefs.push(full);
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
      ch.stepDefsList.push(localDefs);
    }
  }

  const parts: string[][] = [];

  // Part 0 (QF): Prove bounds `(bvult idx_j countTerm)`, endpoint equalities, and memory frames
  // across all matched fold accumulators.
  const part0Conjuncts: string[] = [];
  const seenPart0 = new Set<string>();
  const addPart0 = (c: string): void => {
    if (!seenPart0.has(c)) {
      seenPart0.add(c);
      part0Conjuncts.push(c);
    }
  };
  for (let m = 0; m < chains.length; m++) {
    const ch = chains[m]!;
    for (let j = 0; j < ch.boundLemmas.length; j++) addPart0(ch.boundLemmas[j] as string);
    if (ch.nextIdxExpr !== ch.idxTerms[ch.k]) addPart0(ch.idxEndpointEq);
  }
  const memFrameLemmas: string[] = [];
  for (let i = 0; i < stepMemSelects.length; i++) {
    const sel = stepMemSelects[i] as { mem: string; addr: string };
    const mf = "(= (select " + sel.mem + " " + sel.addr + ") (select s0_mem " + sel.addr + "))";
    memFrameLemmas.push(mf);
    addPart0(mf);
  }
  const part0Goal =
    part0Conjuncts.length === 1 ? (part0Conjuncts[0] as string) : "(and " + part0Conjuncts.join(" ") + ")";
  const part0Asserts = slicePart0Asserts(
    headerDecls,
    qfPreAsserts,
    nonAccScalarPreInvConjuncts,
    nonSpineDefs,
    path,
    part0Goal,
  );
  const part0 = buildPartQuery(headerDecls, part0Asserts, part0Goal, maxVcChars, false);
  if (part0 === null) return null;
  parts.push(part0);

  // Per-accumulator compositional fold chains.
  for (let m = 0; m < chains.length; m++) {
    const ch = chains[m]!;
    const baseEqGoal = "(= " + ch.acc0 + " (" + ch.info.fnName + " " + ch.idx0 + "))";
    let prevStepEq: string;
    if (ch.verbatimBaseEq !== null && !ch.needsPart0b) {
      prevStepEq = ch.verbatimBaseEq;
    } else {
      const acc0Def = defBySym.get(ch.acc0);
      const p0bAsserts: string[] = [...qfPreAsserts, ch.info.baseAssert, ...scalarPreInvConjuncts];
      if (acc0Def !== undefined) p0bAsserts.push(acc0Def.full);
      const part0b = buildPartQuery(headerDecls, p0bAsserts, baseEqGoal, maxVcChars, false);
      if (part0b === null) return null;
      parts.push(part0b);
      prevStepEq = baseEqGoal;
    }

    for (let j = 0; j < ch.k; j++) {
      const idxJ = ch.idxTerms[j] as string;
      const idxNext = ch.idxTerms[j + 1] as string;
      const accNext = ch.accSyms[j + 1] as string;
      const stepGoal = "(= " + accNext + " (" + ch.info.fnName + " " + idxNext + "))";
      const stepInst = "(let ((" + ch.info.stepIdx + " " + idxJ + ")) " + ch.info.stepBody + ")";
      const stepAsserts: string[] = [
        ...qfPreAsserts,
        ...nonAccScalarPreInvConjuncts,
        prevStepEq,
        ch.boundLemmas[j] as string,
        stepInst,
        ...memFrameLemmas,
        ...(ch.stepDefsList[j] as string[]),
      ];
      const stepPart = buildPartQuery(headerDecls, stepAsserts, stepGoal, maxVcChars, false);
      if (stepPart === null) return null;
      parts.push(stepPart);
      prevStepEq = stepGoal;
    }

    const finalFoldAsserts: string[] =
      ch.nextIdxExpr !== ch.idxTerms[ch.k] ? [prevStepEq, ch.idxEndpointEq] : [prevStepEq];
    const finalFoldPart = buildPartQuery(headerDecls, finalFoldAsserts, ch.foldGoalConjunct, maxVcChars, false);
    if (finalFoldPart === null) return null;
    parts.push(finalFoldPart);
    if (parts.length > MAX_UNROLLED_PARTS) return null;
  }

  // Remaining non-fold goal conjuncts: separate pure QF scalar conjuncts, accumulator-dependent QF
  // conjuncts, and quantified conjuncts (each quantified conjunct gets its own `(set-logic AUFBV)`
  // part carrying all original premises).
  const pureScalarGoals: string[] = [];
  const accDependentGoals: string[] = [];
  const quantifiedGoals: string[] = [];
  for (let i = 0; i < goalConjuncts.length; i++) {
    if (matchedGoalIndices.has(i)) continue;
    const cj = goalConjuncts[i] as string;
    if (hasQuantifier(cj)) {
      quantifiedGoals.push(cj);
      continue;
    }
    const syms = extractSymbolsInExpr(cj);
    let touchesAcc = false;
    for (let s = 0; s < syms.length; s++) {
      const sym = syms[s] as string;
      if (allFoldSpineSyms.has(sym) || allFoldReachedNonAcc0.has(sym)) {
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
      ...qfPreAsserts,
      ...nonAccScalarPreInvConjuncts,
      ...nonSpineDefs,
      ...path,
    ];
    const remPart = buildPartQuery(headerDecls, remAsserts, remGoal, maxVcChars, false);
    if (remPart === null) return null;
    parts.push(remPart);
  }
  if (accDependentGoals.length > 0) {
    const accGoal =
      accDependentGoals.length === 1 ? (accDependentGoals[0] as string) : "(and " + accDependentGoals.join(" ") + ")";
    const accAsserts: string[] = [
      ...qfPreAsserts,
      ...scalarPreInvConjuncts,
      ...defs,
      ...path,
    ];
    const accPart = buildPartQuery(headerDecls, accAsserts, accGoal, maxVcChars, false);
    if (accPart === null) return null;
    parts.push(accPart);
  }
  for (let i = 0; i < quantifiedGoals.length; i++) {
    const qg = quantifiedGoals[i] as string;
    const quantAsserts: string[] = [
      ...preAsserts,
      ...scalarPreInvConjuncts,
      ...quantPreInvConjuncts,
      ...defs,
      ...path,
    ];
    const qPart = buildPartQuery(headerDecls, quantAsserts, qg, maxVcChars, true);
    if (qPart === null) return null;
    parts.push(qPart);
  }

  if (parts.length > MAX_UNROLLED_PARTS) return null;
  return parts;
}
