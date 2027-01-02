/**
 * Shared SSA CFG join-point `ite` merging, unified VC/step caps, and compact `ite`
 * read-only table helpers for `zero prove` across x86-64, AArch64, and WebAssembly.
 *
 * Accepted precedents:
 * - Veritesting (Avgerinos et al., ICSE 2014): selectively switching from path-splitting
 *   symbolic execution to topological SSA CFG `ite` merging on acyclic regions to collapse
 *   2^N diamond blowup into O(N) linear DAG formulas without losing path-level precision.
 * - Boogie / ESC-Java weakest-precondition VCGen (Flanagan & Saxe 2001; Barnett & Leino
 *   2005): linear-size SSA passive-form VCs over acyclic CFG regions with explicit branch
 *   guards on side obligations.
 *
 * Every numeric ceiling below is a `local engineering choice` (the fail-closed check
 * itself is a deterministic DoS safety invariant).
 */

/** Maximum acyclic symbolic execution steps per entry or cutpoint segment (`local engineering choice`). */
export const MAX_ACYCLIC_STEPS = 4096;

/** Path-splitting threshold before switching acyclic DAGs to SSA CFG `ite` merging (`local engineering choice`). */
export const MAX_PATH_STATES = 64;

/** Maximum concurrent frontier states during merged topological execution (`local engineering choice`, accommodates 256-arm jump tables). */
export const MAX_MERGED_FRONTIER_STATES = 512;

/** Scalar symbolic execution term-size budget per run (`local engineering choice`, sized for 4096-step straight-line kernels). */
export const MAX_EXEC_TERM_CHARS = 2_097_152;

/** Unified single-VC SMT-LIB2 character limit across x86-64, AArch64, and WebAssembly (`local engineering choice`, 8 MiB). */
export const MAX_VC_CHARS = 8_388_608;

/** Unified aggregate SMT-LIB2 character limit across x86-64, AArch64, and WebAssembly (`local engineering choice`, 64 MiB). */
export const MAX_TOTAL_SMT_CHARS = 67_108_864;

/** Maximum cumulative character budget for shared `preAsserts` premises per proof (`local engineering choice`, 4 MiB). */
export const MAX_PRE_ASSERTS_CHARS = 4_194_304;

/** Maximum cumulative premise character work across pre-obligation / safety VCs (`local engineering choice`, 16 MiB). */
export const MAX_PREMISE_OBL_WORK_CHARS = 16_777_216;

/** Maximum unique target arms per certified jump-table dispatch site (`local engineering choice`, covers 256-entry byte DFAs). */
export const MAX_JT_ARMS = 256;

/** Maximum certified read-only table byte length emitted as individual `(select s0_mem ...)` assertions before switching to compact `ite` `define-fun` lemmas (`local engineering choice`). */
export const RO_TABLE_BYTE_PIN_THRESHOLD = 64;

export type AcyclicCfgAnalysis =
  | {
      isDag: false;
      topoRank: null;
      pathCount: 0;
    }
  | {
      isDag: true;
      topoRank: Map<number, number>;
      /** Exact static path count through the acyclic region, saturated at `pathThreshold + 1`. */
      pathCount: number;
    };

/**
 * Iteratively analyzes the static subgraph reachable from `startNode`, stopping along any
 * edge entering a node for which `isStopNode(v)` is true (treating `startNode` at step 0
 * as distinct from re-entering `startNode` along a loop back-edge when `isStopNode(startNode)`).
 *
 * Returns `{ isDag: false }` if any non-stop cycle is reachable so the caller can fall back
 * to cycle-reporting worklist execution (`prove-missing-invariant`).
 */
export function analyzeAcyclicCfg(
  startNode: number,
  getSuccs: (node: number) => readonly number[],
  isStopNode: (node: number) => boolean,
  pathThreshold: number,
): AcyclicCfgAnalysis {
  // 0 = unvisited, 1 = on DFS stack (gray), 2 = finished (black)
  const color = new Map<number, number>();
  const succCache = new Map<number, readonly number[]>();
  const postOrder: number[] = [];

  const getCachedSuccs = (n: number): readonly number[] => {
    let s = succCache.get(n);
    if (s === undefined) {
      s = getSuccs(n);
      succCache.set(n, s);
    }
    return s;
  };

  const stack: { node: number; succs: readonly number[]; nextIdx: number }[] = [
    { node: startNode, succs: getCachedSuccs(startNode), nextIdx: 0 },
  ];
  color.set(startNode, 1);

  while (stack.length > 0) {
    const top = stack[stack.length - 1]!;
    if (top.nextIdx < top.succs.length) {
      const v = top.succs[top.nextIdx] as number;
      top.nextIdx += 1;
      if (isStopNode(v)) continue;
      const c = color.get(v) ?? 0;
      if (c === 1) {
        return { isDag: false, topoRank: null, pathCount: 0 };
      }
      if (c === 0) {
        color.set(v, 1);
        stack.push({ node: v, succs: getCachedSuccs(v), nextIdx: 0 });
      }
    } else {
      stack.pop();
      color.set(top.node, 2);
      postOrder.push(top.node);
    }
  }

  const topoRank = new Map<number, number>();
  const n = postOrder.length;
  for (let i = 0; i < n; i++) {
    topoRank.set(postOrder[n - 1 - i] as number, i);
  }

  const cap = pathThreshold + 1;
  const counts = new Map<number, number>();
  for (let i = 0; i < n; i++) {
    const u = postOrder[i] as number;
    const succs = getCachedSuccs(u);
    if (succs.length === 0) {
      counts.set(u, 1);
    } else {
      let total = 0;
      for (let j = 0; j < succs.length; j++) {
        const v = succs[j] as number;
        total += isStopNode(v) ? 1 : (counts.get(v) ?? 1);
        if (total >= cap) {
          total = cap;
          break;
        }
      }
      counts.set(u, total);
    }
  }

  return {
    isDag: true,
    topoRank,
    pathCount: counts.get(startNode) ?? 1,
  };
}

/**
 * Longest common prefix length across `lists` using strict string equality (`===`).
 */
export function commonStringPrefixLen(lists: readonly (readonly string[])[]): number {
  if (lists.length === 0) return 0;
  let minLen = (lists[0] as readonly string[]).length;
  for (let i = 1; i < lists.length; i++) {
    const len = (lists[i] as readonly string[]).length;
    if (len < minLen) minLen = len;
  }
  let p = 0;
  const first = lists[0] as readonly string[];
  while (p < minLen) {
    const v = first[p] as string;
    let allEq = true;
    for (let i = 1; i < lists.length; i++) {
      if ((lists[i] as readonly string[])[p] !== v) {
        allEq = false;
        break;
      }
    }
    if (!allEq) break;
    p += 1;
  }
  return p;
}

/**
 * Longest common prefix length across `lists` using reference / primitive equality (`===`).
 */
export function commonRefPrefixLen<T>(lists: readonly (readonly T[])[]): number {
  if (lists.length === 0) return 0;
  let minLen = (lists[0] as readonly T[]).length;
  for (let i = 1; i < lists.length; i++) {
    const len = (lists[i] as readonly T[]).length;
    if (len < minLen) minLen = len;
  }
  let p = 0;
  const first = lists[0] as readonly T[];
  while (p < minLen) {
    const v = first[p];
    let allEq = true;
    for (let i = 1; i < lists.length; i++) {
      if ((lists[i] as readonly T[])[p] !== v) {
        allEq = false;
        break;
      }
    }
    if (!allEq) break;
    p += 1;
  }
  return p;
}

/**
 * Returns true when two single-clause branch remainders are syntactic complements
 * (`c` and `(not c)`), so their disjunction is identically `true`.
 */
export function isTrivialTwoWayTautology(remA: readonly string[], remB: readonly string[]): boolean {
  if (remA.length !== 1 || remB.length !== 1) return false;
  const a = remA[0] as string;
  const b = remB[0] as string;
  return b === "(not " + a + ")" || a === "(not " + b + ")";
}

/**
 * Builds a compact SMT-LIB2 `ite` expression selecting `values[i]` under mutually exclusive
 * branch guards `guards[i]`. Groups arms that yield identical SMT terms and uses the most
 * frequent value as the `else` default to minimize formula size on wide switches / byte DFAs.
 */
export function buildCompactIteFromGuards(
  guards: readonly string[],
  values: readonly string[],
): { allSame: true; value: string } | { allSame: false; expr: string } {
  const n = values.length;
  const first = values[0] as string;
  let allSame = true;
  for (let i = 1; i < n; i++) {
    if (values[i] !== first) {
      allSame = false;
      break;
    }
  }
  if (allSame) return { allSame: true, value: first };

  if (n === 2) {
    return {
      allSame: false,
      expr: "(ite " + (guards[0] as string) + " " + (values[0] as string) + " " + (values[1] as string) + ")",
    };
  }

  // Group guards by distinct value in deterministic first-seen order.
  const order: string[] = [];
  const groups = new Map<string, string[]>();
  for (let i = 0; i < n; i++) {
    const v = values[i] as string;
    const g = guards[i] as string;
    let list = groups.get(v);
    if (list === undefined) {
      list = [g];
      groups.set(v, list);
      order.push(v);
    } else {
      list.push(g);
    }
  }

  // Choose the most frequent value as the fallback `else` leaf (tie-break: last seen).
  let defaultVal = order[order.length - 1] as string;
  let bestCount = (groups.get(defaultVal) as string[]).length;
  for (let i = 0; i < order.length - 1; i++) {
    const v = order[i] as string;
    const cnt = (groups.get(v) as string[]).length;
    if (cnt > bestCount) {
      bestCount = cnt;
      defaultVal = v;
    }
  }

  let acc = defaultVal;
  for (let i = order.length - 1; i >= 0; i--) {
    const v = order[i] as string;
    if (v === defaultVal) continue;
    const gs = groups.get(v) as string[];
    const cond = gs.length === 1 ? (gs[0] as string) : "(or " + gs.join(" ") + ")";
    acc = "(ite " + cond + " " + v + " " + acc + ")";
  }
  return { allSame: false, expr: acc };
}

/**
 * Splits a top-level SMT-LIB2 `(store <base> <addr> <val>)` S-expression into its
 * three sub-expressions, returning `null` if `expr` is not a `(store ...)` form.
 */
export function parseSmtStoreExpr(expr: string): { base: string; addr: string; val: string } | null {
  if (!expr.startsWith("(store ") || !expr.endsWith(")")) return null;
  const args: string[] = [];
  let i = 7; // after "(store "
  const end = expr.length - 1;
  while (i < end) {
    while (i < end && expr.charCodeAt(i) === 32) i += 1;
    if (i >= end) break;
    const start = i;
    if (expr.charCodeAt(i) === 40) {
      let depth = 0;
      while (i < end) {
        const ch = expr.charCodeAt(i);
        if (ch === 40) depth += 1;
        else if (ch === 41) {
          depth -= 1;
          if (depth === 0) {
            i += 1;
            break;
          }
        }
        i += 1;
      }
      if (depth !== 0) return null;
    } else {
      while (i < end && expr.charCodeAt(i) !== 32) i += 1;
    }
    args.push(expr.slice(start, i));
    if (args.length > 3) return null;
  }
  if (args.length !== 3) return null;
  return { base: args[0] as string, addr: args[1] as string, val: args[2] as string };
}

/**
 * Exact extensional store-hoisting for 2-way memory array merges:
 *   `(ite g (store base a v) base)` === `(store base a (ite g v (select base a)))`
 * Unrolls chains of up to `maxStores` stores on one branch against the unchanged base
 * array on the other branch (sound even when store addresses alias), eliminating array-level
 * `ite` splits in Z3's array theory solver. Each intermediate store is bound via `bindStep`
 * to an atomic SSA memory symbol so multi-byte/vector stores stay strictly O(M) linear.
 */
export function tryHoistGuardedMemStore(
  guard: string,
  thenMem: string,
  elseMem: string,
  lookupDef: (sym: string) => string | undefined,
  bindStep: (memExpr: string) => string | null,
  maxStores: number = 16,
): { matched: true; mem: string | null } | { matched: false } {
  const unwrapChain = (target: string, base: string): { addr: string; val: string }[] | null => {
    const rev: { addr: string; val: string }[] = [];
    let cur = target;
    for (let step = 0; step < maxStores; step++) {
      if (cur === base) return rev.reverse();
      const expr = cur.startsWith("(store ") ? cur : lookupDef(cur);
      if (expr === undefined) return null;
      const parsed = parseSmtStoreExpr(expr);
      if (parsed === null) return null;
      rev.push({ addr: parsed.addr, val: parsed.val });
      cur = parsed.base;
    }
    return cur === base ? rev.reverse() : null;
  };

  const thenChain = unwrapChain(thenMem, elseMem);
  if (thenChain !== null && thenChain.length > 0) {
    let cur = elseMem;
    for (let i = 0; i < thenChain.length; i++) {
      const s = thenChain[i]!;
      // When `guard` is false, `cur === elseMem` by induction, so `(select elseMem s.addr)`
      // is exact even when store addresses alias and avoids quadratic read-over-write chains.
      const next = "(store " + cur + " " + s.addr + " (ite " + guard + " " + s.val + " (select " + elseMem + " " + s.addr + ")))";
      const bound = bindStep(next);
      if (bound === null) return { matched: true, mem: null };
      cur = bound;
    }
    return { matched: true, mem: cur };
  }

  const elseChain = unwrapChain(elseMem, thenMem);
  if (elseChain !== null && elseChain.length > 0) {
    let cur = thenMem;
    for (let i = 0; i < elseChain.length; i++) {
      const s = elseChain[i]!;
      const next = "(store " + cur + " " + s.addr + " (ite " + guard + " (select " + thenMem + " " + s.addr + ") " + s.val + "))";
      const bound = bindStep(next);
      if (bound === null) return { matched: true, mem: null };
      cur = bound;
    }
    return { matched: true, mem: cur };
  }

  return { matched: false };
}

/**
 * Builds a balanced binary `ite` SMT-LIB2 lookup tree over `entries[lo..hi)` indexed by
 * 64-bit bitvector `idxVar` (using `formatBv64(mid)` for split thresholds). Collapses
 * identical adjacent runs into a single leaf constant, keeping 256-entry byte DFAs tiny.
 */
export function buildBalancedIteBvTable(
  entries: readonly string[],
  idxVar: string,
  formatBv64: (n: number) => string,
  lo: number = 0,
  hi: number = entries.length,
): string {
  const first = entries[lo] as string;
  let allSame = true;
  for (let i = lo + 1; i < hi; i++) {
    if (entries[i] !== first) {
      allSame = false;
      break;
    }
  }
  if (allSame || hi - lo <= 1) return first;
  const mid = (lo + hi) >>> 1;
  const left = buildBalancedIteBvTable(entries, idxVar, formatBv64, lo, mid);
  const right = buildBalancedIteBvTable(entries, idxVar, formatBv64, mid, hi);
  if (left === right) return left;
  return "(ite (bvult " + idxVar + " " + formatBv64(mid) + ") " + left + " " + right + ")";
}
