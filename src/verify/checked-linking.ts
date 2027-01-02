/**
 * Whole-image checked linking theorem & transitive cross-axis invalidation (`P3.1` / `A2-03`, `FB2-08`).
 *
 * Replaces pointwise-min across ranges with an explicit whole-image linking check in
 * bottom-up condensation DAG order (callees before callers):
 *   1. Entry point(s) exist, are verified, and satisfy the root ABI contract.
 *   2. Every call / tail-call edge targets a known verified range (closed call graph).
 *   3. Every cyclic strongly connected component (direct recursion or mutual call/tail-call SCC)
 *      proves termination via a single shared well-founded ranking function (Floyd 1967):
 *        - Every intra-SCC edge carries the exact same non-empty `measure_id`.
 *        - Every intra-SCC edge carries an explicit safe integer `rank_decrease >= 0`
 *          (`0` = explicitly proved non-increasing relay edge, `>= 1` = strictly decreasing;
 *          `undefined` = unknown and fails closed).
 *        - The zero-decrease subgraph `G_0 = (V_SCC, { e in E_SCC | rank_decrease === 0 })`
 *          is acyclic, guaranteeing every directed cycle strictly decreases the common measure.
 *   4. Worst-case stack is computed in bottom-up condensation DAG order across every SCC,
 *      accounting for base activation, external callee SCCs, non-tail calls, and longest
 *      zero-decrease stretches at every measure level `0 .. max_depth`. Only all-tail cycles
 *      qualify for constant stack; any non-tail cyclic SCC requires a shared `max_depth`.
 *   5. Cross-boundary secret labels and optional `requires_ct` / `requires_secret_erasure`
 *      obligations are enforced fail-closed (secret caller args never flow into public-only
 *      callees, and required CT/erasure axes must survive transitive invalidation).
 *   6. Any waiver or unverified prerequisite axis on a callee transitively invalidates every
 *      dependent axis on all transitive callers according to the assurance dependency caps:
 *        - `functional_partial` <= meet(memory_spatial, memory_temporal, control_flow, syscalls)
 *        - `functional_total`   <= meet(functional_partial, termination)
 *        - `ct_timing`          <= control_flow
 *        - `secret_erasure`     <= memory_spatial
 */

export type LinkingAxis =
  | "memory_spatial"
  | "memory_temporal"
  | "control_flow"
  | "syscalls"
  | "termination"
  | "functional_partial"
  | "functional_total"
  | "ct_timing"
  | "secret_erasure";

export const ALL_LINKING_AXES: readonly LinkingAxis[] = [
  "memory_spatial",
  "memory_temporal",
  "control_flow",
  "syscalls",
  "termination",
  "functional_partial",
  "functional_total",
  "ct_timing",
  "secret_erasure",
];

/** Deterministic DoS bounds for checked-linking graph extraction and SCC DP. */
export const MAX_LINKING_GRAPH_RANGES = 8192;
export const MAX_LINKING_GRAPH_EDGES = 16384;
export const MAX_LINKING_TABLE_TARGETS = 8192;
export const MAX_LINKING_RECURSION_DEPTH = 1024;
export const MAX_LINKING_DP_WORK = 262144;

export type LinkedRangeSummary = {
  readonly range_id: string;
  readonly verified: boolean;
  readonly abi: string;
  readonly accepts_secret: boolean;
  readonly proved_axes: readonly LinkingAxis[];
  readonly waived_axes: readonly LinkingAxis[];
  /** Optional single-activation stack frame size in bytes (non-negative safe integer). */
  readonly frame_bytes?: number;
  /**
   * When true, this range's frame size was not measured (e.g. skipped via receipt cache or
   * non-native target). Worst-case stack is reported as `null` (unbounded) so any stack budget
   * check fails closed rather than defaulting to `0`.
   */
  readonly frame_bytes_unknown?: boolean;
  /** Optional per-range worst-case stack budget in bytes (non-negative safe integer). */
  readonly stack_budget_bytes?: number;
  /**
   * Optional nested-call depth upper bound (maximum strictly-decreasing call steps in the SCC,
   * safe integer in `[0, MAX_LINKING_RECURSION_DEPTH]`). Required (and must match across all
   * members) on any cyclic SCC containing at least one non-tail `call` edge. Kept strictly in
   * call-depth units, separate from each edge's source-measure `rank_decrease`.
   */
  readonly max_depth?: number;
  /** When true, checked linking fails closed unless `ct_timing` remains in this range's effective axes. */
  readonly requires_ct?: boolean;
  /** When true, checked linking fails closed unless `secret_erasure` remains in this range's effective axes. */
  readonly requires_secret_erasure?: boolean;
};

export type LinkedCallEdge = {
  readonly from_range: string;
  readonly to_range: string;
  readonly kind: "call" | "tail_call";
  readonly passes_secret: boolean;
  /**
   * Explicit non-negative integer source-measure decrement along `measure_id` (`0` = proved
   * non-increasing relay edge, `>= 1` = strictly decreasing edge). Used for termination ranking;
   * stack DP consumes 1 unit of `max_depth` per strictly-decreasing edge (`>= 1`) regardless of
   * source-measure magnitude. `undefined` means unproved and fails closed inside any cyclic SCC.
   */
  readonly rank_decrease?: number;
  /**
   * Explicit shared well-founded measure identifier. Every intra-SCC edge in a cyclic SCC MUST
   * carry the exact same non-empty `measure_id`.
   */
  readonly measure_id?: string;
  /**
   * Optional caller stack overhead in bytes live across this call site (defaults to caller's
   * `frame_bytes ?? 0` for `call`, and `0` for `tail_call`).
   */
  readonly call_stack_bytes?: number;
};

export type CheckedLinkingInput = {
  readonly entry_range_id: string;
  /** Optional explicit entry range IDs for multi-entry images (avoids synthetic root names). */
  readonly entry_range_ids?: readonly string[];
  readonly root_abi: string;
  readonly ranges: readonly LinkedRangeSummary[];
  readonly edges: readonly LinkedCallEdge[];
  /** Structured extraction errors kept separate from user `range_id` strings so names cannot collide. */
  readonly extraction_violations?: readonly CheckedLinkingViolation[];
  /** Optional whole-image worst-case stack budget in bytes (checked across all entry ranges). */
  readonly max_stack_bytes?: number;
  /** Optional graph edge cap (clamped to `MAX_LINKING_GRAPH_EDGES`). */
  readonly max_edges?: number;
  /** Optional SCC stack DP work cap (clamped to `MAX_LINKING_DP_WORK`). */
  readonly max_dp_work?: number;
};

export type CheckedLinkingViolation = {
  readonly code:
    | "invalid-range-id"
    | "duplicate-range-id"
    | "unknown-axis"
    | "missing-entry-range"
    | "entry-abi-mismatch"
    | "unverified-range"
    | "dangling-call-target"
    | "unranked-call-cycle"
    | "stack-budget-exceeded"
    | "linking-budget-exceeded"
    | "cross-boundary-secret-leak";
  readonly range_id: string;
  readonly message: string;
};

export type CheckedLinkingSccSummary = {
  /** Member range IDs in this SCC (sorted lexicographically). */
  readonly range_ids: readonly string[];
  /** True when the SCC has at least one directed cycle (`range_ids.length > 1` or a self-loop). */
  readonly cyclic: boolean;
  /** Shared well-founded measure identifier for ranked cyclic SCCs, or `null`. */
  readonly measure_id: string | null;
  /** True when every intra-SCC edge is a `tail_call` with zero caller stack overhead (or acyclic). */
  readonly all_tail: boolean;
  /** Edge count of the longest path in the SCC's zero-decrease subgraph `G_0` (`0` if none or cyclic). */
  readonly max_zero_decrease_path: number;
  /** Worst-case stack bytes for this SCC (including base activation, non-tail calls, zero-decrease path, and callees), or `null` if unbounded. */
  readonly worst_case_stack_bytes: number | null;
};

const VALID_LINKING_AXES: ReadonlySet<string> = new Set<string>(ALL_LINKING_AXES);

export type CheckedLinkingResult = {
  readonly ok: boolean;
  readonly violations: readonly CheckedLinkingViolation[];
  readonly effective_image_axes: readonly LinkingAxis[];
  readonly invalidated_axes: readonly LinkingAxis[];
  readonly per_range_effective_axes: Readonly<Record<string, readonly LinkingAxis[]>>;
  /** Strongly connected components in bottom-up condensation DAG order (callees before callers). */
  readonly sccs: readonly CheckedLinkingSccSummary[];
  /** Per-range worst-case stack bytes, or `null` if unbounded. */
  readonly per_range_worst_case_stack_bytes: Readonly<Record<string, number | null>>;
  /** Whole-image worst-case stack bytes across all resolved entry ranges, or `null` if unbounded or unresolved. */
  readonly worst_case_stack_bytes: number | null;
};

function applyCrossAxisCaps(axes: Set<LinkingAxis>): void {
  const hasSpatial = axes.has("memory_spatial");
  const hasTemporal = axes.has("memory_temporal");
  const hasCfg = axes.has("control_flow");
  const hasSyscalls = axes.has("syscalls");
  const hasTerm = axes.has("termination");

  if (!hasCfg) {
    axes.delete("ct_timing");
  }
  if (!hasSpatial) {
    axes.delete("secret_erasure");
  }
  if (!hasSpatial || !hasTemporal || !hasCfg || !hasSyscalls) {
    axes.delete("functional_partial");
    axes.delete("functional_total");
  }
  if (!axes.has("functional_partial") || !hasTerm) {
    axes.delete("functional_total");
  }
}

function isValidNonNegInt(v: number | undefined): v is number {
  return v !== undefined && Number.isSafeInteger(v) && v >= 0;
}

function safeAddStack(a: number, b: number): number | null {
  const sum = a + b;
  if (!Number.isSafeInteger(sum) || sum < 0) return null;
  return sum;
}

function edgeStackCost(edge: LinkedCallEdge, callerFrameBytes: number): number | null {
  if (edge.call_stack_bytes !== undefined) {
    if (!isValidNonNegInt(edge.call_stack_bytes)) return null;
    return edge.call_stack_bytes;
  }
  if (edge.kind === "tail_call") return 0;
  return callerFrameBytes;
}

type TarjanFrame = {
  readonly u: number;
  edgeIdx: number;
};

/**
 * Iterative Tarjan's SCC algorithm.
 * Returns strongly connected components in **bottom-up condensation DAG order**
 * (every callee SCC appears strictly before every caller SCC).
 */
function computeSccsBottomUp(nodeCount: number, adjTargets: readonly (readonly number[])[]): number[][] {
  const disc: number[] = new Array<number>(nodeCount).fill(-1);
  const low: number[] = new Array<number>(nodeCount).fill(0);
  const onStack: boolean[] = new Array<boolean>(nodeCount).fill(false);
  const tarjanStack: number[] = [];
  const sccs: number[][] = [];
  let nextIndex = 0;

  for (let start = 0; start < nodeCount; start++) {
    if (disc[start] !== -1) continue;
    disc[start] = nextIndex;
    low[start] = nextIndex;
    nextIndex += 1;
    tarjanStack.push(start);
    onStack[start] = true;

    const dfsStack: TarjanFrame[] = [{ u: start, edgeIdx: 0 }];
    while (dfsStack.length > 0) {
      const top = dfsStack[dfsStack.length - 1]!;
      const u = top.u;
      const targets = adjTargets[u]!;
      if (top.edgeIdx < targets.length) {
        const v = targets[top.edgeIdx]!;
        top.edgeIdx += 1;
        if (disc[v] === -1) {
          disc[v] = nextIndex;
          low[v] = nextIndex;
          nextIndex += 1;
          tarjanStack.push(v);
          onStack[v] = true;
          dfsStack.push({ u: v, edgeIdx: 0 });
        } else if (onStack[v] === true) {
          if (disc[v]! < low[u]!) {
            low[u] = disc[v]!;
          }
        }
      } else {
        dfsStack.pop();
        if (dfsStack.length > 0) {
          const parent = dfsStack[dfsStack.length - 1]!.u;
          if (low[u]! < low[parent]!) {
            low[parent] = low[u]!;
          }
        }
        if (low[u] === disc[u]) {
          const comp: number[] = [];
          while (tarjanStack.length > 0) {
            const w = tarjanStack.pop()!;
            onStack[w] = false;
            comp.push(w);
            if (w === u) break;
          }
          sccs.push(comp);
        }
      }
    }
  }

  return sccs;
}

export function evaluateCheckedImageLinking(input: CheckedLinkingInput): CheckedLinkingResult {
  const violations: CheckedLinkingViolation[] = [];
  if (input.extraction_violations !== undefined) {
    for (let i = 0; i < input.extraction_violations.length; i++) {
      violations.push(input.extraction_violations[i]!);
    }
  }

  const effectiveMaxEdges =
    input.max_edges !== undefined && Number.isSafeInteger(input.max_edges) && input.max_edges >= 0
      ? Math.min(input.max_edges, MAX_LINKING_GRAPH_EDGES)
      : MAX_LINKING_GRAPH_EDGES;
  const effectiveMaxDpWork =
    input.max_dp_work !== undefined && Number.isSafeInteger(input.max_dp_work) && input.max_dp_work >= 1
      ? Math.min(input.max_dp_work, MAX_LINKING_DP_WORK)
      : MAX_LINKING_DP_WORK;

  if (input.ranges.length > MAX_LINKING_GRAPH_RANGES) {
    violations.push({
      code: "linking-budget-exceeded",
      range_id: input.entry_range_id,
      message: `checked-linking graph range count (${String(input.ranges.length)}) exceeds budget (${String(MAX_LINKING_GRAPH_RANGES)})`,
    });
    return {
      ok: false,
      violations,
      effective_image_axes: [],
      invalidated_axes: ALL_LINKING_AXES.slice(),
      per_range_effective_axes: {},
      sccs: [],
      per_range_worst_case_stack_bytes: {},
      worst_case_stack_bytes: null,
    };
  }
  if (input.edges.length > effectiveMaxEdges) {
    violations.push({
      code: "linking-budget-exceeded",
      range_id: input.entry_range_id,
      message: `checked-linking graph edge count (${String(input.edges.length)}) exceeds budget (${String(effectiveMaxEdges)})`,
    });
    return {
      ok: false,
      violations,
      effective_image_axes: [],
      invalidated_axes: ALL_LINKING_AXES.slice(),
      per_range_effective_axes: {},
      sccs: [],
      per_range_worst_case_stack_bytes: {},
      worst_case_stack_bytes: null,
    };
  }

  const imageStackLimitValid =
    input.max_stack_bytes === undefined || isValidNonNegInt(input.max_stack_bytes);
  if (!imageStackLimitValid) {
    violations.push({
      code: "stack-budget-exceeded",
      range_id: input.entry_range_id,
      message: `invalid max_stack_bytes (${String(input.max_stack_bytes)})`,
    });
  }

  const byId = new Map<string, LinkedRangeSummary>();
  const idToIdx = new Map<string, number>();
  const idxToRange: LinkedRangeSummary[] = [];
  const invalidFrameByIdx: boolean[] = [];

  for (let i = 0; i < input.ranges.length; i++) {
    const r = input.ranges[i]!;
    if (
      r.range_id.trim().length === 0 ||
      r.range_id === "__proto__" ||
      r.range_id === "constructor" ||
      r.range_id === "prototype"
    ) {
      violations.push({
        code: "invalid-range-id",
        range_id: r.range_id,
        message: `invalid or reserved range_id '${r.range_id}' at index ${String(i)}`,
      });
      continue;
    }
    if (byId.has(r.range_id)) {
      violations.push({
        code: "duplicate-range-id",
        range_id: r.range_id,
        message: `duplicate range_id '${r.range_id}'`,
      });
      continue;
    }
    const idx = idxToRange.length;
    byId.set(r.range_id, r);
    idToIdx.set(r.range_id, idx);
    idxToRange.push(r);

    let badFrame = r.frame_bytes_unknown === true;
    if (r.frame_bytes !== undefined && !isValidNonNegInt(r.frame_bytes)) {
      badFrame = true;
      violations.push({
        code: "stack-budget-exceeded",
        range_id: r.range_id,
        message: `range '${r.range_id}' has invalid frame_bytes (${String(r.frame_bytes)})`,
      });
    }
    invalidFrameByIdx.push(badFrame);

    if (r.stack_budget_bytes !== undefined && !isValidNonNegInt(r.stack_budget_bytes)) {
      violations.push({
        code: "stack-budget-exceeded",
        range_id: r.range_id,
        message: `range '${r.range_id}' has invalid stack_budget_bytes (${String(r.stack_budget_bytes)})`,
      });
    }
    if (r.max_depth !== undefined) {
      if (!isValidNonNegInt(r.max_depth)) {
        violations.push({
          code: "unranked-call-cycle",
          range_id: r.range_id,
          message: `range '${r.range_id}' has invalid max_depth (${String(r.max_depth)})`,
        });
      } else if (r.max_depth > MAX_LINKING_RECURSION_DEPTH) {
        violations.push({
          code: "linking-budget-exceeded",
          range_id: r.range_id,
          message: `range '${r.range_id}' max_depth (${String(r.max_depth)}) exceeds linking budget (${String(MAX_LINKING_RECURSION_DEPTH)})`,
        });
      }
    }
    if (!r.verified) {
      violations.push({
        code: "unverified-range",
        range_id: r.range_id,
        message: `range '${r.range_id}' is not verified`,
      });
    }
  }

  const entryIds: readonly string[] =
    input.entry_range_ids !== undefined ? input.entry_range_ids : [input.entry_range_id];
  const resolvedEntries: LinkedRangeSummary[] = [];
  if (entryIds.length === 0) {
    if (!violations.some((v) => v.code === "missing-entry-range")) {
      violations.push({
        code: "missing-entry-range",
        range_id: input.entry_range_id,
        message: "root entry range not resolved in image",
      });
    }
  } else {
    for (let i = 0; i < entryIds.length; i++) {
      const eid = entryIds[i]!;
      const entry = byId.get(eid);
      if (entry === undefined) {
        violations.push({
          code: "missing-entry-range",
          range_id: eid,
          message: `root entry range '${eid}' not found in image`,
        });
      } else if (entry.abi !== input.root_abi) {
        violations.push({
          code: "entry-abi-mismatch",
          range_id: entry.range_id,
          message: `entry range ABI '${entry.abi}' does not match root ABI '${input.root_abi}'`,
        });
      } else {
        resolvedEntries.push(entry);
      }
    }
  }

  const nodeCount = idxToRange.length;
  const outgoingEdges: LinkedCallEdge[][] = [];
  const adjTargets: number[][] = [];
  for (let u = 0; u < nodeCount; u++) {
    outgoingEdges.push([]);
    adjTargets.push([]);
  }

  for (let i = 0; i < input.edges.length; i++) {
    const e = input.edges[i]!;
    const fromIdx = idToIdx.get(e.from_range);
    const toIdx = idToIdx.get(e.to_range);
    if (fromIdx === undefined) {
      violations.push({
        code: "dangling-call-target",
        range_id: e.from_range,
        message: `edge source '${e.from_range}' is not a known range`,
      });
      continue;
    }
    if (toIdx === undefined) {
      violations.push({
        code: "dangling-call-target",
        range_id: e.from_range,
        message: `${e.kind} from '${e.from_range}' targets unknown range '${e.to_range}'`,
      });
      continue;
    }
    if (e.call_stack_bytes !== undefined && !isValidNonNegInt(e.call_stack_bytes)) {
      violations.push({
        code: "stack-budget-exceeded",
        range_id: e.from_range,
        message: `${e.kind} from '${e.from_range}' to '${e.to_range}' has invalid call_stack_bytes (${String(e.call_stack_bytes)})`,
      });
    }
    outgoingEdges[fromIdx]!.push(e);
    adjTargets[fromIdx]!.push(toIdx);
    const toR = idxToRange[toIdx]!;
    if (e.passes_secret && !toR.accepts_secret) {
      violations.push({
        code: "cross-boundary-secret-leak",
        range_id: e.from_range,
        message: `${e.kind} from '${e.from_range}' passes secret value to public-only callee '${e.to_range}'`,
      });
    }
  }

  // Compute local per-range proved axes (before cross-range transitive propagation).
  const localAxes: Set<LinkingAxis>[] = [];
  for (let u = 0; u < nodeCount; u++) {
    const r = idxToRange[u]!;
    const waived = new Set<LinkingAxis>();
    for (let i = 0; i < r.waived_axes.length; i++) {
      const ax = r.waived_axes[i]!;
      if (!VALID_LINKING_AXES.has(ax)) {
        violations.push({
          code: "unknown-axis",
          range_id: r.range_id,
          message: `unknown waived axis '${String(ax)}' on range '${r.range_id}'`,
        });
        continue;
      }
      waived.add(ax);
    }
    const local = new Set<LinkingAxis>();
    for (let i = 0; i < r.proved_axes.length; i++) {
      const ax = r.proved_axes[i]!;
      if (!VALID_LINKING_AXES.has(ax)) {
        violations.push({
          code: "unknown-axis",
          range_id: r.range_id,
          message: `unknown proved axis '${String(ax)}' on range '${r.range_id}'`,
        });
        continue;
      }
      if (r.verified && !waived.has(ax)) local.add(ax);
    }
    applyCrossAxisCaps(local);
    localAxes.push(local);
  }

  // Decompose call graph into SCCs in bottom-up condensation DAG order (callees before callers).
  const rawSccs = computeSccsBottomUp(nodeCount, adjTargets);
  const sccOf: number[] = new Array<number>(nodeCount).fill(-1);
  for (let s = 0; s < rawSccs.length; s++) {
    const comp = rawSccs[s]!;
    for (let i = 0; i < comp.length; i++) {
      sccOf[comp[i]!] = s;
    }
  }

  const effectiveAxes: Set<LinkingAxis>[] = new Array<Set<LinkingAxis>>(nodeCount);
  const worstStack: (number | null)[] = new Array<number | null>(nodeCount).fill(null);
  const sccSummaries: CheckedLinkingSccSummary[] = [];
  let dpWorkUsed = 0;

  type LocalIntraEdge = {
    readonly lu: number;
    readonly lv: number;
    readonly edge: LinkedCallEdge;
  };

  for (let s = 0; s < rawSccs.length; s++) {
    const comp = rawSccs[s]!;
    const compLen = comp.length;
    const globalToLocal = new Map<number, number>();
    const sortedNames: string[] = [];
    for (let i = 0; i < compLen; i++) {
      const u = comp[i]!;
      globalToLocal.set(u, i);
      sortedNames.push(idxToRange[u]!.range_id);
    }
    sortedNames.sort();

    const intraEdges: LocalIntraEdge[] = [];
    const extEdgesByLocal: { readonly edge: LinkedCallEdge; readonly toGlobal: number }[][] = [];
    for (let lu = 0; lu < compLen; lu++) {
      extEdgesByLocal.push([]);
      const u = comp[lu]!;
      const edges = outgoingEdges[u]!;
      const targets = adjTargets[u]!;
      for (let ei = 0; ei < edges.length; ei++) {
        const v = targets[ei]!;
        const e = edges[ei]!;
        if (sccOf[v] === s) {
          intraEdges.push({ lu, lv: globalToLocal.get(v)!, edge: e });
        } else {
          extEdgesByLocal[lu]!.push({ edge: e, toGlobal: v });
        }
      }
    }

    const isCyclic = compLen > 1 || intraEdges.length > 0;

    if (!isCyclic) {
      // Trivial acyclic 1-node SCC.
      const u = comp[0]!;
      const r = idxToRange[u]!;
      const eff = new Set<LinkingAxis>(localAxes[u]!);
      const ext = extEdgesByLocal[0]!;
      for (let ei = 0; ei < ext.length; ei++) {
        const calleeSet = effectiveAxes[ext[ei]!.toGlobal]!;
        for (let a = 0; a < ALL_LINKING_AXES.length; a++) {
          const ax = ALL_LINKING_AXES[a]!;
          if (eff.has(ax) && !calleeSet.has(ax)) {
            eff.delete(ax);
          }
        }
      }
      applyCrossAxisCaps(eff);
      effectiveAxes[u] = eff;

      let stackVal: number | null = invalidFrameByIdx[u] ? null : (r.frame_bytes ?? 0);
      if (stackVal !== null) {
        const uFrame = stackVal;
        for (let ei = 0; ei < ext.length; ei++) {
          const item = ext[ei]!;
          const calleeStack = worstStack[item.toGlobal];
          if (calleeStack === null || calleeStack === undefined) {
            stackVal = null;
            break;
          }
          const eCost = edgeStackCost(item.edge, uFrame);
          if (eCost === null) {
            stackVal = null;
            break;
          }
          const cand = safeAddStack(eCost, calleeStack);
          if (cand === null) {
            violations.push({
              code: "stack-budget-exceeded",
              range_id: r.range_id,
              message: `worst-case stack calculation overflowed safe integer bound at '${r.range_id}'`,
            });
            stackVal = null;
            break;
          }
          if (cand > stackVal) stackVal = cand;
        }
      }
      worstStack[u] = stackVal;
      sccSummaries.push({
        range_ids: sortedNames,
        cyclic: false,
        measure_id: null,
        all_tail: true,
        max_zero_decrease_path: 0,
        worst_case_stack_bytes: stackVal,
      });
      continue;
    }

    // Cyclic SCC: enforce shared well-founded measure (`measure_id`), explicit non-negative
    // `rank_decrease` (`0` vs `undefined`), and acyclic zero-decrease subgraph `G_0`.
    let sccMeasureId: string | null = null;
    let rankingOk = true;
    let allTail = true;
    let hasInvalidEdgeStackCost = false;

    const zeroAdj: number[][] = [];
    const zeroInDeg: number[] = new Array<number>(compLen).fill(0);
    const intraOutByLocal: LocalIntraEdge[][] = [];
    for (let lu = 0; lu < compLen; lu++) {
      zeroAdj.push([]);
      intraOutByLocal.push([]);
    }

    for (let i = 0; i < intraEdges.length; i++) {
      const item = intraEdges[i]!;
      intraOutByLocal[item.lu]!.push(item);
      const e = item.edge;
      const u = comp[item.lu]!;
      const uFrame = invalidFrameByIdx[u] ? 0 : (idxToRange[u]!.frame_bytes ?? 0);
      const eCost = edgeStackCost(e, uFrame);
      if (eCost === null) {
        hasInvalidEdgeStackCost = true;
        allTail = false;
      } else if (e.kind !== "tail_call" || eCost > 0) {
        allTail = false;
      }

      const rawMeasure = e.measure_id;
      if (typeof rawMeasure !== "string" || rawMeasure.trim().length === 0) {
        rankingOk = false;
        violations.push({
          code: "unranked-call-cycle",
          range_id: e.from_range,
          message: `${e.kind} edge '${e.from_range} -> ${e.to_range}' in recursive SCC lacks an explicit measure_id`,
        });
      } else if (sccMeasureId === null) {
        sccMeasureId = rawMeasure;
      } else if (rawMeasure !== sccMeasureId) {
        rankingOk = false;
        violations.push({
          code: "unranked-call-cycle",
          range_id: e.from_range,
          message: `recursive SCC mixes incompatible measures '${sccMeasureId}' and '${rawMeasure}' on edge '${e.from_range} -> ${e.to_range}'`,
        });
      }

      if (e.rank_decrease === undefined) {
        rankingOk = false;
        violations.push({
          code: "unranked-call-cycle",
          range_id: e.from_range,
          message: `${e.kind} edge '${e.from_range} -> ${e.to_range}' in recursive SCC has unknown/absent rank_decrease`,
        });
      } else if (!Number.isSafeInteger(e.rank_decrease) || e.rank_decrease < 0) {
        rankingOk = false;
        violations.push({
          code: "unranked-call-cycle",
          range_id: e.from_range,
          message: `${e.kind} edge '${e.from_range} -> ${e.to_range}' in recursive SCC has invalid rank_decrease ${String(e.rank_decrease)} (expected integer >= 0)`,
        });
      } else if (e.rank_decrease === 0) {
        zeroAdj[item.lu]!.push(item.lv);
        zeroInDeg[item.lv] = (zeroInDeg[item.lv] ?? 0) + 1;
      }
    }

    // Prove the zero-decrease subgraph `G_0` is acyclic using Kahn's topological sort.
    const kahnQueue: number[] = [];
    for (let lu = 0; lu < compLen; lu++) {
      if (zeroInDeg[lu] === 0) kahnQueue.push(lu);
    }
    const zeroTopoOrder: number[] = [];
    let qHead = 0;
    while (qHead < kahnQueue.length) {
      const lu = kahnQueue[qHead]!;
      qHead += 1;
      zeroTopoOrder.push(lu);
      const nexts = zeroAdj[lu]!;
      for (let j = 0; j < nexts.length; j++) {
        const lv = nexts[j]!;
        const rem = (zeroInDeg[lv] ?? 0) - 1;
        zeroInDeg[lv] = rem;
        if (rem === 0) kahnQueue.push(lv);
      }
    }

    let maxZeroDecreasePath = 0;
    if (zeroTopoOrder.length < compLen) {
      rankingOk = false;
      const cycleMembers: string[] = [];
      for (let lu = 0; lu < compLen; lu++) {
        if ((zeroInDeg[lu] ?? 0) > 0) {
          cycleMembers.push(idxToRange[comp[lu]!]!.range_id);
        }
      }
      cycleMembers.sort();
      violations.push({
        code: "unranked-call-cycle",
        range_id: cycleMembers[0] ?? sortedNames[0]!,
        message: `recursive SCC contains a zero-decrease cycle over [${cycleMembers.join(", ")}] on measure '${sccMeasureId ?? "<unknown>"}'`,
      });
    } else {
      const zeroPathLen: number[] = new Array<number>(compLen).fill(0);
      for (let ti = zeroTopoOrder.length - 1; ti >= 0; ti--) {
        const lu = zeroTopoOrder[ti]!;
        const nexts = zeroAdj[lu]!;
        let bestLen = 0;
        for (let j = 0; j < nexts.length; j++) {
          const cand = 1 + zeroPathLen[nexts[j]!]!;
          if (cand > bestLen) bestLen = cand;
        }
        zeroPathLen[lu] = bestLen;
        if (bestLen > maxZeroDecreasePath) maxZeroDecreasePath = bestLen;
      }
    }

    // Transitive cross-axis invalidation for the SCC in condensation DAG order:
    // every member of a strongly connected component reaches every other member and every external callee.
    const sccAxes = new Set<LinkingAxis>(localAxes[comp[0]!]!);
    for (let lu = 1; lu < compLen; lu++) {
      const memberLocal = localAxes[comp[lu]!]!;
      for (let a = 0; a < ALL_LINKING_AXES.length; a++) {
        const ax = ALL_LINKING_AXES[a]!;
        if (sccAxes.has(ax) && !memberLocal.has(ax)) {
          sccAxes.delete(ax);
        }
      }
    }
    for (let lu = 0; lu < compLen; lu++) {
      const ext = extEdgesByLocal[lu]!;
      for (let ei = 0; ei < ext.length; ei++) {
        const calleeSet = effectiveAxes[ext[ei]!.toGlobal]!;
        for (let a = 0; a < ALL_LINKING_AXES.length; a++) {
          const ax = ALL_LINKING_AXES[a]!;
          if (sccAxes.has(ax) && !calleeSet.has(ax)) {
            sccAxes.delete(ax);
          }
        }
      }
    }
    if (!rankingOk) {
      sccAxes.delete("termination");
    }
    applyCrossAxisCaps(sccAxes);
    for (let lu = 0; lu < compLen; lu++) {
      effectiveAxes[comp[lu]!] = new Set<LinkingAxis>(sccAxes);
    }

    // Worst-case SCC stack computation:
    // 1. Compute base activation stack (own frame + worst external callee SCC) for each member.
    const baseStack: (number | null)[] = new Array<number | null>(compLen).fill(null);
    let anyBaseUnbounded = false;
    for (let lu = 0; lu < compLen; lu++) {
      const u = comp[lu]!;
      const r = idxToRange[u]!;
      if (invalidFrameByIdx[u]) {
        baseStack[lu] = null;
        anyBaseUnbounded = true;
        continue;
      }
      const uFrame = r.frame_bytes ?? 0;
      let best: number | null = uFrame;
      const ext = extEdgesByLocal[lu]!;
      for (let ei = 0; ei < ext.length; ei++) {
        const item = ext[ei]!;
        const calleeStack = worstStack[item.toGlobal];
        if (calleeStack === null || calleeStack === undefined) {
          best = null;
          break;
        }
        const eCost = edgeStackCost(item.edge, uFrame);
        if (eCost === null) {
          best = null;
          break;
        }
        const cand = safeAddStack(eCost, calleeStack);
        if (cand === null) {
          violations.push({
            code: "stack-budget-exceeded",
            range_id: r.range_id,
            message: `worst-case stack calculation overflowed safe integer bound at '${r.range_id}'`,
          });
          best = null;
          break;
        }
        if (cand > best) best = cand;
      }
      baseStack[lu] = best;
      if (best === null) anyBaseUnbounded = true;
    }

    // Validate shared `max_depth` consistency across SCC members.
    let declaredMaxDepth: number | null = null;
    let missingMaxDepth = false;
    let mismatchedMaxDepth = false;
    let invalidOrOverBudgetDepth = false;
    for (let lu = 0; lu < compLen; lu++) {
      const r = idxToRange[comp[lu]!]!;
      if (r.max_depth === undefined) {
        missingMaxDepth = true;
      } else if (!isValidNonNegInt(r.max_depth) || r.max_depth > MAX_LINKING_RECURSION_DEPTH) {
        invalidOrOverBudgetDepth = true;
      } else if (declaredMaxDepth === null) {
        declaredMaxDepth = r.max_depth;
      } else if (r.max_depth !== declaredMaxDepth) {
        mismatchedMaxDepth = true;
      }
    }

    let sccWorstStack: number | null = null;
    if (mismatchedMaxDepth) {
      violations.push({
        code: "stack-budget-exceeded",
        range_id: sortedNames[0]!,
        message: `recursive SCC [${sortedNames.join(", ")}] declares mismatched max_depth bounds across members`,
      });
    }

    if (!rankingOk || anyBaseUnbounded || hasInvalidEdgeStackCost || invalidOrOverBudgetDepth || mismatchedMaxDepth) {
      for (let lu = 0; lu < compLen; lu++) {
        worstStack[comp[lu]!] = null;
      }
      sccWorstStack = null;
    } else if (allTail) {
      // Only all-tail cyclic SCCs qualify for constant stack: every member can reach every other
      // member without growing the call stack, so worst-case stack is the max base activation.
      let maxBase = 0;
      for (let lu = 0; lu < compLen; lu++) {
        const b = baseStack[lu]!;
        if (b > maxBase) maxBase = b;
      }
      for (let lu = 0; lu < compLen; lu++) {
        worstStack[comp[lu]!] = maxBase;
      }
      sccWorstStack = maxBase;
    } else if (missingMaxDepth || declaredMaxDepth === null) {
      violations.push({
        code: "stack-budget-exceeded",
        range_id: sortedNames[0]!,
        message: `non-tail recursive SCC [${sortedNames.join(", ")}] requires a matching max_depth bound on every member to compute worst-case stack`,
      });
      for (let lu = 0; lu < compLen; lu++) {
        worstStack[comp[lu]!] = null;
      }
      sccWorstStack = null;
    } else {
      // Exact finite-horizon DP over nested strict call-depth levels m = 0..D and reverse
      // topological order of G_0. `rank_decrease` is the source measure's termination decrement
      // (0 = non-increasing relay edge, >= 1 = strictly decreasing edge), while `max_depth` is
      // the nested call-depth bound: every strictly-decreasing edge consumes exactly 1 call-depth
      // step (`prevRow`) so source-measure decrements > 1 can never under-count call-stack depth.
      const D = declaredMaxDepth;
      const stepCost = (D + 1) * (compLen + intraEdges.length);
      if (dpWorkUsed + stepCost > effectiveMaxDpWork) {
        violations.push({
          code: "linking-budget-exceeded",
          range_id: sortedNames[0]!,
          message: `checked-linking SCC stack DP exceeded work budget (${String(effectiveMaxDpWork)}) on SCC [${sortedNames.join(", ")}]`,
        });
        for (let lu = 0; lu < compLen; lu++) {
          worstStack[comp[lu]!] = null;
        }
        sccWorstStack = null;
      } else {
        dpWorkUsed += stepCost;
        let prevRow: number[] | null = null;
        let overflowed = false;
        for (let m = 0; m <= D && !overflowed; m++) {
          const row: number[] = new Array<number>(compLen).fill(0);
          for (let ti = zeroTopoOrder.length - 1; ti >= 0 && !overflowed; ti--) {
            const lu = zeroTopoOrder[ti]!;
            const u = comp[lu]!;
            const uFrame = idxToRange[u]!.frame_bytes ?? 0;
            let best = baseStack[lu]!;
            const out = intraOutByLocal[lu]!;
            for (let ei = 0; ei < out.length; ei++) {
              const item = out[ei]!;
              const dec = item.edge.rank_decrease!;
              const cost = edgeStackCost(item.edge, uFrame)!;
              let nextStack: number;
              if (dec === 0) {
                nextStack = row[item.lv]!;
              } else if (prevRow !== null) {
                nextStack = prevRow[item.lv]!;
              } else {
                continue;
              }
              const cand = safeAddStack(cost, nextStack);
              if (cand === null) {
                violations.push({
                  code: "stack-budget-exceeded",
                  range_id: idxToRange[u]!.range_id,
                  message: `worst-case recursive stack calculation overflowed safe integer bound at '${idxToRange[u]!.range_id}'`,
                });
                overflowed = true;
                break;
              }
              if (cand > best) best = cand;
            }
            row[lu] = best;
          }
          prevRow = row;
        }
        if (overflowed || prevRow === null) {
          for (let lu = 0; lu < compLen; lu++) {
            worstStack[comp[lu]!] = null;
          }
          sccWorstStack = null;
        } else {
          let maxScc = 0;
          for (let lu = 0; lu < compLen; lu++) {
            const v = prevRow[lu]!;
            worstStack[comp[lu]!] = v;
            if (v > maxScc) maxScc = v;
          }
          sccWorstStack = maxScc;
        }
      }
    }

    sccSummaries.push({
      range_ids: sortedNames,
      cyclic: true,
      measure_id: rankingOk ? sccMeasureId : null,
      all_tail: allTail,
      max_zero_decrease_path: maxZeroDecreasePath,
      worst_case_stack_bytes: sccWorstStack,
    });
  }

  // Enforce per-range stack budgets and optional `requires_ct` / `requires_secret_erasure` obligations.
  const perRangeRecord: Record<string, readonly LinkingAxis[]> = {};
  const perRangeStackRecord: Record<string, number | null> = {};
  for (let u = 0; u < nodeCount; u++) {
    const r = idxToRange[u]!;
    const set = effectiveAxes[u]!;
    const axes: LinkingAxis[] = [];
    for (let a = 0; a < ALL_LINKING_AXES.length; a++) {
      const ax = ALL_LINKING_AXES[a]!;
      if (set.has(ax)) axes.push(ax);
    }
    perRangeRecord[r.range_id] = axes;
    const ws = worstStack[u] ?? null;
    perRangeStackRecord[r.range_id] = ws;

    if (r.stack_budget_bytes !== undefined && isValidNonNegInt(r.stack_budget_bytes)) {
      if (ws === null || ws > r.stack_budget_bytes) {
        violations.push({
          code: "stack-budget-exceeded",
          range_id: r.range_id,
          message:
            ws === null
              ? `range '${r.range_id}' has unbounded worst-case stack against budget ${String(r.stack_budget_bytes)} bytes`
              : `range '${r.range_id}' worst-case stack ${String(ws)} bytes exceeds declared stack_budget_bytes ${String(r.stack_budget_bytes)} bytes`,
        });
      }
    }
    if (r.requires_ct === true && !set.has("ct_timing")) {
      violations.push({
        code: "cross-boundary-secret-leak",
        range_id: r.range_id,
        message: `range '${r.range_id}' requires ct_timing, which is absent or invalidated in its effective linked axes`,
      });
    }
    if (r.requires_secret_erasure === true && !set.has("secret_erasure")) {
      violations.push({
        code: "cross-boundary-secret-leak",
        range_id: r.range_id,
        message: `range '${r.range_id}' requires secret_erasure, which is absent or invalidated in its effective linked axes`,
      });
    }
  }

  // Whole-image worst-case stack across resolved entry ranges.
  let imageWorstStack: number | null = null;
  if (resolvedEntries.length > 0) {
    let maxEntryStack: number | null = 0;
    for (let i = 0; i < resolvedEntries.length; i++) {
      const eIdx = idToIdx.get(resolvedEntries[i]!.range_id)!;
      const ws = worstStack[eIdx] ?? null;
      if (ws === null) {
        maxEntryStack = null;
        break;
      }
      if (ws > maxEntryStack) maxEntryStack = ws;
    }
    imageWorstStack = maxEntryStack;
  }

  if (input.max_stack_bytes !== undefined && imageStackLimitValid) {
    if (imageWorstStack === null || imageWorstStack > input.max_stack_bytes) {
      violations.push({
        code: "stack-budget-exceeded",
        range_id: resolvedEntries[0]?.range_id ?? input.entry_range_id,
        message:
          imageWorstStack === null
            ? `whole-image worst-case stack is unbounded against max_stack_bytes ${String(input.max_stack_bytes)} bytes`
            : `whole-image worst-case stack ${String(imageWorstStack)} bytes exceeds max_stack_bytes ${String(input.max_stack_bytes)} bytes`,
      });
    }
  }

  const ok = violations.length === 0;
  const entryAxes = new Set<LinkingAxis>();
  if (ok && resolvedEntries.length > 0) {
    const firstSet = effectiveAxes[idToIdx.get(resolvedEntries[0]!.range_id)!]!;
    for (const ax of firstSet) {
      let inAll = true;
      for (let i = 1; i < resolvedEntries.length; i++) {
        const s = effectiveAxes[idToIdx.get(resolvedEntries[i]!.range_id)!]!;
        if (!s.has(ax)) {
          inAll = false;
          break;
        }
      }
      if (inAll) entryAxes.add(ax);
    }
  }
  const effectiveImageAxes = ALL_LINKING_AXES.filter((a) => entryAxes.has(a));
  const invalidatedAxes = ALL_LINKING_AXES.filter((a) => !entryAxes.has(a));

  return {
    ok,
    violations,
    effective_image_axes: effectiveImageAxes,
    invalidated_axes: invalidatedAxes,
    per_range_effective_axes: perRangeRecord,
    sccs: sccSummaries,
    per_range_worst_case_stack_bytes: perRangeStackRecord,
    worst_case_stack_bytes: imageWorstStack,
  };
}
