/**
 * Whole-image checked linking theorem & transitive cross-axis invalidation (`P3.1` / `A2-03`, `FB2-08`).
 *
 * Replaces pointwise-min across ranges with an explicit whole-image linking check:
 *   1. Entry point exists, is verified, and satisfies the root ABI contract.
 *   2. Every call / tail-call edge targets a known verified range (closed call graph).
 *   3. Every directed cycle (direct recursion or mutual tail-call SCC) carries a strictly
 *      positive termination-rank witness on every edge in the cycle; otherwise fails closed.
 *   4. Cross-boundary secret labels are preserved (secret caller args never flow into
 *      public-only callees).
 *   5. Any waiver or unverified prerequisite axis on a callee transitively invalidates every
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

export type LinkedRangeSummary = {
  readonly range_id: string;
  readonly verified: boolean;
  readonly abi: string;
  readonly accepts_secret: boolean;
  readonly proved_axes: readonly LinkingAxis[];
  readonly waived_axes: readonly LinkingAxis[];
};

export type LinkedCallEdge = {
  readonly from_range: string;
  readonly to_range: string;
  readonly kind: "call" | "tail_call";
  readonly passes_secret: boolean;
  /** Strictly positive integer rank decrease if this edge participates in a recursive cycle. */
  readonly rank_decrease?: number;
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
    | "cross-boundary-secret-leak";
  readonly range_id: string;
  readonly message: string;
};

const VALID_LINKING_AXES: ReadonlySet<string> = new Set<string>(ALL_LINKING_AXES);

export type CheckedLinkingResult = {
  readonly ok: boolean;
  readonly violations: readonly CheckedLinkingViolation[];
  readonly effective_image_axes: readonly LinkingAxis[];
  readonly invalidated_axes: readonly LinkingAxis[];
  readonly per_range_effective_axes: Readonly<Record<string, readonly LinkingAxis[]>>;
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

export function evaluateCheckedImageLinking(input: CheckedLinkingInput): CheckedLinkingResult {
  const violations: CheckedLinkingViolation[] = [];
  if (input.extraction_violations !== undefined) {
    for (let i = 0; i < input.extraction_violations.length; i++) {
      violations.push(input.extraction_violations[i]!);
    }
  }
  const byId = new Map<string, LinkedRangeSummary>();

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
    byId.set(r.range_id, r);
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

  const outgoing = new Map<string, LinkedCallEdge[]>();
  for (const id of byId.keys()) {
    outgoing.set(id, []);
  }

  for (let i = 0; i < input.edges.length; i++) {
    const e = input.edges[i]!;
    const fromR = byId.get(e.from_range);
    const toR = byId.get(e.to_range);
    if (fromR === undefined) {
      violations.push({
        code: "dangling-call-target",
        range_id: e.from_range,
        message: `edge source '${e.from_range}' is not a known range`,
      });
      continue;
    }
    if (toR === undefined) {
      violations.push({
        code: "dangling-call-target",
        range_id: e.from_range,
        message: `${e.kind} from '${e.from_range}' targets unknown range '${e.to_range}'`,
      });
      continue;
    }
    outgoing.get(e.from_range)!.push(e);
    if (e.passes_secret && !toR.accepts_secret) {
      violations.push({
        code: "cross-boundary-secret-leak",
        range_id: e.from_range,
        message: `${e.kind} from '${e.from_range}' passes secret value to public-only callee '${e.to_range}'`,
      });
    }
  }

  const hasRank = (e: LinkedCallEdge): boolean =>
    e.rank_decrease !== undefined && Number.isSafeInteger(e.rank_decrease) && e.rank_decrease > 0;

  for (const startId of byId.keys()) {
    const visited = new Set<string>();
    const queue: Array<{ readonly node: string; readonly sawUnranked: boolean }> = [];
    const startEdges = outgoing.get(startId) ?? [];
    for (let i = 0; i < startEdges.length; i++) {
      const e = startEdges[i]!;
      const unranked = !hasRank(e);
      if (e.to_range === startId && unranked) {
        violations.push({
          code: "unranked-call-cycle",
          range_id: startId,
          message: `direct self-${e.kind} cycle at '${startId}' lacks positive rank_decrease`,
        });
      } else if (e.to_range !== startId) {
        const key = `${e.to_range}:${unranked ? "1" : "0"}`;
        if (!visited.has(key)) {
          visited.add(key);
          queue.push({ node: e.to_range, sawUnranked: unranked });
        }
      }
    }
    let head = 0;
    let foundCycle = false;
    while (head < queue.length && !foundCycle) {
      const cur = queue[head]!;
      head += 1;
      const edges = outgoing.get(cur.node) ?? [];
      for (let i = 0; i < edges.length; i++) {
        const e = edges[i]!;
        const nextUnranked = cur.sawUnranked || !hasRank(e);
        if (e.to_range === startId) {
          if (nextUnranked) {
            violations.push({
              code: "unranked-call-cycle",
              range_id: startId,
              message: `call/tail-call cycle involving '${startId}' contains unranked edge '${e.from_range} -> ${e.to_range}'`,
            });
            foundCycle = true;
            break;
          }
          continue;
        }
        const key = `${e.to_range}:${nextUnranked ? "1" : "0"}`;
        if (!visited.has(key)) {
          visited.add(key);
          queue.push({ node: e.to_range, sawUnranked: nextUnranked });
        }
      }
    }
  }

  const perRangeAxes = new Map<string, Set<LinkingAxis>>();
  for (const [id, r] of byId.entries()) {
    const waived = new Set<LinkingAxis>();
    for (let i = 0; i < r.waived_axes.length; i++) {
      const ax = r.waived_axes[i]!;
      if (!VALID_LINKING_AXES.has(ax)) {
        violations.push({
          code: "unknown-axis",
          range_id: id,
          message: `unknown waived axis '${String(ax)}' on range '${id}'`,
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
          range_id: id,
          message: `unknown proved axis '${String(ax)}' on range '${id}'`,
        });
        continue;
      }
      if (r.verified && !waived.has(ax)) local.add(ax);
    }
    applyCrossAxisCaps(local);
    perRangeAxes.set(id, local);
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const [id, edges] of outgoing.entries()) {
      const callerSet = perRangeAxes.get(id)!;
      const beforeSize = callerSet.size;
      for (let i = 0; i < edges.length; i++) {
        const calleeSet = perRangeAxes.get(edges[i]!.to_range);
        if (calleeSet === undefined) continue;
        for (let a = 0; a < ALL_LINKING_AXES.length; a++) {
          const ax = ALL_LINKING_AXES[a]!;
          if (callerSet.has(ax) && !calleeSet.has(ax)) {
            callerSet.delete(ax);
          }
        }
      }
      applyCrossAxisCaps(callerSet);
      if (callerSet.size !== beforeSize) {
        changed = true;
      }
    }
  }

  const perRangeRecord: Record<string, readonly LinkingAxis[]> = {};
  for (const [id, set] of perRangeAxes.entries()) {
    const axes: LinkingAxis[] = [];
    for (let a = 0; a < ALL_LINKING_AXES.length; a++) {
      const ax = ALL_LINKING_AXES[a]!;
      if (set.has(ax)) axes.push(ax);
    }
    perRangeRecord[id] = axes;
  }

  const ok = violations.length === 0;
  const entryAxes = new Set<LinkingAxis>();
  if (ok && resolvedEntries.length > 0) {
    const firstSet = perRangeAxes.get(resolvedEntries[0]!.range_id)!;
    for (const ax of firstSet) {
      let inAll = true;
      for (let i = 1; i < resolvedEntries.length; i++) {
        const s = perRangeAxes.get(resolvedEntries[i]!.range_id)!;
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
  };
}
