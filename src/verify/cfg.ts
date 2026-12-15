/**
 * The control-flow graph, its dominators, and its natural loops.
 *
 * Nothing here trusts instruction order: an edge exists only where the decoder says
 * control can go, every node must be reachable from the entry, the graph must be
 * reducible after its back edges are removed, and each loop header has exactly one
 * back edge. A graph that fails any of those is refused rather than approximated.
 */
import type { DecodedInsn } from "./decode-x64.ts";

export type Violation = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  violatedInvariant: string;
  message: string;
};

export type NaturalLoop = { header: number; back: number; body: number[] };

export type Cfg = {
  n: number;
  succ: number[][];
  pred: number[][];
  dom: number[][];
  loops: NaturalLoop[];
};

export type CfgResult = { ok: true; cfg: Cfg } | { ok: false; violation: Violation };

function bad(code: string, insn: DecodedInsn | null, invariant: string, message: string): Violation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

function reachableFrom(succ: readonly number[][], start: number, skipEdgeTo: number, blocked: number): boolean[] {
  const seen: boolean[] = [];
  for (let i = 0; i < succ.length; i++) {
    seen.push(false);
  }
  const stack: number[] = [start];
  while (stack.length > 0) {
    const node = stack.pop() as number;
    if (node === blocked || seen[node] === true) {
      continue;
    }
    seen[node] = true;
    for (const next of succ[node] as number[]) {
      if (node === start && next === skipEdgeTo) {
        continue;
      }
      stack.push(next);
    }
  }
  return seen;
}

/** Kahn's algorithm: true when the graph left after removing the given edges is acyclic. */
function acyclicWithout(succ: readonly number[][], removedFrom: readonly number[], removedTo: readonly number[]): boolean {
  const n = succ.length;
  const indeg: number[] = [];
  for (let i = 0; i < n; i++) {
    indeg.push(0);
  }
  for (let from = 0; from < n; from++) {
    for (const to of succ[from] as number[]) {
      let removed = false;
      for (let k = 0; k < removedFrom.length; k++) {
        if (removedFrom[k] === from && removedTo[k] === to) {
          removed = true;
        }
      }
      if (!removed) {
        indeg[to] = (indeg[to] as number) + 1;
      }
    }
  }
  const queue: number[] = [];
  for (let i = 0; i < n; i++) {
    if ((indeg[i] as number) === 0) {
      queue.push(i);
    }
  }
  let visited = 0;
  while (queue.length > 0) {
    const node = queue.pop() as number;
    visited += 1;
    for (const to of succ[node] as number[]) {
      let removed = false;
      for (let k = 0; k < removedFrom.length; k++) {
        if (removedFrom[k] === node && removedTo[k] === to) {
          removed = true;
        }
      }
      if (removed) {
        continue;
      }
      indeg[to] = (indeg[to] as number) - 1;
      if ((indeg[to] as number) === 0) {
        queue.push(to);
      }
    }
  }
  return visited === n;
}

export function buildCfg(insns: readonly DecodedInsn[], indexOf: Map<number, number>, byteLength: number): CfgResult {
  const n = insns.length;
  const succ: number[][] = [];
  const pred: number[][] = [];
  for (let i = 0; i < n; i++) {
    succ.push([]);
    pred.push([]);
  }

  const addEdge = (from: number, to: number): void => {
    const list = succ[from] as number[];
    if (list.indexOf(to) < 0) {
      list.push(to);
      (pred[to] as number[]).push(from);
    }
  };

  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.branchTarget !== null && insn.branchKind !== "call") {
      const target = insn.branchTarget;
      if (target < 0 || target >= byteLength) {
        return {
          ok: false,
          violation: bad(
            "edge-out-of-range",
            insn,
            "branch target inside the leaf",
            "branch target " + String(target) + " is outside the leaf's " + String(byteLength) + " bytes",
          ),
        };
      }
      const targetIndex = indexOf.get(target);
      if (targetIndex === undefined) {
        return {
          ok: false,
          violation: bad(
            "entry-into-interior",
            insn,
            "branch target on an instruction boundary",
            "branch target " + String(target) + " is not an instruction start",
          ),
        };
      }
      addEdge(i, targetIndex);
    }
    if (!insn.terminates) {
      if (i + 1 >= n) {
        return {
          ok: false,
          violation: bad(
            "edge-into-trap",
            insn,
            "control flow",
            "the leaf falls through its last instruction into trap padding",
          ),
        };
      }
      addEdge(i, i + 1);
    }
  }

  const reached: boolean[] = [];
  for (let i = 0; i < n; i++) {
    reached.push(false);
  }
  const stack: number[] = [0];
  while (stack.length > 0) {
    const node = stack.pop() as number;
    if (reached[node] === true) {
      continue;
    }
    reached[node] = true;
    for (const next of succ[node] as number[]) {
      stack.push(next);
    }
  }
  for (let i = 0; i < n; i++) {
    if (reached[i] !== true) {
      return {
        ok: false,
        violation: bad(
          "unreachable-instruction",
          insns[i] as DecodedInsn,
          "reachability",
          "this instruction cannot be reached from the entry, so its access is neither verified nor needed",
        ),
      };
    }
  }

  // Dominators: the standard fixed point over reachable nodes.
  const dom: number[][] = [];
  for (let i = 0; i < n; i++) {
    dom.push([]);
    if (i === 0) {
      dom[i] = [0];
    } else {
      for (let j = 0; j < n; j++) {
        (dom[i] as number[]).push(j);
      }
    }
  }
  let changed = true;
  let rounds = 0;
  while (changed && rounds < n * n + 8) {
    changed = false;
    rounds += 1;
    for (let i = 1; i < n; i++) {
      let next: number[] | null = null;
      for (const p of pred[i] as number[]) {
        if (next === null) {
          next = (dom[p] as number[]).slice();
        } else {
          const keep: number[] = [];
          for (const candidate of next) {
            if ((dom[p] as number[]).indexOf(candidate) >= 0) {
              keep.push(candidate);
            }
          }
          next = keep;
        }
      }
      if (next === null) {
        next = [];
      }
      if (next.indexOf(i) < 0) {
        next.push(i);
      }
      const current = dom[i] as number[];
      let same = current.length === next.length;
      if (same) {
        for (const value of next) {
          if (current.indexOf(value) < 0) {
            same = false;
          }
        }
      }
      if (!same) {
        dom[i] = next;
        changed = true;
      }
    }
  }

  // Back edges, reducibility, and natural loops.
  const backFrom: number[] = [];
  const backTo: number[] = [];
  for (let b = 0; b < n; b++) {
    for (const h of succ[b] as number[]) {
      if (h <= b && (dom[b] as number[]).indexOf(h) >= 0) {
        backFrom.push(b);
        backTo.push(h);
      }
    }
  }

  if (!acyclicWithout(succ, backFrom, backTo)) {
    return {
      ok: false,
      violation: bad(
        "non-monotone-back-edge",
        insns[0] as DecodedInsn,
        "reducible CFG",
        "the control-flow graph is irreducible: a cycle survives after its back edges are removed",
      ),
    };
  }

  const headerSeen = new Set<number>();
  const loops: NaturalLoop[] = [];
  for (let k = 0; k < backFrom.length; k++) {
    const b = backFrom[k] as number;
    const h = backTo[k] as number;
    if (headerSeen.has(h)) {
      return {
        ok: false,
        violation: bad(
          "non-monotone-back-edge",
          insns[b] as DecodedInsn,
          "single back edge per loop header",
          "two different edges form a back edge to the same header",
        ),
      };
    }
    headerSeen.add(h);
    const inBody: boolean[] = [];
    for (let i = 0; i < n; i++) {
      inBody.push(false);
    }
    const work: number[] = [b];
    inBody[b] = true;
    while (work.length > 0) {
      const node = work.pop() as number;
      if (node === h) {
        continue;
      }
      for (const p of pred[node] as number[]) {
        if (inBody[p] === false) {
          inBody[p] = true;
          work.push(p);
        }
      }
    }
    const body: number[] = [h];
    for (let i = 0; i < n; i++) {
      if (i !== h && inBody[i] === true) {
        body.push(i);
      }
    }
    loops.push({ header: h, back: b, body });
  }
  loops.sort((x, y) => x.body.length - y.body.length);

  return { ok: true, cfg: { n, succ, pred, dom, loops } };
}

/** True when `node` dominates `of`. */
export function dominates(cfg: Cfg, node: number, of: number): boolean {
  return (cfg.dom[of] as number[]).indexOf(node) >= 0;
}

export { reachableFrom };
