/**
 * The control-flow graph, its dominators, and its natural loops.
 *
 * Nothing here trusts instruction order: an edge exists only where the decoder says
 * control can go, every node must be reachable from the entry, the graph must be
 * reducible after its back edges are removed, and every back edge gets a natural loop
 * whose termination the loop certifier proves. A graph that fails any of those is
 * refused rather than approximated.
 *
 * Dominance runs over basic blocks. Instructions are coalesced at every branch target
 * and after every branch, immediate dominators come from Cooper-Harvey-Kennedy over a
 * flat `Int32Array(B)`, and a dominance question is one comparison of two blocks' entry
 * and exit numbers in a walk of the dominator tree. A depth-first order of the flow
 * graph itself would not do that job, because a flow graph may have cross edges, whose
 * heads are not dominated by their DFS ancestors. Every instruction-level view keeps
 * its old meaning: `succ` and `pred` are per instruction, `loops` holds instruction
 * indices, and `dominates(cfg, a, b)` answers for instructions. The old instruction
 * level dominator matrix is gone, because it cost a quadratic number of words to
 * build; `dominators(cfg, a)` returns the same set for one instruction on demand.
 *
 * A header with more than one back edge gets one loop entry per back edge, because
 * termination is certified per back edge: each entry carries that edge's natural loop
 * and the header's full back-edge list in `backs`.
 */
import type { DecodedInsn } from "../arch/insn.ts";

export type CallDiagnostic = {
  callee: {
    id: string;
    version: string;
    range_id: string;
    entry_va: number;
  };
  expected: string;
  observed: string;
  hint: string;
};

export type Violation = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  violatedInvariant: string;
  message: string;
  callDiagnostic?: CallDiagnostic;
};

export const MAX_LOOP_BODY_ENTRIES = 262_144;

export type NaturalLoop = {
  header: number;
  back: number;
  body: number[];
  /** Every back edge into this loop's header, ascending. `back` is the last one. */
  backs: number[];
};

/** Basic blocks and their dominance intervals, over instruction and block indices. */
export type Blocks = {
  count: number;
  /** Block index of each instruction. */
  of: Int32Array;
  /** First instruction of each block. */
  start: Int32Array;
  /** Last instruction of each block. */
  end: Int32Array;
  /** Immediate dominator of each block, from Cooper-Harvey-Kennedy. */
  idom: Int32Array;
  /** Entry number in a walk of the dominator tree, the left end of a block's interval. */
  enter: Int32Array;
  /** Exit number in the same walk, the right end of a block's interval. */
  exit: Int32Array;
};

export type Cfg = {
  n: number;
  succ: number[][];
  pred: number[][];
  loops: NaturalLoop[];
  /** Instruction indices in reverse postorder of the flow graph: entry first. */
  rpo: number[];
  blocks: Blocks;
  /**
   * Optional per-instruction mask (`1` = unreachable pure `nop` alignment padding allowed under
   * foreign ABI verification). Absent whenever all instructions are reachable.
   */
  unreachablePadding?: Uint8Array;
};

export function isPureNopPadding(insn: DecodedInsn): boolean {
  return (
    insn.opClass === "nop" &&
    insn.opName === "nop" &&
    insn.memAccess.length === 0 &&
    insn.writesRegs.length === 0 &&
    insn.branchTarget === null &&
    !insn.terminates
  );
}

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

/** True when the block `header` dominates the block `of`, by their dominator-tree intervals. */
function blockDominates(enter: Int32Array, exit: Int32Array, header: number, of: number): boolean {
  return (enter[header] as number) <= (enter[of] as number) && (exit[header] as number) >= (exit[of] as number);
}

/**
 * The immediate dominator of two blocks, both already dominated by the entry, by
 * walking up their dominator chains until they meet.
 */
function intersect(post: Int32Array, idom: Int32Array, left: number, right: number): number {
  let a = left;
  let b = right;
  while (a !== b) {
    while ((post[a] as number) < (post[b] as number)) {
      a = idom[a] as number;
    }
    while ((post[b] as number) < (post[a] as number)) {
      b = idom[b] as number;
    }
  }
  return a;
}

export function buildCfg(
  insns: readonly DecodedInsn[],
  indexOf: Map<number, number>,
  byteLength: number,
  tailCallOffsets: ReadonlySet<number> | null = null,
  jumpTargets: ReadonlyMap<number, readonly number[]> | null = null,
  terminatingSyscallOffsets: ReadonlySet<number> | null = null,
  allowUnreachableNopPadding = false,
  allowCrossSpanExit = false,
  noreturnCallOffsets: ReadonlySet<number> | null = null,
): CfgResult {
  const n = insns.length;
  if (n === 0) {
    return {
      ok: true,
      cfg: {
        n: 0,
        succ: [],
        pred: [],
        loops: [],
        rpo: [],
        blocks: {
          count: 0,
          of: new Int32Array(0),
          start: new Int32Array(0),
          end: new Int32Array(0),
          idom: new Int32Array(0),
          enter: new Int32Array(0),
          exit: new Int32Array(0),
        },
      },
    };
  }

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

  let lastFallsThrough = false;
  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    const isTailCall =
      tailCallOffsets !== null && insn.opClass === "jmp" && tailCallOffsets.has(insn.offset);
    if (insn.branchTarget !== null && insn.branchKind !== "call" && !isTailCall) {
      const target = insn.branchTarget;
      if (target < 0 || target >= byteLength) {
        if (allowCrossSpanExit) {
          // Cross-span branch target is checked by the whole-image ELF verifier.
        } else {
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
      } else {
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
    }
    if (insn.opClass === "jmp_indirect") {
      const targets = jumpTargets === null ? undefined : jumpTargets.get(i);
      if (targets === undefined || targets.length === 0) {
        return {
          ok: false,
          violation: bad(
            "unproven-indirect-jump",
            insn,
            "indirect jump",
            "indirect jump has no certified jump-table targets",
          ),
        };
      }
      for (let t = 0; t < targets.length; t++) {
        addEdge(i, targets[t] as number);
      }
    }
    const terminates =
      insn.terminates ||
      (terminatingSyscallOffsets !== null &&
        insn.opClass === "syscall" &&
        terminatingSyscallOffsets.has(insn.offset)) ||
      (noreturnCallOffsets !== null &&
        insn.opClass === "call" &&
        noreturnCallOffsets.has(insn.offset));
    if (!terminates) {
      if (i + 1 >= n) {
        if (allowCrossSpanExit) {
          continue;
        }
        if (allowUnreachableNopPadding && isPureNopPadding(insn)) {
          lastFallsThrough = true;
          continue;
        }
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
  if (lastFallsThrough && reached[n - 1] === true) {
    return {
      ok: false,
      violation: bad(
        "edge-into-trap",
        insns[n - 1] as DecodedInsn,
        "control flow",
        "the leaf falls through its last instruction into trap padding",
      ),
    };
  }
  let unreachablePadding: Uint8Array | undefined = undefined;
  for (let i = 0; i < n; i++) {
    if (reached[i] !== true) {
      const insn = insns[i] as DecodedInsn;
      if (allowUnreachableNopPadding && isPureNopPadding(insn)) {
        if (unreachablePadding === undefined) {
          unreachablePadding = new Uint8Array(n);
        }
        unreachablePadding[i] = 1;
        // Disconnect outgoing edges from unreachable alignment padding so it never acts as a
        // predecessor to any reachable basic block or enters flow/dominator passes.
        const outList = succ[i] as number[];
        for (let k = 0; k < outList.length; k++) {
          const to = outList[k] as number;
          const pList = pred[to] as number[];
          const idx = pList.indexOf(i);
          if (idx >= 0) pList.splice(idx, 1);
        }
        succ[i] = [];
        continue;
      }
      return {
        ok: false,
        violation: bad(
          "unreachable-instruction",
          insn,
          "reachability",
          "this instruction cannot be reached from the entry, so its access is neither verified nor needed",
        ),
      };
    }
  }

  // Basic blocks: a block starts at the entry, at every branch target, and after every
  // branch. Only the last instruction of a block can have an edge out of it, so the
  // graph over blocks carries every edge the instruction graph has.
  const leader: boolean[] = [];
  for (let i = 0; i < n; i++) {
    leader.push(i === 0);
  }
  const blockOfList: number[] = [];
  const startList: number[] = [];
  const endList: number[] = [];
  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    const isTailCall =
      tailCallOffsets !== null && insn.opClass === "jmp" && tailCallOffsets.has(insn.offset);
    const branches = insn.branchTarget !== null && insn.branchKind !== "call" && !isTailCall;
    if (branches && insn.branchTarget !== null) {
      const targetIndex = indexOf.get(insn.branchTarget);
      if (targetIndex !== undefined) {
        leader[targetIndex] = true;
      }
    }
    if (insn.opClass === "jmp_indirect" && jumpTargets !== null) {
      const targets = jumpTargets.get(i);
      if (targets !== undefined) {
        for (let t = 0; t < targets.length; t++) {
          leader[targets[t] as number] = true;
        }
      }
    }
    const terminates =
      insn.terminates ||
      (terminatingSyscallOffsets !== null &&
        insn.opClass === "syscall" &&
        terminatingSyscallOffsets.has(insn.offset)) ||
      (noreturnCallOffsets !== null &&
        insn.opClass === "call" &&
        noreturnCallOffsets.has(insn.offset));
    if ((branches || terminates) && i + 1 < n) {
      leader[i + 1] = true;
    }
  }
  let current = -1;
  for (let i = 0; i < n; i++) {
    if (leader[i] === true) {
      current += 1;
      startList.push(i);
      if (current > 0) {
        endList.push(i - 1);
      }
    }
    blockOfList.push(current);
  }
  endList.push(n - 1);
  const blockCount = startList.length;

  const blockSucc: number[][] = [];
  const blockPred: number[][] = [];
  for (let b = 0; b < blockCount; b++) {
    blockSucc.push([]);
    blockPred.push([]);
  }
  for (let b = 0; b < blockCount; b++) {
    const last = endList[b] as number;
    for (const next of succ[last] as number[]) {
      const to = blockOfList[next] as number;
      if ((blockSucc[b] as number[]).indexOf(to) < 0) {
        (blockSucc[b] as number[]).push(to);
        (blockPred[to] as number[]).push(b);
      }
    }
  }

  // One depth-first walk from the entry: preorder numbers count up on the way in,
  // postorder numbers keep counting on the way out, and the blocks leave in postorder.
  // These order numbers belong to the flow graph, so they order the dominator search
  // and the reverse postorder, and they say nothing about dominance on their own: a
  // flow graph may have cross edges, whose heads are not dominated by their DFS
  // ancestors. Dominance itself is read off the dominator tree below.
  const pre = new Int32Array(blockCount);
  const post = new Int32Array(blockCount);
  for (let b = 0; b < blockCount; b++) {
    pre[b] = -1;
    post[b] = -1;
  }
  const order: number[] = [];
  const nodeStack: number[] = [0];
  const nextStack: number[] = [0];
  pre[0] = 0;
  let clock = 1;
  while (nodeStack.length > 0) {
    const top = nodeStack.length - 1;
    const node = nodeStack[top] as number;
    const nextSlot = nextStack[top] as number;
    const edges = blockSucc[node] as number[];
    if (nextSlot < edges.length) {
      nextStack[top] = nextSlot + 1;
      const child = edges[nextSlot] as number;
      if ((pre[child] as number) < 0) {
        pre[child] = clock;
        clock += 1;
        nodeStack.push(child);
        nextStack.push(0);
      }
    } else {
      post[node] = clock;
      clock += 1;
      order.push(node);
      nodeStack.pop();
      nextStack.pop();
    }
  }

  // Reverse postorder: the entry first, then each block once its dominators are done.
  const blockRpo: number[] = [];
  for (let k = order.length - 1; k >= 0; k--) {
    blockRpo.push(order[k] as number);
  }
  const isBlockPaddingOnly = (b: number): boolean => {
    if (unreachablePadding === undefined) return false;
    const s = startList[b] as number;
    const e = endList[b] as number;
    for (let idx = s; idx <= e; idx++) {
      if (unreachablePadding[idx] !== 1) return false;
    }
    return true;
  };
  if (blockRpo.length !== blockCount) {
    for (let b = 0; b < blockCount; b++) {
      if ((pre[b] as number) < 0 && !isBlockPaddingOnly(b)) {
        return {
          ok: false,
          violation: bad(
            "unreachable-instruction",
            insns[startList[b] as number] as DecodedInsn,
            "reachability",
            "this block cannot be reached from the entry, so its access is neither verified nor needed",
          ),
        };
      }
    }
  }

  // Cooper-Harvey-Kennedy immediate dominators, in reverse postorder, over blocks.
  const idom = new Int32Array(blockCount);
  for (let b = 0; b < blockCount; b++) {
    idom[b] = -1;
  }
  idom[0] = 0;
  let changed = true;
  let rounds = 0;
  const roundLimit = blockCount * blockCount + 8;
  while (changed && rounds < roundLimit) {
    changed = false;
    rounds += 1;
    for (let k = 1; k < blockRpo.length; k++) {
      const b = blockRpo[k] as number;
      let next = -1;
      for (const p of blockPred[b] as number[]) {
        if ((idom[p] as number) < 0) {
          continue;
        }
        next = next < 0 ? p : intersect(post, idom, p, next);
      }
      if (next >= 0 && (idom[b] as number) !== next) {
        idom[b] = next;
        changed = true;
      }
    }
  }
  for (let b = 0; b < blockCount; b++) {
    if ((idom[b] as number) < 0 && !isBlockPaddingOnly(b)) {
      return {
        ok: false,
        violation: bad(
          "unreachable-instruction",
          insns[startList[b] as number] as DecodedInsn,
          "reachability",
          "this block cannot be reached from the entry, so its access is neither verified nor needed",
        ),
      };
    }
  }

  // The dominator tree, walked once: a block dominates exactly the blocks in its
  // subtree, so an interval comparison answers the question in constant time.
  const domChildren: number[][] = [];
  for (let b = 0; b < blockCount; b++) {
    domChildren.push([]);
  }
  for (let b = 1; b < blockCount; b++) {
    const parent = idom[b] as number;
    if (parent >= 0) {
      (domChildren[parent] as number[]).push(b);
    }
  }
  const enter = new Int32Array(blockCount);
  const exit = new Int32Array(blockCount);
  for (let b = 0; b < blockCount; b++) {
    enter[b] = -1;
    exit[b] = -1;
  }
  const treeNodes: number[] = [0];
  const treeNext: number[] = [0];
  enter[0] = 0;
  let tour = 1;
  while (treeNodes.length > 0) {
    const top = treeNodes.length - 1;
    const node = treeNodes[top] as number;
    const nextSlot = treeNext[top] as number;
    const kids = domChildren[node] as number[];
    if (nextSlot < kids.length) {
      treeNext[top] = nextSlot + 1;
      const child = kids[nextSlot] as number;
      enter[child] = tour;
      tour += 1;
      treeNodes.push(child);
      treeNext.push(0);
    } else {
      exit[node] = tour;
      tour += 1;
      treeNodes.pop();
      treeNext.pop();
    }
  }

  // Back edges: an edge whose head dominates its tail. Every loop header may have more
  // than one, and each one is certified on its own.
  const backFrom: number[] = [];
  const backTo: number[] = [];
  for (let b = 0; b < blockCount; b++) {
    for (const h of blockSucc[b] as number[]) {
      if (blockDominates(enter, exit, h, b)) {
        backFrom.push(b);
        backTo.push(h);
      }
    }
  }

  // Reducibility: with the back edges cut, every block must still be reachable in
  // topological order. A cycle that survives is irreducible, and is refused.
  const cut: Set<number> = new Set<number>();
  for (let k = 0; k < backFrom.length; k++) {
    cut.add((backFrom[k] as number) * blockCount + (backTo[k] as number));
  }
  const indeg: number[] = [];
  for (let b = 0; b < blockCount; b++) {
    indeg.push(0);
  }
  for (let b = 0; b < blockCount; b++) {
    for (const to of blockSucc[b] as number[]) {
      if (!cut.has(b * blockCount + to)) {
        indeg[to] = (indeg[to] as number) + 1;
      }
    }
  }
  const queue: number[] = [];
  for (let b = 0; b < blockCount; b++) {
    if ((indeg[b] as number) === 0) {
      queue.push(b);
    }
  }
  let sorted = 0;
  while (queue.length > 0) {
    const node = queue.pop() as number;
    sorted += 1;
    for (const to of blockSucc[node] as number[]) {
      if (cut.has(node * blockCount + to)) {
        continue;
      }
      indeg[to] = (indeg[to] as number) - 1;
      if ((indeg[to] as number) === 0) {
        queue.push(to);
      }
    }
  }
  if (sorted !== blockCount) {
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

  // Group back edges by header block so each unique header shares one `backs` list and one
  // natural-loop `body` array instead of copying both per back edge, and cap total unique
  // loop-body storage across all headers.
  const headerOrder: number[] = [];
  const headerBackBlocks: Map<number, number[]> = new Map<number, number[]>();
  const headerBacks: Map<number, number[]> = new Map<number, number[]>();
  for (let k = 0; k < backFrom.length; k++) {
    const fromBlock = backFrom[k] as number;
    const headerBlock = backTo[k] as number;
    const back = endList[fromBlock] as number;
    const blocks = headerBackBlocks.get(headerBlock);
    if (blocks === undefined) {
      headerOrder.push(headerBlock);
      headerBackBlocks.set(headerBlock, [fromBlock]);
      headerBacks.set(headerBlock, [back]);
    } else {
      blocks.push(fromBlock);
      (headerBacks.get(headerBlock) as number[]).push(back);
    }
  }

  const loops: NaturalLoop[] = [];
  const inBodyBlock = new Int32Array(blockCount);
  let stamp = 0;
  let totalBodyEntries = 0;
  for (let h = 0; h < headerOrder.length; h++) {
    const headerBlock = headerOrder[h] as number;
    const header = startList[headerBlock] as number;
    const fromBlocks = headerBackBlocks.get(headerBlock) as number[];
    const backs = headerBacks.get(headerBlock) as number[];
    stamp += 1;
    inBodyBlock[headerBlock] = stamp;
    const bodyBlocks: number[] = [headerBlock];
    const work: number[] = [];
    for (let j = 0; j < fromBlocks.length; j++) {
      const fb = fromBlocks[j] as number;
      if ((inBodyBlock[fb] as number) !== stamp) {
        inBodyBlock[fb] = stamp;
        bodyBlocks.push(fb);
        work.push(fb);
      }
    }
    while (work.length > 0) {
      const node = work.pop() as number;
      for (const p of blockPred[node] as number[]) {
        if ((inBodyBlock[p] as number) !== stamp) {
          inBodyBlock[p] = stamp;
          bodyBlocks.push(p);
          work.push(p);
        }
      }
    }

    let bodyCount = 0;
    for (let j = 0; j < bodyBlocks.length; j++) {
      const b = bodyBlocks[j] as number;
      bodyCount += (endList[b] as number) - (startList[b] as number) + 1;
    }
    totalBodyEntries += bodyCount;
    if (totalBodyEntries > MAX_LOOP_BODY_ENTRIES) {
      return {
        ok: false,
        violation: bad(
          "non-monotone-back-edge",
          insns[header] as DecodedInsn,
          "loop body storage",
          "loop body storage exceeds the " + String(MAX_LOOP_BODY_ENTRIES) + "-entry budget",
        ),
      };
    }

    bodyBlocks.sort((x, y) => x - y);
    const body: number[] = [header];
    for (let j = 0; j < bodyBlocks.length; j++) {
      const b = bodyBlocks[j] as number;
      const firstInsn = startList[b] as number;
      const lastInsn = endList[b] as number;
      for (let i = firstInsn; i <= lastInsn; i++) {
        if (i !== header) {
          body.push(i);
        }
      }
    }

    for (let j = 0; j < backs.length; j++) {
      loops.push({ header, back: backs[j] as number, body, backs });
    }
  }
  loops.sort((x, y) => x.body.length - y.body.length);

  const rpo: number[] = [];
  for (let k = 0; k < blockRpo.length; k++) {
    const b = blockRpo[k] as number;
    for (let i = startList[b] as number; i <= (endList[b] as number); i++) {
      rpo.push(i);
    }
  }

  const of = new Int32Array(n);
  const start = new Int32Array(blockCount);
  const end = new Int32Array(blockCount);
  for (let i = 0; i < n; i++) {
    of[i] = blockOfList[i] as number;
  }
  for (let b = 0; b < blockCount; b++) {
    start[b] = startList[b] as number;
    end[b] = endList[b] as number;
  }

  return {
    ok: true,
    cfg: {
      n,
      succ,
      pred,
      loops,
      rpo,
      blocks: { count: blockCount, of, start, end, idom, enter, exit },
      ...(unreachablePadding !== undefined ? { unreachablePadding } : {}),
    },
  };
}

/**
 * True when `node` dominates `of`. Two instructions in one block dominate each other
 * only in order, because every path through the block runs its instructions in order;
 * across blocks the answer is whether the first block dominates the second. A graph
 * without the block structure answers false everywhere, so a caller that cannot get a
 * dominance proof refuses instead of accepting.
 */
export function dominates(cfg: Cfg, node: number, of: number): boolean {
  const blocks = cfg.blocks;
  if (blocks === undefined || blocks === null) {
    return false;
  }
  if (node < 0 || node >= cfg.n || of < 0 || of >= cfg.n) {
    return false;
  }
  const from = blocks.of[node] as number;
  const to = blocks.of[of] as number;
  if (from === to) {
    return node <= of;
  }
  return blockDominates(blocks.enter, blocks.exit, from, to);
}

/**
 * The instructions that dominate `of`, itself included, the set the old `dom` matrix
 * held per row. Built from the block chain of immediate dominators when asked for.
 */
export function dominators(cfg: Cfg, of: number): number[] {
  const blocks = cfg.blocks;
  if (blocks === undefined || blocks === null || of < 0 || of >= cfg.n) {
    return [];
  }
  const chain: number[] = [];
  let block = blocks.of[of] as number;
  while (true) {
    chain.push(block);
    if (block === 0) {
      break;
    }
    block = blocks.idom[block] as number;
  }
  const out: number[] = [];
  for (let k = chain.length - 1; k >= 0; k--) {
    const node = chain[k] as number;
    const first = blocks.start[node] as number;
    const last = k === 0 ? of : (blocks.end[node] as number);
    for (let i = first; i <= last; i++) {
      out.push(i);
    }
  }
  return out;
}

export { reachableFrom };
