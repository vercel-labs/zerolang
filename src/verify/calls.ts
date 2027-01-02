/**
 * Direct-call (`call rel32`) target resolution, inter-range call-graph acyclicity,
 * and O(1) call-site contract verification.
 *
 * A model-authored range calls a pinned catalog routine (or verified helper range) by
 * direct relative displacement (`E8 rel32`). The verifier resolves the target VA against
 * the profile's call-target table, proves the inter-range call graph is a DAG (no
 * direct or mutual recursion), checks every precondition in `contract.json` against the
 * caller's abstract `FlowState`, and applies the callee's postcondition without
 * re-analyzing the callee's body.
 */
import {
  asArr,
  asObj,
  asSafeInt,
  asString,
  objGet,
  type JsonValue,
} from "../catalog/json.ts";
import { clampAlign, defaultEntryStackResidue, effectiveMemAlign, MAX_ALIGN, stackAccessAlign } from "./align.ts";
import {
  formKeysFreeOfDeniedForms,
  profileAdmitsCallee,
  profileAllowsVector,
} from "./isa-policy.ts";
import {
  findShadowedParamRegister,
  parseContractStackParamOffset,
  validateContract,
  type ContractParam,
  type IntLimit,
  type RoutineContract,
  type SpanExpr,
} from "../catalog/schema.ts";
import type { CallDiagnostic, Violation } from "./cfg.ts";
import {
  checkTailCallContractCompat,
  intParamClampedMax,
  linearSpan,
  signedWidthMax,
  signedWidthMin,
} from "./contract-check.ts";
import type { JumpTableContext } from "./jump-tables.ts";
import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import {
  LOCAL_STACK_REGION,
  MAX_TRACKED,
  activeFrameOffset,
  activeFrameSlots,
  addRegBound,
  clearRegRelationsFor,
  copyState,
  findOverlappingSavedRegSlot,
  flagsMention,
  frameAccessRange,
  intVal,
  invalidateLocalStackAliasesBelowRsp,
  invalidateOverlappingSpillSlots,
  isInLiveStackFrame,
  isInt,
  isPtr,
  isSInt,
  isSyntheticRoRegionId,
  localStackDepthRange,
  markSimdRegDirty,
  markWritten,
  normalizeState,
  provePtrSubSliceInRegion,
  ptrAbsAlign,
  ptrBases,
  ptrIsNonEscaping,
  ptrMayReferenceLocalStack,
  ptrOffAlign,
  ptrVal,
  readFrameSpillInterval,
  regIsNonEscaping,
  regionBaseAlign,
  regionLength,
  regionLogicalId,
  regionWritable,
  setRegNonEscaping,
  slotIsNonEscaping,
  stackIntervalsOverlap,
  topVal,
  type FlagFact,
  type FlowState,
  type FrameSlot,
  type RegVal,
  type RegionState,
  type StackByteInterval,
} from "./domain.ts";
import { ARM64_CALLEE_SAVED_SIMD, arm64ProfileById } from "./isa-arm64.ts";
import { REG64, profileById, type LeafProfile } from "./isa-profile.ts";
import { recursiveCycleParticipants } from "./recursion.ts";

export type CallTarget = {
  rangeId: string;
  entryVa: number;
  allowedOffsets: readonly number[];
  contract: RoutineContract;
  callees: readonly string[];
  /**
   * Optional sorted unique form keys independently extracted from this callee's verified
   * machine code. Used by restricted kernel profiles (`zerolang-kernel-avx512-v1`/`v2`)
   * to admit callees whose declared profile could contain denied forms only when every
   * instruction in the callee and its transitive callees is proved free of denied forms.
   * Absent (`undefined`) fails closed to strict `profileAdmits`.
   */
  verifiedFormKeys?: readonly string[];
};

/**
 * True only when `target` AND every transitive callee reachable via `target.callees` in
 * `callCtx` carries independently verified `verifiedFormKeys` containing zero forms denied
 * by `callerProfileId`. Fails closed (`false`) if any callee lacks `verifiedFormKeys` or
 * cannot be resolved in `callCtx`.
 *
 * Uses iterative graph reachability with a permanent visited set (`O(|V| + |E|)` time and
 * space), avoiding exponential re-traversal of shared DAG subgraphs.
 */
export function targetFreeOfDeniedForms(
  callerProfileId: string,
  target: CallTarget,
  callCtx: CallContext | null,
): boolean {
  if (target.verifiedFormKeys === undefined) return false;
  if (!formKeysFreeOfDeniedForms(callerProfileId, target.verifiedFormKeys)) return false;
  if (target.callees.length === 0) return true;
  if (callCtx === null) return false;

  const byId = new Map<string, CallTarget>();
  for (let i = 0; i < callCtx.targets.length; i++) {
    const t = callCtx.targets[i]!;
    byId.set(t.rangeId, t);
  }
  byId.set(target.rangeId, target);

  const visited = new Set<string>();
  visited.add(target.rangeId);
  const worklist: CallTarget[] = [target];
  while (worklist.length > 0) {
    const node = worklist.pop()!;
    for (let i = 0; i < node.callees.length; i++) {
      const childId = node.callees[i]!;
      if (visited.has(childId)) continue;
      const child = byId.get(childId);
      if (child === undefined) return false;
      if (child.verifiedFormKeys === undefined) return false;
      if (!formKeysFreeOfDeniedForms(callerProfileId, child.verifiedFormKeys)) return false;
      visited.add(childId);
      worklist.push(child);
    }
  }
  return true;
}

/**
 * Worst-case cumulative stack bytes required by `target` across its declared `abi.stack_bytes`
 * and any transitive callees listed in `target.callees` within `callCtx`.
 *
 * Uses memoized iterative 3-color post-order DP over the call graph (`O(|V| + |E|)` time and
 * space, no re-traversal of shared DAG subgraphs, cycle-safe for verified bounded-recursion
 * targets; unverified cycles are rejected up front by `checkCallGraphAcyclic`).
 */
export function cumulativeCalleeStackBytes(
  target: CallTarget,
  callCtx: CallContext | null,
  memo?: Map<string, number>,
): number {
  const own = target.contract.abi.stack_bytes;
  if (callCtx === null || target.callees.length === 0) return own;
  if (memo !== undefined) {
    const hit = memo.get(target.rangeId);
    if (hit !== undefined) return hit;
  }

  const byId = new Map<string, CallTarget>();
  for (let i = 0; i < callCtx.targets.length; i++) {
    const t = callCtx.targets[i]!;
    byId.set(t.rangeId, t);
  }
  byId.set(target.rangeId, target);

  const dp = memo ?? new Map<string, number>();
  // 0 (absent): unvisited; 1: on active DFS stack (cycle back-edge); 2: finished & memoized in `dp`.
  const color = new Map<string, number>();
  type DpFrame = { readonly node: CallTarget; nextIdx: number; worst: number };
  const stack: DpFrame[] = [{ node: target, nextIdx: 0, worst: own }];
  color.set(target.rangeId, 1);

  while (stack.length > 0) {
    const top = stack[stack.length - 1]!;
    const callees = top.node.callees;
    if (top.nextIdx < callees.length) {
      const childId = callees[top.nextIdx]!;
      top.nextIdx += 1;
      const cached = dp.get(childId);
      if (cached !== undefined) {
        if (cached > top.worst) top.worst = cached;
        continue;
      }
      const cState = color.get(childId) ?? 0;
      if (cState === 1) {
        // Cycle back-edge: unverified cycles are rejected up front by `checkCallGraphAcyclic`,
        // and verified bounded-recursion cycles are bounded separately by `verifyBoundedRecursion`.
        const cyc = byId.get(childId);
        if (cyc !== undefined && cyc.contract.abi.stack_bytes > top.worst) {
          top.worst = cyc.contract.abi.stack_bytes;
        }
        continue;
      }
      const child = byId.get(childId);
      if (child === undefined) continue;
      color.set(childId, 1);
      stack.push({ node: child, nextIdx: 0, worst: child.contract.abi.stack_bytes });
      continue;
    }

    stack.pop();
    color.set(top.node.rangeId, 2);
    dp.set(top.node.rangeId, top.worst);
    if (stack.length > 0) {
      const parent = stack[stack.length - 1]!;
      if (top.worst > parent.worst) parent.worst = top.worst;
    }
  }

  return dp.get(target.rangeId) ?? own;
}

/**
 * Alignment slack (in bytes) required to round `callerStackBytes + callReturnPushBytes` up to
 * `calleeStackAlign` when the caller's high-water frame depth exceeds its call-site depth or is
 * not already aligned to `calleeStackAlign`.
 */
export function callStackAlignmentSlack(
  callerStackBytes: number,
  callReturnPushBytes: number,
  calleeStackAlign: number,
): number {
  if (calleeStackAlign <= 8) return 0;
  const rem = (callerStackBytes + callReturnPushBytes) % calleeStackAlign;
  return rem === 0 ? 0 : calleeStackAlign - rem;
}

export type CallContext = {
  callerRangeId: string;
  callerVa: number;
  targets: readonly CallTarget[];
};

export type CallResolveResult =
  | { ok: true; target: CallTarget }
  | { ok: false; violation: Violation };

export type CallTransferResult =
  | { ok: true; state: FlowState; calleeStackBytes: number }
  | { ok: false; violation: Violation };

export type ParseCallContextResult =
  | { ok: true; context: CallContext }
  | { ok: false; message: string };

type SpanBounds = {
  lo: number;
  hi: number;
  maxMinusLen: number | null;
};

/**
 * Finds any live callee-saved register slot overlapping `[lo, hi]`: either an explicit x86-64
 * `savedReg` slot from `push`, or an AArch64 `spill` slot holding `{ tag: "saved" }` from `stp`/`str`.
 */
function findOverlappingSavedSlotInFrame(
  slots: ReadonlyMap<number, FrameSlot>,
  lo: number,
  hi: number,
): { depthHi: number; origReg: number } | null {
  const pushed = findOverlappingSavedRegSlot(slots, lo, hi);
  if (pushed !== null && pushed.slot.kind === "savedReg") {
    return { depthHi: pushed.depthHi, origReg: pushed.slot.origReg };
  }
  for (const [depthHi, slot] of slots.entries()) {
    if (slot.kind !== "spill" || slot.value.tag !== "saved") continue;
    const slotLo = depthHi - (slot.width ?? 8) + 1;
    if (stackIntervalsOverlap(slotLo, depthHi, lo, hi)) {
      return { depthHi, origReg: slot.value.origReg };
    }
  }
  return null;
}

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

function badCall(
  code: string,
  insn: DecodedInsn | null,
  invariant: string,
  message: string,
  target: CallTarget,
  expected: string,
  observed: string,
  hint: string,
): Violation {
  const diag: CallDiagnostic = {
    callee: {
      id: target.contract.id,
      version: target.contract.version,
      range_id: target.rangeId,
      entry_va: target.entryVa,
    },
    expected,
    observed,
    hint,
  };
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message,
    callDiagnostic: diag,
  };
}

function describeRegVal(val: RegVal): string {
  if (isInt(val)) {
    return "int [" + String(val.lo) + ", " + String(val.hi) + "]";
  }
  if (isPtr(val)) {
    const bases = ptrBases(val);
    const regions: string[] = [];
    for (let i = 0; i < bases.length; i++) {
      const logical = regionLogicalId(bases[i] as string);
      if (regions.indexOf(logical) < 0) {
        regions.push(logical);
      }
    }
    const alignStr = val.align !== undefined ? " align=" + String(val.align) : "";
    const nullStr = val.nullable ? " nullable=true" : "";
    return (
      "ptr regions=[" +
      regions.join(",") +
      "] off=[" +
      String(val.offLo) +
      ", " +
      String(val.offHi) +
      "]" +
      alignStr +
      nullStr
    );
  }
  return val.tag + " (unproven)";
}

/** Parses and strictly validates a `--calls` JSON tree into a `CallContext`. */
export function parseCallContext(raw: JsonValue, callerVaOverride: number | null): ParseCallContextResult {
  const root = asObj(raw);
  if (root === null) {
    return { ok: false, message: "call target table must be a JSON object" };
  }
  const rawCallerId = asString(objGet(root, "caller_range_id"));
  const callerRangeId = rawCallerId !== null && rawCallerId.length > 0 ? rawCallerId : "leaf_caller";
  let callerVa = 0;
  if (callerVaOverride !== null) {
    callerVa = callerVaOverride;
  } else {
    const rawVa = objGet(root, "caller_va");
    if (rawVa !== null) {
      const va = asSafeInt(rawVa);
      if (va === null || va < 0) {
        return { ok: false, message: "caller_va must be a non-negative integer" };
      }
      callerVa = va;
    }
  }

  const rawTargets = asArr(objGet(root, "targets"));
  if (rawTargets === null) {
    return { ok: false, message: "targets must be an array" };
  }

  const targets: CallTarget[] = [];
  const seenIds: string[] = [];
  for (let i = 0; i < rawTargets.length; i++) {
    const item = asObj(rawTargets[i] as JsonValue);
    if (item === null) {
      return { ok: false, message: `targets[${String(i)}] must be an object` };
    }
    const rangeId = asString(objGet(item, "range_id"));
    if (rangeId === null || rangeId.length === 0) {
      return { ok: false, message: `targets[${String(i)}].range_id must be a non-empty string` };
    }
    if (seenIds.indexOf(rangeId) >= 0) {
      return { ok: false, message: `duplicate target range_id "${rangeId}"` };
    }
    seenIds.push(rangeId);

    const entryVa = asSafeInt(objGet(item, "entry_va"));
    if (entryVa === null || entryVa < 0) {
      return { ok: false, message: `targets[${String(i)}].entry_va must be a non-negative integer` };
    }

    const rawContract = objGet(item, "contract");
    if (rawContract === null) {
      return { ok: false, message: `targets[${String(i)}].contract is required` };
    }
    const contractRes = validateContract(rawContract);
    if (contractRes.ok === false) {
      const first = contractRes.errors[0];
      const detail = first === undefined ? "invalid contract" : `${first.path}: ${first.message}`;
      return { ok: false, message: `targets[${String(i)}].contract invalid (${detail})` };
    }
    const contract = contractRes.value;

    let allowedOffsets: number[] = contract.allowed_entry_offsets.slice();
    const rawAllowed = objGet(item, "allowed_offsets");
    if (rawAllowed !== null) {
      const arr = asArr(rawAllowed);
      if (arr === null || arr.length === 0) {
        return { ok: false, message: `targets[${String(i)}].allowed_offsets must be a non-empty array` };
      }
      allowedOffsets = [];
      for (let j = 0; j < arr.length; j++) {
        const off = asSafeInt(arr[j] as JsonValue);
        if (off === null || off < 0 || off >= contract.code_bytes) {
          return { ok: false, message: `targets[${String(i)}].allowed_offsets contains out-of-range offset` };
        }
        if (contract.allowed_entry_offsets.indexOf(off) < 0) {
          return {
            ok: false,
            message: `targets[${String(i)}].allowed_offsets contains offset +${String(off)} excluded by contract.allowed_entry_offsets`,
          };
        }
        if (allowedOffsets.indexOf(off) >= 0) {
          return {
            ok: false,
            message: `targets[${String(i)}].allowed_offsets contains duplicate offset +${String(off)}`,
          };
        }
        allowedOffsets.push(off);
      }
    }

    const callees: string[] = [];
    const rawCallees = objGet(item, "callees");
    if (rawCallees !== null) {
      const arr = asArr(rawCallees);
      if (arr === null) {
        return { ok: false, message: `targets[${String(i)}].callees must be an array of range ids` };
      }
      for (let j = 0; j < arr.length; j++) {
        const callee = asString(arr[j] as JsonValue);
        if (callee === null || callee.length === 0) {
          return { ok: false, message: `targets[${String(i)}].callees must contain non-empty strings` };
        }
        callees.push(callee);
      }
    }

    targets.push({ rangeId, entryVa, allowedOffsets, contract, callees });
  }

  return { ok: true, context: { callerRangeId, callerVa, targets } };
}

/** Resolves a direct `call rel32` or cross-range tail-call `jmp` instruction to its pinned target range and contract. */
export function resolveCallTarget(
  insn: DecodedInsn,
  ctx: CallContext | null,
  kind: "call" | "tail-call" = "call",
  callerContract: RoutineContract | null = null,
): CallResolveResult {
  const label = kind === "tail-call" ? "tail call" : "call";
  if (insn.branchTarget === null) {
    return {
      ok: false,
      violation: bad("edge-out-of-range", insn, `${label} target`, `${label} instruction has no direct relative target`),
    };
  }
  if (ctx === null) {
    return {
      ok: false,
      violation: bad(
        "edge-out-of-range",
        insn,
        "call target table",
        `direct ${label} requires a pinned call-target table; standalone leaves have no callees`,
      ),
    };
  }

  const targetVa = ctx.callerVa + insn.branchTarget;
  for (const target of ctx.targets) {
    const start = target.entryVa;
    const end = target.entryVa + target.contract.code_bytes;
    if (targetVa >= start && targetVa < end) {
      const offsetInTarget = targetVa - start;
      if (
        target.allowedOffsets.indexOf(offsetInTarget) < 0 ||
        target.contract.allowed_entry_offsets.indexOf(offsetInTarget) < 0
      ) {
        return {
          ok: false,
          violation: bad(
            "entry-into-interior",
            insn,
            `allowed ${label} entry`,
            `${label} target VA 0x${targetVa.toString(16)} enters ${target.rangeId} at disallowed offset +${String(offsetInTarget)}`,
          ),
        };
      }
      if (target.rangeId === ctx.callerRangeId) {
        const callerRec = callerContract?.abi.recursion;
        const targetRec = target.contract.abi.recursion;
        if (callerRec === undefined || targetRec === undefined || callerRec.max_depth !== targetRec.max_depth) {
          return {
            ok: false,
            violation: bad(
              "call-cycle",
              insn,
              "acyclic call graph",
              `direct recursive ${label} to ${target.rangeId} is not allowed without matching abi.recursion`,
            ),
          };
        }
        if (offsetInTarget !== 0) {
          return {
            ok: false,
            violation: bad(
              "recursion-unbounded",
              insn,
              "bounded recursion entry offset",
              `direct recursive ${label} to ${target.rangeId} enters at non-zero offset +${String(offsetInTarget)}; bounded recursion requires entry offset 0`,
            ),
          };
        }
      }
      return { ok: true, target };
    }
  }

  return {
    ok: false,
    violation: bad(
      "edge-out-of-range",
      insn,
      `pinned ${label} target`,
      `${label} target VA 0x${targetVa.toString(16)} does not match any pinned range in the profile`,
    ),
  };
}

/**
 * Proves the inter-range call graph is a DAG using Kahn's topological sort.
 * Rejects direct or mutual recursion with `call-cycle`.
 */
export function checkCallGraphAcyclic(
  ctx: CallContext,
  callerEdges: readonly string[],
  firstCallInsn: DecodedInsn | null,
  callerContract: RoutineContract | null = null,
): Violation | null {
  const nodes: string[] = [ctx.callerRangeId];
  const nodeIndex = new Map<string, number>();
  nodeIndex.set(ctx.callerRangeId, 0);

  const ensureNode = (id: string): number => {
    const existing = nodeIndex.get(id);
    if (existing !== undefined) {
      return existing;
    }
    const idx = nodes.length;
    nodes.push(id);
    nodeIndex.set(id, idx);
    return idx;
  };

  for (const edge of callerEdges) {
    ensureNode(edge);
  }
  for (const t of ctx.targets) {
    ensureNode(t.rangeId);
    for (const c of t.callees) {
      ensureNode(c);
    }
  }

  const n = nodes.length;
  const succ: number[][] = [];
  const indeg: number[] = [];
  for (let i = 0; i < n; i++) {
    succ.push([]);
    indeg.push(0);
  }

  const addEdge = (fromId: string, toId: string): void => {
    const from = ensureNode(fromId);
    const to = ensureNode(toId);
    const list = succ[from] as number[];
    if (list.indexOf(to) < 0) {
      list.push(to);
      indeg[to] = (indeg[to] as number) + 1;
    }
  };

  for (const edge of callerEdges) {
    addEdge(ctx.callerRangeId, edge);
  }
  for (const t of ctx.targets) {
    for (const c of t.callees) {
      addEdge(t.rangeId, c);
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
    const u = queue.pop() as number;
    visited += 1;
    for (const v of succ[u] as number[]) {
      indeg[v] = (indeg[v] as number) - 1;
      if ((indeg[v] as number) === 0) {
        queue.push(v);
      }
    }
  }

  if (visited !== n) {
    // Allow cycles ONLY when every cycle participant is part of a bounded recursion group
    // with matching `abi.recursion.max_depth` and removing that group's internal edges leaves a DAG.
    const callerRec = callerContract?.abi.recursion;
    if (callerRec !== undefined) {
      const cycleNodes = recursiveCycleParticipants(ctx.callerRangeId, callerEdges, ctx.targets);
      if (cycleNodes.size > 0) {
        let allDeclared = true;
        for (const id of cycleNodes) {
          if (id === ctx.callerRangeId) continue;
          let matched = false;
          for (let ti = 0; ti < ctx.targets.length; ti++) {
            const tgt = ctx.targets[ti] as CallTarget;
            if (tgt.rangeId === id) {
              if (tgt.contract.abi.recursion !== undefined && tgt.contract.abi.recursion.max_depth === callerRec.max_depth) {
                matched = true;
              }
              break;
            }
          }
          if (!matched) {
            allDeclared = false;
            break;
          }
        }
        if (allDeclared) {
          // Verify no uncertified cycles remain outside `cycleNodes`.
          const remIndeg: number[] = [];
          const remSucc: number[][] = [];
          for (let i = 0; i < n; i++) {
            remIndeg.push(0);
            remSucc.push([]);
          }
          for (let u = 0; u < n; u++) {
            const uId = nodes[u] as string;
            const outs = succ[u] as number[];
            for (let k = 0; k < outs.length; k++) {
              const v = outs[k] as number;
              const vId = nodes[v] as string;
              if (cycleNodes.has(uId) && cycleNodes.has(vId)) continue;
              (remSucc[u] as number[]).push(v);
              remIndeg[v] = (remIndeg[v] as number) + 1;
            }
          }
          const q2: number[] = [];
          for (let i = 0; i < n; i++) {
            if ((remIndeg[i] as number) === 0) q2.push(i);
          }
          let v2 = 0;
          while (q2.length > 0) {
            const u = q2.pop() as number;
            v2 += 1;
            for (const v of remSucc[u] as number[]) {
              remIndeg[v] = (remIndeg[v] as number) - 1;
              if ((remIndeg[v] as number) === 0) q2.push(v);
            }
          }
          if (v2 === n) {
            return null;
          }
        }
      }
    }
    return bad(
      "call-cycle",
      firstCallInsn,
      "acyclic call graph",
      "inter-range call graph contains a cycle (direct or mutual recursion requires bounded abi.recursion)",
    );
  }
  return null;
}

/** GPRs overwritten by calling `contract` (used by loop termination certification). */
export function callWritesRegs(contract: RoutineContract): string[] {
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  const out: string[] = [];
  for (const r of contract.abi.clobbers) {
    if (arch.gpr64.indexOf(r) >= 0 && out.indexOf(r) < 0) {
      out.push(r);
    }
  }
  for (const ret of contract.abi.returns) {
    if (arch.gpr64.indexOf(ret.reg) >= 0 && out.indexOf(ret.reg) < 0) {
      out.push(ret.reg);
    }
  }
  return out;
}

/**
 * The flag fact that survives a call. A callee that clobbers `flags` leaves no fact,
 * as does one whose preserved flags describe a register the call writes: the fact was
 * established over the pre-call value, and binding it to the post-call value would
 * certify a comparison that never ran on the value the caller now holds.
 */
export function flagsAfterCall(contract: RoutineContract, flags: FlagFact | null): FlagFact | null {
  if (flags === null) {
    return null;
  }
  if (contract.abi.clobbers.indexOf("flags") >= 0) {
    return null;
  }
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  for (const reg of callWritesRegs(contract)) {
    if (flagsMention(flags, archGprIndex(arch, reg))) {
      return null;
    }
  }
  return flags;
}

/** Every tracked interval lives in `[0, MAX_TRACKED]`; a wider bound cannot be tracked. */
const UNTRACKABLE_LIMIT = 9007199254740991;

/**
 * Resolves a contract integer limit inside the caller's model.
 *
 * A limit is never tightened on the way in: a bound wider than `MAX_TRACKED`
 * (`profile.max_u64`, or a literal above the tracked domain) stays unrepresentable, so
 * a precondition accepts any tracked value and a postcondition leaves the register
 * unknown. Only `max_param` can narrow such a return, because that bound comes from
 * the parameter the contract itself names.
 */
function evalIntLimit(limit: IntLimit, profile: LeafProfile): number {
  if (typeof limit === "number") {
    return limit;
  }
  if (limit === "profile.max_input_bytes" || limit === "profile.max_copy_bytes") {
    return profile.maxInputBytes;
  }
  if (limit === "profile.max_tracked") {
    return MAX_TRACKED;
  }
  return UNTRACKABLE_LIMIT;
}

function resolveCallParamVal(
  state: FlowState,
  paramReg: string,
  arch: ArchDescriptor,
  isTailCall: boolean,
): { readonly ok: true; readonly val: RegVal } | { readonly ok: false; readonly reason: string } {
  const idx = archGprIndex(arch, paramReg);
  if (idx >= 0) {
    return { ok: true, val: state.regs[idx] as RegVal };
  }
  const stackOff = parseContractStackParamOffset(paramReg, arch);
  if (stackOff === null) {
    return { ok: false, reason: `parameter location "${paramReg}" is neither a GPR nor a valid stack slot` };
  }
  if (isTailCall) {
    const cs = state.frame.callerSlots?.get(stackOff);
    if (cs !== undefined && cs.initialized) {
      return { ok: true, val: cs.value };
    }
    return {
      ok: false,
      reason: `tail call requires initialized caller stack slot [entry_sp + ${String(stackOff)}]`,
    };
  }
  const callerDisp = stackOff - arch.callReturnPushBytes;
  if (callerDisp < 0) {
    return {
      ok: false,
      reason: `stack parameter "${paramReg}" overlaps the call return address slot`,
    };
  }
  const range = frameAccessRange(state.frame, callerDisp, 8);
  if (isInLiveStackFrame(range.lo, range.hi, activeFrameOffset(state.frame))) {
    const spilled = readFrameSpillInterval(state.frame, range.lo, range.hi);
    return { ok: true, val: spilled ?? topVal() };
  }
  if (
    state.frame.dynamicAlign === undefined &&
    state.frame.callerSlots !== undefined &&
    callerDisp >= state.frame.rspOffset
  ) {
    const entryOff = callerDisp - state.frame.rspOffset;
    const cs = state.frame.callerSlots.get(entryOff);
    if (cs !== undefined && cs.initialized) {
      return { ok: true, val: cs.value };
    }
  }
  return {
    ok: false,
    reason: `caller stack slot [${arch.stackReg} + ${String(callerDisp)}] (callee ${paramReg}) is outside the caller's live stack frame`,
  };
}

function spanAlignUp(value: number, align: number): number | null {
  if (value < 0 || align < 1 || (align & (align - 1)) !== 0) return null;
  const shifted = value + (align - 1);
  if (!Number.isSafeInteger(shifted)) return null;
  const res = Math.floor(shifted / align) * align;
  return Number.isSafeInteger(res) ? res : null;
}

function evalSpan(
  expr: SpanExpr,
  state: FlowState,
  arch: ArchDescriptor = DEFAULT_ARCH,
  isTailCall: boolean = false,
): SpanBounds | null {
  if (expr.op === "const") {
    return { lo: expr.value, hi: expr.value, maxMinusLen: null };
  }
  if (expr.op === "param") {
    const resolved = resolveCallParamVal(state, expr.reg, arch, isTailCall);
    if (!resolved.ok) return null;
    const val = resolved.val;
    if (!isInt(val) || val.lo < 0) {
      return null;
    }
    return { lo: val.lo, hi: val.hi, maxMinusLen: val.maxMinusLen };
  }
  if (expr.op === "div_const") {
    if (expr.divisor < 1) return null;
    const a = evalSpan(expr.a, state, arch, isTailCall);
    if (a === null) return null;
    return {
      lo: Math.floor(a.lo / expr.divisor),
      hi: Math.floor(a.hi / expr.divisor),
      maxMinusLen: a.maxMinusLen,
    };
  }
  if (expr.op === "shr_const") {
    if (expr.shift < 0 || expr.shift > 52) return null;
    const a = evalSpan(expr.a, state, arch, isTailCall);
    if (a === null) return null;
    const div = Math.pow(2, expr.shift);
    return {
      lo: Math.floor(a.lo / div),
      hi: Math.floor(a.hi / div),
      maxMinusLen: a.maxMinusLen,
    };
  }
  if (expr.op === "align_up") {
    const a = evalSpan(expr.a, state, arch, isTailCall);
    if (a === null) return null;
    const lo = spanAlignUp(a.lo, expr.align);
    const hi = spanAlignUp(a.hi, expr.align);
    if (lo === null || hi === null || hi > MAX_TRACKED) return null;
    const rel =
      a.maxMinusLen !== null && Number.isSafeInteger(a.maxMinusLen + (expr.align - 1))
        ? a.maxMinusLen + (expr.align - 1)
        : null;
    return { lo, hi, maxMinusLen: rel };
  }
  const a = evalSpan(expr.a, state, arch, isTailCall);
  const b = evalSpan(expr.b, state, arch, isTailCall);
  if (a === null || b === null) {
    return null;
  }
  if (expr.op === "min") {
    const rel =
      a.maxMinusLen !== null && b.maxMinusLen !== null
        ? Math.min(a.maxMinusLen, b.maxMinusLen)
        : a.maxMinusLen !== null
          ? a.maxMinusLen
          : b.maxMinusLen;
    return { lo: Math.min(a.lo, b.lo), hi: Math.min(a.hi, b.hi), maxMinusLen: rel };
  }
  if (expr.op === "max") {
    const rel =
      a.maxMinusLen !== null && b.maxMinusLen !== null
        ? Math.max(a.maxMinusLen, b.maxMinusLen)
        : null;
    return { lo: Math.max(a.lo, b.lo), hi: Math.max(a.hi, b.hi), maxMinusLen: rel };
  }
  if (expr.op === "add") {
    const hi = a.hi + b.hi;
    if (hi > MAX_TRACKED) return null;
    const rel =
      a.maxMinusLen !== null && b.lo === b.hi
        ? a.maxMinusLen + b.hi
        : b.maxMinusLen !== null && a.lo === a.hi
          ? b.maxMinusLen + a.hi
          : null;
    return { lo: a.lo + b.lo, hi, maxMinusLen: rel };
  }
  if (expr.op === "sub") {
    const lo = a.lo - b.hi;
    const hi = a.hi - b.lo;
    if (lo < 0 || hi < lo) return null;
    const rel = a.maxMinusLen !== null && b.lo >= 0 ? a.maxMinusLen - b.lo : null;
    return { lo, hi, maxMinusLen: rel };
  }
  // mul
  const hi = a.hi * b.hi;
  if (hi > MAX_TRACKED) return null;
  const rel =
    a.maxMinusLen !== null && b.lo === 1 && b.hi === 1
      ? a.maxMinusLen
      : b.maxMinusLen !== null && a.lo === 1 && a.hi === 1
        ? b.maxMinusLen
        : null;
  return { lo: a.lo * b.lo, hi, maxMinusLen: rel };
}

function evalConstSpan(expr: SpanExpr): SpanBounds | null {
  if (expr.op === "const") {
    return { lo: expr.value, hi: expr.value, maxMinusLen: null };
  }
  if (expr.op === "param") {
    return null;
  }
  if (expr.op === "div_const") {
    if (expr.divisor < 1) return null;
    const a = evalConstSpan(expr.a);
    if (a === null) return null;
    return { lo: Math.floor(a.lo / expr.divisor), hi: Math.floor(a.hi / expr.divisor), maxMinusLen: null };
  }
  if (expr.op === "shr_const") {
    if (expr.shift < 0 || expr.shift > 52) return null;
    const a = evalConstSpan(expr.a);
    if (a === null) return null;
    const div = Math.pow(2, expr.shift);
    return { lo: Math.floor(a.lo / div), hi: Math.floor(a.hi / div), maxMinusLen: null };
  }
  if (expr.op === "align_up") {
    const a = evalConstSpan(expr.a);
    if (a === null) return null;
    const lo = spanAlignUp(a.lo, expr.align);
    const hi = spanAlignUp(a.hi, expr.align);
    if (lo === null || hi === null || hi > MAX_TRACKED) return null;
    return { lo, hi, maxMinusLen: null };
  }
  const a = evalConstSpan(expr.a);
  const b = evalConstSpan(expr.b);
  if (a === null || b === null) {
    return null;
  }
  if (expr.op === "min") {
    return { lo: Math.min(a.lo, b.lo), hi: Math.min(a.hi, b.hi), maxMinusLen: null };
  }
  if (expr.op === "max") {
    return { lo: Math.max(a.lo, b.lo), hi: Math.max(a.hi, b.hi), maxMinusLen: null };
  }
  if (expr.op === "add") {
    const hi = a.hi + b.hi;
    if (hi > MAX_TRACKED) return null;
    return { lo: a.lo + b.lo, hi, maxMinusLen: null };
  }
  if (expr.op === "sub") {
    const lo = a.lo - b.hi;
    const hi = a.hi - b.lo;
    if (lo < 0 || hi < lo) return null;
    return { lo, hi, maxMinusLen: null };
  }
  const hi = a.hi * b.hi;
  if (hi > MAX_TRACKED) return null;
  return { lo: a.lo * b.lo, hi, maxMinusLen: null };
}

function paramRegsForBase(callerContract: RoutineContract, base: string): string[] {
  const hash = base.indexOf("#");
  if (hash >= 0) {
    return [base.slice(hash + 1)];
  }
  const regs: string[] = [];
  for (const param of callerContract.abi.params) {
    if (param.kind !== "ptr" && param.kind !== "struct_ptr") {
      continue;
    }
    const writable = param.access !== "read";
    let chosen: string | null = null;
    for (const id of param.regions) {
      if (!writable || (id !== "buf" && id !== "rodata")) {
        chosen = id;
        break;
      }
    }
    if (chosen === base) {
      regs.push(param.reg);
    }
  }
  return regs;
}

function basesDeclaredDisjoint(
  callerContract: RoutineContract | null,
  baseA: string,
  baseB: string,
): boolean {
  if (callerContract === null) {
    return false;
  }
  const regsA = paramRegsForBase(callerContract, baseA);
  const regsB = paramRegsForBase(callerContract, baseB);
  if (regsA.length === 0 || regsB.length === 0) {
    return false;
  }
  for (const ra of regsA) {
    for (const rb of regsB) {
      if (ra === rb) {
        return false;
      }
      let paired = false;
      for (const pair of callerContract.memory.disjoint_pairs) {
        if ((pair[0] === ra && pair[1] === rb) || (pair[0] === rb && pair[1] === ra)) {
          paired = true;
          break;
        }
      }
      if (!paired) {
        return false;
      }
    }
  }
  return true;
}

/** Auxiliary call-site context needed for verified worker entrypoints and rodata NUL-termination checks. */
export type CallSiteVerifyEnv = {
  readonly callCtx: CallContext | null;
  readonly jumpTableCtx: JumpTableContext | null;
};

const PATH_MAX_BYTES = 4096;

function isSyscallPathnameParam(contract: RoutineContract, param: ContractParam): boolean {
  if (param.kind !== "ptr" || param.access !== "read") return false;
  if (!contract.memory.side_effect_class.startsWith("syscall:")) return false;
  return param.name === "pathname" || param.name === "path";
}

function hasProvenRodataNulWithinPathMax(
  candidateBase: string,
  offLo: number,
  offHi: number,
  jumpTableCtx: JumpTableContext | null,
): boolean {
  if (jumpTableCtx === null || offLo < 0 || offLo !== offHi) return false;
  const prefix = "rodata#seg";
  if (!candidateBase.startsWith(prefix)) return false;
  const idxText = candidateBase.slice(prefix.length);
  if (!/^[0-9]+$/.test(idxText)) return false;
  const segIdx = Number(idxText);
  const seg = jumpTableCtx.roRegions[segIdx];
  if (seg === undefined || offLo >= seg.bytes.length) return false;
  const limit = Math.min(seg.bytes.length, offLo + PATH_MAX_BYTES);
  for (let i = offLo; i < limit; i++) {
    if ((seg.bytes[i] as number) === 0) return true;
  }
  return false;
}

type ResolvedWorkerEntry =
  | { readonly kind: "ok"; readonly target: CallTarget; readonly workerProfile: LeafProfile }
  | { readonly kind: "missing" }
  | { readonly kind: "ambiguous" };

function resolveVerifiedWorkerEntry(
  workerVa: number,
  cloneTargetRangeId: string,
  profile: LeafProfile,
  callCtx: CallContext | null,
): ResolvedWorkerEntry {
  if (callCtx === null) return { kind: "missing" };
  let matched: CallTarget | null = null;
  let matchedProfile: LeafProfile | null = null;
  for (let i = 0; i < callCtx.targets.length; i++) {
    const wt = callCtx.targets[i]!;
    if (wt.rangeId === cloneTargetRangeId) continue;
    if (workerVa < wt.entryVa) continue;
    const entryOff = workerVa - wt.entryVa;
    if (
      wt.allowedOffsets.indexOf(entryOff) < 0 ||
      wt.contract.allowed_entry_offsets.indexOf(entryOff) < 0
    ) {
      continue;
    }
    if (wt.contract.target !== profile.target) continue;
    if (wt.contract.verification_mode === "audited_syscall_primitive") continue;
    if (!profileAdmitsCallee(profile.id, wt.contract.isa_profile, targetFreeOfDeniedForms(profile.id, wt, callCtx))) continue;
    if (profile.allowedSideEffects.indexOf(wt.contract.memory.side_effect_class) < 0) continue;
    const wp =
      profile.target === "linux-aarch64"
        ? arm64ProfileById(wt.contract.isa_profile)
        : profileById(wt.contract.isa_profile);
    if (wp === null) continue;
    if (matched !== null) {
      return { kind: "ambiguous" };
    }
    matched = wt;
    matchedProfile = wp;
  }
  if (matched === null || matchedProfile === null) {
    return { kind: "missing" };
  }
  return { kind: "ok", target: matched, workerProfile: matchedProfile };
}

function applyContractCall(
  state: FlowState,
  insn: DecodedInsn,
  target: CallTarget,
  profile: LeafProfile,
  isTailCall: boolean,
  callerContract: RoutineContract | null,
  callSiteEnv: CallSiteVerifyEnv | null = null,
): CallTransferResult {
  const contract = target.contract;
  const label = isTailCall ? "tail call" : "call";
  const arch = archById(profile.target) ?? DEFAULT_ARCH;

  if (contract.target !== profile.target) {
    return {
      ok: false,
      violation: badCall(
        "contract-violation",
        insn,
        "target architecture",
        `${label} to ${contract.id}@${contract.version} targets "${contract.target}", not "${profile.target}"`,
        target,
        `target "${profile.target}"`,
        `callee target "${contract.target}"`,
        `place a "${profile.target}" variant of ${contract.id} or build under --target ${contract.target}`,
      ),
    };
  }
  const shadowedParam = findShadowedParamRegister(contract);
  if (shadowedParam !== null) {
    return {
      ok: false,
      violation: badCall(
        "contract-violation",
        insn,
        "parameter naming",
        `${label} to ${contract.id}@${contract.version} has parameter "${shadowedParam.paramName}" (${shadowedParam.paramReg}) shadowing a register name`,
        target,
        "parameter names distinct from architectural register names",
        `parameter "${shadowedParam.paramName}" on ${shadowedParam.paramReg}`,
        `rename parameter "${shadowedParam.paramName}" in ${contract.id}@${contract.version} contract.json`,
      ),
    };
  }

  // 1. Side-effect and ISA capability gate
  if (profile.allowedSideEffects.indexOf(contract.memory.side_effect_class) < 0) {
    return {
      ok: false,
      violation: badCall(
        "capability-denied",
        insn,
        "side-effect capability",
        `${label} to ${contract.id}@${contract.version} requires "${contract.memory.side_effect_class}", which profile "${profile.id}" denies`,
        target,
        `side_effect_class in [${profile.allowedSideEffects.join(", ")}]`,
        `callee requires "${contract.memory.side_effect_class}" under profile "${profile.id}"`,
        `use a caller profile or project ABI that permits "${contract.memory.side_effect_class}", or call a pure routine`,
      ),
    };
  }
  const calleeDeniedFree = targetFreeOfDeniedForms(profile.id, target, callSiteEnv?.callCtx ?? null);
  if (!profileAdmitsCallee(profile.id, contract.isa_profile, calleeDeniedFree)) {
    return {
      ok: false,
      violation: badCall(
        "capability-denied",
        insn,
        "ISA profile capability",
        `${label} to ${contract.id}@${contract.version} requires profile "${contract.isa_profile}", which profile "${profile.id}" denies`,
        target,
        `caller profile admitting "${contract.isa_profile}"`,
        `caller profile is "${profile.id}"`,
        `switch the project or caller profile to "${contract.isa_profile}" (or call a "${profile.id}" variant of ${contract.id})`,
      ),
    };
  }

  // 2. Stack balance, budget, and alignment check
  const calleeChainStack = cumulativeCalleeStackBytes(target, callSiteEnv?.callCtx ?? null);
  if (isTailCall) {
    if (state.frame.dirtySimdRegs !== undefined && state.frame.dirtySimdRegs.length > 0) {
      const reg = state.frame.dirtySimdRegs[0] as string;
      const code = arch.id === "linux-aarch64" ? "stack-imbalance" : "abi-violation";
      return {
        ok: false,
        violation: badCall(
          code,
          insn,
          `callee-saved SIMD register ${reg}`,
          `tail call to ${contract.id}@${contract.version} leaves callee-saved SIMD register ${reg} modified without restoring it`,
          target,
          `callee-saved SIMD register ${reg} restored to entry value`,
          `${reg} is dirty`,
          `restore ${reg} from its saved stack slot before the tail jump`,
        ),
      };
    }
    if (state.frame.dynamicAlign !== undefined) {
      const fpReg = arch.id === "linux-aarch64" ? "x29" : "rbp";
      return {
        ok: false,
        violation: badCall(
          "stack-imbalance",
          insn,
          "stack balance at tail call",
          `tail call to ${contract.id}@${contract.version} leaves ${profile.stackReg} dynamically aligned`,
          target,
          `${profile.stackReg} restored from ${fpReg} and balanced to entry`,
          `dynamicAlign=${String(state.frame.dynamicAlign.align)}`,
          `restore ${profile.stackReg} from ${fpReg} and release the frame before the tail jump`,
        ),
      };
    }
    if (state.frame.rspOffset !== 0 || state.frame.pushes !== 0) {
      const locals = state.frame.rspOffset - state.frame.pushes * 8;
      return {
        ok: false,
        violation: badCall(
          "stack-imbalance",
          insn,
          "stack balance at tail call",
          `tail call to ${contract.id}@${contract.version} leaves ${String(state.frame.pushes)} saved register(s) and ${String(locals)} byte(s) of local frame on the stack`,
          target,
          `${profile.stackReg} balanced to entry (0 pushed regs, 0 local bytes)`,
          `pushes=${String(state.frame.pushes)}, local_bytes=${String(locals)}`,
          `restore saved registers and release ${String(locals)} local stack byte(s) before the tail jump`,
        ),
      };
    }
    if (calleeChainStack > profile.maxStackBytes) {
      return {
        ok: false,
        violation: badCall(
          "stack-imbalance",
          insn,
          "stack budget",
          `tail call to ${contract.id}@${contract.version} requires ${String(calleeChainStack)} stack bytes; profile limit is ${String(profile.maxStackBytes)}`,
          target,
          `callee stack_bytes <= ${String(profile.maxStackBytes)}`,
          `callee requires ${String(calleeChainStack)} bytes`,
          `use a profile with maxStackBytes >= ${String(calleeChainStack)}`,
        ),
      };
    }
    const expectedResidue = defaultEntryStackResidue(arch.callReturnPushBytes);
    if (contract.abi.stack_align === 16 && (state.frame.entryStackResidue ?? expectedResidue) !== expectedResidue) {
      return {
        ok: false,
        violation: badCall(
          "stack-imbalance",
          insn,
          "stack alignment",
          `tail call to ${contract.id}@${contract.version} requires 16-byte entry stack alignment, which this caller's entry residue does not supply`,
          target,
          `entry stack residue ${expectedResidue} for 16-byte callee alignment`,
          `entryStackResidue=${state.frame.entryStackResidue ?? "unknown"}`,
          `invoke ${contract.id}@${contract.version} via a normal call from a 16-byte-aligned stack frame instead of a tail jump`,
        ),
      };
    }
  } else {
    const callerStackBytes = state.frame.frameAlloc;
    const alignSlack = callStackAlignmentSlack(callerStackBytes, arch.callReturnPushBytes, contract.abi.stack_align);
    const totalStack = callerStackBytes + arch.callReturnPushBytes + alignSlack + calleeChainStack;
    if (totalStack > profile.maxStackBytes) {
      return {
        ok: false,
        violation: badCall(
          "stack-imbalance",
          insn,
          "stack budget",
          `call to ${contract.id}@${contract.version} requires ${String(totalStack)} stack bytes; profile limit is ${String(profile.maxStackBytes)}`,
          target,
          `caller(${String(callerStackBytes)}) + return(${String(arch.callReturnPushBytes)}) + align_slack(${String(alignSlack)}) + callee(${String(calleeChainStack)}) <= ${String(profile.maxStackBytes)}`,
          `total_stack_bytes=${String(totalStack)}`,
          `reduce caller local frame by at least ${String(totalStack - profile.maxStackBytes)} byte(s) or use a profile with a larger stack limit`,
        ),
      };
    }
    const expectedResidue = defaultEntryStackResidue(arch.callReturnPushBytes);
    const dyn = state.frame.dynamicAlign;
    const preCallResidue =
      dyn !== undefined
        ? dyn.alignedLocalOffset % 16
        : (state.frame.rspOffset + arch.callReturnPushBytes) % 16;
    if (
      contract.abi.stack_align === 16 &&
      dyn === undefined &&
      (state.frame.entryStackResidue ?? expectedResidue) !== expectedResidue
    ) {
      return {
        ok: false,
        violation: badCall(
          "stack-imbalance",
          insn,
          "stack alignment",
          `call to ${contract.id}@${contract.version} requires 16-byte stack alignment at the call, which this caller's entry residue does not supply`,
          target,
          `16-byte aligned ${profile.stackReg} before call`,
          `entryStackResidue=${state.frame.entryStackResidue ?? "unknown"}`,
          `ensure the caller enters with standard ABI stack alignment before calling ${contract.id}@${contract.version}`,
        ),
      };
    }
    if (contract.abi.stack_align === 16 && preCallResidue !== 0) {
      const padNeeded = (16 - preCallResidue) % 16;
      return {
        ok: false,
        violation: badCall(
          "stack-imbalance",
          insn,
          "stack alignment",
          `call to ${contract.id}@${contract.version} requires 16-byte stack alignment at the call; ` +
            `the return address and ${String(state.frame.rspOffset)} bytes of frame leave ${profile.stackReg} ` +
            `${String(preCallResidue)} bytes past a 16-byte boundary`,
          target,
          `(${profile.stackReg} + ${String(arch.callReturnPushBytes)}) % 16 == 0`,
          `rspOffset=${String(state.frame.rspOffset)}, preCallResidue=${String(preCallResidue)}`,
          `adjust ${profile.stackReg} by ${String(padNeeded)} byte(s) before the call (and restore after) so ${profile.stackReg} is 16-byte aligned`,
        ),
      };
    }
  }

  const calleeProfile =
    arch.id === "linux-aarch64"
      ? arm64ProfileById(contract.isa_profile)
      : profileById(contract.isa_profile);
  if (calleeProfile === null) {
    return {
      ok: false,
      violation: badCall(
        "capability-denied",
        insn,
        "ISA profile capability",
        `${label} to ${contract.id}@${contract.version} names unknown ISA profile "${contract.isa_profile}" for ${arch.id}`,
        target,
        `known ISA profile for ${arch.id}`,
        `callee profile is "${contract.isa_profile}"`,
        `declare a valid ${arch.id} ISA profile on ${contract.id}@${contract.version}`,
      ),
    };
  }

  // 3. Parameter preconditions
  const ptrSpans = new Map<string, SpanBounds>();
  const writtenLocalStackRanges: StackByteInterval[] = [];
  for (const param of contract.abi.params) {
    if (param.kind === "f32" || param.kind === "f64" || param.kind === "vec4f") {
      if (!profileAllowsVector(profile.id)) {
        return {
          ok: false,
          violation: badCall(
            "capability-denied",
            insn,
            "float parameter ABI",
            `${label} to ${contract.id}@${contract.version} takes ${param.kind} parameter ${param.name} (${param.reg}), which profile "${profile.id}" does not support`,
            target,
            `vector-capable profile for ${param.kind} parameter ${param.name} (${param.reg})`,
            `caller profile is "${profile.id}"`,
            `use a vector-enabled profile (such as "zerolang-simd-v1") to call ${contract.id}@${contract.version}`,
          ),
        };
      }
      continue;
    }
    const resolvedParam = resolveCallParamVal(state, param.reg, arch, isTailCall);
    if (!resolvedParam.ok) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          `${label} precondition`,
          `${label} to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}): ${resolvedParam.reason}`,
          target,
          `${param.reg} (${param.name}): initialized ${param.kind} argument`,
          resolvedParam.reason,
          `allocate and store a proven ${param.kind} argument into the caller stack slot for ${param.reg} before calling ${contract.id}@${contract.version}`,
        ),
      };
    }
    const val = resolvedParam.val;

    if (param.kind === "int") {
      if (regIsNonEscaping(state, param.reg, arch)) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            "non-escaping pointer",
            `${label} to ${contract.id}@${contract.version}: integer parameter ${param.name} (${param.reg}) cannot receive a value derived from a non-escaping stack or no_capture pointer`,
            target,
            `${param.reg} (${param.name}): non-pointer integer`,
            `${param.reg}: derived from non-escaping pointer`,
            `do not pass stack or no_capture pointer-derived values into integer parameter ${param.name}`,
          ),
        };
      }
      // `syscall:clone` passes its 64-bit `arg` word opaquely into the spawned worker's first
      // ABI register (`rdi`/`x0`). A caller passing a proven pointer for a pointer-parameter
      // worker is validated against the worker's declared parameter contract in step 3b below.
      if (contract.memory.side_effect_class === "syscall:clone" && param.name === "arg" && isPtr(val)) {
        continue;
      }
      // Call-site range must fit the exact width-clamped range under which the callee was proved
      // in `contractEntryState` (never allowing e.g. 300 into a u8-proved [0, 255] callee).
      const calleeClamped = intParamClampedMax(param.width, param.max, calleeProfile, param.signed);
      const callerClamped = intParamClampedMax(param.width, param.max, profile, param.signed);
      const calleeMax = calleeClamped === null ? UNTRACKABLE_LIMIT : calleeClamped;
      const callerMax = callerClamped === null ? UNTRACKABLE_LIMIT : callerClamped;
      const maxAllowed = calleeMax < callerMax ? calleeMax : callerMax;
      const maxLabel = maxAllowed === UNTRACKABLE_LIMIT ? String(MAX_TRACKED) : String(maxAllowed);
      let lo: number;
      let hi: number;
      if (isInt(val)) {
        lo = val.lo;
        hi = val.hi;
      } else if (
        param.signed &&
        isSInt(val) &&
        (param.width === 64
          ? val.width === 64
          : param.width === 32
            ? val.width === 32 || (val.width === 64 && val.lo >= -2147483648 && val.hi <= 2147483647)
            : val.lo >= signedWidthMin(param.width) && val.hi <= signedWidthMax(param.width))
      ) {
        lo = val.lo;
        hi = val.hi;
      } else {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            `${label} precondition`,
            `${label} to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) has no proven integer bound`,
            target,
            `${param.reg} (${param.name}): int [${String(param.min)}, ${maxLabel}]`,
            `${param.reg}: ${describeRegVal(val)}`,
            `establish an integer value in [${String(param.min)}, ${maxLabel}] in ${param.reg} (for example load a bounded integer or branch to an error path when ${param.reg} is out of range)`,
          ),
        };
      }
      if (lo < param.min || hi > maxAllowed) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            `${label} precondition`,
            `${label} to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) range [${String(lo)}, ${String(hi)}] exceeds [${String(param.min)}, ${String(maxAllowed)}]`,
            target,
            `${param.reg} (${param.name}): int [${String(param.min)}, ${maxLabel}]`,
            `${param.reg}: int [${String(lo)}, ${String(hi)}]`,
            `add an explicit range guard on ${param.reg} branching to an error path when ${param.reg} < ${String(param.min)} or ${param.reg} > ${maxLabel}`,
          ),
        };
      }
      continue;
    }

    // ptr or struct_ptr
    if (param.kind !== "ptr" && param.kind !== "struct_ptr") {
      continue;
    }
    if (!isPtr(val)) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          `${label} precondition`,
          `${label} to ${contract.id}@${contract.version}: pointer parameter ${param.name} (${param.reg}) is not a proven pointer`,
          target,
          `${param.reg} (${param.name}): ptr in regions=[${param.regions.join(",")}] access=${param.access}`,
          `${param.reg}: ${describeRegVal(val)}`,
          `pass a proven pointer into [${param.regions.join(", ")}] in ${param.reg}`,
        ),
      };
    }
    if (val.nullable && !param.nullable) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          `${label} precondition`,
          `${label} to ${contract.id}@${contract.version}: pointer parameter ${param.name} (${param.reg}) may be null`,
          target,
          `${param.reg} (${param.name}): non-null ptr`,
          `${param.reg}: ${describeRegVal(val)}`,
          `guard ${param.reg} for null (branching to an error path if zero) before calling ${contract.id}@${contract.version}`,
        ),
      };
    }
    if (isTailCall && ptrMayReferenceLocalStack(val)) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          "non-escaping pointer",
          `tail call to ${contract.id}@${contract.version}: cannot pass local stack pointer in ${param.reg} (${param.name}) across a tail call`,
          target,
          `${param.reg} (${param.name}): non-local-stack pointer`,
          `${param.reg}: ${describeRegVal(val)}`,
          `use a normal call (not a tail jump) when passing a local stack buffer, or pass a caller-owned buffer`,
        ),
      };
    }
    if (ptrIsNonEscaping(state, val) || regIsNonEscaping(state, param.reg, arch)) {
      if (param.no_capture !== true) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            "non-escaping pointer",
            `${label} to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) receives a non-escaping stack or no_capture pointer, but callee contract does not declare no_capture: true on ${param.name}`,
            target,
            `${param.reg} (${param.name}): no_capture: true`,
            `${param.reg}: ${describeRegVal(val)}; callee param no_capture=false`,
            `declare "no_capture": true on parameter ${param.name} in ${contract.id}@${contract.version} (proving the callee neither stores it into non-stack memory nor returns it)`,
          ),
        };
      }
      if (contract.allowed_entry_offsets.length !== 1 || contract.allowed_entry_offsets[0] !== 0) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            "non-escaping pointer",
            `${label} to ${contract.id}@${contract.version}: cannot pass a non-escaping stack or no_capture pointer to a callee declaring interior entry offsets`,
            target,
            `allowed_entry_offsets: [0]`,
            `${param.reg}: ${describeRegVal(val)}; callee allowed_entry_offsets=[${contract.allowed_entry_offsets.join(", ")}]`,
            `restrict ${contract.id}@${contract.version} to allowed_entry_offsets: [0] so no_capture is proved from every reachable entry`,
          ),
        };
      }
    }
    const span = evalSpan(param.span_bytes, state, arch, isTailCall);
    if (span === null) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          `${label} precondition`,
          `${label} to ${contract.id}@${contract.version}: span for pointer ${param.name} (${param.reg}) cannot be bounded`,
          target,
          `bounded span_bytes for ${param.reg} (${param.name})`,
          `${param.reg}: ${describeRegVal(val)}; span expression unproven`,
          `prove a non-negative integer bound (within [0, ${String(MAX_TRACKED)}]) on the length register(s) referenced by ${param.name}'s span_bytes before the call`,
        ),
      };
    }
    const linSpan = linearSpan(param.span_bytes);
    const spanRegIdx = linSpan !== null ? archGprIndex(arch, linSpan.reg) : -1;
    const spanScale = linSpan !== null ? linSpan.scale : 1;
    const spanBias = linSpan !== null ? linSpan.bias : 0;
    const candidateBases = ptrBases(val);
    for (let bi = 0; bi < candidateBases.length; bi++) {
      const candidateBase = candidateBases[bi] as string;
      const logicalBase = regionLogicalId(candidateBase);
      if ((param.regions as readonly string[]).indexOf(logicalBase) < 0) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            `${label} precondition`,
            `${label} to ${contract.id}@${contract.version}: pointer ${param.name} (${param.reg}) points to "${logicalBase}", which is not in allowed regions`,
            target,
            `${param.reg} (${param.name}) in regions=[${param.regions.join(",")}]`,
            `${param.reg}: region="${logicalBase}"`,
            `pass a pointer into one of [${param.regions.join(", ")}] in ${param.reg}`,
          ),
        };
      }
      if (candidateBase === LOCAL_STACK_REGION) {
        const residue = state.frame.entryStackResidue ?? defaultEntryStackResidue(arch.callReturnPushBytes);
        const effAlign = val.offLo === val.offHi ? stackAccessAlign(residue, 0, val.offLo) : ptrAbsAlign(val);
        if (param.align > 1 && effAlign < param.align) {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              `${label} precondition`,
              `${label} to ${contract.id}@${contract.version}: local stack parameter ${param.name} (${param.reg}) ` +
                `proves ${String(effAlign)}-byte alignment, below required ${String(param.align)} bytes`,
              target,
              `${param.reg} (${param.name}): stack align >= ${String(param.align)}`,
              `${param.reg}: region="stack" align=${String(effAlign)} off=[${String(val.offLo)}, ${String(val.offHi)}]`,
              `pass a ${String(param.align)}-byte aligned offset inside the local stack frame in ${param.reg}`,
            ),
          };
        }
        if (span.hi === 0) {
          if (val.offLo < -state.frame.rspOffset || val.offHi > 0) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                `${label} precondition`,
                `${label} to ${contract.id}@${contract.version}: local stack pointer ${param.name} (${param.reg}) lies outside the live ${String(state.frame.rspOffset)}-byte stack frame`,
                target,
                `${param.reg} (${param.name}): inside live stack frame [-${String(state.frame.rspOffset)}, 0]`,
                `${param.reg}: off=[${String(val.offLo)}, ${String(val.offHi)}]`,
                `form ${param.reg} within the live allocated stack frame before calling ${contract.id}@${contract.version}`,
              ),
            };
          }
        } else {
          const range = localStackDepthRange(val.offLo, val.offHi, span.hi);
          if (!isInLiveStackFrame(range.lo, range.hi, state.frame.rspOffset)) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                `${label} precondition`,
                `${label} to ${contract.id}@${contract.version}: local stack pointer ${param.name} (${param.reg}) span of ${String(span.hi)} byte(s) reaches depths [${String(range.lo)}, ${String(range.hi)}], outside the live ${String(state.frame.rspOffset)}-byte stack frame`,
                target,
                `${param.reg} (${param.name}): depths inside [1, ${String(state.frame.rspOffset)}]`,
                `${param.reg}: off=[${String(val.offLo)}, ${String(val.offHi)}], span=[${String(span.lo)}, ${String(span.hi)}]`,
                `allocate enough local stack space and keep the buffer strictly inside [0, ${String(state.frame.rspOffset)}) below entry ${profile.stackReg}`,
              ),
            };
          }
          const savedOverlap = findOverlappingSavedSlotInFrame(state.frame.slots, range.lo, range.hi);
          if (savedOverlap !== null) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                `${label} precondition`,
                `${label} to ${contract.id}@${contract.version}: local stack pointer ${param.name} (${param.reg}) overlaps a saved callee-saved register slot at depth ${String(savedOverlap.depthHi)}`,
                target,
                `${param.reg} (${param.name}): disjoint from live saved-register slots`,
                `${param.reg}: depths [${String(range.lo)}, ${String(range.hi)}] overlap saved slot at depth ${String(savedOverlap.depthHi)}`,
                `place the local stack buffer outside saved callee-saved register slots`,
              ),
            };
          }
          if (param.access !== "write") {
            const slots = activeFrameSlots(state.frame);
            for (const [depthHi, slot] of slots.entries()) {
              if (!slotIsNonEscaping(state, slot)) continue;
              const slotLo = depthHi - (slot.width ?? 8) + 1;
              if (slotLo <= range.hi && range.lo <= depthHi) {
                return {
                  ok: false,
                  violation: badCall(
                    "contract-precondition-failed",
                    insn,
                    "non-escaping pointer",
                    `${label} to ${contract.id}@${contract.version}: readable local stack buffer ${param.name} (${param.reg}) overlaps a spilled non-escaping pointer at depth ${String(depthHi)}`,
                    target,
                    `${param.reg} (${param.name}): disjoint from spilled non-escaping pointer slots`,
                    `${param.reg}: depths [${String(range.lo)}, ${String(range.hi)}] overlap non-escaping spill at [${String(slotLo)}, ${String(depthHi)}]`,
                    `overwrite or place the local stack buffer disjoint from spilled stack/no_capture pointers before passing it to ${contract.id}@${contract.version}`,
                  ),
                };
              }
            }
          }
          if (param.access !== "read") {
            writtenLocalStackRanges.push(range);
          }
        }
        if (isSyscallPathnameParam(contract, param)) {
          const pathRange = localStackDepthRange(val.offLo, val.offHi, PATH_MAX_BYTES);
          const pathOk =
            isInLiveStackFrame(pathRange.lo, pathRange.hi, state.frame.rspOffset) &&
            findOverlappingSavedSlotInFrame(state.frame.slots, pathRange.lo, pathRange.hi) === null;
          if (!pathOk) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                "pathname NUL termination",
                `${label} to ${contract.id}@${contract.version}: pathname parameter ${param.name} (${param.reg}) requires a proven NUL-terminated rodata string or at least ${String(PATH_MAX_BYTES)} readable bytes`,
                target,
                `${param.reg} (${param.name}): proven NUL byte in readable rodata or >= ${String(PATH_MAX_BYTES)} readable bytes`,
                `${param.reg}: region="stack" off=[${String(val.offLo)}, ${String(val.offHi)}], frame=${String(state.frame.rspOffset)}`,
                `pass a NUL-terminated rodata path or allocate at least ${String(PATH_MAX_BYTES)} bytes in the local frame`,
              ),
            };
          }
        }
        continue;
      }
      if (param.access !== "read" && !regionWritable(state, candidateBase)) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            `${label} precondition`,
            `${label} to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) requires ${param.access} access, but region "${logicalBase}" is read-only`,
            target,
            `${param.reg} (${param.name}): writable region (${param.access})`,
            `${param.reg}: read-only region "${logicalBase}"`,
            `pass a writable destination buffer (such as stack or scratch) in ${param.reg} instead of read-only "${logicalBase}"`,
          ),
        };
      }
      const rawBaseAlign = regionBaseAlign(state, candidateBase);
      const effAlign = effectiveMemAlign(
        rawBaseAlign,
        ptrOffAlign(val),
        val.align ?? MAX_ALIGN,
        ptrAbsAlign(val),
        0,
        0,
        0,
      );
      if (param.align > 1 && effAlign < param.align) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            `${label} precondition`,
            `${label} to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) ` +
              `is not proven ${String(param.align)}-byte aligned: region "${logicalBase}" ` +
              `proves ${String(effAlign)}-byte alignment`,
            target,
            `${param.reg} (${param.name}): align >= ${String(param.align)}`,
            `${param.reg}: region="${logicalBase}" effAlign=${String(effAlign)} baseAlign=${String(rawBaseAlign)} offAlign=${String(ptrOffAlign(val))} off=[${String(val.offLo)}, ${String(val.offHi)}]`,
            `allocate or pass a ${String(param.align)}-byte aligned pointer at a multiple-of-${String(param.align)} offset in ${param.reg}`,
          ),
        };
      }

      const region = regionLength(state, candidateBase, arch);
      if (region === null) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            `${label} precondition`,
            `${label} to ${contract.id}@${contract.version}: pointer ${param.name} (${param.reg}) points to region "${logicalBase}" with no declared span`,
            target,
            `${param.reg} (${param.name}): region with proven byte span`,
            `${param.reg}: region="${logicalBase}" has no declared span`,
            `pass a pointer into a bounded region (such as stack frame or declared buffer) in ${param.reg}`,
          ),
        };
      }
      const subSlice = provePtrSubSliceInRegion(
        state,
        val,
        candidateBase,
        region,
        span.lo,
        span.hi,
        span.maxMinusLen,
        spanRegIdx,
        spanScale,
        spanBias,
      );
      if (!subSlice.ok) {
        const walked = subSlice.walked;
        if (subSlice.kind === "underflow" || subSlice.kind === "capacity" || subSlice.kind === "unreachable") {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              `${label} precondition`,
              `${label} to ${contract.id}@${contract.version}: pointer ${param.name} (${param.reg}) span [${String(walked.offLo)}, ${String(walked.offHi + span.hi)}) can exceed region capacity (${String(region.lenHi)})`,
              target,
              `${param.reg} (${param.name}): span inside [0, ${String(region.lenHi)})`,
              `${param.reg}: span [${String(walked.offLo)}, ${String(walked.offHi + span.hi)}) in region "${logicalBase}" (cap ${String(region.lenHi)})`,
              `ensure offset + span_bytes <= ${String(region.lenHi)} (allocate a larger frame/buffer or branch to an error path when length exceeds capacity)`,
            ),
          };
        }
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            `${label} precondition`,
            `${label} to ${contract.id}@${contract.version}: pointer ${param.name} (${param.reg}) span is not proven inside the region length`,
            target,
            `${param.reg} (${param.name}): offset + span_bytes <= runtime length of "${logicalBase}"`,
            `${param.reg}: off=[${String(walked.offLo)}, ${String(walked.offHi)}], span=[${String(span.lo)}, ${String(span.hi)}], region lenLo=${String(region.lenLo)}`,
            `guard the call with a branch verifying offset + span_bytes <= the runtime length of "${logicalBase}" (returning an error on insufficient length)`,
          ),
        };
      }
      const walked = subSlice.walked;
      const unitScale = region.scale === 1 && region.bias === 0;
      if (isSyscallPathnameParam(contract, param)) {
        const boundedByPathMax =
          walked.offLo >= 0 &&
          walked.offHi + PATH_MAX_BYTES <= region.lenHi &&
          (walked.offHi + PATH_MAX_BYTES <= region.lenLo ||
            (region.related && unitScale && walked.maxOffMinusLen !== null && walked.maxOffMinusLen + PATH_MAX_BYTES <= 0));
        const nulTerminatedRodata = hasProvenRodataNulWithinPathMax(
          candidateBase,
          walked.offLo,
          walked.offHi,
          callSiteEnv !== null ? callSiteEnv.jumpTableCtx : null,
        );
        if (!boundedByPathMax && !nulTerminatedRodata) {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              "pathname NUL termination",
              `${label} to ${contract.id}@${contract.version}: pathname parameter ${param.name} (${param.reg}) requires a proven NUL-terminated rodata string or at least ${String(PATH_MAX_BYTES)} readable bytes`,
              target,
              `${param.reg} (${param.name}): proven NUL byte in readable rodata or >= ${String(PATH_MAX_BYTES)} readable bytes`,
              `${param.reg}: region="${logicalBase}" off=[${String(val.offLo)}, ${String(val.offHi)}], lenLo=${String(region.lenLo)}`,
              `pass a NUL-terminated rodata path or guard offset + ${String(PATH_MAX_BYTES)} <= length of "${logicalBase}" before the syscall`,
            ),
          };
        }
      }
    }
    ptrSpans.set(param.reg, span);
  }

  // 3b. Thread spawn (`syscall:clone`) requires every worker entrypoint to be a verified routine
  //     entry VA AND requires the spawned `arg` to satisfy the worker's declared parameter contract.
  if (contract.memory.side_effect_class === "syscall:clone") {
    const workerParam = contract.abi.params.find((p) => p.name === "worker") ?? null;
    if (workerParam === null) {
      return {
        ok: false,
        violation: badCall(
          "contract-violation",
          insn,
          "worker entry verification",
          `${label} to ${contract.id}@${contract.version}: syscall:clone contract must declare a 'worker' entry parameter`,
          target,
          "declared 'worker' parameter in syscall:clone contract",
          "no 'worker' parameter declared",
          "declare the worker entrypoint parameter as 'worker' and pass a verified routine entry VA",
        ),
      };
    }
    const argParam = contract.abi.params.find((p) => p.name === "arg") ?? null;
    if (argParam === null) {
      return {
        ok: false,
        violation: badCall(
          "contract-violation",
          insn,
          "worker arg verification",
          `${label} to ${contract.id}@${contract.version}: syscall:clone contract must declare an 'arg' parameter`,
          target,
          "declared 'arg' parameter in syscall:clone contract",
          "no 'arg' parameter declared",
          "declare the worker argument parameter as 'arg' in the syscall:clone contract",
        ),
      };
    }
    const workerVal = state.regs[archGprIndex(arch, workerParam.reg)] as RegVal;
    if (!isInt(workerVal) || workerVal.lo !== workerVal.hi) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          "worker entry verification",
          `${label} to ${contract.id}@${contract.version}: worker entrypoint ${workerParam.reg} must be a statically proven constant verified routine entry VA`,
          target,
          `${workerParam.reg}: constant VA of a verified routine entry`,
          `${workerParam.reg}: ${describeRegVal(workerVal)}`,
          `load the exact entry VA of a verified routine into ${workerParam.reg} before calling ${contract.id}`,
        ),
      };
    }
    const workerVa = workerVal.lo;
    const resolvedWorker = resolveVerifiedWorkerEntry(
      workerVa,
      target.rangeId,
      profile,
      callSiteEnv !== null ? callSiteEnv.callCtx : null,
    );
    if (resolvedWorker.kind !== "ok") {
      const reason =
        resolvedWorker.kind === "ambiguous"
          ? `worker entrypoint 0x${workerVa.toString(16)} matches multiple registered targets`
          : `worker entrypoint 0x${workerVa.toString(16)} is not a verified routine entry VA`;
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          "worker entry verification",
          `${label} to ${contract.id}@${contract.version}: ${reason}`,
          target,
          `${workerParam.reg}: unique entry VA of a verified routine in the call-target table`,
          `${workerParam.reg}: 0x${workerVa.toString(16)} (${resolvedWorker.kind})`,
          `register and verify a unique worker routine in the call-target table and pass its exact allowed entry VA in ${workerParam.reg}`,
        ),
      };
    }
    const workerTarget = resolvedWorker.target;
    const workerContract = workerTarget.contract;
    const workerProfile = resolvedWorker.workerProfile;
    const workerLabel = `${workerContract.id}@${workerContract.version}`;

    const shadowedWorkerParam = findShadowedParamRegister(workerContract);
    if (shadowedWorkerParam !== null) {
      return {
        ok: false,
        violation: badCall(
          "contract-violation",
          insn,
          "worker parameter naming",
          `${label} to ${contract.id}@${contract.version}: worker ${workerLabel} has parameter "${shadowedWorkerParam.paramName}" (${shadowedWorkerParam.paramReg}) shadowing a register name`,
          workerTarget,
          "worker parameter names distinct from architectural register names",
          `parameter "${shadowedWorkerParam.paramName}" on ${shadowedWorkerParam.paramReg}`,
          `rename parameter "${shadowedWorkerParam.paramName}" in ${workerLabel} contract.json`,
        ),
      };
    }
    if (workerContract.memory.disjoint_pairs.length > 0) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          "worker parameter preconditions",
          `${label} to ${contract.id}@${contract.version}: worker ${workerLabel} declares disjoint_pairs, which cannot be satisfied by single-argument thread spawn`,
          workerTarget,
          "worker contract with no disjoint_pairs",
          `disjoint_pairs count=${String(workerContract.memory.disjoint_pairs.length)}`,
          "spawn a worker routine that accepts at most one argument and has no disjoint_pairs",
        ),
      };
    }

    const stackParam = contract.abi.params.find((p) => p.name === "stack_bytes") ?? null;
    if (stackParam !== null) {
      const stackVal = state.regs[archGprIndex(arch, stackParam.reg)] as RegVal;
      if (!isInt(stackVal) || workerContract.abi.stack_bytes > stackVal.lo) {
        return {
          ok: false,
          violation: badCall(
            "stack-imbalance",
            insn,
            "worker stack budget",
            `${label} to ${contract.id}@${contract.version}: worker ${workerLabel} requires ${String(workerContract.abi.stack_bytes)} stack bytes, exceeding spawn ${stackParam.reg} lower bound`,
            workerTarget,
            `${stackParam.reg} >= ${String(workerContract.abi.stack_bytes)}`,
            `${stackParam.reg}: ${describeRegVal(stackVal)}, worker stack_bytes=${String(workerContract.abi.stack_bytes)}`,
            `pass a stack_bytes value in ${stackParam.reg} at least as large as ${workerLabel}'s declared stack_bytes`,
          ),
        };
      }
    }

    const workerArgReg = arch.id === "linux-aarch64" ? "x0" : "rdi";
    const argVal = state.regs[archGprIndex(arch, argParam.reg)] as RegVal;

    if (workerContract.abi.params.length > 1) {
      return {
        ok: false,
        violation: badCall(
          "contract-precondition-failed",
          insn,
          "worker parameter preconditions",
          `${label} to ${contract.id}@${contract.version}: worker ${workerLabel} declares ${String(workerContract.abi.params.length)} parameters, but thread spawn only populates ${workerArgReg}`,
          workerTarget,
          `worker taking 0 or 1 parameter in ${workerArgReg}`,
          `worker declares ${String(workerContract.abi.params.length)} parameters`,
          `spawn a worker routine that accepts at most one parameter in ${workerArgReg}`,
        ),
      };
    }

    if (workerContract.abi.params.length === 1) {
      const wParam = workerContract.abi.params[0]!;
      if (wParam.reg !== workerArgReg) {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            "worker parameter preconditions",
            `${label} to ${contract.id}@${contract.version}: worker ${workerLabel} expects parameter ${wParam.name} in ${wParam.reg}, but thread spawn passes arg in ${workerArgReg}`,
            workerTarget,
            `worker parameter in ${workerArgReg}`,
            `worker parameter ${wParam.name} in ${wParam.reg}`,
            `declare the worker's single parameter in ${workerArgReg}`,
          ),
        };
      }
      if (wParam.kind === "f32" || wParam.kind === "f64" || wParam.kind === "vec4f") {
        return {
          ok: false,
          violation: badCall(
            "contract-precondition-failed",
            insn,
            "worker parameter preconditions",
            `${label} to ${contract.id}@${contract.version}: worker ${workerLabel} takes ${wParam.kind} parameter ${wParam.name}, which thread spawn cannot pass via ${workerArgReg}`,
            workerTarget,
            `GPR int or ptr parameter in ${workerArgReg}`,
            `${wParam.kind} parameter ${wParam.name}`,
            `pass scalar/pointer arguments via ${workerArgReg} instead of a ${wParam.kind} register`,
          ),
        };
      }
      if (wParam.kind === "int") {
        const wCalleeClamped = intParamClampedMax(wParam.width, wParam.max, workerProfile, wParam.signed);
        const wCallerClamped = intParamClampedMax(wParam.width, wParam.max, profile, wParam.signed);
        const wCalleeMax = wCalleeClamped === null ? UNTRACKABLE_LIMIT : wCalleeClamped;
        const wCallerMax = wCallerClamped === null ? UNTRACKABLE_LIMIT : wCallerClamped;
        const wMaxAllowed = wCalleeMax < wCallerMax ? wCalleeMax : wCallerMax;
        const wMaxLabel = wMaxAllowed === UNTRACKABLE_LIMIT ? String(MAX_TRACKED) : String(wMaxAllowed);
        let wLo: number;
        let wHi: number;
        if (isInt(argVal)) {
          wLo = argVal.lo;
          wHi = argVal.hi;
        } else if (
          wParam.signed &&
          isSInt(argVal) &&
          (wParam.width === 64
            ? argVal.width === 64
            : wParam.width === 32
              ? argVal.width === 32 || (argVal.width === 64 && argVal.lo >= -2147483648 && argVal.hi <= 2147483647)
              : argVal.lo >= signedWidthMin(wParam.width) && argVal.hi <= signedWidthMax(wParam.width))
        ) {
          wLo = argVal.lo;
          wHi = argVal.hi;
        } else {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              "worker parameter preconditions",
              `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) does not satisfy integer parameter ${wParam.name} (${wParam.reg}) of worker ${workerLabel}`,
              workerTarget,
              `${argParam.reg} -> ${wParam.reg} (${wParam.name}): int [${String(wParam.min)}, ${wMaxLabel}]`,
              `${argParam.reg}: ${describeRegVal(argVal)}`,
              `pass an integer proven within [${String(wParam.min)}, ${wMaxLabel}] in ${argParam.reg}`,
            ),
          };
        }
        if (wLo < wParam.min || wHi > wMaxAllowed) {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              "worker parameter preconditions",
              `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) range [${String(wLo)}, ${String(wHi)}] exceeds worker ${workerLabel} parameter ${wParam.name} [${String(wParam.min)}, ${String(wMaxAllowed)}]`,
              workerTarget,
              `${argParam.reg} -> ${wParam.reg} (${wParam.name}): int [${String(wParam.min)}, ${wMaxLabel}]`,
              `${argParam.reg}: int [${String(wLo)}, ${String(wHi)}]`,
              `guard ${argParam.reg} within [${String(wParam.min)}, ${wMaxLabel}] before spawning ${workerLabel}`,
            ),
          };
        }
      } else if (wParam.kind === "ptr" || wParam.kind === "struct_ptr") {
        if (!isPtr(argVal)) {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              "worker parameter preconditions",
              `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) is not a proven pointer for worker ${workerLabel} pointer parameter ${wParam.name} (${wParam.reg})`,
              workerTarget,
              `${argParam.reg} -> ${wParam.reg} (${wParam.name}): ptr in regions=[${wParam.regions.join(",")}] access=${wParam.access}`,
              `${argParam.reg}: ${describeRegVal(argVal)}`,
              `pass a proven non-stack pointer into [${wParam.regions.join(", ")}] in ${argParam.reg} instead of a scalar address`,
            ),
          };
        }
        if (argVal.nullable && !wParam.nullable) {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              "worker parameter preconditions",
              `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) may be null for non-null worker ${workerLabel} parameter ${wParam.name} (${wParam.reg})`,
              workerTarget,
              `${argParam.reg} -> ${wParam.reg} (${wParam.name}): non-null ptr`,
              `${argParam.reg}: ${describeRegVal(argVal)}`,
              `guard ${argParam.reg} for null before spawning ${workerLabel}`,
            ),
          };
        }
        const wSpan = evalConstSpan(wParam.span_bytes);
        if (wSpan === null) {
          return {
            ok: false,
            violation: badCall(
              "contract-precondition-failed",
              insn,
              "worker parameter preconditions",
              `${label} to ${contract.id}@${contract.version}: span_bytes for worker ${workerLabel} pointer parameter ${wParam.name} (${wParam.reg}) cannot be bounded without extra parameter registers`,
              workerTarget,
              `constant-bounded span_bytes for ${wParam.reg} (${wParam.name})`,
              `${argParam.reg}: ${describeRegVal(argVal)}; span expression depends on unpassed register`,
              `declare a constant span_bytes on worker ${workerLabel}'s single pointer parameter ${wParam.name}`,
            ),
          };
        }
        const wCandidateBases = ptrBases(argVal);
        for (let bi = 0; bi < wCandidateBases.length; bi++) {
          const candidateBase = wCandidateBases[bi] as string;
          const logicalBase = regionLogicalId(candidateBase);
          if (logicalBase === "stack" || ptrIsNonEscaping(state, argVal)) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                "worker parameter preconditions",
                `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) points to a non-escaping stack or no_capture region, which does not outlive spawned worker ${workerLabel}`,
                workerTarget,
                `${argParam.reg} -> ${wParam.reg} (${wParam.name}): non-stack, non-no_capture pointer in [${wParam.regions.join(",")}]`,
                `${argParam.reg}: region="${logicalBase}"`,
                `pass a shared non-stack buffer pointer (not a caller stack slot or no_capture parameter) in ${argParam.reg}`,
              ),
            };
          }
          if ((wParam.regions as readonly string[]).indexOf(logicalBase) < 0) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                "worker parameter preconditions",
                `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) points to "${logicalBase}", which is not in worker ${workerLabel} allowed regions [${wParam.regions.join(",")}]`,
                workerTarget,
                `${argParam.reg} -> ${wParam.reg} (${wParam.name}) in regions=[${wParam.regions.join(",")}]`,
                `${argParam.reg}: region="${logicalBase}"`,
                `pass a pointer into one of [${wParam.regions.join(", ")}] in ${argParam.reg}`,
              ),
            };
          }
          if (wParam.access !== "read" && !regionWritable(state, candidateBase)) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                "worker parameter preconditions",
                `${label} to ${contract.id}@${contract.version}: worker ${workerLabel} parameter ${wParam.name} (${wParam.reg}) requires ${wParam.access} access, but region "${logicalBase}" is read-only`,
                workerTarget,
                `${argParam.reg} -> ${wParam.reg} (${wParam.name}): writable region (${wParam.access})`,
                `${argParam.reg}: read-only region "${logicalBase}"`,
                `pass a writable non-stack buffer in ${argParam.reg} instead of read-only "${logicalBase}"`,
              ),
            };
          }
          const rawBaseAlign = regionBaseAlign(state, candidateBase);
          const effAlign = effectiveMemAlign(
            rawBaseAlign,
            ptrOffAlign(argVal),
            argVal.align ?? MAX_ALIGN,
            ptrAbsAlign(argVal),
            0,
            0,
            0,
          );
          if (wParam.align > 1 && effAlign < wParam.align) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                "worker parameter preconditions",
                `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) is not proven ${String(wParam.align)}-byte aligned for worker ${workerLabel} parameter ${wParam.name}`,
                workerTarget,
                `${argParam.reg} -> ${wParam.reg} (${wParam.name}): align >= ${String(wParam.align)}`,
                `${argParam.reg}: region="${logicalBase}" effAlign=${String(effAlign)} baseAlign=${String(rawBaseAlign)} offAlign=${String(ptrOffAlign(argVal))} off=[${String(argVal.offLo)}, ${String(argVal.offHi)}]`,
                `pass a ${String(wParam.align)}-byte aligned pointer at a multiple-of-${String(wParam.align)} offset in ${argParam.reg}`,
              ),
            };
          }
          const region = regionLength(state, candidateBase, arch);
          if (region === null) {
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                "worker parameter preconditions",
                `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) points to region "${logicalBase}" with no declared span for worker ${workerLabel}`,
                workerTarget,
                `${argParam.reg} -> ${wParam.reg} (${wParam.name}): region with proven byte span`,
                `${argParam.reg}: region="${logicalBase}" has no declared span`,
                `pass a pointer into a bounded non-stack region in ${argParam.reg}`,
              ),
            };
          }
          const wSub = provePtrSubSliceInRegion(
            state,
            argVal,
            candidateBase,
            region,
            wSpan.lo,
            wSpan.hi,
            wSpan.maxMinusLen,
          );
          if (!wSub.ok) {
            const walked = wSub.walked;
            if (wSub.kind === "underflow" || wSub.kind === "capacity" || wSub.kind === "unreachable") {
              return {
                ok: false,
                violation: badCall(
                  "contract-precondition-failed",
                  insn,
                  "worker parameter preconditions",
                  `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) span [${String(walked.offLo)}, ${String(walked.offHi + wSpan.hi)}) can exceed region "${logicalBase}" capacity (${String(region.lenHi)}) for worker ${workerLabel}`,
                  workerTarget,
                  `${argParam.reg} -> ${wParam.reg} (${wParam.name}): span inside [0, ${String(region.lenHi)})`,
                  `${argParam.reg}: span [${String(walked.offLo)}, ${String(walked.offHi + wSpan.hi)}) in region "${logicalBase}" (cap ${String(region.lenHi)})`,
                  `pass a buffer of at least ${String(wSpan.hi)} bytes in ${argParam.reg}`,
                ),
              };
            }
            return {
              ok: false,
              violation: badCall(
                "contract-precondition-failed",
                insn,
                "worker parameter preconditions",
                `${label} to ${contract.id}@${contract.version}: spawn arg (${argParam.reg}) span is not proven inside region "${logicalBase}" length for worker ${workerLabel}`,
                workerTarget,
                `${argParam.reg} -> ${wParam.reg} (${wParam.name}): offset + ${String(wSpan.hi)} <= runtime length of "${logicalBase}"`,
                `${argParam.reg}: off=[${String(walked.offLo)}, ${String(walked.offHi)}], span=${String(wSpan.hi)}, region lenLo=${String(region.lenLo)}`,
                `guard offset + ${String(wSpan.hi)} <= runtime length of "${logicalBase}" before spawning ${workerLabel}`,
              ),
            };
          }
        }
      }
    }
  }

  // 4. Disjointness preconditions
  for (const pair of contract.memory.disjoint_pairs) {
    const regA = pair[0];
    const regB = pair[1];
    const resA = resolveCallParamVal(state, regA, arch, isTailCall);
    const resB = resolveCallParamVal(state, regB, arch, isTailCall);
    const valA = resA.ok ? resA.val : topVal();
    const valB = resB.ok ? resB.val : topVal();
    if (!isPtr(valA) || !isPtr(valB)) {
      return {
        ok: false,
        violation: badCall(
          "aliasing-unproven",
          insn,
          "pointer disjointness",
          `${label} to ${contract.id}@${contract.version}: cannot prove ${regA} and ${regB} disjoint`,
          target,
          `disjoint pointers in (${regA}, ${regB})`,
          `${regA}: ${describeRegVal(valA)}; ${regB}: ${describeRegVal(valB)}`,
          `pass two proven non-overlapping pointers in ${regA} and ${regB}`,
        ),
      };
    }
    const basesA = ptrBases(valA);
    const basesB = ptrBases(valB);
    for (let ai = 0; ai < basesA.length; ai++) {
      const baseA = basesA[ai] as string;
      for (let bi = 0; bi < basesB.length; bi++) {
        const baseB = basesB[bi] as string;
        if (regionLogicalId(baseA) !== regionLogicalId(baseB)) {
          continue;
        }
        // This routine's own live local stack frame lies strictly below `entry_sp`, so it is
        // always disjoint from any caller-provided parameter region (even one in `"stack"`).
        if ((baseA === LOCAL_STACK_REGION) !== (baseB === LOCAL_STACK_REGION)) {
          continue;
        }
        if (baseA !== baseB || isSyntheticRoRegionId(baseA)) {
          if (baseA === baseB || !basesDeclaredDisjoint(callerContract, baseA, baseB)) {
            return {
              ok: false,
              violation: badCall(
                "aliasing-unproven",
                insn,
                "pointer disjointness",
                `${label} to ${contract.id}@${contract.version}: ${regA} and ${regB} both point into "${regionLogicalId(baseA)}" and are not proven disjoint`,
                target,
                `disjoint regions or non-overlapping offsets for (${regA}, ${regB})`,
                `${regA} and ${regB} both reference "${regionLogicalId(baseA)}"`,
                `pass pointers to distinct regions (or declare disjoint_pairs on the caller contract, or use an overlap-safe routine such as memmove)`,
              ),
            };
          }
          continue;
        }
        const spanA = ptrSpans.get(regA);
        const spanB = ptrSpans.get(regB);
        if (spanA === undefined || spanB === undefined) {
          return {
            ok: false,
            violation: badCall(
              "aliasing-unproven",
              insn,
              "pointer disjointness",
              `${label} to ${contract.id}@${contract.version}: missing span bounds to prove ${regA} and ${regB} disjoint`,
              target,
              `bounded spans for both ${regA} and ${regB}`,
              `${regA} span=${spanA === undefined ? "missing" : "known"}, ${regB} span=${spanB === undefined ? "missing" : "known"}`,
              `prove bounded spans on both ${regA} and ${regB} or pass pointers from distinct regions`,
            ),
          };
        }
        // For a multi-base pointer (`bases.length > 1`), `val.offHi` is bounded using the
        // smallest candidate allocation (`minLenHi - span.lo`), which under-approximates
        // possible interior offsets inside any larger candidate allocation `baseA`/`baseB`.
        // Bound each multi-base pointer by that candidate allocation's own full span so an
        // interior pointer into a larger allocation can never wrongly pass `disjoint_pairs`.
        let effOffLoA = valA.offLo;
        let effOffHiA = valA.offHi;
        if (basesA.length > 1) {
          if (baseA === LOCAL_STACK_REGION) {
            effOffLoA = -state.frame.rspOffset;
            effOffHiA = 0;
          } else {
            const regA = regionLength(state, baseA, arch);
            effOffLoA = 0;
            effOffHiA = regA === null ? Infinity : Math.max(valA.offHi, regA.lenHi);
          }
        }
        let effOffLoB = valB.offLo;
        let effOffHiB = valB.offHi;
        if (basesB.length > 1) {
          if (baseB === LOCAL_STACK_REGION) {
            effOffLoB = -state.frame.rspOffset;
            effOffHiB = 0;
          } else {
            const regB = regionLength(state, baseB, arch);
            effOffLoB = 0;
            effOffHiB = regB === null ? Infinity : Math.max(valB.offHi, regB.lenHi);
          }
        }
        const disjoint =
          effOffHiA + spanA.hi <= effOffLoB || effOffHiB + spanB.hi <= effOffLoA;
        if (!disjoint) {
          return {
            ok: false,
            violation: badCall(
              "aliasing-unproven",
              insn,
              "pointer disjointness",
              `${label} to ${contract.id}@${contract.version}: ${regA} [${String(effOffLoA)}, ${String(effOffHiA + spanA.hi)}) may overlap ${regB} [${String(effOffLoB)}, ${String(effOffHiB + spanB.hi)})`,
              target,
              `non-overlapping spans for (${regA}, ${regB})`,
              `${regA}=[${String(effOffLoA)}, ${String(effOffHiA + spanA.hi)}), ${regB}=[${String(effOffLoB)}, ${String(effOffHiB + spanB.hi)})`,
              `separate the offsets of ${regA} and ${regB} so their spans do not overlap, use distinct regions, or call an overlap-safe routine such as memmove`,
            ),
          };
        }
      }
    }
  }

  // 5. Postcondition state update
  const next = copyState(state);
  // Every relational fact that names a register this call rewrites is gone: the copy above carried
  // the caller's relations across a boundary the callee either clobbered or answered in. Clearing
  // here covers the plain call, the tail call, and the IR transfer, which all come through this
  // function, and it covers the return registers as well as `abi.clobbers`.
  let rewritten = 0;
  const noteRewritten = (name: string): void => {
    const idx = archGprIndex(arch, name);
    if (idx >= 0 && idx < 32) rewritten |= 1 << idx;
  };
  for (const name of insn.writesRegs) noteRewritten(name);
  for (const reg of contract.abi.clobbers) noteRewritten(reg);
  for (const ret of contract.abi.returns) noteRewritten(ret.reg);
  for (let r = 0; r < 32; r++) {
    if ((rewritten & (1 << r)) !== 0) clearRegRelationsFor(next, r);
  }
  next.flags = flagsAfterCall(contract, state.flags);
  // The call itself writes the return address at [rsp-8] and the callee may use the red
  // zone under it, so every value a store left below this rsp and every red-zone local stack
  // alias is invalidated; any writable local stack buffer passed to the callee invalidates
  // overlapping spill slots.
  invalidateLocalStackAliasesBelowRsp(next);
  for (let wi = 0; wi < writtenLocalStackRanges.length; wi++) {
    const r = writtenLocalStackRanges[wi]!;
    invalidateOverlappingSpillSlots(next.frame.slots, r.lo, r.hi);
  }
  if (!isTailCall) {
    // Link-register calls (`bl` on AArch64) overwrite the link register (`x30`) regardless of
    // whether the callee contract lists it as a clobber.
    for (const written of insn.writesRegs) {
      const idx = archGprIndex(arch, written);
      if (idx >= 0) {
        next.regs[idx] = topVal();
      }
    }
  }
  const fpRegName = arch.id === "linux-aarch64" ? "x29" : "rbp";
  const preservedSimd = profile.calleeSavedSimd;
  for (const reg of contract.abi.clobbers) {
    const idx = archGprIndex(arch, reg);
    if (idx >= 0) {
      next.regs[idx] = topVal();
      setRegNonEscaping(next, idx, false);
      markWritten(next, idx);
    }
    if (archNormalizeReg(arch, reg) === fpRegName) {
      if (next.frame.dynamicAlign !== undefined) {
        return {
          ok: false,
          violation: badCall(
            "stack-imbalance",
            insn,
            "frame pointer",
            `call to ${contract.id}@${contract.version} clobbers frame pointer ${fpRegName} while ${profile.stackReg} is dynamically aligned`,
            target,
            `${fpRegName} preserved across call`,
            `clobbers includes ${fpRegName}`,
            `restore ${profile.stackReg} from ${fpRegName} before calling ${contract.id}@${contract.version}`,
          ),
        };
      }
      next.frame.fpAnchorDepth = undefined;
    }
    if (preservedSimd.length > 0) {
      const canonSimd =
        arch.id === "linux-aarch64"
          ? archNormalizeReg(arch, reg)
          : reg.toLowerCase().startsWith("ymm") || reg.toLowerCase().startsWith("zmm")
            ? "xmm" + reg.toLowerCase().slice(3)
            : reg.toLowerCase();
      if (preservedSimd.indexOf(canonSimd) >= 0) {
        markSimdRegDirty(next.frame, canonSimd);
      }
    }
  }
  for (const ret of contract.abi.returns) {
    const idx = archGprIndex(arch, ret.reg);
    if (idx < 0) continue;
    markWritten(next, idx);
    if (ret.kind === "ptr_alias") {
      let aliasedNoCapture = false;
      let hasPtrParam = false;
      for (const p of contract.abi.params) {
        if (p.reg === ret.same_as_param && (p.kind === "ptr" || p.kind === "struct_ptr")) {
          hasPtrParam = true;
          if (p.no_capture === true) aliasedNoCapture = true;
          break;
        }
      }
      const resolvedSrc =
        hasPtrParam && !aliasedNoCapture ? resolveCallParamVal(state, ret.same_as_param, arch, isTailCall) : null;
      const srcVal = resolvedSrc !== null && resolvedSrc.ok ? resolvedSrc.val : topVal();
      next.regs[idx] = ptrIsNonEscaping(state, srcVal) ? topVal() : srcVal;
    } else if (ret.kind === "int") {
      // Never clamp a return whose declared maximum exceeds MAX_TRACKED down to MAX_TRACKED:
      // doing so would falsely prove a 64-bit return fits in 32 bits. Only keep an interval
      // when the declared maximum or a bounded `max_param` proves it stays inside [0, MAX_TRACKED].
      let hi: number;
      if (typeof ret.max === "number") {
        hi = ret.max;
      } else if (ret.max === "profile.max_tracked") {
        hi = ret.width < 64 && !ret.signed ? Math.pow(2, ret.width) - 1 : Infinity;
      } else {
        hi = evalIntLimit(ret.max, calleeProfile);
      }
      let maxMinusLen: number | null = null;
      let maxParamGprIdx = -1;
      if (ret.max_param !== undefined) {
        const hasIntParam = contract.abi.params.some((p) => p.reg === ret.max_param && p.kind === "int");
        const resolvedP = hasIntParam ? resolveCallParamVal(state, ret.max_param, arch, isTailCall) : null;
        const paramVal = resolvedP !== null && resolvedP.ok ? resolvedP.val : topVal();
        if (hasIntParam) {
          maxParamGprIdx = archGprIndex(arch, ret.max_param);
        }
        if (isInt(paramVal)) {
          if (paramVal.hi < hi) {
            hi = paramVal.hi;
          }
          maxMinusLen = paramVal.maxMinusLen;
        }
      }
      if (ret.min >= 0 && ret.min <= hi && hi <= MAX_TRACKED) {
        next.regs[idx] = intVal(ret.min, hi, null, maxMinusLen);
        if (
          maxParamGprIdx >= 0 &&
          maxParamGprIdx !== idx &&
          (rewritten & (1 << maxParamGprIdx)) === 0 &&
          isInt(next.regs[maxParamGprIdx] as RegVal)
        ) {
          addRegBound(next, idx, maxParamGprIdx, 0);
        }
      } else {
        next.regs[idx] = topVal();
      }
    } else if (ret.kind === "ptr") {
      // A pointer return names a region, not an offset: the callee may hand back an
      // interior pointer, so the offset stays unknown anywhere inside the region and
      // only the bytes the contract's span guarantees are known readable at it.
      const span = evalSpan(ret.span_bytes, state, arch, isTailCall);
      // Resolve the returned region against every argument this call passes into that
      // region. Keep every distinct candidate base on the returned pointer so later memory
      // accesses, call preconditions, disjointness checks, and return postconditions check
      // every candidate allocation's own permissions and bounds instead of collapsing them
      // onto one base.
      //
      // A `region: "rodata"` return may point into a static read-only segment (for example
      // an AArch64 `adr`/`adrp+add` constant), even when a read parameter admits both
      // `"rodata"` and a writable caller region such as `"scratch"`. Always include a
      // dedicated read-only static region for `"rodata"` returns so argument provenance
      // can never make a returned read-only constant appear writable.
      const sources = pointerReturnSources(state, contract, ret.region, arch, isTailCall);
      let retBase: string | null = null;
      let retBases: string[] | undefined = undefined;
      let retRelated = false;
      let retUnitScale = false;
      let validBounds = true;
      let lenHi = Infinity;
      let maxLenHi = 0;
      let minBaseAlign = Infinity;
      const isStaticRoReturn = ret.region === "rodata";
      const candidateBases: string[] = [];
      let allRelated = true;
      let allUnitScale = true;
      for (const source of sources) {
        if (source.lenLo > source.lenHi) {
          validBounds = false;
        }
        if (source.lenHi < lenHi) {
          lenHi = source.lenHi;
        }
        if (source.lenHi > maxLenHi) {
          maxLenHi = source.lenHi;
        }
        if (source.baseAlign < minBaseAlign) {
          minBaseAlign = source.baseAlign;
        }
        if (!source.related) {
          allRelated = false;
        }
        if (source.scale !== 1 || source.bias !== 0) {
          allUnitScale = false;
        }
        if (candidateBases.indexOf(source.base) < 0) {
          candidateBases.push(source.base);
        }
      }
      let syntheticCapExceeded = false;
      if (isStaticRoReturn && span !== null && span.lo >= 0) {
        // Dedupe synthetic static read-only regions by proven byte length rather than per call
        // site so repeated `rodata`-returning calls do not grow `state.regions` quadratically
        // across flow states. Unreferenced / excess regions are pruned and capped at 16.
        // Preserve argument-derived interior offset ranges (`[0, lenHi - span.lo]`):
        // when `sources` exist, give the synthetic read-only candidate length `lenHi`
        // (matching `offHi = lenHi - span.lo`, so `(lenHi - span.lo) + disp + width <= lenHi`
        // still enforces `disp + width <= span.lo` while keeping full unknown interior
        // offsets for disjointness checks on every argument-derived candidate).
        const baseStaticLen = sources.length > 0 ? lenHi : span.lo;
        if (Number.isFinite(baseStaticLen) && baseStaticLen >= span.lo) {
          // Intern synthetic read-only return regions by exact static length (and cap count)
          // so repeated calls share one immutable region instead of growing state quadratically.
          const internedId = internSyntheticRoRegion(next, baseStaticLen);
          if (internedId !== null) {
            if (candidateBases.indexOf(internedId) < 0) {
              candidateBases.unshift(internedId);
            }
            if (sources.length === 0) {
              lenHi = baseStaticLen;
              maxLenHi = baseStaticLen;
            } else if (baseStaticLen < lenHi) {
              lenHi = baseStaticLen;
            }
            minBaseAlign = 1;
            allRelated = false;
            allUnitScale = false;
          } else {
            // Synthetic region cap exceeded: fail closed to unknown (`topVal`) without falling
            // back to any caller region identity (such as a caller `rodata` parameter).
            syntheticCapExceeded = true;
            validBounds = false;
          }
        }
      }
      if (!syntheticCapExceeded && sources.length === 0 && candidateBases.length === 0) {
        const own = regionLength(state, ret.region, arch);
        if (own !== null) {
          retBase = ret.region;
          retRelated = own.related;
          retUnitScale = own.scale === 1 && own.bias === 0;
          validBounds = own.lenLo <= own.lenHi;
          lenHi = own.lenHi;
          maxLenHi = own.lenHi;
          minBaseAlign = regionBaseAlign(state, ret.region);
        }
      } else if (!syntheticCapExceeded && candidateBases.length > 0) {
        retBase = candidateBases[0] as string;
        retBases = candidateBases.length > 1 ? candidateBases : undefined;
        retRelated = allRelated;
        retUnitScale = allUnitScale;
      }
      if (
        !syntheticCapExceeded &&
        retBase !== null &&
        validBounds &&
        span !== null &&
        span.lo >= 0 &&
        span.lo <= lenHi
      ) {
        const maxOffMinusLen = retRelated && retUnitScale && span.lo > 0 ? -span.lo : null;
        // Alignment is only guaranteed across every candidate source: if any candidate
        // allocation is larger than the guaranteed return span, the callee may return an
        // arbitrary interior offset (alignment 1). Otherwise take the weakest base alignment.
        const guaranteedAlign = maxLenHi > span.lo ? 1 : (Number.isFinite(minBaseAlign) ? clampAlign(minBaseAlign) : 1);
        const retOffAlign = guaranteedAlign === 1 ? 1 : MAX_ALIGN;
        const retAbsAlign = guaranteedAlign === 1 ? 1 : guaranteedAlign;
        next.regs[idx] = ptrVal(
          0,
          lenHi - span.lo,
          maxOffMinusLen,
          retBase,
          ret.nullable,
          retBases,
          guaranteedAlign,
          retOffAlign,
          retAbsAlign,
        );
      } else {
        next.regs[idx] = topVal();
      }
    }
  }

  pruneDeadSyntheticRoRegions(next);

  return {
    ok: true,
    state: normalizeState(next),
    calleeStackBytes: (isTailCall ? 0 : arch.callReturnPushBytes) + contract.abi.stack_bytes,
  };
}


const SYNTHETIC_RO_RETURN_PREFIX = "rodata#ret_";
const MAX_SYNTHETIC_RO_REGIONS = 16;

function collectLiveRegionIds(state: FlowState): Set<string> {
  const live = new Set<string>();
  const addVal = (v: RegVal | undefined): void => {
    if (v === undefined || v.tag !== "ptr") return;
    live.add(v.base);
    if (v.bases !== undefined) {
      for (let i = 0; i < v.bases.length; i++) live.add(v.bases[i]!);
    }
  };
  for (let i = 0; i < state.regs.length; i++) addVal(state.regs[i]);
  for (const slot of state.frame.slots.values()) {
    if (slot.kind === "spill") addVal(slot.value);
  }
  if (state.frame.dynamicAlign !== undefined) {
    for (const slot of state.frame.dynamicAlign.slots.values()) {
      if (slot.kind === "spill") addVal(slot.value);
    }
  }
  if (state.frame.callerSlots !== undefined) {
    for (const cs of state.frame.callerSlots.values()) {
      if (cs.initialized) addVal(cs.value);
    }
  }
  return live;
}

/**
 * Drops dead synthetic `rodata#ret_*` regions no longer referenced by any live register or
 * frame spill slot in `state`, preserving structural sharing when nothing is pruned.
 */
function pruneDeadSyntheticRoRegions(state: FlowState): void {
  let hasSynthetic = false;
  for (let i = 0; i < state.regions.length; i++) {
    if (state.regions[i]!.id.startsWith(SYNTHETIC_RO_RETURN_PREFIX)) {
      hasSynthetic = true;
      break;
    }
  }
  if (!hasSynthetic) return;
  const live = collectLiveRegionIds(state);
  let dropCount = 0;
  for (let i = 0; i < state.regions.length; i++) {
    const id = state.regions[i]!.id;
    if (id.startsWith(SYNTHETIC_RO_RETURN_PREFIX) && !live.has(id)) {
      dropCount += 1;
    }
  }
  if (dropCount === 0) return;
  const kept: RegionState[] = [];
  for (let i = 0; i < state.regions.length; i++) {
    const r = state.regions[i]!;
    if (!r.id.startsWith(SYNTHETIC_RO_RETURN_PREFIX) || live.has(r.id)) {
      kept.push(r);
    }
  }
  state.regions = kept;
}

function internSyntheticRoRegion(state: FlowState, staticLen: number): string | null {
  const staticRoId = SYNTHETIC_RO_RETURN_PREFIX + String(staticLen);
  let syntheticCount = 0;
  for (let ri = 0; ri < state.regions.length; ri++) {
    const id = state.regions[ri]!.id;
    if (id === staticRoId) return staticRoId;
    if (id.startsWith(SYNTHETIC_RO_RETURN_PREFIX)) syntheticCount += 1;
  }
  if (syntheticCount >= MAX_SYNTHETIC_RO_REGIONS) {
    pruneDeadSyntheticRoRegions(state);
    syntheticCount = 0;
    for (let ri = 0; ri < state.regions.length; ri++) {
      const id = state.regions[ri]!.id;
      if (id === staticRoId) return staticRoId;
      if (id.startsWith(SYNTHETIC_RO_RETURN_PREFIX)) syntheticCount += 1;
    }
    if (syntheticCount >= MAX_SYNTHETIC_RO_REGIONS) return null;
  }
  // Copy-on-write so sibling states sharing `state.regions` stay immutable.
  const nextRegions = state.regions.slice();
  nextRegions.push({
    id: staticRoId,
    lenLo: staticLen,
    lenHi: staticLen,
    writable: false,
    related: false,
    drivers: [],
    baseAlign: 1,
  });
  state.regions = nextRegions;
  return staticRoId;
}

/**
 * The caller regions a pointer return may actually name, resolved through the arguments
 * this call passes. A contract that returns a pointer into a region does not say which
 * parameter supplied it, and two parameters of one region share its label while carrying
 * different permissions, so every pointer parameter admitted to that region is a
 * candidate and the result may only keep what all of them agree on.
 */
function pointerReturnSources(
  state: FlowState,
  contract: RoutineContract,
  label: string,
  arch: ArchDescriptor = DEFAULT_ARCH,
  isTailCall: boolean = false,
): { base: string; lenLo: number; lenHi: number; related: boolean; scale: number; bias: number; baseAlign: number }[] {
  const out: { base: string; lenLo: number; lenHi: number; related: boolean; scale: number; bias: number; baseAlign: number }[] = [];
  for (const param of contract.abi.params) {
    if (param.kind !== "ptr" && param.kind !== "struct_ptr") {
      continue;
    }
    if (param.no_capture === true) {
      continue;
    }
    if ((param.regions as readonly string[]).indexOf(label) < 0) {
      continue;
    }
    const resolved = resolveCallParamVal(state, param.reg, arch, isTailCall);
    if (!resolved.ok) {
      continue;
    }
    const arg = resolved.val;
    if (!isPtr(arg)) {
      continue;
    }
    const argBases = ptrBases(arg);
    for (let bi = 0; bi < argBases.length; bi++) {
      const candidateBase = argBases[bi] as string;
      if (candidateBase === LOCAL_STACK_REGION) {
        continue;
      }
      const rawAlign = regionBaseAlign(state, candidateBase);
      const effectiveAlign = arg.align !== undefined && arg.align < rawAlign ? arg.align : rawAlign;
      let existingMatch: { base: string; lenLo: number; lenHi: number; related: boolean; scale: number; bias: number; baseAlign: number } | null = null;
      for (const existing of out) {
        if (existing.base === candidateBase) {
          existingMatch = existing;
          break;
        }
      }
      if (existingMatch !== null) {
        if (effectiveAlign < existingMatch.baseAlign) {
          existingMatch.baseAlign = effectiveAlign;
        }
        continue;
      }
      const region = regionLength(state, candidateBase, arch);
      if (region === null) {
        continue;
      }
      out.push({
        base: candidateBase,
        lenLo: region.lenLo,
        lenHi: region.lenHi,
        related: region.related,
        scale: region.scale,
        bias: region.bias,
        baseAlign: effectiveAlign,
      });
    }
  }
  return out;
}

/**
 * Applies a callee's verified `contract.json` summary at a direct `call` site:
 * capability gate → stack budget & alignment → param preconditions → disjointness → postconditions.
 */
export function applyCallContract(
  state: FlowState,
  insn: DecodedInsn,
  target: CallTarget,
  profile: LeafProfile,
  callerContract: RoutineContract | null = null,
  callSiteEnv: CallSiteVerifyEnv | null = null,
): CallTransferResult {
  return applyContractCall(state, insn, target, profile, false, callerContract, callSiteEnv);
}

/**
 * Verifies a cross-range tail call (`jmp` to a pinned target range) against the callee's
 * contract and the caller's own ABI/contract obligations: balanced stack, restored
 * callee-saved registers, capability gate, callee preconditions, disjointness, callee
 * preservation of callee-saved registers, and caller contract postconditions.
 */
export function applyTailCallContract(
  state: FlowState,
  insn: DecodedInsn,
  target: CallTarget,
  profile: LeafProfile,
  callerContract: RoutineContract | null = null,
  callSiteEnv: CallSiteVerifyEnv | null = null,
): CallTransferResult {
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  for (const name of profile.calleeSaved) {
    const idx = archGprIndex(arch, name);
    const val = state.regs[idx] as RegVal;
    if (val.tag !== "saved" || val.origReg !== idx) {
      return {
        ok: false,
        violation: bad(
          "stack-imbalance",
          insn,
          "callee-saved registers",
          `${name} is not restored to its entry value at this tail call`,
        ),
      };
    }
  }

  const called = applyContractCall(state, insn, target, profile, true, callerContract, callSiteEnv);
  if (called.ok === false) {
    return called;
  }

  for (const name of profile.calleeSaved) {
    const idx = archGprIndex(arch, name);
    const val = called.state.regs[idx] as RegVal;
    if (val.tag !== "saved" || val.origReg !== idx) {
      return {
        ok: false,
        violation: bad(
          "stack-imbalance",
          insn,
          "callee-saved registers",
          `tail call to ${target.contract.id}@${target.contract.version} clobbers callee-saved register ${name}`,
        ),
      };
    }
  }

  if (callerContract !== null) {
    const compat = checkTailCallContractCompat(callerContract, target.contract, called.state, insn, profile);
    if (compat !== null) {
      return { ok: false, violation: compat };
    }
  }

  return called;
}
