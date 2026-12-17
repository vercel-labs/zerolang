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
import {
  validateContract,
  type IntLimit,
  type RoutineContract,
  type SpanExpr,
} from "../catalog/schema.ts";
import type { Violation } from "./cfg.ts";
import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import {
  MAX_TRACKED,
  clobberBelowRsp,
  copyState,
  flagsMention,
  intVal,
  isInt,
  isPtr,
  normalizeState,
  ptrVal,
  regIndex,
  topVal,
  type FlagFact,
  type FlowState,
  type RegVal,
} from "./domain.ts";
import { REG64, type LeafProfile } from "./isa-profile.ts";

export type CallTarget = {
  rangeId: string;
  entryVa: number;
  allowedOffsets: readonly number[];
  contract: RoutineContract;
  callees: readonly string[];
};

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
 * The alignment, in bytes, that the input buffer's base address is proven to have.
 *
 * The host maps the buffer at the end of a read-only run (`native/guest-exec.c`), so its
 * base address sits at an arbitrary byte residue within a page. Nothing in the model
 * proves more than byte alignment, and a buffer-relative offset that is a multiple of
 * `align` says nothing about the address itself.
 */
const INPUT_BASE_ALIGN = 1;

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

/** Resolves a direct `call rel32` instruction to its pinned target range and contract. */
export function resolveCallTarget(insn: DecodedInsn, ctx: CallContext | null): CallResolveResult {
  if (insn.branchTarget === null) {
    return {
      ok: false,
      violation: bad("edge-out-of-range", insn, "call target", "call instruction has no direct relative target"),
    };
  }
  if (ctx === null) {
    return {
      ok: false,
      violation: bad(
        "edge-out-of-range",
        insn,
        "call target table",
        "direct call requires a pinned call-target table; standalone leaves have no callees",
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
            "allowed call entry",
            `call target VA 0x${targetVa.toString(16)} enters ${target.rangeId} at disallowed offset +${String(offsetInTarget)}`,
          ),
        };
      }
      if (target.rangeId === ctx.callerRangeId) {
        return {
          ok: false,
          violation: bad(
            "call-cycle",
            insn,
            "acyclic call graph",
            `direct recursive call to ${target.rangeId} is not allowed`,
          ),
        };
      }
      return { ok: true, target };
    }
  }

  return {
    ok: false,
    violation: bad(
      "edge-out-of-range",
      insn,
      "pinned call target",
      `call target VA 0x${targetVa.toString(16)} does not match any pinned range in the profile`,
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
    return bad(
      "call-cycle",
      firstCallInsn,
      "acyclic call graph",
      "inter-range call graph contains a cycle (direct or mutual recursion is not allowed)",
    );
  }
  return null;
}

/** GPRs overwritten by calling `contract` (used by loop termination certification). */
export function callWritesRegs(contract: RoutineContract): string[] {
  const out: string[] = [];
  for (const r of contract.abi.clobbers) {
    if (REG64.indexOf(r) >= 0 && out.indexOf(r) < 0) {
      out.push(r);
    }
  }
  for (const ret of contract.abi.returns) {
    if (REG64.indexOf(ret.reg) >= 0 && out.indexOf(ret.reg) < 0) {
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
  for (const reg of callWritesRegs(contract)) {
    if (flagsMention(flags, regIndex(reg))) {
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

function evalSpan(expr: SpanExpr, state: FlowState): SpanBounds | null {
  if (expr.op === "const") {
    return { lo: expr.value, hi: expr.value, maxMinusLen: null };
  }
  if (expr.op === "param") {
    const idx = regIndex(expr.reg);
    if (idx < 0) return null;
    const val = state.regs[idx] as RegVal;
    if (!isInt(val) || val.lo < 0) {
      return null;
    }
    return { lo: val.lo, hi: val.hi, maxMinusLen: val.maxMinusLen };
  }
  const a = evalSpan(expr.a, state);
  const b = evalSpan(expr.b, state);
  if (a === null || b === null) {
    return null;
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

/**
 * Applies a callee's verified `contract.json` summary at a direct `call` site:
 * capability gate → stack budget & alignment → param preconditions → disjointness → postconditions.
 */
export function applyCallContract(
  state: FlowState,
  insn: DecodedInsn,
  target: CallTarget,
  profile: LeafProfile,
): CallTransferResult {
  const contract = target.contract;

  // 1. Side-effect capability gate
  if (profile.allowedSideEffects.indexOf(contract.memory.side_effect_class) < 0) {
    return {
      ok: false,
      violation: bad(
        "capability-denied",
        insn,
        "side-effect capability",
        `call to ${contract.id}@${contract.version} requires "${contract.memory.side_effect_class}", which profile "${profile.id}" denies`,
      ),
    };
  }
  if (contract.isa_profile === "zerolang-simd-v1" && profile.id !== "zerolang-simd-v1" && profile.id !== "zerolang-module-v1") {
    return {
      ok: false,
      violation: bad(
        "capability-denied",
        insn,
        "ISA profile capability",
        `call to ${contract.id}@${contract.version} requires profile "zerolang-simd-v1", which profile "${profile.id}" denies`,
      ),
    };
  }

  // 2. Stack budget and alignment check
  const callerStackBytes = state.frame.frameAlloc;
  const totalStack = callerStackBytes + 8 + contract.abi.stack_bytes;
  if (totalStack > profile.maxStackBytes) {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "stack budget",
        `call to ${contract.id}@${contract.version} requires ${String(totalStack)} stack bytes; profile limit is ${String(profile.maxStackBytes)}`,
      ),
    };
  }
  // The caller was entered by a `call` (the host stub aligns stack_top to 16 and enters
  // with `callq`), so the 8-byte return address is at [rsp] and the call site is 8 bytes
  // further down than the current rsp: the site is 16-byte aligned exactly when the
  // depth of rsp below the entry is 8 modulo 16. The peak the frame reached is not the
  // depth `rsp` sits at when an `add rsp` released part of it.
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  const preCallResidue = (state.frame.rspOffset + arch.callReturnPushBytes) % arch.stackAlignBytes;
  if (contract.abi.stack_align === arch.stackAlignBytes && preCallResidue !== 0) {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "stack alignment",
        `call to ${contract.id}@${contract.version} requires ${String(arch.stackAlignBytes)}-byte stack alignment at the call; ` +
          `the return address and ${String(state.frame.rspOffset)} bytes of frame leave ${profile.stackReg} ` +
          `${String(preCallResidue)} bytes past a ${String(arch.stackAlignBytes)}-byte boundary`,
      ),
    };
  }

  // 3. Parameter preconditions
  const ptrSpans = new Map<string, SpanBounds>();
  for (const param of contract.abi.params) {
    if (param.kind === "f32" || param.kind === "vec4f") {
      if (profile.id !== "zerolang-simd-v1" && profile.id !== "zerolang-module-v1") {
        return {
          ok: false,
          violation: bad(
            "capability-denied",
            insn,
            "float parameter ABI",
            `call to ${contract.id}@${contract.version} takes ${param.kind} parameter ${param.name} (${param.reg}), which profile "${profile.id}" does not support`,
          ),
        };
      }
      continue;
    }
    const idx = regIndex(param.reg);
    const val = state.regs[idx] as RegVal;

    if (param.kind === "int") {
      if (!isInt(val)) {
        return {
          ok: false,
          violation: bad(
            "contract-precondition-failed",
            insn,
            "call precondition",
            `call to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) has no proven integer bound`,
          ),
        };
      }
      const maxAllowed = evalIntLimit(param.max, profile);
      if (val.lo < param.min || val.hi > maxAllowed) {
        return {
          ok: false,
          violation: bad(
            "contract-precondition-failed",
            insn,
            "call precondition",
            `call to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) range [${String(val.lo)}, ${String(val.hi)}] exceeds [${String(param.min)}, ${String(maxAllowed)}]`,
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
        violation: bad(
          "contract-precondition-failed",
          insn,
          "call precondition",
          `call to ${contract.id}@${contract.version}: pointer parameter ${param.name} (${param.reg}) is not a proven pointer`,
        ),
      };
    }
    if ((param.regions as readonly string[]).indexOf(val.base) < 0) {
      return {
        ok: false,
        violation: bad(
          "contract-precondition-failed",
          insn,
          "call precondition",
          `call to ${contract.id}@${contract.version}: pointer ${param.name} (${param.reg}) points to "${val.base}", which is not in allowed regions`,
        ),
      };
    }
    if (val.base === "buf" && param.access !== "read") {
      return {
        ok: false,
        violation: bad(
          "contract-precondition-failed",
          insn,
          "call precondition",
          `call to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) requires ${param.access} access, but input buffer "buf" is read-only`,
        ),
      };
    }
    if (
      param.align > 1 &&
      (param.align > INPUT_BASE_ALIGN || val.offLo !== val.offHi || val.offLo % param.align !== 0)
    ) {
      return {
        ok: false,
        violation: bad(
          "contract-precondition-failed",
          insn,
          "call precondition",
          `call to ${contract.id}@${contract.version}: parameter ${param.name} (${param.reg}) ` +
            `is not proven ${String(param.align)}-byte aligned: the input buffer's base address ` +
            `has no proven alignment`,
        ),
      };
    }

    const span = evalSpan(param.span_bytes, state);
    if (span === null) {
      return {
        ok: false,
        violation: bad(
          "contract-precondition-failed",
          insn,
          "call precondition",
          `call to ${contract.id}@${contract.version}: span for pointer ${param.name} (${param.reg}) cannot be bounded`,
        ),
      };
    }
    if (val.offLo < 0 || val.offHi + span.hi > profile.maxInputBytes) {
      return {
        ok: false,
        violation: bad(
          "contract-precondition-failed",
          insn,
          "call precondition",
          `call to ${contract.id}@${contract.version}: pointer ${param.name} (${param.reg}) span [${String(val.offLo)}, ${String(val.offHi + span.hi)}) can exceed buffer capacity`,
        ),
      };
    }
    const guardedByLenLo = val.offHi + span.hi <= state.lenLo;
    const guardedBySpanRel = val.offLo === 0 && val.offHi === 0 && span.maxMinusLen !== null && span.maxMinusLen <= 0;
    const guardedByPtrRel =
      val.maxOffMinusLen !== null && span.lo === span.hi && val.maxOffMinusLen + span.hi <= 0;
    if (span.hi > 0 && !guardedByLenLo && !guardedBySpanRel && !guardedByPtrRel) {
      return {
        ok: false,
        violation: bad(
          "contract-precondition-failed",
          insn,
          "call precondition",
          `call to ${contract.id}@${contract.version}: pointer ${param.name} (${param.reg}) span is not proven inside the input length`,
        ),
      };
    }
    ptrSpans.set(param.reg, span);
  }

  // 4. Disjointness preconditions
  for (const pair of contract.memory.disjoint_pairs) {
    const regA = pair[0];
    const regB = pair[1];
    const valA = state.regs[regIndex(regA)] as RegVal;
    const valB = state.regs[regIndex(regB)] as RegVal;
    if (!isPtr(valA) || !isPtr(valB)) {
      return {
        ok: false,
        violation: bad(
          "aliasing-unproven",
          insn,
          "pointer disjointness",
          `call to ${contract.id}@${contract.version}: cannot prove ${regA} and ${regB} disjoint`,
        ),
      };
    }
    if (valA.base === valB.base) {
      const spanA = ptrSpans.get(regA);
      const spanB = ptrSpans.get(regB);
      if (spanA === undefined || spanB === undefined) {
        return {
          ok: false,
          violation: bad(
            "aliasing-unproven",
            insn,
            "pointer disjointness",
            `call to ${contract.id}@${contract.version}: missing span bounds to prove ${regA} and ${regB} disjoint`,
          ),
        };
      }
      const disjoint =
        valA.offHi + spanA.hi <= valB.offLo || valB.offHi + spanB.hi <= valA.offLo;
      if (!disjoint) {
        return {
          ok: false,
          violation: bad(
            "aliasing-unproven",
            insn,
            "pointer disjointness",
            `call to ${contract.id}@${contract.version}: ${regA} [${String(valA.offLo)}, ${String(valA.offHi + spanA.hi)}) may overlap ${regB} [${String(valB.offLo)}, ${String(valB.offHi + spanB.hi)})`,
          ),
        };
      }
    }
  }

  // 5. Postcondition state update
  const next = copyState(state);
  next.flags = flagsAfterCall(contract, state.flags);
  // The call itself writes the return address at [rsp-8] and the callee may use the red
  // zone under it, so every value a store left below this rsp is gone.
  clobberBelowRsp(next.frame);
  for (const reg of contract.abi.clobbers) {
    const idx = regIndex(reg);
    if (idx >= 0) {
      next.regs[idx] = topVal();
    }
  }
  for (const ret of contract.abi.returns) {
    const idx = regIndex(ret.reg);
    if (idx < 0) continue;
    if (ret.kind === "ptr_alias") {
      next.regs[idx] = state.regs[regIndex(ret.same_as_param)] as RegVal;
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
        hi = evalIntLimit(ret.max, profile);
      }
      let maxMinusLen: number | null = null;
      if (ret.max_param !== undefined) {
        const paramVal = state.regs[regIndex(ret.max_param)] as RegVal;
        if (isInt(paramVal)) {
          if (paramVal.hi < hi) {
            hi = paramVal.hi;
          }
          maxMinusLen = paramVal.maxMinusLen;
        }
      }
      if (ret.min >= 0 && ret.min <= hi && hi <= MAX_TRACKED) {
        next.regs[idx] = intVal(ret.min, hi, null, maxMinusLen);
      } else {
        next.regs[idx] = topVal();
      }
    } else if (ret.kind === "ptr") {
      // A pointer return names a region, not an offset: the callee may hand back an
      // interior pointer, so the offset stays unknown anywhere inside the region and
      // only the bytes the contract's span guarantees are known readable at it.
      const span = evalSpan(ret.span_bytes, state);
      if (
        ret.region === "buf" &&
        !ret.nullable &&
        span !== null &&
        span.lo >= 0 &&
        span.lo <= profile.maxInputBytes
      ) {
        const maxOffMinusLen = span.lo > 0 ? -span.lo : null;
        next.regs[idx] = ptrVal(
          0,
          profile.maxInputBytes - span.lo,
          maxOffMinusLen,
          ret.region,
          ret.nullable,
        );
      } else {
        next.regs[idx] = topVal();
      }
    }
  }

  return {
    ok: true,
    state: normalizeState(next),
    calleeStackBytes: 8 + contract.abi.stack_bytes,
  };
}
