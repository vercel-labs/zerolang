/**
 * Shared intra-bundle call graph and subroutine partitioner for single-bundle catalog
 * verification (`src/catalog/verify.ts` and `src/catalog/verify-ir.ts`).
 *
 * Enforces fail-closed structural invariants on any catalog bundle containing direct
 * relative `call` (`E8 rel32` on x86-64, `bl imm26` on AArch64):
 *   1. Audited syscall primitives may not contain `call` instructions.
 *   2. Every `call` must target a decoded instruction boundary inside `[0, byteLength)`.
 *      External targets fail closed with `external-call-not-allowed`; interior targets
 *      fail closed with `entry-into-interior`.
 *   3. Main (entry offset 0 and any declared `allowed_entry_offsets`) and every internal
 *      helper `H > 0` must have pairwise-disjoint intra-procedural instruction sets, and
 *      every helper must enter at its lowest instruction offset.
 *   4. Every non-NOP instruction in the bundle must belong to either main or a reachable
 *      internal helper (`unreachable-instruction` otherwise).
 *   5. The internal-helper call subgraph (`H > 0`) must be a strict DAG with zero edges
 *      back to offset 0 (`call-cycle` otherwise).
 *   6. Direct self-recursion (`0 -> 0`) is admitted ONLY when the contract declares
 *      `termination.kind === "bounded_recursion"`, `abi.recursion`, and
 *      `allowed_entry_offsets: [0]`, to be certified by `verifyBoundedRecursion`.
 */
import { archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { EntryStackResidue } from "../verify/align.ts";
import type { CallTarget } from "../verify/calls.ts";
import { isPureNopPadding } from "../verify/cfg.ts";
import type { RoutineContract } from "./schema.ts";

/** Hard deterministic cap on context-sensitive helper evaluations per bundle verification. */
export const MAX_INTRA_HELPER_EVALS = 512;

export type IntraSubroutine = {
  readonly entryOffset: number;
  readonly isMain: boolean;
  readonly insns: readonly DecodedInsn[];
  readonly indexOf: Map<number, number>;
  /** Distinct byte offsets targeted by `call` instructions inside this subroutine. */
  readonly callTargets: readonly number[];
};

export type IntraBundlePartition = {
  readonly hasCalls: boolean;
  readonly hasSelfRecursion: boolean;
  readonly main: IntraSubroutine;
  readonly helpers: ReadonlyMap<number, IntraSubroutine>;
  readonly helperOffsets: readonly number[];
  /** Bottom-up topological order of internal helpers (callees before callers). */
  readonly helperTopoOrder: readonly number[];
  /** Transitive set of canonical GPRs written by each helper (excluding stack pointer). */
  readonly helperWrittenGprs: ReadonlyMap<number, readonly string[]>;
};

export type IntraBundlePartitionResult =
  | { readonly ok: true; readonly partition: IntraBundlePartition }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly insn: DecodedInsn | null };

function traceSubroutine(
  insns: readonly DecodedInsn[],
  indexOf: ReadonlyMap<number, number>,
  byteLength: number,
  startIndices: readonly number[],
):
  | { readonly ok: true; readonly memberIndices: number[]; readonly callTargets: number[] }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly insn: DecodedInsn } {
  const visited = new Set<number>();
  const stack: number[] = [];
  for (let i = 0; i < startIndices.length; i++) {
    const s = startIndices[i]!;
    if (!visited.has(s)) {
      visited.add(s);
      stack.push(s);
    }
  }
  const callTargetSet = new Set<number>();
  const callTargets: number[] = [];

  while (stack.length > 0) {
    const idx = stack.pop()!;
    const insn = insns[idx]!;
    if (insn.opClass === "call") {
      if (insn.branchTarget !== null && !callTargetSet.has(insn.branchTarget)) {
        callTargetSet.add(insn.branchTarget);
        callTargets.push(insn.branchTarget);
      }
    } else if (insn.branchTarget !== null && insn.branchKind !== "call") {
      const target = insn.branchTarget;
      if (target < 0 || target >= byteLength) {
        return {
          ok: false,
          code: "edge-out-of-range",
          message: `branch target ${String(target)} is outside the bundle's ${String(byteLength)} bytes`,
          insn,
        };
      }
      const tIdx = indexOf.get(target);
      if (tIdx === undefined) {
        return {
          ok: false,
          code: "entry-into-interior",
          message: `branch target 0x${target.toString(16)} is not a decoded instruction boundary`,
          insn,
        };
      }
      if (!visited.has(tIdx)) {
        visited.add(tIdx);
        stack.push(tIdx);
      }
    }

    if (!insn.terminates) {
      if (idx + 1 >= insns.length) {
        return {
          ok: false,
          code: "edge-into-trap",
          message: "control falls through the last instruction of the bundle",
          insn,
        };
      }
      if (!visited.has(idx + 1)) {
        visited.add(idx + 1);
        stack.push(idx + 1);
      }
    }
  }

  const memberIndices = Array.from(visited).sort((a, b) => a - b);
  return { ok: true, memberIndices, callTargets };
}

/**
 * Validates and partitions all intra-bundle calls in `insns` into main and internal DAG helpers.
 */
export function partitionIntraBundleCalls(
  insns: readonly DecodedInsn[],
  indexOf: ReadonlyMap<number, number>,
  byteLength: number,
  contract: RoutineContract,
  arch: ArchDescriptor,
): IntraBundlePartitionResult {
  // Fast path: check for any `call` instruction in the decoded stream.
  let hasAnyCall = false;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.opClass !== "call") continue;
    hasAnyCall = true;
    if (contract.verification_mode === "audited_syscall_primitive") {
      return {
        ok: false,
        code: "external-call-not-allowed",
        message: "audited_syscall_primitive bundles must not contain call instructions",
        insn,
      };
    }
    if (insn.branchTarget === null || insn.branchTarget < 0 || insn.branchTarget >= byteLength) {
      return {
        ok: false,
        code: "external-call-not-allowed",
        message: "catalog bundles must not contain external call instructions",
        insn,
      };
    }
    if (!indexOf.has(insn.branchTarget)) {
      return {
        ok: false,
        code: "entry-into-interior",
        message: `intra-bundle call target 0x${insn.branchTarget.toString(16)} is not a decoded instruction boundary`,
        insn,
      };
    }
  }

  if (!hasAnyCall) {
    if (contract.termination.kind === "bounded_recursion" && contract.abi.recursion === undefined) {
      return {
        ok: false,
        code: "contract-violation",
        message: 'termination.kind "bounded_recursion" requires abi.recursion in contract',
        insn: insns[0] ?? null,
      };
    }
    const mainIndexOf = new Map<number, number>();
    for (let i = 0; i < insns.length; i++) {
      mainIndexOf.set(insns[i]!.offset, i);
    }
    return {
      ok: true,
      partition: {
        hasCalls: false,
        hasSelfRecursion: false,
        main: {
          entryOffset: 0,
          isMain: true,
          insns,
          indexOf: mainIndexOf,
          callTargets: [],
        },
        helpers: new Map<number, IntraSubroutine>(),
        helperOffsets: [],
        helperTopoOrder: [],
        helperWrittenGprs: new Map<number, readonly string[]>(),
      },
    };
  }

  // Trace main from all declared entry offsets.
  const mainStarts: number[] = [];
  for (let i = 0; i < contract.allowed_entry_offsets.length; i++) {
    const off = contract.allowed_entry_offsets[i]!;
    const idx = indexOf.get(off);
    if (idx === undefined) {
      return {
        ok: false,
        code: "entry-into-interior",
        message: `allowed_entry_offsets contains offset ${String(off)}, which is not a decoded instruction boundary`,
        insn: null,
      };
    }
    mainStarts.push(idx);
  }
  const mainTrace = traceSubroutine(insns, indexOf, byteLength, mainStarts);
  if (mainTrace.ok === false) {
    return mainTrace;
  }

  const ownerOf = new Int32Array(insns.length);
  ownerOf.fill(-1);
  for (let i = 0; i < mainTrace.memberIndices.length; i++) {
    ownerOf[mainTrace.memberIndices[i]!] = 0;
  }

  const mainInsns: DecodedInsn[] = [];
  const mainIndexOf = new Map<number, number>();
  for (let i = 0; i < mainTrace.memberIndices.length; i++) {
    const origIdx = mainTrace.memberIndices[i]!;
    const insn = insns[origIdx]!;
    mainIndexOf.set(insn.offset, i);
    mainInsns.push(insn);
  }
  const mainSub: IntraSubroutine = {
    entryOffset: 0,
    isMain: true,
    insns: mainInsns,
    indexOf: mainIndexOf,
    callTargets: mainTrace.callTargets,
  };

  // BFS discovery of internal helpers `H > 0`.
  const helpers = new Map<number, IntraSubroutine>();
  const helperOffsets: number[] = [];
  const queue: number[] = [];
  const queued = new Set<number>();

  for (let i = 0; i < mainTrace.callTargets.length; i++) {
    const t = mainTrace.callTargets[i]!;
    if (t > 0 && !queued.has(t)) {
      queued.add(t);
      queue.push(t);
    }
  }

  for (let q = 0; q < queue.length; q++) {
    const hOff = queue[q]!;
    const hIdx = indexOf.get(hOff);
    if (hIdx === undefined) {
      return {
        ok: false,
        code: "entry-into-interior",
        message: `intra-bundle call target 0x${hOff.toString(16)} is not a decoded instruction boundary`,
        insn: null,
      };
    }
    const hInsn = insns[hIdx]!;
    if (ownerOf[hIdx] !== -1) {
      return {
        ok: false,
        code: "entry-into-interior",
        message: `intra-bundle call target 0x${hOff.toString(16)} overlaps subroutine at 0x${ownerOf[hIdx]!.toString(16)}`,
        insn: hInsn,
      };
    }
    const hTrace = traceSubroutine(insns, indexOf, byteLength, [hIdx]);
    if (hTrace.ok === false) {
      return hTrace;
    }
    if (hTrace.memberIndices.length === 0 || hTrace.memberIndices[0] !== hIdx) {
      return {
        ok: false,
        code: "entry-into-interior",
        message: `internal helper at 0x${hOff.toString(16)} branches before its entry offset`,
        insn: hInsn,
      };
    }
    for (let i = 0; i < hTrace.memberIndices.length; i++) {
      const origIdx = hTrace.memberIndices[i]!;
      const prevOwner = ownerOf[origIdx]!;
      if (prevOwner !== -1) {
        return {
          ok: false,
          code: "entry-into-interior",
          message: `internal helper at 0x${hOff.toString(16)} overlaps subroutine at 0x${prevOwner.toString(16)} at offset 0x${insns[origIdx]!.offset.toString(16)}`,
          insn: insns[origIdx]!,
        };
      }
      ownerOf[origIdx] = hOff;
    }

    const hInsns: DecodedInsn[] = [];
    const hIndexOf = new Map<number, number>();
    for (let i = 0; i < hTrace.memberIndices.length; i++) {
      const origIdx = hTrace.memberIndices[i]!;
      const insn = insns[origIdx]!;
      hIndexOf.set(insn.offset, i);
      hInsns.push(insn);
    }
    helpers.set(hOff, {
      entryOffset: hOff,
      isMain: false,
      insns: hInsns,
      indexOf: hIndexOf,
      callTargets: hTrace.callTargets,
    });
    helperOffsets.push(hOff);

    for (let i = 0; i < hTrace.callTargets.length; i++) {
      const t = hTrace.callTargets[i]!;
      if (t > 0 && !queued.has(t)) {
        queued.add(t);
        queue.push(t);
      }
    }
  }

  // Every non-NOP instruction in the bundle must belong to main or a reachable helper.
  for (let i = 0; i < insns.length; i++) {
    if (ownerOf[i] !== -1) continue;
    const insn = insns[i]!;
    if (isPureNopPadding(insn)) continue;
    return {
      ok: false,
      code: "unreachable-instruction",
      message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} is unreachable from entry or intra-bundle calls`,
      insn,
    };
  }

  // Validate internal-helper call graph is a strict DAG with zero edges to offset 0.
  for (let i = 0; i < helperOffsets.length; i++) {
    const hOff = helperOffsets[i]!;
    const sub = helpers.get(hOff)!;
    for (let j = 0; j < sub.callTargets.length; j++) {
      const target = sub.callTargets[j]!;
      if (target === 0) {
        return {
          ok: false,
          code: "call-cycle",
          message: `internal helper at 0x${hOff.toString(16)} calls entry offset 0; mutual recursion through uncontracted internal helpers is not allowed`,
          insn: sub.insns[0] ?? null,
        };
      }
    }
  }

  // 3-color DFS on helpers to reject cycles and produce bottom-up topological order (callees first).
  const color = new Map<number, number>();
  const helperTopoOrder: number[] = [];
  for (let i = 0; i < helperOffsets.length; i++) {
    const start = helperOffsets[i]!;
    if ((color.get(start) ?? 0) !== 0) continue;
    const dfsStack: { offset: number; nextIdx: number }[] = [{ offset: start, nextIdx: 0 }];
    color.set(start, 1);
    while (dfsStack.length > 0) {
      const top = dfsStack[dfsStack.length - 1]!;
      const sub = helpers.get(top.offset)!;
      if (top.nextIdx < sub.callTargets.length) {
        const callee = sub.callTargets[top.nextIdx]!;
        top.nextIdx += 1;
        const c = color.get(callee) ?? 0;
        if (c === 1) {
          return {
            ok: false,
            code: "call-cycle",
            message: `recursive call cycle among internal helpers involving 0x${callee.toString(16)} is not allowed`,
            insn: sub.insns[0] ?? null,
          };
        }
        if (c === 0) {
          color.set(callee, 1);
          dfsStack.push({ offset: callee, nextIdx: 0 });
        }
      } else {
        color.set(top.offset, 2);
        helperTopoOrder.push(top.offset);
        dfsStack.pop();
      }
    }
  }

  // Compute transitive written GPR set per helper in bottom-up topological order.
  const helperWrittenGprs = new Map<number, readonly string[]>();
  for (let i = 0; i < helperTopoOrder.length; i++) {
    const hOff = helperTopoOrder[i]!;
    const sub = helpers.get(hOff)!;
    const written = new Set<string>();
    for (let k = 0; k < sub.insns.length; k++) {
      const insn = sub.insns[k]!;
      for (let w = 0; w < insn.writesRegs.length; w++) {
        const canon = archNormalizeReg(arch, insn.writesRegs[w]!);
        if (canon !== arch.stackReg && arch.gpr64.indexOf(canon) >= 0) {
          written.add(canon);
        }
      }
    }
    for (let j = 0; j < sub.callTargets.length; j++) {
      const calleeWritten = helperWrittenGprs.get(sub.callTargets[j]!);
      if (calleeWritten !== undefined) {
        for (let w = 0; w < calleeWritten.length; w++) {
          written.add(calleeWritten[w]!);
        }
      }
    }
    helperWrittenGprs.set(hOff, Array.from(written).sort());
  }

  // Check self-recursion contract requirements (`0 -> 0`).
  const hasSelfRecursion = mainSub.callTargets.indexOf(0) >= 0;
  if (hasSelfRecursion) {
    if (contract.abi.recursion === undefined) {
      let selfCallInsn: DecodedInsn | null = null;
      for (let i = 0; i < mainSub.insns.length; i++) {
        const insn = mainSub.insns[i]!;
        if (insn.opClass === "call" && insn.branchTarget === 0) {
          selfCallInsn = insn;
          break;
        }
      }
      return {
        ok: false,
        code: "call-cycle",
        message: "direct recursive call to offset 0 requires abi.recursion in contract",
        insn: selfCallInsn,
      };
    }
    if (contract.termination.kind !== "bounded_recursion") {
      let selfCallInsn: DecodedInsn | null = null;
      for (let i = 0; i < mainSub.insns.length; i++) {
        const insn = mainSub.insns[i]!;
        if (insn.opClass === "call" && insn.branchTarget === 0) {
          selfCallInsn = insn;
          break;
        }
      }
      return {
        ok: false,
        code: "termination-mismatch",
        message: `direct recursive call requires termination.kind "bounded_recursion" (contract declares "${contract.termination.kind}")`,
        insn: selfCallInsn,
      };
    }
    if (contract.allowed_entry_offsets.length !== 1 || contract.allowed_entry_offsets[0] !== 0) {
      return {
        ok: false,
        code: "recursion-unbounded",
        message: "recursive routine must allow entry only at offset 0",
        insn: mainSub.insns[0] ?? null,
      };
    }
  } else if (contract.termination.kind === "bounded_recursion" && contract.abi.recursion === undefined) {
    return {
      ok: false,
      code: "contract-violation",
      message: 'termination.kind "bounded_recursion" requires abi.recursion in contract',
      insn: mainSub.insns[0] ?? null,
    };
  }

  return {
    ok: true,
    partition: {
      hasCalls: true,
      hasSelfRecursion,
      main: mainSub,
      helpers,
      helperOffsets,
      helperTopoOrder,
      helperWrittenGprs,
    },
  };
}

/**
 * Computes the callee's entry stack residue from the caller's entry residue, active caller
 * stack bytes at the call site, and architectural return-address push bytes.
 *
 * Unknown mod-16 alignment (`"mod8_any"` or absent) ALWAYS stays `"mod8_any"`: a `stack_align: 8`
 * contract can never gain a proven 16-byte stack residue by calling a helper.
 */
export function calleeEntryStackResidue(
  callerResidue: EntryStackResidue | undefined,
  callerActiveStack: number,
  callReturnPushBytes: number,
): EntryStackResidue {
  if (callerResidue !== "mod16_0" && callerResidue !== "mod16_8") {
    return "mod8_any";
  }
  const base = callerResidue === "mod16_8" ? 8 : 0;
  const rem = (((base - callerActiveStack - callReturnPushBytes) % 16) + 16) % 16;
  if (rem === 0) return "mod16_0";
  if (rem === 8) return "mod16_8";
  return "mod8_any";
}

/**
 * Builds a synthetic `CallTarget` for a verified internal helper so `verifyBoundedRecursion`
 * and `certifyLoops` see exact helper stack usage and clobbered registers.
 */
export function makeSyntheticHelperCallTarget(
  helperOffset: number,
  parentContract: RoutineContract,
  stackBytes: number,
  clobberedGprs: readonly string[],
): CallTarget {
  const clobbers: string[] = [];
  for (let i = 0; i < clobberedGprs.length; i++) {
    const r = clobberedGprs[i]!;
    if (clobbers.indexOf(r) < 0) clobbers.push(r);
  }
  if (parentContract.abi.clobbers.indexOf("flags") >= 0 && clobbers.indexOf("flags") < 0) {
    clobbers.push("flags");
  }
  const helperContract: RoutineContract = {
    ...parentContract,
    id: `${parentContract.id}#helper_0x${helperOffset.toString(16)}`,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [],
      clobbers,
      preserves: [],
      stack_bytes: stackBytes,
      stack_align: 8,
    },
  };
  return {
    rangeId: `$helper:0x${helperOffset.toString(16)}`,
    entryVa: helperOffset,
    allowedOffsets: [0],
    contract: helperContract,
    callees: [],
  };
}
