/**
 * Standalone, read-only register liveness, clobber-set, and ABI summary analyzer for
 * decoded `linux-x86_64` and `linux-aarch64` routines.
 *
 * Unlike `infer-contract`, this analyzer does not require full abstract-interpretation
 * leaf verification to succeed, so it works on arbitrary decoded `.hex` routines and
 * foreign ELF64 function symbols. It runs Kildall (1973) monotone worklist dataflow over
 * basic blocks for:
 *   1. Backward register liveness (`live_in` at routine entry),
 *   2. Forward x86-64 `vzeroupper` upper-SIMD hygiene (`simd_upper_clobbers`), and
 *   3. Forward stack-depth & callee-saved slot restoration (`stack_bytes`,
 *      `callee_saved_restored`, `callee_saved_clobbered`) across arbitrary branching,
 *      balanced-stack loops, and multi-return CFGs.
 *
 * When a routine contains an indirect branch, an unmodeled external call, a syscall, a
 * non-constant or join-conflicting stack pointer, a possibly-aliasing store while saved
 * slots are live, or exceeds the deterministic work budget, it fails closed by setting
 * `complete: false`, `unknown_clobbers: true`, and `callee_saved_restored: "unknown"`.
 */
import { archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";

export type ClobberAbiId = "sysv" | "aapcs64" | "go-internal" | "go-abi0";

export type MemoryEffectKind = "none" | "read" | "write" | "readwrite" | "atomic";

export type ClobberReport = {
  readonly target: string;
  readonly abi: ClobberAbiId;
  readonly instructions: number;
  readonly bytes: number;
  readonly complete: boolean;
  readonly unknown_clobbers: boolean;
  readonly incomplete_reasons: readonly string[];
  readonly live_in: readonly string[];
  readonly writes: readonly string[];
  readonly clobbers_caller_saved: readonly string[];
  readonly callee_saved_touched: readonly string[];
  readonly callee_saved_restored: readonly string[] | "unknown";
  readonly callee_saved_clobbered: readonly string[];
  readonly simd_upper_clobbers: readonly string[];
  readonly flags_modified: boolean;
  readonly memory_effects: MemoryEffectKind;
  readonly stack_bytes: number | null;
  readonly calls_out: readonly number[];
};

export const MAX_CLOBBER_INSNS = 10_000;
const MAX_LIVENESS_ITERS = 200_000;
const MAX_STACK_DATAFLOW_ITERS = 200_000;

const ALL_X64_REGS: readonly string[] = [
  "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
  "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
  "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23",
  "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31",
  "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
  "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
  "ymm16", "ymm17", "ymm18", "ymm19", "ymm20", "ymm21", "ymm22", "ymm23",
  "ymm24", "ymm25", "ymm26", "ymm27", "ymm28", "ymm29", "ymm30", "ymm31",
  "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
  "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
  "zmm16", "zmm17", "zmm18", "zmm19", "zmm20", "zmm21", "zmm22", "zmm23",
  "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30", "zmm31",
  "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7",
];

const ALL_ARM64_REGS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
  "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
  "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
  "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
  "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
  "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
];

function complementRegs(all: readonly string[], preserved: ReadonlySet<string>): ReadonlySet<string> {
  const out = new Set<string>();
  for (let i = 0; i < all.length; i++) {
    const r = all[i] as string;
    if (!preserved.has(r)) out.add(r);
  }
  return out;
}

const X64_SYSV_CALLEE_SAVED: ReadonlySet<string> = new Set([
  "rbx", "rbp", "r12", "r13", "r14", "r15",
]);
const X64_SYSV_CALLER_SAVED: ReadonlySet<string> = complementRegs(ALL_X64_REGS, X64_SYSV_CALLEE_SAVED);

const X64_GO_INTERNAL_CALLEE_SAVED: ReadonlySet<string> = new Set(["rbp", "r14", "xmm15", "ymm15", "zmm15"]);
const X64_GO_INTERNAL_CALLER_SAVED: ReadonlySet<string> = complementRegs(ALL_X64_REGS, X64_GO_INTERNAL_CALLEE_SAVED);

const X64_GO_ABI0_CALLEE_SAVED: ReadonlySet<string> = new Set(["rbp"]);
const X64_GO_ABI0_CALLER_SAVED: ReadonlySet<string> = complementRegs(ALL_X64_REGS, X64_GO_ABI0_CALLEE_SAVED);

const ARM64_AAPCS64_CALLEE_SAVED: ReadonlySet<string> = new Set([
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
]);
const ARM64_AAPCS64_CALLER_SAVED: ReadonlySet<string> = complementRegs(ALL_ARM64_REGS, ARM64_AAPCS64_CALLEE_SAVED);

const ARM64_GO_INTERNAL_CALLEE_SAVED: ReadonlySet<string> = new Set(["x18", "x28", "x29", "x30"]);
const ARM64_GO_INTERNAL_CALLER_SAVED: ReadonlySet<string> = complementRegs(ALL_ARM64_REGS, ARM64_GO_INTERNAL_CALLEE_SAVED);

const ARM64_GO_ABI0_CALLEE_SAVED: ReadonlySet<string> = new Set(["x18", "x29", "x30"]);
const ARM64_GO_ABI0_CALLER_SAVED: ReadonlySet<string> = complementRegs(ALL_ARM64_REGS, ARM64_GO_ABI0_CALLEE_SAVED);

const ARM64_CALLEE_SAVED_SIMD: ReadonlySet<string> = new Set([
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
]);

const ARM64_INDIRECT_CONTROL_OPS: ReadonlySet<string> = new Set([
  "br", "blr", "braa", "brab", "blraa", "blrab", "braaz", "brabz", "blraaz", "blrabz",
]);

export function defaultAbiForArchId(archId: string): ClobberAbiId {
  return archId === "linux-aarch64" ? "aapcs64" : "sysv";
}

function abiPartitions(
  arch: ArchDescriptor,
  abi: ClobberAbiId,
): { readonly callerSaved: ReadonlySet<string>; readonly calleeSaved: ReadonlySet<string> } {
  if (arch.id === "linux-aarch64") {
    if (abi === "go-internal") {
      return { callerSaved: ARM64_GO_INTERNAL_CALLER_SAVED, calleeSaved: ARM64_GO_INTERNAL_CALLEE_SAVED };
    }
    if (abi === "go-abi0") {
      return { callerSaved: ARM64_GO_ABI0_CALLER_SAVED, calleeSaved: ARM64_GO_ABI0_CALLEE_SAVED };
    }
    return { callerSaved: ARM64_AAPCS64_CALLER_SAVED, calleeSaved: ARM64_AAPCS64_CALLEE_SAVED };
  }
  if (abi === "go-internal") {
    return { callerSaved: X64_GO_INTERNAL_CALLER_SAVED, calleeSaved: X64_GO_INTERNAL_CALLEE_SAVED };
  }
  if (abi === "go-abi0") {
    return { callerSaved: X64_GO_ABI0_CALLER_SAVED, calleeSaved: X64_GO_ABI0_CALLEE_SAVED };
  }
  return { callerSaved: X64_SYSV_CALLER_SAVED, calleeSaved: X64_SYSV_CALLEE_SAVED };
}

function isSpName(arch: ArchDescriptor, norm: string): boolean {
  return arch.id === "linux-aarch64" ? norm === "sp" : norm === "rsp";
}

function isZeroReg(arch: ArchDescriptor, norm: string): boolean {
  return arch.id === "linux-aarch64" && norm === "xzr";
}

function isSelfZeroXorX64(arch: ArchDescriptor, insn: DecodedInsn, reg: string): boolean {
  return (
    arch.id === "linux-x86_64" &&
    insn.opName === "xor" &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.dstReg === insn.srcReg &&
    archNormalizeReg(arch, insn.dstReg) === reg &&
    (insn.opWidth === 32 || insn.opWidth === 64)
  );
}

function isArm64NonLrRet(arch: ArchDescriptor, insn: DecodedInsn): boolean {
  if (arch.id !== "linux-aarch64") return false;
  if (insn.branchKind !== "ret" && insn.opClass !== "ret") return false;
  if (insn.opName === "retaa" || insn.opName === "retab") return false;
  return insn.srcReg === null || archNormalizeReg(arch, insn.srcReg) !== "x30";
}

function isValidRetInsn(arch: ArchDescriptor, insn: DecodedInsn): boolean {
  return (insn.branchKind === "ret" || insn.opClass === "ret") && !isArm64NonLrRet(arch, insn);
}

function collectInsnReads(arch: ArchDescriptor, insn: DecodedInsn): string[] {
  if (
    arch.id === "linux-aarch64" &&
    (insn.branchKind === "ret" || insn.opClass === "ret") &&
    !isArm64NonLrRet(arch, insn)
  ) {
    return [];
  }
  const out: string[] = [];
  const add = (raw: string | null): void => {
    if (raw === null) return;
    const norm = archNormalizeReg(arch, raw);
    if (isZeroReg(arch, norm)) return;
    if (isSelfZeroXorX64(arch, insn, norm)) return;
    if (out.indexOf(norm) < 0) out.push(norm);
  };
  for (let i = 0; i < insn.readsRegs.length; i++) add(insn.readsRegs[i]!);
  for (let i = 0; i < insn.memAccess.length; i++) {
    const m = insn.memAccess[i]!;
    add(m.base);
    add(m.index);
  }
  return out;
}

function collectInsnWrites(arch: ArchDescriptor, insn: DecodedInsn): string[] {
  const out: string[] = [];
  const add = (raw: string | null): void => {
    if (raw === null) return;
    const norm = archNormalizeReg(arch, raw);
    if (isZeroReg(arch, norm)) return;
    if (out.indexOf(norm) < 0) out.push(norm);
  };
  for (let i = 0; i < insn.writesRegs.length; i++) add(insn.writesRegs[i]!);
  return out;
}

function isFullWidthWrite(arch: ArchDescriptor, insn: DecodedInsn, norm: string): boolean {
  if (arch.id === "linux-aarch64") {
    if (norm.startsWith("x")) return true; // 32-bit wN writes zero-extend full 64-bit xN
    if (norm.startsWith("v")) return insn.opWidth >= 64;
    return false;
  }
  if (insn.opName === "vzeroupper") return false;
  if (norm.startsWith("zmm")) return true;
  if (norm.startsWith("ymm")) return true;
  if (norm.startsWith("xmm")) return insn.opWidth >= 128;
  if (norm.length === 2 && norm.startsWith("k")) return true;
  return insn.opWidth === 32 || insn.opWidth === 64;
}

function addUniqueStr(arr: string[], val: string): void {
  if (arr.indexOf(val) < 0) arr.push(val);
}

function addUniqueNum(arr: number[], val: number): void {
  if (arr.indexOf(val) < 0) arr.push(val);
}

function strSetsDiffer(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return true;
  for (let i = 0; i < a.length; i++) {
    if (b.indexOf(a[i] as string) < 0) return true;
  }
  return false;
}

type SavedSlot = {
  readonly start: number;
  readonly end: number;
  readonly reg: string;
  readonly width: number;
};

type StackFlowState = {
  /** Exact SP delta relative to entry SP, or null when SP is unknown or conflicting at a join. */
  spDelta: number | null;
  /** Callee-saved registers proven to hold their exact entry value on all paths reaching this point. */
  holdsEntry: Set<string>;
  /** Stack slots proven to hold the exact entry value of a callee-saved register on all paths. */
  savedSlots: SavedSlot[];
};

function cloneStackState(st: StackFlowState): StackFlowState {
  const holdsCopy = new Set<string>();
  for (const r of st.holdsEntry) holdsCopy.add(r);
  const slotsCopy: SavedSlot[] = [];
  for (let i = 0; i < st.savedSlots.length; i++) slotsCopy.push(st.savedSlots[i]!);
  return {
    spDelta: st.spDelta,
    holdsEntry: holdsCopy,
    savedSlots: slotsCopy,
  };
}

function invalidateOverlappingSlots(slots: SavedSlot[], wStart: number, wEnd: number): void {
  let writeIdx = 0;
  for (let s = 0; s < slots.length; s++) {
    const slot = slots[s]!;
    if (!(slot.start < wEnd && wStart < slot.end)) {
      slots[writeIdx++] = slot;
    }
  }
  slots.length = writeIdx;
}

function findExactSavedSlot(
  slots: readonly SavedSlot[],
  start: number,
  widthBytes: number,
  reg: string,
): number {
  const end = start + widthBytes;
  for (let s = 0; s < slots.length; s++) {
    const slot = slots[s]!;
    if (slot.start === start && slot.end === end && slot.reg === reg && slot.width >= 64) {
      return s;
    }
  }
  return -1;
}

function sameSavedSlot(a: SavedSlot, b: SavedSlot): boolean {
  return a.start === b.start && a.end === b.end && a.reg === b.reg && a.width === b.width;
}

function stackStatesEqual(a: StackFlowState, b: StackFlowState): boolean {
  if (a.spDelta !== b.spDelta) return false;
  if (a.holdsEntry.size !== b.holdsEntry.size) return false;
  for (const r of a.holdsEntry) {
    if (!b.holdsEntry.has(r)) return false;
  }
  if (a.savedSlots.length !== b.savedSlots.length) return false;
  for (let i = 0; i < a.savedSlots.length; i++) {
    const s = a.savedSlots[i]!;
    let found = false;
    for (let j = 0; j < b.savedSlots.length; j++) {
      if (sameSavedSlot(s, b.savedSlots[j]!)) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

/**
 * Meet operator for `StackFlowState` at CFG join points (Kildall 1973 finite-height lattice):
 * - `spDelta` stays exact only when both incoming paths agree; otherwise top (`null`).
 * - `holdsEntry` is exact set intersection (MUST hold entry value on all paths).
 * - `savedSlots` is exact slot intersection (and empty whenever `spDelta` is `null`).
 */
function meetStackStates(
  a: StackFlowState,
  b: StackFlowState,
): { readonly state: StackFlowState; readonly spConflict: boolean } {
  const spConflict = a.spDelta !== null && b.spDelta !== null && a.spDelta !== b.spDelta;
  const spDelta: number | null =
    a.spDelta !== null && b.spDelta !== null && a.spDelta === b.spDelta ? a.spDelta : null;
  const holdsEntry = new Set<string>();
  for (const r of a.holdsEntry) {
    if (b.holdsEntry.has(r)) holdsEntry.add(r);
  }
  const savedSlots: SavedSlot[] = [];
  if (spDelta !== null) {
    for (let i = 0; i < a.savedSlots.length; i++) {
      const sa = a.savedSlots[i]!;
      for (let j = 0; j < b.savedSlots.length; j++) {
        if (sameSavedSlot(sa, b.savedSlots[j]!)) {
          savedSlots.push(sa);
          break;
        }
      }
    }
  }
  return { state: { spDelta, holdsEntry, savedSlots }, spConflict };
}

type BasicBlockCfg = {
  readonly count: number;
  readonly start: Int32Array;
  readonly end: Int32Array;
  readonly of: Int32Array;
  readonly succs: number[][];
  readonly preds: number[][];
  readonly reachable: Uint8Array;
  readonly rpo: number[];
};

function buildBasicBlockCfg(
  insns: readonly DecodedInsn[],
  limit: number,
  succs: readonly (readonly number[])[],
  isControlBoundary: Uint8Array,
): BasicBlockCfg {
  if (limit === 0) {
    return {
      count: 0,
      start: new Int32Array(0),
      end: new Int32Array(0),
      of: new Int32Array(0),
      succs: [],
      preds: [],
      reachable: new Uint8Array(0),
      rpo: [],
    };
  }

  const isLeader = new Uint8Array(limit);
  isLeader[0] = 1;
  for (let i = 0; i < limit; i++) {
    if (isControlBoundary[i] === 1 && i + 1 < limit) {
      isLeader[i + 1] = 1;
    }
    const sc = succs[i]!;
    for (let s = 0; s < sc.length; s++) {
      const target = sc[s]!;
      if (target !== i + 1 || isControlBoundary[i] === 1) {
        isLeader[target] = 1;
      }
    }
  }

  let blockCount = 0;
  for (let i = 0; i < limit; i++) {
    if (isLeader[i] === 1) blockCount += 1;
  }

  const start = new Int32Array(blockCount);
  const end = new Int32Array(blockCount);
  const of = new Int32Array(limit);
  let curBlock = -1;
  for (let i = 0; i < limit; i++) {
    if (isLeader[i] === 1) {
      if (curBlock >= 0) end[curBlock] = i - 1;
      curBlock += 1;
      start[curBlock] = i;
    }
    of[i] = curBlock;
  }
  if (curBlock >= 0) end[curBlock] = limit - 1;

  const blockSuccs: number[][] = [];
  const blockPreds: number[][] = [];
  for (let b = 0; b < blockCount; b++) {
    blockSuccs.push([]);
    blockPreds.push([]);
  }
  for (let b = 0; b < blockCount; b++) {
    const lastIdx = end[b]!;
    const sc = succs[lastIdx]!;
    for (let s = 0; s < sc.length; s++) {
      const sb = of[sc[s]!]!;
      if (blockSuccs[b]!.indexOf(sb) < 0) {
        blockSuccs[b]!.push(sb);
        blockPreds[sb]!.push(b);
      }
    }
  }

  // Iterative DFS from entry block 0 for reachability and reverse postorder (RPO).
  const reachable = new Uint8Array(blockCount);
  const postorder: number[] = [];
  const dfsStackBlock: number[] = [0];
  const dfsStackEdge: number[] = [0];
  reachable[0] = 1;
  while (dfsStackBlock.length > 0) {
    const top = dfsStackBlock.length - 1;
    const b = dfsStackBlock[top]!;
    const eIdx = dfsStackEdge[top]!;
    const sc = blockSuccs[b]!;
    if (eIdx < sc.length) {
      dfsStackEdge[top] = eIdx + 1;
      const nxt = sc[eIdx]!;
      if (reachable[nxt] === 0) {
        reachable[nxt] = 1;
        dfsStackBlock.push(nxt);
        dfsStackEdge.push(0);
      }
    } else {
      dfsStackBlock.pop();
      dfsStackEdge.pop();
      postorder.push(b);
    }
  }

  const rpo: number[] = [];
  for (let i = postorder.length - 1; i >= 0; i--) {
    rpo.push(postorder[i]!);
  }

  // Silence unused parameter lint while keeping signature clear for future extensions.
  void insns;

  return {
    count: blockCount,
    start,
    end,
    of,
    succs: blockSuccs,
    preds: blockPreds,
    reachable,
    rpo,
  };
}

/**
 * Analyzes decoded instructions for live-in registers, writes, caller/callee-saved
 * clobbers, SIMD upper-state clobbers, memory effects, stack frame depth, and CFG completeness.
 */
export function analyzeClobbers(
  insns: readonly DecodedInsn[],
  arch: ArchDescriptor,
  abi: ClobberAbiId = defaultAbiForArchId(arch.id),
): ClobberReport {
  let totalBytes = 0;
  for (let i = 0; i < insns.length; i++) totalBytes += insns[i]!.length;

  const { callerSaved, calleeSaved } = abiPartitions(arch, abi);
  const incompleteReasons: string[] = [];
  const addReason = (r: string): void => {
    if (incompleteReasons.indexOf(r) < 0) incompleteReasons.push(r);
  };

  if (insns.length === 0) {
    addReason("empty-instruction-stream");
  }
  if (insns.length > MAX_CLOBBER_INSNS) {
    addReason("instruction-budget-exceeded");
  }

  const limit = insns.length > MAX_CLOBBER_INSNS ? MAX_CLOBBER_INSNS : insns.length;
  const offsetToIndex = new Map<number, number>();
  for (let i = 0; i < limit; i++) {
    offsetToIndex.set(insns[i]!.offset, i);
  }

  // Build intra-procedural instruction CFG successors and collect completeness hazards.
  const succs: number[][] = [];
  const isControlBoundary = new Uint8Array(limit);
  for (let i = 0; i < limit; i++) {
    succs.push([]);
  }

  const callsOutList: number[] = [];
  const allWritesList: string[] = [];
  const simdUpperList: string[] = [];
  const insnReads: string[][] = [];
  const insnWrites: string[][] = [];
  const insnKills: string[][] = [];
  let flagsModified = false;
  let hasRead = false;
  let hasWrite = false;
  let hasAtomic = false;

  for (let i = 0; i < limit; i++) {
    const insn = insns[i]!;
    const reads = collectInsnReads(arch, insn);
    const ws = collectInsnWrites(arch, insn);
    insnReads.push(reads);
    insnWrites.push(ws);

    const kills: string[] = [];
    for (let j = 0; j < ws.length; j++) {
      const w = ws[j]!;
      addUniqueStr(allWritesList, w);
      if (isFullWidthWrite(arch, insn, w)) kills.push(w);
    }
    insnKills.push(kills);

    if (insn.flagEffect !== "none") flagsModified = true;
    if (insn.opClass === "atomic" || insn.lockPrefix === true) hasAtomic = true;
    if (insn.opClass === "string") {
      if (insn.opName.startsWith("movs")) {
        hasRead = true;
        hasWrite = true;
      } else if (insn.opName.startsWith("stos")) {
        hasWrite = true;
      } else if (
        insn.opName.startsWith("cmps") ||
        insn.opName.startsWith("scas") ||
        insn.opName.startsWith("lods")
      ) {
        hasRead = true;
      } else {
        hasRead = true;
        hasWrite = true;
      }
    }
    for (let j = 0; j < insn.memAccess.length; j++) {
      const m = insn.memAccess[j]!;
      if (m.kind === "read") hasRead = true;
      else if (m.kind === "write") hasWrite = true;
      else if (m.kind === "readwrite") {
        hasRead = true;
        hasWrite = true;
      }
    }

    // AArch64 AAPCS64 callee-saved SIMD upper-half [127:64] clobber tracking.
    if (arch.id === "linux-aarch64" && abi === "aapcs64" && insn.opWidth === 128) {
      for (let j = 0; j < ws.length; j++) {
        const w = ws[j]!;
        if (ARM64_CALLEE_SAVED_SIMD.has(w)) {
          addUniqueStr(simdUpperList, `${w}[127:64]`);
        }
      }
    }

    // Control flow & completeness
    const fallthrough = i + 1 < limit ? i + 1 : -1;
    const isNonLrArm64Ret = isArm64NonLrRet(arch, insn);
    if ((insn.branchKind === "ret" || insn.opClass === "ret") && !isNonLrArm64Ret) {
      isControlBoundary[i] = 1;
      continue;
    }
    if (insn.opClass === "syscall") {
      isControlBoundary[i] = 1;
      addReason("unmodeled-syscall");
      if (fallthrough >= 0) {
        succs[i]!.push(fallthrough);
      } else {
        addReason("fallthrough-past-end");
      }
      continue;
    }
    const isIndirectControl =
      isNonLrArm64Ret ||
      insn.opClass === "branch_indirect" ||
      insn.opClass === "jmp_indirect" ||
      insn.opClass === "call_indirect" ||
      (arch.id === "linux-aarch64" && ARM64_INDIRECT_CONTROL_OPS.has(insn.opName)) ||
      ((insn.branchKind === "jmp" || insn.branchKind === "call") && insn.branchTarget === null);
    if (isIndirectControl) {
      isControlBoundary[i] = 1;
      addReason(`indirect-control-flow-at-0x${insn.offset.toString(16)}`);
      continue;
    }
    if (insn.branchKind === "call") {
      isControlBoundary[i] = 1;
      const target = insn.branchTarget;
      if (target !== null) addUniqueNum(callsOutList, target);
      addReason(`unmodeled-call-at-0x${insn.offset.toString(16)}`);
      if (fallthrough >= 0) {
        succs[i]!.push(fallthrough);
      } else {
        addReason("fallthrough-past-end");
      }
      continue;
    }
    if (insn.branchKind === "jmp") {
      isControlBoundary[i] = 1;
      const tIdx = insn.branchTarget !== null ? offsetToIndex.get(insn.branchTarget) : undefined;
      if (tIdx !== undefined && tIdx < limit) {
        succs[i]!.push(tIdx);
      } else {
        if (insn.branchTarget !== null) addUniqueNum(callsOutList, insn.branchTarget);
        addReason(`external-tail-branch-at-0x${insn.offset.toString(16)}`);
      }
      continue;
    }
    if (insn.branchKind === "jcc") {
      isControlBoundary[i] = 1;
      const tIdx = insn.branchTarget !== null ? offsetToIndex.get(insn.branchTarget) : undefined;
      if (tIdx !== undefined && tIdx < limit) {
        succs[i]!.push(tIdx);
      } else {
        addReason(`external-branch-at-0x${insn.offset.toString(16)}`);
      }
      if (fallthrough >= 0) {
        succs[i]!.push(fallthrough);
      } else {
        addReason("fallthrough-past-end");
      }
      continue;
    }
    if (fallthrough >= 0) {
      succs[i]!.push(fallthrough);
    } else {
      addReason("fallthrough-past-end");
    }
  }

  const cfg = buildBasicBlockCfg(insns, limit, succs, isControlBoundary);

  // 1. Basic-block backward liveness dataflow (Kildall 1973) for exact live_in at entry.
  const blockUse: string[][] = [];
  const blockDef: string[][] = [];
  const blockLiveIn: string[][] = [];
  for (let b = 0; b < cfg.count; b++) {
    const use: string[] = [];
    const def: string[] = [];
    const sIdx = cfg.start[b]!;
    const eIdx = cfg.end[b]!;
    for (let i = sIdx; i <= eIdx; i++) {
      const rds = insnReads[i]!;
      for (let r = 0; r < rds.length; r++) {
        const reg = rds[r]!;
        if (def.indexOf(reg) < 0) addUniqueStr(use, reg);
      }
      const kls = insnKills[i]!;
      for (let k = 0; k < kls.length; k++) {
        addUniqueStr(def, kls[k]!);
      }
    }
    blockUse.push(use);
    blockDef.push(def);
    blockLiveIn.push([]);
  }

  if (cfg.count > 0) {
    const liveQueue: number[] = [];
    const inLiveQueue = new Uint8Array(cfg.count);
    // Seed worklist in postorder (reverse of RPO) for fast backward convergence.
    for (let i = cfg.rpo.length - 1; i >= 0; i--) {
      const b = cfg.rpo[i]!;
      liveQueue.push(b);
      inLiveQueue[b] = 1;
    }
    let livenessSteps = 0;
    let qHead = 0;
    while (qHead < liveQueue.length) {
      livenessSteps += 1;
      if (livenessSteps > MAX_LIVENESS_ITERS) {
        addReason("liveness-budget-exceeded");
        break;
      }
      const b = liveQueue[qHead++]!;
      inLiveQueue[b] = 0;
      const outList: string[] = [];
      const sc = cfg.succs[b]!;
      for (let s = 0; s < sc.length; s++) {
        const sIn = blockLiveIn[sc[s]!]!;
        for (let m = 0; m < sIn.length; m++) {
          addUniqueStr(outList, sIn[m]!);
        }
      }
      const def = blockDef[b]!;
      const nextIn: string[] = [];
      for (let m = 0; m < outList.length; m++) {
        const reg = outList[m]!;
        if (def.indexOf(reg) < 0) nextIn.push(reg);
      }
      const use = blockUse[b]!;
      for (let u = 0; u < use.length; u++) {
        addUniqueStr(nextIn, use[u]!);
      }
      if (strSetsDiffer(nextIn, blockLiveIn[b]!)) {
        blockLiveIn[b] = nextIn;
        const pr = cfg.preds[b]!;
        for (let p = 0; p < pr.length; p++) {
          const pb = pr[p]!;
          if (cfg.reachable[pb] === 1 && inLiveQueue[pb] === 0) {
            liveQueue.push(pb);
            inLiveQueue[pb] = 1;
          }
        }
      }
    }
  }

  // 2. Basic-block forward x86-64 `vzeroupper` upper-SIMD hygiene dataflow (MAY-dirty).
  if (arch.id === "linux-x86_64" && cfg.count > 0) {
    const blockSetsDirty = new Uint8Array(cfg.count);
    const blockClearsDirty = new Uint8Array(cfg.count);
    for (let b = 0; b < cfg.count; b++) {
      if (cfg.reachable[b] === 0) continue;
      let sets = 0;
      let clears = 0;
      for (let i = cfg.start[b]!; i <= cfg.end[b]!; i++) {
        const insn = insns[i]!;
        if (insn.opName === "vzeroupper" || insn.opName === "vzeroall") {
          sets = 0;
          clears = 1;
        } else if (insn.opWidth >= 256) {
          sets = 1;
          clears = 0;
        }
      }
      blockSetsDirty[b] = sets;
      blockClearsDirty[b] = clears;
    }

    const vzeroIn = new Uint8Array(cfg.count);
    const vzeroOut = new Uint8Array(cfg.count);
    const vQueue: number[] = [];
    const inVQueue = new Uint8Array(cfg.count);
    for (let i = 0; i < cfg.rpo.length; i++) {
      const b = cfg.rpo[i]!;
      vQueue.push(b);
      inVQueue[b] = 1;
    }
    for (let head = 0; head < vQueue.length; head++) {
      const b = vQueue[head]!;
      inVQueue[b] = 0;
      const inDirty = vzeroIn[b]!;
      const outDirty =
        blockSetsDirty[b] === 1 ? 1 : blockClearsDirty[b] === 1 ? 0 : inDirty;
      if (outDirty !== vzeroOut[b]!) {
        vzeroOut[b] = outDirty;
        const sc = cfg.succs[b]!;
        for (let s = 0; s < sc.length; s++) {
          const sb = sc[s]!;
          if (outDirty === 1 && vzeroIn[sb] === 0) {
            vzeroIn[sb] = 1;
            if (inVQueue[sb] === 0) {
              vQueue.push(sb);
              inVQueue[sb] = 1;
            }
          }
        }
      }
    }

    let dirtyAtExit = false;
    for (let i = 0; i < cfg.rpo.length; i++) {
      const b = cfg.rpo[i]!;
      if (cfg.succs[b]!.length === 0 && vzeroOut[b] === 1) {
        dirtyAtExit = true;
        break;
      }
    }
    if (dirtyAtExit) {
      addUniqueStr(simdUpperList, "ymm/zmm[upper]");
    }
  }

  // 3. Basic-block forward stack-frame & callee-saved restoration dataflow (Kildall 1973).
  const spName = arch.id === "linux-aarch64" ? "sp" : "rsp";
  let maxStackDepth = 0;
  let spKnown = true;
  let hasIndirectStoreOrAlias = false;

  const stepInsnStack = (state: StackFlowState, insnIdx: number): void => {
    const insn = insns[insnIdx]!;
    const reads = insnReads[insnIdx]!;
    const writes = insnWrites[insnIdx]!;

    // Detect SP escape (e.g. mov rdi, rsp / lea rax, [rsp + 8] / add x0, sp, #... / push rsp)
    // which could allow aliasing stack stores or memory-destination pops.
    // ARM64 PAC instructions (`paciasp`/`autiasp`/etc.) use `sp` only as a cryptographic
    // tweak for signing `x30` and never leak `sp` into a writable pointer register.
    if (insn.opClass !== "pac") {
      for (let w = 0; w < writes.length; w++) {
        const wn = writes[w]!;
        if (
          wn !== spName &&
          reads.indexOf(spName) >= 0 &&
          (insn.memAccess.length === 0 || insn.opName === "lea")
        ) {
          hasIndirectStoreOrAlias = true;
          state.savedSlots.length = 0;
        }
      }
    }
    if (
      arch.id === "linux-x86_64" &&
      insn.opName === "push" &&
      insn.readsRegs.length > 0 &&
      archNormalizeReg(arch, insn.readsRegs[0] as string) === "rsp"
    ) {
      hasIndirectStoreOrAlias = true;
      state.savedSlots.length = 0;
    }

    let handledSpInsn = false;
    const restoredThisInsn: string[] = [];

    if (state.spDelta !== null) {
      if (arch.id === "linux-x86_64") {
        if (insn.opName === "push") {
          handledSpInsn = true;
          const nextSp = state.spDelta - 8;
          state.spDelta = nextSp;
          if (-nextSp > maxStackDepth) maxStackDepth = -nextSp;
          invalidateOverlappingSlots(state.savedSlots, nextSp, nextSp + 8);
          // Only a pure 64-bit register `push reg` saves a register; memory-source `push [reg]`
          // reads memory at `[reg]` and NEVER saves the address register.
          const isRegPush =
            insn.opWidth === 64 &&
            insn.immediate === null &&
            insn.memAccess.length === 1 &&
            insn.memAccess[0]!.kind === "write" &&
            insn.memAccess[0]!.base === "rsp" &&
            insn.readsRegs.length === 1;
          if (isRegPush) {
            const rn = archNormalizeReg(arch, insn.readsRegs[0] as string);
            if (rn !== "rsp" && calleeSaved.has(rn) && state.holdsEntry.has(rn)) {
              state.savedSlots.push({
                start: nextSp,
                end: nextSp + 8,
                reg: rn,
                width: 64,
              });
            }
          }
        } else if (insn.opName === "pop") {
          const isPopRsp =
            (insn.dstReg !== null && isSpName(arch, archNormalizeReg(arch, insn.dstReg))) ||
            writes.indexOf(spName) >= 0;
          if (isPopRsp) {
            state.spDelta = null;
            state.savedSlots.length = 0;
            spKnown = false;
            addReason("non-constant-stack-pointer");
          } else {
            handledSpInsn = true;
            const curSp = state.spDelta;
            const isRegPop =
              insn.opWidth === 64 &&
              insn.memAccess.length === 1 &&
              insn.memAccess[0]!.kind === "read" &&
              insn.memAccess[0]!.base === "rsp" &&
              insn.dstReg !== null;
            if (isRegPop) {
              const rn = archNormalizeReg(arch, insn.dstReg as string);
              const slotIdx = findExactSavedSlot(state.savedSlots, curSp, 8, rn);
              if (slotIdx >= 0) {
                state.holdsEntry.add(rn);
                restoredThisInsn.push(rn);
              }
            }
            invalidateOverlappingSlots(state.savedSlots, curSp, curSp + 8);
            const nextSp = curSp + 8;
            state.spDelta = nextSp;
            if (!isRegPop) {
              // x86-64 computes an RSP-based POP memory destination AFTER incrementing RSP.
              for (let m = 0; m < insn.memAccess.length; m++) {
                const acc = insn.memAccess[m]!;
                if (acc.kind !== "write" && acc.kind !== "readwrite") continue;
                if (acc.base !== null && isSpName(arch, archNormalizeReg(arch, acc.base))) {
                  if (acc.index !== null || acc.width <= 0) {
                    hasIndirectStoreOrAlias = true;
                    state.savedSlots.length = 0;
                  } else {
                    invalidateOverlappingSlots(
                      state.savedSlots,
                      nextSp + acc.disp,
                      nextSp + acc.disp + acc.width,
                    );
                  }
                } else if (state.savedSlots.length > 0) {
                  hasIndirectStoreOrAlias = true;
                  state.savedSlots.length = 0;
                }
              }
            }
          }
        } else if (
          (insn.opName === "sub" || insn.opName === "add") &&
          insn.opWidth === 64 &&
          insn.dstReg === "rsp" &&
          insn.memAccess.length === 0 &&
          insn.immediate !== null
        ) {
          handledSpInsn = true;
          const nextSp = state.spDelta + (insn.opName === "add" ? insn.immediate : -insn.immediate);
          state.spDelta = nextSp;
          if (-state.spDelta > maxStackDepth) maxStackDepth = -state.spDelta;
        } else if (
          insn.opClass === "mov" &&
          insn.opName === "mov" &&
          insn.opWidth === 64 &&
          insn.memAccess.length === 1 &&
          insn.memAccess[0]!.base === "rsp" &&
          insn.memAccess[0]!.index === null &&
          !insn.memAccess[0]!.ripRelative &&
          insn.memAccess[0]!.width === 8
        ) {
          const acc = insn.memAccess[0]!;
          const slotOff = state.spDelta + acc.disp;
          if (acc.kind === "write" && insn.srcReg !== null && insn.immediate === null) {
            handledSpInsn = true;
            invalidateOverlappingSlots(state.savedSlots, slotOff, slotOff + 8);
            const rn = archNormalizeReg(arch, insn.srcReg);
            if (rn !== "rsp" && calleeSaved.has(rn) && state.holdsEntry.has(rn)) {
              state.savedSlots.push({
                start: slotOff,
                end: slotOff + 8,
                reg: rn,
                width: 64,
              });
            }
          } else if (acc.kind === "read" && insn.dstReg !== null) {
            const rn = archNormalizeReg(arch, insn.dstReg);
            const slotIdx = findExactSavedSlot(state.savedSlots, slotOff, 8, rn);
            if (slotIdx >= 0) {
              state.holdsEntry.add(rn);
              restoredThisInsn.push(rn);
            }
          }
        }
      } else {
        const dstN = insn.dstReg !== null ? archNormalizeReg(arch, insn.dstReg) : "";
        const srcN = insn.srcReg !== null ? archNormalizeReg(arch, insn.srcReg) : "";
        if (
          (insn.opName === "sub" || insn.opName === "add") &&
          insn.opWidth === 64 &&
          dstN === "sp" &&
          srcN === "sp" &&
          insn.srcReg2 === null &&
          insn.immediate !== null
        ) {
          handledSpInsn = true;
          const nextSp = state.spDelta + (insn.opName === "add" ? insn.immediate : -insn.immediate);
          state.spDelta = nextSp;
          if (-state.spDelta > maxStackDepth) maxStackDepth = -state.spDelta;
        } else if (
          insn.writeback !== "none" &&
          insn.immediate !== null &&
          insn.memAccess.length > 0 &&
          insn.memAccess[0]!.base === "sp"
        ) {
          handledSpInsn = true;
          const isPre = insn.writeback === "pre";
          if (isPre) {
            const nextSp = state.spDelta + insn.immediate;
            state.spDelta = nextSp;
            if (-state.spDelta > maxStackDepth) maxStackDepth = -state.spDelta;
          }
          const wBytes = insn.opWidth >= 128 ? 16 : insn.opWidth >= 64 ? 8 : 4;
          if (insn.opName === "stp" || insn.opName === "str") {
            const pairSrcs: (string | null)[] =
              insn.opName === "stp" ? [insn.srcReg, insn.srcReg2] : [insn.srcReg];
            for (let s = 0; s < pairSrcs.length; s++) {
              const raw = pairSrcs[s] ?? null;
              const slotOff = state.spDelta + s * wBytes;
              invalidateOverlappingSlots(state.savedSlots, slotOff, slotOff + wBytes);
              if (raw !== null) {
                const rn = archNormalizeReg(arch, raw);
                if (
                  rn !== "sp" &&
                  rn !== "xzr" &&
                  wBytes >= 8 &&
                  calleeSaved.has(rn) &&
                  state.holdsEntry.has(rn)
                ) {
                  state.savedSlots.push({
                    start: slotOff,
                    end: slotOff + wBytes,
                    reg: rn,
                    width: wBytes * 8,
                  });
                }
              }
            }
          } else if (insn.opName === "ldp" || insn.opName === "ldr") {
            const pairDsts: (string | null)[] =
              insn.opName === "ldp" ? [insn.dstReg, insn.srcReg2] : [insn.dstReg];
            const restoredList: string[] = [];
            const clobberedList: string[] = [];
            for (let s = 0; s < pairDsts.length; s++) {
              const raw = pairDsts[s] ?? null;
              if (raw === null) continue;
              const rn = archNormalizeReg(arch, raw);
              if (rn === "sp" || rn === "xzr") continue;
              const slotOff = state.spDelta + s * wBytes;
              const slotIdx = wBytes >= 8 ? findExactSavedSlot(state.savedSlots, slotOff, wBytes, rn) : -1;
              if (slotIdx >= 0) {
                addUniqueStr(restoredList, rn);
                const ci = clobberedList.indexOf(rn);
                if (ci >= 0) clobberedList.splice(ci, 1);
              } else {
                addUniqueStr(clobberedList, rn);
                const ri = restoredList.indexOf(rn);
                if (ri >= 0) restoredList.splice(ri, 1);
              }
            }
            for (let s = 0; s < restoredList.length; s++) {
              const rn = restoredList[s]!;
              state.holdsEntry.add(rn);
              restoredThisInsn.push(rn);
            }
            for (let s = 0; s < clobberedList.length; s++) {
              state.holdsEntry.delete(clobberedList[s]!);
            }
            if (!isPre && insn.immediate > 0) {
              invalidateOverlappingSlots(
                state.savedSlots,
                state.spDelta,
                state.spDelta + pairDsts.length * wBytes,
              );
            }
          } else {
            // Invalidate saved slots overlapped by any other store with SP writeback (e.g. strb/strh/st1).
            for (let m = 0; m < insn.memAccess.length; m++) {
              const acc = insn.memAccess[m]!;
              if (
                (acc.kind === "write" || acc.kind === "readwrite") &&
                acc.base !== null &&
                isSpName(arch, archNormalizeReg(arch, acc.base))
              ) {
                if (acc.index !== null || acc.width <= 0) {
                  hasIndirectStoreOrAlias = true;
                  state.savedSlots.length = 0;
                } else {
                  const wStart = isPre
                    ? state.spDelta + (acc.disp - insn.immediate)
                    : state.spDelta + acc.disp;
                  invalidateOverlappingSlots(state.savedSlots, wStart, wStart + acc.width);
                }
              }
            }
          }
          if (!isPre) {
            const nextSp = state.spDelta + insn.immediate;
            state.spDelta = nextSp;
            if (-state.spDelta > maxStackDepth) maxStackDepth = -state.spDelta;
          }
        } else if (
          insn.writeback === "none" &&
          (insn.opName === "stp" ||
            insn.opName === "stnp" ||
            insn.opName === "str" ||
            insn.opName === "ldp" ||
            insn.opName === "ldnp" ||
            insn.opName === "ldr") &&
          insn.memAccess.length > 0 &&
          insn.memAccess[0]!.base === "sp" &&
          insn.memAccess[0]!.index === null &&
          !insn.memAccess[0]!.ripRelative
        ) {
          const wBytes = insn.opWidth >= 128 ? 16 : insn.opWidth >= 64 ? 8 : 4;
          if (
            (insn.opName === "stp" || insn.opName === "stnp" || insn.opName === "str") &&
            insn.memAccess[0]!.kind === "write"
          ) {
            handledSpInsn = true;
            const pairSrcs: (string | null)[] =
              insn.opName === "stp" || insn.opName === "stnp" ? [insn.srcReg, insn.srcReg2] : [insn.srcReg];
            for (let s = 0; s < pairSrcs.length && s < insn.memAccess.length; s++) {
              const acc = insn.memAccess[s]!;
              const raw = pairSrcs[s] ?? null;
              const accW = acc.width > 0 ? acc.width : wBytes;
              const slotOff = state.spDelta + acc.disp;
              invalidateOverlappingSlots(state.savedSlots, slotOff, slotOff + accW);
              if (raw !== null) {
                const rn = archNormalizeReg(arch, raw);
                if (
                  rn !== "sp" &&
                  rn !== "xzr" &&
                  accW >= 8 &&
                  calleeSaved.has(rn) &&
                  state.holdsEntry.has(rn)
                ) {
                  state.savedSlots.push({
                    start: slotOff,
                    end: slotOff + accW,
                    reg: rn,
                    width: accW * 8,
                  });
                }
              }
            }
          } else if (
            (insn.opName === "ldp" || insn.opName === "ldnp" || insn.opName === "ldr") &&
            insn.memAccess[0]!.kind === "read"
          ) {
            const pairDsts: (string | null)[] =
              insn.opName === "ldp" || insn.opName === "ldnp" ? [insn.dstReg, insn.srcReg2] : [insn.dstReg];
            const restoredList: string[] = [];
            const clobberedList: string[] = [];
            for (let s = 0; s < pairDsts.length && s < insn.memAccess.length; s++) {
              const acc = insn.memAccess[s]!;
              const raw = pairDsts[s] ?? null;
              if (raw === null) continue;
              const rn = archNormalizeReg(arch, raw);
              if (rn === "sp" || rn === "xzr") continue;
              const accW = acc.width > 0 ? acc.width : wBytes;
              const slotOff = state.spDelta + acc.disp;
              const slotIdx =
                accW >= 8 ? findExactSavedSlot(state.savedSlots, slotOff, accW, rn) : -1;
              if (slotIdx >= 0) {
                addUniqueStr(restoredList, rn);
                const ci = clobberedList.indexOf(rn);
                if (ci >= 0) clobberedList.splice(ci, 1);
              } else {
                addUniqueStr(clobberedList, rn);
                const ri = restoredList.indexOf(rn);
                if (ri >= 0) restoredList.splice(ri, 1);
              }
            }
            for (let s = 0; s < restoredList.length; s++) {
              const rn = restoredList[s]!;
              state.holdsEntry.add(rn);
              restoredThisInsn.push(rn);
            }
            for (let s = 0; s < clobberedList.length; s++) {
              state.holdsEntry.delete(clobberedList[s]!);
            }
          }
        }
      }

      // Non-handled memory writes & read-modify-write accesses invalidate overlapping SP-frame
      // saved slots, and any non-SP-based, indexed, register-indexed bit-test, or implicit string
      // write while callee-saved slots are live fails closed (aliasing cannot be excluded).
      if (!handledSpInsn && state.spDelta !== null) {
        if (
          insn.opClass === "string" &&
          state.savedSlots.length > 0 &&
          (insn.opName.startsWith("movs") ||
            insn.opName.startsWith("stos") ||
            (!insn.opName.startsWith("cmps") &&
              !insn.opName.startsWith("scas") &&
              !insn.opName.startsWith("lods")))
        ) {
          hasIndirectStoreOrAlias = true;
          state.savedSlots.length = 0;
        }
        const isRegIndexedBitStore =
          arch.id === "linux-x86_64" && insn.opClass === "bittest" && insn.srcReg !== null;
        for (let m = 0; m < insn.memAccess.length; m++) {
          const acc = insn.memAccess[m]!;
          if (acc.kind !== "write" && acc.kind !== "readwrite") continue;
          if (acc.base !== null && isSpName(arch, archNormalizeReg(arch, acc.base))) {
            if (isRegIndexedBitStore || acc.index !== null || acc.width <= 0) {
              if (state.savedSlots.length > 0 || acc.index !== null || acc.width <= 0) {
                hasIndirectStoreOrAlias = true;
                state.savedSlots.length = 0;
              }
            } else {
              const wStart = state.spDelta + acc.disp;
              invalidateOverlappingSlots(state.savedSlots, wStart, wStart + acc.width);
            }
          } else if (state.savedSlots.length > 0) {
            hasIndirectStoreOrAlias = true;
            state.savedSlots.length = 0;
          }
        }
      }
    }

    // Apply register-write invalidation for EVERY instruction (including `pop`/`ldp`/`ldr`/`mov`
    // loads that did NOT restore a verified saved slot).
    for (let w = 0; w < writes.length; w++) {
      const wn = writes[w]!;
      if (wn === spName) {
        if (!handledSpInsn) {
          state.spDelta = null;
          state.savedSlots.length = 0;
          spKnown = false;
          addReason("non-constant-stack-pointer");
        }
      } else if (calleeSaved.has(wn) && restoredThisInsn.indexOf(wn) < 0) {
        state.holdsEntry.delete(wn);
      }
    }
  };

  const blockStackIn: (StackFlowState | null)[] = new Array<StackFlowState | null>(cfg.count).fill(null);
  const blockStackOut: (StackFlowState | null)[] = new Array<StackFlowState | null>(cfg.count).fill(null);

  if (cfg.count > 0) {
    const entryHolds = new Set<string>();
    for (const r of calleeSaved) entryHolds.add(r);
    blockStackIn[0] = {
      spDelta: 0,
      holdsEntry: entryHolds,
      savedSlots: [],
    };

    const sQueue: number[] = [0];
    const inSQueue = new Uint8Array(cfg.count);
    inSQueue[0] = 1;
    let stackSteps = 0;
    let sHead = 0;

    while (sHead < sQueue.length) {
      stackSteps += 1;
      if (stackSteps > MAX_STACK_DATAFLOW_ITERS) {
        spKnown = false;
        addReason("dataflow-budget-exceeded");
        break;
      }
      const b = sQueue[sHead++]!;
      inSQueue[b] = 0;
      const inState = blockStackIn[b] ?? null;
      if (inState === null) continue;

      const cur = cloneStackState(inState);
      const sIdx = cfg.start[b]!;
      const eIdx = cfg.end[b]!;
      for (let i = sIdx; i <= eIdx; i++) {
        stepInsnStack(cur, i);
      }
      blockStackOut[b] = cur;

      const sc = cfg.succs[b]!;
      for (let s = 0; s < sc.length; s++) {
        const sb = sc[s]!;
        const prevIn = blockStackIn[sb] ?? null;
        if (prevIn === null) {
          blockStackIn[sb] = cloneStackState(cur);
          if (inSQueue[sb] === 0) {
            sQueue.push(sb);
            inSQueue[sb] = 1;
          }
        } else {
          const met = meetStackStates(prevIn, cur);
          if (met.spConflict) {
            spKnown = false;
            addReason("stack-depth-mismatch");
          }
          if (!stackStatesEqual(prevIn, met.state)) {
            blockStackIn[sb] = met.state;
            if (inSQueue[sb] === 0) {
              sQueue.push(sb);
              inSQueue[sb] = 1;
            }
          }
        }
      }
    }
  }

  // Verify stack balance and callee-saved preservation across EVERY reachable `ret` site.
  let reachableRetCount = 0;
  let spBalancedAtAllRets = true;
  let preservedAtAllRets: Set<string> | null = null;

  for (let i = 0; i < cfg.rpo.length; i++) {
    const b = cfg.rpo[i]!;
    const lastIdx = cfg.end[b]!;
    if (!isValidRetInsn(arch, insns[lastIdx]!)) continue;
    reachableRetCount += 1;
    const outState = blockStackOut[b] ?? null;
    if (outState === null || outState.spDelta !== 0) {
      spBalancedAtAllRets = false;
    }
    if (outState === null) {
      preservedAtAllRets = new Set<string>();
    } else if (preservedAtAllRets === null) {
      preservedAtAllRets = new Set<string>();
      for (const r of outState.holdsEntry) preservedAtAllRets.add(r);
    } else {
      for (const r of Array.from(preservedAtAllRets)) {
        if (!outState.holdsEntry.has(r)) {
          preservedAtAllRets.delete(r);
        }
      }
    }
  }

  if (reachableRetCount === 0 && limit > 0) {
    addReason("no-return-instruction");
  }

  const stackBytes: number | null = spKnown ? maxStackDepth : null;
  if (hasIndirectStoreOrAlias) {
    addReason("stack-slot-aliasing-possible");
  }

  const complete = incompleteReasons.length === 0;
  const writesSorted: string[] = [];
  for (let i = 0; i < allWritesList.length; i++) {
    const r = allWritesList[i] as string;
    if (!isSpName(arch, r)) writesSorted.push(r);
  }
  writesSorted.sort();

  const liveInSorted: string[] = [];
  if (cfg.count > 0) {
    const entryIn = blockLiveIn[0]!;
    for (let i = 0; i < entryIn.length; i++) {
      const r = entryIn[i] as string;
      if (!isSpName(arch, r)) liveInSorted.push(r);
    }
  }
  liveInSorted.sort();

  const clobbersCaller: string[] = [];
  const calleeTouched: string[] = [];
  for (let i = 0; i < writesSorted.length; i++) {
    const r = writesSorted[i] as string;
    if (calleeSaved.has(r)) {
      calleeTouched.push(r);
    } else if (callerSaved.has(r) || !isSpName(arch, r)) {
      clobbersCaller.push(r);
    }
  }

  let calleeRestoredOut: readonly string[] | "unknown";
  let calleeClobberedOut: string[];
  if (!complete) {
    calleeRestoredOut = "unknown";
    calleeClobberedOut = calleeTouched.slice();
  } else {
    const restored: string[] = [];
    const clobbered: string[] = [];
    for (let i = 0; i < calleeTouched.length; i++) {
      const r = calleeTouched[i] as string;
      if (
        spKnown &&
        spBalancedAtAllRets &&
        preservedAtAllRets !== null &&
        preservedAtAllRets.has(r)
      ) {
        restored.push(r);
      } else {
        clobbered.push(r);
      }
    }
    calleeRestoredOut = restored;
    calleeClobberedOut = clobbered;
  }

  const simdUpperSorted = simdUpperList.slice().sort();
  const callsOutSorted = callsOutList.slice().sort((a, b) => a - b);

  const memoryEffects: MemoryEffectKind = hasAtomic
    ? "atomic"
    : hasRead && hasWrite
      ? "readwrite"
      : hasWrite
        ? "write"
        : hasRead
          ? "read"
          : "none";

  return {
    target: arch.id,
    abi,
    instructions: insns.length,
    bytes: totalBytes,
    complete,
    unknown_clobbers: !complete,
    incomplete_reasons: incompleteReasons,
    live_in: liveInSorted,
    writes: writesSorted,
    clobbers_caller_saved: clobbersCaller,
    callee_saved_touched: calleeTouched,
    callee_saved_restored: calleeRestoredOut,
    callee_saved_clobbered: calleeClobberedOut,
    simd_upper_clobbers: simdUpperSorted,
    flags_modified: flagsModified,
    memory_effects: memoryEffects,
    stack_bytes: stackBytes,
    calls_out: callsOutSorted,
  };
}
