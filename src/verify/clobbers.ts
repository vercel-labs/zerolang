/**
 * Standalone, read-only register liveness, clobber-set, and ABI summary analyzer for
 * decoded `linux-x86_64` and `linux-aarch64` routines.
 *
 * Unlike `infer-contract`, this analyzer does not require full abstract-interpretation
 * leaf verification to succeed, so it works on arbitrary decoded `.hex` routines and
 * foreign ELF64 function symbols. When a routine contains an indirect branch, an
 * unmodeled external call, a non-constant stack-pointer write, or exceeds the work
 * budget, it fails closed by setting `complete: false`, `unknown_clobbers: true`, and
 * `callee_saved_restored: "unknown"` rather than guessing restoration.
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

  const offsetToIndex = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    offsetToIndex.set(insns[i]!.offset, i);
  }

  // Build intra-procedural CFG successors and collect completeness hazards.
  const succs: number[][] = [];
  const preds: number[][] = [];
  for (let i = 0; i < insns.length; i++) {
    succs.push([]);
    preds.push([]);
  }

  const callsOutList: number[] = [];
  const allWritesList: string[] = [];
  const simdUpperList: string[] = [];
  let flagsModified = false;
  let hasRead = false;
  let hasWrite = false;
  let hasAtomic = false;
  let retCount = 0;
  let hasIndirectStoreOrAlias = false;

  // Track which x64 routines write ymm/zmm without vzeroupper.
  let wroteYmmOrZmm = false;
  let sawVzeroUpperAfterWide = false;

  const limit = insns.length > MAX_CLOBBER_INSNS ? MAX_CLOBBER_INSNS : insns.length;
  for (let i = 0; i < limit; i++) {
    const insn = insns[i]!;
    const ws = collectInsnWrites(arch, insn);
    for (let j = 0; j < ws.length; j++) addUniqueStr(allWritesList, ws[j]!);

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

    // SIMD upper-state tracking
    if (arch.id === "linux-aarch64") {
      if (abi === "aapcs64" && insn.opWidth === 128) {
        for (let j = 0; j < ws.length; j++) {
          const w = ws[j]!;
          if (ARM64_CALLEE_SAVED_SIMD.has(w)) {
            addUniqueStr(simdUpperList, `${w}[127:64]`);
          }
        }
      }
    } else {
      if (insn.opName === "vzeroupper") {
        sawVzeroUpperAfterWide = true;
      } else if (insn.opWidth >= 256) {
        wroteYmmOrZmm = true;
        sawVzeroUpperAfterWide = false;
      }
    }

    // Control flow & completeness
    const fallthrough = i + 1 < limit ? i + 1 : -1;
    const isNonLrArm64Ret = isArm64NonLrRet(arch, insn);
    if ((insn.branchKind === "ret" || insn.opClass === "ret") && !isNonLrArm64Ret) {
      retCount += 1;
      continue;
    }
    if (insn.opClass === "syscall") {
      addReason("unmodeled-syscall");
      if (fallthrough >= 0) {
        succs[i]!.push(fallthrough);
        preds[fallthrough]!.push(i);
      } else {
        addReason("fallthrough-past-end");
      }
      continue;
    }
    const isIndirectControl =
      isNonLrArm64Ret ||
      insn.opClass === "branch_indirect" ||
      insn.opName === "br" ||
      insn.opName === "blr" ||
      ((insn.branchKind === "jmp" || insn.branchKind === "call") && insn.branchTarget === null);
    if (isIndirectControl) {
      addReason(`indirect-control-flow-at-0x${insn.offset.toString(16)}`);
      continue;
    }
    if (insn.branchKind === "call") {
      const target = insn.branchTarget;
      if (target !== null) addUniqueNum(callsOutList, target);
      addReason(`unmodeled-call-at-0x${insn.offset.toString(16)}`);
      if (fallthrough >= 0) {
        succs[i]!.push(fallthrough);
        preds[fallthrough]!.push(i);
      } else {
        addReason("fallthrough-past-end");
      }
      continue;
    }
    if (insn.branchKind === "jmp") {
      const tIdx = insn.branchTarget !== null ? offsetToIndex.get(insn.branchTarget) : undefined;
      if (tIdx !== undefined && tIdx < limit) {
        succs[i]!.push(tIdx);
        preds[tIdx]!.push(i);
      } else {
        if (insn.branchTarget !== null) addUniqueNum(callsOutList, insn.branchTarget);
        addReason(`external-tail-branch-at-0x${insn.offset.toString(16)}`);
      }
      continue;
    }
    if (insn.branchKind === "jcc") {
      const tIdx = insn.branchTarget !== null ? offsetToIndex.get(insn.branchTarget) : undefined;
      if (tIdx !== undefined && tIdx < limit) {
        succs[i]!.push(tIdx);
        preds[tIdx]!.push(i);
      } else {
        addReason(`external-branch-at-0x${insn.offset.toString(16)}`);
      }
      if (fallthrough >= 0) {
        succs[i]!.push(fallthrough);
        preds[fallthrough]!.push(i);
      } else {
        addReason("fallthrough-past-end");
      }
      continue;
    }
    if (fallthrough >= 0) {
      succs[i]!.push(fallthrough);
      preds[fallthrough]!.push(i);
    } else {
      addReason("fallthrough-past-end");
    }
  }

  if (retCount === 0 && limit > 0) {
    addReason("no-return-instruction");
  }
  if (wroteYmmOrZmm && !sawVzeroUpperAfterWide) {
    addUniqueStr(simdUpperList, "ymm/zmm[upper]");
  }

  // Backward liveness for exact live_in at entry (index 0).
  const liveIn: string[][] = [];
  const insnReads: string[][] = [];
  const insnKills: string[][] = [];
  for (let i = 0; i < limit; i++) {
    liveIn.push([]);
    const insn = insns[i]!;
    insnReads.push(collectInsnReads(arch, insn));
    const kills: string[] = [];
    const ws = collectInsnWrites(arch, insn);
    for (let j = 0; j < ws.length; j++) {
      const w = ws[j]!;
      if (isFullWidthWrite(arch, insn, w)) kills.push(w);
    }
    insnKills.push(kills);
  }

  const queue: number[] = [];
  const inQueue = new Uint8Array(limit);
  for (let i = limit - 1; i >= 0; i--) {
    queue.push(i);
    inQueue[i] = 1;
  }
  let livenessSteps = 0;
  let qHead = 0;
  while (qHead < queue.length) {
    livenessSteps += 1;
    if (livenessSteps > MAX_LIVENESS_ITERS) {
      addReason("liveness-budget-exceeded");
      break;
    }
    const idx = queue[qHead++]!;
    inQueue[idx] = 0;
    const outList: string[] = [];
    const sc = succs[idx]!;
    for (let s = 0; s < sc.length; s++) {
      const sIn = liveIn[sc[s]!]!;
      for (let m = 0; m < sIn.length; m++) {
        addUniqueStr(outList, sIn[m] as string);
      }
    }
    const kills = insnKills[idx]!;
    const nextIn: string[] = [];
    for (let m = 0; m < outList.length; m++) {
      const reg = outList[m] as string;
      if (kills.indexOf(reg) < 0) nextIn.push(reg);
    }
    const reads = insnReads[idx]!;
    for (let r = 0; r < reads.length; r++) {
      addUniqueStr(nextIn, reads[r] as string);
    }

    const curIn = liveIn[idx]!;
    if (strSetsDiffer(nextIn, curIn)) {
      liveIn[idx] = nextIn;
      const pr = preds[idx]!;
      for (let p = 0; p < pr.length; p++) {
        const pi = pr[p]!;
        if (inQueue[pi] === 0) {
          queue.push(pi);
          inQueue[pi] = 1;
        }
      }
    }
  }

  // Conservative stack-frame & exact callee-saved save/restore verification (straight-line /
  // true CFG execution order; fail closed on branching/looping stack paths).
  let maxStackDepth = 0;
  const spName = arch.id === "linux-aarch64" ? "sp" : "rsp";
  let spKnown = true;
  let curSpDelta = 0;
  type SavedSlot = { start: number; end: number; reg: string; width: number };
  const savedSlots: SavedSlot[] = [];
  const invalidateOverlapping = (wStart: number, wEnd: number): void => {
    let writeIdx = 0;
    for (let s = 0; s < savedSlots.length; s++) {
      const slot = savedSlots[s]!;
      if (!(slot.start < wEnd && wStart < slot.end)) {
        savedSlots[writeIdx++] = slot;
      }
    }
    savedSlots.length = writeIdx;
  };
  const findExactSlot = (start: number, widthBytes: number, reg: string): number => {
    const end = start + widthBytes;
    for (let s = 0; s < savedSlots.length; s++) {
      const slot = savedSlots[s]!;
      if (slot.start === start && slot.end === end && slot.reg === reg && slot.width >= 64) {
        return s;
      }
    }
    return -1;
  };
  const modifiedBeforeSave = new Set<string>();
  const restoredRegs = new Set<string>();
  const dirtyAfterRestore = new Set<string>();

  let touchesStackOrCallee = false;
  for (let i = 0; i < limit; i++) {
    const ws = collectInsnWrites(arch, insns[i]!);
    for (let w = 0; w < ws.length; w++) {
      const wn = ws[w]!;
      if (wn === spName || calleeSaved.has(wn)) {
        touchesStackOrCallee = true;
        break;
      }
    }
    if (!touchesStackOrCallee && (insns[i]!.opName === "push" || insns[i]!.opName === "pop")) {
      touchesStackOrCallee = true;
    }
    if (touchesStackOrCallee) break;
  }

  const execVisited = new Uint8Array(limit);
  let curIdx = limit > 0 ? 0 : -1;
  while (curIdx >= 0 && curIdx < limit) {
    if (execVisited[curIdx] === 1) {
      if (touchesStackOrCallee) {
        spKnown = false;
        addReason("non-straight-line-stack-restoration");
      }
      break;
    }
    execVisited[curIdx] = 1;
    const insn = insns[curIdx]!;
    const reads = insnReads[curIdx]!;
    const writes = collectInsnWrites(arch, insn);

    // Detect sp escape (e.g. mov rdi, rsp / lea rax, [rsp + 8] / add x0, sp, #... / push rsp)
    // which could allow aliasing stack stores or memory-destination pops.
    for (let w = 0; w < writes.length; w++) {
      const wn = writes[w]!;
      if (wn !== spName && reads.indexOf(spName) >= 0 && (insn.memAccess.length === 0 || insn.opName === "lea")) {
        hasIndirectStoreOrAlias = true;
        savedSlots.length = 0;
      }
    }
    if (
      arch.id === "linux-x86_64" &&
      insn.opName === "push" &&
      insn.readsRegs.length > 0 &&
      archNormalizeReg(arch, insn.readsRegs[0] as string) === "rsp"
    ) {
      hasIndirectStoreOrAlias = true;
      savedSlots.length = 0;
    }

    let handledSpInsn = false;
    const restoredThisInsn: string[] = [];

    if (spKnown) {
      if (arch.id === "linux-x86_64") {
        if (insn.opName === "push") {
          handledSpInsn = true;
          curSpDelta -= 8;
          if (-curSpDelta > maxStackDepth) maxStackDepth = -curSpDelta;
          invalidateOverlapping(curSpDelta, curSpDelta + 8);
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
            if (rn !== "rsp" && calleeSaved.has(rn) && !modifiedBeforeSave.has(rn)) {
              savedSlots.push({ start: curSpDelta, end: curSpDelta + 8, reg: rn, width: 64 });
            }
          }
        } else if (insn.opName === "pop") {
          const isPopRsp =
            (insn.dstReg !== null && isSpName(arch, archNormalizeReg(arch, insn.dstReg))) ||
            writes.indexOf(spName) >= 0;
          if (isPopRsp) {
            spKnown = false;
            savedSlots.length = 0;
            addReason("non-constant-stack-pointer");
          } else {
            handledSpInsn = true;
            const isRegPop =
              insn.opWidth === 64 &&
              insn.memAccess.length === 1 &&
              insn.memAccess[0]!.kind === "read" &&
              insn.memAccess[0]!.base === "rsp" &&
              insn.dstReg !== null;
            if (isRegPop) {
              const rn = archNormalizeReg(arch, insn.dstReg as string);
              const slotIdx = findExactSlot(curSpDelta, 8, rn);
              if (slotIdx >= 0) {
                restoredRegs.add(rn);
                dirtyAfterRestore.delete(rn);
                restoredThisInsn.push(rn);
              }
            }
            invalidateOverlapping(curSpDelta, curSpDelta + 8);
            curSpDelta += 8;
            if (!isRegPop) {
              // x86-64 computes an RSP-based POP memory destination AFTER incrementing RSP.
              for (let m = 0; m < insn.memAccess.length; m++) {
                const acc = insn.memAccess[m]!;
                if (acc.kind !== "write" && acc.kind !== "readwrite") continue;
                if (acc.base !== null && isSpName(arch, archNormalizeReg(arch, acc.base))) {
                  if (acc.index !== null || acc.width <= 0) {
                    hasIndirectStoreOrAlias = true;
                    savedSlots.length = 0;
                  } else {
                    invalidateOverlapping(curSpDelta + acc.disp, curSpDelta + acc.disp + acc.width);
                  }
                } else if (savedSlots.length > 0) {
                  hasIndirectStoreOrAlias = true;
                  savedSlots.length = 0;
                }
              }
            }
          }
        } else if (
          (insn.opName === "sub" || insn.opName === "add") &&
          insn.dstReg === "rsp" &&
          insn.memAccess.length === 0 &&
          insn.immediate !== null
        ) {
          handledSpInsn = true;
          curSpDelta += insn.opName === "add" ? insn.immediate : -insn.immediate;
          if (-curSpDelta > maxStackDepth) maxStackDepth = -curSpDelta;
        }
      } else {
        const dstN = insn.dstReg !== null ? archNormalizeReg(arch, insn.dstReg) : "";
        const srcN = insn.srcReg !== null ? archNormalizeReg(arch, insn.srcReg) : "";
        if (
          (insn.opName === "sub" || insn.opName === "add") &&
          dstN === "sp" &&
          srcN === "sp" &&
          insn.srcReg2 === null &&
          insn.immediate !== null
        ) {
          handledSpInsn = true;
          curSpDelta += insn.opName === "add" ? insn.immediate : -insn.immediate;
          if (-curSpDelta > maxStackDepth) maxStackDepth = -curSpDelta;
        } else if (
          insn.writeback !== "none" &&
          insn.immediate !== null &&
          insn.memAccess.length > 0 &&
          insn.memAccess[0]!.base === "sp"
        ) {
          handledSpInsn = true;
          const isPre = insn.writeback === "pre";
          if (isPre) {
            curSpDelta += insn.immediate;
            if (-curSpDelta > maxStackDepth) maxStackDepth = -curSpDelta;
          }
          const wBytes = insn.opWidth >= 128 ? 16 : insn.opWidth >= 64 ? 8 : 4;
          if (insn.opName === "stp" || insn.opName === "str") {
            const pairSrcs: (string | null)[] =
              insn.opName === "stp" ? [insn.srcReg, insn.srcReg2] : [insn.srcReg];
            for (let s = 0; s < pairSrcs.length; s++) {
              const raw = pairSrcs[s] ?? null;
              const slotOff = curSpDelta + s * wBytes;
              invalidateOverlapping(slotOff, slotOff + wBytes);
              if (raw !== null) {
                const rn = archNormalizeReg(arch, raw);
                if (rn !== "sp" && rn !== "xzr" && wBytes >= 8 && calleeSaved.has(rn) && !modifiedBeforeSave.has(rn)) {
                  savedSlots.push({ start: slotOff, end: slotOff + wBytes, reg: rn, width: wBytes * 8 });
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
              const slotOff = curSpDelta + s * wBytes;
              const slotIdx = wBytes >= 8 ? findExactSlot(slotOff, wBytes, rn) : -1;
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
              const rn = restoredList[s] as string;
              restoredRegs.add(rn);
              dirtyAfterRestore.delete(rn);
              restoredThisInsn.push(rn);
            }
            for (let s = 0; s < clobberedList.length; s++) {
              const rn = clobberedList[s] as string;
              modifiedBeforeSave.add(rn);
              restoredRegs.delete(rn);
              dirtyAfterRestore.add(rn);
            }
            if (!isPre && insn.immediate > 0) {
              invalidateOverlapping(curSpDelta, curSpDelta + pairDsts.length * wBytes);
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
                  savedSlots.length = 0;
                } else {
                  const wStart = isPre ? curSpDelta + (acc.disp - insn.immediate) : curSpDelta + acc.disp;
                  invalidateOverlapping(wStart, wStart + acc.width);
                }
              }
            }
          }
          if (!isPre) {
            curSpDelta += insn.immediate;
            if (-curSpDelta > maxStackDepth) maxStackDepth = -curSpDelta;
          }
        }
      }

      // Non-handled memory writes & read-modify-write accesses invalidate overlapping SP-frame
      // saved slots, and any non-SP-based, indexed, register-indexed bit-test, or implicit string
      // write while callee-saved slots are live fails closed (aliasing cannot be excluded).
      if (!handledSpInsn) {
        if (
          insn.opClass === "string" &&
          savedSlots.length > 0 &&
          (insn.opName.startsWith("movs") ||
            insn.opName.startsWith("stos") ||
            (!insn.opName.startsWith("cmps") && !insn.opName.startsWith("scas") && !insn.opName.startsWith("lods")))
        ) {
          hasIndirectStoreOrAlias = true;
          savedSlots.length = 0;
        }
        const isRegIndexedBitStore =
          arch.id === "linux-x86_64" &&
          insn.opClass === "bittest" &&
          insn.srcReg !== null;
        for (let m = 0; m < insn.memAccess.length; m++) {
          const acc = insn.memAccess[m]!;
          if (acc.kind !== "write" && acc.kind !== "readwrite") continue;
          if (acc.base !== null && isSpName(arch, archNormalizeReg(arch, acc.base))) {
            if (isRegIndexedBitStore || acc.index !== null || acc.width <= 0) {
              if (savedSlots.length > 0 || acc.index !== null || acc.width <= 0) {
                hasIndirectStoreOrAlias = true;
                savedSlots.length = 0;
              }
            } else {
              const wStart = curSpDelta + acc.disp;
              invalidateOverlapping(wStart, wStart + acc.width);
            }
          } else if (savedSlots.length > 0) {
            hasIndirectStoreOrAlias = true;
            savedSlots.length = 0;
          }
        }
      }
    }

    // Apply register-write invalidation for EVERY instruction (including `pop` / `ldp` / `ldr` loads
    // that did NOT restore a verified saved slot).
    for (let w = 0; w < writes.length; w++) {
      const wn = writes[w]!;
      if (wn === spName) {
        if (!handledSpInsn) {
          spKnown = false;
          addReason("non-constant-stack-pointer");
        }
      } else if (calleeSaved.has(wn) && restoredThisInsn.indexOf(wn) < 0) {
        modifiedBeforeSave.add(wn);
        if (restoredRegs.has(wn)) {
          restoredRegs.delete(wn);
          dirtyAfterRestore.add(wn);
        }
      }
    }

    if (insn.branchKind === "ret" || insn.opClass === "ret") {
      break;
    }
    const nextSuccs = succs[curIdx]!;
    if (nextSuccs.length === 0) {
      break;
    }
    if (nextSuccs.length > 1 || insn.branchKind === "jcc") {
      if (touchesStackOrCallee) {
        spKnown = false;
        addReason("non-straight-line-stack-restoration");
      }
      break;
    }
    curIdx = nextSuccs[0]!;
  }

  const stackBytes: number | null = spKnown ? maxStackDepth : null;
  if (hasIndirectStoreOrAlias) {
    addReason("stack-slot-aliasing-possible");
  }
  if (retCount > 1) {
    // Multiple return sites require per-path restoration proof; mark incomplete for exact restoration.
    addReason("multiple-return-paths");
  }

  const complete = incompleteReasons.length === 0;
  const writesSorted: string[] = [];
  for (let i = 0; i < allWritesList.length; i++) {
    const r = allWritesList[i] as string;
    if (!isSpName(arch, r)) writesSorted.push(r);
  }
  writesSorted.sort();

  const liveInSorted: string[] = [];
  if (liveIn.length > 0) {
    const entryIn = liveIn[0]!;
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
      if (restoredRegs.has(r) && !dirtyAfterRestore.has(r) && spKnown && curSpDelta === 0) {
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
