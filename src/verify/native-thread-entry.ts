/**
 * Static `clone` / `spawn_worker` verified-entry & stack-bounds verifier (`P3.2` / `FB2-04`).
 *
 * Enforces fail-closed worker launch invariants on raw x86-64 and AArch64 machine code:
 *   1. Identifies every direct `call`/`bl` or tail `jmp`/`b` targeting any `spawn_worker` VA.
 *   2. Treats EVERY branch/call/certified-jump-table target and external entry inside the routine
 *      as a basic-block boundary and runs forward CFG constant propagation over the flat constant
 *      lattice (Kildall 1973, POPL '73), preserving ABI callee-saved registers across calls only
 *      when proved preserved (System V AMD64 / AAPCS64; verified against callee code in whole-image
 *      ELF mode and for intra-span callees).
 *   3. Statically resolves the worker entry VA (`rdi` on x86-64 via RIP-relative `lea` or exact
 *      constant/copy; `x0` on AArch64 via `adr` or `adrp`+`add` or exact constant/copy) and
 *      `stack_bytes` (`rdx` on x86-64; `x2` on AArch64, including ARM DDI 0487 `ORR (immediate)`
 *      bitmask-immediate `mov` aliases).
 *   4. Permits `jmp_indirect` ONLY when backed by a closed-world read-only certified jump table
 *      (`jump-tables.ts`), adding every certified target to block boundaries and switch CFG edges,
 *      while unconditionally refusing uncertified indirect jumps, indirect calls, and non-`x30`/
 *      non-`c3` returns.
 *   5. Refuses dynamic/unresolved worker pointers, data-section addresses, interior non-entry
 *      instruction offsets, or out-of-range/unaligned `stack_bytes` (`[4096, 1048576]`, 16-byte aligned).
 *   6. Composes with `evaluateSyscallSites` (`syscall-contracts.ts`) and preserves the honest
 *      `native_threads_unmodeled` premise unless `concurrentMemoryModelVerified === true`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { decodeLeaf, type DecodedInsn } from "./decode-x64.ts";
import { evaluateSyscallSites, type SyscallSiteCheck } from "./syscall-contracts.ts";

export const SPAWN_WORKER_MIN_STACK_BYTES = 4096;
export const SPAWN_WORKER_MAX_STACK_BYTES = 1_048_576;
export const SPAWN_WORKER_STACK_ALIGN = 16;

export type NativeThreadArch = "linux-x86_64" | "linux-aarch64";

export type NativeCloneSpanRange = {
  readonly startVa: number;
  readonly endVa: number;
};

export type CertifiedNativeJumpTable = {
  /** Span-relative byte offset of the certified `jmp_indirect` instruction (`jmp reg` / `br xN`). */
  readonly jmpOffset: number;
  /** Span-relative byte offsets of every proved intra-span target of that jump table. */
  readonly targetOffsets: readonly number[];
};

export type NativeCloneSpanSummaryInput = {
  readonly vaddr: number;
  readonly insns: readonly DecodedInsn[];
  readonly byteLength: number;
  /**
   * True ONLY for digest-audited catalog syscall primitives whose `syscall`/`svc` instructions
   * obey the Linux kernel syscall ABI (preserving ABI callee-saved GPRs).
   */
  readonly auditedSyscallPrimitive?: boolean;
  /** Certified read-only jump tables proved for this span by `certifyJumpTablesSelfContained`. */
  readonly certifiedJumpTables?: readonly CertifiedNativeJumpTable[];
};

export type NativeCloneVerifyRequest = {
  readonly arch: NativeThreadArch;
  readonly bytes: readonly number[];
  readonly codeBaseVa: number;
  readonly spawnWorkerEntryVas: readonly number[];
  readonly verifiedWorkerEntryVas: readonly number[];
  /** Optional full VA ranges of every `spawn_worker` span so interior branch targets fail closed. */
  readonly spawnWorkerRanges?: readonly NativeCloneSpanRange[];
  /** Optional span-relative offsets targeted by external branches/calls from other spans. */
  readonly externalEntryOffsets?: readonly number[];
  /**
   * Optional read-only constant jump tables certified for this span (`certifyJumpTablesSelfContained`).
   * Only `jmp_indirect` instructions listed here are permitted; every listed target offset is added
   * to the CFG block boundaries and modeled as an outgoing edge of the indirect jump.
   */
  readonly certifiedJumpTables?: readonly CertifiedNativeJumpTable[];
  /**
   * Optional whole-image map from callee entry VA to the set of ABI callee-saved registers proved
   * unmodified by that callee (`computeProvedCalleePreservedRegs`). When provided, external calls
   * preserve ONLY the intersection of ABI callee-saved registers and this proved set (failing
   * closed for unknown callees). When omitted, external calls preserve standard ABI callee-saved
   * registers (`rbx, rbp, r12-r15` on x86-64; `x19-x29` on AArch64) while internal intra-span
   * calls still fail closed on any callee-saved register written by the internal callee.
   */
  readonly calleePreservedRegsByVa?: ReadonlyMap<number, ReadonlySet<string>>;
  /**
   * When true (required for `ET_DYN` static PIE images relocated by ASLR), worker entry VAs must
   * be derived PC-relatively (`lea [rip+disp]` on x86-64; `adr`/`adrp+add` on AArch64) and not
   * from hardcoded link-time constant immediates (`mov edi, imm` / `movz`).
   */
  readonly requirePcRelativeWorkerVa?: boolean;
  readonly concurrentMemoryModelVerified?: boolean;
};

export type VerifiedWorkerCallSite = {
  readonly callOffset: number;
  readonly callVa: number;
  readonly targetVa: number;
  readonly workerEntryVa: number;
  readonly stackBytes: number;
};

export type NativeCloneVerifyResult =
  | {
      readonly ok: true;
      readonly callSites: readonly VerifiedWorkerCallSite[];
      readonly premises: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code:
        | "clone-invalid-input"
        | "clone-decode-failed"
        | "clone-unproved-worker-entry"
        | "clone-unverified-worker-entry"
        | "clone-non-pie-worker-entry"
        | "clone-invalid-stack-bytes"
        | "clone-indirect-transfer-forbidden"
        | "clone-non-call-transfer-forbidden"
        | "clone-interior-spawn-target"
        | "clone-misaligned-external-entry"
        | "clone-syscall-contract-failed";
      readonly offset: number;
      readonly message: string;
      readonly premises: readonly string[];
    };

function normX64Reg(reg: string | null): string | null {
  if (reg === null) return null;
  const r = reg.toLowerCase();
  if (r === "eax" || r === "ax" || r === "al" || r === "ah") return "rax";
  if (r === "ebx" || r === "bx" || r === "bl" || r === "bh") return "rbx";
  if (r === "ecx" || r === "cx" || r === "cl" || r === "ch") return "rcx";
  if (r === "edx" || r === "dx" || r === "dl" || r === "dh") return "rdx";
  if (r === "esi" || r === "si" || r === "sil") return "rsi";
  if (r === "edi" || r === "di" || r === "dil") return "rdi";
  if (r === "ebp" || r === "bp" || r === "bpl") return "rbp";
  if (r === "esp" || r === "sp" || r === "spl") return "rsp";
  const m = /^r(8|9|10|11|12|13|14|15)[dwb]?$/.exec(r);
  if (m !== null) return `r${m[1]!}`;
  return r;
}

function normArm64Reg(reg: string | null): string | null {
  if (reg === null) return null;
  const r = reg.toLowerCase();
  if (r === "wzr" || r === "xzr") return "xzr";
  if (r === "wsp" || r === "sp") return "sp";
  const m = /^[xw](\d+)$/.exec(r);
  if (m !== null) return `x${m[1]!}`;
  return r;
}

function parseArm64WordFromHex(bytesHex: string): number | null {
  const compact = bytesHex.replace(/\s+/g, "");
  if (compact.length !== 8 || !/^[0-9a-fA-F]{8}$/.test(compact)) return null;
  const b0 = Number.parseInt(compact.slice(0, 2), 16);
  const b1 = Number.parseInt(compact.slice(2, 4), 16);
  const b2 = Number.parseInt(compact.slice(4, 6), 16);
  const b3 = Number.parseInt(compact.slice(6, 8), 16);
  return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
}

function updateArm64WideMove(cur: bigint | undefined, word: number): bigint | null {
  const sf = (word >>> 31) & 1;
  const opc = (word >>> 29) & 3;
  const hw = (word >>> 21) & 3;
  if (sf === 0 && hw >= 2) return null;
  const shift = BigInt(hw * 16);
  const imm16 = BigInt((word >>> 5) & 0xffff);
  const maskWidth = sf === 1 ? 0xffffffffffffffffn : 0xffffffffn;
  if (opc === 2) return (imm16 << shift) & maskWidth;
  if (opc === 0) return (~(imm16 << shift)) & maskWidth;
  if (opc === 3) {
    if (cur === undefined) return null;
    const clearMask = ~(0xffffn << shift);
    return ((cur & clearMask) | (imm16 << shift)) & maskWidth;
  }
  return null;
}

function bigintToSafeNonNeg(v: bigint | undefined): number | null {
  if (v === undefined || v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(v);
}

/** System V AMD64 ABI callee-saved GPRs (`rsp` excluded: never tracked as a constant worker/stack arg). */
const X64_CALLEE_SAVED = new Set<string>(["rbx", "rbp", "r12", "r13", "r14", "r15"]);
/** AAPCS64 callee-saved GPRs (`sp` excluded). */
const ARM64_CALLEE_SAVED = new Set<string>([
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29",
]);

function abiCalleeSavedForArch(arch: NativeThreadArch): ReadonlySet<string> {
  return arch === "linux-x86_64" ? X64_CALLEE_SAVED : ARM64_CALLEE_SAVED;
}

function collectWrittenRegs(arch: NativeThreadArch, insn: DecodedInsn, out: Set<string>): void {
  const norm = arch === "linux-x86_64" ? normX64Reg : normArm64Reg;
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const r = norm(insn.writesRegs[i]!);
    if (r !== null && r !== "xzr") out.add(r);
  }
  const dst = norm(insn.dstReg);
  if (dst !== null && dst !== "xzr") out.add(dst);
  if (arch === "linux-x86_64" && (insn.opName === "xchg" || insn.opName === "cmpxchg")) {
    const sr = norm(insn.srcReg);
    if (sr !== null) out.add(sr);
  }
}

function isForbiddenIndirectTransfer(
  arch: NativeThreadArch,
  insn: DecodedInsn,
  certifiedJmpOffsets: ReadonlySet<number>,
): boolean {
  if (insn.opClass === "jmp_indirect") {
    return !certifiedJmpOffsets.has(insn.offset);
  }
  if (insn.opClass === "call_indirect") {
    return true;
  }
  if (
    (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
    insn.branchTarget === null
  ) {
    return true;
  }
  if (
    insn.opClass === "ret" &&
    ((arch === "linux-aarch64" && insn.srcReg !== "x30") ||
      (arch === "linux-x86_64" && insn.bytesHex !== "c3"))
  ) {
    return true;
  }
  return false;
}

function stopsLinearFallthrough(insn: DecodedInsn): boolean {
  return (
    insn.terminates ||
    insn.branchKind === "jmp" ||
    insn.opClass === "ret" ||
    insn.opClass === "jmp_indirect"
  );
}

function collectBlockBoundaryOffsets(
  insns: readonly DecodedInsn[],
  byteLength: number,
  certifiedJumpMap: ReadonlyMap<number, readonly number[]>,
): Set<number> {
  const boundaries = new Set<number>([0]);
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (
      (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") &&
      insn.branchTarget !== null &&
      insn.branchTarget >= 0 &&
      insn.branchTarget < byteLength
    ) {
      boundaries.add(insn.branchTarget);
    }
    if (insn.opClass === "jmp_indirect") {
      const targets = certifiedJumpMap.get(insn.offset);
      if (targets !== undefined) {
        for (let t = 0; t < targets.length; t++) {
          boundaries.add(targets[t]!);
        }
      }
    }
    if (
      insn.branchKind === "jcc" ||
      insn.branchKind === "jmp" ||
      insn.opClass === "ret" ||
      insn.opClass === "jmp_indirect" ||
      insn.terminates
    ) {
      const nextOff = insn.offset + insn.length;
      if (nextOff < byteLength) {
        boundaries.add(nextOff);
      }
    }
  }
  return boundaries;
}

type TrackedRegVal = {
  readonly val: bigint;
  readonly pcRelative: boolean;
};

function cloneRegState(src: ReadonlyMap<string, TrackedRegVal>): Map<string, TrackedRegVal> {
  const out = new Map<string, TrackedRegVal>();
  for (const [k, v] of src.entries()) {
    out.set(k, v);
  }
  return out;
}

/**
 * Meet on the flat constant lattice `(val, pcRelative)` (Kildall 1973, POPL '73):
 *   bottom < (val, true) < (val, false) < top
 * A register survives a CFG join only when both incoming paths agree on its exact 64-bit
 * value; `pcRelative` is preserved only when BOTH paths derived the value PC-relatively.
 */
function meetRegStates(
  a: ReadonlyMap<string, TrackedRegVal>,
  b: ReadonlyMap<string, TrackedRegVal>,
): Map<string, TrackedRegVal> {
  const out = new Map<string, TrackedRegVal>();
  for (const [k, va] of a.entries()) {
    const vb = b.get(k);
    if (vb !== undefined && va.val === vb.val) {
      out.set(k, { val: va.val, pcRelative: va.pcRelative && vb.pcRelative });
    }
  }
  return out;
}

function regStatesEqual(
  a: ReadonlyMap<string, TrackedRegVal>,
  b: ReadonlyMap<string, TrackedRegVal>,
): boolean {
  if (a.size !== b.size) return false;
  for (const [k, va] of a.entries()) {
    const vb = b.get(k);
    if (vb === undefined || vb.val !== va.val || vb.pcRelative !== va.pcRelative) {
      return false;
    }
  }
  return true;
}

function retainPreservedRegs(
  regs: Map<string, TrackedRegVal>,
  preserved: ReadonlySet<string>,
): void {
  if (preserved.size === 0) {
    regs.clear();
    return;
  }
  const toDelete: string[] = [];
  for (const k of regs.keys()) {
    if (!preserved.has(k)) {
      toDelete.push(k);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    regs.delete(toDelete[i]!);
  }
}

function stepX64Regs(insn: DecodedInsn, codeBaseVa: number, regs: Map<string, TrackedRegVal>): void {
  const dst = normX64Reg(insn.dstReg);
  const clearWritten = (): void => {
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const r = normX64Reg(insn.writesRegs[i]!);
      if (r !== null) regs.delete(r);
    }
    if (dst !== null) regs.delete(dst);
    if (insn.opName === "xchg" || insn.opName === "cmpxchg") {
      const sr = normX64Reg(insn.srcReg);
      if (sr !== null) regs.delete(sr);
    }
  };
  if (insn.opClass === "syscall") {
    regs.clear();
    return;
  }

  if (insn.opClass === "lea" && dst !== null && insn.memAccess.length === 1) {
    const ma = insn.memAccess[0]!;
    if (ma.ripRelative && ma.base === null && ma.index === null) {
      const targetVa = codeBaseVa + insn.offset + insn.length + ma.disp;
      if (Number.isSafeInteger(targetVa) && targetVa >= 0) {
        if (insn.opWidth === 64 && insn.dstSubReg === "full64") {
          regs.set(dst, { val: BigInt(targetVa), pcRelative: true });
          return;
        }
        if (insn.opWidth === 32 && insn.dstSubReg === "low32") {
          // 32-bit LEA zero-extends a 32-bit truncated address into the 64-bit register;
          // it is NOT a full 64-bit PC-relative pointer (fails PIE / >4 GiB checks).
          regs.set(dst, { val: BigInt(targetVa) & 0xffffffffn, pcRelative: false });
          return;
        }
      }
    }
    // 16-bit LEA (0x66 prefix, opWidth === 16) preserves upper 48 bits of the destination
    // register, so invalidate the register completely rather than recording a forged pointer.
    clearWritten();
    return;
  }

  if (
    insn.opClass === "mov" &&
    (insn.opName === "mov" || insn.opName === "movabs") &&
    dst !== null &&
    (insn.dstSubReg === "full64" || insn.dstSubReg === "low32") &&
    insn.memAccess.length === 0
  ) {
    if (insn.srcReg !== null) {
      const srcLower = insn.srcReg.toLowerCase();
      const isNarrowSrc =
        /^[a-d][hl]$|^(?:ax|bx|cx|dx|si|di|bp|sp|sil|dil|bpl|spl)$|^r(?:8|9|10|11|12|13|14|15)[bw]$/.test(srcLower);
      const src = isNarrowSrc ? null : normX64Reg(insn.srcReg);
      const sv = src !== null ? regs.get(src) : undefined;
      if (sv !== undefined && (insn.opWidth === 64 || insn.opWidth === 32)) {
        regs.set(dst, {
          val: insn.opWidth === 32 ? sv.val & 0xffffffffn : sv.val,
          pcRelative: insn.opWidth === 64 && sv.pcRelative,
        });
        return;
      }
    } else if (insn.immediate !== null) {
      if (insn.opWidth === 32 && insn.immediate >= 0) {
        regs.set(dst, { val: BigInt(insn.immediate >>> 0), pcRelative: false });
        return;
      }
      if (insn.opWidth === 64 && insn.immediate >= 0) {
        regs.set(dst, { val: BigInt(insn.immediate), pcRelative: false });
        return;
      }
    }
  }

  if (insn.opName === "xor" && dst !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
    const src = normX64Reg(insn.srcReg);
    if (src === dst && (insn.opWidth === 32 || insn.opWidth === 64)) {
      regs.set(dst, { val: 0n, pcRelative: false });
      return;
    }
  }

  clearWritten();
}

function stepArm64Regs(insn: DecodedInsn, codeBaseVa: number, regs: Map<string, TrackedRegVal>): void {
  const dst = normArm64Reg(insn.dstReg);
  const clearWritten = (): void => {
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const r = normArm64Reg(insn.writesRegs[i]!);
      if (r !== null) regs.delete(r);
    }
    if (dst !== null) regs.delete(dst);
  };

  if (insn.opClass === "syscall") {
    regs.clear();
    return;
  }
  if (dst === "xzr") {
    // `xzr`/`wzr` discards writes to itself, but multi-destination and writeback
    // instructions (`ldp xzr, x0, [sp]`, `ldr xzr, [x0], #8`, etc.) still write
    // other registers listed in `insn.writesRegs` and MUST invalidate them.
    clearWritten();
    return;
  }

  if (
    insn.opClass === "adr" &&
    dst !== null &&
    insn.immediate !== null &&
    insn.opWidth === 64 &&
    insn.dstSubReg === "full64" &&
    insn.dstReg !== null &&
    /^x\d+$/i.test(insn.dstReg)
  ) {
    const pcVa = codeBaseVa + insn.offset;
    const va =
      insn.opName === "adrp"
        ? Math.floor(pcVa / 4096) * 4096 + insn.immediate
        : pcVa + insn.immediate;
    if (Number.isSafeInteger(va) && va >= 0) {
      regs.set(dst, { val: BigInt(va), pcRelative: true });
      return;
    }
    clearWritten();
    return;
  }

  if (
    insn.opClass === "mov" &&
    (insn.opName === "movz" || insn.opName === "movn" || insn.opName === "movk") &&
    dst !== null
  ) {
    const word = parseArm64WordFromHex(insn.bytesHex);
    if (word !== null) {
      const cur = regs.get(dst);
      const next = updateArm64WideMove(cur !== undefined ? cur.val : undefined, word);
      if (next !== null) {
        regs.set(dst, { val: next, pcRelative: false });
        return;
      }
    }
    clearWritten();
    return;
  }

  if (
    insn.opClass === "mov" &&
    insn.opName === "mov" &&
    dst !== null &&
    (insn.dstSubReg === "full64" || insn.dstSubReg === "low32") &&
    insn.memAccess.length === 0
  ) {
    if (insn.srcReg !== null) {
      const src = normArm64Reg(insn.srcReg);
      if (src === "xzr") {
        regs.set(dst, { val: 0n, pcRelative: false });
        return;
      }
      const sv = src !== null ? regs.get(src) : undefined;
      if (sv !== undefined && (insn.opWidth === 64 || insn.opWidth === 32)) {
        regs.set(dst, {
          val: insn.opWidth === 32 ? sv.val & 0xffffffffn : sv.val,
          pcRelative: insn.opWidth === 64 && insn.dstSubReg === "full64" && sv.pcRelative,
        });
        return;
      }
    } else if (insn.immediate !== null && insn.immediate >= 0 && Number.isSafeInteger(insn.immediate)) {
      // ARM DDI 0487 `ORR (immediate)` alias `MOV (bitmask immediate)` (`mov Xd/Wd, #imm`,
      // e.g. `mov x2, #4096`): non-PC-relative immediate write; 32-bit Wd zero-extends to 64 bits.
      if (insn.opWidth === 32 && insn.dstSubReg === "low32") {
        regs.set(dst, { val: BigInt(insn.immediate >>> 0), pcRelative: false });
        return;
      }
      if (insn.opWidth === 64 && insn.dstSubReg === "full64") {
        regs.set(dst, { val: BigInt(insn.immediate), pcRelative: false });
        return;
      }
    }
  }

  if (
    insn.opClass === "alu" &&
    insn.opName === "add" &&
    dst !== null &&
    insn.srcReg !== null &&
    insn.immediate !== null &&
    insn.memAccess.length === 0 &&
    insn.opWidth === 64 &&
    insn.dstSubReg === "full64" &&
    insn.srcSubReg === "full64"
  ) {
    const src = normArm64Reg(insn.srcReg);
    const sv = src !== null ? regs.get(src) : undefined;
    if (sv !== undefined) {
      regs.set(dst, {
        val: (sv.val + BigInt(insn.immediate)) & 0xffffffffffffffffn,
        pcRelative: sv.pcRelative,
      });
      return;
    }
  }

  clearWritten();
}

/**
 * Whole-image inter-span analysis proving which ABI callee-saved GPRs each executable span leaves
 * unmodified across all paths and transitive direct callees. Fails closed (marks all callee-saved
 * registers clobbered) on any uncertified indirect transfer, unknown external target, non-audited
 * raw syscall, or fallthrough into an unknown address.
 */
export function computeProvedCalleePreservedRegs(
  arch: NativeThreadArch,
  spans: readonly NativeCloneSpanSummaryInput[],
): Map<number, ReadonlySet<string>> {
  const abiCalleeSaved = abiCalleeSavedForArch(arch);
  const spanIndexByVaddr = new Map<number, number>();
  for (let i = 0; i < spans.length; i++) {
    spanIndexByVaddr.set(spans[i]!.vaddr, i);
  }

  const clobbersBySpan: Set<string>[] = [];
  const edgesBySpan: number[][] = [];
  const clobberAll = (set: Set<string>): void => {
    for (const r of abiCalleeSaved) set.add(r);
  };

  for (let i = 0; i < spans.length; i++) {
    const sp = spans[i]!;
    const clobbers = new Set<string>();
    const edges: number[] = [];
    const certJmpOffsets = new Set<number>();
    if (sp.certifiedJumpTables !== undefined) {
      for (let j = 0; j < sp.certifiedJumpTables.length; j++) {
        certJmpOffsets.add(sp.certifiedJumpTables[j]!.jmpOffset);
      }
    }

    const written = new Set<string>();
    for (let k = 0; k < sp.insns.length; k++) {
      const insn = sp.insns[k]!;
      written.clear();
      collectWrittenRegs(arch, insn, written);
      for (const r of written) {
        if (abiCalleeSaved.has(r)) clobbers.add(r);
      }
      if (insn.opClass === "syscall") {
        if (sp.auditedSyscallPrimitive !== true) {
          clobberAll(clobbers);
        }
        continue;
      }
      if (isForbiddenIndirectTransfer(arch, insn, certJmpOffsets)) {
        clobberAll(clobbers);
        continue;
      }
      if (
        (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
        insn.branchTarget !== null &&
        (insn.branchTarget < 0 || insn.branchTarget >= sp.byteLength)
      ) {
        const targetVa = sp.vaddr + insn.branchTarget;
        const targetIdx = spanIndexByVaddr.get(targetVa);
        if (targetIdx === undefined) {
          clobberAll(clobbers);
        } else if (edges.indexOf(targetIdx) < 0) {
          edges.push(targetIdx);
        }
      }
    }

    // Account for fallthrough off the end of a non-terminating span into an adjacent span.
    const last = sp.insns.length > 0 ? sp.insns[sp.insns.length - 1]! : null;
    if (last === null || !stopsLinearFallthrough(last)) {
      const fallIdx = spanIndexByVaddr.get(sp.vaddr + sp.byteLength);
      if (fallIdx === undefined) {
        clobberAll(clobbers);
      } else if (edges.indexOf(fallIdx) < 0) {
        edges.push(fallIdx);
      }
    }

    clobbersBySpan.push(clobbers);
    edgesBySpan.push(edges);
  }

  // Monotone fixed-point propagation over the inter-span call/jump graph.
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < spans.length; i++) {
      const dstClobbers = clobbersBySpan[i]!;
      if (dstClobbers.size >= abiCalleeSaved.size) continue;
      const edges = edgesBySpan[i]!;
      for (let e = 0; e < edges.length; e++) {
        const calleeClobbers = clobbersBySpan[edges[e]!]!;
        for (const r of calleeClobbers) {
          if (!dstClobbers.has(r)) {
            dstClobbers.add(r);
            changed = true;
          }
        }
      }
    }
  }

  const result = new Map<number, ReadonlySet<string>>();
  for (let i = 0; i < spans.length; i++) {
    const clobbers = clobbersBySpan[i]!;
    const preserved = new Set<string>();
    for (const r of abiCalleeSaved) {
      if (!clobbers.has(r)) preserved.add(r);
    }
    result.set(spans[i]!.vaddr, preserved);
  }
  return result;
}

type CfgBasicBlock = {
  readonly startIdx: number;
  readonly endIdx: number;
  readonly startOffset: number;
  readonly succs: number[];
};

/**
 * Statically verifies every `spawn_worker` (`clone`) call/tail-jump site inside `req.bytes`
 * so worker entry targets and stack sizes are proved before launch (`FB2-04`).
 */
export function verifyNativeCloneCallSites(req: NativeCloneVerifyRequest): NativeCloneVerifyResult {
  const defaultPremises = req.concurrentMemoryModelVerified === true ? [] : ["native_threads_unmodeled"];

  if (req.bytes.length === 0 || !Number.isSafeInteger(req.codeBaseVa) || req.codeBaseVa < 0) {
    return {
      ok: false,
      code: "clone-invalid-input",
      offset: 0,
      message: "bytes must be non-empty and codeBaseVa must be a non-negative safe integer",
      premises: defaultPremises,
    };
  }
  const spawnSet = new Set<number>();
  for (let i = 0; i < req.spawnWorkerEntryVas.length; i++) {
    const va = req.spawnWorkerEntryVas[i]!;
    if (!Number.isSafeInteger(va) || va < 0) {
      return {
        ok: false,
        code: "clone-invalid-input",
        offset: 0,
        message: `invalid spawnWorkerEntryVa ${String(va)}`,
        premises: defaultPremises,
      };
    }
    spawnSet.add(va);
  }
  const verifiedSet = new Set<number>();
  for (let i = 0; i < req.verifiedWorkerEntryVas.length; i++) {
    const va = req.verifiedWorkerEntryVas[i]!;
    if (!Number.isSafeInteger(va) || va <= 0) {
      return {
        ok: false,
        code: "clone-invalid-input",
        offset: 0,
        message: `invalid verifiedWorkerEntryVa ${String(va)}`,
        premises: defaultPremises,
      };
    }
    verifiedSet.add(va);
  }

  const decoded = req.arch === "linux-x86_64" ? decodeLeaf(req.bytes) : decodeArm64Leaf(req.bytes);
  if (!decoded.ok) {
    return {
      ok: false,
      code: "clone-decode-failed",
      offset: decoded.offset,
      message: `${decoded.code}: ${decoded.message}`,
      premises: defaultPremises,
    };
  }

  const insns = decoded.insns;
  const insnIndexByOffset = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    insnIndexByOffset.set(insns[i]!.offset, i);
  }

  const spawnRanges = req.spawnWorkerRanges ?? [];
  for (let sr = 0; sr < spawnRanges.length; sr++) {
    const r = spawnRanges[sr]!;
    if (!Number.isSafeInteger(r.startVa) || !Number.isSafeInteger(r.endVa) || r.startVa < 0 || r.endVa <= r.startVa) {
      return {
        ok: false,
        code: "clone-invalid-input",
        offset: 0,
        message: `invalid spawnWorkerRange [${String(r.startVa)}, ${String(r.endVa)})`,
        premises: defaultPremises,
      };
    }
  }

  // Validate certified jump tables fail-closed before constructing CFG boundaries/edges.
  const certifiedJumpMap = new Map<number, readonly number[]>();
  const certifiedJmpOffsets = new Set<number>();
  if (req.certifiedJumpTables !== undefined) {
    for (let jt = 0; jt < req.certifiedJumpTables.length; jt++) {
      const entry: CertifiedNativeJumpTable = req.certifiedJumpTables[jt]!;
      const jmpIdx =
        Number.isSafeInteger(entry.jmpOffset) && entry.jmpOffset >= 0
          ? insnIndexByOffset.get(entry.jmpOffset)
          : undefined;
      if (
        jmpIdx === undefined ||
        insns[jmpIdx]!.opClass !== "jmp_indirect" ||
        certifiedJumpMap.has(entry.jmpOffset) ||
        entry.targetOffsets.length === 0
      ) {
        return {
          ok: false,
          code: "clone-invalid-input",
          offset: Number.isSafeInteger(entry.jmpOffset) && entry.jmpOffset >= 0 ? entry.jmpOffset : 0,
          message: `invalid certifiedJumpTables entry at offset 0x${(Number.isSafeInteger(entry.jmpOffset) && entry.jmpOffset >= 0 ? entry.jmpOffset : 0).toString(16)}`,
          premises: defaultPremises,
        };
      }
      const dedupTargets: number[] = [];
      for (let t = 0; t < entry.targetOffsets.length; t++) {
        const tOff = entry.targetOffsets[t]!;
        if (!Number.isSafeInteger(tOff) || tOff < 0 || !insnIndexByOffset.has(tOff)) {
          return {
            ok: false,
            code: "clone-misaligned-external-entry",
            offset: entry.jmpOffset,
            message: `certified jump-table target at offset 0x${(Number.isSafeInteger(tOff) && tOff >= 0 ? tOff : 0).toString(16)} does not land on an instruction boundary`,
            premises: defaultPremises,
          };
        }
        const tVa = req.codeBaseVa + tOff;
        if (spawnSet.has(tVa)) {
          return {
            ok: false,
            code: "clone-indirect-transfer-forbidden",
            offset: entry.jmpOffset,
            message: `certified jump-table target 0x${tVa.toString(16)} enters spawn_worker`,
            premises: defaultPremises,
          };
        }
        for (let sr = 0; sr < spawnRanges.length; sr++) {
          const range = spawnRanges[sr]!;
          if (tVa >= range.startVa && tVa < range.endVa) {
            return {
              ok: false,
              code: "clone-indirect-transfer-forbidden",
              offset: entry.jmpOffset,
              message: `certified jump-table target 0x${tVa.toString(16)} enters spawn_worker span [0x${range.startVa.toString(16)}, 0x${range.endVa.toString(16)})`,
              premises: defaultPremises,
            };
          }
        }
        if (dedupTargets.indexOf(tOff) < 0) dedupTargets.push(tOff);
      }
      certifiedJumpMap.set(entry.jmpOffset, dedupTargets);
      certifiedJmpOffsets.add(entry.jmpOffset);
    }
  }

  const boundaries = collectBlockBoundaryOffsets(insns, req.bytes.length, certifiedJumpMap);
  const externalRootOffsets = new Set<number>([0]);
  if (req.externalEntryOffsets !== undefined) {
    for (let i = 0; i < req.externalEntryOffsets.length; i++) {
      const extOff = req.externalEntryOffsets[i]!;
      if (!Number.isSafeInteger(extOff) || extOff < 0 || !insnIndexByOffset.has(extOff)) {
        return {
          ok: false,
          code: "clone-misaligned-external-entry",
          offset: Number.isSafeInteger(extOff) && extOff >= 0 ? extOff : 0,
          message: `external branch/call target at offset 0x${(Number.isSafeInteger(extOff) && extOff >= 0 ? extOff : 0).toString(16)} does not land on an instruction boundary`,
          premises: defaultPremises,
        };
      }
      boundaries.add(extOff);
      externalRootOffsets.add(extOff);
    }
  }

  // Whole-span syntactic/CFI checks over EVERY instruction (reachable or unreachable):
  // fail closed on misaligned internal targets, forbidden indirect transfers, interior
  // spawn_worker branches, and non-call transfers into spawn_worker.
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (
      (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") &&
      insn.branchTarget !== null &&
      insn.branchTarget >= 0 &&
      insn.branchTarget < req.bytes.length &&
      !insnIndexByOffset.has(insn.branchTarget)
    ) {
      return {
        ok: false,
        code: "clone-misaligned-external-entry",
        offset: insn.offset,
        message: `internal branch/call at 0x${insn.offset.toString(16)} targets misaligned offset 0x${insn.branchTarget.toString(16)}`,
        premises: defaultPremises,
      };
    }
    if (isForbiddenIndirectTransfer(req.arch, insn, certifiedJmpOffsets)) {
      return {
        ok: false,
        code: "clone-indirect-transfer-forbidden",
        offset: insn.offset,
        message: `indirect control transfer '${insn.opName}' at 0x${insn.offset.toString(16)} is forbidden in verified worker launcher`,
        premises: defaultPremises,
      };
    }
    if (
      (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
      insn.branchTarget !== null
    ) {
      const targetVa = req.codeBaseVa + insn.branchTarget;
      for (let sr = 0; sr < spawnRanges.length; sr++) {
        const range = spawnRanges[sr]!;
        if (targetVa > range.startVa && targetVa < range.endVa) {
          return {
            ok: false,
            code: "clone-interior-spawn-target",
            offset: insn.offset,
            message: `branch/call at 0x${insn.offset.toString(16)} targets interior offset 0x${targetVa.toString(16)} of spawn_worker span [0x${range.startVa.toString(16)}, 0x${range.endVa.toString(16)})`,
            premises: defaultPremises,
          };
        }
      }
      if (spawnSet.has(targetVa) && insn.branchKind !== "call") {
        return {
          ok: false,
          code: "clone-non-call-transfer-forbidden",
          offset: insn.offset,
          message: `non-call transfer '${insn.opName}' at 0x${insn.offset.toString(16)} into spawn_worker is forbidden (must use direct call/bl so parent return slot is hardware-established)`,
          premises: defaultPremises,
        };
      }
      if (
        insn.branchKind === "call" &&
        insn.branchTarget >= 0 &&
        insn.branchTarget < req.bytes.length
      ) {
        externalRootOffsets.add(insn.branchTarget);
      }
    }
  }

  // Partition instructions into basic blocks at every CFG boundary.
  const blocks: CfgBasicBlock[] = [];
  const blockIndexByOffset = new Map<number, number>();
  let blockStart = 0;
  for (let i = 1; i < insns.length; i++) {
    if (boundaries.has(insns[i]!.offset)) {
      const bIdx = blocks.length;
      const startOff = insns[blockStart]!.offset;
      blocks.push({ startIdx: blockStart, endIdx: i, startOffset: startOff, succs: [] });
      blockIndexByOffset.set(startOff, bIdx);
      blockStart = i;
    }
  }
  if (insns.length > 0) {
    const bIdx = blocks.length;
    const startOff = insns[blockStart]!.offset;
    blocks.push({ startIdx: blockStart, endIdx: insns.length, startOffset: startOff, succs: [] });
    blockIndexByOffset.set(startOff, bIdx);
  }

  const addSucc = (succs: number[], targetOff: number): void => {
    const targetBlock = blockIndexByOffset.get(targetOff);
    if (targetBlock !== undefined && succs.indexOf(targetBlock) < 0) {
      succs.push(targetBlock);
    }
  };
  for (let b = 0; b < blocks.length; b++) {
    const blk = blocks[b]!;
    const last = insns[blk.endIdx - 1]!;
    if (last.opClass === "jmp_indirect") {
      const targets = certifiedJumpMap.get(last.offset);
      if (targets !== undefined) {
        for (let t = 0; t < targets.length; t++) {
          addSucc(blk.succs, targets[t]!);
        }
      }
      continue;
    }
    if (last.branchKind === "jmp") {
      if (last.branchTarget !== null) {
        addSucc(blk.succs, last.branchTarget);
      }
      continue;
    }
    if (last.opClass === "ret" || last.terminates) {
      continue;
    }
    if (last.branchKind === "jcc" && last.branchTarget !== null) {
      addSucc(blk.succs, last.branchTarget);
    }
    if (blk.endIdx < insns.length) {
      addSucc(blk.succs, insns[blk.endIdx]!.offset);
    }
  }

  const abiCalleeSaved = abiCalleeSavedForArch(req.arch);
  const emptyRegSet = new Set<string>();
  const internalCallPreservedCache = new Map<number, ReadonlySet<string>>();

  // For an internal intra-span `call` targeting a block inside `req.bytes`, prove which ABI
  // callee-saved registers remain unmodified across all instructions reachable from that target.
  const computeInternalCallPreserved = (entryBlockIdx: number): ReadonlySet<string> => {
    const cached = internalCallPreservedCache.get(entryBlockIdx);
    if (cached !== undefined) return cached;
    const preserved = new Set<string>(abiCalleeSaved);
    const visited = new Set<number>([entryBlockIdx]);
    const queue: number[] = [entryBlockIdx];
    const written = new Set<string>();
    while (queue.length > 0 && preserved.size > 0) {
      const bIdx = queue.pop()!;
      const blk = blocks[bIdx]!;
      for (let i = blk.startIdx; i < blk.endIdx && preserved.size > 0; i++) {
        const insn = insns[i]!;
        written.clear();
        collectWrittenRegs(req.arch, insn, written);
        for (const r of written) preserved.delete(r);
        if (insn.opClass === "syscall") {
          preserved.clear();
          break;
        }
        if (
          (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
          insn.branchTarget !== null
        ) {
          if (insn.branchTarget >= 0 && insn.branchTarget < req.bytes.length) {
            if (insn.branchKind === "call") {
              const nestedBlk = blockIndexByOffset.get(insn.branchTarget);
              if (nestedBlk !== undefined && !visited.has(nestedBlk)) {
                visited.add(nestedBlk);
                queue.push(nestedBlk);
              }
            }
          } else {
            const extVa = req.codeBaseVa + insn.branchTarget;
            if (req.calleePreservedRegsByVa !== undefined) {
              const extPres = req.calleePreservedRegsByVa.get(extVa);
              if (extPres === undefined) {
                preserved.clear();
                break;
              }
              for (const r of Array.from(preserved)) {
                if (!extPres.has(r)) preserved.delete(r);
              }
            } else if (insn.branchKind !== "call") {
              // Tail-jump to unknown external code without whole-image summary: fail closed.
              preserved.clear();
              break;
            }
          }
        }
      }
      if (preserved.size === 0) break;
      const last = insns[blk.endIdx - 1]!;
      if (blk.endIdx === insns.length && !stopsLinearFallthrough(last)) {
        preserved.clear();
        break;
      }
      for (let s = 0; s < blk.succs.length; s++) {
        const succ = blk.succs[s]!;
        if (!visited.has(succ)) {
          visited.add(succ);
          queue.push(succ);
        }
      }
    }
    internalCallPreservedCache.set(entryBlockIdx, preserved);
    return preserved;
  };

  const preservedAcrossCall = (insn: DecodedInsn): ReadonlySet<string> => {
    if (insn.branchTarget === null) return emptyRegSet;
    if (insn.branchTarget >= 0 && insn.branchTarget < req.bytes.length) {
      const targetBlk = blockIndexByOffset.get(insn.branchTarget);
      return targetBlk !== undefined ? computeInternalCallPreserved(targetBlk) : emptyRegSet;
    }
    const targetVa = req.codeBaseVa + insn.branchTarget;
    if (req.calleePreservedRegsByVa !== undefined) {
      const proved = req.calleePreservedRegsByVa.get(targetVa);
      if (proved === undefined) return emptyRegSet;
      const inter = new Set<string>();
      for (const r of abiCalleeSaved) {
        if (proved.has(r)) inter.add(r);
      }
      return inter;
    }
    return abiCalleeSaved;
  };

  const stepOneInsn = (insn: DecodedInsn, regs: Map<string, TrackedRegVal>): void => {
    if (insn.branchKind === "call" && insn.branchTarget !== null) {
      retainPreservedRegs(regs, preservedAcrossCall(insn));
      return;
    }
    if (req.arch === "linux-x86_64") {
      stepX64Regs(insn, req.codeBaseVa, regs);
    } else {
      stepArm64Regs(insn, req.codeBaseVa, regs);
    }
  };

  // Forward CFG constant propagation (Kildall 1973, POPL '73):
  // seed entry 0, external entries, and internal call targets with top (empty Map).
  const blockIn: (Map<string, TrackedRegVal> | null)[] = [];
  for (let b = 0; b < blocks.length; b++) {
    blockIn.push(null);
  }
  const worklist: number[] = [];
  const inWorklist = new Set<number>();
  const enqueue = (bIdx: number): void => {
    if (!inWorklist.has(bIdx)) {
      inWorklist.add(bIdx);
      worklist.push(bIdx);
    }
  };
  for (const rootOff of externalRootOffsets) {
    const bIdx = blockIndexByOffset.get(rootOff);
    if (bIdx !== undefined) {
      blockIn[bIdx] = new Map<string, TrackedRegVal>();
      enqueue(bIdx);
    }
  }

  let head = 0;
  while (head < worklist.length) {
    const bIdx = worklist[head++]!;
    inWorklist.delete(bIdx);
    const entryState = blockIn[bIdx] ?? null;
    if (entryState === null) continue;
    const cur = cloneRegState(entryState);
    const blk = blocks[bIdx]!;
    for (let i = blk.startIdx; i < blk.endIdx; i++) {
      stepOneInsn(insns[i]!, cur);
    }
    for (let s = 0; s < blk.succs.length; s++) {
      const succ = blk.succs[s]!;
      const prev = blockIn[succ] ?? null;
      if (prev === null) {
        blockIn[succ] = cloneRegState(cur);
        enqueue(succ);
      } else {
        const joined = meetRegStates(prev, cur);
        if (!regStatesEqual(prev, joined)) {
          blockIn[succ] = joined;
          enqueue(succ);
        }
      }
    }
  }

  // Verification pass over EVERY block in ascending offset order; unreachable blocks start
  // at top (empty Map) so dead-code `spawn_worker` call sites cannot evade fail-closed checks.
  const callSites: VerifiedWorkerCallSite[] = [];
  const observations: SyscallSiteCheck[] = [];
  const workerReg = req.arch === "linux-x86_64" ? "rdi" : "x0";
  const stackReg = req.arch === "linux-x86_64" ? "rdx" : "x2";

  for (let b = 0; b < blocks.length; b++) {
    const blk = blocks[b]!;
    const entryState = blockIn[b] ?? null;
    const regs = entryState !== null ? cloneRegState(entryState) : new Map<string, TrackedRegVal>();
    for (let i = blk.startIdx; i < blk.endIdx; i++) {
      const insn = insns[i]!;
      if (insn.branchKind === "call" && insn.branchTarget !== null) {
        const targetVa = req.codeBaseVa + insn.branchTarget;
        if (spawnSet.has(targetVa)) {
          const workerTracked = regs.get(workerReg);
          const workerVa = bigintToSafeNonNeg(workerTracked !== undefined ? workerTracked.val : undefined);
          if (workerVa === null || workerTracked === undefined) {
            return {
              ok: false,
              code: "clone-unproved-worker-entry",
              offset: insn.offset,
              message: `spawn_worker call at 0x${insn.offset.toString(16)} has statically unknown ${workerReg} worker entry target`,
              premises: defaultPremises,
            };
          }
          if (req.requirePcRelativeWorkerVa === true && !workerTracked.pcRelative) {
            return {
              ok: false,
              code: "clone-non-pie-worker-entry",
              offset: insn.offset,
              message: `spawn_worker call at 0x${insn.offset.toString(16)} passes non-PC-relative ${workerReg} worker address 0x${workerVa.toString(16)} on PIE image`,
              premises: defaultPremises,
            };
          }
          if (!verifiedSet.has(workerVa)) {
            return {
              ok: false,
              code: "clone-unverified-worker-entry",
              offset: insn.offset,
              message: `spawn_worker call at 0x${insn.offset.toString(16)} passes unverified worker target 0x${workerVa.toString(16)} (must be a verified routine entry VA)`,
              premises: defaultPremises,
            };
          }
          const stackTracked = regs.get(stackReg);
          const stackBytes = bigintToSafeNonNeg(stackTracked !== undefined ? stackTracked.val : undefined);
          if (
            stackBytes === null ||
            stackBytes < SPAWN_WORKER_MIN_STACK_BYTES ||
            stackBytes > SPAWN_WORKER_MAX_STACK_BYTES ||
            stackBytes % SPAWN_WORKER_STACK_ALIGN !== 0
          ) {
            return {
              ok: false,
              code: "clone-invalid-stack-bytes",
              offset: insn.offset,
              message: `spawn_worker call at 0x${insn.offset.toString(16)} requires proved 16-byte-aligned ${stackReg} stack_bytes in [${String(SPAWN_WORKER_MIN_STACK_BYTES)}, ${String(SPAWN_WORKER_MAX_STACK_BYTES)}], got ${String(stackBytes)}`,
              premises: defaultPremises,
            };
          }
          const callVa = req.codeBaseVa + insn.offset;
          callSites.push({
            callOffset: insn.offset,
            callVa,
            targetVa,
            workerEntryVa: workerVa,
            stackBytes,
          });
          observations.push({
            site_id: `clone@0x${callVa.toString(16)}`,
            syscall: "clone",
            worker_entry_va: workerVa,
          });
        }
        retainPreservedRegs(regs, preservedAcrossCall(insn));
        continue;
      }
      if (req.arch === "linux-x86_64") {
        stepX64Regs(insn, req.codeBaseVa, regs);
      } else {
        stepArm64Regs(insn, req.codeBaseVa, regs);
      }
    }
  }

  if (observations.length === 0) {
    return { ok: true, callSites: [], premises: [] };
  }

  const contractReport = evaluateSyscallSites(observations, {
    verified_entry_vas: Array.from(verifiedSet),
    allow_unmodeled_native_threads: true,
  });
  if (!contractReport.ok) {
    return {
      ok: false,
      code: "clone-syscall-contract-failed",
      offset: callSites[0]!.callOffset,
      message: contractReport.violations.join("; "),
      premises: contractReport.premises,
    };
  }

  return {
    ok: true,
    callSites,
    premises: defaultPremises,
  };
}
