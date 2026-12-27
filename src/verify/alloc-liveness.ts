/**
 * Opt-in scoped mapping-liveness verifier for single-threaded native ELF64 images using
 * audited `catalog/sys/mmap`, `catalog/sys/mmap_guarded`, and `catalog/sys/munmap` primitives.
 *
 * Enforces fail-closed invariants:
 * - Exact permission bits (`canRead = (prot & 1) !== 0`, `canWrite = (prot & 2) !== 0`);
 *   never infers RW from `prot <= 3` (`PROT_NONE` and `PROT_READ`-only writes fail closed).
 * - Private anonymous mappings only (`addr == 0`, `flags == MAP_PRIVATE | MAP_ANONYMOUS`,
 *   `fd == -1`, `offset == 0`, exact page-aligned positive constant `length`).
 * - 64-bit flag-provenance return check: `AllocResult` refines to a live `AllocPtr` only
 *   along a dominating branch whose condition flags come directly from a 64-bit test/compare
 *   on the same untouched return register (unsigned `jae`/`jb` for `cmp -4095`, `js`/`jns` for
 *   64-bit `test reg, reg`, or AArch64 `tbz`/`tbnz #63` / 64-bit `cmn #4095`).
 * - Both reads and writes (and both `base` and `index` memory operands) checked against
 *   `[0, exactLen)` with exact permissions and unambiguous base identity.
 * - Sound union-join tainting: a tracked allocation pointer or unchecked return can never be
 *   erased to `Top` by a CFG join or unmodeled arithmetic; tainted pointers fail closed.
 * - Loop re-allocation isolation: re-executing an `mmap` site invalidates all prior aliases of
 *   that `siteId` before issuing the new `AllocResult`.
 * - Derived transitive `no_munmap`: never trusts contract annotations; proves `no_munmap`
 *   across the closed direct call graph and invalidates all live allocations across any
 *   callee not statically proved `no_munmap`.
 * - Byte-range overlapping stack-spill invalidation, callee-argument escape refusal, and
 *   global refusal of cross-span jumps, raw authored syscalls, unsafe transition syscalls,
 *   and indirect control flow.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { arm64NormalizeReg } from "./isa-arm64.ts";
import { normalizeReg } from "./isa-profile.ts";
import type { SyscallSite } from "./syscalls.ts";

export const MAX_TRACKED_ALLOC_BYTES: number = 64 * 1024 * 1024;
const PAGE_BYTES: number = 4096;
const MAP_PRIVATE_ANON: number = 0x22;
const MAX_FIXPOINT_STEPS: number = 4096;

export type AllocPerm = {
  readonly canRead: boolean;
  readonly canWrite: boolean;
};

export type AllocSpanRole = "none" | "mmap" | "munmap";

export type AllocLivenessSpan = {
  readonly span_id: string;
  readonly kind: "authored" | "catalog" | "envelope";
  readonly vaddr: number;
  readonly file_offset: number;
  readonly bytes: readonly number[];
  readonly role?: AllocSpanRole;
};

export type AllocLivenessErrorCode =
  | "alloc-decode-failed"
  | "alloc-no-sites-resolved"
  | "alloc-indirect-control-flow"
  | "alloc-unsafe-syscall"
  | "alloc-addr-nonzero"
  | "alloc-length-unproved"
  | "alloc-prot-unproved"
  | "alloc-flags-unsupported"
  | "alloc-fd-offset-invalid"
  | "alloc-unchecked-return"
  | "alloc-ambiguous-base"
  | "alloc-use-after-free"
  | "alloc-permission-violation"
  | "alloc-out-of-bounds"
  | "alloc-double-unmap"
  | "alloc-unmap-invalid"
  | "alloc-unmap-length-mismatch"
  | "alloc-pointer-escape"
  | "alloc-budget-exceeded";

export type AllocLivenessOk = {
  readonly ok: true;
  readonly trackedSites: number;
  readonly checkedAccesses: number;
  readonly provedNoMunmapCallees: readonly string[];
};

export type AllocLivenessRefusal = {
  readonly ok: false;
  readonly code: AllocLivenessErrorCode;
  readonly message: string;
  readonly offset: number | null;
  readonly bytesHex: string | null;
};

export type AllocLivenessResult = AllocLivenessOk | AllocLivenessRefusal;

type AbsRegVal =
  | { readonly kind: "const"; readonly value: number }
  | {
      readonly kind: "alloc_result";
      readonly siteId: string;
      readonly exactLen: number;
      readonly perms: AllocPerm;
    }
  | {
      readonly kind: "alloc_ptr";
      readonly siteId: string;
      readonly offLo: number;
      readonly offHi: number;
      readonly exactLen: number;
      readonly perms: AllocPerm;
      readonly ambiguous: boolean;
    };

type SpillEntry = {
  readonly frameReg: string;
  readonly disp: number;
  readonly val: AbsRegVal;
};

type FlagProducer = {
  readonly kind: "cmp_err" | "test_self";
  readonly reg: string;
};

type BlockState = {
  readonly regs: Map<string, AbsRegVal>;
  readonly spills: Map<string, SpillEntry>;
  readonly live: Set<string>;
  readonly mayLive: Set<string>;
  readonly multiAlloc: Set<string>;
  readonly unmapped: Set<string>;
  readonly stackPtrs: Set<string>;
  readonly stackPtrSpills: Set<string>;
  flagProd: FlagProducer | null;
};

type DecodedSpanItem = {
  readonly span: AllocLivenessSpan;
  readonly role: AllocSpanRole;
  readonly insns: readonly DecodedInsn[];
};

const DISALLOWED_TRANSITION_SYSCALLS: ReadonlySet<string> = new Set<string>([
  "rt_sigaction",
  "rt_sigreturn",
  "clone",
  "mprotect",
  "mremap",
  "brk",
  "madvise",
]);

function normReg(arch: ArchDescriptor, reg: string): string {
  const n = arch.id === "linux-aarch64" ? arm64NormalizeReg(reg) : normalizeReg(reg);
  if (arch.id === "linux-aarch64") {
    if (/^[qdshb]([0-9]|[12][0-9]|3[01])$/.test(n)) return "v" + n.slice(1);
    return n;
  }
  if (/^[yz]mm([0-9]|[12][0-9]|3[01])$/.test(n)) return "xmm" + n.slice(3);
  return n;
}

const X64_FULL_64_REGS: ReadonlySet<string> = new Set<string>([
  "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]);

function isFull64RegName(arch: ArchDescriptor, rawReg: string): boolean {
  const lower = rawReg.toLowerCase();
  if (arch.id === "linux-aarch64") {
    return lower === "sp" || lower === "xzr" || /^x([0-9]|[12][0-9]|30)$/.test(lower);
  }
  return X64_FULL_64_REGS.has(lower);
}

function isZeroReg(arch: ArchDescriptor, reg: string): boolean {
  return arch.id === "linux-aarch64" && (reg === "xzr" || reg === "wzr");
}

function isFrameReg(arch: ArchDescriptor, r: string): boolean {
  if (arch.id === "linux-aarch64") {
    return r === "sp" || r === "x29";
  }
  return r === "rsp" || r === "rbp";
}

/**
 * Identifies a catalog span's allocation role strictly from its decoded machine-code
 * syscall numbers (`mmap` = 9 x64 / 222 arm64; `munmap` = 11 x64 / 215 arm64), NEVER from
 * the untrusted placement `span_id` string. Fails closed on unproved or unsafe syscalls.
 */
function inferRoleFromCode(
  span: AllocLivenessSpan,
  insns: readonly DecodedInsn[],
  arch: ArchDescriptor,
): { ok: true; role: AllocSpanRole } | { ok: false; message: string; offset: number; bytesHex: string } {
  if (span.kind !== "catalog") {
    return { ok: true, role: "none" };
  }
  const syscallReg = arch.id === "linux-aarch64" ? "x8" : "rax";
  const mmapNr = arch.id === "linux-aarch64" ? 222 : 9;
  const munmapNr = arch.id === "linux-aarch64" ? 215 : 11;
  const unsafeNrs: readonly number[] =
    arch.id === "linux-aarch64"
      ? [134, 139, 220, 226, 216, 214, 233] // rt_sigaction, rt_sigreturn, clone, mprotect, mremap, brk, madvise
      : [13, 15, 56, 10, 25, 12, 28];

  const leaders = new Set<number>();
  leaders.add(0);
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.branchTarget !== null && insn.branchTarget >= 0 && insn.branchTarget < span.bytes.length) {
      leaders.add(insn.branchTarget);
    }
    if ((insn.branchKind === "jmp" || insn.branchKind === "ret" || insn.branchKind === "call" || insn.opClass === "syscall" || insn.terminates) && i + 1 < insns.length) {
      leaders.add(insns[i + 1]!.offset);
    }
  }

  let trackedConst: number | null = null;
  let sawMmap = false;
  let sawMunmap = false;
  let sawOther = false;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (leaders.has(insn.offset)) trackedConst = null;
    if (insn.opClass === "syscall") {
      if (trackedConst === null) {
        return {
          ok: false,
          message: "catalog span " + span.span_id + " contains an unproved syscall number",
          offset: span.file_offset + insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      if (unsafeNrs.indexOf(trackedConst) >= 0) {
        return {
          ok: false,
          message: "catalog span " + span.span_id + " issues disallowed memory/signal/thread syscall nr " + String(trackedConst),
          offset: span.file_offset + insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      if (trackedConst === mmapNr) sawMmap = true;
      else if (trackedConst === munmapNr) sawMunmap = true;
      else sawOther = true;
      trackedConst = null;
      continue;
    }
    const dst = insn.dstReg !== null ? normReg(arch, insn.dstReg) : null;
    if (
      (insn.opName === "xor" || insn.opName === "sub") &&
      dst === syscallReg &&
      insn.srcReg !== null &&
      normReg(arch, insn.srcReg) === syscallReg &&
      insn.memAccess.length === 0
    ) {
      trackedConst = 0;
    } else if (
      (insn.opName === "mov" || insn.opName === "movz") &&
      dst === syscallReg &&
      insn.srcReg === null &&
      insn.memAccess.length === 0 &&
      (insn.immediate !== null || insn.immediateU32 !== null)
    ) {
      trackedConst = insn.immediate !== null ? insn.immediate : (insn.immediateU32 as number);
    } else if (dst === syscallReg) {
      trackedConst = null;
    } else {
      for (let w = 0; w < insn.writesRegs.length; w++) {
        if (normReg(arch, insn.writesRegs[w] as string) === syscallReg) {
          trackedConst = null;
          break;
        }
      }
    }
  }
  if (sawMmap && !sawMunmap && !sawOther) return { ok: true, role: "mmap" };
  if (sawMunmap && !sawMmap && !sawOther) return { ok: true, role: "munmap" };
  if (sawMmap || sawMunmap) {
    return {
      ok: false,
      message: "catalog span " + span.span_id + " mixes mmap/munmap with other syscalls",
      offset: span.file_offset,
      bytesHex: insns.length > 0 ? insns[0]!.bytesHex : "",
    };
  }
  return { ok: true, role: "none" };
}

/**
 * Computes for each span VA:
 *   - `reads`: the set of registers that may be read directly or transitively by that span
 *     (including through calls and cross-span jumps), and
 *   - `mayReadMem`: whether the span (or any transitive callee) executes any memory read
 *     (excluding `lea`, which computes an address without dereferencing memory).
 */
type TransitiveReadInfo = {
  readonly readsByVaddr: Map<number, Set<string>>;
  readonly mayReadMemVaddrs: Set<number>;
};

function deriveTransitiveReadInfo(
  decodedSpans: readonly DecodedSpanItem[],
  arch: ArchDescriptor,
): TransitiveReadInfo {
  const byVaddr = new Map<number, DecodedSpanItem>();
  const readsByVaddr = new Map<number, Set<string>>();
  const mayReadMemVaddrs = new Set<number>();
  const adj = new Map<number, number[]>();
  const allRegs =
    arch.id === "linux-aarch64"
      ? [
          "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
          "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
        ]
      : ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

  for (let i = 0; i < decodedSpans.length; i++) {
    const it = decodedSpans[i]!;
    byVaddr.set(it.span.vaddr, it);
  }

  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    const va = item.span.vaddr;
    const rset = new Set<string>();
    const edges: number[] = [];

    const markAll = (): void => {
      for (let r = 0; r < allRegs.length; r++) rset.add(allRegs[r]!);
      mayReadMemVaddrs.add(va);
    };

    // Straight-line entry prefix tracking: a register unconditionally overwritten (32/64-bit
    // full write) before its first read in the entry block cannot expose the caller's incoming value.
    const killedBeforeRead = new Set<string>();
    const branchTargets = new Set<number>();
    for (let k = 0; k < item.insns.length; k++) {
      const bt = item.insns[k]!.branchTarget;
      if (bt !== null) branchTargets.add(bt);
    }
    let inEntryPrefix = true;
    const recordRead = (reg: string): void => {
      if (!killedBeforeRead.has(reg)) rset.add(reg);
    };

    for (let k = 0; k < item.insns.length; k++) {
      const insn = item.insns[k]!;
      if (k > 0 && branchTargets.has(insn.offset)) inEntryPrefix = false;
      for (let r = 0; r < insn.readsRegs.length; r++) {
        recordRead(normReg(arch, insn.readsRegs[r] as string));
      }
      if (insn.srcReg !== null) recordRead(normReg(arch, insn.srcReg));
      if (insn.srcReg2 !== null) recordRead(normReg(arch, insn.srcReg2));
      if (insn.opName !== "lea") {
        for (let m = 0; m < insn.memAccess.length; m++) {
          const acc = insn.memAccess[m]!;
          if (acc.base !== null) recordRead(normReg(arch, acc.base));
          if (acc.index !== null) recordRead(normReg(arch, acc.index));
          if (acc.kind === "read" || acc.kind === "readwrite") {
            mayReadMemVaddrs.add(va);
          }
        }
      }
      if (insn.opClass === "string" || insn.opClass === "syscall") {
        mayReadMemVaddrs.add(va);
      }
      if (inEntryPrefix) {
        const isFullOverwrite =
          (insn.opName === "mov" || insn.opName === "movz" || insn.opName === "movn" || insn.opName === "lea" ||
            ((insn.opName === "xor" || insn.opName === "sub") &&
              insn.dstReg !== null &&
              insn.srcReg !== null &&
              normReg(arch, insn.dstReg) === normReg(arch, insn.srcReg))) &&
          (insn.opWidth === 32 || insn.opWidth === 64) &&
          insn.memAccess.length === 0;
        if (isFullOverwrite && insn.dstReg !== null) {
          killedBeforeRead.add(normReg(arch, insn.dstReg));
        }
        // Only kernel `mmap`/`munmap` calls unconditionally overwrite `rax`/`x0` with a syscall
        // return; any other direct call might preserve `rax`/`x0`, so stop entry-prefix killing!
        if (insn.branchKind === "call") {
          const tgtItem = insn.branchTarget !== null ? byVaddr.get(va + insn.branchTarget) : undefined;
          if (tgtItem !== undefined && (tgtItem.role === "mmap" || tgtItem.role === "munmap")) {
            const retR = arch.id === "linux-aarch64" ? "x0" : "rax";
            killedBeforeRead.add(retR);
          } else {
            inEntryPrefix = false;
          }
        }
      }
      if (isIndirectTransfer(insn)) {
        markAll();
        inEntryPrefix = false;
      } else if (insn.branchKind === "call") {
        if (insn.branchTarget === null) {
          markAll();
        } else {
          const targetVa = va + insn.branchTarget;
          if (!byVaddr.has(targetVa)) markAll();
          else if (edges.indexOf(targetVa) < 0) edges.push(targetVa);
        }
      } else if ((insn.branchKind === "jmp" || insn.branchKind === "jcc") && insn.branchTarget !== null) {
        inEntryPrefix = false;
        if (insn.branchTarget < 0 || insn.branchTarget >= item.span.bytes.length) {
          const targetVa = va + insn.branchTarget;
          if (!byVaddr.has(targetVa)) markAll();
          else if (edges.indexOf(targetVa) < 0) edges.push(targetVa);
        }
      } else if (insn.branchKind === "ret" || insn.terminates) {
        inEntryPrefix = false;
      }
    }
    readsByVaddr.set(va, rset);
    adj.set(va, edges);
  }

  let grew = true;
  while (grew) {
    grew = false;
    for (const [va, edges] of adj.entries()) {
      const rset = readsByVaddr.get(va)!;
      for (let e = 0; e < edges.length; e++) {
        const tgt = edges[e] as number;
        const tgtReads = readsByVaddr.get(tgt);
        if (tgtReads !== undefined) {
          for (const r of tgtReads) {
            if (!rset.has(r)) {
              rset.add(r);
              grew = true;
            }
          }
        }
        if (mayReadMemVaddrs.has(tgt) && !mayReadMemVaddrs.has(va)) {
          mayReadMemVaddrs.add(va);
          grew = true;
        }
      }
    }
  }
  return { readsByVaddr, mayReadMemVaddrs };
}

/**
 * Computes for each span VA the set of registers that may be modified directly or
 * transitively by that span (including through calls and cross-span jumps). Any register
 * NOT in `mayWriteByVaddr.get(targetVa)` is statically proved untouched across calls to `targetVa`.
 */
function deriveTransitiveWrittenRegs(
  decodedSpans: readonly DecodedSpanItem[],
  arch: ArchDescriptor,
): Map<number, Set<string>> {
  const byVaddr = new Map<number, DecodedSpanItem>();
  const written = new Map<number, Set<string>>();
  const adj = new Map<number, number[]>();
  const allRegs =
    arch.id === "linux-aarch64"
      ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30"]
      : ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

  for (let i = 0; i < decodedSpans.length; i++) {
    byVaddr.set(decodedSpans[i]!.span.vaddr, decodedSpans[i]!);
  }
  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    const va = item.span.vaddr;
    const wset = new Set<string>();
    const edges: number[] = [];
    for (let k = 0; k < item.insns.length; k++) {
      const insn = item.insns[k]!;
      if (insn.dstReg !== null && insn.opName !== "cmp" && insn.opName !== "test" && insn.opName !== "cmn") {
        wset.add(normReg(arch, insn.dstReg));
      }
      for (let w = 0; w < insn.writesRegs.length; w++) {
        wset.add(normReg(arch, insn.writesRegs[w] as string));
      }
      if (isIndirectTransfer(insn)) {
        for (let r = 0; r < allRegs.length; r++) wset.add(allRegs[r]!);
      }
      if (insn.branchKind === "call" && insn.branchTarget !== null) {
        const tgt = va + insn.branchTarget;
        if (!byVaddr.has(tgt)) {
          for (let r = 0; r < allRegs.length; r++) wset.add(allRegs[r]!);
        } else if (edges.indexOf(tgt) < 0) {
          edges.push(tgt);
        }
      }
      if ((insn.branchKind === "jmp" || insn.branchKind === "jcc") && insn.branchTarget !== null) {
        if (insn.branchTarget < 0 || insn.branchTarget >= item.span.bytes.length) {
          const tgt = va + insn.branchTarget;
          if (!byVaddr.has(tgt)) {
            for (let r = 0; r < allRegs.length; r++) wset.add(allRegs[r]!);
          } else if (edges.indexOf(tgt) < 0) {
            edges.push(tgt);
          }
        }
      }
    }
    written.set(va, wset);
    adj.set(va, edges);
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const [va, edges] of adj.entries()) {
      const wset = written.get(va)!;
      for (let j = 0; j < edges.length; j++) {
        const child = written.get(edges[j] as number);
        if (child === undefined) continue;
        for (const r of child) {
          if (!wset.has(r)) {
            wset.add(r);
            changed = true;
          }
        }
      }
    }
  }
  return written;
}

function makeAmbiguousFrom(v: AbsRegVal): AbsRegVal {
  if (v.kind === "alloc_ptr") {
    return {
      kind: "alloc_ptr",
      siteId: v.siteId,
      offLo: v.offLo,
      offHi: v.offHi,
      exactLen: v.exactLen,
      perms: { canRead: false, canWrite: false },
      ambiguous: true,
    };
  }
  if (v.kind === "alloc_result") {
    return {
      kind: "alloc_ptr",
      siteId: v.siteId,
      offLo: 0,
      offHi: 0,
      exactLen: v.exactLen,
      perms: { canRead: false, canWrite: false },
      ambiguous: true,
    };
  }
  return {
    kind: "alloc_ptr",
    siteId: "<tainted>",
    offLo: 0,
    offHi: 0,
    exactLen: 0,
    perms: { canRead: false, canWrite: false },
    ambiguous: true,
  };
}

function cloneState(s: BlockState): BlockState {
  const regs = new Map<string, AbsRegVal>();
  for (const [k, v] of s.regs.entries()) regs.set(k, v);
  const spills = new Map<string, SpillEntry>();
  for (const [k, v] of s.spills.entries()) spills.set(k, v);
  const live = new Set<string>();
  for (const id of s.live) live.add(id);
  const mayLive = new Set<string>();
  for (const id of s.mayLive) mayLive.add(id);
  const multiAlloc = new Set<string>();
  for (const id of s.multiAlloc) multiAlloc.add(id);
  const unmapped = new Set<string>();
  for (const id of s.unmapped) unmapped.add(id);
  const stackPtrs = new Set<string>();
  for (const r of s.stackPtrs) stackPtrs.add(r);
  const stackPtrSpills = new Set<string>();
  for (const k of s.stackPtrSpills) stackPtrSpills.add(k);
  return {
    regs,
    spills,
    live,
    mayLive,
    multiAlloc,
    unmapped,
    stackPtrs,
    stackPtrSpills,
    flagProd: s.flagProd,
  };
}

/**
 * Sound join for abstract values: NEVER erases an `alloc_ptr` or `alloc_result` to `Top`.
 * Mixing an allocation pointer with any non-matching value produces an `ambiguous: true`
 * pointer so any subsequent dereference or `munmap` fails closed.
 */
function joinVal(a: AbsRegVal | undefined, b: AbsRegVal | undefined): AbsRegVal | undefined {
  if (a === undefined && b === undefined) return undefined;
  if (a === undefined) {
    if (b!.kind === "alloc_ptr" || b!.kind === "alloc_result") return makeAmbiguousFrom(b!);
    return undefined;
  }
  if (b === undefined) {
    if (a.kind === "alloc_ptr" || a.kind === "alloc_result") return makeAmbiguousFrom(a);
    return undefined;
  }
  if (a.kind === "const" && b.kind === "const") {
    return a.value === b.value ? a : undefined;
  }
  if (a.kind === "alloc_result" && b.kind === "alloc_result") {
    if (
      a.siteId === b.siteId &&
      a.exactLen === b.exactLen &&
      a.perms.canRead === b.perms.canRead &&
      a.perms.canWrite === b.perms.canWrite
    ) {
      return a;
    }
    return makeAmbiguousFrom(a);
  }
  if (a.kind === "alloc_ptr" && b.kind === "alloc_ptr") {
    const sameSite =
      a.siteId === b.siteId &&
      a.exactLen === b.exactLen &&
      a.perms.canRead === b.perms.canRead &&
      a.perms.canWrite === b.perms.canWrite;
    const lo = a.offLo < b.offLo ? a.offLo : b.offLo;
    const hi = a.offHi > b.offHi ? a.offHi : b.offHi;
    return {
      kind: "alloc_ptr",
      siteId: a.siteId,
      offLo: lo,
      offHi: hi,
      exactLen: a.exactLen < b.exactLen ? a.exactLen : b.exactLen,
      perms: {
        canRead: a.perms.canRead && b.perms.canRead,
        canWrite: a.perms.canWrite && b.perms.canWrite,
      },
      ambiguous: !sameSite || a.ambiguous || b.ambiguous,
    };
  }
  if (a.kind === "alloc_ptr" || a.kind === "alloc_result") return makeAmbiguousFrom(a);
  if (b.kind === "alloc_ptr" || b.kind === "alloc_result") return makeAmbiguousFrom(b);
  return undefined;
}

function sameVal(a: AbsRegVal | undefined, b: AbsRegVal | undefined): boolean {
  if (a === undefined && b === undefined) return true;
  if (a === undefined || b === undefined) return false;
  if (a.kind !== b.kind) return false;
  if (a.kind === "const" && b.kind === "const") return a.value === b.value;
  if (a.kind === "alloc_result" && b.kind === "alloc_result") {
    return (
      a.siteId === b.siteId &&
      a.exactLen === b.exactLen &&
      a.perms.canRead === b.perms.canRead &&
      a.perms.canWrite === b.perms.canWrite
    );
  }
  if (a.kind === "alloc_ptr" && b.kind === "alloc_ptr") {
    return (
      a.siteId === b.siteId &&
      a.offLo === b.offLo &&
      a.offHi === b.offHi &&
      a.exactLen === b.exactLen &&
      a.perms.canRead === b.perms.canRead &&
      a.perms.canWrite === b.perms.canWrite &&
      a.ambiguous === b.ambiguous
    );
  }
  return false;
}

/**
 * Conservative CFG join over the UNION of register and spill keys:
 * intersects `live` sets, preserves allocation taint across mixed paths, and clears `flagProd`.
 */
function joinStates(prev: BlockState, incoming: BlockState): { next: BlockState; changed: boolean } {
  let changed = false;

  const live = new Set<string>();
  for (const id of prev.live) {
    if (incoming.live.has(id)) {
      live.add(id);
    } else {
      changed = true;
    }
  }

  const mayLive = new Set<string>();
  for (const id of prev.mayLive) mayLive.add(id);
  for (const id of incoming.mayLive) {
    if (!mayLive.has(id)) {
      mayLive.add(id);
      changed = true;
    }
  }

  const multiAlloc = new Set<string>();
  for (const id of prev.multiAlloc) multiAlloc.add(id);
  for (const id of incoming.multiAlloc) {
    if (!multiAlloc.has(id)) {
      multiAlloc.add(id);
      changed = true;
    }
  }

  const unmapped = new Set<string>();
  for (const id of prev.unmapped) unmapped.add(id);
  for (const id of incoming.unmapped) {
    if (!unmapped.has(id)) {
      unmapped.add(id);
      changed = true;
    }
  }

  const allRegKeys = new Set<string>();
  for (const k of prev.regs.keys()) allRegKeys.add(k);
  for (const k of incoming.regs.keys()) allRegKeys.add(k);
  const regs = new Map<string, AbsRegVal>();
  for (const k of allRegKeys) {
    const pv = prev.regs.get(k);
    const iv = incoming.regs.get(k);
    const jv = joinVal(pv, iv);
    if (jv !== undefined) regs.set(k, jv);
    if (!sameVal(pv, jv)) changed = true;
  }

  const allSpillKeys = new Set<string>();
  for (const k of prev.spills.keys()) allSpillKeys.add(k);
  for (const k of incoming.spills.keys()) allSpillKeys.add(k);
  const spills = new Map<string, SpillEntry>();
  for (const k of allSpillKeys) {
    const ps = prev.spills.get(k);
    const is = incoming.spills.get(k);
    const jv = joinVal(ps !== undefined ? ps.val : undefined, is !== undefined ? is.val : undefined);
    const meta = ps ?? is;
    if (jv !== undefined && meta !== undefined) {
      spills.set(k, { frameReg: meta.frameReg, disp: meta.disp, val: jv });
    }
    if (!sameVal(ps !== undefined ? ps.val : undefined, jv)) changed = true;
  }

  const stackPtrs = new Set<string>();
  for (const r of prev.stackPtrs) stackPtrs.add(r);
  for (const r of incoming.stackPtrs) {
    if (!stackPtrs.has(r)) {
      stackPtrs.add(r);
      changed = true;
    }
  }

  const stackPtrSpills = new Set<string>();
  for (const k of prev.stackPtrSpills) stackPtrSpills.add(k);
  for (const k of incoming.stackPtrSpills) {
    if (!stackPtrSpills.has(k)) {
      stackPtrSpills.add(k);
      changed = true;
    }
  }

  const fp =
    prev.flagProd !== null &&
    incoming.flagProd !== null &&
    prev.flagProd.kind === incoming.flagProd.kind &&
    prev.flagProd.reg === incoming.flagProd.reg
      ? prev.flagProd
      : null;
  if (prev.flagProd !== null && fp === null) changed = true;

  return { next: { regs, spills, live, mayLive, multiAlloc, unmapped, stackPtrs, stackPtrSpills, flagProd: fp }, changed };
}

function isIndirectTransfer(insn: DecodedInsn): boolean {
  if (insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") return true;
  if ((insn.branchKind === "jmp" || insn.branchKind === "call") && insn.branchTarget === null) return true;
  if (insn.opName === "ret" && insn.srcReg !== null && insn.srcReg !== "x30") return true;
  return false;
}

/**
 * Statically derives the set of span entry VAs that are guaranteed NEVER to execute `munmap`
 * (directly or transitively), issue raw syscalls, or perform indirect/unknown calls.
 * Never consults or trusts any author-declared contract field.
 */
export function deriveTransitiveNoMunmap(
  decodedSpans: readonly DecodedSpanItem[],
): Set<number> {
  const byVaddr = new Map<number, DecodedSpanItem>();
  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    byVaddr.set(item.span.vaddr, item);
  }

  const directUnsafe = new Set<number>();
  const adj = new Map<number, number[]>();
  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    const va = item.span.vaddr;
    const calls: number[] = [];
    if (item.role === "munmap" || item.span.kind === "envelope") {
      directUnsafe.add(va);
    }
    for (let k = 0; k < item.insns.length; k++) {
      const insn = item.insns[k]!;
      if (isIndirectTransfer(insn)) {
        directUnsafe.add(va);
      }
      if (insn.opClass === "syscall" && item.role !== "mmap") {
        directUnsafe.add(va);
      }
      if (insn.branchKind === "call") {
        if (insn.branchTarget === null) {
          directUnsafe.add(va);
        } else {
          const targetVa = va + insn.branchTarget;
          if (!byVaddr.has(targetVa)) {
            directUnsafe.add(va);
          } else if (calls.indexOf(targetVa) < 0) {
            calls.push(targetVa);
          }
        }
      }
      // Cross-span jump from a callee can tail-call an arbitrary span.
      if ((insn.branchKind === "jmp" || insn.branchKind === "jcc") && insn.branchTarget !== null) {
        if (insn.branchTarget < 0 || insn.branchTarget >= item.span.bytes.length) {
          const targetVa = va + insn.branchTarget;
          if (!byVaddr.has(targetVa)) {
            directUnsafe.add(va);
          } else if (calls.indexOf(targetVa) < 0) {
            calls.push(targetVa);
          }
        }
      }
    }
    adj.set(va, calls);
  }

  // Reverse propagation: any span that can reach a `directUnsafe` span is NOT `no_munmap`.
  const unsafe = new Set<number>(directUnsafe);
  let grew = true;
  while (grew) {
    grew = false;
    for (const [va, callees] of adj.entries()) {
      if (unsafe.has(va)) continue;
      for (let j = 0; j < callees.length; j++) {
        if (unsafe.has(callees[j] as number)) {
          unsafe.add(va);
          grew = true;
          break;
        }
      }
    }
  }

  const safe = new Set<number>();
  for (let i = 0; i < decodedSpans.length; i++) {
    const va = decodedSpans[i]!.span.vaddr;
    if (!unsafe.has(va)) safe.add(va);
  }
  return safe;
}

function isNegOne(v: number): boolean {
  return v === -1 || v === 0xffffffff || v === 0xffffffffffffffff;
}

function isCmpErrImm(v: number): boolean {
  return v === -4095 || v === 0xfffff001 || v === -4096 || v === 0xfffff000;
}

function refineAllocReturnOnEdge(
  state: BlockState,
  reg: string,
): void {
  const val = state.regs.get(reg);
  if (val === undefined || val.kind !== "alloc_result") return;
  if (state.unmapped.has(val.siteId)) {
    // Once a site has been unmapped (or potentially unmapped by a callee), a surviving unchecked
    // copy MUST NOT resurrect the allocation into `state.live`.
    state.regs.set(reg, makeAmbiguousFrom(val));
    return;
  }
  const ptr: AbsRegVal = {
    kind: "alloc_ptr",
    siteId: val.siteId,
    offLo: 0,
    offHi: 0,
    exactLen: val.exactLen,
    perms: val.perms,
    ambiguous: false,
  };
  state.regs.set(reg, ptr);
  state.live.add(val.siteId);
  state.mayLive.add(val.siteId);
}

/**
 * On the proved syscall-failure branch (e.g. `js err`, `jae err` after `cmp r, -4095`, or
 * `tbnz x0, #63, err`), `mmap` returned `-errno` rather than a mapping, so `alloc_result`
 * aliases of that failed `siteId` are scalar error codes (not allocation pointers).
 */
function clearAllocResultOnErrorEdge(state: BlockState, reg: string): void {
  const val = state.regs.get(reg);
  if (val === undefined || val.kind !== "alloc_result") return;
  const failedSiteId = val.siteId;
  // Keep `failedSiteId` in `mayLive` if an earlier iteration from the same summary site may still be mapped!
  if (!state.multiAlloc.has(failedSiteId)) {
    state.mayLive.delete(failedSiteId);
  }
  for (const [k, v] of state.regs.entries()) {
    if (v.kind === "alloc_result" && v.siteId === failedSiteId) {
      state.regs.delete(k);
    }
  }
  for (const [k, sp] of state.spills.entries()) {
    if (sp.val.kind === "alloc_result" && sp.val.siteId === failedSiteId) {
      state.spills.delete(k);
    }
  }
}

/**
 * Invalidates all existing aliases of `siteId` across registers and spills when `mmap@siteId`
 * re-executes (e.g., in a loop), preventing a prior iteration's dangling pointer from being
 * resurrected as live when the same `siteId` is re-added to `live`.
 */
function invalidatePriorSiteAliases(state: BlockState, siteId: string): void {
  if (state.mayLive.has(siteId)) {
    // Re-executing `mmap@siteId` while an earlier mapping from `siteId` may still be live makes
    // `siteId` a multi-allocation summary site: unmapping one instance cannot prove all older
    // instances from `siteId` are unmapped.
    state.multiAlloc.add(siteId);
  }
  state.live.delete(siteId);
  state.unmapped.delete(siteId);
  for (const [k, v] of state.regs.entries()) {
    if ((v.kind === "alloc_ptr" || v.kind === "alloc_result") && v.siteId === siteId) {
      state.regs.set(k, makeAmbiguousFrom(v));
    }
  }
  for (const [k, sp] of state.spills.entries()) {
    if ((sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") && sp.val.siteId === siteId) {
      state.spills.set(k, { frameReg: sp.frameReg, disp: sp.disp, val: makeAmbiguousFrom(sp.val) });
    }
  }
}

/**
 * Marks `siteId` as unmapped and converts every surviving `alloc_result` alias of `siteId`
 * (in registers or spills) to dead/ambiguous so a later check can never resurrect `siteId`.
 */
function markSiteUnmappedAndKillResultAliases(
  state: BlockState,
  siteId: string,
  definitelyUnmapped: boolean,
): void {
  state.live.delete(siteId);
  // Only drop `siteId` from `mayLive` when this site represents a single live allocation;
  // if `multiAlloc` contains `siteId`, an older allocation from the same loop site may still be mapped.
  if (definitelyUnmapped && !state.multiAlloc.has(siteId)) {
    state.mayLive.delete(siteId);
  }
  state.unmapped.add(siteId);
  for (const [k, v] of state.regs.entries()) {
    if (v.kind === "alloc_result" && v.siteId === siteId) {
      state.regs.set(k, makeAmbiguousFrom(v));
    }
  }
  for (const [k, sp] of state.spills.entries()) {
    if (sp.val.kind === "alloc_result" && sp.val.siteId === siteId) {
      state.spills.set(k, { frameReg: sp.frameReg, disp: sp.disp, val: makeAmbiguousFrom(sp.val) });
    }
  }
}

/**
 * Updates tracked stack spills on a store to `[disp, disp + width)` on `frameReg`:
 * - If `width > 0` and the store cleanly covers ALL 8 bytes `[sp.disp, sp.disp + 8)`,
 *   the slot is completely overwritten and deleted.
 * - If the store PARTIALLY overlaps `[sp.disp, sp.disp + 8)` (or `width <= 0`), the slot is
 *   TAINTED (`ambiguous: true`) rather than deleted, so reloading it can NEVER untag a
 *   partially corrupted allocation pointer to `Top`!
 * - If `frameReg` differs from an existing spill's base (e.g. `rsp` vs `rbp`), all tracked
 *   allocation spills are tainted conservatively.
 */
function updateSpillsOnFrameStore(
  spills: Map<string, SpillEntry>,
  frameReg: string,
  disp: number,
  width: number,
  isReadWrite: boolean = false,
): void {
  const writeEnd = disp + width;
  const toDelete: string[] = [];
  const toTaint: [string, SpillEntry][] = [];
  for (const [k, sp] of spills.entries()) {
    if (sp.frameReg !== frameReg || width <= 0) {
      if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") {
        toTaint.push([k, { frameReg: sp.frameReg, disp: sp.disp, val: makeAmbiguousFrom(sp.val) }]);
      } else {
        toDelete.push(k);
      }
      continue;
    }
    const slotStart = sp.disp;
    const slotEnd = sp.disp + 8;
    if (disp < slotEnd && writeEnd > slotStart) {
      if (!isReadWrite && disp <= slotStart && writeEnd >= slotEnd) {
        // Pure full 8-byte overwrite (non-RMW) replaces every byte of the previous slot.
        toDelete.push(k);
      } else if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") {
        // Read-modify-write or partial byte-range overlap leaves pointer-derived bits in the slot -> taint!
        toTaint.push([k, { frameReg: sp.frameReg, disp: sp.disp, val: makeAmbiguousFrom(sp.val) }]);
      } else {
        toDelete.push(k);
      }
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    spills.delete(toDelete[i]!);
  }
  for (let i = 0; i < toTaint.length; i++) {
    const pair = toTaint[i]!;
    spills.set(pair[0], pair[1]);
  }
}

/** Taints all tracked allocation spills conservatively (used on unknown-aliasing stores). */
function taintAllAllocSpills(spills: Map<string, SpillEntry>): void {
  const toDelete: string[] = [];
  const toTaint: [string, SpillEntry][] = [];
  for (const [k, sp] of spills.entries()) {
    if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") {
      toTaint.push([k, { frameReg: sp.frameReg, disp: sp.disp, val: makeAmbiguousFrom(sp.val) }]);
    } else {
      toDelete.push(k);
    }
  }
  for (let i = 0; i < toDelete.length; i++) spills.delete(toDelete[i]!);
  for (let i = 0; i < toTaint.length; i++) spills.set(toTaint[i]![0], toTaint[i]![1]);
}

/**
 * Invalidates frame-relative coordinates whenever a frame register (`sp`/`rsp`/`rbp`/`x29`)
 * is modified (including ARM64 pre/post-index writeback loads and stores). Any previously
 * spilled allocation pointer is collapsed into a wildcard `"*"` entry so reloading it from
 * ANY shifted frame offset returns `ambiguous` rather than missing the overlap check.
 */
function invalidateFrameRelativeSpills(spills: Map<string, SpillEntry>): void {
  let firstAlloc: AbsRegVal | null = null;
  for (const sp of spills.values()) {
    if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") {
      firstAlloc = makeAmbiguousFrom(sp.val);
      break;
    }
  }
  spills.clear();
  if (firstAlloc !== null) {
    spills.set("*", { frameReg: "*", disp: 0, val: firstAlloc });
  }
}

/**
 * Checks whether a frame load `[disp, disp + width)` on `frameReg` overlaps any tracked spill slot.
 * Returns exact `sp.val` ONLY for an aligned 64-bit `mov`/`ldr` at exact `sp.disp`, and returns
 * `makeAmbiguousFrom(sp.val)` for any partial or misaligned read overlapping a tracked allocation!
 */
function lookupSpillOverlapOnLoad(
  spills: ReadonlyMap<string, SpillEntry>,
  frameReg: string,
  disp: number,
  width: number,
  isExact64Reload: boolean,
): AbsRegVal | undefined {
  const readEnd = disp + (width > 0 ? width : 8);
  let taintedMatch: AbsRegVal | undefined = undefined;
  for (const sp of spills.values()) {
    if (sp.frameReg !== frameReg) {
      // Another frame register (e.g. rbp vs rsp, or x29 vs sp) may alias this slot.
      if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") {
        taintedMatch = makeAmbiguousFrom(sp.val);
      }
      continue;
    }
    const slotStart = sp.disp;
    const slotEnd = sp.disp + 8;
    if (disp < slotEnd && readEnd > slotStart) {
      if (isExact64Reload && disp === slotStart && width === 8) {
        return sp.val;
      }
      if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") {
        taintedMatch = makeAmbiguousFrom(sp.val);
      }
    }
  }
  return taintedMatch;
}

function insnReadsTrackedAlloc(arch: ArchDescriptor, insn: DecodedInsn, state: BlockState): AbsRegVal | null {
  for (let i = 0; i < insn.readsRegs.length; i++) {
    const v = state.regs.get(normReg(arch, insn.readsRegs[i] as string));
    if (v !== undefined && (v.kind === "alloc_ptr" || v.kind === "alloc_result")) return v;
  }
  if (insn.srcReg !== null) {
    const v = state.regs.get(normReg(arch, insn.srcReg));
    if (v !== undefined && (v.kind === "alloc_ptr" || v.kind === "alloc_result")) return v;
  }
  if (insn.srcReg2 !== null) {
    const v = state.regs.get(normReg(arch, insn.srcReg2));
    if (v !== undefined && (v.kind === "alloc_ptr" || v.kind === "alloc_result")) return v;
  }
  // Any partial-width write (8-bit or 16-bit, even `mov bl, 0` / `lea ax, ...`) preserves the upper
  // 48/56 bits of `dstReg` at runtime, AND two-operand RMW ops always read `dstReg`!
  const isFullReplace =
    (insn.opName === "mov" || insn.opName === "movz" || insn.opName === "movn" || insn.opName === "lea") &&
    (insn.opWidth === 32 || insn.opWidth === 64);
  if (insn.dstReg !== null && !isFullReplace) {
    const v = state.regs.get(normReg(arch, insn.dstReg));
    if (v !== undefined && (v.kind === "alloc_ptr" || v.kind === "alloc_result")) return v;
  }
  return null;
}

function isStringInstruction(insn: DecodedInsn): boolean {
  if (insn.opClass === "string") return true;
  const op = insn.opName;
  return (
    op === "movsb" ||
    op === "movsw" ||
    op === "movsq" ||
    op === "stosb" ||
    op === "stosw" ||
    op === "stosd" ||
    op === "stosq" ||
    op === "lodsb" ||
    op === "lodsw" ||
    op === "lodsd" ||
    op === "lodsq" ||
    op === "cmpsb" ||
    op === "cmpsw" ||
    op === "cmpsq" ||
    op === "scasb" ||
    op === "scasw" ||
    op === "scasd" ||
    op === "scasq"
  );
}

function isBitTestInstruction(insn: DecodedInsn): boolean {
  if (insn.opClass === "bittest") return true;
  const op = insn.opName;
  return op === "bt" || op === "bts" || op === "btr" || op === "btc";
}

/**
 * Updates register state across a call to `targetVa`:
 * - Any register NOT in `writtenByVaddr.get(targetVa)` is statically proved untouched.
 * - Any register holding `alloc_ptr`/`alloc_result` that MAY be written (whether caller-saved
 *   OR callee-saved!) is TAINTED (`ambiguous: true`) — NEVER deleted to `Top` — unless
 *   `overwriteRetScalar` is true (kernel `munmap` unconditionally overwrites `rax`/`x0` with an integer).
 * - Non-alloc caller-saved constants are cleared conservatively.
 */
function applyCallClobbers(
  arch: ArchDescriptor,
  state: BlockState,
  targetVa: number,
  writtenByVaddr: ReadonlyMap<number, ReadonlySet<string>>,
  overwriteRetScalar: boolean = false,
): void {
  const callerSaved =
    arch.id === "linux-aarch64"
      ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30"]
      : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
  const callerSet = new Set<string>(callerSaved);
  const retReg = arch.id === "linux-aarch64" ? "x0" : "rax";
  const calleeWritten = writtenByVaddr.get(targetVa);
  const existingKeys: string[] = [];
  for (const k of state.regs.keys()) existingKeys.push(k);
  for (let i = 0; i < existingKeys.length; i++) {
    const reg = existingKeys[i]!;
    const prev = state.regs.get(reg);
    if (prev === undefined) continue;
    if (overwriteRetScalar && reg === retReg) {
      state.regs.delete(reg);
      continue;
    }
    const touched = calleeWritten === undefined || calleeWritten.has(reg);
    if (prev.kind === "alloc_ptr" || prev.kind === "alloc_result") {
      if (touched) {
        state.regs.set(reg, makeAmbiguousFrom(prev));
      }
    } else if (touched || callerSet.has(reg)) {
      state.regs.delete(reg);
    }
  }
  const spKeys: string[] = [];
  for (const r of state.stackPtrs) spKeys.push(r);
  for (let i = 0; i < spKeys.length; i++) {
    const reg = spKeys[i]!;
    const touched = calleeWritten === undefined || calleeWritten.has(reg);
    if (touched || callerSet.has(reg) || (overwriteRetScalar && reg === retReg)) {
      state.stackPtrs.delete(reg);
    }
  }
  state.flagProd = null;
}

function updateStackPtrTracking(arch: ArchDescriptor, insn: DecodedInsn, state: BlockState): void {
  const spReg = arch.id === "linux-aarch64" ? "sp" : "rsp";
  const dstNorm = insn.dstReg !== null ? normReg(arch, insn.dstReg) : null;
  const writtenNonFrame: string[] = [];
  const addWritten = (r: string): void => {
    if (!isFrameReg(arch, r) && writtenNonFrame.indexOf(r) < 0) writtenNonFrame.push(r);
  };
  if (dstNorm !== null && insn.writesRegs.length === 0 && insn.memAccess.every((a) => a.kind === "read")) {
    addWritten(dstNorm);
  }
  for (let w = 0; w < insn.writesRegs.length; w++) {
    addWritten(normReg(arch, insn.writesRegs[w] as string));
  }
  let writesFrameReg = false;
  for (let w = 0; w < insn.writesRegs.length; w++) {
    if (isFrameReg(arch, normReg(arch, insn.writesRegs[w] as string))) {
      writesFrameReg = true;
      break;
    }
  }

  if (insn.opClass === "push" || insn.opName === "push") {
    for (let ri = 0; ri < insn.readsRegs.length; ri++) {
      const rr = normReg(arch, insn.readsRegs[ri] as string);
      if (rr === spReg || state.stackPtrs.has(rr)) {
        state.stackPtrSpills.add("*");
        break;
      }
    }
    if (state.stackPtrSpills.size > 0) {
      state.stackPtrSpills.clear();
      state.stackPtrSpills.add("*");
    }
    return;
  }

  if (insn.opClass === "pop" || insn.opName === "pop") {
    const hasSpill = state.stackPtrSpills.size > 0;
    for (let i = 0; i < writtenNonFrame.length; i++) {
      const w = writtenNonFrame[i]!;
      if (hasSpill) state.stackPtrs.add(w);
      else state.stackPtrs.delete(w);
    }
    if (state.stackPtrSpills.size > 0) {
      state.stackPtrSpills.clear();
      state.stackPtrSpills.add("*");
    }
    return;
  }

  if (insn.opName === "lea" && insn.memAccess.length === 1) {
    const ma = insn.memAccess[0]!;
    const bNorm = ma.base !== null ? normReg(arch, ma.base) : null;
    const iNorm = ma.index !== null ? normReg(arch, ma.index) : null;
    const derivesStack =
      (bNorm !== null && (isFrameReg(arch, bNorm) || state.stackPtrs.has(bNorm))) ||
      (iNorm !== null && (isFrameReg(arch, iNorm) || state.stackPtrs.has(iNorm)));
    if (dstNorm !== null && !isFrameReg(arch, dstNorm)) {
      if (derivesStack) state.stackPtrs.add(dstNorm);
      else state.stackPtrs.delete(dstNorm);
    }
    return;
  }

  let hasMemRead = false;
  let mayLoadStackPtr = false;
  for (let m = 0; m < insn.memAccess.length; m++) {
    const acc = insn.memAccess[m]!;
    const baseNorm = acc.base !== null ? normReg(arch, acc.base) : null;
    const indexNorm = acc.index !== null ? normReg(arch, acc.index) : null;
    const baseVal = baseNorm !== null ? state.regs.get(baseNorm) : undefined;
    const isKnownSlot =
      baseNorm !== null &&
      acc.base !== null &&
      isFull64RegName(arch, acc.base) &&
      isFrameReg(arch, baseNorm) &&
      baseVal === undefined &&
      acc.index === null &&
      !acc.ripRelative;
    const slotKey = isKnownSlot ? baseNorm + ":" + String(acc.disp) : null;

    if (acc.kind === "read" || acc.kind === "readwrite") {
      hasMemRead = true;
      if (state.stackPtrSpills.has("*")) {
        mayLoadStackPtr = true;
      } else if (slotKey !== null) {
        if (state.stackPtrSpills.has(slotKey)) mayLoadStackPtr = true;
      } else if (state.stackPtrSpills.size > 0 && (baseVal === undefined || baseVal.kind !== "alloc_ptr")) {
        mayLoadStackPtr = true;
      }
    }
    if (acc.kind === "write" || acc.kind === "readwrite") {
      const srcNorm = insn.srcReg !== null ? normReg(arch, insn.srcReg) : null;
      let storesStackPtr = srcNorm !== null && (srcNorm === spReg || state.stackPtrs.has(srcNorm));
      if (!storesStackPtr) {
        for (let ri = 0; ri < insn.readsRegs.length; ri++) {
          const rr = normReg(arch, insn.readsRegs[ri] as string);
          if (rr === baseNorm || rr === indexNorm) continue;
          if (rr === spReg || state.stackPtrs.has(rr)) {
            storesStackPtr = true;
            break;
          }
        }
      }
      if (slotKey !== null) {
        if (storesStackPtr) state.stackPtrSpills.add(slotKey);
        else if (acc.kind === "write") state.stackPtrSpills.delete(slotKey);
      } else if (storesStackPtr) {
        state.stackPtrSpills.add("*");
      }
    }
  }

  if ((insn.stackDelta !== 0 || writesFrameReg) && state.stackPtrSpills.size > 0) {
    state.stackPtrSpills.clear();
    state.stackPtrSpills.add("*");
  }

  if (hasMemRead) {
    for (let i = 0; i < writtenNonFrame.length; i++) {
      const w = writtenNonFrame[i]!;
      if (mayLoadStackPtr) state.stackPtrs.add(w);
      else state.stackPtrs.delete(w);
    }
    return;
  }

  const hasNoShiftOrExtend =
    !insn.operandModifier && (insn.src2Modifier === undefined || insn.src2Modifier === null);
  const isSelfZero =
    (insn.opName === "xor" || insn.opName === "eor" || insn.opName === "sub") &&
    dstNorm !== null &&
    insn.srcReg !== null &&
    insn.immediate === null &&
    insn.immediateU32 === null &&
    insn.memAccess.length === 0 &&
    hasNoShiftOrExtend &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    (arch.id === "linux-aarch64"
      ? insn.srcReg2 !== null && insn.srcReg === insn.srcReg2
      : insn.srcReg2 === null && insn.srcReg === insn.dstReg);
  const isConstLoad =
    ((insn.opName === "mov" || insn.opName === "movz" || insn.opName === "movn") &&
      insn.memAccess.length === 0 &&
      insn.srcReg === null) ||
    (insn.opName === "mov" && insn.srcReg !== null && isZeroReg(arch, insn.srcReg));

  if (isSelfZero || isConstLoad) {
    for (let i = 0; i < writtenNonFrame.length; i++) {
      state.stackPtrs.delete(writtenNonFrame[i]!);
    }
    return;
  }

  let readsStack = false;
  if (insn.srcReg !== null) {
    const sr = normReg(arch, insn.srcReg);
    if (isFrameReg(arch, sr) || state.stackPtrs.has(sr)) readsStack = true;
  }
  if (!readsStack && insn.srcReg2 !== null) {
    const sr2 = normReg(arch, insn.srcReg2);
    if (isFrameReg(arch, sr2) || state.stackPtrs.has(sr2)) readsStack = true;
  }
  if (!readsStack) {
    for (let ri = 0; ri < insn.readsRegs.length; ri++) {
      const rr = normReg(arch, insn.readsRegs[ri] as string);
      if (isFrameReg(arch, rr) || state.stackPtrs.has(rr)) {
        readsStack = true;
        break;
      }
    }
  }
  for (let i = 0; i < writtenNonFrame.length; i++) {
    const w = writtenNonFrame[i]!;
    if (readsStack) state.stackPtrs.add(w);
    else state.stackPtrs.delete(w);
  }
}

function firstTrackedAllocInSpills(spills: ReadonlyMap<string, SpillEntry>): AbsRegVal | null {
  for (const sp of spills.values()) {
    if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") return sp.val;
  }
  return null;
}

function clearFlagProdIfRegWritten(arch: ArchDescriptor, insn: DecodedInsn, state: BlockState): void {
  if (state.flagProd === null) return;
  const target = state.flagProd.reg;
  if (insn.dstReg !== null && normReg(arch, insn.dstReg) === target) {
    state.flagProd = null;
    return;
  }
  for (let w = 0; w < insn.writesRegs.length; w++) {
    if (normReg(arch, insn.writesRegs[w] as string) === target) {
      state.flagProd = null;
      return;
    }
  }
}

/**
 * Verifies scoped `mmap`/`munmap` liveness, exact permissions, 64-bit flag-provenance return
 * refinement, bounds, unambiguous base, sound joins, and derived transitive `no_munmap`
 * across all authored executable spans of a single-threaded ELF64 image.
 */
export function verifyAllocLiveness(
  spans: readonly AllocLivenessSpan[],
  arch: ArchDescriptor = DEFAULT_ARCH,
  syscallSites?: readonly SyscallSite[],
): AllocLivenessResult {
  const decodedSpans: DecodedSpanItem[] = [];
  const roleByVaddr = new Map<number, AllocSpanRole>();
  const spanByVaddr = new Map<number, DecodedSpanItem>();
  let hasCatalogAllocSpan = false;

  for (let i = 0; i < spans.length; i++) {
    const span = spans[i]!;
    if (span.bytes.length === 0) continue;
    const dec = decodeForArch(arch, span.bytes);
    if (dec.ok === false) {
      return {
        ok: false,
        code: "alloc-decode-failed",
        message: "failed to decode span " + span.span_id + ": " + dec.message,
        offset: span.file_offset + dec.offset,
        bytesHex: null,
      };
    }
    const roleRes = inferRoleFromCode(span, dec.insns, arch);
    if (roleRes.ok === false) {
      return {
        ok: false,
        code: "alloc-unsafe-syscall",
        message: roleRes.message,
        offset: roleRes.offset,
        bytesHex: roleRes.bytesHex,
      };
    }
    const role = roleRes.role;
    if (role === "mmap" || role === "munmap") hasCatalogAllocSpan = true;
    const item: DecodedSpanItem = { span, role, insns: dec.insns };
    decodedSpans.push(item);
    roleByVaddr.set(span.vaddr, role);
    spanByVaddr.set(span.vaddr, item);
  }

  // Check if any authored span calls or jumps to an audited mmap/munmap catalog span.
  let anyAllocCall = false;
  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    if (item.span.kind !== "authored") continue;
    for (let k = 0; k < item.insns.length; k++) {
      const insn = item.insns[k]!;
      if (
        (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
        insn.branchTarget !== null
      ) {
        const targetRole = roleByVaddr.get(item.span.vaddr + insn.branchTarget);
        if (targetRole === "mmap" || targetRole === "munmap") {
          anyAllocCall = true;
          break;
        }
      }
    }
    if (anyAllocCall) break;
  }

  if (!hasCatalogAllocSpan || !anyAllocCall) {
    return {
      ok: false,
      code: "alloc-no-sites-resolved",
      message: "alloc-liveness enabled but no audited mmap/munmap catalog site could be resolved",
      offset: null,
      bytesHex: null,
    };
  }

  // Global fail-closed checks: refuse threads, async signals, mprotect/mremap/brk/madvise,
  // and raw authored syscalls while tracking allocations.
  if (syscallSites !== undefined) {
    for (let i = 0; i < syscallSites.length; i++) {
      const site = syscallSites[i]!;
      const sName = site.syscall_name ?? null;
      if (sName !== null && DISALLOWED_TRANSITION_SYSCALLS.has(sName)) {
        return {
          ok: false,
          code: "alloc-unsafe-syscall",
          message: 'alloc-liveness refuses syscall "' + sName + '" while tracking mmap allocations',
          offset: site.file_offset,
          bytesHex: site.bytes_hex,
        };
      }
      if (
        site.span_kind === "authored" &&
        (sName === "mmap" || sName === "munmap" || sName === null)
      ) {
        return {
          ok: false,
          code: "alloc-unsafe-syscall",
          message: "alloc-liveness refuses raw authored mmap/munmap or unproved syscall while tracking allocations",
          offset: site.file_offset,
          bytesHex: site.bytes_hex,
        };
      }
    }
  }

  // Global check across ALL authored and non-envelope catalog spans: refuse indirect control
  // flow everywhere and refuse any raw syscall instruction inside an authored span.
  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    if (item.span.kind === "envelope") continue;
    for (let k = 0; k < item.insns.length; k++) {
      const insn = item.insns[k]!;
      if (isIndirectTransfer(insn)) {
        return {
          ok: false,
          code: "alloc-indirect-control-flow",
          message: "alloc-liveness refuses indirect control flow in " + item.span.span_id,
          offset: item.span.file_offset + insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      if (item.span.kind === "authored" && insn.opClass === "syscall") {
        return {
          ok: false,
          code: "alloc-unsafe-syscall",
          message: "alloc-liveness refuses raw syscall instruction in authored span " + item.span.span_id,
          offset: item.span.file_offset + insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      if (insn.branchKind === "call" && insn.branchTarget !== null) {
        const targetVa = item.span.vaddr + insn.branchTarget;
        if (!spanByVaddr.has(targetVa)) {
          return {
            ok: false,
            code: "alloc-indirect-control-flow",
            message:
              "alloc-liveness refuses direct call to interior or unknown target in " + item.span.span_id,
            offset: item.span.file_offset + insn.offset,
            bytesHex: insn.bytesHex,
          };
        }
      }
    }
  }

  const noMunmapSet = deriveTransitiveNoMunmap(decodedSpans);
  const writtenByVaddr = deriveTransitiveWrittenRegs(decodedSpans, arch);
  const readInfo = deriveTransitiveReadInfo(decodedSpans, arch);
  const provedNoMunmapNames: string[] = [];
  for (const va of noMunmapSet) {
    const it = spanByVaddr.get(va);
    if (it !== undefined && it.role === "none") {
      provedNoMunmapNames.push(it.span.span_id);
    }
  }
  provedNoMunmapNames.sort();

  const argRegs: readonly string[] =
    arch.id === "linux-aarch64"
      ? ["x0", "x1", "x2", "x3", "x4", "x5"]
      : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const retReg: string = arch.id === "linux-aarch64" ? "x0" : "rax";

  let trackedSites = 0;
  let checkedAccesses = 0;

  // Interprocedural dangling-pointer summaries per authored span VA:
  // tracks registers and stack spills that still hold a freed allocation pointer or local stack
  // pointer at any reachable `ret`, and propagates them into every caller at `call targetVa`.
  const calleeDanglingRegs = new Map<number, Set<string>>();
  const calleeDanglingSpills = new Set<number>();
  let authoredCount = 0;
  for (let s = 0; s < decodedSpans.length; s++) {
    if (decodedSpans[s]!.span.kind === "authored" && decodedSpans[s]!.insns.length > 0) {
      authoredCount += 1;
    }
  }
  const maxOuterPasses = authoredCount + 2;
  let outerConverged = false;

  for (let outerPass = 0; outerPass < maxOuterPasses; outerPass++) {
    trackedSites = 0;
    checkedAccesses = 0;
    let summaryChanged = false;

    for (let s = 0; s < decodedSpans.length; s++) {
      const item = decodedSpans[s]!;
      if (item.span.kind !== "authored" || item.insns.length === 0) continue;

      // Partition authored span into basic blocks by instruction index.
      const offsetToIdx = new Map<number, number>();
      for (let i = 0; i < item.insns.length; i++) {
        offsetToIdx.set(item.insns[i]!.offset, i);
      }
      const leaders = new Set<number>();
      leaders.add(0);
      for (let i = 0; i < item.insns.length; i++) {
        const insn = item.insns[i]!;
        if ((insn.branchKind === "jmp" || insn.branchKind === "jcc") && insn.branchTarget !== null) {
          const tgtIdx = offsetToIdx.get(insn.branchTarget);
          if (tgtIdx === undefined) {
            // Cross-span jump / tail-call (e.g., `jmp munmap`) cannot bypass call checks.
            return {
              ok: false,
              code: "alloc-indirect-control-flow",
              message: "alloc-liveness refuses cross-span branch in " + item.span.span_id,
              offset: item.span.file_offset + insn.offset,
              bytesHex: insn.bytesHex,
            };
          }
          leaders.add(tgtIdx);
          if (i + 1 < item.insns.length) leaders.add(i + 1);
        } else if (insn.branchKind === "ret" || insn.terminates) {
          if (i + 1 < item.insns.length) leaders.add(i + 1);
        }
      }

      const blockIn = new Map<number, BlockState>();
      const entryState: BlockState = {
        regs: new Map<string, AbsRegVal>(),
        spills: new Map<string, SpillEntry>(),
        live: new Set<string>(),
        mayLive: new Set<string>(),
        multiAlloc: new Set<string>(),
        unmapped: new Set<string>(),
        stackPtrs: new Set<string>(),
        stackPtrSpills: new Set<string>(),
        flagProd: null,
      };
    blockIn.set(0, entryState);
    const worklist: number[] = [0];
    const seenSites = new Set<string>();
    const retChecks = new Map<number, { state: BlockState; offset: number; bytesHex: string }>();
    let fixpointSteps = 0;

    const propagateTo = (targetIdx: number, outState: BlockState): void => {
      const existing = blockIn.get(targetIdx);
      if (existing === undefined) {
        blockIn.set(targetIdx, cloneState(outState));
        worklist.push(targetIdx);
      } else {
        const joined = joinStates(existing, outState);
        if (joined.changed) {
          blockIn.set(targetIdx, joined.next);
          if (worklist.indexOf(targetIdx) < 0) worklist.push(targetIdx);
        }
      }
    };

    while (worklist.length > 0) {
      fixpointSteps += 1;
      if (fixpointSteps > MAX_FIXPOINT_STEPS) {
        return {
          ok: false,
          code: "alloc-budget-exceeded",
          message: "alloc-liveness fixpoint budget exceeded in " + item.span.span_id,
          offset: item.span.file_offset,
          bytesHex: null,
        };
      }
      const startIdx = worklist.shift() as number;
      const state = cloneState(blockIn.get(startIdx)!);
      let blockTerminated = false;

      for (let i = startIdx; i < item.insns.length; i++) {
        if (i > startIdx && leaders.has(i)) {
          propagateTo(i, state);
          blockTerminated = true;
          break;
        }
        const insn = item.insns[i]!;
        const absOff = item.span.file_offset + insn.offset;

        // 1. Direct call handling (mmap, munmap, or internal helper)
        if (insn.branchKind === "call" && insn.branchTarget !== null) {
          const targetVa = item.span.vaddr + insn.branchTarget;
          const targetRole = roleByVaddr.get(targetVa) ?? "none";

          if (targetRole === "mmap") {
            const addrVal = state.regs.get(argRegs[0]!);
            if (addrVal === undefined || addrVal.kind !== "const" || addrVal.value !== 0) {
              return {
                ok: false,
                code: "alloc-addr-nonzero",
                message: "audited mmap call must pass proved addr == 0",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            const lenVal = state.regs.get(argRegs[1]!);
            if (
              lenVal === undefined ||
              lenVal.kind !== "const" ||
              !Number.isInteger(lenVal.value) ||
              lenVal.value <= 0 ||
              lenVal.value % PAGE_BYTES !== 0 ||
              lenVal.value > MAX_TRACKED_ALLOC_BYTES
            ) {
              return {
                ok: false,
                code: "alloc-length-unproved",
                message: "audited mmap call requires proved positive page-aligned constant length <= 64 MiB",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            const protVal = state.regs.get(argRegs[2]!);
            if (
              protVal === undefined ||
              protVal.kind !== "const" ||
              !Number.isInteger(protVal.value) ||
              protVal.value < 0 ||
              (protVal.value & ~3) !== 0
            ) {
              return {
                ok: false,
                code: "alloc-prot-unproved",
                message: "audited mmap call requires exact proved prot bitmask within PROT_NONE..PROT_READ|PROT_WRITE",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            const flagsVal = state.regs.get(argRegs[3]!);
            if (flagsVal === undefined || flagsVal.kind !== "const" || flagsVal.value !== MAP_PRIVATE_ANON) {
              return {
                ok: false,
                code: "alloc-flags-unsupported",
                message: "audited mmap call requires exact flags == MAP_PRIVATE|MAP_ANONYMOUS (0x22)",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            const fdVal = state.regs.get(argRegs[4]!);
            const offVal = state.regs.get(argRegs[5]!);
            if (
              fdVal === undefined ||
              fdVal.kind !== "const" ||
              !isNegOne(fdVal.value) ||
              offVal === undefined ||
              offVal.kind !== "const" ||
              offVal.value !== 0
            ) {
              return {
                ok: false,
                code: "alloc-fd-offset-invalid",
                message: "audited mmap call requires fd == -1 and offset == 0",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            const siteId = item.span.span_id + "@" + String(insn.offset);
            if (!seenSites.has(siteId)) {
              seenSites.add(siteId);
              trackedSites += 1;
            }
            // Invalidate any prior iteration's aliases of this same siteId before re-allocating!
            invalidatePriorSiteAliases(state, siteId);
            const perms: AllocPerm = {
              canRead: (protVal.value & 1) !== 0,
              canWrite: (protVal.value & 2) !== 0,
            };
            applyCallClobbers(arch, state, targetVa, writtenByVaddr);
            state.mayLive.add(siteId);
            state.regs.set(retReg, {
              kind: "alloc_result",
              siteId,
              exactLen: lenVal.value,
              perms,
            });
            continue;
          }

          if (targetRole === "munmap") {
            const addrVal = state.regs.get(argRegs[0]!);
            const lenVal = state.regs.get(argRegs[1]!);
            if (addrVal !== undefined && addrVal.kind === "alloc_result") {
              return {
                ok: false,
                code: "alloc-unchecked-return",
                message: "munmap called on unchecked mmap return value",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (addrVal === undefined || addrVal.kind !== "alloc_ptr") {
              return {
                ok: false,
                code: "alloc-unmap-invalid",
                message: "munmap address is not a tracked allocation base pointer",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (addrVal.ambiguous || addrVal.offLo !== 0 || addrVal.offHi !== 0) {
              return {
                ok: false,
                code: "alloc-unmap-invalid",
                message: "munmap requires an unambiguous allocation pointer at exact offset 0",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (!state.live.has(addrVal.siteId)) {
              return {
                ok: false,
                code: "alloc-double-unmap",
                message: "munmap called on allocation " + addrVal.siteId + " that is not live (double unmap)",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (lenVal === undefined || lenVal.kind !== "const" || lenVal.value !== addrVal.exactLen) {
              return {
                ok: false,
                code: "alloc-unmap-length-mismatch",
                message:
                  "munmap length must match proved mapping length (" + String(addrVal.exactLen) + " bytes)",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            markSiteUnmappedAndKillResultAliases(state, addrVal.siteId, true);
            applyCallClobbers(arch, state, targetVa, writtenByVaddr, true);
            continue;
          }

          // General direct callee: refuse escaping ANY tracked allocation in argument registers,
          // in ANY register read directly or transitively by the callee (including callee-saved
          // registers like `rbx`), OR via a live stack spill when the callee may read memory!
          const calleeReads = readInfo.readsByVaddr.get(targetVa);
          for (const [reg, rv] of state.regs.entries()) {
            if (rv.kind !== "alloc_ptr" && rv.kind !== "alloc_result") continue;
            const isArg = argRegs.indexOf(reg) >= 0;
            const calleeCanReadReg = calleeReads === undefined || calleeReads.has(reg);
            if (isArg || calleeCanReadReg) {
              return {
                ok: false,
                code: "alloc-pointer-escape",
                message:
                  "tracked allocation pointer in " + reg + " can be read by callee " + String(targetVa),
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
          }
          if (readInfo.mayReadMemVaddrs.has(targetVa) || calleeReads === undefined) {
            for (const sp of state.spills.values()) {
              if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") {
                return {
                  ok: false,
                  code: "alloc-pointer-escape",
                  message: "spilled tracked allocation pointer on caller stack can be read by callee",
                  offset: absOff,
                  bytesHex: insn.bytesHex,
                };
              }
            }
          }
          if (!noMunmapSet.has(targetVa)) {
            const sitesToKill = new Set<string>();
            for (const id of state.live) sitesToKill.add(id);
            for (const rv of state.regs.values()) {
              if (rv.kind === "alloc_ptr" || rv.kind === "alloc_result") sitesToKill.add(rv.siteId);
            }
            for (const sp of state.spills.values()) {
              if (sp.val.kind === "alloc_ptr" || sp.val.kind === "alloc_result") sitesToKill.add(sp.val.siteId);
            }
            for (const id of sitesToKill) {
              markSiteUnmappedAndKillResultAliases(state, id, false);
            }
            state.live.clear();
          }
          taintAllAllocSpills(state.spills);
          applyCallClobbers(arch, state, targetVa, writtenByVaddr);
          const dRegs = calleeDanglingRegs.get(targetVa);
          if (dRegs !== undefined) {
            const dSite = "<dangling@" + String(targetVa) + ">";
            state.unmapped.add(dSite);
            state.live.delete(dSite);
            const dVal: AbsRegVal = {
              kind: "alloc_ptr",
              siteId: dSite,
              offLo: 0,
              offHi: 0,
              exactLen: 0,
              perms: { canRead: false, canWrite: false },
              ambiguous: false,
            };
            for (const dr of dRegs) {
              state.regs.set(dr, dVal);
            }
          }
          if (calleeDanglingSpills.has(targetVa)) {
            const dSite = "<dangling@" + String(targetVa) + ">";
            state.unmapped.add(dSite);
            state.live.delete(dSite);
            const dVal: AbsRegVal = {
              kind: "alloc_ptr",
              siteId: dSite,
              offLo: 0,
              offHi: 0,
              exactLen: 0,
              perms: { canRead: false, canWrite: false },
              ambiguous: false,
            };
            const prevStar = state.spills.get("*");
            state.spills.set("*", {
              frameReg: "*",
              disp: 0,
              val: prevStar !== undefined ? (joinVal(prevStar.val, dVal) ?? dVal) : dVal,
            });
          }
          continue;
        }

        // 1b. Implicit-memory string instructions (`movs`/`stos`/`lods`/`cmps`/`scas`):
        //     never allow touching a tracked allocation OR running while tracked stack spills
        //     exist (since `lods`/`movs`/`cmps`/`scas` can reload spilled pointers and clear taint).
        if (isStringInstruction(insn)) {
          const strAlloc = insnReadsTrackedAlloc(arch, insn, state);
          if (strAlloc !== null) {
            return {
              ok: false,
              code: strAlloc.kind === "alloc_result" ? "alloc-unchecked-return" : "alloc-out-of-bounds",
              message: "string instruction " + insn.opName + " on tracked allocation is not bounded",
              offset: absOff,
              bytesHex: insn.bytesHex,
            };
          }
          if (firstTrackedAllocInSpills(state.spills) !== null) {
            return {
              ok: false,
              code: "alloc-ambiguous-base",
              message:
                "string instruction " +
                insn.opName +
                " while allocation spills exist may reload a spilled pointer without provenance",
              offset: absOff,
              bytesHex: insn.bytesHex,
            };
          }
          taintAllAllocSpills(state.spills);
        }

        // 1c. `push` of a tracked allocation pointer (register OR memory-source spill) escapes tracking!
        if (insn.opClass === "push" || insn.opName === "push") {
          const pushed = insnReadsTrackedAlloc(arch, insn, state);
          if (pushed !== null) {
            return {
              ok: false,
              code: "alloc-pointer-escape",
              message: "pushing tracked allocation pointer onto stack escapes frame-relative spill tracking",
              offset: absOff,
              bytesHex: insn.bytesHex,
            };
          }
          for (let pm = 0; pm < insn.memAccess.length; pm++) {
            const pacc = insn.memAccess[pm]!;
            if (pacc.kind !== "read" && pacc.kind !== "readwrite") continue;
            const pBase = pacc.base !== null ? normReg(arch, pacc.base) : null;
            const pBaseVal = pBase !== null ? state.regs.get(pBase) : undefined;
            const isCleanFrame =
              pBase !== null &&
              pacc.base !== null &&
              isFull64RegName(arch, pacc.base) &&
              isFrameReg(arch, pBase) &&
              pBaseVal === undefined &&
              pacc.index === null &&
              !pacc.ripRelative;
            if (isCleanFrame) {
              const hit = lookupSpillOverlapOnLoad(state.spills, pBase, pacc.disp, pacc.width, true);
              if (hit !== undefined && (hit.kind === "alloc_ptr" || hit.kind === "alloc_result")) {
                return {
                  ok: false,
                  code: "alloc-pointer-escape",
                  message: "memory-source push of spilled allocation pointer escapes frame-relative spill tracking",
                  offset: absOff,
                  bytesHex: insn.bytesHex,
                };
              }
            } else if (firstTrackedAllocInSpills(state.spills) !== null) {
              return {
                ok: false,
                code: "alloc-pointer-escape",
                message: "memory-source push while allocation pointers are spilled escapes spill tracking",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
          }
        }

        // 1d. `pop` to a memory destination (`pop [mem]`) reads `[rsp]` and writes directly to
        //     memory, which can launder a spilled allocation pointer into mapped memory or an
        //     untracked stack slot. Refuse fail-closed whenever the popped slot may hold a spill.
        if (
          (insn.opClass === "pop" || insn.opName === "pop") &&
          insn.memAccess.some((a) => a.kind === "write" || a.kind === "readwrite")
        ) {
          for (let pm = 0; pm < insn.memAccess.length; pm++) {
            const pacc = insn.memAccess[pm]!;
            if (pacc.kind !== "read" && pacc.kind !== "readwrite") continue;
            const pBase = pacc.base !== null ? normReg(arch, pacc.base) : null;
            const pBaseVal = pBase !== null ? state.regs.get(pBase) : undefined;
            const isCleanFrame =
              pBase !== null &&
              pacc.base !== null &&
              isFull64RegName(arch, pacc.base) &&
              isFrameReg(arch, pBase) &&
              pBaseVal === undefined &&
              pacc.index === null &&
              !pacc.ripRelative;
            if (isCleanFrame) {
              const hit = lookupSpillOverlapOnLoad(state.spills, pBase, pacc.disp, pacc.width, false);
              if (hit !== undefined && (hit.kind === "alloc_ptr" || hit.kind === "alloc_result")) {
                return {
                  ok: false,
                  code: "alloc-pointer-escape",
                  message: "memory-destination pop of spilled allocation pointer launders pointer through memory",
                  offset: absOff,
                  bytesHex: insn.bytesHex,
                };
              }
            } else if (firstTrackedAllocInSpills(state.spills) !== null) {
              return {
                ok: false,
                code: "alloc-pointer-escape",
                message: "memory-destination pop while allocation pointers are spilled launders pointer through memory",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
          }
        }

        // 2. Memory accesses: check BOTH base and index for AllocResult/AllocPtr, handle stack spills
        //    with exact byte-range overlap tainting, and reject pointer escapes!
        //    (`lea` computes an address without dereferencing memory and is handled in step 5.)
        let loadedSpillVal: AbsRegVal | undefined = undefined;
        let isLoadFromSpill = false;
        let readMemCannotContainAlloc = true;
        const isLeaInsn = insn.opName === "lea";
        for (let m = 0; !isLeaInsn && m < insn.memAccess.length; m++) {
          const acc = insn.memAccess[m]!;
          const baseNorm = acc.base !== null ? normReg(arch, acc.base) : null;
          const indexNorm = acc.index !== null ? normReg(arch, acc.index) : null;
          const baseVal = baseNorm !== null ? state.regs.get(baseNorm) : undefined;
          const indexVal = indexNorm !== null ? state.regs.get(indexNorm) : undefined;

          if (baseVal !== undefined && baseVal.kind === "alloc_result") {
            return {
              ok: false,
              code: "alloc-unchecked-return",
              message: "memory access through unchecked mmap return register " + (baseNorm ?? ""),
              offset: absOff,
              bytesHex: insn.bytesHex,
            };
          }
          if (indexVal !== undefined && indexVal.kind === "alloc_result") {
            return {
              ok: false,
              code: "alloc-unchecked-return",
              message: "memory access indexing through unchecked mmap return register " + (indexNorm ?? ""),
              offset: absOff,
              bytesHex: insn.bytesHex,
            };
          }
          if (indexVal !== undefined && indexVal.kind === "alloc_ptr") {
            return {
              ok: false,
              code: "alloc-ambiguous-base",
              message: "using tracked allocation pointer as scaled index operand in " + (indexNorm ?? ""),
              offset: absOff,
              bytesHex: insn.bytesHex,
            };
          }

          if (baseVal !== undefined && baseVal.kind === "alloc_ptr") {
            if (acc.base !== null && !isFull64RegName(arch, acc.base)) {
              return {
                ok: false,
                code: "alloc-ambiguous-base",
                message: "truncated address-size override base " + acc.base + " on tracked allocation pointer",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (baseVal.ambiguous) {
              return {
                ok: false,
                code: "alloc-ambiguous-base",
                message: "memory access through ambiguous allocation pointer in " + (baseNorm ?? ""),
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (!state.live.has(baseVal.siteId)) {
              return {
                ok: false,
                code: "alloc-use-after-free",
                message: "memory access through unmapped or invalidated allocation " + baseVal.siteId,
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (acc.index !== null) {
              return {
                ok: false,
                code: "alloc-out-of-bounds",
                message: "indexed memory access on tracked allocation " + baseVal.siteId + " is not bounded",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if (isBitTestInstruction(insn) && insn.srcReg !== null) {
              return {
                ok: false,
                code: "alloc-out-of-bounds",
                message:
                  "register-indexed bit-test instruction " + insn.opName +
                  " on tracked allocation " + baseVal.siteId + " can access arbitrary offsets",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if ((acc.kind === "read" || acc.kind === "readwrite") && !baseVal.perms.canRead) {
              return {
                ok: false,
                code: "alloc-permission-violation",
                message: "read from non-readable allocation " + baseVal.siteId,
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            if ((acc.kind === "write" || acc.kind === "readwrite") && !baseVal.perms.canWrite) {
              return {
                ok: false,
                code: "alloc-permission-violation",
                message: "write to non-writable allocation " + baseVal.siteId,
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            const accessLo = baseVal.offLo + acc.disp;
            const accessHi = baseVal.offHi + acc.disp + acc.width;
            if (
              !Number.isSafeInteger(accessLo) ||
              !Number.isSafeInteger(accessHi) ||
              accessLo < 0 ||
              accessHi > baseVal.exactLen
            ) {
              return {
                ok: false,
                code: "alloc-out-of-bounds",
                message:
                  "memory access [" + String(accessLo) + ", " + String(accessHi) +
                  ") exceeds allocation " + baseVal.siteId + " bounds [0, " + String(baseVal.exactLen) + ")",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
            checkedAccesses += 1;
          }

          // Classify a stack frame slot ONLY when `baseNorm` is an untainted frame register
          // (never when `rbp`/`rsp` aliases a tracked allocation or constant!).
          const isKnownStackSlot =
            baseNorm !== null &&
            acc.base !== null &&
            isFull64RegName(arch, acc.base) &&
            isFrameReg(arch, baseNorm) &&
            baseVal === undefined &&
            acc.index === null &&
            !acc.ripRelative;
          const slotKey = isKnownStackSlot ? baseNorm + ":" + String(acc.disp) : null;

          if (acc.kind === "read" || acc.kind === "readwrite") {
            if (isKnownStackSlot && baseNorm !== null) {
              const isExact64Reload =
                acc.kind === "read" &&
                (insn.opName === "mov" || insn.opName === "ldr") &&
                insn.opWidth === 64 &&
                acc.width === 8;
              const sv = lookupSpillOverlapOnLoad(
                state.spills,
                baseNorm,
                acc.disp,
                acc.width,
                isExact64Reload,
              );
              if (sv !== undefined) {
                loadedSpillVal = sv;
                isLoadFromSpill = true;
              }
            } else if (baseVal === undefined || baseVal.kind !== "alloc_ptr") {
              // Arbitrary non-frame, non-alloc memory read may alias a stack spill slot!
              if (firstTrackedAllocInSpills(state.spills) !== null) {
                readMemCannotContainAlloc = false;
              }
            }
          }

          if (acc.kind === "write" || acc.kind === "readwrite") {
            const srcNorm = insn.srcReg !== null ? normReg(arch, insn.srcReg) : null;
            const srcVal = srcNorm !== null ? state.regs.get(srcNorm) : undefined;
            let storedValueAlloc: AbsRegVal | null =
              srcVal !== undefined && (srcVal.kind === "alloc_ptr" || srcVal.kind === "alloc_result") ? srcVal : null;
            if (storedValueAlloc === null) {
              for (let ri = 0; ri < insn.readsRegs.length; ri++) {
                const rr = normReg(arch, insn.readsRegs[ri] as string);
                if (rr === baseNorm || rr === indexNorm) continue;
                const rv = state.regs.get(rr);
                if (rv !== undefined && (rv.kind === "alloc_ptr" || rv.kind === "alloc_result")) {
                  storedValueAlloc = rv;
                  break;
                }
              }
            }
            const isCleanSpillOp =
              isKnownStackSlot &&
              baseNorm !== null &&
              slotKey !== null &&
              srcVal !== undefined &&
              (srcVal.kind === "alloc_ptr" || srcVal.kind === "alloc_result") &&
              insn.opWidth === 64 &&
              acc.width === 8 &&
              (insn.opName === "mov" || insn.opName === "str");

            if (isKnownStackSlot && baseNorm !== null && slotKey !== null) {
              updateSpillsOnFrameStore(
                state.spills,
                baseNorm,
                acc.disp,
                acc.width,
                acc.kind === "readwrite",
              );
              if (isCleanSpillOp) {
                state.spills.set(slotKey, { frameReg: baseNorm, disp: acc.disp, val: srcVal });
              } else if (storedValueAlloc !== null) {
                return {
                  ok: false,
                  code: "alloc-pointer-escape",
                  message: "unmodeled store of tracked allocation pointer to stack escapes spill tracking",
                  offset: absOff,
                  bytesHex: insn.bytesHex,
                };
              }
            } else {
              if (storedValueAlloc !== null) {
                return {
                  ok: false,
                  code: "alloc-pointer-escape",
                  message: "storing tracked allocation pointer to non-stack memory escapes liveness tracking",
                  offset: absOff,
                  bytesHex: insn.bytesHex,
                };
              }
              // Possibly-aliasing non-frame store conservatively taints all tracked stack spills.
              taintAllAllocSpills(state.spills);
            }
          }
        }

        // 3. Conditional & unconditional branches (with 64-bit flag-provenance return refinement)
        if (insn.branchKind === "jmp" && insn.branchTarget !== null) {
          const tgtIdx = offsetToIdx.get(insn.branchTarget)!;
          propagateTo(tgtIdx, state);
          blockTerminated = true;
          break;
        }
        if (insn.branchKind === "jcc" && insn.branchTarget !== null) {
          const tgtIdx = offsetToIdx.get(insn.branchTarget)!;
          const takenState = cloneState(state);
          const fallState = cloneState(state);
          const cond = insn.condition ?? "";

          if (arch.id === "linux-aarch64" && (insn.opName === "tbnz" || insn.opName === "tbz")) {
            const bit = insn.immediate ?? insn.immediateU32;
            const testedReg = insn.srcReg !== null ? normReg(arch, insn.srcReg) : null;
            if (bit === 63 && testedReg !== null) {
              if (insn.opName === "tbnz") {
                clearAllocResultOnErrorEdge(takenState, testedReg);
                refineAllocReturnOnEdge(fallState, testedReg);
              } else {
                refineAllocReturnOnEdge(takenState, testedReg);
                clearAllocResultOnErrorEdge(fallState, testedReg);
              }
            }
          } else if (state.flagProd !== null) {
            const fp = state.flagProd;
            if (fp.kind === "cmp_err") {
              // Unsigned comparisons ONLY against -4095 (0xfffffffffffff001): `jae` = error, `jb` = ok.
              if (cond === "ae" || cond === "nb" || cond === "nc" || cond === "hs" || cond === "cs" || cond === "hi") {
                clearAllocResultOnErrorEdge(takenState, fp.reg);
                refineAllocReturnOnEdge(fallState, fp.reg);
              } else if (cond === "b" || cond === "nae" || cond === "c" || cond === "lo" || cond === "cc" || cond === "ls") {
                refineAllocReturnOnEdge(takenState, fp.reg);
                clearAllocResultOnErrorEdge(fallState, fp.reg);
              }
            } else if (fp.kind === "test_self") {
              // 64-bit sign check (`test r64, r64` or `cmp r64, 0`): bit 63 set = error (`js`/`jl`).
              if (cond === "s" || cond === "l" || cond === "lt") {
                clearAllocResultOnErrorEdge(takenState, fp.reg);
                refineAllocReturnOnEdge(fallState, fp.reg);
              } else if (cond === "ns" || cond === "ge") {
                refineAllocReturnOnEdge(takenState, fp.reg);
                clearAllocResultOnErrorEdge(fallState, fp.reg);
              }
            }
          }

          if (i + 1 >= item.insns.length) {
            return {
              ok: false,
              code: "alloc-indirect-control-flow",
              message: "conditional branch at end of authored span " + item.span.span_id + " falls through past span end",
              offset: absOff,
              bytesHex: insn.bytesHex,
            };
          }
          propagateTo(i + 1, fallState);
          propagateTo(tgtIdx, takenState);
          blockTerminated = true;
          break;
        }
        const isRetInsn =
          insn.branchKind === "ret" ||
          insn.opClass === "ret" ||
          insn.opName === "ret" ||
          insn.opName === "retf" ||
          insn.opName.startsWith("ret");
        if (isRetInsn || insn.terminates) {
          if (isRetInsn) {
            retChecks.set(i, { state: cloneState(state), offset: absOff, bytesHex: insn.bytesHex });
          }
          blockTerminated = true;
          break;
        }

        // 4. 64-bit-only flag producer tracking (for cmp / test / cmn)
        if (insn.opName === "cmp" || insn.opName === "cmn") {
          const lhsReg =
            insn.dstReg !== null
              ? normReg(arch, insn.dstReg)
              : insn.srcReg !== null
                ? normReg(arch, insn.srcReg)
                : null;
          const imm = insn.immediate !== null ? insn.immediate : insn.immediateU32;
          if (insn.opWidth === 64 && lhsReg !== null && imm !== null) {
            if (insn.opName === "cmn" && (imm === 4095 || imm === 4096)) {
              state.flagProd = { kind: "cmp_err", reg: lhsReg };
            } else if (insn.opName === "cmp" && isCmpErrImm(imm)) {
              state.flagProd = { kind: "cmp_err", reg: lhsReg };
            } else if (insn.opName === "cmp" && imm === 0) {
              state.flagProd = { kind: "test_self", reg: lhsReg };
            } else {
              state.flagProd = null;
            }
          } else {
            state.flagProd = null;
          }
          continue;
        }
        if (insn.opName === "test") {
          const r1 = insn.dstReg !== null ? normReg(arch, insn.dstReg) : null;
          const r2 = insn.srcReg !== null ? normReg(arch, insn.srcReg) : null;
          if (insn.opWidth === 64 && r1 !== null && r2 !== null && r1 === r2) {
            state.flagProd = { kind: "test_self", reg: r1 };
          } else {
            state.flagProd = null;
          }
          continue;
        }

        // Any other flag-modifying instruction OR write to `flagProd.reg` invalidates `flagProd`!
        if (insn.flagEffect !== "none") {
          state.flagProd = null;
        }
        clearFlagProdIfRegWritten(arch, insn, state);

        // Update local stack-pointer provenance before step 5 early-continues.
        updateStackPtrTracking(arch, insn, state);

        // 5. Register transfer semantics (const loads, moves, spill reloads, pointer arithmetic)
        const dstNorm = insn.dstReg !== null ? normReg(arch, insn.dstReg) : null;
        const wbBaseNorm =
          (insn.writeback === "pre" || insn.writeback === "post") &&
          insn.memAccess.length > 0 &&
          insn.memAccess[0]!.base !== null
            ? normReg(arch, insn.memAccess[0]!.base)
            : null;
        let writesFrameReg = dstNorm !== null && isFrameReg(arch, dstNorm) && insn.writesRegs.length > 0;
        if (!writesFrameReg) {
          for (let w = 0; w < insn.writesRegs.length; w++) {
            if (isFrameReg(arch, normReg(arch, insn.writesRegs[w] as string))) {
              writesFrameReg = true;
              break;
            }
          }
        }
        if (insn.stackDelta !== 0 || writesFrameReg) {
          // Any stack pointer or frame pointer change (including ARM64 pre/post-index writeback)
          // shifts frame-relative coordinates; collapse live allocation spills into the wildcard
          // `"*"` entry so reloads from shifted offsets still report ambiguous taint.
          invalidateFrameRelativeSpills(state.spills);
        }

        const invalidateWritebackBase = (): void => {
          if (wbBaseNorm === null) return;
          const prevWb = state.regs.get(wbBaseNorm);
          if (prevWb !== undefined && (prevWb.kind === "alloc_ptr" || prevWb.kind === "alloc_result")) {
            state.regs.set(wbBaseNorm, makeAmbiguousFrom(prevWb));
          } else {
            state.regs.delete(wbBaseNorm);
          }
        };

        if (isLoadFromSpill && loadedSpillVal !== undefined) {
          if (dstNorm !== null && dstNorm !== wbBaseNorm) state.regs.set(dstNorm, loadedSpillVal);
          for (let w = 0; w < insn.writesRegs.length; w++) {
            const wReg = normReg(arch, insn.writesRegs[w] as string);
            if (wReg === wbBaseNorm) continue;
            state.regs.set(wReg, loadedSpillVal);
          }
          invalidateWritebackBase();
          continue;
        }

        // Full-width (32/64-bit) non-spill memory load (`mov eax, [rbx + off]` / `ldr x0, [x19]`):
        // ONLY erase `dstNorm` to `Top` when the loaded memory is proved disjoint from all tracked
        // stack spills (`readMemCannotContainAlloc`); otherwise taint `dstNorm`!
        if (
          !isLoadFromSpill &&
          dstNorm !== null &&
          insn.memAccess.length === 1 &&
          insn.memAccess[0]!.kind === "read" &&
          (insn.opName === "mov" || insn.opName === "movzx" || insn.opName === "movsx" || insn.opName === "ldr") &&
          (insn.opWidth === 32 || insn.opWidth === 64)
        ) {
          if (dstNorm !== wbBaseNorm) {
            if (readMemCannotContainAlloc) {
              state.regs.delete(dstNorm);
            } else {
              const spilled = firstTrackedAllocInSpills(state.spills);
              if (spilled !== null) state.regs.set(dstNorm, makeAmbiguousFrom(spilled));
              else state.regs.delete(dstNorm);
            }
          }
          invalidateWritebackBase();
          continue;
        }

        // Self-zeroing: ONLY genuine unshifted, unextended same-register reg-reg subtraction / XOR:
        // - x86-64: 2-operand `xor reg, reg` / `sub reg, reg` (`srcReg2 === null`, `srcReg === dstReg`)
        // - AArch64: 3-operand `eor xD, xS, xS` / `sub xD, xS, xS` (`srcReg2 !== null`, `srcReg === srcReg2`,
        //   `!operandModifier`, and no `src2Modifier` shift/extend!)
        // Never treat shifted/extended forms (`eor x0, x0, x0, lsl #1`, `sub x0, x0, w0, uxtw`) or
        // AArch64 `sub xN, xN, #imm` / `sub xN, xN, xM` as zeroing!
        const hasNoShiftOrExtend =
          !insn.operandModifier && (insn.src2Modifier === undefined || insn.src2Modifier === null);
        const isSelfZeroingOp =
          (insn.opName === "xor" || insn.opName === "eor" || insn.opName === "sub") &&
          dstNorm !== null &&
          insn.srcReg !== null &&
          insn.immediate === null &&
          insn.immediateU32 === null &&
          insn.memAccess.length === 0 &&
          hasNoShiftOrExtend &&
          (insn.opWidth === 32 || insn.opWidth === 64) &&
          (arch.id === "linux-aarch64"
            ? insn.srcReg2 !== null && insn.srcReg === insn.srcReg2
            : insn.srcReg2 === null && insn.srcReg === insn.dstReg);
        if (isSelfZeroingOp) {
          state.regs.set(dstNorm, { kind: "const", value: 0 });
          continue;
        }

        // Constant loads: mov / movz / movn
        if (
          (insn.opName === "mov" || insn.opName === "movz" || insn.opName === "movn") &&
          dstNorm !== null &&
          insn.memAccess.length === 0 &&
          insn.srcReg === null &&
          (insn.opWidth === 32 || insn.opWidth === 64)
        ) {
          if (insn.immediate !== null || insn.immediateU32 !== null) {
            const rawImm = insn.immediate !== null ? insn.immediate : (insn.immediateU32 as number);
            state.regs.set(dstNorm, { kind: "const", value: rawImm });
            continue;
          }
          // 64-bit ARM64 `movn xD, #0`: decode-arm64 leaves immediate null when sf=1.
          if (
            insn.opName === "movn" &&
            arch.id === "linux-aarch64" &&
            insn.length === 4 &&
            insn.offset + 4 <= item.span.bytes.length
          ) {
            const word =
              ((item.span.bytes[insn.offset] as number) |
                ((item.span.bytes[insn.offset + 1] as number) << 8) |
                ((item.span.bytes[insn.offset + 2] as number) << 16) |
                ((item.span.bytes[insn.offset + 3] as number) << 24)) >>> 0;
            const imm16 = (word >>> 5) & 0xffff;
            const hw = (word >>> 21) & 3;
            if (hw === 0 && imm16 === 0) {
              state.regs.set(dstNorm, { kind: "const", value: -1 });
              continue;
            }
          }
        }

        // AArch64 `mov dst, xzr`
        if (insn.opName === "mov" && dstNorm !== null && insn.srcReg !== null && isZeroReg(arch, insn.srcReg)) {
          state.regs.set(dstNorm, { kind: "const", value: 0 });
          continue;
        }

        // Register-to-register move: mov dst, src
        if (
          insn.opName === "mov" &&
          dstNorm !== null &&
          insn.srcReg !== null &&
          insn.memAccess.length === 0 &&
          insn.opWidth === 64
        ) {
          const srcNorm = normReg(arch, insn.srcReg);
          const sv = state.regs.get(srcNorm);
          if (sv !== undefined) state.regs.set(dstNorm, sv);
          else state.regs.delete(dstNorm);
          continue;
        }

        // Pointer + immediate offset: add dst, base, imm / add dst, imm
        if (
          insn.opName === "add" &&
          dstNorm !== null &&
          insn.memAccess.length === 0 &&
          insn.opWidth === 64 &&
          (insn.immediate !== null || insn.immediateU32 !== null)
        ) {
          const baseName = insn.srcReg !== null ? normReg(arch, insn.srcReg) : dstNorm;
          const bv = state.regs.get(baseName);
          const delta = insn.immediate !== null ? insn.immediate : (insn.immediateU32 as number);
          if (bv !== undefined && bv.kind === "alloc_ptr") {
            const nextLo = bv.offLo + delta;
            const nextHi = bv.offHi + delta;
            const overflow = !Number.isSafeInteger(nextLo) || !Number.isSafeInteger(nextHi);
            state.regs.set(dstNorm, {
              kind: "alloc_ptr",
              siteId: bv.siteId,
              offLo: overflow ? 0 : nextLo,
              offHi: overflow ? 0 : nextHi,
              exactLen: bv.exactLen,
              perms: bv.perms,
              ambiguous: bv.ambiguous || overflow,
            });
            continue;
          }
          if (bv !== undefined && bv.kind === "const") {
            const nextVal = bv.value + delta;
            if (Number.isSafeInteger(nextVal)) {
              state.regs.set(dstNorm, { kind: "const", value: nextVal });
            } else {
              state.regs.delete(dstNorm);
            }
            continue;
          }
        }

        if (
          insn.opName === "lea" &&
          insn.opWidth === 64 &&
          dstNorm !== null &&
          insn.dstReg !== null &&
          isFull64RegName(arch, insn.dstReg) &&
          insn.memAccess.length === 1
        ) {
          const ma = insn.memAccess[0]!;
          if (ma.base !== null && isFull64RegName(arch, ma.base) && ma.index === null && !ma.ripRelative) {
            const bv = state.regs.get(normReg(arch, ma.base));
            if (bv !== undefined && bv.kind === "alloc_ptr") {
              const nextLo = bv.offLo + ma.disp;
              const nextHi = bv.offHi + ma.disp;
              const overflow = !Number.isSafeInteger(nextLo) || !Number.isSafeInteger(nextHi);
              state.regs.set(dstNorm, {
                kind: "alloc_ptr",
                siteId: bv.siteId,
                offLo: overflow ? 0 : nextLo,
                offHi: overflow ? 0 : nextHi,
                exactLen: bv.exactLen,
                perms: bv.perms,
                ambiguous: bv.ambiguous || overflow,
              });
              continue;
            }
          }
        }

        // Taint-preserving conservative clobber: any unmodeled operation reading a tracked
        // allocation (via register OR via a memory load that may alias a tracked stack spill)
        // marks its written destination(s) ambiguous rather than erasing to Top!
        let taintedSrc = insnReadsTrackedAlloc(arch, insn, state);
        if (taintedSrc === null && !readMemCannotContainAlloc) {
          taintedSrc = firstTrackedAllocInSpills(state.spills);
        }
        if (taintedSrc !== null) {
          const amb = makeAmbiguousFrom(taintedSrc);
          if (dstNorm !== null) state.regs.set(dstNorm, amb);
          for (let w = 0; w < insn.writesRegs.length; w++) {
            state.regs.set(normReg(arch, insn.writesRegs[w] as string), amb);
          }
        } else {
          if (dstNorm !== null) state.regs.delete(dstNorm);
          for (let w = 0; w < insn.writesRegs.length; w++) {
            state.regs.delete(normReg(arch, insn.writesRegs[w] as string));
          }
        }
      }
      if (!blockTerminated) {
        const lastInsn = item.insns[item.insns.length - 1]!;
        return {
          ok: false,
          code: "alloc-indirect-control-flow",
          message: "authored span " + item.span.span_id + " falls through past its end without an explicit terminator",
          offset: item.span.file_offset + lastInsn.offset,
          bytesHex: lastInsn.bytesHex,
        };
      }
    }

    // Post-fixpoint return-escape check across every reachable `ret` in its converged state:
    // refuses any `alloc_ptr`, `alloc_result`, or local stack pointer in `retReg`, refuses any
    // live/maybe-live/unchecked/tainted allocation pointer in ANY register or tracked stack spill,
    // and records remaining freed/dangling or stack pointers into the interprocedural callee summary
    // so callers retain liveness tracking across calls.
    for (const rc of retChecks.values()) {
      const rState = rc.state;
      const rv = rState.regs.get(retReg);
      if (rv !== undefined && (rv.kind === "alloc_ptr" || rv.kind === "alloc_result")) {
        return {
          ok: false,
          code: "alloc-pointer-escape",
          message: "returning tracked allocation pointer from span escapes liveness tracking",
          offset: rc.offset,
          bytesHex: rc.bytesHex,
        };
      }
      if (rState.stackPtrs.has(retReg)) {
        return {
          ok: false,
          code: "alloc-pointer-escape",
          message: "returning stack pointer from span escapes frame lifetime",
          offset: rc.offset,
          bytesHex: rc.bytesHex,
        };
      }
      const mayEscapeAlloc = (v: AbsRegVal): boolean =>
        v.kind === "alloc_result" ||
        (v.kind === "alloc_ptr" &&
          (rState.live.has(v.siteId) ||
            rState.mayLive.has(v.siteId) ||
            v.siteId === "<tainted>" ||
            (v.ambiguous && rState.mayLive.size > 0)));
      for (const [reg, val] of rState.regs.entries()) {
        if (mayEscapeAlloc(val)) {
          return {
            ok: false,
            code: "alloc-pointer-escape",
            message:
              "returning from span with live, maybe-live, or unchecked allocation pointer in " +
              reg +
              " escapes liveness tracking",
            offset: rc.offset,
            bytesHex: rc.bytesHex,
          };
        }
        if (val.kind === "alloc_ptr") {
          let dSet = calleeDanglingRegs.get(item.span.vaddr);
          if (dSet === undefined) {
            dSet = new Set<string>();
            calleeDanglingRegs.set(item.span.vaddr, dSet);
          }
          if (!dSet.has(reg)) {
            dSet.add(reg);
            summaryChanged = true;
          }
        }
      }
      for (const reg of rState.stackPtrs) {
        let dSet = calleeDanglingRegs.get(item.span.vaddr);
        if (dSet === undefined) {
          dSet = new Set<string>();
          calleeDanglingRegs.set(item.span.vaddr, dSet);
        }
        if (!dSet.has(reg)) {
          dSet.add(reg);
          summaryChanged = true;
        }
      }
      for (const sp of rState.spills.values()) {
        if (mayEscapeAlloc(sp.val)) {
          return {
            ok: false,
            code: "alloc-pointer-escape",
            message:
              "returning from span with live, maybe-live, or unchecked spilled allocation pointer escapes liveness tracking",
            offset: rc.offset,
            bytesHex: rc.bytesHex,
          };
        }
        if (sp.val.kind === "alloc_ptr" && !calleeDanglingSpills.has(item.span.vaddr)) {
          calleeDanglingSpills.add(item.span.vaddr);
          summaryChanged = true;
        }
      }
      if (rState.stackPtrSpills.size > 0 && !calleeDanglingSpills.has(item.span.vaddr)) {
        calleeDanglingSpills.add(item.span.vaddr);
        summaryChanged = true;
      }
    }
    }
    if (!summaryChanged) {
      outerConverged = true;
      break;
    }
  }

  if (!outerConverged) {
    return {
      ok: false,
      code: "alloc-budget-exceeded",
      message: "alloc-liveness interprocedural summary propagation did not converge",
      offset: null,
      bytesHex: null,
    };
  }

  return {
    ok: true,
    trackedSites,
    checkedAccesses,
    provedNoMunmapCallees: provedNoMunmapNames,
  };
}
