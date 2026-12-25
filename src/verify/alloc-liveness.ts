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
  return arch.id === "linux-aarch64" ? arm64NormalizeReg(reg) : normalizeReg(reg);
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
  return {
    regs,
    spills,
    live,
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

  const fp =
    prev.flagProd !== null &&
    incoming.flagProd !== null &&
    prev.flagProd.kind === incoming.flagProd.kind &&
    prev.flagProd.reg === incoming.flagProd.reg
      ? prev.flagProd
      : null;
  if (prev.flagProd !== null && fp === null) changed = true;

  return { next: { regs, spills, live, flagProd: fp }, changed };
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
}

/**
 * Invalidates all existing aliases of `siteId` across registers and spills when `mmap@siteId`
 * re-executes (e.g., in a loop), preventing a prior iteration's dangling pointer from being
 * resurrected as live when the same `siteId` is re-added to `live`.
 */
function invalidatePriorSiteAliases(state: BlockState, siteId: string): void {
  state.live.delete(siteId);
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
 * Invalidates every tracked stack spill overlapping `[disp, disp + width)` on `frameReg`,
 * or ALL spills when `frameReg` differs from any tracked spill's base (e.g., `rsp` vs `rbp`).
 */
function invalidateOverlappingSpills(
  spills: Map<string, SpillEntry>,
  frameReg: string,
  disp: number,
  width: number,
): void {
  const writeEnd = disp + width;
  const toDelete: string[] = [];
  for (const [k, sp] of spills.entries()) {
    if (sp.frameReg !== frameReg) {
      // Different frame pointer (`rsp` vs `rbp`) can alias the same stack frame.
      spills.clear();
      return;
    }
    const slotStart = sp.disp;
    const slotEnd = sp.disp + 8;
    if (disp < slotEnd && writeEnd > slotStart) {
      toDelete.push(k);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    spills.delete(toDelete[i]!);
  }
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
  // Two-operand RMW ops (sub, or, and, shl, shr, inc, dec, neg, not, etc.) also read dstReg!
  if (
    insn.dstReg !== null &&
    insn.opName !== "mov" &&
    insn.opName !== "movz" &&
    insn.opName !== "movn" &&
    insn.opName !== "lea"
  ) {
    const v = state.regs.get(normReg(arch, insn.dstReg));
    if (v !== undefined && (v.kind === "alloc_ptr" || v.kind === "alloc_result")) return v;
  }
  return null;
}

/**
 * Clobbers caller-saved registers AND any callee-saved register that `targetVa` is not
 * statically proved to leave untouched across its transitive call graph. Any modified
 * callee-saved register holding an allocation pointer is tainted (`ambiguous: true`) so
 * a helper modifying `rbx` / `r12..r15` can never forge or corrupt a live pointer proof.
 */
function applyCallClobbers(
  arch: ArchDescriptor,
  state: BlockState,
  targetVa: number,
  writtenByVaddr: ReadonlyMap<number, ReadonlySet<string>>,
): void {
  const callerSaved =
    arch.id === "linux-aarch64"
      ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30"]
      : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
  const callerSet = new Set<string>(callerSaved);
  for (let i = 0; i < callerSaved.length; i++) {
    state.regs.delete(callerSaved[i] as string);
  }
  const calleeWritten = writtenByVaddr.get(targetVa);
  const existingKeys: string[] = [];
  for (const k of state.regs.keys()) existingKeys.push(k);
  for (let i = 0; i < existingKeys.length; i++) {
    const reg = existingKeys[i]!;
    if (callerSet.has(reg)) continue;
    const touched = calleeWritten === undefined || calleeWritten.has(reg);
    if (touched) {
      const prev = state.regs.get(reg);
      if (prev !== undefined && (prev.kind === "alloc_ptr" || prev.kind === "alloc_result")) {
        state.regs.set(reg, makeAmbiguousFrom(prev));
      } else {
        state.regs.delete(reg);
      }
    }
  }
  state.flagProd = null;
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
    }
  }

  const noMunmapSet = deriveTransitiveNoMunmap(decodedSpans);
  const writtenByVaddr = deriveTransitiveWrittenRegs(decodedSpans, arch);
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
      flagProd: null,
    };
    blockIn.set(0, entryState);
    const worklist: number[] = [0];
    const seenSites = new Set<string>();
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

      for (let i = startIdx; i < item.insns.length; i++) {
        if (i > startIdx && leaders.has(i)) {
          propagateTo(i, state);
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
            state.live.delete(addrVal.siteId);
            applyCallClobbers(arch, state, targetVa, writtenByVaddr);
            continue;
          }

          // General direct callee: refuse escaping a tracked allocation in argument registers,
          // clear spills conservatively, preserve `live` ONLY when `no_munmap` is derived,
          // and taint any callee-saved register not statically proved untouched by the callee!
          for (let ai = 0; ai < argRegs.length; ai++) {
            const av = state.regs.get(argRegs[ai]!);
            if (av !== undefined && (av.kind === "alloc_ptr" || av.kind === "alloc_result")) {
              return {
                ok: false,
                code: "alloc-pointer-escape",
                message: "passing tracked allocation pointer to unverified callee escapes liveness/bounds tracking",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
          }
          if (!noMunmapSet.has(targetVa)) {
            state.live.clear();
          }
          state.spills.clear();
          applyCallClobbers(arch, state, targetVa, writtenByVaddr);
          continue;
        }

        // 2. Memory accesses: check BOTH base and index for AllocResult/AllocPtr, handle stack spills
        //    with exact byte-range overlap invalidation, and reject pointer escapes!
        let loadedSpillVal: AbsRegVal | undefined = undefined;
        let isLoadFromSpill = false;
        for (let m = 0; m < insn.memAccess.length; m++) {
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

          const isKnownStackSlot =
            baseNorm !== null &&
            isFrameReg(arch, baseNorm) &&
            acc.index === null &&
            !acc.ripRelative;
          const slotKey = isKnownStackSlot ? baseNorm + ":" + String(acc.disp) : null;

          if (
            acc.kind === "read" &&
            slotKey !== null &&
            (insn.opName === "mov" || insn.opName === "ldr") &&
            insn.opWidth === 64
          ) {
            const sv = state.spills.get(slotKey);
            if (sv !== undefined) {
              loadedSpillVal = sv.val;
              isLoadFromSpill = true;
            }
          }

          if (acc.kind === "write" || acc.kind === "readwrite") {
            const srcNorm = insn.srcReg !== null ? normReg(arch, insn.srcReg) : null;
            const srcVal = srcNorm !== null ? state.regs.get(srcNorm) : undefined;
            const storesAlloc =
              srcVal !== undefined && (srcVal.kind === "alloc_ptr" || srcVal.kind === "alloc_result");

            if (isKnownStackSlot && baseNorm !== null && slotKey !== null) {
              invalidateOverlappingSpills(state.spills, baseNorm, acc.disp, acc.width);
              if (storesAlloc && insn.opWidth === 64 && acc.width === 8 && (insn.opName === "mov" || insn.opName === "str")) {
                state.spills.set(slotKey, { frameReg: baseNorm, disp: acc.disp, val: srcVal });
              }
            } else {
              if (storesAlloc) {
                return {
                  ok: false,
                  code: "alloc-pointer-escape",
                  message: "storing tracked allocation pointer to non-stack memory escapes liveness tracking",
                  offset: absOff,
                  bytesHex: insn.bytesHex,
                };
              }
              // Possibly-aliasing non-frame store conservatively invalidates all tracked stack spills.
              state.spills.clear();
            }
          }
        }

        // 3. Conditional & unconditional branches (with 64-bit flag-provenance return refinement)
        if (insn.branchKind === "jmp" && insn.branchTarget !== null) {
          const tgtIdx = offsetToIdx.get(insn.branchTarget)!;
          propagateTo(tgtIdx, state);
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
                refineAllocReturnOnEdge(fallState, testedReg);
              } else {
                refineAllocReturnOnEdge(takenState, testedReg);
              }
            }
          } else if (state.flagProd !== null) {
            const fp = state.flagProd;
            if (fp.kind === "cmp_err") {
              // Unsigned comparisons ONLY against -4095 (0xfffffffffffff001): `jae` = error, `jb` = ok.
              if (cond === "ae" || cond === "nb" || cond === "nc" || cond === "hs" || cond === "cs" || cond === "hi") {
                refineAllocReturnOnEdge(fallState, fp.reg);
              } else if (cond === "b" || cond === "nae" || cond === "c" || cond === "lo" || cond === "cc" || cond === "ls") {
                refineAllocReturnOnEdge(takenState, fp.reg);
              }
            } else if (fp.kind === "test_self") {
              // 64-bit sign check (`test r64, r64` or `cmp r64, 0`): bit 63 set = error (`js`/`jl`).
              if (cond === "s" || cond === "l" || cond === "lt") {
                refineAllocReturnOnEdge(fallState, fp.reg);
              } else if (cond === "ns" || cond === "ge") {
                refineAllocReturnOnEdge(takenState, fp.reg);
              }
            }
          }

          propagateTo(tgtIdx, takenState);
          if (i + 1 < item.insns.length) propagateTo(i + 1, fallState);
          break;
        }
        if (insn.branchKind === "ret" || insn.terminates) {
          // Refuse returning a live or unchecked allocation pointer directly to an unverified caller.
          if (insn.branchKind === "ret") {
            const rv = state.regs.get(retReg);
            if (rv !== undefined && (rv.kind === "alloc_ptr" || rv.kind === "alloc_result")) {
              return {
                ok: false,
                code: "alloc-pointer-escape",
                message: "returning tracked allocation pointer from span escapes liveness tracking",
                offset: absOff,
                bytesHex: insn.bytesHex,
              };
            }
          }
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

        // 5. Register transfer semantics (const loads, moves, spill reloads, pointer arithmetic)
        const dstNorm = insn.dstReg !== null ? normReg(arch, insn.dstReg) : null;
        if (
          insn.stackDelta !== 0 ||
          (dstNorm !== null && isFrameReg(arch, dstNorm) && insn.writesRegs.length > 0)
        ) {
          // Any stack pointer or frame pointer change invalidates frame-relative spills.
          state.spills.clear();
        }

        if (isLoadFromSpill && dstNorm !== null && loadedSpillVal !== undefined) {
          state.regs.set(dstNorm, loadedSpillVal);
          continue;
        }

        // Self-zeroing: xor reg, reg / sub reg, reg
        if (
          (insn.opName === "xor" || insn.opName === "sub") &&
          dstNorm !== null &&
          insn.srcReg !== null &&
          normReg(arch, insn.srcReg) === dstNorm &&
          insn.memAccess.length === 0 &&
          (insn.opWidth === 32 || insn.opWidth === 64)
        ) {
          state.regs.set(dstNorm, { kind: "const", value: 0 });
          continue;
        }

        // Constant loads: mov / movz / movn
        if (
          (insn.opName === "mov" || insn.opName === "movz" || insn.opName === "movn") &&
          dstNorm !== null &&
          insn.memAccess.length === 0 &&
          insn.srcReg === null &&
          (insn.immediate !== null || insn.immediateU32 !== null) &&
          (insn.opWidth === 32 || insn.opWidth === 64)
        ) {
          const rawImm = insn.immediate !== null ? insn.immediate : (insn.immediateU32 as number);
          const val = insn.opName === "movn" ? ~rawImm : rawImm;
          state.regs.set(dstNorm, { kind: "const", value: val });
          continue;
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

        if (insn.opName === "lea" && dstNorm !== null && insn.memAccess.length === 1) {
          const ma = insn.memAccess[0]!;
          if (ma.base !== null && ma.index === null && !ma.ripRelative) {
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
        // allocation marks its written destination(s) ambiguous rather than erasing to Top!
        const taintedSrc = insnReadsTrackedAlloc(arch, insn, state);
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
    }
  }

  return {
    ok: true,
    trackedSites,
    checkedAccesses,
    provedNoMunmapCallees: provedNoMunmapNames,
  };
}
