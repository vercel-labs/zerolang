/**
 * Opt-in scoped mapping-liveness verifier for single-threaded native ELF64 images using
 * audited `catalog/sys/mmap`, `catalog/sys/mmap_guarded`, and `catalog/sys/munmap` primitives.
 *
 * Enforces fail-closed invariants:
 * - Exact permission bits (`canRead = (prot & 1) !== 0`, `canWrite = (prot & 2) !== 0`);
 *   never infers RW from `prot <= 3` (`PROT_NONE` and `PROT_READ`-only writes fail closed).
 * - Private anonymous mappings only (`addr == 0`, `flags == MAP_PRIVATE | MAP_ANONYMOUS`,
 *   `fd == -1`, `offset == 0`, exact page-aligned positive constant `length`).
 * - Flag-provenance return check: `AllocResult` refines to a live `AllocPtr` only along a
 *   dominating branch whose condition flags come directly from testing/comparing the return
 *   register (`cmp reg, -4095` / `test reg, reg` / `cmp reg, 0` / AArch64 `tbz`/`tbnz`/`cmn`).
 * - Both reads and writes checked against `[0, exactLen)` with exact permissions and
 *   unambiguous base identity.
 * - Derived transitive `no_munmap`: never trusts contract annotations; proves `no_munmap`
 *   across the closed direct call graph and invalidates all live allocations across any
 *   callee not statically proved `no_munmap`.
 * - Conservative CFG joins (`liveA ∩ liveB`), stack-spill invalidation on possibly-aliasing
 *   stores, escape refusal, and global refusal of raw unverified memory syscalls, signals,
 *   threads, and indirect control flow.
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

type FlagProducer = {
  readonly kind: "cmp_err" | "test_self";
  readonly reg: string;
};

type BlockState = {
  readonly regs: Map<string, AbsRegVal>;
  readonly spills: Map<string, AbsRegVal>;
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

function inferRole(span: AllocLivenessSpan): AllocSpanRole {
  if (span.role !== undefined) return span.role;
  if (span.kind !== "catalog") return "none";
  const id = span.span_id.toLowerCase();
  if (id.indexOf("munmap") >= 0) return "munmap";
  if (id.indexOf("mmap") >= 0) return "mmap";
  return "none";
}

function cloneState(s: BlockState): BlockState {
  const regs = new Map<string, AbsRegVal>();
  for (const [k, v] of s.regs.entries()) regs.set(k, v);
  const spills = new Map<string, AbsRegVal>();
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

function joinVal(a: AbsRegVal | undefined, b: AbsRegVal | undefined): AbsRegVal | undefined {
  if (a === undefined || b === undefined) return undefined;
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
    return undefined;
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

/** Conservative CFG join: intersects `live` sets, joins registers/spills, clears `flagProd`. */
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

  const regs = new Map<string, AbsRegVal>();
  for (const [k, pv] of prev.regs.entries()) {
    const jv = joinVal(pv, incoming.regs.get(k));
    if (jv !== undefined) {
      regs.set(k, jv);
      if (!sameVal(pv, jv)) changed = true;
    } else {
      changed = true;
    }
  }

  const spills = new Map<string, AbsRegVal>();
  for (const [k, pv] of prev.spills.entries()) {
    const jv = joinVal(pv, incoming.spills.get(k));
    if (jv !== undefined) {
      spills.set(k, jv);
      if (!sameVal(pv, jv)) changed = true;
    } else {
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

function clobberCallerSaved(arch: ArchDescriptor, state: BlockState): void {
  const clobbers =
    arch.id === "linux-aarch64"
      ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30"]
      : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
  for (let i = 0; i < clobbers.length; i++) {
    state.regs.delete(clobbers[i] as string);
  }
  state.flagProd = null;
}

/**
 * Verifies scoped `mmap`/`munmap` liveness, exact permissions, flag-provenance return
 * refinement, bounds, unambiguous base, and derived transitive `no_munmap` across all
 * authored executable spans of a single-threaded ELF64 image.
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
    const role = inferRole(span);
    if (role === "mmap" || role === "munmap") hasCatalogAllocSpan = true;
    const item: DecodedSpanItem = { span, role, insns: dec.insns };
    decodedSpans.push(item);
    roleByVaddr.set(span.vaddr, role);
    spanByVaddr.set(span.vaddr, item);
  }

  // Check if any authored span calls an audited mmap/munmap catalog span.
  let anyAllocCall = false;
  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    if (item.span.kind !== "authored") continue;
    for (let k = 0; k < item.insns.length; k++) {
      const insn = item.insns[k]!;
      if (insn.branchKind === "call" && insn.branchTarget !== null) {
        const targetRole = roleByVaddr.get(item.span.vaddr + insn.branchTarget);
        if (targetRole === "mmap" || targetRole === "munmap") {
          anyAllocCall = true;
          break;
        }
      }
    }
    if (anyAllocCall) break;
  }

  // If the image has no audited mmap/munmap spans or calls, check whether any raw syscall
  // violates transition rules only when catalog alloc spans are present.
  if (!hasCatalogAllocSpan && !anyAllocCall) {
    return {
      ok: true,
      trackedSites: 0,
      checkedAccesses: 0,
      provedNoMunmapCallees: [],
    };
  }

  // Global fail-closed checks: refuse threads, async signals, mprotect/mremap/brk/madvise,
  // and raw unverified mmap/munmap syscalls when allocation liveness is active.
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

  // Global check: no indirect jumps or calls in any authored span.
  for (let i = 0; i < decodedSpans.length; i++) {
    const item = decodedSpans[i]!;
    if (item.span.kind !== "authored") continue;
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
    }
  }

  const noMunmapSet = deriveTransitiveNoMunmap(decodedSpans);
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
        if (tgtIdx !== undefined) leaders.add(tgtIdx);
        if (i + 1 < item.insns.length) leaders.add(i + 1);
      } else if (insn.branchKind === "ret" || insn.terminates) {
        if (i + 1 < item.insns.length) leaders.add(i + 1);
      }
    }

    const blockIn = new Map<number, BlockState>();
    const entryState: BlockState = {
      regs: new Map<string, AbsRegVal>(),
      spills: new Map<string, AbsRegVal>(),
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
            const perms: AllocPerm = {
              canRead: (protVal.value & 1) !== 0,
              canWrite: (protVal.value & 2) !== 0,
            };
            clobberCallerSaved(arch, state);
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
            clobberCallerSaved(arch, state);
            continue;
          }

          // General direct callee: only preserve live allocations when `no_munmap` is statically derived!
          if (!noMunmapSet.has(targetVa)) {
            state.live.clear();
          }
          clobberCallerSaved(arch, state);
          continue;
        }

        // 2. Memory accesses: check reads & writes on AllocResult/AllocPtr, handle stack spills,
        //    invalidate spills on possibly-aliasing writes, and reject pointer escapes!
        let loadedSpillVal: AbsRegVal | undefined = undefined;
        let isLoadFromSpill = false;
        for (let m = 0; m < insn.memAccess.length; m++) {
          const acc = insn.memAccess[m]!;
          const baseNorm = acc.base !== null ? normReg(arch, acc.base) : null;
          const baseVal = baseNorm !== null ? state.regs.get(baseNorm) : undefined;

          if (baseVal !== undefined && baseVal.kind === "alloc_result") {
            return {
              ok: false,
              code: "alloc-unchecked-return",
              message: "memory access through unchecked mmap return register " + (baseNorm ?? ""),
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
            if (accessLo < 0 || accessHi > baseVal.exactLen) {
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

          if (acc.kind === "read" && slotKey !== null && insn.opName === "mov" || (acc.kind === "read" && slotKey !== null && insn.opName === "ldr")) {
            if (insn.opWidth === 64) {
              const sv = state.spills.get(slotKey);
              if (sv !== undefined) {
                loadedSpillVal = sv;
                isLoadFromSpill = true;
              }
            }
          }

          if (acc.kind === "write" || acc.kind === "readwrite") {
            const srcNorm = insn.srcReg !== null ? normReg(arch, insn.srcReg) : null;
            const srcVal = srcNorm !== null ? state.regs.get(srcNorm) : undefined;
            const storesAlloc =
              srcVal !== undefined && (srcVal.kind === "alloc_ptr" || srcVal.kind === "alloc_result");

            if (slotKey !== null) {
              if (storesAlloc && insn.opWidth === 64 && (insn.opName === "mov" || insn.opName === "str")) {
                state.spills.set(slotKey, srcVal);
              } else {
                state.spills.delete(slotKey);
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

        // 3. Conditional & unconditional branches (with flag-provenance return refinement)
        if (insn.branchKind === "jmp" && insn.branchTarget !== null) {
          const tgtIdx = offsetToIdx.get(insn.branchTarget);
          if (tgtIdx !== undefined) propagateTo(tgtIdx, state);
          break;
        }
        if (insn.branchKind === "jcc" && insn.branchTarget !== null) {
          const tgtIdx = offsetToIdx.get(insn.branchTarget);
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
              if (cond === "ae" || cond === "nb" || cond === "nc" || cond === "hs" || cond === "cs" || cond === "hi") {
                refineAllocReturnOnEdge(fallState, fp.reg);
              } else if (cond === "b" || cond === "nae" || cond === "c" || cond === "lo" || cond === "cc" || cond === "ls") {
                refineAllocReturnOnEdge(takenState, fp.reg);
              }
            } else if (fp.kind === "test_self") {
              if (cond === "s" || cond === "l" || cond === "lt") {
                refineAllocReturnOnEdge(fallState, fp.reg);
              } else if (cond === "ns" || cond === "ge") {
                refineAllocReturnOnEdge(takenState, fp.reg);
              }
            }
          }

          if (tgtIdx !== undefined) propagateTo(tgtIdx, takenState);
          if (i + 1 < item.insns.length) propagateTo(i + 1, fallState);
          break;
        }
        if (insn.branchKind === "ret" || insn.terminates) {
          break;
        }

        // 4. Flag producer tracking (for cmp / test / cmn)
        if (insn.opName === "cmp" || insn.opName === "cmn") {
          const lhsReg = insn.dstReg !== null ? normReg(arch, insn.dstReg) : (insn.srcReg !== null ? normReg(arch, insn.srcReg) : null);
          const imm = insn.immediate !== null ? insn.immediate : insn.immediateU32;
          if (lhsReg !== null && imm !== null) {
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
          if (r1 !== null && r2 !== null && r1 === r2) {
            state.flagProd = { kind: "test_self", reg: r1 };
          } else {
            state.flagProd = null;
          }
          continue;
        }

        // Any other flag-modifying instruction invalidates `flagProd` immediately!
        if (insn.flagEffect !== "none") {
          state.flagProd = null;
        }

        // 5. Register transfer semantics (const loads, moves, spill reloads, pointer arithmetic)
        const dstNorm = insn.dstReg !== null ? normReg(arch, insn.dstReg) : null;
        if (dstNorm !== null && isFrameReg(arch, dstNorm) && insn.writesRegs.length > 0) {
          // Stack pointer or frame pointer change invalidates frame-relative spills.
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

        // Pointer + immediate offset: add dst, base, imm / add dst, imm / lea dst, [base + disp]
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
            state.regs.set(dstNorm, {
              kind: "alloc_ptr",
              siteId: bv.siteId,
              offLo: bv.offLo + delta,
              offHi: bv.offHi + delta,
              exactLen: bv.exactLen,
              perms: bv.perms,
              ambiguous: bv.ambiguous,
            });
            continue;
          }
          if (bv !== undefined && bv.kind === "const") {
            state.regs.set(dstNorm, { kind: "const", value: bv.value + delta });
            continue;
          }
        }

        if (insn.opName === "lea" && dstNorm !== null && insn.memAccess.length === 1) {
          const ma = insn.memAccess[0]!;
          if (ma.base !== null && ma.index === null && !ma.ripRelative) {
            const bv = state.regs.get(normReg(arch, ma.base));
            if (bv !== undefined && bv.kind === "alloc_ptr") {
              state.regs.set(dstNorm, {
                kind: "alloc_ptr",
                siteId: bv.siteId,
                offLo: bv.offLo + ma.disp,
                offHi: bv.offHi + ma.disp,
                exactLen: bv.exactLen,
                perms: bv.perms,
                ambiguous: bv.ambiguous,
              });
              continue;
            }
          }
        }

        // Default conservative clobber for all written registers
        if (dstNorm !== null) state.regs.delete(dstNorm);
        for (let w = 0; w < insn.writesRegs.length; w++) {
          state.regs.delete(normReg(arch, insn.writesRegs[w] as string));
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
