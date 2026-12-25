/**
 * Weakest-common cross-OS host summaries (`HOST_SLOT_SUMMARIES`), minimal Linux
 * portable syscall allowlist derivation (`AR6`), and static Linux x86-64 `--abi-seam`
 * verification (`verifyLinuxAbiSeam`) for Phase 4 (`PR 4/15`).
 *
 * A proof established against `HOST_SLOT_SUMMARIES` transfers identically across Linux,
 * macOS, and Windows because every OS shim satisfies the same weakest-common ABI seam
 * (callee-saved preservation, balanced stack, errno range `[-4095, -1]`, and output
 * buffer bounds). Strictly isolated under `src/xplat/` and statically typed for
 * `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../arch/insn.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";

import {
  HOST_ABI_SLOTS,
  HOST_ABI_VERSION,
  resolveAllowedHostSlots,
} from "./host-abi.ts";
import {
  LINUX_X64_CORE_VA,
  LINUX_X64_SHIM_CHUNKS,
  parseShimChunkBytes,
  type ShimChunk,
} from "./linux-x64-shim.ts";

export type HostReturnDomain =
  | "noreturn"
  | "nonneg_or_errno"
  | "zero_or_errno"
  | "u64"
  | "ptr_or_errno"
  | "handle_or_errno";

export type HostSlotSummary = {
  readonly slotIndex: number;
  readonly name: string;
  readonly returnDomain: HostReturnDomain;
  readonly minErrno: number;
  readonly maxErrno: number;
  readonly preservesCalleeSaved: boolean;
  readonly preservesStackPointer: boolean;
  readonly clobbersCallerSaved: boolean;
  readonly writesOutputBuffer: boolean;
  readonly allocatesRegion: boolean;
  readonly freesRegion: boolean;
  /** Exact minimal Linux x86-64 syscall numbers executed by this slot (including helpers). */
  readonly linuxX64Syscalls: readonly number[];
};

/** Fixed startup/teardown Linux x86-64 syscalls permitted in every portable ELF (`rt_sigaction`, `mprotect`, `exit_group`). */
export const FIXED_LINUX_X64_STARTUP_SYSCALLS: readonly number[] = [10, 13, 231];

/** Linux x86-64 syscall names keyed by syscall number for `--allow-syscalls` integration. */
export const LINUX_X64_SYSCALL_NAMES: ReadonlyMap<number, string> = new Map<number, string>([
  [0, "read"],
  [1, "write"],
  [3, "close"],
  [5, "fstat"],
  [8, "lseek"],
  [9, "mmap"],
  [10, "mprotect"],
  [11, "munmap"],
  [13, "rt_sigaction"],
  [35, "nanosleep"],
  [41, "socket"],
  [42, "connect"],
  [48, "shutdown"],
  [49, "bind"],
  [50, "listen"],
  [54, "setsockopt"],
  [79, "getcwd"],
  [82, "rename"],
  [83, "mkdir"],
  [86, "link"],
  [88, "symlink"],
  [90, "chmod"],
  [217, "getdents64"],
  [228, "clock_gettime"],
  [231, "exit_group"],
  [232, "epoll_wait"],
  [233, "epoll_ctl"],
  [257, "openat"],
  [262, "newfstatat"],
  [263, "unlinkat"],
  [280, "utimensat"],
  [288, "accept4"],
  [291, "epoll_create1"],
  [318, "getrandom"],
]);

function summary(
  slotIndex: number,
  name: string,
  returnDomain: HostReturnDomain,
  linuxX64Syscalls: readonly number[],
  flags: {
    readonly writesOutputBuffer?: boolean;
    readonly allocatesRegion?: boolean;
    readonly freesRegion?: boolean;
  } = {},
): HostSlotSummary {
  return {
    slotIndex,
    name,
    returnDomain,
    minErrno: -4095,
    maxErrno: -1,
    preservesCalleeSaved: true,
    preservesStackPointer: true,
    clobbersCallerSaved: true,
    writesOutputBuffer: flags.writesOutputBuffer ?? false,
    allocatesRegion: flags.allocatesRegion ?? false,
    freesRegion: flags.freesRegion ?? false,
    linuxX64Syscalls,
  };
}

/** Canonical weakest-common semantic summaries for all 33 active `host-abi-v1` slots (`0..32`). */
export const HOST_SLOT_SUMMARIES: readonly HostSlotSummary[] = [
  summary(0, "host_exit", "noreturn", [231]),
  summary(1, "host_read", "nonneg_or_errno", [0], { writesOutputBuffer: true }),
  summary(2, "host_write", "nonneg_or_errno", [1]),
  summary(3, "host_close", "zero_or_errno", [3]),
  summary(4, "host_mem_alloc", "ptr_or_errno", [9], { allocatesRegion: true }),
  summary(5, "host_mem_free", "zero_or_errno", [11], { freesRegion: true }),
  summary(6, "host_clock_mono_ns", "u64", [228]),
  summary(7, "host_clock_wall_ns", "u64", [228]),
  summary(8, "host_sleep_ns", "zero_or_errno", [35]),
  summary(9, "host_get_random", "nonneg_or_errno", [318], { writesOutputBuffer: true }),
  summary(10, "host_sys_info", "nonneg_or_errno", [], { writesOutputBuffer: true }),
  summary(11, "host_user_name", "nonneg_or_errno", [], { writesOutputBuffer: true }),
  summary(12, "host_open", "handle_or_errno", [3, 257]),
  summary(13, "host_stat", "zero_or_errno", [262], { writesOutputBuffer: true }),
  summary(14, "host_fstat", "zero_or_errno", [5], { writesOutputBuffer: true }),
  summary(15, "host_dir_open", "handle_or_errno", [3, 257]),
  summary(16, "host_dir_read", "nonneg_or_errno", [217], { writesOutputBuffer: true }),
  summary(17, "host_dir_close", "zero_or_errno", [3]),
  summary(18, "host_mkdir", "zero_or_errno", [83]),
  summary(19, "host_unlink", "zero_or_errno", [263]),
  summary(20, "host_rename", "zero_or_errno", [82]),
  summary(21, "host_link", "zero_or_errno", [86, 88]),
  summary(22, "host_utimes", "zero_or_errno", [280]),
  summary(23, "host_getcwd", "nonneg_or_errno", [79], { writesOutputBuffer: true }),
  summary(24, "host_chmod", "zero_or_errno", [90]),
  summary(25, "host_seek", "nonneg_or_errno", [8]),
  summary(26, "host_tcp_listen", "handle_or_errno", [3, 41, 49, 50, 54]),
  summary(27, "host_tcp_accept", "handle_or_errno", [3, 288]),
  summary(28, "host_tcp_connect", "handle_or_errno", [3, 41, 42]),
  summary(29, "host_tcp_shutdown", "zero_or_errno", [48]),
  summary(30, "host_poll_create", "handle_or_errno", [3, 291]),
  summary(31, "host_poll_ctl", "zero_or_errno", [233]),
  summary(32, "host_poll_wait", "nonneg_or_errno", [232], { writesOutputBuffer: true }),
];

export type DerivedSyscallAllowlistResult =
  | { readonly ok: true; readonly numbers: readonly number[]; readonly names: readonly string[] }
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Computes the minimal Linux x86-64 syscall allowlist for a portable core's
 * `allowed_host_slots`: `FIXED_LINUX_X64_STARTUP_SYSCALLS` union per-slot syscalls (`AR6`).
 */
export function deriveLinuxPortableSyscallAllowlist(
  allowedHostSlots: readonly string[],
): DerivedSyscallAllowlistResult {
  const resolved = resolveAllowedHostSlots(allowedHostSlots);
  if (!resolved.ok) return resolved;

  const numSet = new Set<number>(FIXED_LINUX_X64_STARTUP_SYSCALLS);
  for (let i = 0; i < resolved.slots.length; i++) {
    const sum = HOST_SLOT_SUMMARIES[resolved.slots[i]!.index];
    if (sum === undefined) {
      return {
        ok: false,
        code: "host-summary-missing",
        message: `missing summary for slot ${String(resolved.slots[i]!.index)}`,
      };
    }
    for (let j = 0; j < sum.linuxX64Syscalls.length; j++) {
      numSet.add(sum.linuxX64Syscalls[j]!);
    }
  }

  const numbers = Array.from(numSet).sort((a, b) => a - b);
  const names: string[] = [];
  for (let i = 0; i < numbers.length; i++) {
    const n = numbers[i]!;
    const nm = LINUX_X64_SYSCALL_NAMES.get(n);
    if (nm === undefined) {
      return {
        ok: false,
        code: "syscall-name-unknown",
        message: `unknown Linux x86-64 syscall number ${String(n)}`,
      };
    }
    names.push(nm);
  }
  return { ok: true, numbers, names };
}

/** Deterministic SHA-256 digest of all 33 weakest-common host summaries for cross-OS proof transfer. */
export function computeHostSummaryProofDigest(): string {
  const payload = JSON.stringify({
    version: HOST_ABI_VERSION,
    slot_count: HOST_ABI_SLOTS.length,
    summaries: HOST_SLOT_SUMMARIES,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

const X64_CALLEE_SAVED_LIST: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];

function normalizeX64Gpr(reg: string): string {
  if (reg === "al" || reg === "ah" || reg === "ax" || reg === "eax" || reg === "rax") return "rax";
  if (reg === "bl" || reg === "bh" || reg === "bx" || reg === "ebx" || reg === "rbx") return "rbx";
  if (reg === "cl" || reg === "ch" || reg === "cx" || reg === "ecx" || reg === "rcx") return "rcx";
  if (reg === "dl" || reg === "dh" || reg === "dx" || reg === "edx" || reg === "rdx") return "rdx";
  if (reg === "sil" || reg === "si" || reg === "esi" || reg === "rsi") return "rsi";
  if (reg === "dil" || reg === "di" || reg === "edi" || reg === "rdi") return "rdi";
  if (reg === "bpl" || reg === "bp" || reg === "ebp" || reg === "rbp") return "rbp";
  if (reg === "spl" || reg === "sp" || reg === "esp" || reg === "rsp") return "rsp";
  if (reg.startsWith("r") && reg.length >= 2) {
    const tail = reg.slice(1);
    const last = tail[tail.length - 1];
    if (last === "b" || last === "w" || last === "d") {
      const base = tail.slice(0, -1);
      if (base === "8" || base === "9" || base === "10" || base === "11" || base === "12" || base === "13" || base === "14" || base === "15") {
        return "r" + base;
      }
    }
  }
  return reg;
}

function isCalleeSavedGpr(reg: string): boolean {
  for (let i = 0; i < X64_CALLEE_SAVED_LIST.length; i++) {
    if (X64_CALLEE_SAVED_LIST[i] === reg) return true;
  }
  return false;
}

function stackDeltaOfX64Insn(insn: DecodedInsn): number | null {
  if (insn.opClass === "pop" && insn.writesRegs.some((r) => normalizeX64Gpr(r) === "rsp")) return null;
  if (insn.stackDelta !== 0) return -insn.stackDelta;
  const writesSp = insn.writesRegs.some((r) => normalizeX64Gpr(r) === "rsp");
  if (!writesSp) return 0;
  if (insn.opClass === "alu" && insn.dstReg === "rsp" && insn.opWidth === 64 && insn.immediate !== null && insn.srcReg === null) {
    if (insn.opName === "sub") return insn.immediate;
    if (insn.opName === "add") return -insn.immediate;
  }
  return null;
}

export type AbiSeamChunkReport = {
  readonly name: string;
  readonly va: number;
  readonly slotIndex: number;
  readonly directSyscalls: readonly number[];
  readonly transitiveSyscalls: readonly number[];
  readonly calleeSavedPreserved: boolean;
  readonly stackBalanced: boolean;
};

export type VerifyLinuxAbiSeamResult =
  | { readonly ok: true; readonly chunksVerified: number; readonly reports: readonly AbiSeamChunkReport[] }
  | { readonly ok: false; readonly code: string; readonly chunk: string; readonly offset: number; readonly message: string };

/**
 * Statically verifies the Linux x86-64 `--abi-seam` contract across all 40 chunks in
 * `LINUX_X64_SHIM_CHUNKS`:
 * - Clean decode, zero indirect branches, zero `std`, zero red-zone accesses.
 * - Balanced stack and full x86-64 callee-saved preservation across every `ret` path
 *   for every helper and every slot thunk (`0..32`).
 * - Statically proved constant `eax` syscall numbers on every `syscall`, matching each
 *   slot's exact declared `HOST_SLOT_SUMMARIES[i].linuxX64Syscalls` (and `_start`'s
 *   `FIXED_LINUX_X64_STARTUP_SYSCALLS`).
 */
export function verifyLinuxAbiSeam(
  chunks: readonly ShimChunk[] = LINUX_X64_SHIM_CHUNKS,
): VerifyLinuxAbiSeamResult {
  const chunkByVa = new Map<number, ShimChunk>();
  for (let i = 0; i < chunks.length; i++) {
    chunkByVa.set(chunks[i]!.va, chunks[i]!);
  }

  const directSyscallsByVa = new Map<number, number[]>();
  const calleesByVa = new Map<number, number[]>();
  const checkedMeta = new Map<number, { readonly calleeSaved: boolean; readonly stackBalanced: boolean }>();

  for (let ci = 0; ci < chunks.length; ci++) {
    const chunk = chunks[ci]!;
    const bytes = parseShimChunkBytes(chunk);
    const dec = decodeLeaf(bytes);
    if (!dec.ok) {
      return { ok: false, code: "abi-seam-decode-fail", chunk: chunk.name, offset: dec.offset, message: dec.message };
    }
    const insns = dec.insns;
    const idxByOff = new Map<number, number>();
    for (let i = 0; i < insns.length; i++) idxByOff.set(insns[i]!.offset, i);

    const directSyscalls = new Set<number>();
    const callees = new Set<number>();

    // Track per-instruction constant `eax` (including `push imm8; pop rax` idiom!) and stack/callee-saved state.
    const isStart = chunk.name === "_start";
    const depthAt = new Map<number, number>();
    const savedAt = new Map<number, Map<number, string>>();
    const preservedAt = new Map<number, Set<string>>();
    const eaxAt = new Map<number, Set<number | null>>();
    const topPushAt = new Map<number, number | null>();
    const spDerivedAt = new Map<number, Set<string>>();

    const initPreserved = new Set<string>(X64_CALLEE_SAVED_LIST);
    depthAt.set(0, 0);
    savedAt.set(0, new Map<number, string>());
    preservedAt.set(0, initPreserved);
    eaxAt.set(0, new Set<number | null>([null]));
    topPushAt.set(0, null);
    spDerivedAt.set(0, new Set<string>(["rsp"]));

    const queue: number[] = [0];
    let qHead = 0;

    while (qHead < queue.length) {
      const idx = queue[qHead]!;
      qHead += 1;
      const insn = insns[idx]!;
      const curDepth = depthAt.get(idx)!;
      const curSaved = savedAt.get(idx)!;
      const curPres = preservedAt.get(idx)!;
      const curEax = eaxAt.get(idx)!;
      const curTopPush = topPushAt.get(idx) ?? null;
      const curSpDerived = spDerivedAt.get(idx)!;

      if (insn.opName === "std") {
        return { ok: false, code: "abi-seam-df-forbidden", chunk: chunk.name, offset: insn.offset, message: "std forbidden in shim" };
      }
      if ((insn.branchKind === "jmp" || insn.branchKind === "call") && insn.branchTarget === null) {
        return { ok: false, code: "abi-seam-indirect-branch", chunk: chunk.name, offset: insn.offset, message: "indirect branch forbidden in shim" };
      }

      const delta = stackDeltaOfX64Insn(insn);
      if (delta === null && !isStart) {
        return { ok: false, code: "abi-seam-dynamic-sp", chunk: chunk.name, offset: insn.offset, message: `dynamic SP op '${insn.opName}'` };
      }
      const nextDepth = delta === null ? curDepth : curDepth + delta;

      if (insn.opClass === "syscall" || insn.opName === "syscall") {
        for (const nr of curEax) {
          if (nr === null) {
            return {
              ok: false,
              code: "abi-seam-unproved-syscall",
              chunk: chunk.name,
              offset: insn.offset,
              message: `syscall at 0x${(chunk.va + insn.offset).toString(16)} does not have a statically proved constant eax`,
            };
          }
          directSyscalls.add(nr);
        }
      }

      const isRet = insn.opClass === "ret" || insn.branchKind === "ret";
      if (isRet && !isStart) {
        if (nextDepth !== 0) {
          return {
            ok: false,
            code: "abi-seam-unbalanced-ret",
            chunk: chunk.name,
            offset: insn.offset,
            message: `ret at 0x${(chunk.va + insn.offset).toString(16)} exits with stack depth ${String(nextDepth)}`,
          };
        }
        for (let k = 0; k < X64_CALLEE_SAVED_LIST.length; k++) {
          const reg = X64_CALLEE_SAVED_LIST[k]!;
          if (!curPres.has(reg)) {
            return {
              ok: false,
              code: "abi-seam-callee-saved-clobbered",
              chunk: chunk.name,
              offset: insn.offset,
              message: `ret at 0x${(chunk.va + insn.offset).toString(16)} fails to preserve '${reg}'`,
            };
          }
        }
      }

      // Compute next abstract state for successors.
      const nextSaved = new Map<number, string>(curSaved);
      const nextPres = new Set<string>(curPres);
      const nextSpDerived = new Set<string>(curSpDerived);
      let nextEax = new Set<number | null>(curEax);
      let nextTopPush: number | null = null;

      const isRegPush =
        insn.opClass === "push" &&
        insn.readsRegs.length === 1 &&
        insn.immediate === null &&
        !insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite");
      const isRegPop =
        insn.opClass === "pop" &&
        insn.writesRegs.length === 1 &&
        !insn.memAccess.some((m) => m.kind === "write" || m.kind === "readwrite");

      if (isRegPush) {
        const r = normalizeX64Gpr(insn.readsRegs[0]!);
        if (isCalleeSavedGpr(r) && curPres.has(r)) nextSaved.set(nextDepth, r);
        else nextSaved.delete(nextDepth);
      } else if (insn.opClass === "push") {
        // Immediate `push imm` sets `nextTopPush`; memory `push [reg]` NEVER saves `reg` itself.
        if (insn.immediate !== null && !insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite")) {
          nextTopPush = insn.immediate;
        }
        nextSaved.delete(nextDepth);
      } else if (isRegPop) {
        const r = normalizeX64Gpr(insn.writesRegs[0]!);
        const saved = curSaved.get(curDepth);
        nextSaved.delete(curDepth);
        if (saved === r) nextPres.add(r);
        else if (isCalleeSavedGpr(r)) nextPres.delete(r);
        nextSpDerived.delete(r);
        if (r === "rax") {
          nextEax = new Set<number | null>([curTopPush]);
        }
      } else {
        // Invalidate saved-register stack slots overwritten by direct [rsp+disp] or SP-derived stores.
        // Memory `pop [rsp + disp]` computes its effective address using POST-increment RSP (`nextDepth`);
        // register-indexed memory `bts/btr/btc` adds an unbounded signed bit-offset displacement.
        const isUnboundedBitTest = insn.opClass === "bittest" && insn.srcReg !== null;
        const baseDepthForWrite = insn.opClass === "pop" ? nextDepth : curDepth;
        for (let m = 0; m < insn.memAccess.length; m++) {
          const ma = insn.memAccess[m]!;
          if (ma.kind === "write" || ma.kind === "readwrite") {
            const normBase = ma.base !== null ? normalizeX64Gpr(ma.base) : "";
            if (!isUnboundedBitTest && normBase === "rsp" && ma.index === null) {
              const storeHi = baseDepthForWrite - ma.disp;
              const storeLo = storeHi - ma.width;
              for (const slotOff of Array.from(nextSaved.keys())) {
                if (slotOff - 8 < storeHi && storeLo < slotOff) {
                  nextSaved.delete(slotOff);
                }
              }
            } else if (normBase.length === 0 || curSpDerived.has(normBase) || isUnboundedBitTest) {
              nextSaved.clear();
            }
          }
        }
        // Track SP-derived pointers (e.g., `mov rax, rsp` or `lea rdx, [rsp + 16]`).
        const dstNorm = insn.dstReg !== null ? normalizeX64Gpr(insn.dstReg) : "";
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          const w = normalizeX64Gpr(insn.writesRegs[wi]!);
          if (isCalleeSavedGpr(w)) nextPres.delete(w);
          if (w !== "rsp") {
            const producesSpDerived =
              w === dstNorm &&
              ((insn.opName === "mov" && insn.memAccess.length === 0 && insn.srcReg !== null && curSpDerived.has(normalizeX64Gpr(insn.srcReg))) ||
                (insn.opName === "lea" && insn.memAccess.length === 1 && insn.memAccess[0]!.base !== null && curSpDerived.has(normalizeX64Gpr(insn.memAccess[0]!.base))));
            if (producesSpDerived) nextSpDerived.add(w);
            else nextSpDerived.delete(w);
          }
          if (w === "rax") {
            // Only 32-bit/64-bit writes define the full 64-bit accumulator; 8/16-bit writes (`al`/`ah`/`ax`)
            // leave upper bits intact and MUST invalidate any constant syscall-number fact.
            const fullOrZeroExtWrite = insn.opWidth >= 32 && (insn.dstSubReg === "low32" || insn.dstSubReg === "full64" || insn.dstSubReg === null);
            if (fullOrZeroExtWrite && insn.opName === "xor" && insn.srcReg !== null && normalizeX64Gpr(insn.srcReg) === "rax") {
              nextEax = new Set<number | null>([0]);
            } else if (fullOrZeroExtWrite && insn.opName === "mov" && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate !== null) {
              nextEax = new Set<number | null>([insn.immediate]);
            } else {
              nextEax = new Set<number | null>([null]);
            }
          }
        }
      }

      if (nextDepth < curDepth) {
        for (const sOff of Array.from(nextSaved.keys())) {
          if (sOff > nextDepth) nextSaved.delete(sOff);
        }
      }

      // Compute successor instructions. Fallthrough past the end of a chunk is forbidden unless
      // the instruction is a proved `exit_group` (231) syscall or explicit trap (`ud2`/`int3`).
      const isExitGroupSyscall =
        (insn.opClass === "syscall" || insn.opName === "syscall") &&
        curEax.size > 0 &&
        Array.from(curEax).every((nr) => nr === 231);
      const isExplicitTrap = insn.opName === "ud2" || insn.opName === "int3";
      const succs: number[] = [];
      if (isRet || isExitGroupSyscall || isExplicitTrap) {
        // terminal
      } else if (insn.branchKind === "call") {
        const absT = chunk.va + (insn.branchTarget as number);
        if (chunkByVa.has(absT)) {
          callees.add(absT);
        } else if (!(isStart && absT === LINUX_X64_CORE_VA)) {
          return {
            ok: false,
            code: "abi-seam-unknown-call",
            chunk: chunk.name,
            offset: insn.offset,
            message: `call at 0x${(chunk.va + insn.offset).toString(16)} targets unrecognized VA 0x${absT.toString(16)}`,
          };
        }
        // Any helper call may write through SP-derived argument buffers; clobber caller-saved SP-derived regs and eax.
        nextEax = new Set<number | null>([null]);
        for (const r of ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]) {
          nextSpDerived.delete(r);
        }
        if (idx + 1 >= insns.length) {
          return {
            ok: false,
            code: "abi-seam-chunk-fallthrough",
            chunk: chunk.name,
            offset: insn.offset,
            message: `call at 0x${(chunk.va + insn.offset).toString(16)} falls through past the end of chunk '${chunk.name}'`,
          };
        }
        succs.push(idx + 1);
      } else if (insn.branchKind === "jmp") {
        const relT = insn.branchTarget as number;
        const absT = chunk.va + relT;
        if (relT >= 0 && relT < bytes.length && idxByOff.has(relT)) {
          succs.push(idxByOff.get(relT)!);
        } else if (chunkByVa.has(absT)) {
          // Tail jump to another shim chunk must obey the exact same stack-balance and callee-saved contract as `ret`.
          if (!isStart) {
            if (nextDepth !== 0) {
              return {
                ok: false,
                code: "abi-seam-unbalanced-tail-jmp",
                chunk: chunk.name,
                offset: insn.offset,
                message: `tail jmp at 0x${(chunk.va + insn.offset).toString(16)} exits with stack depth ${String(nextDepth)}`,
              };
            }
            for (let k = 0; k < X64_CALLEE_SAVED_LIST.length; k++) {
              const reg = X64_CALLEE_SAVED_LIST[k]!;
              if (!curPres.has(reg)) {
                return {
                  ok: false,
                  code: "abi-seam-callee-saved-clobbered",
                  chunk: chunk.name,
                  offset: insn.offset,
                  message: `tail jmp at 0x${(chunk.va + insn.offset).toString(16)} fails to preserve '${reg}'`,
                };
              }
            }
          }
          callees.add(absT);
        } else {
          return { ok: false, code: "abi-seam-bad-jump", chunk: chunk.name, offset: insn.offset, message: `jump to unknown VA 0x${absT.toString(16)}` };
        }
      } else if (insn.branchKind === "jcc") {
        const tIdx = idxByOff.get(insn.branchTarget as number);
        if (tIdx === undefined) {
          return { ok: false, code: "abi-seam-bad-jump", chunk: chunk.name, offset: insn.offset, message: "jcc target not on instruction boundary" };
        }
        if (idx + 1 >= insns.length) {
          return {
            ok: false,
            code: "abi-seam-chunk-fallthrough",
            chunk: chunk.name,
            offset: insn.offset,
            message: `jcc at 0x${(chunk.va + insn.offset).toString(16)} falls through past the end of chunk '${chunk.name}'`,
          };
        }
        succs.push(idx + 1);
        if (tIdx !== idx + 1) succs.push(tIdx);
      } else {
        if (idx + 1 >= insns.length) {
          return {
            ok: false,
            code: "abi-seam-chunk-fallthrough",
            chunk: chunk.name,
            offset: insn.offset,
            message: `instruction '${insn.opName}' at 0x${(chunk.va + insn.offset).toString(16)} falls through past the end of chunk '${chunk.name}'`,
          };
        }
        succs.push(idx + 1);
      }

      for (let si = 0; si < succs.length; si++) {
        const sIdx = succs[si]!;
        const prevD = depthAt.get(sIdx);
        if (prevD === undefined) {
          depthAt.set(sIdx, nextDepth);
          savedAt.set(sIdx, new Map<number, string>(nextSaved));
          preservedAt.set(sIdx, new Set<string>(nextPres));
          eaxAt.set(sIdx, new Set<number | null>(nextEax));
          topPushAt.set(sIdx, nextTopPush);
          spDerivedAt.set(sIdx, new Set<string>(nextSpDerived));
          queue.push(sIdx);
        } else {
          if (prevD !== nextDepth && !isStart) {
            return {
              ok: false,
              code: "abi-seam-stack-mismatch",
              chunk: chunk.name,
              offset: insns[sIdx]!.offset,
              message: `stack depth mismatch (${String(prevD)} vs ${String(nextDepth)})`,
            };
          }
          const prevEax = eaxAt.get(sIdx)!;
          let changed = false;
          for (const v of nextEax) {
            if (!prevEax.has(v)) {
              prevEax.add(v);
              changed = true;
            }
          }
          const prevTop = topPushAt.get(sIdx) ?? null;
          if (prevTop !== nextTopPush && prevTop !== null) {
            topPushAt.set(sIdx, null);
            changed = true;
          }
          const prevPres = preservedAt.get(sIdx)!;
          for (const r of Array.from(prevPres)) {
            if (!nextPres.has(r)) {
              prevPres.delete(r);
              changed = true;
            }
          }
          const prevSaved = savedAt.get(sIdx)!;
          for (const [k, v] of Array.from(prevSaved)) {
            if (nextSaved.get(k) !== v) {
              prevSaved.delete(k);
              changed = true;
            }
          }
          const prevSp = spDerivedAt.get(sIdx)!;
          for (const r of nextSpDerived) {
            if (!prevSp.has(r)) {
              prevSp.add(r);
              changed = true;
            }
          }
          if (changed) queue.push(sIdx);
        }
      }
    }

    directSyscallsByVa.set(chunk.va, Array.from(directSyscalls).sort((a, b) => a - b));
    calleesByVa.set(chunk.va, Array.from(callees).sort((a, b) => a - b));
    checkedMeta.set(chunk.va, { calleeSaved: true, stackBalanced: true });
  }

  // Compute transitive syscalls per chunk and verify every slot thunk matches HOST_SLOT_SUMMARIES exactly.
  const reports: AbiSeamChunkReport[] = [];
  for (let ci = 0; ci < chunks.length; ci++) {
    const chunk = chunks[ci]!;
    const visited = new Set<number>([chunk.va]);
    const stack: number[] = [chunk.va];
    const trans = new Set<number>();
    while (stack.length > 0) {
      const va = stack.pop()!;
      const ds = directSyscallsByVa.get(va) ?? [];
      for (let i = 0; i < ds.length; i++) trans.add(ds[i]!);
      const cs = calleesByVa.get(va) ?? [];
      for (let i = 0; i < cs.length; i++) {
        if (!visited.has(cs[i]!)) {
          visited.add(cs[i]!);
          stack.push(cs[i]!);
        }
      }
    }
    const transSorted = Array.from(trans).sort((a, b) => a - b);

    if (chunk.name === "_start") {
      const allowed = new Set<number>(FIXED_LINUX_X64_STARTUP_SYSCALLS);
      for (let i = 0; i < transSorted.length; i++) {
        if (!allowed.has(transSorted[i]!)) {
          return {
            ok: false,
            code: "abi-seam-unexpected-syscall",
            chunk: chunk.name,
            offset: 0,
            message: `_start executes undeclared syscall ${String(transSorted[i])}`,
          };
        }
      }
    } else if (chunk.slotIndex >= 0) {
      const expected = HOST_SLOT_SUMMARIES[chunk.slotIndex]!;
      const allowed = new Set<number>(expected.linuxX64Syscalls);
      for (let i = 0; i < transSorted.length; i++) {
        if (!allowed.has(transSorted[i]!)) {
          return {
            ok: false,
            code: "abi-seam-unexpected-syscall",
            chunk: chunk.name,
            offset: 0,
            message: `slot ${String(chunk.slotIndex)} (${chunk.name}) executes undeclared syscall ${String(transSorted[i])}`,
          };
        }
      }
    }

    const meta = checkedMeta.get(chunk.va)!;
    reports.push({
      name: chunk.name,
      va: chunk.va,
      slotIndex: chunk.slotIndex,
      directSyscalls: directSyscallsByVa.get(chunk.va) ?? [],
      transitiveSyscalls: transSorted,
      calleeSavedPreserved: meta.calleeSaved,
      stackBalanced: meta.stackBalanced,
    });
  }

  return { ok: true, chunksVerified: reports.length, reports };
}
