/**
 * Static Linux AArch64 (`linux-aarch64`) `--abi-seam` verifier and minimal Linux AArch64
 * syscall allowlist derivation (`AR6`).
 *
 * Mirrors `verifyDarwinAbiSeam` (AArch64 AAPCS64 flow verifier) and `verifyLinuxAbiSeam`
 * with all hardening invariants built in:
 *  - Every audited chunk decodes cleanly via `decodeArm64Leaf`, stays within
 *    `<= 128 B/thunk` and `<= 3,072 B` total, and lies inside `0x1000..0x1FFF`.
 *  - Exact AArch64 stack balance (`spDelta === 0`) and callee-saved preservation
 *    (`x19..x28`, `x29`, `x30`) at every `ret` AND every inter-chunk tail `b`.
 *  - Arbitrary stack stores and SP-derived pointer writes invalidate overlapping saved-register
 *    metadata fail-closed.
 *  - Every `svc #0` has a statically proved constant Linux AArch64 syscall number in `x8`
 *    (with control-flow join invalidation and partial-register invalidation).
 *  - Fallthrough past the end of a chunk and direct/indirect calls or jumps to unrecognized VAs
 *    fail closed.
 */
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../arch/insn.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";

import { HOST_ABI_VERSION, resolveAllowedHostSlots } from "./host-abi.ts";
import {
  LINUX_ARM64_CORE_VA,
  LINUX_ARM64_MAX_THUNK_BYTES,
  LINUX_ARM64_MAX_TOTAL_SHIM_BYTES,
  LINUX_ARM64_SHIM_CHUNKS,
  parseLinuxArm64ShimChunkBytes,
  type LinuxArm64ShimChunk,
} from "./linux-arm64-shim.ts";

/** Fixed startup/teardown Linux AArch64 syscalls permitted in every portable ELF (`exit_group`, `rt_sigaction`, `mprotect`). */
export const FIXED_LINUX_ARM64_STARTUP_SYSCALLS: readonly number[] = [94, 134, 226];

/** Canonical Linux AArch64 syscall names keyed by syscall number (`x8` for `svc #0`). */
export const LINUX_ARM64_SYSCALL_NAMES: ReadonlyMap<number, string> = new Map<number, string>([
  [17, "getcwd"],
  [20, "epoll_create1"],
  [21, "epoll_ctl"],
  [22, "epoll_pwait"],
  [34, "mkdirat"],
  [35, "unlinkat"],
  [36, "symlinkat"],
  [37, "linkat"],
  [38, "renameat"],
  [53, "fchmodat"],
  [56, "openat"],
  [57, "close"],
  [61, "getdents64"],
  [62, "lseek"],
  [63, "read"],
  [64, "write"],
  [79, "newfstatat"],
  [80, "fstat"],
  [88, "utimensat"],
  [94, "exit_group"],
  [101, "nanosleep"],
  [113, "clock_gettime"],
  [134, "rt_sigaction"],
  [198, "socket"],
  [200, "bind"],
  [201, "listen"],
  [203, "connect"],
  [208, "setsockopt"],
  [210, "shutdown"],
  [215, "munmap"],
  [222, "mmap"],
  [226, "mprotect"],
  [242, "accept4"],
  [278, "getrandom"],
]);

/** Minimal Linux AArch64 syscall numbers executed by each active `host-abi-v1` slot (0..32). */
export const LINUX_ARM64_SLOT_SYSCALLS: readonly (readonly number[])[] = [
  [94], // 0 host_exit
  [63], // 1 host_read
  [64], // 2 host_write
  [57], // 3 host_close
  [222], // 4 host_mem_alloc
  [215], // 5 host_mem_free
  [113], // 6 host_clock_mono_ns
  [113], // 7 host_clock_wall_ns
  [101], // 8 host_sleep_ns
  [278], // 9 host_get_random
  [], // 10 host_sys_info
  [], // 11 host_user_name
  [56, 57], // 12 host_open (alloc_handle closes on EMFILE)
  [79], // 13 host_stat
  [80], // 14 host_fstat
  [56, 57], // 15 host_dir_open
  [61], // 16 host_dir_read
  [57], // 17 host_dir_close
  [34], // 18 host_mkdir
  [35], // 19 host_unlink
  [38], // 20 host_rename
  [36, 37], // 21 host_link
  [88], // 22 host_utimes
  [17], // 23 host_getcwd
  [53], // 24 host_chmod
  [62], // 25 host_seek
  [57, 198, 200, 201, 208], // 26 host_tcp_listen
  [57, 242], // 27 host_tcp_accept
  [57, 198, 203], // 28 host_tcp_connect
  [210], // 29 host_tcp_shutdown
  [20, 57], // 30 host_poll_create
  [21], // 31 host_poll_ctl
  [22], // 32 host_poll_wait
];

export type DerivedLinuxArm64SyscallAllowlist = {
  readonly ok: true;
  readonly numbers: readonly number[];
  readonly names: readonly string[];
  readonly canonicalSlots: readonly string[];
  readonly digest: string;
};

export type DeriveLinuxArm64SyscallError = {
  readonly ok: false;
  readonly code: string;
  readonly message: string;
};

/**
 * Derives the exact minimal Linux AArch64 syscall allowlist for a portable core's declared
 * `allowedHostSlots` (union of fixed startup/teardown syscalls and each declared slot's syscalls).
 */
export function deriveLinuxArm64PortableSyscallAllowlist(
  allowedHostSlots: readonly string[],
): DerivedLinuxArm64SyscallAllowlist | DeriveLinuxArm64SyscallError {
  const resolved = resolveAllowedHostSlots(allowedHostSlots);
  if (!resolved.ok) {
    return { ok: false, code: resolved.code, message: resolved.message };
  }
  const nums = new Set<number>(FIXED_LINUX_ARM64_STARTUP_SYSCALLS);
  for (let i = 0; i < resolved.slots.length; i++) {
    const idx = resolved.slots[i]!.index;
    const slotSys = LINUX_ARM64_SLOT_SYSCALLS[idx];
    if (slotSys === undefined) {
      return {
        ok: false,
        code: "host-slot-summary-missing",
        message: `missing Linux AArch64 syscall summary for slot ${String(idx)}`,
      };
    }
    for (let j = 0; j < slotSys.length; j++) {
      nums.add(slotSys[j]!);
    }
  }
  const sortedNums = Array.from(nums).sort((a, b) => a - b);
  const names: string[] = [];
  for (let i = 0; i < sortedNums.length; i++) {
    const nm = LINUX_ARM64_SYSCALL_NAMES.get(sortedNums[i]!);
    if (nm === undefined) {
      return {
        ok: false,
        code: "linux-arm64-syscall-name-missing",
        message: `missing Linux AArch64 syscall name for number ${String(sortedNums[i])}`,
      };
    }
    names.push(nm);
  }
  const digest =
    "sha256:" +
    createHash("sha256")
      .update(
        JSON.stringify({
          abi: HOST_ABI_VERSION,
          target: "linux-aarch64",
          slots: resolved.canonicalNames,
          syscalls: sortedNums,
        }),
      )
      .digest("hex");
  return {
    ok: true,
    numbers: sortedNums,
    names,
    canonicalSlots: resolved.canonicalNames,
    digest,
  };
}

export type LinuxArm64AbiSeamChunkReport = {
  readonly name: string;
  readonly va: number;
  readonly slotIndex: number;
  readonly bytes: number;
  readonly syscalls: readonly number[];
};

export type VerifyLinuxArm64AbiSeamSuccess = {
  readonly ok: true;
  readonly totalBytes: number;
  readonly maxChunkBytes: number;
  readonly chunks: readonly LinuxArm64AbiSeamChunkReport[];
  readonly allSyscalls: readonly number[];
  readonly proofDigest: string;
};

export type VerifyLinuxArm64AbiSeamFailure = {
  readonly ok: false;
  readonly code:
    | "abi-seam-decode-failed"
    | "abi-seam-size-exceeded"
    | "abi-seam-va-out-of-range"
    | "abi-seam-va-overlap"
    | "abi-seam-unbalanced-stack"
    | "abi-seam-callee-clobber"
    | "abi-seam-unknown-syscall"
    | "abi-seam-unknown-call"
    | "abi-seam-fallthrough";
  readonly chunkName: string;
  readonly offset: number;
  readonly message: string;
};

export type VerifyLinuxArm64AbiSeamResult =
  | VerifyLinuxArm64AbiSeamSuccess
  | VerifyLinuxArm64AbiSeamFailure;

const ARM64_CALLEE_SAVED: readonly string[] = [
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29",
];

function normArm64Gpr(reg: string): string {
  if (reg === "fp") return "x29";
  if (reg === "lr") return "x30";
  if (reg === "wzr") return "xzr";
  if (reg === "wsp") return "sp";
  if (reg.startsWith("w")) {
    const n = Number(reg.slice(1));
    if (Number.isInteger(n) && n >= 0 && n <= 30) return `x${String(n)}`;
  }
  return reg;
}

function isArm64CalleeSaved(reg: string): boolean {
  return ARM64_CALLEE_SAVED.includes(reg);
}

function isAllCalleeSavedPreserved(pres: ReadonlySet<string>): boolean {
  for (let i = 0; i < ARM64_CALLEE_SAVED.length; i++) {
    if (!pres.has(ARM64_CALLEE_SAVED[i]!)) return false;
  }
  return true;
}

const X8_UNKNOWN = -999999;

type SeamState = {
  readonly depth: number;
  readonly x8Set: ReadonlySet<number>;
  readonly preserved: ReadonlySet<string>;
  readonly savedSlots: ReadonlyMap<number, string>;
  readonly spDerived: ReadonlySet<string>;
  readonly spDerivedSlots: ReadonlySet<number>;
  readonly spDerivedEscaped: boolean;
};

function intersectStringSets(a: ReadonlySet<string>, b: ReadonlySet<string>): Set<string> {
  const out = new Set<string>();
  for (const x of a) {
    if (b.has(x)) out.add(x);
  }
  return out;
}

function unionStringSets(a: ReadonlySet<string>, b: ReadonlySet<string>): Set<string> {
  const out = new Set<string>(a);
  for (const x of b) out.add(x);
  return out;
}

function unionNumberSets(a: ReadonlySet<number>, b: ReadonlySet<number>): Set<number> {
  const out = new Set<number>(a);
  for (const x of b) out.add(x);
  return out;
}

function intersectSavedSlots(
  a: ReadonlyMap<number, string>,
  b: ReadonlyMap<number, string>,
): Map<number, string> {
  const out = new Map<number, string>();
  for (const [k, v] of a) {
    if (b.get(k) === v) out.set(k, v);
  }
  return out;
}

function seamStateEquals(a: SeamState, b: SeamState): boolean {
  if (
    a.depth !== b.depth ||
    a.spDerivedEscaped !== b.spDerivedEscaped ||
    a.x8Set.size !== b.x8Set.size ||
    a.preserved.size !== b.preserved.size ||
    a.savedSlots.size !== b.savedSlots.size ||
    a.spDerived.size !== b.spDerived.size ||
    a.spDerivedSlots.size !== b.spDerivedSlots.size
  ) {
    return false;
  }
  for (const x of a.x8Set) if (!b.x8Set.has(x)) return false;
  for (const x of a.preserved) if (!b.preserved.has(x)) return false;
  for (const [k, v] of a.savedSlots) if (b.savedSlots.get(k) !== v) return false;
  for (const x of a.spDerived) if (!b.spDerived.has(x)) return false;
  for (const x of a.spDerivedSlots) if (!b.spDerivedSlots.has(x)) return false;
  return true;
}

function isSavedRegSlotOverlap(slotDepth: number, writeLo: number, writeHi: number): boolean {
  const slotLo = slotDepth - 7;
  const slotHi = slotDepth;
  return slotHi >= writeLo && slotLo <= writeHi;
}

/**
 * Statically verifies every audited Linux AArch64 shim chunk against the AAPCS64 ABI seam:
 * hard byte ceilings, VA bounds/non-overlap, stack balance, callee-saved preservation,
 * SP-derived pointer provenance, constant `x8` Linux AArch64 syscall numbers on every `svc #0`,
 * and closed call/branch targets.
 */
export function verifyLinuxArm64AbiSeam(
  chunks: readonly LinuxArm64ShimChunk[] = LINUX_ARM64_SHIM_CHUNKS,
): VerifyLinuxArm64AbiSeamResult {
  const knownJumpTargets = new Set<number>([LINUX_ARM64_CORE_VA]);
  const chunkRanges: Array<{
    readonly name: string;
    readonly start: number;
    readonly end: number;
    readonly bytes: number[];
    readonly insns: readonly DecodedInsn[];
  }> = [];

  let totalBytes = 0;
  let maxChunkBytes = 0;

  for (let i = 0; i < chunks.length; i++) {
    const chunk = chunks[i]!;
    let bytes: number[];
    try {
      bytes = parseLinuxArm64ShimChunkBytes(chunk);
    } catch (err) {
      return {
        ok: false,
        code: "abi-seam-decode-failed",
        chunkName: chunk.name,
        offset: 0,
        message: err instanceof Error ? err.message : String(err),
      };
    }
    if (bytes.length === 0 || bytes.length % 4 !== 0) {
      return {
        ok: false,
        code: "abi-seam-decode-failed",
        chunkName: chunk.name,
        offset: 0,
        message: `chunk '${chunk.name}' has invalid byte length ${String(bytes.length)}`,
      };
    }
    if (bytes.length > LINUX_ARM64_MAX_THUNK_BYTES) {
      return {
        ok: false,
        code: "abi-seam-size-exceeded",
        chunkName: chunk.name,
        offset: 0,
        message: `chunk '${chunk.name}' (${String(bytes.length)} B) exceeds ${String(LINUX_ARM64_MAX_THUNK_BYTES)} B ceiling`,
      };
    }
    if (chunk.va < 0x1000 || chunk.va + bytes.length > 0x2000 || chunk.va % 4 !== 0) {
      return {
        ok: false,
        code: "abi-seam-va-out-of-range",
        chunkName: chunk.name,
        offset: 0,
        message: `chunk '${chunk.name}' at 0x${chunk.va.toString(16)}..0x${(chunk.va + bytes.length).toString(16)} lies outside 0x1000..0x1FFF`,
      };
    }
    const dec = decodeArm64Leaf(bytes);
    if (!dec.ok) {
      return {
        ok: false,
        code: "abi-seam-decode-failed",
        chunkName: chunk.name,
        offset: dec.offset,
        message: `decode failed in '${chunk.name}': ${dec.message}`,
      };
    }
    totalBytes += bytes.length;
    if (bytes.length > maxChunkBytes) maxChunkBytes = bytes.length;
    knownJumpTargets.add(chunk.va);
    chunkRanges.push({
      name: chunk.name,
      start: chunk.va,
      end: chunk.va + bytes.length,
      bytes,
      insns: dec.insns,
    });
  }

  if (totalBytes > LINUX_ARM64_MAX_TOTAL_SHIM_BYTES) {
    return {
      ok: false,
      code: "abi-seam-size-exceeded",
      chunkName: "<total>",
      offset: 0,
      message: `total Linux AArch64 shim bytes (${String(totalBytes)} B) exceed ${String(LINUX_ARM64_MAX_TOTAL_SHIM_BYTES)} B ceiling`,
    };
  }

  // Check pairwise non-overlap of chunk VA ranges.
  const sortedRanges = chunkRanges.slice().sort((a, b) => a.start - b.start);
  for (let i = 1; i < sortedRanges.length; i++) {
    const prev = sortedRanges[i - 1]!;
    const cur = sortedRanges[i]!;
    if (cur.start < prev.end) {
      return {
        ok: false,
        code: "abi-seam-va-overlap",
        chunkName: cur.name,
        offset: 0,
        message: `chunk '${cur.name}' (0x${cur.start.toString(16)}) overlaps '${prev.name}' (ends 0x${prev.end.toString(16)})`,
      };
    }
  }

  const allSyscalls = new Set<number>();
  const reports: LinuxArm64AbiSeamChunkReport[] = [];

  for (let ci = 0; ci < chunks.length; ci++) {
    const chunk = chunks[ci]!;
    const range = chunkRanges[ci]!;
    const bytes = range.bytes;
    const insns = range.insns;
    const isEntryStart = chunk.name === "_start";

    const insnByOff = new Map<number, DecodedInsn>();
    for (let i = 0; i < insns.length; i++) {
      insnByOff.set(insns[i]!.offset, insns[i]!);
    }

    const initPres = new Set<string>([...ARM64_CALLEE_SAVED, "x30"]);
    const stateAt = new Map<number, SeamState>();
    stateAt.set(0, {
      depth: 0,
      x8Set: new Set<number>([X8_UNKNOWN]),
      preserved: initPres,
      savedSlots: new Map<number, string>(),
      spDerived: new Set<string>(),
      spDerivedSlots: new Set<number>(),
      spDerivedEscaped: false,
    });

    const worklist: number[] = [0];
    const chunkSyscalls = new Set<number>();

    while (worklist.length > 0) {
      const off = worklist.pop()!;
      const st = stateAt.get(off)!;
      const insn = insnByOff.get(off);
      if (insn === undefined) {
        return {
          ok: false,
          code: "abi-seam-unknown-call",
          chunkName: chunk.name,
          offset: off,
          message: `control transferred to non-instruction offset +0x${off.toString(16)} in '${chunk.name}'`,
        };
      }

      const curDepth = st.depth;
      const curX8Set = st.x8Set;
      const curPres = st.preserved;
      const curSaved = st.savedSlots;
      const curSpDerived = st.spDerived;
      const curSpDerivedSlots = st.spDerivedSlots;
      const curSpDerivedEscaped = st.spDerivedEscaped;

      // 1. Validate `svc #0` has statically proved constant Linux AArch64 syscall in x8.
      const isSyscall = insn.opClass === "syscall" || insn.opName === "svc";
      if (isSyscall) {
        const word =
          (bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0;
        const imm16 = (word >>> 5) & 0xffff;
        if (imm16 !== 0) {
          return {
            ok: false,
            code: "abi-seam-unknown-syscall",
            chunkName: chunk.name,
            offset: off,
            message: `svc in '${chunk.name}' at +0x${off.toString(16)} must use #0 on Linux AArch64 (got #0x${imm16.toString(16)})`,
          };
        }
        if (curX8Set.size === 0 || curX8Set.has(X8_UNKNOWN)) {
          return {
            ok: false,
            code: "abi-seam-unknown-syscall",
            chunkName: chunk.name,
            offset: off,
            message: `svc #0 in '${chunk.name}' at +0x${off.toString(16)} lacks statically proved Linux AArch64 syscall number in x8`,
          };
        }
        for (const num of curX8Set) {
          if (!LINUX_ARM64_SYSCALL_NAMES.has(num)) {
            return {
              ok: false,
              code: "abi-seam-unknown-syscall",
              chunkName: chunk.name,
              offset: off,
              message: `svc #0 in '${chunk.name}' at +0x${off.toString(16)} uses unlisted Linux AArch64 syscall ${String(num)}`,
            };
          }
          chunkSyscalls.add(num);
          allSyscalls.add(num);
        }
      }

      // 2. Validate `ret` stack balance & callee-saved preservation.
      const isRet = insn.branchKind === "ret";
      if (isRet) {
        if (insn.readsRegs.length > 0 && !insn.readsRegs.every((r) => normArm64Gpr(r) === "x30")) {
          return {
            ok: false,
            code: "abi-seam-unknown-call",
            chunkName: chunk.name,
            offset: off,
            message: `ret in '${chunk.name}' at +0x${off.toString(16)} targets non-x30 register`,
          };
        }
        if (!isEntryStart) {
          if (curDepth !== 0) {
            return {
              ok: false,
              code: "abi-seam-unbalanced-stack",
              chunkName: chunk.name,
              offset: off,
              message: `ret in '${chunk.name}' at +0x${off.toString(16)} has unbalanced SP delta ${String(curDepth)}`,
            };
          }
          if (!curPres.has("x30") || !isAllCalleeSavedPreserved(curPres)) {
            return {
              ok: false,
              code: "abi-seam-callee-clobber",
              chunkName: chunk.name,
              offset: off,
              message: `ret in '${chunk.name}' at +0x${off.toString(16)} clobbers callee-saved register(s) or return address x30`,
            };
          }
        }
      }

      // 3. Advance abstract state.
      let nextDepth = curDepth;
      let nextX8Set = new Set<number>(curX8Set);
      const nextPres = new Set<string>(curPres);
      const nextSaved = new Map<number, string>(curSaved);
      const nextSpDerived = new Set<string>(curSpDerived);
      const nextSpDerivedSlots = new Set<number>(curSpDerivedSlots);
      let nextSpDerivedEscaped = curSpDerivedEscaped;

      // Update SP depth (fail closed on untracked SP writes).
      if (insn.writesRegs.includes("sp")) {
        if (insn.opName === "sub" && insn.readsRegs.includes("sp") && insn.immediate !== null) {
          nextDepth = curDepth + insn.immediate;
        } else if (insn.opName === "add" && insn.readsRegs.includes("sp") && insn.immediate !== null) {
          nextDepth = curDepth - insn.immediate;
        } else if (
          (insn.writeback === "pre" || insn.writeback === "post") &&
          insn.memAccess.length > 0 &&
          insn.memAccess[0]!.base === "sp" &&
          insn.immediate !== null
        ) {
          nextDepth = curDepth - insn.immediate;
        } else {
          return {
            ok: false,
            code: "abi-seam-unbalanced-stack",
            chunkName: chunk.name,
            offset: off,
            message: `untracked write to SP ('${insn.opName}') in '${chunk.name}' at +0x${off.toString(16)}`,
          };
        }
      }

      if (nextDepth < curDepth) {
        for (const [slotDepth] of nextSaved) {
          if (slotDepth > nextDepth) nextSaved.delete(slotDepth);
        }
      }

      // Track stack-derived pointer registers conservatively.
      const isMemLoad = insn.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite");
      const readsSpOrDerived = insn.readsRegs.some((r) => {
        const nr = normArm64Gpr(r);
        return nr === "sp" || curSpDerived.has(nr);
      });
      if (!isMemLoad && readsSpOrDerived) {
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          const wr = normArm64Gpr(insn.writesRegs[wi]!);
          if (wr !== "sp" && wr !== "xzr") nextSpDerived.add(wr);
        }
      }

      let loadMayReturnSpDerived = false;
      if (isMemLoad) {
        if (curSpDerivedEscaped) {
          loadMayReturnSpDerived = true;
        } else if (curSpDerivedSlots.size > 0) {
          for (let mi = 0; mi < insn.memAccess.length; mi++) {
            const ma = insn.memAccess[mi]!;
            if (ma.kind !== "read" && ma.kind !== "readwrite") continue;
            if (ma.base === "sp") {
              if (ma.index !== null) {
                loadMayReturnSpDerived = true;
                break;
              }
              const rWidth = ma.width > 0 ? ma.width : 16;
              const hi = curDepth - ma.disp;
              const lo = curDepth - ma.disp - (rWidth - 1);
              for (const d of curSpDerivedSlots) {
                if (d >= lo && d <= hi) {
                  loadMayReturnSpDerived = true;
                  break;
                }
              }
              if (loadMayReturnSpDerived) break;
            } else if (
              (ma.base !== null && curSpDerived.has(normArm64Gpr(ma.base))) ||
              (ma.index !== null && curSpDerived.has(normArm64Gpr(ma.index)))
            ) {
              loadMayReturnSpDerived = true;
              break;
            }
          }
        }
      }

      // Invalidate saved stack slots overlapped by any store.
      const storesSpDerivedData = insn.readsRegs.some((r) => {
        const nr = normArm64Gpr(r);
        return nr !== "sp" && curSpDerived.has(nr);
      });
      for (let mi = 0; mi < insn.memAccess.length; mi++) {
        const ma = insn.memAccess[mi]!;
        if (ma.kind !== "write" && ma.kind !== "readwrite") continue;
        if (ma.base === "sp") {
          if (ma.index !== null) {
            nextSaved.clear();
            if (storesSpDerivedData) nextSpDerivedEscaped = true;
          } else {
            const wWidth = ma.width > 0 ? ma.width : 8;
            // decodeArm64Leaf encodes every `ma.disp` relative to entry SP (`curDepth`).
            const writeHi = curDepth - ma.disp;
            const writeLo = curDepth - ma.disp - (wWidth - 1);
            for (const [slotDepth] of nextSaved) {
              if (isSavedRegSlotOverlap(slotDepth, writeLo, writeHi)) {
                nextSaved.delete(slotDepth);
              }
            }
            if (storesSpDerivedData) {
              for (let d = writeLo; d <= writeHi; d += 8) nextSpDerivedSlots.add(d);
            }
          }
        } else if (
          (ma.base !== null && curSpDerived.has(normArm64Gpr(ma.base))) ||
          (ma.index !== null && curSpDerived.has(normArm64Gpr(ma.index)))
        ) {
          nextSaved.clear();
          if (storesSpDerivedData) nextSpDerivedEscaped = true;
        } else if (storesSpDerivedData) {
          nextSpDerivedEscaped = true;
        }
      }

      // Record callee-saved / x30 stack saves (`stp`/`str` to SP-relative 8-byte slots).
      if (
        (insn.opName === "stp" || insn.opName === "str") &&
        insn.memAccess.length > 0 &&
        insn.memAccess.every((m) => m.base === "sp" && m.index === null && m.width === 8)
      ) {
        const dataRegs = insn.readsRegs.filter((r) => r !== "sp");
        if (dataRegs.length === insn.memAccess.length) {
          for (let ri = 0; ri < dataRegs.length; ri++) {
            const reg = normArm64Gpr(dataRegs[ri]!);
            const ma = insn.memAccess[ri]!;
            if ((isArm64CalleeSaved(reg) || reg === "x30") && curPres.has(reg)) {
              nextSaved.set(curDepth - ma.disp, reg);
            }
          }
        }
      }

      // Track restores (`ldp`/`ldr` from SP-relative 8-byte slots) and register clobbers.
      const restoredRegs = new Set<string>();
      if (
        (insn.opName === "ldp" || insn.opName === "ldr") &&
        insn.memAccess.length > 0 &&
        insn.memAccess.every((m) => m.base === "sp" && m.index === null && m.width === 8)
      ) {
        const dstRegs = insn.writesRegs.filter((r) => r !== "sp");
        if (dstRegs.length === insn.memAccess.length) {
          for (let ri = 0; ri < dstRegs.length; ri++) {
            const reg = normArm64Gpr(dstRegs[ri]!);
            const ma = insn.memAccess[ri]!;
            if (curSaved.get(curDepth - ma.disp) === reg) {
              restoredRegs.add(reg);
            }
          }
        }
      }

      for (let wi = 0; wi < insn.writesRegs.length; wi++) {
        const raw = insn.writesRegs[wi]!;
        if (raw === "sp") continue;
        const nr = normArm64Gpr(raw);
        if (restoredRegs.has(nr)) {
          nextPres.add(nr);
        } else if (isArm64CalleeSaved(nr) || nr === "x30") {
          nextPres.delete(nr);
        }
        if (isMemLoad) {
          if (loadMayReturnSpDerived && nr !== "xzr") nextSpDerived.add(nr);
          else nextSpDerived.delete(nr);
        } else if (!readsSpOrDerived) {
          nextSpDerived.delete(nr);
        }
      }

      // Track `x8` syscall number register (`movz x8/w8, #imm16` sets constant; any other write -> UNKNOWN).
      const writesX8 = insn.writesRegs.some((r) => normArm64Gpr(r) === "x8");
      if (writesX8) {
        if (insn.opName === "movz" && insn.immediate !== null && insn.immediate >= 0) {
          nextX8Set = new Set<number>([insn.immediate]);
        } else {
          nextX8Set = new Set<number>([X8_UNKNOWN]);
        }
      }

      // Direct `bl` calls: target must be a known shim chunk VA (or core_main from _start).
      // Callee follows AAPCS64 (preserves x19..x29, clobbers x0..x18 and x30, including x8!).
      if (insn.branchKind === "call") {
        if (insn.branchTarget === null) {
          return {
            ok: false,
            code: "abi-seam-unknown-call",
            chunkName: chunk.name,
            offset: off,
            message: `indirect call in '${chunk.name}' at +0x${off.toString(16)} is forbidden`,
          };
        }
        const absTarget = chunk.va + insn.branchTarget;
        if (!knownJumpTargets.has(absTarget)) {
          return {
            ok: false,
            code: "abi-seam-unknown-call",
            chunkName: chunk.name,
            offset: off,
            message: `direct call in '${chunk.name}' at +0x${off.toString(16)} targets unrecognized VA 0x${absTarget.toString(16)}`,
          };
        }
        nextPres.delete("x30");
        nextX8Set = new Set<number>([X8_UNKNOWN]);
        let passedSpDerivedToCallee = false;
        for (const r of Array.from(nextSpDerived)) {
          if (!isArm64CalleeSaved(r)) {
            passedSpDerivedToCallee = true;
            nextSpDerived.delete(r);
          }
        }
        if (passedSpDerivedToCallee) {
          nextSpDerivedEscaped = true;
          nextSpDerived.add("x0");
        }
      }

      // Successor computation & inter-chunk tail-jump checking.
      const nextOff = off + insn.length;
      const isUncondJmp = insn.branchKind === "jmp";
      const isCondJmp = insn.branchKind === "jcc";
      // `svc #0` is terminal ONLY when every reaching path executes SYS_exit_group (94).
      const isExitSyscall = isSyscall && curX8Set.size === 1 && curX8Set.has(94);

      const succs: number[] = [];
      if (isRet || isExitSyscall) {
        // terminal
      } else if (isUncondJmp) {
        if (insn.branchTarget === null) {
          return {
            ok: false,
            code: "abi-seam-unknown-call",
            chunkName: chunk.name,
            offset: off,
            message: `indirect jump in '${chunk.name}' at +0x${off.toString(16)} is forbidden`,
          };
        }
        const tgt = insn.branchTarget;
        if (insnByOff.has(tgt)) {
          succs.push(tgt);
        } else {
          const absTarget = chunk.va + tgt;
          if (!knownJumpTargets.has(absTarget)) {
            return {
              ok: false,
              code: "abi-seam-unknown-call",
              chunkName: chunk.name,
              offset: off,
              message: `inter-chunk jump in '${chunk.name}' at +0x${off.toString(16)} targets unrecognized VA 0x${absTarget.toString(16)}`,
            };
          }
          if (!isEntryStart) {
            if (nextDepth !== 0) {
              return {
                ok: false,
                code: "abi-seam-unbalanced-stack",
                chunkName: chunk.name,
                offset: off,
                message: `tail jump in '${chunk.name}' at +0x${off.toString(16)} has unbalanced SP delta ${String(nextDepth)}`,
              };
            }
            if (!nextPres.has("x30") || !isAllCalleeSavedPreserved(nextPres)) {
              return {
                ok: false,
                code: "abi-seam-callee-clobber",
                chunkName: chunk.name,
                offset: off,
                message: `tail jump in '${chunk.name}' at +0x${off.toString(16)} clobbers callee-saved register(s) or x30`,
              };
            }
          }
        }
      } else if (isCondJmp) {
        if (insn.branchTarget === null) {
          return {
            ok: false,
            code: "abi-seam-unknown-call",
            chunkName: chunk.name,
            offset: off,
            message: `conditional branch without target in '${chunk.name}' at +0x${off.toString(16)}`,
          };
        }
        const tgt = insn.branchTarget;
        if (insnByOff.has(tgt)) {
          succs.push(tgt);
        } else {
          const absTarget = chunk.va + tgt;
          if (!knownJumpTargets.has(absTarget)) {
            return {
              ok: false,
              code: "abi-seam-unknown-call",
              chunkName: chunk.name,
              offset: off,
              message: `conditional jump in '${chunk.name}' at +0x${off.toString(16)} targets unrecognized VA 0x${absTarget.toString(16)}`,
            };
          }
          if (!isEntryStart && (nextDepth !== 0 || !nextPres.has("x30") || !isAllCalleeSavedPreserved(nextPres))) {
            return {
              ok: false,
              code: "abi-seam-callee-clobber",
              chunkName: chunk.name,
              offset: off,
              message: `inter-chunk conditional jump in '${chunk.name}' at +0x${off.toString(16)} has unbalanced stack or clobbered callee-saved regs`,
            };
          }
        }
        if (nextOff >= bytes.length) {
          return {
            ok: false,
            code: "abi-seam-fallthrough",
            chunkName: chunk.name,
            offset: off,
            message: `conditional branch in '${chunk.name}' at +0x${off.toString(16)} falls through past chunk end`,
          };
        }
        succs.push(nextOff);
      } else {
        if (nextOff >= bytes.length) {
          return {
            ok: false,
            code: "abi-seam-fallthrough",
            chunkName: chunk.name,
            offset: off,
            message: `instruction '${insn.opName}' in '${chunk.name}' at +0x${off.toString(16)} falls through past chunk end`,
          };
        }
        succs.push(nextOff);
      }

      const nextState: SeamState = {
        depth: nextDepth,
        x8Set: nextX8Set,
        preserved: nextPres,
        savedSlots: nextSaved,
        spDerived: nextSpDerived,
        spDerivedSlots: nextSpDerivedSlots,
        spDerivedEscaped: nextSpDerivedEscaped,
      };

      for (let si = 0; si < succs.length; si++) {
        const sOff = succs[si]!;
        const prev = stateAt.get(sOff);
        if (prev === undefined) {
          stateAt.set(sOff, nextState);
          worklist.push(sOff);
        } else {
          if (prev.depth !== nextState.depth) {
            return {
              ok: false,
              code: "abi-seam-unbalanced-stack",
              chunkName: chunk.name,
              offset: sOff,
              message: `stack depth mismatch at join +0x${sOff.toString(16)} in '${chunk.name}': ${String(prev.depth)} vs ${String(nextState.depth)}`,
            };
          }
          const joined: SeamState = {
            depth: prev.depth,
            x8Set: unionNumberSets(prev.x8Set, nextState.x8Set),
            preserved: intersectStringSets(prev.preserved, nextState.preserved),
            savedSlots: intersectSavedSlots(prev.savedSlots, nextState.savedSlots),
            spDerived: unionStringSets(prev.spDerived, nextState.spDerived),
            spDerivedSlots: unionNumberSets(prev.spDerivedSlots, nextState.spDerivedSlots),
            spDerivedEscaped: prev.spDerivedEscaped || nextState.spDerivedEscaped,
          };
          if (!seamStateEquals(prev, joined)) {
            stateAt.set(sOff, joined);
            worklist.push(sOff);
          }
        }
      }
    }

    reports.push({
      name: chunk.name,
      va: chunk.va,
      slotIndex: chunk.slotIndex,
      bytes: bytes.length,
      syscalls: Array.from(chunkSyscalls).sort((a, b) => a - b),
    });
  }

  const sortedAll = Array.from(allSyscalls).sort((a, b) => a - b);
  const proofDigest =
    "sha256:" +
    createHash("sha256")
      .update(
        JSON.stringify({
          abi: HOST_ABI_VERSION,
          target: "linux-aarch64",
          totalBytes,
          maxChunkBytes,
          chunks: reports,
          allSyscalls: sortedAll,
        }),
      )
      .digest("hex");

  return {
    ok: true,
    totalBytes,
    maxChunkBytes,
    chunks: reports,
    allSyscalls: sortedAll,
    proofDigest,
  };
}
