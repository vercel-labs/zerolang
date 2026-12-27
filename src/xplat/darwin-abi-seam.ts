/**
 * Static Darwin AArch64 (`darwin-aarch64`) `--abi-seam` verifier and minimal Darwin BSD
 * syscall set derivation for Phase 7 (`PR 7/15`).
 *
 * Mirrors `verifyLinuxAbiSeam` from `src/xplat/host-summaries.ts` with all hardening
 * invariants built in from day 1:
 *  - Every audited chunk decodes cleanly via `decodeArm64Leaf`, stays within
 *    `<= 128 B/thunk` and `<= 3,072 B` total, and lies inside `0x1000..0x1FFF`.
 *  - Exact AArch64 stack balance (`spDelta === 0`) and callee-saved preservation
 *    (`x19..x28`, `x29`, `x30`) at every `ret` AND every inter-chunk tail `b`.
 *  - Arbitrary stack stores invalidate any overlapping saved-register metadata.
 *  - Every `svc #0x80` has a statically proved constant Darwin BSD syscall number in `x16`
 *    (with control-flow join invalidation and partial-register invalidation).
 *  - Fallthrough past the end of a chunk and direct calls/jumps to unrecognized VAs fail
 *    closed.
 */
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../arch/insn.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";

import {
  DARWIN_ARM64_LAYOUT,
  DARWIN_ARM64_SHIM_CHUNKS,
  DARWIN_MAX_THUNK_BYTES,
  DARWIN_MAX_TOTAL_SHIM_BYTES,
  parseDarwinShimChunkBytes,
  type DarwinShimChunk,
} from "./darwin-arm64-shim.ts";
import { HOST_ABI_VERSION, resolveAllowedHostSlots } from "./host-abi.ts";

/** Fixed startup/teardown Darwin BSD syscalls permitted in every portable Mach-O (`exit`, `mprotect`). */
export const FIXED_DARWIN_ARM64_STARTUP_SYSCALLS: readonly number[] = [1, 74];

/** Canonical Darwin BSD syscall names keyed by syscall number (`x16` for `svc #0x80`). */
export const DARWIN_BSD_SYSCALL_NAMES: ReadonlyMap<number, string> = new Map<number, string>([
  [1, "exit"],
  [3, "read"],
  [4, "write"],
  [5, "open"],
  [6, "close"],
  [9, "link"],
  [10, "unlink"],
  [15, "chmod"],
  [30, "accept"],
  [57, "symlink"],
  [73, "munmap"],
  [74, "mprotect"],
  [92, "fcntl"],
  [93, "select"],
  [97, "socket"],
  [98, "connect"],
  [104, "bind"],
  [105, "setsockopt"],
  [106, "listen"],
  [116, "gettimeofday"],
  [128, "rename"],
  [134, "shutdown"],
  [136, "mkdir"],
  [137, "rmdir"],
  [138, "utimes"],
  [197, "mmap"],
  [199, "lseek"],
  [338, "stat64"],
  [339, "fstat64"],
  [340, "lstat64"],
  [344, "getdirentries64"],
  [362, "kqueue"],
  [363, "kevent"],
  [500, "getentropy"],
]);

/** Canonical Darwin Mach trap names keyed by negative trap number (`x16` for `svc #0x80`). */
export const DARWIN_MACH_TRAP_NAMES: ReadonlyMap<number, string> = new Map<number, string>([
  [-3, "mach_absolute_time_trap"],
  [-89, "mach_timebase_info_trap"],
]);

/** Minimal Darwin BSD syscall / Mach trap numbers executed by each active `host-abi-v1` slot (0..32). */
export const DARWIN_SLOT_SYSCALLS: readonly (readonly number[])[] = [
  [1], // 0 host_exit
  [3], // 1 host_read
  [4], // 2 host_write
  [6], // 3 host_close
  [197], // 4 host_mem_alloc
  [73], // 5 host_mem_free
  [-89, -3], // 6 host_clock_mono_ns (Mach traps: mach_timebase_info_trap, mach_absolute_time_trap)
  [116], // 7 host_clock_wall_ns (BSD gettimeofday)
  [93], // 8 host_sleep_ns
  [500], // 9 host_get_random
  [], // 10 host_sys_info
  [], // 11 host_user_name
  [5, 6], // 12 host_open (alloc_handle closes on EMFILE)
  [338, 340], // 13 host_stat
  [339], // 14 host_fstat
  [5, 6], // 15 host_dir_open
  [344], // 16 host_dir_read
  [6], // 17 host_dir_close
  [136], // 18 host_mkdir
  [10, 137], // 19 host_unlink
  [128], // 20 host_rename
  [9, 57], // 21 host_link
  [138], // 22 host_utimes
  [5, 6, 92], // 23 host_getcwd
  [15], // 24 host_chmod
  [199], // 25 host_seek
  [6, 92, 97, 104, 105, 106], // 26 host_tcp_listen
  [6, 30, 92, 105], // 27 host_tcp_accept
  [6, 97, 98, 105], // 28 host_tcp_connect
  [134], // 29 host_tcp_shutdown
  [6, 362], // 30 host_poll_create
  [363], // 31 host_poll_ctl
  [363], // 32 host_poll_wait
];

export type DerivedDarwinSyscallAllowlist = {
  readonly ok: true;
  readonly hostAbiVersion: string;
  readonly allowedSlotIndices: readonly number[];
  readonly syscallNumbers: readonly number[];
  readonly syscallNames: readonly string[];
  readonly digestHex: string;
};

export type DeriveDarwinSyscallError = {
  readonly ok: false;
  readonly code: "invalid-host-slots";
  readonly message: string;
};

export function deriveDarwinSyscallAllowlist(
  allowedHostSlots: readonly string[],
): DerivedDarwinSyscallAllowlist | DeriveDarwinSyscallError {
  const resolved = resolveAllowedHostSlots(allowedHostSlots);
  if (!resolved.ok) {
    return { ok: false, code: "invalid-host-slots", message: resolved.message };
  }
  const sysNums = new Set<number>();
  for (let i = 0; i < FIXED_DARWIN_ARM64_STARTUP_SYSCALLS.length; i++) {
    sysNums.add(FIXED_DARWIN_ARM64_STARTUP_SYSCALLS[i]!);
  }
  const slotIndices: number[] = [];
  for (let i = 0; i < resolved.slots.length; i++) {
    const idx = resolved.slots[i]!.index;
    slotIndices.push(idx);
    const list = DARWIN_SLOT_SYSCALLS[idx];
    if (list !== undefined) {
      for (let j = 0; j < list.length; j++) sysNums.add(list[j]!);
    }
  }
  const sortedNums = Array.from(sysNums).sort((a, b) => a - b);
  const names: string[] = [];
  for (let i = 0; i < sortedNums.length; i++) {
    const n = sortedNums[i]!;
    const name = DARWIN_BSD_SYSCALL_NAMES.get(n) ?? DARWIN_MACH_TRAP_NAMES.get(n);
    if (name !== undefined) names.push(name);
  }
  const digestHex = createHash("sha256")
    .update(`darwin-arm64-syscalls|${HOST_ABI_VERSION}|${sortedNums.join(",")}`)
    .digest("hex");
  return {
    ok: true,
    hostAbiVersion: HOST_ABI_VERSION,
    allowedSlotIndices: slotIndices,
    syscallNumbers: sortedNums,
    syscallNames: names,
    digestHex,
  };
}

export type DarwinAbiSeamChunkReport = {
  readonly name: string;
  readonly va: number;
  readonly bytes: number;
  readonly provedSyscalls: readonly number[];
  readonly calleeSavedPreserved: boolean;
  readonly stackBalanced: boolean;
};

export type VerifyDarwinAbiSeamOk = {
  readonly ok: true;
  readonly chunksVerified: number;
  readonly totalAuditedBytes: number;
  readonly maxThunkBytes: number;
  readonly allProvedSyscalls: readonly number[];
  readonly chunks: readonly DarwinAbiSeamChunkReport[];
  readonly digestHex: string;
};

export type VerifyDarwinAbiSeamFailure = {
  readonly ok: false;
  readonly code:
    | "abi-seam-decode-error"
    | "abi-seam-budget-exceeded"
    | "abi-seam-unbalanced-stack"
    | "abi-seam-callee-clobber"
    | "abi-seam-unknown-syscall"
    | "abi-seam-unknown-call"
    | "abi-seam-fallthrough"
    | "abi-seam-unbalanced-tail-jmp";
  readonly chunkName: string;
  readonly offset: number;
  readonly message: string;
};

export type VerifyDarwinAbiSeamResult = VerifyDarwinAbiSeamOk | VerifyDarwinAbiSeamFailure;

const ARM64_CALLEE_SAVED_SET = new Set<string>([
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
]);

function normArm64Gpr(reg: string): string {
  if (reg === "fp") return "x29";
  if (reg === "lr") return "x30";
  if (reg.startsWith("w")) {
    const n = reg.slice(1);
    if (n === "zr") return "xzr";
    return `x${n}`;
  }
  if (
    reg.length >= 2 &&
    (reg[0] === "q" || reg[0] === "d" || reg[0] === "s" || reg[0] === "h" || reg[0] === "b")
  ) {
    const n = Number(reg.slice(1));
    if (Number.isInteger(n) && n >= 0 && n <= 31) return `v${String(n)}`;
  }
  return reg;
}

function isArm64CalleeSaved(reg: string): boolean {
  return ARM64_CALLEE_SAVED_SET.has(normArm64Gpr(reg));
}

function isFull64BitArm64Reg(reg: string): boolean {
  return reg === "fp" || reg === "lr" || reg.startsWith("x");
}

function sameRegSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const k of a) if (!b.has(k)) return false;
  return true;
}

function sameSavedSlots(a: ReadonlyMap<number, string>, b: ReadonlyMap<number, string>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) if (b.get(k) !== v) return false;
  return true;
}

function intersectRegSets(a: ReadonlySet<string>, b: ReadonlySet<string>): Set<string> {
  const out = new Set<string>();
  for (const k of a) if (b.has(k)) out.add(k);
  return out;
}

function intersectSavedSlots(
  a: ReadonlyMap<number, string>,
  b: ReadonlyMap<number, string>,
): Map<number, string> {
  const out = new Map<number, string>();
  for (const [k, v] of a) if (b.get(k) === v) out.set(k, v);
  return out;
}

function isAllCalleeSavedPreserved(pres: ReadonlySet<string>): boolean {
  for (const r of ARM64_CALLEE_SAVED_SET) {
    if (!pres.has(r)) return false;
  }
  return true;
}

/**
 * Statically verify every Darwin AArch64 shim chunk against the weakest-common `host-abi-v1`
 * ABI seam: decode completeness, byte ceilings, balanced SP (`spDelta === 0`), callee-saved
 * preservation (`x19..x30`) with exact stack-slot invalidation, no fallthrough past chunk
 * end, no unrecognized direct call/jump targets, and statically constant `x16` at every
 * `svc #0x80`.
 */
export function verifyDarwinAbiSeam(
  chunks: readonly DarwinShimChunk[] = DARWIN_ARM64_SHIM_CHUNKS,
): VerifyDarwinAbiSeamResult {
  const reports: DarwinAbiSeamChunkReport[] = [];
  const allSyscalls = new Set<number>();
  let totalBytes = 0;
  let maxThunk = 0;

  // Build table of valid known targets AND compute sound transitive x16-clobber set per chunk VA.
  const chunkRanges: Array<{ readonly name: string; readonly start: number; readonly end: number }> = [];
  const knownJumpTargets = new Set<number>([DARWIN_ARM64_LAYOUT.coreVa]);
  const directWritesX16 = new Set<number>([DARWIN_ARM64_LAYOUT.coreVa]);
  const directCallsByVa = new Map<number, number[]>();
  for (let ci = 0; ci < chunks.length; ci++) {
    const ch = chunks[ci]!;
    const bytes = parseDarwinShimChunkBytes(ch);
    knownJumpTargets.add(ch.va);
    chunkRanges.push({ name: ch.name, start: ch.va, end: ch.va + bytes.length });
    if (ch.name === "copy_cstr_out" && bytes.length >= 8) {
      knownJumpTargets.add(ch.va + bytes.length - 8);
    }
    const preDec = decodeArm64Leaf(bytes);
    const callees: number[] = [];
    if (preDec.ok) {
      for (let ii = 0; ii < preDec.insns.length; ii++) {
        const cur = preDec.insns[ii]!;
        if (cur.writesRegs.some((r) => normArm64Gpr(r) === "x16")) {
          directWritesX16.add(ch.va);
        }
        if ((cur.branchKind === "call" || cur.branchKind === "jmp" || cur.branchKind === "jcc") && cur.branchTarget !== null) {
          const absT = ch.va + cur.branchTarget;
          if (absT < ch.va || absT >= ch.va + bytes.length) callees.push(absT);
        }
      }
    } else {
      directWritesX16.add(ch.va);
    }
    directCallsByVa.set(ch.va, callees);
  }
  const transitiveWritesX16 = new Set<number>(directWritesX16);
  let x16FixChanged = true;
  while (x16FixChanged) {
    x16FixChanged = false;
    for (const [va, callees] of directCallsByVa) {
      if (transitiveWritesX16.has(va)) continue;
      for (let i = 0; i < callees.length; i++) {
        if (transitiveWritesX16.has(callees[i]!)) {
          transitiveWritesX16.add(va);
          x16FixChanged = true;
          break;
        }
      }
    }
  }

  for (let ci = 0; ci < chunks.length; ci++) {
    const chunk = chunks[ci]!;
    const bytes = parseDarwinShimChunkBytes(chunk);
    totalBytes += bytes.length;
    if (bytes.length > maxThunk) maxThunk = bytes.length;
    if (bytes.length > DARWIN_MAX_THUNK_BYTES) {
      return {
        ok: false,
        code: "abi-seam-budget-exceeded",
        chunkName: chunk.name,
        offset: 0,
        message: `Darwin shim chunk '${chunk.name}' is ${String(bytes.length)} B (max ${String(DARWIN_MAX_THUNK_BYTES)} B)`,
      };
    }

    const dec = decodeArm64Leaf(bytes);
    if (!dec.ok) {
      return {
        ok: false,
        code: "abi-seam-decode-error",
        chunkName: chunk.name,
        offset: dec.offset,
        message: `Darwin shim chunk '${chunk.name}' decode error: ${dec.reason}`,
      };
    }

    const isEntryStart = chunk.name === "_start";
    const insnByOff = new Map<number, DecodedInsn>();
    for (let i = 0; i < dec.insns.length; i++) {
      insnByOff.set(dec.insns[i]!.offset, dec.insns[i]!);
    }

    // Abstract state per instruction offset:
    // - depthAt: bytes pushed below entry SP (`sp = entry_sp - depth`, so `stp pre -32` adds 32).
    // - x16SetAt: sound finite set of possible Darwin syscall numbers in x16 reaching this offset
    //   (`-1` = inherited from caller, `-2` = unknown). A join unions both sets, never dropping a path.
    // - preservedAt: callee-saved registers guaranteed equal to entry values.
    // - savedAt: map from `stackDepth` (bytes below entry SP) -> saved callee-saved reg name.
    // - spDerivedAt: non-SP registers holding a pointer into the current stack frame (conservative).
    const X16_UNKNOWN = Number.MIN_SAFE_INTEGER;
    const X16_INHERITED = Number.MIN_SAFE_INTEGER + 1;
    const depthAt = new Map<number, number>();
    const x16SetAt = new Map<number, Set<number>>();
    const preservedAt = new Map<number, Set<string>>();
    const savedAt = new Map<number, Map<number, string>>();
    const spDerivedAt = new Map<number, Set<string>>();
    const spDerivedSlotsAt = new Map<number, Set<number>>();
    const spDerivedEscapedAt = new Map<number, boolean>();

    const initPres = new Set<string>(ARM64_CALLEE_SAVED_SET);
    depthAt.set(0, 0);
    // Helper chunks called by slot thunks may inherit x16 from their caller:
    // `fd_syscall`, `path1_mode_sys`, `path2_sys` receive x16 as an argument from their caller thunk.
    const inheritsX16 =
      chunk.name === "fd_syscall" ||
      chunk.name === "path1_mode_sys" ||
      chunk.name === "path2_sys";
    x16SetAt.set(0, new Set<number>([inheritsX16 ? X16_INHERITED : X16_UNKNOWN]));
    preservedAt.set(0, initPres);
    savedAt.set(0, new Map<number, string>());
    spDerivedAt.set(0, new Set<string>());
    spDerivedSlotsAt.set(0, new Set<number>());
    spDerivedEscapedAt.set(0, false);

    const chunkSyscalls = new Set<number>();
    const queue: number[] = [0];
    let head = 0;

    while (head < queue.length) {
      const off = queue[head++]!;
      const insn = insnByOff.get(off);
      if (insn === undefined) continue;

      const curDepth = depthAt.get(off)!;
      const curX16Set = x16SetAt.get(off)!;
      const curPres = preservedAt.get(off)!;
      const curSaved = savedAt.get(off)!;
      const curSpDerived = spDerivedAt.get(off)!;
      const curSpDerivedSlots = spDerivedSlotsAt.get(off)!;
      const curSpDerivedEscaped = spDerivedEscapedAt.get(off)!;

      // 1. Check `svc #0x80` syscall constant proof across ALL paths reaching this offset.
      if (insn.opClass === "syscall" || insn.opName === "svc") {
        if (curX16Set.size === 0 || curX16Set.has(X16_UNKNOWN)) {
          return {
            ok: false,
            code: "abi-seam-unknown-syscall",
            chunkName: chunk.name,
            offset: off,
            message: `svc in '${chunk.name}' at +0x${off.toString(16)} lacks a statically constant Darwin BSD syscall number in x16`,
          };
        }
        for (const num of curX16Set) {
          if (num !== X16_INHERITED) {
            const allowed = num >= 0 ? DARWIN_BSD_SYSCALL_NAMES.has(num) : DARWIN_MACH_TRAP_NAMES.has(num);
            if (!allowed) {
              return {
                ok: false,
                code: "abi-seam-unknown-syscall",
                chunkName: chunk.name,
                offset: off,
                message: `svc in '${chunk.name}' at +0x${off.toString(16)} uses unallowlisted Darwin syscall/trap #${String(num)}`,
              };
            }
            chunkSyscalls.add(num);
            allSyscalls.add(num);
          }
        }
      }

      // 2. Check `ret` invariants:
      //    - ONLY plain `ret` targeting `x30` is permitted (`ret xN` for N != 30 is rejected).
      //    - Entry `x30` and all callee-saved registers must be preserved with balanced SP (`curDepth === 0`).
      const isRet = insn.branchKind === "ret" || insn.opName === "ret";
      if (isRet) {
        if (insn.readsRegs.length !== 1 || insn.readsRegs[0] !== "x30") {
          return {
            ok: false,
            code: "abi-seam-unknown-call",
            chunkName: chunk.name,
            offset: off,
            message: `ret in '${chunk.name}' at +0x${off.toString(16)} targets non-x30 register (${insn.readsRegs.join(",")})`,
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

      // 3. Compute next abstract state.
      let nextDepth = curDepth;
      let nextX16Set = new Set<number>(curX16Set);
      const nextPres = new Set<string>(curPres);
      const nextSaved = new Map<number, string>(curSaved);
      const nextSpDerived = new Set<string>(curSpDerived);
      const nextSpDerivedSlots = new Set<number>(curSpDerivedSlots);
      let nextSpDerivedEscaped = curSpDerivedEscaped;

      // Update SP depth from stack arithmetic or pre/post-indexed SP load/store.
      // Fail closed on ANY other instruction that writes `sp` (e.g. `mov sp, x0` / `add sp, sp, x0`).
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
          // decodeArm64Leaf sets `immediate` to signed SP writeback delta (e.g. -16 for pre, +16 for post).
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

      // If stack shrank, drop saved callee-saved slots freed below SP (they may be clobbered),
      // while RETAINING spilled stack-pointer provenance in `nextSpDerivedSlots` because the
      // spilled pointer bytes remain in stack memory and can be reloaded if the slot is recycled.
      if (nextDepth < curDepth) {
        for (const [slotDepth] of nextSaved) {
          if (slotDepth > nextDepth) nextSaved.delete(slotDepth);
        }
      }

      // Track stack-derived pointer registers conservatively across `add`/`sub`/`mov`/`orr`/ALU copies
      // AND across memory spills/reloads (`spDerivedSlots` for SP-relative spills, `spDerivedEscaped`
      // once an SP-derived pointer is spilled to non-SP or indexed memory).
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

      // Detect whether any memory load may reload a previously spilled SP-derived pointer.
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

      // FIRST invalidate EVERY saved 8-byte stack slot overlapped by ANY memory write (including 128-bit
      // NEON `str q` / `stp q, q`, partial stores, indexed SP stores, and SP-derived pointer stores),
      // and propagate stack-pointer provenance into spilled stack slots or escaped memory.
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
            const wWidth = ma.width > 0 ? ma.width : 16;
            const hi = curDepth - ma.disp;
            const lo = curDepth - ma.disp - (wWidth - 1);
            for (const [slotDepth] of nextSaved) {
              // Saved 8-byte GPR slot occupies `[slotDepth - 7, slotDepth]` in depth coordinates.
              if (slotDepth >= lo && slotDepth - 7 <= hi) {
                nextSaved.delete(slotDepth);
              }
            }
            if (storesSpDerivedData) {
              if (wWidth <= 64 && lo >= -4096 && hi <= 4096) {
                for (let d = lo; d <= hi; d++) nextSpDerivedSlots.add(d);
              } else {
                nextSpDerivedEscaped = true;
              }
            } else if (
              ma.kind === "write" &&
              ma.width > 0 &&
              !insn.opName.startsWith("stx") &&
              !insn.opName.startsWith("stlx")
            ) {
              for (let d = lo; d <= hi; d++) nextSpDerivedSlots.delete(d);
            }
          }
        } else {
          if (
            (ma.base !== null && nextSpDerived.has(normArm64Gpr(ma.base))) ||
            (ma.index !== null && nextSpDerived.has(normArm64Gpr(ma.index)))
          ) {
            nextSaved.clear();
          }
          if (storesSpDerivedData || insn.readsRegs.includes("sp")) {
            nextSpDerivedEscaped = true;
          }
        }
      }

      // THEN record exact 64-bit GPR callee-saved spills (strictly `opWidth === 64`, never 128-bit NEON).
      const isSpStore =
        insn.memAccess.length > 0 &&
        insn.memAccess.every((m) => m.kind === "write" && m.base === "sp" && m.index === null);
      if (isSpStore && insn.opWidth === 64 && (insn.opName === "str" || insn.opName === "stp")) {
        const ma = insn.memAccess[0]!;
        const slotDepth0 = curDepth - ma.disp;
        const storedRegs: string[] = [];
        for (let ri = 0; ri < insn.readsRegs.length; ri++) {
          const r = insn.readsRegs[ri]!;
          if (r !== "sp") storedRegs.push(r);
        }
        if (insn.opName === "stp" && storedRegs.length === 2) {
          const r0 = normArm64Gpr(storedRegs[0]!);
          const r1 = normArm64Gpr(storedRegs[1]!);
          if (isFull64BitArm64Reg(storedRegs[0]!) && isArm64CalleeSaved(r0) && curPres.has(r0)) {
            nextSaved.set(slotDepth0, r0);
          }
          if (isFull64BitArm64Reg(storedRegs[1]!) && isArm64CalleeSaved(r1) && curPres.has(r1)) {
            nextSaved.set(slotDepth0 - 8, r1);
          }
        } else if (insn.opName === "str" && storedRegs.length === 1) {
          const r0 = normArm64Gpr(storedRegs[0]!);
          if (isFull64BitArm64Reg(storedRegs[0]!) && isArm64CalleeSaved(r0) && curPres.has(r0)) {
            nextSaved.set(slotDepth0, r0);
          }
        }
      }

      // Track restores of callee-saved registers via non-indexed 64-bit SP `ldr`/`ldp`.
      const isSpLoad =
        insn.memAccess.length > 0 &&
        insn.memAccess.every((m) => m.kind === "read" && m.base === "sp" && m.index === null);
      const restoredRegs = new Set<string>();
      if (isSpLoad && insn.opWidth === 64 && (insn.opName === "ldr" || insn.opName === "ldp")) {
        const ma = insn.memAccess[0]!;
        const slotDepth0 = curDepth - ma.disp;
        const loadedRegs: string[] = [];
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          const r = insn.writesRegs[wi]!;
          if (r !== "sp") loadedRegs.push(r);
        }
        if (insn.opName === "ldp" && loadedRegs.length === 2) {
          const r0 = normArm64Gpr(loadedRegs[0]!);
          const r1 = normArm64Gpr(loadedRegs[1]!);
          if (isFull64BitArm64Reg(loadedRegs[0]!) && curSaved.get(slotDepth0) === r0) {
            nextPres.add(r0);
            restoredRegs.add(r0);
          }
          if (isFull64BitArm64Reg(loadedRegs[1]!) && curSaved.get(slotDepth0 - 8) === r1) {
            nextPres.add(r1);
            restoredRegs.add(r1);
          }
        } else if (insn.opName === "ldr" && loadedRegs.length === 1) {
          const r0 = normArm64Gpr(loadedRegs[0]!);
          if (isFull64BitArm64Reg(loadedRegs[0]!) && curSaved.get(slotDepth0) === r0) {
            nextPres.add(r0);
            restoredRegs.add(r0);
          }
        }
      }

      // Any non-restore write to a callee-saved register drops its preserved status.
      // Any write to a register also drops its spDerived status unless this instruction propagated
      // spDerived into it (directly, via writeback of an spDerived base, or via reload of a spilled pointer).
      const propagatedSpDerived = !isMemLoad && readsSpOrDerived;
      const writebackBase =
        (insn.writeback === "pre" || insn.writeback === "post") &&
        insn.memAccess.length > 0 &&
        insn.memAccess[0]!.base !== null
          ? normArm64Gpr(insn.memAccess[0]!.base)
          : null;
      for (let wi = 0; wi < insn.writesRegs.length; wi++) {
        const raw = insn.writesRegs[wi]!;
        const r = normArm64Gpr(raw);
        if (r === "sp" || r === "xzr") continue;
        const keepsWritebackSpDerived = writebackBase === r && curSpDerived.has(r);
        if (propagatedSpDerived || keepsWritebackSpDerived || (loadMayReturnSpDerived && !restoredRegs.has(r))) {
          nextSpDerived.add(r);
        } else {
          nextSpDerived.delete(r);
        }
        if (isArm64CalleeSaved(r) && !restoredRegs.has(r)) {
          nextPres.delete(r);
        }
      }

      // Track x16 constant Darwin syscall / Mach trap number (`movz x16, #imm` or 64-bit `movn x16, #imm16`; any other write -> unknown).
      const writesX16 = insn.writesRegs.some((r) => normArm64Gpr(r) === "x16");
      if (writesX16) {
        if (insn.opName === "movz" && insn.immediate !== null && insn.writesRegs.includes("x16")) {
          nextX16Set = new Set<number>([insn.immediate]);
        } else if (insn.opName === "movn" && insn.writesRegs.includes("x16") && off + 3 < bytes.length) {
          const word =
            ((bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0);
          const sf = (word >>> 31) & 1;
          const hw = (word >>> 21) & 3;
          const imm16 = (word >>> 5) & 0xffff;
          if (sf === 1 && hw === 0) {
            nextX16Set = new Set<number>([-(imm16 + 1)]);
          } else {
            nextX16Set = new Set<number>([X16_UNKNOWN]);
          }
        } else {
          nextX16Set = new Set<number>([X16_UNKNOWN]);
        }
      }

      const checkX16InheritingTransfer = (
        absTarget: number,
        x16Vals: ReadonlySet<number>,
        kindLabel: string,
      ): VerifyDarwinAbiSeamFailure | null => {
        const targetChunk = chunkRanges.find((r) => r.start === absTarget);
        if (
          targetChunk !== undefined &&
          (targetChunk.name === "fd_syscall" ||
            targetChunk.name === "path1_mode_sys" ||
            targetChunk.name === "path2_sys")
        ) {
          if (x16Vals.size === 0 || x16Vals.has(X16_UNKNOWN)) {
            return {
              ok: false,
              code: "abi-seam-unknown-syscall",
              chunkName: chunk.name,
              offset: off,
              message: `${kindLabel} to '${targetChunk.name}' in '${chunk.name}' at +0x${off.toString(16)} lacks valid constant Darwin syscall in x16`,
            };
          }
          for (const num of x16Vals) {
            if (num < 0 || !DARWIN_BSD_SYSCALL_NAMES.has(num)) {
              return {
                ok: false,
                code: "abi-seam-unknown-syscall",
                chunkName: chunk.name,
                offset: off,
                message: `${kindLabel} to '${targetChunk.name}' in '${chunk.name}' at +0x${off.toString(16)} lacks valid constant Darwin syscall in x16`,
              };
            }
            chunkSyscalls.add(num);
            allSyscalls.add(num);
          }
        }
        return null;
      };

      // Direct `bl` calls: target MUST be a known shim chunk VA (or `core_main` from `_start`).
      // Callee follows AAPCS64 (preserves x19..x29, clobbers x0..x18 and x30!).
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
        const x16Err = checkX16InheritingTransfer(absTarget, nextX16Set, "direct call");
        if (x16Err !== null) return x16Err;
        // `bl` writes return address into `x30` (clobbering entry `x30`).
        // Preserve `x16` ONLY if the callee chunk (and all its transitive callees) statically never writes `x16`.
        nextPres.delete("x30");
        if (transitiveWritesX16.has(absTarget)) {
          nextX16Set = new Set<number>([X16_UNKNOWN]);
        }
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

      // Compute successor offsets (rejecting fallthrough past chunk end and verifying inter-chunk tail jumps!).
      const nextOff = off + insn.length;
      const isUncondJmp = insn.branchKind === "jmp";
      const isCondJmp = insn.branchKind === "jcc";
      // `svc #0x80` is terminal ONLY when EVERY path reaching it provably executes SYS_exit (1).
      const isExitSyscall =
        (insn.opClass === "syscall" || insn.opName === "svc") &&
        curX16Set.size === 1 &&
        curX16Set.has(1);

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
          // Inter-chunk tail jump: target must be a known chunk VA AND stack/callee-saved must be balanced!
          const absTarget = chunk.va + tgt;
          if (!knownJumpTargets.has(absTarget)) {
            return {
              ok: false,
              code: "abi-seam-unknown-call",
              chunkName: chunk.name,
              offset: off,
              message: `tail jump in '${chunk.name}' at +0x${off.toString(16)} targets unrecognized VA 0x${absTarget.toString(16)}`,
            };
          }
          if (!isEntryStart) {
            if (nextDepth !== 0) {
              return {
                ok: false,
                code: "abi-seam-unbalanced-tail-jmp",
                chunkName: chunk.name,
                offset: off,
                message: `tail jump in '${chunk.name}' at +0x${off.toString(16)} has unbalanced SP delta ${String(nextDepth)}`,
              };
            }
            if (!isAllCalleeSavedPreserved(nextPres)) {
              return {
                ok: false,
                code: "abi-seam-unbalanced-tail-jmp",
                chunkName: chunk.name,
                offset: off,
                message: `tail jump in '${chunk.name}' at +0x${off.toString(16)} clobbers callee-saved register(s)`,
              };
            }
          }
          const x16Err = checkX16InheritingTransfer(absTarget, nextX16Set, "tail jump");
          if (x16Err !== null) return x16Err;
        }
      } else if (isCondJmp) {
        if (!insnByOff.has(nextOff)) {
          return {
            ok: false,
            code: "abi-seam-fallthrough",
            chunkName: chunk.name,
            offset: off,
            message: `conditional branch in '${chunk.name}' at +0x${off.toString(16)} falls through past chunk end`,
          };
        }
        succs.push(nextOff);
        if (insn.branchTarget !== null) {
          const tgt = insn.branchTarget;
          if (insnByOff.has(tgt)) {
            succs.push(tgt);
          } else {
            // Inter-chunk conditional tail branch (e.g. `cbz x2, erange_ret` or `b.cs check_bsd_err`).
            const absTarget = chunk.va + tgt;
            if (!knownJumpTargets.has(absTarget)) {
              return {
                ok: false,
                code: "abi-seam-unknown-call",
                chunkName: chunk.name,
                offset: off,
                message: `conditional branch in '${chunk.name}' at +0x${off.toString(16)} targets unrecognized VA 0x${absTarget.toString(16)}`,
              };
            }
            if (!isEntryStart) {
              if (nextDepth !== 0) {
                return {
                  ok: false,
                  code: "abi-seam-unbalanced-tail-jmp",
                  chunkName: chunk.name,
                  offset: off,
                  message: `conditional tail branch in '${chunk.name}' at +0x${off.toString(16)} has unbalanced SP delta ${String(nextDepth)}`,
                };
              }
              if (!isAllCalleeSavedPreserved(nextPres)) {
                return {
                  ok: false,
                  code: "abi-seam-unbalanced-tail-jmp",
                  chunkName: chunk.name,
                  offset: off,
                  message: `conditional tail branch in '${chunk.name}' at +0x${off.toString(16)} clobbers callee-saved register(s)`,
                };
              }
            }
            const x16Err = checkX16InheritingTransfer(absTarget, nextX16Set, "conditional tail branch");
            if (x16Err !== null) return x16Err;
          }
        }
      } else {
        if (!insnByOff.has(nextOff)) {
          return {
            ok: false,
            code: "abi-seam-fallthrough",
            chunkName: chunk.name,
            offset: off,
            message: `instruction in '${chunk.name}' at +0x${off.toString(16)} falls through past chunk end`,
          };
        }
        succs.push(nextOff);
      }

      // Propagate abstract state to intra-chunk successors with sound set-union join for x16.
      for (let si = 0; si < succs.length; si++) {
        const s = succs[si]!;
        if (!depthAt.has(s)) {
          depthAt.set(s, nextDepth);
          x16SetAt.set(s, new Set<number>(nextX16Set));
          preservedAt.set(s, new Set<string>(nextPres));
          savedAt.set(s, new Map<number, string>(nextSaved));
          spDerivedAt.set(s, new Set<string>(nextSpDerived));
          spDerivedSlotsAt.set(s, new Set<number>(nextSpDerivedSlots));
          spDerivedEscapedAt.set(s, nextSpDerivedEscaped);
          queue.push(s);
        } else {
          if (depthAt.get(s)! !== nextDepth) {
            return {
              ok: false,
              code: "abi-seam-unbalanced-stack",
              chunkName: chunk.name,
              offset: s,
              message: `conflicting SP depths at +0x${s.toString(16)} in '${chunk.name}' (${String(depthAt.get(s)!)} vs ${String(nextDepth)})`,
            };
          }
          let changed = false;
          const prevX16Set = x16SetAt.get(s)!;
          for (const num of nextX16Set) {
            if (!prevX16Set.has(num)) {
              prevX16Set.add(num);
              changed = true;
            }
          }
          const prevPres = preservedAt.get(s)!;
          const joinedPres = intersectRegSets(prevPres, nextPres);
          if (!sameRegSet(prevPres, joinedPres)) {
            preservedAt.set(s, joinedPres);
            changed = true;
          }
          const prevSaved = savedAt.get(s)!;
          const joinedSaved = intersectSavedSlots(prevSaved, nextSaved);
          if (!sameSavedSlots(prevSaved, joinedSaved)) {
            savedAt.set(s, joinedSaved);
            changed = true;
          }
          const prevSpD = spDerivedAt.get(s)!;
          for (const r of nextSpDerived) {
            if (!prevSpD.has(r)) {
              prevSpD.add(r);
              changed = true;
            }
          }
          const prevSpSlots = spDerivedSlotsAt.get(s)!;
          for (const d of nextSpDerivedSlots) {
            if (!prevSpSlots.has(d)) {
              prevSpSlots.add(d);
              changed = true;
            }
          }
          const prevEscaped = spDerivedEscapedAt.get(s)!;
          if (!prevEscaped && nextSpDerivedEscaped) {
            spDerivedEscapedAt.set(s, true);
            changed = true;
          }
          if (changed) queue.push(s);
        }
      }
    }

    reports.push({
      name: chunk.name,
      va: chunk.va,
      bytes: bytes.length,
      provedSyscalls: Array.from(chunkSyscalls).sort((a, b) => a - b),
      calleeSavedPreserved: true,
      stackBalanced: true,
    });
  }

  if (totalBytes > DARWIN_MAX_TOTAL_SHIM_BYTES) {
    return {
      ok: false,
      code: "abi-seam-budget-exceeded",
      chunkName: "<total>",
      offset: 0,
      message: `Total audited Darwin shim bytes (${String(totalBytes)}) exceeds ceiling ${String(DARWIN_MAX_TOTAL_SHIM_BYTES)}`,
    };
  }

  const sortedAll = Array.from(allSyscalls).sort((a, b) => a - b);
  const digestHex = createHash("sha256")
    .update(
      `darwin-abi-seam|${String(reports.length)}|${String(totalBytes)}|${sortedAll.join(",")}`,
    )
    .digest("hex");

  return {
    ok: true,
    chunksVerified: reports.length,
    totalAuditedBytes: totalBytes,
    maxThunkBytes: maxThunk,
    allProvedSyscalls: sortedAll,
    chunks: reports,
    digestHex,
  };
}
