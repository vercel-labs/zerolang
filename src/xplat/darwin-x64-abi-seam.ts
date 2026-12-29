/**
 * Static Darwin x86-64 (`darwin-x86_64`) `--abi-seam` verifier.
 *
 * Proves every audited chunk in `DARWIN_X64_SHIM_CHUNKS`:
 *  - Decodes cleanly via `decodeLeaf` (x86-64), stays within `<= 128 B/chunk` and `<= 3,584 B`
 *    total, and resides inside `0x1000..0x1FFF` with zero VA overlaps.
 *  - Maintains exact stack balance (`rspDelta === 0`) and System V x86-64 callee-saved
 *    preservation (`rbx`, `rbp`, `r12`, `r13`, `r14`, `r15`) at every `ret` AND every
 *    inter-chunk tail `jmp`.
 *  - Invalidates overlapping saved-register stack slots on any non-push store to the stack.
 *  - Every `syscall` carries a statically proved constant Darwin x86-64 BSD syscall
 *    (`0x0200_0000 | bsd_num` in `DARWIN_BSD_SYSCALL_NAMES`) or Mach trap
 *    (`0x0100_0000 | trap_num` in `DARWIN_X64_MACH_TRAP_NAMES`) in `rax`.
 *  - Rejects indirect/unknown calls or jumps and fallthrough past chunk end fail-closed.
 */
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../arch/insn.ts";
import { decodeLeaf } from "../verify/decode-x64.ts";

import { DARWIN_BSD_SYSCALL_NAMES } from "./darwin-abi-seam.ts";
import {
  DARWIN_X64_LAYOUT,
  DARWIN_X64_MAX_THUNK_BYTES,
  DARWIN_X64_MAX_TOTAL_SHIM_BYTES,
  DARWIN_X64_SHIM_CHUNKS,
  parseDarwinX64ShimChunkBytes,
  type DarwinX64ShimChunk,
} from "./darwin-x64-shim.ts";
import { HOST_ABI_VERSION } from "./host-abi.ts";

const DARWIN_X64_BSD_CLASS = 0x0200_0000;
const DARWIN_X64_MACH_CLASS = 0x0100_0000;

/** Canonical Darwin x86-64 Mach trap numbers (`0x0100_0000 | trap_num` in `rax`). */
export const DARWIN_X64_MACH_TRAP_NAMES: ReadonlyMap<number, string> = new Map<number, string>([
  [3, "mach_absolute_time_trap"],
  [89, "mach_timebase_info_trap"],
]);

export type DarwinX64AbiSeamChunkReport = {
  readonly name: string;
  readonly va: number;
  readonly slotIndex: number;
  readonly bytes: number;
  readonly syscalls: readonly number[];
};

export type VerifyDarwinX64AbiSeamSuccess = {
  readonly ok: true;
  readonly totalBytes: number;
  readonly maxChunkBytes: number;
  readonly chunks: readonly DarwinX64AbiSeamChunkReport[];
  readonly allSyscalls: readonly number[];
  readonly proofDigest: string;
};

export type VerifyDarwinX64AbiSeamFailure = {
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

export type VerifyDarwinX64AbiSeamResult =
  | VerifyDarwinX64AbiSeamSuccess
  | VerifyDarwinX64AbiSeamFailure;

const X64_CALLEE_SAVED: readonly string[] = ["rbx", "rbp", "r12", "r13", "r14", "r15"];

function normX64Reg(reg: string): string {
  if (reg === "eax" || reg === "ax" || reg === "al" || reg === "ah") return "rax";
  if (reg === "ebx" || reg === "bx" || reg === "bl" || reg === "bh") return "rbx";
  if (reg === "ecx" || reg === "cx" || reg === "cl" || reg === "ch") return "rcx";
  if (reg === "edx" || reg === "dx" || reg === "dl" || reg === "dh") return "rdx";
  if (reg === "esi" || reg === "si" || reg === "sil") return "rsi";
  if (reg === "edi" || reg === "di" || reg === "dil") return "rdi";
  if (reg === "ebp" || reg === "bp" || reg === "bpl") return "rbp";
  if (reg === "esp" || reg === "sp" || reg === "spl") return "rsp";
  if (reg.startsWith("r") && (reg.endsWith("d") || reg.endsWith("w") || reg.endsWith("b"))) {
    const base = reg.slice(0, -1);
    if (/^r(?:[89]|1[0-5])$/.test(base)) return base;
  }
  return reg;
}

function isX64CalleeSaved(reg: string): boolean {
  return X64_CALLEE_SAVED.includes(reg);
}

function isAllX64CalleePreserved(pres: ReadonlySet<string>): boolean {
  for (let i = 0; i < X64_CALLEE_SAVED.length; i++) {
    if (!pres.has(X64_CALLEE_SAVED[i]!)) return false;
  }
  return true;
}

const RAX_UNKNOWN = -1;

type X64SeamState = {
  readonly depth: number;
  readonly raxSet: ReadonlySet<number>;
  readonly preserved: ReadonlySet<string>;
  readonly savedSlots: ReadonlyMap<number, string>;
};

function intersectStringSets(a: ReadonlySet<string>, b: ReadonlySet<string>): Set<string> {
  const out = new Set<string>();
  for (const x of a) if (b.has(x)) out.add(x);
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
  for (const [k, v] of a) if (b.get(k) === v) out.set(k, v);
  return out;
}

function stateEquals(a: X64SeamState, b: X64SeamState): boolean {
  if (
    a.depth !== b.depth ||
    a.raxSet.size !== b.raxSet.size ||
    a.preserved.size !== b.preserved.size ||
    a.savedSlots.size !== b.savedSlots.size
  ) {
    return false;
  }
  for (const x of a.raxSet) if (!b.raxSet.has(x)) return false;
  for (const x of a.preserved) if (!b.preserved.has(x)) return false;
  for (const [k, v] of a.savedSlots) if (b.savedSlots.get(k) !== v) return false;
  return true;
}

function isKnownDarwinX64Syscall(raxVal: number): boolean {
  if (raxVal < 0) return false;
  const cls = raxVal & 0xff00_0000;
  const num = raxVal & 0x00ff_ffff;
  if (cls === DARWIN_X64_BSD_CLASS) return DARWIN_BSD_SYSCALL_NAMES.has(num);
  if (cls === DARWIN_X64_MACH_CLASS) return DARWIN_X64_MACH_TRAP_NAMES.has(num);
  return false;
}

/**
 * Statically verifies every audited Darwin x86-64 shim chunk against the System V x86-64
 * ABI seam and Darwin XNU BSD/Mach syscall numbering.
 */
export function verifyDarwinX64AbiSeam(
  chunks: readonly DarwinX64ShimChunk[] = DARWIN_X64_SHIM_CHUNKS,
): VerifyDarwinX64AbiSeamResult {
  const knownJumpTargets = new Set<number>([DARWIN_X64_LAYOUT.coreVa]);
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
      bytes = parseDarwinX64ShimChunkBytes(chunk);
    } catch (err) {
      return {
        ok: false,
        code: "abi-seam-decode-failed",
        chunkName: chunk.name,
        offset: 0,
        message: err instanceof Error ? err.message : String(err),
      };
    }
    if (bytes.length === 0) {
      return {
        ok: false,
        code: "abi-seam-decode-failed",
        chunkName: chunk.name,
        offset: 0,
        message: `chunk '${chunk.name}' is empty`,
      };
    }
    if (bytes.length > DARWIN_X64_MAX_THUNK_BYTES) {
      return {
        ok: false,
        code: "abi-seam-size-exceeded",
        chunkName: chunk.name,
        offset: 0,
        message: `chunk '${chunk.name}' (${String(bytes.length)} B) exceeds ${String(DARWIN_X64_MAX_THUNK_BYTES)} B ceiling`,
      };
    }
    if (chunk.va < 0x1000 || chunk.va + bytes.length > 0x2000) {
      return {
        ok: false,
        code: "abi-seam-va-out-of-range",
        chunkName: chunk.name,
        offset: 0,
        message: `chunk '${chunk.name}' at 0x${chunk.va.toString(16)}..0x${(chunk.va + bytes.length).toString(16)} lies outside 0x1000..0x1FFF`,
      };
    }
    const dec = decodeLeaf(bytes);
    if (!dec.ok) {
      return {
        ok: false,
        code: "abi-seam-decode-failed",
        chunkName: chunk.name,
        offset: dec.offset,
        message: `decodeLeaf failed in '${chunk.name}': ${dec.message}`,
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

  if (totalBytes > DARWIN_X64_MAX_TOTAL_SHIM_BYTES) {
    return {
      ok: false,
      code: "abi-seam-size-exceeded",
      chunkName: "<total>",
      offset: 0,
      message: `total Darwin x86-64 shim bytes (${String(totalBytes)} B) exceed ${String(DARWIN_X64_MAX_TOTAL_SHIM_BYTES)} B ceiling`,
    };
  }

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
  const reports: DarwinX64AbiSeamChunkReport[] = [];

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

    const stateAt = new Map<number, X64SeamState>();
    stateAt.set(0, {
      depth: 0,
      raxSet: new Set<number>([RAX_UNKNOWN]),
      preserved: new Set<string>(X64_CALLEE_SAVED),
      savedSlots: new Map<number, string>(),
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
      const curRax = st.raxSet;
      const curPres = st.preserved;
      const curSaved = st.savedSlots;

      // 1. Validate `syscall` carries statically proved Darwin BSD/Mach number in rax.
      const isSyscall = insn.opClass === "syscall" || insn.opName === "syscall";
      if (isSyscall) {
        if (curRax.size === 0 || curRax.has(RAX_UNKNOWN)) {
          return {
            ok: false,
            code: "abi-seam-unknown-syscall",
            chunkName: chunk.name,
            offset: off,
            message: `syscall in '${chunk.name}' at +0x${off.toString(16)} lacks statically proved Darwin x86-64 syscall number in rax`,
          };
        }
        for (const num of curRax) {
          if (!isKnownDarwinX64Syscall(num)) {
            return {
              ok: false,
              code: "abi-seam-unknown-syscall",
              chunkName: chunk.name,
              offset: off,
              message: `syscall in '${chunk.name}' at +0x${off.toString(16)} uses unlisted Darwin x86-64 syscall 0x${num.toString(16)}`,
            };
          }
          chunkSyscalls.add(num);
          allSyscalls.add(num);
        }
      }

      // 2. Validate `ret` stack balance & callee-saved preservation.
      const isRet = insn.opClass === "ret" || insn.branchKind === "ret";
      if (isRet && !isEntryStart) {
        if (curDepth !== 0) {
          return {
            ok: false,
            code: "abi-seam-unbalanced-stack",
            chunkName: chunk.name,
            offset: off,
            message: `ret in '${chunk.name}' at +0x${off.toString(16)} has unbalanced RSP delta ${String(curDepth)}`,
          };
        }
        if (!isAllX64CalleePreserved(curPres)) {
          return {
            ok: false,
            code: "abi-seam-callee-clobber",
            chunkName: chunk.name,
            offset: off,
            message: `ret in '${chunk.name}' at +0x${off.toString(16)} clobbers System V callee-saved register(s)`,
          };
        }
      }

      // 3. Advance abstract state.
      let nextDepth = curDepth;
      let nextRax = new Set<number>(curRax);
      const nextPres = new Set<string>(curPres);
      const nextSaved = new Map<number, string>(curSaved);

      if (insn.opName === "push") {
        nextDepth = curDepth + 8;
        const pushed = insn.readsRegs.filter((r) => normX64Reg(r) !== "rsp");
        if (pushed.length === 1) {
          const reg = normX64Reg(pushed[0]!);
          if (isX64CalleeSaved(reg) && curPres.has(reg)) {
            nextSaved.set(nextDepth, reg);
          }
        }
      } else if (insn.opName === "pop") {
        nextDepth = curDepth - 8;
        const popped = insn.writesRegs.filter((r) => normX64Reg(r) !== "rsp");
        if (popped.length === 1) {
          const reg = normX64Reg(popped[0]!);
          if (curSaved.get(curDepth) === reg) {
            nextPres.add(reg);
          } else if (isX64CalleeSaved(reg)) {
            nextPres.delete(reg);
          }
        }
        for (const [d] of nextSaved) {
          if (d > nextDepth) nextSaved.delete(d);
        }
      } else if (insn.writesRegs.some((r) => normX64Reg(r) === "rsp")) {
        if (insn.opName === "sub" && insn.immediate !== null) {
          nextDepth = curDepth + insn.immediate;
        } else if (insn.opName === "add" && insn.immediate !== null) {
          nextDepth = curDepth - insn.immediate;
          for (const [d] of nextSaved) if (d > nextDepth) nextSaved.delete(d);
        } else if (isEntryStart && insn.opName === "and") {
          // `_start` aligns RSP to 16 B before calling `_start_init` / `core_main`.
          nextDepth = curDepth;
        } else if (insn.branchKind !== "call" && !isRet) {
          return {
            ok: false,
            code: "abi-seam-unbalanced-stack",
            chunkName: chunk.name,
            offset: off,
            message: `untracked write to RSP ('${insn.opName}') in '${chunk.name}' at +0x${off.toString(16)}`,
          };
        }
      }

      // Any non-push stack write invalidates overlapping saved slots.
      if (insn.opName !== "push") {
        for (let mi = 0; mi < insn.memAccess.length; mi++) {
          const ma = insn.memAccess[mi]!;
          if (ma.kind !== "write" && ma.kind !== "readwrite") continue;
          if (ma.base === "rsp" || ma.base === "rbp") {
            nextSaved.clear();
          }
        }
      }

      // Track callee-saved register clobbers (excluding `pop` which was handled above).
      if (insn.opName !== "pop") {
        for (let wi = 0; wi < insn.writesRegs.length; wi++) {
          const nr = normX64Reg(insn.writesRegs[wi]!);
          if (isX64CalleeSaved(nr)) {
            nextPres.delete(nr);
          }
        }
      }

      // Track `rax` syscall number (`mov eax/rax, imm32` sets exact constant; any other write -> UNKNOWN).
      const writesRax = insn.writesRegs.some((r) => normX64Reg(r) === "rax");
      if (writesRax) {
        if (insn.opName === "mov" && insn.immediate !== null && insn.readsRegs.length === 0) {
          nextRax = new Set<number>([insn.immediate >>> 0]);
        } else {
          nextRax = new Set<number>([RAX_UNKNOWN]);
        }
      }

      // Direct `call`: target must be a known shim chunk VA (or core_main from _start).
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
        nextRax = new Set<number>([RAX_UNKNOWN]);
      }

      // Successors & inter-chunk tail-jump checks.
      const nextOff = off + insn.length;
      const isUncondJmp = insn.branchKind === "jmp";
      const isCondJmp = insn.branchKind === "jcc";
      const isExitSyscall = isSyscall && curRax.size === 1 && curRax.has(DARWIN_X64_BSD_CLASS | 1);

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
                message: `tail jump in '${chunk.name}' at +0x${off.toString(16)} has unbalanced RSP delta ${String(nextDepth)}`,
              };
            }
            if (!isAllX64CalleePreserved(nextPres)) {
              return {
                ok: false,
                code: "abi-seam-callee-clobber",
                chunkName: chunk.name,
                offset: off,
                message: `tail jump in '${chunk.name}' at +0x${off.toString(16)} clobbers callee-saved register(s)`,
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
            message: `conditional jump without target in '${chunk.name}' at +0x${off.toString(16)}`,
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
          if (!isEntryStart && (nextDepth !== 0 || !isAllX64CalleePreserved(nextPres))) {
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
            message: `conditional jump in '${chunk.name}' at +0x${off.toString(16)} falls through past chunk end`,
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

      const nextState: X64SeamState = {
        depth: nextDepth,
        raxSet: nextRax,
        preserved: nextPres,
        savedSlots: nextSaved,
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
          const joined: X64SeamState = {
            depth: prev.depth,
            raxSet: unionNumberSets(prev.raxSet, nextState.raxSet),
            preserved: intersectStringSets(prev.preserved, nextState.preserved),
            savedSlots: intersectSavedSlots(prev.savedSlots, nextState.savedSlots),
          };
          if (!stateEquals(prev, joined)) {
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
          target: "darwin-x86_64",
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
