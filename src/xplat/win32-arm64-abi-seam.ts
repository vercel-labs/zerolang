/**
 * Static Windows ARM64 (`win32-aarch64`) `--abi-seam` verifier and minimal `KERNEL32.dll`
 * import allowlist derivation for Phase 9 (`PR 9/15`).
 *
 * Fail-closed static invariants enforced over every audited Win64 ARM64 shim chunk:
 *  - Every chunk lies inside `0x1000..0x1FFF`, is 4-byte aligned, stays within
 *    `<= 128 B/thunk` and `<= 3,072 B` total, and decodes cleanly via `decodeArm64Leaf`
 *    (plus pinned IAT `blr x16` = `0xD63F0200` ONLY).
 *  - `x18` (Windows ARM64 TEB) is NEVER read or written anywhere in the shim.
 *  - Indirect jump/call fail-closed: ALL `br` (`jmp_indirect`) are rejected, and `blr x16`
 *    is accepted ONLY when CFG dataflow proves `x16` holds a pinned `KERNEL32.dll` IAT entry
 *    loaded via `adrp x16, 0x1C000; ldr x16, [x16, #slotOff]` without intervening clobber.
 *  - Full Windows ARM64 callee-saved register preservation: `x19..x28`, `x29`, `x30`, AND
 *    SIMD/FP `v8..v15` (`d8..d15` low 64 bits) must remain untouched or be restored via
 *    canonical prolog/epilog.
 *  - Saved frame-slot integrity: tracks saved FP/LR/callee-saved stack slots `[0, savedEnd)`
 *    and static pointer provenance across every CFG path; any store (direct, indexed, or
 *    aliased) or call whose output buffer may overlap saved stack slots fails closed.
 *  - CFG worklist frame-restoration check: every path to every `ret` in a framed chunk must
 *    traverse the exact canonical epilog matching its `.xdata` unwind kind (`FRAME_ACTIVE ->
 *    SP_RESTORED -> [REGS_RESTORED ->] READY_RET`).
 *  - Leaf chunks never modify `sp`, `x19..x28`, `x29`, `x30`, or `v8..v15`, never issue
 *    `bl`/`blr`, and store only through proved `adrp`-derived non-stack pointers.
 *  - No fallthrough past chunk end; every direct branch lands on a valid instruction offset
 *    within the chunk, and every `bl` lands on an allowed shim helper or `core_main`.
 */
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../verify/decode-x64.ts";
import { decodeArm64Leaf } from "../verify/decode-arm64.ts";
import { HOST_ABI_VERSION, resolveAllowedHostSlots } from "./host-abi.ts";
import {
  WIN32_ARM64_BCRYPT_IAT_RVA,
  WIN32_ARM64_BCRYPT_IMPORTS,
  WIN32_ARM64_KERNEL32_IMPORTS,
  WIN32_ARM64_LAYOUT,
  WIN32_ARM64_MAX_AUDITED_THUNK_BYTES,
  WIN32_ARM64_MAX_TOTAL_AUDITED_SHIM_BYTES,
  WIN32_ARM64_SHIM_CHUNKS,
  WIN32_ARM64_WS2_32_IAT_RVA,
  WIN32_ARM64_WS2_32_IMPORTS,
  parseWin32Arm64ShimChunkBytes,
  type Win32Arm64ShimChunk,
  type Win32Arm64ShimUnwindKind,
} from "./win32-arm64-shim.ts";

/** Fixed startup/teardown `KERNEL32.dll` imports required by `_start` and `veh_handler`. */
export const FIXED_WIN32_ARM64_STARTUP_IMPORTS: readonly string[] = [
  "AddVectoredExceptionHandler",
  "ExitProcess",
  "GetCommandLineW",
  "GetStdHandle",
  "IsDebuggerPresent",
  "SetErrorMode",
  "TerminateProcess",
  "VirtualProtect",
  "WideCharToMultiByte",
];

/** Minimal `KERNEL32.dll` / `bcrypt.dll` / `WS2_32.dll` imports executed by each implemented Phase 12 Core+FS+Net slot (`0..32`). */
export const WIN32_ARM64_SLOT_IMPORTS: ReadonlyMap<number, readonly string[]> = new Map<number, readonly string[]>([
  [0, ["ExitProcess"]],
  [1, ["ReadFile", "GetLastError", "recv", "WSAGetLastError"]],
  [2, ["WriteFile", "GetLastError", "send", "WSAGetLastError"]],
  [3, ["CloseHandle", "FindClose", "GetLastError", "closesocket", "WSAGetLastError"]],
  [4, ["VirtualAlloc"]],
  [5, ["VirtualFree"]],
  [6, ["QueryPerformanceCounter", "QueryPerformanceFrequency"]],
  [7, ["GetSystemTimePreciseAsFileTime"]],
  [8, ["CloseHandle", "CreateWaitableTimerExW", "SetWaitableTimer", "Sleep", "WaitForSingleObject"]],
  [9, ["BCryptGenRandom"]],
  [10, []],
  [11, []],
  [12, ["CloseHandle", "CreateFileW", "GetLastError", "MultiByteToWideChar"]],
  [13, ["GetFileAttributesExW", "GetLastError", "MultiByteToWideChar"]],
  [14, ["GetFileInformationByHandle", "GetLastError"]],
  [15, ["FindClose", "FindFirstFileW", "GetFileAttributesExW", "GetLastError", "MultiByteToWideChar"]],
  [16, ["FindNextFileW", "GetLastError", "WideCharToMultiByte"]],
  [17, ["CloseHandle", "FindClose", "GetLastError", "closesocket", "WSAGetLastError"]],
  [18, ["CreateDirectoryW", "GetLastError", "MultiByteToWideChar"]],
  [19, ["DeleteFileW", "GetLastError", "MultiByteToWideChar", "RemoveDirectoryW"]],
  [20, ["GetLastError", "MoveFileExW", "MultiByteToWideChar"]],
  [21, ["CreateHardLinkW", "CreateSymbolicLinkW", "GetLastError", "MultiByteToWideChar"]],
  [22, ["CloseHandle", "CreateFileW", "GetLastError", "MultiByteToWideChar", "SetFileTime"]],
  [23, ["GetCurrentDirectoryW", "GetLastError", "WideCharToMultiByte"]],
  [24, ["GetFileAttributesExW", "GetLastError", "MultiByteToWideChar", "SetFileAttributesW"]],
  [25, ["GetLastError", "SetFilePointerEx"]],
  [26, ["WSAStartup", "socket", "ioctlsocket", "bind", "listen", "closesocket", "WSAGetLastError"]],
  [27, ["accept", "ioctlsocket", "closesocket", "WSAGetLastError"]],
  [28, ["WSAStartup", "socket", "ioctlsocket", "connect", "closesocket", "WSAGetLastError"]],
  [29, ["shutdown", "WSAGetLastError"]],
  [30, []],
  [31, []],
  [32, ["WSAPoll", "Sleep", "WSAGetLastError"]],
]);

/** Maps IAT byte offset relative to `0x1C000` -> canonical imported Win32 API name. */
function buildArm64IatOffsetMap(): ReadonlyMap<number, string> {
  const map = new Map<number, string>();
  for (let i = 0; i < WIN32_ARM64_KERNEL32_IMPORTS.length; i++) {
    map.set(i * 8, WIN32_ARM64_KERNEL32_IMPORTS[i]!);
  }
  const bcBaseOff = WIN32_ARM64_BCRYPT_IAT_RVA - WIN32_ARM64_LAYOUT.iatRva;
  for (let i = 0; i < WIN32_ARM64_BCRYPT_IMPORTS.length; i++) {
    map.set(bcBaseOff + i * 8, WIN32_ARM64_BCRYPT_IMPORTS[i]!);
  }
  const wsBaseOff = WIN32_ARM64_WS2_32_IAT_RVA - WIN32_ARM64_LAYOUT.iatRva;
  for (let i = 0; i < WIN32_ARM64_WS2_32_IMPORTS.length; i++) {
    map.set(wsBaseOff + i * 8, WIN32_ARM64_WS2_32_IMPORTS[i]!);
  }
  return map;
}
const ARM64_IAT_NAME_BY_OFF: ReadonlyMap<number, string> = buildArm64IatOffsetMap();

export type DerivedWin32Arm64ImportAllowlist = {
  readonly ok: true;
  readonly hostAbiVersion: string;
  readonly allowedSlotIndices: readonly number[];
  readonly importNames: readonly string[];
  readonly digestHex: string;
};

export type DeriveWin32Arm64ImportError = {
  readonly ok: false;
  readonly code: "invalid-host-slots";
  readonly message: string;
};

export function deriveWin32Arm64ImportAllowlist(
  allowedHostSlots: readonly string[],
): DerivedWin32Arm64ImportAllowlist | DeriveWin32Arm64ImportError {
  const resolved = resolveAllowedHostSlots(allowedHostSlots);
  if (!resolved.ok) {
    return { ok: false, code: "invalid-host-slots", message: resolved.message };
  }
  const names = new Set<string>();
  for (let i = 0; i < FIXED_WIN32_ARM64_STARTUP_IMPORTS.length; i++) {
    names.add(FIXED_WIN32_ARM64_STARTUP_IMPORTS[i]!);
  }
  const slotIndices: number[] = [];
  for (let i = 0; i < resolved.slots.length; i++) {
    const idx = resolved.slots[i]!.index;
    slotIndices.push(idx);
    const list = WIN32_ARM64_SLOT_IMPORTS.get(idx);
    if (list) {
      for (let j = 0; j < list.length; j++) {
        names.add(list[j]!);
      }
    }
  }
  const sortedNames = Array.from(names).sort();
  const digestHex = createHash("sha256")
    .update(`win32-aarch64:${HOST_ABI_VERSION}:` + sortedNames.join(","))
    .digest("hex");
  return {
    ok: true,
    hostAbiVersion: HOST_ABI_VERSION,
    allowedSlotIndices: slotIndices,
    importNames: sortedNames,
    digestHex,
  };
}

export type VerifyWin32Arm64AbiSeamOptions = {
  readonly allowedHostSlots: readonly string[];
  readonly chunks?: readonly Win32Arm64ShimChunk[];
};

export type Win32Arm64ChunkAudit = {
  readonly name: string;
  readonly rva: number;
  readonly slotIndex: number;
  readonly kind: "audited_os_thunk" | "self_verified";
  readonly byteLength: number;
  readonly unwind: Win32Arm64ShimUnwindKind;
  readonly importsCalled: readonly string[];
};

export type VerifyWin32Arm64AbiSeamResult =
  | {
      readonly ok: true;
      readonly target: "win32-aarch64";
      readonly totalAuditedBytes: number;
      readonly totalSelfVerifiedBytes: number;
      readonly maxThunkBytes: number;
      readonly activeChunks: readonly Win32Arm64ChunkAudit[];
      readonly observedImports: readonly string[];
      readonly allowedImports: readonly string[];
      readonly importAllowlistDigest: string;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly chunk: string;
      readonly offset: number;
      readonly message: string;
    };

const BLR_X16_WORD = 0xd63f0200;

/**
 * Windows ARM64 callee-saved registers:
 *   - GPRs `x19..x28`
 *   - SIMD/FP `v8..v15` (low 64 bits `d8..d15`, plus any alias `q8..q15`, `s8..s15`, `h8..h15`, `b8..b15`)
 */
const CALLEE_SAVED_REGS: ReadonlySet<string> = new Set([
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
  "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
  "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
  "q8", "q9", "q10", "q11", "q12", "q13", "q14", "q15",
  "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15",
  "h8", "h9", "h10", "h11", "h12", "h13", "h14", "h15",
  "b8", "b9", "b10", "b11", "b12", "b13", "b14", "b15",
]);

const CALLER_SAVED_GPRS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
];

type DecodedShimItem =
  | { readonly kind: "insn"; readonly off: number; readonly rva: number; readonly ins: DecodedInsn }
  | { readonly kind: "blr_x16"; readonly off: number; readonly rva: number };

// Abstract frame state for CFG worklist verification of framed chunks:
// 0 = FRAME_ACTIVE, 1 = SP_RESTORED (`mov sp, x29`), 2 = REGS_RESTORED (`ldp x19, x20`), 3 = READY_RET (`ldp x29, x30`)
type FrameState = 0 | 1 | 2 | 3;

// Abstract x16 IAT provenance:
// -2 = unknown/unpinned, -1 = holds IAT page (0x1C000), >= 0 = holds pinned IAT slot byte offset from 0x1C000
type X16IatState = number;

// Static pointer provenance for saved-slot integrity verification:
//   "non-stack": derived solely from `adrp`/`adr` + constant/masked-small arithmetic (points inside PE sections, disjoint from stack)
//   "stack-local-safe": points strictly to `[sp + off]` where `savedEnd <= off && off + 8 <= expectedFrameBytes`
//   "null": statically proved constant 0 (NULL pointer)
//   "unknown": may alias saved stack slots (fail closed on stores & call output pointers)
type RegOrigin =
  | "non-stack"
  | "caller-checked-disjoint"
  | "caller-arg"
  | "stack-local-safe"
  | "stack-saved"
  | "null"
  | "null-or-non-stack"
  | "unknown";

// Abstract state per (instruction index, frameState) using monotone lattice joins.
type CfgState = {
  x16: X16IatState;
  /** Proved constant minimum byte length checked on `checkedOutPtrReg` by `check_out_buf` (0 if dynamic). */
  outBufCheckedMinLen: number;
  /** Constant small immediate currently held in `x2` (0 if unknown), captured on `bl check_out_buf`. */
  x2ConstLen: number;
  /** Local 32-bit stack slot `[sp, #disp]` from which `w2` was loaded (for `lsl x2, x2, #4` -> `max * 16`). */
  x2CountSlot: number | null;
  /** Local 32-bit stack slot `[sp, #disp]` whose value was shifted `<< 4` into `x2` (`max * 16`). */
  x2ScaledCountSlot: number | null;
  /** Local 32-bit stack slot `[sp, #disp]` from which `w1` was loaded (couples `w1=max` to `check_out_buf(out, max*16)`). */
  w1CountSlot: number | null;
  /** Pending checked length from `bl check_out_buf` before `cbz`/`cbnz x0`. */
  pendingOutBufLen: number;
  /** Pending count-coupled slot from `bl check_out_buf(x1, max * 16)` before `cbz`/`cbnz x0`. */
  pendingCheckedCountSlot: number | null;
  /** True immediately after `bl check_out_buf` before `cbz`/`cbnz x0` branches on its return value. */
  pendingOutBufCheck: boolean;
  /** Local spill slot (`< 0x20`) from which `x1` was loaded before `bl check_out_buf`, pending `cbz`/`cbnz x0`. */
  pendingCheckedSpillSlot: number | null;
  /** True when `x3` holds constant `0x7fffffff` for clamping `x2` downward via `csel`. */
  x3IsMaxInt32: boolean;
  /** True when NZCV flags hold the exact 64-bit unsigned comparison `cmp x2, x3` with no intervening mutation. */
  flagsCmpX2X3: boolean;
  regOrigins: Map<string, RegOrigin>;
  /** Local spill slot (`< 0x20`) from which a `caller-arg` GPR was loaded (invalidated on reg or slot overwrite). */
  regSpillSlot: Map<string, number>;
  /** Proven constant checked byte length (`> 0`) carried in a GPR from a verified spill reload. */
  regCheckedMinLen: Map<string, number>;
  /** Proven `max * 16` count slot carried in a GPR from a verified spill reload. */
  regCheckedCountSlot: Map<string, number>;
  /** Pointer origins spilled into framed local stack slots `[savedEnd, expectedFrameBytes)`. */
  spilledOrigins: Map<number, RegOrigin>;
  /** Proven constant checked byte length (`> 0`) associated with a spilled pointer at `[sp, #off]`. */
  spilledCheckedMinLen: Map<number, number>;
  /** Proven `max * 16` count slot associated with a spilled pointer at `[sp, #off]`. */
  spilledCheckedCountSlot: Map<number, number>;
  /** GPRs statically proved to hold an unsigned value `<= 0xfff`, mapped to their upper bound. */
  smallBoundedRegs: Map<string, number>;
  /** Register currently holding the `check_out_buf`-verified pointer (e.g. `"x1"` -> `"x4"` via `mov x4, x1`). */
  checkedOutPtrReg: string | null;
  /** Register currently holding the `check_out_buf`-verified length (e.g. `"x2"` -> `"x5"` via `mov x5, x2`). */
  checkedOutLenReg: string | null;
};

function cloneCfgState(s: CfgState): CfgState {
  return {
    x16: s.x16,
    outBufCheckedMinLen: s.outBufCheckedMinLen,
    x2ConstLen: s.x2ConstLen,
    x2CountSlot: s.x2CountSlot,
    x2ScaledCountSlot: s.x2ScaledCountSlot,
    w1CountSlot: s.w1CountSlot,
    pendingOutBufLen: s.pendingOutBufLen,
    pendingCheckedCountSlot: s.pendingCheckedCountSlot,
    pendingOutBufCheck: s.pendingOutBufCheck,
    pendingCheckedSpillSlot: s.pendingCheckedSpillSlot,
    x3IsMaxInt32: s.x3IsMaxInt32,
    flagsCmpX2X3: s.flagsCmpX2X3,
    regOrigins: new Map<string, RegOrigin>(s.regOrigins),
    regSpillSlot: new Map<string, number>(s.regSpillSlot),
    regCheckedMinLen: new Map<string, number>(s.regCheckedMinLen),
    regCheckedCountSlot: new Map<string, number>(s.regCheckedCountSlot),
    spilledOrigins: new Map<number, RegOrigin>(s.spilledOrigins),
    spilledCheckedMinLen: new Map<number, number>(s.spilledCheckedMinLen),
    spilledCheckedCountSlot: new Map<number, number>(s.spilledCheckedCountSlot),
    smallBoundedRegs: new Map<string, number>(s.smallBoundedRegs),
    checkedOutPtrReg: s.checkedOutPtrReg,
    checkedOutLenReg: s.checkedOutLenReg,
  };
}

function joinOrigin(a: RegOrigin | undefined, b: RegOrigin | undefined): RegOrigin {
  if (a === "stack-saved" || b === "stack-saved") return "stack-saved";
  if (a === undefined || b === undefined) {
    if (a === "stack-local-safe" || b === "stack-local-safe") return "stack-saved";
    return "unknown";
  }
  if (a === b) return a;
  if (a === "stack-local-safe" || b === "stack-local-safe") return "stack-saved";
  const isNullOrNonStack = (x: RegOrigin): boolean =>
    x === "null" || x === "non-stack" || x === "null-or-non-stack";
  if (isNullOrNonStack(a) && isNullOrNonStack(b)) return "null-or-non-stack";
  return "unknown";
}

/** Monotone lattice join; returns true if `target` was weakened (changed). */
function mergeCfgState(target: CfgState, incoming: CfgState): boolean {
  let changed = false;
  const nextX16 = target.x16 === incoming.x16 ? target.x16 : -2;
  if (nextX16 !== target.x16) {
    target.x16 = nextX16;
    changed = true;
  }
  const nextPtr = target.checkedOutPtrReg === incoming.checkedOutPtrReg ? target.checkedOutPtrReg : null;
  if (nextPtr !== target.checkedOutPtrReg) {
    target.checkedOutPtrReg = nextPtr;
    changed = true;
  }
  const nextLen = target.checkedOutLenReg === incoming.checkedOutLenReg ? target.checkedOutLenReg : null;
  if (nextLen !== target.checkedOutLenReg) {
    target.checkedOutLenReg = nextLen;
    changed = true;
  }
  const nextMinLen =
    nextPtr !== null && nextLen !== null
      ? Math.min(target.outBufCheckedMinLen, incoming.outBufCheckedMinLen)
      : 0;
  if (nextMinLen !== target.outBufCheckedMinLen) {
    target.outBufCheckedMinLen = nextMinLen;
    changed = true;
  }
  const nextX2Const = target.x2ConstLen === incoming.x2ConstLen ? target.x2ConstLen : 0;
  if (nextX2Const !== target.x2ConstLen) {
    target.x2ConstLen = nextX2Const;
    changed = true;
  }
  const nextPend = target.pendingOutBufCheck && incoming.pendingOutBufCheck;
  if (nextPend !== target.pendingOutBufCheck) {
    target.pendingOutBufCheck = nextPend;
    changed = true;
  }
  const nextPendLen = nextPend ? Math.min(target.pendingOutBufLen, incoming.pendingOutBufLen) : 0;
  if (nextPendLen !== target.pendingOutBufLen) {
    target.pendingOutBufLen = nextPendLen;
    changed = true;
  }
  const nextPendSlot =
    nextPend && target.pendingCheckedSpillSlot === incoming.pendingCheckedSpillSlot
      ? target.pendingCheckedSpillSlot
      : null;
  if (nextPendSlot !== target.pendingCheckedSpillSlot) {
    target.pendingCheckedSpillSlot = nextPendSlot;
    changed = true;
  }
  const nextPendCountSlot =
    nextPend && target.pendingCheckedCountSlot === incoming.pendingCheckedCountSlot
      ? target.pendingCheckedCountSlot
      : null;
  if (nextPendCountSlot !== target.pendingCheckedCountSlot) {
    target.pendingCheckedCountSlot = nextPendCountSlot;
    changed = true;
  }
  const nextX2CS = target.x2CountSlot === incoming.x2CountSlot ? target.x2CountSlot : null;
  if (nextX2CS !== target.x2CountSlot) {
    target.x2CountSlot = nextX2CS;
    changed = true;
  }
  const nextX2SCS =
    target.x2ScaledCountSlot === incoming.x2ScaledCountSlot ? target.x2ScaledCountSlot : null;
  if (nextX2SCS !== target.x2ScaledCountSlot) {
    target.x2ScaledCountSlot = nextX2SCS;
    changed = true;
  }
  const nextW1CS = target.w1CountSlot === incoming.w1CountSlot ? target.w1CountSlot : null;
  if (nextW1CS !== target.w1CountSlot) {
    target.w1CountSlot = nextW1CS;
    changed = true;
  }
  for (const [r, slot] of Array.from(target.regSpillSlot.entries())) {
    if (incoming.regSpillSlot.get(r) !== slot) {
      target.regSpillSlot.delete(r);
      changed = true;
    }
  }
  for (const [r, len] of Array.from(target.regCheckedMinLen.entries())) {
    const inc = incoming.regCheckedMinLen.get(r);
    if (inc === undefined || inc <= 0) {
      target.regCheckedMinLen.delete(r);
      changed = true;
    } else if (inc < len) {
      target.regCheckedMinLen.set(r, inc);
      changed = true;
    }
  }
  for (const [r, cslot] of Array.from(target.regCheckedCountSlot.entries())) {
    if (incoming.regCheckedCountSlot.get(r) !== cslot) {
      target.regCheckedCountSlot.delete(r);
      changed = true;
    }
  }
  for (const [off, len] of Array.from(target.spilledCheckedMinLen.entries())) {
    const inc = incoming.spilledCheckedMinLen.get(off);
    if (inc === undefined || inc <= 0) {
      target.spilledCheckedMinLen.delete(off);
      changed = true;
    } else if (inc < len) {
      target.spilledCheckedMinLen.set(off, inc);
      changed = true;
    }
  }
  for (const [off, cslot] of Array.from(target.spilledCheckedCountSlot.entries())) {
    if (incoming.spilledCheckedCountSlot.get(off) !== cslot) {
      target.spilledCheckedCountSlot.delete(off);
      changed = true;
    }
  }
  const nextMax = target.x3IsMaxInt32 && incoming.x3IsMaxInt32;
  if (nextMax !== target.x3IsMaxInt32) {
    target.x3IsMaxInt32 = nextMax;
    changed = true;
  }
  const nextFlagsCmp = target.flagsCmpX2X3 && incoming.flagsCmpX2X3;
  if (nextFlagsCmp !== target.flagsCmpX2X3) {
    target.flagsCmpX2X3 = nextFlagsCmp;
    changed = true;
  }
  const keys = new Set<string>();
  for (const k of target.regOrigins.keys()) keys.add(k);
  for (const k of incoming.regOrigins.keys()) keys.add(k);
  for (const k of keys) {
    const prev = target.regOrigins.get(k) ?? "unknown";
    const joined = joinOrigin(prev, incoming.regOrigins.get(k) ?? "unknown");
    if (joined !== prev) {
      if (joined === "unknown") target.regOrigins.delete(k);
      else target.regOrigins.set(k, joined);
      changed = true;
    }
  }
  const spillKeys = new Set<number>();
  for (const off of target.spilledOrigins.keys()) spillKeys.add(off);
  for (const off of incoming.spilledOrigins.keys()) spillKeys.add(off);
  for (const off of spillKeys) {
    const prev = target.spilledOrigins.get(off) ?? "unknown";
    const joined = joinOrigin(prev, incoming.spilledOrigins.get(off) ?? "unknown");
    if (joined !== prev) {
      if (joined === "unknown") target.spilledOrigins.delete(off);
      else target.spilledOrigins.set(off, joined);
      changed = true;
    }
  }
  for (const [r, bound] of Array.from(target.smallBoundedRegs.entries())) {
    const inc = incoming.smallBoundedRegs.get(r);
    if (inc === undefined) {
      target.smallBoundedRegs.delete(r);
      changed = true;
    } else if (inc > bound) {
      target.smallBoundedRegs.set(r, inc);
      changed = true;
    }
  }
  const nextPtrReg = target.checkedOutPtrReg === incoming.checkedOutPtrReg ? target.checkedOutPtrReg : null;
  if (nextPtrReg !== target.checkedOutPtrReg) {
    target.checkedOutPtrReg = nextPtrReg;
    changed = true;
  }
  const nextLenReg = target.checkedOutLenReg === incoming.checkedOutLenReg ? target.checkedOutLenReg : null;
  if (nextLenReg !== target.checkedOutLenReg) {
    target.checkedOutLenReg = nextLenReg;
    changed = true;
  }
  return changed;
}

function normalizeGpr(reg: string | null): string | null {
  if (reg === null) return null;
  if (reg === "sp" || reg === "xzr" || reg === "wzr") return reg;
  if (reg.startsWith("w")) {
    const n = Number(reg.slice(1));
    if (Number.isInteger(n) && n >= 0 && n <= 30) return `x${String(n)}`;
  }
  return reg;
}

function isConditionalBranch(opName: string): boolean {
  return (
    opName.startsWith("b.") ||
    opName === "cbz" ||
    opName === "cbnz" ||
    opName === "tbz" ||
    opName === "tbnz"
  );
}

function isUnconditionalDirectBranch(opName: string): boolean {
  return opName === "b";
}

function isMovSpFromFp(ins: DecodedInsn): boolean {
  return (
    (ins.opName === "mov" || ins.opName === "add") &&
    ins.opWidth === 64 &&
    ins.dstReg === "sp" &&
    ins.srcReg === "x29" &&
    ins.srcReg2 === null &&
    (ins.src2Modifier === null || ins.src2Modifier === undefined) &&
    (ins.immediate === null || ins.immediate === 0) &&
    ins.readsRegs.length === 1 &&
    ins.readsRegs[0] === "x29" &&
    ins.writesRegs.length === 1 &&
    ins.writesRegs[0] === "sp"
  );
}

function isMovFpFromSp(ins: DecodedInsn): boolean {
  return (
    (ins.opName === "mov" || ins.opName === "add") &&
    ins.opWidth === 64 &&
    ins.dstReg === "x29" &&
    ins.srcReg === "sp" &&
    ins.srcReg2 === null &&
    (ins.src2Modifier === null || ins.src2Modifier === undefined) &&
    (ins.immediate === null || ins.immediate === 0) &&
    ins.readsRegs.length === 1 &&
    ins.readsRegs[0] === "sp" &&
    ins.writesRegs.length === 1 &&
    ins.writesRegs[0] === "x29"
  );
}

function isStpFpLrPre(ins: DecodedInsn, frameBytes: number): boolean {
  return (
    ins.opName === "stp" &&
    ins.opWidth === 64 &&
    ins.writeback === "pre" &&
    ins.immediate === -frameBytes &&
    ins.srcReg === "x29" &&
    ins.srcReg2 === "x30" &&
    ins.readsRegs.length === 3 &&
    ins.readsRegs[0] === "x29" &&
    ins.readsRegs[1] === "x30" &&
    ins.readsRegs[2] === "sp" &&
    ins.writesRegs.length === 1 &&
    ins.writesRegs[0] === "sp" &&
    ins.memAccess.length === 2 &&
    ins.memAccess[0]!.base === "sp" &&
    ins.memAccess[0]!.index === null &&
    ins.memAccess[0]!.width === 8 &&
    ins.memAccess[0]!.disp === -frameBytes &&
    ins.memAccess[1]!.base === "sp" &&
    ins.memAccess[1]!.index === null &&
    ins.memAccess[1]!.width === 8 &&
    ins.memAccess[1]!.disp === -frameBytes + 8
  );
}

function isLdpFpLrPost(ins: DecodedInsn, frameBytes: number): boolean {
  return (
    ins.opName === "ldp" &&
    ins.opWidth === 64 &&
    ins.writeback === "post" &&
    ins.immediate === frameBytes &&
    ins.dstReg === "x29" &&
    ins.srcReg2 === "x30" &&
    ins.readsRegs.length === 1 &&
    ins.readsRegs[0] === "sp" &&
    ins.writesRegs.length === 3 &&
    ins.writesRegs[0] === "x29" &&
    ins.writesRegs[1] === "x30" &&
    ins.writesRegs[2] === "sp" &&
    ins.memAccess.length === 2 &&
    ins.memAccess[0]!.base === "sp" &&
    ins.memAccess[0]!.index === null &&
    ins.memAccess[0]!.width === 8 &&
    ins.memAccess[0]!.disp === 0 &&
    ins.memAccess[1]!.base === "sp" &&
    ins.memAccess[1]!.index === null &&
    ins.memAccess[1]!.width === 8 &&
    ins.memAccess[1]!.disp === 8
  );
}

function isStpX19X20At16(ins: DecodedInsn): boolean {
  return (
    ins.opName === "stp" &&
    ins.opWidth === 64 &&
    ins.writeback === "none" &&
    ins.srcReg === "x19" &&
    ins.srcReg2 === "x20" &&
    ins.readsRegs.length === 3 &&
    ins.readsRegs[0] === "x19" &&
    ins.readsRegs[1] === "x20" &&
    ins.readsRegs[2] === "sp" &&
    ins.writesRegs.length === 0 &&
    ins.memAccess.length === 2 &&
    ins.memAccess[0]!.base === "sp" &&
    ins.memAccess[0]!.index === null &&
    ins.memAccess[0]!.width === 8 &&
    ins.memAccess[0]!.disp === 16 &&
    ins.memAccess[1]!.base === "sp" &&
    ins.memAccess[1]!.index === null &&
    ins.memAccess[1]!.width === 8 &&
    ins.memAccess[1]!.disp === 24
  );
}

function isLdpX19X20At16(ins: DecodedInsn): boolean {
  return (
    ins.opName === "ldp" &&
    ins.opWidth === 64 &&
    ins.writeback === "none" &&
    ins.dstReg === "x19" &&
    ins.srcReg2 === "x20" &&
    ins.readsRegs.length === 1 &&
    ins.readsRegs[0] === "sp" &&
    ins.writesRegs.length === 2 &&
    ins.writesRegs[0] === "x19" &&
    ins.writesRegs[1] === "x20" &&
    ins.memAccess.length === 2 &&
    ins.memAccess[0]!.base === "sp" &&
    ins.memAccess[0]!.index === null &&
    ins.memAccess[0]!.width === 8 &&
    ins.memAccess[0]!.disp === 16 &&
    ins.memAccess[1]!.base === "sp" &&
    ins.memAccess[1]!.index === null &&
    ins.memAccess[1]!.width === 8 &&
    ins.memAccess[1]!.disp === 24
  );
}

function touchesX18(ins: DecodedInsn): boolean {
  if (ins.dstReg === "x18" || ins.dstReg === "w18" || ins.srcReg === "x18" || ins.srcReg === "w18") {
    return true;
  }
  for (let i = 0; i < ins.readsRegs.length; i++) {
    if (ins.readsRegs[i] === "x18" || ins.readsRegs[i] === "w18") return true;
  }
  for (let i = 0; i < ins.writesRegs.length; i++) {
    if (ins.writesRegs[i] === "x18" || ins.writesRegs[i] === "w18") return true;
  }
  return false;
}

function isStoreInsn(ins: DecodedInsn): boolean {
  for (let i = 0; i < ins.memAccess.length; i++) {
    // Fail closed: any memory access not strictly labeled "read" ("write", "readwrite", or unknown)
    // is treated as a memory-mutating store.
    if (ins.memAccess[i]!.kind !== "read") return true;
  }
  if (ins.opClass === "atomic") return true;
  return (
    ins.opName.startsWith("st") ||
    ins.opName.startsWith("swp") ||
    ins.opName.startsWith("cas") ||
    ins.opName.startsWith("ldadd") ||
    ins.opName.startsWith("ldclr") ||
    ins.opName.startsWith("ldeor") ||
    ins.opName.startsWith("ldset") ||
    ins.opName.startsWith("ldsmax") ||
    ins.opName.startsWith("ldsmin") ||
    ins.opName.startsWith("ldumax") ||
    ins.opName.startsWith("ldumin")
  );
}

/**
 * Output-writing internal shim helpers that write into a caller-supplied output buffer pointer
 * register. Every call to one of these helpers from a framed chunk must prove that its output
 * pointer register cannot alias the calling chunk's saved FP/LR frame slots `[0, savedEnd)`.
 *
 * For `read_file_checked` and `read_sock_checked`, the caller must prove `(x1, x2)` is disjoint
 * via `check_out_buf` (`checkedOutPtrReg === "x1" && checkedOutLenReg === "x2"`) or `non-stack`.
 */
const HELPER_OUTPUT_PTR_REG: Readonly<Record<string, string>> = {
  read_file_checked: "x1",
  read_sock_checked: "x1",
  copy_stat_out: "x1",
  emit_utf16_out: "x1",
  copy_poll_event_out: "x1",
  copy_poll_events_out: "x2",
};

/**
 * Minimum proven non-zero byte length required from `check_out_buf` when a framed chunk relies
 * on `checkedOutPtrReg` as disjointness proof for an output-writing helper (a zero-length
 * `check_out_buf(ptr, 0)` short-circuits `cbz x2, .ok` without validating `ptr` at all).
 */
const HELPER_MIN_OUTPUT_BYTES: Readonly<Record<string, number>> = {
  copy_stat_out: 64,
  copy_poll_event_out: 16,
  copy_poll_events_out: 16,
  emit_utf16_out: 1,
};

/**
 * Single source of truth deciding whether `outReg` carries a `check_out_buf` proof sufficient
 * for `verifiedCalleeName`'s write size — used uniformly for direct registers, spilled/reloaded
 * pointers, and interprocedural `callerCheckedOutArgByRva` propagation.
 */
function isCheckedOutBufSufficient(
  verifiedCalleeName: string,
  outReg: string,
  state: CfgState,
): boolean {
  const origin: RegOrigin = state.regOrigins.get(outReg) ?? "unknown";
  if (origin === "stack-saved") return false;
  const minBytes = HELPER_MIN_OUTPUT_BYTES[verifiedCalleeName] ?? 1;
  if (state.checkedOutPtrReg === outReg && state.outBufCheckedMinLen >= minBytes) {
    return true;
  }
  const spilledLen = state.regCheckedMinLen.get(outReg) ?? 0;
  if (spilledLen >= minBytes) {
    return true;
  }
  if (verifiedCalleeName === "copy_poll_events_out") {
    const cSlot = state.regCheckedCountSlot.get(outReg);
    if (cSlot !== undefined && state.w1CountSlot === cSlot) {
      return true;
    }
  }
  return false;
}

function checkHelperCallFrameSafety(
  verifiedCalleeName: string,
  state: CfgState,
  isFramed: boolean,
  savedEnd: number,
  callerArgChecked: boolean,
): { ok: true } | { ok: false; message: string } {
  if (!isFramed) return { ok: true };
  if (verifiedCalleeName === "read_file_checked" || verifiedCalleeName === "read_sock_checked") {
    const x1Origin: RegOrigin = state.regOrigins.get("x1") ?? "unknown";
    if (x1Origin === "stack-saved") {
      return {
        ok: false,
        message: `${verifiedCalleeName} output buffer x1 targets saved frame slots [0..${String(savedEnd)})`,
      };
    }
    const x1Checked = state.checkedOutPtrReg === "x1" && state.checkedOutLenReg === "x2";
    if (!x1Checked && x1Origin !== "non-stack") {
      return {
        ok: false,
        message: `${verifiedCalleeName} output buffer (x1,x2) (origin='${x1Origin}') is not proved disjoint from caller's saved frame slots [0..${String(savedEnd)})`,
      };
    }
    return { ok: true };
  }
  const outReg = HELPER_OUTPUT_PTR_REG[verifiedCalleeName];
  if (outReg === undefined) return { ok: true };
  const origin: RegOrigin = state.regOrigins.get(outReg) ?? "unknown";
  if (origin === "stack-saved") {
    return {
      ok: false,
      message: `Call to output-writing helper '${verifiedCalleeName}' passes ${outReg} targeting saved frame slots [0..${String(savedEnd)})`,
    };
  }
  const minBytes = HELPER_MIN_OUTPUT_BYTES[verifiedCalleeName] ?? 1;
  const isChecked = isCheckedOutBufSufficient(verifiedCalleeName, outReg, state);
  const callerVerifiedDisjoint = origin === "caller-checked-disjoint" && callerArgChecked;
  if (
    origin === "non-stack" ||
    callerVerifiedDisjoint ||
    origin === "caller-arg" ||
    isChecked
  ) {
    return { ok: true };
  }
  return {
    ok: false,
    message:
      `Call to output-writing helper '${verifiedCalleeName}' passes ${outReg} with origin '${origin}' ` +
      `(checkedMinLen=${String(Math.max(state.outBufCheckedMinLen, state.regCheckedMinLen.get(outReg) ?? 0))} < ${String(minBytes)}), ` +
      `which is not proved disjoint from the calling chunk's saved frame slots [0..${String(savedEnd)})`,
  };
}

/** Returns true when a validated Win32 IAT call may write into caller local stack slots. */
function iatCallMayWriteLocalStack(impName: string, state: CfgState): boolean {
  const originOf = (r: string): RegOrigin => state.regOrigins.get(r) ?? "unknown";
  if (impName === "ReadFile" || impName === "BCryptGenRandom" || impName === "recv") return true;
  if (impName === "VirtualProtect" && originOf("x3") !== "non-stack") return true;
  if (impName === "WideCharToMultiByte" && originOf("x4") !== "non-stack") return true;
  if (impName === "SetFilePointerEx" && originOf("x2") !== "non-stack") return true;
  if (impName === "WriteFile" && originOf("x3") !== "non-stack") return true;
  if (
    (impName === "QueryPerformanceCounter" ||
      impName === "QueryPerformanceFrequency" ||
      impName === "GetSystemTimePreciseAsFileTime") &&
    originOf("x0") !== "non-stack"
  ) {
    return true;
  }
  return false;
}

/**
 * Validates that a pinned KERNEL32 IAT call cannot overwrite the calling chunk's saved
 * stack slots `[0, savedEnd)`.
 */
function checkIatCallFrameSafety(
  impName: string,
  state: CfgState,
): { ok: true } | { ok: false; message: string } {
  const originOf = (r: string): RegOrigin => state.regOrigins.get(r) ?? "unknown";
  if (impName === "VirtualProtect") {
    const x3 = originOf("x3");
    if (x3 !== "non-stack" && x3 !== "stack-local-safe") {
      return {
        ok: false,
        message: `VirtualProtect lpflOldProtect (x3) origin is '${x3}' and may overlap saved frame slots`,
      };
    }
    return { ok: true };
  }
  if (impName === "WideCharToMultiByte") {
    const x4 = originOf("x4");
    const x7 = originOf("x7");
    const x4IsCheckedOut = state.checkedOutPtrReg === "x4" && state.checkedOutLenReg === "x5";
    if (x4 !== "non-stack" && !x4IsCheckedOut) {
      return {
        ok: false,
        message: `WideCharToMultiByte lpMultiByteStr (x4) origin is '${x4}', expected 'non-stack' or check_out_buf-verified (x4,x5)`,
      };
    }
    if (x7 !== "null" && x7 !== "non-stack") {
      return {
        ok: false,
        message: `WideCharToMultiByte lpUsedDefaultChar (x7) origin is '${x7}', expected 'null' or 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (impName === "MultiByteToWideChar") {
    const x4 = originOf("x4");
    if (x4 !== "non-stack") {
      return {
        ok: false,
        message: `MultiByteToWideChar lpWideCharStr (x4) origin is '${x4}', expected 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (
    impName === "GetFileInformationByHandle" ||
    impName === "FindFirstFileW" ||
    impName === "FindNextFileW" ||
    impName === "GetCurrentDirectoryW"
  ) {
    const x1 = originOf("x1");
    if (x1 !== "non-stack") {
      return {
        ok: false,
        message: `${impName} out pointer (x1) origin is '${x1}', expected 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (impName === "GetFileAttributesExW") {
    const x2 = originOf("x2");
    if (x2 !== "non-stack") {
      return {
        ok: false,
        message: `GetFileAttributesExW lpFileInformation (x2) origin is '${x2}', expected 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (impName === "SetFilePointerEx") {
    const x2 = originOf("x2");
    if (x2 !== "stack-local-safe" && x2 !== "non-stack") {
      return {
        ok: false,
        message: `SetFilePointerEx lpNewFilePointer (x2) origin is '${x2}' and may overlap saved frame slots`,
      };
    }
    return { ok: true };
  }
  if (impName === "WriteFile") {
    const x3 = originOf("x3");
    const x4 = originOf("x4");
    if (x3 !== "stack-local-safe" && x3 !== "non-stack") {
      return {
        ok: false,
        message: `WriteFile lpNumberOfBytesWritten (x3) origin is '${x3}' and may overlap saved frame slots`,
      };
    }
    if (x4 !== "null" && x4 !== "non-stack" && x4 !== "null-or-non-stack") {
      return {
        ok: false,
        message: `WriteFile lpOverlapped (x4) origin is '${x4}', expected 'null' or 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (impName === "ReadFile") {
    const x3 = originOf("x3");
    const x4 = originOf("x4");
    if (state.checkedOutPtrReg !== "x1" || state.checkedOutLenReg !== "x2") {
      return {
        ok: false,
        message: `ReadFile lpBuffer/nNumberOfBytesToRead (x1,x2) were not proved checked by check_out_buf along all paths`,
      };
    }
    if (x3 !== "stack-local-safe" && x3 !== "non-stack") {
      return {
        ok: false,
        message: `ReadFile lpNumberOfBytesRead (x3) origin is '${x3}' and may overlap saved frame slots`,
      };
    }
    if (x4 !== "null") {
      return {
        ok: false,
        message: `ReadFile lpOverlapped (x4) origin is '${x4}', expected 'null'`,
      };
    }
    return { ok: true };
  }
  if (
    impName === "QueryPerformanceCounter" ||
    impName === "QueryPerformanceFrequency" ||
    impName === "GetSystemTimePreciseAsFileTime"
  ) {
    const x0 = originOf("x0");
    if (x0 !== "stack-local-safe" && x0 !== "non-stack") {
      return {
        ok: false,
        message: `${impName} out pointer (x0) origin is '${x0}' and may overlap saved frame slots`,
      };
    }
    return { ok: true };
  }
  if (impName === "BCryptGenRandom") {
    const x0 = originOf("x0");
    if (x0 !== "null") {
      return {
        ok: false,
        message: `BCryptGenRandom hAlgorithm (x0) origin is '${x0}', expected 'null'`,
      };
    }
    if (state.checkedOutPtrReg !== "x1" || state.checkedOutLenReg !== "x2") {
      return {
        ok: false,
        message: `BCryptGenRandom pbBuffer/cbBuffer (x1,x2) were not proved checked by check_out_buf along all paths`,
      };
    }
    return { ok: true };
  }
  if (impName === "recv") {
    if (state.checkedOutPtrReg !== "x1" || state.checkedOutLenReg !== "x2") {
      return {
        ok: false,
        message: `recv buf/len (x1,x2) were not proved checked by check_out_buf along all paths`,
      };
    }
    return { ok: true };
  }
  if (impName === "WSAStartup" || impName === "bind" || impName === "connect") {
    const x1 = originOf("x1");
    if (x1 !== "non-stack") {
      return {
        ok: false,
        message: `${impName} pointer argument (x1) origin is '${x1}', expected 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (impName === "ioctlsocket") {
    const x2 = originOf("x2");
    if (x2 !== "non-stack") {
      return {
        ok: false,
        message: `ioctlsocket argp (x2) origin is '${x2}', expected 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (impName === "WSAPoll") {
    const x0 = originOf("x0");
    if (x0 !== "non-stack") {
      return {
        ok: false,
        message: `WSAPoll fdArray (x0) origin is '${x0}', expected 'non-stack'`,
      };
    }
    return { ok: true };
  }
  if (impName === "accept") {
    const x1 = originOf("x1");
    const x2 = originOf("x2");
    if (x1 !== "null" || x2 !== "null") {
      return {
        ok: false,
        message: `accept addr/addrlen (x1,x2) origins are ('${x1}','${x2}'), expected ('null','null')`,
      };
    }
    return { ok: true };
  }
  // ExitProcess, TerminateProcess, GetStdHandle, GetLastError, SetErrorMode,
  // AddVectoredExceptionHandler, GetCommandLineW, IsDebuggerPresent, CloseHandle,
  // VirtualAlloc, VirtualFree, Sleep take no caller-writable stack buffer.
  return { ok: true };
}

function sha256BytesHex(bytes: readonly number[]): string {
  const buf = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) buf[i] = bytes[i]! & 0xff;
  return createHash("sha256").update(buf).digest("hex");
}

/**
 * Canonical `(rva -> { name, sha256 })` identity map for every built-in audited Win32 ARM64 shim
 * chunk. Helper identities (such as `check_out_buf` and `safeCallees`) are bound strictly to
 * verified `(rva, sha256)` code identity rather than caller-supplied chunk names.
 */
function buildCanonicalHelperIdentityMap(): ReadonlyMap<number, { readonly name: string; readonly sha256: string }> {
  const map = new Map<number, { readonly name: string; readonly sha256: string }>();
  for (let i = 0; i < WIN32_ARM64_SHIM_CHUNKS.length; i++) {
    const ch = WIN32_ARM64_SHIM_CHUNKS[i]!;
    const bytes = parseWin32Arm64ShimChunkBytes(ch);
    map.set(ch.rva, { name: ch.name, sha256: sha256BytesHex(bytes) });
  }
  return map;
}
const CANONICAL_HELPER_BY_RVA: ReadonlyMap<number, { readonly name: string; readonly sha256: string }> =
  buildCanonicalHelperIdentityMap();

/**
 * Statically verifies the Windows ARM64 (`win32-aarch64`) audited host shim under `--abi-seam`.
 */
export function verifyWin32Arm64AbiSeam(
  opts: VerifyWin32Arm64AbiSeamOptions,
): VerifyWin32Arm64AbiSeamResult {
  const allowRes = deriveWin32Arm64ImportAllowlist(opts.allowedHostSlots);
  if (!allowRes.ok) {
    return { ok: false, code: allowRes.code, chunk: "", offset: 0, message: allowRes.message };
  }
  const enabledSlots = new Set<number>(allowRes.allowedSlotIndices);
  const allowedImportSet = new Set<string>(allowRes.importNames);
  const chunks = opts.chunks ?? WIN32_ARM64_SHIM_CHUNKS;

  // Build map of valid internal helper call targets (`bl` targets) bound strictly to verified
  // canonical `(rva, sha256)` code identity (never trusting caller-supplied `ch.name`).
  const isChunkActive = (ch: Win32Arm64ShimChunk): boolean => {
    if (ch.slotIndex >= 0) {
      if (enabledSlots.has(ch.slotIndex)) return true;
      // slot_17_dir_close tail-branches to slot_3_close (both share the tagged handle table).
      if (ch.slotIndex === 3 && enabledSlots.has(17)) return true;
      return false;
    }
    if (ch.requiredAnySlot !== undefined && !ch.requiredAnySlot.some((s) => enabledSlots.has(s))) {
      return false;
    }
    return true;
  };
  const allowedCallNameByRva = new Map<number, string>([[WIN32_ARM64_LAYOUT.coreRva, "core_main"]]);
  const verifiedHelperNameByRva = new Map<number, string>([[WIN32_ARM64_LAYOUT.coreRva, "core_main"]]);
  const seenActiveNames = new Set<string>(["core_main"]);
  const directWritesByRva = new Map<number, Set<string>>();
  const directCalleesByRva = new Map<number, Set<number>>();
  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i]!;
    if (!isChunkActive(ch)) continue;
    if (allowedCallNameByRva.has(ch.rva)) {
      return {
        ok: false,
        code: "win32-arm64-duplicate-chunk",
        chunk: ch.name,
        offset: 0,
        message: `Duplicate active shim chunk RVA 0x${ch.rva.toString(16)} for '${ch.name}' (already claimed by '${allowedCallNameByRva.get(ch.rva) ?? ""}')`,
      };
    }
    if (seenActiveNames.has(ch.name)) {
      return {
        ok: false,
        code: "win32-arm64-duplicate-chunk",
        chunk: ch.name,
        offset: 0,
        message: `Duplicate active shim chunk name '${ch.name}' at RVA 0x${ch.rva.toString(16)}`,
      };
    }
    seenActiveNames.add(ch.name);
    allowedCallNameByRva.set(ch.rva, ch.name);
    const canon = CANONICAL_HELPER_BY_RVA.get(ch.rva);
    if (canon !== undefined) {
      try {
        const chBytes = parseWin32Arm64ShimChunkBytes(ch);
        if (sha256BytesHex(chBytes) === canon.sha256) {
          verifiedHelperNameByRva.set(ch.rva, canon.name);
        }
      } catch {
        // Malformed hex fails closed in the per-chunk verification loop below.
      }
    }
  }
  // Pre-compute transitive GPR writes per active shim helper keyed by chunk RVA so callers
  // keep proven pointer origins on caller-saved registers statically proved untouched by a
  // helper (e.g. `handle_resolve_rw` preserves `x1` and `x2` for `slot_1_read`).
  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i]!;
    if (!isChunkActive(ch)) continue;
    const wset = new Set<string>();
    const cset = new Set<number>();
    let bytes: number[];
    try {
      bytes = parseWin32Arm64ShimChunkBytes(ch);
    } catch {
      continue;
    }
    for (let off = 0; off + 4 <= bytes.length; off += 4) {
      const word =
        ((bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0);
      if (word === 0xd63f0200) {
        for (let r = 0; r < CALLER_SAVED_GPRS.length; r++) wset.add(CALLER_SAVED_GPRS[r]!);
        continue;
      }
      const dec = decodeArm64Leaf(bytes.slice(off, off + 4));
      if (dec.ok && dec.insns.length === 1) {
        const ins = dec.insns[0]!;
        for (let w = 0; w < ins.writesRegs.length; w++) {
          const rn = normalizeGpr(ins.writesRegs[w]!);
          if (rn !== null) wset.add(rn);
        }
        if (ins.opName === "bl" && ins.branchTarget !== null) {
          const tgtRva = ch.rva + off + ins.branchTarget;
          if (allowedCallNameByRva.has(tgtRva)) cset.add(tgtRva);
          else {
            for (let r = 0; r < CALLER_SAVED_GPRS.length; r++) wset.add(CALLER_SAVED_GPRS[r]!);
          }
        } else if (ins.opName === "blr") {
          for (let r = 0; r < CALLER_SAVED_GPRS.length; r++) wset.add(CALLER_SAVED_GPRS[r]!);
        } else if (ins.opName === "b" && ins.branchTarget !== null) {
          const tgtRva = ch.rva + off + ins.branchTarget;
          if (allowedCallNameByRva.has(tgtRva)) cset.add(tgtRva);
        }
      } else {
        for (let r = 0; r < CALLER_SAVED_GPRS.length; r++) wset.add(CALLER_SAVED_GPRS[r]!);
      }
    }
    directWritesByRva.set(ch.rva, wset);
    directCalleesByRva.set(ch.rva, cset);
  }
  let writesChanged = true;
  while (writesChanged) {
    writesChanged = false;
    for (const [rva, callees] of directCalleesByRva.entries()) {
      const wset = directWritesByRva.get(rva)!;
      for (const calleeRva of callees) {
        const cw = directWritesByRva.get(calleeRva);
        if (cw === undefined) {
          for (let r = 0; r < CALLER_SAVED_GPRS.length; r++) {
            const g = CALLER_SAVED_GPRS[r]!;
            if (!wset.has(g)) {
              wset.add(g);
              writesChanged = true;
            }
          }
          continue;
        }
        for (const r of cw) {
          if (!wset.has(r)) {
            wset.add(r);
            writesChanged = true;
          }
        }
      }
    }
  }

  let totalAuditedBytes = 0;
  let totalSelfVerifiedBytes = 0;
  let maxThunkBytes = 0;
  const activeChunks: Win32Arm64ChunkAudit[] = [];
  const observedImports = new Set<string>();
  const callerCheckedOutArgByRva = new Map<number, { reg: string; allChecked: boolean; count: number }>();

  // Verify top-level ABI slot entry chunks (`slotIndex >= 0`) before internal helper chunks
  // (`slotIndex < 0`) so caller-side `check_out_buf` proofs propagate soundly to internal helpers.
  const orderedChunks: Win32Arm64ShimChunk[] = [];
  for (let ci = 0; ci < chunks.length; ci++) {
    const ch = chunks[ci]!;
    if (isChunkActive(ch) && ch.slotIndex >= 0) orderedChunks.push(ch);
  }
  for (let ci = 0; ci < chunks.length; ci++) {
    const ch = chunks[ci]!;
    if (isChunkActive(ch) && ch.slotIndex < 0) orderedChunks.push(ch);
  }

  for (let ci = 0; ci < orderedChunks.length; ci++) {
    const ch = orderedChunks[ci]!;
    const chunkKind = ch.kind ?? "audited_os_thunk";

    let bytes: number[];
    try {
      bytes = parseWin32Arm64ShimChunkBytes(ch);
    } catch (err) {
      return {
        ok: false,
        code: "win32-arm64-shim-hex-error",
        chunk: ch.name,
        offset: 0,
        message: err instanceof Error ? err.message : String(err),
      };
    }

    if (bytes.length === 0 || bytes.length % 4 !== 0) {
      return {
        ok: false,
        code: "win32-arm64-shim-unaligned",
        chunk: ch.name,
        offset: 0,
        message: `Shim chunk '${ch.name}' length (${String(bytes.length)} B) must be a non-empty multiple of 4`,
      };
    }

    if (
      ch.rva < WIN32_ARM64_LAYOUT.shimBaseRva ||
      ch.rva % 4 !== 0 ||
      ch.rva + bytes.length > WIN32_ARM64_LAYOUT.shimBaseRva + WIN32_ARM64_LAYOUT.shimRegionBytes
    ) {
      return {
        ok: false,
        code: "win32-arm64-shim-oob",
        chunk: ch.name,
        offset: 0,
        message: `Shim chunk '${ch.name}' RVA 0x${ch.rva.toString(16)}..0x${(ch.rva + bytes.length).toString(16)} outside 0x1000..0x1FFF`,
      };
    }

    if (ch.slotIndex >= 0) {
      if (bytes.length > maxThunkBytes) maxThunkBytes = bytes.length;
      if (bytes.length > WIN32_ARM64_MAX_AUDITED_THUNK_BYTES) {
        return {
          ok: false,
          code: "win32-arm64-thunk-too-large",
          chunk: ch.name,
          offset: 0,
          message: `Host thunk '${ch.name}' (${String(bytes.length)} B) exceeds ${String(WIN32_ARM64_MAX_AUDITED_THUNK_BYTES)} B ceiling`,
        };
      }
    }
    if (chunkKind === "self_verified") {
      totalSelfVerifiedBytes += bytes.length;
    } else {
      totalAuditedBytes += bytes.length;
      if (totalAuditedBytes > WIN32_ARM64_MAX_TOTAL_AUDITED_SHIM_BYTES) {
        return {
          ok: false,
          code: "win32-arm64-shim-too-large",
          chunk: ch.name,
          offset: 0,
          message: `Total audited Win32 ARM64 shim bytes (${String(totalAuditedBytes)} B) exceeds ${String(WIN32_ARM64_MAX_TOTAL_AUDITED_SHIM_BYTES)} B ceiling`,
        };
      }
    }

    // Decode all 4-byte instructions in the chunk.
    const items: DecodedShimItem[] = [];
    const rvaToIdx = new Map<number, number>();
    for (let off = 0; off < bytes.length; off += 4) {
      const rva = ch.rva + off;
      const word =
        ((bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0);
      rvaToIdx.set(rva, items.length);
      if (word === BLR_X16_WORD) {
        items.push({ kind: "blr_x16", off, rva });
        continue;
      }
      const dec = decodeArm64Leaf(bytes.slice(off, off + 4));
      if (!dec.ok || dec.insns.length !== 1) {
        return {
          ok: false,
          code: "win32-arm64-shim-decode-failed",
          chunk: ch.name,
          offset: off,
          message: `Decode failed in '${ch.name}' at +0x${off.toString(16)}: ${dec.ok ? "unexpected count" : dec.message}`,
        };
      }
      const ins = dec.insns[0]!;
      // Fail closed on `x18` TEB register access.
      if (touchesX18(ins)) {
        return {
          ok: false,
          code: "win32-arm64-x18-forbidden",
          chunk: ch.name,
          offset: off,
          message: `Chunk '${ch.name}' touches reserved Windows ARM64 TEB register x18 at +0x${off.toString(16)}`,
        };
      }
      // Fail closed on ALL indirect register jumps (`br xN`).
      if (ins.opClass === "jmp_indirect" || ins.opName === "br") {
        return {
          ok: false,
          code: "win32-arm64-indirect-branch-forbidden",
          chunk: ch.name,
          offset: off,
          message: `Indirect branch '${ins.opName}' is forbidden in '${ch.name}' at +0x${off.toString(16)}`,
        };
      }
      // Fail closed on `svc` syscalls (Windows shims call KERNEL32 IAT only, never raw NT syscalls).
      if (ins.opClass === "syscall" || ins.opName === "svc") {
        return {
          ok: false,
          code: "win32-arm64-raw-svc-forbidden",
          chunk: ch.name,
          offset: off,
          message: `Raw 'svc' syscall is forbidden in Windows shim '${ch.name}' at +0x${off.toString(16)}`,
        };
      }
      items.push({ kind: "insn", off, rva, ins });
    }

    // Verify canonical prolog for framed chunks and determine protected saved-slot range `[0, savedEnd)`.
    let bodyStartIdx = 0;
    let expectedFrameBytes = 0;
    let savedEnd = 0;
    let savesX19X20 = false;
    const isFramed = ch.unwind !== "leaf";

    if (ch.unwind === "frame-fp-x19x20-32") {
      expectedFrameBytes = 32;
      savedEnd = 32; // [sp+0..15] = x29/x30, [sp+16..31] = x19/x20
      savesX19X20 = true;
      if (
        items.length < 3 ||
        items[0]!.kind !== "insn" ||
        !isStpFpLrPre(items[0]!.ins, 32) ||
        items[1]!.kind !== "insn" ||
        !isStpX19X20At16(items[1]!.ins) ||
        items[2]!.kind !== "insn" ||
        !isMovFpFromSp(items[2]!.ins)
      ) {
        return {
          ok: false,
          code: "win32-arm64-bad-prolog",
          chunk: ch.name,
          offset: 0,
          message: `Chunk '${ch.name}' must start with 'stp x29,x30,[sp,#-0x20]!; stp x19,x20,[sp,#0x10]; mov x29,sp'`,
        };
      }
      bodyStartIdx = 3;
    } else if (
      ch.unwind === "frame-fp-16-ehandler" ||
      ch.unwind === "frame-fp-32-ehandler" ||
      ch.unwind === "frame-fp-64-ehandler"
    ) {
      expectedFrameBytes =
        ch.unwind === "frame-fp-16-ehandler" ? 16 : ch.unwind === "frame-fp-32-ehandler" ? 32 : 64;
      savedEnd = 16; // [sp+0..15] = x29/x30; [sp+16..N-1] is safe local scratch
      if (
        items.length < 2 ||
        items[0]!.kind !== "insn" ||
        !isStpFpLrPre(items[0]!.ins, expectedFrameBytes) ||
        items[1]!.kind !== "insn" ||
        !isMovFpFromSp(items[1]!.ins)
      ) {
        return {
          ok: false,
          code: "win32-arm64-bad-prolog",
          chunk: ch.name,
          offset: 0,
          message: `Chunk '${ch.name}' must start with 'stp x29,x30,[sp,#-0x${expectedFrameBytes.toString(16)}]!; mov x29,sp'`,
        };
      }
      bodyStartIdx = 2;
    }

    // Monotone CFG worklist keyed by `${idx}:${frame}`.
    const chunkImports = new Set<string>();
    const states = new Map<string, CfgState>();
    const queue: Array<{ idx: number; frame: FrameState }> = [];
    const inQueue = new Set<string>();

    const propagate = (idx: number, frame: FrameState, incoming: CfgState): void => {
      const key = `${String(idx)}:${String(frame)}`;
      const existing = states.get(key);
      if (existing === undefined) {
        states.set(key, cloneCfgState(incoming));
        queue.push({ idx, frame });
        inQueue.add(key);
      } else if (mergeCfgState(existing, incoming)) {
        if (!inQueue.has(key)) {
          queue.push({ idx, frame });
          inQueue.add(key);
        }
      }
    };

    const initOrigins = new Map<string, RegOrigin>([
      ["x0", "caller-arg"],
      ["x1", "caller-arg"],
      ["x2", "caller-arg"],
      ["x3", "caller-arg"],
      ["x4", "caller-arg"],
      ["x5", "caller-arg"],
      ["x6", "caller-arg"],
      ["x7", "caller-arg"],
    ]);
    if (ch.slotIndex < 0) {
      const callerInfo = callerCheckedOutArgByRva.get(ch.rva);
      if (callerInfo !== undefined && callerInfo.count > 0 && callerInfo.allChecked) {
        initOrigins.set(callerInfo.reg, "caller-checked-disjoint");
      }
    }
    const callerArgCheckedForChunk =
      ch.slotIndex < 0 &&
      (() => {
        const ci = callerCheckedOutArgByRva.get(ch.rva);
        return ci !== undefined && ci.count > 0 && ci.allChecked;
      })();
    const initState: CfgState = {
      x16: -2,
      outBufCheckedMinLen: 0,
      x2ConstLen: 0,
      x2CountSlot: null,
      x2ScaledCountSlot: null,
      w1CountSlot: null,
      pendingOutBufLen: 0,
      pendingCheckedCountSlot: null,
      pendingOutBufCheck: false,
      pendingCheckedSpillSlot: null,
      x3IsMaxInt32: false,
      flagsCmpX2X3: false,
      regOrigins: initOrigins,
      regSpillSlot: new Map<string, number>(),
      regCheckedMinLen: new Map<string, number>(),
      regCheckedCountSlot: new Map<string, number>(),
      spilledOrigins: new Map<number, RegOrigin>(),
      spilledCheckedMinLen: new Map<number, number>(),
      spilledCheckedCountSlot: new Map<number, number>(),
      smallBoundedRegs: new Map<string, number>(),
      checkedOutPtrReg: null,
      checkedOutLenReg: null,
    };
    propagate(bodyStartIdx, 0, initState);

    while (queue.length > 0) {
      const curNode = queue.shift()!;
      const curKey = `${String(curNode.idx)}:${String(curNode.frame)}`;
      inQueue.delete(curKey);
      const curState = states.get(curKey)!;

      if (curNode.idx < 0 || curNode.idx >= items.length) {
        return {
          ok: false,
          code: "win32-arm64-chunk-fallthrough",
          chunk: ch.name,
          offset: bytes.length,
          message: `Control flow falls through past end of chunk '${ch.name}'`,
        };
      }
      const item = items[curNode.idx]!;

      // Pinned IAT indirect call `blr x16`
      if (item.kind === "blr_x16") {
        if (!isFramed) {
          return {
            ok: false,
            code: "win32-arm64-leaf-call-forbidden",
            chunk: ch.name,
            offset: item.off,
            message: `Leaf chunk '${ch.name}' cannot issue 'blr x16' (clobbers x30)`,
          };
        }
        if (curNode.frame !== 0) {
          return {
            ok: false,
            code: "win32-arm64-epilog-call-forbidden",
            chunk: ch.name,
            offset: item.off,
            message: `Call 'blr x16' inside torn-down epilog of '${ch.name}' at +0x${item.off.toString(16)}`,
          };
        }
        const impName = curState.x16 >= 0 ? ARM64_IAT_NAME_BY_OFF.get(curState.x16) : undefined;
        if (impName === undefined) {
          return {
            ok: false,
            code: "win32-arm64-unpinned-indirect-call",
            chunk: ch.name,
            offset: item.off,
            message: `Unpinned 'blr x16' in '${ch.name}' at +0x${item.off.toString(16)} (x16 does not hold a proved KERNEL32/bcrypt IAT slot)`,
          };
        }
        if (!allowedImportSet.has(impName)) {
          return {
            ok: false,
            code: "win32-arm64-import-not-allowed",
            chunk: ch.name,
            offset: item.off,
            message: `Chunk '${ch.name}' calls Win32 import '${impName}' not allowed for current host slots`,
          };
        }
        const safeRes = checkIatCallFrameSafety(impName, curState);
        if (!safeRes.ok) {
          return {
            ok: false,
            code: "win32-arm64-call-may-clobber-frame",
            chunk: ch.name,
            offset: item.off,
            message: `IAT call '${impName}' in '${ch.name}' at +0x${item.off.toString(16)}: ${safeRes.message}`,
          };
        }
        chunkImports.add(impName);
        observedImports.add(impName);
        const next = cloneCfgState(curState);
        next.x16 = -2;
        next.outBufCheckedMinLen = 0;
        next.x2ConstLen = 0;
        next.pendingOutBufLen = 0;
        next.pendingOutBufCheck = false;
        next.pendingCheckedSpillSlot = null;
        next.pendingCheckedCountSlot = null;
        next.x2CountSlot = null;
        next.x2ScaledCountSlot = null;
        next.w1CountSlot = null;
        next.x3IsMaxInt32 = false;
        next.flagsCmpX2X3 = false;
        next.checkedOutPtrReg = null;
        next.checkedOutLenReg = null;
        next.regSpillSlot.clear();
        next.regCheckedMinLen.clear();
        next.regCheckedCountSlot.clear();
        for (let r = 0; r < CALLER_SAVED_GPRS.length; r++) {
          next.regOrigins.delete(CALLER_SAVED_GPRS[r]!);
          next.smallBoundedRegs.delete(CALLER_SAVED_GPRS[r]!);
        }
        if (iatCallMayWriteLocalStack(impName, curState)) {
          next.spilledOrigins.clear();
          next.spilledCheckedMinLen.clear();
          next.spilledCheckedCountSlot.clear();
        }
        propagate(curNode.idx + 1, curNode.frame, next);
        continue;
      }

      const ins = item.ins;

      // Return instruction (`ret`)
      if (ins.branchKind === "ret") {
        if (ins.srcReg !== "x30") {
          return {
            ok: false,
            code: "win32-arm64-non-lr-ret",
            chunk: ch.name,
            offset: item.off,
            message: `Non-x30 'ret' forbidden in '${ch.name}' at +0x${item.off.toString(16)}`,
          };
        }
        if (isFramed && curNode.frame !== 3) {
          return {
            ok: false,
            code: "win32-arm64-frame-not-restored",
            chunk: ch.name,
            offset: item.off,
            message: `Path reaches 'ret' in '${ch.name}' at +0x${item.off.toString(16)} without completing canonical frame restoration (state=${String(curNode.frame)})`,
          };
        }
        continue;
      }

      // Direct call (`bl`)
      if (ins.branchKind === "call") {
        if (!isFramed) {
          return {
            ok: false,
            code: "win32-arm64-leaf-call-forbidden",
            chunk: ch.name,
            offset: item.off,
            message: `Leaf chunk '${ch.name}' cannot issue 'bl' at +0x${item.off.toString(16)}`,
          };
        }
        if (curNode.frame !== 0) {
          return {
            ok: false,
            code: "win32-arm64-epilog-call-forbidden",
            chunk: ch.name,
            offset: item.off,
            message: `Direct call 'bl' inside torn-down epilog of '${ch.name}' at +0x${item.off.toString(16)}`,
          };
        }
        if (ins.branchTarget === null) {
          return {
            ok: false,
            code: "win32-arm64-unpinned-indirect-call",
            chunk: ch.name,
            offset: item.off,
            message: `Call with null branchTarget in '${ch.name}' at +0x${item.off.toString(16)}`,
          };
        }
        const targetRva = item.rva + ins.branchTarget;
        const calleeName = allowedCallNameByRva.get(targetRva);
        if (calleeName === undefined) {
          return {
            ok: false,
            code: "win32-arm64-call-target-forbidden",
            chunk: ch.name,
            offset: item.off,
            message: `Call target 0x${targetRva.toString(16)} from '${ch.name}' at +0x${item.off.toString(16)} is not an allowed shim helper or core_main`,
          };
        }
        const verifiedCalleeName = verifiedHelperNameByRva.get(targetRva);
        // Only statically proved frame-disjoint internal callees (bound by canonical RVA + SHA-256) may be invoked via `bl`.
        const safeCallees: ReadonlySet<string> = new Set([
          "check_out_buf",
          "check_in_buf",
          "map_win32_err",
          "map_win32_err_fs",
          "parse_cmdline_utf8",
          "alloc_slot_find",
          "alloc_slot_commit",
          "qpc_to_ns",
          "ft_to_unix_ns",
          "ns_to_ms",
          "ns_to_due100",
          "timer_arm_wait",
          "sleep_fallback",
          "handle_detach",
          "alloc_slot_remove",
          "win32_err_ret",
          "win32_bool_ret",
          "utf8_to_pathW",
          "path1_getattr",
          "utf8_to_path2W",
          "emit_utf16_out",
          "alloc_or_close_file",
          "dir_open_find",
          "utimes_apply",
          "handle_resolve_rw",
          "handle_alloc",
          "handle_detach_full",
          "open_flags_xlate",
          "pack_win32_stat",
          "store_utimes_ft",
          "dir_slot_alloc",
          "dir_slot_free",
          "append_dir_wildcard",
          "append_lf_utf16",
          "dir_mark_eof",
          "dir_mark_pending",
          "nul_term_pathW",
          "copy_stat_out",
          "dir_read_prep",
          "check_path_in",
          "call_close_handle",
          "call_find_close",
          "call_valloc",
          "call_vfree",
          "call_create_file_w",
          "call_create_dir_w",
          "call_delete_file_w",
          "call_remove_dir_w",
          "call_move_file_w",
          "call_hard_link_w",
          "call_sym_link_w",
          "call_set_attrs_w",
          "call_get_file_info",
          "call_get_cwd_w",
          "read_file_checked",
          "read_sock_checked",
          "write_file_checked",
          "write_sock_checked",
          "wsa_err_ret",
          "wsa_closesocket",
          "wsa_shutdown",
          "wsa_set_nonblock",
          "wsa_ensure_open",
          "wsa_bind_listen",
          "wsa_accept_nb",
          "wsa_connect",
          "wsa_poll",
          "fill_sockaddr_in",
          "poll_set_alloc",
          "poll_set_free",
          "poll_ctl_exec",
          "poll_wait_prep",
          "poll_wait_unpack",
          "copy_poll_event_out",
          "copy_poll_events_out",
          "handle_resolve_rw_impl",
          "map_wsa_err",
          "alloc_or_close_sock",
          "core_main",
        ]);
        if (verifiedCalleeName === undefined || !safeCallees.has(verifiedCalleeName)) {
          return {
            ok: false,
            code: "win32-arm64-call-may-clobber-frame",
            chunk: ch.name,
            offset: item.off,
            message: `Direct call to '${calleeName}' at 0x${targetRva.toString(16)} from +0x${item.off.toString(16)} is not a verified canonical frame-disjoint helper`,
          };
        }
        const helperSafe = checkHelperCallFrameSafety(
          verifiedCalleeName,
          curState,
          isFramed,
          savedEnd,
          callerArgCheckedForChunk,
        );
        if (!helperSafe.ok) {
          return {
            ok: false,
            code: "win32-arm64-call-may-clobber-frame",
            chunk: ch.name,
            offset: item.off,
            message: `Direct call to '${verifiedCalleeName}' in '${ch.name}' at +0x${item.off.toString(16)}: ${helperSafe.message}`,
          };
        }
        const helperOutReg = HELPER_OUTPUT_PTR_REG[verifiedCalleeName];
        if (helperOutReg !== undefined) {
          const outOrigin = curState.regOrigins.get(helperOutReg) ?? "unknown";
          const passedDisjoint =
            outOrigin === "non-stack" ||
            (outOrigin === "caller-checked-disjoint" && callerArgCheckedForChunk) ||
            (ch.slotIndex >= 0 && isCheckedOutBufSufficient(verifiedCalleeName, helperOutReg, curState));
          const prevInfo = callerCheckedOutArgByRva.get(targetRva);
          if (prevInfo === undefined) {
            callerCheckedOutArgByRva.set(targetRva, {
              reg: helperOutReg,
              allChecked: passedDisjoint,
              count: 1,
            });
          } else {
            prevInfo.count += 1;
            if (!passedDisjoint) prevInfo.allChecked = false;
          }
        }
        const next = cloneCfgState(curState);
        next.x16 = -2;
        next.outBufCheckedMinLen = 0;
        next.checkedOutPtrReg = null;
        next.checkedOutLenReg = null;
        const isVerifiedCheckOutBuf = verifiedCalleeName === "check_out_buf";
        next.pendingOutBufCheck = isVerifiedCheckOutBuf;
        next.pendingOutBufLen = isVerifiedCheckOutBuf ? curState.x2ConstLen : 0;
        next.pendingCheckedCountSlot = isVerifiedCheckOutBuf ? curState.x2ScaledCountSlot : null;
        const x1SpillSlot = curState.regSpillSlot.get("x1");
        const x1Orig = curState.regOrigins.get("x1") ?? "unknown";
        next.pendingCheckedSpillSlot =
          isVerifiedCheckOutBuf &&
          ch.slotIndex >= 0 &&
          x1SpillSlot !== undefined &&
          x1SpillSlot < 0x20 &&
          x1Orig === "caller-arg" &&
          (curState.x2ConstLen > 0 || curState.x2ScaledCountSlot !== null)
            ? x1SpillSlot
            : null;
        next.x2ConstLen = 0;
        next.x2CountSlot = null;
        next.x2ScaledCountSlot = null;
        next.w1CountSlot = null;
        next.x3IsMaxInt32 = false;
        next.flagsCmpX2X3 = false;
        // Clear all register-held spill/count/checked-length proofs unconditionally on every
        // direct call (including callee-saved GPRs like x19/x20) so no register-cached proof can
        // outlive a call that mutates its backing stack slot or count slot.
        next.regSpillSlot.clear();
        next.regCheckedMinLen.clear();
        next.regCheckedCountSlot.clear();
        const calleeWritten = directWritesByRva.get(targetRva);
        for (let r = 0; r < CALLER_SAVED_GPRS.length; r++) {
          const gr = CALLER_SAVED_GPRS[r]!;
          if (calleeWritten === undefined || calleeWritten.has(gr)) {
            next.regOrigins.delete(gr);
            next.smallBoundedRegs.delete(gr);
          }
        }
        // Direct calls to output-writing canonical helpers (keyed strictly by verifiedCalleeName)
        // or core_main conservatively invalidate local stack spill origins:
        //  - When `outOrigin === "non-stack"`, the write cannot alias any stack slot.
        //  - Otherwise (including `caller-checked-disjoint`, since `check_out_buf` only excludes
        //    `[sp, sp + 0x20)` and NOT `[sp + 0x20, sp + expectedFrameBytes)` in larger frames!),
        //    ALWAYS drop every non-caller-checked spill (including all `non-stack` spills!).
        //    Only a `"caller-checked-disjoint"` spill at `off < 0x20` inside a callee whose
        //    caller proved the output pointer strictly disjoint from the callee's frame is kept.
        if (verifiedCalleeName === "core_main") {
          next.spilledOrigins.clear();
          next.spilledCheckedMinLen.clear();
          next.spilledCheckedCountSlot.clear();
          next.regSpillSlot.clear();
        } else if (helperOutReg !== undefined) {
          const outOrigin = curState.regOrigins.get(helperOutReg) ?? "unknown";
          if (outOrigin !== "non-stack") {
            const callerProvedDisjoint =
              outOrigin === "caller-checked-disjoint" && callerArgCheckedForChunk;
            for (const [off, spOrig] of Array.from(next.spilledOrigins.entries())) {
              if (!(callerProvedDisjoint && spOrig === "caller-checked-disjoint" && off < 0x20)) {
                next.spilledOrigins.delete(off);
                next.spilledCheckedMinLen.delete(off);
                next.spilledCheckedCountSlot.delete(off);
              }
            }
            for (const [r, off] of Array.from(next.regSpillSlot.entries())) {
              if (
                !(
                  callerProvedDisjoint &&
                  next.spilledOrigins.get(off) === "caller-checked-disjoint" &&
                  off < 0x20
                )
              ) {
                next.regSpillSlot.delete(r);
              }
            }
          }
        } else {
          for (let a = 0; a < 8; a++) {
            const ao = curState.regOrigins.get("x" + String(a));
            if (ao === "stack-local-safe" || ao === "stack-saved") {
              next.spilledOrigins.clear();
              next.spilledCheckedMinLen.clear();
              next.spilledCheckedCountSlot.clear();
              next.regSpillSlot.clear();
              break;
            }
          }
        }
        propagate(curNode.idx + 1, curNode.frame, next);
        continue;
      }

      // Direct unconditional or conditional branch (`b`, `b.cc`, `cbz`, `cbnz`, `tbz`, `tbnz`)
      if (isUnconditionalDirectBranch(ins.opName) || isConditionalBranch(ins.opName)) {
        if (ins.branchTarget === null) {
          return {
            ok: false,
            code: "win32-arm64-indirect-branch-forbidden",
            chunk: ch.name,
            offset: item.off,
            message: `Branch with null target in '${ch.name}' at +0x${item.off.toString(16)}`,
          };
        }
        const targetRva = item.rva + ins.branchTarget;
        // Leaf tail branch (`b slot_3_close`, `b map_win32_err_fs`) to another verified chunk entry.
        if (!isFramed && isUnconditionalDirectBranch(ins.opName) && allowedCallNameByRva.has(targetRva)) {
          continue;
        }
        const targetIdx = rvaToIdx.get(targetRva);
        if (targetIdx === undefined || targetIdx < bodyStartIdx) {
          return {
            ok: false,
            code: "win32-arm64-branch-oob",
            chunk: ch.name,
            offset: item.off,
            message: `Branch target 0x${targetRva.toString(16)} from '${ch.name}' at +0x${item.off.toString(16)} lands outside chunk body`,
          };
        }
        const takenState = cloneCfgState(curState);
        const fallState = cloneCfgState(curState);
        takenState.pendingOutBufCheck = false;
        fallState.pendingOutBufCheck = false;
        takenState.pendingOutBufLen = 0;
        fallState.pendingOutBufLen = 0;
        takenState.pendingCheckedSpillSlot = null;
        fallState.pendingCheckedSpillSlot = null;
        takenState.pendingCheckedCountSlot = null;
        fallState.pendingCheckedCountSlot = null;
        // `cbnz x0, .done` right after `bl check_out_buf`: fallthrough proves `x0 === 0` (`buf` is in bounds!).
        if (curState.pendingOutBufCheck && ins.opName === "cbnz" && normalizeGpr(ins.srcReg) === "x0") {
          fallState.outBufCheckedMinLen = curState.pendingOutBufLen;
          fallState.checkedOutPtrReg = "x1";
          fallState.checkedOutLenReg = "x2";
          if (curState.pendingCheckedSpillSlot !== null) {
            if (curState.pendingOutBufLen > 0) {
              fallState.spilledCheckedMinLen.set(
                curState.pendingCheckedSpillSlot,
                curState.pendingOutBufLen,
              );
            }
            if (curState.pendingCheckedCountSlot !== null) {
              fallState.spilledCheckedCountSlot.set(
                curState.pendingCheckedSpillSlot,
                curState.pendingCheckedCountSlot,
              );
            }
          }
        }
        // `cbz x0, .ok` right after `bl check_out_buf`: taken branch proves `x0 === 0`.
        if (curState.pendingOutBufCheck && ins.opName === "cbz" && normalizeGpr(ins.srcReg) === "x0") {
          takenState.outBufCheckedMinLen = curState.pendingOutBufLen;
          takenState.checkedOutPtrReg = "x1";
          takenState.checkedOutLenReg = "x2";
          if (curState.pendingCheckedSpillSlot !== null) {
            if (curState.pendingOutBufLen > 0) {
              takenState.spilledCheckedMinLen.set(
                curState.pendingCheckedSpillSlot,
                curState.pendingOutBufLen,
              );
            }
            if (curState.pendingCheckedCountSlot !== null) {
              takenState.spilledCheckedCountSlot.set(
                curState.pendingCheckedSpillSlot,
                curState.pendingCheckedCountSlot,
              );
            }
          }
        }
        propagate(targetIdx, curNode.frame, takenState);
        if (isConditionalBranch(ins.opName)) {
          propagate(curNode.idx + 1, curNode.frame, fallState);
        }
        continue;
      }

      // Check memory stores (writes, read-modify-write atomics, exclusives, pair stores, or unknown
      // non-read memory effects) for saved-slot integrity BEFORE advancing state.
      if (isStoreInsn(ins)) {
        let checkedMutatingAccess = false;
        for (let mi = 0; mi < ins.memAccess.length; mi++) {
          const m = ins.memAccess[mi]!;
          if (m.kind === "read") continue;
          checkedMutatingAccess = true;
          if (m.kind !== "write" && m.kind !== "readwrite") {
            return {
              ok: false,
              code: "win32-arm64-unproved-frame-store",
              chunk: ch.name,
              offset: item.off,
              message: `Unknown memory effect '${String(m.kind)}' on '${ins.opName}' in '${ch.name}' at +0x${item.off.toString(16)}`,
            };
          }
          const base = normalizeGpr(m.base);
          if (isFramed) {
            if (curNode.frame !== 0) {
              return {
                ok: false,
                code: "win32-arm64-epilog-invalid-insn",
                chunk: ch.name,
                offset: item.off,
                message: `Store '${ins.opName}' forbidden during epilog state ${String(curNode.frame)} in '${ch.name}' at +0x${item.off.toString(16)}`,
              };
            }
            if (base === "sp" || base === "x29") {
              const storeWidth = m.width > 0 ? m.width : 8;
              if (
                m.index !== null ||
                m.disp < savedEnd ||
                m.disp + storeWidth > expectedFrameBytes
              ) {
                return {
                  ok: false,
                  code: "win32-arm64-saved-slot-corrupted",
                  chunk: ch.name,
                  offset: item.off,
                  message: `Stack store '${ins.opName}' (${m.kind}) at [${String(base)}+${String(m.disp)}..+${String(m.disp + storeWidth)}] overlaps saved frame slots [0..${String(savedEnd)}) in '${ch.name}' at +0x${item.off.toString(16)}`,
                };
              }
            } else {
              const origin = base !== null ? (curState.regOrigins.get(base) ?? "unknown") : "unknown";
              const storeWidth = m.width > 0 ? m.width : 8;
              const isCheckedOutBufStore =
                base !== null &&
                base === curState.checkedOutPtrReg &&
                curState.checkedOutLenReg !== null &&
                m.index === null &&
                m.disp >= 0 &&
                m.disp + storeWidth <= curState.outBufCheckedMinLen;
              if (!isCheckedOutBufStore && (origin !== "non-stack" || m.index !== null)) {
                return {
                  ok: false,
                  code: "win32-arm64-unproved-frame-store",
                  chunk: ch.name,
                  offset: item.off,
                  message: `Store '${ins.opName}' (${m.kind}) through '${String(base)}' (origin=${origin}, index=${String(m.index)}) in '${ch.name}' at +0x${item.off.toString(16)} is not proved disjoint from saved frame slots`,
                };
              }
            }
          } else {
            // Leaf chunks may only store through proved `adrp`-derived non-stack pointers (e.g. parse_cmdline_utf8 -> .ctx).
            const origin = base !== null ? (curState.regOrigins.get(base) ?? "unknown") : "unknown";
            if (base === "sp" || base === "x29" || origin !== "non-stack") {
              return {
                ok: false,
                code: "win32-arm64-unproved-frame-store",
                chunk: ch.name,
                offset: item.off,
                message: `Leaf chunk '${ch.name}' store '${ins.opName}' (${m.kind}) through '${String(base)}' (origin=${origin}) at +0x${item.off.toString(16)} is not proved non-stack`,
              };
            }
          }
        }
        if (!checkedMutatingAccess) {
          return {
            ok: false,
            code: "win32-arm64-unproved-frame-store",
            chunk: ch.name,
            offset: item.off,
            message: `Store/atomic '${ins.opName}' without decoded write/readwrite address in '${ch.name}' at +0x${item.off.toString(16)}`,
          };
        }
      }

      // Track frame transitions and callee-saved register preservation (`x19..x28`, `x29`, `x30`, `v8..v15`).
      let nextFrame: FrameState = curNode.frame;
      if (isFramed) {
        if (curNode.frame === 0 && isMovSpFromFp(ins)) {
          nextFrame = 1;
        } else if (curNode.frame === 1 && savesX19X20 && isLdpX19X20At16(ins)) {
          nextFrame = 2;
        } else if (
          ((savesX19X20 && curNode.frame === 2) || (!savesX19X20 && curNode.frame === 1)) &&
          isLdpFpLrPost(ins, expectedFrameBytes)
        ) {
          nextFrame = 3;
        } else {
          if (curNode.frame !== 0) {
            return {
              ok: false,
              code: "win32-arm64-epilog-invalid-insn",
              chunk: ch.name,
              offset: item.off,
              message: `Unexpected instruction '${ins.opName}' during epilog state ${String(curNode.frame)} in '${ch.name}' at +0x${item.off.toString(16)}`,
            };
          }
          for (let wi = 0; wi < ins.writesRegs.length; wi++) {
            const reg = ins.writesRegs[wi]!;
            if (reg === "sp" || reg === "x29" || reg === "x30") {
              return {
                ok: false,
                code: "win32-arm64-frame-reg-clobber",
                chunk: ch.name,
                offset: item.off,
                message: `Framed chunk '${ch.name}' clobbers '${reg}' outside canonical epilog at +0x${item.off.toString(16)}`,
              };
            }
            if (CALLEE_SAVED_REGS.has(reg)) {
              const allowedSaved = savesX19X20 && (reg === "x19" || reg === "x20");
              if (!allowedSaved) {
                return {
                  ok: false,
                  code: "win32-arm64-callee-saved-clobber",
                  chunk: ch.name,
                  offset: item.off,
                  message: `Framed chunk '${ch.name}' clobbers unsaved callee-saved register '${reg}' at +0x${item.off.toString(16)}`,
                };
              }
            }
          }
        }
      } else {
        // Leaf chunk: must never write sp, x29, x30, x19..x28, or v8..v15 (d8..d15).
        for (let wi = 0; wi < ins.writesRegs.length; wi++) {
          const reg = ins.writesRegs[wi]!;
          if (reg === "sp" || reg === "x29" || reg === "x30" || CALLEE_SAVED_REGS.has(reg)) {
            return {
              ok: false,
              code: "win32-arm64-leaf-callee-saved-clobber",
              chunk: ch.name,
              offset: item.off,
              message: `Leaf chunk '${ch.name}' clobbers '${reg}' at +0x${item.off.toString(16)}`,
            };
          }
        }
      }

      // Advance abstract state (x16 IAT provenance, pointer origins, smallBoundedRegs, and outBufChecked).
      const next = cloneCfgState(curState);
      next.pendingOutBufCheck = false;
      next.pendingOutBufLen = 0;
      next.pendingCheckedSpillSlot = null;
      next.pendingCheckedCountSlot = null;

      // Track pointer origins spilled into framed local stack slots `[savedEnd, expectedFrameBytes)`.
      if (isFramed && ins.memAccess.length > 0) {
        let allFrameWrites = true;
        for (let mi = 0; mi < ins.memAccess.length; mi++) {
          const ma = ins.memAccess[mi]!;
          if (ma.kind !== "write" && ma.kind !== "readwrite") {
            allFrameWrites = false;
            continue;
          }
          if ((ma.base === "sp" || ma.base === "x29") && ma.index === null) {
            const writeEnd = ma.disp + ma.width;
            for (const off of Array.from(next.spilledOrigins.keys())) {
              if (ma.disp < off + 8 && writeEnd > off) {
                next.spilledOrigins.delete(off);
                next.spilledCheckedMinLen.delete(off);
                next.spilledCheckedCountSlot.delete(off);
              }
            }
            for (const [off, cslot] of Array.from(next.spilledCheckedCountSlot.entries())) {
              if (ma.disp < cslot + 4 && writeEnd > cslot) {
                next.spilledCheckedCountSlot.delete(off);
              }
            }
            for (const [r, cslot] of Array.from(next.regCheckedCountSlot.entries())) {
              if (ma.disp < cslot + 4 && writeEnd > cslot) {
                next.regCheckedCountSlot.delete(r);
              }
            }
            if (next.x2CountSlot !== null && ma.disp < next.x2CountSlot + 4 && writeEnd > next.x2CountSlot) {
              next.x2CountSlot = null;
            }
            if (
              next.x2ScaledCountSlot !== null &&
              ma.disp < next.x2ScaledCountSlot + 4 &&
              writeEnd > next.x2ScaledCountSlot
            ) {
              next.x2ScaledCountSlot = null;
            }
            if (next.w1CountSlot !== null && ma.disp < next.w1CountSlot + 4 && writeEnd > next.w1CountSlot) {
              next.w1CountSlot = null;
            }
            for (const [r, off] of Array.from(next.regSpillSlot.entries())) {
              if (ma.disp < off + 8 && writeEnd > off) {
                next.regSpillSlot.delete(r);
              }
            }
          } else {
            allFrameWrites = false;
            // Invalidate all tracked spill origins on any store that could alias a local stack
            // slot (only direct unindexed stores through a proved `non-stack` pointer are disjoint).
            const baseNorm = ma.base !== null ? normalizeGpr(ma.base) : null;
            const baseOrigin = baseNorm !== null ? curState.regOrigins.get(baseNorm) : undefined;
            const provedDisjointFromStack =
              ma.base !== null &&
              ma.base !== "sp" &&
              ma.base !== "x29" &&
              ma.index === null &&
              baseOrigin === "non-stack";
            if (!provedDisjointFromStack) {
              next.spilledOrigins.clear();
              next.spilledCheckedMinLen.clear();
              next.spilledCheckedCountSlot.clear();
              next.regSpillSlot.clear();
              next.regCheckedMinLen.clear();
              next.regCheckedCountSlot.clear();
              next.x2CountSlot = null;
              next.x2ScaledCountSlot = null;
              next.w1CountSlot = null;
            }
          }
        }
        if (allFrameWrites && ins.opName === "str" && ins.memAccess[0]!.width === 8 && ins.srcReg !== null) {
          const sn = normalizeGpr(ins.srcReg);
          const so = sn !== null ? curState.regOrigins.get(sn) : undefined;
          if (so !== undefined && so !== "unknown") next.spilledOrigins.set(ins.memAccess[0]!.disp, so);
        } else if (
          allFrameWrites &&
          ins.opName === "stp" &&
          ins.memAccess.length === 2 &&
          ins.memAccess[0]!.width === 8 &&
          ins.memAccess[1]!.width === 8
        ) {
          const r0 = ins.srcReg !== null ? normalizeGpr(ins.srcReg) : null;
          const r1 = ins.srcReg2 !== null ? normalizeGpr(ins.srcReg2) : null;
          const o0 = r0 !== null ? curState.regOrigins.get(r0) : undefined;
          const o1 = r1 !== null ? curState.regOrigins.get(r1) : undefined;
          if (o0 !== undefined && o0 !== "unknown") next.spilledOrigins.set(ins.memAccess[0]!.disp, o0);
          if (o1 !== undefined && o1 !== "unknown") next.spilledOrigins.set(ins.memAccess[1]!.disp, o1);
        }
      }

      // Update `x16` IAT provenance (`adrp x16, 0x1C000` -> `ldr x16, [x16, #slotOff]`).
      // Compute `ADRP` page base + signed 33-bit page offset at full 64-bit width (no 32-bit `>>> 0` truncation).
      if (ins.writesRegs.includes("x16")) {
        if (
          ins.opName === "adrp" &&
          ins.dstReg === "x16" &&
          ins.immediate !== null &&
          Number.isSafeInteger(ins.immediate) &&
          (BigInt(item.rva) & ~0xfffn) + BigInt(ins.immediate) === BigInt(WIN32_ARM64_LAYOUT.iatRva)
        ) {
          next.x16 = -1;
        } else if (
          curState.x16 === -1 &&
          ins.opName === "ldr" &&
          ins.dstReg === "x16" &&
          ins.memAccess.length === 1 &&
          ins.memAccess[0]!.base === "x16" &&
          ins.memAccess[0]!.index === null &&
          ARM64_IAT_NAME_BY_OFF.has(ins.memAccess[0]!.disp)
        ) {
          next.x16 = ins.memAccess[0]!.disp;
        } else {
          next.x16 = -2;
        }
      }

      // Update tracked checked-buffer `(checkedOutPtrReg, checkedOutLenReg, outBufCheckedMinLen)` proof
      // and count-slot coupling (`ldr w2, [sp, #disp]; lsl x2, x2, #4` <-> `ldr w1, [sp, #disp]`).
      if (ins.writesRegs.includes("x2")) {
        if (
          (ins.opName === "movz" || ins.opName === "mov") &&
          ins.dstReg === "x2" &&
          ins.srcReg === null &&
          ins.immediate !== null &&
          ins.immediate > 0 &&
          ins.immediate <= 0xffff
        ) {
          next.x2ConstLen = ins.immediate;
          next.x2CountSlot = null;
          next.x2ScaledCountSlot = null;
        } else if (
          isFramed &&
          ins.opName === "ldr" &&
          ins.opWidth === 32 &&
          ins.writeback === "none" &&
          ins.dstReg === "w2" &&
          ins.memAccess.length === 1 &&
          (ins.memAccess[0]!.base === "sp" || ins.memAccess[0]!.base === "x29") &&
          ins.memAccess[0]!.index === null &&
          ins.memAccess[0]!.width === 4
        ) {
          next.x2ConstLen = 0;
          next.x2CountSlot = ins.memAccess[0]!.disp;
          next.x2ScaledCountSlot = null;
        } else if (
          ins.opName === "lsl" &&
          ins.opWidth === 64 &&
          ins.dstReg === "x2" &&
          ins.srcReg === "x2" &&
          ins.immediate === 4 &&
          curState.x2CountSlot !== null
        ) {
          next.x2ConstLen = 0;
          next.x2CountSlot = null;
          next.x2ScaledCountSlot = curState.x2CountSlot;
        } else {
          next.x2ConstLen = 0;
          next.x2CountSlot = null;
          next.x2ScaledCountSlot = null;
        }
      }
      if (ins.writesRegs.includes("x1")) {
        if (
          isFramed &&
          ins.opName === "ldr" &&
          ins.opWidth === 32 &&
          ins.writeback === "none" &&
          ins.dstReg === "w1" &&
          ins.memAccess.length === 1 &&
          (ins.memAccess[0]!.base === "sp" || ins.memAccess[0]!.base === "x29") &&
          ins.memAccess[0]!.index === null &&
          ins.memAccess[0]!.width === 4
        ) {
          next.w1CountSlot = ins.memAccess[0]!.disp;
        } else {
          next.w1CountSlot = null;
        }
      }
      // Track 64-bit register moves (`mov x4, x1` / `mov x5, x2`) and downward clamps (`csel x2, x3, x2, hi`);
      // any other overwrite to `checkedOutPtrReg` or `checkedOutLenReg` immediately invalidates the proof.
      for (let wi = 0; wi < ins.writesRegs.length; wi++) {
        const w = normalizeGpr(ins.writesRegs[wi]!);
        if (w === null) continue;
        const isRegCopy64 =
          ins.opName === "mov" &&
          ins.opWidth === 64 &&
          normalizeGpr(ins.dstReg) === w &&
          ins.srcReg !== null &&
          ins.immediate === null;
        if (isRegCopy64) {
          const srcN = normalizeGpr(ins.srcReg);
          if (curState.checkedOutPtrReg !== null && srcN === curState.checkedOutPtrReg) {
            next.checkedOutPtrReg = w;
          } else if (w === next.checkedOutPtrReg) {
            next.checkedOutPtrReg = null;
            next.outBufCheckedMinLen = 0;
          }
          if (curState.checkedOutLenReg !== null && srcN === curState.checkedOutLenReg) {
            next.checkedOutLenReg = w;
          } else if (w === next.checkedOutLenReg) {
            next.checkedOutLenReg = null;
            next.outBufCheckedMinLen = 0;
          }
        } else {
          const isDownwardClamp =
            w === "x2" &&
            ins.opName === "csel" &&
            ins.opWidth === 64 &&
            ins.dstReg === "x2" &&
            curState.x3IsMaxInt32 &&
            curState.flagsCmpX2X3 &&
            ((ins.srcReg === "x3" && ins.srcReg2 === "x2" && (ins.condition === "hi" || ins.condition === "hs")) ||
              (ins.srcReg === "x2" && ins.srcReg2 === "x3" && (ins.condition === "lo" || ins.condition === "ls")));
          if (w === next.checkedOutPtrReg) {
            next.checkedOutPtrReg = null;
            next.outBufCheckedMinLen = 0;
          }
          if (w === next.checkedOutLenReg && !isDownwardClamp) {
            next.checkedOutLenReg = null;
            next.outBufCheckedMinLen = 0;
          }
        }
      }
      if (ins.writesRegs.includes("x3")) {
        next.x3IsMaxInt32 =
          (ins.opName === "mov" || ins.opName === "orr") &&
          (ins.dstReg === "w3" || ins.dstReg === "x3") &&
          ins.immediate === 0x7fffffff;
      }
      if (
        ins.opName === "cmp" &&
        ins.opWidth === 64 &&
        ins.srcReg === "x2" &&
        ins.srcReg2 === "x3" &&
        ins.immediate === null &&
        (ins.src2Modifier === null || ins.src2Modifier === undefined)
      ) {
        next.flagsCmpX2X3 = true;
      } else if (
        ins.flagEffect !== "none" ||
        ins.writesRegs.some((r) => {
          const nr = normalizeGpr(r);
          return nr === "x2" || nr === "x3";
        })
      ) {
        next.flagsCmpX2X3 = false;
      }

      // Update pointer provenance and small-bounded integer mask tracking for written GPRs.
      const dstNorm = normalizeGpr(ins.dstReg);
      for (let wi = 0; wi < ins.writesRegs.length; wi++) {
        const w = normalizeGpr(ins.writesRegs[wi]!);
        if (w === null || w === "sp" || w === "xzr" || w === "wzr") continue;
        next.regSpillSlot.delete(w);
        // Track unsigned small-bounded values (`0 <= val <= 0xfff`) proved by bitmask `and` or small `movz`.
        if (
          w === dstNorm &&
          ins.opName === "and" &&
          ins.immediate !== null &&
          ins.immediate >= 0 &&
          ins.immediate <= 0xfff
        ) {
          next.smallBoundedRegs.set(w, ins.immediate);
        } else if (
          w === dstNorm &&
          (ins.opName === "movz" || ins.opName === "mov") &&
          ins.srcReg === null &&
          ins.immediate !== null &&
          ins.immediate >= 0 &&
          ins.immediate <= 0xfff
        ) {
          next.smallBoundedRegs.set(w, ins.immediate);
        } else {
          next.smallBoundedRegs.delete(w);
        }
        next.regCheckedMinLen.delete(w);
        next.regCheckedCountSlot.delete(w);

        if (w === dstNorm) {
          if (ins.opName === "adrp" || ins.opName === "adr") {
            next.regOrigins.set(w, "non-stack");
          } else if (
            (ins.opName === "movz" || ins.opName === "mov") &&
            ins.srcReg === null &&
            ins.immediate === 0
          ) {
            next.regOrigins.set(w, "null");
          } else if (
            ins.opName === "add" &&
            (ins.srcReg === "sp" || ins.srcReg === "x29") &&
            ins.immediate !== null &&
            isFramed &&
            ins.immediate >= savedEnd &&
            ins.immediate + 8 <= expectedFrameBytes
          ) {
            next.regOrigins.set(w, "stack-local-safe");
          } else if (
            (ins.opName === "add" || ins.opName === "sub" || ins.opName === "mov") &&
            (ins.srcReg === "sp" || ins.srcReg === "x29")
          ) {
            // Any other address derived from `sp` or `x29` may point directly at saved FP/LR!
            next.regOrigins.set(w, "stack-saved");
          } else if (
            (ins.opName === "add" || ins.opName === "sub") &&
            ins.srcReg !== null &&
            ins.immediate !== null
          ) {
            const srcNorm = normalizeGpr(ins.srcReg);
            const srcOrig = srcNorm !== null ? (curState.regOrigins.get(srcNorm) ?? "unknown") : "unknown";
            if (srcOrig === "non-stack") next.regOrigins.set(w, "non-stack");
            else if (srcOrig === "stack-saved" || srcOrig === "stack-local-safe") next.regOrigins.set(w, "stack-saved");
            else next.regOrigins.delete(w);
          } else if (
            ins.opName === "add" &&
            ins.srcReg !== null &&
            ins.immediate === null &&
            ins.readsRegs.length === 2
          ) {
            // `add Rd, Rn, Rm[, lsl #k]` preserves `non-stack` ONLY when `Rn` is `non-stack`
            // and `(bound(Rm) << k) <= 0x4000`, preserves `caller-arg` when `Rn` is `caller-arg`
            // and `Rm` is non-stack-derived, and preserves `stack-saved` taint from any stack operand.
            const r0 = normalizeGpr(ins.srcReg);
            const r1 = normalizeGpr(ins.srcReg2);
            const o0 = r0 !== null ? (curState.regOrigins.get(r0) ?? "unknown") : "unknown";
            const o1 = r1 !== null ? (curState.regOrigins.get(r1) ?? "unknown") : "unknown";
            const bound1 = r1 !== null ? curState.smallBoundedRegs.get(r1) : undefined;
            const mod = ins.src2Modifier;
            let shiftAmt = -1;
            if (mod === null || mod === undefined) shiftAmt = 0;
            else if (mod.kind === "shift" && mod.shift === "lsl" && mod.amount >= 0 && mod.amount <= 12) {
              shiftAmt = mod.amount;
            }
            if (
              o0 === "stack-saved" ||
              o0 === "stack-local-safe" ||
              o1 === "stack-saved" ||
              o1 === "stack-local-safe"
            ) {
              next.regOrigins.set(w, "stack-saved");
            } else if (o0 === "non-stack" && bound1 !== undefined && shiftAmt >= 0 && (bound1 << shiftAmt) <= 0x4000) {
              next.regOrigins.set(w, "non-stack");
            } else if (o0 === "caller-checked-disjoint") {
              next.regOrigins.set(w, "caller-checked-disjoint");
            } else if (o0 === "caller-arg") {
              next.regOrigins.set(w, "caller-arg");
            } else {
              next.regOrigins.delete(w);
            }
            next.regSpillSlot.delete(w);
          } else if (ins.opName === "mov" && ins.srcReg !== null && ins.immediate === null) {
            const srcNorm = normalizeGpr(ins.srcReg);
            const srcOrig = srcNorm !== null ? (curState.regOrigins.get(srcNorm) ?? "unknown") : "unknown";
            if (srcOrig !== "unknown") next.regOrigins.set(w, srcOrig);
            else next.regOrigins.delete(w);
            const srcSlot = srcNorm !== null ? curState.regSpillSlot.get(srcNorm) : undefined;
            if (srcSlot !== undefined) next.regSpillSlot.set(w, srcSlot);
            else next.regSpillSlot.delete(w);
            const srcMinLen = srcNorm !== null ? curState.regCheckedMinLen.get(srcNorm) : undefined;
            if (srcMinLen !== undefined && srcMinLen > 0) next.regCheckedMinLen.set(w, srcMinLen);
            else next.regCheckedMinLen.delete(w);
            const srcCSlot = srcNorm !== null ? curState.regCheckedCountSlot.get(srcNorm) : undefined;
            if (srcCSlot !== undefined) next.regCheckedCountSlot.set(w, srcCSlot);
            else next.regCheckedCountSlot.delete(w);
          } else if (
            ins.opName === "ldr" &&
            ins.writeback === "none" &&
            ins.memAccess.length > 0 &&
            ins.memAccess[0]!.width === 8 &&
            (ins.memAccess[0]!.base === "sp" || ins.memAccess[0]!.base === "x29") &&
            ins.memAccess[0]!.index === null
          ) {
            const disp = ins.memAccess[0]!.disp;
            const spilled = curState.spilledOrigins.get(disp);
            if (spilled !== undefined && spilled !== "unknown") next.regOrigins.set(w, spilled);
            else next.regOrigins.delete(w);
            if (spilled === "caller-arg" && disp >= savedEnd && disp < 0x20) next.regSpillSlot.set(w, disp);
            else next.regSpillSlot.delete(w);
            const spMinLen = curState.spilledCheckedMinLen.get(disp);
            if (spMinLen !== undefined && spMinLen > 0) next.regCheckedMinLen.set(w, spMinLen);
            else next.regCheckedMinLen.delete(w);
            const spCSlot = curState.spilledCheckedCountSlot.get(disp);
            if (spCSlot !== undefined) next.regCheckedCountSlot.set(w, spCSlot);
            else next.regCheckedCountSlot.delete(w);
          } else if (
            ins.opName === "ldp" &&
            ins.writeback === "none" &&
            ins.memAccess.length > 0 &&
            ins.memAccess[0]!.width === 8 &&
            (ins.memAccess[0]!.base === "sp" || ins.memAccess[0]!.base === "x29") &&
            ins.memAccess[0]!.index === null
          ) {
            // Map each LDP destination strictly by its unfiltered positional operand slot:
            // dstReg (Rt) -> [base + disp], srcReg2 (Rt2) -> [base + disp + 8].
            const rt1Reg = ins.dstReg !== null ? normalizeGpr(ins.dstReg) : null;
            const rt2Reg = ins.srcReg2 !== null ? normalizeGpr(ins.srcReg2) : null;
            const ma = ins.memAccess[0]!;
            let slotOff: number | null = null;
            if (rt1Reg !== rt2Reg) {
              if (w === rt1Reg) slotOff = ma.disp;
              else if (w === rt2Reg) slotOff = ma.disp + 8;
            }
            const spilled = slotOff !== null ? curState.spilledOrigins.get(slotOff) : undefined;
            if (spilled !== undefined && spilled !== "unknown") next.regOrigins.set(w, spilled);
            else next.regOrigins.delete(w);
            const spMinLen = slotOff !== null ? curState.spilledCheckedMinLen.get(slotOff) : undefined;
            if (spMinLen !== undefined && spMinLen > 0) next.regCheckedMinLen.set(w, spMinLen);
            else next.regCheckedMinLen.delete(w);
            const spCSlot = slotOff !== null ? curState.spilledCheckedCountSlot.get(slotOff) : undefined;
            if (spCSlot !== undefined) next.regCheckedCountSlot.set(w, spCSlot);
            else next.regCheckedCountSlot.delete(w);
          } else {
            next.regOrigins.delete(w);
            next.regCheckedMinLen.delete(w);
            next.regCheckedCountSlot.delete(w);
          }
        } else if (
          ins.opName === "ldp" &&
          ins.writeback === "none" &&
          ins.memAccess.length > 0 &&
          ins.memAccess[0]!.width === 8 &&
          (ins.memAccess[0]!.base === "sp" || ins.memAccess[0]!.base === "x29") &&
          ins.memAccess[0]!.index === null
        ) {
          const rt1Reg = ins.dstReg !== null ? normalizeGpr(ins.dstReg) : null;
          const rt2Reg = ins.srcReg2 !== null ? normalizeGpr(ins.srcReg2) : null;
          const ma = ins.memAccess[0]!;
          let slotOff: number | null = null;
          if (rt1Reg !== rt2Reg) {
            if (w === rt1Reg) slotOff = ma.disp;
            else if (w === rt2Reg) slotOff = ma.disp + 8;
          }
          const spilled = slotOff !== null ? curState.spilledOrigins.get(slotOff) : undefined;
          if (spilled !== undefined && spilled !== "unknown") next.regOrigins.set(w, spilled);
          else next.regOrigins.delete(w);
        } else {
          const isPurePostIndexNonStackWriteback =
            ins.opClass !== "atomic" &&
            (ins.opName === "str" || ins.opName === "strb" || ins.opName === "strh" || ins.opName === "stp") &&
            ins.dstReg === null &&
            ins.writesRegs.length === 1 &&
            ins.memAccess.length > 0 &&
            ins.memAccess[0]!.kind === "write" &&
            ins.memAccess[0]!.index === null &&
            normalizeGpr(ins.memAccess[0]!.base) === w &&
            curState.regOrigins.get(w) === "non-stack";
          if (!isPurePostIndexNonStackWriteback) {
            next.regOrigins.delete(w);
          }
        }
      }

      propagate(curNode.idx + 1, nextFrame, next);
    }

    if (chunkKind === "self_verified" && chunkImports.size > 0) {
      return {
        ok: false,
        code: "win32-arm64-self-verified-iat-call",
        chunk: ch.name,
        offset: 0,
        message: `self_verified chunk '${ch.name}' must not perform OS IAT calls (${Array.from(chunkImports).join(", ")})`,
      };
    }

    activeChunks.push({
      name: ch.name,
      rva: ch.rva,
      slotIndex: ch.slotIndex,
      kind: chunkKind,
      byteLength: bytes.length,
      unwind: ch.unwind,
      importsCalled: Array.from(chunkImports).sort(),
    });
  }

  return {
    ok: true,
    target: "win32-aarch64",
    totalAuditedBytes,
    totalSelfVerifiedBytes,
    maxThunkBytes,
    activeChunks,
    observedImports: Array.from(observedImports).sort(),
    allowedImports: allowRes.importNames,
    importAllowlistDigest: allowRes.digestHex,
  };
}
