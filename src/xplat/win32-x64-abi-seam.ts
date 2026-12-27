/**
 * Static Windows x86-64 (`win32-x86_64`) `--abi-seam` verifier and minimal `KERNEL32.dll`
 * import allowlist derivation for the audited Win64 pass-through host shim.
 *
 * Proves statically over `WIN32_X64_SHIM_CHUNKS`:
 *  1. Hard byte ceilings (`<= 128 B`/slot thunk, `<= 3,072 B` total audited bytes).
 *  2. Every instruction decodes cleanly (`decodeLeaf` + pinned `ff 15 disp32` IAT call + `ud2`),
 *     with zero raw `syscall`/`int`/`sysenter` instructions.
 *  3. Every `ff 15 disp32` indirect call targets one of the 12 pinned `KERNEL32.dll` IAT slots.
 *  4. Every internal branch/call target lands on an exact instruction boundary inside the chunk
 *     or a known shim chunk / `core_main` (`0x4000`).
 *  5. Every host slot thunk obeys the exact Win64 self-aligning RBP frame prolog
 *     (`push rbp; mov rbp, rsp; and rsp, -16; sub rsp, N`), preserves all 6 portable callee-saved
 *     registers (`rbx, rbp, r12, r13, r14, r15`), and restores exact caller `rsp` + `rbp` on return.
 */
import { decodeLeaf, type DecodedInsn } from "../verify/decode-x64.ts";
import { resolveAllowedHostSlots } from "./host-abi.ts";
import {
  WIN32_X64_BCRYPT_IAT_RVA,
  WIN32_X64_BCRYPT_IMPORTS,
  WIN32_X64_KERNEL32_IMPORTS,
  WIN32_X64_LAYOUT,
  WIN32_X64_MAX_AUDITED_THUNK_BYTES,
  WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES,
  WIN32_X64_SHIM_CHUNKS,
  WIN32_X64_WS2_32_IAT_RVA,
  WIN32_X64_WS2_32_IMPORTS,
  parseWin32ShimChunkBytes,
  type Win32X64ShimChunk,
} from "./win32-x64-shim.ts";

const PORTABLE_X64_CALLEE_SAVED: ReadonlySet<string> = new Set([
  "rbx",
  "rbp",
  "r12",
  "r13",
  "r14",
  "r15",
]);

const PORTABLE_X64_NON_RBP_CALLEE_SAVED: ReadonlySet<string> = new Set([
  "rbx",
  "r12",
  "r13",
  "r14",
  "r15",
]);

/** Fixed `KERNEL32.dll` imports required by `_start`, `parse_cmdline_utf8`, `veh_handler`, and `thunk_unwind_handler`. */
export const FIXED_WIN32_X64_STARTUP_IMPORTS: readonly string[] = [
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

/** Per-slot additional `KERNEL32.dll` / `bcrypt.dll` / `WS2_32.dll` imports for full Phase 12 Core+FS+Net (`0..32`) Win32 x64 slice. */
export const WIN32_X64_SLOT_IMPORTS: Readonly<Record<number, readonly string[]>> = {
  0: ["ExitProcess"],
  1: ["GetLastError", "ReadFile", "WSAGetLastError", "recv"],
  2: ["GetLastError", "WSAGetLastError", "WriteFile", "send"],
  3: ["CloseHandle", "FindClose", "GetLastError", "WSAGetLastError", "closesocket"],
  4: ["VirtualAlloc"],
  5: ["VirtualFree"],
  6: ["QueryPerformanceCounter", "QueryPerformanceFrequency"],
  7: ["GetSystemTimePreciseAsFileTime"],
  8: ["CloseHandle", "CreateWaitableTimerExW", "SetWaitableTimer", "Sleep", "WaitForSingleObject"],
  9: ["BCryptGenRandom"],
  10: [],
  11: [],
  12: ["CloseHandle", "CreateFileW", "GetLastError", "MultiByteToWideChar"],
  13: ["GetFileAttributesExW", "GetLastError", "MultiByteToWideChar"],
  14: ["GetFileInformationByHandle", "GetLastError"],
  15: ["FindClose", "FindFirstFileW", "GetFileAttributesExW", "GetLastError", "MultiByteToWideChar"],
  16: ["FindNextFileW", "WideCharToMultiByte"],
  17: ["CloseHandle", "FindClose", "GetLastError", "WSAGetLastError", "closesocket"],
  18: ["CreateDirectoryW", "GetLastError", "MultiByteToWideChar"],
  19: ["DeleteFileW", "GetLastError", "MultiByteToWideChar", "RemoveDirectoryW"],
  20: ["GetLastError", "MoveFileExW", "MultiByteToWideChar"],
  21: ["CreateHardLinkW", "CreateSymbolicLinkW", "GetLastError", "MultiByteToWideChar"],
  22: ["CloseHandle", "CreateFileW", "GetLastError", "MultiByteToWideChar", "SetFileTime"],
  23: ["GetCurrentDirectoryW", "GetLastError", "WideCharToMultiByte"],
  24: ["GetFileAttributesExW", "GetLastError", "MultiByteToWideChar", "SetFileAttributesW"],
  25: ["GetLastError", "SetFilePointerEx"],
  26: ["WSAGetLastError", "WSAStartup", "bind", "closesocket", "ioctlsocket", "listen", "socket"],
  27: ["WSAGetLastError", "accept", "closesocket", "ioctlsocket"],
  28: ["WSAGetLastError", "WSAStartup", "closesocket", "connect", "socket"],
  29: ["WSAGetLastError", "shutdown"],
  30: [],
  31: [],
  32: ["Sleep", "WSAGetLastError", "WSAPoll"],
};

export type Win32AbiSeamChunkReport = {
  readonly name: string;
  readonly rva: number;
  readonly slotIndex: number;
  readonly kind: "audited_os_thunk" | "self_verified";
  readonly bytes: number;
  readonly iatCalls: readonly string[];
};

export type VerifyWin32AbiSeamResult =
  | {
      readonly ok: true;
      readonly totalAuditedBytes: number;
      readonly totalSelfVerifiedBytes: number;
      readonly maxThunkBytes: number;
      readonly chunkCount: number;
      readonly importsObserved: readonly string[];
      readonly chunks: readonly Win32AbiSeamChunkReport[];
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly chunk: string;
      readonly offset: number;
      readonly message: string;
    };

export type DeriveWin32ImportsResult =
  | { readonly ok: true; readonly imports: readonly string[] }
  | { readonly ok: false; readonly code: string; readonly message: string };

type DecodedWin32ShimItem =
  | { readonly kind: "leaf"; readonly off: number; readonly len: number; readonly insn: DecodedInsn }
  | { readonly kind: "iat_call"; readonly off: number; readonly len: number; readonly targetRva: number; readonly apiName: string }
  | { readonly kind: "ud2"; readonly off: number; readonly len: number };

function normX64Reg(reg: string): string {
  switch (reg) {
    case "eax": case "ax": case "al": case "ah": return "rax";
    case "ebx": case "bx": case "bl": case "bh": return "rbx";
    case "ecx": case "cx": case "cl": case "ch": return "rcx";
    case "edx": case "dx": case "dl": case "dh": return "rdx";
    case "esi": case "si": case "sil": return "rsi";
    case "edi": case "di": case "dil": return "rdi";
    case "ebp": case "bp": case "bpl": return "rbp";
    case "esp": case "sp": case "spl": return "rsp";
    case "r8d": case "r8w": case "r8b": return "r8";
    case "r9d": case "r9w": case "r9b": return "r9";
    case "r10d": case "r10w": case "r10b": return "r10";
    case "r11d": case "r11w": case "r11b": return "r11";
    case "r12d": case "r12w": case "r12b": return "r12";
    case "r13d": case "r13w": case "r13b": return "r13";
    case "r14d": case "r14w": case "r14b": return "r14";
    case "r15d": case "r15w": case "r15b": return "r15";
    default: return reg;
  }
}

/**
 * Derives the minimal sorted `KERNEL32.dll` import set required for a portable `win32-x86_64`
 * core given its declared `allowedHostSlots`.
 */
export function deriveWin32X64ImportAllowlist(
  allowedHostSlots: readonly string[],
): DeriveWin32ImportsResult {
  const resolved = resolveAllowedHostSlots(allowedHostSlots);
  if (!resolved.ok) {
    return { ok: false, code: resolved.code, message: resolved.message };
  }
  const set = new Set<string>(FIXED_WIN32_X64_STARTUP_IMPORTS);
  for (let i = 0; i < resolved.slots.length; i++) {
    const slot = resolved.slots[i]!;
    const apis = WIN32_X64_SLOT_IMPORTS[slot.index];
    if (apis === undefined) {
      return {
        ok: false,
        code: "win32-slot-not-implemented",
        message: `Slot '${slot.name}' (${String(slot.index)}) is not implemented in win32-x86_64 Phase 8`,
      };
    }
    for (let j = 0; j < apis.length; j++) set.add(apis[j]!);
  }
  return { ok: true, imports: Array.from(set).sort() };
}

/**
 * Verifies every audited Win64 x86-64 shim chunk statically for hard byte ceilings,
 * pinned `KERNEL32.dll` IAT call targets, exact Win64 RBP frame prolog/epilog discipline,
 * and preservation of all 6 portable callee-saved registers (`rbx, rbp, r12, r13, r14, r15`).
 */
export function verifyWin32X64AbiSeam(
  chunks: readonly Win32X64ShimChunk[] = WIN32_X64_SHIM_CHUNKS,
): VerifyWin32AbiSeamResult {
  const iatMap = new Map<number, string>();
  for (let i = 0; i < WIN32_X64_KERNEL32_IMPORTS.length; i++) {
    iatMap.set(WIN32_X64_LAYOUT.iatRva + i * 8, WIN32_X64_KERNEL32_IMPORTS[i]!);
  }
  for (let i = 0; i < WIN32_X64_BCRYPT_IMPORTS.length; i++) {
    iatMap.set(WIN32_X64_BCRYPT_IAT_RVA + i * 8, WIN32_X64_BCRYPT_IMPORTS[i]!);
  }
  for (let i = 0; i < WIN32_X64_WS2_32_IMPORTS.length; i++) {
    iatMap.set(WIN32_X64_WS2_32_IAT_RVA + i * 8, WIN32_X64_WS2_32_IMPORTS[i]!);
  }

  const chunkEntryRvas = new Set<number>();
  chunkEntryRvas.add(WIN32_X64_LAYOUT.coreRva); // _start -> core_main (0x4000)
  for (let i = 0; i < chunks.length; i++) {
    chunkEntryRvas.add(chunks[i]!.rva);
  }

  let totalAuditedBytes = 0;
  let totalSelfVerifiedBytes = 0;
  let maxThunkBytes = 0;
  const allImports = new Set<string>();
  const reports: Win32AbiSeamChunkReport[] = [];

  for (let ci = 0; ci < chunks.length; ci++) {
    const ch = chunks[ci]!;
    const chunkKind = ch.kind ?? "audited_os_thunk";
    const bytes = parseWin32ShimChunkBytes(ch);
    if (chunkKind === "self_verified") {
      totalSelfVerifiedBytes += bytes.length;
    } else {
      totalAuditedBytes += bytes.length;
    }
    if (ch.slotIndex >= 0) {
      if (bytes.length > maxThunkBytes) maxThunkBytes = bytes.length;
      if (bytes.length > WIN32_X64_MAX_AUDITED_THUNK_BYTES) {
        return {
          ok: false,
          code: "win32-abi-seam-thunk-size",
          chunk: ch.name,
          offset: 0,
          message: `Slot thunk '${ch.name}' is ${String(bytes.length)} B (ceiling ${String(WIN32_X64_MAX_AUDITED_THUNK_BYTES)} B)`,
        };
      }
    }

    // Decode chunk: allow `decodeLeaf` + pinned `ff 15 disp32` IAT call + `0f 0b` (`ud2`).
    const items: DecodedWin32ShimItem[] = [];
    let pos = 0;
    while (pos < bytes.length) {
      if (pos + 6 <= bytes.length && bytes[pos] === 0xff && bytes[pos + 1] === 0x15) {
        const dv = new DataView(Uint8Array.from(bytes.slice(pos + 2, pos + 6)).buffer);
        const disp = dv.getInt32(0, true);
        const targetRva = ch.rva + pos + 6 + disp;
        const apiName = iatMap.get(targetRva);
        if (apiName === undefined) {
          return {
            ok: false,
            code: "win32-abi-seam-unknown-iat",
            chunk: ch.name,
            offset: pos,
            message: `Indirect IAT call at 0x${(ch.rva + pos).toString(16)} targets unpinned RVA 0x${targetRva.toString(16)}`,
          };
        }
        items.push({ kind: "iat_call", off: pos, len: 6, targetRva, apiName });
        pos += 6;
        continue;
      }
      if (pos + 2 <= bytes.length && bytes[pos] === 0x0f && bytes[pos + 1] === 0x0b) {
        items.push({ kind: "ud2", off: pos, len: 2 });
        pos += 2;
        continue;
      }
      // Find next `ff 15` or `0f 0b` only by letting `decodeLeaf` advance cleanly up to the first disallowed op!
      const sub = bytes.slice(pos);
      const dec = decodeLeaf(sub);
      const emitDecodedInsns = (insns: readonly DecodedInsn[]): VerifyWin32AbiSeamResult | null => {
        for (let k = 0; k < insns.length; k++) {
          const ins = insns[k]!;
          const absOff = pos + ins.offset;
          if (ins.length === 6 && absOff + 6 <= bytes.length && bytes[absOff] === 0xff && bytes[absOff + 1] === 0x15) {
            const dv = new DataView(Uint8Array.from(bytes.slice(absOff + 2, absOff + 6)).buffer);
            const disp = dv.getInt32(0, true);
            const targetRva = ch.rva + absOff + 6 + disp;
            const apiName = iatMap.get(targetRva);
            if (apiName === undefined) {
              return {
                ok: false,
                code: "win32-abi-seam-unknown-iat",
                chunk: ch.name,
                offset: absOff,
                message: `Indirect IAT call at 0x${(ch.rva + absOff).toString(16)} targets unpinned RVA 0x${targetRva.toString(16)}`,
              };
            }
            items.push({ kind: "iat_call", off: absOff, len: 6, targetRva, apiName });
          } else {
            items.push({ kind: "leaf", off: absOff, len: ins.length, insn: ins });
          }
        }
        return null;
      };
      if (dec.ok) {
        const iatErr = emitDecodedInsns(dec.insns);
        if (iatErr !== null) return iatErr;
        pos = bytes.length;
      } else {
        if (dec.offset === 0) {
          return {
            ok: false,
            code: "win32-abi-seam-decode-error",
            chunk: ch.name,
            offset: pos,
            message: `Disallowed/undecodable opcode in '${ch.name}' at +0x${pos.toString(16)}: ${dec.message}`,
          };
        }
        const seg = decodeLeaf(sub.slice(0, dec.offset));
        if (!seg.ok) {
          return {
            ok: false,
            code: "win32-abi-seam-decode-error",
            chunk: ch.name,
            offset: pos + seg.offset,
            message: `Segment decode error in '${ch.name}': ${seg.message}`,
          };
        }
        const iatErr = emitDecodedInsns(seg.insns);
        if (iatErr !== null) return iatErr;
        pos += dec.offset;
      }
    }

    const insnOffsets = new Set<number>();
    const rvaToIdx = new Map<number, number>();
    for (let i = 0; i < items.length; i++) {
      const rva = ch.rva + items[i]!.off;
      insnOffsets.add(rva);
      rvaToIdx.set(rva, i);
    }

    // Check branch/call targets, ban indirect jumps/calls (only pinned `iat_call` allowed), raw syscall ban, and IAT collection.
    const chunkIats = new Set<string>();
    for (let i = 0; i < items.length; i++) {
      const it = items[i]!;
      if (it.kind === "iat_call") {
        chunkIats.add(it.apiName);
        allImports.add(it.apiName);
        continue;
      }
      if (it.kind === "ud2") continue;

      const ins = it.insn;
      if (ins.opName === "syscall" || ins.opName === "int" || ins.opName === "sysenter") {
        return {
          ok: false,
          code: "win32-abi-seam-raw-syscall",
          chunk: ch.name,
          offset: it.off,
          message: `Raw syscall/interrupt '${ins.opName}' is forbidden in Win32 shim`,
        };
      }
      const isControlTransfer =
        ins.opName === "jmp" ||
        ins.opName === "call" ||
        (ins.opName.length >= 2 && ins.opName[0] === "j");
      if (isControlTransfer && ins.branchTarget === null) {
        return {
          ok: false,
          code: "win32-abi-seam-indirect-control-flow",
          chunk: ch.name,
          offset: it.off,
          message: `Indirect control transfer '${ins.opName}' without pinned target is forbidden in '${ch.name}'`,
        };
      }
      if (ins.branchTarget !== null) {
        const relDelta = ins.branchTarget - (ins.offset + ins.length);
        const absTarget = ch.rva + it.off + it.len + relDelta;
        if (ins.opName === "call") {
          if (!chunkEntryRvas.has(absTarget)) {
            return {
              ok: false,
              code: "win32-abi-seam-unknown-call",
              chunk: ch.name,
              offset: it.off,
              message: `Direct call in '${ch.name}' targets unknown RVA 0x${absTarget.toString(16)}`,
            };
          }
        } else if (ins.opName === "jmp" && ch.unwind === "leaf" && chunkEntryRvas.has(absTarget)) {
          // Tail jump from leaf trampoline/wrapper to another verified shim chunk entry.
        } else if (!insnOffsets.has(absTarget)) {
          return {
            ok: false,
            code: "win32-abi-seam-bad-branch",
            chunk: ch.name,
            offset: it.off,
            message: `Branch '${ins.opName}' in '${ch.name}' targets non-instruction RVA 0x${absTarget.toString(16)}`,
          };
        }
      }
    }

    // Check Win64 RBP frame prolog + CFG frame-restoration along EVERY control-flow path on non-leaf chunks.
    if (ch.unwind !== "leaf") {
      // Exact 12-byte self-aligning Win64 prolog: `55 48 89 e5 48 83 e4 f0 48 83 ec <imm8>` (4 instructions: items[0..3])
      const prologOk =
        bytes.length >= 12 &&
        items.length >= 5 &&
        bytes[0] === 0x55 &&
        bytes[1] === 0x48 &&
        bytes[2] === 0x89 &&
        bytes[3] === 0xe5 &&
        bytes[4] === 0x48 &&
        bytes[5] === 0x83 &&
        bytes[6] === 0xe4 &&
        bytes[7] === 0xf0 &&
        bytes[8] === 0x48 &&
        bytes[9] === 0x83 &&
        bytes[10] === 0xec &&
        bytes[11]! >= 0x20 &&
        bytes[11]! % 16 === 0;
      if (!prologOk) {
        return {
          ok: false,
          code: "win32-abi-seam-bad-prolog",
          chunk: ch.name,
          offset: 0,
          message: `Chunk '${ch.name}' does not start with the required 12-byte self-aligning Win64 RBP prolog`,
        };
      }

      // CFG abstract frame states (integer codes for scriptc --strict):
      //   1 = FRAME_ACTIVE  (prolog completed; rbp holds saved rbp & caller rsp-8)
      //   2 = RSP_RESTORED  (`mov rsp, rbp` just executed from FRAME_ACTIVE)
      //   3 = READY_RET     (`pop rbp` just executed from RSP_RESTORED)
      const FRAME_ACTIVE = 1;
      const RSP_RESTORED = 2;
      const READY_RET = 3;
      // Frame-alias offset lattice per register:
      //   `< 0`: exact known negative offset below `rbp` (`rbp + off`)
      //   `0` (`ALIAS_ANY`): arbitrary or non-negative frame/stack alias (all stores rejected)
      const ALIAS_ANY = 0;
      const prologFrameSize = bytes[11]!;

      const stateAt = new Map<number, number>();
      const aliasAt = new Map<number, Map<string, number>>();
      const aliasSpilledAt = new Map<number, boolean>();
      const worklist: number[] = [4];
      stateAt.set(4, FRAME_ACTIVE);
      aliasAt.set(4, new Map<string, number>());
      aliasSpilledAt.set(4, false);
      let hasReturnOrTrap = false;

      const pushEdge = (
        targetIdx: number,
        nextState: number,
        fromOff: number,
        nextAliases?: ReadonlyMap<string, number>,
        nextAliasSpilled: boolean = false,
      ): VerifyWin32AbiSeamResult | null => {
        if (targetIdx < 4 || targetIdx >= items.length) {
          return {
            ok: false,
            code: "win32-abi-seam-bad-epilog",
            chunk: ch.name,
            offset: fromOff,
            message: `Control flow in '${ch.name}' targets prolog or falls off chunk end (idx=${String(targetIdx)})`,
          };
        }
        const prev = stateAt.get(targetIdx);
        const incomingAlias = nextAliases ?? new Map<string, number>();
        if (prev === undefined) {
          stateAt.set(targetIdx, nextState);
          aliasAt.set(targetIdx, new Map<string, number>(incomingAlias));
          aliasSpilledAt.set(targetIdx, nextAliasSpilled);
          worklist.push(targetIdx);
          return null;
        }
        if (prev !== nextState) {
          return {
            ok: false,
            code: "win32-abi-seam-bad-epilog",
            chunk: ch.name,
            offset: fromOff,
            message: `Inconsistent frame restoration state at join in '${ch.name}' (prev=${String(prev)}, next=${String(nextState)})`,
          };
        }
        const curAlias = aliasAt.get(targetIdx);
        let grew = false;
        if (curAlias !== undefined) {
          for (const [r, incOff] of incomingAlias) {
            const curOff = curAlias.get(r);
            if (curOff === undefined) {
              curAlias.set(r, incOff);
              grew = true;
            } else if (curOff !== ALIAS_ANY && curOff !== incOff) {
              curAlias.set(r, ALIAS_ANY);
              grew = true;
            }
          }
        }
        if (nextAliasSpilled && !(aliasSpilledAt.get(targetIdx) ?? false)) {
          aliasSpilledAt.set(targetIdx, true);
          grew = true;
        }
        if (grew) worklist.push(targetIdx);
        return null;
      };

      while (worklist.length > 0) {
        const idx = worklist.pop()!;
        const st = stateAt.get(idx)!;
        const curAliases = aliasAt.get(idx) ?? new Map<string, number>();
        const curAliasSpilled = aliasSpilledAt.get(idx) ?? false;
        const it = items[idx]!;

        if (it.kind === "ud2") {
          hasReturnOrTrap = true;
          continue;
        }
        if (it.kind === "iat_call") {
          if (st !== FRAME_ACTIVE) {
            return {
              ok: false,
              code: "win32-abi-seam-bad-epilog",
              chunk: ch.name,
              offset: it.off,
              message: `IAT call in '${ch.name}' occurs outside FRAME_ACTIVE state`,
            };
          }
          const afterCallAliases = new Map<string, number>(curAliases);
          for (const vr of ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"]) afterCallAliases.delete(vr);
          const e = pushEdge(idx + 1, FRAME_ACTIVE, it.off, afterCallAliases, curAliasSpilled);
          if (e !== null) return e;
          continue;
        }

        const ins = it.insn;
        const isMovRspRbp =
          ins.opName === "mov" &&
          ins.writesRegs.length === 1 &&
          ins.writesRegs[0] === "rsp" &&
          ins.readsRegs.length === 1 &&
          ins.readsRegs[0] === "rbp";
        const isPopRbp =
          ins.opName === "pop" &&
          ins.writesRegs.includes("rbp");

        if (ins.opName === "ret") {
          if (st !== READY_RET) {
            return {
              ok: false,
              code: "win32-abi-seam-bad-epilog",
              chunk: ch.name,
              offset: it.off,
              message: `Return in '${ch.name}' at +0x${it.off.toString(16)} reached without full 'mov rsp, rbp; pop rbp' epilog (state=${String(st)})`,
            };
          }
          hasReturnOrTrap = true;
          continue;
        }

        if (isMovRspRbp) {
          if (st !== FRAME_ACTIVE) {
            return {
              ok: false,
              code: "win32-abi-seam-bad-epilog",
              chunk: ch.name,
              offset: it.off,
              message: `'mov rsp, rbp' in '${ch.name}' at +0x${it.off.toString(16)} requires FRAME_ACTIVE state`,
            };
          }
          const e = pushEdge(idx + 1, RSP_RESTORED, it.off);
          if (e !== null) return e;
          continue;
        }

        if (isPopRbp) {
          if (st !== RSP_RESTORED) {
            return {
              ok: false,
              code: "win32-abi-seam-bad-epilog",
              chunk: ch.name,
              offset: it.off,
              message: `'pop rbp' in '${ch.name}' at +0x${it.off.toString(16)} reached without preceding 'mov rsp, rbp' (state=${String(st)})`,
            };
          }
          const e = pushEdge(idx + 1, READY_RET, it.off);
          if (e !== null) return e;
          continue;
        }

        // Any other instruction must execute strictly in FRAME_ACTIVE (never between mov rsp,rbp / pop rbp / ret).
        if (st !== FRAME_ACTIVE) {
          return {
            ok: false,
            code: "win32-abi-seam-bad-epilog",
            chunk: ch.name,
            offset: it.off,
            message: `Unexpected instruction '${ins.opName}' inside epilog sequence of '${ch.name}'`,
          };
        }

        const nextAliases = new Map<string, number>(curAliases);
        let nextAliasSpilled = curAliasSpilled;
        if (ch.name !== "_start") {
          // Reject any memory store that could overwrite the saved caller rbp ([rbp+0..+7]),
          // saved return address ([rbp+8..+15]), or caller frame ([rbp+16+]), and track when
          // a frame-alias value (or rbp/rsp) is spilled to memory so reloads cannot drop provenance.
          for (let mi = 0; mi < ins.memAccess.length; mi++) {
            const ma = ins.memAccess[mi]!;
            if (ma.kind !== "write" && ma.kind !== "readwrite") continue;
            const srcDataAliased =
              (ins.srcReg !== null &&
                (normX64Reg(ins.srcReg) === "rbp" ||
                  normX64Reg(ins.srcReg) === "rsp" ||
                  curAliases.has(normX64Reg(ins.srcReg)))) ||
              (ins.opName === "push" &&
                ins.readsRegs.some((r) => {
                  const nr = normX64Reg(r);
                  return nr === "rbp" || nr === "rsp" || curAliases.has(nr);
                })) ||
              ins.readsRegs.some((r) => curAliases.has(normX64Reg(r)));
            if (srcDataAliased) {
              nextAliasSpilled = true;
            }
            const wBytes = ma.width > 0 ? ma.width : 8;
            const isRegIndexedBitStore =
              ins.opClass === "bittest" &&
              (ins.opName === "bts" || ins.opName === "btr" || ins.opName === "btc") &&
              ins.srcReg !== null;
            if (ma.base === "rbp") {
              if (isRegIndexedBitStore || ma.index !== null || ma.disp >= 0 || ma.disp + wBytes > 0) {
                return {
                  ok: false,
                  code: "win32-abi-seam-frame-clobber",
                  chunk: ch.name,
                  offset: it.off,
                  message: isRegIndexedBitStore
                    ? `Chunk '${ch.name}' performs unbounded register-indexed bit store '${ins.opName}' via [rbp + ${String(ma.disp)}]`
                    : `Chunk '${ch.name}' writes to caller-frame / saved-rbp slot via [rbp + ${String(ma.disp)}]`,
                };
              }
            } else if (ma.base === "rsp") {
              if (
                isRegIndexedBitStore ||
                (ins.opName !== "push" && (ma.index !== null || ma.disp < 0 || ma.disp + wBytes > prologFrameSize))
              ) {
                return {
                  ok: false,
                  code: "win32-abi-seam-frame-clobber",
                  chunk: ch.name,
                  offset: it.off,
                  message: isRegIndexedBitStore
                    ? `Chunk '${ch.name}' performs unbounded register-indexed bit store '${ins.opName}' via [rsp + ${String(ma.disp)}]`
                    : `Chunk '${ch.name}' writes outside local prolog frame via [rsp + ${String(ma.disp)}] (frame=${String(prologFrameSize)} B)`,
                };
              }
            } else {
              const baseAlias = ma.base !== null ? curAliases.get(normX64Reg(ma.base)) : undefined;
              const indexAliased = ma.index !== null && curAliases.has(normX64Reg(ma.index));
              if (indexAliased) {
                return {
                  ok: false,
                  code: "win32-abi-seam-frame-clobber",
                  chunk: ch.name,
                  offset: it.off,
                  message: `Chunk '${ch.name}' writes through frame-pointer alias index register '${ma.index ?? "?"}'`,
                };
              }
              if (baseAlias !== undefined) {
                if (
                  isRegIndexedBitStore ||
                  baseAlias >= 0 ||
                  ma.index !== null ||
                  baseAlias + ma.disp >= 0 ||
                  baseAlias + ma.disp + wBytes > 0
                ) {
                  return {
                    ok: false,
                    code: "win32-abi-seam-frame-clobber",
                    chunk: ch.name,
                    offset: it.off,
                    message: isRegIndexedBitStore
                      ? `Chunk '${ch.name}' performs unbounded register-indexed bit store '${ins.opName}' through frame-pointer alias '${ma.base ?? "?"}'`
                      : `Chunk '${ch.name}' writes through frame-pointer alias register '${ma.base ?? "?"}' (rbp${String(baseAlias)}+${String(ma.disp)}, width=${String(wBytes)})`,
                  };
                }
              }
            }
          }

          // Track registers that alias `rbp`, `rsp`, or another frame-alias register, preserving
          // exact negative `rbp` offsets for `lea`/`add`/`sub`/`mov` and failing closed (`ALIAS_ANY`)
          // whenever arithmetic reaches `>= 0` or is non-constant.
          const isLoad = ins.opName !== "lea" && ins.memAccess.some((m) => m.kind === "read" || m.kind === "readwrite");
          let handledAliasUpdate = false;
          if (ins.opName === "lea" && ins.opWidth === 64 && ins.memAccess.length === 1 && ins.writesRegs.length === 1) {
            const dst = normX64Reg(ins.writesRegs[0]!);
            if (dst !== "rsp" && dst !== "rbp") {
              handledAliasUpdate = true;
              const m = ins.memAccess[0]!;
              const baseNorm = m.base !== null ? normX64Reg(m.base) : null;
              const idxNorm = m.index !== null ? normX64Reg(m.index) : null;
              if (idxNorm === null && baseNorm === "rbp") {
                nextAliases.set(dst, m.disp < 0 ? m.disp : ALIAS_ANY);
              } else if (idxNorm === null && baseNorm !== null && curAliases.has(baseNorm)) {
                const bo = curAliases.get(baseNorm)!;
                const nextOff = bo < 0 ? bo + m.disp : ALIAS_ANY;
                nextAliases.set(dst, nextOff < 0 ? nextOff : ALIAS_ANY);
              } else if (
                (baseNorm !== null && (baseNorm === "rsp" || baseNorm === "rbp" || curAliases.has(baseNorm))) ||
                (idxNorm !== null && (idxNorm === "rsp" || idxNorm === "rbp" || curAliases.has(idxNorm)))
              ) {
                nextAliases.set(dst, ALIAS_ANY);
              } else {
                nextAliases.delete(dst);
              }
            }
          } else if (
            (ins.opName === "add" || ins.opName === "sub") &&
            ins.opWidth === 64 &&
            !isLoad &&
            ins.immediate !== null &&
            ins.srcReg === null &&
            ins.dstReg !== null
          ) {
            const dst = normX64Reg(ins.dstReg);
            if (dst !== "rsp" && dst !== "rbp" && curAliases.has(dst)) {
              handledAliasUpdate = true;
              const curOff = curAliases.get(dst)!;
              const nextOff =
                curOff < 0
                  ? ins.opName === "add"
                    ? curOff + ins.immediate
                    : curOff - ins.immediate
                  : ALIAS_ANY;
              nextAliases.set(dst, nextOff < 0 ? nextOff : ALIAS_ANY);
            }
          } else if (
            ins.opName === "mov" &&
            ins.opWidth === 64 &&
            !isLoad &&
            ins.memAccess.length === 0 &&
            ins.srcReg !== null &&
            ins.dstReg !== null
          ) {
            const dst = normX64Reg(ins.dstReg);
            const src = normX64Reg(ins.srcReg);
            if (dst !== "rsp" && dst !== "rbp") {
              handledAliasUpdate = true;
              if (src === "rbp" || src === "rsp") {
                nextAliases.set(dst, ALIAS_ANY);
              } else if (curAliases.has(src)) {
                nextAliases.set(dst, curAliases.get(src)!);
              } else {
                nextAliases.delete(dst);
              }
            }
          }

          if (!handledAliasUpdate) {
            const readsFrameAlias =
              (!isLoad &&
                ins.readsRegs.some((r) => {
                  const nr = normX64Reg(r);
                  return nr === "rbp" || nr === "rsp" || curAliases.has(nr);
                })) ||
              (isLoad && curAliasSpilled);
            for (let wi = 0; wi < ins.writesRegs.length; wi++) {
              const nr = normX64Reg(ins.writesRegs[wi]!);
              if (nr === "rsp" || nr === "rbp") continue;
              if (readsFrameAlias) nextAliases.set(nr, ALIAS_ANY);
              else nextAliases.delete(nr);
            }
          }

          for (let wi = 0; wi < ins.writesRegs.length; wi++) {
            const nr = normX64Reg(ins.writesRegs[wi]!);
            if (PORTABLE_X64_NON_RBP_CALLEE_SAVED.has(nr)) {
              return {
                ok: false,
                code: "win32-abi-seam-callee-clobber",
                chunk: ch.name,
                offset: it.off,
                message: `Chunk '${ch.name}' clobbers portable callee-saved register '${nr}'`,
              };
            }
            if (nr === "rbp") {
              return {
                ok: false,
                code: "win32-abi-seam-callee-clobber",
                chunk: ch.name,
                offset: it.off,
                message: `Chunk '${ch.name}' modifies frame pointer 'rbp' outside prolog/epilog`,
              };
            }
          }
        }

        if (ins.opName === "jmp" && ins.branchTarget !== null) {
          const relDelta = ins.branchTarget - (ins.offset + ins.length);
          const absTarget = ch.rva + it.off + it.len + relDelta;
          const tIdx = rvaToIdx.get(absTarget);
          if (tIdx === undefined) {
            return {
              ok: false,
              code: "win32-abi-seam-bad-branch",
              chunk: ch.name,
              offset: it.off,
              message: `Jump target 0x${absTarget.toString(16)} not found in '${ch.name}'`,
            };
          }
          const e = pushEdge(tIdx, FRAME_ACTIVE, it.off, nextAliases, nextAliasSpilled);
          if (e !== null) return e;
        } else if (ins.branchTarget !== null && ins.opName !== "call") {
          const relDelta = ins.branchTarget - (ins.offset + ins.length);
          const absTarget = ch.rva + it.off + it.len + relDelta;
          const tIdx = rvaToIdx.get(absTarget);
          if (tIdx === undefined) {
            return {
              ok: false,
              code: "win32-abi-seam-bad-branch",
              chunk: ch.name,
              offset: it.off,
              message: `Branch target 0x${absTarget.toString(16)} not found in '${ch.name}'`,
            };
          }
          const e1 = pushEdge(tIdx, FRAME_ACTIVE, it.off, nextAliases, nextAliasSpilled);
          if (e1 !== null) return e1;
          const e2 = pushEdge(idx + 1, FRAME_ACTIVE, it.off, nextAliases, nextAliasSpilled);
          if (e2 !== null) return e2;
        } else {
          const e = pushEdge(idx + 1, FRAME_ACTIVE, it.off, nextAliases, nextAliasSpilled);
          if (e !== null) return e;
        }
      }

      if (!hasReturnOrTrap) {
        return {
          ok: false,
          code: "win32-abi-seam-no-exit",
          chunk: ch.name,
          offset: 0,
          message: `Chunk '${ch.name}' has no reachable ret or ud2 terminator`,
        };
      }
    } else {
      // Leaf helpers (`check_out_buf`, `xlate_win32_err`): must never touch `rsp` or ANY portable callee-saved register!
      for (let i = 0; i < items.length; i++) {
        const it = items[i]!;
        if (it.kind !== "leaf") {
          return {
            ok: false,
            code: "win32-abi-seam-leaf-call",
            chunk: ch.name,
            offset: it.off,
            message: `Leaf helper '${ch.name}' must not perform IAT calls or traps`,
          };
        }
        const ins = it.insn;
        if (ins.opName === "ret") continue;
        for (let wi = 0; wi < ins.writesRegs.length; wi++) {
          const nr = normX64Reg(ins.writesRegs[wi]!);
          if (nr === "rsp" || PORTABLE_X64_CALLEE_SAVED.has(nr)) {
            return {
              ok: false,
              code: "win32-abi-seam-leaf-clobber",
              chunk: ch.name,
              offset: it.off,
              message: `Leaf helper '${ch.name}' clobbers '${nr}'`,
            };
          }
        }
      }
    }

    if (chunkKind === "self_verified" && chunkIats.size > 0) {
      return {
        ok: false,
        code: "win32-abi-seam-self-verified-iat-call",
        chunk: ch.name,
        offset: 0,
        message: `self_verified chunk '${ch.name}' must not perform OS IAT calls (${Array.from(chunkIats).join(", ")})`,
      };
    }

    reports.push({
      name: ch.name,
      rva: ch.rva,
      slotIndex: ch.slotIndex,
      kind: chunkKind,
      bytes: bytes.length,
      iatCalls: Array.from(chunkIats).sort(),
    });
  }

  if (totalAuditedBytes > WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES) {
    return {
      ok: false,
      code: "win32-abi-seam-total-size",
      chunk: "*",
      offset: 0,
      message: `Total audited Win64 shim size ${String(totalAuditedBytes)} B exceeds ceiling ${String(WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES)} B`,
    };
  }

  return {
    ok: true,
    totalAuditedBytes,
    totalSelfVerifiedBytes,
    maxThunkBytes,
    chunkCount: chunks.length,
    importsObserved: Array.from(allImports).sort(),
    chunks: reports,
  };
}
