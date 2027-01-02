/**
 * Pure-TypeScript `win32-aarch64` 112 KiB PE32+ portable packer, ARM64 8-byte `.pdata` +
 * `.xdata` unwind metadata builder, `.reloc` ASLR generator, static PE32+ header auditor,
 * and fail-closed byte-for-byte re-derivation verifier.
 *
 * Strictly zero code generation: stamps pre-verified OS-free `arch-aarch64` core bytes,
 * immutable `core_rodata`, verbatim audited Win64 ARM64 shim chunks, and the 64-slot
 * trampoline table (`brk #0xF000`) into a deterministic 131,072-byte PE32+ executable
 * (`Machine = 0xAA64`, `File == RVA`, `SizeOfStackCommit == SizeOfStackReserve`,
 * high-entropy ASLR `.reloc`, and full ARM64 `.pdata`/`.xdata` unwind metadata covering
 * both shim and framed core functions).
 *
 * Mandatory write-safety default: refuses packing whenever `verifyWriteSafety` fails
 * (`write_safety: "proved-in-bounds"` required for native Windows execution).
 */
import { createHash } from "node:crypto";

import { decodeArm64Leaf, type DecodedInsn } from "../verify/decode-arm64.ts";
import { computeHostAbiSummaryDigest, resolveAllowedHostSlots, resolvePortableLayout } from "./host-abi.ts";
import {
  PORTABLE_RECEIPT_SCHEMA,
  computeVerifiedSubjectDigest,
  validatePortableReceipt,
  type PortableReceipt,
} from "./receipt.ts";
import {
  MAX_PORTABLE_STACK_BYTES,
  MAX_PROBED_PORTABLE_STACK_BYTES,
  PORTABLE_LAYOUT_LARGE_V1,
} from "./targets.ts";
import { resolvePortableCpuLevel, verifyCore } from "./verify-core.ts";
import {
  WIN32_ARM64_BCRYPT_IAT_RVA,
  WIN32_ARM64_BCRYPT_IMPORTS,
  WIN32_ARM64_BRK_WORD,
  WIN32_ARM64_CPU_GATE_IMPORT,
  WIN32_ARM64_CPU_GATE_RVA,
  WIN32_ARM64_KERNEL32_IMPORTS,
  WIN32_ARM64_LARGE_ENTRY_BRIDGE_HEX,
  WIN32_ARM64_LARGE_LAYOUT,
  WIN32_ARM64_LAYOUT,
  WIN32_ARM64_SHIM_CHUNKS,
  WIN32_ARM64_VEH_HANDLER_LARGE_HEX,
  WIN32_ARM64_WS2_32_IAT_RVA,
  WIN32_ARM64_WS2_32_IMPORTS,
  buildWin32Arm64Trampolines,
  parseWin32Arm64CpuGateBytes,
  parseWin32Arm64FixedHex,
  parseWin32Arm64ShimChunkBytes,
} from "./win32-arm64-shim.ts";
import { verifyWriteSafety } from "./write-safety.ts";

const PE_DOS_MAGIC = 0x5a4d; // "MZ"
const PE_NT_SIG = 0x00004550; // "PE\0\0"
const PE_OFFSET = 0x80;
export const IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
const IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002;
const IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020b;
const IMAGE_SUBSYSTEM_WINDOWS_CUI = 3;

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100;
const IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE = 0x8000;
const PE_DLL_CHARACTERISTICS =
  IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA |
  IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE |
  IMAGE_DLLCHARACTERISTICS_NX_COMPAT |
  IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE;

const IMAGE_REL_BASED_DIR64 = 10;

// Microsoft ARM64 `.xdata` unwind opcodes (LLVM AArch64WinEH / Microsoft ARM64 EH spec)
const ARM64_UWOP_ALLOC_L = 0xe0;
const ARM64_UWOP_SET_FP = 0xe1;
const ARM64_UWOP_END = 0xe4;

/** Phase 12 implemented Win32 ARM64 Core+FS+Net slots (`0..32`). */
export const WIN32_ARM64_IMPLEMENTED_SLOTS: ReadonlySet<number> = new Set([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
  12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
  26, 27, 28, 29, 30, 31, 32,
]);

export type Win32Arm64UnwindFunctionEntry = {
  readonly beginRva: number;
  readonly endRva: number;
  readonly xdataBytes: readonly number[];
  readonly hasExceptionHandler: boolean;
  readonly name: string;
};

export type ExtractArm64CoreUnwindResult =
  | { readonly ok: true; readonly entries: readonly Win32Arm64UnwindFunctionEntry[] }
  | { readonly ok: false; readonly code: string; readonly offset: number; readonly message: string };

export type PackWin32Arm64Options = {
  readonly coreBytes: readonly number[] | Uint8Array;
  readonly rodataBytes?: readonly number[] | Uint8Array;
  readonly allowedHostSlots: readonly string[];
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1`). */
  readonly layout?: string;
  /** Opt-in AArch64 CPU level (`armv8.0-a` default, or `armv8.2-a` with pinned `IsProcessorFeaturePresent` gate). */
  readonly cpuLevel?: string;
  /** Opt-in stack ceiling (default 192 KiB; up to 2 MiB with probed stack + PE stack reservation). */
  readonly maxStackBytes?: number;
};

export type PackWin32Arm64Result =
  | {
      readonly ok: true;
      readonly image: Uint8Array;
      readonly receipt: PortableReceipt;
      readonly stackCommitReserveBytes: number;
      readonly pdataCount: number;
      readonly coreFunctionCount: number;
      readonly imageSha256: string;
      readonly templateDigest: string;
      readonly shimBundleDigest: string;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly offset: number;
      readonly message: string;
    };

export type VerifyWin32Arm64RederivationResult =
  | { readonly ok: true; readonly imageSha256: string; readonly receipt: PortableReceipt }
  | { readonly ok: false; readonly code: string; readonly offset: number; readonly message: string };

export type InspectWin32Arm64PeResult =
  | {
      readonly ok: true;
      readonly machine: number;
      readonly dllCharacteristics: number;
      readonly stackReserve: number;
      readonly stackCommit: number;
      readonly sectionCount: number;
      readonly pdataCount: number;
      readonly relocEntryCount: number;
      readonly importedDlls: readonly string[];
      readonly importedFunctions: readonly string[];
      readonly thunkEhandlerCount: number;
      readonly entryPointRva: number;
      readonly sizeOfImage: number;
    }
  | { readonly ok: false; readonly code: string; readonly message: string };

function sha256Prefixed(data: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}

function alignUp(value: number, alignment: number): number {
  return Math.ceil(value / alignment) * alignment;
}

function writeU64LE(view: DataView, offset: number, value: number): void {
  const lo = value >>> 0;
  const hi = Math.floor(value / 0x100000000) >>> 0;
  view.setUint32(offset, lo, true);
  view.setUint32(offset + 4, hi, true);
}

function readU64LE(view: DataView, offset: number): number {
  const lo = view.getUint32(offset, true);
  const hi = view.getUint32(offset + 4, true);
  return hi * 0x100000000 + lo;
}

function writeAscii(buf: Uint8Array, offset: number, text: string): number {
  for (let i = 0; i < text.length; i++) {
    buf[offset + i] = text.charCodeAt(i) & 0x7f;
  }
  return offset + text.length;
}

function readCString(buf: Uint8Array, offset: number, maxLen: number): string {
  let out = "";
  const end = Math.min(buf.length, offset + maxLen);
  for (let i = offset; i < end; i++) {
    const ch = buf[i]!;
    if (ch === 0) break;
    out += String.fromCharCode(ch);
  }
  return out;
}

function writeU32LE(out: number[], value: number): void {
  out.push(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
}

/**
 * Builds a Microsoft ARM64 full `.xdata` record (4-byte aligned):
 *   Header word 0:
 *     bits[17:0]  = FunctionLength (bytes / 4)
 *     bits[19:18] = Vers (0)
 *     bit[20]     = X (1 if exceptionHandlerRva !== null)
 *     bit[21]     = E (1 if epilogAtEnd && mirror matches prolog at code index 0)
 *     bits[26:22] = EpilogCount (0 when E=1 with start index 0, or 0 when no epilog scopes)
 *     bits[31:27] = CodeWords (number of 32-bit unwind code words)
 *   Followed by `CodeWords * 4` bytes of unwind codes (padded with `0xE4`),
 *   followed by `[ExceptionHandlerRva, 0]` when `X = 1`.
 */
export function buildArm64XdataRecord(
  fnLenBytes: number,
  unwindCodeBytes: readonly number[],
  exceptionHandlerRva: number | null,
  epilogStartIndex: number | null,
): number[] {
  const fnWords = fnLenBytes >>> 2;
  const paddedCodes: number[] = [];
  for (let i = 0; i < unwindCodeBytes.length; i++) {
    paddedCodes.push(unwindCodeBytes[i]! & 0xff);
  }
  if (paddedCodes.length === 0 || paddedCodes[paddedCodes.length - 1] !== ARM64_UWOP_END) {
    paddedCodes.push(ARM64_UWOP_END);
  }
  while (paddedCodes.length % 4 !== 0) {
    paddedCodes.push(ARM64_UWOP_END);
  }
  const codeWords = paddedCodes.length >>> 2;
  const xBit = exceptionHandlerRva !== null ? 1 : 0;
  const eBit = epilogStartIndex !== null ? 1 : 0;
  const epilogField = epilogStartIndex !== null ? epilogStartIndex & 0x1f : 0;
  const headerWord =
    ((fnWords & 0x3ffff) |
      (xBit << 20) |
      (eBit << 21) |
      (epilogField << 22) |
      ((codeWords & 0x1f) << 27)) >>>
    0;
  const out: number[] = [];
  writeU32LE(out, headerWord);
  for (let i = 0; i < paddedCodes.length; i++) {
    out.push(paddedCodes[i]!);
  }
  if (exceptionHandlerRva !== null) {
    writeU32LE(out, exceptionHandlerRva >>> 0);
    writeU32LE(out, 0);
  }
  return out;
}

/** Encodes `save_fplr_x` (`stp x29, x30, [sp, #-N]!`, `16 <= N <= 512`, `N % 8 === 0`). */
function encodeSaveFpLrX(frameBytes: number): number[] {
  const z = (frameBytes >>> 3) - 1;
  return [0x80 | (z & 0x3f)];
}

/** Encodes `save_fplr` (`stp x29, x30, [sp, #off]`, `0 <= off <= 504`, `off % 8 === 0`). */
function encodeSaveFpLr(offsetBytes: number): number[] {
  return [0x40 | ((offsetBytes >>> 3) & 0x3f)];
}

/** Encodes `save_regp` (`stp x(19+k), x(20+k), [sp, #off]`, `0 <= k <= 8`, `off % 8 === 0`). */
function encodeSaveRegPair(k: number, offsetBytes: number): number[] {
  const z = (offsetBytes >>> 3) & 0x3f;
  const b0 = 0xc8 | ((k >>> 2) & 0x03);
  const b1 = ((k & 0x03) << 6) | z;
  return [b0, b1];
}

/** Encodes `save_regp_x` (`stp x(19+k), x(20+k), [sp, #-N]!`, `0 <= k <= 8`, `16 <= N <= 512`, `N % 16 === 0`). */
function encodeSaveRegPairX(k: number, allocBytes: number): number[] {
  const z = ((allocBytes >>> 3) - 1) & 0x3f;
  const b0 = 0xcc | ((k >>> 2) & 0x03);
  const b1 = ((k & 0x03) << 6) | z;
  return [b0, b1];
}

/** Encodes `save_reg` (`str x(19+k), [sp, #off]`, `0 <= k <= 10`, `off % 8 === 0`). */
function encodeSaveReg(k: number, offsetBytes: number): number[] {
  const z = (offsetBytes >>> 3) & 0x3f;
  const b0 = 0xd0 | ((k >>> 2) & 0x03);
  const b1 = ((k & 0x03) << 6) | z;
  return [b0, b1];
}

/** Encodes `save_reg_x` (`str x(19+k), [sp, #-N]!`, `0 <= k <= 10`, `16 <= N <= 256`, `N % 16 === 0`). */
function encodeSaveRegX(k: number, allocBytes: number): number[] {
  const z = ((allocBytes >>> 3) - 1) & 0x1f;
  const b0 = 0xd4 | ((k >>> 3) & 0x01);
  const b1 = ((k & 0x07) << 5) | z;
  return [b0, b1];
}

/** Encodes `save_fregp` (`stp d(8+k), d(9+k), [sp, #off]`, `0 <= k <= 6`, `0 <= off <= 504`, `off % 8 === 0`). */
function encodeSaveFregPair(k: number, offsetBytes: number): number[] {
  const z = (offsetBytes >>> 3) & 0x3f;
  const b0 = 0xd8 | ((k >>> 2) & 0x01);
  const b1 = ((k & 0x03) << 6) | z;
  return [b0, b1];
}

/** Encodes `save_fregp_x` (`stp d(8+k), d(9+k), [sp, #-N]!`, `0 <= k <= 6`, `16 <= N <= 512`, `N % 16 === 0`). */
function encodeSaveFregPairX(k: number, allocBytes: number): number[] {
  const z = ((allocBytes >>> 3) - 1) & 0x3f;
  const b0 = 0xda | ((k >>> 2) & 0x01);
  const b1 = ((k & 0x03) << 6) | z;
  return [b0, b1];
}

/** Encodes `save_freg` (`str d(8+k), [sp, #off]`, `0 <= k <= 7`, `0 <= off <= 504`, `off % 8 === 0`). */
function encodeSaveFreg(k: number, offsetBytes: number): number[] {
  const z = (offsetBytes >>> 3) & 0x3f;
  const b0 = 0xdc | ((k >>> 2) & 0x01);
  const b1 = ((k & 0x03) << 6) | z;
  return [b0, b1];
}

/** Encodes `save_freg_x` (`str d(8+k), [sp, #-N]!`, `0 <= k <= 7`, `16 <= N <= 256`, `N % 16 === 0`). */
function encodeSaveFregX(k: number, allocBytes: number): number[] {
  const z = ((allocBytes >>> 3) - 1) & 0x1f;
  const b0 = 0xde;
  const b1 = ((k & 0x07) << 5) | z;
  return [b0, b1];
}

/**
 * Encodes `alloc_s` (`N < 512`), `alloc_m` (`N < 32768`), or `alloc_l` (`0xE0`, 24-bit BE
 * `N / 16` up to `256 MiB - 16 B`) for `sub sp, sp, #N` (`N % 16 === 0`), per Microsoft
 * ARM64 EH / LLVM `AArch64WinEH`.
 */
function encodeAllocStack(allocBytes: number): number[] {
  const units = allocBytes >>> 4;
  if (units < 32) {
    return [units & 0x1f];
  }
  if (units < 2048) {
    return [0xc0 | ((units >>> 8) & 0x07), units & 0xff];
  }
  return [
    ARM64_UWOP_ALLOC_L,
    (units >>> 16) & 0xff,
    (units >>> 8) & 0xff,
    units & 0xff,
  ];
}

function parseCalleeSavedRegIndex(regName: string): number {
  if (!regName.startsWith("x")) return -1;
  const n = Number(regName.slice(1));
  if (!Number.isInteger(n) || n < 19 || n > 29) return -1;
  return n - 19;
}

function parseCalleeSavedFregIndex(regName: string): number {
  if (!regName.startsWith("d")) return -1;
  const n = Number(regName.slice(1));
  if (!Number.isInteger(n) || n < 8 || n > 15) return -1;
  return n - 8;
}

/**
 * Extracts validated Windows ARM64 `.pdata`/`.xdata` entries for every stack-allocating
 * function in an `arch-aarch64` verified core.
 *
 * Frameless functions (like `PORTABLE_CAT_ARM64` and `PORTABLE_ECHO_ARM64`) that never touch
 * `sp` require no `.pdata` entry under the Microsoft ARM64 exception-handling spec.
 * Any function with unrepresentable `sp` mutations fails closed (`win32-arm64-unwind-unrepresentable`).
 */
export function extractWin32Arm64CoreUnwindEntries(
  coreBytes: readonly number[] | Uint8Array,
  coreRva: number = WIN32_ARM64_LAYOUT.coreRva,
): ExtractArm64CoreUnwindResult {
  const bytesArr = coreBytes instanceof Uint8Array ? Array.from(coreBytes) : coreBytes;
  if (bytesArr.length === 0 || bytesArr.length % 4 !== 0) {
    return {
      ok: false,
      code: "win32-arm64-core-unaligned",
      offset: 0,
      message: `AArch64 core length (${String(bytesArr.length)}) must be a non-empty multiple of 4`,
    };
  }
  const decoded = decodeArm64Leaf(bytesArr);
  if (!decoded.ok) {
    return {
      ok: false,
      code: "win32-arm64-core-decode-failed",
      offset: decoded.offset,
      message: `Core decode failed during ARM64 .pdata extraction: ${decoded.message}`,
    };
  }

  const insns = decoded.insns;
  const offsetToIdx = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    offsetToIdx.set(insns[i]!.offset, i);
  }

  // Discover function entry offsets: 0 + every internal `bl` target (`branchTarget` is already absolute).
  const entrySet = new Set<number>([0]);
  for (let i = 0; i < insns.length; i++) {
    const ins = insns[i]!;
    if (ins.branchKind === "call" && ins.branchTarget !== null) {
      const target = ins.branchTarget;
      if (target >= 0 && target < bytesArr.length && offsetToIdx.has(target)) {
        entrySet.add(target);
      }
    }
  }
  const entriesSorted = Array.from(entrySet).sort((a, b) => a - b);

  const unwindEntries: Win32Arm64UnwindFunctionEntry[] = [];

  for (let fi = 0; fi < entriesSorted.length; fi++) {
    const fnStart = entriesSorted[fi]!;
    const fnEnd = fi + 1 < entriesSorted.length ? entriesSorted[fi + 1]! : bytesArr.length;
    const fnInsns: DecodedInsn[] = [];
    for (let i = 0; i < insns.length; i++) {
      const ins = insns[i]!;
      if (ins.offset >= fnStart && ins.offset < fnEnd) {
        fnInsns.push(ins);
      }
    }
    if (fnInsns.length === 0) continue;

    // Parse canonical prolog at fnStart.
    const prologOps: number[][] = [];
    let prologCount = 0;
    let frameSize = 0;
    let hasFp = false;

    for (let i = 0; i < fnInsns.length; i++) {
      const ins = fnInsns[i]!;
      // 1. stp x29, x30, [sp, #-N]! (pre-indexed frame allocation + fp/lr save)
      if (
        ins.opName === "stp" &&
        ins.opWidth === 64 &&
        ins.writeback === "pre" &&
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
        ins.memAccess[0]!.disp < 0 &&
        ins.immediate === ins.memAccess[0]!.disp
      ) {
        const alloc = -ins.memAccess[0]!.disp;
        if (alloc % 16 !== 0 || alloc < 16 || alloc > 512) {
          return {
            ok: false,
            code: "win32-arm64-unwind-unrepresentable",
            offset: ins.offset,
            message: `Unrepresentable pre-index stp x29,x30 frame size (${String(alloc)})`,
          };
        }
        prologOps.push(encodeSaveFpLrX(alloc));
        frameSize += alloc;
        prologCount = i + 1;
        continue;
      }
      // 2. sub sp, sp, #N (alloc_s / alloc_m / alloc_l 0xE0)
      if (
        ins.opName === "sub" &&
        ins.opWidth === 64 &&
        ins.dstReg === "sp" &&
        ins.srcReg === "sp" &&
        ins.srcReg2 === null &&
        ins.immediate !== null &&
        ins.immediate > 0
      ) {
        const alloc = ins.immediate;
        if (alloc % 16 !== 0 || alloc > 0x0ffffff0) {
          return {
            ok: false,
            code: "win32-arm64-unwind-unrepresentable",
            offset: ins.offset,
            message: `Unrepresentable sub sp frame size (${String(alloc)})`,
          };
        }
        prologOps.push(encodeAllocStack(alloc));
        frameSize += alloc;
        prologCount = i + 1;
        continue;
      }
      // 3. stp x29, x30, [sp, #off] (non-writeback)
      if (
        ins.opName === "stp" &&
        ins.opWidth === 64 &&
        ins.writeback === "none" &&
        ins.srcReg === "x29" &&
        ins.srcReg2 === "x30" &&
        ins.readsRegs.length === 3 &&
        ins.readsRegs[0] === "x29" &&
        ins.readsRegs[1] === "x30" &&
        ins.readsRegs[2] === "sp" &&
        ins.writesRegs.length === 0 &&
        ins.memAccess.length === 2 &&
        ins.memAccess[0]!.base === "sp" &&
        ins.memAccess[0]!.index === null &&
        ins.memAccess[0]!.width === 8 &&
        ins.memAccess[0]!.disp >= 0 &&
        ins.memAccess[0]!.disp <= 504 &&
        ins.memAccess[0]!.disp % 8 === 0
      ) {
        prologOps.push(encodeSaveFpLr(ins.memAccess[0]!.disp));
        prologCount = i + 1;
        continue;
      }
      // 4a. stp x(19+k), x(20+k), [sp, #off] (non-writeback) OR stp d(8+k), d(9+k), [sp, #off] (save_fregp)
      if (
        ins.opName === "stp" &&
        ins.opWidth === 64 &&
        ins.writeback === "none" &&
        ins.writesRegs.length === 0 &&
        ins.memAccess.length === 2 &&
        ins.memAccess[0]!.base === "sp" &&
        ins.memAccess[0]!.index === null &&
        ins.memAccess[0]!.width === 8 &&
        ins.memAccess[0]!.disp >= 0 &&
        ins.memAccess[0]!.disp <= 504 &&
        ins.memAccess[0]!.disp % 8 === 0 &&
        ins.readsRegs.length === 3
      ) {
        const r0 = parseCalleeSavedRegIndex(ins.readsRegs[0]!);
        const r1 = parseCalleeSavedRegIndex(ins.readsRegs[1]!);
        if (r0 >= 0 && r1 === r0 + 1 && r0 <= 8) {
          prologOps.push(encodeSaveRegPair(r0, ins.memAccess[0]!.disp));
          prologCount = i + 1;
          continue;
        }
        if (ins.srcReg !== null && ins.srcReg2 !== null) {
          const f0 = parseCalleeSavedFregIndex(ins.srcReg);
          const f1 = parseCalleeSavedFregIndex(ins.srcReg2);
          if (f0 >= 0 && f1 === f0 + 1 && f0 <= 6) {
            prologOps.push(encodeSaveFregPair(f0, ins.memAccess[0]!.disp));
            prologCount = i + 1;
            continue;
          }
        }
      }
      // 4b. pre-index stp x(19+k), x(20+k), [sp, #-N]! (save_regp_x) OR stp d(8+k), d(9+k), [sp, #-N]! (save_fregp_x)
      if (
        ins.opName === "stp" &&
        ins.opWidth === 64 &&
        ins.writeback === "pre" &&
        ins.writesRegs.length === 1 &&
        ins.writesRegs[0] === "sp" &&
        ins.readsRegs.length === 3 &&
        ins.readsRegs[2] === "sp" &&
        ins.memAccess.length === 2 &&
        ins.memAccess[0]!.base === "sp" &&
        ins.memAccess[0]!.index === null &&
        ins.memAccess[0]!.width === 8 &&
        ins.memAccess[0]!.disp < 0 &&
        ins.immediate === ins.memAccess[0]!.disp
      ) {
        const alloc = -ins.memAccess[0]!.disp;
        const r0 = parseCalleeSavedRegIndex(ins.readsRegs[0]!);
        const r1 = parseCalleeSavedRegIndex(ins.readsRegs[1]!);
        if (r0 >= 0 && r1 === r0 + 1 && r0 <= 8) {
          if (alloc % 16 !== 0 || alloc < 16 || alloc > 512) {
            return {
              ok: false,
              code: "win32-arm64-unwind-unrepresentable",
              offset: ins.offset,
              message: `Unrepresentable pre-index save_regp_x frame size (${String(alloc)})`,
            };
          }
          prologOps.push(encodeSaveRegPairX(r0, alloc));
          frameSize += alloc;
          prologCount = i + 1;
          continue;
        }
        if (ins.srcReg !== null && ins.srcReg2 !== null) {
          const f0 = parseCalleeSavedFregIndex(ins.srcReg);
          const f1 = parseCalleeSavedFregIndex(ins.srcReg2);
          if (f0 >= 0 && f1 === f0 + 1 && f0 <= 6) {
            if (alloc % 16 !== 0 || alloc < 16 || alloc > 512) {
              return {
                ok: false,
                code: "win32-arm64-unwind-unrepresentable",
                offset: ins.offset,
                message: `Unrepresentable pre-index save_fregp_x frame size (${String(alloc)})`,
              };
            }
            prologOps.push(encodeSaveFregPairX(f0, alloc));
            frameSize += alloc;
            prologCount = i + 1;
            continue;
          }
        }
      }
      // 5a. str x(19+k), [sp, #off] (save_reg) OR str d(8+k), [sp, #off] (save_freg)
      if (
        ins.opName === "str" &&
        ins.opWidth === 64 &&
        ins.writeback === "none" &&
        ins.writesRegs.length === 0 &&
        ins.memAccess.length === 1 &&
        ins.memAccess[0]!.base === "sp" &&
        ins.memAccess[0]!.index === null &&
        ins.memAccess[0]!.width === 8 &&
        ins.memAccess[0]!.disp >= 0 &&
        ins.memAccess[0]!.disp <= 504 &&
        ins.memAccess[0]!.disp % 8 === 0 &&
        ins.srcReg !== null
      ) {
        const r0 = parseCalleeSavedRegIndex(ins.srcReg);
        if (r0 >= 0) {
          prologOps.push(encodeSaveReg(r0, ins.memAccess[0]!.disp));
          prologCount = i + 1;
          continue;
        }
        const f0 = parseCalleeSavedFregIndex(ins.srcReg);
        if (f0 >= 0) {
          prologOps.push(encodeSaveFreg(f0, ins.memAccess[0]!.disp));
          prologCount = i + 1;
          continue;
        }
      }
      // 5b. pre-index str x(19+k), [sp, #-N]! (save_reg_x) OR str d(8+k), [sp, #-N]! (save_freg_x)
      if (
        ins.opName === "str" &&
        ins.opWidth === 64 &&
        ins.writeback === "pre" &&
        ins.writesRegs.length === 1 &&
        ins.writesRegs[0] === "sp" &&
        ins.memAccess.length === 1 &&
        ins.memAccess[0]!.base === "sp" &&
        ins.memAccess[0]!.index === null &&
        ins.memAccess[0]!.width === 8 &&
        ins.memAccess[0]!.disp < 0 &&
        ins.immediate === ins.memAccess[0]!.disp &&
        ins.srcReg !== null
      ) {
        const alloc = -ins.memAccess[0]!.disp;
        const r0 = parseCalleeSavedRegIndex(ins.srcReg);
        if (r0 >= 0) {
          if (alloc % 16 !== 0 || alloc < 16 || alloc > 256) {
            return {
              ok: false,
              code: "win32-arm64-unwind-unrepresentable",
              offset: ins.offset,
              message: `Unrepresentable pre-index save_reg_x frame size (${String(alloc)})`,
            };
          }
          prologOps.push(encodeSaveRegX(r0, alloc));
          frameSize += alloc;
          prologCount = i + 1;
          continue;
        }
        const f0 = parseCalleeSavedFregIndex(ins.srcReg);
        if (f0 >= 0) {
          if (alloc % 16 !== 0 || alloc < 16 || alloc > 256) {
            return {
              ok: false,
              code: "win32-arm64-unwind-unrepresentable",
              offset: ins.offset,
              message: `Unrepresentable pre-index save_freg_x frame size (${String(alloc)})`,
            };
          }
          prologOps.push(encodeSaveFregX(f0, alloc));
          frameSize += alloc;
          prologCount = i + 1;
          continue;
        }
      }
      // 6. mov x29, sp (set_fp)
      if (
        (ins.opName === "mov" || ins.opName === "add") &&
        ins.opWidth === 64 &&
        ins.dstReg === "x29" &&
        ins.srcReg === "sp" &&
        ins.srcReg2 === null &&
        (ins.src2Modifier === null || ins.src2Modifier === undefined) &&
        (ins.immediate === null || ins.immediate === 0) &&
        ins.readsRegs.length === 1 &&
        ins.writesRegs.length === 1
      ) {
        prologOps.push([ARM64_UWOP_SET_FP]);
        hasFp = true;
        prologCount = i + 1;
        continue;
      }
      break;
    }

    // Verify no unrepresentable SP mutations exist in the body outside recognized epilogs.
    const epilogIndices = new Set<number>();
    let epilogStartIndex: number | null = null;
    for (let i = prologCount; i < fnInsns.length; i++) {
      const ins = fnInsns[i]!;
      if (ins.branchKind === "ret") {
        // Walk backwards over canonical epilog instructions right before `ret`.
        let k = i - 1;
        let epilogCount = 0;
        while (k >= prologCount) {
          const prev = fnInsns[k]!;
          const isPostLdpRestore =
            (prev.opName === "ldp" || prev.opName === "ldr") &&
            prev.opWidth === 64 &&
            prev.writeback === "post" &&
            prev.writesRegs.includes("sp") &&
            prev.memAccess.length > 0 &&
            prev.memAccess[0]!.base === "sp" &&
            prev.memAccess[0]!.index === null &&
            prev.memAccess[0]!.width === 8 &&
            prev.memAccess[0]!.disp === 0 &&
            prev.immediate !== null &&
            prev.immediate > 0 &&
            prev.immediate % 16 === 0;
          const isAddSp =
            prev.opName === "add" &&
            prev.opWidth === 64 &&
            prev.dstReg === "sp" &&
            prev.srcReg === "sp" &&
            prev.srcReg2 === null &&
            prev.immediate !== null &&
            prev.immediate > 0 &&
            prev.immediate % 16 === 0;
          const isMovSpFp =
            (prev.opName === "mov" || prev.opName === "add") &&
            prev.opWidth === 64 &&
            prev.dstReg === "sp" &&
            prev.srcReg === "x29" &&
            prev.srcReg2 === null &&
            (prev.src2Modifier === null || prev.src2Modifier === undefined) &&
            (prev.immediate === null || prev.immediate === 0) &&
            prev.readsRegs.length === 1 &&
            prev.writesRegs.length === 1;
          const isLdpRestore =
            (prev.opName === "ldp" || prev.opName === "ldr") &&
            prev.opWidth === 64 &&
            prev.writeback === "none" &&
            prev.memAccess.length > 0 &&
            prev.memAccess[0]!.base === "sp" &&
            prev.memAccess[0]!.index === null &&
            prev.memAccess[0]!.width === 8 &&
            !prev.writesRegs.includes("sp");
          if (isPostLdpRestore || isAddSp || isMovSpFp || isLdpRestore) {
            epilogIndices.add(k);
            epilogCount++;
            k--;
          } else {
            break;
          }
        }
        if (i === fnInsns.length - 1) {
          if (epilogCount === prologOps.length) {
            epilogStartIndex = 0;
          } else if (
            hasFp &&
            prologOps.length > 0 &&
            prologOps[prologOps.length - 1]!.length === 1 &&
            prologOps[prologOps.length - 1]![0] === ARM64_UWOP_SET_FP &&
            epilogCount === prologOps.length - 1
          ) {
            // Canonical ARM64 epilog without `mov sp, x29`: skip leading `set_fp` byte (index 1).
            epilogStartIndex = 1;
          }
        }
      }
    }

    for (let i = prologCount; i < fnInsns.length; i++) {
      if (epilogIndices.has(i)) continue;
      const ins = fnInsns[i]!;
      if (ins.writesRegs.includes("sp")) {
        return {
          ok: false,
          code: "win32-arm64-unwind-unrepresentable",
          offset: ins.offset,
          message: `Unrepresentable SP mutation '${ins.opName}' in function body at core+0x${ins.offset.toString(16)}`,
        };
      }
    }

    // Frameless leaf function: no `.pdata` record needed under Microsoft ARM64 spec.
    if (prologOps.length === 0 && frameSize === 0 && !hasFp) {
      continue;
    }

    // Reverse prolog ops into unwind order (closest-to-body first).
    const unwindBytes: number[] = [];
    for (let i = prologOps.length - 1; i >= 0; i--) {
      const op = prologOps[i]!;
      for (let j = 0; j < op.length; j++) {
        unwindBytes.push(op[j]!);
      }
    }
    unwindBytes.push(ARM64_UWOP_END);
    const fnLenBytes = fnEnd - fnStart;
    if ((fnLenBytes >>> 2) > 0x3ffff) {
      return {
        ok: false,
        code: "win32-arm64-unwind-unrepresentable",
        offset: fnStart,
        message: `Function length ${String(fnLenBytes)} B exceeds ARM64 .xdata 18-bit FunctionLength limit`,
      };
    }
    const paddedCodeWords = Math.ceil(unwindBytes.length / 4);
    if (paddedCodeWords > 31) {
      return {
        ok: false,
        code: "win32-arm64-unwind-unrepresentable",
        offset: fnStart,
        message: `Prolog unwind codes (${String(paddedCodeWords)} words) exceed ARM64 .xdata 5-bit CodeWords limit`,
      };
    }

    const xdataBytes = buildArm64XdataRecord(fnLenBytes, unwindBytes, null, epilogStartIndex);
    unwindEntries.push({
      beginRva: coreRva + fnStart,
      endRva: coreRva + fnEnd,
      xdataBytes,
      hasExceptionHandler: false,
      name: fi === 0 ? "core_main" : `core_fn_0x${fnStart.toString(16)}`,
    });
  }

  return { ok: true, entries: unwindEntries };
}

type BuiltRdataDirectories = {
  readonly importDirSize: number;
  readonly iatSize: number;
  readonly pdataSize: number;
  readonly relocSize: number;
};

/**
 * Populates `.rdata` (`0x1C000..0x1FFFF`):
 *   - `0x1C000`: IAT (`12` `KERNEL32.dll` imports + NULL)
 *   - `0x1C100`: Import Directory + ILT + Hint/Name table + `"KERNEL32.dll"`
 *   - `0x1C800`: `.pdata` (`8`-byte `IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY` sorted ascending)
 *   - `0x1D800`: `.xdata` (4-byte aligned ARM64 `.xdata` records)
 *   - `0x1EE00`: 8-byte ASLR self-pointer (`ImageBase`) relocated by `.reloc`
 *   - `0x1F000`: `.reloc` (`IMAGE_REL_BASED_DIR64` targeting `0x1EE00`)
 */
function populateArm64RdataSection(
  image: Uint8Array,
  unwindEntries: readonly Win32Arm64UnwindFunctionEntry[],
  includeCpuGateImport: boolean = false,
): BuiltRdataDirectories {
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);

  const k32Imports = includeCpuGateImport
    ? [...WIN32_ARM64_KERNEL32_IMPORTS, WIN32_ARM64_CPU_GATE_IMPORT]
    : WIN32_ARM64_KERNEL32_IMPORTS;
  const k32Count = k32Imports.length;
  const bcCount = WIN32_ARM64_BCRYPT_IMPORTS.length;
  const wsCount = WIN32_ARM64_WS2_32_IMPORTS.length;
  const iatRva = WIN32_ARM64_LAYOUT.iatRva;
  const bcIatRva = WIN32_ARM64_BCRYPT_IAT_RVA;
  const wsIatRva = WIN32_ARM64_WS2_32_IAT_RVA;
  const iatSize = (wsIatRva + (wsCount + 1) * 8) - iatRva;

  const importDirRva = WIN32_ARM64_LAYOUT.importDirRva;
  const importDirSize = 80; // KERNEL32.dll + bcrypt.dll + WS2_32.dll + NULL terminator
  const k32IltRva = importDirRva + 0x50;
  const bcIltRva = k32IltRva + (k32Count + 1) * 8;
  const wsIltRva = bcIltRva + (bcCount + 1) * 8;
  let hintCursor = wsIltRva + (wsCount + 1) * 8;
  hintCursor = alignUp(hintCursor, 2);

  let overflowHintCursor = WIN32_ARM64_LAYOUT.aslrSlotRva + 0x20; // 0x1EE20..0x1EFFF (480 B free inside .rdata)
  const allocHintName = (fnName: string): number => {
    const need = alignUp(2 + fnName.length + 1, 2);
    let rva: number;
    if (includeCpuGateImport && hintCursor + need > WIN32_ARM64_LAYOUT.pdataRva) {
      rva = overflowHintCursor;
      overflowHintCursor = alignUp(rva + need, 2);
    } else {
      rva = hintCursor;
      hintCursor = alignUp(rva + need, 2);
    }
    view.setUint16(rva, 0, true);
    const end = writeAscii(image, rva + 2, fnName);
    image[end] = 0;
    return rva;
  };
  const allocDllName = (dllName: string): number => {
    const need = alignUp(dllName.length + 1, 2);
    let rva: number;
    if (includeCpuGateImport && hintCursor + need > WIN32_ARM64_LAYOUT.pdataRva) {
      rva = overflowHintCursor;
      overflowHintCursor = alignUp(rva + need, 2);
    } else {
      rva = hintCursor;
      hintCursor = alignUp(rva + need, 2);
    }
    const end = writeAscii(image, rva, dllName);
    image[end] = 0;
    return rva;
  };

  for (let i = 0; i < k32Count; i++) {
    const hintEntryRva = allocHintName(k32Imports[i]!);
    writeU64LE(view, iatRva + i * 8, hintEntryRva);
    writeU64LE(view, k32IltRva + i * 8, hintEntryRva);
  }
  writeU64LE(view, iatRva + k32Count * 8, 0);
  writeU64LE(view, k32IltRva + k32Count * 8, 0);

  for (let i = 0; i < bcCount; i++) {
    const hintEntryRva = allocHintName(WIN32_ARM64_BCRYPT_IMPORTS[i]!);
    writeU64LE(view, bcIatRva + i * 8, hintEntryRva);
    writeU64LE(view, bcIltRva + i * 8, hintEntryRva);
  }
  writeU64LE(view, bcIatRva + bcCount * 8, 0);
  writeU64LE(view, bcIltRva + bcCount * 8, 0);

  for (let i = 0; i < wsCount; i++) {
    const hintEntryRva = allocHintName(WIN32_ARM64_WS2_32_IMPORTS[i]!);
    writeU64LE(view, wsIatRva + i * 8, hintEntryRva);
    writeU64LE(view, wsIltRva + i * 8, hintEntryRva);
  }
  writeU64LE(view, wsIatRva + wsCount * 8, 0);
  writeU64LE(view, wsIltRva + wsCount * 8, 0);

  const k32DllNameRva = allocDllName("KERNEL32.dll");
  const bcDllNameRva = allocDllName("bcrypt.dll");
  const wsDllNameRva = allocDllName("WS2_32.dll");

  // Descriptor 0: KERNEL32.dll
  view.setUint32(importDirRva + 0, k32IltRva, true);
  view.setUint32(importDirRva + 4, 0, true);
  view.setUint32(importDirRva + 8, 0, true);
  view.setUint32(importDirRva + 12, k32DllNameRva, true);
  view.setUint32(importDirRva + 16, iatRva, true);

  // Descriptor 1: bcrypt.dll
  view.setUint32(importDirRva + 20, bcIltRva, true);
  view.setUint32(importDirRva + 24, 0, true);
  view.setUint32(importDirRva + 28, 0, true);
  view.setUint32(importDirRva + 32, bcDllNameRva, true);
  view.setUint32(importDirRva + 36, bcIatRva, true);

  // Descriptor 2: WS2_32.dll
  view.setUint32(importDirRva + 40, wsIltRva, true);
  view.setUint32(importDirRva + 44, 0, true);
  view.setUint32(importDirRva + 48, 0, true);
  view.setUint32(importDirRva + 52, wsDllNameRva, true);
  view.setUint32(importDirRva + 56, wsIatRva, true);

  // `.pdata` (0x1C800, 8 bytes/entry) + `.xdata` (0x1D800)
  const sorted = [...unwindEntries].sort((a, b) => a.beginRva - b.beginRva);
  let pdataCursor: number = WIN32_ARM64_LAYOUT.pdataRva;
  let xdataCursor: number = WIN32_ARM64_LAYOUT.xdataRva;

  for (let i = 0; i < sorted.length; i++) {
    const entry = sorted[i]!;
    const xdataRva = xdataCursor;
    for (let j = 0; j < entry.xdataBytes.length; j++) {
      image[xdataCursor + j] = entry.xdataBytes[j]!;
    }
    xdataCursor = alignUp(xdataCursor + entry.xdataBytes.length, 4);

    // IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY: { DWORD BeginAddress; DWORD UnwindData (Flag=00 -> xdataRva); }
    view.setUint32(pdataCursor + 0, entry.beginRva, true);
    view.setUint32(pdataCursor + 4, xdataRva, true);
    pdataCursor += 8;
  }
  const pdataSize = pdataCursor - WIN32_ARM64_LAYOUT.pdataRva;

  // ASLR self-pointer at `0x1EE00` + `.reloc` block at `0x1F000`.
  writeU64LE(view, WIN32_ARM64_LAYOUT.aslrSlotRva, WIN32_ARM64_LAYOUT.imageBase);

  const relocRva = WIN32_ARM64_LAYOUT.relocRva;
  const pageRva = WIN32_ARM64_LAYOUT.aslrSlotRva & ~0xfff;
  const pageOff = WIN32_ARM64_LAYOUT.aslrSlotRva & 0xfff;
  view.setUint32(relocRva + 0, pageRva, true);
  view.setUint32(relocRva + 4, 12, true);
  view.setUint16(relocRva + 8, (IMAGE_REL_BASED_DIR64 << 12) | pageOff, true);
  view.setUint16(relocRva + 10, 0, true);
  const relocSize = 12;

  return { importDirSize, iatSize, pdataSize, relocSize };
}

function writeSectionHeader(
  buf: Uint8Array,
  offset: number,
  name: string,
  virtualSize: number,
  virtualAddress: number,
  sizeOfRawData: number,
  pointerToRawData: number,
  characteristics: number,
): void {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  for (let i = 0; i < Math.min(8, name.length); i++) {
    buf[offset + i] = name.charCodeAt(i) & 0x7f;
  }
  view.setUint32(offset + 8, virtualSize, true);
  view.setUint32(offset + 12, virtualAddress, true);
  view.setUint32(offset + 16, sizeOfRawData, true);
  view.setUint32(offset + 20, pointerToRawData, true);
  view.setUint32(offset + 24, 0, true);
  view.setUint32(offset + 28, 0, true);
  view.setUint16(offset + 32, 0, true);
  view.setUint16(offset + 34, 0, true);
  view.setUint32(offset + 36, characteristics >>> 0, true);
}

function buildArm64PeHeaders(
  stackCommitReserveBytes: number,
  dirs: BuiltRdataDirectories,
  isLarge: boolean = false,
  entryPointRva: number = WIN32_ARM64_LAYOUT.shimBaseRva,
): Uint8Array {
  const hdr = new Uint8Array(WIN32_ARM64_LAYOUT.headerBytes);
  const view = new DataView(hdr.buffer, hdr.byteOffset, hdr.byteLength);

  // DOS Header
  view.setUint16(0x00, PE_DOS_MAGIC, true);
  view.setUint32(0x3c, PE_OFFSET, true);

  // PE Signature + COFF File Header (20 B)
  view.setUint32(PE_OFFSET, PE_NT_SIG, true);
  const coff = PE_OFFSET + 4;
  view.setUint16(coff + 0, IMAGE_FILE_MACHINE_ARM64, true);
  view.setUint16(coff + 2, isLarge ? 7 : 6, true); // NumberOfSections
  view.setUint32(coff + 4, 0, true); // TimeDateStamp = 0 (deterministic)
  view.setUint32(coff + 8, 0, true);
  view.setUint32(coff + 12, 0, true);
  view.setUint16(coff + 16, 240, true); // SizeOfOptionalHeader (PE32+)
  view.setUint16(coff + 18, IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE, true);

  // Optional Header PE32+ (240 B)
  const opt = coff + 20;
  const sizeOfCode = isLarge
    ? WIN32_ARM64_LARGE_LAYOUT.textSize + WIN32_ARM64_LARGE_LAYOUT.coreSecSize
    : WIN32_ARM64_LAYOUT.textSize;
  const sizeOfInitData = isLarge
    ? WIN32_ARM64_LARGE_LAYOUT.rodataBytes + WIN32_ARM64_LAYOUT.rdataBytes
    : WIN32_ARM64_LAYOUT.rodataBytes + WIN32_ARM64_LAYOUT.rdataBytes;
  const sizeOfImage = isLarge ? WIN32_ARM64_LARGE_LAYOUT.sizeOfImage : WIN32_ARM64_LAYOUT.sizeOfImage;

  view.setUint16(opt + 0, IMAGE_NT_OPTIONAL_HDR64_MAGIC, true);
  hdr[opt + 2] = 14;
  hdr[opt + 3] = 0;
  view.setUint32(opt + 4, sizeOfCode, true);
  view.setUint32(opt + 8, sizeOfInitData, true);
  view.setUint32(
    opt + 12,
    WIN32_ARM64_LAYOUT.ctxBytes + WIN32_ARM64_LAYOUT.shimDataBytes + WIN32_ARM64_LAYOUT.scratchBytes,
    true,
  );
  view.setUint32(opt + 16, entryPointRva, true); // AddressOfEntryPoint
  view.setUint32(opt + 20, WIN32_ARM64_LAYOUT.textRva, true);
  writeU64LE(view, opt + 24, WIN32_ARM64_LAYOUT.imageBase);
  view.setUint32(opt + 32, WIN32_ARM64_LAYOUT.sectionAlignment, true);
  view.setUint32(opt + 36, WIN32_ARM64_LAYOUT.fileAlignment, true);
  view.setUint16(opt + 40, 6, true); // MajorOperatingSystemVersion (6.0)
  view.setUint16(opt + 42, 0, true);
  view.setUint16(opt + 44, 0, true);
  view.setUint16(opt + 46, 0, true);
  view.setUint16(opt + 48, 6, true); // MajorSubsystemVersion (6.0)
  view.setUint16(opt + 50, 0, true);
  view.setUint32(opt + 52, 0, true);
  view.setUint32(opt + 56, sizeOfImage, true);
  view.setUint32(opt + 60, WIN32_ARM64_LAYOUT.headerBytes, true);
  view.setUint32(opt + 64, 0, true);
  view.setUint16(opt + 68, IMAGE_SUBSYSTEM_WINDOWS_CUI, true);
  view.setUint16(opt + 70, PE_DLL_CHARACTERISTICS, true);
  writeU64LE(view, opt + 72, stackCommitReserveBytes);
  writeU64LE(view, opt + 80, stackCommitReserveBytes);
  writeU64LE(view, opt + 88, 0x100000);
  writeU64LE(view, opt + 96, 0x1000);
  view.setUint32(opt + 104, 0, true);
  view.setUint32(opt + 108, 16, true);

  const dd = opt + 112;
  view.setUint32(dd + 1 * 8, WIN32_ARM64_LAYOUT.importDirRva, true);
  view.setUint32(dd + 1 * 8 + 4, dirs.importDirSize, true);
  view.setUint32(dd + 3 * 8, WIN32_ARM64_LAYOUT.pdataRva, true);
  view.setUint32(dd + 3 * 8 + 4, dirs.pdataSize, true);
  view.setUint32(dd + 5 * 8, WIN32_ARM64_LAYOUT.relocRva, true);
  view.setUint32(dd + 5 * 8 + 4, dirs.relocSize, true);
  view.setUint32(dd + 12 * 8, WIN32_ARM64_LAYOUT.iatRva, true);
  view.setUint32(dd + 12 * 8 + 4, dirs.iatSize, true);

  const sec = opt + 240;
  if (!isLarge) {
    writeSectionHeader(hdr, sec + 0 * 40, ".text", WIN32_ARM64_LAYOUT.textSize, WIN32_ARM64_LAYOUT.textRva, WIN32_ARM64_LAYOUT.textSize, WIN32_ARM64_LAYOUT.textRva, 0x60000020);
    writeSectionHeader(hdr, sec + 1 * 40, ".rodata", WIN32_ARM64_LAYOUT.rodataBytes, WIN32_ARM64_LAYOUT.rodataRva, WIN32_ARM64_LAYOUT.rodataBytes, WIN32_ARM64_LAYOUT.rodataRva, 0x40000040);
    writeSectionHeader(hdr, sec + 2 * 40, ".rdata", WIN32_ARM64_LAYOUT.rdataBytes, WIN32_ARM64_LAYOUT.rdataRva, WIN32_ARM64_LAYOUT.rdataBytes, WIN32_ARM64_LAYOUT.rdataRva, 0x40000040);
    writeSectionHeader(hdr, sec + 3 * 40, ".ctx", WIN32_ARM64_LAYOUT.ctxBytes, WIN32_ARM64_LAYOUT.ctxRva, 0, 0, 0xc0000080);
    writeSectionHeader(hdr, sec + 4 * 40, ".shim", WIN32_ARM64_LAYOUT.shimDataBytes, WIN32_ARM64_LAYOUT.shimDataRva, 0, 0, 0xc0000080);
    writeSectionHeader(hdr, sec + 5 * 40, ".scratch", WIN32_ARM64_LAYOUT.scratchBytes, WIN32_ARM64_LAYOUT.scratchRva, 0, 0, 0xc0000080);
  } else {
    writeSectionHeader(hdr, sec + 0 * 40, ".text", WIN32_ARM64_LARGE_LAYOUT.textSize, WIN32_ARM64_LAYOUT.textRva, WIN32_ARM64_LARGE_LAYOUT.textSize, WIN32_ARM64_LAYOUT.textRva, 0x60000020);
    writeSectionHeader(hdr, sec + 1 * 40, ".rdata", WIN32_ARM64_LAYOUT.rdataBytes, WIN32_ARM64_LAYOUT.rdataRva, WIN32_ARM64_LAYOUT.rdataBytes, WIN32_ARM64_LAYOUT.rdataRva, 0x40000040);
    writeSectionHeader(hdr, sec + 2 * 40, ".ctx", WIN32_ARM64_LAYOUT.ctxBytes, WIN32_ARM64_LAYOUT.ctxRva, 0, 0, 0xc0000080);
    writeSectionHeader(hdr, sec + 3 * 40, ".shim", WIN32_ARM64_LAYOUT.shimDataBytes, WIN32_ARM64_LAYOUT.shimDataRva, 0, 0, 0xc0000080);
    writeSectionHeader(hdr, sec + 4 * 40, ".scratch", WIN32_ARM64_LAYOUT.scratchBytes, WIN32_ARM64_LAYOUT.scratchRva, 0, 0, 0xc0000080);
    writeSectionHeader(hdr, sec + 5 * 40, ".core", WIN32_ARM64_LARGE_LAYOUT.coreSecSize, WIN32_ARM64_LARGE_LAYOUT.coreSecRva, WIN32_ARM64_LARGE_LAYOUT.coreSecSize, WIN32_ARM64_LARGE_LAYOUT.coreSecRawPtr, 0x60000020);
    writeSectionHeader(hdr, sec + 6 * 40, ".rodata", WIN32_ARM64_LARGE_LAYOUT.rodataBytes, WIN32_ARM64_LARGE_LAYOUT.rodataRva, WIN32_ARM64_LARGE_LAYOUT.rodataBytes, WIN32_ARM64_LARGE_LAYOUT.rodataRawPtr, 0x40000040);
  }

  return hdr;
}

/**
 * Stamps a verified OS-free `arch-aarch64` core into the `win32-aarch64` PE32+ executable
 * (`Machine = 0xAA64`, `Commit == Reserve`, `.reloc` ASLR, 8-byte `.pdata` + `.xdata` unwind
 * metadata, selective VEH, and `brk #0xF000`-stamped unused slots).
 */
export function packWin32Arm64PortablePe(opts: PackWin32Arm64Options): PackWin32Arm64Result {
  const layoutRes = resolvePortableLayout(opts.layout);
  if (!layoutRes.ok) {
    return { ok: false, code: layoutRes.code, offset: 0, message: layoutRes.message };
  }
  const isLarge = layoutRes.id === PORTABLE_LAYOUT_LARGE_V1;
  const coreMaxBytes = isLarge ? WIN32_ARM64_LARGE_LAYOUT.coreMaxBytes : WIN32_ARM64_LAYOUT.coreMaxBytes;
  const rodataMaxBytes = isLarge ? WIN32_ARM64_LARGE_LAYOUT.rodataBytes : WIN32_ARM64_LAYOUT.rodataBytes;
  const coreRva = isLarge ? WIN32_ARM64_LARGE_LAYOUT.coreRva : WIN32_ARM64_LAYOUT.coreRva;

  const cpuRes = resolvePortableCpuLevel("aarch64", opts.cpuLevel);
  if (!cpuRes.ok) {
    return { ok: false, code: cpuRes.code, offset: 0, message: cpuRes.message };
  }
  const requestedCpuLevel = cpuRes.portableLevel;

  const maxStackBytes = opts.maxStackBytes ?? MAX_PORTABLE_STACK_BYTES;
  if (
    !Number.isInteger(maxStackBytes) ||
    maxStackBytes < 0 ||
    maxStackBytes > MAX_PROBED_PORTABLE_STACK_BYTES
  ) {
    return {
      ok: false,
      code: "core-stack-ceiling-invalid",
      offset: 0,
      message: `maxStackBytes must be an integer in [0, ${String(MAX_PROBED_PORTABLE_STACK_BYTES)}]`,
    };
  }

  const rodataBytes = opts.rodataBytes ?? [];
  if (opts.coreBytes.length === 0) {
    return { ok: false, code: "core-empty", offset: 0, message: "coreBytes must not be empty" };
  }
  if (opts.coreBytes.length > coreMaxBytes) {
    return {
      ok: false,
      code: "core-too-large",
      offset: 0,
      message: `coreBytes (${String(opts.coreBytes.length)} B) exceeds ${String(coreMaxBytes)} B region`,
    };
  }
  if (rodataBytes.length > rodataMaxBytes) {
    return {
      ok: false,
      code: "rodata-too-large",
      offset: 0,
      message: `rodataBytes (${String(rodataBytes.length)} B) exceeds ${String(rodataMaxBytes)} B region`,
    };
  }

  const slotRes = resolveAllowedHostSlots(opts.allowedHostSlots);
  if (!slotRes.ok) {
    return { ok: false, code: slotRes.code, offset: 0, message: slotRes.message };
  }
  const enabledIndices = new Set<number>();
  for (let i = 0; i < slotRes.slots.length; i++) {
    const slot = slotRes.slots[i]!;
    if (!WIN32_ARM64_IMPLEMENTED_SLOTS.has(slot.index)) {
      return {
        ok: false,
        code: "win32-arm64-slot-not-implemented",
        offset: 0,
        message: `Host slot '${slot.name}' (${String(slot.index)}) is not yet implemented in the Phase 9 win32-aarch64 3-slot slice`,
      };
    }
    enabledIndices.add(slot.index);
  }

  // Mandatory Phase 2 core + Phase 3 write-safety proof before packing for native Windows execution!
  const coreBytesArr = opts.coreBytes instanceof Uint8Array ? Array.from(opts.coreBytes) : opts.coreBytes;
  const verifyOpts = {
    isa: "aarch64" as const,
    bytes: coreBytesArr,
    allowedHostSlots: slotRes.canonicalNames,
    entryMode: "core-program" as const,
    maxStackBytes,
    cpuLevel: requestedCpuLevel,
    layout: layoutRes.id,
    ...(opts.rodataBytes !== undefined && opts.rodataBytes.length > 0 ? { rodataBytes: opts.rodataBytes } : {}),
    deferCalleeSpillCheck: true,
  };
  const coreRes = verifyCore(verifyOpts);
  if (!coreRes.ok) {
    return { ok: false, code: coreRes.code, offset: coreRes.offset, message: coreRes.message };
  }
  const ws = verifyWriteSafety(verifyOpts);
  if (!ws.ok) {
    return { ok: false, code: ws.code, offset: ws.offset, message: ws.message };
  }

  const coreUnwind = extractWin32Arm64CoreUnwindEntries(opts.coreBytes, coreRva);
  if (!coreUnwind.ok) {
    return { ok: false, code: coreUnwind.code, offset: coreUnwind.offset, message: coreUnwind.message };
  }

  const stackCommitReserveBytes = alignUp(Math.max(0x40000, coreRes.maxStackBytes + 0x10000), 0x10000);

  const totalFileBytes = isLarge ? WIN32_ARM64_LARGE_LAYOUT.totalFileBytes : WIN32_ARM64_LAYOUT.totalFileBytes;
  const textFillSize = isLarge ? WIN32_ARM64_LARGE_LAYOUT.textSize : WIN32_ARM64_LAYOUT.textSize;
  const image = new Uint8Array(totalFileBytes);
  // Fill executable `.text` (and `.core` in `xplat-large-v1`) with `brk #0xF000` (`00 00 3e d4`) trap padding.
  const imgView = new DataView(image.buffer, image.byteOffset, image.byteLength);
  for (let off: number = WIN32_ARM64_LAYOUT.textRva; off < WIN32_ARM64_LAYOUT.textRva + textFillSize; off += 4) {
    imgView.setUint32(off, WIN32_ARM64_BRK_WORD, true);
  }
  if (isLarge) {
    for (
      let off: number = WIN32_ARM64_LARGE_LAYOUT.coreSecRawPtr;
      off < WIN32_ARM64_LARGE_LAYOUT.coreSecRawPtr + WIN32_ARM64_LARGE_LAYOUT.coreSecSize;
      off += 4
    ) {
      imgView.setUint32(off, WIN32_ARM64_BRK_WORD, true);
    }
  }

  let thunkHandlerRva = 0;
  for (let i = 0; i < WIN32_ARM64_SHIM_CHUNKS.length; i++) {
    if (WIN32_ARM64_SHIM_CHUNKS[i]!.name === "thunk_unwind_handler") {
      thunkHandlerRva = WIN32_ARM64_SHIM_CHUNKS[i]!.rva;
      break;
    }
  }

  // Stamp audited Win64 ARM64 shim chunks (`0x1000..0x3BFF`; disabled slot thunks stay `brk #0xF000`!).
  const shimHasher = createHash("sha256");
  const allUnwindEntries: Win32Arm64UnwindFunctionEntry[] = [];

  for (let i = 0; i < WIN32_ARM64_SHIM_CHUNKS.length; i++) {
    const chunk = WIN32_ARM64_SHIM_CHUNKS[i]!;
    const bytes =
      isLarge && chunk.name === "veh_handler"
        ? parseWin32Arm64FixedHex("veh_handler_large", WIN32_ARM64_VEH_HANDLER_LARGE_HEX)
        : parseWin32Arm64ShimChunkBytes(chunk);
    shimHasher.update(chunk.name + "\0");
    shimHasher.update(Uint8Array.from(bytes));
    const slotEnabled =
      chunk.slotIndex < 0 ||
      enabledIndices.has(chunk.slotIndex) ||
      (chunk.slotIndex === 3 && enabledIndices.has(17));
    if (!slotEnabled) {
      continue;
    }
    if (chunk.requiredAnySlot !== undefined && !chunk.requiredAnySlot.some((s) => enabledIndices.has(s))) {
      continue;
    }
    image.set(bytes, chunk.rva);

    if (chunk.unwind === "frame-fp-x19x20-32") {
      // Prolog: stp x29,x30,[sp,#-0x20]!; stp x19,x20,[sp,#0x10]; mov x29,sp
      const codes = [ARM64_UWOP_SET_FP, ...encodeSaveRegPair(0, 0x10), ...encodeSaveFpLrX(0x20), ARM64_UWOP_END];
      allUnwindEntries.push({
        beginRva: chunk.rva,
        endRva: chunk.rva + bytes.length,
        xdataBytes: buildArm64XdataRecord(bytes.length, codes, null, 0),
        hasExceptionHandler: false,
        name: chunk.name,
      });
    } else if (chunk.unwind === "frame-fp-16-ehandler") {
      // Prolog: stp x29,x30,[sp,#-0x10]!; mov x29,sp
      const codes = [ARM64_UWOP_SET_FP, ...encodeSaveFpLrX(0x10), ARM64_UWOP_END];
      allUnwindEntries.push({
        beginRva: chunk.rva,
        endRva: chunk.rva + bytes.length,
        xdataBytes: buildArm64XdataRecord(bytes.length, codes, thunkHandlerRva, 0),
        hasExceptionHandler: true,
        name: chunk.name,
      });
    } else if (chunk.unwind === "frame-fp-32-ehandler") {
      // Prolog: stp x29,x30,[sp,#-0x20]!; mov x29,sp
      const codes = [ARM64_UWOP_SET_FP, ...encodeSaveFpLrX(0x20), ARM64_UWOP_END];
      allUnwindEntries.push({
        beginRva: chunk.rva,
        endRva: chunk.rva + bytes.length,
        xdataBytes: buildArm64XdataRecord(bytes.length, codes, thunkHandlerRva, 0),
        hasExceptionHandler: true,
        name: chunk.name,
      });
    } else if (chunk.unwind === "frame-fp-64-ehandler") {
      // Prolog: stp x29,x30,[sp,#-0x40]!; mov x29,sp
      const codes = [ARM64_UWOP_SET_FP, ...encodeSaveFpLrX(0x40), ARM64_UWOP_END];
      allUnwindEntries.push({
        beginRva: chunk.rva,
        endRva: chunk.rva + bytes.length,
        xdataBytes: buildArm64XdataRecord(bytes.length, codes, thunkHandlerRva, 0),
        hasExceptionHandler: true,
        name: chunk.name,
      });
    }
  }

  const cpuGateBytes = parseWin32Arm64CpuGateBytes(requestedCpuLevel);
  const entryPointRva = cpuGateBytes !== null ? WIN32_ARM64_CPU_GATE_RVA : WIN32_ARM64_LAYOUT.shimBaseRva;
  if (cpuGateBytes !== null) {
    shimHasher.update("cpu_gate_armv8.2-a\0");
    shimHasher.update(Uint8Array.from(cpuGateBytes));
    image.set(cpuGateBytes, WIN32_ARM64_CPU_GATE_RVA);
    const gateCodes = [ARM64_UWOP_SET_FP, ...encodeSaveFpLrX(0x10), ARM64_UWOP_END];
    allUnwindEntries.push({
      beginRva: WIN32_ARM64_CPU_GATE_RVA,
      endRva: WIN32_ARM64_CPU_GATE_RVA + cpuGateBytes.length,
      xdataBytes: buildArm64XdataRecord(cpuGateBytes.length, gateCodes, null, null),
      hasExceptionHandler: false,
      name: "cpu_gate_armv8.2-a",
    });
  }
  if (isLarge) {
    const bridgeBytes = parseWin32Arm64FixedHex("large_entry_bridge", WIN32_ARM64_LARGE_ENTRY_BRIDGE_HEX);
    shimHasher.update("large_entry_bridge\0");
    shimHasher.update(Uint8Array.from(bridgeBytes));
    image.set(bridgeBytes, WIN32_ARM64_LAYOUT.coreRva);
  }
  const shimBundleDigest = "sha256:" + shimHasher.digest("hex");

  for (let i = 0; i < coreUnwind.entries.length; i++) {
    allUnwindEntries.push(coreUnwind.entries[i]!);
  }

  if (allUnwindEntries.length * 8 > WIN32_ARM64_LAYOUT.pdataMaxBytes) {
    return {
      ok: false,
      code: "win32-arm64-pdata-overflow",
      offset: 0,
      message: `PE32+ ARM64 .pdata overflow (${String(allUnwindEntries.length)} entries)`,
    };
  }
  let totalXdataBytes = 0;
  for (let i = 0; i < allUnwindEntries.length; i++) {
    totalXdataBytes += alignUp(allUnwindEntries[i]!.xdataBytes.length, 4);
  }
  if (totalXdataBytes > WIN32_ARM64_LAYOUT.xdataMaxBytes) {
    return {
      ok: false,
      code: "win32-arm64-xdata-overflow",
      offset: 0,
      message: `PE32+ ARM64 .xdata overflow (${String(totalXdataBytes)} B exceeds ${String(WIN32_ARM64_LAYOUT.xdataMaxBytes)} B region)`,
    };
  }

  if (!isLarge) {
    const tramps = buildWin32Arm64Trampolines(enabledIndices);
    image.set(tramps, WIN32_ARM64_LAYOUT.trampolineBaseRva);
    image.set(opts.coreBytes, WIN32_ARM64_LAYOUT.coreRva);
    if (rodataBytes.length > 0) {
      image.set(rodataBytes, WIN32_ARM64_LAYOUT.rodataRva);
    }
  } else {
    const tramps = buildWin32Arm64Trampolines(
      enabledIndices,
      WIN32_ARM64_LARGE_LAYOUT.trampolineTopRva,
      WIN32_ARM64_LARGE_LAYOUT.trampolineBaseRva,
    );
    const trampRawOff =
      WIN32_ARM64_LARGE_LAYOUT.coreSecRawPtr +
      (WIN32_ARM64_LARGE_LAYOUT.trampolineBaseRva - WIN32_ARM64_LARGE_LAYOUT.coreSecRva);
    const coreRawOff =
      WIN32_ARM64_LARGE_LAYOUT.coreSecRawPtr +
      (WIN32_ARM64_LARGE_LAYOUT.coreRva - WIN32_ARM64_LARGE_LAYOUT.coreSecRva);
    image.set(tramps, trampRawOff);
    image.set(opts.coreBytes, coreRawOff);
    if (rodataBytes.length > 0) {
      image.set(rodataBytes, WIN32_ARM64_LARGE_LAYOUT.rodataRawPtr);
    }
  }

  const dirs = populateArm64RdataSection(image, allUnwindEntries, cpuGateBytes !== null);
  const hdr = buildArm64PeHeaders(stackCommitReserveBytes, dirs, isLarge, entryPointRva);
  image.set(hdr, 0);

  const coreSha256 = sha256Prefixed(Uint8Array.from(opts.coreBytes));
  const rodataSha256 = sha256Prefixed(Uint8Array.from(rodataBytes));
  const imageSha256 = sha256Prefixed(image);
  const templateDigest = sha256Prefixed(hdr);

  const verifiedSubjectSha256 = computeVerifiedSubjectDigest({
    isa: "aarch64",
    cpu_level: requestedCpuLevel,
    entry_mode: "core-program",
    core_sha256: coreSha256,
    rodata_sha256: rodataSha256,
    relative_layout_id: layoutRes.id,
    allowed_host_slots: slotRes.canonicalNames,
    max_stack_bytes: coreRes.maxStackBytes,
    host_abi_summary_digest: computeHostAbiSummaryDigest(),
    verifier_version: "xplat-v1",
  });

  const receipt: PortableReceipt = {
    schema: PORTABLE_RECEIPT_SCHEMA,
    target: "win32-aarch64",
    isa: "aarch64",
    verified_subject_digest: verifiedSubjectSha256,
    core_sha256: coreSha256,
    rodata_sha256: rodataSha256,
    write_safety: "proved-in-bounds",
    load_safety: "proved-in-bounds",
    memory_spatial: "reads-and-stores",
    os_boundary: "host-table-only",
    launcher_policy: "not-run",
    template_digest: templateDigest,
    shim_bundle_digest: shimBundleDigest,
    signing_profile: "none",
    image_sha256: imageSha256,
    allowed_host_slots: slotRes.canonicalNames,
  };
  const receiptCheck = validatePortableReceipt(receipt);
  if (!receiptCheck.ok) {
    return {
      ok: false,
      code: receiptCheck.code,
      offset: 0,
      message: `Internal receipt validation failed: ${receiptCheck.message}`,
    };
  }

  return {
    ok: true,
    image,
    receipt,
    stackCommitReserveBytes,
    pdataCount: allUnwindEntries.length,
    coreFunctionCount: coreUnwind.entries.length,
    imageSha256,
    templateDigest,
    shimBundleDigest,
  };
}

/**
 * Fail-closed `verify-pe` by exact byte-for-byte re-derivation from `(core, rodata, allowedHostSlots)`.
 */
export function verifyWin32Arm64PeRederivation(
  imageBytes: Uint8Array,
  coreBytes: readonly number[] | Uint8Array,
  allowedHostSlots: readonly string[],
  rodataBytes?: readonly number[] | Uint8Array,
  extraOpts?: { readonly layout?: string; readonly cpuLevel?: string; readonly maxStackBytes?: number },
): VerifyWin32Arm64RederivationResult {
  const repacked = packWin32Arm64PortablePe({
    coreBytes,
    rodataBytes,
    allowedHostSlots,
    layout: extraOpts?.layout,
    cpuLevel: extraOpts?.cpuLevel,
    maxStackBytes: extraOpts?.maxStackBytes,
  });
  if (!repacked.ok) {
    return repacked;
  }
  if (imageBytes.length !== repacked.image.length) {
    return {
      ok: false,
      code: "pe-length-mismatch",
      offset: 0,
      message: `PE32+ image length ${String(imageBytes.length)} does not match expected ${String(repacked.image.length)}`,
    };
  }
  for (let i = 0; i < imageBytes.length; i++) {
    if (imageBytes[i] !== repacked.image[i]) {
      return {
        ok: false,
        code: "pe-byte-mismatch",
        offset: i,
        message: `PE32+ re-derivation byte mismatch at offset 0x${i.toString(16)}`,
      };
    }
  }
  return {
    ok: true,
    imageSha256: repacked.imageSha256,
    receipt: repacked.receipt,
  };
}

/**
 * Static PE32+ ARM64 header & directory auditor verifying `Machine = 0xAA64`,
 * `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT`, `StackCommit === StackReserve`,
 * non-overlapping W^X sections, valid 8-byte `.pdata` + `.xdata` records, `.reloc` ASLR,
 * and `KERNEL32.dll`-only imports.
 */
export function inspectWin32Arm64PeHeaders(image: Uint8Array): InspectWin32Arm64PeResult {
  if (image.length < WIN32_ARM64_LAYOUT.headerBytes) {
    return { ok: false, code: "pe-too-short", message: "Image shorter than PE32+ header" };
  }
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  if (view.getUint16(0, true) !== PE_DOS_MAGIC) {
    return { ok: false, code: "pe-bad-mz", message: "Missing DOS MZ signature" };
  }
  const peOff = view.getUint32(0x3c, true);
  if (peOff + 4 + 20 + 240 > image.length || view.getUint32(peOff, true) !== PE_NT_SIG) {
    return { ok: false, code: "pe-bad-sig", message: "Missing PE\\0\\0 signature" };
  }

  const coff = peOff + 4;
  const machine = view.getUint16(coff + 0, true);
  if (machine !== IMAGE_FILE_MACHINE_ARM64) {
    return {
      ok: false,
      code: "pe-wrong-machine",
      message: `Expected IMAGE_FILE_MACHINE_ARM64 (0xAA64), got 0x${machine.toString(16)}`,
    };
  }
  const sectionCount = view.getUint16(coff + 2, true);
  const optSize = view.getUint16(coff + 16, true);
  const fileChars = view.getUint16(coff + 18, true);
  if ((fileChars & 0x0001) !== 0) {
    return { ok: false, code: "pe-relocs-stripped", message: "IMAGE_FILE_RELOCS_STRIPPED must not be set" };
  }
  const opt = coff + 20;
  if (view.getUint16(opt + 0, true) !== IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return { ok: false, code: "pe-not-pe32plus", message: "Expected PE32+ optional header magic 0x20B" };
  }

  const entryPointRva = view.getUint32(opt + 16, true);
  const sizeOfImage = view.getUint32(opt + 56, true);
  const dllCharacteristics = view.getUint16(opt + 70, true);
  if ((dllCharacteristics & PE_DLL_CHARACTERISTICS) !== PE_DLL_CHARACTERISTICS) {
    return {
      ok: false,
      code: "pe-missing-security-flags",
      message: `Missing required DllCharacteristics (got 0x${dllCharacteristics.toString(16)})`,
    };
  }
  const stackReserve = readU64LE(view, opt + 72);
  const stackCommit = readU64LE(view, opt + 80);
  if (stackReserve === 0 || stackCommit !== stackReserve) {
    return {
      ok: false,
      code: "pe-stack-commit-mismatch",
      message: `SizeOfStackCommit (0x${stackCommit.toString(16)}) must equal SizeOfStackReserve (0x${stackReserve.toString(16)})`,
    };
  }

  // Validate sections: W^X and non-overlapping virtual ranges.
  const secBase = opt + optSize;
  let prevVmEnd: number = WIN32_ARM64_LAYOUT.headerBytes;
  for (let i = 0; i < sectionCount; i++) {
    const s = secBase + i * 40;
    if (s + 40 > image.length) {
      return { ok: false, code: "pe-section-oob", message: "Section table out of bounds" };
    }
    const vSize = view.getUint32(s + 8, true);
    const vAddr = view.getUint32(s + 12, true);
    const rawSize = view.getUint32(s + 16, true);
    const rawPtr = view.getUint32(s + 20, true);
    const chars = view.getUint32(s + 36, true);
    if ((chars & 0x20000000) !== 0 && (chars & 0x80000000) !== 0) {
      return { ok: false, code: "pe-wx-section", message: `Section ${String(i)} violates W^X` };
    }
    if (vAddr < prevVmEnd || vAddr + vSize > sizeOfImage) {
      return { ok: false, code: "pe-section-overlap", message: `Section ${String(i)} overlaps or exceeds SizeOfImage` };
    }
    if (rawSize > 0 && rawPtr + rawSize > image.length) {
      return { ok: false, code: "pe-section-raw-oob", message: `Section ${String(i)} raw data out of bounds` };
    }
    prevVmEnd = vAddr + alignUp(vSize, WIN32_ARM64_LAYOUT.sectionAlignment);
  }

  const dd = opt + 112;
  const importRva = view.getUint32(dd + 1 * 8, true);
  const importSize = view.getUint32(dd + 1 * 8 + 4, true);
  const pdataRva = view.getUint32(dd + 3 * 8, true);
  const pdataSize = view.getUint32(dd + 3 * 8 + 4, true);
  const relocRva = view.getUint32(dd + 5 * 8, true);
  const relocSize = view.getUint32(dd + 5 * 8 + 4, true);

  // Verify 8-byte ARM64 `.pdata` records sorted ascending + valid `.xdata`.
  if (pdataRva === 0 || pdataSize === 0 || pdataSize % 8 !== 0 || pdataRva + pdataSize > image.length) {
    return { ok: false, code: "pe-bad-pdata", message: "Missing or malformed ARM64 .pdata directory" };
  }
  const pdataCount = pdataSize / 8;
  let prevEnd = 0;
  let thunkEhandlerCount = 0;
  for (let i = 0; i < pdataCount; i++) {
    const off = pdataRva + i * 8;
    const beginRva = view.getUint32(off + 0, true);
    const unwindData = view.getUint32(off + 4, true);
    const flag = unwindData & 3;
    let endRva = 0;
    if (flag === 0) {
      if (unwindData + 4 > image.length) {
        return { ok: false, code: "pe-bad-xdata", message: `ARM64 .xdata RVA out of bounds at entry ${String(i)}` };
      }
      const hdrWord = view.getUint32(unwindData, true);
      const fnLen = (hdrWord & 0x3ffff) * 4;
      const vers = (hdrWord >>> 18) & 3;
      if (vers !== 0 || fnLen === 0) {
        return { ok: false, code: "pe-bad-xdata", message: `Invalid ARM64 .xdata header at entry ${String(i)}` };
      }
      endRva = beginRva + fnLen;
      if ((hdrWord & (1 << 20)) !== 0) {
        thunkEhandlerCount++;
      }
    } else if (flag === 1 || flag === 2) {
      const fnLen = ((unwindData >>> 2) & 0x7ff) * 4;
      endRva = beginRva + fnLen;
    } else {
      return { ok: false, code: "pe-bad-pdata", message: `Unexpected ARM64 chained .pdata entry ${String(i)}` };
    }
    if (beginRva < prevEnd || endRva <= beginRva) {
      return { ok: false, code: "pe-unsorted-pdata", message: `ARM64 .pdata entry ${String(i)} is unsorted or overlapping` };
    }
    prevEnd = endRva;
  }

  // Verify `.reloc` has at least one `IMAGE_REL_BASED_DIR64` relocation.
  if (relocRva === 0 || relocSize < 12 || relocRva + relocSize > image.length) {
    return { ok: false, code: "pe-bad-reloc", message: "Missing or malformed .reloc directory" };
  }
  let relocEntryCount = 0;
  let rc = relocRva;
  const rcEnd = relocRva + relocSize;
  while (rc + 8 <= rcEnd) {
    const blkSize = view.getUint32(rc + 4, true);
    if (blkSize < 8 || rc + blkSize > rcEnd) {
      return { ok: false, code: "pe-bad-reloc", message: "Malformed .reloc block size" };
    }
    for (let e = rc + 8; e + 2 <= rc + blkSize; e += 2) {
      const val = view.getUint16(e, true);
      const typ = val >>> 12;
      if (typ === IMAGE_REL_BASED_DIR64) relocEntryCount++;
    }
    rc += blkSize;
  }
  if (relocEntryCount === 0) {
    return { ok: false, code: "pe-no-dir64-reloc", message: ".reloc contains no DIR64 relocations" };
  }

  // Inspect imports (fail closed: strictly KERNEL32.dll + bcrypt.dll + WS2_32.dll audited allowlists).
  if (importRva === 0 || importSize < 20 || importRva + importSize > image.length) {
    return { ok: false, code: "pe-bad-imports", message: "Missing or truncated import directory" };
  }
  const allowedK32Imports = new Set<string>([...WIN32_ARM64_KERNEL32_IMPORTS, WIN32_ARM64_CPU_GATE_IMPORT]);
  const allowedBcryptImports = new Set<string>(WIN32_ARM64_BCRYPT_IMPORTS);
  const allowedWs2Imports = new Set<string>(WIN32_ARM64_WS2_32_IMPORTS);
  const importedDlls: string[] = [];
  const importedFunctions: string[] = [];
  for (let desc = importRva; desc + 20 <= importRva + importSize; desc += 20) {
    const ilt = view.getUint32(desc + 0, true);
    const nameRva = view.getUint32(desc + 12, true);
    const iat = view.getUint32(desc + 16, true);
    if (ilt === 0 && nameRva === 0 && iat === 0) break;
    if (nameRva === 0 || nameRva >= image.length) {
      return { ok: false, code: "pe-disallowed-dll", message: "Import DLL name RVA out of bounds" };
    }
    const dll = readCString(image, nameRva, 128);
    const dllUpper = dll.toUpperCase();
    const dllAllow =
      dllUpper === "KERNEL32.DLL"
        ? allowedK32Imports
        : dllUpper === "BCRYPT.DLL"
          ? allowedBcryptImports
          : dllUpper === "WS2_32.DLL"
            ? allowedWs2Imports
            : null;
    if (dllAllow === null) {
      return { ok: false, code: "pe-disallowed-dll", message: `Disallowed DLL import '${dll}'` };
    }
    importedDlls.push(dll);
    const tableRva = ilt !== 0 ? ilt : iat;
    if (tableRva === 0 || tableRva + 8 > image.length) {
      return { ok: false, code: "pe-bad-imports", message: "Import lookup table RVA out of bounds" };
    }
    for (let t = tableRva; t + 8 <= image.length; t += 8) {
      const lo = view.getUint32(t, true);
      const hi = view.getUint32(t + 4, true);
      if (lo === 0 && hi === 0) break;
      if ((hi & 0x80000000) !== 0) {
        return { ok: false, code: "pe-disallowed-import", message: "Ordinal imports are forbidden" };
      }
      const entry = hi * 0x100000000 + lo;
      if (entry + 2 >= image.length) {
        return { ok: false, code: "pe-disallowed-import", message: "Import Hint/Name RVA out of bounds" };
      }
      const fnName = readCString(image, entry + 2, 128);
      if (!dllAllow.has(fnName)) {
        return { ok: false, code: "pe-disallowed-import", message: `Disallowed ${dll} import '${fnName}'` };
      }
      importedFunctions.push(fnName);
    }
  }
  if (importedDlls.length === 0 || importedFunctions.length === 0) {
    return { ok: false, code: "pe-bad-imports", message: "Import directory contains no valid KERNEL32 imports" };
  }

  return {
    ok: true,
    machine,
    dllCharacteristics,
    stackReserve,
    stackCommit,
    sectionCount,
    pdataCount,
    relocEntryCount,
    importedDlls,
    importedFunctions,
    thunkEhandlerCount,
    entryPointRva,
    sizeOfImage,
  };
}
