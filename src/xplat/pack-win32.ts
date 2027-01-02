/**
 * Pure-TypeScript `win32-x86_64` 112 KiB PE32+ portable packer, `.pdata`/`.xdata` unwind
 * metadata builder, `.reloc` ASLR generator, static PE32+ header auditor, and fail-closed
 * byte-for-byte re-derivation verifier.
 *
 * Strictly zero code generation: stamps pre-verified OS-free `arch-x86_64` core bytes,
 * immutable `core_rodata`, verbatim audited Win64 x86-64 shim chunks, and the 64-slot
 * trampoline table into a deterministic 131,072-byte PE32+ executable (`File == RVA`,
 * `SizeOfStackCommit == SizeOfStackReserve`, high-entropy ASLR `.reloc`, and full `.pdata`
 * unwind metadata covering both shim and core frames).
 *
 * Mandatory write-safety default: refuses packing whenever `verifyWriteSafety` fails
 * (`write_safety: "proved-in-bounds"` required for native Windows execution).
 */
import { createHash } from "node:crypto";

import { decodeLeaf, type DecodedInsn } from "../verify/decode-x64.ts";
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
  WIN32_X64_BCRYPT_IAT_RVA,
  WIN32_X64_BCRYPT_IMPORTS,
  WIN32_X64_CPU_GATE_RVA,
  WIN32_X64_KERNEL32_IMPORTS,
  WIN32_X64_LARGE_ENTRY_BRIDGE_HEX,
  WIN32_X64_LARGE_LAYOUT,
  WIN32_X64_LAYOUT,
  WIN32_X64_SHIM_CHUNKS,
  WIN32_X64_VEH_HANDLER_LARGE_HEX,
  WIN32_X64_WS2_32_IAT_RVA,
  WIN32_X64_WS2_32_IMPORTS,
  buildWin32X64Trampolines,
  parseWin32ShimChunkBytes,
  parseWin32X64CpuGateBytes,
  parseWin32X64FixedHex,
} from "./win32-x64-shim.ts";
import { verifyWriteSafety } from "./write-safety.ts";

const PE_DOS_MAGIC = 0x5a4d; // "MZ"
const PE_NT_SIG = 0x00004550; // "PE\0\0"
const PE_OFFSET = 0x80;
const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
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

// Windows x64 UNWIND_INFO constants
const UNW_FLAG_NHANDLER = 0x0;
const UNW_FLAG_EHANDLER = 0x1;
const UWOP_PUSH_NONVOL = 0;
const UWOP_ALLOC_LARGE = 1;
const UWOP_ALLOC_SMALL = 2;
const UWOP_SET_FPREG = 3;

const X64_UNWIND_REG_NUM: Readonly<Record<string, number>> = {
  rax: 0,
  rcx: 1,
  rdx: 2,
  rbx: 3,
  rsp: 4,
  rbp: 5,
  rsi: 6,
  rdi: 7,
  r8: 8,
  r9: 9,
  r10: 10,
  r11: 11,
  r12: 12,
  r13: 13,
  r14: 14,
  r15: 15,
};

/** Phase 12 implemented Win32 x86-64 Core+FS+Net slots (`0..32`). */
export const WIN32_X64_IMPLEMENTED_SLOTS: ReadonlySet<number> = new Set([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
  12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
  26, 27, 28, 29, 30, 31, 32,
]);

export type Win32UnwindFunctionEntry = {
  readonly beginRva: number;
  readonly endRva: number;
  readonly unwindInfoBytes: readonly number[];
  readonly hasExceptionHandler: boolean;
  readonly name: string;
};

export type ExtractCoreUnwindResult =
  | { readonly ok: true; readonly entries: readonly Win32UnwindFunctionEntry[] }
  | { readonly ok: false; readonly code: string; readonly offset: number; readonly message: string };

export type PackWin32X64Options = {
  readonly coreBytes: readonly number[] | Uint8Array;
  readonly rodataBytes?: readonly number[] | Uint8Array;
  readonly allowedHostSlots: readonly string[];
  /** Opt-in portable layout (`xplat-112k-v1` default, or `xplat-large-v1`). */
  readonly layout?: string;
  /** Opt-in x86-64 CPU level (`x86-64-v1` default, or `x86-64-v2/v3/v4` with pinned startup CPUID/XGETBV gate). */
  readonly cpuLevel?: string;
  /** Opt-in stack ceiling (default 192 KiB; up to 2 MiB with probed stack + PE stack reservation). */
  readonly maxStackBytes?: number;
};

export type PackWin32X64Result =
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

export type VerifyWin32RederivationResult =
  | { readonly ok: true; readonly imageSha256: string; readonly receipt: PortableReceipt }
  | { readonly ok: false; readonly code: string; readonly offset: number; readonly message: string };

export type InspectWin32PeResult =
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

function writeAsciiFixed(buf: Uint8Array, offset: number, text: string, size: number): void {
  for (let i = 0; i < size; i++) buf[offset + i] = 0;
  for (let i = 0; i < text.length && i < size; i++) {
    buf[offset + i] = text.charCodeAt(i) & 0x7f;
  }
}

function encodeUnwindInfo(opts: {
  readonly flags: number;
  readonly prologSize: number;
  readonly frameRegister: number;
  readonly frameOffsetScaled: number;
  /** `UNWIND_CODE` 16-bit slots in descending code-offset order (as Windows x64 requires). */
  readonly codes: readonly number[];
  readonly exceptionHandlerRva?: number;
}): readonly number[] {
  const countOfCodes = opts.codes.length;
  const paddedCodes = countOfCodes % 2 === 0 ? countOfCodes : countOfCodes + 1;
  const hasHandler = (opts.flags & UNW_FLAG_EHANDLER) !== 0;
  const totalBytes = 4 + paddedCodes * 2 + (hasHandler ? 8 : 0);
  const buf = new Uint8Array(totalBytes);
  const view = new DataView(buf.buffer);
  buf[0] = (1 & 0x7) | ((opts.flags & 0x1f) << 3); // Version = 1 | Flags
  buf[1] = opts.prologSize & 0xff;
  buf[2] = countOfCodes & 0xff;
  buf[3] = (opts.frameRegister & 0xf) | ((opts.frameOffsetScaled & 0xf) << 4);
  for (let i = 0; i < countOfCodes; i++) {
    view.setUint16(4 + i * 2, opts.codes[i]!, true);
  }
  if (hasHandler) {
    const handlerOff = 4 + paddedCodes * 2;
    view.setUint32(handlerOff, opts.exceptionHandlerRva ?? 0, true);
    view.setUint32(handlerOff + 4, 0, true); // 4-byte reserved handler data (4-byte aligned)
  }
  const out: number[] = [];
  for (let i = 0; i < buf.length; i++) out.push(buf[i]!);
  return out;
}

function encodeUnwindCode(codeOffset: number, op: number, info: number): number {
  return (codeOffset & 0xff) | ((op & 0xf) << 8) | ((info & 0xf) << 12);
}

/**
 * Emits exact Windows x64 `UNWIND_INFO` for our audited shim chunks whose prolog is
 * `push rbp` (1 B at +0..+1) + `mov rbp, rsp` (3 B at +1..+4).
 * Because `FrameRegister = RBP (5)` and `FrameOffset = 0`, `RtlVirtualUnwind` restores
 * `RSP = RBP + 8`, `RBP = [RBP]`, and `RIP = [RBP + 8]` cleanly even across `and rsp, -16`.
 */
function buildShimRbpUnwindInfo(handlerRva: number | null): readonly number[] {
  const codes = [
    encodeUnwindCode(4, UWOP_SET_FPREG, 0),
    encodeUnwindCode(1, UWOP_PUSH_NONVOL, 5), // RBP
  ];
  return encodeUnwindInfo({
    flags: handlerRva !== null ? UNW_FLAG_EHANDLER : UNW_FLAG_NHANDLER,
    prologSize: 4,
    frameRegister: 5, // RBP
    frameOffsetScaled: 0,
    codes,
    exceptionHandlerRva: handlerRva ?? undefined,
  });
}

function isSimpleSubRspImm(insn: DecodedInsn): number | null {
  if (
    insn.opName === "sub" &&
    insn.writesRegs.length === 1 &&
    insn.writesRegs[0] === "rsp" &&
    insn.readsRegs.length === 1 &&
    insn.readsRegs[0] === "rsp" &&
    insn.immediate !== null &&
    insn.immediate > 0 &&
    insn.immediate % 8 === 0
  ) {
    return insn.immediate;
  }
  return null;
}

function isSimpleAddRspImm(insn: DecodedInsn): number | null {
  if (
    insn.opName === "add" &&
    insn.writesRegs.length === 1 &&
    insn.writesRegs[0] === "rsp" &&
    insn.readsRegs.length === 1 &&
    insn.readsRegs[0] === "rsp" &&
    insn.immediate !== null &&
    insn.immediate > 0 &&
    insn.immediate % 8 === 0
  ) {
    return insn.immediate;
  }
  return null;
}

function isPushReg(insn: DecodedInsn): string | null {
  if (insn.opName === "push" && insn.readsRegs.length === 2 && insn.readsRegs.includes("rsp")) {
    for (let i = 0; i < insn.readsRegs.length; i++) {
      const r = insn.readsRegs[i]!;
      if (r !== "rsp") return r;
    }
  }
  return null;
}

function isPopReg(insn: DecodedInsn): string | null {
  if (insn.opName === "pop" && insn.writesRegs.length === 2 && insn.writesRegs.includes("rsp")) {
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const r = insn.writesRegs[i]!;
      if (r !== "rsp") return r;
    }
  }
  return null;
}

function isMovRbpRsp(insn: DecodedInsn): boolean {
  return (
    insn.opName === "mov" &&
    insn.writesRegs.length === 1 &&
    insn.writesRegs[0] === "rbp" &&
    insn.readsRegs.length === 1 &&
    insn.readsRegs[0] === "rsp"
  );
}

function isMovRspRbp(insn: DecodedInsn): boolean {
  return (
    insn.opName === "mov" &&
    insn.writesRegs.length === 1 &&
    insn.writesRegs[0] === "rsp" &&
    insn.readsRegs.length === 1 &&
    insn.readsRegs[0] === "rbp"
  );
}

function appendAllocCodes(codes: number[], prologOff: number, bytes: number): boolean {
  if (bytes <= 0 || bytes % 8 !== 0) return false;
  if (bytes <= 128) {
    codes.push(encodeUnwindCode(prologOff, UWOP_ALLOC_SMALL, bytes / 8 - 1));
    return true;
  }
  if (bytes <= 512 * 1024 - 8) {
    // UWOP_ALLOC_LARGE info=0: next 16-bit slot is size / 8 (codes are stored descending,
    // so op slot comes before its extra data slot in memory!)
    codes.push(encodeUnwindCode(prologOff, UWOP_ALLOC_LARGE, 0));
    codes.push((bytes / 8) & 0xffff);
    return true;
  }
  if (bytes <= 0xfffffff8) {
    // UWOP_ALLOC_LARGE info=1: next two 16-bit slots hold the unscaled 32-bit allocation size
    // in little-endian order (low 16 bits, then high 16 bits) per Microsoft x64 EH spec.
    codes.push(encodeUnwindCode(prologOff, UWOP_ALLOC_LARGE, 1));
    codes.push(bytes & 0xffff);
    codes.push((bytes >>> 16) & 0xffff);
    return true;
  }
  return false;
}

/**
 * Extracts validated Windows x64 `.pdata`/`.xdata` entries for every function in an
 * OS-free `arch-x86_64` core (Plan v3 §3.2 `AR4`).
 *
 * Accepts:
 *  - Frameless leaf/tail functions (zero stack allocation/pushes) -> 0-code `UNWIND_INFO`
 *  - Fixed frame-pointer prologs (`push rbp; mov rbp, rsp; [push r*]; [sub rsp, imm]`)
 *  - Fixed RSP-only prologs (`[push r*]; [sub rsp, imm]`)
 *
 * Fails closed (`win32-unrepresentable-frame`) on dynamic stack adjustments (`sub rsp, reg`,
 * `and rsp, ...`, or unmodeled mid-body stack mutations).
 */
export function extractWin32X64CoreUnwindEntries(
  coreBytes: readonly number[] | Uint8Array,
  coreRva: number = WIN32_X64_LAYOUT.coreRva,
): ExtractCoreUnwindResult {
  const bytes = coreBytes instanceof Uint8Array ? Array.from(coreBytes) : coreBytes;
  const dec = decodeLeaf(bytes);
  if (!dec.ok) {
    return { ok: false, code: "win32-core-decode-failed", offset: dec.offset, message: dec.message };
  }

  // Discover function starts: 0 plus every internal `call rel32` target inside [0, bytes.length).
  const startSet = new Set<number>([0]);
  const insnOffsets = new Set<number>();
  for (let i = 0; i < dec.insns.length; i++) insnOffsets.add(dec.insns[i]!.offset);
  for (let i = 0; i < dec.insns.length; i++) {
    const insn = dec.insns[i]!;
    if (insn.opName === "call" && insn.branchTarget !== null) {
      if (insn.branchTarget >= 0 && insn.branchTarget < bytes.length && insnOffsets.has(insn.branchTarget)) {
        startSet.add(insn.branchTarget);
      }
    }
  }

  const starts = Array.from(startSet).sort((a, b) => a - b);
  const entries: Win32UnwindFunctionEntry[] = [];

  for (let fi = 0; fi < starts.length; fi++) {
    const fnStart = starts[fi]!;
    const fnEnd = fi + 1 < starts.length ? starts[fi + 1]! : bytes.length;
    const fnInsns: DecodedInsn[] = [];
    for (let i = 0; i < dec.insns.length; i++) {
      const insn = dec.insns[i]!;
      if (insn.offset >= fnStart && insn.offset < fnEnd) fnInsns.push(insn);
    }
    if (fnInsns.length === 0) continue;

    // Parse leading fixed prolog: optional pushes, optional `mov rbp, rsp`, optional `sub rsp, imm`.
    type PrologOp =
      | { readonly kind: "push"; readonly regNum: number; readonly endOff: number }
      | { readonly kind: "setfpreg"; readonly endOff: number }
      | { readonly kind: "alloc"; readonly bytes: number; readonly endOff: number };

    const prologOps: PrologOp[] = [];
    let hasFramePointer = false;
    let seenPushRbp = false;
    let seenAlloc = false;
    let prologEndIdx = 0;
    let prologEndOff = 0;

    for (let i = 0; i < fnInsns.length; i++) {
      const insn = fnInsns[i]!;
      const relEnd = insn.offset + insn.length - fnStart;
      if (relEnd > 255) break;

      const pushed = isPushReg(insn);
      if (pushed !== null && !seenAlloc) {
        const regNum = X64_UNWIND_REG_NUM[pushed];
        if (regNum === undefined) {
          return {
            ok: false,
            code: "win32-unrepresentable-frame",
            offset: insn.offset,
            message: `Unrepresentable push register '${pushed}' in Windows x64 prolog`,
          };
        }
        prologOps.push({ kind: "push", regNum, endOff: relEnd });
        if (pushed === "rbp") seenPushRbp = true;
        prologEndIdx = i + 1;
        prologEndOff = relEnd;
        continue;
      }

      if (isMovRbpRsp(insn) && seenPushRbp && !hasFramePointer && !seenAlloc) {
        // Ensure RBP was the most recent push (offset 0 from RBP) so FrameOffset = 0 is exact.
        const lastOp = prologOps[prologOps.length - 1];
        if (lastOp !== undefined && lastOp.kind === "push" && lastOp.regNum === 5) {
          prologOps.push({ kind: "setfpreg", endOff: relEnd });
          hasFramePointer = true;
          prologEndIdx = i + 1;
          prologEndOff = relEnd;
          continue;
        }
      }

      const subImm = isSimpleSubRspImm(insn);
      if (subImm !== null && !seenAlloc) {
        prologOps.push({ kind: "alloc", bytes: subImm, endOff: relEnd });
        seenAlloc = true;
        prologEndIdx = i + 1;
        prologEndOff = relEnd;
        continue;
      }

      // Allow non-branching, non-call, non-RSP-writing setup instructions (e.g. `mov r12, [rdi + 40]`)
      // before the single fixed `sub rsp, imm` prolog allocation (Windows x64 UNWIND_INFO permits
      // non-unwindable register moves inside `[0, SizeOfProlog)` as long as no branch targets inside).
      if (
        !seenAlloc &&
        insn.branchTarget === null &&
        insn.opName !== "call" &&
        insn.opName !== "ret" &&
        !insn.writesRegs.includes("rsp") &&
        !(hasFramePointer && insn.writesRegs.includes("rbp"))
      ) {
        // Peek ahead: only include in prolog if a fixed `sub rsp, imm` actually follows before any branch/call.
        let hasUpcomingAlloc = false;
        for (let j = i + 1; j < fnInsns.length; j++) {
          const nxt = fnInsns[j]!;
          if (nxt.offset + nxt.length - fnStart > 255) break;
          if (isSimpleSubRspImm(nxt) !== null) {
            hasUpcomingAlloc = true;
            break;
          }
          if (nxt.branchTarget !== null || nxt.opName === "call" || nxt.opName === "ret" || nxt.writesRegs.includes("rsp")) {
            break;
          }
        }
        if (hasUpcomingAlloc) {
          prologEndIdx = i + 1;
          prologEndOff = relEnd;
          continue;
        }
      }

      break;
    }

    // Verify the body after the prolog never performs unrepresentable RSP mutations.
    // Allowed after prolog:
    //  - `call` / `ret`
    //  - Epilog instructions immediately preceding `ret` (or noreturn `call -0x10` host_exit):
    //    `add rsp, imm`, `mov rsp, rbp`, `pop r*`
    //  - Zero dynamic `sub rsp, reg`, `and rsp, ...`, `push` / `sub rsp` mid-body!
    const epilogAllowedIndices = new Set<number>();
    for (let i = prologEndIdx; i < fnInsns.length; i++) {
      const insn = fnInsns[i]!;
      const isRet = insn.opName === "ret";
      const isHostExit = insn.opName === "call" && insn.branchTarget === -0x10;
      if (isRet || isHostExit) {
        // Walk backwards from `ret` / `call host_exit` skipping non-RSP return-value / exit-code setup
        // (e.g. `xor eax, eax` before `ret` or `xor edi, edi` before `call host_exit`).
        let k = i - 1;
        while (
          k >= prologEndIdx &&
          !fnInsns[k]!.writesRegs.includes("rsp") &&
          fnInsns[k]!.branchTarget === null &&
          fnInsns[k]!.opName !== "call"
        ) {
          k--;
        }
        while (k >= prologEndIdx && isPopReg(fnInsns[k]!) !== null) {
          epilogAllowedIndices.add(k);
          k--;
        }
        if (k >= prologEndIdx && (isSimpleAddRspImm(fnInsns[k]!) !== null || isMovRspRbp(fnInsns[k]!))) {
          epilogAllowedIndices.add(k);
        }
      }
    }

    for (let i = prologEndIdx; i < fnInsns.length; i++) {
      const insn = fnInsns[i]!;
      if (insn.opName === "call" || insn.opName === "ret") continue;
      if (insn.writesRegs.includes("rsp")) {
        if (!epilogAllowedIndices.has(i)) {
          return {
            ok: false,
            code: "win32-unrepresentable-frame",
            offset: insn.offset,
            message: `Unrepresentable non-prolog/epilog RSP write ('${insn.opName}') at core offset 0x${insn.offset.toString(16)}`,
          };
        }
      }
    }

    // Build UNWIND_CODEs in strictly descending prolog offset order!
    const codes: number[] = [];
    for (let pi = prologOps.length - 1; pi >= 0; pi--) {
      const op = prologOps[pi]!;
      if (op.kind === "alloc") {
        if (!appendAllocCodes(codes, op.endOff, op.bytes)) {
          return {
            ok: false,
            code: "win32-unrepresentable-frame",
            offset: fnStart,
            message: `Stack allocation ${String(op.bytes)} B exceeds Windows x64 UNWIND_INFO range`,
          };
        }
      } else if (op.kind === "setfpreg") {
        codes.push(encodeUnwindCode(op.endOff, UWOP_SET_FPREG, 0));
      } else {
        codes.push(encodeUnwindCode(op.endOff, UWOP_PUSH_NONVOL, op.regNum));
      }
    }

    const unwindInfoBytes = encodeUnwindInfo({
      flags: UNW_FLAG_NHANDLER,
      prologSize: prologEndOff,
      frameRegister: hasFramePointer ? 5 : 0,
      frameOffsetScaled: 0,
      codes,
    });

    entries.push({
      beginRva: coreRva + fnStart,
      endRva: coreRva + fnEnd,
      unwindInfoBytes,
      hasExceptionHandler: false,
      name: fnStart === 0 ? "core_main" : `core_fn_0x${fnStart.toString(16)}`,
    });
  }

  return { ok: true, entries };
}

function writeSectionHeader(
  out: Uint8Array,
  offset: number,
  name: string,
  virtualSize: number,
  virtualAddress: number,
  sizeOfRawData: number,
  pointerToRawData: number,
  characteristics: number,
): void {
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  writeAsciiFixed(out, offset, name, 8);
  view.setUint32(offset + 8, virtualSize, true);
  view.setUint32(offset + 12, virtualAddress, true);
  view.setUint32(offset + 16, sizeOfRawData, true);
  view.setUint32(offset + 20, pointerToRawData, true);
  view.setUint32(offset + 24, 0, true); // PointerToRelocations
  view.setUint32(offset + 28, 0, true); // PointerToLinenumbers
  view.setUint16(offset + 32, 0, true); // NumberOfRelocations
  view.setUint16(offset + 34, 0, true); // NumberOfLinenumbers
  view.setUint32(offset + 36, characteristics, true);
}

/**
 * Populates `.rdata` (`0x1C000..0x1FFFF`) with:
 *  - IAT (`0x1C000`) & Import Directory (`0x1C100`) for the 12 pinned `KERNEL32.dll` APIs
 *  - Sorted `.pdata` (`0x1C800`) + `.xdata` (`0x1D800`) unwind tables
 *  - ASLR self-pointer (`0x1EE00`) + `.reloc` (`0x1F000`, `IMAGE_REL_BASED_DIR64`)
 */
function populateRdataSection(
  image: Uint8Array,
  unwindEntries: readonly Win32UnwindFunctionEntry[],
): {
  readonly importDirSize: number;
  readonly iatSize: number;
  readonly pdataSize: number;
  readonly relocSize: number;
} {
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  const k32Count = WIN32_X64_KERNEL32_IMPORTS.length;
  const bcCount = WIN32_X64_BCRYPT_IMPORTS.length;
  const wsCount = WIN32_X64_WS2_32_IMPORTS.length;
  const iatRva = WIN32_X64_LAYOUT.iatRva;
  const k32IatBytes = (k32Count + 1) * 8;
  const bcIatRva = WIN32_X64_BCRYPT_IAT_RVA;
  const bcIatBytes = (bcCount + 1) * 8;
  const wsIatRva = WIN32_X64_WS2_32_IAT_RVA;
  const wsIatBytes = (wsCount + 1) * 8;
  const iatSize = (wsIatRva + wsIatBytes) - iatRva;

  // Import Directory Table: 3 entries (KERNEL32.dll, bcrypt.dll, WS2_32.dll) + 1 NULL terminator = 80 B at 0x1C210.
  const idtRva = WIN32_X64_LAYOUT.importDirRva;
  const importDirSize = 80;
  const k32IltRva = idtRva + 0x50;
  const bcIltRva = k32IltRva + k32IatBytes;
  const wsIltRva = bcIltRva + bcIatBytes;
  const k32NameRva = wsIltRva + wsIatBytes;
  const k32Name = "KERNEL32.dll";
  for (let i = 0; i < k32Name.length; i++) image[k32NameRva + i] = k32Name.charCodeAt(i);
  image[k32NameRva + k32Name.length] = 0;

  const bcNameRva = alignUp(k32NameRva + k32Name.length + 1, 2);
  const bcName = "bcrypt.dll";
  for (let i = 0; i < bcName.length; i++) image[bcNameRva + i] = bcName.charCodeAt(i);
  image[bcNameRva + bcName.length] = 0;

  const wsNameRva = alignUp(bcNameRva + bcName.length + 1, 2);
  const wsName = "WS2_32.dll";
  for (let i = 0; i < wsName.length; i++) image[wsNameRva + i] = wsName.charCodeAt(i);
  image[wsNameRva + wsName.length] = 0;

  let hintNamePos = alignUp(wsNameRva + wsName.length + 1, 2);
  for (let i = 0; i < k32Count; i++) {
    const fnName = WIN32_X64_KERNEL32_IMPORTS[i]!;
    const entryRva = hintNamePos;
    view.setUint16(hintNamePos, 0, true);
    hintNamePos += 2;
    for (let c = 0; c < fnName.length; c++) {
      image[hintNamePos + c] = fnName.charCodeAt(c);
    }
    image[hintNamePos + fnName.length] = 0;
    hintNamePos = alignUp(hintNamePos + fnName.length + 1, 2);

    writeU64LE(view, k32IltRva + i * 8, entryRva);
    writeU64LE(view, iatRva + i * 8, entryRva);
  }
  writeU64LE(view, k32IltRva + k32Count * 8, 0);
  writeU64LE(view, iatRva + k32Count * 8, 0);

  for (let i = 0; i < bcCount; i++) {
    const fnName = WIN32_X64_BCRYPT_IMPORTS[i]!;
    const entryRva = hintNamePos;
    view.setUint16(hintNamePos, 0, true);
    hintNamePos += 2;
    for (let c = 0; c < fnName.length; c++) {
      image[hintNamePos + c] = fnName.charCodeAt(c);
    }
    image[hintNamePos + fnName.length] = 0;
    hintNamePos = alignUp(hintNamePos + fnName.length + 1, 2);

    writeU64LE(view, bcIltRva + i * 8, entryRva);
    writeU64LE(view, bcIatRva + i * 8, entryRva);
  }
  writeU64LE(view, bcIltRva + bcCount * 8, 0);
  writeU64LE(view, bcIatRva + bcCount * 8, 0);

  for (let i = 0; i < wsCount; i++) {
    const fnName = WIN32_X64_WS2_32_IMPORTS[i]!;
    const entryRva = hintNamePos;
    view.setUint16(hintNamePos, 0, true);
    hintNamePos += 2;
    for (let c = 0; c < fnName.length; c++) {
      image[hintNamePos + c] = fnName.charCodeAt(c);
    }
    image[hintNamePos + fnName.length] = 0;
    hintNamePos = alignUp(hintNamePos + fnName.length + 1, 2);

    writeU64LE(view, wsIltRva + i * 8, entryRva);
    writeU64LE(view, wsIatRva + i * 8, entryRva);
  }
  writeU64LE(view, wsIltRva + wsCount * 8, 0);
  writeU64LE(view, wsIatRva + wsCount * 8, 0);

  // IMAGE_IMPORT_DESCRIPTOR[0]: KERNEL32.dll
  view.setUint32(idtRva + 0, k32IltRva, true);
  view.setUint32(idtRva + 4, 0, true);
  view.setUint32(idtRva + 8, 0, true);
  view.setUint32(idtRva + 12, k32NameRva, true);
  view.setUint32(idtRva + 16, iatRva, true);

  // IMAGE_IMPORT_DESCRIPTOR[1]: bcrypt.dll
  view.setUint32(idtRva + 20, bcIltRva, true);
  view.setUint32(idtRva + 24, 0, true);
  view.setUint32(idtRva + 28, 0, true);
  view.setUint32(idtRva + 32, bcNameRva, true);
  view.setUint32(idtRva + 36, bcIatRva, true);

  // IMAGE_IMPORT_DESCRIPTOR[2]: WS2_32.dll
  view.setUint32(idtRva + 40, wsIltRva, true);
  view.setUint32(idtRva + 44, 0, true);
  view.setUint32(idtRva + 48, 0, true);
  view.setUint32(idtRva + 52, wsNameRva, true);
  view.setUint32(idtRva + 56, wsIatRva, true);

  // `.pdata` (0x1C800) + `.xdata` (0x1D800)
  const sorted = [...unwindEntries].sort((a, b) => a.beginRva - b.beginRva);
  let pdataPos: number = WIN32_X64_LAYOUT.pdataRva;
  let xdataPos: number = WIN32_X64_LAYOUT.xdataRva;
  for (let i = 0; i < sorted.length; i++) {
    const e = sorted[i]!;
    xdataPos = alignUp(xdataPos, 4);
    const unwindRva = xdataPos;
    for (let b = 0; b < e.unwindInfoBytes.length; b++) {
      image[xdataPos + b] = e.unwindInfoBytes[b]!;
    }
    xdataPos += e.unwindInfoBytes.length;

    view.setUint32(pdataPos + 0, e.beginRva, true);
    view.setUint32(pdataPos + 4, e.endRva, true);
    view.setUint32(pdataPos + 8, unwindRva, true);
    pdataPos += 12;
  }
  const pdataSize = pdataPos - WIN32_X64_LAYOUT.pdataRva;

  // ASLR self-pointer at 0x1EE00 + `.reloc` block at 0x1F000 (PageRVA = 0x1E000, entry = (10<<12)|0xE00)
  writeU64LE(view, WIN32_X64_LAYOUT.aslrSlotRva, WIN32_X64_LAYOUT.imageBase + WIN32_X64_LAYOUT.aslrSlotRva);
  const relocRva = WIN32_X64_LAYOUT.relocRva;
  const relocSize = 12;
  view.setUint32(relocRva + 0, 0x1e000, true); // VirtualAddress (PageRVA covering 0x1EE00)
  view.setUint32(relocRva + 4, relocSize, true); // SizeOfBlock (8 + 2 + 2 pad)
  view.setUint16(relocRva + 8, (IMAGE_REL_BASED_DIR64 << 12) | 0x0e00, true);
  view.setUint16(relocRva + 10, 0, true); // IMAGE_REL_BASED_ABSOLUTE padding

  return { importDirSize, iatSize, pdataSize, relocSize };
}

function buildPeHeaders(
  stackCommitReserveBytes: number,
  dirs: {
    readonly importDirSize: number;
    readonly iatSize: number;
    readonly pdataSize: number;
    readonly relocSize: number;
  },
  isLarge: boolean = false,
  entryPointRva: number = WIN32_X64_LAYOUT.shimBaseRva,
): Uint8Array {
  const hdr = new Uint8Array(WIN32_X64_LAYOUT.headerBytes);
  const view = new DataView(hdr.buffer);

  // DOS header (0x00..0x3F)
  view.setUint16(0, PE_DOS_MAGIC, true);
  view.setUint32(0x3c, PE_OFFSET, true);

  // PE signature + COFF header (0x80..0x97)
  view.setUint32(PE_OFFSET, PE_NT_SIG, true);
  const coff = PE_OFFSET + 4;
  view.setUint16(coff + 0, IMAGE_FILE_MACHINE_AMD64, true);
  view.setUint16(coff + 2, isLarge ? 7 : 6, true); // NumberOfSections
  view.setUint32(coff + 4, 0, true); // TimeDateStamp (0 for deterministic builds)
  view.setUint32(coff + 8, 0, true);
  view.setUint32(coff + 12, 0, true);
  view.setUint16(coff + 16, 240, true); // SizeOfOptionalHeader (PE32+)
  view.setUint16(coff + 18, IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE, true);

  // PE32+ Optional Header (0x98..0x187)
  const opt = coff + 20;
  const sizeOfCode = isLarge
    ? WIN32_X64_LARGE_LAYOUT.textSize + WIN32_X64_LARGE_LAYOUT.coreSecSize
    : WIN32_X64_LAYOUT.textSize;
  const sizeOfInitData = isLarge
    ? WIN32_X64_LARGE_LAYOUT.rodataBytes + WIN32_X64_LAYOUT.rdataBytes
    : WIN32_X64_LAYOUT.rodataBytes + WIN32_X64_LAYOUT.rdataBytes;
  const sizeOfImage = isLarge ? WIN32_X64_LARGE_LAYOUT.sizeOfImage : WIN32_X64_LAYOUT.sizeOfImage;

  view.setUint16(opt + 0, IMAGE_NT_OPTIONAL_HDR64_MAGIC, true);
  hdr[opt + 2] = 14; // MajorLinkerVersion
  hdr[opt + 3] = 0;
  view.setUint32(opt + 4, sizeOfCode, true); // SizeOfCode
  view.setUint32(opt + 8, sizeOfInitData, true); // SizeOfInitializedData
  view.setUint32(
    opt + 12,
    WIN32_X64_LAYOUT.ctxBytes + WIN32_X64_LAYOUT.shimDataBytes + WIN32_X64_LAYOUT.scratchBytes,
    true,
  ); // SizeOfUninitializedData
  view.setUint32(opt + 16, entryPointRva, true); // AddressOfEntryPoint
  view.setUint32(opt + 20, WIN32_X64_LAYOUT.textRva, true); // BaseOfCode = 0x1000
  writeU64LE(view, opt + 24, WIN32_X64_LAYOUT.imageBase);
  view.setUint32(opt + 32, WIN32_X64_LAYOUT.sectionAlignment, true);
  view.setUint32(opt + 36, WIN32_X64_LAYOUT.fileAlignment, true);
  view.setUint16(opt + 40, 6, true); // MajorOperatingSystemVersion (6.0 — standard PE32+ x64)
  view.setUint16(opt + 42, 0, true);
  view.setUint16(opt + 44, 0, true);
  view.setUint16(opt + 46, 0, true);
  view.setUint16(opt + 48, 6, true); // MajorSubsystemVersion (6.0)
  view.setUint16(opt + 50, 0, true);
  view.setUint32(opt + 52, 0, true);
  view.setUint32(opt + 56, sizeOfImage, true);
  view.setUint32(opt + 60, WIN32_X64_LAYOUT.headerBytes, true); // SizeOfHeaders
  view.setUint32(opt + 64, 0, true); // CheckSum
  view.setUint16(opt + 68, IMAGE_SUBSYSTEM_WINDOWS_CUI, true);
  view.setUint16(opt + 70, PE_DLL_CHARACTERISTICS, true);
  // Plan v3 §3.2: SizeOfStackCommit === SizeOfStackReserve
  writeU64LE(view, opt + 72, stackCommitReserveBytes);
  writeU64LE(view, opt + 80, stackCommitReserveBytes);
  writeU64LE(view, opt + 88, 0x100000); // SizeOfHeapReserve (1 MiB)
  writeU64LE(view, opt + 96, 0x1000);   // SizeOfHeapCommit (4 KiB)
  view.setUint32(opt + 104, 0, true);
  view.setUint32(opt + 108, 16, true); // NumberOfRvaAndSizes

  // Data Directories (opt + 112)
  const dd = opt + 112;
  // [1] Import Directory
  view.setUint32(dd + 1 * 8, WIN32_X64_LAYOUT.importDirRva, true);
  view.setUint32(dd + 1 * 8 + 4, dirs.importDirSize, true);
  // [3] Exception Directory (.pdata)
  view.setUint32(dd + 3 * 8, WIN32_X64_LAYOUT.pdataRva, true);
  view.setUint32(dd + 3 * 8 + 4, dirs.pdataSize, true);
  // [5] Base Relocation Table (.reloc)
  view.setUint32(dd + 5 * 8, WIN32_X64_LAYOUT.relocRva, true);
  view.setUint32(dd + 5 * 8 + 4, dirs.relocSize, true);
  // [12] IAT
  view.setUint32(dd + 12 * 8, WIN32_X64_LAYOUT.iatRva, true);
  view.setUint32(dd + 12 * 8 + 4, dirs.iatSize, true);

  // Section Headers starting at opt + 240 (0x188)
  const sec = opt + 240;
  if (!isLarge) {
    writeSectionHeader(
      hdr,
      sec + 0 * 40,
      ".text",
      WIN32_X64_LAYOUT.textSize,
      WIN32_X64_LAYOUT.textRva,
      WIN32_X64_LAYOUT.textSize,
      WIN32_X64_LAYOUT.textRva,
      0x60000020, // CNT_CODE | MEM_EXECUTE | MEM_READ
    );
    writeSectionHeader(
      hdr,
      sec + 1 * 40,
      ".rodata",
      WIN32_X64_LAYOUT.rodataBytes,
      WIN32_X64_LAYOUT.rodataRva,
      WIN32_X64_LAYOUT.rodataBytes,
      WIN32_X64_LAYOUT.rodataRva,
      0x40000040, // CNT_INITIALIZED_DATA | MEM_READ
    );
    writeSectionHeader(
      hdr,
      sec + 2 * 40,
      ".rdata",
      WIN32_X64_LAYOUT.rdataBytes,
      WIN32_X64_LAYOUT.rdataRva,
      WIN32_X64_LAYOUT.rdataBytes,
      WIN32_X64_LAYOUT.rdataRva,
      0x40000040, // CNT_INITIALIZED_DATA | MEM_READ
    );
    writeSectionHeader(
      hdr,
      sec + 3 * 40,
      ".ctx",
      WIN32_X64_LAYOUT.ctxBytes,
      WIN32_X64_LAYOUT.ctxRva,
      0,
      0,
      0xc0000080, // CNT_UNINITIALIZED_DATA | MEM_READ | MEM_WRITE (flipped PAGE_READONLY by _start)
    );
    writeSectionHeader(
      hdr,
      sec + 4 * 40,
      ".shim",
      WIN32_X64_LAYOUT.shimDataBytes,
      WIN32_X64_LAYOUT.shimDataRva,
      0,
      0,
      0xc0000080, // CNT_UNINITIALIZED_DATA | MEM_READ | MEM_WRITE
    );
    writeSectionHeader(
      hdr,
      sec + 5 * 40,
      ".scratch",
      WIN32_X64_LAYOUT.scratchBytes,
      WIN32_X64_LAYOUT.scratchRva,
      0,
      0,
      0xc0000080, // CNT_UNINITIALIZED_DATA | MEM_READ | MEM_WRITE
    );
  } else {
    writeSectionHeader(
      hdr,
      sec + 0 * 40,
      ".text",
      WIN32_X64_LARGE_LAYOUT.textSize,
      WIN32_X64_LAYOUT.textRva,
      WIN32_X64_LARGE_LAYOUT.textSize,
      WIN32_X64_LAYOUT.textRva,
      0x60000020,
    );
    writeSectionHeader(
      hdr,
      sec + 1 * 40,
      ".rdata",
      WIN32_X64_LAYOUT.rdataBytes,
      WIN32_X64_LAYOUT.rdataRva,
      WIN32_X64_LAYOUT.rdataBytes,
      WIN32_X64_LAYOUT.rdataRva,
      0x40000040,
    );
    writeSectionHeader(
      hdr,
      sec + 2 * 40,
      ".ctx",
      WIN32_X64_LAYOUT.ctxBytes,
      WIN32_X64_LAYOUT.ctxRva,
      0,
      0,
      0xc0000080,
    );
    writeSectionHeader(
      hdr,
      sec + 3 * 40,
      ".shim",
      WIN32_X64_LAYOUT.shimDataBytes,
      WIN32_X64_LAYOUT.shimDataRva,
      0,
      0,
      0xc0000080,
    );
    writeSectionHeader(
      hdr,
      sec + 4 * 40,
      ".scratch",
      WIN32_X64_LAYOUT.scratchBytes,
      WIN32_X64_LAYOUT.scratchRva,
      0,
      0,
      0xc0000080,
    );
    writeSectionHeader(
      hdr,
      sec + 5 * 40,
      ".core",
      WIN32_X64_LARGE_LAYOUT.coreSecSize,
      WIN32_X64_LARGE_LAYOUT.coreSecRva,
      WIN32_X64_LARGE_LAYOUT.coreSecSize,
      WIN32_X64_LARGE_LAYOUT.coreSecRawPtr,
      0x60000020,
    );
    writeSectionHeader(
      hdr,
      sec + 6 * 40,
      ".rodata",
      WIN32_X64_LARGE_LAYOUT.rodataBytes,
      WIN32_X64_LARGE_LAYOUT.rodataRva,
      WIN32_X64_LARGE_LAYOUT.rodataBytes,
      WIN32_X64_LARGE_LAYOUT.rodataRawPtr,
      0x40000040,
    );
  }

  return hdr;
}

/**
 * Stamps a verified OS-free `arch-x86_64` core into the fixed 131,072-byte `win32-x86_64`
 * PE32+ executable (`Commit == Reserve`, `.reloc` ASLR, `.pdata`/`.xdata` unwind metadata,
 * selective VEH, and trap-stamped unused slots).
 */
export function packWin32X64PortablePe(opts: PackWin32X64Options): PackWin32X64Result {
  const layoutRes = resolvePortableLayout(opts.layout);
  if (!layoutRes.ok) {
    return { ok: false, code: layoutRes.code, offset: 0, message: layoutRes.message };
  }
  const isLarge = layoutRes.id === PORTABLE_LAYOUT_LARGE_V1;
  const coreMaxBytes = isLarge ? WIN32_X64_LARGE_LAYOUT.coreMaxBytes : WIN32_X64_LAYOUT.coreMaxBytes;
  const rodataMaxBytes = isLarge ? WIN32_X64_LARGE_LAYOUT.rodataBytes : WIN32_X64_LAYOUT.rodataBytes;
  const coreRva = isLarge ? WIN32_X64_LARGE_LAYOUT.coreRva : WIN32_X64_LAYOUT.coreRva;

  const cpuRes = resolvePortableCpuLevel("x86_64", opts.cpuLevel);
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
    if (!WIN32_X64_IMPLEMENTED_SLOTS.has(slot.index)) {
      return {
        ok: false,
        code: "win32-slot-not-implemented",
        offset: 0,
        message: `Host slot '${slot.name}' (${String(slot.index)}) is not yet implemented in the Phase 8 win32-x86_64 3-slot slice`,
      };
    }
    enabledIndices.add(slot.index);
  }

  // Mandatory Phase 2 core + Phase 3 write-safety proof before packing for native Windows execution!
  const coreBytesArr = opts.coreBytes instanceof Uint8Array ? Array.from(opts.coreBytes) : opts.coreBytes;
  const verifyOpts = {
    isa: "x86_64" as const,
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

  // Extract validated `.pdata`/`.xdata` unwind metadata for all core functions (`AR4`).
  const coreUnwind = extractWin32X64CoreUnwindEntries(opts.coreBytes, coreRva);
  if (!coreUnwind.ok) {
    return { ok: false, code: coreUnwind.code, offset: coreUnwind.offset, message: coreUnwind.message };
  }

  // SizeOfStackCommit === SizeOfStackReserve === align64k(max(256 KiB, maxStackBytes + 64 KiB)).
  const stackCommitReserveBytes = alignUp(Math.max(0x40000, coreRes.maxStackBytes + 0x10000), 0x10000);

  const totalFileBytes = isLarge ? WIN32_X64_LARGE_LAYOUT.totalFileBytes : WIN32_X64_LAYOUT.totalFileBytes;
  const textFillSize = isLarge ? WIN32_X64_LARGE_LAYOUT.textSize : WIN32_X64_LAYOUT.textSize;
  const image = new Uint8Array(totalFileBytes);
  // Fill executable `.text` with `0xCC` (`int3`) trap padding.
  image.fill(0xcc, WIN32_X64_LAYOUT.textRva, WIN32_X64_LAYOUT.textRva + textFillSize);
  if (isLarge) {
    image.fill(
      0xcc,
      WIN32_X64_LARGE_LAYOUT.coreSecRawPtr,
      WIN32_X64_LARGE_LAYOUT.coreSecRawPtr + WIN32_X64_LARGE_LAYOUT.coreSecSize,
    );
  }

  // Locate `thunk_unwind_handler` RVA for `UNW_FLAG_EHANDLER` on every host thunk frame.
  let thunkHandlerRva = 0;
  for (let i = 0; i < WIN32_X64_SHIM_CHUNKS.length; i++) {
    if (WIN32_X64_SHIM_CHUNKS[i]!.name === "thunk_unwind_handler") {
      thunkHandlerRva = WIN32_X64_SHIM_CHUNKS[i]!.rva;
      break;
    }
  }

  // Stamp audited Win64 shim chunks (`0x1000..0x3BFF`; disabled slot thunks stay 0xCC!) and build shim `.pdata`.
  const shimHasher = createHash("sha256");
  const allUnwindEntries: Win32UnwindFunctionEntry[] = [];
  const shimRbpUnwind = buildShimRbpUnwindInfo(null);
  const thunkRbpUnwind = buildShimRbpUnwindInfo(thunkHandlerRva);

  for (let i = 0; i < WIN32_X64_SHIM_CHUNKS.length; i++) {
    const chunk = WIN32_X64_SHIM_CHUNKS[i]!;
    const bytes =
      isLarge && chunk.name === "veh_handler"
        ? parseWin32X64FixedHex("veh_handler_large", WIN32_X64_VEH_HANDLER_LARGE_HEX)
        : parseWin32ShimChunkBytes(chunk);
    shimHasher.update(chunk.name + "\0");
    shimHasher.update(Uint8Array.from(bytes));
    const slotEnabled =
      chunk.slotIndex < 0 ||
      enabledIndices.has(chunk.slotIndex) ||
      (chunk.slotIndex === 3 && enabledIndices.has(17));
    if (!slotEnabled) {
      continue;
    }
    image.set(bytes, chunk.rva);
    if (chunk.unwind === "frame-rbp") {
      allUnwindEntries.push({
        beginRva: chunk.rva,
        endRva: chunk.rva + bytes.length,
        unwindInfoBytes: shimRbpUnwind,
        hasExceptionHandler: false,
        name: chunk.name,
      });
    } else if (chunk.unwind === "frame-rbp-ehandler") {
      allUnwindEntries.push({
        beginRva: chunk.rva,
        endRva: chunk.rva + bytes.length,
        unwindInfoBytes: thunkRbpUnwind,
        hasExceptionHandler: true,
        name: chunk.name,
      });
    }
  }

  const cpuGateBytes = parseWin32X64CpuGateBytes(requestedCpuLevel);
  const entryPointRva = cpuGateBytes !== null ? WIN32_X64_CPU_GATE_RVA : WIN32_X64_LAYOUT.shimBaseRva;
  if (cpuGateBytes !== null) {
    shimHasher.update(`cpu_gate_${requestedCpuLevel}\0`);
    shimHasher.update(Uint8Array.from(cpuGateBytes));
    image.set(cpuGateBytes, WIN32_X64_CPU_GATE_RVA);
    allUnwindEntries.push({
      beginRva: WIN32_X64_CPU_GATE_RVA,
      endRva: WIN32_X64_CPU_GATE_RVA + cpuGateBytes.length,
      unwindInfoBytes: shimRbpUnwind,
      hasExceptionHandler: false,
      name: `cpu_gate_${requestedCpuLevel}`,
    });
  }
  if (isLarge) {
    const bridgeBytes = parseWin32X64FixedHex("large_entry_bridge", WIN32_X64_LARGE_ENTRY_BRIDGE_HEX);
    shimHasher.update("large_entry_bridge\0");
    shimHasher.update(Uint8Array.from(bridgeBytes));
    image.set(bridgeBytes, WIN32_X64_LAYOUT.coreRva);
  }
  const shimBundleDigest = "sha256:" + shimHasher.digest("hex");

  for (let i = 0; i < coreUnwind.entries.length; i++) {
    allUnwindEntries.push(coreUnwind.entries[i]!);
  }

  if (allUnwindEntries.length * 12 > WIN32_X64_LAYOUT.pdataMaxBytes) {
    return {
      ok: false,
      code: "win32-pdata-overflow",
      offset: 0,
      message: `PE32+ .pdata overflow (${String(allUnwindEntries.length)} entries)`,
    };
  }
  let totalXdataBytes = 0;
  for (let i = 0; i < allUnwindEntries.length; i++) {
    totalXdataBytes += alignUp(allUnwindEntries[i]!.unwindInfoBytes.length, 4);
  }
  if (totalXdataBytes > WIN32_X64_LAYOUT.xdataMaxBytes) {
    return {
      ok: false,
      code: "win32-xdata-overflow",
      offset: 0,
      message: `PE32+ .xdata overflow (${String(totalXdataBytes)} B exceeds ${String(WIN32_X64_LAYOUT.xdataMaxBytes)} B region)`,
    };
  }

  // Stamp 64-slot trampoline table, verified core, and rodata.
  if (!isLarge) {
    const tramps = buildWin32X64Trampolines(enabledIndices);
    image.set(tramps, WIN32_X64_LAYOUT.trampolineBaseRva);
    image.set(opts.coreBytes, WIN32_X64_LAYOUT.coreRva);
    if (rodataBytes.length > 0) {
      image.set(rodataBytes, WIN32_X64_LAYOUT.rodataRva);
    }
  } else {
    const tramps = buildWin32X64Trampolines(
      enabledIndices,
      WIN32_X64_LARGE_LAYOUT.trampolineTopRva,
      WIN32_X64_LARGE_LAYOUT.trampolineBaseRva,
    );
    const trampRawOff =
      WIN32_X64_LARGE_LAYOUT.coreSecRawPtr +
      (WIN32_X64_LARGE_LAYOUT.trampolineBaseRva - WIN32_X64_LARGE_LAYOUT.coreSecRva);
    const coreRawOff =
      WIN32_X64_LARGE_LAYOUT.coreSecRawPtr +
      (WIN32_X64_LARGE_LAYOUT.coreRva - WIN32_X64_LARGE_LAYOUT.coreSecRva);
    image.set(tramps, trampRawOff);
    image.set(opts.coreBytes, coreRawOff);
    if (rodataBytes.length > 0) {
      image.set(rodataBytes, WIN32_X64_LARGE_LAYOUT.rodataRawPtr);
    }
  }

  // Populate `.rdata` (`0x1C000..0x1FFFF`: IAT, Imports, `.pdata`, `.xdata`, ASLR slot, `.reloc`).
  const dirs = populateRdataSection(image, allUnwindEntries);

  // Stamp DOS + PE32+ + section headers at `0x0000..0x0FFF`.
  const hdr = buildPeHeaders(stackCommitReserveBytes, dirs, isLarge, entryPointRva);
  image.set(hdr, 0);

  const coreSha256 = sha256Prefixed(Uint8Array.from(opts.coreBytes));
  const rodataSha256 = sha256Prefixed(Uint8Array.from(rodataBytes));
  const imageSha256 = sha256Prefixed(image);
  const templateDigest = sha256Prefixed(hdr);

  const verifiedSubjectSha256 = computeVerifiedSubjectDigest({
    isa: "x86_64",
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
    target: "win32-x86_64",
    isa: "x86_64",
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
 * Catches any 1-byte tamper in DOS/PE headers, `.text`, trampolines, `.rodata`, IAT, `.pdata`, `.xdata`, or `.reloc`.
 */
export function verifyWin32X64PeRederivation(
  imageBytes: Uint8Array,
  coreBytes: readonly number[] | Uint8Array,
  allowedHostSlots: readonly string[],
  rodataBytes?: readonly number[] | Uint8Array,
  extraOpts?: { readonly layout?: string; readonly cpuLevel?: string; readonly maxStackBytes?: number },
): VerifyWin32RederivationResult {
  const repacked = packWin32X64PortablePe({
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
      code: "win32-rederivation-size-mismatch",
      offset: 0,
      message: `PE32+ length ${String(imageBytes.length)} != expected ${String(repacked.image.length)}`,
    };
  }
  for (let i = 0; i < imageBytes.length; i++) {
    if (imageBytes[i] !== repacked.image[i]) {
      return {
        ok: false,
        code: "win32-rederivation-mismatch",
        offset: i,
        message: `PE32+ byte mismatch at file offset 0x${i.toString(16)}`,
      };
    }
  }
  return { ok: true, imageSha256: repacked.imageSha256, receipt: repacked.receipt };
}

function readCString(bytes: Uint8Array, start: number, maxLen: number): string | null {
  if (start < 0 || start >= bytes.length) return null;
  let end = start;
  while (end < bytes.length && end - start < maxLen && bytes[end] !== 0) end++;
  if (end >= bytes.length || bytes[end] !== 0) return null;
  let s = "";
  for (let i = start; i < end; i++) s += String.fromCharCode(bytes[i]!);
  return s;
}

/**
 * Pure-TS static PE32+ auditor validating ASLR/NX flags, `Commit == Reserve`, non-overlapping
 * `File == RVA` sections, `.reloc` `IMAGE_REL_BASED_DIR64`, sorted `.pdata` + `.xdata`, and
 * `KERNEL32.dll`-only pinned imports.
 */
export function inspectWin32X64PeHeaders(imageBytes: Uint8Array): InspectWin32PeResult {
  if (imageBytes.length < WIN32_X64_LAYOUT.headerBytes) {
    return { ok: false, code: "pe-truncated", message: "PE32+ image smaller than 4 KiB header" };
  }
  const view = new DataView(imageBytes.buffer, imageBytes.byteOffset, imageBytes.byteLength);
  if (view.getUint16(0, true) !== PE_DOS_MAGIC) {
    return { ok: false, code: "pe-bad-dos-magic", message: "Missing MZ DOS header" };
  }
  const peOff = view.getUint32(0x3c, true);
  if (peOff + 4 + 20 + 240 > WIN32_X64_LAYOUT.headerBytes || view.getUint32(peOff, true) !== PE_NT_SIG) {
    return { ok: false, code: "pe-bad-nt-sig", message: "Missing or misaligned PE\\0\\0 signature" };
  }
  const coff = peOff + 4;
  const machine = view.getUint16(coff + 0, true);
  if (machine !== IMAGE_FILE_MACHINE_AMD64) {
    return { ok: false, code: "pe-bad-machine", message: `Expected AMD64 (0x8664), got 0x${machine.toString(16)}` };
  }
  const sectionCount = view.getUint16(coff + 2, true);
  const optSize = view.getUint16(coff + 16, true);
  const chars = view.getUint16(coff + 18, true);
  if ((chars & 0x0001) !== 0) {
    return { ok: false, code: "pe-relocs-stripped", message: "IMAGE_FILE_RELOCS_STRIPPED forbids ASLR" };
  }
  const opt = coff + 20;
  if (optSize < 240 || view.getUint16(opt, true) !== IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return { ok: false, code: "pe-not-pe32plus", message: "Not a PE32+ (0x20B) optional header" };
  }
  const dllCharacteristics = view.getUint16(opt + 70, true);
  const requiredDllFlags =
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA |
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE |
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
  if ((dllCharacteristics & requiredDllFlags) !== requiredDllFlags) {
    return {
      ok: false,
      code: "pe-missing-security-flags",
      message: `Missing HIGH_ENTROPY_VA|DYNAMIC_BASE|NX_COMPAT (0x${dllCharacteristics.toString(16)})`,
    };
  }
  const stackReserve = readU64LE(view, opt + 72);
  const stackCommit = readU64LE(view, opt + 80);
  if (stackCommit !== stackReserve || stackReserve < 0x40000) {
    return {
      ok: false,
      code: "pe-stack-commit-mismatch",
      message: `SizeOfStackCommit (${String(stackCommit)}) must equal SizeOfStackReserve (${String(stackReserve)}) >= 256 KiB`,
    };
  }

  // Validate non-overlapping 4 KiB-aligned sections (non-overlapping aligned raw data on disk).
  const secBase = opt + optSize;
  if (secBase + sectionCount * 40 > WIN32_X64_LAYOUT.headerBytes) {
    return { ok: false, code: "pe-sections-overflow", message: "Section headers overflow header region" };
  }
  let prevVmEnd: number = WIN32_X64_LAYOUT.headerBytes;
  let prevRawEnd: number = WIN32_X64_LAYOUT.headerBytes;
  for (let i = 0; i < sectionCount; i++) {
    const off = secBase + i * 40;
    const vsize = view.getUint32(off + 8, true);
    const vaddr = view.getUint32(off + 12, true);
    const rawSize = view.getUint32(off + 16, true);
    const rawPtr = view.getUint32(off + 20, true);
    if (vaddr % 0x1000 !== 0 || vaddr < prevVmEnd) {
      return { ok: false, code: "pe-section-overlap", message: `Section ${String(i)} overlaps or is unaligned` };
    }
    if (rawSize > 0) {
      if (rawPtr % WIN32_X64_LAYOUT.fileAlignment !== 0 || rawPtr < prevRawEnd || rawPtr + rawSize > imageBytes.length) {
        return { ok: false, code: "pe-section-raw-mismatch", message: `Section ${String(i)} raw data overlaps or exceeds image` };
      }
      prevRawEnd = rawPtr + rawSize;
    }
    prevVmEnd = vaddr + alignUp(vsize, 0x1000);
  }

  const dd = opt + 112;
  const importRva = view.getUint32(dd + 1 * 8, true);
  const importSize = view.getUint32(dd + 1 * 8 + 4, true);
  const pdataRva = view.getUint32(dd + 3 * 8, true);
  const pdataSize = view.getUint32(dd + 3 * 8 + 4, true);
  const relocRva = view.getUint32(dd + 5 * 8, true);
  const relocSize = view.getUint32(dd + 5 * 8 + 4, true);

  // Validate `.reloc` (`IMAGE_REL_BASED_DIR64` present)
  if (relocRva === 0 || relocSize < 10 || relocRva + relocSize > imageBytes.length) {
    return { ok: false, code: "pe-missing-reloc", message: "Missing or truncated .reloc directory" };
  }
  let relocEntryCount = 0;
  let rpos = relocRva;
  while (rpos + 8 <= relocRva + relocSize) {
    const blkSize = view.getUint32(rpos + 4, true);
    if (blkSize < 8 || rpos + blkSize > relocRva + relocSize) {
      return { ok: false, code: "pe-bad-reloc-block", message: "Malformed .reloc block size" };
    }
    for (let p = rpos + 8; p + 2 <= rpos + blkSize; p += 2) {
      const entry = view.getUint16(p, true);
      const kind = entry >>> 12;
      if (kind === IMAGE_REL_BASED_DIR64) relocEntryCount++;
      else if (kind !== 0) {
        return { ok: false, code: "pe-unexpected-reloc-type", message: `Unexpected reloc type ${String(kind)}` };
      }
    }
    rpos += blkSize;
  }
  if (relocEntryCount === 0) {
    return { ok: false, code: "pe-empty-reloc", message: ".reloc contains zero DIR64 entries" };
  }

  // Validate `.pdata` sorted & `.xdata` valid
  if (pdataRva === 0 || pdataSize === 0 || pdataSize % 12 !== 0 || pdataRva + pdataSize > imageBytes.length) {
    return { ok: false, code: "pe-bad-pdata", message: "Missing or malformed .pdata Exception Directory" };
  }
  const pdataCount = pdataSize / 12;
  let prevEnd = 0;
  let thunkEhandlerCount = 0;
  for (let i = 0; i < pdataCount; i++) {
    const off = pdataRva + i * 12;
    const begin = view.getUint32(off + 0, true);
    const end = view.getUint32(off + 4, true);
    const unwind = view.getUint32(off + 8, true);
    if (begin >= end || begin < prevEnd || unwind + 4 > imageBytes.length || unwind % 4 !== 0) {
      return { ok: false, code: "pe-pdata-unsorted", message: `Invalid or unsorted .pdata entry ${String(i)}` };
    }
    const verFlags = imageBytes[unwind]!;
    const ver = verFlags & 0x7;
    const flags = verFlags >>> 3;
    if (ver !== 1) {
      return { ok: false, code: "pe-bad-xdata-version", message: `Unexpected UNWIND_INFO version ${String(ver)}` };
    }
    if ((flags & UNW_FLAG_EHANDLER) !== 0) thunkEhandlerCount++;
    prevEnd = end;
  }

  // Validate Import Directory (`KERNEL32.dll` + `bcrypt.dll` + `WS2_32.dll` allowlists only)
  if (importRva === 0 || importSize < 20 || importRva + importSize > imageBytes.length) {
    return { ok: false, code: "pe-missing-imports", message: "Missing Import Directory" };
  }
  const allowedK32Imports = new Set<string>(WIN32_X64_KERNEL32_IMPORTS);
  const allowedBcryptImports = new Set<string>(WIN32_X64_BCRYPT_IMPORTS);
  const allowedWs2Imports = new Set<string>(WIN32_X64_WS2_32_IMPORTS);
  const importedDlls: string[] = [];
  const importedFunctions: string[] = [];
  for (let dpos = importRva; dpos + 20 <= importRva + importSize; dpos += 20) {
    const ilt = view.getUint32(dpos + 0, true);
    const nameRva = view.getUint32(dpos + 12, true);
    const iat = view.getUint32(dpos + 16, true);
    if (ilt === 0 && nameRva === 0 && iat === 0) break;
    const dll = readCString(imageBytes, nameRva, 128);
    const dllUpper = dll !== null ? dll.toUpperCase() : "";
    const dllAllow =
      dllUpper === "KERNEL32.DLL"
        ? allowedK32Imports
        : dllUpper === "BCRYPT.DLL"
          ? allowedBcryptImports
          : dllUpper === "WS2_32.DLL"
            ? allowedWs2Imports
            : null;
    if (dll === null || dllAllow === null) {
      return { ok: false, code: "pe-disallowed-dll", message: `Disallowed DLL import '${String(dll)}'` };
    }
    importedDlls.push(dll);
    const tableRva = ilt !== 0 ? ilt : iat;
    for (let t = tableRva; t + 8 <= imageBytes.length; t += 8) {
      const val = readU64LE(view, t);
      if (val === 0) break;
      const fnName = readCString(imageBytes, val + 2, 128);
      if (fnName === null || !dllAllow.has(fnName)) {
        return { ok: false, code: "pe-disallowed-import", message: `Disallowed ${dll} import '${String(fnName)}'` };
      }
      importedFunctions.push(fnName);
    }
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
  };
}
