/**
 * Read-only rule-by-rule audit of existing standalone Linux x86-64 examples against
 * Phase 2 `verify-core` portable rules (`ret`, post-call clobber risks, red-zone
 * accesses, indirect branches, raw syscalls, and stack depth vs `192 KiB`).
 *
 * Strictly read-only: never modifies any file under `examples/`.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { decodeLeaf } from "../verify/decode-x64.ts";
import { parseHexSource } from "../verify/parse-hex.ts";

import { MAX_PORTABLE_STACK_BYTES } from "./targets.ts";

export type ExampleAuditEntry = {
  readonly name: string;
  readonly hexPath: string;
  readonly totalBytes: number;
  readonly entryOffset: number;
  readonly decodedInsns: number;
  readonly decodeStoppedEarly: boolean;
  readonly rawSyscalls: number;
  readonly retCount: number;
  readonly redZoneAccesses: number;
  readonly indirectBranches: number;
  readonly maxSingleSubRsp: number;
  readonly estimatedMaxStackBytes: number;
  readonly fitsPortableStackCeiling: boolean;
  readonly postSyscallClobberHazards: number;
};

export type ExamplesAuditSummary = {
  readonly examplesAudited: number;
  readonly totalRawSyscalls: number;
  readonly totalRedZoneAccesses: number;
  readonly totalIndirectBranches: number;
  readonly examplesWithRet: number;
  readonly examplesWithClobberHazards: number;
  readonly examplesExceedingPortableStackCeiling: number;
  readonly maxObservedStackBytes: number;
  readonly entries: readonly ExampleAuditEntry[];
};

const SYSCALL_PRESERVED_BUT_ABI_CLOBBERED: ReadonlySet<string> = new Set([
  "rdi", "rsi", "rdx", "r8", "r9", "r10",
]);

function readU16LE(bytes: readonly number[], off: number): number {
  return ((bytes[off] ?? 0) | ((bytes[off + 1] ?? 0) << 8)) >>> 0;
}

function readU32LE(bytes: readonly number[], off: number): number {
  return (
    ((bytes[off] ?? 0) |
      ((bytes[off + 1] ?? 0) << 8) |
      ((bytes[off + 2] ?? 0) << 16) |
      ((bytes[off + 3] ?? 0) << 24)) >>>
    0
  );
}

function readU64LE(bytes: readonly number[], off: number): number {
  const lo = readU32LE(bytes, off);
  const hi = readU32LE(bytes, off + 4);
  return hi * 0x1_0000_0000 + lo;
}

function extractElfCodeSlice(bytes: readonly number[]): {
  readonly entryOffset: number;
  readonly codeEnd: number;
} {
  const isElf =
    bytes.length >= 64 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46;
  if (!isElf) {
    return { entryOffset: 0, codeEnd: bytes.length };
  }
  const eEntry = readU64LE(bytes, 24);
  const ePhoff = readU64LE(bytes, 32);
  const ePhentsize = readU16LE(bytes, 54);
  const ePhnum = readU16LE(bytes, 56);

  for (let i = 0; i < ePhnum; i++) {
    const ph = ePhoff + i * ePhentsize;
    if (ph + 56 > bytes.length) break;
    const pType = readU32LE(bytes, ph);
    const pFlags = readU32LE(bytes, ph + 4);
    if (pType !== 1 || (pFlags & 1) === 0) continue; // PT_LOAD + PF_X
    const pOffset = readU64LE(bytes, ph + 8);
    const pVaddr = readU64LE(bytes, ph + 16);
    const pFilesz = readU64LE(bytes, ph + 32);
    if (eEntry >= pVaddr && eEntry < pVaddr + pFilesz) {
      const entryOff = pOffset + (eEntry - pVaddr);
      const codeEnd = Math.min(bytes.length, pOffset + pFilesz);
      return { entryOffset: entryOff, codeEnd };
    }
  }
  return { entryOffset: 0, codeEnd: bytes.length };
}

function normalizeGpr64(reg: string): string {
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
      return "r" + tail.slice(0, -1);
    }
  }
  return reg;
}

type CodeRange = {
  readonly offset: number;
  readonly length: number;
};

/**
 * Materializes a `.hex` file into a dense byte array respecting explicit line offset
 * rulers (`1000: ...`, zero-filling sparse alignment gaps like `pingpong.hex`).
 */
const MAX_SPARSE_IMAGE_BYTES = 1_048_576;

/**
 * Materializes a `.hex` file into a dense byte array respecting explicit line offset
 * rulers (`1000: ...`, zero-filling sparse alignment gaps like `pingpong.hex`) while
 * rebasing virtual-address rulers (like `render3d`'s `0x401000`) to `0`.
 */
function materializeHexSource(text: string): number[] | null {
  const parsed = parseHexSource(text);
  if (!parsed.ok) return null;
  const srcBytes = parsed.source.bytes;
  const lines = parsed.source.parsedLines;

  let baseOffset = 0;
  let foundFirstRuler = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.byteCount > 0 && line.rulerOffset !== null) {
      baseOffset = line.rulerOffset;
      foundFirstRuler = true;
      break;
    }
  }

  let maxEnd = 0;
  let cursor = 0;
  let canUseSparse = foundFirstRuler;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.byteCount === 0) continue;
    const start = line.rulerOffset !== null ? line.rulerOffset - baseOffset : cursor;
    if (start < 0 || start + line.byteCount > MAX_SPARSE_IMAGE_BYTES) {
      canUseSparse = false;
      break;
    }
    const end = start + line.byteCount;
    if (end > maxEnd) maxEnd = end;
    cursor = end;
  }

  if (!canUseSparse) {
    return srcBytes.slice();
  }

  const out: number[] = new Array(maxEnd).fill(0);
  cursor = 0;
  let srcPos = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.byteCount === 0) continue;
    const start = line.rulerOffset !== null ? line.rulerOffset - baseOffset : cursor;
    for (let j = 0; j < line.byteCount; j++) {
      out[start + j] = srcBytes[srcPos + j] ?? 0;
    }
    srcPos += line.byteCount;
    cursor = start + line.byteCount;
  }
  return out;
}

/**
 * Extracts code ranges from `project.json` when present (e.g. `examples/pingpong`),
 * or falls back to the executable `PT_LOAD` segment from the ELF64 header.
 */
function extractCodeRanges(exampleDir: string, bytes: readonly number[]): {
  readonly entryOffset: number;
  readonly ranges: readonly CodeRange[];
} {
  const projectJsonPath = join(exampleDir, "project.json");
  if (existsSync(projectJsonPath)) {
    const raw = JSON.parse(readFileSync(projectJsonPath, "utf8")) as {
      ranges?: ReadonlyArray<{
        range_id?: string;
        kind?: string;
        offset?: number;
        length?: number;
        file_offset?: number;
        used_length?: number;
      }>;
    };
    if (Array.isArray(raw.ranges)) {
      const codeRanges: CodeRange[] = [];
      for (let i = 0; i < raw.ranges.length; i++) {
        const r = raw.ranges[i]!;
        if (r.kind !== undefined && r.kind !== "code" && r.kind !== "leaf" && r.kind !== "func" && r.kind !== "entry") {
          continue;
        }
        const off =
          typeof r.file_offset === "number"
            ? r.file_offset
            : typeof r.offset === "number"
              ? r.offset
              : -1;
        const len =
          typeof r.used_length === "number"
            ? r.used_length
            : typeof r.length === "number"
              ? r.length
              : -1;
        if (off >= 0 && len > 0 && off + len <= bytes.length) {
          codeRanges.push({ offset: off, length: len });
        }
      }
      if (codeRanges.length > 0) {
        return { entryOffset: codeRanges[0]!.offset, ranges: codeRanges };
      }
    }
  }
  const slice = extractElfCodeSlice(bytes);
  return {
    entryOffset: slice.entryOffset,
    ranges: [{ offset: slice.entryOffset, length: Math.max(0, slice.codeEnd - slice.entryOffset) }],
  };
}

/**
 * Decodes instructions across one code range, skipping runs of `0xcc` inter-function trap
 * padding and stopping cleanly if trailing inline rodata is encountered.
 */
function decodeCodeRangeWithPadding(
  bytes: readonly number[],
  range: CodeRange,
): { readonly insns: import("../arch/insn.ts").DecodedInsn[]; readonly stoppedEarly: boolean } {
  const all: import("../arch/insn.ts").DecodedInsn[] = [];
  let pos = range.offset;
  const end = range.offset + range.length;
  let stoppedEarly = false;

  while (pos < end) {
    while (pos < end && bytes[pos] === 0xcc) pos += 1;
    if (pos >= end) break;
    const chunk = bytes.slice(pos, end);
    const res = decodeLeaf(chunk);
    if (res.ok) {
      for (let i = 0; i < res.insns.length; i++) all.push(res.insns[i]!);
      break;
    }
    if (res.offset > 0) {
      const partial = decodeLeaf(chunk.slice(0, res.offset));
      if (partial.ok) {
        for (let i = 0; i < partial.insns.length; i++) all.push(partial.insns[i]!);
      }
      pos += res.offset;
      if (bytes[pos] === 0xcc) {
        continue;
      }
      stoppedEarly = true;
      break;
    }
    stoppedEarly = true;
    break;
  }

  return { insns: all, stoppedEarly };
}

function auditSingleExample(exampleDir: string, name: string, hexPath: string): ExampleAuditEntry {
  const text = readFileSync(hexPath, "utf8");
  const allBytes = materializeHexSource(text);
  if (allBytes === null) {
    return {
      name,
      hexPath,
      totalBytes: 0,
      entryOffset: 0,
      decodedInsns: 0,
      decodeStoppedEarly: true,
      rawSyscalls: 0,
      retCount: 0,
      redZoneAccesses: 0,
      indirectBranches: 0,
      maxSingleSubRsp: 0,
      estimatedMaxStackBytes: 0,
      fitsPortableStackCeiling: true,
      postSyscallClobberHazards: 0,
    };
  }
  const extracted = extractCodeRanges(exampleDir, allBytes);
  const insns: import("../arch/insn.ts").DecodedInsn[] = [];
  let stoppedEarly = false;
  for (let ri = 0; ri < extracted.ranges.length; ri++) {
    const dec = decodeCodeRangeWithPadding(allBytes, extracted.ranges[ri]!);
    if (dec.stoppedEarly) stoppedEarly = true;
    for (let ii = 0; ii < dec.insns.length; ii++) insns.push(dec.insns[ii]!);
  }

  let rawSyscalls = 0;
  let retCount = 0;
  let redZoneAccesses = 0;
  let indirectBranches = 0;
  let maxSingleSubRsp = 0;
  let curStack = 0;
  let maxStack = 0;
  let clobberHazards = 0;

  // Tracks registers that Linux `syscall` preserves but C/host-abi-v1 clobbers.
  const maybeClobberedAfterSyscall = new Set<string>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;

    if (insn.opClass === "syscall" || insn.opName === "syscall") {
      rawSyscalls += 1;
      for (const r of SYSCALL_PRESERVED_BUT_ABI_CLOBBERED) {
        maybeClobberedAfterSyscall.add(r);
      }
      continue;
    }

    // Check if an instruction reads a register left clobbered by a preceding syscall in linear order.
    const isSelfXor =
      (insn.opName === "xor" || insn.opName === "sub") &&
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      insn.dstReg === insn.srcReg;
    if (!isSelfXor) {
      for (let ri = 0; ri < insn.readsRegs.length; ri++) {
        const reg = normalizeGpr64(insn.readsRegs[ri]!);
        if (maybeClobberedAfterSyscall.has(reg)) {
          clobberHazards += 1;
          maybeClobberedAfterSyscall.delete(reg);
        }
      }
    }
    for (let wi = 0; wi < insn.writesRegs.length; wi++) {
      maybeClobberedAfterSyscall.delete(normalizeGpr64(insn.writesRegs[wi]!));
    }
    const isRet = insn.opClass === "ret" || insn.branchKind === "ret";
    if (isRet || insn.branchKind === "jmp") {
      maybeClobberedAfterSyscall.clear();
    }

    if (isRet) {
      retCount += 1;
      curStack = 0;
    }

    if ((insn.branchKind === "jmp" || insn.branchKind === "call") && insn.branchTarget === null) {
      indirectBranches += 1;
    }

    if (insn.opClass !== "push") {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const ma = insn.memAccess[m]!;
        if (ma.base === "rsp" && ma.disp < 0) {
          redZoneAccesses += 1;
        }
      }
    }

    if (insn.stackDelta !== 0) {
      curStack = Math.max(0, curStack - insn.stackDelta);
    } else if (insn.opClass === "alu" && insn.dstReg === "rsp" && insn.immediate !== null) {
      if (insn.opName === "sub") {
        if (insn.immediate > maxSingleSubRsp) maxSingleSubRsp = insn.immediate;
        curStack += insn.immediate;
      } else if (insn.opName === "add") {
        curStack = Math.max(0, curStack - insn.immediate);
      }
    }
    if (curStack > maxStack) maxStack = curStack;
  }

  return {
    name,
    hexPath,
    totalBytes: allBytes.length,
    entryOffset: extracted.entryOffset,
    decodedInsns: insns.length,
    decodeStoppedEarly: stoppedEarly,
    rawSyscalls,
    retCount,
    redZoneAccesses,
    indirectBranches,
    maxSingleSubRsp,
    estimatedMaxStackBytes: maxStack,
    fitsPortableStackCeiling: maxStack <= MAX_PORTABLE_STACK_BYTES,
    postSyscallClobberHazards: clobberHazards,
  };
}

/** Runs the read-only Phase 2 audit across every Linux x86-64 example under `examplesDir`. */
export function auditLinuxExamples(examplesDir: string): ExamplesAuditSummary {
  const entries: ExampleAuditEntry[] = [];
  if (!existsSync(examplesDir)) {
    return {
      examplesAudited: 0,
      totalRawSyscalls: 0,
      totalRedZoneAccesses: 0,
      totalIndirectBranches: 0,
      examplesWithRet: 0,
      examplesWithClobberHazards: 0,
      examplesExceedingPortableStackCeiling: 0,
      maxObservedStackBytes: 0,
      entries,
    };
  }

  const dirs = readdirSync(examplesDir).sort();
  for (let i = 0; i < dirs.length; i++) {
    const name = dirs[i]!;
    const x64Dir = join(examplesDir, name, "src", "x86_64");
    if (!existsSync(x64Dir) || !statSync(x64Dir).isDirectory()) continue;
    const hexFiles = readdirSync(x64Dir)
      .filter((f) => f.endsWith(".hex"))
      .sort();
    if (hexFiles.length === 0) continue;
    entries.push(auditSingleExample(join(examplesDir, name), name, join(x64Dir, hexFiles[0]!)));
  }

  let totalRawSyscalls = 0;
  let totalRedZoneAccesses = 0;
  let totalIndirectBranches = 0;
  let examplesWithRet = 0;
  let examplesWithClobberHazards = 0;
  let examplesExceedingPortableStackCeiling = 0;
  let maxObservedStackBytes = 0;

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    totalRawSyscalls += e.rawSyscalls;
    totalRedZoneAccesses += e.redZoneAccesses;
    totalIndirectBranches += e.indirectBranches;
    if (e.retCount > 0) examplesWithRet += 1;
    if (e.postSyscallClobberHazards > 0) examplesWithClobberHazards += 1;
    if (!e.fitsPortableStackCeiling) examplesExceedingPortableStackCeiling += 1;
    if (e.estimatedMaxStackBytes > maxObservedStackBytes) maxObservedStackBytes = e.estimatedMaxStackBytes;
  }

  return {
    examplesAudited: entries.length,
    totalRawSyscalls,
    totalRedZoneAccesses,
    totalIndirectBranches,
    examplesWithRet,
    examplesWithClobberHazards,
    examplesExceedingPortableStackCeiling,
    maxObservedStackBytes,
    entries,
  };
}
