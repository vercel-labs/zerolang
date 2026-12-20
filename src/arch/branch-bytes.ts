/**
 * Architecture-dispatched byte-level branch inspection for `src/lint/offsets.ts`.
 *
 * This module imports only `descriptor.ts` and never imports any instruction decoder or
 * oracle, preserving the decoder-free boundary of `lint-offsets`.
 */
import type { ArchDescriptor } from "./descriptor.ts";

export type ArchDirectBranch =
  | { kind: "branch"; branchKind: string; opcodeName: string; disp: number; length: number }
  | { kind: "truncated" }
  | { kind: "none" };

function x64CommentKind(word: string): string {
  const mnemonic = word.toLowerCase();
  if (mnemonic === "jmp" || mnemonic === "jmpq") {
    return "jmp";
  }
  if (mnemonic === "call" || mnemonic === "callq") {
    return "call";
  }
  if (/^j[a-z]{1,4}$/.test(mnemonic)) {
    return "cond";
  }
  return "";
}

function x64ByteKind(opcode: number, second: number | null): string {
  if (opcode === 0xeb || opcode === 0xe9) {
    return "jmp";
  }
  if (opcode === 0xe8) {
    return "call";
  }
  if (opcode >= 0x70 && opcode <= 0x7f) {
    return "cond";
  }
  if (opcode === 0x0f && second !== null && second >= 0x80 && second <= 0x8f) {
    return "cond";
  }
  return "";
}

function x64ReadDirectBranch(source: readonly number[], at: number, end: number): ArchDirectBranch {
  if (end <= at) {
    return { kind: "none" };
  }
  const opcode = source[at] as number;
  const second = at + 1 < end ? (source[at + 1] as number) : null;
  const branchKind = x64ByteKind(opcode, second);
  if (branchKind === "") {
    return { kind: "none" };
  }
  let start = 1;
  let width = 1;
  if (opcode === 0xe9 || opcode === 0xe8) {
    width = 4;
  } else if (opcode === 0x0f) {
    start = 2;
    width = 4;
  }
  if (at + start + width > end) {
    return { kind: "truncated" };
  }
  const length = start + width;
  const opcodeName = branchKind === "cond" ? "jcc" : branchKind;
  if (width === 1) {
    const raw = source[at + start] as number;
    return { kind: "branch", branchKind, opcodeName, disp: raw < 0x80 ? raw : raw - 0x100, length };
  }
  const raw =
    ((source[at + start] as number) |
      ((source[at + start + 1] as number) << 8) |
      ((source[at + start + 2] as number) << 16) |
      ((source[at + start + 3] as number) << 24)) >>>
    0;
  return {
    kind: "branch",
    branchKind,
    opcodeName,
    disp: raw < 0x80000000 ? raw : raw - 0x100000000,
    length,
  };
}

const ARM64_COND_CODES: readonly string[] = [
  "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl",
  "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

function arm64CommentKind(word: string): string {
  const m = word.toLowerCase();
  if (m === "b") return "jmp";
  if (m === "bl") return "call";
  if (m === "cbz" || m === "cbnz" || m === "tbz" || m === "tbnz") return "cond";
  if (m.startsWith("b.")) {
    const cond = m.slice(2);
    if (ARM64_COND_CODES.indexOf(cond) >= 0) return "cond";
  }
  return "";
}

function arm64SignExt(val: number, bits: number): number {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function arm64ReadDirectBranch(source: readonly number[], at: number, end: number): ArchDirectBranch {
  if (end <= at) {
    return { kind: "none" };
  }
  if (at + 4 > end) {
    return { kind: "truncated" };
  }
  const word =
    ((source[at] as number) |
      ((source[at + 1] as number) << 8) |
      ((source[at + 2] as number) << 16) |
      ((source[at + 3] as number) << 24)) >>>
    0;
  // B / BL: imm26 * 4
  if ((word & 0x7c000000) === 0x14000000) {
    const isCall = (word >>> 31) !== 0;
    const disp = arm64SignExt(word & 0x03ffffff, 26) * 4;
    return {
      kind: "branch",
      branchKind: isCall ? "call" : "jmp",
      opcodeName: isCall ? "bl" : "b",
      disp,
      length: 4,
    };
  }
  // B.<cond>: imm19 * 4
  if (((word & 0xff000010) >>> 0) === 0x54000000) {
    const disp = arm64SignExt((word >>> 5) & 0x7ffff, 19) * 4;
    return { kind: "branch", branchKind: "cond", opcodeName: "b.cond", disp, length: 4 };
  }
  // CBZ / CBNZ: imm19 * 4
  if ((word & 0x7e000000) === 0x34000000) {
    const isNz = ((word >>> 24) & 1) !== 0;
    const disp = arm64SignExt((word >>> 5) & 0x7ffff, 19) * 4;
    return { kind: "branch", branchKind: "cond", opcodeName: isNz ? "cbnz" : "cbz", disp, length: 4 };
  }
  // TBZ / TBNZ: imm14 * 4
  if ((word & 0x7e000000) === 0x36000000) {
    const isNz = ((word >>> 24) & 1) !== 0;
    const disp = arm64SignExt((word >>> 5) & 0x3fff, 14) * 4;
    return { kind: "branch", branchKind: "cond", opcodeName: isNz ? "tbnz" : "tbz", disp, length: 4 };
  }
  return { kind: "none" };
}

/** `jmp`, `call`, `cond`, or empty string when `word` names no direct transfer for `arch`. */
export function archBranchCommentKind(arch: ArchDescriptor, word: string): string {
  if (arch.id === "linux-x86_64") {
    return x64CommentKind(word);
  }
  if (arch.id === "linux-aarch64") {
    return arm64CommentKind(word);
  }
  return "";
}

/** Reads a direct branch or call encoding starting at `at` in `source` without decoding. */
export function archReadDirectBranch(
  arch: ArchDescriptor,
  source: readonly number[],
  at: number,
  end: number,
): ArchDirectBranch {
  if (arch.id === "linux-x86_64") {
    return x64ReadDirectBranch(source, at, end);
  }
  if (arch.id === "linux-aarch64") {
    return arm64ReadDirectBranch(source, at, end);
  }
  return { kind: "none" };
}
