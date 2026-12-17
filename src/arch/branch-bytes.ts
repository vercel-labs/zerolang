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

/** `jmp`, `call`, `cond`, or empty string when `word` names no direct transfer for `arch`. */
export function archBranchCommentKind(arch: ArchDescriptor, word: string): string {
  if (arch.id === "linux-x86_64") {
    return x64CommentKind(word);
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
  return { kind: "none" };
}
