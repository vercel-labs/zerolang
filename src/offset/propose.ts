/**
 * The proposed-edit offsets: which encoded displacements a length change breaks.
 *
 * An edit that replaces bytes with a different number of bytes moves every instruction
 * after the replaced span by `delta = new length - old length`. Four kinds of field
 * encode a position relative to the bytes around them, so they read differently after
 * the move: `jmp rel8`, `jmp rel32`, `jcc rel8`, `jcc rel32`, `call rel32`, and a
 * `ModRM` RIP-relative `disp32`. This module names every one of them and gives the
 * bytes that reach the same target at the instruction's new address.
 *
 * The module reads: it decodes the window with `decodeLeaf`, checks the second opinion
 * with `crossCheck`, and returns a proposal. It never writes a byte, never assembles or
 * rewrites an instruction, and never widens an encoding. A `rel8` whose target no
 * longer fits in 8 bits is refused as `rel8-overflow`, because widening it would change
 * the instruction the author wrote. A target that lands inside the replaced span is
 * refused as `target-inside-replaced-span`, because the replacement decides what is
 * there and this module cannot know whether the target still exists.
 *
 * Offsets are offsets into the window the caller passed in. The caller adds its own
 * window offset to report them in its own notation.
 *
 * `relocateFields` is that computation on its own: the field table for one length change,
 * with no proposed window. `proposeOffsets` uses it and then verifies the window it builds,
 * and `previewLengthChanges` uses it alone, so a preview and a proposal for the same change
 * name the same fields and the same bytes.
 */
import { readIntLE, sliceHex, toHex } from "../verify/bytes.ts";
import { crossCheck, type Disagreement } from "../verify/cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "../verify/decode-x64.ts";

/** Rows of the hex diff. */
const ROW_BYTES = 16;
/** Rows of unchanged bytes kept on each side of the changed rows. */
const CONTEXT_ROWS = 3;

/** Prefixes that sit between the start of an instruction and its opcode byte. */
const LEGACY_PREFIXES: readonly number[] = [
  0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
];

export type ProposeInput = {
  /** The bytes the edit targets: one range's used bytes, or one hex file's code span. */
  bytes: readonly number[];
  /** `--at`: the offset in `bytes` where the replacement starts. */
  at: number;
  /** `--expected`: the bytes the edit replaces. They must be whole instructions. */
  expected: readonly number[];
  /** `--new`: the bytes that replace them, of any length. */
  replacement: readonly number[];
  /**
   * Whether an offset past the end of the window moves with the edit. A hex file's tail
   * does, because the file is one run of bytes. A project range's neighbours do not:
   * every range keeps its file offset and its entry address.
   */
  outside_shifts: boolean;
};

/** How far an offset moves when the replaced span changes length. */
type ShiftRule = {
  at: number;
  spanEnd: number;
  windowLength: number;
  delta: number;
  outsideShifts: boolean;
};

/**
 * How far a target moves, or null when the replacement replaces it. A target inside the
 * replaced span has no successor this module can name, so it is a refusal.
 */
function targetShift(target: number, rule: ShiftRule): number | null {
  if (target >= rule.at && target < rule.spanEnd) {
    return null;
  }
  if (target >= rule.spanEnd && (target < rule.windowLength || rule.outsideShifts)) {
    return rule.delta;
  }
  return 0;
}

/** The shift of an instruction at `start`, which is past the span or before it. */
function instructionShift(start: number, rule: ShiftRule): number {
  return start >= rule.spanEnd ? rule.delta : 0;
}

/** The shift rule one length change of one window follows. */
function shiftRule(
  at: number,
  oldLength: number,
  windowLength: number,
  delta: number,
  outsideShifts: boolean,
): ShiftRule {
  return { at, spanEnd: at + oldLength, windowLength, delta, outsideShifts };
}

/** The bytes a proposal is computed over, and where they sit in their source. */
export type ProposalWindow = {
  bytes: readonly number[];
  /** Offset of the window's first byte in its source. A project range starts at 0. */
  window_offset: number;
  source: "project" | "file";
  /** The range id for a project, or the path for a file. */
  name: string;
  project?: string;
  range?: string;
  file?: string;
  /** The range's offset in the project image; a project window starts there. */
  file_offset?: number;
  used_length?: number;
};

/** One instruction of the window, as decoded. */
export type ProposedInstruction = {
  offset: number;
  length: number;
  op: string;
  bytes_hex: string;
  /** The offset a direct transfer reaches, or a RIP-relative load names; else null. */
  target: number | null;
};

/** One encoded displacement that has to change, with the bytes that change it. */
export type RelocatedField = {
  /** Offset of the instruction the field belongs to, before the edit. */
  insn_offset: number;
  /** Offset of that instruction after the edit. */
  insn_offset_after: number;
  /** `jmp`, `jcc`, `call`, or `rip-relative`. */
  kind: string;
  /** Offset of the displacement bytes in the proposed window. */
  offset: number;
  length: number;
  old_disp: number;
  new_disp: number;
  /** The offset the field must keep reaching. */
  target: number;
  old_hex: string;
  new_hex: string;
};

export type OffsetProposal = {
  at: number;
  old_length: number;
  new_length: number;
  delta: number;
  /** The second decoder that agreed with the first. */
  oracle: string;
  /** Instructions the first decoder checked against the second. */
  checked: number;
  instructions: ProposedInstruction[];
  relocated: RelocatedField[];
  replacement_hex: string;
  /** The whole window after the edit, with every relocated field applied. */
  proposed_hex: string;
  /** A unified diff of the window in 16-byte rows; empty when no byte changes. */
  diff: string;
};

export type OffsetProposalFailure = {
  ok: false;
  code: string;
  message: string;
  /** The window offset the refusal is about, when it has one. */
  offset: number | null;
};

export type ProposeResult = { ok: true; proposal: OffsetProposal } | OffsetProposalFailure;

type FieldPlace = { offset: number; length: number };

function failure(code: string, message: string, offset: number | null): OffsetProposalFailure {
  return { ok: false, code, message, offset };
}

/** The offset of an instruction's opcode byte, past its legacy and REX prefixes. */
function opcodeOffset(bytes: readonly number[], start: number): number {
  let pos = start;
  while (pos < bytes.length) {
    const byte = bytes[pos] as number;
    const prefix = LEGACY_PREFIXES.indexOf(byte) >= 0 || (byte >= 0x40 && byte <= 0x4f);
    if (prefix === false) {
      break;
    }
    pos += 1;
  }
  return pos;
}

/**
 * Where a direct branch or call keeps its displacement, or null when the opcode is not
 * one this module encodes: `eb`, `e9`, `e8`, `70..7f`, and `0f 80..8f` carry one, and a
 * call or jump through a register carries none.
 */
function directBranchField(bytes: readonly number[], insn: DecodedInsn): FieldPlace | null {
  const pos = opcodeOffset(bytes, insn.offset);
  const op = bytes[pos];
  if (op === undefined) {
    return null;
  }
  if (op === 0xeb) {
    return { offset: pos + 1, length: 1 };
  }
  if (op === 0xe9 || op === 0xe8) {
    return { offset: pos + 1, length: 4 };
  }
  if (op >= 0x70 && op <= 0x7f) {
    return { offset: pos + 1, length: 1 };
  }
  if (op === 0x0f) {
    const op2 = bytes[pos + 1];
    if (op2 !== undefined && op2 >= 0x80 && op2 <= 0x8f) {
      return { offset: pos + 2, length: 4 };
    }
  }
  return null;
}

/**
 * Where an instruction with a RIP-relative operand keeps its `disp32`. The decoder
 * reports the operand as RIP-relative only for `mod` 00, `rm` 101, which is `ModRM`
 * followed directly by the displacement and no SIB byte.
 */
function ripRelativeField(bytes: readonly number[], insn: DecodedInsn): FieldPlace | null {
  const pos = opcodeOffset(bytes, insn.offset);
  const op = bytes[pos];
  const modrmPos = op === 0x0f ? pos + 2 : pos + 1;
  const modrm = bytes[modrmPos];
  if (modrm === undefined) {
    return null;
  }
  if ((modrm >> 6) !== 0 || (modrm & 7) !== 5) {
    return null;
  }
  return { offset: modrmPos + 1, length: 4 };
}

/** The little-endian hex of a signed displacement of `width` bytes. */
function dispHex(value: number, width: number): string {
  const bytes: number[] = [];
  let rest = value < 0 ? value + Math.pow(2, width * 8) : value;
  for (let i = 0; i < width; i++) {
    bytes.push(rest % 256);
    rest = Math.floor(rest / 256);
  }
  return toHex(bytes);
}

function writeDisp(target: number[], offset: number, value: number, width: number): void {
  let rest = value < 0 ? value + Math.pow(2, width * 8) : value;
  for (let i = 0; i < width; i++) {
    target[offset + i] = rest % 256;
    rest = Math.floor(rest / 256);
  }
}

/**
 * The unified hex diff of two byte windows, one row per 16 bytes, three unchanged rows
 * of context on each side. The two windows differ in one place, so the diff has one
 * hunk: rows that lie entirely before the change are context, rows the edit drops are
 * `-`, rows it adds are `+`, and rows after it are context again.
 */
export function unifiedHexDiff(before: readonly number[], after: readonly number[]): string {
  const shortest = Math.min(before.length, after.length);
  let prefix = 0;
  while (prefix < shortest && (before[prefix] as number) === (after[prefix] as number)) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < shortest - prefix &&
    (before[before.length - 1 - suffix] as number) === (after[after.length - 1 - suffix] as number)
  ) {
    suffix += 1;
  }
  const oldChangeEnd = before.length - suffix;
  const newChangeEnd = after.length - suffix;
  if (oldChangeEnd === prefix && newChangeEnd === prefix) {
    return "";
  }

  const firstRow = Math.floor(prefix / ROW_BYTES);
  const lastOldRow = Math.max(firstRow - 1, Math.ceil(oldChangeEnd / ROW_BYTES) - 1);
  const lastNewRow = Math.max(firstRow - 1, Math.ceil(newChangeEnd / ROW_BYTES) - 1);
  const contextFrom = Math.max(0, firstRow - CONTEXT_ROWS);
  const oldRows = Math.ceil(before.length / ROW_BYTES);
  const newRows = Math.ceil(after.length / ROW_BYTES);
  const oldRowEnd = Math.min(lastOldRow + 1 + CONTEXT_ROWS, oldRows);
  const newRowEnd = Math.min(lastNewRow + 1 + CONTEXT_ROWS, newRows);
  const from = contextFrom * ROW_BYTES;
  const oldTo = Math.min(before.length, oldRowEnd * ROW_BYTES);
  const newTo = Math.min(after.length, newRowEnd * ROW_BYTES);

  const lines: string[] = [];
  lines.push("@@ -" + String(from) + "," + String(oldTo - from) + " +" + String(from) + "," + String(newTo - from) + " @@");
  pushRows(lines, before, contextFrom, firstRow, " ");
  pushRows(lines, before, firstRow, lastOldRow + 1, "-");
  pushRows(lines, after, firstRow, lastNewRow + 1, "+");
  pushRows(lines, after, lastNewRow + 1, newRowEnd, " ");
  return lines.join("\n");
}

/** Appends rows `[first, last)` of `bytes`, each marked with `mark`. */
function pushRows(
  lines: string[],
  bytes: readonly number[],
  first: number,
  last: number,
  mark: string,
): void {
  for (let row = first; row < last; row++) {
    const start = row * ROW_BYTES;
    if (start >= bytes.length) {
      return;
    }
    const stop = Math.min(start + ROW_BYTES, bytes.length);
    const label = start.toString(16).padStart(4, "0");
    lines.push(mark + label + ": " + sliceHex(bytes, start, stop));
  }
}

/** Where the span sits in the instruction list, and what the fields do after the move. */
export type Relocation = {
  ok: true;
  /** Index of the first instruction the replacement replaces; `insns.length` for an append. */
  firstIndex: number;
  /** Index of the last replaced instruction, one before `firstIndex` for an append. */
  lastIndex: number;
  relocated: RelocatedField[];
};

/**
 * The encoded displacements a length change breaks, with the bytes each one needs at its
 * new address. This is the whole computation `proposeOffsets` reports, without the
 * proposed window: it reads the decoded instructions and writes nothing, so a caller that
 * only previews a change (`zero lsp`, `zero observe`) reads the same answer the command
 * line gives, and neither can assemble or rewrite an instruction.
 *
 * The replaced span must be whole instructions. A target that lands inside the span, or a
 * displacement that no longer fits its encoding, refuses the whole relocation.
 */
export function relocateFields(
  bytes: readonly number[],
  insns: readonly DecodedInsn[],
  at: number,
  oldLength: number,
  delta: number,
  outsideShifts: boolean,
): Relocation | OffsetProposalFailure {
  const spanEnd = at + oldLength;
  // The replaced span must be whole instructions: it starts on an instruction boundary
  // and it ends on one. `--at` at the very end of the window is an append.
  let firstIndex = -1;
  for (let i = 0; i < insns.length; i++) {
    if ((insns[i] as DecodedInsn).offset === at) {
      firstIndex = i;
    }
  }
  if (firstIndex < 0) {
    if (at === bytes.length && oldLength === 0) {
      firstIndex = insns.length;
    } else {
      return failure("unaligned-offset", "offset " + String(at) + " is not an instruction boundary", at);
    }
  }
  let lastIndex = firstIndex - 1;
  while (lastIndex + 1 < insns.length && (insns[lastIndex + 1] as DecodedInsn).offset < spanEnd) {
    lastIndex += 1;
  }
  if (lastIndex >= firstIndex) {
    const last = insns[lastIndex] as DecodedInsn;
    if (last.offset + last.length !== spanEnd) {
      return failure(
        "span-splits-instruction",
        "the expected bytes end at offset " + String(spanEnd) + ", inside the instruction at offset " + String(last.offset),
        last.offset,
      );
    }
  } else if (oldLength > 0) {
    return failure("unaligned-offset", "offset " + String(at) + " is not an instruction boundary", at);
  }

  const rule: ShiftRule = shiftRule(at, oldLength, bytes.length, delta, outsideShifts);

  const relocated: RelocatedField[] = [];
  for (let i = 0; i < insns.length; i++) {
    if (i >= firstIndex && i <= lastIndex) {
      continue;
    }
    const insn = insns[i] as DecodedInsn;
    const insnEnd = insn.offset + insn.length;
    const insnShift = instructionShift(insn.offset, rule);
    const fields: { kind: string; place: FieldPlace }[] = [];
    if (insn.branchTarget !== null && insn.branchKind !== null) {
      const place = directBranchField(bytes, insn);
      if (place === null) {
        return failure(
          "relocation-unsupported",
          "cannot locate the displacement of " + insn.opName + " at offset " + String(insn.offset),
          insn.offset,
        );
      }
      fields.push({ kind: insn.branchKind, place });
    }
    for (const mem of insn.memAccess) {
      if (mem.ripRelative) {
        const place = ripRelativeField(bytes, insn);
        if (place === null) {
          return failure(
            "relocation-unsupported",
            "cannot locate the RIP-relative displacement of " + insn.opName + " at offset " + String(insn.offset),
            insn.offset,
          );
        }
        fields.push({ kind: "rip-relative", place });
      }
    }
    for (const field of fields) {
      const dispOld = readIntLE(bytes, field.place.offset, field.place.length);
      const target = insnEnd + dispOld;
      if (field.kind !== "rip-relative" && target !== insn.branchTarget) {
        return failure(
          "relocation-unsupported",
          "the displacement bytes of " + insn.opName + " at offset " + String(insn.offset) +
            " reach offset " + String(target) + ", not the decoded target " + String(insn.branchTarget),
          insn.offset,
        );
      }
      const moved = targetShift(target, rule);
      if (moved === null) {
        return failure(
          "target-inside-replaced-span",
          field.kind + " at offset " + String(insn.offset) + " targets offset " + String(target) +
            ", which the replacement replaces",
          insn.offset,
        );
      }
      const dispNew = dispOld + moved - insnShift;
      if (dispNew === dispOld) {
        continue;
      }
      const limit = field.place.length === 1 ? 128 : 2147483648;
      if (dispNew < -limit || dispNew > limit - 1) {
        const code = field.place.length === 1 ? "rel8-overflow" : "disp32-overflow";
        return failure(
          code,
          field.kind + " at offset " + String(insn.offset) + " needs displacement " + String(dispNew) +
            " in " + String(field.place.length) + " byte(s), and an encoding is never widened",
          insn.offset,
        );
      }
      relocated.push({
        insn_offset: insn.offset,
        insn_offset_after: insn.offset + insnShift,
        kind: field.kind,
        offset: field.place.offset + insnShift,
        length: field.place.length,
        old_disp: dispOld,
        new_disp: dispNew,
        target,
        old_hex: sliceHex(bytes, field.place.offset, field.place.offset + field.place.length),
        new_hex: dispHex(dispNew, field.place.length),
      });
    }
  }

  return { ok: true, firstIndex, lastIndex, relocated };
}

/**
 * The proposal for one replacement, or the first reason it cannot be made.
 *
 * Checks run in this order: the offset and the expected bytes, both decoders over the
 * window, the instruction boundaries, every field that moves, and finally the proposed
 * window decoded and cross-checked again. Any step that fails refuses the whole
 * proposal, so a caller never reads a partial answer.
 */
export function proposeOffsets(input: ProposeInput): ProposeResult {
  const bytes: number[] = [];
  for (const byte of input.bytes) {
    bytes.push(byte);
  }
  const at = input.at;
  if (Number.isInteger(at) === false || at < 0) {
    return failure("unaligned-offset", "--at must be a non-negative integer byte offset", null);
  }
  const oldLength = input.expected.length;
  const newLength = input.replacement.length;
  const delta = newLength - oldLength;
  const spanEnd = at + oldLength;
  if (at > bytes.length || spanEnd > bytes.length) {
    return failure(
      "offset-out-of-range",
      "offset " + String(spanEnd) + " runs past the " + String(bytes.length) + "-byte window",
      at,
    );
  }
  for (let i = 0; i < oldLength; i++) {
    const actual = bytes[at + i] as number;
    const wanted = input.expected[i] as number;
    if (actual !== wanted) {
      return failure(
        "expected-mismatch",
        "byte " + String(at + i) + " is " + toHex([actual]) + ", not " + toHex([wanted]),
        at + i,
      );
    }
  }

  const decoded = decodeLeaf(bytes);
  if (decoded.ok === false) {
    return failure(decoded.code, decoded.message, decoded.offset);
  }
  const checked = crossCheck(bytes, decoded.insns);
  if (checked.ok === false) {
    const first: Disagreement | null = checked.disagreements.length > 0
      ? (checked.disagreements[0] as Disagreement)
      : null;
    return failure(checked.code, checked.message, first === null ? null : first.offset);
  }
  const insns = decoded.insns;

  const moved = relocateFields(bytes, insns, at, oldLength, delta, input.outside_shifts);
  if (moved.ok === false) {
    return moved;
  }
  const firstIndex = moved.firstIndex;
  const lastIndex = moved.lastIndex;
  const relocated = moved.relocated;

  const proposed: number[] = [];
  for (let i = 0; i < at; i++) {
    proposed.push(bytes[i] as number);
  }
  for (const byte of input.replacement) {
    proposed.push(byte);
  }
  for (let i = spanEnd; i < bytes.length; i++) {
    proposed.push(bytes[i] as number);
  }
  for (const field of relocated) {
    writeDisp(proposed, field.offset, field.new_disp, field.length);
  }

  // The proposal is checked the same way the window was: both decoders, over the whole
  // proposed bytes. A proposal that does not decode is refused rather than reported.
  const redone = decodeLeaf(proposed);
  if (redone.ok === false) {
    return failure(
      "undecodable",
      "the replacement does not decode in place at offset " + String(redone.offset) + ": " + redone.message,
      redone.offset,
    );
  }
  const rechecked = crossCheck(proposed, redone.insns);
  if (rechecked.ok === false) {
    return failure(rechecked.code, rechecked.message, null);
  }
  const problem = proposalProblem(
    insns,
    redone.insns,
    firstIndex,
    lastIndex,
    shiftRule(at, oldLength, bytes.length, delta, input.outside_shifts),
  );
  if (problem !== null) {
    return failure(
      "proposal-inconsistent",
      problem + "; the edit needs to be made by hand",
      null,
    );
  }

  const instructions: ProposedInstruction[] = [];
  for (const insn of redone.insns) {
    instructions.push({
      offset: insn.offset,
      length: insn.length,
      op: insn.opName,
      bytes_hex: sliceHex(proposed, insn.offset, insn.offset + insn.length),
      target: insn.branchTarget,
    });
  }

  return {
    ok: true,
    proposal: {
      at,
      old_length: oldLength,
      new_length: newLength,
      delta,
      oracle: checked.oracle,
      checked: checked.checked,
      instructions,
      relocated,
      replacement_hex: toHex(input.replacement),
      proposed_hex: toHex(proposed),
      diff: unifiedHexDiff(bytes, proposed),
    },
  };
}

/**
 * Compares the proposed window with the window it came from: the instructions before
 * the span must not move, the instructions after it must move by exactly `delta`, and a
 * transfer that survives the edit must reach the offset it reached before.
 */
function proposalProblem(
  oldInsns: readonly DecodedInsn[],
  newInsns: readonly DecodedInsn[],
  firstIndex: number,
  lastIndex: number,
  rule: ShiftRule,
): string | null {
  const replaced = lastIndex - firstIndex + 1;
  const added = newInsns.length - (oldInsns.length - replaced);
  if (added < 0) {
    return "the proposal lost instructions";
  }
  for (let i = 0; i < firstIndex; i++) {
    const was = oldInsns[i] as DecodedInsn;
    const now = newInsns[i] as DecodedInsn;
    if (now === undefined || was.offset !== now.offset) {
      return "instruction " + String(i) + " moved before the replaced span";
    }
    if (now.branchTarget !== keptTarget(was.branchTarget, rule)) {
      return "the transfer at offset " + String(was.offset) + " now reaches " + String(now.branchTarget);
    }
  }
  for (let i = lastIndex + 1; i < oldInsns.length; i++) {
    const was = oldInsns[i] as DecodedInsn;
    const now = newInsns[i - replaced + added] as DecodedInsn;
    if (now === undefined) {
      return "the proposal lost the instruction at offset " + String(was.offset);
    }
    if (now.offset !== was.offset + rule.delta) {
      return "the instruction at offset " + String(was.offset) + " moved to " + String(now.offset);
    }
    if (now.branchTarget !== keptTarget(was.branchTarget, rule)) {
      return "the transfer at offset " + String(was.offset) + " now reaches " + String(now.branchTarget);
    }
  }
  return null;
}

/** The target a transfer keeps: its own offset plus however far the target moves. */
function keptTarget(target: number | null, rule: ShiftRule): number | null {
  if (target === null) {
    return null;
  }
  const moved = targetShift(target, rule);
  return target + (moved === null ? 0 : moved);
}
