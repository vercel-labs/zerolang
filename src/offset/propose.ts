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
import { archBranchCommentKind } from "../arch/branch-bytes.ts";
import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import {
  crossCheckForArch,
  decodeForArch,
  encodeFieldDispForArch,
  readFieldDispForArch,
  relocatableFieldsForArch,
  writeFieldDispForArch,
  type RelocFieldPlace,
} from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { formatWordField } from "../fmt/format.ts";
import { sliceHex, toHex } from "../verify/bytes.ts";
import type { Disagreement } from "../verify/cross-check.ts";
import { parseHexInput, splitComment } from "../verify/parse-hex.ts";
import {
  lineAtOffset,
  wordOrderOfLine,
  type ByteSourceMap,
  type SourceLine,
} from "../verify/source-map.ts";

/** Rows of the hex diff. */
const ROW_BYTES = 16;
/** Rows of unchanged bytes kept on each side of the changed rows. */
const CONTEXT_ROWS = 3;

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
  /** Where that target sits once the edit lands: a target at or after the replaced span moves with it. */
  target_after: number;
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

function failure(code: string, message: string, offset: number | null): OffsetProposalFailure {
  return { ok: false, code, message, offset };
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
  /** The place each relocated field occupies, in the same order as `relocated`. */
  places: RelocFieldPlace[];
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
  arch: ArchDescriptor = DEFAULT_ARCH,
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

  if (arch.insnAlign > 1 && delta % arch.insnAlign !== 0) {
    return failure(
      "unaligned-offset",
      "length change " + String(delta) + " is not a multiple of the " + String(arch.insnAlign) +
        "-byte instruction alignment",
      at,
    );
  }

  const rule: ShiftRule = shiftRule(at, oldLength, bytes.length, delta, outsideShifts);

  const relocated: RelocatedField[] = [];
  const relocatedPlaces: RelocFieldPlace[] = [];
  for (let i = 0; i < insns.length; i++) {
    if (i >= firstIndex && i <= lastIndex) {
      continue;
    }
    const insn = insns[i] as DecodedInsn;
    const insnEnd = insn.offset + insn.length;
    const dispBase = arch.id === "linux-aarch64" ? insn.offset : insnEnd;
    const insnShift = instructionShift(insn.offset, rule);
    const located = relocatableFieldsForArch(arch, bytes, insn);
    if (located.ok === false) {
      return failure("relocation-unsupported", located.message, insn.offset);
    }
    for (const place of located.fields) {
      const dispOld = readFieldDispForArch(arch, bytes, place);
      const target = dispBase + dispOld;
      if (place.kind !== "rip-relative" && place.kind !== "pc-relative" && target !== insn.branchTarget) {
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
          place.kind + " at offset " + String(insn.offset) + " targets offset " + String(target) +
            ", which the replacement replaces",
          insn.offset,
        );
      }
      const dispNew = dispOld + moved - insnShift;
      if (dispNew === dispOld) {
        continue;
      }
      if (dispNew < place.minDisp || dispNew > place.maxDisp) {
        return failure(
          place.overflowCode,
          place.kind + " at offset " + String(insn.offset) + " needs displacement " + String(dispNew) +
            " in " + String(place.length) + " byte(s), and an encoding is never widened",
          insn.offset,
        );
      }
      relocated.push({
        insn_offset: insn.offset,
        insn_offset_after: insn.offset + insnShift,
        kind: place.kind,
        offset: place.offset + insnShift,
        length: place.length,
        old_disp: dispOld,
        new_disp: dispNew,
        target,
        target_after: target + moved,
        old_hex: sliceHex(bytes, place.offset, place.offset + place.length),
        new_hex: encodeFieldDispForArch(arch, dispNew, place),
      });
      relocatedPlaces.push(place);
    }
  }

  return { ok: true, firstIndex, lastIndex, relocated, places: relocatedPlaces };
}

/**
 * The proposal for one replacement, or the first reason it cannot be made.
 *
 * Checks run in this order: the offset and the expected bytes, both decoders over the
 * window, the instruction boundaries, every field that moves, and finally the proposed
 * window decoded and cross-checked again. Any step that fails refuses the whole
 * proposal, so a caller never reads a partial answer.
 */
export function proposeOffsets(
  input: ProposeInput,
  arch: ArchDescriptor = DEFAULT_ARCH,
): ProposeResult {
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

  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return failure(decoded.code, decoded.message, decoded.offset);
  }
  const checked = crossCheckForArch(arch, bytes, decoded.insns);
  if (checked.ok === false) {
    const first: Disagreement | null = checked.disagreements.length > 0
      ? (checked.disagreements[0] as Disagreement)
      : null;
    return failure(checked.code, checked.message, first === null ? null : first.offset);
  }
  const insns = decoded.insns;

  const moved = relocateFields(bytes, insns, at, oldLength, delta, input.outside_shifts, arch);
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
  for (let i = 0; i < relocated.length; i++) {
    const field = relocated[i] as RelocatedField;
    const place = moved.places[i] as RelocFieldPlace;
    writeFieldDispForArch(arch, proposed, field.offset, field.new_disp, place);
  }

  // The proposal is checked the same way the window was: both decoders, over the whole
  // proposed bytes. A proposal that does not decode is refused rather than reported.
  const redone = decodeForArch(arch, proposed);
  if (redone.ok === false) {
    return failure(
      "undecodable",
      "the replacement does not decode in place at offset " + String(redone.offset) + ": " + redone.message,
      redone.offset,
    );
  }
  const rechecked = crossCheckForArch(arch, proposed, redone.insns);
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

/** Maximum comment alignment column for relocated source lines, matching `zero fmt`. */
const MAX_SOURCE_COMMENT_COLUMN = 120;

/** The ruler's notation: lowercase hex, at least four digits, growing as the offset does. */
function formatRuler(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

/** The offset of the source's first byte, inferred from its first ruler (or 0 when none). */
function rulerOrigin(map: ByteSourceMap): number {
  for (let i = 0; i < map.lines.length; i++) {
    const record = map.lines[i] as SourceLine;
    if (record.rulerOffset !== null) {
      return record.rulerOffset - record.startByte;
    }
  }
  return 0;
}

function isLabelName(text: string): boolean {
  return /^[A-Za-z_.$][A-Za-z0-9_.$]*$/.test(text);
}

function isX64BranchQualifier(token: string): boolean {
  const lower = token.toLowerCase();
  return lower === "short" || lower === "near" || lower === "far" || lower === "rel8" || lower === "rel32";
}

function isUpperHex(digits: string): boolean {
  return /[A-F]/.test(digits) && !/[a-f]/.test(digits);
}

/** Parses a signed displacement token (`+5`, `-0x14`), or returns null. */
function parseSignedDisp(token: string): number | null {
  if (/^[+-]0[xX][0-9a-fA-F]+$/.test(token)) {
    const digits = token.slice(3);
    if (digits.length > 16) return null;
    const value = parseInt(digits, 16);
    if (!Number.isSafeInteger(value)) return null;
    return token.charAt(0) === "-" ? -value : value;
  }
  if (/^[+-][0-9]+$/.test(token)) {
    const value = parseInt(token.slice(1), 10);
    if (!Number.isSafeInteger(value)) return null;
    return token.charAt(0) === "-" ? -value : value;
  }
  return null;
}

/** Parses an unsigned hex offset token (`0x14`, `0018`, `100a`), or returns null. */
function parseHexTarget(token: string): number | null {
  let digits = "";
  if (/^0[xX][0-9a-fA-F]+$/.test(token)) {
    digits = token.slice(2);
  } else if (/^[0-9][0-9a-fA-F]*$/.test(token)) {
    digits = token;
  } else {
    return null;
  }
  if (digits.length === 0 || digits.length > 16) return null;
  const value = parseInt(digits, 16);
  return Number.isSafeInteger(value) ? value : null;
}

/** Parses an unsigned magnitude token (`0x06`, `6`), or returns null. */
function parseUnsignedMagnitude(token: string): number | null {
  if (/^0[xX][0-9a-fA-F]+$/.test(token)) {
    const digits = token.slice(2);
    if (digits.length > 16) return null;
    const value = parseInt(digits, 16);
    return Number.isSafeInteger(value) ? value : null;
  }
  if (/^[0-9]+$/.test(token)) {
    const value = parseInt(token, 10);
    return Number.isSafeInteger(value) ? value : null;
  }
  return null;
}

/** Formats a non-negative integer in the same radix, prefix, width, and case as `template`. */
function formatMagnitudeLike(value: number, template: string): string {
  const abs = Math.abs(value);
  if (template.startsWith("0x") || template.startsWith("0X")) {
    const prefix = template.slice(0, 2);
    const oldDigits = template.slice(2);
    const raw = abs.toString(16);
    const cased = isUpperHex(oldDigits) ? raw.toUpperCase() : raw;
    return prefix + cased.padStart(oldDigits.length, "0");
  }
  return String(abs);
}

/** Formats a signed displacement in the same style as `template` (`+0x05`, `-20`, etc.). */
function formatSignedDispLike(value: number, template: string): string {
  const sign = value < 0 ? "-" : "+";
  const body = template.startsWith("+") || template.startsWith("-") ? template.slice(1) : template;
  return sign + formatMagnitudeLike(Math.abs(value), body);
}

/** Formats a hex target offset in the same style as `template` (`000a`, `0x14`, `1004`). */
function formatHexTargetLike(value: number, template: string): string {
  const sign = value < 0 ? "-" : "";
  const abs = Math.abs(value);
  if (template.startsWith("0x") || template.startsWith("0X")) {
    const prefix = template.slice(0, 2);
    const oldDigits = template.slice(2);
    const raw = abs.toString(16);
    const cased = isUpperHex(oldDigits) ? raw.toUpperCase() : raw;
    return sign + prefix + cased.padStart(oldDigits.length, "0");
  }
  const raw = abs.toString(16);
  const cased = isUpperHex(template) ? raw.toUpperCase() : raw;
  let padded = cased.padStart(template.length, "0");
  // Unprefixed hex offsets in `lint-offsets` must begin with a decimal digit `0-9` so they
  // cannot be read as labels.
  if (sign === "" && /^[a-fA-F]/.test(padded)) {
    padded = "0" + padded;
  }
  return sign + padded;
}

type TextEdit = { start: number; end: number; text: string };
type TokenSpan = { start: number; end: number; text: string };

function isSpace(ch: string): boolean {
  return ch === " " || ch === "\t";
}

function isTokenStop(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "," || ch === "(" || ch === ")" || ch === ":" || ch === ";";
}

/** Reads the next token starting at or after `from`, stopping before delimiter punctuation. */
function nextTokenSpan(text: string, from: number): TokenSpan | null {
  let i = from;
  while (i < text.length && isSpace(text.charAt(i))) {
    i += 1;
  }
  if (i >= text.length) return null;
  const start = i;
  while (i < text.length && !isTokenStop(text.charAt(i))) {
    i += 1;
  }
  if (i === start) return null;
  return { start, end: i, text: text.slice(start, i) };
}

/** Finds the target operand token after `wantCommas` commas, or after `wantCommas` words as fallback. */
function operandAfterCommas(text: string, from: number, wantCommas: number): TokenSpan | null {
  let idx = from;
  let commas = 0;
  while (commas < wantCommas) {
    const found = text.indexOf(",", idx);
    if (found < 0) {
      let cur = from;
      for (let skip = 0; skip < wantCommas; skip++) {
        const skipped = nextTokenSpan(text, cur);
        if (skipped === null) return null;
        cur = skipped.end;
      }
      return nextTokenSpan(text, cur);
    }
    idx = found + 1;
    commas += 1;
  }
  return nextTokenSpan(text, idx);
}

/** Returns a replacement edit when `span.text` names `oldDisp` or `oldTarget`, else null. */
function restateTargetToken(
  span: TokenSpan,
  oldDisp: number,
  newDisp: number,
  oldTarget: number,
  newTarget: number,
): TextEdit | null {
  const disp = parseSignedDisp(span.text);
  if (disp !== null) {
    if (disp === oldDisp) {
      return { start: span.start, end: span.end, text: formatSignedDispLike(newDisp, span.text) };
    }
    return null;
  }
  const target = parseHexTarget(span.text);
  if (target !== null && target === oldTarget && newTarget !== oldTarget) {
    return { start: span.start, end: span.end, text: formatHexTargetLike(newTarget, span.text) };
  }
  return null;
}

/** Finds an AT&T `%rip`-relative operand (`0x06(%rip)` or bare `(%rip)`) in linear time. */
function findAttRipEdit(primary: string, oldDisp: number, newDisp: number): TextEdit | null {
  const lower = primary.toLowerCase();
  const pct = lower.indexOf("%rip");
  if (pct < 0) return null;
  let open = pct - 1;
  while (open >= 0 && isSpace(primary.charAt(open))) open -= 1;
  if (open < 0 || primary.charAt(open) !== "(") return null;
  let close = pct + 4;
  while (close < primary.length && isSpace(primary.charAt(close))) close += 1;
  if (close >= primary.length || primary.charAt(close) !== ")") return null;
  const suffix = primary.slice(open, close + 1);

  let numEnd = open;
  let numStart = numEnd;
  while (numStart > 0 && /[0-9a-fA-FxX]/.test(primary.charAt(numStart - 1))) {
    numStart -= 1;
  }
  if (numStart < numEnd) {
    let signStart = numStart;
    if (signStart > 0 && (primary.charAt(signStart - 1) === "+" || primary.charAt(signStart - 1) === "-")) {
      signStart -= 1;
    }
    const sign = signStart < numStart ? primary.charAt(signStart) : "";
    const numTok = primary.slice(numStart, numEnd);
    const mag = parseUnsignedMagnitude(numTok);
    if (mag !== null && (signStart === 0 || isTokenStop(primary.charAt(signStart - 1)))) {
      const val = sign === "-" ? -mag : mag;
      if (val === oldDisp) {
        const newSign = newDisp < 0 ? "-" : (sign === "+" ? "+" : "");
        const newNum = formatMagnitudeLike(Math.abs(newDisp), numTok);
        return { start: signStart, end: close + 1, text: newSign + newNum + suffix };
      }
    }
    return null;
  }
  if (oldDisp === 0 && newDisp !== 0 && (open === 0 || isTokenStop(primary.charAt(open - 1)))) {
    const newDispText = (newDisp < 0 ? "-" : "") + "0x" + Math.abs(newDisp).toString(16).padStart(2, "0");
    return { start: open, end: close + 1, text: newDispText + suffix };
  }
  return null;
}

/** Finds the target token inside an explicit `(-> <target>)` note in linear time. */
function findArrowTargetSpan(primary: string): TokenSpan | null {
  let searchFrom = 0;
  while (searchFrom < primary.length) {
    const arrowPos = primary.indexOf("->", searchFrom);
    if (arrowPos < 0) return null;
    let open = arrowPos - 1;
    while (open >= 0 && isSpace(primary.charAt(open))) open -= 1;
    if (open >= 0 && primary.charAt(open) === "(") {
      let tokStart = arrowPos + 2;
      while (tokStart < primary.length && isSpace(primary.charAt(tokStart))) tokStart += 1;
      let tokEnd = tokStart;
      while (tokEnd < primary.length && !isSpace(primary.charAt(tokEnd)) && primary.charAt(tokEnd) !== ")") {
        tokEnd += 1;
      }
      if (tokEnd > tokStart) {
        let close = tokEnd;
        while (close < primary.length && isSpace(primary.charAt(close))) close += 1;
        if (close < primary.length && primary.charAt(close) === ")") {
          return { start: tokStart, end: tokEnd, text: primary.slice(tokStart, tokEnd) };
        }
      }
    }
    searchFrom = arrowPos + 2;
  }
  return null;
}

/**
 * Restates the displacement or target offset in an author's comment for one relocated
 * field, keeping the author's own label prefix, prose, sub-comment, spacing, and number
 * notation intact. Comments that name a label or carry only prose stay unchanged.
 */
export function restateDisplacementComment(
  rawAnnotation: string,
  field: RelocatedField,
  origin: number,
  windowOffset: number,
  arch: ArchDescriptor = DEFAULT_ARCH,
): string {
  if (rawAnnotation.length === 0) {
    return rawAnnotation;
  }

  let prefix = "";
  let body = rawAnnotation;
  const colon = rawAnnotation.indexOf(":");
  if (colon > 0) {
    const head = rawAnnotation.slice(0, colon).trim();
    if (head === "code" || head === "data" || isLabelName(head)) {
      let bodyStart = colon + 1;
      while (bodyStart < rawAnnotation.length && isSpace(rawAnnotation.charAt(bodyStart))) {
        bodyStart += 1;
      }
      prefix = rawAnnotation.slice(0, bodyStart);
      body = rawAnnotation.slice(bodyStart);
    }
  }
  if (body.length === 0) {
    return rawAnnotation;
  }

  const semi = body.indexOf(";");
  const slash = body.indexOf("//");
  let cut = body.length;
  if (semi >= 0 && semi < cut) cut = semi;
  if (slash >= 0 && slash < cut) cut = slash;
  const primary = body.slice(0, cut);
  const tail = body.slice(cut);

  const oldDisp = field.old_disp;
  const newDisp = field.new_disp;
  const oldTarget = origin + windowOffset + field.target;
  const newTarget = origin + windowOffset + field.target_after;
  const edits: TextEdit[] = [];

  if (field.kind === "rip-relative") {
    const ripBracket = /(\[\s*rip)(\s*)([+-])(\s*)(0[xX][0-9a-fA-F]+|[0-9]+)(?=\s*\])/i.exec(primary);
    if (ripBracket !== null) {
      const sign = ripBracket[3] as string;
      const numTok = ripBracket[5] as string;
      const mag = parseUnsignedMagnitude(numTok);
      if (mag !== null) {
        const val = sign === "-" ? -mag : mag;
        if (val === oldDisp) {
          const newSign = newDisp < 0 ? "-" : "+";
          const newNum = formatMagnitudeLike(Math.abs(newDisp), numTok);
          const replaced = (ripBracket[1] as string) + (ripBracket[2] as string) + newSign + (ripBracket[4] as string) + newNum;
          edits.push({ start: ripBracket.index, end: ripBracket.index + ripBracket[0].length, text: replaced });
        }
      }
    } else {
      const ripBare = /(\[\s*rip)(\s*\])/i.exec(primary);
      if (ripBare !== null) {
        if (oldDisp === 0 && newDisp !== 0) {
          const signedHex = (newDisp < 0 ? "-" : "+") + "0x" + Math.abs(newDisp).toString(16).padStart(2, "0");
          const replaced = (ripBare[1] as string) + signedHex + (ripBare[2] as string);
          edits.push({ start: ripBare.index, end: ripBare.index + ripBare[0].length, text: replaced });
        }
      } else {
        const attEdit = findAttRipEdit(primary, oldDisp, newDisp);
        if (attEdit !== null) {
          edits.push(attEdit);
        }
      }
    }
  } else if (field.kind === "pc-relative") {
    const pcBracket = /(\[\s*pc\s*,\s*#?)([+-]?)(0[xX][0-9a-fA-F]+|[0-9]+)(?=\s*\])/i.exec(primary);
    if (pcBracket !== null) {
      const sign = pcBracket[2] as string;
      const numTok = pcBracket[3] as string;
      const mag = parseUnsignedMagnitude(numTok);
      if (mag !== null) {
        const val = sign === "-" ? -mag : mag;
        if (val === oldDisp) {
          const newSign = newDisp < 0 ? "-" : (sign === "+" ? "+" : "");
          const newNum = formatMagnitudeLike(Math.abs(newDisp), numTok);
          const replaced = (pcBracket[1] as string) + newSign + newNum;
          edits.push({ start: pcBracket.index, end: pcBracket.index + pcBracket[0].length, text: replaced });
        }
      }
    } else {
      const pcBare = /(\[\s*pc)(\s*\])/i.exec(primary);
      if (pcBare !== null) {
        if (oldDisp === 0 && newDisp !== 0) {
          const dispHex = (newDisp < 0 ? "-" : "") + "0x" + Math.abs(newDisp).toString(16).padStart(2, "0");
          const replaced = (pcBare[1] as string) + ", #" + dispHex + (pcBare[2] as string);
          edits.push({ start: pcBare.index, end: pcBare.index + pcBare[0].length, text: replaced });
        }
      } else {
        const first = nextTokenSpan(primary, 0);
        if (first !== null) {
          const m = first.text.toLowerCase();
          if (m === "adr" || m === "ldr" || m === "ldrsw" || m === "prfm") {
            const op = operandAfterCommas(primary, first.end, 1);
            if (op !== null) {
              const rawOp = op.text.startsWith("#")
                ? { start: op.start + 1, end: op.end, text: op.text.slice(1) }
                : op;
              const edit = restateTargetToken(rawOp, oldDisp, newDisp, oldTarget, newTarget);
              if (edit !== null) {
                edits.push(edit);
              }
            }
          }
        }
      }
    }
  } else {
    const first = nextTokenSpan(primary, 0);
    if (first !== null && archBranchCommentKind(arch, first.text) !== "") {
      const m = first.text.toLowerCase();
      let targetSpan: TokenSpan | null = null;
      if (arch.id === "linux-aarch64" && (m === "cbz" || m === "cbnz" || m === "tbz" || m === "tbnz")) {
        targetSpan = operandAfterCommas(primary, first.end, m === "tbz" || m === "tbnz" ? 2 : 1);
      } else {
        const second = nextTokenSpan(primary, first.end);
        if (arch.id === "linux-x86_64" && second !== null && isX64BranchQualifier(second.text)) {
          targetSpan = nextTokenSpan(primary, second.end);
        } else {
          targetSpan = second;
        }
      }
      if (targetSpan !== null) {
        const edit = restateTargetToken(targetSpan, oldDisp, newDisp, oldTarget, newTarget);
        if (edit !== null) {
          edits.push(edit);
        }
      }
    }
  }

  const arrowSpan = findArrowTargetSpan(primary);
  if (arrowSpan !== null) {
    const edit = restateTargetToken(arrowSpan, oldDisp, newDisp, oldTarget, newTarget);
    if (edit !== null) {
      edits.push(edit);
    }
  }

  if (edits.length === 0) {
    return rawAnnotation;
  }

  edits.sort((a, b) => b.start - a.start);
  let updated = primary;
  let lastStart = primary.length + 1;
  for (let i = 0; i < edits.length; i++) {
    const edit = edits[i] as TextEdit;
    if (edit.end <= lastStart) {
      updated = updated.slice(0, edit.start) + edit.text + updated.slice(edit.end);
      lastStart = edit.start;
    }
  }
  return prefix + updated + tail;
}

/**
 * Formats every relocated instruction of a `--file` proposal in canonical hex source-line
 * form: updated ruler, full instruction bytes after relocation, and the author's own
 * comment with the displacement or target offset restated.
 */
export function formatRelocatedSourceLines(
  map: ByteSourceMap,
  windowOffset: number,
  proposal: OffsetProposal,
  arch: ArchDescriptor = DEFAULT_ARCH,
): string[] {
  if (proposal.relocated.length === 0) {
    return [];
  }
  const origin = rulerOrigin(map);
  const byOffset = new Map<number, ProposedInstruction>();
  for (let i = 0; i < proposal.instructions.length; i++) {
    const insn = proposal.instructions[i] as ProposedInstruction;
    byOffset.set(insn.offset, insn);
  }

  const grouped: { insnOffset: number; insnOffsetAfter: number; fields: RelocatedField[] }[] = [];
  const groupIndex = new Map<number, number>();
  for (let i = 0; i < proposal.relocated.length; i++) {
    const field = proposal.relocated[i] as RelocatedField;
    const existing = groupIndex.get(field.insn_offset);
    if (existing !== undefined) {
      (grouped[existing] as { fields: RelocatedField[] }).fields.push(field);
    } else {
      groupIndex.set(field.insn_offset, grouped.length);
      grouped.push({
        insnOffset: field.insn_offset,
        insnOffsetAfter: field.insn_offset_after,
        fields: [field],
      });
    }
  }

  const rows: { prefix: string; comment: string }[] = [];
  let widest = 0;
  for (let i = 0; i < grouped.length; i++) {
    const entry = grouped[i] as { insnOffset: number; insnOffsetAfter: number; fields: RelocatedField[] };
    const proposedInsn = byOffset.get(entry.insnOffsetAfter);
    if (proposedInsn === undefined) {
      continue;
    }
    const absBefore = windowOffset + entry.insnOffset;
    const absAfter = windowOffset + entry.insnOffsetAfter;
    const sourceLine = lineAtOffset(map, absBefore);
    const wordOrder = sourceLine !== null ? wordOrderOfLine(map, sourceLine.line) : map.wordOrder;
    let byteField = proposedInsn.bytes_hex;
    if (wordOrder !== "bytes") {
      const parsedBytes = parseHexInput(proposedInsn.bytes_hex);
      if (parsedBytes.ok) {
        byteField = formatWordField(parsedBytes.bytes, wordOrder);
      }
    }

    let comment = "";
    if (sourceLine !== null && sourceLine.startByte === absBefore) {
      const rawAnn = splitComment(sourceLine.rawText).comment;
      if (rawAnn.length > 0) {
        let restated = rawAnn;
        for (let f = 0; f < entry.fields.length; f++) {
          restated = restateDisplacementComment(
            restated,
            entry.fields[f] as RelocatedField,
            origin,
            windowOffset,
            arch,
          );
        }
        comment = restated;
      }
    }

    const prefix = formatRuler(origin + absAfter) + ": " + byteField;
    if (comment.length > 0 && prefix.length <= MAX_SOURCE_COMMENT_COLUMN && prefix.length > widest) {
      widest = prefix.length;
    }
    rows.push({ prefix, comment });
  }

  const rawColumn = widest + 1;
  const column = rawColumn > MAX_SOURCE_COMMENT_COLUMN ? MAX_SOURCE_COMMENT_COLUMN : rawColumn;
  const out: string[] = [];
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i] as { prefix: string; comment: string };
    if (row.comment.length === 0) {
      out.push(row.prefix);
    } else {
      const pad = column > row.prefix.length ? column - row.prefix.length : 1;
      out.push(row.prefix + " ".repeat(pad) + "; " + row.comment);
    }
  }
  return out;
}
