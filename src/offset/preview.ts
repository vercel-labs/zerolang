/**
 * Length-change previews: the displacement bytes a replacement of a different length
 * would need, before the replacement exists.
 *
 * `zero offset propose` takes the bytes an author will supply and reports one answer. A
 * reader that knows only how many bytes longer or shorter a span becomes, such as an
 * editor showing a preview, needs the same field table before any replacement exists. The
 * fields depend on the change's length and not on its contents: every instruction after the span moves by `delta`, and its target moves by
 * `delta` as well when the target is after the span too, so its displacement keeps the
 * value it had. Only a transfer whose two ends move differently changes, and the bytes it
 * needs follow from `delta`.
 *
 * This module reads and reports. It writes no byte, assembles nothing, builds no proposed
 * window, and never widens an encoding: a delta whose displacement no longer fits the
 * field it has is refused with the same code the command uses.
 */
import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { crossCheckForArch, decodeForArch } from "../arch/dispatch.ts";
import type { Disagreement } from "../verify/cross-check.ts";
import { relocateFields, type OffsetProposalFailure, type RelocatedField } from "./propose.ts";

/**
 * The length changes a preview covers by default: a replacement one, two, or four bytes
 * longer or shorter than the span. Four is `jcc rel8` widened by the author into
 * `jcc rel32`, which is the largest change a single instruction commonly makes.
 */
export const PREVIEW_DELTAS: readonly number[] = [-4, -2, -1, 1, 2, 4];

/** Default length-change deltas for fixed 4-byte AArch64 instructions. */
export const PREVIEW_DELTAS_ARM64: readonly number[] = [-8, -4, 4, 8];

export function previewDeltasForArch(arch: ArchDescriptor): readonly number[] {
  if (arch.id === "linux-aarch64") {
    return PREVIEW_DELTAS_ARM64;
  }
  return PREVIEW_DELTAS;
}

/** The displacements one delta breaks, in instruction order. */
export type DeltaPreview =
  | { delta: number; ok: true; relocated: RelocatedField[] }
  | { delta: number; ok: false; code: string; message: string; offset: number | null };

export type PreviewInput = {
  /** The bytes the edit targets: one range's used bytes, or one hex file's code span. */
  bytes: readonly number[];
  /** `--at`: the offset in `bytes` where the replacement starts. */
  at: number;
  /** The length of the bytes the replacement replaces. */
  old_length: number;
  /** Each length change to preview, in bytes. Zero is not a length change and is skipped. */
  deltas: readonly number[];
  /** Whether an offset past the end of the window moves with the edit. */
  outside_shifts: boolean;
};

export type PreviewSet =
  | { ok: true; at: number; old_length: number; previews: DeltaPreview[] }
  | OffsetProposalFailure;

/** One moved field in a reader's own offset notation: a document's or a range's. */
export type RelocatedReport = {
  /** Offset of the instruction the field belongs to, before the edit. */
  insn_offset: number;
  /** That instruction's offset after the edit. */
  insn_offset_after: number;
  kind: string;
  /** Where the displacement bytes sit after the edit. */
  offset: number;
  length: number;
  old_disp: number;
  new_disp: number;
  target: number;
  /** The target's offset in the proposed document, which moves when the target sits at or after the edit. */
  target_after: number;
  old_hex: string;
  new_hex: string;
};

/**
 * One field with every offset moved into a caller's notation by `base`. A window's
 * offsets are offsets into the window alone, so a reader that counts from a document or
 * a range start adds its own base to each of them.
 */
export function relocatedReport(base: number, field: RelocatedField): RelocatedReport {
  return {
    insn_offset: field.insn_offset + base,
    insn_offset_after: field.insn_offset_after + base,
    kind: field.kind,
    offset: field.offset + base,
    length: field.length,
    old_disp: field.old_disp,
    new_disp: field.new_disp,
    target: field.target + base,
    target_after: field.target_after + base,
    old_hex: field.old_hex,
    new_hex: field.new_hex,
  };
}

function failure(code: string, message: string, offset: number | null): OffsetProposalFailure {
  return { ok: false, code, message, offset };
}

/**
 * One preview per delta, or the first reason the window cannot be read.
 *
 * The window is decoded and cross-checked once, the way `proposeOffsets` reads it: a
 * window either decoder disagrees about has no field table to preview. Each delta then
 * asks `relocateFields` the same question the command asks, so a preview and the
 * proposal for the same length change name the same fields and the same bytes.
 */
export function previewLengthChanges(
  input: PreviewInput,
  arch: ArchDescriptor = DEFAULT_ARCH,
): PreviewSet {
  const bytes: number[] = [];
  for (const byte of input.bytes) {
    bytes.push(byte);
  }
  const at = input.at;
  if (Number.isInteger(at) === false || at < 0) {
    return failure("unaligned-offset", "--at must be a non-negative integer byte offset", null);
  }
  const oldLength = input.old_length;
  if (Number.isInteger(oldLength) === false || oldLength < 0) {
    return failure("unaligned-offset", "the replaced span must have a non-negative length", null);
  }
  const spanEnd = at + oldLength;
  if (at > bytes.length || spanEnd > bytes.length) {
    return failure(
      "offset-out-of-range",
      "offset " + String(spanEnd) + " runs past the " + String(bytes.length) + "-byte window",
      at,
    );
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

  const previews: DeltaPreview[] = [];
  for (const delta of input.deltas) {
    if (delta === 0) {
      continue;
    }
    if (oldLength + delta < 0) {
      previews.push({
        delta,
        ok: false,
        code: "negative-length",
        message: "a " + String(oldLength) + "-byte span cannot become " + String(oldLength + delta) + " bytes",
        offset: at,
      });
      continue;
    }
    const moved = relocateFields(bytes, decoded.insns, at, oldLength, delta, input.outside_shifts, arch);
    if (moved.ok === false) {
      previews.push({ delta, ok: false, code: moved.code, message: moved.message, offset: moved.offset });
      continue;
    }
    previews.push({ delta, ok: true, relocated: moved.relocated });
  }
  return { ok: true, at, old_length: oldLength, previews };
}
