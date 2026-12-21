/**
 * Length-change previews: the displacement bytes a change of a different length needs,
 * reported before any replacement exists.
 *
 * The previews are read the way `zero offset propose` reads its window, so the two must
 * name the same fields and the same bytes for the same length change. The tests check that
 * agreement, then each refusal the preview shares with the command, and the refusals that
 * only a preview can raise.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { AARCH64_ARCH } from "../src/arch/descriptor.ts";
import { PREVIEW_DELTAS, PREVIEW_DELTAS_ARM64, previewDeltasForArch, previewLengthChanges, relocatedReport, type DeltaPreview } from "../src/offset/preview.ts";
import { proposeOffsets, type RelocatedField } from "../src/offset/propose.ts";

/** A leaf that verifies: a countdown loop that counts newlines. */
const COUNTED = [
  "31 c0", "48 85 f6", "74 13", "31 d2", "80 3c 17 0a",
  "75 03", "48 ff c0", "48 ff c2", "48 39 f2", "72 ef", "c3",
].join(" ");

function bytesOf(hex: string): number[] {
  const out: number[] = [];
  for (const part of hex.trim().split(/\s+/)) {
    if (part !== "") {
      out.push(parseInt(part, 16));
    }
  }
  return out;
}

/** The preview for one span, with the delta set the callers use. */
function preview(hex: string, at: number, oldLength: number, deltas: readonly number[] = PREVIEW_DELTAS) {
  const result = previewLengthChanges({
    bytes: bytesOf(hex),
    at,
    old_length: oldLength,
    deltas,
    outside_shifts: true,
  });
  if (result.ok === false) {
    throw new Error(result.code + ": " + result.message);
  }
  return result;
}

/** The one preview for a delta, which the fixture always has. */
function one(hex: string, at: number, oldLength: number, delta: number): DeltaPreview {
  const entry = preview(hex, at, oldLength, [delta]).previews[0];
  assert.notEqual(entry, undefined);
  return entry as DeltaPreview;
}

test("a preview names the displacement bytes a longer span needs", () => {
  /* The `jne skip` at offset 13 grows by one. The `je done` before it reaches past the
   * span, so its target moves while it does not, and the `jb check` after it reaches back
   * before the span, so it moves while its target does not. */
  const entry = one(COUNTED, 13, 2, 1);
  assert.equal(entry.ok, true);
  assert.equal(entry.relocated.length, 2);
  const first = entry.relocated[0];
  const second = entry.relocated[1];
  assert.equal(first?.insn_offset, 5);
  assert.equal(first?.insn_offset_after, 5);
  assert.equal(first?.kind, "jcc");
  assert.equal(first?.offset, 6);
  assert.equal(first?.target, 26);
  // The `je done` target sits past the span, so the edit moves it with the code after it.
  assert.equal(first?.target_after, 27);
  assert.equal(first?.old_disp, 19);
  assert.equal(first?.new_disp, 20);
  assert.equal(first?.old_hex, "13");
  assert.equal(first?.new_hex, "14");

  assert.equal(second?.insn_offset, 24);
  assert.equal(second?.insn_offset_after, 25);
  assert.equal(second?.offset, 26);
  assert.equal(second?.target, 9);
  // That target sits before the span, so it does not move.
  assert.equal(second?.target_after, 9);
  assert.equal(second?.old_disp, -17);
  assert.equal(second?.new_disp, -18);
  assert.equal(second?.old_hex, "ef");
  assert.equal(second?.new_hex, "ee");
});

test("a preview and the proposal for the same length change name the same fields", () => {
  /* `48 ff c0 90` is one byte more than `75 03`, and it decodes in place. The proposal
   * reads the bytes the author supplies, the preview reads only the length, so the two
   * field tables have to agree byte for byte. */
  const proposed = proposeOffsets({
    bytes: bytesOf(COUNTED),
    at: 13,
    expected: bytesOf("75 03"),
    replacement: bytesOf("48 ff c0 90"),
    outside_shifts: true,
  });
  if (proposed.ok === false) {
    throw new Error(proposed.code + ": " + proposed.message);
  }
  assert.equal(proposed.proposal.delta, 2);
  const entry = one(COUNTED, 13, 2, 2);
  assert.equal(entry.ok, true);
  assert.deepEqual(entry.relocated, proposed.proposal.relocated);
});

test("a preview reports no field when every transfer moves with the span", () => {
  /* The `je done` at offset 5 is the only transfer whose ends fall on different sides of
   * a span at its own address, and it is the instruction the span replaces. */
  const entry = one(COUNTED, 5, 2, 1);
  assert.equal(entry.ok, true);
  assert.deepEqual(entry.relocated, []);
});

test("a transfer into the replaced span is refused, because the replacement decides it", () => {
  /* `jb check` at 24 reaches the `80 3c 17 0a` at 9, which is the span. */
  const entry = one(COUNTED, 9, 4, 1);
  assert.equal(entry.ok, false);
  assert.equal(entry.code, "target-inside-replaced-span");
  assert.equal(entry.offset, 24);
});

test("a span cannot shrink past zero bytes", () => {
  const entry = one(COUNTED, 13, 2, -4);
  assert.equal(entry.ok, false);
  assert.equal(entry.code, "negative-length");
  assert.equal(entry.offset, 13);
});

test("a displacement that no longer fits its encoding is refused, not widened", () => {
  /* 128 `nop` bytes, then `72 80`: a `jcc rel8` at 128 reaching offset 2. A span before
   * it that grows by one byte moves the branch but not its target, and -129 does not fit
   * in 8 bits. The preview refuses it with the code the command uses. */
  const filler: string[] = [];
  for (let i = 0; i < 128; i++) {
    filler.push("90");
  }
  const hex = filler.join(" ") + " 72 80 90 90";
  const entry = one(hex, 100, 2, 1);
  assert.equal(entry.ok, false);
  assert.equal(entry.code, "rel8-overflow");
  assert.equal(entry.offset, 128);
});

test("an offset inside an instruction is refused", () => {
  const entry = one(COUNTED, 3, 2, 1);
  assert.equal(entry.ok, false);
  assert.equal(entry.code, "unaligned-offset");
});

test("a span that runs past the window is refused", () => {
  const result = previewLengthChanges({
    bytes: bytesOf("31 c0 c3"),
    at: 2,
    old_length: 4,
    deltas: PREVIEW_DELTAS,
    outside_shifts: true,
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "offset-out-of-range");
});

test("the default set covers changes either way and skips zero", () => {
  const result = preview(COUNTED, 13, 2);
  const deltas: number[] = [];
  for (const entry of result.previews) {
    assert.notEqual(entry.delta, 0);
    deltas.push(entry.delta);
  }
  assert.deepEqual(deltas, [-4, -2, -1, 1, 2, 4]);
  assert.equal(result.at, 13);
  assert.equal(result.old_length, 2);
});

test("linux-aarch64 length-change previews use 4-byte deltas and match offset propose", () => {
  const countLeaf =
    "02 00 80 d2 e1 00 00 b4 03 14 40 38 7f 28 00 71 41 00 00 54 42 04 00 91 21 04 00 f1 61 ff ff 54 e0 03 02 aa c0 03 5f d6";
  const deltas = previewDeltasForArch(AARCH64_ARCH);
  assert.deepEqual(deltas, PREVIEW_DELTAS_ARM64);
  const res = previewLengthChanges(
    {
      bytes: bytesOf(countLeaf),
      at: 0x0c,
      old_length: 4,
      deltas,
      outside_shifts: false,
    },
    AARCH64_ARCH,
  );
  assert.equal(res.ok, true);
  const plus4 = res.previews.find((p) => p.delta === 4);
  assert.ok(plus4 !== undefined && plus4.ok);
  const prop = proposeOffsets(
    {
      bytes: bytesOf(countLeaf),
      at: 0x0c,
      expected: bytesOf("7f 28 00 71"),
      replacement: bytesOf("1f 20 03 d5 7f 28 00 71"),
      outside_shifts: false,
    },
    AARCH64_ARCH,
  );
  assert.equal(prop.ok, true);
  if (prop.ok && plus4.ok) {
    assert.deepEqual(plus4.relocated, prop.proposal.relocated);
  }
});

test("a report moves every offset by the caller's base", () => {
  const entry = one(COUNTED, 13, 2, 1);
  assert.equal(entry.ok, true);
  const field = entry.relocated[0] as RelocatedField;
  const report = relocatedReport(4096, field);
  assert.equal(report.insn_offset, field.insn_offset + 4096);
  assert.equal(report.insn_offset_after, field.insn_offset_after + 4096);
  assert.equal(report.offset, field.offset + 4096);
  assert.equal(report.target, field.target + 4096);
  assert.equal(report.target_after, field.target_after + 4096);
  assert.equal(report.length, field.length);
  assert.equal(report.old_hex, field.old_hex);
  assert.equal(report.new_hex, field.new_hex);
});
