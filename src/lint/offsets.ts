/**
 * Ruler and branch-target checks over a hex source, from its line framing alone.
 *
 * Two things in a hex source restate what the bytes already say: the byte-offset ruler
 * at the start of a line, and a comment that names where a branch goes. Both drift from
 * the bytes as an author inserts, deletes, or rewrites an instruction, and neither drift
 * shows up in a decode: the bytes are still a valid program, just not the one the source
 * describes.
 *
 * This module compares the two statements with the bytes, without decoding anything.
 * The ruler must equal the line's cumulative byte offset. A direct branch or call whose
 * first bytes are `eb`, `e9`, `e8`, `70..7f`, or `0f 80..8f` carries its displacement in
 * its own bytes: the displacement is read from the line and the target is
 * `nextOffset + disp`. When the comment also names a target — a hex offset in the
 * ruler's notation, a signed displacement such as `-0x09`, or a `; name:` label — the
 * bytes must reach exactly that target. A written `(-> 0014)` is a second statement of
 * the same target and is compared the same way.
 *
 * Offsets in a report are in the ruler's notation: the caller's base when one is given,
 * and otherwise the offset of the first ruler the source writes.
 *
 * The check is read-only. It changes no byte, and it reports the same problem the same
 * way whether it runs over a leaf or over a whole program. Lines marked `; data:` are
 * not read for branches, because a byte that starts `0f 84` in a constant table is data.
 */
import type { ByteSourceMap, SourceLine } from "../verify/source-map.ts";

/** One line whose ruler or branch comment disagrees with the bytes. */
export type OffsetProblem = {
  /** `ruler-mismatch`, `branch-target-mismatch`, `label-unknown`, or `label-duplicate`. */
  code: string;
  message: string;
  /** 1-based source line. */
  line: number;
  /** Byte offset of the line's first byte, in the ruler's notation. */
  offset: number;
  /** The ruler as written; null when the line writes none. */
  ruler: string | null;
  /** The byte offset the line should start at, in the ruler's notation. */
  expectedOffset: number;
  /** The target as written in the comment, or the label; null when there is none. */
  intendedLabel: string | null;
  /** The offset the written ruler or target resolves to; null when it resolves to none. */
  intendedOffset: number | null;
  /** The target the line's bytes reach; null when the line is not a direct transfer. */
  actualTarget: number | null;
  /** The author comment, without its label or span marker. */
  authorComment: string;
};

/** What the check read and compared. */
export type OffsetCheck = {
  file: string;
  /** Every problem, in source order. */
  problems: OffsetProblem[];
  /** Offset of the source's first byte, in the ruler's notation. */
  base: number;
  /** Whether `base` came from the caller rather than from the first ruler. */
  base_pinned: boolean;
  /** Lines read. */
  lines: number;
  /** Lines that carry a ruler. */
  rulers: number;
  /** Lines in a code span. */
  code_lines: number;
  /** Lines in a data span. */
  data_lines: number;
  /** Labels the source defines. */
  labels: number;
  /** Code lines whose bytes start a direct branch or call. */
  branches: number;
  /** Branch lines whose comment names a target the bytes were compared with. */
  targets_checked: number;
};

type Displacement =
  | { kind: "branch"; disp: number; length: number }
  | { kind: "truncated" }
  | { kind: "none" };

/** A written target: a displacement, a hex offset, or a label. */
type Target =
  | { kind: "disp"; disp: number }
  | { kind: "offset"; offset: number }
  | { kind: "label"; label: string };

/** The ruler's notation: at least four hex digits, growing as the offset does. */
function at(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

function signed(value: number): string {
  return (value < 0 ? "-" : "+") + "0x" + Math.abs(value).toString(16).padStart(2, "0");
}

/** `jmp`, `call`, `cond`, or the empty string when the comment's first word names no transfer. */
function commentKind(word: string): string {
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

/** The transfer the line's bytes start, on the same scale as `commentKind`. */
function byteKind(opcode: number, second: number | null): string {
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

/** The mnemonic family the line's first bytes belong to, for messages. */
function opcodeName(opcode: number, second: number | null): string {
  const kind = byteKind(opcode, second);
  return kind === "cond" ? "jcc" : kind;
}

/**
 * Reads the displacement of a direct branch that starts at `at`, with the length of the
 * branch itself. Bytes after that length are other bytes and do not move the next
 * offset, and a branch whose displacement continues past the end of its line is read
 * from the source where it continues. A branch cut off by the end of the source, and an
 * offset that does not start a direct branch, have no displacement.
 */
function readDisplacement(source: readonly number[], at: number, end: number): Displacement {
  if (end <= at) {
    return { kind: "none" };
  }
  const opcode = source[at] as number;
  const second = at + 1 < end ? (source[at + 1] as number) : null;
  let start = 1;
  let width = 1;
  const kind = byteKind(opcode, second);
  if (kind === "") {
    return { kind: "none" };
  }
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
  if (width === 1) {
    const raw = source[at + start] as number;
    return { kind: "branch", disp: raw < 0x80 ? raw : raw - 0x100, length };
  }
  const raw =
    ((source[at + start] as number) |
      ((source[at + start + 1] as number) << 8) |
      ((source[at + start + 2] as number) << 16) |
      ((source[at + start + 3] as number) << 24)) >>>
    0;
  return { kind: "branch", disp: raw < 0x80000000 ? raw : raw - 0x100000000, length };
}

/** A label name: a letter, `.` or `_` first, then the same plus digits. */
function isLabelName(text: string): boolean {
  return /^[A-Za-z_.][A-Za-z0-9_.]*$/.test(text);
}

function tokensOf(text: string): string[] {
  const out: string[] = [];
  for (const token of text.split(/\s+/)) {
    if (token.length > 0) {
      out.push(token);
    }
  }
  return out;
}

function chop(text: string): string {
  let token = text;
  while (token.length > 0) {
    const last = token.charAt(token.length - 1);
    if (last !== "," && last !== ":" && last !== ";" && last !== ")" && last !== "(") {
      break;
    }
    token = token.slice(0, token.length - 1);
  }
  return token;
}

/** A hex offset in the ruler's notation, or -1 when the token is not one. */
function hexOffset(token: string): number {
  if (/^0x[0-9a-fA-F]+$/.test(token)) {
    return parseInt(token.slice(2), 16);
  }
  if (/^[0-9][0-9a-fA-F]*$/.test(token)) {
    return parseInt(token, 16);
  }
  return -1;
}

/**
 * What one written token names, or null when it names no target. A signed number is a
 * displacement, an unsigned number is a hex offset, and a name is a label.
 */
function readTarget(token: string): Target | null {
  if (/^[+-]0x[0-9a-fA-F]+$/.test(token) || /^[+-][0-9]+$/.test(token)) {
    const body = token.slice(1);
    const value = body.startsWith("0x") ? parseInt(body.slice(2), 16) : parseInt(body, 10);
    if (Number.isSafeInteger(value) === false) {
      return null;
    }
    return { kind: "disp", disp: token.startsWith("-") ? -value : value };
  }
  const offset = hexOffset(token);
  if (offset >= 0) {
    return { kind: "offset", offset };
  }
  if (isLabelName(token)) {
    return { kind: "label", label: token };
  }
  return null;
}

/**
 * Every target the comment names after its mnemonic: the first word there, and a
 * written `(-> 0014)`. Anything else in the comment is the author's own text.
 */
function targetsOf(comment: string): { written: string; target: Target }[] {
  const out: { written: string; target: Target }[] = [];
  const words = tokensOf(comment);
  if (words.length > 1) {
    const written = chop(words[1] as string);
    const target = readTarget(written);
    if (target !== null) {
      out.push({ written, target });
    }
  }
  const open = comment.indexOf("(");
  const close = open < 0 ? -1 : comment.indexOf(")", open);
  if (open >= 0 && close > open) {
    let written = comment.slice(open + 1, close).trim();
    if (written.startsWith("->")) {
      written = written.slice(2).trim();
    }
    const target = readTarget(written);
    if (target !== null && written !== (words[1] ?? "")) {
      out.push({ written, target });
    }
  }
  return out;
}

/** The ruler text a line writes, or null when it writes none. */
function rulerTextOf(record: SourceLine): string | null {
  if (record.rulerOffset === null) {
    return null;
  }
  const raw = record.rawText;
  const colon = raw.indexOf(":");
  return colon < 0 ? null : raw.slice(0, colon).trim();
}

/** The offset a claim's written target resolves to, or null when it names no known offset. */
function targetOffset(claim: Claim, labels: Map<string, number>, origin: number): number | null {
  if (claim.target.kind === "disp") {
    return claim.next + claim.target.disp;
  }
  if (claim.target.kind === "offset") {
    return claim.target.offset;
  }
  const defined = labels.get(claim.target.label);
  return defined === undefined ? null : origin + defined;
}

function problemOf(
  code: string,
  message: string,
  record: SourceLine,
  origin: number,
  intendedLabel: string | null,
  intendedOffset: number | null,
  actualTarget: number | null,
): OffsetProblem {
  return {
    code,
    message,
    line: record.line,
    offset: origin + record.startByte,
    ruler: rulerTextOf(record),
    expectedOffset: origin + record.startByte,
    intendedLabel,
    intendedOffset,
    actualTarget,
    authorComment: record.comment,
  };
}

type Claim = {
  line: SourceLine;
  /** The transfer the comment names. */
  kind: string;
  /** The mnemonic family the bytes start, such as `jcc` or `call`. */
  opcode: string;
  /** The comment's first word, as written. */
  mnemonic: string;
  /** The target token, as written. */
  written: string;
  target: Target;
  /** Offset just past the branch, in the ruler's notation. */
  next: number;
  /** The offset the bytes reach, in the ruler's notation. */
  actual: number;
  /** The displacement the bytes hold. */
  disp: number;
};

/**
 * The offset of the source's first byte, in the ruler's notation. A caller's base wins;
 * otherwise the first ruler the source writes names the offset of its own line's first
 * byte, so the bytes before it are measured back from there. A source with no ruler is
 * measured from zero.
 */
function resolveOrigin(map: ByteSourceMap, base: number | null): number {
  if (base !== null) {
    return base;
  }
  for (const record of map.lines) {
    if (record.rulerOffset !== null) {
      return record.rulerOffset - record.startByte;
    }
  }
  return 0;
}

/**
 * Checks a mapped source. A line's ruler must equal its own start byte; the origin is
 * the caller's base when one is given, and otherwise the first ruler the source writes.
 * A label defined at two offsets, a branch to a label the source never defines, and a
 * branch whose bytes reach another target than its comment names are problems.
 */
export function checkOffsets(map: ByteSourceMap, base: number | null = null): OffsetCheck {
  const problems: OffsetProblem[] = [];
  const origin = resolveOrigin(map, base);
  let rulers = 0;
  let codeLines = 0;
  let dataLines = 0;
  let branches = 0;
  let targetsChecked = 0;

  const labels = new Map<string, number>();
  const claims: Claim[] = [];

  for (const record of map.lines) {

    if (record.rulerOffset !== null) {
      rulers += 1;
      if (record.rulerOffset !== origin + record.startByte) {
        const written = rulerTextOf(record) ?? "";
        problems.push(
          problemOf(
            "ruler-mismatch",
            "line " + String(record.line) + ": the ruler says " + written + ", but the line starts at " +
              at(origin + record.startByte),
            record,
            origin,
            null,
            record.rulerOffset,
            null,
          ),
        );
      }
    }

    if (record.label !== null) {
      const seen = labels.get(record.label);
      if (seen !== undefined) {
        problems.push(
          problemOf(
            "label-duplicate",
            "line " + String(record.line) + ": the label " + record.label + " is defined at " +
              at(origin + seen) + " and again at " + at(origin + record.startByte),
            record,
            origin,
            record.label,
            origin + record.startByte,
            null,
          ),
        );
      } else {
        labels.set(record.label, record.startByte);
      }
    }

    if (record.spanKind === "data") {
      dataLines += 1;
      continue;
    }
    codeLines += 1;

    if (record.endByte <= record.startByte) {
      continue;
    }
    const first = map.bytes[record.startByte] as number;
    const second = record.startByte + 1 < map.bytes.length ? (map.bytes[record.startByte + 1] as number) : null;
    if (byteKind(first, second) === "") {
      continue;
    }
    branches += 1;
    const read = readDisplacement(map.bytes, record.startByte, map.bytes.length);
    if (read.kind !== "branch") {
      continue;
    }

    const words = tokensOf(record.comment);
    if (words.length < 2 || commentKind(words[0] as string) === "") {
      continue;
    }
    const next = origin + record.startByte + read.length;
    const actual = next + read.disp;
    for (const { written, target } of targetsOf(record.comment)) {
      targetsChecked += 1;
      claims.push({
        line: record,
        kind: commentKind(words[0] as string),
        opcode: opcodeName(first, second),
        mnemonic: words[0] as string,
        written,
        target,
        next,
        actual,
        disp: read.disp,
      });
    }
  }

  for (const claim of claims) {
    const record = claim.line;
    const intended = targetOffset(claim, labels, origin);

    if (claim.kind !== byteKindOf(claim.opcode)) {
      problems.push(
        problemOf(
          "branch-target-mismatch",
          "line " + String(record.line) + ": the comment names " + claim.mnemonic + " " + claim.written +
            ", but the bytes at " + at(origin + record.startByte) + " start a " + claim.opcode,
          record,
          origin,
          claim.target.kind === "label" ? claim.target.label : claim.written,
          intended,
          claim.actual,
        ),
      );
      continue;
    }

    if (claim.target.kind === "label") {
      if (intended === null) {
        problems.push(
          problemOf(
            "label-unknown",
            "line " + String(record.line) + ": " + claim.mnemonic + " names " + claim.target.label +
              ", and the source defines no label " + claim.target.label,
            record,
            origin,
            claim.target.label,
            null,
            claim.actual,
          ),
        );
        continue;
      }
      if (intended !== claim.actual) {
        problems.push(
          problemOf(
            "branch-target-mismatch",
            "line " + String(record.line) + ": " + claim.mnemonic + " " + claim.target.label + " names " +
              at(intended) + ", but the " + claim.opcode + " at " + at(origin + record.startByte) +
              " targets " + at(claim.actual),
            record,
            origin,
            claim.target.label,
            intended,
            claim.actual,
          ),
        );
      }
      continue;
    }

    if (claim.target.kind === "disp") {
      if (intended !== claim.actual) {
        problems.push(
          problemOf(
            "branch-target-mismatch",
            "line " + String(record.line) + ": " + claim.mnemonic + " " + claim.written +
              " names displacement " + signed(claim.target.disp) + ", but the bytes hold " + signed(claim.disp) +
              " and reach " + at(claim.actual),
            record,
            origin,
            claim.written,
            intended,
            claim.actual,
          ),
        );
      }
      continue;
    }

    if (intended !== claim.actual) {
      problems.push(
        problemOf(
          "branch-target-mismatch",
          "line " + String(record.line) + ": " + claim.mnemonic + " " + claim.written + " names " +
            at(claim.target.offset) + ", but the " + claim.opcode + " at " + at(origin + record.startByte) +
            " targets " + at(claim.actual),
          record,
          origin,
          claim.written,
          intended,
          claim.actual,
        ),
      );
    }
  }

  problems.sort((left, right) => left.line - right.line);

  return {
    file: map.file,
    problems,
    base: origin,
    base_pinned: base !== null,
    lines: map.lines.length,
    rulers,
    code_lines: codeLines,
    data_lines: dataLines,
    labels: labels.size,
    branches,
    targets_checked: targetsChecked,
  };
}

/** The transfer class of an opcode family name, for comparing with a comment. */
function byteKindOf(opcode: string): string {
  if (opcode === "jmp" || opcode === "call") {
    return opcode;
  }
  return opcode === "jcc" ? "cond" : "";
}
