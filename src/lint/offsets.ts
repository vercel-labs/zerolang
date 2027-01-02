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
import { archBranchCommentKind, archReadDirectBranch } from "../arch/branch-bytes.ts";
import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { withElfHeaderData, type ByteSourceMap, type SourceLine } from "../verify/source-map.ts";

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

/** A written target: a displacement, a hex offset, a label, or an unrepresentable numeric overflow. */
type Target =
  | { kind: "disp"; disp: number }
  | { kind: "offset"; offset: number }
  | { kind: "label"; label: string }
  | { kind: "overflow" };

/** The ruler's notation: at least four hex digits, growing as the offset does. */
function at(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

function signed(value: number): string {
  return (value < 0 ? "-" : "+") + "0x" + Math.abs(value).toString(16).padStart(2, "0");
}

/** A label name: a letter, `.`, `_`, or `$` first, then the same plus digits (GAS/LLVM MC/NASM). */
function isLabelName(text: string): boolean {
  return /^[A-Za-z_.$][A-Za-z0-9_.$]*$/.test(text);
}

/** Strips any trailing `; ...` or `// ...` sub-comment from an instruction annotation. */
function primaryCommentOf(comment: string): string {
  const semi = comment.indexOf(";");
  const slash = comment.indexOf("//");
  let cut = comment.length;
  if (semi >= 0 && semi < cut) cut = semi;
  if (slash >= 0 && slash < cut) cut = slash;
  return comment.slice(0, cut).trim();
}

/** x86-64 Intel/NASM branch distance qualifiers (`jmp short done`, `jz near 0010`). */
function isX64BranchQualifier(token: string): boolean {
  const lower = token.toLowerCase();
  return lower === "short" || lower === "near" || lower === "far" || lower === "rel8" || lower === "rel32";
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

type HexOffsetParse =
  | { kind: "ok"; value: number }
  | { kind: "overflow" }
  | { kind: "none" };

/** Parses a hex offset token, reporting `"overflow"` when it exceeds 16 hex digits or safe integer precision. */
function parseHexOffset(token: string): HexOffsetParse {
  let digits = "";
  if (/^0[xX][0-9a-fA-F]+$/.test(token)) {
    digits = token.slice(2);
  } else if (/^[0-9][0-9a-fA-F]*$/.test(token)) {
    digits = token;
  } else {
    return { kind: "none" };
  }
  if (digits.length === 0) {
    return { kind: "none" };
  }
  if (digits.length > 16) {
    return { kind: "overflow" };
  }
  const value = parseInt(digits, 16);
  return Number.isSafeInteger(value) ? { kind: "ok", value } : { kind: "overflow" };
}

/**
 * What one written token names, or null when it names no target. A signed number is a
 * displacement, an unsigned number is a hex offset, a name is a label, and a numeric
 * literal past safe integer precision is `"overflow"` (so callers fail closed).
 */
function readTarget(token: string): Target | null {
  if (/^[+-]0[xX][0-9a-fA-F]+$/.test(token) || /^[+-][0-9]+$/.test(token)) {
    const body = token.slice(1);
    const isHex = body.startsWith("0x") || body.startsWith("0X");
    if (isHex && body.length - 2 > 16) {
      return { kind: "overflow" };
    }
    const value = isHex ? parseInt(body.slice(2), 16) : parseInt(body, 10);
    if (Number.isSafeInteger(value) === false) {
      return { kind: "overflow" };
    }
    return { kind: "disp", disp: token.startsWith("-") ? -value : value };
  }
  const parsedOffset = parseHexOffset(token);
  if (parsedOffset.kind === "overflow") {
    return { kind: "overflow" };
  }
  if (parsedOffset.kind === "ok") {
    return { kind: "offset", offset: parsedOffset.value };
  }
  if (isLabelName(token)) {
    return { kind: "label", label: token };
  }
  return null;
}

/**
 * Every target the comment names after its mnemonic: the first target token there (skipping
 * x86-64 distance qualifiers such as `short`/`near`), and an explicit `(-> 0014)`.
 * Parenthesized notes without `->` (such as `jz done (empty)`) and text after a trailing `;`
 * or `//` sub-comment are author prose.
 */
function targetsOf(comment: string, arch: ArchDescriptor = DEFAULT_ARCH): { written: string; target: Target }[] {
  const out: { written: string; target: Target }[] = [];
  const primary = primaryCommentOf(comment);
  const words = tokensOf(primary);
  let primaryWritten = "";
  if (arch.id === "linux-aarch64" && words.length > 0) {
    const m = (words[0] as string).toLowerCase();
    if (m === "cbz" || m === "cbnz" || m === "tbz" || m === "tbnz") {
      const wantIdx = m === "tbz" || m === "tbnz" ? 2 : 1;
      const opStart = primary.indexOf(words[0] as string) + (words[0] as string).length;
      const opText = primary.slice(opStart).trim();
      const parts = opText.split(",");
      if (parts.length > wantIdx) {
        const subTokens = tokensOf((parts[wantIdx] as string).trim());
        if (subTokens.length > 0) {
          primaryWritten = chop(subTokens[0] as string);
        }
      } else if (words.length > wantIdx + 1) {
        primaryWritten = chop(words[wantIdx + 1] as string);
      }
    } else if (words.length > 1) {
      primaryWritten = chop(words[1] as string);
    }
  } else if (arch.id === "linux-x86_64" && words.length > 2 && isX64BranchQualifier(chop(words[1] as string))) {
    primaryWritten = chop(words[2] as string);
  } else if (words.length > 1) {
    primaryWritten = chop(words[1] as string);
  }
  if (primaryWritten !== "") {
    const target = readTarget(primaryWritten);
    if (target !== null) {
      out.push({ written: primaryWritten, target });
    }
  }
  const open = primary.indexOf("(");
  const close = open < 0 ? -1 : primary.indexOf(")", open);
  if (open >= 0 && close > open) {
    const inside = primary.slice(open + 1, close).trim();
    if (inside.startsWith("->")) {
      const written = inside.slice(2).trim();
      const target = readTarget(written);
      if (target !== null && written !== primaryWritten) {
        out.push({ written, target });
      }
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
  if (claim.target.kind === "overflow") {
    return null;
  }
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
  /** The transfer the bytes start, on the same scale as `kind`. */
  actualKind: string;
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
export function checkOffsets(
  rawMap: ByteSourceMap,
  base: number | null = null,
  arch: ArchDescriptor = DEFAULT_ARCH,
): OffsetCheck {
  const map = withElfHeaderData(rawMap);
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
    const read = archReadDirectBranch(arch, map.bytes, record.startByte, map.bytes.length);
    if (read.kind === "none") {
      continue;
    }
    branches += 1;
    if (read.kind !== "branch") {
      continue;
    }

    const words = tokensOf(primaryCommentOf(record.comment));
    const kind = words.length < 2 ? "" : archBranchCommentKind(arch, words[0] as string);
    if (kind === "") {
      continue;
    }
    const next = arch.id === "linux-aarch64"
      ? origin + record.startByte
      : origin + record.startByte + read.length;
    const actual = next + read.disp;
    for (const { written, target } of targetsOf(record.comment, arch)) {
      targetsChecked += 1;
      claims.push({
        line: record,
        kind,
        actualKind: read.branchKind,
        opcode: read.opcodeName,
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

    if (claim.kind !== claim.actualKind) {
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

    if (claim.target.kind === "overflow") {
      problems.push(
        problemOf(
          "branch-target-mismatch",
          "line " + String(record.line) + ": " + claim.mnemonic + " " + claim.written +
            " exceeds safe integer offset precision (the " + claim.opcode + " at " +
            at(origin + record.startByte) + " targets " + at(claim.actual) + ")",
          record,
          origin,
          claim.written,
          null,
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
