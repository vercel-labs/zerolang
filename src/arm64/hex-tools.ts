/**
 * Formatting, offset checking, and linting for Linux AArch64 (`linux-aarch64`) hex sources.
 *
 * Every tool here is read-only lab equipment (or canonical text formatting that proves byte
 * identity before writing): nothing assembles, synthesizes, relocates, or repairs instruction
 * bytes.
 *
 *   - `formatArm64Source`: dual-decoder gate (`decodeArm64Leaf` + `crossCheckArm64`), canonical
 *     rulers and comment column, byte-preservation gate, and idempotency gate.
 *   - `checkArm64Offsets`: byte-level ruler, 4-byte word alignment, label, and PC-relative
 *     direct branch (`b`, `bl`, `b.<cond>`, `cbz`, `cbnz`, `tbz`, `tbnz`) checks.
 *   - `lintArm64Source`: combines `checkArm64Offsets`, dual-decoder verification, comment-vs-bytes
 *     disagreement checks, `sp`/`xzr` encoding trap detection, and 16-byte loop-alignment advisories.
 */
import type { DecodedInsn } from "../arch/insn.ts";
import { codeSpans, type CodeSpan, type FormatReport, type FormatResult } from "../fmt/format.ts";
import type { LintFinding, LintOutcome, LintReport } from "../lint/lint.ts";
import type { OffsetCheck, OffsetProblem } from "../lint/offsets.ts";
import { toHex } from "../verify/bytes.ts";
import { crossCheckArm64 } from "../verify/cross-check-arm64.ts";
import { byteReversedWord, decodeArm64Leaf, wordOrderMessage } from "../verify/decode-arm64.ts";
import { commentIndex, splitComment, type WordOrder } from "../verify/parse-hex.ts";
import {
  ARM64_CONDITIONS,
  ARM64_REG32,
  ARM64_REG64,
  ARM64_REG_B,
  ARM64_REG_D,
  ARM64_REG_H,
  ARM64_REG_Q,
  ARM64_REG_S,
  ARM64_REG_V,
  arm64NormalizeReg,
} from "../verify/isa-arm64.ts";
import { parseHexWithMap, type ByteSourceMap, type SourceLine } from "../verify/source-map.ts";

/** Hard byte cap for AArch64 hex sources, matching the project image ceiling. */
export const MAX_ARM64_HEX_BYTES = 1_048_576;
/** Maximum aligned comment column so one packed line cannot pad thousands of short lines. */
export const MAX_ARM64_FMT_COMMENT_COLUMN = 120;
/** Maximum formatted output, in characters, measured before any padded line is built. */
export const MAX_ARM64_FMT_OUTPUT_CHARS = 8 * 1024 * 1024;

const ARM64_LOOP_ALIGN_BYTES = 16;

type Arm64SpanInsns = { span: CodeSpan; insns: DecodedInsn[] };

type Arm64SpanDecode =
  | { ok: true; spans: Arm64SpanInsns[] }
  | { ok: false; code: string; message: string; line: number | null };

function at(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

function signed(value: number): string {
  return (value < 0 ? "-" : "+") + "0x" + Math.abs(value).toString(16).padStart(2, "0");
}

function signExtend(value: number, width: number): number {
  const shift = 32 - width;
  return (value << shift) >> shift;
}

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

function rulerTextOf(record: SourceLine): string | null {
  if (record.rulerOffset === null) {
    return null;
  }
  const raw = record.rawText;
  const colon = raw.indexOf(":");
  return colon < 0 ? null : raw.slice(0, colon).trim();
}

function annotationOf(record: SourceLine): string {
  return splitComment(record.rawText).comment;
}

/** Finds the 1-based source line holding `span.startByte + offset` via binary search. */
function lineOfSpanOffset(span: CodeSpan, offset: number): number | null {
  const absolute = span.startByte + offset;
  const lines = span.lines;
  let lo = 0;
  let hi = lines.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const rec = lines[mid] as SourceLine;
    if (absolute < rec.startByte) {
      hi = mid - 1;
    } else if (absolute >= rec.endByte) {
      lo = mid + 1;
    } else {
      return rec.line;
    }
  }
  // If offset points past the last byte (e.g. truncated trailing bytes), report the last line.
  if (lines.length > 0) {
    return (lines[lines.length - 1] as SourceLine).line;
  }
  return null;
}

function decodeArm64Spans(map: ByteSourceMap): Arm64SpanDecode {
  if (map.bytes.length > MAX_ARM64_HEX_BYTES) {
    return {
      ok: false,
      code: "capacity-overflow",
      message:
        "source holds " + String(map.bytes.length) + " bytes, past the " +
        String(MAX_ARM64_HEX_BYTES) + "-byte limit",
      line: null,
    };
  }
  const spans: Arm64SpanInsns[] = [];
  for (const span of codeSpans(map)) {
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    const decoded = decodeArm64Leaf(bytes);
    if (decoded.ok === false) {
      const reversed = byteReversedWord(bytes, decoded.offset);
      if (reversed !== null) {
        const line = lineOfSpanOffset(span, reversed.offset);
        return {
          ok: false,
          code: "word-order",
          message: wordOrderMessage(line === null ? 0 : line, reversed, map.wordOrder === "le32"),
          line,
        };
      }
      return {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        line: lineOfSpanOffset(span, decoded.offset),
      };
    }
    const checked = crossCheckArm64(bytes, decoded.insns);
    if (checked.ok === false) {
      const first = checked.disagreements.length > 0 ? (checked.disagreements[0] as { offset: number }) : null;
      return {
        ok: false,
        code: checked.code,
        message: checked.message,
        line: lineOfSpanOffset(span, first === null ? 0 : first.offset),
      };
    }
    spans.push({ span, insns: decoded.insns });
  }
  return { ok: true, spans };
}

// ---------------------------------------------------------------------------
// `zero fmt --target linux-aarch64`
// ---------------------------------------------------------------------------

/** The byte field of a line, in the word form the source declares. */
function fieldOf(bytes: readonly number[], wordOrder: WordOrder): string {
  if (wordOrder !== "le32") {
    return toHex(bytes);
  }
  const fields: string[] = [];
  let index = 0;
  while (index + 4 <= bytes.length) {
    const pairs = toHex(bytes.slice(index, index + 4)).split(" ");
    fields.push(pairs.slice().reverse().join(""));
    index += 4;
  }
  if (index < bytes.length) {
    fields.push(toHex(bytes.slice(index)));
  }
  return fields.join(" ");
}

function renderArm64(
  spans: readonly Arm64SpanInsns[],
  map: ByteSourceMap,
  maxOutputChars: number = MAX_ARM64_FMT_OUTPUT_CHARS,
): { ok: true; text: string; report: FormatReport } | { ok: false; code: string; message: string; line: number | null } {
  const origin = resolveOrigin(map, null);
  const fields = new Map<number, string>();
  let codeLines = 0;
  let dataLines = 0;
  let instructions = 0;
  let widest = 0;
  let agreed = -1;
  let mixed = false;

  for (const { span, insns } of spans) {
    instructions += insns.length;
    for (const record of span.lines) {
      if (record.endByte <= record.startByte) {
        continue;
      }
      const field = fieldOf(map.bytes.slice(record.startByte, record.endByte), map.wordOrder);
      fields.set(record.line, field);
      if (annotationOf(record).length > 0) {
        const width = at(origin + record.startByte).length + 2 + field.length;
        // Bound the aligned column independently of a packed outlier line: a line holding
        // a megabyte of bytes must not set the column every short line is padded to.
        if (width <= MAX_ARM64_FMT_COMMENT_COLUMN && width > widest) {
          widest = width;
        }
        const here = commentIndex(record.rawText);
        if (here <= MAX_ARM64_FMT_COMMENT_COLUMN) {
          if (agreed === -1) {
            agreed = here;
          } else if (agreed !== here) {
            mixed = true;
          }
        } else {
          mixed = true;
        }
      }
    }
  }
  const rawColumn = mixed || agreed < 0 ? widest + 1 : Math.max(widest + 1, agreed);
  const column = rawColumn > MAX_ARM64_FMT_COMMENT_COLUMN ? MAX_ARM64_FMT_COMMENT_COLUMN : rawColumn;

  const framed = new Map<number, SourceLine>();
  for (const record of map.lines) {
    framed.set(record.line, record);
  }

  // Measure the whole document before a single padded line is allocated. The column is
  // bounded, so every line costs at most its own field plus one gap, and the source can
  // still carry more lines than the result may hold.
  let estimatedChars = map.sourceLines.length > 0 ? map.sourceLines.length - 1 : 0;
  for (let i = 0; i < map.sourceLines.length; i++) {
    const raw = map.sourceLines[i] as string;
    const record = framed.get(i + 1);
    if (record === undefined) {
      estimatedChars += raw.length;
    } else if (record.spanKind === "data") {
      estimatedChars += record.rawText.length;
    } else {
      const field = fields.get(record.line);
      const annotation = annotationOf(record);
      if (field === undefined) {
        estimatedChars += annotation.length > 0 ? 2 + annotation.length : raw.trim().length;
      } else {
        const rulerLen = at(origin + record.startByte).length + 2;
        if (annotation.length === 0) {
          estimatedChars += rulerLen + field.length;
        } else {
          const gap = column - (rulerLen + field.length);
          const pad = gap > 1 ? gap : 1;
          estimatedChars += rulerLen + field.length + pad + 2 + annotation.length;
        }
      }
    }
    if (estimatedChars > maxOutputChars) {
      return {
        ok: false,
        code: "format-output-too-large",
        message: `formatted output exceeds limit of ${String(maxOutputChars)} characters`,
        line: i + 1,
      };
    }
  }

  const rendered: string[] = [];
  for (let i = 0; i < map.sourceLines.length; i++) {
    const raw = map.sourceLines[i] as string;
    const record = framed.get(i + 1);
    if (record === undefined) {
      rendered.push(raw);
      continue;
    }
    if (record.spanKind === "data") {
      dataLines += 1;
      rendered.push(record.rawText);
      continue;
    }
    codeLines += 1;
    const field = fields.get(record.line);
    const annotation = annotationOf(record);
    if (field === undefined) {
      rendered.push(annotation.length > 0 ? "; " + annotation : raw.trim());
      continue;
    }
    const ruler = at(origin + record.startByte) + ": ";
    if (annotation.length === 0) {
      rendered.push(ruler + field);
      continue;
    }
    const pad = column - (ruler.length + field.length);
    rendered.push(ruler + field + " ".repeat(pad > 1 ? pad : 1) + "; " + annotation);
  }

  return {
    ok: true,
    text: rendered.join("\n"),
    report: {
      file: map.file,
      bytes: map.bytes.length,
      lines: map.lines.length,
      code_lines: codeLines,
      data_lines: dataLines,
      instructions,
      ruler_base: origin,
    },
  };
}

function sameBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) {
      return false;
    }
  }
  return true;
}

function firstDifference(left: string, right: string): number {
  const a = left.split("\n");
  const b = right.split("\n");
  const count = Math.min(a.length, b.length);
  for (let i = 0; i < count; i++) {
    if (a[i] !== b[i]) {
      return i + 1;
    }
  }
  return a.length === b.length ? 0 : count + 1;
}

/** Formats an AArch64 hex source with dual-decoder, byte-preservation, and idempotency gates. */
export function formatArm64Source(
  map: ByteSourceMap,
  source: string,
  maxOutputChars: number = MAX_ARM64_FMT_OUTPUT_CHARS,
): FormatResult {
  const decoded = decodeArm64Spans(map);
  if (decoded.ok === false) {
    return { ok: false, code: decoded.code, message: decoded.message, line: decoded.line };
  }

  const first = renderArm64(decoded.spans, map, maxOutputChars);
  if (first.ok === false) {
    return first;
  }
  const text = first.text;

  const reparsed = parseHexWithMap(text, map.file);
  if (reparsed.ok === false) {
    return {
      ok: false,
      code: "format-byte-change",
      message: "the formatted source no longer parses: " + reparsed.error.message,
      line: reparsed.error.line,
    };
  }
  if (sameBytes(reparsed.map.bytes, map.bytes) === false) {
    return {
      ok: false,
      code: "format-byte-change",
      message:
        "the formatted source would hold " + String(reparsed.map.bytes.length) + " bytes, not " +
        String(map.bytes.length),
      line: null,
    };
  }

  const redecoded = decodeArm64Spans(reparsed.map);
  const secondRender = redecoded.ok ? renderArm64(redecoded.spans, reparsed.map, maxOutputChars) : null;
  if (secondRender !== null && secondRender.ok === false) {
    return secondRender;
  }
  const second = secondRender !== null ? secondRender.text : "";
  if (second !== text) {
    return {
      ok: false,
      code: "format-not-idempotent",
      message: "a second pass changed the source again",
      line: firstDifference(text, second),
    };
  }

  return { ok: true, text, changed: text !== source, report: first.report };
}

// ---------------------------------------------------------------------------
// `zero lint-offsets --target linux-aarch64`
// ---------------------------------------------------------------------------

type Arm64DirectBranch =
  | { kind: "branch"; branchKind: "jmp" | "call" | "cond"; opcodeName: string; disp: number }
  | { kind: "truncated" }
  | { kind: "none" };

/** Reads one 4-byte little-endian AArch64 PC-relative branch or call without running the full decoder. */
function readArm64DirectBranch(source: readonly number[], atOffset: number, end: number): Arm64DirectBranch {
  if (end <= atOffset) {
    return { kind: "none" };
  }
  if (atOffset + 4 > end) {
    return { kind: "truncated" };
  }
  const b0 = source[atOffset] as number;
  const b1 = source[atOffset + 1] as number;
  const b2 = source[atOffset + 2] as number;
  const b3 = source[atOffset + 3] as number;
  const word = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;

  // B imm26: bits[31:26] = 000101
  if (((word & 0xfc000000) >>> 0) === 0x14000000) {
    const disp = signExtend(word & 0x03ffffff, 26) * 4;
    return { kind: "branch", branchKind: "jmp", opcodeName: "b", disp };
  }
  // BL imm26: bits[31:26] = 100101
  if (((word & 0xfc000000) >>> 0) === 0x94000000) {
    const disp = signExtend(word & 0x03ffffff, 26) * 4;
    return { kind: "branch", branchKind: "call", opcodeName: "bl", disp };
  }
  // B.<cond> imm19: bits[31:24] = 01010100, bit 4 = 0
  if (((word & 0xff000010) >>> 0) === 0x54000000) {
    const cond = ARM64_CONDITIONS[word & 0xf] as string;
    const disp = signExtend((word >>> 5) & 0x7ffff, 19) * 4;
    return { kind: "branch", branchKind: "cond", opcodeName: "b." + cond, disp };
  }
  // CBZ / CBNZ imm19: bits[30:25] = 011010
  if (((word & 0x7e000000) >>> 0) === 0x34000000) {
    const isNz = ((word >>> 24) & 1) === 1;
    const disp = signExtend((word >>> 5) & 0x7ffff, 19) * 4;
    return { kind: "branch", branchKind: "cond", opcodeName: isNz ? "cbnz" : "cbz", disp };
  }
  // TBZ / TBNZ imm14: bits[30:25] = 011011
  if (((word & 0x7e000000) >>> 0) === 0x36000000) {
    const isNz = ((word >>> 24) & 1) === 1;
    const disp = signExtend((word >>> 5) & 0x3fff, 14) * 4;
    return { kind: "branch", branchKind: "cond", opcodeName: isNz ? "tbnz" : "tbz", disp };
  }
  return { kind: "none" };
}

const ARM64_COND_BRANCHES: readonly string[] = [
  "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo", "b.mi", "b.pl",
  "b.vs", "b.vc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le",
  "b.al", "b.nv", "cbz", "cbnz", "tbz", "tbnz",
];

function arm64BranchCommentKind(word: string): string {
  const m = word.toLowerCase();
  if (m === "b") return "jmp";
  if (m === "bl") return "call";
  if (ARM64_COND_BRANCHES.indexOf(m) >= 0) return "cond";
  return "";
}

type Target =
  | { kind: "disp"; disp: number }
  | { kind: "offset"; offset: number }
  | { kind: "label"; label: string };

type Arm64Claim = {
  line: SourceLine;
  kind: string;
  actualKind: string;
  opcode: string;
  mnemonic: string;
  written: string;
  target: Target;
  pc: number;
  actual: number;
  disp: number;
};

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

function hexOffset(token: string): number {
  if (/^0x[0-9a-fA-F]+$/.test(token)) {
    return parseInt(token.slice(2), 16);
  }
  if (/^[0-9][0-9a-fA-F]*$/.test(token)) {
    return parseInt(token, 16);
  }
  return -1;
}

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

function primaryCommentText(comment: string): string {
  const semi = comment.indexOf(";");
  return (semi >= 0 ? comment.slice(0, semi) : comment).trim();
}

/**
 * Extracts target claims from an AArch64 branch comment:
 *   - `b target`, `bl target`, `b.<cond> target` -> operand 0
 *   - `cbz reg, target`, `cbnz reg, target` -> operand 1
 *   - `tbz reg, #bit, target`, `tbnz reg, #bit, target` -> operand 2
 * Plus an optional parenthesized `(-> target)`.
 */
function arm64TargetsOf(comment: string): { written: string; target: Target }[] {
  const out: { written: string; target: Target }[] = [];
  const primary = primaryCommentText(comment);
  const words = tokensOf(primary);
  if (words.length < 2) {
    return out;
  }
  const mnemonic = (words[0] as string).toLowerCase();
  let primaryWritten = "";
  if (mnemonic === "cbz" || mnemonic === "cbnz" || mnemonic === "tbz" || mnemonic === "tbnz") {
    const opStart = primary.indexOf(words[0] as string) + (words[0] as string).length;
    const opText = primary.slice(opStart).trim();
    const parts = opText.split(",");
    const wantIdx = mnemonic === "tbz" || mnemonic === "tbnz" ? 2 : 1;
    if (parts.length > wantIdx) {
      const subTokens = tokensOf((parts[wantIdx] as string).trim());
      if (subTokens.length > 0) {
        primaryWritten = chop(subTokens[0] as string);
      }
    }
  } else {
    primaryWritten = chop(words[1] as string);
  }
  if (primaryWritten.length > 0) {
    const target = readTarget(primaryWritten);
    if (target !== null) {
      out.push({ written: primaryWritten, target });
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
    if (target !== null && written !== primaryWritten) {
      out.push({ written, target });
    }
  }
  return out;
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

function resolveArm64ClaimTarget(claim: Arm64Claim, labels: Map<string, number>, origin: number): number | null {
  if (claim.target.kind === "disp") {
    return claim.pc + claim.target.disp;
  }
  if (claim.target.kind === "offset") {
    return claim.target.offset;
  }
  const defined = labels.get(claim.target.label);
  return defined === undefined ? null : origin + defined;
}

/** Checks rulers, 4-byte alignment, labels, and PC-relative branch comments on an AArch64 hex source. */
export function checkArm64Offsets(map: ByteSourceMap, base: number | null = null): OffsetCheck {
  const problems: OffsetProblem[] = [];
  const origin = resolveOrigin(map, base);
  let rulers = 0;
  let codeLines = 0;
  let dataLines = 0;
  let branches = 0;
  let targetsChecked = 0;

  const labels = new Map<string, number>();
  const claims: Arm64Claim[] = [];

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

    const lineBytes = record.endByte - record.startByte;
    if (lineBytes <= 0) {
      continue;
    }
    // Alignment is a property of the address the line sits at, not of its distance from
    // the previous line: a data span of an odd length puts the code after it at an odd
    // address, where the words it holds are not the words a core would fetch.
    const lineAddress = origin + record.startByte;
    if ((lineAddress % 4 + 4) % 4 !== 0 || lineBytes % 4 !== 0) {
      problems.push(
        problemOf(
          "alignment-mismatch",
          "line " + String(record.line) + ": AArch64 code lines must start on a 4-byte boundary and hold a multiple of 4 bytes (" +
            String(lineBytes) + " byte(s) at " + at(origin + record.startByte) + ")",
          record,
          origin,
          null,
          null,
          null,
        ),
      );
      continue;
    }

    const read = readArm64DirectBranch(map.bytes, record.startByte, map.bytes.length);
    if (read.kind === "none") {
      continue;
    }
    branches += 1;
    if (read.kind !== "branch") {
      continue;
    }

    const words = tokensOf(primaryCommentText(record.comment));
    const kind = words.length < 2 ? "" : arm64BranchCommentKind(words[0] as string);
    if (kind === "") {
      continue;
    }
    const pc = origin + record.startByte;
    const actual = pc + read.disp;
    for (const { written, target } of arm64TargetsOf(record.comment)) {
      targetsChecked += 1;
      claims.push({
        line: record,
        kind,
        actualKind: read.branchKind,
        opcode: read.opcodeName,
        mnemonic: words[0] as string,
        written,
        target,
        pc,
        actual,
        disp: read.disp,
      });
    }
  }

  for (const claim of claims) {
    const record = claim.line;
    const intended = resolveArm64ClaimTarget(claim, labels, origin);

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

// ---------------------------------------------------------------------------
// `zero lint --target linux-aarch64`
// ---------------------------------------------------------------------------

const ARM64_LINT_MNEMONICS: readonly string[] = [
  // Scalar integer, moves, bitfields, branches, and system.
  "adc", "adcs", "add", "adds", "adr", "adrp", "and", "ands", "asr", "asrv",
  "b", "b.al", "b.cc", "b.cs", "b.eq", "b.ge", "b.gt", "b.hi", "b.hs",
  "b.le", "b.lo", "b.ls", "b.lt", "b.mi", "b.ne", "b.nv", "b.pl", "b.vc", "b.vs",
  "bfc", "bfi", "bfm", "bfxil", "bic", "bics", "bl", "cbnz", "cbz",
  "ccmn", "ccmp", "cinc", "cinv", "cls", "clz", "cmn", "cmp", "cneg",
  "csel", "cset", "csetm", "csinc", "csinv", "csneg",
  "eon", "eor", "extr", "ldp", "ldpsw", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw",
  "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw",
  "lsl", "lslv", "lsr", "lsrv", "madd", "mneg", "mov", "movk", "movn", "movz",
  "msub", "mul", "mvn", "neg", "negs", "ngc", "ngcs", "nop", "orn", "orr",
  "rbit", "ret", "rev", "rev16", "rev32", "ror", "rorv",
  "sbc", "sbcs", "sbfiz", "sbfm", "sbfx", "sdiv", "smaddl", "smnegl", "smsubl", "smulh", "smull",
  "stp", "str", "strb", "strh", "stur", "sturb", "sturh",
  "sub", "subs", "svc", "sxtb", "sxth", "sxtw", "tbnz", "tbz", "tst",
  "ubfiz", "ubfm", "ubfx", "udiv", "umaddl", "umnegl", "umsubl", "umulh", "umull", "uxtb", "uxth",
  // Scalar FP and Advanced SIMD (NEON).
  "abs", "addp", "addv", "bif", "bit", "bsl",
  "cmeq", "cmge", "cmgt", "cmhi", "cmhs", "cmle", "cmlt", "cmtst", "cnt",
  "dup", "ext",
  "fabs", "fadd", "faddp", "fcmeq", "fcmge", "fcmgt", "fcmle", "fcmlt", "fcmp", "fcsel",
  "fcvt", "fcvtas", "fcvtau", "fcvtms", "fcvtmu", "fcvtns", "fcvtnu", "fcvtps", "fcvtpu",
  "fcvtzs", "fcvtzu", "fdiv", "fmadd", "fmax", "fmaxnm", "fmin", "fminnm", "fmla", "fmls",
  "fmov", "fmsub", "fmul", "fneg", "fnmadd", "fnmsub", "fnmul", "frecpe", "frecps", "frinta", "frinti",
  "frintm", "frintn", "frintp", "frintx", "frintz", "frsqrte", "frsqrts", "fsqrt", "fsub",
  "ins", "mla", "mls", "not", "pmul", "rev64",
  "sadalp", "saddlp", "scvtf", "shl", "sli", "smax", "smin", "smov", "sri", "sshr", "tbl", "trn1", "trn2",
  "uadalp", "uaddlp", "ucvtf", "umax", "umin", "umov", "ushr", "uzp1", "uzp2", "zip1", "zip2",
];

const ARM64_MNEMONIC_SET: Set<string> = new Set<string>(ARM64_LINT_MNEMONICS);

const ARM64_MNEMONIC_ALIASES: readonly (readonly string[])[] = [
  ["b.cs", "b.hs"],
  ["b.cc", "b.lo"],
  ["mov", "movz", "movn", "movk", "orr"],
  ["cmp", "subs"],
  ["cmn", "adds"],
  ["tst", "ands"],
  ["neg", "sub"],
  ["negs", "subs"],
  ["mvn", "orn", "not"],
  ["cset", "cinc", "csinc"],
  ["csetm", "cinv", "csinv"],
  ["cneg", "csneg"],
  ["mul", "madd"],
  ["mneg", "msub"],
  ["smull", "smaddl"],
  ["umull", "umaddl"],
  ["smnegl", "smsubl"],
  ["umnegl", "umsubl"],
  ["lsl", "lslv", "ubfm", "ubfiz"],
  ["lsr", "lsrv", "ubfm", "ubfx"],
  ["asr", "asrv", "sbfm", "sbfx"],
  ["ror", "rorv", "extr"],
  ["uxtb", "uxth", "ubfm"],
  ["sxtb", "sxth", "sxtw", "sbfm"],
  ["mov", "fmov"],
];

const ARM64_REG_SET: Set<string> = new Set<string>();
for (let i = 0; i < 32; i++) {
  ARM64_REG_SET.add(ARM64_REG64[i] as string);
  ARM64_REG_SET.add(ARM64_REG32[i] as string);
  ARM64_REG_SET.add(ARM64_REG_V[i] as string);
  ARM64_REG_SET.add(ARM64_REG_Q[i] as string);
  ARM64_REG_SET.add(ARM64_REG_D[i] as string);
  ARM64_REG_SET.add(ARM64_REG_S[i] as string);
  ARM64_REG_SET.add(ARM64_REG_H[i] as string);
  ARM64_REG_SET.add(ARM64_REG_B[i] as string);
}
ARM64_REG_SET.add("xzr");
ARM64_REG_SET.add("wzr");

function arm64SameMnemonic(word: string, insn: DecodedInsn): boolean {
  const w = word.toLowerCase();
  const d = insn.opName.toLowerCase();
  if (w === d) {
    return true;
  }
  for (const group of ARM64_MNEMONIC_ALIASES) {
    if (group.indexOf(w) >= 0 && group.indexOf(d) >= 0) {
      return true;
    }
  }
  return false;
}

/** Extracts AArch64 register tokens from operand text while ignoring vector lane suffixes (`.4s`, `.d[1]`). */
function arm64CommentRegTokens(operandText: string): string[] {
  const out: string[] = [];
  let pos = 0;
  while (pos < operandText.length) {
    const ch = operandText.charCodeAt(pos);
    const isAlpha = (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
    if (!isAlpha) {
      pos += 1;
      continue;
    }
    const prev = pos > 0 ? operandText.charCodeAt(pos - 1) : 0;
    const precededByDotOrIdent =
      prev === 46 || // '.' (arrangement like `.16b`, `.4s`, `.d[1]`)
      prev === 95 || // '_'
      (prev >= 48 && prev <= 57) || // '0'-'9' (`0x...`)
      (prev >= 65 && prev <= 90) ||
      (prev >= 97 && prev <= 122);
    let end = pos + 1;
    while (end < operandText.length) {
      const c = operandText.charCodeAt(end);
      const isIdent =
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) ||
        c === 95;
      if (!isIdent) break;
      end += 1;
    }
    if (!precededByDotOrIdent) {
      const tok = operandText.slice(pos, end).toLowerCase();
      if (ARM64_REG_SET.has(tok) && out.indexOf(tok) < 0) {
        out.push(tok);
      }
    }
    pos = end;
  }
  return out;
}

function arm64InsnRegTokens(insn: DecodedInsn): string[] {
  const out: string[] = [];
  const push = (name: string | null): void => {
    if (name === null) return;
    const lower = name.toLowerCase();
    if (ARM64_REG_SET.has(lower) && out.indexOf(lower) < 0) {
      out.push(lower);
    }
  };
  push(insn.dstReg);
  push(insn.srcReg);
  push(insn.srcReg2);
  for (const r of insn.readsRegs) push(r);
  for (const r of insn.writesRegs) push(r);
  for (const access of insn.memAccess) {
    push(access.base);
    push(access.index);
  }
  if (insn.opName === "cmp" || insn.opName === "cmn" || insn.opName === "tst") {
    push(insn.opWidth === 32 ? "wzr" : "xzr");
  }
  return out;
}

function canonicalRegs(tokens: readonly string[]): string[] {
  const out: string[] = [];
  for (const tok of tokens) {
    const canon = arm64NormalizeReg(tok);
    if (out.indexOf(canon) < 0) {
      out.push(canon);
    }
  }
  return out;
}

function namesCover(actual: readonly string[], stated: readonly string[]): boolean {
  for (const name of stated) {
    if (actual.indexOf(name) < 0) {
      return false;
    }
  }
  return true;
}

function namesText(names: readonly string[]): string {
  return names.length === 0 ? "no register" : names.join(", ");
}

function detectSpXzrTrap(
  statedCanon: readonly string[],
  actualCanon: readonly string[],
): { stated: string; actual: string } | null {
  const statedSp = statedCanon.indexOf("sp") >= 0;
  const statedZr = statedCanon.indexOf("xzr") >= 0;
  const actualSp = actualCanon.indexOf("sp") >= 0;
  const actualZr = actualCanon.indexOf("xzr") >= 0;
  if (statedSp && !actualSp && actualZr) {
    return { stated: "sp", actual: "xzr" };
  }
  if (statedZr && !actualZr && actualSp) {
    return { stated: "xzr", actual: "sp" };
  }
  return null;
}

const MAX_ARM64_IMM_COMMENT_CHARS = 512;

function isAsciiSpace(ch: number): boolean {
  return ch === 32 || ch === 9 || ch === 10 || ch === 13;
}

function isAsciiDigit(ch: number): boolean {
  return ch >= 48 && ch <= 57;
}

function isAsciiHexDigit(ch: number): boolean {
  return (ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 70) || (ch >= 97 && ch <= 102);
}

function isImmImmediateExprOrIdentChar(ch: number): boolean {
  if ((ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95) {
    return true;
  }
  return (
    ch === 43 || // +
    ch === 45 || // -
    ch === 42 || // *
    ch === 47 || // /
    ch === 37 || // %
    ch === 38 || // &
    ch === 124 || // |
    ch === 94 || // ^
    ch === 46 || // .
    ch === 60 || // <
    ch === 62 // >
  );
}

function startsWithBinaryExprOp(text: string, pos: number): boolean {
  if (pos >= text.length) return false;
  const ch = text.charCodeAt(pos);
  if (
    ch === 43 || // +
    ch === 45 || // -
    ch === 42 || // *
    ch === 37 || // %
    ch === 38 || // &
    ch === 124 || // |
    ch === 94 // ^
  ) {
    return true;
  }
  if (ch === 47) {
    // `/` is division unless `//` line comment
    return pos + 1 >= text.length || text.charCodeAt(pos + 1) !== 47;
  }
  if (ch === 60 && pos + 1 < text.length && text.charCodeAt(pos + 1) === 60) {
    return true; // <<
  }
  if (ch === 62 && pos + 1 < text.length && text.charCodeAt(pos + 1) === 62) {
    return true; // >>
  }
  return false;
}

/** Linear hand scanner for `#<int>` (decimal or `0x` hex); returns null on expressions, floats, or oversized text. */
function extractLeadingHashInt(text: string): { value: number; rest: string } | null {
  if (text.length > MAX_ARM64_IMM_COMMENT_CHARS) {
    return null;
  }
  const len = text.length;
  let pos = 0;
  while (pos < len && isAsciiSpace(text.charCodeAt(pos))) {
    pos += 1;
  }
  if (pos >= len || text.charCodeAt(pos) !== 35) {
    return null; // '#'
  }
  pos += 1;
  while (pos < len && isAsciiSpace(text.charCodeAt(pos))) {
    pos += 1;
  }
  if (pos >= len) {
    return null;
  }
  let sign = 1;
  const signCh = text.charCodeAt(pos);
  if (signCh === 45) {
    sign = -1;
    pos += 1;
  } else if (signCh === 43) {
    pos += 1;
  }
  if (pos >= len) {
    return null;
  }
  let mag = 0;
  if (
    text.charCodeAt(pos) === 48 &&
    pos + 1 < len &&
    (text.charCodeAt(pos + 1) === 120 || text.charCodeAt(pos + 1) === 88)
  ) {
    pos += 2;
    const hexStart = pos;
    while (pos < len && isAsciiHexDigit(text.charCodeAt(pos))) {
      pos += 1;
    }
    if (pos === hexStart) {
      return null;
    }
    mag = parseInt(text.slice(hexStart, pos), 16);
  } else {
    const decStart = pos;
    while (pos < len && isAsciiDigit(text.charCodeAt(pos))) {
      pos += 1;
    }
    if (pos === decStart) {
      return null;
    }
    mag = parseInt(text.slice(decStart, pos), 10);
  }
  if (Number.isSafeInteger(mag) === false) {
    return null;
  }
  // Do not misparse compound expressions (`#8+8`, `#8 + 8`, `#1 << 4`), floats (`#1.5`), or suffixed tokens.
  if (pos < len && isImmImmediateExprOrIdentChar(text.charCodeAt(pos))) {
    return null;
  }
  let restPos = pos;
  while (restPos < len && isAsciiSpace(text.charCodeAt(restPos))) {
    restPos += 1;
  }
  if (startsWithBinaryExprOp(text, restPos)) {
    return null;
  }
  const value = sign * mag;
  return {
    value: value === 0 ? 0 : value,
    rest: text.slice(restPos).trimEnd(),
  };
}

type OptionalLslShift =
  | { kind: "none" }
  | { kind: "shift"; value: number }
  | { kind: "unparsed" };

/** Linear hand scanner for optional `, lsl #<int>` shift suffix. */
function extractOptionalLslShift(rest: string): OptionalLslShift {
  if (rest.length > MAX_ARM64_IMM_COMMENT_CHARS) {
    return { kind: "unparsed" };
  }
  const len = rest.length;
  let pos = 0;
  while (pos < len && isAsciiSpace(rest.charCodeAt(pos))) {
    pos += 1;
  }
  if (pos >= len || rest.charCodeAt(pos) !== 44) {
    return { kind: "none" }; // ','
  }
  pos += 1;
  while (pos < len && isAsciiSpace(rest.charCodeAt(pos))) {
    pos += 1;
  }
  if (pos + 3 > len) {
    return { kind: "none" };
  }
  const c0 = rest.charCodeAt(pos) | 32;
  const c1 = rest.charCodeAt(pos + 1) | 32;
  const c2 = rest.charCodeAt(pos + 2) | 32;
  if (c0 !== 108 || c1 !== 115 || c2 !== 108) {
    return { kind: "none" }; // 'l', 's', 'l'
  }
  pos += 3;
  if (pos < len && !isAsciiSpace(rest.charCodeAt(pos)) && rest.charCodeAt(pos) !== 35) {
    return { kind: "none" };
  }
  while (pos < len && isAsciiSpace(rest.charCodeAt(pos))) {
    pos += 1;
  }
  if (pos >= len || rest.charCodeAt(pos) !== 35) {
    return { kind: "none" };
  }
  const parsed = extractLeadingHashInt(rest.slice(pos));
  if (parsed === null) {
    return { kind: "unparsed" };
  }
  return { kind: "shift", value: parsed.value };
}

function checkArm64ImmDisagreement(
  operandText: string,
  insn: DecodedInsn,
  line: number,
  origin: number,
  absolute: number,
): string | null {
  if (operandText.length > MAX_ARM64_IMM_COMMENT_CHARS) {
    return null;
  }
  // 1. Immediate memory offsets (`[base, #imm]`, `[base, #imm]!`, `[base], #imm`, `[base]`).
  if (
    insn.memAccess.length > 0 &&
    insn.opName !== "ld1" &&
    insn.opName !== "st1" &&
    insn.opName !== "ld1r"
  ) {
    const access = insn.memAccess[0];
    if (access === undefined || access.ripRelative || access.index !== null) {
      return null;
    }
    const open = operandText.indexOf("[");
    const close = open >= 0 ? operandText.indexOf("]", open + 1) : -1;
    if (open < 0 || close < 0) {
      return null;
    }
    const inside = operandText.slice(open + 1, close).trim();
    const after = operandText.slice(close + 1).trim();
    const parts = inside.split(",");
    if (parts.length >= 2) {
      const parsed = extractLeadingHashInt(parts[1] as string);
      if (parsed === null) {
        return null;
      }
      if (insn.writeback === "post") {
        return (
          "line " + String(line) + ": the comment names in-bracket offset #" + String(parsed.value) +
          ", but the " + insn.opName + " at " + at(origin + absolute) +
          " is post-indexed (offset #" + String(insn.immediate ?? 0) + ")"
        );
      }
      const commentPre = after.startsWith("!");
      if (commentPre && insn.writeback !== "pre") {
        return (
          "line " + String(line) + ": the comment writes pre-index writeback (!), but the " +
          insn.opName + " at " + at(origin + absolute) + " is not pre-indexed"
        );
      }
      if (!commentPre && insn.writeback === "pre") {
        return (
          "line " + String(line) + ": the comment omits pre-index writeback (!), but the " +
          insn.opName + " at " + at(origin + absolute) + " is pre-indexed"
        );
      }
      const actualDisp =
        insn.writeback === "pre" && insn.immediate !== null ? insn.immediate : access.disp;
      if (parsed.value !== actualDisp) {
        return (
          "line " + String(line) + ": the comment names memory offset #" + String(parsed.value) +
          ", but the " + insn.opName + " at " + at(origin + absolute) +
          " encodes #" + String(actualDisp)
        );
      }
      return null;
    }
    if (parts.length === 1 && inside.length > 0) {
      if (after.startsWith(",")) {
        const afterComma = after.slice(1).trim();
        if (afterComma.startsWith("#")) {
          const post = extractLeadingHashInt(afterComma);
          if (post === null) {
            // Unsupported immediate expression in post-index offset (e.g. `#8+8`): skip rather than treating as `#0`.
            return null;
          }
          if (insn.writeback !== "post") {
            return (
              "line " + String(line) + ": the comment names post-index offset #" + String(post.value) +
              ", but the " + insn.opName + " at " + at(origin + absolute) +
              " is not post-indexed (offset #" + String(access.disp) + ")"
            );
          }
          if (insn.immediate !== null && post.value !== insn.immediate) {
            return (
              "line " + String(line) + ": the comment names post-index offset #" + String(post.value) +
              ", but the " + insn.opName + " at " + at(origin + absolute) +
              " encodes #" + String(insn.immediate)
            );
          }
          return null;
        }
      }
      if (after.startsWith("!") && insn.writeback !== "pre") {
        return (
          "line " + String(line) + ": the comment writes pre-index writeback (!), but the " +
          insn.opName + " at " + at(origin + absolute) + " is not pre-indexed"
        );
      }
      if (!after.startsWith("!") && insn.writeback === "pre") {
        return (
          "line " + String(line) + ": the comment omits pre-index writeback (!), but the " +
          insn.opName + " at " + at(origin + absolute) + " is pre-indexed"
        );
      }
      const actualDisp =
        insn.writeback !== "none" && insn.immediate !== null ? insn.immediate : access.disp;
      if (actualDisp !== 0) {
        return (
          "line " + String(line) + ": the comment names memory offset #0, but the " +
          insn.opName + " at " + at(origin + absolute) + " encodes #" + String(actualDisp)
        );
      }
    }
    return null;
  }

  // 2. Add/Sub/Cmp/Cmn immediate (`#imm12{, lsl #12}`).
  if (
    (insn.opName === "add" ||
      insn.opName === "adds" ||
      insn.opName === "sub" ||
      insn.opName === "subs" ||
      insn.opName === "cmp" ||
      insn.opName === "cmn") &&
    insn.srcReg2 === null &&
    insn.immediate !== null
  ) {
    const hash = operandText.indexOf("#");
    if (hash < 0) {
      return null;
    }
    const parsed = extractLeadingHashInt(operandText.slice(hash));
    if (parsed === null) {
      return null;
    }
    const shift = extractOptionalLslShift(parsed.rest);
    if (shift.kind === "unparsed") {
      return null;
    }
    let stated = parsed.value;
    if (shift.kind === "shift") {
      if (shift.value === 12) {
        stated = parsed.value * 4096;
      } else if (shift.value !== 0) {
        return null;
      }
    }
    if (stated !== insn.immediate) {
      return (
        "line " + String(line) + ": the comment names immediate #" + String(stated) +
        ", but the " + insn.opName + " at " + at(origin + absolute) +
        " encodes #" + String(insn.immediate)
      );
    }
    return null;
  }

  // 3. Move-wide (`movz`, `movk`) immediate (`#imm16{, lsl #shift}`).
  if ((insn.opName === "movz" || insn.opName === "movk") && insn.immediate !== null) {
    const hash = operandText.indexOf("#");
    if (hash < 0) {
      return null;
    }
    const parsed = extractLeadingHashInt(operandText.slice(hash));
    if (parsed === null || parsed.value < 0) {
      return null;
    }
    const shift = extractOptionalLslShift(parsed.rest);
    if (shift.kind === "unparsed") {
      return null;
    }
    const shiftVal = shift.kind === "shift" ? shift.value : null;
    if (insn.opName === "movz") {
      if (shiftVal !== null && shiftVal !== 0 && shiftVal !== 16 && shiftVal !== 32) {
        return null;
      }
      const mult = shiftVal === 32 ? 4294967296 : shiftVal === 16 ? 65536 : 1;
      const stated = parsed.value * mult;
      if (stated !== insn.immediate) {
        return (
          "line " + String(line) + ": the comment names immediate #" + String(stated) +
          ", but the " + insn.opName + " at " + at(origin + absolute) +
          " encodes #" + String(insn.immediate)
        );
      }
      return null;
    }
    const actualShift = insn.bitfieldLsb ?? 0;
    const statedShift = shiftVal ?? 0;
    if (parsed.value !== insn.immediate || statedShift !== actualShift) {
      return (
        "line " + String(line) + ": the comment names immediate #" + String(parsed.value) +
        (statedShift !== 0 ? ", lsl #" + String(statedShift) : "") +
        ", but the " + insn.opName + " at " + at(origin + absolute) +
        " encodes #" + String(insn.immediate) +
        (actualShift !== 0 ? ", lsl #" + String(actualShift) : "")
      );
    }
  }
  return null;
}

function fromOffsetProblem(problem: OffsetProblem): LintFinding {
  return {
    severity: "problem",
    code: problem.code,
    message: problem.message,
    line: problem.line,
    offset: problem.offset,
    authorComment: problem.authorComment,
    decodedMnemonic: null,
    instructionOffset: problem.offset,
  };
}

function byPlace(left: LintFinding, right: LintFinding): number {
  if (left.line !== right.line) {
    return left.line - right.line;
  }
  return left.instructionOffset - right.instructionOffset;
}

type NewtonEstimateInfo = {
  kind: "recip" | "rsqrt";
  inputReg: string;
  aliasedInput: boolean;
  estOffset: number;
};

type NewtonStepInfo = {
  kind: "recip" | "rsqrt";
  estReg: string;
  inputReg: string;
};

function isArm64VecNorm(norm: string): boolean {
  return norm.startsWith("v") && norm.length >= 2;
}

function invalidateNewtonReg(
  reg: string,
  copyGroup: Map<string, number>,
  estimates: Map<string, NewtonEstimateInfo>,
  stepRegs: Map<string, NewtonStepInfo>,
  clobberedInputs: Map<string, string>,
): void {
  copyGroup.delete(reg);
  estimates.delete(reg);
  stepRegs.delete(reg);
  clobberedInputs.delete(reg);
}

function hasLiveCopyOf(copyGroup: ReadonlyMap<string, number>, reg: string, exclude: string): boolean {
  const group = copyGroup.get(reg);
  if (group === undefined) {
    return false;
  }
  for (const [other, otherGroup] of copyGroup.entries()) {
    if (other !== reg && other !== exclude && otherGroup === group) {
      return true;
    }
  }
  return false;
}

function nextUsesRegAsBothFmulOps(
  insns: readonly DecodedInsn[],
  startIdx: number,
  reg: string,
  spanStart: number,
  branchTargets: ReadonlySet<number>,
  labelOffsets: ReadonlySet<number>,
): boolean {
  for (let i = startIdx; i < insns.length; i++) {
    const nxt = insns[i] as DecodedInsn;
    const abs = spanStart + nxt.offset;
    if (branchTargets.has(abs) || labelOffsets.has(abs)) {
      return false;
    }
    if (
      nxt.opName === "fmul" &&
      nxt.srcReg !== null &&
      nxt.srcReg2 !== null &&
      arm64NormalizeReg(nxt.srcReg) === reg &&
      arm64NormalizeReg(nxt.srcReg2) === reg
    ) {
      return true;
    }
    for (let k = 0; k < nxt.writesRegs.length; k++) {
      if (arm64NormalizeReg(nxt.writesRegs[k] as string) === reg) {
        return false;
      }
    }
    if (nxt.branchKind !== null || nxt.opClass === "ret" || nxt.opClass === "syscall") {
      return false;
    }
  }
  return false;
}

function checkArm64NewtonAliasing(
  span: CodeSpan,
  insns: readonly DecodedInsn[],
  origin: number,
  problems: LintFinding[],
): void {
  const branchTargets = new Set<number>();
  for (const insn of insns) {
    if (insn.branchTarget !== null) {
      branchTargets.add(span.startByte + insn.branchTarget);
    }
  }
  const labelOffsets = new Set<number>();
  for (let i = 0; i < span.lines.length; i++) {
    const rec = span.lines[i] as SourceLine;
    if (rec.label !== null) {
      labelOffsets.add(rec.startByte);
    }
  }

  const copyGroup = new Map<string, number>();
  let nextCopyGroupId = 1;
  const estimates = new Map<string, NewtonEstimateInfo>();
  const stepRegs = new Map<string, NewtonStepInfo>();
  const clobberedInputs = new Map<string, string>();

  const resetBlock = (): void => {
    copyGroup.clear();
    estimates.clear();
    stepRegs.clear();
    clobberedInputs.clear();
  };

  const spanLines = span.lines;
  let lineCursor = 0;

  for (let idx = 0; idx < insns.length; idx++) {
    const insn = insns[idx] as DecodedInsn;
    const absolute = span.startByte + insn.offset;
    while (lineCursor < spanLines.length && (spanLines[lineCursor] as SourceLine).endByte <= absolute) {
      lineCursor += 1;
    }
    const record = lineCursor < spanLines.length ? (spanLines[lineCursor] as SourceLine) : null;
    if (branchTargets.has(absolute) || (record !== null && record.startByte === absolute && record.label !== null)) {
      resetBlock();
    }

    const lineNum = record !== null ? record.line : (lineOfSpanOffset(span, insn.offset) ?? 1);
    const authorComment = record !== null && record.startByte === absolute ? record.comment : "";
    const place = {
      line: lineNum,
      offset: origin + absolute,
      authorComment,
      decodedMnemonic: insn.opName,
      instructionOffset: origin + absolute,
    };

    const op = insn.opName;
    if ((op === "frecpe" || op === "frsqrte") && insn.dstReg !== null && insn.srcReg !== null) {
      const d = arm64NormalizeReg(insn.dstReg);
      const s = arm64NormalizeReg(insn.srcReg);
      const kind: "recip" | "rsqrt" = op === "frecpe" ? "recip" : "rsqrt";
      const hasCopy = hasLiveCopyOf(copyGroup, s, d);
      invalidateNewtonReg(d, copyGroup, estimates, stepRegs, clobberedInputs);
      estimates.set(d, {
        kind,
        inputReg: s,
        aliasedInput: d === s && !hasCopy,
        estOffset: origin + absolute,
      });
    } else if (
      (op === "frecps" || op === "frsqrts") &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      insn.srcReg2 !== null
    ) {
      const d = arm64NormalizeReg(insn.dstReg);
      const a = arm64NormalizeReg(insn.srcReg);
      const b = arm64NormalizeReg(insn.srcReg2);
      const kind: "recip" | "rsqrt" = op === "frecps" ? "recip" : "rsqrt";
      const estOp = kind === "recip" ? "frecpe" : "frsqrte";

      const estA = estimates.get(a);
      const estB = estimates.get(b);
      let estReg: string | null = null;
      let estInfo: NewtonEstimateInfo | null = null;
      if (estA !== undefined && estA.kind === kind) {
        estReg = a;
        estInfo = estA;
      } else if (estB !== undefined && estB.kind === kind) {
        estReg = b;
        estInfo = estB;
      }

      if (a === b) {
        const msg =
          estInfo !== null && estInfo.aliasedInput
            ? "line " + String(lineNum) + ": " + op + " reads " + insn.srcReg +
              " for both operands after in-place " + estOp + " at " + at(estInfo.estOffset) +
              " overwrote its input"
            : "line " + String(lineNum) + ": " + op + " aliases both source operands (" +
              insn.srcReg + ", " + insn.srcReg2 + "), which corrupts a Newton-Raphson step";
        problems.push({ severity: "problem", code: "newton-reg-alias", message: msg, ...place });
      } else if (estInfo !== null && estInfo.aliasedInput) {
        problems.push({
          severity: "problem",
          code: "newton-reg-alias",
          message:
            "line " + String(lineNum) + ": " + op + " uses " + estReg +
            " whose " + estOp + " at " + at(estInfo.estOffset) +
            " aliased destination and source (sd == sn) without preserving the input",
          ...place,
        });
      } else if (clobberedInputs.has(a) || clobberedInputs.has(b)) {
        const badReg = clobberedInputs.has(a) ? a : b;
        const priorOp = clobberedInputs.get(badReg) as string;
        problems.push({
          severity: "problem",
          code: "newton-reg-alias",
          message:
            "line " + String(lineNum) + ": " + op + " reads " + badReg +
            ", which was already overwritten by an earlier " + priorOp + " step",
          ...place,
        });
      } else if (
        (kind === "recip" && estReg !== null && d === estReg && !hasLiveCopyOf(copyGroup, estReg, d)) ||
        (kind === "rsqrt" &&
          estimates.get(d)?.kind === "rsqrt" &&
          !hasLiveCopyOf(copyGroup, d, d) &&
          nextUsesRegAsBothFmulOps(insns, idx + 1, d, span.startByte, branchTargets, labelOffsets))
      ) {
        problems.push({
          severity: "problem",
          code: "newton-reg-alias",
          message:
            "line " + String(lineNum) + ": " + op + " destination " + insn.dstReg +
            " aliases the live " + estOp + " estimate register, overwriting it before the multiply step",
          ...place,
        });
      }

      const inputReg = estReg === a ? b : estReg === b ? a : null;
      invalidateNewtonReg(d, copyGroup, estimates, stepRegs, clobberedInputs);
      if (inputReg !== null && d === inputReg) {
        clobberedInputs.set(d, op);
      }
      if (estReg !== null && d !== estReg) {
        stepRegs.set(d, { kind, estReg, inputReg: inputReg ?? "" });
      }
    } else if (op === "fmul" && insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null) {
      const d = arm64NormalizeReg(insn.dstReg);
      const a = arm64NormalizeReg(insn.srcReg);
      const b = arm64NormalizeReg(insn.srcReg2);
      const stepA = stepRegs.get(a);
      const stepB = stepRegs.get(b);
      let refined: NewtonStepInfo | null = null;
      if (stepA !== undefined && stepA.estReg === b) {
        refined = stepA;
      } else if (stepB !== undefined && stepB.estReg === a) {
        refined = stepB;
      }
      invalidateNewtonReg(d, copyGroup, estimates, stepRegs, clobberedInputs);
      if (refined !== null) {
        estimates.set(d, {
          kind: refined.kind,
          inputReg: refined.inputReg,
          aliasedInput: false,
          estOffset: origin + absolute,
        });
      }
    } else if ((op === "fmov" || op === "mov") && insn.dstReg !== null && insn.srcReg !== null) {
      const d = arm64NormalizeReg(insn.dstReg);
      const s = arm64NormalizeReg(insn.srcReg);
      if (isArm64VecNorm(d) && isArm64VecNorm(s) && d !== s) {
        const estSrc = estimates.get(s);
        let group = copyGroup.get(s);
        if (group === undefined) {
          group = nextCopyGroupId;
          nextCopyGroupId += 1;
          copyGroup.set(s, group);
        }
        invalidateNewtonReg(d, copyGroup, estimates, stepRegs, clobberedInputs);
        copyGroup.set(d, group);
        if (estSrc !== undefined) {
          estimates.set(d, { ...estSrc });
        }
      } else {
        for (const w of insn.writesRegs) {
          const nw = arm64NormalizeReg(w);
          if (isArm64VecNorm(nw)) {
            invalidateNewtonReg(nw, copyGroup, estimates, stepRegs, clobberedInputs);
          }
        }
      }
    } else {
      for (const w of insn.writesRegs) {
        const nw = arm64NormalizeReg(w);
        if (isArm64VecNorm(nw)) {
          invalidateNewtonReg(nw, copyGroup, estimates, stepRegs, clobberedInputs);
        }
      }
    }

    if (insn.branchKind !== null || insn.opClass === "ret" || insn.opClass === "syscall") {
      resetBlock();
    }
  }
}

/** Lints an AArch64 hex source: offset/branch checks, dual-decoder gate, comment claims, sp/xzr traps, Newton aliasing, and loop alignment. */
export function lintArm64Source(map: ByteSourceMap, base: number | null = null): LintOutcome {
  const decoded = decodeArm64Spans(map);
  if (decoded.ok === false) {
    return { ok: false, code: decoded.code, message: decoded.message, line: decoded.line };
  }

  const offsets = checkArm64Offsets(map, base);
  const origin = resolveOrigin(map, base);
  const problems: LintFinding[] = [];
  for (const problem of offsets.problems) {
    problems.push(fromOffsetProblem(problem));
  }
  const advisories: LintFinding[] = [];

  let instructions = 0;
  for (const { span, insns } of decoded.spans) {
    instructions += insns.length;
    const spanLines = span.lines;
    let lineCursor = 0;

    for (const insn of insns) {
      const absolute = span.startByte + insn.offset;
      while (lineCursor < spanLines.length && (spanLines[lineCursor] as SourceLine).endByte <= absolute) {
        lineCursor += 1;
      }
      const record = lineCursor < spanLines.length ? (spanLines[lineCursor] as SourceLine) : null;
      if (record === null || record.startByte !== absolute) {
        continue;
      }

      const primary = primaryCommentText(record.comment);
      const tokens = tokensOf(primary);
      const named = tokens.length > 0 ? (tokens[0] as string).toLowerCase() : "";
      const opStart = named.length > 0 ? primary.indexOf(tokens[0] as string) + (tokens[0] as string).length : 0;
      const operandText = primary.slice(opStart).trim();

      const place = {
        line: record.line,
        offset: origin + record.startByte,
        authorComment: record.comment,
        decodedMnemonic: insn.opName,
        instructionOffset: origin + absolute,
      };

      const target = insn.branchTarget === null ? null : span.startByte + insn.branchTarget;
      const statedTokens = arm64CommentRegTokens(operandText);
      const hasOperands =
        statedTokens.length > 0 ||
        (operandText.length > 0 && (/[0-9#\[\],]/.test(operandText) || arm64BranchCommentKind(named) !== ""));
      const claim = named !== "" && ARM64_MNEMONIC_SET.has(named) && hasOperands;

      if (claim) {
        const statedCanon = canonicalRegs(statedTokens);
        const actualCanon = canonicalRegs(arm64InsnRegTokens(insn));
        const trap = detectSpXzrTrap(statedCanon, actualCanon);

        if (arm64SameMnemonic(named, insn) === false) {
          problems.push({
            severity: "problem",
            code: "comment-disagreement",
            message:
              "line " + String(record.line) + ": the comment reads " + named + ", but the bytes at " +
              at(origin + absolute) + " decode to " + insn.opName,
            ...place,
          });
        } else if (trap !== null) {
          problems.push({
            severity: "problem",
            code: "sp-xzr-trap",
            message:
              "line " + String(record.line) + ": the comment names " + trap.stated + ", but the " +
              insn.opName + " at " + at(origin + absolute) + " names " + trap.actual +
              " (register 31 encodes sp vs xzr depending on opcode)",
            ...place,
          });
        } else if (statedCanon.length > 0 && namesCover(actualCanon, statedCanon) === false) {
          problems.push({
            severity: "problem",
            code: "comment-disagreement",
            message:
              "line " + String(record.line) + ": the comment names " + namesText(statedCanon) + ", but the " +
              insn.opName + " at " + at(origin + absolute) + " names " + namesText(actualCanon),
            ...place,
          });
        } else {
          const immProblem = checkArm64ImmDisagreement(
            operandText,
            insn,
            record.line,
            origin,
            absolute,
          );
          if (immProblem !== null) {
            problems.push({
              severity: "problem",
              code: "comment-disagreement",
              message: immProblem,
              ...place,
            });
          }
        }
      }

      if (
        insn.opClass === "neon_mov" &&
        insn.opWidth === 128 &&
        insn.memAccess.length > 0 &&
        insn.memAccess[0]!.width === 16 &&
        !insn.memAccess[0]!.ripRelative &&
        insn.memAccess[0]!.index === null
      ) {
        const off =
          insn.writeback !== "none" && insn.immediate !== null
            ? insn.immediate
            : insn.memAccess[0]!.disp;
        if (off % 16 !== 0) {
          advisories.push({
            severity: "advisory",
            code: "unaligned-128bit-offset",
            message:
              "line " + String(record.line) + ": 128-bit " + insn.opName + " at " + at(origin + absolute) +
              " uses offset #" + String(off) + " (not a multiple of 16 bytes)",
            ...place,
          });
        }
      }

      if (target !== null && target <= absolute && (origin + target) % ARM64_LOOP_ALIGN_BYTES !== 0) {
        advisories.push({
          severity: "advisory",
          code: "loop-alignment",
          message:
            "line " + String(record.line) + ": the back edge to " + at(origin + target) +
            " lands " + String((origin + target) % ARM64_LOOP_ALIGN_BYTES) + " bytes into a " +
            String(ARM64_LOOP_ALIGN_BYTES) + "-byte block",
          ...place,
        });
      }
    }
    checkArm64NewtonAliasing(span, insns, origin, problems);
  }

  problems.sort(byPlace);
  advisories.sort(byPlace);
  const codes: string[] = [];
  for (const problem of problems) {
    if (codes.indexOf(problem.code) < 0) {
      codes.push(problem.code);
    }
  }

  const report: LintReport = {
    file: map.file,
    base: offsets.base,
    base_pinned: offsets.base_pinned,
    lines: offsets.lines,
    rulers: offsets.rulers,
    code_lines: offsets.code_lines,
    data_lines: offsets.data_lines,
    labels: offsets.labels,
    branches: offsets.branches,
    targets_checked: offsets.targets_checked,
    instructions,
    problems,
    advisories,
    codes,
  };
  return { ok: true, report };
}
