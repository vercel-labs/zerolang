/**
 * Read-only and canonical formatting lab tools for WebAssembly (`wasm32`) hex sources:
 *   - `formatWasmSource`: canonical rulers, lowercase hex pairs, aligned comments, dual-decoder
 *     cross-check, byte-preservation proof, and idempotency check (`zero fmt --target wasm32-*`).
 *   - `checkWasmOffsets`: cumulative byte-offset ruler checks, duplicate label checks, and
 *     structured control-stack branch depth / label target checks (`zero lint-offsets --target wasm32-*`).
 *   - `lintWasmSource`: offset checks plus decoded mnemonic and immediate comment-disagreement
 *     checks and non-minimal LEB128 advisories (`zero lint --target wasm32-*`).
 *   - `proposeWasmOffsets`: read-only length-change proposal verifying instruction alignment,
 *     dual-decoder decode of the resulting window, and reporting shifted offsets and unified diff
 *     (`zero offset propose --target wasm32-*`).
 *
 * Nothing in this module assembles, synthesizes, or rewrites WebAssembly instruction bytes.
 */
import { formatWordField, type FormatReport, type FormatResult } from "../fmt/format.ts";
import type { LintFinding, LintOutcome, LintReport } from "../lint/lint.ts";
import type { OffsetCheck, OffsetProblem } from "../lint/offsets.ts";
import { sliceHex, toHex } from "../verify/bytes.ts";
import { commentIndex, splitComment } from "../verify/parse-hex.ts";
import {
  parseHexWithMap,
  wordOrderOfLine,
  type ByteSourceMap,
  type SourceLine,
} from "../verify/source-map.ts";
import { crossCheckWasmInstructions, crossCheckWasmModule } from "./cross-check.ts";
import { decodeWasmInstructions, decodeWasmModule, type WasmInsn } from "./decode.ts";
import { isWasm64Target, isWasmThreadsTarget } from "./targets.ts";
import {
  EMPTY_WASM_FEATURES,
  WASM_MAGIC,
  WASM_VERSION,
  normalizeWasmFeatures,
  type WasmFeatureSet,
} from "./types.ts";

/** Maximum aligned comment column so one packed line cannot pad thousands of short lines. */
export const MAX_WASM_FMT_COMMENT_COLUMN = 120;
/** Hard cap on canonical formatted output characters checked before allocating output strings. */
export const MAX_WASM_FMT_OUTPUT_CHARS = 8 * 1024 * 1024;
/** Aggregate work budget for wasm hex offset and lint passes. */
export const MAX_WASM_HEX_WORK = 2_000_000;
/** Maximum comment length echoed inside any single wasm lint or offset diagnostic. */
export const MAX_WASM_LINT_COMMENT_CHARS = 256;
/** Maximum diagnostics stored in a wasm lint or offset report. */
export const MAX_WASM_LINT_FINDINGS = 2000;
/** Hard cap on aggregate diagnostic text bytes in a wasm lint or offset report. */
export const MAX_WASM_LINT_OUTPUT_CHARS = 1024 * 1024;

function boundedComment(text: string): string {
  if (text.length <= MAX_WASM_LINT_COMMENT_CHARS) {
    return text;
  }
  return text.slice(0, MAX_WASM_LINT_COMMENT_CHARS) + "...";
}

type CodeSpan = {
  startByte: number;
  endByte: number;
  lines: SourceLine[];
};

type WasmDecodedSpan = {
  span: CodeSpan;
  mode: "module" | "insns";
  insns: WasmInsn[];
};

function at(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

function originOf(map: ByteSourceMap, base: number | null): number {
  if (base !== null) return base;
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i]!;
    if (rec.rulerOffset !== null) {
      return rec.rulerOffset - rec.startByte;
    }
  }
  return 0;
}

function annotationOf(record: SourceLine): string {
  return splitComment(record.rawText).comment;
}

function codeSpans(map: ByteSourceMap): CodeSpan[] {
  const spans: CodeSpan[] = [];
  let current: CodeSpan | null = null;
  for (let i = 0; i < map.lines.length; i++) {
    const record = map.lines[i]!;
    if (record.spanKind === "data") {
      if (current !== null && current.endByte > current.startByte) {
        spans.push(current);
      }
      current = null;
      continue;
    }
    if (current === null) {
      current = { startByte: record.startByte, endByte: record.endByte, lines: [] };
    }
    current.endByte = record.endByte;
    current.lines.push(record);
  }
  if (current !== null && current.endByte > current.startByte) {
    spans.push(current);
  }
  return spans;
}

function lineOfOffset(span: CodeSpan, relOffset: number): number | null {
  const abs = span.startByte + relOffset;
  for (let i = 0; i < span.lines.length; i++) {
    const rec = span.lines[i]!;
    if (rec.startByte <= abs && abs < rec.endByte) {
      return rec.line;
    }
  }
  return null;
}

function hasWasmHeader(bytes: readonly number[]): boolean {
  if (bytes.length < 8) return false;
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== WASM_MAGIC[i]) return false;
    if (bytes[4 + i] !== WASM_VERSION[i]) return false;
  }
  return true;
}

function decodeWasmSpans(
  map: ByteSourceMap,
  allowSimd: boolean = true,
  memory64: boolean = false,
  threads: boolean = false,
  features: WasmFeatureSet = EMPTY_WASM_FEATURES,
): { ok: true; spans: WasmDecodedSpan[] } | { ok: false; code: string; message: string; line: number | null } {
  const normFeatures = normalizeWasmFeatures(features);
  const spans: WasmDecodedSpan[] = [];
  const rawSpans = codeSpans(map);
  for (let i = 0; i < rawSpans.length; i++) {
    const span = rawSpans[i]!;
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    if (hasWasmHeader(bytes)) {
      const modRes = decodeWasmModule(bytes, { simd: allowSimd, memory64, threads, features: normFeatures });
      if (modRes.ok === false) {
        return {
          ok: false,
          code: modRes.code,
          message: modRes.message,
          line: lineOfOffset(span, modRes.offset),
        };
      }
      const check = crossCheckWasmModule(bytes, modRes.module, { simd: allowSimd, memory64, threads, features: normFeatures });
      if (check.ok === false) {
        const first = check.disagreements.length > 0 ? check.disagreements[0]! : null;
        return {
          ok: false,
          code: check.code,
          message: check.message,
          line: lineOfOffset(span, first === null ? 0 : first.offset),
        };
      }
      const allInsns: WasmInsn[] = [];
      for (let ci = 0; ci < modRes.module.codes.length; ci++) {
        const body = modRes.module.codes[ci]!;
        for (let k = 0; k < body.insns.length; k++) {
          allInsns.push(body.insns[k]!);
        }
      }
      spans.push({ span, mode: "module", insns: allInsns });
    } else {
      const decRes = decodeWasmInstructions(bytes, { simd: allowSimd, memory64, threads, features: normFeatures, requireEnd: false });
      if (decRes.ok === false) {
        return {
          ok: false,
          code: decRes.code,
          message: decRes.message,
          line: lineOfOffset(span, decRes.offset),
        };
      }
      const check = crossCheckWasmInstructions(bytes, decRes.insns, {
        simd: allowSimd,
        memory64,
        threads,
        features: normFeatures,
        requireEnd: false,
      });
      if (check.ok === false) {
        const first = check.disagreements.length > 0 ? check.disagreements[0]! : null;
        return {
          ok: false,
          code: check.code,
          message: check.message,
          line: lineOfOffset(span, first === null ? 0 : first.offset),
        };
      }
      spans.push({ span, mode: "insns", insns: decRes.insns });
    }
  }
  return { ok: true, spans };
}

function sameBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

function firstDifference(left: string, right: string): number {
  const a = left.split("\n");
  const b = right.split("\n");
  const count = a.length < b.length ? a.length : b.length;
  for (let i = 0; i < count; i++) {
    if (a[i] !== b[i]) return i + 1;
  }
  return a.length === b.length ? 0 : count + 1;
}

function renderWasm(
  spans: readonly WasmDecodedSpan[],
  map: ByteSourceMap,
  maxOutputChars: number = MAX_WASM_FMT_OUTPUT_CHARS,
  forcedOrigin: number | null = null,
): { ok: true; text: string; report: FormatReport } | { ok: false; code: string; message: string; line: number | null } {
  const origin = originOf(map, forcedOrigin);
  const fields = new Map<number, string>();
  let codeLines = 0;
  let dataLines = 0;
  let instructions = 0;
  let widest = 0;
  let agreed = -1;
  let mixed = false;

  for (let i = 0; i < spans.length; i++) {
    const entry = spans[i]!;
    instructions += entry.insns.length;
    for (let j = 0; j < entry.span.lines.length; j++) {
      const record = entry.span.lines[j]!;
      if (record.endByte <= record.startByte) continue;
      const field = formatWordField(
        map.bytes.slice(record.startByte, record.endByte),
        wordOrderOfLine(map, record.line),
      );
      fields.set(record.line, field);
      if (annotationOf(record).length > 0) {
        const width = at(origin + record.startByte).length + 2 + field.length;
        // Bound the global comment column independently of outlier packed lines.
        if (width <= MAX_WASM_FMT_COMMENT_COLUMN && width > widest) {
          widest = width;
        }
        const here = commentIndex(record.rawText);
        if (here <= MAX_WASM_FMT_COMMENT_COLUMN) {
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
  const column = rawColumn > MAX_WASM_FMT_COMMENT_COLUMN ? MAX_WASM_FMT_COMMENT_COLUMN : rawColumn;
  const framed = new Map<number, SourceLine>();
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i]!;
    framed.set(rec.line, rec);
  }

  // Pre-compute total formatted output size BEFORE allocating padded strings.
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
    const gap = column - (ruler.length + field.length);
    const pad = gap > 1 ? gap : 1;
    rendered.push(ruler + field + " ".repeat(pad) + "; " + annotation);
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

/**
 * Formats a WebAssembly hex source in canonical form with dual-decoder verification,
 * exact byte preservation, and idempotency checks.
 */
export function formatWasmSource(
  map: ByteSourceMap,
  source: string,
  allowSimd: boolean = true,
  maxOutputChars: number = MAX_WASM_FMT_OUTPUT_CHARS,
  memory64: boolean = false,
  threads: boolean = false,
  forcedOrigin: number | null = null,
  features: WasmFeatureSet = EMPTY_WASM_FEATURES,
  noDecode: boolean = false,
): FormatResult {
  const normFeatures = normalizeWasmFeatures(features);
  let spans: WasmDecodedSpan[];
  if (noDecode) {
    spans = codeSpans(map).map((span) => ({ span, mode: "insns" as const, insns: [] }));
  } else {
    const decoded = decodeWasmSpans(map, allowSimd, memory64, threads, normFeatures);
    if (decoded.ok === false) {
      return { ok: false, code: decoded.code, message: decoded.message, line: decoded.line };
    }
    spans = decoded.spans;
  }

  const first = renderWasm(spans, map, maxOutputChars, forcedOrigin);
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
  if (!sameBytes(reparsed.map.bytes, map.bytes)) {
    return {
      ok: false,
      code: "format-byte-change",
      message:
        "the formatted source would hold " +
        String(reparsed.map.bytes.length) +
        " bytes, not " +
        String(map.bytes.length),
      line: null,
    };
  }

  let secondRes: { ok: true; text: string; report: FormatReport } | { ok: false; code: string; message: string; line: number | null } | null = null;
  if (noDecode) {
    const reSpans = codeSpans(reparsed.map).map((span) => ({ span, mode: "insns" as const, insns: [] }));
    secondRes = renderWasm(reSpans, reparsed.map, maxOutputChars, forcedOrigin);
  } else {
    const redecoded = decodeWasmSpans(reparsed.map, allowSimd, memory64, threads, normFeatures);
    secondRes = redecoded.ok ? renderWasm(redecoded.spans, reparsed.map, maxOutputChars, forcedOrigin) : null;
  }
  if (secondRes !== null && secondRes.ok === false) {
    return secondRes;
  }
  const second = secondRes !== null && secondRes.ok ? secondRes.text : "";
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

/**
 * Parses a written label name on a structured block or branch comment (`$name` or `name`).
 */
function cleanLabelToken(token: string): string {
  let s = token.trim();
  while (s.length > 0 && (s.endsWith(":") || s.endsWith(",") || s.endsWith(")") || s.endsWith(";"))) {
    s = s.slice(0, s.length - 1);
  }
  while (s.length > 0 && s.startsWith("(")) {
    s = s.slice(1);
  }
  return s;
}

function rulerOf(record: SourceLine): string | null {
  return record.rulerOffset === null ? null : at(record.rulerOffset);
}

function extractBlockLabel(record: SourceLine): string | null {
  if (record.label !== null && record.label.length > 0) {
    return record.label;
  }
  const comment = record.comment.trim();
  // Match `; block $exit` or `; loop $L`
  const parts = comment.split(/\s+/);
  if (parts.length >= 2) {
    const first = (parts[0] as string).toLowerCase();
    if (first === "block" || first === "loop" || first === "if") {
      const candidate = cleanLabelToken(parts[1] as string);
      if (candidate.startsWith("$") && candidate.length > 1) {
        return candidate;
      }
    }
  }
  return null;
}

function extractBranchTargetLabel(comment: string): { written: string; kind: "label" | "depth"; depth: number | null } | null {
  const trimmed = comment.trim();
  if (trimmed === "") return null;
  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) return null;
  const head = (parts[0] as string).toLowerCase();
  if (head !== "br" && head !== "br_if") return null;

  // Check for `(-> $label)` anywhere after the mnemonic first.
  for (let i = 1; i + 1 < parts.length; i++) {
    const tok = parts[i] as string;
    if (tok === "->" || tok === "(->") {
      const target = cleanLabelToken(parts[i + 1] as string);
      if (target.length > 0) {
        return { written: target, kind: "label", depth: null };
      }
    }
  }

  const arg = cleanLabelToken(parts[1] as string);
  if (arg === "") return null;
  if (/^[0-9]+$/.test(arg)) {
    return { written: arg, kind: "depth", depth: parseInt(arg, 10) };
  }
  if (/^0x[0-9a-fA-F]+$/.test(arg)) {
    return { written: arg, kind: "depth", depth: parseInt(arg.slice(2), 16) };
  }
  if (/^\$?[A-Za-z_.][A-Za-z0-9_.]*$/.test(arg)) {
    return { written: arg, kind: "label", depth: null };
  }
  return null;
}

/**
 * Checks rulers, duplicate labels, and WebAssembly structured branch depth/label targets
 * on a hex source.
 */
export function checkWasmOffsets(
  map: ByteSourceMap,
  base: number | null = null,
  allowSimd: boolean = true,
  memory64: boolean = false,
  threads: boolean = false,
  features: WasmFeatureSet = EMPTY_WASM_FEATURES,
): OffsetCheck {
  const normFeatures = normalizeWasmFeatures(features);
  const origin = originOf(map, base);
  const problems: OffsetProblem[] = [];
  let problemChars = 0;
  let problemsCapped = false;
  const commentedLines = new Set<number>();
  const pushProblem = (p: OffsetProblem): void => {
    if (problemsCapped) return;
    const comment = commentedLines.has(p.line) ? "" : boundedComment(p.authorComment);
    if (comment.length > 0) commentedLines.add(p.line);
    const est = p.code.length + p.message.length + comment.length + 128;
    if (problems.length >= MAX_WASM_LINT_FINDINGS || problemChars + est > MAX_WASM_LINT_OUTPUT_CHARS) {
      problemsCapped = true;
      problems.push({
        code: "wasm-lint-budget",
        message: `offset diagnostic output capped at ${String(MAX_WASM_LINT_FINDINGS)} items / ${String(MAX_WASM_LINT_OUTPUT_CHARS)} bytes`,
        line: p.line,
        offset: p.offset,
        ruler: p.ruler,
        expectedOffset: p.expectedOffset,
        intendedLabel: null,
        intendedOffset: null,
        actualTarget: null,
        authorComment: "",
      });
      return;
    }
    problemChars += est;
    problems.push({ ...p, authorComment: comment });
  };
  let rulers = 0;
  let codeLines = 0;
  let dataLines = 0;
  let branches = 0;
  let targetsChecked = 0;

  // Pass 1: rulers and duplicate labels.
  const labelOffsets = new Map<string, number>();
  for (let i = 0; i < map.lines.length; i++) {
    const record = map.lines[i]!;
    const expected = origin + record.startByte;
    if (record.spanKind === "data") {
      dataLines += 1;
    } else {
      codeLines += 1;
    }
    if (record.rulerOffset !== null) {
      rulers += 1;
      if (record.rulerOffset !== expected) {
        pushProblem({
          code: "ruler-mismatch",
          message:
            "ruler says " +
            at(record.rulerOffset) +
            " but the line starts at byte offset " +
            at(expected),
          line: record.line,
          offset: expected,
          ruler: rulerOf(record),
          expectedOffset: expected,
          intendedLabel: null,
          intendedOffset: record.rulerOffset,
          actualTarget: null,
          authorComment: record.comment,
        });
      }
    }
    if (record.label !== null) {
      if (labelOffsets.has(record.label)) {
        pushProblem({
          code: "label-duplicate",
          message: 'duplicate label "' + record.label + '"',
          line: record.line,
          offset: expected,
          ruler: rulerOf(record),
          expectedOffset: expected,
          intendedLabel: record.label,
          intendedOffset: labelOffsets.get(record.label) ?? null,
          actualTarget: null,
          authorComment: record.comment,
        });
      } else {
        labelOffsets.set(record.label, expected);
      }
    }
  }

  // Pass 2: decode each code span and track WebAssembly structured control frames
  // (`block`, `loop`, `if`, `end`) to check `br`/`br_if`/`br_table` depth and label targets.
  const spans = codeSpans(map);
  for (let si = 0; si < spans.length; si++) {
    const span = spans[si]!;
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    let insns: WasmInsn[] = [];
    let baseRelOffset = span.startByte;
    const workBudget = { remaining: MAX_WASM_HEX_WORK };

    const reportDecodeRefusal = (
      code: string,
      message: string,
      relOffset: number,
    ): void => {
      const hitLine = lineOfOffset(span, relOffset) ?? (span.lines.length > 0 ? span.lines[0]!.line : 1);
      const absOff = origin + span.startByte + relOffset;
      pushProblem({
        code,
        message,
        line: hitLine,
        offset: absOff,
        ruler: null,
        expectedOffset: absOff,
        intendedLabel: null,
        intendedOffset: null,
        actualTarget: null,
        authorComment: "",
      });
    };

    if (hasWasmHeader(bytes)) {
      const modRes = decodeWasmModule(bytes, { simd: allowSimd, memory64, threads, features: normFeatures });
      if (modRes.ok === false) {
        if (
          modRes.code === "wasm-feature-unsupported" ||
          modRes.code === "wasm-unknown-opcode" ||
          modRes.requiredFeature !== undefined
        ) {
          reportDecodeRefusal(modRes.code, modRes.message, modRes.offset);
        }
        continue;
      }
      for (let ci = 0; ci < modRes.module.codes.length; ci++) {
        if (workBudget.remaining < 0 || problemsCapped) break;
        const body = modRes.module.codes[ci]!;
        checkBodyBranches(
          body.insns,
          span,
          span.startByte,
          origin,
          pushProblem,
          (b) => { branches += b; },
          (t) => { targetsChecked += t; },
          workBudget,
        );
      }
      continue;
    }

    const decRes = decodeWasmInstructions(bytes, { simd: allowSimd, memory64, threads, features: normFeatures, requireEnd: false });
    if (decRes.ok === false) {
      if (
        decRes.code === "wasm-feature-unsupported" ||
        decRes.code === "wasm-unknown-opcode" ||
        decRes.requiredFeature !== undefined
      ) {
        reportDecodeRefusal(decRes.code, decRes.message, decRes.offset);
      }
      continue;
    }
    insns = decRes.insns;
    checkBodyBranches(
      insns,
      span,
      baseRelOffset,
      origin,
      pushProblem,
      (b) => { branches += b; },
      (t) => { targetsChecked += t; },
      workBudget,
    );
  }

  return {
    file: map.file,
    problems,
    base: origin,
    base_pinned: base !== null,
    lines: map.lines.length,
    rulers,
    code_lines: codeLines,
    data_lines: dataLines,
    labels: labelOffsets.size,
    branches,
    targets_checked: targetsChecked,
  };
}

/** O(log N) binary search returning the index of the source line covering `absOffset`, or nearest cursor start. */
function findLineIndexForAbsOffset(span: CodeSpan, absOffset: number): number {
  const lines = span.lines;
  let lo = 0;
  let hi = lines.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (lines[mid]!.endByte <= absOffset) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/** O(log N) binary search over a span's byte-ordered source lines. */
function findLineForAbsOffset(span: CodeSpan, absOffset: number): SourceLine | null {
  const lines = span.lines;
  const idx = findLineIndexForAbsOffset(span, absOffset);
  if (idx < lines.length) {
    const rec = lines[idx]!;
    if (rec.startByte <= absOffset && absOffset < rec.endByte) {
      return rec;
    }
  }
  return null;
}

function checkBodyBranches(
  insns: readonly WasmInsn[],
  span: CodeSpan,
  baseByteOffset: number,
  origin: number,
  pushProblem: (p: OffsetProblem) => void,
  addBranches: (n: number) => void,
  addTargetsChecked: (n: number) => void,
  workBudget: { remaining: number },
): void {
  // Function body implicitly opens depth-0 frame at `baseByteOffset`.
  const ctrl: { label: string | null; normLabel: string | null; offset: number }[] = [
    { label: null, normLabel: null, offset: origin + baseByteOffset },
  ];
  // Shadowing-aware O(1) label lookup: normalized label (without leading "$") -> stack of `ctrl` indices.
  const labelStacks = new Map<string, number[]>();
  const labeledLines = new Set<number>();
  const checkedBranchLines = new Set<number>();
  const firstAbsOff = insns.length > 0 ? baseByteOffset + insns[0]!.offset : baseByteOffset;
  let lineCursor = findLineIndexForAbsOffset(span, firstAbsOff);

  const normLabelName = (name: string): string => (name.startsWith("$") ? name.slice(1) : name);

  const lineAtAdvancing = (absOff: number): SourceLine | null => {
    const lines = span.lines;
    while (lineCursor < lines.length && lines[lineCursor]!.endByte <= absOff) {
      lineCursor += 1;
    }
    if (lineCursor < lines.length) {
      const rec = lines[lineCursor]!;
      if (rec.startByte <= absOff && absOff < rec.endByte) {
        return rec;
      }
    }
    return findLineForAbsOffset(span, absOff);
  };

  for (let i = 0; i < insns.length; i++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) {
      pushProblem({
        code: "wasm-lint-budget",
        message: `branch check work budget (${String(MAX_WASM_HEX_WORK)}) exceeded`,
        line: 1,
        offset: origin + baseByteOffset,
        ruler: null,
        expectedOffset: origin + baseByteOffset,
        intendedLabel: null,
        intendedOffset: null,
        actualTarget: null,
        authorComment: "",
      });
      return;
    }
    const insn = insns[i]!;
    const absOff = baseByteOffset + insn.offset;
    const record = lineAtAdvancing(absOff);
    const op = insn.opcode;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      let label: string | null = null;
      let normLabel: string | null = null;
      if (record !== null && absOff === record.startByte && !labeledLines.has(record.line)) {
        label = extractBlockLabel(record);
        if (label !== null) {
          labeledLines.add(record.line);
          normLabel = normLabelName(label);
        }
      }
      const frameIdx = ctrl.length;
      ctrl.push({ label, normLabel, offset: origin + absOff });
      if (normLabel !== null) {
        let stack = labelStacks.get(normLabel);
        if (stack === undefined) {
          stack = [];
          labelStacks.set(normLabel, stack);
        }
        stack.push(frameIdx);
      }
      continue;
    }
    if (op === 0x0b) {
      if (ctrl.length > 0) {
        const popped = ctrl.pop()!;
        if (popped.normLabel !== null) {
          const stack = labelStacks.get(popped.normLabel);
          if (stack !== undefined) {
            stack.pop();
            if (stack.length === 0) labelStacks.delete(popped.normLabel);
          }
        }
      }
      continue;
    }
    if (op === 0x0c || op === 0x0d) {
      addBranches(1);
      if (insn.imm.kind !== "u32") continue;
      const actualDepth = insn.imm.value;
      const lineOff = record !== null ? origin + record.startByte : origin + absOff;

      if (actualDepth >= ctrl.length) {
        pushProblem({
          code: "branch-target-mismatch",
          message:
            insn.mnemonic +
            " encodes depth " +
            String(actualDepth) +
            " which exceeds active control stack depth " +
            String(ctrl.length - 1),
          line: record !== null ? record.line : 1,
          offset: lineOff,
          ruler: record !== null ? rulerOf(record) : null,
          expectedOffset: lineOff,
          intendedLabel: null,
          intendedOffset: null,
          actualTarget: null,
          authorComment: record !== null ? record.comment : "",
        });
        continue;
      }

      const actualFrame = ctrl[ctrl.length - 1 - actualDepth]!;
      // Only attribute a source line's branch target comment to the first instruction on that
      // line so two branches sharing one source line do not check the first branch's comment
      // against the second branch.
      if (record === null || absOff !== record.startByte || checkedBranchLines.has(record.line)) continue;
      const written = extractBranchTargetLabel(record.comment);
      if (written === null) continue;
      checkedBranchLines.add(record.line);

      addTargetsChecked(1);
      if (written.kind === "depth" && written.depth !== null) {
        if (written.depth !== actualDepth) {
          const intendedFrame =
            written.depth < ctrl.length ? ctrl[ctrl.length - 1 - written.depth]! : null;
          pushProblem({
            code: "branch-target-mismatch",
            message:
              "comment writes " +
              insn.mnemonic +
              " " +
              String(written.depth) +
              ", but bytes encode depth " +
              String(actualDepth),
            line: record.line,
            offset: lineOff,
            ruler: rulerOf(record),
            expectedOffset: lineOff,
            intendedLabel: written.written,
            intendedOffset: intendedFrame !== null ? intendedFrame.offset : null,
            actualTarget: actualFrame.offset,
            authorComment: record.comment,
          });
        }
      } else if (written.kind === "label") {
        // O(1) shadowing-aware label lookup from innermost enclosing control frame.
        const want = written.written;
        const wantNorm = normLabelName(want);
        let foundDepth = -1;
        let foundOffset = 0;
        const stack = labelStacks.get(wantNorm);
        if (stack !== undefined && stack.length > 0) {
          const targetIdx = stack[stack.length - 1]!;
          foundDepth = ctrl.length - 1 - targetIdx;
          foundOffset = ctrl[targetIdx]!.offset;
        }
        if (foundDepth < 0) {
          pushProblem({
            code: "label-unknown",
            message: 'branch comment names "' + want + '", which is not an enclosing block label',
            line: record.line,
            offset: lineOff,
            ruler: rulerOf(record),
            expectedOffset: lineOff,
            intendedLabel: want,
            intendedOffset: null,
            actualTarget: actualFrame.offset,
            authorComment: record.comment,
          });
        } else if (foundDepth !== actualDepth) {
          pushProblem({
            code: "branch-target-mismatch",
            message:
              'comment targets "' +
              want +
              '" (depth ' +
              String(foundDepth) +
              "), but bytes encode depth " +
              String(actualDepth),
            line: record.line,
            offset: lineOff,
            ruler: rulerOf(record),
            expectedOffset: lineOff,
            intendedLabel: want,
            intendedOffset: foundOffset,
            actualTarget: actualFrame.offset,
            authorComment: record.comment,
          });
        }
      }
    } else if (op === 0x0e && insn.imm.kind === "br_table") {
      addBranches(1);
      const lineOff = record !== null ? origin + record.startByte : origin + absOff;
      const targetCount = insn.imm.targets.length + 1;
      workBudget.remaining -= targetCount;
      if (workBudget.remaining < 0) {
        pushProblem({
          code: "wasm-lint-budget",
          message: `branch check work budget (${String(MAX_WASM_HEX_WORK)}) exceeded`,
          line: record !== null ? record.line : 1,
          offset: lineOff,
          ruler: record !== null ? rulerOf(record) : null,
          expectedOffset: lineOff,
          intendedLabel: null,
          intendedOffset: null,
          actualTarget: null,
          authorComment: record !== null ? record.comment : "",
        });
        return;
      }
      for (let t = 0; t < targetCount; t++) {
        const d = t < insn.imm.targets.length ? (insn.imm.targets[t] as number) : insn.imm.defaultTarget;
        if (d >= ctrl.length) {
          pushProblem({
            code: "branch-target-mismatch",
            message:
              "br_table encodes depth " +
              String(d) +
              " which exceeds active control stack depth " +
              String(ctrl.length - 1),
            line: record !== null ? record.line : 1,
            offset: lineOff,
            ruler: record !== null ? rulerOf(record) : null,
            expectedOffset: lineOff,
            intendedLabel: null,
            intendedOffset: null,
            actualTarget: null,
            authorComment: record !== null ? record.comment : "",
          });
          break;
        }
      }
    }
  }
}

/** Recognizes whether a comment's first word looks like a WebAssembly instruction mnemonic. */
function isWasmMnemonicWord(word: string): boolean {
  if (
    word === "unreachable" || word === "nop" || word === "block" || word === "loop" ||
    word === "if" || word === "else" || word === "end" || word === "br" ||
    word === "br_if" || word === "br_table" || word === "return" ||
    word === "call" || word === "call_indirect" ||
    word === "return_call" || word === "return_call_indirect" ||
    word === "drop" || word === "select"
  ) {
    return true;
  }
  const dot = word.indexOf(".");
  if (dot <= 0) return false;
  const prefix = word.slice(0, dot);
  return (
    prefix === "i32" || prefix === "i64" || prefix === "f32" || prefix === "f64" ||
    prefix === "v128" || prefix === "i8x16" || prefix === "i16x8" || prefix === "i32x4" ||
    prefix === "i64x2" || prefix === "f32x4" || prefix === "f64x2" ||
    prefix === "local" || prefix === "global" || prefix === "memory" ||
    prefix === "table" || prefix === "ref" || prefix === "data" || prefix === "elem" ||
    prefix === "atomic"
  );
}

function parseCommentInt(token: string): number | null {
  const cleaned = cleanLabelToken(token);
  if (/^-?[0-9]+$/.test(cleaned)) {
    const v = parseInt(cleaned, 10);
    return Number.isSafeInteger(v) ? v : null;
  }
  if (/^-?0x[0-9a-fA-F]+$/.test(cleaned)) {
    const neg = cleaned.startsWith("-");
    const v = parseInt(neg ? cleaned.slice(3) : cleaned.slice(2), 16);
    return Number.isSafeInteger(v) ? (neg ? -v : v) : null;
  }
  return null;
}

function minimalU32LebBytes(value: number): number {
  let v = value >>> 0;
  let len = 1;
  while (v >= 0x80) {
    v >>>= 7;
    len += 1;
  }
  return len;
}

function minimalS32LebBytes(value: number): number {
  let v = value | 0;
  let len = 0;
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    len += 1;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      return len;
    }
  }
}

function minimalU64LebBytes(lo: number, hi: number): number {
  let l = lo >>> 0;
  let h = hi >>> 0;
  let len = 1;
  while (h !== 0 || l >= 0x80) {
    l = ((l >>> 7) | ((h & 0x7f) << 25)) >>> 0;
    h = h >>> 7;
    len += 1;
  }
  return len;
}

function expectedAtomicAlign(sub: number): number | null {
  if (sub === 0x00 || sub === 0x01) return 2;
  if (sub === 0x02) return 3;
  if (sub >= 0x10 && sub <= 0x4e) {
    const slotAligns: readonly number[] = [2, 3, 0, 1, 0, 1, 2];
    return slotAligns[(sub - 0x10) % 7] ?? null;
  }
  return null;
}

function nonMinimalLebReason(insn: WasmInsn): string | null {
  // Check u32 single-immediate instructions (br, br_if, call, return_call, local.*, global.*, table.get/set).
  if (
    (insn.opcode === 0x0c || insn.opcode === 0x0d || insn.opcode === 0x10 || insn.opcode === 0x12 ||
      (insn.opcode >= 0x20 && insn.opcode <= 0x26)) &&
    insn.imm.kind === "u32"
  ) {
    const minLen = 1 + minimalU32LebBytes(insn.imm.value);
    if (insn.length > minLen) {
      return (
        insn.mnemonic +
        " " +
        String(insn.imm.value) +
        " uses " +
        String(insn.length) +
        " bytes instead of the minimal " +
        String(minLen) +
        "-byte LEB128 form"
      );
    }
  }
  if ((insn.opcode === 0x11 || insn.opcode === 0x13) && insn.imm.kind === "call_indirect") {
    const minLen = 1 + minimalU32LebBytes(insn.imm.typeIndex) + minimalU32LebBytes(insn.imm.tableIndex);
    if (insn.length > minLen) {
      return (
        insn.mnemonic +
        " type=" +
        String(insn.imm.typeIndex) +
        " table=" +
        String(insn.imm.tableIndex) +
        " uses " +
        String(insn.length) +
        " bytes instead of the minimal " +
        String(minLen) +
        "-byte LEB128 form"
      );
    }
  }
  // Check i32.const non-minimal signed LEB128.
  if (insn.opcode === 0x41 && insn.imm.kind === "i32") {
    const minLen = 1 + minimalS32LebBytes(insn.imm.value);
    if (insn.length > minLen) {
      return (
        "i32.const " +
        String(insn.imm.value) +
        " uses " +
        String(insn.length) +
        " bytes instead of the minimal " +
        String(minLen) +
        "-byte LEB128 form"
      );
    }
  }
  // Check 0xfe atomic instructions for non-minimal sub-opcode or memarg LEB128 encodings.
  if (insn.opcode === 0xfe && insn.subOpcode !== null) {
    if (insn.subOpcode === 0x03) {
      const minLen = 1 + minimalU32LebBytes(0x03) + 1;
      if (insn.length > minLen) {
        return (
          insn.mnemonic +
          " uses " +
          String(insn.length) +
          " bytes instead of the minimal " +
          String(minLen) +
          "-byte LEB128 form"
        );
      }
    } else if (insn.imm.kind === "memarg") {
      const alignEnc = insn.imm.memIdx !== 0 ? (insn.imm.align | 0x40) : insn.imm.align;
      const memIdxBytes = insn.imm.memIdx !== 0 ? minimalU32LebBytes(insn.imm.memIdx) : 0;
      const minLen =
        1 +
        minimalU32LebBytes(insn.subOpcode) +
        minimalU32LebBytes(alignEnc) +
        memIdxBytes +
        minimalU64LebBytes(insn.imm.offset, insn.imm.offsetHi);
      if (insn.length > minLen) {
        return (
          insn.mnemonic +
          " uses " +
          String(insn.length) +
          " bytes instead of the minimal " +
          String(minLen) +
          "-byte LEB128 form"
        );
      }
    }
  }
  return null;
}

/**
 * Full read-only lint over a WebAssembly hex source: checks rulers, labels, structured
 * branch depths, decoded mnemonic & immediate comment agreement, atomic exact-natural-alignment
 * checks, and non-minimal LEB128 advisories.
 */
export function lintWasmSource(
  map: ByteSourceMap,
  base: number | null = null,
  allowSimd: boolean = true,
  memory64: boolean = false,
  threads: boolean = false,
  features: WasmFeatureSet = EMPTY_WASM_FEATURES,
): LintOutcome {
  const normFeatures = normalizeWasmFeatures(features);
  const decoded = decodeWasmSpans(map, allowSimd, memory64, threads, normFeatures);
  if (decoded.ok === false) {
    return { ok: false, code: decoded.code, message: decoded.message, line: decoded.line };
  }

  const offsets = checkWasmOffsets(map, base, allowSimd, memory64, threads, normFeatures);
  const origin = offsets.base;
  const problems: LintFinding[] = [];
  const advisories: LintFinding[] = [];
  let outputChars = 0;
  let problemsCapped = false;
  let advisoriesCapped = false;
  const commentedProblemLines = new Set<number>();
  const commentedAdvisoryLines = new Set<number>();

  const pushLintProblem = (f: LintFinding): void => {
    if (problemsCapped) return;
    const comment = commentedProblemLines.has(f.line) ? "" : boundedComment(f.authorComment);
    if (comment.length > 0) commentedProblemLines.add(f.line);
    const est = f.code.length + f.message.length + comment.length + (f.decodedMnemonic !== null ? f.decodedMnemonic.length : 0) + 128;
    if (problems.length >= MAX_WASM_LINT_FINDINGS || outputChars + est > MAX_WASM_LINT_OUTPUT_CHARS) {
      problemsCapped = true;
      problems.push({
        severity: "problem",
        code: "wasm-lint-budget",
        message: `lint problem output capped at ${String(MAX_WASM_LINT_FINDINGS)} items / ${String(MAX_WASM_LINT_OUTPUT_CHARS)} bytes`,
        line: f.line,
        offset: f.offset,
        authorComment: "",
        decodedMnemonic: null,
        instructionOffset: f.instructionOffset,
      });
      return;
    }
    outputChars += est;
    problems.push({ ...f, authorComment: comment });
  };

  const pushLintAdvisory = (f: LintFinding): void => {
    if (advisoriesCapped) return;
    const comment = commentedAdvisoryLines.has(f.line) ? "" : boundedComment(f.authorComment);
    if (comment.length > 0) commentedAdvisoryLines.add(f.line);
    const est = f.code.length + f.message.length + comment.length + (f.decodedMnemonic !== null ? f.decodedMnemonic.length : 0) + 128;
    if (advisories.length >= MAX_WASM_LINT_FINDINGS || outputChars + est > MAX_WASM_LINT_OUTPUT_CHARS) {
      advisoriesCapped = true;
      return;
    }
    outputChars += est;
    advisories.push({ ...f, authorComment: comment });
  };

  for (let i = 0; i < offsets.problems.length; i++) {
    const p = offsets.problems[i]!;
    pushLintProblem({
      severity: "problem",
      code: p.code,
      message: p.message,
      line: p.line,
      offset: p.offset,
      authorComment: p.authorComment,
      decodedMnemonic: null,
      instructionOffset: p.offset,
    });
  }

  let totalInstructions = 0;
  let workRemaining = MAX_WASM_HEX_WORK;
  for (let si = 0; si < decoded.spans.length; si++) {
    const entry = decoded.spans[si]!;
    totalInstructions += entry.insns.length;

    // Group instructions by source line using an advancing O(N) cursor (with O(log N) fallback).
    const insnsByLine = new Map<number, WasmInsn[]>();
    let lineCursor = 0;
    const lines = entry.span.lines;
    for (let k = 0; k < entry.insns.length; k++) {
      workRemaining -= 1;
      if (workRemaining < 0) {
        return {
          ok: false,
          code: "wasm-lint-budget",
          message: `lint work budget (${String(MAX_WASM_HEX_WORK)}) exceeded`,
          line: null,
        };
      }
      const insn = entry.insns[k]!;
      const absOff = entry.span.startByte + insn.offset;
      while (lineCursor < lines.length && lines[lineCursor]!.endByte <= absOff) {
        lineCursor += 1;
      }
      let rec: SourceLine | null = null;
      if (lineCursor < lines.length && lines[lineCursor]!.startByte <= absOff && absOff < lines[lineCursor]!.endByte) {
        rec = lines[lineCursor]!;
      } else {
        rec = findLineForAbsOffset(entry.span, absOff);
      }
      if (rec === null) continue;
      let list = insnsByLine.get(rec.line);
      if (list === undefined) {
        list = [];
        insnsByLine.set(rec.line, list);
      }
      list.push(insn);
    }

    for (let li = 0; li < entry.span.lines.length; li++) {
      const record = entry.span.lines[li]!;
      const lineInsns = insnsByLine.get(record.line);
      if (lineInsns === undefined || lineInsns.length === 0) continue;

      // Problem: 0xfe atomic memory ops require exact natural alignment (align === log2(width)).
      for (let k = 0; k < lineInsns.length; k++) {
        if (problemsCapped) break;
        const insn = lineInsns[k]!;
        if (insn.opcode === 0xfe && insn.subOpcode !== null && insn.imm.kind === "memarg") {
          const wantAlign = expectedAtomicAlign(insn.subOpcode);
          if (wantAlign !== null && insn.imm.align !== wantAlign) {
            pushLintProblem({
              severity: "problem",
              code: "wasm-atomic-alignment-mismatch",
              message:
                insn.mnemonic +
                " requires exact natural alignment " +
                String(wantAlign) +
                ", got " +
                String(insn.imm.align),
              line: record.line,
              offset: origin + record.startByte,
              authorComment: record.comment,
              decodedMnemonic: insn.mnemonic,
              instructionOffset: origin + entry.span.startByte + insn.offset,
            });
          }
        }
      }

      // Advisory: non-minimal LEB128 immediate encodings.
      for (let k = 0; k < lineInsns.length; k++) {
        if (advisoriesCapped) break;
        const insn = lineInsns[k]!;
        const reason = nonMinimalLebReason(insn);
        if (reason !== null) {
          pushLintAdvisory({
            severity: "advisory",
            code: "long-encoding",
            message: reason,
            line: record.line,
            offset: origin + record.startByte,
            authorComment: record.comment,
            decodedMnemonic: insn.mnemonic,
            instructionOffset: origin + entry.span.startByte + insn.offset,
          });
        }
      }

      // Comment-vs-bytes disagreement check (single-instruction lines).
      if (lineInsns.length !== 1) continue;
      const insn = lineInsns[0]!;
      const comment = record.comment.trim();
      if (comment === "") continue;
      const words = comment.split(/\s+/);
      const firstWord = (words[0] as string).toLowerCase();
      if (!isWasmMnemonicWord(firstWord)) continue;

      const insnOff = origin + entry.span.startByte + insn.offset;
      if (firstWord !== insn.mnemonic) {
        pushLintProblem({
          severity: "problem",
          code: "comment-disagreement",
          message:
            'comment names "' + firstWord + '", but bytes decode as "' + insn.mnemonic + '"',
          line: record.line,
          offset: origin + record.startByte,
          authorComment: record.comment,
          decodedMnemonic: insn.mnemonic,
          instructionOffset: insnOff,
        });
        continue;
      }

      // Compare single numeric immediate when the comment writes one right after the mnemonic.
      if (words.length >= 2) {
        const secondNum = parseCommentInt(words[1] as string);
        if (secondNum !== null) {
          if (insn.imm.kind === "u32" && insn.opcode !== 0x0c && insn.opcode !== 0x0d && secondNum !== insn.imm.value) {
            pushLintProblem({
              severity: "problem",
              code: "comment-disagreement",
              message:
                "comment writes " +
                insn.mnemonic +
                " " +
                String(secondNum) +
                ", but bytes encode " +
                String(insn.imm.value),
              line: record.line,
              offset: origin + record.startByte,
              authorComment: record.comment,
              decodedMnemonic: insn.mnemonic,
              instructionOffset: insnOff,
            });
          } else if (insn.imm.kind === "i32" && (secondNum | 0) !== (insn.imm.value | 0)) {
            pushLintProblem({
              severity: "problem",
              code: "comment-disagreement",
              message:
                "comment writes i32.const " +
                String(secondNum) +
                ", but bytes encode " +
                String(insn.imm.value),
              line: record.line,
              offset: origin + record.startByte,
              authorComment: record.comment,
              decodedMnemonic: insn.mnemonic,
              instructionOffset: insnOff,
            });
          } else if (insn.imm.kind === "lane" && secondNum !== insn.imm.lane) {
            pushLintProblem({
              severity: "problem",
              code: "comment-disagreement",
              message:
                "comment writes " +
                insn.mnemonic +
                " " +
                String(secondNum) +
                ", but bytes encode lane " +
                String(insn.imm.lane),
              line: record.line,
              offset: origin + record.startByte,
              authorComment: record.comment,
              decodedMnemonic: insn.mnemonic,
              instructionOffset: insnOff,
            });
          }
        }
      }
    }
  }

  problems.sort((a, b) => (a.line !== b.line ? a.line - b.line : a.instructionOffset - b.instructionOffset));
  advisories.sort((a, b) => (a.line !== b.line ? a.line - b.line : a.instructionOffset - b.instructionOffset));

  const codes: string[] = [];
  for (let i = 0; i < problems.length; i++) {
    const c = problems[i]!.code;
    if (codes.indexOf(c) < 0) codes.push(c);
  }

  const report: LintReport = {
    file: offsets.file,
    base: offsets.base,
    base_pinned: offsets.base_pinned,
    lines: offsets.lines,
    rulers: offsets.rulers,
    code_lines: offsets.code_lines,
    data_lines: offsets.data_lines,
    labels: offsets.labels,
    branches: offsets.branches,
    targets_checked: offsets.targets_checked,
    instructions: totalInstructions,
    problems,
    advisories,
    advisories_truncated: advisoriesCapped ? true : undefined,
    codes,
  };
  return { ok: true, report };
}

export type WasmOffsetProposal =
  | {
      ok: true;
      code: "proposed";
      target: string;
      at: number;
      old_length: number;
      new_length: number;
      delta: number;
      relocations: [];
      shifted_instructions: { old_offset: number; new_offset: number; mnemonic: string; bytes_hex: string }[];
      proposed_hex: string;
      diff: string;
    }
  | { ok: false; code: string; message: string; offset: number | null };

function controlDepthDelta(insns: readonly WasmInsn[]): number {
  let delta = 0;
  for (let i = 0; i < insns.length; i++) {
    const op = insns[i]!.opcode;
    if (op === 0x02 || op === 0x03 || op === 0x04) delta += 1;
    else if (op === 0x0b) delta -= 1;
  }
  return delta;
}

/**
 * Read-only length-change proposal for a WebAssembly instruction span.
 * Verifies `--at` lands on an instruction boundary, checks `--expected` matches the span,
 * rejects unbalanced control-depth changes, decodes and cross-checks the resulting bytes,
 * and reports shifted instruction offsets (zero byte-displacement relocations needed since
 * WebAssembly branches use lexical block depths).
 */
export function proposeWasmOffsets(
  bytes: readonly number[],
  atOffset: number,
  expected: readonly number[],
  replacement: readonly number[],
  target: string,
  allowSimd: boolean = true,
  features: WasmFeatureSet = EMPTY_WASM_FEATURES,
): WasmOffsetProposal {
  const normFeatures = normalizeWasmFeatures(features);
  const memory64 = target === "wasm64" || target === "wasm64-threads" || isWasm64Target(target);
  const threads = target === "wasm32-threads" || target === "wasm64-threads" || isWasmThreadsTarget(target);
  if (atOffset < 0 || atOffset > bytes.length || atOffset + expected.length > bytes.length) {
    return {
      ok: false,
      code: "offset-out-of-range",
      message: `span [${String(atOffset)}, ${String(atOffset + expected.length)}) is outside window of ${String(bytes.length)} bytes`,
      offset: atOffset,
    };
  }
  for (let i = 0; i < expected.length; i++) {
    if (bytes[atOffset + i] !== expected[i]) {
      return {
        ok: false,
        code: "expected-mismatch",
        message: `bytes at offset ${String(atOffset)} do not match --expected`,
        offset: atOffset + i,
      };
    }
  }

  const origDec = decodeWasmInstructions(bytes, { simd: allowSimd, memory64, threads, features: normFeatures, requireEnd: false });
  if (origDec.ok === false) {
    return { ok: false, code: origDec.code, message: origDec.message, offset: origDec.offset };
  }
  const origCheck = crossCheckWasmInstructions(bytes, origDec.insns, {
    simd: allowSimd,
    memory64,
    threads,
    features: normFeatures,
    requireEnd: false,
  });
  if (origCheck.ok === false) {
    return { ok: false, code: origCheck.code, message: origCheck.message, offset: null };
  }

  // Verify `atOffset` and `atOffset + expected.length` lie on instruction boundaries.
  const boundaries = new Set<number>();
  boundaries.add(0);
  for (let i = 0; i < origDec.insns.length; i++) {
    const insn = origDec.insns[i]!;
    boundaries.add(insn.offset);
    boundaries.add(insn.offset + insn.length);
  }
  if (!boundaries.has(atOffset)) {
    return {
      ok: false,
      code: "unaligned-offset",
      message: `offset ${String(atOffset)} falls inside a WebAssembly instruction`,
      offset: atOffset,
    };
  }
  if (!boundaries.has(atOffset + expected.length)) {
    return {
      ok: false,
      code: "unaligned-offset",
      message: `span end ${String(atOffset + expected.length)} falls inside a WebAssembly instruction`,
      offset: atOffset + expected.length,
    };
  }

  // Check control-depth balance between expected and replacement spans.
  const expDec = decodeWasmInstructions(expected, { simd: allowSimd, memory64, threads, features: normFeatures, requireEnd: false });
  const repDec = decodeWasmInstructions(replacement, { simd: allowSimd, memory64, threads, features: normFeatures, requireEnd: false });
  if (expDec.ok === false) {
    return { ok: false, code: expDec.code, message: expDec.message, offset: atOffset + expDec.offset };
  }
  if (repDec.ok === false) {
    return { ok: false, code: repDec.code, message: repDec.message, offset: atOffset + repDec.offset };
  }
  if (controlDepthDelta(expDec.insns) !== controlDepthDelta(repDec.insns)) {
    return {
      ok: false,
      code: "control-depth-mismatch",
      message: "replacement changes structured block nesting depth relative to expected span",
      offset: atOffset,
    };
  }

  const proposed: number[] = [];
  for (let i = 0; i < atOffset; i++) proposed.push(bytes[i] as number);
  for (let i = 0; i < replacement.length; i++) proposed.push(replacement[i] as number);
  for (let i = atOffset + expected.length; i < bytes.length; i++) proposed.push(bytes[i] as number);

  const propDec = decodeWasmInstructions(proposed, { simd: allowSimd, memory64, threads, features: normFeatures, requireEnd: false });
  if (propDec.ok === false) {
    return { ok: false, code: propDec.code, message: propDec.message, offset: propDec.offset };
  }
  const propCheck = crossCheckWasmInstructions(proposed, propDec.insns, {
    simd: allowSimd,
    memory64,
    threads,
    features: normFeatures,
    requireEnd: false,
  });
  if (propCheck.ok === false) {
    return { ok: false, code: propCheck.code, message: propCheck.message, offset: null };
  }

  // Verify structured control nesting across the entire proposed stream: never close past
  // the outer function frame (`openStack.length === 0`) with trailing instructions after it,
  // and reject `else` (`0x05`) without a matching open `if` (`0x04`).
  {
    const openStack: number[] = [0x00];
    let closedAt = -1;
    for (let i = 0; i < propDec.insns.length; i++) {
      const insn = propDec.insns[i]!;
      if (closedAt >= 0) {
        return {
          ok: false,
          code: "control-depth-mismatch",
          message: "replacement closes the outer block early, leaving trailing instructions after end",
          offset: insn.offset,
        };
      }
      const op = insn.opcode;
      if (op === 0x02 || op === 0x03 || op === 0x04) {
        openStack.push(op);
      } else if (op === 0x05) {
        if (openStack.length === 0 || openStack[openStack.length - 1] !== 0x04) {
          return {
            ok: false,
            code: "control-depth-mismatch",
            message: "replacement introduces an else without a matching if",
            offset: insn.offset,
          };
        }
        openStack[openStack.length - 1] = 0x05;
      } else if (op === 0x0b) {
        openStack.pop();
        if (openStack.length === 0) {
          closedAt = insn.offset;
        }
      }
    }
  }

  const delta = replacement.length - expected.length;
  const shifted: { old_offset: number; new_offset: number; mnemonic: string; bytes_hex: string }[] = [];
  for (let i = 0; i < origDec.insns.length; i++) {
    const insn = origDec.insns[i]!;
    if (insn.offset >= atOffset + expected.length) {
      shifted.push({
        old_offset: insn.offset,
        new_offset: insn.offset + delta,
        mnemonic: insn.mnemonic,
        bytes_hex: insn.bytesHex,
      });
    }
  }

  const diffLines: string[] = [
    "--- before",
    "+++ after",
    `@@ -${at(atOffset)},${String(expected.length)} +${at(atOffset)},${String(replacement.length)} @@`,
  ];
  if (expected.length > 0) {
    diffLines.push("-" + at(atOffset) + ": " + sliceHex(bytes, atOffset, atOffset + expected.length));
  }
  if (replacement.length > 0) {
    diffLines.push("+" + at(atOffset) + ": " + toHex(replacement));
  }

  return {
    ok: true,
    code: "proposed",
    target,
    at: atOffset,
    old_length: expected.length,
    new_length: replacement.length,
    delta,
    relocations: [],
    shifted_instructions: shifted,
    proposed_hex: toHex(proposed),
    diff: diffLines.join("\n"),
  };
}
