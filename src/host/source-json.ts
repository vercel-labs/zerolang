/**
 * The additive source JSON a diagnostic carries.
 *
 * A fault, a refusal, or a profile sample arrives with a byte offset. This module turns
 * that offset into the place a person would look: the file, the line, the label the line
 * defines or sits under, the author comment, and a few lines of context. Nothing here
 * decodes a byte, and no field is a mnemonic: `authorComment` is the author's own text,
 * labeled as such.
 *
 * The shape is fixed and always present, so a reader never has to test for a missing key:
 *
 *   { file, line, label, rangeId, offset, authorComment, contextLines, fromLabelLine }
 *
 * `line` is null when no line of the source holds the offset, and then every other
 * descriptive field is empty.
 */
import { lineAtOffset, type ByteSourceMap, type SourceLine } from "../verify/source-map.ts";

export type SourceContextLine = {
  line: number;
  /** The source line as written, without its line terminator. */
  text: string;
};

export type SourceContext = {
  file: string;
  line: number | null;
  label: string | null;
  /** The project range the bytes came from, when the caller names one. */
  rangeId: string | null;
  offset: number;
  authorComment: string;
  contextLines: SourceContextLine[];
  /** True when the label comes from a line of its own rather than the line with bytes. */
  fromLabelLine: boolean;
};

/** How many lines of context a source JSON carries on each side of the reported line. */
export const CONTEXT_RADIUS: number = 1;

/** The label a line of the source defines at `offset`, including a line with no bytes. */
function labelLineAt(map: ByteSourceMap, offset: number): SourceLine | null {
  for (const record of map.lines) {
    if (record.label !== null && record.startByte === offset && record.endByte === offset) {
      return record;
    }
  }
  return null;
}

export function sourceForOffset(map: ByteSourceMap, offset: number, rangeId: string | null = null): SourceContext {
  const empty: SourceContext = {
    file: map.file,
    line: null,
    label: null,
    rangeId,
    offset,
    authorComment: "",
    contextLines: [],
    fromLabelLine: false,
  };
  const held: SourceLine | null = lineAtOffset(map, offset);
  const separate: SourceLine | null = labelLineAt(map, offset);
  if (held === null && separate === null) return empty;

  const lineNumber: number | null = held !== null ? held.line : separate !== null ? (separate as SourceLine).line : null;
  const own: string | null = held !== null ? held.label : null;
  const label: string | null = own !== null ? own : separate !== null ? (separate as SourceLine).label : null;
  const comment: string =
    held !== null && held.comment !== "" ? held.comment : separate !== null ? (separate as SourceLine).comment : "";
  if (lineNumber === null) return empty;

  const contextLines: SourceContextLine[] = [];
  const first: number = lineNumber - CONTEXT_RADIUS;
  const last: number = lineNumber + CONTEXT_RADIUS;
  for (let line = first; line <= last; line++) {
    if (line < 1 || line > map.sourceLines.length) continue;
    contextLines.push({ line, text: map.sourceLines[line - 1] as string });
  }

  return {
    file: map.file,
    line: lineNumber,
    label,
    rangeId,
    offset,
    authorComment: comment,
    contextLines,
    fromLabelLine: own === null && separate !== null,
  };
}
