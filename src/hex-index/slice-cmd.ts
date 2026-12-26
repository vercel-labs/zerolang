/**
 * `zero --experimental=hex-index slice`: extract a single routine, label block, line range,
 * or byte-offset range from a `.hex` file without loading the whole file.
 *
 * Read-only: emits the exact unmodified lines and optional decoded mnemonics. Never writes
 * or moves any byte.
 */
import { sliceHex } from "../verify/bytes.ts";
import { splitComment } from "../verify/parse-hex.ts";
import { analyzeHexText } from "./analyze.ts";
import type { WasmFeatureSet } from "../wasm/types.ts";
import { parseNonNegativeOffset } from "./parse.ts";
import { estimateTokens } from "./tokens.ts";
import type {
  AnalyzeFailure,
  HexIndexArchId,
  IndexedInstruction,
  RoutineEntry,
  SliceLine,
  SliceReport,
} from "./types.ts";

export const MAX_SLICE_CONTEXT = 50;

export type SliceSelector =
  | { kind: "routine"; value: string }
  | { kind: "label"; value: string }
  | { kind: "lines"; startLine: number; endLine: number; raw: string }
  | { kind: "range"; startOffset: number; endOffset: number; raw: string };

export type SliceOptions = {
  selector: SliceSelector;
  context: number;
  withDisasm: boolean;
  base: number | null;
};

export type SliceResult = SliceReport | AnalyzeFailure;

export function parseLineRangeSpec(text: string): { startLine: number; endLine: number } | null {
  const trimmed = text.trim();
  const sep = trimmed.indexOf("..");
  if (sep >= 0) {
    const left = trimmed.slice(0, sep).trim();
    const right = trimmed.slice(sep + 2).trim();
    if (/^[0-9]+$/.test(left) === false || /^[0-9]+$/.test(right) === false) {
      return null;
    }
    const startLine = parseInt(left, 10);
    const endLine = parseInt(right, 10);
    if (startLine < 1 || endLine < startLine) return null;
    return { startLine, endLine };
  }
  const dash = trimmed.indexOf("-");
  if (dash > 0) {
    const left = trimmed.slice(0, dash).trim();
    const right = trimmed.slice(dash + 1).trim();
    if (/^[0-9]+$/.test(left) === false || /^[0-9]+$/.test(right) === false) {
      return null;
    }
    const startLine = parseInt(left, 10);
    const endLine = parseInt(right, 10);
    if (startLine < 1 || endLine < startLine) return null;
    return { startLine, endLine };
  }
  if (/^[0-9]+$/.test(trimmed)) {
    const line = parseInt(trimmed, 10);
    if (line < 1) return null;
    return { startLine: line, endLine: line };
  }
  return null;
}

export function parseByteRangeSpec(
  text: string,
): { startOffset: number; endOffset: number } | null {
  const trimmed = text.trim();
  const sep = trimmed.indexOf("..");
  if (sep < 0) {
    return null;
  }
  const left = trimmed.slice(0, sep).trim();
  const right = trimmed.slice(sep + 2).trim();
  const startOffset = parseNonNegativeOffset(left);
  const endOffset = parseNonNegativeOffset(right);
  if (startOffset === null || endOffset === null || endOffset <= startOffset) {
    return null;
  }
  return { startOffset, endOffset };
}

function findRoutineByName(routines: readonly RoutineEntry[], name: string): RoutineEntry | null {
  for (let i = 0; i < routines.length; i++) {
    const r = routines[i] as RoutineEntry;
    if (r.name === name) {
      return r;
    }
    for (let e = 0; e < r.exports.length; e++) {
      if (r.exports[e] === name) {
        return r;
      }
    }
  }
  return null;
}

export function sliceHexText(
  text: string,
  file: string,
  target: HexIndexArchId,
  options: SliceOptions,
  wasmFeatures?: WasmFeatureSet,
): SliceResult {
  const analyzedRes = analyzeHexText(text, file, target, options.base, undefined, wasmFeatures);
  if (analyzedRes.ok === false) {
    return analyzedRes;
  }
  const analyzed = analyzedRes.analyzed;
  const routines = analyzed.summary.routines;
  const totalLines = analyzed.sourceLines.length;
  const origin = analyzed.origin;

  let startLine = 1;
  let endLine = totalLines;
  let matchedRoutine: RoutineEntry | null = null;
  let selectorValue = "";

  if (options.selector.kind === "routine") {
    selectorValue = options.selector.value;
    const found = findRoutineByName(routines, options.selector.value);
    if (found === null) {
      return {
        ok: false,
        code: "routine-not-found",
        message: `no routine named "${options.selector.value}" in ${file}`,
        line: null,
        offset: null,
      };
    }
    matchedRoutine = found;
    startLine = found.span.startLine;
    endLine = found.span.endLine;
  } else if (options.selector.kind === "label") {
    selectorValue = options.selector.value;
    const asRoutine = findRoutineByName(routines, options.selector.value);
    if (asRoutine !== null) {
      matchedRoutine = asRoutine;
      startLine = asRoutine.span.startLine;
      endLine = asRoutine.span.endLine;
    } else {
      // Look for an internal label line across the source.
      let foundLine = -1;
      let nextLabelLine = -1;
      const needle = options.selector.value;
      for (let l = 1; l <= totalLines; l++) {
        const raw = analyzed.sourceLines[l - 1] as string;
        const ann = splitComment(raw).comment;
        if (ann.length === 0) continue;
        const colon = ann.indexOf(":");
        if (colon <= 0) continue;
        const head = ann.slice(0, colon).trim();
        if (head === "data" || head === "code" || head === "word-order") continue;
        if (foundLine < 0) {
          if (head === needle) {
            foundLine = l;
          }
        } else if (/^[A-Za-z_.][A-Za-z0-9_.]*$/.test(head)) {
          nextLabelLine = l;
          break;
        }
      }
      if (foundLine < 0) {
        return {
          ok: false,
          code: "label-not-found",
          message: `no label named "${needle}" in ${file}`,
          line: null,
          offset: null,
        };
      }
      startLine = foundLine;
      // Bound endLine to either the next label or the enclosing routine's endLine.
      endLine = nextLabelLine > foundLine ? nextLabelLine - 1 : totalLines;
      for (let r = 0; r < routines.length; r++) {
        const entry = routines[r] as RoutineEntry;
        if (foundLine >= entry.span.startLine && foundLine <= entry.span.endLine) {
          if (entry.span.endLine < endLine) {
            endLine = entry.span.endLine;
          }
          break;
        }
      }
    }
  } else if (options.selector.kind === "lines") {
    selectorValue = options.selector.raw;
    if (options.selector.startLine > totalLines) {
      return {
        ok: false,
        code: "range-out-of-bounds",
        message: `start line ${String(options.selector.startLine)} exceeds file length (${String(totalLines)} lines)`,
        line: null,
        offset: null,
      };
    }
    startLine = options.selector.startLine;
    endLine = options.selector.endLine > totalLines ? totalLines : options.selector.endLine;
  } else {
    selectorValue = options.selector.raw;
    const reqStart = options.selector.startOffset;
    const reqEnd = options.selector.endOffset;
    const fileStart = origin;
    const fileEnd = origin + analyzed.bytes.length;
    if (reqStart >= fileEnd || reqEnd <= fileStart) {
      return {
        ok: false,
        code: "range-out-of-bounds",
        message: `byte range ${options.selector.raw} does not overlap file byte span 0x${fileStart.toString(16)}..0x${fileEnd.toString(16)}`,
        line: null,
        offset: reqStart,
      };
    }
    let firstLine = -1;
    let lastLine = -1;
    for (let i = 0; i < analyzed.lineNumbers.length; i++) {
      const lStart = origin + (analyzed.lineByOffsetStart[i] as number);
      const lEnd = origin + (analyzed.lineByOffsetEnd[i] as number);
      if (lEnd <= reqStart || lStart >= reqEnd) continue;
      const lineNo = analyzed.lineNumbers[i] as number;
      if (firstLine < 0 || lineNo < firstLine) firstLine = lineNo;
      if (lineNo > lastLine) lastLine = lineNo;
    }
    if (firstLine < 0) {
      return {
        ok: false,
        code: "range-out-of-bounds",
        message: `no source lines overlap byte range ${options.selector.raw}`,
        line: null,
        offset: reqStart,
      };
    }
    startLine = firstLine;
    endLine = lastLine;
  }

  // Apply optional context radius, clamped to file bounds.
  const ctx = options.context > 0 ? options.context : 0;
  const effectiveStart = startLine - ctx > 1 ? startLine - ctx : 1;
  const effectiveEnd = endLine + ctx < totalLines ? endLine + ctx : totalLines;

  // Build quick lookup from 1-based line number -> byte metadata & decoded mnemonics.
  const lineMeta = new Map<
    number,
    {
      startByte: number;
      endByte: number;
      spanKind: "code" | "data";
      label: string | null;
      comment: string;
    }
  >();
  for (let i = 0; i < analyzed.lineNumbers.length; i++) {
    lineMeta.set(analyzed.lineNumbers[i] as number, {
      startByte: analyzed.lineByOffsetStart[i] as number,
      endByte: analyzed.lineByOffsetEnd[i] as number,
      spanKind: analyzed.lineSpanKinds[i] as "code" | "data",
      label: analyzed.lineLabels[i] ?? null,
      comment: analyzed.lineComments[i] as string,
    });
  }

  const disasmByLine = new Map<number, string[]>();
  if (options.withDisasm) {
    for (let i = 0; i < analyzed.instructions.length; i++) {
      const insn = analyzed.instructions[i] as IndexedInstruction;
      if (insn.line < effectiveStart || insn.line > effectiveEnd) continue;
      const list = disasmByLine.get(insn.line);
      if (list === undefined) {
        disasmByLine.set(insn.line, [insn.mnemonic]);
      } else {
        list.push(insn.mnemonic);
      }
    }
  }

  const sliceLines: SliceLine[] = [];
  const rawChunks: string[] = [];
  let minOffset = -1;
  let maxOffset = -1;
  let byteCount = 0;

  for (let l = effectiveStart; l <= effectiveEnd; l++) {
    const rawText = analyzed.sourceLines[l - 1] as string;
    rawChunks.push(rawText);
    const meta = lineMeta.get(l);
    const startOff = meta !== undefined ? origin + meta.startByte : origin;
    const endOff = meta !== undefined ? origin + meta.endByte : origin;
    if (meta !== undefined && meta.endByte > meta.startByte) {
      if (minOffset < 0 || startOff < minOffset) minOffset = startOff;
      if (endOff > maxOffset) maxOffset = endOff;
      byteCount += meta.endByte - meta.startByte;
    }
    const disasm = disasmByLine.get(l);
    if (options.withDisasm) {
      sliceLines.push({
        line: l,
        offset: startOff,
        endOffset: endOff,
        spanKind: meta !== undefined ? meta.spanKind : "code",
        label: meta !== undefined ? meta.label : null,
        bytesHex:
          meta !== undefined && meta.endByte > meta.startByte
            ? sliceHex(analyzed.bytes, meta.startByte, meta.endByte)
            : "",
        comment: meta !== undefined ? meta.comment : "",
        decoded: disasm !== undefined ? disasm.join("; ") : null,
      });
    }
  }

  // Collect all routines overlapping [effectiveStart, effectiveEnd].
  const overlappingRoutines: string[] = [];
  for (let r = 0; r < routines.length; r++) {
    const entry = routines[r] as RoutineEntry;
    if (entry.span.endLine < effectiveStart || entry.span.startLine > effectiveEnd) {
      continue;
    }
    overlappingRoutines.push(entry.name);
  }

  const sliceText = rawChunks.join("\n");
  const sliceTokens = estimateTokens(sliceText);

  const report: SliceReport = {
    ok: true,
    file: analyzed.summary.file,
    target: analyzed.summary.target,
    base: analyzed.summary.base,
    selector: {
      kind: options.selector.kind,
      value: selectorValue,
    },
    routine: matchedRoutine,
    routines: overlappingRoutines,
    span: {
      startLine: effectiveStart,
      endLine: effectiveEnd,
      startOffset: minOffset >= 0 ? minOffset : origin,
      endOffset: maxOffset >= 0 ? maxOffset : origin,
      bytes: byteCount,
      lineCount: effectiveEnd - effectiveStart + 1,
    },
    tokens: sliceTokens,
    fileTokens: analyzed.summary.totalTokens,
    text: sliceText,
  };
  if (options.withDisasm) {
    report.lines = sliceLines;
  }
  return report;
}
