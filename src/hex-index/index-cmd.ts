/**
 * `zero --experimental=hex-index index`: read-only routine index for a `.hex` file.
 *
 * Emits one entry per routine with its line/byte span, token count, callers, callees,
 * registers, stack effect, memory accesses, and syscalls touched.
 */
import { analyzeHexText } from "./analyze.ts";
import type { WasmFeatureSet } from "../wasm/types.ts";
import { estimateTokens } from "./tokens.ts";
import type { AnalyzeFailure, FileIndexSummary, HexIndexArchId } from "./types.ts";

export type IndexReport = {
  ok: true;
  indexTokens: number;
} & FileIndexSummary;

export type IndexResult = IndexReport | AnalyzeFailure;

export const DEFAULT_RAW_INDEX_LIMIT = 200;
export const MAX_RAW_INDEX_LIMIT = 2000;

export function formatIndexRaw(report: IndexReport, limit: number = DEFAULT_RAW_INDEX_LIMIT): string {
  const total = report.routines.length;
  const shown = limit < total ? limit : total;
  const header =
    shown < total
      ? `# ${report.file} (${report.target}, ${String(shown)}/${String(total)} routines, ${String(report.totalLines)} lines, ${String(report.totalBytes)} bytes)`
      : `# ${report.file} (${report.target}, ${String(total)} routines, ${String(report.totalLines)} lines, ${String(report.totalBytes)} bytes)`;
  const lines: string[] = [header];
  for (let i = 0; i < shown; i++) {
    const r = report.routines[i]!;
    lines.push(
      `${String(r.span.startLine)}-${String(r.span.endLine)} ${String(r.span.bytes)} ${r.name}`,
    );
  }
  if (shown < total) {
    lines.push(`# ... ${String(total - shown)} more routines (pass --limit ${String(total)} for all)`);
  }
  return lines.join("\n");
}

export function buildHexIndex(
  text: string,
  file: string,
  target: HexIndexArchId,
  base: number | null = null,
  wasmFeatures?: WasmFeatureSet,
): IndexResult {
  const analyzed = analyzeHexText(text, file, target, base, undefined, wasmFeatures);
  if (analyzed.ok === false) {
    return analyzed;
  }
  const summary = analyzed.analyzed.summary;
  const serialized = JSON.stringify(summary);
  return {
    ok: true,
    indexTokens: estimateTokens(serialized),
    file: summary.file,
    target: summary.target,
    base: summary.base,
    basePinned: summary.basePinned,
    totalLines: summary.totalLines,
    totalBytes: summary.totalBytes,
    totalChars: summary.totalChars,
    totalTokens: summary.totalTokens,
    codeBytes: summary.codeBytes,
    dataBytes: summary.dataBytes,
    routineCount: summary.routineCount,
    routines: summary.routines,
  };
}
