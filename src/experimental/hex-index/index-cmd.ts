/**
 * `zero --experimental=hex-index index`: read-only routine index for a `.hex` file.
 *
 * Emits one entry per routine with its line/byte span, token count, callers, callees,
 * registers, stack effect, memory accesses, and syscalls touched.
 */
import { analyzeHexText } from "./analyze.ts";
import { estimateTokens } from "./tokens.ts";
import type { AnalyzeFailure, FileIndexSummary, HexIndexArchId } from "./types.ts";

export type IndexReport = {
  ok: true;
  indexTokens: number;
} & FileIndexSummary;

export type IndexResult = IndexReport | AnalyzeFailure;

export function buildHexIndex(
  text: string,
  file: string,
  target: HexIndexArchId,
  base: number | null = null,
): IndexResult {
  const analyzed = analyzeHexText(text, file, target, base);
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
