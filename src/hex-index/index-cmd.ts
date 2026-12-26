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
  disasmTruncated?: boolean;
} & FileIndexSummary;

export type IndexResult = IndexReport | AnalyzeFailure;

export const DEFAULT_RAW_INDEX_LIMIT = 200;
export const MAX_RAW_INDEX_LIMIT = 2000;
export const MAX_INDEX_DISASM_INSNS = 10_000;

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
    if (r.disasm !== undefined) {
      for (let j = 0; j < r.disasm.length; j++) {
        lines.push("  " + (r.disasm[j] as string));
      }
    }
  }
  if (report.disasmTruncated === true) {
    lines.push(`# ... disassembly truncated at ${String(MAX_INDEX_DISASM_INSNS)} instructions`);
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
  withDisasm: boolean = false,
  wasmFeatures?: WasmFeatureSet,
  disasmRoutineLimit?: number,
  maxDisasmInsns: number = MAX_INDEX_DISASM_INSNS,
): IndexResult {
  const analyzed = analyzeHexText(text, file, target, base, undefined, wasmFeatures);
  if (analyzed.ok === false) {
    return analyzed;
  }
  const summary = analyzed.analyzed.summary;
  let routines = summary.routines;
  let disasmTruncated = false;
  if (withDisasm) {
    const maxRoutines =
      disasmRoutineLimit !== undefined && disasmRoutineLimit >= 0 && disasmRoutineLimit < summary.routines.length
        ? disasmRoutineLimit
        : summary.routines.length;
    const cap = maxDisasmInsns >= 0 ? maxDisasmInsns : MAX_INDEX_DISASM_INSNS;
    const disasmByIdx: string[][] = [];
    for (let i = 0; i < maxRoutines; i++) {
      disasmByIdx.push([]);
    }
    const insns = analyzed.analyzed.instructions;
    let totalEmitted = 0;
    for (let i = 0; i < insns.length; i++) {
      const ins = insns[i]!;
      const ri = ins.routineIndex;
      if (ri < 0 || ri >= maxRoutines) {
        continue;
      }
      if (totalEmitted >= cap) {
        disasmTruncated = true;
        continue;
      }
      const line = "0x" + ins.offset.toString(16) + ": " + ins.disasm;
      (disasmByIdx[ri] as string[]).push(line);
      totalEmitted += 1;
    }
    routines = [];
    for (let i = 0; i < summary.routines.length; i++) {
      const r = summary.routines[i]!;
      if (i < maxRoutines) {
        routines.push({
          ...r,
          disasm: disasmByIdx[i] as string[],
        });
      } else {
        routines.push(r);
      }
    }
  }
  const payloadSummary = withDisasm ? { ...summary, routines } : summary;
  const serialized = JSON.stringify(payloadSummary);
  const report: IndexReport = {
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
    routines,
  };
  if (disasmTruncated) {
    report.disasmTruncated = true;
  }
  return report;
}
