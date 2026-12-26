/**
 * `zero --experimental=hex-index search`: structured read-only search over a `.hex` file.
 *
 * Supports filtering by text query, label/routine name, decoded mnemonic, exact byte
 * pattern, canonical register/local/global, syscall name or number, callers, callees,
 * and author comments without reading the entire file into context.
 */
import { archById, archNormalizeReg } from "../arch/descriptor.ts";
import { sliceHex } from "../verify/bytes.ts";
import { splitComment } from "../verify/parse-hex.ts";
import type { WasmFeatureSet } from "../wasm/types.ts";
import {
  analyzeHexText,
  findByteLineIdxFromAnalyzed,
  routineNameForLine,
  routineNameForOffset,
} from "./analyze.ts";
import { estimateTokens } from "./tokens.ts";
import type {
  AnalyzeFailure,
  AnalyzedFile,
  HexIndexArchId,
  IndexedInstruction,
  RoutineEntry,
  SearchContextLine,
  SearchMatch,
  SearchReport,
} from "./types.ts";

export const DEFAULT_SEARCH_LIMIT = 50;
export const MAX_SEARCH_LIMIT = 500;
export const MAX_SEARCH_CONTEXT = 20;

export type SearchQuery = {
  query: string | null;
  label: string | null;
  mnemonic: string | null;
  bytes: number[] | null;
  reg: string | null;
  syscall: string | null;
  calls: string | null;
  calledBy: string | null;
  comment: string | null;
  readsMem?: boolean;
  writesMem?: boolean;
  limit: number;
  context: number;
};

export type SearchResult = SearchReport | AnalyzeFailure;

export function parseBytePattern(text: string): number[] | null {
  const tokens = text.trim().split(/\s+/);
  const out: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i] as string;
    if (tok.length === 0) continue;
    if (/^[0-9a-fA-F]+$/.test(tok) === false || tok.length % 2 !== 0) {
      return null;
    }
    let pos = 0;
    while (pos < tok.length) {
      out.push(parseInt(tok.slice(pos, pos + 2), 16));
      pos += 2;
    }
  }
  return out.length > 0 ? out : null;
}

export function hasAnySearchFilter(q: SearchQuery): boolean {
  return (
    q.query !== null ||
    q.label !== null ||
    q.mnemonic !== null ||
    q.bytes !== null ||
    q.reg !== null ||
    q.syscall !== null ||
    q.calls !== null ||
    q.calledBy !== null ||
    q.comment !== null ||
    q.readsMem === true ||
    q.writesMem === true
  );
}

function buildContext(
  sourceLines: readonly string[],
  line: number,
  radius: number,
): SearchContextLine[] {
  if (radius <= 0) {
    return [];
  }
  const out: SearchContextLine[] = [];
  const lo = line - radius > 1 ? line - radius : 1;
  const hi = line + radius < sourceLines.length ? line + radius : sourceLines.length;
  for (let l = lo; l <= hi; l++) {
    if (l === line) continue;
    out.push({ line: l, text: sourceLines[l - 1] as string });
  }
  return out;
}

function normalizeSearchReg(target: HexIndexArchId, rawReg: string): string {
  const lower = rawReg.trim().toLowerCase();
  if (
    target === "wasm32" ||
    target === "wasm64" ||
    target === "wasm32-threads" ||
    target === "wasm64-threads"
  ) {
    return lower;
  }
  const arch = archById(target);
  if (arch === null) {
    return lower;
  }
  return archNormalizeReg(arch, lower);
}

function routineMatchesLabel(routine: RoutineEntry, needleLower: string): boolean {
  if (routine.name.toLowerCase().indexOf(needleLower) >= 0) {
    return true;
  }
  for (let i = 0; i < routine.exports.length; i++) {
    if ((routine.exports[i] as string).toLowerCase().indexOf(needleLower) >= 0) {
      return true;
    }
  }
  for (let i = 0; i < routine.internalLabels.length; i++) {
    if ((routine.internalLabels[i] as string).toLowerCase().indexOf(needleLower) >= 0) {
      return true;
    }
  }
  return false;
}

function routineMatchesSyscall(routine: RoutineEntry, needleLower: string): boolean {
  if (routine.syscalls.length === 0) {
    return false;
  }
  if (needleLower === "any" || needleLower === "*") {
    return true;
  }
  for (let i = 0; i < routine.syscalls.length; i++) {
    const sc = routine.syscalls[i]!;
    if (sc.name !== null && sc.name.toLowerCase().indexOf(needleLower) >= 0) {
      return true;
    }
    if (sc.number !== null && String(sc.number) === needleLower) {
      return true;
    }
    if (sc.instruction.toLowerCase() === needleLower) {
      return true;
    }
  }
  return false;
}

function insnMatchesSyscall(insn: IndexedInstruction, needleLower: string): boolean {
  if (insn.opClass !== "syscall" && insn.syscallName === null) {
    return false;
  }
  if (needleLower === "any" || needleLower === "*") {
    return true;
  }
  if (insn.syscallName !== null && insn.syscallName.toLowerCase().indexOf(needleLower) >= 0) {
    return true;
  }
  if (insn.syscallNumber !== null && String(insn.syscallNumber) === needleLower) {
    return true;
  }
  if (insn.mnemonic.toLowerCase() === needleLower) {
    return true;
  }
  return false;
}

function listContainsInsensitive(list: readonly string[], needleLower: string): boolean {
  for (let i = 0; i < list.length; i++) {
    if ((list[i] as string).toLowerCase() === needleLower) {
      return true;
    }
  }
  return false;
}

function filterAllowedRoutines(
  analyzed: AnalyzedFile,
  q: SearchQuery,
): Set<string> | null {
  const hasRoutineScopeFilter =
    q.label !== null || q.calls !== null || q.calledBy !== null;
  if (hasRoutineScopeFilter === false) {
    return null;
  }
  const allowed = new Set<string>();
  const labelLower = q.label !== null ? q.label.toLowerCase() : null;
  const callsLower = q.calls !== null ? q.calls.toLowerCase() : null;
  const calledByLower = q.calledBy !== null ? q.calledBy.toLowerCase() : null;

  for (let i = 0; i < analyzed.summary.routines.length; i++) {
    const r = analyzed.summary.routines[i] as RoutineEntry;
    if (labelLower !== null && routineMatchesLabel(r, labelLower) === false) {
      continue;
    }
    if (callsLower !== null && listContainsInsensitive(r.callees, callsLower) === false) {
      continue;
    }
    if (calledByLower !== null && listContainsInsensitive(r.callers, calledByLower) === false) {
      continue;
    }
    allowed.add(r.name);
  }
  return allowed;
}

function insnMatchesFilters(
  insn: IndexedInstruction,
  mnemonicLower: string | null,
  regNorm: string | null,
  syscallLower: string | null,
  readsMem: boolean,
  writesMem: boolean,
): boolean {
  if (
    mnemonicLower !== null &&
    insn.mnemonic.toLowerCase() !== mnemonicLower &&
    insn.opClass.toLowerCase() !== mnemonicLower
  ) {
    return false;
  }
  if (regNorm !== null) {
    if (
      insn.readsRegs.indexOf(regNorm) < 0 &&
      insn.writesRegs.indexOf(regNorm) < 0
    ) {
      return false;
    }
  }
  if (syscallLower !== null && insnMatchesSyscall(insn, syscallLower) === false) {
    return false;
  }
  if (readsMem && insn.memReads <= 0) {
    return false;
  }
  if (writesMem && insn.memWrites <= 0) {
    return false;
  }
  return true;
}

/**
 * Finds the first index into `instructions` (sorted by `fileOffset`) whose byte span
 * `[fileOffset, fileOffset + length)` can overlap `[matchStart, matchEnd)`.
 */
function firstOverlappingInsnIndex(
  instructions: readonly IndexedInstruction[],
  matchStart: number,
): number {
  let lo = 0;
  let hi = instructions.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const insn = instructions[mid] as IndexedInstruction;
    if (insn.fileOffset + insn.length <= matchStart) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

export function formatSearchRaw(report: SearchReport): string {
  const header = report.truncated
    ? `# ${report.file} (${String(report.returned)}/${String(report.totalMatches)} matches, truncated; pass --limit)`
    : `# ${report.file} (${String(report.returned)}/${String(report.totalMatches)} matches)`;
  const lines: string[] = [header];
  for (let i = 0; i < report.matches.length; i++) {
    const m = report.matches[i]!;
    for (let c = 0; c < m.context.length; c++) {
      const ctx = m.context[c]!;
      if (ctx.line < m.line) {
        lines.push(`  ${String(ctx.line)}: ${ctx.text}`);
      }
    }
    const tag = m.routine !== null ? `[${m.routine}] ` : "";
    lines.push(`${String(m.line)}: ${tag}${m.text}`);
    for (let c = 0; c < m.context.length; c++) {
      const ctx = m.context[c]!;
      if (ctx.line > m.line) {
        lines.push(`  ${String(ctx.line)}: ${ctx.text}`);
      }
    }
  }
  return lines.join("\n");
}

export function searchHexText(
  text: string,
  file: string,
  target: HexIndexArchId,
  query: SearchQuery,
  base: number | null = null,
  wasmFeatures?: WasmFeatureSet,
): SearchResult {
  const analyzedRes = analyzeHexText(text, file, target, base, undefined, wasmFeatures);
  if (analyzedRes.ok === false) {
    return analyzedRes;
  }
  const analyzed = analyzedRes.analyzed;
  const routines = analyzed.summary.routines;
  const allowedRoutines = filterAllowedRoutines(analyzed, query);
  const returnedMatches: SearchMatch[] = [];
  let totalMatches = 0;

  const queryLower = query.query !== null ? query.query.toLowerCase() : null;
  const commentLower = query.comment !== null ? query.comment.toLowerCase() : null;
  const mnemonicLower = query.mnemonic !== null ? query.mnemonic.toLowerCase() : null;
  const regNorm = query.reg !== null ? normalizeSearchReg(target, query.reg) : null;
  const syscallLower = query.syscall !== null ? query.syscall.toLowerCase() : null;
  const readsMem = query.readsMem === true;
  const writesMem = query.writesMem === true;
  const hasInsnFilter =
    mnemonicLower !== null || regNorm !== null || syscallLower !== null || readsMem || writesMem;

  // Mode 1: Exact byte pattern search (honoring any instruction/routine/text/comment filters).
  if (query.bytes !== null) {
    const pat = query.bytes;
    const patLen = pat.length;
    const bytes = analyzed.bytes;
    for (let i = 0; i + patLen <= bytes.length; i++) {
      let matched = true;
      for (let j = 0; j < patLen; j++) {
        if (bytes[i + j] !== pat[j]) {
          matched = false;
          break;
        }
      }
      if (matched === false) continue;

      const absOffset = analyzed.origin + i;
      const routine = routineNameForOffset(routines, absOffset);
      if (allowedRoutines !== null && (routine === null || allowedRoutines.has(routine) === false)) {
        continue;
      }

      let matchedMnemonic: string | null = null;
      if (hasInsnFilter) {
        const matchEnd = i + patLen;
        let idx = firstOverlappingInsnIndex(analyzed.instructions, i);
        let foundInsn: IndexedInstruction | null = null;
        while (idx < analyzed.instructions.length) {
          const cand = analyzed.instructions[idx] as IndexedInstruction;
          if (cand.fileOffset >= matchEnd) break;
          if (insnMatchesFilters(cand, mnemonicLower, regNorm, syscallLower, readsMem, writesMem)) {
            foundInsn = cand;
            break;
          }
          idx += 1;
        }
        if (foundInsn === null) {
          continue;
        }
        matchedMnemonic = foundInsn.mnemonic;
      }

      const lineIdx = findByteLineIdxFromAnalyzed(
        analyzed.lineByOffsetStart,
        analyzed.lineByOffsetEnd,
        i,
      );
      const lineNum = lineIdx >= 0 ? (analyzed.lineNumbers[lineIdx] as number) : 1;
      const rawLine = analyzed.sourceLines[lineNum - 1] as string;
      if (queryLower !== null) {
        const hitLine = rawLine.toLowerCase().indexOf(queryLower) >= 0;
        const hitRoutine = routine !== null && routine.toLowerCase().indexOf(queryLower) >= 0;
        const hitMn = matchedMnemonic !== null && matchedMnemonic.toLowerCase().indexOf(queryLower) >= 0;
        if (hitLine === false && hitRoutine === false && hitMn === false) continue;
      }
      if (commentLower !== null) {
        const lineComment = lineIdx >= 0 ? (analyzed.lineComments[lineIdx] as string) : "";
        if (lineComment.toLowerCase().indexOf(commentLower) < 0) continue;
      }
      totalMatches += 1;
      if (returnedMatches.length < query.limit) {
        returnedMatches.push({
          kind: "bytes",
          routine,
          line: lineNum,
          offset: absOffset,
          mnemonic: matchedMnemonic,
          bytesHex: sliceHex(bytes, i, i + patLen),
          text: rawLine,
          context: buildContext(analyzed.sourceLines, lineNum, query.context),
        });
      }
    }
  } else if (hasInsnFilter) {
    // Mode 2: Instruction-level search (mnemonic, register, syscall, optionally refined by query/comment/routine filters).
    for (let i = 0; i < analyzed.instructions.length; i++) {
      const insn = analyzed.instructions[i] as IndexedInstruction;
      if (allowedRoutines !== null && allowedRoutines.has(insn.routineName) === false) {
        continue;
      }
      if (insnMatchesFilters(insn, mnemonicLower, regNorm, syscallLower, readsMem, writesMem) === false) {
        continue;
      }
      const rawLine = analyzed.sourceLines[insn.line - 1] as string;
      if (
        queryLower !== null &&
        rawLine.toLowerCase().indexOf(queryLower) < 0 &&
        insn.mnemonic.toLowerCase().indexOf(queryLower) < 0 &&
        insn.routineName.toLowerCase().indexOf(queryLower) < 0
      ) {
        continue;
      }
      if (commentLower !== null) {
        const cText = splitComment(rawLine).comment.toLowerCase();
        if (cText.indexOf(commentLower) < 0) continue;
      }
      totalMatches += 1;
      if (returnedMatches.length < query.limit) {
        returnedMatches.push({
          kind: "instruction",
          routine: insn.routineName,
          line: insn.line,
          offset: insn.offset,
          mnemonic: insn.mnemonic,
          bytesHex: insn.bytesHex,
          text: rawLine,
          context: buildContext(analyzed.sourceLines, insn.line, query.context),
        });
      }
    }
  } else if (queryLower === null && commentLower === null) {
    // Mode 3: Routine-level search (--label, --calls, --called-by).
    for (let i = 0; i < routines.length; i++) {
      const r = routines[i] as RoutineEntry;
      if (allowedRoutines !== null && allowedRoutines.has(r.name) === false) {
        continue;
      }
      if (syscallLower !== null && routineMatchesSyscall(r, syscallLower) === false) {
        continue;
      }
      totalMatches += 1;
      if (returnedMatches.length < query.limit) {
        const rawLine = analyzed.sourceLines[r.span.startLine - 1] as string;
        returnedMatches.push({
          kind: "routine",
          routine: r.name,
          line: r.span.startLine,
          offset: r.span.startOffset,
          mnemonic: null,
          bytesHex: null,
          text: rawLine,
          context: buildContext(analyzed.sourceLines, r.span.startLine, query.context),
        });
      }
    }
  } else {
    // Mode 4: Line/comment/text search across source lines (optionally scoped by routine filters).
    const lineNumToOffset = new Map<number, number>();
    for (let i = 0; i < analyzed.lineNumbers.length; i++) {
      lineNumToOffset.set(
        analyzed.lineNumbers[i] as number,
        analyzed.origin + (analyzed.lineByOffsetStart[i] as number),
      );
    }
    const routineStartLine = new Map<string, number>();
    for (let i = 0; i < routines.length; i++) {
      const r = routines[i] as RoutineEntry;
      routineStartLine.set(r.name, r.span.startLine);
    }
    for (let l = 1; l <= analyzed.sourceLines.length; l++) {
      const rawLine = analyzed.sourceLines[l - 1] as string;
      const routine = routineNameForLine(routines, l);
      if (allowedRoutines !== null && (routine === null || allowedRoutines.has(routine) === false)) {
        continue;
      }
      if (queryLower !== null) {
        const hitLine = rawLine.toLowerCase().indexOf(queryLower) >= 0;
        const isRoutineHeader = routine !== null && routineStartLine.get(routine) === l;
        const hitRoutine = isRoutineHeader && routine.toLowerCase().indexOf(queryLower) >= 0;
        if (hitLine === false && hitRoutine === false) continue;
      }
      if (commentLower !== null) {
        const cText = splitComment(rawLine).comment.toLowerCase();
        if (cText.indexOf(commentLower) < 0) continue;
      }
      totalMatches += 1;
      if (returnedMatches.length < query.limit) {
        const off = lineNumToOffset.get(l) ?? analyzed.origin;
        returnedMatches.push({
          kind: "line",
          routine,
          line: l,
          offset: off,
          mnemonic: null,
          bytesHex: null,
          text: rawLine,
          context: buildContext(analyzed.sourceLines, l, query.context),
        });
      }
    }
  }

  const truncated = totalMatches > returnedMatches.length;

  const reportBase = {
    ok: true as const,
    file: analyzed.summary.file,
    target: analyzed.summary.target,
    base: analyzed.summary.base,
    totalMatches,
    returned: returnedMatches.length,
    truncated,
    tokens: 0,
    fileTokens: analyzed.summary.totalTokens,
    matches: returnedMatches,
  };
  reportBase.tokens = estimateTokens(JSON.stringify(reportBase));
  return reportBase;
}
