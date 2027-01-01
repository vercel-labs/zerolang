/**
 * `--scope` parsing, resolution, and output filtering for check commands.
 *
 * The full check always runs without skipping or relaxing any check. `--scope` only
 * filters printed output so the caller sees findings for the edited span plus anything
 * broken elsewhere. Exit codes are identical to an unscoped run.
 */
import type { SourceContext } from "../host/source-json.ts";
import type { LintFinding, LintReport } from "../lint/lint.ts";
import type { OffsetCheck, OffsetProblem } from "../lint/offsets.ts";
import type { AuthoredRange, ElfVerifyResult } from "../verify/elf.ts";
import type { InstructionSummary, VerifyResult } from "../verify/index.ts";
import type { ByteSourceMap, SourceLine } from "../verify/source-map.ts";
import { decodeWasmModule } from "../wasm/decode.ts";
import type { WasmValidateResult } from "../wasm/validate.ts";
import type { WasmLeafVerifyResult } from "../wasm/verify-leaf.ts";
import { analyzeHexText } from "./analyze.ts";
import {
  buildByteLineIndex,
  parseHexSource,
  parseNonNegativeOffset,
  resolveOrigin,
} from "./parse.ts";
import { parseByteRangeSpec, parseLineRangeSpec } from "./slice-cmd.ts";
import type { HexIndexArchId, ResolvedScope, RoutineEntry, ScopeSpec } from "./types.ts";

export type ScopeParseResult =
  | { ok: true; spec: ScopeSpec }
  | { ok: false; message: string };

export type ScopeResolveResult =
  | { ok: true; scope: ResolvedScope }
  | { ok: false; code: "scope-not-found" | "scope-out-of-bounds" | "scope-unsupported"; message: string };

/**
 * Parses `--scope <spec>`:
 *   - Byte range: `0x1100..0x1234`, `100..200`, `bytes:0x10..0x40`
 *   - Line range: `lines:10..50`, `line:10..50`, `L10..L50`, `L10-L50`, `L10`
 *   - Routine or label name: `routine:<name>` or `<name>`
 */
export function parseScopeSpec(raw: string): ScopeParseResult {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, message: "--scope requires a non-empty span specification" };
  }

  if (trimmed.startsWith("lines:") || trimmed.startsWith("line:")) {
    const rest = trimmed.slice(trimmed.indexOf(":") + 1).trim();
    const lr = parseLineRangeSpec(rest);
    if (lr === null) {
      return { ok: false, message: `invalid line scope "${raw}"; expected lines:<start>..<end>` };
    }
    return {
      ok: true,
      spec: { kind: "lines", raw: trimmed, startLine: lr.startLine, endLine: lr.endLine },
    };
  }

  if (trimmed.startsWith("L") && /^L[0-9]+(\.\.L?[0-9]+|-L?[0-9]+)?$/.test(trimmed)) {
    const cleaned = trimmed.replace(/L/g, "");
    const lr = parseLineRangeSpec(cleaned);
    if (lr === null) {
      return { ok: false, message: `invalid line scope "${raw}"` };
    }
    return {
      ok: true,
      spec: { kind: "lines", raw: trimmed, startLine: lr.startLine, endLine: lr.endLine },
    };
  }

  if (trimmed.startsWith("bytes:") || trimmed.startsWith("offset:")) {
    const rest = trimmed.slice(trimmed.indexOf(":") + 1).trim();
    const br = parseByteRangeSpec(rest);
    if (br === null) {
      return { ok: false, message: `invalid byte scope "${raw}"; expected <start>..<end>` };
    }
    return {
      ok: true,
      spec: { kind: "bytes", raw: trimmed, startOffset: br.startOffset, endOffset: br.endOffset },
    };
  }

  if (trimmed.indexOf("..") >= 0) {
    const br = parseByteRangeSpec(trimmed);
    if (br === null) {
      return { ok: false, message: `invalid byte range scope "${raw}"; expected <start>..<end>` };
    }
    return {
      ok: true,
      spec: { kind: "bytes", raw: trimmed, startOffset: br.startOffset, endOffset: br.endOffset },
    };
  }

  if (trimmed.startsWith("data:")) {
    const rest = trimmed.slice(trimmed.indexOf(":") + 1).trim();
    if (/^[0-9]+$/.test(rest) === false) {
      return {
        ok: false,
        message: `invalid data segment scope "${raw}"; expected data:<non-negative-index>`,
      };
    }
    const index = parseNonNegativeOffset(rest);
    if (index === null) {
      return {
        ok: false,
        message: `invalid data segment scope "${raw}"; expected data:<non-negative-index>`,
      };
    }
    return { ok: true, spec: { kind: "data", raw: trimmed, index } };
  }

  if (trimmed.startsWith("routine:") || trimmed.startsWith("label:")) {
    const name = trimmed.slice(trimmed.indexOf(":") + 1).trim();
    if (/^[A-Za-z_.][A-Za-z0-9_.]*$/.test(name) === false) {
      return { ok: false, message: `invalid routine name in --scope "${raw}"` };
    }
    return { ok: true, spec: { kind: "routine", raw: trimmed, name } };
  }

  if (/^[A-Za-z_.][A-Za-z0-9_.]*$/.test(trimmed)) {
    return { ok: true, spec: { kind: "routine", raw: trimmed, name: trimmed } };
  }

  return {
    ok: false,
    message:
      `invalid --scope "${raw}"; expected <start>..<end>, lines:<start>..<end>, L<start>..L<end>, or <routine>`,
  };
}

function resolveLabelSpanInMap(
  map: ByteSourceMap,
  origin: number,
  name: string,
): ResolvedScope | null {
  let foundLine = -1;
  let foundStartOffset = -1;
  let endLine = map.sourceLines.length;
  let endOffset = origin + map.bytes.length;

  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    if (foundLine < 0) {
      if (rec.label === name) {
        foundLine = rec.line;
        foundStartOffset = origin + rec.startByte;
      }
    } else if (rec.label !== null && rec.startByte > foundStartOffset - origin) {
      endLine = rec.line - 1;
      endOffset = origin + rec.startByte;
      break;
    }
  }
  if (foundLine < 0) {
    return null;
  }
  if (endLine < foundLine) {
    endLine = foundLine;
  }
  if (endOffset <= foundStartOffset) {
    endOffset = foundStartOffset + 1;
  }
  return {
    spec: name,
    kind: "routine",
    name,
    origin,
    startOffset: foundStartOffset,
    endOffset,
    startLine: foundLine,
    endLine,
  };
}

export function resolveScopeForHexSource(
  spec: ScopeSpec,
  text: string,
  file: string,
  target: HexIndexArchId,
  base: number | null,
): ScopeResolveResult {
  if (spec.kind === "data") {
    return {
      ok: false,
      code: "scope-unsupported",
      message: "data segment scopes (data:<index>) require a binary .wasm input",
    };
  }
  const parsed = parseHexSource(text, file);
  if (parsed.ok === false) {
    // Source itself did not parse: for line/byte scopes we can still preserve bounds.
    if (spec.kind === "lines") {
      return {
        ok: true,
        scope: {
          spec: spec.raw,
          kind: "lines",
          name: null,
          origin: base ?? 0,
          startOffset: null,
          endOffset: null,
          startLine: spec.startLine,
          endLine: spec.endLine,
        },
      };
    }
    if (spec.kind === "bytes") {
      return {
        ok: true,
        scope: {
          spec: spec.raw,
          kind: "bytes",
          name: null,
          origin: base ?? 0,
          startOffset: spec.startOffset,
          endOffset: spec.endOffset,
          startLine: null,
          endLine: null,
        },
      };
    }
    return {
      ok: false,
      code: "scope-not-found",
      message: `cannot resolve routine scope "${spec.name}" because ${file} failed to parse`,
    };
  }

  const map = parsed.map;
  const origin = resolveOrigin(map, base);
  const totalLines = map.sourceLines.length;

  if (spec.kind === "lines") {
    if (spec.startLine > totalLines) {
      return {
        ok: false,
        code: "scope-out-of-bounds",
        message: `scope start line ${String(spec.startLine)} exceeds file length (${String(totalLines)} lines)`,
      };
    }
    const clampedEnd = spec.endLine > totalLines ? totalLines : spec.endLine;
    let minOff = -1;
    let maxOff = -1;
    for (let i = 0; i < map.lines.length; i++) {
      const rec = map.lines[i] as SourceLine;
      if (rec.line < spec.startLine || rec.line > clampedEnd) continue;
      if (rec.endByte <= rec.startByte) continue;
      const s = origin + rec.startByte;
      const e = origin + rec.endByte;
      if (minOff < 0 || s < minOff) minOff = s;
      if (e > maxOff) maxOff = e;
    }
    return {
      ok: true,
      scope: {
        spec: spec.raw,
        kind: "lines",
        name: null,
        origin,
        startOffset: minOff >= 0 ? minOff : null,
        endOffset: maxOff >= 0 ? maxOff : null,
        startLine: spec.startLine,
        endLine: clampedEnd,
      },
    };
  }

  if (spec.kind === "bytes") {
    const fileStart = origin;
    const fileEnd = origin + map.bytes.length;
    if (spec.startOffset >= fileEnd || spec.endOffset <= fileStart) {
      return {
        ok: false,
        code: "scope-out-of-bounds",
        message: `scope ${spec.raw} does not overlap file byte span 0x${fileStart.toString(16)}..0x${fileEnd.toString(16)}`,
      };
    }
    let minLine = -1;
    let maxLine = -1;
    for (let i = 0; i < map.lines.length; i++) {
      const rec = map.lines[i] as SourceLine;
      if (rec.endByte <= rec.startByte) continue;
      const s = origin + rec.startByte;
      const e = origin + rec.endByte;
      if (e <= spec.startOffset || s >= spec.endOffset) continue;
      if (minLine < 0 || rec.line < minLine) minLine = rec.line;
      if (rec.line > maxLine) maxLine = rec.line;
    }
    return {
      ok: true,
      scope: {
        spec: spec.raw,
        kind: "bytes",
        name: null,
        origin,
        startOffset: spec.startOffset,
        endOffset: spec.endOffset,
        startLine: minLine >= 0 ? minLine : null,
        endLine: maxLine >= 0 ? maxLine : null,
      },
    };
  }

  // Routine / label scope: try full routine analysis first, fall back to source-map label span
  // so broken code inside the file still resolves its edited label.
  const analyzed = analyzeHexText(text, file, target, base);
  if (analyzed.ok === true) {
    const routines = analyzed.analyzed.summary.routines;
    for (let i = 0; i < routines.length; i++) {
      const r = routines[i] as RoutineEntry;
      if (r.name === spec.name || r.exports.indexOf(spec.name) >= 0) {
        return {
          ok: true,
          scope: {
            spec: spec.raw,
            kind: "routine",
            name: r.name,
            origin,
            startOffset: r.span.startOffset,
            endOffset: r.span.endOffset,
            startLine: r.span.startLine,
            endLine: r.span.endLine,
          },
        };
      }
    }
  }

  const labelFallback = resolveLabelSpanInMap(map, origin, spec.name);
  if (labelFallback !== null) {
    return {
      ok: true,
      scope: {
        spec: spec.raw,
        kind: "routine",
        name: spec.name,
        origin,
        startOffset: labelFallback.startOffset,
        endOffset: labelFallback.endOffset,
        startLine: labelFallback.startLine,
        endLine: labelFallback.endLine,
      },
    };
  }

  // Check if the label index has an entry at all.
  const idx = buildByteLineIndex(map);
  const def = idx.labelToDef.get(spec.name);
  if (def !== undefined) {
    return {
      ok: true,
      scope: {
        spec: spec.raw,
        kind: "routine",
        name: spec.name,
        origin,
        startOffset: origin + def.offset,
        endOffset: origin + map.bytes.length,
        startLine: def.line,
        endLine: totalLines,
      },
    };
  }

  return {
    ok: false,
    code: "scope-not-found",
    message: `no routine or label named "${spec.name}" in ${file}`,
  };
}

export function resolveScopeForElf(
  spec: ScopeSpec,
  ranges: readonly AuthoredRange[],
  imageSize: number,
): ScopeResolveResult {
  if (spec.kind === "data") {
    return {
      ok: false,
      code: "scope-unsupported",
      message: "data segment scopes (data:<index>) are only supported for binary .wasm input; use a range ID or byte range for ELF",
    };
  }
  if (spec.kind === "lines") {
    return {
      ok: false,
      code: "scope-unsupported",
      message: "verify-elf operates on a binary image; use a byte range (<start>..<end>) or range ID",
    };
  }
  if (spec.kind === "bytes") {
    if (spec.startOffset >= imageSize) {
      return {
        ok: false,
        code: "scope-out-of-bounds",
        message: `scope ${spec.raw} starts past image length (${String(imageSize)} bytes)`,
      };
    }
    return {
      ok: true,
      scope: {
        spec: spec.raw,
        kind: "bytes",
        name: null,
        origin: 0,
        startOffset: spec.startOffset,
        endOffset: spec.endOffset,
        startLine: null,
        endLine: null,
      },
    };
  }
  for (let i = 0; i < ranges.length; i++) {
    const r = ranges[i]!;
    if (r.range_id === spec.name) {
      return {
        ok: true,
        scope: {
          spec: spec.raw,
          kind: "routine",
          name: r.range_id,
          origin: 0,
          startOffset: r.file_offset,
          endOffset: r.file_offset + r.capacity,
          startLine: null,
          endLine: null,
        },
      };
    }
  }
  return {
    ok: false,
    code: "scope-not-found",
    message: `no authored range named "${spec.name}" in project`,
  };
}

export function resolveScopeForWasmBinary(
  spec: ScopeSpec,
  bytes: readonly number[],
  memory64: boolean = false,
  threads: boolean = false,
): ScopeResolveResult {
  if (spec.kind === "lines") {
    return {
      ok: false,
      code: "scope-unsupported",
      message: "binary .wasm input has no source lines; use a byte range (<start>..<end>) or function name",
    };
  }
  if (spec.kind === "bytes") {
    if (spec.startOffset >= bytes.length) {
      return {
        ok: false,
        code: "scope-out-of-bounds",
        message: `scope ${spec.raw} starts past module length (${String(bytes.length)} bytes)`,
      };
    }
    return {
      ok: true,
      scope: {
        spec: spec.raw,
        kind: "bytes",
        name: null,
        origin: 0,
        startOffset: spec.startOffset,
        endOffset: spec.endOffset,
        startLine: null,
        endLine: null,
      },
    };
  }
  const decoded = decodeWasmModule(bytes, { simd: true, memory64, threads });
  if (decoded.ok === false) {
    return {
      ok: false,
      code: "scope-not-found",
      message:
        spec.kind === "data"
          ? `cannot resolve data segment "${spec.raw}" because module failed to decode`
          : `cannot resolve function "${spec.name}" because module failed to decode`,
    };
  }
  const mod = decoded.module;
  if (spec.kind === "data") {
    if (spec.index < 0 || spec.index >= mod.data.length) {
      return {
        ok: false,
        code: "scope-not-found",
        message: `no data segment at index ${String(spec.index)} in wasm module (${String(mod.data.length)} data segment(s))`,
      };
    }
    const seg = mod.data[spec.index]!;
    return {
      ok: true,
      scope: {
        spec: spec.raw,
        kind: "data",
        name: `data_${String(spec.index)}`,
        origin: 0,
        startOffset: seg.dataOffset,
        endOffset: seg.dataOffset + seg.dataLength,
        startLine: null,
        endLine: null,
      },
    };
  }
  let importedFuncs = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if (mod.imports[i]!.desc.kind === "func") importedFuncs += 1;
  }
  let targetFuncIdx = -1;
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind === "func" && exp.name === spec.name) {
      targetFuncIdx = exp.index;
      break;
    }
  }
  if (targetFuncIdx < 0 && spec.name.startsWith("func_")) {
    const parsedNum = parseNonNegativeOffset(spec.name.slice("func_".length));
    if (parsedNum !== null) {
      targetFuncIdx = parsedNum;
    }
  }
  if (targetFuncIdx >= importedFuncs) {
    const bodyIdx = targetFuncIdx - importedFuncs;
    if (bodyIdx >= 0 && bodyIdx < mod.codes.length) {
      const body = mod.codes[bodyIdx]!;
      return {
        ok: true,
        scope: {
          spec: spec.raw,
          kind: "routine",
          name: spec.name,
          origin: 0,
          startOffset: body.sizeOffset,
          endOffset: body.bodyOffset + body.bodySize,
          startLine: null,
          endLine: null,
        },
      };
    }
  }
  if (spec.name.startsWith("data_")) {
    const rest = spec.name.slice("data_".length);
    if (/^[0-9]+$/.test(rest)) {
      const segIdx = parseNonNegativeOffset(rest);
      if (segIdx !== null && segIdx >= 0 && segIdx < mod.data.length) {
        const seg = mod.data[segIdx]!;
        return {
          ok: true,
          scope: {
            spec: spec.raw,
            kind: "data",
            name: spec.name,
            origin: 0,
            startOffset: seg.dataOffset,
            endOffset: seg.dataOffset + seg.dataLength,
            startLine: null,
            endLine: null,
          },
        };
      }
    }
  }
  return {
    ok: false,
    code: "scope-not-found",
    message: `no function named "${spec.name}" in wasm module`,
  };
}

export function isLocationInScope(
  scope: ResolvedScope,
  line: number | null,
  offset: number | null,
): boolean {
  if (scope.kind === "bytes" || scope.kind === "data") {
    if (scope.startOffset !== null && scope.endOffset !== null && offset !== null) {
      return offset >= scope.startOffset && offset < scope.endOffset;
    }
    if (scope.startLine !== null && scope.endLine !== null && line !== null) {
      return line >= scope.startLine && line <= scope.endLine;
    }
    return false;
  }
  if (scope.kind === "lines") {
    if (scope.startLine !== null && scope.endLine !== null && line !== null) {
      return line >= scope.startLine && line <= scope.endLine;
    }
    if (scope.startOffset !== null && scope.endOffset !== null && offset !== null) {
      return offset >= scope.startOffset && offset < scope.endOffset;
    }
    return false;
  }
  // Routine scope: prefer exact byte bounds when an offset is available so multiple routines
  // sharing a line still classify strictly by their own byte span.
  if (scope.startOffset !== null && scope.endOffset !== null && offset !== null) {
    return offset >= scope.startOffset && offset < scope.endOffset;
  }
  if (scope.startLine !== null && scope.endLine !== null && line !== null) {
    return line >= scope.startLine && line <= scope.endLine;
  }
  return false;
}

export function doesSpanOverlapScope(
  scope: ResolvedScope,
  startOffset: number,
  endOffset: number,
): boolean {
  if (scope.startOffset === null || scope.endOffset === null) {
    return true;
  }
  return endOffset > scope.startOffset && startOffset < scope.endOffset;
}

export type ScopeSummaryMeta = {
  spec: string;
  kind: "bytes" | "lines" | "routine" | "data";
  name: string | null;
  startOffset: number | null;
  endOffset: number | null;
  startLine: number | null;
  endLine: number | null;
  fullCheckRan: true;
  brokenElsewhere: boolean;
};

function makeScopeMeta(scope: ResolvedScope, brokenElsewhere: boolean): ScopeSummaryMeta {
  return {
    spec: scope.spec,
    kind: scope.kind,
    name: scope.name,
    startOffset: scope.startOffset,
    endOffset: scope.endOffset,
    startLine: scope.startLine,
    endLine: scope.endLine,
    fullCheckRan: true,
    brokenElsewhere,
  };
}

/**
 * Filters a `zero lint` report for `--scope`:
 *   - All problems (in-scope AND broken elsewhere) are preserved.
 *   - Only advisories inside the edited span are printed; outside advisories are omitted.
 */
export function buildScopedLintPayload(report: LintReport, scope: ResolvedScope): string {
  const inScopeProblems: LintFinding[] = [];
  const outsideProblems: LintFinding[] = [];
  for (let i = 0; i < report.problems.length; i++) {
    const p = report.problems[i] as LintFinding;
    if (isLocationInScope(scope, p.line, p.instructionOffset)) {
      inScopeProblems.push(p);
    } else {
      outsideProblems.push(p);
    }
  }

  const inScopeAdvisories: LintFinding[] = [];
  let suppressedAdvisories = 0;
  for (let i = 0; i < report.advisories.length; i++) {
    const a = report.advisories[i] as LintFinding;
    if (isLocationInScope(scope, a.line, a.instructionOffset)) {
      inScopeAdvisories.push(a);
    } else {
      suppressedAdvisories += 1;
    }
  }

  const first = report.problems.length > 0 ? (report.problems[0] as LintFinding) : null;
  const payload = {
    ok: first === null,
    code: first === null ? "lint-clean" : first.code,
    message: first === null ? "no lint problems found" : first.message,
    file: report.file,
    base: report.base,
    base_pinned: report.base_pinned,
    scope: {
      ...makeScopeMeta(scope, outsideProblems.length > 0),
      inScopeProblems: inScopeProblems.length,
      outsideScopeProblems: outsideProblems.length,
      inScopeAdvisories: inScopeAdvisories.length,
      suppressedAdvisories,
    },
    problems: report.problems,
    problems_in_scope: inScopeProblems,
    problems_outside_scope: outsideProblems,
    advisories: inScopeAdvisories,
    codes: report.codes,
  };
  return JSON.stringify(payload);
}

/**
 * Filters a `zero lint-offsets` report for `--scope`:
 *   - All problems (in-scope AND broken elsewhere) are preserved.
 */
export function buildScopedOffsetsPayload(report: OffsetCheck, scope: ResolvedScope): string {
  const inScopeProblems: OffsetProblem[] = [];
  const outsideProblems: OffsetProblem[] = [];
  for (let i = 0; i < report.problems.length; i++) {
    const p = report.problems[i] as OffsetProblem;
    if (isLocationInScope(scope, p.line, p.offset)) {
      inScopeProblems.push(p);
    } else {
      outsideProblems.push(p);
    }
  }

  const first = report.problems.length > 0 ? (report.problems[0] as OffsetProblem) : null;
  const payload = {
    ok: first === null,
    code: first === null ? "offsets-match" : first.code,
    message: first === null ? "rulers and branch comments match the bytes" : first.message,
    file: report.file,
    base: report.base,
    base_pinned: report.base_pinned,
    scope: {
      ...makeScopeMeta(scope, outsideProblems.length > 0),
      inScopeProblems: inScopeProblems.length,
      outsideScopeProblems: outsideProblems.length,
    },
    problems: report.problems,
    problems_in_scope: inScopeProblems,
    problems_outside_scope: outsideProblems,
  };
  return JSON.stringify(payload);
}

/**
 * Filters a `zero verify-leaf` report for `--scope`:
 *   - Full verification always ran.
 *   - If passing, prints concise scoped verdict.
 *   - If failing, prints full failure and reports whether it fell inside or outside the scope.
 */
export type ScopedSecondCheckerSummary = {
  readonly checker_id: string;
  readonly accepted: boolean;
  readonly code: string;
  readonly insnCount: number;
  readonly reason: string | null;
  readonly statement_id: string;
};

export function buildScopedVerifyLeafPayload(
  result: VerifyResult,
  scope: ResolvedScope,
  source: SourceContext | null,
  secondChecker: ScopedSecondCheckerSummary | null = null,
): string {
  const keptInsns: InstructionSummary[] = [];
  let omittedInstructions = 0;
  for (let i = 0; i < result.instructions.length; i++) {
    const insn = result.instructions[i]!;
    if (isLocationInScope(scope, null, insn.offset + scope.origin)) {
      keptInsns.push(insn);
    } else {
      omittedInstructions += 1;
    }
  }

  if (result.ok) {
    return JSON.stringify({
      ok: true,
      code: result.code,
      message: result.message,
      leaf: {
        bytes: result.leaf.bytes,
        sha256: result.leaf.sha256,
        profile: result.leaf.profile,
      },
      scope: {
        ...makeScopeMeta(scope, false),
        failureInScope: false,
        omittedInstructions,
      },
      instructions: keptInsns,
      facts: result.facts,
      second_checker: secondChecker !== null ? secondChecker : undefined,
    });
  }
  const failLine = source !== null ? source.line : result.sourceLine;
  const failOffset = result.offset !== null ? result.offset + scope.origin : null;
  const inScope = isLocationInScope(scope, failLine, failOffset);
  return JSON.stringify({
    ok: false,
    code: result.code,
    message: result.message,
    leaf: {
      bytes: result.leaf.bytes,
      sha256: result.leaf.sha256,
      profile: result.leaf.profile,
    },
    offset: result.offset,
    bytesHex: result.bytesHex,
    violatedInvariant: result.violatedInvariant,
    disagreements: result.disagreements,
    sourceLine: result.sourceLine,
    source,
    scope: {
      ...makeScopeMeta(scope, !inScope),
      failureInScope: inScope,
      omittedInstructions,
    },
    second_checker: secondChecker !== null ? secondChecker : undefined,
  });
}

/**
 * Filters a `zero verify-elf` report for `--scope`:
 *   - Full ELF verification always ran.
 *   - Keeps regions/segments/syscalls overlapping the edited span plus any failure location.
 */
export function buildScopedVerifyElfPayload(
  result: ElfVerifyResult,
  scope: ResolvedScope,
): string {
  const failOffset = result.ok ? null : result.offset;
  const failInScope =
    result.ok ? false : isLocationInScope(scope, null, failOffset);

  const keptRegions: ElfVerifyResult["elf"]["regions"] = [];
  let omittedRegions = 0;
  for (let i = 0; i < result.elf.regions.length; i++) {
    const reg = result.elf.regions[i]!;
    const regStart = reg.file_offset;
    const regEnd = reg.file_offset + reg.bytes;
    const overlapsScope = doesSpanOverlapScope(scope, regStart, regEnd);
    const holdsFailure =
      failOffset !== null && failOffset >= regStart && failOffset < regEnd;
    if (overlapsScope || holdsFailure) {
      keptRegions.push(reg);
    } else {
      omittedRegions += 1;
    }
  }

  const keptSyscalls: ElfVerifyResult["syscalls"] = [];
  let omittedSyscalls = 0;
  for (let i = 0; i < result.syscalls.length; i++) {
    const sc = result.syscalls[i]!;
    const overlapsScope = isLocationInScope(scope, null, sc.file_offset);
    const isBroken = sc.allowed === false || (failOffset !== null && sc.file_offset === failOffset);
    if (overlapsScope || isBroken) {
      keptSyscalls.push(sc);
    } else {
      omittedSyscalls += 1;
    }
  }

  const scopeBlock = {
    ...makeScopeMeta(scope, result.ok === false && !failInScope),
    failureInScope: result.ok ? false : failInScope,
    omittedRegions,
    omittedSyscalls,
  };

  if (result.ok) {
    return JSON.stringify({
      ok: true,
      code: result.code,
      message: result.message,
      scope: scopeBlock,
      elf: {
        bytes: result.elf.bytes,
        sha256: result.elf.sha256,
        entry: result.elf.entry,
        regions: keptRegions,
      },
      syscalls: keptSyscalls,
    });
  }

  return JSON.stringify({
    ok: false,
    code: result.code,
    message: result.message,
    offset: result.offset,
    bytesHex: result.bytesHex,
    violatedInvariant: result.violatedInvariant,
    scope: scopeBlock,
    elf: {
      bytes: result.elf.bytes,
      sha256: result.elf.sha256,
      entry: result.elf.entry,
      regions: keptRegions,
    },
    syscalls: keptSyscalls,
  });
}

/**
 * Filters a `zero validate-wasm` report for `--scope`.
 */
export function buildScopedValidateWasmPayload(
  result: WasmValidateResult,
  scope: ResolvedScope,
): string {
  if (result.ok) {
    return JSON.stringify({
      ok: true,
      code: result.code,
      message: result.message,
      scope: {
        ...makeScopeMeta(scope, false),
        failureInScope: false,
      },
      facts: result.facts,
    });
  }
  const failOffset = result.offset !== null ? result.offset + scope.origin : null;
  const inScope = isLocationInScope(scope, null, failOffset);
  return JSON.stringify({
    ok: false,
    code: result.code,
    message: result.message,
    section: result.section,
    funcIndex: result.funcIndex,
    offset: result.offset,
    bytesHex: result.bytesHex,
    disagreements: result.disagreements,
    scope: {
      ...makeScopeMeta(scope, !inScope),
      failureInScope: inScope,
    },
  });
}

/**
 * Filters a `zero verify-wasm-leaf` report for `--scope` (both single-leaf and module forms).
 */
export function buildScopedVerifyWasmLeafPayload(
  result: WasmLeafVerifyResult,
  scope: ResolvedScope,
): string {
  if (result.ok) {
    const scopeMeta = {
      ...makeScopeMeta(scope, false),
      failureInScope: false,
    };
    if (result.hostImportAssumptions !== undefined) {
      return JSON.stringify({
        ok: true,
        code: result.code,
        message: result.message,
        profile: result.profile,
        target: result.target,
        hostImportAssumptions: result.hostImportAssumptions,
        scope: scopeMeta,
      });
    }
    return JSON.stringify({
      ok: true,
      code: result.code,
      message: result.message,
      profile: result.profile,
      target: result.target,
      scope: scopeMeta,
    });
  }
  const failOffset = result.offset !== null ? result.offset + scope.origin : null;
  const inScope = isLocationInScope(scope, null, failOffset);
  return JSON.stringify({
    ok: false,
    code: result.code,
    message: result.message,
    profile: result.profile,
    target: result.target,
    offset: result.offset,
    bytesHex: result.bytesHex,
    violatedInvariant: result.violatedInvariant,
    disagreements: result.disagreements,
    scope: {
      ...makeScopeMeta(scope, !inScope),
      failureInScope: inScope,
    },
  });
}
