/**
 * `zero audit`: fail-closed exception ledger and inline `@unsafe` site audit.
 *
 * Reads `project.json`, `app`, optional `exceptions.json`, and optional hex `--source`.
 * Checks every exception's range, byte bounds, live `bytes_sha256`, span cap, and budget
 * ratchet (`max_exceptions`), reconciles inline `@unsafe` markers against `exceptions.json`,
 * and checks whether any exception covers a site the verifier already proves safe
 * (`exception-unnecessary`).
 */
import { archById } from "../arch/descriptor.ts";
import { placementTargets } from "../catalog/place.ts";
import {
  findRange,
  profileForAbi,
  usedBytes,
  type Project,
  type RangeSpec,
} from "../project/project.ts";
import { digestBytes } from "../receipt/receipt.ts";
import { verifyLeaf } from "../verify/index.ts";
import { isWasmTarget } from "../wasm/targets.ts";
import {
  EXCEPTION_KINDS,
  exceptionKindWaivesCode,
  isBannedNonOverridableBytes,
  isNonOverridableCode,
  parseExceptionsJson,
  parseSourceUnsafeMarkers,
  readProjectExceptions,
  type ExceptionEntry,
  type ExceptionKind,
  type ExceptionsLedger,
  type SourceUnsafeMarker,
} from "./exceptions.ts";
export { readProjectExceptions } from "./exceptions.ts";

export type AuditProblem = {
  code: string;
  id: string | null;
  range_id: string | null;
  offset: number | null;
  message: string;
};

export type AuditedException = {
  id: string;
  range_id: string;
  offset: number;
  image_offset: number;
  length: number;
  bytes_sha256: string;
  kind: ExceptionKind;
  invariant: string;
  mitigation: string;
  reviewed_by: string;
  reviewed_revision: string | null;
  fuzz_hits: number | null;
};

export type AuditReport = {
  ok: boolean;
  code: string;
  message: string;
  project: string;
  exceptions_sha256: string | null;
  total_exceptions: number;
  max_exceptions: number;
  by_kind: Record<string, number>;
  unsafe_bytes: number;
  total_code_bytes: number;
  unsafe_byte_pct: number;
  exceptions: AuditedException[];
  problems: AuditProblem[];
};

export type RangeFailureFact = {
  range_id: string;
  ok: boolean;
  code: string;
  offset: number | null;
  bytesHex?: string | null;
  message: string;
};

export type AuditOptions = {
  project: Project;
  sourceText?: string | null;
  sourceName?: string | null;
  /** Optional range_id the source file describes (when auditing a single-range hex source). */
  sourceRangeId?: string | null;
  /** Optional pre-computed per-range verification verdicts (from `zero verify`). */
  rangeVerdicts?: readonly RangeFailureFact[] | null;
  /** Optional map of `exception.id -> fuzz hit count` from a fuzz coverage run. */
  fuzzHitsById?: ReadonlyMap<string, number> | null;
};

function emptyByKind(): Record<string, number> {
  const out: Record<string, number> = {};
  for (let i = 0; i < EXCEPTION_KINDS.length; i++) {
    out[EXCEPTION_KINDS[i] as string] = 0;
  }
  return out;
}

function totalCodeBytesOf(project: Project): number {
  let total = 0;
  for (const range of project.file.ranges) {
    total += range.used_length;
  }
  return total;
}

/**
 * Evaluates a single native range when `rangeVerdicts` was not supplied by `zero verify`,
 * so standalone `zero audit` can still detect `exception-unnecessary`.
 */
function verifyRangeForAudit(project: Project, range: RangeSpec): RangeFailureFact {
  if (isWasmTarget(project.file.target)) {
    return { range_id: range.range_id, ok: false, code: "wasm-not-checked", offset: null, message: "" };
  }
  const arch = archById(project.file.target);
  if (arch === null) {
    return { range_id: range.range_id, ok: false, code: "target-unsupported", offset: null, message: "" };
  }
  const profile = profileForAbi(project.file.abi, arch);
  if (profile === null) {
    return { range_id: range.range_id, ok: false, code: "abi-unsupported", offset: null, message: "" };
  }
  const targets = placementTargets(project.app, project.file.ranges);
  const callCtx =
    targets.ok && targets.targets.length > 0
      ? { callerRangeId: range.range_id, callerVa: range.file_offset, targets: targets.targets }
      : null;
  const bytes = usedBytes(project.app, range);
  const res = verifyLeaf(bytes, profile, callCtx);
  return {
    range_id: range.range_id,
    ok: res.ok,
    code: res.code,
    offset: res.offset,
    bytesHex: res.bytesHex,
    message: res.message,
  };
}

/**
 * Checks whether a single approved exception entry covers a specific failing verdict.
 * Fails closed on `offset === null`, non-overridable codes, and permanently banned opcodes.
 */
function entryCoversFailure(entry: ExceptionEntry, verdict: RangeFailureFact): boolean {
  if (verdict.ok) return false;
  if (isNonOverridableCode(verdict.code)) return false;
  if (entry.range_id !== verdict.range_id) return false;
  if (!exceptionKindWaivesCode(entry.kind, verdict.code)) return false;
  if (isBannedNonOverridableBytes(verdict.bytesHex, entry.kind)) return false;
  if (verdict.offset === null) return false;
  return verdict.offset >= entry.offset && verdict.offset < entry.offset + entry.length;
}

/**
 * Checks whether an approved exception in `ledger` covers a range verification failure.
 * Returns the covering exception entry when valid, or null when the failure is not waived.
 */
export function coveringExceptionForFailure(
  ledger: ExceptionsLedger | null,
  verdict: RangeFailureFact,
): ExceptionEntry | null {
  if (ledger === null || verdict.ok) return null;
  if (isNonOverridableCode(verdict.code)) return null;
  if (verdict.offset === null) return null;
  for (let i = 0; i < ledger.exceptions.length; i++) {
    const entry = ledger.exceptions[i]!;
    if (entryCoversFailure(entry, verdict)) {
      return entry;
    }
  }
  return null;
}

export function auditProject(options: AuditOptions): AuditReport {
  const { project } = options;
  const totalCodeBytes = totalCodeBytesOf(project);
  const byKind = emptyByKind();
  const problems: AuditProblem[] = [];
  const audited: AuditedException[] = [];

  const fileRes = readProjectExceptions(project.dir);
  if (fileRes.kind === "error") {
    return {
      ok: false,
      code: fileRes.code,
      message: fileRes.message,
      project: project.dir,
      exceptions_sha256: null,
      total_exceptions: 0,
      max_exceptions: 0,
      by_kind: byKind,
      unsafe_bytes: 0,
      total_code_bytes: totalCodeBytes,
      unsafe_byte_pct: 0,
      exceptions: [],
      problems: [{ code: fileRes.code, id: null, range_id: null, offset: null, message: fileRes.message }],
    };
  }

  let ledger: ExceptionsLedger | null = null;
  let exceptionsSha256: string | null = null;
  if (fileRes.kind === "present") {
    exceptionsSha256 = fileRes.sha256;
    const parsed = parseExceptionsJson(fileRes.text);
    if (parsed.ok === false) {
      return {
        ok: false,
        code: parsed.code,
        message: parsed.message,
        project: project.dir,
        exceptions_sha256: exceptionsSha256,
        total_exceptions: 0,
        max_exceptions: 0,
        by_kind: byKind,
        unsafe_bytes: 0,
        total_code_bytes: totalCodeBytes,
        unsafe_byte_pct: 0,
        exceptions: [],
        problems: [{ code: parsed.code, id: null, range_id: null, offset: null, message: parsed.message }],
      };
    }
    ledger = parsed.ledger;
  }

  // Parse inline `@unsafe` source markers when `--source` is supplied.
  let sourceMarkers: SourceUnsafeMarker[] = [];
  if (options.sourceText !== undefined && options.sourceText !== null) {
    const parsedMarkers = parseSourceUnsafeMarkers(options.sourceText, options.sourceName ?? "source.hex");
    if (parsedMarkers.ok === false) {
      problems.push({
        code: parsedMarkers.code,
        id: null,
        range_id: options.sourceRangeId ?? null,
        offset: null,
        message: parsedMarkers.message,
      });
    } else {
      sourceMarkers = parsedMarkers.markers;
    }
  }

  const byId = new Map<string, ExceptionEntry>();
  const verdictsByRange = new Map<string, RangeFailureFact>();
  if (options.rangeVerdicts !== undefined && options.rangeVerdicts !== null) {
    for (let i = 0; i < options.rangeVerdicts.length; i++) {
      const v = options.rangeVerdicts[i]!;
      verdictsByRange.set(v.range_id, v);
    }
  }

  let unsafeBytes = 0;
  if (ledger !== null) {
    for (let i = 0; i < ledger.exceptions.length; i++) {
      const entry = ledger.exceptions[i]!;
      byId.set(entry.id, entry);
      byKind[entry.kind] = (byKind[entry.kind] ?? 0) + 1;
      unsafeBytes += entry.length;

      const range = findRange(project, entry.range_id);
      if (range === null) {
        problems.push({
          code: "exception-unused",
          id: entry.id,
          range_id: entry.range_id,
          offset: entry.offset,
          message: 'exception "' + entry.id + '" names unknown range "' + entry.range_id + '"',
        });
        continue;
      }
      if (entry.offset + entry.length > range.used_length) {
        problems.push({
          code: "exception-stale",
          id: entry.id,
          range_id: entry.range_id,
          offset: entry.offset,
          message:
            'exception "' + entry.id + '" span [' + String(entry.offset) + ", " +
            String(entry.offset + entry.length) + ") exceeds range " + range.range_id +
            " used_length " + String(range.used_length),
        });
        continue;
      }
      const absStart = range.file_offset + entry.offset;
      const absEnd = absStart + entry.length;
      if (absEnd > project.app.length) {
        problems.push({
          code: "exception-stale",
          id: entry.id,
          range_id: entry.range_id,
          offset: entry.offset,
          message: 'exception "' + entry.id + '" reaches past the end of app',
        });
        continue;
      }
      const liveBytes = project.app.slice(absStart, absEnd);
      const liveSha = digestBytes(liveBytes);
      if (liveSha !== entry.bytes_sha256) {
        problems.push({
          code: "exception-stale",
          id: entry.id,
          range_id: entry.range_id,
          offset: entry.offset,
          message:
            'exception "' + entry.id + '" bytes_sha256 mismatch: expected ' + entry.bytes_sha256 +
            ", live image has " + liveSha,
        });
        continue;
      }

      // Check `exception-unnecessary`: if the verifier proves this range safe without any
      // waiver, keeping an exception on it is refused so dead exceptions cannot linger.
      let verdict = verdictsByRange.get(range.range_id);
      if (verdict === undefined && !isWasmTarget(project.file.target)) {
        verdict = verifyRangeForAudit(project, range);
        verdictsByRange.set(range.range_id, verdict);
      }
      if (verdict !== undefined && verdict.ok) {
        problems.push({
          code: "exception-unnecessary",
          id: entry.id,
          range_id: entry.range_id,
          offset: entry.offset,
          message:
            'exception "' + entry.id + '" is unnecessary because range "' + range.range_id +
            '" verifies without waiving any check',
        });
      } else if (verdict !== undefined && !verdict.ok && !entryCoversFailure(entry, verdict)) {
        problems.push({
          code: "exception-unused",
          id: entry.id,
          range_id: entry.range_id,
          offset: entry.offset,
          message:
            'exception "' + entry.id + '" does not cover a waivable failure in range "' + range.range_id + '"',
        });
      }

      const fuzzHits =
        options.fuzzHitsById !== undefined && options.fuzzHitsById !== null
          ? (options.fuzzHitsById.get(entry.id) ?? 0)
          : null;
      audited.push({
        id: entry.id,
        range_id: entry.range_id,
        offset: entry.offset,
        image_offset: absStart,
        length: entry.length,
        bytes_sha256: entry.bytes_sha256,
        kind: entry.kind,
        invariant: entry.invariant,
        mitigation: entry.mitigation,
        reviewed_by: entry.reviewed_by,
        reviewed_revision: entry.reviewed_revision,
        fuzz_hits: fuzzHits,
      });
    }
  }

  // Reconcile inline `@unsafe` source markers against `exceptions.json`.
  for (let i = 0; i < sourceMarkers.length; i++) {
    const marker = sourceMarkers[i]!;
    const approved = byId.get(marker.id);
    if (approved === undefined) {
      problems.push({
        code: "exception-unapproved",
        id: marker.id,
        range_id: options.sourceRangeId ?? null,
        offset: marker.offset,
        message:
          'line ' + String(marker.line) + ': inline @unsafe "' + marker.id +
          '" has no matching approved entry in exceptions.json',
      });
      continue;
    }
    if (approved.kind !== marker.kind) {
      problems.push({
        code: "exception-stale",
        id: marker.id,
        range_id: approved.range_id,
        offset: marker.offset,
        message:
          'line ' + String(marker.line) + ': inline @unsafe "' + marker.id + '" declares kind "' +
          marker.kind + '", but exceptions.json approves "' + approved.kind + '"',
      });
    }
    if (approved.length !== marker.length) {
      problems.push({
        code: "exception-stale",
        id: marker.id,
        range_id: approved.range_id,
        offset: marker.offset,
        message:
          'line ' + String(marker.line) + ': inline @unsafe "' + marker.id + '" covers ' +
          String(marker.length) + " bytes, but exceptions.json approves " + String(approved.length) + " bytes",
      });
    }
    const range = findRange(project, approved.range_id);
    const expectedImageOffset = range === null ? approved.offset : range.file_offset + approved.offset;
    const offsetMatches = marker.offset === approved.offset || marker.offset === expectedImageOffset;
    if (!offsetMatches) {
      problems.push({
        code: "exception-stale",
        id: marker.id,
        range_id: approved.range_id,
        offset: marker.offset,
        message:
          'line ' + String(marker.line) + ': inline @unsafe "' + marker.id + '" starts at offset ' +
          String(marker.offset) + ", but exceptions.json pins offset " + String(approved.offset),
      });
    }
    if (marker.bytes_sha256 !== approved.bytes_sha256) {
      problems.push({
        code: "exception-stale",
        id: marker.id,
        range_id: approved.range_id,
        offset: marker.offset,
        message:
          'line ' + String(marker.line) + ': inline @unsafe "' + marker.id + '" source bytes digest ' +
          marker.bytes_sha256 + " disagrees with exceptions.json " + approved.bytes_sha256,
      });
    }
  }

  const totalExceptions = ledger === null ? 0 : ledger.exceptions.length;
  const maxExceptions = ledger === null ? 0 : ledger.max_exceptions;
  const unsafeBytePct =
    totalCodeBytes > 0 ? Math.round((unsafeBytes / totalCodeBytes) * 10000) / 100 : 0;

  if (problems.length > 0) {
    const first = problems[0]!;
    return {
      ok: false,
      code: first.code,
      message: first.message,
      project: project.dir,
      exceptions_sha256: exceptionsSha256,
      total_exceptions: totalExceptions,
      max_exceptions: maxExceptions,
      by_kind: byKind,
      unsafe_bytes: unsafeBytes,
      total_code_bytes: totalCodeBytes,
      unsafe_byte_pct: unsafeBytePct,
      exceptions: audited,
      problems,
    };
  }

  return {
    ok: true,
    code: "audited",
    message:
      totalExceptions === 0
        ? "0 exceptions active"
        : String(totalExceptions) + " exception(s) audited and valid",
    project: project.dir,
    exceptions_sha256: exceptionsSha256,
    total_exceptions: totalExceptions,
    max_exceptions: maxExceptions,
    by_kind: byKind,
    unsafe_bytes: unsafeBytes,
    total_code_bytes: totalCodeBytes,
    unsafe_byte_pct: unsafeBytePct,
    exceptions: audited,
    problems: [],
  };
}
