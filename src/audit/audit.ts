/**
 * `zero audit`: fail-closed exception ledger and inline `@unsafe` site audit.
 *
 * Reads `project.json`, `app`, optional `exceptions.json`, and optional hex `--source`.
 * Checks every exception's range, byte bounds, live `bytes_sha256`, span cap, and budget
 * ratchet (`max_exceptions`), reconciles inline `@unsafe` markers against `exceptions.json`,
 * and checks whether any exception covers a site the verifier already proves safe
 * (`exception-unnecessary`).
 */
import { existsSync } from "node:fs";
import { join } from "node:path";

import { archById } from "../arch/descriptor.ts";
import { placementTargets } from "../catalog/place.ts";
import { resolveProjectRangeVa } from "../verify/elf.ts";
import { loadAndValidateExclusions } from "../coverage/exclusions.ts";
import { buildProjectCoverageMap } from "../coverage/map.ts";
import {
  findRange,
  profileForAbi,
  usedBytes,
  type Project,
  type RangeSpec,
} from "../project/project.ts";
import { digestBytes } from "../receipt/receipt.ts";
import type { AllowedRangeSyscalls } from "../verify/syscalls.ts";
import { hasElfMagic } from "../verify/elf.ts";
import { verifyLeaf } from "../verify/index.ts";
import type { SpanDecodeOptions } from "../verify/span-decode-memo.ts";
import type { VerifyCacheCapability } from "../verify/cache.ts";
import type { JumpTableContext } from "../verify/jump-tables.ts";
import type { CallContext } from "../verify/calls.ts";
import type { LeafFacts, WaivedSite, WaiverWindow } from "../verify/bounds.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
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

/** One violation an approved exception covered, and the exception that covered it. */
export type WaivedViolation = {
  exceptionId: string;
  fact: RangeFailureFact;
};

export type RangeWaiverScan = {
  /** Whether the range verified once every covered violation was waived. */
  ok: boolean;
  /** The first waived violation when `ok`, otherwise the failure that stands. */
  verdict: RangeFailureFact;
  waived: WaivedViolation[];
  /** Verified leaf facts (stack bytes, recursion witnesses, etc.) when `verifyLeaf` produced them. */
  facts?: LeafFacts | null;
};

/**
 * Builds the spans approved exceptions cover, one sorted list per range, in one pass over the
 * ledger. A range's verification gets its own list once, so neither the range count nor the
 * exception count multiplies the work.
 */
export function waiverWindowsByRange(ledger: ExceptionsLedger | null): Map<string, WaiverWindow[]> {
  const byRange = new Map<string, WaiverWindow[]>();
  if (ledger === null) {
    return byRange;
  }
  for (let i = 0; i < ledger.exceptions.length; i++) {
    const entry = ledger.exceptions[i] as ExceptionEntry;
    if (entry.length <= 0) continue;
    if (exceptionKindWaivesCode(entry.kind, "illegal-memory-access") === false) continue;
    const window: WaiverWindow = {
      start: entry.offset,
      end: entry.offset + entry.length,
      exceptionId: entry.id,
    };
    const list = byRange.get(entry.range_id);
    if (list === undefined) {
      byRange.set(entry.range_id, [window]);
    } else {
      list.push(window);
    }
  }
  byRange.forEach((list: WaiverWindow[]) => {
    list.sort((a: WaiverWindow, b: WaiverWindow) => a.start - b.start);
  });
  return byRange;
}

/**
 * Verifies one range in a single pass, letting each approved exception waive only the
 * violation whose whole instruction its span covers. Every other instruction is checked in
 * the same pass, so a later access no exception covers is found and fails the range. The
 * spans must come from `waiverWindowsByRange` for this range.
 */
export function verifyRangeWithWaivers(
  rangeId: string,
  bytes: readonly number[],
  profile: LeafProfile,
  callCtx: CallContext | null,
  windows: readonly WaiverWindow[] | null,
  jumpTableCtx: JumpTableContext | null = null,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
  decodeOptions: SpanDecodeOptions | null = null,
  verifyCache: VerifyCacheCapability | null = null,
): RangeWaiverScan {
  const res = verifyLeaf(
    bytes,
    profile,
    callCtx,
    null,
    null,
    "bytes",
    windows,
    jumpTableCtx,
    null,
    allowedSyscalls,
    decodeOptions,
    windows !== null && windows.length > 0 ? null : verifyCache,
  );
  const waived: WaivedViolation[] = [];
  for (let i = 0; i < res.waived.length; i++) {
    const site = res.waived[i] as WaivedSite;
    waived.push({
      exceptionId: site.exceptionId,
      fact: {
        range_id: rangeId,
        ok: false,
        code: site.code,
        offset: site.offset,
        bytesHex: site.bytesHex,
        message: site.message,
      },
    });
  }
  if (res.ok && waived.length > 0) {
    return { ok: true, verdict: (waived[0] as WaivedViolation).fact, waived, facts: res.facts };
  }
  return {
    ok: res.ok,
    verdict: {
      range_id: rangeId,
      ok: res.ok,
      code: res.code,
      offset: res.offset,
      bytesHex: res.bytesHex,
      message: res.message,
    },
    waived,
    facts: res.facts,
  };
}

/**
 * Pre-read and pre-validated `exceptions.json` snapshot captured once by `verifyProject` and
 * forwarded into `auditProject`, avoiding a duplicate disk read and parse and closing the
 * TOCTOU gap between range waiver verification and ledger auditing.
 */
export type ExceptionsSnapshot =
  | { kind: "absent" }
  | { kind: "present"; text: string; sha256: string; ledger: ExceptionsLedger };

export type AuditOptions = {
  project: Project;
  sourceText?: string | null;
  sourceName?: string | null;
  /** Optional range_id the source file describes (when auditing a single-range hex source). */
  sourceRangeId?: string | null;
  /** Optional pre-computed per-range verification verdicts (from `zero verify`). */
  rangeVerdicts?: readonly RangeFailureFact[] | null;
  /**
   * Optional violations a range's verification waived, from `zero verify`. An exception is
   * judged against the violations it covered, not only the one the range last reported.
   */
  waivedSites?: readonly RangeFailureFact[] | null;
  /** Optional map of `exception.id -> fuzz hit count` from a fuzz coverage run. */
  fuzzHitsById?: ReadonlyMap<string, number> | null;
  /** Optional pre-read, pre-parsed `exceptions.json` snapshot from `verifyProject`. */
  exceptionsSnapshot?: ExceptionsSnapshot | null;
};

function emptyByKind(): Record<string, number> {
  const out: Record<string, number> = {};
  for (let i = 0; i < EXCEPTION_KINDS.length; i++) {
    out[EXCEPTION_KINDS[i] as string] = 0;
  }
  return out;
}

function totalCodeBytesOf(project: Project): number {
  const canExcludeData = hasElfMagic(project.app) || isWasmTarget(project.file.target);
  let total = 0;
  for (const range of project.file.ranges) {
    if (canExcludeData && range.kind === "data") continue;
    total += range.used_length;
  }
  return total;
}

/**
 * Evaluates a single native range when `rangeVerdicts` was not supplied by `zero verify`,
 * so standalone `zero audit` sees the same waivers and the same first uncovered failure.
 */
function verifyRangeForAudit(
  project: Project,
  range: RangeSpec,
  windows: readonly WaiverWindow[] | null,
): RangeWaiverScan {
  if (isWasmTarget(project.file.target)) {
    return {
      ok: false,
      verdict: { range_id: range.range_id, ok: false, code: "wasm-not-checked", offset: null, message: "" },
      waived: [],
    };
  }
  const arch = archById(project.file.target);
  if (arch === null) {
    return {
      ok: false,
      verdict: { range_id: range.range_id, ok: false, code: "target-unsupported", offset: null, message: "" },
      waived: [],
    };
  }
  const profile = profileForAbi(project.file.abi, arch);
  if (profile === null) {
    return {
      ok: false,
      verdict: { range_id: range.range_id, ok: false, code: "abi-unsupported", offset: null, message: "" },
      waived: [],
    };
  }
  const bytes = usedBytes(project.app, range);
  const targets = placementTargets(project.app, project.file.ranges);
  let callCtx: CallContext | null = null;
  if (targets.ok && targets.targets.length > 0) {
    const callerVaRes = resolveProjectRangeVa(project.app, range.file_offset, bytes.length);
    if (callerVaRes.ok === false) {
      return {
        ok: false,
        verdict: {
          range_id: range.range_id,
          ok: false,
          code: callerVaRes.code,
          offset: range.file_offset,
          message: callerVaRes.message,
        },
        waived: [],
      };
    }
    callCtx = { callerRangeId: range.range_id, callerVa: callerVaRes.vaddr, targets: targets.targets };
  }
  return verifyRangeWithWaivers(range.range_id, bytes, profile, callCtx, windows);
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

/** Whether an approved exception covers any violation a range's verification waived. */
function entryCoversAnyWaived(entry: ExceptionEntry, waived: readonly RangeFailureFact[]): boolean {
  for (let i = 0; i < waived.length; i++) {
    if (entryCoversFailure(entry, waived[i] as RangeFailureFact)) return true;
  }
  return false;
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

  let ledger: ExceptionsLedger | null = null;
  let exceptionsSha256: string | null = null;
  if (options.exceptionsSnapshot !== undefined && options.exceptionsSnapshot !== null) {
    if (options.exceptionsSnapshot.kind === "present") {
      exceptionsSha256 = options.exceptionsSnapshot.sha256;
      ledger = options.exceptionsSnapshot.ledger;
    }
  } else {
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
  const waivedByRange = new Map<string, RangeFailureFact[]>();
  const scansByRange = new Map<string, RangeWaiverScan>();
  const waiverWindows = waiverWindowsByRange(ledger);
  if (options.waivedSites !== undefined && options.waivedSites !== null) {
    for (let i = 0; i < options.waivedSites.length; i++) {
      const site = options.waivedSites[i]!;
      const list = waivedByRange.get(site.range_id);
      if (list === undefined) {
        waivedByRange.set(site.range_id, [site]);
      } else {
        list.push(site);
      }
    }
  }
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
      let waivedHere = waivedByRange.get(range.range_id);
      if (verdict === undefined && !isWasmTarget(project.file.target)) {
        let scan = scansByRange.get(range.range_id);
        if (scan === undefined) {
          scan = verifyRangeForAudit(project, range, waiverWindows.get(range.range_id) ?? null);
          scansByRange.set(range.range_id, scan);
          verdictsByRange.set(range.range_id, scan.verdict);
        }
        verdict = scan.verdict;
        if (waivedHere === undefined && scan.waived.length > 0) {
          const facts: RangeFailureFact[] = [];
          for (let w = 0; w < scan.waived.length; w++) {
            facts.push((scan.waived[w] as WaivedViolation).fact);
          }
          waivedHere = facts;
          waivedByRange.set(range.range_id, facts);
        }
      }
      if (waivedHere === undefined) {
        waivedHere = [];
      }
      if (verdict !== undefined && verdict.ok && waivedHere.length === 0) {
        problems.push({
          code: "exception-unnecessary",
          id: entry.id,
          range_id: entry.range_id,
          offset: entry.offset,
          message:
            'exception "' + entry.id + '" is unnecessary because range "' + range.range_id +
            '" verifies without waiving any check',
        });
      } else if (
        verdict !== undefined &&
        !verdict.ok &&
        !entryCoversFailure(entry, verdict) &&
        !entryCoversAnyWaived(entry, waivedHere)
      ) {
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

  // Also validate optional `coverage-exclusions.json` when present in the project directory.
  const covExclPath = join(project.dir, "coverage-exclusions.json");
  if (existsSync(covExclPath)) {
    const builtMap = buildProjectCoverageMap(project);
    if (builtMap.ok === false) {
      problems.push({
        code: builtMap.code,
        id: null,
        range_id: null,
        offset: builtMap.offset,
        message: "coverage-exclusions.json audit failed: " + builtMap.message,
      });
    } else {
      const exclRes = loadAndValidateExclusions(covExclPath, builtMap.map);
      if (exclRes.ok === false) {
        problems.push({
          code: exclRes.code,
          id: null,
          range_id: null,
          offset: null,
          message: exclRes.message,
        });
      }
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
