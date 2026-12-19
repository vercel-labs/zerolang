/**
 * Unified safe-by-default whole-project verification (`zero verify --project <dir>`).
 *
 * Composes five fail-closed checks into one verdict:
 *   1. Whole-image ELF64 verification (`verifyElf`) when `app` is an ELF64 executable,
 *      including W^X, NX stack, trap padding, guard gaps, CET notes, and derived syscalls.
 *   2. Per-range static verification (`verifyLeaf` for native targets, `verifyWasmModuleLeaf`
 *      for `wasm32`) with receipt-backed incremental skipping of unchanged ranges when the
 *      evaluator's authenticated receipt covers them (unless `--full` is set).
 *   3. Catalog placement digest verification (`resolveBundle` + `placedRangeProblem`).
 *   4. Exception ledger and inline `@unsafe` source audit (`auditProject`). A range failure
 *      is waived only when an approved, non-stale exception matches `(range_id, offset, kind)`
 *      and the failure code is overridable.
 *   5. Optional read-only source lint (`lintSource`) when `--source <hex>` is supplied.
 */
import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import {
  auditProject,
  coveringExceptionForFailure,
  readProjectExceptions,
  type AuditReport,
  type RangeFailureFact,
} from "../audit/audit.ts";
import {
  parseExceptionsJson,
  type ExceptionsLedger,
} from "../audit/exceptions.ts";
import {
  catalogRangesFor,
  placedRangeProblem,
  placementTargets,
  resolveBundle,
} from "../catalog/place.ts";
import { lintSource, type LintFinding } from "../lint/lint.ts";
import {
  loadProject,
  profileForAbi,
  usedBytes,
  type Project,
} from "../project/project.ts";
import { readEvaluatorKey } from "../receipt/key.ts";
import { checkReceipt, digestBytes } from "../receipt/receipt.ts";
import { currentDigest, loadRevision } from "../store/store.ts";
import {
  hasElfMagic,
  verifyElf,
  type AuthoredRange,
  type ElfCetPolicy,
  type ElfLayout,
  type ElfVerifyResult,
} from "./elf.ts";
import { verifyLeaf } from "./index.ts";
import { parseHexWithMap } from "./source-map.ts";
import { deriveAllowedSyscalls } from "./syscalls.ts";
import { isWasmTarget, validateWasmTargetAndAbi } from "../wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../wasm/verify-leaf.ts";

export type ProjectVerifyOptions = {
  projectDir: string;
  verifierVersion: string;
  layout?: ElfLayout;
  maxBssBytes?: number;
  requireGuardGaps?: boolean;
  cet?: ElfCetPolicy;
  indirectTargets?: readonly number[];
  /** Force full re-verification of every range even when an authenticated receipt matches. */
  full?: boolean;
  sourceText?: string | null;
  sourceName?: string | null;
  sourceRangeId?: string | null;
};

export type RangeVerifySummary = {
  range_id: string;
  kind: "authored" | "catalog";
  ok: boolean;
  code: string;
  message: string;
  cached: boolean;
  waived_by: string | null;
  bytes: number;
  offset: number | null;
};

export type ProjectLintSummary = {
  checked: boolean;
  ok: boolean;
  problems: LintFinding[];
};

export type ProjectVerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  project: string;
  target: string;
  abi: string;
  elf: ElfVerifyResult | null;
  derived_syscalls: string[];
  ranges: RangeVerifySummary[];
  cached_ranges: number;
  verified_ranges: number;
  audit: AuditReport | null;
  lint: ProjectLintSummary;
};

/**
 * Checks whether the current revision's authenticated receipt allows skipping unchanged
 * ranges whose live bytes match the recorded digest and have no exceptions attached.
 */
function authenticatedRangeDigests(
  project: Project,
  verifierVersion: string,
  exceptionsText: string | null,
  full: boolean,
): Map<string, string> {
  const cached = new Map<string, string>();
  if (full) return cached;
  const key = readEvaluatorKey();
  if (key === null) return cached;
  const current = currentDigest(project.dir);
  if (current === null) return cached;
  const rev = loadRevision(project.dir, current);
  if (rev.ok === false) return cached;
  const receipt = rev.sealed.receipt;
  if (
    receipt.verifier.version !== verifierVersion ||
    receipt.target !== project.file.target ||
    receipt.abi !== project.file.abi
  ) {
    return cached;
  }
  const checked = checkReceipt(
    rev.sealed,
    { app: rev.app, intent: project.intent, tests: project.tests, exceptions: exceptionsText },
    key,
  );
  if (checked.ok === false) return cached;

  // Never trust a cached range if any placed catalog bundle changed since the receipt.
  const receiptBundleById = new Map<string, string>();
  for (let i = 0; i < receipt.ranges.length; i++) {
    const rr = receipt.ranges[i]!;
    if (rr.bundle !== undefined) {
      receiptBundleById.set(rr.range_id, rr.bundle.digest);
    }
  }
  for (let i = 0; i < project.file.ranges.length; i++) {
    const range = project.file.ranges[i]!;
    if (range.catalog !== undefined) {
      if (receiptBundleById.get(range.range_id) !== range.catalog.bundle_digest) {
        return new Map<string, string>();
      }
    }
  }

  for (let i = 0; i < receipt.ranges.length; i++) {
    const rr = receipt.ranges[i]!;
    cached.set(rr.range_id, rr.digest);
  }
  return cached;
}

export function verifyProject(options: ProjectVerifyOptions): ProjectVerifyReport {
  const loaded = loadProject(options.projectDir);
  if (loaded.ok === false) {
    return {
      ok: false,
      code: loaded.code,
      message: loaded.message,
      project: options.projectDir,
      target: "",
      abi: "",
      elf: null,
      derived_syscalls: [],
      ranges: [],
      cached_ranges: 0,
      verified_ranges: 0,
      audit: null,
      lint: { checked: false, ok: true, problems: [] },
    };
  }
  const project = loaded.project;

  // Read exceptions.json (if present) once for both receipt validation and audit.
  const exFile = readProjectExceptions(project.dir);
  let ledger: ExceptionsLedger | null = null;
  let exceptionsText: string | null = null;
  if (exFile.kind === "present") {
    exceptionsText = exFile.text;
    const parsed = parseExceptionsJson(exFile.text);
    if (parsed.ok) {
      ledger = parsed.ledger;
    }
  }

  const rangesWithExceptions = new Set<string>();
  if (ledger !== null) {
    for (let i = 0; i < ledger.exceptions.length; i++) {
      rangesWithExceptions.add(ledger.exceptions[i]!.range_id);
    }
  }

  const cachedDigests = authenticatedRangeDigests(
    project,
    options.verifierVersion,
    exceptionsText,
    options.full === true,
  );

  let elfResult: ElfVerifyResult | null = null;
  let derivedSyscalls: string[] = [];
  if (!isWasmTarget(project.file.target) && hasElfMagic(project.app)) {
    const authored: AuthoredRange[] = [];
    for (let i = 0; i < project.file.ranges.length; i++) {
      const r = project.file.ranges[i]!;
      authored.push({
        range_id: r.range_id,
        file_offset: r.file_offset,
        capacity: r.capacity,
        used_length: r.used_length,
        allowed_edges: r.allowed_edges,
      });
    }
    const catList = catalogRangesFor(project.file.ranges);
    if (catList.ok === false) {
      return {
        ok: false,
        code: catList.code,
        message: catList.message,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: null,
        derived_syscalls: [],
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    const arch = archById(project.file.target) ?? DEFAULT_ARCH;
    elfResult = verifyElf(project.app, {
      ranges: authored,
      catalog: catList.list,
      layout: options.layout ?? "envelope",
      arch,
      maxBssBytes: options.maxBssBytes,
      requireGuardGaps: options.requireGuardGaps,
      cet: options.cet ?? "optional",
      indirectTargets: options.indirectTargets,
    });
    if (elfResult.ok) {
      derivedSyscalls = deriveAllowedSyscalls(elfResult.syscalls);
    }
  }

  const rangeSummaries: RangeVerifySummary[] = [];
  const failureFacts: RangeFailureFact[] = [];
  let cachedCount = 0;
  let verifiedCount = 0;

  if (isWasmTarget(project.file.target)) {
    const checked = validateWasmTargetAndAbi(project.file.target, project.file.abi);
    if (checked.ok === false) {
      return {
        ok: false,
        code: checked.code,
        message: checked.message,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: null,
        derived_syscalls: [],
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    const wasmRes = verifyWasmModuleLeaf(project.app, { profile: checked.profile });
    verifiedCount = project.file.ranges.length;
    for (let i = 0; i < project.file.ranges.length; i++) {
      const r = project.file.ranges[i]!;
      const fact: RangeFailureFact = {
        range_id: r.range_id,
        ok: wasmRes.ok,
        code: wasmRes.code,
        offset: wasmRes.offset,
        message: wasmRes.message,
      };
      failureFacts.push(fact);
      const waiver = coveringExceptionForFailure(ledger, fact);
      rangeSummaries.push({
        range_id: r.range_id,
        kind: "authored",
        ok: wasmRes.ok || waiver !== null,
        code: wasmRes.ok ? "verified" : waiver !== null ? "waived" : wasmRes.code,
        message: wasmRes.message,
        cached: false,
        waived_by: waiver === null ? null : waiver.id,
        bytes: r.used_length,
        offset: wasmRes.offset,
      });
    }
  } else {
    const arch = archById(project.file.target) ?? DEFAULT_ARCH;
    const profile = profileForAbi(project.file.abi, arch);
    if (profile === null) {
      return {
        ok: false,
        code: "abi-unsupported",
        message: "no verifier profile for abi " + project.file.abi,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: elfResult,
        derived_syscalls: derivedSyscalls,
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }

    for (let i = 0; i < project.file.ranges.length; i++) {
      const range = project.file.ranges[i]!;
      if (range.catalog !== undefined) {
        const resolved = resolveBundle(range.catalog);
        if (resolved.ok === false) {
          rangeSummaries.push({
            range_id: range.range_id,
            kind: "catalog",
            ok: false,
            code: resolved.code,
            message: resolved.message,
            cached: false,
            waived_by: null,
            bytes: range.used_length,
            offset: null,
          });
          verifiedCount += 1;
          continue;
        }
        const problem = placedRangeProblem(project.app, range, resolved);
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "catalog",
          ok: problem === null,
          code: problem === null ? "verified" : problem.code,
          message: problem === null ? "catalog placement verified" : problem.message,
          cached: false,
          waived_by: null,
          bytes: range.used_length,
          offset: null,
        });
        verifiedCount += 1;
        continue;
      }

      const bytes = usedBytes(project.app, range);
      const cachedDigest = cachedDigests.get(range.range_id);
      const canUseCache =
        cachedDigest !== undefined &&
        !rangesWithExceptions.has(range.range_id) &&
        digestBytes(bytes) === cachedDigest;

      if (canUseCache) {
        cachedCount += 1;
        failureFacts.push({
          range_id: range.range_id,
          ok: true,
          code: "verified",
          offset: null,
          message: "verified via authenticated receipt",
        });
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "authored",
          ok: true,
          code: "verified",
          message: "verified via authenticated receipt",
          cached: true,
          waived_by: null,
          bytes: bytes.length,
          offset: null,
        });
        continue;
      }

      verifiedCount += 1;
      const targets = placementTargets(project.app, project.file.ranges);
      if (targets.ok === false) {
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "authored",
          ok: false,
          code: targets.code,
          message: targets.message,
          cached: false,
          waived_by: null,
          bytes: bytes.length,
          offset: null,
        });
        continue;
      }
      const callCtx =
        targets.targets.length > 0
          ? { callerRangeId: range.range_id, callerVa: range.file_offset, targets: targets.targets }
          : null;
      const res = verifyLeaf(bytes, profile, callCtx);
      const fact: RangeFailureFact = {
        range_id: range.range_id,
        ok: res.ok,
        code: res.code,
        offset: res.offset,
        message: res.message,
      };
      failureFacts.push(fact);
      const waiver = coveringExceptionForFailure(ledger, fact);
      rangeSummaries.push({
        range_id: range.range_id,
        kind: "authored",
        ok: res.ok || waiver !== null,
        code: res.ok ? "verified" : waiver !== null ? "waived" : res.code,
        message: res.message,
        cached: false,
        waived_by: waiver === null ? null : waiver.id,
        bytes: bytes.length,
        offset: res.offset,
      });
    }
  }

  const audit = auditProject({
    project,
    sourceText: options.sourceText,
    sourceName: options.sourceName,
    sourceRangeId: options.sourceRangeId,
    rangeVerdicts: failureFacts,
  });

  const lintSummary: ProjectLintSummary = { checked: false, ok: true, problems: [] };
  if (
    options.sourceText !== undefined &&
    options.sourceText !== null &&
    !isWasmTarget(project.file.target)
  ) {
    lintSummary.checked = true;
    const arch = archById(project.file.target) ?? DEFAULT_ARCH;
    const parsed = parseHexWithMap(options.sourceText, options.sourceName ?? "source.hex");
    if (parsed.ok === false) {
      lintSummary.ok = false;
      lintSummary.problems.push({
        severity: "problem",
        code: parsed.error.code,
        message: parsed.error.message,
        line: parsed.error.line,
        offset: 0,
        authorComment: "",
        decodedMnemonic: null,
        instructionOffset: 0,
      });
    } else {
      const linted = lintSource(parsed.map, null, arch);
      if (linted.ok === false) {
        lintSummary.ok = false;
        lintSummary.problems.push({
          severity: "problem",
          code: linted.code,
          message: linted.message,
          line: linted.line ?? 0,
          offset: 0,
          authorComment: "",
          decodedMnemonic: null,
          instructionOffset: 0,
        });
      } else {
        lintSummary.problems = linted.report.problems;
        lintSummary.ok = linted.report.problems.length === 0;
      }
    }
  }

  // Decide final fail-closed verdict.
  if (elfResult !== null && elfResult.ok === false) {
    return {
      ok: false,
      code: elfResult.code,
      message: elfResult.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    };
  }
  if (audit.ok === false) {
    return {
      ok: false,
      code: audit.code,
      message: audit.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    };
  }
  for (let i = 0; i < rangeSummaries.length; i++) {
    const rs = rangeSummaries[i]!;
    if (rs.ok === false) {
      return {
        ok: false,
        code: rs.code,
        message: "range " + rs.range_id + ": " + rs.message,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: elfResult,
        derived_syscalls: derivedSyscalls,
        ranges: rangeSummaries,
        cached_ranges: cachedCount,
        verified_ranges: verifiedCount,
        audit,
        lint: lintSummary,
      };
    }
  }
  if (lintSummary.ok === false) {
    const first = lintSummary.problems[0];
    return {
      ok: false,
      code: first === undefined ? "lint-failed" : first.code,
      message: first === undefined ? "source lint failed" : first.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    };
  }

  return {
    ok: true,
    code: "verified",
    message:
      "project verified (" + String(verifiedCount) + " verified, " +
      String(cachedCount) + " cached, " + String(audit.total_exceptions) + " exception(s))",
    project: project.dir,
    target: project.file.target,
    abi: project.file.abi,
    elf: elfResult,
    derived_syscalls: derivedSyscalls,
    ranges: rangeSummaries,
    cached_ranges: cachedCount,
    verified_ranges: verifiedCount,
    audit,
    lint: lintSummary,
  };
}
