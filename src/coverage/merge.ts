/**
 * Lineage-preserving merge for `zerolang-covraw-v1` counter files.
 *
 * Enforces identical subject compatibility (`target`, `image_sha256`, `map_digest`,
 * `selector_mode`, `exclusions_digest`, slice coordinates), deduplicates repeated leaf
 * imports via `constituent_run_ids`, fails closed on conflicting or partially overlapping
 * merges (`cov-merge-conflict`), preserves separate `test_hits` and `fuzz_hits` through
 * arbitrary merge nesting, saturates at `2^53 - 1`, and seals trusted `direct` merges
 * with the external evaluator key.
 */
import { buildCovRawFile, verifyCovRawSeal } from "./covraw.ts";
import {
  saturatingAdd,
  type CoverageMap,
  type CoverageProvenance,
  type CoverageSubject,
  type CovRawBranchCount,
  type CovRawEntryCount,
  type CovRawFile,
  type CovRawInsnCount,
  type CovRawManifest,
} from "./types.ts";

export type MergeCovRawOptions = {
  map?: CoverageMap | null;
  evaluatorKey?: string | null;
  requireSealed?: boolean;
  /** When true, allow unsealed `provenance: "script"` counters for non-gate developer workflows. */
  allowScriptCounters?: boolean;
  expectedTestsDigest?: string | null;
  toolVersion?: string;
};

export type MergeCovRawResult =
  | { ok: true; merged: CovRawFile; inputs_total: number; inputs_deduped: number }
  | { ok: false; code: string; message: string };

function subjectsCompatible(a: CoverageSubject, b: CoverageSubject): boolean {
  return (
    a.target === b.target &&
    a.image_sha256 === b.image_sha256 &&
    a.wasm_func_index === b.wasm_func_index &&
    a.map_digest === b.map_digest &&
    a.selector_mode === b.selector_mode &&
    a.exclusions_digest === b.exclusions_digest &&
    (a.verification_subject_digest ?? null) === (b.verification_subject_digest ?? null)
  );
}

function widenSubject(a: CoverageSubject, b: CoverageSubject): CoverageSubject {
  if (a.slice_offset === b.slice_offset && a.slice_length === b.slice_length) {
    return a;
  }
  const start = a.slice_offset < b.slice_offset ? a.slice_offset : b.slice_offset;
  const endA = a.slice_offset + a.slice_length;
  const endB = b.slice_offset + b.slice_length;
  const end = endA > endB ? endA : endB;
  return {
    ...a,
    slice_offset: start,
    slice_length: end - start,
  };
}

function hasAnyOverlap(items: readonly string[], set: ReadonlySet<string>): boolean {
  for (let i = 0; i < items.length; i++) {
    if (set.has(items[i] as string)) return true;
  }
  return false;
}

function sortedUnique(set: ReadonlySet<string>): string[] {
  const out: string[] = [];
  set.forEach((v) => out.push(v));
  out.sort();
  return out;
}

/**
 * Merges one or more `CovRawFile` counter files into one canonical `CovRawFile`.
 */
export function mergeCovRawFiles(
  files: readonly CovRawFile[],
  options: MergeCovRawOptions = {},
): MergeCovRawResult {
  if (files.length === 0) {
    return { ok: false, code: "cov-merge-empty", message: "at least one counter file is required to merge" };
  }

  const map = options.map ?? null;
  const evaluatorKey = options.evaluatorKey ?? null;
  const requireSealed = options.requireSealed ?? false;
  const allowScriptCounters = options.allowScriptCounters ?? false;
  const expectedTestsDigest = options.expectedTestsDigest ?? null;

  // Validate every input against optional seal policy, map, and subject compatibility.
  let mergedSubject: CoverageSubject = (files[0] as CovRawFile).subject;
  let allDirect = true;
  let allSealedValid = true;

  for (let i = 0; i < files.length; i++) {
    const f = files[i] as CovRawFile;
    if (!subjectsCompatible(mergedSubject, f.subject)) {
      return {
        ok: false,
        code: "cov-merge-incompatible",
        message: "counter file " + String(i) + " subject does not match first counter file",
      };
    }
    mergedSubject = widenSubject(mergedSubject, f.subject);
    if (map !== null) {
      if (
        f.subject.target !== map.target ||
        f.subject.image_sha256 !== map.image_sha256 ||
        f.subject.map_digest !== map.map_digest ||
        f.subject.selector_mode !== map.selector_mode ||
        (f.subject.verification_subject_digest ?? null) !== (map.verification_subject_digest ?? null)
      ) {
        return {
          ok: false,
          code: "cov-merge-incompatible",
          message: "counter file " + String(i) + " subject does not match verified coverage map",
        };
      }
    }
    if (expectedTestsDigest !== null && f.manifest.tests_digest !== null && f.manifest.tests_digest !== expectedTestsDigest) {
      return {
        ok: false,
        code: "cov-stale-tests",
        message: "counter file " + String(i) + " tests_digest does not match current project tests",
      };
    }
    if (f.provenance !== "direct") {
      allDirect = false;
      allSealedValid = false;
      if (requireSealed) {
        return {
          ok: false,
          code: "cov-untrusted-evidence",
          message: "counter file " + String(i) + " has provenance " + f.provenance + " and is not gate-grade",
        };
      }
      if (f.provenance === "script" && !allowScriptCounters) {
        return {
          ok: false,
          code: "cov-script-untrusted",
          message:
            "counter file " +
            String(i) +
            " has unsealed script provenance; pass --allow-script-counters for non-gate developer inspection",
        };
      }
    } else if (evaluatorKey !== null) {
      const check = verifyCovRawSeal(f, evaluatorKey);
      if (check.ok === false) {
        allSealedValid = false;
        if (requireSealed) {
          return check;
        }
      }
    } else if (requireSealed) {
      return {
        ok: false,
        code: "cov-untrusted-evidence",
        message: "evaluator key is required to verify counter seals",
      };
    }
  }

  // Sort inputs so larger lineage sets come first (ensuring `merge(B, merge(A, B))`
  // recognizes `B` as already included in `merge(A, B)` cleanly regardless of CLI order).
  const ordered: CovRawFile[] = [];
  for (let i = 0; i < files.length; i++) {
    ordered.push(files[i] as CovRawFile);
  }
  ordered.sort((a, b) => {
    if (b.constituent_run_ids.length !== a.constituent_run_ids.length) {
      return b.constituent_run_ids.length - a.constituent_run_ids.length;
    }
    return a.run_id < b.run_id ? -1 : a.run_id > b.run_id ? 1 : 0;
  });

  const absorbedIds = new Set<string>();
  const absorbedByLineage = new Map<string, string>();
  const entryMap = new Map<string, CovRawEntryCount>();
  const insnMap = new Map<number, CovRawInsnCount>();
  const branchMap = new Map<string, CovRawBranchCount>();

  let deduped = 0;
  let testsDigest: string | null = null;
  let expectedCases = 0;
  let completedCases = 0;
  let expectedShards = 0;
  let completedShards = 0;
  let allCasesPassed = true;
  let complete = true;
  let truncated = false;
  let saturated = false;
  let sawWholeRunComplete = false;
  let wholeRunComplete = true;
  const backends = new Set<string>();
  let toolVersion = options.toolVersion ?? (ordered[0] as CovRawFile).manifest.tool_version;

  for (let i = 0; i < ordered.length; i++) {
    const f = ordered[i] as CovRawFile;
    const sortedLineage: string[] = [];
    for (let k = 0; k < f.constituent_run_ids.length; k++) {
      sortedLineage.push(f.constituent_run_ids[k] as string);
    }
    sortedLineage.sort();
    const lineageKey = sortedLineage.join(",");

    const existingForLineage = absorbedByLineage.get(lineageKey);
    if (existingForLineage !== undefined) {
      if (existingForLineage === f.run_id) {
        deduped += 1;
        continue;
      }
      return {
        ok: false,
        code: "cov-merge-conflict",
        message: "counter file " + f.run_id + " shares identical constituent lineage with conflicting payload " + existingForLineage,
      };
    }
    if (f.constituent_run_ids.length === 1 && f.constituent_run_ids[0] === f.run_id && absorbedIds.has(f.run_id)) {
      deduped += 1;
      continue;
    }
    if (hasAnyOverlap(f.constituent_run_ids, absorbedIds)) {
      return {
        ok: false,
        code: "cov-merge-conflict",
        message: "counter file " + f.run_id + " overlaps already merged constituent runs with unverified or conflicting payload",
      };
    }

    absorbedByLineage.set(lineageKey, f.run_id);
    for (let k = 0; k < f.constituent_run_ids.length; k++) {
      absorbedIds.add(f.constituent_run_ids[k] as string);
    }

    if (f.manifest.tests_digest !== null) {
      if (testsDigest === null) {
        testsDigest = f.manifest.tests_digest;
      } else if (testsDigest !== f.manifest.tests_digest) {
        return {
          ok: false,
          code: "cov-stale-tests",
          message: "cannot merge counter files recorded against different tests_digest values",
        };
      }
    }

    const expC = saturatingAdd(expectedCases, f.manifest.expected_cases);
    expectedCases = expC.value;
    if (expC.saturated) saturated = true;
    const compC = saturatingAdd(completedCases, f.manifest.completed_cases);
    completedCases = compC.value;
    if (compC.saturated) saturated = true;
    const expS = saturatingAdd(expectedShards, f.manifest.expected_shards);
    expectedShards = expS.value;
    if (expS.saturated) saturated = true;
    const compS = saturatingAdd(completedShards, f.manifest.completed_shards);
    completedShards = compS.value;
    if (compS.saturated) saturated = true;

    if (!f.manifest.all_cases_passed) allCasesPassed = false;
    if (!f.manifest.complete) complete = false;
    if (f.manifest.truncated) truncated = true;
    if (f.manifest.saturated) saturated = true;
    if (f.manifest.whole_run_complete !== undefined) {
      sawWholeRunComplete = true;
      if (f.manifest.whole_run_complete === false) {
        wholeRunComplete = false;
      }
    }
    backends.add(f.manifest.backend);

    for (let k = 0; k < f.entries.length; k++) {
      const e = f.entries[k] as CovRawEntryCount;
      const prev = entryMap.get(e.range_id);
      if (prev === undefined) {
        entryMap.set(e.range_id, {
          range_id: e.range_id,
          test_entries: e.test_entries,
          fuzz_entries: e.fuzz_entries,
        });
      } else {
        const te = saturatingAdd(prev.test_entries, e.test_entries);
        const fe = saturatingAdd(prev.fuzz_entries, e.fuzz_entries);
        prev.test_entries = te.value;
        prev.fuzz_entries = fe.value;
        if (te.saturated || fe.saturated) saturated = true;
      }
    }

    for (let k = 0; k < f.insns.length; k++) {
      const r = f.insns[k] as CovRawInsnCount;
      const prev = insnMap.get(r.image_offset);
      if (prev === undefined) {
        insnMap.set(r.image_offset, {
          image_offset: r.image_offset,
          test_hits: r.test_hits,
          fuzz_hits: r.fuzz_hits,
        });
      } else {
        const th = saturatingAdd(prev.test_hits, r.test_hits);
        const fh = saturatingAdd(prev.fuzz_hits, r.fuzz_hits);
        prev.test_hits = th.value;
        prev.fuzz_hits = fh.value;
        if (th.saturated || fh.saturated) saturated = true;
      }
    }

    for (let k = 0; k < f.branches.length; k++) {
      const r = f.branches[k] as CovRawBranchCount;
      const key = String(r.image_offset) + ":" + String(r.arm);
      const prev = branchMap.get(key);
      if (prev === undefined) {
        branchMap.set(key, {
          image_offset: r.image_offset,
          arm: r.arm,
          test_hits: r.test_hits,
          fuzz_hits: r.fuzz_hits,
        });
      } else {
        const th = saturatingAdd(prev.test_hits, r.test_hits);
        const fh = saturatingAdd(prev.fuzz_hits, r.fuzz_hits);
        prev.test_hits = th.value;
        prev.fuzz_hits = fh.value;
        if (th.saturated || fh.saturated) saturated = true;
      }
    }
  }

  const entries: CovRawEntryCount[] = [];
  entryMap.forEach((v) => entries.push(v));
  const insns: CovRawInsnCount[] = [];
  insnMap.forEach((v) => insns.push(v));
  const branches: CovRawBranchCount[] = [];
  branchMap.forEach((v) => branches.push(v));

  const backendList = sortedUnique(backends);
  const manifest: CovRawManifest = {
    tests_digest: testsDigest,
    expected_cases: expectedCases,
    completed_cases: completedCases,
    expected_shards: expectedShards,
    completed_shards: completedShards,
    all_cases_passed: allCasesPassed,
    complete:
      complete &&
      allCasesPassed &&
      !truncated &&
      completedCases >= expectedCases &&
      completedShards >= expectedShards,
    truncated,
    saturated,
    tool_version: toolVersion,
    backend: backendList.join("+"),
  };
  if (sawWholeRunComplete) {
    manifest.whole_run_complete = wholeRunComplete;
  }

  const provenance: CoverageProvenance = allDirect ? "direct" : "script";
  const sealKey = allDirect && allSealedValid && evaluatorKey !== null ? evaluatorKey : null;
  const merged = buildCovRawFile({
    provenance,
    subject: mergedSubject,
    manifest,
    entries,
    insns,
    branches,
    constituentRunIds: sortedUnique(absorbedIds),
    evaluatorKey: sealKey,
  });

  return {
    ok: true,
    merged,
    inputs_total: files.length,
    inputs_deduped: deduped,
  };
}
