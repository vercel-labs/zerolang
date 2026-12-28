/**
 * Closed types and constants for `zero coverage`.
 *
 * Uses pure safe integers capped at `MAX_SAFE_COUNTER` (`2^53 - 1`, matching
 * TypeScript's exact integer range and `native/guest-exec.c`'s C cap) with zero
 * `BigInt` and no open index signatures so Node 24 and `scriptc --strict` produce
 * byte-identical results.
 */

export const COVERAGE_MAP_SCHEMA = "zerolang-covmap-v1";
export const COVRAW_SCHEMA = "zerolang-covraw-v1";
export const COVERAGE_REPORT_SCHEMA = "zerolang-coverage-v1";

/** Shared counter saturation cap (`2^53 - 1`) across C and TypeScript. */
export const MAX_SAFE_COUNTER = 9007199254740991;

export type CoverageStatus = "proved" | "tested" | "uncovered";
export type CoverageProvenance = "direct" | "script";
export type CoverageScope = "authored" | "all";
export type RoutineScope = "authored" | "catalog";
export type SelectorMode = "distinct-arcs" | "selector-arms";

export type BranchArmKind =
  | "fallthrough"
  | "taken"
  | "table"
  | "else"
  | "then"
  | "default";

export type SaturatingAddResult = {
  value: number;
  saturated: boolean;
};

/** Adds two non-negative integer counts, saturating at `MAX_SAFE_COUNTER`. */
export function saturatingAdd(a: number, b: number): SaturatingAddResult {
  const safeA = a < 0 ? 0 : a >= MAX_SAFE_COUNTER ? MAX_SAFE_COUNTER : Math.trunc(a);
  const safeB = b < 0 ? 0 : b >= MAX_SAFE_COUNTER ? MAX_SAFE_COUNTER : Math.trunc(b);
  if (safeA >= MAX_SAFE_COUNTER || safeB >= MAX_SAFE_COUNTER) {
    return { value: MAX_SAFE_COUNTER, saturated: true };
  }
  if (safeB > MAX_SAFE_COUNTER - safeA) {
    return { value: MAX_SAFE_COUNTER, saturated: true };
  }
  return { value: safeA + safeB, saturated: false };
}

export type CoverageSubject = {
  target: string;
  image_sha256: string;
  slice_offset: number;
  slice_length: number;
  wasm_func_index: number | null;
  map_digest: string;
  selector_mode: SelectorMode;
  exclusions_digest: string | null;
  verification_subject_digest?: string | null;
};

export type BranchArmSpec = {
  arm: number;
  kind: BranchArmKind;
  target_offset: number | null;
};

export type MappedBranch = {
  image_offset: number;
  range_id: string;
  offset: number;
  line: number;
  block_id: number;
  /** Gapless 0-based block index within `line`, per `geninfo(1)`. */
  line_block_id: number;
  mnemonic: string;
  arms: BranchArmSpec[];
};

export type MappedInsn = {
  image_offset: number;
  range_id: string;
  offset: number;
  length: number;
  bytes_hex: string;
  mnemonic: string;
  block_id: number;
  line: number;
  /** Additional 1-based source lines when an instruction spans multiple lines. */
  split_lines: number[];
};

export type MappedLine = {
  file: string;
  line: number;
  range_id: string;
  executable: boolean;
  insn_offsets: number[];
  text: string;
};

export type CatalogPinInfo = {
  id: string;
  version: string;
  bundle_digest: string;
};

export type MappedRoutine = {
  range_id: string;
  scope: RoutineScope;
  file_offset: number;
  used_length: number;
  capacity: number;
  entry_image_offset: number;
  wasm_func_index: number | null;
  start_line: number;
  end_line: number;
  catalog_pin: CatalogPinInfo | null;
  insns: MappedInsn[];
  branches: MappedBranch[];
  lines: MappedLine[];
};

export type CoverageMap = {
  schema: string;
  target: string;
  project: string;
  image_sha256: string;
  map_digest: string;
  selector_mode: SelectorMode;
  verification_subject_digest?: string | null;
  routines: MappedRoutine[];
  insn_by_offset: Map<number, MappedInsn>;
  branch_by_offset: Map<number, MappedBranch>;
};

export type CoverageMapResult =
  | { ok: true; map: CoverageMap }
  | { ok: false; code: string; message: string; offset: number | null };

export type CovRawManifest = {
  tests_digest: string | null;
  expected_cases: number;
  completed_cases: number;
  expected_shards: number;
  completed_shards: number;
  all_cases_passed: boolean;
  complete: boolean;
  truncated: boolean;
  saturated: boolean;
  tool_version: string;
  backend: string;
  whole_run_complete?: boolean;
};

export type CovRawEntryCount = {
  range_id: string;
  test_entries: number;
  fuzz_entries: number;
};

export type CovRawInsnCount = {
  image_offset: number;
  test_hits: number;
  fuzz_hits: number;
};

export type CovRawBranchCount = {
  image_offset: number;
  arm: number;
  test_hits: number;
  fuzz_hits: number;
};

export type CovRawCheckedSums = {
  test_insn_sum: number;
  fuzz_insn_sum: number;
  test_branch_sum: number;
  fuzz_branch_sum: number;
};

export type CovRawSeal = {
  algorithm: string;
  digest: string;
  mac: string;
};

export type CovRawPayload = {
  schema: string;
  provenance: CoverageProvenance;
  subject: CoverageSubject;
  run_id: string;
  constituent_run_ids: string[];
  manifest: CovRawManifest;
  entries: CovRawEntryCount[];
  insns: CovRawInsnCount[];
  branches: CovRawBranchCount[];
  checked_sums: CovRawCheckedSums;
};

export type CovRawFile = CovRawPayload & {
  seal: CovRawSeal | null;
};

export type CoverageBucket = {
  total: number;
  proved: number;
  tested_only: number;
  covered: number;
  uncovered: number;
  excluded: number;
  pct_covered: number | null;
  pct_proved: number | null;
};

export type RoutineSummary = {
  range_id: string;
  scope: RoutineScope;
  entry_hits: number;
  test_entries: number;
  fuzz_entries: number;
  routine_spec_proved: boolean;
  all_instructions_proved: boolean;
  status: CoverageStatus;
  bytes: CoverageBucket;
  instructions: CoverageBucket;
  branches: CoverageBucket;
  lines: CoverageBucket;
  catalog_pin: CatalogPinInfo | null;
};

export type CoverageSummary = {
  scope: CoverageScope;
  require_passing_tests_only: boolean;
  bytes: CoverageBucket;
  instructions: CoverageBucket;
  branches: CoverageBucket;
  routines: CoverageBucket;
  lines: CoverageBucket;
};

export type GateFailure = {
  metric: string;
  code:
    | "cov-below-min"
    | "cov-empty-metric"
    | "cov-exclusion-budget-exceeded"
    | "cov-incomplete"
    | "cov-truncated";
  actual_covered: number;
  actual_total: number;
  actual_pct: number | null;
  required_pct: number;
  message: string;
};

export type GateVerdict = {
  active: boolean;
  passed: boolean;
  code:
    | "ok"
    | "cov-below-min"
    | "cov-empty-metric"
    | "cov-exclusion-budget-exceeded"
    | "cov-incomplete"
    | "cov-truncated";
  thresholds: {
    bytes_pct: number | null;
    insns_pct: number | null;
    branches_pct: number | null;
    routines_pct: number | null;
    lines_pct: number | null;
    max_excluded_pct: number;
  };
  failures: GateFailure[];
};

export type ExcludedSummary = {
  entries: number;
  bytes: number;
  instructions: number;
  branches: number;
  lines: number;
  routines: number;
  pct_of_gross_bytes: number | null;
};

export type ForeignCoverageProvenance = {
  elf_sha256: string;
  target: string;
  elf_type: string;
  symbol: string;
  vaddr: number;
  file_offset: number;
  size: number;
  code_sha256: string;
  checked_reloc_count: number;
  reloc_audit_digest: string;
  ro_region_count: number;
  abi_id: string;
  signature_id: string | null;
  caller_stack_bytes: number;
  verification_subject_digest: string;
};

export type CoverageSummaryReport = {
  schema: string;
  ok: boolean;
  code: string;
  target: string;
  project: string;
  image_sha256: string;
  map_digest: string;
  selector_mode: SelectorMode;
  scope: CoverageScope;
  complete: boolean;
  whole_run_complete?: boolean;
  whole_image_verified?: boolean;
  unverified?: boolean;
  skipped_symbols?: number;
  verification_subject_digest?: string | null;
  elf_symbol?: ForeignCoverageProvenance;
  truncated: boolean;
  saturated: boolean;
  exclusions_digest: string | null;
  excluded: ExcludedSummary;
  gross: CoverageSummary;
  summary: CoverageSummary;
  routines: RoutineSummary[];
  gate?: GateVerdict;
};
