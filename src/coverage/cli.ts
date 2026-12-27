/**
 * CLI handler for `zero coverage`.
 *
 * Subcommands:
 *   - `zero coverage merge --counters <file-or-dir>... -o <path> [--project <dir>] [--require-sealed]`
 *   - `zero coverage report --project <dir> --counters <file-or-dir>... [--range <id>] [--source <hex>]
 *       [--scope authored|all] [--format json|summary] [--gate-require-passing-tests] [--require-sealed]`
 *   - `zero coverage --project <dir> [...]` (one-step shorthand: runs verified tests, optionally `--fuzz`,
 *       merges counters, and prints JSON or summary report)
 */
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";

import { MAX_JSON_CHARS } from "../catalog/json.ts";
import { removeDirRecursiveWithRetry } from "../fs-cleanup.ts";
import { runProjectFuzz } from "../fuzz/project-fuzz.ts";
import { findRange, loadProject, testsDigest, type RangeSpec } from "../project/project.ts";
import { readEvaluatorKey } from "../receipt/key.ts";
import { MAX_BSS_BYTES_USAGE, parseMaxBssBytes } from "../verify/elf.ts";
import { parseHexWithMap, type ByteSourceMap } from "../verify/source-map.ts";
import { runProjectLeafCasesWithCoverage, writeCovRawToDir } from "./collect.ts";
import { emitCoberturaXml, type CoberturaEmitResult } from "./cobertura.ts";
import { parseCovRawJson, serializeCovRawFile } from "./covraw.ts";
import {
  checkExcludedNotExecuted,
  loadAndValidateExclusions,
  type ValidatedExclusions,
} from "./exclusions.ts";
import {
  evaluateCoverageGate,
  hasAnyMinThreshold,
  parseThresholdBp,
  type GateThresholds,
} from "./gate.ts";
import { renderHexView } from "./hex-view.ts";
import { emitLcovTested, type LcovEmitResult } from "./lcov.ts";
import { buildProjectCoverageMap, buildWasmCoverageMap } from "./map.ts";
import { parseWasmFeaturesFlags } from "../wasm/types.ts";
import { mergeCovRawFiles } from "./merge.ts";
import { createEvaluatorScratchDir, isWithinRoot, writeFileSafeNoFollow } from "./safe-io.ts";
import { formatSummaryTable, summarizeCoverage } from "./summary.ts";
import { runWasmCasesWithCoverage } from "./wasm-collect.ts";
import type { CoverageMap, CoverageScope, CovRawFile } from "./types.ts";

const EXIT_OK = 0;
const EXIT_REJECTED = 1;
const EXIT_USAGE = 2;
const TOOL_VERSION = "0.15.0";

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageErr(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message }) + "\n");
  return EXIT_USAGE;
}

function backendErr(code: string, message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code, message }) + "\n");
  return EXIT_USAGE;
}

function refuse(code: string, message: string): number {
  emit(JSON.stringify({ ok: false, code, message }, null, 2));
  return EXIT_REJECTED;
}

function readBoundedRegularFile(path: string): { ok: true; text: string } | { ok: false; code: string; message: string } {
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (err) {
    return { ok: false, code: "cov-raw-unreadable", message: "cannot open " + path + ": " + (err as Error).message };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "cov-raw-unreadable", message: path + " is not a regular file" };
    }
    if (st.size > MAX_JSON_CHARS) {
      return { ok: false, code: "cov-raw-invalid", message: path + " exceeds " + String(MAX_JSON_CHARS) + "-byte limit" };
    }
    const buf = Buffer.allocUnsafe(MAX_JSON_CHARS + 1);
    let total = 0;
    while (total <= MAX_JSON_CHARS) {
      const n = readSync(fd, buf, total, MAX_JSON_CHARS + 1 - total, null);
      if (n <= 0) break;
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return { ok: false, code: "cov-raw-invalid", message: path + " exceeds " + String(MAX_JSON_CHARS) + "-byte limit" };
    }
    return { ok: true, text: buf.subarray(0, total).toString("utf8") };
  } catch (err) {
    return { ok: false, code: "cov-raw-unreadable", message: "cannot read " + path + ": " + (err as Error).message };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close error
    }
  }
}

function expandCounterPaths(inputs: readonly string[]): { ok: true; files: string[] } | { ok: false; code: string; message: string } {
  const files: string[] = [];
  for (let i = 0; i < inputs.length; i++) {
    const p = inputs[i] as string;
    let st;
    try {
      st = lstatSync(p);
    } catch (err) {
      return { ok: false, code: "cov-raw-unreadable", message: "cannot stat " + p + ": " + (err as Error).message };
    }
    if (st.isSymbolicLink()) {
      return { ok: false, code: "cov-raw-unreadable", message: p + " must not be a symbolic link" };
    }
    if (st.isDirectory()) {
      const entries = readdirSync(p);
      entries.sort();
      for (let j = 0; j < entries.length; j++) {
        const name = entries[j] as string;
        if (!name.endsWith(".json")) continue;
        files.push(join(p, name));
      }
    } else if (st.isFile()) {
      files.push(p);
    } else {
      return { ok: false, code: "cov-raw-unreadable", message: p + " is neither a regular file nor a directory" };
    }
  }
  return { ok: true, files };
}

function loadSourceMap(path: string): { ok: true; map: ByteSourceMap } | { ok: false; code: string; message: string } {
  const read = readBoundedRegularFile(path);
  if (read.ok === false) return read;
  const parsed = parseHexWithMap(read.text, path);
  if (parsed.ok === false) {
    return { ok: false, code: "cov-source-mismatch", message: path + ": " + parsed.error.message };
  }
  return { ok: true, map: parsed.map };
}

function parseNonNegIntFlag(text: string, flagName: string): number | null {
  if (!/^[0-9]+$/.test(text)) return null;
  const n = Number(text);
  if (!Number.isSafeInteger(n) || n < 0) return null;
  void flagName;
  return n;
}

function runMergeSubcommand(args: readonly string[]): number {
  const counterInputs: string[] = [];
  let outputPath: string | null = null;
  let projectDir: string | null = null;
  let maxBssBytes: number | undefined = undefined;
  let requireSealed = false;
  let allowScriptCounters = false;

  let i = 0;
  while (i < args.length) {
    const tok = args[i] as string;
    i += 1;
    if (tok === "--counters") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--counters needs a file or directory path");
      counterInputs.push(val);
      i += 1;
    } else if (tok.startsWith("--counters=")) {
      const val = tok.slice("--counters=".length);
      if (val.length === 0) return usageErr("--counters needs a file or directory path");
      counterInputs.push(val);
    } else if (tok === "-o" || tok === "--out") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr(tok + " needs an output file path");
      outputPath = val;
      i += 1;
    } else if (tok.startsWith("--out=")) {
      const val = tok.slice("--out=".length);
      if (val.length === 0) return usageErr("--out needs an output file path");
      outputPath = val;
    } else if (tok === "--project") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--project needs a directory path");
      projectDir = val;
      i += 1;
    } else if (tok.startsWith("--project=")) {
      const val = tok.slice("--project=".length);
      if (val.length === 0) return usageErr("--project needs a directory path");
      projectDir = val;
    } else if (tok === "--require-sealed") {
      requireSealed = true;
    } else if (tok === "--allow-script-counters") {
      allowScriptCounters = true;
    } else if (tok === "--max-bss-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsedBss = val !== null ? parseMaxBssBytes(val) : null;
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
      i += 1;
    } else if (tok.startsWith("--max-bss-bytes=")) {
      const parsedBss = parseMaxBssBytes(tok.slice("--max-bss-bytes=".length));
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
    } else if (tok === "--json") {
      // JSON is the default output format.
    } else {
      return usageErr("unknown flag for coverage merge: " + tok);
    }
  }

  if (counterInputs.length === 0) {
    return usageErr("coverage merge requires at least one --counters <file-or-dir>");
  }
  if (outputPath === null) {
    return usageErr("coverage merge requires -o <path>");
  }

  let map: CoverageMap | null = null;
  let expectedTestsDigest: string | null = null;
  if (projectDir !== null) {
    const loaded = loadProject(projectDir);
    if (loaded.ok === false) {
      return refuse(loaded.code, loaded.message);
    }
    const built = buildProjectCoverageMap(loaded.project, { maxBssBytes });
    if (built.ok === false) {
      return refuse(built.code, built.message);
    }
    map = built.map;
    expectedTestsDigest = testsDigest(loaded.project);
  }

  const expanded = expandCounterPaths(counterInputs);
  if (expanded.ok === false) {
    return refuse(expanded.code, expanded.message);
  }
  if (expanded.files.length === 0) {
    return refuse("cov-merge-empty", "no counter JSON files found in the given --counters paths");
  }

  const parsedFiles: CovRawFile[] = [];
  for (let k = 0; k < expanded.files.length; k++) {
    const fpath = expanded.files[k] as string;
    const raw = readBoundedRegularFile(fpath);
    if (raw.ok === false) {
      return refuse(raw.code, raw.message);
    }
    const parsed = parseCovRawJson(raw.text, map);
    if (parsed.ok === false) {
      return refuse(parsed.code, fpath + ": " + parsed.message);
    }
    parsedFiles.push(parsed.file);
  }

  const key = readEvaluatorKey();
  const mergedRes = mergeCovRawFiles(parsedFiles, {
    map,
    evaluatorKey: key,
    requireSealed,
    allowScriptCounters,
    expectedTestsDigest,
  });
  if (mergedRes.ok === false) {
    return refuse(mergedRes.code, mergedRes.message);
  }

  let mergeRootBound: string | null = null;
  if (projectDir !== null && isWithinRoot(resolve(outputPath), resolve(projectDir))) {
    mergeRootBound = projectDir;
  }
  try {
    writeFileSafeNoFollow(outputPath, serializeCovRawFile(mergedRes.merged) + "\n", mergeRootBound);
  } catch (err) {
    const msg: string = err instanceof Error ? err.message : String(err);
    return refuse("cov-write-failed", "cannot write " + outputPath + ": " + msg);
  }

  emit(
    JSON.stringify(
      {
        ok: true,
        code: "ok",
        action: "merge",
        output: outputPath,
        run_id: mergedRes.merged.run_id,
        constituent_runs: mergedRes.merged.constituent_run_ids.length,
        inputs_total: mergedRes.inputs_total,
        inputs_deduped: mergedRes.inputs_deduped,
        provenance: mergedRes.merged.provenance,
        sealed: mergedRes.merged.seal !== null,
        complete: mergedRes.merged.manifest.complete,
        truncated: mergedRes.merged.manifest.truncated,
        saturated: mergedRes.merged.manifest.saturated,
      },
      null,
      2,
    ),
  );
  return EXIT_OK;
}

function runReportOrOneStep(args: readonly string[], isExplicitReport: boolean): number {
  let projectDir: string | null = null;
  let maxBssBytes: number | undefined = undefined;
  let rangeFilter: string | null = null;
  let sourcePath: string | null = null;
  let exclusionsPath: string | null = null;
  let exclusionsPolicyPath: string | null = null;
  let scope: CoverageScope = "authored";
  let format: "json" | "summary" = "json";
  let requirePassingTestsOnly = false;
  let requireSealed = false;
  let allowScriptCounters = false;
  let wantFuzz = false;
  let fuzzIterations: number | null = null;
  let fuzzSeed: number | null = null;
  let minBytesBp: number | null = null;
  let minInsnsBp: number | null = null;
  let minBranchesBp: number | null = null;
  let minRoutinesBp: number | null = null;
  let minLinesBp: number | null = null;
  let maxExcludedBp = 0;
  let explicitMaxExcluded = false;
  const counterInputs: string[] = [];

  let i = 0;
  while (i < args.length) {
    const tok = args[i] as string;
    i += 1;
    if (tok === "--project") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--project needs a directory path");
      projectDir = val;
      i += 1;
    } else if (tok.startsWith("--project=")) {
      projectDir = tok.slice("--project=".length);
    } else if (tok === "--counters") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--counters needs a file or directory path");
      counterInputs.push(val);
      i += 1;
    } else if (tok.startsWith("--counters=")) {
      counterInputs.push(tok.slice("--counters=".length));
    } else if (tok === "--range") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--range needs a range id");
      rangeFilter = val;
      i += 1;
    } else if (tok.startsWith("--range=")) {
      rangeFilter = tok.slice("--range=".length);
    } else if (tok === "--source") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--source needs a hex file path");
      sourcePath = val;
      i += 1;
    } else if (tok.startsWith("--source=")) {
      sourcePath = tok.slice("--source=".length);
    } else if (tok === "--exclusions") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--exclusions needs a JSON file path");
      exclusionsPath = val;
      i += 1;
    } else if (tok.startsWith("--exclusions=")) {
      exclusionsPath = tok.slice("--exclusions=".length);
    } else if (tok === "--exclusions-policy") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--exclusions-policy needs a JSON file path");
      exclusionsPolicyPath = val;
      i += 1;
    } else if (tok.startsWith("--exclusions-policy=")) {
      exclusionsPolicyPath = tok.slice("--exclusions-policy=".length);
    } else if (tok === "--min" || tok === "--min-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr(tok + " must be a percentage in 0..100 (up to 2 decimals)");
      minBytesBp = bp;
      i += 1;
    } else if (tok.startsWith("--min=") || tok.startsWith("--min-bytes=")) {
      const raw = tok.slice(tok.indexOf("=") + 1);
      const bp = parseThresholdBp(raw);
      if (bp === null) return usageErr("--min must be a percentage in 0..100 (up to 2 decimals)");
      minBytesBp = bp;
    } else if (tok === "--min-insns") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-insns must be a percentage in 0..100");
      minInsnsBp = bp;
      i += 1;
    } else if (tok.startsWith("--min-insns=")) {
      const bp = parseThresholdBp(tok.slice("--min-insns=".length));
      if (bp === null) return usageErr("--min-insns must be a percentage in 0..100");
      minInsnsBp = bp;
    } else if (tok === "--min-branches") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-branches must be a percentage in 0..100");
      minBranchesBp = bp;
      i += 1;
    } else if (tok.startsWith("--min-branches=")) {
      const bp = parseThresholdBp(tok.slice("--min-branches=".length));
      if (bp === null) return usageErr("--min-branches must be a percentage in 0..100");
      minBranchesBp = bp;
    } else if (tok === "--min-routines") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-routines must be a percentage in 0..100");
      minRoutinesBp = bp;
      i += 1;
    } else if (tok.startsWith("--min-routines=")) {
      const bp = parseThresholdBp(tok.slice("--min-routines=".length));
      if (bp === null) return usageErr("--min-routines must be a percentage in 0..100");
      minRoutinesBp = bp;
    } else if (tok === "--min-lines") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-lines must be a percentage in 0..100");
      minLinesBp = bp;
      i += 1;
    } else if (tok.startsWith("--min-lines=")) {
      const bp = parseThresholdBp(tok.slice("--min-lines=".length));
      if (bp === null) return usageErr("--min-lines must be a percentage in 0..100");
      minLinesBp = bp;
    } else if (tok === "--max-excluded") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--max-excluded must be a percentage in 0..100");
      maxExcludedBp = bp;
      explicitMaxExcluded = true;
      i += 1;
    } else if (tok.startsWith("--max-excluded=")) {
      const bp = parseThresholdBp(tok.slice("--max-excluded=".length));
      if (bp === null) return usageErr("--max-excluded must be a percentage in 0..100");
      maxExcludedBp = bp;
      explicitMaxExcluded = true;
    } else if (tok === "--scope") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "authored" && val !== "all") return usageErr("--scope must be authored or all");
      scope = val;
      i += 1;
    } else if (tok.startsWith("--scope=")) {
      const val = tok.slice("--scope=".length);
      if (val !== "authored" && val !== "all") return usageErr("--scope must be authored or all");
      scope = val;
    } else if (tok === "--format") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "json" && val !== "summary") return usageErr("--format must be json or summary");
      format = val;
      i += 1;
    } else if (tok.startsWith("--format=")) {
      const val = tok.slice("--format=".length);
      if (val !== "json" && val !== "summary") return usageErr("--format must be json or summary");
      format = val;
    } else if (tok === "--gate-require-passing-tests") {
      requirePassingTestsOnly = true;
    } else if (tok === "--require-sealed") {
      requireSealed = true;
    } else if (tok === "--allow-script-counters") {
      allowScriptCounters = true;
    } else if (tok === "--fuzz") {
      wantFuzz = true;
    } else if (tok === "--iterations") {
      const val = i < args.length ? (args[i] as string) : null;
      const n = val !== null ? parseNonNegIntFlag(val, "--iterations") : null;
      if (n === null || n < 1) return usageErr("--iterations must be a positive integer");
      fuzzIterations = n;
      i += 1;
    } else if (tok === "--seed") {
      const val = i < args.length ? (args[i] as string) : null;
      const n = val !== null ? parseNonNegIntFlag(val, "--seed") : null;
      if (n === null) return usageErr("--seed must be a non-negative integer");
      fuzzSeed = n;
      i += 1;
    } else if (tok === "--max-bss-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsedBss = val !== null ? parseMaxBssBytes(val) : null;
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
      i += 1;
    } else if (tok.startsWith("--max-bss-bytes=")) {
      const parsedBss = parseMaxBssBytes(tok.slice("--max-bss-bytes=".length));
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
    } else if (tok === "--unverified") {
      return usageErr("--unverified is not supported on zero coverage");
    } else if (tok === "--json") {
      format = "json";
    } else {
      return usageErr("unknown flag for coverage report: " + tok);
    }
  }

  if (projectDir === null) {
    return usageErr("coverage report requires --project <dir>");
  }
  if (isExplicitReport && counterInputs.length === 0) {
    return usageErr("coverage report requires at least one --counters <file-or-dir>");
  }
  if (isExplicitReport && wantFuzz) {
    return usageErr("--fuzz is only valid on one-step zero coverage --project, not coverage report");
  }

  const loaded = loadProject(projectDir);
  if (loaded.ok === false) {
    return refuse(loaded.code, loaded.message);
  }
  const project = loaded.project;

  let sourceMap: ByteSourceMap | null = null;
  if (sourcePath !== null) {
    const srcRes = loadSourceMap(sourcePath);
    if (srcRes.ok === false) return refuse(srcRes.code, srcRes.message);
    sourceMap = srcRes.map;
  }

  // Always validate and merge counters against the full unfiltered verified project map
  // so display options (--source, --range) never alter counter validation or map_digest.
  const baseBuilt = buildProjectCoverageMap(project, { maxBssBytes });
  if (baseBuilt.ok === false) {
    return refuse(baseBuilt.code, baseBuilt.message);
  }
  const baseMap = baseBuilt.map;

  let displayMap: CoverageMap = baseMap;
  if (sourceMap !== null || rangeFilter !== null) {
    if (rangeFilter !== null && findRange(project, rangeFilter) === null) {
      return refuse("range-unknown", "no range named " + rangeFilter);
    }
    const dispBuilt = buildProjectCoverageMap(project, { sourceMap, rangeFilter, maxBssBytes });
    if (dispBuilt.ok === false) {
      return refuse(dispBuilt.code, dispBuilt.message);
    }
    displayMap = dispBuilt.map;
  }

  const expectedTestsDigest = testsDigest(project);
  const parsedFiles: CovRawFile[] = [];

  if (counterInputs.length > 0) {
    const expanded = expandCounterPaths(counterInputs);
    if (expanded.ok === false) return refuse(expanded.code, expanded.message);
    if (expanded.files.length === 0) {
      return refuse("cov-merge-empty", "no counter JSON files found in the given --counters paths");
    }
    for (let k = 0; k < expanded.files.length; k++) {
      const fpath = expanded.files[k] as string;
      const raw = readBoundedRegularFile(fpath);
      if (raw.ok === false) return refuse(raw.code, raw.message);
      const parsed = parseCovRawJson(raw.text, baseMap);
      if (parsed.ok === false) return refuse(parsed.code, fpath + ": " + parsed.message);
      parsedFiles.push(parsed.file);
    }
  } else {
    // One-step shorthand: execute public test cases (and optional fuzz) directly in the judging engine.
    let targetRange: RangeSpec | null = null;
    if (rangeFilter !== null) {
      targetRange = findRange(project, rangeFilter);
      if (targetRange === null) return refuse("range-unknown", "no range named " + rangeFilter);
    } else if (project.file.ranges.length > 0) {
      targetRange = project.file.ranges[0] as RangeSpec;
    }
    if (targetRange === null) {
      return refuse("range-unknown", "project has no ranges");
    }

    const ranTests = runProjectLeafCasesWithCoverage(project, targetRange, baseMap, TOOL_VERSION);
    if (ranTests.ok === false) {
      if (ranTests.status === EXIT_USAGE) return backendErr(ranTests.code, ranTests.message);
      return refuse(ranTests.code, ranTests.message);
    }
    parsedFiles.push(ranTests.covraw);

    if (wantFuzz) {
      let scratchDir: string;
      try {
        scratchDir = createEvaluatorScratchDir(project.dir, "fuzz-");
      } catch (err) {
        return refuse("cov-write-failed", "cannot create evaluator fuzz scratch dir: " + (err as Error).message);
      }
      try {
        const fuzzRes = runProjectFuzz({
          projectDir: project.dir,
          iterations: fuzzIterations,
          seed: fuzzSeed,
          coverage: true,
          coverageDir: scratchDir,
          maxBssBytes,
        });
        if (fuzzRes.kind === "refusal") {
          if (fuzzRes.status === EXIT_USAGE) return backendErr(fuzzRes.code, fuzzRes.detail);
          return refuse(fuzzRes.code, fuzzRes.detail);
        }
        if (fuzzRes.report.coverage_file !== undefined) {
          const rawFuzz = readBoundedRegularFile(fuzzRes.report.coverage_file);
          if (rawFuzz.ok === false) return refuse(rawFuzz.code, rawFuzz.message);
          const parsedFuzz = parseCovRawJson(rawFuzz.text, baseMap);
          if (parsedFuzz.ok === false) return refuse(parsedFuzz.code, parsedFuzz.message);
          parsedFiles.push(parsedFuzz.file);
        }
      } finally {
        removeDirRecursiveWithRetry(scratchDir);
      }
    }
  }

  // Load and validate exclusions (explicit --exclusions or auto-detected <project>/coverage-exclusions.json)
  // BEFORE merging counters so policy-derived budget gates also imply full HMAC seal verification.
  let validatedExclusions: ValidatedExclusions | null = null;
  const defaultExclPath = join(project.dir, "coverage-exclusions.json");
  const effectiveExclPath =
    exclusionsPath !== null ? exclusionsPath : existsSync(defaultExclPath) ? defaultExclPath : null;
  if (exclusionsPolicyPath !== null && effectiveExclPath === null) {
    return refuse("cov-exclusion-policy-mismatch", "--exclusions-policy supplied but no coverage-exclusions.json found");
  }
  if (effectiveExclPath !== null) {
    const exclRes = loadAndValidateExclusions(effectiveExclPath, baseMap, {
      policyPath: exclusionsPolicyPath,
    });
    if (exclRes.ok === false) {
      return refuse(exclRes.code, exclRes.message);
    }
    validatedExclusions = exclRes.exclusions;
    if (validatedExclusions.policyMaxExcludedBp !== null) {
      if (!explicitMaxExcluded || validatedExclusions.policyMaxExcludedBp < maxExcludedBp) {
        maxExcludedBp = validatedExclusions.policyMaxExcludedBp;
      }
      explicitMaxExcluded = true;
    }
  }

  const thresholds: GateThresholds = {
    minBytesBp,
    minInsnsBp,
    minBranchesBp,
    minRoutinesBp,
    minLinesBp,
    maxExcludedBp,
  };
  const gateActive = hasAnyMinThreshold(thresholds) || explicitMaxExcluded;
  const effectiveRequireSealed =
    requireSealed || gateActive || requirePassingTestsOnly || exclusionsPolicyPath !== null;

  // Read the evaluator key AFTER collection so a freshly created key is visible to --require-sealed.
  // Any active gate flag (--min*, --max-excluded, --exclusions-policy, --gate-require-passing-tests)
  // implies full HMAC-verified sealed direct counters.
  const key = readEvaluatorKey();
  const mergedRes = mergeCovRawFiles(parsedFiles, {
    map: baseMap,
    evaluatorKey: key,
    requireSealed: effectiveRequireSealed,
    allowScriptCounters,
    expectedTestsDigest,
  });
  if (mergedRes.ok === false) {
    return refuse(mergedRes.code, mergedRes.message);
  }

  if (effectiveExclPath === null && mergedRes.merged.subject.exclusions_digest !== null) {
    return refuse(
      "cov-exclusion-drift",
      "counters were sealed with exclusions_digest " +
        mergedRes.merged.subject.exclusions_digest +
        " but no coverage-exclusions.json was loaded",
    );
  }
  if (validatedExclusions !== null) {
    if (
      mergedRes.merged.subject.exclusions_digest !== null &&
      mergedRes.merged.subject.exclusions_digest !== validatedExclusions.digest
    ) {
      return refuse(
        "cov-exclusion-drift",
        "exclusions digest disagrees with sealed counter subject exclusions_digest",
      );
    }
    const execCheck = checkExcludedNotExecuted(validatedExclusions, mergedRes.merged, requirePassingTestsOnly);
    if (execCheck.ok === false) {
      return refuse(execCheck.code, execCheck.message);
    }
  }

  const summaryReport = summarizeCoverage(displayMap, mergedRes.merged, {
    scope,
    requirePassingTestsOnly,
    exclusions: validatedExclusions,
  });

  if (gateActive) {
    const verdict = evaluateCoverageGate(summaryReport, thresholds, explicitMaxExcluded);
    summaryReport.gate = verdict;
    if (!verdict.passed) {
      summaryReport.ok = false;
      summaryReport.code = verdict.code;
    }
  }

  if (format === "summary") {
    emit(formatSummaryTable(summaryReport));
  } else {
    emit(JSON.stringify(summaryReport, null, 2));
  }
  return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
}

type LoadedReportContext =
  | {
      ok: true;
      baseMap: CoverageMap;
      displayMap: CoverageMap;
      merged: CovRawFile;
      exclusions: ValidatedExclusions | null;
    }
  | { ok: false; status: number; code: string; message: string };

function loadProjectCountersContext(input: {
  projectDir: string;
  counterInputs: readonly string[];
  rangeFilter: string | null;
  sourcePath: string | null;
  exclusionsPath: string | null;
  exclusionsPolicyPath: string | null;
  scope?: CoverageScope;
  requirePassingTestsOnly: boolean;
  requireSealed: boolean;
  allowScriptCounters: boolean;
  maxBssBytes?: number;
}): LoadedReportContext {
  const loaded = loadProject(input.projectDir);
  if (loaded.ok === false) {
    return { ok: false, status: EXIT_REJECTED, code: loaded.code, message: loaded.message };
  }
  const project = loaded.project;

  let sourceMap: ByteSourceMap | null = null;
  if (input.sourcePath !== null) {
    const srcRes = loadSourceMap(input.sourcePath);
    if (srcRes.ok === false) return { ok: false, status: EXIT_REJECTED, code: srcRes.code, message: srcRes.message };
    sourceMap = srcRes.map;
  }

  const baseBuilt = buildProjectCoverageMap(project, { maxBssBytes: input.maxBssBytes });
  if (baseBuilt.ok === false) {
    return { ok: false, status: EXIT_REJECTED, code: baseBuilt.code, message: baseBuilt.message };
  }
  const baseMap = baseBuilt.map;

  let displayMap: CoverageMap = baseMap;
  if (sourceMap !== null || input.rangeFilter !== null) {
    if (input.rangeFilter !== null && findRange(project, input.rangeFilter) === null) {
      return { ok: false, status: EXIT_REJECTED, code: "range-unknown", message: "no range named " + input.rangeFilter };
    }
    const dispBuilt = buildProjectCoverageMap(project, {
      sourceMap,
      rangeFilter: input.rangeFilter,
      maxBssBytes: input.maxBssBytes,
    });
    if (dispBuilt.ok === false) {
      return { ok: false, status: EXIT_REJECTED, code: dispBuilt.code, message: dispBuilt.message };
    }
    displayMap = dispBuilt.map;
  }

  const expanded = expandCounterPaths(input.counterInputs);
  if (expanded.ok === false) return { ok: false, status: EXIT_REJECTED, code: expanded.code, message: expanded.message };
  if (expanded.files.length === 0) {
    return { ok: false, status: EXIT_REJECTED, code: "cov-merge-empty", message: "no counter JSON files found in the given --counters paths" };
  }

  const parsedFiles: CovRawFile[] = [];
  for (let k = 0; k < expanded.files.length; k++) {
    const fpath = expanded.files[k] as string;
    const raw = readBoundedRegularFile(fpath);
    if (raw.ok === false) return { ok: false, status: EXIT_REJECTED, code: raw.code, message: raw.message };
    const parsed = parseCovRawJson(raw.text, baseMap);
    if (parsed.ok === false) return { ok: false, status: EXIT_REJECTED, code: parsed.code, message: fpath + ": " + parsed.message };
    parsedFiles.push(parsed.file);
  }

  let exclusions: ValidatedExclusions | null = null;
  const defaultExclPath = join(project.dir, "coverage-exclusions.json");
  const effectiveExclPath =
    input.exclusionsPath !== null ? input.exclusionsPath : existsSync(defaultExclPath) ? defaultExclPath : null;
  if (input.exclusionsPolicyPath !== null && effectiveExclPath === null) {
    return {
      ok: false,
      status: EXIT_REJECTED,
      code: "cov-exclusion-policy-mismatch",
      message: "--exclusions-policy supplied but no coverage-exclusions.json found",
    };
  }
  if (effectiveExclPath !== null) {
    const exclRes = loadAndValidateExclusions(effectiveExclPath, baseMap, {
      policyPath: input.exclusionsPolicyPath,
    });
    if (exclRes.ok === false) {
      return { ok: false, status: EXIT_REJECTED, code: exclRes.code, message: exclRes.message };
    }
    exclusions = exclRes.exclusions;
  }

  const effectiveRequireSealed =
    input.requireSealed || input.exclusionsPolicyPath !== null || input.requirePassingTestsOnly;
  const key = readEvaluatorKey();
  const mergedRes = mergeCovRawFiles(parsedFiles, {
    map: baseMap,
    evaluatorKey: key,
    requireSealed: effectiveRequireSealed,
    allowScriptCounters: input.allowScriptCounters,
    expectedTestsDigest: testsDigest(project),
  });
  if (mergedRes.ok === false) {
    return { ok: false, status: EXIT_REJECTED, code: mergedRes.code, message: mergedRes.message };
  }

  if (effectiveExclPath === null && mergedRes.merged.subject.exclusions_digest !== null) {
    return {
      ok: false,
      status: EXIT_REJECTED,
      code: "cov-exclusion-drift",
      message:
        "counters were sealed with exclusions_digest " +
        mergedRes.merged.subject.exclusions_digest +
        " but no coverage-exclusions.json was loaded",
    };
  }
  if (exclusions !== null) {
    if (
      mergedRes.merged.subject.exclusions_digest !== null &&
      mergedRes.merged.subject.exclusions_digest !== exclusions.digest
    ) {
      return {
        ok: false,
        status: EXIT_REJECTED,
        code: "cov-exclusion-drift",
        message: "exclusions digest disagrees with sealed counter subject exclusions_digest",
      };
    }
    const execCheck = checkExcludedNotExecuted(exclusions, mergedRes.merged, input.requirePassingTestsOnly);
    if (execCheck.ok === false) {
      return { ok: false, status: EXIT_REJECTED, code: execCheck.code, message: execCheck.message };
    }
    if (exclusions.policyMaxExcludedBp !== null) {
      const policySummary = summarizeCoverage(baseMap, mergedRes.merged, {
        scope: input.scope ?? "authored",
        requirePassingTestsOnly: input.requirePassingTestsOnly,
        exclusions,
      });
      const verdict = evaluateCoverageGate(
        policySummary,
        {
          minBytesBp: null,
          minInsnsBp: null,
          minBranchesBp: null,
          minRoutinesBp: null,
          minLinesBp: null,
          maxExcludedBp: exclusions.policyMaxExcludedBp,
        },
        true,
      );
      if (!verdict.passed) {
        const msgs: string[] = [];
        for (let fi = 0; fi < verdict.failures.length; fi++) {
          msgs.push((verdict.failures[fi] as { message: string }).message);
        }
        return {
          ok: false,
          status: EXIT_REJECTED,
          code: verdict.code,
          message: msgs.join(", "),
        };
      }
    }
  }

  return { ok: true, baseMap, displayMap, merged: mergedRes.merged, exclusions };
}

function runShowSubcommand(args: readonly string[]): number {
  let projectDir: string | null = null;
  let maxBssBytes: number | undefined = undefined;
  let rangeFilter: string | null = null;
  let sourcePath: string | null = null;
  let exclusionsPath: string | null = null;
  let exclusionsPolicyPath: string | null = null;
  let scope: CoverageScope = "authored";
  let onlyUncovered = false;
  let contextLines = 2;
  let requirePassingTestsOnly = false;
  let requireSealed = false;
  let allowScriptCounters = false;
  const counterInputs: string[] = [];

  let i = 0;
  while (i < args.length) {
    const tok = args[i] as string;
    i += 1;
    if (tok === "--project") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--project needs a directory path");
      projectDir = val;
      i += 1;
    } else if (tok.startsWith("--project=")) {
      projectDir = tok.slice("--project=".length);
    } else if (tok === "--counters") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--counters needs a file or directory path");
      counterInputs.push(val);
      i += 1;
    } else if (tok.startsWith("--counters=")) {
      counterInputs.push(tok.slice("--counters=".length));
    } else if (tok === "--range") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--range needs a range id");
      rangeFilter = val;
      i += 1;
    } else if (tok.startsWith("--range=")) {
      rangeFilter = tok.slice("--range=".length);
    } else if (tok === "--source") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--source needs a hex file path");
      sourcePath = val;
      i += 1;
    } else if (tok.startsWith("--source=")) {
      sourcePath = tok.slice("--source=".length);
    } else if (tok === "--scope") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "authored" && val !== "all") return usageErr("--scope must be authored or all");
      scope = val;
      i += 1;
    } else if (tok.startsWith("--scope=")) {
      const val = tok.slice("--scope=".length);
      if (val !== "authored" && val !== "all") return usageErr("--scope must be authored or all");
      scope = val;
    } else if (tok === "--exclusions") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--exclusions needs a JSON file path");
      exclusionsPath = val;
      i += 1;
    } else if (tok.startsWith("--exclusions=")) {
      exclusionsPath = tok.slice("--exclusions=".length);
    } else if (tok === "--exclusions-policy") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--exclusions-policy needs a JSON file path");
      exclusionsPolicyPath = val;
      i += 1;
    } else if (tok.startsWith("--exclusions-policy=")) {
      exclusionsPolicyPath = tok.slice("--exclusions-policy=".length);
    } else if (tok === "--only-uncovered") {
      onlyUncovered = true;
    } else if (tok === "--context") {
      const val = i < args.length ? (args[i] as string) : null;
      const n = val !== null ? parseNonNegIntFlag(val, "--context") : null;
      if (n === null || n > 32) return usageErr("--context must be an integer in 0..32");
      contextLines = n;
      i += 1;
    } else if (tok.startsWith("--context=")) {
      const n = parseNonNegIntFlag(tok.slice("--context=".length), "--context");
      if (n === null || n > 32) return usageErr("--context must be an integer in 0..32");
      contextLines = n;
    } else if (tok === "--gate-require-passing-tests") {
      requirePassingTestsOnly = true;
    } else if (tok === "--require-sealed") {
      requireSealed = true;
    } else if (tok === "--allow-script-counters") {
      allowScriptCounters = true;
    } else if (tok === "--max-bss-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsedBss = val !== null ? parseMaxBssBytes(val) : null;
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
      i += 1;
    } else if (tok.startsWith("--max-bss-bytes=")) {
      const parsedBss = parseMaxBssBytes(tok.slice("--max-bss-bytes=".length));
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
    } else if (tok === "--unverified") {
      return usageErr("--unverified is not supported on zero coverage");
    } else {
      return usageErr("unknown flag for coverage show: " + tok);
    }
  }

  if (projectDir === null) return usageErr("coverage show requires --project <dir>");
  if (counterInputs.length === 0) return usageErr("coverage show requires at least one --counters <file-or-dir>");

  const ctx = loadProjectCountersContext({
    projectDir,
    counterInputs,
    rangeFilter,
    sourcePath,
    exclusionsPath,
    exclusionsPolicyPath,
    scope,
    requirePassingTestsOnly,
    requireSealed,
    allowScriptCounters,
    maxBssBytes,
  });
  if (ctx.ok === false) return refuse(ctx.code, ctx.message);

  emit(
    renderHexView(ctx.displayMap, ctx.merged, {
      scope,
      onlyUncovered,
      contextLines,
      requirePassingTestsOnly,
      exclusions: ctx.exclusions,
    }),
  );
  return EXIT_OK;
}

function runExportSubcommand(args: readonly string[]): number {
  let projectDir: string | null = null;
  let maxBssBytes: number | undefined = undefined;
  let rangeFilter: string | null = null;
  let sourcePath: string | null = null;
  let exclusionsPath: string | null = null;
  let exclusionsPolicyPath: string | null = null;
  let scope: CoverageScope = "authored";
  let format: "lcov" | "json" | "cobertura" = "lcov";
  let outputPath: string | null = null;
  let listingDir: string | null = null;
  let testName = "tested";
  let requirePassingTestsOnly = false;
  let requireSealed = false;
  let allowScriptCounters = false;
  const counterInputs: string[] = [];

  let i = 0;
  while (i < args.length) {
    const tok = args[i] as string;
    i += 1;
    if (tok === "--project") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--project needs a directory path");
      projectDir = val;
      i += 1;
    } else if (tok.startsWith("--project=")) {
      projectDir = tok.slice("--project=".length);
    } else if (tok === "--counters") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--counters needs a file or directory path");
      counterInputs.push(val);
      i += 1;
    } else if (tok.startsWith("--counters=")) {
      counterInputs.push(tok.slice("--counters=".length));
    } else if (tok === "--format") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "lcov" && val !== "json" && val !== "cobertura") {
        return usageErr("--format must be lcov, cobertura, or json");
      }
      format = val;
      i += 1;
    } else if (tok.startsWith("--format=")) {
      const val = tok.slice("--format=".length);
      if (val !== "lcov" && val !== "json" && val !== "cobertura") {
        return usageErr("--format must be lcov, cobertura, or json");
      }
      format = val;
    } else if (tok === "-o" || tok === "--out") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr(tok + " needs an output path");
      outputPath = val;
      i += 1;
    } else if (tok.startsWith("--out=")) {
      outputPath = tok.slice("--out=".length);
    } else if (tok === "--listing-dir") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--listing-dir needs a directory path");
      listingDir = val;
      i += 1;
    } else if (tok.startsWith("--listing-dir=")) {
      listingDir = tok.slice("--listing-dir=".length);
    } else if (tok === "--exclusions") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--exclusions needs a JSON file path");
      exclusionsPath = val;
      i += 1;
    } else if (tok.startsWith("--exclusions=")) {
      exclusionsPath = tok.slice("--exclusions=".length);
    } else if (tok === "--exclusions-policy") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--exclusions-policy needs a JSON file path");
      exclusionsPolicyPath = val;
      i += 1;
    } else if (tok.startsWith("--exclusions-policy=")) {
      exclusionsPolicyPath = tok.slice("--exclusions-policy=".length);
    } else if (tok === "--test-name") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--test-name needs a name");
      testName = val;
      i += 1;
    } else if (tok === "--range") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--range needs a range id");
      rangeFilter = val;
      i += 1;
    } else if (tok.startsWith("--range=")) {
      rangeFilter = tok.slice("--range=".length);
    } else if (tok === "--source") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--source needs a hex file path");
      sourcePath = val;
      i += 1;
    } else if (tok.startsWith("--source=")) {
      sourcePath = tok.slice("--source=".length);
    } else if (tok === "--scope") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "authored" && val !== "all") return usageErr("--scope must be authored or all");
      scope = val;
      i += 1;
    } else if (tok.startsWith("--scope=")) {
      const val = tok.slice("--scope=".length);
      if (val !== "authored" && val !== "all") return usageErr("--scope must be authored or all");
      scope = val;
    } else if (tok === "--gate-require-passing-tests") {
      requirePassingTestsOnly = true;
    } else if (tok === "--require-sealed") {
      requireSealed = true;
    } else if (tok === "--allow-script-counters") {
      allowScriptCounters = true;
    } else if (tok === "--max-bss-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsedBss = val !== null ? parseMaxBssBytes(val) : null;
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
      i += 1;
    } else if (tok.startsWith("--max-bss-bytes=")) {
      const parsedBss = parseMaxBssBytes(tok.slice("--max-bss-bytes=".length));
      if (parsedBss === null) return usageErr(MAX_BSS_BYTES_USAGE);
      maxBssBytes = parsedBss;
    } else if (tok === "--unverified") {
      return usageErr("--unverified is not supported on zero coverage");
    } else {
      return usageErr("unknown flag for coverage export: " + tok);
    }
  }

  if (projectDir === null) return usageErr("coverage export requires --project <dir>");
  if (counterInputs.length === 0) return usageErr("coverage export requires at least one --counters <file-or-dir>");
  if (outputPath === null) return usageErr("coverage export requires -o <path>");

  const ctx = loadProjectCountersContext({
    projectDir,
    counterInputs,
    rangeFilter,
    sourcePath,
    exclusionsPath,
    exclusionsPolicyPath,
    scope,
    requirePassingTestsOnly,
    requireSealed,
    allowScriptCounters,
    maxBssBytes,
  });
  if (ctx.ok === false) return refuse(ctx.code, ctx.message);

  const withinProject = (p: string): string | null =>
    isWithinRoot(resolve(p), resolve(projectDir)) ? projectDir : null;

  if (format === "json") {
    const summaryReport = summarizeCoverage(ctx.displayMap, ctx.merged, {
      scope,
      requirePassingTestsOnly,
      exclusions: ctx.exclusions,
    });
    try {
      writeFileSafeNoFollow(outputPath, JSON.stringify(summaryReport, null, 2) + "\n", withinProject(outputPath));
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      return refuse("cov-write-failed", "cannot write " + outputPath + ": " + msg);
    }
    emit(JSON.stringify({ ok: true, code: "ok", action: "export", format: "json", output: outputPath }, null, 2));
    return EXIT_OK;
  }

  if (format === "cobertura") {
    const effectiveListingDir = listingDir !== null ? listingDir : join(dirname(outputPath), "listings");
    let cob: CoberturaEmitResult;
    try {
      cob = emitCoberturaXml(ctx.displayMap, ctx.merged, {
        scope,
        requirePassingTestsOnly,
        exclusions: ctx.exclusions,
        toolVersion: TOOL_VERSION,
        listingDir: effectiveListingDir,
        writeListings: true,
      });
      writeFileSafeNoFollow(outputPath, cob.xml, null);
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      return refuse("cov-write-failed", "cannot write Cobertura XML to " + outputPath + ": " + msg);
    }
    emit(
      JSON.stringify(
        {
          ok: true,
          code: "ok",
          action: "export",
          format: "cobertura",
          output: outputPath,
          listing_dir: effectiveListingDir,
          listing_files: cob.listingFiles.length,
          routines: cob.routines,
          lines_valid: cob.linesValid,
          lines_covered: cob.linesCovered,
          branches_valid: cob.branchesValid,
          branches_covered: cob.branchesCovered,
        },
        null,
        2,
      ),
    );
    return EXIT_OK;
  }

  const effectiveListingDir = listingDir !== null ? listingDir : join(dirname(outputPath), "listings");
  let lcov: LcovEmitResult;
  try {
    lcov = emitLcovTested(ctx.displayMap, ctx.merged, {
      listingDir: effectiveListingDir,
      listingRootBoundary: withinProject(effectiveListingDir),
      testName,
      scope,
      requirePassingTestsOnly,
      writeListings: true,
      exclusions: ctx.exclusions,
    });
    writeFileSafeNoFollow(outputPath, lcov.text, withinProject(outputPath));
  } catch (err) {
    const msg: string = err instanceof Error ? err.message : String(err);
    return refuse("cov-write-failed", "cannot write LCOV export to " + outputPath + " (" + effectiveListingDir + "): " + msg);
  }
  emit(
    JSON.stringify(
      {
        ok: true,
        code: "ok",
        action: "export",
        format: "lcov",
        output: outputPath,
        listing_dir: effectiveListingDir,
        routines: lcov.routines,
        lines_found: lcov.linesFound,
        lines_hit: lcov.linesHit,
        branches_found: lcov.branchesFound,
        branches_hit: lcov.branchesHit,
      },
      null,
      2,
    ),
  );
  return EXIT_OK;
}

function readBoundedBinaryFile(
  path: string,
): { ok: true; bytes: Uint8Array } | { ok: false; code: string; message: string } {
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (err) {
    return { ok: false, code: "cov-raw-unreadable", message: "cannot open " + path + ": " + (err as Error).message };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "cov-raw-unreadable", message: path + " is not a regular file" };
    }
    const size = Number(st.size);
    if (size > MAX_JSON_CHARS) {
      return { ok: false, code: "cov-raw-unreadable", message: path + " exceeds size limit" };
    }
    const buf = Buffer.alloc(size);
    let offset = 0;
    while (offset < size) {
      const n = readSync(fd, buf, offset, size - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    return { ok: true, bytes: Uint8Array.from(buf.subarray(0, offset)) };
  } catch (err) {
    return { ok: false, code: "cov-raw-unreadable", message: "cannot read " + path + ": " + (err as Error).message };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
  }
}

function runWasmCoverageCommand(args: readonly string[]): number {
  let wasmPath: string | null = null;
  let casesPath: string | null = null;
  let targetId = "wasm32-core";
  let coverageDir: string | null = null;
  let outputPath: string | null = null;
  let listingDir: string | null = null;
  let format: "json" | "summary" | "lcov" | "cobertura" = "json";
  let showView = false;
  let onlyUncovered = false;
  let requireSealed = false;
  let minBytesBp: number | null = null;
  let minInsnsBp: number | null = null;
  let minBranchesBp: number | null = null;
  let minRoutinesBp: number | null = null;
  let minLinesBp: number | null = null;
  let funcSelector: string | null = null;
  const wasmFeatureArgs: string[] = [];

  let i = 0;
  while (i < args.length) {
    const tok = args[i] as string;
    i += 1;
    if (tok === "--wasm") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--wasm needs a file path");
      wasmPath = val;
      i += 1;
    } else if (tok.startsWith("--wasm=")) {
      wasmPath = tok.slice("--wasm=".length);
    } else if (tok === "--cases") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--cases needs a JSON file path");
      casesPath = val;
      i += 1;
    } else if (tok.startsWith("--cases=")) {
      casesPath = tok.slice("--cases=".length);
    } else if (tok === "--target") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--target needs a wasm target id");
      targetId = val;
      i += 1;
    } else if (tok.startsWith("--target=")) {
      targetId = tok.slice("--target=".length);
    } else if (tok === "--func") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--func needs a function export name or index");
      funcSelector = val;
      i += 1;
    } else if (tok.startsWith("--func=")) {
      funcSelector = tok.slice("--func=".length);
    } else if (tok === "--coverage-dir") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--coverage-dir needs a directory path");
      coverageDir = val;
      i += 1;
    } else if (tok.startsWith("--coverage-dir=")) {
      coverageDir = tok.slice("--coverage-dir=".length);
    } else if (tok === "-o" || tok === "--out") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr(tok + " needs an output path");
      outputPath = val;
      i += 1;
    } else if (tok.startsWith("--out=")) {
      outputPath = tok.slice("--out=".length);
    } else if (tok === "--listing-dir") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--listing-dir needs a directory path");
      listingDir = val;
      i += 1;
    } else if (tok === "--format") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "json" && val !== "summary" && val !== "lcov" && val !== "cobertura") {
        return usageErr("--format must be json, summary, lcov, or cobertura");
      }
      format = val;
      i += 1;
    } else if (tok.startsWith("--format=")) {
      const val = tok.slice("--format=".length);
      if (val !== "json" && val !== "summary" && val !== "lcov" && val !== "cobertura") {
        return usageErr("--format must be json, summary, lcov, or cobertura");
      }
      format = val;
    } else if (tok === "--show") {
      showView = true;
    } else if (tok === "--only-uncovered") {
      onlyUncovered = true;
    } else if (tok === "--require-sealed") {
      requireSealed = true;
    } else if (tok === "--min" || tok === "--min-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr(tok + " must be a percentage in 0..100");
      minBytesBp = bp;
      i += 1;
    } else if (tok === "--min-insns") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-insns must be a percentage in 0..100");
      minInsnsBp = bp;
      i += 1;
    } else if (tok === "--min-branches") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-branches must be a percentage in 0..100");
      minBranchesBp = bp;
      i += 1;
    } else if (tok === "--min-routines") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-routines must be a percentage in 0..100");
      minRoutinesBp = bp;
      i += 1;
    } else if (tok === "--min-lines") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-lines must be a percentage in 0..100");
      minLinesBp = bp;
      i += 1;
    } else if (tok === "--unverified") {
      return usageErr("--unverified is not supported on zero coverage");
    } else if (tok === "--wasm-features") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null) return usageErr("--wasm-features requires a feature list (e.g. tail-call)");
      wasmFeatureArgs.push(val);
      i += 1;
    } else if (tok.startsWith("--wasm-features=")) {
      wasmFeatureArgs.push(tok.slice("--wasm-features=".length));
    } else if (tok === "--json") {
      format = "json";
    } else {
      return usageErr("unknown flag for wasm coverage: " + tok);
    }
  }

  if (wasmPath === null) return usageErr("wasm coverage requires --wasm <path>");
  if (casesPath === null) return usageErr("wasm coverage requires --cases <json>");
  if ((format === "lcov" || format === "cobertura") && outputPath === null) {
    return usageErr("--format " + format + " requires -o <path>");
  }

  const rawWasm = readBoundedBinaryFile(wasmPath);
  if (rawWasm.ok === false) return refuse(rawWasm.code, rawWasm.message);
  const rawCases = readBoundedRegularFile(casesPath);
  if (rawCases.ok === false) return refuse(rawCases.code, rawCases.message);

  const parsedFeatures = parseWasmFeaturesFlags(wasmFeatureArgs);
  if (parsedFeatures.ok === false) return usageErr(parsedFeatures.message);
  const wasmFeatures = parsedFeatures.features;

  const built = buildWasmCoverageMap(rawWasm.bytes, targetId, wasmPath, null, wasmFeatures, funcSelector);
  if (built.ok === false) return refuse(built.code, built.message);
  const map = built.map;

  const ran = runWasmCasesWithCoverage(rawWasm.bytes, rawCases.text, map, TOOL_VERSION, wasmFeatures);
  if (ran.ok === false) return refuse(ran.code, ran.message);

  if (coverageDir !== null) {
    try {
      writeCovRawToDir(coverageDir, ran.covraw, null);
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      return refuse("cov-write-failed", "cannot write wasm coverage file: " + msg);
    }
  }

  const thresholds: GateThresholds = {
    minBytesBp,
    minInsnsBp,
    minBranchesBp,
    minRoutinesBp,
    minLinesBp,
    maxExcludedBp: 0,
  };
  const wasmGateActive = hasAnyMinThreshold(thresholds);
  const key = readEvaluatorKey();
  const mergedRes = mergeCovRawFiles([ran.covraw], {
    map,
    evaluatorKey: key,
    requireSealed: requireSealed || wasmGateActive,
  });
  if (mergedRes.ok === false) return refuse(mergedRes.code, mergedRes.message);

  const summaryReport = summarizeCoverage(map, mergedRes.merged, { scope: "authored" });
  if (funcSelector !== null && funcSelector.length > 0) {
    summaryReport.whole_run_complete = false;
    summaryReport.whole_image_verified = false;
  }
  if (wasmGateActive) {
    const verdict = evaluateCoverageGate(summaryReport, thresholds, false);
    summaryReport.gate = verdict;
    if (!verdict.passed) {
      summaryReport.ok = false;
      summaryReport.code = verdict.code;
    }
  }

  if (showView) {
    emit(renderHexView(map, mergedRes.merged, { onlyUncovered }));
    return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (format === "cobertura" && outputPath !== null) {
    const effectiveListingDir = listingDir !== null ? listingDir : join(dirname(outputPath), "listings");
    let cob: CoberturaEmitResult;
    try {
      cob = emitCoberturaXml(map, mergedRes.merged, {
        toolVersion: TOOL_VERSION,
        listingDir: effectiveListingDir,
        writeListings: true,
      });
      writeFileSafeNoFollow(outputPath, cob.xml, null);
    } catch (err) {
      return refuse("cov-write-failed", "cannot write Cobertura XML: " + (err as Error).message);
    }
    emit(JSON.stringify({ ok: summaryReport.ok, code: summaryReport.code, format: "cobertura", output: outputPath, listing_dir: effectiveListingDir, listing_files: cob.listingFiles.length, lines_valid: cob.linesValid, lines_covered: cob.linesCovered, branches_valid: cob.branchesValid, branches_covered: cob.branchesCovered }, null, 2));
    return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (format === "lcov" && outputPath !== null) {
    const effectiveListingDir = listingDir !== null ? listingDir : join(dirname(outputPath), "listings");
    let lcov: LcovEmitResult;
    try {
      lcov = emitLcovTested(map, mergedRes.merged, { listingDir: effectiveListingDir, writeListings: true });
      writeFileSafeNoFollow(outputPath, lcov.text, null);
    } catch (err) {
      return refuse("cov-write-failed", "cannot write LCOV export: " + (err as Error).message);
    }
    emit(JSON.stringify({ ok: summaryReport.ok, code: summaryReport.code, format: "lcov", output: outputPath, lines_found: lcov.linesFound, lines_hit: lcov.linesHit, branches_found: lcov.branchesFound, branches_hit: lcov.branchesHit }, null, 2));
    return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (format === "summary") {
    emit(formatSummaryTable(summaryReport));
  } else {
    emit(JSON.stringify(summaryReport, null, 2));
  }
  return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
}

/** Dispatches `zero coverage <subcommand>` or one-step `zero coverage --project <dir>` / `--wasm <path>`. */
export function coverageCommand(args: readonly string[]): number {
  for (let k = 0; k < args.length; k++) {
    const a = args[k] as string;
    if (
      a === "--proof" ||
      a.startsWith("--proof=") ||
      a === "--spec" ||
      a.startsWith("--spec=") ||
      a === "--min-proved" ||
      a.startsWith("--min-proved=") ||
      a === "--min-covered" ||
      a.startsWith("--min-covered=") ||
      a === "--proved-out" ||
      a.startsWith("--proved-out=")
    ) {
      return usageErr("--experimental=prove is required for proof coverage flags (" + a + ")");
    }
  }
  const sub = args.length > 0 ? (args[0] as string) : "";
  if (sub === "" || sub === "--help" || sub === "-h") {
    return usageErr(
      "usage: zero coverage (report|show|export|merge) --project <dir> --counters <file-or-dir>... | zero coverage --project <dir> | zero coverage --wasm <path> --cases <json>",
    );
  }
  if (sub === "merge") {
    return runMergeSubcommand(args.slice(1));
  }
  if (sub === "report") {
    return runReportOrOneStep(args.slice(1), true);
  }
  if (sub === "show") {
    return runShowSubcommand(args.slice(1));
  }
  if (sub === "export") {
    return runExportSubcommand(args.slice(1));
  }
  if (sub === "collect") {
    return runWasmCoverageCommand(args.slice(1));
  }
  if (sub.startsWith("--")) {
    for (let k = 0; k < args.length; k++) {
      const a = args[k] as string;
      if (a === "--wasm" || a.startsWith("--wasm=")) {
        return runWasmCoverageCommand(args);
      }
    }
    return runReportOrOneStep(args, false);
  }
  return usageErr("unknown coverage subcommand: " + sub + " (available: report, show, export, merge, collect)");
}
