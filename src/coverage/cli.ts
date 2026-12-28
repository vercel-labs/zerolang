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

import type { Arm64CoverageSink } from "../arm64/emu/index.ts";
import {
  asArr,
  asObj,
  asString,
  MAX_JSON_CHARS,
  objGet,
  parseJson,
} from "../catalog/json.ts";
import { MAX_FOREIGN_ELF_BYTES, readForeignElfFileBounded, type LoadSegment } from "../foreign/elf-symbols.ts";
import { removeDirRecursiveWithRetry } from "../fs-cleanup.ts";
import { runProjectFuzz } from "../fuzz/project-fuzz.ts";
import {
  DEFAULT_LIMITS,
  isArm64EmuBackend,
  isLeafCoverageBackendAvailable,
  runElf,
  runGuest,
  type ElfMode,
  type GuestLimits,
} from "../host/guest-exec.ts";
import {
  MAX_DEBUG_STEPS,
  runGuestDebug,
  type GuestDebugBreakpoint,
} from "../host/guest-debug.ts";
import { findRange, loadProject, testsDigest, type RangeSpec } from "../project/project.ts";
import { readEvaluatorKey } from "../receipt/key.ts";
import { MAX_BSS_BYTES_USAGE, parseMaxBssBytes } from "../verify/elf.ts";
import { isPermanentlyForbiddenSyscall } from "../verify/syscall-catalog.ts";
import { parseHexWithMap, type ByteSourceMap } from "../verify/source-map.ts";
import {
  CoverageAccumulator,
  runProjectLeafCasesWithCoverage,
  writeCovRawToDir,
} from "./collect.ts";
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
import {
  buildForeignDecodedCoverageMap,
  buildForeignSymbolCoverageMap,
  buildProjectCoverageMap,
  buildWasmCoverageMap,
  MAX_FOREIGN_DECODED_SYMBOLS,
} from "./map.ts";
import { parseWasmFeaturesFlags } from "../wasm/types.ts";
import { wasmProfileById } from "../wasm/targets.ts";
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
  maxBytes: number = MAX_JSON_CHARS,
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
    if (size > maxBytes) {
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
  let profileId: string | null = null;
  let targetExplicit = false;
  const wasmFeatureArgs: string[] = [];
  let allowUnboundedMemory = false;
  let maxModuleBytes: number | null = null;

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
      targetExplicit = true;
      i += 1;
    } else if (tok.startsWith("--target=")) {
      targetId = tok.slice("--target=".length);
      targetExplicit = true;
    } else if (tok === "--profile") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--profile needs a wasm profile id");
      profileId = val;
      i += 1;
    } else if (tok.startsWith("--profile=")) {
      profileId = tok.slice("--profile=".length);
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
    } else if (tok === "--allow-unbounded-memory") {
      allowUnboundedMemory = true;
    } else if (tok === "--max-module-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const n = val !== null ? parseNonNegIntFlag(val, "--max-module-bytes") : null;
      if (n === null || n < 1 || n > 16 * 1024 * 1024) {
        return usageErr("--max-module-bytes must be an integer between 1 and 16777216");
      }
      maxModuleBytes = n;
      i += 1;
    } else if (tok.startsWith("--max-module-bytes=")) {
      const n = parseNonNegIntFlag(tok.slice("--max-module-bytes=".length), "--max-module-bytes");
      if (n === null || n < 1 || n > 16 * 1024 * 1024) {
        return usageErr("--max-module-bytes must be an integer between 1 and 16777216");
      }
      maxModuleBytes = n;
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

  const rawWasm = readBoundedBinaryFile(wasmPath, maxModuleBytes ?? MAX_JSON_CHARS);
  if (rawWasm.ok === false) return refuse(rawWasm.code, rawWasm.message);
  const rawCases = readBoundedRegularFile(casesPath);
  if (rawCases.ok === false) return refuse(rawCases.code, rawCases.message);

  const parsedFeatures = parseWasmFeaturesFlags(wasmFeatureArgs);
  if (parsedFeatures.ok === false) return usageErr(parsedFeatures.message);
  const wasmFeatures = parsedFeatures.features;

  if (profileId !== null && !targetExplicit) {
    const resolvedProfile = wasmProfileById(profileId);
    if (resolvedProfile !== null) {
      targetId = resolvedProfile.target;
    }
  }

  const built = buildWasmCoverageMap(rawWasm.bytes, targetId, wasmPath, null, wasmFeatures, funcSelector, {
    allowUnboundedMemory,
    maxModuleBytes,
    profileId,
  });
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

function parseHexBytesStrict(raw: string): Uint8Array | null {
  const cleaned = raw.replace(/\s+/g, "");
  if (cleaned.length % 2 !== 0) return null;
  if (cleaned.length > 0 && !/^[0-9a-fA-F]+$/.test(cleaned)) return null;
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

type ForeignU64Words = { lo: number; hi: number; hex: string };

function formatU64Hex(lo: number, hi: number): string {
  const hiHex = (hi >>> 0).toString(16).padStart(8, "0");
  const loHex = (lo >>> 0).toString(16).padStart(8, "0");
  const full = (hiHex + loHex).replace(/^0+/, "");
  return "0x" + (full.length === 0 ? "0" : full);
}

function parseU64Words(raw: string): ForeignU64Words | null {
  const s = raw.trim();
  if (s.length === 0) return null;
  let lo = 0;
  let hi = 0;
  if (s.startsWith("0x") || s.startsWith("0X")) {
    const hex = s.slice(2);
    if (hex.length === 0 || hex.length > 16 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
    const padded = hex.padStart(16, "0");
    hi = parseInt(padded.slice(0, 8), 16) >>> 0;
    lo = parseInt(padded.slice(8, 16), 16) >>> 0;
    return { lo, hi, hex: formatU64Hex(lo, hi) };
  }
  if (!/^[0-9]+$/.test(s)) return null;
  for (let i = 0; i < s.length; i++) {
    const digit = s.charCodeAt(i) - 48;
    const loNext = lo * 10 + digit;
    const carry = Math.floor(loNext / 4294967296);
    lo = (loNext - carry * 4294967296) >>> 0;
    const hiNext = hi * 10 + carry;
    if (hiNext > 0xffffffff) return null;
    hi = hiNext >>> 0;
  }
  return { lo, hi, hex: formatU64Hex(lo, hi) };
}

function parseAddressInt(raw: string): number | null {
  const s = raw.trim();
  if (s.startsWith("0x") || s.startsWith("0X")) {
    const hex = s.slice(2);
    if (hex.length === 0 || hex.length > 13 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
    const n = parseInt(hex, 16);
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  }
  return parseNonNegIntFlag(s, "--symbol-va");
}

type ForeignCoverageCase = {
  name: string;
  stdin: Uint8Array;
  u64Arg?: ForeignU64Words;
};

const MAX_FOREIGN_COV_CASES = 1024;
const MAX_FOREIGN_COV_RUN_ELF_STDIN = 65536;
const MAX_FOREIGN_COV_TOTAL_STDIN_BYTES = 16 * 1024 * 1024;
const MAX_FOREIGN_COV_ARGV = 128;
const MAX_FOREIGN_COV_ARG_BYTES = 4096;
const MAX_FOREIGN_COV_RSS_BYTES = 1024 * 1024 * 1024;
const MAX_FOREIGN_COV_VIRTUAL_BYTES = 16 * 1024 * 1024 * 1024;

function isValidPathToken(val: string): boolean {
  return val.length > 0 && val.length <= 4096 && val.indexOf("\0") < 0;
}

function makeEntryGatedArm64LeafSink(acc: CoverageAccumulator, fileOffset: number): Arm64CoverageSink {
  let entered = false;
  return {
    onEntry: (localOff: number) => {
      if (localOff === 0) {
        entered = true;
        acc.recordEntry(fileOffset);
      }
    },
    onInsn: (localOff: number) => {
      if (entered) {
        acc.recordInsn(fileOffset + localOff);
      }
    },
    onBranch: (localOff: number, taken: boolean) => {
      if (entered) {
        acc.recordBranchDecision(fileOffset + localOff, taken);
      }
    },
  };
}

function makeEntryGatedArm64ElfSink(
  acc: CoverageAccumulator,
  startOffset: number,
  endOffset: number,
  onTamper: () => void,
): Arm64CoverageSink {
  let entered = false;
  return {
    onEntry: (fileOff: number) => {
      if (fileOff === startOffset) {
        entered = true;
        acc.recordEntry(fileOff);
      }
    },
    onInsn: (fileOff: number) => {
      if (fileOff === startOffset && !entered) {
        entered = true;
        acc.recordEntry(fileOff);
      }
      if (entered && fileOff >= startOffset && fileOff < endOffset) {
        acc.recordInsn(fileOff);
      }
    },
    onBranch: (fileOff: number, taken: boolean) => {
      if (entered && fileOff >= startOffset && fileOff < endOffset) {
        acc.recordBranchDecision(fileOff, taken);
      }
    },
    onCodeTampered: () => {
      onTamper();
    },
  };
}

const REMAP_DISALLOWED_SYSCALLS: readonly string[] = [
  "mmap",
  "mmap2",
  "mprotect",
  "mremap",
  "munmap",
  "remap_file_pages",
  "pkey_mprotect",
  "madvise",
  "process_madvise",
  "process_vm_writev",
  "process_vm_readv",
  "userfaultfd",
  "io_uring_setup",
  "io_uring_enter",
  "io_uring_register",
  "shmat",
  "shmdt",
  "memfd_create",
];

const REMAP_DISALLOWED_PROFILES: readonly string[] = [
  "elf-static",
  "runtime-libc",
  "runtime-libc-threads",
  "runtime-go",
  "runtime-rust",
];

function validateForeignRunElfSyscalls(
  spec: string,
): { ok: true; normalized: string } | { ok: false; code: string; message: string } {
  const trimmed = spec.trim();
  if (trimmed.length === 0) {
    return {
      ok: false,
      code: "cov-code-remap-disallowed",
      message: "--allow-syscalls must not be empty or whitespace-only during --run-elf coverage",
    };
  }
  if (trimmed === "leaf" || trimmed === "leaf-v1") {
    return { ok: true, normalized: trimmed };
  }
  if (REMAP_DISALLOWED_PROFILES.indexOf(trimmed) >= 0) {
    return {
      ok: false,
      code: "cov-code-remap-disallowed",
      message:
        `--allow-syscalls ${trimmed} admits mmap/mprotect/mremap which can remap verified symbol pages during --run-elf coverage; pass a remap-free allowlist (e.g. leaf or read,write,exit_group)`,
    };
  }
  const parts = trimmed.split(/[,\s]+/);
  const cleaned: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const tok = (parts[i] as string).trim().toLowerCase();
    if (tok.length === 0) continue;
    if (!/^[a-z][a-z0-9_]*$/.test(tok)) {
      return {
        ok: false,
        code: "cov-code-remap-disallowed",
        message: `syscall token "${tok}" is not a valid symbolic syscall name for --run-elf coverage`,
      };
    }
    if (REMAP_DISALLOWED_PROFILES.indexOf(tok) >= 0) {
      return {
        ok: false,
        code: "cov-code-remap-disallowed",
        message: `profile "${tok}" is refused during --run-elf coverage because it admits memory-remapping syscalls`,
      };
    }
    if (isPermanentlyForbiddenSyscall(tok)) {
      return {
        ok: false,
        code: "syscall-permanently-forbidden",
        message: `syscall "${tok}" is permanently forbidden`,
      };
    }
    if (REMAP_DISALLOWED_SYSCALLS.indexOf(tok) >= 0) {
      return {
        ok: false,
        code: "cov-code-remap-disallowed",
        message: `syscall "${tok}" is refused during --run-elf coverage because it can remap or reprotect verified symbol pages`,
      };
    }
    cleaned.push(tok);
  }
  if (cleaned.length === 0) {
    return {
      ok: false,
      code: "cov-code-remap-disallowed",
      message: "--allow-syscalls contains no valid syscall names for --run-elf coverage",
    };
  }
  return { ok: true, normalized: cleaned.join(",") };
}

function parseForeignCasesJson(
  text: string,
  maxInputBytes: number,
): { ok: true; cases: ForeignCoverageCase[] } | { ok: false; message: string } {
  const parsed = parseJson(text);
  if (parsed.ok === false) return { ok: false, message: "invalid cases JSON: " + parsed.message };
  const rootObj = asObj(parsed.value);
  const arr = rootObj !== null ? asArr(objGet(rootObj, "cases")) : asArr(parsed.value);
  if (arr === null || arr.length === 0) {
    return { ok: false, message: "cases JSON must contain a non-empty cases array" };
  }
  if (arr.length > MAX_FOREIGN_COV_CASES) {
    return { ok: false, message: `cases JSON exceeds ${String(MAX_FOREIGN_COV_CASES)}-case limit` };
  }
  const out: ForeignCoverageCase[] = [];
  for (let i = 0; i < arr.length; i++) {
    const item = asObj(arr[i]!);
    if (item === null) return { ok: false, message: "cases[" + String(i) + "] must be an object" };
    const nameRaw = asString(objGet(item, "name"));
    const name = nameRaw !== null && nameRaw.length > 0 ? nameRaw : "case_" + String(i);
    const stdinHexVal = objGet(item, "stdin_hex");
    let stdin: Uint8Array = new Uint8Array(0);
    if (stdinHexVal !== null && stdinHexVal.kind !== "null") {
      const s = asString(stdinHexVal);
      if (s === null) return { ok: false, message: name + ": stdin_hex must be a string" };
      const b = parseHexBytesStrict(s);
      if (b === null) return { ok: false, message: name + ": stdin_hex is not valid hex" };
      if (b.length > maxInputBytes) {
        return { ok: false, message: `${name}: stdin_hex (${String(b.length)} bytes) exceeds ${String(maxInputBytes)}-byte limit` };
      }
      stdin = b;
    }
    const u64Val = objGet(item, "u64_arg");
    let u64Arg: ForeignU64Words | undefined = undefined;
    if (u64Val !== null && u64Val.kind !== "null") {
      const s = asString(u64Val);
      if (s === null) return { ok: false, message: name + ": u64_arg must be a decimal or 0x hex string" };
      const w = parseU64Words(s);
      if (w === null) return { ok: false, message: name + ": invalid u64_arg " + s };
      u64Arg = w;
    }
    out.push({ name, stdin, u64Arg });
  }
  return { ok: true, cases: out };
}

function hasElfFlag(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--elf" || a.startsWith("--elf=")) return true;
  }
  return false;
}

function runForeignElfCoverageCommand(args: readonly string[], reportOnly: boolean): number {
  let elfPath: string | null = null;
  let symbolName: string | null = null;
  let symbolVa: number | null = null;
  let targetArg: string | null = null;
  let profileArg: string | null = null;
  let abiArg: string | null = null;
  let signatureArg: string | null = null;
  let callerStackBytes = 0;
  let maxLeafBytes: number | null = null;
  let elfCalls: "auto" | readonly string[] | null = null;
  let unverified = false;
  let matchArg: string | null = null;
  let maxSymbols: number | null = null;
  let stepFromArg: string | null = null;
  let maxSteps = 8192;
  let runElfMode = false;
  let elfModeGiven = false;
  let elfMode: ElfMode = "strict";
  let allowSyscallsGiven = false;
  let allowSyscalls = "leaf";
  let rssBytes: number | null = null;
  let maxVirtualBytes: number | undefined = undefined;
  let allowAdvisoryRss = false;
  let requireNamespaces = true;
  const argvList: string[] = [];
  const stdinHexCases: Uint8Array[] = [];
  const u64ArgCases: ForeignU64Words[] = [];
  let casesPath: string | null = null;
  const counterInputs: string[] = [];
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

  let i = 0;
  while (i < args.length) {
    const tok = args[i] as string;
    i += 1;
    if (tok === "--elf") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--elf requires a file path");
      elfPath = val;
      i += 1;
    } else if (tok.startsWith("--elf=")) {
      elfPath = tok.slice("--elf=".length);
    } else if (tok === "--symbol") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--symbol requires a symbol name");
      symbolName = val;
      i += 1;
    } else if (tok.startsWith("--symbol=")) {
      symbolName = tok.slice("--symbol=".length);
    } else if (tok === "--symbol-va") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseAddressInt(val) : null;
      if (parsed === null) return usageErr("invalid --symbol-va value");
      symbolVa = parsed;
      i += 1;
    } else if (tok === "--target") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--target requires a target id");
      targetArg = val;
      i += 1;
    } else if (tok === "--profile") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--profile requires a profile id");
      profileArg = val;
      i += 1;
    } else if (tok === "--abi") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--abi requires an ABI id");
      abiArg = val;
      i += 1;
    } else if (tok === "--signature") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--signature requires a signature id");
      signatureArg = val;
      i += 1;
    } else if (tok === "--caller-stack-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseNonNegIntFlag(val, "--caller-stack-bytes") : null;
      if (parsed === null || parsed > 4096 || parsed % 8 !== 0) return usageErr("invalid --caller-stack-bytes value");
      callerStackBytes = parsed;
      i += 1;
    } else if (tok === "--max-leaf-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseNonNegIntFlag(val, "--max-leaf-bytes") : null;
      if (parsed === null || parsed < 1 || parsed > 65536) {
        return usageErr("--max-leaf-bytes must be an integer between 1 and 65536");
      }
      maxLeafBytes = parsed;
      i += 1;
    } else if (tok === "--elf-calls") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--elf-calls requires auto or a comma-separated symbol list");
      const trimmed = val.trim();
      if (trimmed.length === 0) return usageErr("--elf-calls must be \"auto\" or a comma-separated list of symbol names");
      if (trimmed === "auto") {
        elfCalls = "auto";
      } else {
        const list = trimmed.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
        if (list.length === 0) return usageErr("--elf-calls must list at least one symbol name or \"auto\"");
        elfCalls = list;
      }
      i += 1;
    } else if (tok === "--unverified") {
      unverified = true;
    } else if (tok === "--match") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--") || val.length === 0 || val.length > 4096) {
        return usageErr("--match requires a non-empty substring");
      }
      matchArg = val;
      i += 1;
    } else if (tok === "--max-symbols") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseNonNegIntFlag(val, "--max-symbols") : null;
      if (parsed === null || parsed < 1 || parsed > MAX_FOREIGN_DECODED_SYMBOLS) {
        return usageErr(`--max-symbols must be an integer between 1 and ${String(MAX_FOREIGN_DECODED_SYMBOLS)}`);
      }
      maxSymbols = parsed;
      i += 1;
    } else if (tok === "--step-from") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--") || val.length === 0 || val.length > 4096) {
        return usageErr("--step-from requires sym:<name>, 0x<va>, or entry");
      }
      stepFromArg = val;
      i += 1;
    } else if (tok === "--max-steps") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseNonNegIntFlag(val, "--max-steps") : null;
      if (parsed === null || parsed < 1 || parsed > MAX_DEBUG_STEPS) {
        return usageErr(`--max-steps must be an integer between 1 and ${String(MAX_DEBUG_STEPS)}`);
      }
      maxSteps = parsed;
      i += 1;
    } else if (tok === "--run-elf") {
      runElfMode = true;
    } else if (tok === "--elf-mode") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "strict" && val !== "static-pie" && val !== "dynamic-pie") {
        return usageErr("--elf-mode must be strict, static-pie, or dynamic-pie");
      }
      elfMode = val;
      elfModeGiven = true;
      i += 1;
    } else if (tok === "--allow-syscalls") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--") || val.length === 0 || val.length > 4096) {
        return usageErr("--allow-syscalls requires a value");
      }
      allowSyscalls = val;
      allowSyscallsGiven = true;
      i += 1;
    } else if (tok === "--rss-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseNonNegIntFlag(val, "--rss-bytes") : null;
      if (parsed === null || parsed <= 0 || parsed > MAX_FOREIGN_COV_RSS_BYTES) {
        return usageErr(`--rss-bytes must be in [1, ${String(MAX_FOREIGN_COV_RSS_BYTES)}]`);
      }
      rssBytes = parsed;
      i += 1;
    } else if (tok === "--max-virtual-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseNonNegIntFlag(val, "--max-virtual-bytes") : null;
      if (parsed === null || parsed <= 0 || parsed > MAX_FOREIGN_COV_VIRTUAL_BYTES) {
        return usageErr(`--max-virtual-bytes must be in [1, ${String(MAX_FOREIGN_COV_VIRTUAL_BYTES)}]`);
      }
      maxVirtualBytes = parsed;
      i += 1;
    } else if (tok === "--allow-advisory-rss") {
      allowAdvisoryRss = true;
    } else if (tok === "--allow-no-namespaces") {
      requireNamespaces = false;
    } else if (tok === "--argv") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.length > MAX_FOREIGN_COV_ARG_BYTES || val.indexOf("\0") >= 0) {
        return usageErr("invalid --argv value");
      }
      if (argvList.length >= MAX_FOREIGN_COV_ARGV) {
        return usageErr(`at most ${String(MAX_FOREIGN_COV_ARGV)} --argv entries are allowed`);
      }
      argvList.push(val);
      i += 1;
    } else if (tok === "--stdin-hex") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null) return usageErr("--stdin-hex requires hex bytes");
      if (val.length > MAX_FOREIGN_COV_RUN_ELF_STDIN * 2 + 4096) {
        return usageErr("--stdin-hex exceeds maximum input length");
      }
      const bytes = parseHexBytesStrict(val);
      if (bytes === null) return usageErr("--stdin-hex is not valid hex");
      if (stdinHexCases.length >= MAX_FOREIGN_COV_CASES) {
        return usageErr(`at most ${String(MAX_FOREIGN_COV_CASES)} --stdin-hex cases are allowed`);
      }
      stdinHexCases.push(bytes);
      i += 1;
    } else if (tok === "--u64-arg") {
      const val = i < args.length ? (args[i] as string) : null;
      const parsed = val !== null ? parseU64Words(val) : null;
      if (parsed === null) return usageErr("invalid --u64-arg value");
      if (u64ArgCases.length >= MAX_FOREIGN_COV_CASES) {
        return usageErr(`at most ${String(MAX_FOREIGN_COV_CASES)} --u64-arg cases are allowed`);
      }
      u64ArgCases.push(parsed);
      i += 1;
    } else if (tok === "--cases") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--cases requires a JSON file path");
      casesPath = val;
      i += 1;
    } else if (tok === "--counters") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--counters requires a file or directory path");
      counterInputs.push(val);
      i += 1;
    } else if (tok === "--coverage-dir") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--coverage-dir requires a directory path");
      coverageDir = val;
      i += 1;
    } else if (tok === "-o" || tok === "--out") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr(tok + " requires a file path");
      outputPath = val;
      i += 1;
    } else if (tok === "--listing-dir") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("--")) return usageErr("--listing-dir requires a directory path");
      listingDir = val;
      i += 1;
    } else if (tok === "--format") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val !== "json" && val !== "summary" && val !== "lcov" && val !== "cobertura") {
        return usageErr("--format must be json, summary, lcov, or cobertura");
      }
      format = val;
      i += 1;
    } else if (tok === "--show") {
      showView = true;
    } else if (tok === "--only-uncovered") {
      onlyUncovered = true;
    } else if (tok === "--require-sealed") {
      requireSealed = true;
    } else if (tok === "--min" || tok === "--min-bytes") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr(tok + " requires a percentage in [0, 100]");
      minBytesBp = bp;
      i += 1;
    } else if (tok === "--min-insns") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-insns requires a percentage in [0, 100]");
      minInsnsBp = bp;
      i += 1;
    } else if (tok === "--min-branches") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-branches requires a percentage in [0, 100]");
      minBranchesBp = bp;
      i += 1;
    } else if (tok === "--min-routines") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-routines requires a percentage in [0, 100]");
      minRoutinesBp = bp;
      i += 1;
    } else if (tok === "--min-lines") {
      const val = i < args.length ? (args[i] as string) : null;
      const bp = val !== null ? parseThresholdBp(val) : null;
      if (bp === null) return usageErr("--min-lines requires a percentage in [0, 100]");
      minLinesBp = bp;
      i += 1;
    } else if (tok === "--json") {
      format = "json";
    } else {
      return usageErr("unknown flag for foreign ELF coverage: " + tok);
    }
  }

  if (elfPath === null || !isValidPathToken(elfPath)) {
    return usageErr("foreign ELF coverage requires --elf <path>");
  }
  if (casesPath !== null && !isValidPathToken(casesPath)) return usageErr("invalid --cases path");
  if (coverageDir !== null && !isValidPathToken(coverageDir)) return usageErr("invalid --coverage-dir path");
  if (outputPath !== null && !isValidPathToken(outputPath)) return usageErr("invalid --out path");
  if (listingDir !== null && !isValidPathToken(listingDir)) return usageErr("invalid --listing-dir path");
  if ((format === "lcov" || format === "cobertura") && outputPath === null) {
    return usageErr("--format " + format + " requires -o <path>");
  }
  if (reportOnly && counterInputs.length === 0) {
    return usageErr("coverage report --elf requires --counters <file-or-dir>");
  }

  if (unverified) {
    if (requireSealed) {
      return refuse(
        "cov-unverified-cannot-seal",
        "unverified foreign ELF coverage cannot satisfy --require-sealed",
      );
    }
    if (elfCalls !== null) {
      return usageErr("--elf-calls is only supported for verified symbol coverage");
    }
    if (symbolName !== null && matchArg !== null) {
      return usageErr("--symbol and --match cannot be combined");
    }
    if (symbolName !== null && (symbolName.length === 0 || symbolName.length > 4096 || symbolName.indexOf("\0") >= 0)) {
      return usageErr("invalid --symbol value");
    }
    const effectiveRunElf = runElfMode || symbolName === null || elfModeGiven || stepFromArg !== null;
    if (u64ArgCases.length > 0) {
      return usageErr("--u64-arg cannot be combined with --unverified foreign ELF coverage");
    }
    if (abiArg !== null || signatureArg !== null || callerStackBytes > 0) {
      return usageErr("--abi, --signature, and --caller-stack-bytes require verified foreign symbol coverage (omit --unverified)");
    }

    const readUnv = readForeignElfFileBounded(elfPath, MAX_FOREIGN_ELF_BYTES);
    if (readUnv.ok === false) {
      if (readUnv.kind === "too-large") {
        return refuse(
          "elf-too-large",
          elfPath + " is " + String(readUnv.size) + " bytes, past the " + String(MAX_FOREIGN_ELF_BYTES) + "-byte limit",
        );
      }
      return usageErr(readUnv.detail);
    }

    const decodedBuilt = buildForeignDecodedCoverageMap(readUnv.bytes, {
      symbol: symbolName,
      symbolVa,
      match: matchArg,
      maxSymbols,
      maxLeafBytes,
      label: symbolName !== null ? elfPath + "#" + symbolName : elfPath,
      target: targetArg,
    });
    if (decodedBuilt.ok === false) {
      if (decodedBuilt.isUsage === true) return usageErr(decodedBuilt.message);
      return refuse(decodedBuilt.code, decodedBuilt.message);
    }

    const unvMap = decodedBuilt.map;
    const unvThresholds: GateThresholds = {
      minBytesBp,
      minInsnsBp,
      minBranchesBp,
      minRoutinesBp,
      minLinesBp,
      maxExcludedBp: 0,
    };
    const unvGateActive = hasAnyMinThreshold(unvThresholds);

    let unvCovFiles: CovRawFile[] = [];
    if (counterInputs.length > 0) {
      const expanded = expandCounterPaths(counterInputs);
      if (expanded.ok === false) return refuse(expanded.code, expanded.message);
      if (expanded.files.length === 0) return refuse("cov-merge-empty", "no counter files found");
      for (let k = 0; k < expanded.files.length; k++) {
        const fpath = expanded.files[k] as string;
        const ftext = readBoundedRegularFile(fpath);
        if (ftext.ok === false) return refuse(ftext.code, ftext.message);
        const parsed = parseCovRawJson(ftext.text, unvMap);
        if (parsed.ok === false) return refuse(parsed.code, fpath + ": " + parsed.message);
        unvCovFiles.push(parsed.file);
      }
    } else {
      const acc = new CoverageAccumulator(unvMap);
      const limits: GuestLimits = {
        timeoutMs: DEFAULT_LIMITS.timeoutMs,
        cpuMs: DEFAULT_LIMITS.cpuMs,
        rssBytes: rssBytes !== null ? rssBytes : DEFAULT_LIMITS.rssBytes,
        stdoutCap: DEFAULT_LIMITS.stdoutCap,
        stderrCap: DEFAULT_LIMITS.stderrCap,
      };
      const maxInputBytes = effectiveRunElf ? MAX_FOREIGN_COV_RUN_ELF_STDIN : 4096;
      const cases: ForeignCoverageCase[] = [];
      if (casesPath !== null) {
        const rawCases = readBoundedRegularFile(casesPath);
        if (rawCases.ok === false) return refuse(rawCases.code, rawCases.message);
        const parsedCases = parseForeignCasesJson(rawCases.text, maxInputBytes);
        if (parsedCases.ok === false) return usageErr(parsedCases.message);
        for (let k = 0; k < parsedCases.cases.length; k++) {
          const c = parsedCases.cases[k]!;
          if (c.u64Arg !== undefined) {
            return usageErr(c.name + ": u64_arg cannot be used with --unverified foreign ELF coverage");
          }
          cases.push(c);
        }
      }
      for (let k = 0; k < stdinHexCases.length; k++) {
        const buf = stdinHexCases[k]!;
        if (buf.length > maxInputBytes) {
          return usageErr(`--stdin-hex (${String(buf.length)} bytes) exceeds ${String(maxInputBytes)}-byte limit`);
        }
        cases.push({ name: "stdin_" + String(k), stdin: buf });
      }
      for (let k = 0; k < u64ArgCases.length; k++) {
        cases.push({ name: "u64_" + String(k), stdin: new Uint8Array(0), u64Arg: u64ArgCases[k]! });
      }
      if (cases.length > MAX_FOREIGN_COV_CASES) {
        return usageErr(`total case count (${String(cases.length)}) exceeds ${String(MAX_FOREIGN_COV_CASES)}-case limit`);
      }
      let totalStdinBytes = 0;
      for (let k = 0; k < cases.length; k++) {
        totalStdinBytes += cases[k]!.stdin.length;
        if (totalStdinBytes > MAX_FOREIGN_COV_TOTAL_STDIN_BYTES) {
          return usageErr(`aggregate stdin across cases exceeds ${String(MAX_FOREIGN_COV_TOTAL_STDIN_BYTES)}-byte limit`);
        }
      }
      if (cases.length === 0) {
        cases.push({ name: "default_0", stdin: new Uint8Array(0) });
      }

      const expectedCases = cases.length;
      let completedCases = 0;
      let allCasesPassed = true;
      let truncated = false;
      const useArm64Emu = isArm64EmuBackend(decodedBuilt.target);
      let backendName = "";

      if (effectiveRunElf) {
        const effectiveElfMode: ElfMode = elfModeGiven
          ? elfMode
          : decodedBuilt.hasInterp
            ? "dynamic-pie"
            : decodedBuilt.elfType === "ET_DYN"
              ? "static-pie"
              : "strict";
        const effectiveAllowSyscalls = allowSyscallsGiven
          ? allowSyscalls
          : effectiveElfMode === "dynamic-pie"
            ? "runtime-libc"
            : "elf-static";

        let stepFromVa: number = decodedBuilt.entry;
        if (stepFromArg !== null) {
          if (stepFromArg === "entry") {
            stepFromVa = decodedBuilt.entry;
          } else if (stepFromArg.startsWith("sym:")) {
            const wantSym = stepFromArg.slice(4);
            const hits = decodedBuilt.symbolsByName.get(wantSym) ?? [];
            let foundVa: number | null = null;
            for (let j = 0; j < hits.length; j++) {
              const h = hits[j]!;
              if (h.executable && h.size > 0) {
                foundVa = h.vaddr;
                break;
              }
            }
            if (foundVa === null) {
              return refuse("elf-symbol-not-found", `--step-from symbol "${wantSym}" not found in ELF symbol table`);
            }
            stepFromVa = foundVa;
          } else {
            const parsedVa = parseAddressInt(stepFromArg);
            if (parsedVa === null) {
              return usageErr(`invalid --step-from "${stepFromArg}" (expected sym:<name>, 0x<va>, or entry)`);
            }
            stepFromVa = parsedVa;
          }
        } else if (decodedBuilt.resolvedSymbol !== null) {
          stepFromVa = decodedBuilt.resolvedSymbol.vaddr;
        } else {
          const mainHits = matchArg === null ? (decodedBuilt.symbolsByName.get("main") ?? []) : [];
          let mainVa: number | null = null;
          for (let j = 0; j < mainHits.length; j++) {
            const h = mainHits[j]!;
            if (h.executable && h.size > 0) {
              mainVa = h.vaddr;
              break;
            }
          }
          if (mainVa !== null) {
            stepFromVa = mainVa;
          } else if (matchArg !== null && decodedBuilt.routinesMeta.length > 0) {
            stepFromVa = decodedBuilt.routinesMeta[0]!.vaddr;
          }
        }

        let stepFrom: GuestDebugBreakpoint = { kind: "va", addr: stepFromVa };
        if (decodedBuilt.elfType === "ET_DYN") {
          let stepFromOff: number | null = null;
          for (let s = 0; s < decodedBuilt.loadSegments.length; s++) {
            const seg = decodedBuilt.loadSegments[s]!;
            if ((seg.flags & 1) === 0 || seg.fileSize <= 0) continue;
            if (stepFromVa >= seg.vaddr && stepFromVa < seg.vaddr + seg.fileSize) {
              stepFromOff = seg.fileOffset + (stepFromVa - seg.vaddr);
              break;
            }
          }
          if (stepFromOff !== null) {
            stepFrom = { kind: "offset", addr: stepFromOff };
          }
        }
        backendName = useArm64Emu ? "arm64-emu-foreign-debug" : "guest-debug-foreign-elf";

        for (let k = 0; k < cases.length; k++) {
          const tc = cases[k]!;
          acc.beginCase();
          const dbg = runGuestDebug({
            elf: readUnv.bytes,
            elfMode: effectiveElfMode,
            argv: argvList,
            stdin: tc.stdin,
            targetArch: decodedBuilt.target,
            allowSyscalls: effectiveAllowSyscalls,
            allowNoNamespaces: !requireNamespaces,
            unverified: true,
            stepFrom,
            maxSteps,
            limits: {
              timeoutMs: Math.max(limits.timeoutMs, 30000),
              cpuMs: Math.max(limits.cpuMs, 30000),
              rssBytes: limits.rssBytes,
              stdoutCap: limits.stdoutCap,
              stderrCap: limits.stderrCap,
            },
          });
          if (dbg.error !== "") {
            acc.discardCase();
            return backendErr(dbg.error, dbg.detail);
          }
          const pcs: string[] = [];
          for (let s = 0; s < dbg.deltaSteps.length; s++) {
            pcs.push(dbg.deltaSteps[s]!.pc);
          }
          const segViews: { flags: number; fileOffset: number; vaddr: number; fileSize: number }[] = [];
          for (let s = 0; s < decodedBuilt.loadSegments.length; s++) {
            const seg = decodedBuilt.loadSegments[s]!;
            segViews.push({
              flags: seg.flags,
              fileOffset: seg.fileOffset,
              vaddr: seg.vaddr,
              fileSize: seg.fileSize,
            });
          }
          acc.recordForeignDebugStepsCoverage(pcs, dbg.loadBias, decodedBuilt.elfType, segViews);
          if (pcs.length >= maxSteps) {
            truncated = true;
          }
          if (dbg.outcome === "returned" && dbg.exitCode === 0) {
            completedCases += 1;
            acc.commitCase("test");
          } else {
            allCasesPassed = false;
            acc.discardCase();
          }
        }
      } else {
        const sym = decodedBuilt.resolvedSymbol!;
        if (!isLeafCoverageBackendAvailable(sym.target)) {
          return backendErr(
            "cov-backend-unavailable",
            "leaf coverage collection is not available on this host for target " + sym.target,
          );
        }
        backendName = useArm64Emu ? "arm64-emu-foreign-unverified" : "guest-exec-foreign-unverified";
        const codeBytes = Uint8Array.from(sym.codeBytes);
        for (let k = 0; k < cases.length; k++) {
          const tc = cases[k]!;
          acc.beginCase();
          const emuSink: Arm64CoverageSink | undefined = useArm64Emu
            ? makeEntryGatedArm64LeafSink(acc, sym.fileOffset)
            : undefined;
          const res = runGuest({
            code: codeBytes,
            stdin: tc.stdin,
            limits,
            trace: false,
            maxSteps: 0,
            unverified: true,
            requireNamespaces,
            targetArch: sym.target,
            coverage: emuSink,
            collectCoverage: !useArm64Emu,
          });
          if (res.error !== "") {
            acc.discardCase();
            return backendErr(res.error, res.detail);
          }
          if (!useArm64Emu && res.run.coverage !== null && res.run.coverage !== undefined) {
            if (res.run.coverage.truncated) truncated = true;
            acc.recordForeignLeafEntryGatedCoverage(res.run.coverage, sym.fileOffset);
          }
          if (res.run.outcome === "returned") {
            completedCases += 1;
            acc.commitCase("test");
          } else {
            allCasesPassed = false;
            acc.discardCase();
          }
        }
      }

      const sliceOff = decodedBuilt.resolvedSymbol !== null ? decodedBuilt.resolvedSymbol.fileOffset : 0;
      const sliceLen = decodedBuilt.resolvedSymbol !== null ? decodedBuilt.resolvedSymbol.size : readUnv.bytes.length;
      const covraw = acc.finalize({
        provenance: "direct",
        sliceOffset: sliceOff,
        sliceLength: sliceLen,
        wasmFuncIndex: null,
        exclusionsDigest: null,
        manifest: {
          tests_digest: null,
          expected_cases: expectedCases,
          completed_cases: completedCases,
          expected_shards: 1,
          completed_shards: 1,
          all_cases_passed: allCasesPassed,
          complete: allCasesPassed && !truncated && completedCases === expectedCases,
          truncated,
          tool_version: TOOL_VERSION,
          backend: backendName,
          whole_run_complete: false,
        },
        evaluatorKey: null,
      });
      if (coverageDir !== null) {
        try {
          writeCovRawToDir(coverageDir, covraw, null);
        } catch (err) {
          const msg: string = err instanceof Error ? err.message : String(err);
          return refuse("cov-write-failed", "cannot write foreign coverage file: " + msg);
        }
      }
      unvCovFiles = [covraw];
    }

    const mergedRes = mergeCovRawFiles(unvCovFiles, {
      map: unvMap,
      evaluatorKey: null,
      requireSealed: false,
    });
    if (mergedRes.ok === false) return refuse(mergedRes.code, mergedRes.message);

    const summaryReport = summarizeCoverage(unvMap, mergedRes.merged, { scope: "authored" });
    summaryReport.whole_run_complete = false;
    summaryReport.whole_image_verified = false;
    summaryReport.unverified = true;
    summaryReport.skipped_symbols = decodedBuilt.skippedSymbols;
    summaryReport.verification_subject_digest = null;

    if (unvGateActive) {
      const verdict = evaluateCoverageGate(summaryReport, unvThresholds, false);
      summaryReport.gate = verdict;
      if (!verdict.passed) {
        summaryReport.ok = false;
        summaryReport.code = verdict.code;
      }
    }

    if (showView) {
      emit(renderHexView(unvMap, mergedRes.merged, { onlyUncovered }));
      return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
    }
    if (format === "cobertura" && outputPath !== null) {
      const effectiveListingDir = listingDir !== null ? listingDir : join(dirname(outputPath), "listings");
      let cob: CoberturaEmitResult;
      try {
        cob = emitCoberturaXml(unvMap, mergedRes.merged, {
          toolVersion: TOOL_VERSION,
          listingDir: effectiveListingDir,
          writeListings: true,
        });
        writeFileSafeNoFollow(outputPath, cob.xml, null);
      } catch (err) {
        return refuse("cov-write-failed", "cannot write Cobertura XML: " + (err as Error).message);
      }
      emit(JSON.stringify({ ok: summaryReport.ok, code: summaryReport.code, format: "cobertura", output: outputPath, listing_dir: effectiveListingDir, listing_files: cob.listingFiles.length, lines_valid: cob.linesValid, lines_covered: cob.linesCovered, branches_valid: cob.branchesValid, branches_covered: cob.branchesCovered, whole_run_complete: false, whole_image_verified: false, unverified: true, verification_subject_digest: null }, null, 2));
      return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
    }
    if (format === "lcov" && outputPath !== null) {
      const effectiveListingDir = listingDir !== null ? listingDir : join(dirname(outputPath), "listings");
      let lcov: LcovEmitResult;
      try {
        lcov = emitLcovTested(unvMap, mergedRes.merged, { listingDir: effectiveListingDir, writeListings: true });
        writeFileSafeNoFollow(outputPath, lcov.text, null);
      } catch (err) {
        return refuse("cov-write-failed", "cannot write LCOV export: " + (err as Error).message);
      }
      emit(JSON.stringify({ ok: summaryReport.ok, code: summaryReport.code, format: "lcov", output: outputPath, lines_found: lcov.linesFound, lines_hit: lcov.linesHit, branches_found: lcov.branchesFound, branches_hit: lcov.branchesHit, whole_run_complete: false, whole_image_verified: false, unverified: true, verification_subject_digest: null }, null, 2));
      return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
    }
    if (format === "summary") {
      emit(formatSummaryTable(summaryReport));
    } else {
      emit(JSON.stringify(summaryReport, null, 2));
    }
    return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
  }

  if (matchArg !== null || maxSymbols !== null || stepFromArg !== null) {
    return usageErr("--match, --max-symbols, and --step-from require --unverified");
  }
  if (elfMode === "dynamic-pie") {
    return usageErr("--elf-mode dynamic-pie requires --unverified (verified --run-elf supports strict or static-pie only)");
  }
  if (symbolName === null || symbolName.length === 0 || symbolName.length > 4096 || symbolName.indexOf("\0") >= 0) {
    return usageErr("foreign ELF coverage requires --symbol <name> (whole foreign binaries are never verified; pass --unverified for decoded-only coverage)");
  }
  if (runElfMode) {
    if (u64ArgCases.length > 0) {
      return usageErr("--u64-arg cannot be combined with --run-elf");
    }
    const syscallCheck = validateForeignRunElfSyscalls(allowSyscalls);
    if (syscallCheck.ok === false) {
      return refuse(syscallCheck.code, syscallCheck.message);
    }
    allowSyscalls = syscallCheck.normalized;
  }

  if (elfCalls !== null && !runElfMode && counterInputs.length === 0) {
    return usageErr(
      "--elf-calls requires --run-elf (or offline --merge counter files) because isolated leaf execution does not load external callees",
    );
  }

  const readRes = readForeignElfFileBounded(elfPath, MAX_FOREIGN_ELF_BYTES);
  if (readRes.ok === false) {
    if (readRes.kind === "too-large") {
      return refuse(
        "elf-too-large",
        elfPath + " is " + String(readRes.size) + " bytes, past the " + String(MAX_FOREIGN_ELF_BYTES) + "-byte limit",
      );
    }
    return usageErr(readRes.detail);
  }

  const built = buildForeignSymbolCoverageMap(readRes.bytes, {
    symbol: symbolName,
    symbolVa,
    label: elfPath + "#" + symbolName,
    target: targetArg,
    profile: profileArg,
    abi: abiArg,
    signature: signatureArg,
    callerStackBytes,
    maxLeafBytes,
    elfCalls,
  });
  if (built.ok === false) {
    if (built.isUsage === true) return usageErr(built.message);
    return refuse(built.code, built.message);
  }

  const map = built.map;
  const sym = built.resolvedSymbol;
  const key = readEvaluatorKey();
  const thresholds: GateThresholds = {
    minBytesBp,
    minInsnsBp,
    minBranchesBp,
    minRoutinesBp,
    minLinesBp,
    maxExcludedBp: 0,
  };
  const gateActive = hasAnyMinThreshold(thresholds);

  let covFiles: CovRawFile[] = [];
  if (counterInputs.length > 0) {
    const expanded = expandCounterPaths(counterInputs);
    if (expanded.ok === false) return refuse(expanded.code, expanded.message);
    if (expanded.files.length === 0) return refuse("cov-merge-empty", "no counter files found");
    for (let k = 0; k < expanded.files.length; k++) {
      const fpath = expanded.files[k] as string;
      const ftext = readBoundedRegularFile(fpath);
      if (ftext.ok === false) return refuse(ftext.code, ftext.message);
      const parsed = parseCovRawJson(ftext.text, map);
      if (parsed.ok === false) return refuse(parsed.code, fpath + ": " + parsed.message);
      covFiles.push(parsed.file);
    }
  } else {
    const acc = new CoverageAccumulator(map);
    const limits: GuestLimits = {
      timeoutMs: DEFAULT_LIMITS.timeoutMs,
      cpuMs: DEFAULT_LIMITS.cpuMs,
      rssBytes: rssBytes !== null ? rssBytes : DEFAULT_LIMITS.rssBytes,
      stdoutCap: DEFAULT_LIMITS.stdoutCap,
      stderrCap: DEFAULT_LIMITS.stderrCap,
    };
    const maxInputBytes = runElfMode ? MAX_FOREIGN_COV_RUN_ELF_STDIN : built.profile.maxInputBytes;
    const cases: ForeignCoverageCase[] = [];
    if (casesPath !== null) {
      const rawCases = readBoundedRegularFile(casesPath);
      if (rawCases.ok === false) return refuse(rawCases.code, rawCases.message);
      const parsedCases = parseForeignCasesJson(rawCases.text, maxInputBytes);
      if (parsedCases.ok === false) return usageErr(parsedCases.message);
      for (let k = 0; k < parsedCases.cases.length; k++) {
        const c = parsedCases.cases[k]!;
        if (runElfMode && c.u64Arg !== undefined) {
          return usageErr(c.name + ": u64_arg cannot be used with --run-elf");
        }
        cases.push(c);
      }
    }
    for (let k = 0; k < stdinHexCases.length; k++) {
      const buf = stdinHexCases[k]!;
      if (buf.length > maxInputBytes) {
        return usageErr(`--stdin-hex (${String(buf.length)} bytes) exceeds ${String(maxInputBytes)}-byte limit`);
      }
      cases.push({ name: "stdin_" + String(k), stdin: buf });
    }
    for (let k = 0; k < u64ArgCases.length; k++) {
      cases.push({ name: "u64_" + String(k), stdin: new Uint8Array(0), u64Arg: u64ArgCases[k]! });
    }
    if (cases.length > MAX_FOREIGN_COV_CASES) {
      return usageErr(`total case count (${String(cases.length)}) exceeds ${String(MAX_FOREIGN_COV_CASES)}-case limit`);
    }
    let totalStdinBytes = 0;
    for (let k = 0; k < cases.length; k++) {
      totalStdinBytes += cases[k]!.stdin.length;
      if (totalStdinBytes > MAX_FOREIGN_COV_TOTAL_STDIN_BYTES) {
        return usageErr(`aggregate stdin across cases exceeds ${String(MAX_FOREIGN_COV_TOTAL_STDIN_BYTES)}-byte limit`);
      }
    }
    if (cases.length === 0) {
      cases.push({
        name: "default_0",
        stdin: new Uint8Array(0),
        u64Arg: !runElfMode && built.signatureId === "u64-to-u64" ? { lo: 0, hi: 0, hex: "0x0" } : undefined,
      });
    }

    const expectedCases = cases.length;
    let completedCases = 0;
    let allCasesPassed = true;
    let truncated = false;
    const useArm64Emu = isArm64EmuBackend(sym.target);
    let backendName = "";

    if (runElfMode) {
      // Refuse executable PT_LOAD segments with p_memsz > p_filesz (zero-fill executable tail) or
      // overlapping executable file ranges so unrelated VAs can never alias the verified symbol's file offset.
      const execLoads: LoadSegment[] = [];
      for (let s = 0; s < built.loadSegments.length; s++) {
        const seg = built.loadSegments[s]!;
        if ((seg.flags & 1) === 0) continue; // PF_X = 1
        if (seg.memSize > seg.fileSize) {
          return refuse(
            "cov-exec-bss-disallowed",
            "executable PT_LOAD segment has p_memsz > p_filesz (zero-fill executable tail), which is refused during --run-elf coverage",
          );
        }
        execLoads.push(seg);
      }
      for (let a = 0; a < execLoads.length; a++) {
        const sa = execLoads[a]!;
        const aEnd = sa.fileOffset + sa.fileSize;
        for (let b = a + 1; b < execLoads.length; b++) {
          const sb = execLoads[b]!;
          const bEnd = sb.fileOffset + sb.fileSize;
          if (sa.fileOffset < bEnd && sb.fileOffset < aEnd) {
            return refuse(
              "cov-exec-bss-disallowed",
              "overlapping executable PT_LOAD file ranges are refused during --run-elf coverage",
            );
          }
        }
      }
      backendName = useArm64Emu ? "arm64-emu-foreign-elf" : "guest-exec-foreign-elf";
      for (let k = 0; k < cases.length; k++) {
        const tc = cases[k]!;
        let codeTampered = false;
        const emuElfSink: Arm64CoverageSink | undefined = useArm64Emu
          ? makeEntryGatedArm64ElfSink(acc, sym.fileOffset, sym.fileOffset + sym.size, () => {
              codeTampered = true;
            })
          : undefined;
        const res = runElf({
          elf: readRes.bytes,
          elfMode,
          maxVirtualBytes,
          allowAdvisoryRss,
          argv: argvList,
          stdin: tc.stdin,
          fixtureDir: null,
          allowSyscalls,
          limits,
          maxCode: 64 * 1024 * 1024,
          maxInput: MAX_FOREIGN_COV_RUN_ELF_STDIN,
          stackBytes: 1024 * 1024,
          requireNamespaces,
          coverage: emuElfSink,
          collectCoverage: !useArm64Emu,
        });
        if (codeTampered || res.error === "cov-code-modified") {
          acc.discardCase();
          return refuse(
            "cov-code-modified",
            res.detail.length > 0
              ? res.detail
              : "refusing coverage after runtime modification or remapping of executable pages",
          );
        }
        if (res.error !== "") {
          return backendErr(res.error, res.detail);
        }
        if (!useArm64Emu && res.run.coverage !== null && res.run.coverage !== undefined) {
          if (res.run.coverage.truncated) truncated = true;
          acc.recordForeignElfEntryGatedCoverage(res.run.coverage);
        }
        if (res.run.outcome === "exited" && res.run.exit === 0) {
          completedCases += 1;
          acc.commitCase("test");
        } else {
          allCasesPassed = false;
          acc.discardCase();
        }
      }
    } else {
      if (!isLeafCoverageBackendAvailable(sym.target)) {
        return backendErr(
          "cov-backend-unavailable",
          "leaf coverage collection is not available on this host for target " + sym.target,
        );
      }
      backendName = useArm64Emu ? "arm64-emu-foreign" : "guest-exec-foreign";

      const codeBytes = Uint8Array.from(sym.codeBytes);
      for (let k = 0; k < cases.length; k++) {
        const tc = cases[k]!;
        const emuSink: Arm64CoverageSink | undefined = useArm64Emu
          ? makeEntryGatedArm64LeafSink(acc, sym.fileOffset)
          : undefined;

        const res = runGuest({
          code: codeBytes,
          stdin: tc.stdin,
          limits,
          trace: false,
          maxSteps: 0,
          unverified: false,
          requireNamespaces,
          profileId: built.profile.id,
          targetArch: sym.target,
          coverage: emuSink,
          collectCoverage: !useArm64Emu,
          foreign: {
            resolvedSymbol: sym,
            subject: built.subject,
            provenance: built.provenance,
            abiId: built.abiId,
            signatureId: built.signatureId,
            callerStackBytes: built.callerStackBytes,
            abiCtx: built.abiCtx,
            maxLeafBytes: maxLeafBytes ?? undefined,
            u64Arg: tc.u64Arg,
          },
        });
        if (res.error !== "") {
          if (res.error === "unverified" || res.error === "subject-digest-mismatch") {
            return refuse(res.error, res.detail);
          }
          return backendErr(res.error, res.detail);
        }
        if (!useArm64Emu && res.run.coverage !== null && res.run.coverage !== undefined) {
          if (res.run.coverage.truncated) truncated = true;
          acc.recordForeignLeafEntryGatedCoverage(res.run.coverage, sym.fileOffset);
        }
        if (res.run.outcome === "returned") {
          completedCases += 1;
          acc.commitCase("test");
        } else {
          allCasesPassed = false;
          acc.discardCase();
        }
      }
    }

    // Belt-and-suspenders seal guard: refuse to seal if --run-elf allowlist permits remap/discard syscalls.
    if (runElfMode) {
      const sealCheck = validateForeignRunElfSyscalls(allowSyscalls);
      if (sealCheck.ok === false) {
        return refuse(sealCheck.code, sealCheck.message);
      }
    }

    const covraw = acc.finalize({
      provenance: "direct",
      sliceOffset: sym.fileOffset,
      sliceLength: sym.size,
      wasmFuncIndex: null,
      exclusionsDigest: null,
      manifest: {
        tests_digest: null,
        expected_cases: expectedCases,
        completed_cases: completedCases,
        expected_shards: 1,
        completed_shards: 1,
        all_cases_passed: allCasesPassed,
        complete: allCasesPassed && !truncated && completedCases === expectedCases,
        truncated,
        tool_version: TOOL_VERSION,
        backend: backendName,
        whole_run_complete: false,
      },
      evaluatorKey: allCasesPassed && !truncated ? key : null,
    });

    if (coverageDir !== null) {
      try {
        writeCovRawToDir(coverageDir, covraw, null);
      } catch (err) {
        const msg: string = err instanceof Error ? err.message : String(err);
        return refuse("cov-write-failed", "cannot write foreign coverage file: " + msg);
      }
    }
    covFiles = [covraw];
  }

  const mergedRes = mergeCovRawFiles(covFiles, {
    map,
    evaluatorKey: key,
    requireSealed: requireSealed || gateActive,
  });
  if (mergedRes.ok === false) return refuse(mergedRes.code, mergedRes.message);

  const summaryReport = summarizeCoverage(map, mergedRes.merged, { scope: "authored" });
  summaryReport.whole_run_complete = false;
  summaryReport.whole_image_verified = false;
  summaryReport.verification_subject_digest = built.subject.verification_subject_digest;
  summaryReport.elf_symbol = built.provenance;

  if (gateActive) {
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
    emit(JSON.stringify({ ok: summaryReport.ok, code: summaryReport.code, format: "cobertura", output: outputPath, listing_dir: effectiveListingDir, listing_files: cob.listingFiles.length, lines_valid: cob.linesValid, lines_covered: cob.linesCovered, branches_valid: cob.branchesValid, branches_covered: cob.branchesCovered, whole_run_complete: false, whole_image_verified: false, verification_subject_digest: built.subject.verification_subject_digest }, null, 2));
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
    emit(JSON.stringify({ ok: summaryReport.ok, code: summaryReport.code, format: "lcov", output: outputPath, lines_found: lcov.linesFound, lines_hit: lcov.linesHit, branches_found: lcov.branchesFound, branches_hit: lcov.branchesHit, whole_run_complete: false, whole_image_verified: false, verification_subject_digest: built.subject.verification_subject_digest }, null, 2));
    return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (format === "summary") {
    emit(formatSummaryTable(summaryReport));
  } else {
    emit(JSON.stringify(summaryReport, null, 2));
  }
  return summaryReport.ok ? EXIT_OK : EXIT_REJECTED;
}

/** Dispatches `zero coverage <subcommand>` or one-step `zero coverage --project <dir>` / `--wasm <path>` / `--elf <path> --symbol <name>`. */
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
      "usage: zero coverage (report|show|export|merge) --project <dir> --counters <file-or-dir>... | zero coverage --project <dir> | zero coverage --wasm <path> --cases <json> | zero coverage --elf <path> --symbol <name>",
    );
  }
  if (sub === "merge") {
    return runMergeSubcommand(args.slice(1));
  }
  if (sub === "report") {
    const rest = args.slice(1);
    if (hasElfFlag(rest)) {
      return runForeignElfCoverageCommand(rest, true);
    }
    return runReportOrOneStep(rest, true);
  }
  if (sub === "show") {
    return runShowSubcommand(args.slice(1));
  }
  if (sub === "export") {
    return runExportSubcommand(args.slice(1));
  }
  if (sub === "collect") {
    if (hasElfFlag(args.slice(1))) {
      return runForeignElfCoverageCommand(args.slice(1), false);
    }
    return runWasmCoverageCommand(args.slice(1));
  }
  if (sub.startsWith("--")) {
    if (hasElfFlag(args)) {
      return runForeignElfCoverageCommand(args, false);
    }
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
