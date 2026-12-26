/**
 * `zero fuzz --project <dir>`: default project fuzzing with derived `seccomp-bpf`
 * allowlists and exception-site execution coverage tracking.
 *
 * Reads `tests/fuzz.json` (when present) for seed, iterations, argv, max_input, and
 * syscall settings, derives the minimal Linux syscall set from verified ELF executable
 * spans (`catalog/sys/*` + pinned envelope), runs `runFuzz` (native ELF) or `runWasmFuzz`
 * (`wasm32`), and measures how many reviewed exceptions in `exceptions.json` were hit
 * using `guest-exec` hardware breakpoints (`MAX_DEBUG_SLOTS = 4` per batch).
 */
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { join, resolve } from "node:path";

import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import { readProjectExceptions } from "../audit/audit.ts";
import { parseExceptionsJson } from "../audit/exceptions.ts";
import {
  MAX_JSON_CHARS,
  asArr,
  asBool,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonValue,
} from "../catalog/json.ts";
import { catalogRangesFor } from "../catalog/place.ts";
import {
  clampLimits,
  DEFAULT_LIMITS,
  ELF_CEILING_MAX_INPUT,
  ELF_DEFAULT_MAX_CODE,
  ELF_DEFAULT_STACK,
  isArm64EmuBackend,
  isElfCoverageBackendAvailable,
  MAX_DEBUG_SLOTS,
  runElf,
  type GuestLimits,
} from "../host/guest-exec.ts";
import type { GuestCoverage } from "../host/protocol.ts";
import { CoverageAccumulator, writeCovRawToDir } from "../coverage/collect.ts";
import { loadAndValidateExclusions } from "../coverage/exclusions.ts";
import { buildProjectCoverageMap } from "../coverage/map.ts";
import { makeWasmDebugHooks } from "../coverage/wasm-collect.ts";
import { defaultEvaluatorCoverageDir, isWithinRoot } from "../coverage/safe-io.ts";
import { openEvaluatorKey } from "../receipt/key.ts";
import { findRange, loadProject, testsDigest } from "../project/project.ts";
import {
  hasElfMagic,
  verifyElf,
  type AuthoredRange,
} from "../verify/elf.ts";
import {
  deriveAllowedSyscalls,
  deriveProvedSyscallSummary,
  type ProvedSyscallSummary,
  type SyscallMemoryProofKind,
} from "../verify/syscalls.ts";
import {
  isPermanentlyForbiddenSyscall,
  resolveExecutionPolicy,
  type OperatorGrantId,
  type RunnerBackendKind,
} from "../verify/syscall-catalog.ts";
import { DEFAULT_LIMITS as WASM_DEFAULT_LIMITS } from "../wasm/interp/index.ts";
import { isWasmTarget } from "../wasm/targets.ts";
import { runWasmFuzz, type WasmFuzzReport } from "../wasm/fuzz.ts";
import { caseInput, createRng } from "./inputs.ts";
import { runFuzz, type FuzzReport } from "./runner.ts";

export const FUZZ_CONFIG_SCHEMA = "zerolang-fuzz-v1";
const MAX_FUZZ_ITERATIONS = 100000;
const MAX_FUZZ_ARGV = 64;
const MAX_FUZZ_ARG_BYTES = 4096;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const BASE_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;
const REGULAR_READ_FLAGS: number = BASE_READ_FLAGS | O_NOFOLLOW_FLAG;

export type ProjectFuzzConfig = {
  seed: number;
  iterations: number;
  maxInput: number;
  argv: string[];
  allowSyscalls: string | null;
  fuzzArgv: boolean;
  fuzzFile: string | null;
  exportName: string | null;
};

export type ExceptionHitEntry = {
  id: string;
  range_id: string;
  offset: number;
  image_offset: number;
  hits: number;
};

export type ExceptionCoverage = {
  total: number;
  executed: number;
  hits: ExceptionHitEntry[];
};

export type ProjectFuzzReport = {
  ok: boolean;
  code: string;
  message?: string;
  project: string;
  target: string;
  mode: "elf" | "wasm-interp";
  derived_syscalls: string[];
  proved_syscalls?: string[];
  required_grants?: OperatorGrantId[];
  memory_proof?: Record<string, SyscallMemoryProofKind>;
  allow_syscalls: string | null;
  exception_coverage: ExceptionCoverage;
  fuzz: FuzzReport | WasmFuzzReport;
  coverage_file?: string;
  coverage_run_id?: string;
};

export type ProjectFuzzResult =
  | { kind: "report"; report: ProjectFuzzReport }
  | { kind: "refusal"; code: string; detail: string; status: number };

export type ProjectFuzzOptions = {
  projectDir: string;
  iterations?: number | null;
  seed?: number | null;
  maxInput?: number | null;
  allowSyscalls?: string | null;
  requireNamespaces?: boolean;
  timeoutMs?: number | null;
  cpuMs?: number | null;
  rssBytes?: number | null;
  exportName?: string | null;
  coverage?: boolean;
  coverageDir?: string | null;
  maxBssBytes?: number;
};

function defaultConfig(): ProjectFuzzConfig {
  return {
    seed: 1,
    iterations: 200,
    maxInput: 4096,
    argv: [],
    allowSyscalls: null,
    fuzzArgv: false,
    fuzzFile: null,
    exportName: null,
  };
}

export function readFuzzConfig(
  projectDir: string,
  noFollowFlag: number = O_NOFOLLOW_FLAG,
): { ok: true; config: ProjectFuzzConfig } | { ok: false; code: string; detail: string } {
  const path = join(projectDir, "tests", "fuzz.json");
  if (!existsSync(path)) {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, code: "fuzz-config-invalid", detail: "tests/fuzz.json must be a regular file, not a symlink" };
      }
    } catch {
      // absent
    }
    return { ok: true, config: defaultConfig() };
  }
  if (noFollowFlag === 0) {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, code: "fuzz-config-invalid", detail: "tests/fuzz.json must be a regular file, not a symlink" };
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      return { ok: false, code: "fuzz-config-invalid", detail: "cannot open tests/fuzz.json: " + detail };
    }
  }
  let text: string;
  let fd = -1;
  const openFlags: number =
    noFollowFlag === O_NOFOLLOW_FLAG ? REGULAR_READ_FLAGS : BASE_READ_FLAGS | noFollowFlag;
  try {
    fd = openSync(path, openFlags);
  } catch (error) {
    return { ok: false, code: "fuzz-config-invalid", detail: "cannot open tests/fuzz.json: " + (error as Error).message };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "fuzz-config-invalid", detail: "tests/fuzz.json must be a regular file" };
    }
    if (st.size > MAX_JSON_CHARS) {
      return { ok: false, code: "fuzz-config-invalid", detail: "tests/fuzz.json exceeds " + String(MAX_JSON_CHARS) + "-byte limit" };
    }
    const buf = Buffer.allocUnsafe(MAX_JSON_CHARS + 1);
    let total = 0;
    while (total <= MAX_JSON_CHARS) {
      const n = readSync(fd, buf, total, MAX_JSON_CHARS + 1 - total, null);
      if (n <= 0) break;
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return { ok: false, code: "fuzz-config-invalid", detail: "tests/fuzz.json exceeds " + String(MAX_JSON_CHARS) + "-byte limit" };
    }
    text = buf.subarray(0, total).toString("utf8");
  } catch (error) {
    return { ok: false, code: "fuzz-config-invalid", detail: "cannot read tests/fuzz.json: " + (error as Error).message };
  } finally {
    closeSync(fd);
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "fuzz-config-invalid", detail: "tests/fuzz.json is not valid JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "fuzz-config-invalid", detail: "tests/fuzz.json must be a JSON object" };
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== null && schema !== FUZZ_CONFIG_SCHEMA) {
    return { ok: false, code: "fuzz-config-invalid", detail: 'unknown tests/fuzz.json schema "' + schema + '"' };
  }
  const cfg = defaultConfig();
  const seed = objGet(root, "seed");
  if (seed !== null) {
    const v = asSafeInt(seed);
    if (v === null || v < 0) return { ok: false, code: "fuzz-config-invalid", detail: "seed must be a non-negative integer" };
    cfg.seed = v;
  }
  const iterations = objGet(root, "iterations");
  if (iterations !== null) {
    const v = asSafeInt(iterations);
    if (v === null || v < 1 || v > MAX_FUZZ_ITERATIONS) {
      return { ok: false, code: "fuzz-config-invalid", detail: "iterations must be an integer between 1 and " + String(MAX_FUZZ_ITERATIONS) };
    }
    cfg.iterations = v;
  }
  const maxInput = objGet(root, "max_input");
  if (maxInput !== null) {
    const v = asSafeInt(maxInput);
    if (v === null || v < 0 || v > ELF_CEILING_MAX_INPUT) {
      return { ok: false, code: "fuzz-config-invalid", detail: "max_input out of bounds" };
    }
    cfg.maxInput = v;
  }
  const rawArgv = objGet(root, "argv");
  if (rawArgv !== null) {
    const arr = asArr(rawArgv);
    if (arr === null || arr.length > MAX_FUZZ_ARGV) {
      return { ok: false, code: "fuzz-config-invalid", detail: "argv must be an array of at most " + String(MAX_FUZZ_ARGV) + " strings" };
    }
    const out: string[] = [];
    for (let i = 0; i < arr.length; i++) {
      const s = asString(arr[i] as JsonValue);
      if (s === null || s.length > MAX_FUZZ_ARG_BYTES) {
        return { ok: false, code: "fuzz-config-invalid", detail: "argv entries must be strings up to " + String(MAX_FUZZ_ARG_BYTES) + " bytes" };
      }
      out.push(s);
    }
    cfg.argv = out;
  }
  const rawSys = objGet(root, "allow_syscalls");
  if (rawSys !== null) {
    const s = asString(rawSys);
    if (s === null || s.length === 0) return { ok: false, code: "fuzz-config-invalid", detail: "allow_syscalls must be a non-empty string" };
    cfg.allowSyscalls = s;
  }
  const rawFuzzArgv = objGet(root, "fuzz_argv");
  if (rawFuzzArgv !== null) {
    const b = asBool(rawFuzzArgv);
    if (b === null) return { ok: false, code: "fuzz-config-invalid", detail: "fuzz_argv must be a boolean" };
    cfg.fuzzArgv = b;
  }
  const rawFuzzFile = objGet(root, "fuzz_file");
  if (rawFuzzFile !== null) {
    const s = asString(rawFuzzFile);
    if (s === null || s.length === 0 || s.length > 64 || s.indexOf("/") >= 0 || s.indexOf("\\") >= 0 || s === "." || s === "..") {
      return { ok: false, code: "fuzz-config-invalid", detail: "fuzz_file must be a plain filename" };
    }
    cfg.fuzzFile = s;
  }
  const rawExport = objGet(root, "export_name");
  if (rawExport !== null) {
    const s = asString(rawExport);
    if (s === null || s.length === 0) {
      return { ok: false, code: "fuzz-config-invalid", detail: "export_name must be a non-empty string" };
    }
    cfg.exportName = s;
  }
  return { ok: true, config: cfg };
}

function measureElfExceptionHits(
  elfBytes: Uint8Array,
  targets: readonly ExceptionHitEntry[],
  argv: readonly string[],
  allowSyscalls: string,
  limits: GuestLimits,
  seed: number,
  maxInput: number,
  requireNamespaces: boolean,
): ExceptionCoverage {
  const hitsOut: ExceptionHitEntry[] = [];
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i]!;
    hitsOut.push({ id: t.id, range_id: t.range_id, offset: t.offset, image_offset: t.image_offset, hits: 0 });
  }
  if (hitsOut.length === 0) {
    return { total: 0, executed: 0, hits: hitsOut };
  }

  // Probe up to 8 deterministic inputs per 4-slot hardware breakpoint batch.
  const rng = createRng(seed);
  const probeInputs: Uint8Array[] = [];
  const probeCount = 8;
  for (let i = 0; i < probeCount; i++) {
    probeInputs.push(Uint8Array.from(caseInput(i, [], rng, maxInput)));
  }

  for (let start = 0; start < hitsOut.length; start += MAX_DEBUG_SLOTS) {
    const batchEnd = start + MAX_DEBUG_SLOTS < hitsOut.length ? start + MAX_DEBUG_SLOTS : hitsOut.length;
    const breakOffsets: number[] = [];
    for (let j = start; j < batchEnd; j++) {
      breakOffsets.push(hitsOut[j]!.image_offset);
    }
    for (let p = 0; p < probeInputs.length; p++) {
      const reply = runElf({
        elf: elfBytes,
        argv,
        stdin: probeInputs[p]!,
        fixtureDir: null,
        allowSyscalls,
        limits,
        maxCode: ELF_DEFAULT_MAX_CODE,
        maxInput,
        stackBytes: ELF_DEFAULT_STACK,
        requireNamespaces,
        breakOffsets,
      });
      if (reply.error !== "") continue;
      for (let h = 0; h < reply.run.hwHits.length; h++) {
        const hit = reply.run.hwHits[h]!;
        if (hit.offset === null) continue;
        for (let j = start; j < batchEnd; j++) {
          if (hitsOut[j]!.image_offset === hit.offset) {
            hitsOut[j]!.hits += 1;
          }
        }
      }
    }
  }

  let executed = 0;
  for (let i = 0; i < hitsOut.length; i++) {
    if (hitsOut[i]!.hits > 0) executed += 1;
  }
  return { total: hitsOut.length, executed, hits: hitsOut };
}

export function runProjectFuzz(options: ProjectFuzzOptions): ProjectFuzzResult {
  const loaded = loadProject(options.projectDir);
  if (loaded.ok === false) {
    return { kind: "refusal", code: loaded.code, detail: loaded.message, status: 1 };
  }
  const project = loaded.project;

  const cfgRes = readFuzzConfig(project.dir);
  if (cfgRes.ok === false) {
    return { kind: "refusal", code: cfgRes.code, detail: cfgRes.detail, status: 1 };
  }
  const cfg = cfgRes.config;
  const seed = options.seed ?? cfg.seed;
  const iterations = options.iterations ?? cfg.iterations;
  const maxInput = options.maxInput ?? cfg.maxInput;
  const requireNamespaces = options.requireNamespaces ?? true;

  // Read project exceptions (if present) for coverage tracking.
  const exceptionTargets: ExceptionHitEntry[] = [];
  const exFile = readProjectExceptions(project.dir);
  if (exFile.kind === "present") {
    const parsedEx = parseExceptionsJson(exFile.text);
    if (parsedEx.ok) {
      for (let i = 0; i < parsedEx.ledger.exceptions.length; i++) {
        const ex = parsedEx.ledger.exceptions[i]!;
        const range = findRange(project, ex.range_id);
        if (range !== null) {
          exceptionTargets.push({
            id: ex.id,
            range_id: ex.range_id,
            offset: ex.offset,
            image_offset: range.file_offset + ex.offset,
            hits: 0,
          });
        }
      }
    }
  }

  const wantCoverage = options.coverage === true;
  if (wantCoverage && !isWasmTarget(project.file.target) && !isElfCoverageBackendAvailable(project.file.target)) {
    return {
      kind: "refusal",
      code: "cov-backend-unavailable",
      detail:
        "coverage collection during zero fuzz --project is not available on this host for target " +
        project.file.target,
      status: 2,
    };
  }

  if (isWasmTarget(project.file.target)) {
    const wasmBytes = Uint8Array.from(project.app);
    const reqTimeout: number | null =
      options.timeoutMs !== undefined && options.timeoutMs !== null ? options.timeoutMs : null;
    const reqCpu: number | null =
      options.cpuMs !== undefined && options.cpuMs !== null ? options.cpuMs : null;
    let rawTimeoutMs: number = WASM_DEFAULT_LIMITS.timeoutMs;
    if (reqTimeout !== null && reqCpu !== null) {
      rawTimeoutMs = reqTimeout < reqCpu ? reqTimeout : reqCpu;
    } else if (reqTimeout !== null) {
      rawTimeoutMs = reqTimeout;
    } else if (reqCpu !== null) {
      rawTimeoutMs = reqCpu;
    }
    const wasmTimeoutMs: number =
      rawTimeoutMs < 1
        ? 1
        : rawTimeoutMs > WASM_DEFAULT_LIMITS.timeoutMs
          ? WASM_DEFAULT_LIMITS.timeoutMs
          : rawTimeoutMs;
    const rawMemBytes: number =
      options.rssBytes !== undefined && options.rssBytes !== null
        ? options.rssBytes
        : WASM_DEFAULT_LIMITS.maxMemoryBytes;
    const wasmMaxMemoryBytes: number =
      rawMemBytes < 1
        ? 1
        : rawMemBytes > WASM_DEFAULT_LIMITS.maxMemoryBytes
          ? WASM_DEFAULT_LIMITS.maxMemoryBytes
          : rawMemBytes;

    let wasmCovAcc: CoverageAccumulator | null = null;
    let wasmCovMap = null;
    let wasmCovExclDigest: string | null = null;
    let wasmCovTruncated = false;
    if (wantCoverage) {
      const mapRes = buildProjectCoverageMap(project);
      if (mapRes.ok === false) {
        return { kind: "refusal", code: mapRes.code, detail: mapRes.message, status: 1 };
      }
      wasmCovMap = mapRes.map;
      const projectExclPath = join(project.dir, "coverage-exclusions.json");
      if (existsSync(projectExclPath)) {
        const exclRes = loadAndValidateExclusions(projectExclPath, mapRes.map);
        if (exclRes.ok === false) {
          return { kind: "refusal", code: exclRes.code, detail: exclRes.message, status: 1 };
        }
        wasmCovExclDigest = exclRes.exclusions.digest;
      }
      wasmCovAcc = new CoverageAccumulator(mapRes.map);
    }

    const res = runWasmFuzz({
      wasmBytes,
      filePath: join(project.dir, "app"),
      exportName: options.exportName ?? cfg.exportName,
      seed,
      iterations,
      maxInput,
      timeoutMs: wasmTimeoutMs,
      maxMemoryBytes: wasmMaxMemoryBytes,
      coverageHooksFactory:
        wasmCovAcc !== null && wasmCovMap !== null
          ? () => {
              wasmCovAcc.beginCase();
              return makeWasmDebugHooks(wasmCovAcc, wasmCovMap);
            }
          : null,
      onCaseComplete:
        wasmCovAcc !== null
          ? (outcome: string) => {
              if (outcome === "returned") {
                wasmCovAcc.commitCase("fuzz");
              } else {
                wasmCovAcc.discardCase();
                if (outcome === "out-of-fuel" || outcome === "timeout") {
                  wasmCovTruncated = true;
                }
              }
            }
          : null,
    });
    if (res.kind === "refusal") {
      return { kind: "refusal", code: res.code, detail: res.detail, status: res.status };
    }
    let coverageFile: string | undefined = undefined;
    let coverageRunId: string | undefined = undefined;
    if (wasmCovAcc !== null) {
      const keyRes = openEvaluatorKey();
      if (keyRes.ok === false) {
        return { kind: "refusal", code: keyRes.code, detail: keyRes.message, status: 1 };
      }
      const covRaw = wasmCovAcc.finalize({
        provenance: "direct",
        sliceOffset: 0,
        sliceLength: wasmBytes.length,
        wasmFuncIndex: null,
        exclusionsDigest: wasmCovExclDigest,
        manifest: {
          tests_digest: testsDigest(project),
          expected_cases: iterations,
          completed_cases: wasmCovAcc.committedCases,
          expected_shards: 1,
          completed_shards: 1,
          all_cases_passed: res.report.ok && !wasmCovTruncated,
          complete: res.report.ok && !wasmCovTruncated && wasmCovAcc.committedCases === iterations,
          truncated: wasmCovTruncated,
          tool_version: "0.15.0",
          backend: "wasm-interp-fuzz",
        },
        evaluatorKey: keyRes.key,
      });
      const outDir =
        options.coverageDir !== undefined && options.coverageDir !== null
          ? options.coverageDir
          : defaultEvaluatorCoverageDir(project.dir);
      const rootBound: string | null =
        options.coverageDir !== undefined &&
        options.coverageDir !== null &&
        isWithinRoot(resolve(outDir), resolve(project.dir))
          ? project.dir
          : null;
      try {
        coverageFile = writeCovRawToDir(outDir, covRaw, rootBound);
      } catch (err) {
        const msg: string = err instanceof Error ? err.message : String(err);
        return { kind: "refusal", code: "cov-write-failed", detail: "cannot write coverage file in " + outDir + ": " + msg, status: 1 };
      }
      coverageRunId = covRaw.run_id;
    }
    return {
      kind: "report",
      report:
        coverageFile !== undefined
          ? {
              ok: res.report.ok,
              code: res.report.code,
              project: project.dir,
              target: project.file.target,
              mode: "wasm-interp",
              derived_syscalls: [],
              allow_syscalls: null,
              exception_coverage: { total: exceptionTargets.length, executed: 0, hits: exceptionTargets },
              fuzz: res.report,
              coverage_file: coverageFile,
              coverage_run_id: coverageRunId,
            }
          : {
              ok: res.report.ok,
              code: res.report.code,
              project: project.dir,
              target: project.file.target,
              mode: "wasm-interp",
              derived_syscalls: [],
              allow_syscalls: null,
              exception_coverage: { total: exceptionTargets.length, executed: 0, hits: exceptionTargets },
              fuzz: res.report,
            },
    };
  }

  if (!hasElfMagic(project.app)) {
    return {
      kind: "refusal",
      code: "elf-magic",
      detail: "project app is not an ELF64 executable; zero fuzz --project requires an ELF64 or wasm32 project",
      status: 1,
    };
  }

  // Derive the minimal Linux syscall allowlist from verified ELF spans.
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
      kind: "refusal",
      code: catList.code,
      detail: catList.message,
      status: 1,
    };
  }
  const arch = archById(project.file.target) ?? DEFAULT_ARCH;
  const elfCheck = verifyElf(project.app, {
    ranges: authored,
    catalog: catList.list,
    layout: "envelope",
    arch,
    maxBssBytes: options.maxBssBytes,
    allowedSyscalls: project.file.allowed_syscalls,
  });
  const derivedSyscalls = elfCheck.ok ? deriveAllowedSyscalls(elfCheck.syscalls) : [];
  const provedSummary: ProvedSyscallSummary | null = elfCheck.ok
    ? deriveProvedSyscallSummary(elfCheck.syscalls)
    : null;
  const catalogArch: "linux-x86_64" | "linux-aarch64" =
    project.file.target === "linux-aarch64" ? "linux-aarch64" : "linux-x86_64";
  const catalogRunner: RunnerBackendKind = isArm64EmuBackend(project.file.target)
    ? "arm64-emu"
    : "guest-exec";
  let chosenSyscalls: string;
  if (options.allowSyscalls !== undefined && options.allowSyscalls !== null) {
    // Explicit CLI `--allow-syscalls` supplied by the trusted caller; permanently forbidden
    // syscalls are still refused fail-closed regardless of caller flags.
    const cliParts = options.allowSyscalls.split(",");
    for (let i = 0; i < cliParts.length; i++) {
      const name = (cliParts[i] as string).trim();
      if (name.length > 0 && isPermanentlyForbiddenSyscall(name)) {
        return {
          kind: "refusal",
          code: "syscall-permanently-forbidden",
          detail: 'syscall "' + name + '" is permanently forbidden',
          status: 1,
        };
      }
    }
    chosenSyscalls = options.allowSyscalls;
  } else {
    // Without an explicit caller override, fail closed on unverified ELF images rather than
    // silently falling back to a broader seccomp allowlist.
    if (
      elfCheck.ok === false ||
      provedSummary === null ||
      provedSummary.proved_syscalls.length === 0
    ) {
      return {
        kind: "refusal",
        code: elfCheck.ok ? "elf-syscall" : elfCheck.code,
        detail: elfCheck.ok
          ? "no verified syscalls could be derived for project app"
          : "cannot derive seccomp allowlist for unverified ELF: " + elfCheck.message,
        status: 1,
      };
    }
    // Untrusted `tests/fuzz.json` may only request "derived" or an explicit subset that
    // satisfies `resolveExecutionPolicy` against the image's proved syscalls and the `fuzz` ceiling.
    if (cfg.allowSyscalls === null || cfg.allowSyscalls === "derived") {
      const policy = resolveExecutionPolicy({
        command: "fuzz",
        arch: catalogArch,
        runner: catalogRunner,
        provedSyscalls: provedSummary.proved_syscalls,
        operatorGrants: [],
        explicitAllowSyscalls: null,
      });
      if (policy.ok === false) {
        return {
          kind: "refusal",
          code: policy.code,
          detail: policy.message,
          status: 1,
        };
      }
      chosenSyscalls = policy.effectiveSyscalls.join(",");
    } else {
      const requested =
        cfg.allowSyscalls === "leaf"
          ? catalogRunner === "arm64-emu"
            ? ["read", "write", "exit_group"]
            : ["read", "write", "exit_group", "rt_sigreturn"]
          : cfg.allowSyscalls.split(",");
      const narrowed: string[] = [];
      for (let i = 0; i < requested.length; i++) {
        const name = (requested[i] as string).trim();
        if (name.length === 0) {
          return {
            kind: "refusal",
            code: "fuzz-config-invalid",
            detail: "tests/fuzz.json allow_syscalls contains an empty entry",
            status: 1,
          };
        }
        if (narrowed.indexOf(name) < 0) narrowed.push(name);
      }
      if (narrowed.length === 0) {
        return {
          kind: "refusal",
          code: "fuzz-config-invalid",
          detail: "tests/fuzz.json allow_syscalls must name at least one verified syscall",
          status: 1,
        };
      }
      const policy = resolveExecutionPolicy({
        command: "fuzz",
        arch: catalogArch,
        runner: catalogRunner,
        provedSyscalls: provedSummary.proved_syscalls,
        operatorGrants: [],
        explicitAllowSyscalls: narrowed,
      });
      if (policy.ok === false) {
        return {
          kind: "refusal",
          code: "fuzz-config-invalid",
          detail: "tests/fuzz.json allow_syscalls rejected: " + policy.message,
          status: 1,
        };
      }
      chosenSyscalls = policy.effectiveSyscalls.join(",");
    }
  }

  const limits: GuestLimits = clampLimits({
    timeoutMs: options.timeoutMs ?? 1000,
    cpuMs: options.cpuMs ?? 500,
    rssBytes: options.rssBytes ?? DEFAULT_LIMITS.rssBytes,
    stdoutCap: DEFAULT_LIMITS.stdoutCap,
    stderrCap: DEFAULT_LIMITS.stderrCap,
  });

  const useArm64EmuCov = wantCoverage && isArm64EmuBackend(project.file.target);
  const useNativeElfCov = wantCoverage && !useArm64EmuCov;
  let covAcc: CoverageAccumulator | null = null;
  let covExclusionsDigest: string | null = null;
  let covTruncated = false;
  if (wantCoverage) {
    const mapRes = buildProjectCoverageMap(project, {
      maxBssBytes: options.maxBssBytes,
    });
    if (mapRes.ok === false) {
      return { kind: "refusal", code: mapRes.code, detail: mapRes.message, status: 1 };
    }
    const projectExclPath = join(project.dir, "coverage-exclusions.json");
    if (existsSync(projectExclPath)) {
      const exclRes = loadAndValidateExclusions(projectExclPath, mapRes.map);
      if (exclRes.ok === false) {
        return { kind: "refusal", code: exclRes.code, detail: exclRes.message, status: 1 };
      }
      covExclusionsDigest = exclRes.exclusions.digest;
    }
    covAcc = new CoverageAccumulator(mapRes.map);
  }

  const elfBytes = Uint8Array.from(project.app);
  const fuzzRes = runFuzz({
    elf: elfBytes,
    elfPath: join(project.dir, "app"),
    sourcePath: null,
    sourceMap: null,
    argv: cfg.argv,
    fixtureDir: null,
    allowSyscalls: chosenSyscalls,
    limits,
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces,
    seed,
    iterations,
    seeds: [],
    show: 64,
    shrink: true,
    fuzzArgv: cfg.fuzzArgv,
    fuzzFile: cfg.fuzzFile,
    coverageFactory:
      covAcc !== null && useArm64EmuCov
        ? () => {
            covAcc.beginCase();
            return covAcc.makeArm64ElfSink();
          }
        : null,
    collectNativeCoverage: useNativeElfCov,
    onCaseComplete:
      covAcc !== null
        ? (outcome: string, nativeCov?: GuestCoverage) => {
            if (useNativeElfCov) {
              covAcc.beginCase();
              if (nativeCov !== undefined) {
                if (nativeCov.truncated) covTruncated = true;
                covAcc.recordNativeElfCoverage(nativeCov);
              }
            }
            if ((outcome === "exited" || outcome === "returned") && (nativeCov === undefined || !nativeCov.truncated)) {
              covAcc.commitCase("fuzz");
            } else {
              covAcc.discardCase();
              if (outcome === "timeout" || outcome === "cpu-limit" || outcome === "step-limit") {
                covTruncated = true;
              }
            }
          }
        : null,
  });
  if (fuzzRes.kind === "refusal") {
    return { kind: "refusal", code: fuzzRes.error, detail: fuzzRes.detail, status: fuzzRes.status };
  }

  const coverage = measureElfExceptionHits(
    elfBytes,
    exceptionTargets,
    cfg.argv,
    chosenSyscalls,
    limits,
    seed,
    maxInput,
    requireNamespaces,
  );

  let coverageFile: string | undefined = undefined;
  let coverageRunId: string | undefined = undefined;
  if (covAcc !== null) {
    const keyRes = openEvaluatorKey();
    if (keyRes.ok === false) {
      return { kind: "refusal", code: keyRes.code, detail: keyRes.message, status: 1 };
    }
    const covRaw = covAcc.finalize({
      provenance: "direct",
      sliceOffset: 0,
      sliceLength: project.app.length,
      wasmFuncIndex: null,
      exclusionsDigest: covExclusionsDigest,
      manifest: {
        tests_digest: testsDigest(project),
        expected_cases: iterations,
        completed_cases: covAcc.committedCases,
        expected_shards: 1,
        completed_shards: 1,
        all_cases_passed: fuzzRes.report.ok && !covTruncated,
        complete: fuzzRes.report.ok && !covTruncated && covAcc.committedCases === iterations,
        truncated: covTruncated,
        tool_version: "0.15.0",
        backend: useArm64EmuCov
          ? "arm64-emu-fuzz"
          : project.file.target === "linux-aarch64"
            ? "guest-exec-arm64-fuzz"
            : "guest-exec-x64-fuzz",
      },
      evaluatorKey: keyRes.key,
    });
    const outDir = options.coverageDir !== undefined && options.coverageDir !== null
      ? options.coverageDir
      : defaultEvaluatorCoverageDir(project.dir);
    const rootBound: string | null =
      options.coverageDir !== undefined &&
      options.coverageDir !== null &&
      isWithinRoot(resolve(outDir), resolve(project.dir))
        ? project.dir
        : null;
    try {
      coverageFile = writeCovRawToDir(outDir, covRaw, rootBound);
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      return { kind: "refusal", code: "cov-write-failed", detail: "cannot write coverage file in " + outDir + ": " + msg, status: 1 };
    }
    coverageRunId = covRaw.run_id;
  }

  const report: ProjectFuzzReport =
    coverageFile !== undefined && coverageRunId !== undefined
      ? {
          ok: fuzzRes.report.ok,
          code: fuzzRes.report.code,
          project: project.dir,
          target: project.file.target,
          mode: "elf",
          derived_syscalls: derivedSyscalls,
          allow_syscalls: chosenSyscalls,
          exception_coverage: coverage,
          fuzz: fuzzRes.report,
          coverage_file: coverageFile,
          coverage_run_id: coverageRunId,
        }
      : {
          ok: fuzzRes.report.ok,
          code: fuzzRes.report.code,
          project: project.dir,
          target: project.file.target,
          mode: "elf",
          derived_syscalls: derivedSyscalls,
          allow_syscalls: chosenSyscalls,
          exception_coverage: coverage,
          fuzz: fuzzRes.report,
        };
  if (provedSummary !== null) {
    report.proved_syscalls = provedSummary.proved_syscalls;
    report.required_grants = provedSummary.required_grants;
    report.memory_proof = provedSummary.memory_proof;
  }
  if (fuzzRes.report.message !== undefined) {
    report.message = fuzzRes.report.message;
  }

  return {
    kind: "report",
    report,
  };
}
