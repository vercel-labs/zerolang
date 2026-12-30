/**
 * `zero fuzz`: run one whole program many times, each time on different input, and report
 * every crash with the hex source line it faults on.
 *
 * The program bytes are read once and never written. Every case runs the same image in a
 * fresh isolated guest with one thing changed: the bytes on stdin. The bytes are generated
 * by `caseInput` from the seed, so a crash found here replays from the report's `seed` and
 * `iteration` alone.
 *
 * A crash is a run that ended in `fault`. The faulting instruction's address is turned into
 * a byte offset of the image through the region table the helper reports, and the offset is
 * turned into a line of the hex source by the byte map. Nothing here decodes an
 * instruction. A run that ends any other way (a clean exit, a refused syscall, a limit) is
 * counted in `outcomes` and is not a crash. Fuzzing still fails closed when no case or at
 * most half of cases complete target execution cleanly (`exited` or `returned`), so a binary
 * killed by seccomp or sandbox setup never reports `ok: true`.
 *
 * Crashes are deduplicated by the fault they reach: the signal, the class, and the image
 * offset. The first input that reaches a fault is shrunk towards the shortest input that
 * still reaches it, within a fixed case budget.
 */
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { archById } from "../arch/descriptor.ts";
import { defaultProfileForArch, profileByIdForArch } from "../arch/dispatch.ts";
import type { Arm64CoverageSink } from "../arm64/emu/index.ts";
import { resolveForeignAbiContext } from "../foreign/abi.ts";
import {
  buildSymbolSubjectAndProvenance,
  parseForeignElf,
  resolveElfSymbol,
} from "../foreign/elf-symbols.ts";
import type { ElfSymbolProvenance } from "../foreign/subject.ts";
import { removeDirRecursiveWithRetry } from "../fs-cleanup.ts";
import {
  runElf,
  runGuest,
  type ElfMode,
  type ForeignU64Arg,
  type GuestLimits,
  type RunReply,
} from "../host/guest-exec.ts";
import type { GuestCoverage } from "../host/protocol.ts";
import { imageOffsetOf, triageRun, type GuestRegion } from "../host/fault-class.ts";
import type { GuestFixture, GuestRun } from "../host/protocol.ts";
import { sourceForOffset, type SourceContext } from "../host/source-json.ts";
import type { ByteSourceMap } from "../verify/source-map.ts";
import {
  DEFAULT_CANARY_BYTES,
  runGuidedFuzz,
  type CanaryViolation,
} from "./guided.ts";
import { caseInput, createRng, shrinkInput, type Rng } from "./inputs.ts";

export type FuzzOracle = {
  /** Every string in this list must appear in stdout on clean exits. */
  assertStdoutContains?: readonly string[];
  /** No string in this list may appear in stdout on clean exits. */
  assertStdoutNotContains?: readonly string[];
  /** Expected exit code (0..255) on clean exits, or null to allow any exit code. */
  assertExit?: number | null;
};

export type FuzzOptions = {
  /** The whole program, as read from disk. */
  elf: Uint8Array;
  /** Opt-in ELF admission mode (`"strict"` default, or `"static-pie"` / `"dynamic-pie"`). */
  elfMode?: ElfMode;
  /** Opt-in guard-page / PROT_NONE-on-free quarantine allocator for dynamic-PIE binaries. */
  guardHeap?: boolean;
  /** Opt-in virtual address space ceiling decoupled from `--rss-bytes` via cgroup v2. */
  maxVirtualBytes?: number;
  /** Opt-in weaker advisory RSS polling fallback when delegated cgroup v2 is unavailable. */
  allowAdvisoryRss?: boolean;
  /** Optional delegated cgroup v2 parent directory override under `/sys/fs/cgroup`. */
  cgroupRoot?: string;
  /** The path the image was read from, for the report. */
  elfPath: string;
  /** The hex source whose lines name the image's bytes, or null. */
  sourcePath: string | null;
  /** The parsed source, so an offset becomes a line without re-reading the file. */
  sourceMap: ByteSourceMap | null;
  /** Arguments after argv[0], which is always `image`. */
  argv: string[];
  fixtureDir: string | null;
  /** A profile name (`elf-static`, `leaf`) or a comma-separated list of syscall names. */
  allowSyscalls: string;
  limits: GuestLimits;
  maxCode: number;
  /** The largest input a case may carry, and the largest the helper will accept. */
  maxInput: number;
  stackBytes: number;
  requireNamespaces: boolean;
  seed: number;
  iterations: number;
  /** Inputs the caller supplied; case 0 is always the empty input. */
  seeds: readonly (readonly number[])[];
  /** How many bytes of a crashing input the report prints as hex. */
  show: number;
  /** Whether a found crash is shrunk towards a shorter input that reaches it. */
  shrink: boolean;
  /** When true, generate mutated argv values (replacing `@@` or appending) from each case. */
  fuzzArgv?: boolean;
  /**
   * Optional fixture filename (no path separators). When set, each case writes its generated
   * bytes into a fresh read-only fixture file and substitutes `@FILE@` (or appends the path).
   */
  fuzzFile?: string | null;
  /** Optional per-case coverage sink factory, invoked only on main iterations (never probes or shrinks). */
  coverageFactory?: (() => Arm64CoverageSink | null) | null;
  /** When true, pass `--coverage` to native `guest-exec --elf` on main iterations (never probes or shrinks). */
  collectNativeCoverage?: boolean;
  /** Optional callback after each main iteration finishes with its outcome string and optional native coverage. */
  onCaseComplete?: ((outcome: string, nativeCoverage?: GuestCoverage) => void) | null;
  /** Optional stdout/exit-code invariant assertions; any violation on a clean exit is recorded and shrunk as a crash. */
  oracle?: FuzzOracle | null;
  /** When true, use coverage-guided corpus mutation with scratch canary checks (`src/fuzz/guided.ts`). */
  guided?: boolean;
  /** Scratch canary width in bytes when `guided` is true (default 16, range 8..64). */
  canaryBytes?: number;
};

/** One distinct fault the program reached, with the shortest input that reaches it. */
export type FuzzFault = {
  signal: number;
  signalName: string | null;
  faultClass: string | null;
  /** The region the faulting address fell in, by name, or null when it fell in none. */
  faultRegion: string | null;
  /** The image offset of the faulting instruction, or null when it fell outside the image. */
  offset: number | null;
  rip: string;
  addr: string;
  /** The source line the faulting instruction is on, or null without `--source`. */
  source: SourceContext | null;
  /** The smallest input found that reaches this fault, as lowercase hex. */
  input: string;
  /** How many bytes that input holds. */
  inputLength: number;
  /** True when `input` prints fewer bytes than `inputLength`. */
  inputTruncated: boolean;
  /** The case that first reached this fault, counting from 1. */
  iteration: number;
  /** How many cases reached it. */
  occurrences: number;
  /** Reproducing argv vector when `--fuzz-argv` or `--fuzz-file` modified argv. */
  argv?: string[];
};

/** One outcome and how many cases ended in it. */
export type FuzzOutcomeCount = { outcome: string; cases: number };

/** Final verdict derived from the case-loop outcomes and deduplicated faults. */
export type FuzzVerdict = {
  ok: boolean;
  code: string;
  message: string | null;
};

export type GuidedFuzzSummary = {
  readonly enabled: true;
  readonly corpusSize: number;
  readonly uniqueEdges: number;
  readonly canaryBytes: number;
  readonly canaryViolationCount: number;
  readonly edgeGrowthMilestones: readonly { readonly iteration: number; readonly uniqueEdges: number }[];
};

/** The whole report. `ok` is true only when no case faulted and more than half of cases completed cleanly. */
export type FuzzReport = {
  ok: boolean;
  code: string;
  /** Diagnostic explaining why the run failed closed without crashing, when applicable. */
  message?: string;
  mode: string;
  file: string;
  source: string | null;
  argv: string[];
  seed: number;
  iterations: number;
  /** Cases run, including the shrinker's. */
  cases: number;
  crashes: number;
  /** Cases the shrinker ran. */
  shrinkCases: number;
  outcomes: FuzzOutcomeCount[];
  limits: GuestLimits;
  faults: FuzzFault[];
  /* There is no whole-program verifier, and the report says what ran. */
  verified: false;
  symbol_verified?: boolean;
  whole_image_verified?: boolean;
  verification_subject_digest?: string;
  elf_symbol?: ElfSymbolProvenance;
  guided?: GuidedFuzzSummary;
};

/** A report, or the reason the fuzzer could not produce one. */
export type FuzzResult =
  | { kind: "report"; report: FuzzReport }
  | { kind: "refusal"; error: string; detail: string; status: number };

/** How many cases the shrinker may spend on one fault. */
export const SHRINK_BUDGET: number = 128;

const EXIT_IMAGE = 1;
const EXIT_HOST = 2;

/**
 * Whether a helper error is a refusal of the image rather than a host that cannot run.
 * The same split `run-elf` makes: an image the helper could not read or lay out, a
 * fixture it could not mount, or an undeclared syscall is the program's problem.
 */
function isImageRefusal(error: string): boolean {
  return error.indexOf("elf-") === 0 || error === "fixture-unavailable" || error === "unknown-syscall";
}

/** The hex of the first `show` bytes of an input. */
function inputHex(input: readonly number[], show: number): string {
  let out: string = "";
  const limit: number = input.length < show ? input.length : show;
  for (let i = 0; i < limit; i++) {
    out += (input[i] as number).toString(16).padStart(2, "0");
  }
  return out;
}

function regionName(region: GuestRegion | null): string | null {
  return region === null ? null : region.name;
}

/** The identity of a fault: the same signal at the same image offset is the same crash. */
function faultKey(run: GuestRun, faultClass: string | null, offset: number | null): string {
  return String(run.signal ?? 0) + "|" + (faultClass === null ? "" : faultClass) + "|" + String(offset ?? -1);
}

type Case = {
  run: GuestRun;
  faultClass: string | null;
  faultRegion: GuestRegion | null;
  offset: number | null;
  source: SourceContext | null;
};

/** One case, described: what the run ended in and where in the source that was. */
function describe(reply: RunReply, map: ByteSourceMap | null): Case {
  const run: GuestRun = reply.run;
  const triage = triageRun(run);
  const offset: number | null = imageOffsetOf(run);
  return {
    run,
    faultClass: triage.faultClass,
    faultRegion: triage.faultRegion,
    offset,
    source: map === null || offset === null ? null : sourceForOffset(map, offset),
  };
}

/** Turn raw bytes into a non-NUL ASCII argument string (capped at 256 bytes) for `--fuzz-argv`. */
function bytesToArg(bytes: readonly number[]): string {
  const limit = bytes.length < 256 ? bytes.length : 256;
  let out = "";
  for (let i = 0; i < limit; i++) {
    const b = bytes[i] as number;
    const ch = b === 0 ? 0x2d : b >= 0x20 && b <= 0x7e ? b : 0x20 + (b % 95);
    out += String.fromCharCode(ch);
  }
  return out;
}

/** Resolve the argv vector for one fuzz case, applying `--fuzz-argv` and `--fuzz-file` placeholders. */
function resolveCaseArgv(
  options: FuzzOptions,
  input: readonly number[],
  guestFilePath: string | null,
): string[] {
  const fuzzArgv = options.fuzzArgv === true;
  if (!fuzzArgv && guestFilePath === null) {
    return options.argv;
  }
  const argValue = fuzzArgv ? bytesToArg(input) : "";
  const out: string[] = [];
  let replacedArg = false;
  let replacedFile = false;
  for (let i = 0; i < options.argv.length; i++) {
    const item = options.argv[i] as string;
    if (fuzzArgv && item === "@@") {
      out.push(argValue);
      replacedArg = true;
    } else if (guestFilePath !== null && item === "@FILE@") {
      out.push(guestFilePath);
      replacedFile = true;
    } else {
      out.push(item);
    }
  }
  if (fuzzArgv && !replacedArg) {
    out.push(argValue);
  }
  if (guestFilePath !== null && !replacedFile) {
    out.push(guestFilePath);
  }
  return out;
}

/**
 * The path the guest must use for the generated file. The boundary decides the name:
 * `/fixture/NAME` inside a root the run entered, and the caller's own path when the host
 * gave no namespace and the ruleset is what holds the directory. `--allow-no-namespaces`
 * permits a run without a root, it does not ask for one, so the caller's requirement says
 * nothing about which boundary this host will use. One empty run asks the helper, and the
 * cases read the path it reports.
 */
function guestFixturePath(options: FuzzOptions, dir: string, name: string): string {
  const probe: RunReply = runElf({
    elf: options.elf,
    elfMode: options.elfMode,
    guardHeap: options.guardHeap === true,
    maxVirtualBytes: options.maxVirtualBytes,
    allowAdvisoryRss: options.allowAdvisoryRss,
    cgroupRoot: options.cgroupRoot,
    argv: options.argv,
    stdin: new Uint8Array(0),
    fixtureDir: dir,
    allowSyscalls: options.allowSyscalls,
    limits: options.limits,
    maxCode: options.maxCode,
    maxInput: 0,
    stackBytes: options.stackBytes,
    requireNamespaces: options.requireNamespaces,
  });
  const fixture: GuestFixture | null = probe.run.fixture;
  return join(fixture === null ? dir : fixture.path, name);
}

/** One case: the same image, the same arguments, one input. */
function runCase(
  options: FuzzOptions,
  input: readonly number[],
  tempFixtureDir: string | null,
  guestFilePath: string | null,
  coverage: Arm64CoverageSink | null,
  collectNativeCoverage: boolean = false,
  canaryHead: Uint8Array | null = null,
  canaryTail: Uint8Array | null = null,
): { reply: RunReply; argv: string[] } {
  let fixtureDir: string | null = options.fixtureDir;
  let stdinBytes: Uint8Array = Uint8Array.from(input);
  if (tempFixtureDir !== null && options.fuzzFile !== null && options.fuzzFile !== undefined) {
    writeFileSync(join(tempFixtureDir, options.fuzzFile), stdinBytes);
    fixtureDir = tempFixtureDir;
    stdinBytes = new Uint8Array(0);
  }
  const argv = resolveCaseArgv(options, input, guestFilePath);
  const reply = runElf({
    elf: options.elf,
    elfMode: options.elfMode,
    guardHeap: options.guardHeap === true,
    maxVirtualBytes: options.maxVirtualBytes,
    allowAdvisoryRss: options.allowAdvisoryRss,
    cgroupRoot: options.cgroupRoot,
    argv,
    stdin: stdinBytes,
    fixtureDir,
    allowSyscalls: options.allowSyscalls,
    limits: options.limits,
    maxCode: options.maxCode,
    maxInput: options.maxInput,
    stackBytes: options.stackBytes,
    requireNamespaces: options.requireNamespaces,
    coverage,
    collectCoverage: collectNativeCoverage,
    canaryHead,
    canaryTail,
  });
  return { reply, argv };
}

/** Format sorted outcome counts as `name=count, ...` for diagnostics. */
function formatOutcomeSummary(outcomes: readonly FuzzOutcomeCount[]): string {
  let out = "";
  for (let i = 0; i < outcomes.length; i++) {
    const entry = outcomes[i] as FuzzOutcomeCount;
    if (i > 0) out += ", ";
    out += entry.outcome + "=" + String(entry.cases);
  }
  return out;
}

/**
 * Decide the final fuzz verdict from the case-loop outcomes and deduplicated faults.
 *
 * Fuzz fails closed when any case faulted (`crash`), when zero cases completed target
 * execution cleanly (`fuzz-no-execution`), or when at most half of cases completed target
 * execution cleanly (`fuzz-insufficient-runs`).
 */
export function evaluateFuzzVerdict(
  outcomes: readonly FuzzOutcomeCount[],
  faultCount: number,
): FuzzVerdict {
  if (faultCount > 0) {
    return { ok: false, code: "crash", message: null };
  }
  let total = 0;
  let completed = 0;
  let seccomp = 0;
  let setup = 0;
  for (let i = 0; i < outcomes.length; i++) {
    const entry = outcomes[i] as FuzzOutcomeCount;
    total += entry.cases;
    if (entry.outcome === "exited" || entry.outcome === "returned") {
      completed += entry.cases;
    } else if (entry.outcome === "seccomp") {
      seccomp += entry.cases;
    } else if (entry.outcome === "setup") {
      setup += entry.cases;
    }
  }
  if (total === 0) {
    return {
      ok: false,
      code: "fuzz-no-execution",
      message: "no fuzz cases executed",
    };
  }
  const summary = formatOutcomeSummary(outcomes);
  if (completed === 0) {
    const sandboxKills = seccomp + setup;
    let message: string;
    if (seccomp === total) {
      message =
        "all " +
        String(total) +
        " of " +
        String(total) +
        " cases were killed by seccomp before completing (" +
        summary +
        "). Pass --allow-syscalls to permit the binary's required syscalls";
    } else if (sandboxKills === total) {
      message =
        "all " +
        String(total) +
        " of " +
        String(total) +
        " cases ended in seccomp or sandbox setup failure (" +
        summary +
        ")";
    } else if (seccomp > 0) {
      message =
        "0 of " +
        String(total) +
        " cases completed target execution (" +
        summary +
        "). Pass --allow-syscalls if the binary requires additional syscalls";
    } else {
      message =
        "0 of " +
        String(total) +
        " cases completed target execution (" +
        summary +
        ")";
    }
    return { ok: false, code: "fuzz-no-execution", message };
  }
  if (completed * 2 <= total) {
    const hint =
      seccomp > 0
        ? ". Pass --allow-syscalls if the binary requires additional syscalls"
        : "";
    return {
      ok: false,
      code: "fuzz-insufficient-runs",
      message:
        "only " +
        String(completed) +
        " of " +
        String(total) +
        " cases completed target execution, requiring more than half (" +
        summary +
        ")" +
        hint,
    };
  }
  return { ok: true, code: "fuzzed", message: null };
}

function checkFuzzOracle(run: GuestRun, oracle: FuzzOracle | null | undefined): string | null {
  if (oracle === undefined || oracle === null) return null;
  if (run.outcome !== "exited") return null;
  if (oracle.assertExit !== undefined && oracle.assertExit !== null && run.exit !== oracle.assertExit) {
    return "oracle-exit:" + String(run.exit) + "!=" + String(oracle.assertExit);
  }
  const hasContains = oracle.assertStdoutContains !== undefined && oracle.assertStdoutContains.length > 0;
  const hasNotContains = oracle.assertStdoutNotContains !== undefined && oracle.assertStdoutNotContains.length > 0;
  if (!hasContains && !hasNotContains) return null;
  const stdoutText = Buffer.from(run.stdout, "hex").toString("utf8");
  if (hasNotContains && oracle.assertStdoutNotContains !== undefined) {
    for (let i = 0; i < oracle.assertStdoutNotContains.length; i++) {
      const forbidden = oracle.assertStdoutNotContains[i] as string;
      if (stdoutText.indexOf(forbidden) >= 0) {
        return "oracle-stdout-forbidden:" + String(i);
      }
    }
    if (run.stdoutTruncated) {
      return "oracle-stdout-truncated";
    }
  }
  if (hasContains && oracle.assertStdoutContains !== undefined) {
    for (let i = 0; i < oracle.assertStdoutContains.length; i++) {
      const required = oracle.assertStdoutContains[i] as string;
      if (stdoutText.indexOf(required) < 0) {
        return run.stdoutTruncated ? "oracle-stdout-truncated" : "oracle-stdout-missing:" + String(i);
      }
    }
  }
  return null;
}

function extractGuidedEdges(
  outcome: string,
  exitCode: number,
  faultKeyStr: string | null,
  cov?: GuestCoverage,
  arm64Edges?: ReadonlySet<string>,
): string[] {
  const edges: string[] = [];
  if (cov !== undefined) {
    for (let i = 0; i < cov.edges.length; i++) {
      const e = cov.edges[i]!;
      edges.push(`e:${e[0].toString(16)}->${e[1].toString(16)}`);
    }
    if (edges.length === 0) {
      for (let i = 0; i < cov.insns.length; i++) {
        edges.push(`i:${cov.insns[i]![0].toString(16)}`);
      }
    }
  }
  if (arm64Edges !== undefined && arm64Edges.size > 0) {
    for (const edge of arm64Edges) {
      edges.push(edge);
    }
  }
  edges.push(`o:${outcome}:${String(exitCode)}`);
  if (faultKeyStr !== null) {
    edges.push(`f:${faultKeyStr}`);
  }
  return edges;
}

export function runFuzz(options: FuzzOptions): FuzzResult {
  const map: ByteSourceMap | null = options.sourceMap;
  const rng: Rng = createRng(options.seed);
  const faults: FuzzFault[] = [];
  const seen = new Map<string, number>();
  const counts = new Map<string, number>();
  let cases: number = 0;
  let shrinkCases: number = 0;
  let guidedSummary: GuidedFuzzSummary | undefined = undefined;
  let hostRefusal: { kind: "refusal"; error: string; detail: string; status: number } | null = null;
  const hasFuzzFile = options.fuzzFile !== undefined && options.fuzzFile !== null && options.fuzzFile !== "";
  const tempFixtureDir: string | null = hasFuzzFile
    ? mkdtempSync(join(tmpdir(), "zerolang-fuzz-fixture-"))
    : null;
  /* Asked once, outside the case loop: the path the guest sees for this directory does not
     change between cases, and asking costs one run. */
  const guestFilePath: string | null =
    tempFixtureDir !== null && options.fuzzFile !== null && options.fuzzFile !== undefined
      ? guestFixturePath(options, tempFixtureDir, options.fuzzFile)
      : null;
  const trackArgv = options.fuzzArgv === true || hasFuzzFile;

  const executeOneCase = (
    input: readonly number[],
    iteration: number,
    collectNativeCov: boolean,
    canaryHead: Uint8Array | null = null,
    canaryTail: Uint8Array | null = null,
  ): {
    readonly crashed: boolean;
    readonly crashSignature?: string;
    readonly coverageEdges: readonly string[];
    readonly canaryViolation?: CanaryViolation | null;
  } => {
    const userSink =
      options.coverageFactory !== undefined && options.coverageFactory !== null
        ? options.coverageFactory()
        : null;
    const arm64Edges = collectNativeCov ? new Set<string>() : undefined;
    const covSink: Arm64CoverageSink | null =
      arm64Edges !== undefined
        ? {
            onEntry: (off: number): void => {
              arm64Edges.add(`a64:entry:${off.toString(16)}`);
              if (userSink !== null) userSink.onEntry(off);
            },
            onInsn: (off: number): void => {
              arm64Edges.add(`a64:i:${off.toString(16)}`);
              if (userSink !== null) userSink.onInsn(off);
            },
            onBranch: (off: number, taken: boolean): void => {
              arm64Edges.add(`a64:b:${off.toString(16)}:${taken ? "T" : "F"}`);
              if (userSink !== null) userSink.onBranch(off, taken);
            },
            onCodeTampered:
              userSink !== null && userSink.onCodeTampered !== undefined
                ? (): void => {
                    userSink.onCodeTampered!();
                  }
                : undefined,
          }
        : userSink;
    const ran = runCase(
      options,
      input,
      tempFixtureDir,
      guestFilePath,
      covSink,
      collectNativeCov,
      canaryHead,
      canaryTail,
    );
    const reply: RunReply = ran.reply;
    if (reply.error !== "") {
      hostRefusal = {
        kind: "refusal",
        error: reply.error,
        detail: reply.detail,
        status: isImageRefusal(reply.error) ? EXIT_IMAGE : EXIT_HOST,
      };
      return { crashed: false, coverageEdges: [] };
    }
    cases += 1;
    const found: Case = describe(reply, map);
    const outcome: string = found.run.outcome;
    if (options.onCaseComplete !== undefined && options.onCaseComplete !== null) {
      options.onCaseComplete(outcome, reply.run.coverage);
    }
    const before: number = counts.get(outcome) ?? 0;
    counts.set(outcome, before + 1);
    const isPanicExit =
      outcome === "exited" &&
      (found.run.exit === 101 || (found.run.exit >= 128 && found.run.exit <= 255));
    const oracleViolation: string | null =
      outcome === "fault" || isPanicExit ? null : checkFuzzOracle(found.run, options.oracle);
    const canaryViolation: CanaryViolation | null = reply.run.canaryViolation ?? null;
    if (outcome !== "fault" && !isPanicExit && oracleViolation === null && canaryViolation === null) {
      return {
        crashed: false,
        coverageEdges: extractGuidedEdges(outcome, found.run.exit, null, reply.run.coverage, arm64Edges),
        canaryViolation: null,
      };
    }

    const effectiveFaultClass: string | null = isPanicExit
      ? `panic-exit-${String(found.run.exit)}`
      : oracleViolation !== null
        ? oracleViolation
        : canaryViolation !== null
          ? `canary-${canaryViolation.side}`
          : found.faultClass;
    const key: string = isPanicExit
      ? `panic-exit-${String(found.run.exit)}`
      : oracleViolation !== null
        ? oracleViolation
        : canaryViolation !== null
          ? `canary:${canaryViolation.side}:${String(canaryViolation.byteOffset)}`
          : faultKey(found.run, found.faultClass, found.offset);
    const already: number | undefined = seen.get(key);
    if (already !== undefined) {
      const fault: FuzzFault = faults[already] as FuzzFault;
      fault.occurrences += 1;
      return {
        crashed: outcome === "fault" || isPanicExit || oracleViolation !== null,
        crashSignature: key,
        coverageEdges: extractGuidedEdges(outcome, found.run.exit, key, reply.run.coverage, arm64Edges),
        canaryViolation,
      };
    }

    /* The first input that reaches this fault is the one the report names, shrunk towards
       the shortest input that reaches the same one. */
    let chosen: number[] = input.slice();
    let chosenArgv: string[] = ran.argv;
    if (options.shrink && input.length > 0) {
      const result = shrinkInput(input, (candidate: readonly number[]): boolean => {
        const attempt = runCase(
          options,
          candidate,
          tempFixtureDir,
          guestFilePath,
          null,
          false,
          canaryHead,
          canaryTail,
        );
        shrinkCases += 1;
        if (attempt.reply.error !== "") {
          return false;
        }
        const again: Case = describe(attempt.reply, map);
        const againPanic =
          again.run.outcome === "exited" &&
          (again.run.exit === 101 || (again.run.exit >= 128 && again.run.exit <= 255));
        const againOracle =
          again.run.outcome === "fault" || againPanic ? null : checkFuzzOracle(again.run, options.oracle);
        const againCanary = attempt.reply.run.canaryViolation ?? null;
        if (again.run.outcome !== "fault" && !againPanic && againOracle === null && againCanary === null) {
          return false;
        }
        const againKey = againPanic
          ? `panic-exit-${String(again.run.exit)}`
          : againOracle !== null
            ? againOracle
            : againCanary !== null
              ? `canary:${againCanary.side}:${String(againCanary.byteOffset)}`
              : faultKey(again.run, again.faultClass, again.offset);
        if (againKey === key) {
          chosenArgv = attempt.argv;
          return true;
        }
        return false;
      }, SHRINK_BUDGET);
      chosen = result.input;
    }

    seen.set(key, faults.length);
    const entry: FuzzFault = {
      signal: found.run.signal ?? 0,
      signalName: found.run.signalName,
      faultClass: effectiveFaultClass,
      faultRegion: regionName(found.faultRegion),
      offset: found.offset,
      rip: found.run.fault === null ? "" : found.run.fault.rip,
      addr: found.run.fault === null ? "" : found.run.fault.addr,
      source: found.source,
      input: inputHex(chosen, options.show),
      inputLength: chosen.length,
      inputTruncated: chosen.length > options.show,
      iteration,
      occurrences: 1,
    };
    if (trackArgv) {
      entry.argv = chosenArgv;
    }
    faults.push(entry);
    return {
      crashed: outcome === "fault" || isPanicExit || oracleViolation !== null,
      crashSignature: key,
      coverageEdges: extractGuidedEdges(outcome, found.run.exit, key, reply.run.coverage, arm64Edges),
      canaryViolation,
    };
  };

  try {
    if (options.guided === true) {
      const canaryBytes = options.canaryBytes ?? DEFAULT_CANARY_BYTES;
      const guidedRes = runGuidedFuzz({
        seed: options.seed,
        iterations: options.iterations,
        maxInput: options.maxInput,
        initialSeeds: options.seeds.length > 0 ? options.seeds : [[]],
        canaryBytes,
        scratchPayloadBytes: 0,
        execute: (input, scratch, iter) => {
          if (hostRefusal !== null) {
            return { crashed: false, coverageEdges: [] };
          }
          return executeOneCase(input, iter + 1, true, scratch.headExpected, scratch.tailExpected);
        },
      });
      if (hostRefusal !== null) {
        return hostRefusal;
      }
      if (guidedRes.code === "invalid-options") {
        return {
          kind: "refusal",
          error: "usage",
          detail: guidedRes.message ?? "invalid guided fuzz options",
          status: EXIT_HOST,
        };
      }
      guidedSummary = {
        enabled: true,
        corpusSize: guidedRes.corpusSize,
        uniqueEdges: guidedRes.uniqueEdges,
        canaryBytes,
        canaryViolationCount: guidedRes.canaryViolationCount,
        edgeGrowthMilestones: guidedRes.edgeGrowthMilestones,
      };
    } else {
      /* The case loop. Each iteration advances the generator once, whatever the last case did. */
      for (let iteration = 1; iteration <= options.iterations; iteration++) {
        const input: number[] = caseInput(iteration - 1, options.seeds, rng, options.maxInput);
        executeOneCase(input, iteration, options.collectNativeCoverage === true);
        if (hostRefusal !== null) {
          return hostRefusal;
        }
      }
    }
  } finally {
    if (tempFixtureDir !== null) {
      removeDirRecursiveWithRetry(tempFixtureDir);
    }
  }

  const outcomes: FuzzOutcomeCount[] = [];
  counts.forEach((value: number, name: string) => {
    outcomes.push({ outcome: name, cases: value });
  });
  outcomes.sort((a: FuzzOutcomeCount, b: FuzzOutcomeCount) => (a.outcome < b.outcome ? -1 : a.outcome > b.outcome ? 1 : 0));

  const verdict: FuzzVerdict = evaluateFuzzVerdict(outcomes, faults.length);
  const report: FuzzReport = {
    ok: verdict.ok && (guidedSummary === undefined || guidedSummary.canaryViolationCount === 0),
    code:
      guidedSummary !== undefined && guidedSummary.canaryViolationCount > 0
        ? "fuzz-canary-violation"
        : verdict.code,
    mode: "elf",
    file: options.elfPath,
    source: options.sourcePath,
    argv: options.argv.slice(),
    seed: options.seed,
    iterations: options.iterations,
    cases: cases + shrinkCases,
    crashes: faults.length,
    shrinkCases,
    outcomes,
    limits: options.limits,
    faults,
    verified: false,
  };
  if (guidedSummary !== undefined) {
    report.guided = guidedSummary;
  }
  if (verdict.message !== null) {
    report.message = verdict.message;
  }
  return { kind: "report", report };
}

export type ForeignSymbolFuzzOptions = {
  elf: Uint8Array;
  elfPath: string;
  symbol: string;
  symbolVa?: number | null;
  target?: string | null;
  profile?: string | null;
  abi?: string | null;
  signature?: string | null;
  callerStackBytes?: number;
  maxLeafBytes?: number | null;
  limits: GuestLimits;
  maxInput: number;
  requireNamespaces: boolean;
  seed: number;
  iterations: number;
  seeds: readonly (readonly number[])[];
  show: number;
  shrink: boolean;
};

function formatU64Hex(lo: number, hi: number): string {
  const hiHex = (hi >>> 0).toString(16).padStart(8, "0");
  const loHex = (lo >>> 0).toString(16).padStart(8, "0");
  const full = (hiHex + loHex).replace(/^0+/, "");
  return "0x" + (full.length === 0 ? "0" : full);
}

function u64ArgFromInput(input: readonly number[], iteration: number): ForeignU64Arg {
  if (iteration === 1 && input.length === 0) {
    return { lo: 0, hi: 0, hex: "0x0" };
  }
  if (iteration === 2 && input.length === 0) {
    return { lo: 1, hi: 0, hex: "0x1" };
  }
  if (iteration === 3 && input.length === 0) {
    return { lo: 0xffffffff, hi: 0xffffffff, hex: "0xffffffffffffffff" };
  }
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < 4; i++) {
    const b = i < input.length ? ((input[i] as number) & 0xff) : 0;
    lo = (lo | (b << (i * 8))) >>> 0;
  }
  for (let i = 0; i < 4; i++) {
    const idx = i + 4;
    const b = idx < input.length ? ((input[idx] as number) & 0xff) : 0;
    hi = (hi | (b << (i * 8))) >>> 0;
  }
  return { lo, hi, hex: formatU64Hex(lo, hi) };
}

/**
 * Fuzzes a single verified symbol inside a foreign ELF64 binary under its declared foreign ABI.
 * Whole foreign binaries are never verified (`verified: false`, `whole_image_verified: false`);
 * only the resolved symbol is verified and bound by `verification_subject_digest`.
 */
export function runForeignSymbolFuzz(options: ForeignSymbolFuzzOptions): FuzzResult {
  const parsed = parseForeignElf(options.elf);
  if (parsed.ok === false) {
    return { kind: "refusal", error: parsed.code, detail: parsed.message, status: EXIT_IMAGE };
  }
  const elf = parsed.elf;
  if (options.target !== undefined && options.target !== null && options.target !== elf.target) {
    return {
      kind: "refusal",
      error: "usage",
      detail: `--target "${options.target}" conflicts with ELF e_machine target "${elf.target}"`,
      status: EXIT_HOST,
    };
  }
  const resolvedRes = resolveElfSymbol(options.elf, elf, options.symbol, options.symbolVa ?? null);
  if (resolvedRes.ok === false) {
    return { kind: "refusal", error: resolvedRes.code, detail: resolvedRes.message, status: EXIT_IMAGE };
  }
  const sym = resolvedRes.resolved;
  const arch = archById(sym.target);
  if (arch === null) {
    return { kind: "refusal", error: "unsupported-target", detail: "unsupported target " + sym.target, status: EXIT_HOST };
  }

  let profile = defaultProfileForArch(arch);
  if (options.profile !== undefined && options.profile !== null) {
    const resolvedProfile = profileByIdForArch(arch, options.profile);
    if (resolvedProfile === null) {
      return {
        kind: "refusal",
        error: "usage",
        detail: `profile "${options.profile}" is not valid for target "${arch.id}"`,
        status: EXIT_HOST,
      };
    }
    profile = resolvedProfile;
  }

  const abiRes = resolveForeignAbiContext({
    abi: options.abi ?? null,
    target: sym.target,
    signature: options.signature ?? "buf-len-to-u64",
    callerStackBytes: options.callerStackBytes ?? 0,
    profile,
    hasExplicitContract: false,
  });
  if (abiRes.ok === false) {
    return {
      kind: "refusal",
      error: abiRes.code,
      detail: abiRes.message,
      status: abiRes.isUsage ? EXIT_HOST : EXIT_IMAGE,
    };
  }

  if (!Number.isSafeInteger(options.maxInput) || options.maxInput < 0 || options.maxInput > profile.maxInputBytes) {
    return {
      kind: "refusal",
      error: "usage",
      detail: `--max-input (${String(options.maxInput)}) must be in [0, ${String(profile.maxInputBytes)}] for profile "${profile.id}"`,
      status: EXIT_HOST,
    };
  }
  for (let sIdx = 0; sIdx < options.seeds.length; sIdx++) {
    const seedBytes = options.seeds[sIdx]!;
    if (seedBytes.length > options.maxInput) {
      return {
        kind: "refusal",
        error: "input-too-large",
        detail: `seed #${String(sIdx)} (${String(seedBytes.length)} bytes) exceeds --max-input (${String(options.maxInput)})`,
        status: EXIT_IMAGE,
      };
    }
  }

  if (options.maxLeafBytes !== undefined && options.maxLeafBytes !== null) {
    if (!Number.isSafeInteger(options.maxLeafBytes) || options.maxLeafBytes < 1 || options.maxLeafBytes > 65536) {
      return {
        kind: "refusal",
        error: "usage",
        detail: "--max-leaf-bytes must be an integer between 1 and 65536",
        status: EXIT_HOST,
      };
    }
  }

  const effectiveSig = abiRes.signatureId ?? "buf-len-to-u64";
  const builtSubject = buildSymbolSubjectAndProvenance(sym, {
    profileId: profile.id,
    abiId: abiRes.spec.id,
    signatureId: effectiveSig,
    callerStackBytes: abiRes.callerStackBytes,
  });
  const codeBytes = Uint8Array.from(sym.codeBytes);
  const effectiveMaxGen = effectiveSig === "u64-to-u64" ? Math.min(options.maxInput, 8) : options.maxInput;

  const runOne = (input: readonly number[], iteration: number): RunReply => {
    const isU64 = effectiveSig === "u64-to-u64";
    const stdin = isU64 ? new Uint8Array(0) : Uint8Array.from(input);
    const u64Arg = isU64 ? u64ArgFromInput(input, iteration) : undefined;
    return runGuest({
      code: codeBytes,
      stdin,
      limits: options.limits,
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: options.requireNamespaces,
      targetArch: sym.target,
      profileId: profile.id,
      maxInput: options.maxInput,
      foreign: {
        resolvedSymbol: sym,
        subject: builtSubject.subject,
        provenance: builtSubject.provenance,
        abiId: abiRes.spec.id,
        signatureId: effectiveSig,
        callerStackBytes: abiRes.callerStackBytes,
        abiCtx: abiRes.verifyCtx,
        maxLeafBytes: options.maxLeafBytes ?? undefined,
        u64Arg,
      },
    });
  };

  const rng: Rng = createRng(options.seed);
  const counts: Map<string, number> = new Map<string, number>();
  const faults: FuzzFault[] = [];
  const seen: Map<string, number> = new Map<string, number>();
  let cases = 0;
  let shrinkCases = 0;

  for (let iteration = 1; iteration <= options.iterations; iteration++) {
    const input: number[] = caseInput(iteration - 1, options.seeds, rng, effectiveMaxGen);
    const reply = runOne(input, iteration);
    if (reply.error !== "") {
      const isRefusal =
        reply.error === "unverified" ||
        reply.error === "subject-digest-mismatch" ||
        reply.error === "capacity-overflow" ||
        isImageRefusal(reply.error);
      return {
        kind: "refusal",
        error: reply.error,
        detail: reply.detail,
        status: isRefusal ? EXIT_IMAGE : EXIT_HOST,
      };
    }
    cases += 1;
    const found: Case = describe(reply, null);
    const outcome = found.run.outcome;
    counts.set(outcome, (counts.get(outcome) ?? 0) + 1);
    if (outcome !== "fault") continue;

    const key = faultKey(found.run, found.faultClass, found.offset);
    const already = seen.get(key);
    if (already !== undefined) {
      (faults[already] as FuzzFault).occurrences += 1;
      continue;
    }

    let chosen = input;
    if (options.shrink && input.length > 0 && effectiveSig !== "u64-to-u64") {
      const shrunk = shrinkInput(input, (candidate: readonly number[]): boolean => {
        const attempt = runOne(candidate, iteration);
        shrinkCases += 1;
        if (attempt.error !== "") return false;
        const again = describe(attempt, null);
        return again.run.outcome === "fault" && faultKey(again.run, again.faultClass, again.offset) === key;
      }, SHRINK_BUDGET);
      chosen = shrunk.input;
    }

    seen.set(key, faults.length);
    faults.push({
      signal: found.run.signal ?? 0,
      signalName: found.run.signalName,
      faultClass: found.faultClass,
      faultRegion: regionName(found.faultRegion),
      offset: found.offset,
      rip: found.run.fault === null ? "" : found.run.fault.rip,
      addr: found.run.fault === null ? "" : found.run.fault.addr,
      source: null,
      input: inputHex(chosen, options.show),
      inputLength: chosen.length,
      inputTruncated: chosen.length > options.show,
      iteration,
      occurrences: 1,
    });
  }

  const outcomes: FuzzOutcomeCount[] = [];
  counts.forEach((value, name) => outcomes.push({ outcome: name, cases: value }));
  outcomes.sort((a, b) => (a.outcome < b.outcome ? -1 : a.outcome > b.outcome ? 1 : 0));

  const verdict = evaluateFuzzVerdict(outcomes, faults.length);
  const report: FuzzReport = {
    ok: verdict.ok,
    code: verdict.code,
    mode: "foreign-symbol",
    file: options.elfPath,
    source: null,
    argv: [],
    seed: options.seed,
    iterations: options.iterations,
    cases: cases + shrinkCases,
    crashes: faults.length,
    shrinkCases,
    outcomes,
    limits: options.limits,
    faults,
    verified: false,
    symbol_verified: true,
    whole_image_verified: false,
    verification_subject_digest: builtSubject.subject.verification_subject_digest,
    elf_symbol: builtSubject.provenance,
  };
  if (verdict.message !== null) {
    report.message = verdict.message;
  }
  return { kind: "report", report };
}
