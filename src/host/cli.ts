/**
 * `run-leaf` and `trace-leaf`: the host side of the evaluator's command line.
 *
 * Both take program bytes, feed the input, and print one JSON verdict. `trace-leaf` also
 * prints the instruction trace, and, when given a prediction file, the first place the
 * prediction and the machine disagree.
 *
 * Bytes run only after the verifier accepts them. A leaf the verifier rejects is refused
 * before it reaches the host, because isolation is the second boundary and not the first.
 * `--unverified` is the explicit escape for lab work on rejected bytes, and every report
 * says whether verification happened.
 *
 * Exit status: 0 when the guest returned or exited cleanly, 1 when the bytes were refused
 * by the verifier or the run produced any other verdict (a fault, a trap, a killed
 * syscall, a limit), 2 when the command itself could not run. A non-zero status reports a
 * verdict, and the JSON is still printed.
 */
import { readFileSync } from "node:fs";

import {
  DEFAULT_LIMITS,
  DEFAULT_SYSCALLS,
  ELF_DEFAULT_MAX_CODE,
  ELF_DEFAULT_MAX_INPUT,
  ELF_DEFAULT_STACK,
  runElf,
  runGuest,
  type GuestLimits,
} from "./guest-exec.ts";
import { parseAddress, regionOf, triageRun, type FaultClass, type GuestRegion } from "./fault-class.ts";
import type {
  GuestAddresses,
  GuestFault,
  GuestFixture,
  GuestIsolation,
  GuestLimitsEcho,
  GuestRun,
  TraceStep,
} from "./protocol.ts";
import { sourceForOffset, type SourceContext } from "./source-json.ts";
import { diffTrace, parsePrediction, type PredictedStep, type TraceDiff } from "./trace-diff.ts";
import { parseHexWithMap } from "../verify/source-map.ts";

const EXIT_OK: number = 0;
const EXIT_FAIL: number = 1;
const EXIT_USAGE: number = 2;

const USAGE: readonly string[] = [
  "  run-leaf   --code FILE | --code-hex HEX  [--stdin FILE | --stdin-hex HEX]",
  "              [--timeout-ms N] [--cpu-ms N] [--rss-bytes N] [--timings] [--json]",
  "  trace-leaf like run-leaf, plus [--max-steps N] and [--predict FILE]",
  "  Both verify the bytes first and refuse a leaf the verifier rejects.",
  "  --unverified runs rejected bytes for lab work and says so in the report.",
  "  A run needs unprivileged namespaces; --allow-no-namespaces is the lab opt-out for",
  "  a host that cannot provide them, and the report records which way it went.",
];

export type Options = {
  code: Uint8Array | null;
  stdin: Uint8Array;
  limits: GuestLimits;
  maxSteps: number;
  predict: PredictedStep[] | null;
  timings: boolean;
  unverified: boolean;
  /** A hex source whose lines name the leaf's bytes, for the source JSON, or null. */
  sourcePath: string | null;
  /* True unless --allow-no-namespaces: the isolation boundary is not optional by default. */
  requireNamespaces: boolean;
};

export type OptionsReply = {
  options: Options | null;
  error: string;
  detail: string;
};

type Output = {
  ok: boolean;
  outcome: string;
  result: string;
  resultDec: string;
  exit: number;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  signal: number | null;
  signalName: string | null;
  fault: GuestFault | null;
  isolation: GuestIsolation;
  addresses: GuestAddresses;
  limits: GuestLimitsEcho;
  steps: number;
  trace: TraceStep[];
  diff: TraceDiff | null;
  mode: string;
  entry: string;
  argv: string[];
  syscalls: { declared: string[] };
  regions: GuestRegion[];
  /** The class of the fault, and the region its address fell in; two nulls when it passed. */
  faultClass: FaultClass | null;
  faultRegion: GuestRegion | null;
  /** The source line the fault or the refusal landed on, or null without --source. */
  source: SourceContext | null;
  verified: boolean;
  wallUs: number;
};

/** One JSON line on stderr, the same shape every other command uses for a refusal. */
function printError(code: string, detail: string, status: number): number {
  process.stderr.write(JSON.stringify({ ok: false, error: code, detail, usage: USAGE }) + "\n");
  return status;
}

function readBytes(path: string): Uint8Array | null {
  try {
    return readFileSync(path);
  } catch {
    return null;
  }
}

function readText(path: string): string | null {
  const bytes: Uint8Array | null = readBytes(path);
  return bytes === null ? null : new TextDecoder("utf-8").decode(bytes);
}

function hexBytes(text: string): Uint8Array | null {
  if (text.length % 2 !== 0) return null;
  const out: Uint8Array = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte: number = parseInt(text.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) return null;
    out[i] = byte;
  }
  return out;
}

export function parseArgs(args: readonly string[]): OptionsReply {
  const options: Options = {
    code: null,
    stdin: new Uint8Array(0),
    limits: {
      timeoutMs: DEFAULT_LIMITS.timeoutMs,
      cpuMs: DEFAULT_LIMITS.cpuMs,
      rssBytes: DEFAULT_LIMITS.rssBytes,
      stdoutCap: DEFAULT_LIMITS.stdoutCap,
      stderrCap: DEFAULT_LIMITS.stderrCap,
    },
    maxSteps: 4096,
    predict: null,
    timings: false,
    unverified: false,
    sourcePath: null,
    requireNamespaces: true,
  };
  for (let i = 1; i < args.length; i++) {
    const flag: string = args[i] as string;
    if (flag === "--json") continue;
    if (flag === "--timings") {
      options.timings = true;
      continue;
    }
    if (flag === "--unverified") {
      options.unverified = true;
      continue;
    }
    if (flag === "--allow-no-namespaces") {
      options.requireNamespaces = false;
      continue;
    }
    const value: string | undefined = args[i + 1];
    if (value === undefined) return { options: null, error: "usage", detail: flag + " needs a value" };
    if (flag === "--code") {
      const bytes: Uint8Array | null = readBytes(value);
      if (bytes === null) return { options: null, error: "code-unreadable", detail: value };
      options.code = bytes;
    } else if (flag === "--code-hex") {
      const bytes: Uint8Array | null = hexBytes(value);
      if (bytes === null) return { options: null, error: "code-unreadable", detail: "--code-hex is not hex" };
      options.code = bytes;
    } else if (flag === "--stdin") {
      const bytes: Uint8Array | null = readBytes(value);
      if (bytes === null) return { options: null, error: "stdin-unreadable", detail: value };
      options.stdin = bytes;
    } else if (flag === "--stdin-hex") {
      const bytes: Uint8Array | null = hexBytes(value);
      if (bytes === null) return { options: null, error: "stdin-unreadable", detail: "--stdin-hex is not hex" };
      options.stdin = bytes;
    } else if (flag === "--timeout-ms") {
      options.limits.timeoutMs = Number(value);
    } else if (flag === "--cpu-ms") {
      options.limits.cpuMs = Number(value);
    } else if (flag === "--rss-bytes") {
      options.limits.rssBytes = Number(value);
    } else if (flag === "--stdout-cap") {
      options.limits.stdoutCap = Number(value);
    } else if (flag === "--max-steps") {
      options.maxSteps = Number(value);
    } else if (flag === "--source") {
      if (readText(value) === null) return { options: null, error: "source-unreadable", detail: value };
      options.sourcePath = value;
    } else if (flag === "--predict") {
      const text: string | null = readText(value);
      const steps: PredictedStep[] | null = text === null ? null : parsePrediction(text);
      if (steps === null) return { options: null, error: "predict-invalid", detail: value };
      options.predict = steps;
    } else {
      return { options: null, error: "usage", detail: flag };
    }
    i++;
  }
  if (options.code === null) {
    return { options: null, error: "usage", detail: "--code FILE or --code-hex HEX is required" };
  }
  return { options, error: "", detail: "" };
}

function emit(run: GuestRun, diff: TraceDiff | null, timings: boolean, verified: boolean, source: SourceContext | null): void {
  const triage = triageRun(run);
  const out: Output = {
    ok: run.ok,
    outcome: run.outcome,
    result: run.result,
    resultDec: run.resultDec,
    exit: run.exit,
    stdout: run.stdout,
    stderr: run.stderr,
    stdoutTruncated: run.stdoutTruncated,
    stderrTruncated: run.stderrTruncated,
    signal: run.signal,
    signalName: run.signalName,
    fault: run.fault,
    isolation: run.isolation,
    addresses: run.addresses,
    limits: run.limits,
    steps: run.steps,
    trace: run.trace,
    diff,
    mode: run.mode,
    entry: run.entry,
    argv: run.argv,
    syscalls: run.syscalls,
    regions: run.regions,
    faultClass: triage.faultClass,
    faultRegion: triage.faultRegion,
    source,
    verified,
    /* The one field that differs between two runs of the same bytes; opt-in only, so a
     * Node run and a shipped-binary run print identical bytes by default. */
    wallUs: timings ? run.wallUs : 0,
  };
  process.stdout.write(JSON.stringify(out) + "\n");
}

function runLeaf(args: readonly string[], trace: boolean): number {
  const parsed: OptionsReply = parseArgs(args);
  if (parsed.options === null) return printError(parsed.error, parsed.detail, EXIT_USAGE);
  const options: Options = parsed.options;
  const code: Uint8Array = options.code as Uint8Array;
  const reply = runGuest({
    code,
    stdin: options.stdin,
    limits: options.limits,
    trace,
    maxSteps: options.maxSteps,
    unverified: options.unverified,
    requireNamespaces: options.requireNamespaces,
  });
  if (reply.error === "unverified") {
    const verdict = reply.verification;
    process.stdout.write(
      JSON.stringify({
        ok: false,
        error: "unverified",
        code: verdict === null ? "unverified" : verdict.code,
        message: verdict === null ? reply.detail : verdict.message,
      }) + "\n",
    );
    return EXIT_FAIL;
  }
  if (reply.error !== "") return printError(reply.error, reply.detail, EXIT_USAGE);
  const run: GuestRun = reply.run;
  let diff: TraceDiff | null = null;
  if (options.predict !== null) diff = diffTrace(options.predict, run.trace);
  const source: SourceContext | null =
    options.sourcePath === null ? null : sourceAt(options.sourcePath, run.fault === null ? null : run.fault.offset);
  emit(run, diff, options.timings, reply.verified, source);
  if (diff !== null && !diff.ok) return EXIT_FAIL;
  return run.ok ? EXIT_OK : EXIT_FAIL;
}

/** Dispatch for the evaluator's command line; null when the command is not ours. */
export function hostCommand(command: string, args: readonly string[]): number | null {
  if (command === "run-leaf") return runLeaf(args, false);
  if (command === "trace-leaf") return runLeaf(args, true);
  if (command === "run-elf") return runElfCommand(args);
  return null;
}

/* ---- run-elf --------------------------------------------------------- */

/** One whole-program report, printed as one JSON line. */
type ElfOutput = {
  ok: boolean;
  outcome: string;
  mode: string;
  entry: string;
  result: string;
  resultDec: string;
  exit: number;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  signal: number | null;
  signalName: string | null;
  fault: GuestFault | null;
  faultClass: FaultClass | null;
  faultRegion: GuestRegion | null;
  argv: string[];
  syscalls: { declared: string[] };
  fixture: GuestFixture | null;
  regions: GuestRegion[];
  isolation: GuestIsolation;
  addresses: GuestAddresses;
  limits: GuestLimitsEcho;
  hwBreakpoints: number;
  verified: boolean;
  wallUs: number;
  source: SourceContext | null;
};

const ELF_USAGE: readonly string[] = [
  "  run-elf --elf FILE [--argv VALUE]... [--stdin FILE | --stdin-hex HEX]",
  "          [--fixture-dir DIR] [--allow-syscalls LIST|elf-static] [--source FILE]",
  "          [--max-code N] [--max-input N] [--stack-bytes N]",
  "          [--timeout-ms N] [--cpu-ms N] [--rss-bytes N] [--timings] [--json]",
  "  The image is a static ELF64 executable, and every PT_LOAD segment is mapped at the",
  "  address its own header names. Nothing is translated or relocated; an image that",
  "  would need that is refused before it runs.",
  "  --source names a hex source for the image's bytes, so a fault can report the line,",
  "  the label, and the author comment it landed on. --fixture-dir is mounted read-only",
  "  at /fixture and is the only path the guest can read.",
];

export type ElfOptions = {
  elf: Uint8Array | null;
  argv: string[];
  stdin: Uint8Array;
  fixtureDir: string | null;
  allowSyscalls: string;
  limits: GuestLimits;
  maxCode: number;
  maxInput: number;
  stackBytes: number;
  timings: boolean;
  requireNamespaces: boolean;
  /** The hex source whose lines name the image's bytes, or null. */
  sourcePath: string | null;
};

export type ElfOptionsReply = {
  options: ElfOptions | null;
  error: string;
  detail: string;
};

export function parseElfArgs(args: readonly string[]): ElfOptionsReply {
  const options: ElfOptions = {
    elf: null,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: DEFAULT_SYSCALLS,
    limits: {
      timeoutMs: DEFAULT_LIMITS.timeoutMs,
      cpuMs: DEFAULT_LIMITS.cpuMs,
      rssBytes: DEFAULT_LIMITS.rssBytes,
      stdoutCap: DEFAULT_LIMITS.stdoutCap,
      stderrCap: DEFAULT_LIMITS.stderrCap,
    },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    timings: false,
    requireNamespaces: true,
    sourcePath: null,
  };
  for (let i = 1; i < args.length; i++) {
    const flag: string = args[i] as string;
    if (flag === "--json") continue;
    if (flag === "--timings") {
      options.timings = true;
      continue;
    }
    if (flag === "--allow-no-namespaces") {
      options.requireNamespaces = false;
      continue;
    }
    const value: string | undefined = args[i + 1];
    if (value === undefined) return { options: null, error: "usage", detail: flag + " needs a value" };
    if (flag === "--elf") {
      const bytes: Uint8Array | null = readBytes(value);
      if (bytes === null) return { options: null, error: "elf-unreadable", detail: value };
      options.elf = bytes;
    } else if (flag === "--argv") {
      options.argv.push(value);
    } else if (flag === "--stdin") {
      const bytes: Uint8Array | null = readBytes(value);
      if (bytes === null) return { options: null, error: "stdin-unreadable", detail: value };
      options.stdin = bytes;
    } else if (flag === "--stdin-hex") {
      const bytes: Uint8Array | null = hexBytes(value);
      if (bytes === null) return { options: null, error: "stdin-unreadable", detail: "--stdin-hex is not hex" };
      options.stdin = bytes;
    } else if (flag === "--fixture-dir") {
      options.fixtureDir = value;
    } else if (flag === "--allow-syscalls") {
      options.allowSyscalls = value;
    } else if (flag === "--source") {
      if (readText(value) === null) return { options: null, error: "source-unreadable", detail: value };
      options.sourcePath = value;
    } else if (flag === "--max-code") {
      options.maxCode = Number(value);
    } else if (flag === "--max-input") {
      options.maxInput = Number(value);
    } else if (flag === "--stack-bytes") {
      options.stackBytes = Number(value);
    } else if (flag === "--timeout-ms") {
      options.limits.timeoutMs = Number(value);
    } else if (flag === "--cpu-ms") {
      options.limits.cpuMs = Number(value);
    } else if (flag === "--rss-bytes") {
      options.limits.rssBytes = Number(value);
    } else if (flag === "--stdout-cap") {
      options.limits.stdoutCap = Number(value);
    } else {
      return { options: null, error: "usage", detail: flag };
    }
    i++;
  }
  if (options.elf === null) return { options: null, error: "usage", detail: "--elf FILE is required" };
  return { options, error: "", detail: "" };
}

function runElfCommand(args: readonly string[]): number {
  const parsed: ElfOptionsReply = parseElfArgs(args);
  if (parsed.options === null) {
    process.stderr.write(JSON.stringify({ ok: false, error: parsed.error, detail: parsed.detail, usage: ELF_USAGE }) + "\n");
    return EXIT_USAGE;
  }
  const options: ElfOptions = parsed.options;
  const reply = runElf({
    elf: options.elf as Uint8Array,
    argv: options.argv,
    stdin: options.stdin,
    fixtureDir: options.fixtureDir,
    allowSyscalls: options.allowSyscalls,
    limits: options.limits,
    maxCode: options.maxCode,
    maxInput: options.maxInput,
    stackBytes: options.stackBytes,
    requireNamespaces: options.requireNamespaces,
  });
  if (reply.error !== "") {
    /* An image the helper could not read or lay out is a refusal of the image, which is
     * exit 1; a host that cannot run anything is exit 2. */
    const image: boolean =
      reply.error.indexOf("elf-") === 0 ||
      reply.error === "fixture-unavailable" ||
      reply.error === "unknown-syscall";
    process.stderr.write(JSON.stringify({ ok: false, error: reply.error, detail: reply.detail, usage: ELF_USAGE }) + "\n");
    return image ? EXIT_FAIL : EXIT_USAGE;
  }
  const run: GuestRun = reply.run;
  const triage = triageRun(run);
  const faultClass: FaultClass | null = triage.faultClass;
  const source: SourceContext | null =
    options.sourcePath === null ? null : sourceAt(options.sourcePath, imageOffsetOf(run));
  const out: ElfOutput = {
    ok: run.ok,
    outcome: run.outcome,
    mode: run.mode,
    entry: run.entry,
    result: run.result,
    resultDec: run.resultDec,
    exit: run.exit,
    stdout: run.stdout,
    stderr: run.stderr,
    stdoutTruncated: run.stdoutTruncated,
    stderrTruncated: run.stderrTruncated,
    signal: run.signal,
    signalName: run.signalName,
    fault: run.fault,
    faultClass,
    faultRegion: triage.faultRegion,
    argv: run.argv,
    syscalls: run.syscalls,
    fixture: run.fixture,
    regions: run.regions,
    isolation: run.isolation,
    addresses: run.addresses,
    limits: run.limits,
    hwBreakpoints: run.hwBreakpoints,
    /* There is no whole-program verifier yet, and the report says what ran. */
    verified: false,
    wallUs: options.timings ? run.wallUs : 0,
    source,
  };
  process.stdout.write(JSON.stringify(out) + "\n");
  return run.ok ? EXIT_OK : EXIT_FAIL;
}

/**
 * The source JSON for one offset in a hex source. A file that will not read, or a source
 * that will not parse, reports an empty context at offset 0 rather than a guess; the
 * command reports the unreadable path as a usage error before it gets here.
 */
function sourceAt(path: string, offset: number | null): SourceContext {
  const text: string | null = readText(path);
  const empty: SourceContext = {
    file: path,
    line: null,
    label: null,
    rangeId: null,
    offset: offset === null ? 0 : offset,
    authorComment: "",
    contextLines: [],
    fromLabelLine: false,
  };
  if (text === null) return empty;
  const parsed = parseHexWithMap(text, path);
  if (parsed.ok === false) return empty;
  if (offset === null) return empty;
  return sourceForOffset(parsed.map, offset);
}

/**
 * The offset in the image's source that a fault names. A whole program runs at the
 * addresses its headers give, so the byte it stopped on is the file offset of the segment
 * that holds it plus the distance from that segment's start. An address in no region has
 * no source line.
 */
function imageOffsetOf(run: GuestRun): number | null {
  if (run.fault === null) return null;
  const rip: number | null = parseAddress(run.fault.rip);
  if (rip === null) return null;
  const region: GuestRegion | null = regionOf(run.regions, rip);
  if (region === null) return null;
  const base: number | null = parseAddress(region.base);
  if (base === null || region.fileOffset === null || rip < base) return null;
  return region.fileOffset + (rip - base);
}

