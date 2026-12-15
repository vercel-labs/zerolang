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

import { DEFAULT_LIMITS, runGuest, type GuestLimits } from "./guest-exec.ts";
import type {
  GuestAddresses,
  GuestFault,
  GuestIsolation,
  GuestLimitsEcho,
  GuestRun,
  TraceStep,
} from "./protocol.ts";
import { diffTrace, parsePrediction, type PredictedStep, type TraceDiff } from "./trace-diff.ts";
import { parseHexInput } from "../verify/parse-hex.ts";

const EXIT_OK: number = 0;
const EXIT_FAIL: number = 1;
const EXIT_USAGE: number = 2;

const USAGE: readonly string[] = [
  "  run-leaf   --code FILE | --code-hex HEX | --code-hex-file FILE",
  "              [--stdin FILE | --stdin-hex HEX]",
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
    } else if (flag === "--code-hex-file") {
      const text: string | null = readText(value);
      if (text === null) return { options: null, error: "code-unreadable", detail: value };
      const parsed = parseHexInput(text);
      if (parsed.ok === false) return { options: null, error: "code-unreadable", detail: value + ": " + parsed.error.message };
      options.code = Uint8Array.from(parsed.bytes);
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

function emit(run: GuestRun, diff: TraceDiff | null, timings: boolean, verified: boolean): void {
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
  emit(run, diff, options.timings, reply.verified);
  if (diff !== null && !diff.ok) return EXIT_FAIL;
  return run.ok ? EXIT_OK : EXIT_FAIL;
}

/** Dispatch for the evaluator's command line; null when the command is not ours. */
export function hostCommand(command: string, args: readonly string[]): number | null {
  if (command === "run-leaf") return runLeaf(args, false);
  if (command === "trace-leaf") return runLeaf(args, true);
  return null;
}

export const HOST_COMMANDS: readonly string[] = ["run-leaf", "trace-leaf"];
