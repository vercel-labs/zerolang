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
 * counted in `outcomes` and is not a crash.
 *
 * Crashes are deduplicated by the fault they reach: the signal, the class, and the image
 * offset. The first input that reaches a fault is shrunk towards the shortest input that
 * still reaches it, within a fixed case budget.
 */
import { runElf, type GuestLimits, type RunReply } from "../host/guest-exec.ts";
import { imageOffsetOf, triageRun, type GuestRegion } from "../host/fault-class.ts";
import type { GuestRun } from "../host/protocol.ts";
import { sourceForOffset, type SourceContext } from "../host/source-json.ts";
import type { ByteSourceMap } from "../verify/source-map.ts";
import { caseInput, createRng, shrinkInput, type Rng } from "./inputs.ts";

export type FuzzOptions = {
  /** The whole program, as read from disk. */
  elf: Uint8Array;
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
};

/** One outcome and how many cases ended in it. */
export type FuzzOutcomeCount = { outcome: string; cases: number };

/** The whole report. `ok` is true only when no case faulted. */
export type FuzzReport = {
  ok: boolean;
  code: string;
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

/** One case: the same image, the same arguments, one input. */
function runCase(options: FuzzOptions, input: readonly number[]): RunReply {
  return runElf({
    elf: options.elf,
    argv: options.argv,
    stdin: Uint8Array.from(input),
    fixtureDir: options.fixtureDir,
    allowSyscalls: options.allowSyscalls,
    limits: options.limits,
    maxCode: options.maxCode,
    maxInput: options.maxInput,
    stackBytes: options.stackBytes,
    requireNamespaces: options.requireNamespaces,
  });
}

export function runFuzz(options: FuzzOptions): FuzzResult {
  const map: ByteSourceMap | null = options.sourceMap;
  const rng: Rng = createRng(options.seed);
  const faults: FuzzFault[] = [];
  const seen = new Map<string, number>();
  const counts = new Map<string, number>();
  let cases: number = 0;
  let shrinkCases: number = 0;

  /* The case loop. Each iteration advances the generator once, whatever the last case did. */
  for (let iteration = 1; iteration <= options.iterations; iteration++) {
    const input: number[] = caseInput(iteration - 1, options.seeds, rng, options.maxInput);
    const reply: RunReply = runCase(options, input);
    if (reply.error !== "") {
      return {
        kind: "refusal",
        error: reply.error,
        detail: reply.detail,
        status: isImageRefusal(reply.error) ? EXIT_IMAGE : EXIT_HOST,
      };
    }
    cases += 1;
    const found: Case = describe(reply, map);
    const outcome: string = found.run.outcome;
    const before: number = counts.get(outcome) ?? 0;
    counts.set(outcome, before + 1);
    if (outcome !== "fault") {
      continue;
    }

    const key: string = faultKey(found.run, found.faultClass, found.offset);
    const already: number | undefined = seen.get(key);
    if (already !== undefined) {
      const fault: FuzzFault = faults[already] as FuzzFault;
      fault.occurrences += 1;
      continue;
    }

    /* The first input that reaches this fault is the one the report names, shrunk towards
       the shortest input that reaches the same one. */
    let chosen: number[] = input;
    if (options.shrink && input.length > 0) {
      const result = shrinkInput(input, (candidate: readonly number[]): boolean => {
        const attempt: RunReply = runCase(options, candidate);
        shrinkCases += 1;
        if (attempt.error !== "") {
          return false;
        }
        const again: Case = describe(attempt, map);
        if (again.run.outcome !== "fault") {
          return false;
        }
        return faultKey(again.run, again.faultClass, again.offset) === key;
      }, SHRINK_BUDGET);
      chosen = result.input;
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
      source: found.source,
      input: inputHex(chosen, options.show),
      inputLength: chosen.length,
      inputTruncated: chosen.length > options.show,
      iteration,
      occurrences: 1,
    });
  }

  const outcomes: FuzzOutcomeCount[] = [];
  counts.forEach((value: number, name: string) => {
    outcomes.push({ outcome: name, cases: value });
  });
  outcomes.sort((a: FuzzOutcomeCount, b: FuzzOutcomeCount) => (a.outcome < b.outcome ? -1 : a.outcome > b.outcome ? 1 : 0));

  const report: FuzzReport = {
    ok: faults.length === 0,
    code: faults.length === 0 ? "fuzzed" : "crash",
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
  return { kind: "report", report };
}
