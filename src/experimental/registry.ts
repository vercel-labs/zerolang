/**
 * The experimental command surface.
 *
 * An experiment is a command that ships in the binary and answers only when the caller
 * opts in. Without the opt-in the command line is the one it was before experiments
 * existed: `--help`, `--version`, `ALL_COMMANDS`, and `EVALUATOR_COMMANDS` are
 * unchanged, and an experimental command is an unknown command.
 *
 * Opt in with `--experimental=<name>`, given before or after the command, repeated, or
 * with several names in one comma list, or with `ZERO_EXPERIMENTAL`. Both sources merge,
 * empty items are ignored, and there is no wildcard: a name the registry does not hold is
 * a usage error.
 *
 * `src/cli.ts` is the only module outside this directory that imports this file. An
 * experiment sits in `src/experimental/<name>/`, imports types from here, and is reached
 * through a static import below: `scriptc build --strict` compiles the whole graph, so a
 * computed import has no build to point at.
 */
import { ALL_COMMANDS, NAME, USAGE, VERSION } from "../cli/commands.ts";
import { CLOBBERS_FEATURE } from "./clobbers/index.ts";

/** Exit status for a usage error, the same one the stable commands use. */
const EXIT_USAGE = 2;

/** Column where a help line's summary starts. */
const HELP_COLUMN = 44;

/** The flag that names the experimental features to turn on. */
export const EXPERIMENTAL_FLAG = "--experimental";

/** The environment variable that names the same features. */
export const EXPERIMENTAL_ENV = "ZERO_EXPERIMENTAL";

/**
 * What an experimental command reports. The framework prints it, so every experimental
 * command keeps the CLI contract: a report on stdout, one JSON error on stderr, and an
 * exit status of 0, 1, or 2.
 */
export type ExperimentalResult = {
  /** The exit status the command ends with. */
  status: number;
  /**
   * The JSON report, printed on one line with `"experimental": "<name>"` added. The
   * framework owns that field, so a command cannot leave it out.
   */
  report: ExperimentalObject | null;
  /**
   * Pre-serialized JSON object report when a command serializes a typed shape directly.
   * Printed on one line with `"experimental": "<name>"` added by the framework.
   */
  json?: string | null;
  /** Text printed on stdout when there is no report. */
  text: string | null;
  /** Text printed on stderr when the run fails. */
  error: string;
};

/** A value a report can hold. */
export type ExperimentalValue =
  | string
  | number
  | boolean
  | null
  | readonly ExperimentalValue[]
  | ExperimentalObject;

/** A JSON object a report is made of. */
export type ExperimentalObject = { readonly [key: string]: ExperimentalValue };

/** One command an experiment adds, run as `zero <name>`. */
export type ExperimentalCommand = {
  name: string;
  /** One line for the `Experimental:` section of the help. */
  summary: string;
  /** Runs the command with the arguments that follow its name. Writes nothing. */
  run: (args: readonly string[]) => ExperimentalResult;
  /** Optional asynchronous entry point for commands that spawn concurrent child processes. */
  runAsync?: (args: readonly string[]) => Promise<ExperimentalResult>;
};

/** One experiment: a name to opt in with, and the commands it adds. */
export type ExperimentalFeature = {
  name: string;
  /** One line for `--help --json`. */
  summary: string;
  commands: readonly ExperimentalCommand[];
  /**
   * Optional flag-gated handler for extending an existing command when this feature is on.
   * Returns null when the command line does not request the extension.
   */
  intercept?: (command: string, args: readonly string[]) => ExperimentalResult | null;
};

/**
 * Every experiment this build can run.
 *
 * Add one with a static import of `./<name>/index.ts` and a literal entry here. There is
 * no dynamic discovery and no wildcard name: an experiment that is not in this list
 * cannot be turned on.
 */
export const EXPERIMENTAL_FEATURES: readonly ExperimentalFeature[] = [
  CLOBBERS_FEATURE,
];

/**
 * Former experimental feature names that graduated to the main CLI and are accepted as
 * deprecated no-ops for one release cycle.
 */
export const DEPRECATED_EXPERIMENTAL_FEATURES: ReadonlyMap<string, string> = new Map<string, string>([
  ["prove", "warning: --experimental=prove is deprecated. Prove commands are now on the main CLI.\n"],
]);

function usageLine(message: string): string {
  return JSON.stringify({ ok: false, code: "usage", message });
}

/** The feature with this name, or null. */
export function findFeature(
  features: readonly ExperimentalFeature[],
  name: string,
): ExperimentalFeature | null {
  for (const feature of features) {
    if (feature.name === name) {
      return feature;
    }
  }
  return null;
}

/**
 * The names in a comma list: trimmed, with empty items dropped and repeats kept once,
 * in the order they first appear.
 */
function splitNames(text: string): string[] {
  const names: string[] = [];
  for (const piece of text.split(",")) {
    const name = piece.trim();
    if (name !== "" && names.indexOf(name) < 0) {
      names.push(name);
    }
  }
  return names;
}

/**
 * The command line with the `--experimental` tokens removed, and the features that
 * opt-in names. A failure carries the JSON line to print on stderr.
 */
export type ExperimentalSetup =
  | { ok: true; argv: readonly string[]; features: readonly ExperimentalFeature[]; warnings?: readonly string[] }
  | { ok: false; error: string };

/** Standalone boolean flags that take no value argument. Every other `--flag` consumes the next token as its value. */
const BOOLEAN_FLAGS: readonly string[] = [
  "--help",
  "--version",
  "--json",
  "--timings",
  "--unverified",
  "--allow-no-namespaces",
  "--no-memory-events",
  "--no-shrink",
  "--no-simd",
  "--fuzz-argv",
  "--flow",
  "--executable",
  "--with-proofs",
  "--with-disasm",
  "--raw",
  "--all",
  "--check",
  "--fix-sizes",
  "--no-decode",
  "--full",
  "--require-guard-gaps",
  "--require-namespaces",
  "--require-padded",
  "--assume-leaf-abi",
  "--worker-only",
  "--list-templates",
  "--strict",
  "--verbose",
  "--quiet",
  "--require-sealed",
  "--coverage",
  "--fuzz",
  "--gate-require-passing-tests",
  "--only-uncovered",
  "--allow-script-counters",
  "--seatbelt",
  "--compact",
  "--no-compact",
];

function isBooleanFlag(token: string): boolean {
  return BOOLEAN_FLAGS.indexOf(token) >= 0;
}

/**
 * Reads the `--experimental` tokens out of `argv` and merges them with `envValue`, then
 * checks every name against the registry. The returned command line keeps the program
 * and every argument that is not the flag, in order, so a caller that opted in sees the
 * same arguments a caller that did not. Tokens after `--` and values belonging to
 * value-taking options (such as `--argv`) are never inspected or stripped.
 */
export function prepareExperimental(
  argv: readonly string[],
  envValue: string | undefined,
  registry: readonly ExperimentalFeature[],
): ExperimentalSetup {
  const kept: string[] = [];
  const requested: string[] = [];
  let afterDoubleDash = false;
  let expectValue = false;
  for (let position = 0; position < argv.length; position += 1) {
    const token = argv[position] as string;
    // The first two entries name the program, not the command.
    if (position < 2) {
      kept.push(token);
      continue;
    }
    if (afterDoubleDash) {
      kept.push(token);
      continue;
    }
    if (expectValue) {
      kept.push(token);
      expectValue = false;
      continue;
    }
    if (token === "--") {
      kept.push(token);
      afterDoubleDash = true;
      continue;
    }
    if (token === EXPERIMENTAL_FLAG) {
      return {
        ok: false,
        error: usageLine(EXPERIMENTAL_FLAG + " needs a value: " + EXPERIMENTAL_FLAG + "=<name>"),
      };
    }
    if (token.startsWith(EXPERIMENTAL_FLAG + "=")) {
      for (const name of splitNames(token.slice(EXPERIMENTAL_FLAG.length + 1))) {
        if (requested.indexOf(name) < 0) {
          requested.push(name);
        }
      }
      continue;
    }
    kept.push(token);
    if (token.startsWith("--") && token.indexOf("=") < 0 && !isBooleanFlag(token)) {
      expectValue = true;
    }
  }
  if (envValue !== undefined) {
    for (const name of splitNames(envValue)) {
      if (requested.indexOf(name) < 0) {
        requested.push(name);
      }
    }
  }
  const warnings: string[] = [];
  for (const name of requested) {
    if (findFeature(registry, name) !== null) {
      continue;
    }
    const deprecated = DEPRECATED_EXPERIMENTAL_FEATURES.get(name);
    if (deprecated !== undefined) {
      warnings.push(deprecated);
      continue;
    }
    return { ok: false, error: usageLine("unknown experimental feature: " + name) };
  }
  // Registry order, so the help reads the same whatever order the names came in.
  const features: ExperimentalFeature[] = [];
  for (const feature of registry) {
    if (requested.indexOf(feature.name) >= 0) {
      features.push(feature);
    }
  }
  return warnings.length > 0 ? { ok: true, argv: kept, features, warnings } : { ok: true, argv: kept, features };
}

/** The command word: the first argument after the program. */
export function commandOf(argv: readonly string[]): string {
  return argv.length > 2 ? (argv[2] as string) : "";
}

/** True when the command line asks for the help message. */
export function wantsHelp(argv: readonly string[]): boolean {
  const command = commandOf(argv);
  if (command === "--help" || command === "-h") return true;
  if (command === "help") {
    return argv.length === 3 || (argv.length === 4 && argv[3] === "--json");
  }
  return false;
}

/** What an experimental command printed, and the status it ended with. */
export type ExperimentalRun = {
  /** False when no active feature owns the command, so the stable commands decide. */
  handled: boolean;
  status: number;
  stdout: string;
  stderr: string;
};

function line(text: string): string {
  return text.endsWith("\n") ? text : text + "\n";
}

/**
 * The report on one line with the feature name added.
 *
 * The field is spliced into the serialized object instead of spread into a copy: a copy of
 * an index-signature object has no static type, and `scriptc --strict` compiles a function
 * that makes one to its dynamic tier. `JSON.stringify` writes the closing brace last for
 * every object, so the splice lands before the last character and the result is the same
 * object with one more key at the end.
 */
function stampJsonLine(text: string, feature: string): string {
  const trimmed = text.trimEnd();
  const body = trimmed.slice(0, trimmed.length - 1);
  const separator = body === "{" ? "" : ",";
  return body + separator + JSON.stringify("experimental") + ":" + JSON.stringify(feature) + "}\n";
}

function reportLine(report: ExperimentalObject, feature: string): string {
  return stampJsonLine(JSON.stringify(report), feature);
}

function finishExperimentalResult(result: ExperimentalResult, featureName: string): ExperimentalRun {
  let stdout = "";
  if (result.report !== null) {
    stdout = reportLine(result.report, featureName);
  } else if (result.json !== undefined && result.json !== null) {
    stdout = stampJsonLine(result.json, featureName);
  } else if (result.text !== null) {
    stdout = line(result.text);
  }
  return {
    handled: true,
    status: result.status,
    stdout,
    stderr: result.error === "" ? "" : line(result.error),
  };
}

/**
 * Runs the command an active feature owns, if any. The report goes out on one line with
 * the feature name added, which is the whole of the experimental JSON contract.
 */
export function experimentalRun(
  argv: readonly string[],
  features: readonly ExperimentalFeature[],
): ExperimentalRun {
  const command = commandOf(argv);
  const rest = argv.slice(3);
  for (const feature of features) {
    for (const candidate of feature.commands) {
      if (candidate.name !== command) {
        continue;
      }
      return finishExperimentalResult(candidate.run(rest), feature.name);
    }
    if (feature.intercept !== undefined) {
      const intercepted = feature.intercept(command, rest);
      if (intercepted !== null) {
        return finishExperimentalResult(intercepted, feature.name);
      }
    }
  }
  return { handled: false, status: 0, stdout: "", stderr: "" };
}

export async function experimentalRunAsync(
  argv: readonly string[],
  features: readonly ExperimentalFeature[],
): Promise<ExperimentalRun> {
  const command = commandOf(argv);
  const rest = argv.slice(3);
  for (const feature of features) {
    for (const candidate of feature.commands) {
      if (candidate.name !== command) {
        continue;
      }
      const res = candidate.runAsync !== undefined ? await candidate.runAsync(rest) : candidate.run(rest);
      return finishExperimentalResult(res, feature.name);
    }
    if (feature.intercept !== undefined) {
      const intercepted = feature.intercept(command, rest);
      if (intercepted !== null) {
        return finishExperimentalResult(intercepted, feature.name);
      }
    }
  }
  return { handled: false, status: 0, stdout: "", stderr: "" };
}

function spaces(count: number): string {
  return " ".repeat(count > 0 ? count : 0);
}

function commandLine(command: ExperimentalCommand): string {
  const head = "  " + NAME + " " + command.name;
  const pad = HELP_COLUMN - head.length;
  return head + spaces(pad > 1 ? pad : 2) + command.summary;
}

/** The `Experimental:` section the help message ends with. */
export function experimentalSection(features: readonly ExperimentalFeature[]): string {
  const lines: string[] = ["Experimental:"];
  for (const feature of features) {
    for (const command of feature.commands) {
      lines.push(commandLine(command));
    }
  }
  lines.push("");
  lines.push("Experimental commands may change or be removed without a major version change.");
  return lines.join("\n");
}

/** One entry of the `experimental` array in `--help --json`. */
export type ExperimentalEntry = {
  name: string;
  summary: string;
  commands: readonly string[];
};

export function experimentalEntries(
  features: readonly ExperimentalFeature[],
): ExperimentalEntry[] {
  const entries: ExperimentalEntry[] = [];
  for (const feature of features) {
    const commands: string[] = [];
    for (const command of feature.commands) {
      commands.push(command.name);
    }
    entries.push({ name: feature.name, summary: feature.summary, commands });
  }
  return entries;
}

/** The help message an opted-in caller gets, and the status it exits with. */
export type ExperimentalHelp = {
  status: number;
  stdout: string;
};

/**
 * The help message with the experimental features added: an `Experimental:` section in
 * the text form, and an `experimental` array beside the unchanged `commands` in the JSON
 * form. The stable command list itself does not change.
 */
export function experimentalHelp(
  argv: readonly string[],
  features: readonly ExperimentalFeature[],
): ExperimentalHelp {
  if (argv.indexOf("--json") >= 0) {
    return {
      status: 0,
      stdout:
        JSON.stringify({
          name: NAME,
          version: VERSION,
          commands: ALL_COMMANDS,
          experimental: experimentalEntries(features),
        }) + "\n",
    };
  }
  return { status: 0, stdout: USAGE + "\n\n" + experimentalSection(features) + "\n" };
}

/** The exit status a usage error ends with. */
export const EXPERIMENTAL_USAGE_STATUS = EXIT_USAGE;
