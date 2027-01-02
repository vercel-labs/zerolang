/**
 * Focused per-command help (`zero <cmd> --help`, `zero <cmd> -h`, `zero help <cmd>`).
 *
 * Extracts the matching block(s) from the top-level `USAGE` text and pairs them with the
 * command's accepted flags so callers inspect one command (~200-400 B) without dumping the
 * full multi-kilobyte `zero --help` reference or failing with `<cmd> has no flag --help`.
 */
import { ALL_COMMANDS, USAGE } from "./commands.ts";
import { knownFlagsFor } from "./command-flags.ts";

const EXIT_OK = 0;
const EXIT_USAGE = 2;

export type CommandHelpReply = {
  status: number;
  stdout: string;
  stderr: string;
};

/** Aliases mapped to their canonical command name in `USAGE`. */
const COMMAND_ALIASES: ReadonlyMap<string, string> = new Map<string, string>([
  ["init", "create"],
  ["read", "observe"],
]);

/** Commands that take a second-word subcommand in `USAGE` / `COMMAND_FLAGS`. */
const TWO_WORD_SUBCOMMANDS: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  ["catalog", ["validate", "verify", "search", "show", "place"]],
  ["offset", ["propose"]],
  ["skills", ["list", "get", "path"]],
  ["coverage", ["report", "show", "export", "merge"]],
]);

/** Commands that parse flags in their own argument loops instead of `COMMAND_FLAGS`. */
const SELF_CHECKED_FLAGS: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  [
    "run-leaf",
    [
      "code", "code-hex", "file", "elf", "symbol", "symbol-va", "abi", "signature",
      "caller-stack-bytes", "max-leaf-bytes", "u64-arg", "target", "profile", "stdin", "stdin-hex",
      "case", "cases", "source", "timeout-ms", "cpu-ms", "rss-bytes", "max-virtual-bytes",
      "cgroup-root", "stdout-cap", "break-offset", "watch-addr", "peek", "stack-words", "stack-bytes",
      "unverified", "allow-no-namespaces", "allow-advisory-rss", "timings", "compact", "no-compact",
    ],
  ],
  [
    "trace-leaf",
    [
      "code", "code-hex", "file", "elf", "symbol", "symbol-va", "abi", "signature",
      "caller-stack-bytes", "max-leaf-bytes", "u64-arg", "target", "profile", "stdin", "stdin-hex",
      "source", "max-steps", "predict", "timeout-ms", "cpu-ms", "rss-bytes",
      "max-virtual-bytes", "cgroup-root", "stdout-cap", "break-offset", "watch-addr",
      "peek", "stack-words", "stack-bytes",
      "unverified", "allow-no-namespaces", "allow-advisory-rss", "timings",
    ],
  ],
  [
    "run-elf",
    [
      "elf", "elf-mode", "project", "argv", "stdin", "stdin-hex", "fixture-dir",
      "output-dir", "allow-syscalls", "source", "max-bss-bytes", "max-code", "max-input",
      "stack-bytes", "timeout-ms", "cpu-ms", "rss-bytes", "max-virtual-bytes",
      "cgroup-root", "stdout-cap", "break-offset", "watch-addr", "unverified",
      "allow-no-namespaces", "allow-advisory-rss", "timings", "compact", "no-compact",
    ],
  ],
  [
    "fuzz",
    [
      "elf", "symbol", "symbol-va", "abi", "signature", "caller-stack-bytes", "max-leaf-bytes",
      "target", "profile", "project", "wasm", "invoke", "source", "stdin-seed", "argv", "fuzz-argv",
      "fixture-dir", "fuzz-file", "allow-syscalls", "elf-mode", "iterations", "seed",
      "show", "max-input", "max-bss-bytes", "max-code", "stack-bytes", "fuel",
      "max-memory", "max-depth", "timeout-ms", "cpu-ms", "rss-bytes",
      "max-virtual-bytes", "cgroup-root", "stdout-cap", "coverage", "coverage-dir",
      "no-shrink", "allow-advisory-rss", "allow-no-namespaces",
    ],
  ],
  [
    "trace",
    [
      "wasm", "hex", "invoke", "arg", "source", "stdin", "stdin-hex", "mem-write",
      "mem-dump", "max-steps", "fuel", "timeout-ms", "max-memory", "max-depth",
      "stack-top", "no-memory-events", "break-offset", "break-pc", "watch", "workers",
      "thread-plan", "schedule", "schedule-seed", "quantum", "ns-per-step",
      "detect-races", "abort-on-trap", "main-thread-no-wait",
    ],
  ],
  [
    "coverage",
    [
      "project", "counters", "range", "source", "format", "out", "listing-dir",
      "exclusions", "exclusions-policy", "scope", "context", "only-uncovered",
      "test-name", "min", "min-bytes", "min-insns", "min-branches", "min-routines",
      "min-lines", "max-excluded", "gate-require-passing-tests", "require-sealed",
      "allow-script-counters", "max-bss-bytes", "fuzz", "iterations", "seed", "wasm",
      "elf", "symbol", "symbol-va", "unverified", "match", "max-symbols", "run-elf",
      "elf-mode", "allow-syscalls", "step-from", "max-steps", "stdin-hex", "abi",
      "signature", "caller-stack-bytes", "max-leaf-bytes", "allow-no-namespaces",
      "allow-advisory-rss", "rss-bytes", "max-virtual-bytes", "cases", "target",
      "coverage-dir", "show", "with-proofs", "proof", "spec", "contract", "hints",
      "min-proved", "min-covered", "proved-out",
    ],
  ],
  ["mcp", []],
]);

/** Fallback one-line summaries for stable commands omitted from the top-level `USAGE` block. */
const FALLBACK_USAGE: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  ["host-features", ["  zero host-features [--json]             probe host ISA levels and runnable profiles"]],
  [
    "project-abi",
    [
      "  zero project-abi --project <dir> --abi <profile> [--compact | --no-compact]",
      "                                          switch the leaf ABI profile recorded in project.json",
    ],
  ],
  [
    "infer-contract",
    [
      "  zero infer-contract (--hex <hex> | --file <path> | --elf <path> --symbol <name>) [--target <id>] [--json]",
      "                                          infer a draft routine contract from verified bytes",
    ],
  ],
]);

/** Flags whose immediately following argument is free-form user text, not a CLI switch. */
const TEXT_VALUE_FLAGS: ReadonlySet<string> = new Set<string>([
  "--query",
  "--text",
  "--comment",
  "--q",
  "--match",
  "--stdin",
  "--arg",
  "--argv",
  "--leaf",
  "--hex",
  "--code-hex",
  "--stdin-hex",
  "--expected",
  "--new",
  "--case",
  "--id",
]);

/** Focused usage lines for commands not printed in top-level `USAGE`. */
const EXTRA_COMMAND_USAGE: ReadonlyMap<string, readonly string[]> = new Map<string, readonly string[]>([
  [
    "inspect-elf",
    [
      "  zero inspect-elf --elf <path> [--target <id>] [--match <substring>] [--symbol <name> [--symbol-va <va>]] [--abi <id>] [--profile <id>] [--caller-stack-bytes <n>] [--max-leaf-bytes <n>] [--max-symbols <n>] [--no-leaf-audit] [--require-hardening] [--compact | --no-compact] [--json]",
      "                                          four-tier read-only inspection of a foreign ELF64 binary (hardening, symbols, syscalls/PLT, leaf audit), exiting 1 when --require-hardening fails",
    ],
  ],
  [
    "wasm-patch-check",
    [
      "  zero wasm-patch-check --wasm <path> --fingerprint <path> [--replacement <path> --fallback-call-placeholder <idx>] [--target <id>] [--json]",
      "                                          verify a structural and offset fingerprint against a host .wasm module (read-only)",
    ],
  ],
  [
    "native-patch-check",
    [
      "  zero native-patch-check --elf <path> --symbol <name> (--replacement <hex-file> | --hex \"<bytes>\") [--placement in-place|new-segment] [--allow-direct-callers-only] [--symbol-va <va>] [--target <id>] [--profile <id>] [--abi <id>] [--signature <kind> --contract-justification \"<text>\"] [--clobber-basis <basis> --extra-clobbers <r1,r2,...> --clobber-justification \"<text>\"] [--struct-bounds <file.json>] [--compact | --no-compact] [--json]",
      "                                          read-only ELF64 leaf check (in-place or new-segment call-site retarget), empirical contract check, and manifest proposal",
    ],
  ],
  [
    "native-patch-fuzz",
    [
      "  zero native-patch-fuzz --elf <path> --manifest <path> --seed <u32> [--cases <n>] [--allow-reduced-cases] [--max-input <bytes>] [--require-namespaces] [--out <evidence.json>] [--compact | --no-compact] [--json]",
      "                                          run preregistered differential fuzz gate (orig vs new) and 100% CFG block-coverage check",
    ],
  ],
  [
    "native-patch-apply",
    [
      "  zero native-patch-apply --elf <path> --manifest <path> --out <path> [--receipt <path>] [--fuzz-evidence <path>] [--proof-evidence <path>] [--compact | --no-compact] [--json]",
      "                                          apply an author-committed native patch manifest with byte-for-byte re-derivation and 3-tier evidence enforcement",
    ],
  ],
  [
    "native-patch-revert",
    [
      "  zero native-patch-revert --elf <path> --manifest <path> --out <path> [--compact | --no-compact] [--json]",
      "                                          revert a Phase 1 patched ELF64 binary back to its exact input_binary_sha256",
    ],
  ],
  [
    "catalog dependents",
    [
      "  zero catalog dependents (--digest <sha256:...> | --id <domain/name[@ver]>) [--catalog-dir <dir>] [--compact | --no-compact | --json]",
      "                                          list direct and transitive catalog bundles depending on a bundle or digest",
    ],
  ],
]);

function isKnownTopCommand(cmd: string): boolean {
  if (cmd.startsWith("--") || cmd === "") return false;
  if (COMMAND_ALIASES.has(cmd)) return true;
  if (ALL_COMMANDS.indexOf(cmd) >= 0) return true;
  if (EXTRA_COMMAND_USAGE.has(cmd)) return true;
  return false;
}

function hasHelpSwitch(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const tok = args[i] as string;
    if (tok === "--") return false;
    if (TEXT_VALUE_FLAGS.has(tok)) {
      i += 1;
      continue;
    }
    if (tok === "--help" || tok === "-h") {
      return true;
    }
  }
  return false;
}

function firstNonFlagArg(args: readonly string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    const tok = args[i] as string;
    if (tok.startsWith("-")) continue;
    return tok;
  }
  return null;
}

function extractUsageBlocks(prefix: string): string[] {
  const lines = USAGE.split("\n");
  const out: string[] = [];
  let capturing = false;
  const headerPrefix = "  zero " + prefix;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.startsWith("  zero ")) {
      const rest = line.slice(headerPrefix.length);
      if (line.startsWith(headerPrefix) && (rest.length === 0 || rest.startsWith(" "))) {
        capturing = true;
        out.push(line);
      } else {
        capturing = false;
      }
      continue;
    }
    if (capturing) {
      if (line.startsWith("    ")) {
        out.push(line);
      } else {
        capturing = false;
      }
    }
  }
  if (out.length === 0) {
    const extra = EXTRA_COMMAND_USAGE.get(prefix);
    if (extra !== undefined) {
      for (let i = 0; i < extra.length; i++) out.push(extra[i] as string);
    }
  }
  return out;
}

function flagsForKey(key: string): string[] {
  const fromTable = knownFlagsFor(key);
  if (fromTable !== null) {
    const out: string[] = [];
    for (let i = 0; i < fromTable.length; i++) {
      out.push("--" + (fromTable[i] as string));
    }
    out.push("--json");
    return out;
  }
  const selfChecked = SELF_CHECKED_FLAGS.get(key);
  if (selfChecked !== undefined) {
    const out: string[] = [];
    for (let i = 0; i < selfChecked.length; i++) {
      out.push("--" + (selfChecked[i] as string));
    }
    if (key !== "mcp") out.push("--json");
    return out;
  }
  const space = key.indexOf(" ");
  if (space > 0) {
    return flagsForKey(key.slice(0, space));
  }
  return [];
}

function formatCommandHelp(displayKey: string, lookupKey: string, wantsJson: boolean): CommandHelpReply {
  let blocks = extractUsageBlocks(lookupKey);
  if (blocks.length === 0) {
    const space = lookupKey.indexOf(" ");
    if (space > 0) {
      blocks = extractUsageBlocks(lookupKey.slice(0, space));
    }
  }
  if (blocks.length === 0) {
    const fallback = FALLBACK_USAGE.get(lookupKey);
    if (fallback !== undefined) {
      blocks = [...fallback];
    }
  }
  const flags = flagsForKey(lookupKey);
  if (wantsJson) {
    const trimmedUsage: string[] = [];
    for (let i = 0; i < blocks.length; i++) {
      trimmedUsage.push((blocks[i] as string).trim());
    }
    return {
      status: EXIT_OK,
      stdout: JSON.stringify({ ok: true, command: displayKey, usage: trimmedUsage, flags }) + "\n",
      stderr: "",
    };
  }
  const outLines: string[] = [];
  if (displayKey !== lookupKey) {
    outLines.push(`zero ${displayKey} (alias of zero ${lookupKey})`);
  }
  for (let i = 0; i < blocks.length; i++) {
    outLines.push(blocks[i] as string);
  }
  if (flags.length > 0) {
    outLines.push("Flags: " + flags.join(", "));
  }
  if (
    lookupKey === "catalog" ||
    lookupKey === "catalog search" ||
    lookupKey === "catalog show" ||
    lookupKey === "catalog place" ||
    lookupKey === "catalog dependents"
  ) {
    outLines.push(
      "Catalog discovery (when --catalog-dir is omitted): ZERO_CATALOG_DIR, beside binary, checkout catalog/, or ~/.zerolang/catalog.",
    );
  }
  return {
    status: EXIT_OK,
    stdout: outLines.join("\n") + "\n",
    stderr: "",
  };
}

/**
 * Checks whether `argv` asks for focused help on a specific command:
 * - `zero <cmd> [--help | -h] [--json]`
 * - `zero <cmd> <subcmd> [--help | -h] [--json]`
 * - `zero help <cmd> [<subcmd>] [--json]`
 *
 * Returns `null` when `argv` is not a per-command help request (or when `<cmd>` is unknown
 * in `<cmd> --help`, letting normal unknown-command handling reject it with exit 2).
 */
export function maybeRunCommandHelp(argv: readonly string[]): CommandHelpReply | null {
  if (argv.length < 4) return null;
  const first = argv[2] as string;
  const rest = argv.slice(3);
  const wantsJson = rest.indexOf("--json") >= 0;

  if (first === "help") {
    const target = firstNonFlagArg(rest);
    if (target === null) return null;
    if (!isKnownTopCommand(target)) {
      return {
        status: EXIT_USAGE,
        stdout: "",
        stderr: JSON.stringify({ ok: false, error: "unknown-command", message: "unknown command: " + target }) + "\n",
      };
    }
    const canonical = COMMAND_ALIASES.get(target) ?? target;
    const afterTarget: string[] = [];
    let skipped = false;
    for (let i = 0; i < rest.length; i++) {
      const tok = rest[i] as string;
      if (!skipped && tok === target) {
        skipped = true;
        continue;
      }
      afterTarget.push(tok);
    }
    const sub = firstNonFlagArg(afterTarget);
    const validSubs = TWO_WORD_SUBCOMMANDS.get(canonical);
    if (sub !== null && validSubs !== undefined && validSubs.indexOf(sub) >= 0) {
      const key = canonical + " " + sub;
      return formatCommandHelp(key, key, wantsJson);
    }
    return formatCommandHelp(target, canonical, wantsJson);
  }

  if (!isKnownTopCommand(first)) return null;
  if (!hasHelpSwitch(rest)) return null;

  const canonical = COMMAND_ALIASES.get(first) ?? first;
  const sub = firstNonFlagArg(rest);
  const validSubs = TWO_WORD_SUBCOMMANDS.get(canonical);
  if (sub !== null && validSubs !== undefined && validSubs.indexOf(sub) >= 0) {
    const key = canonical + " " + sub;
    return formatCommandHelp(key, key, wantsJson);
  }
  return formatCommandHelp(first, canonical, wantsJson);
}
