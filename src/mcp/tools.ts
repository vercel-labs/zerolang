/**
 * Declarative tool registry, JSON Schemas, and argument translation for `zero mcp`.
 *
 * Exposes seven read-only CLI tools to agents:
 *   - `zero_verify`
 *   - `zero_prove`
 *   - `zero_test`
 *   - `zero_lint`
 *   - `zero_offset_propose`
 *   - `zero_hex_index_search`
 *   - `zero_hex_index_slice`
 *
 * Every input schema sets `additionalProperties: false`. Every value-bearing flag is
 * joined with `--flag=value` so flag-shaped strings can never be parsed as extra flags.
 * Side-effecting or arbitrary-execution CLI flags (`--scripts`, `--dir`, `--timeout-ms`
 * on `test`, and `--emit-smt2`, `--clear-cache`, `--cache-dir` on `prove`) are excluded.
 *
 * This module imports nothing from `src/experimental/`. Experimental tools pass
 * `--experimental=<name>` to the spawned child process instead.
 */
import {
  ANATOMY_ARCHS,
  CATALOG_TARGET_VALUES,
  CLI_TARGET_VALUES,
  CT_MODEL_IDS,
  PROOF_TARGETS,
} from "../arch/targets.ts";
import type { JsonObject, JsonValue } from "./protocol.ts";

export const TOOL_PREFIX = "zero_";

export type McpOptionKind = "string" | "integer" | "boolean" | "string-array";

export type McpOptionSpec = {
  /** CLI flag name without leading `--`. */
  readonly flag: string;
  /** JSON property name (hyphens replaced with underscores). */
  readonly prop: string;
  readonly kind: McpOptionKind;
  readonly required?: boolean;
  readonly description: string;
  readonly enumValues?: readonly string[];
  readonly minimum?: number;
  readonly maximum?: number;
  readonly defaultValue?: boolean | number;
  /** Experimental feature required when this option is supplied. */
  readonly triggersExperimental?: string;
};

export type McpToolSpec = {
  /** Tool suffix before `zero_` prefix, hyphen-separated. */
  readonly name: string;
  /** Human-readable title matching the CLI invocation. */
  readonly title: string;
  /** Fixed CLI words placed before flag arguments (e.g. `["offset", "propose", "--json"]`). */
  readonly argv: readonly string[];
  /** Experimental feature name required by this command, or null for stable commands. */
  readonly experimental: string | null;
  readonly description: string;
  readonly options: readonly McpOptionSpec[];
};

const LAYOUT_VALUES: readonly string[] = ["envelope", "standalone"];
const HARDENING_POLICY_VALUES: readonly string[] = ["optional", "required"];
const PROVE_TARGET_VALUES: readonly string[] = PROOF_TARGETS;
const PROVE_ARCH_VALUES: readonly string[] = ANATOMY_ARCHS;
const PROVE_MODE_VALUES: readonly string[] = ["full", "functional", "side-channel"];
const PROVE_CT_MODEL_VALUES: readonly string[] = CT_MODEL_IDS;
const PROVE_SOLVER_VALUES: readonly string[] = ["auto", "none", "z3", "bitwuzla", "portfolio"];
const FULL_TARGET_VALUES: readonly string[] = CLI_TARGET_VALUES;
const HEX_INDEX_TARGET_VALUES: readonly string[] = CLI_TARGET_VALUES;

/** The seven tools `zero mcp` exposes, in declaration order. */
export const MCP_TOOLS: readonly McpToolSpec[] = [
  {
    name: "verify",
    title: "zero verify",
    argv: ["verify"],
    experimental: null,
    description:
      "Verify a whole zerolang project read-only: ELF64 container rules, every authored range against its ISA profile, placed catalog bundles, exceptions.json and @unsafe markers, and optional hex source lint.",
    options: [
      {
        flag: "project",
        prop: "project",
        kind: "string",
        required: true,
        description: "Path to the project directory to verify",
      },
      {
        flag: "source",
        prop: "source",
        kind: "string",
        description: "Optional .hex source file for @unsafe reconciliation and lint",
      },
      {
        flag: "range",
        prop: "range",
        kind: "string",
        description: "Range id associated with source",
      },
      {
        flag: "layout",
        prop: "layout",
        kind: "string",
        enumValues: LAYOUT_VALUES,
        description: "ELF64 layout mode (default: envelope)",
      },
      {
        flag: "max-bss-bytes",
        prop: "max_bss_bytes",
        kind: "integer",
        minimum: 1_048_576,
        maximum: 268_435_456,
        description: "Upper bound on ELF64 .bss size in bytes",
      },
      {
        flag: "cet",
        prop: "cet",
        kind: "string",
        enumValues: HARDENING_POLICY_VALUES,
        description: "x86-64 CET PT_GNU_PROPERTY and endbr64 policy (default: optional)",
      },
      {
        flag: "bti-pac",
        prop: "bti_pac",
        kind: "string",
        enumValues: HARDENING_POLICY_VALUES,
        description: "AArch64 BTI and PAC PT_GNU_PROPERTY policy (default: optional)",
      },
      {
        flag: "indirect-targets",
        prop: "indirect_targets",
        kind: "string",
        description: "Comma-separated virtual addresses allowed as indirect jump or call targets",
      },
      {
        flag: "require-guard-gaps",
        prop: "require_guard_gaps",
        kind: "boolean",
        defaultValue: false,
        description: "Require 4 KiB unmapped guard gaps between ELF64 loadable segments",
      },
      {
        flag: "memory-subregions",
        prop: "memory_subregions",
        kind: "string",
        description: "Inline WebAssembly linear memory subregions specification",
      },
      {
        flag: "memory-subregions-file",
        prop: "memory_subregions_file",
        kind: "string",
        description: "Path to a JSON file defining WebAssembly linear memory subregions",
      },
      {
        flag: "full",
        prop: "full",
        kind: "boolean",
        defaultValue: false,
        description: "Force full re-verification of every range instead of receipt-backed caching",
      },
    ],
  },
  {
    name: "prove",
    title: "zero prove",
    argv: ["prove"],
    experimental: "prove",
    description:
      "Run SMT functional-correctness and constant-time side-channel proofs for a zerolang-spec-v1 specification over linux-x86_64, linux-aarch64, wasm32, or wasm64 machine code (backed by --experimental=prove).",
    options: [
      {
        flag: "target",
        prop: "target",
        kind: "string",
        enumValues: PROVE_TARGET_VALUES,
        description: "Target architecture (default: linux-x86_64)",
      },
      {
        flag: "hex",
        prop: "hex",
        kind: "string",
        description: "Path to a .hex file (required unless dir or wasm is provided)",
      },
      {
        flag: "wasm",
        prop: "wasm",
        kind: "string",
        description: "Path to a binary .wasm module for target wasm32 or wasm64",
      },
      {
        flag: "wasm-features",
        prop: "wasm_features",
        kind: "string",
        description: "Comma-separated opt-in WebAssembly features for wasm targets (e.g. tail-call)",
      },
      {
        flag: "func",
        prop: "func",
        kind: "string",
        description: "Exported function name or index (required for target wasm32 or wasm64)",
      },
      {
        flag: "offset",
        prop: "offset",
        kind: "string",
        description: "Byte start offset inside hex in decimal or 0x hex (native targets)",
      },
      {
        flag: "length",
        prop: "length",
        kind: "string",
        description: "Byte length of the routine slice inside hex in decimal or 0x hex (native targets)",
      },
      {
        flag: "spec",
        prop: "spec",
        kind: "string",
        description: "Path to a zerolang-spec-v1 JSON file (required unless dir is provided)",
      },
      {
        flag: "contract",
        prop: "contract",
        kind: "string",
        description: "Path to a zerolang-contract-v1 JSON file",
      },
      {
        flag: "hints",
        prop: "hints",
        kind: "string",
        description: "Path to a zerolang-proof-hints-v1 JSON file",
      },
      {
        flag: "dir",
        prop: "dir",
        kind: "string",
        description: "Directory for anatomy or bundle auto-discovery of hex, spec, contract, and hints",
      },
      {
        flag: "arch",
        prop: "arch",
        kind: "string",
        enumValues: PROVE_ARCH_VALUES,
        description: "Architecture subdirectory name for dir auto-discovery",
      },
      {
        flag: "routine",
        prop: "routine",
        kind: "string",
        description: "Routine name for dir auto-discovery",
      },
      {
        flag: "profile",
        prop: "profile",
        kind: "string",
        description: "Static verifier ISA profile id",
      },
      {
        flag: "mode",
        prop: "mode",
        kind: "string",
        enumValues: PROVE_MODE_VALUES,
        description: "Proof mode (default: full)",
      },
      {
        flag: "ct-model",
        prop: "ct_model",
        kind: "string",
        enumValues: PROVE_CT_MODEL_VALUES,
        description: "Constant-time latency model",
      },
      {
        flag: "solver",
        prop: "solver",
        kind: "string",
        enumValues: PROVE_SOLVER_VALUES,
        description: "SMT solver selection (default: auto)",
      },
      {
        flag: "crosscheck-solver",
        prop: "crosscheck_solver",
        kind: "boolean",
        defaultValue: false,
        description: "Run both z3 and bitwuzla on eligible queries and fail closed on disagreement",
      },
      {
        flag: "timeout-ms",
        prop: "timeout_ms",
        kind: "integer",
        minimum: 100,
        maximum: 60_000,
        description: "Per-VC cumulative solver wall-clock timeout in milliseconds (default: 15000)",
      },
      {
        flag: "rlimit",
        prop: "rlimit",
        kind: "integer",
        minimum: 1,
        maximum: 100_000_000,
        description: "Deterministic per-query solver resource limit",
      },
      {
        flag: "jobs",
        prop: "jobs",
        kind: "integer",
        minimum: 1,
        maximum: 32,
        description: "Maximum solver queries in flight at once",
      },
      {
        flag: "no-cache",
        prop: "no_cache",
        kind: "boolean",
        defaultValue: false,
        description: "Bypass reading and writing the local proof cache",
      },
      {
        flag: "cache-max-mb",
        prop: "cache_max_mb",
        kind: "integer",
        minimum: 1,
        maximum: 10_240,
        description: "Maximum proof cache size in MiB (default: 100)",
      },
      {
        flag: "no-persistent-z3",
        prop: "no_persistent_z3",
        kind: "boolean",
        defaultValue: false,
        description: "Spawn a fresh z3 process per query instead of reusing a persistent worker",
      },
      {
        flag: "smt-only",
        prop: "smt_only",
        kind: "boolean",
        defaultValue: false,
        description: "Skip static verifier checks on linux-x86_64 and prove memory bounds in SMT",
      },
      {
        flag: "fragment-exit",
        prop: "fragment_exit",
        kind: "string-array",
        description: "Signed byte offsets treated as fragment exits on linux-x86_64",
      },
    ],
  },
  {
    name: "test",
    title: "zero test",
    argv: ["test"],
    experimental: null,
    description:
      "Authenticate a project's current revision receipt, verify every range, and execute its declarative tests/public.json cases in the isolated guest runner or built-in emulator.",
    options: [
      {
        flag: "project",
        prop: "project",
        kind: "string",
        required: true,
        description: "Path to the project directory to verify and test",
      },
      {
        flag: "range",
        prop: "range",
        kind: "string",
        description: "Range id to enter for public test cases (defaults to the first range)",
      },
    ],
  },
  {
    name: "lint",
    title: "zero lint",
    argv: ["lint"],
    experimental: null,
    description:
      "Run read-only checks on a .hex file: byte rulers, branch targets, instruction comments, high-byte register traps, and encoding advisories. Pass scope to filter output to one routine, label, line range, or byte range while still checking the full file.",
    options: [
      {
        flag: "file",
        prop: "file",
        kind: "string",
        required: true,
        description: "Path to the .hex source file to lint",
      },
      {
        flag: "base",
        prop: "base",
        kind: "string",
        description: "Ruler origin offset in decimal or 0x hex",
      },
      {
        flag: "target",
        prop: "target",
        kind: "string",
        enumValues: FULL_TARGET_VALUES,
        description: "Target architecture (default: linux-x86_64)",
      },
      {
        flag: "wasm-features",
        prop: "wasm_features",
        kind: "string",
        description: "Comma-separated opt-in WebAssembly features for wasm targets (e.g. tail-call)",
      },
      {
        flag: "scope",
        prop: "scope",
        kind: "string",
        description:
          "Optional scope filter: routine name, lines:10..50, L10..L50, or 0x1100..0x1234",
      },
    ],
  },
  {
    name: "offset-propose",
    title: "zero offset propose",
    argv: ["offset", "propose", "--json"],
    experimental: null,
    description:
      "Read-only displacement calculator for a length-changing byte replacement in a project range (project + range) or a .hex file (file). Reports broken branch, call, and RIP-relative displacements, updated bytes, diff, and suggested CLI commands without writing any bytes.",
    options: [
      {
        flag: "project",
        prop: "project",
        kind: "string",
        description: "Project directory (use with range, mutually exclusive with file)",
      },
      {
        flag: "range",
        prop: "range",
        kind: "string",
        description: "Range id inside project (required when project is given)",
      },
      {
        flag: "file",
        prop: "file",
        kind: "string",
        description: "Path to a .hex file (mutually exclusive with project)",
      },
      {
        flag: "at",
        prop: "at",
        kind: "string",
        required: true,
        description: "Non-negative byte offset of the span to replace, in decimal or 0x hex",
      },
      {
        flag: "expected",
        prop: "expected",
        kind: "string",
        required: true,
        description: "Expected hex byte pairs at offset at (empty string to insert bytes)",
      },
      {
        flag: "new",
        prop: "new",
        kind: "string",
        required: true,
        description: "Replacement hex byte pairs of any length (empty string to delete bytes)",
      },
      {
        flag: "target",
        prop: "target",
        kind: "string",
        enumValues: FULL_TARGET_VALUES,
        description: "Target architecture override for file mode or validation against project target",
      },
      {
        flag: "wasm-features",
        prop: "wasm_features",
        kind: "string",
        description: "Comma-separated opt-in WebAssembly features for wasm targets (e.g. tail-call)",
      },
    ],
  },
  {
    name: "hex-index-search",
    title: "zero search",
    argv: ["search"],
    experimental: null,
    description:
      "Read-only structured search over a .hex file without loading the full file into context. Supply at least one filter. Multiple filters combine with logical AND.",
    options: [
      {
        flag: "file",
        prop: "file",
        kind: "string",
        required: true,
        description: "Path to the .hex source file to search",
      },
      {
        flag: "target",
        prop: "target",
        kind: "string",
        enumValues: HEX_INDEX_TARGET_VALUES,
        description: "Target architecture (default: linux-x86_64)",
      },
      {
        flag: "wasm-features",
        prop: "wasm_features",
        kind: "string",
        description: "Comma-separated opt-in WebAssembly features for wasm targets (e.g. tail-call)",
      },
      {
        flag: "base",
        prop: "base",
        kind: "string",
        description: "Origin offset in decimal or 0x hex",
      },
      {
        flag: "query",
        prop: "query",
        kind: "string",
        description: "Case-insensitive substring match against source lines, labels, and routine names",
      },
      {
        flag: "label",
        prop: "label",
        kind: "string",
        description: "Restrict matches to routines whose name, export, or internal label contains this text",
      },
      {
        flag: "mnemonic",
        prop: "mnemonic",
        kind: "string",
        description: "Match decoded instructions by mnemonic or instruction class",
      },
      {
        flag: "bytes",
        prop: "bytes",
        kind: "string",
        description: "Match an exact sequence of hex byte pairs",
      },
      {
        flag: "reg",
        prop: "reg",
        kind: "string",
        description: "Match instructions reading or writing a canonical register (or local.<n> / global.<n> on wasm32 or wasm64)",
      },
      {
        flag: "syscall",
        prop: "syscall",
        kind: "string",
        description: "Match syscall sites by name, number, or any",
      },
      {
        flag: "calls",
        prop: "calls",
        kind: "string",
        description: "Restrict matches to routines that call the named routine",
      },
      {
        flag: "called-by",
        prop: "called_by",
        kind: "string",
        description: "Restrict matches to routines called by the named routine",
      },
      {
        flag: "comment",
        prop: "comment",
        kind: "string",
        description: "Case-insensitive substring match in hex comment text",
      },
      {
        flag: "limit",
        prop: "limit",
        kind: "integer",
        minimum: 1,
        maximum: 500,
        defaultValue: 50,
        description: "Maximum number of matches to return (1 to 500, default 50)",
      },
      {
        flag: "context",
        prop: "context",
        kind: "integer",
        minimum: 0,
        maximum: 20,
        defaultValue: 0,
        description: "Surrounding source lines per match (0 to 20, default 0)",
      },
    ],
  },
  {
    name: "hex-index-slice",
    title: "zero slice",
    argv: ["slice"],
    experimental: null,
    description:
      "Read-only extraction of one routine, label block, line range, or byte-offset range from a .hex file without loading the full file. Pass exactly one selector (routine, label, lines, or range).",
    options: [
      {
        flag: "file",
        prop: "file",
        kind: "string",
        required: true,
        description: "Path to the .hex source file to slice",
      },
      {
        flag: "target",
        prop: "target",
        kind: "string",
        enumValues: HEX_INDEX_TARGET_VALUES,
        description: "Target architecture (default: linux-x86_64)",
      },
      {
        flag: "wasm-features",
        prop: "wasm_features",
        kind: "string",
        description: "Comma-separated opt-in WebAssembly features for wasm targets (e.g. tail-call)",
      },
      {
        flag: "base",
        prop: "base",
        kind: "string",
        description: "Origin offset in decimal or 0x hex",
      },
      {
        flag: "routine",
        prop: "routine",
        kind: "string",
        description: "Routine name or WebAssembly export name to extract",
      },
      {
        flag: "label",
        prop: "label",
        kind: "string",
        description: "Routine or internal label block name to extract",
      },
      {
        flag: "lines",
        prop: "lines",
        kind: "string",
        description: "1-based inclusive source line or range (<n> or <start>..<end>)",
      },
      {
        flag: "range",
        prop: "range",
        kind: "string",
        description: "Byte offset range <start>..<end> in decimal or 0x hex",
      },
      {
        flag: "context",
        prop: "context",
        kind: "integer",
        minimum: 0,
        maximum: 50,
        defaultValue: 0,
        description: "Extra source lines before and after the selected span (0 to 50, default 0)",
      },
      {
        flag: "with-disasm",
        prop: "with_disasm",
        kind: "boolean",
        defaultValue: false,
        description: "Include per-line offsets, hex bytes, comments, and decoded mnemonics",
      },
      {
        flag: "raw",
        prop: "raw",
        kind: "boolean",
        defaultValue: false,
        description: "Return raw selected .hex text in stdout instead of a JSON report object",
      },
    ],
  },
  {
    name: "coverage-report",
    title: "zero coverage report",
    argv: ["coverage", "report", "--format", "json"],
    experimental: null,
    description:
      "Read-only machine-code coverage report over verified counter files, with optional threshold gates and byte-pinned exclusions.",
    options: [
      {
        flag: "project",
        prop: "project",
        kind: "string",
        required: true,
        description: "Path to the project directory",
      },
      {
        flag: "counters",
        prop: "counters",
        kind: "string-array",
        required: true,
        description: "One or more zerolang-covraw-v1 counter files or directories",
      },
      {
        flag: "range",
        prop: "range",
        kind: "string",
        description: "Optional range id to focus the displayed report",
      },
      {
        flag: "source",
        prop: "source",
        kind: "string",
        description: "Optional .hex source file for line attribution",
      },
      {
        flag: "scope",
        prop: "scope",
        kind: "string",
        enumValues: ["authored", "all"],
        description: "Routine scope: authored (default) or all (includes placed catalog routines)",
      },
      {
        flag: "exclusions",
        prop: "exclusions",
        kind: "string",
        description: "Optional path to coverage-exclusions.json",
      },
      {
        flag: "exclusions-policy",
        prop: "exclusions_policy",
        kind: "string",
        description: "Optional external policy file pinning exclusions_digest",
      },
      {
        flag: "require-sealed",
        prop: "require_sealed",
        kind: "boolean",
        defaultValue: false,
        description: "Require every counter file to carry a valid evaluator HMAC seal",
      },
      {
        flag: "gate-require-passing-tests",
        prop: "gate_require_passing_tests",
        kind: "boolean",
        defaultValue: false,
        description: "Count only passing test_hits and exclude fuzz_hits from coverage totals",
      },
      {
        flag: "allow-script-counters",
        prop: "allow_script_counters",
        kind: "boolean",
        defaultValue: false,
        description: "Allow unsealed script-tier counters for non-gate developer inspection",
      },
      {
        flag: "min",
        prop: "min",
        kind: "string",
        description: "Minimum executable byte coverage percentage (0..100)",
      },
      {
        flag: "min-insns",
        prop: "min_insns",
        kind: "string",
        description: "Minimum executable instruction coverage percentage (0..100)",
      },
      {
        flag: "min-branches",
        prop: "min_branches",
        kind: "string",
        description: "Minimum branch arm coverage percentage (0..100)",
      },
      {
        flag: "min-routines",
        prop: "min_routines",
        kind: "string",
        description: "Minimum routine entry coverage percentage (0..100)",
      },
      {
        flag: "min-lines",
        prop: "min_lines",
        kind: "string",
        description: "Minimum executable hex line coverage percentage (0..100)",
      },
      {
        flag: "max-excluded",
        prop: "max_excluded",
        kind: "string",
        description: "Maximum excluded share of gross executable bytes (0..100)",
      },
    ],
  },
  {
    name: "coverage-show",
    title: "zero coverage show",
    argv: ["coverage", "show"],
    experimental: null,
    description:
      "Read-only annotated hex coverage view marking uncovered executable lines with ##### and printing inline branch counts.",
    options: [
      {
        flag: "project",
        prop: "project",
        kind: "string",
        required: true,
        description: "Path to the project directory",
      },
      {
        flag: "counters",
        prop: "counters",
        kind: "string-array",
        required: true,
        description: "One or more zerolang-covraw-v1 counter files or directories",
      },
      {
        flag: "range",
        prop: "range",
        kind: "string",
        description: "Optional range id to display",
      },
      {
        flag: "source",
        prop: "source",
        kind: "string",
        description: "Optional .hex source file for line attribution",
      },
      {
        flag: "scope",
        prop: "scope",
        kind: "string",
        enumValues: ["authored", "all"],
        description: "Routine scope: authored (default) or all",
      },
      {
        flag: "exclusions",
        prop: "exclusions",
        kind: "string",
        description: "Optional path to coverage-exclusions.json",
      },
      {
        flag: "exclusions-policy",
        prop: "exclusions_policy",
        kind: "string",
        description: "Optional external policy file pinning exclusions_digest",
      },
      {
        flag: "only-uncovered",
        prop: "only_uncovered",
        kind: "boolean",
        defaultValue: false,
        description: "Show only uncovered lines and partially uncovered branches with context",
      },
      {
        flag: "context",
        prop: "context",
        kind: "integer",
        minimum: 0,
        maximum: 32,
        description: "Number of context lines around uncovered lines when only_uncovered is true",
      },
      {
        flag: "require-sealed",
        prop: "require_sealed",
        kind: "boolean",
        defaultValue: false,
        description: "Require every counter file to carry a valid evaluator HMAC seal",
      },
      {
        flag: "gate-require-passing-tests",
        prop: "gate_require_passing_tests",
        kind: "boolean",
        defaultValue: false,
        description: "Count only passing test_hits and exclude fuzz_hits",
      },
      {
        flag: "allow-script-counters",
        prop: "allow_script_counters",
        kind: "boolean",
        defaultValue: false,
        description: "Allow unsealed script-tier counters for developer inspection",
      },
    ],
  },
  {
    name: "catalog-search",
    title: "zero catalog search",
    argv: ["catalog", "search", "--compact"],
    experimental: null,
    description:
      "Search verified routine catalog bundles read-only by keyword, Rosetta alias, target, profile, or domain without dumping the full catalog tree.",
    options: [
      {
        flag: "q",
        prop: "q",
        kind: "string",
        description: "Keyword or Rosetta alias query (e.g. 'json_ws', 'ipv4', 'ct_memeq', 'getopt')",
      },
      {
        flag: "target",
        prop: "target",
        kind: "string",
        enumValues: CATALOG_TARGET_VALUES,
        description: "Restrict matches to routines targeting this concrete catalog target (e.g. linux-x86_64, linux-aarch64, wasm32-core, wasm64-core)",
      },
      {
        flag: "profile",
        prop: "profile",
        kind: "string",
        description: "Restrict matches to routines admissible under this ISA profile",
      },
      {
        flag: "domain",
        prop: "domain",
        kind: "string",
        description: "Restrict matches to one catalog domain (e.g. core, cli, utf8, json, http, net, time, wasm)",
      },
      {
        flag: "limit",
        prop: "limit",
        kind: "integer",
        minimum: 1,
        maximum: 20,
        description: "Maximum matches to return (1..20, default 5)",
      },
      {
        flag: "catalog-dir",
        prop: "catalog_dir",
        kind: "string",
        description: "Optional path to an alternate local catalog root directory",
      },
    ],
  },
  {
    name: "catalog-show",
    title: "zero catalog show",
    argv: ["catalog", "show", "--compact"],
    experimental: null,
    description:
      "Inspect one verified catalog routine's compact ABI card (params, returns, clobbers, summary) and optional verbatim hex source read-only.",
    options: [
      {
        flag: "id",
        prop: "id",
        kind: "string",
        required: true,
        description: "Routine identifier as domain/name or domain/name@version",
      },
      {
        flag: "target",
        prop: "target",
        kind: "string",
        enumValues: CATALOG_TARGET_VALUES,
        description: "Optional concrete target architecture disambiguator (e.g. linux-x86_64, wasm32-core, wasm64-core)",
      },
      {
        flag: "hex",
        prop: "hex",
        kind: "boolean",
        defaultValue: false,
        description: "Include verbatim sealed hex source in the returned JSON",
      },
      {
        flag: "catalog-dir",
        prop: "catalog_dir",
        kind: "string",
        description: "Optional path to an alternate local catalog root directory",
      },
    ],
  },
];

/** The MCP tool name for a specification. */
export function toolName(spec: McpToolSpec): string {
  return TOOL_PREFIX + spec.name.replaceAll("-", "_");
}

/** Finds a tool specification by its MCP tool name, or null. */
export function findTool(name: string): McpToolSpec | null {
  for (let i = 0; i < MCP_TOOLS.length; i += 1) {
    const spec = MCP_TOOLS[i] as McpToolSpec;
    if (toolName(spec) === name) {
      return spec;
    }
  }
  return null;
}

function optionSchema(option: McpOptionSpec): JsonObject {
  const schema: JsonObject = {};
  if (option.kind === "string-array") {
    schema["type"] = "array";
    schema["items"] = { type: "string" };
  } else {
    schema["type"] = option.kind;
  }
  if (option.enumValues !== undefined) {
    const values: JsonValue[] = [];
    for (let i = 0; i < option.enumValues.length; i += 1) {
      values.push(option.enumValues[i] as string);
    }
    schema["enum"] = values;
  }
  if (option.minimum !== undefined) {
    schema["minimum"] = option.minimum;
  }
  if (option.maximum !== undefined) {
    schema["maximum"] = option.maximum;
  }
  if (option.defaultValue !== undefined) {
    schema["default"] = option.defaultValue;
  }
  schema["description"] = option.description;
  return schema;
}

/** Shared output schema for all `zero mcp` tools. */
export function outputSchema(): JsonObject {
  return {
    type: "object",
    properties: {
      exitCode: {
        type: ["integer", "null"],
        description: "Command exit status: 0 pass, 1 artifact refused or check failed, 2 usage error",
      },
      signal: {
        type: "string",
        description: "Signal that ended the command, when terminated by a signal",
      },
      timedOut: {
        type: "boolean",
        description: "True when the command exceeded the server wall-clock timeout and was killed",
      },
      report: {
        type: "object",
        description: "Parsed JSON report from stdout when stdout holds one untruncated JSON object",
      },
      stdout: {
        type: "string",
        description: "Raw stdout when stdout is not a JSON object (such as raw slice mode) or was truncated",
      },
      stderr: {
        type: "string",
        description: "Raw stderr when non-empty (for example, exit 2 usage JSON lines)",
      },
      truncated: {
        type: "boolean",
        description: "True when stdout or stderr hit the per-stream output cap",
      },
    },
    required: ["exitCode"],
    additionalProperties: false,
  };
}

/** Builds the MCP `Tool` object for a specification. */
export function toolDefinition(spec: McpToolSpec): JsonObject {
  const properties: JsonObject = {};
  const required: JsonValue[] = [];
  for (let i = 0; i < spec.options.length; i += 1) {
    const opt = spec.options[i] as McpOptionSpec;
    properties[opt.prop] = optionSchema(opt);
    if (opt.required === true) {
      required.push(opt.prop);
    }
  }
  const inputSchema: JsonObject = {
    type: "object",
    properties,
    additionalProperties: false,
  };
  if (required.length > 0) {
    inputSchema["required"] = required;
  }
  return {
    name: toolName(spec),
    title: spec.title,
    description: spec.description,
    inputSchema,
    outputSchema: outputSchema(),
    annotations: {
      readOnlyHint: true,
      openWorldHint: false,
    },
  };
}

function findOption(spec: McpToolSpec, prop: string): McpOptionSpec | null {
  for (let i = 0; i < spec.options.length; i += 1) {
    const opt = spec.options[i] as McpOptionSpec;
    if (opt.prop === prop) {
      return opt;
    }
  }
  return null;
}

function acceptedPropList(spec: McpToolSpec): string {
  const names: string[] = [];
  for (let i = 0; i < spec.options.length; i += 1) {
    names.push((spec.options[i] as McpOptionSpec).prop);
  }
  return names.length > 0 ? names.join(", ") : "none";
}

function hasEnumValue(allowed: readonly string[], candidate: string): boolean {
  for (let i = 0; i < allowed.length; i += 1) {
    if (allowed[i] === candidate) {
      return true;
    }
  }
  return false;
}

function rejectNul(key: string, value: string): void {
  if (value.indexOf("\u0000") >= 0) {
    throw new Error(key + " must not contain NUL bytes");
  }
}

function addExperimental(list: string[], name: string): void {
  for (let i = 0; i < list.length; i += 1) {
    if (list[i] === name) {
      return;
    }
  }
  list.push(name);
}

/**
 * Translates validated MCP tool arguments into the `zero` CLI `argv` (after the executable).
 *
 * Every value-bearing option is joined as `--flag=value` so flag-shaped strings stay values.
 * Null values count as omitted. Unknown keys, prototype keys, wrong types, out-of-range
 * integers, unknown enum values, NUL bytes, and missing required arguments throw an `Error`
 * before any child process is spawned.
 */
export function toolArgv(spec: McpToolSpec, args: JsonObject): string[] {
  const flagArgs: string[] = [];
  const provided: string[] = [];
  const experimental: string[] = [];
  if (spec.experimental !== null) {
    addExperimental(experimental, spec.experimental);
  }

  const keys = Object.keys(args);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i] as string;
    const value = args[key];
    const opt = findOption(spec, key);
    if (opt === null) {
      throw new Error(
        "unknown argument " +
          JSON.stringify(key) +
          " for " +
          toolName(spec) +
          " (accepted: " +
          acceptedPropList(spec) +
          ")",
      );
    }
    if (value === null || value === undefined) {
      continue;
    }
    provided.push(opt.prop);
    if (opt.triggersExperimental !== undefined) {
      addExperimental(experimental, opt.triggersExperimental);
    }

    if (opt.kind === "string") {
      if (typeof value !== "string") {
        throw new Error(key + " must be a string");
      }
      rejectNul(key, value);
      if (opt.enumValues !== undefined && hasEnumValue(opt.enumValues, value) === false) {
        throw new Error(
          key +
            " must be one of " +
            opt.enumValues.join(", ") +
            " (got " +
            JSON.stringify(value) +
            ")",
        );
      }
      flagArgs.push("--" + opt.flag + "=" + value);
    } else if (opt.kind === "integer") {
      if (typeof value !== "number" || Number.isInteger(value) === false) {
        throw new Error(key + " must be an integer");
      }
      if (opt.minimum !== undefined && value < opt.minimum) {
        throw new Error(key + " must be >= " + String(opt.minimum));
      }
      if (opt.maximum !== undefined && value > opt.maximum) {
        throw new Error(key + " must be <= " + String(opt.maximum));
      }
      flagArgs.push("--" + opt.flag + "=" + String(value));
    } else if (opt.kind === "boolean") {
      if (typeof value !== "boolean") {
        throw new Error(key + " must be a boolean");
      }
      if (value) {
        flagArgs.push("--" + opt.flag);
      }
    } else {
      if (Array.isArray(value) === false) {
        throw new Error(key + " must be an array of strings");
      }
      for (let j = 0; j < value.length; j += 1) {
        const item = value[j];
        if (typeof item !== "string") {
          throw new Error(key + " must be an array of strings");
        }
        rejectNul(key, item);
        flagArgs.push("--" + opt.flag + "=" + item);
      }
    }
  }

  for (let i = 0; i < spec.options.length; i += 1) {
    const opt = spec.options[i] as McpOptionSpec;
    if (opt.required === true && provided.indexOf(opt.prop) < 0) {
      throw new Error("missing required argument " + JSON.stringify(opt.prop) + " for " + toolName(spec));
    }
  }

  const out: string[] = [];
  for (let i = 0; i < experimental.length; i += 1) {
    out.push("--experimental=" + (experimental[i] as string));
  }
  for (let i = 0; i < spec.argv.length; i += 1) {
    out.push(spec.argv[i] as string);
  }
  for (let i = 0; i < flagArgs.length; i += 1) {
    out.push(flagArgs[i] as string);
  }
  return out;
}
