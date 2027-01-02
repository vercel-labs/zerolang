/**
 * The `zero` command line: create a project, observe a range, edit it through the
 * mandatory verifier, inspect the revisions, and check the receipt.
 *
 * Every command prints JSON. A rejected artifact exits 1, a usage error exits 2.
 */
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  ftruncateSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

import {
  DEFAULT_ARCH,
  DEFAULT_ARCH_ID,
  archById,
  trapByteAt,
  type ArchDescriptor,
} from "../arch/descriptor.ts";
import {
  crossCheckForArch,
  decodeForArch,
  decodeOracleForArch,
  defaultProfileForArch,
} from "../arch/dispatch.ts";
import { resolveOutputModeFromFlags } from "./output-mode.ts";
import { unknownFlagMessage } from "./command-flags.ts";
import { runProjectTestScripts } from "../test-runner/scripts.ts";
import { runTraceElf } from "../trace/trace-elf.ts";
import { aggregateHotIps, runGuestProf } from "../host/guest-prof.ts";
import {
  defaultDiffTimeoutMs,
  diffProjectRevisionRuns,
  parseDiffCasesFile,
  readFileBounded,
  runDifferentialOracle,
  type DiffCaseInput,
  type ProjectRevCaseOutcome,
} from "../test/diff.ts";
import {
  checkReceipt,
  digestBuffer,
  digestBytes,
  digestText,
  sealReceipt,
  RECEIPT_SCHEMA,
  type CaseResult,
  type RangeRecord,
  type Receipt,
  type SealedReceipt,
} from "../receipt/receipt.ts";
import {
  commitRevision,
  currentDigest,
  listRevisions,
  loadRevision,
  openStore,
  rollback,
  workingImageProblem,
  writeProjectFile,
  writeProjectText,
  writeWorkingImage,
} from "../store/store.ts";
import { readProjectExceptions } from "../audit/exceptions.ts";
import { collectHostFeatures } from "../host/cpu-features.ts";
import { openEvaluatorKey, readEvaluatorKey } from "../receipt/key.ts";
import {
  appDigest,
  defaultAbiForTarget,
  edgesProblem,
  findRange,
  hasUnsafePathChars,
  intentDigest,
  isKnownTarget,
  KNOWN_TARGETS,
  loadProject,
  parseRanges,
  profileForAbi,
  shellQuoteArgOrNull,
  PROJECT_SCHEMA,
  projectPath,
  rangeBoundsFor,
  rangeBytes,
  testsDigest,
  MAX_IMAGE_BYTES,
  isSafeRangeId,
  rangeOverlap,
  resolveProjectAllowedSyscallsArg,
  trapByteForTarget,
  usedBytes,
  type Project,
  type ProjectFile,
  type RangeSpec,
} from "../project/project.ts";
import { checkArm64Offsets } from "../arm64/hex-tools.ts";
import { isWasm64Target, isWasmTarget, isWasmThreadsTarget } from "../wasm/targets.ts";
import { checkWasmOffsets } from "../wasm/hex-tools.ts";
import { MAX_WASM_SOURCE_BYTES, readWasmFileBounded, readWasmTextFileBounded } from "../wasm/interp/io.ts";
import {
  decodeWasmModule as decodePrimaryWasmModule,
  resolveWasmDefinedFuncSelector,
  type WasmImmediate,
} from "../wasm/decode.ts";
import {
  DEFAULT_LIMITS as WASM_DEFAULT_LIMITS,
  MAX_DECODE_MODULE_BYTES,
  WASM_HARD_MAX_MEMORY_BYTES,
  type SchedulePolicy,
  type WasmValue,
} from "../wasm/interp/index.ts";
import { DEFAULT_WASM_PROFILE_TOP, parseProfileTypedArg, profileWasmModule } from "../wasm/profile.ts";
import {
  parseThreadCountsList,
  parseWasmThreadArgSpec,
  runWasmThreadsDeterminismTest,
  runWasmThreadsDporTest,
  type WasmThreadArgSpec,
} from "../wasm/test-threads.ts";
import { hasAnyWasmFeature, parseWasmFeaturesFlags, type ParseWasmFeaturesResult } from "../wasm/types.ts";
import type { WasmTraceMemoryWrite } from "../wasm/trace.ts";
import {
  WASM_TEMPLATES,
  findWasmTemplate,
  wasmTemplateHeader,
  wasmTemplateStarter,
  type WasmTemplate,
} from "../wasm/templates.ts";
import {
  findTemplate,
  TEMPLATES,
  templatesForArch,
  templateEnvelope,
  templateHeader,
  templateLeaf,
  type Template,
} from "../templates/templates.ts";
import {
  catalogRangesFor,
  catalogRoot,
  checkBundleNotYanked,
  checkTrustedPosixEntry,
  createCatalogSnapshotRegistry,
  envelopeEntryPlacementProblem,
  leafAbiProblem,
  placeInto,
  placementTargets,
  planDepPlacements,
  readBundle,
  readBundleDeps,
  resolveBundle,
  resolveBundleDepGraph,
  type PlannedDepPlacement,
  type PlacementProblem,
} from "../catalog/place.ts";
import { isAreaArchDirName } from "../catalog/layout.ts";
import { findCatalogDependents } from "../catalog/yanked.ts";
import { showCatalogRoutine } from "../catalog/search.ts";
import { runGuest, type RunReply } from "../host/guest-exec.ts";
import {
  formatLeafCaseDetail,
  hexToBytes,
  leafResultMatchesExpected,
  limitsFor,
  parseExpectedLeafInt,
  parseSuite,
  type TestCase,
} from "../host/runner.ts";
import { runFmt } from "../fmt/cli.ts";
import { lintDecodedBytes, reportJson as lintReportJson, runLint } from "../lint/lint.ts";
import { checkOffsets } from "../lint/offsets.ts";
import {
  MAX_FOREIGN_ELF_BYTES,
  parseForeignElf,
  readForeignElfFileBounded,
  resolveElfSymbol,
} from "../foreign/elf-symbols.ts";
import {
  MAX_FOREIGN_PE_BYTES,
  parseForeignPe,
  readForeignPeFileBounded,
  resolvePeSymbol,
} from "../foreign/pe-symbols.ts";
import {
  MAX_FOREIGN_FAT_MACHO_BYTES,
  normalizeMachOArchSelector,
  parseForeignMachO,
  readForeignMachOFileBounded,
  resolveMachOSymbol,
  type ForeignMachOArchSelector,
} from "../foreign/macho-symbols.ts";
import { verifyLeaf } from "../verify/index.ts";
import {
  checkSourceTargets,
  readSourceTargets,
  type SourceCallTargetRange,
} from "../verify/source-targets.ts";
import type { CallDiagnostic } from "../verify/cfg.ts";
import { leafFlow, type FlowSummary } from "../verify/flow.ts";
import { parseHexInput, type HexLine, type WordOrder } from "../verify/parse-hex.ts";
import { packHexWithGaps, parseHexWithMap, type ByteSourceMap } from "../verify/source-map.ts";
import {
  hasElfMagic,
  inspectImageEnvelope,
  MAX_BSS_BYTES_USAGE,
  MAX_IMAGE_BYTES_USAGE,
  parseMaxBssBytes,
  parseMaxImageBytes,
  resolveProjectRangeVa,
  verifyElf,
  type AuthoredRange,
  type CatalogRange,
  type DataRange,
  type ElfLayout,
} from "../verify/elf.ts";
import { verifyElfAgainstProject } from "../verify/elf-project.ts";
import { codeVaForRange, extractElfRoRegions, type JumpTableContext } from "../verify/jump-tables.ts";
import {
  allowedSyscallOffsetsByRange,
  type AllowedRangeSyscalls,
  type SyscallOffsetRange,
} from "../verify/syscalls.ts";
import { toHex } from "../verify/bytes.ts";
import { LEAF_PROFILE, type LeafProfile } from "../verify/isa-profile.ts";
import { parsePerfScript, PERF_BAD_IP, PERF_EMPTY } from "../profile/perf-script.ts";
import { profileWithMap } from "../profile/sample-map.ts";
import {
  analyzeLayoutSamples,
  DEFAULT_LAYOUT_OFFSETS,
  DEFAULT_LAYOUT_REPEATS,
  DEFAULT_THRESHOLD_PCT,
  MAX_LAYOUT_FILE_BYTES,
  MAX_LAYOUT_REPEATS,
  parseLayoutOffsets,
  parseLayoutSamplesJson,
  runLeafLayoutSweep,
} from "../profile/layout-sensitivity.ts";
import {
  analyzeSchedEvents,
  DEFAULT_STALL_THRESHOLD_US,
  MAX_SCHED_FILE_BYTES,
  parseSchedTrace,
} from "../profile/sched-diag.ts";
import { readHexFileBounded } from "../hex-index/parse.ts";
import { runLspServer } from "../lsp/server.ts";
import { resolveLspWasmTarget } from "../lsp/handlers.ts";
import type { WasmTargetId } from "../wasm/types.ts";
import { offsetCommand } from "../offset/cli.ts";
import { skillsCommand } from "../skills/skills.ts";
import { coverageCommand } from "../coverage/cli.ts";
import { runProjectLeafCasesWithCoverage, writeCovRawToDir } from "../coverage/collect.ts";
import { defaultEvaluatorCoverageDir, isWithinRoot } from "../coverage/safe-io.ts";
import { buildProjectCoverageMap } from "../coverage/map.ts";

export const NAME = "zero";
export const VERSION = "0.22.0";
export const TARGET = DEFAULT_ARCH_ID;
export const LEAF_ABI = "zerolang-leaf-v1";
export const VERIFIER_VERSION = "0.22.0";

/**
 * The platform this binary runs on, named the way the targets are named: the OS Node
 * reports, then the CPU architecture, with x86-64 spelled `x86_64` and arm64 spelled
 * `aarch64`, as the target ids spell them. `TARGET` says what an artifact is built for;
 * this says where the tool itself runs, so a Windows binary reports Windows.
 */
export function hostPlatform(platform: string, arch: string): string {
  const cpu = arch === "x64" ? "x86_64" : arch === "arm64" ? "aarch64" : arch;
  return platform + "-" + cpu;
}

export const PLATFORM: string = hostPlatform(process.platform, process.arch);

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const LEAF_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;

/** Every command `zero` answers to, in the order the help report lists them. */
export const ALL_COMMANDS: readonly string[] = [
  "--version",
  "--help",
  "verify",
  "audit",
  "verify-leaf",
  "infer-contract",
  "verify-elf",
  "run-leaf",
  "trace-leaf",
  "run-elf",
  "fuzz",
  "profile",
  "lint-offsets",
  "fmt",
  "lint",
  "disassemble",
  "index",
  "search",
  "slice",
  "lsp",
  "mcp",
  "catalog",
  "new",
  "create",
  "observe",
  "edit",
  "write",
  "test",
  "revisions",
  "receipt",
  "rollback",
  "offset",
  "pack",
  "skills",
  "host-features",
  "project-abi",
  "validate-wasm",
  "trace",
  "verify-wasm-leaf",
  "coverage",
  "symbols",
  "prove",
  "prove-all",
  "spec-check",
  "spec-fmt",
  "spec-parse",
  "spec-eval",
  "scaffold",
  "verify-receipt",
];

const EXIT_OK = 0;
const EXIT_REJECTED = 1;
const EXIT_USAGE = 2;
/** A case that did not pass, or a guest that could not run, is a rejection. */
const EXIT_REFUSED_HOST = 1;

/** The help message, up to the experimental section. */
export const USAGE = [
  NAME + " " + VERSION + ": build and change programs written as hex bytes",
  "",
  "Usage:",
  "  zero new <dir> [--template <name>] [--leaf <hex>] [--intent-file <path>] [--tests-file <path>]",
  "                                          start from a verified skeleton and publish its",
  "                                          first revision, reporting the starter and the next",
  "                                          command to run",
  "  zero create <dir> [--target <id>] [--abi <id>] --range id:offset:capacity --leaf <hex>",
  "                                          create a project and publish its first revision",
  "  zero create <dir> --template <name> [--leaf <hex>]",
  "                                          create it from a starting image, such as elf64-pie",
  "",
  "Catalog:",
  "  zero catalog search   [--q <query>] [--target <id>] [--profile <id>] [--domain <d>] [--limit N] [--json]",
  "                                          search verified catalog bundles without dumping the full index",
  "  zero catalog show     --id <domain/name[@ver]> [--target <id>] [--hex] [--out <file>] [--json]",
  "                                          inspect one catalog routine's ABI, summary, and optional verbatim hex copy",
  "  zero catalog place    --project <dir> (--bundle <dir> | --id <domain/name[@ver]>) --range <id>",
  "                                          pin a bundle's bytes into a project range and return its offset and ABI",
  "  zero catalog validate --dir <bundle-dir> [--json]  validate a catalog bundle",
  "  zero catalog verify   --dir <bundle-dir> [--json]  verify a catalog bundle against its contract",
  "",
  "Commands:",
  "  zero observe --project <dir> [--range <id>] [--flow]",
  "                                          read a range, its capacity, and the receipt digest",
  "  zero edit --project <dir> --range <id> --offset <n> --expected <hex> --new <hex>",
  "                                          replace bytes in a range, verified before publication",
  "  zero write --project <dir> --range <id> (--leaf-file <path> | --leaf-hex <hex>)",
  "                                          replace a range's bytes, set its used length, and",
  "                                          refill its slack, verified before publication",
  "                                          (--intent-file and --tests-file replace the",
  "                                          criteria the revision is accepted against)",
  "  zero test --project <dir> [--coverage [--coverage-dir <dir>]]",
  "                                          verify every range, run public cases, and optionally write counters",
  "  zero test (--wasm <path> | --hex <hex>) --threads <n1,n2,...> [--invoke <export>] [--mem-dump <off:len>]",
  "                                          run a shared-memory wasm test at each thread count and compare output bytes",
  "  zero revisions --project <dir>          list the stored revisions",
  "  zero receipt --project <dir>            check the current receipt against the artifacts",
  "  zero rollback --project <dir> --to <digest>",
  "                                          point the project at an earlier revision",
  "  zero verify --project <dir> [--source <hex>] [--cet optional|required] [--bti-pac optional|required] [--require-guard-gaps] [--memory-subregions <spec>] [--full] [--json]",
  "                                          verify a whole project (ELF, ranges, exceptions, and optional lint)",
  "  zero audit --project <dir> [--source <hex>] [--fuzz-report <json>] [--json]",
  "                                          audit exceptions.json and inline @unsafe markers against app bytes",
  "  zero verify-leaf (--hex \"<hex>\" | --file <path> | --elf <path> --symbol <name>) [--calls <json>] [--json]",
  "                                          verify one leaf from hex bytes or an ELF64 function symbol",
  "  zero infer-contract (--hex <hex> | --file <path> | --elf <path> --symbol <name>) [--target <id>] [--json]",
  "                                          infer a draft routine contract from verified bytes",
  "  zero verify-elf --elf <path> --project <dir> [--json]",
  "                                          verify a whole static ELF64 image",
  "  zero lint-offsets --file <path> [--base <hex>] [--scope <spec>] [--json]",
  "                                          check rulers and branch comments against the bytes",
  "  zero fmt  --file <path> [--check] [--target <id>] [--fix-sizes [--profile <id>] [--require-padded]]",
  "                                          rewrite a hex source in canonical form (with --fix-sizes: recompute wasm sizes, verify, and format)",
  "  zero lint --file <path> [--base <hex>] [--scope <spec>] [--json]",
  "                                          check rulers, branches, comments, and encodings",
  "  zero disassemble (--file <path> | --hex <hex> | --elf <path> --symbol <name>) [--target <id>] [--base <hex>] [--raw]",
  "                                          disassemble hex bytes or an ELF64 function symbol with dual-decoder cross-check",
  "  zero index --file <path> [--target <id>] [--base <hex>] [--raw [--limit <n>]]",
  "                                          index routines, spans, call edges, registers, stack, memory, and syscalls",
  "  zero search --file <path> [--target <id>] [--query|--label|--mnemonic|--bytes|--reg|--syscall|--calls|--called-by|--comment ...] [--raw]",
  "                                          search a .hex file without loading the full file",
  "  zero slice --file <path> [--target <id>] (--routine <name> | --label <name> | --lines <a..b> | --range <a..b>) [--with-disasm] [--raw]",
  "                                          extract one routine, label, line range, or byte range from a .hex file",
  "  zero lsp [--target <target>] [--with-proofs [--cache-dir <dir>] [--timeout-ms <ms>]]",
  "                                          serve diagnostics, hover, and labels over stdio (default is buffer-only, --with-proofs enables read-only proof status)",
  "  zero mcp                                serve 11 read-only tools (verify, prove, test, lint, offset propose, hex-index, coverage, catalog) over stdio",
  "  zero run-leaf    --code FILE [--json]   run a leaf in the isolated guest",
  "  zero trace-leaf  --code FILE [--json]   run a leaf and record its instruction trace",
  "  zero run-elf     --elf FILE [--project DIR] [--json]",
  "                                          run a whole static ELF64 program in the guest, verified",
  "                                          against its project first (--unverified skips that)",
  "  zero fuzz        --elf FILE [--source FILE] [--iterations N] [--seed N] [--json]",
  "                                          run a whole program on generated input, and report each crash's line",
  "  zero profile     --file <hex> --perf-input <perf-script-output> [--load-va <hex>] [--top <n>]",
  "                                          map recorded instruction pointers to hex lines and comments",
  "  zero offset propose (--project <dir> --range <id> | --file <path>) --at <off> --expected <hex> --new <hex>",
  "                                          read-only: the displacements a length change breaks",
  "  zero pack --file <path> --out <path> [--executable]",
  "                                          write exact raw bytes from a .hex source (zero assembly)",
  "  zero skills [list | get <name> | path [<name>]] [--json]",
  "                                          print the skill this build ships, as markdown or a report",
  "  zero validate-wasm (--wasm <path> | --hex \"<hex>\" | --file <path>) [--target <id>] [--profile <id>] [--require-padded]",
  "                                          validate a WebAssembly Core + SIMD module",
  "  zero trace --wasm <path> [--invoke <export>] [--arg <type:val>] [--max-steps N] [--fuel N] [--json]",
  "                                          step and trace a .wasm module on the built-in interpreter",
  "  zero verify-wasm-leaf (--hex \"<hex>\" | --file <path> | --wasm <path>) [--target <id>] [--profile <id>] [--memory-subregions <spec>]",
  "                                          verify a wasm32 leaf or module (allowlist, loops, calls, 32-bit wrap bounds)",
  "  zero coverage (report|show|export|merge) --project <dir> --counters <file-or-dir>... [--with-proofs --proof <receipt> --spec <path>]",
  "                                          report, annotate, export (lcov/json), or merge machine-code counters (and optional proof coverage)",
  "  zero symbols --elf <path> [--match <substring>] [--extract <name> [--symbol-va <va>] [--out <file>] [--raw]] [--json]",
  "                                          list or extract function symbols and audit PT_LOAD and dynamic relocations in an ELF64 binary",
  "  zero prove (--hex <path> | --wasm <path> --func <name> | --elf <path> --symbol <name> | --dir <bundle>) --spec <path> [--hints <path>] [--solver auto|z3|bitwuzla|none]",
  "                                          emit SMT-LIB2 VCs and discharge functional-correctness or side-channel proofs (--smt-only is deprecated)",
  "  zero prove-all (--manifest <path> | --dir <path>) [--jobs <n>] [--format json|ndjson] [--solver auto|z3|bitwuzla|none]",
  "                                          prove a call-graph DAG of routines bottom-up in one process",
  "  zero spec-check --spec <path> [--contract <path>] [--target <id>]",
  "                                          parse and typecheck a zerolang-spec-v1 spec.json",
  "  zero spec-fmt --spec <path> [--contract <path>] [--target <id>] [--compact]",
  "                                          render a zerolang-spec-v1 spec.json in infix form or --compact bijective JSON",
  "  zero spec-parse (--expr <text> | --input <path>) [--spec <path>] [--contract <path>] [--target <id>]",
  "                                          parse compact bijective expressions or a compact spec back into canonical zerolang-spec-v1 JSON",
  "  zero spec-eval --spec <path> --cases <path> [--contract <path>] [--target <id>] [--max-iters <n>]",
  "                                          concretely evaluate a zerolang-spec-v1 spec against known-answer cases",
  "  zero scaffold (--hex <path> | --dir <bundle>) [--spec <path>] [--contract <path>] [--target <id>]",
  "                                          emit a read-only zerolang-proof-hints-v1 template with ABI bindings and loop cutpoints",
  "  zero verify-receipt --receipt <path> (--hex <path> | --wasm <path> | --dir <bundle>) --spec <path> [--key <path>]",
  "                                          verify a sealed zerolang-proof-receipt-v2 file against its HMAC key and bound artifacts",
  "",
  "  zero --version [--json]                 version, target profile, and leaf ABI",
  "  zero --help    [--json]                 this message, or the command list as JSON",
  "",
  "Commands print JSON. A rejected artifact exits 1 and a usage error exits 2.",
].join("\n");

type Flag = { name: string; value: string | null };
type Args = { positionals: string[]; flags: Flag[] };

function parseArgs(args: readonly string[]): Args {
  const parsed: Args = { positionals: [], flags: [] };
  let index = 0;
  while (index < args.length) {
    const arg = args[index] as string;
    index += 1;
    if (arg.startsWith("--") === false) {
      parsed.positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 0) {
      parsed.flags.push({ name: arg.slice(2, eq), value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    if (name === "compact" || name === "no-compact") {
      parsed.flags.push({ name, value: null });
      continue;
    }
    const next = index < args.length ? (args[index] as string) : null;
    if (next !== null && next.startsWith("--") === false) {
      parsed.flags.push({ name, value: next });
      index += 1;
      continue;
    }
    parsed.flags.push({ name, value: null });
  }
  return parsed;
}

function hasFlag(args: Args, name: string): boolean {
  for (const flag of args.flags) {
    if (flag.name === name) {
      return true;
    }
  }
  return false;
}

function flagValue(args: Args, name: string): string | null {
  for (const flag of args.flags) {
    if (flag.name === name) {
      return flag.value;
    }
  }
  return null;
}

function flagValues(args: Args, name: string): string[] {
  const out: string[] = [];
  for (const flag of args.flags) {
    if (flag.name === name && flag.value !== null) {
      out.push(flag.value);
    }
  }
  return out;
}

function parseWasmFeaturesFromArgs(args: Args): ParseWasmFeaturesResult {
  const values: string[] = [];
  for (const flag of args.flags) {
    if (flag.name === "wasm-features") {
      if (flag.value === null) {
        return {
          ok: false,
          code: "usage",
          message: "--wasm-features requires a feature list (e.g. tail-call)",
        };
      }
      values.push(flag.value);
    }
  }
  return parseWasmFeaturesFlags(values);
}

/** Absorbs a stdout write error: a consumer that closed the pipe is not a failure here. */
function ignoreClosedPipe(stream: NodeJS.WriteStream): void { // scriptc-allow SC6107 — the stream typings leave on("error") untyped
  stream.on("error", () => {});
}

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message }) + "\n");
  return EXIT_USAGE;
}

function refuse(code: string, message: string): number {
  emit(JSON.stringify({ ok: false, code, message }, null, 2));
  return EXIT_REJECTED;
}

function hexBytes(text: string): number[] | null {
  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}

const INTENT_TEMPLATE = [
  "# Intent",
  "",
  "Describe what this program must do, its non-goals, its resource limits, and the",
  "ruling you made wherever the intent was ambiguous.",
  "",
  "Input arrives on stdin, up to 4096 bytes. The program prints one integer in decimal.",
  "",
].join("\n");

const TESTS_TEMPLATE = '{\n  "cases": []\n}\n';

function readTextFlag(args: Args, name: string): string | null {
  const value = flagValue(args, name);
  if (value === null) {
    return null;
  }
  try {
    return readFileSync(value, "utf8");
  } catch {
    return null;
  }
}

/**
 * The most text a `--leaf-file` may hold: the image cap, 1048576 bytes. A framed view puts a
 * ruler and a comment on every line, so the text runs many times the bytes it names and the
 * ceiling is not derived from a range's capacity. Whether the bytes fit the range is a
 * separate check on the parsed leaf, and the read itself stops at this ceiling.
 */
const LEAF_FILE_MAX_BYTES = 1048576;

/** How much text a leaf read asks for at a time, before it counts the bytes it holds. */
const LEAF_FILE_CHUNK_BYTES = 65536;

type LeafFileText =
  | { ok: true; text: string }
  | { ok: false; status: "rejected"; message: string }
  | { ok: false; status: "capacity"; message: string }
  | { ok: false; status: "unreadable"; message: string };

/**
 * The bytes a complete block of leaf text decodes to: 0 for blank/comment-only blocks,
 * or -1 when the block has a syntax error.
 */
function decodedByteCount(text: string): number {
  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return parsed.error.code === "empty-input" ? 0 : -1;
  }
  return parsed.bytes.length;
}

/**
 * Reads a `--leaf-file` up to `LEAF_FILE_MAX_BYTES`, stopping once it has read more bytes than
 * `capacity` of the range it is written to.
 *
 * The name is opened non-blocking, so a FIFO at the path returns instead of waiting for a
 * writer, and the entry has to be a regular file before anything is read. The size is checked
 * first, and the read stops as soon as the complete lines it has read decode to more than the
 * range holds, so a large file is refused for the bytes it holds rather than read whole first.
 */
function readLeafFile(path: string, capacity: number): LeafFileText {
  const tooLarge = (size: number): LeafFileText => ({
    ok: false,
    status: "rejected",
    message:
      "the leaf file " + path + " is " + String(size) + " bytes, past the " +
      String(LEAF_FILE_MAX_BYTES) + "-byte limit a leaf file holds",
  });
  const tooManyBytes = (count: number): LeafFileText => ({
    ok: false,
    status: "capacity",
    message:
      "the leaf file " + path + " holds at least " + String(count) + " bytes, past the range's capacity of " +
      String(capacity),
  });
  let fd = -1;
  try {
    // O_NONBLOCK: a FIFO opens instead of waiting for a writer, and the check below refuses it
    // before a read, so a leaf path that is not a regular file cannot hold the command open.
    fd = openSync(path, LEAF_READ_FLAGS);
  } catch {
    return { ok: false, status: "unreadable", message: "cannot read " + path };
  }
  try {
    const entry = fstatSync(fd);
    if (entry.isFile() === false) {
      return { ok: false, status: "unreadable", message: path + " is not a regular file" };
    }
    if (entry.size > LEAF_FILE_MAX_BYTES) {
      return tooLarge(entry.size);
    }
    const chunk = Buffer.alloc(LEAF_FILE_CHUNK_BYTES);
    let text = "";
    let totalRead = 0;
    let counted = 0;
    let countedTo = 0;
    while (true) {
      const read = readSync(fd, chunk, 0, chunk.length, null);
      if (read <= 0) {
        break;
      }
      totalRead += read;
      if (totalRead > LEAF_FILE_MAX_BYTES) {
        return tooLarge(totalRead);
      }
      text += chunk.toString("utf8", 0, read);
      // Only whole lines are counted, so a byte pair split across two reads is counted once.
      const lastNewline = text.lastIndexOf("\n");
      if (lastNewline >= countedTo) {
        const count = decodedByteCount(text.slice(countedTo, lastNewline + 1));
        if (count < 0) {
          // The text does not parse: the parse of the whole file reports that.
          break;
        }
        counted += count;
        countedTo = lastNewline + 1;
        if (counted > capacity) {
          return tooManyBytes(counted);
        }
      }
    }
    if (countedTo < text.length) {
      const tail = decodedByteCount(text.slice(countedTo));
      if (tail > 0) {
        counted += tail;
      }
      if (counted > capacity) {
        return tooManyBytes(counted);
      }
    }
    return { ok: true, text };
  } catch {
    return { ok: false, status: "unreadable", message: "cannot read " + path };
  } finally {
    closeSync(fd);
  }
}

function rangeRecords(project: Project): RangeRecord[] {
  const out: RangeRecord[] = [];
  for (const range of project.file.ranges) {
    const used = usedBytes(project.app, range);
    const record: RangeRecord = {
      range_id: range.range_id,
      file_offset: range.file_offset,
      image_relative_va: range.file_offset,
      capacity: range.capacity,
      used_length: used.length,
      digest: digestBytes(used),
      allowed_edges: range.allowed_edges,
    };
    if (range.kind === "data") {
      record.kind = "data";
    }
    if (range.catalog !== undefined) {
      record.bundle = {
        id: range.catalog.id,
        version: range.catalog.version,
        digest: range.catalog.bundle_digest,
      };
    }
    out.push(record);
  }
  return out;
}

/** Every slot the project declares, with the length it holds. */
type RangeSlot = { range_id: string; file_offset: number; capacity: number; used_length: number };

/**
 * The `catalog_ranges` field `verify-elf` reads: one record per placement, plus the records
 * a project file already carried for ranges that hold no placement. A field it did not set
 * is never dropped, and a placement's own entry is always the resolved one.
 */
function catalogRangesField(
  existing: readonly CatalogRange[] | undefined,
  ranges: readonly RangeSpec[],
): { ok: true; value: CatalogRange[] | undefined } | PlacementProblem {
  const placed = catalogRangesFor(ranges);
  if (placed.ok === false) {
    return placed;
  }
  const out: CatalogRange[] = [];
  const placedIds: string[] = [];
  for (const entry of placed.list) {
    out.push(entry);
    placedIds.push(entry.range_id);
  }
  if (existing !== undefined) {
    for (const entry of existing) {
      if (placedIds.indexOf(entry.range_id) < 0) {
        out.push(entry);
      }
    }
  }
  return { ok: true, value: out.length > 0 ? out : undefined };
}

function rangeTable(project: Project): RangeSlot[] {
  const out: RangeSlot[] = [];
  for (const range of project.file.ranges) {
    out.push({
      range_id: range.range_id,
      file_offset: range.file_offset,
      capacity: range.capacity,
      used_length: range.used_length,
    });
  }
  return out;
}

function projectProfile(project: Project): LeafProfile {
  const arch = archById(project.file.target) ?? DEFAULT_ARCH;
  return profileForAbi(project.file.abi, arch) ?? defaultProfileForArch(arch);
}

/** Reads optional `exceptions.json` text for receipt verification, failing closed on error. */
function projectExceptionsText(
  dir: string,
): { ok: true; text: string | null } | { ok: false; code: string; message: string } {
  const ex = readProjectExceptions(dir);
  if (ex.kind === "error") {
    return { ok: false, code: ex.code, message: ex.message };
  }
  return { ok: true, text: ex.kind === "present" ? ex.text : null };
}

function buildReceipt(
  project: Project,
  parent: string | null,
  publicResults: CaseResult[],
  envelopeDigest: string,
  exceptionsDigest: string | null = null,
): Receipt {
  const results: CaseResult[] = publicResults;
  const profile = projectProfile(project);
  const receipt: Receipt = {
    schema: RECEIPT_SCHEMA,
    app_digest: appDigest(project),
    intent_digest: intentDigest(project),
    tests_digest: testsDigest(project),
    parent_digest: parent,
    verifier: { name: "zero", version: VERIFIER_VERSION, profile: profile.id },
    target: project.file.target,
    abi: project.file.abi,
    envelope_digest: envelopeDigest,
    results: { public: results, hidden: [] },
    ranges: rangeRecords(project),
  };
  if (exceptionsDigest !== null) {
    receipt.exceptions_digest = exceptionsDigest;
  }
  return receipt;
}

/** The refusal a range check reports: the fields the edit, write, and test commands print. */
type RangeRefusal = {
  code: string;
  message: string;
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
  callDiagnostic?: CallDiagnostic;
  sourceLine?: number | null;
  intendedLabel?: string | null;
  intendedOffset?: number | null;
  actualTarget?: number | null;
};

type RangeRefusalPayload = {
  ok: false;
  code: string;
  message: string;
  offset: number | null;
  violatedInvariant: string | null;
  callDiagnostic?: CallDiagnostic;
  sourceLine?: number | null;
  intendedLabel?: string | null;
  intendedOffset?: number | null;
  actualTarget?: number | null;
};

function formatRangeRefusal(refusal: RangeRefusal): string {
  const payload: RangeRefusalPayload = {
    ok: false,
    code: refusal.code,
    message: refusal.message,
    offset: refusal.offset,
    violatedInvariant: refusal.violatedInvariant,
    callDiagnostic: refusal.callDiagnostic,
    sourceLine: refusal.sourceLine !== undefined ? refusal.sourceLine : undefined,
    intendedLabel: refusal.sourceLine !== undefined ? (refusal.intendedLabel ?? null) : undefined,
    intendedOffset: refusal.sourceLine !== undefined ? (refusal.intendedOffset ?? null) : undefined,
    actualTarget: refusal.sourceLine !== undefined ? (refusal.actualTarget ?? null) : undefined,
  };
  return JSON.stringify(payload, null, 2);
}

/** Source lines and word order supplied for one range so branch annotations are checked. */
export type RangeSourceInput = {
  readonly rangeId: string;
  readonly lines: readonly HexLine[];
  readonly wordOrder: WordOrder;
};

/**
 * Compares the bytes parsed from `--source` with the live used bytes of `rangeId`.
 * Fails closed on any differing byte (`source-image-mismatch`) or differing byte count
 * (`source-length-mismatch`).
 */
function sourceRangeBytesProblem(
  rangeId: string,
  used: readonly number[],
  parsedBytes: readonly number[],
  lines: readonly HexLine[],
): { code: "source-image-mismatch" | "source-length-mismatch"; message: string } | null {
  const limit = parsedBytes.length < used.length ? parsedBytes.length : used.length;
  for (let i = 0; i < limit; i++) {
    const srcByte = parsedBytes[i] as number;
    const imgByte = used[i] as number;
    if (srcByte === imgByte) {
      continue;
    }
    let lineText = "";
    for (let j = 0; j < lines.length; j++) {
      const rec = lines[j]!;
      const count = rec.byteCount ?? 0;
      if (count > 0 && i >= rec.offset && i < rec.offset + count) {
        lineText = " (line " + String(rec.line) + ")";
        break;
      }
    }
    return {
      code: "source-image-mismatch",
      message:
        "range " + rangeId + " offset " + String(i) + ": the source holds " +
        toHex([srcByte]) + ", the image holds " + toHex([imgByte]) + lineText,
    };
  }
  if (parsedBytes.length !== used.length) {
    return {
      code: "source-length-mismatch",
      message:
        "range " + rangeId + ": the source holds " + String(parsedBytes.length) +
        " bytes, and the range holds " + String(used.length),
    };
  }
  return null;
}

/**
 * Trap padding: after `usedLength`, every byte up to `capacity` must match the target's
 * trap byte (`0xCC` on `linux-x86_64`, `0x00` on `wasm32-*`). A byte there is a change
 * the author did not declare, so the image is refused whether or not the range has used
 * bytes: a range with `usedLength` 0 is checked across its whole capacity, never skipped.
 *
 * The range's fields arrive as plain values so a project range and a receipt range, which
 * are different object layouts, can both be checked without converting one into the other.
 */
function slackRefusal(
  app: readonly number[],
  rangeId: string,
  fileOffset: number,
  usedLength: number,
  capacity: number,
  trapByte: number = 0xcc,
  target: string = DEFAULT_ARCH_ID,
): RangeRefusal | null {
  const end = fileOffset + capacity;
  const arch = archById(target);
  const start = fileOffset + usedLength;
  const expectedHex = arch !== null ? arch.trapPatternHex : toHex([trapByte]);
  for (let i = start; i < end; i++) {
    const expected = arch !== null ? trapByteAt(arch, i - start) : trapByte;
    if (i < app.length && (app[i] as number) === expected) {
      continue;
    }
    const offset = i - fileOffset;
    const shown = i < app.length ? toHex([app[i] as number]) : "no byte";
    return {
      code: "outside-span-changed",
      message:
        "range " + rangeId + " has " + shown + " at offset " + String(offset) +
        ", past its used length " + String(usedLength) + "; every byte up to capacity " +
        String(capacity) + " must be " + expectedHex,
      offset,
      bytesHex: i < app.length ? toHex([app[i] as number]) : null,
      violatedInvariant: "trap padding",
    };
  }
  return null;
}

/** The outcome of range verification: the first refusal (if any) and every range checked. */
export type RangeVerifyOutcome = {
  refusal: RangeRefusal | null;
  verifiedRanges: string[];
};

/**
 * Decides whether an edit or write to `editedRange` can be verified incrementally over that
 * range alone, returning `editedRange.range_id`, or `null` when every range must be
 * re-verified.
 *
 * Incremental scoping is sound only when the base revision's receipt was produced by this
 * same verifier version, profile, target, and ABI, and the edited range does not hold a
 * catalog placement whose contract other ranges could depend on. The caller has already
 * checked the base receipt, range table equality, and byte identity outside `editedRange`.
 */
export function incrementalScopeFor(receipt: Receipt, project: Project, editedRange: RangeSpec): string | null {
  if (editedRange.catalog !== undefined || editedRange.kind === "data") {
    return null;
  }
  const profile = projectProfile(project);
  const envelope = inspectImageEnvelope(project.app);
  if (envelope.ok === false) {
    return null;
  }
  if (
    receipt.verifier.name !== "zero" ||
    receipt.verifier.version !== VERIFIER_VERSION ||
    receipt.verifier.profile !== profile.id ||
    receipt.target !== project.file.target ||
    receipt.abi !== project.file.abi ||
    receipt.envelope_digest !== envelope.digest
  ) {
    return null;
  }
  return editedRange.range_id;
}

/**
 * Verifies ranges of an image as leaves, and reports the first refusal alongside the list
 * of range IDs verified.
 *
 * When `scopeRangeId` is non-null, only that range is checked for slack padding and leaf
 * proof: every untouched range is already covered by the authenticated base revision's
 * receipt, and `placementTargets` still checks every catalog placement pin so call sites
 * inside the edited range resolve against verified contracts.
 *
 * A range that holds a catalog placement is not a leaf: its bytes are checked against the
 * bundle the project pins, and a caller resolves `call rel32` against every placement, so an
 * authored range may call a verified routine without the call site standing alone. That
 * exemption holds only for a placement an accepted revision recorded: a project file names
 * the bundle freely, and bytes that match the catalog are not a proof that anything enters
 * the routine the way its contract requires.
 */
export function verifyRangesScoped(
  app: readonly number[],
  ranges: readonly RangeSpec[],
  placementsTrusted: boolean,
  scopeRangeId: string | null = null,
  profile: LeafProfile = LEAF_PROFILE,
  target: string = TARGET,
  allowedSyscallsByRange: ReadonlyMap<string, AllowedRangeSyscalls> | null = null,
  allowedSyscalls?: readonly string[],
  sourceInput: RangeSourceInput | null = null,
): RangeVerifyOutcome {
  const verifiedRanges: string[] = [];
  if (isWasmTarget(target)) {
    return {
      refusal: {
        code: "target-not-implemented",
        message: "verifier for target " + target + " is not implemented in this build",
        offset: null,
        bytesHex: null,
        violatedInvariant: "target",
      },
      verifiedRanges,
    };
  }
  const trapByte = trapByteForTarget(target);
  if (placementsTrusted === false) {
    for (const range of ranges) {
      if (range.catalog !== undefined) {
        return {
          refusal: {
            code: "placement-untrusted",
            message:
              "range " + range.range_id + " places " + range.catalog.id + "@" + range.catalog.version +
              "; a placement is accepted only from a revision this evaluator published",
            offset: null,
            bytesHex: null,
            violatedInvariant: "catalog placement",
          },
          verifiedRanges,
        };
      }
    }
  }
  const catalogRegistry = createCatalogSnapshotRegistry();
  const placed = placementTargets(app, ranges, catalogRegistry);
  if (placed.ok === false) {
    return {
      refusal: {
        code: placed.code,
        message: placed.message,
        offset: null,
        bytesHex: null,
        violatedInvariant: "catalog placement",
      },
      verifiedRanges,
    };
  }
  const inspectedEnv = inspectImageEnvelope(app);
  const envelopeFileOffset =
    inspectedEnv.kind === "pinned" && inspectedEnv.ok ? inspectedEnv.fileOffset : null;
  if (envelopeFileOffset !== null) {
    for (const range of ranges) {
      if (range.catalog === undefined) {
        continue;
      }
      const resolved = resolveBundle(range.catalog, catalogRegistry);
      if (resolved.ok === false) {
        return {
          refusal: {
            code: resolved.code,
            message: resolved.message,
            offset: null,
            bytesHex: null,
            violatedInvariant: "catalog placement",
          },
          verifiedRanges,
        };
      }
      const entryProblem = envelopeEntryPlacementProblem(envelopeFileOffset, range, resolved, profile);
      if (entryProblem !== null) {
        return {
          refusal: {
            code: entryProblem.code,
            message: entryProblem.message,
            offset: entryProblem.offset ?? null,
            bytesHex: null,
            violatedInvariant: "catalog placement",
          },
          verifiedRanges,
        };
      }
    }
  }
  // Any declared data range must be proven non-executable before being excluded from
  // instruction verification: on ELF64 images via whole-image `verifyElf` (disjoint from
  // all PF_X segment pages), and on non-ELF images only as zero-initialized scaffolding
  // alongside at least one verified code range.
  const dataRanges: DataRange[] = [];
  let codeRangeCount = 0;
  for (const range of ranges) {
    if (range.kind === "data") {
      dataRanges.push({
        range_id: range.range_id,
        file_offset: range.file_offset,
        capacity: range.capacity,
        used_length: range.used_length,
      });
    } else {
      codeRangeCount += 1;
    }
  }
  let effectiveAllowedSyscallsByRange = allowedSyscallsByRange;
  if (dataRanges.length > 0) {
    if (codeRangeCount === 0) {
      return {
        refusal: {
          code: "data-range-unproved",
          message: "project declares only data ranges with no verified executable code range",
          offset: null,
          bytesHex: null,
          violatedInvariant: "data range non-executability",
        },
        verifiedRanges,
      };
    }
    if (hasElfMagic(app)) {
      const authoredForElf: AuthoredRange[] = [];
      const catalogForElf: CatalogRange[] = [];
      const pinnedForElf: string[] = [];
      for (const range of ranges) {
        if (range.kind === "data") continue;
        authoredForElf.push({
          range_id: range.range_id,
          file_offset: range.file_offset,
          capacity: range.capacity,
          used_length: range.used_length,
          allowed_edges: range.allowed_edges,
        });
        if (range.catalog !== undefined) {
          const resolved = resolveBundle(range.catalog);
          if (resolved.ok === false) {
            return {
              refusal: {
                code: resolved.code,
                message: resolved.message,
                offset: null,
                bytesHex: null,
                violatedInvariant: "catalog placement",
              },
              verifiedRanges,
            };
          }
          catalogForElf.push({
            range_id: range.range_id,
            file_offset: range.file_offset,
            capacity: range.capacity,
            used_length: range.used_length,
            verification_mode: resolved.contract.verification_mode,
            side_effect_class: resolved.contract.memory.side_effect_class,
          });
          pinnedForElf.push(range.range_id);
        }
      }
      const elfArch = archById(target) ?? DEFAULT_ARCH;
      const elfLayout: ElfLayout = inspectedEnv.kind === "pinned" ? "envelope" : "standalone";
      const elfVerdict = verifyElf(app, {
        ranges: authoredForElf,
        catalog: catalogForElf,
        dataRanges,
        pinnedCatalog: pinnedForElf,
        layout: elfLayout,
        arch: elfArch,
        profile,
        allowedSyscalls,
      });
      if (elfVerdict.ok === false) {
        return {
          refusal: {
            code: elfVerdict.code,
            message: elfVerdict.message,
            offset: elfVerdict.offset,
            bytesHex: null,
            violatedInvariant: elfVerdict.violatedInvariant,
          },
          verifiedRanges,
        };
      }
      if (
        effectiveAllowedSyscallsByRange === null &&
        allowedSyscalls !== undefined &&
        allowedSyscalls.length > 0
      ) {
        const syscallRanges: SyscallOffsetRange[] = [];
        for (const r of ranges) {
          if (r.kind === "data") continue;
          syscallRanges.push({
            range_id: r.range_id,
            file_offset: r.file_offset,
            used_length: r.used_length,
          });
        }
        effectiveAllowedSyscallsByRange = allowedSyscallOffsetsByRange(syscallRanges, elfVerdict.syscalls);
      }
    } else {
      for (const dr of dataRanges) {
        const drEnd = dr.file_offset + dr.capacity;
        if (drEnd > app.length) {
          return {
            refusal: {
              code: "image-truncated",
              message:
                "data range " + dr.range_id + " ends at " + String(drEnd) +
                ", past the image's " + String(app.length) + " bytes",
              offset: dr.file_offset,
              bytesHex: null,
              violatedInvariant: "data range non-executability",
            },
            verifiedRanges,
          };
        }
        for (let b = dr.file_offset; b < drEnd; b++) {
          if ((app[b] as number) !== 0) {
            return {
              refusal: {
                code: "data-range-unproved",
                message:
                  "data range " + dr.range_id +
                  " holds non-zero bytes without a verified ELF64 image proving it is non-executable",
                offset: b,
                bytesHex: null,
                violatedInvariant: "data range non-executability",
              },
              verifiedRanges,
            };
          }
        }
      }
    }
  }
  for (const range of ranges) {
    if (scopeRangeId !== null && range.range_id !== scopeRangeId) {
      continue;
    }
    if (range.kind === "data") {
      // Non-executable container/ELF-header/rodata ranges are never decoded as instructions.
      continue;
    }
    const slack = slackRefusal(app, range.range_id, range.file_offset, range.used_length, range.capacity, trapByte, target);
    if (slack !== null) {
      return { refusal: slack, verifiedRanges };
    }
    const hasSource = sourceInput !== null && sourceInput.rangeId === range.range_id;
    if (range.catalog !== undefined) {
      if (hasSource) {
        const used = usedBytes(app, range);
        const callerVaRes = resolveProjectRangeVa(app, range.file_offset, used.length);
        if (callerVaRes.ok === false) {
          return {
            refusal: {
              code: callerVaRes.code,
              message: callerVaRes.message,
              offset: range.file_offset,
              bytesHex: null,
              violatedInvariant: "range layout",
            },
            verifiedRanges,
          };
        }
        const arch = archById(target) ?? DEFAULT_ARCH;
        const read = readSourceTargets(sourceInput.lines, arch);
        if (read.ok === false) {
          const bad = read.problem;
          return {
            refusal: {
              code: bad.code,
              message: bad.message,
              offset: bad.offset,
              bytesHex: null,
              violatedInvariant: "source label",
              sourceLine: bad.line,
              intendedLabel: bad.intendedLabel,
              intendedOffset: bad.intendedOffset,
              actualTarget: bad.actualTarget,
            },
            verifiedRanges,
          };
        }
        const decoded = decodeForArch(arch, used);
        if (decoded.ok === false) {
          return {
            refusal: {
              code: decoded.code,
              message: decoded.message,
              offset: decoded.offset,
              bytesHex: decoded.bytesHex,
              violatedInvariant: "decode",
            },
            verifiedRanges,
          };
        }
        const targetRanges: SourceCallTargetRange[] = [];
        for (let i = 0; i < placed.targets.length; i++) {
          const placedTarget = placed.targets[i]!;
          targetRanges.push({
            entryVa: placedTarget.entryVa,
            codeBytes: placedTarget.contract.code_bytes,
            allowedOffsets: placedTarget.allowedOffsets,
          });
        }
        const claim = checkSourceTargets(
          read.claims,
          decoded.insns,
          callerVaRes.vaddr,
          arch,
          null,
          targetRanges.length > 0 ? targetRanges : null,
        );
        if (claim !== null) {
          return {
            refusal: {
              code: claim.code,
              message: claim.message,
              offset: claim.offset,
              bytesHex: null,
              violatedInvariant: "source target",
              sourceLine: claim.line,
              intendedLabel: claim.intendedLabel,
              intendedOffset: claim.intendedOffset,
              actualTarget: claim.actualTarget,
            },
            verifiedRanges,
          };
        }
      }
      // The bundle's bytes were checked against its pin above, and re-verifying them as a
      // standalone leaf would judge them against the wrong ABI.
      continue;
    }
    verifiedRanges.push(range.range_id);
    if (range.used_length === 0) {
      continue;
    }
    const used = usedBytes(app, range);
    const callerVaRes = resolveProjectRangeVa(app, range.file_offset, used.length);
    if (callerVaRes.ok === false) {
      return {
        refusal: {
          code: callerVaRes.code,
          message: callerVaRes.message,
          offset: range.file_offset,
          bytesHex: null,
          violatedInvariant: "range layout",
        },
        verifiedRanges,
      };
    }
    const result = verifyLeaf(
      used,
      profile,
      {
        callerRangeId: range.range_id,
        callerVa: callerVaRes.vaddr,
        targets: placed.targets,
      },
      null,
      hasSource ? sourceInput.lines : null,
      hasSource ? sourceInput.wordOrder : "bytes",
      null,
      null,
      null,
      effectiveAllowedSyscallsByRange !== null ? (effectiveAllowedSyscallsByRange.get(range.range_id) ?? null) : null,
    );
    if (result.ok === false) {
      const refusal: RangeRefusal = {
        code: result.code,
        message: result.message,
        offset: result.offset,
        bytesHex: result.bytesHex,
        violatedInvariant: result.violatedInvariant,
      };
      if (result.callDiagnostic !== undefined) {
        refusal.callDiagnostic = result.callDiagnostic;
      }
      if (result.sourceLine !== null) {
        refusal.sourceLine = result.sourceLine;
        refusal.intendedLabel = result.intendedLabel;
        refusal.intendedOffset = result.intendedOffset;
        refusal.actualTarget = result.actualTarget;
      }
      return {
        refusal,
        verifiedRanges,
      };
    }
  }
  return { refusal: null, verifiedRanges };
}

function verifyRanges(
  app: readonly number[],
  ranges: readonly RangeSpec[],
  placementsTrusted: boolean,
  profile: LeafProfile = LEAF_PROFILE,
  target: string = TARGET,
  allowedSyscallsByRange: ReadonlyMap<string, AllowedRangeSyscalls> | null = null,
  allowedSyscalls?: readonly string[],
  sourceInput: RangeSourceInput | null = null,
): RangeRefusal | null {
  return verifyRangesScoped(
    app,
    ranges,
    placementsTrusted,
    null,
    profile,
    target,
    allowedSyscallsByRange,
    allowedSyscalls,
    sourceInput,
  ).refusal;
}

/**
 * Runs a range's public cases in the isolated guest and compares the leaf's return
 * value with the number each case names in `stdout`. The envelope would print that
 * number as a line; the guest returns it in `rax`, which is the same value one layer
 * lower. A case that cannot be run is a refusal, not a pass.
 */
function runCases(
  leaf: readonly number[],
  tests: string,
  targetArch: string = DEFAULT_ARCH.id,
  profileId?: string,
): { ok: true; results: CaseResult[] } | { ok: false; code: string; message: string; results: CaseResult[] } {
  const parsed = parseSuite(tests);
  const results: CaseResult[] = [];
  if (parsed.suite === null) {
    return { ok: false, code: "case-invalid", message: parsed.detail === "" ? parsed.error : parsed.detail, results };
  }
  const code = Uint8Array.from(leaf);
  for (const testCase of parsed.suite.cases) {
    const input = hexToBytes(testCase.stdin_hex);
    if (input === null) {
      return { ok: false, code: "case-invalid", message: testCase.name + ": stdin_hex is not hex", results };
    }
    const reply: RunReply = runGuest({
      code,
      stdin: input,
      limits: limitsFor(testCase),
      trace: false,
      maxSteps: 0,
      unverified: false,
      /* A project is untrusted input, so its cases never get to run on a host without the
       * namespaces: the run is refused, the same way the command line refuses it. */
      requireNamespaces: true,
      targetArch,
      profileId,
    });
    if (reply.error !== "") {
      /* A host that cannot build the helper, match the target architecture, give the guest
       * its namespaces, or deny it the host file system did not run the case: that is the
       * host, not the project's case. */
      const host: boolean =
        reply.error.indexOf("helper") >= 0 ||
        reply.error === "guest-exec-missing" ||
        reply.error === "guest-build" ||
        reply.error === "guest-spawn" ||
        reply.error === "guest-nonsense" ||
        reply.error === "wsl-missing" ||
        reply.error === "wsl-no-distribution" ||
        reply.error === "wsl-not-wsl2" ||
        reply.error === "arch-mismatch" ||
        reply.error === "namespaces-unavailable" ||
        reply.error === "isolation-unavailable";
      const code = host ? "host-unavailable" : "case-invalid";
      return { ok: false, code, message: reply.error + ": " + reply.detail, results };
    }
    const run = reply.run;
    const expected = parseExpectedLeafInt(testCase.stdout);
    const ok = leafResultMatchesExpected(run.outcome, run.result, run.resultDec, expected);
    results.push({
      name: testCase.name,
      ok,
      detail: formatLeafCaseDetail(run.outcome, run.result, run.resultDec, expected, ok),
    });
  }
  for (const result of results) {
    if (!result.ok) {
      return { ok: false, code: "case-failed", message: result.name + ": " + result.detail, results };
    }
  }
  return { ok: true, results };
}

type SuiteState =
  | { kind: "empty" }
  | { kind: "cases" }
  | { kind: "invalid"; message: string };

/** What the tests file says. A file that will not parse is a refusal, not an empty suite. */
function suiteState(tests: string): SuiteState {
  const parsed = parseSuite(tests);
  if (parsed.suite === null) {
    return { kind: "invalid", message: parsed.detail === "" ? parsed.error : parsed.detail };
  }
  return parsed.suite.cases.length > 0 ? { kind: "cases" } : { kind: "empty" };
}

function sameBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i++) {
    if ((left[i] as number) !== (right[i] as number)) {
      return false;
    }
  }
  return true;
}

function authorReceiptPresent(dir: string): boolean {
  return existsSync(join(dir, "receipt.json"));
}

function publish(
  project: Project,
  key: string,
  app: readonly number[],
  rangeId: string | null,
  expectedBase: string | null,
  maxImageBytes?: number,
): { ok: true; digest: string; cases: CaseResult[] } | { ok: false; code: string; message: string } {
  // A project is untrusted input, so the working image is written only through a real
  // `app` entry inside it.
  const unsafe = workingImageProblem(project.dir);
  if (unsafe !== null) {
    return { ok: false, code: unsafe.code, message: unsafe.message };
  }
  // A receipt records what was verified, so the public cases run before publication
  // and a failing case stops it.
  let publicResults: CaseResult[] = [];
  const suite = suiteState(project.tests);
  if (suite.kind === "invalid") {
    return { ok: false, code: "suite-invalid", message: suite.message };
  }
  if (suite.kind === "cases") {
    const range = rangeId === null ? (project.file.ranges[0] as RangeSpec) : findRange(project, rangeId);
    if (range === null) {
      return { ok: false, code: "range-unknown", message: "no range named " + String(rangeId) };
    }
    if (range.kind === "data") {
      return { ok: false, code: "range-not-executable", message: "cannot execute data range " + range.range_id };
    }
    const ran = runCases(usedBytes(app, range), project.tests, project.file.target, projectProfile(project).id);
    if (ran.ok === false) {
      return { ok: false, code: ran.code, message: ran.message };
    }
    publicResults = ran.results;
  }
  const envelope = inspectImageEnvelope(app, maxImageBytes);
  if (envelope.ok === false) {
    return { ok: false, code: envelope.code, message: envelope.message };
  }
  const exFile = readProjectExceptions(project.dir);
  if (exFile.kind === "error") {
    return { ok: false, code: exFile.code, message: exFile.message };
  }
  const exceptionsDigest = exFile.kind === "present" ? exFile.sha256 : null;
  const receipt = buildReceipt({ ...project, app: app.slice() }, expectedBase, publicResults, envelope.digest, exceptionsDigest);
  const sealed: SealedReceipt = sealReceipt(receipt, key);
  // The criteria are stored beside the image, so a later revision is checked against the
  // intent and cases it was accepted against, not the ones the project holds now.
  const committed = commitRevision(project.dir, {
    app,
    sealed,
    expectedBase,
    intent: project.intent,
    tests: project.tests,
  });
  if (committed.ok === false) {
    return { ok: false, code: committed.code, message: committed.message };
  }
  const written = writeWorkingImage(project.dir, app);
  if (written !== null) {
    return { ok: false, code: written.code, message: written.message };
  }
  return { ok: true, digest: committed.digest, cases: publicResults };
}

/**
 * The ranges, the container bytes, and the starter text a create starts from. A template
 * supplies all of them; explicit `--range` tokens supply the ranges and nothing else.
 */
type CreateStart = {
  ok: true;
  ranges: RangeSpec[];
  /** Bytes copied to offset 0 of the new image before the leaf: a template's container. */
  header: number[];
  /** Pinned envelope offset, or null when the start carries no envelope. */
  envelopeOffset: number | null;
  /** Pinned envelope bytes copied verbatim to `envelopeOffset`, or null. */
  envelope: number[] | null;
  /** Minimum total byte length of the new image. */
  imageSize: number;
  /** The starter leaf a template names, or null. */
  leaf: number[] | null;
  intent: string;
  tests: string;
  fuzz: string | null;
  target: string;
  abi: string;
  /** The template the start came from, or null when explicit `--range` tokens supplied it. */
  template: string | null;
};

function createStart(args: Args, rangeTexts: readonly string[]): CreateStart | { ok: false; status: number } {
  const templateName = flagValue(args, "template");
  const targetFlag = flagValue(args, "target");
  const abiFlag = flagValue(args, "abi");
  const target = targetFlag ?? TARGET;
  if (isKnownTarget(target) === false) {
    usageError("unknown --target " + target + "; known targets are " + KNOWN_TARGETS.join(", "));
    return { ok: false, status: EXIT_USAGE };
  }
  if (templateName === null) {
    const defaultAbi = defaultAbiForTarget(target) ?? LEAF_ABI;
    const abi = abiFlag ?? defaultAbi;
    const bounds = rangeBoundsFor(target, abi);
    if (bounds.ok === false) {
      if (bounds.code === "profile-verify-only") {
        refuse(bounds.code, bounds.message);
        return { ok: false, status: EXIT_REJECTED };
      }
      if (target === TARGET) {
        usageError(
          "unknown --abi " +
            abi +
            "; known profiles are zerolang-leaf-v1, zerolang-func-v2, zerolang-func-v3, zerolang-stream-v1, zerolang-simd-v1, zerolang-simd-v2, zerolang-module-v1, zerolang-sse4-v1, zerolang-sse4-v2, zerolang-avx2-v1, zerolang-avx2-v2, zerolang-avx512-v1, zerolang-avx512-v2, zerolang-kernel-avx512-v1, zerolang-kernel-avx512-v2",
        );
      } else {
        usageError(bounds.message);
      }
      return { ok: false, status: EXIT_USAGE };
    }
    if (rangeTexts.length === 0) {
      usageError("create needs at least one --range id:offset:capacity, or a --template <name>");
      return { ok: false, status: EXIT_USAGE };
    }
    let maxImageBytes: number | undefined = undefined;
    if (hasFlag(args, "max-image-bytes")) {
      const rawMax = flagValue(args, "max-image-bytes");
      if (rawMax === null) {
        usageError("--max-image-bytes needs a value");
        return { ok: false, status: EXIT_USAGE };
      }
      const parsedMax = parseMaxImageBytes(rawMax);
      if (parsedMax === null) {
        usageError(MAX_IMAGE_BYTES_USAGE);
        return { ok: false, status: EXIT_USAGE };
      }
      maxImageBytes = parsedMax;
    }
    const parsed = parseRanges(rangeTexts, abi, target, maxImageBytes);
    if (Array.isArray(parsed) === false) {
      const problem = parsed as { code: string; message: string };
      refuse(problem.code, problem.message);
      return { ok: false, status: EXIT_REJECTED };
    }
    return {
      ok: true,
      ranges: parsed as RangeSpec[],
      header: [],
      envelopeOffset: null,
      envelope: null,
      imageSize: 0,
      leaf: null,
      intent: INTENT_TEMPLATE,
      tests: TESTS_TEMPLATE,
      fuzz: null,
      target,
      abi,
      template: null,
    };
  }

  let template: Template | null = findTemplate(templateName, archById(target) ?? DEFAULT_ARCH);
  if (template === null) {
    for (let i = 0; i < TEMPLATES.length; i++) {
      const candidate = TEMPLATES[i] as Template;
      if (candidate.name === templateName) {
        template = candidate;
        break;
      }
    }
  }
  if (template === null) {
    const wasmTpl: WasmTemplate | null = findWasmTemplate(templateName);
    if (wasmTpl === null) {
      const names: string[] = [];
      for (let i = 0; i < TEMPLATES.length; i++) {
        names.push((TEMPLATES[i] as Template).name);
      }
      for (let i = 0; i < WASM_TEMPLATES.length; i++) {
        names.push((WASM_TEMPLATES[i] as WasmTemplate).name);
      }
      usageError("no template named " + templateName + "; this build has " + names.join(", "));
      return { ok: false, status: EXIT_USAGE };
    }
    if (targetFlag !== null && target !== wasmTpl.target) {
      usageError("--template " + wasmTpl.name + " targets " + wasmTpl.target + "; do not pass --target " + target + " with it");
      return { ok: false, status: EXIT_USAGE };
    }
    if (abiFlag !== null) {
      usageError("--template " + wasmTpl.name + " fixes its own ABI; do not pass --abi with it");
      return { ok: false, status: EXIT_USAGE };
    }
    if (rangeTexts.length > 0) {
      usageError("--template " + wasmTpl.name + " places its own range; do not pass --range with it");
      return { ok: false, status: EXIT_USAGE };
    }
    const header = wasmTemplateHeader(wasmTpl);
    const starter = wasmTemplateStarter(wasmTpl);
    if (header === null || starter === null) {
      refuse("bad-hex", "the template " + wasmTpl.name + " does not hold hex bytes");
      return { ok: false, status: EXIT_REJECTED };
    }
    if (header.length > wasmTpl.file_offset) {
      refuse("capacity-overflow", "the template " + wasmTpl.name + " has a header that runs into its range");
      return { ok: false, status: EXIT_REJECTED };
    }
    const ranges: RangeSpec[] = [{
      range_id: wasmTpl.range_id,
      file_offset: wasmTpl.file_offset,
      capacity: wasmTpl.capacity,
      used_length: 0,
      allowed_edges: [],
    }];
    return {
      ok: true,
      ranges,
      header,
      envelopeOffset: null,
      envelope: null,
      imageSize: 0,
      leaf: starter,
      intent: wasmTpl.intent,
      tests: wasmTpl.tests,
      fuzz: '{\n  "schema": "zerolang-fuzz-v1",\n  "mode": "wasm",\n  "seed": 1,\n  "iterations": 200,\n  "max_input": 4096\n}\n',
      target: wasmTpl.target,
      abi: wasmTpl.abi,
      template: wasmTpl.name,
    };
  }
  if (targetFlag !== null && target !== template.target) {
    usageError("--template " + template.name + " targets " + template.target + "; do not pass --target " + target + " with it");
    return { ok: false, status: EXIT_USAGE };
  }
  if (abiFlag !== null) {
    usageError("--template " + template.name + " fixes its own ABI; do not pass --abi with it");
    return { ok: false, status: EXIT_USAGE };
  }
  if (rangeTexts.length > 0) {
    usageError("--template " + template.name + " places its own range; do not pass --range with it");
    return { ok: false, status: EXIT_USAGE };
  }
  const header = templateHeader(template);
  const starter = templateLeaf(template);
  if (header === null || starter === null) {
    refuse("bad-hex", "the template " + template.name + " does not hold hex bytes");
    return { ok: false, status: EXIT_REJECTED };
  }
  let envelope: number[] | null = null;
  if (template.envelope_offset !== null || template.envelope_hex !== null) {
    if (template.envelope_offset === null || template.envelope_hex === null) {
      refuse("elf-envelope", "the template " + template.name + " has an incomplete envelope pin");
      return { ok: false, status: EXIT_REJECTED };
    }
    envelope = templateEnvelope(template);
    if (envelope === null) {
      refuse("bad-hex", "the template " + template.name + " envelope does not hold hex bytes");
      return { ok: false, status: EXIT_REJECTED };
    }
    if (
      header.length > template.envelope_offset ||
      template.envelope_offset + envelope.length > template.file_offset
    ) {
      refuse("capacity-overflow", "the template " + template.name + " envelope overlaps its header or range");
      return { ok: false, status: EXIT_REJECTED };
    }
  }
  // The container is copied to the front of the image and the leaf goes in its range, so
  // the two never overlap.
  if (header.length > template.file_offset) {
    refuse("capacity-overflow", "the template " + template.name + " has a header that runs into its range");
    return { ok: false, status: EXIT_REJECTED };
  }
  const ranges: RangeSpec[] = [{
    range_id: template.range_id,
    file_offset: template.file_offset,
    capacity: template.capacity,
    used_length: 0,
    allowed_edges: [],
  }];
  return {
    ok: true,
    ranges,
    header,
    envelopeOffset: template.envelope_offset,
    envelope,
    imageSize: template.image_size,
    leaf: starter,
    intent: template.intent,
    tests: template.tests,
    fuzz: template.fuzz ?? null,
    target: template.target,
    abi: template.abi,
    template: template.name,
  };
}

function createCommand(args: Args): number {
  const createMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (createMode.ok === false) {
    return usageError(createMode.detail);
  }
  const target = args.positionals.length > 0 ? (args.positionals[0] as string) : "";
  if (target === "") {
    return usageError("a project needs a directory: zero new <dir>, or zero create <dir> --range id:offset:capacity --leaf <hex>");
  }
  if (hasUnsafePathChars(target)) {
    return usageError("project directory path contains control characters");
  }
  if (existsSync(join(target, "project.json"))) {
    return refuse("exists", target + " already holds a project");
  }
  const start = createStart(args, flagValues(args, "range"));
  if (start.ok === false) {
    return start.status;
  }
  const shaped = start;
  const ranges = shaped.ranges;

  let firstCodeRange: RangeSpec | null = null;
  for (let i = 0; i < ranges.length; i++) {
    if (ranges[i]!.kind !== "data") {
      firstCodeRange = ranges[i]!;
      break;
    }
  }
  if (firstCodeRange === null) {
    return refuse("project-invalid", "project must declare at least one executable code range");
  }
  const first = firstCodeRange;

  const leafHex = flagValue(args, "leaf");
  const leafFile = flagValue(args, "leaf-file");
  if (leafHex !== null && leafFile !== null) {
    return usageError("--leaf and --leaf-file both name the bytes; pass one");
  }
  let leaf = shaped.leaf;
  /* The leaf's own hex source, when it is written as instruction-framed lines: an
   * annotation on a branch or call is checked against the bytes, so `create` passes the
   * lines it was given rather than only the bytes it decoded. */
  let leafSource: readonly HexLine[] | null = null;
  let leafWordOrder: WordOrder = "bytes";
  let leafText: string | null = leafHex;
  if (leafFile !== null) {
    const read = readLeafFile(leafFile, first.capacity);
    if (read.ok === false) {
      if (read.status === "unreadable") {
        return usageError(read.message);
      }
      if (read.status === "capacity") {
        return refuse("capacity-overflow", read.message);
      }
      return refuse("leaf-file-too-large", read.message);
    }
    leafText = read.text;
  }
  if (leafText !== null) {
    const parsedLeaf = parseHexInput(leafText);
    if (parsedLeaf.ok === false) {
      return refuse(
        "bad-hex",
        leafFile !== null ? "the --leaf-file value is not hex bytes" : "the --leaf value is not hex bytes",
      );
    }
    leaf = parsedLeaf.bytes;
    leafSource = parsedLeaf.lines;
    leafWordOrder = parsedLeaf.wordOrder;
  } else if (leaf === null) {
    return usageError("create needs --leaf \"<hex>\" or --leaf-file <path> for the first range");
  }
  if (leaf.length > first.capacity) {
    return refuse("capacity-overflow", "the leaf is larger than the first range's capacity");
  }
  const allowSyscallsArg = flagValue(args, "allow-syscalls");
  let initialAllowedSyscalls: string[] | undefined = undefined;
  if (allowSyscallsArg !== null) {
    const resolvedSys = resolveProjectAllowedSyscallsArg(allowSyscallsArg, shaped.target);
    if (resolvedSys.ok === false) {
      return usageError(resolvedSys.message);
    }
    if (resolvedSys.syscalls !== null) {
      initialAllowedSyscalls = resolvedSys.syscalls;
    }
  }
  if (isWasmTarget(shaped.target)) {
    return refuse(
      "target-not-implemented",
      "verifier for target " + shaped.target + " is not implemented in this build",
    );
  }
  const arch = archById(shaped.target) ?? DEFAULT_ARCH;
  const profile = profileForAbi(shaped.abi, arch) ?? defaultProfileForArch(arch);
  const verified = verifyLeaf(leaf, profile, null, null, leafSource, leafWordOrder);
  if (verified.ok === false) {
    emit(JSON.stringify({ ok: false, code: verified.code, message: verified.message, verifier: verified }, null, 2));
    return EXIT_REJECTED;
  }

  let end = shaped.imageSize;
  for (const range of ranges) {
    const rangeEnd = range.file_offset + range.capacity;
    if (rangeEnd > end) {
      end = rangeEnd;
    }
  }
  for (const range of ranges) {
    if (range.kind !== "data") {
      range.used_length = 0;
    }
  }
  first.used_length = leaf.length;
  const trapByte = trapByteForTarget(shaped.target);
  const shapedArch = archById(shaped.target);
  const app: number[] = [];
  for (let i = 0; i < end; i++) {
    app.push(shapedArch !== null ? trapByteAt(shapedArch, i) : trapByte);
  }
  for (const range of ranges) {
    if (range.kind === "data") {
      for (let i = 0; i < range.capacity; i++) {
        app[range.file_offset + i] = 0;
      }
    }
  }
  for (let i = 0; i < shaped.header.length; i++) {
    app[i] = shaped.header[i] as number;
  }
  if (shaped.envelopeOffset !== null && shaped.envelope !== null) {
    for (let i = 0; i < shaped.envelope.length; i++) {
      app[shaped.envelopeOffset + i] = shaped.envelope[i] as number;
    }
  }
  for (let i = 0; i < leaf.length; i++) {
    app[first.file_offset + i] = leaf[i] as number;
  }

  const intent = readTextFlag(args, "intent-file") ?? shaped.intent;
  const tests = readTextFlag(args, "tests-file") ?? shaped.tests;

  // The cases run before anything is written, so a project that cannot pass its own
  // spec leaves no half-made directory behind.
  const suite = suiteState(tests);
  if (suite.kind === "invalid") {
    return refuse("suite-invalid", suite.message);
  }
  if (suite.kind === "cases") {
    const ran = runCases(leaf, tests, shaped.target, profile.id);
    if (ran.ok === false) {
      return refuse(ran.code, ran.message);
    }
  }

  // The key belongs to the evaluator and lives outside the project, so it is opened
  // before anything is written: a host that cannot keep a key leaves no project behind.
  const evaluatorKey = openEvaluatorKey();
  if (evaluatorKey.ok === false) {
    return refuse(evaluatorKey.code, evaluatorKey.message);
  }

  const file: ProjectFile = { schema: PROJECT_SCHEMA, target: shaped.target, abi: shaped.abi, ranges };
  if (initialAllowedSyscalls !== undefined) {
    file.allowed_syscalls = initialAllowedSyscalls;
  }
  try {
    mkdirSync(join(target, "tests"), { recursive: true });
  } catch (error) {
    return refuse("store-unavailable", (error as Error).message);
  }
  // The criteria are written by the tool, so a symlink planted at either name in a
  // directory that does not hold a project yet is refused rather than followed.
  const intentWritten = writeProjectText(target, ["intent.md"], intent);
  if (intentWritten !== null) {
    return refuse(intentWritten.code, intentWritten.message);
  }
  const testsWritten = writeProjectText(target, ["tests", "public.json"], tests);
  if (testsWritten !== null) {
    return refuse(testsWritten.code, testsWritten.message);
  }
  if (shaped.fuzz !== null) {
    const fuzzWritten = writeProjectText(target, ["tests", "fuzz.json"], shaped.fuzz);
    if (fuzzWritten !== null) {
      return refuse(fuzzWritten.code, fuzzWritten.message);
    }
  }
  const table = writeProjectFile(target, file);
  if (table !== null) {
    return refuse(table.code, table.message);
  }
  const opened = openStore(target);
  if (opened.ok === false) {
    return refuse(opened.code, opened.message);
  }
  const project: Project = { dir: target, file, intent, tests, app };
  const published = publish(project, evaluatorKey.key, app, first.range_id, null);
  if (published.ok === false) {
    return refuse(published.code, published.message);
  }
  // A template start reports the starter the project holds, the slot it sits in, and the
  // command that replaces it, so the first authoring step needs no reading.
  const quotedTarget = shellQuoteArgOrNull(target);
  const quotedRange = shellQuoteArgOrNull(first.range_id);
  const report = {
    ok: true,
    project: target,
    revision: published.digest,
    ranges: ranges.length,
    bytes: app.length,
    template: shaped.template,
    range_id: first.range_id,
    range_offset: first.file_offset,
    range_capacity: first.capacity,
    used_length: leaf.length,
    starter_hex: shaped.template === null ? null : toHex(leaf),
    next: shaped.template === null || quotedTarget === null || quotedRange === null
      ? null
      : "zero write --project " + quotedTarget + " --range " + quotedRange + " --leaf-file leaf.hex --intent-file intent.md --tests-file tests.json",
    next_argv: shaped.template === null
      ? null
      : ["zero", "write", "--project", target, "--range", first.range_id, "--leaf-file", "leaf.hex", "--intent-file", "intent.md", "--tests-file", "tests.json"],
    cases: published.cases,
  };
  if (createMode.compact) {
    emit(JSON.stringify({
      ok: true,
      dir: target,
      target: shaped.target,
      abi: shaped.abi,
      revision: published.digest,
      ranges: ranges.length,
      range_id: first.range_id,
      used_length: leaf.length,
      cases: published.cases.length,
    }));
    return EXIT_OK;
  }
  emit(JSON.stringify(report, null, 2));
  return EXIT_OK;
}

function loadForCommand(args: Args): { ok: true; project: Project } | { ok: false; status: number } {
  const dir = flagValue(args, "project");
  if (dir === null) {
    usageError("this command needs --project <dir>");
    return { ok: false, status: EXIT_USAGE };
  }
  const loaded = loadProject(dir);
  if (loaded.ok === false) {
    refuse(loaded.code, loaded.message);
    return { ok: false, status: EXIT_REJECTED };
  }
  return { ok: true, project: loaded.project };
}

function observeCommand(args: Args): number {
  const observeMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (observeMode.ok === false) {
    return usageError(observeMode.detail);
  }
  const wantFlow = hasFlag(args, "flow");
  if (observeMode.explicitCompact && wantFlow) {
    return usageError("--compact cannot be combined with --flow");
  }
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  const current = currentDigest(project.dir);
  if (current === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const revision = loadRevision(project.dir, current);
  if (revision.ok === false) {
    return refuse(revision.code, revision.message);
  }
  // The report names an authenticated receipt, so the receipt is checked before anything
  // from it is reported: an unauthenticated one could name ranges and digests the
  // evaluator never recorded.
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const exRes = projectExceptionsText(project.dir);
  if (exRes.ok === false) return refuse(exRes.code, exRes.message);
  const checked = checkReceipt(
    revision.sealed,
    { app: revision.app, intent: project.intent, tests: project.tests, exceptions: exRes.text },
    key,
  );
  if (checked.ok === false) {
    return refuse("receipt-untrusted", checked.message);
  }
  const wanted = flagValue(args, "range");
  const ranges = revision.sealed.receipt.ranges;
  let chosen: RangeRecord | null = null;
  if (wanted === null) {
    if (ranges.length > 0) {
      chosen = ranges[0] as RangeRecord;
    }
  } else {
    for (const range of ranges) {
      if (range.range_id === wanted) {
        chosen = range;
      }
    }
    if (chosen === null) {
      return refuse("range-unknown", "no range named " + wanted);
    }
  }
  if (chosen === null) {
    emit(JSON.stringify({ ok: true, revision: current, ranges: 0 }, null, 2));
    return EXIT_OK;
  }
  const range = chosen;
  const bytes = revision.app.slice(range.file_offset, range.file_offset + range.used_length);
  // The flow describes the revision this report names, so its placements and its profile
  // come from the authenticated receipt, not from working files an author may have changed
  // since: `app` may hold unpublished bytes and `project.json` a newer ABI.
  const acceptedRanges: RangeSpec[] = [];
  for (const record of ranges) {
    const spec: RangeSpec = {
      range_id: record.range_id,
      file_offset: record.file_offset,
      capacity: record.capacity,
      used_length: record.used_length,
      allowed_edges: record.allowed_edges.slice(),
    };
    if (record.kind === "data") {
      spec.kind = "data";
    }
    if (record.bundle !== undefined) {
      spec.catalog = {
        id: record.bundle.id,
        version: record.bundle.version,
        bundle_digest: record.bundle.digest,
      };
    }
    acceptedRanges.push(spec);
  }
  if (isWasmTarget(revision.sealed.receipt.target)) {
    return refuse(
      "target-not-implemented",
      "observe is not supported for WebAssembly target " + revision.sealed.receipt.target,
    );
  }
  const receiptArch = archById(revision.sealed.receipt.target);
  const effectiveArch = receiptArch === null ? DEFAULT_ARCH : receiptArch;
  const acceptedProfile = profileForAbi(
    revision.sealed.receipt.abi,
    effectiveArch,
  ) ?? defaultProfileForArch(effectiveArch);

  // The same two facts `zero lsp` shows on hover: the decoded instruction boundaries, and
  // the verifier's abstract state before each instruction. The state is solved with this
  // project's profile and with the call targets the receipt's placements resolve, which is
  // how `test` and `edit` verify the range, so a call inside it reads the same here. A
  // range that holds a catalog placement has no leaf proof of its own, and nothing is
  // claimed for it.
  const instructions: InstructionLine[] = [];
  if (receiptArch !== null) {
    const decoded = decodeForArch(receiptArch, bytes);
    if (decoded.ok) {
      for (const insn of decoded.insns) {
        instructions.push({
          offset: insn.offset,
          length: insn.length,
          bytes_hex: insn.bytesHex,
          op: insn.opName,
          target: insn.branchTarget,
        });
      }
    }
  }
  const report = {
    ok: true,
    revision: current,
    range_id: range.range_id,
    file_offset: range.file_offset,
    image_relative_va: range.image_relative_va,
    capacity: range.capacity,
    used_length: range.used_length,
    bytes_hex: toHex(bytes),
    allowed_edges: range.allowed_edges,
    digest: range.digest,
    receipt_digest: revision.sealed.seal.digest,
    instructions,
  };
  if (observeMode.compact && !wantFlow) {
    emit(JSON.stringify({
      ok: true,
      revision: current,
      range_id: range.range_id,
      file_offset: range.file_offset,
      capacity: range.capacity,
      used_length: range.used_length,
      instructions: instructions.length,
      bytes_hex: toHex(bytes),
    }));
    return EXIT_OK;
  }
  /* The state before every instruction is a large answer for a large range, so it is
   * reported when it is asked for. The boundaries above are always reported. */
  if (hasFlag(args, "flow")) {
    emit(JSON.stringify({ ...report, flow: rangeFlow(revision.app, acceptedRanges, acceptedProfile, range, bytes, project.file.allowed_syscalls) }, null, 2));
    return EXIT_OK;
  }
  emit(JSON.stringify(report, null, 2));
  return EXIT_OK;
}

/** One decoded instruction of a range, as `observe` reports it. */
type InstructionLine = {
  offset: number;
  length: number;
  bytes_hex: string;
  op: string;
  target: number | null;
};

/**
 * The verifier's state before every instruction of one range, or the reason there is
 * none. The project's profile, placement targets, verified ELF read-only regions, and
 * proved standalone syscalls are the ones `verify` and `test` verify with.
 */
function rangeFlow(
  app: readonly number[],
  ranges: readonly RangeSpec[],
  profile: LeafProfile,
  range: RangeRecord,
  bytes: readonly number[],
  projectAllowedSyscalls?: readonly string[],
): { ok: true; steps: { offset: number; state: FlowSummary }[] } | { ok: false; code: string; message: string; offset: number | null } {
  if (range.kind === "data") {
    return {
      ok: false,
      code: "data-range",
      message: "range " + range.range_id + " holds non-executable data, not code",
      offset: null,
    };
  }
  for (const spec of ranges) {
    if (spec.range_id === range.range_id && spec.catalog !== undefined) {
      return {
        ok: false,
        code: "catalog-range",
        message: "range " + range.range_id + " holds " + spec.catalog.id + "@" + spec.catalog.version +
          ", and its bundle contract is what verifies it",
        offset: null,
      };
    }
  }
  const placed = placementTargets(app, ranges);
  if (placed.ok === false) {
    return { ok: false, code: placed.code, message: placed.message, offset: null };
  }
  const callerVaRes = resolveProjectRangeVa(app, range.file_offset, bytes.length);
  if (callerVaRes.ok === false) {
    return { ok: false, code: callerVaRes.code, message: callerVaRes.message, offset: range.file_offset };
  }
  let jumpTableCtx: JumpTableContext | null = null;
  let rangeAllowedSyscalls: AllowedRangeSyscalls | null = null;
  if (hasElfMagic(app)) {
    const inspectedEnv = inspectImageEnvelope(app);
    const authoredForElf: AuthoredRange[] = [];
    const catalogForElf: CatalogRange[] = [];
    const dataRanges: DataRange[] = [];
    const pinnedForElf: string[] = [];
    let allCatalogResolved = true;
    for (const spec of ranges) {
      if (spec.kind === "data") {
        dataRanges.push({
          range_id: spec.range_id,
          file_offset: spec.file_offset,
          capacity: spec.capacity,
          used_length: spec.used_length,
        });
        continue;
      }
      authoredForElf.push({
        range_id: spec.range_id,
        file_offset: spec.file_offset,
        capacity: spec.capacity,
        used_length: spec.used_length,
        allowed_edges: spec.allowed_edges,
      });
      if (spec.catalog !== undefined) {
        const resolved = resolveBundle(spec.catalog);
        if (resolved.ok === false) {
          allCatalogResolved = false;
          break;
        }
        catalogForElf.push({
          range_id: spec.range_id,
          file_offset: spec.file_offset,
          capacity: spec.capacity,
          used_length: spec.used_length,
          verification_mode: resolved.contract.verification_mode,
          side_effect_class: resolved.contract.memory.side_effect_class,
        });
        pinnedForElf.push(spec.range_id);
      }
    }
    if (allCatalogResolved) {
      const elfArch = archById(profile.target) ?? DEFAULT_ARCH;
      const elfLayout: ElfLayout = inspectedEnv.kind === "pinned" ? "envelope" : "standalone";
      const elfVerdict = verifyElf(app, {
        ranges: authoredForElf,
        catalog: catalogForElf,
        dataRanges,
        pinnedCatalog: pinnedForElf,
        layout: elfLayout,
        arch: elfArch,
        profile,
        allowedSyscalls: projectAllowedSyscalls,
      });
      if (elfVerdict.ok) {
        const rangeCodeVa = codeVaForRange(elfVerdict.elf.segments, range.file_offset, bytes.length);
        if (rangeCodeVa !== null) {
          const roRegions = extractElfRoRegions(app, elfVerdict.elf.segments);
          if (roRegions.length > 0) {
            jumpTableCtx = { codeVa: rangeCodeVa, roRegions, isPie: elfVerdict.elf.type === 3 };
          }
        }
        if (
          projectAllowedSyscalls !== undefined &&
          projectAllowedSyscalls.length > 0
        ) {
          const syscallRanges: SyscallOffsetRange[] = [];
          for (const spec of ranges) {
            if (spec.kind === "data") continue;
            syscallRanges.push({
              range_id: spec.range_id,
              file_offset: spec.file_offset,
              used_length: spec.used_length,
            });
          }
          const byRange = allowedSyscallOffsetsByRange(syscallRanges, elfVerdict.syscalls);
          rangeAllowedSyscalls = byRange.get(range.range_id) ?? null;
        }
      }
    }
  }
  const report = leafFlow(
    bytes,
    profile,
    null,
    {
      callerRangeId: range.range_id,
      callerVa: callerVaRes.vaddr,
      targets: placed.targets,
    },
    jumpTableCtx,
    null,
    rangeAllowedSyscalls,
  );
  if (report.ok === false) {
    return { ok: false, code: report.code, message: report.message, offset: report.offset };
  }
  const steps: { offset: number; state: FlowSummary }[] = [];
  for (const step of report.steps) {
    steps.push({ offset: step.offset, state: step.state });
  }
  return { ok: true, steps: steps };
}

/**
 * Checks a hex file's rulers and branch comments against its bytes. Read-only: it reads
 * the file, maps its lines, and prints the problems in source order. Nothing is decoded
 * and nothing is written.
 */
function lintOffsetsCommand(args: Args): number {
  const mode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;
  const file = flagValue(args, "file");
  if (file === null) {
    return usageError("lint-offsets needs --file <path>");
  }
  const baseText = flagValue(args, "base");
  let base: number | null = null;
  if (baseText !== null) {
    const parsed = offsetNumber(baseText);
    if (parsed === null) {
      return usageError("--base must be a non-negative integer, in decimal or 0x hex");
    }
    base = parsed;
  }
  const target = flagValue(args, "target");
  if (
    target !== null &&
    target !== "linux-x86_64" &&
    target !== "linux-aarch64" &&
    target !== "wasm32" &&
    target !== "wasm64" &&
    target !== "wasm32-threads" &&
    target !== "wasm64-threads" &&
    !isWasmTarget(target)
  ) {
    return usageError(`unknown target "${target}"`);
  }
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    return usageError("cannot read " + file + ": " + (error as Error).message);
  }
  const parsed = parseHexWithMap(text, file);
  if (parsed.ok === false) {
    const errObj = {
      ok: false,
      code: parsed.error.code,
      message: parsed.error.message,
      line: parsed.error.line,
      file,
    };
    emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REJECTED;
  }
  const isThreads =
    target === "wasm32-threads" || target === "wasm64-threads" || (target !== null && isWasmThreadsTarget(target));
  const isWasm64 = target === "wasm64" || target === "wasm64-threads" || (target !== null && isWasm64Target(target));
  const isWasm = target === "wasm32" || target === "wasm32-threads" || isWasm64 || (target !== null && isWasmTarget(target));
  const parsedWasmFeatures = parseWasmFeaturesFromArgs(args);
  if (parsedWasmFeatures.ok === false) {
    return usageError("lint-offsets: " + parsedWasmFeatures.message);
  }
  if (!isWasm && hasAnyWasmFeature(parsedWasmFeatures.features)) {
    return usageError("lint-offsets: --wasm-features requires a WebAssembly --target");
  }
  const report = isWasm
    ? checkWasmOffsets(parsed.map, base, true, isWasm64, isThreads, parsedWasmFeatures.features)
    : target === "linux-aarch64"
      ? checkArm64Offsets(parsed.map, base)
      : checkOffsets(parsed.map, base);
  const first = report.problems[0] ?? null;
  if (compact) {
    if (first === null) {
      emit(JSON.stringify({
        ok: true,
        code: "offsets-match",
        file: report.file,
        problems: [],
      }));
      return EXIT_OK;
    }
    emit(JSON.stringify({
      ok: false,
      code: first.code,
      message: first.message,
      file: report.file,
      problem_count: report.problems.length,
      problems: report.problems.slice(0, 10),
    }));
    return EXIT_REJECTED;
  }
  emit(JSON.stringify({
    ok: first === null,
    code: first === null ? "offsets-match" : first.code,
    message: first === null ? "rulers and branch comments match the bytes" : first.message,
    ...report,
  }, null, 2));
  return first === null ? EXIT_OK : EXIT_REJECTED;
}

/** A non-negative byte offset written in decimal or with a `0x` prefix. */
function offsetNumber(text: string): number | null {
  if (/^0x[0-9a-fA-F]+$/.test(text)) {
    const value = parseInt(text.slice(2), 16);
    return Number.isSafeInteger(value) ? value : null;
  }
  if (/^[0-9]+$/.test(text)) {
    const value = parseInt(text, 10);
    return Number.isSafeInteger(value) ? value : null;
  }
  return null;
}

/** `zero lsp`: the stdio server runs until its client sends `exit` or closes the input. */
function lintElfSymbolCommand(args: Args): number {
  const mode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;
  if (hasFlag(args, "file")) {
    return usageError("lint: pass either --file or --elf, not both");
  }
  const elfPath = flagValue(args, "elf");
  if (elfPath === null || elfPath.length === 0) {
    return usageError("lint --elf requires an ELF file path");
  }
  const symbolArg = flagValue(args, "symbol");
  if (symbolArg === null || symbolArg.length === 0) {
    return usageError("lint --elf requires --symbol <name>");
  }
  let symbolVa: number | null = null;
  const vaRaw = flagValue(args, "symbol-va");
  if (vaRaw !== null) {
    const parsedVa = /^0x[0-9a-fA-F]+$/.test(vaRaw)
      ? parseInt(vaRaw.slice(2), 16)
      : /^[0-9]+$/.test(vaRaw)
        ? parseInt(vaRaw, 10)
        : NaN;
    if (!Number.isSafeInteger(parsedVa) || parsedVa < 0) {
      return usageError(`invalid --symbol-va value: ${vaRaw}`);
    }
    symbolVa = parsedVa;
  }
  const read = readForeignElfFileBounded(elfPath, MAX_FOREIGN_ELF_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfPath} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }
  const parsedElf = parseForeignElf(read.bytes);
  if (parsedElf.ok === false) {
    const obj = { ok: false, code: parsedElf.code, message: parsedElf.message };
    emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
    return EXIT_REJECTED;
  }
  const targetArg = flagValue(args, "target");
  if (targetArg !== null && targetArg !== parsedElf.elf.target) {
    return usageError(`--target "${targetArg}" conflicts with ELF e_machine target "${parsedElf.elf.target}"`);
  }
  const resolved = resolveElfSymbol(read.bytes, parsedElf.elf, symbolArg, symbolVa);
  if (resolved.ok === false) {
    emit(compact ? JSON.stringify(resolved) : JSON.stringify(resolved, null, 2));
    return EXIT_REJECTED;
  }
  const sym = resolved.resolved;
  const arch = archById(sym.target) ?? DEFAULT_ARCH;
  const outcome = lintDecodedBytes(sym.codeBytes, arch, sym.vaddr, `${elfPath}#${sym.symbol}`, sym.symbol);
  if (outcome.ok === false) {
    const errObj = { ok: false, code: outcome.code, message: outcome.message, line: outcome.line, file: `${elfPath}#${sym.symbol}` };
    emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REJECTED;
  }
  if (compact) {
    const first = outcome.report.problems[0] ?? null;
    if (first === null) {
      emit(JSON.stringify({
        ok: true,
        code: "lint-clean",
        file: outcome.report.file,
        problems: [],
        advisories: outcome.report.advisories.length,
      }));
      return EXIT_OK;
    }
    emit(JSON.stringify({
      ok: false,
      code: first.code,
      message: first.message,
      file: outcome.report.file,
      problem_count: outcome.report.problems.length,
      problems: outcome.report.problems.slice(0, 10),
    }));
    return EXIT_REJECTED;
  }
  emit(JSON.stringify(lintReportJson(outcome.report), null, 2));
  return outcome.report.problems.length === 0 ? EXIT_OK : EXIT_REJECTED;
}

type DisassembleElfSymbolInfo = {
  name: string;
  vaddr: string;
  file_offset: number;
  size: number;
  elf_type: string;
  code_sha256: string;
  elf_sha256: string;
};

type DisassembleInsnEntry = {
  offset: number;
  address: string;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
  text: string;
};

function formatRebasedHex(value: number): string {
  return value < 0 ? "-0x" + (-value).toString(16) : "0x" + value.toString(16);
}

function rebaseBranchOperands(operands: string, rebasedTarget: number): string {
  const targetText = formatRebasedHex(rebasedTarget);
  const comma = operands.lastIndexOf(", ");
  if (comma === -1) return targetText;
  return operands.slice(0, comma + 2) + targetText;
}

function formatWasmImmediate(imm: WasmImmediate): string {
  switch (imm.kind) {
    case "none":
      return "";
    case "blocktype":
      if (imm.blockType.kind === "empty") return "";
      if (imm.blockType.kind === "valtype") return `(result ${imm.blockType.valType})`;
      return `(type ${String(imm.blockType.typeIndex)})`;
    case "u32":
      return String(imm.value);
    case "i32":
      return String(imm.value);
    case "i64": {
      if (imm.hi === 0) return String(imm.lo >>> 0);
      if (imm.hi === 0xffffffff && (imm.lo & 0x80000000) !== 0) {
        return String(imm.lo | 0);
      }
      const hiHex = (imm.hi >>> 0).toString(16).padStart(8, "0");
      const loHex = (imm.lo >>> 0).toString(16).padStart(8, "0");
      return "0x" + (hiHex + loHex).replace(/^0+/, "");
    }
    case "f32":
      return "0x" + (imm.bits >>> 0).toString(16).padStart(8, "0");
    case "f64": {
      const hiHex = (imm.hi >>> 0).toString(16).padStart(8, "0");
      const loHex = (imm.lo >>> 0).toString(16).padStart(8, "0");
      return "0x" + hiHex + loHex;
    }
    case "br_table": {
      const cap = imm.targets.length < 64 ? imm.targets.length : 64;
      const parts: string[] = [];
      for (let i = 0; i < cap; i++) parts.push(String(imm.targets[i]));
      if (imm.targets.length > cap) parts.push("...");
      parts.push(String(imm.defaultTarget));
      return parts.join(" ");
    }
    case "call_indirect":
      return `type=${String(imm.typeIndex)} table=${String(imm.tableIndex)}`;
    case "select_typed":
      return imm.valTypes.join(" ");
    case "memarg": {
      const offStr =
        imm.offsetHi === 0
          ? String(imm.offset >>> 0)
          : "0x" + ((imm.offsetHi >>> 0).toString(16) + (imm.offset >>> 0).toString(16).padStart(8, "0"));
      const memPrefix = imm.memIdx === 0 ? "" : `mem=${String(imm.memIdx)} `;
      return `${memPrefix}align=${String(imm.align)} offset=${offStr}`;
    }
    case "memarg_lane": {
      const offStr =
        imm.offsetHi === 0
          ? String(imm.offset >>> 0)
          : "0x" + ((imm.offsetHi >>> 0).toString(16) + (imm.offset >>> 0).toString(16).padStart(8, "0"));
      const memPrefix = imm.memIdx === 0 ? "" : `mem=${String(imm.memIdx)} `;
      return `${memPrefix}align=${String(imm.align)} offset=${offStr} lane=${String(imm.lane)}`;
    }
    case "mem_zero":
      return String(imm.memIdx);
    case "mem_copy":
      return `${String(imm.dstMemIdx)} ${String(imm.srcMemIdx)}`;
    case "mem_init":
      return `${String(imm.dataIndex)} ${String(imm.memIdx)}`;
    case "u32_pair":
      return `${String(imm.first)} ${String(imm.second)}`;
    case "reftype":
      return imm.refType;
    case "v128": {
      const hex: string[] = [];
      for (let i = 0; i < imm.bytes.length; i++) {
        hex.push((imm.bytes[i] as number).toString(16).padStart(2, "0"));
      }
      return "0x" + hex.join("");
    }
    case "shuffle":
      return imm.lanes.join(" ");
    case "lane":
      return String(imm.lane);
  }
}

/** `zero disassemble`: read-only disassembly of hex bytes, an ELF64 symbol, or a WebAssembly module. */
function disassembleCommand(args: Args): number {
  const mode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;
  const raw = hasFlag(args, "raw");

  const hexArg = flagValue(args, "hex");
  const fileArg = flagValue(args, "file");
  const elfArg = flagValue(args, "elf");
  const peArg = flagValue(args, "pe");
  const machoArg = flagValue(args, "macho");
  const archArg = flagValue(args, "arch");
  const wasmArg = flagValue(args, "wasm");
  const symbolArg = flagValue(args, "symbol");
  const symbolVaRaw = flagValue(args, "symbol-va");
  const funcArg = flagValue(args, "func");
  const targetArg = flagValue(args, "target");
  const baseRaw = flagValue(args, "base");

  const inputCount =
    (hexArg !== null ? 1 : 0) +
    (fileArg !== null ? 1 : 0) +
    (elfArg !== null ? 1 : 0) +
    (peArg !== null ? 1 : 0) +
    (machoArg !== null ? 1 : 0) +
    (wasmArg !== null ? 1 : 0);
  if (inputCount === 0) {
    return usageError("disassemble needs --hex \"<bytes>\", --file <path>, --elf <path> --symbol <name>, --pe <path> --symbol <name>, --macho <path> --symbol <name>, or --wasm <path>");
  }
  if (inputCount > 1) {
    return usageError("disassemble: pass only one of --hex, --file, --elf, --pe, --macho, or --wasm");
  }
  if (elfArg === null && peArg === null && machoArg === null && (symbolArg !== null || symbolVaRaw !== null)) {
    return usageError("--symbol and --symbol-va require --elf <path>, --pe <path>, or --macho <path>");
  }
  if (wasmArg === null && funcArg !== null) {
    return usageError("--func requires --wasm <path>");
  }
  if (archArg !== null && machoArg === null) {
    return usageError("--arch is only supported with --macho");
  }

  if (wasmArg !== null) {
    if (wasmArg.length === 0 || wasmArg.length > 4096 || wasmArg.indexOf("\0") >= 0) {
      return usageError("disassemble --wasm requires a valid .wasm file path");
    }
    if (funcArg !== null && (funcArg.length === 0 || funcArg.length > 4096 || funcArg.indexOf("\0") >= 0)) {
      return usageError("disassemble --func requires a valid function name or index");
    }
    const parsedWasmFeatures = parseWasmFeaturesFromArgs(args);
    if (parsedWasmFeatures.ok === false) {
      return usageError(parsedWasmFeatures.message);
    }
    try {
      if (lstatSync(wasmArg).isSymbolicLink()) {
        return usageError(`${wasmArg} must not be a symbolic link`);
      }
    } catch {
      // let readWasmFileBounded report unreadable
    }
    const read = readWasmFileBounded(wasmArg, MAX_DECODE_MODULE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "module-too-large",
          message: `${wasmArg} is ${String(read.size)} bytes, past the ${String(MAX_DECODE_MODULE_BYTES)}-byte limit`,
        };
        emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const decoded = decodePrimaryWasmModule(read.bytes, { simd: true, features: parsedWasmFeatures.features });
    if (decoded.ok === false) {
      const obj = {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        offset: decoded.offset,
        bytesHex: decoded.bytesHex,
      };
      emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
      return EXIT_REJECTED;
    }
    const mod = decoded.module;
    const wasmSha256 = "sha256:" + createHash("sha256").update(read.bytes).digest("hex");
    const exportByFunc = new Map<number, string>();
    for (let i = 0; i < mod.exports.length; i++) {
      const exp = mod.exports[i]!;
      if (exp.kind === "func" && !exportByFunc.has(exp.index)) {
        exportByFunc.set(exp.index, exp.name);
      }
    }

    let selectedFuncIndex: number | null = null;
    if (funcArg !== null) {
      const resolvedSel = resolveWasmDefinedFuncSelector(mod, funcArg);
      if (resolvedSel.ok === false) {
        const obj = { ok: false, code: resolvedSel.code, message: resolvedSel.message };
        emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
        return EXIT_REJECTED;
      }
      selectedFuncIndex = resolvedSel.funcIndex;
    }

    const MAX_DISASM_WASM_INSNS = 65536;
    const MAX_DISASM_WASM_OUTPUT_BYTES = 8 * 1024 * 1024;
    const functions: {
      func_index: number;
      name: string;
      body_offset: number;
      body_size: number;
    }[] = [];
    const instructions: {
      func_index: number;
      offset: number;
      length: number;
      bytes: string;
      mnemonic: string;
      operands: string;
      category: string;
    }[] = [];
    const rawLines: string[] = [];
    let funcMatched = false;
    let truncated = false;
    let approxOutputBytes = 0;

    let importedFuncCount = 0;
    for (let i = 0; i < mod.imports.length; i++) {
      if (mod.imports[i]!.desc.kind === "func") importedFuncCount += 1;
    }

    for (let ci = 0; ci < mod.codes.length; ci++) {
      const body = mod.codes[ci]!;
      const globalFuncIndex = importedFuncCount + ci;
      if (selectedFuncIndex !== null && globalFuncIndex !== selectedFuncIndex) continue;
      funcMatched = true;
      const rawName = exportByFunc.get(globalFuncIndex) ?? `func_${String(globalFuncIndex)}`;
      const safeFnName = rawName.replace(/[\x00-\x1f\x7f]/g, "?").slice(0, 256);
      functions.push({
        func_index: globalFuncIndex,
        name: safeFnName,
        body_offset: body.bodyOffset,
        body_size: body.bodySize,
      });
      approxOutputBytes += safeFnName.length + 64;
      if (raw) {
        rawLines.push(`; func ${safeFnName} (#${String(globalFuncIndex)}) offset=0x${body.bodyOffset.toString(16)} size=${String(body.bodySize)}`);
      }
      for (let k = 0; k < body.insns.length; k++) {
        if (instructions.length >= MAX_DISASM_WASM_INSNS || approxOutputBytes >= MAX_DISASM_WASM_OUTPUT_BYTES) {
          truncated = true;
          break;
        }
        const insn = body.insns[k]!;
        const operands = formatWasmImmediate(insn.imm);
        instructions.push({
          func_index: globalFuncIndex,
          offset: insn.offset,
          length: insn.length,
          bytes: insn.bytesHex,
          mnemonic: insn.mnemonic,
          operands,
          category: insn.category,
        });
        approxOutputBytes += insn.bytesHex.length + insn.mnemonic.length + operands.length + 80;
        if (raw) {
          const text = operands.length > 0 ? `${insn.mnemonic} ${operands}` : insn.mnemonic;
          rawLines.push(
            `${insn.offset.toString(16).padStart(6, "0")}: ${insn.bytesHex.padEnd(20, " ")} ${text}`,
          );
        }
      }
      if (truncated) break;
    }

    if (selectedFuncIndex !== null && !funcMatched) {
      const obj = { ok: false, code: "wasm-unknown-func", message: `defined function #${String(selectedFuncIndex)} not found in ${wasmArg}` };
      emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
      return EXIT_REJECTED;
    }

    if (raw) {
      emit(rawLines.join("\n"));
      return EXIT_OK;
    }
    const payload = {
      ok: true,
      code: "disassembled",
      target: "wasm32",
      wasm_sha256: wasmSha256,
      func_count: functions.length,
      count: instructions.length,
      truncated,
      functions,
      instructions,
    };
    emit(compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2));
    return EXIT_OK;
  }

  let explicitBase: number | null = null;
  if (baseRaw !== null) {
    const parsedBase = offsetNumber(baseRaw);
    if (parsedBase === null) {
      return usageError(`invalid --base value: ${baseRaw}`);
    }
    explicitBase = parsedBase;
  }

  let bytes: number[] = [];
  let arch: ArchDescriptor = DEFAULT_ARCH;
  let baseAddr = 0;
  let elfSymbol: DisassembleElfSymbolInfo | null = null;
  let peSymbol: {
    readonly name: string;
    readonly rva: string;
    readonly vaddr: string;
    readonly file_offset: number;
    readonly size: number;
    readonly kind: string;
    readonly target: string;
    readonly code_sha256: string;
    readonly pe_sha256: string;
  } | null = null;
  let machoSymbol: {
    readonly name: string;
    readonly vaddr: string;
    readonly file_offset: number;
    readonly size: number;
    readonly filetype: string;
    readonly target: string;
    readonly code_sha256: string;
    readonly macho_sha256: string;
  } | null = null;

  if (machoArg !== null) {
    if (machoArg.length === 0) {
      return usageError("disassemble --macho requires a Mach-O file path");
    }
    if (symbolArg === null || symbolArg.length === 0) {
      return usageError("disassemble --macho requires --symbol <name>");
    }
    let symbolVa: number | null = null;
    if (symbolVaRaw !== null) {
      const parsedVa = offsetNumber(symbolVaRaw);
      if (parsedVa === null) {
        return usageError(`invalid --symbol-va value: ${symbolVaRaw}`);
      }
      symbolVa = parsedVa;
    }
    let machoArch: ForeignMachOArchSelector | null = null;
    if (archArg !== null) {
      const norm = normalizeMachOArchSelector(archArg);
      if (norm === null) return usageError(`invalid --arch "${archArg}" (expected x86_64 or arm64)`);
      machoArch = norm;
    }
    const read = readForeignMachOFileBounded(machoArg, MAX_FOREIGN_FAT_MACHO_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "macho-too-large",
          message: `${machoArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_FAT_MACHO_BYTES)}-byte limit`,
        };
        emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsedMachO = parseForeignMachO(read.bytes, { arch: machoArch });
    if (parsedMachO.ok === false) {
      const obj = { ok: false, code: parsedMachO.code, message: parsedMachO.message };
      emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
      return EXIT_REJECTED;
    }
    if (targetArg !== null && targetArg !== parsedMachO.macho.target && targetArg !== parsedMachO.macho.arch_id) {
      return usageError(`--target "${targetArg}" conflicts with Mach-O target "${parsedMachO.macho.target}"`);
    }
    const resolved = resolveMachOSymbol(read.bytes, parsedMachO.macho, symbolArg, symbolVa);
    if (resolved.ok === false) {
      emit(compact ? JSON.stringify(resolved) : JSON.stringify(resolved, null, 2));
      return EXIT_REJECTED;
    }
    arch = archById(resolved.arch_id) ?? DEFAULT_ARCH;
    bytes = resolved.bytes.slice();
    baseAddr = explicitBase !== null ? explicitBase : resolved.symbol.vaddr;
    machoSymbol = {
      name: resolved.symbol.name,
      vaddr: "0x" + resolved.symbol.vaddr.toString(16),
      file_offset: resolved.symbol.file_offset,
      size: resolved.symbol.size,
      filetype: parsedMachO.macho.filetype,
      target: resolved.target,
      code_sha256: resolved.code_sha256,
      macho_sha256: parsedMachO.macho.macho_sha256,
    };
  } else if (peArg !== null) {
    if (peArg.length === 0) {
      return usageError("disassemble --pe requires a PE/COFF file path");
    }
    if (symbolArg === null || symbolArg.length === 0) {
      return usageError("disassemble --pe requires --symbol <name>");
    }
    let symbolVa: number | null = null;
    if (symbolVaRaw !== null) {
      const parsedVa = offsetNumber(symbolVaRaw);
      if (parsedVa === null) {
        return usageError(`invalid --symbol-va value: ${symbolVaRaw}`);
      }
      symbolVa = parsedVa;
    }
    const read = readForeignPeFileBounded(peArg, MAX_FOREIGN_PE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "pe-too-large",
          message: `${peArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
        };
        emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsedPe = parseForeignPe(read.bytes);
    if (parsedPe.ok === false) {
      const obj = { ok: false, code: parsedPe.code, message: parsedPe.message };
      emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
      return EXIT_REJECTED;
    }
    if (targetArg !== null && targetArg !== parsedPe.pe.target && targetArg !== parsedPe.pe.arch_id) {
      return usageError(`--target "${targetArg}" conflicts with PE target "${parsedPe.pe.target}"`);
    }
    const resolved = resolvePeSymbol(read.bytes, parsedPe.pe, symbolArg, symbolVa);
    if (resolved.ok === false) {
      emit(compact ? JSON.stringify(resolved) : JSON.stringify(resolved, null, 2));
      return EXIT_REJECTED;
    }
    arch = archById(resolved.arch_id) ?? DEFAULT_ARCH;
    bytes = resolved.bytes.slice();
    baseAddr = explicitBase !== null ? explicitBase : resolved.symbol.vaddr;
    peSymbol = {
      name: resolved.symbol.name,
      rva: "0x" + resolved.symbol.rva.toString(16),
      vaddr: "0x" + resolved.symbol.vaddr.toString(16),
      file_offset: resolved.symbol.file_offset,
      size: resolved.symbol.size,
      kind: parsedPe.pe.kind,
      target: resolved.target,
      code_sha256: resolved.code_sha256,
      pe_sha256: parsedPe.pe.pe_sha256,
    };
  } else if (elfArg !== null) {
    if (elfArg.length === 0) {
      return usageError("disassemble --elf requires an ELF file path");
    }
    if (symbolArg === null || symbolArg.length === 0) {
      return usageError("disassemble --elf requires --symbol <name>");
    }
    let symbolVa: number | null = null;
    if (symbolVaRaw !== null) {
      const parsedVa = offsetNumber(symbolVaRaw);
      if (parsedVa === null) {
        return usageError(`invalid --symbol-va value: ${symbolVaRaw}`);
      }
      symbolVa = parsedVa;
    }
    const read = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "elf-too-large",
          message: `${elfArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
        };
        emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsedElf = parseForeignElf(read.bytes);
    if (parsedElf.ok === false) {
      const obj = { ok: false, code: parsedElf.code, message: parsedElf.message };
      emit(compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2));
      return EXIT_REJECTED;
    }
    if (targetArg !== null && targetArg !== parsedElf.elf.target) {
      return usageError(`--target "${targetArg}" conflicts with ELF e_machine target "${parsedElf.elf.target}"`);
    }
    const resolved = resolveElfSymbol(read.bytes, parsedElf.elf, symbolArg, symbolVa);
    if (resolved.ok === false) {
      emit(compact ? JSON.stringify(resolved) : JSON.stringify(resolved, null, 2));
      return EXIT_REJECTED;
    }
    const sym = resolved.resolved;
    arch = archById(sym.target) ?? DEFAULT_ARCH;
    bytes = sym.codeBytes.slice();
    baseAddr = explicitBase !== null ? explicitBase : sym.vaddr;
    elfSymbol = {
      name: sym.symbol,
      vaddr: "0x" + sym.vaddr.toString(16),
      file_offset: sym.fileOffset,
      size: sym.size,
      elf_type: sym.elfType,
      code_sha256: sym.codeSha256,
      elf_sha256: sym.elfSha256,
    };
  } else {
    if (targetArg !== null) {
      const resolvedArch = archById(targetArg);
      if (resolvedArch === null) {
        return usageError("unknown target: " + targetArg + " (supported: linux-x86_64, linux-aarch64)");
      }
      arch = resolvedArch;
    }
    let text = "";
    if (hexArg !== null) {
      text = hexArg;
    } else if (fileArg !== null) {
      if (fileArg.length === 0) {
        return usageError("disassemble --file requires a path");
      }
      try {
        text = readFileSync(fileArg, "utf8");
      } catch (err) {
        return usageError("cannot read " + fileArg + ": " + String(err));
      }
    }
    const parsedHex = parseHexInput(text);
    if (parsedHex.ok === false) {
      const errObj = {
        ok: false,
        code: parsedHex.error.code,
        message: parsedHex.error.message,
        line: parsedHex.error.line,
      };
      emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
      return EXIT_REJECTED;
    }
    bytes = parsedHex.bytes;
    baseAddr = explicitBase !== null ? explicitBase : 0;
  }

  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    const errObj = {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
      target: arch.id,
      elf_symbol: elfSymbol,
    };
    emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REJECTED;
  }
  const cc = crossCheckForArch(arch, bytes, decoded.insns);
  if (cc.ok === false) {
    const errObj = {
      ok: false,
      code: cc.code,
      message: cc.message,
      disagreements: cc.disagreements,
      target: arch.id,
      elf_symbol: elfSymbol,
    };
    emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REJECTED;
  }
  const oracle = decodeOracleForArch(arch, bytes);
  if (oracle.ok === false) {
    const errObj = {
      ok: false,
      code: "decoder-disagreement",
      message: oracle.message,
      offset: oracle.offset,
      bytesHex: oracle.bytesHex,
      target: arch.id,
      elf_symbol: elfSymbol,
    };
    emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REJECTED;
  }

  const instructions: DisassembleInsnEntry[] = [];
  for (let i = 0; i < oracle.insns.length; i++) {
    const insn = oracle.insns[i]!;
    const dec = decoded.insns[i];
    const addr = baseAddr + insn.offset;
    const operands =
      baseAddr !== 0 && dec !== undefined && dec.branchTarget !== null
        ? rebaseBranchOperands(insn.operands, baseAddr + dec.branchTarget)
        : insn.operands;
    const text = operands.length > 0 ? insn.mnemonic + " " + operands : insn.mnemonic;
    instructions.push({
      offset: insn.offset,
      address: "0x" + addr.toString(16),
      length: insn.length,
      bytesHex: insn.bytesHex,
      mnemonic: insn.mnemonic,
      operands,
      text,
    });
  }

  if (raw) {
    const lines: string[] = [];
    for (let i = 0; i < instructions.length; i++) {
      const entry = instructions[i]!;
      const addrHex = (baseAddr + entry.offset).toString(16).padStart(4, "0");
      const bytesPadded = entry.bytesHex.padEnd(24, " ");
      lines.push("0x" + addrHex + ": " + bytesPadded + " " + entry.text);
    }
    emit(lines.join("\n"));
    return EXIT_OK;
  }

  const payload = {
    ok: true,
    code: "disassembled",
    target: machoSymbol !== null ? machoSymbol.target : peSymbol !== null ? peSymbol.target : arch.id,
    base: "0x" + baseAddr.toString(16),
    bytes: bytes.length,
    sha256: digestBytes(bytes),
    count: instructions.length,
    instructions,
    elf_symbol: elfSymbol,
    ...(peSymbol !== null ? { pe_symbol: peSymbol } : {}),
    ...(machoSymbol !== null ? { macho_symbol: machoSymbol } : {}),
  };
  emit(compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2));
  return EXIT_OK;
}

function lspCommand(args: Args): number {
  if (hasFlag(args, "cache-dir") || hasFlag(args, "timeout-ms")) {
    return usageError("--cache-dir and --timeout-ms require --with-proofs");
  }
  const target = flagValue(args, "target");
  let arch: ArchDescriptor = DEFAULT_ARCH;
  let wasmTarget: WasmTargetId | null = null;
  if (target !== null) {
    const resolvedWasm = resolveLspWasmTarget(target);
    if (resolvedWasm !== null) {
      wasmTarget = resolvedWasm;
    } else {
      const resolved = archById(target);
      if (resolved === null) {
        return usageError(
          "unknown target: " + target +
          " (supported: linux-x86_64, linux-aarch64, wasm32, wasm64, wasm32-core, wasm32-wasi, wasm32-browser, wasm32-threads, wasm32-browser-threads, wasm64-core, wasm64-wasi, wasm64-browser, wasm64-threads, wasm64-browser-threads)",
        );
      }
      arch = resolved;
    }
  }
  return runLspServer(VERSION, arch, undefined, wasmTarget);
}

function editCommand(args: Args): number {
  const editMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (editMode.ok === false) {
    return usageError(editMode.detail);
  }
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  if (authorReceiptPresent(project.dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; remove it and edit again");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const rangeId = flagValue(args, "range");
  const offsetText = flagValue(args, "offset");
  const expectedHex = flagValue(args, "expected");
  const newHex = flagValue(args, "new");
  if (rangeId === null || offsetText === null || expectedHex === null || newHex === null) {
    return usageError("edit needs --range <id> --offset <n> --expected <hex> --new <hex>");
  }
  const offset = Number(offsetText);
  if (Number.isInteger(offset) === false || offset < 0) {
    return usageError("--offset must be a non-negative integer");
  }
  const range = findRange(project, rangeId);
  if (range === null) {
    return refuse("range-unknown", "no range named " + rangeId);
  }

  // The base is read once, before verification and guest execution, and it is the base
  // the commit checks. The working image must be the accepted revision and its receipt
  // must authenticate, so an edit never builds on a base the receipt rejects.
  const base = currentDigest(project.dir);
  if (base === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const accepted = loadRevision(project.dir, base);
  if (accepted.ok === false) {
    return refuse(accepted.code, accepted.message);
  }
  if (sameBytes(project.app, accepted.app) === false) {
    return refuse("stale-base", "the working image is not revision " + base);
  }
  const exRes = projectExceptionsText(project.dir);
  if (exRes.ok === false) return refuse(exRes.code, exRes.message);
  const authenticated = checkReceipt(
    accepted.sealed,
    { app: accepted.app, intent: project.intent, tests: project.tests, exceptions: exRes.text },
    key,
  );
  if (authenticated.ok === false) {
    return refuse("receipt-untrusted", authenticated.message);
  }
  // The edit is bounded and verified with the project's ranges, so they have to be the
  // ranges the authenticated revision recorded. Otherwise a hand-edited project.json
  // could grow a range's used length and publish bytes under a new receipt.
  const rangeDrift = rangesMismatch(project.file.ranges, accepted.sealed.receipt.ranges);
  if (rangeDrift !== null) {
    return refuse("receipt-untrusted", rangeDrift);
  }

  const expected = hexBytes(expectedHex);
  const replacement = hexBytes(newHex);
  if (expected === null || replacement === null) {
    return refuse("bad-hex", "the expected or new bytes are not hex");
  }
  if (expected.length !== replacement.length) {
    return refuse("capacity-overflow", "an edit must replace bytes with the same number of bytes");
  }
  const absolute = range.file_offset + offset;
  // An edit replaces bytes a published range already uses. Growing a range's active
  // length happens through a command that sets used_length and refills the slack.
  if (absolute + replacement.length > range.file_offset + range.used_length) {
    return refuse("capacity-overflow", "the edit runs past the range's used length of " + String(range.used_length) + " bytes");
  }
  for (let i = 0; i < expected.length; i++) {
    if ((project.app[absolute + i] as number) !== (expected[i] as number)) {
      return refuse(
        "expected-mismatch",
        "byte " + String(i) + " of the range is " + toHex([project.app[absolute + i] as number]) + ", not " + toHex([expected[i] as number]),
      );
    }
  }

  const nextApp = project.app.slice();
  for (let i = 0; i < replacement.length; i++) {
    nextApp[absolute + i] = replacement[i] as number;
  }
  let changedOutside = false;
  for (let i = 0; i < project.app.length; i++) {
    const inSpan = i >= absolute && i < absolute + replacement.length;
    if (!inSpan && (project.app[i] as number) !== (nextApp[i] as number)) {
      changedOutside = true;
    }
  }
  if (changedOutside) {
    return refuse("outside-span-changed", "the edit changed bytes outside the declared span");
  }

  const scope = incrementalScopeFor(accepted.sealed.receipt, project, range);
  const verified = verifyRangesScoped(
    nextApp,
    project.file.ranges,
    true,
    scope,
    projectProfile(project),
    project.file.target,
    null,
    project.file.allowed_syscalls,
  );
  if (verified.refusal !== null) {
    emit(formatRangeRefusal(verified.refusal));
    return EXIT_REJECTED;
  }

  const publishRangeId = range.kind === "data" ? caseRangeId(project.file.ranges) : range.range_id;
  const published = publish(project, key, nextApp, publishRangeId, base);
  if (published.ok === false) {
    return refuse(published.code, published.message);
  }
  if (editMode.compact) {
    emit(JSON.stringify({
      ok: true,
      revision: published.digest,
      range: range.range_id,
      offset,
      length: replacement.length,
    }));
    return EXIT_OK;
  }
  emit(JSON.stringify({
    ok: true,
    revision: published.digest,
    range: range.range_id,
    offset,
    length: replacement.length,
    verified_ranges: verified.verifiedRanges,
  }, null, 2));
  return EXIT_OK;
}

/**
 * `zero write`: replace one range's bytes and set its used length in a single verified
 * revision.
 *
 * `edit` replaces bytes inside the length a range already declares. `write` is the command
 * that declares the length: the range's bytes become the leaf, every byte from the leaf's
 * end up to the fixed capacity becomes `0xCC` trap padding, and the range table moves with
 * the revision that recorded it. The range's file offset and capacity never move, so no
 * entry address and no caller changes.
 */
/**
 * True only when the accepted revision is an unauthored shipped-template skeleton root
 * (`parent_digest === null` and range, starter bytes, intent, and tests all match a shipped
 * template verbatim). Authored root revisions freeze their acceptance criteria immediately.
 */
function isTemplateSkeletonRoot(
  project: Project,
  app: readonly number[],
  intent: string,
  tests: string,
  parentDigest: string | null,
): boolean {
  if (parentDigest !== null) return false;
  if (project.file.ranges.length !== 1) return false;
  const r = project.file.ranges[0] as RangeSpec;
  if (r.catalog !== undefined) return false;
  for (let i = 0; i < TEMPLATES.length; i++) {
    const tpl = TEMPLATES[i] as Template;
    if (
      tpl.target === project.file.target &&
      tpl.abi === project.file.abi &&
      tpl.range_id === r.range_id &&
      tpl.file_offset === r.file_offset &&
      tpl.capacity === r.capacity &&
      intent === tpl.intent &&
      tests === tpl.tests
    ) {
      const starter = templateLeaf(tpl);
      if (starter !== null && sameBytes(usedBytes(app, r), starter)) {
        return true;
      }
    }
  }
  for (let i = 0; i < WASM_TEMPLATES.length; i++) {
    const tpl = WASM_TEMPLATES[i] as WasmTemplate;
    if (
      tpl.target === project.file.target &&
      tpl.abi === project.file.abi &&
      tpl.range_id === r.range_id &&
      tpl.file_offset === r.file_offset &&
      tpl.capacity === r.capacity &&
      intent === tpl.intent &&
      tests === tpl.tests
    ) {
      const starter = wasmTemplateStarter(tpl);
      if (starter !== null && sameBytes(usedBytes(app, r), starter)) {
        return true;
      }
    }
  }
  return false;
}

function writeCommand(args: Args): number {
  const writeMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (writeMode.ok === false) {
    return usageError(writeMode.detail);
  }
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  if (authorReceiptPresent(project.dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; remove it and write again");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const rangeId = flagValue(args, "range");
  if (rangeId === null) {
    return usageError("write needs --range <id> and --leaf-file <path> (or --leaf-hex <hex>)");
  }
  const range = findRange(project, rangeId);
  if (range === null) {
    return refuse("range-unknown", "no range named " + rangeId);
  }
  // `--leaf-hex` is the name the contract uses; `--leaf` is accepted because it is the
  // name `zero create` takes for the same bytes.
  const leafHex = flagValue(args, "leaf-hex") ?? flagValue(args, "leaf");
  const leafFile = flagValue(args, "leaf-file");
  if (leafHex !== null && leafFile !== null) {
    return usageError("--leaf-hex and --leaf-file both name the bytes; pass one");
  }
  let text: string | null = leafHex;
  if (leafFile !== null) {
    const read = readLeafFile(leafFile, range.capacity);
    if (read.ok === false) {
      if (read.status === "unreadable") {
        return usageError(read.message);
      }
      if (read.status === "capacity") {
        return refuse("capacity-overflow", read.message);
      }
      return refuse("leaf-file-too-large", read.message);
    }
    text = read.text;
  }
  if (text === null) {
    return usageError("write needs --leaf-file <path> or --leaf-hex <hex>");
  }
  const parsedLeaf = parseHexInput(text);
  if (parsedLeaf.ok === false) {
    return refuse("bad-hex", "the leaf is not hex bytes");
  }
  const leaf = parsedLeaf.bytes;
  const leafSource = parsedLeaf.lines;
  const leafWordOrder = parsedLeaf.wordOrder;
  if (leaf.length > range.capacity) {
    return refuse(
      "capacity-overflow",
      "the leaf is " + String(leaf.length) + " bytes, past the range's capacity of " + String(range.capacity),
    );
  }
  const rangeEnd = range.file_offset + range.capacity;
  if (project.app.length < rangeEnd) {
    return refuse(
      "capacity-overflow",
      "the image is " + String(project.app.length) + " bytes, shorter than the range end at " + String(rangeEnd),
    );
  }

  // The base is read once, before verification, and it is the base the commit checks. The
  // working image must be the accepted revision, its receipt must authenticate, and the
  // table must be the one that receipt recorded, so a write never builds on a base the
  // receipt rejects.
  const base = currentDigest(project.dir);
  if (base === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const accepted = loadRevision(project.dir, base);
  if (accepted.ok === false) {
    return refuse(accepted.code, accepted.message);
  }
  if (sameBytes(project.app, accepted.app) === false) {
    return refuse("stale-base", "the working image is not revision " + base);
  }
  // The accepted revision carries the criteria it was accepted against, so it is checked
  // against those and not the ones the project holds now. A revision stored before the
  // criteria were kept beside the image has none, and the working files stand in for it.
  const acceptedIntent = accepted.intent === null ? project.intent : accepted.intent;
  const acceptedTests = accepted.tests === null ? project.tests : accepted.tests;
  const exRes = projectExceptionsText(project.dir);
  if (exRes.ok === false) return refuse(exRes.code, exRes.message);
  const authenticated = checkReceipt(
    accepted.sealed,
    { app: accepted.app, intent: acceptedIntent, tests: acceptedTests, exceptions: exRes.text },
    key,
  );
  if (authenticated.ok === false) {
    return refuse("receipt-untrusted", authenticated.message);
  }
  const rangeDrift = rangesMismatch(project.file.ranges, accepted.sealed.receipt.ranges);
  if (rangeDrift !== null) {
    return refuse("receipt-untrusted", rangeDrift);
  }

  const trapByte = trapByteForTarget(project.file.target);
  const writeArch = archById(project.file.target);
  const isDataWrite = range.kind === "data";
  const nextApp = project.app.slice();
  for (let i = 0; i < range.capacity; i++) {
    nextApp[range.file_offset + i] =
      i < leaf.length
        ? (leaf[i] as number)
        : isDataWrite
          ? 0
          : writeArch !== null
            ? trapByteAt(writeArch, i - leaf.length)
            : trapByte;
  }
  // One range moves. Every byte outside it is still the byte the accepted revision holds.
  let changedOutside = false;
  for (let i = 0; i < project.app.length; i++) {
    const inRange = i >= range.file_offset && i < rangeEnd;
    if (inRange === false && (project.app[i] as number) !== (nextApp[i] as number)) {
      changedOutside = true;
    }
  }
  if (changedOutside) {
    return refuse("outside-span-changed", "the write changed bytes outside range " + range.range_id);
  }

  const nextRanges: RangeSpec[] = [];
  for (const entry of project.file.ranges) {
    if (entry.range_id === range.range_id) {
      const moved: RangeSpec = {
        range_id: entry.range_id,
        file_offset: entry.file_offset,
        capacity: entry.capacity,
        used_length: leaf.length,
        allowed_edges: entry.allowed_edges,
      };
      if (entry.kind === "data") {
        moved.kind = "data";
      }
      if (entry.catalog !== undefined) {
        moved.catalog = entry.catalog;
      }
      nextRanges.push(moved);
    } else {
      nextRanges.push(entry);
    }
  }

  const scope = incrementalScopeFor(accepted.sealed.receipt, project, range);
  const writeSource: RangeSourceInput | null = isDataWrite
    ? null
    : { rangeId: range.range_id, lines: leafSource, wordOrder: leafWordOrder };
  const verified = verifyRangesScoped(
    nextApp,
    nextRanges,
    true,
    scope,
    projectProfile(project),
    project.file.target,
    null,
    project.file.allowed_syscalls,
    writeSource,
  );
  if (verified.refusal !== null) {
    emit(formatRangeRefusal(verified.refusal));
    return EXIT_REJECTED;
  }

  // The working criteria must be the ones the accepted revision recorded: a hand-edited
  // intent.md or tests/public.json never becomes the criteria a new revision is accepted
  // against, so the working files and the authenticated revision describe one spec.
  if (accepted.intent !== null && project.intent !== accepted.intent) {
    return refuse("receipt-untrusted", "intent.md is not the text the accepted revision recorded");
  }
  if (accepted.tests !== null && project.tests !== accepted.tests) {
    return refuse("receipt-untrusted", "tests/public.json is not the file the accepted revision recorded");
  }
  // The bytes and the criteria they are accepted against are published in one revision, so
  // only the first authored write over an unauthored template skeleton may replace the
  // skeleton's intent and cases. Authored root revisions and all later revisions freeze both.
  const intentFlag = flagValue(args, "intent-file");
  const testsFlag = flagValue(args, "tests-file");
  const intentText = readTextFlag(args, "intent-file");
  const testsText = readTextFlag(args, "tests-file");
  if (intentFlag !== null && intentText === null) {
    return usageError("cannot read " + intentFlag);
  }
  if (testsFlag !== null && testsText === null) {
    return usageError("cannot read " + testsFlag);
  }
  if (
    (intentFlag !== null || testsFlag !== null) &&
    !isTemplateSkeletonRoot(project, accepted.app, acceptedIntent, acceptedTests, accepted.sealed.receipt.parent_digest)
  ) {
    return refuse(
      "criteria-frozen",
      "intent.md and tests/public.json are frozen after the first authored revision; change the bytes with `zero edit`",
    );
  }
  // Without the flags a write keeps the criteria it was accepted against, read from the
  // accepted revision rather than from a working file an author could have replaced.
  const nextIntent = intentText === null ? acceptedIntent : intentText;
  const nextTests = testsText === null ? acceptedTests : testsText;
  const suite = suiteState(nextTests);
  if (suite.kind === "invalid") {
    return refuse("suite-invalid", suite.message);
  }
  const catalogField = catalogRangesField(project.file.catalog_ranges, nextRanges);
  if (catalogField.ok === false) {
    return refuse(catalogField.code, catalogField.message);
  }
  const nextFile: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: project.file.abi,
    ranges: nextRanges,
    catalog_ranges: catalogField.value,
    memory_subregions: project.file.memory_subregions,
    allowed_syscalls: project.file.allowed_syscalls,
  };
  const nextProject: Project = {
    dir: project.dir,
    file: nextFile,
    intent: nextIntent,
    tests: nextTests,
    app: nextApp,
  };
  // The table, the criteria, and the revision they describe move together: they are written
  // first and put back when publication refuses, so a refused write leaves all three as
  // they were. The criteria files are written by renaming over their entries, and a symlink
  // at either name is refused, so the text never lands on a file the project does not own.
  const previousText = readProjectText(project.dir);
  const previousIntent = readProjectFileText(project.dir, ["intent.md"]);
  const previousTests = readProjectFileText(project.dir, ["tests", "public.json"]);
  const intentWritten = writeProjectText(project.dir, ["intent.md"], nextIntent);
  if (intentWritten !== null) {
    return refuse(intentWritten.code, intentWritten.message);
  }
  const testsWritten = writeProjectText(project.dir, ["tests", "public.json"], nextTests);
  if (testsWritten !== null) {
    restoreProjectFileText(project.dir, ["intent.md"], previousIntent);
    return refuse(testsWritten.code, testsWritten.message);
  }
  const written = writeProjectFile(project.dir, nextFile);
  if (written !== null) {
    restoreProjectFileText(project.dir, ["intent.md"], previousIntent);
    restoreProjectFileText(project.dir, ["tests", "public.json"], previousTests);
    return refuse(written.code, written.message);
  }
  const publishRangeId = range.kind === "data" ? caseRangeId(nextRanges) : range.range_id;
  const published = publish(nextProject, key, nextApp, publishRangeId, base);
  if (published.ok === false) {
    restoreProjectText(project.dir, previousText);
    restoreProjectFileText(project.dir, ["intent.md"], previousIntent);
    restoreProjectFileText(project.dir, ["tests", "public.json"], previousTests);
    return refuse(published.code, published.message);
  }
  if (writeMode.compact) {
    emit(JSON.stringify({
      ok: true,
      revision: published.digest,
      range: range.range_id,
      used_length: leaf.length,
      capacity: range.capacity,
      cases: published.cases.length,
    }));
    return EXIT_OK;
  }
  emit(JSON.stringify({
    ok: true,
    revision: published.digest,
    range: range.range_id,
    used_length: leaf.length,
    capacity: range.capacity,
    cases: published.cases,
    verified_ranges: verified.verifiedRanges,
  }, null, 2));
  return EXIT_OK;
}

/**
 * The flags a backup read uses: read only, and never follow a link at the name. A project
 * is untrusted input, so the entry the text is read from has to be the file itself.
 */
const NO_FOLLOW_READ: number = constants.O_RDONLY | O_NOFOLLOW_FLAG;

/** Whether `path`, resolved, is an entry inside the directory `dir`, resolved. */
function insideDirectory(path: string, dir: string): boolean {
  let root = "";
  try {
    root = realpathSync(dir);
  } catch {
    return false;
  }
  let real = "";
  try {
    real = realpathSync(path);
  } catch {
    return false;
  }
  const prefix = root.endsWith("/") ? root : root + "/";
  return real === root || real.startsWith(prefix);
}

/**
 * The project file's text, as the backup a refused publication puts back, or null when it
 * cannot be read from a plain file inside the project.
 *
 * The read follows no link and has to land on a regular file whose resolved path stays
 * under the project directory. A link planted at `project.json` between the load and this
 * read would otherwise hand back a host file, and the restore after a refused publication
 * would copy that text into the project. When the entry cannot be read on those terms the
 * backup is null, so a refusal leaves the table where it is instead of copying anything.
 */
function readProjectText(dir: string): string | null {
  const path = projectPath(dir);
  let fd = -1;
  try {
    fd = openSync(path, NO_FOLLOW_READ);
  } catch {
    return null;
  }
  try {
    if (fstatSync(fd).isFile() === false) {
      return null;
    }
    if (insideDirectory(path, dir) === false) {
      return null;
    }
    return readFileSync(fd, "utf8");
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

/**
 * A working file's text inside `dir`, or null when the file or any directory leading to it
 * is a symlink, lies outside `dir`, or is not a regular file.
 */
function readProjectFileText(dir: string, parts: readonly string[]): string | null {
  try {
    if (lstatSync(dir).isSymbolicLink()) {
      return null;
    }
    let current = dir;
    for (let i = 0; i < parts.length; i++) {
      current = join(current, parts[i] as string);
      const entry = lstatSync(current);
      if (entry.isSymbolicLink()) {
        return null;
      }
      if (i < parts.length - 1 && entry.isDirectory() === false) {
        return null;
      }
    }
    let fd = -1;
    try {
      fd = openSync(current, NO_FOLLOW_READ);
    } catch {
      return null;
    }
    try {
      if (fstatSync(fd).isFile() === false) {
        return null;
      }
      if (insideDirectory(current, dir) === false) {
        return null;
      }
      return readFileSync(fd, "utf8");
    } finally {
      closeSync(fd);
    }
  } catch {
    return null;
  }
}

/**
 * Puts a working file back after a refused publication without following symlinks at the
 * file or any parent directory inside the project. A restore that fails leaves the
 * project's text ahead of the store, and the next command refuses rather than accepting
 * criteria the authenticated revision never recorded.
 */
export function restoreProjectFileText(dir: string, parts: readonly string[], text: string | null): void {
  if (text === null) {
    return;
  }
  try {
    writeProjectText(dir, parts, text);
  } catch {
    // The store still decides what was verified.
  }
}

/**
 * Puts the project file back after a refused publication without following symlinks. The
 * text goes to a fresh file inside the verified project directory and a rename swaps the
 * entry in. A restore that fails leaves the table ahead of the store, and the next `test`
 * or `receipt` refuses rather than accepting a range the authenticated revision never
 * recorded.
 */
function restoreProjectText(dir: string, text: string | null): void {
  if (text === null) {
    return;
  }
  try {
    writeProjectText(dir, ["project.json"], text);
  } catch {
    // Nothing was renamed, so the table in place is the one the publication refused.
  }
}

/**
 * An allowed edge list, checked as data before anything compares it. Both lists come from
 * editable files, so a list is only a plain value: a real array, no longer than the range
 * has offsets, holding integer offsets inside the range. Comparing first would let an
 * array-like object with a huge length drive the loop, so the shape is refused here.
 */
function edgeListRefusal(name: string, edges: readonly number[], capacity: number): string | null {
  const problem = edgesProblem(edges, capacity);
  return problem === null ? null : name + ": " + problem;
}

/**
 * A refusal when the working image is not the image the revision's receipt describes. The
 * receipt authenticates the snapshot in the store, so a working `app` the project changed
 * after publication would otherwise be verified, and run, under a receipt that never
 * covered it. `edit` and `write` already require the two to match; `test` and `receipt`
 * read the receipt on its own and check the working image here.
 */
function workingImageDrift(app: readonly number[], receipt: Receipt): { code: string; message: string } | null {
  const actual = digestBytes(app);
  if (actual === receipt.app_digest) {
    return null;
  }
  return {
    code: "stale-base",
    message: "the working image hashes to " + actual + ", the authenticated revision is " + receipt.app_digest,
  };
}

/** The first difference between the project's ranges and the ones the receipt recorded. */
function rangesMismatch(project: readonly RangeSpec[], receipt: readonly RangeRecord[]): string | null {
  if (project.length !== receipt.length) {
    return "the project has " + String(project.length) + " ranges, the authenticated revision has " + String(receipt.length);
  }
  for (let i = 0; i < project.length; i++) {
    const left = project[i] as RangeSpec;
    const right = receipt[i] as RangeRecord;
    if (left.range_id !== right.range_id) {
      return "the authenticated revision has range " + right.range_id + " at position " + String(i) + ", the project has " + left.range_id;
    }
    const name = "range " + left.range_id;
    if (left.file_offset !== right.file_offset) {
      return name + " has file offset " + String(left.file_offset) + ", the authenticated revision has " + String(right.file_offset);
    }
    if (left.capacity !== right.capacity) {
      return name + " has capacity " + String(left.capacity) + ", the authenticated revision has " + String(right.capacity);
    }
    if (left.used_length !== right.used_length) {
      return name + " has used length " + String(left.used_length) + ", the authenticated revision has " + String(right.used_length);
    }
    const leftKind = left.kind === "data" ? "data" : "code";
    const rightKind = right.kind === "data" ? "data" : "code";
    if (leftKind !== rightKind) {
      return name + " has kind " + leftKind + ", the authenticated revision has " + rightKind;
    }
    const leftEdges = edgeListRefusal(name + " in the project", left.allowed_edges, left.capacity);
    if (leftEdges !== null) {
      return leftEdges;
    }
    const rightEdges = edgeListRefusal(name + " in the authenticated revision", right.allowed_edges, right.capacity);
    if (rightEdges !== null) {
      return rightEdges;
    }
    if (left.allowed_edges.length !== right.allowed_edges.length) {
      return name + " has " + String(left.allowed_edges.length) + " allowed edges, the authenticated revision has " + String(right.allowed_edges.length);
    }
    for (let e = 0; e < left.allowed_edges.length; e++) {
      if ((left.allowed_edges[e] as number) !== (right.allowed_edges[e] as number)) {
        return name + " has allowed edge " + String(left.allowed_edges[e] as number) + " at position " + String(e) +
          ", the authenticated revision has " + String(right.allowed_edges[e] as number);
      }
    }
    /* A placement is part of what the receipt recorded: a project file that adds, drops, or
     * renames one is describing an image the evaluator never verified. */
    if ((left.catalog === undefined) !== (right.bundle === undefined)) {
      return name + (left.catalog === undefined ? " has no catalog placement" : " names a catalog placement") +
        ", the authenticated revision " + (right.bundle === undefined ? "has none" : "has one");
    }
    if (left.catalog !== undefined && right.bundle !== undefined) {
      if (left.catalog.id !== right.bundle.id || left.catalog.version !== right.bundle.version) {
        return name + " places " + left.catalog.id + "@" + left.catalog.version +
          ", the authenticated revision places " + right.bundle.id + "@" + right.bundle.version;
      }
      if (left.catalog.bundle_digest !== right.bundle.digest) {
        return name + " pins bundle " + left.catalog.bundle_digest +
          ", the authenticated revision pins " + right.bundle.digest;
      }
    }
  }
  return null;
}

const WASM_THREADS_TEST_ONLY_FLAGS: readonly string[] = [
  "wasm", "hex", "invoke", "arg", "mem-write", "mem-dump",
  "schedule", "schedule-seed", "quantum", "ns-per-step", "fuel", "max-memory",
  "abort-on-trap", "main-thread-no-wait", "detect-races", "explore-races", "max-schedules",
];

const DIFF_TEST_ONLY_FLAGS: readonly string[] = [
  "rev-a", "rev-b", "a", "b", "input", "input-file", "cases-file",
  "unverified", "allow-cmd-oracle", "target", "max-cases",
];

type LoadedDiffRevision =
  | { ok: true; label: string; rangeBytes: number[] }
  | { ok: false; code: string; message: string };

function loadProjectDiffRevision(
  project: Project,
  range: RangeSpec,
  key: string,
  exceptionsText: string | null,
  spec: string,
): LoadedDiffRevision {
  if (spec === "working") {
    return {
      ok: true,
      label: "working",
      rangeBytes: usedBytes(project.app, range),
    };
  }
  const digest = spec === "current" ? currentDigest(project.dir) : spec;
  if (digest === null) {
    return { ok: false, code: "revision-missing", message: "project has no published current revision to diff against" };
  }
  const rev = loadRevision(project.dir, digest);
  if (rev.ok === false) return { ok: false, code: rev.code, message: rev.message };
  const checked = checkReceipt(
    rev.sealed,
    { app: rev.app, intent: project.intent, tests: project.tests, exceptions: exceptionsText },
    key,
  );
  if (checked.ok === false) return { ok: false, code: "receipt-untrusted", message: checked.message };
  let off = range.file_offset;
  let len = range.used_length;
  for (let i = 0; i < rev.sealed.receipt.ranges.length; i++) {
    const rr = rev.sealed.receipt.ranges[i]!;
    if (rr.range_id === range.range_id) {
      off = rr.file_offset;
      len = rr.used_length;
      break;
    }
  }
  const slice: number[] = [];
  for (let i = 0; i < len && off + i < rev.app.length; i++) {
    slice.push(rev.app[off + i] as number);
  }
  return {
    ok: true,
    label: digest,
    rangeBytes: slice,
  };
}

function testDiffCommand(args: Args, compact: boolean): number {
  const opA = flagValue(args, "a");
  const opB = flagValue(args, "b");
  const revAArg = flagValue(args, "rev-a");
  const revBArg = flagValue(args, "rev-b");

  if ((opA !== null) !== (opB !== null)) {
    return usageError("test --diff: pass both --a <operand> and --b <operand> for oracle mode");
  }
  if (opA !== null && opB !== null) {
    if (revAArg !== null || revBArg !== null) {
      return usageError("test --diff: --rev-a/--rev-b cannot be combined with --a/--b");
    }
    const timeoutMs = defaultDiffTimeoutMs(flagValue(args, "timeout-ms"));
    if (timeoutMs === null) {
      return usageError("test --diff: --timeout-ms must be in [100, 30000]");
    }
    let maxCases = 1024;
    const rawMax = flagValue(args, "max-cases");
    if (rawMax !== null) {
      const n = Number(rawMax);
      if (!Number.isSafeInteger(n) || n < 1 || n > 1024) {
        return usageError("test --diff: --max-cases must be an integer in [1, 1024]");
      }
      maxCases = n;
    }

    const casesFile = flagValue(args, "cases-file");
    const inputArg = flagValue(args, "input");
    const inputFileArg = flagValue(args, "input-file");
    let cases: DiffCaseInput[] = [];
    if (casesFile !== null) {
      if (inputArg !== null || inputFileArg !== null) {
        return usageError("test --diff: pass only one of --cases-file, --input, or --input-file");
      }
      const parsed = parseDiffCasesFile(casesFile, maxCases);
      if (parsed.ok === false) return usageError(parsed.message);
      cases = parsed.cases;
    } else if (inputFileArg !== null) {
      if (inputArg !== null) {
        return usageError("test --diff: pass only one of --input or --input-file");
      }
      const bounded = readFileBounded(inputFileArg, 1024 * 1024);
      if (bounded.ok === false) {
        return usageError("test --diff: --input-file: " + bounded.detail);
      }
      cases = [{ name: "input-file", stdinHex: Buffer.from(bounded.bytes).toString("hex"), args: [] }];
    } else if (inputArg !== null) {
      const cleanHex = inputArg.startsWith("hex:") ? inputArg.slice(4) : null;
      if (cleanHex !== null) {
        const compactHex = cleanHex.replace(/[\s_]/g, "");
        if (compactHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(compactHex)) {
          return usageError("test --diff: --input hex:... must contain valid hex bytes");
        }
        cases = [{ name: "input", stdinHex: compactHex.toLowerCase(), args: [] }];
      } else {
        cases = [{ name: "input", stdinHex: Buffer.from(inputArg, "utf8").toString("hex"), args: [] }];
      }
    } else {
      cases = [{ name: "empty", stdinHex: "", args: [] }];
    }

    const reply = runDifferentialOracle({
      operandA: opA,
      operandB: opB,
      projectDir: flagValue(args, "project"),
      unverified: hasFlag(args, "unverified"),
      allowCmdOracle: hasFlag(args, "allow-cmd-oracle"),
      targetArch: flagValue(args, "target") ?? DEFAULT_ARCH_ID,
      timeoutMs,
      maxCases,
      cases,
      mcpMode: process.env["ZERO_MCP_MODE"] === "1",
    });
    if (reply.status === "usage") {
      process.stderr.write(JSON.stringify({ ok: false, code: reply.code, message: reply.message }) + "\n");
      return EXIT_USAGE;
    }
    if (reply.status === "refused") {
      emit(JSON.stringify({ ok: false, code: reply.code, message: reply.message }, null, 2));
      return EXIT_REJECTED;
    }
    if (compact) {
      emit(JSON.stringify({
        schema: reply.report.schema,
        mode: reply.report.mode,
        ok: reply.report.ok,
        code: reply.report.code,
        total: reply.report.total,
        matched: reply.report.matched,
        mismatched: reply.report.mismatched,
        first_mismatch: reply.report.first_mismatch,
      }));
      return reply.report.ok ? EXIT_OK : EXIT_REJECTED;
    }
    emit(JSON.stringify(reply.report, null, 2));
    return reply.report.ok ? EXIT_OK : EXIT_REJECTED;
  }

  // Mode A: project revision diff (`--rev-a` default `current`, `--rev-b` default `working`)
  const loaded = loadForCommand(args);
  if (loaded.ok === false) return loaded.status;
  const project = loaded.project;
  const suite = suiteState(project.tests);
  if (suite.kind === "invalid") return refuse("suite-invalid", suite.message);
  if (suite.kind === "empty") return refuse("diff-empty-suite", "project has no public test cases to diff");

  const wanted = flagValue(args, "range");
  const chosen =
    wanted === null
      ? project.file.ranges.length > 0
        ? (project.file.ranges[0] as RangeSpec)
        : null
      : findRange(project, wanted);
  if (chosen === null) {
    return refuse("range-unknown", wanted === null ? "this project has no ranges" : "no range named " + wanted);
  }
  const range = chosen;
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const exRes = projectExceptionsText(project.dir);
  if (exRes.ok === false) return refuse(exRes.code, exRes.message);

  const specA = revAArg ?? "current";
  const specB = revBArg ?? "working";
  const resolvedA = loadProjectDiffRevision(project, range, key, exRes.text, specA);
  if (resolvedA.ok === false) return refuse(resolvedA.code, resolvedA.message);
  const resolvedB = loadProjectDiffRevision(project, range, key, exRes.text, specB);
  if (resolvedB.ok === false) return refuse(resolvedB.code, resolvedB.message);

  const profile = projectProfile(project);
  const ranA = runCases(resolvedA.rangeBytes, project.tests, project.file.target, profile.id);
  if (ranA.ok === false && ranA.code !== "case-failed") {
    return refuse(ranA.code, "rev-a: " + ranA.message);
  }
  const ranB = runCases(resolvedB.rangeBytes, project.tests, project.file.target, profile.id);
  if (ranB.ok === false && ranB.code !== "case-failed") {
    return refuse(ranB.code, "rev-b: " + ranB.message);
  }

  const casesA: ProjectRevCaseOutcome[] = [];
  for (let i = 0; i < ranA.results.length; i++) {
    const r = ranA.results[i]!;
    casesA.push({ name: r.name, ok: r.ok, detail: r.detail });
  }
  const casesB: ProjectRevCaseOutcome[] = [];
  for (let i = 0; i < ranB.results.length; i++) {
    const r = ranB.results[i]!;
    casesB.push({ name: r.name, ok: r.ok, detail: r.detail });
  }

  const report = diffProjectRevisionRuns({
    range: range.range_id,
    revA: resolvedA.label,
    revB: resolvedB.label,
    bytesA: resolvedA.rangeBytes,
    bytesB: resolvedB.rangeBytes,
    casesA,
    casesB,
  });
  if (compact) {
    emit(JSON.stringify({
      schema: report.schema,
      mode: report.mode,
      ok: report.ok,
      code: report.code,
      range: report.range,
      rev_a: report.rev_a,
      rev_b: report.rev_b,
      bytes_identical: report.bytes_identical,
      summary: report.summary,
    }));
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }
  emit(JSON.stringify(report, null, 2));
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

const NON_WASM_TEST_FLAGS: readonly string[] = [
  "project", "range", "scripts", "dir", "coverage", "coverage-dir",
];

const WASM_THREADS_VALUE_FLAGS: readonly string[] = [
  "threads", "wasm", "hex", "invoke", "arg", "mem-write", "mem-dump",
  "schedule", "schedule-seed", "quantum", "ns-per-step", "fuel", "timeout-ms", "max-memory",
];

function testWasmThreadsCommand(args: Args): number {
  for (let i = 0; i < NON_WASM_TEST_FLAGS.length; i++) {
    const conflict = NON_WASM_TEST_FLAGS[i] as string;
    if (hasFlag(args, conflict)) {
      return usageError("test: --threads cannot be combined with --" + conflict);
    }
  }
  for (let i = 0; i < args.flags.length; i++) {
    const f = args.flags[i]!;
    if (WASM_THREADS_VALUE_FLAGS.indexOf(f.name) >= 0 && (f.value === null || f.value === "")) {
      return usageError("test --threads: --" + f.name + " requires a value");
    }
  }

  const threadsRaw = flagValue(args, "threads");
  if (threadsRaw === null || threadsRaw.trim() === "") {
    return usageError("test: --threads requires a comma-separated list of positive integers (for example 1,2,3,4)");
  }
  const parsedCounts = parseThreadCountsList(threadsRaw);
  if (parsedCounts.ok === false) {
    return usageError("test: " + parsedCounts.message);
  }

  const hasWasm = hasFlag(args, "wasm");
  const hasHex = hasFlag(args, "hex");
  const wasmPath = flagValue(args, "wasm");
  const hexInput = flagValue(args, "hex");
  if (hasWasm && hasHex) {
    return usageError("test --threads: pass either --wasm or --hex, not both");
  }
  if (!hasWasm && !hasHex) {
    return usageError("test --threads: pass --wasm <path> or --hex <bytes>");
  }

  let rawBytes: Uint8Array;
  if (hasWasm) {
    if (wasmPath === null || wasmPath === "") {
      return usageError("test --threads: --wasm requires a file path");
    }
    const read = readWasmFileBounded(wasmPath, MAX_DECODE_MODULE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        emit(JSON.stringify({ ok: false, code: "wasm-decode-error", message: "module exceeds decode byte limit" }, null, 2));
        return EXIT_REJECTED;
      }
      return usageError("test --threads: " + read.detail);
    }
    rawBytes = read.bytes;
  } else {
    if (hexInput === null || hexInput.trim() === "") {
      return usageError("test --threads: --hex requires hex bytes");
    }
    const parsedHex = parseWasmHexCompact(hexInput);
    if (parsedHex === null) {
      return usageError("test --threads: invalid --hex bytes");
    }
    rawBytes = Uint8Array.from(parsedHex);
  }

  const exportName = flagValue(args, "invoke");
  if (hasFlag(args, "invoke") && (exportName === null || exportName === "")) {
    return usageError("test --threads: --invoke requires an export name");
  }

  const argSpecsRaw = flagValues(args, "arg");
  const argSpecs: WasmThreadArgSpec[] = [];
  for (let i = 0; i < argSpecsRaw.length; i++) {
    const raw = argSpecsRaw[i] as string;
    const spec = parseWasmThreadArgSpec(raw);
    if (spec === null) {
      return usageError(`test --threads: invalid --arg "${raw}"`);
    }
    argSpecs.push(spec);
  }

  const memWritesRaw = flagValues(args, "mem-write");
  const memoryWrites: WasmTraceMemoryWrite[] = [];
  for (let i = 0; i < memWritesRaw.length; i++) {
    const raw = memWritesRaw[i] as string;
    const colon = raw.indexOf(":");
    if (colon < 0) {
      return usageError(`test --threads: invalid --mem-write "${raw}"`);
    }
    const off = offsetNumber(raw.slice(0, colon));
    const bytes = parseWasmHexCompact(raw.slice(colon + 1));
    if (off === null || bytes === null) {
      return usageError(`test --threads: invalid --mem-write "${raw}"`);
    }
    memoryWrites.push({ offset: off, bytes });
  }

  let memDump: { offset: number; len: number } | null = null;
  if (hasFlag(args, "mem-dump")) {
    const rawDump = flagValue(args, "mem-dump");
    if (rawDump === null) {
      return usageError("test --threads: --mem-dump requires offset:len");
    }
    const colon = rawDump.indexOf(":");
    if (colon < 0) {
      return usageError(`test --threads: invalid --mem-dump "${rawDump}"`);
    }
    const off = offsetNumber(rawDump.slice(0, colon));
    const len = offsetNumber(rawDump.slice(colon + 1));
    if (off === null || len === null) {
      return usageError(`test --threads: invalid --mem-dump "${rawDump}"`);
    }
    memDump = { offset: off, len };
  }

  let schedule: SchedulePolicy = "round-robin";
  if (hasFlag(args, "schedule")) {
    const schedRaw = flagValue(args, "schedule");
    if (schedRaw !== "round-robin" && schedRaw !== "random") {
      return usageError('test --threads: --schedule must be "round-robin" or "random"');
    }
    schedule = schedRaw;
  }

  let scheduleSeed: number | undefined = undefined;
  if (hasFlag(args, "schedule-seed")) {
    const seedRaw = flagValue(args, "schedule-seed");
    const parsedSeed = seedRaw === null ? null : offsetNumber(seedRaw);
    if (parsedSeed === null) {
      return usageError(`test --threads: invalid --schedule-seed "${String(seedRaw ?? "")}"`);
    }
    scheduleSeed = parsedSeed >>> 0;
  }

  let quantum: number | undefined = undefined;
  if (hasFlag(args, "quantum")) {
    const qRaw = flagValue(args, "quantum");
    const parsedQ = qRaw === null ? null : offsetNumber(qRaw);
    if (parsedQ === null || parsedQ < 1) {
      return usageError(`test --threads: invalid --quantum "${String(qRaw ?? "")}"`);
    }
    quantum = parsedQ;
  }

  let nsPerStep: number | undefined = undefined;
  if (hasFlag(args, "ns-per-step")) {
    const nsRaw = flagValue(args, "ns-per-step");
    const parsedNs = nsRaw === null ? null : offsetNumber(nsRaw);
    if (parsedNs === null || parsedNs < 1) {
      return usageError(`test --threads: invalid --ns-per-step "${String(nsRaw ?? "")}"`);
    }
    nsPerStep = parsedNs;
  }

  let fuel = WASM_DEFAULT_LIMITS.fuel;
  if (hasFlag(args, "fuel")) {
    const fuelRaw = flagValue(args, "fuel");
    const parsedFuel = fuelRaw === null ? null : offsetNumber(fuelRaw);
    if (parsedFuel === null) {
      return usageError(`test --threads: invalid --fuel "${String(fuelRaw ?? "")}"`);
    }
    fuel = parsedFuel;
  }

  let timeoutMs = WASM_DEFAULT_LIMITS.timeoutMs;
  if (hasFlag(args, "timeout-ms")) {
    const toRaw = flagValue(args, "timeout-ms");
    const parsedTo = toRaw === null ? null : offsetNumber(toRaw);
    if (parsedTo === null) {
      return usageError(`test --threads: invalid --timeout-ms "${String(toRaw ?? "")}"`);
    }
    timeoutMs = parsedTo;
  }

  let maxMemoryBytes = WASM_DEFAULT_LIMITS.maxMemoryBytes;
  if (hasFlag(args, "max-memory")) {
    const memRaw = flagValue(args, "max-memory");
    const parsedMem = memRaw === null ? null : offsetNumber(memRaw);
    if (parsedMem === null || parsedMem > WASM_HARD_MAX_MEMORY_BYTES) {
      return usageError(
        `test --threads: invalid --max-memory "${String(memRaw ?? "")}" (must be <= ${String(WASM_HARD_MAX_MEMORY_BYTES)} bytes)`,
      );
    }
    maxMemoryBytes = parsedMem;
  }

  const parsedWasmFeatures = parseWasmFeaturesFromArgs(args);
  if (parsedWasmFeatures.ok === false) {
    return usageError("test --threads: " + parsedWasmFeatures.message);
  }

  if (hasFlag(args, "explore-races")) {
    let maxSchedules: number | undefined = undefined;
    const maxSchedRaw = flagValue(args, "max-schedules");
    if (maxSchedRaw !== null) {
      if (!/^[0-9]+$/.test(maxSchedRaw)) {
        return usageError("--max-schedules must be a positive integer");
      }
      const n = Number(maxSchedRaw);
      if (!Number.isSafeInteger(n) || n < 1 || n > 1024) {
        return usageError("--max-schedules must be an integer in [1, 1024]");
      }
      maxSchedules = n;
    }
    const dporReport = runWasmThreadsDporTest(rawBytes, {
      threadCounts: parsedCounts.counts,
      exportName,
      args: argSpecs.length > 0 ? argSpecs : undefined,
      memoryWrites,
      memDump,
      nsPerStep,
      fuel,
      timeoutMs,
      maxMemoryBytes,
      abortOnTrap: hasFlag(args, "abort-on-trap"),
      mainThreadNoWait: hasFlag(args, "main-thread-no-wait"),
      detectRaces: true,
      exploreRaces: true,
      maxSchedules,
      features: parsedWasmFeatures.features,
    });
    emit(JSON.stringify(dporReport, null, 2));
    return dporReport.ok ? EXIT_OK : EXIT_REJECTED;
  }

  const report = runWasmThreadsDeterminismTest(rawBytes, {
    threadCounts: parsedCounts.counts,
    exportName,
    args: argSpecs.length > 0 ? argSpecs : undefined,
    memoryWrites,
    memDump,
    schedule,
    scheduleSeed,
    quantum,
    nsPerStep,
    fuel,
    timeoutMs,
    maxMemoryBytes,
    abortOnTrap: hasFlag(args, "abort-on-trap"),
    mainThreadNoWait: hasFlag(args, "main-thread-no-wait"),
    detectRaces: hasFlag(args, "detect-races"),
    features: parsedWasmFeatures.features,
  });
  emit(JSON.stringify(report, null, 2));
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function testCommand(args: Args): number {
  const testMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (testMode.ok === false) {
    return usageError(testMode.detail);
  }
  let maxBssBytes: number | undefined = undefined;
  if (hasFlag(args, "max-bss-bytes")) {
    const maxBssArg = flagValue(args, "max-bss-bytes");
    if (maxBssArg === null) {
      return usageError("--max-bss-bytes needs a value");
    }
    const parsedBss = parseMaxBssBytes(maxBssArg);
    if (parsedBss === null) {
      return usageError(MAX_BSS_BYTES_USAGE);
    }
    maxBssBytes = parsedBss;
  }
  const wantThreads = hasFlag(args, "threads");
  const wantScripts = hasFlag(args, "scripts");
  const wantDiff = hasFlag(args, "diff");
  const hasSourceFlag = hasFlag(args, "source");
  const sourceFlag = flagValue(args, "source");
  if (hasSourceFlag && sourceFlag === null) {
    return usageError("--source needs a hex file path");
  }
  const wantCovFlag = hasFlag(args, "coverage") || flagValue(args, "coverage-dir") !== null;
  if (testMode.explicitCompact && (wantThreads || wantScripts || wantCovFlag)) {
    return usageError("--compact cannot be combined with --threads, --scripts, --coverage, or --coverage-dir");
  }
  const compact = testMode.compact && !wantThreads && !wantScripts && !wantCovFlag;
  if (wantDiff) {
    if (wantThreads || wantScripts || wantCovFlag || hasSourceFlag) {
      return usageError("test --diff cannot be combined with --threads, --scripts, --coverage, --coverage-dir, or --source");
    }
    return testDiffCommand(args, compact);
  }
  for (let i = 0; i < DIFF_TEST_ONLY_FLAGS.length; i++) {
    const flag = DIFF_TEST_ONLY_FLAGS[i] as string;
    if (hasFlag(args, flag)) {
      return usageError("test: --" + flag + " requires --diff");
    }
  }
  if (wantThreads) {
    if (hasSourceFlag) {
      return usageError("test --threads cannot be combined with --source");
    }
    return testWasmThreadsCommand(args);
  }
  for (let i = 0; i < WASM_THREADS_TEST_ONLY_FLAGS.length; i++) {
    const flag = WASM_THREADS_TEST_ONLY_FLAGS[i] as string;
    if (hasFlag(args, flag)) {
      return usageError("test: --" + flag + " requires --threads <n1,n2,...>");
    }
  }
  const dirFlag = flagValue(args, "dir");
  const projectFlag = flagValue(args, "project");
  const candidateDir = dirFlag ?? projectFlag ?? process.cwd();

  // Security Review Finding 1: author test scripts ONLY run with explicit `--scripts`,
  // never automatically from `--dir` alone.
  if (wantScripts) {
    if (hasSourceFlag) {
      return usageError("test --scripts cannot be combined with --source");
    }
    const rawTimeout = flagValue(args, "timeout-ms");
    let timeoutMs = 30_000;
    if (rawTimeout !== null) {
      const parsedT = Number(rawTimeout);
      if (!Number.isFinite(parsedT) || parsedT < 1_000 || parsedT > 120_000) {
        return refuse("usage", "--timeout-ms must be in [1000, 120000]");
      }
      timeoutMs = Math.trunc(parsedT);
    }
    const scriptCovDirFlag = flagValue(args, "coverage-dir");
    const wantScriptCov = hasFlag(args, "coverage") || scriptCovDirFlag !== null;
    const effectiveScriptCovDir = wantScriptCov
      ? scriptCovDirFlag ?? join(defaultEvaluatorCoverageDir(candidateDir), "scripts")
      : null;
    const report = runProjectTestScripts(candidateDir, timeoutMs, effectiveScriptCovDir);
    emit(JSON.stringify(report, null, 2));
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }

  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  const suite = suiteState(project.tests);
  if (suite.kind === "invalid") {
    return refuse("suite-invalid", suite.message);
  }
  // `test` reports what the working image was verified to be against the current revision,
  // so a project with no published revision has nothing to authenticate it against.
  const current = currentDigest(project.dir);
  let recorded = 0;
  let recordedReceipt: Receipt | null = null;
  if (current !== null) {
    // The verifier reads the project's ranges, so they have to be the ranges the
    // authenticated receipt recorded. A project.json edited by hand could otherwise give
    // an unused range a used length and pass bytes the evaluator never verified.
    const key = readEvaluatorKey();
    if (key === null) {
      return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
    }
    const revision = loadRevision(project.dir, current);
    if (revision.ok === false) {
      return refuse(revision.code, revision.message);
    }
    const exRes = projectExceptionsText(project.dir);
    if (exRes.ok === false) return refuse(exRes.code, exRes.message);
    const checked = checkReceipt(
      revision.sealed,
      { app: revision.app, intent: project.intent, tests: project.tests, exceptions: exRes.text },
      key,
    );
    if (checked.ok === false) {
      return refuse("receipt-untrusted", checked.message);
    }
    const mismatch = rangesMismatch(project.file.ranges, revision.sealed.receipt.ranges);
    if (mismatch !== null) {
      return refuse("receipt-untrusted", mismatch);
    }
    recordedReceipt = revision.sealed.receipt;
    recorded = revision.sealed.receipt.results.public.length;
  }
  const profile = projectProfile(project);
  const isNativeElf =
    !isWasmTarget(project.file.target) &&
    hasElfMagic(project.app);
  const elfTestLayout: ElfLayout =
    isNativeElf && inspectImageEnvelope(project.app).kind === "pinned" ? "envelope" : "standalone";
  let allowedSyscallsByRange: Map<string, AllowedRangeSyscalls> | null = null;
  if (
    isNativeElf &&
    project.file.allowed_syscalls !== undefined &&
    project.file.allowed_syscalls.length > 0
  ) {
    if (current === null) {
      for (const range of project.file.ranges) {
        if (range.catalog !== undefined) {
          emit(
            JSON.stringify(
              {
                ok: false,
                code: "placement-untrusted",
                message:
                  "range " + range.range_id + " places " + range.catalog.id + "@" + range.catalog.version +
                  "; a placement is accepted only from a revision this evaluator published",
                offset: null,
              },
              null,
              2,
            ),
          );
          return EXIT_REJECTED;
        }
      }
    }
    const elfVerdict = verifyElfAgainstProject(project.app, project.dir, {
      layout: elfTestLayout,
      maxBssBytes,
    });
    if (elfVerdict.status === "usage") {
      return usageError(elfVerdict.message);
    }
    if (elfVerdict.status === "project") {
      return refuse(elfVerdict.code, elfVerdict.message);
    }
    if (elfVerdict.status === "refused") {
      emit(
        JSON.stringify(
          {
            ok: false,
            code: elfVerdict.report.code,
            message: elfVerdict.report.message,
            offset: elfVerdict.report.offset,
          },
          null,
          2,
        ),
      );
      return EXIT_REJECTED;
    }
    const syscallRanges: SyscallOffsetRange[] = [];
    for (let i = 0; i < project.file.ranges.length; i++) {
      const r = project.file.ranges[i]!;
      syscallRanges.push({
        range_id: r.range_id,
        file_offset: r.file_offset,
        used_length: r.used_length,
      });
    }
    allowedSyscallsByRange = allowedSyscallOffsetsByRange(syscallRanges, elfVerdict.report.syscalls);
  }
  let testSourceInput: RangeSourceInput | null = null;
  if (sourceFlag !== null) {
    const sourceRangeWanted = flagValue(args, "range");
    let sourceRange: RangeSpec | null = null;
    if (sourceRangeWanted === null) {
      for (const r of project.file.ranges) {
        if (r.kind !== "data") {
          sourceRange = r;
          break;
        }
      }
    } else {
      sourceRange = findRange(project, sourceRangeWanted);
      if (sourceRange === null) {
        return refuse("range-unknown", "no range named " + sourceRangeWanted);
      }
    }
    if (sourceRange === null) {
      return refuse("range-unknown", "this project has no executable code ranges");
    }
    if (sourceRange.kind === "data") {
      return refuse("range-not-executable", "cannot check --source on data range " + sourceRange.range_id);
    }
    const read = readLeafFile(sourceFlag, sourceRange.capacity);
    if (read.ok === false) {
      if (read.status === "unreadable") {
        return usageError(read.message);
      }
      if (read.status === "capacity") {
        return refuse("source-length-mismatch", read.message);
      }
      return refuse("leaf-file-too-large", read.message);
    }
    const parsedSource = parseHexInput(read.text);
    if (parsedSource.ok === false) {
      return refuse(parsedSource.error.code, parsedSource.error.message);
    }
    const bytesProblem = sourceRangeBytesProblem(
      sourceRange.range_id,
      usedBytes(project.app, sourceRange),
      parsedSource.bytes,
      parsedSource.lines,
    );
    if (bytesProblem !== null) {
      return refuse(bytesProblem.code, bytesProblem.message);
    }
    testSourceInput = {
      rangeId: sourceRange.range_id,
      lines: parsedSource.lines,
      wordOrder: parsedSource.wordOrder,
    };
  }
  const refusal = verifyRanges(
    project.app,
    project.file.ranges,
    current !== null,
    profile,
    project.file.target,
    allowedSyscallsByRange,
    project.file.allowed_syscalls,
    testSourceInput,
  );
  if (refusal !== null) {
    if (refusal.sourceLine !== undefined) {
      emit(formatRangeRefusal(refusal));
    } else {
      emit(JSON.stringify({ ok: false, code: refusal.code, message: refusal.message, offset: refusal.offset }, null, 2));
    }
    return EXIT_REJECTED;
  }
  // The ranges the project lists verify, and they are the ranges the authenticated revision
  // recorded. The image itself has to be the one that revision published too, or `test` would
  // report bytes the receipt never covered as verified.
  if (recordedReceipt !== null) {
    const drift = workingImageDrift(project.app, recordedReceipt);
    if (drift !== null) {
      return refuse(drift.code, drift.message);
    }
  }
  const wanted = flagValue(args, "range");
  let chosen: RangeSpec | null = null;
  if (wanted === null) {
    for (const r of project.file.ranges) {
      if (r.kind !== "data") {
        chosen = r;
        break;
      }
    }
  } else {
    chosen = findRange(project, wanted);
    if (chosen === null) {
      return refuse("range-unknown", "no range named " + wanted);
    }
  }
  if (chosen === null) {
    return refuse("range-unknown", "this project has no executable code ranges");
  }
  if (chosen.kind === "data") {
    return refuse("range-not-executable", "cannot execute data range " + chosen.range_id);
  }
  const range = chosen;
  /* The chosen range is where the public cases enter, so a placement standing there has to
   * ask for exactly what the leaf ABI hands it. Matching bundle bytes show the routine is the
   * one the catalog verified, not that this entry establishes its preconditions. */
  if (range.catalog !== undefined) {
    const bundle = resolveBundle(range.catalog);
    if (bundle.ok === false) {
      return refuse(bundle.code, bundle.message);
    }
    const unfit = leafAbiProblem(bundle.contract, profile);
    if (unfit !== null) {
      return refuse(
        "contract-precondition-failed",
        "range " + range.range_id + " places " + bundle.id + "@" + bundle.version + ", and " + unfit,
      );
    }
  }
  const coverageDirFlag = flagValue(args, "coverage-dir");
  const wantCoverage = hasFlag(args, "coverage") || coverageDirFlag !== null;
  if (suite.kind === "empty") {
    if (wantCoverage) {
      return refuse("cov-empty-suite", "cannot collect test coverage on a project with no public cases");
    }
    if (compact) {
      emit(JSON.stringify({
        ok: true,
        code: "verified",
        ranges: project.file.ranges.length,
        executed: false,
        cases: 0,
      }));
      return EXIT_OK;
    }
    emit(JSON.stringify({
      ok: true,
      code: "verified",
      ranges: project.file.ranges.length,
      range_table: rangeTable(project),
      recorded_cases: recorded,
      executed: false,
      cases: [],
      message: "0 cases ran: every range verifies, but the project has no public cases to run",
    }, null, 2));
    return EXIT_OK;
  }
  if (wantCoverage) {
    const mapRes = buildProjectCoverageMap(project, {
      layout: isNativeElf ? elfTestLayout : "envelope",
      maxBssBytes,
    });
    if (mapRes.ok === false) {
      return refuse(mapRes.code, mapRes.message);
    }
    const covRan = runProjectLeafCasesWithCoverage(project, range, mapRes.map, VERSION);
    const covCases: { name: string; ok: boolean; detail: string }[] = [];
    for (const result of covRan.results) {
      covCases.push({ name: result.name, ok: result.ok, detail: result.detail });
    }
    if (covRan.ok === false) {
      if (covRan.status === EXIT_USAGE) {
        process.stderr.write(JSON.stringify({ ok: false, code: covRan.code, message: covRan.message }) + "\n");
        return EXIT_USAGE;
      }
      emit(JSON.stringify({ ok: false, code: covRan.code, message: covRan.message, range: range.range_id, executed: true, cases: covCases }, null, 2));
      return EXIT_REFUSED_HOST;
    }
    const outDir = coverageDirFlag !== null ? coverageDirFlag : defaultEvaluatorCoverageDir(project.dir);
    const rootBound: string | null =
      coverageDirFlag !== null && isWithinRoot(resolve(outDir), resolve(project.dir))
        ? project.dir
        : null;
    let covPath: string;
    try {
      covPath = writeCovRawToDir(outDir, covRan.covraw, rootBound);
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      emit(JSON.stringify({ ok: false, code: "cov-write-failed", message: "cannot write coverage file in " + outDir + ": " + msg }, null, 2));
      return EXIT_REFUSED_HOST;
    }
    emit(JSON.stringify({
      ok: true,
      code: "verified",
      ranges: project.file.ranges.length,
      range_table: rangeTable(project),
      range: range.range_id,
      recorded_cases: recorded,
      executed: true,
      cases: covCases,
      coverage_file: covPath,
      coverage_run_id: covRan.covraw.run_id,
    }, null, 2));
    return EXIT_OK;
  }
  const ran = runCases(usedBytes(project.app, range), project.tests, project.file.target, profile.id);
  const cases: { name: string; ok: boolean; detail: string }[] = [];
  for (const result of ran.results) {
    cases.push({ name: result.name, ok: result.ok, detail: result.detail });
  }
  if (ran.ok === false) {
    if (compact) {
      const failed: { name: string; detail: string }[] = [];
      for (const c of cases) {
        if (c.ok === false && failed.length < 10) {
          failed.push({ name: c.name, detail: c.detail });
        }
      }
      emit(JSON.stringify({
        ok: false,
        code: ran.code,
        message: ran.message,
        range: range.range_id,
        executed: true,
        failed,
      }));
      return EXIT_REFUSED_HOST;
    }
    emit(JSON.stringify({ ok: false, code: ran.code, message: ran.message, range: range.range_id, executed: true, cases }, null, 2));
    return EXIT_REFUSED_HOST;
  }
  if (compact) {
    emit(JSON.stringify({
      ok: true,
      code: "verified",
      range: range.range_id,
      executed: true,
      cases: cases.length,
      passed: cases.length,
    }));
    return EXIT_OK;
  }
  emit(JSON.stringify({
    ok: true,
    code: "verified",
    ranges: project.file.ranges.length,
    range_table: rangeTable(project),
    range: range.range_id,
    recorded_cases: recorded,
    executed: true,
    cases,
  }, null, 2));
  return EXIT_OK;
}

function revisionsCommand(args: Args): number {
  const revMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (revMode.ok === false) {
    return usageError(revMode.detail);
  }
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  const payload = { ok: true, project: project.dir, current: currentDigest(project.dir), revisions: listRevisions(project.dir) };
  emit(revMode.compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2));
  return EXIT_OK;
}

function receiptCommand(args: Args): number {
  const receiptMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (receiptMode.ok === false) {
    return usageError(receiptMode.detail);
  }
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  if (authorReceiptPresent(project.dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; only the evaluator's revisions carry receipts");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const current = currentDigest(project.dir);
  if (current === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const revision = loadRevision(project.dir, current);
  if (revision.ok === false) {
    return refuse(revision.code, revision.message);
  }
  // The revision is checked against the working image, not only against the snapshot it
  // stores: a swapped `app` file is refused here instead of being reported as verified.
  if (sameBytes(project.app, revision.app) === false) {
    return refuse("stale-base", "the working image is not revision " + current);
  }
  const exRes = projectExceptionsText(project.dir);
  if (exRes.ok === false) return refuse(exRes.code, exRes.message);
  const checked = checkReceipt(
    revision.sealed,
    { app: revision.app, intent: project.intent, tests: project.tests, exceptions: exRes.text },
    key,
  );
  if (checked.ok === false) {
    emit(JSON.stringify({ ok: false, code: checked.code, message: checked.message, field: checked.field, problems: checked.problems }, null, 2));
    return EXIT_REJECTED;
  }
  // The receipt certifies the image it names, so the image's trap padding is checked
  // with it: every byte past a range's used length must still be 0xCC, or the receipt
  // would report bytes the verifier never saw as verified.
  const trapByte = trapByteForTarget(project.file.target);
  for (const range of revision.sealed.receipt.ranges) {
    if (range.kind === "data") continue;
    const slack = slackRefusal(
      revision.app,
      range.range_id,
      range.file_offset,
      range.used_length,
      range.capacity,
      trapByte,
      project.file.target,
    );
    if (slack !== null) {
      emit(JSON.stringify({ ok: false, code: slack.code, message: slack.message, offset: slack.offset }, null, 2));
      return EXIT_REJECTED;
    }
  }
  // `receipt` reports a project as verified, so the project's own range table has to be
  // the one the sealed receipt recorded. A spec edited after publication cannot make a
  // verified report describe ranges the evaluator never checked.
  const rangeDrift = rangesMismatch(project.file.ranges, revision.sealed.receipt.ranges);
  if (rangeDrift !== null) {
    return refuse("receipt-untrusted", rangeDrift);
  }
  // The receipt describes the stored image, and the project's working image has to be that
  // image: a receipt reported for a different `app` would certify bytes nobody published.
  const drift = workingImageDrift(project.app, revision.sealed.receipt);
  if (drift !== null) {
    return refuse(drift.code, drift.message);
  }
  if (receiptMode.compact) {
    emit(JSON.stringify({
      ok: true,
      code: "verified",
      revision: current,
      receipt_digest: checked.digest,
      ranges: revision.sealed.receipt.ranges.length,
      cases: revision.sealed.receipt.results.public.length,
    }));
    return EXIT_OK;
  }
  emit(JSON.stringify({
    ok: true,
    code: "verified",
    revision: current,
    receipt_digest: checked.digest,
    envelope_digest: revision.sealed.receipt.envelope_digest,
    ranges: revision.sealed.receipt.ranges.length,
    cases: revision.sealed.receipt.results.public.length,
  }, null, 2));
  return EXIT_OK;
}

/** The range table a receipt recorded, as the project file's ranges. */
function rangesFromRecords(records: readonly RangeRecord[]): RangeSpec[] {
  const out: RangeSpec[] = [];
  for (const record of records) {
    const range: RangeSpec = {
      range_id: record.range_id,
      file_offset: record.file_offset,
      capacity: record.capacity,
      used_length: record.used_length,
      allowed_edges: record.allowed_edges,
    };
    if (record.kind === "data") {
      range.kind = "data";
    }
    if (record.bundle !== undefined) {
      range.catalog = {
        id: record.bundle.id,
        version: record.bundle.version,
        bundle_digest: record.bundle.digest,
      };
    }
    out.push(range);
  }
  return out;
}

function rollbackCommand(args: Args): number {
  const rbMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (rbMode.ok === false) {
    return usageError(rbMode.detail);
  }
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  const target = flagValue(args, "to");
  if (target === null) {
    return usageError("rollback needs --project <dir> --to <digest>");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  // The revision being restored is authenticated before the pointer moves, so a rollback
  // never lands on a receipt this evaluator did not sign. The criteria are part of what a
  // revision was accepted against, so the target is checked against the criteria it
  // recorded: a rollback across a write that changed them restores that revision and the
  // criteria it names.
  const revision = loadRevision(project.dir, target);
  if (revision.ok === false) {
    return refuse(revision.code, revision.message);
  }
  // A revision stored before the criteria were kept beside the image has none, and the
  // working files stand in for it. When those are not the criteria its receipt names, the
  // restore would leave the project describing one spec and holding another, so nothing
  // moves.
  const targetIntent = revision.intent === null ? project.intent : revision.intent;
  const targetTests = revision.tests === null ? project.tests : revision.tests;
  const exRes = projectExceptionsText(project.dir);
  if (exRes.ok === false) return refuse(exRes.code, exRes.message);
  const checked = checkReceipt(
    revision.sealed,
    { app: revision.app, intent: targetIntent, tests: targetTests, exceptions: exRes.text },
    key,
  );
  if (checked.ok === false) {
    return refuse("receipt-untrusted", checked.message);
  }
  // A rollback restores the image the target revision recorded, so the range table and the
  // criteria come back with it. A write moves a range's used length, and a table left at the
  // newer length makes `test`, `edit`, and `write` refuse the restored revision as
  // receipt-untrusted. The table is taken from the receipt that was just authenticated, and
  // put back when the pointer does not move. `catalog_ranges` is rebuilt from that table
  // alone: the restored ranges name the bundles they pin, and a record for a range the target
  // revision does not place would declare catalog bytes the restored image does not contain.
  const restoredRanges = rangesFromRecords(revision.sealed.receipt.ranges);
  const restoredCatalog = catalogRangesFor(restoredRanges);
  if (restoredCatalog.ok === false) {
    return refuse(restoredCatalog.code, restoredCatalog.message);
  }
  const restored: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: project.file.abi,
    ranges: restoredRanges,
    catalog_ranges: restoredCatalog.list.length > 0 ? restoredCatalog.list : undefined,
    memory_subregions: project.file.memory_subregions,
    allowed_syscalls: project.file.allowed_syscalls,
  };
  const previousText = readProjectText(project.dir);
  const previousIntent = readProjectFileText(project.dir, ["intent.md"]);
  const previousTests = readProjectFileText(project.dir, ["tests", "public.json"]);
  const table = writeProjectFile(project.dir, restored);
  if (table !== null) {
    return refuse(table.code, table.message);
  }
  if (revision.intent !== null) {
    const written = writeProjectText(project.dir, ["intent.md"], revision.intent);
    if (written !== null) {
      restoreProjectText(project.dir, previousText);
      return refuse(written.code, written.message);
    }
  }
  if (revision.tests !== null) {
    const written = writeProjectText(project.dir, ["tests", "public.json"], revision.tests);
    if (written !== null) {
      restoreProjectText(project.dir, previousText);
      restoreProjectFileText(project.dir, ["intent.md"], previousIntent);
      return refuse(written.code, written.message);
    }
  }
  const result = rollback(project.dir, target, currentDigest(project.dir), key);
  if (result.ok === false) {
    restoreProjectText(project.dir, previousText);
    restoreProjectFileText(project.dir, ["intent.md"], previousIntent);
    restoreProjectFileText(project.dir, ["tests", "public.json"], previousTests);
    return refuse(result.code, result.message);
  }
  const rbPayload = {
    ok: true,
    revision: result.digest,
    replaced: result.replaced,
    intent_restored: revision.intent !== null,
    tests_restored: revision.tests !== null,
  };
  emit(rbMode.compact ? JSON.stringify(rbPayload) : JSON.stringify(rbPayload, null, 2));
  return EXIT_OK;
}

/**
 * `zero catalog place`: pins a catalog bundle into a project range.
 *
 * The bundle is validated and statically verified, its bytes are copied verbatim into the
 * range and padded with `0xCC`, and the revision that publishes it records the bundle's id,
 * version, and digest on the range. A refused placement puts the project file back.
 */
export function catalogPlaceCommand(args: readonly string[]): number {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--help" || args[i] === "-h") {
      process.stdout.write(
        "Usage: zero catalog place --project <dir> (--bundle <dir> | --id <domain/name[@ver]>) --range <id> [--with-deps] [--dep-range <id>=<range>...] [--catalog-dir <dir>] [--compact | --no-compact | --json]\n",
      );
      return EXIT_OK;
    }
  }
  const unknownFlag = unknownFlagMessage("catalog place", args);
  if (unknownFlag !== null) return usageError(unknownFlag);
  const parsed = parseArgs(args);
  const placeMode = resolveOutputModeFromFlags(hasFlag(parsed, "compact"), hasFlag(parsed, "no-compact"));
  if (placeMode.ok === false) {
    return usageError(placeMode.detail);
  }
  const projectArg = flagValue(parsed, "project");
  const bundleArg = flagValue(parsed, "bundle");
  const idArg = flagValue(parsed, "id");
  const catalogDirArg = flagValue(parsed, "catalog-dir");
  const rangeId = flagValue(parsed, "range");
  const withDeps = hasFlag(parsed, "with-deps");
  const depRangeRaw = flagValues(parsed, "dep-range");
  if (projectArg === null || rangeId === null || (bundleArg === null && idArg === null)) {
    return usageError("catalog place needs --project <dir> (--bundle <dir> | --id <domain/name[@ver]>) --range <id>");
  }
  if (bundleArg !== null && idArg !== null) {
    return usageError("catalog place takes either --bundle <dir> or --id <domain/name[@ver]>, not both");
  }
  if (depRangeRaw.length > 0 && !withDeps) {
    return usageError("--dep-range requires --with-deps");
  }
  const explicitDepRanges = new Map<string, string>();
  for (let i = 0; i < depRangeRaw.length; i++) {
    const spec = depRangeRaw[i]!;
    const eq = spec.indexOf("=");
    if (eq <= 0 || eq === spec.length - 1 || spec.indexOf("=", eq + 1) >= 0) {
      return usageError(`invalid --dep-range "${spec}"; expected <domain/name>=<range_id>`);
    }
    const depId = spec.slice(0, eq);
    const depTargetRange = spec.slice(eq + 1);
    if (explicitDepRanges.has(depId)) {
      return usageError(`duplicate --dep-range mapping for ${depId}`);
    }
    explicitDepRanges.set(depId, depTargetRange);
  }
  const loaded = loadProject(projectArg);
  if (loaded.ok === false) {
    return refuse(loaded.code, loaded.message);
  }
  const project = loaded.project;
  if (authorReceiptPresent(project.dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; remove it and place again");
  }
  const range = findRange(project, rangeId);
  if (range === null) {
    return refuse("range-unknown", "no range named " + rangeId);
  }
  let resolvedBundleDir: string = bundleArg !== null ? bundleArg : "";
  if (idArg !== null) {
    const shown = showCatalogRoutine(idArg, {
      catalogDir: catalogDirArg,
      target: project.file.target,
    });
    if (shown.ok === false) {
      return refuse(shown.code, shown.message);
    }
    const catBase = catalogDirArg !== null && catalogDirArg.length > 0 ? resolve(catalogDirArg) : catalogRoot();
    resolvedBundleDir = join(catBase, shown.bundle_dir);
  }
  const bundle = readBundle(resolvedBundleDir);
  if (bundle.ok === false) {
    return refuse(bundle.code, bundle.message);
  }
  const activeCatalogRoot =
    catalogDirArg !== null && catalogDirArg.length > 0 ? resolve(catalogDirArg) : catalogRoot();
  const yankedActive = checkBundleNotYanked(activeCatalogRoot, bundle.bundle_digest);
  if (yankedActive !== null) {
    return refuse(yankedActive.code, yankedActive.message);
  }
  const slashIdx = bundle.id.indexOf("/");
  const expectedDomain = slashIdx > 0 ? bundle.id.slice(0, slashIdx) : "";
  const expectedArea =
    expectedDomain.endsWith("-arm64") && expectedDomain.length > 6
      ? expectedDomain.slice(0, expectedDomain.length - 6)
      : expectedDomain.endsWith("-wasm") && expectedDomain.length > 5
        ? expectedDomain.slice(0, expectedDomain.length - 5)
        : expectedDomain;
  const expectedLeafDir = slashIdx > 0 ? `${bundle.id.slice(slashIdx + 1)}@${bundle.version}` : "";
  const trustedAncestorCatalog = (bdir: string): string | null => {
    if (expectedDomain.length === 0 || expectedLeafDir.length === 0) return null;
    const absBdir = resolve(bdir);
    const leafName = basename(absBdir);
    if (isAreaArchDirName(leafName)) {
      const bundleDir = dirname(absBdir);
      if (basename(bundleDir) !== expectedLeafDir) return null;
      const areaDir = dirname(bundleDir);
      if (basename(areaDir) !== expectedArea) return null;
      const catDir = dirname(areaDir);
      if (catDir === areaDir || catDir === dirname(catDir)) return null;
      if (checkTrustedPosixEntry(bundleDir, "dir").ok === false) return null;
      if (checkTrustedPosixEntry(areaDir, "dir").ok === false) return null;
      if (checkTrustedPosixEntry(catDir, "dir").ok === false) return null;
      return catDir;
    }
    if (leafName !== expectedLeafDir) return null;
    const parentDir = dirname(absBdir);
    if (basename(parentDir) !== expectedDomain) return null;
    const catDir = dirname(parentDir);
    if (catDir === parentDir || catDir === dirname(catDir)) return null;
    if (checkTrustedPosixEntry(parentDir, "dir").ok === false) return null;
    if (checkTrustedPosixEntry(catDir, "dir").ok === false) return null;
    return catDir;
  };
  const bundleParentCatalog = trustedAncestorCatalog(resolvedBundleDir);
  if (bundleParentCatalog !== null && bundleParentCatalog !== activeCatalogRoot) {
    const yankedBundleCat = checkBundleNotYanked(bundleParentCatalog, bundle.bundle_digest);
    if (yankedBundleCat !== null) {
      return refuse(yankedBundleCat.code, yankedBundleCat.message);
    }
  }
  let realBundleDir: string | null = null;
  try {
    realBundleDir = realpathSync(resolvedBundleDir);
  } catch {
    realBundleDir = null;
  }
  if (realBundleDir !== null) {
    const realParentCatalog = trustedAncestorCatalog(realBundleDir);
    if (
      realParentCatalog !== null &&
      realParentCatalog !== activeCatalogRoot &&
      realParentCatalog !== bundleParentCatalog
    ) {
      const yankedRealCat = checkBundleNotYanked(realParentCatalog, bundle.bundle_digest);
      if (yankedRealCat !== null) {
        return refuse(yankedRealCat.code, yankedRealCat.message);
      }
    }
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  // A placement publishes a revision, so it stands on the accepted revision the way an edit
  // does: the working image must be that revision and its receipt must authenticate.
  const base = currentDigest(project.dir);
  if (base === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const accepted = loadRevision(project.dir, base);
  if (accepted.ok === false) {
    return refuse(accepted.code, accepted.message);
  }
  if (sameBytes(project.app, accepted.app) === false) {
    return refuse("stale-base", "the working image is not revision " + base);
  }
  const exRes = projectExceptionsText(project.dir);
  if (exRes.ok === false) return refuse(exRes.code, exRes.message);
  const authenticated = checkReceipt(
    accepted.sealed,
    { app: accepted.app, intent: project.intent, tests: project.tests, exceptions: exRes.text },
    key,
  );
  if (authenticated.ok === false) {
    return refuse("receipt-untrusted", authenticated.message);
  }
  const drift = rangesMismatch(project.file.ranges, accepted.sealed.receipt.ranges);
  if (drift !== null) {
    return refuse("receipt-untrusted", drift);
  }

  if (range.kind === "data") {
    return refuse("project-invalid", "cannot place a catalog bundle into data range " + range.range_id);
  }

  let depPlan: readonly PlannedDepPlacement[] = [];
  if (withDeps) {
    const depGraph = resolveBundleDepGraph(bundle, { catalogDir: catalogDirArg });
    if (depGraph.ok === false) {
      return refuse(depGraph.code, depGraph.message);
    }
    const planned = planDepPlacements(project.file.ranges, range.range_id, depGraph.order, explicitDepRanges);
    if (planned.ok === false) {
      return refuse(planned.code, planned.message);
    }
    depPlan = planned.plan;
  } else {
    const directDeps = readBundleDeps(bundle.dir, bundle.id, bundle.version);
    if (directDeps.ok === false) {
      return refuse(directDeps.code, directDeps.message);
    }
    for (let di = 0; di < directDeps.deps.length; di++) {
      const dep = directDeps.deps[di]!;
      let matched = false;
      for (let ri = 0; ri < project.file.ranges.length; ri++) {
        const r = project.file.ranges[ri]!;
        if (r.catalog !== undefined && r.catalog.id === dep.id && r.catalog.version === dep.version) {
          if (r.catalog.bundle_digest !== dep.bundle_digest) {
            return refuse(
              "catalog-digest-mismatch",
              `dependency ${dep.id}@${dep.version} in range ${r.range_id} has digest ${r.catalog.bundle_digest}, expected ${dep.bundle_digest}`,
            );
          }
          matched = true;
          break;
        }
      }
      if (!matched) {
        return refuse(
          "catalog-dep-missing",
          `bundle ${bundle.id}@${bundle.version} requires ${dep.id}@${dep.version} (${dep.bundle_digest}), which is not placed in this project; re-run with --with-deps`,
        );
      }
    }
  }

  let workingApp: number[] = project.app.slice();
  const updatedByRangeId = new Map<string, RangeSpec>();
  for (let pi = 0; pi < depPlan.length; pi++) {
    const item = depPlan[pi]!;
    if (item.reused) continue;
    const depPlaced = placeInto(workingApp, item.range, item.bundle);
    if (depPlaced.ok === false) {
      return refuse(depPlaced.code, depPlaced.message);
    }
    workingApp = depPlaced.app;
    updatedByRangeId.set(item.range.range_id, depPlaced.range);
  }
  const placed = placeInto(workingApp, range, bundle);
  if (placed.ok === false) {
    return refuse(placed.code, placed.message);
  }
  updatedByRangeId.set(range.range_id, placed.range);
  const nextRanges: RangeSpec[] = [];
  for (const entry of project.file.ranges) {
    const repl = updatedByRangeId.get(entry.range_id);
    nextRanges.push(repl !== undefined ? repl : entry);
  }
  const catalogField = catalogRangesField(project.file.catalog_ranges, nextRanges);
  if (catalogField.ok === false) {
    return refuse(catalogField.code, catalogField.message);
  }
  const refusal = verifyRanges(
    placed.app,
    nextRanges,
    true,
    projectProfile(project),
    project.file.target,
    null,
    project.file.allowed_syscalls,
  );
  if (refusal !== null) {
    emit(formatRangeRefusal(refusal));
    return EXIT_REJECTED;
  }

  const nextFile: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: project.file.abi,
    ranges: nextRanges,
    catalog_ranges: catalogField.value,
    memory_subregions: project.file.memory_subregions,
    allowed_syscalls: project.file.allowed_syscalls,
  };
  const nextProject: Project = {
    dir: project.dir,
    file: nextFile,
    intent: project.intent,
    tests: project.tests,
    app: placed.app,
  };
  const previousText = readProjectText(project.dir);
  const written = writeProjectFile(project.dir, nextFile);
  if (written !== null) {
    return refuse(written.code, written.message);
  }
  const published = publish(nextProject, key, placed.app, caseRangeId(nextRanges), base);
  if (published.ok === false) {
    restoreProjectText(project.dir, previousText);
    return refuse(published.code, published.message);
  }
  const abiParams: string[] = [];
  for (const p of bundle.contract.abi.params) {
    abiParams.push(`${p.reg}:${p.name}(${p.kind})`);
  }
  const abiReturns: string[] = [];
  for (const r of bundle.contract.abi.returns) {
    abiReturns.push(`${r.reg}:${r.name}(${r.kind})`);
  }
  if (placeMode.compact) {
    if (depPlan.length > 0) {
      const placedDepsCompact: {
        readonly bundle: string;
        readonly range: string;
        readonly offset: number;
        readonly reused: boolean;
      }[] = [];
      for (let pi = 0; pi < depPlan.length; pi++) {
        const item = depPlan[pi]!;
        placedDepsCompact.push({
          bundle: item.bundle.id + "@" + item.bundle.version,
          range: item.range.range_id,
          offset: item.range.file_offset,
          reused: item.reused,
        });
      }
      emit(JSON.stringify({
        ok: true,
        revision: published.digest,
        range: range.range_id,
        offset: range.file_offset,
        bundle: bundle.id + "@" + bundle.version,
        used_length: bundle.bytes.length,
        capacity: range.capacity,
        summary: bundle.summary,
        params: abiParams,
        returns: abiReturns,
        clobbers: bundle.contract.abi.clobbers,
        placed_deps: placedDepsCompact,
      }));
      return EXIT_OK;
    }
    emit(JSON.stringify({
      ok: true,
      revision: published.digest,
      range: range.range_id,
      offset: range.file_offset,
      bundle: bundle.id + "@" + bundle.version,
      used_length: bundle.bytes.length,
      capacity: range.capacity,
      summary: bundle.summary,
      params: abiParams,
      returns: abiReturns,
      clobbers: bundle.contract.abi.clobbers,
    }));
    return EXIT_OK;
  }
  if (depPlan.length > 0) {
    const placedDepsFull: {
      readonly id: string;
      readonly version: string;
      readonly digest: string;
      readonly range: string;
      readonly offset: number;
      readonly used_length: number;
      readonly capacity: number;
      readonly reused: boolean;
    }[] = [];
    for (let pi = 0; pi < depPlan.length; pi++) {
      const item = depPlan[pi]!;
      placedDepsFull.push({
        id: item.bundle.id,
        version: item.bundle.version,
        digest: item.bundle.bundle_digest,
        range: item.range.range_id,
        offset: item.range.file_offset,
        used_length: item.bundle.bytes.length,
        capacity: item.range.capacity,
        reused: item.reused,
      });
    }
    emit(JSON.stringify({
      ok: true,
      revision: published.digest,
      range: range.range_id,
      offset: range.file_offset,
      bundle: { id: bundle.id, version: bundle.version, digest: bundle.bundle_digest },
      used_length: bundle.bytes.length,
      capacity: range.capacity,
      summary: bundle.summary,
      params: abiParams,
      returns: abiReturns,
      clobbers: bundle.contract.abi.clobbers,
      placed_deps: placedDepsFull,
    }, null, 2));
    return EXIT_OK;
  }
  emit(JSON.stringify({
    ok: true,
    revision: published.digest,
    range: range.range_id,
    offset: range.file_offset,
    bundle: { id: bundle.id, version: bundle.version, digest: bundle.bundle_digest },
    used_length: bundle.bytes.length,
    capacity: range.capacity,
    summary: bundle.summary,
    params: abiParams,
    returns: abiReturns,
    clobbers: bundle.contract.abi.clobbers,
  }, null, 2));
  return EXIT_OK;
}

export function catalogDependentsCommand(args: readonly string[]): number {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--help" || args[i] === "-h") {
      process.stdout.write(
        "Usage: zero catalog dependents (--digest <sha256:...> | --id <domain/name[@ver]>) [--catalog-dir <dir>] [--compact | --no-compact | --json]\n",
      );
      return EXIT_OK;
    }
  }
  const unknownFlag = unknownFlagMessage("catalog dependents", args);
  if (unknownFlag !== null) return usageError(unknownFlag);
  const parsed = parseArgs(args);
  const mode = resolveOutputModeFromFlags(hasFlag(parsed, "compact"), hasFlag(parsed, "no-compact"));
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const digestArg = flagValue(parsed, "digest");
  const idArg = flagValue(parsed, "id");
  const catalogDirArg = flagValue(parsed, "catalog-dir");
  if ((digestArg === null && idArg === null) || (digestArg !== null && idArg !== null)) {
    return usageError("catalog dependents requires exactly one of --digest <sha256:...> or --id <domain/name[@ver]>");
  }
  if (digestArg !== null && !/^sha256:[0-9a-f]{64}$/.test(digestArg)) {
    return usageError("invalid --digest value; expected sha256:<64 lowercase hex>");
  }
  const catBase =
    catalogDirArg !== null && catalogDirArg.length > 0 ? resolve(catalogDirArg) : catalogRoot();
  const report = findCatalogDependents(catBase, { digest: digestArg, id: idArg });
  if (report.ok === false) {
    return refuse(report.code, report.message);
  }
  if (mode.compact) {
    emit(JSON.stringify({
      ok: true,
      query_kind: report.query_kind,
      query: report.query,
      yanked: report.yanked !== null ? report.yanked.advisory_id : null,
      direct: report.direct_dependents.map((d) => `${d.id}@${d.version}`),
      transitive: report.transitive_dependents.map((d) => `${d.id}@${d.version}`),
    }));
    return EXIT_OK;
  }
  emit(JSON.stringify(report, null, 2));
  return EXIT_OK;
}

/**
 * The range a project's public cases address: the first one the author wrote. A placed
 * range runs the bundle's own ABI, so a leaf test case does not apply to it.
 */
function caseRangeId(ranges: readonly RangeSpec[]): string | null {
  for (const range of ranges) {
    if (range.catalog === undefined && range.kind !== "data") {
      return range.range_id;
    }
  }
  return null;
}

/** Hex digits with an optional `0x`, as `--load-va` takes them. */
function parseHexValue(text: string): number | null {
  const digits = text.startsWith("0x") || text.startsWith("0X") ? text.slice(2) : text;
  if (digits.length === 0 || /^[0-9a-fA-F]+$/.test(digits) === false) {
    return null;
  }
  const value = parseInt(digits, 16);
  return Number.isSafeInteger(value) ? value : null;
}

/** Hot lines and hot ranges the profile report keeps, unless `--top` says otherwise. */
const PROFILE_TOP = 20;

/**
 * Maps a recorded `perf script` sample stream to the lines of a hex file. The bytes are
 * `parseHexWithMap`'s bytes, unchanged; a sample becomes a line by subtracting
 * `--load-va` and searching the line frames. Nothing is decoded and nothing is built.
 */
function parseWasmHexCompact(text: string): number[] | null {
  const cleaned = text.replace(/\s+/g, "");
  if (cleaned.length % 2 !== 0) return null;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i += 2) {
    const pair = cleaned.slice(i, i + 2);
    if (!/^[0-9a-fA-F]{2}$/.test(pair)) return null;
    out.push(parseInt(pair, 16));
  }
  return out;
}

function wasmProfileCommand(args: Args): number {
  const wasmPath = flagValue(args, "wasm");
  if (wasmPath === null || wasmPath === "") {
    return usageError("profile --wasm needs a .wasm file path");
  }
  const exportName = flagValue(args, "invoke");
  const sourcePath = flagValue(args, "source");
  const stdinPath = flagValue(args, "stdin");
  const stdinHex = flagValue(args, "stdin-hex");
  if (stdinPath !== null && stdinHex !== null) {
    return usageError("profile: pass either --stdin or --stdin-hex, not both");
  }

  let top = DEFAULT_WASM_PROFILE_TOP;
  const topText = flagValue(args, "top");
  if (topText !== null) {
    const parsed = /^[0-9]+$/.test(topText) ? Number(topText) : null;
    if (parsed === null || Number.isSafeInteger(parsed) === false || parsed < 1) {
      return usageError("invalid --top value: " + topText);
    }
    top = parsed;
  }

  let fuel = WASM_DEFAULT_LIMITS.fuel;
  const fuelText = flagValue(args, "fuel");
  if (fuelText !== null) {
    const parsed = offsetNumber(fuelText);
    if (parsed === null) return usageError("invalid --fuel value: " + fuelText);
    fuel = parsed;
  }

  let timeoutMs = WASM_DEFAULT_LIMITS.timeoutMs;
  const timeoutText = flagValue(args, "timeout-ms");
  if (timeoutText !== null) {
    const parsed = offsetNumber(timeoutText);
    if (parsed === null) return usageError("invalid --timeout-ms value: " + timeoutText);
    timeoutMs = parsed;
  }

  let maxMemoryBytes = WASM_DEFAULT_LIMITS.maxMemoryBytes;
  const memText = flagValue(args, "max-memory");
  if (memText !== null) {
    const parsed = offsetNumber(memText);
    if (parsed === null || parsed > WASM_HARD_MAX_MEMORY_BYTES) {
      return usageError(`invalid --max-memory value: ${memText} (must be <= ${String(WASM_HARD_MAX_MEMORY_BYTES)} bytes)`);
    }
    maxMemoryBytes = parsed;
  }

  let maxCallDepth = WASM_DEFAULT_LIMITS.maxCallDepth;
  const depthText = flagValue(args, "max-depth");
  if (depthText !== null) {
    const parsed = offsetNumber(depthText);
    if (parsed === null || parsed < 1) return usageError("invalid --max-depth value: " + depthText);
    maxCallDepth = parsed;
  }

  const argSpecs = flagValues(args, "arg");
  const argValues: WasmValue[] = [];
  for (let i = 0; i < argSpecs.length; i++) {
    const parsed = parseProfileTypedArg(argSpecs[i] as string);
    if (parsed === null) return usageError("invalid --arg value: " + (argSpecs[i] as string));
    argValues.push(parsed);
  }

  const argvValues = flagValues(args, "argv");
  const fixtureDir = flagValue(args, "fixture-dir");
  let wasiTestSeed: number | null = null;
  const seedText = flagValue(args, "wasi-test-seed");
  if (seedText !== null) {
    const parsed = offsetNumber(seedText);
    if (parsed === null) return usageError("invalid --wasi-test-seed value: " + seedText);
    wasiTestSeed = parsed;
  }
  let stdoutCap: number | undefined;
  const stdoutCapText = flagValue(args, "stdout-cap");
  if (stdoutCapText !== null) {
    const parsed = offsetNumber(stdoutCapText);
    if (parsed === null || parsed > 65536) return usageError("invalid --stdout-cap value (must be 0..65536): " + stdoutCapText);
    stdoutCap = parsed;
  }
  let stderrCap: number | undefined;
  const stderrCapText = flagValue(args, "stderr-cap");
  if (stderrCapText !== null) {
    const parsed = offsetNumber(stderrCapText);
    if (parsed === null || parsed > 65536) return usageError("invalid --stderr-cap value (must be 0..65536): " + stderrCapText);
    stderrCap = parsed;
  }

  const read = readWasmFileBounded(wasmPath, MAX_DECODE_MODULE_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      emit(JSON.stringify({ ok: false, code: "decode-error", detail: "module exceeds decode byte limit" }, null, 2));
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }

  let stdinBytes: number[] | null = null;
  if (stdinPath !== null) {
    const inRead = readWasmFileBounded(stdinPath, MAX_DECODE_MODULE_BYTES);
    if (inRead.ok === false) {
      return usageError(inRead.kind === "too-large" ? stdinPath + " exceeds input cap" : inRead.detail);
    }
    stdinBytes = [];
    for (let i = 0; i < inRead.bytes.length; i++) stdinBytes.push(inRead.bytes[i] as number);
  } else if (stdinHex !== null) {
    const parsed = parseWasmHexCompact(stdinHex);
    if (parsed === null) return usageError("invalid --stdin-hex bytes");
    stdinBytes = parsed;
  }

  let sourceMap: ByteSourceMap | null = null;
  if (sourcePath !== null) {
    const srcRead = readWasmTextFileBounded(sourcePath, MAX_WASM_SOURCE_BYTES);
    if (srcRead.ok === false) {
      if (srcRead.kind === "too-large") {
        return usageError(
          sourcePath + " is " + String(srcRead.size) + " bytes, past the " + String(MAX_WASM_SOURCE_BYTES) + "-byte source limit",
        );
      }
      return usageError(srcRead.detail);
    }
    const framed = parseHexWithMap(srcRead.text, sourcePath);
    if (framed.ok === false) {
      emit(JSON.stringify({ ok: false, code: framed.error.code, message: framed.error.message, line: framed.error.line }, null, 2));
      return EXIT_REJECTED;
    }
    sourceMap = framed.map;
  }

  const parsedWasmFeatures = parseWasmFeaturesFromArgs(args);
  if (parsedWasmFeatures.ok === false) {
    return usageError("profile --wasm: " + parsedWasmFeatures.message);
  }

  const report = profileWasmModule(read.bytes, wasmPath, {
    exportName,
    args: argValues,
    stdinBytes,
    sourceMap,
    top,
    fuel,
    timeoutMs,
    maxMemoryBytes,
    maxCallDepth,
    features: parsedWasmFeatures.features,
    argv: argvValues,
    fixtureDir,
    wasiTestSeed,
    stdoutCap,
    stderrCap,
  });
  emit(JSON.stringify(report, null, 2));
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function layoutCheckProfileCommand(args: Args): number {
  let thresholdPct = DEFAULT_THRESHOLD_PCT;
  const thresholdRaw = flagValue(args, "threshold-pct");
  if (thresholdRaw !== null) {
    if (!/^[0-9]+(?:\.[0-9]+)?$/.test(thresholdRaw)) {
      return usageError("invalid --threshold-pct value: " + thresholdRaw);
    }
    const parsed = Number(thresholdRaw);
    if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 1000) {
      return usageError("invalid --threshold-pct value: " + thresholdRaw);
    }
    thresholdPct = parsed;
  }

  const layoutInput = flagValue(args, "layout-input");
  if (layoutInput !== null) {
    const readRes = readHexFileBounded(layoutInput, MAX_LAYOUT_FILE_BYTES);
    if (readRes.ok === false) {
      return usageError("cannot read " + layoutInput + ": " + readRes.message);
    }
    const parsed = parseLayoutSamplesJson(readRes.text);
    if (parsed.ok === false) {
      emit(JSON.stringify({ ok: false, code: parsed.code, message: parsed.message }, null, 2));
      return EXIT_REJECTED;
    }
    const report = analyzeLayoutSamples(parsed.groups, { mode: "samples", thresholdPct });
    emit(JSON.stringify(report, null, 2));
    return EXIT_OK;
  }

  const file = flagValue(args, "file");
  if (file === null || file.length === 0) {
    return usageError("profile --layout-check needs --layout-input <samples.json> or --file <leaf.hex>");
  }

  let offsets: readonly number[] = DEFAULT_LAYOUT_OFFSETS;
  const offsetsRaw = flagValue(args, "layout-offsets");
  if (offsetsRaw !== null) {
    const parsedOffsets = parseLayoutOffsets(offsetsRaw);
    if (parsedOffsets.ok === false) {
      return usageError("invalid --layout-offsets: " + parsedOffsets.message);
    }
    offsets = parsedOffsets.offsets;
  }

  let repeats = DEFAULT_LAYOUT_REPEATS;
  const repeatsRaw = flagValue(args, "repeats");
  if (repeatsRaw !== null) {
    const parsedRepeats = /^[0-9]{1,4}$/.test(repeatsRaw) ? Number(repeatsRaw) : null;
    if (parsedRepeats === null || !Number.isSafeInteger(parsedRepeats) || parsedRepeats < 1 || parsedRepeats > MAX_LAYOUT_REPEATS) {
      return usageError(`invalid --repeats value: ${repeatsRaw} (must be 1..${String(MAX_LAYOUT_REPEATS)})`);
    }
    repeats = parsedRepeats;
  }

  const readHex = readHexFileBounded(file, MAX_LAYOUT_FILE_BYTES);
  if (readHex.ok === false) {
    return usageError("cannot read " + file + ": " + readHex.message);
  }
  const framed = parseHexWithMap(readHex.text, file);
  if (framed.ok === false) {
    emit(JSON.stringify({
      ok: false,
      code: framed.error.code,
      message: framed.error.message,
      line: framed.error.line,
    }, null, 2));
    return EXIT_REJECTED;
  }

  let stdinBytes = new Uint8Array(0);
  const stdinHex = flagValue(args, "stdin-hex");
  const stdinText = flagValue(args, "stdin");
  if (stdinHex !== null) {
    const hexParsed = parseWasmHexCompact(stdinHex);
    if (hexParsed === null) {
      return usageError("invalid --stdin-hex bytes");
    }
    stdinBytes = new Uint8Array(hexParsed);
  } else if (stdinText !== null) {
    stdinBytes = new TextEncoder().encode(stdinText);
  }

  const codeBytes = new Uint8Array(framed.map.bytes);
  const targetArch = flagValue(args, "target") ?? undefined;
  const requireNamespaces = !hasFlag(args, "no-namespaces");
  const sweep = runLeafLayoutSweep(codeBytes, stdinBytes, {
    offsets,
    repeats,
    thresholdPct,
    targetArch,
    requireNamespaces,
  });
  emit(JSON.stringify(sweep, null, 2));
  return sweep.ok ? EXIT_OK : EXIT_REJECTED;
}

function schedProfileCommand(args: Args): number {
  const schedPath = flagValue(args, "sched-input");
  if (schedPath === null || schedPath.length === 0) {
    return usageError("profile --sched-input needs a trace file path");
  }
  const workerFilter = flagValue(args, "worker-filter");
  let stallThresholdUs = DEFAULT_STALL_THRESHOLD_US;
  const stallRaw = flagValue(args, "stall-threshold-us");
  if (stallRaw !== null) {
    const parsed = /^[0-9]{1,9}$/.test(stallRaw) ? Number(stallRaw) : null;
    if (parsed === null || !Number.isSafeInteger(parsed) || parsed < 1) {
      return usageError("invalid --stall-threshold-us value: " + stallRaw);
    }
    stallThresholdUs = parsed;
  }
  const readRes = readHexFileBounded(schedPath, MAX_SCHED_FILE_BYTES);
  if (readRes.ok === false) {
    return usageError("cannot read " + schedPath + ": " + readRes.message);
  }
  const parsed = parseSchedTrace(readRes.text);
  if (parsed.ok === false) {
    emit(JSON.stringify({
      ok: false,
      code: parsed.code,
      message: parsed.message,
      line: parsed.line ?? null,
    }, null, 2));
    return EXIT_REJECTED;
  }
  const report = analyzeSchedEvents(parsed.events, parsed.format, {
    workerFilter,
    stallThresholdUs,
  });
  emit(JSON.stringify(report, null, 2));
  return EXIT_OK;
}

function traceElfCommand(args: Args): number {
  const elfPath = flagValue(args, "elf");
  if (elfPath === null || elfPath.length === 0) {
    return usageError("trace-elf needs --elf <path>");
  }
  const targetRaw = flagValue(args, "target");
  let targetArch: "linux-x86_64" | "linux-aarch64" | null = null;
  if (targetRaw !== null) {
    if (targetRaw === "linux-x86_64" || targetRaw === "linux-aarch64") {
      targetArch = targetRaw;
    } else {
      return usageError("trace-elf supports --target linux-x86_64 or linux-aarch64");
    }
  }
  let maxSteps: number | undefined = undefined;
  const msText = flagValue(args, "max-steps");
  if (msText !== null) {
    const n = /^[0-9]+$/.test(msText) ? Number(msText) : NaN;
    if (!Number.isSafeInteger(n) || n < 0) return usageError("invalid --max-steps value: " + msText);
    maxSteps = n;
  }
  let stackWords: number | undefined = undefined;
  const swText = flagValue(args, "stack-words");
  if (swText !== null) {
    const n = /^[0-9]+$/.test(swText) ? Number(swText) : NaN;
    if (!Number.isSafeInteger(n) || n < 0) return usageError("invalid --stack-words value: " + swText);
    stackWords = n;
  }
  let timeoutMs: number | undefined = undefined;
  const toText = flagValue(args, "timeout-ms");
  if (toText !== null) {
    const n = /^[0-9]+$/.test(toText) ? Number(toText) : NaN;
    if (!Number.isSafeInteger(n) || n < 1) return usageError("invalid --timeout-ms value: " + toText);
    timeoutMs = n;
  }
  let rssBytes: number | undefined = undefined;
  const rssText = flagValue(args, "rss-bytes");
  if (rssText !== null) {
    const n = /^[0-9]+$/.test(rssText) ? Number(rssText) : NaN;
    if (!Number.isSafeInteger(n) || n < 1) return usageError("invalid --rss-bytes value: " + rssText);
    rssBytes = n;
  }
  let cpuMs: number | undefined = undefined;
  const cpuText = flagValue(args, "cpu-ms");
  if (cpuText !== null) {
    const n = /^[0-9]+$/.test(cpuText) ? Number(cpuText) : NaN;
    if (!Number.isSafeInteger(n) || n < 1) return usageError("invalid --cpu-ms value: " + cpuText);
    cpuMs = n;
  }
  let stdinBytes: Uint8Array | undefined = undefined;
  const stdinFile = flagValue(args, "stdin");
  const stdinHex = flagValue(args, "stdin-hex");
  if (stdinFile !== null && stdinHex !== null) {
    return usageError("pass at most one of --stdin and --stdin-hex");
  }
  if (stdinFile !== null) {
    try {
      stdinBytes = readFileSync(stdinFile);
    } catch (error) {
      return usageError("cannot read --stdin " + stdinFile + ": " + (error as Error).message);
    }
  } else if (stdinHex !== null) {
    const cleaned = stdinHex.replace(/\s+/g, "").toLowerCase();
    if (!/^[0-9a-f]*$/.test(cleaned) || (cleaned.length & 1) !== 0) {
      return usageError("invalid --stdin-hex value");
    }
    const buf = new Uint8Array(cleaned.length / 2);
    for (let i = 0; i < buf.length; i++) {
      buf[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
    }
    stdinBytes = buf;
  }

  const stackBytesRaw = flagValue(args, "stack-bytes");
  let stackBytes: number | undefined = undefined;
  if (stackBytesRaw !== null) {
    if (!/^[0-9]+$/.test(stackBytesRaw)) {
      return usageError("trace-elf --stack-bytes must be an integer between 16384 and 67108864");
    }
    const parsed = Number(stackBytesRaw);
    if (!Number.isSafeInteger(parsed) || parsed < 16384 || parsed > 67108864) {
      return usageError("trace-elf --stack-bytes must be an integer between 16384 and 67108864");
    }
    stackBytes = parsed;
  }

  const elfModeRaw = flagValue(args, "elf-mode");
  let elfMode: "strict" | "static-pie" | "dynamic-pie" | undefined = undefined;
  if (elfModeRaw !== null) {
    if (elfModeRaw === "strict" || elfModeRaw === "static-pie" || elfModeRaw === "dynamic-pie") {
      elfMode = elfModeRaw;
    } else {
      return usageError("trace-elf --elf-mode must be strict, static-pie, or dynamic-pie");
    }
  }
  const guardHeap = hasFlag(args, "guard-heap");
  if (guardHeap && elfMode !== "dynamic-pie") {
    return usageError("trace-elf --guard-heap requires --elf-mode dynamic-pie");
  }
  const report = runTraceElf({
    elfPath,
    elfMode,
    guardHeap,
    projectDir: flagValue(args, "project"),
    unverified: hasFlag(args, "unverified"),
    targetArch,
    allowSyscalls: flagValue(args, "allow-syscalls"),
    allowNoNamespaces: hasFlag(args, "allow-no-namespaces"),
    argv: flagValues(args, "arg"),
    stdin: stdinBytes,
    breaks: flagValues(args, "break"),
    watches: flagValues(args, "watch"),
    breakSyscalls: flagValues(args, "break-syscall"),
    stepFrom: flagValue(args, "step-from"),
    maxSteps,
    peeks: flagValues(args, "peek"),
    stackWords,
    stackBytes,
    timeoutMs,
    cpuMs,
    rssBytes,
    fullSteps: hasFlag(args, "full-steps"),
    predictions: flagValues(args, "predict"),
  });

  emit(JSON.stringify(report, null, 2));
  if (report.ok === false) {
    return report.usage === true ? EXIT_USAGE : EXIT_REJECTED;
  }
  return report.predictionsPassed ? EXIT_OK : EXIT_REJECTED;
}

function elfProfileCommand(args: Args): number {
  const elfPath = flagValue(args, "elf");
  if (elfPath === null || elfPath.length === 0) {
    return usageError("profile --elf needs a path to an ELF64 executable");
  }
  let elfBytes: Uint8Array;
  try {
    elfBytes = readFileSync(elfPath);
  } catch (error) {
    return usageError("cannot read " + elfPath + ": " + (error as Error).message);
  }
  const targetRaw = flagValue(args, "target");
  let targetArch: "linux-x86_64" | "linux-aarch64" = DEFAULT_ARCH.id as "linux-x86_64" | "linux-aarch64";
  if (targetRaw !== null) {
    if (targetRaw === "linux-x86_64" || targetRaw === "linux-aarch64") {
      targetArch = targetRaw;
    } else {
      return usageError("profile --elf supports --target linux-x86_64 or linux-aarch64");
    }
  } else if (elfBytes.length >= 20) {
    const machine = (elfBytes[18]! | (elfBytes[19]! << 8)) >>> 0;
    if (machine === 183) targetArch = "linux-aarch64";
    else if (machine === 62) targetArch = "linux-x86_64";
  }

  let sampleHz = 1000;
  const hzText = flagValue(args, "sample-hz");
  if (hzText !== null) {
    const n = /^[0-9]+$/.test(hzText) ? Number(hzText) : NaN;
    if (!Number.isSafeInteger(n)) return usageError("invalid --sample-hz value: " + hzText);
    sampleHz = n;
  }
  let sampleEvery = 16;
  const everyText = flagValue(args, "sample-every");
  if (everyText !== null) {
    const n = /^[0-9]+$/.test(everyText) ? Number(everyText) : NaN;
    if (!Number.isSafeInteger(n)) return usageError("invalid --sample-every value: " + everyText);
    sampleEvery = n;
  }
  let maxSamples = 16384;
  const maxSText = flagValue(args, "max-samples");
  if (maxSText !== null) {
    const n = /^[0-9]+$/.test(maxSText) ? Number(maxSText) : NaN;
    if (!Number.isSafeInteger(n)) return usageError("invalid --max-samples value: " + maxSText);
    maxSamples = n;
  }
  let top = PROFILE_TOP;
  const topText = flagValue(args, "top");
  if (topText !== null) {
    const n = /^[0-9]+$/.test(topText) ? Number(topText) : NaN;
    if (!Number.isSafeInteger(n) || n < 1) return usageError("invalid --top value: " + topText);
    top = n;
  }
  let timeoutMs = 5000;
  const toText = flagValue(args, "timeout-ms");
  if (toText !== null) {
    const n = /^[0-9]+$/.test(toText) ? Number(toText) : NaN;
    if (!Number.isSafeInteger(n) || n < 1) return usageError("invalid --timeout-ms value: " + toText);
    timeoutMs = n;
  }

  let stdinBytes: Uint8Array | undefined = undefined;
  const stdinFile = flagValue(args, "stdin");
  const stdinHex = flagValue(args, "stdin-hex");
  if (stdinFile !== null && stdinHex !== null) {
    return usageError("pass at most one of --stdin and --stdin-hex");
  }
  if (stdinFile !== null) {
    try {
      stdinBytes = readFileSync(stdinFile);
    } catch (error) {
      return usageError("cannot read --stdin " + stdinFile + ": " + (error as Error).message);
    }
  } else if (stdinHex !== null) {
    const cleaned = stdinHex.replace(/\s+/g, "").toLowerCase();
    if (!/^[0-9a-f]*$/.test(cleaned) || (cleaned.length & 1) !== 0) {
      return usageError("invalid --stdin-hex value");
    }
    const buf = new Uint8Array(cleaned.length / 2);
    for (let i = 0; i < buf.length; i++) {
      buf[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
    }
    stdinBytes = buf;
  }

  const allowSyscalls = flagValue(args, "allow-syscalls") ?? "elf-static";
  const argvVals = flagValues(args, "arg");
  const res = runGuestProf({
    elf: elfBytes,
    argv: argvVals,
    stdin: stdinBytes,
    targetArch,
    allowSyscalls,
    limits: { timeoutMs },
    sampleHz,
    sampleEvery,
    maxSamples,
  });

  if (res.error.length > 0) {
    emit(JSON.stringify({ ok: false, code: res.error, message: res.detail, backend: res.backend }, null, 2));
    return res.error === "usage" ? EXIT_USAGE : EXIT_REJECTED;
  }

  const hexFile = flagValue(args, "file");
  let mapped: ReturnType<typeof profileWithMap> | null = null;
  if (hexFile !== null) {
    let hexText: string;
    try {
      hexText = readFileSync(hexFile, "utf8");
    } catch (error) {
      return usageError("cannot read " + hexFile + ": " + (error as Error).message);
    }
    const framed = parseHexWithMap(hexText, hexFile);
    if (framed.ok === false) {
      emit(JSON.stringify({
        ok: false,
        code: framed.error.code,
        message: framed.error.message,
        line: framed.error.line,
      }, null, 2));
      return EXIT_REJECTED;
    }
    let loadVa = 0;
    const loadVaText = flagValue(args, "load-va");
    if (loadVaText !== null) {
      const parsedVa = parseHexValue(loadVaText);
      if (parsedVa === null) return usageError("invalid --load-va value: " + loadVaText);
      loadVa = parsedVa;
    } else {
      const parsedEntry = parseHexValue(res.entry);
      if (parsedEntry !== null) loadVa = parsedEntry;
    }
    mapped = profileWithMap(framed.map, res.samples, loadVa, top);
  }

  emit(JSON.stringify({
    ok: res.ok,
    code: res.ok ? "elf-profiled" : "elf-profile-failed",
    elf: elfPath,
    arch: res.arch,
    backend: res.backend,
    pmuMode: res.pmuMode,
    outcome: res.outcome,
    exitCode: res.exitCode,
    signal: res.signal,
    seccompSyscall: res.seccompSyscall,
    seccompSyscallName: res.seccompSyscallName,
    elapsedNs: res.elapsedNs,
    counters: res.counters,
    loadBias: res.loadBias,
    entry: res.entry,
    sampleCount: res.samples.length,
    hotIps: aggregateHotIps(res.samples, top),
    ...(mapped !== null ? { mapped } : {}),
  }, null, 2));
  return res.ok ? EXIT_OK : EXIT_REJECTED;
}

function profileCommand(args: Args): number {
  if (hasFlag(args, "layout-check")) {
    return layoutCheckProfileCommand(args);
  }
  if (flagValue(args, "sched-input") !== null) {
    return schedProfileCommand(args);
  }
  if (flagValue(args, "wasm") !== null) {
    return wasmProfileCommand(args);
  }
  if (flagValue(args, "elf") !== null) {
    return elfProfileCommand(args);
  }
  const file = flagValue(args, "file");
  const perfPath = flagValue(args, "perf-input");
  if (file === null || perfPath === null) {
    return usageError("profile needs --file <hex> and --perf-input <perf-script-output>");
  }

  let loadVa = 0;
  const loadVaText = flagValue(args, "load-va");
  if (loadVaText !== null) {
    const parsed = parseHexValue(loadVaText);
    if (parsed === null) {
      return usageError("invalid --load-va value: " + loadVaText);
    }
    loadVa = parsed;
  }

  let top = PROFILE_TOP;
  const topText = flagValue(args, "top");
  if (topText !== null) {
    const parsed = /^[0-9]+$/.test(topText) ? Number(topText) : null;
    if (parsed === null || Number.isSafeInteger(parsed) === false || parsed < 1) {
      return usageError("invalid --top value: " + topText);
    }
    top = parsed;
  }

  let hexText: string;
  try {
    hexText = readFileSync(file, "utf8");
  } catch (error) {
    return usageError("cannot read " + file + ": " + (error as Error).message);
  }
  const framed = parseHexWithMap(hexText, file);
  if (framed.ok === false) {
    emit(JSON.stringify({
      ok: false,
      code: framed.error.code,
      message: framed.error.message,
      line: framed.error.line,
    }, null, 2));
    return EXIT_REJECTED;
  }
  const map: ByteSourceMap = framed.map;

  let perfText: string;
  try {
    perfText = readFileSync(perfPath, "utf8");
  } catch (error) {
    return usageError("cannot read " + perfPath + ": " + (error as Error).message);
  }
  const recording = parsePerfScript(perfText);
  if (recording.ok === false) {
    const code = recording.line === 0 ? PERF_EMPTY : PERF_BAD_IP;
    const message = recording.line === 0
      ? "no samples in the perf recording"
      : "line " + String(recording.line) + ": " + recording.text + " is not a sample address";
    emit(JSON.stringify({ ok: false, code, message, line: recording.line, text: recording.text }, null, 2));
    return EXIT_REJECTED;
  }

  emit(JSON.stringify(profileWithMap(map, recording.samples, loadVa, top), null, 2));
  return EXIT_OK;
}

const PACK_FILE_MAX_BYTES = 16 * 1024 * 1024;
const PACK_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;
const PACK_WRITE_BASE_FLAGS: number = constants.O_WRONLY | constants.O_CREAT | O_NONBLOCK_FLAG;
const PACK_WRITE_FLAGS: number = PACK_WRITE_BASE_FLAGS | O_NOFOLLOW_FLAG;

type PackFileRead =
  | { ok: true; text: string }
  | { ok: false; kind: "unreadable"; detail: string }
  | { ok: false; kind: "too-large"; size: number };

/**
 * Opens a `.hex` input non-blocking, refuses non-regular files, checks `fstat` size before
 * allocating, and reads at most `PACK_FILE_MAX_BYTES` bytes.
 */
function readPackFile(path: string): PackFileRead {
  let fd = -1;
  try {
    fd = openSync(path, PACK_READ_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable", detail: "cannot read " + path };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: "cannot read " + path + ": not a regular file" };
    }
    if (stat.size > PACK_FILE_MAX_BYTES) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    const limit = PACK_FILE_MAX_BYTES + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < 65536 ? remaining : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > PACK_FILE_MAX_BYTES) {
      return { ok: false, kind: "too-large", size: total };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return { ok: false, kind: "unreadable", detail: "cannot read " + path };
  } finally {
    closeSync(fd);
  }
}

export type PackFileWrite =
  | { ok: true }
  | { ok: false; code: "symlink-refused" | "write-failed"; message: string };

/**
 * Opens the output path with `O_NOFOLLOW`, verifies the descriptor is a regular file before
 * truncating, writes all bytes through the open descriptor, and sets mode `0755` via `fchmod`
 * when `executable` is requested so the symlink check, write, and chmod cannot race.
 */
export function writePackFile(
  outPath: string,
  buffer: Buffer,
  executable: boolean,
  noFollowFlag: number = O_NOFOLLOW_FLAG,
): PackFileWrite {
  if (noFollowFlag === 0) {
    let isSym = false;
    try {
      isSym = lstatSync(outPath).isSymbolicLink();
    } catch {
      isSym = false;
    }
    if (isSym) {
      return {
        ok: false,
        code: "symlink-refused",
        message: outPath + " is a symbolic link; refusing to overwrite",
      };
    }
  }
  const writeFlags: number =
    noFollowFlag === O_NOFOLLOW_FLAG ? PACK_WRITE_FLAGS : PACK_WRITE_BASE_FLAGS | noFollowFlag;
  let fd = -1;
  try {
    fd = openSync(outPath, writeFlags, executable ? 0o755 : 0o644);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    let isSym = detail.indexOf("ELOOP") >= 0 || detail.toLowerCase().indexOf("symbolic link") >= 0;
    if (isSym === false) {
      try {
        isSym = lstatSync(outPath).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    if (isSym) {
      return {
        ok: false,
        code: "symlink-refused",
        message: outPath + " is a symbolic link; refusing to overwrite",
      };
    }
    return { ok: false, code: "write-failed", message: "cannot write " + outPath + ": " + detail };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, code: "write-failed", message: "cannot write " + outPath + ": not a regular file" };
    }
    ftruncateSync(fd, 0);
    let offset = 0;
    while (offset < buffer.length) {
      const n = writeSync(fd, buffer, offset, buffer.length - offset);
      if (n <= 0) {
        return { ok: false, code: "write-failed", message: "short write to " + outPath };
      }
      offset += n;
    }
    if (executable) {
      fchmodSync(fd, 0o755);
    }
    return { ok: true };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { ok: false, code: "write-failed", message: "cannot write " + outPath + ": " + detail };
  } finally {
    closeSync(fd);
  }
}

/**
 * `zero pack`: writes exact raw bytes from an authored `.hex` file to `--out`.
 *
 * Strips comments and fills skipped ruler offsets with `0x00` bytes via `packHexWithGaps`.
 * Never assembles, relocates, or synthesizes any instruction byte.
 */
function packCommand(args: Args): number {
  const packMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (packMode.ok === false) {
    return usageError(packMode.detail);
  }
  const file = flagValue(args, "file");
  const outPath = flagValue(args, "out");
  if (file === null || outPath === null) {
    return usageError("pack needs --file <path> and --out <path>");
  }
  const executable = hasFlag(args, "executable");
  const input = readPackFile(file);
  if (input.ok === false) {
    if (input.kind === "unreadable") {
      return usageError(input.detail);
    }
    return refuse(
      "file-too-large",
      file + " is " + String(input.size) + " bytes, past the " + String(PACK_FILE_MAX_BYTES) + "-byte pack input bound",
    );
  }
  const packed = packHexWithGaps(input.text);
  if (packed.ok === false) {
    const errObj = {
      ok: false,
      code: packed.error.code,
      message: packed.error.message,
      line: packed.error.line,
      file,
    };
    emit(packMode.compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REJECTED;
  }
  const written = writePackFile(outPath, packed.buffer, executable);
  if (written.ok === false) {
    return refuse(written.code, written.message);
  }
  if (packMode.compact) {
    emit(JSON.stringify({
      ok: true,
      code: "packed",
      file,
      out: outPath,
      bytes: packed.buffer.length,
      executable,
    }));
    return EXIT_OK;
  }
  emit(JSON.stringify({
    ok: true,
    code: "packed",
    file,
    out: outPath,
    bytes: packed.buffer.length,
    gaps: packed.gaps,
    sha256: digestBuffer(packed.buffer),
    executable,
  }, null, 2));
  return EXIT_OK;
}

function hostFeaturesCommand(wantsJson: boolean): number {
  const report = collectHostFeatures();
  if (wantsJson) {
    emit(JSON.stringify(report, null, 2));
    return EXIT_OK;
  }
  const lines: string[] = [
    `host: ${report.platform}/${report.arch} (probe: ${report.probe_source}, levels: ${report.supported_isa_levels.join(", ") || "none"})`,
  ];
  for (let i = 0; i < report.profiles.length; i++) {
    const p = report.profiles[i]!;
    const missing = p.missing_features.length > 0 ? " missing=" + p.missing_features.join(",") : "";
    lines.push(`  ${p.profile} (${p.target}, ${p.scope}): verify=${String(p.can_verify)} run=${String(p.can_run)} runtime=${p.runtime}${missing}`);
  }
  emit(lines.join("\n"));
  return EXIT_OK;
}

function projectAbiCommand(parsed: Args): number {
  const abiMode = resolveOutputModeFromFlags(hasFlag(parsed, "compact"), hasFlag(parsed, "no-compact"));
  if (abiMode.ok === false) {
    return usageError(abiMode.detail);
  }
  const dir = flagValue(parsed, "project") ?? (parsed.positionals.length > 0 ? (parsed.positionals[0] as string) : null);
  const nextAbi = flagValue(parsed, "abi");
  if (dir === null || nextAbi === null) {
    return usageError("project-abi requires --project <dir> and --abi <profile>");
  }
  const loaded = loadProject(dir);
  if (loaded.ok === false) {
    return refuse(loaded.code, loaded.message);
  }
  const project = loaded.project;
  const isElf =
    project.app.length >= 4 &&
    project.app[0] === 0x7f &&
    project.app[1] === 0x45 &&
    project.app[2] === 0x4c &&
    project.app[3] === 0x46;
  if (isElf) {
    return refuse(
      "project-abi-elf-unsupported",
      "project-abi applies only to raw-range projects; use zero new --template <name> to create a templated ELF project under another ISA profile",
    );
  }
  const bounds = rangeBoundsFor(project.file.target, nextAbi);
  if (bounds.ok === false) {
    if (bounds.code === "profile-verify-only") {
      return refuse(bounds.code, bounds.message);
    }
    return refuse("usage", bounds.message);
  }
  for (let i = 0; i < project.file.ranges.length; i++) {
    const r = project.file.ranges[i]!;
    if (r.kind === "data") continue;
    if (r.capacity > bounds.maxBytes) {
      return refuse(
        "capacity-overflow",
        `range ${r.range_id} has capacity ${String(r.capacity)}, which exceeds ${bounds.profileId}'s ${String(bounds.maxBytes)}-byte limit`,
      );
    }
  }
  const previousAbi = project.file.abi;
  const updated: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: nextAbi,
    ranges: project.file.ranges,
  };
  if (project.file.catalog_ranges !== undefined) {
    updated.catalog_ranges = project.file.catalog_ranges;
  }
  if (project.file.memory_subregions !== undefined) {
    updated.memory_subregions = project.file.memory_subregions;
  }
  if (project.file.allowed_syscalls !== undefined) {
    updated.allowed_syscalls = project.file.allowed_syscalls;
  }
  writeFileSync(projectPath(dir), JSON.stringify(updated, null, 2) + "\n", "utf8");
  const abiPayload = {
    ok: true,
    code: "project-abi-updated",
    project: dir,
    target: project.file.target,
    previous_abi: previousAbi,
    abi: nextAbi,
  };
  emit(abiMode.compact ? JSON.stringify(abiPayload) : JSON.stringify(abiPayload, null, 2));
  return EXIT_OK;
}

function projectRangeCommand(parsed: Args): number {
  const mode = resolveOutputModeFromFlags(hasFlag(parsed, "compact"), hasFlag(parsed, "no-compact"));
  if (mode.ok === false) return usageError(mode.detail);
  const dir = flagValue(parsed, "project") ?? (parsed.positionals.length > 0 ? (parsed.positionals[0] as string) : null);
  const rangeId = flagValue(parsed, "add");
  const offsetRaw = flagValue(parsed, "offset");
  const capacityRaw = flagValue(parsed, "capacity");
  const kindRaw = flagValue(parsed, "kind") ?? "code";
  if (dir === null || rangeId === null || offsetRaw === null || capacityRaw === null) {
    return usageError("project-range requires --project <dir> --add <range_id> --offset <n> --capacity <n> [--kind code|data]");
  }
  if (!isSafeRangeId(rangeId)) {
    return usageError(`range id "${rangeId}" must start with an ASCII letter or digit and use only letters, digits, ., _, or -`);
  }
  if (kindRaw !== "code" && kindRaw !== "data") {
    return usageError(`unknown --kind "${kindRaw}"; expected "code" or "data"`);
  }
  const fileOffset = Number(offsetRaw);
  const capacity = Number(capacityRaw);
  if (!Number.isSafeInteger(fileOffset) || fileOffset < 0 || !Number.isSafeInteger(capacity) || capacity <= 0) {
    return usageError("--offset must be a non-negative integer and --capacity must be a positive integer");
  }
  let maxImageBytes: number = MAX_IMAGE_BYTES;
  if (hasFlag(parsed, "max-image-bytes")) {
    const rawMax = flagValue(parsed, "max-image-bytes");
    if (rawMax === null) return usageError("--max-image-bytes needs a value");
    const parsedMax = parseMaxImageBytes(rawMax);
    if (parsedMax === null) return usageError(MAX_IMAGE_BYTES_USAGE);
    maxImageBytes = parsedMax;
  }
  const loaded = loadProject(dir, { maxImageBytes });
  if (loaded.ok === false) return refuse(loaded.code, loaded.message);
  const project = loaded.project;
  if (authorReceiptPresent(dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; remove it and retry");
  }
  const bounds = rangeBoundsFor(project.file.target, project.file.abi);
  if (bounds.ok === false) return refuse(bounds.code, bounds.message);
  if (kindRaw === "code" && capacity > bounds.maxBytes) {
    const upgradeAbi = project.file.target === "linux-aarch64" ? "zerolang-module-arm64-v1" : "zerolang-module-v1";
    return refuse(
      "capacity-overflow",
      `range ${rangeId} capacity ${String(capacity)} exceeds ${bounds.profileId}'s ${String(bounds.maxBytes)}-byte limit (upgrade ABI with zero project-abi --abi ${upgradeAbi} for up to 65536 B)`,
    );
  }
  if (fileOffset + capacity > maxImageBytes) {
    return refuse("capacity-overflow", `range ${rangeId} ends at ${String(fileOffset + capacity)}, past the ${String(maxImageBytes)}-byte image bound`);
  }

  const nextRange: RangeSpec =
    kindRaw === "data"
      ? { range_id: rangeId, file_offset: fileOffset, capacity, used_length: capacity, allowed_edges: [], kind: "data" }
      : { range_id: rangeId, file_offset: fileOffset, capacity, used_length: 0, allowed_edges: [] };
  const nextRanges: RangeSpec[] = [];
  for (let i = 0; i < project.file.ranges.length; i++) {
    nextRanges.push(project.file.ranges[i]!);
  }
  nextRanges.push(nextRange);
  const overlap = rangeOverlap(nextRanges);
  if (overlap !== null) return refuse(overlap.code, overlap.message);

  const unsafeImg = workingImageProblem(dir);
  if (unsafeImg !== null) return refuse(unsafeImg.code, unsafeImg.message);

  // Build the updated app image: extend if needed, and zero-initialize new data ranges so
  // non-executable data slots never start with trap-instruction padding (`0xCC`). On an
  // existing ELF image, preserve existing bytes (e.g. ELF header / program headers / rodata)
  // so adding a data range never zeroes out the ELF header or bypasses `verifyElf`.
  const isElf = hasElfMagic(project.app);
  const needed = fileOffset + capacity;
  const nextApp: number[] = project.app.slice();
  if (needed > project.app.length) {
    const arch = archById(project.file.target);
    const trapByte = trapByteForTarget(project.file.target);
    for (let i = project.app.length; i < needed; i++) {
      const inData = kindRaw === "data" && i >= fileOffset;
      nextApp.push(inData ? 0 : arch !== null ? trapByteAt(arch, i) : trapByte);
    }
  }
  if (kindRaw === "data" && !isElf) {
    for (let i = fileOffset; i < needed; i++) {
      nextApp[i] = 0;
    }
  }

  const updated: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: project.file.abi,
    ranges: nextRanges,
  };
  if (project.file.catalog_ranges !== undefined) updated.catalog_ranges = project.file.catalog_ranges;
  if (project.file.memory_subregions !== undefined) updated.memory_subregions = project.file.memory_subregions;
  if (project.file.allowed_syscalls !== undefined) updated.allowed_syscalls = project.file.allowed_syscalls;

  // When the project has an authenticated revision store, authenticate the accepted base
  // revision (image bytes, receipt, target/abi, range table, and criteria) and statically
  // verify the updated image before publishing a new revision.
  const current = currentDigest(dir);
  let revisionDigest: string | null = null;
  if (current !== null) {
    const evaluatorKey = openEvaluatorKey();
    if (evaluatorKey.ok === false) return refuse(evaluatorKey.code, evaluatorKey.message);
    const accepted = loadRevision(dir, current);
    if (accepted.ok === false) return refuse(accepted.code, accepted.message);
    if (sameBytes(project.app, accepted.app) === false) {
      return refuse("stale-base", "the working image is not revision " + current);
    }
    const acceptedIntent = accepted.intent === null ? project.intent : accepted.intent;
    const acceptedTests = accepted.tests === null ? project.tests : accepted.tests;
    const exRes = projectExceptionsText(dir);
    if (exRes.ok === false) return refuse(exRes.code, exRes.message);
    const authenticated = checkReceipt(
      accepted.sealed,
      {
        app: accepted.app,
        intent: acceptedIntent,
        tests: acceptedTests,
        exceptions: exRes.text,
        maxImageBytes,
      },
      evaluatorKey.key,
    );
    if (authenticated.ok === false) {
      return refuse("receipt-untrusted", authenticated.message);
    }
    if (
      accepted.sealed.receipt.target !== project.file.target ||
      accepted.sealed.receipt.abi !== project.file.abi
    ) {
      return refuse(
        "receipt-untrusted",
        "project target/abi (" + project.file.target + "/" + project.file.abi +
          ") does not match accepted revision (" + accepted.sealed.receipt.target + "/" +
          accepted.sealed.receipt.abi + ")",
      );
    }
    const rangeDrift = rangesMismatch(project.file.ranges, accepted.sealed.receipt.ranges);
    if (rangeDrift !== null) {
      return refuse("receipt-untrusted", rangeDrift);
    }
    if (accepted.intent !== null && project.intent !== accepted.intent) {
      return refuse("receipt-untrusted", "intent.md is not the text the accepted revision recorded");
    }
    if (accepted.tests !== null && project.tests !== accepted.tests) {
      return refuse("receipt-untrusted", "tests/public.json is not the file the accepted revision recorded");
    }

    const firstCodeRangeId = caseRangeId(nextRanges);
    if (firstCodeRangeId === null) {
      return refuse("project-invalid", "project must declare at least one executable code range");
    }
    const updatedProject: Project = {
      dir,
      file: updated,
      intent: acceptedIntent,
      tests: acceptedTests,
      app: nextApp,
    };
    const verifyRefusal = verifyRanges(
      nextApp,
      nextRanges,
      true,
      projectProfile(updatedProject),
      updated.target,
      null,
      updated.allowed_syscalls,
    );
    if (verifyRefusal !== null) {
      emit(formatRangeRefusal(verifyRefusal));
      return EXIT_REJECTED;
    }
    const previousText = readProjectText(dir);
    const written = writeProjectFile(dir, updated);
    if (written !== null) return refuse(written.code, written.message);
    const published = publish(updatedProject, evaluatorKey.key, nextApp, firstCodeRangeId, current, maxImageBytes);
    if (published.ok === false) {
      restoreProjectText(dir, previousText);
      return refuse(published.code, published.message);
    }
    revisionDigest = published.digest;
  } else {
    const updatedProject: Project = {
      dir,
      file: updated,
      intent: project.intent,
      tests: project.tests,
      app: nextApp,
    };
    const verifyRefusal = verifyRanges(
      nextApp,
      nextRanges,
      false,
      projectProfile(updatedProject),
      updated.target,
      null,
      updated.allowed_syscalls,
    );
    if (verifyRefusal !== null) {
      emit(formatRangeRefusal(verifyRefusal));
      return EXIT_REJECTED;
    }
    if (needed > project.app.length || (kindRaw === "data" && !isElf)) {
      const appWritten = writeWorkingImage(dir, nextApp);
      if (appWritten !== null) return refuse(appWritten.code, appWritten.message);
    }
    const written = writeProjectFile(dir, updated);
    if (written !== null) return refuse(written.code, written.message);
  }

  const payload = {
    ok: true,
    code: "project-range-added",
    project: dir,
    range: nextRange,
    ranges: nextRanges.length,
    revision: revisionDigest,
  };
  emit(mode.compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2));
  return EXIT_OK;
}

function projectSyscallsCommand(parsed: Args): number {
  const mode = resolveOutputModeFromFlags(hasFlag(parsed, "compact"), hasFlag(parsed, "no-compact"));
  if (mode.ok === false) return usageError(mode.detail);
  const dir = flagValue(parsed, "project") ?? (parsed.positionals.length > 0 ? (parsed.positionals[0] as string) : null);
  const allowRaw = flagValue(parsed, "allow-syscalls");
  if (dir === null || allowRaw === null) {
    return usageError("project-syscalls requires --project <dir> --allow-syscalls <list|elf-static|none>");
  }
  const loaded = loadProject(dir);
  if (loaded.ok === false) return refuse(loaded.code, loaded.message);
  const project = loaded.project;
  const resolved = resolveProjectAllowedSyscallsArg(allowRaw, project.file.target);
  if (resolved.ok === false) return usageError(resolved.message);

  const updated: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: project.file.abi,
    ranges: project.file.ranges,
  };
  if (project.file.catalog_ranges !== undefined) updated.catalog_ranges = project.file.catalog_ranges;
  if (project.file.memory_subregions !== undefined) updated.memory_subregions = project.file.memory_subregions;
  if (resolved.syscalls !== null) {
    updated.allowed_syscalls = resolved.syscalls;
  }
  const written = writeProjectFile(dir, updated);
  if (written !== null) return refuse(written.code, written.message);

  const payload = {
    ok: true,
    code: "project-syscalls-updated",
    project: dir,
    target: project.file.target,
    allowed_syscalls: resolved.syscalls ?? [],
  };
  emit(mode.compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2));
  return EXIT_OK;
}

export function runCli(argv: readonly string[]): number {
  const args = argv.slice(2);
  const command = args.length > 0 ? (args[0] as string) : "";
  const wantsJson = args.indexOf("--json") >= 0;
  const parsed = parseArgs(args.slice(1));

  /* A consumer that closes the pipe early (`zero skills | head -1`) makes the next write fail
   * with EPIPE. That is the consumer's choice, not a failure of this command, so the error is
   * absorbed. The language server keeps the default: it writes its protocol to fd 1 with
   * writeSync and must see that descriptor's errors itself. */
  if (command !== "lsp") ignoreClosedPipe(process.stdout);

  if (command === "") {
    process.stderr.write(NAME + ": no command given\n\n" + USAGE + "\n");
    return EXIT_USAGE;
  }
  if (command === "--help" || command === "-h" || command === "help") {
    if (wantsJson) {
      process.stdout.write(JSON.stringify({ name: NAME, version: VERSION, commands: ALL_COMMANDS }) + "\n");
      return EXIT_OK;
    }
    process.stdout.write(USAGE + "\n");
    return EXIT_OK;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    if (wantsJson) {
      process.stdout.write(
        JSON.stringify({ name: NAME, version: VERSION, platform: PLATFORM, target: TARGET, leafAbi: LEAF_ABI, contract: "v1" }) + "\n",
      );
      return EXIT_OK;
    }
    process.stdout.write(NAME + " " + VERSION + " (" + PLATFORM + ")\n");
    return EXIT_OK;
  }

  const unknownFlag = unknownFlagMessage(command, args.slice(1));
  if (unknownFlag !== null) return usageError(unknownFlag);

  if (command === "create" || command === "init") return createCommand(parsed);
  // `new` is the starting command: it takes the first template unless one is named, so a
  // first project needs no flag beyond its directory.
  if (command === "new") {
    if (flagValue(parsed, "template") === null && flagValues(parsed, "range").length === 0) {
      const reqTarget = flagValue(parsed, "target");
      const reqArch = reqTarget !== null ? archById(reqTarget) : DEFAULT_ARCH;
      const pool = reqArch !== null ? templatesForArch(reqArch) : [];
      const first = pool[0];
      if (first === undefined) {
        return usageError(
          "this build ships no template for target " +
            String(reqTarget ?? TARGET) +
            "; use zero create --range and --leaf",
        );
      }
      parsed.flags.push({ name: "template", value: first.name });
    }
    return createCommand(parsed);
  }
  if (command === "observe" || command === "read") return observeCommand(parsed);
  if (command === "lint-offsets") return lintOffsetsCommand(parsed);
  if (command === "fmt") return runFmt(args.slice(1));
  if (command === "lint") {
    if (hasFlag(parsed, "elf") || hasFlag(parsed, "symbol") || hasFlag(parsed, "symbol-va")) {
      return lintElfSymbolCommand(parsed);
    }
    return runLint(args.slice(1));
  }
  if (command === "disassemble") return disassembleCommand(parsed);
  if (command === "lsp") return lspCommand(parsed);
  if (command === "edit") return editCommand(parsed);
  if (command === "write") return writeCommand(parsed);
  if (command === "test") return testCommand(parsed);
  if (command === "revisions") return revisionsCommand(parsed);
  if (command === "receipt") return receiptCommand(parsed);
  if (command === "rollback") return rollbackCommand(parsed);
  if (command === "profile") return profileCommand(parsed);
  if (command === "trace-elf") return traceElfCommand(parsed);
  if (command === "pack") return packCommand(parsed);
  if (command === "skills") {
    return skillsCommand({ positionals: parsed.positionals, flags: parsed.flags, json: wantsJson });
  }
  if (command === "host-features") {
    return hostFeaturesCommand(wantsJson);
  }
  if (command === "project-abi") {
    return projectAbiCommand(parsed);
  }
  if (command === "project-range") {
    return projectRangeCommand(parsed);
  }
  if (command === "project-syscalls") {
    return projectSyscallsCommand(parsed);
  }
  if (command === "offset") {
    return offsetCommand({
      sub: parsed.positionals[0] ?? null,
      flags: parsed.flags,
      json: wantsJson,
      commands: ALL_COMMANDS,
    });
  }
  if (command === "coverage") {
    return coverageCommand(args.slice(1));
  }

  process.stderr.write(JSON.stringify({ ok: false, error: "unknown-command", command }) + "\n");
  return EXIT_USAGE;
}

export { rangeBytes, digestText };
