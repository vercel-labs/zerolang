/**
 * The evaluator, verifier, and benchmark harness for zerolang artifacts.
 *
 * The same source runs under Node for development and is built with
 * `scriptc --strict` for the shipped binary. Both must agree exactly on every
 * argument, every byte of output, and every exit code.
 */
import { createHash, randomBytes } from "node:crypto";
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, openSync, readFileSync, readSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";

import { DEFAULT_ARCH, DEFAULT_ARCH_ID, SUPPORTED_ARCHS, archById } from "./arch/descriptor.ts";
import { defaultProfileForArch, profileByIdForArch } from "./arch/dispatch.ts";
import { MAX_JSON_CHARS, asBool } from "./catalog/json.ts";
import { auditProject } from "./audit/audit.ts";
import { asArr, asObj, asSafeInt, asString, canonicalJsonValue, objGet, parseJson, type JsonValue } from "./catalog/json.ts";
import { resolveV3BundleContext } from "./catalog/layout.ts";
import { resolveOutputMode } from "./cli/output-mode.ts";
import { parseJobsFlag } from "./verify/parallel-pool.ts";
import { verifyProject } from "./verify/project-verify.ts";
import { validateContract, type RoutineContract } from "./catalog/schema.ts";
import { searchCatalog, showCatalogRoutine } from "./catalog/search.ts";
import { validateBundleDir, validateContractFile } from "./catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "./catalog/verify.ts";
import { hostCommand } from "./host/cli.ts";
import { parseCallContext, type CallContext } from "./verify/calls.ts";
import { sourceForOffset } from "./host/source-json.ts";
import { packHexFast, parseHexInput, type HexLine, type WordOrder } from "./verify/parse-hex.ts";
import { parseHexWithMap } from "./verify/source-map.ts";
import { LEAF_PROFILE, profileById, verifyLeaf, type LeafProfile, type VerifyResult } from "./verify/index.ts";
import { runSpecSecondChecker, type SpecSecondCheckResult } from "./verify/spec-second-checker.ts";
import { inferContract, parseContractOverrides, type ContractOverrides } from "./verify/infer-contract.ts";
import type { JumpTableContext } from "./verify/jump-tables.ts";
import {
  ENVELOPE_BYTES,
  ENVELOPE_SHA256,
  ENVELOPE_VA,
  MAX_BSS_BYTES,
  MAX_HARDENING_IMAGE_BYTES,
  MAX_IMAGE_BYTES,
  MAX_IMAGE_BYTES_USAGE,
  parseMaxImageBytes,
  verifyElfHardening,
  type ElfCetPolicy,
  type ElfLayout,
  type ElfVerifyResult,
} from "./verify/elf.ts";
import {
  verifyElfAgainstProject,
  verifyStandaloneElf,
  type ElfProjectVerdict,
} from "./verify/elf-project.ts";
import { createVerifyCacheCapability } from "./verify/cache.ts";
import { catalogRootOutcome, createCatalogSnapshotRegistry } from "./catalog/place.ts";
import { defaultAbiForTarget, isKnownTarget, KNOWN_TARGETS, loadProject } from "./project/project.ts";
import { catalogDependentsCommand, catalogPlaceCommand } from "./cli/commands.ts";
import { readWasmFileBounded } from "./wasm/interp/io.ts";
import {
  decodeWasmModule as decodePrimaryWasmModule,
  MAX_DECODE_MODULE_BYTES as MAX_WASM_SYMBOLS_BYTES,
} from "./wasm/decode.ts";
import {
  DEFAULT_LIMITS as WASM_DEFAULT_LIMITS,
  MAX_DECODE_MODULE_BYTES,
  WASM_HARD_MAX_MEMORY_BYTES,
  type WasmValue,
  type WatchKind,
} from "./wasm/interp/index.ts";
import { unknownFlagMessage } from "./cli/command-flags.ts";
import { isWasmTarget, validateWasmTargetAndAbi, WASM32_LEAF_PROFILE, wasmProfileById } from "./wasm/targets.ts";
import {
  DEFAULT_TRACE_MAX_STEPS,
  DEFAULT_TRACE_STACK_TOP,
  MAX_TRACE_MAX_STEPS,
  parseThreadPlanJson,
  parseWasmTypedArg,
  traceWasmModule,
  traceWasmThreadsModule,
  type WasmTraceMemoryWrite,
  type WasmTracePcBreak,
  type WasmTraceWatchSpec,
} from "./wasm/trace.ts";
import { HARD_MAX_THREADS, type SchedulePolicy, type ThreadPlanEntry } from "./wasm/interp/index.ts";
import {
  WASM_HARD_MAX_MODULE_BYTES,
  WASM_HARD_MAX_SLOT_BYTES,
  WASM_MAX_MODULE_BYTES,
  parseWasmFeaturesFlags,
  parseWasmFeaturesFromArgv,
  type WasmFuncType,
  type WasmProfile,
  type WasmValType,
} from "./wasm/types.ts";
import {
  parseWasmOwnershipJson,
  type WasmOwnershipSpec,
} from "./wasm/ownership.ts";
import {
  MAX_WASM_STRUCT_BOUNDS_FILE_BYTES,
  MAX_WASM_SUB_REGIONS_FILE_BYTES,
  buildWasmModuleVerifyOptions,
  parseWasmMemorySubRegionsJson,
  parseWasmMemorySubRegionsSpec,
  parseWasmStructBoundsJson,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type WasmCallContext,
  type WasmCalleeSpec,
  type WasmMemorySubRegion,
  type WasmStructBoundsSpec,
} from "./wasm/verify-leaf.ts";
import {
  MAX_HOST_IMPORTS_FILE_BYTES,
  parseBrowserHostImportsJson,
  type BrowserHostImportSpec,
} from "./wasm/host-imports.ts";
import {
  WASM_COMPONENT_MAX_BYTES,
  validateWasmComponentBytes,
} from "./wasm/component.ts";
import { validateWasmModuleBytes } from "./wasm/validate.ts";
import { isWasiCapabilityGrant, parseWasiGrantFlags, type WasiCapabilityGrant } from "./wasm/wasi.ts";
import {
  MAX_WASM_FINGERPRINT_FILE_BYTES,
  MAX_WASM_REPLACEMENT_BODY_BYTES,
  checkWasmPatchFingerprint,
  parseWasmFingerprintJson,
} from "./wasm/fingerprint.ts";
import {
  MAX_FOREIGN_LEAF_BYTES,
  buildPinnedElfCallTable,
  type PinnedElfCallTarget,
} from "./foreign/call-table.ts";
import {
  MAX_FOREIGN_ELF_BYTES,
  buildSymbolSubjectAndProvenance,
  intervalUnionBytes,
  parseForeignElf,
  readForeignElfFileBounded,
  resolveElfSymbol,
  type ByteInterval,
  type ParsedForeignElf,
  type ResolvedElfSymbol,
} from "./foreign/elf-symbols.ts";
import { resolveForeignAbiContext } from "./foreign/abi.ts";
import {
  DEFAULT_INSPECT_MAX_LEAF_BYTES,
  DEFAULT_INSPECT_MAX_SYMBOLS,
  MAX_INSPECT_LEAF_BYTES,
  MAX_INSPECT_SYMBOLS,
  inspectForeignElf,
} from "./foreign/inspect-elf.ts";
import { buildForeignSyscallInventory } from "./foreign/syscall-inventory.ts";
import {
  MAX_WASM_INVENTORY_BYTES,
  buildForeignWasmComponentSyscallInventory,
  buildForeignWasmSyscallInventory,
} from "./foreign/wasm-syscall-inventory.ts";
import { checkNativePatch } from "./foreign/native-patch-check.ts";
import {
  applyNativePatch,
  revertNativePatch,
  writeBytesAtomic,
} from "./foreign/native-patch-apply.ts";
import {
  MAX_NATIVE_PATCH_MANIFEST_BYTES,
  MAX_NATIVE_PATCH_SPLICE_BYTES,
  parseNativePatchManifestJson,
  readManifestFileBounded,
  validateArgContract,
  type NativePatchArgContract,
  type NativePatchClobberAssumption,
  type NativePatchClobberBasis,
  type NativePatchStructBounds,
} from "./foreign/native-patch-manifest.ts";
import {
  MAX_EVIDENCE_JSON_BYTES,
  parseFuzzEvidenceJson,
  parseProofEvidenceJson,
  type NativePatchFuzzEvidence,
  type NativePatchProofEvidence,
} from "./foreign/native-patch-evidence.ts";
import { runNativePatchFuzz } from "./foreign/native-patch-fuzz.ts";
import {
  MAX_FOREIGN_PE_BYTES,
  checkAndApplyPeSymbolPatch,
  checkPeSymbolRelocationFree,
  parseForeignPe,
  readForeignPeFileBounded,
  resolvePeSymbol,
  type ParsedForeignPe,
  type ResolvedPeSymbol,
} from "./foreign/pe-symbols.ts";
import {
  buildForeignPeSyscallInventory,
  verifyForeignPeContainer,
} from "./foreign/pe-syscall-inventory.ts";
import {
  MAX_FOREIGN_FAT_MACHO_BYTES,
  checkAndApplyMachOSymbolPatch,
  checkMachOSymbolFixupFree,
  normalizeMachOArchSelector,
  parseForeignMachO,
  readForeignMachOFileBounded,
  resolveMachOSymbol,
  type ForeignMachOArchSelector,
  type ParsedForeignMachO,
  type ResolvedMachOSymbol,
} from "./foreign/macho-symbols.ts";
import {
  buildForeignMachOSyscallInventory,
  verifyForeignMachOContainer,
} from "./foreign/macho-syscall-inventory.ts";
import { parseStructBoundsJson } from "./foreign/patch-contract.ts";
import type { ForeignAbiVerifyContext } from "./verify/domain.ts";
import { arm64ProfileById } from "./verify/isa-arm64.ts";
import { sha256TextHex, type ForeignTargetId } from "./foreign/subject.ts";

const NAME: string = "zero";
const VERSION: string = "0.21.3";
const TARGET: string = DEFAULT_ARCH_ID;
const LEAF_ABI: string = "zerolang-leaf-v1";
const CONTRACT: string = "v1";

const EXIT_OK: number = 0;
const EXIT_REJECTED: number = 1;
const EXIT_USAGE: number = 2;

const USAGE: string = [
  `${NAME} ${VERSION}: build and change programs written as hex bytes`,
  "",
  "Usage:",
  `  ${NAME} --version [--json]                  evaluator version and target profile`,
  `  ${NAME} --help    [--json]                  this message, or the command list as JSON`,
  `  ${NAME} verify-leaf --hex "<hex>" [--target <id>] [--profile <id>] [--calls <json>] [--json]  verify one leaf from hex bytes`,
  `  ${NAME} verify-leaf --file <path>  [--target <id>] [--profile <id>] [--calls <json>] [--json]  verify one leaf from a hex file`,
  `  ${NAME} verify-wasm-leaf (--hex "<hex>" | --file <path> | --wasm <path>) [--target <id>] [--profile <id>] [--func <idx|name>] [--calls <json>] [--params <types>] [--results <types>] [--memory-pages <n>] [--patch-mode] [--allow-import <m.n>] [--struct-bounds <json> | --struct-bounds-file <path>] [--json]`,
  `                                          verify a wasm32 leaf or module (allowlist, loops, calls, 32-bit wrap bounds)`,
  `  ${NAME} catalog validate --dir <bundle-dir> [--json]  validate a catalog bundle`,
  `  ${NAME} catalog validate --contract <file>  [--json]  validate one catalog contract`,
  `  ${NAME} catalog search   [--q <query>] [--target <id>] [--profile <id>] [--domain <d>] [--limit N] [--json]  search verified catalog bundles`,
  `  ${NAME} catalog show     --id <domain/name[@ver]> [--target <id>] [--hex] [--out <file>] [--json]  inspect or copy one catalog routine`,
  `  ${NAME} catalog place --project <dir> --bundle <dir> --range <id>  pin a bundle into a project range`,
  `  ${NAME} run-leaf   --code <path>  [--json]  run one leaf in an isolated guest`,
  `  ${NAME} trace-leaf --code <path>  [--json]  the same run, with an instruction trace`,
  `  ${NAME} trace --wasm <path> [--invoke <export>] [--arg <type:val>] [--max-steps N] [--fuel N] [--timeout-ms N] [--max-memory N] [--json]`,
  `                                          step and trace a .wasm module on the built-in interpreter`,
  `  ${NAME} run-elf    --elf <path> [--project <dir>] [--json]  run a verified static ELF64 program in the guest`,
  `                                          verified against its project first, and --unverified skips that`,
  `  ${NAME} verify-elf --elf <path> --project <dir> [--json]  verify a whole static ELF64 image`,
  `  ${NAME} validate-wasm (--wasm <path> | --hex "<hex>" | --file <path>) [--component] [--target <id>] [--profile <id>] [--require-padded] [--no-simd] [--json]`,
  `  ${NAME} wasm-patch-check --wasm <path> --fingerprint <path> [--replacement <path> --fallback-call-placeholder <idx>] [--target <id>] [--json]`,
  `                                          validate a WebAssembly Core + SIMD module`,
  `  ${NAME} fuzz       --elf <path> [--source <path>] [--iterations N] [--seed N] [--json]`,
  `                                          run a program on generated input, report each crash's line`,
  "",
  "Hex input is instruction-framed or plain spaced pairs. Everything after `;` on a",
  "line is a comment and is ignored. Exit status is 0 on success, 1 when a leaf is",
  `rejected or a guest run ends in a fault, trap, or limit, and ${EXIT_USAGE} for a usage error.`,
].join("\n");

function versionReport(): string {
  return JSON.stringify({
    name: NAME,
    version: VERSION,
    target: TARGET,
    leafAbi: LEAF_ABI,
    contract: CONTRACT,
  });
}

function helpReport(): string {
  return JSON.stringify({
    name: NAME,
    version: VERSION,
    commands: ["--version", "--help", "verify-leaf", "verify-elf", "run-leaf", "trace-leaf", "run-elf", "fuzz", "catalog"],
  });
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, error: "usage", message }) + "\n");
  return EXIT_USAGE;
}

/**
 * The refusal a command prints when the routine catalog root cannot be used at all: Windows with
 * no explicit catalog, a refused `ZERO_CATALOG_DIR`, or discovery that found only untrusted
 * directories. The refusal is the command's own JSON on `stdout` with exit 1, never a stack trace.
 */
function catalogUnavailableRefusal(message: string): number {
  process.stdout.write(JSON.stringify({ ok: false, code: "catalog-unavailable", message }) + "\n");
  return EXIT_REJECTED;
}

function flagValue(args: readonly string[], name: string): string | null {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === name) {
      const next = args[i + 1];
      return next === undefined ? null : next;
    }
    const prefix = name + "=";
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
  }
  return null;
}

function flagValues(args: readonly string[], name: string): string[] {
  const out: string[] = [];
  const prefix = name + "=";
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === name) {
      const next = args[i + 1];
      if (next !== undefined) {
        out.push(next);
        i += 1;
      }
    } else if (arg.startsWith(prefix)) {
      out.push(arg.slice(prefix.length));
    }
  }
  return out;
}

function parseNonNegativeInt(text: string): number | null {
  if (/^0x[0-9a-fA-F]+$/.test(text)) {
    const val = parseInt(text.slice(2), 16);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (/^[0-9]+$/.test(text)) {
    const val = parseInt(text, 10);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  return null;
}

/**
 * The call-target table a leaf verifies against, when the caller names one. A table that
 * will not parse is a refusal, never an empty table, so a call site cannot slip past the
 * check by supplying a broken file.
 */
function callContextOf(path: string, callerVa: number | null): CallContext | null | number {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    return usageError(`cannot read ${path}: ${(error as Error).message}`);
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return usageError(`invalid JSON in ${path} at offset ${String(parsed.offset)}: ${parsed.message}`);
  }
  const context = parseCallContext(parsed.value, callerVa);
  if (context.ok === false) {
    process.stdout.write(
      JSON.stringify({ ok: false, code: "contract-violation", message: context.message }, null, 2) + "\n",
    );
    return EXIT_REJECTED;
  }
  return context.context;
}

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

/** Byte cap for contract files, matching the closed JSON parser's character limit. */
const MAX_CONTRACT_BYTES: number = MAX_JSON_CHARS;

export type BoundedTextRead =
  | { ok: true; text: string }
  | { ok: false; kind: "unreadable"; detail: string }
  | { ok: false; kind: "too-large"; size: number };

/**
 * Opens a path without following symlinks or blocking on special files, verifies via `fstat`
 * that the descriptor refers to a regular file within `maxBytes`, and reads at most
 * `maxBytes + 1` bytes so a file growing after the size check cannot exceed the cap.
 */
export function readRegularTextFileBounded(path: string, maxBytes: number): BoundedTextRead {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, kind: "unreadable", detail: `cannot read ${path}: symbolic link refused` };
      }
    } catch {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    let isSym = message.indexOf("ELOOP") >= 0 || message.toLowerCase().indexOf("symbolic link") >= 0;
    if (isSym === false) {
      try {
        isSym = lstatSync(path).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    if (isSym) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: symbolic link refused` };
    }
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: not a regular file` };
    }
    if (stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    const limit = maxBytes + 1;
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
    if (total > maxBytes) {
      return { ok: false, kind: "too-large", size: total };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  } finally {
    closeSync(fd);
  }
}

function readContractText(path: string): string | number {
  const v3Ctx = resolveV3BundleContext(path);
  const actualPath = v3Ctx !== null ? v3Ctx.manifestPath : path;
  const read = readRegularTextFileBounded(actualPath, MAX_CONTRACT_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      return usageError(
        `contract file ${actualPath} is ${String(read.size)} bytes, past the ${String(MAX_CONTRACT_BYTES)}-byte limit`,
      );
    }
    return usageError(read.detail);
  }
  const parsed = parseJson(read.text);
  if (parsed.ok) {
    const root = asObj(parsed.value);
    if (root !== null && asString(objGet(root, "schema")) === "zerolang-manifest-v3") {
      const arches = asObj(objGet(root, "arches"));
      if (arches === null || arches.keys.length === 0) {
        return usageError(`manifest ${actualPath} has no architectures`);
      }
      const key =
        v3Ctx !== null
          ? v3Ctx.archKey
          : arches.keys.length === 1
            ? (arches.keys[0] as string)
            : objGet(arches, "x86_64") !== null
              ? "x86_64"
              : (arches.keys[0] as string);
      const entry = asObj(objGet(arches, key));
      const contract = entry !== null ? objGet(entry, "contract") : null;
      if (contract === null) {
        return usageError(`manifest ${actualPath} missing arches.${key}.contract`);
      }
      return canonicalJsonValue(contract);
    }
  }
  return read.text;
}

function contractOf(path: string): RoutineContract | number {
  const text = readContractText(path);
  if (typeof text === "number") {
    return text;
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return usageError(`invalid JSON in ${path} at offset ${String(parsed.offset)}: ${parsed.message}`);
  }
  const validated = validateContract(parsed.value);
  if (validated.ok === false) {
    const first = validated.errors[0];
    const detail = first === undefined ? "invalid contract" : `${first.path}: ${first.message}`;
    process.stdout.write(
      JSON.stringify({ ok: false, code: "contract-violation", message: detail }, null, 2) + "\n",
    );
    return EXIT_REJECTED;
  }
  return validated.value;
}

function resolveForeignSymbolFromFlags(
  elfArg: string,
  symbolArg: string | null,
  symbolVaArg: string | null,
  targetArg: string | null,
):
  | { ok: true; resolved: ResolvedElfSymbol; elfBytes: Uint8Array; parsedElf: ParsedForeignElf }
  | { ok: false; status: number } {
  if (symbolArg === null || symbolArg.length === 0) {
    return { ok: false, status: usageError("--elf requires --symbol <name>") };
  }
  let symbolVa: number | null = null;
  if (symbolVaArg !== null) {
    symbolVa = parseNonNegativeInt(symbolVaArg);
    if (symbolVa === null) {
      return { ok: false, status: usageError(`invalid --symbol-va value: ${symbolVaArg}`) };
    }
  }
  const read = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: "elf-too-large",
            message: `${elfArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
          },
          null,
          2,
        ) + "\n",
      );
      return { ok: false, status: EXIT_REJECTED };
    }
    return { ok: false, status: usageError(read.detail) };
  }
  const parsedElf = parseForeignElf(read.bytes);
  if (parsedElf.ok === false) {
    process.stdout.write(
      JSON.stringify({ ok: false, code: parsedElf.code, message: parsedElf.message }, null, 2) + "\n",
    );
    return { ok: false, status: EXIT_REJECTED };
  }
  if (targetArg !== null && targetArg !== parsedElf.elf.target) {
    return {
      ok: false,
      status: usageError(
        `--target "${targetArg}" conflicts with ELF e_machine target "${parsedElf.elf.target}"`,
      ),
    };
  }
  const resolved = resolveElfSymbol(read.bytes, parsedElf.elf, symbolArg, symbolVa);
  if (resolved.ok === false) {
    process.stdout.write(JSON.stringify(resolved, null, 2) + "\n");
    return { ok: false, status: EXIT_REJECTED };
  }
  return { ok: true, resolved: resolved.resolved, elfBytes: read.bytes, parsedElf: parsedElf.elf };
}

function sanitizeHexCommentSymbol(symbol: string): string {
  let out = "";
  for (let i = 0; i < symbol.length; i++) {
    const code = symbol.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      out += "\\x" + code.toString(16).padStart(2, "0");
    } else if (code === 0x2028 || code === 0x2029) {
      out += "\\u" + code.toString(16).padStart(4, "0");
    } else {
      out += symbol[i]!;
    }
  }
  return out;
}

function formatExtractedSymbolHex(symbol: string, vaddr: number, bytes: readonly number[]): string {
  const safeSymbol = sanitizeHexCommentSymbol(symbol);
  const lines: string[] = [
    `; symbol ${safeSymbol} vaddr=0x${vaddr.toString(16)} size=${String(bytes.length)}`,
  ];
  for (let i = 0; i < bytes.length; i += 16) {
    const end = Math.min(i + 16, bytes.length);
    const parts: string[] = [];
    for (let j = i; j < end; j++) {
      const b = bytes[j]!;
      parts.push((b < 16 ? "0" : "") + b.toString(16));
    }
    lines.push(i.toString(16).padStart(4, "0") + ": " + parts.join(" "));
  }
  return lines.join("\n") + "\n";
}

const EXTRACT_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const EXTRACT_DIRECTORY_FLAG: number = process.platform === "win32" ? 0 : constants.O_DIRECTORY;
const EXTRACT_DIR_OPEN_FLAGS: number =
  constants.O_RDONLY | EXTRACT_DIRECTORY_FLAG | EXTRACT_NOFOLLOW_FLAG;
const EXTRACT_TEMP_WRITE_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | EXTRACT_NOFOLLOW_FLAG;

type InspectTargetResult =
  | { ok: true; mode: number | null }
  | { ok: false; code: "symlink-refused"; message: string };

function inspectExtractTarget(targetPath: string, displayDest: string): InspectTargetResult {
  try {
    const st = lstatSync(targetPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return {
        ok: false,
        code: "symlink-refused",
        message: `--out refuses symlink or non-file target: ${displayDest}`,
      };
    }
    return { ok: true, mode: st.mode & 0o777 };
  } catch {
    return { ok: true, mode: null };
  }
}

function openDirStep(nextPath: string): number {
  try {
    return openSync(nextPath, EXTRACT_DIR_OPEN_FLAGS);
  } catch {
    return -1;
  }
}

function isSymlinkOrNonDir(targetPath: string): boolean {
  try {
    const lst = lstatSync(targetPath);
    return lst.isSymbolicLink() || !lst.isDirectory();
  } catch {
    return false;
  }
}

function isFdDirectory(fd: number): boolean {
  try {
    return fstatSync(fd).isDirectory();
  } catch {
    return false;
  }
}

function safeCloseFd(fd: number): void {
  if (fd < 0) return;
  try {
    closeSync(fd);
  } catch {
    // Best-effort cleanup.
  }
}

/**
 * Walks every path component of `absParent` with `O_DIRECTORY | O_NOFOLLOW` via
 * `/proc/self/fd/<fd>/<seg>` on Linux. Returns the open directory fd (`>= 0`),
 * `-2` if any ancestor is a symlink/non-directory, or `-1` on other open failure.
 */
function openVerifiedParentDirLinux(absParent: string): number {
  const rawParts: string[] = absParent.split("/");
  let curFd: number = openDirStep("/");
  if (curFd < 0) return -1;
  for (let i = 0; i < rawParts.length; i++) {
    const seg: string = rawParts[i] as string;
    if (seg.length === 0 || seg === ".") continue;
    const nextPath: string = "/proc/self/fd/" + String(curFd) + "/" + seg;
    const nextFd: number = openDirStep(nextPath);
    if (nextFd < 0) {
      const linkOrNonDir: boolean = isSymlinkOrNonDir(nextPath);
      safeCloseFd(curFd);
      return linkOrNonDir ? -2 : -1;
    }
    if (!isFdDirectory(nextFd)) {
      safeCloseFd(nextFd);
      safeCloseFd(curFd);
      return -2;
    }
    safeCloseFd(curFd);
    curFd = nextFd;
  }
  return curFd;
}

function hasParentTraversalSegment(rawPath: string): boolean {
  const segs: string[] = rawPath.split("/");
  for (let i = 0; i < segs.length; i++) {
    if ((segs[i] as string) === "..") return true;
  }
  return false;
}

/**
 * Atomically writes extracted `.hex` text to `dest` using Linux `/proc/self/fd`
 * directory-descriptor confinement (`O_DIRECTORY | O_NOFOLLOW` ancestor walk,
 * `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` temp file, existing mode preservation,
 * and fd-relative `rename`). Fails closed on platforms without descriptor-relative
 * confinement so `--out` never falls back to racy path-based writes.
 */
export function writeExtractedHexAtomically(
  dest: string,
  text: string,
  platform: string = process.platform,
): { ok: true } | { ok: false; code: "symlink-refused" | "unsupported-platform" | "write-failed"; message: string } {
  if (platform !== "linux") {
    return {
      ok: false,
      code: "unsupported-platform",
      message: "--out requires Linux /proc/self/fd directory-descriptor confinement; omit --out and redirect stdout instead",
    };
  }
  if (dest.length === 0 || dest.indexOf("\0") >= 0) {
    return { ok: false, code: "write-failed", message: "invalid --out path" };
  }
  if (dest.endsWith("/")) {
    return { ok: false, code: "symlink-refused", message: `--out refuses directory target: ${dest}` };
  }
  if (hasParentTraversalSegment(dest)) {
    return {
      ok: false,
      code: "symlink-refused",
      message: `--out refuses parent-traversal ('..') path segment: ${dest}`,
    };
  }
  const absDest = resolve(dest);
  const leafName = basename(absDest);
  if (leafName.length === 0 || leafName === "." || leafName === "..") {
    return { ok: false, code: "symlink-refused", message: `--out refuses invalid file target: ${dest}` };
  }
  const absParent = dirname(absDest);
  const tmpName = ".zero-extract-" + String(process.pid) + "-" + randomBytes(6).toString("hex") + ".tmp";

  const walkedFd = openVerifiedParentDirLinux(absParent);
  if (walkedFd === -2) {
    return {
      ok: false,
      code: "symlink-refused",
      message: `--out refuses symlink or non-directory ancestor in path: ${dest}`,
    };
  }
  if (walkedFd < 0) {
    return { ok: false, code: "write-failed", message: `cannot open parent directory for ${dest}` };
  }
  const parentFd = walkedFd;
  const fdDir = "/proc/self/fd/" + String(parentFd);
  const destPath = fdDir + "/" + leafName;
  const tmpPath = fdDir + "/" + tmpName;

  let fd = -1;
  let created = false;
  try {
    const existing = inspectExtractTarget(destPath, dest);
    if (existing.ok === false) return existing;

    fd = openSync(tmpPath, EXTRACT_TEMP_WRITE_FLAGS, 0o600);
    created = true;
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "symlink-refused", message: `--out refuses non-file target: ${dest}` };
    }
    const buf = Buffer.from(text, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      const n = writeSync(fd, buf, offset, buf.length - offset);
      if (n <= 0) {
        return { ok: false, code: "write-failed", message: `short write to ${tmpPath}` };
      }
      offset += n;
    }
    if (existing.mode !== null) {
      fchmodSync(fd, existing.mode);
    }
    closeSync(fd);
    fd = -1;

    const recheck = inspectExtractTarget(destPath, dest);
    if (recheck.ok === false) return recheck;
    renameSync(tmpPath, destPath);
    created = false;
    return { ok: true };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ok: false, code: "write-failed", message: `cannot write ${dest}: ${detail}` };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // Descriptor already closed or unusable.
      }
    }
    if (created) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // Best-effort temp cleanup.
      }
    }
    safeCloseFd(parentFd);
  }
}

function writePeBinaryAtomically(
  dest: string,
  bytes: Uint8Array,
  platform: string = process.platform,
): { ok: true } | { ok: false; code: "symlink-refused" | "unsupported-platform" | "write-failed"; message: string } {
  if (platform !== "linux") {
    return {
      ok: false,
      code: "unsupported-platform",
      message: "--out requires Linux /proc/self/fd directory-descriptor confinement",
    };
  }
  if (dest.length === 0 || dest.indexOf("\0") >= 0) {
    return { ok: false, code: "write-failed", message: "invalid --out path" };
  }
  if (dest.endsWith("/")) {
    return { ok: false, code: "symlink-refused", message: `--out refuses directory target: ${dest}` };
  }
  if (hasParentTraversalSegment(dest)) {
    return {
      ok: false,
      code: "symlink-refused",
      message: `--out refuses parent-traversal ('..') path segment: ${dest}`,
    };
  }
  const absDest = resolve(dest);
  const leafName = basename(absDest);
  if (leafName.length === 0 || leafName === "." || leafName === "..") {
    return { ok: false, code: "symlink-refused", message: `--out refuses invalid file target: ${dest}` };
  }
  const absParent = dirname(absDest);
  const tmpName = ".zero-pe-patch-" + String(process.pid) + "-" + randomBytes(6).toString("hex") + ".tmp";
  const walkedFd = openVerifiedParentDirLinux(absParent);
  if (walkedFd === -2) {
    return { ok: false, code: "symlink-refused", message: `--out refuses symlink or non-directory ancestor: ${dest}` };
  }
  if (walkedFd < 0) {
    return { ok: false, code: "write-failed", message: `cannot open parent directory for ${dest}` };
  }
  const parentFd = walkedFd;
  const fdDir = "/proc/self/fd/" + String(parentFd);
  const destPath = fdDir + "/" + leafName;
  const tmpPath = fdDir + "/" + tmpName;
  let fd = -1;
  let created = false;
  try {
    const existing = inspectExtractTarget(destPath, dest);
    if (existing.ok === false) return existing;
    fd = openSync(tmpPath, EXTRACT_TEMP_WRITE_FLAGS, 0o600);
    created = true;
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "symlink-refused", message: `--out refuses non-file target: ${dest}` };
    }
    const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let offset = 0;
    while (offset < buf.length) {
      const n = writeSync(fd, buf, offset, buf.length - offset);
      if (n <= 0) {
        return { ok: false, code: "write-failed", message: `short write to ${tmpPath}` };
      }
      offset += n;
    }
    if (existing.mode !== null) {
      fchmodSync(fd, existing.mode);
    }
    closeSync(fd);
    fd = -1;
    const recheck = inspectExtractTarget(destPath, dest);
    if (recheck.ok === false) return recheck;
    renameSync(tmpPath, destPath);
    created = false;
    return { ok: true };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ok: false, code: "write-failed", message: `cannot write ${dest}: ${detail}` };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    if (created) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore
      }
    }
    safeCloseFd(parentFd);
  }
}

function symbolsCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const peArg = flagValue(args, "--pe");
  const machoArg = flagValue(args, "--macho");
  const archArg = flagValue(args, "--arch");
  const wasmArg = flagValue(args, "--wasm");
  const matchArg = flagValue(args, "--match");
  const extractArg = flagValue(args, "--extract");
  const symbolVaArg = flagValue(args, "--symbol-va");
  const outArg = flagValue(args, "--out");
  const raw = args.indexOf("--raw") >= 0;
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;

  const srcCount =
    (elfArg !== null ? 1 : 0) +
    (peArg !== null ? 1 : 0) +
    (machoArg !== null ? 1 : 0) +
    (wasmArg !== null ? 1 : 0);
  if (srcCount > 1) {
    return usageError("symbols: pass only one of --elf, --pe, --macho, or --wasm");
  }
  if (archArg !== null && machoArg === null) {
    return usageError("--arch is only supported with --macho");
  }
  if (machoArg !== null) {
    if (machoArg.length === 0) {
      return usageError("symbols needs --macho <path>");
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
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsed = parseForeignMachO(read.bytes, { arch: machoArch });
    if (parsed.ok === false) {
      process.stdout.write((compact ? JSON.stringify(parsed) : JSON.stringify(parsed, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    const macho = parsed.macho;
    if (extractArg !== null) {
      let symbolVa: number | null = null;
      if (symbolVaArg !== null) {
        const n = parseNonNegativeInt(symbolVaArg);
        if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
        symbolVa = n;
      }
      const res = resolveMachOSymbol(read.bytes, macho, extractArg, symbolVa);
      if (res.ok === false) {
        process.stdout.write((compact ? JSON.stringify(res) : JSON.stringify(res, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      const hexPairs = res.bytes.map((b) => b.toString(16).padStart(2, "0"));
      const hexText = hexPairs.join(" ") + "\n";
      if (outArg !== null) {
        const w = writeExtractedHexAtomically(outArg, hexText);
        if (w.ok === false) {
          process.stdout.write((compact ? JSON.stringify(w) : JSON.stringify(w, null, 2)) + "\n");
          return EXIT_REJECTED;
        }
      }
      if (raw) {
        process.stdout.write(hexText);
        return EXIT_OK;
      }
      const obj = {
        ok: true,
        code: "extracted",
        target: macho.target,
        filetype: macho.filetype,
        macho_sha256: macho.macho_sha256,
        symbol: res.symbol.name,
        vaddr: "0x" + res.symbol.vaddr.toString(16),
        file_offset: res.symbol.file_offset,
        size: res.symbol.size,
        code_sha256: res.code_sha256,
        hex: hexPairs.join(" "),
        ...(macho.fat_slice !== undefined ? { fat_slice: macho.fat_slice } : {}),
        ...(outArg !== null ? { out: outArg } : {}),
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_OK;
    }
    const filtered = macho.symbols.filter((s) => {
      if (matchArg === null || matchArg.length === 0) return true;
      return s.name.indexOf(matchArg) >= 0 || s.unprefixed_name.indexOf(matchArg) >= 0;
    });
    const obj = {
      ok: true,
      code: "symbols",
      target: macho.target,
      filetype: macho.filetype,
      pie: macho.pie,
      macho_sha256: macho.macho_sha256,
      function_starts_present: macho.function_starts_present,
      code_signature: macho.code_signature,
      ...(macho.fat_slice !== undefined ? { fat_slice: macho.fat_slice } : {}),
      wx_violations: macho.wx_violations,
      dylibs: macho.dylibs,
      segment_count: macho.segments.length,
      section_count: macho.sections.length,
      stub_count: macho.stubs.length,
      symbol_count: filtered.length,
      symbols: filtered.map((s) => ({
        name: s.name,
        unprefixed_name: s.unprefixed_name,
        section: s.section_name,
        vaddr: "0x" + s.vaddr.toString(16),
        file_offset: s.file_offset,
        size: s.size,
        external: s.external,
        is_text: s.is_text,
      })),
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_OK;
  }
  if (peArg !== null) {
    if (peArg.length === 0) {
      return usageError("symbols needs --pe <path>");
    }
    const read = readForeignPeFileBounded(peArg, MAX_FOREIGN_PE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "pe-too-large",
          message: `${peArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
        };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsed = parseForeignPe(read.bytes);
    if (parsed.ok === false) {
      process.stdout.write((compact ? JSON.stringify(parsed) : JSON.stringify(parsed, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    const pe = parsed.pe;
    if (extractArg !== null) {
      let symbolVa: number | null = null;
      if (symbolVaArg !== null) {
        const n = parseNonNegativeInt(symbolVaArg);
        if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
        symbolVa = n;
      }
      const res = resolvePeSymbol(read.bytes, pe, extractArg, symbolVa);
      if (res.ok === false) {
        process.stdout.write((compact ? JSON.stringify(res) : JSON.stringify(res, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      const hexPairs: string[] = [];
      for (let i = 0; i < res.bytes.length; i++) {
        hexPairs.push(res.bytes[i]!.toString(16).padStart(2, "0"));
      }
      const hexText = hexPairs.join(" ") + "\n";
      if (outArg !== null) {
        const w = writeExtractedHexAtomically(outArg, hexText);
        if (w.ok === false) {
          process.stdout.write((compact ? JSON.stringify(w) : JSON.stringify(w, null, 2)) + "\n");
          return EXIT_REJECTED;
        }
      }
      if (raw) {
        process.stdout.write(hexText);
        return EXIT_OK;
      }
      const obj = {
        ok: true,
        code: "extracted",
        target: pe.target,
        kind: pe.kind,
        pe_sha256: pe.pe_sha256,
        symbol: res.symbol.name,
        rva: "0x" + res.symbol.rva.toString(16),
        vaddr: "0x" + res.symbol.vaddr.toString(16),
        file_offset: res.symbol.file_offset,
        size: res.symbol.size,
        code_sha256: res.code_sha256,
        hex: hexPairs.join(" "),
        ...(outArg !== null ? { out: outArg } : {}),
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_OK;
    }
    const filtered = pe.symbols.filter((s) => {
      if (matchArg === null || matchArg.length === 0) return true;
      return s.name.indexOf(matchArg) >= 0;
    });
    const obj = {
      ok: true,
      code: "symbols",
      target: pe.target,
      kind: pe.kind,
      machine: "0x" + pe.machine.toString(16),
      pe_sha256: pe.pe_sha256,
      hardening: pe.hardening,
      wx_violations: pe.wx_violations,
      imported_dlls: pe.imported_dlls,
      section_count: pe.sections.length,
      pdata_count: pe.pdata_count,
      import_count: pe.imports.length,
      symbol_count: filtered.length,
      symbols: filtered.map((s) => ({
        name: s.name,
        source: s.source,
        section: s.section_name,
        rva: "0x" + s.rva.toString(16),
        vaddr: "0x" + s.vaddr.toString(16),
        file_offset: s.file_offset,
        size: s.size,
        is_text: s.is_text,
      })),
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_OK;
  }
  if (wasmArg !== null) {
    if (wasmArg.length === 0 || wasmArg.length > 4096 || wasmArg.indexOf("\0") >= 0) {
      return usageError("symbols needs --wasm <path>");
    }
    if (matchArg !== null && (matchArg.length > 4096 || matchArg.indexOf("\0") >= 0)) {
      return usageError("invalid --match value");
    }
    if (extractArg !== null || symbolVaArg !== null || outArg !== null || raw) {
      return usageError("symbols --wasm does not accept --extract, --symbol-va, --out, or --raw");
    }
    const parsedFeatures = parseWasmFeaturesFromArgv(args);
    if (parsedFeatures.ok === false) {
      return usageError(parsedFeatures.message);
    }
    try {
      if (lstatSync(wasmArg).isSymbolicLink()) {
        return usageError(`${wasmArg} must not be a symbolic link`);
      }
    } catch {
      // let readWasmFileBounded report unreadable
    }
    const read = readWasmFileBounded(wasmArg, MAX_WASM_SYMBOLS_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "module-too-large",
          message: `${wasmArg} is ${String(read.size)} bytes, past the ${String(MAX_WASM_SYMBOLS_BYTES)}-byte limit`,
        };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const decoded = decodePrimaryWasmModule(read.bytes, { simd: true, features: parsedFeatures.features });
    if (decoded.ok === false) {
      const obj = {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        offset: decoded.offset,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    const mod = decoded.module;
    const wasmSha256 = "sha256:" + createHash("sha256").update(read.bytes).digest("hex");
    const exportsByFunc = new Map<number, string[]>();
    for (let i = 0; i < mod.exports.length; i++) {
      const exp = mod.exports[i]!;
      if (exp.kind !== "func") continue;
      const list = exportsByFunc.get(exp.index);
      if (list === undefined) {
        exportsByFunc.set(exp.index, [exp.name]);
      } else {
        list.push(exp.name);
      }
    }

    const MAX_WASM_SYMBOLS_LISTED = 65536;
    const MAX_WASM_TYPE_VALS = 131072;
    const MAX_WASM_NAME_CHARS = 256;
    const MAX_EXPORTS_PER_FUNC = 16;

    const clipName = (rawName: string): string =>
      rawName.length > MAX_WASM_NAME_CHARS ? rawName.slice(0, MAX_WASM_NAME_CHARS) : rawName;

    const typesOut: { type_index: number; params: string[]; results: string[] }[] = [];
    let totalTypeVals = 0;
    let typesTruncated = false;
    for (let ti = 0; ti < mod.types.length; ti++) {
      const ft = mod.types[ti]!;
      const count = ft.params.length + ft.results.length;
      if (totalTypeVals + count > MAX_WASM_TYPE_VALS) {
        typesTruncated = true;
        break;
      }
      totalTypeVals += count;
      typesOut.push({
        type_index: ti,
        params: ft.params.slice(),
        results: ft.results.slice(),
      });
    }

    const listed: {
      func_index: number;
      name: string;
      export_names: string[];
      import_module: string | null;
      import_name: string | null;
      kind: "import" | "defined";
      type_index: number | null;
      body_offset: number | null;
      body_size: number | null;
      exported: boolean;
    }[] = [];

    let listedTruncated = typesTruncated;

    let importedFuncCount = 0;
    for (let i = 0; i < mod.imports.length; i++) {
      const imp = mod.imports[i]!;
      if (imp.desc.kind !== "func") continue;
      const funcIndex = importedFuncCount;
      importedFuncCount += 1;
      const expNamesRaw = exportsByFunc.get(funcIndex) ?? [];
      const primaryName = expNamesRaw.length > 0 ? (expNamesRaw[0] as string) : `${imp.module}.${imp.name}`;
      if (
        matchArg !== null &&
        matchArg.length > 0 &&
        primaryName.indexOf(matchArg) < 0 &&
        `${imp.module}.${imp.name}`.indexOf(matchArg) < 0
      ) {
        continue;
      }
      if (listed.length >= MAX_WASM_SYMBOLS_LISTED) {
        listedTruncated = true;
        continue;
      }
      const expNames: string[] = [];
      const expCap = expNamesRaw.length < MAX_EXPORTS_PER_FUNC ? expNamesRaw.length : MAX_EXPORTS_PER_FUNC;
      for (let k = 0; k < expCap; k++) expNames.push(clipName(expNamesRaw[k] as string));
      listed.push({
        func_index: funcIndex,
        name: clipName(primaryName),
        export_names: expNames,
        import_module: clipName(imp.module),
        import_name: clipName(imp.name),
        kind: "import",
        type_index: imp.desc.typeIndex,
        body_offset: null,
        body_size: null,
        exported: expNamesRaw.length > 0,
      });
    }

    for (let ci = 0; ci < mod.codes.length; ci++) {
      const body = mod.codes[ci]!;
      const funcIndex = importedFuncCount + ci;
      const expNamesRaw = exportsByFunc.get(funcIndex) ?? [];
      const primaryName = expNamesRaw.length > 0 ? (expNamesRaw[0] as string) : `func_${String(funcIndex)}`;
      if (matchArg !== null && matchArg.length > 0) {
        let matched = primaryName.indexOf(matchArg) >= 0;
        for (let k = 0; !matched && k < expNamesRaw.length; k++) {
          if ((expNamesRaw[k] as string).indexOf(matchArg) >= 0) matched = true;
        }
        if (!matched) continue;
      }
      if (listed.length >= MAX_WASM_SYMBOLS_LISTED) {
        listedTruncated = true;
        continue;
      }
      const expNames: string[] = [];
      const expCap = expNamesRaw.length < MAX_EXPORTS_PER_FUNC ? expNamesRaw.length : MAX_EXPORTS_PER_FUNC;
      for (let k = 0; k < expCap; k++) expNames.push(clipName(expNamesRaw[k] as string));
      const typeIdx = mod.functions[ci];
      listed.push({
        func_index: funcIndex,
        name: clipName(primaryName),
        export_names: expNames,
        import_module: null,
        import_name: null,
        kind: "defined",
        type_index: typeIdx !== undefined ? typeIdx : null,
        body_offset: body.bodyOffset,
        body_size: body.bodySize,
        exported: expNamesRaw.length > 0,
      });
    }

    const payload = {
      ok: true,
      code: "ok",
      format: "wasm",
      wasm_sha256: wasmSha256,
      byte_length: mod.byteLength,
      imported_func_count: importedFuncCount,
      defined_func_count: mod.codes.length,
      export_count: mod.exports.length,
      truncated: listedTruncated,
      types: typesOut,
      symbols: listed,
    };
    process.stdout.write((compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2)) + "\n");
    return EXIT_OK;
  }

  if (elfArg === null || elfArg.length === 0) {
    return usageError("symbols needs --elf <path> or --wasm <path>");
  }
  if (extractArg === null) {
    if (symbolVaArg !== null || outArg !== null || raw) {
      return usageError("--symbol-va, --out, and --raw require --extract <name>");
    }
  } else {
    if (extractArg.length === 0) {
      return usageError("symbols --extract requires a symbol name");
    }
    if (matchArg !== null) {
      return usageError("symbols: pass either --match or --extract, not both");
    }
  }

  let symbolVa: number | null = null;
  if (symbolVaArg !== null) {
    symbolVa = parseNonNegativeInt(symbolVaArg);
    if (symbolVa === null) {
      return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
    }
  }
  if (outArg !== null && outArg.length === 0) {
    return usageError("symbols --out requires a file path");
  }

  const read = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }
  const parsed = parseForeignElf(read.bytes);
  if (parsed.ok === false) {
    const obj = { ok: false, code: parsed.code, message: parsed.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const elf = parsed.elf;

  if (extractArg !== null) {
    const resolved = resolveElfSymbol(read.bytes, elf, extractArg, symbolVa);
    if (resolved.ok === false) {
      process.stdout.write((compact ? JSON.stringify(resolved) : JSON.stringify(resolved, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    const sym = resolved.resolved;
    const hexText = formatExtractedSymbolHex(sym.symbol, sym.vaddr, sym.codeBytes);
    const reparsed = parseHexInput(hexText);
    if (reparsed.ok === false || reparsed.bytes.length !== sym.codeBytes.length) {
      const obj = {
        ok: false,
        code: "extract-integrity-error",
        message: "emitted hex did not round-trip to the exact resolved symbol bytes",
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    for (let i = 0; i < reparsed.bytes.length; i++) {
      if (reparsed.bytes[i] !== sym.codeBytes[i]) {
        const obj = {
          ok: false,
          code: "extract-integrity-error",
          message: "emitted hex byte mismatch against resolved symbol extent",
        };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
    }
    const emittedSha256 = "sha256:" + createHash("sha256").update(Buffer.from(reparsed.bytes)).digest("hex");
    if (outArg !== null) {
      const written = writeExtractedHexAtomically(outArg, hexText);
      if (written.ok === false) {
        const obj = { ok: false, code: written.code, message: written.message };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
    }
    if (raw && outArg === null) {
      process.stdout.write(hexText);
      return EXIT_OK;
    }
    const payload = {
      ok: true,
      code: "extracted",
      elf_sha256: sym.elfSha256,
      target: sym.target,
      elf_type: sym.elfType,
      symbol: sym.symbol,
      vaddr: "0x" + sym.vaddr.toString(16),
      file_offset: sym.fileOffset,
      size: reparsed.bytes.length,
      code_sha256: emittedSha256,
      reloc_count: sym.checkedRelocCount,
      reloc_audit_digest: sym.relocAuditDigest,
      out: outArg,
      hex: hexText,
    };
    process.stdout.write((compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2)) + "\n");
    return EXIT_OK;
  }
  const intervals: ByteInterval[] = [];
  const listed: {
    name: string;
    vaddr: string;
    file_offset: number | null;
    size: number;
    binding: string;
    type: string;
    executable: boolean;
  }[] = [];
  for (let i = 0; i < elf.symbols.length; i++) {
    const sym = elf.symbols[i]!;
    if (sym.executable && sym.size > 0) {
      intervals.push({ lo: sym.vaddr, hi: sym.vaddr + sym.size });
    }
    if (matchArg !== null && matchArg.length > 0 && sym.name.indexOf(matchArg) < 0) {
      continue;
    }
    listed.push({
      name: sym.name,
      vaddr: "0x" + sym.vaddr.toString(16),
      file_offset: sym.fileOffset,
      size: sym.size,
      binding: sym.binding,
      type: sym.kind,
      executable: sym.executable,
    });
  }
  listed.sort((a, b) => (a.vaddr < b.vaddr ? -1 : a.vaddr > b.vaddr ? 1 : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  process.stdout.write(
    JSON.stringify(
      {
        ok: true,
        code: "ok",
        elf_sha256: elf.elfSha256,
        target: elf.target,
        elf_type: elf.elfType,
        symtab_present: elf.symtabPresent,
        source_table: elf.sourceTable,
        exec_bytes: elf.execBytes,
        symbol_union_bytes: intervalUnionBytes(intervals),
        reloc_count: elf.relocCount,
        reloc_audit_digest: elf.relocAuditDigest,
        symbols: listed,
      },
      null,
      2,
    ) + "\n",
  );
  return EXIT_OK;
}

function syscallsInventoryCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const peArg = flagValue(args, "--pe");
  const machoArg = flagValue(args, "--macho");
  const archArg = flagValue(args, "--arch");
  const wasmArg = flagValue(args, "--wasm");
  const matchArg = flagValue(args, "--match");
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;

  const inputCount =
    (elfArg !== null ? 1 : 0) +
    (peArg !== null ? 1 : 0) +
    (machoArg !== null ? 1 : 0) +
    (wasmArg !== null ? 1 : 0);
  if (inputCount > 1) {
    return usageError("syscalls-inventory: pass only one of --elf, --pe, --macho, or --wasm");
  }
  const componentMode = args.includes("--component");
  if (componentMode && wasmArg === null) {
    return usageError("--component is only supported with --wasm");
  }
  if (archArg !== null && machoArg === null) {
    return usageError("--arch is only supported with --macho");
  }
  if (machoArg !== null) {
    if (machoArg.length === 0) {
      return usageError("syscalls-inventory needs --macho <path>");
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
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const report = buildForeignMachOSyscallInventory(read.bytes, matchArg, machoArch);
    process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (peArg !== null) {
    if (peArg.length === 0) {
      return usageError("syscalls-inventory needs --pe <path>");
    }
    const read = readForeignPeFileBounded(peArg, MAX_FOREIGN_PE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "pe-too-large",
          message: `${peArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
        };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const report = buildForeignPeSyscallInventory(read.bytes, matchArg);
    process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (wasmArg !== null) {
    if (wasmArg.length === 0 || wasmArg.length > 4096 || wasmArg.indexOf("\0") >= 0) {
      return usageError("syscalls-inventory needs --wasm <path>");
    }
    if (matchArg !== null && (matchArg.length > 4096 || matchArg.indexOf("\0") >= 0)) {
      return usageError("invalid --match value");
    }
    const parsedFeatures = parseWasmFeaturesFromArgv(args);
    if (parsedFeatures.ok === false) {
      return usageError(parsedFeatures.message);
    }
    // Single-open O_NOFOLLOW | O_NONBLOCK bounded read (eliminates lstat->open symlink TOCTOU).
    const read = readForeignElfFileBounded(wasmArg, MAX_WASM_INVENTORY_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        const obj = {
          ok: false,
          code: "module-too-large",
          message: `${wasmArg} is ${String(read.size)} bytes, past the ${String(MAX_WASM_INVENTORY_BYTES)}-byte limit`,
        };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const report = componentMode
      ? buildForeignWasmComponentSyscallInventory(read.bytes, {
          matchFilter: matchArg,
          features: parsedFeatures.features,
        })
      : buildForeignWasmSyscallInventory(read.bytes, {
          matchFilter: matchArg,
          features: parsedFeatures.features,
        });
    process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }

  if (elfArg === null || elfArg.length === 0) {
    return usageError("syscalls-inventory needs --elf <path>, --pe <path>, or --wasm <path>");
  }

  const read = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }

  const report = buildForeignSyscallInventory(read.bytes, matchArg);
  if (report.ok === false) {
    process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
  return EXIT_OK;
}

function inspectElfCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const targetArg = flagValue(args, "--target");
  const matchArg = flagValue(args, "--match");
  const symbolArg = flagValue(args, "--symbol");
  const symbolVaArg = flagValue(args, "--symbol-va");
  const abiArg = flagValue(args, "--abi");
  const profileArg = flagValue(args, "--profile");
  const callerStackBytesArg = flagValue(args, "--caller-stack-bytes");
  const maxLeafBytesArg = flagValue(args, "--max-leaf-bytes");
  const maxSymbolsArg = flagValue(args, "--max-symbols");
  const noLeafAudit = args.indexOf("--no-leaf-audit") >= 0;
  const requireHardening = args.indexOf("--require-hardening") >= 0;
  for (let i = 0; i < args.length; i++) {
    if ((args[i] as string).startsWith("--require-hardening=")) {
      return usageError("--require-hardening takes no value");
    }
  }
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;

  if (elfArg === null || elfArg.length === 0) {
    return usageError("inspect-elf needs --elf <path>");
  }
  if (symbolVaArg !== null && symbolArg === null) {
    return usageError("--symbol-va requires --symbol <name>");
  }
  if (symbolArg !== null && matchArg !== null) {
    return usageError("--symbol and --match cannot be combined");
  }
  if (noLeafAudit && symbolArg !== null) {
    return usageError("--no-leaf-audit cannot be combined with --symbol");
  }

  let expectedTarget: ForeignTargetId | null = null;
  if (targetArg !== null) {
    if (targetArg !== "linux-x86_64" && targetArg !== "linux-aarch64") {
      return usageError(`inspect-elf --target must be linux-x86_64 or linux-aarch64 (got "${targetArg}")`);
    }
    expectedTarget = targetArg;
  }

  let symbolVa: number | null = null;
  if (symbolVaArg !== null) {
    symbolVa = parseNonNegativeInt(symbolVaArg);
    if (symbolVa === null) {
      return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
    }
  }

  let callerStackBytes = 0;
  if (callerStackBytesArg !== null) {
    const parsed = parseNonNegativeInt(callerStackBytesArg);
    if (parsed === null) {
      return usageError(`invalid --caller-stack-bytes value: ${callerStackBytesArg}`);
    }
    callerStackBytes = parsed;
  }

  let maxLeafBytes = DEFAULT_INSPECT_MAX_LEAF_BYTES;
  if (maxLeafBytesArg !== null) {
    const parsed = parseNonNegativeInt(maxLeafBytesArg);
    if (parsed === null || parsed < 1 || parsed > MAX_INSPECT_LEAF_BYTES) {
      return usageError(
        `--max-leaf-bytes must be an integer between 1 and ${String(MAX_INSPECT_LEAF_BYTES)}`,
      );
    }
    maxLeafBytes = parsed;
  }

  let maxSymbols = noLeafAudit ? 0 : DEFAULT_INSPECT_MAX_SYMBOLS;
  if (maxSymbolsArg !== null) {
    if (noLeafAudit) {
      return usageError("--no-leaf-audit cannot be combined with --max-symbols");
    }
    const parsed = parseNonNegativeInt(maxSymbolsArg);
    if (parsed === null || parsed < 0 || parsed > MAX_INSPECT_SYMBOLS) {
      return usageError(
        `--max-symbols must be an integer between 0 and ${String(MAX_INSPECT_SYMBOLS)}`,
      );
    }
    maxSymbols = parsed;
  }

  const read = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }

  let resolvedProfile: LeafProfile | null = null;
  if (profileArg !== null) {
    const wasmProfile = wasmProfileById(profileArg);
    if (wasmProfile !== null) {
      return usageError(`profile "${profileArg}" belongs to target ${wasmProfile.target}, not ELF64`);
    }
    const prelim = parseForeignElf(read.bytes);
    const targetForProfile = expectedTarget ?? (prelim.ok ? prelim.elf.target : DEFAULT_ARCH_ID);
    const arch = archById(targetForProfile) ?? DEFAULT_ARCH;
    const found = profileByIdForArch(arch, profileArg);
    if (found === null) {
      return usageError(`unknown profile "${profileArg}" for target ${arch.id}`);
    }
    resolvedProfile = found;
  }

  const report = inspectForeignElf(read.bytes, {
    expectedTarget,
    match: matchArg,
    symbol: symbolArg,
    symbolVa,
    abi: abiArg,
    profile: resolvedProfile,
    callerStackBytes,
    maxLeafBytes,
    maxSymbols,
    requireHardening,
  });
  if (report.ok === false) {
    if (report.code === "invalid-abi") {
      return usageError(report.message);
    }
    process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
  return EXIT_OK;
}

function verifyPeCommand(args: readonly string[]): number {
  const peArg = flagValue(args, "--pe");
  const allowApisArg = flagValue(args, "--allow-apis");
  const requireHardening = args.indexOf("--require-hardening") >= 0;
  const mode = resolveOutputMode(args);
  if (mode.ok === false) return usageError(mode.detail);
  const compact = mode.compact;

  if (peArg === null || peArg.length === 0) {
    return usageError("verify-pe needs --pe <path>");
  }
  const read = readForeignPeFileBounded(peArg, MAX_FOREIGN_PE_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      const obj = {
        ok: false,
        code: "pe-too-large",
        message: `${peArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }
  let allowedApis: readonly string[] | undefined = undefined;
  if (allowApisArg !== null) {
    allowedApis = allowApisArg
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  const res = verifyForeignPeContainer(read.bytes, {
    ...(allowedApis !== undefined ? { allowedApis } : {}),
    requireHardening,
  });
  process.stdout.write((compact ? JSON.stringify(res) : JSON.stringify(res, null, 2)) + "\n");
  return res.ok ? EXIT_OK : EXIT_REJECTED;
}

function pePatchCheckCommand(args: readonly string[]): number {
  const peArg = flagValue(args, "--pe");
  const symbolArg = flagValue(args, "--symbol");
  const symbolVaArg = flagValue(args, "--symbol-va");
  const replHexArg = flagValue(args, "--replacement-hex");
  const abiArg = flagValue(args, "--abi");
  const signatureArg = flagValue(args, "--signature");
  const callerStackBytesArg = flagValue(args, "--caller-stack-bytes");
  const outArg = flagValue(args, "--out");
  const mode = resolveOutputMode(args);
  if (mode.ok === false) return usageError(mode.detail);
  const compact = mode.compact;

  if (peArg === null || peArg.length === 0) {
    return usageError("pe-patch-check needs --pe <path>");
  }
  if (symbolArg === null || symbolArg.length === 0) {
    return usageError("pe-patch-check needs --symbol <name>");
  }
  if (replHexArg === null || replHexArg.length === 0) {
    return usageError("pe-patch-check needs --replacement-hex <hex>");
  }
  let symbolVa: number | null = null;
  if (symbolVaArg !== null) {
    const n = parseNonNegativeInt(symbolVaArg);
    if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
    symbolVa = n;
  }
  let callerStackBytes = 0;
  if (callerStackBytesArg !== null) {
    const n = parseNonNegativeInt(callerStackBytesArg);
    if (n === null) return usageError(`invalid --caller-stack-bytes value: ${callerStackBytesArg}`);
    callerStackBytes = n;
  }
  const parsedHex = parseHexInput(replHexArg);
  if (parsedHex.ok === false) {
    const obj = { ok: false, code: parsedHex.error.code, message: parsedHex.error.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const read = readForeignPeFileBounded(peArg, MAX_FOREIGN_PE_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      const obj = {
        ok: false,
        code: "pe-too-large",
        message: `${peArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }
  const parsed = parseForeignPe(read.bytes);
  if (parsed.ok === false) {
    process.stdout.write((compact ? JSON.stringify(parsed) : JSON.stringify(parsed, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const expectedAbi = parsed.pe.target === "win32-x86_64" ? "win64" : "aapcs64";
  // Fail closed unless an explicit Windows native ABI (`win64` for x64, `aapcs64` for ARM64) and
  // `--signature` are declared; never fall back to zerolang's implicit buffer-pointer leaf ABI or SysV.
  if (abiArg === null || abiArg.length === 0 || signatureArg === null || signatureArg.length === 0) {
    const obj = {
      ok: false,
      code: "pe-patch-abi-required",
      message: `pe-patch-check requires explicit --abi ${expectedAbi} and --signature <id> for ${parsed.pe.target}`,
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  if (abiArg !== expectedAbi) {
    const obj = {
      ok: false,
      code: "pe-patch-abi-invalid",
      message: `pe-patch-check for ${parsed.pe.target} requires --abi ${expectedAbi} (got ${abiArg})`,
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const arch = archById(parsed.pe.arch_id) ?? DEFAULT_ARCH;
  const profile = defaultProfileForArch(arch);
  const resolvedAbi = resolveForeignAbiContext({
    abi: abiArg,
    target: parsed.pe.target,
    signature: signatureArg,
    callerStackBytes,
    profile,
    hasExplicitContract: false,
  });
  if (resolvedAbi.ok === false) {
    if (resolvedAbi.isUsage) return usageError(resolvedAbi.message);
    const obj = { ok: false, code: resolvedAbi.code, message: resolvedAbi.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const leafCheck = verifyLeaf(
    parsedHex.bytes,
    profile,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    resolvedAbi.verifyCtx,
  );
  if (leafCheck.ok === false) {
    const obj = {
      ok: false,
      code: leafCheck.code,
      message: `replacement failed static leaf verification: ${leafCheck.message}`,
      offset: leafCheck.offset,
      bytesHex: leafCheck.bytesHex,
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  if (leafCheck.facts === null || leafCheck.facts.stackBytes !== 0 || leafCheck.facts.calls !== 0) {
    const obj = {
      ok: false,
      code: "patch-not-frameless-leaf",
      message: `pe-patch-check on ${parsed.pe.target} requires a frameless leaf (stackBytes === 0, calls === 0; non-zero PE frames are refused until .pdata/.xdata unwind verification is modeled)`,
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const patchRes = checkAndApplyPeSymbolPatch(read.bytes, parsed.pe, symbolArg, parsedHex.bytes, symbolVa);
  if (patchRes.ok === false) {
    process.stdout.write((compact ? JSON.stringify(patchRes) : JSON.stringify(patchRes, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  if (outArg !== null) {
    const w = writePeBinaryAtomically(outArg, patchRes.patched_bytes);
    if (w.ok === false) {
      process.stdout.write((compact ? JSON.stringify(w) : JSON.stringify(w, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
  }
  const outObj = {
    ok: true,
    code: patchRes.code,
    target: patchRes.target,
    symbol: patchRes.symbol,
    rva: patchRes.rva,
    vaddr: patchRes.vaddr,
    file_offset: patchRes.file_offset,
    original_size: patchRes.original_size,
    replacement_size: patchRes.replacement_size,
    slack_bytes: patchRes.slack_bytes,
    original_sha256: patchRes.original_sha256,
    patched_sha256: patchRes.patched_sha256,
    outside_span_mutations: patchRes.outside_span_mutations,
    ...(outArg !== null ? { out: outArg } : {}),
  };
  process.stdout.write((compact ? JSON.stringify(outObj) : JSON.stringify(outObj, null, 2)) + "\n");
  return EXIT_OK;
}

function verifyMachOCommand(args: readonly string[]): number {
  const machoArg = flagValue(args, "--macho");
  const archArg = flagValue(args, "--arch");
  const allowSyscallsArg = flagValue(args, "--allow-syscalls");
  const requireCodeSignature = args.indexOf("--require-code-signature") >= 0;
  let allowFrameworks: boolean | readonly string[] | undefined = undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === "--allow-frameworks") {
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        const list = next
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
        if (list.length === 0) {
          return usageError("--allow-frameworks requires a non-empty comma-separated framework list");
        }
        if (allowFrameworks === true) {
          return usageError("--allow-frameworks cannot be combined as both boolean and named list");
        }
        allowFrameworks = allowFrameworks === undefined ? list : [...allowFrameworks, ...list];
        i += 1;
      } else {
        if (Array.isArray(allowFrameworks)) {
          return usageError("--allow-frameworks cannot be combined as both boolean and named list");
        }
        allowFrameworks = true;
      }
    } else if (arg.startsWith("--allow-frameworks=")) {
      const raw = arg.slice("--allow-frameworks=".length);
      const list = raw
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      if (list.length === 0) {
        return usageError("--allow-frameworks= requires a non-empty comma-separated framework list");
      }
      if (allowFrameworks === true) {
        return usageError("--allow-frameworks cannot be combined as both boolean and named list");
      }
      allowFrameworks = allowFrameworks === undefined ? list : [...allowFrameworks, ...list];
    }
  }
  const mode = resolveOutputMode(args);
  if (mode.ok === false) return usageError(mode.detail);
  const compact = mode.compact;

  if (machoArg === null || machoArg.length === 0) {
    return usageError("verify-macho needs --macho <path>");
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
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }
  let allowedSyscalls: readonly string[] | undefined = undefined;
  if (allowSyscallsArg !== null) {
    allowedSyscalls = allowSyscallsArg
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  const res = verifyForeignMachOContainer(read.bytes, {
    ...(allowedSyscalls !== undefined ? { allowedSyscalls } : {}),
    ...(allowFrameworks !== undefined ? { allowFrameworks } : {}),
    requireCodeSignature,
    arch: machoArch,
  });
  process.stdout.write((compact ? JSON.stringify(res) : JSON.stringify(res, null, 2)) + "\n");
  return res.ok ? EXIT_OK : EXIT_REJECTED;
}

function machoPatchCheckCommand(args: readonly string[]): number {
  const machoArg = flagValue(args, "--macho");
  const archArg = flagValue(args, "--arch");
  const symbolArg = flagValue(args, "--symbol");
  const symbolVaArg = flagValue(args, "--symbol-va");
  const replHexArg = flagValue(args, "--replacement-hex");
  const abiArg = flagValue(args, "--abi");
  const signatureArg = flagValue(args, "--signature");
  const callerStackBytesArg = flagValue(args, "--caller-stack-bytes");
  const adHocResign = args.indexOf("--ad-hoc-resign") >= 0;
  const outArg = flagValue(args, "--out");
  const mode = resolveOutputMode(args);
  if (mode.ok === false) return usageError(mode.detail);
  const compact = mode.compact;

  if (machoArg === null || machoArg.length === 0) {
    return usageError("macho-patch-check needs --macho <path>");
  }
  let machoArch: ForeignMachOArchSelector | null = null;
  if (archArg !== null) {
    const norm = normalizeMachOArchSelector(archArg);
    if (norm === null) return usageError(`invalid --arch "${archArg}" (expected x86_64 or arm64)`);
    machoArch = norm;
  }
  if (symbolArg === null || symbolArg.length === 0) {
    return usageError("macho-patch-check needs --symbol <name>");
  }
  if (replHexArg === null || replHexArg.length === 0) {
    return usageError("macho-patch-check needs --replacement-hex <hex>");
  }
  if (signatureArg === null || signatureArg.length === 0) {
    return usageError(
      "macho-patch-check requires an explicit --signature <id> (e.g. u64-to-u64, buf-len-to-u64) and native --abi",
    );
  }
  if (abiArg === "zerolang-leaf-v1") {
    return usageError(
      "macho-patch-check refuses implicit zerolang-leaf-v1 ABI; pass native --abi sysv (x86-64) or --abi aapcs64 (arm64)",
    );
  }
  let callerStackBytes = 0;
  if (callerStackBytesArg !== null) {
    const n = parseNonNegativeInt(callerStackBytesArg);
    if (n === null) return usageError(`invalid --caller-stack-bytes value: ${callerStackBytesArg}`);
    callerStackBytes = n;
  }
  let symbolVa: number | null = null;
  if (symbolVaArg !== null) {
    const n = parseNonNegativeInt(symbolVaArg);
    if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
    symbolVa = n;
  }
  const parsedHex = parseHexInput(replHexArg);
  if (parsedHex.ok === false) {
    const obj = { ok: false, code: parsedHex.error.code, message: parsedHex.error.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const read = readForeignMachOFileBounded(machoArg, MAX_FOREIGN_FAT_MACHO_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      const obj = {
        ok: false,
        code: "macho-too-large",
        message: `${machoArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_FAT_MACHO_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(read.detail);
  }
  const parsed = parseForeignMachO(read.bytes, { arch: machoArch });
  if (parsed.ok === false) {
    process.stdout.write((compact ? JSON.stringify(parsed) : JSON.stringify(parsed, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const arch = archById(parsed.macho.arch_id) ?? DEFAULT_ARCH;
  const profile = defaultProfileForArch(arch);
  const effectiveAbi = abiArg ?? (parsed.macho.target === "darwin-aarch64" ? "aapcs64" : "sysv");
  const resolvedAbi = resolveForeignAbiContext({
    abi: effectiveAbi,
    target: parsed.macho.target,
    signature: signatureArg,
    callerStackBytes,
    profile,
    hasExplicitContract: false,
  });
  if (resolvedAbi.ok === false) {
    if (resolvedAbi.isUsage) return usageError(resolvedAbi.message);
    const obj = { ok: false, code: resolvedAbi.code, message: resolvedAbi.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const leafCheck = verifyLeaf(
    parsedHex.bytes,
    profile,
    null,
    null,
    null,
    "bytes",
    null,
    null,
    resolvedAbi.verifyCtx,
  );
  if (leafCheck.ok === false) {
    const obj = {
      ok: false,
      code: leafCheck.code,
      message: `replacement failed static leaf verification: ${leafCheck.message}`,
      offset: leafCheck.offset,
      bytesHex: leafCheck.bytesHex,
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  if (leafCheck.facts === null || leafCheck.facts.stackBytes !== 0 || leafCheck.facts.calls !== 0) {
    const obj = {
      ok: false,
      code: "patch-not-frameless-leaf",
      message: `macho-patch-check on ${parsed.macho.target} requires a frameless leaf (stackBytes === 0, calls === 0; non-zero Mach-O frames are refused until compact-unwind/DWARF Mach-O verification is modeled)`,
    };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  const patchRes = checkAndApplyMachOSymbolPatch(
    read.bytes,
    parsed.macho,
    symbolArg,
    parsedHex.bytes,
    symbolVa,
    { adHocResign },
  );
  if (patchRes.ok === false) {
    process.stdout.write((compact ? JSON.stringify(patchRes) : JSON.stringify(patchRes, null, 2)) + "\n");
    return EXIT_REJECTED;
  }
  if (outArg !== null) {
    const w = writePeBinaryAtomically(outArg, patchRes.patched_bytes);
    if (w.ok === false) {
      process.stdout.write((compact ? JSON.stringify(w) : JSON.stringify(w, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
  }
  const outObj = {
    ok: true,
    code: patchRes.code,
    target: patchRes.target,
    symbol: patchRes.symbol,
    vaddr: patchRes.vaddr,
    file_offset: patchRes.file_offset,
    original_size: patchRes.original_size,
    replacement_size: patchRes.replacement_size,
    slack_bytes: patchRes.slack_bytes,
    original_sha256: patchRes.original_sha256,
    patched_sha256: patchRes.patched_sha256,
    outside_span_mutations: patchRes.outside_span_mutations,
    ...(patchRes.ad_hoc_resigned === true
      ? {
          ad_hoc_resigned: true,
          ad_hoc_resigned_identity_stripped: patchRes.ad_hoc_resigned_identity_stripped === true,
          previous_code_signature: patchRes.previous_code_signature,
          code_signature: patchRes.code_signature,
        }
      : {}),
    ...(patchRes.extracted_from_fat === true
      ? {
          extracted_from_fat: true,
          fat_container_sha256: patchRes.fat_container_sha256,
        }
      : {}),
    ...(outArg !== null ? { out: outArg } : {}),
  };
  process.stdout.write((compact ? JSON.stringify(outObj) : JSON.stringify(outObj, null, 2)) + "\n");
  return EXIT_OK;
}

function verifyCommand(args: readonly string[]): number {
  const hexArg = flagValue(args, "--hex");
  const fileArg = flagValue(args, "--file");
  const elfArg = flagValue(args, "--elf");
  const peArg = flagValue(args, "--pe");
  const machoArg = flagValue(args, "--macho");
  const archArg = flagValue(args, "--arch");
  const symbolArg = flagValue(args, "--symbol");
  const symbolVaArg = flagValue(args, "--symbol-va");
  const abiArg = flagValue(args, "--abi");
  const signatureArg = flagValue(args, "--signature");
  const callerStackBytesArg = flagValue(args, "--caller-stack-bytes");
  const callsArg = flagValue(args, "--calls");
  const elfCallsArg = flagValue(args, "--elf-calls");
  const callerVaArg = flagValue(args, "--caller-va");
  const targetArg = flagValue(args, "--target");
  const profileArg = flagValue(args, "--profile");
  const maxLeafBytesArg = flagValue(args, "--max-leaf-bytes");
  const contractArg = flagValue(args, "--contract");
  const rodataHexArg = flagValue(args, "--rodata-hex");
  const rodataVaArg = flagValue(args, "--rodata-va");
  const codeVaArg = flagValue(args, "--code-va");

  const inputCount =
    (hexArg !== null ? 1 : 0) +
    (fileArg !== null ? 1 : 0) +
    (elfArg !== null ? 1 : 0) +
    (peArg !== null ? 1 : 0) +
    (machoArg !== null ? 1 : 0);
  if (inputCount > 1) {
    return usageError("pass only one of --hex, --file, --elf, --pe, or --macho");
  }
  if (inputCount === 0) {
    return usageError("verify-leaf needs --hex \"<bytes>\", --file <path>, --elf <path> --symbol <name>, --pe <path> --symbol <name>, or --macho <path> --symbol <name>");
  }
  if (elfArg === null && peArg === null && machoArg === null && (symbolArg !== null || symbolVaArg !== null)) {
    return usageError("--symbol and --symbol-va require --elf <path>, --pe <path>, or --macho <path>");
  }
  if (archArg !== null && machoArg === null) {
    return usageError("--arch is only supported with --macho");
  }
  if (elfCallsArg !== null) {
    if (elfArg === null) {
      return usageError("--elf-calls requires --elf <path> --symbol <name>");
    }
    if (callsArg !== null) {
      return usageError("--elf-calls cannot be combined with --calls");
    }
  }

  let resolvedSymbol: ResolvedElfSymbol | null = null;
  let resolvedElfBytes: Uint8Array | null = null;
  let resolvedParsedElf: ParsedForeignElf | null = null;
  let resolvedPeSymbol: ResolvedPeSymbol | null = null;
  let resolvedParsedPe: ParsedForeignPe | null = null;
  let resolvedMachOSymbol: ResolvedMachOSymbol | null = null;
  let resolvedParsedMachO: ParsedForeignMachO | null = null;
  if (elfArg !== null) {
    const res = resolveForeignSymbolFromFlags(elfArg, symbolArg, symbolVaArg, targetArg);
    if (res.ok === false) return res.status;
    resolvedSymbol = res.resolved;
    resolvedElfBytes = res.elfBytes;
    resolvedParsedElf = res.parsedElf;
  } else if (machoArg !== null) {
    if (symbolArg === null || symbolArg.length === 0) {
      return usageError("verify-leaf --macho requires --symbol <name>");
    }
    let machoArch: ForeignMachOArchSelector | null = null;
    if (archArg !== null) {
      const norm = normalizeMachOArchSelector(archArg);
      if (norm === null) return usageError(`invalid --arch "${archArg}" (expected x86_64 or arm64)`);
      machoArch = norm;
    }
    let symbolVa: number | null = null;
    if (symbolVaArg !== null) {
      const n = parseNonNegativeInt(symbolVaArg);
      if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
      symbolVa = n;
    }
    const read = readForeignMachOFileBounded(machoArg, MAX_FOREIGN_FAT_MACHO_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: "macho-too-large",
            message: `${machoArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_FAT_MACHO_BYTES)}-byte limit`,
          }) + "\n",
        );
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsedM = parseForeignMachO(read.bytes, { arch: machoArch });
    if (parsedM.ok === false) {
      process.stdout.write(JSON.stringify(parsedM, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    if (targetArg !== null && targetArg !== parsedM.macho.target && targetArg !== parsedM.macho.arch_id) {
      return usageError(`--target "${targetArg}" conflicts with Mach-O target "${parsedM.macho.target}"`);
    }
    const symM = resolveMachOSymbol(read.bytes, parsedM.macho, symbolArg, symbolVa);
    if (symM.ok === false) {
      process.stdout.write(JSON.stringify(symM, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    resolvedMachOSymbol = symM;
    resolvedParsedMachO = parsedM.macho;
  } else if (peArg !== null) {
    if (symbolArg === null || symbolArg.length === 0) {
      return usageError("verify-leaf --pe requires --symbol <name>");
    }
    let symbolVa: number | null = null;
    if (symbolVaArg !== null) {
      const n = parseNonNegativeInt(symbolVaArg);
      if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
      symbolVa = n;
    }
    const read = readForeignPeFileBounded(peArg, MAX_FOREIGN_PE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: "pe-too-large",
            message: `${peArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
          }) + "\n",
        );
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsedP = parseForeignPe(read.bytes);
    if (parsedP.ok === false) {
      process.stdout.write(JSON.stringify(parsedP, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    if (targetArg !== null && targetArg !== parsedP.pe.target && targetArg !== parsedP.pe.arch_id) {
      return usageError(`--target "${targetArg}" conflicts with PE target "${parsedP.pe.target}"`);
    }
    const symP = resolvePeSymbol(read.bytes, parsedP.pe, symbolArg, symbolVa);
    if (symP.ok === false) {
      process.stdout.write(JSON.stringify(symP, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    resolvedPeSymbol = symP;
    resolvedParsedPe = parsedP.pe;
  }

  const effectiveTargetArg =
    resolvedMachOSymbol !== null && targetArg === resolvedMachOSymbol.target
      ? resolvedMachOSymbol.arch_id
      : resolvedPeSymbol !== null && targetArg === resolvedPeSymbol.target
        ? resolvedPeSymbol.arch_id
        : targetArg;
  const target =
    effectiveTargetArg ??
    (resolvedSymbol !== null
      ? resolvedSymbol.target
      : resolvedMachOSymbol !== null
        ? resolvedMachOSymbol.arch_id
        : resolvedPeSymbol !== null
          ? resolvedPeSymbol.arch_id
          : TARGET);
  if (isKnownTarget(target) === false) {
    return usageError(`unknown target "${target}"; known targets are ${KNOWN_TARGETS.join(", ")}`);
  }

  if (isWasmTarget(target)) {
    const abi = profileArg ?? (defaultAbiForTarget(target) ?? "");
    const checked = validateWasmTargetAndAbi(target, abi);
    if (checked.ok === false) {
      return usageError(checked.message);
    }
    let text = hexArg ?? "";
    if (fileArg !== null) {
      try {
        text = readFileSync(fileArg, "utf8");
      } catch (error) {
        return usageError(`cannot read ${fileArg}: ${(error as Error).message}`);
      }
    }
    const parsed = parseHexInput(text);
    if (parsed.ok === false) {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: parsed.error.code,
            message: parsed.error.message,
            line: parsed.error.line,
          },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    if (parsed.bytes.length > checked.profile.maxSlotBytes) {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: "capacity-overflow",
            target,
            profile: checked.profile.id,
            message:
              `leaf is ${String(parsed.bytes.length)} bytes, past the ${String(checked.profile.maxSlotBytes)}-byte slot ` +
              `profile ${checked.profile.id} reserves`,
          },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    process.stdout.write(
      JSON.stringify(
        {
          ok: false,
          code: "target-not-implemented",
          target,
          profile: checked.profile.id,
          message: `verifier for target ${target} is not implemented in this build`,
        },
        null,
        2,
      ) + "\n",
    );
    return EXIT_REJECTED;
  }

  const arch = archById(target) ?? DEFAULT_ARCH;
  let profile: LeafProfile = defaultProfileForArch(arch);
  if (profileArg !== null) {
    const wasmProfile = wasmProfileById(profileArg);
    if (wasmProfile !== null) {
      return usageError(`profile "${profileArg}" belongs to target ${wasmProfile.target}, not ${target}`);
    }
    const resolved = profileByIdForArch(arch, profileArg);
    if (resolved === null) {
      for (const otherId of SUPPORTED_ARCHS) {
        if (otherId === arch.id) continue;
        const otherArch = archById(otherId);
        if (otherArch !== null && profileByIdForArch(otherArch, profileArg) !== null) {
          return usageError(`profile "${profileArg}" belongs to target ${otherId}, not ${target}`);
        }
      }
      const known =
        arch.id === "linux-aarch64"
          ? "zerolang-leaf-arm64-v1, zerolang-func-arm64-v2, zerolang-stream-arm64-v1, zerolang-neon-arm64-v1, zerolang-neon-arm64-v2, zerolang-module-arm64-v1"
          : "zerolang-leaf-v1, zerolang-func-v2, zerolang-func-v3, zerolang-stream-v1, zerolang-simd-v1, zerolang-simd-v2, zerolang-module-v1, zerolang-sse4-v1, zerolang-sse4-v2, zerolang-avx2-v1, zerolang-avx2-v2, zerolang-avx512-v1, zerolang-avx512-v2, zerolang-kernel-avx512-v1, zerolang-kernel-avx512-v2";
      return usageError(`unknown profile "${profileArg}"; known profiles are ${known}`);
    }
    profile = resolved;
  }
  if (maxLeafBytesArg !== null) {
    const parsedMax = parseNonNegativeInt(maxLeafBytesArg);
    if (parsedMax === null || parsedMax < 1 || parsedMax > MAX_FOREIGN_LEAF_BYTES) {
      return usageError(
        `--max-leaf-bytes must be an integer between 1 and ${String(MAX_FOREIGN_LEAF_BYTES)}`,
      );
    }
    profile = { ...profile, maxLeafBytes: parsedMax };
  }

  let bytesToVerify: readonly number[];
  let sourceLines: readonly HexLine[] | null = null;
  let wordOrder: WordOrder = "bytes";
  let text = hexArg ?? "";

  if (resolvedSymbol !== null) {
    bytesToVerify = resolvedSymbol.codeBytes;
  } else if (resolvedMachOSymbol !== null) {
    bytesToVerify = resolvedMachOSymbol.bytes;
  } else if (resolvedPeSymbol !== null) {
    bytesToVerify = resolvedPeSymbol.bytes;
  } else {
    if (fileArg !== null) {
      try {
        text = readFileSync(fileArg, "utf8");
      } catch (error) {
        return usageError(`cannot read ${fileArg}: ${(error as Error).message}`);
      }
    }

    const parsed = parseHexInput(text);
    if (parsed.ok === false) {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: parsed.error.code,
            message: parsed.error.message,
            line: parsed.error.line,
          },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    bytesToVerify = parsed.bytes;
    sourceLines = parsed.lines;
    wordOrder = parsed.wordOrder;
  }

  let callerVa: number | null =
    resolvedSymbol !== null
      ? resolvedSymbol.vaddr
      : resolvedMachOSymbol !== null
        ? resolvedMachOSymbol.symbol.vaddr
        : resolvedPeSymbol !== null
          ? resolvedPeSymbol.symbol.vaddr
          : null;
  if (callerVaArg !== null) {
    callerVa = parseNonNegativeInt(callerVaArg);
    if (callerVa === null) {
      return usageError(`invalid --caller-va value: ${callerVaArg}`);
    }
  }
  let callCtx: CallContext | null = null;
  if (callsArg !== null) {
    const resolved = callContextOf(callsArg, callerVa);
    if (typeof resolved === "number") return resolved;
    callCtx = resolved;
  }

  let contract: RoutineContract | null = null;
  let contractSha256: string | null = null;
  if (contractArg !== null) {
    const resolved = contractOf(contractArg);
    if (typeof resolved === "number") return resolved;
    contract = resolved;
    const rawContract = readContractText(contractArg);
    if (typeof rawContract === "number") return rawContract;
    contractSha256 = sha256TextHex(rawContract);
  }

  let jumpTableCtx: JumpTableContext | null = null;
  if (rodataHexArg !== null || rodataVaArg !== null || codeVaArg !== null) {
    if (resolvedSymbol !== null) {
      return usageError("--rodata-hex, --rodata-va, and --code-va cannot be used with --elf; read-only regions come from PT_LOAD");
    }
    if (rodataHexArg === null || rodataVaArg === null) {
      return usageError("constant jump-table verification requires both --rodata-hex and --rodata-va");
    }
    const roParsed = parseHexInput(rodataHexArg);
    if (roParsed.ok === false) {
      return usageError(`invalid --rodata-hex: ${roParsed.error.message}`);
    }
    const roVa = parseNonNegativeInt(rodataVaArg);
    if (roVa === null) {
      return usageError(`invalid --rodata-va value: ${rodataVaArg}`);
    }
    const cVa = codeVaArg !== null ? parseNonNegativeInt(codeVaArg) : (callerVa ?? 0);
    if (cVa === null) {
      return usageError(`invalid --code-va value: ${codeVaArg}`);
    }
    jumpTableCtx = { codeVa: cVa, roRegions: [{ va: roVa, bytes: roParsed.bytes }] };
  } else if (resolvedSymbol !== null) {
    jumpTableCtx = {
      codeVa: resolvedSymbol.vaddr,
      roRegions: resolvedSymbol.roRegions,
      isPie: resolvedSymbol.elfType === "ET_DYN",
    };
  }

  let abiCtx: ForeignAbiVerifyContext | null = null;
  let effectiveAbiId: string = profile.abi;
  let effectiveSignatureId: string | null = null;
  let effectiveCallerStackBytes = 0;
  if (abiArg !== null || signatureArg !== null || callerStackBytesArg !== null) {
    let parsedCallerStack = 0;
    if (callerStackBytesArg !== null) {
      const n = parseNonNegativeInt(callerStackBytesArg);
      if (n === null) {
        return usageError(`invalid --caller-stack-bytes value: ${callerStackBytesArg}`);
      }
      parsedCallerStack = n;
    }
    if (target !== "linux-x86_64" && target !== "linux-aarch64") {
      return usageError(`--abi / --signature / --caller-stack-bytes require linux-x86_64 or linux-aarch64 target`);
    }
    const resolvedAbi = resolveForeignAbiContext({
      abi: abiArg,
      target,
      signature: signatureArg,
      callerStackBytes: parsedCallerStack,
      profile,
      hasExplicitContract: contract !== null,
    });
    if (resolvedAbi.ok === false) {
      return usageError(resolvedAbi.message);
    }
    abiCtx = resolvedAbi.verifyCtx;
    effectiveAbiId = resolvedAbi.spec.id;
    effectiveSignatureId = resolvedAbi.signatureId;
    effectiveCallerStackBytes = resolvedAbi.callerStackBytes;
  }

  let pinnedCallTargets: PinnedElfCallTarget[] | null = null;
  if (elfCallsArg !== null && resolvedSymbol !== null && resolvedElfBytes !== null && resolvedParsedElf !== null) {
    const trimmed = elfCallsArg.trim();
    if (trimmed.length === 0) {
      return usageError("--elf-calls must be \"auto\" or a comma-separated list of symbol names");
    }
    const mode: "auto" | string[] =
      trimmed === "auto"
        ? "auto"
        : trimmed
            .split(",")
            .map((s) => s.trim())
            .filter((s) => s.length > 0);
    if (mode !== "auto" && mode.length === 0) {
      return usageError("--elf-calls must list at least one symbol name or \"auto\"");
    }
    const builtTable = buildPinnedElfCallTable(resolvedElfBytes, resolvedParsedElf, resolvedSymbol, {
      mode,
      profile,
      arch,
      abiCtx,
    });
    if (builtTable.ok === false) {
      process.stdout.write(
        JSON.stringify({ ok: false, code: builtTable.code, message: builtTable.message }, null, 2) + "\n",
      );
      return EXIT_REJECTED;
    }
    callCtx = builtTable.callCtx;
    pinnedCallTargets = builtTable.pinnedTargets;
  }

  const leafCacheDirArg = flagValue(args, "--cache-dir");
  const leafFull = args.indexOf("--full") >= 0;
  const useSecondChecker = args.indexOf("--second-checker") >= 0;
  // Bypass the disk verify cache whenever --max-leaf-bytes overrides the frozen profile cap,
  // --elf-calls constructs a dynamic pinned call table, or --second-checker requests fresh
  // independent raw-byte replay.
  const leafVerifyCache =
    maxLeafBytesArg !== null || elfCallsArg !== null || useSecondChecker
      ? null
      : createVerifyCacheCapability({
          command: "verify-leaf",
          full: leafFull,
          cacheDir: leafCacheDirArg,
          toolVersion: VERSION,
        });
  let result: VerifyResult;
  try {
    result = verifyLeaf(
      bytesToVerify,
      profile,
      callCtx,
      contract,
      sourceLines,
      wordOrder,
      null,
      jumpTableCtx,
      abiCtx,
      null,
      null,
      leafVerifyCache,
    );
  } finally {
    leafVerifyCache?.flush();
  }

  let secondCheckerSummary: {
    readonly checker_id: string;
    readonly accepted: boolean;
    readonly code: string;
    readonly insnCount: number;
    readonly reason: string | null;
    readonly statement_id: string;
  } | null = null;
  if (useSecondChecker) {
    if (arch.id !== "linux-x86_64" && arch.id !== "linux-aarch64") {
      result = {
        ...result,
        ok: false,
        code: "second-checker-unsupported-arch",
        message: `independent second spec checker supports linux-x86_64 and linux-aarch64, got '${arch.id}'`,
      };
    } else {
      const stmtId = createHash("sha256")
        .update(`zerolang-verify-leaf-v1\n${arch.id}\n${profile.id}\n${result.leaf.sha256}\n`, "utf8")
        .digest("hex");
      const sc: SpecSecondCheckResult = runSpecSecondChecker({
        arch: arch.id,
        bytes: bytesToVerify,
        statement_id: stmtId,
      });
      secondCheckerSummary = {
        checker_id: sc.verdict.checker_id,
        accepted: sc.verdict.accepted,
        code: sc.verdict.code,
        insnCount: sc.insnCount,
        reason: sc.reason,
        statement_id: sc.verdict.statement_id,
      };
      if (result.ok && !sc.verdict.accepted) {
        result = {
          ...result,
          ok: false,
          code: "second-checker-rejected",
          message: `independent second spec checker rejected leaf (${sc.verdict.code}): ${sc.reason ?? "refused"}`,
        };
      }
    }
  }
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;
  if (resolvedMachOSymbol !== null && resolvedParsedMachO !== null) {
    const machoProv = {
      macho_sha256: resolvedParsedMachO.macho_sha256,
      target: resolvedMachOSymbol.target,
      filetype: resolvedParsedMachO.filetype,
      symbol: resolvedMachOSymbol.symbol.name,
      vaddr: "0x" + resolvedMachOSymbol.symbol.vaddr.toString(16),
      file_offset: resolvedMachOSymbol.symbol.file_offset,
      size: resolvedMachOSymbol.bytes.length,
      code_sha256: resolvedMachOSymbol.code_sha256,
    };
    if (compact) {
      if (result.ok) {
        process.stdout.write(
          JSON.stringify({
            ok: true,
            code: result.code,
            bytes: result.leaf.bytes,
            profile: result.leaf.profile,
            instructions: result.instructions.length,
            macho_symbol: machoProv,
          }) + "\n",
        );
      } else {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: result.code,
            message: result.message,
            offset: result.offset,
            bytesHex: result.bytesHex,
            violatedInvariant: result.violatedInvariant,
            macho_symbol: machoProv,
          }) + "\n",
        );
      }
      return result.ok ? EXIT_OK : EXIT_REJECTED;
    }
    process.stdout.write(
      JSON.stringify({ ...result, macho_symbol: machoProv }, null, 2) + "\n",
    );
    return result.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (resolvedPeSymbol !== null && resolvedParsedPe !== null) {
    const peProv = {
      pe_sha256: resolvedParsedPe.pe_sha256,
      target: resolvedPeSymbol.target,
      kind: resolvedParsedPe.kind,
      symbol: resolvedPeSymbol.symbol.name,
      rva: "0x" + resolvedPeSymbol.symbol.rva.toString(16),
      vaddr: "0x" + resolvedPeSymbol.symbol.vaddr.toString(16),
      file_offset: resolvedPeSymbol.symbol.file_offset,
      size: resolvedPeSymbol.symbol.size,
      code_sha256: resolvedPeSymbol.code_sha256,
    };
    if (compact) {
      if (result.ok) {
        process.stdout.write(
          JSON.stringify({
            ok: true,
            code: result.code,
            bytes: result.leaf.bytes,
            profile: result.leaf.profile,
            instructions: result.instructions.length,
            pe_symbol: peProv,
          }) + "\n",
        );
      } else {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: result.code,
            message: result.message,
            offset: result.offset,
            bytesHex: result.bytesHex,
            violatedInvariant: result.violatedInvariant,
            pe_symbol: peProv,
          }) + "\n",
        );
      }
      return result.ok ? EXIT_OK : EXIT_REJECTED;
    }
    process.stdout.write(
      JSON.stringify({ ...result, pe_symbol: peProv }, null, 2) + "\n",
    );
    return result.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (resolvedSymbol !== null) {
    const { provenance } = buildSymbolSubjectAndProvenance(resolvedSymbol, {
      profileId: profile.id,
      abiId: effectiveAbiId,
      signatureId: effectiveSignatureId,
      callerStackBytes: effectiveCallerStackBytes,
      contractSha256,
    });
    if (compact) {
      if (result.ok) {
        process.stdout.write(
          JSON.stringify({
            ok: true,
            code: result.code,
            bytes: result.leaf.bytes,
            profile: result.leaf.profile,
            instructions: result.instructions.length,
            elf_symbol: provenance,
            ...(pinnedCallTargets !== null ? { pinned_call_targets: pinnedCallTargets } : {}),
            ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
          }) + "\n",
        );
      } else {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: result.code,
            message: result.message,
            offset: result.offset,
            bytesHex: result.bytesHex,
            violatedInvariant: result.violatedInvariant,
            elf_symbol: provenance,
            ...(pinnedCallTargets !== null ? { pinned_call_targets: pinnedCallTargets } : {}),
            ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
          }) + "\n",
        );
      }
      return result.ok ? EXIT_OK : EXIT_REJECTED;
    }
    process.stdout.write(
      JSON.stringify(
        {
          ...result,
          elf_symbol: provenance,
          ...(pinnedCallTargets !== null ? { pinned_call_targets: pinnedCallTargets } : {}),
          ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
        },
        null,
        2,
      ) + "\n",
    );
    return result.ok ? EXIT_OK : EXIT_REJECTED;
  }
  /* A hex file is a source with lines, so a refusal names the line, the label, and the
   * author comment it landed on. The verifier's own report is unchanged: the source JSON
   * is added beside it, never in place of it. */
  if (fileArg !== null) {
    const mapped = parseHexWithMap(text, fileArg);
    const source =
      mapped.ok === true && result.offset !== null ? sourceForOffset(mapped.map, result.offset) : null;
    if (compact) {
      if (result.ok) {
        process.stdout.write(
          JSON.stringify({
            ok: true,
            code: result.code,
            bytes: result.leaf.bytes,
            profile: result.leaf.profile,
            instructions: result.instructions.length,
            ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
          }) + "\n",
        );
      } else {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: result.code,
            message: result.message,
            offset: result.offset,
            bytesHex: result.bytesHex,
            violatedInvariant: result.violatedInvariant,
            source,
            ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
          }) + "\n",
        );
      }
      return result.ok ? EXIT_OK : EXIT_REJECTED;
    }
    process.stdout.write(
      JSON.stringify(
        {
          ...result,
          source,
          ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
        },
        null,
        2,
      ) + "\n",
    );
    return result.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (compact) {
    if (result.ok) {
      process.stdout.write(
        JSON.stringify({
          ok: true,
          code: result.code,
          bytes: result.leaf.bytes,
          profile: result.leaf.profile,
          instructions: result.instructions.length,
          ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
        }) + "\n",
      );
    } else {
      process.stdout.write(
        JSON.stringify({
          ok: false,
          code: result.code,
          message: result.message,
          offset: result.offset,
          bytesHex: result.bytesHex,
          violatedInvariant: result.violatedInvariant,
          ...(secondCheckerSummary !== null ? { second_checker: secondCheckerSummary } : {}),
        }) + "\n",
      );
    }
    return result.ok ? EXIT_OK : EXIT_REJECTED;
  }
  process.stdout.write(
    JSON.stringify(
      secondCheckerSummary !== null ? { ...result, second_checker: secondCheckerSummary } : result,
      null,
      2,
    ) + "\n",
  );
  return result.ok ? EXIT_OK : EXIT_REJECTED;
}

function inferContractCommand(args: readonly string[]): number {
  const hexArg = flagValue(args, "--hex");
  const fileArg = flagValue(args, "--file");
  const elfArg = flagValue(args, "--elf");
  const peArg = flagValue(args, "--pe");
  const machoArg = flagValue(args, "--macho");
  const archArg = flagValue(args, "--arch");
  const symbolArg = flagValue(args, "--symbol");
  const symbolVaArg = flagValue(args, "--symbol-va");
  const abiArg = flagValue(args, "--abi");
  const signatureArg = flagValue(args, "--signature");
  const callerStackBytesArg = flagValue(args, "--caller-stack-bytes");
  const targetArg = flagValue(args, "--target");
  const profileArg = flagValue(args, "--profile");
  const idArg = flagValue(args, "--id");
  const overridesArg = flagValue(args, "--overrides");
  const callsArg = flagValue(args, "--calls");
  const callerVaArg = flagValue(args, "--caller-va");

  const inputCount =
    (hexArg !== null ? 1 : 0) +
    (fileArg !== null ? 1 : 0) +
    (elfArg !== null ? 1 : 0) +
    (peArg !== null ? 1 : 0) +
    (machoArg !== null ? 1 : 0);
  if (inputCount > 1) {
    return usageError("pass only one of --hex, --file, --elf, --pe, or --macho");
  }
  if (inputCount === 0) {
    return usageError(
      "infer-contract needs --hex \"<bytes>\", --file <path>, --elf <path> --symbol <name>, --pe <path> --symbol <name>, or --macho <path> --symbol <name>",
    );
  }
  if (elfArg === null && peArg === null && machoArg === null && (symbolArg !== null || symbolVaArg !== null)) {
    return usageError("--symbol and --symbol-va require --elf <path>, --pe <path>, or --macho <path>");
  }
  if (archArg !== null && machoArg === null) {
    return usageError("--arch is only supported with --macho");
  }

  let resolvedSymbol: ResolvedElfSymbol | null = null;
  let resolvedPeSymbol: ResolvedPeSymbol | null = null;
  let resolvedParsedPe: ParsedForeignPe | null = null;
  let resolvedMachOSymbol: ResolvedMachOSymbol | null = null;
  let resolvedParsedMachO: ParsedForeignMachO | null = null;
  if (elfArg !== null) {
    const res = resolveForeignSymbolFromFlags(elfArg, symbolArg, symbolVaArg, targetArg);
    if (res.ok === false) return res.status;
    resolvedSymbol = res.resolved;
  } else if (peArg !== null) {
    if (symbolArg === null || symbolArg.length === 0) {
      return usageError("infer-contract --pe requires --symbol <name>");
    }
    let symbolVa: number | null = null;
    if (symbolVaArg !== null) {
      const n = parseNonNegativeInt(symbolVaArg);
      if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
      symbolVa = n;
    }
    const read = readForeignPeFileBounded(peArg, MAX_FOREIGN_PE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: "pe-too-large",
            message: `${peArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_PE_BYTES)}-byte limit`,
          }) + "\n",
        );
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsedP = parseForeignPe(read.bytes);
    if (parsedP.ok === false) {
      process.stdout.write(JSON.stringify(parsedP, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    if (targetArg !== null && targetArg !== parsedP.pe.target && targetArg !== parsedP.pe.arch_id) {
      return usageError(`--target "${targetArg}" conflicts with PE target "${parsedP.pe.target}"`);
    }
    const symP = resolvePeSymbol(read.bytes, parsedP.pe, symbolArg, symbolVa);
    if (symP.ok === false) {
      process.stdout.write(JSON.stringify(symP, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    const relocCheck = checkPeSymbolRelocationFree(parsedP.pe, symP.symbol);
    if (relocCheck.ok === false) {
      process.stdout.write(JSON.stringify(relocCheck, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    resolvedPeSymbol = symP;
    resolvedParsedPe = parsedP.pe;
  } else if (machoArg !== null) {
    if (symbolArg === null || symbolArg.length === 0) {
      return usageError("infer-contract --macho requires --symbol <name>");
    }
    let machoArch: ForeignMachOArchSelector | null = null;
    if (archArg !== null) {
      const norm = normalizeMachOArchSelector(archArg);
      if (norm === null) return usageError(`invalid --arch "${archArg}" (expected x86_64 or arm64)`);
      machoArch = norm;
    }
    let symbolVa: number | null = null;
    if (symbolVaArg !== null) {
      const n = parseNonNegativeInt(symbolVaArg);
      if (n === null) return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
      symbolVa = n;
    }
    const read = readForeignMachOFileBounded(machoArg, MAX_FOREIGN_FAT_MACHO_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        process.stdout.write(
          JSON.stringify({
            ok: false,
            code: "macho-too-large",
            message: `${machoArg} is ${String(read.size)} bytes, past the ${String(MAX_FOREIGN_FAT_MACHO_BYTES)}-byte limit`,
          }) + "\n",
        );
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const parsedM = parseForeignMachO(read.bytes, { arch: machoArch });
    if (parsedM.ok === false) {
      process.stdout.write(JSON.stringify(parsedM, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    if (targetArg !== null && targetArg !== parsedM.macho.target && targetArg !== parsedM.macho.arch_id) {
      return usageError(`--target "${targetArg}" conflicts with Mach-O target "${parsedM.macho.target}"`);
    }
    const symM = resolveMachOSymbol(read.bytes, parsedM.macho, symbolArg, symbolVa);
    if (symM.ok === false) {
      process.stdout.write(JSON.stringify(symM, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    const fixupCheck = checkMachOSymbolFixupFree(parsedM.macho, symM.symbol);
    if (fixupCheck.ok === false) {
      process.stdout.write(JSON.stringify(fixupCheck, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    resolvedMachOSymbol = symM;
    resolvedParsedMachO = parsedM.macho;
  }

  const effectiveTargetArg =
    resolvedMachOSymbol !== null && targetArg === resolvedMachOSymbol.target
      ? resolvedMachOSymbol.arch_id
      : resolvedPeSymbol !== null && targetArg === resolvedPeSymbol.target
        ? resolvedPeSymbol.arch_id
        : targetArg;
  const target =
    effectiveTargetArg ??
    (resolvedSymbol !== null
      ? resolvedSymbol.target
      : resolvedMachOSymbol !== null
        ? resolvedMachOSymbol.arch_id
        : resolvedPeSymbol !== null
          ? resolvedPeSymbol.arch_id
          : TARGET);
  if (isKnownTarget(target) === false || isWasmTarget(target)) {
    return usageError(`infer-contract does not support target "${target}"`);
  }
  const arch = archById(target) ?? DEFAULT_ARCH;
  let profile: LeafProfile = defaultProfileForArch(arch);
  if (profileArg !== null) {
    const resolved = profileByIdForArch(arch, profileArg);
    if (resolved === null) {
      return usageError(`unknown profile "${profileArg}" for target ${target}`);
    }
    profile = resolved;
  }

  let bytesToInfer: readonly number[];
  if (resolvedSymbol !== null) {
    bytesToInfer = resolvedSymbol.codeBytes;
  } else if (resolvedMachOSymbol !== null) {
    bytesToInfer = resolvedMachOSymbol.bytes;
  } else if (resolvedPeSymbol !== null) {
    bytesToInfer = resolvedPeSymbol.bytes;
  } else {
    let text = hexArg ?? "";
    if (fileArg !== null) {
      const read = readRegularTextFileBounded(fileArg, MAX_CONTRACT_BYTES);
      if (read.ok === false) {
        return usageError(
          read.kind === "too-large"
            ? `hex file ${fileArg} is ${String(read.size)} bytes, past the ${String(MAX_CONTRACT_BYTES)}-byte limit`
            : read.detail,
        );
      }
      text = read.text;
    }
    const parsed = parseHexInput(text);
    if (parsed.ok === false) {
      process.stdout.write(
        JSON.stringify(
          { ok: false, code: parsed.error.code, message: parsed.error.message, line: parsed.error.line },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    bytesToInfer = parsed.bytes;
  }

  let callerVa: number | null =
    resolvedSymbol !== null
      ? resolvedSymbol.vaddr
      : resolvedMachOSymbol !== null
        ? resolvedMachOSymbol.symbol.vaddr
        : resolvedPeSymbol !== null
          ? resolvedPeSymbol.symbol.vaddr
          : null;
  if (callerVaArg !== null) {
    callerVa = parseNonNegativeInt(callerVaArg);
    if (callerVa === null) {
      return usageError(`invalid --caller-va value: ${callerVaArg}`);
    }
  }
  let callCtx: CallContext | null = null;
  if (callsArg !== null) {
    const resolved = callContextOf(callsArg, callerVa);
    if (typeof resolved === "number") return resolved;
    callCtx = resolved;
  }

  let overrides: ContractOverrides | null = null;
  if (overridesArg !== null) {
    const ovRead = readRegularTextFileBounded(overridesArg, MAX_CONTRACT_BYTES);
    if (ovRead.ok === false) {
      return usageError(
        ovRead.kind === "too-large"
          ? `overrides file ${overridesArg} is ${String(ovRead.size)} bytes, past the ${String(MAX_CONTRACT_BYTES)}-byte limit`
          : ovRead.detail,
      );
    }
    const ovJson = parseJson(ovRead.text);
    if (ovJson.ok === false) {
      return usageError(`invalid JSON in ${overridesArg}: ${ovJson.message}`);
    }
    const parsedOv = parseContractOverrides(ovJson.value);
    if (parsedOv.ok === false) {
      return usageError(`invalid overrides in ${overridesArg}: ${parsedOv.message}`);
    }
    overrides = parsedOv.overrides;
  }

  // Enforce native ABI rules fail-closed for PE and Mach-O inputs:
  if (resolvedPeSymbol !== null) {
    const requiredPeAbi = resolvedPeSymbol.target === "win32-aarch64" ? "aapcs64" : "win64";
    if (abiArg !== null && abiArg !== requiredPeAbi) {
      return usageError(`infer-contract --pe on ${resolvedPeSymbol.target} requires --abi ${requiredPeAbi} (got "${abiArg}")`);
    }
  }
  if (resolvedMachOSymbol !== null) {
    const requiredMachOAbi = resolvedMachOSymbol.target === "darwin-aarch64" ? "aapcs64" : "sysv";
    if (abiArg !== null && abiArg !== requiredMachOAbi) {
      return usageError(`infer-contract --macho on ${resolvedMachOSymbol.target} requires --abi ${requiredMachOAbi} (got "${abiArg}")`);
    }
  }
  const effectiveInferAbiArg =
    abiArg !== null
      ? abiArg
      : resolvedPeSymbol !== null
        ? (resolvedPeSymbol.target === "win32-aarch64" ? "aapcs64" : "win64")
        : resolvedMachOSymbol !== null
          ? (resolvedMachOSymbol.target === "darwin-aarch64" ? "aapcs64" : "sysv")
          : null;

  let abiCtx: ForeignAbiVerifyContext | null = null;
  let effectiveAbiId: string = profile.abi;
  let effectiveSignatureId: string | null = null;
  let effectiveCallerStackBytes = 0;
  if (effectiveInferAbiArg !== null || signatureArg !== null || callerStackBytesArg !== null) {
    let parsedCallerStack = 0;
    if (callerStackBytesArg !== null) {
      const n = parseNonNegativeInt(callerStackBytesArg);
      if (n === null) {
        return usageError(`invalid --caller-stack-bytes value: ${callerStackBytesArg}`);
      }
      parsedCallerStack = n;
    }
    if (target !== "linux-x86_64" && target !== "linux-aarch64") {
      return usageError(`--abi / --signature / --caller-stack-bytes require linux-x86_64 or linux-aarch64 target`);
    }
    const resolvedAbi = resolveForeignAbiContext({
      abi: effectiveInferAbiArg,
      target,
      signature: signatureArg,
      callerStackBytes: parsedCallerStack,
      profile,
      hasExplicitContract: false,
    });
    if (resolvedAbi.ok === false) {
      return usageError(resolvedAbi.message);
    }
    abiCtx = resolvedAbi.verifyCtx;
    effectiveAbiId = resolvedAbi.spec.id;
    effectiveSignatureId = resolvedAbi.signatureId;
    effectiveCallerStackBytes = resolvedAbi.callerStackBytes;
  }

  const elfJumpTableCtx: JumpTableContext | null =
    resolvedSymbol !== null
      ? {
          codeVa: resolvedSymbol.vaddr,
          roRegions: resolvedSymbol.roRegions,
          isPie: resolvedSymbol.elfType === "ET_DYN",
        }
      : null;

  const inferred = inferContract(bytesToInfer, {
    id: idArg ?? undefined,
    profile,
    callCtx,
    overrides,
    jumpTableCtx: elfJumpTableCtx,
    abiCtx,
  });
  if (resolvedPeSymbol !== null && resolvedParsedPe !== null) {
    const peProv = {
      pe_sha256: resolvedParsedPe.pe_sha256,
      target: resolvedPeSymbol.target,
      kind: resolvedParsedPe.kind,
      symbol: resolvedPeSymbol.symbol.name,
      rva: "0x" + resolvedPeSymbol.symbol.rva.toString(16),
      vaddr: "0x" + resolvedPeSymbol.symbol.vaddr.toString(16),
      file_offset: resolvedPeSymbol.symbol.file_offset,
      size: resolvedPeSymbol.bytes.length,
      code_sha256: resolvedPeSymbol.code_sha256,
      abi: effectiveAbiId,
      signature: effectiveSignatureId,
    };
    process.stdout.write(JSON.stringify({ ...inferred, pe_symbol: peProv }, null, 2) + "\n");
    return inferred.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (resolvedMachOSymbol !== null && resolvedParsedMachO !== null) {
    const machoProv = {
      macho_sha256: resolvedParsedMachO.macho_sha256,
      target: resolvedMachOSymbol.target,
      filetype: resolvedParsedMachO.filetype,
      symbol: resolvedMachOSymbol.symbol.name,
      vaddr: "0x" + resolvedMachOSymbol.symbol.vaddr.toString(16),
      file_offset: resolvedMachOSymbol.symbol.file_offset,
      size: resolvedMachOSymbol.bytes.length,
      code_sha256: resolvedMachOSymbol.code_sha256,
      abi: effectiveAbiId,
      signature: effectiveSignatureId,
    };
    process.stdout.write(JSON.stringify({ ...inferred, macho_symbol: machoProv }, null, 2) + "\n");
    return inferred.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (resolvedSymbol !== null) {
    const { provenance } = buildSymbolSubjectAndProvenance(resolvedSymbol, {
      profileId: profile.id,
      abiId: effectiveAbiId,
      signatureId: effectiveSignatureId,
      callerStackBytes: effectiveCallerStackBytes,
    });
    process.stdout.write(JSON.stringify({ ...inferred, elf_symbol: provenance }, null, 2) + "\n");
    return inferred.ok ? EXIT_OK : EXIT_REJECTED;
  }
  process.stdout.write(JSON.stringify(inferred, null, 2) + "\n");
  return inferred.ok ? EXIT_OK : EXIT_REJECTED;
}

/**
 * `zero verify-elf`: the whole-image ELF64 verifier. It reads the image and the project's
 * ranges, and prints the verifier's own report. It runs nothing.
 */

const ELF_OPEN_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;

type ElfFileRead =
  | { ok: true; bytes: number[] }
  | { ok: false; kind: "unreadable"; detail: string }
  | { ok: false; kind: "too-large"; size: number };

/**
 * Opens an ELF path non-blocking, refuses non-regular files, checks `fstat` size before
 * allocating, and reads at most `maxBytes + 1` bytes.
 */
function readElfFileBounded(path: string, maxBytes: number = MAX_IMAGE_BYTES): ElfFileRead {
  let fd = -1;
  try {
    fd = openSync(path, ELF_OPEN_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: not a regular file` };
    }
    if (stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    const limit = maxBytes + 1;
    const chunk = Buffer.alloc(65536);
    const parts: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < chunk.length ? remaining : chunk.length;
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      parts.push(Buffer.from(chunk.subarray(0, n)));
      total += n;
    }
    if (total > maxBytes) {
      return { ok: false, kind: "too-large", size: total };
    }
    const joined = Buffer.concat(parts, total);
    const out = new Array<number>(joined.length);
    for (let i = 0; i < joined.length; i++) {
      out[i] = joined[i] as number;
    }
    return { ok: true, bytes: out };
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  } finally {
    closeSync(fd);
  }
}

const MAX_ELF_HEX_SOURCE_BYTES = 4 * MAX_IMAGE_BYTES;
const MAX_HARDENING_HEX_SOURCE_BYTES = 16 * 1024 * 1024;
const MAX_INDIRECT_TARGETS = 1024;
const ELF_HEX_OPEN_FLAGS: number = ELF_OPEN_FLAGS | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW);

function readHexFileBoundedForElf(
  path: string,
  maxHexSourceBytes: number = MAX_ELF_HEX_SOURCE_BYTES,
): { ok: true; text: string } | { ok: false; detail: string } {
  if (path.length === 0 || path.indexOf("\0") >= 0) {
    return { ok: false, detail: `invalid path "${path}"` };
  }
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, detail: `cannot read ${path}: symbolic link refused` };
      }
    } catch {
      return { ok: false, detail: `cannot read ${path}` };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, ELF_HEX_OPEN_FLAGS);
  } catch {
    return { ok: false, detail: `cannot read ${path} (missing, unreadable, or symlink)` };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, detail: `${path} is not a regular file` };
    }
    if (stat.size > maxHexSourceBytes) {
      return { ok: false, detail: `${path} (${String(stat.size)} bytes) exceeds ${String(maxHexSourceBytes)}-byte bound` };
    }
    const limit = maxHexSourceBytes + 1;
    const chunk = Buffer.alloc(65536);
    const parts: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < chunk.length ? remaining : chunk.length;
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      parts.push(Buffer.from(chunk.subarray(0, n)));
      total += n;
    }
    if (total > maxHexSourceBytes) {
      return { ok: false, detail: `${path} exceeds ${String(maxHexSourceBytes)}-byte bound` };
    }
    return { ok: true, text: Buffer.concat(parts, total).toString("utf8") };
  } catch {
    return { ok: false, detail: `cannot read ${path}` };
  } finally {
    closeSync(fd);
  }
}

function parseNonNegInt(raw: string): number | null {
  const hex = raw.startsWith("0x") || raw.startsWith("0X");
  const digits = hex ? raw.slice(2) : raw;
  if (digits.length === 0) return null;
  if (hex ? /^[0-9a-fA-F]+$/.test(digits) === false : /^[0-9]+$/.test(digits) === false) {
    return null;
  }
  const value = parseInt(digits, hex ? 16 : 10);
  if (!Number.isSafeInteger(value) || value < 0) return null;
  return value;
}

type ElfRawRead =
  | { ok: true; bytes: Uint8Array }
  | { ok: false; kind: "too-large"; size: number }
  | { ok: false; kind: "unreadable"; detail: string };

function readElfRawBounded(path: string, maxBytes: number): ElfRawRead {
  if (path.length === 0 || path.indexOf("\0") >= 0) {
    return { ok: false, kind: "unreadable", detail: `invalid path "${path}"` };
  }
  let fd = -1;
  try {
    fd = openSync(path, ELF_HEX_OPEN_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: not a regular file` };
    }
    if (stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    let cap = Math.min(maxBytes, 65536);
    let out = new Uint8Array(cap);
    let total = 0;
    const probe = Buffer.alloc(1);
    while (true) {
      if (total === out.length) {
        if (total >= maxBytes) {
          const extra = readSync(fd, probe, 0, 1, null);
          if (extra > 0) {
            return { ok: false, kind: "too-large", size: total + 1 };
          }
          break;
        }
        const nextCap = Math.min(maxBytes, Math.max(cap * 2, cap + 65536));
        const grown = new Uint8Array(nextCap);
        grown.set(out.subarray(0, total));
        out = grown;
        cap = nextCap;
      }
      const n = readSync(fd, out, total, out.length - total, null);
      if (n <= 0) break;
      total += n;
    }
    return { ok: true, bytes: out.subarray(0, total) };
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  } finally {
    closeSync(fd);
  }
}

function verifyElfCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const fileArg = flagValue(args, "--file");
  const projectArg = flagValue(args, "--project");
  const layoutArg = flagValue(args, "--layout");
  const targetArg = flagValue(args, "--target");
  const profileArg = flagValue(args, "--profile");
  const allowSyscallsArg = flagValue(args, "--allow-syscalls");
  const maxBssArg = flagValue(args, "--max-bss-bytes");
  const maxImageArg = flagValue(args, "--max-image-bytes");
  const cetArg = flagValue(args, "--cet");
  const btiPacArg = flagValue(args, "--bti-pac");
  const indirectArg = flagValue(args, "--indirect-targets");
  const requireGuardGaps = args.indexOf("--require-guard-gaps") >= 0;
  if (elfArg === null && fileArg === null) {
    return usageError("verify-elf needs --elf <path> or --file <path.hex>");
  }
  if (elfArg !== null && fileArg !== null) {
    return usageError("verify-elf accepts either --elf <path> or --file <path.hex>, not both");
  }
  if (projectArg !== null && (targetArg !== null || profileArg !== null || allowSyscallsArg !== null)) {
    return usageError("verify-elf: --target, --profile, and --allow-syscalls cannot be combined with --project");
  }
  let layout: ElfLayout = projectArg !== null ? "envelope" : "standalone";
  if (layoutArg !== null) {
    if (layoutArg !== "envelope" && layoutArg !== "standalone" && layoutArg !== "hardening") {
      return usageError(`unknown --layout "${layoutArg}"; expected "envelope", "standalone", or "hardening"`);
    }
    if (projectArg === null && layoutArg === "envelope") {
      return usageError("verify-elf --layout envelope requires --project <dir>");
    }
    if (projectArg !== null && layoutArg === "hardening") {
      return usageError("verify-elf --layout hardening cannot be combined with --project");
    }
    layout = layoutArg;
  }
  let maxImageBytes: number = layout === "hardening" ? MAX_HARDENING_IMAGE_BYTES : MAX_IMAGE_BYTES;
  if (maxImageArg !== null) {
    const parsedMax = parseMaxImageBytes(maxImageArg);
    if (parsedMax === null) {
      return usageError(MAX_IMAGE_BYTES_USAGE);
    }
    maxImageBytes = parsedMax;
  }
  let maxBssBytes: number | undefined = undefined;
  if (maxBssArg !== null) {
    const parsedBss = parseNonNegInt(maxBssArg);
    if (parsedBss === null || parsedBss < MAX_IMAGE_BYTES || parsedBss > MAX_BSS_BYTES) {
      return usageError(
        `--max-bss-bytes must be an integer between ${String(MAX_IMAGE_BYTES)} and ${String(MAX_BSS_BYTES)}`,
      );
    }
    maxBssBytes = parsedBss;
  }
  let cet: ElfCetPolicy = "optional";
  if (cetArg !== null) {
    if (cetArg !== "optional" && cetArg !== "required") {
      return usageError(`unknown --cet "${cetArg}"; expected "optional" or "required"`);
    }
    cet = cetArg;
  }
  let btiPac: ElfCetPolicy = "optional";
  if (btiPacArg !== null) {
    if (btiPacArg !== "optional" && btiPacArg !== "required") {
      return usageError(`unknown --bti-pac "${btiPacArg}"; expected "optional" or "required"`);
    }
    btiPac = btiPacArg;
  }
  const indirectTargets: number[] = [];
  if (indirectArg !== null && indirectArg.trim().length > 0) {
    const parts = indirectArg.split(",");
    if (parts.length > MAX_INDIRECT_TARGETS) {
      return usageError(
        `--indirect-targets lists ${String(parts.length)} entries, past the ${String(MAX_INDIRECT_TARGETS)}-entry bound`,
      );
    }
    for (let i = 0; i < parts.length; i++) {
      const token = (parts[i] as string).trim();
      const parsedVa = parseNonNegInt(token);
      if (parsedVa === null) {
        return usageError(`invalid --indirect-targets entry "${token}"`);
      }
      indirectTargets.push(parsedVa);
    }
  }

  if (layout === "hardening") {
    if (profileArg !== null) {
      return usageError("--profile is not supported with --layout hardening");
    }
    if (allowSyscallsArg !== null) {
      return usageError("--allow-syscalls is not supported with --layout hardening");
    }
    if (maxBssArg !== null) {
      return usageError("--max-bss-bytes is not supported with --layout hardening");
    }
    if (indirectArg !== null) {
      return usageError("--indirect-targets is not supported with --layout hardening");
    }
    if (targetArg !== null && targetArg !== "linux-x86_64" && targetArg !== "linux-aarch64") {
      return usageError(`unknown --target "${targetArg}" for --layout hardening; expected "linux-x86_64" or "linux-aarch64"`);
    }
    let rawBytes: Uint8Array;
    if (fileArg !== null) {
      const hexBound = Math.min(4 * maxImageBytes, MAX_HARDENING_HEX_SOURCE_BYTES);
      const textRes = readHexFileBoundedForElf(fileArg, hexBound);
      if (textRes.ok === false) return usageError(textRes.detail);
      const packedHex = packHexFast(textRes.text, maxImageBytes, maxImageBytes);
      if (packedHex.ok === false) return usageError(`${fileArg}: ${packedHex.error.message}`);
      rawBytes = new Uint8Array(packedHex.buffer.buffer, packedHex.buffer.byteOffset, packedHex.buffer.byteLength);
    } else {
      const readRaw = readElfRawBounded(elfArg as string, maxImageBytes);
      if (readRaw.ok === false) {
        if (readRaw.kind === "unreadable") return usageError(readRaw.detail);
        const refused: ElfVerifyResult = {
          ok: false,
          code: "elf-layout",
          message: "the image is " + String(readRaw.size) + " bytes, past the " + String(maxImageBytes) + "-byte bound",
          offset: null,
          bytesHex: null,
          violatedInvariant: "image bound",
          whole_image_verified: false,
          elf: {
            bytes: readRaw.size,
            sha256: "",
            type: 0,
            machine: 0,
            entry: 0,
            segments: [],
            regions: [],
            envelope: { vaddr: 0, file_offset: 0, bytes: 0, sha256: "" },
            hardening: {
              wx: false,
              nx_stack: false,
              guard_gaps: false,
              cet_ibt: false,
              cet_shstk: false,
              cet_marker_present: false,
              cet_runtime_enforced: "unverified",
              entry_endbr64: false,
            },
          },
          syscalls: [],
        };
        process.stdout.write(JSON.stringify(refused, null, 2) + "\n");
        return EXIT_REJECTED;
      }
      rawBytes = readRaw.bytes;
    }
    const result = verifyElfHardening(rawBytes, {
      maxImageBytes,
      expectedTarget: targetArg,
      cet,
      btiPac,
      requireGuardGaps,
    });
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    return result.ok ? EXIT_OK : EXIT_REJECTED;
  }

  let imageBytes: number[];
  if (fileArg !== null) {
    const hexBound = Math.min(4 * maxImageBytes, MAX_HARDENING_HEX_SOURCE_BYTES);
    const textRes = readHexFileBoundedForElf(fileArg, hexBound);
    if (textRes.ok === false) {
      return usageError(textRes.detail);
    }
    const parsedHex = parseHexInput(textRes.text);
    if (parsedHex.ok === false) {
      return usageError(`${fileArg}: ${parsedHex.error.message}`);
    }
    if (parsedHex.bytes.length > maxImageBytes) {
      return usageError(`${fileArg}: packed image (${String(parsedHex.bytes.length)} bytes) exceeds ${String(maxImageBytes)}-byte bound`);
    }
    imageBytes = parsedHex.bytes;
  } else {
    const read = readElfFileBounded(elfArg as string, maxImageBytes);
    if (read.ok === false) {
      if (read.kind === "unreadable") {
        return usageError(read.detail);
      }
      const refused: ElfVerifyResult = {
        ok: false,
        code: "elf-layout",
        message: "the image is " + String(read.size) + " bytes, past the " + String(maxImageBytes) + "-byte bound",
        offset: null,
        bytesHex: null,
        violatedInvariant: "image bound",
        elf: {
          bytes: read.size,
          sha256: "",
          type: 0,
          machine: 0,
          entry: 0,
          segments: [],
          regions: [],
          envelope: {
            vaddr: ENVELOPE_VA,
            file_offset: 0,
            bytes: ENVELOPE_BYTES.length,
            sha256: ENVELOPE_SHA256,
          },
          hardening: {
            wx: false,
            nx_stack: false,
            guard_gaps: false,
            cet_ibt: false,
            cet_shstk: false,
            cet_marker_present: false,
            cet_runtime_enforced: "unverified",
            entry_endbr64: false,
          },
        },
        syscalls: [],
      };
      process.stdout.write(JSON.stringify(refused, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    imageBytes = read.bytes;
  }

  let verdict: ElfProjectVerdict;
  if (projectArg !== null) {
    const cacheDirArg = flagValue(args, "--cache-dir");
    const full = args.indexOf("--full") >= 0;
    const verifyCache = createVerifyCacheCapability({
      command: "verify-elf",
      full,
      cacheDir: cacheDirArg,
      projectDir: projectArg,
      toolVersion: VERSION,
    });
    /* The registry resolves the catalog root on the first placed bundle it resolves, so a
     * project that places nothing from the catalog verifies without one, and an unusable root
     * is reported as `catalog-unavailable` instead of a stack trace. */
    const catalogRegistry = createCatalogSnapshotRegistry(null, verifyCache);
    try {
      verdict = verifyElfAgainstProject(imageBytes, projectArg, {
        layout,
        maxBssBytes,
        maxImageBytes,
        cet,
        btiPac,
        requireGuardGaps,
        indirectTargets,
        catalogRegistry,
      });
    } finally {
      verifyCache?.flush();
    }
  } else {
    verdict = verifyStandaloneElf(imageBytes, {
      target: targetArg,
      profile: profileArg,
      allowSyscalls: allowSyscallsArg,
      maxBssBytes,
      maxImageBytes,
      cet,
      btiPac,
      requireGuardGaps,
      indirectTargets,
    });
  }
  if (verdict.status === "usage") {
    return usageError(verdict.message);
  }
  if (verdict.status === "project") {
    process.stdout.write(JSON.stringify({ ok: false, code: verdict.code, message: verdict.message }, null, 2) + "\n");
    return EXIT_REJECTED;
  }
  process.stdout.write(JSON.stringify(verdict.report, null, 2) + "\n");
  return verdict.status === "refused" ? EXIT_REJECTED : EXIT_OK;
}

function hasHelpFlag(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--help" || args[i] === "-h") return true;
  }
  return false;
}

function printCatalogHelp(sub: string): number {
  const lines: string[] = [];
  if (sub === "search") {
    lines.push("Usage: zero catalog search [options]");
    lines.push("  --q <query>            lexical / Rosetta-alias search terms");
    lines.push("  --target <id>          filter by target (linux-x86_64, linux-aarch64, wasm32-core, ...)");
    lines.push("  --profile <id>         filter by ISA profile");
    lines.push("  --domain <domain>      filter by catalog domain");
    lines.push("  --limit <1..20>        maximum matches to return (default 5)");
    lines.push("  --catalog-dir <dir>    path to catalog root (defaults to ZERO_CATALOG_DIR, beside binary, checkout catalog/, or ~/.zerolang/catalog)");
    lines.push("  --compact | --no-compact | --json");
  } else if (sub === "show") {
    lines.push("Usage: zero catalog show --id <domain/name[@version]> [options]");
    lines.push("  --id <id>              routine identifier, e.g. core/crc32@0.0.0");
    lines.push("  --target <id>          disambiguate multi-target bundles");
    lines.push("  --hex                  include verbatim sealed hex source");
    lines.push("  --out <file>           write sealed hex source to a file");
    lines.push("  --catalog-dir <dir>    path to catalog root (defaults to ZERO_CATALOG_DIR, beside binary, checkout catalog/, or ~/.zerolang/catalog)");
    lines.push("  --compact | --no-compact | --json");
  } else if (sub === "validate") {
    lines.push("Usage: zero catalog validate (--dir <bundle-dir> | --contract <contract.json>) [--json]");
  } else if (sub === "verify") {
    lines.push("Usage: zero catalog verify (--dir <bundle-dir> | --contract <contract.json> --hex <hex>) [--json]");
  } else {
    lines.push("Usage: zero catalog <subcommand> [options]");
    lines.push("  search   [--q <query>] [--target <id>] [--profile <id>] [--domain <d>] [--limit N] [--catalog-dir <dir>]");
    lines.push("  show     --id <domain/name[@ver]> [--target <id>] [--hex] [--out <file>] [--catalog-dir <dir>]");
    lines.push("  place    --project <dir> (--bundle <dir> | --id <domain/name[@ver]>) --range <id> [--catalog-dir <dir>]");
    lines.push("  validate (--dir <bundle-dir> | --contract <contract.json>)");
    lines.push("  verify   (--dir <bundle-dir> | --contract <contract.json> --hex <hex>)");
    lines.push("");
    lines.push("Catalog discovery order (when --catalog-dir is omitted): ZERO_CATALOG_DIR, beside binary, checkout catalog/, or ~/.zerolang/catalog.");
  }
  process.stdout.write(lines.join("\n") + "\n");
  return EXIT_OK;
}

function catalogCommand(args: readonly string[]): number {
  const sub: string = args.length > 0 ? (args[0] as string) : "";
  if (sub === "--help" || sub === "-h" || sub === "help") {
    return printCatalogHelp("");
  }
  if (hasHelpFlag(args.slice(1))) {
    if (sub === "search" || sub === "show" || sub === "validate" || sub === "verify") {
      return printCatalogHelp(sub);
    }
  }
  if (sub === "verify") {
    const rest: readonly string[] = args.slice(1);
    const dirArg = flagValue(rest, "--dir");
    const contractArg = flagValue(rest, "--contract");
    const hexArg = flagValue(rest, "--hex");
    const parsedFeatures = parseWasmFeaturesFromArgv(rest);
    if (parsedFeatures.ok === false) {
      return usageError("catalog verify: " + parsedFeatures.message);
    }
    if (dirArg !== null && (contractArg !== null || hexArg !== null)) {
      return usageError("pass either --dir, or --contract with --hex");
    }
    if (dirArg !== null) {
      const report = verifyCatalogBundle(dirArg, true, parsedFeatures.features);
      process.stdout.write(JSON.stringify(report, null, 2) + "\n");
      return report.ok ? EXIT_OK : EXIT_REJECTED;
    }
    if (contractArg === null || hexArg === null) {
      return usageError("catalog verify needs --dir <bundle-dir>, or --contract <contract.json> with --hex <hex>");
    }
    const contractText = readContractText(contractArg);
    if (typeof contractText === "number") {
      return contractText;
    }
    const contractJson = parseJson(contractText);
    if (contractJson.ok === false) {
      return usageError("invalid JSON in " + contractArg + ": " + contractJson.message);
    }
    const contractRes = validateContract(contractJson.value);
    if (contractRes.ok === false) {
      const report = {
        ok: false,
        code: "contract-violation",
        message: "contract validation failed",
        id: null,
        version: null,
        offset: null,
        bytesHex: null,
        facts: null,
      };
      process.stdout.write(JSON.stringify(report, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    const parsedHex = parseHexInput(hexArg);
    if (parsedHex.ok === false) {
      const report = {
        ok: false,
        code: "bad-hex",
        message: parsedHex.error.message,
        id: contractRes.value.id,
        version: contractRes.value.version,
        offset: null,
        bytesHex: null,
        facts: null,
      };
      process.stdout.write(JSON.stringify(report, null, 2) + "\n");
      return EXIT_REJECTED;
    }
    const report = verifyContractBytes(contractRes.value, parsedHex.bytes);
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (sub === "search") {
    const rest: readonly string[] = args.slice(1);
    const catalogDirArg = flagValue(rest, "--catalog-dir");
    const targetArg = flagValue(rest, "--target");
    const profileArg = flagValue(rest, "--profile");
    const domainArg = flagValue(rest, "--domain");
    const queryArg = flagValue(rest, "--q");
    const limitArg = flagValue(rest, "--limit");
    let limit = 5;
    if (limitArg !== null) {
      const parsedLimit = Number.parseInt(limitArg, 10);
      if (!Number.isFinite(parsedLimit) || parsedLimit < 1 || parsedLimit > 20 || String(parsedLimit) !== limitArg.trim()) {
        return usageError("catalog search --limit must be an integer between 1 and 20");
      }
      limit = parsedLimit;
    }
    const searchMode = resolveOutputMode(rest);
    if (searchMode.ok === false) {
      return usageError(searchMode.detail);
    }
    const compact = searchMode.compact;
    /* `searchCatalog` reads its root from the environment when `catalogDir` is absent, so the
     * root is resolved here first: an unusable root is a `catalog-unavailable` refusal. */
    const searchRoot =
      catalogDirArg !== null && catalogDirArg.trim().length > 0
        ? ({ ok: true, root: resolve(catalogDirArg) } as const)
        : catalogRootOutcome();
    if (searchRoot.ok === false) {
      return catalogUnavailableRefusal(searchRoot.message);
    }
    const report = searchCatalog({
      catalogDir: searchRoot.root,
      target: targetArg,
      profile: profileArg,
      domain: domainArg,
      query: queryArg,
      limit,
    });
    if (compact) {
      const matches: { id: string; target: string; profile: string; bytes: number; summary: string }[] = [];
      for (const m of report.matches) {
        matches.push({
          id: `${m.id}@${m.version}`,
          target: m.target,
          profile: m.profile,
          bytes: m.code_bytes,
          summary: m.summary,
        });
      }
      process.stdout.write(JSON.stringify({ ok: true, matched: report.matched, matches }) + "\n");
      return EXIT_OK;
    }
    process.stdout.write(JSON.stringify(report) + "\n");
    return EXIT_OK;
  }
  if (sub === "show") {
    const rest: readonly string[] = args.slice(1);
    const idArg = flagValue(rest, "--id");
    if (idArg === null || idArg.trim().length === 0) {
      return usageError("catalog show needs --id <domain/name[@version]>");
    }
    const catalogDirArg = flagValue(rest, "--catalog-dir");
    const targetArg = flagValue(rest, "--target");
    const outArg = flagValue(rest, "--out");
    const includeHex = rest.indexOf("--hex") >= 0;
    const showMode = resolveOutputMode(rest);
    if (showMode.ok === false) {
      return usageError(showMode.detail);
    }
    const compact = showMode.compact;
    /* Same root rule as `catalog search`: resolve the root here so an unusable one is the
     * `catalog-unavailable` refusal rather than a thrown error. */
    const showRoot =
      catalogDirArg !== null && catalogDirArg.trim().length > 0
        ? ({ ok: true, root: resolve(catalogDirArg) } as const)
        : catalogRootOutcome();
    if (showRoot.ok === false) {
      return catalogUnavailableRefusal(showRoot.message);
    }
    const report = showCatalogRoutine(idArg, {
      catalogDir: showRoot.root,
      target: targetArg,
      includeHex,
      outPath: outArg,
    });
    if (compact && report.ok) {
      const params: string[] = [];
      for (const p of report.params) params.push(`${p.reg}:${p.name}(${p.kind})`);
      const returns: string[] = [];
      for (const r of report.returns) returns.push(`${r.reg}:${r.name}(${r.kind})`);
      const compactOut = {
        ok: true as const,
        id: `${report.id}@${report.version}`,
        target: report.target,
        profile: report.profile,
        bytes: report.code_bytes,
        summary: report.summary,
        params,
        returns,
        clobbers: report.clobbers,
        hex: report.hex,
        wrote: report.wrote,
      };
      process.stdout.write(JSON.stringify(compactOut) + "\n");
      return EXIT_OK;
    }
    process.stdout.write(JSON.stringify(report) + "\n");
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }
  if (sub !== "validate") {
    return usageError(
      sub === ""
        ? "catalog needs a subcommand (validate, verify, place, search, show)"
        : `unknown catalog subcommand: ${sub}`,
    );
  }
  const rest: readonly string[] = args.slice(1);
  const dirArg = flagValue(rest, "--dir");
  const contractArg = flagValue(rest, "--contract");
  if (dirArg !== null && contractArg !== null) {
    return usageError("pass either --dir or --contract, not both");
  }
  if (dirArg === null && contractArg === null) {
    return usageError("catalog validate needs --dir <bundle-dir> or --contract <contract.json>");
  }
  const report = dirArg !== null ? validateBundleDir(dirArg) : validateContractFile(contractArg as string);
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function parseHexBytesCompact(text: string): number[] | null {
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

function traceWasmCommand(args: readonly string[]): number {
  let wasmPath = "";
  let hexInput: string | null = null;
  let exportName: string | null = null;
  let sourcePath: string | null = null;
  let stdinPath: string | null = null;
  let stdinHex: string | null = null;
  let maxSteps = DEFAULT_TRACE_MAX_STEPS;
  let fuel = WASM_DEFAULT_LIMITS.fuel;
  let timeoutMs = WASM_DEFAULT_LIMITS.timeoutMs;
  let maxMemoryBytes = WASM_DEFAULT_LIMITS.maxMemoryBytes;
  let maxCallDepth = WASM_DEFAULT_LIMITS.maxCallDepth;
  let stackTop = DEFAULT_TRACE_STACK_TOP;
  let recordMemoryEvents = true;
  let memDump: { offset: number; len: number } | null = null;
  const argValues: WasmValue[] = [];
  const memoryWrites: WasmTraceMemoryWrite[] = [];
  const breakOffsets: number[] = [];
  const breakPcs: WasmTracePcBreak[] = [];
  const watchpoints: WasmTraceWatchSpec[] = [];
  let workersCount: number | null = null;
  let threadPlanPath: string | null = null;
  let schedule: SchedulePolicy = "round-robin";
  let scheduleSeed: number | undefined = undefined;
  let quantum: number | undefined = undefined;
  let nsPerStep: number | undefined = undefined;
  let detectRaces = false;
  let abortOnTrap = false;
  let mainThreadNoWait = false;
  let fixtureDir: string | null = null;
  let outputDir: string | null = null;
  const wasiGrants: WasiCapabilityGrant[] = [];
  const wasiArgv: string[] = [];
  let allowRuntimeWasi = false;
  let wasiTestSeed: number | null = null;
  const wasmFeatureArgs: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const flag = args[i] as string;
    const takeVal = (): string | null => {
      if (i + 1 >= args.length) return null;
      i += 1;
      return args[i] as string;
    };
    if (flag === "--json") {
      continue;
    } else if (flag === "--no-memory-events") {
      recordMemoryEvents = false;
    } else if (flag === "--allow-runtime-wasi") {
      allowRuntimeWasi = true;
    } else if (flag === "--workers") {
      const v = takeVal();
      if (v === null) return usageError("trace: --workers requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null || n < 1 || n > HARD_MAX_THREADS) {
        return usageError(`trace: --workers must be between 1 and ${String(HARD_MAX_THREADS)}`);
      }
      workersCount = n;
    } else if (flag === "--thread-plan") {
      const v = takeVal();
      if (v === null) return usageError("trace: --thread-plan requires a JSON file path");
      threadPlanPath = v;
    } else if (flag === "--schedule") {
      const v = takeVal();
      if (v !== "round-robin" && v !== "random") {
        return usageError('trace: --schedule must be "round-robin" or "random"');
      }
      schedule = v;
    } else if (flag === "--schedule-seed") {
      const v = takeVal();
      if (v === null) return usageError("trace: --schedule-seed requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null) return usageError(`trace: invalid --schedule-seed "${v}"`);
      scheduleSeed = n >>> 0;
    } else if (flag === "--quantum") {
      const v = takeVal();
      if (v === null) return usageError("trace: --quantum requires an integer >= 1");
      const n = parseNonNegativeInt(v);
      if (n === null || n < 1) return usageError(`trace: invalid --quantum "${v}"`);
      quantum = n;
    } else if (flag === "--ns-per-step") {
      const v = takeVal();
      if (v === null) return usageError("trace: --ns-per-step requires an integer >= 1");
      const n = parseNonNegativeInt(v);
      if (n === null || n < 1) return usageError(`trace: invalid --ns-per-step "${v}"`);
      nsPerStep = n;
    } else if (flag === "--detect-races") {
      detectRaces = true;
    } else if (flag === "--abort-on-trap") {
      abortOnTrap = true;
    } else if (flag === "--main-thread-no-wait") {
      mainThreadNoWait = true;
    } else if (flag === "--wasm") {
      const v = takeVal();
      if (v === null) return usageError("trace: --wasm requires a path");
      wasmPath = v;
    } else if (flag === "--hex") {
      const v = takeVal();
      if (v === null) return usageError("trace: --hex requires hex bytes");
      hexInput = v;
    } else if (flag === "--invoke") {
      const v = takeVal();
      if (v === null) return usageError("trace: --invoke requires an export name");
      exportName = v;
    } else if (flag === "--arg") {
      const v = takeVal();
      if (v === null) return usageError("trace: --arg requires type:value");
      const parsed = parseWasmTypedArg(v);
      if (parsed === null) return usageError(`trace: invalid --arg "${v}"`);
      argValues.push(parsed);
    } else if (flag === "--source") {
      const v = takeVal();
      if (v === null) return usageError("trace: --source requires a path");
      sourcePath = v;
    } else if (flag === "--stdin") {
      const v = takeVal();
      if (v === null) return usageError("trace: --stdin requires a path");
      stdinPath = v;
    } else if (flag === "--stdin-hex") {
      const v = takeVal();
      if (v === null) return usageError("trace: --stdin-hex requires hex bytes");
      stdinHex = v;
    } else if (flag === "--mem-write") {
      const v = takeVal();
      if (v === null) return usageError("trace: --mem-write requires offset:hex");
      const colon = v.indexOf(":");
      if (colon < 0) return usageError(`trace: invalid --mem-write "${v}"`);
      const off = parseNonNegativeInt(v.slice(0, colon));
      const bytes = parseHexBytesCompact(v.slice(colon + 1));
      if (off === null || bytes === null) return usageError(`trace: invalid --mem-write "${v}"`);
      memoryWrites.push({ offset: off, bytes });
    } else if (flag === "--max-steps") {
      const v = takeVal();
      if (v === null) return usageError("trace: --max-steps requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null || n > MAX_TRACE_MAX_STEPS) {
        return usageError(`trace: --max-steps must be between 0 and ${String(MAX_TRACE_MAX_STEPS)}`);
      }
      maxSteps = n;
    } else if (flag === "--fuel") {
      const v = takeVal();
      if (v === null) return usageError("trace: --fuel requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null) return usageError(`trace: invalid --fuel "${v}"`);
      fuel = n;
    } else if (flag === "--timeout-ms") {
      const v = takeVal();
      if (v === null) return usageError("trace: --timeout-ms requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null) return usageError(`trace: invalid --timeout-ms "${v}"`);
      timeoutMs = n;
    } else if (flag === "--max-memory") {
      const v = takeVal();
      if (v === null) return usageError("trace: --max-memory requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null || n > WASM_HARD_MAX_MEMORY_BYTES) {
        return usageError(`trace: invalid --max-memory "${v}" (must be <= ${String(WASM_HARD_MAX_MEMORY_BYTES)} bytes)`);
      }
      maxMemoryBytes = n;
    } else if (flag === "--max-depth") {
      const v = takeVal();
      if (v === null) return usageError("trace: --max-depth requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null || n < 1) return usageError(`trace: invalid --max-depth "${v}"`);
      maxCallDepth = n;
    } else if (flag === "--stack-top") {
      const v = takeVal();
      if (v === null) return usageError("trace: --stack-top requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null) return usageError(`trace: invalid --stack-top "${v}"`);
      stackTop = n;
    } else if (flag === "--break-offset") {
      const v = takeVal();
      if (v === null) return usageError("trace: --break-offset requires an offset");
      const n = parseNonNegativeInt(v);
      if (n === null) return usageError(`trace: invalid --break-offset "${v}"`);
      breakOffsets.push(n);
    } else if (flag === "--break-pc") {
      const v = takeVal();
      if (v === null) return usageError("trace: --break-pc requires func:pc");
      const colon = v.indexOf(":");
      if (colon < 0) return usageError(`trace: invalid --break-pc "${v}"`);
      const fn = parseNonNegativeInt(v.slice(0, colon));
      const pc = parseNonNegativeInt(v.slice(colon + 1));
      if (fn === null || pc === null) return usageError(`trace: invalid --break-pc "${v}"`);
      breakPcs.push({ funcIndex: fn, pc });
    } else if (flag === "--watch") {
      const v = takeVal();
      if (v === null) return usageError("trace: --watch requires addr:len:r|w|rw");
      const parts = v.split(":");
      if (parts.length !== 3) return usageError(`trace: invalid --watch "${v}"`);
      const addr = parseNonNegativeInt(parts[0] as string);
      const len = parseNonNegativeInt(parts[1] as string);
      const mode = parts[2] as string;
      let kind: WatchKind | null = null;
      if (mode === "r" || mode === "read") kind = "read";
      else if (mode === "w" || mode === "write") kind = "write";
      else if (mode === "rw" || mode === "read-write") kind = "read-write";
      if (addr === null || len === null || len < 1 || kind === null) {
        return usageError(`trace: invalid --watch "${v}"`);
      }
      watchpoints.push({ addr, len, kind });
    } else if (flag === "--mem-dump") {
      const v = takeVal();
      if (v === null) return usageError("trace: --mem-dump requires offset:len");
      const colon = v.indexOf(":");
      if (colon < 0) return usageError(`trace: invalid --mem-dump "${v}"`);
      const off = parseNonNegativeInt(v.slice(0, colon));
      const len = parseNonNegativeInt(v.slice(colon + 1));
      if (off === null || len === null || len < 1) return usageError(`trace: invalid --mem-dump "${v}"`);
      memDump = { offset: off, len };
    } else if (flag === "--fixture-dir") {
      const v = takeVal();
      if (v === null) return usageError("trace: --fixture-dir requires a directory path");
      fixtureDir = v;
    } else if (flag === "--output-dir") {
      const v = takeVal();
      if (v === null) return usageError("trace: --output-dir requires a directory path");
      outputDir = v;
    } else if (flag === "--wasi-grant") {
      const v = takeVal();
      if (v === null) return usageError("trace: --wasi-grant requires fs-write or poll");
      const parts = v.split(",");
      for (let gi = 0; gi < parts.length; gi++) {
        const g = parts[gi]!.trim();
        if (g.length === 0) continue;
        if (!isWasiCapabilityGrant(g)) {
          return usageError(`trace: unknown --wasi-grant "${g}" (expected fs-write or poll)`);
        }
        if (wasiGrants.indexOf(g) < 0) wasiGrants.push(g);
      }
    } else if (flag === "--argv") {
      const v = takeVal();
      if (v === null) return usageError("trace: --argv requires a string value");
      wasiArgv.push(v);
    } else if (flag === "--wasi-test-seed") {
      const v = takeVal();
      if (v === null) return usageError("trace: --wasi-test-seed requires an integer");
      const n = parseNonNegativeInt(v);
      if (n === null) return usageError(`trace: invalid --wasi-test-seed "${v}"`);
      wasiTestSeed = n >>> 0;
    } else if (flag === "--wasm-features") {
      const v = takeVal();
      if (v === null) return usageError("trace: --wasm-features requires a feature list (e.g. tail-call)");
      wasmFeatureArgs.push(v);
    } else {
      return usageError(`trace: unknown flag "${flag}"`);
    }
  }

  const parsedWasmFeatures = parseWasmFeaturesFlags(wasmFeatureArgs);
  if (parsedWasmFeatures.ok === false) {
    return usageError(`trace: ${parsedWasmFeatures.message}`);
  }
  const wasmFeatures = parsedWasmFeatures.features;

  if (wasmPath === "" && hexInput === null) {
    return usageError("trace needs --wasm <path> or --hex \"<bytes>\"");
  }
  if (wasmPath !== "" && hexInput !== null) {
    return usageError("trace: pass either --wasm or --hex, not both");
  }
  if (stdinPath !== null && stdinHex !== null) {
    return usageError("trace: pass either --stdin or --stdin-hex, not both");
  }

  let rawBytes: Uint8Array;
  if (wasmPath !== "") {
    const read = readWasmFileBounded(wasmPath, MAX_DECODE_MODULE_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        process.stdout.write(
          JSON.stringify(
            {
              ok: false,
              code: "decode-error",
              status: "decode-error",
              detail: `WebAssembly module (${String(read.size)} bytes) exceeds decode byte limit (${String(MAX_DECODE_MODULE_BYTES)} bytes)`,
            },
            null,
            2,
          ) + "\n",
        );
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    rawBytes = read.bytes;
  } else {
    const parsed = parseHexInput(hexInput as string);
    if (parsed.ok === false) {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: parsed.error.code,
            message: parsed.error.message,
            line: parsed.error.line,
          },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    rawBytes = new Uint8Array(parsed.bytes);
  }

  let stdinBytes: number[] | null = null;
  if (stdinPath !== null) {
    const read = readWasmFileBounded(stdinPath, MAX_DECODE_MODULE_BYTES);
    if (read.ok === false) {
      return usageError(read.kind === "too-large" ? `${stdinPath} exceeds input cap` : read.detail);
    }
    stdinBytes = [];
    for (let i = 0; i < read.bytes.length; i++) stdinBytes.push(read.bytes[i] as number);
  } else if (stdinHex !== null) {
    const parsed = parseHexBytesCompact(stdinHex);
    if (parsed === null) return usageError("trace: invalid --stdin-hex bytes");
    stdinBytes = parsed;
  }

  let sourceMap = null;
  if (sourcePath !== null) {
    const srcRead = readRegularTextFileBounded(sourcePath, MAX_CONTRACT_BYTES);
    if (srcRead.ok === false) {
      return usageError(srcRead.kind === "too-large" ? `${sourcePath} exceeds size cap` : srcRead.detail);
    }
    const mapped = parseHexWithMap(srcRead.text, sourcePath);
    if (mapped.ok === false) {
      return usageError(`cannot parse --source ${sourcePath}: ${mapped.error.message}`);
    }
    sourceMap = mapped.map;
  }

  if (threadPlanPath !== null || workersCount !== null || detectRaces || mainThreadNoWait || abortOnTrap) {
    let parsedPlan: ThreadPlanEntry[] | undefined = undefined;
    if (threadPlanPath !== null) {
      const planRead = readRegularTextFileBounded(threadPlanPath, MAX_CONTRACT_BYTES);
      if (planRead.ok === false) {
        return usageError(planRead.kind === "too-large" ? `${threadPlanPath} exceeds size cap` : planRead.detail);
      }
      const planRes = parseThreadPlanJson(planRead.text);
      if (!planRes.ok) return usageError(`trace: ${planRes.message}`);
      parsedPlan = planRes.plan;
    }
    const multiReport = traceWasmThreadsModule(rawBytes, {
      workers: workersCount ?? (parsedPlan === undefined ? 1 : undefined),
      threadPlan: parsedPlan,
      exportName,
      args: argValues,
      memoryWrites,
      schedule,
      scheduleSeed,
      quantum,
      nsPerStep,
      fuel,
      timeoutMs,
      maxMemoryBytes,
      abortOnTrap,
      mainThreadNoWait,
      detectRaces,
      memDump,
      features: wasmFeatures,
    });
    process.stdout.write(JSON.stringify(multiReport, null, 2) + "\n");
    if (!multiReport.ok || multiReport.status !== "completed") {
      return EXIT_REJECTED;
    }
    for (let i = 0; i < multiReport.workers.length; i++) {
      if (multiReport.workers[i]!.status !== "returned") {
        return EXIT_REJECTED;
      }
    }
    return EXIT_OK;
  }

  const report = traceWasmModule(rawBytes, {
    exportName,
    args: argValues,
    stdinBytes,
    memoryWrites,
    sourceMap,
    maxSteps,
    fuel,
    timeoutMs,
    maxMemoryBytes,
    maxCallDepth,
    breakOffsets,
    breakPcs,
    watchpoints,
    memDump,
    recordMemoryEvents,
    stackTop,
    fixtureDir,
    outputDir,
    wasiGrants: wasiGrants.length > 0 ? wasiGrants : undefined,
    allowRuntimeWasi,
    argv: wasiArgv.length > 0 ? ["program", ...wasiArgv] : undefined,
    wasiTestSeed,
    features: wasmFeatures,
  });
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function parseWasmValTypeList(text: string): WasmValType[] | null {
  const trimmed = text.trim();
  if (trimmed === "" || trimmed === "none") return [];
  const parts = trimmed.split(",");
  const out: WasmValType[] = [];
  for (let i = 0; i < parts.length; i++) {
    const p = (parts[i] as string).trim();
    if (p === "i32" || p === "i64" || p === "f32" || p === "f64" || p === "v128" || p === "funcref" || p === "externref") {
      out.push(p);
    } else {
      return null;
    }
  }
  return out;
}

function parseWasmCallContextFile(path: string): WasmCallContext | number {
  const read = readRegularTextFileBounded(path, MAX_CONTRACT_BYTES);
  if (read.ok === false) {
    return usageError(read.kind === "too-large" ? `${path} exceeds size cap` : read.detail);
  }
  const parsed = parseJson(read.text);
  if (parsed.ok === false) {
    return usageError(`invalid JSON in ${path} at offset ${String(parsed.offset)}: ${parsed.message}`);
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return usageError(`${path}: expected JSON object`);
  }
  const selfIdx = asSafeInt(objGet(root, "self"));
  if (selfIdx === null || selfIdx < 0) {
    return usageError(`${path}: expected non-negative integer "self"`);
  }
  const rawCallees = asArr(objGet(root, "callees"));
  if (rawCallees === null) {
    return usageError(`${path}: expected array "callees"`);
  }
  const callees: WasmCalleeSpec[] = [];
  for (let i = 0; i < rawCallees.length; i++) {
    const item = asObj(rawCallees[i] ?? null);
    if (item === null) return usageError(`${path}: callees[${String(i)}] must be an object`);
    const index = asSafeInt(objGet(item, "index"));
    if (index === null || index < 0) return usageError(`${path}: callees[${String(i)}].index must be non-negative int`);
    const rawParams = asArr(objGet(item, "params"));
    const rawResults = asArr(objGet(item, "results"));
    const rawCalls = asArr(objGet(item, "calls"));
    const pureVal = asBool(objGet(item, "pure"));
    if (rawParams === null || rawResults === null || rawCalls === null || pureVal === null) {
      return usageError(`${path}: callees[${String(i)}] needs params, results, calls, and boolean pure`);
    }
    const params: WasmValType[] = [];
    for (let j = 0; j < rawParams.length; j++) {
      const s = asString(rawParams[j] ?? null);
      if (s === null) return usageError(`${path}: invalid param type`);
      const vt = parseWasmValTypeList(s);
      if (vt === null || vt.length !== 1) return usageError(`${path}: invalid param type "${s}"`);
      params.push(vt[0]!);
    }
    const results: WasmValType[] = [];
    for (let j = 0; j < rawResults.length; j++) {
      const s = asString(rawResults[j] ?? null);
      if (s === null) return usageError(`${path}: invalid result type`);
      const vt = parseWasmValTypeList(s);
      if (vt === null || vt.length !== 1) return usageError(`${path}: invalid result type "${s}"`);
      results.push(vt[0]!);
    }
    const calls: number[] = [];
    for (let j = 0; j < rawCalls.length; j++) {
      const ci = asSafeInt(rawCalls[j] ?? null);
      if (ci === null || ci < 0) return usageError(`${path}: invalid call target index`);
      calls.push(ci);
    }
    callees.push({ index, params, results, calls, pure: pureVal });
  }
  return { selfIndex: selfIdx, callees };
}

function parseWasmSubRegionsFlags(
  args: readonly string[],
  allow64: boolean = false,
): { ok: true; regions: WasmMemorySubRegion[] | undefined } | { ok: false; status: number } {
  const inlineArg = flagValue(args, "--memory-subregions");
  const fileArg = flagValue(args, "--memory-subregions-file");
  if (inlineArg !== null && fileArg !== null) {
    return { ok: false, status: usageError("pass only one of --memory-subregions or --memory-subregions-file") };
  }
  if (inlineArg !== null) {
    const parsed = parseWasmMemorySubRegionsSpec(inlineArg, allow64);
    if (parsed.ok === false) {
      return { ok: false, status: usageError(parsed.message) };
    }
    return { ok: true, regions: parsed.regions };
  }
  if (fileArg !== null) {
    const read = readRegularTextFileBounded(fileArg, MAX_WASM_SUB_REGIONS_FILE_BYTES);
    if (read.ok === false) {
      return {
        ok: false,
        status: usageError(
          read.kind === "too-large"
            ? `${fileArg} exceeds sub-regions file size cap`
            : `cannot read --memory-subregions-file ${fileArg}: ${read.detail}`,
        ),
      };
    }
    const parsed = parseWasmMemorySubRegionsJson(read.text, allow64);
    if (parsed.ok === false) {
      return { ok: false, status: usageError(`${fileArg}: ${parsed.message}`) };
    }
    return { ok: true, regions: parsed.regions };
  }
  return { ok: true, regions: undefined };
}

function parseWasmStructBoundsFlags(
  args: readonly string[],
  allow64: boolean,
): { ok: true; bounds: WasmStructBoundsSpec | null } | { ok: false; status: number } {
  const specArg = flagValue(args, "--struct-bounds");
  const fileArg = flagValue(args, "--struct-bounds-file");
  if (specArg !== null && fileArg !== null) {
    return { ok: false, status: usageError("pass only one of --struct-bounds or --struct-bounds-file") };
  }
  if (specArg !== null) {
    const parsed = parseWasmStructBoundsJson(specArg, allow64);
    if (parsed.ok === false) {
      return { ok: false, status: usageError(`invalid --struct-bounds: ${parsed.message}`) };
    }
    return { ok: true, bounds: parsed.bounds };
  }
  if (fileArg !== null) {
    const read = readRegularTextFileBounded(fileArg, MAX_WASM_STRUCT_BOUNDS_FILE_BYTES);
    if (read.ok === false) {
      return {
        ok: false,
        status: usageError(
          read.kind === "too-large"
            ? `${fileArg} exceeds struct-bounds file size cap`
            : `cannot read --struct-bounds-file ${fileArg}: ${read.detail}`,
        ),
      };
    }
    const parsed = parseWasmStructBoundsJson(read.text, allow64);
    if (parsed.ok === false) {
      return { ok: false, status: usageError(`${fileArg}: ${parsed.message}`) };
    }
    return { ok: true, bounds: parsed.bounds };
  }
  return { ok: true, bounds: null };
}

function verifyWasmLeafCommand(args: readonly string[]): number {
  const hexArg = flagValue(args, "--hex");
  const fileArg = flagValue(args, "--file");
  const wasmArg = flagValue(args, "--wasm");
  const targetArg = flagValue(args, "--target");
  const profileArg = flagValue(args, "--profile");
  const funcArg = flagValue(args, "--func");
  const callsArg = flagValue(args, "--calls");
  const paramsArg = flagValue(args, "--params");
  const resultsArg = flagValue(args, "--results");
  const memPagesArg = flagValue(args, "--memory-pages");
  const assumeLeafAbi = args.includes("--assume-leaf-abi");
  const workerOnly = args.includes("--worker-only");
  const allowBoundedMemoryGrow = args.includes("--allow-bounded-memory-grow");
  const allowUnboundedMemory = args.includes("--allow-unbounded-memory");
  const maxFuncBytesArg = flagValue(args, "--max-func-bytes");
  const maxModuleBytesArg = flagValue(args, "--max-module-bytes");
  const hostImportsFile = flagValue(args, "--host-imports-file");
  const rawWasiGrantArgs = flagValues(args, "--wasi-grant");
  if (args.includes("--wasi-grant") && rawWasiGrantArgs.length === 0) {
    return usageError("verify-wasm-leaf: --wasi-grant requires fs-write or poll");
  }
  const parsedWasiGrants = parseWasiGrantFlags(rawWasiGrantArgs);
  if (parsedWasiGrants.ok === false) return usageError(`verify-wasm-leaf: ${parsedWasiGrants.message}`);
  const wasiGrants = parsedWasiGrants.grants.length > 0 ? parsedWasiGrants.grants : undefined;
  const ptrAlignArg = flagValue(args, "--ptr-align");
  const recursionArg = flagValue(args, "--recursion");
  const parsedFeatures = parseWasmFeaturesFromArgv(args);
  if (parsedFeatures.ok === false) return usageError(parsedFeatures.message);
  const wasmFeatures = parsedFeatures.features;
  const patchMode = args.includes("--patch-mode");
  const allowedImports = flagValues(args, "--allow-import");

  let sources = 0;
  if (hexArg !== null) sources += 1;
  if (fileArg !== null) sources += 1;
  if (wasmArg !== null) sources += 1;
  if (sources === 0) {
    return usageError("verify-wasm-leaf needs --hex \"<bytes>\", --file <path>, or --wasm <path>");
  }
  if (sources > 1) {
    return usageError("pass only one of --hex, --file, or --wasm");
  }
  if ((patchMode || allowedImports.length > 0) && wasmArg === null) {
    return usageError("--patch-mode and --allow-import require --wasm <path>");
  }

  let profile: WasmProfile = WASM32_LEAF_PROFILE;
  if (targetArg !== null) {
    const abi = profileArg ?? (defaultAbiForTarget(targetArg) ?? "");
    const checked = validateWasmTargetAndAbi(targetArg, abi);
    if (checked.ok === false) return usageError(checked.message);
    profile = checked.profile;
  } else if (profileArg !== null) {
    const resolved = wasmProfileById(profileArg);
    if (resolved === null) return usageError(`unknown wasm profile "${profileArg}"`);
    profile = resolved;
  }
  if (maxFuncBytesArg !== null) {
    const parsedMax = parseNonNegativeInt(maxFuncBytesArg);
    if (parsedMax === null || parsedMax < 1 || parsedMax > WASM_HARD_MAX_SLOT_BYTES) {
      return usageError(
        `--max-func-bytes must be an integer between 1 and ${String(WASM_HARD_MAX_SLOT_BYTES)}`,
      );
    }
    profile = { ...profile, maxSlotBytes: parsedMax };
  }
  if (maxModuleBytesArg !== null) {
    const parsedMaxMod = parseNonNegativeInt(maxModuleBytesArg);
    if (parsedMaxMod === null || parsedMaxMod < 1 || parsedMaxMod > WASM_HARD_MAX_MODULE_BYTES) {
      return usageError(
        `--max-module-bytes must be an integer between 1 and ${String(WASM_HARD_MAX_MODULE_BYTES)}`,
      );
    }
    profile = { ...profile, maxModuleBytes: parsedMaxMod };
  }
  const isWasm64 = profile.memory.addressType === "i64";

  const subRegionsRes = parseWasmSubRegionsFlags(args, isWasm64);
  if (subRegionsRes.ok === false) return subRegionsRes.status;
  const memorySubRegions = subRegionsRes.regions;

  let hostImports: readonly BrowserHostImportSpec[] | undefined = undefined;
  if (hostImportsFile !== null) {
    const read = readRegularTextFileBounded(hostImportsFile, MAX_HOST_IMPORTS_FILE_BYTES);
    if (read.ok === false) {
      return usageError(
        read.kind === "too-large"
          ? `${hostImportsFile} exceeds host-imports file size cap`
          : `cannot read --host-imports-file ${hostImportsFile}: ${read.detail}`,
      );
    }
    const parsedHi = parseBrowserHostImportsJson(read.text, isWasm64);
    if (parsedHi.ok === false) return usageError(`${hostImportsFile}: ${parsedHi.message}`);
    hostImports = parsedHi.imports;
  }

  const checkRaceFreedom = args.includes("--check-race-freedom");
  const ownershipArg = flagValue(args, "--ownership");
  let ownershipSpec: WasmOwnershipSpec | null = null;
  if (ownershipArg !== null) {
    if (ownershipArg.length === 0 || ownershipArg.indexOf("\0") >= 0) {
      return usageError("verify-wasm-leaf: invalid --ownership path");
    }
    const readOwn = readRegularTextFileBounded(ownershipArg, MAX_WASM_SUB_REGIONS_FILE_BYTES);
    if (readOwn.ok === false) {
      return usageError(
        readOwn.kind === "too-large"
          ? `${ownershipArg} exceeds size cap`
          : `cannot read --ownership ${ownershipArg}: ${readOwn.detail}`,
      );
    }
    const parsedOwn = parseWasmOwnershipJson(readOwn.text);
    if (parsedOwn.ok === false) return usageError(parsedOwn.message);
    ownershipSpec = parsedOwn.spec;
  } else if (checkRaceFreedom) {
    return usageError("verify-wasm-leaf --check-race-freedom requires --ownership <path.json>");
  }
  if (checkRaceFreedom || ownershipSpec !== null) {
    if (profile.threads !== true) {
      return usageError(
        "verify-wasm-leaf --check-race-freedom and --ownership require a WebAssembly threads target/profile (wasm32-*-threads or wasm64-*-threads)",
      );
    }
    if (wasmArg === null) {
      return usageError(
        "verify-wasm-leaf --check-race-freedom and --ownership require --wasm <module.wasm>",
      );
    }
  }

  const structBoundsRes = parseWasmStructBoundsFlags(args, isWasm64);
  if (structBoundsRes.ok === false) return structBoundsRes.status;
  const structBounds = structBoundsRes.bounds;

  let callContext: WasmCallContext | null = null;
  if (callsArg !== null) {
    const cc = parseWasmCallContextFile(callsArg);
    if (typeof cc === "number") return cc;
    callContext = cc;
  }

  const builtModuleOpts = buildWasmModuleVerifyOptions({
    profile,
    funcSelector: funcArg,
    memorySubRegions,
    assumeLeafAbi,
    ptrAlignArg,
    workerOnly,
    recursionArg,
    checkRaceFreedom,
    ownership: ownershipSpec,
    allowBoundedMemoryGrow,
    allowUnboundedMemory,
    hostImports,
    wasiGrants,
    features: wasmFeatures,
    patchMode,
    allowedImports,
    callContext: patchMode ? callContext : null,
    structBounds,
  });
  if (builtModuleOpts.ok === false) return usageError(builtModuleOpts.message);

  if (wasmArg !== null) {
    const read = readWasmFileBounded(wasmArg, profile.maxModuleBytes);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        process.stdout.write(
          JSON.stringify(
            {
              ok: false,
              code: "module-too-large",
              message: `module (${String(read.size)} bytes) exceeds cap of ${String(profile.maxModuleBytes)} bytes`,
              profile: profile.id,
              target: profile.target,
            },
            null,
            2,
          ) + "\n",
        );
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    const bytes: number[] = [];
    for (let i = 0; i < read.bytes.length; i++) bytes.push(read.bytes[i] as number);
    const wasmCacheDirArg = flagValue(args, "--cache-dir");
    const wasmFull = args.indexOf("--full") >= 0;
    const wasmVerifyCache =
      allowUnboundedMemory || maxFuncBytesArg !== null || maxModuleBytesArg !== null
        ? null
        : createVerifyCacheCapability({
          command: "verify-wasm-leaf",
          full: wasmFull,
          cacheDir: wasmCacheDirArg,
          toolVersion: VERSION,
        });
    let result: ReturnType<typeof verifyWasmModuleLeaf>;
    try {
      result = verifyWasmModuleLeaf(bytes, {
        ...builtModuleOpts.options,
        verifyCache: wasmVerifyCache,
      });
    } finally {
      wasmVerifyCache?.flush();
    }
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    return result.ok ? EXIT_OK : EXIT_REJECTED;
  }

  let text = hexArg ?? "";
  if (fileArg !== null) {
    const read = readRegularTextFileBounded(fileArg, WASM_MAX_MODULE_BYTES);
    if (read.ok === false) {
      return usageError(read.kind === "too-large" ? `${fileArg} exceeds size cap` : read.detail);
    }
    text = read.text;
  }

  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    process.stdout.write(
      JSON.stringify(
        {
          ok: false,
          code: parsed.error.code,
          message: parsed.error.message,
          line: parsed.error.line,
        },
        null,
        2,
      ) + "\n",
    );
    return EXIT_REJECTED;
  }

  const defaultParamTypes: WasmValType[] = isWasm64 ? ["i64", "i64"] : ["i32", "i32"];
  const defaultResultTypes: WasmValType[] = isWasm64 ? ["i64"] : ["i32"];
  let signature: WasmFuncType = { params: defaultParamTypes, results: defaultResultTypes };
  if (paramsArg !== null || resultsArg !== null) {
    const pList = paramsArg !== null ? parseWasmValTypeList(paramsArg) : defaultParamTypes;
    const rList = resultsArg !== null ? parseWasmValTypeList(resultsArg) : defaultResultTypes;
    if (pList === null) return usageError(`invalid --params value: ${paramsArg}`);
    if (rList === null) return usageError(`invalid --results value: ${resultsArg}`);
    signature = { params: pList, results: rList };
  }

  let memoryPages: number = isWasm64
    ? (profile.memory.maxPages >= 1 ? 1 : 0)
    : profile.memory.maxPages;
  if (memPagesArg !== null) {
    const parsedPages = parseNonNegativeInt(memPagesArg);
    if (parsedPages === null) return usageError(`invalid --memory-pages value: ${memPagesArg}`);
    memoryPages = parsedPages;
  }

  const result = verifyWasmLeaf(parsed.bytes, {
    profile,
    signature,
    memoryPages,
    memorySubRegions,
    structBounds,
    callContext,
    allowBoundedMemoryGrow,
    features: wasmFeatures,
  });
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  return result.ok ? EXIT_OK : EXIT_REJECTED;
}

function validateWasmCommand(args: readonly string[]): number {
  const wasmArg = flagValue(args, "--wasm");
  const hexArg = flagValue(args, "--hex");
  const fileArg = flagValue(args, "--file");
  const componentMode = args.includes("--component");
  const targetArg = flagValue(args, "--target");
  const profileArg = flagValue(args, "--profile");
  const requirePadded = args.includes("--require-padded");
  const noSimd = args.includes("--no-simd");
  const allowBoundedMemoryGrow = args.includes("--allow-bounded-memory-grow");
  const allowUnboundedMemory = args.includes("--allow-unbounded-memory");
  const maxModuleBytesArg = flagValue(args, "--max-module-bytes");
  const hostImportsFile = flagValue(args, "--host-imports-file");
  const rawWasiGrantArgs = flagValues(args, "--wasi-grant");
  if (args.includes("--wasi-grant") && rawWasiGrantArgs.length === 0) {
    return usageError("validate-wasm: --wasi-grant requires fs-write or poll");
  }
  const parsedWasiGrants = parseWasiGrantFlags(rawWasiGrantArgs);
  if (parsedWasiGrants.ok === false) return usageError(`validate-wasm: ${parsedWasiGrants.message}`);
  const wasiGrants = parsedWasiGrants.grants.length > 0 ? parsedWasiGrants.grants : undefined;
  const parsedFeatures = parseWasmFeaturesFromArgv(args);
  if (parsedFeatures.ok === false) return usageError(parsedFeatures.message);
  const wasmFeatures = parsedFeatures.features;

  if (componentMode) {
    if (
      targetArg !== null ||
      profileArg !== null ||
      requirePadded ||
      allowBoundedMemoryGrow ||
      allowUnboundedMemory ||
      hostImportsFile !== null ||
      wasiGrants !== undefined
    ) {
      return usageError(
        "validate-wasm --component validates Component Model binary structure and embedded core modules only; omit core/profile flags (--target, --profile, --require-padded, --host-imports-file, --wasi-grant, --allow-bounded-memory-grow, --allow-unbounded-memory)",
      );
    }
  }

  let sources = 0;
  if (wasmArg !== null) sources += 1;
  if (hexArg !== null) sources += 1;
  if (fileArg !== null) sources += 1;
  if (sources === 0) {
    return usageError("validate-wasm needs --wasm <path>, --hex \"<bytes>\", or --file <path>");
  }
  if (sources > 1) {
    return usageError("pass only one of --wasm, --hex, or --file");
  }

  let profile: WasmProfile | null = null;
  if (targetArg !== null) {
    const abi = profileArg ?? (defaultAbiForTarget(targetArg) ?? "");
    const checked = validateWasmTargetAndAbi(targetArg, abi);
    if (checked.ok === false) {
      return usageError(checked.message);
    }
    profile = checked.profile;
  } else if (profileArg !== null) {
    const resolved = wasmProfileById(profileArg);
    if (resolved === null) {
      return usageError(`unknown wasm profile "${profileArg}"`);
    }
    profile = resolved;
  }

  let maxModuleBytes = componentMode
    ? WASM_COMPONENT_MAX_BYTES
    : profile !== null
      ? profile.maxModuleBytes
      : WASM_MAX_MODULE_BYTES;
  if (maxModuleBytesArg !== null) {
    const parsedMaxMod = parseNonNegativeInt(maxModuleBytesArg);
    if (parsedMaxMod === null || parsedMaxMod < 1 || parsedMaxMod > WASM_HARD_MAX_MODULE_BYTES) {
      return usageError(
        `--max-module-bytes must be an integer between 1 and ${String(WASM_HARD_MAX_MODULE_BYTES)}`,
      );
    }
    maxModuleBytes = parsedMaxMod;
  }
  let rawBytes: number[];
  if (wasmArg !== null) {
    const read = readWasmFileBounded(wasmArg, maxModuleBytes);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        process.stdout.write(
          JSON.stringify(
            {
              ok: false,
              code: "module-too-large",
              message: `WebAssembly module (${String(read.size)} bytes) exceeds limit of ${String(maxModuleBytes)} bytes`,
              section: null,
              funcIndex: null,
              offset: 0,
              bytesHex: null,
              facts: null,
              oracle: { used: false, name: null, checked: 0 },
              disagreements: [],
            },
            null,
            2,
          ) + "\n",
        );
        return EXIT_REJECTED;
      }
      return usageError(read.detail);
    }
    rawBytes = [];
    for (let i = 0; i < read.bytes.length; i++) {
      rawBytes.push(read.bytes[i] as number);
    }
  } else {
    let text = hexArg ?? "";
    if (fileArg !== null) {
      const read = readRegularTextFileBounded(fileArg, maxModuleBytes * 8);
      if (read.ok === false) {
        return usageError(read.kind === "too-large" ? `${fileArg} exceeds hex input size cap` : read.detail);
      }
      text = read.text;
    }
    const parsed = parseHexInput(text);
    if (parsed.ok === false) {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: parsed.error.code,
            message: parsed.error.message,
            line: parsed.error.line,
          },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    rawBytes = parsed.bytes;
  }

  let hostImports: readonly BrowserHostImportSpec[] | undefined = undefined;
  if (hostImportsFile !== null) {
    const read = readRegularTextFileBounded(hostImportsFile, MAX_HOST_IMPORTS_FILE_BYTES);
    if (read.ok === false) {
      return usageError(
        read.kind === "too-large"
          ? `${hostImportsFile} exceeds host-imports file size cap`
          : `cannot read --host-imports-file ${hostImportsFile}: ${read.detail}`,
      );
    }
    const parsedHi = parseBrowserHostImportsJson(read.text, profile !== null && profile.memory.addressType === "i64");
    if (parsedHi.ok === false) return usageError(`${hostImportsFile}: ${parsedHi.message}`);
    hostImports = parsedHi.imports;
  }

  if (componentMode) {
    const compResult = validateWasmComponentBytes(rawBytes, {
      maxBytes: maxModuleBytes,
      simd: !noSimd,
      features: wasmFeatures,
    });
    process.stdout.write(JSON.stringify(compResult, null, 2) + "\n");
    return compResult.ok ? EXIT_OK : EXIT_REJECTED;
  }

  const simd = noSimd ? false : (profile !== null ? profile.simd : true);
  const result = validateWasmModuleBytes(rawBytes, {
    profile,
    simd,
    requirePadded,
    maxModuleBytes,
    allowBoundedMemoryGrow,
    allowUnboundedMemory,
    hostImports,
    wasiGrants,
    features: wasmFeatures,
  });
  process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  return result.ok ? EXIT_OK : EXIT_REJECTED;
}

const MAX_SOURCE_TEXT_BYTES = 4 * 1024 * 1024;

/**
 * Reads a regular text file up to `maxBytes` via `openSync(REGULAR_READ_FLAGS)` + `fstatSync`
 * + bounded `readSync`, refusing symlinks, devices, FIFOs, and oversized inputs without TOCTOU.
 */
function readBoundedTextFile(
  path: string,
  maxBytes: number,
): { ok: true; text: string } | { ok: false; message: string } {
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    return { ok: false, message: (error as Error).message };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, message: path + " must be a regular file" };
    }
    if (st.size > maxBytes) {
      return { ok: false, message: path + " exceeds " + String(maxBytes) + "-byte limit" };
    }
    const buf = Buffer.allocUnsafe(maxBytes + 1);
    let total = 0;
    while (total <= maxBytes) {
      const n = readSync(fd, buf, total, maxBytes + 1 - total, null);
      if (n <= 0) break;
      total += n;
    }
    if (total > maxBytes) {
      return { ok: false, message: path + " exceeds " + String(maxBytes) + "-byte limit" };
    }
    return { ok: true, text: buf.subarray(0, total).toString("utf8") };
  } catch (error) {
    return { ok: false, message: (error as Error).message };
  } finally {
    closeSync(fd);
  }
}

/** Parses per-exception hit counts from a `zero fuzz --project` JSON report. */
function parseFuzzHitsFile(path: string): Map<string, number> | null {
  const file = readBoundedTextFile(path, MAX_JSON_CHARS);
  if (file.ok === false) return null;
  const parsed = parseJson(file.text);
  if (parsed.ok === false) return null;
  const root = asObj(parsed.value);
  if (root === null) return null;
  const cov = asObj(objGet(root, "exception_coverage"));
  if (cov === null) return null;
  const hitsArr = asArr(objGet(cov, "hits"));
  if (hitsArr === null) return null;
  const out = new Map<string, number>();
  for (let i = 0; i < hitsArr.length; i++) {
    const item = asObj(hitsArr[i] as JsonValue);
    if (item === null) continue;
    const id = asString(objGet(item, "id"));
    const count = asSafeInt(objGet(item, "hits"));
    if (id !== null && count !== null && count >= 0) {
      out.set(id, count);
    }
  }
  return out;
}

function auditCommand(args: readonly string[]): number {
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const projectArg = flagValue(args, "--project");
  const sourceArg = flagValue(args, "--source");
  const rangeArg = flagValue(args, "--range");
  const fuzzReportArg = flagValue(args, "--fuzz-report");
  const maxImageArg = flagValue(args, "--max-image-bytes");
  if (projectArg === null) {
    return usageError("audit needs --project <dir>");
  }
  let maxImageBytes: number | undefined = undefined;
  if (maxImageArg !== null) {
    const parsedMax = parseMaxImageBytes(maxImageArg);
    if (parsedMax === null) {
      return usageError(MAX_IMAGE_BYTES_USAGE);
    }
    maxImageBytes = parsedMax;
  }
  const loaded = loadProject(projectArg, { maxImageBytes, allowMissingSpecFiles: true });
  if (loaded.ok === false) {
    process.stdout.write(JSON.stringify({ ok: false, code: loaded.code, message: loaded.message }, null, 2) + "\n");
    return EXIT_REJECTED;
  }
  let sourceText: string | null = null;
  if (sourceArg !== null) {
    const read = readBoundedTextFile(sourceArg, MAX_SOURCE_TEXT_BYTES);
    if (read.ok === false) {
      return usageError("cannot read --source " + sourceArg + ": " + read.message);
    }
    sourceText = read.text;
  }
  let fuzzHitsById: Map<string, number> | null = null;
  if (fuzzReportArg !== null) {
    fuzzHitsById = parseFuzzHitsFile(fuzzReportArg);
    if (fuzzHitsById === null) {
      return usageError("cannot parse --fuzz-report " + fuzzReportArg);
    }
  }
  const report = auditProject({
    project: loaded.project,
    sourceText,
    sourceName: sourceArg,
    sourceRangeId: rangeArg,
    fuzzHitsById,
  });
  if (mode.compact) {
    process.stdout.write(
      JSON.stringify({
        ok: report.ok,
        code: report.code,
        project: report.project,
        total_exceptions: report.total_exceptions,
        max_exceptions: report.max_exceptions,
        unsafe_bytes: report.unsafe_bytes,
        total_code_bytes: report.total_code_bytes,
        problems: report.problems.slice(0, 10),
      }) + "\n",
    );
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function projectVerifyCommand(args: readonly string[]): number {
  const projectArg = flagValue(args, "--project");
  const layoutArg = flagValue(args, "--layout");
  const maxBssArg = flagValue(args, "--max-bss-bytes");
  const maxImageArg = flagValue(args, "--max-image-bytes");
  const cetArg = flagValue(args, "--cet");
  const btiPacArg = flagValue(args, "--bti-pac");
  const indirectArg = flagValue(args, "--indirect-targets");
  const sourceArg = flagValue(args, "--source");
  const rangeArg = flagValue(args, "--range");
  const requireGuardGaps = args.indexOf("--require-guard-gaps") >= 0;
  const full = args.indexOf("--full") >= 0;
  const trustLocalReceipt = args.indexOf("--trust-local-receipt") >= 0;
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;
  if (projectArg === null) {
    return usageError("verify needs --project <dir>");
  }
  let layout: ElfLayout = "envelope";
  if (layoutArg !== null) {
    if (layoutArg !== "envelope" && layoutArg !== "standalone") {
      return usageError(`unknown --layout "${layoutArg}"; expected "envelope" or "standalone"`);
    }
    layout = layoutArg;
  }
  let maxBssBytes: number | undefined = undefined;
  if (maxBssArg !== null) {
    const parsedBss = parseNonNegInt(maxBssArg);
    if (parsedBss === null || parsedBss < MAX_IMAGE_BYTES || parsedBss > MAX_BSS_BYTES) {
      return usageError(
        `--max-bss-bytes must be an integer between ${String(MAX_IMAGE_BYTES)} and ${String(MAX_BSS_BYTES)}`,
      );
    }
    maxBssBytes = parsedBss;
  }
  let maxImageBytes: number | undefined = undefined;
  if (maxImageArg !== null) {
    const parsedMax = parseMaxImageBytes(maxImageArg);
    if (parsedMax === null) {
      return usageError(MAX_IMAGE_BYTES_USAGE);
    }
    maxImageBytes = parsedMax;
  }
  let cet: ElfCetPolicy = "optional";
  if (cetArg !== null) {
    if (cetArg !== "optional" && cetArg !== "required") {
      return usageError(`unknown --cet "${cetArg}"; expected "optional" or "required"`);
    }
    cet = cetArg;
  }
  let btiPac: ElfCetPolicy = "optional";
  if (btiPacArg !== null) {
    if (btiPacArg !== "optional" && btiPacArg !== "required") {
      return usageError(`unknown --bti-pac "${btiPacArg}"; expected "optional" or "required"`);
    }
    btiPac = btiPacArg;
  }
  const indirectTargets: number[] = [];
  if (indirectArg !== null && indirectArg.trim().length > 0) {
    const parts = indirectArg.split(",");
    for (let i = 0; i < parts.length; i++) {
      const token = (parts[i] as string).trim();
      const parsedVa = parseNonNegInt(token);
      if (parsedVa === null) {
        return usageError(`invalid --indirect-targets entry "${token}"`);
      }
      indirectTargets.push(parsedVa);
    }
  }
  let sourceText: string | null = null;
  if (sourceArg !== null) {
    const read = readBoundedTextFile(sourceArg, MAX_SOURCE_TEXT_BYTES);
    if (read.ok === false) {
      return usageError("cannot read --source " + sourceArg + ": " + read.message);
    }
    sourceText = read.text;
  }
  const subRegionsRes = parseWasmSubRegionsFlags(args);
  if (subRegionsRes.ok === false) return subRegionsRes.status;
  const jobsRes = parseJobsFlag(flagValue(args, "--jobs"));
  if (jobsRes.ok === false) return usageError(jobsRes.message);
  const cacheDirArg = flagValue(args, "--cache-dir");
  const verifyCache = createVerifyCacheCapability({
    command: "verify",
    full,
    cacheDir: cacheDirArg,
    projectDir: projectArg,
    toolVersion: VERSION,
  });
  /* A project that places nothing from the catalog never resolves a root (see
   * `CatalogSnapshotRegistry`), so only a project with a placement needs the catalog at all. */
  const catalogRegistry = createCatalogSnapshotRegistry(null, verifyCache);
  let report: ReturnType<typeof verifyProject>;
  try {
    report = verifyProject({
      projectDir: projectArg,
      verifierVersion: VERSION,
      layout,
      maxBssBytes,
      maxImageBytes,
      requireGuardGaps,
      cet,
      btiPac,
      indirectTargets,
      memorySubRegions: subRegionsRes.regions,
      full,
      trustLocalReceipt,
      jobs: jobsRes.jobs,
      sourceText,
      sourceName: sourceArg,
      sourceRangeId: rangeArg,
      catalogRegistry,
      verifyCache,
    });
  } finally {
    verifyCache?.flush();
  }
  if (compact) {
    if (report.ok) {
      const ranges: { range_id: string; kind: "authored" | "catalog" | "data"; ok: boolean; bytes: number; cached: boolean }[] = [];
      for (let i = 0; i < report.ranges.length; i++) {
        const r = report.ranges[i]!;
        ranges.push({
          range_id: r.range_id,
          kind: r.kind,
          ok: r.ok,
          bytes: r.bytes,
          cached: r.cached,
        });
      }
      process.stdout.write(
        JSON.stringify({
          ok: true,
          code: report.code,
          verdict: report.verdict,
          project: report.project,
          target: report.target,
          abi: report.abi,
          ranges,
          cached_ranges: report.cached_ranges,
          verified_ranges: report.verified_ranges,
          waived_ranges: report.waived_ranges ?? 0,
          receipt_shortcut: report.receipt_shortcut,
        }) + "\n",
      );
    } else {
      const failedRanges: { range_id: string; code: string; message: string; offset: number | null }[] = [];
      for (let i = 0; i < report.ranges.length; i++) {
        const r = report.ranges[i]!;
        if (!r.ok) {
          failedRanges.push({
            range_id: r.range_id,
            code: r.code,
            message: r.message,
            offset: r.offset,
          });
        }
      }
      const elfError =
        report.elf !== null && !report.elf.ok
          ? { code: report.elf.code, message: report.elf.message }
          : null;
      process.stdout.write(
        JSON.stringify({
          ok: false,
          code: report.code,
          message: report.message,
          project: report.project,
          failed_ranges: failedRanges,
          elf_error: elfError,
          lint_problems: report.lint.problems.slice(0, 10),
        }) + "\n",
      );
    }
    return report.ok ? EXIT_OK : EXIT_REJECTED;
  }
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function wasmPatchCheckCommand(args: readonly string[]): number {
  const wasmArg = flagValue(args, "--wasm");
  const fpArg = flagValue(args, "--fingerprint");
  const replArg = flagValue(args, "--replacement");
  const placeholderArg = flagValue(args, "--fallback-call-placeholder");
  const targetArg = flagValue(args, "--target");

  if (wasmArg === null) {
    return usageError("wasm-patch-check requires --wasm <path>");
  }
  if (fpArg === null) {
    return usageError("wasm-patch-check requires --fingerprint <path>");
  }
  if (placeholderArg !== null && replArg === null) {
    return usageError("--fallback-call-placeholder requires --replacement <path>");
  }
  if (replArg !== null && placeholderArg === null) {
    return usageError("--replacement requires --fallback-call-placeholder <idx>");
  }

  let memory64 = false;
  let threads = false;
  if (targetArg !== null) {
    if (!isWasmTarget(targetArg)) {
      return usageError(`unknown wasm target "${targetArg}"`);
    }
    memory64 = targetArg.startsWith("wasm64-");
    threads = targetArg.endsWith("-threads");
  }

  let placeholderIdx: number | null = null;
  if (placeholderArg !== null) {
    if (!/^[0-9]+$/.test(placeholderArg.trim())) {
      return usageError(`invalid --fallback-call-placeholder "${placeholderArg}": expected non-negative integer`);
    }
    const parsedIdx = Number(placeholderArg.trim());
    if (!Number.isSafeInteger(parsedIdx) || parsedIdx < 0 || parsedIdx > 0xffffffff) {
      return usageError(`--fallback-call-placeholder "${placeholderArg}" is out of u32 range`);
    }
    placeholderIdx = parsedIdx;
  }

  const fpRead = readRegularTextFileBounded(fpArg, MAX_WASM_FINGERPRINT_FILE_BYTES);
  if (fpRead.ok === false) {
    const detail = fpRead.kind === "too-large" ? `exceeds ${String(MAX_WASM_FINGERPRINT_FILE_BYTES)} bytes` : fpRead.detail;
    return usageError(`cannot read --fingerprint file "${fpArg}": ${detail}`);
  }
  const fpParsed = parseWasmFingerprintJson(fpRead.text);
  if (fpParsed.ok === false) {
    process.stdout.write(JSON.stringify({ ok: false, code: fpParsed.code, message: fpParsed.message }, null, 2) + "\n");
    return EXIT_REJECTED;
  }

  const wasmRead = readWasmFileBounded(wasmArg, MAX_DECODE_MODULE_BYTES);
  if (wasmRead.ok === false) {
    if (wasmRead.kind === "too-large") {
      process.stdout.write(
        JSON.stringify(
          {
            ok: false,
            code: "module-size-limit",
            message: `WebAssembly module (${String(wasmRead.size)} bytes) exceeds limit of ${String(MAX_DECODE_MODULE_BYTES)} bytes`,
          },
          null,
          2,
        ) + "\n",
      );
      return EXIT_REJECTED;
    }
    return usageError(`cannot read --wasm file "${wasmArg}": ${wasmRead.detail}`);
  }

  let replacementBytes: number[] | null = null;
  if (replArg !== null) {
    const replRead = readRegularTextFileBounded(replArg, MAX_WASM_REPLACEMENT_BODY_BYTES * 8);
    if (replRead.ok === false) {
      const detail =
        replRead.kind === "too-large" ? `exceeds ${String(MAX_WASM_REPLACEMENT_BODY_BYTES * 8)} bytes` : replRead.detail;
      return usageError(`cannot read --replacement file "${replArg}": ${detail}`);
    }
    const hexParsed = parseHexInput(replRead.text);
    if (hexParsed.ok === false) {
      process.stdout.write(
        JSON.stringify({ ok: false, code: hexParsed.error.code, message: hexParsed.error.message }, null, 2) + "\n",
      );
      return EXIT_REJECTED;
    }
    replacementBytes = hexParsed.bytes;
  }

  const report = checkWasmPatchFingerprint(Array.from(wasmRead.bytes), fpParsed.spec, {
    memory64,
    threads,
    replacementBytes,
    fallbackCallPlaceholder: placeholderIdx,
  });
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function nativePatchCheckCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const symbolArg = flagValue(args, "--symbol");
  const symbolVaArg = flagValue(args, "--symbol-va");
  const replArg = flagValue(args, "--replacement");
  const hexArg = flagValue(args, "--hex");
  const targetArg = flagValue(args, "--target");
  const placementArg = flagValue(args, "--placement");
  const allowDirectCallersOnly = args.indexOf("--allow-direct-callers-only") >= 0;
  const profileArg = flagValue(args, "--profile");
  const abiArg = flagValue(args, "--abi");
  const signatureArg = flagValue(args, "--signature");
  const justificationArg = flagValue(args, "--contract-justification");
  const clobberBasisArg = flagValue(args, "--clobber-basis");
  const extraClobbersArg = flagValue(args, "--extra-clobbers");
  const clobberJustArg = flagValue(args, "--clobber-justification");
  const structBoundsArg = flagValue(args, "--struct-bounds");
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;

  if (elfArg === null || elfArg.length === 0) {
    return usageError("native-patch-check needs --elf <path>");
  }
  if (symbolArg === null || symbolArg.length === 0) {
    return usageError("native-patch-check needs --symbol <name>");
  }
  if ((replArg === null && hexArg === null) || (replArg !== null && hexArg !== null)) {
    return usageError("native-patch-check needs exactly one of --replacement <hex-file> or --hex \"<bytes>\"");
  }
  if (justificationArg !== null && signatureArg === null) {
    return usageError("--contract-justification requires --signature <kind>");
  }

  let clobberAssumption: NativePatchClobberAssumption | null = null;
  const anyClobberFlag = clobberBasisArg !== null || extraClobbersArg !== null || clobberJustArg !== null;
  if (anyClobberFlag) {
    if (clobberBasisArg === null || extraClobbersArg === null || clobberJustArg === null) {
      return usageError(
        "explicit clobber assumption requires all three of --clobber-basis, --extra-clobbers, and --clobber-justification",
      );
    }
    if (
      clobberBasisArg !== "stb-global-sysv-c-abi" &&
      clobberBasisArg !== "stb-global-aapcs64-c-abi" &&
      clobberBasisArg !== "verified-callers-dead"
    ) {
      const obj = {
        ok: false,
        code: "clobber-assumption-invalid",
        message: `unsupported --clobber-basis "${clobberBasisArg}"`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    const basis: NativePatchClobberBasis = clobberBasisArg;
    const rawRegs = extraClobbersArg
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);
    clobberAssumption = {
      basis,
      extra_clobbers: rawRegs,
      justification: clobberJustArg,
    };
  }

  let structBounds: NativePatchStructBounds | null = null;
  if (structBoundsArg !== null) {
    const sbRead = readRegularTextFileBounded(structBoundsArg, 65_536);
    if (sbRead.ok === false) {
      const detail = sbRead.kind === "too-large" ? "exceeds 65536 bytes" : sbRead.detail;
      return usageError(`cannot read --struct-bounds file "${structBoundsArg}": ${detail}`);
    }
    const sbParsed = parseStructBoundsJson(sbRead.text);
    if (sbParsed.ok === false) {
      const obj = { ok: false, code: sbParsed.code, message: sbParsed.message };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    structBounds = sbParsed.bounds;
  }

  let argContract: NativePatchArgContract = { kind: "opaque-ints" };
  if (signatureArg !== null) {
    const validated = validateArgContract(signatureArg, justificationArg);
    if (validated.ok === false) {
      const obj = { ok: false, code: validated.code, message: validated.message };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    argContract = validated.contract;
  }

  let placement: "in-place" | "new-segment" = "in-place";
  if (placementArg !== null) {
    if (placementArg !== "in-place" && placementArg !== "new-segment") {
      return usageError(`native-patch-check --placement must be in-place or new-segment (got "${placementArg}")`);
    }
    placement = placementArg;
  }
  if (allowDirectCallersOnly && placement !== "new-segment") {
    return usageError("--allow-direct-callers-only requires --placement new-segment");
  }

  let expectedTarget: ForeignTargetId | null = null;
  if (targetArg !== null) {
    if (targetArg !== "linux-x86_64" && targetArg !== "linux-aarch64") {
      return usageError(`native-patch-check --target must be linux-x86_64 or linux-aarch64 (got "${targetArg}")`);
    }
    expectedTarget = targetArg;
  }

  let symbolVa: number | null = null;
  if (symbolVaArg !== null) {
    symbolVa = parseNonNegativeInt(symbolVaArg);
    if (symbolVa === null) {
      return usageError(`invalid --symbol-va value: ${symbolVaArg}`);
    }
  }

  let replacementBytes: number[];
  if (replArg !== null) {
    const replRead = readRegularTextFileBounded(replArg, MAX_NATIVE_PATCH_SPLICE_BYTES * 8);
    if (replRead.ok === false) {
      const detail =
        replRead.kind === "too-large" ? `exceeds ${String(MAX_NATIVE_PATCH_SPLICE_BYTES * 8)} bytes` : replRead.detail;
      return usageError(`cannot read --replacement file "${replArg}": ${detail}`);
    }
    const hexParsed = parseHexInput(replRead.text);
    if (hexParsed.ok === false) {
      const obj = { ok: false, code: hexParsed.error.code, message: hexParsed.error.message };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    replacementBytes = hexParsed.bytes;
  } else {
    const hexParsed = parseHexInput(hexArg as string);
    if (hexParsed.ok === false) {
      const obj = { ok: false, code: hexParsed.error.code, message: hexParsed.error.message };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    replacementBytes = hexParsed.bytes;
  }

  const elfRead = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (elfRead.ok === false) {
    if (elfRead.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfArg} is ${String(elfRead.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(elfRead.detail);
  }

  let profile: LeafProfile | null = null;
  if (profileArg !== null) {
    const p = profileById(profileArg) ?? arm64ProfileById(profileArg);
    if (p === null) {
      return usageError(`unknown --profile: ${profileArg}`);
    }
    profile = p;
  }

  const report = checkNativePatch(elfRead.bytes, {
    symbol: symbolArg,
    symbolVa,
    replacementBytes,
    expectedTarget,
    placement,
    allowDirectCallersOnly,
    profile,
    abi: abiArg,
    argContract,
    clobberAssumption,
    structBounds,
  });
  process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function nativePatchFuzzCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const manifestArg = flagValue(args, "--manifest");
  const seedArg = flagValue(args, "--seed");
  const casesArg = flagValue(args, "--cases");
  const maxInputArg = flagValue(args, "--max-input");
  const outArg = flagValue(args, "--out");
  const allowReduced = args.indexOf("--allow-reduced-cases") >= 0;
  const requireNamespaces = args.indexOf("--require-namespaces") >= 0;
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;

  if (elfArg === null || elfArg.length === 0) {
    return usageError("native-patch-fuzz needs --elf <path>");
  }
  if (manifestArg === null || manifestArg.length === 0) {
    return usageError("native-patch-fuzz needs --manifest <path>");
  }
  if (seedArg === null || seedArg.length === 0) {
    return usageError("native-patch-fuzz needs an explicit deterministic --seed <u32>");
  }
  const seed = parseNonNegativeInt(seedArg);
  if (seed === null || seed > 0xffffffff) {
    return usageError(`invalid --seed value (expected 32-bit unsigned integer): ${seedArg}`);
  }

  let cases: number | undefined = undefined;
  if (casesArg !== null) {
    const parsed = parseNonNegativeInt(casesArg);
    if (parsed === null || parsed <= 0) {
      return usageError(`invalid --cases value: ${casesArg}`);
    }
    cases = parsed;
  }

  let maxInputBytes: number | undefined = undefined;
  if (maxInputArg !== null) {
    const parsed = parseNonNegativeInt(maxInputArg);
    if (parsed === null || parsed <= 0) {
      return usageError(`invalid --max-input value: ${maxInputArg}`);
    }
    maxInputBytes = parsed;
  }

  const elfRead = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (elfRead.ok === false) {
    if (elfRead.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfArg} is ${String(elfRead.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(elfRead.detail);
  }

  const manRead = readManifestFileBounded(manifestArg, MAX_NATIVE_PATCH_MANIFEST_BYTES);
  if (manRead.ok === false) {
    if (manRead.kind === "too-large") {
      const obj = { ok: false, code: "manifest-too-large", message: manRead.detail };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(manRead.detail);
  }

  const parsedMan = parseNativePatchManifestJson(manRead.text);
  if (parsedMan.ok === false) {
    const obj = { ok: false, code: parsedMan.code, message: parsedMan.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }

  const report = runNativePatchFuzz(elfRead.bytes, parsedMan.manifest, {
    seed,
    cases,
    allowReducedCases: allowReduced,
    maxInputBytes,
    requireNamespaces,
  });

  if (outArg !== null && outArg.length > 0 && report.ok) {
    const outBytes = Buffer.from(JSON.stringify(report, null, 2) + "\n", "utf8");
    const wr = writeBytesAtomic(outArg, outBytes, 0o644);
    if (wr.ok === false) {
      return usageError(wr.detail);
    }
  }

  process.stdout.write((compact ? JSON.stringify(report) : JSON.stringify(report, null, 2)) + "\n");
  return report.ok ? EXIT_OK : EXIT_REJECTED;
}

function nativePatchApplyCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const manifestArg = flagValue(args, "--manifest");
  const outArg = flagValue(args, "--out");
  const receiptArg = flagValue(args, "--receipt");
  const fuzzEvArg = flagValue(args, "--fuzz-evidence");
  const proofEvArg = flagValue(args, "--proof-evidence");
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;

  if (elfArg === null || elfArg.length === 0) {
    return usageError("native-patch-apply needs --elf <path>");
  }
  if (manifestArg === null || manifestArg.length === 0) {
    return usageError("native-patch-apply needs --manifest <path>");
  }
  if (outArg === null || outArg.length === 0) {
    return usageError("native-patch-apply needs --out <path>");
  }

  let fuzzEvidence: NativePatchFuzzEvidence | null = null;
  if (fuzzEvArg !== null && fuzzEvArg.length > 0) {
    const evRead = readManifestFileBounded(fuzzEvArg, MAX_EVIDENCE_JSON_BYTES);
    if (evRead.ok === false) {
      if (evRead.kind === "too-large") {
        const obj = { ok: false, code: "fuzz-evidence-too-large", message: evRead.detail };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(evRead.detail);
    }
    const parsedEv = parseFuzzEvidenceJson(evRead.text);
    if (parsedEv.ok === false) {
      const obj = { ok: false, code: parsedEv.code, message: parsedEv.message };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    fuzzEvidence = parsedEv.evidence;
  }

  let proofEvidence: NativePatchProofEvidence | null = null;
  if (proofEvArg !== null && proofEvArg.length > 0) {
    const evRead = readManifestFileBounded(proofEvArg, MAX_EVIDENCE_JSON_BYTES);
    if (evRead.ok === false) {
      if (evRead.kind === "too-large") {
        const obj = { ok: false, code: "proof-evidence-too-large", message: evRead.detail };
        process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
        return EXIT_REJECTED;
      }
      return usageError(evRead.detail);
    }
    const parsedEv = parseProofEvidenceJson(evRead.text);
    if (parsedEv.ok === false) {
      const obj = { ok: false, code: parsedEv.code, message: parsedEv.message };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    proofEvidence = parsedEv.evidence;
  }

  const elfRead = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (elfRead.ok === false) {
    if (elfRead.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfArg} is ${String(elfRead.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(elfRead.detail);
  }

  const manRead = readManifestFileBounded(manifestArg, MAX_NATIVE_PATCH_MANIFEST_BYTES);
  if (manRead.ok === false) {
    if (manRead.kind === "too-large") {
      const obj = { ok: false, code: "manifest-too-large", message: manRead.detail };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(manRead.detail);
  }

  const parsedMan = parseNativePatchManifestJson(manRead.text);
  if (parsedMan.ok === false) {
    const obj = { ok: false, code: parsedMan.code, message: parsedMan.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }

  const applied = applyNativePatch(elfRead.bytes, parsedMan.manifest, {
    fuzzEvidence,
    proofEvidence,
  });
  if (applied.ok === false) {
    process.stdout.write((compact ? JSON.stringify(applied) : JSON.stringify(applied, null, 2)) + "\n");
    return EXIT_REJECTED;
  }

  const writeRes = writeBytesAtomic(outArg, applied.outputBytes, 0o755);
  if (writeRes.ok === false) {
    return usageError(writeRes.detail);
  }

  if (receiptArg !== null && receiptArg.length > 0) {
    const receiptBytes = Buffer.from(JSON.stringify(applied.receipt, null, 2) + "\n", "utf8");
    const recWrite = writeBytesAtomic(receiptArg, receiptBytes, 0o644);
    if (recWrite.ok === false) {
      return usageError(recWrite.detail);
    }
  }

  const payload = {
    ok: true,
    code: applied.code,
    message: applied.message,
    out: outArg,
    receipt_path: receiptArg,
    receipt: applied.receipt,
  };
  process.stdout.write((compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2)) + "\n");
  return EXIT_OK;
}

function nativePatchRevertCommand(args: readonly string[]): number {
  const elfArg = flagValue(args, "--elf");
  const manifestArg = flagValue(args, "--manifest");
  const outArg = flagValue(args, "--out");
  const mode = resolveOutputMode(args);
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;

  if (elfArg === null || elfArg.length === 0) {
    return usageError("native-patch-revert needs --elf <path>");
  }
  if (manifestArg === null || manifestArg.length === 0) {
    return usageError("native-patch-revert needs --manifest <path>");
  }
  if (outArg === null || outArg.length === 0) {
    return usageError("native-patch-revert needs --out <path>");
  }

  const elfRead = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
  if (elfRead.ok === false) {
    if (elfRead.kind === "too-large") {
      const obj = {
        ok: false,
        code: "elf-too-large",
        message: `${elfArg} is ${String(elfRead.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
      };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(elfRead.detail);
  }

  const manRead = readManifestFileBounded(manifestArg, MAX_NATIVE_PATCH_MANIFEST_BYTES);
  if (manRead.ok === false) {
    if (manRead.kind === "too-large") {
      const obj = { ok: false, code: "manifest-too-large", message: manRead.detail };
      process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
      return EXIT_REJECTED;
    }
    return usageError(manRead.detail);
  }

  const parsedMan = parseNativePatchManifestJson(manRead.text);
  if (parsedMan.ok === false) {
    const obj = { ok: false, code: parsedMan.code, message: parsedMan.message };
    process.stdout.write((compact ? JSON.stringify(obj) : JSON.stringify(obj, null, 2)) + "\n");
    return EXIT_REJECTED;
  }

  const reverted = revertNativePatch(elfRead.bytes, parsedMan.manifest);
  if (reverted.ok === false) {
    process.stdout.write((compact ? JSON.stringify(reverted) : JSON.stringify(reverted, null, 2)) + "\n");
    return EXIT_REJECTED;
  }

  const writeRes = writeBytesAtomic(outArg, reverted.revertedBytes, 0o755);
  if (writeRes.ok === false) {
    return usageError(writeRes.detail);
  }

  const payload = {
    ok: true,
    code: reverted.code,
    message: reverted.message,
    out: outArg,
    bytes: reverted.bytes,
    input_binary_sha256: reverted.input_binary_sha256,
    patched_binary_sha256: reverted.patched_binary_sha256,
    manifest_sha256: reverted.manifest_sha256,
  };
  process.stdout.write((compact ? JSON.stringify(payload) : JSON.stringify(payload, null, 2)) + "\n");
  return EXIT_OK;
}

/** The evaluator commands the `zero` entry point forwards to this module. */
export const EVALUATOR_COMMANDS: readonly string[] = [
  "verify",
  "audit",
  "verify-leaf",
  "infer-contract",
  "symbols",
  "native-patch-check",
  "native-patch-apply",
  "native-patch-revert",
  "verify-wasm-leaf",
  "verify-elf",
  "validate-wasm",
  "wasm-patch-check",
  "run-leaf",
  "trace-leaf",
  "trace",
  "run-elf",
  "fuzz",
  "catalog",
];

export function runEvaluator(argv: readonly string[]): number {
  const args: readonly string[] = argv.slice(2);
  const wantsJson: boolean = args.includes("--json");
  const command: string = args.length > 0 ? (args[0] as string) : "";

  if (command === "--version" || command === "-v" || command === "version") {
    process.stdout.write((wantsJson ? versionReport() : `${NAME} ${VERSION} (${TARGET})`) + "\n");
    return EXIT_OK;
  }

  if (command === "--help" || command === "-h" || command === "help") {
    process.stdout.write((wantsJson ? helpReport() : USAGE) + "\n");
    return EXIT_OK;
  }

  const flagOwner: string = command === "catalog" && args.length > 1 ? "catalog " + (args[1] as string) : command;
  if (flagOwner === "catalog place") {
    return catalogPlaceCommand(args.slice(2));
  }
  if (flagOwner === "catalog dependents") {
    return catalogDependentsCommand(args.slice(2));
  }
  const unknownFlag: string | null = unknownFlagMessage(flagOwner, args.slice(1));
  if (unknownFlag !== null) {
    return usageError(unknownFlag);
  }

  if (command === "verify") {
    return projectVerifyCommand(args.slice(1));
  }

  if (command === "audit") {
    return auditCommand(args.slice(1));
  }

  if (command === "verify-leaf") {
    return verifyCommand(args.slice(1));
  }

  if (command === "infer-contract") {
    return inferContractCommand(args.slice(1));
  }

  if (command === "symbols") {
    return symbolsCommand(args.slice(1));
  }
  if (command === "syscalls-inventory") {
    return syscallsInventoryCommand(args.slice(1));
  }
  if (command === "inspect-elf") {
    return inspectElfCommand(args.slice(1));
  }
  if (command === "native-patch-check") {
    return nativePatchCheckCommand(args.slice(1));
  }
  if (command === "native-patch-fuzz") {
    return nativePatchFuzzCommand(args.slice(1));
  }
  if (command === "native-patch-apply") {
    return nativePatchApplyCommand(args.slice(1));
  }
  if (command === "native-patch-revert") {
    return nativePatchRevertCommand(args.slice(1));
  }
  if (command === "verify-pe") {
    return verifyPeCommand(args.slice(1));
  }
  if (command === "pe-patch-check") {
    return pePatchCheckCommand(args.slice(1));
  }
  if (command === "verify-macho") {
    return verifyMachOCommand(args.slice(1));
  }
  if (command === "macho-patch-check") {
    return machoPatchCheckCommand(args.slice(1));
  }

  if (command === "verify-wasm-leaf") {
    return verifyWasmLeafCommand(args.slice(1));
  }

  if (command === "verify-elf") {
    return verifyElfCommand(args.slice(1));
  }

  if (command === "validate-wasm") {
    return validateWasmCommand(args.slice(1));
  }

  if (command === "wasm-patch-check") {
    return wasmPatchCheckCommand(args.slice(1));
  }

  if (command === "trace") {
    return traceWasmCommand(args.slice(1));
  }

  if (command === "catalog") {
    return catalogCommand(args.slice(1));
  }

  const hosted: number | null = hostCommand(command, args);
  if (hosted !== null) return hosted;

  if (command === "") {
    process.stderr.write(`${NAME}: no command given\n\n${USAGE}\n`);
    return EXIT_USAGE;
  }

  process.stderr.write(
    JSON.stringify({ ok: false, error: "unknown-command", command }) + "\n",
  );
  return EXIT_USAGE;
}


