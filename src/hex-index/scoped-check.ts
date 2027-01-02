/**
 * `--scope` interceptor for the six check commands on the stable CLI:
 *   - `lint`
 *   - `lint-offsets`
 *   - `verify-leaf`
 *   - `verify-wasm-leaf`
 *   - `verify-elf`
 *   - `validate-wasm`
 *
 * Returns null when the command is not one of the six check commands or `--scope` is not
 * present, letting the stable command handle the invocation unchanged.
 *
 * When `--scope` is present, the full check always runs on the entire artifact. Printed
 * output includes the edited span plus every error or refusal anywhere else, and the exit
 * status matches an unscoped run.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";

import { DEFAULT_ARCH, DEFAULT_ARCH_ID, SUPPORTED_ARCHS, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { defaultProfileForArch, profileByIdForArch } from "../arch/dispatch.ts";
import { checkArm64Offsets, lintArm64Source } from "../arm64/hex-tools.ts";
import { MAX_JSON_CHARS, asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { validateContract, type RoutineContract } from "../catalog/schema.ts";
import { sourceForOffset } from "../host/source-json.ts";
import { resolveOutputMode } from "../cli/output-mode.ts";
import { lintSource } from "../lint/lint.ts";
import { checkOffsets } from "../lint/offsets.ts";
import {
  defaultAbiForTarget,
  isKnownTarget,
  KNOWN_TARGETS,
  loadProject,
} from "../project/project.ts";
import { parseCallContext, type CallContext } from "../verify/calls.ts";
import {
  ENVELOPE_BYTES,
  ENVELOPE_SHA256,
  ENVELOPE_VA,
  MAX_BSS_BYTES,
  MAX_HARDENING_IMAGE_BYTES,
  MAX_IMAGE_BYTES,
  MAX_IMAGE_BYTES_USAGE,
  parseMaxImageBytes,
  type AuthoredRange,
  type ElfCetPolicy,
  type ElfLayout,
  type ElfVerifyResult,
} from "../verify/elf.ts";
import {
  deriveStandaloneElfRanges,
  verifyElfAgainstProject,
  verifyStandaloneElf,
} from "../verify/elf-project.ts";
import { verifyLeaf, type LeafProfile, type VerifyResult } from "../verify/index.ts";
import { runSpecSecondChecker, type SpecSecondCheckResult } from "../verify/spec-second-checker.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { parseHexWithMap } from "../verify/source-map.ts";
import { checkWasmOffsets, lintWasmSource } from "../wasm/hex-tools.ts";
import { readWasmFileBounded } from "../wasm/interp/io.ts";
import {
  isWasm64Profile,
  isWasm64Target,
  isWasmTarget,
  isWasmThreadsProfile,
  isWasmThreadsTarget,
  validateWasmTargetAndAbi,
  WASM32_LEAF_PROFILE,
  wasmProfileById,
} from "../wasm/targets.ts";
import {
  WASM_HARD_MAX_MODULE_BYTES,
  WASM_MAX_MODULE_BYTES,
  hasAnyWasmFeature,
  parseWasmFeaturesFromArgv,
  type WasmFuncType,
  type WasmProfile,
  type WasmValType,
} from "../wasm/types.ts";
import {
  MAX_HOST_IMPORTS_FILE_BYTES,
  parseBrowserHostImportsJson,
  type BrowserHostImportSpec,
} from "../wasm/host-imports.ts";
import { validateWasmModuleBytes } from "../wasm/validate.ts";
import { parseWasiGrantFlags } from "../wasm/wasi.ts";
import {
  parseWasmOwnershipJson,
  type WasmOwnershipSpec,
} from "../wasm/ownership.ts";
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
} from "../wasm/verify-leaf.ts";
export type HexIndexCliResult = { readonly status: number; readonly stdout: string; readonly stderr: string };
import { parseNonNegativeOffset, readHexFileBounded } from "./parse.ts";
import {
  buildScopedLintPayload,
  buildScopedOffsetsPayload,
  buildScopedValidateWasmPayload,
  buildScopedVerifyElfPayload,
  buildScopedVerifyLeafPayload,
  buildScopedVerifyWasmLeafPayload,
  parseScopeSpec,
  resolveScopeForElf,
  resolveScopeForHexSource,
  resolveScopeForWasmBinary,
  type ScopedSecondCheckerSummary,
} from "./scope.ts";
import type { ScopeSpec } from "./types.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

function usageResult(message: string): HexIndexCliResult {
  return {
    status: EXIT_USAGE,
    stdout: "",
    stderr: JSON.stringify({ ok: false, error: "usage", message }) + "\n",
  };
}

function jsonResult(status: number, json: string): HexIndexCliResult {
  return {
    status,
    stdout: json.endsWith("\n") ? json : json + "\n",
    stderr: "",
  };
}

function findFlagValue(args: readonly string[], flag: string): string | null {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === flag) {
      const next = i + 1 < args.length ? (args[i + 1] as string) : null;
      return next === null || next.startsWith("--") ? null : next;
    }
    const prefix = flag + "=";
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
  }
  return null;
}

function hasFlagToken(args: readonly string[], flag: string): boolean {
  const prefix = flag + "=";
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === flag || arg.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

function readElfBytesBounded(
  path: string,
  maxBytes: number = MAX_IMAGE_BYTES,
): { ok: true; bytes: number[] } | { ok: false; kind: "unreadable" | "too-large"; detail: string; size: number } {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, kind: "unreadable", detail: `cannot read ${path}: symbolic link refused`, size: 0 };
      }
    } catch {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}`, size: 0 };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}`, size: 0 };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: not a regular file`, size: 0 };
    }
    if (stat.size > maxBytes) {
      return { ok: false, kind: "too-large", detail: `${path} exceeds image cap`, size: stat.size };
    }
    const limit = maxBytes + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const want = limit - total < 65536 ? limit - total : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > maxBytes) {
      return { ok: false, kind: "too-large", detail: `${path} exceeds image cap`, size: total };
    }
    const joined = Buffer.concat(chunks, total);
    const bytes = new Array<number>(joined.length);
    for (let i = 0; i < joined.length; i++) {
      bytes[i] = joined[i] as number;
    }
    return { ok: true, bytes };
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}`, size: 0 };
  } finally {
    closeSync(fd);
  }
}

function runScopedLint(args: readonly string[], scopeSpec: ScopeSpec): HexIndexCliResult {
  const file = findFlagValue(args, "--file");
  if (file === null) {
    return usageResult("lint needs --file <path>");
  }
  const baseText = findFlagValue(args, "--base");
  let base: number | null = null;
  if (baseText !== null) {
    base = parseNonNegativeOffset(baseText);
    if (base === null) {
      return usageResult("--base must be a non-negative integer, in decimal or 0x hex");
    }
  }
  const target = findFlagValue(args, "--target");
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
    return usageResult(`unknown target "${target}"`);
  }
  const read = readHexFileBounded(file);
  if (read.ok === false) {
    return usageResult(read.message);
  }
  const text = read.text;

  const parsed = parseHexWithMap(text, file);
  if (parsed.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: parsed.error.code,
        message: parsed.error.message,
        line: parsed.error.line,
        file,
      }),
    );
  }

  const isThreads =
    target === "wasm32-threads" || target === "wasm64-threads" || (target !== null && isWasmThreadsTarget(target));
  const isWasm64 = target === "wasm64" || target === "wasm64-threads" || (target !== null && isWasm64Target(target));
  const isWasm = target === "wasm32" || target === "wasm32-threads" || isWasm64 || (target !== null && isWasmTarget(target));
  const scopeTarget = isWasm64
    ? isThreads
      ? "wasm64-threads"
      : "wasm64"
    : isWasm
      ? isThreads
        ? "wasm32-threads"
        : "wasm32"
      : target === "linux-aarch64"
        ? "linux-aarch64"
        : "linux-x86_64";
  const resolved = resolveScopeForHexSource(scopeSpec, text, file, scopeTarget, base);
  if (resolved.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({ ok: false, code: resolved.code, message: resolved.message, file }),
    );
  }

  const parsedFeatures = parseWasmFeaturesFromArgv(args);
  if (parsedFeatures.ok === false) {
    return usageResult("lint: " + parsedFeatures.message);
  }
  if (!isWasm && hasAnyWasmFeature(parsedFeatures.features)) {
    return usageResult("lint: --wasm-features requires a WebAssembly --target");
  }

  const outcome = isWasm
    ? lintWasmSource(parsed.map, base, true, isWasm64, isThreads, parsedFeatures.features)
    : target === "linux-aarch64"
      ? lintArm64Source(parsed.map, base)
      : lintSource(parsed.map, base);
  if (outcome.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: outcome.code,
        message: outcome.message,
        line: outcome.line,
        file,
      }),
    );
  }

  const lintMode = resolveOutputMode(args);
  if (lintMode.ok === false) {
    return usageResult(lintMode.detail);
  }
  if (lintMode.compact) {
    const first = outcome.report.problems[0] ?? null;
    if (first === null) {
      return jsonResult(
        EXIT_OK,
        JSON.stringify({
          ok: true,
          code: "lint-clean",
          file: outcome.report.file,
          scope: resolved.scope.spec,
          problems: [],
          advisories: outcome.report.advisories.length,
        }),
      );
    }
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: first.code,
        message: first.message,
        file: outcome.report.file,
        scope: resolved.scope.spec,
        problem_count: outcome.report.problems.length,
        problems: outcome.report.problems.slice(0, 10),
      }),
    );
  }

  const payload = buildScopedLintPayload(outcome.report, resolved.scope);
  return jsonResult(outcome.report.problems.length === 0 ? EXIT_OK : EXIT_REFUSED, payload);
}

function runScopedLintOffsets(args: readonly string[], scopeSpec: ScopeSpec): HexIndexCliResult {
  const file = findFlagValue(args, "--file");
  if (file === null) {
    return usageResult("lint-offsets needs --file <path>");
  }
  const baseText = findFlagValue(args, "--base");
  let base: number | null = null;
  if (baseText !== null) {
    base = parseNonNegativeOffset(baseText);
    if (base === null) {
      return usageResult("--base must be a non-negative integer, in decimal or 0x hex");
    }
  }
  const target = findFlagValue(args, "--target");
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
    return usageResult(`unknown target "${target}"`);
  }
  const read = readHexFileBounded(file);
  if (read.ok === false) {
    return usageResult(read.message);
  }
  const text = read.text;

  const parsed = parseHexWithMap(text, file);
  if (parsed.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: parsed.error.code,
        message: parsed.error.message,
        line: parsed.error.line,
        file,
      }),
    );
  }

  const isThreads =
    target === "wasm32-threads" || target === "wasm64-threads" || (target !== null && isWasmThreadsTarget(target));
  const isWasm64 = target === "wasm64" || target === "wasm64-threads" || (target !== null && isWasm64Target(target));
  const isWasm = target === "wasm32" || target === "wasm32-threads" || isWasm64 || (target !== null && isWasmTarget(target));
  const scopeTarget = isWasm64
    ? isThreads
      ? "wasm64-threads"
      : "wasm64"
    : isWasm
      ? isThreads
        ? "wasm32-threads"
        : "wasm32"
      : target === "linux-aarch64"
        ? "linux-aarch64"
        : "linux-x86_64";
  const resolved = resolveScopeForHexSource(scopeSpec, text, file, scopeTarget, base);
  if (resolved.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({ ok: false, code: resolved.code, message: resolved.message, file }),
    );
  }

  const parsedFeatures = parseWasmFeaturesFromArgv(args);
  if (parsedFeatures.ok === false) {
    return usageResult("lint-offsets: " + parsedFeatures.message);
  }
  if (!isWasm && hasAnyWasmFeature(parsedFeatures.features)) {
    return usageResult("lint-offsets: --wasm-features requires a WebAssembly --target");
  }

  const report = isWasm
    ? checkWasmOffsets(parsed.map, base, true, isWasm64, isThreads, parsedFeatures.features)
    : target === "linux-aarch64"
      ? checkArm64Offsets(parsed.map, base)
      : checkOffsets(parsed.map, base);
  const offMode = resolveOutputMode(args);
  if (offMode.ok === false) {
    return usageResult(offMode.detail);
  }
  if (offMode.compact) {
    const first = report.problems[0] ?? null;
    if (first === null) {
      return jsonResult(
        EXIT_OK,
        JSON.stringify({
          ok: true,
          code: "offsets-match",
          file: report.file,
          scope: resolved.scope.spec,
          problems: [],
        }),
      );
    }
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: first.code,
        message: first.message,
        file: report.file,
        scope: resolved.scope.spec,
        problem_count: report.problems.length,
        problems: report.problems.slice(0, 10),
      }),
    );
  }

  const payload = buildScopedOffsetsPayload(report, resolved.scope);
  return jsonResult(report.problems.length === 0 ? EXIT_OK : EXIT_REFUSED, payload);
}

function loadCallContext(path: string, callerVa: number | null): { ok: true; ctx: CallContext } | { ok: false; result: HexIndexCliResult } {
  const read = readHexFileBounded(path, MAX_JSON_CHARS);
  if (read.ok === false) {
    return { ok: false, result: usageResult(read.message) };
  }
  const parsed = parseJson(read.text);
  if (parsed.ok === false) {
    return {
      ok: false,
      result: usageResult(`invalid JSON in ${path} at offset ${String(parsed.offset)}: ${parsed.message}`),
    };
  }
  const ctx = parseCallContext(parsed.value, callerVa);
  if (ctx.ok === false) {
    return {
      ok: false,
      result: jsonResult(
        EXIT_REFUSED,
        JSON.stringify({ ok: false, code: "contract-violation", message: ctx.message }),
      ),
    };
  }
  return { ok: true, ctx: ctx.context };
}

function loadContract(path: string): { ok: true; contract: RoutineContract } | { ok: false; result: HexIndexCliResult } {
  const read = readHexFileBounded(path, MAX_JSON_CHARS);
  if (read.ok === false) {
    return { ok: false, result: usageResult(read.message) };
  }
  const parsed = parseJson(read.text);
  if (parsed.ok === false) {
    return {
      ok: false,
      result: usageResult(`invalid JSON in ${path} at offset ${String(parsed.offset)}: ${parsed.message}`),
    };
  }
  const validated = validateContract(parsed.value);
  if (validated.ok === false) {
    const first = validated.errors[0];
    const detail = first === undefined ? "invalid contract" : `${first.path}: ${first.message}`;
    return {
      ok: false,
      result: jsonResult(
        EXIT_REFUSED,
        JSON.stringify({ ok: false, code: "contract-violation", message: detail }),
      ),
    };
  }
  return { ok: true, contract: validated.value };
}

function runScopedVerifyLeaf(args: readonly string[], scopeSpec: ScopeSpec): HexIndexCliResult {
  const unsupportedWithScope = [
    "--elf",
    "--symbol",
    "--symbol-va",
    "--abi",
    "--signature",
    "--caller-stack-bytes",
    "--rodata-hex",
    "--rodata-va",
    "--code-va",
  ];
  for (let i = 0; i < unsupportedWithScope.length; i++) {
    const flag = unsupportedWithScope[i] as string;
    if (hasFlagToken(args, flag)) {
      return usageResult(`verify-leaf --scope cannot be combined with ${flag}`);
    }
  }

  const hexArg = findFlagValue(args, "--hex");
  const fileArg = findFlagValue(args, "--file");
  const callsArg = findFlagValue(args, "--calls");
  const callerVaArg = findFlagValue(args, "--caller-va");
  const targetArg = findFlagValue(args, "--target");
  const profileArg = findFlagValue(args, "--profile");
  const contractArg = findFlagValue(args, "--contract");

  if (hexArg !== null && fileArg !== null) {
    return usageResult("pass either --hex or --file, not both");
  }
  if (hexArg === null && fileArg === null) {
    return usageResult("verify-leaf needs --hex \"<bytes>\" or --file <path>");
  }

  const target = targetArg ?? DEFAULT_ARCH_ID;
  if (isKnownTarget(target) === false) {
    return usageResult(`unknown target "${target}"; known targets are ${KNOWN_TARGETS.join(", ")}`);
  }
  if (isWasmTarget(target)) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: "target-not-implemented",
        target,
        message: `use verify-wasm-leaf for target ${target}`,
      }),
    );
  }

  const arch = archById(target) ?? DEFAULT_ARCH;
  let profile: LeafProfile = defaultProfileForArch(arch);
  if (profileArg !== null) {
    const resolvedProfile = profileByIdForArch(arch, profileArg);
    if (resolvedProfile === null) {
      for (const otherId of SUPPORTED_ARCHS) {
        if (otherId === arch.id) continue;
        const otherArch = archById(otherId);
        if (otherArch !== null && profileByIdForArch(otherArch, profileArg) !== null) {
          return usageResult(`profile "${profileArg}" belongs to target ${otherId}, not ${target}`);
        }
      }
      return usageResult(`unknown profile "${profileArg}" for target ${target}`);
    }
    profile = resolvedProfile;
  }

  let text = hexArg ?? "";
  if (fileArg !== null) {
    const read = readHexFileBounded(fileArg);
    if (read.ok === false) {
      return usageResult(read.message);
    }
    text = read.text;
  }

  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: parsed.error.code,
        message: parsed.error.message,
        line: parsed.error.line,
      }),
    );
  }

  let callerVa: number | null = null;
  if (callerVaArg !== null) {
    callerVa = parseNonNegativeOffset(callerVaArg);
    if (callerVa === null) {
      return usageResult(`invalid --caller-va value: ${callerVaArg}`);
    }
  }
  let callCtx: CallContext | null = null;
  if (callsArg !== null) {
    const loaded = loadCallContext(callsArg, callerVa);
    if (loaded.ok === false) return loaded.result;
    callCtx = loaded.ctx;
  }
  let contract: RoutineContract | null = null;
  if (contractArg !== null) {
    const loaded = loadContract(contractArg);
    if (loaded.ok === false) return loaded.result;
    contract = loaded.contract;
  }

  const scopeTarget = arch.id === "linux-aarch64" ? "linux-aarch64" : "linux-x86_64";
  const resolvedScope = resolveScopeForHexSource(
    scopeSpec,
    text,
    fileArg ?? "<hex>",
    scopeTarget,
    null,
  );
  if (resolvedScope.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({ ok: false, code: resolvedScope.code, message: resolvedScope.message }),
    );
  }

  let result: VerifyResult = verifyLeaf(
    parsed.bytes,
    profile,
    callCtx,
    contract,
    parsed.lines,
    parsed.wordOrder,
  );
  const useSecondChecker = hasFlagToken(args, "--second-checker");
  let secondCheckerSummary: ScopedSecondCheckerSummary | null = null;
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
        bytes: parsed.bytes,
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
  const mapped = fileArg !== null ? parseHexWithMap(text, fileArg) : null;
  const source =
    mapped !== null && mapped.ok === true && result.offset !== null
      ? sourceForOffset(mapped.map, result.offset)
      : null;
  const vlMode = resolveOutputMode(args);
  if (vlMode.ok === false) {
    return usageResult(vlMode.detail);
  }
  if (vlMode.compact) {
    if (result.ok) {
      return jsonResult(
        EXIT_OK,
        JSON.stringify({
          ok: true,
          code: result.code,
          bytes: result.leaf.bytes,
          profile: result.leaf.profile,
          instructions: result.instructions.length,
          scope: resolvedScope.scope.spec,
          second_checker: secondCheckerSummary !== null ? secondCheckerSummary : undefined,
        }),
      );
    }
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: result.code,
        message: result.message,
        offset: result.offset,
        bytesHex: result.bytesHex,
        violatedInvariant: result.violatedInvariant,
        source,
        scope: resolvedScope.scope.spec,
        second_checker: secondCheckerSummary !== null ? secondCheckerSummary : undefined,
      }),
    );
  }
  const payload = buildScopedVerifyLeafPayload(result, resolvedScope.scope, source, secondCheckerSummary);
  return jsonResult(result.ok ? EXIT_OK : EXIT_REFUSED, payload);
}

const MAX_ELF_HEX_SOURCE_BYTES: number = 4 * MAX_IMAGE_BYTES;
const MAX_INDIRECT_TARGETS: number = 1024;

function runScopedVerifyElf(args: readonly string[], scopeSpec: ScopeSpec): HexIndexCliResult {
  const elfArg = findFlagValue(args, "--elf");
  const fileArg = findFlagValue(args, "--file");
  const projectArg = findFlagValue(args, "--project");
  const layoutArg = findFlagValue(args, "--layout");
  const targetArg = findFlagValue(args, "--target");
  const profileArg = findFlagValue(args, "--profile");
  const allowSyscallsArg = findFlagValue(args, "--allow-syscalls");
  const maxBssArg = findFlagValue(args, "--max-bss-bytes");
  const maxImageArg = findFlagValue(args, "--max-image-bytes");
  const cetArg = findFlagValue(args, "--cet");
  const btiPacArg = findFlagValue(args, "--bti-pac");
  const indirectArg = findFlagValue(args, "--indirect-targets");
  const requireGuardGaps = hasFlagToken(args, "--require-guard-gaps");

  if (elfArg === null && fileArg === null) return usageResult("verify-elf needs --elf <path> or --file <path.hex>");
  if (elfArg !== null && fileArg !== null) return usageResult("verify-elf accepts either --elf <path> or --file <path.hex>, not both");
  if (elfArg !== null && (elfArg.length === 0 || elfArg.indexOf("\0") >= 0)) {
    return usageResult("verify-elf: invalid --elf path");
  }
  if (fileArg !== null && (fileArg.length === 0 || fileArg.indexOf("\0") >= 0)) {
    return usageResult("verify-elf: invalid --file path");
  }
  if (projectArg !== null && (targetArg !== null || profileArg !== null || allowSyscallsArg !== null)) {
    return usageResult("verify-elf: --target, --profile, and --allow-syscalls cannot be combined with --project");
  }
  let targetArchOverride: ArchDescriptor | undefined = undefined;
  if (targetArg !== null) {
    const resolved = archById(targetArg);
    if (resolved === null) {
      return usageResult(`unknown target "${targetArg}" for verify-elf`);
    }
    targetArchOverride = resolved;
  }

  let layout: ElfLayout = projectArg !== null ? "envelope" : "standalone";
  if (layoutArg !== null) {
    if (layoutArg !== "envelope" && layoutArg !== "standalone") {
      return usageResult(`unknown --layout "${layoutArg}"; expected "envelope" or "standalone"`);
    }
    if (projectArg === null && layoutArg === "envelope") {
      return usageResult("verify-elf --layout envelope requires --project <dir>");
    }
    layout = layoutArg;
  }
  let maxBssBytes: number | undefined = undefined;
  if (maxBssArg !== null) {
    const parsedBss = parseNonNegativeOffset(maxBssArg);
    if (parsedBss === null || parsedBss < MAX_IMAGE_BYTES || parsedBss > MAX_BSS_BYTES) {
      return usageResult(
        `--max-bss-bytes must be an integer between ${String(MAX_IMAGE_BYTES)} and ${String(MAX_BSS_BYTES)}`,
      );
    }
    maxBssBytes = parsedBss;
  }
  let maxImageBytes: number = MAX_IMAGE_BYTES;
  if (maxImageArg !== null) {
    const parsedMax = parseMaxImageBytes(maxImageArg);
    if (parsedMax === null) {
      return usageResult(MAX_IMAGE_BYTES_USAGE);
    }
    maxImageBytes = parsedMax;
  }
  let cet: ElfCetPolicy = "optional";
  if (cetArg !== null) {
    if (cetArg !== "optional" && cetArg !== "required") {
      return usageResult(`unknown --cet "${cetArg}"; expected "optional" or "required"`);
    }
    cet = cetArg;
  }
  let btiPac: ElfCetPolicy = "optional";
  if (btiPacArg !== null) {
    if (btiPacArg !== "optional" && btiPacArg !== "required") {
      return usageResult(`unknown --bti-pac "${btiPacArg}"; expected "optional" or "required"`);
    }
    btiPac = btiPacArg;
  }
  const indirectTargets: number[] = [];
  if (indirectArg !== null && indirectArg.trim().length > 0) {
    const parts = indirectArg.split(",");
    if (parts.length > MAX_INDIRECT_TARGETS) {
      return usageResult(
        `--indirect-targets lists ${String(parts.length)} entries, past the ${String(MAX_INDIRECT_TARGETS)}-entry bound`,
      );
    }
    for (let i = 0; i < parts.length; i++) {
      const token = (parts[i] as string).trim();
      const parsedVa = parseNonNegativeOffset(token);
      if (parsedVa === null) {
        return usageResult(`invalid --indirect-targets entry "${token}"`);
      }
      indirectTargets.push(parsedVa);
    }
  }

  let image: number[];
  if (fileArg !== null) {
    const hexBound = Math.min(4 * maxImageBytes, 4 * MAX_HARDENING_IMAGE_BYTES);
    const readHex = readHexFileBounded(fileArg, Math.max(MAX_ELF_HEX_SOURCE_BYTES, Math.min(hexBound, 16 * 1024 * 1024)));
    if (readHex.ok === false) return usageResult(readHex.message);
    const parsedHex = parseHexInput(readHex.text);
    if (parsedHex.ok === false) return usageResult(`${fileArg}: ${parsedHex.error.message}`);
    if (parsedHex.bytes.length > maxImageBytes) {
      return usageResult(`${fileArg}: packed image (${String(parsedHex.bytes.length)} bytes) exceeds ${String(maxImageBytes)}-byte bound`);
    }
    image = parsedHex.bytes;
  } else {
    const read = readElfBytesBounded(elfArg as string, maxImageBytes);
    if (read.ok === false) {
      if (read.kind === "unreadable") return usageResult(read.detail);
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
      return jsonResult(EXIT_REFUSED, JSON.stringify(refused));
    }
    image = read.bytes;
  }

  let ranges: AuthoredRange[];
  if (projectArg !== null) {
    const loaded = loadProject(projectArg, { maxImageBytes, allowMissingSpecFiles: true });
    if (loaded.ok === false) {
      return jsonResult(EXIT_REFUSED, JSON.stringify({ ok: false, code: loaded.code, message: loaded.message }));
    }
    ranges = [];
    for (let i = 0; i < loaded.project.file.ranges.length; i++) {
      const range = loaded.project.file.ranges[i]!;
      ranges.push({
        range_id: range.range_id,
        file_offset: range.file_offset,
        capacity: range.capacity,
        used_length: range.used_length,
        allowed_edges: range.allowed_edges,
      });
    }
  } else {
    ranges = deriveStandaloneElfRanges(image, targetArchOverride);
  }
  const resolvedScope = resolveScopeForElf(scopeSpec, ranges, image.length);
  if (resolvedScope.ok === false) {
    if (resolvedScope.code === "scope-unsupported") {
      return usageResult(resolvedScope.message);
    }
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({ ok: false, code: resolvedScope.code, message: resolvedScope.message }),
    );
  }

  const verdict =
    projectArg !== null
      ? verifyElfAgainstProject(image, projectArg, {
          layout,
          maxBssBytes,
          maxImageBytes,
          requireGuardGaps,
          cet,
          btiPac,
          indirectTargets,
        })
      : verifyStandaloneElf(image, {
          target: targetArg,
          profile: profileArg,
          allowSyscalls: allowSyscallsArg,
          maxBssBytes,
          maxImageBytes,
          requireGuardGaps,
          cet,
          btiPac,
          indirectTargets,
        });
  if (verdict.status === "usage") {
    return usageResult(verdict.message);
  }
  if (verdict.status === "project") {
    return jsonResult(EXIT_REFUSED, JSON.stringify({ ok: false, code: verdict.code, message: verdict.message }));
  }
  if (verdict.status === "refused") {
    return jsonResult(EXIT_REFUSED, buildScopedVerifyElfPayload(verdict.report, resolvedScope.scope));
  }
  return jsonResult(EXIT_OK, buildScopedVerifyElfPayload(verdict.report, resolvedScope.scope));
}

function parseWasmValTypeList(text: string): WasmValType[] | null {
  const trimmed = text.trim();
  if (trimmed === "" || trimmed === "none" || trimmed === "void") return [];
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

function loadWasmCallContext(path: string): { ok: true; ctx: WasmCallContext } | { ok: false; result: HexIndexCliResult } {
  const read = readHexFileBounded(path, MAX_JSON_CHARS);
  if (read.ok === false) return { ok: false, result: usageResult(read.message) };
  const parsed = parseJson(read.text);
  if (parsed.ok === false) return { ok: false, result: usageResult(`invalid JSON in ${path} at offset ${String(parsed.offset)}: ${parsed.message}`) };
  const root = asObj(parsed.value);
  if (root === null) return { ok: false, result: usageResult(`${path}: expected JSON object`) };
  const selfIdx = asSafeInt(objGet(root, "self"));
  if (selfIdx === null || selfIdx < 0) {
    return { ok: false, result: usageResult(`${path}: expected non-negative integer "self"`) };
  }
  const rawCallees = asArr(objGet(root, "callees"));
  if (rawCallees === null) return { ok: false, result: usageResult(`${path}: expected array "callees"`) };
  const callees: WasmCalleeSpec[] = [];
  for (let i = 0; i < rawCallees.length; i++) {
    const item = asObj(rawCallees[i] ?? null);
    if (item === null) return { ok: false, result: usageResult(`${path}: callees[${String(i)}] must be an object`) };
    const index = asSafeInt(objGet(item, "index"));
    if (index === null || index < 0) return { ok: false, result: usageResult(`${path}: callees[${String(i)}].index must be non-negative int`) };
    const rawParams = asArr(objGet(item, "params"));
    const rawResults = asArr(objGet(item, "results"));
    const rawCalls = asArr(objGet(item, "calls"));
    const pureVal = asBool(objGet(item, "pure"));
    if (rawParams === null || rawResults === null || rawCalls === null || pureVal === null) {
      return { ok: false, result: usageResult(`${path}: callees[${String(i)}] needs params, results, calls, and boolean pure`) };
    }
    const params: WasmValType[] = [];
    for (let j = 0; j < rawParams.length; j++) {
      const s = asString(rawParams[j] ?? null);
      if (s === null) return { ok: false, result: usageResult(`${path}: invalid param type`) };
      const vt = parseWasmValTypeList(s);
      if (vt === null || vt.length !== 1) return { ok: false, result: usageResult(`${path}: invalid param type "${s}"`) };
      params.push(vt[0]!);
    }
    const results: WasmValType[] = [];
    for (let j = 0; j < rawResults.length; j++) {
      const s = asString(rawResults[j] ?? null);
      if (s === null) return { ok: false, result: usageResult(`${path}: invalid result type`) };
      const vt = parseWasmValTypeList(s);
      if (vt === null || vt.length !== 1) return { ok: false, result: usageResult(`${path}: invalid result type "${s}"`) };
      results.push(vt[0]!);
    }
    const calls: number[] = [];
    for (let j = 0; j < rawCalls.length; j++) {
      const ci = asSafeInt(rawCalls[j] ?? null);
      if (ci === null || ci < 0) return { ok: false, result: usageResult(`${path}: invalid call target index`) };
      calls.push(ci);
    }
    callees.push({ index, params, results, calls, pure: pureVal });
  }
  return { ok: true, ctx: { selfIndex: selfIdx, callees } };
}

function loadWasmSubRegionsFlags(
  args: readonly string[],
  allow64: boolean = false,
): { ok: true; regions: WasmMemorySubRegion[] | undefined } | { ok: false; result: HexIndexCliResult } {
  const inlineArg = findFlagValue(args, "--memory-subregions");
  const fileArg = findFlagValue(args, "--memory-subregions-file");
  if (inlineArg !== null && fileArg !== null) {
    return {
      ok: false,
      result: usageResult("pass only one of --memory-subregions or --memory-subregions-file"),
    };
  }
  if (inlineArg !== null) {
    const parsed = parseWasmMemorySubRegionsSpec(inlineArg, allow64);
    if (parsed.ok === false) return { ok: false, result: usageResult(parsed.message) };
    return { ok: true, regions: parsed.regions };
  }
  if (fileArg !== null) {
    const read = readHexFileBounded(fileArg, MAX_WASM_SUB_REGIONS_FILE_BYTES);
    if (read.ok === false) return { ok: false, result: usageResult(read.message) };
    const parsed = parseWasmMemorySubRegionsJson(read.text, allow64);
    if (parsed.ok === false) return { ok: false, result: usageResult(`${fileArg}: ${parsed.message}`) };
    return { ok: true, regions: parsed.regions };
  }
  return { ok: true, regions: undefined };
}

function findFlagValues(args: readonly string[], flag: string): string[] {
  const out: string[] = [];
  const prefix = flag + "=";
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === flag) {
      const next = args[i + 1];
      if (next !== undefined) {
        out.push(next);
        i += 1;
      }
    } else if (a.startsWith(prefix)) {
      out.push(a.slice(prefix.length));
    }
  }
  return out;
}

function loadWasmStructBoundsFlags(
  args: readonly string[],
  allow64: boolean,
): { ok: true; bounds: WasmStructBoundsSpec | null } | { ok: false; result: HexIndexCliResult } {
  const specArg = findFlagValue(args, "--struct-bounds");
  const fileArg = findFlagValue(args, "--struct-bounds-file");
  if (specArg !== null && fileArg !== null) {
    return { ok: false, result: usageResult("pass only one of --struct-bounds or --struct-bounds-file") };
  }
  if (specArg !== null) {
    const parsed = parseWasmStructBoundsJson(specArg, allow64);
    if (parsed.ok === false) return { ok: false, result: usageResult(`invalid --struct-bounds: ${parsed.message}`) };
    return { ok: true, bounds: parsed.bounds };
  }
  if (fileArg !== null) {
    const read = readHexFileBounded(fileArg, MAX_WASM_STRUCT_BOUNDS_FILE_BYTES);
    if (read.ok === false) return { ok: false, result: usageResult(read.message) };
    const parsed = parseWasmStructBoundsJson(read.text, allow64);
    if (parsed.ok === false) return { ok: false, result: usageResult(`${fileArg}: ${parsed.message}`) };
    return { ok: true, bounds: parsed.bounds };
  }
  return { ok: true, bounds: null };
}

function runScopedVerifyWasmLeaf(args: readonly string[], scopeSpec: ScopeSpec): HexIndexCliResult {
  const hexArg = findFlagValue(args, "--hex");
  const fileArg = findFlagValue(args, "--file");
  const wasmArg = findFlagValue(args, "--wasm");
  const targetArg = findFlagValue(args, "--target");
  const profileArg = findFlagValue(args, "--profile");
  const funcArg = findFlagValue(args, "--func");
  const callsArg = findFlagValue(args, "--calls");
  const paramsArg = findFlagValue(args, "--params");
  const resultsArg = findFlagValue(args, "--results");
  const memPagesArg = findFlagValue(args, "--memory-pages");
  const assumeLeafAbi = hasFlagToken(args, "--assume-leaf-abi");
  const workerOnly = hasFlagToken(args, "--worker-only");
  const allowBoundedMemoryGrow = hasFlagToken(args, "--allow-bounded-memory-grow");
  const allowUnboundedMemory = hasFlagToken(args, "--allow-unbounded-memory");
  const maxModuleBytesArg = findFlagValue(args, "--max-module-bytes");
  const hostImportsFile = findFlagValue(args, "--host-imports-file");
  const rawWasiGrantArgs = findFlagValues(args, "--wasi-grant");
  if (hasFlagToken(args, "--wasi-grant") && rawWasiGrantArgs.length === 0) {
    return usageResult("verify-wasm-leaf: --wasi-grant requires fs-write or poll");
  }
  const parsedWasiGrants = parseWasiGrantFlags(rawWasiGrantArgs);
  if (parsedWasiGrants.ok === false) return usageResult(`verify-wasm-leaf: ${parsedWasiGrants.message}`);
  const wasiGrants = parsedWasiGrants.grants.length > 0 ? parsedWasiGrants.grants : undefined;
  const ptrAlignArg = findFlagValue(args, "--ptr-align");
  const patchMode = hasFlagToken(args, "--patch-mode");
  const allowedImports = findFlagValues(args, "--allow-import");

  let sources = 0;
  if (hexArg !== null) sources += 1;
  if (fileArg !== null) sources += 1;
  if (wasmArg !== null) sources += 1;
  if (sources === 0) return usageResult("verify-wasm-leaf needs --hex \"<bytes>\", --file <path>, or --wasm <path>");
  if (sources > 1) return usageResult("pass only one of --hex, --file, or --wasm");
  if ((patchMode || allowedImports.length > 0) && wasmArg === null) {
    return usageResult("--patch-mode and --allow-import require --wasm <path>");
  }

  let profile: WasmProfile = WASM32_LEAF_PROFILE;
  if (targetArg !== null) {
    const abi = profileArg ?? (defaultAbiForTarget(targetArg) ?? "");
    const checked = validateWasmTargetAndAbi(targetArg, abi);
    if (checked.ok === false) return usageResult(checked.message);
    profile = checked.profile;
  } else if (profileArg !== null) {
    const resolved = wasmProfileById(profileArg);
    if (resolved === null) return usageResult(`unknown wasm profile "${profileArg}"`);
    profile = resolved;
  }
  if (maxModuleBytesArg !== null) {
    const parsedMaxMod = /^\d+$/.test(maxModuleBytesArg) ? Number(maxModuleBytesArg) : NaN;
    if (!Number.isSafeInteger(parsedMaxMod) || parsedMaxMod < 1 || parsedMaxMod > WASM_HARD_MAX_MODULE_BYTES) {
      return usageResult(
        `--max-module-bytes must be an integer between 1 and ${String(WASM_HARD_MAX_MODULE_BYTES)}`,
      );
    }
    profile = { ...profile, maxModuleBytes: parsedMaxMod };
  }
  if (isWasmThreadsProfile(profile)) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: "target-not-implemented",
        message: `WebAssembly threads scoped leaf verification is not yet implemented for profile ${profile.id}`,
        profile: profile.id,
        target: profile.target,
      }),
    );
  }
  const isWasm64 = isWasm64Profile(profile);

  const subRegionsRes = loadWasmSubRegionsFlags(args, isWasm64);
  if (subRegionsRes.ok === false) return subRegionsRes.result;
  const memorySubRegions = subRegionsRes.regions;

  const checkRaceFreedom = hasFlagToken(args, "--check-race-freedom");
  const ownershipArg = findFlagValue(args, "--ownership");
  let ownershipSpec: WasmOwnershipSpec | null = null;
  if (ownershipArg !== null) {
    if (ownershipArg.length === 0 || ownershipArg.indexOf("\0") >= 0) {
      return usageResult("verify-wasm-leaf: invalid --ownership path");
    }
    const readOwn = readHexFileBounded(ownershipArg, MAX_WASM_SUB_REGIONS_FILE_BYTES);
    if (readOwn.ok === false) return usageResult(readOwn.message);
    const parsedOwn = parseWasmOwnershipJson(readOwn.text);
    if (parsedOwn.ok === false) return usageResult(parsedOwn.message);
    ownershipSpec = parsedOwn.spec;
  } else if (checkRaceFreedom) {
    return usageResult("verify-wasm-leaf --check-race-freedom requires --ownership <path.json>");
  }

  let hostImports: readonly BrowserHostImportSpec[] | undefined = undefined;
  if (hostImportsFile !== null) {
    const read = readHexFileBounded(hostImportsFile, MAX_HOST_IMPORTS_FILE_BYTES);
    if (read.ok === false) return usageResult(read.message);
    const parsedHi = parseBrowserHostImportsJson(read.text, isWasm64);
    if (parsedHi.ok === false) return usageResult(`${hostImportsFile}: ${parsedHi.message}`);
    hostImports = parsedHi.imports;
  }

  const parsedFeatures = parseWasmFeaturesFromArgv(args);
  if (parsedFeatures.ok === false) {
    return usageResult("verify-wasm-leaf: " + parsedFeatures.message);
  }
  const wasmFeatures = parsedFeatures.features;

  const structBoundsRes = loadWasmStructBoundsFlags(args, isWasm64);
  if (structBoundsRes.ok === false) return structBoundsRes.result;
  const structBounds = structBoundsRes.bounds;

  let callContext: WasmCallContext | null = null;
  if (callsArg !== null) {
    const loaded = loadWasmCallContext(callsArg);
    if (loaded.ok === false) return loaded.result;
    callContext = loaded.ctx;
  }

  const builtModuleOpts = buildWasmModuleVerifyOptions({
    profile,
    funcSelector: funcArg,
    memorySubRegions,
    assumeLeafAbi,
    ptrAlignArg,
    workerOnly,
    recursionArg: findFlagValue(args, "--recursion"),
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
  if (builtModuleOpts.ok === false) return usageResult(builtModuleOpts.message);

  if (wasmArg !== null) {
    const read = readWasmFileBounded(wasmArg, profile.maxModuleBytes);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        return jsonResult(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            code: "module-too-large",
            message: `module (${String(read.size)} bytes) exceeds cap of ${String(profile.maxModuleBytes)} bytes`,
            profile: profile.id,
            target: profile.target,
          }),
        );
      }
      return usageResult(read.detail);
    }
    const bytes: number[] = [];
    for (let i = 0; i < read.bytes.length; i++) bytes.push(read.bytes[i] as number);
    const resolvedScope = resolveScopeForWasmBinary(scopeSpec, bytes, isWasm64);
    if (resolvedScope.ok === false) {
      if (resolvedScope.code === "scope-unsupported") return usageResult(resolvedScope.message);
      return jsonResult(EXIT_REFUSED, JSON.stringify({ ok: false, code: resolvedScope.code, message: resolvedScope.message }));
    }
    const result = verifyWasmModuleLeaf(bytes, builtModuleOpts.options);
    return jsonResult(result.ok ? EXIT_OK : EXIT_REFUSED, buildScopedVerifyWasmLeafPayload(result, resolvedScope.scope));
  }

  let text = hexArg ?? "";
  if (fileArg !== null) {
    const read = readHexFileBounded(fileArg, profile.maxModuleBytes);
    if (read.ok === false) return usageResult(read.message);
    text = read.text;
  }

  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: parsed.error.code,
        message: parsed.error.message,
        line: parsed.error.line,
      }),
    );
  }

  const defaultParamTypes: WasmValType[] = isWasm64 ? ["i64", "i64"] : ["i32", "i32"];
  const defaultResultTypes: WasmValType[] = isWasm64 ? ["i64"] : ["i32"];
  let signature: WasmFuncType = { params: defaultParamTypes, results: defaultResultTypes };
  if (paramsArg !== null || resultsArg !== null) {
    const pList = paramsArg !== null ? parseWasmValTypeList(paramsArg) : defaultParamTypes;
    const rList = resultsArg !== null ? parseWasmValTypeList(resultsArg) : defaultResultTypes;
    if (pList === null) return usageResult(`invalid --params value: ${String(paramsArg)}`);
    if (rList === null) return usageResult(`invalid --results value: ${String(resultsArg)}`);
    signature = { params: pList, results: rList };
  }

  let memoryPages = isWasm64
    ? (profile.memory.maxPages >= 1 ? 1 : 0)
    : profile.memory.maxPages;
  if (memPagesArg !== null) {
    const parsedPages = parseNonNegativeOffset(memPagesArg);
    if (parsedPages === null) return usageResult(`invalid --memory-pages value: ${memPagesArg}`);
    memoryPages = parsedPages;
  }

  const resolvedScope = resolveScopeForHexSource(scopeSpec, text, fileArg ?? "<hex>", isWasm64 ? "wasm64" : "wasm32", null);
  if (resolvedScope.ok === false) {
    return jsonResult(EXIT_REFUSED, JSON.stringify({ ok: false, code: resolvedScope.code, message: resolvedScope.message }));
  }

  const result = verifyWasmLeaf(parsed.bytes, { profile, signature, memoryPages, memorySubRegions, structBounds, callContext, allowBoundedMemoryGrow, features: wasmFeatures });
  return jsonResult(result.ok ? EXIT_OK : EXIT_REFUSED, buildScopedVerifyWasmLeafPayload(result, resolvedScope.scope));
}

function runScopedValidateWasm(args: readonly string[], scopeSpec: ScopeSpec): HexIndexCliResult {
  if (hasFlagToken(args, "--component")) {
    return usageResult("validate-wasm: --component cannot be combined with --scope");
  }
  const wasmArg = findFlagValue(args, "--wasm");
  const hexArg = findFlagValue(args, "--hex");
  const fileArg = findFlagValue(args, "--file");
  const targetArg = findFlagValue(args, "--target");
  const profileArg = findFlagValue(args, "--profile");
  const requirePadded = hasFlagToken(args, "--require-padded");
  const noSimd = hasFlagToken(args, "--no-simd");
  const allowBoundedMemoryGrow = hasFlagToken(args, "--allow-bounded-memory-grow");
  const allowUnboundedMemory = hasFlagToken(args, "--allow-unbounded-memory");
  const maxModuleBytesArg = findFlagValue(args, "--max-module-bytes");
  const hostImportsFile = findFlagValue(args, "--host-imports-file");
  const rawWasiGrantArgs = findFlagValues(args, "--wasi-grant");
  if (hasFlagToken(args, "--wasi-grant") && rawWasiGrantArgs.length === 0) {
    return usageResult("validate-wasm: --wasi-grant requires fs-write or poll");
  }
  const parsedWasiGrants = parseWasiGrantFlags(rawWasiGrantArgs);
  if (parsedWasiGrants.ok === false) return usageResult(`validate-wasm: ${parsedWasiGrants.message}`);
  const wasiGrants = parsedWasiGrants.grants.length > 0 ? parsedWasiGrants.grants : undefined;

  let sources = 0;
  if (wasmArg !== null) sources += 1;
  if (hexArg !== null) sources += 1;
  if (fileArg !== null) sources += 1;
  if (sources === 0) return usageResult("validate-wasm needs --wasm <path>, --hex \"<bytes>\", or --file <path>");
  if (sources > 1) return usageResult("pass only one of --wasm, --hex, or --file");

  let profile: WasmProfile | null = null;
  if (targetArg !== null) {
    const abi = profileArg ?? (defaultAbiForTarget(targetArg) ?? "");
    const checked = validateWasmTargetAndAbi(targetArg, abi);
    if (checked.ok === false) return usageResult(checked.message);
    profile = checked.profile;
  } else if (profileArg !== null) {
    const resolved = wasmProfileById(profileArg);
    if (resolved === null) return usageResult(`unknown wasm profile "${profileArg}"`);
    profile = resolved;
  }

  const isWasm64 = profile !== null && isWasm64Profile(profile);
  const isThreads = profile !== null && isWasmThreadsProfile(profile);
  let maxModuleBytes = profile !== null ? profile.maxModuleBytes : WASM_MAX_MODULE_BYTES;
  if (maxModuleBytesArg !== null) {
    const parsedMaxMod = /^\d+$/.test(maxModuleBytesArg) ? Number(maxModuleBytesArg) : NaN;
    if (!Number.isSafeInteger(parsedMaxMod) || parsedMaxMod < 1 || parsedMaxMod > WASM_HARD_MAX_MODULE_BYTES) {
      return usageResult(
        `--max-module-bytes must be an integer between 1 and ${String(WASM_HARD_MAX_MODULE_BYTES)}`,
      );
    }
    maxModuleBytes = parsedMaxMod;
  }
  let hexText: string | null = null;
  let rawBytes: number[];
  if (wasmArg !== null) {
    const read = readWasmFileBounded(wasmArg, maxModuleBytes);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        return jsonResult(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            code: "module-too-large",
            message: `WebAssembly module (${String(read.size)} bytes) exceeds limit of ${String(maxModuleBytes)} bytes`,
          }),
        );
      }
      return usageResult(read.detail);
    }
    rawBytes = [];
    for (let i = 0; i < read.bytes.length; i++) rawBytes.push(read.bytes[i] as number);
  } else {
    let text = hexArg ?? "";
    if (fileArg !== null) {
      const read = readHexFileBounded(fileArg, maxModuleBytes * 8);
      if (read.ok === false) return usageResult(read.message);
      text = read.text;
    }
    hexText = text;
    const parsed = parseHexInput(text);
    if (parsed.ok === false) {
      return jsonResult(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          code: parsed.error.code,
          message: parsed.error.message,
          line: parsed.error.line,
        }),
      );
    }
    rawBytes = parsed.bytes;
  }

  const scopeTarget = isWasm64
    ? isThreads
      ? "wasm64-threads"
      : "wasm64"
    : isThreads
      ? "wasm32-threads"
      : "wasm32";
  const resolvedScope =
    hexText !== null
      ? resolveScopeForHexSource(scopeSpec, hexText, fileArg ?? "<hex>", scopeTarget, null)
      : resolveScopeForWasmBinary(scopeSpec, rawBytes, isWasm64, isThreads);
  if (resolvedScope.ok === false) {
    if (resolvedScope.code === "scope-unsupported") return usageResult(resolvedScope.message);
    return jsonResult(EXIT_REFUSED, JSON.stringify({ ok: false, code: resolvedScope.code, message: resolvedScope.message }));
  }

  const simd = noSimd ? false : (profile !== null ? profile.simd : true);
  let hostImports: readonly BrowserHostImportSpec[] | undefined = undefined;
  if (hostImportsFile !== null) {
    const read = readHexFileBounded(hostImportsFile, MAX_HOST_IMPORTS_FILE_BYTES);
    if (read.ok === false) return usageResult(read.message);
    const parsedHi = parseBrowserHostImportsJson(read.text, isWasm64);
    if (parsedHi.ok === false) return usageResult(`${hostImportsFile}: ${parsedHi.message}`);
    hostImports = parsedHi.imports;
  }
  const parsedFeatures = parseWasmFeaturesFromArgv(args);
  if (parsedFeatures.ok === false) {
    return usageResult("validate-wasm: " + parsedFeatures.message);
  }
  const result = validateWasmModuleBytes(rawBytes, { profile, simd, requirePadded, maxModuleBytes, allowBoundedMemoryGrow, allowUnboundedMemory, hostImports, wasiGrants, features: parsedFeatures.features });
  return jsonResult(result.ok ? EXIT_OK : EXIT_REFUSED, buildScopedValidateWasmPayload(result, resolvedScope.scope));
}

/**
 * Intercepts check commands when `--scope` is passed.
 * Returns null for any other command or when `--scope` is absent.
 */
export function interceptScopedCheck(
  command: string,
  args: readonly string[],
): HexIndexCliResult | null {
  if (
    command !== "lint" &&
    command !== "lint-offsets" &&
    command !== "verify-leaf" &&
    command !== "verify-wasm-leaf" &&
    command !== "verify-elf" &&
    command !== "validate-wasm"
  ) {
    return null;
  }
  if (hasFlagToken(args, "--scope") === false) {
    return null;
  }
  const scopeRaw = findFlagValue(args, "--scope");
  if (scopeRaw === null) {
    return usageResult("--scope requires a span specification");
  }
  const parsedScope = parseScopeSpec(scopeRaw);
  if (parsedScope.ok === false) {
    return usageResult(parsedScope.message);
  }
  const spec = parsedScope.spec;

  if (command === "lint") return runScopedLint(args, spec);
  if (command === "lint-offsets") return runScopedLintOffsets(args, spec);
  if (command === "verify-leaf") return runScopedVerifyLeaf(args, spec);
  if (command === "verify-wasm-leaf") return runScopedVerifyWasmLeaf(args, spec);
  if (command === "verify-elf") return runScopedVerifyElf(args, spec);
  return runScopedValidateWasm(args, spec);
}
