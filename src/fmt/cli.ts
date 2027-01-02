/**
 * `zero fmt --file <path> [--check] [--target <id>] [--fix-sizes [--profile <id>] [--require-padded]]`:
 * rewrite a hex source in canonical form, or say whether it is already canonical.
 *
 * The formatting and every gate live in `format.ts` (and `src/wasm/fix-sizes.ts` when
 * `--fix-sizes` is passed). This file reads the path, parses it, hands it over, and either
 * writes the returned text or writes nothing. `--check` never writes: it reports whether a
 * write would happen and exits 1 when one would.
 *
 * Exit status: 0 when the source is in canonical form after the command (written, or
 * already canonical), 1 when `--check` found unformatted text or the source was refused,
 * 2 when the command could not run.
 */
import { readFileSync, writeFileSync } from "node:fs";

import { resolveOutputModeFromFlags } from "../cli/output-mode.ts";
import { formatArm64Source } from "../arm64/hex-tools.ts";
import { defaultAbiForTarget, shellQuoteArgOrNull } from "../project/project.ts";
import { parseHexWithMap } from "../verify/source-map.ts";
import { fixWasmSourceSizes } from "../wasm/fix-sizes.ts";
import { formatWasmSource, MAX_WASM_FMT_OUTPUT_CHARS } from "../wasm/hex-tools.ts";
import {
  isWasm64Target,
  isWasmTarget,
  isWasmThreadsTarget,
  validateWasmTargetAndAbi,
  wasmProfileById,
} from "../wasm/targets.ts";
import { hasAnyWasmFeature, parseWasmFeaturesFromArgv } from "../wasm/types.ts";
import type { WasmProfile } from "../wasm/types.ts";
import { formatSource, type FormatReport } from "./format.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

const BOOLEAN_FMT_FLAGS: readonly string[] = [
  "check",
  "fix-sizes",
  "no-decode",
  "require-padded",
  "json",
  "compact",
  "no-compact",
];

type Flag = { name: string; value: string | null };

function isBooleanFmtFlag(name: string): boolean {
  return BOOLEAN_FMT_FLAGS.indexOf(name) >= 0;
}

function parse(argv: readonly string[]): Flag[] {
  const flags: Flag[] = [];
  let index = 0;
  while (index < argv.length) {
    const arg = argv[index] as string;
    index += 1;
    if (arg.startsWith("--") === false) {
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 0) {
      flags.push({ name: arg.slice(2, eq), value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    if (isBooleanFmtFlag(name)) {
      flags.push({ name, value: null });
      continue;
    }
    const next = index < argv.length ? (argv[index] as string) : null;
    if (next !== null && next.startsWith("--") === false) {
      flags.push({ name, value: next });
      index += 1;
      continue;
    }
    flags.push({ name, value: null });
  }
  return flags;
}

function flagValue(flags: readonly Flag[], name: string): string | null {
  for (const flag of flags) {
    if (flag.name === name) {
      return flag.value;
    }
  }
  return null;
}

function has(flags: readonly Flag[], name: string): boolean {
  for (const flag of flags) {
    if (flag.name === name) {
      return true;
    }
  }
  return false;
}

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message }) + "\n");
  return EXIT_USAGE;
}

/**
 * Builds the `not-formatted` message for `zero fmt --check`. Emits a copy-pasteable
 * command only when both `--target` and `--file` can be quoted safely for `platform`;
 * otherwise omits the runnable command so crafted filenames cannot inject shell commands.
 */
export function formatRepairSuggestion(
  file: string,
  target: string | null,
  platform: string = process.platform,
  noDecode: boolean = false,
): string {
  const quotedTarget = target === null ? "" : shellQuoteArgOrNull(target, platform);
  const quotedFile = shellQuoteArgOrNull(file, platform);
  if (quotedTarget === null || quotedFile === null) {
    return "the source is not in canonical form; re-run zero fmt without --check";
  }
  const targetPart = target !== null ? " --target " + quotedTarget : "";
  const noDecodePart = noDecode ? " --no-decode" : "";
  return "the source is not in canonical form; run zero fmt" + targetPart + noDecodePart + " --file " + quotedFile;
}

function formatFixSizesRepairSuggestion(
  file: string,
  target: string | null,
  profile: string | null,
  requirePadded: boolean,
  platform: string = process.platform,
): string {
  const quotedTarget = target === null ? "" : shellQuoteArgOrNull(target, platform);
  const quotedProfile = profile === null ? "" : shellQuoteArgOrNull(profile, platform);
  const quotedFile = shellQuoteArgOrNull(file, platform);
  if (quotedTarget === null || quotedProfile === null || quotedFile === null) {
    return "the source needs size or ruler updates, re-run zero fmt --fix-sizes without --check";
  }
  const targetPart = target !== null ? " --target " + quotedTarget : "";
  const profilePart = profile !== null ? " --profile " + quotedProfile : "";
  const paddedPart = requirePadded ? " --require-padded" : "";
  return (
    "the source needs size or ruler updates, run zero fmt" +
    targetPart +
    " --fix-sizes" +
    profilePart +
    paddedPart +
    " --file " +
    quotedFile
  );
}

function resolveFixSizesProfile(
  target: string | null,
  profileArg: string | null,
): { ok: true; profile: WasmProfile | null } | { ok: false; message: string } {
  if (target !== null && isWasmTarget(target)) {
    const abi = profileArg ?? (defaultAbiForTarget(target) ?? "");
    const checked = validateWasmTargetAndAbi(target, abi);
    if (checked.ok === false) {
      return { ok: false, message: checked.message };
    }
    return { ok: true, profile: checked.profile };
  }
  if (profileArg !== null) {
    const resolved = wasmProfileById(profileArg);
    if (resolved === null) {
      return { ok: false, message: `unknown wasm profile "${profileArg}"` };
    }
    if (target === "wasm32" && (resolved.memory.addressType === "i64" || resolved.threads === true)) {
      return { ok: false, message: `profile "${profileArg}" is not compatible with target "${target}"` };
    }
    if (target === "wasm64" && (resolved.memory.addressType !== "i64" || resolved.threads === true)) {
      return { ok: false, message: `profile "${profileArg}" is not compatible with target "${target}"` };
    }
    if (target === "wasm32-threads" && (resolved.memory.addressType === "i64" || resolved.threads !== true)) {
      return { ok: false, message: `profile "${profileArg}" is not compatible with target "${target}"` };
    }
    if (target === "wasm64-threads" && (resolved.memory.addressType !== "i64" || resolved.threads !== true)) {
      return { ok: false, message: `profile "${profileArg}" is not compatible with target "${target}"` };
    }
    return { ok: true, profile: resolved };
  }
  return { ok: true, profile: null };
}

/**
 * The command itself. `argv` is the argument list after the command name, so
 * `zero fmt --file leaf.hex --check` passes `--file leaf.hex --check`.
 */
export function runFmt(argv: readonly string[]): number {
  const flags = parse(argv);
  const mode = resolveOutputModeFromFlags(has(flags, "compact"), has(flags, "no-compact"));
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;
  const file = flagValue(flags, "file");
  if (file === null) {
    return usageError("fmt needs --file <path>");
  }
  const check = has(flags, "check");
  const fixSizes = has(flags, "fix-sizes");
  const noDecode = has(flags, "no-decode");
  const profileArg = flagValue(flags, "profile");
  const hasProfileFlag = has(flags, "profile");
  const requirePadded = has(flags, "require-padded");
  const target = flagValue(flags, "target");
  const parsedFeatures = parseWasmFeaturesFromArgv(argv);
  if (parsedFeatures.ok === false) {
    return usageError("fmt: " + parsedFeatures.message);
  }
  const wasmFeatures = parsedFeatures.features;

  if (hasProfileFlag && (profileArg === null || profileArg.length === 0)) {
    return usageError("fmt --profile needs a profile id");
  }
  if (!fixSizes && (hasProfileFlag || requirePadded)) {
    return usageError("--profile and --require-padded require --fix-sizes");
  }
  if (noDecode && fixSizes) {
    return usageError("--no-decode cannot be combined with --fix-sizes");
  }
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

  const isThreads =
    target === "wasm32-threads" || target === "wasm64-threads" || (target !== null && isWasmThreadsTarget(target));
  const isWasm64 = target === "wasm64" || target === "wasm64-threads" || (target !== null && isWasm64Target(target));
  const isWasm = target === "wasm32" || target === "wasm32-threads" || isWasm64 || (target !== null && isWasmTarget(target));

  if (fixSizes) {
    if (target !== null && !isWasm) {
      return usageError("--fix-sizes requires a WebAssembly --target or --profile");
    }
    if (target === null && profileArg === null) {
      return usageError("--fix-sizes requires a WebAssembly --target or --profile");
    }
    const resolved = resolveFixSizesProfile(target, profileArg);
    if (resolved.ok === false) {
      return usageError(resolved.message);
    }
    const profile = resolved.profile;

    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (error) {
      return usageError("cannot read " + file + ": " + (error as Error).message);
    }

    const allowMemory64 = profile !== null ? profile.memory.addressType === "i64" : isWasm64;
    const allowThreads = profile !== null ? profile.threads === true : isThreads;
    const allowSimd = profile !== null ? profile.simd : true;

    const fixed = fixWasmSourceSizes(text, file, {
      profile,
      simd: allowSimd,
      memory64: allowMemory64,
      threads: allowThreads,
      requirePadded,
      features: wasmFeatures,
      maxOutputChars: MAX_WASM_FMT_OUTPUT_CHARS,
    });
    if (fixed.ok === false) {
      const errObj = {
        ok: false,
        code: fixed.code,
        message: fixed.message,
        line: fixed.line,
        file,
        section: fixed.section ?? null,
        funcIndex: fixed.funcIndex ?? null,
        offset: fixed.offset ?? null,
        bytesHex: fixed.bytesHex ?? null,
      };
      emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
      return EXIT_REFUSED;
    }

    if (fixed.changed === false) {
      if (compact) {
        emit(JSON.stringify({ ok: true, code: "format-ok", file, changed: false, check }));
        return EXIT_OK;
      }
      emit(JSON.stringify({
        ok: true,
        code: "format-ok",
        message: "the source is in canonical form",
        changed: false,
        check,
        ...fixed.report,
      }, null, 2));
      return EXIT_OK;
    }

    if (check) {
      const suggestion = formatFixSizesRepairSuggestion(file, target, profileArg, requirePadded);
      if (compact) {
        emit(JSON.stringify({ ok: false, code: "not-formatted", message: suggestion, file, changed: true, check: true }));
        return EXIT_REFUSED;
      }
      emit(JSON.stringify({
        ok: false,
        code: "not-formatted",
        message: suggestion,
        changed: true,
        check: true,
        ...fixed.report,
      }, null, 2));
      return EXIT_REFUSED;
    }

    try {
      writeFileSync(file, fixed.text);
    } catch (error) {
      return usageError("cannot write " + file + ": " + (error as Error).message);
    }
    if (compact) {
      emit(JSON.stringify({ ok: true, code: "formatted", file, changed: true, check: false }));
      return EXIT_OK;
    }
    emit(JSON.stringify({
      ok: true,
      code: "formatted",
      message: "the source was written in canonical form",
      changed: true,
      check: false,
      ...fixed.report,
    }, null, 2));
    return EXIT_OK;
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
    return EXIT_REFUSED;
  }

  if (!isWasm && hasAnyWasmFeature(wasmFeatures)) {
    return usageError("fmt: --wasm-features requires a WebAssembly --target");
  }

  const formatted = isWasm
    ? formatWasmSource(parsed.map, text, true, MAX_WASM_FMT_OUTPUT_CHARS, isWasm64, isThreads, null, wasmFeatures, noDecode)
    : target === "linux-aarch64"
      ? formatArm64Source(parsed.map, text, undefined, noDecode)
      : formatSource(parsed.map, text, undefined, { noDecode });
  if (formatted.ok === false) {
    const errObj = {
      ok: false,
      code: formatted.code,
      message: formatted.message,
      line: formatted.line,
      file,
    };
    emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REFUSED;
  }

  const report: FormatReport = formatted.report;
  if (formatted.changed === false) {
    if (compact) {
      emit(JSON.stringify({ ok: true, code: "format-ok", file, changed: false, check }));
      return EXIT_OK;
    }
    emit(JSON.stringify({
      ok: true,
      code: "format-ok",
      message: "the source is in canonical form",
      changed: false,
      check,
      ...report,
    }, null, 2));
    return EXIT_OK;
  }

  if (check) {
    const suggestion = formatRepairSuggestion(file, target, process.platform, noDecode);
    if (compact) {
      emit(JSON.stringify({ ok: false, code: "not-formatted", message: suggestion, file, changed: true, check: true }));
      return EXIT_REFUSED;
    }
    emit(JSON.stringify({
      ok: false,
      code: "not-formatted",
      message: suggestion,
      changed: true,
      check: true,
      ...report,
    }, null, 2));
    return EXIT_REFUSED;
  }

  try {
    writeFileSync(file, formatted.text);
  } catch (error) {
    return usageError("cannot write " + file + ": " + (error as Error).message);
  }
  if (compact) {
    emit(JSON.stringify({ ok: true, code: "formatted", file, changed: true, check: false }));
    return EXIT_OK;
  }
  emit(JSON.stringify({
    ok: true,
    code: "formatted",
    message: "the source was written in canonical form",
    changed: true,
    check: false,
    ...report,
  }, null, 2));
  return EXIT_OK;
}
