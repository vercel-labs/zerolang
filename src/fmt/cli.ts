/**
 * `zero fmt --file <path> [--check]`: rewrite a hex source in canonical form, or say
 * whether it is already canonical.
 *
 * The formatting and every gate live in `format.ts`. This file reads the path, parses it,
 * hands it over, and either writes the returned text or writes nothing. `--check` never
 * writes: it reports whether a write would happen and exits 1 when one would.
 *
 * Exit status: 0 when the source is in canonical form after the command (written, or
 * already canonical), 1 when `--check` found unformatted text or the source was refused,
 * 2 when the command could not run.
 */
import { readFileSync, writeFileSync } from "node:fs";

import { formatArm64Source } from "../arm64/hex-tools.ts";
import { shellQuoteArgOrNull } from "../project/project.ts";
import { parseHexWithMap } from "../verify/source-map.ts";
import { formatWasmSource, MAX_WASM_FMT_OUTPUT_CHARS } from "../wasm/hex-tools.ts";
import { isWasm64Target, isWasmTarget, isWasmThreadsTarget } from "../wasm/targets.ts";
import { formatSource, type FormatReport } from "./format.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

type Flag = { name: string; value: string | null };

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
): string {
  const quotedTarget = target === null ? "" : shellQuoteArgOrNull(target, platform);
  const quotedFile = shellQuoteArgOrNull(file, platform);
  if (quotedTarget === null || quotedFile === null) {
    return "the source is not in canonical form; re-run zero fmt without --check";
  }
  const targetPart = target !== null ? " --target " + quotedTarget : "";
  return "the source is not in canonical form; run zero fmt" + targetPart + " --file " + quotedFile;
}

/**
 * The command itself. `argv` is the argument list after the command name, so
 * `zero fmt --file leaf.hex --check` passes `--file leaf.hex --check`.
 */
export function runFmt(argv: readonly string[]): number {
  const flags = parse(argv);
  const file = flagValue(flags, "file");
  if (file === null) {
    return usageError("fmt needs --file <path>");
  }
  const check = has(flags, "check");
  const target = flagValue(flags, "target");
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

  if (
    target !== null &&
    (target === "wasm32-threads" || target === "wasm64-threads" || isWasmThreadsTarget(target))
  ) {
    emit(JSON.stringify({
      ok: false,
      code: "target-not-implemented",
      message: `WebAssembly threads formatting is not yet implemented for target ${target}`,
      file,
    }, null, 2));
    return EXIT_REFUSED;
  }

  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    return usageError("cannot read " + file + ": " + (error as Error).message);
  }

  const parsed = parseHexWithMap(text, file);
  if (parsed.ok === false) {
    emit(JSON.stringify({
      ok: false,
      code: parsed.error.code,
      message: parsed.error.message,
      line: parsed.error.line,
      file,
    }, null, 2));
    return EXIT_REFUSED;
  }

  const isWasm64 = target === "wasm64" || (target !== null && isWasm64Target(target));
  const isWasm = target === "wasm32" || isWasm64 || (target !== null && isWasmTarget(target));
  const formatted = isWasm
    ? formatWasmSource(parsed.map, text, true, MAX_WASM_FMT_OUTPUT_CHARS, isWasm64)
    : target === "linux-aarch64"
      ? formatArm64Source(parsed.map, text)
      : formatSource(parsed.map, text);
  if (formatted.ok === false) {
    emit(JSON.stringify({
      ok: false,
      code: formatted.code,
      message: formatted.message,
      line: formatted.line,
      file,
    }, null, 2));
    return EXIT_REFUSED;
  }

  const report: FormatReport = formatted.report;
  if (formatted.changed === false) {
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
    emit(JSON.stringify({
      ok: false,
      code: "not-formatted",
      message: formatRepairSuggestion(file, target),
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
