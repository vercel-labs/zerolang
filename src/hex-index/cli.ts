/**
 * Stable command handlers for `hex-index`:
 *   - `zero index --file <path> [--target <id>] [--base <off>] [--compact]`
 *   - `zero search --file <path> [--target <id>] [--base <off>] [filters...] [--limit <n>] [--context <n>] [--compact]`
 *   - `zero slice --file <path> [--target <id>] [--base <off>] (<selector>) [--context <n>] [--with-disasm] [--raw] [--compact]`
 *   - `--scope <spec>` on `lint`, `lint-offsets`, `verify-leaf`, `verify-wasm-leaf`, `verify-elf`, and `validate-wasm`
 *
 * Commands return `HexIndexCliResult` and write nothing directly.
 */
import {
  buildHexIndex,
  DEFAULT_RAW_INDEX_LIMIT,
  formatIndexRaw,
  MAX_RAW_INDEX_LIMIT,
} from "./index-cmd.ts";
import { parseNonNegativeOffset, readHexFileBounded, resolveHexIndexTarget } from "./parse.ts";
import { hasAnyWasmFeature, parseWasmFeaturesFromArgv } from "../wasm/types.ts";
import { interceptScopedCheck, type HexIndexCliResult } from "./scoped-check.ts";
import {
  DEFAULT_SEARCH_LIMIT,
  MAX_SEARCH_CONTEXT,
  MAX_SEARCH_LIMIT,
  formatSearchRaw,
  hasAnySearchFilter,
  parseBytePattern,
  searchHexText,
  type SearchQuery,
} from "./search-cmd.ts";
import {
  MAX_SLICE_CONTEXT,
  parseByteRangeSpec,
  parseLineRangeSpec,
  sliceHexText,
  type SliceSelector,
} from "./slice-cmd.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

type Flag = { name: string; value: string | null };

function parseFlags(argv: readonly string[]): Flag[] {
  const flags: Flag[] = [];
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i] as string;
    i += 1;
    if (arg.startsWith("--") === false) {
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 0) {
      flags.push({ name: arg.slice(2, eq), value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    const next = i < argv.length ? (argv[i] as string) : null;
    if (next !== null && next.startsWith("--") === false) {
      flags.push({ name, value: next });
      i += 1;
      continue;
    }
    flags.push({ name, value: null });
  }
  return flags;
}

function flagValue(flags: readonly Flag[], name: string): string | null {
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i]!;
    if (f.name === name) {
      return f.value;
    }
  }
  return null;
}

function hasFlag(flags: readonly Flag[], name: string): boolean {
  for (let i = 0; i < flags.length; i++) {
    if (flags[i]!.name === name) {
      return true;
    }
  }
  return false;
}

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

function textResult(status: number, text: string): HexIndexCliResult {
  return {
    status,
    stdout: text.endsWith("\n") ? text : text + "\n",
    stderr: "",
  };
}

function parseBoundedInt(text: string, min: number, max: number): number | null {
  if (/^[0-9]+$/.test(text) === false) return null;
  const val = parseInt(text, 10);
  if (Number.isSafeInteger(val) === false || val < min || val > max) return null;
  return val;
}

function runIndexCommand(argv: readonly string[]): HexIndexCliResult {
  const flags = parseFlags(argv);
  const file = flagValue(flags, "file");
  if (file === null) {
    return usageResult("index needs --file <path>");
  }
  const targetArg = flagValue(flags, "target");
  const target = resolveHexIndexTarget(targetArg);
  if (target === null) {
    return usageResult(`unknown target "${String(targetArg)}"`);
  }
  let base: number | null = null;
  const baseArg = flagValue(flags, "base");
  if (baseArg !== null) {
    base = parseNonNegativeOffset(baseArg);
    if (base === null) {
      return usageResult("--base must be a non-negative integer, in decimal or 0x hex");
    }
  }

  const rawOutput = hasFlag(flags, "raw");
  const withDisasm = hasFlag(flags, "with-disasm");
  let rawLimit = DEFAULT_RAW_INDEX_LIMIT;
  const limitArg = flagValue(flags, "limit");
  if (limitArg !== null) {
    if (rawOutput === false) {
      return usageResult("--limit on index requires --raw");
    }
    const parsed = parseBoundedInt(limitArg, 1, MAX_RAW_INDEX_LIMIT);
    if (parsed === null) {
      return usageResult(`--limit must be an integer between 1 and ${String(MAX_RAW_INDEX_LIMIT)}`);
    }
    rawLimit = parsed;
  }

  const read = readHexFileBounded(file);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      return jsonResult(
        EXIT_REFUSED,
        JSON.stringify({ ok: false, code: "file-too-large", message: read.message, file }),
      );
    }
    return usageResult(read.message);
  }

  const parsedFeatures = parseWasmFeaturesFromArgv(argv);
  if (parsedFeatures.ok === false) {
    return usageResult("index: " + parsedFeatures.message);
  }
  const isWasmIdx = target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads";
  if (!isWasmIdx && hasAnyWasmFeature(parsedFeatures.features)) {
    return usageResult("index: --wasm-features requires a WebAssembly --target");
  }

  const result = buildHexIndex(
    read.text,
    file,
    target,
    base,
    withDisasm,
    parsedFeatures.features,
    rawOutput ? rawLimit : undefined,
  );
  if (result.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: result.code,
        message: result.message,
        line: result.line,
        offset: result.offset,
        file,
      }),
    );
  }

  if (rawOutput) {
    return textResult(EXIT_OK, formatIndexRaw(result, rawLimit));
  }

  return jsonResult(EXIT_OK, JSON.stringify(result));
}

function runSearchCommand(argv: readonly string[]): HexIndexCliResult {
  const flags = parseFlags(argv);
  const file = flagValue(flags, "file");
  if (file === null) {
    return usageResult("search needs --file <path>");
  }
  const targetArg = flagValue(flags, "target");
  const target = resolveHexIndexTarget(targetArg);
  if (target === null) {
    return usageResult(`unknown target "${String(targetArg)}"`);
  }
  let base: number | null = null;
  const baseArg = flagValue(flags, "base");
  if (baseArg !== null) {
    base = parseNonNegativeOffset(baseArg);
    if (base === null) {
      return usageResult("--base must be a non-negative integer, in decimal or 0x hex");
    }
  }

  let bytesPattern: number[] | null = null;
  const bytesArg = flagValue(flags, "bytes");
  if (bytesArg !== null) {
    bytesPattern = parseBytePattern(bytesArg);
    if (bytesPattern === null) {
      return usageResult("--bytes must be one or more hex byte pairs");
    }
  }

  let limit = DEFAULT_SEARCH_LIMIT;
  const limitArg = flagValue(flags, "limit");
  if (limitArg !== null) {
    const parsed = parseBoundedInt(limitArg, 1, MAX_SEARCH_LIMIT);
    if (parsed === null) {
      return usageResult(`--limit must be an integer between 1 and ${String(MAX_SEARCH_LIMIT)}`);
    }
    limit = parsed;
  }

  let context = 0;
  const contextArg = flagValue(flags, "context");
  if (contextArg !== null) {
    const parsed = parseBoundedInt(contextArg, 0, MAX_SEARCH_CONTEXT);
    if (parsed === null) {
      return usageResult(`--context must be an integer between 0 and ${String(MAX_SEARCH_CONTEXT)}`);
    }
    context = parsed;
  }

  const query: SearchQuery = {
    query: flagValue(flags, "query") ?? flagValue(flags, "text"),
    label: flagValue(flags, "label"),
    mnemonic: flagValue(flags, "mnemonic") ?? flagValue(flags, "op"),
    bytes: bytesPattern,
    reg: flagValue(flags, "reg") ?? flagValue(flags, "register"),
    syscall: flagValue(flags, "syscall"),
    calls: flagValue(flags, "calls"),
    calledBy: flagValue(flags, "called-by"),
    comment: flagValue(flags, "comment"),
    readsMem: hasFlag(flags, "reads-mem"),
    writesMem: hasFlag(flags, "writes-mem"),
    limit,
    context,
  };

  if (hasAnySearchFilter(query) === false) {
    return usageResult(
      "search needs at least one filter: --query, --label, --mnemonic, --bytes, --reg, --syscall, --calls, --called-by, --comment, --reads-mem, or --writes-mem",
    );
  }

  const read = readHexFileBounded(file);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      return jsonResult(
        EXIT_REFUSED,
        JSON.stringify({ ok: false, code: "file-too-large", message: read.message, file }),
      );
    }
    return usageResult(read.message);
  }

  const parsedFeatures = parseWasmFeaturesFromArgv(argv);
  if (parsedFeatures.ok === false) {
    return usageResult("search: " + parsedFeatures.message);
  }
  const isWasmSearch = target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads";
  if (!isWasmSearch && hasAnyWasmFeature(parsedFeatures.features)) {
    return usageResult("search: --wasm-features requires a WebAssembly --target");
  }

  const rawOutput = hasFlag(flags, "raw");
  const result = searchHexText(read.text, file, target, query, base, parsedFeatures.features);
  if (result.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: result.code,
        message: result.message,
        line: result.line,
        offset: result.offset,
        file,
      }),
    );
  }

  if (rawOutput) {
    return textResult(EXIT_OK, formatSearchRaw(result));
  }

  return jsonResult(EXIT_OK, JSON.stringify(result));
}

function runSliceCommand(argv: readonly string[]): HexIndexCliResult {
  const flags = parseFlags(argv);
  const file = flagValue(flags, "file");
  if (file === null) {
    return usageResult("slice needs --file <path>");
  }
  const targetArg = flagValue(flags, "target");
  const target = resolveHexIndexTarget(targetArg);
  if (target === null) {
    return usageResult(`unknown target "${String(targetArg)}"`);
  }
  let base: number | null = null;
  const baseArg = flagValue(flags, "base");
  if (baseArg !== null) {
    base = parseNonNegativeOffset(baseArg);
    if (base === null) {
      return usageResult("--base must be a non-negative integer, in decimal or 0x hex");
    }
  }

  const routineArg = flagValue(flags, "routine");
  const labelArg = flagValue(flags, "label");
  const linesArg = flagValue(flags, "lines");
  const rangeArg =
    flagValue(flags, "range") ?? flagValue(flags, "offset") ?? flagValue(flags, "bytes");

  let selectorCount = 0;
  if (routineArg !== null) selectorCount += 1;
  if (labelArg !== null) selectorCount += 1;
  if (linesArg !== null) selectorCount += 1;
  if (rangeArg !== null) selectorCount += 1;

  if (selectorCount === 0) {
    return usageResult(
      "slice needs one selector: --routine <name>, --label <name>, --lines <start>..<end>, or --range <start>..<end>",
    );
  }
  if (selectorCount > 1) {
    return usageResult("pass only one selector to slice (--routine, --label, --lines, or --range)");
  }

  let selector: SliceSelector;
  if (routineArg !== null) {
    selector = { kind: "routine", value: routineArg };
  } else if (labelArg !== null) {
    selector = { kind: "label", value: labelArg };
  } else if (linesArg !== null) {
    const parsed = parseLineRangeSpec(linesArg);
    if (parsed === null) {
      return usageResult("--lines must be <n> or <start>..<end> with 1 <= start <= end");
    }
    selector = { kind: "lines", startLine: parsed.startLine, endLine: parsed.endLine, raw: linesArg };
  } else {
    const parsed = parseByteRangeSpec(rangeArg as string);
    if (parsed === null) {
      return usageResult("--range must be <start>..<end> in decimal or 0x hex with start < end");
    }
    selector = {
      kind: "range",
      startOffset: parsed.startOffset,
      endOffset: parsed.endOffset,
      raw: rangeArg as string,
    };
  }

  let context = 0;
  const contextArg = flagValue(flags, "context");
  if (contextArg !== null) {
    const parsed = parseBoundedInt(contextArg, 0, MAX_SLICE_CONTEXT);
    if (parsed === null) {
      return usageResult(`--context must be an integer between 0 and ${String(MAX_SLICE_CONTEXT)}`);
    }
    context = parsed;
  }

  const withDisasm = hasFlag(flags, "with-disasm");
  const rawOutput = hasFlag(flags, "raw");

  const read = readHexFileBounded(file);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      return jsonResult(
        EXIT_REFUSED,
        JSON.stringify({ ok: false, code: "file-too-large", message: read.message, file }),
      );
    }
    return usageResult(read.message);
  }

  const parsedFeatures = parseWasmFeaturesFromArgv(argv);
  if (parsedFeatures.ok === false) {
    return usageResult("slice: " + parsedFeatures.message);
  }
  const isWasmSlice = target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads";
  if (!isWasmSlice && hasAnyWasmFeature(parsedFeatures.features)) {
    return usageResult("slice: --wasm-features requires a WebAssembly --target");
  }

  const result = sliceHexText(
    read.text,
    file,
    target,
    {
      selector,
      context,
      withDisasm,
      base,
    },
    parsedFeatures.features,
  );
  if (result.ok === false) {
    return jsonResult(
      EXIT_REFUSED,
      JSON.stringify({
        ok: false,
        code: result.code,
        message: result.message,
        line: result.line,
        offset: result.offset,
        file,
      }),
    );
  }

  if (rawOutput) {
    return textResult(EXIT_OK, result.text);
  }

  return jsonResult(EXIT_OK, JSON.stringify(result));
}

export const HEX_INDEX_COMMANDS: readonly string[] = ["index", "search", "slice"];

export function runHexIndexCommand(
  command: string,
  argv: readonly string[],
): HexIndexCliResult | null {
  if (command === "index") return runIndexCommand(argv);
  if (command === "search") return runSearchCommand(argv);
  if (command === "slice") return runSliceCommand(argv);
  return null;
}

export { interceptScopedCheck, type HexIndexCliResult };
