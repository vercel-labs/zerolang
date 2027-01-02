/**
 * `zero offset propose`: the read-only form of an edit whose replacement changes length.
 *
 * The command reads one range of a project, or one hex file, and reports the encoded
 * displacements that a length change breaks, the bytes that keep each one reaching the
 * same target, a unified diff of the window, relocated instructions in source-line form
 * for hex files, and the `zero write`, `zero edit`, or `zero fmt` arguments that follow.
 * It writes nothing: no project byte, no revision, no receipt. `zero edit` refuses a
 * replacement of a different length, so the answer is the bytes an author supplies, not an
 * edit the tool makes.
 *
 * The window is one range's used bytes for a project, and the code span around `--at`
 * for a hex file. Every offset in the report is an offset in that window, so a
 * `--offset` in a suggested `zero edit` is a range-relative offset, as `zero edit`
 * reads it.
 */
import { readFileSync } from "node:fs";

import { DEFAULT_ARCH, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { resolveOutputModeFromFlags } from "../cli/output-mode.ts";
import { findRange, hasUnsafePathChars, isSafeRangeId, loadProject, shellQuoteArgOrNull } from "../project/project.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { lineAtOffset, parseHexWithMap, type ByteSourceMap } from "../verify/source-map.ts";
import { toHex } from "../verify/bytes.ts";
import { proposeWasmOffsets } from "../wasm/hex-tools.ts";
import { isWasm32Target, isWasm64Target, isWasmTarget, isWasmThreadsTarget } from "../wasm/targets.ts";
import { hasAnyWasmFeature, parseWasmFeaturesFlags } from "../wasm/types.ts";
import { formatRelocatedSourceLines, proposeOffsets, type ProposalWindow } from "./propose.ts";

const EXIT_OK = 0;
const EXIT_REJECTED = 1;
const EXIT_USAGE = 2;

/** A flag as the `zero` argument reader parsed it. */
export type OffsetFlag = { name: string; value: string | null };

/** What the argument reader hands a command in `src/offset/`. */
export type OffsetArgs = {
  /** The word after `offset`: `propose`. */
  sub: string | null;
  flags: readonly OffsetFlag[];
  json: boolean;
  /** Every command this build answers to, so a suggestion names only one that exists. */
  commands: readonly string[];
};

function flagValue(args: OffsetArgs, name: string): string | null {
  for (const flag of args.flags) {
    if (flag.name === name) {
      return flag.value;
    }
  }
  return null;
}

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message }) + "\n");
  return EXIT_USAGE;
}

function refuse(code: string, message: string, offset: number | null): number {
  emit(JSON.stringify({ ok: false, code, message, offset }, null, 2));
  return EXIT_REJECTED;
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

/**
 * The bytes of a hex argument. An empty argument is zero bytes, which removes the
 * expected bytes when `--new` is empty and inserts bytes when `--expected` is empty.
 */
function hexOrEmpty(text: string): number[] | null {
  if (text.trim() === "") {
    return [];
  }
  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}

/** A count and the word it counts, so the plain-text report reads as a sentence. */
function plural(count: number, one: string, many: string): string {
  return String(count) + " " + (count === 1 ? one : many);
}

/** The bytes of a `; code:` span around `at`, or the reason there is none. */
function codeWindow(
  map: ByteSourceMap,
  at: number,
): { ok: true; from: number; to: number } | { ok: false; code: string; message: string } {
  // The byte just past a code line is a boundary like any other. An insertion there
  // belongs to the span that ends at it, and the end of the last code line is the end of
  // the program.
  let anchor = lineAtOffset(map, at);
  if (anchor === null) {
    for (const line of map.lines) {
      if (line.spanKind === "code" && line.endByte === at && line.endByte > line.startByte) {
        anchor = line;
      }
    }
  }
  if (anchor === null) {
    return { ok: false, code: "offset-out-of-range", message: "no source line holds offset " + String(at) };
  }
  const line = anchor;
  if (line.spanKind !== "code") {
    return {
      ok: false,
      code: "unaligned-offset",
      message: "line " + String(line.line) + " is in a data span, so it holds no instructions",
    };
  }
  let first = map.lines.indexOf(line);
  let last = first;
  while (first > 0 && (map.lines[first - 1] as { spanKind: string }).spanKind === "code") {
    first -= 1;
  }
  while (last + 1 < map.lines.length && (map.lines[last + 1] as { spanKind: string }).spanKind === "code") {
    last += 1;
  }
  return {
    ok: true,
    from: (map.lines[first] as { startByte: number }).startByte,
    to: (map.lines[last] as { endByte: number }).endByte,
  };
}

function hasFlag(args: OffsetArgs, name: string): boolean {
  for (const flag of args.flags) {
    if (flag.name === name) return true;
  }
  return false;
}

/** `zero offset propose …` */
export function offsetCommand(args: OffsetArgs): number {
  const outMode = resolveOutputModeFromFlags(hasFlag(args, "compact"), hasFlag(args, "no-compact"));
  if (outMode.ok === false) {
    return usageError(outMode.detail);
  }
  if (args.sub !== "propose") {
    const given = args.sub === null ? "no subcommand" : "subcommand " + args.sub;
    return usageError("offset: " + given + "; the only form is `zero offset propose`");
  }
  const projectDir = flagValue(args, "project");
  const filePath = flagValue(args, "file");
  const rangeId = flagValue(args, "range");
  const atText = flagValue(args, "at");
  const expectedHex = flagValue(args, "expected");
  const newHex = flagValue(args, "new");
  if (projectDir === null && filePath === null) {
    return usageError("offset propose needs --project <dir> --range <id>, or --file <path>");
  }
  if (projectDir !== null && filePath !== null) {
    return usageError("offset propose takes one of --project or --file, not both");
  }
  if (projectDir !== null && rangeId === null) {
    return usageError("offset propose needs --range <id> with --project");
  }
  if (atText === null || expectedHex === null || newHex === null) {
    return usageError("offset propose needs --at <off> --expected <hex> --new <hex>");
  }
  const at = offsetNumber(atText);
  if (at === null) {
    return usageError("--at must be a non-negative integer, in decimal or 0x hex");
  }

  let arch: ArchDescriptor = DEFAULT_ARCH;
  let projectTarget: string | null = null;
  let fileMap: ByteSourceMap | null = null;
  const window: ProposalWindow = { bytes: [], window_offset: 0, source: "file", name: "" };
  if (projectDir !== null && rangeId !== null) {
    if (hasUnsafePathChars(projectDir)) {
      return usageError("--project contains control characters");
    }
    if (!isSafeRangeId(rangeId)) {
      return usageError("--range must start with an ASCII letter or digit and use only letters, digits, ., _, or -");
    }
    const loaded = loadProject(projectDir);
    if (loaded.ok === false) {
      return refuse(loaded.code, loaded.message, null);
    }
    projectTarget = loaded.project.file.target;
    arch = archById(projectTarget) ?? DEFAULT_ARCH;
    const range = findRange(loaded.project, rangeId);
    if (range === null) {
      return refuse("range-unknown", "no range named " + rangeId, null);
    }
    const bytes = loaded.project.app.slice(range.file_offset, range.file_offset + range.used_length);
    window.bytes = bytes;
    window.window_offset = 0;
    window.source = "project";
    window.name = rangeId;
    window.project = projectDir;
    window.range = rangeId;
    window.file_offset = range.file_offset;
    window.used_length = range.used_length;
  } else if (filePath !== null) {
    let text: string;
    try {
      text = readFileSync(filePath, "utf8");
    } catch (error) {
      return usageError("cannot read " + filePath + ": " + (error as Error).message);
    }
    const parsed = parseHexWithMap(text, filePath);
    if (parsed.ok === false) {
      return refuse(parsed.error.code, parsed.error.message, null);
    }
    const span = codeWindow(parsed.map, at);
    if (span.ok === false) {
      return refuse(span.code, span.message, at);
    }
    fileMap = parsed.map;
    window.bytes = parsed.map.bytes.slice(span.from, span.to);
    window.window_offset = span.from;
    window.source = "file";
    window.name = filePath;
    window.file = filePath;
  }

  const expected = hexOrEmpty(expectedHex);
  if (expected === null) {
    return refuse("bad-hex", "--expected is not hex", null);
  }
  const replacement = hexOrEmpty(newHex);
  if (replacement === null) {
    return refuse("bad-hex", "--new is not hex", null);
  }

  const targetFlag = flagValue(args, "target");
  if (
    targetFlag !== null &&
    archById(targetFlag) === null &&
    targetFlag !== "wasm32" &&
    targetFlag !== "wasm64" &&
    targetFlag !== "wasm32-threads" &&
    targetFlag !== "wasm64-threads" &&
    !isWasmTarget(targetFlag)
  ) {
    return usageError(`unknown target "${targetFlag}"`);
  }
  if (targetFlag !== null && projectTarget !== null) {
    const matchesProject =
      targetFlag === projectTarget ||
      (targetFlag === "wasm32" && isWasm32Target(projectTarget)) ||
      (targetFlag === "wasm64" && isWasm64Target(projectTarget)) ||
      (targetFlag === "wasm32-threads" && isWasm32Target(projectTarget) && isWasmThreadsTarget(projectTarget)) ||
      (targetFlag === "wasm64-threads" && isWasm64Target(projectTarget) && isWasmThreadsTarget(projectTarget));
    if (!matchesProject) {
      return usageError(`--target "${targetFlag}" does not match project target "${projectTarget}"`);
    }
  }
  const wasmFeatureValues: string[] = [];
  for (const f of args.flags) {
    if (f.name === "wasm-features") {
      if (f.value === null) return usageError("offset: --wasm-features requires a feature list (e.g. tail-call)");
      wasmFeatureValues.push(f.value);
    }
  }
  const parsedWasmFeatures = parseWasmFeaturesFlags(wasmFeatureValues);
  if (parsedWasmFeatures.ok === false) {
    return usageError("offset: " + parsedWasmFeatures.message);
  }
  const effectiveTarget = targetFlag ?? projectTarget;
  const isWasm64 =
    effectiveTarget === "wasm64" ||
    effectiveTarget === "wasm64-threads" ||
    (effectiveTarget !== null && isWasm64Target(effectiveTarget));
  const isWasmEffective =
    effectiveTarget === "wasm32" ||
    effectiveTarget === "wasm32-threads" ||
    isWasm64 ||
    (effectiveTarget !== null && isWasmTarget(effectiveTarget));
  if (!isWasmEffective && hasAnyWasmFeature(parsedWasmFeatures.features)) {
    return usageError("offset: --wasm-features requires a WebAssembly --target");
  }
  if (isWasmEffective) {
    const wasmProp = proposeWasmOffsets(
      window.bytes,
      at - window.window_offset,
      expected,
      replacement,
      effectiveTarget,
      true,
      parsedWasmFeatures.features,
    );
    if (wasmProp.ok === false) {
      return refuse(wasmProp.code, wasmProp.message, wasmProp.offset);
    }
    if (outMode.explicitCompact || (args.json && outMode.compact)) {
      emit(JSON.stringify({
        ok: true,
        delta: wasmProp.delta,
        shifted: wasmProp.shifted_instructions.length,
        diff: wasmProp.diff,
      }));
    } else if (args.json) {
      emit(JSON.stringify(wasmProp, null, 2));
    } else {
      emit(
        wasmProp.diff +
          "\n" +
          plural(wasmProp.shifted_instructions.length, "shifted instruction", "shifted instructions") +
          `, 0 byte-displacement relocations (${isWasm64 ? "wasm64" : "wasm32"} structured branches)`,
      );
    }
    return EXIT_OK;
  }
  if (targetFlag !== null) {
    const flaggedArch = archById(targetFlag);
    if (flaggedArch !== null) {
      arch = flaggedArch;
    }
  }

  const result = proposeOffsets({
    bytes: window.bytes,
    at: at - window.window_offset,
    expected,
    replacement,
    outside_shifts: window.source === "file",
  }, arch);
  if (result.ok === false) {
    return refuse(result.code, result.message, result.offset);
  }
  const proposal = result.proposal;

  // A replacement of the same length is one `zero edit` for the span plus one per moved
  // field, all of them equal-length. A replacement of a different length moves every
  // later instruction, so the range is written whole. That needs a command that sets a
  // range's used length, so the argv it takes is reported as arguments, and as a command
  // line only when this build has the command.
  const edits: { offset: number; expected_hex: string; new_hex: string }[] = [];
  if (proposal.delta === 0) {
    edits.push({
      offset: proposal.at,
      expected_hex: toHex(expected),
      new_hex: toHex(replacement),
    });
    for (const field of proposal.relocated) {
      edits.push({ offset: field.offset, expected_hex: field.old_hex, new_hex: field.new_hex });
    }
  }
  let suggestedWrite: {
    project: string;
    range: string;
    leaf_hex: string;
    old_length: number;
    new_length: number;
  } | null = null;
  const suggested: string[] = [];
  const suggestedArgv: string[][] = [];
  if (window.source === "project") {
    const dir = String(window.project);
    const id = String(window.range);
    const qDir = shellQuoteArgOrNull(dir);
    const qId = shellQuoteArgOrNull(id);
    if (proposal.delta === 0) {
      for (const edit of edits) {
        suggestedArgv.push([
          "zero", "edit",
          "--project", dir,
          "--range", id,
          "--offset", String(edit.offset),
          "--expected", edit.expected_hex,
          "--new", edit.new_hex,
        ]);
        if (qDir !== null && qId !== null) {
          suggested.push(
            "zero edit --project " + qDir + " --range " + qId +
              " --offset " + String(edit.offset) +
              " --expected \"" + edit.expected_hex + "\"" +
              " --new \"" + edit.new_hex + "\"",
          );
        }
      }
    } else {
      suggestedWrite = {
        project: dir,
        range: id,
        leaf_hex: proposal.proposed_hex,
        old_length: proposal.old_length,
        new_length: proposal.new_length,
      };
      if (args.commands.indexOf("write") >= 0) {
        suggestedArgv.push([
          "zero", "write",
          "--project", dir,
          "--range", id,
          "--leaf-hex", proposal.proposed_hex,
        ]);
        if (qDir !== null && qId !== null) {
          suggested.push(
            "zero write --project " + qDir + " --range " + qId +
              " --leaf-hex \"" + proposal.proposed_hex + "\"",
          );
        }
      }
    }
  } else if (window.source === "file") {
    if (args.commands.indexOf("fmt") >= 0) {
      const file = String(window.file);
      const fmtArgv = targetFlag !== null
        ? ["zero", "fmt", "--file", file, "--target", targetFlag]
        : ["zero", "fmt", "--file", file];
      suggestedArgv.push(fmtArgv);
      const qFile = shellQuoteArgOrNull(file);
      const qTarget = targetFlag === null ? "" : shellQuoteArgOrNull(targetFlag);
      if (qFile !== null && qTarget !== null) {
        suggested.push(
          targetFlag !== null
            ? "zero fmt --file " + qFile + " --target " + qTarget
            : "zero fmt --file " + qFile,
        );
      }
    }
  }

  const report = {
    ok: true,
    command: "offset propose",
    reads_only: true,
    source: window.source,
    project: window.project ?? null,
    range: window.range ?? null,
    file: window.file ?? null,
    file_offset: window.file_offset ?? null,
    used_length: window.used_length ?? null,
    at: proposal.at,
    absolute_at: proposal.at + window.window_offset,
    old_length: proposal.old_length,
    new_length: proposal.new_length,
    delta: proposal.delta,
    decoders: { cross_check: proposal.oracle, checked: proposal.checked },
    instructions: proposal.instructions,
    relocated: proposal.relocated,
    replacement_hex: proposal.replacement_hex,
    proposed_hex: proposal.proposed_hex,
    diff: proposal.diff,
    suggested_edits: edits,
    suggested_commands: suggested,
    suggested_argv: suggestedArgv,
    suggested_write: suggestedWrite,
  };

  if (outMode.explicitCompact || (args.json && outMode.compact)) {
    emit(JSON.stringify({
      ok: true,
      at: proposal.at,
      delta: proposal.delta,
      relocated: proposal.relocated.length,
      proposed_hex: proposal.proposed_hex,
      suggested_commands: suggested,
    }));
    return EXIT_OK;
  }
  if (args.json) {
    emit(JSON.stringify(report, null, 2));
    return EXIT_OK;
  }

  const relocatedLines = fileMap !== null
    ? formatRelocatedSourceLines(fileMap, window.window_offset, proposal, arch)
    : [];

  const lines: string[] = [];
  lines.push(
    "offset propose: " + window.name + " at " + String(proposal.at) +
      ", " + plural(proposal.old_length, "byte", "bytes") + " become " + String(proposal.new_length),
  );
  lines.push(
    "decoded " + plural(proposal.checked, "instruction", "instructions") +
      ", cross-checked with " + proposal.oracle +
      ", " + plural(proposal.relocated.length, "displacement moves", "displacements move"),
  );
  if (proposal.diff !== "") {
    lines.push("");
    lines.push(proposal.diff);
  }
  if (relocatedLines.length > 0) {
    lines.push("");
    for (const line of relocatedLines) {
      lines.push(line);
    }
  }
  if (suggested.length > 0) {
    lines.push("");
    for (const line of suggested) {
      lines.push(line);
    }
  } else if (proposal.delta !== 0) {
    lines.push("");
    if (suggestedWrite !== null) {
      lines.push("no command in this build writes a range of a new length");
    }
    lines.push("proposed bytes: " + proposal.proposed_hex);
  }
  emit(lines.join("\n"));
  return EXIT_OK;
}
