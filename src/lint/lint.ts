/**
 * `zero lint`: every read-only check a hex source has, in one report.
 *
 * `src/lint/offsets.ts` compares a source's rulers and branch comments with its bytes
 * without decoding anything. This module adds the checks that need a decode and reports
 * all of them together:
 *
 *   `comment-disagreement` is a problem. An author comment may name an instruction, and a
 *   comment never changes a byte, so a comment that names another instruction than the
 *   bytes hold describes a program the file does not contain. Two things must hold before
 *   a comment is read as a claim. Its first word must be a mnemonic in `MNEMONICS`, the
 *   vocabulary below, because an author note such as `; loop head` is prose and prose is
 *   never reported. It must also carry operand-shaped text, a register, a number, or a
 *   bracket, because `; ret` names no operand to compare. A mnemonic the vocabulary does
 *   not name is treated as prose, so a decoder form this list has not caught up with makes
 *   the check quieter, never wrong.
 *
 *   The claim is then compared in both halves. The mnemonic is compared with the short and
 *   long condition spellings folded together and a sized form such as `movabs` read as
 *   `mov`. A `lock` written before the mnemonic is the prefix the bytes carry, so the word
 *   after it is the operation compared, and a `lock` the bytes do not carry is the claimed
 *   name. Every register the comment names must be a register the instruction names, as
 *   whole registers, so `al` and `rax` are one register here. A comment that names fewer
 *   registers than the instruction, because it leaves an implicit operand out, is not
 *   reported.
 *
 *   `high-byte-trap` is a problem. The comment names a high byte register (`ah`, `ch`,
 *   `dh`, `bh`) and the instruction names its low counterpart (`spl`, `bpl`, `sil`,
 *   `dil`), or the other way round. The two are one encoding with and without a REX
 *   prefix, so the source and the bytes disagree about which register of the pair is used.
 *
 *   `long-encoding` and `loop-alignment` are advisory. `long-encoding` names an
 *   instruction the bytes encode longer than the same instruction needs: a `jmp rel32`
 *   whose displacement fits in a signed byte, or a 10-byte `mov` immediate that fits in
 *   32 bits and is the same value when zero-extended. `loop-alignment` names a back edge
 *   whose target, the loop's head, does not start a 16-byte block. Advisory findings are
 *   printed with the report and never fail the command.
 *
 * A byte that the decoder refuses refuses the whole check: a finding list built on a
 * decode that stopped would name lines the decoder never reached. `--base` sets the
 * origin the rulers and offsets are printed in, the same origin `zero lint-offsets` and
 * `zero fmt` use.
 *
 * The check is read-only. It decodes, it compares, and it changes nothing.
 */
import { readFileSync } from "node:fs";

import { DEFAULT_ARCH, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import {
  decodeForArch,
  highByteTrapForArch,
  isMnemonicForArch,
  lintRegisterNamesForArch,
  sameMnemonicForArch,
  shorterEncodingForArch,
  statesPrefixForArch,
} from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import {
  parseHexWithMap,
  withElfHeaderData,
  type ByteSourceMap,
  type SourceLine,
} from "../verify/source-map.ts";
import { resolveOutputModeFromFlags } from "../cli/output-mode.ts";
import { lintArm64DecodedBytes, lintArm64Source } from "../arm64/hex-tools.ts";
import { checkOffsets, type OffsetProblem } from "./offsets.ts";
import { lintWasmSource } from "../wasm/hex-tools.ts";
import { isWasm64Target, isWasmTarget, isWasmThreadsTarget } from "../wasm/targets.ts";
import { hasAnyWasmFeature, parseWasmFeaturesFromArgv } from "../wasm/types.ts";

/** One finding. Problems exit 1; advisories are printed and exit 0. */
export type LintFinding = {
  severity: "problem" | "advisory";
  code: string;
  message: string;
  /** 1-based source line. */
  line: number;
  /** Byte offset of the line's first byte, in the ruler's notation. */
  offset: number;
  /** The author comment, as written after its `;`, label, and span marker. */
  authorComment: string;
  /** The instruction the decoder read, when the finding came from a decode. */
  decodedMnemonic: string | null;
  /** Byte offset of the instruction that produced the finding. */
  instructionOffset: number;
};

export type LintReport = {
  file: string;
  /** The offset the rulers are measured from, in the ruler's notation. */
  base: number;
  /** Whether `--base` supplied the offset. */
  base_pinned: boolean;
  lines: number;
  rulers: number;
  code_lines: number;
  data_lines: number;
  labels: number;
  branches: number;
  targets_checked: number;
  /** Instructions decoded across the code spans. */
  instructions: number;
  /** Every problem, in source order. */
  problems: LintFinding[];
  /** Every advisory, in source order. */
  advisories: LintFinding[];
  /** Present and `true` when the advisory list was truncated at the per-report cap. */
  advisories_truncated?: true;
  /** The codes `problems` holds, each once, in the order they first appear. */
  codes: string[];
};

export type LintOutcome =
  | { ok: true; report: LintReport }
  | { ok: false; code: string; message: string; line: number | null };

/** A run of consecutive code lines, decoded as one stream. */
type Span = { startByte: number; endByte: number };

function spansOf(map: ByteSourceMap): Span[] {
  const spans: Span[] = [];
  let current: Span | null = null;
  for (const record of map.lines) {
    if (record.spanKind === "data") {
      if (current !== null && current.endByte > current.startByte) {
        spans.push(current);
      }
      current = null;
      continue;
    }
    if (current === null) {
      current = { startByte: record.startByte, endByte: record.endByte };
    }
    current.endByte = record.endByte;
  }
  if (current !== null && current.endByte > current.startByte) {
    spans.push(current);
  }
  return spans;
}

/** The ruler's notation: at least four hex digits, growing as the offset does. */
function at(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

/** The offset the rulers are measured from: `--base`, or the first ruler, or zero. */
function originOf(map: ByteSourceMap, base: number | null): number {
  if (base !== null) {
    return base;
  }
  for (const record of map.lines) {
    if (record.rulerOffset !== null) {
      return record.rulerOffset - record.startByte;
    }
  }
  return 0;
}

/** Strips any trailing `; ...` or `// ...` sub-comment from an instruction comment. */
function primaryCommentOf(text: string): string {
  const semi = text.indexOf(";");
  const slash = text.indexOf("//");
  let cut = text.length;
  if (semi >= 0 && semi < cut) cut = semi;
  if (slash >= 0 && slash < cut) cut = slash;
  return text.slice(0, cut).trim();
}

/** The words of a text, lowercased, with punctuation around each word removed. */
function wordsOf(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,;:()[\]+*]+/)) {
    const word = raw.toLowerCase();
    if (word.length > 0) {
      out.push(word);
    }
  }
  return out;
}

/** The whole registers a text names, as 64-bit names, each once, in the order written. */
function registersOf(words: readonly string[], arch: ArchDescriptor): string[] {
  const names = lintRegisterNamesForArch(arch);
  const out: string[] = [];
  for (const word of words) {
    if (names.indexOf(word) < 0) {
      continue;
    }
    const canonical = archNormalizeReg(arch, word);
    if (out.indexOf(canonical) < 0) {
      out.push(canonical);
    }
  }
  return out;
}

/** The whole registers an instruction names, as 64-bit names, each once. */
function registersOfInsn(insn: DecodedInsn, arch: ArchDescriptor): string[] {
  const known = lintRegisterNamesForArch(arch);
  const out: string[] = [];
  const names: (string | null)[] = [insn.dstReg, insn.srcReg, insn.srcReg2];
  for (const name of insn.readsRegs) {
    names.push(name);
  }
  for (const name of insn.writesRegs) {
    names.push(name);
  }
  for (const access of insn.memAccess) {
    names.push(access.base);
    names.push(access.index);
  }
  for (const name of names) {
    if (name === null || known.indexOf(name) < 0) {
      continue;
    }
    const canonical = archNormalizeReg(arch, name);
    if (out.indexOf(canonical) < 0) {
      out.push(canonical);
    }
  }
  return out;
}

/** Every register of `stated` is one the instruction names. */
function namesCover(actual: readonly string[], stated: readonly string[]): boolean {
  for (const name of stated) {
    if (actual.indexOf(name) < 0) {
      return false;
    }
  }
  return true;
}

function namesText(names: readonly string[]): string {
  return names.length === 0 ? "no register" : names.join(", ");
}

/** Whether a comment's first word names the instruction the decoder read. */
export function sameMnemonic(
  word: string,
  insn: DecodedInsn,
  arch: ArchDescriptor = DEFAULT_ARCH,
): boolean {
  return sameMnemonicForArch(arch, word, insn);
}

/** Whether a word is an instruction name for `arch`, condition included. */
export function isMnemonic(word: string, arch: ArchDescriptor = DEFAULT_ARCH): boolean {
  return isMnemonicForArch(arch, word);
}

/** The line that holds an absolute byte offset, or null (binary search over sorted source lines). */
function lineOf(map: ByteSourceMap, offset: number): SourceLine | null {
  const lines = map.lines;
  let lo = 0;
  let hi = lines.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const record = lines[mid] as SourceLine;
    if (offset < record.startByte) {
      hi = mid - 1;
    } else if (offset >= record.endByte) {
      lo = mid + 1;
    } else {
      return record;
    }
  }
  return null;
}

/** Whether a comment carries operand-shaped text, rather than reading as a sentence. */
function looksLikeOperands(words: readonly string[], comment: string, arch: ArchDescriptor): boolean {
  if (registersOf(words, arch).length > 0) {
    return true;
  }
  return /[0-9\[\],]/.test(comment);
}

/** An `src/lint/offsets.ts` problem, in the shape this report prints. */
function fromOffsetProblem(problem: OffsetProblem): LintFinding {
  return {
    severity: "problem",
    code: problem.code,
    message: problem.message,
    line: problem.line,
    offset: problem.offset,
    authorComment: problem.authorComment,
    decodedMnemonic: null,
    instructionOffset: problem.offset,
  };
}

const MAX_LINT_ADVISORIES = 64;

export type LintOptions = {
  suppressVerifierDupes?: boolean;
};

const X64_IMM_CHECK_CLASSES: ReadonlySet<string> = new Set<string>([
  "alu", "cmp", "test", "shift", "mov", "imul",
]);

function parsePureIntLiteral(raw: string): number | null {
  const s = raw.trim();
  if (/^-?0[xX][0-9a-fA-F]+$/.test(s)) {
    const neg = s.startsWith("-");
    const digits = neg ? s.slice(3) : s.slice(2);
    if (digits.length > 16) return null;
    const val = parseInt(digits, 16);
    if (!Number.isSafeInteger(val)) return null;
    return neg ? -val : val;
  }
  if (/^-?[0-9]+$/.test(s)) {
    const val = Number(s);
    return Number.isSafeInteger(val) ? val : null;
  }
  return null;
}

function x64ImmMatches(stated: number, actual: number, opWidth: number): boolean {
  if (stated === actual) return true;
  if (opWidth === 8) {
    return stated >= -128 && stated <= 0xff && actual >= -128 && actual <= 0xff && (stated & 0xff) === (actual & 0xff);
  }
  if (opWidth === 16) {
    return (
      stated >= -32768 &&
      stated <= 0xffff &&
      actual >= -32768 &&
      actual <= 0xffff &&
      (stated & 0xffff) === (actual & 0xffff)
    );
  }
  if (opWidth === 32) {
    return (
      stated >= -0x80000000 &&
      stated <= 0xffffffff &&
      actual >= -0x80000000 &&
      actual <= 0xffffffff &&
      (stated >>> 0) === (actual >>> 0)
    );
  }
  return false;
}

function x64PrimaryCommentOperandText(comment: string, named: string): string {
  const primary = primaryCommentOf(comment);
  const idx = primary.toLowerCase().indexOf(named.toLowerCase());
  if (idx < 0) return "";
  return primary.slice(idx + named.length).trim();
}

type X64ImmCheckResult =
  | { kind: "problem"; code: string; message: string }
  | { kind: "advisory"; code: string; message: string };

function checkX64ImmDisagreement(
  comment: string,
  named: string,
  insn: DecodedInsn,
  line: number,
  origin: number,
  absolute: number,
): X64ImmCheckResult | null {
  const operandText = x64PrimaryCommentOperandText(comment, named);
  if (operandText.length === 0) return null;

  // 1. Check explicit numeric displacement inside `[...]` for non-RIP memory operands.
  if (insn.memAccess.length === 1 && !insn.memAccess[0]!.ripRelative) {
    const open = operandText.indexOf("[");
    const close = open >= 0 ? operandText.indexOf("]", open + 1) : -1;
    if (open >= 0 && close > open) {
      const inside = operandText.slice(open + 1, close).trim();
      const plusPos = inside.lastIndexOf("+");
      const minusPos = inside.lastIndexOf("-");
      const signPos = plusPos > minusPos ? plusPos : minusPos;
      if (signPos > 0) {
        const before = inside.slice(0, signPos).trim();
        const signChar = inside.charAt(signPos);
        const literalText = inside.slice(signPos + 1).trim();
        // Skip compound expressions with multiple +/- terms or non-register symbols.
        if (before.indexOf("+") < 0 && before.indexOf("-") < 0 && !literalText.startsWith("-")) {
          const parsed = parsePureIntLiteral(literalText);
          if (parsed !== null) {
            const statedDisp = signChar === "-" ? -parsed : parsed;
            const actualDisp = insn.memAccess[0]!.disp;
            if (statedDisp !== actualDisp) {
              return {
                kind: "problem",
                code: "comment-disagreement",
                message:
                  "line " + String(line) + ": the comment names memory displacement " + String(statedDisp) +
                  ", but the " + insn.opName + " at " + at(origin + absolute) +
                  " encodes " + String(actualDisp),
              };
            }
          }
        }
      }
    }
  }

  // 2. Check trailing standalone immediate literal against `insn.immediate`.
  if (insn.immediate !== null && insn.branchTarget === null && X64_IMM_CHECK_CLASSES.has(insn.opClass)) {
    const comma = operandText.lastIndexOf(",");
    if (comma >= 0) {
      const tail = operandText.slice(comma + 1).trim();
      if (tail.indexOf("]") < 0 && tail.indexOf("[") < 0) {
        const stated = parsePureIntLiteral(tail);
        if (stated !== null && !x64ImmMatches(stated, insn.immediate, insn.opWidth)) {
          if (
            insn.opWidth >= 16 &&
            insn.immediate >= -128 &&
            insn.immediate <= -1 &&
            stated >= 128 &&
            stated <= 255 &&
            (stated & 0xff) === (insn.immediate & 0xff)
          ) {
            return {
              kind: "advisory",
              code: "imm8-sign-extended",
              message:
                "line " + String(line) + ": the comment writes " + tail +
                ", but the " + insn.opName + " at " + at(origin + absolute) +
                " sign-extends imm8 to " + String(insn.immediate),
            };
          }
          return {
            kind: "problem",
            code: "comment-disagreement",
            message:
              "line " + String(line) + ": the comment names immediate " + tail +
              ", but the " + insn.opName + " at " + at(origin + absolute) +
              " encodes " + String(insn.immediate),
          };
        }
      }
    }
  }
  return null;
}

function x64Mod16(n: number): number {
  const m = n % 16;
  return m < 0 ? m + 16 : m;
}

function checkX64RspCallAlignment(
  insns: readonly DecodedInsn[],
  origin: number,
  spanStart: number,
  lineForOffset: (off: number) => { line: number; comment: string; byteOffset: number },
  advisories: LintFinding[],
  entryMod16: number,
): void {
  const joinTargets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    const bt = insns[i]!.branchTarget;
    if (bt !== null) joinTargets.add(bt);
  }
  let rspMod16: number | null = entryMod16;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (joinTargets.has(insn.offset)) {
      rspMod16 = null;
    }
    const absolute = spanStart + insn.offset;
    if (insn.branchKind === "call" && rspMod16 !== null && rspMod16 !== 0) {
      const loc = lineForOffset(insn.offset);
      advisories.push({
        severity: "advisory",
        code: "rsp-unaligned-call",
        message:
          "line " + String(loc.line) + ": call at " + at(origin + absolute) +
          " runs with rsp misaligned by " + String(rspMod16) + " bytes (SysV ABI expects 16-byte alignment before call)",
        line: loc.line,
        offset: origin + loc.byteOffset,
        authorComment: loc.comment,
        decodedMnemonic: insn.opName,
        instructionOffset: origin + absolute,
      });
    }
    if (insn.opName === "push") {
      if (rspMod16 !== null) rspMod16 = x64Mod16(rspMod16 - 8);
    } else if (insn.opName === "pop") {
      if (rspMod16 !== null) rspMod16 = x64Mod16(rspMod16 + 8);
    } else if (
      insn.dstReg === "rsp" &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      (insn.opName === "sub" || insn.opName === "add")
    ) {
      if (rspMod16 !== null) {
        const delta = insn.opName === "add" ? insn.immediate : -insn.immediate;
        rspMod16 = x64Mod16(rspMod16 + delta);
      }
    } else if (insn.writesRegs.indexOf("rsp") >= 0) {
      rspMod16 = null;
    }
    if (insn.branchKind !== null && insn.branchKind !== "call") {
      rspMod16 = null;
    } else if (insn.opClass === "ret") {
      rspMod16 = null;
    }
  }
}

function hasLabelAtOffset(map: ByteSourceMap, offset: number, name: string): boolean {
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    if (rec.startByte === offset && rec.label === name) {
      return true;
    }
  }
  return false;
}

/**
 * Checks a mapped source. The ruler and branch checks come from `checkOffsets`; the
 * decode checks come from one decode per code span, refused wholesale when the decoder
 * refuses a byte.
 */
export function lintSource(
  rawMap: ByteSourceMap,
  base: number | null = null,
  arch: ArchDescriptor = DEFAULT_ARCH,
  options?: LintOptions,
): LintOutcome {
  const map = withElfHeaderData(rawMap);
  if (arch.id === "linux-aarch64") {
    return lintArm64Source(map, base, undefined, options?.suppressVerifierDupes === true);
  }
  const offsets = checkOffsets(map, base, arch);
  const origin = originOf(map, base);
  const problems: LintFinding[] = [];
  for (const problem of offsets.problems) {
    problems.push(fromOffsetProblem(problem));
  }
  const advisories: LintFinding[] = [];

  let instructions = 0;
  for (const span of spansOf(map)) {
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    const decoded = decodeForArch(arch, bytes);
    if (decoded.ok === false) {
      const badRecord = lineOf(map, span.startByte + decoded.offset);
      return {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        line: badRecord === null ? null : badRecord.line,
      };
    }
    instructions += decoded.insns.length;
    const isStartSpan = hasLabelAtOffset(map, span.startByte, "_start");
    for (const insn of decoded.insns) {
      const absolute = span.startByte + insn.offset;
      const record = lineOf(map, absolute);
      if (record === null || record.startByte !== absolute) {
        // A comment describes the instruction its line starts. A second instruction packed
        // onto the same line carries no comment of its own, so there is nothing to compare.
        continue;
      }
      // Strip trailing `; ...` or `// ...` sub-comments so explanatory prose never triggers false disagreements.
      const primaryComment = primaryCommentOf(record.comment);
      const words = wordsOf(primaryComment);
      const first = words.length > 0 ? (words[0] as string) : "";
      // `lock` is a prefix the bytes carry, not a second instruction, so the word after it
      // names the operation and the operands start after that word. A prefix the bytes do
      // not carry stays the claimed name, and the comment reads as disagreeing with them.
      const prefixed = first !== "" && statesPrefixForArch(arch, first, insn);
      const named = prefixed ? (words.length > 1 ? (words[1] as string) : "") : first;
      const operands = words.slice(prefixed ? 2 : 1);
      const place = {
        line: record.line,
        offset: origin + record.startByte,
        authorComment: record.comment,
        decodedMnemonic: insn.opName,
        instructionOffset: origin + absolute,
      };
      // `branchTarget` is an offset inside the decoded span. Every offset this report
      // prints is a file offset, so the target is measured from the span's first byte.
      const target = insn.branchTarget === null ? null : span.startByte + insn.branchTarget;
      // Only a comment that claims an instruction is compared with one. Prose that happens
      // to name a register describes nothing the bytes can disagree with.
      const claim = named !== "" && isMnemonicForArch(arch, named) && looksLikeOperands(words, primaryComment, arch);

      // The high byte pair is the more precise finding, so the register half of the
      // comment check stands aside for it and the mnemonic half still applies.
      const highByte = claim ? highByteTrapForArch(arch, words, insn) : null;

      if (claim) {
        const stated = registersOf(operands, arch);
        const actual = registersOfInsn(insn, arch);
        if (sameMnemonicForArch(arch, named, insn) === false) {
          problems.push({
            severity: "problem",
            code: "comment-disagreement",
            message:
              "line " + String(record.line) + ": the comment reads " + named + ", but the bytes at " +
              at(origin + absolute) + " decode to " + insn.opName,
            ...place,
          });
        } else if (highByte === null && stated.length > 0 && namesCover(actual, stated) === false) {
          problems.push({
            severity: "problem",
            code: "comment-disagreement",
            message:
              "line " + String(record.line) + ": the comment names " + namesText(stated) + ", but the " +
              insn.opName + " at " + at(origin + absolute) + " names " + namesText(actual),
            ...place,
          });
        } else if (highByte === null && arch.id === "linux-x86_64") {
          const immCheck = checkX64ImmDisagreement(
            record.comment,
            named,
            insn,
            record.line,
            origin,
            absolute,
          );
          if (immCheck !== null) {
            if (immCheck.kind === "problem") {
              problems.push({
                severity: "problem",
                code: immCheck.code,
                message: immCheck.message,
                ...place,
              });
            } else {
              advisories.push({
                severity: "advisory",
                code: immCheck.code,
                message: immCheck.message,
                ...place,
              });
            }
          }
        }
      }

      if (highByte !== null) {
        problems.push({
          severity: "problem",
          code: "high-byte-trap",
          message:
            "line " + String(record.line) + ": the comment names " + highByte.stated + ", but the " +
            insn.opName + " at " + at(origin + absolute) + " names " + highByte.actual + "; " +
            highByte.stated + " and " + highByte.actual +
            " are one encoding with and without a REX prefix",
          ...place,
        });
      }

      const shorter = shorterEncodingForArch(arch, insn);
      if (shorter !== null) {
        advisories.push({
          severity: "advisory",
          code: "long-encoding",
          message: "line " + String(record.line) + ": " + shorter,
          ...place,
        });
      }

      const align = arch.loopAlignBytes;
      if (target !== null && target <= absolute && (origin + target) % align !== 0) {
        advisories.push({
          severity: "advisory",
          code: "loop-alignment",
          message:
            "line " + String(record.line) + ": the back edge to " + at(origin + target) +
            " lands " + String((origin + target) % align) + " bytes into a " + String(align) + "-byte block",
          ...place,
        });
      }
    }
    if (arch.id === "linux-x86_64" && options?.suppressVerifierDupes !== true) {
      checkX64RspCallAlignment(
        decoded.insns,
        origin,
        span.startByte,
        (off) => {
          const rec = lineOf(map, span.startByte + off);
          return rec !== null
            ? { line: rec.line, comment: rec.comment, byteOffset: rec.startByte }
            : { line: 1, comment: "", byteOffset: span.startByte + off };
        },
        advisories,
        isStartSpan ? 0 : 8,
      );
    }
  }

  problems.sort(byPlace);
  advisories.sort(byPlace);
  const advisoriesTruncated = advisories.length > MAX_LINT_ADVISORIES;
  const cappedAdvisories = advisoriesTruncated ? advisories.slice(0, MAX_LINT_ADVISORIES) : advisories;
  const codes: string[] = [];
  for (const problem of problems) {
    if (codes.indexOf(problem.code) < 0) {
      codes.push(problem.code);
    }
  }

  return {
    ok: true,
    report: {
      file: map.file,
      base: offsets.base,
      base_pinned: offsets.base_pinned,
      lines: offsets.lines,
      rulers: offsets.rulers,
      code_lines: offsets.code_lines,
      data_lines: offsets.data_lines,
      labels: offsets.labels,
      branches: offsets.branches,
      targets_checked: offsets.targets_checked,
      instructions,
      problems,
      advisories: cappedAdvisories,
      advisories_truncated: advisoriesTruncated ? true : undefined,
      codes,
    },
  };
}

/** Comment-free lint for raw decoded symbol bytes (such as foreign ELF64 symbols). */
export function lintDecodedBytes(
  bytes: readonly number[],
  arch: ArchDescriptor,
  base: number,
  label: string,
  symbolName?: string,
): LintOutcome {
  if (arch.id === "linux-aarch64") {
    return lintArm64DecodedBytes(bytes, base, label);
  }
  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return { ok: false, code: decoded.code, message: decoded.message, line: null };
  }
  const advisories: LintFinding[] = [];
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i]!;
    const place = {
      line: 1,
      offset: base + insn.offset,
      authorComment: "",
      decodedMnemonic: insn.opName,
      instructionOffset: base + insn.offset,
    };
    const shorter = shorterEncodingForArch(arch, insn);
    if (shorter !== null) {
      advisories.push({
        severity: "advisory",
        code: "long-encoding",
        message: shorter,
        ...place,
      });
    }
    const align = arch.loopAlignBytes;
    if (insn.branchTarget !== null && insn.branchTarget <= insn.offset && (base + insn.branchTarget) % align !== 0) {
      advisories.push({
        severity: "advisory",
        code: "loop-alignment",
        message:
          "the back edge to " + at(base + insn.branchTarget) +
          " lands " + String((base + insn.branchTarget) % align) + " bytes into a " + String(align) + "-byte block",
        ...place,
      });
    }
  }
  checkX64RspCallAlignment(
    decoded.insns,
    base,
    0,
    (off) => ({ line: 1, comment: "", byteOffset: off }),
    advisories,
    symbolName === "_start" ? 0 : 8,
  );
  advisories.sort(byPlace);
  const advisoriesTruncated = advisories.length > MAX_LINT_ADVISORIES;
  const cappedAdvisories = advisoriesTruncated ? advisories.slice(0, MAX_LINT_ADVISORIES) : advisories;
  return {
    ok: true,
    report: {
      file: label,
      base,
      base_pinned: true,
      lines: 0,
      rulers: 0,
      code_lines: 0,
      data_lines: 0,
      labels: 0,
      branches: 0,
      targets_checked: 0,
      instructions: decoded.insns.length,
      problems: [],
      advisories: cappedAdvisories,
      advisories_truncated: advisoriesTruncated ? true : undefined,
      codes: [],
    },
  };
}

/** The report as the command prints it, with the first problem's code and message on top. */
export function reportJson(report: LintReport): Record<string, unknown> {
  const first = report.problems[0] ?? null;
  return {
    ok: first === null,
    code: first === null ? "lint-clean" : first.code,
    message: first === null ? "no problem found; every comment agrees with its bytes" : first.message,
    ...report,
  };
}

function byPlace(left: LintFinding, right: LintFinding): number {
  if (left.line !== right.line) {
    return left.line - right.line;
  }
  return left.instructionOffset - right.instructionOffset;
}

// ---------------------------------------------------------------------------
// `zero lint --file <path> [--base <hex>] [--json]`
//
// The command is here rather than in a second file so a reader of the check sees the
// report, the exit status, and the flags it answers to in one place. It reads the path,
// hands the text to `lintSource`, and prints the report; it writes nothing.
// ---------------------------------------------------------------------------

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

type Flag = { name: string; value: string | null };

const USAGE =
  "  zero lint --file <path> [--base <hex>] [--json]  check rulers, branches, comments, and encodings";

/** The flags a caller wrote, in the shape `src/fmt/cli.ts` and this command both read. */
function parseFlags(argv: readonly string[]): Flag[] {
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

function hasFlag(flags: readonly Flag[], name: string): boolean {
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
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message, usage: USAGE }) + "\n");
  return EXIT_USAGE;
}

/** A non-negative byte offset written in decimal or with a `0x` prefix. */
function offsetNumber(text: string): number | null {
  if (/^0[xX][0-9a-fA-F]+$/.test(text)) {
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
 * `zero lint`. `argv` is the argument list after the command name. Exit status: 0 when
 * no problem was found (advisories do not fail it), 1 when a problem was found or the
 * decoder refused a byte, 2 when the command could not run.
 */
export function runLint(argv: readonly string[]): number {
  const flags = parseFlags(argv);
  const mode = resolveOutputModeFromFlags(hasFlag(flags, "compact"), hasFlag(flags, "no-compact"));
  if (mode.ok === false) {
    return usageError(mode.detail);
  }
  const compact = mode.compact;
  const file = flagValue(flags, "file");
  if (file === null) {
    return usageError("lint needs --file <path>");
  }
  let base: number | null = null;
  const baseText = flagValue(flags, "base");
  if (baseText !== null) {
    base = offsetNumber(baseText);
    if (base === null) {
      return usageError("--base must be a non-negative integer, in decimal or 0x hex");
    }
  }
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

  const isThreads =
    target === "wasm32-threads" || target === "wasm64-threads" || (target !== null && isWasmThreadsTarget(target));
  const isWasm64 = target === "wasm64" || target === "wasm64-threads" || (target !== null && isWasm64Target(target));
  const isWasm = target === "wasm32" || target === "wasm32-threads" || isWasm64 || (target !== null && isWasmTarget(target));
  const parsedFeatures = parseWasmFeaturesFromArgv(argv);
  if (parsedFeatures.ok === false) {
    return usageError("lint: " + parsedFeatures.message);
  }
  if (!isWasm && hasAnyWasmFeature(parsedFeatures.features)) {
    return usageError("lint: --wasm-features requires a WebAssembly --target");
  }
  const outcome = isWasm
    ? lintWasmSource(parsed.map, base, true, isWasm64, isThreads, parsedFeatures.features)
    : target === "linux-aarch64"
      ? lintArm64Source(parsed.map, base)
      : lintSource(parsed.map, base);
  if (outcome.ok === false) {
    const errObj = {
      ok: false,
      code: outcome.code,
      message: outcome.message,
      line: outcome.line,
      file,
    };
    emit(compact ? JSON.stringify(errObj) : JSON.stringify(errObj, null, 2));
    return EXIT_REFUSED;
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
        advisories_truncated: outcome.report.advisories_truncated,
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
      advisories_truncated: outcome.report.advisories_truncated,
    }));
    return EXIT_REFUSED;
  }

  emit(JSON.stringify(reportJson(outcome.report), null, 2));
  return outcome.report.problems.length === 0 ? EXIT_OK : EXIT_REFUSED;
}
