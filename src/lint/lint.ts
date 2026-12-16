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

import { decodeLeaf, type DecodedInsn } from "../verify/decode-x64.ts";
import {
  REG8,
  REG8_NO_REX,
  REG16,
  REG32,
  REG64,
  REG_XMM,
  normalizeReg,
} from "../verify/isa-profile.ts";
import {
  parseHexWithMap,
  type ByteSourceMap,
  type SourceLine,
} from "../verify/source-map.ts";
import { checkOffsets, type OffsetProblem } from "./offsets.ts";

/**
 * The instruction names an author comment may claim. It mirrors the forms `decode-x64.ts`
 * reads plus the scalar and vector forms the decoder is gaining, so a comment that names
 * one of them is compared rather than read as prose.
 */
const MNEMONICS: readonly string[] = [
  // Scalar integer and system.
  "add", "and", "bswap", "bsf", "bsr", "bt", "bts", "btr", "call", "cdq", "cqo", "cwd",
  "clc", "cld", "cmc", "cpuid", "cmp", "dec", "div", "idiv", "imul", "inc", "lea",
  "lock", "mov", "movabs", "movsx", "movsxd", "movzx", "mul", "neg", "nop", "not",
  "or", "pop", "popcnt", "push", "rep", "repe", "repne", "ret", "rol", "ror",
  "sal", "sar", "shl", "shr", "std", "stc", "sub", "syscall", "test", "tzcnt",
  "xchg", "xgetbv", "xor",
  // SSE and SSE2.
  "addps", "addss", "andnps", "andps", "cmpps", "cmpss", "comiss", "cvtdq2ps",
  "cvtps2dq", "cvtsi2ss", "cvtss2si", "cvttps2dq", "cvttss2si", "divps", "divss",
  "maxps", "maxss", "minps", "minss", "movaps", "movd", "movdqa", "movdqu",
  "movhlps", "movhps", "movlhps", "movlps", "movmskps", "movq", "movss", "movups",
  "mulps", "mulss", "orps", "packssdw", "packuswb", "paddb", "paddd", "paddq",
  "pand", "pcmpeqb", "pmovmskb", "por", "pshufb", "pshufd", "psrld", "psrlq",
  "psrldq", "psubb", "psubd", "pxor", "rcpps", "rcpss", "rsqrtps", "rsqrtss",
  "shufps", "sqrtps", "sqrtss", "subps", "subss", "ucomiss", "unpckhps", "unpcklps",
  "xorps",
  // AVX2 and AVX-512 forms, so a comment that names one is compared once they decode.
  "vextracti128", "vmovd", "vmovdqu", "vmovdqu8", "vmovdqu64", "vpaddb", "vpaddq",
  "vpand", "vpbroadcastb", "vpbroadcasti128", "vpcmpeqb", "vpcmpgtb", "vpcmpneqb",
  "vpmovmskb", "vpor", "vpsadbw", "vpshufb", "vpsrldq", "vpsrlw", "vpsubb",
  "vpxor", "vzeroupper", "bzhi", "bextr",
  // Conditional forms are one family each, and the condition is read from the comment.
  "jcc", "setcc", "cmovcc",
];

/** The high byte register and the low byte the same encoding selects under a REX prefix. */
const HIGH_BYTE_PAIRS: readonly (readonly [string, string])[] = [
  ["ah", "spl"],
  ["ch", "bpl"],
  ["dh", "sil"],
  ["bh", "dil"],
];

/** The condition mnemonics one condition has, as the short and long spellings authors write. */
const CONDITION_ALIASES: readonly (readonly string[])[] = [
  ["e", "z"],
  ["ne", "nz"],
  ["b", "c", "nae"],
  ["ae", "nb", "nc"],
  ["a", "nbe"],
  ["be", "na"],
  ["l", "nge"],
  ["ge", "nl"],
  ["g", "nle"],
  ["le", "ng"],
];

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

/** Every register name the check knows, for reading a comment's operands. */
function registerNames(): string[] {
  const out: string[] = [];
  for (const list of [REG8, REG8_NO_REX, REG16, REG32, REG64, REG_XMM]) {
    for (const name of list) {
      if (out.indexOf(name) < 0) {
        out.push(name);
      }
    }
  }
  return out;
}

const REGISTERS: readonly string[] = registerNames();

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
function registersOf(words: readonly string[]): string[] {
  const out: string[] = [];
  for (const word of words) {
    if (REGISTERS.indexOf(word) < 0) {
      continue;
    }
    const canonical = normalizeReg(word);
    if (out.indexOf(canonical) < 0) {
      out.push(canonical);
    }
  }
  return out;
}

/** The whole registers an instruction names, as 64-bit names, each once. */
function registersOfInsn(insn: DecodedInsn): string[] {
  const out: string[] = [];
  const names: (string | null)[] = [insn.dstReg, insn.srcReg];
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
    if (name === null || REGISTERS.indexOf(name) < 0) {
      continue;
    }
    const canonical = normalizeReg(name);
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

/** The part of a conditional mnemonic before its condition, such as `j` in `jne`. */
function conditionHead(word: string): string | null {
  for (const head of ["j", "set", "cmov"]) {
    if (word.startsWith(head) && word.length > head.length) {
      return head;
    }
  }
  return null;
}

/** Whether two condition spellings name the same condition. */
function sameCondition(left: string, right: string): boolean {
  if (left === right) {
    return true;
  }
  for (const alias of CONDITION_ALIASES) {
    if (alias.indexOf(left) >= 0 && alias.indexOf(right) >= 0) {
      return true;
    }
  }
  return false;
}

/** The decoder's name for a conditional instruction is the family, not the condition. */
const CONDITION_FAMILIES: readonly string[] = ["jcc", "setcc", "cmovcc"];

/**
 * Two spellings of one instruction, where the decoder reports one of them and authors write
 * the other. `sal` and `shl` are the same opcode.
 */
const MNEMONIC_ALIASES: readonly (readonly string[])[] = [
  ["sal", "shl"],
];

/**
 * Whether a comment's first word names the instruction the decoder read. The condition
 * mnemonics are compared by the condition they test, and a sized form is compared by the
 * form's unsized name: `movabs` and `movq` both name `mov`.
 */
export function sameMnemonic(word: string, insn: DecodedInsn): boolean {
  const decoded = insn.opName.toLowerCase();
  if (word === decoded) {
    return true;
  }
  const head = conditionHead(word);
  if (head !== null) {
    const family = head + "cc";
    if (CONDITION_FAMILIES.indexOf(family) < 0) {
      return false;
    }
    if (decoded !== family) {
      return false;
    }
    const condition = insn.condition;
    if (condition === null) {
      return true;
    }
    return sameCondition(word.slice(head.length), condition);
  }
  for (const alias of MNEMONIC_ALIASES) {
    if (alias.indexOf(word) >= 0 && alias.indexOf(decoded) >= 0) {
      return true;
    }
  }
  // A decoder may keep the size or width on a form the author writes the plain way.
  for (const suffix of ["abs", "q", "d", "b", "w", "l"]) {
    if (decoded === word + suffix || word === decoded + suffix) {
      return true;
    }
  }
  return false;
}

/**
 * Whether a word names a prefix the decoded instruction carries. The decoder records a lock
 * prefix as a fact on the instruction and keeps the operation's name plain, so a comment
 * that writes `lock` before an operation names the same instruction the bytes hold.
 */
function statesPrefix(word: string, insn: DecodedInsn): boolean {
  return word === "lock" && insn.lockPrefix === true;
}

/** Whether a word is an instruction name, as `MNEMONICS` lists them, condition included. */
export function isMnemonic(word: string): boolean {
  if (MNEMONICS.indexOf(word) >= 0) {
    return true;
  }
  const head = conditionHead(word);
  if (head === null) {
    return false;
  }
  const family = head + "cc";
  if (MNEMONICS.indexOf(family) < 0) {
    return false;
  }
  const condition = word.slice(head.length);
  for (const alias of CONDITION_ALIASES) {
    if (alias.indexOf(condition) >= 0) {
      return true;
    }
  }
  return false;
}

/** The byte registers a text names, as written, each once. */
function byteRegistersOf(words: readonly string[]): string[] {
  const out: string[] = [];
  for (const word of words) {
    if (word === "ah" || word === "ch" || word === "dh" || word === "bh" ||
      word === "spl" || word === "bpl" || word === "sil" || word === "dil") {
      if (out.indexOf(word) < 0) {
        out.push(word);
      }
    }
  }
  return out;
}

/** The byte registers an instruction names, as written, each once. */
function byteRegistersOfInsn(insn: DecodedInsn): string[] {
  const words: string[] = [];
  for (const name of [insn.dstReg, insn.srcReg]) {
    if (name !== null) {
      words.push(name.toLowerCase());
    }
  }
  for (const name of insn.readsRegs) {
    words.push(name.toLowerCase());
  }
  for (const name of insn.writesRegs) {
    words.push(name.toLowerCase());
  }
  return byteRegistersOf(words);
}

/** The line that holds an absolute byte offset, or null. */
function lineOf(map: ByteSourceMap, offset: number): SourceLine | null {
  for (const record of map.lines) {
    if (record.startByte <= offset && offset < record.endByte) {
      return record;
    }
  }
  return null;
}

/** Whether a comment carries operand-shaped text, rather than reading as a sentence. */
function looksLikeOperands(words: readonly string[], comment: string): boolean {
  if (registersOf(words).length > 0) {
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

/**
 * Checks a mapped source. The ruler and branch checks come from `checkOffsets`; the
 * decode checks come from one decode per code span, refused wholesale when the decoder
 * refuses a byte.
 */
export function lintSource(map: ByteSourceMap, base: number | null = null): LintOutcome {
  const offsets = checkOffsets(map, base);
  const origin = originOf(map, base);
  const problems: LintFinding[] = [];
  for (const problem of offsets.problems) {
    problems.push(fromOffsetProblem(problem));
  }
  const advisories: LintFinding[] = [];

  let instructions = 0;
  for (const span of spansOf(map)) {
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    const decoded = decodeLeaf(bytes);
    if (decoded.ok === false) {
      return { ok: false, code: decoded.code, message: decoded.message, line: null };
    }
    instructions += decoded.insns.length;
    for (const insn of decoded.insns) {
      const absolute = span.startByte + insn.offset;
      const record = lineOf(map, absolute);
      if (record === null || record.startByte !== absolute) {
        // A comment describes the instruction its line starts. A second instruction packed
        // onto the same line carries no comment of its own, so there is nothing to compare.
        continue;
      }
      const words = wordsOf(record.comment);
      const first = words.length > 0 ? (words[0] as string) : "";
      // `lock` is a prefix the bytes carry, not a second instruction, so the word after it
      // names the operation and the operands start after that word. A prefix the bytes do
      // not carry stays the claimed name, and the comment reads as disagreeing with them.
      const prefixed = first !== "" && statesPrefix(first, insn);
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
      const claim = named !== "" && isMnemonic(named) && looksLikeOperands(words, record.comment);

      // The high byte pair is the more precise finding, so the register half of the
      // comment check stands aside for it and the mnemonic half still applies.
      const statedBytes = byteRegistersOf(words);
      const actualBytes = byteRegistersOfInsn(insn);
      let highByte: { stated: string; actual: string } | null = null;
      if (claim) {
        for (const pair of HIGH_BYTE_PAIRS) {
          const high = pair[0];
          const low = pair[1];
          if (statedBytes.indexOf(high) >= 0 && actualBytes.indexOf(low) >= 0) {
            highByte = { stated: high, actual: low };
          } else if (statedBytes.indexOf(low) >= 0 && actualBytes.indexOf(high) >= 0) {
            highByte = { stated: low, actual: high };
          }
        }
      }

      if (claim) {
        const stated = registersOf(operands);
        const actual = registersOfInsn(insn);
        if (sameMnemonic(named, insn) === false) {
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

      const shorter = shorterEncoding(insn);
      if (shorter !== null) {
        advisories.push({
          severity: "advisory",
          code: "long-encoding",
          message: "line " + String(record.line) + ": " + shorter,
          ...place,
        });
      }

      if (target !== null && target <= absolute && (origin + target) % 16 !== 0) {
        advisories.push({
          severity: "advisory",
          code: "loop-alignment",
          message:
            "line " + String(record.line) + ": the back edge to " + at(origin + target) +
            " lands " + String((origin + target) % 16) + " bytes into a 16-byte block",
          ...place,
        });
      }
    }
  }

  problems.sort(byPlace);
  advisories.sort(byPlace);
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
      advisories,
      codes,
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

/** The shorter encoding an instruction could have used, or null when the bytes need their length. */
function shorterEncoding(insn: DecodedInsn): string | null {
  const hex = insn.bytesHex;
  if (hex.startsWith("e9 ") && insn.branchTarget !== null) {
    // Both offsets are inside the decoded span: the target the decoder computed and the
    // end of the instruction itself.
    const displacement = insn.branchTarget - (insn.offset + insn.length);
    if (displacement >= -128 && displacement <= 127) {
      const sign = displacement < 0 ? "-" : "+";
      return "jmp rel32 reaches its target with a displacement of " + sign + "0x" +
        Math.abs(displacement).toString(16) + "; the 2-byte rel8 form reaches the same target";
    }
    return null;
  }
  if (hex.startsWith("48 b") && insn.length === 10) {
    const immediate = insn.immediate;
    if (immediate !== null && immediate >= 0 && immediate <= 0xffffffff) {
      return "a 10-byte " + insn.opName + " writes " + String(immediate) +
        " in 8 immediate bytes; the 5-byte form writes the same value in 4, zero-extended";
    }
  }
  return null;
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

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message, usage: USAGE }) + "\n");
  return EXIT_USAGE;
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
 * `zero lint`. `argv` is the argument list after the command name. Exit status: 0 when
 * no problem was found (advisories do not fail it), 1 when a problem was found or the
 * decoder refused a byte, 2 when the command could not run.
 */
export function runLint(argv: readonly string[]): number {
  const flags = parseFlags(argv);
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

  const outcome = lintSource(parsed.map, base);
  if (outcome.ok === false) {
    emit(JSON.stringify({
      ok: false,
      code: outcome.code,
      message: outcome.message,
      line: outcome.line,
      file,
    }, null, 2));
    return EXIT_REFUSED;
  }

  emit(JSON.stringify(reportJson(outcome.report), null, 2));
  return outcome.report.problems.length === 0 ? EXIT_OK : EXIT_REFUSED;
}
