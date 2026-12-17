/**
 * The branch annotations in a hex source, and the check that the bytes keep them.
 *
 * An annotation is the text after `;` on a line. It supplies no byte and no
 * instruction: the bytes of a leaf are authored, and the decoder is the only thing
 * that says what they are. The annotation is read for one claim only. When it names a
 * `jmp`, a `call`, or one of the conditional jumps and then names its target — a hex
 * offset in the ruler's notation, or a label the source defines — the instruction that
 * starts on that line must transfer to exactly that target.
 *
 * A displacement that is one byte short of the label still lands on a decoded
 * instruction start, so control flow alone accepts it. The comparison here is what
 * refuses it, and the refusal names the source line, the label, and the target the
 * bytes really reach.
 *
 * Label definitions are annotations too: `; done: ret` defines `done` at the offset of
 * that line, and `; done:` on a line of its own defines it at the next byte. A label
 * never enters the byte stream, and a source with no annotations is checked by nothing
 * beyond the decode and the graph.
 */
import type { DecodedInsn } from "./decode-x64.ts";
import type { HexLine } from "./parse-hex.ts";

/** The conditional jumps the v1 leaf subset accepts, with their aliases. */
const JCC_MNEMONICS: readonly string[] = [
  "ja",
  "jae",
  "jb",
  "jbe",
  "jc",
  "je",
  "jg",
  "jge",
  "jl",
  "jle",
  "jna",
  "jnae",
  "jnb",
  "jnbe",
  "jnc",
  "jne",
  "jng",
  "jnge",
  "jnl",
  "jnle",
  "jno",
  "jnp",
  "jns",
  "jnz",
  "jo",
  "jp",
  "jpe",
  "jpo",
  "js",
  "jz",
];

/** What the source check did on a leaf that kept every claim it made. */
export type SourceTargets = {
  /** Annotation lines read. */
  lines: number;
  /** Labels the source defines. */
  labels: number;
  /** Branch and call annotations whose target the bytes reach. */
  checked: number;
};

/** A refusal that comes from the source rather than from the bytes. */
export type SourceProblem = {
  code: string;
  message: string;
  /** 1-based source line that carries the annotation. */
  line: number;
  /** Byte offset of the instruction the annotation sits on. */
  offset: number;
  /** The label or offset the annotation names, as written; null when it names none. */
  intendedLabel: string | null;
  /** The offset that name resolves to; null when it resolves to nothing. */
  intendedOffset: number | null;
  /** The target the decoded instruction reaches; null when it has none. */
  actualTarget: number | null;
};

/** One branch or call annotation, with its target resolved. */
export type SourceClaim = {
  line: number;
  offset: number;
  mnemonic: string;
  /** `jmp`, `call`, or `cond`. */
  kind: string;
  targetText: string;
  targetOffset: number;
};

export type SourceRead =
  | { ok: true; claims: SourceClaim[]; lines: number; labels: number }
  | { ok: false; problem: SourceProblem };

type RawClaim = {
  line: number;
  offset: number;
  mnemonic: string;
  kind: string;
  targetText: string;
};

/** The offset notation the byte ruler uses: four lowercase hex digits. */
function at(offset: number): string {
  return offset.toString(16).padStart(4, "0");
}

/** `jmp`, `call`, `cond`, or the empty string when the mnemonic transfers nothing. */
function transferKind(mnemonic: string): string {
  if (mnemonic === "jmp") {
    return "jmp";
  }
  if (mnemonic === "call") {
    return "call";
  }
  if (JCC_MNEMONICS.indexOf(mnemonic) >= 0) {
    return "cond";
  }
  return "";
}

/** The transfer class of a decoded instruction, on the same scale as `transferKind`. */
function insnKind(insn: DecodedInsn): string {
  if (insn.opName === "jmp") {
    return "jmp";
  }
  if (insn.opName === "call") {
    return "call";
  }
  if (insn.opName === "jcc") {
    return "cond";
  }
  return "";
}

function insnName(insn: DecodedInsn): string {
  if (insn.opName === "jcc") {
    return "j" + (insn.condition === null ? "cc" : insn.condition);
  }
  return insn.opName;
}

/**
 * The targets one decoded instruction can be said to reach: the offset it lands on inside
 * the leaf, and, for a call checked against a call context, the address of that offset in
 * the caller's own space. A call to another range leaves the leaf, so the source states
 * its target as the address the callee is pinned at, and both forms name the same
 * target.
 */
function reaches(
  insn: DecodedInsn,
  kind: string,
  target: number,
  callerVa: number | null,
  tailCallOffsets: ReadonlySet<number> | null,
): boolean {
  if (insn.branchTarget === target) {
    return true;
  }
  const isTailCall = kind === "jmp" && tailCallOffsets !== null && tailCallOffsets.has(insn.offset);
  if ((kind !== "call" && !isTailCall) || callerVa === null || insn.branchTarget === null) {
    return false;
  }
  return callerVa + insn.branchTarget === target;
}

/** A label name: a letter, `.` or `_` first, then the same plus digits. */
function isLabelName(text: string): boolean {
  return /^[A-Za-z_.][A-Za-z0-9_.]*$/.test(text);
}

/**
 * The offset a written target names, or -1 when the token names no offset. A bare run
 * is read as hex only when it starts with a digit, so a label such as `ace` stays a
 * label. `0x` may prefix either form.
 */
function hexOffset(text: string): number {
  let digits = text;
  if (text.startsWith("0x") || text.startsWith("0X")) {
    digits = text.slice(2);
  } else if (/^[0-9]/.test(text) === false) {
    return -1;
  }
  if (digits.length === 0 || /^[0-9a-fA-F]+$/.test(digits) === false) {
    return -1;
  }
  return parseInt(digits, 16);
}

function tokensOf(text: string): string[] {
  const out: string[] = [];
  for (const token of text.split(/\s+/)) {
    if (token.length > 0) {
      out.push(token);
    }
  }
  return out;
}

function chop(text: string): string {
  let token = text;
  while (token.length > 0) {
    const last = token.charAt(token.length - 1);
    if (last !== "," && last !== ":" && last !== ";") {
      break;
    }
    token = token.slice(0, token.length - 1);
  }
  return token;
}

function problem(
  code: string,
  message: string,
  line: number,
  offset: number,
  intendedLabel: string | null,
  intendedOffset: number | null,
  actualTarget: number | null,
): SourceProblem {
  return { code, message, line, offset, intendedLabel, intendedOffset, actualTarget };
}

/**
 * Reads the annotations of a source: the labels it defines and the targets its branches
 * name. A label defined twice, at two offsets, is refused because a claim that names it
 * would have two answers.
 */
export function readSourceTargets(lines: readonly HexLine[]): SourceRead {
  const labels = new Map<string, number>();
  const raw: RawClaim[] = [];
  let annotated = 0;

  for (const record of lines) {
    if (record.annotation.length === 0) {
      continue;
    }
    annotated += 1;
    let rest = record.annotation;

    const colon = rest.indexOf(":");
    if (colon > 0) {
      const head = rest.slice(0, colon).trim();
      if (isLabelName(head)) {
        const seen = labels.get(head);
        if (seen !== undefined && seen !== record.offset) {
          return {
            ok: false,
            problem: problem(
              "label-duplicate",
              "line " + String(record.line) + ": the label " + head + " is already defined at " +
                at(seen) + " and is defined again at " + at(record.offset),
              record.line,
              record.offset,
              head,
              record.offset,
              null,
            ),
          };
        }
        labels.set(head, record.offset);
        rest = rest.slice(colon + 1).trim();
      }
    }

    const tokens = tokensOf(rest);
    if (tokens.length < 2) {
      continue;
    }
    const mnemonic = (tokens[0] as string).toLowerCase();
    const kind = transferKind(mnemonic);
    if (kind === "") {
      continue;
    }
    const targetText = chop(tokens[1] as string);
    if (targetText.length === 0) {
      continue;
    }
    raw.push({ line: record.line, offset: record.offset, mnemonic, kind, targetText });
  }

  const claims: SourceClaim[] = [];
  for (const claim of raw) {
    const offset = hexOffset(claim.targetText);
    if (offset >= 0) {
      claims.push({
        line: claim.line,
        offset: claim.offset,
        mnemonic: claim.mnemonic,
        kind: claim.kind,
        targetText: claim.targetText,
        targetOffset: offset,
      });
      continue;
    }
    if (isLabelName(claim.targetText) === false) {
      continue;
    }
    const defined = labels.get(claim.targetText);
    if (defined === undefined) {
      return {
        ok: false,
        problem: problem(
          "label-unknown",
          "line " + String(claim.line) + ": " + claim.mnemonic + " names " + claim.targetText +
            ", and the source defines no label " + claim.targetText,
          claim.line,
          claim.offset,
          claim.targetText,
          null,
          null,
        ),
      };
    }
    claims.push({
      line: claim.line,
      offset: claim.offset,
      mnemonic: claim.mnemonic,
      kind: claim.kind,
      targetText: claim.targetText,
      targetOffset: defined,
    });
  }

  return { ok: true, claims, lines: annotated, labels: labels.size };
}

/**
 * Compares every claim with the instruction that starts on its line. Returns the first
 * disagreement, in source order, or null when the bytes reach every target the source
 * names. A call claim may name its target in the caller's address space, which is the
 * form a leaf uses for a call into another range, so `callerVa` is the base that form is
 * compared against.
 */
export function checkSourceTargets(
  claims: readonly SourceClaim[],
  insns: readonly DecodedInsn[],
  callerVa: number | null = null,
  tailCallOffsets: ReadonlySet<number> | null = null,
): SourceProblem | null {
  if (claims.length === 0) {
    return null;
  }
  const byOffset = new Map<number, DecodedInsn>();
  for (const insn of insns) {
    byOffset.set(insn.offset, insn);
  }

  for (const claim of claims) {
    const insn = byOffset.get(claim.offset);
    if (insn === undefined) {
      return problem(
        "branch-target-mismatch",
        "line " + String(claim.line) + ": the annotation names " + claim.mnemonic + " " +
          claim.targetText + ", but offset " + at(claim.offset) + " does not start an instruction",
        claim.line,
        claim.offset,
        claim.targetText,
        claim.targetOffset,
        null,
      );
    }

    const actual = insnKind(insn);
    if (actual !== claim.kind) {
      return problem(
        "branch-kind-mismatch",
        "line " + String(claim.line) + ": the annotation names " + claim.mnemonic + ", but the instruction at " +
          at(claim.offset) + " is " + insnName(insn),
        claim.line,
        claim.offset,
        claim.targetText,
        claim.targetOffset,
        insn.branchTarget,
      );
    }

    if (insn.branchTarget === null) {
      return problem(
        "branch-target-mismatch",
        "line " + String(claim.line) + ": the annotation names " + claim.mnemonic + " " +
          claim.targetText + ", but the instruction at " + at(claim.offset) + " reaches no target",
        claim.line,
        claim.offset,
        claim.targetText,
        claim.targetOffset,
        null,
      );
    }

    if (reaches(insn, claim.kind, claim.targetOffset, callerVa, tailCallOffsets) === false) {
      const actual = insn.branchTarget;
      const isTailCall =
        claim.kind === "jmp" && tailCallOffsets !== null && tailCallOffsets.has(insn.offset);
      const where =
        (claim.kind === "call" || isTailCall) && callerVa !== null
          ? at(actual) + " in the leaf, " + at(callerVa + actual) + " at the caller VA"
          : at(actual);
      return problem(
        "branch-target-mismatch",
        "line " + String(claim.line) + ": " + claim.mnemonic + " " + claim.targetText + " names " +
          at(claim.targetOffset) + ", but the instruction at " + at(claim.offset) + " targets " + where,
        claim.line,
        claim.offset,
        claim.targetText,
        claim.targetOffset,
        insn.branchTarget,
      );
    }
  }
  return null;
}
