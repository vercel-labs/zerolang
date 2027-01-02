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
import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { insnTransferKindForArch, insnTransferNameForArch, transferKindForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { HexLine } from "./parse-hex.ts";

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
  /** Whether `targetText` named a label or a hex offset. */
  targetKind?: "label" | "offset";
  /** Source ruler origin for offset targets (`0` when rulers start at 0 or are absent). */
  rulerOrigin?: number;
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

/** One placed catalog or helper target range in the caller's address space. */
export type SourceCallTargetRange = {
  /** Start virtual address of the placed range. */
  readonly entryVa: number;
  /** Length in bytes of the placed range (`contract.code_bytes`). */
  readonly codeBytes: number;
  /** Allowed entry offsets from `entryVa`. */
  readonly allowedOffsets: readonly number[];
};

/** The offset notation the byte ruler uses: at least four lowercase hex digits. */
function at(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

function offsetInCallTarget(
  offset: number,
  callTargets: readonly SourceCallTargetRange[] | null,
): boolean {
  if (callTargets === null) {
    return false;
  }
  for (let i = 0; i < callTargets.length; i++) {
    const target = callTargets[i]!;
    if (offset >= target.entryVa && offset < target.entryVa + target.codeBytes) {
      return true;
    }
  }
  return false;
}

/**
 * The targets one decoded instruction can be said to reach: the offset it lands on inside
 * the leaf (or in the source's ruler coordinate frame for offset claims), and, for a call
 * or tail call checked against a call context, the address of that offset in the caller's
 * own space.
 *
 * When a call or tail call names a hex offset that lies inside a placed catalog range
 * `[entryVa, entryVa + codeBytes)`, that hex offset is read strictly as a virtual address
 * in the caller's address space and never as a leaf-relative offset, so an offset naming
 * another placed range cannot match a coincidental displacement.
 */
function reaches(
  insn: DecodedInsn,
  claim: SourceClaim,
  callerVa: number | null,
  tailCallOffsets: ReadonlySet<number> | null,
  callTargets: readonly SourceCallTargetRange[] | null = null,
): boolean {
  if (insn.branchTarget === null) {
    return false;
  }
  const isTailCall = claim.kind === "jmp" && tailCallOffsets !== null && tailCallOffsets.has(insn.offset);
  const isCrossRangeCall = claim.kind === "call" || isTailCall;
  if (
    isCrossRangeCall &&
    claim.targetKind === "offset" &&
    callerVa !== null &&
    offsetInCallTarget(claim.targetOffset, callTargets)
  ) {
    return callerVa + insn.branchTarget === claim.targetOffset;
  }
  const rulerOrigin = claim.rulerOrigin ?? 0;
  if (claim.targetKind === "offset" && rulerOrigin !== 0) {
    if (rulerOrigin + insn.branchTarget === claim.targetOffset) {
      return true;
    }
  } else if (insn.branchTarget === claim.targetOffset) {
    return true;
  }
  if (!isCrossRangeCall || callerVa === null) {
    return false;
  }
  return callerVa + insn.branchTarget === claim.targetOffset;
}

/** A label name: a letter, `.`, `_`, or `$` first, then the same plus digits (GAS/LLVM MC/NASM). */
function isLabelName(text: string): boolean {
  return /^[A-Za-z_.$][A-Za-z0-9_.$]*$/.test(text);
}

/** x86-64 Intel/NASM branch distance qualifiers (`jmp short done`, `jz near loop`). */
function isX64BranchQualifier(token: string): boolean {
  const lower = token.toLowerCase();
  return lower === "short" || lower === "near" || lower === "far" || lower === "rel8" || lower === "rel32";
}

/** x86-64 Intel memory-operand size/pointer qualifiers on indirect `jmp`/`call`. */
function isX64IndirectQualifier(token: string): boolean {
  const lower = token.toLowerCase();
  return (
    lower === "qword" ||
    lower === "dword" ||
    lower === "word" ||
    lower === "byte" ||
    lower === "ptr" ||
    lower === "rel" ||
    lower === "far" ||
    lower === "tbyte" ||
    lower === "oword"
  );
}

function isX64GprName(arch: ArchDescriptor, token: string): boolean {
  const lower = token.toLowerCase();
  return (
    arch.gpr64.indexOf(lower) >= 0 ||
    arch.gpr32.indexOf(lower) >= 0 ||
    arch.gpr16.indexOf(lower) >= 0 ||
    arch.gpr8.indexOf(lower) >= 0 ||
    arch.gpr8NoRex.indexOf(lower) >= 0
  );
}

/** Strips any trailing `; ...` or `// ...` sub-comment from an instruction annotation. */
function primaryAnnotation(text: string): string {
  const semi = text.indexOf(";");
  const slash = text.indexOf("//");
  let cut = text.length;
  if (semi >= 0 && semi < cut) cut = semi;
  if (slash >= 0 && slash < cut) cut = slash;
  return text.slice(0, cut).trim();
}

type HexOffsetParse =
  | { kind: "ok"; value: number }
  | { kind: "overflow" }
  | { kind: "none" };

/**
 * Parses a written hex offset token. A bare run is read as hex only when it starts with a
 * digit, so a label such as `ace` stays a label. `0x`/`0X` may prefix either form. Numeric
 * hex tokens past 16 hex digits or `Number.MAX_SAFE_INTEGER` report `"overflow"` so callers
 * fail closed instead of silently discarding the target claim.
 */
function parseHexOffset(text: string): HexOffsetParse {
  let digits = text;
  if (text.startsWith("0x") || text.startsWith("0X")) {
    digits = text.slice(2);
  } else if (/^[0-9]/.test(text) === false) {
    return { kind: "none" };
  }
  if (digits.length === 0 || /^[0-9a-fA-F]+$/.test(digits) === false) {
    return { kind: "none" };
  }
  if (digits.length > 16) {
    return { kind: "overflow" };
  }
  const value = parseInt(digits, 16);
  if (Number.isSafeInteger(value) === false) {
    return { kind: "overflow" };
  }
  return { kind: "ok", value };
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
export function readSourceTargets(
  lines: readonly HexLine[],
  arch: ArchDescriptor = DEFAULT_ARCH,
): SourceRead {
  const labels = new Map<string, number>();
  const raw: RawClaim[] = [];
  let annotated = 0;
  let spanKind: "code" | "data" = "code";
  let rulerOrigin = 0;
  let hasRulerOrigin = false;

  for (const record of lines) {
    if (!hasRulerOrigin && record.rulerOffset !== undefined && record.rulerOffset !== null) {
      rulerOrigin = record.rulerOffset - record.offset;
      hasRulerOrigin = true;
    }
    if (record.annotation.length === 0) {
      continue;
    }
    annotated += 1;
    let rest = record.annotation;

    const colon = rest.indexOf(":");
    if (colon > 0) {
      const head = rest.slice(0, colon).trim();
      const headLower = head.toLowerCase();
      if (head === "data" || head === "code") {
        spanKind = head;
        rest = rest.slice(colon + 1).trim();
      } else if (headLower === "word-order") {
        continue;
      } else if (isLabelName(head)) {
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

    if (spanKind === "data" || record.byteCount === 0) {
      continue;
    }

    const primary = primaryAnnotation(rest);
    const tokens = tokensOf(primary);
    if (tokens.length < 2) {
      continue;
    }
    const mnemonic = (tokens[0] as string).toLowerCase();
    const kind = transferKindForArch(arch, mnemonic);
    if (kind === "") {
      continue;
    }
    let targetText = "";
    if (arch.id === "linux-aarch64" && (mnemonic === "cbz" || mnemonic === "cbnz" || mnemonic === "tbz" || mnemonic === "tbnz")) {
      // `cbz x1, done` has the target as operand 1; `tbz x1, #0, done` has it as operand 2.
      const operandStart = primary.indexOf(tokens[0] as string) + (tokens[0] as string).length;
      const operandPart = primary.slice(operandStart).trim();
      const parts = operandPart.split(",");
      const wantIdx = mnemonic === "tbz" || mnemonic === "tbnz" ? 2 : 1;
      if (parts.length > wantIdx) {
        const subTokens = tokensOf((parts[wantIdx] as string).trim());
        if (subTokens.length > 0) {
          targetText = chop(subTokens[0] as string);
        }
      }
    } else if (arch.id === "linux-x86_64" && tokens.length >= 3 && isX64BranchQualifier(chop(tokens[1] as string))) {
      // Intel/NASM distance qualifiers (`jmp short done`, `jz near 0x10`) precede the target.
      targetText = chop(tokens[2] as string);
    } else {
      targetText = chop(tokens[1] as string);
    }
    if (targetText.length === 0) {
      continue;
    }
    raw.push({ line: record.line, offset: record.offset, mnemonic, kind, targetText });
  }

  const claims: SourceClaim[] = [];
  for (const claim of raw) {
    const parsedOffset = parseHexOffset(claim.targetText);
    if (parsedOffset.kind === "overflow") {
      return {
        ok: false,
        problem: problem(
          "branch-target-mismatch",
          "line " + String(claim.line) + ": " + claim.mnemonic + " " + claim.targetText +
            " exceeds safe integer offset precision",
          claim.line,
          claim.offset,
          claim.targetText,
          null,
          null,
        ),
      };
    }
    if (parsedOffset.kind === "ok") {
      claims.push({
        line: claim.line,
        offset: claim.offset,
        mnemonic: claim.mnemonic,
        kind: claim.kind,
        targetText: claim.targetText,
        targetOffset: parsedOffset.value,
        targetKind: "offset",
        rulerOrigin,
      });
      continue;
    }
    if (isLabelName(claim.targetText) === false) {
      continue;
    }
    const defined = labels.get(claim.targetText);
    if (defined === undefined) {
      // Indirect x86-64 `jmp`/`call` operands (`jmp rax`, `call qword [rdi]`) are not direct target labels.
      if (
        arch.id === "linux-x86_64" &&
        (claim.kind === "jmp" || claim.kind === "call") &&
        (isX64GprName(arch, claim.targetText) || isX64IndirectQualifier(claim.targetText))
      ) {
        continue;
      }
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
      targetKind: "label",
      rulerOrigin,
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
  arch: ArchDescriptor = DEFAULT_ARCH,
  tailCallOffsets: ReadonlySet<number> | null = null,
  callTargets: readonly SourceCallTargetRange[] | null = null,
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

    const actual = insnTransferKindForArch(arch, insn);
    if (actual !== claim.kind) {
      return problem(
        "branch-kind-mismatch",
        "line " + String(claim.line) + ": the annotation names " + claim.mnemonic + ", but the instruction at " +
          at(claim.offset) + " is " + insnTransferNameForArch(arch, insn),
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

    if (reaches(insn, claim, callerVa, tailCallOffsets, callTargets) === false) {
      const actual = insn.branchTarget;
      const isTailCall =
        claim.kind === "jmp" && tailCallOffsets !== null && tailCallOffsets.has(insn.offset);
      const rulerOrigin = claim.rulerOrigin ?? 0;
      const where =
        (claim.kind === "call" || isTailCall) && callerVa !== null
          ? at(actual) + " in the leaf, " + at(callerVa + actual) + " at the caller VA"
          : claim.targetKind === "offset" && rulerOrigin !== 0
            ? at(rulerOrigin + actual)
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
