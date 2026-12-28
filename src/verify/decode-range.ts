/**
 * Permissive x86-64 range decoder for whole-image analyses.
 *
 * `decodeLeaf` and `decodeOneX64` are the gate for shipped leaves: they reject a `0x66` or REX
 * prefix the instruction does not need. A whole-image walk needs the instruction boundary for
 * every byte a program can actually execute, including bytes that gate would reject, so this
 * decoder runs the raw instruction decoder over a byte range and reports each boundary with its
 * control-flow kind and branch target.
 *
 * It is a read-only lens: it decodes, and never widens, rewrites, relocates or invents a byte.
 * Callers that own a trust decision (a verifier, a walk) decide what a boundary is worth; this
 * module only reports what the bytes decode to.
 */
import { decodeOne, type DecodedInsn } from "./decode-x64.ts";

export type X64RangeKind = "ret" | "syscall" | "call" | "jmp" | "jcc" | "indirect" | "other";

export type X64RangeInsn = {
  /** Byte offset of the instruction inside `bytes`. */
  offset: number;
  length: number;
  kind: X64RangeKind;
  /** Absolute target for a relative call/jmp/jcc, else null. */
  target: number | null;
  /** Register name for an indirect jump/call, else null. */
  reg: string | null;
};

export type X64RangeDecode =
  | { ok: true; insns: X64RangeInsn[] }
  | { ok: false; code: string; offset: number; message: string };

function classify(insn: DecodedInsn): { kind: X64RangeKind; target: number | null; reg: string | null } {
  const branchKind = insn.branchKind;
  if (insn.opClass === "ret") return { kind: "ret", target: null, reg: null };
  if (insn.opClass === "syscall") return { kind: "syscall", target: null, reg: null };
  if (branchKind === "call") {
    const target = typeof insn.branchTarget === "number" ? insn.branchTarget : null;
    return {
      kind: "call",
      target,
      reg: target === null ? (insn.srcReg ?? insn.dstReg ?? null) : null,
    };
  }
  if (branchKind === "jmp") {
    const target = typeof insn.branchTarget === "number" ? insn.branchTarget : null;
    if (target !== null) return { kind: "jmp", target, reg: null };
    return { kind: "indirect", target: null, reg: insn.srcReg ?? insn.dstReg ?? null };
  }
  if (branchKind === "jcc") {
    const target = typeof insn.branchTarget === "number" ? insn.branchTarget : null;
    return { kind: target === null ? "other" : "jcc", target, reg: null };
  }
  return { kind: "other", target: null, reg: null };
}

/**
 * Decodes `bytes[start, end)` instruction by instruction.
 *
 * Fails closed: an instruction that does not decode, a zero-length decode, or a decode that
 * overruns `end` returns `ok: false` with the offset that failed. A partial range is never
 * reported as a whole one.
 */
export function decodeX64Range(
  bytes: readonly number[],
  start = 0,
  end = bytes.length,
): X64RangeDecode {
  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    end > bytes.length ||
    end < start
  ) {
    return {
      ok: false,
      code: "range-invalid",
      offset: start,
      message: `bad range ${String(start)}..${String(end)}`,
    };
  }
  const insns: X64RangeInsn[] = [];
  let offset = start;
  while (offset < end) {
    const result = decodeOne(bytes, offset);
    if ("ok" in result && result.ok === false) {
      return { ok: false, code: result.code, offset, message: result.message };
    }
    const insn = result as DecodedInsn;
    if (insn.length <= 0) {
      return { ok: false, code: "undecodable", offset, message: "zero-length instruction" };
    }
    if (offset + insn.length > end) {
      return {
        ok: false,
        code: "range-overrun",
        offset,
        message: `instruction at ${String(offset)} ends past ${String(end)}`,
      };
    }
    const { kind, target, reg } = classify(insn);
    insns.push({ offset, length: insn.length, kind, target, reg });
    offset += insn.length;
  }
  return { ok: true, insns };
}
