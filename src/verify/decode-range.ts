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
  /** Target for a relative call/jmp/jcc, relative to `bytes` (add the range start), else null. */
  target: number | null;
  /** Register name for an indirect jump/call, else null. */
  reg: string | null;
  /** Displacement of a memory operand based on r15, when the instruction has one. */
  r15Disp: number | null;
  /** Displacement of a memory operand based on r11, when the instruction has one. */
  r11Disp: number | null;
  /** Post-immediate (`immediateU32`), when the instruction carries one that fits 32 bits. */
  imm32: number | null;
};

function baseDisp(insn: DecodedInsn, base: string): number | null {
  for (const mem of insn.memAccess) {
    if (mem.base === base && typeof mem.disp === "number") return mem.disp;
  }
  return null;
}

export type X64RangeDecode =
  | { ok: true; insns: X64RangeInsn[] }
  | { ok: false; code: string; offset: number; message: string };

function operands(insn: DecodedInsn): { r15Disp: number | null; r11Disp: number | null; imm32: number | null } {
  // `immediateU32` is set only where the decoder classifies an unsigned fit; the plain immediate
  // covers the rest, so read both and keep a value that fits 32 bits either way.
  const candidates = [insn.immediateU32, insn.immediate];
  let imm: number | null = null;
  for (const value of candidates) {
    if (typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 0xffffffff) {
      imm = value;
      break;
    }
  }
  return {
    r15Disp: baseDisp(insn, "r15"),
    r11Disp: baseDisp(insn, "r11"),
    imm32: imm,
  };
}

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
    const { r15Disp, r11Disp, imm32 } = operands(insn);
    insns.push({ offset, length: insn.length, kind, target, reg, r15Disp, r11Disp, imm32 });
    offset += insn.length;
  }
  return { ok: true, insns };
}
